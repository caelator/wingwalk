import Darwin
import Foundation

/// Protocol constants for Wingwalk binary IPC (`WWP2`).
public enum Wwp2Constants {
    /// Four-byte ASCII magic `"WWP2"` encoded as little-endian `UInt32`.
    public static let magic: UInt32 = 0x3250_5757
    /// Protocol major version.
    public static let version: UInt16 = 2
    /// Fixed binary header size in bytes.
    /// Layout (little-endian):
    /// - `[0..4]`   magic (`UInt32` = `"WWP2"`)
    /// - `[4..6]`   version (`UInt16` = 2)
    /// - `[6..8]`   opcode (`UInt16`)
    /// - `[8..16]`  seq (`UInt64`)
    /// - `[16..20]` payloadLen (`UInt32`)
    /// - `[20..24]` payloadCrc32 (`UInt32`, IEEE 802.3)
    /// - `[24..28]` headerCrc32 (`UInt32`, IEEE 802.3 over `[0..24]`)
    public static let headerSize: Int = 28
    /// Hard upper bound on a single WWP2 frame payload (8 MiB, matching Rust `MAX_FRAME_BYTES`).
    public static let maxFrameBytes: Int = 8 * 1024 * 1024
}

/// Typed WWP2 IPC message opcodes.
public enum Wwp2Opcode: UInt16, Sendable, Equatable {
    case hello = 0x0001
    case helloAck = 0x0002
    case authToken = 0x0003
    case ping = 0x0004
    case pong = 0x0005
    case control = 0x0010
    case trayTrigger = 0x0011
    case tccReport = 0x0012
    case videoFrame = 0x0100
    case audioPcm = 0x0200
    case sttResult = 0x0201
    case browserEvent = 0x0300
    case error = 0xFFFF
}

/// Errors produced by WWP2 framing, CRC validation, or UDS peer authentication.
public enum Wwp2Error: Error, Equatable, Sendable, CustomStringConvertible {
    case truncatedHeader(actual: Int)
    case invalidMagic(UInt32)
    case unsupportedVersion(UInt16)
    case unknownOpcode(UInt16)
    case headerCrcMismatch(expected: UInt32, actual: UInt32)
    case payloadTooLarge(actual: Int, limit: Int)
    case truncatedPayload(expected: Int, actual: Int)
    case payloadCrcMismatch(expected: UInt32, actual: UInt32)
    case socketError(String)
    case peerUidMismatch(expected: uid_t, actual: uid_t)
    case peerPidMismatch(expected: pid_t, actual: pid_t)

    public var description: String {
        switch self {
        case .truncatedHeader(let actual):
            return "WWP2 truncated header (\(actual) < \(Wwp2Constants.headerSize) bytes)"
        case .invalidMagic(let raw):
            return String(format: "WWP2 invalid magic 0x%08X", raw)
        case .unsupportedVersion(let ver):
            return "WWP2 unsupported version \(ver)"
        case .unknownOpcode(let op):
            return String(format: "WWP2 unknown opcode 0x%04X", op)
        case .headerCrcMismatch(let exp, let act):
            return String(format: "WWP2 header CRC32 mismatch (expected 0x%08X, got 0x%08X)", exp, act)
        case .payloadTooLarge(let actual, let limit):
            return "WWP2 payload length \(actual) exceeds limit \(limit)"
        case .truncatedPayload(let expected, let actual):
            return "WWP2 truncated payload (\(actual) < \(expected) bytes)"
        case .payloadCrcMismatch(let exp, let act):
            return String(format: "WWP2 payload CRC32 mismatch (expected 0x%08X, got 0x%08X)", exp, act)
        case .socketError(let msg):
            return "WWP2 UDS error: \(msg)"
        case .peerUidMismatch(let expected, let actual):
            return "WWP2 peer UID mismatch (expected \(expected), got \(actual))"
        case .peerPidMismatch(let expected, let actual):
            return "WWP2 peer PID mismatch (expected \(expected), got \(actual))"
        }
    }
}

/// Decoded WWP2 frame.
public struct Wwp2Frame: Sendable, Equatable {
    public let version: UInt16
    public let opcode: Wwp2Opcode
    public let seq: UInt64
    public let payload: Data

    public init(
        opcode: Wwp2Opcode,
        seq: UInt64,
        payload: Data,
        version: UInt16 = Wwp2Constants.version
    ) {
        self.version = version
        self.opcode = opcode
        self.seq = seq
        self.payload = payload
    }
}

/// Standard IEEE 802.3 CRC32 (polynomial `0xEDB88320`).
public enum Crc32 {
    private static let table: [UInt32] = {
        var tbl = [UInt32](repeating: 0, count: 256)
        for i in 0..<256 {
            var c = UInt32(i)
            for _ in 0..<8 {
                c = (c & 1) != 0 ? (0xEDB8_8320 ^ (c >> 1)) : (c >> 1)
            }
            tbl[i] = c
        }
        return tbl
    }()

    public static func compute(_ data: Data) -> UInt32 {
        data.withUnsafeBytes { raw in
            compute(raw)
        }
    }

    public static func compute(_ bytes: UnsafeRawBufferPointer) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for b in bytes {
            let idx = Int((crc ^ UInt32(b)) & 0xFF)
            crc = table[idx] ^ (crc >> 8)
        }
        return crc ^ 0xFFFF_FFFF
    }
}

/// Stateless encoder/decoder for `WWP2` binary frames.
public enum Wwp2Codec {
    public static func encode(
        _ frame: Wwp2Frame,
        maxPayloadBytes: Int = Wwp2Constants.maxFrameBytes
    ) throws -> Data {
        guard frame.payload.count <= maxPayloadBytes else {
            throw Wwp2Error.payloadTooLarge(actual: frame.payload.count, limit: maxPayloadBytes)
        }

        var out = Data()
        out.reserveCapacity(Wwp2Constants.headerSize + frame.payload.count)

        appendLE(&out, Wwp2Constants.magic)
        appendLE(&out, frame.version)
        appendLE(&out, frame.opcode.rawValue)
        appendLE(&out, frame.seq)
        appendLE(&out, UInt32(frame.payload.count))
        let payloadCrc = Crc32.compute(frame.payload)
        appendLE(&out, payloadCrc)

        let headerCrc = Crc32.compute(out)
        appendLE(&out, headerCrc)
        out.append(frame.payload)
        return out
    }

    /// Decodes a single complete frame from `data`.
    public static func decodeSingle(
        _ data: Data,
        maxPayloadBytes: Int = Wwp2Constants.maxFrameBytes
    ) throws -> Wwp2Frame {
        var decoder = Wwp2StreamDecoder(maxPayloadBytes: maxPayloadBytes)
        decoder.append(data)
        guard let frame = try decoder.nextFrame() else {
            if data.count < Wwp2Constants.headerSize {
                throw Wwp2Error.truncatedHeader(actual: data.count)
            }
            let expectedLen = Int(readU32LE(data, data.startIndex + 16))
            throw Wwp2Error.truncatedPayload(
                expected: expectedLen,
                actual: data.count - Wwp2Constants.headerSize
            )
        }
        return frame
    }
}

/// Incremental streaming `WWP2` frame decoder immune to arbitrary socket/pipe split reads.
public struct Wwp2StreamDecoder: Sendable {
    public let maxPayloadBytes: Int
    private var buffer = Data()
    private var readOffset: Int = 0

    public init(maxPayloadBytes: Int = Wwp2Constants.maxFrameBytes) {
        self.maxPayloadBytes = maxPayloadBytes
    }

    public var bufferedBytes: Int {
        buffer.count - readOffset
    }

    public mutating func append(_ chunk: Data) {
        if readOffset > 0 && readOffset == buffer.count {
            buffer.removeAll(keepingCapacity: true)
            readOffset = 0
        } else if readOffset >= 64 * 1024 && readOffset * 2 >= buffer.count {
            buffer.removeSubrange(0..<readOffset)
            readOffset = 0
        }
        buffer.append(chunk)
    }

    /// Attempts to decode the next complete frame.
    /// Returns `nil` when more bytes are required; throws `Wwp2Error` on protocol/CRC violation.
    public mutating func nextFrame() throws -> Wwp2Frame? {
        let avail = buffer.count - readOffset
        guard avail >= Wwp2Constants.headerSize else {
            return nil
        }

        let base = buffer.startIndex + readOffset
        let magic = readU32LE(buffer, base)
        guard magic == Wwp2Constants.magic else {
            throw Wwp2Error.invalidMagic(magic)
        }

        let version = readU16LE(buffer, base + 4)
        guard version == Wwp2Constants.version else {
            throw Wwp2Error.unsupportedVersion(version)
        }

        let rawOpcode = readU16LE(buffer, base + 6)
        guard let opcode = Wwp2Opcode(rawValue: rawOpcode) else {
            throw Wwp2Error.unknownOpcode(rawOpcode)
        }

        let seq = readU64LE(buffer, base + 8)
        let payloadLenU32 = readU32LE(buffer, base + 16)
        let expectedPayloadCrc = readU32LE(buffer, base + 20)
        let expectedHeaderCrc = readU32LE(buffer, base + 24)

        let actualHeaderCrc = buffer[base..<(base + 24)].withUnsafeBytes { Crc32.compute($0) }
        guard actualHeaderCrc == expectedHeaderCrc else {
            throw Wwp2Error.headerCrcMismatch(expected: expectedHeaderCrc, actual: actualHeaderCrc)
        }

        let payloadLen = Int(payloadLenU32)
        guard payloadLen <= maxPayloadBytes else {
            throw Wwp2Error.payloadTooLarge(actual: payloadLen, limit: maxPayloadBytes)
        }

        let totalLen = Wwp2Constants.headerSize + payloadLen
        guard avail >= totalLen else {
            return nil
        }

        let payloadStart = base + Wwp2Constants.headerSize
        let payloadEnd = payloadStart + payloadLen
        let payloadSlice = buffer[payloadStart..<payloadEnd]
        let actualPayloadCrc = payloadSlice.withUnsafeBytes { Crc32.compute($0) }
        guard actualPayloadCrc == expectedPayloadCrc else {
            throw Wwp2Error.payloadCrcMismatch(expected: expectedPayloadCrc, actual: actualPayloadCrc)
        }

        let payload = Data(payloadSlice)
        readOffset += totalLen
        if readOffset == buffer.count {
            buffer.removeAll(keepingCapacity: true)
            readOffset = 0
        }
        return Wwp2Frame(opcode: opcode, seq: seq, payload: payload, version: version)
    }
}

/// Verified Unix Domain Socket peer identity extracted via macOS `LOCAL_PEERCRED` & `LOCAL_PEERPID`.
public struct Wwp2PeerCredentials: Sendable, Equatable {
    public let uid: uid_t
    public let gid: gid_t
    public let pid: pid_t?

    public init(uid: uid_t, gid: gid_t, pid: pid_t?) {
        self.uid = uid
        self.gid = gid
        self.pid = pid
    }
}

/// Hardened Unix Domain Socket (`0o600`) helper with `LOCAL_PEERCRED` peer-UID verification.
public enum Wwp2UnixSocket {
    /// Queries peer UID/GID via `LOCAL_PEERCRED` (and PID via `LOCAL_PEERPID`) on a connected AF_UNIX fd.
    public static func peerCredentials(fd: Int32) throws -> Wwp2PeerCredentials {
        var cred = xucred()
        var len = socklen_t(MemoryLayout<xucred>.size)
        let rc = withUnsafeMutablePointer(to: &cred) { ptr in
            getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, ptr, &len)
        }
        guard rc == 0 else {
            throw Wwp2Error.socketError("getsockopt(LOCAL_PEERCRED) failed: errno=\(errno)")
        }
        guard cred.cr_version == XUCRED_VERSION else {
            throw Wwp2Error.socketError("unexpected xucred version \(cred.cr_version)")
        }

        var pid: pid_t = 0
        var pidLen = socklen_t(MemoryLayout<pid_t>.size)
        let pidRc = withUnsafeMutablePointer(to: &pid) { ptr in
            getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, ptr, &pidLen)
        }
        let resolvedPid: pid_t? = (pidRc == 0 && pid > 0) ? pid : nil
        return Wwp2PeerCredentials(uid: cred.cr_uid, gid: cred.cr_groups.0, pid: resolvedPid)
    }

    /// Verifies that the connected UDS peer runs as `expectedUid` (default: current user `getuid()`)
    /// and optionally matches `expectedPid`.
    @discardableResult
    public static func verifyPeer(
        fd: Int32,
        expectedUid: uid_t = getuid(),
        expectedPid: pid_t? = nil
    ) throws -> Wwp2PeerCredentials {
        let creds = try peerCredentials(fd: fd)
        guard creds.uid == expectedUid else {
            throw Wwp2Error.peerUidMismatch(expected: expectedUid, actual: creds.uid)
        }
        if let expectedPid {
            guard let actualPid = creds.pid else {
                throw Wwp2Error.socketError("LOCAL_PEERPID unavailable while expectedPid \(expectedPid) was required")
            }
            guard actualPid == expectedPid else {
                throw Wwp2Error.peerPidMismatch(expected: expectedPid, actual: actualPid)
            }
        }
        return creds
    }

    /// Creates, binds, sets `0o600` permissions, and listens on a private AF_UNIX socket at `path`.
    public static func bindAndListen(path: String, backlog: Int32 = 8) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw Wwp2Error.socketError("socket(AF_UNIX) failed: errno=\(errno)")
        }

        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        var addr = try makeSockAddrUn(path: path)
        _ = Darwin.unlink(path)

        let oldMask = Darwin.umask(0o177)
        let bindRc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        _ = Darwin.umask(oldMask)

        guard bindRc == 0 else {
            let err = errno
            Darwin.close(fd)
            throw Wwp2Error.socketError("bind(\(path)) failed: errno=\(err)")
        }

        guard Darwin.chmod(path, 0o600) == 0 else {
            let err = errno
            Darwin.close(fd)
            _ = Darwin.unlink(path)
            throw Wwp2Error.socketError("chmod(0600, \(path)) failed: errno=\(err)")
        }

        guard Darwin.listen(fd, backlog) == 0 else {
            let err = errno
            Darwin.close(fd)
            _ = Darwin.unlink(path)
            throw Wwp2Error.socketError("listen(\(path)) failed: errno=\(err)")
        }
        return fd
    }

    /// Connects to an existing AF_UNIX socket at `path` and verifies the peer UID matches `expectedUid`.
    public static func connectVerified(
        path: String,
        expectedUid: uid_t = getuid(),
        expectedPid: pid_t? = nil
    ) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw Wwp2Error.socketError("socket(AF_UNIX) failed: errno=\(errno)")
        }

        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        var addr = try makeSockAddrUn(path: path)
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else {
            let err = errno
            Darwin.close(fd)
            throw Wwp2Error.socketError("connect(\(path)) failed: errno=\(err)")
        }

        do {
            _ = try verifyPeer(fd: fd, expectedUid: expectedUid, expectedPid: expectedPid)
            return fd
        } catch {
            Darwin.close(fd)
            throw error
        }
    }

    /// Writes a complete encoded `Wwp2Frame` to `fd`.
    public static func writeFrame(
        fd: Int32,
        frame: Wwp2Frame,
        maxPayloadBytes: Int = Wwp2Constants.maxFrameBytes
    ) throws {
        let wire = try Wwp2Codec.encode(frame, maxPayloadBytes: maxPayloadBytes)
        try writeAll(fd: fd, data: wire)
    }

    /// Reads exactly one `Wwp2Frame` from `fd` using `decoder`.
    public static func readFrame(
        fd: Int32,
        decoder: inout Wwp2StreamDecoder
    ) throws -> Wwp2Frame? {
        var scratch = [UInt8](repeating: 0, count: 16 * 1024)
        while true {
            if let frame = try decoder.nextFrame() {
                return frame
            }
            let n = scratch.withUnsafeMutableBytes { buf in
                Darwin.read(fd, buf.baseAddress, buf.count)
            }
            if n == 0 {
                if decoder.bufferedBytes > 0 {
                    throw Wwp2Error.truncatedHeader(actual: decoder.bufferedBytes)
                }
                return nil
            }
            if n < 0 {
                if errno == EINTR { continue }
                throw Wwp2Error.socketError("read() failed: errno=\(errno)")
            }
            decoder.append(Data(scratch[0..<n]))
        }
    }

    private static func writeAll(fd: Int32, data: Data) throws {
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var written = 0
            while written < raw.count {
                let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw Wwp2Error.socketError("write() failed: errno=\(errno)")
                }
                if n == 0 {
                    throw Wwp2Error.socketError("write() returned 0 bytes")
                }
                written += n
            }
        }
    }

    private static func makeSockAddrUn(path: String) throws -> sockaddr_un {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let utf8 = Array(path.utf8)
        let maxPathLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard !utf8.isEmpty && utf8.count < maxPathLen else {
            throw Wwp2Error.socketError("AF_UNIX socket path length invalid (\(utf8.count) bytes)")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { dest in
            dest.initializeMemory(as: UInt8.self, repeating: 0)
            for (i, b) in utf8.enumerated() {
                dest[i] = b
            }
        }
        return addr
    }
}

// MARK: - Little-Endian Helpers

private func appendLE(_ out: inout Data, _ val: UInt16) {
    var le = val.littleEndian
    withUnsafeBytes(of: &le) { out.append(contentsOf: $0) }
}

private func appendLE(_ out: inout Data, _ val: UInt32) {
    var le = val.littleEndian
    withUnsafeBytes(of: &le) { out.append(contentsOf: $0) }
}

private func appendLE(_ out: inout Data, _ val: UInt64) {
    var le = val.littleEndian
    withUnsafeBytes(of: &le) { out.append(contentsOf: $0) }
}

private func readU16LE(_ data: Data, _ offset: Int) -> UInt16 {
    UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
}

private func readU32LE(_ data: Data, _ offset: Int) -> UInt32 {
    UInt32(data[offset])
        | (UInt32(data[offset + 1]) << 8)
        | (UInt32(data[offset + 2]) << 16)
        | (UInt32(data[offset + 3]) << 24)
}

private func readU64LE(_ data: Data, _ offset: Int) -> UInt64 {
    UInt64(readU32LE(data, offset)) | (UInt64(readU32LE(data, offset + 4)) << 32)
}
