import Darwin
import Foundation
import Testing
@testable import WingwalkHelperCore

@Suite("WWP2 Binary Framing & UDS Peer Auth")
struct Wwp2FramingTests {
    @Test("Encode/decode round-trip")
    func encodeDecodeRoundTrip() throws {
        let payload = Data("{\"hello\":\"wingwalk\"}".utf8)
        let frame = Wwp2Frame(opcode: .hello, seq: 42, payload: payload)
        let wire = try Wwp2Codec.encode(frame)

        #expect(wire.count == Wwp2Constants.headerSize + payload.count)
        let decoded = try Wwp2Codec.decodeSingle(wire)
        #expect(decoded == frame)
    }

    @Test("Empty payload round-trip")
    func emptyPayloadRoundTrip() throws {
        let frame = Wwp2Frame(opcode: .ping, seq: 7, payload: Data())
        let wire = try Wwp2Codec.encode(frame)
        let decoded = try Wwp2Codec.decodeSingle(wire)
        #expect(decoded == frame)
    }

    @Test("Incremental 1-byte split-read decoding")
    func incrementalOneByteSplitReadDecoding() throws {
        let f1 = Wwp2Frame(opcode: .videoFrame, seq: 1, payload: Data([0xFF, 0xD8, 0xAA, 0xBB, 0xFF, 0xD9]))
        let f2 = Wwp2Frame(opcode: .browserEvent, seq: 2, payload: Data("{\"kind\":\"nav\"}".utf8))
        var combined = try Wwp2Codec.encode(f1)
        combined.append(try Wwp2Codec.encode(f2))

        var decoder = Wwp2StreamDecoder()
        var decoded: [Wwp2Frame] = []
        for byte in combined {
            decoder.append(Data([byte]))
            while let next = try decoder.nextFrame() {
                decoded.append(next)
            }
        }
        #expect(decoded == [f1, f2])
        #expect(decoder.bufferedBytes == 0)
    }

    @Test("Rejects bad magic, unsupported version, unknown opcode, and CRC mismatches")
    func rejectsBadMagicVersionOpcodeAndCrc() throws {
        let valid = try Wwp2Codec.encode(Wwp2Frame(opcode: .control, seq: 9, payload: Data("abc".utf8)))

        var badMagic = valid
        badMagic[0] ^= 0xFF
        do {
            _ = try Wwp2Codec.decodeSingle(badMagic)
            Issue.record("Expected invalidMagic")
        } catch Wwp2Error.invalidMagic {
            // expected
        }

        var badVer = valid
        badVer[4] = 99
        #expect(throws: Wwp2Error.unsupportedVersion(99)) {
            _ = try Wwp2Codec.decodeSingle(badVer)
        }

        var badOp = valid
        badOp[6] = 0x77
        badOp[7] = 0x77
        #expect(throws: Wwp2Error.unknownOpcode(0x7777)) {
            _ = try Wwp2Codec.decodeSingle(badOp)
        }

        var badHdrCrc = valid
        badHdrCrc[8] ^= 0x01
        do {
            _ = try Wwp2Codec.decodeSingle(badHdrCrc)
            Issue.record("Expected headerCrcMismatch")
        } catch Wwp2Error.headerCrcMismatch {
            // expected
        }

        var badPayload = valid
        badPayload[Wwp2Constants.headerSize] ^= 0x01
        do {
            _ = try Wwp2Codec.decodeSingle(badPayload)
            Issue.record("Expected payloadCrcMismatch")
        } catch Wwp2Error.payloadCrcMismatch {
            // expected
        }
    }

    @Test("Rejects oversized and truncated frames")
    func rejectsOversizedAndTruncatedFrames() throws {
        #expect(throws: Wwp2Error.payloadTooLarge(actual: 65, limit: 64)) {
            _ = try Wwp2Codec.encode(
                Wwp2Frame(opcode: .videoFrame, seq: 1, payload: Data(count: 65)),
                maxPayloadBytes: 64
            )
        }

        let encoded = try Wwp2Codec.encode(
            Wwp2Frame(opcode: .videoFrame, seq: 1, payload: Data(count: 100)),
            maxPayloadBytes: 1024
        )
        #expect(throws: Wwp2Error.payloadTooLarge(actual: 100, limit: 64)) {
            _ = try Wwp2Codec.decodeSingle(encoded, maxPayloadBytes: 64)
        }

        #expect(throws: Wwp2Error.truncatedHeader(actual: 10)) {
            _ = try Wwp2Codec.decodeSingle(encoded.prefix(10))
        }

        #expect(throws: Wwp2Error.truncatedPayload(expected: 100, actual: 10)) {
            _ = try Wwp2Codec.decodeSingle(encoded.prefix(Wwp2Constants.headerSize + 10))
        }

        // Verify non-zero startIndex Data slice does not trap or misread payload length
        var padded = Data([0xAA, 0xBB, 0xCC, 0xDD])
        padded.append(encoded.prefix(Wwp2Constants.headerSize + 10))
        let slice = padded[4...]
        #expect(slice.startIndex == 4)
        #expect(throws: Wwp2Error.truncatedPayload(expected: 100, actual: 10)) {
            _ = try Wwp2Codec.decodeSingle(slice)
        }
    }

    @Test("Unix Domain Socket 0o600 permissions & LOCAL_PEERCRED UID/PID verification")
    func unixSocket0600AndPeerCredVerification() throws {
        let sockPath = NSTemporaryDirectory() + "wwp2-test-\(getpid())-\(UUID().uuidString.prefix(8)).sock"
        defer { _ = Darwin.unlink(sockPath) }

        let serverFd = try Wwp2UnixSocket.bindAndListen(path: sockPath)
        defer { Darwin.close(serverFd) }

        let attrs = try FileManager.default.attributesOfItem(atPath: sockPath)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        #expect(perms == 0o600)

        let clientFd = try Wwp2UnixSocket.connectVerified(
            path: sockPath,
            expectedUid: getuid(),
            expectedPid: getpid()
        )
        defer { Darwin.close(clientFd) }

        let acceptedFd = Darwin.accept(serverFd, nil, nil)
        #expect(acceptedFd >= 0)
        defer { Darwin.close(acceptedFd) }

        let creds = try Wwp2UnixSocket.verifyPeer(
            fd: acceptedFd,
            expectedUid: getuid(),
            expectedPid: getpid()
        )
        #expect(creds.uid == getuid())
        #expect(creds.pid == getpid())

        #expect(throws: Wwp2Error.peerUidMismatch(expected: getuid() &+ 1, actual: getuid())) {
            _ = try Wwp2UnixSocket.verifyPeer(fd: acceptedFd, expectedUid: getuid() &+ 1)
        }

        let sent = Wwp2Frame(opcode: .trayTrigger, seq: 99, payload: Data("{\"action\":\"capture\"}".utf8))
        try Wwp2UnixSocket.writeFrame(fd: clientFd, frame: sent)
        var decoder = Wwp2StreamDecoder()
        let received = try Wwp2UnixSocket.readFrame(fd: acceptedFd, decoder: &decoder)
        #expect(received == sent)
    }
}
