import CoreMedia
import Foundation

/// Safety bounds for ISO BMFF (`fMP4`) parsing to prevent OOM and CPU exhaustion from hostile streams.
public enum Fmp4Limits {
    /// Strict maximum samples permitted per `trun` box and cumulatively per `moof` box.
    public static let maxTrunSamples: Int = 65_536
    /// Maximum top-level ISO BMFF box size accepted from a live stream (64 MiB).
    public static let maxTopLevelBoxBytes: Int = 64 * 1024 * 1024
}

/// Errors returned when parsing malformed or malicious ISO BMFF boxes.
public enum Fmp4ParseError: Error, Equatable, Sendable {
    case invalidBoxSize
    case boxTooLarge(Int)
    case truncatedTrun
    case sampleCountExceedsLimit(UInt32)
    case cumulativeSamplesExceedLimit(Int)
    case trunSampleBytesOutOfBounds(count: Int, bytesPerSample: Int, remaining: Int)
}

/// Parsed byte span of an ISO BMFF box within a parent `Data` buffer.
public struct BoxSpan: Sendable, Equatable {
    public let type: String
    public let start: Int
    public let headerSize: Int
    public let totalSize: Int

    public var payloadStart: Int { start + headerSize }
    public var end: Int { start + totalSize }

    public init(type: String, start: Int, headerSize: Int, totalSize: Int) {
        self.type = type
        self.start = start
        self.headerSize = headerSize
        self.totalSize = totalSize
    }
}

/// Video track metadata parsed from a `moov` initialization segment.
public struct ParsedVideoTrack: Sendable, Equatable {
    public var trackID: UInt32
    public var timescale: UInt32
    public var width: UInt16
    public var height: UInt16
    public var codecType: CMVideoCodecType
    public var configAtomKey: String
    public var configData: Data
    public var defaultSampleDuration: UInt32
    public var defaultSampleSize: UInt32

    public init(
        trackID: UInt32 = 0,
        timescale: UInt32 = 1000,
        width: UInt16 = 0,
        height: UInt16 = 0,
        codecType: CMVideoCodecType = kCMVideoCodecType_H264,
        configAtomKey: String = "avcC",
        configData: Data = Data(),
        defaultSampleDuration: UInt32 = 0,
        defaultSampleSize: UInt32 = 0
    ) {
        self.trackID = trackID
        self.timescale = timescale
        self.width = width
        self.height = height
        self.codecType = codecType
        self.configAtomKey = configAtomKey
        self.configData = configData
        self.defaultSampleDuration = defaultSampleDuration
        self.defaultSampleSize = defaultSampleSize
    }
}

/// Single media sample entry parsed from a `moof`/`trun` box.
public struct FragmentSample: Sendable, Equatable {
    public let duration: UInt32
    public let size: UInt32
    public let ctsOffset: Int64
    public let isSync: Bool
    /// Explicit `trun` `data_offset` (relative to `moof` start) for the first sample of a `trun` run.
    public let dataOffsetOverride: Int?

    public init(
        duration: UInt32,
        size: UInt32,
        ctsOffset: Int64,
        isSync: Bool,
        dataOffsetOverride: Int? = nil
    ) {
        self.duration = duration
        self.size = size
        self.ctsOffset = ctsOffset
        self.isSync = isSync
        self.dataOffsetOverride = dataOffsetOverride
    }
}

/// Parsed `moof` fragment metadata paired with the next `mdat` box.
public struct ParsedMoof: Sendable, Equatable {
    public let moofSize: Int
    public var bytesSinceMoofStart: Int
    public let baseDecodeTime: UInt64
    public let dataOffset: Int?
    public let samples: [FragmentSample]

    public init(
        moofSize: Int,
        bytesSinceMoofStart: Int,
        baseDecodeTime: UInt64,
        dataOffset: Int?,
        samples: [FragmentSample]
    ) {
        self.moofSize = moofSize
        self.bytesSinceMoofStart = bytesSinceMoofStart
        self.baseDecodeTime = baseDecodeTime
        self.dataOffset = dataOffset
        self.samples = samples
    }
}

/// Bounded ISO BMFF (`fMP4`) parser for `moov`, `moof`, and `trun` boxes.
public enum Fmp4Parser {
    public static func readU16BE(_ data: Data, _ offset: Int) -> UInt16 {
        let i = data.startIndex + offset
        return (UInt16(data[i]) << 8) | UInt16(data[i + 1])
    }

    public static func readU32BE(_ data: Data, _ offset: Int) -> UInt32 {
        let i = data.startIndex + offset
        return (UInt32(data[i]) << 24)
            | (UInt32(data[i + 1]) << 16)
            | (UInt32(data[i + 2]) << 8)
            | UInt32(data[i + 3])
    }

    public static func readI32BE(_ data: Data, _ offset: Int) -> Int32 {
        Int32(bitPattern: readU32BE(data, offset))
    }

    public static func readU64BE(_ data: Data, _ offset: Int) -> UInt64 {
        (UInt64(readU32BE(data, offset)) << 32) | UInt64(readU32BE(data, offset + 4))
    }

    public static func boxTypeString(_ data: Data, _ offset: Int) -> String {
        let i = data.startIndex + offset
        let bytes = [data[i], data[i + 1], data[i + 2], data[i + 3]]
        return String(bytes: bytes, encoding: .isoLatin1) ?? "????"
    }

    /// Inspects the next top-level box header starting at `offset`.
    /// Returns `nil` when more bytes are needed; throws if the box header is malformed or oversized.
    public static func peekTopLevelBox(
        _ data: Data,
        offset: Int,
        streamFinished: Bool,
        maxBoxBytes: Int = Fmp4Limits.maxTopLevelBoxBytes
    ) throws -> BoxSpan? {
        let available = data.count - offset
        guard available >= 8 else { return nil }

        let size32 = readU32BE(data, offset)
        let typ = boxTypeString(data, offset + 4)
        let headerSize: Int
        let totalSize: Int

        if size32 == 1 {
            guard available >= 16 else { return nil }
            let size64 = readU64BE(data, offset + 8)
            guard size64 >= 16 else { throw Fmp4ParseError.invalidBoxSize }
            guard size64 <= UInt64(maxBoxBytes) else {
                throw Fmp4ParseError.boxTooLarge(Int(min(size64, UInt64(Int.max))))
            }
            headerSize = 16
            totalSize = Int(size64)
        } else if size32 == 0 {
            guard streamFinished else { return nil }
            guard available <= maxBoxBytes else { throw Fmp4ParseError.boxTooLarge(available) }
            headerSize = 8
            totalSize = available
        } else {
            guard size32 >= 8 else { throw Fmp4ParseError.invalidBoxSize }
            guard Int(size32) <= maxBoxBytes else { throw Fmp4ParseError.boxTooLarge(Int(size32)) }
            headerSize = 8
            totalSize = Int(size32)
        }

        guard available >= totalSize else { return nil }
        return BoxSpan(type: typ, start: offset, headerSize: headerSize, totalSize: totalSize)
    }

    /// Iterates child boxes within `start..<end`.
    public static func iterBoxes(_ data: Data, start: Int, end: Int) -> [BoxSpan] {
        var out: [BoxSpan] = []
        var pos = start
        let clampedEnd = min(end, data.count)
        while pos + 8 <= clampedEnd {
            let size32 = readU32BE(data, pos)
            let typ = boxTypeString(data, pos + 4)
            var headerSize = 8
            var boxSize = Int(size32)
            if size32 == 1 {
                guard pos + 16 <= clampedEnd else { break }
                let size64 = readU64BE(data, pos + 8)
                if size64 < 16 || size64 > UInt64(clampedEnd - pos) { break }
                headerSize = 16
                boxSize = Int(size64)
            } else if size32 == 0 {
                boxSize = clampedEnd - pos
            }
            if boxSize < headerSize || pos + boxSize > clampedEnd { break }
            out.append(BoxSpan(type: typ, start: pos, headerSize: headerSize, totalSize: boxSize))
            pos += boxSize
        }
        return out
    }

    /// Parses the primary H.264/HEVC video track descriptor from a `moov` box.
    public static func parseMoovVideoTrack(_ moov: Data, payloadStart: Int, end: Int) -> ParsedVideoTrack? {
        var trexDefaults: [UInt32: (dur: UInt32, size: UInt32)] = [:]
        var foundTrack: ParsedVideoTrack?

        for child in iterBoxes(moov, start: payloadStart, end: end) {
            if child.type == "mvex" {
                for mvexChild in iterBoxes(moov, start: child.payloadStart, end: child.end)
                    where mvexChild.type == "trex"
                {
                    if mvexChild.end - mvexChild.payloadStart >= 24 {
                        let tid = readU32BE(moov, mvexChild.payloadStart + 4)
                        let dur = readU32BE(moov, mvexChild.payloadStart + 12)
                        let sz = readU32BE(moov, mvexChild.payloadStart + 16)
                        trexDefaults[tid] = (dur, sz)
                    }
                }
            } else if child.type == "trak" {
                var trackID: UInt32 = 0
                var timescale: UInt32 = 0
                var isVideo = false
                var width: UInt16 = 0
                var height: UInt16 = 0
                var codecType: CMVideoCodecType = kCMVideoCodecType_H264
                var configAtomKey = ""
                var configData = Data()

                for tChild in iterBoxes(moov, start: child.payloadStart, end: child.end) {
                    if tChild.type == "tkhd" {
                        let p = tChild.payloadStart
                        if tChild.end - p >= 24 {
                            let ver = moov[moov.startIndex + p]
                            let idOff = p + (ver == 1 ? 20 : 12)
                            if idOff + 4 <= tChild.end {
                                trackID = readU32BE(moov, idOff)
                            }
                        }
                    } else if tChild.type == "mdia" {
                        for mChild in iterBoxes(moov, start: tChild.payloadStart, end: tChild.end) {
                            if mChild.type == "mdhd" {
                                let p = mChild.payloadStart
                                if mChild.end - p >= 20 {
                                    let ver = moov[moov.startIndex + p]
                                    let tsOff = p + (ver == 1 ? 20 : 12)
                                    if tsOff + 4 <= mChild.end {
                                        timescale = readU32BE(moov, tsOff)
                                    }
                                }
                            } else if mChild.type == "hdlr" {
                                let p = mChild.payloadStart
                                if p + 12 <= mChild.end {
                                    let handler = boxTypeString(moov, p + 8)
                                    if handler == "vide" {
                                        isVideo = true
                                    }
                                }
                            } else if mChild.type == "minf" {
                                for minfChild in iterBoxes(moov, start: mChild.payloadStart, end: mChild.end)
                                    where minfChild.type == "stbl"
                                {
                                    for sChild in iterBoxes(moov, start: minfChild.payloadStart, end: minfChild.end)
                                        where sChild.type == "stsd"
                                    {
                                        let sp = sChild.payloadStart
                                        if sp + 8 <= sChild.end {
                                            for entry in iterBoxes(moov, start: sp + 8, end: sChild.end) {
                                                if entry.type == "avc1" || entry.type == "avc3" || entry.type == "hvc1" || entry.type == "hev1" {
                                                    // Use `entry.payloadStart` (handles both 8-byte standard and 16-byte extended-size boxes).
                                                    let ep = entry.payloadStart
                                                    if ep + 78 <= entry.end {
                                                        width = readU16BE(moov, ep + 24)
                                                        height = readU16BE(moov, ep + 26)
                                                        let isHevc = (entry.type == "hvc1" || entry.type == "hev1")
                                                        let wantAtom = isHevc ? "hvcC" : "avcC"
                                                        codecType = isHevc ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264
                                                        for sub in iterBoxes(moov, start: ep + 78, end: entry.end)
                                                            where sub.type == wantAtom
                                                        {
                                                            configAtomKey = wantAtom
                                                            let sIdx = moov.startIndex + sub.payloadStart
                                                            let eIdx = moov.startIndex + sub.end
                                                            configData = Data(moov[sIdx..<eIdx])
                                                            break
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if isVideo && trackID != 0 && timescale > 0 && width > 0 && height > 0 && !configData.isEmpty {
                    foundTrack = ParsedVideoTrack(
                        trackID: trackID,
                        timescale: timescale,
                        width: width,
                        height: height,
                        codecType: codecType,
                        configAtomKey: configAtomKey,
                        configData: configData
                    )
                }
            }
        }

        if var vt = foundTrack {
            if let d = trexDefaults[vt.trackID] {
                vt.defaultSampleDuration = d.dur
                vt.defaultSampleSize = d.size
            }
            return vt
        }
        return nil
    }

    /// Parses a `moof` box for `track`, strictly enforcing `maxSamples` and byte-bounds invariants.
    public static func parseMoofForTrack(
        _ buf: Data,
        moofStart: Int,
        moofPayloadStart: Int,
        moofEnd: Int,
        track: ParsedVideoTrack,
        maxSamples: Int = Fmp4Limits.maxTrunSamples
    ) throws -> ParsedMoof {
        var bestDecodeTime: UInt64 = 0
        var firstDataOffset: Int?
        var samples: [FragmentSample] = []

        for child in iterBoxes(buf, start: moofPayloadStart, end: moofEnd) where child.type == "traf" {
            var trackID: UInt32 = 0
            var defDur = track.defaultSampleDuration
            var defSize = track.defaultSampleSize
            var defFlags: UInt32 = 0
            var baseDecodeTime: UInt64 = 0
            var trunSpans: [BoxSpan] = []

            for tChild in iterBoxes(buf, start: child.payloadStart, end: child.end) {
                switch tChild.type {
                case "tfhd":
                    let p = tChild.payloadStart
                    if p + 8 <= tChild.end {
                        let flags = readU32BE(buf, p) & 0x00FF_FFFF
                        trackID = readU32BE(buf, p + 4)
                        var cur = p + 8
                        if (flags & 0x000001) != 0 { cur += 8 }
                        if (flags & 0x000002) != 0 { cur += 4 }
                        if (flags & 0x000008) != 0 && cur + 4 <= tChild.end {
                            defDur = readU32BE(buf, cur)
                            cur += 4
                        }
                        if (flags & 0x000010) != 0 && cur + 4 <= tChild.end {
                            defSize = readU32BE(buf, cur)
                            cur += 4
                        }
                        if (flags & 0x000020) != 0 && cur + 4 <= tChild.end {
                            defFlags = readU32BE(buf, cur)
                        }
                    }
                case "tfdt":
                    let p = tChild.payloadStart
                    if p + 4 <= tChild.end {
                        let ver = buf[buf.startIndex + p]
                        if ver == 1 && p + 12 <= tChild.end {
                            baseDecodeTime = readU64BE(buf, p + 4)
                        } else if p + 8 <= tChild.end {
                            baseDecodeTime = UInt64(readU32BE(buf, p + 4))
                        }
                    }
                case "trun":
                    trunSpans.append(tChild)
                default:
                    break
                }
            }

            guard trackID == track.trackID else { continue }
            bestDecodeTime = baseDecodeTime

            for trun in trunSpans {
                let p = trun.payloadStart
                guard p + 8 <= trun.end else {
                    throw Fmp4ParseError.truncatedTrun
                }
                let ver = buf[buf.startIndex + p]
                let flags = readU32BE(buf, p) & 0x00FF_FFFF
                let rawCount = readU32BE(buf, p + 4)
                var cur = p + 8

                var trunDataOffset: Int?
                if (flags & 0x000001) != 0 {
                    guard cur + 4 <= trun.end else { throw Fmp4ParseError.truncatedTrun }
                    let off = Int(readI32BE(buf, cur))
                    trunDataOffset = off
                    if firstDataOffset == nil {
                        firstDataOffset = off
                    }
                    cur += 4
                }
                var firstSampleFlags: UInt32?
                if (flags & 0x000004) != 0 {
                    guard cur + 4 <= trun.end else { throw Fmp4ParseError.truncatedTrun }
                    firstSampleFlags = readU32BE(buf, cur)
                    cur += 4
                }

                guard rawCount <= UInt32(maxSamples) else {
                    throw Fmp4ParseError.sampleCountExceedsLimit(rawCount)
                }
                let count = Int(rawCount)
                let newTotal = samples.count + count
                guard newTotal <= maxSamples else {
                    throw Fmp4ParseError.cumulativeSamplesExceedLimit(newTotal)
                }

                let perSampleWords =
                    (((flags & 0x000100) != 0) ? 1 : 0) +
                    (((flags & 0x000200) != 0) ? 1 : 0) +
                    (((flags & 0x000400) != 0) ? 1 : 0) +
                    (((flags & 0x000800) != 0) ? 1 : 0)
                let bytesPerSample = perSampleWords * 4
                let remaining = trun.end - cur
                if bytesPerSample > 0 && count > remaining / bytesPerSample {
                    throw Fmp4ParseError.trunSampleBytesOutOfBounds(
                        count: count,
                        bytesPerSample: bytesPerSample,
                        remaining: remaining
                    )
                }

                samples.reserveCapacity(newTotal)
                for idx in 0..<count {
                    var dur = defDur
                    var sz = defSize
                    var sFlags = (idx == 0 ? (firstSampleFlags ?? defFlags) : defFlags)
                    var cts: Int64 = 0

                    if (flags & 0x000100) != 0 {
                        dur = readU32BE(buf, cur)
                        cur += 4
                    }
                    if (flags & 0x000200) != 0 {
                        sz = readU32BE(buf, cur)
                        cur += 4
                    }
                    if (flags & 0x000400) != 0 {
                        sFlags = readU32BE(buf, cur)
                        cur += 4
                    }
                    if (flags & 0x000800) != 0 {
                        if ver == 1 {
                            cts = Int64(readI32BE(buf, cur))
                        } else {
                            cts = Int64(readU32BE(buf, cur))
                        }
                        cur += 4
                    }
                    let nonSync = ((sFlags >> 16) & 0x01) != 0
                    samples.append(FragmentSample(
                        duration: dur,
                        size: sz,
                        ctsOffset: cts,
                        isSync: !nonSync,
                        dataOffsetOverride: idx == 0 ? trunDataOffset : nil
                    ))
                }
            }
            break
        }

        let moofSize = moofEnd - moofStart
        return ParsedMoof(
            moofSize: moofSize,
            bytesSinceMoofStart: moofSize,
            baseDecodeTime: bestDecodeTime,
            dataOffset: firstDataOffset,
            samples: samples
        )
    }
}
