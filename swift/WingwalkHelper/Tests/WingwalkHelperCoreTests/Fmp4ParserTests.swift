import CoreMedia
import Foundation
import Testing
@testable import WingwalkHelperCore

@Suite("Bounded ISO BMFF fMP4 Parser")
struct Fmp4ParserTests {
    private func makeBox(_ type: String, payload: Data) -> Data {
        var out = Data()
        let total = UInt32(8 + payload.count).bigEndian
        withUnsafeBytes(of: total) { out.append(contentsOf: $0) }
        out.append(contentsOf: type.utf8.prefix(4))
        out.append(payload)
        return out
    }

    private func appendU32BE(_ out: inout Data, _ val: UInt32) {
        var be = val.bigEndian
        withUnsafeBytes(of: &be) { out.append(contentsOf: $0) }
    }

    private func appendU64BE(_ out: inout Data, _ val: UInt64) {
        var be = val.bigEndian
        withUnsafeBytes(of: &be) { out.append(contentsOf: $0) }
    }

    private func makeTrack(trackID: UInt32 = 1) -> ParsedVideoTrack {
        ParsedVideoTrack(
            trackID: trackID,
            timescale: 90_000,
            width: 1280,
            height: 720,
            codecType: kCMVideoCodecType_H264,
            configAtomKey: "avcC",
            configData: Data([0x01, 0x64, 0x00, 0x1F]),
            defaultSampleDuration: 3000,
            defaultSampleSize: 1024
        )
    }

    private func makeMoof(trackID: UInt32, trunPayloads: [Data]) -> Data {
        var tfhdPayload = Data()
        appendU32BE(&tfhdPayload, 0x0000_0000)
        appendU32BE(&tfhdPayload, trackID)
        let tfhd = makeBox("tfhd", payload: tfhdPayload)

        var tfdtPayload = Data()
        appendU32BE(&tfdtPayload, 0x0100_0000)
        appendU64BE(&tfdtPayload, 90_000)
        let tfdt = makeBox("tfdt", payload: tfdtPayload)

        var trafPayload = Data()
        trafPayload.append(tfhd)
        trafPayload.append(tfdt)
        for tp in trunPayloads {
            trafPayload.append(makeBox("trun", payload: tp))
        }
        let traf = makeBox("traf", payload: trafPayload)
        return makeBox("moof", payload: traf)
    }

    @Test("Valid moof and trun parses cleanly")
    func validMoofAndTrunParsesCleanly() throws {
        var trun = Data()
        appendU32BE(&trun, 0x0000_0301)
        appendU32BE(&trun, 2)
        appendU32BE(&trun, 128)
        appendU32BE(&trun, 3000)
        appendU32BE(&trun, 4096)
        appendU32BE(&trun, 3000)
        appendU32BE(&trun, 2048)

        let moof = makeMoof(trackID: 1, trunPayloads: [trun])
        let parsed = try Fmp4Parser.parseMoofForTrack(
            moof,
            moofStart: 0,
            moofPayloadStart: 8,
            moofEnd: moof.count,
            track: makeTrack(trackID: 1)
        )
        #expect(parsed.baseDecodeTime == 90_000)
        #expect(parsed.dataOffset == 128)
        #expect(parsed.samples.count == 2)
        #expect(parsed.samples[0].size == 4096)
        #expect(parsed.samples[1].size == 2048)
    }

    @Test("Malicious trun count=0xFFFFFFFF with flags=0 rejected immediately (no OOM)")
    func maliciousTrunMaxUInt32WithZeroFlagsRejectedImmediately() {
        var maliciousTrun = Data()
        appendU32BE(&maliciousTrun, 0x0000_0000)
        appendU32BE(&maliciousTrun, 0xFFFF_FFFF)

        let moof = makeMoof(trackID: 1, trunPayloads: [maliciousTrun])
        #expect(throws: Fmp4ParseError.sampleCountExceedsLimit(0xFFFF_FFFF)) {
            _ = try Fmp4Parser.parseMoofForTrack(
                moof,
                moofStart: 0,
                moofPayloadStart: 8,
                moofEnd: moof.count,
                track: makeTrack(trackID: 1)
            )
        }
    }

    @Test("Cumulative multi-trun exceeding 65,536 cap is rejected")
    func cumulativeMultiTrunExceedingCapIsRejected() {
        var trun1 = Data()
        appendU32BE(&trun1, 0x0000_0000)
        appendU32BE(&trun1, 40_000)

        var trun2 = Data()
        appendU32BE(&trun2, 0x0000_0000)
        appendU32BE(&trun2, 30_000)

        let moof = makeMoof(trackID: 1, trunPayloads: [trun1, trun2])
        #expect(throws: Fmp4ParseError.cumulativeSamplesExceedLimit(70_000)) {
            _ = try Fmp4Parser.parseMoofForTrack(
                moof,
                moofStart: 0,
                moofPayloadStart: 8,
                moofEnd: moof.count,
                track: makeTrack(trackID: 1)
            )
        }
    }

    @Test("Truncated trun sample payload bytes rejected")
    func truncatedTrunSampleBytesRejected() {
        var trun = Data()
        appendU32BE(&trun, 0x0000_0200)
        appendU32BE(&trun, 10)
        appendU32BE(&trun, 100)
        appendU32BE(&trun, 200)

        let moof = makeMoof(trackID: 1, trunPayloads: [trun])
        #expect(throws: Fmp4ParseError.trunSampleBytesOutOfBounds(count: 10, bytesPerSample: 4, remaining: 8)) {
            _ = try Fmp4Parser.parseMoofForTrack(
                moof,
                moofStart: 0,
                moofPayloadStart: 8,
                moofEnd: moof.count,
                track: makeTrack(trackID: 1)
            )
        }
    }

    @Test("peekTopLevelBox handles size32==0, size32==1, and oversized rejection")
    func peekTopLevelBoxHandlesSize0AndSize1AndOversized() throws {
        var size0 = Data()
        appendU32BE(&size0, 0)
        size0.append(contentsOf: "mdat".utf8)
        size0.append(Data([1, 2, 3, 4]))

        #expect(try Fmp4Parser.peekTopLevelBox(size0, offset: 0, streamFinished: false) == nil)
        let span0 = try Fmp4Parser.peekTopLevelBox(size0, offset: 0, streamFinished: true)
        #expect(span0 == BoxSpan(type: "mdat", start: 0, headerSize: 8, totalSize: 12))

        var size1 = Data()
        appendU32BE(&size1, 1)
        size1.append(contentsOf: "mdat".utf8)
        appendU64BE(&size1, 20)
        size1.append(Data([9, 8, 7, 6]))
        let span1 = try Fmp4Parser.peekTopLevelBox(size1, offset: 0, streamFinished: false)
        #expect(span1 == BoxSpan(type: "mdat", start: 0, headerSize: 16, totalSize: 20))

        var huge = Data()
        appendU32BE(&huge, 1)
        huge.append(contentsOf: "mdat".utf8)
        appendU64BE(&huge, UInt64(Fmp4Limits.maxTopLevelBoxBytes + 1))
        do {
            _ = try Fmp4Parser.peekTopLevelBox(huge, offset: 0, streamFinished: false)
            Issue.record("Expected boxTooLarge")
        } catch Fmp4ParseError.boxTooLarge {
            // expected
        }
    }

    @Test("Preserves dataOffsetOverride on second trun run")
    func preservesDataOffsetOverrideAcrossMultipleTruns() throws {
        var trun1 = Data()
        appendU32BE(&trun1, 0x0000_0201) // data_offset + sample_size
        appendU32BE(&trun1, 1)
        appendU32BE(&trun1, 100)
        appendU32BE(&trun1, 512)

        var trun2 = Data()
        appendU32BE(&trun2, 0x0000_0201)
        appendU32BE(&trun2, 2)
        appendU32BE(&trun2, 900)
        appendU32BE(&trun2, 256)
        appendU32BE(&trun2, 128)

        let moof = makeMoof(trackID: 1, trunPayloads: [trun1, trun2])
        let parsed = try Fmp4Parser.parseMoofForTrack(
            moof,
            moofStart: 0,
            moofPayloadStart: 8,
            moofEnd: moof.count,
            track: makeTrack(trackID: 1)
        )
        #expect(parsed.dataOffset == 100)
        #expect(parsed.samples.count == 3)
        #expect(parsed.samples[0].dataOffsetOverride == 100)
        #expect(parsed.samples[1].dataOffsetOverride == 900)
        #expect(parsed.samples[2].dataOffsetOverride == nil)
    }
}
