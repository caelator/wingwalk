import Foundation
import Speech
import Testing
@testable import WingwalkHelperCore

@Suite("On-Device Speech Transcriber Policy")
struct SpeechTranscriberTests {
    @Test("Fail-closed when on-device model unsupported (zero cloud fallback)")
    func failClosedWhenOnDeviceUnsupported() {
        let result = SpeechTranscriber.validateOnDeviceCapability(
            supportsOnDevice: false,
            localeId: "en-US"
        )
        switch result {
        case .success:
            Issue.record("Expected fail-closed rejection when on-device recognition is unsupported")
        case .failure(let err):
            #expect(err == .onDeviceUnsupported(locale: "en-US"))
        }

        let reqResult = SpeechTranscriber.makeOnDeviceRequest(
            url: URL(fileURLWithPath: "/tmp/nonexistent.wav"),
            supportsOnDevice: false,
            localeId: "en-US"
        )
        switch reqResult {
        case .success:
            Issue.record("Expected fail-closed rejection when on-device recognition is unsupported")
        case .failure(let err):
            #expect(err == .onDeviceUnsupported(locale: "en-US"))
        }
    }

    @Test("Fail-closed when policy attempts cloud fallback")
    func failClosedWhenPolicyAttemptsCloudFallback() {
        let badPolicy = SpeechTranscriptionPolicy(requireOnDevice: false)
        let result = SpeechTranscriber.validateOnDeviceCapability(
            supportsOnDevice: true,
            localeId: "en-US",
            policy: badPolicy
        )
        switch result {
        case .success:
            Issue.record("Expected fail-closed rejection when cloud fallback is requested")
        case .failure(let err):
            #expect(err == .cloudFallbackDisallowed)
        }
    }

    @Test("On-device request sets requiresOnDeviceRecognition=true")
    func onDeviceRequestForcesRequiresOnDeviceRecognition() throws {
        let req = try SpeechTranscriber.makeOnDeviceRequest(
            url: URL(fileURLWithPath: "/tmp/sample.wav"),
            supportsOnDevice: true,
            localeId: "en-US"
        ).get()
        #expect(req.requiresOnDeviceRecognition == true)
        #expect(req.shouldReportPartialResults == false)
        #expect(req.addsPunctuation == true)
    }

    @Test("Groups word tokens across pause gaps and encodes Rust-compatible JSON")
    func groupWordTokensSplitsOnPauseAndEncodesRustCompatibleJson() throws {
        let tokens = [
            SpeechWordToken(text: "Click", timestampSec: 0.10, durationSec: 0.20, confidence: 0.90),
            SpeechWordToken(text: "save", timestampSec: 0.35, durationSec: 0.25, confidence: 0.80),
            SpeechWordToken(text: "nothing", timestampSec: 1.60, durationSec: 0.30, confidence: 0.95),
            SpeechWordToken(text: "happens", timestampSec: 1.95, durationSec: 0.35, confidence: 0.85),
        ]
        let segments = SpeechTranscriber.groupWordTokens(tokens)
        #expect(segments.count == 2)
        #expect(segments[0].text == "Click save")
        #expect(segments[0].startMs == 100)
        #expect(segments[0].endMs == 600)
        #expect(abs((segments[0].confidence ?? 0) - 0.85) < 0.001)

        #expect(segments[1].text == "nothing happens")
        #expect(segments[1].startMs == 1600)
        #expect(segments[1].endMs == 2300)

        let payload = SpeechTranscriptionPayload(
            text: "Click save. Nothing happens.",
            segments: segments,
            warning: nil,
            onDevice: true
        )
        let data = try JSONEncoder().encode(payload)
        let decoded = try JSONDecoder().decode(SpeechTranscriptionPayload.self, from: data)
        #expect(decoded == payload)
    }

    @Test("Missing audio file returns structured warning without cloud fallback")
    func missingAudioFileReturnsStructuredWarningWithoutCloudFallback() {
        let payload = SpeechTranscriber.transcribeFile(
            wavURL: URL(fileURLWithPath: "/tmp/wingwalk-missing-\(UUID().uuidString).wav"),
            localeId: "en-US"
        )
        #expect(payload.text.isEmpty)
        #expect(payload.segments.isEmpty)
        #expect(payload.onDevice == true)
        #expect(payload.warning != nil)
    }

    @Test("Background recognition queue is serial, non-main, and never deadlocks synchronous wait")
    func backgroundRecognitionQueueIsNonMainAndNonDeadlocking() {
        let q = SpeechTranscriber.makeBackgroundRecognitionQueue()
        #expect(q !== OperationQueue.main)
        #expect(q.maxConcurrentOperationCount == 1)

        if let recognizer = SFSpeechRecognizer(locale: Locale(identifier: "en-US")) {
            let assigned = SpeechTranscriber.configureBackgroundQueue(for: recognizer)
            #expect(recognizer.queue === assigned)
            #expect(recognizer.queue !== OperationQueue.main)
            let group = DispatchGroup()
            group.enter()
            final class Flag: @unchecked Sendable { var ran = false }
            let flag = Flag()
            recognizer.queue.addOperation {
                flag.ran = true
                group.leave()
            }
            let waitRes = group.wait(timeout: .now() + 2.0)
            #expect(waitRes == .success)
            #expect(flag.ran == true)
        }
    }
}
