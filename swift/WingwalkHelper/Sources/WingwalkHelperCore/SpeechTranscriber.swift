import Foundation
import Speech

/// Single phrase-level speech transcription segment compatible with Rust `VoiceSegment`.
public struct SpeechSegment: Codable, Sendable, Equatable {
    public let startMs: UInt64
    public let endMs: UInt64
    public let text: String
    public let confidence: Float?
    public let isFinal: Bool

    public init(
        startMs: UInt64,
        endMs: UInt64,
        text: String,
        confidence: Float?,
        isFinal: Bool = true
    ) {
        self.startMs = startMs
        self.endMs = endMs
        self.text = text
        self.confidence = confidence
        self.isFinal = isFinal
    }
}

/// Top-level JSON payload emitted by `wingwalk-helper stt` and parsed by Rust `voice::parse_stt_output`.
public struct SpeechTranscriptionPayload: Codable, Sendable, Equatable {
    public let text: String
    public let segments: [SpeechSegment]
    public let warning: String?
    public let onDevice: Bool

    public init(text: String, segments: [SpeechSegment], warning: String?, onDevice: Bool = true) {
        self.text = text
        self.segments = segments
        self.warning = warning
        self.onDevice = onDevice
    }
}

/// Input word token used for pure, deterministic phrase-grouping tests.
public struct SpeechWordToken: Sendable, Equatable {
    public let text: String
    public let timestampSec: Double
    public let durationSec: Double
    public let confidence: Float

    public init(text: String, timestampSec: Double, durationSec: Double, confidence: Float) {
        self.text = text
        self.timestampSec = timestampSec
        self.durationSec = durationSec
        self.confidence = confidence
    }
}

/// Fail-closed policy enforcing strictly on-device macOS Speech Recognition (zero cloud fallback).
public struct SpeechTranscriptionPolicy: Sendable, Equatable {
    /// Always `true` in Wingwalk: never transmit user audio to Apple cloud speech servers.
    public let requireOnDevice: Bool
    public let pauseGapMs: UInt64
    public let maxWordsPerSegment: Int
    public let timeoutSeconds: TimeInterval

    public init(
        requireOnDevice: Bool = true,
        pauseGapMs: UInt64 = 650,
        maxWordsPerSegment: Int = 14,
        timeoutSeconds: TimeInterval = 18.0
    ) {
        self.requireOnDevice = requireOnDevice
        self.pauseGapMs = pauseGapMs
        self.maxWordsPerSegment = max(1, maxWordsPerSegment)
        self.timeoutSeconds = max(1.0, timeoutSeconds)
    }
}

/// Fail-closed errors returned when on-device speech recognition cannot safely execute.
public enum SpeechTranscriberError: Error, Sendable, Equatable, CustomStringConvertible {
    case cloudFallbackDisallowed
    case onDeviceUnsupported(locale: String)
    case permissionDenied
    case recognizerUnavailable(locale: String)
    case audioFileMissing(String)
    case timedOut
    case recognitionFailed(String)

    public var description: String {
        switch self {
        case .cloudFallbackDisallowed:
            return "on-device speech recognition is mandatory; cloud fallback is disabled"
        case .onDeviceUnsupported(let locale):
            return "on-device SFSpeechRecognizer model is not installed for locale '\(locale)' (cloud fallback disabled)"
        case .permissionDenied:
            return "macOS Speech Recognition permission not granted (System Settings -> Privacy & Security -> Speech Recognition)"
        case .recognizerUnavailable(let locale):
            return "SFSpeechRecognizer unavailable for locale '\(locale)'"
        case .audioFileMissing(let path):
            return "audio file missing: \(path)"
        case .timedOut:
            return "macOS on-device speech recognition timed out"
        case .recognitionFailed(let msg):
            return msg
        }
    }
}

/// On-device macOS `SFSpeechRecognizer` wrapper absorbing the legacy runtime-JIT Swift from `src/voice.rs`.
public enum SpeechTranscriber {
    /// Creates a dedicated serial background `OperationQueue` for `SFSpeechRecognizer` callbacks
    /// so synchronous CLI waits (`DispatchGroup.wait` on the main thread) never deadlock on `OperationQueue.main`.
    public static func makeBackgroundRecognitionQueue() -> OperationQueue {
        let q = OperationQueue()
        q.name = "io.wingwalk.speech-recognition"
        q.maxConcurrentOperationCount = 1
        q.qualityOfService = .userInitiated
        return q
    }

    /// Assigns a dedicated serial background queue to `recognizer.queue` (never `OperationQueue.main`).
    @discardableResult
    public static func configureBackgroundQueue(for recognizer: SFSpeechRecognizer) -> OperationQueue {
        let q = makeBackgroundRecognitionQueue()
        recognizer.queue = q
        return q
    }

    /// Pure fail-closed check verifying on-device recognition is both required by policy and supported.
    public static func validateOnDeviceCapability(
        supportsOnDevice: Bool,
        localeId: String,
        policy: SpeechTranscriptionPolicy = SpeechTranscriptionPolicy()
    ) -> Result<Void, SpeechTranscriberError> {
        guard policy.requireOnDevice else {
            return .failure(.cloudFallbackDisallowed)
        }
        guard supportsOnDevice else {
            return .failure(.onDeviceUnsupported(locale: localeId))
        }
        return .success(())
    }

    /// Groups word-level tokens into phrase-level `SpeechSegment`s split by pauses or word-count caps.
    public static func groupWordTokens(
        _ tokens: [SpeechWordToken],
        policy: SpeechTranscriptionPolicy = SpeechTranscriptionPolicy()
    ) -> [SpeechSegment] {
        var out: [SpeechSegment] = []
        var curWords: [String] = []
        var curStartMs: UInt64 = 0
        var curEndMs: UInt64 = 0
        var curConfSum: Float = 0
        var curConfCount: Int = 0

        for tok in tokens {
            let cleaned = tok.text.trimmingCharacters(in: .whitespacesAndNewlines)
            if cleaned.isEmpty { continue }
            guard tok.timestampSec.isFinite else { continue }
            let durSec = tok.durationSec.isFinite ? max(0.0, tok.durationSec) : 0.0
            let sMs = UInt64(min(Double(UInt64.max / 2), max(0.0, tok.timestampSec * 1000.0)).rounded())
            let eMs = UInt64(min(Double(UInt64.max / 2), max(0.0, (tok.timestampSec + durSec) * 1000.0)).rounded())

            let (gapLimit, gapOverflow) = curEndMs.addingReportingOverflow(policy.pauseGapMs)
            if curWords.isEmpty {
                curStartMs = sMs
            } else if (!gapOverflow && sMs > gapLimit) || curWords.count >= policy.maxWordsPerSegment {
                let avgConf: Float? = curConfCount > 0 ? (curConfSum / Float(curConfCount)) : nil
                out.append(SpeechSegment(
                    startMs: curStartMs,
                    endMs: max(curEndMs, curStartMs),
                    text: curWords.joined(separator: " "),
                    confidence: avgConf,
                    isFinal: true
                ))
                curWords.removeAll(keepingCapacity: true)
                curStartMs = sMs
                curConfSum = 0
                curConfCount = 0
            }

            curWords.append(cleaned)
            curEndMs = max(eMs, sMs)
            if tok.confidence > 0 {
                curConfSum += tok.confidence
                curConfCount += 1
            }
        }

        if !curWords.isEmpty {
            let avgConf: Float? = curConfCount > 0 ? (curConfSum / Float(curConfCount)) : nil
            out.append(SpeechSegment(
                startMs: curStartMs,
                endMs: max(curEndMs, curStartMs),
                text: curWords.joined(separator: " "),
                confidence: avgConf,
                isFinal: true
            ))
        }

        return out
    }

    /// Configures a `SFSpeechURLRecognitionRequest` with fail-closed on-device settings.
    public static func makeOnDeviceRequest(
        url: URL,
        supportsOnDevice: Bool,
        localeId: String,
        policy: SpeechTranscriptionPolicy = SpeechTranscriptionPolicy()
    ) -> Result<SFSpeechURLRecognitionRequest, SpeechTranscriberError> {
        switch validateOnDeviceCapability(
            supportsOnDevice: supportsOnDevice,
            localeId: localeId,
            policy: policy
        ) {
        case .failure(let err):
            return .failure(err)
        case .success:
            let req = SFSpeechURLRecognitionRequest(url: url)
            req.requiresOnDeviceRecognition = true
            req.shouldReportPartialResults = false
            req.addsPunctuation = true
            return .success(req)
        }
    }

    /// Transcribes `wavURL` strictly on-device. Never falls back to cloud recognition.
    public static func transcribeFile(
        wavURL: URL,
        localeId: String = "en-US",
        policy: SpeechTranscriptionPolicy = SpeechTranscriptionPolicy()
    ) -> SpeechTranscriptionPayload {
        guard FileManager.default.fileExists(atPath: wavURL.path) else {
            return SpeechTranscriptionPayload(
                text: "",
                segments: [],
                warning: SpeechTranscriberError.audioFileMissing(wavURL.path).description,
                onDevice: true
            )
        }

        let authBox = AuthStatusBox()
        let authGroup = DispatchGroup()
        authGroup.enter()
        let initialAuth = SFSpeechRecognizer.authorizationStatus()
        if initialAuth == .notDetermined {
            SFSpeechRecognizer.requestAuthorization { st in
                authBox.set(st)
                authGroup.leave()
            }
            _ = authGroup.wait(timeout: .now() + 12)
        } else {
            authBox.set(initialAuth)
            authGroup.leave()
        }

        guard authBox.get() == .authorized else {
            return SpeechTranscriptionPayload(
                text: "",
                segments: [],
                warning: SpeechTranscriberError.permissionDenied.description,
                onDevice: true
            )
        }

        guard let recognizer = SFSpeechRecognizer(locale: Locale(identifier: localeId))
                ?? SFSpeechRecognizer()
        else {
            return SpeechTranscriptionPayload(
                text: "",
                segments: [],
                warning: SpeechTranscriberError.recognizerUnavailable(locale: localeId).description,
                onDevice: true
            )
        }
        // CRITICAL: SFSpeechRecognizer.queue defaults to OperationQueue.main; without a dedicated
        // background OperationQueue, doneGroup.wait() on the CLI main thread deadlocks until timeout.
        let bgQueue = configureBackgroundQueue(for: recognizer)
        _ = bgQueue
        guard recognizer.isAvailable else {
            return SpeechTranscriptionPayload(
                text: "",
                segments: [],
                warning: SpeechTranscriberError.recognizerUnavailable(locale: localeId).description,
                onDevice: true
            )
        }

        let req: SFSpeechURLRecognitionRequest
        switch makeOnDeviceRequest(
            url: wavURL,
            supportsOnDevice: recognizer.supportsOnDeviceRecognition,
            localeId: localeId,
            policy: policy
        ) {
        case .success(let built):
            req = built
        case .failure(let err):
            return SpeechTranscriptionPayload(
                text: "",
                segments: [],
                warning: err.description,
                onDevice: true
            )
        }

        let resultBox = RecognitionBox()
        let doneGroup = DispatchGroup()
        doneGroup.enter()
        let task = recognizer.recognitionTask(with: req) { res, err in
            if let r = res, r.isFinal {
                let words = r.bestTranscription.segments.map { seg in
                    SpeechWordToken(
                        text: seg.substring,
                        timestampSec: seg.timestamp,
                        durationSec: seg.duration,
                        confidence: seg.confidence
                    )
                }
                if resultBox.finish(text: r.bestTranscription.formattedString, words: words, error: nil) {
                    doneGroup.leave()
                }
            } else if let e = err {
                if resultBox.finish(text: "", words: [], error: e.localizedDescription) {
                    doneGroup.leave()
                }
            }
        }

        if doneGroup.wait(timeout: .now() + policy.timeoutSeconds) == .timedOut {
            task.cancel()
            return SpeechTranscriptionPayload(
                text: "",
                segments: [],
                warning: SpeechTranscriberError.timedOut.description,
                onDevice: true
            )
        }

        let snap = resultBox.snapshot()
        if let errMsg = snap.error {
            return SpeechTranscriptionPayload(
                text: "",
                segments: [],
                warning: errMsg,
                onDevice: true
            )
        }

        let grouped = groupWordTokens(snap.words, policy: policy)
        return SpeechTranscriptionPayload(
            text: snap.text,
            segments: grouped,
            warning: nil,
            onDevice: true
        )
    }
}

private final class AuthStatusBox: @unchecked Sendable {
    private let lock = NSLock()
    private var status: SFSpeechRecognizerAuthorizationStatus = .notDetermined

    func set(_ value: SFSpeechRecognizerAuthorizationStatus) {
        lock.lock()
        status = value
        lock.unlock()
    }

    func get() -> SFSpeechRecognizerAuthorizationStatus {
        lock.lock()
        defer { lock.unlock() }
        return status
    }
}

private final class RecognitionBox: @unchecked Sendable {
    private let lock = NSLock()
    private var completed = false
    private var text = ""
    private var words: [SpeechWordToken] = []
    private var error: String?

    func finish(text: String, words: [SpeechWordToken], error: String?) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if completed { return false }
        completed = true
        self.text = text
        self.words = words
        self.error = error
        return true
    }

    func snapshot() -> (text: String, words: [SpeechWordToken], error: String?) {
        lock.lock()
        defer { lock.unlock() }
        return (text, words, error)
    }
}
