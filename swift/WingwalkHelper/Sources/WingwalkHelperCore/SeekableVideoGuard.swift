import Foundation

/// Errors raised when preflighting or fetching seekable video-mirror media under `BrowserNavigationPolicy`.
public enum SeekableVideoGuardError: Error, LocalizedError, Equatable, Sendable {
    case invalidURL(String)
    case blocked(reason: String)
    case timedOut(seconds: TimeInterval)
    case tooManyRedirects(limit: Int)
    case httpError(statusCode: Int)
    case transportError(String)
    case unsupportedPlaylist
    case invalidRange(String)
    case cancelled

    public var errorDescription: String? {
        switch self {
        case .invalidURL(let msg):
            return "invalid media URL: \(msg)"
        case .blocked(let reason):
            return reason
        case .timedOut(let seconds):
            return String(format: "seekable media request timed out after %.1fs", seconds)
        case .tooManyRedirects(let limit):
            return "exceeded maximum redirect limit (\(limit))"
        case .httpError(let statusCode):
            return "unexpected HTTP status \(statusCode)"
        case .transportError(let msg):
            return "media transport error: \(msg)"
        case .unsupportedPlaylist:
            return "manifest/playlist responses (HLS/DASH) are disallowed for seekable video-mirror"
        case .invalidRange(let msg):
            return "invalid HTTP byte range: \(msg)"
        case .cancelled:
            return "media request cancelled"
        }
    }

    /// True when the failure represents an SSRF/policy/redirect/manifest security rejection.
    public var isSecurityFailure: Bool {
        switch self {
        case .blocked, .tooManyRedirects, .unsupportedPlaylist:
            return true
        case .invalidURL, .timedOut, .httpError, .transportError, .invalidRange, .cancelled:
            return false
        }
    }
}

/// Maps `http`/`https` media URLs to custom schemes so `AVURLAsset` routes every fetch through
/// `AVAssetResourceLoaderDelegate` instead of issuing unguarded direct network requests.
public enum SeekableVideoURLRewriter {
    public static let httpScheme = "wwmirror-http"
    public static let httpsScheme = "wwmirror-https"

    public static func toCustomSchemeURL(_ url: URL) throws -> URL {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let rawScheme = components.scheme?.lowercased()
        else {
            throw SeekableVideoGuardError.invalidURL("missing scheme")
        }
        guard components.user == nil, components.password == nil else {
            throw SeekableVideoGuardError.blocked(reason: "credentials in URL authority are disallowed")
        }
        guard let host = components.host, !host.isEmpty else {
            throw SeekableVideoGuardError.invalidURL("missing host")
        }
        switch rawScheme {
        case "http":
            components.scheme = httpScheme
        case "https":
            components.scheme = httpsScheme
        default:
            throw SeekableVideoGuardError.blocked(reason: "disallowed scheme '\(rawScheme)'")
        }
        guard let rewritten = components.url else {
            throw SeekableVideoGuardError.invalidURL("failed to build custom-scheme URL")
        }
        return rewritten
    }

    /// Restores `http`/`https` strictly from `wwmirror-http`/`wwmirror-https`. Any other scheme returns `nil`.
    public static func toOriginalURL(_ url: URL) -> URL? {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let rawScheme = components.scheme?.lowercased()
        else {
            return nil
        }
        switch rawScheme {
        case httpScheme:
            components.scheme = "http"
        case httpsScheme:
            components.scheme = "https"
        default:
            return nil
        }
        return components.url
    }
}

/// Parsed HTTP `Content-Range: bytes <start>-<end>/<total|*>` header.
public struct HTTPContentRange: Equatable, Sendable {
    public let start: Int64
    public let end: Int64
    public let totalLength: Int64?

    public init(start: Int64, end: Int64, totalLength: Int64?) {
        self.start = start
        self.end = end
        self.totalLength = totalLength
    }

    public static func parse(_ headerValue: String?) -> HTTPContentRange? {
        guard let raw = headerValue?.trimmingCharacters(in: .whitespacesAndNewlines),
              raw.count > 6,
              raw.lowercased().hasPrefix("bytes ")
        else {
            return nil
        }
        let spec = raw.dropFirst(6).trimmingCharacters(in: .whitespacesAndNewlines)
        let slashParts = spec.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard slashParts.count == 2 else { return nil }
        let rangePart = slashParts[0].trimmingCharacters(in: .whitespacesAndNewlines)
        let totalPart = slashParts[1].trimmingCharacters(in: .whitespacesAndNewlines)
        let dashParts = rangePart.split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false)
        guard dashParts.count == 2,
              let start = Int64(dashParts[0]),
              let end = Int64(dashParts[1]),
              start >= 0,
              end >= start
        else {
            return nil
        }
        let totalLength: Int64?
        if totalPart == "*" {
            totalLength = nil
        } else if let parsed = Int64(totalPart), parsed > end {
            totalLength = parsed
        } else {
            return nil
        }
        return HTTPContentRange(start: start, end: end, totalLength: totalLength)
    }
}

/// Metadata delivered to `AVAssetResourceLoadingContentInformationRequest` (or unit tests).
public struct SeekableMediaResponseMetadata: Equatable, Sendable {
    public let statusCode: Int
    public let finalURL: URL
    public let contentType: String?
    public let contentLength: Int64?
    public let isByteRangeAccessSupported: Bool
    public let contentRangeStart: Int64

    public init(
        statusCode: Int,
        finalURL: URL,
        contentType: String?,
        contentLength: Int64?,
        isByteRangeAccessSupported: Bool,
        contentRangeStart: Int64
    ) {
        self.statusCode = statusCode
        self.finalURL = finalURL
        self.contentType = contentType
        self.contentLength = contentLength
        self.isByteRangeAccessSupported = isByteRangeAccessSupported
        self.contentRangeStart = contentRangeStart
    }
}

/// Enforces `BrowserNavigationPolicy` and a strict redirect-hop ceiling on every HTTP redirect.
public final class RedirectGuardDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    public static let defaultMaxRedirects = 5

    public let policy: BrowserNavigationPolicy
    public let maxRedirects: Int

    private let lock = NSLock()
    private var redirectCount = 0
    private var blockedError: SeekableVideoGuardError?
    private var finalURL: URL

    public init(
        initialURL: URL,
        policy: BrowserNavigationPolicy,
        maxRedirects: Int = RedirectGuardDelegate.defaultMaxRedirects
    ) {
        self.finalURL = initialURL
        self.policy = policy
        self.maxRedirects = max(0, maxRedirects)
    }

    public static func isPlaylistContentType(_ contentType: String?) -> Bool {
        guard let contentType else { return false }
        let base = contentType
            .split(separator: ";", maxSplits: 1)[0]
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        switch base {
        case "application/vnd.apple.mpegurl",
             "application/x-mpegurl",
             "audio/mpegurl",
             "audio/x-mpegurl",
             "application/dash+xml",
             "video/vnd.mpeg.dash.mpd":
            return true
        default:
            return false
        }
    }

    public static func looksLikePlaylistBody(_ prefixData: Data) -> Bool {
        let head = prefixData.prefix(64)
        guard let text = String(bytes: head, encoding: .utf8) else {
            return false
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("#EXTM3U") {
            return true
        }
        let lower = trimmed.lowercased()
        return lower.hasPrefix("<mpd") || (lower.hasPrefix("<?xml") && lower.contains("<mpd"))
    }

    public static func makeHardenedEphemeralConfiguration(
        requestTimeout: TimeInterval,
        resourceTimeout: TimeInterval
    ) -> URLSessionConfiguration {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.urlCache = nil
        cfg.httpCookieStorage = nil
        cfg.httpShouldSetCookies = false
        cfg.urlCredentialStorage = nil
        cfg.timeoutIntervalForRequest = requestTimeout
        cfg.timeoutIntervalForResource = resourceTimeout
        return cfg
    }

    public static func preserveRangeHeader(from original: URLRequest?, onto redirected: URLRequest) -> URLRequest {
        var req = redirected
        req.cachePolicy = .reloadIgnoringLocalCacheData
        if req.value(forHTTPHeaderField: "Range") == nil,
           let range = original?.value(forHTTPHeaderField: "Range")
        {
            req.setValue(range, forHTTPHeaderField: "Range")
        }
        return req
    }

    public func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        guard let nextUrl = request.url else {
            recordError(.invalidURL("redirect missing Location URL"))
            task.cancel()
            completionHandler(nil)
            return
        }
        if case .block(let reason) = policy.evaluate(nextUrl, isMainFrame: true) {
            recordError(.blocked(reason: "blocked redirect to \(nextUrl.absoluteString): \(reason)"))
            task.cancel()
            completionHandler(nil)
            return
        }
        lock.lock()
        redirectCount += 1
        let count = redirectCount
        if count > maxRedirects {
            if blockedError == nil {
                blockedError = .tooManyRedirects(limit: maxRedirects)
            }
            lock.unlock()
            task.cancel()
            completionHandler(nil)
            return
        }
        finalURL = nextUrl
        lock.unlock()

        completionHandler(Self.preserveRangeHeader(from: task.originalRequest, onto: request))
    }

    public func snapshot() -> (url: URL, redirects: Int, error: SeekableVideoGuardError?) {
        lock.lock()
        defer { lock.unlock() }
        return (finalURL, redirectCount, blockedError)
    }

    private func recordError(_ error: SeekableVideoGuardError) {
        lock.lock()
        if blockedError == nil {
            blockedError = error
        }
        lock.unlock()
    }
}

private final class PreflightCompletionBox: @unchecked Sendable {
    private let lock = NSLock()
    private var response: URLResponse?
    private var error: Error?

    func store(response: URLResponse?, error: Error?) {
        lock.lock()
        self.response = response
        self.error = error
        lock.unlock()
    }

    func snapshot() -> (response: URLResponse?, error: Error?) {
        lock.lock()
        defer { lock.unlock() }
        return (response, error)
    }
}

private func classifySeekableTransportError(
    _ error: Error,
    timeoutSeconds: TimeInterval
) -> SeekableVideoGuardError {
    if (error as? URLError)?.code == .timedOut {
        return .timedOut(seconds: timeoutSeconds)
    }
    let nsError = error as NSError
    if nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorTimedOut {
        return .timedOut(seconds: timeoutSeconds)
    }
    return .transportError(error.localizedDescription)
}

/// Fail-closed HEAD preflight with `BrowserNavigationPolicy`, redirect cap, status check, and timeout enforcement.
/// Note: callers MUST still fetch media bytes through `SeekableMediaFetcher` so GET/range redirects are guarded too.
public func preflightSeekableRedirects(
    url: URL,
    policy: BrowserNavigationPolicy,
    timeoutSeconds: TimeInterval = 8.0,
    maxRedirects: Int = RedirectGuardDelegate.defaultMaxRedirects
) -> Result<URL, SeekableVideoGuardError> {
    if case .block(let reason) = policy.evaluate(url, isMainFrame: true) {
        return .failure(.blocked(reason: reason))
    }
    let boundedTimeout = max(0.05, timeoutSeconds)
    let delegate = RedirectGuardDelegate(initialURL: url, policy: policy, maxRedirects: maxRedirects)
    let cfg = RedirectGuardDelegate.makeHardenedEphemeralConfiguration(
        requestTimeout: boundedTimeout,
        resourceTimeout: boundedTimeout
    )
    let session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
    defer { session.invalidateAndCancel() }

    var req = URLRequest(url: url)
    req.httpMethod = "HEAD"
    req.cachePolicy = .reloadIgnoringLocalCacheData
    req.setValue("WingwalkVideoMirror/2.0", forHTTPHeaderField: "User-Agent")

    let sem = DispatchSemaphore(value: 0)
    let completionBox = PreflightCompletionBox()
    let task = session.dataTask(with: req) { _, response, error in
        completionBox.store(response: response, error: error)
        sem.signal()
    }
    task.resume()
    let waitResult = sem.wait(timeout: .now() + boundedTimeout)
    if waitResult == .timedOut {
        task.cancel()
        if let guardErr = delegate.snapshot().error {
            return .failure(guardErr)
        }
        return .failure(.timedOut(seconds: boundedTimeout))
    }

    let snap = delegate.snapshot()
    if let guardErr = snap.error {
        return .failure(guardErr)
    }

    let completed = completionBox.snapshot()
    if let transportErr = completed.error {
        return .failure(classifySeekableTransportError(transportErr, timeoutSeconds: boundedTimeout))
    }

    guard let httpResp = completed.response as? HTTPURLResponse else {
        return .failure(.transportError("non-HTTP response to preflight HEAD"))
    }
    guard (200...299).contains(httpResp.statusCode) else {
        return .failure(.httpError(statusCode: httpResp.statusCode))
    }
    if RedirectGuardDelegate.isPlaylistContentType(httpResp.value(forHTTPHeaderField: "Content-Type")) {
        return .failure(.unsupportedPlaylist)
    }

    let resolvedURL = httpResp.url ?? snap.url
    if case .block(let reason) = policy.evaluate(resolvedURL, isMainFrame: true) {
        return .failure(.blocked(reason: reason))
    }
    if case .block(let reason) = policy.evaluate(snap.url, isMainFrame: true) {
        return .failure(.blocked(reason: reason))
    }
    return .success(resolvedURL)
}

/// Cancellation token returned by `SeekableMediaFetcher.startRequest`.
public final class SeekableMediaRequestHandle: @unchecked Sendable {
    private let onCancel: @Sendable () -> Void
    private let lock = NSLock()
    private var cancelled = false

    init(onCancel: @escaping @Sendable () -> Void) {
        self.onCancel = onCancel
    }

    public func cancel() {
        lock.lock()
        if cancelled {
            lock.unlock()
            return
        }
        cancelled = true
        lock.unlock()
        onCancel()
    }
}

/// Guarded ephemeral `URLSession` client for seekable `GET`/byte-range requests.
/// Enforces `BrowserNavigationPolicy` and redirect hop limits on the initial request and EVERY redirect.
public final class SeekableMediaFetcher: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    public let policy: BrowserNavigationPolicy
    public let maxRedirects: Int
    private let onSecurityFailure: (@Sendable (SeekableVideoGuardError) -> Void)?

    private final class TaskState {
        let requestedOffset: Int64
        let requestedLength: Int64?
        let onMetadata: @Sendable (SeekableMediaResponseMetadata) -> Void
        let onData: @Sendable (Data) -> Void
        let onComplete: @Sendable (Result<Void, SeekableVideoGuardError>) -> Void

        var redirectCount = 0
        var finalURL: URL
        var guardError: SeekableVideoGuardError?
        var serverOffset: Int64 = 0
        var bytesSeenFromServer: Int64 = 0
        var bytesDelivered: Int64 = 0
        var checkedPrefix = false
        var prefixBuffer = Data()
        var finished = false
        var metadataDelivered = false
        var task: URLSessionDataTask?

        init(
            initialURL: URL,
            requestedOffset: Int64,
            requestedLength: Int64?,
            onMetadata: @escaping @Sendable (SeekableMediaResponseMetadata) -> Void,
            onData: @escaping @Sendable (Data) -> Void,
            onComplete: @escaping @Sendable (Result<Void, SeekableVideoGuardError>) -> Void
        ) {
            self.finalURL = initialURL
            self.requestedOffset = requestedOffset
            self.requestedLength = requestedLength
            self.onMetadata = onMetadata
            self.onData = onData
            self.onComplete = onComplete
        }
    }

    private let lock = NSLock()
    private let requestTimeout: TimeInterval
    private var states: [Int: TaskState] = [:]
    private var poisonedError: SeekableVideoGuardError?
    private var invalidated = false
    private let delegateQueue: OperationQueue
    private var session: URLSession!

    public init(
        policy: BrowserNavigationPolicy,
        maxRedirects: Int = RedirectGuardDelegate.defaultMaxRedirects,
        requestTimeout: TimeInterval = 15.0,
        onSecurityFailure: (@Sendable (SeekableVideoGuardError) -> Void)? = nil
    ) {
        self.policy = policy
        self.maxRedirects = max(0, maxRedirects)
        let boundedTimeout = max(0.05, requestTimeout)
        self.requestTimeout = boundedTimeout
        self.onSecurityFailure = onSecurityFailure
        let queue = OperationQueue()
        queue.name = "io.wingwalk.seekable-media-fetcher"
        queue.maxConcurrentOperationCount = 1
        self.delegateQueue = queue
        super.init()
        let cfg = RedirectGuardDelegate.makeHardenedEphemeralConfiguration(
            requestTimeout: boundedTimeout,
            resourceTimeout: 0
        )
        self.session = URLSession(configuration: cfg, delegate: self, delegateQueue: queue)
    }

    public var securityFailure: SeekableVideoGuardError? {
        lock.lock()
        defer { lock.unlock() }
        return poisonedError
    }

    public func startRequest(
        url: URL,
        requestedOffset: Int64 = 0,
        requestedLength: Int64? = nil,
        onMetadata: @escaping @Sendable (SeekableMediaResponseMetadata) -> Void = { _ in },
        onData: @escaping @Sendable (Data) -> Void,
        onComplete: @escaping @Sendable (Result<Void, SeekableVideoGuardError>) -> Void
    ) -> SeekableMediaRequestHandle {
        guard requestedOffset >= 0 else {
            onComplete(.failure(.invalidRange("negative start offset \(requestedOffset)")))
            return SeekableMediaRequestHandle {}
        }
        if let len = requestedLength, len < 0 {
            onComplete(.failure(.invalidRange("negative length \(len)")))
            return SeekableMediaRequestHandle {}
        }
        if let len = requestedLength, len == 0 {
            onComplete(.success(()))
            return SeekableMediaRequestHandle {}
        }
        if case .block(let reason) = policy.evaluate(url, isMainFrame: true) {
            let err = SeekableVideoGuardError.blocked(reason: reason)
            recordSecurityPoison(err)
            onComplete(.failure(err))
            return SeekableMediaRequestHandle {}
        }

        lock.lock()
        if let poisoned = poisonedError {
            lock.unlock()
            onComplete(.failure(poisoned))
            return SeekableMediaRequestHandle {}
        }
        if invalidated {
            lock.unlock()
            onComplete(.failure(.cancelled))
            return SeekableMediaRequestHandle {}
        }

        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.cachePolicy = .reloadIgnoringLocalCacheData
        req.setValue("WingwalkVideoMirror/2.0", forHTTPHeaderField: "User-Agent")
        if let len = requestedLength {
            let (endOffset, overflow) = requestedOffset.addingReportingOverflow(len - 1)
            if overflow || endOffset < requestedOffset {
                lock.unlock()
                onComplete(.failure(.invalidRange("byte range overflow")))
                return SeekableMediaRequestHandle {}
            }
            req.setValue("bytes=\(requestedOffset)-\(endOffset)", forHTTPHeaderField: "Range")
        } else if requestedOffset > 0 {
            req.setValue("bytes=\(requestedOffset)-", forHTTPHeaderField: "Range")
        }

        let task = session.dataTask(with: req)
        let state = TaskState(
            initialURL: url,
            requestedOffset: requestedOffset,
            requestedLength: requestedLength,
            onMetadata: onMetadata,
            onData: onData,
            onComplete: onComplete
        )
        state.task = task
        let taskID = task.taskIdentifier
        states[taskID] = state
        lock.unlock()

        task.resume()
        return SeekableMediaRequestHandle { [weak self] in
            self?.cancelTask(id: taskID)
        }
    }

    public func invalidateAndCancel() {
        lock.lock()
        invalidated = true
        let active = Array(states.values)
        states.removeAll()
        lock.unlock()

        for state in active {
            state.task?.cancel()
            finishState(state, result: .failure(.cancelled))
        }
        session.invalidateAndCancel()
    }

    private func cancelTask(id: Int) {
        lock.lock()
        guard let state = states.removeValue(forKey: id) else {
            lock.unlock()
            return
        }
        state.finished = true
        let task = state.task
        lock.unlock()
        task?.cancel()
    }

    private func recordSecurityPoison(_ error: SeekableVideoGuardError) {
        var shouldNotify = false
        var activeToCancel: [TaskState] = []
        lock.lock()
        if poisonedError == nil {
            poisonedError = error
            shouldNotify = true
            activeToCancel = Array(states.values)
            states.removeAll()
        }
        lock.unlock()

        for state in activeToCancel {
            state.task?.cancel()
            finishState(state, result: .failure(error))
        }
        if shouldNotify {
            onSecurityFailure?(error)
        }
    }

    private func finishState(_ state: TaskState, result: Result<Void, SeekableVideoGuardError>) {
        lock.lock()
        if state.finished {
            lock.unlock()
            return
        }
        state.finished = true
        if let task = state.task {
            states.removeValue(forKey: task.taskIdentifier)
        }
        lock.unlock()
        state.onComplete(result)
    }

    public func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        lock.lock()
        guard let state = states[task.taskIdentifier], !state.finished else {
            lock.unlock()
            completionHandler(nil)
            return
        }
        lock.unlock()

        guard let nextUrl = request.url else {
            let err = SeekableVideoGuardError.invalidURL("redirect missing Location URL")
            lock.lock()
            if state.guardError == nil { state.guardError = err }
            lock.unlock()
            task.cancel()
            completionHandler(nil)
            return
        }

        if case .block(let reason) = policy.evaluate(nextUrl, isMainFrame: true) {
            let err = SeekableVideoGuardError.blocked(
                reason: "blocked redirect to \(nextUrl.absoluteString): \(reason)"
            )
            lock.lock()
            if state.guardError == nil { state.guardError = err }
            lock.unlock()
            recordSecurityPoison(err)
            task.cancel()
            completionHandler(nil)
            return
        }

        lock.lock()
        state.redirectCount += 1
        let exceeded = state.redirectCount > maxRedirects
        if exceeded {
            let err = SeekableVideoGuardError.tooManyRedirects(limit: maxRedirects)
            if state.guardError == nil { state.guardError = err }
            lock.unlock()
            recordSecurityPoison(err)
            task.cancel()
            completionHandler(nil)
            return
        }
        state.finalURL = nextUrl
        lock.unlock()

        completionHandler(RedirectGuardDelegate.preserveRangeHeader(from: task.originalRequest, onto: request))
    }

    public func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void
    ) {
        lock.lock()
        guard let state = states[dataTask.taskIdentifier], !state.finished else {
            lock.unlock()
            completionHandler(.cancel)
            return
        }
        let existingGuardErr = state.guardError
        let fallbackURL = state.finalURL
        lock.unlock()

        if let existingGuardErr {
            finishState(state, result: .failure(existingGuardErr))
            completionHandler(.cancel)
            return
        }
        guard let httpResp = response as? HTTPURLResponse else {
            finishState(state, result: .failure(.transportError("non-HTTP response")))
            completionHandler(.cancel)
            return
        }

        let resolvedURL = httpResp.url ?? fallbackURL
        if case .block(let reason) = policy.evaluate(resolvedURL, isMainFrame: true) {
            let err = SeekableVideoGuardError.blocked(reason: reason)
            recordSecurityPoison(err)
            finishState(state, result: .failure(err))
            completionHandler(.cancel)
            return
        }

        guard (200...299).contains(httpResp.statusCode) else {
            finishState(state, result: .failure(.httpError(statusCode: httpResp.statusCode)))
            completionHandler(.cancel)
            return
        }

        let contentType = httpResp.value(forHTTPHeaderField: "Content-Type")
        if RedirectGuardDelegate.isPlaylistContentType(contentType) {
            let err = SeekableVideoGuardError.unsupportedPlaylist
            recordSecurityPoison(err)
            finishState(state, result: .failure(err))
            completionHandler(.cancel)
            return
        }

        let acceptRanges = httpResp.value(forHTTPHeaderField: "Accept-Ranges")?.lowercased() ?? ""
        let parsedRange = HTTPContentRange.parse(httpResp.value(forHTTPHeaderField: "Content-Range"))
        let serverOffset: Int64
        let contentLength: Int64?
        let supportsRanges: Bool
        if httpResp.statusCode == 206 {
            guard let parsedRange else {
                finishState(state, result: .failure(.invalidRange("malformed Content-Range on HTTP 206")))
                completionHandler(.cancel)
                return
            }
            if parsedRange.start > state.requestedOffset {
                finishState(state, result: .failure(.invalidRange("server returned offset past requested start")))
                completionHandler(.cancel)
                return
            }
            serverOffset = parsedRange.start
            contentLength = parsedRange.totalLength
            supportsRanges = true
        } else {
            serverOffset = 0
            if let headerLen = httpResp.value(forHTTPHeaderField: "Content-Length"),
               let parsed = Int64(headerLen.trimmingCharacters(in: .whitespacesAndNewlines)),
               parsed >= 0
            {
                contentLength = parsed
            } else {
                contentLength = httpResp.expectedContentLength >= 0 ? httpResp.expectedContentLength : nil
            }
            supportsRanges = acceptRanges.contains("bytes")
        }

        lock.lock()
        state.finalURL = resolvedURL
        state.serverOffset = serverOffset
        state.checkedPrefix = serverOffset > 0
        state.metadataDelivered = true
        lock.unlock()

        let meta = SeekableMediaResponseMetadata(
            statusCode: httpResp.statusCode,
            finalURL: resolvedURL,
            contentType: contentType,
            contentLength: contentLength,
            isByteRangeAccessSupported: supportsRanges,
            contentRangeStart: serverOffset
        )
        state.onMetadata(meta)
        completionHandler(.allow)
    }

    public func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard !data.isEmpty else { return }
        lock.lock()
        guard let state = states[dataTask.taskIdentifier], !state.finished else {
            lock.unlock()
            return
        }
        let needPrefixCheck = !state.checkedPrefix
        if needPrefixCheck {
            let needed = max(0, 64 - state.prefixBuffer.count)
            state.prefixBuffer.append(data.prefix(needed))
            if state.prefixBuffer.count >= 64 || state.prefixBuffer.prefix(16).count >= 7 {
                let sample = state.prefixBuffer
                if RedirectGuardDelegate.looksLikePlaylistBody(sample) {
                    let err = SeekableVideoGuardError.unsupportedPlaylist
                    state.guardError = err
                    lock.unlock()
                    recordSecurityPoison(err)
                    dataTask.cancel()
                    finishState(state, result: .failure(err))
                    return
                }
                if state.prefixBuffer.count >= 64 {
                    state.checkedPrefix = true
                    state.prefixBuffer.removeAll(keepingCapacity: false)
                }
            }
        }

        let chunkStart = state.serverOffset + state.bytesSeenFromServer
        let chunkLen = Int64(data.count)
        let chunkEnd = chunkStart + chunkLen
        state.bytesSeenFromServer += chunkLen

        let sliceStartAbs = max(chunkStart, state.requestedOffset)
        let sliceEndAbs: Int64
        var fulfilledAllRequested = false
        if let reqLen = state.requestedLength {
            let remaining = reqLen - state.bytesDelivered
            if remaining <= 0 {
                fulfilledAllRequested = true
                sliceEndAbs = sliceStartAbs
            } else {
                let reqEndAbs = state.requestedOffset + reqLen
                sliceEndAbs = min(chunkEnd, reqEndAbs)
                if sliceEndAbs >= reqEndAbs {
                    fulfilledAllRequested = true
                }
            }
        } else {
            sliceEndAbs = chunkEnd
        }

        let payload: Data?
        if sliceEndAbs > sliceStartAbs {
            let localStart = Int(sliceStartAbs - chunkStart)
            let localEnd = Int(sliceEndAbs - chunkStart)
            let sIdx = data.startIndex + localStart
            let eIdx = data.startIndex + localEnd
            payload = Data(data[sIdx..<eIdx])
            state.bytesDelivered += Int64(localEnd - localStart)
        } else {
            payload = nil
        }
        lock.unlock()

        if let payload {
            state.onData(payload)
        }
        if fulfilledAllRequested {
            dataTask.cancel()
            finishState(state, result: .success(()))
        }
    }

    public func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        guard let state = states[task.taskIdentifier] else {
            lock.unlock()
            return
        }
        let guardErr = state.guardError
        let checkLeftoverPrefix = !state.checkedPrefix && !state.prefixBuffer.isEmpty
        let prefixSample = state.prefixBuffer
        lock.unlock()

        if let guardErr {
            finishState(state, result: .failure(guardErr))
            return
        }
        if checkLeftoverPrefix && RedirectGuardDelegate.looksLikePlaylistBody(prefixSample) {
            let err = SeekableVideoGuardError.unsupportedPlaylist
            recordSecurityPoison(err)
            finishState(state, result: .failure(err))
            return
        }
        if let error {
            finishState(
                state,
                result: .failure(classifySeekableTransportError(error, timeoutSeconds: requestTimeout))
            )
        } else {
            finishState(state, result: .success(()))
        }
    }
}
