import Darwin
import Foundation
import Testing
@testable import WingwalkHelperCore

/// Minimal single-process loopback HTTP/1.1 fixture server using BSD sockets on `127.0.0.1:0`.
private final class LoopbackHTTPServer: @unchecked Sendable {
    struct Request: Sendable {
        let method: String
        let path: String
        let headers: [String: String]
    }

    struct Response: Sendable {
        let status: Int
        let reason: String
        let headers: [String: String]
        let body: Data
        let delaySeconds: TimeInterval

        init(
            status: Int = 200,
            reason: String = "OK",
            headers: [String: String] = [:],
            body: Data = Data(),
            delaySeconds: TimeInterval = 0
        ) {
            self.status = status
            self.reason = reason
            self.headers = headers
            self.body = body
            self.delaySeconds = delaySeconds
        }
    }

    private let listenFd: Int32
    let port: Int
    private let handler: @Sendable (Request) -> Response
    private let lock = NSLock()
    private var stopped = false
    private var recordedRequests: [Request] = []

    init(handler: @escaping @Sendable (Request) -> Response) throws {
        self.handler = handler
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: "LoopbackHTTPServer", code: Int(errno))
        }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let bindRc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRc == 0 else {
            Darwin.close(fd)
            throw NSError(domain: "LoopbackHTTPServer", code: Int(errno))
        }
        guard Darwin.listen(fd, 16) == 0 else {
            Darwin.close(fd)
            throw NSError(domain: "LoopbackHTTPServer", code: Int(errno))
        }

        var bound = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRc = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &boundLen)
            }
        }
        guard nameRc == 0 else {
            Darwin.close(fd)
            throw NSError(domain: "LoopbackHTTPServer", code: Int(errno))
        }

        self.listenFd = fd
        self.port = Int(UInt16(bigEndian: bound.sin_port))
        startAcceptLoop()
    }

    var baseURL: URL {
        URL(string: "http://127.0.0.1:\(port)")!
    }

    func requests() -> [Request] {
        lock.lock()
        defer { lock.unlock() }
        return recordedRequests
    }

    func stop() {
        lock.lock()
        if stopped {
            lock.unlock()
            return
        }
        stopped = true
        lock.unlock()
        Darwin.shutdown(listenFd, SHUT_RDWR)
        Darwin.close(listenFd)
    }

    deinit {
        stop()
    }

    private func isStopped() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopped
    }

    private func startAcceptLoop() {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            while !self.isStopped() {
                var clientAddr = sockaddr_in()
                var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
                let clientFd = withUnsafeMutablePointer(to: &clientAddr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.accept(self.listenFd, $0, &clientLen)
                    }
                }
                if clientFd < 0 {
                    if self.isStopped() { break }
                    continue
                }
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    self?.handleClient(clientFd)
                }
            }
        }
    }

    private func handleClient(_ fd: Int32) {
        defer { Darwin.close(fd) }
        var buf = [UInt8](repeating: 0, count: 4096)
        var raw = Data()
        while raw.count < 16_384 {
            let n = Darwin.recv(fd, &buf, buf.count, 0)
            if n <= 0 { break }
            raw.append(contentsOf: buf[0..<n])
            if raw.range(of: Data("\r\n\r\n".utf8)) != nil { break }
        }
        guard let text = String(data: raw, encoding: .utf8),
              let headerEnd = text.range(of: "\r\n\r\n")
        else {
            return
        }
        let lines = text[..<headerEnd.lowerBound].split(separator: "\r\n", omittingEmptySubsequences: false)
        guard let reqLine = lines.first else { return }
        let parts = reqLine.split(separator: " ")
        guard parts.count >= 2 else { return }

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                headers[k] = v
            }
        }
        let req = Request(method: String(parts[0]), path: String(parts[1]), headers: headers)
        lock.lock()
        recordedRequests.append(req)
        lock.unlock()

        let resp = handler(req)
        if resp.delaySeconds > 0 {
            Thread.sleep(forTimeInterval: resp.delaySeconds)
        }

        var respHeaders = resp.headers
        if respHeaders["Content-Length"] == nil && respHeaders["content-length"] == nil {
            respHeaders["Content-Length"] = "\(resp.body.count)"
        }
        respHeaders["Connection"] = "close"

        var head = "HTTP/1.1 \(resp.status) \(resp.reason)\r\n"
        for (k, v) in respHeaders {
            head += "\(k): \(v)\r\n"
        }
        head += "\r\n"
        var wire = Data(head.utf8)
        if req.method != "HEAD" {
            wire.append(resp.body)
        }
        wire.withUnsafeBytes { rawPtr in
            guard let base = rawPtr.baseAddress else { return }
            var sent = 0
            while sent < wire.count {
                let rc = Darwin.send(fd, base.advanced(by: sent), wire.count - sent, 0)
                if rc <= 0 { break }
                sent += rc
            }
        }
    }
}

private final class FetchCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var meta: SeekableMediaResponseMetadata?
    private var data = Data()
    private var result: Result<Void, SeekableVideoGuardError>

    init(defaultTimeout: TimeInterval) {
        self.result = .failure(.timedOut(seconds: defaultTimeout))
    }

    func setMeta(_ m: SeekableMediaResponseMetadata) {
        lock.lock()
        meta = m
        lock.unlock()
    }

    func append(_ chunk: Data) {
        lock.lock()
        data.append(chunk)
        lock.unlock()
    }

    func setResult(_ r: Result<Void, SeekableVideoGuardError>) {
        lock.lock()
        result = r
        lock.unlock()
    }

    func snapshot() -> (meta: SeekableMediaResponseMetadata?, data: Data, result: Result<Void, SeekableVideoGuardError>) {
        lock.lock()
        defer { lock.unlock() }
        return (meta, data, result)
    }
}

private func fetchSynchronously(
    fetcher: SeekableMediaFetcher,
    url: URL,
    offset: Int64 = 0,
    length: Int64? = nil,
    timeout: TimeInterval = 5.0
) -> (meta: SeekableMediaResponseMetadata?, data: Data, result: Result<Void, SeekableVideoGuardError>) {
    let collector = FetchCollector(defaultTimeout: timeout)
    let sem = DispatchSemaphore(value: 0)

    _ = fetcher.startRequest(
        url: url,
        requestedOffset: offset,
        requestedLength: length,
        onMetadata: { meta in
            collector.setMeta(meta)
        },
        onData: { chunk in
            collector.append(chunk)
        },
        onComplete: { res in
            collector.setResult(res)
            sem.signal()
        }
    )

    _ = sem.wait(timeout: .now() + timeout)
    return collector.snapshot()
}

@Suite("Seekable Video Mirror Redirect SSRF Guard")
struct SeekableVideoGuardTests {
    @Test("HEAD timeout fails closed instead of returning initial URL")
    func headTimeoutFailsClosed() throws {
        let server = try LoopbackHTTPServer { _ in
            LoopbackHTTPServer.Response(
                status: 200,
                headers: ["Content-Type": "video/mp4", "Content-Length": "16"],
                delaySeconds: 1.2
            )
        }
        defer { server.stop() }

        let target = server.baseURL.appendingPathComponent("stalled.mp4")
        let policy = BrowserNavigationPolicy(allowLoopback: true, allowedLoopbackPorts: [server.port])
        let res = preflightSeekableRedirects(url: target, policy: policy, timeoutSeconds: 0.25)

        guard case .failure(let err) = res else {
            Issue.record("Expected timeout failure, got \(res)")
            return
        }
        #expect(err == .timedOut(seconds: 0.25))
    }

    @Test("HEAD transport error fails closed instead of returning initial URL")
    func headTransportErrorFailsClosed() throws {
        let server = try LoopbackHTTPServer { _ in
            LoopbackHTTPServer.Response(status: 200)
        }
        let port = server.port
        let closedURL = server.baseURL.appendingPathComponent("closed.mp4")
        server.stop()

        let policy = BrowserNavigationPolicy(allowLoopback: true, allowedLoopbackPorts: [port])
        let res = preflightSeekableRedirects(url: closedURL, policy: policy, timeoutSeconds: 2.0)
        guard case .failure(.transportError) = res else {
            Issue.record("Expected transportError failure, got \(res)")
            return
        }
    }

    @Test("HEAD 200 + GET 302 to 169.254.169.254 is blocked before following redirect")
    func head200Get302ToMetadataIsBlocked() throws {
        let server = try LoopbackHTTPServer { req in
            if req.method == "HEAD" {
                return LoopbackHTTPServer.Response(
                    status: 200,
                    headers: [
                        "Content-Type": "video/mp4",
                        "Content-Length": "12",
                        "Accept-Ranges": "bytes",
                    ]
                )
            }
            return LoopbackHTTPServer.Response(
                status: 302,
                reason: "Found",
                headers: ["Location": "http://169.254.169.254/latest/meta-data/"]
            )
        }
        defer { server.stop() }

        let target = server.baseURL.appendingPathComponent("bait.mp4")
        let policy = BrowserNavigationPolicy(allowLoopback: true, allowedLoopbackPorts: [server.port])

        let preflight = preflightSeekableRedirects(url: target, policy: policy, timeoutSeconds: 2.0)
        guard case .success(let resolved) = preflight else {
            Issue.record("Expected HEAD preflight to succeed, got \(preflight)")
            return
        }

        let securityBox = SecurityFailureBox()
        let fetcher = SeekableMediaFetcher(policy: policy, onSecurityFailure: { err in
            securityBox.record(err)
        })
        defer { fetcher.invalidateAndCancel() }

        let fetched = fetchSynchronously(fetcher: fetcher, url: resolved, offset: 0, length: 2)
        guard case .failure(let err) = fetched.result else {
            Issue.record("Expected blocked failure on GET 302 to metadata, got \(fetched.result)")
            return
        }
        if case .blocked(let reason) = err {
            #expect(reason.contains("169.254.169.254"))
        } else {
            Issue.record("Expected .blocked error, got \(err)")
        }
        #expect(fetched.data.isEmpty)
        #expect(fetcher.securityFailure?.isSecurityFailure == true)
        #expect(securityBox.value()?.isSecurityFailure == true)
        #expect(server.requests().contains(where: { $0.method == "HEAD" }))
        #expect(server.requests().contains(where: { $0.method == "GET" }))
    }

    @Test("Allowed loopback redirect and byte-range fetch succeed")
    func allowedLoopbackRedirectAndRangeFetchSucceed() throws {
        let payload = Data("0123456789ABCDEF".utf8)
        let server = try LoopbackHTTPServer { req in
            if req.path == "/entry.mp4" {
                return LoopbackHTTPServer.Response(
                    status: 302,
                    reason: "Found",
                    headers: ["Location": "/final.mp4"]
                )
            }
            if req.method == "HEAD" {
                return LoopbackHTTPServer.Response(
                    status: 200,
                    headers: [
                        "Content-Type": "video/mp4",
                        "Content-Length": "\(payload.count)",
                        "Accept-Ranges": "bytes",
                    ]
                )
            }
            if req.headers["range"] == "bytes=4-9" {
                let slice = Data(payload[4..<10])
                return LoopbackHTTPServer.Response(
                    status: 206,
                    reason: "Partial Content",
                    headers: [
                        "Content-Type": "video/mp4",
                        "Content-Range": "bytes 4-9/\(payload.count)",
                        "Accept-Ranges": "bytes",
                    ],
                    body: slice
                )
            }
            return LoopbackHTTPServer.Response(
                status: 200,
                headers: [
                    "Content-Type": "video/mp4",
                    "Content-Length": "\(payload.count)",
                    "Accept-Ranges": "bytes",
                ],
                body: payload
            )
        }
        defer { server.stop() }

        let entryURL = server.baseURL.appendingPathComponent("entry.mp4")
        let policy = BrowserNavigationPolicy(allowLoopback: true, allowedLoopbackPorts: [server.port])

        let preflight = preflightSeekableRedirects(url: entryURL, policy: policy, timeoutSeconds: 2.0)
        guard case .success(let resolved) = preflight else {
            Issue.record("Expected redirect preflight success, got \(preflight)")
            return
        }
        #expect(resolved.path == "/final.mp4")

        let fetcher = SeekableMediaFetcher(policy: policy)
        defer { fetcher.invalidateAndCancel() }

        let rangeFetch = fetchSynchronously(fetcher: fetcher, url: entryURL, offset: 4, length: 6)
        guard case .success = rangeFetch.result else {
            Issue.record("Expected allowed loopback redirect + range fetch success, got \(rangeFetch.result)")
            return
        }
        #expect(rangeFetch.data == Data("456789".utf8))
        #expect(rangeFetch.meta?.statusCode == 206)
        #expect(rangeFetch.meta?.contentLength == Int64(payload.count))
        #expect(rangeFetch.meta?.isByteRangeAccessSupported == true)
        #expect(rangeFetch.meta?.finalURL.path == "/final.mp4")
    }

    @Test("Redirect hop cap blocks chains exceeding maxRedirects")
    func redirectHopCapBlocksLoop() throws {
        let server = try LoopbackHTTPServer { req in
            let next = req.path == "/hop-a" ? "/hop-b" : "/hop-a"
            return LoopbackHTTPServer.Response(
                status: 302,
                reason: "Found",
                headers: ["Location": next]
            )
        }
        defer { server.stop() }

        let url = server.baseURL.appendingPathComponent("hop-a")
        let policy = BrowserNavigationPolicy(allowLoopback: true, allowedLoopbackPorts: [server.port])
        let res = preflightSeekableRedirects(url: url, policy: policy, timeoutSeconds: 2.0, maxRedirects: 5)
        #expect(res == .failure(.tooManyRedirects(limit: 5)))
    }

    @Test("URL rewriter maps http/https to custom schemes and rejects others")
    func urlRewriterRoundTripAndRejection() throws {
        let http = URL(string: "http://127.0.0.1:8080/v.mp4?t=1")!
        let customHttp = try SeekableVideoURLRewriter.toCustomSchemeURL(http)
        #expect(customHttp.scheme == SeekableVideoURLRewriter.httpScheme)
        #expect(SeekableVideoURLRewriter.toOriginalURL(customHttp) == http)

        let https = URL(string: "https://example.com/v.mp4")!
        let customHttps = try SeekableVideoURLRewriter.toCustomSchemeURL(https)
        #expect(customHttps.scheme == SeekableVideoURLRewriter.httpsScheme)
        #expect(SeekableVideoURLRewriter.toOriginalURL(customHttps) == https)

        #expect(SeekableVideoURLRewriter.toOriginalURL(http) == nil)
        #expect(SeekableVideoURLRewriter.toOriginalURL(URL(string: "file:///etc/passwd")!) == nil)
        #expect(throws: SeekableVideoGuardError.self) {
            _ = try SeekableVideoURLRewriter.toCustomSchemeURL(URL(string: "file:///etc/passwd")!)
        }
    }

    @Test("Blocks HLS playlist responses even when served with video/mp4 Content-Type")
    func blocksDisguisedPlaylistResponse() throws {
        let m3u8 = Data("#EXTM3U\n#EXTINF:5,\nhttp://169.254.169.254/latest/meta-data/\n".utf8)
        let server = try LoopbackHTTPServer { _ in
            LoopbackHTTPServer.Response(
                status: 200,
                headers: ["Content-Type": "video/mp4", "Content-Length": "\(m3u8.count)"],
                body: m3u8
            )
        }
        defer { server.stop() }

        let target = server.baseURL.appendingPathComponent("trick.mp4")
        let policy = BrowserNavigationPolicy(allowLoopback: true, allowedLoopbackPorts: [server.port])
        let fetcher = SeekableMediaFetcher(policy: policy)
        defer { fetcher.invalidateAndCancel() }

        let fetched = fetchSynchronously(fetcher: fetcher, url: target)
        guard case .failure(.unsupportedPlaylist) = fetched.result else {
            Issue.record("Expected .unsupportedPlaylist failure, got \(fetched.result)")
            return
        }
    }
}

private final class SecurityFailureBox: @unchecked Sendable {
    private let lock = NSLock()
    private var err: SeekableVideoGuardError?

    func record(_ error: SeekableVideoGuardError) {
        lock.lock()
        err = error
        lock.unlock()
    }

    func value() -> SeekableVideoGuardError? {
        lock.lock()
        defer { lock.unlock() }
        return err
    }
}
