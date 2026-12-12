import AppKit
import Darwin
import Foundation
import ImageIO
import UniformTypeIdentifiers
import WebKit
import WingwalkHelperCore

private final class BrowserOutputChannel: @unchecked Sendable {
    private let queue = DispatchQueue(label: "io.wingwalk.browser-stdout", qos: .userInitiated)
    private let lock = NSLock()
    private var pendingSnapshot: (cgImage: CGImage, maxWidth: Int)?
    private var drainingSnapshot = false
    private let encodeQueue = DispatchQueue(label: "io.wingwalk.browser-encode", qos: .userInitiated)

    func emitPacket(kind: String, payload: Data) {
        queue.async {
            let header = "\(kind) \(payload.count)\n"
            guard let hData = header.data(using: .utf8) else { return }
            let out = FileHandle.standardOutput
            do {
                try out.write(contentsOf: hData)
                try out.write(contentsOf: payload)
            } catch {
                exit(0)
            }
        }
    }

    func emitEvent(_ dict: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: dict) else { return }
        emitPacket(kind: "WWEVENT", payload: data)
    }

    /// Offloads scaling and JPEG compression off `@MainActor` with 1-frame coalescing.
    func enqueueSnapshot(cgImage: CGImage, maxWidth: Int) {
        lock.lock()
        pendingSnapshot = (cgImage, maxWidth)
        let shouldStart = !drainingSnapshot
        if shouldStart { drainingSnapshot = true }
        lock.unlock()

        if shouldStart {
            encodeQueue.async { [weak self] in
                self?.drainSnapshots()
            }
        }
    }

    private func drainSnapshots() {
        while true {
            lock.lock()
            guard let item = pendingSnapshot else {
                drainingSnapshot = false
                lock.unlock()
                return
            }
            pendingSnapshot = nil
            lock.unlock()

            if let jpeg = encodeCgImageJpeg(item.cgImage, maxWidth: item.maxWidth) {
                emitPacket(kind: "WWFRAME", payload: jpeg)
            }
        }
    }
}

private func encodeCgImageJpeg(_ cgImage: CGImage, maxWidth: Int) -> Data? {
    let srcW = cgImage.width
    let srcH = cgImage.height
    var target = cgImage
    if srcW > maxWidth && maxWidth > 0 {
        let scale = Double(maxWidth) / Double(srcW)
        let dstW = max(2, Int((Double(srcW) * scale).rounded()))
        let dstH = max(2, Int((Double(srcH) * scale).rounded()))
        if let ctx = CGContext(
            data: nil,
            width: dstW,
            height: dstH,
            bitsPerComponent: 8,
            bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) {
            ctx.interpolationQuality = .medium
            ctx.draw(cgImage, in: CGRect(x: 0, y: 0, width: dstW, height: dstH))
            if let scaled = ctx.makeImage() {
                target = scaled
            }
        }
    }
    let data = NSMutableData()
    guard let dest = CGImageDestinationCreateWithData(data, UTType.jpeg.identifier as CFString, 1, nil)
    else { return nil }
    let opts: [CFString: Any] = [kCGImageDestinationLossyCompressionQuality: 0.78]
    CGImageDestinationAddImage(dest, target, opts as CFDictionary)
    guard CGImageDestinationFinalize(dest) else { return nil }
    return data as Data
}

@MainActor
final class WingwalkBrowserController: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKScriptMessageHandler {
    private let initialURL: URL
    private let navigationPolicy: BrowserNavigationPolicy
    private let output = BrowserOutputChannel()
    private var viewWidth: CGFloat
    private var viewHeight: CGFloat
    private let fps: Int
    private var popoutVisible: Bool
    private var window: NSWindow!
    private var webView: WKWebView!
    private var snapTimer: Timer?
    private var snapshotInFlight = false

    init(
        initialURL: URL,
        width: CGFloat,
        height: CGFloat,
        fps: Int,
        visible: Bool,
        navigationPolicy: BrowserNavigationPolicy
    ) {
        self.initialURL = initialURL
        self.viewWidth = width
        self.viewHeight = height
        self.fps = max(1, min(fps, 15))
        self.popoutVisible = visible
        self.navigationPolicy = navigationPolicy
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)
        NSApp.setActivationPolicy(popoutVisible ? .regular : .accessory)

        let cfg = WKWebViewConfiguration()
        // Ephemeral data store: never persists cookies/localStorage across sessions.
        cfg.websiteDataStore = .nonPersistent()

        let uc = WKUserContentController()
        // Isolated WKContentWorld.defaultClient prevents untrusted page JS from spoofing or invoking handlers.
        uc.add(self, contentWorld: .defaultClient, name: "wingwalkTelemetry")

        let js = """
        (function() {
          if (window.__wwInstalled) return;
          window.__wwInstalled = true;
          function post(obj) {
            try { window.webkit.messageHandlers.wingwalkTelemetry.postMessage(obj); } catch (_) {}
          }
          function sel(el) {
            if (!el || !el.tagName) return '';
            var s = el.tagName.toLowerCase();
            if (el.id) s += '#' + el.id;
            if (el.className && typeof el.className === 'string') {
              var cls = el.className.trim().split(/\\s+/).slice(0, 2).join('.');
              if (cls) s += '.' + cls;
            }
            return s;
          }
          window.addEventListener('error', function(ev) {
            post({ kind: 'console', level: 'error', message: String(ev.message || 'Uncaught error').slice(0, 800) });
          });
          window.addEventListener('unhandledrejection', function(ev) {
            post({ kind: 'console', level: 'error', message: ('Unhandled rejection: ' + String(ev.reason || '')).slice(0, 800) });
          });
          window.__wwInspect = function(nx, ny) {
            var x = nx * window.innerWidth;
            var y = ny * window.innerHeight;
            var el = document.elementFromPoint(x, y);
            if (!el) return null;
            return { selector: sel(el), tag: el.tagName.toLowerCase(), text: String(el.innerText || el.value || '').trim().slice(0, 160) };
          };
          window.__wwClick = function(nx, ny) {
            var x = nx * window.innerWidth;
            var y = ny * window.innerHeight;
            var el = document.elementFromPoint(x, y);
            if (!el) return null;
            try { if (el.focus) el.focus(); } catch (_) {}
            try { el.click(); } catch (_) {}
            return { selector: sel(el), tag: el.tagName.toLowerCase(), text: String(el.innerText || el.value || '').trim().slice(0, 160) };
          };
          window.__wwType = function(txt, submit) {
            var el = document.activeElement;
            if (!el) return false;
            if ('value' in el) {
              el.value = (el.value || '') + txt;
              el.dispatchEvent(new Event('input', { bubbles: true }));
              el.dispatchEvent(new Event('change', { bubbles: true }));
            }
            if (submit) {
              var form = el.form;
              if (form && form.requestSubmit) { form.requestSubmit(); }
              else if (form) { form.submit(); }
            }
            return true;
          };
        })();
        """
        uc.addUserScript(WKUserScript(
            source: js,
            injectionTime: .atDocumentStart,
            forMainFrameOnly: false,
            in: .defaultClient
        ))
        cfg.userContentController = uc

        let frame = NSRect(x: 0, y: 0, width: viewWidth, height: viewHeight)
        window = NSWindow(
            contentRect: frame,
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        window.title = "Wingwalk Browser"
        window.isReleasedWhenClosed = false
        webView = WKWebView(frame: frame, configuration: cfg)
        webView.autoresizingMask = [.width, .height]
        webView.navigationDelegate = self
        window.contentView = webView

        applyPopoutState(popoutVisible)
        navigateTo(initialURL)

        let interval = 1.0 / Double(fps)
        snapTimer = Timer.scheduledTimer(withTimeInterval: interval, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.captureSnapshot()
            }
        }
        startStdinCommandLoop()
    }

    func applyPopoutState(_ visible: Bool) {
        popoutVisible = visible
        if visible {
            NSApp.setActivationPolicy(.regular)
            window.alphaValue = 1.0
            window.ignoresMouseEvents = false
            window.center()
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
        } else {
            window.ignoresMouseEvents = true
            window.alphaValue = 0.0
            window.setFrameOrigin(NSPoint(x: -12000, y: -12000))
            window.orderFront(nil)
            NSApp.setActivationPolicy(.accessory)
        }
    }

    func navigateTo(_ url: URL) {
        switch navigationPolicy.evaluate(url, isMainFrame: true) {
        case .allow:
            webView.load(URLRequest(url: url))
            emitNavState(loading: true)
        case .block(let reason):
            output.emitEvent(["kind": "console", "level": "error", "message": "Navigation blocked: \(reason)"])
        }
    }

    func emitNavState(loading: Bool) {
        output.emitEvent([
            "kind": "nav",
            "url": webView.url?.absoluteString ?? initialURL.absoluteString,
            "title": webView.title ?? "",
            "loading": loading,
        ])
    }

    // MARK: - WKNavigationDelegate (SSRF & Scheme Guard)

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping @MainActor @Sendable (WKNavigationActionPolicy) -> Void
    ) {
        guard let url = navigationAction.request.url else {
            decisionHandler(.cancel)
            return
        }
        let isMainFrame = navigationAction.targetFrame?.isMainFrame ?? true
        switch navigationPolicy.evaluate(url, isMainFrame: isMainFrame) {
        case .allow:
            decisionHandler(.allow)
        case .block(let reason):
            output.emitEvent([
                "kind": "console",
                "level": "error",
                "message": "Blocked navigation (\(url.absoluteString)): \(reason)",
            ])
            decisionHandler(.cancel)
        }
    }

    func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) {
        emitNavState(loading: true)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        emitNavState(loading: false)
        captureSnapshot()
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        emitNavState(loading: false)
        output.emitEvent(["kind": "console", "level": "error", "message": error.localizedDescription])
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        emitNavState(loading: false)
        output.emitEvent(["kind": "console", "level": "error", "message": error.localizedDescription])
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        if let dict = message.body as? [String: Any] {
            output.emitEvent(dict)
        }
    }

    func captureSnapshot() {
        if snapshotInFlight { return }
        snapshotInFlight = true
        let snapCfg = WKSnapshotConfiguration()
        snapCfg.rect = webView.bounds
        let maxW = Int(viewWidth)
        let out = output
        webView.takeSnapshot(with: snapCfg) { [weak self] image, _ in
            Task { @MainActor in
                self?.snapshotInFlight = false
                if let image {
                    var rect = CGRect(origin: .zero, size: image.size)
                    if let cgImage = image.cgImage(forProposedRect: &rect, context: nil, hints: nil) {
                        out.enqueueSnapshot(cgImage: cgImage, maxWidth: maxW)
                    }
                }
            }
        }
    }

    func handleCommand(_ dict: [String: Any]) {
        guard let cmd = dict["cmd"] as? String else { return }
        switch cmd {
        case "navigate":
            if let raw = dict["url"] as? String, let url = URL(string: raw) {
                navigateTo(url)
            }
        case "back":
            if webView.canGoBack { webView.goBack() }
        case "forward":
            if webView.canGoForward { webView.goForward() }
        case "reload":
            webView.reload()
        case "popout":
            let vis = (dict["visible"] as? Bool) ?? !popoutVisible
            applyPopoutState(vis)
        case "resize":
            if let w = dict["width"] as? Double, let h = dict["height"] as? Double {
                viewWidth = CGFloat(max(320, min(w, 2560)))
                viewHeight = CGFloat(max(240, min(h, 1600)))
                window.setContentSize(NSSize(width: viewWidth, height: viewHeight))
            }
        case "click":
            let nx = clampFinite((dict["x"] as? Double) ?? 0.5, minVal: 0.0, maxVal: 1.0)
            let ny = clampFinite((dict["y"] as? Double) ?? 0.5, minVal: 0.0, maxVal: 1.0)
            webView.evaluateJavaScript(
                "window.__wwClick && window.__wwClick(\(nx), \(ny));",
                in: nil,
                in: .defaultClient
            ) { [weak self] result in
                Task { @MainActor in
                    if case .success(let val) = result, let d = val as? [String: Any] {
                        var ev = d
                        ev["kind"] = "dom"
                        self?.output.emitEvent(ev)
                    }
                    self?.captureSnapshot()
                }
            }
        case "inspect":
            let nx = clampFinite((dict["x"] as? Double) ?? 0.5, minVal: 0.0, maxVal: 1.0)
            let ny = clampFinite((dict["y"] as? Double) ?? 0.5, minVal: 0.0, maxVal: 1.0)
            webView.evaluateJavaScript(
                "window.__wwInspect && window.__wwInspect(\(nx), \(ny));",
                in: nil,
                in: .defaultClient
            ) { [weak self] result in
                Task { @MainActor in
                    if case .success(let val) = result, let d = val as? [String: Any] {
                        var ev = d
                        ev["kind"] = "dom"
                        self?.output.emitEvent(ev)
                    }
                }
            }
        case "scroll":
            let dx = clampFinite((dict["dx"] as? Double) ?? 0.0, minVal: -10_000.0, maxVal: 10_000.0)
            let dy = clampFinite((dict["dy"] as? Double) ?? 0.0, minVal: -10_000.0, maxVal: 10_000.0)
            webView.evaluateJavaScript(
                "window.scrollBy(\(dx), \(dy));",
                in: nil,
                in: .defaultClient
            ) { [weak self] _ in
                Task { @MainActor in self?.captureSnapshot() }
            }
        case "type":
            let txt = (dict["text"] as? String) ?? ""
            let submit = (dict["submit"] as? Bool) ?? false
            if let data = try? JSONSerialization.data(withJSONObject: txt, options: [.fragmentsAllowed]),
               let jsonLit = String(data: data, encoding: .utf8)
            {
                webView.evaluateJavaScript(
                    "window.__wwType && window.__wwType(\(jsonLit), \(submit ? "true" : "false"));",
                    in: nil,
                    in: .defaultClient
                ) { [weak self] _ in
                    Task { @MainActor in self?.captureSnapshot() }
                }
            }
        case "quit":
            NSApp.terminate(nil)
        default:
            break
        }
    }

    func startStdinCommandLoop() {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            while let line = readLine(strippingNewline: true) {
                guard let data = line.data(using: .utf8),
                      let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                else { continue }
                let payload = SendableDict(dict)
                Task { @MainActor in
                    self?.handleCommand(payload.value)
                }
            }
            Task { @MainActor in
                NSApp.terminate(nil)
            }
        }
    }
}

private struct SendableDict: @unchecked Sendable {
    let value: [String: Any]
    init(_ value: [String: Any]) { self.value = value }
}

private func clampFinite(_ v: Double, minVal: Double, maxVal: Double) -> Double {
    guard v.isFinite else { return minVal }
    return max(minVal, min(v, maxVal))
}

@MainActor
func runBrowser(args: [String]) -> Int32 {
    let rawUrl = argValue(args, "--url") ?? "https://walkthewing.com"
    guard let url = URL(string: rawUrl) else {
        fputs("wingwalk-helper browser requires a valid http:// or https:// --url\n", stderr)
        return 1
    }

    let allowPrivate = args.contains("--allow-private-net")
    let denyLoopback = args.contains("--deny-loopback")
    var explicitLoopbackPorts = Set<Int>()
    for rawSpec in argValues(args, "--allow-loopback-port") {
        for part in rawSpec.split(separator: ",") {
            guard let p = Int(part.trimmingCharacters(in: .whitespaces)), (1...65_535).contains(p) else {
                fputs("wingwalk-helper browser: invalid --allow-loopback-port '\(rawSpec)'\n", stderr)
                return 2
            }
            explicitLoopbackPorts.insert(p)
        }
    }

    let probePolicy = BrowserNavigationPolicy(allowLoopback: true, allowPrivateNetwork: allowPrivate)
    let initialIsLoopback = probePolicy.isLoopbackURL(url)
    let allowLoopback: Bool
    let allowedLoopbackPorts: Set<Int>?
    if denyLoopback {
        allowLoopback = false
        allowedLoopbackPorts = nil
    } else if !explicitLoopbackPorts.isEmpty {
        allowLoopback = true
        allowedLoopbackPorts = explicitLoopbackPorts
    } else if initialIsLoopback {
        // Pin loopback strictly to the initial target port so pages cannot scan sibling local services.
        let initialPort = url.port ?? ((url.scheme?.lowercased() == "https") ? 443 : 80)
        allowLoopback = true
        allowedLoopbackPorts = [initialPort]
    } else {
        // Non-loopback origins MUST NOT access arbitrary loopback ports without explicit --allow-loopback-port.
        allowLoopback = false
        allowedLoopbackPorts = nil
    }

    let policy = BrowserNavigationPolicy(
        allowLoopback: allowLoopback,
        allowedLoopbackPorts: allowedLoopbackPorts,
        allowPrivateNetwork: allowPrivate
    )

    if case .block(let reason) = policy.evaluate(url, isMainFrame: true) {
        fputs("wingwalk-helper browser blocked initial --url: \(reason)\n", stderr)
        return 1
    }

    let width = CGFloat(Int(argValue(args, "--width") ?? "1280") ?? 1280)
    let height = CGFloat(Int(argValue(args, "--height") ?? "800") ?? 800)
    let fps = Int(argValue(args, "--fps") ?? "6") ?? 6
    let visible = args.contains("--visible")

    let app = NSApplication.shared
    let delegate = WingwalkBrowserController(
        initialURL: url,
        width: max(320, min(width, 2560)),
        height: max(240, min(height, 1600)),
        fps: fps,
        visible: visible,
        navigationPolicy: policy
    )
    app.delegate = delegate
    withExtendedLifetime(delegate) {
        app.run()
    }
    return 0
}
