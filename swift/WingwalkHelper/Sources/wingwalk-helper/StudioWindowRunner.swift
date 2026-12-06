import AppKit
import Darwin
import Foundation
import WebKit
import WingwalkHelperCore

@MainActor
final class WingwalkStudioWindowController: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate {
    private let initialURL: URL
    private let windowTitle: String
    private let policy: StudioWindowPolicy
    private var window: NSWindow!
    private var webView: WKWebView!
    private var termSource: DispatchSourceSignal?
    private var intSource: DispatchSourceSignal?

    init(initialURL: URL, title: String, policy: StudioWindowPolicy) {
        self.initialURL = initialURL
        self.windowTitle = title
        self.policy = policy
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)
        NSApp.setActivationPolicy(.regular)

        let cfg = WKWebViewConfiguration()
        cfg.websiteDataStore = .nonPersistent()

        let frame = NSRect(x: 0, y: 0, width: 1280, height: 820)
        window = NSWindow(
            contentRect: frame,
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        window.title = windowTitle
        window.minSize = NSSize(width: 900, height: 600)
        window.isReleasedWhenClosed = false
        window.delegate = self

        webView = WKWebView(frame: frame, configuration: cfg)
        webView.autoresizingMask = [.width, .height]
        webView.navigationDelegate = self
        window.contentView = webView

        installSignalHandlers()

        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)

        webView.load(URLRequest(url: initialURL))
    }

    func windowWillClose(_ notification: Notification) {
        NSApp.terminate(nil)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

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
        switch policy.evaluate(url, isMainFrame: isMainFrame) {
        case .allow:
            decisionHandler(.allow)
        case .block(let reason):
            fputs("wingwalk-helper studio-window blocked navigation (\(url.absoluteString)): \(reason)\n", stderr)
            decisionHandler(.cancel)
        }
    }

    private func installSignalHandlers() {
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)

        let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        term.setEventHandler {
            NSApp.terminate(nil)
        }
        term.resume()
        termSource = term

        let intr = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
        intr.setEventHandler {
            NSApp.terminate(nil)
        }
        intr.resume()
        intSource = intr
    }
}

@MainActor
func runStudioWindow(args: [String]) -> Int32 {
    guard let rawUrl = argValue(args, "--url") else {
        fputs("wingwalk-helper studio-window requires --url <http://127.0.0.1:PORT> [--title <title>]\n", stderr)
        return 2
    }

    let policy = StudioWindowPolicy()
    switch policy.evaluate(urlString: rawUrl, isMainFrame: true) {
    case .allow:
        break
    case .block(let reason):
        fputs("wingwalk-helper studio-window rejected --url: \(reason)\n", stderr)
        return 2
    }

    guard let url = URL(string: rawUrl.trimmingCharacters(in: .whitespacesAndNewlines)) else {
        fputs("wingwalk-helper studio-window: malformed --url\n", stderr)
        return 2
    }

    let title = argValue(args, "--title") ?? "Wingwalk Studio"

    let app = NSApplication.shared
    let delegate = WingwalkStudioWindowController(initialURL: url, title: title, policy: policy)
    app.delegate = delegate
    app.run()
    return 0
}
