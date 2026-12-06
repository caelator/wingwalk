import Foundation

/// Strict loopback-only navigation policy for the privileged `wingwalk-helper studio-window` shell.
///
/// Permits ONLY `http://127.0.0.1:<port>` or `http://localhost:<port>` for main-frame navigation.
/// Unconditionally rejects all external hosts, `file://`, `javascript:`, `data:`, cloud metadata
/// (`169.254.169.254`), RFC1918 LAN IPs, credentials in URL authority, and control characters.
public struct StudioWindowPolicy: Sendable, Equatable {
    /// Optional explicit port allowlist (when `nil`, any valid non-zero loopback port `1...65535` is allowed).
    public var allowedPorts: Set<Int>?

    public init(allowedPorts: Set<Int>? = nil) {
        self.allowedPorts = allowedPorts
    }

    /// Evaluates a raw URL string against the strict loopback Studio policy.
    public func evaluate(urlString: String, isMainFrame: Bool = true) -> NavigationDecision {
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .block(reason: "empty studio URL")
        }
        if trimmed.utf8.contains(where: { $0 < 0x20 || $0 == 0x7F }) {
            return .block(reason: "studio URL contains control characters")
        }
        guard let url = URL(string: trimmed) else {
            return .block(reason: "malformed studio URL")
        }
        return evaluate(url, isMainFrame: isMainFrame)
    }

    /// Evaluates a `URL` for `WKNavigationDelegate` (`decidePolicyFor`).
    public func evaluate(_ url: URL, isMainFrame: Bool = true) -> NavigationDecision {
        guard let scheme = url.scheme?.lowercased(), !scheme.isEmpty else {
            return .block(reason: "missing URL scheme")
        }

        if !isMainFrame && scheme == "about" && url.absoluteString.lowercased() == "about:blank" {
            return .allow
        }

        guard scheme == "http" else {
            return .block(reason: "studio-window permits only http:// loopback URLs (got '\(scheme)')")
        }

        if url.user != nil || url.password != nil {
            return .block(reason: "credentials in studio URL authority are disallowed")
        }

        guard let rawHost = url.host?.trimmingCharacters(in: .whitespacesAndNewlines),
              !rawHost.isEmpty
        else {
            return .block(reason: "missing URL host")
        }

        var host = rawHost.lowercased()
        while host.hasSuffix(".") {
            host.removeLast()
        }

        guard host == "127.0.0.1" || host == "localhost" else {
            return .block(reason: "studio-window strictly permits only 127.0.0.1 or localhost (blocked '\(host)')")
        }

        guard let port = url.port, (1...65_535).contains(port) else {
            return .block(reason: "studio-window requires an explicit non-zero loopback port")
        }

        if let allowedPorts, !allowedPorts.contains(port) {
            return .block(reason: "loopback port \(port) is not in studio-window allowedPorts")
        }

        return .allow
    }
}
