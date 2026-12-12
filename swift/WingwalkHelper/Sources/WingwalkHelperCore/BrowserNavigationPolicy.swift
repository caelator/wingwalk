import Darwin
import Foundation

/// Outcome of evaluating a candidate URL against `BrowserNavigationPolicy`.
public enum NavigationDecision: Sendable, Equatable {
    case allow
    case block(reason: String)

    public var isAllowed: Bool {
        if case .allow = self { return true }
        return false
    }
}

/// Strict SSRF and scheme guard for `WKWebView` navigation actions.
public struct BrowserNavigationPolicy: Sendable, Equatable {
    /// Allowed URL schemes (default: `http`, `https` only).
    public var allowedSchemes: Set<String>
    /// Whether loopback destinations (`127.0.0.0/8`, `::1`, `localhost`) are allowed.
    public var allowLoopback: Bool
    /// Optional explicit port allowlist when `allowLoopback == true` (nil = any port).
    public var allowedLoopbackPorts: Set<Int>?
    /// Whether RFC1918 / ULA / CGNAT private network hosts are allowed (default: `false`).
    public var allowPrivateNetwork: Bool

    public init(
        allowedSchemes: Set<String> = ["http", "https"],
        allowLoopback: Bool = true,
        allowedLoopbackPorts: Set<Int>? = nil,
        allowPrivateNetwork: Bool = false
    ) {
        self.allowedSchemes = Set(allowedSchemes.map { $0.lowercased() })
        self.allowLoopback = allowLoopback
        self.allowedLoopbackPorts = allowedLoopbackPorts
        self.allowPrivateNetwork = allowPrivateNetwork
    }

    /// Returns `true` when `url`'s host resolves syntactically to a loopback literal or `localhost`.
    public func isLoopbackURL(_ url: URL) -> Bool {
        guard let rawHost = url.host?.trimmingCharacters(in: .whitespacesAndNewlines), !rawHost.isEmpty else {
            return false
        }
        let host = normalizeHost(rawHost)
        if host == "localhost" || host.hasSuffix(".localhost") {
            return true
        }
        if let v4 = parseIPv4(host) {
            return ((v4 >> 24) & 0xFF) == 127
        }
        if let v6 = parseIPv6(host) {
            if v6[0..<15].allSatisfy({ $0 == 0 }) && v6[15] == 1 { return true }
            if v6[0..<10].allSatisfy({ $0 == 0 }) && v6[10] == 0xFF && v6[11] == 0xFF {
                return v6[12] == 127
            }
        }
        return false
    }

    /// Evaluates a URL string before constructing a request.
    public func evaluate(urlString: String, isMainFrame: Bool = true) -> NavigationDecision {
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .block(reason: "empty URL")
        }
        if trimmed.utf8.contains(where: { $0 < 0x20 || $0 == 0x7F }) {
            return .block(reason: "URL contains control characters")
        }
        guard let url = URL(string: trimmed) else {
            return .block(reason: "malformed URL")
        }
        return evaluate(url, isMainFrame: isMainFrame)
    }

    /// Evaluates a `URL` for `WKNavigationDelegate` (`decidePolicyFor`).
    public func evaluate(_ url: URL, isMainFrame: Bool = true) -> NavigationDecision {
        guard let rawScheme = url.scheme?.lowercased(), !rawScheme.isEmpty else {
            return .block(reason: "missing URL scheme")
        }

        // Allow about:blank strictly for empty subframes created internally by pages, never top-level.
        if !isMainFrame && rawScheme == "about" && url.absoluteString.lowercased() == "about:blank" {
            return .allow
        }

        guard allowedSchemes.contains(rawScheme) else {
            return .block(reason: "disallowed scheme '\(rawScheme)'")
        }

        if url.user != nil || url.password != nil {
            return .block(reason: "credentials in URL authority are disallowed")
        }

        guard let rawHost = url.host?.trimmingCharacters(in: .whitespacesAndNewlines),
              !rawHost.isEmpty
        else {
            return .block(reason: "missing URL host")
        }

        let host = normalizeHost(rawHost)
        if host.isEmpty {
            return .block(reason: "empty normalized host")
        }

        // Always block known cloud metadata hostnames unconditionally.
        if isMetadataHostname(host) {
            return .block(reason: "cloud metadata host '\(host)' is blocked")
        }

        // Check localhost hostnames.
        if host == "localhost" || host.hasSuffix(".localhost") {
            return checkLoopbackPort(url: url, host: host)
        }

        // Parse IPv4 (including decimal/hex/octal obfuscated integer forms).
        if let v4 = parseIPv4(host) {
            return evaluateIPv4(v4, url: url, host: host)
        }

        // Parse IPv6 (including IPv4-mapped IPv6 like ::ffff:169.254.169.254).
        if let v6 = parseIPv6(host) {
            return evaluateIPv6(v6, url: url, host: host)
        }

        return .allow
    }

    private func checkLoopbackPort(url: URL, host: String) -> NavigationDecision {
        guard allowLoopback else {
            return .block(reason: "loopback host '\(host)' is blocked by policy")
        }
        if let allowedPorts = allowedLoopbackPorts {
            let port = url.port ?? ((url.scheme?.lowercased() == "https") ? 443 : 80)
            guard allowedPorts.contains(port) else {
                return .block(reason: "loopback port \(port) is not allowlisted")
            }
        }
        return .allow
    }

    private func evaluateIPv4(_ addr: UInt32, url: URL, host: String) -> NavigationDecision {
        let b0 = (addr >> 24) & 0xFF
        let b1 = (addr >> 16) & 0xFF
        let b2 = (addr >> 8) & 0xFF
        let b3 = addr & 0xFF

        // 0.0.0.0/8 (unspecified / "this host")
        if b0 == 0 {
            return .block(reason: "unspecified IPv4 '\(host)' is blocked")
        }
        // 169.254.0.0/16 (link-local + AWS/GCP/Azure metadata 169.254.169.254) — ALWAYS blocked
        if b0 == 169 && b1 == 254 {
            return .block(reason: "link-local / cloud metadata IPv4 '\(host)' is blocked")
        }
        // 100.100.100.200 (Alibaba Cloud metadata) — ALWAYS blocked
        if b0 == 100 && b1 == 100 && b2 == 100 && b3 == 200 {
            return .block(reason: "cloud metadata IPv4 '\(host)' is blocked")
        }
        // 127.0.0.0/8 (loopback)
        if b0 == 127 {
            return checkLoopbackPort(url: url, host: host)
        }
        // Multicast / reserved 224.0.0.0/4+
        if b0 >= 224 {
            return .block(reason: "multicast/reserved IPv4 '\(host)' is blocked")
        }

        // RFC1918 + CGNAT 100.64.0.0/10
        let isPrivate =
            (b0 == 10)
            || (b0 == 172 && (16...31).contains(b1))
            || (b0 == 192 && b1 == 168)
            || (b0 == 100 && (64...127).contains(b1))
        if isPrivate && !allowPrivateNetwork {
            return .block(reason: "private network IPv4 '\(host)' is blocked by policy")
        }

        return .allow
    }

    private func evaluateIPv6(_ bytes: [UInt8], url: URL, host: String) -> NavigationDecision {
        // Check IPv4-mapped IPv6 ::ffff:a.b.c.d
        let isV4Mapped =
            bytes[0..<10].allSatisfy { $0 == 0 } && bytes[10] == 0xFF && bytes[11] == 0xFF
        if isV4Mapped {
            let v4 = (UInt32(bytes[12]) << 24)
                | (UInt32(bytes[13]) << 16)
                | (UInt32(bytes[14]) << 8)
                | UInt32(bytes[15])
            return evaluateIPv4(v4, url: url, host: host)
        }

        // :: (unspecified)
        if bytes.allSatisfy({ $0 == 0 }) {
            return .block(reason: "unspecified IPv6 '\(host)' is blocked")
        }
        // ::1 (loopback)
        if bytes[0..<15].allSatisfy({ $0 == 0 }) && bytes[15] == 1 {
            return checkLoopbackPort(url: url, host: host)
        }
        // Deprecated IPv4-compatible IPv6 ::a.b.c.d — ALWAYS blocked
        if bytes[0..<12].allSatisfy({ $0 == 0 }) {
            return .block(reason: "IPv4-compatible IPv6 '\(host)' is blocked")
        }
        // IPv4-translated IPv6 ::ffff:0:a.b.c.d (RFC 2765) — ALWAYS blocked
        if bytes[0..<8].allSatisfy({ $0 == 0 })
            && bytes[8] == 0xFF && bytes[9] == 0xFF
            && bytes[10] == 0 && bytes[11] == 0
        {
            return .block(reason: "IPv4-translated IPv6 '\(host)' is blocked")
        }
        // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052) and local-use 64:ff9b:1::/48 (RFC 8215) — ALWAYS blocked
        if bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xFF && bytes[3] == 0x9B
            && (bytes[4..<12].allSatisfy({ $0 == 0 }) || (bytes[4] == 0x00 && bytes[5] == 0x01))
        {
            return .block(reason: "NAT64 IPv6 '\(host)' is blocked")
        }
        // 6to4 transition prefix 2002::/16 (RFC 3056) — ALWAYS blocked
        if bytes[0] == 0x20 && bytes[1] == 0x02 {
            return .block(reason: "6to4 IPv6 '\(host)' is blocked")
        }
        // Teredo tunneling prefix 2001:0000::/32 (RFC 4380) — ALWAYS blocked
        if bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x00 && bytes[3] == 0x00 {
            return .block(reason: "Teredo IPv6 '\(host)' is blocked")
        }
        // AWS IPv6 IMDS fd00:ec2::254 — ALWAYS blocked even when allowPrivateNetwork == true
        let awsImdsV6: [UInt8] = [
            0xFD, 0x00, 0x0E, 0xC2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54,
        ]
        if bytes == awsImdsV6 {
            return .block(reason: "AWS IPv6 metadata host '\(host)' is blocked")
        }
        // fe80::/10 (link-local) — ALWAYS blocked
        if bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80 {
            return .block(reason: "link-local IPv6 '\(host)' is blocked")
        }
        // fec0::/10 (deprecated site-local, RFC 3879) — ALWAYS blocked
        if bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0xC0 {
            return .block(reason: "deprecated site-local IPv6 '\(host)' is blocked")
        }
        // ff00::/8 (multicast)
        if bytes[0] == 0xFF {
            return .block(reason: "multicast IPv6 '\(host)' is blocked")
        }
        // fc00::/7 (ULA private network)
        if (bytes[0] & 0xFE) == 0xFC && !allowPrivateNetwork {
            return .block(reason: "private IPv6 ULA '\(host)' is blocked by policy")
        }

        return .allow
    }

    private func normalizeHost(_ raw: String) -> String {
        var h = raw.lowercased()
        if h.hasPrefix("[") && h.hasSuffix("]") {
            h = String(h.dropFirst().dropLast())
        }
        // Strip IPv6 zone ID (e.g., fe80::1%en0)
        if let pct = h.firstIndex(of: "%") {
            h = String(h[..<pct])
        }
        while h.hasSuffix(".") {
            h.removeLast()
        }
        return h
    }

    private func isMetadataHostname(_ host: String) -> Bool {
        let blockedExact: Set<String> = [
            "metadata.google.internal",
            "metadata.goog",
            "metadata.aws.internal",
            "metadata.azure.internal",
            "metadata",
            "instance-data",
        ]
        if blockedExact.contains(host) {
            return true
        }
        return host.hasSuffix(".metadata.google.internal")
            || host.hasSuffix(".internal.cloudapp.net")
    }

    private func parseIPv4(_ host: String) -> UInt32? {
        // Strict dotted-quad via inet_pton first.
        var addr = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 {
            return UInt32(bigEndian: addr.s_addr)
        }
        // Catch numeric/hex/octal obfuscated IPv4 literals (e.g. 2852039166 or 0xa9fea9fe or 0251.0376.0251.0376).
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard !parts.isEmpty && parts.count <= 4 else { return nil }
        var nums: [UInt64] = []
        for part in parts {
            guard let n = parseCLiteralUInt64(String(part)) else { return nil }
            nums.append(n)
        }
        switch nums.count {
        case 1:
            guard nums[0] <= UInt64(UInt32.max) else { return nil }
            return UInt32(nums[0])
        case 2:
            guard nums[0] <= 0xFF, nums[1] <= 0x00FF_FFFF else { return nil }
            return UInt32((nums[0] << 24) | nums[1])
        case 3:
            guard nums[0] <= 0xFF, nums[1] <= 0xFF, nums[2] <= 0xFFFF else { return nil }
            return UInt32((nums[0] << 24) | (nums[1] << 16) | nums[2])
        case 4:
            guard nums.allSatisfy({ $0 <= 0xFF }) else { return nil }
            return UInt32((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
        default:
            return nil
        }
    }

    private func parseCLiteralUInt64(_ token: String) -> UInt64? {
        guard !token.isEmpty else { return nil }
        if token.hasPrefix("0x") || token.hasPrefix("0X") {
            return UInt64(token.dropFirst(2), radix: 16)
        }
        if token.count > 1 && token.hasPrefix("0") {
            return UInt64(token.dropFirst(), radix: 8)
        }
        return UInt64(token, radix: 10)
    }

    private func parseIPv6(_ host: String) -> [UInt8]? {
        var addr = in6_addr()
        let rc = host.withCString { inet_pton(AF_INET6, $0, &addr) }
        guard rc == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }
}
