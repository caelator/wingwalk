import Foundation
import Testing
@testable import WingwalkHelperCore

@Suite("Browser Navigation SSRF & Scheme Policy")
struct BrowserNavigationPolicyTests {
    @Test("Allows public http/https and default loopback URLs")
    func allowsPublicHttpAndHttpsAndDefaultLoopback() {
        let policy = BrowserNavigationPolicy()
        #expect(policy.evaluate(urlString: "https://walkthewing.com/docs") == .allow)
        #expect(policy.evaluate(urlString: "http://example.org:8080/app") == .allow)
        #expect(policy.evaluate(urlString: "http://127.0.0.1:3000/") == .allow)
        #expect(policy.evaluate(urlString: "http://localhost:5173/dashboard") == .allow)
        #expect(policy.evaluate(urlString: "http://[::1]:4000/") == .allow)
    }

    @Test("Blocks file, javascript, data, ftp, and top-level about:blank")
    func blocksDangerousSchemesTopLevel() {
        let policy = BrowserNavigationPolicy()
        #expect(!policy.evaluate(urlString: "file:///etc/passwd").isAllowed)
        #expect(!policy.evaluate(urlString: "javascript:alert(1)").isAllowed)
        #expect(!policy.evaluate(urlString: "data:text/html,<script>alert(1)</script>").isAllowed)
        #expect(!policy.evaluate(urlString: "ftp://example.com/file").isAllowed)
        #expect(!policy.evaluate(urlString: "about:blank", isMainFrame: true).isAllowed)
        #expect(policy.evaluate(urlString: "about:blank", isMainFrame: false).isAllowed)
    }

    @Test("Blocks cloud metadata & link-local unconditionally even when private net enabled")
    func blocksCloudMetadataEvenWhenPrivateNetEnabled() {
        let permissive = BrowserNavigationPolicy(allowLoopback: true, allowPrivateNetwork: true)
        let metadataTargets = [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.170.2/v2/credentials",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://2852039166/latest/meta-data/",
            "http://0xa9fea9fe/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://metadata.goog/",
            "http://100.100.100.200/latest/meta-data/",
            "http://[fe80::1]/",
            "http://0.0.0.0/",
        ]
        for target in metadataTargets {
            #expect(!permissive.evaluate(urlString: target).isAllowed, "Must block \(target)")
        }
    }

    @Test("Blocks RFC1918 & ULA private networks by default and allows on explicit opt-in")
    func blocksPrivateRfc1918ByDefaultAndAllowsWhenOptedIn() {
        let strict = BrowserNavigationPolicy(allowLoopback: true, allowPrivateNetwork: false)
        let privateUrls = [
            "http://10.0.0.5:8080/",
            "http://172.16.12.3/",
            "http://192.168.1.100/",
            "http://100.64.0.1/",
            "http://[fd12:3456:789a::1]/",
            "http://[::ffff:10.0.0.1]/",
        ]
        for u in privateUrls {
            #expect(!strict.evaluate(urlString: u).isAllowed, "Must block private \(u)")
        }

        let optedIn = BrowserNavigationPolicy(allowLoopback: true, allowPrivateNetwork: true)
        for u in privateUrls {
            #expect(optedIn.evaluate(urlString: u).isAllowed, "Should allow opted-in \(u)")
        }
    }

    @Test("Enforces loopback denial and loopback port allowlist")
    func loopbackDenialAndPortAllowlist() {
        let noLoopback = BrowserNavigationPolicy(allowLoopback: false)
        #expect(!noLoopback.evaluate(urlString: "http://127.0.0.1:3000/").isAllowed)
        #expect(!noLoopback.evaluate(urlString: "http://localhost:3000/").isAllowed)
        #expect(!noLoopback.evaluate(urlString: "http://api.localhost:3000/").isAllowed)
        #expect(!noLoopback.evaluate(urlString: "http://[::1]:3000/").isAllowed)

        let pinnedPorts = BrowserNavigationPolicy(allowLoopback: true, allowedLoopbackPorts: [3000, 5173])
        #expect(pinnedPorts.evaluate(urlString: "http://127.0.0.1:3000/").isAllowed)
        #expect(!pinnedPorts.evaluate(urlString: "http://127.0.0.1:9222/json").isAllowed)
    }

    @Test("Blocks URL credentials and control characters")
    func blocksAuthorityCredentialsAndControlCharacters() {
        let policy = BrowserNavigationPolicy()
        #expect(!policy.evaluate(urlString: "https://user:secret@example.com/").isAllowed)
        #expect(!policy.evaluate(urlString: "https://example.com/a\r\nInjected: 1").isAllowed)
    }

    @Test("Unconditionally blocks AWS IPv6 IMDS, NAT64, IPv4-compatible, 6to4, Teredo, and fec0::/10")
    func blocksIpv6ImdsAndTransitionPrefixesUnconditionally() {
        let permissive = BrowserNavigationPolicy(allowLoopback: true, allowPrivateNetwork: true)
        let blocked = [
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[64:ff9b::169.254.169.254]/",
            "http://[64:ff9b:1::10.0.0.1]/",
            "http://[::169.254.169.254]/",
            "http://[::ffff:0:169.254.169.254]/",
            "http://[2002:a9fe:a9fe::1]/",
            "http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/",
            "http://[fec0::1]/",
        ]
        for u in blocked {
            #expect(!permissive.evaluate(urlString: u).isAllowed, "Must block \(u)")
        }
        #expect(permissive.isLoopbackURL(URL(string: "http://127.0.0.1:8080")!))
        #expect(permissive.isLoopbackURL(URL(string: "http://localhost:3000")!))
        #expect(!permissive.isLoopbackURL(URL(string: "https://example.com")!))
    }
}
