import Foundation
import Testing
@testable import WingwalkHelperCore

@Suite("Studio Window Loopback-Only Navigation Policy")
struct StudioWindowPolicyTests {
    @Test("Allows loopback 127.0.0.1 and localhost URLs with explicit port")
    func allowsLoopbackUrlsWithPort() {
        let policy = StudioWindowPolicy()
        #expect(policy.evaluate(urlString: "http://127.0.0.1:54321/") == .allow)
        #expect(policy.evaluate(urlString: "http://127.0.0.1:54321/auth?challenge=abc") == .allow)
        #expect(policy.evaluate(urlString: "http://localhost:8080/") == .allow)
    }

    @Test("Blocks external hosts, RFC1918 LAN IPs, cloud metadata, and dangerous schemes")
    func blocksPrivateRfc1918MetadataExternalAndSchemes() {
        let policy = StudioWindowPolicy()
        let blocked = [
            "https://example.com",
            "https://example.com:443/",
            "http://example.com:8080/",
            "http://172.16.0.1/",
            "http://172.16.0.1:8080/",
            "http://10.0.0.5:8080/",
            "http://169.254.169.254/",
            "http://169.254.169.254:80/latest/meta-data/",
            "http://[::ffff:169.254.169.254]:80/",
            "http://metadata.google.internal:80/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<h1>hi</h1>",
            "about:blank",
            "http://127.0.0.1/",
            "https://127.0.0.1:54321/",
            "http://user:pass@127.0.0.1:54321/",
            "http://127.0.0.1:54321/\r\nX-Inject: 1",
        ]
        for url in blocked {
            #expect(!policy.evaluate(urlString: url, isMainFrame: true).isAllowed, "Must block \(url)")
        }
        // Empty subframes may use about:blank
        #expect(policy.evaluate(urlString: "about:blank", isMainFrame: false).isAllowed)
    }

    @Test("Enforces optional allowedPorts allowlist")
    func enforcesOptionalAllowedPorts() {
        let policy = StudioWindowPolicy(allowedPorts: [54321, 54322])
        #expect(policy.evaluate(urlString: "http://127.0.0.1:54321/") == .allow)
        #expect(policy.evaluate(urlString: "http://localhost:54322/auth") == .allow)
        #expect(!policy.evaluate(urlString: "http://127.0.0.1:9999/").isAllowed)
    }
}
