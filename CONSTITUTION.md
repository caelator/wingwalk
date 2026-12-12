# Wingwalk Repository Constitution (Tier-0B · `v0.2.x`)

> Governs all work in `wingwalk` alongside the global Tier-0A System Constitution.
> Any violation of a red line below is a release-blocking defect.

## 1. Mission & Five Canonical Live Surfaces

`wingwalk` is a sovereign, local-first visual diagnosis and guarded self-repair platform for trusted developer workstations and local repositories. All five user-facing surfaces share one protocol (`v2`, `X-Wingwalk-Protocol: 2`), one design-token source (`design/tokens.json`), and one fail-closed approval model (`T0`–`T3`):

1. **Embeddable `egui` Overlay (`wingwalk-egui` / `wingwalk` facade):** Lean default (`egui` feature), fails closed to a zero-overhead no-op in `--release` unless `--features release-embed` is explicitly enabled (and honors `WINGWALK_DISABLED=1`).
2. **Native macOS Studio App & SPA (`wingwalk-app`, `wingwalk-studio`, `web/apps/studio-ui`, `swift/WingwalkHelper`):** Single multi-thread Tokio runtime (never calls `rt.enter()` on GUI threads), canonical `http://localhost:<port>` shell host, out-of-process `WKWebView` / `ScreenCaptureKit` / `VideoToolbox` / on-device `SFSpeechRecognizer` / tray helper.
3. **Protocol v2 Loopback HTTP/SSE Bridge & WYSIWYS Auth (`wingwalk-bridge`, `web/apps/auth-page`):** Custom zero-framework Tokio HTTP/SSE server bound strictly to ephemeral loopback ports (`0`), with strict-CSP `/auth` hardware-key confirmation served via `http://localhost:<port>/auth` (reverse-proxying `/api/auth/{challenge-info,verify,enroll/verify}`).
4. **Chrome MV3 Browser Extension & Native Messaging Host (`web/apps/extension`, `wingwalk-nmh`):** Minimal permissions (`activeTab`, `nativeMessaging`, loopback-only `host_permissions`; never `<all_urls>`), 4-byte native-endian length-framed stdio NMH pinned to explicit 32-character extension IDs.
5. **Sandboxed Cross-Origin Widget (`web/apps/widget`, `/widget-frame.html`):** `<wingwalk-bubble>` closed Shadow DOM hosting a cross-origin sandboxed `<iframe>`, holding zero bearer tokens and exposing zero privileged `.api()` helper in host-page JS memory.

## 2. Non-Negotiable Security Red Lines (Fail-Closed)

1. **Memory Safety:** `#![forbid(unsafe_code)]` (`[lints] workspace = true`) across all 19 Rust workspace crates and `fuzz/`. Zero `allow(unsafe_code)` opt-outs.
2. **Zero Client Secret Leakage & Strict Web Hygiene:**
   - Zero `localStorage`/`sessionStorage` token persistence, zero `#wingwalk=` or `?token=` query-string auth, zero `new EventSource(`.
   - Zero runtime npm dependencies in `web/`; zero `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, or `new Function`.
   - Zero inline `<script>` or `<style>` blocks in HTML pages (`WW-SEC-020`); strict CSP on every document.
   - Tokens live strictly in JS closure memory (`studio-ui`) or `chrome.storage.session` (`TRUSTED_CONTEXTS` only).
   - Helper bearer tokens are passed strictly via `--token-stdin` or `0o600` `WWP2` Unix domain sockets (`LOCAL_PEERCRED` UID + required PID) — never via CLI argv `--token`.
3. **Ephemeral Loopback Only:** Bridge binds to OS-assigned port `0` (`localhost` / `127.0.0.1`). No hardcoded default bridge port may ever be reintroduced.
4. **Hardware-Backed FIDO2/WebAuthn WYSIWYS Gates:**
   - `WebAuthnConfig::default().mode = WebAuthnMode::Strict` with `AuthTier::HardwareKeyStrict`; legacy unattested keys are rejected under strict tier.
   - First-key enrollment requires a single-use `enroll_bootstrap_token` (`ct_eq`, `403` when unconfigured); subsequent enrollments require an active session plus Gate 2 (`T3`) approval.
   - RFC 7636 S256 PKCE `resultVerifier` stays strictly in caller memory and is submitted only to `POST /api/auth/result` (`GET` returns `405`) — never placed in URL query strings.
   - `/auth` never auto-fires `navigator.credentials.get()` on page load and enforces arming dwell on elevated (`T2`/`T3`, deploy, revert) actions.
   - Client mutating RPCs route through `AuthGateMachine` and never treat unhandled HTTP `202` gate challenges as success.
5. **Default-Deny OS Sandboxing & Secret Scrubbing:**
   - macOS Seatbelt `(deny default)` and Linux `bwrap` (`--proc /proc --dev /dev --unshare-ipc --unshare-uts --cap-drop ALL`, `--unshare-net` on verify builds).
   - Spawn child AI CLIs strictly through `wingwalk_sandbox::scrubbed_command_with_home` (`env_clear()` + safe absolute `PATH`). Never `chmod 0o700` the user's real `$HOME` or `$HOME/.config`.
   - `EgressCredentialProxy` rejects `CONNECT` (`405`) and refuses un-overridden plaintext internet calls; any `upstream_override` must be loopback.
   - Kill full process groups (`-pgid`) on timeout/cancel and bound output drain so orphaned grandchildren never wedge callers.
   - Fence untrusted telemetry with randomized 128-bit nonce delimiters (`<UNTRUSTED_TELEMETRY_JSON>`), neutralizing closing tags case-insensitively.
6. **Zero Untrusted Binary/Asset Hijack:** Release builds never probe `<cwd>` or `<workspace>` for `wingwalk-helper` or `web/dist/` bundles. Private config/key/socket files enforce non-symlink `O_NOFOLLOW`, regular-file/socket `fstat`, owner UID, and `0o600`/`0o700` permissions.
7. **SSRF & Navigation Containment:** Validate initial URLs and HTTP redirects across egress proxy, surface connections, `WKWebView` (`BrowserNavigationPolicy`, `StudioWindowPolicy` pinned to exact loopback port), and `video-mirror`. Unconditionally block cloud metadata (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`, metadata hostnames), link-local (`fe80::/10`), deprecated site-local (`fec0::/10`), and IPv6 transition prefixes (`64:ff9b::/96`, `::a.b.c.d`, `::ffff:0:a.b.c.d`, `2002::/16`, `2001::/32`).
8. **Strictly On-Device Speech Recognition:** `SFSpeechRecognizer` enforces `requiresOnDeviceRecognition = true` with zero cloud fallback and a dedicated serial background `OperationQueue` (never `OperationQueue.main`).
9. **Guarded Self-Repair & Undo Atomicity:** Stage repairs in isolated git worktrees after upfront path validation; produce Myers unified diffs; enforce Merkle snapshot and TOCTOU SHA-256 verification before promote; maintain `0o600` NDJSON WAL + disk backups; default `auto_test_in_worktree = false`; require hardened `git verify-commit` on signed HEAD policies; return `501` if `deploy_cmd` is unconfigured.
10. **Extension & Telemetry Boundaries:** MV3 background requires exact `sender.id === extensionId` (fail-closed on `undefined`) and restricts all admin/mutating verbs (`UNLOCK`, `LOCK`, `SET_BRIDGE_URL`, `PIN_ORIGIN`, `STAGE_REPAIR`, `APPROVE_DIFF`, `REJECT_DIFF`, `REVERT`, `DEPLOY`, `DELETE_SESSION`) to trusted extension contexts (`sender.tab == null`). `validateWatchEvent` explicitly validates and bounds all 18 event kinds. `Panic Discard` atomically deletes all `media_chunks` rows and metadata from IndexedDB. Redaction traverses `composedPath()` across open Shadow DOM.

## 3. Zero Hosted CI & Fail-Closed Local Verification

- **Zero Hosted CI:** `.github/workflows/` is permanently forbidden.
- **Canonical Gate Script:** `scripts/verify-local.sh --tier <a|b|c|d>` runs all checks locally:
  - **Tier A** (fast inner loop): `cargo fmt --check`, `--workspace --lib`, web typecheck+test, Swift tests, `chaosagent ratchet verify --strict`.
  - **Tier B** (default pre-push): Tier A + `clippy --all-targets --all-features -D warnings`, facade feature matrix (`--no-default-features`, `--all-features`), canonical bins, `flightdeck` example, `v2_security_invariants`, offline fuzz suite, `web` build, strict `chaosagent audit --packs custom --fail-on low` (`WW-SEC-001..028`, **0 findings**).
  - **Tier C** (full suite): Tier B + full workspace tests (`--all-features` & facade `--no-default-features`), `cargo doc --no-deps`, `bash -n scripts/*.sh`.
  - **Tier D** (release): Tier C + release fail-closed kill-switch tests (`wingwalk-egui` + `wingwalk`), release Rust + Swift builds, clean-room hygiene checks.
- **Fail-Closed Gate Invariant:** Tiers B, C, and D MUST exit non-zero (`1`) whenever `chaosagent` is absent or (on macOS) whenever `swift` is absent. Never mark a missing required security gate as PASS.
- **Build Velocity (Clause 3):** Share `CARGO_TARGET_DIR` across worktrees/invocations and enable `sccache` automatically when installed. Batch multi-target builds.
- **Regression Ratchets:** Every fixed P0/P1 vulnerability class receives a permanent ChaosAgent declarative rule with positive and negative fixtures under `.chaosagent/rules/` (`WW-SEC-001..028`).

## 4. Packaging & Atomic macOS Deployment

- Bundle layout uses distinct APFS-safe binary names: `Contents/MacOS/Wingwalk` (`CFBundleExecutable`), `wingwalk-cli`, `wingwalk-nmh`, and `wingwalk-helper`, plus `Contents/Resources/{AppIcon.icns,studio-ui,auth-page,extension,widget}`.
- Always sign **inside-out** with minimal entitlements — **never** use `codesign --deep` (`WW-SEC-014`). Run `codesign --verify --strict` on every signed binary (including `~/.cargo/bin` copies) and on the `.app` bundle.
- Stage inside the target Applications directory and perform an atomic same-filesystem swap preserving `Wingwalk.app.prev` for rollback.
- Never allow missing `swift` toolchain to silently produce an incomplete bundle; include `design/tokens.json` in web staleness checks.

## 5. Human-Factors, Design Tokens & Telemetry Truthfulness

- `design/tokens.json` is the single source of truth for Rust (`wingwalk-tokens`) and web (`@wingwalk/design-tokens`), emitting color, risk-tier, sensor, spacing, radii, typography scale (`--ww-text-*-{size,lh,weight}`), and touch target (`--ww-target-touch: 44px`) variables.
- All themes (`dark`, `light`, `high_contrast`) maintain WCAG 2.2 AA contrast (`>= 4.5:1`), responsive containment (`scrollWidth <= clientWidth` at `1440×900` and `390×844`), and `>= 44×44px` mobile hit targets.
- UIs must be truthful: never report SSE, bridge, surface, or mic state as live until confirmed; display freshness age, explicit error/retry states, `diffTruncated` warnings, and inline approval block reasons; never swallow API errors silently.
- Never commit `HANDOFF.md`, private vendor paths, RFC1918 LAN IPs, credentials, or retired legacy directories (`extension/`, `swift/wingwalk-helper/`).
