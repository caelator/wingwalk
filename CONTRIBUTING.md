# Contributing to `wingwalk`

Thank you for helping make local apps self-diagnosing and self-repairing!

Please review [`CONSTITUTION.md`](CONSTITUTION.md) before opening a pull request — it defines our non-negotiable Tier-0B security red lines, live surfaces, and fail-closed verification gates.

## Requirements

- **Rust `1.88+`** (`edition = "2024"`, resolver `3`)
- **Node.js `22+` / `npm`** for `web/` (zero runtime dependencies; devDeps: `esbuild`, `typescript`, `@types/node`)
- **macOS 13+ & Swift `6.0+`** for `swift/WingwalkHelper` native helper builds and Swift Testing checks
- **`chaosagent` CLI** for declarative security ratchet verification (`WW-SEC-001..028`) — mandatory in Tiers B, C, and D
- A working `wgpu` backend (Metal on macOS, Vulkan/Lavapipe on Linux, DX12/Vulkan on Windows) for `--all-features` GPU tests
- Optional: `sccache` (auto-detected by `scripts/verify-local.sh` alongside shared `CARGO_TARGET_DIR`)

## Repository Layout (Acyclic 19-Crate Workspace + Polyglot Surfaces)

| Layer / Surface | Paths |
|---|---|
| **L0 (Leaves)** | `design/tokens.json`, `crates/wingwalk-protocol`, `crates/wingwalk-tokens` |
| **L1** | `crates/wingwalk-core`, `crates/wingwalk-egui` |
| **L2** | `crates/wingwalk-sandbox`, `crates/wingwalk-auth`, `crates/wingwalk-media`, `crates/wingwalk-platform`, `crates/wingwalk-watch`, `crates/wingwalk-nmh` |
| **L3** | `crates/wingwalk-gpu`, `crates/wingwalk-council`, `crates/wingwalk-repair`, `crates/wingwalk-bridge`, `crates/wingwalk-transports` |
| **L4** | `crates/wingwalk-studio`, `src/lib.rs` (root `wingwalk` facade) |
| **L5 (Binaries)** | `crates/wingwalk-cli` (`wingwalk`), `crates/wingwalk-app` (`wingwalk-app`) |
| **Swift Helper** | `swift/WingwalkHelper` (`WingwalkHelperCore`, `wingwalk-helper`, `WingwalkHelperCoreTests`) |
| **Web Monorepo** | `web/packages/{protocol,design-tokens,bridge-client,dom-telemetry,overlay-ui}`, `web/apps/{studio-ui,auth-page,extension,widget}`, `web/test/` |
| **Security & Scripts** | `.chaosagent/rules/ww_sec_*.toml` (`WW-SEC-001..028`), `fuzz/`, `tests/`, `scripts/` |

## Local Verification Gates (Zero Hosted CI)

`.github/workflows/` is permanently forbidden. Run checks locally via [`scripts/verify-local.sh`](scripts/verify-local.sh) (shares `CARGO_TARGET_DIR` automatically):

```bash
./scripts/verify-local.sh --tier a   # Fast inner loop: fmt, --lib, web, swift, ratchet --strict
./scripts/verify-local.sh --tier b   # Pre-push (default, fail-closed): clippy -D warnings, matrix, v2_security_invariants, fuzz, web build, WW-SEC-001..028
./scripts/verify-local.sh --tier c   # Full suite: --all-features, --no-default-features, cargo doc, bash -n scripts/*.sh
./scripts/verify-local.sh --tier d   # Release: kill-switch tests, release Rust + Swift builds, clean-room hygiene
```

Individual polyglot checks during iteration:

```bash
npm --prefix web run typecheck && npm --prefix web test && npm --prefix web run build
swift test --package-path swift/WingwalkHelper --enable-swift-testing --disable-xctest
/bin/bash -n scripts/*.sh
chaosagent ratchet verify --strict
chaosagent audit --repo . --packs custom --fail-on low
```

## Security & Clean-Room Rules

1. `#![forbid(unsafe_code)]` (`[lints] workspace = true`) is enforced across all 19 workspace crates and `fuzz/`.
2. Child AI CLIs must always be spawned through `wingwalk_sandbox::scrubbed_command_with_home` (`crates/wingwalk-sandbox`) with default-deny OS confinement (Seatbelt / `bwrap`) — never modify permissions on the user's real `$HOME`.
3. Never persist bearer tokens in `localStorage`/`sessionStorage`, pass `--token` via CLI argv, put PKCE `resultVerifier` in URL query strings, use `innerHTML`/`eval`/inline `<script>`/`<style>` (`WW-SEC-020`), or use `codesign --deep` (`WW-SEC-014`).
4. Keep `design/tokens.json` in sync across `wingwalk-tokens` and `@wingwalk/design-tokens` (`npm --prefix web run generate:tokens`).
5. Every fixed security or parser bug must add a ChaosAgent ratchet rule (positive + negative fixtures) under `.chaosagent/rules/` (`WW-SEC-001..028+`).
6. Never commit `HANDOFF.md`, private workspace/vendor paths, RFC1918 LAN IPs, API tokens, or retired legacy directories (`extension/`, `swift/wingwalk-helper/`).
