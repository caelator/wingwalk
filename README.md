<div align="center">

# wingwalk

**Walk out onto the wing and repair whatever you're running mid-flight.** · **[walkthewing.com](https://walkthewing.com)**

Point `wingwalk` at any native desktop app, browser tab, container sandbox, or **live-streamed SSH remote machine** — draw a box around anything broken (or record `● Watch Me` with voice), let your local **multi-CLI AI council** diagnose and deliberate with an adversarial Murderboard, inspect a Myers unified diff under risk-tiered FIDO2/WebAuthn WYSIWYS gates, and atomically apply, verify, and undo with durable disk backups.

[![Pure Rust](https://img.shields.io/badge/Rust-edition_2024_workspace_(19_crates)-orange?style=flat-square)](Cargo.toml)
[![Safe Rust](https://img.shields.io/badge/unsafe-forbidden-brightgreen?style=flat-square)](src/lib.rs)
[![License](https://img.shields.io/badge/license-MIT_OR_Apache--2.0-blue?style=flat-square)](LICENSE-MIT)
[![Platform](https://img.shields.io/badge/egui_0.31-wgpu_Metal_%C2%B7_Vulkan_%C2%B7_DX12-6366f1?style=flat-square)](crates/wingwalk-gpu/src/lib.rs)

</div>

---

## See It in Action

### 1. Draw a Box Around Any UI Bug (`Select Area` · `Cmd/Ctrl + Shift + S`)
![Wingwalk Select Area Marquee Overlay](assets/select-area-dark.png)

### 2. Multi-AI Council Diagnosis + Dissent-First Murderboard & Self-Repair
| 3-Seat Council with 2x Retina Vision Attached | Live Guarded Self-Repair Pipeline |
|---|---|
| ![Wingwalk 3-Seat Council Callout](assets/callout-council-dark.png) | ![Wingwalk Live Repair Progress](assets/repair-progress-dark.png) |

### 3. Background Continuation (Keep Working While It Fixes)
![Wingwalk Background Activity Pill in Light Mode](assets/background-pill-light.png)

---

## Architecture (v2 Modular Workspace)

Wingwalk v2 is organized as a strict acyclic **19-crate Rust workspace** (`#![forbid(unsafe_code)]` enforced workspace-wide), paired with a **SwiftPM macOS helper**, a **TypeScript `web/` monorepo**, and standalone **fuzzing & ChaosAgent security ratchet gates**.

```mermaid
flowchart TD
    L0["L0: wingwalk-protocol · wingwalk-tokens · design/tokens.json"]
    L1["L1: wingwalk-core · wingwalk-egui"]
    L2["L2: wingwalk-sandbox · wingwalk-auth · wingwalk-media · wingwalk-platform · wingwalk-watch · wingwalk-nmh"]
    L3["L3: wingwalk-council · wingwalk-repair · wingwalk-bridge · wingwalk-gpu · wingwalk-transports"]
    L4["L4: wingwalk-studio · wingwalk (facade)"]
    L5["L5: wingwalk-cli (wingwalk) · wingwalk-app (wingwalk-app)"]

    L0 --> L1 --> L2 --> L3 --> L4 --> L5
```

### Canonical Binaries & Components

| Component | Path | Role |
|---|---|---|
| **`wingwalk` CLI** | [`crates/wingwalk-cli`](crates/wingwalk-cli) | Canonical CLI (`app`, `init`, `serve`, `key`, `security`, `nmh-install`, `migrate`, `clean`). |
| **`wingwalk-app`** | [`crates/wingwalk-app`](crates/wingwalk-app) | Thin Studio launcher owning a single multi-thread Tokio runtime (never calls `rt.enter()` on the GUI thread), running startup migration & orphan GC. |
| **`wingwalk-nmh`** | [`crates/wingwalk-nmh`](crates/wingwalk-nmh) | Chrome/Chromium/Arc/Brave Native Messaging Host (4-byte native-endian framed stdio <-> `0o600` UDS/loopback bridge). |
| **`wingwalk` facade** | [`src/lib.rs`](src/lib.rs) | Re-exports modular crates + 2-line embeddable `WingwalkPlugin` (`egui` feature, fail-closed in release unless `--features release-embed`). |
| **SwiftPM Native Helper** | [`swift/WingwalkHelper`](swift/WingwalkHelper) | Native macOS helper (`wingwalk-helper`) providing ScreenCaptureKit, on-device `SFSpeechRecognizer`, out-of-process `WKWebView`, tray status item (`--token-stdin`), and `WWP2` binary UDS IPC. |
| **TypeScript Web Monorepo** | [`web/`](web/) | 5 shared zero-dep packages (`tokens`, `protocol`, `bridge-client`, `ui-kit`, `watch-browser`) powering 4 esbuild apps (`extension`, `widget`, `auth-page`, `studio-ui`). |
| **Fuzz & Ratchet Gates** | [`fuzz/`](fuzz/) · [`.chaosagent/rules/`](.chaosagent/rules/) | 7 adversarial parser/protocol fuzz targets + 14 custom ChaosAgent security ratchet rules (`WW-SEC-001..014`). |

---

## Quickstart

### 2-Line Native `egui` Plugin Embed

Add `wingwalk` to `Cargo.toml`:

```toml
[dependencies]
wingwalk = { git = "https://github.com/caelator/wingwalk" }
```

Drop it into any `eframe::App` in **2 lines** (fails closed to a zero-overhead no-op in `--release` unless `--features release-embed` is enabled; set `WINGWALK_DISABLED=1` to disable at runtime):

```rust
// On startup:
let mut wingwalk = wingwalk::WingwalkPlugin::auto();

// Inside eframe::App::update(ctx, _frame):
let commands = wingwalk.ui(ctx);
```

### Canonical CLI & Studio Workflows

```bash
# Initialize a hardened v2 wingwalk.toml for your workspace
cargo run -p wingwalk-cli --bin wingwalk -- init

# Start the Protocol v2 loopback HTTP/SSE bridge (FIDO2/WebAuthn Strict by default)
cargo run -p wingwalk-cli --bin wingwalk -- serve --workspace .

# Migrate legacy v1 ~/.config/wingwalk files losslessly (supports --dry-run)
cargo run -p wingwalk-cli --bin wingwalk -- migrate --dry-run

# Install pinned Native Messaging Host manifests for Chrome/Chromium/Arc/Brave
cargo run -p wingwalk-cli --bin wingwalk -- nmh-install \
  --extension-id <32-char-id> --binary /usr/local/bin/wingwalk-nmh

# Run clean-room pre-push audit or prune orphaned dead-PID worktrees & expired backups
cargo run -p wingwalk-cli --bin wingwalk -- security audit --workspace .
cargo run -p wingwalk-cli --bin wingwalk -- clean --workspace .

# Launch the Studio desktop runtime
cargo run -p wingwalk-app --bin wingwalk-app -- .
```

### Root Facade Feature Flags

| Feature | Default | Enables |
|---|---|---|
| `egui` | Yes | Stateless MVU `wingwalk_egui` overlay + `wingwalk::WingwalkPlugin`. |
| `gpu` | No | `wingwalk_gpu` (`wgpu` WGSL NV12/RGBA compositors + double-buffered async readback). |
| `transports` | No | `wingwalk_transports` (strict host-key pinned SSH ControlMaster, bounded VT/PTY, device stream). |
| `bridge` | No | `wingwalk_bridge` (Protocol v2 localhost HTTP/SSE bridge) + `wingwalk_nmh`. |
| `studio` | No | `bridge` + `gpu` + `transports` + `wingwalk_studio` (`StudioActor` + strict-CSP `StudioShellHost`). |
| `release-embed` | No | Explicitly opts in to rendering `WingwalkPlugin` in `--release` builds (fail-closed by default). |
| `all` | No | `egui` + `studio`. |

---

## Security & Trust Model

`wingwalk` is built explicitly for **sovereign developer workstations and trusted local repositories**. Every boundary is fail-closed:

1. **Workspace-Wide `#![forbid(unsafe_code)]`** enforced across all 19 workspace crates and `fuzz/`.
2. **Default-Deny OS Sandboxing (`wingwalk-sandbox`):** macOS Seatbelt `(deny default)` + Linux `bwrap --unshare-net`, per-job credential-injecting Egress Proxy blocking SSRF/RFC1918/metadata IPs, `env_clear()` secret scrubbing, process-group watchdogs, and 128-bit nonce-fenced telemetry envelopes.
3. **FIDO2/WebAuthn Hardware Gates (`wingwalk-auth` & `wingwalk-bridge`):** Verified `packed`/`fido-u2f` attestation chains, strict monotonic counters, origin/site-scoped sessions with 8h workday cap & 1h idle expiry, PKCE `POST /api/auth/result`, WYSIWYS `/auth` challenge inspection, separate API/SSE permit pools, and hardened `git verify-commit HEAD` verification before Gate-2 deploys.
4. **Deterministic Diff, Merkle Snapshot & Durable Undo (`wingwalk-repair`):** Real Myers $O(ND)$ unified diffs (`git apply --check -` compatible), SHA-256 Merkle snapshots catching `.git` & worktree `gitdir:`/`commondir` tampering, TOCTOU digest checks before atomic promote, `0o600` NDJSON WAL + streaming disk backups surviving relaunch, and 3-way conflict detection on undo.
5. **Risk-Tiered Human-Factors Friction (`wingwalk-protocol` & `wingwalk-egui`):** Graduated `T0`–`T3` classification, dissent-first Murderboard objections with mandatory typed `OVERRIDE`/`APPLY` confirmation phrases, and immediate sensor teardown on profile switches.

---

## Local Verification

All verification runs locally via [`scripts/verify-local.sh`](scripts/verify-local.sh) (zero hosted `.github/workflows/` CI):

```bash
./scripts/verify-local.sh --tier a   # Fast check (<15s): fmt, unit tests, web, swift, ratchet
./scripts/verify-local.sh --tier b   # Pre-push (<45s): workspace clippy -D warnings, full tests, ChaosAgent
./scripts/verify-local.sh --tier c   # Full suite: --all-features, --no-default-features, fuzz, docs
./scripts/verify-local.sh --tier d   # Release fail-closed & clean-room hygiene checks
```

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
