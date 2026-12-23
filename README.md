<div align="center">

# wingwalk

**Walk out onto the wing and repair whatever you're running mid-flight.** · **[walkthewing.com](https://walkthewing.com)**

Wingwalk helps developers capture a problem, ask configured AI providers for a diagnosis, review a proposed diff and verify it in isolation before changing local files. See the [RC2 remediation plan](RC2-REMEDIATION.md) for the release criteria and remaining hardware checks, and the [earlier production plan](PRODUCTION-PLAN.md) for the initial work.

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

Wingwalk v2 (`0.2.1`) is organized as a strict acyclic **19-crate Rust workspace** (`#![forbid(unsafe_code)]` enforced via `[lints] workspace = true`), paired with a **SwiftPM macOS helper**, a **TypeScript `web/` monorepo**, standalone **fuzzing & ChaosAgent security ratchet gates**, and a repository constitution ([`CONSTITUTION.md`](CONSTITUTION.md)).

```mermaid
flowchart TD
    L0["L0: wingwalk-protocol · wingwalk-tokens · design/tokens.json"]
    L1["L1: wingwalk-core · wingwalk-egui"]
    L2["L2: wingwalk-sandbox · wingwalk-auth · wingwalk-media · wingwalk-platform · wingwalk-watch · wingwalk-nmh"]
    L3["L3: wingwalk-gpu · wingwalk-council · wingwalk-repair · wingwalk-bridge · wingwalk-transports"]
    L4["L4: wingwalk-studio · wingwalk (root facade)"]
    L5["L5: wingwalk-cli (wingwalk) · wingwalk-app (wingwalk-app)"]

    L0 --> L1 --> L2 --> L3 --> L4 --> L5
```

### Canonical Binaries & Components

| Component | Path | Role |
|---|---|---|
| **`wingwalk` CLI** | [`crates/wingwalk-cli`](crates/wingwalk-cli) | Canonical CLI (`app`, `init`, `serve`, `key`, `security`, `nmh-install`, `migrate`, `clean`, `reconcile-deploy`). |
| **`wingwalk-app`** | [`crates/wingwalk-app`](crates/wingwalk-app) | Thin Studio launcher owning a single multi-thread Tokio runtime (never calls `rt.enter()` on the GUI thread), running startup migration & orphan GC. |
| **`wingwalk-nmh`** | [`crates/wingwalk-nmh`](crates/wingwalk-nmh) | Chrome/Chromium/Arc/Brave Native Messaging Host (4-byte native-endian framed stdio <-> `0o600` UDS/loopback bridge). |
| **`wingwalk` facade** | [`src/lib.rs`](src/lib.rs) | Re-exports modular crates + 2-line embeddable `WingwalkPlugin` (`egui` feature, fail-closed in release unless `--features release-embed`). |
| **SwiftPM Native Helper** | [`swift/WingwalkHelper`](swift/WingwalkHelper) | Native macOS helper (`wingwalk-helper`) providing ScreenCaptureKit, on-device `SFSpeechRecognizer`, out-of-process `WKWebView`, tray status item (`--token-stdin`), and `WWP2` binary UDS IPC. |
| **TypeScript Web Monorepo** | [`web/`](web/) | 5 shared zero-dep packages (`@wingwalk/design-tokens`, `@wingwalk/protocol`, `@wingwalk/bridge-client`, `@wingwalk/overlay-ui`, `@wingwalk/dom-telemetry`) powering 4 esbuild apps (`extension`, `widget`, `auth-page`, `studio-ui`). |
| **Fuzz & Ratchet Gates** | [`fuzz/`](fuzz/) · [`.chaosagent/rules/`](.chaosagent/rules/) | 7 adversarial parser/protocol fuzz targets + 46 custom ChaosAgent security ratchet rules (`WW-SEC-001..046`). |
| **Repo Constitution** | [`CONSTITUTION.md`](CONSTITUTION.md) | Tier-0B invariants, red lines, fail-closed verification rules, and atomic macOS deployment policy. |

---

## Quickstart

### Native `egui` integration

Add `wingwalk` to `Cargo.toml`.

```toml
[dependencies]
wingwalk = { git = "https://github.com/caelator/wingwalk" }
```

Create the overlay once and render it each frame. Release builds require the `release-embed` feature. Set `WINGWALK_DISABLED=1` to disable rendering at runtime.

```rust
// On startup:
let mut wingwalk = wingwalk::WingwalkPlugin::auto();

// Inside eframe::App::update(ctx, _frame):
let commands = wingwalk.ui(ctx);
```

The host must dispatch the returned `WingwalkUiCommand` values to its runtime and feed snapshots back through `state_mut()`. The overlay handles only local UI transitions.

### Start Studio from source

Use a trusted checkout with Rust 1.88 or newer and a Node version supporting TypeScript type stripping. Run these commands from the Wingwalk repository. Set `PROJECT` to a separate trusted directory. These environment variables point at the UI you just built, including when Cargo uses a shared target directory.

```bash
npm --prefix web ci
npm --prefix web run build
export WINGWALK_STUDIO_UI_DIR="$PWD/web/dist/studio-ui"
export WINGWALK_AUTH_PAGE_DIR="$PWD/web/dist/auth-page"
export WINGWALK_WIDGET_DIR="$PWD/web/dist/widget"
export PROJECT="/absolute/path/to/project"
cargo run --locked -p wingwalk-cli --bin wingwalk -- init --workspace "$PROJECT"
cargo run --locked -p wingwalk-cli --bin wingwalk -- serve --workspace "$PROJECT" --sim
```

Skip `init` for an existing project configuration. Open the printed `shellUrl` using `localhost`. The API listener uses a separate port. Both `serve` and `app` default to strict authentication, simulation and disabled mutations. For a disposable demo with no security key, use `app --headless --sim --webauthn-mode off --workspace "$PROJECT" --config-dir "$DEMO_CONFIG"` with an empty private temporary config directory. This exposes a development token to the local shell. Keep mutation access disabled for this demo.

### Unlock and authorize live work

When switching a passkey-only installation to hardware-only authentication, preserve the current store. If startup reports no eligible hardware credential, choose a new, unused private filename such as `keys_path = "hardware-keys.toml"` under `[webauthn]`. Configure hardware attestation trust and restart for enrollment. Keep the old file for the old policy. A mixed store with an eligible hardware key can continue to use it. A concurrent enrollment or a busy credential store may require a fresh ceremony after the other writer finishes.

1. Set `[webauthn].trust_anchors_pem_path` to the trusted authenticator certificate bundle, or configure `pinned_leaf_fingerprints_sha256`. Relative certificate paths resolve inside the project. Set `keys_path` only to a TOML filename directly under the private config directory. The launcher's explicit `--webauthn-mode` controls enforcement and defaults to strict even if the project requests a lower setting.
2. Restart Studio. On first registration follow the shell link to `/auth?enroll=1` and enter the single-use code from the private file identified by `enrollmentFile`. Keep that file private. Complete the key ceremony, unlock, and check the selected workspace. Restart to change bridge, authentication or council policy.
3. In `wingwalk.toml`, enable only trusted providers. An installed executable alone does not enable a seat. The example below uses one configured seat for parallel diagnosis. Choose the adapter you have tested. A Murderboard requires multiple available seats.

```toml
[[council.seats]]
id = "local-review"
adapter = "codex"
enabled = true
timeout_secs = 90
```

Live commands run with an isolated home and no direct network access. On macOS the launching operator can set `WINGWALK_COUNCIL_PROXY_PORT` to a dedicated, restricted loopback proxy which must enforce approved provider destinations and supply any required credentials. Verify provider compatibility first. On Linux the CLI runs in an isolated network namespace. Keychain-only adapters remain unavailable without explicit opt-in. Antigravity discovery accepts only `agy-guard`. No provider login is automatic.

Image requests require a provider that accepts the supplied evidence. Retries use the same evidence. In a panel review, the selected supporting provider must remain available to write the proposed fix. A malformed vote, inconsistent blocker or missing writer can stop this workflow.

4. Keep `repair.isolated_worktree` and `repair.require_diff_approval` enabled. Configure `verify_cmd` and `build_cmd` as argument arrays for your project. Studio runs both after approval even if automatic testing was requested. Enable mutations only for the intended trusted workspace.

```bash
cargo run --locked -p wingwalk-cli --bin wingwalk -- app --workspace "$PROJECT" --live --allow-mutations
```

Checks run on a disposable copy. For a Git project, start from a valid commit and keep the index clean. A worktree creation failure stops staging. If the workspace inputs, file modes or checkout change after staging, review and restage the change. Checks exclude Git control data, private `.wingwalk/` state, `target/` and `node_modules/`. Tracked files there, symlink inputs and source files missing from isolated staging can prevent verification. An untracked `wingwalk.toml` can be copied separately to the offline verifier. New outputs in `dist/`, `.build/`, `.pytest_cache/`, `__pycache__/`, `build/` and `coverage/` stay in the disposable copy. Existing staged inputs remain protected.

Explain a problem and stage a fixable diagnosis. Simulation requires explicit manual edits. Review the digest, commands and risk. High-impact repairs require acknowledgment. Critical repairs also require `APPLY <canonicalId>`. A blocked review cannot be overridden. Undo preserves conflicts and retains recovery backups. Deleting a thread clears its transient data and keeps the repair journal. An applied repair can therefore return in undo history after restart. Private attachments are released when the active job exits. Older files under `journal/explain-media` are not removed by this upgrade.

For an older change, open **Jobs & undo** and choose **Load undo history**. Scan older pages, check the thread, generation and backup ID, then choose **Review undo** and **Confirm undo**. Complete the authorization prompt. Undo refuses conflicting edits. Undo overlapping changes newest first. New backups retain ordinary Unix permission bits. Check permissions manually for legacy backups whose original modes were never recorded. A missing original mode may require a private `0600` fallback.

API clients can POST `{}` to `/api/undo/history` and request another page with `{"after":"<next>"}`. Each page contains up to 25 records. Submit the exact `canonicalId`, `backupId` and `generation` to `/api/revert`. Refresh if an entry expired or was already restored.

Capture and Watch use separate 15-second leases tied to the authenticated session. Closing the controller or losing its heartbeat ends collection when the lease expires. Locking Studio releases its capture resources. Start a new Watch if the old one expired. A reconnecting controller can recover its own active Watch. Update the extension and Studio together. Custom clients must send a positive, contiguous `clientSeq` starting at 1 with each `POST /api/watch/event`. Retry the same event with the same sequence until `ackThrough` covers it. Send `{"watchId":"<id>"}` to `POST /api/watch/heartbeat` during quiet periods, well within the lease.

The deploy command runs **offline** on a separate copy of the committed Git tree. Commit the selected repair before using it. Configured checks run on another clean copy. With `require_signed_head = true`, supply a trusted `allowed_signers_path` for SSH signature verification. Network publishing and trees containing symlinks or submodules are unsupported.

If a deployment times out, check the target before starting another operation. Keep the same Studio tab open. Its session storage preserves the pending operation ID across refreshes. API clients should supply and reuse an `operationId` (16–80 letters, digits or hyphens). The journal records a claim before execution. Repeating a completed request returns its receipt. An unresolved claim blocks repeat execution under that ID, and a changed action requires a new ID. Closing the tab, changing the Studio origin or clearing browser storage can lose the pending ID. A new ID can run the command again.

### Recover a long-running operation

An offline success reports `offlineValidated: true` and `networkEnabled: false`. The legacy `deployed` field records command completion only. A proven failure to launch retires the reserved operation ID. For a genuinely uncertain command, follow [offline command reconciliation](docs/reconcile-deploy.md). Operator review records the outcome and keeps the ID spent. It never reruns the command.

Open **Jobs & undo** in Studio after a refresh, timeout or restart. Check the latest state and the session before submitting more work. A disconnected client does not stop the server. Cancellation is available during diagnosis, staging, verification and deployment checks. Once finalization or live writes begin, the operation must finish or be reconciled. A cancelled verification leaves the proposed repair in review.

Direct launch and ordinary folder selection use the `default` site, independently of the project label. Jobs remain scoped by canonical workspace, origin, site and key. To view an older job created under a named site, POST `{"workspace":"<absolute folder>","id":"<original site>"}` to `/api/studio/profile`, then unlock under that same site and key. Historical records are never merged by label. Reading job status, session lists, undo history or Studio state does not extend an idle login.

API clients can supply a random `operationId` on explain, stage, approve and deploy. Keep it until the outcome is known. Status calls require the same authenticated project, site and caller. An active cancellation must go to the originating Studio instance. Use an authenticated POST to these endpoints.

| Request | Response |
|---|---|
| `/api/jobs` with `{}` | Active and recent operations, newest first |
| `/api/jobs` with `{"operationId":"<id>"}` | State, phase, update time and whether cancellation is available |
| `/api/jobs/cancel` with `{"operationId":"<id>"}` | Current state. Check again until the operation reaches a terminal state. |

After a restart, Studio checks the worker lock and the corresponding backup or deployment receipt. **Interrupted** means the original worker ended without a confirmed finish. Reload the session and review the files. **Uncertain** means a change may have taken effect. Inspect the target, committed tree and undo history before issuing any new command. Studio never resumes external commands automatically. Completed job records describe an outcome at the time of execution. The session and current files determine what is available now.

### Storage and cleanup

Limits apply across projects sharing a journal. New work stops at a limit when deleting data could discard recovery evidence. Preserve the journal and resolve unfinished operations before trying to free space.

| Data | Retention and limits |
|---|---|
| Jobs | Up to 16 concurrent jobs, plus 256 recent terminal records for up to seven days. Uncertain records are kept separately. At 256 unresolved outcomes, new approvals and deployments stop. Status records omit prompts, patches, credentials, output and media. |
| Deployment receipts | Each completed command retains only hashed identifiers and its action digest for replay protection. There are 256 archive shards with up to 1,024 entries each. Unresolved claim files remain protected. New commands stop when a shard or the 1,024 loose receipt limit fills. |
| Repair log | At 16 MiB, rotation keeps up to 8 MiB of recent records plus the sequence, workspace generations and evidence needed by retained backups. An individual record cannot exceed 4 MiB. Recovery finishes a pending append or preserves a legacy incomplete tail in `wal.torn.ndjson`. Archive that file privately before retrying if a previous recovery already created it. Corrupt complete records block recovery. |
| Undo | The default expiry is seven days. New backups share limits of 4,096 directories, 65,536 files, 1 GiB of stored blobs and 64 MiB of metadata including growth reserves. A manifest is limited to 16 MiB. Recovery and undo remain available at the admission limit. |

Startup and `wingwalk clean --workspace "$PROJECT"` reclaim recognized abandoned staging directories and expired backups. They preserve live owners, leased undo entries, unfinished transactions and unknown files. If you launch with a custom config directory, pass `--journal-dir "$CONFIG_DIR/journal"` to clean. Earlier versions left image and speech copies in a shared journal without workspace ownership. To explicitly remove recognized expired private copies across **all projects in that journal**, add `--purge-legacy-media`. The default age is seven days and the minimum is 24 hours. Close older Wingwalk versions first.

### Capture and browser integration

- macOS screen, browser and on-device speech require the built `wingwalk-helper` and the corresponding OS permissions. Use the packaged helper or set `WINGWALK_HELPER_BIN` to its trusted absolute path. Capture requires a current frame. Watch narration uses the microphone only after permission is granted. Review and explicitly attach the timeline to a diagnosis.
- SSH screen capture requires an exact host, user and port match in a configured SSH site, a known host key, noninteractive authentication and `wingwalk-helper stream` available on the remote Mac. The feed is read-only. Device video requires an exact configured `frame_url` serving a supported fragmented MP4 stream. A static JPEG endpoint is insufficient.
- For the extension, allowlist its ID in `[bridge].extension_ids` and the exact target origins in `[[sites]].origins`. Install matching native host manifests with `wingwalk nmh-install --extension-id <id> --binary <absolute-path-to-wingwalk-nmh>`. The host discovers the current ephemeral listener through the private launch descriptor. Extension Watch collects DOM events. Studio handles microphone recording.
- Update the extension and Studio together. Chrome uses a bodyless POST for the extension's scoped handshake so Studio can verify its origin. Other clients continue to use GET.
- To embed the widget, add the exact parent origin, including any non-default port, to the active project's `[[sites]].origins`. The bundled iframe requests an origin-only referrer. Studio denies embedding when that referrer is missing or unlisted. This setting does not grant API access.

Preview migrations with `wingwalk migrate --dry-run` or `wingwalk migrate --workspace "$PROJECT" --dry-run`. For directory migration, resolve any reported invalid profile before retrying. Migration backups are kept in the config directory.

### Root Facade Feature Flags

| Feature | Default | Enables |
|---|---|---|
| `egui` | Yes | Lean stateless MVU `wingwalk_egui` overlay + `wingwalk::WingwalkPlugin` (plus `wingwalk_protocol` and `wingwalk_tokens`). |
| `runtime` | No | Core local runtime crates (`auth`, `core`, `council`, `media`, `platform`, `repair`, `sandbox`, `watch`). |
| `gpu` | No | `wingwalk_gpu` (`wgpu` WGSL NV12/RGBA compositors + double-buffered async readback). |
| `transports` | No | `wingwalk_transports` (strict host-key pinned SSH ControlMaster, bounded VT/PTY, device stream). |
| `bridge` | No | `runtime` + `wingwalk_bridge` (Protocol v2 localhost HTTP/SSE bridge) + `wingwalk_nmh`. |
| `studio` | No | `bridge` + `gpu` + `transports` + `wingwalk_studio` (`StudioActor` + strict-CSP `StudioShellHost` with `/auth` reverse proxy and `/widget-frame.html`). |
| `release-embed` | No | Explicitly opts in to rendering `WingwalkPlugin` in `--release` builds (fail-closed by default). |
| `all` | No | `egui` + `runtime` + `studio`. |

---

## Security & Trust Model

`wingwalk` is built explicitly for **sovereign developer workstations and trusted local repositories**. The following controls apply to that environment.

1. **Workspace-Wide `#![forbid(unsafe_code)]`** enforced across all 19 workspace crates and `fuzz/`.
2. **Default-Deny OS Sandboxing (`wingwalk-sandbox`):** macOS Seatbelt `(deny default)` + Linux `bwrap` (`--proc /proc --dev /dev --unshare-ipc --unshare-uts --cap-drop ALL`, `--unshare-net` on verify), fail-closed per-job Egress Proxy (`405` on `CONNECT`, loopback override only), `scrubbed_command_with_home` (`env_clear()`), full `-pgid` process-group watchdogs, and 128-bit nonce-fenced telemetry envelopes.
3. **FIDO2/WebAuthn Hardware Gates (`wingwalk-auth` & `wingwalk-bridge`):** `HardwareKeyStrict` default, fail-closed single-use bootstrap enrollment, verified `packed`/`fido-u2f` attestation chains, strict monotonic counters, origin/site-scoped sessions with 8h workday cap & 1h idle expiry, in-memory RFC 7636 S256 PKCE `POST /api/auth/result` (zero `?verifier=` in URL), auto-mounting WYSIWYS `http://localhost:<port>/auth` confirmation, separate API/SSE permit pools, and hardened `git verify-commit` when signed HEAD is required.
4. **Deterministic Diff, Merkle Snapshot & Durable Undo (`wingwalk-repair`):** Real Myers $O(ND)$ unified diffs (`git apply --check -` compatible), SHA-256 Merkle snapshots catching `.git` & worktree `gitdir:`/`commondir` tampering, TOCTOU digest checks before atomic promote, `0o600` NDJSON WAL + streaming disk backups surviving relaunch, and 3-way conflict detection on undo.
5. **Risk-Tiered Human-Factors Friction (`wingwalk-protocol` & `wingwalk-egui`):** Graduated `T0`–`T3` classification, dissent-first Murderboard objections with acknowledgment and typed `APPLY` confirmation for critical repairs, and immediate sensor teardown on profile switches.

---

## Build and preview the website

From the repository root, build the public homepage and preview it at [localhost:8000](http://127.0.0.1:8000/).

```bash
npm --prefix web run build:site
python3 -m http.server 8000 --bind 127.0.0.1 --directory web/dist-site
```

Edit [the website source](web/apps/website/) and rebuild to refresh the preview. The static output in `web/dist-site/` includes the product screenshots from `assets/`. Studio and the extension keep their own build in `web/dist/`.

## Local Verification

All verification runs locally via [`scripts/verify-local.sh`](scripts/verify-local.sh) (zero hosted `.github/workflows/` CI; Tiers B–D fail closed when `chaosagent` or macOS `swift` is absent).

```bash
./scripts/verify-local.sh --tier a   # Fast check (<10s): fmt, unit tests, web, swift, ratchet --strict
./scripts/verify-local.sh --tier b   # Pre-push (<45s): clippy -D warnings, feature matrix, security invariants, fuzz, web build, WW-SEC-001..046
./scripts/verify-local.sh --tier c   # Full suite (<3m): --all-features, --no-default-features, docs, bash -n
./scripts/verify-local.sh --tier d   # Release: kill-switch tests, release Rust + Swift builds, clean-room hygiene
```

### macOS App Packaging & Stable TCC Identity

```bash
./scripts/create-local-codesign-cert.sh          # One-time local self-signed "Wingwalk Local Dev" identity
./scripts/install-macos-app.sh                   # Inside-out signed Wingwalk.app with atomic .prev rollback
./scripts/install-macos-app.sh --install-nmh <32-char-extension-id>
```

Tier D checks the working tree with `wingwalk security audit`. A dirty tree blocks release even if content findings are zero. Include new sources, bundled asset inputs, rules and fixture hashes in the reviewed change.

On macOS, Tier D builds an ad hoc test app with the hardened runtime in a disposable directory. Set `WINGWALK_LOCAL_OUTPUT` to an empty directory outside the checkout to retain that app. For a packaging check alone, use `./scripts/install-macos-app.sh --local-output <empty-directory>`. Both modes leave installed apps, CLI tools and browser manifests untouched. Keep these test builds private.

The installer remaps Rust and Swift paths, scans the signed package for local build paths and checks the [license inventory](scripts/notices/README.md) under `Contents/Resources/Notices`. To exercise an upgrade and rollback, run `node scripts/test-macos-upgrade.mjs previous.zip candidate.zip` with two trusted, checksum-verified archives containing `Wingwalk.app`. The test uses synthetic credentials and data in temporary directories. It tests the previous binary with its matching data snapshot.

Public distribution remains a separate step. Set `WINGWALK_CODESIGN_IDENTITY` to a Developer ID Application identity and use `--distribution-output <empty-directory>`. Notarize and staple the candidate, package it, unpack the final ZIP and run `--verify-distribution <Wingwalk.app>` from the same revision and toolchain. Verify the download, first launch, permissions, upgrade and rollback on a clean Mac before release.

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
