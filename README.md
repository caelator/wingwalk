<div align="center">

# wingwalk

**Walk out onto the wing and repair your native Rust app mid-flight.**

Draw a box around anything broken in your `egui` app — or click any `?` badge or alert — to capture a **2x Retina screenshot**, convene a **3-AI CLI council**, patch the Rust source under guardrails, run `cargo test`, rebuild, ad-hoc codesign, and relaunch automatically.

[![Pure Rust](https://img.shields.io/badge/100%25_pure_Rust-edition_2024-orange?style=flat-square)](Cargo.toml)
[![Safe Rust](https://img.shields.io/badge/unsafe-forbidden-brightgreen?style=flat-square)](src/lib.rs)
[![License](https://img.shields.io/badge/license-MIT_OR_Apache--2.0-blue?style=flat-square)](LICENSE-MIT)
[![Platform](https://img.shields.io/badge/egui_0.31-wgpu_Metal_%C2%B7_Vulkan_%C2%B7_DX12-6366f1?style=flat-square)](src/vision.rs)

</div>

---

## See It in Action

Every screenshot below was rendered offscreen at **2x Retina (`2560×1600` px)** directly by `wingwalk`'s built-in `HeadlessCamera` — zero windows opened, zero macOS Screen Recording prompts.

### 1. Draw a Box Around Any UI Bug (`Select Area` · `Cmd/Ctrl + Shift + S`)
![Wingwalk Select Area Marquee Overlay](assets/select-area-dark.png)

Releasing the box captures a **2x Retina cropped PNG** of the selection plus an **amber-annotated full-window PNG**, attaches both to the callout, and lets you describe what you're seeing before sending it to the council.

### 2. Multi-AI Council Diagnosis + 1-Click Self-Repair
| 3-Seat Council with 2x Retina Vision Attached | Live 4-Stage Guarded Self-Repair |
|---|---|
| ![Wingwalk 3-Seat Council Callout](assets/callout-council-dark.png) | ![Wingwalk Live Repair Progress](assets/repair-progress-dark.png) |

### 3. Background Continuation (Keep Working While It Fixes)
![Wingwalk Background Activity Pill in Light Mode](assets/background-pill-light.png)

Closing the bubble never cancels in-flight deliberations or builds. A floating bottom-right activity pill tracks live elapsed seconds so you can switch panels or check other metrics and pop back in with one click.

---

## Why `wingwalk`?

When a personal workstation tool, internal dashboard, or native developer app lives right next to its own Rust repo, kicking yourself out to a terminal every time a label clips, a unit is off by `3.28x`, or an alert fires breaks flow — and trying to describe *where* on screen a layout looks wrong in plain text is slow.

`wingwalk` turns your running native `egui` binary into **living, visually self-aware software**:

- **Visual Select-Area Capture + Headless GPU Camera (`src/vision.rs`):** Draw a box over anything on screen to attach a high-DPI crop + annotated full frame to your prompt, or use `HeadlessCamera` (`vision-wgpu`) to snapshot scenes offscreen at 2x Retina with zero window focus steal.
- **Auto-Tiered Multi-CLI Routing (`src/council.rs`):**
  - Normal `?` questions route to **1 random non-repeating local AI CLI** (`claude`, `codex`, `gemini`, or `agy`).
  - Warnings, errors, and **Select-Area visual bug reports** automatically convene **all 3 AI families in parallel** across three orthogonal offices (**Physicist · Jurist · Verifier**) using a persistent $D_3$ **derangement router** so no office gets stuck on the same model twice in a row.
- **Canonical Problem Deduplication (`src/subject.rs`):** Clicking a header warning badge and a body alert banner for the same underlying bug attaches to **one shared council session and one repair job**.
- **Zero-Trust Ephemeral Sandboxes (`src/sandbox.rs`):** Read-only explain queries run inside disposable per-seat temp directories (`Drop`-cleaned), with `env_clear()` secret scrubbing, `kill_on_drop(true)` timeouts, and `<UNTRUSTED_TELEMETRY_JSON>` prompt-injection fences.
- **Guarded Self-Repair Loop (`src/repair.rs`):**
  1. Explicit **Principal approval button** (`Approve Fix & Wingwalk`) before any workspace file can be written.
  2. **File-extension allowlist** (`["rs", "toml"]` by default) deletes unauthorized non-Rust files immediately.
  3. Mandatory **`cargo test` gate** + **`cargo build --release`**.
  4. **Safe Apple Silicon bundle deploy:** `rm -f` before `cp` + `codesign --force --sign -` (prevents kernel vnode signature invalidation crashes) + detached mid-flight relaunch.

---

## Architecture

```mermaid
flowchart LR
    U["Click '?' / Alert / Select Area Box"] --> V["2x Retina Crop + Annotated Full PNG"]
    V --> C["ProblemCanonicalizer (Deduplicate Surfaces)"]
    C --> R{"AutoTiered Router"}
    R -- "Normal '?'" --> S1["1 Random Non-Repeating CLI Seat"]
    R -- "Alert / Visual Box / Fix" --> S3["Parallel 3-Seat D3 Council (Physicist · Jurist · Verifier)"]
    S1 --> SB["EphemeralSandbox + Scrubbed Env + Injection Fence"]
    S3 --> SB
    SB --> B["Anchored Speech Bubble (Continues in BG)"]
    B -- "Principal Clicks Approve" --> P["Guarded Workspace Patch"]
    P --> G["Extension Gate (.rs/.toml) -> cargo test -> build --release -> codesign -> Relaunch"]
```

---

## Try the Interactive Demo in 10 Seconds

No paid API keys required to try the full workflow — `flightdeck` automatically runs in `--sim` mode if no AI CLIs are installed (or pass `--live` to use your local `claude` / `codex` / `gemini` / `agy` CLIs):

```bash
git clone https://github.com/caelator/wingwalk
cd wingwalk
cargo run --example flightdeck -- --sim
```

Inside the demo:
1. Click **`Select Area`** (or press `Cmd/Ctrl + Shift + S`) and drag a box around the planted **Barometric Altitude Unit Mismatch** alert.
2. Describe what you see → click **`Inspect Box & Plan Fix`**.
3. Dismiss the bubble to watch the **bottom-right floating background pill**, or click **`Approve Fix & Wingwalk`** to watch the 4-stage repair pipeline.

To regenerate the 2x Retina screenshots in `assets/` headlessly on your own GPU:

```bash
cargo run --release --example capture_docs
```

---

## Quickstart: Embed in Any `egui` App

Add `wingwalk` to `Cargo.toml`:

```toml
[dependencies]
wingwalk = { git = "https://github.com/caelator/wingwalk" }
```

Wire it into your `eframe::App::update` loop in ~15 lines:

```rust
use std::sync::Arc;
use wingwalk::ui::{
    CalloutUiState, alert_action_button, begin_frame, help_badge, render_overlay,
    select_area_button,
};
use wingwalk::{
    CalloutSubject, CliCouncilBackend, RepairPolicy, WingwalkRuntime,
};

// On startup:
let backend = Arc::new(CliCouncilBackend::detect());
let policy = RepairPolicy::new(env!("CARGO_MANIFEST_DIR"));
let runtime = WingwalkRuntime::new(backend, policy)?;
let mut ui_state = CalloutUiState::default();

// Inside your frame update(ctx, _frame):
begin_frame(ctx, &runtime, &ui_state);

egui::TopBottomPanel::top("bar").show(ctx, |ui| {
    select_area_button(ui, &mut ui_state); // or press Cmd/Ctrl+Shift+S anytime
});

egui::CentralPanel::default().show(ctx, |ui| {
    ui.horizontal(|ui| {
        ui.label("Throughput: 58.2k req/s");
        help_badge(
            ui,
            &runtime,
            CalloutSubject::info("kpi:rps", "Throughput", "Ingress", "58.2k req/s", "Rolling 60m rate"),
        );
    });
});

render_overlay(ctx, &runtime, &mut ui_state, &serde_json::json!({ "status": "ok" }));
```

### Feature Flags

| Feature | Default | Enables |
|---|---|---|
| `egui` | Yes | Interactive `?` badges, `Explain & Fix` buttons, **Select Area** marquee tool, speech bubble, and background pill (`wingwalk::ui`). |
| `vision-wgpu` | Yes | Offscreen 2x Retina GPU renderer (`HeadlessCamera`, `RenderConfig`) via `wgpu` + `egui_wgpu`. |
| `default-features = false` | — | Pure headless core (`council`, `sandbox`, `repair`, `subject`, `CapturedFrame` PNG cropping) with zero GUI/GPU dependencies. |

---

## Security & Trust Model

`wingwalk` is built explicitly for **sovereign developer workstations and personal/internal native apps** whose source repository lives on the same trusted machine — **never** ship writable workspace self-patching inside untrusted multi-tenant consumer binaries.

Every boundary inside `wingwalk` is fail-closed:
1. **Strict `#![forbid(unsafe_code)]`** across the entire crate.
2. **Environment Scrubbing:** Child CLIs start from `env_clear()`, receiving only safe locale/home variables and `PATH` — app secrets, API tokens, and custody keys in memory or env are never forwarded.
3. **Ephemeral Read-Only Explanations:** `?` and Select-Area diagnostics run inside empty `/tmp` sandboxes (`EphemeralSandbox`) deleted on `Drop`, with telemetry wrapped in `<UNTRUSTED_TELEMETRY_JSON>` fences.
4. **Human Approval Gate:** No code-writing CLI runs until the user explicitly clicks **`Approve Fix & Wingwalk`**.
5. **Post-Patch Gates:** Modified files must match `RepairPolicy::allowed_extensions` (`["rs", "toml"]`) and pass `cargo test` before building and codesigning.

---

## Local Verification

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo test --no-default-features
cargo doc --all-features --no-deps
```

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
