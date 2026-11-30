# Changelog

All notable changes to `wingwalk` are documented in this file.

## [0.1.0] - 2026-11-30

### Added
- **Interactive Select-Area Vision Capture (`src/ui.rs`, `src/vision.rs`):** Draw a marquee box anywhere in an `egui` app (`Cmd/Ctrl + Shift + S` or `select_area_button`) to capture a 2x Retina cropped PNG + amber-annotated full-frame PNG and describe what needs fixing.
- **Headless 2x Retina GPU Camera (`HeadlessCamera`, `vision-wgpu` feature):** Render any `egui` scene offscreen via `wgpu` + `egui_wgpu` with zero windows and zero macOS Screen Recording prompts.
- **Multi-Family CLI Council (`src/council.rs`):** `AutoTiered` routing sends normal `?` queries to 1 random non-repeating seat (`claude`, `codex`, `gemini`, `agy`) and escalates warnings, errors, and visual selections to a parallel 3-seat council (`Physicist · Jurist · Verifier`) with `D_3` role derangement.
- **Zero-Trust Ephemeral Sandboxing (`src/sandbox.rs`):** Per-seat temp directories removed on `Drop`, cleared/allowlisted environment variables, `kill_on_drop(true)` timeouts, and `<UNTRUSTED_TELEMETRY_JSON>` prompt-injection fences.
- **Guarded Self-Repair Pipeline (`src/repair.rs`):** Canonical problem deduplication, background task continuation pill, extension allowlist gate (`["rs", "toml"]`), mandatory `cargo test` + `cargo build --release`, atomic `rm -f` + `cp` + macOS ad-hoc `codesign`, and detached mid-flight relaunch.
- **FlightDeck Demo (`examples/flightdeck.rs`):** Interactive demo supporting both offline `--sim` mode and `--live` local AI CLIs.
