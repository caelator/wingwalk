# Contributing to `wingwalk`

Thank you for helping make native Rust desktop apps self-diagnosing and self-repairing!

## Requirements

- Rust `1.88+` (`edition = "2024"`)
- A working `wgpu` backend (Metal on macOS, Vulkan or Lavapipe on Linux, DX12/Vulkan on Windows) for `--all-features` vision tests

## Local Verification Gates

Please run all checks locally before opening a pull request:

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo test --no-default-features
cargo doc --all-features --no-deps
```

## Security & Clean-Room Rules

1. `#![forbid(unsafe_code)]` is enforced at the crate root and must remain intact.
2. Child AI CLIs must always be spawned through `wingwalk::sandbox::scrubbed_command` with `EphemeralSandbox` for read-only explanation runs.
3. Never commit private workspace paths, API tokens, or non-Rust runtime scripts.
