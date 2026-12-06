# Wingwalk Adversarial Fuzz Targets & Seed Corpora

Standalone fuzzing harness crate (`fuzz/Cargo.toml` defines its own `[workspace]` so routine workspace builds stay fast).

## Targets

1. `fuzz_http_parser` — `wingwalk-bridge` bounded HTTP/1.1 request head, body limit (`PRE_AUTH_MAX_BODY_BYTES`), loopback `Host` header, and media magic-byte validator.
2. `fuzz_webauthn_cbor_x5c` — `wingwalk-auth` CBOR COSE ES256 public key parser, X.509 DER TLV & PEM certificate parser, and WebAuthn registration/attestation verifier.
3. `fuzz_unified_diff` — `wingwalk-repair` Myers $O(ND)$ unified diff generator, hunk parser, risk-tier security classifier, hygiene scanner, and sensitive-path gate.
4. `fuzz_wwp2_framing` — `wingwalk-platform` 28-byte binary `WWP2` stream decoder (single-chunk and 1-byte split-read invariance) + IEEE CRC32.
5. `fuzz_vt_ansi` — `wingwalk-transports` `VtTerminalBuffer` ANSI/CSI/OSC escape parser + SSH/tmux/device-URL validators.
6. `fuzz_telemetry_json` — `wingwalk-watch` `WatchCausalGraph` JSON event ingest, all 6 causal anomaly detectors, `HybridProblemCanonicalizer`, and `wingwalk-sandbox` O(N) `sanitize_text` + 128-bit nonce-fenced telemetry envelopes.
7. `fuzz_fmp4_trun` — ISO-BMFF `moov`/`moof`/`trun` bounds parser mirroring `swift/WingwalkHelper/Sources/WingwalkHelperCore/Fmp4Parser.swift` (`MAX_TRUN_SAMPLES = 65_536`, `MAX_TOP_LEVEL_BOX_BYTES = 64 MiB`), with shared adversarial binary seeds under `fuzz/corpus/fuzz_fmp4_trun/`.

## Running Offline Corpus Replay & Mutation Smoke Suite

```bash
CARGO_TARGET_DIR=target cargo test --manifest-path fuzz/Cargo.toml --offline
```

Or run an individual target against its seed corpus (or custom crash files):

```bash
CARGO_TARGET_DIR=target cargo run --manifest-path fuzz/Cargo.toml --offline --bin fuzz_http_parser
```

## Running Coverage-Guided `cargo-fuzz` / `chaosagent fuzz`

To run libFuzzer coverage-guided fuzzing locally with nightly Rust + `cargo-fuzz`:

1. Add `libfuzzer-sys = "0.4"` to `fuzz/Cargo.toml` (or run `chaosagent fuzz`).
2. Run `cargo +nightly fuzz run fuzz_http_parser fuzz/corpus/fuzz_http_parser`.
