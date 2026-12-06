#![forbid(unsafe_code)]

fn main() {
    wingwalk_fuzz::run_corpus_cli(
        "fuzz_webauthn_cbor_x5c",
        wingwalk_fuzz::fuzz_webauthn_cbor_x5c_once,
    );
}
