#![forbid(unsafe_code)]

fn main() {
    wingwalk_fuzz::run_corpus_cli(
        "fuzz_telemetry_json",
        wingwalk_fuzz::fuzz_telemetry_json_once,
    );
}
