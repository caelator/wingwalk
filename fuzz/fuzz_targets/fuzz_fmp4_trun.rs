#![forbid(unsafe_code)]

fn main() {
    wingwalk_fuzz::run_corpus_cli("fuzz_fmp4_trun", wingwalk_fuzz::fuzz_fmp4_trun_once);
}
