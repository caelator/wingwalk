#![forbid(unsafe_code)]

fn main() {
    wingwalk_fuzz::run_corpus_cli("fuzz_unified_diff", wingwalk_fuzz::fuzz_unified_diff_once);
}
