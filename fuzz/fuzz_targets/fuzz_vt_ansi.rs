#![forbid(unsafe_code)]

fn main() {
    wingwalk_fuzz::run_corpus_cli("fuzz_vt_ansi", wingwalk_fuzz::fuzz_vt_ansi_once);
}
