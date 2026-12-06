#![forbid(unsafe_code)]

fn main() {
    wingwalk_fuzz::run_corpus_cli("fuzz_wwp2_framing", wingwalk_fuzz::fuzz_wwp2_framing_once);
}
