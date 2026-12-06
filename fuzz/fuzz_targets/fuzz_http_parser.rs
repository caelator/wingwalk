#![forbid(unsafe_code)]

fn main() {
    wingwalk_fuzz::run_corpus_cli("fuzz_http_parser", wingwalk_fuzz::fuzz_http_parser_once);
}
