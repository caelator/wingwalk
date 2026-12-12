#![forbid(unsafe_code)]

//! Deterministic fuzz harnesses and corpus-replay runner for Wingwalk v2 parsers and gates.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::BufReader;
use wingwalk_auth::{
    AssertionVerifyInput, AttestationPolicy, EnrolledKey, RegistrationVerifyInput, encode_b64url,
    parse_cose_es256_pubkey, parse_pem_certs, parse_x509_der, verify_assertion, verify_cert_chain,
    verify_registration,
};
use wingwalk_bridge::{
    PRE_AUTH_MAX_BODY_BYTES, read_bounded_body, read_request_head, validate_loopback_host_header,
    validate_media_magic,
};
use wingwalk_core::{MockClock, SessionClock};
use wingwalk_platform::{WWP2_MAX_FRAME_BYTES, Wwp2StreamDecoder, crc32_ieee, decode_single};
use wingwalk_protocol::{SurfaceKind, WatchEventKind};
use wingwalk_repair::{
    DiffClassificationContext, FileDiffInput, compute_patch_bundle, compute_unified_diff,
    is_blocked_sensitive_path, parse_unified_diff_lines, scan_text_for_hygiene,
};
use wingwalk_sandbox::{sanitize_text, wrap_untrusted_telemetry};
use wingwalk_transports::{
    MAX_TERMINAL_LINES, MAX_TERMINAL_SCROLLBACK_BYTES, VtTerminalBuffer, shell_single_quote,
    validate_device_http_url, validate_tmux_target,
};
use wingwalk_watch::{
    HybridProblemCanonicalizer, ProblemInput, WatchCausalGraph, detect_causal_anomalies,
};

/// 1. `wingwalk-bridge` HTTP/1.1 bounded request-head, body-limit, Host, and media-magic parser.
pub fn fuzz_http_parser_once(data: &[u8]) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread tokio runtime");
    rt.block_on(async {
        let mut reader = BufReader::new(data);
        if let Ok(Some(head)) = read_request_head(&mut reader).await {
            let _ = validate_loopback_host_header(&head);
            if let Ok(body) = read_bounded_body(&mut reader, &head, PRE_AUTH_MAX_BODY_BYTES).await {
                assert!(
                    body.len() <= PRE_AUTH_MAX_BODY_BYTES,
                    "bounded body exceeded PRE_AUTH_MAX_BODY_BYTES"
                );
                let _ = validate_media_magic("image/png", &body);
                let _ = validate_media_magic("image/jpeg", &body);
                let _ = validate_media_magic("audio/wav", &body);
            }
        }
    });
}

/// 2. `wingwalk-auth` CBOR COSE ES256 key, X.509 DER TLV / PEM, chain, registration, and assertion verifiers.
pub fn fuzz_webauthn_cbor_x5c_once(data: &[u8]) {
    let _ = parse_cose_es256_pubkey(data);
    if let Ok(parsed) = parse_x509_der(data) {
        let _ = verify_cert_chain(&[data.to_vec()], &[parsed], 1_767_225_600);
    }

    if let Ok(as_text) = std::str::from_utf8(data) {
        let _ = parse_pem_certs(as_text);
    }

    let policy = AttestationPolicy::default();
    let challenge = "fuzz-challenge";
    let rp_id = "localhost";
    let origin = "http://localhost:8080";

    // Path A: Valid `clientDataJSON` so arbitrary fuzz bytes directly reach `decode_cbor_exact`,
    // `authData`, COSE key parsing, `x5c` extraction, and `verify_attestation`.
    let valid_create_cd = format!(
        r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#
    );
    let valid_create_cd_b64 = encode_b64url(valid_create_cd.as_bytes());
    let full_att_b64 = encode_b64url(data);
    let _ = verify_registration(&RegistrationVerifyInput {
        label: "fuzz-key",
        attestation_object_b64url: &full_att_b64,
        client_data_json_b64url: &valid_create_cd_b64,
        transports: &[],
        expected_challenge_b64url: challenge,
        expected_rp_id: rp_id,
        expected_origin: origin,
        require_uv: true,
        attestation_policy: &policy,
        now_unix_secs: 1_767_225_600,
    });

    // Path B: Split fuzz bytes into attestationObject + untrusted clientDataJSON.
    let split = data.len() / 2;
    let att_b64 = encode_b64url(&data[..split]);
    let cd_b64 = encode_b64url(&data[split..]);
    let _ = verify_registration(&RegistrationVerifyInput {
        label: "fuzz-key",
        attestation_object_b64url: &att_b64,
        client_data_json_b64url: &cd_b64,
        transports: &[],
        expected_challenge_b64url: challenge,
        expected_rp_id: rp_id,
        expected_origin: origin,
        require_uv: true,
        attestation_policy: &policy,
        now_unix_secs: 1_767_225_600,
    });

    // Path C: Exercise `verify_assertion` with valid `clientDataJSON` against fuzzed authData + sig.
    let valid_get_cd = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#
    );
    let valid_get_cd_b64 = encode_b64url(valid_get_cd.as_bytes());
    let dummy_key = EnrolledKey {
        id: "fuzz-k".into(),
        label: "Fuzz".into(),
        credential_id_b64url: "ZnV6eg".into(),
        pubkey_sec1_hex: "04\
6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
            .into(),
        aaguid_hex: "00000000000000000000000000000000".into(),
        sign_count: 0,
        transports: Vec::new(),
        enrolled_at_utc: "2026-01-01T00:00:00Z".into(),
        auth_tier: wingwalk_protocol::AuthTier::HardwareKeyStrict,
        attestation_verified: true,
        legacy_unattested: false,
        attestation_cert_sha256: None,
    };
    let _ = verify_assertion(
        &dummy_key,
        &AssertionVerifyInput {
            credential_id_b64url: "ZnV6eg",
            authenticator_data_b64url: &att_b64,
            client_data_json_b64url: &valid_get_cd_b64,
            signature_b64url: &cd_b64,
            expected_challenge_b64url: challenge,
            expected_rp_id: rp_id,
            expected_origin: origin,
            require_uv: true,
            policy_tier: wingwalk_protocol::AuthTier::HardwareKeyStrict,
        },
    );
}

/// 3. `wingwalk-repair` Myers O(ND) diff generator, hunk parser, risk classifier & path/hygiene gates.
pub fn fuzz_unified_diff_once(data: &[u8]) {
    // Cap raw fuzz slice length to keep worst-case O(ND) inputs bounded during rapid fuzzing.
    let bounded = &data[..data.len().min(4096)];
    let raw_all = String::from_utf8_lossy(bounded);
    // Fuzz raw untrusted unified diff bytes directly (not only self-generated diffs!).
    let _ = parse_unified_diff_lines(&raw_all);

    let split = bounded.len() / 2;
    let old_s = String::from_utf8_lossy(&bounded[..split]);
    let new_s = String::from_utf8_lossy(&bounded[split..]);

    if let Some(diff) = compute_unified_diff("src/fuzzed.rs", Some(&old_s), Some(&new_s), 3) {
        let _ = parse_unified_diff_lines(&diff);
    }

    let bundle = compute_patch_bundle(
        &[FileDiffInput {
            path: "src/fuzzed.rs",
            old_text: Some(&old_s),
            new_text: Some(&new_s),
        }],
        &DiffClassificationContext::default(),
    );
    assert!(
        bundle.preview_diff.len() <= DiffClassificationContext::default().preview_cap_bytes + 64,
        "preview_diff cap violated"
    );

    let mut findings = Vec::new();
    scan_text_for_hygiene("src/fuzzed.rs", &old_s, &mut findings);
    let first_line = new_s.lines().next().unwrap_or("");
    let _ = is_blocked_sensitive_path(Path::new(first_line));
}

/// 4. `wingwalk-platform` 28-byte binary `WWP2` framing decoder + CRC32 + split-read invariance.
pub fn fuzz_wwp2_framing_once(data: &[u8]) {
    let _ = crc32_ieee(data);
    let _ = decode_single(data, WWP2_MAX_FRAME_BYTES);

    // Whole-buffer feed
    let mut whole = Wwp2StreamDecoder::new(WWP2_MAX_FRAME_BYTES);
    whole.push_bytes(data);
    let mut whole_frames = Vec::new();
    let mut whole_err = false;
    loop {
        match whole.next_frame() {
            Ok(Some(f)) => whole_frames.push(f),
            Ok(None) => break,
            Err(_) => {
                whole_err = true;
                break;
            }
        }
    }

    // Split-chunk feed (1-byte chunks) must match whole-buffer frames AND error status.
    let mut split = Wwp2StreamDecoder::new(WWP2_MAX_FRAME_BYTES);
    let mut split_frames = Vec::new();
    let mut split_err = false;
    for chunk in data.chunks(1) {
        split.push_bytes(chunk);
        loop {
            match split.next_frame() {
                Ok(Some(f)) => split_frames.push(f),
                Ok(None) => break,
                Err(_) => {
                    split_err = true;
                    break;
                }
            }
        }
        if split_err {
            break;
        }
    }

    if data.len() <= WWP2_MAX_FRAME_BYTES {
        assert_eq!(
            whole_err, split_err,
            "WWP2 framing error outcome must be invariant to 1-byte chunk boundaries"
        );
        assert_eq!(
            whole_frames, split_frames,
            "WWP2 framing decoded frames must be invariant to 1-byte chunk boundaries"
        );
    }
}

/// 5. `wingwalk-transports` `VtTerminalBuffer` ANSI/CSI/OSC parser + SSH/tmux/device validators.
pub fn fuzz_vt_ansi_once(data: &[u8]) {
    let mut buf = VtTerminalBuffer::new();
    // Feed in small irregular chunks to stress multi-byte UTF-8 and split escape sequences.
    for (i, chunk) in data.chunks(7).enumerate() {
        buf.push_bytes(chunk, i % 3 == 0);
    }
    assert!(
        buf.finalized_line_count() <= MAX_TERMINAL_LINES,
        "VtTerminalBuffer exceeded MAX_TERMINAL_LINES"
    );
    assert!(
        buf.total_bytes() <= MAX_TERMINAL_SCROLLBACK_BYTES + 8192,
        "VtTerminalBuffer exceeded scrollback byte budget"
    );
    let _ = buf.tail_plain(20);
    let _ = buf.active_line_plain();

    if let Ok(s) = std::str::from_utf8(data) {
        let _ = validate_tmux_target(s);
        let _ = validate_device_http_url(s);
        let quoted = shell_single_quote(s);
        assert!(quoted.starts_with('\'') && quoted.ends_with('\''));
    }
}

/// 6. `wingwalk-watch` causal graph JSON ingest & anomaly detectors + `wingwalk-sandbox` sanitizer/fences.
pub fn fuzz_telemetry_json_once(data: &[u8]) {
    let raw = String::from_utf8_lossy(data);
    let clean = sanitize_text(&raw, 4096);
    assert!(clean.chars().count() <= 4096, "sanitize_text cap violated");
    assert!(
        !clean
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t'),
        "sanitize_text leaked control char"
    );

    let env = wrap_untrusted_telemetry(&raw, &raw, 4096);
    assert!(
        env.rendered
            .ends_with(&format!("</UNTRUSTED_TELEMETRY nonce=\"{}\">", env.nonce)),
        "nonce fence suffix broken"
    );

    let mock = Arc::new(MockClock::new(1_700_000_000_000));
    let clock = SessionClock::start(mock.clone());
    if let Ok(mut graph) =
        WatchCausalGraph::new("fuzz-session", SurfaceKind::Browser, "FuzzApp", clock)
    {
        // Try single WatchEventKind or Vec<WatchEventKind>
        if let Ok(ev) = serde_json::from_slice::<WatchEventKind>(data) {
            mock.advance_ms(25);
            let _ = graph.record_now(ev);
        } else if let Ok(events) = serde_json::from_slice::<Vec<WatchEventKind>>(data) {
            for ev in events.into_iter().take(64) {
                mock.advance_ms(25);
                let _ = graph.record_now(ev);
            }
        }
        let anomalies = detect_causal_anomalies(&graph);
        let digest = graph.render_salient_digest(&anomalies, 512);
        assert!(digest.chars().count() <= 512, "watch digest cap violated");
    }

    let canon = HybridProblemCanonicalizer::new();
    let _ = canon.canonicalize(
        &ProblemInput {
            surface: SurfaceKind::Browser,
            element_id: raw.chars().take(64).collect(),
            title: raw.chars().take(128).collect(),
            category: "fuzz".to_owned(),
            current_value: String::new(),
            ui_hint: clean,
            route_or_url: None,
            target_selector: None,
            error_signature: None,
            stack_top_frame: None,
            anomaly_kinds: Vec::new(),
            region: None,
            is_warning_or_error: false,
        },
        &[],
    );
}

/// Pure-Rust mirror of `swift/WingwalkHelper/Sources/WingwalkHelperCore/Fmp4Parser.swift`
/// safety bounds (`MAX_TRUN_SAMPLES = 65_536`, `MAX_TOP_LEVEL_BOX_BYTES = 64 MiB`).
pub const FMP4_MAX_TRUN_SAMPLES: usize = 65_536;
pub const FMP4_MAX_TOP_LEVEL_BOX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Fmp4FuzzError {
    InvalidBoxSize,
    BoxTooLarge(usize),
    TruncatedTrun,
    SampleCountExceedsLimit(u32),
    CumulativeSamplesExceedLimit(usize),
    TrunSampleBytesOutOfBounds,
}

fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(b))
}

fn read_u64_be(data: &[u8], off: usize) -> Option<u64> {
    let b: [u8; 8] = data.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_be_bytes(b))
}

fn iter_boxes(
    data: &[u8],
    start: usize,
    end: usize,
) -> Result<Vec<([u8; 4], usize, usize)>, Fmp4FuzzError> {
    let mut out = Vec::new();
    let mut pos = start;
    while pos.saturating_add(8) <= end {
        let size32 = read_u32_be(data, pos).ok_or(Fmp4FuzzError::InvalidBoxSize)? as usize;
        let typ: [u8; 4] = data[pos + 4..pos + 8].try_into().expect("4 bytes");
        let (hdr, box_size) = if size32 == 1 {
            if pos.saturating_add(16) > end {
                return Err(Fmp4FuzzError::InvalidBoxSize);
            }
            let size64 = read_u64_be(data, pos + 8).ok_or(Fmp4FuzzError::InvalidBoxSize)?;
            if size64 > FMP4_MAX_TOP_LEVEL_BOX_BYTES as u64 {
                return Err(Fmp4FuzzError::BoxTooLarge(
                    usize::try_from(size64).unwrap_or(usize::MAX),
                ));
            }
            let sz = usize::try_from(size64).map_err(|_| Fmp4FuzzError::InvalidBoxSize)?;
            (16, sz)
        } else if size32 == 0 {
            (8, end - pos)
        } else {
            (8, size32)
        };
        if box_size > FMP4_MAX_TOP_LEVEL_BOX_BYTES {
            return Err(Fmp4FuzzError::BoxTooLarge(box_size));
        }
        if box_size < hdr || pos.saturating_add(box_size) > end {
            return Err(Fmp4FuzzError::InvalidBoxSize);
        }
        out.push((typ, pos + hdr, pos + box_size));
        pos += box_size;
    }
    Ok(out)
}

/// Validates ISO-BMFF `moov`/`moof`/`traf`/`trun` boxes enforcing identical bounds to Swift `Fmp4Parser`.
pub fn parse_fmp4_boxes_bounded(data: &[u8]) -> Result<usize, Fmp4FuzzError> {
    let mut total_samples: usize = 0;
    for (typ, p_start, p_end) in iter_boxes(data, 0, data.len())? {
        if &typ == b"moof" {
            for (c_typ, c_start, c_end) in iter_boxes(data, p_start, p_end)? {
                if &c_typ == b"traf" {
                    for (t_typ, t_start, t_end) in iter_boxes(data, c_start, c_end)? {
                        if &t_typ == b"trun" {
                            if t_start.saturating_add(8) > t_end {
                                return Err(Fmp4FuzzError::TruncatedTrun);
                            }
                            let flags = read_u32_be(data, t_start).unwrap_or(0) & 0x00FF_FFFF;
                            let count_u32 = read_u32_be(data, t_start + 4).unwrap_or(0);
                            if (count_u32 as usize) > FMP4_MAX_TRUN_SAMPLES {
                                return Err(Fmp4FuzzError::SampleCountExceedsLimit(count_u32));
                            }
                            let count = count_u32 as usize;
                            let mut cur = t_start + 8;
                            if (flags & 0x000001) != 0 {
                                cur = cur.saturating_add(4);
                            }
                            if (flags & 0x000004) != 0 {
                                cur = cur.saturating_add(4);
                            }
                            if cur > t_end {
                                return Err(Fmp4FuzzError::TruncatedTrun);
                            }
                            let mut per_sample_words: usize = 0;
                            if (flags & 0x000100) != 0 {
                                per_sample_words += 1;
                            }
                            if (flags & 0x000200) != 0 {
                                per_sample_words += 1;
                            }
                            if (flags & 0x000400) != 0 {
                                per_sample_words += 1;
                            }
                            if (flags & 0x000800) != 0 {
                                per_sample_words += 1;
                            }
                            let bytes_per_sample = per_sample_words * 4;
                            let remaining = t_end - cur;
                            if bytes_per_sample > 0
                                && count.saturating_mul(bytes_per_sample) > remaining
                            {
                                return Err(Fmp4FuzzError::TrunSampleBytesOutOfBounds);
                            }
                            total_samples = total_samples.saturating_add(count);
                            if total_samples > FMP4_MAX_TRUN_SAMPLES {
                                return Err(Fmp4FuzzError::CumulativeSamplesExceedLimit(
                                    total_samples,
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(total_samples)
}

/// 7. ISO-BMFF `moov`/`moof`/`trun` bounds fuzz harness (paired with Swift `Fmp4Parser.swift`).
pub fn fuzz_fmp4_trun_once(data: &[u8]) {
    if let Ok(samples) = parse_fmp4_boxes_bounded(data) {
        assert!(
            samples <= FMP4_MAX_TRUN_SAMPLES,
            "parsed samples exceeded FMP4_MAX_TRUN_SAMPLES"
        );
    }
}

/// Runs a fuzz target binary against CLI file arguments or its default `fuzz/corpus/<target>/` dir.
pub fn run_corpus_cli(target_name: &str, harness: fn(&[u8])) {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let files: Vec<PathBuf> = if args.is_empty() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("corpus")
            .join(target_name);
        collect_corpus_files(&dir)
    } else {
        args.into_iter().map(PathBuf::from).collect()
    };

    let mut count = 0usize;
    for path in files {
        let bytes = fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        harness(&bytes);
        count += 1;
    }
    eprintln!("[{target_name}] replayed {count} corpus file(s) with 0 panics");
}

pub fn collect_corpus_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = rd
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    files
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mutate_deterministic(seed: &[u8], iter: usize) -> Vec<u8> {
        let mut out = seed.to_vec();
        if out.is_empty() {
            out.push((iter & 0xFF) as u8);
            return out;
        }
        let idx = (iter.wrapping_mul(31).wrapping_add(7)) % out.len();
        match iter % 5 {
            0 => out[idx] ^= 1u8 << (iter % 8),
            1 => out.truncate(idx),
            2 => out.insert(idx, (iter.wrapping_mul(17) & 0xFF) as u8),
            3 => {
                out[idx] = 0xFF;
            }
            _ => {
                let extra = out[idx..].to_vec();
                out.extend_from_slice(&extra[..extra.len().min(32)]);
            }
        }
        out
    }

    fn run_target_corpus_and_mutations(target_name: &str, harness: fn(&[u8])) {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("corpus")
            .join(target_name);
        let files = collect_corpus_files(&dir);
        assert!(
            !files.is_empty(),
            "corpus directory {} must contain adversarial seed files",
            dir.display()
        );
        // Always include empty input + all seeds + 32 deterministic mutations per seed.
        harness(&[]);
        for path in &files {
            let bytes = fs::read(path).expect("read seed");
            harness(&bytes);
            for iter in 0..32 {
                let mutated = mutate_deterministic(&bytes, iter);
                harness(&mutated);
            }
        }
    }

    #[test]
    fn corpus_fuzz_http_parser() {
        run_target_corpus_and_mutations("fuzz_http_parser", fuzz_http_parser_once);
    }

    #[test]
    fn corpus_fuzz_webauthn_cbor_x5c() {
        run_target_corpus_and_mutations("fuzz_webauthn_cbor_x5c", fuzz_webauthn_cbor_x5c_once);
    }

    #[test]
    fn corpus_fuzz_unified_diff() {
        run_target_corpus_and_mutations("fuzz_unified_diff", fuzz_unified_diff_once);
    }

    #[test]
    fn corpus_fuzz_wwp2_framing() {
        run_target_corpus_and_mutations("fuzz_wwp2_framing", fuzz_wwp2_framing_once);
    }

    #[test]
    fn corpus_fuzz_vt_ansi() {
        run_target_corpus_and_mutations("fuzz_vt_ansi", fuzz_vt_ansi_once);
    }

    #[test]
    fn corpus_fuzz_telemetry_json() {
        run_target_corpus_and_mutations("fuzz_telemetry_json", fuzz_telemetry_json_once);
    }

    #[test]
    fn corpus_fuzz_fmp4_trun() {
        run_target_corpus_and_mutations("fuzz_fmp4_trun", fuzz_fmp4_trun_once);
        // Explicit regression check on the 0xFFFF_FFFF trun OOM seed
        let oom_seed = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("corpus/fuzz_fmp4_trun/trun_oom_u32_max.bin");
        let bytes = fs::read(&oom_seed).expect("read trun_oom_u32_max.bin");
        assert_eq!(
            parse_fmp4_boxes_bounded(&bytes),
            Err(Fmp4FuzzError::SampleCountExceedsLimit(u32::MAX))
        );
    }
}
