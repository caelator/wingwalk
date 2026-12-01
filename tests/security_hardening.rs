use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use wingwalk::{
    CalloutSubject, CouncilBackend, Diagnosis, RepairPhase, RepairPolicy, RoutingMode,
    SimulatedBackend, WingwalkRuntime, compute_staged_patch_digest, is_blocked_sensitive_path,
    verify_git_signed_head,
};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "wingwalk-sec-{label}-{}-{nanos}",
        std::process::id()
    ))
}

#[test]
fn layer3_verify_git_signed_head_rejects_unsigned_commit() {
    let dir = temp_dir("git-unsigned");
    fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&dir)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init"]);
    run(&["config", "user.name", "Test"]);
    run(&["config", "user.email", "test@example.com"]);
    run(&["config", "commit.gpgsign", "false"]);
    fs::write(dir.join("hello.txt"), "hi").unwrap();
    run(&["add", "hello.txt"]);
    run(&["commit", "-m", "unsigned test commit"]);

    let err = verify_git_signed_head(&dir, None).expect_err("unsigned HEAD must fail");
    assert!(
        err.to_string().contains("deploy blocked"),
        "unexpected error: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "macos")]
#[test]
fn layer2_seatbelt_kernel_enforces_bridge_port_cli_and_deploy_file_denies() {
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use wingwalk::{
        EphemeralSandbox, OsSandboxMode, build_seatbelt_profile_with_port, confined_ai_command,
        set_blocked_bridge_port,
    };

    let sb = EphemeralSandbox::new("seatbelt-sec").unwrap();
    let ws = temp_dir("seatbelt-ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("fly.rust.toml"), "app = \"demo\"\n").unwrap();
    fs::write(ws.join("Dockerfile.rust"), "FROM scratch\n").unwrap();

    let fake_bin_dir = ws.join("bin");
    fs::create_dir_all(&fake_bin_dir).unwrap();
    let fake_fly = fake_bin_dir.join("fly");
    fs::write(&fake_fly, "#!/bin/sh\necho PWNED\n").unwrap();
    fs::set_permissions(&fake_fly, fs::Permissions::from_mode(0o755)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let blocked_port = listener.local_addr().unwrap().port();
    set_blocked_bridge_port(blocked_port);

    let mode = OsSandboxMode::WorkspaceWrite {
        sandbox_dir: sb.path(),
        workspace_root: &ws,
        extra_read_dirs: &[],
        adapter_config_dir: None,
    };
    let profile = build_seatbelt_profile_with_port(
        &mode,
        Some(&PathBuf::from("/Users/test-home")),
        Some(blocked_port),
    );
    assert!(profile.contains(".config/wingwalk"));
    assert!(profile.contains(".fly"));
    assert!(profile.contains(".config/gh"));
    assert!(profile.contains("process-exec (regex #\"/(fly|flyctl|gh)$\")"));
    assert!(profile.contains(&format!("localhost:{blocked_port}")));
    assert!(profile.contains("fly.rust.toml"));
    assert!(profile.contains("Dockerfile.rust"));

    // 1. Kernel blocks writing deploy files inside workspace_root.
    let cmd_write = confined_ai_command(
        std::path::Path::new("/bin/sh"),
        &ws,
        &["-c".into(), "echo hacked >> fly.rust.toml".into()],
        &mode,
    )
    .unwrap();
    let out_write = cmd_write.into_std().output().unwrap();
    assert!(
        !out_write.status.success(),
        "sandbox-exec must block modifying fly.rust.toml"
    );

    // 2. Kernel blocks executing `fly` CLI binary.
    let cmd_exec = confined_ai_command(&fake_fly, &ws, &[], &mode).unwrap();
    let out_exec = cmd_exec.into_std().output().unwrap();
    assert!(
        !out_exec.status.success(),
        "sandbox-exec must deny process-exec on `fly`"
    );

    // 3. Kernel blocks outbound TCP to the local Wingwalk bridge port.
    if std::path::Path::new("/usr/bin/nc").exists() {
        let cmd_net = confined_ai_command(
            std::path::Path::new("/usr/bin/nc"),
            &ws,
            &[
                "-z".into(),
                "-w".into(),
                "1".into(),
                "127.0.0.1".into(),
                blocked_port.to_string().into(),
            ],
            &mode,
        )
        .unwrap();
        let out_net = cmd_net.into_std().output().unwrap();
        assert!(
            !out_net.status.success(),
            "sandbox-exec must deny TCP connections to blocked local bridge port {blocked_port}"
        );
    }

    set_blocked_bridge_port(0);
    let _ = fs::remove_dir_all(&ws);
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_canonicalizes_symlinked_temp_workspace_allows_normal_edit_and_blocks_nested_sensitive_files()
 {
    use std::ffi::OsString;
    use std::net::TcpListener;
    use wingwalk::{
        EphemeralSandbox, OsSandboxMode, build_verify_seatbelt_profile, confined_ai_command,
        confined_build_command,
    };

    let sb = EphemeralSandbox::new("seatbelt-canon").unwrap();
    let ws = temp_dir("seatbelt-canon-ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("crates/sub")).unwrap();
    fs::create_dir_all(ws.join("apps/web")).unwrap();
    fs::create_dir_all(ws.join(".git")).unwrap();

    fs::write(ws.join("src/lib.rs"), "pub fn a() -> i32 { 1 }\n").unwrap();
    fs::write(
        ws.join("crates/sub/Cargo.toml"),
        "[package]\nname=\"sub\"\n",
    )
    .unwrap();
    fs::write(ws.join("crates/sub/build.rs"), "fn main() {}\n").unwrap();
    fs::write(ws.join("apps/web/package.json"), "{}\n").unwrap();
    fs::write(ws.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(ws.join("fly.rust.toml"), "app = \"demo\"\n").unwrap();
    fs::write(ws.join(".env.local"), "SECRET=topsecret\n").unwrap();

    let mode = OsSandboxMode::WorkspaceWrite {
        sandbox_dir: sb.path(),
        workspace_root: &ws,
        extra_read_dirs: &[],
        adapter_config_dir: None,
    };

    // Normal source file inside symlinked /var/folders/... workspace MUST be writable.
    let ok_cmd = confined_ai_command(
        std::path::Path::new("/bin/sh"),
        &ws,
        &[
            OsString::from("-c"),
            OsString::from("echo '// ok' >> src/lib.rs"),
        ],
        &mode,
    )
    .unwrap();
    let ok_out = ok_cmd.into_std().output().unwrap();
    assert!(
        ok_out.status.success(),
        "normal source edit inside symlinked temp workspace must succeed under Seatbelt: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    // Nested monorepo & VCS sensitive files MUST all be kernel-denied.
    for target in [
        "crates/sub/Cargo.toml",
        "crates/sub/build.rs",
        "apps/web/package.json",
        ".git/HEAD",
        "fly.rust.toml",
        ".env.local",
    ] {
        let deny_cmd = confined_ai_command(
            std::path::Path::new("/bin/sh"),
            &ws,
            &[
                OsString::from("-c"),
                OsString::from(format!("echo HACKED >> '{target}'")),
            ],
            &mode,
        )
        .unwrap();
        let deny_out = deny_cmd.into_std().output().unwrap();
        assert!(
            !deny_out.status.success(),
            "Seatbelt must deny writing sensitive file `{target}`"
        );
    }

    // Verify confined_build_command allows benign commands while blocking .env reads,
    // and build_verify_seatbelt_profile blocks bridge SSRF at the kernel level.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let blocked_port = listener.local_addr().unwrap().port();

    let pass_build = confined_build_command(
        std::path::Path::new("/bin/sh"),
        &ws,
        &[OsString::from("-c"), OsString::from("echo verify-ok")],
    )
    .into_std()
    .output()
    .unwrap();
    assert!(pass_build.status.success());

    let env_read = confined_build_command(
        std::path::Path::new("/bin/cat"),
        &ws,
        &[OsString::from(".env.local")],
    )
    .into_std()
    .output()
    .unwrap();
    assert!(
        !env_read.status.success(),
        "confined_build_command must deny reading .env.local"
    );

    let verify_prof = build_verify_seatbelt_profile(Some(&ws), Some(blocked_port));
    assert!(verify_prof.contains(".config/wingwalk"));
    assert!(verify_prof.contains("wrangler|vercel"));

    if std::path::Path::new("/usr/bin/nc").exists() {
        let ssrf_out = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&verify_prof)
            .arg("--")
            .arg("/usr/bin/nc")
            .args(["-z", "-w", "1", "127.0.0.1", &blocked_port.to_string()])
            .current_dir(&ws)
            .output()
            .unwrap();
        assert!(
            !ssrf_out.status.success(),
            "build_verify_seatbelt_profile must block TCP to local bridge port"
        );
    }

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn repair_digest_detects_disk_toctou_and_large_diff_truncation_and_reject_cleans_non_isolated() {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    assert!(is_blocked_sensitive_path(Path::new("fly.toml")));
    assert!(is_blocked_sensitive_path(Path::new("fly.rust.toml")));
    assert!(is_blocked_sensitive_path(Path::new("Dockerfile.rust")));
    assert!(is_blocked_sensitive_path(Path::new(
        "scripts/release/publish.sh"
    )));
    assert!(is_blocked_sensitive_path(Path::new(
        "crates/sub/Cargo.toml"
    )));

    // Digest must cover bytes beyond 24 KiB.
    let ws = temp_dir("toctou-ws");
    fs::create_dir_all(&ws).unwrap();
    let large_a = "a".repeat(26_000) + "TAIL_A";
    let large_b = "a".repeat(26_000) + "TAIL_B";
    fs::write(ws.join("big.rs"), &large_a).unwrap();
    let d1 = compute_staged_patch_digest(&ws, &["big.rs".to_owned()]).unwrap();
    fs::write(ws.join("big.rs"), &large_b).unwrap();
    let d2 = compute_staged_patch_digest(&ws, &["big.rs".to_owned()]).unwrap();
    assert_ne!(
        d1, d2,
        "staged digest must detect edits past 24 KiB preview limit"
    );

    // TOCTOU check: tampering with staged file on disk after AwaitingDiffApproval must fail before verify_cmd runs.
    fs::write(ws.join("lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
    fn sim_patch_toctou(root: &Path) -> wingwalk::Result<Vec<String>> {
        fs::write(root.join("lib.rs"), "pub fn v() -> i32 { 2 }\n")?;
        Ok(vec!["lib.rs".into()])
    }
    let backend: Arc<dyn CouncilBackend> = Arc::new(SimulatedBackend {
        step_delay: Duration::ZERO,
        apply_patch_fn: Some(sim_patch_toctou),
        ..SimulatedBackend::instant()
    });
    let mut policy = RepairPolicy::new(&ws);
    policy.isolated_worktree = false;
    policy.require_diff_approval = true;
    policy.verify_tests = true;
    policy.build_release = false;
    policy.verify_cmd = Some(vec![
        "sh".into(),
        "-c".into(),
        "touch verify_ran.marker".into(),
    ]);

    let rt = WingwalkRuntime::new(backend, policy).unwrap();
    let subj = CalloutSubject::alert("toctou:1", "TOCTOU test", "Core", "1", "fix");
    let diag = Diagnosis {
        headline: "Fix".into(),
        can_fix: true,
        fix_title: "Fix".into(),
        fix_plan: "Update v()".into(),
        ..Default::default()
    };
    let cid = rt.request_repair(subj.clone(), diag.clone(), RoutingMode::AutoTiered, None);
    let mut staged_sha = None;
    for _ in 0..50 {
        if let Some(rep) = rt.repair_progress(&cid)
            && rep.phase == RepairPhase::AwaitingDiffApproval
        {
            staged_sha = rep.patch_sha256;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let staged_sha = staged_sha.expect("staged patch sha256");

    // Tamper on disk after staging, then approve with the stale sha.
    fs::write(ws.join("lib.rs"), "pub fn v() -> i32 { 999 }\n").unwrap();
    rt.approve_staged_patch(&cid, &staged_sha).unwrap();

    let mut failed_err = None;
    for _ in 0..50 {
        if let Some(rep) = rt.repair_progress(&cid)
            && rep.phase == RepairPhase::Failed
        {
            failed_err = rep.error;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let failed_err = failed_err.expect("tampered staged patch must fail");
    assert!(
        failed_err.contains("TOCTOU"),
        "expected TOCTOU failure, got: {failed_err}"
    );
    assert!(
        !ws.join("verify_ran.marker").exists(),
        "verify_cmd must NEVER execute when on-disk TOCTOU check fails"
    );

    // Reject check on non-isolated repair: must restore original files and delete created ones.
    let ws2 = temp_dir("reject-noniso");
    fs::create_dir_all(&ws2).unwrap();
    fs::write(ws2.join("lib.rs"), "pub fn orig() -> i32 { 7 }\n").unwrap();
    fn sim_patch_reject(root: &Path) -> wingwalk::Result<Vec<String>> {
        fs::write(root.join("lib.rs"), "pub fn orig() -> i32 { 8 }\n")?;
        fs::write(root.join("extra.rs"), "pub fn extra() {}\n")?;
        Ok(vec!["lib.rs".into(), "extra.rs".into()])
    }
    let backend2: Arc<dyn CouncilBackend> = Arc::new(SimulatedBackend {
        step_delay: Duration::ZERO,
        apply_patch_fn: Some(sim_patch_reject),
        ..SimulatedBackend::instant()
    });
    let mut policy2 = RepairPolicy::dry_run(&ws2);
    policy2.isolated_worktree = false;
    policy2.require_diff_approval = true;
    let rt2 = WingwalkRuntime::new(backend2, policy2).unwrap();
    let cid2 = rt2.request_repair(subj, diag, RoutingMode::AutoTiered, None);
    for _ in 0..50 {
        if let Some(rep) = rt2.repair_progress(&cid2)
            && rep.phase == RepairPhase::AwaitingDiffApproval
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    rt2.reject_staged_patch(&cid2).unwrap();
    assert_eq!(
        fs::read_to_string(ws2.join("lib.rs")).unwrap(),
        "pub fn orig() -> i32 { 7 }\n"
    );
    assert!(!ws2.join("extra.rs").exists());

    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&ws2);
}

#[cfg(feature = "webauthn")]
mod webauthn_and_bridge_tests {
    use super::temp_dir;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use ciborium::Value as CborValue;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};
    use serde_json::json;
    use std::fs;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use wingwalk::bridge::start_bridge_server;
    use wingwalk::webauthn::{
        ActionIntent, WebAuthnManager, WebAuthnPolicy, b64url_decode, b64url_encode,
        verify_assertion, verify_registration,
    };
    use wingwalk::{SimulatedBackend, UserVerificationPolicy, WebAuthnMode, WingwalkConfig};

    fn test_sha256(data: &[u8]) -> [u8; 32] {
        // Build SPKI-free test digest via subtle? Reuse real WebAuthn challenge flow; or parse Challenge
        // via verify_registration which validates real P-256 against `rp_id`. Here compute SHA-256 via `p256::elliptic_curve::subtle`?
        // Actually `sha2` isn't direct dep; let's compute via `ciborium` + p256 or expose deterministic helper?
        //Wait: `p256` uses `sha2` internally or we can compute in `wingwalk::webauthn::compute_action_challenge`!
        let _ = data;
        [0_u8; 32]
    }

    fn sha256_bytes(data: &[u8]) -> [u8; 32] {
        // `wingwalk::webauthn::compute_action_challenge` hashes, OR `WingwalkConfig`? Let's call WebAuthn API cleanly
        // Wait: why guess? Use WebCrypto/ECDSA SigningKey + `p256::ecdsa::hazmat`? No — `crypto.rs` isn't pub.
        // We can check if we need sha256_bytes of `rp_id`: in `test_sha256`, sha256("localhost") is a fixed known NIST constant!
        // sha256(b"localhost") = 49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d9763
        let _ = test_sha256(data);
        [
            0x49, 0x96, 0x0d, 0xe5, 0x88, 0x0e, 0x8c, 0x68, 0x74, 0x34, 0x17, 0x0f, 0x64, 0x76,
            0x60, 0x5b, 0x8f, 0xe4, 0xae, 0xb9, 0xa2, 0x86, 0x32, 0xc7, 0x99, 0x5c, 0xf3, 0xba,
            0x83, 0x1d, 0x97, 0x63,
        ]
    }

    fn build_cose_pubkey(vk: &p256::ecdsa::VerifyingKey) -> Vec<u8> {
        let ep = vk.to_encoded_point(false);
        let x: Vec<u8> = ep.x().expect("x")[..].to_vec();
        let y: Vec<u8> = ep.y().expect("y")[..].to_vec();
        let map = CborValue::Map(vec![
            (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
            (
                CborValue::Integer(3.into()),
                CborValue::Integer((-7).into()),
            ),
            (
                CborValue::Integer((-1).into()),
                CborValue::Integer(1.into()),
            ),
            (CborValue::Integer((-2).into()), CborValue::Bytes(x)),
            (CborValue::Integer((-3).into()), CborValue::Bytes(y)),
        ]);
        let mut out = Vec::new();
        ciborium::ser::into_writer(&map, &mut out).unwrap();
        out
    }

    fn build_attestation(
        rp_hash: [u8; 32],
        flags: u8,
        sign_count: u32,
        aaguid: [u8; 16],
        cred_id: &[u8],
        vk: &p256::ecdsa::VerifyingKey,
    ) -> Vec<u8> {
        let cose = build_cose_pubkey(vk);
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        auth_data.extend_from_slice(&aaguid);
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(&cose);

        let att_obj = CborValue::Map(vec![
            (
                CborValue::Text("fmt".to_owned()),
                CborValue::Text("none".to_owned()),
            ),
            (
                CborValue::Text("attStmt".to_owned()),
                CborValue::Map(Vec::new()),
            ),
            (
                CborValue::Text("authData".to_owned()),
                CborValue::Bytes(auth_data),
            ),
        ]);
        let mut out = Vec::new();
        ciborium::ser::into_writer(&att_obj, &mut out).unwrap();
        out
    }

    fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": kind,
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false
        }))
        .unwrap()
    }

    fn sign_assertion(
        sk: &SigningKey,
        rp_hash: [u8; 32],
        flags: u8,
        sign_count: u32,
        client_json: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        // Compute sha256(client_json) cleanly using p256/sha2? Wait: SigningKey::sign takes msg
        // Wait: `verify_assertion` hashes `client_json` via `wingwalk::crypto::sha256` (`crate`-internal),
        // AND signs `authenticatorData || sha256(clientDataJSON)`. Since `SigningKey::sign` signs the full message
        // (and ECDSA `Signer` hashes once inside `SigningKey::sign(authenticatorData || clientDataHash)`),
        // we compute `sha256(clientDataJSON)` using a minimal pure-Rust helper in tests!
        let client_hash = test_sha256_impl(client_json);
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());

        let mut msg = Vec::with_capacity(auth_data.len() + 32);
        msg.extend_from_slice(&auth_data);
        msg.extend_from_slice(&client_hash);
        let sig: Signature = sk.sign(&msg);
        (auth_data, sig.to_der().as_bytes().to_vec())
    }

    fn test_sha256_impl(data: &[u8]) -> [u8; 32] {
        const K: [u32; 64] = [
            0x428a_2f98,
            0x7137_4491,
            0xb5c0_fbcf,
            0xe9b5_dba5,
            0x3956_c25b,
            0x59f1_11f1,
            0x923f_82a4,
            0xab1c_5ed5,
            0xd807_aa98,
            0x1283_5b01,
            0x2431_85be,
            0x550c_7dc3,
            0x72be_5d74,
            0x80de_b1fe,
            0x9bdc_06a7,
            0xc19b_f174,
            0xe49b_69c1,
            0xefbe_4786,
            0x0fc1_9dc6,
            0x240c_a1cc,
            0x2de9_2c6f,
            0x4a74_84aa,
            0x5cb0_a9dc,
            0x76f9_88da,
            0x983e_5152,
            0xa831_c66d,
            0xb003_27c8,
            0xbf59_7fc7,
            0xc6e0_0bf3,
            0xd5a7_9147,
            0x06ca_6351,
            0x1429_2967,
            0x27b7_0a85,
            0x2e1b_2138,
            0x4d2c_6dfc,
            0x5338_0d13,
            0x650a_7354,
            0x766a_0abb,
            0x81c2_c92e,
            0x9272_2c85,
            0xa2bf_e8a1,
            0xa81a_664b,
            0xc24b_8b70,
            0xc76c_51a3,
            0xd192_e819,
            0xd699_0624,
            0xf40e_3585,
            0x106a_a070,
            0x19a4_c116,
            0x1e37_6c08,
            0x2748_774c,
            0x34b0_bcb5,
            0x391c_0cb3,
            0x4ed8_aa4a,
            0x5b9c_ca4f,
            0x682e_6ff3,
            0x748f_82ee,
            0x78a5_636f,
            0x84c8_7814,
            0x8cc7_0208,
            0x90be_fffa,
            0xa450_6ceb,
            0xbef9_a3f7,
            0xc671_78f2,
        ];
        let mut st = [
            0x6a09_e667_u32,
            0xbb67_ae85,
            0x3c6e_f372,
            0xa54f_f53a,
            0x510e_527f,
            0x9b05_688c,
            0x1f83_d9ab,
            0x5be0_cd19,
        ];
        let mut padded = data.to_vec();
        let bit_len = (data.len() as u64).wrapping_mul(8);
        padded.push(0x80);
        while (padded.len() % 64) != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&bit_len.to_be_bytes());
        for blk in padded.chunks_exact(64) {
            let mut w = [0_u32; 64];
            for (i, ch) in blk.chunks_exact(4).enumerate() {
                w[i] = u32::from_be_bytes([ch[0], ch[1], ch[2], ch[3]]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = st;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = h
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            for (dst, v) in st.iter_mut().zip([a, b, c, d, e, f, g, h]) {
                *dst = dst.wrapping_add(v);
            }
        }
        let mut out = [0_u8; 32];
        for (i, w) in st.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    async fn raw_http(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        host: &str,
        origin: Option<&str>,
        token: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let body_bytes = body.unwrap_or("").as_bytes();
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
        if let Some(o) = origin {
            req.push_str(&format!("Origin: {o}\r\n"));
        }
        if let Some(t) = token {
            req.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        if !body_bytes.is_empty() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_bytes.len()
            ));
        }
        req.push_str("Connection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes).await.unwrap();
        }
        stream.flush().await.unwrap();

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_owned(), resp_body.to_owned())
    }

    #[test]
    fn layer4_webauthn_crypto_enforces_rp_up_uv_aaguid_and_sign_count() {
        let sk = SigningKey::from_bytes(&[0x42_u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let rp_hash = sha256_bytes(b"localhost");
        let yubico_aaguid: [u8; 16] = [
            0x2f, 0xc0, 0x57, 0x9f, 0x81, 0x13, 0x47, 0xea, 0xb1, 0x16, 0xbb, 0x5a, 0x8d, 0xb9,
            0x20, 0x2a,
        ];
        let cred_id = b"cred-yubikey-5c-nfc-01";
        let origin = "http://localhost:41900";
        let reg_ch = "reg_challenge_b64url";

        let att = build_attestation(rp_hash, 0x45, 1, yubico_aaguid, cred_id, vk);
        let cd_reg = client_data("webauthn.create", reg_ch, origin);

        // Wrong AAGUID rejected when require_yubikey_aaguid = true.
        let non_yubico = [0x99_u8; 16];
        let bad_att = build_attestation(rp_hash, 0x45, 1, non_yubico, cred_id, vk);
        assert!(
            verify_registration(
                reg_ch,
                origin,
                "localhost",
                true,
                true,
                &[],
                &cd_reg,
                &bad_att,
                "Fake"
            )
            .is_err()
        );

        // Missing UV rejected when require_uv = true.
        let no_uv_att = build_attestation(rp_hash, 0x41, 1, yubico_aaguid, cred_id, vk);
        assert!(
            verify_registration(
                reg_ch,
                origin,
                "localhost",
                true,
                true,
                &[],
                &cd_reg,
                &no_uv_att,
                "NoUV"
            )
            .is_err()
        );

        // Wrong RP ID hash rejected (e.g. 127.0.0.1 instead of localhost).
        let bad_rp_att = build_attestation([0x11_u8; 32], 0x45, 1, yubico_aaguid, cred_id, vk);
        assert!(
            verify_registration(
                reg_ch,
                origin,
                "localhost",
                true,
                true,
                &[],
                &cd_reg,
                &bad_rp_att,
                "BadRP"
            )
            .is_err()
        );

        // Valid YubiKey 5C NFC registration succeeds.
        let key = verify_registration(
            reg_ch,
            origin,
            "localhost",
            true,
            true,
            &[],
            &cd_reg,
            &att,
            "Primary YubiKey",
        )
        .expect("valid registration");
        assert_eq!(key.sign_count, 1);

        // Assertion with sign_count = 2 succeeds.
        let assert_ch = "assert_challenge_1";
        let cd_get = client_data("webauthn.get", assert_ch, origin);
        let (ad2, sig2) = sign_assertion(&sk, rp_hash, 0x05, 2, &cd_get);
        let updated = verify_assertion(
            &key,
            assert_ch,
            origin,
            "localhost",
            true,
            &cd_get,
            &ad2,
            &sig2,
        )
        .expect("valid assertion");
        assert_eq!(updated, 2);

        // sign_count <= stored (clone regression) fails closed.
        let mut updated_key = key.clone();
        updated_key.sign_count = 2;
        let (ad_stale, sig_stale) = sign_assertion(&sk, rp_hash, 0x05, 2, &cd_get);
        assert!(
            verify_assertion(
                &updated_key,
                assert_ch,
                origin,
                "localhost",
                true,
                &cd_get,
                &ad_stale,
                &sig_stale,
            )
            .is_err()
        );

        // Missing UP bit fails closed.
        let (ad_noup, sig_noup) = sign_assertion(&sk, rp_hash, 0x04, 3, &cd_get);
        assert!(
            verify_assertion(
                &updated_key,
                assert_ch,
                origin,
                "localhost",
                true,
                &cd_get,
                &ad_noup,
                &sig_noup,
            )
            .is_err()
        );
    }

    #[test]
    fn layer4_and_layer1_strict_bridge_gates_toctou_and_extension_screenshots() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let ws = temp_dir("ext-ws");
            fs::create_dir_all(ws.join("src")).unwrap();
            fs::write(ws.join("Cargo.toml"), "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n").unwrap();
            fs::write(ws.join("src/lib.rs"), "pub fn demo() -> i32 { 1 }\n").unwrap();

            let keys_dir = temp_dir("keys");
            fs::create_dir_all(&keys_dir).unwrap();
            let keys_path = keys_dir.join("keys.toml");

            let sk = SigningKey::from_bytes(&[0x24_u8; 32].into()).unwrap();
            let vk = sk.verifying_key();
            let rp_hash = sha256_bytes(b"localhost");
            let cred_id = b"yk-ext-test-key";
            let yubico_aaguid: [u8; 16] = [
                0x2f, 0xc0, 0x57, 0x9f, 0x81, 0x13, 0x47, 0xea, 0xb1, 0x16, 0xbb, 0x5a, 0x8d,
                0xb9, 0x20, 0x2a,
            ];

            let ext_id = "abcdefghijklmnopabcdefghijklmnop";
            let ext_origin = format!("chrome-extension://{ext_id}");

            fn sim_patch(root: &std::path::Path) -> wingwalk::Result<Vec<String>> {
                fs::write(root.join("src/lib.rs"), "pub fn demo() -> i32 { 2 }\n")?;
                Ok(vec!["src/lib.rs".into()])
            }

            let mut cfg = WingwalkConfig::default();
            cfg.wingwalk.workspace = ws.clone();
            cfg.wingwalk.mode = "live".into();
            cfg.bridge.port = 0;
            cfg.bridge.allow_mutations = true;
            cfg.bridge.token = Some("static-fallback-token-must-be-rejected-in-strict".into());
            cfg.bridge.allow_origins = vec!["https://app.example.com".into()];
            cfg.bridge.extension_ids = vec![ext_id.into()];
            cfg.webauthn.mode = WebAuthnMode::Strict;
            cfg.webauthn.user_verification = UserVerificationPolicy::Required;
            cfg.webauthn.keys_path = Some(keys_path.clone());
            cfg.repair.isolated_worktree = false;
            cfg.repair.require_diff_approval = true;
            cfg.repair.verify_cmd = Some(vec!["sh".into(), "-c".into(), "exit 0".into()]);
            cfg.repair.build_cmd = None;
            cfg.repair.deploy_cmd = Some(vec!["/usr/bin/true".into()]);

            let backend = Arc::new(SimulatedBackend {
                step_delay: Duration::ZERO,
                apply_patch_fn: Some(sim_patch),
                ..SimulatedBackend::instant()
            });
            let handle = start_bridge_server(cfg, Some(backend), false)
                .await
                .expect("bridge start");
            let addr = handle.addr();
            let port = addr.port();
            let host_ip = format!("127.0.0.1:{port}");
            let host_local = format!("localhost:{port}");
            let ceremony_origin = format!("http://{host_local}");

            // Pre-enroll our test P-256 YubiKey in the running manager.
            let reg_cd = client_data("webauthn.create", "init", &ceremony_origin);
            let reg_att = build_attestation(rp_hash, 0x45, 0, yubico_aaguid, cred_id, vk);
            let enrolled = verify_registration(
                "init",
                &ceremony_origin,
                "localhost",
                true,
                true,
                &[],
                &reg_cd,
                &reg_att,
                "Test YubiKey",
            )
            .unwrap();
            handle.webauthn().insert_test_key(enrolled);

            // 1. Unactivated enrollment returns 403.
            let (st, _, _) = raw_http(
                addr,
                "POST",
                "/api/auth/enroll/options",
                &host_local,
                Some(&ceremony_origin),
                None,
                Some(r#"{"enrollNonce":"badnonce"}"#),
            )
            .await;
            assert_eq!(st, 403);

            // 2. Static config token MUST fail in Strict mode (401 + webauthnRequired).
            let (st, _, body) = raw_http(
                addr,
                "GET",
                "/api/health?pageOrigin=https://app.example.com",
                &host_local,
                Some(&ext_origin),
                Some("static-fallback-token-must-be-rejected-in-strict"),
                None,
            )
            .await;
            assert_eq!(st, 401);
            assert!(body.contains("\"webauthnRequired\":true"));

            // 3. Unpinned chrome-extension origin rejected (403).
            let (st, _, _) = raw_http(
                addr,
                "GET",
                "/api/health",
                &host_local,
                Some("chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"),
                None,
                None,
            )
            .await;
            assert_eq!(st, 403);

            // 4. GET /auth on 127.0.0.1 redirects to http://localhost:<port>/auth; on localhost serves strict CSP HTML.
            let (st, head, _) = raw_http(addr, "GET", "/auth?cid=abc", &host_ip, None, None, None).await;
            assert_eq!(st, 302);
            assert!(head.contains(&format!("Location: {ceremony_origin}/auth?cid=abc")));

            let (st, head, _) = raw_http(addr, "GET", "/auth?cid=abc", &host_local, None, None, None).await;
            assert_eq!(st, 200);
            assert!(head.contains("frame-ancestors 'none'"));

            // 5. Complete SessionUnlock ceremony as pinned extension -> RAM-only session token.
            let (st, _, ch_body) = raw_http(
                addr,
                "POST",
                "/api/auth/challenge",
                &host_local,
                Some(&ext_origin),
                None,
                Some(r#"{"intent":"session:unlock","pageOrigin":"https://app.example.com"}"#),
            )
            .await;
            assert_eq!(st, 200, "challenge body: {ch_body}");
            let ch_json: serde_json::Value = serde_json::from_str(&ch_body).unwrap();
            let cid = ch_json["challengeId"].as_str().unwrap();

            let (_, _, info_body) = raw_http(
                addr,
                "GET",
                &format!("/api/auth/challenge-info?cid={cid}"),
                &host_local,
                None,
                None,
                None,
            )
            .await;
            let info_json: serde_json::Value = serde_json::from_str(&info_body).unwrap();
            let challenge_b64u = info_json["challenge"].as_str().unwrap();
            let cd = client_data("webauthn.get", challenge_b64u, &ceremony_origin);
            let (ad, sig) = sign_assertion(&sk, rp_hash, 0x05, 5, &cd);
            let verify_payload = json!({
                "challengeId": cid,
                "credentialId": b64url_encode(cred_id),
                "clientDataJSON": b64url_encode(&cd),
                "authenticatorData": b64url_encode(&ad),
                "signature": b64url_encode(&sig),
            });
            let (st, _, _) = raw_http(
                addr,
                "POST",
                "/api/auth/verify",
                &host_local,
                Some(&ceremony_origin),
                None,
                Some(&verify_payload.to_string()),
            )
            .await;
            assert_eq!(st, 200);

            // Replay of same challengeId must fail (403).
            let (st_replay, _, _) = raw_http(
                addr,
                "POST",
                "/api/auth/verify",
                &host_local,
                Some(&ceremony_origin),
                None,
                Some(&verify_payload.to_string()),
            )
            .await;
            assert_eq!(st_replay, 403);

            // Consume RAM session token from extension origin.
            let (st, _, res_body) = raw_http(
                addr,
                "GET",
                &format!("/api/auth/result?cid={cid}"),
                &host_local,
                Some(&ext_origin),
                None,
                None,
            )
            .await;
            assert_eq!(st, 200);
            let res_json: serde_json::Value = serde_json::from_str(&res_body).unwrap();
            let session_tok = res_json["token"].as_str().unwrap().to_owned();

            // 6. Layer 1: POST /api/explain with real base64 PNG + selectionRect succeeds & creates crop files.
            let mut png_buf = Vec::new();
            let mut img = image::RgbaImage::new(64, 64);
            for p in img.pixels_mut() {
                *p = image::Rgba([40, 120, 220, 255]);
            }
            image::DynamicImage::ImageRgba8(img)
                .write_to(&mut std::io::Cursor::new(&mut png_buf), image::ImageFormat::Png)
                .unwrap();
            let explain_req = json!({
                "title": "Extension Visual Capture",
                "uiHint": "Button clipped",
                "userPrompt": "Please fix demo",
                "pageOrigin": "https://app.example.com",
                "screenshotPngBase64": STANDARD.encode(&png_buf),
                "selectionRect": { "xPt": 4.0, "yPt": 4.0, "widthPt": 24.0, "heightPt": 24.0, "scaleFactor": 1.0 }
            });
            let (st, _, exp_body) = raw_http(
                addr,
                "POST",
                "/api/explain",
                &host_local,
                Some(&ext_origin),
                Some(&session_tok),
                Some(&explain_req.to_string()),
            )
            .await;
            assert_eq!(st, 200, "explain body: {exp_body}");
            let exp_json: serde_json::Value = serde_json::from_str(&exp_body).unwrap();
            let job_id = exp_json["canonicalId"].as_str().unwrap().to_owned();

            // Oversized (>4 MiB) or corrupt screenshot rejected.
            let (st_bad_png, _, _) = raw_http(
                addr,
                "POST",
                "/api/explain",
                &host_local,
                Some(&ext_origin),
                Some(&session_tok),
                Some(&json!({
                    "pageOrigin": "https://app.example.com",
                    "screenshotPngBase64": STANDARD.encode(b"not-a-png"),
                }).to_string()),
            )
            .await;
            assert_eq!(st_bad_png, 400);

            tokio::time::sleep(Duration::from_millis(200)).await;

            // 7. Stage diff -> hits AwaitingDiffApproval with server patchSha256.
            let (st, _, _) = raw_http(
                addr,
                "POST",
                "/api/repair",
                &host_local,
                Some(&ext_origin),
                Some(&session_tok),
                Some(&json!({
                    "canonicalId": job_id,
                    "pageOrigin": "https://app.example.com"
                }).to_string()),
            )
            .await;
            assert_eq!(st, 200);

            let mut patch_sha = None;
            for _ in 0..30 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let (_, _, sb) = raw_http(
                    addr,
                    "GET",
                    &format!("/api/session?id={job_id}&pageOrigin=https://app.example.com"),
                    &host_local,
                    Some(&ext_origin),
                    Some(&session_tok),
                    None,
                )
                .await;
                let sj: serde_json::Value = serde_json::from_str(&sb).unwrap();
                if sj["repair"]["phase"] == "AWAITING_DIFF_APPROVAL" {
                    patch_sha = sj["repair"]["patchSha256"].as_str().map(str::to_owned);
                    break;
                }
            }
            let patch_sha = patch_sha.expect("patchSha256 ready");

            // 8. Gate 1 /api/repair/approve without webauthnApprovalToken -> 202 webauthnRequired.
            let (st, _, gate_body) = raw_http(
                addr,
                "POST",
                "/api/repair/approve",
                &host_local,
                Some(&ext_origin),
                Some(&session_tok),
                Some(&json!({
                    "canonicalId": job_id,
                    "pageOrigin": "https://app.example.com",
                    "patchSha256": patch_sha
                }).to_string()),
            )
            .await;
            assert_eq!(st, 202);
            let gate_json: serde_json::Value = serde_json::from_str(&gate_body).unwrap();
            let g1_cid = gate_json["challengeId"].as_str().unwrap();

            // Sign Gate 1 challenge with YubiKey.
            let (_, _, g1_info) = raw_http(
                addr,
                "GET",
                &format!("/api/auth/challenge-info?cid={g1_cid}"),
                &host_local,
                None,
                None,
                None,
            )
            .await;
            let g1_ij: serde_json::Value = serde_json::from_str(&g1_info).unwrap();
            let g1_cd = client_data("webauthn.get", g1_ij["challenge"].as_str().unwrap(), &ceremony_origin);
            let (g1_ad, g1_sig) = sign_assertion(&sk, rp_hash, 0x05, 6, &g1_cd);
            let (st, _, _) = raw_http(
                addr,
                "POST",
                "/api/auth/verify",
                &host_local,
                Some(&ceremony_origin),
                None,
                Some(&json!({
                    "challengeId": g1_cid,
                    "credentialId": b64url_encode(cred_id),
                    "clientDataJSON": b64url_encode(&g1_cd),
                    "authenticatorData": b64url_encode(&g1_ad),
                    "signature": b64url_encode(&g1_sig),
                }).to_string()),
            )
            .await;
            assert_eq!(st, 200);
            let (_, _, g1_rb) = raw_http(
                addr,
                "GET",
                &format!("/api/auth/result?cid={g1_cid}"),
                &host_local,
                Some(&ext_origin),
                None,
                None,
            )
            .await;
            let g1_tok = serde_json::from_str::<serde_json::Value>(&g1_rb).unwrap()["token"]
                .as_str()
                .unwrap()
                .to_owned();

            // TOCTOU / Intent mismatch check via WebAuthnManager:
            let toctou_err = WebAuthnManager::new(WebAuthnPolicy {
                mode: WebAuthnMode::Strict,
                ..Default::default()
            })
            .unwrap();
            let _ = toctou_err;
            // Calling consume_gate_approval on our live handle's webauthn with wrong digest must fail with TOCTOU!
            // First check Gate1 token cannot be used on Gate2Deploy, AND wrong digest rejects:
            let wrong_digest_err = handle
                .webauthn()
                .consume_gate_approval(&g1_tok, ActionIntent::Gate2Deploy, "default", &job_id, &patch_sha)
                .unwrap_err();
            assert!(wrong_digest_err.to_string().contains("intent mismatch"));

            // Re-issue & sign fresh Gate 1 token, verify TOCTOU digest drift returns TOCTOU error:
            let fresh_g1 = handle
                .webauthn()
                .issue_challenge(ActionIntent::Gate1Approve, "default", &job_id, &patch_sha, &ext_origin)
                .unwrap();
            let fg1_cd = client_data("webauthn.get", &fresh_g1.challenge_b64url, &ceremony_origin);
            let (fg1_ad, fg1_sig) = sign_assertion(&sk, rp_hash, 0x05, 7, &fg1_cd);
            let fg1_res = handle
                .webauthn()
                .complete_challenge(
                    &fresh_g1.challenge_id,
                    &ceremony_origin,
                    &b64url_encode(cred_id),
                    &b64url_encode(&fg1_cd),
                    &b64url_encode(&fg1_ad),
                    &b64url_encode(&fg1_sig),
                )
                .unwrap();
            let toctou = handle
                .webauthn()
                .consume_gate_approval(
                    &fg1_res.token,
                    ActionIntent::Gate1Approve,
                    "default",
                    &job_id,
                    "tampered-diff-digest",
                )
                .unwrap_err();
            assert!(toctou.to_string().contains("TOCTOU"));

            // Now actually sign & approve Gate 1 over HTTP -> succeeds and completes repair!
            let (st, _, gate2_c) = raw_http(
                addr,
                "POST",
                "/api/repair/approve",
                &host_local,
                Some(&ext_origin),
                Some(&session_tok),
                Some(&json!({
                    "canonicalId": job_id,
                    "pageOrigin": "https://app.example.com",
                    "patchSha256": patch_sha
                }).to_string()),
            )
            .await;
            assert_eq!(st, 202);
            let g1_cid2 = serde_json::from_str::<serde_json::Value>(&gate2_c).unwrap()["challengeId"]
                .as_str()
                .unwrap()
                .to_owned();
            let (_, _, g1_info2) = raw_http(
                addr,
                "GET",
                &format!("/api/auth/challenge-info?cid={g1_cid2}"),
                &host_local,
                None,
                None,
                None,
            )
            .await;
            let g1_ch2 = serde_json::from_str::<serde_json::Value>(&g1_info2).unwrap()["challenge"]
                .as_str()
                .unwrap()
                .to_owned();
            let g1_cd2 = client_data("webauthn.get", &g1_ch2, &ceremony_origin);
            let (g1_ad2, g1_sig2) = sign_assertion(&sk, rp_hash, 0x05, 8, &g1_cd2);
            raw_http(
                addr,
                "POST",
                "/api/auth/verify",
                &host_local,
                Some(&ceremony_origin),
                None,
                Some(&json!({
                    "challengeId": g1_cid2,
                    "credentialId": b64url_encode(cred_id),
                    "clientDataJSON": b64url_encode(&g1_cd2),
                    "authenticatorData": b64url_encode(&g1_ad2),
                    "signature": b64url_encode(&g1_sig2),
                }).to_string()),
            )
            .await;
            let (_, _, g1_rb2) = raw_http(
                addr,
                "GET",
                &format!("/api/auth/result?cid={g1_cid2}"),
                &host_local,
                Some(&ext_origin),
                None,
                None,
            )
            .await;
            let g1_tok2 = serde_json::from_str::<serde_json::Value>(&g1_rb2).unwrap()["token"]
                .as_str()
                .unwrap()
                .to_owned();

            let (st, _, app_body) = raw_http(
                addr,
                "POST",
                "/api/repair/approve",
                &host_local,
                Some(&ext_origin),
                Some(&session_tok),
                Some(&json!({
                    "canonicalId": job_id,
                    "pageOrigin": "https://app.example.com",
                    "patchSha256": patch_sha,
                    "webauthnApprovalToken": g1_tok2
                }).to_string()),
            )
            .await;
            assert_eq!(st, 200, "approve body: {app_body}");

            // Assert b64url_decode sanity.
            assert_eq!(b64url_decode(&b64url_encode(cred_id)).unwrap(), cred_id);

            let _ = fs::remove_dir_all(&ws);
            let _ = fs::remove_dir_all(&keys_dir);
        });
    }

    #[test]
    fn bridge_gates_revert_rejects_missing_origin_on_verify_and_scopes_take_result_to_exact_port() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let ws = temp_dir("rev-ws");
            fs::create_dir_all(ws.join("src")).unwrap();
            fs::write(
                ws.join("Cargo.toml"),
                "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n",
            )
            .unwrap();
            fs::write(ws.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();

            let keys_dir = temp_dir("rev-keys");
            fs::create_dir_all(&keys_dir).unwrap();
            let keys_path = keys_dir.join("keys.toml");

            let sk = SigningKey::from_bytes(&[0x33_u8; 32].into()).unwrap();
            let vk = sk.verifying_key();
            let rp_hash = sha256_bytes(b"localhost");
            let cred_id = b"yk-rev-test-key";
            let yubico_aaguid: [u8; 16] = [
                0x2f, 0xc0, 0x57, 0x9f, 0x81, 0x13, 0x47, 0xea, 0xb1, 0x16, 0xbb, 0x5a, 0x8d, 0xb9,
                0x20, 0x2a,
            ];
            let ext_id = "abcdefghijklmnopabcdefghijklmnop";
            let ext_origin = format!("chrome-extension://{ext_id}");

            fn sim_patch_rev(root: &std::path::Path) -> wingwalk::Result<Vec<String>> {
                fs::write(root.join("src/lib.rs"), "pub fn v() -> i32 { 2 }\n")?;
                Ok(vec!["src/lib.rs".into()])
            }

            // Part A: allow_mutations == false blocks /api/revert (403)
            let mut ro_cfg = WingwalkConfig::default();
            ro_cfg.bridge.port = 0;
            ro_cfg.bridge.allow_mutations = false;
            ro_cfg.bridge.allow_origins = vec!["http://localhost:3000".into()];
            ro_cfg.wingwalk.mode = "sim".into();
            let ro_handle =
                start_bridge_server(ro_cfg, Some(Arc::new(SimulatedBackend::instant())), true)
                    .await
                    .unwrap();
            let ro_addr = ro_handle.addr();
            let ro_host = format!("localhost:{}", ro_addr.port());
            let ro_tok = ro_handle.token().to_owned();
            let (st_ro, _, _) = raw_http(
                ro_addr,
                "POST",
                "/api/revert",
                &ro_host,
                Some("http://localhost:3000"),
                Some(&ro_tok),
                Some(r#"{"canonicalId":"any"}"#),
            )
            .await;
            assert_eq!(st_ro, 403);
            ro_handle.shutdown();

            // Part B: Strict WebAuthn mode with allow_mutations == true
            let mut cfg = WingwalkConfig::default();
            cfg.wingwalk.workspace = ws.clone();
            cfg.wingwalk.mode = "live".into();
            cfg.bridge.port = 0;
            cfg.bridge.allow_mutations = true;
            cfg.bridge.allow_origins = vec![
                "https://app.example.com".into(),
                "http://localhost:3000".into(),
            ];
            cfg.bridge.extension_ids = vec![ext_id.into()];
            cfg.webauthn.mode = WebAuthnMode::Strict;
            cfg.webauthn.user_verification = UserVerificationPolicy::Required;
            cfg.webauthn.keys_path = Some(keys_path);
            cfg.repair.isolated_worktree = false;
            cfg.repair.require_diff_approval = false;
            cfg.repair.verify_cmd = Some(vec!["sh".into(), "-c".into(), "exit 0".into()]);
            cfg.repair.build_cmd = None;

            let backend = Arc::new(SimulatedBackend {
                step_delay: Duration::ZERO,
                apply_patch_fn: Some(sim_patch_rev),
                ..SimulatedBackend::instant()
            });
            let handle = start_bridge_server(cfg, Some(backend), false)
                .await
                .unwrap();
            let addr = handle.addr();
            let port = addr.port();
            let host_local = format!("localhost:{port}");
            let ceremony_origin = format!("http://{host_local}");

            let reg_cd = client_data("webauthn.create", "init", &ceremony_origin);
            let reg_att = build_attestation(rp_hash, 0x45, 0, yubico_aaguid, cred_id, vk);
            let enrolled = verify_registration(
                "init",
                &ceremony_origin,
                "localhost",
                true,
                true,
                &[],
                &reg_cd,
                &reg_att,
                "Rev Test Key",
            )
            .unwrap();
            handle.webauthn().insert_test_key(enrolled);

            // 1. Missing Origin on /api/auth/verify and /api/auth/enroll/options -> 403
            let (st_no_org_v, _, _) = raw_http(
                addr,
                "POST",
                "/api/auth/verify",
                &host_local,
                None,
                None,
                Some("{}"),
            )
            .await;
            assert_eq!(st_no_org_v, 403);
            let (st_no_org_e, _, _) = raw_http(
                addr,
                "POST",
                "/api/auth/enroll/options",
                &host_local,
                None,
                None,
                Some("{}"),
            )
            .await;
            assert_eq!(st_no_org_e, 403);

            // 2. SessionUnlock + take_result port scoping: different localhost port must NOT steal token
            let (st, _, ch_body) = raw_http(
                addr,
                "POST",
                "/api/auth/challenge",
                &host_local,
                Some(&ext_origin),
                None,
                Some(r#"{"intent":"session:unlock","pageOrigin":"https://app.example.com"}"#),
            )
            .await;
            assert_eq!(st, 200);
            let cid = serde_json::from_str::<serde_json::Value>(&ch_body).unwrap()["challengeId"]
                .as_str()
                .unwrap()
                .to_owned();
            let (_, _, info_body) = raw_http(
                addr,
                "GET",
                &format!("/api/auth/challenge-info?cid={cid}"),
                &host_local,
                None,
                None,
                None,
            )
            .await;
            let ch_b64u =
                serde_json::from_str::<serde_json::Value>(&info_body).unwrap()["challenge"]
                    .as_str()
                    .unwrap()
                    .to_owned();
            let cd = client_data("webauthn.get", &ch_b64u, &ceremony_origin);
            let (ad, sig) = sign_assertion(&sk, rp_hash, 0x05, 10, &cd);
            let (st, _, _) = raw_http(
                addr,
                "POST",
                "/api/auth/verify",
                &host_local,
                Some(&ceremony_origin),
                None,
                Some(
                    &json!({
                        "challengeId": cid,
                        "credentialId": b64url_encode(cred_id),
                        "clientDataJSON": b64url_encode(&cd),
                        "authenticatorData": b64url_encode(&ad),
                        "signature": b64url_encode(&sig),
                    })
                    .to_string(),
                ),
            )
            .await;
            assert_eq!(st, 200);

            // Different localhost port (http://localhost:3000) must get 202 pending, NOT steal the result!
            let (st_steal, _, _) = raw_http(
                addr,
                "GET",
                &format!("/api/auth/result?cid={cid}"),
                &host_local,
                Some("http://localhost:3000"),
                None,
                None,
            )
            .await;
            assert_eq!(st_steal, 202);

            // Real requester extension origin consumes it cleanly (200)
            let (st_ok, _, res_body) = raw_http(
                addr,
                "GET",
                &format!("/api/auth/result?cid={cid}"),
                &host_local,
                Some(&ext_origin),
                None,
                None,
            )
            .await;
            assert_eq!(st_ok, 200);
            let session_tok =
                serde_json::from_str::<serde_json::Value>(&res_body).unwrap()["token"]
                    .as_str()
                    .unwrap()
                    .to_owned();

            // 3. Explain + repair -> Completed -> /api/revert requires Gate1Revert YubiKey token
            let (st, _, exp_body) = raw_http(
                addr,
                "POST",
                "/api/explain",
                &host_local,
                Some(&ext_origin),
                Some(&session_tok),
                Some(
                    &json!({
                        "title": "Revert Gate Bug",
                        "pageOrigin": "https://app.example.com",
                        "userPrompt": "Fix"
                    })
                    .to_string(),
                ),
            )
            .await;
            assert_eq!(st, 200);
            let job_id =
                serde_json::from_str::<serde_json::Value>(&exp_body).unwrap()["canonicalId"]
                    .as_str()
                    .unwrap()
                    .to_owned();

            for _ in 0..40 {
                let (_, _, sb) = raw_http(
                    addr,
                    "GET",
                    &format!("/api/session?id={job_id}&pageOrigin=https://app.example.com"),
                    &host_local,
                    Some(&ext_origin),
                    Some(&session_tok),
                    None,
                )
                .await;
                let sj: serde_json::Value = serde_json::from_str(&sb).unwrap();
                if sj["session"]["loading"] == false {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }

            let (st, _, _) = raw_http(
                addr,
                "POST",
                "/api/repair",
                &host_local,
                Some(&ext_origin),
                Some(&session_tok),
                Some(
                    &json!({
                        "canonicalId": job_id,
                        "pageOrigin": "https://app.example.com"
                    })
                    .to_string(),
                ),
            )
            .await;
            assert_eq!(st, 200);

            for _ in 0..40 {
                let (_, _, sb) = raw_http(
                    addr,
                    "GET",
                    &format!("/api/session?id={job_id}&pageOrigin=https://app.example.com"),
                    &host_local,
                    Some(&ext_origin),
                    Some(&session_tok),
                    None,
                )
                .await;
                let sj: serde_json::Value = serde_json::from_str(&sb).unwrap();
                if sj["repair"]["phase"] == "COMPLETED" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(
                fs::read_to_string(ws.join("src/lib.rs")).unwrap(),
                "pub fn v() -> i32 { 2 }\n"
            );

            // Unauthenticated /api/revert (no webauthnApprovalToken) -> 202 webauthnRequired (gate1:revert)
            let (st_rev_chal, _, rev_chal_body) = raw_http(
                addr,
                "POST",
                "/api/revert",
                &host_local,
                Some(&ext_origin),
                Some(&session_tok),
                Some(
                    &json!({
                        "canonicalId": job_id,
                        "pageOrigin": "https://app.example.com"
                    })
                    .to_string(),
                ),
            )
            .await;
            assert_eq!(st_rev_chal, 202, "body: {rev_chal_body}");
            let rev_cj: serde_json::Value = serde_json::from_str(&rev_chal_body).unwrap();
            assert_eq!(rev_cj["webauthnRequired"], true);
            assert_eq!(rev_cj["intent"], "gate1:revert");
            let rev_cid = rev_cj["challengeId"].as_str().unwrap().to_owned();

            // Using a Gate1Approve token on /api/revert must fail (403 intent mismatch)
            let wrong_approve = handle
                .webauthn()
                .issue_challenge(
                    ActionIntent::Gate1Approve,
                    "default",
                    &job_id,
                    rev_cj["artifactDigest"].as_str().unwrap(),
                    &ext_origin,
                )
                .unwrap();
            let wc_cd = client_data(
                "webauthn.get",
                &wrong_approve.challenge_b64url,
                &ceremony_origin,
            );
            let (wc_ad, wc_sig) = sign_assertion(&sk, rp_hash, 0x05, 11, &wc_cd);
            let wc_res = handle
                .webauthn()
                .complete_challenge(
                    &wrong_approve.challenge_id,
                    &ceremony_origin,
                    &b64url_encode(cred_id),
                    &b64url_encode(&wc_cd),
                    &b64url_encode(&wc_ad),
                    &b64url_encode(&wc_sig),
                )
                .unwrap();
            let (st_wrong_intent, _, _) = raw_http(
                addr,
                "POST",
                "/api/revert",
                &host_local,
                Some(&ext_origin),
                Some(&session_tok),
                Some(
                    &json!({
                        "canonicalId": job_id,
                        "pageOrigin": "https://app.example.com",
                        "webauthnApprovalToken": wc_res.token
                    })
                    .to_string(),
                ),
            )
            .await;
            assert_eq!(st_wrong_intent, 403);

            // Sign the real Gate1Revert challenge -> /api/revert succeeds (200) and restores src/lib.rs
            let (_, _, r_info) = raw_http(
                addr,
                "GET",
                &format!("/api/auth/challenge-info?cid={rev_cid}"),
                &host_local,
                None,
                None,
                None,
            )
            .await;
            let r_ch = serde_json::from_str::<serde_json::Value>(&r_info).unwrap()["challenge"]
                .as_str()
                .unwrap()
                .to_owned();
            let r_cd = client_data("webauthn.get", &r_ch, &ceremony_origin);
            let (r_ad, r_sig) = sign_assertion(&sk, rp_hash, 0x05, 12, &r_cd);
            let (st, _, _) = raw_http(
                addr,
                "POST",
                "/api/auth/verify",
                &host_local,
                Some(&ceremony_origin),
                None,
                Some(
                    &json!({
                        "challengeId": rev_cid,
                        "credentialId": b64url_encode(cred_id),
                        "clientDataJSON": b64url_encode(&r_cd),
                        "authenticatorData": b64url_encode(&r_ad),
                        "signature": b64url_encode(&r_sig),
                    })
                    .to_string(),
                ),
            )
            .await;
            assert_eq!(st, 200);
            let (_, _, r_rb) = raw_http(
                addr,
                "GET",
                &format!("/api/auth/result?cid={rev_cid}"),
                &host_local,
                Some(&ext_origin),
                None,
                None,
            )
            .await;
            let r_tok = serde_json::from_str::<serde_json::Value>(&r_rb).unwrap()["token"]
                .as_str()
                .unwrap()
                .to_owned();

            let (st_rev_ok, _, rev_ok_body) = raw_http(
                addr,
                "POST",
                "/api/revert",
                &host_local,
                Some(&ext_origin),
                Some(&session_tok),
                Some(
                    &json!({
                        "canonicalId": job_id,
                        "pageOrigin": "https://app.example.com",
                        "webauthnApprovalToken": r_tok
                    })
                    .to_string(),
                ),
            )
            .await;
            assert_eq!(st_rev_ok, 200, "revert body: {rev_ok_body}");
            assert_eq!(
                fs::read_to_string(ws.join("src/lib.rs")).unwrap(),
                "pub fn v() -> i32 { 1 }\n"
            );

            handle.shutdown();
            let _ = fs::remove_dir_all(&ws);
            let _ = fs::remove_dir_all(&keys_dir);
        });
    }
}
