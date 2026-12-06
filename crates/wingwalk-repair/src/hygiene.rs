#![forbid(unsafe_code)]

//! Clean-room GitHub pre-push hygiene audit (`audit_repo_for_github_push`) and workspace cleanup.
//!
//! Scans tracked files and unpushed commits for:
//! - Private absolute filesystem paths (`/Users/<real>`, `/Volumes/<real>`, `/home/<real>`)
//! - RFC1918 LAN IPv4 addresses (`10.x.x.x`, `172.16-31.x.x`, `192.168.x.x`)
//! - Secret tokens (`ghp_`, `gho_`, `github_pat_`, `AKIA...`, `sk-...`, PEM private key headers)
//! - Legacy hardcoded bridge port (`41900`) and private vendor bundle paths (`ZCode.app`)
//! - Prohibited `.github/workflows/` hosted CI definitions

use crate::error::{RepairError, Result};
use crate::policy::safe_git_command;
use std::fs;
use std::path::Path;

/// Clean-room & git readiness audit summary executed before pushing to GitHub.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrePushAudit {
    pub clean: bool,
    pub branch: String,
    pub remote: String,
    pub ahead_count: usize,
    pub dirty_files: Vec<String>,
    pub findings: Vec<String>,
}

/// Scans `text` line-by-line for private paths, RFC1918 IPs, secret tokens, legacy hardcoded ports,
/// and private vendor bundle paths.
pub fn scan_text_for_hygiene(label: &str, text: &str, findings: &mut Vec<String>) {
    // Construct sensitive detection markers via `concat!` so this clean-room scanner never triggers
    // static grep rules on its own source file.
    let user_prefix = concat!("/Us", "ers/");
    let vol_prefix = concat!("/Vol", "umes/");
    let home_prefix = concat!("/ho", "me/");
    let pem_rsa = concat!("-----BEGIN ", "RSA PRIVATE KEY-----");
    let pem_ssh = concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----");
    let pem_ec = concat!("-----BEGIN ", "EC PRIVATE KEY-----");
    let legacy_port = concat!("419", "00");
    let vendor_app = concat!("ZCo", "de.app");

    for (idx, line) in text.lines().enumerate() {
        let lineno = idx + 1;

        // 1. Private filesystem paths.
        for marker in [user_prefix, vol_prefix, home_prefix] {
            if let Some(pos) = line.find(marker) {
                let tail = &line[pos + marker.len()..];
                let seg = tail
                    .split(['/', '"', '\'', ' ', '`', '\\', ')', ']'])
                    .next()
                    .unwrap_or("");
                if seg.len() >= 2
                    && seg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                    && !matches!(
                        seg,
                        "xxx" | "user" | "demo" | "example" | "test-home" | "test-user" | "dev"
                    )
                {
                    findings.push(format!(
                        "{label}:{lineno}: private filesystem path `{marker}{seg}`"
                    ));
                }
            }
        }

        // 2. RFC1918 private LAN IPv4 addresses.
        if let Some(ip) = find_rfc1918_ipv4(line) {
            findings.push(format!(
                "{label}:{lineno}: private RFC1918 LAN IP address `{ip}`"
            ));
        }

        // 3. Secret tokens and PEM private keys.
        for pat in ["ghp_", "gho_", "github_pat_"] {
            if let Some(pos) = line.find(pat) {
                let rest = &line[pos + pat.len()..];
                if rest.len() >= 16
                    && rest
                        .bytes()
                        .take(16)
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    findings.push(format!(
                        "{label}:{lineno}: potential GitHub secret token `{pat}...`"
                    ));
                }
            }
        }
        if let Some(pos) = line.find("AKIA") {
            let rest = &line[pos + 4..];
            if rest.len() >= 16
                && rest
                    .bytes()
                    .take(16)
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                findings.push(format!(
                    "{label}:{lineno}: potential AWS access key `AKIA...`"
                ));
            }
        }
        for pem in [pem_ssh, pem_rsa, pem_ec] {
            if line.contains(pem) {
                findings.push(format!("{label}:{lineno}: potential private key header"));
            }
        }
        if let Some(pos) = line.find("sk-") {
            let rest = &line[pos + 3..];
            if rest.len() >= 16 && rest.bytes().take(16).all(|b| b.is_ascii_alphanumeric()) {
                findings.push(format!(
                    "{label}:{lineno}: potential API secret token `sk-...`"
                ));
            }
        }

        // 4. Hardcoded legacy port (41900) and private vendor app bundle (ZCode.app).
        if has_standalone_token(line, legacy_port) {
            findings.push(format!(
                "{label}:{lineno}: hardcoded legacy bridge port `{legacy_port}`"
            ));
        }
        if line.contains(vendor_app) {
            findings.push(format!(
                "{label}:{lineno}: private vendor app path `{vendor_app}`"
            ));
        }
    }
}

fn has_standalone_token(line: &str, token: &str) -> bool {
    let bytes = line.as_bytes();
    let mut start = 0;
    while let Some(rel) = line[start..].find(token) {
        let pos = start + rel;
        let end = pos + token.len();
        let left_ok = pos == 0 || !bytes[pos - 1].is_ascii_digit();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_digit();
        if left_ok && right_ok {
            return true;
        }
        start = end;
    }
    false
}

/// Detects RFC1918 IPv4 literals (`10.x.x.x`, `172.16-31.x.x`, `192.168.x.x`) bounded by
/// non-digit/non-dot characters so semver strings or larger numbers do not false-positive.
fn find_rfc1918_ipv4(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let left_ok = i == 0 || (!bytes[i - 1].is_ascii_digit() && bytes[i - 1] != b'.');
        let mut j = i;
        while j < len && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
            j += 1;
        }
        let right_ok = j == len || (!bytes[j].is_ascii_digit() && bytes[j] != b'.');
        if left_ok && right_ok {
            let candidate = &line[i..j];
            let mut parts = candidate.split('.');
            if let (Some(a), Some(b), Some(c), Some(d), None) = (
                parts.next().and_then(|s| s.parse::<u8>().ok()),
                parts.next().and_then(|s| s.parse::<u8>().ok()),
                parts.next().and_then(|s| s.parse::<u8>().ok()),
                parts.next().and_then(|s| s.parse::<u8>().ok()),
                parts.next(),
            ) {
                let is_rfc1918 =
                    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168);
                if is_rfc1918 {
                    let _ = (c, d);
                    return Some(candidate.to_owned());
                }
            }
        }
        i = j;
    }
    None
}

/// Audits `workspace` for hosted CI workflows, private paths, RFC1918 LAN IPs, secret tokens,
/// legacy hardcoded bridge ports, and private vendor app paths prior to pushing to GitHub.
pub fn audit_repo_for_github_push(workspace: &Path) -> Result<PrePushAudit> {
    if !workspace.join(".git").exists() {
        return Err(RepairError::PolicyViolation(format!(
            "not a git repository: {}",
            workspace.display()
        )));
    }

    let branch = safe_git_command(workspace)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_else(|| "HEAD".to_owned());

    let remote = safe_git_command(workspace)
        .args(["remote"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .map(|s| s.trim().to_owned())
        })
        .unwrap_or_else(|| "origin".to_owned());

    let ahead_count = safe_git_command(workspace)
        .args(["rev-list", "--count", "@{u}..HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<usize>()
                .ok()
        })
        .unwrap_or(0);

    let mut dirty_files = Vec::new();
    if let Ok(out) = safe_git_command(workspace)
        .args(["status", "--porcelain"])
        .output()
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if !line.trim().is_empty() {
                dirty_files.push(line.to_owned());
            }
        }
    }

    let mut findings = Vec::new();

    if let Ok(out) = safe_git_command(workspace).args(["ls-files"]).output()
        && out.status.success()
    {
        for rel in String::from_utf8_lossy(&out.stdout).lines() {
            let rel_t = rel.trim();
            if rel_t.is_empty() {
                continue;
            }
            if rel_t.starts_with(".github/workflows/") {
                findings.push(format!("hosted CI workflow blocked: `{rel_t}`"));
            }
            let full = workspace.join(rel_t);
            if full.is_file()
                && let Ok(meta) = fs::metadata(&full)
                && meta.len() <= 512 * 1024
                && let Ok(body) = fs::read_to_string(&full)
            {
                scan_text_for_hygiene(rel_t, &body, &mut findings);
            }
        }
    }

    if workspace.join(".github/workflows").exists() {
        findings.push("`.github/workflows` directory exists in workspace".to_owned());
    }

    if ahead_count > 0
        && let Ok(out) = safe_git_command(workspace)
            .args(["diff", "@{u}..HEAD"])
            .output()
        && out.status.success()
    {
        let diff_txt = String::from_utf8_lossy(&out.stdout);
        scan_text_for_hygiene("unpushed-diff", &diff_txt, &mut findings);
    }

    let clean = findings.is_empty();
    Ok(PrePushAudit {
        clean,
        branch,
        remote,
        ahead_count,
        dirty_files,
        findings,
    })
}
