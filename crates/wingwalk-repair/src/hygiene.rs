#![forbid(unsafe_code)]

//! Clean-room GitHub pre-push hygiene audit (`audit_repo_for_github_push`) and workspace cleanup.
//!
//! Scans tracked files, unignored candidates and unpushed additions for:
//! - Private absolute filesystem paths (`/Users/<real>`, `/Volumes/<real>`, `/home/<real>`)
//! - RFC1918 LAN IPv4 addresses (`10.x.x.x`, `172.16-31.x.x`, `192.168.x.x`)
//! - Secret tokens (`ghp_`, `gho_`, `github_pat_`, `AKIA...`, `sk-...`, PEM private key headers)
//! - Legacy hardcoded bridge port and private vendor bundle paths
//! - Prohibited `.github/workflows/` hosted CI definitions

use crate::error::{RepairError, Result};
use crate::policy::{path_has_symlink_component, safe_git_command};
use std::fs;
use std::io::{BufRead, BufReader, Read};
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
    for (index, line) in text.lines().enumerate() {
        scan_line(label, index + 1, line, findings);
    }
}

fn scan_line(label: &str, lineno: usize, line: &str, findings: &mut Vec<String>) {
    // Construct sensitive detection markers via `concat!` so this clean-room scanner never triggers
    // static grep rules on its own source file.
    let user_prefix = concat!("/Us", "ers/");
    let vol_prefix = concat!("/Vol", "umes/");
    let home_prefix = concat!("/ho", "me/");
    let pem_rsa = concat!("-----BEGIN ", "RSA PRIVATE KEY-----");
    let pem_ssh = concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----");
    let pem_ec = concat!("-----BEGIN ", "EC PRIVATE KEY-----");
    let pem_pkcs8 = concat!("-----BEGIN ", "PRIVATE KEY-----");
    let pem_dsa = concat!("-----BEGIN ", "DSA PRIVATE KEY-----");
    let pem_enc = concat!("-----BEGIN ", "ENCRYPTED PRIVATE KEY-----");
    let legacy_port = concat!("419", "00");
    let vendor_app = concat!("ZCo", "de.app");

    let line_bytes = line.as_bytes();

    // 1. Private filesystem paths — scan ALL occurrences per line (so an allowlisted path
    //    like `/Users/example` earlier on the line never masks a real path later!).
    for marker in [user_prefix, vol_prefix, home_prefix] {
        let mut search_start = 0usize;
        while let Some(rel) = line[search_start..].find(marker) {
            let pos = search_start + rel;
            let tail_start = pos + marker.len();
            search_start = tail_start;
            let tail = &line[tail_start..];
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

    // 2. RFC1918 private LAN IPv4 addresses (ALL occurrences per line).
    for ip in find_all_rfc1918_ipv4s(line) {
        findings.push(format!(
            "{label}:{lineno}: private RFC1918 LAN IP address `{ip}`"
        ));
    }

    // 3. Secret tokens and PEM private keys (ALL occurrences per line).
    for pat in ["ghp_", "gho_", "github_pat_"] {
        let mut start = 0usize;
        while let Some(rel) = line[start..].find(pat) {
            let pos = start + rel;
            let rest_start = pos + pat.len();
            start = rest_start;
            let rest = &line[rest_start..];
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
    {
        let mut start = 0usize;
        while let Some(rel) = line[start..].find("AKIA") {
            let pos = start + rel;
            let rest_start = pos + 4;
            start = rest_start;
            let left_ok = pos == 0 || !line_bytes[pos - 1].is_ascii_alphanumeric();
            let rest = &line[rest_start..];
            if left_ok
                && rest.len() >= 16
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
    }
    {
        let mut start = 0usize;
        while let Some(rel) = line[start..].find("AIza") {
            let pos = start + rel;
            let rest_start = pos + 4;
            start = rest_start;
            let left_ok = pos == 0 || !line_bytes[pos - 1].is_ascii_alphanumeric();
            let rest = &line[rest_start..];
            if left_ok
                && rest.len() >= 20
                && rest
                    .bytes()
                    .take(20)
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                findings.push(format!(
                    "{label}:{lineno}: potential Google API key `AIza...`"
                ));
            }
        }
    }
    for pat in ["xoxb-", "xoxp-"] {
        let mut start = 0usize;
        while let Some(rel) = line[start..].find(pat) {
            let pos = start + rel;
            let rest_start = pos + pat.len();
            start = rest_start;
            let left_ok = pos == 0 || !line_bytes[pos - 1].is_ascii_alphanumeric();
            let rest = &line[rest_start..];
            if left_ok
                && rest.len() >= 12
                && rest
                    .bytes()
                    .take(12)
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                findings.push(format!(
                    "{label}:{lineno}: potential Slack token `{pat}...`"
                ));
            }
        }
    }
    {
        let stripe_pfx = concat!("sk_li", "ve_");
        let mut start = 0usize;
        while let Some(rel) = line[start..].find(stripe_pfx) {
            let pos = start + rel;
            let rest_start = pos + stripe_pfx.len();
            start = rest_start;
            let left_ok = pos == 0 || !line_bytes[pos - 1].is_ascii_alphanumeric();
            let rest = &line[rest_start..];
            if left_ok
                && rest.len() >= 16
                && rest.bytes().take(16).all(|b| b.is_ascii_alphanumeric())
            {
                findings.push(format!(
                    "{label}:{lineno}: potential Stripe live secret key `{stripe_pfx}...`"
                ));
            }
        }
    }
    for pem in [pem_ssh, pem_rsa, pem_ec, pem_pkcs8, pem_dsa, pem_enc] {
        if line.contains(pem) {
            findings.push(format!("{label}:{lineno}: potential private key header"));
        }
    }
    {
        // Match `sk-[A-Za-z0-9_-]{16,}` (including `sk-proj-...` and `sk-ant-...`) at a token
        // boundary, requiring at least one ASCII digit or pure-alnum tail to avoid matching
        // normal English hyphenated identifiers.
        let mut start = 0usize;
        while let Some(rel) = line[start..].find("sk-") {
            let pos = start + rel;
            let rest_start = pos + 3;
            start = rest_start;
            let left_ok = pos == 0
                || !(line_bytes[pos - 1].is_ascii_alphanumeric()
                    || matches!(line_bytes[pos - 1], b'_' | b'-'));
            let rest = &line[rest_start..];
            if left_ok && rest.len() >= 16 {
                let prefix16 = &rest.as_bytes()[..16];
                let valid_chars = prefix16
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
                let looks_like_key = prefix16.iter().all(|b| b.is_ascii_alphanumeric())
                    || rest
                        .bytes()
                        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                        .any(|b| b.is_ascii_digit());
                if valid_chars && looks_like_key {
                    findings.push(format!(
                        "{label}:{lineno}: potential API secret token `sk-...`"
                    ));
                }
            }
        }
    }

    // 4. Hardcoded legacy port and private vendor app bundle.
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

/// Detects ALL RFC1918 IPv4 literals (`10.x.x.x`, `172.16-31.x.x`, `192.168.x.x`) on a line,
/// bounded by non-digit/non-dot characters so semver strings or larger numbers do not false-positive.
fn find_all_rfc1918_ipv4s(line: &str) -> Vec<String> {
    let mut found = Vec::new();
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
                    found.push(candidate.to_owned());
                }
            }
        }
        i = j;
    }
    found
}

/// Match both the exact path and the complete reviewed source line. Keep the
/// general text scanner independent of repository-specific fixture policy.
fn scan_candidate_line(path: &str, number: usize, line: &str, findings: &mut Vec<String>) {
    let previous = findings.len();
    scan_line(path, number, line, findings);
    if findings.len() != previous {
        let hash = wingwalk_core::crypto::sha256_hex(line.as_bytes());
        if include_str!("hygiene_fixtures.sha256")
            .lines()
            .any(|entry| entry.split_once("  ") == Some((hash.as_str(), path)))
        {
            findings.truncate(previous);
        }
    }
}

fn git_output(workspace: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = safe_git_command(workspace).args(args).output()?;
    if !output.status.success() {
        return Err(RepairError::CommandFailed {
            cmd: format!("git {}", args[0]),
            code: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(output.stdout)
}

fn scan_candidate(workspace: &Path, path: &str, findings: &mut Vec<String>) -> Result<()> {
    if path.starts_with(".github/workflows/") {
        findings.push(format!("hosted CI workflow blocked: `{path}`"));
    }
    if path_has_symlink_component(workspace, Path::new(path)) {
        findings.push(format!("{path}: symlink in release candidate"));
        return Ok(());
    }
    let full = workspace.join(path);
    match fs::symlink_metadata(&full) {
        // Deletions are still blocked by the dirty status check.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
        Ok(meta) if !meta.is_file() => {
            findings.push(format!("{path}: non-regular release candidate"));
            return Ok(());
        }
        Ok(_) => {}
    }
    // Stream all candidates instead of silently skipping large or non-UTF8 files.
    let mut reader = BufReader::new(fs::File::open(full)?);
    let mut bytes = Vec::new();
    const MAX_LINE: u64 = 8 * 1024 * 1024;
    for number in 1.. {
        bytes.clear();
        let size = reader
            .by_ref()
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut bytes)?;
        if size == 0 {
            break;
        }
        if size as u64 > MAX_LINE {
            findings.push(format!("{path}:{number}: line too large to audit"));
            break;
        }
        let line = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
        let text = String::from_utf8_lossy(line.strip_suffix(b"\r").unwrap_or(line));
        scan_candidate_line(path, number, &text, findings);
    }
    Ok(())
}

fn scan_unpushed_additions(diff: &str, findings: &mut Vec<String>) {
    let mut path = "unpushed-diff";
    let mut in_hunk = false;
    for (index, line) in diff.lines().enumerate() {
        if line.starts_with("diff --git ") {
            path = "unpushed-diff";
            in_hunk = false;
        } else if line.starts_with("@@ ") {
            in_hunk = true;
        } else if !in_hunk && let Some(name) = line.strip_prefix("+++ b/") {
            path = name.strip_suffix('\t').unwrap_or(name);
        } else if in_hunk && let Some(added) = line.strip_prefix('+') {
            // Remove exactly one Git prefix, retaining the source indentation.
            scan_candidate_line(path, index + 1, added, findings);
        }
    }
}

/// Audits all nonignored candidate paths, including untracked files. Any failed
/// Git enumeration or unreadable input fails closed.
pub fn audit_repo_for_github_push(workspace: &Path) -> Result<PrePushAudit> {
    if !workspace.join(".git").exists() {
        return Err(RepairError::PolicyViolation(format!(
            "not a git repository: {}",
            workspace.display()
        )));
    }
    let status = git_output(
        workspace,
        &["status", "--porcelain=v1", "--untracked-files=all", "-z"],
    )?;
    let dirty_files: Vec<_> = status
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .map(|path| String::from_utf8_lossy(path).into_owned())
        .collect();
    let listed = git_output(
        workspace,
        &[
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ],
    )?;
    let mut findings = Vec::new();
    for raw in listed
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
    {
        let path = std::str::from_utf8(raw)
            .map_err(|_| RepairError::PolicyViolation("non-UTF8 candidate path".into()))?;
        scan_candidate(workspace, path, &mut findings)?;
    }
    if workspace.join(".github/workflows").exists() {
        findings.push("`.github/workflows` directory exists in workspace".to_owned());
    }

    // A new local branch may legitimately have no upstream.
    let branch = String::from_utf8_lossy(&git_output(workspace, &["branch", "--show-current"])?)
        .trim()
        .to_owned();
    let remote = String::from_utf8_lossy(&git_output(workspace, &["remote"])?)
        .lines()
        .next()
        .unwrap_or("origin")
        .to_owned();
    let has_upstream = !branch.is_empty()
        && !String::from_utf8_lossy(&git_output(
            workspace,
            &[
                "for-each-ref",
                "--format=%(upstream)",
                &format!("refs/heads/{branch}"),
            ],
        )?)
        .trim()
        .is_empty();
    let mut ahead_count = 0;
    if has_upstream {
        ahead_count = String::from_utf8_lossy(&git_output(
            workspace,
            &["rev-list", "--count", "@{u}..HEAD"],
        )?)
        .trim()
        .parse::<usize>()
        .map_err(|_| RepairError::PolicyViolation("invalid git ahead count".into()))?;
        if ahead_count > 0 {
            let diff = git_output(
                workspace,
                &[
                    "diff",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--no-color",
                    "--no-renames",
                    "--unified=0",
                    "--src-prefix=a/",
                    "--dst-prefix=b/",
                    "@{u}..HEAD",
                    "--",
                ],
            )?;
            scan_unpushed_additions(&String::from_utf8_lossy(&diff), &mut findings);
        }
    }
    let clean = findings.is_empty() && dirty_files.is_empty();
    Ok(PrePushAudit {
        clean,
        branch: if branch.is_empty() {
            "HEAD".to_owned()
        } else {
            branch
        },
        remote,
        ahead_count,
        dirty_files,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reviewed_fixtures_require_the_same_path_and_whole_line_in_diffs_and_untracked_files() {
        let root = wingwalk_sandbox::EphemeralSandbox::new("audit-fixture").unwrap();
        let repo = root.path();
        git_output(repo, &["init", "-q"]).unwrap();
        let name = "fuzz/corpus/fuzz_unified_diff/hygiene_secret_tokens.txt";
        let reviewed = concat!(
            "let key = \"gh",
            "p_123456789012345678901234567890123456\";"
        );
        let path = repo.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, reviewed).unwrap();
        let audit = audit_repo_for_github_push(repo).unwrap();
        assert!(audit.findings.is_empty());
        assert!(!audit.clean && !audit.dirty_files.is_empty());
        fs::write(&path, format!("{reviewed} changed")).unwrap();
        fs::write(repo.join("candidate file.txt"), reviewed).unwrap();
        let audit = audit_repo_for_github_push(repo).unwrap();
        assert_eq!(audit.findings.len(), 2);
        assert!(
            audit
                .findings
                .iter()
                .any(|line| line.starts_with("candidate file.txt:"))
        );

        let diff = format!(
            "diff --git a/{name} b/{name}\n--- a/{name}\n+++ b/{name}\n@@ -0,0 +1,2 @@\n+{reviewed}\n+{reviewed} changed\n"
        );
        let mut findings = Vec::new();
        scan_unpushed_additions(&diff, &mut findings);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].starts_with(name));

        fs::write(repo.join(".git/index"), "incomplete").unwrap();
        assert!(audit_repo_for_github_push(repo).is_err());
    }
}
