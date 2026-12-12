#![forbid(unsafe_code)]

use crate::PROTOCOL_VERSION;
use crate::council::{CanonicalProblemId, MurderboardObjection, Severity};
use serde::{Deserialize, Serialize};

/// Graduated blast-radius risk tier governing approval friction and hardware authentication.
///
/// Canonical wire strings (`snake_case`):
/// - `"t0_read_only"`
/// - `"t1_local_source"`
/// - `"t2_high_impact"`
/// - `"t3_critical_blast_radius"`
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    /// Read-only inspection, diagnostics, or dry-run explain.
    #[default]
    T0ReadOnly,
    /// Local source-code edits confined to standard allowlisted code paths in an isolated worktree.
    T1LocalSource,
    /// High-impact edits: test changes, file deletions, failed worktree verification, direct live
    /// workspace edits, command spawning, auth/security code, or large/truncated diffs.
    T2HighImpact,
    /// Critical blast radius: live deployment, remote SSH / container mutation, sensitive build/CI
    /// or manifest files, `unsafe` / `#[proc_macro]` introduction, safety-invariant removal,
    /// test-file deletion, or Murderboard-blocked override.
    T3CriticalBlastRadius,
}

impl RiskTier {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::T0ReadOnly => "T0 · Read-Only",
            Self::T1LocalSource => "T1 · Local Source",
            Self::T2HighImpact => "T2 · High Impact",
            Self::T3CriticalBlastRadius => "T3 · Critical Blast Radius",
        }
    }

    /// True when this tier requires hardware-backed user-verification approval (when WebAuthn is enabled).
    #[must_use]
    pub const fn requires_hardware_key(self) -> bool {
        matches!(self, Self::T2HighImpact | Self::T3CriticalBlastRadius)
    }

    /// True when this tier requires an explicit typed confirmation phrase in addition to diff review.
    #[must_use]
    pub const fn requires_typed_confirmation(self) -> bool {
        matches!(self, Self::T3CriticalBlastRadius)
    }
}

/// Specific approval gate being requested across Studio, Extension, Widget, and `/auth`.
///
/// Canonical wire strings (`snake_case`):
/// `"none"`, `"worktree_apply"`, `"live_promote"`, `"deploy"`, `"remote_apply"`,
/// `"container_apply"`, `"revert"`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalGateKind {
    #[default]
    None,
    WorktreeApply,
    LivePromote,
    Deploy,
    RemoteApply,
    ContainerApply,
    Revert,
}

/// Authenticator assurance tier configured or required for an operation.
///
/// Canonical wire strings (`snake_case`): `"hardware_key_strict"`, `"platform_passkey"`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthTier {
    /// Roaming hardware security key (e.g. YubiKey FIDO2) with strict attestation/AAGUID policy.
    #[default]
    HardwareKeyStrict,
    /// Platform passkey / Touch ID / UV-capable WebAuthn authenticator.
    PlatformPasskey,
}

/// Category of static or semantic risk warning pinned above raw diffs in [`ApprovalViewModel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskFlagKind {
    SensitiveBuildOrConfig,
    UnsafeCode,
    ProcessExecution,
    TestModification,
    FileDeletion,
    SafetyInvariantRemoval,
    WorktreeVerifyFailed,
    DirectLiveEdit,
    LargeOrTruncatedDiff,
    MurderboardBlocked,
    RemoteOrContainerMutation,
    DeployExecution,
    SecurityOrAuthSurface,
}

/// Individual risk warning pinned in the approval cockpit and `/auth` WYSIWYS ceremony.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskFlag {
    pub kind: RiskFlagKind,
    pub severity: Severity,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Per-file summary rendered in the semantic impact header before raw diff hunks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffFileSummary {
    pub path: String,
    pub added_lines: usize,
    pub removed_lines: usize,
    #[serde(default)]
    pub is_new_file: bool,
    #[serde(default)]
    pub is_deleted: bool,
    #[serde(default)]
    pub is_test_file: bool,
    #[serde(default)]
    pub touches_sensitive_surface: bool,
}

/// Deterministic input to [`classify_risk_tier`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RiskClassificationInput {
    pub gate_kind: ApprovalGateKind,
    pub files: Vec<DiffFileSummary>,
    pub added_diff_lines: Vec<String>,
    pub removed_diff_lines: Vec<String>,
    pub diff_truncated: bool,
    pub murderboard_blocked: bool,
    pub will_execute_commands: bool,
    /// Result of optional throwaway-worktree verification (`Some(false)` escalates risk).
    pub worktree_verify_passed: Option<bool>,
    /// True when patch was staged inside an isolated git worktree/staging dir (`false` = direct live edit).
    pub isolated_worktree: bool,
}

impl Default for RiskClassificationInput {
    fn default() -> Self {
        Self {
            gate_kind: ApprovalGateKind::None,
            files: Vec::new(),
            added_diff_lines: Vec::new(),
            removed_diff_lines: Vec::new(),
            diff_truncated: false,
            murderboard_blocked: false,
            will_execute_commands: false,
            worktree_verify_passed: None,
            isolated_worktree: true,
        }
    }
}

/// Cross-surface WYSIWYS approval view model shared by Studio, `egui` plugin, Extension, Widget,
/// and the `/auth` WebAuthn ceremony page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalViewModel {
    pub protocol_version: u32,
    pub session_id: CanonicalProblemId,
    pub canonical_id: CanonicalProblemId,
    pub required_gate: ApprovalGateKind,
    pub risk_tier: RiskTier,
    pub auth_tier: AuthTier,
    pub patch_sha256: String,
    pub headline: String,
    pub summary: String,
    pub workspace_path: String,
    pub files: Vec<DiffFileSummary>,
    pub risk_flags: Vec<RiskFlag>,
    #[serde(default)]
    pub murderboard_blocked: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub murderboard_objections: Vec<MurderboardObjection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub questions_for_user: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands_to_run: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_text: Option<String>,
    #[serde(default)]
    pub diff_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_verify_passed: Option<bool>,
    #[serde(default = "default_true")]
    pub isolated_worktree: bool,
}

const fn default_true() -> bool {
    true
}

impl ApprovalViewModel {
    /// Constructs a v2 [`ApprovalViewModel`] with `protocol_version = PROTOCOL_VERSION`.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        session_id: CanonicalProblemId,
        required_gate: ApprovalGateKind,
        risk_tier: RiskTier,
        auth_tier: AuthTier,
        patch_sha256: String,
        headline: String,
        summary: String,
        workspace_path: String,
    ) -> Self {
        let canonical_id = session_id.clone();
        Self {
            protocol_version: PROTOCOL_VERSION,
            session_id,
            canonical_id,
            required_gate,
            risk_tier,
            auth_tier,
            patch_sha256,
            headline,
            summary,
            workspace_path,
            files: Vec::new(),
            risk_flags: Vec::new(),
            murderboard_blocked: false,
            murderboard_objections: Vec::new(),
            questions_for_user: Vec::new(),
            commands_to_run: Vec::new(),
            diff_text: None,
            diff_truncated: false,
            worktree_verify_passed: None,
            isolated_worktree: true,
        }
    }
}

/// Canonical WYSIWYS summary returned by `GET /api/auth/challenge-info` for `/auth` ceremony display.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthChallengeInfo {
    pub protocol_version: u32,
    pub challenge_id: String,
    pub intent: String,
    pub site: String,
    pub canonical_id: String,
    pub workspace_path: String,
    pub artifact_digest: String,
    pub risk_tier: RiskTier,
    pub auth_tier: AuthTier,
    #[serde(default)]
    pub files: Vec<DiffFileSummary>,
    #[serde(default)]
    pub risk_flags: Vec<RiskFlag>,
    #[serde(default)]
    pub commands_to_run: Vec<String>,
    pub challenge: String,
    pub user_verification: String,
}

fn normalize_path_lc(path: &str) -> String {
    path.replace('\\', "/").to_ascii_lowercase()
}

fn is_test_path(path_lc: &str) -> bool {
    path_lc.starts_with("tests/")
        || path_lc.contains("/tests/")
        || path_lc.ends_with("_test.rs")
        || path_lc.ends_with(".test.ts")
        || path_lc.ends_with(".test.js")
        || path_lc.ends_with(".spec.ts")
        || path_lc.ends_with(".spec.js")
}

fn is_sensitive_build_or_config_path(path: &str) -> bool {
    let lc = normalize_path_lc(path);
    let segments: Vec<&str> = lc.split('/').filter(|s| !s.is_empty()).collect();
    let mut prev_scripts = false;
    let mut in_scripts = false;
    for seg in &segments {
        if matches!(
            *seg,
            ".git" | ".cargo" | ".github" | ".husky" | ".vscode" | ".idea" | ".chaosagent"
        ) {
            return true;
        }
        if *seg == "scripts" {
            in_scripts = true;
        }
        if prev_scripts && *seg == "release" {
            return true;
        }
        prev_scripts = *seg == "scripts";
    }

    let file = segments.last().copied().unwrap_or("");
    if in_scripts && file.ends_with(".sh") {
        return true;
    }
    if matches!(
        file,
        "wingwalk.toml"
            | "build.rs"
            | "cargo.toml"
            | "cargo.lock"
            | "package.swift"
            | "package.resolved"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lockb"
            | ".npmrc"
            | "pyproject.toml"
            | "setup.py"
            | "setup.cfg"
            | "conftest.py"
            | "makefile"
            | "justfile"
            | "dockerfile"
            | "fly.toml"
            | "rust-toolchain"
            | "rust-toolchain.toml"
            | ".env"
    ) {
        return true;
    }

    if file.starts_with(".env.")
        || file.starts_with(".wingwalk")
        || file.starts_with("dockerfile.")
        || (file.starts_with("fly.") && file.ends_with(".toml"))
    {
        return true;
    }

    file.starts_with("docker-compose") && (file.ends_with(".yml") || file.ends_with(".yaml"))
}

fn is_security_or_auth_path(path: &str) -> bool {
    let lc = normalize_path_lc(path);
    lc.contains("webauthn")
        || lc.contains("sandbox")
        || lc.contains("crypto")
        || lc.contains("auth")
        || lc.contains("security")
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_ident_token(hay: &str, needle: &str) -> bool {
    let bytes = hay.as_bytes();
    let nlen = needle.len();
    let mut start = 0;
    while let Some(rel) = hay[start..].find(needle) {
        let pos = start + rel;
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after_idx = pos + nlen;
        let after_ok = after_idx == bytes.len() || !is_ident_byte(bytes[after_idx]);
        if before_ok && after_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

/// Detects all Rust `unsafe` introduction forms (`unsafe{`, `unsafe {`, `unsafe fn`, `unsafe impl`,
/// `unsafe trait`, `unsafe extern`, `unsafe mod`, Rust 2024 `#[unsafe(...)]`, and `unsafe_code`
/// lint opt-outs via `allow(...)`).
fn line_introduces_unsafe(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut start = 0;
    while let Some(rel) = line[start..].find("unsafe") {
        let pos = start + rel;
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after_idx = pos + "unsafe".len();
        let after_ok = after_idx == bytes.len() || !is_ident_byte(bytes[after_idx]);
        if before_ok && after_ok {
            let tail = line[after_idx..].trim_start();
            if tail.starts_with('{')
                || tail.starts_with('(')
                || ["fn", "impl", "trait", "extern", "mod"].iter().any(|kw| {
                    tail.strip_prefix(kw)
                        .is_some_and(|rest| rest.is_empty() || !is_ident_byte(rest.as_bytes()[0]))
                })
            {
                return true;
            }
        }
        start = pos + 1;
    }

    // Detect `allow(... unsafe_code ...)` lint opt-outs without embedding a raw attribute literal.
    if has_ident_token(line, "unsafe_code") {
        let mut s = 0;
        while let Some(rel) = line[s..].find("allow") {
            let pos = s + rel;
            let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
            let rest = line[pos + "allow".len()..].trim_start();
            if before_ok && rest.starts_with('(') && has_ident_token(rest, "unsafe_code") {
                return true;
            }
            s = pos + 1;
        }
    }
    false
}

fn line_has_proc_macro_attr(line: &str) -> bool {
    let mut s = 0;
    while let Some(rel) = line[s..].find('#') {
        let pos = s + rel + 1;
        let rest = line[pos..].trim_start();
        if let Some(after_bracket) = rest.strip_prefix('[')
            && after_bracket.trim_start().starts_with("proc_macro")
        {
            return true;
        }
        s = pos;
    }
    false
}

fn line_has_test_attr(line: &str) -> bool {
    let mut s = 0;
    while let Some(rel) = line[s..].find('#') {
        let pos = s + rel + 1;
        let rest = line[pos..].trim_start();
        let Some(after_bracket) = rest.strip_prefix('[') else {
            s = pos;
            continue;
        };
        let inner = after_bracket.trim_start();
        if let Some(end) = inner.find(']') {
            let body = inner[..end].trim();
            if body == "test"
                || body.ends_with("::test")
                || body.contains("::test(")
                || (body.starts_with("cfg")
                    && body["cfg".len()..].trim_start().starts_with('(')
                    && has_ident_token(body, "test"))
            {
                return true;
            }
        } else if inner.starts_with("cfg")
            && inner["cfg".len()..].trim_start().starts_with('(')
            && has_ident_token(inner, "test")
        {
            return true;
        }
        s = pos;
    }
    false
}

fn removes_safety_invariant(line: &str) -> bool {
    let patterns = [
        "forbid(unsafe_code)",
        "validate_session",
        "enforce_webauthn_gate",
        "enforce_extension_policy",
        "is_blocked_sensitive_path",
        "verify_git_signed_head",
        "require_diff_approval",
        "murderboard_blocked",
        "allow_mutations",
    ];
    patterns.iter().any(|p| line.contains(p))
}

/// Deterministically classifies an operation into `(RiskTier, Vec<RiskFlag>)` (monotonic escalation;
/// never downgrades once a higher-risk trigger is observed).
#[must_use]
pub fn classify_risk_tier(input: &RiskClassificationInput) -> (RiskTier, Vec<RiskFlag>) {
    let mut tier = match input.gate_kind {
        ApprovalGateKind::None => RiskTier::T0ReadOnly,
        ApprovalGateKind::WorktreeApply
        | ApprovalGateKind::LivePromote
        | ApprovalGateKind::Revert => {
            if input.files.is_empty() && !input.will_execute_commands {
                RiskTier::T0ReadOnly
            } else {
                RiskTier::T1LocalSource
            }
        }
        ApprovalGateKind::RemoteApply
        | ApprovalGateKind::ContainerApply
        | ApprovalGateKind::Deploy => RiskTier::T3CriticalBlastRadius,
    };

    let mut flags = Vec::new();
    let escalate = |cur: &mut RiskTier, next: RiskTier| {
        if next > *cur {
            *cur = next;
        }
    };

    match input.gate_kind {
        ApprovalGateKind::Deploy => {
            flags.push(RiskFlag {
                kind: RiskFlagKind::DeployExecution,
                severity: Severity::Critical,
                summary: "Executes configured deployment command against live target.".into(),
                path: None,
            });
        }
        ApprovalGateKind::RemoteApply | ApprovalGateKind::ContainerApply => {
            flags.push(RiskFlag {
                kind: RiskFlagKind::RemoteOrContainerMutation,
                severity: Severity::Critical,
                summary: "Mutates remote SSH host or container workspace.".into(),
                path: None,
            });
        }
        _ => {}
    }

    if input.will_execute_commands {
        escalate(&mut tier, RiskTier::T2HighImpact);
        flags.push(RiskFlag {
            kind: RiskFlagKind::ProcessExecution,
            severity: Severity::Warn,
            summary: "Operation executes configured verification, build, or lifecycle commands."
                .into(),
            path: None,
        });
    }

    if !input.isolated_worktree && input.gate_kind != ApprovalGateKind::None {
        escalate(&mut tier, RiskTier::T2HighImpact);
        flags.push(RiskFlag {
            kind: RiskFlagKind::DirectLiveEdit,
            severity: Severity::Warn,
            summary: "Isolated worktree disabled — patch edits the live workspace directly.".into(),
            path: None,
        });
    }

    if input.worktree_verify_passed == Some(false) {
        escalate(&mut tier, RiskTier::T2HighImpact);
        flags.push(RiskFlag {
            kind: RiskFlagKind::WorktreeVerifyFailed,
            severity: Severity::Critical,
            summary: "Throwaway worktree verification tests FAILED.".into(),
            path: None,
        });
    }

    if input.murderboard_blocked {
        escalate(&mut tier, RiskTier::T3CriticalBlastRadius);
        flags.push(RiskFlag {
            kind: RiskFlagKind::MurderboardBlocked,
            severity: Severity::Critical,
            summary:
                "Adversarial Murderboard issued a blocking objection requiring typed T3 override."
                    .into(),
            path: None,
        });
    }

    let mut total_changed_lines = 0_usize;
    for f in &input.files {
        total_changed_lines = total_changed_lines
            .saturating_add(f.added_lines)
            .saturating_add(f.removed_lines);

        let lc = normalize_path_lc(&f.path);
        let is_test = f.is_test_file || is_test_path(&lc);

        if f.is_deleted {
            if is_test {
                escalate(&mut tier, RiskTier::T3CriticalBlastRadius);
                flags.push(RiskFlag {
                    kind: RiskFlagKind::FileDeletion,
                    severity: Severity::Critical,
                    summary: format!("Deletes test file `{}`.", f.path),
                    path: Some(f.path.clone()),
                });
            } else {
                escalate(&mut tier, RiskTier::T2HighImpact);
                flags.push(RiskFlag {
                    kind: RiskFlagKind::FileDeletion,
                    severity: Severity::Warn,
                    summary: format!("Deletes workspace file `{}`.", f.path),
                    path: Some(f.path.clone()),
                });
            }
        }

        if is_sensitive_build_or_config_path(&f.path) {
            escalate(&mut tier, RiskTier::T3CriticalBlastRadius);
            flags.push(RiskFlag {
                kind: RiskFlagKind::SensitiveBuildOrConfig,
                severity: Severity::Critical,
                summary: format!("Touches sensitive build/manifest/VCS file `{}`.", f.path),
                path: Some(f.path.clone()),
            });
        } else if f.touches_sensitive_surface || is_security_or_auth_path(&f.path) {
            escalate(&mut tier, RiskTier::T2HighImpact);
            flags.push(RiskFlag {
                kind: RiskFlagKind::SecurityOrAuthSurface,
                severity: Severity::Warn,
                summary: format!("Touches security/authentication surface `{}`.", f.path),
                path: Some(f.path.clone()),
            });
        }

        if is_test {
            escalate(&mut tier, RiskTier::T2HighImpact);
            flags.push(RiskFlag {
                kind: RiskFlagKind::TestModification,
                severity: Severity::Warn,
                summary: format!(
                    "Modifies test file `{}` which executes during verification.",
                    f.path
                ),
                path: Some(f.path.clone()),
            });
        }
    }

    let mut flagged_unsafe = false;
    let mut flagged_proc_macro = false;
    let mut flagged_exec = false;
    let mut flagged_test_attr = false;
    for line in &input.added_diff_lines {
        if !flagged_unsafe && line_introduces_unsafe(line) {
            flagged_unsafe = true;
            escalate(&mut tier, RiskTier::T3CriticalBlastRadius);
            flags.push(RiskFlag {
                kind: RiskFlagKind::UnsafeCode,
                severity: Severity::Critical,
                summary: "Introduces `unsafe` Rust code or weakens `unsafe_code` lints.".into(),
                path: None,
            });
        }
        if !flagged_proc_macro && line_has_proc_macro_attr(line) {
            flagged_proc_macro = true;
            escalate(&mut tier, RiskTier::T3CriticalBlastRadius);
            flags.push(RiskFlag {
                kind: RiskFlagKind::ProcessExecution,
                severity: Severity::Critical,
                summary: "Defines a procedural macro executed at compile time.".into(),
                path: None,
            });
        }
        if !flagged_exec
            && (line.contains("Command::new")
                || line.contains("child_process")
                || line.contains("os.system")
                || line.contains("subprocess")
                || line.contains("eval(")
                || line.contains("exec("))
        {
            flagged_exec = true;
            escalate(&mut tier, RiskTier::T2HighImpact);
            flags.push(RiskFlag {
                kind: RiskFlagKind::ProcessExecution,
                severity: Severity::Warn,
                summary: "Adds process-spawning or dynamic evaluation primitive.".into(),
                path: None,
            });
        }
        if !flagged_test_attr && line_has_test_attr(line) {
            flagged_test_attr = true;
            escalate(&mut tier, RiskTier::T2HighImpact);
            flags.push(RiskFlag {
                kind: RiskFlagKind::TestModification,
                severity: Severity::Warn,
                summary: "Adds or modifies `#[test]` / `#[cfg(test)]` code.".into(),
                path: None,
            });
        }
    }

    let mut flagged_safety_removal = false;
    let mut flagged_test_removal = false;
    for line in &input.removed_diff_lines {
        if !flagged_safety_removal && removes_safety_invariant(line) {
            flagged_safety_removal = true;
            escalate(&mut tier, RiskTier::T3CriticalBlastRadius);
            flags.push(RiskFlag {
                kind: RiskFlagKind::SafetyInvariantRemoval,
                severity: Severity::Critical,
                summary: "Removes a security, authentication, or `#![forbid(unsafe_code)]` guard."
                    .into(),
                path: None,
            });
        }
        if !flagged_test_removal && line_has_test_attr(line) {
            flagged_test_removal = true;
            escalate(&mut tier, RiskTier::T2HighImpact);
            flags.push(RiskFlag {
                kind: RiskFlagKind::TestModification,
                severity: Severity::Warn,
                summary: "Removes `#[test]` or `#[cfg(test)]` block.".into(),
                path: None,
            });
        }
    }

    if input.diff_truncated || total_changed_lines > 250 || input.files.len() > 8 {
        escalate(&mut tier, RiskTier::T2HighImpact);
        flags.push(RiskFlag {
            kind: RiskFlagKind::LargeOrTruncatedDiff,
            severity: Severity::Warn,
            summary: format!(
                "Large or truncated diff ({} file(s), {} changed line(s)).",
                input.files.len(),
                total_changed_lines
            ),
            path: None,
        });
    }

    (tier, flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_tier_classification_is_deterministic_and_monotonic() {
        let (t0, f0) = classify_risk_tier(&RiskClassificationInput::default());
        assert_eq!(t0, RiskTier::T0ReadOnly);
        assert!(f0.is_empty());

        let (t1, f1) = classify_risk_tier(&RiskClassificationInput {
            gate_kind: ApprovalGateKind::LivePromote,
            files: vec![DiffFileSummary {
                path: "src/math.rs".into(),
                added_lines: 4,
                removed_lines: 2,
                ..Default::default()
            }],
            ..Default::default()
        });
        assert_eq!(t1, RiskTier::T1LocalSource);
        assert!(f1.is_empty());

        // Murderboard block escalates to T3 (typed override required).
        let (t_mb, f_mb) = classify_risk_tier(&RiskClassificationInput {
            gate_kind: ApprovalGateKind::LivePromote,
            files: vec![DiffFileSummary {
                path: "src/math.rs".into(),
                added_lines: 5,
                removed_lines: 1,
                ..Default::default()
            }],
            murderboard_blocked: true,
            ..Default::default()
        });
        assert_eq!(t_mb, RiskTier::T3CriticalBlastRadius);
        assert!(t_mb.requires_hardware_key());
        assert!(t_mb.requires_typed_confirmation());
        assert!(
            f_mb.iter()
                .any(|f| f.kind == RiskFlagKind::MurderboardBlocked)
        );
    }

    #[test]
    fn file_deletion_and_test_deletion_escalate_properly() {
        let (t_del, f_del) = classify_risk_tier(&RiskClassificationInput {
            gate_kind: ApprovalGateKind::LivePromote,
            files: vec![DiffFileSummary {
                path: "src/obsolete.rs".into(),
                removed_lines: 20,
                is_deleted: true,
                ..Default::default()
            }],
            ..Default::default()
        });
        assert_eq!(t_del, RiskTier::T2HighImpact);
        assert!(f_del.iter().any(|f| f.kind == RiskFlagKind::FileDeletion));

        let (t_del_test, f_del_test) = classify_risk_tier(&RiskClassificationInput {
            gate_kind: ApprovalGateKind::LivePromote,
            files: vec![DiffFileSummary {
                path: "tests/security_hardening.rs".into(),
                removed_lines: 100,
                is_deleted: true,
                is_test_file: true,
                ..Default::default()
            }],
            ..Default::default()
        });
        assert_eq!(t_del_test, RiskTier::T3CriticalBlastRadius);
        assert!(
            f_del_test
                .iter()
                .any(|f| f.kind == RiskFlagKind::FileDeletion)
        );
    }

    #[test]
    fn removed_safety_invariants_proc_macro_exec_and_direct_live_edit_escalate() {
        let (t_inv, f_inv) = classify_risk_tier(&RiskClassificationInput {
            gate_kind: ApprovalGateKind::LivePromote,
            files: vec![DiffFileSummary {
                path: "src/lib.rs".into(),
                removed_lines: 1,
                ..Default::default()
            }],
            removed_diff_lines: vec!["#![forbid(unsafe_code)]".into()],
            ..Default::default()
        });
        assert_eq!(t_inv, RiskTier::T3CriticalBlastRadius);
        assert!(
            f_inv
                .iter()
                .any(|f| f.kind == RiskFlagKind::SafetyInvariantRemoval)
        );

        let (t_pm, _) = classify_risk_tier(&RiskClassificationInput {
            gate_kind: ApprovalGateKind::LivePromote,
            added_diff_lines: vec!["#[proc_macro_derive(Evil)]".into()],
            ..Default::default()
        });
        assert_eq!(t_pm, RiskTier::T3CriticalBlastRadius);

        let (t_exec, f_exec) = classify_risk_tier(&RiskClassificationInput {
            gate_kind: ApprovalGateKind::LivePromote,
            added_diff_lines: vec!["exec(payload)".into()],
            ..Default::default()
        });
        assert_eq!(t_exec, RiskTier::T2HighImpact);
        assert!(
            f_exec
                .iter()
                .any(|f| f.kind == RiskFlagKind::ProcessExecution)
        );

        let (t_live, f_live) = classify_risk_tier(&RiskClassificationInput {
            gate_kind: ApprovalGateKind::LivePromote,
            isolated_worktree: false,
            worktree_verify_passed: Some(false),
            ..Default::default()
        });
        assert_eq!(t_live, RiskTier::T2HighImpact);
        assert!(
            f_live
                .iter()
                .any(|f| f.kind == RiskFlagKind::DirectLiveEdit)
        );
        assert!(
            f_live
                .iter()
                .any(|f| f.kind == RiskFlagKind::WorktreeVerifyFailed)
        );
    }

    #[test]
    fn legacy_sensitive_paths_and_windows_separators_escalate_to_t3() {
        let paths = [
            ".vscode\\settings.json",
            ".idea/workspace.xml",
            "bun.lockb",
            ".npmrc",
            "setup.cfg",
            "tests/conftest.py",
            "docker-compose.prod.yml",
            "fly.staging.toml",
            ".wingwalk-state",
            "scripts\\release\\publish.sh",
            "build.rs",
        ];
        for p in paths {
            let (tier, flags) = classify_risk_tier(&RiskClassificationInput {
                gate_kind: ApprovalGateKind::LivePromote,
                files: vec![DiffFileSummary {
                    path: p.into(),
                    added_lines: 1,
                    ..Default::default()
                }],
                ..Default::default()
            });
            assert_eq!(
                tier,
                RiskTier::T3CriticalBlastRadius,
                "expected T3 for sensitive path `{p}`"
            );
            assert!(
                flags
                    .iter()
                    .any(|f| f.kind == RiskFlagKind::SensitiveBuildOrConfig),
                "expected SensitiveBuildOrConfig flag for `{p}`"
            );
        }
    }

    #[test]
    fn approval_view_model_serializes_with_canonical_v2_wire_keys() {
        let sid = CanonicalProblemId::parse("session:risk-1").unwrap();
        let vm = ApprovalViewModel::new(
            sid,
            ApprovalGateKind::Deploy,
            RiskTier::T3CriticalBlastRadius,
            AuthTier::HardwareKeyStrict,
            "a".repeat(64),
            "Deploy fix".into(),
            "Promote verified patch".into(),
            "/workspace".into(),
        );
        let json = serde_json::to_value(&vm).unwrap();
        assert_eq!(json["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(json["sessionId"], "session:risk-1");
        assert_eq!(json["canonicalId"], "session:risk-1");
        assert_eq!(json["requiredGate"], "deploy");
        assert_eq!(json["riskTier"], "t3_critical_blast_radius");
        assert_eq!(json["authTier"], "hardware_key_strict");
        assert_eq!(json["workspacePath"], "/workspace");
        assert!(json["files"].is_array());
        assert!(json["riskFlags"].is_array());
    }

    #[test]
    fn risk_classifier_catches_commands_all_unsafe_forms_swift_scripts_and_async_tests() {
        // will_execute_commands escalates to at least T2
        let (t_cmd, f_cmd) = classify_risk_tier(&RiskClassificationInput {
            gate_kind: ApprovalGateKind::LivePromote,
            files: vec![DiffFileSummary {
                path: "src/math.rs".into(),
                added_lines: 1,
                ..Default::default()
            }],
            will_execute_commands: true,
            ..Default::default()
        });
        assert_eq!(t_cmd, RiskTier::T2HighImpact);
        assert!(
            f_cmd
                .iter()
                .any(|f| f.kind == RiskFlagKind::ProcessExecution)
        );

        // All unsafe forms escalate to T3
        let allow_attr = format!("{}allow(unsafe_code)]", "#[");
        for snippet in [
            "unsafe{ do_bad() }",
            "unsafe impl Send for Foo {}",
            "unsafe trait Bar {}",
            "unsafe extern \"C\" { fn f(); }",
            "#[unsafe(no_mangle)]",
            allow_attr.as_str(),
        ] {
            let (tier, flags) = classify_risk_tier(&RiskClassificationInput {
                gate_kind: ApprovalGateKind::LivePromote,
                added_diff_lines: vec![snippet.into()],
                ..Default::default()
            });
            assert_eq!(
                tier,
                RiskTier::T3CriticalBlastRadius,
                "expected T3 for `{snippet}`"
            );
            assert!(flags.iter().any(|f| f.kind == RiskFlagKind::UnsafeCode));
        }

        // Package.swift and scripts/*.sh escalate to T3
        for path in [
            "swift/WingwalkHelper/Package.swift",
            "scripts/verify-local.sh",
            "scripts/install-macos-app.sh",
        ] {
            let (tier, flags) = classify_risk_tier(&RiskClassificationInput {
                gate_kind: ApprovalGateKind::LivePromote,
                files: vec![DiffFileSummary {
                    path: path.into(),
                    added_lines: 1,
                    ..Default::default()
                }],
                ..Default::default()
            });
            assert_eq!(
                tier,
                RiskTier::T3CriticalBlastRadius,
                "expected T3 for `{path}`"
            );
            assert!(
                flags
                    .iter()
                    .any(|f| f.kind == RiskFlagKind::SensitiveBuildOrConfig)
            );
        }

        // Async tests and compound cfg(all(test, ...)) escalate to T2
        for attr in [
            "#[tokio::test]",
            "#[tokio::test(flavor = \"multi_thread\")]",
            "#[cfg(all(test, unix))]",
        ] {
            let (tier, flags) = classify_risk_tier(&RiskClassificationInput {
                gate_kind: ApprovalGateKind::LivePromote,
                added_diff_lines: vec![attr.into()],
                ..Default::default()
            });
            assert_eq!(tier, RiskTier::T2HighImpact, "expected T2 for `{attr}`");
            assert!(
                flags
                    .iter()
                    .any(|f| f.kind == RiskFlagKind::TestModification)
            );
        }

        // MurderboardObjection verdict defaults fail-closed to Kill
        let obj: MurderboardObjection = serde_json::from_str(
            r#"{"office":"Verifier","seatId":"s1","severity":"critical","summary":"fail"}"#,
        )
        .unwrap();
        assert_eq!(obj.verdict, crate::council::MurderboardVerdict::Kill);
    }
}
