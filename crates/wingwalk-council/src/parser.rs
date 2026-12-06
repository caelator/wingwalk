#![forbid(unsafe_code)]

use crate::error::{CouncilError, Result};
use crate::router::{CliAdapter, SeatSpec};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wingwalk_protocol::{MurderboardObjection, MurderboardVerdict, Severity};
use wingwalk_sandbox::sanitize_text;

/// Validated single-seat diagnosis output parsed from a model's JSON response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedDiagnosis {
    pub headline: String,
    pub what_happened: String,
    pub severity: Severity,
    pub can_fix: bool,
    pub fix_title: String,
    pub fix_plan: String,
    pub requires_relaunch: bool,
    pub question_for_user: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
}

/// Validated Round-2 Murderboard panelist verdict & structured objections (strictly fail-closed!).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedPanelReview {
    pub verdict: MurderboardVerdict,
    pub headline: String,
    pub what_happened: String,
    pub severity: Severity,
    pub amendment: String,
    pub objections: Vec<MurderboardObjection>,
}

/// Validated outcome returned by a patch-applying model seat.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchOutcome {
    pub applied: bool,
    pub summary: String,
    pub files_modified: Vec<String>,
    pub verification_note: String,
    pub requires_relaunch: bool,
    pub seat_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

/// Extracts the most relevant JSON object from raw CLI/model stdout without breaking on Rust
/// `{}` braces in prose, markdown fences, NDJSON streams, or CLI wrapper envelopes.
pub fn extract_json_object(seat_id: &str, adapter: &CliAdapter, raw: &str) -> Result<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CouncilError::SchemaViolation {
            seat_id: seat_id.to_owned(),
            detail: "empty model output".into(),
        });
    }

    // 1. Direct JSON object parse.
    if let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && v.is_object()
    {
        return unwrap_known_cli_envelope(seat_id, adapter, v, 0);
    }

    // 2. Scan NDJSON lines from bottom up for CLI envelope or target schema object.
    for line in trimmed.lines().rev() {
        let l = line.trim();
        if l.starts_with('{')
            && l.ends_with('}')
            && let Ok(v) = serde_json::from_str::<Value>(l)
            && v.is_object()
            && looks_like_envelope_or_payload(&v)
        {
            return unwrap_known_cli_envelope(seat_id, adapter, v, 0);
        }
    }

    // 3. Balanced-brace JSON extractor (immune to `fn foo() { ... }` prose before/after JSON!).
    let candidates = extract_balanced_json_objects(trimmed);
    for cand in candidates.into_iter().rev() {
        if looks_like_envelope_or_payload(&cand) {
            return unwrap_known_cli_envelope(seat_id, adapter, cand, 0);
        }
    }

    Err(CouncilError::SchemaViolation {
        seat_id: seat_id.to_owned(),
        detail: format!(
            "no valid JSON object found in output: {}",
            sanitize_text(trimmed, 200)
        ),
    })
}

fn looks_like_envelope_or_payload(v: &Value) -> bool {
    v.get("headline").is_some()
        || v.get("whatHappened").is_some()
        || v.get("verdict").is_some()
        || v.get("applied").is_some()
        || v.get("is_error").is_some()
        || v.get("structured_output").is_some()
        || (v.get("type").is_some() && v.get("result").is_some())
        || (v.get("response").is_some() && v.get("stats").is_some())
        || (v.get("result").is_some() && v.get("headline").is_none())
}

fn unwrap_known_cli_envelope(
    seat_id: &str,
    adapter: &CliAdapter,
    v: Value,
    depth: u8,
) -> Result<Value> {
    if depth >= 3 {
        return Ok(v);
    }
    if v.get("is_error").and_then(Value::as_bool) == Some(true) {
        let msg = v
            .get("result")
            .and_then(Value::as_str)
            .or_else(|| v.get("error").and_then(Value::as_str))
            .unwrap_or("CLI reported error");
        return Err(classify_text_error(seat_id, msg));
    }
    if v.get("status")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("error"))
    {
        let msg = v
            .get("error")
            .and_then(Value::as_str)
            .or_else(|| v.get("response").and_then(Value::as_str))
            .unwrap_or("CLI reported error");
        return Err(classify_text_error(seat_id, msg));
    }
    // If the object ALREADY looks like a Wingwalk schema payload, NEVER recurse on a diagnosis's
    // own `"result"` or `"response"` field!
    if v.get("headline").is_some()
        || v.get("verdict").is_some()
        || v.get("applied").is_some()
        || v.get("whatHappened").is_some()
    {
        return Ok(v);
    }
    if let Some(structured) = v.get("structured_output")
        && structured.is_object()
    {
        return Ok(structured.clone());
    }
    for key in ["result", "response"] {
        if let Some(inner_str) = v.get(key).and_then(Value::as_str) {
            return extract_json_object(seat_id, adapter, inner_str);
        }
        if let Some(inner_obj) = v.get(key)
            && inner_obj.is_object()
        {
            return unwrap_known_cli_envelope(seat_id, adapter, inner_obj.clone(), depth + 1);
        }
    }
    Ok(v)
}

/// Scans `input` using a proper JSON string/escape-aware balanced-brace state machine and parses
/// every top-level balanced `{ ... }` substring that is valid JSON.
#[must_use]
pub fn extract_balanced_json_objects(input: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'{' {
            i += 1;
            continue;
        }
        let start = i;
        let mut depth = 0usize;
        let mut in_string = false;
        let mut escaped = false;
        let mut j = i;
        while j < bytes.len() {
            let b = bytes[j];
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
            } else {
                match b {
                    b'"' => in_string = true,
                    b'{' => depth += 1,
                    b'}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            if let Ok(v) = serde_json::from_str::<Value>(&input[start..=j])
                                && v.is_object()
                            {
                                out.push(v);
                                i = j + 1;
                                break;
                            }
                            // Malformed brace block (e.g. Rust `fn foo() { bar }` prose) — advance past `{`.
                            i = start + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            j += 1;
        }
        if depth > 0 {
            i = start + 1;
        }
    }
    out
}

/// Strictly validates a Round-1/Single/Collaborate diagnosis JSON object (zero silent `{}` pass!).
pub fn parse_diagnosis_output(seat_id: &str, v: &Value) -> Result<ParsedDiagnosis> {
    let obj = v.as_object().ok_or_else(|| CouncilError::SchemaViolation {
        seat_id: seat_id.to_owned(),
        detail: "diagnosis payload must be a JSON object".into(),
    })?;

    let headline = obj
        .get("headline")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CouncilError::SchemaViolation {
            seat_id: seat_id.to_owned(),
            detail: "missing or empty required field `headline`".into(),
        })?
        .to_owned();

    let what_happened = obj
        .get("whatHappened")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CouncilError::SchemaViolation {
            seat_id: seat_id.to_owned(),
            detail: "missing or empty required field `whatHappened`".into(),
        })?
        .to_owned();

    let severity = parse_severity(
        seat_id,
        obj.get("severity").and_then(Value::as_str).unwrap_or(""),
        true,
    )?;

    let can_fix = obj.get("canFix").and_then(Value::as_bool).ok_or_else(|| {
        CouncilError::SchemaViolation {
            seat_id: seat_id.to_owned(),
            detail: "missing required boolean field `canFix`".into(),
        }
    })?;

    let fix_title = obj
        .get("fixTitle")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or(if can_fix {
            "Apply minimal verified fix"
        } else {
            "No code change needed"
        })
        .to_owned();

    let fix_plan = obj
        .get("fixPlan")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_owned();

    let requires_relaunch = obj
        .get("requiresRelaunch")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let question_for_user = obj
        .get("questionForUser")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_owned();

    let evidence_refs = obj
        .get("evidenceRefs")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| sanitize_text(s.trim(), 200))
                .filter(|s| !s.is_empty())
                .take(16)
                .collect()
        })
        .unwrap_or_default();

    Ok(ParsedDiagnosis {
        headline,
        what_happened,
        severity,
        can_fix,
        fix_title,
        fix_plan,
        requires_relaunch,
        question_for_user,
        evidence_refs,
    })
}

/// Strictly validates a Round-2 Murderboard panelist response (**FAIL-CLOSED**: missing or invalid
/// `"verdict"` returns `Err(CouncilError::SchemaViolation)` — NEVER defaults to `Approve`!).
pub fn parse_murderboard_panel_output(
    seat_id: &str,
    office: &str,
    v: &Value,
) -> Result<ParsedPanelReview> {
    let obj = v.as_object().ok_or_else(|| CouncilError::SchemaViolation {
        seat_id: seat_id.to_owned(),
        detail: "murderboard panelist output must be a JSON object".into(),
    })?;

    let verdict_raw = obj
        .get("verdict")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .ok_or_else(|| CouncilError::SchemaViolation {
            seat_id: seat_id.to_owned(),
            detail: "missing required `verdict` (`approve`|`amend`|`kill`) — failing closed".into(),
        })?;

    let verdict = match verdict_raw.as_str() {
        "approve" => MurderboardVerdict::Approve,
        "amend" => MurderboardVerdict::Amend,
        "kill" => MurderboardVerdict::Kill,
        other => {
            return Err(CouncilError::SchemaViolation {
                seat_id: seat_id.to_owned(),
                detail: format!("invalid murderboard `verdict` `{other}` — failing closed"),
            });
        }
    };

    let severity = parse_severity(
        seat_id,
        obj.get("severity")
            .and_then(Value::as_str)
            .unwrap_or("warn"),
        false,
    )?;

    let headline = obj
        .get("headline")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(match verdict {
            MurderboardVerdict::Approve => "Approved proposal",
            MurderboardVerdict::Amend => "Amendments requested",
            MurderboardVerdict::Kill => "Blocking objection raised",
        })
        .to_owned();

    let what_happened = obj
        .get("whatHappened")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&headline)
        .to_owned();

    let amendment = obj
        .get("amendment")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_owned();

    let mut objections = Vec::new();
    if let Some(arr) = obj.get("objections").and_then(Value::as_array) {
        for item in arr {
            let sev_str = item
                .get("severity")
                .and_then(Value::as_str)
                .unwrap_or("major")
                .trim()
                .to_ascii_lowercase();
            let mapped_sev = match sev_str.as_str() {
                "blocker" | "critical" => Severity::Critical,
                "major" | "warn" | "warning" => Severity::Warn,
                _ => Severity::Info,
            };
            let summary = item
                .get("summary")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Unspecified objection")
                .to_owned();
            let counterexample = item
                .get("counterexample")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("")
                .to_owned();
            objections.push(MurderboardObjection {
                office: office.to_owned(),
                seat_id: seat_id.to_owned(),
                severity: mapped_sev,
                summary,
                counterexample,
                verdict,
            });
        }
    }
    if verdict == MurderboardVerdict::Kill && objections.is_empty() {
        objections.push(MurderboardObjection {
            office: office.to_owned(),
            seat_id: seat_id.to_owned(),
            severity: Severity::Critical,
            summary: what_happened.clone(),
            counterexample: String::new(),
            verdict,
        });
    }

    Ok(ParsedPanelReview {
        verdict,
        headline,
        what_happened,
        severity,
        amendment,
        objections,
    })
}

/// Strictly validates a patch-application JSON payload.
pub fn parse_patch_outcome(
    seat: &SeatSpec,
    resolved_model: Option<String>,
    v: &Value,
) -> Result<PatchOutcome> {
    let obj = v.as_object().ok_or_else(|| CouncilError::SchemaViolation {
        seat_id: seat.id.clone(),
        detail: "patch outcome must be a JSON object".into(),
    })?;
    let applied = obj.get("applied").and_then(Value::as_bool).ok_or_else(|| {
        CouncilError::SchemaViolation {
            seat_id: seat.id.clone(),
            detail: "missing required boolean `applied` in patch response".into(),
        }
    })?;
    let summary = obj
        .get("summary")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if applied {
            "Applied minimal workspace patch"
        } else {
            "Patch not applied"
        })
        .to_owned();
    let files_modified = obj
        .get("filesModified")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let verification_note = obj
        .get("verificationNote")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_owned();
    let requires_relaunch = obj
        .get("requiresRelaunch")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(PatchOutcome {
        applied,
        summary,
        files_modified,
        verification_note,
        requires_relaunch,
        seat_id: seat.id.clone(),
        model: resolved_model.or_else(|| seat.display_model().map(ToOwned::to_owned)),
    })
}

/// Classifies a non-zero CLI exit into `RateLimited`, `AuthExpired`, or `CommandFailed`.
#[must_use]
pub fn classify_cli_failure(seat_id: &str, code: i32, stdout: &str, stderr: &str) -> CouncilError {
    let combined = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    let sanitized = sanitize_text(combined, 600);
    let lc = sanitized.to_ascii_lowercase();
    if is_rate_limit_signal(&lc) {
        let retry_after_ms = parse_retry_after_ms(&lc).unwrap_or(60_000);
        return CouncilError::RateLimited {
            seat_id: seat_id.to_owned(),
            retry_after_ms,
            detail: sanitized,
        };
    }
    if is_auth_error_signal(&lc) {
        return CouncilError::AuthExpired {
            seat_id: seat_id.to_owned(),
            detail: sanitized,
        };
    }
    CouncilError::CommandFailed {
        seat_id: seat_id.to_owned(),
        code,
        stderr: sanitized,
    }
}

fn classify_text_error(seat_id: &str, msg: &str) -> CouncilError {
    let sanitized = sanitize_text(msg, 300);
    let lc = sanitized.to_ascii_lowercase();
    if is_rate_limit_signal(&lc) {
        return CouncilError::RateLimited {
            seat_id: seat_id.to_owned(),
            retry_after_ms: parse_retry_after_ms(&lc).unwrap_or(60_000),
            detail: sanitized,
        };
    }
    if is_auth_error_signal(&lc) {
        return CouncilError::AuthExpired {
            seat_id: seat_id.to_owned(),
            detail: sanitized,
        };
    }
    CouncilError::SchemaViolation {
        seat_id: seat_id.to_owned(),
        detail: sanitized,
    }
}

fn is_rate_limit_signal(lc: &str) -> bool {
    lc.contains("429")
        || lc.contains("rate limit")
        || lc.contains("rate_limit")
        || lc.contains("too many requests")
        || lc.contains("quota exceeded")
        || lc.contains("resource_exhausted")
}

fn is_auth_error_signal(lc: &str) -> bool {
    lc.contains("401")
        || lc.contains("unauthorized")
        || lc.contains("invalid_api_key")
        || lc.contains("invalid api key")
        || lc.contains("authentication failed")
        || lc.contains("token expired")
        || lc.contains("not logged in")
}

fn parse_retry_after_ms(lc: &str) -> Option<u64> {
    for needle in ["retry-after:", "retry after ", "retry_after="] {
        if let Some(pos) = lc.find(needle) {
            let rest = lc[pos + needle.len()..].trim_start();
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(secs) = digits.parse::<u64>()
                && secs > 0
            {
                return Some(secs.saturating_mul(1_000).min(600_000));
            }
        }
    }
    None
}

fn parse_severity(seat_id: &str, raw: &str, strict: bool) -> Result<Severity> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "info" => Ok(Severity::Info),
        "warn" | "warning" => Ok(Severity::Warn),
        "critical" | "error" => Ok(Severity::Critical),
        "" if !strict => Ok(Severity::Warn),
        other => Err(CouncilError::SchemaViolation {
            seat_id: seat_id.to_owned(),
            detail: format!("invalid severity `{other}` (expected info|warn|critical)"),
        }),
    }
}
