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

/// Maximum recursive CLI wrapper envelope unwrapping depth (prevents string-envelope stack overflow).
const MAX_ENVELOPE_DEPTH: u8 = 3;
/// Hard ceiling on JSON candidate parse attempts inside `extract_balanced_json_objects`.
const MAX_BRACE_PARSE_ATTEMPTS: usize = 256;
/// Hard ceiling on returned JSON objects from `extract_balanced_json_objects`.
const MAX_EXTRACTED_OBJECTS: usize = 64;
/// Hard ceiling on open-brace stack depth inside `extract_balanced_json_objects`.
const MAX_BRACE_STACK_DEPTH: usize = 256;

/// Extracts the most relevant JSON object from raw CLI/model stdout without breaking on Rust
/// `{}` braces in prose, markdown fences, NDJSON streams, or CLI wrapper envelopes.
pub fn extract_json_object(seat_id: &str, adapter: &CliAdapter, raw: &str) -> Result<Value> {
    extract_json_object_inner(seat_id, adapter, raw, 0)
}

fn extract_json_object_inner(
    seat_id: &str,
    adapter: &CliAdapter,
    raw: &str,
    depth: u8,
) -> Result<Value> {
    if depth > MAX_ENVELOPE_DEPTH {
        return Err(CouncilError::SchemaViolation {
            seat_id: seat_id.to_owned(),
            detail: format!("CLI envelope nesting exceeded depth limit ({MAX_ENVELOPE_DEPTH})"),
        });
    }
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
        return unwrap_known_cli_envelope(seat_id, adapter, v, depth);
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
            return unwrap_known_cli_envelope(seat_id, adapter, v, depth);
        }
    }

    // 3. Single-pass bounded balanced-brace JSON extractor (O(N), immune to `{{{...` DoS!).
    let candidates = extract_balanced_json_objects(trimmed);
    for cand in candidates.into_iter().rev() {
        if looks_like_envelope_or_payload(&cand) {
            return unwrap_known_cli_envelope(seat_id, adapter, cand, depth);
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
    if depth >= MAX_ENVELOPE_DEPTH {
        return Err(CouncilError::SchemaViolation {
            seat_id: seat_id.to_owned(),
            detail: format!("CLI envelope nesting exceeded depth limit ({MAX_ENVELOPE_DEPTH})"),
        });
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
            return extract_json_object_inner(seat_id, adapter, inner_str, depth + 1);
        }
        if let Some(inner_obj) = v.get(key)
            && inner_obj.is_object()
        {
            return unwrap_known_cli_envelope(seat_id, adapter, inner_obj.clone(), depth + 1);
        }
    }
    Ok(v)
}

/// Scans `input` in a single bounded `O(N)` pass using a JSON string/escape-aware stack of open
/// `{` positions and parses balanced `{ ... }` spans that are valid JSON objects.
///
/// Immune to quadratic `{{{{...` backtracking DoS while still recovering valid JSON objects even
/// after unmatched `{` braces in Rust/prose output.
#[must_use]
pub fn extract_balanced_json_objects(input: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut open_stack: Vec<usize> = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut parse_attempts = 0usize;

    for (j, &b) in bytes.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => {
                if !open_stack.is_empty() {
                    in_string = true;
                }
            }
            b'{' => {
                if open_stack.len() >= MAX_BRACE_STACK_DEPTH {
                    open_stack.remove(0);
                }
                open_stack.push(j);
            }
            b'}' => {
                let Some(start) = open_stack.pop() else {
                    continue;
                };
                if parse_attempts >= MAX_BRACE_PARSE_ATTEMPTS {
                    break;
                }
                // Only attempt JSON parse on outer candidates or slices containing a `:`.
                let slice = &input[start..=j];
                if !slice.contains(':') && slice.len() > 2 {
                    continue;
                }
                parse_attempts += 1;
                if let Ok(v) = serde_json::from_str::<Value>(slice)
                    && v.is_object()
                {
                    if out.len() >= MAX_EXTRACTED_OBJECTS {
                        out.remove(0);
                    }
                    out.push(v);
                }
            }
            _ => {}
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

/// Classifies a non-zero CLI exit into `RateLimited`, `AuthExpired`, or `CommandFailed`,
/// inspecting BOTH `stderr` and `stdout` so warnings on `stderr` never hide API errors on `stdout`.
#[must_use]
pub fn classify_cli_failure(seat_id: &str, code: i32, stdout: &str, stderr: &str) -> CouncilError {
    let err_t = stderr.trim();
    let out_t = stdout.trim();
    let merged = match (err_t.is_empty(), out_t.is_empty()) {
        (false, false) => format!("{err_t}\n{out_t}"),
        (false, true) => err_t.to_owned(),
        (true, false) => out_t.to_owned(),
        (true, true) => String::new(),
    };
    let sanitized = sanitize_text(&merged, 600);
    let lc_err = sanitize_text(err_t, 1_200).to_ascii_lowercase();
    let lc_out = sanitize_text(out_t, 1_200).to_ascii_lowercase();
    let combined_lc = format!("{lc_err}\n{lc_out}");
    if is_rate_limit_signal(&combined_lc) {
        let retry_after_ms = parse_retry_after_ms(&combined_lc).unwrap_or(60_000);
        return CouncilError::RateLimited {
            seat_id: seat_id.to_owned(),
            retry_after_ms,
            detail: sanitized,
        };
    }
    if is_auth_error_signal(&combined_lc) {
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

fn has_http_status_code(lc: &str, code: &str) -> bool {
    for prefix in [
        "http ",
        "http/1.0 ",
        "http/1.1 ",
        "http/2 ",
        "http/3 ",
        "status ",
        "status: ",
        "status=",
        "status_code=",
        "status_code: ",
        "statuscode: ",
        "code ",
        "code: ",
        "code=",
        "error ",
        "error: ",
    ] {
        let needle = format!("{prefix}{code}");
        let mut start = 0usize;
        while let Some(rel) = lc[start..].find(&needle) {
            let end = start + rel + needle.len();
            let right_ok = end == lc.len() || !lc.as_bytes()[end].is_ascii_digit();
            if right_ok {
                return true;
            }
            start = end;
        }
    }
    false
}

fn is_rate_limit_signal(lc: &str) -> bool {
    has_http_status_code(lc, "429")
        || lc.contains("429 too many")
        || lc.contains("rate limit")
        || lc.contains("rate_limit")
        || lc.contains("too many requests")
        || lc.contains("quota exceeded")
        || lc.contains("resource_exhausted")
}

fn is_auth_error_signal(lc: &str) -> bool {
    has_http_status_code(lc, "401")
        || lc.contains("401 unauthorized")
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
