#![forbid(unsafe_code)]

use crate::anomalies::CausalAnomalyKind;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use wingwalk_core::crypto::sha256_hex;
use wingwalk_protocol::{CanonicalProblemId, SelectionRegion, SurfaceKind};

/// Normalized input describing a reported issue from any Wingwalk surface (callout badge,
/// Select Area, Watch Me recording, browser console, or Studio drawer).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProblemInput {
    pub surface: SurfaceKind,
    /// Original surface-specific element/session ID (always preserved in output provenance).
    pub element_id: String,
    pub title: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub current_value: String,
    #[serde(default)]
    pub ui_hint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_or_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_selector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_top_frame: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anomaly_kinds: Vec<CausalAnomalyKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<SelectionRegion>,
    pub is_warning_or_error: bool,
}

/// Basis by which a [`CanonicalProblemId`] was assigned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalBasis {
    /// Matched an explicit field-scoped, word-boundary-safe [`CanonicalRule`].
    ExplicitRule,
    /// Matched or synthesized a deterministic structural fingerprint (route + error/selector/anomaly).
    StructuralFingerprint,
    /// Merged with an open session on the same surface via bounded token/semantic similarity.
    SemanticSimilarity,
    /// Fallback sanitized origin identifier when no structural or semantic signal exists.
    OriginFallback,
}

/// Output of [`HybridProblemCanonicalizer::canonicalize`], always preserving original provenance.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalizationResult {
    pub canonical_id: CanonicalProblemId,
    pub basis: CanonicalBasis,
    pub confidence: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structural_key: Option<String>,
    pub preserved_origin_id: String,
}

/// Descriptor of an existing open session used for bounded semantic/structural merging.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenSessionSummary {
    pub canonical_id: CanonicalProblemId,
    pub surface: SurfaceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structural_key: Option<String>,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_or_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_selector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anomaly_kinds: Vec<CausalAnomalyKind>,
}

/// Field scope for an explicit [`CanonicalRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleField {
    ElementId,
    Title,
    ErrorSignature,
    TargetSelector,
    RouteOrUrl,
}

/// Predicate matching strategy eliminating naive substring collisions (`"alt"` vs `"altitude"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMatcher {
    /// Exact ASCII case-insensitive equality.
    Exact(String),
    /// Matches a complete token bounded by non-alphanumeric separators (never inside another word).
    WordBoundary(String),
    /// Prefix match on normalized field value (e.g. `"sensor:altitude:"`).
    Prefix(String),
}

/// Field-scoped, word-boundary-safe explicit canonicalization rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalRule {
    pub field: RuleField,
    pub matcher: RuleMatcher,
    pub canonical_id: CanonicalProblemId,
    /// When `false`, applies to both informational and warning/error subjects.
    #[serde(default)]
    pub warnings_only: bool,
}

/// Two-stage structural + semantic problem canonicalizer eliminating false merges and false splits.
#[derive(Clone, Debug)]
pub struct HybridProblemCanonicalizer {
    rules: Vec<CanonicalRule>,
    /// Minimum weighted Jaccard token similarity (`0.0..=1.0`) required to merge with an open session.
    semantic_merge_threshold: f32,
    /// Logical pixel quantization grid for Select Area boxes on the same route (default `32.0`).
    region_grid_px: f32,
}

impl Default for HybridProblemCanonicalizer {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            semantic_merge_threshold: 0.72,
            region_grid_px: 32.0,
        }
    }
}

impl HybridProblemCanonicalizer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a field-scoped, word-boundary-safe explicit rule.
    #[must_use]
    pub fn with_rule(mut self, rule: CanonicalRule) -> Self {
        self.rules.push(rule);
        self
    }

    /// Configures the semantic similarity merge threshold (clamped to `0.50..=0.99`).
    #[must_use]
    pub fn with_semantic_threshold(mut self, threshold: f32) -> Self {
        if threshold.is_finite() {
            self.semantic_merge_threshold = threshold.clamp(0.50, 0.99);
        }
        self
    }

    /// Canonicalizes `input` against explicit rules, deterministic structural fingerprinting, and
    /// bounded semantic similarity with `open_sessions`, always preserving `input.element_id`.
    #[must_use]
    pub fn canonicalize(
        &self,
        input: &ProblemInput,
        open_sessions: &[OpenSessionSummary],
    ) -> CanonicalizationResult {
        // Stage 0: Explicit field-scoped, word-boundary-safe rules.
        for rule in &self.rules {
            if rule.warnings_only && !input.is_warning_or_error {
                continue;
            }
            if rule_matches(rule, input) {
                return CanonicalizationResult {
                    canonical_id: rule.canonical_id.clone(),
                    basis: CanonicalBasis::ExplicitRule,
                    confidence: 1.0,
                    structural_key: Some(format!("rule:{}", rule.canonical_id.as_str())),
                    preserved_origin_id: input.element_id.clone(),
                };
            }
        }

        // Stage 1: Deterministic structural fingerprint (normalizes routes, UUIDs, numeric IDs,
        // ephemeral watch/console/drawer timestamps, and visual region grid).
        let structural_key = compute_structural_key(input, self.region_grid_px);
        if let Some(ref key) = structural_key {
            if let Some(existing) = open_sessions.iter().find(|s| {
                s.surface == input.surface && s.structural_key.as_deref() == Some(key.as_str())
            }) {
                return CanonicalizationResult {
                    canonical_id: existing.canonical_id.clone(),
                    basis: CanonicalBasis::StructuralFingerprint,
                    confidence: 0.98,
                    structural_key: Some(key.clone()),
                    preserved_origin_id: input.element_id.clone(),
                };
            }
        }

        // Stage 2: Bounded semantic / weighted-token similarity against same-surface open sessions.
        let input_tokens = extract_weighted_tokens(input);
        if !input_tokens.is_empty() {
            let mut best: Option<(f32, &OpenSessionSummary)> = None;
            for sess in open_sessions {
                if sess.surface != input.surface {
                    continue;
                }
                // Guard against merging distinct HTTP status classes or distinct non-empty routes.
                if routes_explicitly_conflict(
                    input.route_or_url.as_deref(),
                    sess.route_or_url.as_deref(),
                ) {
                    continue;
                }
                let sess_tokens = extract_session_tokens(sess);
                if sess_tokens.is_empty() {
                    continue;
                }
                let sim = jaccard_similarity(&input_tokens, &sess_tokens);
                if sim >= self.semantic_merge_threshold
                    && best.is_none_or(|(best_sim, _)| sim > best_sim)
                {
                    best = Some((sim, sess));
                }
            }
            if let Some((sim, matched)) = best {
                return CanonicalizationResult {
                    canonical_id: matched.canonical_id.clone(),
                    basis: CanonicalBasis::SemanticSimilarity,
                    confidence: sim,
                    structural_key,
                    preserved_origin_id: input.element_id.clone(),
                };
            }
        }

        // Stage 3: Mint deterministic structural problem ID if we have a structural key.
        if let Some(key) = structural_key {
            let digest = sha256_hex(key.as_bytes());
            let id_str = format!("prob-{}", &digest[..12]);
            let canonical_id = CanonicalProblemId::parse(&id_str)
                .expect("prob-<12hex> always satisfies validate_session_id");
            return CanonicalizationResult {
                canonical_id,
                basis: CanonicalBasis::StructuralFingerprint,
                confidence: 0.92,
                structural_key: Some(key),
                preserved_origin_id: input.element_id.clone(),
            };
        }

        // Stage 4: Origin fallback (sanitized, stripping ephemeral timestamp nonces if recognized).
        let fallback_id = sanitize_to_problem_id(&input.element_id, &input.title);
        CanonicalizationResult {
            canonical_id: fallback_id,
            basis: CanonicalBasis::OriginFallback,
            confidence: 0.50,
            structural_key: None,
            preserved_origin_id: input.element_id.clone(),
        }
    }
}

/// Normalizes a URL or route by stripping query/fragment params and replacing UUIDs and numeric
/// path segments (`/orders/98421` -> `/orders/:id`).
#[must_use]
pub fn normalize_route(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Strip scheme + host if present so relative and full URLs on the same route match.
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    let path_part = if let Some(scheme_pos) = without_query.find("://") {
        let after_scheme = &without_query[scheme_pos + 3..];
        after_scheme
            .find('/')
            .map_or("/", |slash| &after_scheme[slash..])
    } else {
        without_query
    };

    let segments: Vec<String> = path_part
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|seg| {
            let lc = seg.to_ascii_lowercase();
            if is_numeric_or_hex_id(&lc) || is_uuid_like(&lc) {
                ":id".to_owned()
            } else {
                lc
            }
        })
        .collect();
    if segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", segments.join("/"))
    }
}

/// Normalizes an error message/signature by removing hex addresses, timestamps, and volatile IDs.
#[must_use]
pub fn normalize_error_signature(raw: &str) -> String {
    let mut tokens = Vec::new();
    for part in raw.split_whitespace() {
        let clean =
            part.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '"'));
        let lc = clean.to_ascii_lowercase();
        if lc.is_empty() {
            continue;
        }
        if lc.starts_with("0x") && lc.len() > 4 && lc[2..].bytes().all(|b| b.is_ascii_hexdigit()) {
            tokens.push("0x:addr".to_owned());
        } else if is_uuid_like(&lc) {
            tokens.push(":uuid".to_owned());
        } else if lc.ends_with("ms") && lc[..lc.len() - 2].bytes().all(|b| b.is_ascii_digit()) {
            tokens.push(":ms".to_owned());
        } else if lc.len() >= 10 && lc.bytes().all(|b| b.is_ascii_digit()) {
            tokens.push(":ts".to_owned());
        } else {
            tokens.push(lc);
        }
        if tokens.len() >= 16 {
            break;
        }
    }
    tokens.join(" ")
}

fn rule_matches(rule: &CanonicalRule, input: &ProblemInput) -> bool {
    let field_val: &str = match rule.field {
        RuleField::ElementId => &input.element_id,
        RuleField::Title => &input.title,
        RuleField::ErrorSignature => input.error_signature.as_deref().unwrap_or(""),
        RuleField::TargetSelector => input.target_selector.as_deref().unwrap_or(""),
        RuleField::RouteOrUrl => input.route_or_url.as_deref().unwrap_or(""),
    };
    let trimmed = field_val.trim();
    if trimmed.is_empty() {
        return false;
    }
    match &rule.matcher {
        RuleMatcher::Exact(target) => trimmed.eq_ignore_ascii_case(target.trim()),
        RuleMatcher::Prefix(prefix) => trimmed
            .to_ascii_lowercase()
            .starts_with(&prefix.trim().to_ascii_lowercase()),
        RuleMatcher::WordBoundary(needle) => has_word_boundary_token(trimmed, needle),
    }
}

/// Checks whether `haystack` contains `needle` as a complete ASCII word-boundary token
/// (delimiters are any non-alphanumeric chars including `_`, `-`, `:`, `/`, whitespace).
#[must_use]
pub fn has_word_boundary_token(haystack: &str, needle: &str) -> bool {
    let target = needle.trim().to_ascii_lowercase();
    if target.is_empty() {
        return false;
    }
    let hay = haystack.to_ascii_lowercase();
    let hay_bytes = hay.as_bytes();
    let mut start = 0usize;
    while let Some(rel_pos) = hay[start..].find(&target) {
        let pos = start + rel_pos;
        let end = pos + target.len();
        let left_ok = pos == 0 || !hay_bytes[pos - 1].is_ascii_alphanumeric();
        let right_ok = end == hay_bytes.len() || !hay_bytes[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        let step = hay[pos..].chars().next().map_or(1, char::len_utf8);
        start = pos + step;
        if start >= hay.len() {
            break;
        }
    }
    false
}

fn compute_structural_key(input: &ProblemInput, region_grid_px: f32) -> Option<String> {
    let route = input
        .route_or_url
        .as_deref()
        .map(normalize_route)
        .filter(|s| !s.is_empty());
    let err = input
        .error_signature
        .as_deref()
        .map(normalize_error_signature)
        .filter(|s| !s.is_empty());
    let frame = input
        .stack_top_frame
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let selector = input
        .target_selector
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let mut anomalies: Vec<&'static str> = input
        .anomaly_kinds
        .iter()
        .map(|k| match k {
            CausalAnomalyKind::DeadClick => "dead_click",
            CausalAnomalyKind::RageClick => "rage_click",
            CausalAnomalyKind::ActionTriggeredError => "action_error",
            CausalAnomalyKind::SlowResponseJank => "slow_jank",
            CausalAnomalyKind::HesitationHotspot => "hesitation",
            CausalAnomalyKind::LayoutInstability => "cls",
        })
        .collect();
    anomalies.sort_unstable();
    anomalies.dedup();

    // Need at least one concrete structural anchor (error, stack frame, selector, anomaly, or route+region).
    let has_anchor = err.is_some()
        || frame.is_some()
        || selector.is_some()
        || !anomalies.is_empty()
        || (route.is_some() && input.region.is_some());
    if !has_anchor {
        return None;
    }

    let mut parts = vec![format!("surface={}", input.surface.as_str())];
    if let Some(r) = route {
        parts.push(format!("route={r}"));
    }
    if let Some(f) = frame {
        parts.push(format!("frame={f}"));
    }
    if let Some(ref e) = err {
        parts.push(format!("err={e}"));
    }
    if let Some(ref sel) = selector {
        parts.push(format!("sel={sel}"));
    }
    if !anomalies.is_empty() {
        parts.push(format!("anom={}", anomalies.join(",")));
    }
    if err.is_none()
        && selector.is_none()
        && let Some(reg) = input.region
    {
        let g = region_grid_px.max(8.0);
        let qx = (reg.x_pt / g).round() as i32;
        let qy = (reg.y_pt / g).round() as i32;
        let qw = (reg.width_pt / g).round() as i32;
        let qh = (reg.height_pt / g).round() as i32;
        parts.push(format!("box={qx}:{qy}:{qw}:{qh}"));
    }
    Some(parts.join("|"))
}

fn routes_explicitly_conflict(a: Option<&str>, b: Option<&str>) -> bool {
    match (a.map(normalize_route), b.map(normalize_route)) {
        (Some(ra), Some(rb)) if !ra.is_empty() && !rb.is_empty() => ra != rb,
        _ => false,
    }
}

fn extract_weighted_tokens(input: &ProblemInput) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    tokenize_into(&input.title, "t:", &mut set);
    if let Some(ref e) = input.error_signature {
        let norm = normalize_error_signature(e);
        tokenize_into(&norm, "e:", &mut set);
    }
    if let Some(ref s) = input.target_selector {
        tokenize_into(s, "s:", &mut set);
    }
    if let Some(ref r) = input.route_or_url {
        let norm = normalize_route(r);
        tokenize_into(&norm, "r:", &mut set);
    }
    for a in &input.anomaly_kinds {
        set.insert(format!("a:{}", a.label().to_ascii_lowercase()));
    }
    set
}

fn extract_session_tokens(sess: &OpenSessionSummary) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    tokenize_into(&sess.title, "t:", &mut set);
    if let Some(ref e) = sess.error_signature {
        let norm = normalize_error_signature(e);
        tokenize_into(&norm, "e:", &mut set);
    }
    if let Some(ref s) = sess.target_selector {
        tokenize_into(s, "s:", &mut set);
    }
    if let Some(ref r) = sess.route_or_url {
        let norm = normalize_route(r);
        tokenize_into(&norm, "r:", &mut set);
    }
    for a in &sess.anomaly_kinds {
        set.insert(format!("a:{}", a.label().to_ascii_lowercase()));
    }
    set
}

fn tokenize_into(text: &str, prefix: &str, out: &mut BTreeSet<String>) {
    for raw in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        let lc = raw.to_ascii_lowercase();
        if lc.len() < 2 || is_stopword(&lc) {
            continue;
        }
        out.insert(format!("{prefix}{lc}"));
    }
}

fn is_stopword(w: &str) -> bool {
    matches!(
        w,
        "the"
            | "and"
            | "for"
            | "with"
            | "from"
            | "that"
            | "this"
            | "when"
            | "into"
            | "onto"
            | "watch"
            | "me"
            | "fix"
            | "bug"
            | "issue"
            | "error"
            | "click"
            | "button"
    )
}

fn jaccard_similarity(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f32 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count() as f32;
    let union = a.union(b).count() as f32;
    if union == 0.0 { 0.0 } else { inter / union }
}

fn is_numeric_or_hex_id(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    s.len() >= 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_uuid_like(s: &str) -> bool {
    s.len() == 36
        && s.as_bytes()[8] == b'-'
        && s.as_bytes()[13] == b'-'
        && s.as_bytes()[18] == b'-'
        && s.as_bytes()[23] == b'-'
        && s.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit())
}

fn sanitize_to_problem_id(element_id: &str, title: &str) -> CanonicalProblemId {
    let trimmed = element_id.trim();
    let is_ephemeral = trimmed.starts_with("watch:watch-")
        || trimmed.starts_with("browser:console:")
        || trimmed.starts_with("drawer:");
    if !is_ephemeral && let Ok(valid) = CanonicalProblemId::parse(trimmed) {
        return valid;
    }
    let seed = if !title.trim().is_empty() {
        title.trim().to_ascii_lowercase()
    } else {
        trimmed.to_ascii_lowercase()
    };
    let digest = sha256_hex(seed.as_bytes());
    CanonicalProblemId::parse(&format!("prob-{}", &digest[..12]))
        .expect("prob-<12hex> is always valid")
}
