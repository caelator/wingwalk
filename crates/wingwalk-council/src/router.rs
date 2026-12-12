#![forbid(unsafe_code)]

use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use wingwalk_core::{Clock, SystemClock};
use wingwalk_protocol::{
    DeliberationMode, RoutingMode, sanitize_effort_override, sanitize_model_override,
};

/// Supported AI CLI/model adapter families.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliAdapter {
    Claude,
    Codex,
    Gemini,
    Agy,
    Muse,
    #[serde(rename = "zcode")]
    ZCode,
    Grok,
    #[serde(rename = "opencode")]
    OpenCode,
    Custom(String),
}

impl CliAdapter {
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Gemini => "gemini",
            Self::Agy => "agy-guard",
            Self::Muse => "muse",
            Self::ZCode => "zcode",
            Self::Grok => "grok",
            Self::OpenCode => "opencode",
            Self::Custom(name) => name.as_str(),
        }
    }
}

/// How an adapter delivers local image attachments into a confined run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisualTransport {
    NativeFlag,
    ScopedReadDir,
    Unsupported,
}

/// Explicit authentication/sandbox privilege tier for a CLI adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthRequirement {
    /// Authenticates via scoped environment token or per-job loopback `EgressCredentialProxy`.
    EnvOrEgressProxy,
    /// Authenticates via isolated staged config directory inside `EphemeralSandbox`.
    IsolatedConfig,
    /// Requires explicit user opt-in for read-only macOS Keychain access (denied by default).
    RequiresKeychainOptIn,
}

/// Declarative capability profile used for routing, effort clamping, stdin transport, and sandboxing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterCapabilities {
    pub supports_stdin_prompt: bool,
    pub supports_read_only_flag: bool,
    pub visual_transport: VisualTransport,
    pub auth_requirement: AuthRequirement,
    pub supported_efforts: &'static [&'static str],
    pub max_context_tokens: usize,
    pub max_images: usize,
}

impl AdapterCapabilities {
    pub(crate) fn supports_images(&self, count: usize) -> bool {
        count == 0
            || (self.visual_transport != VisualTransport::Unsupported && count <= self.max_images)
    }
}

/// Returns the capability matrix entry for `adapter`.
#[must_use]
pub fn adapter_capabilities(adapter: &CliAdapter) -> AdapterCapabilities {
    match adapter {
        CliAdapter::Claude => AdapterCapabilities {
            supports_stdin_prompt: true,
            supports_read_only_flag: true,
            visual_transport: VisualTransport::ScopedReadDir,
            auth_requirement: AuthRequirement::EnvOrEgressProxy,
            supported_efforts: &["low", "medium", "high", "max"],
            max_context_tokens: 32_000,
            max_images: 4,
        },
        CliAdapter::Codex => AdapterCapabilities {
            supports_stdin_prompt: true,
            supports_read_only_flag: true,
            visual_transport: VisualTransport::NativeFlag,
            auth_requirement: AuthRequirement::IsolatedConfig,
            supported_efforts: &["low", "medium", "high", "xhigh"],
            max_context_tokens: 32_000,
            max_images: 4,
        },
        CliAdapter::Gemini => AdapterCapabilities {
            supports_stdin_prompt: true,
            supports_read_only_flag: true,
            visual_transport: VisualTransport::ScopedReadDir,
            auth_requirement: AuthRequirement::EnvOrEgressProxy,
            supported_efforts: &[],
            max_context_tokens: 32_000,
            max_images: 4,
        },
        CliAdapter::Agy => AdapterCapabilities {
            supports_stdin_prompt: true,
            supports_read_only_flag: true,
            visual_transport: VisualTransport::ScopedReadDir,
            auth_requirement: AuthRequirement::RequiresKeychainOptIn,
            supported_efforts: &["low", "medium", "high", "max"],
            max_context_tokens: 32_000,
            max_images: 4,
        },
        CliAdapter::Muse => AdapterCapabilities {
            supports_stdin_prompt: true,
            supports_read_only_flag: false,
            visual_transport: VisualTransport::NativeFlag,
            auth_requirement: AuthRequirement::RequiresKeychainOptIn,
            supported_efforts: &["low", "medium", "high", "ultra"],
            max_context_tokens: 24_000,
            max_images: 4,
        },
        CliAdapter::ZCode => AdapterCapabilities {
            supports_stdin_prompt: true,
            supports_read_only_flag: true,
            visual_transport: VisualTransport::NativeFlag,
            auth_requirement: AuthRequirement::RequiresKeychainOptIn,
            supported_efforts: &[],
            max_context_tokens: 24_000,
            max_images: 4,
        },
        CliAdapter::Grok => AdapterCapabilities {
            supports_stdin_prompt: true,
            supports_read_only_flag: false,
            visual_transport: VisualTransport::Unsupported,
            auth_requirement: AuthRequirement::EnvOrEgressProxy,
            supported_efforts: &[],
            max_context_tokens: 24_000,
            max_images: 0,
        },
        CliAdapter::OpenCode | CliAdapter::Custom(_) => AdapterCapabilities {
            supports_stdin_prompt: true,
            supports_read_only_flag: false,
            visual_transport: VisualTransport::Unsupported,
            auth_requirement: AuthRequirement::EnvOrEgressProxy,
            supported_efforts: &[],
            max_context_tokens: 24_000,
            max_images: 0,
        },
    }
}

/// Clamps a sanitized effort string to the exact set supported by `caps`.
#[must_use]
pub fn clamp_effort_for_capabilities(
    raw: Option<&str>,
    caps: &AdapterCapabilities,
) -> Option<&'static str> {
    if caps.supported_efforts.is_empty() {
        return None;
    }
    let clean = raw.and_then(sanitize_effort_override)?;
    if let Some(&exact) = caps.supported_efforts.iter().find(|&&e| e == clean) {
        return Some(exact);
    }
    let mapped = match clean.as_str() {
        "none" | "minimal" => "low",
        "ultra" | "xhigh" | "max" => {
            if caps.supported_efforts.contains(&"max") {
                "max"
            } else if caps.supported_efforts.contains(&"xhigh") {
                "xhigh"
            } else {
                "high"
            }
        }
        _ => "medium",
    };
    caps.supported_efforts
        .iter()
        .copied()
        .find(|&e| e == mapped)
        .or_else(|| caps.supported_efforts.first().copied())
}

/// Configuration for one AI council seat.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeatSpec {
    pub id: String,
    pub vendor: String,
    pub adapter: CliAdapter,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    pub timeout_secs: u64,
    pub enabled: bool,
}

impl SeatSpec {
    #[must_use]
    pub fn display_model(&self) -> Option<&str> {
        self.model.as_deref().or(self.detected_model.as_deref())
    }

    pub fn apply_overrides(
        &mut self,
        seat_models: &BTreeMap<String, String>,
        seat_efforts: &BTreeMap<String, String>,
    ) {
        if let Some(m) = seat_models
            .get(&self.id)
            .or_else(|| seat_models.get(self.adapter.label()))
            .and_then(|s| sanitize_model_override(s))
        {
            self.model = Some(m);
        }
        if let Some(e) = seat_efforts
            .get(&self.id)
            .or_else(|| seat_efforts.get(self.adapter.label()))
            .and_then(|s| sanitize_effort_override(s))
        {
            self.effort = Some(e);
        }
    }
}

/// Chartered council offices ensuring orthogonal evaluation angles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CouncilOffice {
    Physicist,
    Jurist,
    Verifier,
}

impl CouncilOffice {
    pub const ALL: [Self; 3] = [Self::Physicist, Self::Jurist, Self::Verifier];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Physicist => "Physicist",
            Self::Jurist => "Jurist",
            Self::Verifier => "Verifier",
        }
    }

    #[must_use]
    pub const fn persona(self) -> &'static str {
        match self {
            Self::Physicist => {
                "You are the Systems & Runtime Physicist on an engineering council. \
                 Analyze dataflow, unit conversions, concurrency, rendering/UI mechanics, \
                 and physical invariants."
            }
            Self::Jurist => {
                "You are the Adversarial Jurist & Red-Teamer on an engineering council. \
                 Hunt for edge cases, silent coercions, failure modes, security boundaries, \
                 and regressions a naive patch could introduce."
            }
            Self::Verifier => {
                "You are the Invariant & Math Verifier on an engineering council. \
                 Verify equations, units, bounds, conservation checks, and specify the \
                 minimal falsifiable test that proves any proposed fix works."
            }
        }
    }
}

/// Returns `(office_name, persona_prompt)` pairs scaled for `1..N` orthogonal seats.
#[must_use]
pub fn office_roles_for_count(n: usize) -> Vec<(String, &'static str)> {
    match n {
        0 => Vec::new(),
        1 => vec![(
            "Single".to_owned(),
            "You are a senior systems engineer diagnosing an in-app UI/runtime issue.",
        )],
        2 => vec![
            (
                CouncilOffice::Physicist.label().to_owned(),
                CouncilOffice::Physicist.persona(),
            ),
            (
                CouncilOffice::Jurist.label().to_owned(),
                CouncilOffice::Jurist.persona(),
            ),
        ],
        _ => {
            let mut roles = vec![
                (
                    CouncilOffice::Physicist.label().to_owned(),
                    CouncilOffice::Physicist.persona(),
                ),
                (
                    CouncilOffice::Jurist.label().to_owned(),
                    CouncilOffice::Jurist.persona(),
                ),
                (
                    CouncilOffice::Verifier.label().to_owned(),
                    CouncilOffice::Verifier.persona(),
                ),
            ];
            if n >= 4 {
                roles.push((
                    "Architect".to_owned(),
                    "You are the Systems Architect on an engineering council. Evaluate API boundaries, module coupling, backwards compatibility, and maintainability.",
                ));
            }
            if n >= 5 {
                roles.push((
                    "SecurityAuditor".to_owned(),
                    "You are the Security & Blast-Radius Auditor on an engineering council. Hunt for untrusted input handling, privilege boundaries, secret exposure, and rollback risks.",
                ));
            }
            for idx in 6..=n {
                roles.push((
                    format!("EdgeCaseHunter#{idx}"),
                    "You are an Edge-Case & Performance Analyst on an engineering council. Probe boundary values, race conditions, scale limits, and subtle UI state bugs.",
                ));
            }
            roles
        }
    }
}

/// Persisted instance-scoped rotation state (ZERO process-global statics!).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouterPersistedState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_single_seat: Option<String>,
    /// Maps office role name -> last assigned seat ID for generalized `D_n` derangement.
    #[serde(default)]
    pub last_office_assignment: BTreeMap<String, String>,
    /// Tracks which seat ID last served as Murderboard Lead Proposer to rotate lead across runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_lead_proposer: Option<String>,
}

/// Instance-scoped router history store replacing global `OnceLock<Mutex<...>>` statics.
#[derive(Clone, Debug)]
pub struct RouterStateStore {
    inner: Arc<Mutex<RouterPersistedState>>,
    write_lock: Arc<Mutex<()>>,
    state_path: Option<PathBuf>,
}

impl Default for RouterStateStore {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl RouterStateStore {
    /// Creates an isolated in-memory [`RouterStateStore`].
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(Mutex::new(RouterPersistedState::default())),
            write_lock: Arc::new(Mutex::new(())),
            state_path: None,
        }
    }

    /// Creates a [`RouterStateStore`] backed by atomic JSON persistence at `path`.
    #[must_use]
    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let initial = fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<RouterPersistedState>(&b).ok())
            .unwrap_or_default();
        Self {
            inner: Arc::new(Mutex::new(initial)),
            write_lock: Arc::new(Mutex::new(())),
            state_path: Some(path),
        }
    }

    /// Returns a snapshot of the current router rotation state.
    #[must_use]
    pub fn snapshot(&self) -> RouterPersistedState {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Updates rotation state atomically in memory and (when configured) on disk using a
    /// serialized writer lock, `0o600` `write_private_file` + `sync_all`, and atomic rename so
    /// older snapshots can NEVER overwrite newer ones.
    pub fn update<F>(&self, f: F)
    where
        F: FnOnce(&mut RouterPersistedState),
    {
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            f(&mut guard);
        }
        if let Some(ref path) = self.state_path {
            let _wguard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let latest = self.inner.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Ok(body) = serde_json::to_string_pretty(&latest) {
                let tmp = path.with_extension(format!(
                    "tmp.{}.{}",
                    std::process::id(),
                    wingwalk_core::crypto::random_hex(4)
                ));
                let payload = format!("{body}\n");
                if wingwalk_sandbox::write_private_file(&tmp, payload.as_bytes()).is_ok() {
                    if fs::rename(&tmp, path).is_err() {
                        let _ = fs::remove_file(&tmp);
                    }
                } else {
                    let _ = fs::remove_file(&tmp);
                }
            }
        }
    }
}

/// Builds a randomized seat queue enforcing strict **no-consecutive-repeat**.
#[must_use]
pub fn pick_non_repeating_queue(
    eligible: &[SeatSpec],
    last_seat_id: Option<&str>,
    extra_exclude_id: Option<&str>,
) -> Vec<SeatSpec> {
    if eligible.len() <= 1 {
        return eligible.to_vec();
    }
    let mut rng = rand::thread_rng();
    let mut primary: Vec<SeatSpec> = eligible
        .iter()
        .filter(|s| Some(s.id.as_str()) != last_seat_id && Some(s.id.as_str()) != extra_exclude_id)
        .cloned()
        .collect();
    if primary.is_empty() {
        primary = eligible
            .iter()
            .filter(|s| Some(s.id.as_str()) != last_seat_id)
            .cloned()
            .collect();
    }
    primary.shuffle(&mut rng);

    let mut fallback: Vec<SeatSpec> = eligible
        .iter()
        .filter(|s| !primary.iter().any(|p| p.id == s.id))
        .cloned()
        .collect();
    fallback.shuffle(&mut rng);
    primary.extend(fallback);
    primary
}

/// Assigns `seats` to `1..N` orthogonal offices via true `D_n` derangement so **no office
/// receives the same `seat.id` as in `previous`** whenever `seats.len() >= 2` and a derangement
/// exists. Uses exact backtracking for `N <= 8` and randomized Sattolo fallback for larger `N`.
#[must_use]
pub fn assign_derangement_n(
    seats: &[SeatSpec],
    previous: Option<&BTreeMap<String, String>>,
) -> Vec<(String, &'static str, SeatSpec)> {
    let n = seats.len();
    if n == 0 {
        return Vec::new();
    }
    let roles = office_roles_for_count(n);
    if n == 1 {
        return vec![(roles[0].0.clone(), roles[0].1, seats[0].clone())];
    }

    let mut rng = rand::thread_rng();
    let mut seat_order: Vec<usize> = (0..n).collect();
    seat_order.shuffle(&mut rng);

    let allowed_at = |role_idx: usize, seat_idx: usize| -> bool {
        let Some(prev) = previous else {
            return true;
        };
        prev.get(&roles[role_idx].0).map(String::as_str) != Some(seats[seat_idx].id.as_str())
    };

    // Exact randomized backtracking for N <= 8 guarantees finding a true derangement whenever one exists.
    if n <= 8 {
        let mut chosen = vec![usize::MAX; n];
        let mut used = vec![false; n];
        if backtrack_derangement(0, &seat_order, &mut used, &mut chosen, &allowed_at) {
            return roles
                .into_iter()
                .enumerate()
                .map(|(i, (role, persona))| (role, persona, seats[chosen[i]].clone()))
                .collect();
        }
    }

    // Randomized rejection + cyclic fallback for N > 8 or degenerate duplicate seat IDs.
    let mut indices: Vec<usize> = (0..n).collect();
    for _ in 0..64 {
        indices.shuffle(&mut rng);
        if (0..n).all(|i| allowed_at(i, indices[i])) {
            return roles
                .into_iter()
                .enumerate()
                .map(|(i, (role, persona))| (role, persona, seats[indices[i]].clone()))
                .collect();
        }
    }
    for shift in 1..n {
        let shifted: Vec<usize> = (0..n).map(|i| (i + shift) % n).collect();
        if (0..n).all(|i| allowed_at(i, shifted[i])) {
            indices = shifted;
            break;
        }
    }
    roles
        .into_iter()
        .enumerate()
        .map(|(i, (role, persona))| (role, persona, seats[indices[i]].clone()))
        .collect()
}

fn backtrack_derangement<F>(
    role_idx: usize,
    candidates: &[usize],
    used: &mut [bool],
    chosen: &mut [usize],
    allowed_at: &F,
) -> bool
where
    F: Fn(usize, usize) -> bool,
{
    if role_idx == candidates.len() {
        return true;
    }
    for &seat_idx in candidates {
        if used[seat_idx] || !allowed_at(role_idx, seat_idx) {
            continue;
        }
        used[seat_idx] = true;
        chosen[role_idx] = seat_idx;
        if backtrack_derangement(role_idx + 1, candidates, used, chosen, allowed_at) {
            return true;
        }
        used[seat_idx] = false;
    }
    false
}

/// Rotates Murderboard Lead Proposer to index 0 so the same seat doesn't always lead, preferring
/// distinct vendor diversity between Lead Proposer and panelists when possible.
pub fn rotate_murderboard_lead(
    assignment: &mut [(String, &'static str, SeatSpec)],
    last_lead_proposer: Option<&str>,
) {
    if assignment.len() < 2 {
        return;
    }
    if let Some(last) = last_lead_proposer
        && assignment[0].2.id == last
        && let Some(pos) = assignment.iter().position(|(_, _, s)| s.id != last)
    {
        assignment.swap(0, pos);
    }
}

/// Selects active candidate seats respecting `selected_seats`, `seat_count`, `deliberation`, and `routing`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn select_active_seats(
    eligible: &[SeatSpec],
    routing: &RoutingMode,
    deliberation: DeliberationMode,
    selected_seats: &[String],
    seat_count: Option<usize>,
    last_single: Option<&str>,
    exclude_seat_id: Option<&str>,
    seat_models: &BTreeMap<String, String>,
    seat_efforts: &BTreeMap<String, String>,
) -> Vec<SeatSpec> {
    let pool: Vec<SeatSpec> = if !selected_seats.is_empty() {
        // Fail closed when user explicitly selected seats and none are healthy/available.
        eligible
            .iter()
            .filter(|s| selected_seats.iter().any(|id| id == &s.id))
            .cloned()
            .collect()
    } else {
        eligible.to_vec()
    };
    if pool.is_empty() {
        return Vec::new();
    }

    let mut selected = if let RoutingMode::PinnedSeat(id) = routing {
        pool.into_iter().filter(|s| s.id == *id).collect()
    } else if let Some(count) = seat_count {
        let n = count.max(1).min(pool.len());
        pick_non_repeating_queue(&pool, last_single, exclude_seat_id)
            .into_iter()
            .take(n)
            .collect()
    } else {
        match routing {
            RoutingMode::AutoTiered => {
                if deliberation != DeliberationMode::Parallel {
                    pool
                } else {
                    pick_non_repeating_queue(&pool, last_single, exclude_seat_id)
                        .into_iter()
                        .take(1)
                        .collect()
                }
            }
            RoutingMode::CouncilAll => pool,
            RoutingMode::SingleRandomNoRepeat => {
                pick_non_repeating_queue(&pool, last_single, exclude_seat_id)
                    .into_iter()
                    .take(1)
                    .collect()
            }
            RoutingMode::PinnedSeat(id) => {
                // Fail closed when an explicitly pinned seat is absent/circuit-open.
                pool.iter().filter(|s| s.id == *id).cloned().collect()
            }
        }
    };

    for seat in &mut selected {
        seat.apply_overrides(seat_models, seat_efforts);
    }
    selected
}

#[derive(Clone, Debug)]
struct SeatBreakerState {
    consecutive_trips: u32,
    open_until_ms: u64,
    last_reason: String,
}

/// Instance-scoped per-seat circuit breaker preventing repeated stalls on rate-limited or
/// auth-expired backends.
#[derive(Clone)]
pub struct CircuitBreakerRegistry {
    clock: Arc<dyn Clock>,
    states: Arc<Mutex<BTreeMap<String, SeatBreakerState>>>,
    max_cooldown_ms: u64,
}

impl std::fmt::Debug for CircuitBreakerRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let states = self.states.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("CircuitBreakerRegistry")
            .field("open_seats", &states.len())
            .field("max_cooldown_ms", &self.max_cooldown_ms)
            .finish()
    }
}

impl Default for CircuitBreakerRegistry {
    fn default() -> Self {
        Self::new(Arc::new(SystemClock))
    }
}

impl CircuitBreakerRegistry {
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            states: Arc::new(Mutex::new(BTreeMap::new())),
            max_cooldown_ms: 600_000,
        }
    }

    /// Returns `None` if the seat is healthy, or `Some((remaining_ms, reason))` if circuit-open.
    #[must_use]
    pub fn check_open(&self, seat_id: &str) -> Option<(u64, String)> {
        let now = self.clock.monotonic_ms();
        let guard = self.states.lock().unwrap_or_else(|e| e.into_inner());
        let st = guard.get(seat_id)?;
        if now < st.open_until_ms {
            Some((st.open_until_ms - now, st.last_reason.clone()))
        } else {
            None
        }
    }

    /// Trips the circuit breaker for `seat_id` with exponential backoff bounded by `max_cooldown_ms`.
    pub fn trip(&self, seat_id: &str, base_cooldown_ms: u64, reason: impl Into<String>) {
        let now = self.clock.monotonic_ms();
        let mut guard = self.states.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .entry(seat_id.to_owned())
            .or_insert_with(|| SeatBreakerState {
                consecutive_trips: 0,
                open_until_ms: now,
                last_reason: String::new(),
            });
        let mult = 1_u64
            .checked_shl(entry.consecutive_trips.min(4))
            .unwrap_or(16);
        let cooldown = base_cooldown_ms
            .max(1_000)
            .saturating_mul(mult)
            .min(self.max_cooldown_ms);
        entry.consecutive_trips = entry.consecutive_trips.saturating_add(1);
        entry.open_until_ms = now.saturating_add(cooldown);
        entry.last_reason = reason.into();
    }

    /// Resets failure count and closes the circuit on a successful invocation.
    pub fn record_success(&self, seat_id: &str) {
        let mut guard = self.states.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(seat_id);
    }
}

/// Checks whether a candidate binary path is an executable regular file (never false-positive on
/// non-executable files on Unix).
#[must_use]
pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Rejects generic shell/interpreter/network binaries from `CliAdapter::Custom` (including
/// versioned binaries like `python3.12`, `ruby3.3`, `bash5`, `node20`).
#[must_use]
pub fn is_disallowed_custom_binary(name: &str) -> bool {
    let base = Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(name)
        .trim()
        .to_ascii_lowercase();
    if base.is_empty() {
        return true;
    }
    if matches!(
        base.as_str(),
        "agy"
            | "agy.exe"
            | "sh"
            | "bash"
            | "zsh"
            | "dash"
            | "fish"
            | "ksh"
            | "csh"
            | "tcsh"
            | "cmd"
            | "cmd.exe"
            | "pwsh"
            | "powershell"
            | "powershell.exe"
            | "env"
            | "python"
            | "python3"
            | "perl"
            | "ruby"
            | "node"
            | "deno"
            | "bun"
            | "npx"
            | "uv"
            | "php"
            | "lua"
            | "awk"
            | "gawk"
            | "mawk"
            | "tclsh"
            | "expect"
            | "xargs"
            | "find"
            | "socat"
            | "nc"
            | "ncat"
            | "curl"
            | "wget"
            | "make"
            | "git"
            | "swift"
            | "osascript"
    ) {
        return true;
    }
    // Block versioned interpreter names like `python3.12`, `ruby3.3`, `bash5`, `node20`, `lua5.4`.
    for stem in [
        "python", "ruby", "perl", "php", "lua", "bash", "zsh", "node", "gcc", "clang",
    ] {
        if let Some(rest) = base.strip_prefix(stem)
            && !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_'))
        {
            return true;
        }
    }
    false
}

/// Checks both `path` AND its `fs::canonicalize(path)` target against [`is_disallowed_custom_binary`]
/// so symlinks like `my-ai -> /bin/sh` cannot bypass custom-adapter restrictions.
#[must_use]
pub fn is_disallowed_custom_binary_path(path: &Path) -> bool {
    if is_disallowed_custom_binary(&path.to_string_lossy()) {
        return true;
    }
    match fs::canonicalize(path) {
        Ok(canon) => is_disallowed_custom_binary(&canon.to_string_lossy()),
        Err(_) => true,
    }
}

/// Locates an executable binary on standard user directories and `PATH`.
/// Rejects names containing `/`, `\`, `..`, or NUL bytes so `Path::join` cannot jump directories.
#[must_use]
pub fn find_executable(name: &str, real_home: Option<&Path>) -> Option<PathBuf> {
    let trimmed = name.trim();
    if trimmed.eq_ignore_ascii_case("agy")
        || trimmed.is_empty()
        || trimmed != name
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        return None;
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(home) = real_home {
        dirs.push(home.join(".local/bin"));
        dirs.push(home.join(".cargo/bin"));
    }
    dirs.push(PathBuf::from("/opt/homebrew/bin"));
    dirs.push(PathBuf::from("/usr/local/bin"));
    if let Ok(path_env) = std::env::var("PATH") {
        for seg in path_env.split(':') {
            if !seg.is_empty() {
                dirs.push(PathBuf::from(seg));
            }
        }
    }
    for dir in dirs {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}
