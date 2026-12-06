#![forbid(unsafe_code)]

use chrono::Utc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

static PROCESS_MONO_EPOCH: OnceLock<Instant> = OnceLock::new();

fn process_monotonic_ms() -> u64 {
    let origin = PROCESS_MONO_EPOCH.get_or_init(Instant::now);
    origin.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

/// Abstraction over wall-clock and monotonic millisecond clocks for deterministic testing.
pub trait Clock: Send + Sync {
    /// Current UNIX epoch timestamp in milliseconds.
    fn now_ms(&self) -> u64;

    /// Monotonically non-decreasing elapsed milliseconds from an arbitrary process/test origin.
    fn monotonic_ms(&self) -> u64;
}

/// Production clock backed by `chrono::Utc` (wall time) and `std::time::Instant` (monotonic).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        now_ms()
    }

    fn monotonic_ms(&self) -> u64 {
        process_monotonic_ms()
    }
}

/// Deterministic mock clock for unit/integration tests and causal replay verification.
#[derive(Clone, Debug)]
pub struct MockClock {
    wall_ms: Arc<AtomicU64>,
    mono_ms: Arc<AtomicU64>,
}

impl MockClock {
    /// Creates a [`MockClock`] initialized to `initial_wall_ms` and monotonic `0`.
    #[must_use]
    pub fn new(initial_wall_ms: u64) -> Self {
        Self {
            wall_ms: Arc::new(AtomicU64::new(initial_wall_ms)),
            mono_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Advances both wall and monotonic clocks by `delta_ms`.
    pub fn advance_ms(&self, delta_ms: u64) {
        self.wall_ms.fetch_add(delta_ms, Ordering::SeqCst);
        self.mono_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    /// Adjusts only the wall clock (e.g., to simulate an NTP backward jump while monotonic advances).
    pub fn set_wall_ms(&self, wall_ms: u64) {
        self.wall_ms.store(wall_ms, Ordering::SeqCst);
    }
}

impl Clock for MockClock {
    fn now_ms(&self) -> u64 {
        self.wall_ms.load(Ordering::SeqCst)
    }

    fn monotonic_ms(&self) -> u64 {
        self.mono_ms.load(Ordering::SeqCst)
    }
}

/// Session-anchored monotonic clock ensuring causal timestamps across UI, audio, and network
/// events never regress even if the host wall clock jumps backwards.
#[derive(Clone)]
pub struct SessionClock {
    clock: Arc<dyn Clock>,
    started_wall_ms: u64,
    started_mono_ms: u64,
    high_water_ms: Arc<AtomicU64>,
}

impl std::fmt::Debug for SessionClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionClock")
            .field("started_wall_ms", &self.started_wall_ms)
            .field("started_mono_ms", &self.started_mono_ms)
            .field("high_water_ms", &self.high_water_ms.load(Ordering::Relaxed))
            .finish()
    }
}

impl SessionClock {
    /// Starts a new [`SessionClock`] backed by [`SystemClock`].
    #[must_use]
    pub fn start_system() -> Self {
        Self::start(Arc::new(SystemClock))
    }

    /// Starts a new [`SessionClock`] backed by an injected [`Clock`].
    #[must_use]
    pub fn start(clock: Arc<dyn Clock>) -> Self {
        let started_wall_ms = clock.now_ms();
        let started_mono_ms = clock.monotonic_ms();
        Self {
            clock,
            started_wall_ms,
            started_mono_ms,
            high_water_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Wall-clock UNIX epoch ms recorded when the session began.
    #[must_use]
    pub const fn started_wall_ms(&self) -> u64 {
        self.started_wall_ms
    }

    /// Monotonically non-decreasing milliseconds elapsed since session start.
    #[must_use]
    pub fn elapsed_ms(&self) -> u64 {
        let raw = self
            .clock
            .monotonic_ms()
            .saturating_sub(self.started_mono_ms);
        self.high_water_ms.fetch_max(raw, Ordering::SeqCst).max(raw)
    }

    /// Converts an external monotonic sample timestamp (same clock domain) into session-relative ms.
    #[must_use]
    pub fn relative_from_mono(&self, sample_mono_ms: u64) -> u64 {
        sample_mono_ms.saturating_sub(self.started_mono_ms)
    }
}

/// Current UNIX epoch timestamp in milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    Utc::now().timestamp_millis().max(0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_clock_is_monotonic_across_wall_clock_jumps() {
        let mock = Arc::new(MockClock::new(1_700_000_000_000));
        let sc = SessionClock::start(mock.clone());
        assert_eq!(sc.elapsed_ms(), 0);
        mock.advance_ms(250);
        assert_eq!(sc.elapsed_ms(), 250);
        // Simulate NTP backward wall jump — session elapsed must NOT regress.
        mock.set_wall_ms(1_600_000_000_000);
        assert_eq!(sc.elapsed_ms(), 250);
        mock.advance_ms(50);
        assert_eq!(sc.elapsed_ms(), 300);
    }
}
