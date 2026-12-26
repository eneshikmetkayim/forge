//! Deterministic clock abstractions for JWT `exp` and `nbf` verification.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Source of current Unix epoch seconds used during JWT temporal validation.
///
/// Using an injectable [`AuthClock`] allows production code to read the wall
/// clock via [`SystemAuthClock`] while tests control time deterministically via
/// [`ManualAuthClock`] without ever sleeping.
pub trait AuthClock: Send + Sync {
    /// Returns the current timestamp in whole seconds since `1970-01-01T00:00:00Z`.
    fn now_unix_secs(&self) -> u64;
}

/// Production [`AuthClock`] backed by [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemAuthClock;

impl AuthClock for SystemAuthClock {
    fn now_unix_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs())
    }
}

/// Deterministic [`AuthClock`] controlled explicitly by callers and tests.
#[derive(Debug)]
pub struct ManualAuthClock {
    now_secs: AtomicU64,
}

impl ManualAuthClock {
    /// Creates a new [`ManualAuthClock`] initialized to `unix_secs`.
    pub const fn new(unix_secs: u64) -> Self {
        Self {
            now_secs: AtomicU64::new(unix_secs),
        }
    }

    /// Sets the clock to an exact Unix timestamp in seconds.
    pub fn set(&self, unix_secs: u64) {
        self.now_secs.store(unix_secs, Ordering::SeqCst);
    }

    /// Advances the clock forward by `delta_secs` (saturating at `u64::MAX`)
    /// and returns the new timestamp.
    pub fn advance(&self, delta_secs: u64) -> u64 {
        let mut current = self.now_secs.load(Ordering::SeqCst);
        loop {
            let next = current.saturating_add(delta_secs);
            match self
                .now_secs
                .compare_exchange(current, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return next,
                Err(observed) => current = observed,
            }
        }
    }

    /// Rewinds the clock backward by `delta_secs` (saturating at `0`) and
    /// returns the new timestamp.
    pub fn rewind(&self, delta_secs: u64) -> u64 {
        let mut current = self.now_secs.load(Ordering::SeqCst);
        loop {
            let next = current.saturating_sub(delta_secs);
            match self
                .now_secs
                .compare_exchange(current, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return next,
                Err(observed) => current = observed,
            }
        }
    }

    /// Returns the currently stored Unix timestamp in seconds.
    pub fn current(&self) -> u64 {
        self.now_secs.load(Ordering::SeqCst)
    }
}

impl AuthClock for ManualAuthClock {
    fn now_unix_secs(&self) -> u64 {
        self.current()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_supports_set_advance_and_rewind_deterministically() {
        let clock = ManualAuthClock::new(1_700_000_000);
        assert_eq!(clock.now_unix_secs(), 1_700_000_000);

        assert_eq!(clock.advance(120), 1_700_000_120);
        assert_eq!(clock.now_unix_secs(), 1_700_000_120);

        assert_eq!(clock.rewind(20), 1_700_000_100);
        assert_eq!(clock.now_unix_secs(), 1_700_000_100);

        clock.set(42);
        assert_eq!(clock.now_unix_secs(), 42);
        assert_eq!(clock.rewind(100), 0);
    }
}
