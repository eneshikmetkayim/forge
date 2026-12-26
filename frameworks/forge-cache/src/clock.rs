//! Deterministic monotonic clock abstractions for TTL and cache expiration.

use core::fmt;
use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde::{Deserialize, Serialize};

/// Monotonic timestamp expressed in milliseconds since a clock-defined origin.
///
/// Using an explicit millisecond counter avoids OS `Instant` overflow bounds and lets
/// [`ManualClock`] advance by arbitrary durations deterministically in tests.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct MonotonicTime(pub u64);

impl MonotonicTime {
    /// Zero timestamp (`0ms`).
    pub const ZERO: Self = Self(0);

    /// Constructs a [`MonotonicTime`] from a millisecond count.
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis)
    }

    /// Returns the millisecond value of this timestamp.
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// Converts this timestamp into a [`Duration`] from origin.
    pub const fn as_duration(self) -> Duration {
        Duration::from_millis(self.0)
    }

    /// Returns a timestamp advanced by `delta` (millisecond resolution), saturating at
    /// `u64::MAX`.
    #[must_use]
    pub fn saturating_add(self, delta: Duration) -> Self {
        let delta_ms = u64::try_from(delta.as_millis()).unwrap_or(u64::MAX);
        Self(self.0.saturating_add(delta_ms))
    }

    /// Returns a timestamp advanced by `millis`, saturating at `u64::MAX`.
    #[must_use]
    pub const fn saturating_add_millis(self, millis: u64) -> Self {
        Self(self.0.saturating_add(millis))
    }

    /// Returns the elapsed [`Duration`] since `earlier`, saturating at [`Duration::ZERO`].
    pub const fn saturating_sub(self, earlier: Self) -> Duration {
        Duration::from_millis(self.0.saturating_sub(earlier.0))
    }
}

/// Monotonic time source used by [`crate::MemoryCache`].
pub trait Clock: Send + Sync + fmt::Debug {
    /// Returns the current monotonic timestamp.
    fn now(&self) -> MonotonicTime;
}

impl<C: Clock + ?Sized> Clock for Arc<C> {
    fn now(&self) -> MonotonicTime {
        (**self).now()
    }
}

/// Production [`Clock`] backed by [`std::time::Instant`].
#[derive(Debug, Clone, Copy)]
pub struct SystemClock {
    origin: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemClock {
    /// Creates a [`SystemClock`] anchored to the current [`Instant::now`].
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn now(&self) -> MonotonicTime {
        let elapsed_ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        MonotonicTime(elapsed_ms)
    }
}

/// Thread-safe, manually controllable [`Clock`] for deterministic unit and concurrency tests.
///
/// Cloning a [`ManualClock`] shares the same underlying atomic timestamp so callers can
/// keep a control handle while passing a clone into [`crate::MemoryCache::with_clock`].
#[derive(Debug, Clone)]
pub struct ManualClock {
    millis: Arc<AtomicU64>,
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl ManualClock {
    /// Creates a [`ManualClock`] initialized to `0ms`.
    pub fn new() -> Self {
        Self::at_millis(0)
    }

    /// Creates a [`ManualClock`] initialized to `initial_millis`.
    pub fn at_millis(initial_millis: u64) -> Self {
        Self {
            millis: Arc::new(AtomicU64::new(initial_millis)),
        }
    }

    /// Advances the clock atomically by `delta` (millisecond resolution), returning the
    /// updated timestamp.
    pub fn advance(&self, delta: Duration) -> MonotonicTime {
        let delta_ms = u64::try_from(delta.as_millis()).unwrap_or(u64::MAX);
        self.advance_millis(delta_ms)
    }

    /// Advances the clock atomically by `delta_millis` milliseconds, saturating at
    /// `u64::MAX`, and returns the updated timestamp.
    pub fn advance_millis(&self, delta_millis: u64) -> MonotonicTime {
        let mut current = self.millis.load(Ordering::SeqCst);
        loop {
            let next = current.saturating_add(delta_millis);
            match self.millis.compare_exchange_weak(
                current,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return MonotonicTime(next),
                Err(observed) => current = observed,
            }
        }
    }

    /// Sets the clock directly to `timestamp`.
    pub fn set(&self, timestamp: MonotonicTime) {
        self.millis.store(timestamp.as_millis(), Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> MonotonicTime {
        MonotonicTime(self.millis.load(Ordering::SeqCst))
    }
}
