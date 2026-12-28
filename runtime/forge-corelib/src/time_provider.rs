//! Clean-room pure-safe `.NET 8–10` `System.TimeProvider` arithmetic and default-provider
//! intrinsics (`TimeProvider.System`, `TimestampFrequency`, `GetUtcNow`, `GetLocalNow`,
//! `GetTimestamp`, and `GetElapsedTime`).

use std::time::{SystemTime, UNIX_EPOCH};

use forge_eh::BuiltInExceptionKind;
use forge_foundation::Result;
use forge_gc::GcRef;

use crate::datetime::{MAX_DATETIME_TICKS, UNIX_EPOCH_TICKS};
use crate::stopwatch::{STOPWATCH_FREQUENCY, stopwatch_get_timestamp};
use crate::{CoreLibContext, CoreLibOutcome, CoreValue};

/// `.NET` `TimeSpan.TicksPerSecond` (`10_000_000` ticks per second = 100ns resolution).
pub const TIME_PROVIDER_TICKS_PER_SECOND: i64 = 10_000_000;

/// Returns the default `TimeProvider.TimestampFrequency` (`10_000_000` ticks/second).
pub const fn default_timestamp_frequency() -> i64 {
    STOPWATCH_FREQUENCY
}

/// Returns the default monotonic `TimeProvider.GetTimestamp()` reading.
pub fn default_get_timestamp() -> i64 {
    stopwatch_get_timestamp()
}

/// Computes `TimeSpan` ticks for `TimeProvider.GetElapsedTime(startingTimestamp, endingTimestamp)`
/// given a provider's `timestamp_frequency`, matching `.NET 8–10` semantics.
///
/// # Errors
///
/// Returns [`BuiltInExceptionKind::InvalidOperationException`] when `timestamp_frequency <= 0`,
/// matching `.NET`'s `TimeProvider.GetElapsedTime` validation.
pub fn compute_elapsed_ticks(
    starting_timestamp: i64,
    ending_timestamp: i64,
    timestamp_frequency: i64,
) -> core::result::Result<i64, BuiltInExceptionKind> {
    if timestamp_frequency <= 0 {
        return Err(BuiltInExceptionKind::InvalidOperationException);
    }
    let delta = ending_timestamp.wrapping_sub(starting_timestamp);
    if timestamp_frequency == TIME_PROVIDER_TICKS_PER_SECOND {
        return Ok(delta);
    }
    #[allow(clippy::cast_precision_loss)]
    let tick_frequency = (TIME_PROVIDER_TICKS_PER_SECOND as f64) / (timestamp_frequency as f64);
    #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
    let ticks = ((delta as f64) * tick_frequency) as i64;
    Ok(ticks)
}

/// Allocates a `System.DateTimeOffset` representing the current UTC wall-clock instant.
///
/// # Errors
///
/// Returns a [`ForgeError`](forge_foundation::ForgeError) if heap allocation fails.
pub fn alloc_current_utc_datetime_offset(
    ctx: &mut CoreLibContext<'_>,
    extra_roots: &[GcRef],
) -> Result<CoreLibOutcome> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ticks_since_epoch = i64::try_from(dur.as_nanos() / 100).unwrap_or(0);
    let utc_ticks = UNIX_EPOCH_TICKS
        .saturating_add(ticks_since_epoch)
        .min(MAX_DATETIME_TICKS);
    ctx.maybe_gc(extra_roots)?;
    let dto_ref = ctx.heap.alloc_datetime_offset(utc_ticks, 0)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        dto_ref,
    ))))
}

/// Allocates a `System.TimeSpan` for `TimeProvider.GetElapsedTime(start, end)` using
/// `timestamp_frequency`, throwing `InvalidOperationException` if `timestamp_frequency <= 0`.
///
/// # Errors
///
/// Returns a [`ForgeError`](forge_foundation::ForgeError) if heap allocation fails.
pub fn alloc_elapsed_timespan(
    ctx: &mut CoreLibContext<'_>,
    starting_timestamp: i64,
    ending_timestamp: i64,
    timestamp_frequency: i64,
    extra_roots: &[GcRef],
) -> Result<CoreLibOutcome> {
    match compute_elapsed_ticks(starting_timestamp, ending_timestamp, timestamp_frequency) {
        Ok(ticks) => {
            ctx.maybe_gc(extra_roots)?;
            let ts_ref = ctx.heap.alloc_timespan(ticks)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ts_ref))))
        }
        Err(kind) => Ok(CoreLibOutcome::throw_with_message(
            kind,
            "The TimeProvider's TimestampFrequency must be greater than zero.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_provider_elapsed_ticks_matches_dotnet_frequencies_and_validates() {
        // Default 10 MHz frequency (1 tick == 100ns).
        assert_eq!(
            compute_elapsed_ticks(1_000, 15_001_000, default_timestamp_frequency()),
            Ok(15_000_000)
        );
        // Zero and negative elapsed deltas.
        assert_eq!(
            compute_elapsed_ticks(5_000, 5_000, default_timestamp_frequency()),
            Ok(0)
        );
        assert_eq!(
            compute_elapsed_ticks(10_000, 7_500, default_timestamp_frequency()),
            Ok(-2_500)
        );
        // Custom 1 kHz (millisecond) provider: 250 ticks -> 250 ms = 2_500_000 TimeSpan ticks.
        assert_eq!(compute_elapsed_ticks(100, 350, 1_000), Ok(2_500_000));
        // Custom 1 MHz (microsecond) provider: 500_000 ticks -> 0.5 s = 5_000_000 TimeSpan ticks.
        assert_eq!(
            compute_elapsed_ticks(1_000_000, 1_500_000, 1_000_000),
            Ok(5_000_000)
        );
        // Non-positive frequency throws InvalidOperationException.
        assert_eq!(
            compute_elapsed_ticks(0, 10, 0),
            Err(BuiltInExceptionKind::InvalidOperationException)
        );
        assert_eq!(
            compute_elapsed_ticks(0, 10, -100),
            Err(BuiltInExceptionKind::InvalidOperationException)
        );
    }
}
