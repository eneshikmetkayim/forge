//! Deterministic 5-field cron parser ([`CronSchedule`]), pure-safe UTC
//! calendar arithmetic ([`UtcDateTime`]), and fault-isolated [`JobScheduler`]
//! for FORGE Rust-native applications.
//!
//! # Supported 5-Field Cron Syntax
//!
//! `<minute> <hour> <day_of_month> <month> <day_of_week>`
//!
//! - `minute`: `0..=59`
//! - `hour`: `0..=23`
//! - `day_of_month`: `1..=31`
//! - `month`: `1..=12`
//! - `day_of_week`: `0..=6` (`0` = Sunday; `7` is also accepted and normalized to `0`)
//!
//! Each field accepts `*`, `*/step`, single values `n`, ranges `a-b`, stepped
//! ranges `a-b/step`, and comma-separated lists `a,b,c`.
//!
//! Per standard POSIX/Vixie `crontab(5)` semantics, when both `day_of_month`
//! and `day_of_week` are restricted (neither is `*`), a date matches if either
//! field matches.

use core::fmt;
use core::future::Future;
use core::str::FromStr;
use core::time::Duration;
use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_foundation::{ForgeError, Result};

use crate::{BoxFuture, ERR_SCHEDULER_INVALID_CRON, ERR_SCHEDULER_INVALID_JOB, ShutdownToken};

const SECONDS_PER_MINUTE: i64 = 60;
const SECONDS_PER_HOUR: i64 = 3_600;
const SECONDS_PER_DAY: i64 = 86_400;
const DEFAULT_SCHEDULER_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Maximum year span searched by [`CronSchedule::next_after`] (one full
/// 400-year Gregorian calendar cycle).
const MAX_CRON_SEARCH_YEARS: i32 = 400;

/// Pure-safe proleptic Gregorian UTC timestamp with second resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcDateTime {
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
}

impl UtcDateTime {
    /// Constructs a validated [`UtcDateTime`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SCHEDULER_INVALID_CRON`] if any calendar or clock component
    /// is out of range (for example February 29 on a non-leap year).
    pub fn new(year: i32, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Result<Self> {
        if !(1..=12).contains(&month) {
            return Err(ForgeError::new(
                ERR_SCHEDULER_INVALID_CRON,
                format!("invalid UTC month {month}; expected 1..=12"),
            ));
        }
        let max_day = Self::days_in_month(year, month);
        if day < 1 || day > max_day {
            return Err(ForgeError::new(
                ERR_SCHEDULER_INVALID_CRON,
                format!("invalid UTC day {day} for {year:04}-{month:02}; expected 1..={max_day}"),
            ));
        }
        if hour > 23 {
            return Err(ForgeError::new(
                ERR_SCHEDULER_INVALID_CRON,
                format!("invalid UTC hour {hour}; expected 0..=23"),
            ));
        }
        if minute > 59 {
            return Err(ForgeError::new(
                ERR_SCHEDULER_INVALID_CRON,
                format!("invalid UTC minute {minute}; expected 0..=59"),
            ));
        }
        if second > 59 {
            return Err(ForgeError::new(
                ERR_SCHEDULER_INVALID_CRON,
                format!("invalid UTC second {second}; expected 0..=59"),
            ));
        }
        Ok(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        })
    }

    /// Returns `true` if `year` is a Gregorian leap year.
    pub const fn is_leap_year(year: i32) -> bool {
        (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
    }

    /// Returns the number of calendar days in `(year, month)`.
    ///
    /// Returns `0` for out-of-range months outside `1..=12`.
    pub const fn days_in_month(year: i32, month: u8) -> u8 {
        match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => {
                if Self::is_leap_year(year) {
                    29
                } else {
                    28
                }
            }
            _ => 0,
        }
    }

    /// Converts signed Unix epoch seconds (`1970-01-01T00:00:00Z` = `0`) into a
    /// [`UtcDateTime`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SCHEDULER_INVALID_CRON`] if `unix_secs` falls outside the
    /// representable `i32` year range.
    pub fn from_unix_timestamp(unix_secs: i64) -> Result<Self> {
        let days = unix_secs.div_euclid(SECONDS_PER_DAY);
        let secs_of_day = unix_secs.rem_euclid(SECONDS_PER_DAY);

        let (year, month, day) = civil_from_days(days)?;
        let hour = u8::try_from(secs_of_day / SECONDS_PER_HOUR).map_err(|_| {
            ForgeError::new(ERR_SCHEDULER_INVALID_CRON, "UTC hour conversion overflow")
        })?;
        let rem = secs_of_day % SECONDS_PER_HOUR;
        let minute = u8::try_from(rem / SECONDS_PER_MINUTE).map_err(|_| {
            ForgeError::new(ERR_SCHEDULER_INVALID_CRON, "UTC minute conversion overflow")
        })?;
        let second = u8::try_from(rem % SECONDS_PER_MINUTE).map_err(|_| {
            ForgeError::new(ERR_SCHEDULER_INVALID_CRON, "UTC second conversion overflow")
        })?;

        Ok(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        })
    }

    /// Converts this [`UtcDateTime`] into signed Unix epoch seconds.
    pub fn to_unix_timestamp(&self) -> i64 {
        let days = days_from_civil(self.year, self.month, self.day);
        days * SECONDS_PER_DAY
            + i64::from(self.hour) * SECONDS_PER_HOUR
            + i64::from(self.minute) * SECONDS_PER_MINUTE
            + i64::from(self.second)
    }

    /// Returns a new [`UtcDateTime`] shifted forward (or backward) by `secs` seconds.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SCHEDULER_INVALID_CRON`] if the resulting timestamp overflows.
    pub fn add_seconds(&self, secs: i64) -> Result<Self> {
        let target = self.to_unix_timestamp().checked_add(secs).ok_or_else(|| {
            ForgeError::new(
                ERR_SCHEDULER_INVALID_CRON,
                "UTC timestamp arithmetic overflow",
            )
        })?;
        Self::from_unix_timestamp(target)
    }

    /// Returns this timestamp with `second` cleared to `0`.
    #[must_use]
    pub const fn truncate_to_minute(&self) -> Self {
        Self { second: 0, ..*self }
    }

    /// Returns the calendar year.
    pub const fn year(&self) -> i32 {
        self.year
    }

    /// Returns the month (`1..=12`).
    pub const fn month(&self) -> u8 {
        self.month
    }

    /// Returns the day of month (`1..=31`).
    pub const fn day(&self) -> u8 {
        self.day
    }

    /// Returns the hour (`0..=23`).
    pub const fn hour(&self) -> u8 {
        self.hour
    }

    /// Returns the minute (`0..=59`).
    pub const fn minute(&self) -> u8 {
        self.minute
    }

    /// Returns the second (`0..=59`).
    pub const fn second(&self) -> u8 {
        self.second
    }

    /// Returns the day of week (`0` = Sunday, `1` = Monday, ..., `6` = Saturday).
    pub fn day_of_week(&self) -> u8 {
        day_of_week_for_date(self.year, self.month, self.day)
    }
}

impl fmt::Display for UtcDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

/// Howard Hinnant's proleptic Gregorian days-since-1970-01-01 conversion.
fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let adjusted_month = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * adjusted_month + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`]: converts days since `1970-01-01` into `(year, month, day)`.
fn civil_from_days(days_since_epoch: i64) -> Result<(i32, u8, u8)> {
    let z = days_since_epoch.checked_add(719_468).ok_or_else(|| {
        ForgeError::new(ERR_SCHEDULER_INVALID_CRON, "UTC date calculation overflow")
    })?;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year_i64 = y + i64::from(m <= 2);

    let year = i32::try_from(year_i64).map_err(|_| {
        ForgeError::new(
            ERR_SCHEDULER_INVALID_CRON,
            format!("UTC year {year_i64} exceeds representable range"),
        )
    })?;
    let month = u8::try_from(m)
        .map_err(|_| ForgeError::new(ERR_SCHEDULER_INVALID_CRON, "UTC month conversion error"))?;
    let day = u8::try_from(d)
        .map_err(|_| ForgeError::new(ERR_SCHEDULER_INVALID_CRON, "UTC day conversion error"))?;
    Ok((year, month, day))
}

fn day_of_week_for_date(year: i32, month: u8, day: u8) -> u8 {
    // 1970-01-01 was a Thursday (4).
    let days = days_from_civil(year, month, day);
    let dow = (days + 4).rem_euclid(7);
    u8::try_from(dow).unwrap_or(0)
}

/// Validated 5-field cron schedule (`minute hour day_of_month month day_of_week`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
    expression: String,
    minutes: u64,
    hours: u32,
    days_of_month: u32,
    months: u16,
    days_of_week: u8,
    dom_wildcard: bool,
    dow_wildcard: bool,
}

impl CronSchedule {
    /// Parses and strictly validates a 5-field cron expression
    /// (`minute hour day_of_month month day_of_week`).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SCHEDULER_INVALID_CRON`] if the field count is not 5 or
    /// any field contains out-of-range values, inverted ranges (`10-5`), zero
    /// steps (`*/0`, `1-5/0`), empty comma segments, or non-numeric tokens.
    pub fn parse(expression: &str) -> Result<Self> {
        if expression
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7F)
        {
            return Err(ForgeError::new(
                ERR_SCHEDULER_INVALID_CRON,
                "cron expression contains forbidden control characters",
            ));
        }

        let fields: Vec<&str> = expression.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(ForgeError::new(
                ERR_SCHEDULER_INVALID_CRON,
                format!(
                    "expected 5 cron fields (minute hour dom month dow), found {}",
                    fields.len()
                ),
            )
            .with_context(expression));
        }

        let minutes = parse_cron_field(fields[0], "minute", 0, 59, 59, false)?;
        let hours_mask = parse_cron_field(fields[1], "hour", 0, 23, 23, false)?;
        let day_of_month_mask = parse_cron_field(fields[2], "day_of_month", 1, 31, 31, false)?;
        let months_mask = parse_cron_field(fields[3], "month", 1, 12, 12, false)?;
        let day_of_week_mask = parse_cron_field(fields[4], "day_of_week", 0, 6, 7, true)?;

        let hours = u32::try_from(hours_mask).unwrap_or(0);
        let days_of_month = u32::try_from(day_of_month_mask).unwrap_or(0);
        let months = u16::try_from(months_mask).unwrap_or(0);
        let days_of_week = u8::try_from(day_of_week_mask).unwrap_or(0);

        Ok(Self {
            expression: fields.join(" "),
            minutes,
            hours,
            days_of_month,
            months,
            days_of_week,
            dom_wildcard: fields[2] == "*",
            dow_wildcard: fields[4] == "*",
        })
    }

    /// Returns the normalized 5-field cron expression string.
    pub fn expression(&self) -> &str {
        &self.expression
    }

    /// Returns `true` if `dt` matches all 5 fields of this cron schedule
    /// (seconds are ignored by 5-field cron matching).
    pub fn matches(&self, dt: &UtcDateTime) -> bool {
        self.minute_matches(dt.minute)
            && self.hour_matches(dt.hour)
            && self.month_matches(dt.month)
            && self.day_matches(dt.year, dt.month, dt.day)
    }

    /// Computes the earliest [`UtcDateTime`] strictly greater than `after`
    /// (with `second == 0`) that matches this cron schedule, handling Gregorian
    /// leap years cleanly.
    ///
    /// Returns `None` if no valid calendar date matches within a full 400-year
    /// Gregorian cycle (for example `0 0 31 2 *`, February 31).
    pub fn next_after(&self, after: &UtcDateTime) -> Option<UtcDateTime> {
        let start = after
            .truncate_to_minute()
            .add_seconds(SECONDS_PER_MINUTE)
            .ok()?;

        let mut year = start.year;
        let mut month = start.month;
        let mut day = start.day;
        let mut hour = start.hour;
        let mut minute = start.minute;

        let max_year = year.saturating_add(MAX_CRON_SEARCH_YEARS);
        let first_month = self.next_matching_month(1)?;

        while year <= max_year {
            if !self.month_matches(month) {
                if let Some(next_m) = self.next_matching_month(month.saturating_add(1)) {
                    month = next_m;
                } else {
                    year = year.checked_add(1)?;
                    month = first_month;
                }
                day = 1;
                hour = 0;
                minute = 0;
                continue;
            }

            let max_day = UtcDateTime::days_in_month(year, month);
            if day > max_day {
                if month == 12 {
                    year = year.checked_add(1)?;
                    month = 1;
                } else {
                    month += 1;
                }
                day = 1;
                hour = 0;
                minute = 0;
                continue;
            }

            if !self.day_matches(year, month, day) {
                day += 1;
                hour = 0;
                minute = 0;
                continue;
            }

            if !self.hour_matches(hour) {
                if let Some(next_h) = self.next_matching_hour(hour.saturating_add(1)) {
                    hour = next_h;
                    minute = 0;
                } else {
                    day += 1;
                    hour = 0;
                    minute = 0;
                }
                continue;
            }

            if !self.minute_matches(minute) {
                if let Some(next_min) = self.next_matching_minute(minute.saturating_add(1)) {
                    minute = next_min;
                } else {
                    hour += 1;
                    minute = 0;
                    if hour >= 24 {
                        day += 1;
                        hour = 0;
                    }
                }
                continue;
            }

            return Some(UtcDateTime {
                year,
                month,
                day,
                hour,
                minute,
                second: 0,
            });
        }

        None
    }

    const fn minute_matches(&self, minute: u8) -> bool {
        minute <= 59 && ((self.minutes >> minute) & 1) == 1
    }

    const fn hour_matches(&self, hour: u8) -> bool {
        hour <= 23 && ((self.hours >> hour) & 1) == 1
    }

    const fn month_matches(&self, month: u8) -> bool {
        month >= 1 && month <= 12 && ((self.months >> month) & 1) == 1
    }

    fn day_matches(&self, year: i32, month: u8, day: u8) -> bool {
        let day_of_month_matched =
            (1..=31).contains(&day) && ((self.days_of_month >> day) & 1) == 1;
        let weekday = day_of_week_for_date(year, month, day);
        let day_of_week_matched = weekday <= 6 && ((self.days_of_week >> weekday) & 1) == 1;

        match (self.dom_wildcard, self.dow_wildcard) {
            (true, true) => true,
            (true, false) => day_of_week_matched,
            (false, true) => day_of_month_matched,
            (false, false) => day_of_month_matched || day_of_week_matched,
        }
    }

    fn next_matching_month(&self, from: u8) -> Option<u8> {
        (from..=12).find(|&m| self.month_matches(m))
    }

    fn next_matching_hour(&self, from: u8) -> Option<u8> {
        (from..=23).find(|&h| self.hour_matches(h))
    }

    fn next_matching_minute(&self, from: u8) -> Option<u8> {
        (from..=59).find(|&m| self.minute_matches(m))
    }
}

impl FromStr for CronSchedule {
    type Err = ForgeError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl fmt::Display for CronSchedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.expression)
    }
}

fn parse_cron_field(
    raw: &str,
    field_name: &str,
    min: u8,
    wildcard_max: u8,
    parse_max: u8,
    normalize_seven_to_zero: bool,
) -> Result<u64> {
    if raw.is_empty() {
        return Err(ForgeError::new(
            ERR_SCHEDULER_INVALID_CRON,
            format!("empty cron field '{field_name}'"),
        )
        .with_context(field_name));
    }

    let mut mask = 0_u64;
    for part in raw.split(',') {
        if part.is_empty() {
            return Err(ForgeError::new(
                ERR_SCHEDULER_INVALID_CRON,
                format!("empty list element in cron field '{field_name}': '{raw}'"),
            )
            .with_context(raw));
        }
        mask |= parse_cron_atom(
            part,
            field_name,
            min,
            wildcard_max,
            parse_max,
            normalize_seven_to_zero,
        )?;
    }

    if mask == 0 {
        return Err(ForgeError::new(
            ERR_SCHEDULER_INVALID_CRON,
            format!("cron field '{field_name}' matched no valid values: '{raw}'"),
        )
        .with_context(raw));
    }

    Ok(mask)
}

fn parse_cron_atom(
    atom: &str,
    field_name: &str,
    min: u8,
    wildcard_max: u8,
    parse_max: u8,
    normalize_seven_to_zero: bool,
) -> Result<u64> {
    let (base, step) = if let Some((lhs, rhs)) = atom.split_once('/') {
        if rhs.contains('/') {
            return Err(ForgeError::new(
                ERR_SCHEDULER_INVALID_CRON,
                format!("invalid stepped token '{atom}' in cron field '{field_name}'"),
            )
            .with_context(atom));
        }
        let step_val = parse_strict_u8(rhs, field_name, atom)?;
        if step_val == 0 {
            return Err(ForgeError::new(
                ERR_SCHEDULER_INVALID_CRON,
                format!("step must be >= 1 in cron field '{field_name}': '{atom}'"),
            )
            .with_context(atom));
        }
        (lhs, Some(step_val))
    } else {
        (atom, None)
    };

    let (start, end) = if base == "*" {
        (min, wildcard_max)
    } else if let Some((lo_str, hi_str)) = base.split_once('-') {
        if hi_str.contains('-') {
            return Err(ForgeError::new(
                ERR_SCHEDULER_INVALID_CRON,
                format!("invalid range '{atom}' in cron field '{field_name}'"),
            )
            .with_context(atom));
        }
        let lo = parse_bounded_u8(lo_str, field_name, min, parse_max, atom)?;
        let hi = parse_bounded_u8(hi_str, field_name, min, parse_max, atom)?;
        if lo > hi {
            return Err(ForgeError::new(
                ERR_SCHEDULER_INVALID_CRON,
                format!(
                    "inverted range {lo}-{hi} in cron field '{field_name}' (start must be <= end)"
                ),
            )
            .with_context(atom));
        }
        (lo, hi)
    } else {
        if step.is_some() {
            return Err(ForgeError::new(
                ERR_SCHEDULER_INVALID_CRON,
                format!(
                    "stepped single value '{atom}' is not allowed in cron field '{field_name}'; use '*/step' or 'a-b/step'"
                ),
            )
            .with_context(atom));
        }
        let single = parse_bounded_u8(base, field_name, min, parse_max, atom)?;
        (single, single)
    };

    let step_usize = usize::from(step.unwrap_or(1));
    let mut mask = 0_u64;
    let mut value = usize::from(start);
    let end_usize = usize::from(end);

    while value <= end_usize {
        let mut bit_index = u8::try_from(value).unwrap_or(0);
        if normalize_seven_to_zero && bit_index == 7 {
            bit_index = 0;
        }
        mask |= 1_u64 << bit_index;
        value = value.saturating_add(step_usize);
    }

    Ok(mask)
}

fn parse_strict_u8(token: &str, field_name: &str, full_atom: &str) -> Result<u8> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ForgeError::new(
            ERR_SCHEDULER_INVALID_CRON,
            format!("non-numeric token '{token}' in cron field '{field_name}' ('{full_atom}')"),
        )
        .with_context(full_atom));
    }
    token.parse::<u8>().map_err(|_| {
        ForgeError::new(
            ERR_SCHEDULER_INVALID_CRON,
            format!("out-of-range value '{token}' in cron field '{field_name}' ('{full_atom}')"),
        )
        .with_context(full_atom)
    })
}

fn parse_bounded_u8(
    token: &str,
    field_name: &str,
    min: u8,
    max: u8,
    full_atom: &str,
) -> Result<u8> {
    let val = parse_strict_u8(token, field_name, full_atom)?;
    if val < min || val > max {
        return Err(ForgeError::new(
            ERR_SCHEDULER_INVALID_CRON,
            format!(
                "value {val} out of range {min}..={max} in cron field '{field_name}' ('{full_atom}')"
            ),
        )
        .with_context(full_atom));
    }
    Ok(val)
}

/// Clock source supplying current UTC timestamps to [`JobScheduler`].
pub trait SchedulerClock: Send + Sync + 'static {
    /// Returns the current [`UtcDateTime`].
    fn now(&self) -> UtcDateTime;
}

impl<T: SchedulerClock> SchedulerClock for Arc<T> {
    fn now(&self) -> UtcDateTime {
        (**self).now()
    }
}

/// Production [`SchedulerClock`] backed by [`SystemTime::now`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemSchedulerClock;

impl SchedulerClock for SystemSchedulerClock {
    fn now(&self) -> UtcDateTime {
        let unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_i64, |dur| {
                i64::try_from(dur.as_secs()).unwrap_or(i64::MAX)
            });
        UtcDateTime::from_unix_timestamp(unix_secs).unwrap_or(UtcDateTime {
            year: 1970,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
        })
    }
}

/// Deterministic injectable [`SchedulerClock`] for flake-free tests.
#[derive(Debug, Clone)]
pub struct ManualSchedulerClock {
    current: Arc<Mutex<UtcDateTime>>,
}

impl ManualSchedulerClock {
    /// Creates a [`ManualSchedulerClock`] initialized to `initial`.
    pub fn new(initial: UtcDateTime) -> Self {
        Self {
            current: Arc::new(Mutex::new(initial)),
        }
    }

    /// Creates a [`ManualSchedulerClock`] initialized from signed Unix epoch seconds.
    ///
    /// # Errors
    ///
    /// Propagates [`UtcDateTime::from_unix_timestamp`] errors.
    pub fn from_unix_timestamp(unix_secs: i64) -> Result<Self> {
        Ok(Self::new(UtcDateTime::from_unix_timestamp(unix_secs)?))
    }

    /// Sets the clock to an exact [`UtcDateTime`].
    pub fn set(&self, timestamp: UtcDateTime) {
        let mut guard = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = timestamp;
    }

    /// Advances the clock forward by `secs` seconds.
    pub fn advance_secs(&self, secs: u64) {
        let delta = i64::try_from(secs).unwrap_or(i64::MAX);
        let mut guard = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if let Ok(next) = guard.add_seconds(delta) {
            *guard = next;
        }
    }

    /// Advances the clock forward by `duration` (whole seconds).
    pub fn advance(&self, duration: Duration) {
        self.advance_secs(duration.as_secs());
    }
}

impl SchedulerClock for ManualSchedulerClock {
    fn now(&self) -> UtcDateTime {
        *self.current.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Trigger rule determining when a [`ScheduledJob`] becomes due.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobTrigger {
    /// Executes on a fixed interval of `u64` seconds (must be `>= 1`).
    IntervalSecs(u64),
    /// Executes whenever the current minute matches a 5-field [`CronSchedule`].
    Cron(CronSchedule),
}

/// Object-safe async job callback invoked by [`JobScheduler`].
pub type JobHandler = Arc<dyn Fn(UtcDateTime) -> BoxFuture<'static, Result<()>> + Send + Sync>;

/// Named scheduled job with a validated [`JobTrigger`] and async handler.
pub struct ScheduledJob {
    name: String,
    trigger: JobTrigger,
    handler: JobHandler,
}

impl ScheduledJob {
    /// Creates a validated [`ScheduledJob`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SCHEDULER_INVALID_JOB`] if `name` is empty/whitespace or
    /// `trigger` is [`JobTrigger::IntervalSecs(0)`].
    pub fn new<F, Fut>(name: impl Into<String>, trigger: JobTrigger, handler: F) -> Result<Self>
    where
        F: Fn(UtcDateTime) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let name = name.into();
        validate_job_spec(&name, &trigger)?;
        let boxed_handler: JobHandler = Arc::new(move |ts| Box::pin(handler(ts)));
        Ok(Self {
            name,
            trigger,
            handler: boxed_handler,
        })
    }

    /// Returns the registered job name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the job's [`JobTrigger`].
    pub const fn trigger(&self) -> &JobTrigger {
        &self.trigger
    }
}

impl fmt::Debug for ScheduledJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScheduledJob")
            .field("name", &self.name)
            .field("trigger", &self.trigger)
            .finish_non_exhaustive()
    }
}

/// Cumulative execution metrics tracked per registered job in [`JobScheduler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRunSummary {
    /// Registered job name.
    pub name: String,
    /// Total number of executions attempted (both successes and failures).
    pub runs: u64,
    /// Number of executions that returned `Err(_)`.
    pub failures: u64,
    /// UTC timestamp of the most recent execution, if the job has run.
    pub last_run_at: Option<UtcDateTime>,
    /// Formatted error message from the most recent failure, if any.
    pub last_error: Option<String>,
}

impl JobRunSummary {
    /// Returns the number of successful executions (`runs - failures`).
    pub const fn successes(&self) -> u64 {
        self.runs.saturating_sub(self.failures)
    }
}

/// Summary returned by a single [`JobScheduler::tick_once`] evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickReport {
    /// Timestamp evaluated during this tick.
    pub evaluated_at: UtcDateTime,
    /// Names of all jobs invoked during this tick, in registration order.
    pub executed_jobs: Vec<String>,
    /// Names of jobs that returned an error during this tick.
    pub failed_jobs: Vec<String>,
}

struct RegisteredJobState {
    job: ScheduledJob,
    runs: u64,
    failures: u64,
    last_run_at: Option<UtcDateTime>,
    last_error: Option<String>,
}

impl RegisteredJobState {
    fn is_due(&self, now: UtcDateTime) -> bool {
        match &self.job.trigger {
            JobTrigger::IntervalSecs(interval_secs) => match self.last_run_at {
                None => true,
                Some(last) => {
                    let elapsed = now.to_unix_timestamp() - last.to_unix_timestamp();
                    let required = i64::try_from(*interval_secs).unwrap_or(i64::MAX);
                    elapsed >= required
                }
            },
            JobTrigger::Cron(schedule) => {
                if !schedule.matches(&now) {
                    return false;
                }
                if let Some(last) = self.last_run_at
                    && last.truncate_to_minute() == now.truncate_to_minute()
                {
                    return false;
                }
                true
            }
        }
    }

    fn summary(&self) -> JobRunSummary {
        JobRunSummary {
            name: self.job.name.clone(),
            runs: self.runs,
            failures: self.failures,
            last_run_at: self.last_run_at,
            last_error: self.last_error.clone(),
        }
    }
}

/// Deterministic, fault-isolated job scheduler supporting interval and 5-field
/// cron triggers.
pub struct JobScheduler {
    clock: Arc<dyn SchedulerClock>,
    poll_interval: Duration,
    jobs: Vec<RegisteredJobState>,
    job_names: HashSet<String>,
}

impl JobScheduler {
    /// Creates a new [`JobScheduler`] backed by [`SystemSchedulerClock`].
    pub fn new() -> Self {
        Self::with_clock(SystemSchedulerClock)
    }

    /// Creates a new [`JobScheduler`] backed by a custom [`SchedulerClock`]
    /// (for example [`ManualSchedulerClock`] in deterministic tests).
    pub fn with_clock<C: SchedulerClock>(clock: C) -> Self {
        Self {
            clock: Arc::new(clock),
            poll_interval: DEFAULT_SCHEDULER_POLL_INTERVAL,
            jobs: Vec::new(),
            job_names: HashSet::new(),
        }
    }

    /// Overrides the polling cadence used by [`Self::run_until_shutdown`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SCHEDULER_INVALID_JOB`] if `interval` is zero.
    pub fn with_poll_interval(mut self, interval: Duration) -> Result<Self> {
        if interval.is_zero() {
            return Err(ForgeError::new(
                ERR_SCHEDULER_INVALID_JOB,
                "scheduler poll_interval must be greater than zero",
            ));
        }
        self.poll_interval = interval;
        Ok(self)
    }

    /// Registers a validated [`ScheduledJob`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SCHEDULER_INVALID_JOB`] if the job name is empty/whitespace,
    /// already registered, or uses `JobTrigger::IntervalSecs(0)`.
    pub fn register(&mut self, job: ScheduledJob) -> Result<()> {
        validate_job_spec(&job.name, &job.trigger)?;
        if !self.job_names.insert(job.name.clone()) {
            return Err(ForgeError::new(
                ERR_SCHEDULER_INVALID_JOB,
                format!("duplicate scheduled job name '{}'", job.name),
            )
            .with_context(job.name));
        }
        self.jobs.push(RegisteredJobState {
            job,
            runs: 0,
            failures: 0,
            last_run_at: None,
            last_error: None,
        });
        Ok(())
    }

    /// Convenience helper constructing and registering a [`ScheduledJob`] in one call.
    ///
    /// # Errors
    ///
    /// Propagates [`ScheduledJob::new`] and [`Self::register`] validation errors.
    pub fn register_fn<F, Fut>(
        &mut self,
        name: impl Into<String>,
        trigger: JobTrigger,
        handler: F,
    ) -> Result<()>
    where
        F: Fn(UtcDateTime) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let job = ScheduledJob::new(name, trigger, handler)?;
        self.register(job)
    }

    /// Returns the number of registered jobs.
    pub const fn job_count(&self) -> usize {
        self.jobs.len()
    }

    /// Returns the current [`JobRunSummary`] for `name`, if registered.
    pub fn summary(&self, name: &str) -> Option<JobRunSummary> {
        self.jobs
            .iter()
            .find(|entry| entry.job.name == name)
            .map(RegisteredJobState::summary)
    }

    /// Returns [`JobRunSummary`] snapshots for all registered jobs in registration order.
    pub fn summaries(&self) -> Vec<JobRunSummary> {
        self.jobs.iter().map(RegisteredJobState::summary).collect()
    }

    /// Evaluates every registered job at `now` in registration order, executing
    /// all due jobs.
    ///
    /// Individual job errors are recorded in [`JobRunSummary::failures`] and
    /// [`JobRunSummary::last_error`] without preventing subsequent jobs or
    /// future ticks from running.
    pub async fn tick_once(&mut self, now: UtcDateTime) -> TickReport {
        let mut executed_jobs = Vec::new();
        let mut failed_jobs = Vec::new();

        for entry in &mut self.jobs {
            if !entry.is_due(now) {
                continue;
            }

            let job_name = entry.job.name.clone();
            let handler = Arc::clone(&entry.job.handler);
            let outcome = handler(now).await;

            entry.runs = entry.runs.saturating_add(1);
            entry.last_run_at = Some(now);
            executed_jobs.push(job_name.clone());

            if let Err(err) = outcome {
                entry.failures = entry.failures.saturating_add(1);
                entry.last_error = Some(err.to_string());
                failed_jobs.push(job_name.clone());
                tracing::warn!(
                    job = %job_name,
                    timestamp = %now,
                    error = %err,
                    "scheduled job returned an error; continuing scheduler loop"
                );
            }
        }

        TickReport {
            evaluated_at: now,
            executed_jobs,
            failed_jobs,
        }
    }

    /// Evaluates due jobs using the current timestamp from the configured [`SchedulerClock`].
    pub async fn tick_now(&mut self) -> TickReport {
        let now = self.clock.now();
        self.tick_once(now).await
    }

    /// Runs the scheduler loop on the configured polling interval until
    /// `shutdown` is cancelled, returning final [`JobRunSummary`] snapshots.
    pub async fn run_until_shutdown(&mut self, shutdown: ShutdownToken) -> Vec<JobRunSummary> {
        let mut ticker = tokio::time::interval(self.poll_interval);
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    break;
                }
                _ = ticker.tick() => {
                    if shutdown.is_cancelled() {
                        break;
                    }
                    let now = self.clock.now();
                    let _ = self.tick_once(now).await;
                }
            }
        }
        self.summaries()
    }
}

impl Default for JobScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for JobScheduler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobScheduler")
            .field("poll_interval", &self.poll_interval)
            .field("job_count", &self.jobs.len())
            .finish_non_exhaustive()
    }
}

fn validate_job_spec(name: &str, trigger: &JobTrigger) -> Result<()> {
    if name.trim().is_empty() {
        return Err(ForgeError::new(
            ERR_SCHEDULER_INVALID_JOB,
            "scheduled job name must not be empty",
        ));
    }
    if matches!(trigger, JobTrigger::IntervalSecs(0)) {
        return Err(ForgeError::new(
            ERR_SCHEDULER_INVALID_JOB,
            format!("scheduled job '{name}' IntervalSecs must be >= 1"),
        )
        .with_context(name));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    #[test]
    fn utc_datetime_validates_calendar_leap_years_and_unix_round_trip() -> Result<()> {
        assert!(UtcDateTime::is_leap_year(2000));
        assert!(UtcDateTime::is_leap_year(2024));
        assert!(!UtcDateTime::is_leap_year(1900));
        assert!(!UtcDateTime::is_leap_year(2100));
        assert!(!UtcDateTime::is_leap_year(2025));

        let leap_day = UtcDateTime::new(2024, 2, 29, 12, 30, 45)?;
        assert_eq!(leap_day.day_of_week(), 4); // Thursday
        assert_eq!(leap_day.to_string(), "2024-02-29T12:30:45Z");
        let ts = leap_day.to_unix_timestamp();
        assert_eq!(UtcDateTime::from_unix_timestamp(ts)?, leap_day);

        // Non-leap Feb 29 must be rejected
        assert!(UtcDateTime::new(2025, 2, 29, 0, 0, 0).is_err());
        assert!(UtcDateTime::new(2100, 2, 29, 0, 0, 0).is_err());

        // Unix epoch 1970-01-01 is Thursday (4)
        let epoch = UtcDateTime::from_unix_timestamp(0)?;
        assert_eq!(epoch, UtcDateTime::new(1970, 1, 1, 0, 0, 0)?);
        assert_eq!(epoch.day_of_week(), 4);
        Ok(())
    }

    #[test]
    fn cron_parser_supports_all_5_field_forms_and_normalizes_sunday_7() -> Result<()> {
        // Every 15 minutes during business hours Mon-Fri
        let work = CronSchedule::parse("*/15 9-17 * * 1-5")?;
        assert!(work.matches(&UtcDateTime::new(2026, 6, 15, 9, 0, 0)?)); // Mon
        assert!(work.matches(&UtcDateTime::new(2026, 6, 15, 17, 45, 30)?));
        assert!(!work.matches(&UtcDateTime::new(2026, 6, 15, 18, 0, 0)?));
        assert!(!work.matches(&UtcDateTime::new(2026, 6, 14, 9, 0, 0)?)); // Sun

        // Comma lists, stepped ranges, and dow 7 normalized to 0 (Sunday)
        let complex = CronSchedule::parse("5,20-30/5 0,12 1,15 1-6/2 7")?;
        assert!(complex.matches(&UtcDateTime::new(2026, 3, 1, 12, 25, 0)?)); // Sun Mar 1
        assert!(complex.matches(&UtcDateTime::new(2026, 5, 15, 0, 5, 0)?)); // Fri May 15 (dom matches)
        assert!(complex.matches(&UtcDateTime::new(2026, 1, 4, 0, 30, 0)?)); // Sun Jan 4 (dow=7->0 matches)
        assert!(!complex.matches(&UtcDateTime::new(2026, 2, 1, 12, 25, 0)?)); // Feb not in 1-6/2
        assert!(!complex.matches(&UtcDateTime::new(2026, 3, 2, 12, 25, 0)?)); // Mon Mar 2 (neither dom nor dow)

        // Range 5-7 covers Fri(5), Sat(6), Sun(7->0)
        let weekend = CronSchedule::parse("0 8 * * 5-7")?;
        assert!(weekend.matches(&UtcDateTime::new(2026, 12, 25, 8, 0, 0)?)); // Fri
        assert!(weekend.matches(&UtcDateTime::new(2026, 12, 26, 8, 0, 0)?)); // Sat
        assert!(weekend.matches(&UtcDateTime::new(2026, 12, 27, 8, 0, 0)?)); // Sun
        assert!(!weekend.matches(&UtcDateTime::new(2026, 12, 28, 8, 0, 0)?)); // Mon
        Ok(())
    }

    #[test]
    fn cron_parser_strictly_rejects_malformed_expressions() {
        let invalid = [
            "",
            "* * * *",
            "* * * * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * 32 * *",
            "* * * 0 *",
            "* * * 13 *",
            "* * * * 8",
            "10-5 * * * *",
            "* 20-10 * * *",
            "*/0 * * * *",
            "1-10/0 * * * *",
            "abc * * * *",
            "* * * jan *",
            "1,,2 * * * *",
            ",1 * * * *",
            "1, * * * *",
            "5/10 * * * *",
            "1-2-3 * * * *",
            "*/2/3 * * * *",
            "* * * * *\n",
        ];

        for expr in invalid {
            let err = CronSchedule::parse(expr).err();
            assert!(err.is_some(), "expected cron '{expr}' to be rejected");
            if let Some(err) = err {
                assert_eq!(err.code(), ERR_SCHEDULER_INVALID_CRON, "expr: {expr}");
            }
        }
    }

    #[test]
    fn cron_next_after_handles_leap_years_century_skip_and_impossible_dates() -> Result<()> {
        // Every minute strictly advances past non-zero seconds
        let every_min = CronSchedule::parse("* * * * *")?;
        assert_eq!(
            every_min.next_after(&UtcDateTime::new(2026, 4, 10, 10, 0, 45)?),
            Some(UtcDateTime::new(2026, 4, 10, 10, 1, 0)?)
        );

        // Feb 29 leap year jump: 2024-02-28T23:59 -> 2024-02-29T00:00 -> 2028-02-29T00:00
        let leap_cron = CronSchedule::parse("0 0 29 2 *")?;
        let first = leap_cron.next_after(&UtcDateTime::new(2024, 2, 28, 23, 59, 0)?);
        assert_eq!(first, Some(UtcDateTime::new(2024, 2, 29, 0, 0, 0)?));
        let second = leap_cron.next_after(&UtcDateTime::new(2024, 2, 29, 0, 0, 0)?);
        assert_eq!(second, Some(UtcDateTime::new(2028, 2, 29, 0, 0, 0)?));

        // Century non-leap skip: 2100 is NOT a leap year -> 2096-02-29 jumps to 2104-02-29!
        let century_jump = leap_cron.next_after(&UtcDateTime::new(2096, 2, 29, 0, 0, 0)?);
        assert_eq!(century_jump, Some(UtcDateTime::new(2104, 2, 29, 0, 0, 0)?));

        // Impossible calendar date (Feb 31) returns None cleanly
        let impossible = CronSchedule::parse("0 0 31 2 *")?;
        assert_eq!(
            impossible.next_after(&UtcDateTime::new(2026, 1, 1, 0, 0, 0)?),
            None
        );

        // Year rollover
        let new_year = CronSchedule::parse("0 0 1 1 *")?;
        assert_eq!(
            new_year.next_after(&UtcDateTime::new(2026, 12, 31, 23, 59, 0)?),
            Some(UtcDateTime::new(2027, 1, 1, 0, 0, 0)?)
        );
        Ok(())
    }

    #[tokio::test]
    async fn scheduler_validates_registrations_executes_deterministically_and_isolates_faults()
    -> Result<()> {
        let start = UtcDateTime::new(2026, 6, 15, 10, 0, 0)?;
        let clock = Arc::new(ManualSchedulerClock::new(start));
        let mut scheduler = JobScheduler::with_clock(Arc::clone(&clock));

        // Reject empty name and IntervalSecs(0)
        assert!(matches!(
            scheduler.register_fn("   ", JobTrigger::IntervalSecs(10), |_| async { Ok(()) }),
            Err(ref e) if e.code() == ERR_SCHEDULER_INVALID_JOB
        ));
        assert!(matches!(
            scheduler.register_fn("zero", JobTrigger::IntervalSecs(0), |_| async { Ok(()) }),
            Err(ref e) if e.code() == ERR_SCHEDULER_INVALID_JOB
        ));

        let interval_hits = Arc::new(AtomicU64::new(0));
        let cron_hits = Arc::new(AtomicU64::new(0));
        let fail_hits = Arc::new(AtomicU64::new(0));

        let ih = Arc::clone(&interval_hits);
        scheduler.register_fn("interval-30s", JobTrigger::IntervalSecs(30), move |_| {
            let ih = Arc::clone(&ih);
            async move {
                ih.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        })?;

        // Duplicate name rejected
        assert!(matches!(
            scheduler.register_fn("interval-30s", JobTrigger::IntervalSecs(10), |_| async { Ok(()) }),
            Err(ref e) if e.code() == ERR_SCHEDULER_INVALID_JOB
        ));

        // Failing job registered BEFORE cron job to prove isolation
        let fh = Arc::clone(&fail_hits);
        scheduler.register_fn("always-fails", JobTrigger::IntervalSecs(30), move |_| {
            let fh = Arc::clone(&fh);
            async move {
                fh.fetch_add(1, Ordering::SeqCst);
                Err(ForgeError::foundation(499, "simulated job failure"))
            }
        })?;

        let ch = Arc::clone(&cron_hits);
        scheduler.register_fn(
            "every-5-min",
            JobTrigger::Cron(CronSchedule::parse("*/5 * * * *")?),
            move |_| {
                let ch = Arc::clone(&ch);
                async move {
                    ch.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
        )?;

        assert_eq!(scheduler.job_count(), 3);

        // Tick at 10:00:00 -> all 3 due (interval first tick, failing job, cron matches :00)
        let r1 = scheduler.tick_once(start).await;
        assert_eq!(
            r1.executed_jobs,
            vec!["interval-30s", "always-fails", "every-5-min"]
        );
        assert_eq!(r1.failed_jobs, vec!["always-fails"]);

        // Tick at 10:00:15 -> none due (interval needs 30s; cron already ran in minute 10:00)
        let t15 = start.add_seconds(15)?;
        let r2 = scheduler.tick_once(t15).await;
        assert_eq!(r2.executed_jobs, Vec::<String>::new());

        // Tick at 10:00:30 -> interval & failing job run; cron still skipped within minute 10:00
        let t30 = start.add_seconds(30)?;
        let r3 = scheduler.tick_once(t30).await;
        assert_eq!(r3.executed_jobs, vec!["interval-30s", "always-fails"]);
        assert_eq!(r3.failed_jobs, vec!["always-fails"]);

        // Tick at 10:05:00 -> all 3 run again
        let t300 = start.add_seconds(300)?;
        let r4 = scheduler.tick_once(t300).await;
        assert_eq!(
            r4.executed_jobs,
            vec!["interval-30s", "always-fails", "every-5-min"]
        );

        assert_eq!(interval_hits.load(Ordering::SeqCst), 3);
        assert_eq!(fail_hits.load(Ordering::SeqCst), 3);
        assert_eq!(cron_hits.load(Ordering::SeqCst), 2);

        let fail_summary = scheduler
            .summary("always-fails")
            .ok_or_else(|| ForgeError::foundation(498, "missing always-fails summary"))?;
        assert_eq!(fail_summary.runs, 3);
        assert_eq!(fail_summary.failures, 3);
        assert_eq!(fail_summary.successes(), 0);
        assert_eq!(fail_summary.last_run_at, Some(t300));
        assert!(fail_summary.last_error.is_some());

        let cron_summary = scheduler
            .summary("every-5-min")
            .ok_or_else(|| ForgeError::foundation(498, "missing every-5-min summary"))?;
        assert_eq!(cron_summary.runs, 2);
        assert_eq!(cron_summary.failures, 0);
        assert_eq!(cron_summary.successes(), 2);
        assert_eq!(cron_summary.last_run_at, Some(t300));
        Ok(())
    }

    #[tokio::test]
    async fn scheduler_run_until_shutdown_stops_cleanly_on_token() -> Result<()> {
        let start = UtcDateTime::new(2026, 7, 1, 0, 0, 0)?;
        let clock = Arc::new(ManualSchedulerClock::new(start));
        let shutdown = ShutdownToken::new();
        let mut scheduler = JobScheduler::with_clock(Arc::clone(&clock))
            .with_poll_interval(Duration::from_millis(5))?;

        let token_for_job = shutdown.clone();
        let clock_for_job = Arc::clone(&clock);
        let counter = Arc::new(AtomicU64::new(0));
        let counter_ref = Arc::clone(&counter);

        scheduler.register_fn("auto-stop", JobTrigger::IntervalSecs(10), move |_| {
            let token = token_for_job.clone();
            let clk = Arc::clone(&clock_for_job);
            let cnt = Arc::clone(&counter_ref);
            async move {
                let n = cnt.fetch_add(1, Ordering::SeqCst) + 1;
                clk.advance_secs(10);
                if n >= 3 {
                    token.cancel();
                }
                Ok(())
            }
        })?;

        let summaries = scheduler.run_until_shutdown(shutdown).await;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].name, "auto-stop");
        assert_eq!(summaries[0].runs, 3);
        assert_eq!(summaries[0].failures, 0);
        assert_eq!(counter.load(Ordering::SeqCst), 3);
        Ok(())
    }
}
