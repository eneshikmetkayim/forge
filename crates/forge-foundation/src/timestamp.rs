//! Pure-safe Gregorian UTC timestamps with exact Howard Hinnant Unix millisecond
//! conversion and strict RFC 3339 formatting and parsing.

use core::fmt;
use core::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::error::{ErrorCode, ErrorDomain, ForgeError};

/// Error code returned when constructing or parsing an invalid [`UtcTimestamp`].
pub const ERR_INVALID_TIMESTAMP: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 6);

const MILLIS_PER_SECOND: i64 = 1_000;
const MILLIS_PER_MINUTE: i64 = 60 * MILLIS_PER_SECOND;
const MILLIS_PER_HOUR: i64 = 60 * MILLIS_PER_MINUTE;
const MILLIS_PER_DAY: i64 = 24 * MILLIS_PER_HOUR;

/// Minimum four-digit RFC 3339 civil year (`0000`).
pub const MIN_RFC3339_YEAR: i32 = 0;
/// Maximum four-digit RFC 3339 civil year (`9999`).
pub const MAX_RFC3339_YEAR: i32 = 9_999;

/// Error returned when a Gregorian date/time or RFC 3339 timestamp string is invalid.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TimestampError {
    /// Year is outside RFC 3339's four-digit range `0..=9999`.
    #[error("year {year} out of RFC 3339 range 0..=9999")]
    YearOutOfRange {
        /// Rejected year value.
        year: i32,
    },
    /// Month is outside `1..=12`.
    #[error("month {month} out of range 1..=12")]
    InvalidMonth {
        /// Rejected month value.
        month: u8,
    },
    /// Day is outside the valid Gregorian day range for the given `(year, month)`.
    #[error("day {day} out of range 1..={max_day} for {year:04}-{month:02}")]
    InvalidDay {
        /// Civil year.
        year: i32,
        /// Civil month (`1..=12`).
        month: u8,
        /// Rejected day value.
        day: u8,
        /// Maximum valid day for `(year, month)`.
        max_day: u8,
    },
    /// Hour is outside `0..=23`.
    #[error("hour {hour} out of range 0..=23")]
    InvalidHour {
        /// Rejected hour value.
        hour: u8,
    },
    /// Minute is outside `0..=59`.
    #[error("minute {minute} out of range 0..=59")]
    InvalidMinute {
        /// Rejected minute value.
        minute: u8,
    },
    /// Second is outside `0..=59`.
    #[error("second {second} out of range 0..=59")]
    InvalidSecond {
        /// Rejected second value.
        second: u8,
    },
    /// Millisecond component is outside `0..=999`.
    #[error("milliseconds {millis} out of range 0..=999")]
    InvalidMillis {
        /// Rejected millisecond value.
        millis: u16,
    },
    /// Unix millisecond timestamp falls outside `0000-01-01T00:00:00.000Z..=9999-12-31T23:59:59.999Z`.
    #[error("Unix millisecond timestamp {unix_millis} out of RFC 3339 year range 0..=9999")]
    UnixMillisOutOfRange {
        /// Rejected Unix millisecond value.
        unix_millis: i64,
    },
    /// Input string did not conform to strict RFC 3339 grammar.
    #[error("invalid RFC 3339 timestamp: {reason}")]
    InvalidRfc3339Format {
        /// Concise description of the grammar failure.
        reason: &'static str,
    },
    /// Timezone offset hours or minutes exceeded `00..=23` / `00..=59`.
    #[error("invalid RFC 3339 UTC offset {hours:02}:{minutes:02}")]
    InvalidUtcOffset {
        /// Offset hours component.
        hours: u8,
        /// Offset minutes component.
        minutes: u8,
    },
}

impl From<TimestampError> for ForgeError {
    fn from(err: TimestampError) -> Self {
        Self::new(ERR_INVALID_TIMESTAMP, err.to_string())
    }
}

/// Returns `true` if `year` is a leap year in the proleptic Gregorian calendar.
pub const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

/// Returns the number of calendar days in `(year, month)`, or `None` if `month` is not in `1..=12`.
pub const fn days_in_month(year: i32, month: u8) -> Option<u8> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Exact civil-date UTC timestamp with millisecond precision and strict RFC 3339
/// formatting (`YYYY-MM-DDTHH:MM:SS.sssZ`) and parsing (including `±HH:MM` UTC offset
/// normalization).
///
/// # Examples
///
/// ```
/// use forge_foundation::UtcTimestamp;
///
/// let ts = UtcTimestamp::parse_rfc3339("2024-02-29T23:30:15.250+02:00")?;
/// assert_eq!(ts.to_rfc3339(), "2024-02-29T21:30:15.250Z");
///
/// let round_trip = UtcTimestamp::from_unix_millis(ts.to_unix_millis())?;
/// assert_eq!(round_trip, ts);
/// # Ok::<(), forge_foundation::ForgeError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcTimestamp {
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    millis: u16,
}

impl UtcTimestamp {
    /// The Unix Epoch (`1970-01-01T00:00:00.000Z`).
    pub const UNIX_EPOCH: Self = Self {
        year: 1970,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
        millis: 0,
    };

    /// Constructs a validated [`UtcTimestamp`] with exact Gregorian leap-year validation.
    ///
    /// # Errors
    ///
    /// Returns [`TimestampError`] if any field is outside its valid calendar or clock range.
    pub const fn new(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        millis: u16,
    ) -> Result<Self, TimestampError> {
        if year < MIN_RFC3339_YEAR || year > MAX_RFC3339_YEAR {
            return Err(TimestampError::YearOutOfRange { year });
        }
        let Some(max_day) = days_in_month(year, month) else {
            return Err(TimestampError::InvalidMonth { month });
        };
        if day == 0 || day > max_day {
            return Err(TimestampError::InvalidDay {
                year,
                month,
                day,
                max_day,
            });
        }
        if hour > 23 {
            return Err(TimestampError::InvalidHour { hour });
        }
        if minute > 59 {
            return Err(TimestampError::InvalidMinute { minute });
        }
        if second > 59 {
            return Err(TimestampError::InvalidSecond { second });
        }
        if millis > 999 {
            return Err(TimestampError::InvalidMillis { millis });
        }
        Ok(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            millis,
        })
    }

    /// Converts signed milliseconds since the Unix Epoch (`1970-01-01T00:00:00.000Z`)
    /// into a [`UtcTimestamp`] using Howard Hinnant's exact `civil_from_days` algorithm.
    ///
    /// # Errors
    ///
    /// Returns [`TimestampError::UnixMillisOutOfRange`] if the resulting civil year is
    /// outside `0..=9999`.
    pub fn from_unix_millis(unix_millis: i64) -> Result<Self, TimestampError> {
        let days = unix_millis.div_euclid(MILLIS_PER_DAY);
        let day_millis = unix_millis.rem_euclid(MILLIS_PER_DAY);

        let (year, month, day) =
            civil_from_days(days).ok_or(TimestampError::UnixMillisOutOfRange { unix_millis })?;
        if !(MIN_RFC3339_YEAR..=MAX_RFC3339_YEAR).contains(&year) {
            return Err(TimestampError::UnixMillisOutOfRange { unix_millis });
        }

        let hour = u8::try_from(day_millis / MILLIS_PER_HOUR)
            .map_err(|_| TimestampError::UnixMillisOutOfRange { unix_millis })?;
        let rem_h = day_millis % MILLIS_PER_HOUR;
        let minute = u8::try_from(rem_h / MILLIS_PER_MINUTE)
            .map_err(|_| TimestampError::UnixMillisOutOfRange { unix_millis })?;
        let rem_m = rem_h % MILLIS_PER_MINUTE;
        let second = u8::try_from(rem_m / MILLIS_PER_SECOND)
            .map_err(|_| TimestampError::UnixMillisOutOfRange { unix_millis })?;
        let millis = u16::try_from(rem_m % MILLIS_PER_SECOND)
            .map_err(|_| TimestampError::UnixMillisOutOfRange { unix_millis })?;

        Self::new(year, month, day, hour, minute, second, millis)
    }

    /// Converts this [`UtcTimestamp`] to signed milliseconds since the Unix Epoch
    /// (`1970-01-01T00:00:00.000Z`) using Howard Hinnant's exact `days_from_civil` algorithm.
    pub const fn to_unix_millis(&self) -> i64 {
        let days = days_from_civil(self.year, self.month, self.day);
        days * MILLIS_PER_DAY
            + (self.hour as i64) * MILLIS_PER_HOUR
            + (self.minute as i64) * MILLIS_PER_MINUTE
            + (self.second as i64) * MILLIS_PER_SECOND
            + (self.millis as i64)
    }

    /// Captures the current system UTC timestamp with millisecond precision.
    ///
    /// # Errors
    ///
    /// Returns [`TimestampError::UnixMillisOutOfRange`] if the system clock is outside
    /// RFC 3339's four-digit year bounds.
    pub fn now() -> Result<Self, TimestampError> {
        let millis = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => {
                i64::try_from(d.as_millis()).map_err(|_| TimestampError::UnixMillisOutOfRange {
                    unix_millis: i64::MAX,
                })?
            }
            Err(err) => {
                let before = i64::try_from(err.duration().as_millis()).map_err(|_| {
                    TimestampError::UnixMillisOutOfRange {
                        unix_millis: i64::MIN,
                    }
                })?;
                before.saturating_neg()
            }
        };
        Self::from_unix_millis(millis)
    }

    /// Strictly parses an RFC 3339 timestamp string (`YYYY-MM-DDTHH:MM:SS[.fff...](Z|±HH:MM)`),
    /// normalizing any explicit `±HH:MM` timezone offset to UTC.
    ///
    /// Fractional seconds of 1 to 9 digits are accepted and truncated/padded to
    /// millisecond precision.
    ///
    /// # Errors
    ///
    /// Returns [`TimestampError`] on any grammar, calendar, clock, or offset violation.
    pub fn parse_rfc3339(input: &str) -> Result<Self, TimestampError> {
        let bytes = input.as_bytes();
        // Minimum valid length is `YYYY-MM-DDTHH:MM:SSZ` (20 bytes).
        if bytes.len() < 20 {
            return Err(TimestampError::InvalidRfc3339Format {
                reason: "timestamp shorter than minimum RFC 3339 length",
            });
        }
        if bytes[4] != b'-'
            || bytes[7] != b'-'
            || !matches!(bytes[10], b'T' | b't')
            || bytes[13] != b':'
            || bytes[16] != b':'
        {
            return Err(TimestampError::InvalidRfc3339Format {
                reason: "expected YYYY-MM-DDTHH:MM:SS structure",
            });
        }

        let year = i32::from(parse_4_digits(&bytes[0..4])?);
        let month = parse_2_digits(&bytes[5..7])?;
        let day = parse_2_digits(&bytes[8..10])?;
        let hour = parse_2_digits(&bytes[11..13])?;
        let minute = parse_2_digits(&bytes[14..16])?;
        let second = parse_2_digits(&bytes[17..19])?;

        let mut pos = 19_usize;
        let millis = if bytes.get(pos) == Some(&b'.') {
            pos += 1;
            let frac_start = pos;
            while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                pos += 1;
            }
            let frac_len = pos - frac_start;
            if frac_len == 0 || frac_len > 9 {
                return Err(TimestampError::InvalidRfc3339Format {
                    reason: "fractional seconds must contain 1 to 9 ASCII digits",
                });
            }
            parse_fractional_millis(&bytes[frac_start..pos])
        } else {
            0
        };

        let local = Self::new(year, month, day, hour, minute, second, millis)?;

        let tz = &bytes[pos..];
        let offset_millis = match tz {
            [b'Z' | b'z'] => 0_i64,
            [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
                let off_h = parse_2_digits(&[*h1, *h2])?;
                let off_m = parse_2_digits(&[*m1, *m2])?;
                if off_h > 23 || off_m > 59 {
                    return Err(TimestampError::InvalidUtcOffset {
                        hours: off_h,
                        minutes: off_m,
                    });
                }
                let magnitude =
                    i64::from(off_h) * MILLIS_PER_HOUR + i64::from(off_m) * MILLIS_PER_MINUTE;
                if *sign == b'+' { magnitude } else { -magnitude }
            }
            _ => {
                return Err(TimestampError::InvalidRfc3339Format {
                    reason: "expected timezone designator `Z` or `±HH:MM`",
                });
            }
        };

        if offset_millis == 0 {
            return Ok(local);
        }

        let utc_millis = local.to_unix_millis().checked_sub(offset_millis).ok_or(
            TimestampError::UnixMillisOutOfRange {
                unix_millis: local.to_unix_millis(),
            },
        )?;
        Self::from_unix_millis(utc_millis)
    }

    /// Formats this timestamp in canonical RFC 3339 UTC millisecond format:
    /// `YYYY-MM-DDTHH:MM:SS.sssZ`.
    pub fn to_rfc3339(&self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second, self.millis
        )
    }

    /// Returns the civil Gregorian year (`0..=9999`).
    pub const fn year(&self) -> i32 {
        self.year
    }

    /// Returns the calendar month (`1..=12`).
    pub const fn month(&self) -> u8 {
        self.month
    }

    /// Returns the day of the month (`1..=31`).
    pub const fn day(&self) -> u8 {
        self.day
    }

    /// Returns the UTC hour (`0..=23`).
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

    /// Returns the millisecond component (`0..=999`).
    pub const fn millis(&self) -> u16 {
        self.millis
    }
}

impl fmt::Display for UtcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc3339())
    }
}

impl FromStr for UtcTimestamp {
    type Err = TimestampError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_rfc3339(s)
    }
}

impl Serialize for UtcTimestamp {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_rfc3339())
    }
}

impl<'de> Deserialize<'de> for UtcTimestamp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse_rfc3339(&raw).map_err(serde::de::Error::custom)
    }
}

/// Howard Hinnant's exact Gregorian `days_from_civil` algorithm (days since `1970-01-01`).
const fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = (year as i64) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let d = day as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's exact Gregorian `civil_from_days` algorithm (inverse of `days_from_civil`).
fn civil_from_days(days_since_epoch: i64) -> Option<(i32, u8, u8)> {
    let z = days_since_epoch.checked_add(719_468)?;
    let era = if z >= 0 { z } else { z.checked_sub(146_096)? } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    let year_i32 = i32::try_from(year).ok()?;
    let month_u8 = u8::try_from(m).ok()?;
    let day_u8 = u8::try_from(d).ok()?;
    Some((year_i32, month_u8, day_u8))
}

const fn parse_digit(byte: u8) -> Result<u8, TimestampError> {
    if byte.is_ascii_digit() {
        Ok(byte - b'0')
    } else {
        Err(TimestampError::InvalidRfc3339Format {
            reason: "expected ASCII digit",
        })
    }
}

const fn parse_2_digits(slice: &[u8]) -> Result<u8, TimestampError> {
    let d0 = match parse_digit(slice[0]) {
        Ok(d) => d,
        Err(err) => return Err(err),
    };
    let d1 = match parse_digit(slice[1]) {
        Ok(d) => d,
        Err(err) => return Err(err),
    };
    Ok(d0 * 10 + d1)
}

const fn parse_4_digits(slice: &[u8]) -> Result<u16, TimestampError> {
    let d0 = match parse_digit(slice[0]) {
        Ok(d) => d as u16,
        Err(err) => return Err(err),
    };
    let d1 = match parse_digit(slice[1]) {
        Ok(d) => d as u16,
        Err(err) => return Err(err),
    };
    let d2 = match parse_digit(slice[2]) {
        Ok(d) => d as u16,
        Err(err) => return Err(err),
    };
    let d3 = match parse_digit(slice[3]) {
        Ok(d) => d as u16,
        Err(err) => return Err(err),
    };
    Ok(d0 * 1_000 + d1 * 100 + d2 * 10 + d3)
}

const fn parse_fractional_millis(frac: &[u8]) -> u16 {
    let d0 = (frac[0] - b'0') as u16;
    let d1 = if frac.len() > 1 {
        (frac[1] - b'0') as u16
    } else {
        0
    };
    let d2 = if frac.len() > 2 {
        (frac[2] - b'0') as u16
    } else {
        0
    };
    d0 * 100 + d1 * 10 + d2
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Result as ForgeResult;

    #[test]
    fn gregorian_leap_year_and_days_in_month_rules() {
        assert!(is_leap_year(2000));
        assert!(is_leap_year(2024));
        assert!(!is_leap_year(1900));
        assert!(!is_leap_year(2025));
        assert!(!is_leap_year(2100));
        assert!(is_leap_year(2400));

        assert_eq!(days_in_month(2024, 2), Some(29));
        assert_eq!(days_in_month(2025, 2), Some(28));
        assert_eq!(days_in_month(2000, 2), Some(29));
        assert_eq!(days_in_month(1900, 2), Some(28));
        assert_eq!(days_in_month(2026, 4), Some(30));
        assert_eq!(days_in_month(2026, 12), Some(31));
        assert_eq!(days_in_month(2026, 0), None);
        assert_eq!(days_in_month(2026, 13), None);
    }

    #[test]
    fn unix_millis_conversion_round_trips_across_epochs_and_leap_days() -> ForgeResult<()> {
        let vectors = [
            (UtcTimestamp::new(1970, 1, 1, 0, 0, 0, 0)?, 0_i64),
            (UtcTimestamp::new(1969, 12, 31, 23, 59, 59, 999)?, -1_i64),
            (
                UtcTimestamp::new(2000, 2, 29, 12, 34, 56, 789)?,
                951_827_696_789_i64,
            ),
            (
                UtcTimestamp::new(2024, 2, 29, 0, 0, 0, 0)?,
                1_709_164_800_000_i64,
            ),
            (
                UtcTimestamp::new(2026, 12, 28, 10, 21, 15, 42)?,
                1_798_453_275_042_i64,
            ),
            (
                UtcTimestamp::new(1900, 3, 1, 0, 0, 0, 0)?,
                -2_203_891_200_000_i64,
            ),
            (
                UtcTimestamp::new(0, 1, 1, 0, 0, 0, 0)?,
                -62_167_219_200_000_i64,
            ),
            (
                UtcTimestamp::new(9999, 12, 31, 23, 59, 59, 999)?,
                253_402_300_799_999_i64,
            ),
        ];

        for (ts, expected_ms) in vectors {
            assert_eq!(ts.to_unix_millis(), expected_ms, "failed for {ts}");
            assert_eq!(UtcTimestamp::from_unix_millis(expected_ms)?, ts);
        }

        // Out-of-range Unix millis rejected cleanly.
        assert!(UtcTimestamp::from_unix_millis(253_402_300_800_000).is_err());
        assert!(UtcTimestamp::from_unix_millis(-62_167_219_200_001).is_err());
        Ok(())
    }

    #[test]
    fn rfc3339_parsing_formats_normalizes_offsets_and_rejects_invalid_inputs()
    -> Result<(), Box<dyn std::error::Error>> {
        let z = UtcTimestamp::parse_rfc3339("2026-12-28T07:15:30.045Z")?;
        assert_eq!(z.year(), 2026);
        assert_eq!(z.month(), 12);
        assert_eq!(z.day(), 28);
        assert_eq!(z.hour(), 7);
        assert_eq!(z.minute(), 15);
        assert_eq!(z.second(), 30);
        assert_eq!(z.millis(), 45);
        assert_eq!(z.to_rfc3339(), "2026-12-28T07:15:30.045Z");
        assert_eq!(z.to_string(), "2026-12-28T07:15:30.045Z");

        // Positive offset crossing midnight backward onto leap day.
        let plus = UtcTimestamp::parse_rfc3339("2024-03-01T01:15:00.5+03:30")?;
        assert_eq!(plus.to_rfc3339(), "2024-02-29T21:45:00.500Z");

        // Negative offset crossing year boundary forward.
        let minus = UtcTimestamp::parse_rfc3339("2025-12-31T23:30:00.123456-02:00")?;
        assert_eq!(minus.to_rfc3339(), "2026-01-01T01:30:00.123Z");

        // Without fractional seconds and lowercase `t`/`z`.
        let no_frac = "1970-01-01t00:00:00z".parse::<UtcTimestamp>()?;
        assert_eq!(no_frac, UtcTimestamp::UNIX_EPOCH);
        assert_eq!(no_frac.to_rfc3339(), "1970-01-01T00:00:00.000Z");

        // Serde round-trip.
        let json = serde_json::to_string(&z)?;
        assert_eq!(json, "\"2026-12-28T07:15:30.045Z\"");
        let decoded: UtcTimestamp = serde_json::from_str(&json)?;
        assert_eq!(decoded, z);

        // Strict rejection of invalid dates, times, fractions, offsets, and trailing chars.
        for bad in [
            "",
            "2025-02-29T00:00:00Z",            // non-leap Feb 29
            "2024-04-31T00:00:00Z",            // April has 30 days
            "2024-13-01T00:00:00Z",            // month 13
            "2024-00-01T00:00:00Z",            // month 0
            "2024-01-00T00:00:00Z",            // day 0
            "2024-01-01T24:00:00Z",            // hour 24
            "2024-01-01T00:60:00Z",            // minute 60
            "2024-01-01T00:00:60Z",            // second 60
            "2024-01-01 00:00:00Z",            // space separator
            "2024-01-01T00:00:00",             // missing timezone
            "2024-01-01T00:00:00.Z",           // empty fraction
            "2024-01-01T00:00:00.1234567890Z", // >9 fractional digits
            "2024-01-01T00:00:00+24:00",       // offset hour 24
            "2024-01-01T00:00:00-00:60",       // offset minute 60
            "2024-01-01T00:00:00Z ",           // trailing whitespace
            "0000-01-01T00:00:00+01:00",       // normalized year < 0
            "9999-12-31T23:30:00-01:00",       // normalized year > 9999
        ] {
            assert!(
                UtcTimestamp::parse_rfc3339(bad).is_err(),
                "expected invalid RFC 3339 timestamp `{bad}` to be rejected"
            );
        }
        Ok(())
    }
}
