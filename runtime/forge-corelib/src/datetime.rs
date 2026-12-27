//! `System.TimeSpan` and `System.DateTime` clean-room BCL implementation with exact
//! Howard Hinnant proleptic Gregorian calendar arithmetic and `.NET 10` invariant-culture
//! ISO-8601 parsing/formatting.

use core::cmp::Ordering;
use core::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

pub(crate) const TICKS_PER_MILLISECOND: i64 = 10_000;
pub(crate) const TICKS_PER_SECOND: i64 = 10_000_000;
pub(crate) const TICKS_PER_MINUTE: i64 = 600_000_000;
pub(crate) const TICKS_PER_HOUR: i64 = 36_000_000_000;
pub(crate) const TICKS_PER_DAY: i64 = 864_000_000_000;

/// Minimum `DateTime` ticks (`0001-01-01T00:00:00.0000000`).
pub const MIN_DATETIME_TICKS: i64 = 0;
/// Maximum `DateTime` ticks (`9999-12-31T23:59:59.9999999`).
pub const MAX_DATETIME_TICKS: i64 = 3_155_378_975_999_999_999;
pub(crate) const DAYS_TO_1970: i64 = 719_162;
/// `DateTime.UnixEpoch` ticks (`1970-01-01T00:00:00.0000000Z`).
pub const UNIX_EPOCH_TICKS: i64 = DAYS_TO_1970 * TICKS_PER_DAY;

/// Returns `true` if `year` is a leap year in the proleptic Gregorian calendar.
pub(crate) const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

/// Returns the number of days in `(year, month)` (`month` in `1..=12`).
pub(crate) const fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's exact `days_from_civil`: returns days relative to `1970-01-01` (`0`).
pub(crate) const fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = (year as i64) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let m = month as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as i64) - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's exact `civil_from_days`: converts days since `1970-01-01` to `(year, month, day)`.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub(crate) const fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as i32, m as u32, d as u32)
}

/// Converts civil date-time components into `.NET` `DateTime` ticks (since `0001-01-01`),
/// validating all component bounds.
pub(crate) fn date_time_to_ticks(
    year: i32,
    month: i32,
    day: i32,
    hour: i32,
    minute: i32,
    second: i32,
    millisecond: i32,
) -> Option<i64> {
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let m = u32::try_from(month).ok()?;
    let max_d = i32::try_from(days_in_month(year, m)).ok()?;
    if !(1..=max_d).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
        || !(0..=999).contains(&millisecond)
    {
        return None;
    }
    let d = u32::try_from(day).ok()?;
    let days_since_0001 = days_from_civil(year, m, d) + DAYS_TO_1970;
    let ticks = days_since_0001 * TICKS_PER_DAY
        + i64::from(hour) * TICKS_PER_HOUR
        + i64::from(minute) * TICKS_PER_MINUTE
        + i64::from(second) * TICKS_PER_SECOND
        + i64::from(millisecond) * TICKS_PER_MILLISECOND;
    if (MIN_DATETIME_TICKS..=MAX_DATETIME_TICKS).contains(&ticks) {
        Some(ticks)
    } else {
        None
    }
}

/// Decomposes `.NET` `DateTime` ticks into `(year, month, day, hour, minute, second, subsec_ticks)`.
pub(crate) const fn decompose_datetime_ticks(ticks: i64) -> (i32, u32, u32, u32, u32, u32, u32) {
    let days_since_0001 = ticks / TICKS_PER_DAY;
    let time_ticks = ticks % TICKS_PER_DAY;
    let (year, month, day) = civil_from_days(days_since_0001 - DAYS_TO_1970);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let hour = (time_ticks / TICKS_PER_HOUR) as u32;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let minute = ((time_ticks / TICKS_PER_MINUTE) % 60) as u32;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let second = ((time_ticks / TICKS_PER_SECOND) % 60) as u32;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let subsec = (time_ticks % TICKS_PER_SECOND) as u32;
    (year, month, day, hour, minute, second, subsec)
}

/// Formats a `System.TimeSpan` in `.NET 10` constant (`"c"`) format: `[-][d.]hh:mm:ss[.fffffff]`.
pub fn format_timespan(ticks: i64) -> String {
    let negative = ticks < 0;
    let abs_ticks: u64 = ticks.unsigned_abs();
    let ticks_per_day = TICKS_PER_DAY.cast_unsigned();
    let ticks_per_hour = TICKS_PER_HOUR.cast_unsigned();
    let ticks_per_minute = TICKS_PER_MINUTE.cast_unsigned();
    let ticks_per_second = TICKS_PER_SECOND.cast_unsigned();

    let days = abs_ticks / ticks_per_day;
    let hours = (abs_ticks / ticks_per_hour) % 24;
    let minutes = (abs_ticks / ticks_per_minute) % 60;
    let seconds = (abs_ticks / ticks_per_second) % 60;
    let frac = abs_ticks % ticks_per_second;

    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if days > 0 {
        let _ = write!(out, "{days}.");
    }
    let _ = write!(out, "{hours:02}:{minutes:02}:{seconds:02}");
    if frac != 0 {
        let _ = write!(out, ".{frac:07}");
    }
    out
}

/// Formats a `System.DateTime` using invariant-culture standard or custom format strings.
pub fn format_datetime(ticks: i64, kind: u8, format: Option<&str>) -> String {
    let (year, month, day, hour, minute, second, subsec) = decompose_datetime_ticks(ticks);
    let spec = format.unwrap_or("G");
    match spec {
        "" | "G" => format!("{month:02}/{day:02}/{year:04} {hour:02}:{minute:02}:{second:02}"),
        "O" | "o" => {
            let suffix = match kind {
                1 => "Z",
                _ => "",
            };
            format!(
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{subsec:07}{suffix}"
            )
        }
        "s" => format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"),
        "u" => format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}Z"),
        "d" => format!("{month:02}/{day:02}/{year:04}"),
        "T" => format!("{hour:02}:{minute:02}:{second:02}"),
        custom => format_datetime_custom(custom, year, month, day, hour, minute, second, subsec),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn format_datetime_custom(
    fmt: &str,
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    subsec: u32,
) -> String {
    let chars: Vec<char> = fmt.chars().collect();
    let mut out = String::with_capacity(fmt.len() + 8);
    let mut i = 0usize;
    let subsec_str = format!("{subsec:07}");

    while i < chars.len() {
        let c = chars[i];
        if c == '\'' || c == '"' {
            let quote = c;
            i += 1;
            while i < chars.len() && chars[i] != quote {
                out.push(chars[i]);
                i += 1;
            }
            if i < chars.len() {
                i += 1;
            }
            continue;
        }
        if c == '\\' && i + 1 < chars.len() {
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        let mut run = 1usize;
        while i + run < chars.len() && chars[i + run] == c {
            run += 1;
        }
        match (c, run) {
            ('y', 4..) => {
                let _ = write!(out, "{year:04}");
            }
            ('y', 2) => {
                let _ = write!(out, "{:02}", year % 100);
            }
            ('y', 1) => {
                let _ = write!(out, "{}", year % 100);
            }
            ('M', 2) => {
                let _ = write!(out, "{month:02}");
            }
            ('M', 1) => {
                let _ = write!(out, "{month}");
            }
            ('d', 2) => {
                let _ = write!(out, "{day:02}");
            }
            ('d', 1) => {
                let _ = write!(out, "{day}");
            }
            ('H', 2) => {
                let _ = write!(out, "{hour:02}");
            }
            ('H', 1) => {
                let _ = write!(out, "{hour}");
            }
            ('m', 2) => {
                let _ = write!(out, "{minute:02}");
            }
            ('m', 1) => {
                let _ = write!(out, "{minute}");
            }
            ('s', 2) => {
                let _ = write!(out, "{second:02}");
            }
            ('s', 1) => {
                let _ = write!(out, "{second}");
            }
            ('f', n @ 1..=7) => out.push_str(&subsec_str[..n]),
            ('F', n @ 1..=7) => {
                let trimmed = subsec_str[..n].trim_end_matches('0');
                out.push_str(trimmed);
            }
            _ => {
                for _ in 0..run {
                    out.push(c);
                }
            }
        }
        i += run;
    }
    out
}

/// Parses an ISO-8601 date/time string (`YYYY-MM-DD`, `YYYY-MM-DDTHH:MM:SS[.fffffff][Z]`,
/// `YYYY-MM-DD HH:MM:SS`).
pub(crate) fn parse_datetime_iso8601(input: &str) -> Option<(i64, u8)> {
    let s = input.trim();
    if s.len() < 10 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year: i32 = s[0..4].parse().ok()?;
    let month: i32 = s[5..7].parse().ok()?;
    let day: i32 = s[8..10].parse().ok()?;

    if s.len() == 10 {
        let ticks = date_time_to_ticks(year, month, day, 0, 0, 0, 0)?;
        return Some((ticks, 0));
    }

    let sep = bytes[10];
    if sep != b'T' && sep != b't' && sep != b' ' {
        return None;
    }
    let rest = &s[11..];
    if rest.len() < 8 {
        return None;
    }
    let rb = rest.as_bytes();
    if rb[2] != b':' || rb[5] != b':' {
        return None;
    }
    let hour: i32 = rest[0..2].parse().ok()?;
    let minute: i32 = rest[3..5].parse().ok()?;
    let second: i32 = rest[6..8].parse().ok()?;

    let mut tail = &rest[8..];
    let mut frac_ticks: i64 = 0;
    if let Some(after_dot) = tail.strip_prefix('.') {
        let digit_count = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digit_count == 0 {
            return None;
        }
        let frac_str = &after_dot[..digit_count];
        let mut scaled = 0i64;
        for i in 0..7 {
            let d = frac_str
                .as_bytes()
                .get(i)
                .map_or(0, |b| i64::from(b - b'0'));
            scaled = scaled * 10 + d;
        }
        frac_ticks = scaled;
        tail = &after_dot[digit_count..];
    }

    let mut kind = 0u8;
    let mut offset_ticks: i64 = 0;
    if tail == "Z" || tail == "z" {
        kind = 1; // DateTimeKind.Utc
    } else if !tail.is_empty() {
        let sign = match tail.as_bytes()[0] {
            b'+' => 1i64,
            b'-' => -1i64,
            _ => return None,
        };
        let tz = &tail[1..];
        if tz.len() != 5 || tz.as_bytes()[2] != b':' {
            return None;
        }
        let oh: i64 = tz[0..2].parse().ok()?;
        let om: i64 = tz[3..5].parse().ok()?;
        if !(0..=14).contains(&oh) || !(0..=59).contains(&om) {
            return None;
        }
        offset_ticks = sign * (oh * TICKS_PER_HOUR + om * TICKS_PER_MINUTE);
        kind = 1;
    }

    let base_ticks = date_time_to_ticks(year, month, day, hour, minute, second, 0)?;
    let total = base_ticks
        .checked_add(frac_ticks)?
        .checked_sub(offset_ticks)?;
    if (MIN_DATETIME_TICKS..=MAX_DATETIME_TICKS).contains(&total) {
        Some((total, kind))
    } else {
        None
    }
}

pub(crate) fn interval_from_double(
    value: f64,
    scale_ticks: f64,
) -> core::result::Result<i64, BuiltInExceptionKind> {
    if value.is_nan() {
        return Err(BuiltInExceptionKind::ArgumentException);
    }
    if value.is_infinite() {
        return Err(BuiltInExceptionKind::OverflowException);
    }
    let raw = value * scale_ticks;
    // Match .NET millisecond/tick rounding and overflow check.
    let rounded = if raw >= 0.0 {
        (raw + 0.5).floor()
    } else {
        (raw - 0.5).ceil()
    };
    #[allow(clippy::cast_precision_loss)]
    if rounded > (i64::MAX as f64) || rounded < (i64::MIN as f64) {
        return Err(BuiltInExceptionKind::OverflowException);
    }
    #[allow(clippy::cast_possible_truncation)]
    Ok(rounded as i64)
}

// --- TimeSpan dispatch ---

pub(crate) fn read_timespan_ticks(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<i64> {
    let raw = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match raw {
        CoreValue::Null => Ok(0),
        CoreValue::ObjectRef(r) => ctx.heap.get_timespan(r),
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.TimeSpan value, found {other}"),
        )),
    }
}

fn construct_timespan_ticks(
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<core::result::Result<i64, CoreLibOutcome>> {
    let checked_hms =
        |days: i64, h: i64, m: i64, s: i64, ms: i64| -> core::result::Result<i64, CoreLibOutcome> {
            let total_ms = days
                .checked_mul(86_400_000)
                .and_then(|v| v.checked_add(h.checked_mul(3_600_000)?))
                .and_then(|v| v.checked_add(m.checked_mul(60_000)?))
                .and_then(|v| v.checked_add(s.checked_mul(1_000)?))
                .and_then(|v| v.checked_add(ms))
                .and_then(|v| v.checked_mul(TICKS_PER_MILLISECOND));
            total_ms.ok_or_else(|| {
                CoreLibOutcome::throw(BuiltInExceptionKind::ArgumentOutOfRangeException)
            })
        };
    match sig.params.as_slice() {
        [ElementType::I8] => {
            let ticks = require_arg(args, 0)?.expect_i64("TimeSpan..ctor(long)")?;
            Ok(Ok(ticks))
        }
        [ElementType::I4, ElementType::I4, ElementType::I4] => {
            let h = i64::from(require_arg(args, 0)?.expect_i32("TimeSpan..ctor(h,m,s)")?);
            let m = i64::from(require_arg(args, 1)?.expect_i32("TimeSpan..ctor(h,m,s)")?);
            let s = i64::from(require_arg(args, 2)?.expect_i32("TimeSpan..ctor(h,m,s)")?);
            Ok(checked_hms(0, h, m, s, 0))
        }
        [
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
        ] => {
            let d = i64::from(require_arg(args, 0)?.expect_i32("TimeSpan..ctor(d,h,m,s)")?);
            let h = i64::from(require_arg(args, 1)?.expect_i32("TimeSpan..ctor(d,h,m,s)")?);
            let m = i64::from(require_arg(args, 2)?.expect_i32("TimeSpan..ctor(d,h,m,s)")?);
            let s = i64::from(require_arg(args, 3)?.expect_i32("TimeSpan..ctor(d,h,m,s)")?);
            Ok(checked_hms(d, h, m, s, 0))
        }
        [
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
        ] => {
            let d = i64::from(require_arg(args, 0)?.expect_i32("TimeSpan..ctor(d,h,m,s,ms)")?);
            let h = i64::from(require_arg(args, 1)?.expect_i32("TimeSpan..ctor(d,h,m,s,ms)")?);
            let m = i64::from(require_arg(args, 2)?.expect_i32("TimeSpan..ctor(d,h,m,s,ms)")?);
            let s = i64::from(require_arg(args, 3)?.expect_i32("TimeSpan..ctor(d,h,m,s,ms)")?);
            let ms = i64::from(require_arg(args, 4)?.expect_i32("TimeSpan..ctor(d,h,m,s,ms)")?);
            Ok(checked_hms(d, h, m, s, ms))
        }
        _ => Ok(Err(CoreLibOutcome::NotHandled)),
    }
}

pub(crate) fn dispatch_timespan_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match construct_timespan_ticks(sig, args)? {
        Ok(ticks) => {
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(ticks)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        Err(outcome) => Ok(outcome),
    }
}

#[allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss
)]
pub(crate) fn dispatch_timespan_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);
    if method_name == ".ctor" {
        return match construct_timespan_ticks(sig, args)? {
            Ok(ticks) => {
                ctx.maybe_gc(&roots)?;
                let r = ctx.heap.alloc_timespan(ticks)?;
                match receiver {
                    CoreValue::ByRef(target) => {
                        ctx.store_byref(target, CoreValue::ObjectRef(r))?;
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    CoreValue::ObjectRef(obj) => {
                        if let forge_gc::HeapObject::TimeSpan { ticks: slot } =
                            ctx.heap.get_mut(obj)?
                        {
                            *slot = ticks;
                        }
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    other => Err(ForgeError::runtime(
                        509,
                        format!("TimeSpan..ctor requires byref/object receiver, found {other}"),
                    )),
                }
            }
            Err(outcome) => Ok(outcome),
        };
    }

    let ticks = read_timespan_ticks(ctx, receiver)?;
    match (method_name, sig.params.as_slice()) {
        ("get_Ticks", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(ticks)))),
        ("get_Days", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            (ticks / TICKS_PER_DAY) as i32,
        )))),
        ("get_Hours", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            ((ticks / TICKS_PER_HOUR) % 24) as i32,
        )))),
        ("get_Minutes", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            ((ticks / TICKS_PER_MINUTE) % 60) as i32,
        )))),
        ("get_Seconds", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            ((ticks / TICKS_PER_SECOND) % 60) as i32,
        )))),
        ("get_Milliseconds", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            ((ticks / TICKS_PER_MILLISECOND) % 1000) as i32,
        )))),
        ("get_TotalMilliseconds", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
            (ticks as f64) / (TICKS_PER_MILLISECOND as f64),
        )))),
        ("get_TotalSeconds", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
            (ticks as f64) / (TICKS_PER_SECOND as f64),
        )))),
        ("get_TotalMinutes", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
            (ticks as f64) / (TICKS_PER_MINUTE as f64),
        )))),
        ("get_TotalHours", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
            (ticks as f64) / (TICKS_PER_HOUR as f64),
        )))),
        ("get_TotalDays", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
            (ticks as f64) / (TICKS_PER_DAY as f64),
        )))),
        ("Add", [_]) => {
            let rhs = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            let Some(sum) = ticks.checked_add(rhs) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(sum)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Subtract", [_]) => {
            let rhs = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            let Some(diff) = ticks.checked_sub(rhs) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(diff)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Negate", []) => {
            let Some(neg) = ticks.checked_neg() else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(neg)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Duration", []) => {
            let Some(abs_t) = ticks.checked_abs() else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(abs_t)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("CompareTo", [ElementType::ValueType(_)]) => {
            let rhs = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            let ord = match ticks.cmp(&rhs) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
        }
        ("Equals", [ElementType::ValueType(_)]) => {
            let rhs = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                ticks == rhs,
            )))))
        }
        ("Equals", [ElementType::Object]) => {
            let eq = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => ctx.heap.get_timespan(r).is_ok_and(|t| t == ticks),
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", []) => {
            let hash = (ticks as i32) ^ ((ticks >> 32) as i32);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(hash))))
        }
        ("ToString", []) => {
            let text = format_timespan(ticks);
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
pub(crate) fn dispatch_timespan_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("FromTicks", [ElementType::I8]) => {
            let t = require_arg(args, 0)?.expect_i64("TimeSpan::FromTicks")?;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(t)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromMilliseconds", [ElementType::I8]) => {
            let ms = require_arg(args, 0)?.expect_i64("TimeSpan::FromMilliseconds(long)")?;
            let Some(t) = ms.checked_mul(TICKS_PER_MILLISECOND) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(t)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromMilliseconds", [ElementType::I8, ElementType::I8]) => {
            let ms = require_arg(args, 0)?.expect_i64("TimeSpan::FromMilliseconds(long, long)")?;
            let us = require_arg(args, 1)?.expect_i64("TimeSpan::FromMilliseconds(long, long)")?;
            let Some(t) = ms
                .checked_mul(TICKS_PER_MILLISECOND)
                .and_then(|v| v.checked_add(us.checked_mul(10)?))
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(t)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromSeconds", [ElementType::I8]) => {
            let s = require_arg(args, 0)?.expect_i64("TimeSpan::FromSeconds(long)")?;
            let Some(t) = s.checked_mul(TICKS_PER_SECOND) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(t)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromMinutes", [ElementType::I8]) => {
            let m = require_arg(args, 0)?.expect_i64("TimeSpan::FromMinutes(long)")?;
            let Some(t) = m.checked_mul(TICKS_PER_MINUTE) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(t)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromHours", [ElementType::I4]) => {
            let h = i64::from(require_arg(args, 0)?.expect_i32("TimeSpan::FromHours(int)")?);
            let Some(t) = h.checked_mul(TICKS_PER_HOUR) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(t)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromDays", [ElementType::I4]) => {
            let d = i64::from(require_arg(args, 0)?.expect_i32("TimeSpan::FromDays(int)")?);
            let Some(t) = d.checked_mul(TICKS_PER_DAY) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(t)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromMilliseconds", [ElementType::R8]) => {
            let v = require_arg(args, 0)?.expect_f64("TimeSpan::FromMilliseconds")?;
            match interval_from_double(v, TICKS_PER_MILLISECOND as f64) {
                Ok(t) => {
                    ctx.maybe_gc(&roots)?;
                    let r = ctx.heap.alloc_timespan(t)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                Err(k) => Ok(CoreLibOutcome::throw(k)),
            }
        }
        ("FromSeconds", [ElementType::R8]) => {
            let v = require_arg(args, 0)?.expect_f64("TimeSpan::FromSeconds")?;
            match interval_from_double(v, TICKS_PER_SECOND as f64) {
                Ok(t) => {
                    ctx.maybe_gc(&roots)?;
                    let r = ctx.heap.alloc_timespan(t)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                Err(k) => Ok(CoreLibOutcome::throw(k)),
            }
        }
        ("FromMinutes", [ElementType::R8]) => {
            let v = require_arg(args, 0)?.expect_f64("TimeSpan::FromMinutes")?;
            match interval_from_double(v, TICKS_PER_MINUTE as f64) {
                Ok(t) => {
                    ctx.maybe_gc(&roots)?;
                    let r = ctx.heap.alloc_timespan(t)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                Err(k) => Ok(CoreLibOutcome::throw(k)),
            }
        }
        ("FromHours", [ElementType::R8]) => {
            let v = require_arg(args, 0)?.expect_f64("TimeSpan::FromHours")?;
            match interval_from_double(v, TICKS_PER_HOUR as f64) {
                Ok(t) => {
                    ctx.maybe_gc(&roots)?;
                    let r = ctx.heap.alloc_timespan(t)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                Err(k) => Ok(CoreLibOutcome::throw(k)),
            }
        }
        ("FromDays", [ElementType::R8]) => {
            let v = require_arg(args, 0)?.expect_f64("TimeSpan::FromDays")?;
            match interval_from_double(v, TICKS_PER_DAY as f64) {
                Ok(t) => {
                    ctx.maybe_gc(&roots)?;
                    let r = ctx.heap.alloc_timespan(t)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                Err(k) => Ok(CoreLibOutcome::throw(k)),
            }
        }
        ("op_Addition", [_, _]) => {
            let a = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            let b = read_timespan_ticks(ctx, require_arg(args, 1)?)?;
            let Some(sum) = a.checked_add(b) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(sum)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("op_Subtraction", [_, _]) => {
            let a = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            let b = read_timespan_ticks(ctx, require_arg(args, 1)?)?;
            let Some(diff) = a.checked_sub(b) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(diff)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("op_UnaryNegation", [_]) => {
            let a = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            let Some(neg) = a.checked_neg() else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(neg)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("op_UnaryPlus", [_]) => {
            let a = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(a)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        (
            "op_Equality"
            | "op_Inequality"
            | "op_LessThan"
            | "op_LessThanOrEqual"
            | "op_GreaterThan"
            | "op_GreaterThanOrEqual"
            | "Equals",
            [_, _],
        ) => {
            let a = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            let b = read_timespan_ticks(ctx, require_arg(args, 1)?)?;
            let res = match method_name {
                "op_Equality" | "Equals" => a == b,
                "op_Inequality" => a != b,
                "op_LessThan" => a < b,
                "op_LessThanOrEqual" => a <= b,
                "op_GreaterThan" => a > b,
                "op_GreaterThanOrEqual" => a >= b,
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                res,
            )))))
        }
        ("Compare", [_, _]) => {
            let a = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            let b = read_timespan_ticks(ctx, require_arg(args, 1)?)?;
            let ord = match a.cmp(&b) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// --- DateTime dispatch ---

pub(crate) fn read_datetime(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<(i64, u8)> {
    let raw = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match raw {
        CoreValue::Null => Ok((0, 0)),
        CoreValue::ObjectRef(r) => ctx.heap.get_datetime(r),
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.DateTime value, found {other}"),
        )),
    }
}

pub(crate) fn validate_kind(raw: i32) -> Option<u8> {
    match raw {
        0..=2 => u8::try_from(raw).ok(),
        _ => None,
    }
}

#[allow(clippy::too_many_lines, clippy::many_single_char_names)]
fn construct_datetime(
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<core::result::Result<(i64, u8), CoreLibOutcome>> {
    match sig.params.as_slice() {
        [ElementType::I8] => {
            let ticks = require_arg(args, 0)?.expect_i64("DateTime..ctor(long)")?;
            if (MIN_DATETIME_TICKS..=MAX_DATETIME_TICKS).contains(&ticks) {
                Ok(Ok((ticks, 0)))
            } else {
                Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                )))
            }
        }
        [ElementType::I8, ElementType::ValueType(_)] => {
            let ticks = require_arg(args, 0)?.expect_i64("DateTime..ctor(long, DateTimeKind)")?;
            let kind_raw =
                require_arg(args, 1)?.expect_i32("DateTime..ctor(long, DateTimeKind)")?;
            let Some(kind) = validate_kind(kind_raw) else {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                )));
            };
            if (MIN_DATETIME_TICKS..=MAX_DATETIME_TICKS).contains(&ticks) {
                Ok(Ok((ticks, kind)))
            } else {
                Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                )))
            }
        }
        [ElementType::I4, ElementType::I4, ElementType::I4] => {
            let y = require_arg(args, 0)?.expect_i32("DateTime..ctor(y,m,d)")?;
            let m = require_arg(args, 1)?.expect_i32("DateTime..ctor(y,m,d)")?;
            let d = require_arg(args, 2)?.expect_i32("DateTime..ctor(y,m,d)")?;
            match date_time_to_ticks(y, m, d, 0, 0, 0, 0) {
                Some(t) => Ok(Ok((t, 0))),
                None => Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ))),
            }
        }
        [
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
        ] => {
            let y = require_arg(args, 0)?.expect_i32("DateTime..ctor(y,m,d,h,min,s)")?;
            let m = require_arg(args, 1)?.expect_i32("DateTime..ctor(y,m,d,h,min,s)")?;
            let d = require_arg(args, 2)?.expect_i32("DateTime..ctor(y,m,d,h,min,s)")?;
            let h = require_arg(args, 3)?.expect_i32("DateTime..ctor(y,m,d,h,min,s)")?;
            let min = require_arg(args, 4)?.expect_i32("DateTime..ctor(y,m,d,h,min,s)")?;
            let s = require_arg(args, 5)?.expect_i32("DateTime..ctor(y,m,d,h,min,s)")?;
            match date_time_to_ticks(y, m, d, h, min, s, 0) {
                Some(t) => Ok(Ok((t, 0))),
                None => Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ))),
            }
        }
        [
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::ValueType(_),
        ] => {
            let y = require_arg(args, 0)?.expect_i32("DateTime..ctor(y,m,d,h,min,s,kind)")?;
            let m = require_arg(args, 1)?.expect_i32("DateTime..ctor(y,m,d,h,min,s,kind)")?;
            let d = require_arg(args, 2)?.expect_i32("DateTime..ctor(y,m,d,h,min,s,kind)")?;
            let h = require_arg(args, 3)?.expect_i32("DateTime..ctor(y,m,d,h,min,s,kind)")?;
            let min = require_arg(args, 4)?.expect_i32("DateTime..ctor(y,m,d,h,min,s,kind)")?;
            let s = require_arg(args, 5)?.expect_i32("DateTime..ctor(y,m,d,h,min,s,kind)")?;
            let kind_raw =
                require_arg(args, 6)?.expect_i32("DateTime..ctor(y,m,d,h,min,s,kind)")?;
            let Some(kind) = validate_kind(kind_raw) else {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                )));
            };
            match date_time_to_ticks(y, m, d, h, min, s, 0) {
                Some(t) => Ok(Ok((t, kind))),
                None => Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ))),
            }
        }
        [
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
        ] => {
            let y = require_arg(args, 0)?.expect_i32("DateTime..ctor(7)")?;
            let m = require_arg(args, 1)?.expect_i32("DateTime..ctor(7)")?;
            let d = require_arg(args, 2)?.expect_i32("DateTime..ctor(7)")?;
            let h = require_arg(args, 3)?.expect_i32("DateTime..ctor(7)")?;
            let min = require_arg(args, 4)?.expect_i32("DateTime..ctor(7)")?;
            let s = require_arg(args, 5)?.expect_i32("DateTime..ctor(7)")?;
            let ms = require_arg(args, 6)?.expect_i32("DateTime..ctor(7)")?;
            match date_time_to_ticks(y, m, d, h, min, s, ms) {
                Some(t) => Ok(Ok((t, 0))),
                None => Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ))),
            }
        }
        [
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::ValueType(_),
        ] => {
            let y = require_arg(args, 0)?.expect_i32("DateTime..ctor(8)")?;
            let m = require_arg(args, 1)?.expect_i32("DateTime..ctor(8)")?;
            let d = require_arg(args, 2)?.expect_i32("DateTime..ctor(8)")?;
            let h = require_arg(args, 3)?.expect_i32("DateTime..ctor(8)")?;
            let min = require_arg(args, 4)?.expect_i32("DateTime..ctor(8)")?;
            let s = require_arg(args, 5)?.expect_i32("DateTime..ctor(8)")?;
            let ms = require_arg(args, 6)?.expect_i32("DateTime..ctor(8)")?;
            let kind_raw = require_arg(args, 7)?.expect_i32("DateTime..ctor(8)")?;
            let Some(kind) = validate_kind(kind_raw) else {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                )));
            };
            match date_time_to_ticks(y, m, d, h, min, s, ms) {
                Some(t) => Ok(Ok((t, kind))),
                None => Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ))),
            }
        }
        _ => Ok(Err(CoreLibOutcome::NotHandled)),
    }
}

pub(crate) fn dispatch_datetime_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match construct_datetime(sig, args)? {
        Ok((ticks, kind)) => {
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(ticks, kind)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        Err(outcome) => Ok(outcome),
    }
}

fn add_ticks_checked(ticks: i64, delta: i64) -> Option<i64> {
    let next = ticks.checked_add(delta)?;
    if (MIN_DATETIME_TICKS..=MAX_DATETIME_TICKS).contains(&next) {
        Some(next)
    } else {
        None
    }
}

fn add_months_checked(ticks: i64, months: i32) -> Option<i64> {
    if !(-120_000..=120_000).contains(&months) {
        return None;
    }
    let (year, month, day, _, _, _, _) = decompose_datetime_ticks(ticks);
    let time_of_day = ticks % TICKS_PER_DAY;
    let total_months = (year - 1) * 12 + (i32::try_from(month).ok()? - 1) + months;
    if total_months < 0 {
        return None;
    }
    let new_year = total_months / 12 + 1;
    let new_month = u32::try_from(total_months % 12 + 1).ok()?;
    if !(1..=9999).contains(&new_year) {
        return None;
    }
    let max_day = days_in_month(new_year, new_month);
    let clamped_day = day.min(max_day);
    let days_since_0001 = days_from_civil(new_year, new_month, clamped_day) + DAYS_TO_1970;
    let new_ticks = days_since_0001
        .checked_mul(TICKS_PER_DAY)?
        .checked_add(time_of_day)?;
    if (MIN_DATETIME_TICKS..=MAX_DATETIME_TICKS).contains(&new_ticks) {
        Some(new_ticks)
    } else {
        None
    }
}

#[allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss
)]
pub(crate) fn dispatch_datetime_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);
    if method_name == ".ctor" {
        return match construct_datetime(sig, args)? {
            Ok((ticks, kind)) => {
                ctx.maybe_gc(&roots)?;
                let r = ctx.heap.alloc_datetime(ticks, kind)?;
                match receiver {
                    CoreValue::ByRef(target) => {
                        ctx.store_byref(target, CoreValue::ObjectRef(r))?;
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    CoreValue::ObjectRef(obj) => {
                        if let forge_gc::HeapObject::DateTime {
                            ticks: t_slot,
                            kind: k_slot,
                        } = ctx.heap.get_mut(obj)?
                        {
                            *t_slot = ticks;
                            *k_slot = kind;
                        }
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    other => Err(ForgeError::runtime(
                        509,
                        format!("DateTime..ctor requires byref/object receiver, found {other}"),
                    )),
                }
            }
            Err(outcome) => Ok(outcome),
        };
    }

    let (ticks, kind) = read_datetime(ctx, receiver)?;
    let (year, month, day, hour, minute, second, subsec) = decompose_datetime_ticks(ticks);

    match (method_name, sig.params.as_slice()) {
        ("get_Ticks", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(ticks)))),
        ("get_Kind", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            kind,
        ))))),
        ("get_Year", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(year)))),
        ("get_Month", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            month.cast_signed(),
        )))),
        ("get_Day", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            day.cast_signed(),
        )))),
        ("get_Hour", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            hour.cast_signed(),
        )))),
        ("get_Minute", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            minute.cast_signed(),
        )))),
        ("get_Second", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            second.cast_signed(),
        )))),
        ("get_Millisecond", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            (subsec / 10_000).cast_signed(),
        )))),
        ("get_DayOfWeek", []) => {
            let days_since_0001 = ticks / TICKS_PER_DAY;
            // 0001-01-01 was Monday (1); Sunday = 0 .. Saturday = 6.
            let dow = ((days_since_0001 + 1) % 7) as i32;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(dow))))
        }
        ("get_DayOfYear", []) => {
            let days_since_0001 = ticks / TICKS_PER_DAY;
            let jan1_days = days_from_civil(year, 1, 1) + DAYS_TO_1970;
            let doy = (days_since_0001 - jan1_days + 1) as i32;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(doy))))
        }
        ("get_Date", []) => {
            let date_ticks = ticks - (ticks % TICKS_PER_DAY);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(date_ticks, kind)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_TimeOfDay", []) => {
            let tod = ticks % TICKS_PER_DAY;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(tod)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Add", [ElementType::ValueType(_)]) => {
            let delta = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            let Some(next) = add_ticks_checked(ticks, delta) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(next, kind)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("AddTicks", [ElementType::I8]) => {
            let delta = require_arg(args, 0)?.expect_i64("DateTime::AddTicks")?;
            let Some(next) = add_ticks_checked(ticks, delta) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(next, kind)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        (
            "AddMilliseconds" | "AddSeconds" | "AddMinutes" | "AddHours" | "AddDays",
            [ElementType::R8],
        ) => {
            let v = require_arg(args, 0)?.expect_f64("DateTime::Add*(double)")?;
            let scale = match method_name {
                "AddMilliseconds" => TICKS_PER_MILLISECOND as f64,
                "AddSeconds" => TICKS_PER_SECOND as f64,
                "AddMinutes" => TICKS_PER_MINUTE as f64,
                "AddHours" => TICKS_PER_HOUR as f64,
                _ => TICKS_PER_DAY as f64,
            };
            let Ok(delta) = interval_from_double(v, scale) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(next) = add_ticks_checked(ticks, delta) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(next, kind)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("AddMonths", [ElementType::I4]) => {
            let months = require_arg(args, 0)?.expect_i32("DateTime::AddMonths")?;
            let Some(next) = add_months_checked(ticks, months) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(next, kind)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("AddYears", [ElementType::I4]) => {
            let years = require_arg(args, 0)?.expect_i32("DateTime::AddYears")?;
            let Some(months) = years.checked_mul(12) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(next) = add_months_checked(ticks, months) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(next, kind)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Subtract", [ElementType::ValueType(_)]) => {
            let arg = require_arg(args, 0)?;
            // Distinguish `Subtract(DateTime) -> TimeSpan` vs `Subtract(TimeSpan) -> DateTime`
            // by checking the heap object kind of `arg`.
            if let CoreValue::ObjectRef(r) = arg
                && ctx.heap.get_datetime(r).is_ok()
            {
                let (other_ticks, _) = ctx.heap.get_datetime(r)?;
                ctx.maybe_gc(&roots)?;
                let ts = ctx.heap.alloc_timespan(ticks - other_ticks)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ts))));
            }
            let delta = read_timespan_ticks(ctx, arg)?;
            let Some(next) = add_ticks_checked(ticks, delta.wrapping_neg()) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let dt = ctx.heap.alloc_datetime(next, kind)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(dt))))
        }
        ("CompareTo", [ElementType::ValueType(_)]) => {
            let (other_ticks, _) = read_datetime(ctx, require_arg(args, 0)?)?;
            let ord = match ticks.cmp(&other_ticks) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
        }
        ("Equals", [ElementType::ValueType(_)]) => {
            let (other_ticks, _) = read_datetime(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                ticks == other_ticks,
            )))))
        }
        ("Equals", [ElementType::Object]) => {
            let eq = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => ctx
                    .heap
                    .get_datetime(r)
                    .is_ok_and(|(other_ticks, _)| other_ticks == ticks),
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", []) => {
            let hash = (ticks as i32) ^ ((ticks >> 32) as i32);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(hash))))
        }
        ("ToString", [ElementType::String] | [ElementType::String, _]) => {
            let fmt = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => Some(ctx.heap.get_string(r)?.to_owned()),
                _ => None,
            };
            let text = format_datetime(ticks, kind, fmt.as_deref());
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("ToString", [] | [_]) => {
            let text = format_datetime(ticks, kind, None);
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_datetime_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("get_UtcNow", []) => {
            let dur = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let ticks_since_epoch = i64::try_from(dur.as_nanos() / 100).unwrap_or(0);
            let ticks = UNIX_EPOCH_TICKS
                .saturating_add(ticks_since_epoch)
                .min(MAX_DATETIME_TICKS);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(ticks, 1)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("IsLeapYear", [ElementType::I4]) => {
            let y = require_arg(args, 0)?.expect_i32("DateTime::IsLeapYear")?;
            if !(1..=9999).contains(&y) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                is_leap_year(y),
            )))))
        }
        ("DaysInMonth", [ElementType::I4, ElementType::I4]) => {
            let y = require_arg(args, 0)?.expect_i32("DateTime::DaysInMonth")?;
            let m = require_arg(args, 1)?.expect_i32("DateTime::DaysInMonth")?;
            if !(1..=9999).contains(&y) || !(1..=12).contains(&m) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let dim = days_in_month(y, m.cast_unsigned());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                dim.cast_signed(),
            ))))
        }
        ("SpecifyKind", [ElementType::ValueType(_), ElementType::ValueType(_)]) => {
            let (ticks, _) = read_datetime(ctx, require_arg(args, 0)?)?;
            let kind_raw = require_arg(args, 1)?.expect_i32("DateTime::SpecifyKind")?;
            let Some(kind) = validate_kind(kind_raw) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(ticks, kind)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("op_Addition", [_, _]) => {
            let (ticks, kind) = read_datetime(ctx, require_arg(args, 0)?)?;
            let delta = read_timespan_ticks(ctx, require_arg(args, 1)?)?;
            let Some(next) = add_ticks_checked(ticks, delta) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(next, kind)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("op_Subtraction", [_, _]) => {
            let (ticks, kind) = read_datetime(ctx, require_arg(args, 0)?)?;
            let rhs = require_arg(args, 1)?;
            if let CoreValue::ObjectRef(r) = rhs
                && ctx.heap.get_datetime(r).is_ok()
            {
                let (other_ticks, _) = ctx.heap.get_datetime(r)?;
                ctx.maybe_gc(&roots)?;
                let ts = ctx.heap.alloc_timespan(ticks - other_ticks)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ts))));
            }
            let delta = read_timespan_ticks(ctx, rhs)?;
            let Some(next) = add_ticks_checked(ticks, delta.wrapping_neg()) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let dt = ctx.heap.alloc_datetime(next, kind)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(dt))))
        }
        (
            "op_Equality"
            | "op_Inequality"
            | "op_LessThan"
            | "op_LessThanOrEqual"
            | "op_GreaterThan"
            | "op_GreaterThanOrEqual"
            | "Equals",
            [_, _],
        ) => {
            let (a, _) = read_datetime(ctx, require_arg(args, 0)?)?;
            let (b, _) = read_datetime(ctx, require_arg(args, 1)?)?;
            let res = match method_name {
                "op_Equality" | "Equals" => a == b,
                "op_Inequality" => a != b,
                "op_LessThan" => a < b,
                "op_LessThanOrEqual" => a <= b,
                "op_GreaterThan" => a > b,
                "op_GreaterThanOrEqual" => a >= b,
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                res,
            )))))
        }
        ("Compare", [_, _]) => {
            let (a, _) = read_datetime(ctx, require_arg(args, 0)?)?;
            let (b, _) = read_datetime(ctx, require_arg(args, 1)?)?;
            let ord = match a.cmp(&b) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
        }
        (
            "Parse",
            [ElementType::String] | [ElementType::String, _] | [ElementType::String, _, _],
        ) => {
            let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let text = ctx.heap.get_string(s_ref)?.to_owned();
            let Some((ticks, kind)) = parse_datetime_iso8601(&text) else {
                return Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(ticks, kind)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("TryParse", [ElementType::String, ElementType::ByRef(_)]) => {
            let out_target = require_arg(args, 1)?.expect_byref("DateTime::TryParse out")?;
            let parsed = match require_arg(args, 0)? {
                CoreValue::ObjectRef(s_ref) => {
                    let text = ctx.heap.get_string(s_ref)?.to_owned();
                    parse_datetime_iso8601(&text)
                }
                _ => None,
            };
            ctx.maybe_gc(&roots)?;
            if let Some((ticks, kind)) = parsed {
                let r = ctx.heap.alloc_datetime(ticks, kind)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let r = ctx.heap.alloc_datetime(0, 0)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
