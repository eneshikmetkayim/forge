//! `System.DateOnly`, `System.TimeOnly`, and `System.DateTimeOffset` clean-room `.NET 10`
//! calendar/time implementations sharing `datetime.rs`'s exact Howard Hinnant proleptic
//! Gregorian arithmetic and invariant-culture ISO-8601 parsing/formatting.

use core::cmp::Ordering;
use core::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_metadata::{ElementType, MethodSig};

use crate::datetime::{
    DAYS_TO_1970, MAX_DATETIME_TICKS, MIN_DATETIME_TICKS, TICKS_PER_DAY, TICKS_PER_HOUR,
    TICKS_PER_MILLISECOND, TICKS_PER_MINUTE, TICKS_PER_SECOND, UNIX_EPOCH_TICKS, civil_from_days,
    date_time_to_ticks, days_from_civil, days_in_month, decompose_datetime_ticks,
    format_datetime_custom, interval_from_double, read_datetime, read_timespan_ticks,
    validate_kind,
};
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Minimum `DateOnly` day number (`0001-01-01`).
pub const MIN_DATEONLY_DAY_NUMBER: i32 = 0;
/// Maximum `DateOnly` day number (`9999-12-31`).
pub const MAX_DATEONLY_DAY_NUMBER: i32 = 3_652_058;

/// Minimum `TimeOnly` ticks (`00:00:00.0000000`).
pub const MIN_TIMEONLY_TICKS: i64 = 0;
/// Maximum `TimeOnly` ticks (`23:59:59.9999999`).
pub const MAX_TIMEONLY_TICKS: i64 = TICKS_PER_DAY - 1;

const UNIX_EPOCH_SECONDS: i64 = 62_135_596_800;
const UNIX_EPOCH_MILLISECONDS: i64 = 62_135_596_800_000;
const MIN_UNIX_SECONDS: i64 = -UNIX_EPOCH_SECONDS;
const MAX_UNIX_SECONDS: i64 = (MAX_DATETIME_TICKS / TICKS_PER_SECOND) - UNIX_EPOCH_SECONDS;
const MIN_UNIX_MILLISECONDS: i64 = -UNIX_EPOCH_MILLISECONDS;
const MAX_UNIX_MILLISECONDS: i64 =
    (MAX_DATETIME_TICKS / TICKS_PER_MILLISECOND) - UNIX_EPOCH_MILLISECONDS;
const MAX_OFFSET_MINUTES: i64 = 14 * 60;

// --- Shared pure calendar/time helpers ---

/// Converts `(year, month, day)` into a validated `DateOnly` day number (`0..=3_652_058`).
pub fn date_to_day_number(year: i32, month: i32, day: i32) -> Option<i32> {
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let m = u32::try_from(month).ok()?;
    let max_d = i32::try_from(days_in_month(year, m)).ok()?;
    if !(1..=max_d).contains(&day) {
        return None;
    }
    let d = u32::try_from(day).ok()?;
    let days = days_from_civil(year, m, d) + DAYS_TO_1970;
    let dn = i32::try_from(days).ok()?;
    if (MIN_DATEONLY_DAY_NUMBER..=MAX_DATEONLY_DAY_NUMBER).contains(&dn) {
        Some(dn)
    } else {
        None
    }
}

/// Decomposes a `DateOnly` day number (`0..=3_652_058`) into `(year, month, day)`.
pub const fn decompose_day_number(day_number: i32) -> (i32, u32, u32) {
    civil_from_days((day_number as i64) - DAYS_TO_1970)
}

/// Adds `months` to a `DateOnly` day number, clamping the day to the target month length.
pub fn dateonly_add_months(day_number: i32, months: i32) -> Option<i32> {
    if !(-120_000..=120_000).contains(&months) {
        return None;
    }
    let (year, month, day) = decompose_day_number(day_number);
    let total_months = (year - 1)
        .checked_mul(12)?
        .checked_add(i32::try_from(month).ok()? - 1)?
        .checked_add(months)?;
    if total_months < 0 {
        return None;
    }
    let new_year = total_months / 12 + 1;
    let new_month = u32::try_from(total_months % 12 + 1).ok()?;
    if !(1..=9999).contains(&new_year) {
        return None;
    }
    let clamped_day = day.min(days_in_month(new_year, new_month));
    date_to_day_number(new_year, new_month.cast_signed(), clamped_day.cast_signed())
}

/// Formats a `System.DateOnly` using invariant-culture standard or custom format strings.
pub fn format_dateonly(day_number: i32, format: Option<&str>) -> String {
    let (year, month, day) = decompose_day_number(day_number);
    match format.unwrap_or("d") {
        "" | "d" => format!("{month:02}/{day:02}/{year:04}"),
        "O" | "o" => format!("{year:04}-{month:02}-{day:02}"),
        custom => format_datetime_custom(custom, year, month, day, 0, 0, 0, 0),
    }
}

/// Parses a `System.DateOnly` string in ISO-8601 (`yyyy-MM-dd`) or invariant (`MM/dd/yyyy`) format.
pub fn parse_dateonly(input: &str) -> Option<i32> {
    let s = input.trim();
    if s.len() == 10 {
        let bytes = s.as_bytes();
        if bytes[4] == b'-' && bytes[7] == b'-' {
            let y: i32 = s[0..4].parse().ok()?;
            let m: i32 = s[5..7].parse().ok()?;
            let d: i32 = s[8..10].parse().ok()?;
            return date_to_day_number(y, m, d);
        }
        if bytes[2] == b'/' && bytes[5] == b'/' {
            let m: i32 = s[0..2].parse().ok()?;
            let d: i32 = s[3..5].parse().ok()?;
            let y: i32 = s[6..10].parse().ok()?;
            return date_to_day_number(y, m, d);
        }
    }
    None
}

/// Converts `(hour, minute, second, millisecond, microsecond)` into validated `TimeOnly` ticks.
pub fn time_to_ticks(
    hour: i32,
    minute: i32,
    second: i32,
    millisecond: i32,
    microsecond: i32,
) -> Option<i64> {
    if !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
        || !(0..=999).contains(&millisecond)
        || !(0..=999).contains(&microsecond)
    {
        return None;
    }
    let ticks = i64::from(hour) * TICKS_PER_HOUR
        + i64::from(minute) * TICKS_PER_MINUTE
        + i64::from(second) * TICKS_PER_SECOND
        + i64::from(millisecond) * TICKS_PER_MILLISECOND
        + i64::from(microsecond) * 10;
    if (MIN_TIMEONLY_TICKS..=MAX_TIMEONLY_TICKS).contains(&ticks) {
        Some(ticks)
    } else {
        None
    }
}

/// Decomposes `TimeOnly` ticks into `(hour, minute, second, subsec_ticks)`.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub const fn decompose_timeonly_ticks(ticks: i64) -> (u32, u32, u32, u32) {
    let t = ticks.rem_euclid(TICKS_PER_DAY);
    let hour = (t / TICKS_PER_HOUR) as u32;
    let minute = ((t / TICKS_PER_MINUTE) % 60) as u32;
    let second = ((t / TICKS_PER_SECOND) % 60) as u32;
    let subsec = (t % TICKS_PER_SECOND) as u32;
    (hour, minute, second, subsec)
}

/// Evaluates `.NET` `TimeOnly.IsBetween(start, end)` with half-open `[start, end)` and
/// wrap-around midnight semantics (`start > end`).
pub const fn timeonly_is_between(ticks: i64, start_ticks: i64, end_ticks: i64) -> bool {
    if start_ticks <= end_ticks {
        start_ticks <= ticks && ticks < end_ticks
    } else {
        start_ticks <= ticks || ticks < end_ticks
    }
}

/// Adds `delta_ticks` to `TimeOnly` ticks, returning `(wrapped_ticks, wrapped_days)`.
#[allow(clippy::cast_possible_truncation)]
pub const fn timeonly_add_ticks(ticks: i64, delta_ticks: i64) -> (i64, i32) {
    let day = TICKS_PER_DAY as i128;
    let sum = (ticks as i128) + (delta_ticks as i128);
    let wrapped = sum.rem_euclid(day) as i64;
    let days = sum.div_euclid(day) as i32;
    (wrapped, days)
}

/// Formats a `System.TimeOnly` using invariant-culture standard or custom format strings.
pub fn format_timeonly(ticks: i64, format: Option<&str>) -> String {
    let (hour, minute, second, subsec) = decompose_timeonly_ticks(ticks);
    match format.unwrap_or("t") {
        "" | "t" => format!("{hour:02}:{minute:02}"),
        "T" | "R" | "r" => format!("{hour:02}:{minute:02}:{second:02}"),
        "O" | "o" => format!("{hour:02}:{minute:02}:{second:02}.{subsec:07}"),
        custom => format_datetime_custom(custom, 1, 1, 1, hour, minute, second, subsec),
    }
}

/// Parses a `System.TimeOnly` string (`HH:mm`, `HH:mm:ss`, `HH:mm:ss.fffffff`).
pub fn parse_timeonly(input: &str) -> Option<i64> {
    let s = input.trim();
    if s.len() < 4 {
        return None;
    }
    let colon1 = s.find(':')?;
    let hour_str = &s[..colon1];
    if !(1..=2).contains(&hour_str.len()) || !hour_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hour: i32 = hour_str.parse().ok()?;
    let after1 = &s[colon1 + 1..];

    let (min_str, rest_opt) = match after1.find(':') {
        Some(c2) => (&after1[..c2], Some(&after1[c2 + 1..])),
        None => (after1, None),
    };
    if min_str.len() != 2 || !min_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let minute: i32 = min_str.parse().ok()?;

    let (second, frac_ticks) = if let Some(rest) = rest_opt {
        if rest.len() < 2 || !rest.as_bytes()[0..2].iter().all(u8::is_ascii_digit) {
            return None;
        }
        let sec: i32 = rest[0..2].parse().ok()?;
        let tail = &rest[2..];
        let frac = if tail.is_empty() {
            0i64
        } else {
            let after_dot = tail.strip_prefix('.')?;
            if after_dot.is_empty()
                || after_dot.len() > 7
                || !after_dot.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let mut scaled = 0i64;
            for i in 0..7 {
                let d = after_dot
                    .as_bytes()
                    .get(i)
                    .map_or(0, |b| i64::from(b - b'0'));
                scaled = scaled * 10 + d;
            }
            scaled
        };
        (sec, frac)
    } else {
        (0, 0)
    };

    let base = time_to_ticks(hour, minute, second, 0, 0)?;
    let total = base.checked_add(frac_ticks)?;
    if (MIN_TIMEONLY_TICKS..=MAX_TIMEONLY_TICKS).contains(&total) {
        Some(total)
    } else {
        None
    }
}

/// Validates a `TimeSpan` offset in ticks for `System.DateTimeOffset` (whole minutes within
/// `[-14:00, +14:00]`), matching `.NET 10` exception types.
///
/// # Errors
///
/// Returns `ArgumentException` if `offset_ticks` has sub-minute precision, or
/// `ArgumentOutOfRangeException` if outside `[-14:00, +14:00]`.
pub fn validate_offset_ticks(offset_ticks: i64) -> core::result::Result<i16, BuiltInExceptionKind> {
    if offset_ticks % TICKS_PER_MINUTE != 0 {
        return Err(BuiltInExceptionKind::ArgumentException);
    }
    let mins = offset_ticks / TICKS_PER_MINUTE;
    if !(-MAX_OFFSET_MINUTES..=MAX_OFFSET_MINUTES).contains(&mins) {
        return Err(BuiltInExceptionKind::ArgumentOutOfRangeException);
    }
    i16::try_from(mins).map_err(|_| BuiltInExceptionKind::ArgumentOutOfRangeException)
}

/// Constructs validated `(utc_ticks, offset_minutes)` from local ticks and offset ticks.
///
/// # Errors
///
/// Returns `ArgumentException` for sub-minute offsets or `ArgumentOutOfRangeException` if
/// the offset, local ticks, or derived UTC ticks fall outside valid `.NET` bounds.
pub fn datetime_offset_from_local(
    local_ticks: i64,
    offset_ticks: i64,
) -> core::result::Result<(i64, i16), BuiltInExceptionKind> {
    let offset_minutes = validate_offset_ticks(offset_ticks)?;
    if !(MIN_DATETIME_TICKS..=MAX_DATETIME_TICKS).contains(&local_ticks) {
        return Err(BuiltInExceptionKind::ArgumentOutOfRangeException);
    }
    let utc_ticks = local_ticks
        .checked_sub(offset_ticks)
        .ok_or(BuiltInExceptionKind::ArgumentOutOfRangeException)?;
    if !(MIN_DATETIME_TICKS..=MAX_DATETIME_TICKS).contains(&utc_ticks) {
        return Err(BuiltInExceptionKind::ArgumentOutOfRangeException);
    }
    Ok((utc_ticks, offset_minutes))
}

/// Constructs validated `(utc_ticks, offset_minutes)` from UTC ticks and a new offset.
///
/// # Errors
///
/// Returns `ArgumentException` for sub-minute offsets or `ArgumentOutOfRangeException` if
/// the offset, UTC ticks, or derived local ticks fall outside valid `.NET` bounds.
pub fn datetime_offset_from_utc(
    utc_ticks: i64,
    offset_ticks: i64,
) -> core::result::Result<(i64, i16), BuiltInExceptionKind> {
    let offset_minutes = validate_offset_ticks(offset_ticks)?;
    if !(MIN_DATETIME_TICKS..=MAX_DATETIME_TICKS).contains(&utc_ticks) {
        return Err(BuiltInExceptionKind::ArgumentOutOfRangeException);
    }
    let local_ticks = utc_ticks
        .checked_add(offset_ticks)
        .ok_or(BuiltInExceptionKind::ArgumentOutOfRangeException)?;
    if !(MIN_DATETIME_TICKS..=MAX_DATETIME_TICKS).contains(&local_ticks) {
        return Err(BuiltInExceptionKind::ArgumentOutOfRangeException);
    }
    Ok((utc_ticks, offset_minutes))
}

/// Returns the local clock ticks of a `DateTimeOffset` (`utc_ticks + offset`).
pub const fn datetime_offset_local_ticks(utc_ticks: i64, offset_minutes: i16) -> i64 {
    utc_ticks + (offset_minutes as i64) * TICKS_PER_MINUTE
}

/// Formats a `System.DateTimeOffset` using invariant-culture standard or custom format strings.
pub fn format_datetime_offset(utc_ticks: i64, offset_minutes: i16, format: Option<&str>) -> String {
    let local_ticks = datetime_offset_local_ticks(utc_ticks, offset_minutes);
    let (year, month, day, hour, minute, second, subsec) = decompose_datetime_ticks(local_ticks);
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let abs_mins = i32::from(offset_minutes).unsigned_abs();
    let oh = abs_mins / 60;
    let om = abs_mins % 60;

    match format.unwrap_or("G") {
        "" | "G" => format!(
            "{month:02}/{day:02}/{year:04} {hour:02}:{minute:02}:{second:02} {sign}{oh:02}:{om:02}"
        ),
        "O" | "o" => format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{subsec:07}{sign}{oh:02}:{om:02}"
        ),
        "s" => format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"),
        "u" => {
            let (uy, um, ud, uh, umin, us, _) = decompose_datetime_ticks(utc_ticks);
            format!("{uy:04}-{um:02}-{ud:02} {uh:02}:{umin:02}:{us:02}Z")
        }
        "d" => format!("{month:02}/{day:02}/{year:04}"),
        "T" => format!("{hour:02}:{minute:02}:{second:02}"),
        custom => format_datetime_offset_custom(
            custom,
            year,
            month,
            day,
            hour,
            minute,
            second,
            subsec,
            offset_minutes,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn format_datetime_offset_custom(
    fmt: &str,
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    subsec: u32,
    offset_minutes: i16,
) -> String {
    let chars: Vec<char> = fmt.chars().collect();
    let mut out = String::with_capacity(fmt.len() + 12);
    let mut i = 0usize;
    let subsec_str = format!("{subsec:07}");
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let abs_mins = i32::from(offset_minutes).unsigned_abs();
    let oh = abs_mins / 60;
    let om = abs_mins % 60;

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
            ('F', n @ 1..=7) => out.push_str(subsec_str[..n].trim_end_matches('0')),
            ('z', 3..) | ('K', 1) => {
                let _ = write!(out, "{sign}{oh:02}:{om:02}");
            }
            ('z', 2) => {
                let _ = write!(out, "{sign}{oh:02}");
            }
            ('z', 1) => {
                let _ = write!(out, "{sign}{oh}");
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

/// Parses an ISO-8601 `System.DateTimeOffset` string (`yyyy-MM-ddTHH:mm:ss[.fffffff](Z|±HH:MM)`
/// or `yyyy-MM-dd HH:mm:ss ±HH:MM`).
pub fn parse_datetime_offset(input: &str) -> Option<(i64, i16)> {
    let s = input.trim();
    if s.len() < 10 {
        return None;
    }
    let bytes = s.as_bytes();
    let (year, month, day, mut rest) = if bytes[4] == b'-' && bytes[7] == b'-' {
        let y: i32 = s[0..4].parse().ok()?;
        let m: i32 = s[5..7].parse().ok()?;
        let d: i32 = s[8..10].parse().ok()?;
        (y, m, d, &s[10..])
    } else if bytes[2] == b'/' && bytes[5] == b'/' {
        let m: i32 = s[0..2].parse().ok()?;
        let d: i32 = s[3..5].parse().ok()?;
        let y: i32 = s[6..10].parse().ok()?;
        (y, m, d, &s[10..])
    } else {
        return None;
    };

    if rest.is_empty() {
        let local = date_time_to_ticks(year, month, day, 0, 0, 0, 0)?;
        return datetime_offset_from_local(local, 0).ok();
    }

    let sep = rest.as_bytes()[0];
    if sep != b'T' && sep != b't' && sep != b' ' {
        return None;
    }
    rest = &rest[1..];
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
        if digit_count == 0 || digit_count > 7 {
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

    tail = tail.trim_start();
    let offset_ticks = if tail.is_empty() || tail == "Z" || tail == "z" {
        0i64
    } else {
        let sign = match tail.as_bytes()[0] {
            b'+' => 1i64,
            b'-' => -1i64,
            _ => return None,
        };
        let tz = &tail[1..];
        let (oh, om): (i64, i64) = if tz.len() == 5 && tz.as_bytes()[2] == b':' {
            (tz[0..2].parse().ok()?, tz[3..5].parse().ok()?)
        } else if tz.len() == 4 && tz.bytes().all(|b| b.is_ascii_digit()) {
            (tz[0..2].parse().ok()?, tz[2..4].parse().ok()?)
        } else if tz.len() == 2 && tz.bytes().all(|b| b.is_ascii_digit()) {
            (tz[0..2].parse().ok()?, 0)
        } else {
            return None;
        };
        if !(0..=14).contains(&oh) || !(0..=59).contains(&om) {
            return None;
        }
        let total_mins = oh * 60 + om;
        if total_mins > MAX_OFFSET_MINUTES {
            return None;
        }
        sign * total_mins * TICKS_PER_MINUTE
    };

    let base_local = date_time_to_ticks(year, month, day, hour, minute, second, 0)?;
    let local_ticks = base_local.checked_add(frac_ticks)?;
    datetime_offset_from_local(local_ticks, offset_ticks).ok()
}

// --- DateOnly CoreLib dispatch ---

fn read_dateonly(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<i32> {
    let raw = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match raw {
        CoreValue::Null => Ok(0),
        CoreValue::ObjectRef(r) => ctx.heap.get_dateonly(r),
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.DateOnly value, found {other}"),
        )),
    }
}

fn construct_dateonly(
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<core::result::Result<i32, CoreLibOutcome>> {
    match sig.params.as_slice() {
        [ElementType::I4, ElementType::I4, ElementType::I4] => {
            let y = require_arg(args, 0)?.expect_i32("DateOnly..ctor(y,m,d)")?;
            let m = require_arg(args, 1)?.expect_i32("DateOnly..ctor(y,m,d)")?;
            let d = require_arg(args, 2)?.expect_i32("DateOnly..ctor(y,m,d)")?;
            match date_to_day_number(y, m, d) {
                Some(dn) => Ok(Ok(dn)),
                None => Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ))),
            }
        }
        _ => Ok(Err(CoreLibOutcome::NotHandled)),
    }
}

pub(crate) fn dispatch_dateonly_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match construct_dateonly(sig, args)? {
        Ok(day_number) => {
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_dateonly(day_number)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        Err(outcome) => Ok(outcome),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_dateonly_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);
    if method_name == ".ctor" {
        return match construct_dateonly(sig, args)? {
            Ok(day_number) => {
                ctx.maybe_gc(&roots)?;
                let r = ctx.heap.alloc_dateonly(day_number)?;
                match receiver {
                    CoreValue::ByRef(target) => {
                        ctx.store_byref(target, CoreValue::ObjectRef(r))?;
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    CoreValue::ObjectRef(obj) => {
                        if let forge_gc::HeapObject::DateOnly { day_number: slot } =
                            ctx.heap.get_mut(obj)?
                        {
                            *slot = day_number;
                        }
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    other => Err(ForgeError::runtime(
                        509,
                        format!("DateOnly..ctor requires byref/object receiver, found {other}"),
                    )),
                }
            }
            Err(outcome) => Ok(outcome),
        };
    }

    let day_number = read_dateonly(ctx, receiver)?;
    let (year, month, day) = decompose_day_number(day_number);

    match (method_name, sig.params.as_slice()) {
        ("get_Year", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(year)))),
        ("get_Month", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            month.cast_signed(),
        )))),
        ("get_Day", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            day.cast_signed(),
        )))),
        ("get_DayNumber" | "GetHashCode", []) => {
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(day_number))))
        }
        ("get_DayOfWeek", []) => {
            // 0001-01-01 was Monday (1); Sunday = 0 .. Saturday = 6.
            let dow = (day_number + 1) % 7;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(dow))))
        }
        ("get_DayOfYear", []) => {
            let jan1 = date_to_day_number(year, 1, 1).unwrap_or(0);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                day_number - jan1 + 1,
            ))))
        }
        ("AddDays", [ElementType::I4]) => {
            let delta = require_arg(args, 0)?.expect_i32("DateOnly::AddDays")?;
            let Some(next) = day_number.checked_add(delta) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if !(MIN_DATEONLY_DAY_NUMBER..=MAX_DATEONLY_DAY_NUMBER).contains(&next) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_dateonly(next)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("AddMonths", [ElementType::I4]) => {
            let months = require_arg(args, 0)?.expect_i32("DateOnly::AddMonths")?;
            let Some(next) = dateonly_add_months(day_number, months) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_dateonly(next)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("AddYears", [ElementType::I4]) => {
            let years = require_arg(args, 0)?.expect_i32("DateOnly::AddYears")?;
            let Some(months) = years.checked_mul(12) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(next) = dateonly_add_months(day_number, months) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_dateonly(next)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("ToDateTime", [ElementType::ValueType(_)]) => {
            let time_ticks = read_timeonly(ctx, require_arg(args, 0)?)?;
            let dt_ticks = i64::from(day_number) * TICKS_PER_DAY + time_ticks;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(dt_ticks, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("ToDateTime", [ElementType::ValueType(_), ElementType::ValueType(_)]) => {
            let time_ticks = read_timeonly(ctx, require_arg(args, 0)?)?;
            let kind_raw =
                require_arg(args, 1)?.expect_i32("DateOnly::ToDateTime(TimeOnly, kind)")?;
            let Some(kind) = validate_kind(kind_raw) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            };
            let dt_ticks = i64::from(day_number) * TICKS_PER_DAY + time_ticks;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(dt_ticks, kind)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("CompareTo", [ElementType::ValueType(_)]) => {
            let other = read_dateonly(ctx, require_arg(args, 0)?)?;
            let ord = match day_number.cmp(&other) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
        }
        ("CompareTo", [ElementType::Object]) => match require_arg(args, 0)? {
            CoreValue::Null => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1)))),
            CoreValue::ObjectRef(r) => match ctx.heap.get_dateonly(r) {
                Ok(other) => {
                    let ord = match day_number.cmp(&other) {
                        Ordering::Less => -1,
                        Ordering::Equal => 0,
                        Ordering::Greater => 1,
                    };
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
                }
                Err(_) => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                )),
            },
            _ => Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::ArgumentException,
            )),
        },
        ("Equals", [ElementType::ValueType(_)]) => {
            let other = read_dateonly(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                day_number == other,
            )))))
        }
        ("Equals", [ElementType::Object]) => {
            let eq = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => ctx.heap.get_dateonly(r).is_ok_and(|d| d == day_number),
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("ToString", [ElementType::String] | [ElementType::String, _]) => {
            let fmt = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => Some(ctx.heap.get_string(r)?.to_owned()),
                _ => None,
            };
            let text = format_dateonly(day_number, fmt.as_deref());
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("ToString", [] | [_]) => {
            let text = format_dateonly(day_number, None);
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::cast_possible_truncation)]
pub(crate) fn dispatch_dateonly_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("get_MinValue", []) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_dateonly(MIN_DATEONLY_DAY_NUMBER)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_MaxValue", []) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_dateonly(MAX_DATEONLY_DAY_NUMBER)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromDateTime", [ElementType::ValueType(_)]) => {
            let (ticks, _) = read_datetime(ctx, require_arg(args, 0)?)?;
            let dn = (ticks / TICKS_PER_DAY) as i32;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_dateonly(dn)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromDayNumber", [ElementType::I4]) => {
            let dn = require_arg(args, 0)?.expect_i32("DateOnly::FromDayNumber")?;
            if !(MIN_DATEONLY_DAY_NUMBER..=MAX_DATEONLY_DAY_NUMBER).contains(&dn) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_dateonly(dn)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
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
            let Some(dn) = parse_dateonly(&text) else {
                return Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_dateonly(dn)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        (
            "TryParse",
            [ElementType::String, ElementType::ByRef(_)]
            | [ElementType::String, _, ElementType::ByRef(_)]
            | [ElementType::String, _, _, ElementType::ByRef(_)],
        ) => {
            let out_idx = sig.params.len() - 1;
            let out_target = require_arg(args, out_idx)?.expect_byref("DateOnly::TryParse out")?;
            let parsed = match require_arg(args, 0)? {
                CoreValue::ObjectRef(s_ref) => {
                    let text = ctx.heap.get_string(s_ref)?.to_owned();
                    parse_dateonly(&text)
                }
                _ => None,
            };
            ctx.maybe_gc(&roots)?;
            if let Some(dn) = parsed {
                let r = ctx.heap.alloc_dateonly(dn)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let r = ctx.heap.alloc_dateonly(0)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        (
            "op_Equality"
            | "op_Inequality"
            | "op_LessThan"
            | "op_LessThanOrEqual"
            | "op_GreaterThan"
            | "op_GreaterThanOrEqual",
            [_, _],
        ) => {
            let a = read_dateonly(ctx, require_arg(args, 0)?)?;
            let b = read_dateonly(ctx, require_arg(args, 1)?)?;
            let res = match method_name {
                "op_Equality" => a == b,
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
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// --- TimeOnly CoreLib dispatch ---

fn read_timeonly(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<i64> {
    let raw = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match raw {
        CoreValue::Null => Ok(0),
        CoreValue::ObjectRef(r) => ctx.heap.get_timeonly(r),
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.TimeOnly value, found {other}"),
        )),
    }
}

fn construct_timeonly(
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<core::result::Result<i64, CoreLibOutcome>> {
    match sig.params.as_slice() {
        [ElementType::I8] => {
            let ticks = require_arg(args, 0)?.expect_i64("TimeOnly..ctor(long)")?;
            if (MIN_TIMEONLY_TICKS..=MAX_TIMEONLY_TICKS).contains(&ticks) {
                Ok(Ok(ticks))
            } else {
                Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                )))
            }
        }
        [ElementType::I4, ElementType::I4] => {
            let h = require_arg(args, 0)?.expect_i32("TimeOnly..ctor(h,m)")?;
            let m = require_arg(args, 1)?.expect_i32("TimeOnly..ctor(h,m)")?;
            match time_to_ticks(h, m, 0, 0, 0) {
                Some(t) => Ok(Ok(t)),
                None => Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ))),
            }
        }
        [ElementType::I4, ElementType::I4, ElementType::I4] => {
            let h = require_arg(args, 0)?.expect_i32("TimeOnly..ctor(h,m,s)")?;
            let m = require_arg(args, 1)?.expect_i32("TimeOnly..ctor(h,m,s)")?;
            let s = require_arg(args, 2)?.expect_i32("TimeOnly..ctor(h,m,s)")?;
            match time_to_ticks(h, m, s, 0, 0) {
                Some(t) => Ok(Ok(t)),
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
        ] => {
            let h = require_arg(args, 0)?.expect_i32("TimeOnly..ctor(h,m,s,ms)")?;
            let m = require_arg(args, 1)?.expect_i32("TimeOnly..ctor(h,m,s,ms)")?;
            let s = require_arg(args, 2)?.expect_i32("TimeOnly..ctor(h,m,s,ms)")?;
            let ms = require_arg(args, 3)?.expect_i32("TimeOnly..ctor(h,m,s,ms)")?;
            match time_to_ticks(h, m, s, ms, 0) {
                Some(t) => Ok(Ok(t)),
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
        ] => {
            let h = require_arg(args, 0)?.expect_i32("TimeOnly..ctor(h,m,s,ms,us)")?;
            let m = require_arg(args, 1)?.expect_i32("TimeOnly..ctor(h,m,s,ms,us)")?;
            let s = require_arg(args, 2)?.expect_i32("TimeOnly..ctor(h,m,s,ms,us)")?;
            let ms = require_arg(args, 3)?.expect_i32("TimeOnly..ctor(h,m,s,ms,us)")?;
            let us = require_arg(args, 4)?.expect_i32("TimeOnly..ctor(h,m,s,ms,us)")?;
            match time_to_ticks(h, m, s, ms, us) {
                Some(t) => Ok(Ok(t)),
                None => Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ))),
            }
        }
        _ => Ok(Err(CoreLibOutcome::NotHandled)),
    }
}

pub(crate) fn dispatch_timeonly_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match construct_timeonly(sig, args)? {
        Ok(ticks) => {
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timeonly(ticks)?;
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
pub(crate) fn dispatch_timeonly_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);
    if method_name == ".ctor" {
        return match construct_timeonly(sig, args)? {
            Ok(ticks) => {
                ctx.maybe_gc(&roots)?;
                let r = ctx.heap.alloc_timeonly(ticks)?;
                match receiver {
                    CoreValue::ByRef(target) => {
                        ctx.store_byref(target, CoreValue::ObjectRef(r))?;
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    CoreValue::ObjectRef(obj) => {
                        if let forge_gc::HeapObject::TimeOnly { ticks: slot } =
                            ctx.heap.get_mut(obj)?
                        {
                            *slot = ticks;
                        }
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    other => Err(ForgeError::runtime(
                        509,
                        format!("TimeOnly..ctor requires byref/object receiver, found {other}"),
                    )),
                }
            }
            Err(outcome) => Ok(outcome),
        };
    }

    let ticks = read_timeonly(ctx, receiver)?;
    let (hour, minute, second, subsec) = decompose_timeonly_ticks(ticks);

    match (method_name, sig.params.as_slice()) {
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
        ("get_Microsecond", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            ((subsec / 10) % 1000).cast_signed(),
        )))),
        ("get_Ticks", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(ticks)))),
        ("Add", [ElementType::ValueType(_)]) => {
            let delta = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            let (wrapped, _) = timeonly_add_ticks(ticks, delta);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timeonly(wrapped)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Add", [ElementType::ValueType(_), ElementType::ByRef(_)]) => {
            let delta = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            let out_days = require_arg(args, 1)?.expect_byref("TimeOnly::Add out wrappedDays")?;
            let (wrapped, days) = timeonly_add_ticks(ticks, delta);
            ctx.store_byref(out_days, CoreValue::I32(days))?;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timeonly(wrapped)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("AddHours" | "AddMinutes", [ElementType::R8]) => {
            let v = require_arg(args, 0)?.expect_f64("TimeOnly::Add*(double)")?;
            let scale = if method_name == "AddHours" {
                TICKS_PER_HOUR as f64
            } else {
                TICKS_PER_MINUTE as f64
            };
            let Ok(delta) = interval_from_double(v, scale) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let (wrapped, _) = timeonly_add_ticks(ticks, delta);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timeonly(wrapped)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("AddHours" | "AddMinutes", [ElementType::R8, ElementType::ByRef(_)]) => {
            let v = require_arg(args, 0)?.expect_f64("TimeOnly::Add*(double, out int)")?;
            let out_days = require_arg(args, 1)?.expect_byref("TimeOnly::Add* out wrappedDays")?;
            let scale = if method_name == "AddHours" {
                TICKS_PER_HOUR as f64
            } else {
                TICKS_PER_MINUTE as f64
            };
            let Ok(delta) = interval_from_double(v, scale) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let (wrapped, days) = timeonly_add_ticks(ticks, delta);
            ctx.store_byref(out_days, CoreValue::I32(days))?;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timeonly(wrapped)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("IsBetween", [ElementType::ValueType(_), ElementType::ValueType(_)]) => {
            let start = read_timeonly(ctx, require_arg(args, 0)?)?;
            let end = read_timeonly(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                timeonly_is_between(ticks, start, end),
            )))))
        }
        ("ToTimeSpan", []) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(ticks)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("CompareTo", [ElementType::ValueType(_)]) => {
            let other = read_timeonly(ctx, require_arg(args, 0)?)?;
            let ord = match ticks.cmp(&other) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
        }
        ("CompareTo", [ElementType::Object]) => match require_arg(args, 0)? {
            CoreValue::Null => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1)))),
            CoreValue::ObjectRef(r) => match ctx.heap.get_timeonly(r) {
                Ok(other) => {
                    let ord = match ticks.cmp(&other) {
                        Ordering::Less => -1,
                        Ordering::Equal => 0,
                        Ordering::Greater => 1,
                    };
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
                }
                Err(_) => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                )),
            },
            _ => Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::ArgumentException,
            )),
        },
        ("Equals", [ElementType::ValueType(_)]) => {
            let other = read_timeonly(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                ticks == other,
            )))))
        }
        ("Equals", [ElementType::Object]) => {
            let eq = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => ctx.heap.get_timeonly(r).is_ok_and(|t| t == ticks),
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
            let text = format_timeonly(ticks, fmt.as_deref());
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("ToString", [] | [_]) => {
            let text = format_timeonly(ticks, None);
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_timeonly_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("get_MinValue", []) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timeonly(MIN_TIMEONLY_TICKS)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_MaxValue", []) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timeonly(MAX_TIMEONLY_TICKS)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromTimeSpan", [ElementType::ValueType(_)]) => {
            let ts_ticks = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            if !(MIN_TIMEONLY_TICKS..=MAX_TIMEONLY_TICKS).contains(&ts_ticks) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timeonly(ts_ticks)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromDateTime", [ElementType::ValueType(_)]) => {
            let (dt_ticks, _) = read_datetime(ctx, require_arg(args, 0)?)?;
            let t = dt_ticks % TICKS_PER_DAY;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timeonly(t)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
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
            let Some(t) = parse_timeonly(&text) else {
                return Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timeonly(t)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        (
            "TryParse",
            [ElementType::String, ElementType::ByRef(_)]
            | [ElementType::String, _, ElementType::ByRef(_)]
            | [ElementType::String, _, _, ElementType::ByRef(_)],
        ) => {
            let out_idx = sig.params.len() - 1;
            let out_target = require_arg(args, out_idx)?.expect_byref("TimeOnly::TryParse out")?;
            let parsed = match require_arg(args, 0)? {
                CoreValue::ObjectRef(s_ref) => {
                    let text = ctx.heap.get_string(s_ref)?.to_owned();
                    parse_timeonly(&text)
                }
                _ => None,
            };
            ctx.maybe_gc(&roots)?;
            if let Some(t) = parsed {
                let r = ctx.heap.alloc_timeonly(t)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let r = ctx.heap.alloc_timeonly(0)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("op_Subtraction", [_, _]) => {
            let a = read_timeonly(ctx, require_arg(args, 0)?)?;
            let b = read_timeonly(ctx, require_arg(args, 1)?)?;
            let diff = (a - b).rem_euclid(TICKS_PER_DAY);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(diff)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        (
            "op_Equality"
            | "op_Inequality"
            | "op_LessThan"
            | "op_LessThanOrEqual"
            | "op_GreaterThan"
            | "op_GreaterThanOrEqual",
            [_, _],
        ) => {
            let a = read_timeonly(ctx, require_arg(args, 0)?)?;
            let b = read_timeonly(ctx, require_arg(args, 1)?)?;
            let res = match method_name {
                "op_Equality" => a == b,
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
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// --- DateTimeOffset CoreLib dispatch ---

fn read_datetime_offset(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<(i64, i16)> {
    let raw = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match raw {
        CoreValue::Null => Ok((0, 0)),
        CoreValue::ObjectRef(r) => ctx.heap.get_datetime_offset(r),
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.DateTimeOffset value, found {other}"),
        )),
    }
}

#[allow(clippy::too_many_lines, clippy::many_single_char_names)]
fn construct_datetime_offset(
    ctx: &CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<core::result::Result<(i64, i16), CoreLibOutcome>> {
    match sig.params.as_slice() {
        [ElementType::I8, ElementType::ValueType(_)] => {
            let ticks = require_arg(args, 0)?.expect_i64("DateTimeOffset..ctor(long, TimeSpan)")?;
            let offset_ticks = read_timespan_ticks(ctx, require_arg(args, 1)?)?;
            match datetime_offset_from_local(ticks, offset_ticks) {
                Ok(pair) => Ok(Ok(pair)),
                Err(kind) => Ok(Err(CoreLibOutcome::throw(kind))),
            }
        }
        [ElementType::ValueType(_)] => {
            let (dt_ticks, _kind) = read_datetime(ctx, require_arg(args, 0)?)?;
            match datetime_offset_from_local(dt_ticks, 0) {
                Ok(pair) => Ok(Ok(pair)),
                Err(kind) => Ok(Err(CoreLibOutcome::throw(kind))),
            }
        }
        [ElementType::ValueType(_), ElementType::ValueType(_)] => {
            let (dt_ticks, kind) = read_datetime(ctx, require_arg(args, 0)?)?;
            let offset_ticks = read_timespan_ticks(ctx, require_arg(args, 1)?)?;
            if kind == 1 && offset_ticks != 0 {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                )));
            }
            match datetime_offset_from_local(dt_ticks, offset_ticks) {
                Ok(pair) => Ok(Ok(pair)),
                Err(kind_err) => Ok(Err(CoreLibOutcome::throw(kind_err))),
            }
        }
        [
            ElementType::ValueType(_),
            ElementType::ValueType(_),
            ElementType::ValueType(_),
        ] => {
            let day_number = read_dateonly(ctx, require_arg(args, 0)?)?;
            let time_ticks = read_timeonly(ctx, require_arg(args, 1)?)?;
            let offset_ticks = read_timespan_ticks(ctx, require_arg(args, 2)?)?;
            let local_ticks = i64::from(day_number) * TICKS_PER_DAY + time_ticks;
            match datetime_offset_from_local(local_ticks, offset_ticks) {
                Ok(pair) => Ok(Ok(pair)),
                Err(kind_err) => Ok(Err(CoreLibOutcome::throw(kind_err))),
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
            let y = require_arg(args, 0)?.expect_i32("DateTimeOffset..ctor(7)")?;
            let m = require_arg(args, 1)?.expect_i32("DateTimeOffset..ctor(7)")?;
            let d = require_arg(args, 2)?.expect_i32("DateTimeOffset..ctor(7)")?;
            let h = require_arg(args, 3)?.expect_i32("DateTimeOffset..ctor(7)")?;
            let min = require_arg(args, 4)?.expect_i32("DateTimeOffset..ctor(7)")?;
            let s = require_arg(args, 5)?.expect_i32("DateTimeOffset..ctor(7)")?;
            let offset_ticks = read_timespan_ticks(ctx, require_arg(args, 6)?)?;
            let Some(local_ticks) = date_time_to_ticks(y, m, d, h, min, s, 0) else {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                )));
            };
            match datetime_offset_from_local(local_ticks, offset_ticks) {
                Ok(pair) => Ok(Ok(pair)),
                Err(kind_err) => Ok(Err(CoreLibOutcome::throw(kind_err))),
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
            let y = require_arg(args, 0)?.expect_i32("DateTimeOffset..ctor(8)")?;
            let m = require_arg(args, 1)?.expect_i32("DateTimeOffset..ctor(8)")?;
            let d = require_arg(args, 2)?.expect_i32("DateTimeOffset..ctor(8)")?;
            let h = require_arg(args, 3)?.expect_i32("DateTimeOffset..ctor(8)")?;
            let min = require_arg(args, 4)?.expect_i32("DateTimeOffset..ctor(8)")?;
            let s = require_arg(args, 5)?.expect_i32("DateTimeOffset..ctor(8)")?;
            let ms = require_arg(args, 6)?.expect_i32("DateTimeOffset..ctor(8)")?;
            let offset_ticks = read_timespan_ticks(ctx, require_arg(args, 7)?)?;
            let Some(local_ticks) = date_time_to_ticks(y, m, d, h, min, s, ms) else {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                )));
            };
            match datetime_offset_from_local(local_ticks, offset_ticks) {
                Ok(pair) => Ok(Ok(pair)),
                Err(kind_err) => Ok(Err(CoreLibOutcome::throw(kind_err))),
            }
        }
        _ => Ok(Err(CoreLibOutcome::NotHandled)),
    }
}

pub(crate) fn dispatch_datetime_offset_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match construct_datetime_offset(ctx, sig, args)? {
        Ok((utc_ticks, offset_minutes)) => {
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime_offset(utc_ticks, offset_minutes)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        Err(outcome) => Ok(outcome),
    }
}

fn dto_add_ticks(utc_ticks: i64, offset_minutes: i16, delta: i64) -> Option<(i64, i16)> {
    let next_utc = utc_ticks.checked_add(delta)?;
    let offset_ticks = i64::from(offset_minutes) * TICKS_PER_MINUTE;
    datetime_offset_from_utc(next_utc, offset_ticks).ok()
}

fn dto_add_months(utc_ticks: i64, offset_minutes: i16, months: i32) -> Option<(i64, i16)> {
    let local_ticks = datetime_offset_local_ticks(utc_ticks, offset_minutes);
    let (year, month, day, _, _, _, _) = decompose_datetime_ticks(local_ticks);
    let time_of_day = local_ticks % TICKS_PER_DAY;
    let total_months = (year - 1)
        .checked_mul(12)?
        .checked_add(i32::try_from(month).ok()? - 1)?
        .checked_add(months)?;
    if total_months < 0 {
        return None;
    }
    let new_year = total_months / 12 + 1;
    let new_month = u32::try_from(total_months % 12 + 1).ok()?;
    if !(1..=9999).contains(&new_year) {
        return None;
    }
    let clamped_day = day.min(days_in_month(new_year, new_month));
    let days_since_0001 = days_from_civil(new_year, new_month, clamped_day) + DAYS_TO_1970;
    let new_local = days_since_0001
        .checked_mul(TICKS_PER_DAY)?
        .checked_add(time_of_day)?;
    let offset_ticks = i64::from(offset_minutes) * TICKS_PER_MINUTE;
    datetime_offset_from_local(new_local, offset_ticks).ok()
}

#[allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss
)]
pub(crate) fn dispatch_datetime_offset_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);
    if method_name == ".ctor" {
        return match construct_datetime_offset(ctx, sig, args)? {
            Ok((utc_ticks, offset_minutes)) => {
                ctx.maybe_gc(&roots)?;
                let r = ctx.heap.alloc_datetime_offset(utc_ticks, offset_minutes)?;
                match receiver {
                    CoreValue::ByRef(target) => {
                        ctx.store_byref(target, CoreValue::ObjectRef(r))?;
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    CoreValue::ObjectRef(obj) => {
                        if let forge_gc::HeapObject::DateTimeOffset {
                            utc_ticks: u_slot,
                            offset_minutes: o_slot,
                        } = ctx.heap.get_mut(obj)?
                        {
                            *u_slot = utc_ticks;
                            *o_slot = offset_minutes;
                        }
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    other => Err(ForgeError::runtime(
                        509,
                        format!(
                            "DateTimeOffset..ctor requires byref/object receiver, found {other}"
                        ),
                    )),
                }
            }
            Err(outcome) => Ok(outcome),
        };
    }

    let (utc_ticks, offset_minutes) = read_datetime_offset(ctx, receiver)?;
    let local_ticks = datetime_offset_local_ticks(utc_ticks, offset_minutes);
    let offset_ticks = i64::from(offset_minutes) * TICKS_PER_MINUTE;
    let (year, month, day, hour, minute, second, subsec) = decompose_datetime_ticks(local_ticks);

    match (method_name, sig.params.as_slice()) {
        ("get_DateTime", []) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(local_ticks, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_UtcDateTime", []) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(utc_ticks, 1)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_Offset", []) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(offset_ticks)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_Date", []) => {
            let date_ticks = local_ticks - (local_ticks % TICKS_PER_DAY);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime(date_ticks, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_TimeOfDay", []) => {
            let tod = local_ticks % TICKS_PER_DAY;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_timespan(tod)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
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
            let days_since_0001 = local_ticks / TICKS_PER_DAY;
            let dow = ((days_since_0001 + 1) % 7) as i32;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(dow))))
        }
        ("get_DayOfYear", []) => {
            let days_since_0001 = local_ticks / TICKS_PER_DAY;
            let jan1_days = days_from_civil(year, 1, 1) + DAYS_TO_1970;
            let doy = (days_since_0001 - jan1_days + 1) as i32;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(doy))))
        }
        ("get_Ticks", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(local_ticks)))),
        ("get_UtcTicks", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(utc_ticks)))),
        ("ToUnixTimeSeconds", []) => {
            let secs = (utc_ticks / TICKS_PER_SECOND) - UNIX_EPOCH_SECONDS;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(secs))))
        }
        ("ToUnixTimeMilliseconds", []) => {
            let ms = (utc_ticks / TICKS_PER_MILLISECOND) - UNIX_EPOCH_MILLISECONDS;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(ms))))
        }
        ("ToOffset", [ElementType::ValueType(_)]) => {
            let new_offset_ticks = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            match datetime_offset_from_utc(utc_ticks, new_offset_ticks) {
                Ok((u, om)) => {
                    ctx.maybe_gc(&roots)?;
                    let r = ctx.heap.alloc_datetime_offset(u, om)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("ToUniversalTime", []) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime_offset(utc_ticks, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Add", [ElementType::ValueType(_)]) => {
            let delta = read_timespan_ticks(ctx, require_arg(args, 0)?)?;
            let Some((u, om)) = dto_add_ticks(utc_ticks, offset_minutes, delta) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime_offset(u, om)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("AddTicks", [ElementType::I8]) => {
            let delta = require_arg(args, 0)?.expect_i64("DateTimeOffset::AddTicks")?;
            let Some((u, om)) = dto_add_ticks(utc_ticks, offset_minutes, delta) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime_offset(u, om)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        (
            "AddMilliseconds" | "AddSeconds" | "AddMinutes" | "AddHours" | "AddDays",
            [ElementType::R8],
        ) => {
            let v = require_arg(args, 0)?.expect_f64("DateTimeOffset::Add*(double)")?;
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
            let Some((u, om)) = dto_add_ticks(utc_ticks, offset_minutes, delta) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime_offset(u, om)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("AddMonths", [ElementType::I4]) => {
            let months = require_arg(args, 0)?.expect_i32("DateTimeOffset::AddMonths")?;
            let Some((u, om)) = dto_add_months(utc_ticks, offset_minutes, months) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime_offset(u, om)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("AddYears", [ElementType::I4]) => {
            let years = require_arg(args, 0)?.expect_i32("DateTimeOffset::AddYears")?;
            let Some(months) = years.checked_mul(12) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some((u, om)) = dto_add_months(utc_ticks, offset_minutes, months) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime_offset(u, om)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Subtract", [ElementType::ValueType(_)]) => {
            let arg = require_arg(args, 0)?;
            if let CoreValue::ObjectRef(r) = arg
                && ctx.heap.get_datetime_offset(r).is_ok()
            {
                let (other_utc, _) = ctx.heap.get_datetime_offset(r)?;
                ctx.maybe_gc(&roots)?;
                let ts = ctx.heap.alloc_timespan(utc_ticks - other_utc)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ts))));
            }
            let delta = read_timespan_ticks(ctx, arg)?;
            let Some(neg_delta) = delta.checked_neg() else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some((u, om)) = dto_add_ticks(utc_ticks, offset_minutes, neg_delta) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime_offset(u, om)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("CompareTo", [ElementType::ValueType(_)]) => {
            let (other_utc, _) = read_datetime_offset(ctx, require_arg(args, 0)?)?;
            let ord = match utc_ticks.cmp(&other_utc) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
        }
        ("CompareTo", [ElementType::Object]) => match require_arg(args, 0)? {
            CoreValue::Null => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1)))),
            CoreValue::ObjectRef(r) => match ctx.heap.get_datetime_offset(r) {
                Ok((other_utc, _)) => {
                    let ord = match utc_ticks.cmp(&other_utc) {
                        Ordering::Less => -1,
                        Ordering::Equal => 0,
                        Ordering::Greater => 1,
                    };
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
                }
                Err(_) => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                )),
            },
            _ => Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::ArgumentException,
            )),
        },
        ("Equals", [ElementType::ValueType(_)]) => {
            let (other_utc, _) = read_datetime_offset(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                utc_ticks == other_utc,
            )))))
        }
        ("Equals", [ElementType::Object]) => {
            let eq = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => ctx
                    .heap
                    .get_datetime_offset(r)
                    .is_ok_and(|(other_utc, _)| other_utc == utc_ticks),
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("EqualsExact", [ElementType::ValueType(_)]) => {
            let (other_utc, other_om) = read_datetime_offset(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                utc_ticks == other_utc && offset_minutes == other_om,
            )))))
        }
        ("GetHashCode", []) => {
            let hash = (utc_ticks as i32) ^ ((utc_ticks >> 32) as i32);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(hash))))
        }
        ("ToString", [ElementType::String] | [ElementType::String, _]) => {
            let fmt = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => Some(ctx.heap.get_string(r)?.to_owned()),
                _ => None,
            };
            let text = format_datetime_offset(utc_ticks, offset_minutes, fmt.as_deref());
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("ToString", [] | [_]) => {
            let text = format_datetime_offset(utc_ticks, offset_minutes, None);
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_datetime_offset_static(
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
            let r = ctx.heap.alloc_datetime_offset(ticks, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromUnixTimeSeconds", [ElementType::I8]) => {
            let secs = require_arg(args, 0)?.expect_i64("DateTimeOffset::FromUnixTimeSeconds")?;
            if !(MIN_UNIX_SECONDS..=MAX_UNIX_SECONDS).contains(&secs) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let utc_ticks = secs * TICKS_PER_SECOND + UNIX_EPOCH_TICKS;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime_offset(utc_ticks, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromUnixTimeMilliseconds", [ElementType::I8]) => {
            let ms =
                require_arg(args, 0)?.expect_i64("DateTimeOffset::FromUnixTimeMilliseconds")?;
            if !(MIN_UNIX_MILLISECONDS..=MAX_UNIX_MILLISECONDS).contains(&ms) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let utc_ticks = ms * TICKS_PER_MILLISECOND + UNIX_EPOCH_TICKS;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime_offset(utc_ticks, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("op_Addition", [_, _]) => {
            let (utc_ticks, offset_minutes) = read_datetime_offset(ctx, require_arg(args, 0)?)?;
            let delta = read_timespan_ticks(ctx, require_arg(args, 1)?)?;
            let Some((u, om)) = dto_add_ticks(utc_ticks, offset_minutes, delta) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime_offset(u, om)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("op_Subtraction", [_, _]) => {
            let (utc_ticks, offset_minutes) = read_datetime_offset(ctx, require_arg(args, 0)?)?;
            let rhs = require_arg(args, 1)?;
            if let CoreValue::ObjectRef(r) = rhs
                && ctx.heap.get_datetime_offset(r).is_ok()
            {
                let (other_utc, _) = ctx.heap.get_datetime_offset(r)?;
                ctx.maybe_gc(&roots)?;
                let ts = ctx.heap.alloc_timespan(utc_ticks - other_utc)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ts))));
            }
            let delta = read_timespan_ticks(ctx, rhs)?;
            let Some(neg_delta) = delta.checked_neg() else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some((u, om)) = dto_add_ticks(utc_ticks, offset_minutes, neg_delta) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime_offset(u, om)?;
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
            let (a, _) = read_datetime_offset(ctx, require_arg(args, 0)?)?;
            let (b, _) = read_datetime_offset(ctx, require_arg(args, 1)?)?;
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
            let (a, _) = read_datetime_offset(ctx, require_arg(args, 0)?)?;
            let (b, _) = read_datetime_offset(ctx, require_arg(args, 1)?)?;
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
            let Some((u, om)) = parse_datetime_offset(&text) else {
                return Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException));
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_datetime_offset(u, om)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        (
            "TryParse",
            [ElementType::String, ElementType::ByRef(_)]
            | [ElementType::String, _, ElementType::ByRef(_)]
            | [ElementType::String, _, _, ElementType::ByRef(_)],
        ) => {
            let out_idx = sig.params.len() - 1;
            let out_target =
                require_arg(args, out_idx)?.expect_byref("DateTimeOffset::TryParse out")?;
            let parsed = match require_arg(args, 0)? {
                CoreValue::ObjectRef(s_ref) => {
                    let text = ctx.heap.get_string(s_ref)?.to_owned();
                    parse_datetime_offset(&text)
                }
                _ => None,
            };
            ctx.maybe_gc(&roots)?;
            if let Some((u, om)) = parsed {
                let r = ctx.heap.alloc_datetime_offset(u, om)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let r = ctx.heap.alloc_datetime_offset(0, 0)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
