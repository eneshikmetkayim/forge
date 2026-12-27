//! Fluent 2 `CalendarDatePicker` with pure-safe Gregorian calendar arithmetic,
//! ISO-8601 (`yyyy-MM-dd`) formatting and strict parsing, min/max bounds validation,
//! deterministic 6x7 calendar grid generation, keyboard navigation, and UIA metadata.

use core::fmt;
use core::str::FromStr;

use forge_ui_core::KeyEvent;
use serde::{Deserialize, Serialize};

/// Number of rows in a standard Fluent 2 month calendar grid (`6` weeks).
pub const CALENDAR_GRID_ROWS: usize = 6;
/// Number of columns in a standard week row (`7` days).
pub const CALENDAR_GRID_COLS: usize = 7;
/// Total number of cells in a deterministic month calendar grid (`42`).
pub const CALENDAR_GRID_CELLS: usize = CALENDAR_GRID_ROWS * CALENDAR_GRID_COLS;
/// Minimum supported Gregorian year (`1`).
pub const MIN_CALENDAR_YEAR: i32 = 1;
/// Maximum supported Gregorian year (`9999`).
pub const MAX_CALENDAR_YEAR: i32 = 9999;

/// Day of the week in the Gregorian calendar (Sunday = `0` through Saturday = `6`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Weekday {
    /// Sunday (`0`).
    #[default]
    Sunday = 0,
    /// Monday (`1`).
    Monday = 1,
    /// Tuesday (`2`).
    Tuesday = 2,
    /// Wednesday (`3`).
    Wednesday = 3,
    /// Thursday (`4`).
    Thursday = 4,
    /// Friday (`5`).
    Friday = 5,
    /// Saturday (`6`).
    Saturday = 6,
}

impl Weekday {
    /// Returns all seven weekdays starting from Sunday.
    pub const fn all() -> [Self; 7] {
        [
            Self::Sunday,
            Self::Monday,
            Self::Tuesday,
            Self::Wednesday,
            Self::Thursday,
            Self::Friday,
            Self::Saturday,
        ]
    }

    /// Converts a Sunday-based index (`0..=6`, wrapped modulo `7`) into a [`Weekday`].
    pub const fn from_sunday_index(index: u8) -> Self {
        match index % 7 {
            0 => Self::Sunday,
            1 => Self::Monday,
            2 => Self::Tuesday,
            3 => Self::Wednesday,
            4 => Self::Thursday,
            5 => Self::Friday,
            _ => Self::Saturday,
        }
    }

    /// Returns the Sunday-based zero-indexed day number (`0..=6`).
    pub const fn sunday_index(self) -> u8 {
        self as u8
    }

    /// Returns the two-letter Fluent 2 calendar column header label (`"Su"`..`"Sa"`).
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::Sunday => "Su",
            Self::Monday => "Mo",
            Self::Tuesday => "Tu",
            Self::Wednesday => "We",
            Self::Thursday => "Th",
            Self::Friday => "Fr",
            Self::Saturday => "Sa",
        }
    }

    /// Returns the seven weekdays ordered starting from `self` as column `0`.
    pub const fn header_order(self) -> [Self; 7] {
        let base = self.sunday_index();
        [
            Self::from_sunday_index(base),
            Self::from_sunday_index(base + 1),
            Self::from_sunday_index(base + 2),
            Self::from_sunday_index(base + 3),
            Self::from_sunday_index(base + 4),
            Self::from_sunday_index(base + 5),
            Self::from_sunday_index(base + 6),
        ]
    }
}

/// Error returned when constructing or parsing a [`CalendarDate`] fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalendarDateError {
    /// Input string did not match strict `YYYY-MM-DD` ASCII format.
    InvalidFormat,
    /// Year was outside the supported Gregorian range `1..=9999`.
    InvalidYear,
    /// Month was outside `1..=12`.
    InvalidMonth,
    /// Day was outside `1..=days_in_month(year, month)`.
    InvalidDay,
    /// Date fell outside the picker's configured `[min_date, max_date]` range.
    OutOfRange,
}

impl fmt::Display for CalendarDateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => f.write_str("expected strict ISO-8601 date format YYYY-MM-DD"),
            Self::InvalidYear => f.write_str("year must be in 1..=9999"),
            Self::InvalidMonth => f.write_str("month must be in 1..=12"),
            Self::InvalidDay => f.write_str("day is out of range for the specified month and year"),
            Self::OutOfRange => f.write_str("date is outside configured min/max bounds"),
        }
    }
}

impl std::error::Error for CalendarDateError {}

/// Returns `true` when `year` is a Gregorian leap year (divisible by 4, excluding
/// centuries not divisible by 400 — e.g. `1900` is not a leap year, `2000` and `2024` are).
pub const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

/// Returns the number of days in `(year, month)` under the proleptic Gregorian calendar,
/// or `0` if `month` is outside `1..=12`.
pub const fn days_in_month(year: i32, month: u8) -> u8 {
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

/// Returns the English month name for `month` (`1..=12`), or `"Unknown"` if invalid.
pub const fn month_name(month: u8) -> &'static str {
    match month {
        1 => "January",
        2 => "February",
        3 => "March",
        4 => "April",
        5 => "May",
        6 => "June",
        7 => "July",
        8 => "August",
        9 => "September",
        10 => "October",
        11 => "November",
        12 => "December",
        _ => "Unknown",
    }
}

/// Pure-safe Gregorian calendar date (`year`, `month`, `day`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CalendarDate {
    /// Gregorian year (`1..=9999`).
    pub year: i32,
    /// 1-based month (`1..=12`).
    pub month: u8,
    /// 1-based day of month (`1..=days_in_month(year, month)`).
    pub day: u8,
}

impl CalendarDate {
    /// Minimum representable [`CalendarDate`] (`0001-01-01`).
    pub const MIN: Self = Self {
        year: MIN_CALENDAR_YEAR,
        month: 1,
        day: 1,
    };

    /// Maximum representable [`CalendarDate`] (`9999-12-31`).
    pub const MAX: Self = Self {
        year: MAX_CALENDAR_YEAR,
        month: 12,
        day: 31,
    };

    /// Creates a validated [`CalendarDate`], returning `None` if any component is invalid.
    pub const fn new(year: i32, month: u8, day: u8) -> Option<Self> {
        match Self::try_new(year, month, day) {
            Ok(date) => Some(date),
            Err(_) => None,
        }
    }

    /// Creates a validated [`CalendarDate`], returning a typed [`CalendarDateError`] on failure.
    ///
    /// # Errors
    ///
    /// Returns [`CalendarDateError::InvalidYear`], [`CalendarDateError::InvalidMonth`], or
    /// [`CalendarDateError::InvalidDay`] if any field is out of range for the Gregorian calendar.
    pub const fn try_new(year: i32, month: u8, day: u8) -> Result<Self, CalendarDateError> {
        if year < MIN_CALENDAR_YEAR || year > MAX_CALENDAR_YEAR {
            return Err(CalendarDateError::InvalidYear);
        }
        if month < 1 || month > 12 {
            return Err(CalendarDateError::InvalidMonth);
        }
        let max_day = days_in_month(year, month);
        if day < 1 || day > max_day {
            return Err(CalendarDateError::InvalidDay);
        }
        Ok(Self { year, month, day })
    }

    /// Parses a strict ISO-8601 `YYYY-MM-DD` date string (exact 10 ASCII bytes, valid calendar day).
    ///
    /// # Errors
    ///
    /// Returns [`CalendarDateError`] if the input does not strictly match `YYYY-MM-DD` or
    /// represents an invalid Gregorian date (such as `2023-02-29` or `1900-02-29`).
    pub fn parse_iso(input: &str) -> Result<Self, CalendarDateError> {
        let bytes = input.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return Err(CalendarDateError::InvalidFormat);
        }
        let year = parse_ascii_digits_i32(&bytes[0..4])?;
        let month = parse_ascii_digits_u8(&bytes[5..7])?;
        let day = parse_ascii_digits_u8(&bytes[8..10])?;
        Self::try_new(year, month, day)
    }

    /// Formats this date as a canonical ISO-8601 `yyyy-MM-dd` string.
    pub fn format_iso(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// Computes the [`Weekday`] for this date using Howard Hinnant's civil-day algorithm.
    pub const fn weekday(self) -> Weekday {
        let days = self.days_from_unix_epoch();
        // 1970-01-01 (day 0) was Thursday (Sunday index 4).
        let idx = (days + 4).rem_euclid(7);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Weekday::from_sunday_index(idx as u8)
    }

    /// Returns the signed day offset relative to `1970-01-01` (Hinnant civil-to-days algorithm).
    pub const fn days_from_unix_epoch(self) -> i64 {
        let y = (self.year as i64) - if self.month <= 2 { 1 } else { 0 };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let m = self.month as i64;
        let d = self.day as i64;
        let m_adj = if m > 2 { m - 3 } else { m + 9 };
        let doy = (153 * m_adj + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    /// Converts a signed day offset relative to `1970-01-01` back into a [`CalendarDate`],
    /// returning `None` if the resulting year lies outside `1..=9999`.
    pub const fn from_unix_epoch_days(days: i64) -> Option<Self> {
        let Some(z) = days.checked_add(719_468) else {
            return None;
        };
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = y + if m <= 2 { 1 } else { 0 };
        if year < MIN_CALENDAR_YEAR as i64 || year > MAX_CALENDAR_YEAR as i64 {
            return None;
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Self::new(year as i32, m as u8, d as u8)
    }

    /// Adds `delta_days` (positive or negative) to this date, returning `None` if the result
    /// falls outside `0001-01-01..=9999-12-31`.
    pub const fn add_days(self, delta_days: i32) -> Option<Self> {
        let Some(next) = self.days_from_unix_epoch().checked_add(delta_days as i64) else {
            return None;
        };
        Self::from_unix_epoch_days(next)
    }

    /// Adds `delta_months` to this date, clamping the day of month when moving into a
    /// shorter month (e.g., `2024-01-31` + 1 month -> `2024-02-29`).
    pub const fn add_months(self, delta_months: i32) -> Option<Self> {
        let total = (self.year as i64) * 12 + (self.month as i64 - 1) + (delta_months as i64);
        let target_year = total.div_euclid(12);
        let target_month = total.rem_euclid(12) + 1;
        if target_year < MIN_CALENDAR_YEAR as i64 || target_year > MAX_CALENDAR_YEAR as i64 {
            return None;
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let year_i32 = target_year as i32;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let month_u8 = target_month as u8;
        let max_day = days_in_month(year_i32, month_u8);
        let day = if self.day > max_day {
            max_day
        } else {
            self.day
        };
        Self::new(year_i32, month_u8, day)
    }

    /// Adds `delta_years` to this date, clamping `Feb 29` to `Feb 28` on non-leap years.
    pub const fn add_years(self, delta_years: i32) -> Option<Self> {
        let Some(months) = delta_years.checked_mul(12) else {
            return None;
        };
        self.add_months(months)
    }

    /// Returns the signed number of days between `self` and `other` (`self - other`).
    pub const fn days_since(self, other: Self) -> i64 {
        self.days_from_unix_epoch() - other.days_from_unix_epoch()
    }
}

impl fmt::Display for CalendarDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl FromStr for CalendarDate {
    type Err = CalendarDateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_iso(s)
    }
}

fn parse_ascii_digits_i32(bytes: &[u8]) -> Result<i32, CalendarDateError> {
    let mut acc: i32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(CalendarDateError::InvalidFormat);
        }
        acc = acc * 10 + i32::from(b - b'0');
    }
    Ok(acc)
}

fn parse_ascii_digits_u8(bytes: &[u8]) -> Result<u8, CalendarDateError> {
    let mut acc: u8 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(CalendarDateError::InvalidFormat);
        }
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(b - b'0'))
            .ok_or(CalendarDateError::InvalidFormat)?;
    }
    Ok(acc)
}

/// A single cell in the deterministic 6x7 Fluent 2 calendar month grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct CalendarGridCell {
    /// Gregorian date represented by this cell.
    pub date: CalendarDate,
    /// `true` when `date` belongs to the currently visible `(visible_year, visible_month)`.
    pub in_current_month: bool,
    /// `true` when `date` is a leading day from the preceding month.
    pub is_leading: bool,
    /// `true` when `date` is a trailing day from the following month.
    pub is_trailing: bool,
    /// `true` when `date` equals the picker's committed `selected_date`.
    pub is_selected: bool,
    /// `true` when `date` equals the picker's keyboard `focused_date`.
    pub is_focused: bool,
    /// `true` when `date` falls outside `[min_date, max_date]` or the picker is disabled.
    pub is_disabled: bool,
    /// Zero-based grid row (`0..6`).
    pub row: usize,
    /// Zero-based grid column (`0..7`).
    pub col: usize,
}

/// UI Automation metadata snapshot for a [`CalendarDatePicker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarDatePickerUiaMetadata {
    /// Accessible control name.
    pub name: String,
    /// Current ISO-8601 selected date or placeholder string.
    pub value: String,
    /// Whether the calendar popup is currently expanded.
    pub expanded: bool,
    /// Currently keyboard-focused date inside the calendar grid.
    pub focused_date: CalendarDate,
    /// Visible month heading (e.g., `"February 2024"`).
    pub visible_month_label: String,
    /// Optional minimum selectable date.
    pub min_date: Option<CalendarDate>,
    /// Optional maximum selectable date.
    pub max_date: Option<CalendarDate>,
}

/// Interactive Fluent 2 `CalendarDatePicker` controller state.
///
/// # Examples
///
/// ```
/// use forge_ui_core::{KeyEvent, Modifiers};
/// use forge_ui_fluent::{CalendarDate, CalendarDatePicker};
///
/// let feb28 = CalendarDate::new(2024, 2, 28).unwrap_or(CalendarDate::MIN);
/// let mut picker = CalendarDatePicker::new("Release Date", feb28);
/// assert!(picker.open_popup());
/// assert!(picker.handle_key(KeyEvent::Right(Modifiers::NONE)));
/// assert_eq!(picker.focused_date.format_iso(), "2024-02-29");
/// assert!(picker.handle_key(KeyEvent::Enter));
/// assert_eq!(picker.selected_date, CalendarDate::new(2024, 2, 29));
/// assert!(!picker.is_open());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarDatePicker {
    /// Accessible control label.
    pub label: String,
    /// Placeholder text displayed when no date is selected.
    pub placeholder: String,
    /// Committed selected date, if any.
    pub selected_date: Option<CalendarDate>,
    /// Active keyboard-focused date inside the calendar popup.
    pub focused_date: CalendarDate,
    /// Currently displayed calendar year.
    pub visible_year: i32,
    /// Currently displayed calendar month (`1..=12`).
    pub visible_month: u8,
    /// Optional inclusive lower date bound.
    pub min_date: Option<CalendarDate>,
    /// Optional inclusive upper date bound.
    pub max_date: Option<CalendarDate>,
    /// First weekday column shown in the 6x7 calendar grid (defaults to [`Weekday::Sunday`]).
    pub first_day_of_week: Weekday,
    /// Whether the calendar popup flyout is open.
    pub open: bool,
    /// Whether the control accepts pointer and keyboard interaction.
    pub enabled: bool,
}

impl CalendarDatePicker {
    /// Creates an enabled, collapsed [`CalendarDatePicker`] with `initial_date` selected
    /// and focused.
    pub fn new(label: impl Into<String>, initial_date: CalendarDate) -> Self {
        Self {
            label: label.into(),
            placeholder: String::from("Pick a date"),
            selected_date: Some(initial_date),
            focused_date: initial_date,
            visible_year: initial_date.year,
            visible_month: initial_date.month,
            min_date: None,
            max_date: None,
            first_day_of_week: Weekday::Sunday,
            open: false,
            enabled: true,
        }
    }

    /// Creates a picker with no initial selection while anchoring the initial calendar view
    /// on `anchor_date`.
    pub fn unselected(label: impl Into<String>, anchor_date: CalendarDate) -> Self {
        let mut picker = Self::new(label, anchor_date);
        picker.selected_date = None;
        picker
    }

    /// Sets the placeholder text displayed when `selected_date` is `None`.
    #[must_use]
    pub fn with_placeholder(mut self, placeholder: impl Into<String>) -> Self {
        self.placeholder = placeholder.into();
        self
    }

    /// Configures optional inclusive `[min_date, max_date]` bounds, swapping reversed bounds
    /// safely and clamping any active selection/focus into the valid range.
    #[must_use]
    pub fn with_bounds(
        mut self,
        min_date: Option<CalendarDate>,
        max_date: Option<CalendarDate>,
    ) -> Self {
        self.set_bounds(min_date, max_date);
        self
    }

    /// Sets the first column weekday of the 6x7 calendar grid.
    #[must_use]
    pub const fn with_first_day_of_week(mut self, first_day: Weekday) -> Self {
        self.first_day_of_week = first_day;
        self
    }

    /// Sets whether the picker is enabled.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Updates `[min_date, max_date]` bounds (normalizing if `min > max`) and clamps
    /// `selected_date` and `focused_date` into the active range.
    pub fn set_bounds(&mut self, min_date: Option<CalendarDate>, max_date: Option<CalendarDate>) {
        let (min_d, max_d) = match (min_date, max_date) {
            (Some(lo), Some(hi)) if lo > hi => (Some(hi), Some(lo)),
            other => other,
        };
        self.min_date = min_d;
        self.max_date = max_d;
        self.focused_date = self.clamp_date(self.focused_date);
        if let Some(selected) = self.selected_date {
            self.selected_date = Some(self.clamp_date(selected));
        }
        self.sync_visible_to_focused();
    }

    /// Returns `true` when `date` satisfies configured `[min_date, max_date]` bounds.
    pub fn is_date_allowed(&self, date: CalendarDate) -> bool {
        let above_min = self.min_date.is_none_or(|min_d| date >= min_d);
        let below_max = self.max_date.is_none_or(|max_d| date <= max_d);
        above_min && below_max
    }

    /// Clamps `date` into the configured `[min_date, max_date]` range.
    pub fn clamp_date(&self, mut date: CalendarDate) -> CalendarDate {
        if let Some(min_d) = self.min_date
            && date < min_d
        {
            date = min_d;
        }
        if let Some(max_d) = self.max_date
            && date > max_d
        {
            date = max_d;
        }
        date
    }

    /// Returns `true` when the calendar popup is open.
    pub const fn is_open(&self) -> bool {
        self.open
    }

    /// Opens the calendar popup, synchronizing `focused_date` and visible month to the
    /// current selection if one exists.
    pub fn open_popup(&mut self) -> bool {
        if !self.enabled || self.open {
            return false;
        }
        self.open = true;
        if let Some(selected) = self.selected_date {
            self.focused_date = self.clamp_date(selected);
        } else {
            self.focused_date = self.clamp_date(self.focused_date);
        }
        self.sync_visible_to_focused();
        true
    }

    /// Closes the calendar popup without altering `selected_date` (cancel semantics).
    pub fn close_popup(&mut self) -> bool {
        if !self.open {
            return false;
        }
        self.open = false;
        if let Some(selected) = self.selected_date {
            self.focused_date = self.clamp_date(selected);
            self.sync_visible_to_focused();
        }
        true
    }

    /// Toggles the calendar popup open or closed.
    pub fn toggle_popup(&mut self) -> bool {
        if self.open {
            self.close_popup()
        } else {
            self.open_popup()
        }
    }

    /// Commits `date` as `selected_date` and closes the popup, rejecting out-of-range dates
    /// by returning `false`.
    pub fn select_date(&mut self, date: CalendarDate) -> bool {
        if !self.enabled || !self.is_date_allowed(date) {
            return false;
        }
        let changed = self.selected_date != Some(date) || self.open;
        self.selected_date = Some(date);
        self.focused_date = date;
        self.sync_visible_to_focused();
        self.open = false;
        changed
    }

    /// Parses an ISO-8601 `yyyy-MM-dd` string and commits it as `selected_date`.
    ///
    /// # Errors
    ///
    /// Returns [`CalendarDateError`] if parsing fails or the parsed date lies outside
    /// `[min_date, max_date]`.
    pub fn try_select_iso(&mut self, input: &str) -> Result<CalendarDate, CalendarDateError> {
        let parsed = CalendarDate::parse_iso(input)?;
        if !self.is_date_allowed(parsed) {
            return Err(CalendarDateError::OutOfRange);
        }
        let _ = self.select_date(parsed);
        Ok(parsed)
    }

    /// Moves the visible calendar view (and focused date) backward by one month.
    pub fn prev_month(&mut self) -> bool {
        self.shift_months(-1)
    }

    /// Moves the visible calendar view (and focused date) forward by one month.
    pub fn next_month(&mut self) -> bool {
        self.shift_months(1)
    }

    /// Moves the visible calendar view (and focused date) backward by one year.
    pub fn prev_year(&mut self) -> bool {
        self.shift_months(-12)
    }

    /// Moves the visible calendar view (and focused date) forward by one year.
    pub fn next_year(&mut self) -> bool {
        self.shift_months(12)
    }

    /// Returns the human-readable heading for the visible month (e.g., `"February 2024"`).
    pub fn visible_month_label(&self) -> String {
        format!("{} {}", month_name(self.visible_month), self.visible_year)
    }

    /// Returns the formatted ISO-8601 selected date string, or `placeholder` when unselected.
    pub fn display_value(&self) -> String {
        self.selected_date
            .map_or_else(|| self.placeholder.clone(), CalendarDate::format_iso)
    }

    /// Returns the UI Automation metadata snapshot for this picker.
    pub fn uia_metadata(&self) -> CalendarDatePickerUiaMetadata {
        CalendarDatePickerUiaMetadata {
            name: self.label.clone(),
            value: self.display_value(),
            expanded: self.open,
            focused_date: self.focused_date,
            visible_month_label: self.visible_month_label(),
            min_date: self.min_date,
            max_date: self.max_date,
        }
    }

    /// Generates the deterministic 6x7 (`42` cells) calendar grid for `(visible_year, visible_month)`.
    ///
    /// Guarantees:
    /// - Always produces exactly `42` cells (`6` rows x `7` columns) in strictly ascending
    ///   consecutive day order.
    /// - Marks leading days from the previous month, in-month days, trailing days from the
    ///   next month, selection, keyboard focus, and min/max disabled states accurately.
    pub fn calendar_grid(&self) -> Vec<CalendarGridCell> {
        let first_of_month = CalendarDate::new(self.visible_year, self.visible_month, 1)
            .unwrap_or(CalendarDate::MIN);
        let first_weekday = first_of_month.weekday().sunday_index();
        let start_weekday = self.first_day_of_week.sunday_index();
        let leading_days = i32::from((first_weekday + 7 - start_weekday) % 7);

        let start_date = first_of_month
            .add_days(-leading_days)
            .unwrap_or(CalendarDate::MIN);

        let mut cells = Vec::with_capacity(CALENDAR_GRID_CELLS);
        for index in 0..CALENDAR_GRID_CELLS {
            let offset = i32::try_from(index).unwrap_or(0);
            let date = start_date.add_days(offset).unwrap_or(CalendarDate::MAX);
            let in_current_month =
                date.year == self.visible_year && date.month == self.visible_month;
            let is_leading = !in_current_month && date < first_of_month;
            let is_trailing = !in_current_month && date > first_of_month;
            let is_selected = self.selected_date == Some(date);
            let is_focused = self.focused_date == date;
            let is_disabled = !self.enabled || !self.is_date_allowed(date);

            cells.push(CalendarGridCell {
                date,
                in_current_month,
                is_leading,
                is_trailing,
                is_selected,
                is_focused,
                is_disabled,
                row: index / CALENDAR_GRID_COLS,
                col: index % CALENDAR_GRID_COLS,
            });
        }
        cells
    }

    /// Processes keyboard interaction for the picker:
    /// - When closed: `Enter`, `Space`, or `Alt+Down` opens the popup.
    /// - When open: `Left`/`Right` (±1 day), `Up`/`Down` (±7 days), `PageUp`/`PageDown`
    ///   (±1 month, or ±1 year with `Shift`), `Home`/`End` (first/last day of visible month),
    ///   `Enter`/`Space` (commit focused date), `Escape` (cancel & close).
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if !self.enabled {
            return false;
        }
        if !self.open {
            return match key {
                KeyEvent::Enter | KeyEvent::Space => self.open_popup(),
                KeyEvent::Down(mods) if mods.alt => self.open_popup(),
                _ => false,
            };
        }

        match key {
            KeyEvent::Left(_) => self.shift_days(-1),
            KeyEvent::Right(_) => self.shift_days(1),
            KeyEvent::Up(_) => self.shift_days(-7),
            KeyEvent::Down(_) => self.shift_days(7),
            KeyEvent::PageUp(mods) => {
                if mods.shift {
                    self.prev_year()
                } else {
                    self.prev_month()
                }
            }
            KeyEvent::PageDown(mods) => {
                if mods.shift {
                    self.next_year()
                } else {
                    self.next_month()
                }
            }
            KeyEvent::Home(_) => {
                let first = CalendarDate::new(self.visible_year, self.visible_month, 1)
                    .unwrap_or(self.focused_date);
                self.move_focus_to(first)
            }
            KeyEvent::End(_) => {
                let last_day = days_in_month(self.visible_year, self.visible_month);
                let last = CalendarDate::new(self.visible_year, self.visible_month, last_day)
                    .unwrap_or(self.focused_date);
                self.move_focus_to(last)
            }
            KeyEvent::Enter | KeyEvent::Space => self.select_date(self.focused_date),
            KeyEvent::Escape => self.close_popup(),
            _ => false,
        }
    }

    fn shift_days(&mut self, delta_days: i32) -> bool {
        let Some(candidate) = self.focused_date.add_days(delta_days) else {
            return false;
        };
        self.move_focus_to(candidate)
    }

    fn shift_months(&mut self, delta_months: i32) -> bool {
        if !self.enabled {
            return false;
        }
        let Some(candidate) = self.focused_date.add_months(delta_months) else {
            return false;
        };
        self.move_focus_to(candidate)
    }

    fn move_focus_to(&mut self, candidate: CalendarDate) -> bool {
        let target = self.clamp_date(candidate);
        let changed = target != self.focused_date
            || target.year != self.visible_year
            || target.month != self.visible_month;
        self.focused_date = target;
        self.sync_visible_to_focused();
        changed
    }

    const fn sync_visible_to_focused(&mut self) {
        self.visible_year = self.focused_date.year;
        self.visible_month = self.focused_date.month;
    }
}

#[cfg(test)]
mod tests {
    use forge_ui_core::Modifiers;

    use super::*;

    #[test]
    fn leap_year_rules_and_iso_round_trip() {
        assert!(!is_leap_year(1900));
        assert!(is_leap_year(2000));
        assert!(is_leap_year(2024));
        assert!(!is_leap_year(2023));
        assert!(!is_leap_year(2100));

        assert_eq!(days_in_month(1900, 2), 28);
        assert_eq!(days_in_month(2000, 2), 29);
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2023, 2), 28);
        assert_eq!(days_in_month(2024, 0), 0);
        assert_eq!(days_in_month(2024, 13), 0);

        let parsed = CalendarDate::parse_iso("2024-02-29");
        assert_eq!(
            parsed,
            Ok(CalendarDate {
                year: 2024,
                month: 2,
                day: 29
            })
        );
        if let Ok(date) = parsed {
            assert_eq!(date.format_iso(), "2024-02-29");
            assert_eq!(date.weekday(), Weekday::Thursday);
        }

        assert_eq!(
            CalendarDate::parse_iso("2023-02-29"),
            Err(CalendarDateError::InvalidDay)
        );
        assert_eq!(
            CalendarDate::parse_iso("1900-02-29"),
            Err(CalendarDateError::InvalidDay)
        );
        assert_eq!(
            CalendarDate::parse_iso("2024-2-29"),
            Err(CalendarDateError::InvalidFormat)
        );
    }

    #[test]
    fn grid_and_keyboard_navigation_respect_bounds() {
        let min_d = CalendarDate::new(2024, 2, 27).unwrap_or(CalendarDate::MIN);
        let max_d = CalendarDate::new(2024, 3, 2).unwrap_or(CalendarDate::MAX);
        let init = CalendarDate::new(2024, 2, 28).unwrap_or(CalendarDate::MIN);
        let mut picker =
            CalendarDatePicker::new("Due Date", init).with_bounds(Some(min_d), Some(max_d));

        let grid = picker.calendar_grid();
        assert_eq!(grid.len(), 42);
        assert_eq!(grid.iter().filter(|c| c.in_current_month).count(), 29);
        assert!(grid.iter().any(|c| c.is_selected && c.date == init));

        assert!(picker.handle_key(KeyEvent::Enter));
        assert!(picker.is_open());
        assert!(picker.handle_key(KeyEvent::Right(Modifiers::NONE)));
        assert_eq!(picker.focused_date.format_iso(), "2024-02-29");
        assert!(picker.handle_key(KeyEvent::Right(Modifiers::NONE)));
        assert_eq!(picker.focused_date.format_iso(), "2024-03-01");
        assert!(picker.handle_key(KeyEvent::Escape));
        assert!(!picker.is_open());
        assert_eq!(picker.selected_date, Some(init));
    }
}
