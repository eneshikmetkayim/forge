//! Pure-safe RFC 9110 §14 HTTP byte range (`Range` / `Content-Range`) parser,
//! resolver, and formatter for `forge-http`.
//!
//! Supports:
//! - Parsing `Range: bytes=...` headers into typed [`ByteRangeSpec`] entries
//!   (`FromTo(start, end)`, `FromStart(start)`, `Suffix(len)`).
//! - Resolving single byte ranges against a known representation length
//!   (`total_len`) into clamped, inclusive [`ResolvedByteRange`] coordinates.
//! - Formatting RFC 9110 `Content-Range` headers for both `206 Partial Content`
//!   (`bytes start-end/total`) and `416 Range Not Satisfiable` (`bytes */total`).

use core::fmt;

use forge_foundation::ForgeError;

use crate::{ERR_HTTP_INVALID_RANGE, ERR_HTTP_RANGE_NOT_SATISFIABLE};

/// A parsed single byte-range specifier from an RFC 9110 §14.1.2 `Range: bytes=...` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ByteRangeSpec {
    /// Inclusive range `start-end` (e.g., `bytes=0-499`).
    FromTo(u64, u64),
    /// Open-ended range `start-` from `start` through the last byte (e.g., `bytes=500-`).
    FromStart(u64),
    /// Suffix-byte-range `-suffix_len` requesting the final `suffix_len` bytes (e.g., `bytes=-100`).
    Suffix(u64),
}

/// A validated, inclusive byte range resolved against a concrete `total_len`.
///
/// Guarantees `start <= end < total_len`, so [`Self::len`] is always at least `1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolvedByteRange {
    /// Zero-based inclusive first byte position.
    pub start: u64,
    /// Zero-based inclusive last byte position (`start <= end < total_len`).
    pub end: u64,
    /// Complete representation length in bytes (`total_len >= 1`).
    pub total_len: u64,
}

impl ResolvedByteRange {
    /// Returns the exact number of bytes covered by this resolved range (`end - start + 1`).
    pub const fn len(&self) -> u64 {
        (self.end - self.start) + 1
    }

    /// Always returns `false` because every valid resolved RFC 9110 byte range
    /// spans at least one byte.
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Formats the corresponding RFC 9110 `Content-Range` header value
    /// (`bytes start-end/total`).
    pub fn content_range(&self) -> String {
        format_content_range(Some(*self), self.total_len)
    }

    /// Slices `data` according to this resolved byte range if `data.len()` is
    /// large enough to cover `start..=end`.
    pub fn slice<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        let start = usize::try_from(self.start).ok()?;
        let end = usize::try_from(self.end).ok()?;
        data.get(start..=end)
    }
}

/// Structured error returned when parsing or resolving an HTTP `Range` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeError {
    /// The `Range` header uses a unit other than `bytes` (e.g., `items=0-5`).
    UnsupportedUnit(String),
    /// The `Range` header syntax is malformed (missing `=`, non-digits, empty list, etc.).
    InvalidSyntax(String),
    /// The requested range cannot be satisfied against `total_len` (`416 Range Not Satisfiable`).
    Unsatisfiable {
        /// Complete representation length in bytes used to format `bytes */total`.
        total_len: u64,
    },
}

impl fmt::Display for RangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedUnit(unit) => {
                write!(f, "unsupported HTTP Range unit '{unit}'; expected 'bytes'")
            }
            Self::InvalidSyntax(msg) => write!(f, "invalid HTTP Range header syntax: {msg}"),
            Self::Unsatisfiable { total_len } => {
                write!(
                    f,
                    "requested byte range is not satisfiable for representation length {total_len}"
                )
            }
        }
    }
}

impl std::error::Error for RangeError {}

impl From<RangeError> for ForgeError {
    fn from(err: RangeError) -> Self {
        match &err {
            RangeError::Unsatisfiable { total_len } => {
                Self::new(ERR_HTTP_RANGE_NOT_SATISFIABLE, err.to_string())
                    .with_context(format_content_range(None, *total_len))
            }
            RangeError::UnsupportedUnit(_) | RangeError::InvalidSyntax(_) => {
                Self::new(ERR_HTTP_INVALID_RANGE, err.to_string())
            }
        }
    }
}

/// Parses an RFC 9110 §14.1.2 `Range` header value into one or more [`ByteRangeSpec`]s.
///
/// The range unit is matched ASCII case-insensitively (`bytes=`). Rejects
/// non-`bytes` units with [`RangeError::UnsupportedUnit`] and malformed range
/// sets (including empty ranges, non-digit offsets, and inverted `start > end`
/// ranges) with [`RangeError::InvalidSyntax`].
///
/// # Errors
///
/// Returns [`RangeError::UnsupportedUnit`] or [`RangeError::InvalidSyntax`] on
/// invalid input.
///
/// # Examples
///
/// ```
/// use forge_http::range::{ByteRangeSpec, parse_byte_range_header};
///
/// assert_eq!(
///     parse_byte_range_header("bytes=0-99, 200-, -50")?,
///     vec![
///         ByteRangeSpec::FromTo(0, 99),
///         ByteRangeSpec::FromStart(200),
///         ByteRangeSpec::Suffix(50),
///     ]
/// );
/// # Ok::<(), forge_http::range::RangeError>(())
/// ```
pub fn parse_byte_range_header(header_value: &str) -> Result<Vec<ByteRangeSpec>, RangeError> {
    let trimmed = header_value.trim();
    if trimmed.is_empty() {
        return Err(RangeError::InvalidSyntax(String::from(
            "Range header must not be empty",
        )));
    }

    let Some((raw_unit, raw_set)) = trimmed.split_once('=') else {
        return Err(RangeError::InvalidSyntax(String::from(
            "Range header is missing '=' separator",
        )));
    };

    let unit = raw_unit.trim();
    if unit.is_empty() {
        return Err(RangeError::InvalidSyntax(String::from(
            "Range header is missing range unit before '='",
        )));
    }
    if !unit.eq_ignore_ascii_case("bytes") {
        return Err(RangeError::UnsupportedUnit(unit.to_owned()));
    }

    let set = raw_set.trim();
    if set.is_empty() {
        return Err(RangeError::InvalidSyntax(String::from(
            "Range header byte-range-set must not be empty",
        )));
    }

    let mut specs = Vec::new();
    for raw_spec in set.split(',') {
        let part = raw_spec.trim();
        if part.is_empty() {
            return Err(RangeError::InvalidSyntax(String::from(
                "Range header contains an empty range-spec entry",
            )));
        }

        let Some((left, right)) = part.split_once('-') else {
            return Err(RangeError::InvalidSyntax(format!(
                "byte-range-spec '{part}' is missing '-' separator"
            )));
        };

        if right.contains('-') {
            return Err(RangeError::InvalidSyntax(format!(
                "byte-range-spec '{part}' contains multiple '-' separators"
            )));
        }

        let spec = match (left.is_empty(), right.is_empty()) {
            (true, true) => {
                return Err(RangeError::InvalidSyntax(String::from(
                    "byte-range-spec '-' must specify at least a start or suffix length",
                )));
            }
            (true, false) => {
                let suffix = parse_u64_digits(right, part)?;
                ByteRangeSpec::Suffix(suffix)
            }
            (false, true) => {
                let start = parse_u64_digits(left, part)?;
                ByteRangeSpec::FromStart(start)
            }
            (false, false) => {
                let start = parse_u64_digits(left, part)?;
                let end = parse_u64_digits(right, part)?;
                if start > end {
                    return Err(RangeError::InvalidSyntax(format!(
                        "byte-range-spec '{part}' has start ({start}) greater than end ({end})"
                    )));
                }
                ByteRangeSpec::FromTo(start, end)
            }
        };
        specs.push(spec);
    }

    Ok(specs)
}

/// Resolves a single [`ByteRangeSpec`] against a complete representation length
/// `total_len` per RFC 9110 §14.1.2.
///
/// - For `FromTo(start, end)`, clamps `end` to `total_len - 1` when `end >= total_len`.
/// - For `Suffix(len)`, clamps `start` to `0` when `len >= total_len`.
/// - Rejects `total_len == 0`, `start >= total_len`, `start > end`, and `Suffix(0)`
///   with [`RangeError::Unsatisfiable`].
///
/// # Errors
///
/// Returns [`RangeError::Unsatisfiable`] if the range cannot be satisfied.
///
/// # Examples
///
/// ```
/// use forge_http::range::{ByteRangeSpec, ResolvedByteRange, resolve_single_range};
///
/// let r = resolve_single_range(ByteRangeSpec::FromTo(5, 999), 10)?;
/// assert_eq!(r, ResolvedByteRange { start: 5, end: 9, total_len: 10 });
/// assert_eq!(r.len(), 5);
/// # Ok::<(), forge_http::range::RangeError>(())
/// ```
pub fn resolve_single_range(
    spec: ByteRangeSpec,
    total_len: u64,
) -> Result<ResolvedByteRange, RangeError> {
    if total_len == 0 {
        return Err(RangeError::Unsatisfiable { total_len: 0 });
    }

    let last_byte = total_len - 1;
    match spec {
        ByteRangeSpec::FromTo(start, end) => {
            if start > end || start >= total_len {
                return Err(RangeError::Unsatisfiable { total_len });
            }
            Ok(ResolvedByteRange {
                start,
                end: end.min(last_byte),
                total_len,
            })
        }
        ByteRangeSpec::FromStart(start) => {
            if start >= total_len {
                return Err(RangeError::Unsatisfiable { total_len });
            }
            Ok(ResolvedByteRange {
                start,
                end: last_byte,
                total_len,
            })
        }
        ByteRangeSpec::Suffix(suffix_len) => {
            if suffix_len == 0 {
                return Err(RangeError::Unsatisfiable { total_len });
            }
            let start = total_len.saturating_sub(suffix_len);
            Ok(ResolvedByteRange {
                start,
                end: last_byte,
                total_len,
            })
        }
    }
}

/// Formats an RFC 9110 §14.4 `Content-Range` header value:
/// - `Some(range)` -> `"bytes <start>-<end>/<total>"` (for `206 Partial Content`)
/// - `None` -> `"bytes */<total>"` (for `416 Range Not Satisfiable`)
///
/// # Examples
///
/// ```
/// use forge_http::range::{ResolvedByteRange, format_content_range};
///
/// let r = ResolvedByteRange { start: 0, end: 9, total_len: 100 };
/// assert_eq!(format_content_range(Some(r), 100), "bytes 0-9/100");
/// assert_eq!(format_content_range(None, 100), "bytes */100");
/// ```
pub fn format_content_range(resolved: Option<ResolvedByteRange>, total_len: u64) -> String {
    match resolved {
        Some(range) => format!("bytes {}-{}/{}", range.start, range.end, range.total_len),
        None => format!("bytes */{total_len}"),
    }
}

fn parse_u64_digits(raw: &str, full_spec: &str) -> Result<u64, RangeError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RangeError::InvalidSyntax(format!(
            "byte-range-spec '{full_spec}' contains non-digit byte offset '{raw}'"
        )));
    }
    raw.parse::<u64>().map_err(|_| {
        RangeError::InvalidSyntax(format!(
            "byte-range-spec '{full_spec}' offset '{raw}' overflows u64"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_valid_rfc9110_byte_range_forms() -> Result<(), RangeError> {
        assert_eq!(
            parse_byte_range_header("bytes=0-499")?,
            vec![ByteRangeSpec::FromTo(0, 499)]
        );
        assert_eq!(
            parse_byte_range_header("BYTES=500-")?,
            vec![ByteRangeSpec::FromStart(500)]
        );
        assert_eq!(
            parse_byte_range_header("bytes=-128")?,
            vec![ByteRangeSpec::Suffix(128)]
        );
        assert_eq!(
            parse_byte_range_header("bytes=0-0, 10-20, 30-, -5")?,
            vec![
                ByteRangeSpec::FromTo(0, 0),
                ByteRangeSpec::FromTo(10, 20),
                ByteRangeSpec::FromStart(30),
                ByteRangeSpec::Suffix(5),
            ]
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_syntax_and_unsupported_units() {
        assert!(matches!(
            parse_byte_range_header("items=0-5"),
            Err(RangeError::UnsupportedUnit(u)) if u == "items"
        ));
        for bad in [
            "",
            "bytes",
            "bytes=",
            "bytes=-",
            "bytes=10-5",
            "bytes=0-1-2",
            "bytes=abc-10",
            "bytes=0-10,",
            "bytes=0- 10",
            "=0-5",
        ] {
            assert!(
                matches!(
                    parse_byte_range_header(bad),
                    Err(RangeError::InvalidSyntax(_))
                ),
                "expected InvalidSyntax for '{bad}'"
            );
        }
    }

    #[test]
    fn resolves_single_ranges_with_clamping_and_unsatisfiable_bounds() -> Result<(), RangeError> {
        let data = b"0123456789";

        let r1 = resolve_single_range(ByteRangeSpec::FromTo(2, 5), 10)?;
        assert_eq!(r1.start, 2);
        assert_eq!(r1.end, 5);
        assert_eq!(r1.len(), 4);
        assert_eq!(r1.slice(data), Some(&b"2345"[..]));
        assert_eq!(format_content_range(Some(r1), 10), "bytes 2-5/10");

        // Clamps end beyond total_len
        let r2 = resolve_single_range(ByteRangeSpec::FromTo(7, 999), 10)?;
        assert_eq!(
            r2,
            ResolvedByteRange {
                start: 7,
                end: 9,
                total_len: 10
            }
        );
        assert_eq!(r2.slice(data), Some(&b"789"[..]));

        // Open-ended start
        let r3 = resolve_single_range(ByteRangeSpec::FromStart(6), 10)?;
        assert_eq!(
            r3,
            ResolvedByteRange {
                start: 6,
                end: 9,
                total_len: 10
            }
        );

        // Suffix shorter and longer than total_len
        let r4 = resolve_single_range(ByteRangeSpec::Suffix(3), 10)?;
        assert_eq!(
            r4,
            ResolvedByteRange {
                start: 7,
                end: 9,
                total_len: 10
            }
        );
        let r5 = resolve_single_range(ByteRangeSpec::Suffix(500), 10)?;
        assert_eq!(
            r5,
            ResolvedByteRange {
                start: 0,
                end: 9,
                total_len: 10
            }
        );

        // Unsatisfiable cases + 416 formatting
        assert_eq!(
            resolve_single_range(ByteRangeSpec::FromStart(10), 10),
            Err(RangeError::Unsatisfiable { total_len: 10 })
        );
        assert_eq!(
            resolve_single_range(ByteRangeSpec::FromTo(10, 20), 10),
            Err(RangeError::Unsatisfiable { total_len: 10 })
        );
        assert_eq!(
            resolve_single_range(ByteRangeSpec::FromTo(8, 3), 10),
            Err(RangeError::Unsatisfiable { total_len: 10 })
        );
        assert_eq!(
            resolve_single_range(ByteRangeSpec::Suffix(0), 10),
            Err(RangeError::Unsatisfiable { total_len: 10 })
        );
        assert_eq!(
            resolve_single_range(ByteRangeSpec::FromTo(0, 0), 0),
            Err(RangeError::Unsatisfiable { total_len: 0 })
        );
        assert_eq!(format_content_range(None, 10), "bytes */10");
        assert_eq!(format_content_range(None, 0), "bytes */0");
        Ok(())
    }
}
