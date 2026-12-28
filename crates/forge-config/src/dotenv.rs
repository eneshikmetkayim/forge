//! Pure-safe `.env` configuration parser with exact 1-based line diagnostics.
//!
//! [`parse_dotenv`] supports:
//! - Blank lines and `#` full-line comments.
//! - Optional `export ` prefixes (for example `export APP_ENV=production`).
//! - Unquoted values with inline `#` comments outside quotes.
//! - Single-quoted literal values (`'...'`).
//! - Double-quoted values (`"..."`) supporting `\n`, `\r`, `\t`, `\"`, and `\\`
//!   escape sequences.
//! - Deterministic [`BTreeMap`] output and exact 1-based line numbers on syntax
//!   errors via [`DotEnvError`].

use core::fmt;
use std::collections::BTreeMap;

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError};
use serde::{Deserialize, Serialize};

/// Error code for `.env` syntax errors returned when converting [`DotEnvError`]
/// into [`ForgeError`].
pub const ERR_CONFIG_DOTENV_PARSE: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 106);

/// Syntax error reported by [`parse_dotenv`] with an exact 1-based line number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DotEnvError {
    /// Exact 1-based line number where the syntax error occurred.
    pub line: usize,
    /// Human-readable description of the syntax violation.
    pub message: String,
}

impl DotEnvError {
    /// Creates a new [`DotEnvError`] at 1-based `line`.
    pub fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for DotEnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "dotenv syntax error at line {}: {}",
            self.line, self.message
        )
    }
}

impl std::error::Error for DotEnvError {}

impl From<DotEnvError> for ForgeError {
    fn from(err: DotEnvError) -> Self {
        Self::new(ERR_CONFIG_DOTENV_PARSE, err.to_string())
            .with_context(format!("line {}", err.line))
    }
}

/// Parses `.env`-formatted text into a deterministically ordered `BTreeMap` of
/// `(key, value)` pairs.
///
/// Later definitions of the same key override earlier ones.
///
/// # Errors
///
/// Returns [`DotEnvError`] with the exact 1-based line number if any line has
/// invalid syntax (missing `=`, invalid key name, unterminated single/double
/// quotes, invalid escape sequence, or unexpected trailing tokens after a
/// closing quote).
pub fn parse_dotenv(input: &str) -> Result<BTreeMap<String, String>, DotEnvError> {
    let mut entries = BTreeMap::new();
    let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);

    for (idx, raw_line) in stripped.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim_start_matches([' ', '\t']);

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let after_export = strip_export_prefix(trimmed);
        let Some((raw_key, raw_val)) = after_export.split_once('=') else {
            return Err(DotEnvError::new(
                line_no,
                "expected 'KEY=VALUE' assignment (missing '=')",
            ));
        };

        let key = raw_key.trim();
        validate_key(key, line_no)?;

        let value = parse_value(raw_val, line_no)?;
        entries.insert(key.to_owned(), value);
    }

    Ok(entries)
}

fn strip_export_prefix(line: &str) -> &str {
    if let Some(rest) = line.strip_prefix("export")
        && let Some(first) = rest.chars().next()
        && (first == ' ' || first == '\t')
    {
        return rest.trim_start_matches([' ', '\t']);
    }
    line
}

fn validate_key(key: &str, line_no: usize) -> Result<(), DotEnvError> {
    if key.is_empty() {
        return Err(DotEnvError::new(line_no, "empty key before '='"));
    }

    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return Err(DotEnvError::new(line_no, "empty key before '='"));
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(DotEnvError::new(
            line_no,
            format!("invalid key '{key}': must start with an ASCII letter or '_'"),
        ));
    }

    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-') {
        return Err(DotEnvError::new(
            line_no,
            format!("invalid key '{key}': contains disallowed characters"),
        ));
    }

    Ok(())
}

fn parse_value(raw: &str, line_no: usize) -> Result<String, DotEnvError> {
    let trimmed_start = raw.trim_start_matches([' ', '\t']);
    if let Some(rest) = trimmed_start.strip_prefix('\'') {
        parse_single_quoted(rest, line_no)
    } else if let Some(rest) = trimmed_start.strip_prefix('"') {
        parse_double_quoted(rest, line_no)
    } else {
        Ok(parse_unquoted(trimmed_start))
    }
}

fn parse_single_quoted(rest: &str, line_no: usize) -> Result<String, DotEnvError> {
    let Some((inner, trailing)) = rest.split_once('\'') else {
        return Err(DotEnvError::new(
            line_no,
            "unterminated single-quoted value",
        ));
    };
    validate_trailing_after_quote(trailing, line_no)?;
    Ok(inner.to_owned())
}

fn parse_double_quoted(rest: &str, line_no: usize) -> Result<String, DotEnvError> {
    let mut out = String::with_capacity(rest.len());
    let mut chars = rest.char_indices();

    while let Some((pos, ch)) = chars.next() {
        match ch {
            '"' => {
                let trailing = &rest[pos + ch.len_utf8()..];
                validate_trailing_after_quote(trailing, line_no)?;
                return Ok(out);
            }
            '\\' => {
                let Some((_, escaped)) = chars.next() else {
                    return Err(DotEnvError::new(
                        line_no,
                        "unterminated escape sequence in double-quoted value",
                    ));
                };
                match escaped {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    other => {
                        return Err(DotEnvError::new(
                            line_no,
                            format!(
                                "unsupported escape sequence '\\{other}' in double-quoted value"
                            ),
                        ));
                    }
                }
            }
            other => out.push(other),
        }
    }

    Err(DotEnvError::new(
        line_no,
        "unterminated double-quoted value",
    ))
}

fn validate_trailing_after_quote(trailing: &str, line_no: usize) -> Result<(), DotEnvError> {
    let trimmed = trailing.trim_start_matches([' ', '\t']);
    if trimmed.is_empty() || trimmed.starts_with('#') {
        Ok(())
    } else {
        Err(DotEnvError::new(
            line_no,
            format!("unexpected trailing characters after closing quote: '{trimmed}'"),
        ))
    }
}

fn parse_unquoted(raw: &str) -> String {
    if raw.starts_with('#') {
        return String::new();
    }

    let mut prev_was_space = false;
    for (idx, ch) in raw.char_indices() {
        if ch == '#' && prev_was_space {
            return raw[..idx].trim_end_matches([' ', '\t']).to_owned();
        }
        prev_was_space = ch == ' ' || ch == '\t';
    }

    raw.trim_end_matches([' ', '\t']).to_owned()
}
