//! W3C Trace Context Level 1 (`traceparent` and `tracestate`) parser, validator,
//! and serializer.
//!
//! Strictly implements W3C Trace Context Level 1 rules:
//!
//! - `traceparent`: `<version>-<trace-id>-<parent-id>-<trace-flags>` where
//!   `version` is 2 lowercase hex digits (rejecting `ff`), `trace-id` is 32
//!   lowercase hex digits (rejecting all-zero), `parent-id` is 16 lowercase hex
//!   digits (rejecting all-zero), and `trace-flags` is 2 lowercase hex digits.
//!   Version `00` must be exactly 55 ASCII bytes.
//! - `tracestate`: comma-separated `key=value` list-members with at most 32
//!   entries, strict vendor / multi-tenant key validation, and printable ASCII
//!   value validation (excluding `,` and `=` and trailing space).

use core::fmt;
use core::str::FromStr;

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use serde::{Deserialize, Serialize};

/// Error code returned when parsing or constructing an invalid W3C Trace Context
/// (`traceparent` or `tracestate`).
pub const ERR_INVALID_TRACE_CONTEXT: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 503);

const TRACEPARENT_MIN_LEN: usize = 55;
const TRACE_ID_LEN: usize = 32;
const PARENT_ID_LEN: usize = 16;

/// Validated W3C Trace Context Level 1 `traceparent` header value.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct W3cTraceParent {
    version: u8,
    trace_id: String,
    parent_id: String,
    trace_flags: u8,
}

impl W3cTraceParent {
    /// W3C Trace Context Level 1 version byte (`00`).
    pub const VERSION_00: u8 = 0x00;
    /// Bitmask for the W3C `sampled` trace flag (`01`).
    pub const FLAG_SAMPLED: u8 = 0x01;

    /// Constructs a validated version `00` [`W3cTraceParent`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_TRACE_CONTEXT`] if `trace_id` or `parent_id` does
    /// not satisfy W3C Trace Context lowercase hex length and non-zero rules.
    pub fn new(
        trace_id: impl Into<String>,
        parent_id: impl Into<String>,
        sampled: bool,
    ) -> Result<Self> {
        let trace_id = trace_id.into();
        let parent_id = parent_id.into();
        validate_trace_id(&trace_id)?;
        validate_parent_id(&parent_id)?;
        let trace_flags = u8::from(sampled) * Self::FLAG_SAMPLED;
        Ok(Self {
            version: Self::VERSION_00,
            trace_id,
            parent_id,
            trace_flags,
        })
    }

    /// Parses and strictly validates a W3C `traceparent` header string.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_TRACE_CONTEXT`] if the version is `ff`, lengths or
    /// delimiters are wrong, uppercase/non-hex characters appear, or either
    /// `trace_id` or `parent_id` is all zeros.
    pub fn parse(input: &str) -> Result<Self> {
        if !input.is_ascii() {
            return Err(trace_error(
                "traceparent must contain only ASCII characters",
            ));
        }
        let bytes = input.as_bytes();
        if bytes.len() < TRACEPARENT_MIN_LEN {
            return Err(trace_error(format!(
                "traceparent length {} is shorter than required {TRACEPARENT_MIN_LEN} characters",
                bytes.len()
            )));
        }

        if bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' {
            return Err(trace_error(
                "traceparent fields must be separated by '-' delimiters at offsets 2, 35, and 52",
            ));
        }

        let version_str = &input[0..2];
        let trace_id = &input[3..35];
        let parent_id = &input[36..52];
        let flags_str = &input[53..55];

        let version = parse_lowercase_hex_u8(version_str, "version")?;
        if version == 0xff {
            return Err(trace_error(
                "traceparent version 'ff' is forbidden by W3C Trace Context",
            ));
        }

        if version == Self::VERSION_00 {
            if bytes.len() != TRACEPARENT_MIN_LEN {
                return Err(trace_error(format!(
                    "traceparent version '00' must be exactly {TRACEPARENT_MIN_LEN} characters, got {}",
                    bytes.len()
                )));
            }
        } else if bytes.len() > TRACEPARENT_MIN_LEN && bytes[TRACEPARENT_MIN_LEN] != b'-' {
            return Err(trace_error(
                "future traceparent versions with trailing fields must separate them with '-'",
            ));
        }

        validate_trace_id(trace_id)?;
        validate_parent_id(parent_id)?;
        let trace_flags = parse_lowercase_hex_u8(flags_str, "trace-flags")?;

        Ok(Self {
            version,
            trace_id: trace_id.to_owned(),
            parent_id: parent_id.to_owned(),
            trace_flags,
        })
    }

    /// Returns the numeric W3C version byte (typically `0x00`).
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Returns the 32-character lowercase hex `trace-id`.
    pub fn trace_id(&self) -> &str {
        &self.trace_id
    }

    /// Returns the 16-character lowercase hex `parent-id` (span ID).
    pub fn parent_id(&self) -> &str {
        &self.parent_id
    }

    /// Returns the raw 8-bit `trace-flags` value.
    pub const fn trace_flags(&self) -> u8 {
        self.trace_flags
    }

    /// Returns `true` if the W3C `sampled` flag (`0x01`) is set.
    pub const fn is_sampled(&self) -> bool {
        (self.trace_flags & Self::FLAG_SAMPLED) != 0
    }

    /// Creates a child [`W3cTraceParent`] preserving `trace_id` and `trace_flags`
    /// (including the `sampled` bit) while replacing `parent_id` with `new_parent_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_TRACE_CONTEXT`] if `new_parent_id` is invalid or all zeros.
    pub fn new_child_span(&self, new_parent_id: impl Into<String>) -> Result<Self> {
        let new_parent_id = new_parent_id.into();
        validate_parent_id(&new_parent_id)?;
        Ok(Self {
            version: Self::VERSION_00,
            trace_id: self.trace_id.clone(),
            parent_id: new_parent_id,
            trace_flags: self.trace_flags,
        })
    }

    /// Formats this context as a canonical W3C `traceparent` header value.
    pub fn to_header_value(&self) -> String {
        format!(
            "{:02x}-{}-{}-{:02x}",
            self.version, self.trace_id, self.parent_id, self.trace_flags
        )
    }
}

impl fmt::Display for W3cTraceParent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}-{}-{}-{:02x}",
            self.version, self.trace_id, self.parent_id, self.trace_flags
        )
    }
}

impl FromStr for W3cTraceParent {
    type Err = ForgeError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Validated W3C Trace Context Level 1 `tracestate` list-member collection.
///
/// Enforces the W3C limit of at most [`Self::MAX_ENTRIES`] (32) vendor entries,
/// valid simple (`vendor`) and multi-tenant (`tenant@vendor`) keys, and valid
/// printable ASCII values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct W3cTraceState {
    entries: Vec<(String, String)>,
}

impl W3cTraceState {
    /// Maximum number of list-members permitted by W3C Trace Context Level 1.
    pub const MAX_ENTRIES: usize = 32;

    /// Creates an empty [`W3cTraceState`].
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Parses and validates a W3C `tracestate` header string.
    ///
    /// Empty comma-separated segments are ignored per W3C Trace Context Level 1.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_TRACE_CONTEXT`] if any member is malformed, keys are
    /// duplicated or invalid, values contain illegal characters, or more than 32
    /// list-members are present.
    pub fn parse(input: &str) -> Result<Self> {
        let mut entries: Vec<(String, String)> = Vec::new();

        for raw_member in input.split(',') {
            let member = raw_member.trim_matches([' ', '\t']);
            if member.is_empty() {
                continue;
            }

            let Some((key, value)) = member.split_once('=') else {
                return Err(trace_error(format!(
                    "tracestate list-member '{member}' is missing '=' delimiter"
                )));
            };

            validate_tracestate_key(key)?;
            validate_tracestate_value(value)?;

            if entries.iter().any(|(existing, _)| existing == key) {
                return Err(trace_error(format!(
                    "duplicate tracestate key '{key}' is not permitted"
                )));
            }

            if entries.len() >= Self::MAX_ENTRIES {
                return Err(trace_error(format!(
                    "tracestate exceeds maximum of {} list-members",
                    Self::MAX_ENTRIES
                )));
            }

            entries.push((key.to_owned(), value.to_owned()));
        }

        Ok(Self { entries })
    }

    /// Inserts or updates a vendor `key=value` entry at the front of the list
    /// (most-recently-modified first, per W3C Trace Context Level 1 §3.3.1.2).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INVALID_TRACE_CONTEXT`] if `key` or `value` is invalid, or if
    /// inserting a new key would exceed [`Self::MAX_ENTRIES`] (32).
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) -> Result<()> {
        let key = key.into();
        let value = value.into();
        validate_tracestate_key(&key)?;
        validate_tracestate_value(&value)?;

        if let Some(pos) = self.entries.iter().position(|(k, _)| k == &key) {
            self.entries.remove(pos);
        } else if self.entries.len() >= Self::MAX_ENTRIES {
            return Err(trace_error(format!(
                "cannot add tracestate entry '{key}': maximum of {} list-members reached",
                Self::MAX_ENTRIES
            )));
        }

        self.entries.insert(0, (key, value));
        Ok(())
    }

    /// Removes `key` from the list and returns its previous value, if present.
    pub fn remove(&mut self, key: &str) -> Option<String> {
        let pos = self.entries.iter().position(|(k, _)| k == key)?;
        Some(self.entries.remove(pos).1)
    }

    /// Looks up the value associated with vendor `key`, if present.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Returns all `(key, value)` entries in canonical header order.
    pub fn entries(&self) -> &[(String, String)] {
        &self.entries
    }

    /// Returns the number of list-members currently stored.
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no list-members are stored.
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Formats all entries as a W3C `tracestate` header string (`k1=v1,k2=v2`).
    pub fn to_header_value(&self) -> String {
        let mut out = String::new();
        for (idx, (key, value)) in self.entries.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(key);
            out.push('=');
            out.push_str(value);
        }
        out
    }
}

impl fmt::Display for W3cTraceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_header_value())
    }
}

impl FromStr for W3cTraceState {
    type Err = ForgeError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

fn trace_error(message: impl Into<String>) -> ForgeError {
    ForgeError::new(ERR_INVALID_TRACE_CONTEXT, message)
}

const fn is_lowercase_hex_byte(b: u8) -> bool {
    b.is_ascii_digit() || matches!(b, b'a'..=b'f')
}

fn parse_lowercase_hex_u8(slice: &str, field_name: &str) -> Result<u8> {
    let bytes = slice.as_bytes();
    if bytes.len() != 2 || !bytes.iter().all(|&b| is_lowercase_hex_byte(b)) {
        return Err(trace_error(format!(
            "traceparent {field_name} '{slice}' must be 2 lowercase hexadecimal characters"
        )));
    }
    let hi = hex_nibble(bytes[0]);
    let lo = hex_nibble(bytes[1]);
    Ok((hi << 4) | lo)
}

const fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => 0,
    }
}

fn validate_trace_id(trace_id: &str) -> Result<()> {
    let bytes = trace_id.as_bytes();
    if bytes.len() != TRACE_ID_LEN {
        return Err(trace_error(format!(
            "traceparent trace_id must be {TRACE_ID_LEN} lowercase hex characters, got {}",
            bytes.len()
        )));
    }
    if !bytes.iter().all(|&b| is_lowercase_hex_byte(b)) {
        return Err(trace_error(
            "traceparent trace_id must contain only lowercase hexadecimal characters [0-9a-f]",
        ));
    }
    if bytes.iter().all(|&b| b == b'0') {
        return Err(trace_error("traceparent trace_id must not be all zeros"));
    }
    Ok(())
}

fn validate_parent_id(parent_id: &str) -> Result<()> {
    let bytes = parent_id.as_bytes();
    if bytes.len() != PARENT_ID_LEN {
        return Err(trace_error(format!(
            "traceparent parent_id must be {PARENT_ID_LEN} lowercase hex characters, got {}",
            bytes.len()
        )));
    }
    if !bytes.iter().all(|&b| is_lowercase_hex_byte(b)) {
        return Err(trace_error(
            "traceparent parent_id must contain only lowercase hexadecimal characters [0-9a-f]",
        ));
    }
    if bytes.iter().all(|&b| b == b'0') {
        return Err(trace_error("traceparent parent_id must not be all zeros"));
    }
    Ok(())
}

const fn is_valid_key_tail_byte(b: u8) -> bool {
    matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'*' | b'/')
}

fn validate_tracestate_key(key: &str) -> Result<()> {
    if key.is_empty() || !key.is_ascii() {
        return Err(trace_error("tracestate key must be non-empty ASCII"));
    }

    if let Some((tenant, system)) = key.split_once('@') {
        if system.contains('@') {
            return Err(trace_error(format!(
                "tracestate multi-tenant key '{key}' must contain only one '@'"
            )));
        }
        let tenant_bytes = tenant.as_bytes();
        let system_bytes = system.as_bytes();
        if tenant_bytes.is_empty() || tenant_bytes.len() > 241 {
            return Err(trace_error(format!(
                "tracestate tenant id in '{key}' must be 1..=241 characters"
            )));
        }
        if system_bytes.is_empty() || system_bytes.len() > 14 {
            return Err(trace_error(format!(
                "tracestate system id in '{key}' must be 1..=14 characters"
            )));
        }
        if !matches!(tenant_bytes[0], b'a'..=b'z' | b'0'..=b'9')
            || !tenant_bytes[1..].iter().all(|&b| is_valid_key_tail_byte(b))
        {
            return Err(trace_error(format!(
                "tracestate tenant id in '{key}' contains invalid characters"
            )));
        }
        if !system_bytes[0].is_ascii_lowercase()
            || !system_bytes[1..].iter().all(|&b| is_valid_key_tail_byte(b))
        {
            return Err(trace_error(format!(
                "tracestate system id in '{key}' contains invalid characters"
            )));
        }
        return Ok(());
    }

    let bytes = key.as_bytes();
    if bytes.len() > 256 {
        return Err(trace_error(format!(
            "tracestate simple key '{key}' exceeds 256 characters"
        )));
    }
    if !bytes[0].is_ascii_lowercase() || !bytes[1..].iter().all(|&b| is_valid_key_tail_byte(b)) {
        return Err(trace_error(format!(
            "tracestate simple key '{key}' must start with [a-z] and contain only [a-z0-9_*/-]"
        )));
    }
    Ok(())
}

fn validate_tracestate_value(value: &str) -> Result<()> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 {
        return Err(trace_error(
            "tracestate value must be between 1 and 256 ASCII characters",
        ));
    }
    for &b in bytes {
        if !(0x20..=0x7e).contains(&b) || b == b',' || b == b'=' {
            return Err(trace_error(format!(
                "tracestate value '{value}' contains illegal character"
            )));
        }
    }
    if bytes[bytes.len() - 1] == b' ' {
        return Err(trace_error(
            "tracestate value must not end with a space character",
        ));
    }
    Ok(())
}
