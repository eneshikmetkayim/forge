//! RFC 6265 / RFC 6265bis secure HTTP cookie parser and `Set-Cookie` builder.
//!
//! Enforces strict validation against header injection (control characters,
//! `CRLF`, semicolons, and whitespace) as well as modern browser security
//! invariants:
//!
//! - `SameSite=None` requires `Secure`.
//! - `__Secure-` cookie prefix requires `Secure`.
//! - `__Host-` cookie prefix requires `Secure`, `Path=/`, and NO `Domain`.

use core::fmt::{self, Write as _};

use forge_foundation::{ForgeError, Result};

use crate::ERR_HTTP_INVALID_COOKIE;

/// RFC 6265bis `SameSite` cookie attribute policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SameSite {
    /// Cookie is sent only in first-party contexts (`SameSite=Strict`).
    Strict,
    /// Cookie is sent on top-level cross-site navigations (`SameSite=Lax`).
    Lax,
    /// Cookie is sent on cross-site requests; requires `Secure` (`SameSite=None`).
    None,
}

impl SameSite {
    /// Returns the canonical `Set-Cookie` attribute value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Lax => "Lax",
            Self::None => "None",
        }
    }
}

impl fmt::Display for SameSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Incoming HTTP `Cookie` name/value pair parsed from a request `Cookie` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cookie {
    /// Cookie name token.
    pub name: String,
    /// Cookie value.
    pub value: String,
}

impl Cookie {
    /// Constructs a validated [`Cookie`] pair.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_INVALID_COOKIE`] if `name` or `value` violates RFC 6265 syntax.
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Result<Self> {
        let name = name.into();
        let value = value.into();
        validate_cookie_name(&name)?;
        validate_cookie_value(&value)?;
        Ok(Self { name, value })
    }
}

/// Outgoing RFC 6265 `Set-Cookie` builder and parsed representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetCookie {
    name: String,
    value: String,
    http_only: bool,
    secure: bool,
    same_site: Option<SameSite>,
    max_age: Option<i64>,
    path: Option<String>,
    domain: Option<String>,
}

impl SetCookie {
    /// Creates a new [`SetCookie`] builder for `name` and `value`.
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            http_only: false,
            secure: false,
            same_site: None,
            max_age: None,
            path: None,
            domain: None,
        }
    }

    /// Sets the `HttpOnly` attribute.
    #[must_use]
    pub const fn http_only(mut self, enabled: bool) -> Self {
        self.http_only = enabled;
        self
    }

    /// Sets the `Secure` attribute.
    #[must_use]
    pub const fn secure(mut self, enabled: bool) -> Self {
        self.secure = enabled;
        self
    }

    /// Sets the `SameSite` attribute.
    #[must_use]
    pub const fn same_site(mut self, same_site: SameSite) -> Self {
        self.same_site = Some(same_site);
        self
    }

    /// Sets the `Max-Age` attribute in seconds.
    #[must_use]
    pub const fn max_age(mut self, seconds: i64) -> Self {
        self.max_age = Some(seconds);
        self
    }

    /// Sets the `Path` attribute.
    #[must_use]
    pub fn path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// Sets the `Domain` attribute.
    #[must_use]
    pub fn domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }

    /// Returns the cookie name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the cookie value.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Returns whether `HttpOnly` is set.
    pub const fn is_http_only(&self) -> bool {
        self.http_only
    }

    /// Returns whether `Secure` is set.
    pub const fn is_secure(&self) -> bool {
        self.secure
    }

    /// Returns the configured [`SameSite`] policy, if any.
    pub const fn get_same_site(&self) -> Option<SameSite> {
        self.same_site
    }

    /// Returns the configured `Max-Age` in seconds, if any.
    pub const fn get_max_age(&self) -> Option<i64> {
        self.max_age
    }

    /// Returns the configured `Path` attribute, if any.
    pub fn get_path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// Returns the configured `Domain` attribute, if any.
    pub fn get_domain(&self) -> Option<&str> {
        self.domain.as_deref()
    }

    /// Validates all cookie syntax and RFC 6265bis security invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_INVALID_COOKIE`] if any name, value, attribute, or
    /// security prefix invariant (`SameSite=None`, `__Secure-`, `__Host-`) is violated.
    pub fn validate(&self) -> Result<()> {
        validate_cookie_name(&self.name)?;
        validate_cookie_value(&self.value)?;

        if let Some(path) = &self.path {
            validate_cookie_path(path)?;
        }
        if let Some(domain) = &self.domain {
            validate_cookie_domain(domain)?;
        }

        if self.same_site == Some(SameSite::None) && !self.secure {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_COOKIE,
                "cookie with SameSite=None must also set the Secure attribute",
            )
            .with_context(self.name.clone()));
        }

        if self.name.starts_with("__Secure-") && !self.secure {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_COOKIE,
                "cookie with `__Secure-` prefix must set the Secure attribute",
            )
            .with_context(self.name.clone()));
        }

        if self.name.starts_with("__Host-") {
            if !self.secure {
                return Err(ForgeError::new(
                    ERR_HTTP_INVALID_COOKIE,
                    "cookie with `__Host-` prefix must set the Secure attribute",
                )
                .with_context(self.name.clone()));
            }
            if self.path.as_deref() != Some("/") {
                return Err(ForgeError::new(
                    ERR_HTTP_INVALID_COOKIE,
                    "cookie with `__Host-` prefix must set Path=/",
                )
                .with_context(self.name.clone()));
            }
            if self.domain.is_some() {
                return Err(ForgeError::new(
                    ERR_HTTP_INVALID_COOKIE,
                    "cookie with `__Host-` prefix must not set a Domain attribute",
                )
                .with_context(self.name.clone()));
            }
        }

        Ok(())
    }

    /// Validates and formats this cookie as an RFC 6265 `Set-Cookie` header value.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_INVALID_COOKIE`] if [`Self::validate`] fails.
    pub fn to_header_value(&self) -> Result<String> {
        self.validate()?;

        let mut out = String::new();
        let _ = write!(out, "{}={}", self.name, self.value);
        if let Some(max_age) = self.max_age {
            let _ = write!(out, "; Max-Age={max_age}");
        }
        if let Some(domain) = &self.domain {
            let _ = write!(out, "; Domain={domain}");
        }
        if let Some(path) = &self.path {
            let _ = write!(out, "; Path={path}");
        }
        if self.secure {
            out.push_str("; Secure");
        }
        if self.http_only {
            out.push_str("; HttpOnly");
        }
        if let Some(same_site) = self.same_site {
            let _ = write!(out, "; SameSite={same_site}");
        }
        Ok(out)
    }
}

/// Parses an RFC 6265 HTTP request `Cookie` header value into validated [`Cookie`] pairs.
///
/// # Errors
///
/// Returns [`ERR_HTTP_INVALID_COOKIE`] if the header contains control characters,
/// malformed `name=value` segments, or invalid cookie tokens/values.
pub fn parse_cookie_header(raw: &str) -> Result<Vec<Cookie>> {
    reject_control_chars(raw, "Cookie header")?;

    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    let mut cookies = Vec::new();
    for segment in raw.split(';') {
        let trimmed = segment.trim_matches(|c| c == ' ' || c == '\t');
        if trimmed.is_empty() {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_COOKIE,
                "empty cookie segment in Cookie header",
            ));
        }

        let Some((name, raw_value)) = trimmed.split_once('=') else {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_COOKIE,
                format!("malformed cookie pair '{trimmed}': missing '='"),
            ));
        };

        validate_cookie_name(name)?;
        let value = strip_optional_cookie_quotes(raw_value)?;
        validate_cookie_value(value)?;

        cookies.push(Cookie {
            name: name.to_owned(),
            value: value.to_owned(),
        });
    }

    Ok(cookies)
}

/// Parses and validates an RFC 6265 `Set-Cookie` header value into a [`SetCookie`].
///
/// # Errors
///
/// Returns [`ERR_HTTP_INVALID_COOKIE`] if the header contains control characters,
/// malformed cookie pairs/attributes, or violates `SameSite=None`, `__Secure-`,
/// or `__Host-` invariants.
pub fn parse_set_cookie(raw: &str) -> Result<SetCookie> {
    reject_control_chars(raw, "Set-Cookie header")?;

    let mut parts = raw.split(';');
    let first = parts
        .next()
        .ok_or_else(|| ForgeError::new(ERR_HTTP_INVALID_COOKIE, "empty Set-Cookie header value"))?;

    let Some((name, raw_value)) = first.split_once('=') else {
        return Err(ForgeError::new(
            ERR_HTTP_INVALID_COOKIE,
            "malformed Set-Cookie header: missing '=' in cookie pair",
        ));
    };
    validate_cookie_name(name)?;
    let value = strip_optional_cookie_quotes(raw_value)?;
    validate_cookie_value(value)?;

    let mut cookie = SetCookie::new(name, value);

    for raw_attr in parts {
        let attr = raw_attr.trim_matches(' ');
        if attr.is_empty() {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_COOKIE,
                "empty attribute segment in Set-Cookie header",
            ));
        }

        if let Some((attr_name, attr_val)) = attr.split_once('=') {
            apply_valued_attribute(&mut cookie, attr_name, attr_val)?;
        } else {
            apply_flag_attribute(&mut cookie, attr)?;
        }
    }

    cookie.validate()?;
    Ok(cookie)
}

fn apply_flag_attribute(cookie: &mut SetCookie, attr_name: &str) -> Result<()> {
    if attr_name.eq_ignore_ascii_case("secure") {
        cookie.secure = true;
        Ok(())
    } else if attr_name.eq_ignore_ascii_case("httponly") {
        cookie.http_only = true;
        Ok(())
    } else {
        Err(ForgeError::new(
            ERR_HTTP_INVALID_COOKIE,
            format!("unsupported or malformed Set-Cookie flag attribute '{attr_name}'"),
        ))
    }
}

fn apply_valued_attribute(cookie: &mut SetCookie, attr_name: &str, attr_val: &str) -> Result<()> {
    if attr_name.eq_ignore_ascii_case("path") {
        validate_cookie_path(attr_val)?;
        cookie.path = Some(attr_val.to_owned());
        Ok(())
    } else if attr_name.eq_ignore_ascii_case("domain") {
        validate_cookie_domain(attr_val)?;
        cookie.domain = Some(attr_val.to_owned());
        Ok(())
    } else if attr_name.eq_ignore_ascii_case("max-age") {
        if attr_val.is_empty() || attr_val.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_COOKIE,
                format!("invalid Max-Age attribute value '{attr_val}'"),
            ));
        }
        let secs = attr_val.parse::<i64>().map_err(|err| {
            ForgeError::new(
                ERR_HTTP_INVALID_COOKIE,
                format!("invalid Max-Age integer '{attr_val}'"),
            )
            .with_source(err)
        })?;
        cookie.max_age = Some(secs);
        Ok(())
    } else if attr_name.eq_ignore_ascii_case("samesite") {
        let parsed = if attr_val.eq_ignore_ascii_case("strict") {
            SameSite::Strict
        } else if attr_val.eq_ignore_ascii_case("lax") {
            SameSite::Lax
        } else if attr_val.eq_ignore_ascii_case("none") {
            SameSite::None
        } else {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_COOKIE,
                format!("invalid SameSite attribute value '{attr_val}'"),
            ));
        };
        cookie.same_site = Some(parsed);
        Ok(())
    } else if attr_name.eq_ignore_ascii_case("expires") {
        if attr_val.is_empty() || attr_val.contains(';') {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_COOKIE,
                "invalid Expires attribute value",
            ));
        }
        Ok(())
    } else {
        Err(ForgeError::new(
            ERR_HTTP_INVALID_COOKIE,
            format!("unrecognized Set-Cookie attribute '{attr_name}'"),
        ))
    }
}

fn reject_control_chars(input: &str, label: &str) -> Result<()> {
    for byte in input.bytes() {
        if byte == b'\r' || byte == b'\n' || byte < 0x20 || byte == 0x7F {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_COOKIE,
                format!("{label} contains disallowed control character 0x{byte:02x}"),
            ));
        }
    }
    Ok(())
}

fn strip_optional_cookie_quotes(raw: &str) -> Result<&str> {
    if raw.starts_with('"') || raw.ends_with('"') {
        if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
            return Ok(&raw[1..raw.len() - 1]);
        }
        return Err(ForgeError::new(
            ERR_HTTP_INVALID_COOKIE,
            "unmatched double quote in cookie value",
        ));
    }
    Ok(raw)
}

fn validate_cookie_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(ForgeError::new(
            ERR_HTTP_INVALID_COOKIE,
            "cookie name must not be empty",
        ));
    }
    if !name.bytes().all(is_rfc_token_char) {
        return Err(ForgeError::new(
            ERR_HTTP_INVALID_COOKIE,
            format!("invalid cookie name '{name}'"),
        ));
    }
    Ok(())
}

fn validate_cookie_value(value: &str) -> Result<()> {
    if !value.bytes().all(is_cookie_octet) {
        return Err(ForgeError::new(
            ERR_HTTP_INVALID_COOKIE,
            "cookie value contains disallowed characters",
        ));
    }
    Ok(())
}

fn validate_cookie_path(path: &str) -> Result<()> {
    if path.is_empty() {
        return Err(ForgeError::new(
            ERR_HTTP_INVALID_COOKIE,
            "cookie Path attribute must not be empty",
        ));
    }
    for byte in path.bytes() {
        if byte <= 0x20 || byte >= 0x7F || byte == b';' {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_COOKIE,
                format!("cookie Path attribute '{path}' contains disallowed character"),
            ));
        }
    }
    Ok(())
}

fn validate_cookie_domain(domain: &str) -> Result<()> {
    if domain.is_empty() || domain == "." || domain.contains("..") {
        return Err(ForgeError::new(
            ERR_HTTP_INVALID_COOKIE,
            format!("invalid cookie Domain attribute '{domain}'"),
        ));
    }
    for byte in domain.bytes() {
        if !(byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-') {
            return Err(ForgeError::new(
                ERR_HTTP_INVALID_COOKIE,
                format!("cookie Domain attribute '{domain}' contains disallowed character"),
            ));
        }
    }
    Ok(())
}

const fn is_rfc_token_char(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'^' | b'_' | b'`'
            | b'a'..=b'z'
            | b'|' | b'~'
    )
}

const fn is_cookie_octet(b: u8) -> bool {
    matches!(
        b,
        0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E
    )
}
