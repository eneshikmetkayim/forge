//! Production HTTP security headers, Strict-Transport-Security (HSTS), and
//! fail-closed HTTPS redirect enforcement middleware for `forge-web`.
//!
//! Provides:
//! - [`HstsConfig`] (`Strict-Transport-Security` with configurable
//!   `max_age_secs`, `include_sub_domains`, and `preload`, emitted only on
//!   HTTPS requests, trusted `X-Forwarded-Proto: https` requests, or when
//!   `always_emit_hsts` is explicitly enabled).
//! - Defense-in-depth HTTP response headers:
//!   - `X-Content-Type-Options: nosniff`
//!   - `X-Frame-Options: DENY` (or `SAMEORIGIN`)
//!   - `Referrer-Policy: strict-origin-when-cross-origin`
//!   - Optional `Content-Security-Policy`, `Permissions-Policy`, and
//!     `Cross-Origin-Opener-Policy`
//! - Optional HTTPS redirect enforcement (`enforce_https_redirect`) returning
//!   `308 Permanent Redirect` (or `301 Moved Permanently`) to
//!   `https://<validated-host><path_and_query>`, exempting configured probe
//!   paths (default `/health/live` and `/health/ready`) and strictly rejecting
//!   missing, duplicate, malformed, or CRLF/open-redirect `Host` headers with
//!   `400 Bad Request`.

use core::task::{Context, Poll};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use forge_foundation::{ForgeError, Result};
use forge_http::{
    BoxHttpFuture, ERR_HTTP_BAD_REQUEST, HeaderMap, HeaderName, HeaderValue, HttpRequest,
    HttpResponse, StatusCode, header,
};
use tower::{Layer, Service};

use crate::ERR_WEB_INVALID_SECURITY_HEADERS;
use crate::health::{HEALTH_LIVE_PATH, HEALTH_READY_PATH};

/// Default HSTS `max-age` duration in seconds (1 year = `31_536_000`).
pub const DEFAULT_HSTS_MAX_AGE_SECS: u64 = 31_536_000;

/// Default `Referrer-Policy` header value.
pub const DEFAULT_REFERRER_POLICY: &str = "strict-origin-when-cross-origin";

const HEADER_X_CONTENT_TYPE_OPTIONS: &str = "x-content-type-options";
const HEADER_X_FRAME_OPTIONS: &str = "x-frame-options";
const HEADER_REFERRER_POLICY: &str = "referrer-policy";
const HEADER_CONTENT_SECURITY_POLICY: &str = "content-security-policy";
const HEADER_PERMISSIONS_POLICY: &str = "permissions-policy";
const HEADER_CROSS_ORIGIN_OPENER_POLICY: &str = "cross-origin-opener-policy";
const HEADER_X_FORWARDED_PROTO: &str = "x-forwarded-proto";
const MAX_HOST_LEN: usize = 253;

/// Configuration for RFC 6797 `Strict-Transport-Security` (HSTS) headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HstsConfig {
    /// Whether HSTS emission is enabled (default: `true`).
    pub enabled: bool,
    /// `max-age` directive in seconds (default: `31_536_000` / 1 year).
    pub max_age_secs: u64,
    /// Whether to append `; includeSubDomains` (default: `true`).
    pub include_sub_domains: bool,
    /// Whether to append `; preload` (default: `false`).
    pub preload: bool,
}

impl HstsConfig {
    /// Creates an [`HstsConfig`] with production-safe defaults (`max-age=31536000; includeSubDomains`).
    pub const fn new() -> Self {
        Self {
            enabled: true,
            max_age_secs: DEFAULT_HSTS_MAX_AGE_SECS,
            include_sub_domains: true,
            preload: false,
        }
    }

    /// Enables or disables HSTS header emission.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Sets the HSTS `max-age` duration in seconds.
    #[must_use]
    pub const fn with_max_age_secs(mut self, max_age_secs: u64) -> Self {
        self.max_age_secs = max_age_secs;
        self
    }

    /// Sets whether `includeSubDomains` is included.
    #[must_use]
    pub const fn with_include_sub_domains(mut self, include_sub_domains: bool) -> Self {
        self.include_sub_domains = include_sub_domains;
        self
    }

    /// Sets whether `preload` is included.
    #[must_use]
    pub const fn with_preload(mut self, preload: bool) -> Self {
        self.preload = preload;
        self
    }

    /// Formats the RFC 6797 `Strict-Transport-Security` header value.
    pub fn header_value(&self) -> String {
        let mut out = format!("max-age={}", self.max_age_secs);
        if self.include_sub_domains {
            out.push_str("; includeSubDomains");
        }
        if self.preload {
            out.push_str("; preload");
        }
        out
    }
}

impl Default for HstsConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Clickjacking defense policy emitted in `X-Frame-Options`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FrameOptions {
    /// Emit `X-Frame-Options: DENY` (default).
    #[default]
    Deny,
    /// Emit `X-Frame-Options: SAMEORIGIN`.
    SameOrigin,
    /// Omit `X-Frame-Options`.
    Disabled,
}

impl FrameOptions {
    /// Returns the HTTP header value string, or `None` when disabled.
    pub const fn as_header_str(self) -> Option<&'static str> {
        match self {
            Self::Deny => Some("DENY"),
            Self::SameOrigin => Some("SAMEORIGIN"),
            Self::Disabled => None,
        }
    }
}

/// HTTP redirect status code used when `enforce_https_redirect` redirects a
/// plaintext HTTP request to `https://`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpsRedirectStatus {
    /// `308 Permanent Redirect` (default; preserves HTTP method and body).
    #[default]
    PermanentRedirect308,
    /// `301 Moved Permanently`.
    MovedPermanently301,
}

impl HttpsRedirectStatus {
    /// Converts this policy into its HTTP [`StatusCode`].
    pub const fn status_code(self) -> StatusCode {
        match self {
            Self::PermanentRedirect308 => StatusCode::PERMANENT_REDIRECT,
            Self::MovedPermanently301 => StatusCode::MOVED_PERMANENTLY,
        }
    }
}

/// Configuration for [`SecurityHeadersMiddleware`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct SecurityHeadersConfig {
    /// `Strict-Transport-Security` (HSTS) directive settings.
    pub hsts: HstsConfig,
    /// When `true`, honors `X-Forwarded-Proto: https` from a trusted reverse
    /// proxy when deciding whether a request arrived over HTTPS (default: `false`).
    pub trust_forwarded_proto: bool,
    /// When `true`, emits `Strict-Transport-Security` on all responses even if
    /// the request did not carry an HTTPS scheme or trusted proxy header
    /// (default: `false`).
    pub always_emit_hsts: bool,
    /// Whether to emit `X-Content-Type-Options: nosniff` (default: `true`).
    pub x_content_type_options_nosniff: bool,
    /// `X-Frame-Options` policy (default: [`FrameOptions::Deny`]).
    pub frame_options: FrameOptions,
    /// Optional `Referrer-Policy` value (default: `Some("strict-origin-when-cross-origin")`).
    pub referrer_policy: Option<String>,
    /// Optional `Content-Security-Policy` value (default: `None`).
    pub content_security_policy: Option<String>,
    /// Optional `Permissions-Policy` value (default: `None`).
    pub permissions_policy: Option<String>,
    /// Optional `Cross-Origin-Opener-Policy` value (default: `None`).
    pub cross_origin_opener_policy: Option<String>,
    /// When `true`, redirects non-HTTPS requests (excluding
    /// `https_redirect_exempt_paths`) to `https://<validated-host><path>`
    /// (default: `false`).
    pub enforce_https_redirect: bool,
    /// Redirect status code used when `enforce_https_redirect` triggers
    /// (default: `308 Permanent Redirect`).
    pub https_redirect_status: HttpsRedirectStatus,
    /// Exact request paths exempt from HTTPS redirects (default:
    /// `["/health/live", "/health/ready"]`).
    pub https_redirect_exempt_paths: Vec<String>,
    /// Optional explicit allowlist of hostnames / `host:port` values permitted
    /// in HTTPS redirect `Location` headers (when empty, any syntactically
    /// validated `Host` header is accepted).
    pub allowed_redirect_hosts: Vec<String>,
}

impl Default for SecurityHeadersConfig {
    fn default() -> Self {
        Self {
            hsts: HstsConfig::default(),
            trust_forwarded_proto: false,
            always_emit_hsts: false,
            x_content_type_options_nosniff: true,
            frame_options: FrameOptions::Deny,
            referrer_policy: Some(String::from(DEFAULT_REFERRER_POLICY)),
            content_security_policy: None,
            permissions_policy: None,
            cross_origin_opener_policy: None,
            enforce_https_redirect: false,
            https_redirect_status: HttpsRedirectStatus::PermanentRedirect308,
            https_redirect_exempt_paths: vec![
                String::from(HEALTH_LIVE_PATH),
                String::from(HEALTH_READY_PATH),
            ],
            allowed_redirect_hosts: Vec::new(),
        }
    }
}

impl SecurityHeadersConfig {
    /// Creates a [`SecurityHeadersConfig`] with production defense-in-depth defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the [`HstsConfig`].
    #[must_use]
    pub const fn with_hsts(mut self, hsts: HstsConfig) -> Self {
        self.hsts = hsts;
        self
    }

    /// Sets the HSTS `max-age` directive in seconds.
    #[must_use]
    pub const fn with_hsts_max_age_secs(mut self, max_age_secs: u64) -> Self {
        self.hsts.max_age_secs = max_age_secs;
        self
    }

    /// Sets whether HSTS includes `includeSubDomains`.
    #[must_use]
    pub const fn with_hsts_include_sub_domains(mut self, include: bool) -> Self {
        self.hsts.include_sub_domains = include;
        self
    }

    /// Sets whether HSTS includes `preload`.
    #[must_use]
    pub const fn with_hsts_preload(mut self, preload: bool) -> Self {
        self.hsts.preload = preload;
        self
    }

    /// Enables or disables HSTS emission.
    #[must_use]
    pub const fn with_hsts_enabled(mut self, enabled: bool) -> Self {
        self.hsts.enabled = enabled;
        self
    }

    /// Configures whether `X-Forwarded-Proto: https` from a trusted proxy marks
    /// a request as HTTPS.
    #[must_use]
    pub const fn with_trust_forwarded_proto(mut self, trust: bool) -> Self {
        self.trust_forwarded_proto = trust;
        self
    }

    /// Configures whether `Strict-Transport-Security` is emitted unconditionally.
    #[must_use]
    pub const fn with_always_emit_hsts(mut self, always_emit: bool) -> Self {
        self.always_emit_hsts = always_emit;
        self
    }

    /// Enables or disables `X-Content-Type-Options: nosniff`.
    #[must_use]
    pub const fn with_nosniff(mut self, enabled: bool) -> Self {
        self.x_content_type_options_nosniff = enabled;
        self
    }

    /// Configures the `X-Frame-Options` directive.
    #[must_use]
    pub const fn with_frame_options(mut self, options: FrameOptions) -> Self {
        self.frame_options = options;
        self
    }

    /// Sets or clears the `Referrer-Policy` header value.
    #[must_use]
    pub fn with_referrer_policy(mut self, policy: Option<impl Into<String>>) -> Self {
        self.referrer_policy = policy.map(Into::into);
        self
    }

    /// Sets the `Content-Security-Policy` header value.
    #[must_use]
    pub fn with_content_security_policy(mut self, policy: impl Into<String>) -> Self {
        self.content_security_policy = Some(policy.into());
        self
    }

    /// Sets the `Permissions-Policy` header value.
    #[must_use]
    pub fn with_permissions_policy(mut self, policy: impl Into<String>) -> Self {
        self.permissions_policy = Some(policy.into());
        self
    }

    /// Sets the `Cross-Origin-Opener-Policy` header value.
    #[must_use]
    pub fn with_cross_origin_opener_policy(mut self, policy: impl Into<String>) -> Self {
        self.cross_origin_opener_policy = Some(policy.into());
        self
    }

    /// Enables or disables HTTP-to-HTTPS redirect enforcement on plaintext requests.
    #[must_use]
    pub const fn with_enforce_https_redirect(mut self, enforce: bool) -> Self {
        self.enforce_https_redirect = enforce;
        self
    }

    /// Selects the redirect status code (`308 Permanent Redirect` or `301 Moved Permanently`).
    #[must_use]
    pub const fn with_https_redirect_status(mut self, status: HttpsRedirectStatus) -> Self {
        self.https_redirect_status = status;
        self
    }

    /// Replaces the list of request paths exempt from HTTPS redirect enforcement.
    #[must_use]
    pub fn with_https_redirect_exempt_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.https_redirect_exempt_paths = paths.into_iter().map(Into::into).collect();
        self
    }

    /// Sets an explicit host allowlist permitted for HTTPS redirect `Location` headers.
    #[must_use]
    pub fn with_allowed_redirect_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_redirect_hosts = hosts.into_iter().map(Into::into).collect();
        self
    }

    /// Validates all configured security header values to prevent header/CRLF
    /// injection.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_WEB_INVALID_SECURITY_HEADERS`] if any configured header
    /// value is empty or contains invalid HTTP header bytes (such as CR/LF).
    pub fn validate(&self) -> Result<()> {
        if let Some(ref val) = self.referrer_policy {
            validate_header_value(HEADER_REFERRER_POLICY, val)?;
        }
        if let Some(ref val) = self.content_security_policy {
            validate_header_value(HEADER_CONTENT_SECURITY_POLICY, val)?;
        }
        if let Some(ref val) = self.permissions_policy {
            validate_header_value(HEADER_PERMISSIONS_POLICY, val)?;
        }
        if let Some(ref val) = self.cross_origin_opener_policy {
            validate_header_value(HEADER_CROSS_ORIGIN_OPENER_POLICY, val)?;
        }
        for allowed in &self.allowed_redirect_hosts {
            validate_redirect_host(allowed).map_err(|err| {
                ForgeError::new(
                    ERR_WEB_INVALID_SECURITY_HEADERS,
                    format!("invalid allowed_redirect_hosts entry '{allowed}'"),
                )
                .with_source(err)
            })?;
        }
        Ok(())
    }
}

/// Strictly validates an HTTP `Host` header value for safe construction of an
/// `https://<host><path>` redirect `Location` URL.
///
/// Rejects empty values, CRLF/control characters, whitespace, `@` (userinfo
/// spoofing), `/`, `\`, `?`, `#`, `,`, malformed IPv6 brackets, invalid ports
/// (`0`, non-numeric, or `> 65535`), and malformed DNS labels with
/// [`ERR_HTTP_BAD_REQUEST`].
///
/// # Errors
///
/// Returns [`ERR_HTTP_BAD_REQUEST`] if `raw_host` is malformed or unsafe.
pub fn validate_redirect_host(raw_host: &str) -> Result<String> {
    if raw_host.is_empty() {
        return Err(ForgeError::new(
            ERR_HTTP_BAD_REQUEST,
            "Host header must not be empty",
        ));
    }

    if raw_host
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7F || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#' | b','))
    {
        return Err(ForgeError::new(
            ERR_HTTP_BAD_REQUEST,
            "Host header contains forbidden control, whitespace, or redirect-injection characters",
        ));
    }

    // IPv6 bracketed authority: "[::1]" or "[::1]:8443"
    if let Some(after_open) = raw_host.strip_prefix('[') {
        let Some((ipv6_str, after_close)) = after_open.split_once(']') else {
            return Err(ForgeError::new(
                ERR_HTTP_BAD_REQUEST,
                "Host header contains unclosed IPv6 bracket",
            ));
        };
        let ip = ipv6_str.parse::<Ipv6Addr>().map_err(|err| {
            ForgeError::new(
                ERR_HTTP_BAD_REQUEST,
                "Host header contains invalid IPv6 literal",
            )
            .with_source(err)
        })?;
        if after_close.is_empty() {
            return Ok(format!("[{ip}]"));
        }
        let Some(port_str) = after_close.strip_prefix(':') else {
            return Err(ForgeError::new(
                ERR_HTTP_BAD_REQUEST,
                "Host header contains unexpected characters after IPv6 bracket",
            ));
        };
        let port = parse_host_port(port_str)?;
        return Ok(format!("[{ip}]:{port}"));
    }

    let (host_part, port_opt) = match raw_host.split_once(':') {
        Some((h, port_str)) => (h, Some(parse_host_port(port_str)?)),
        None => (raw_host, None),
    };

    if host_part.is_empty() || host_part.len() > MAX_HOST_LEN {
        return Err(ForgeError::new(
            ERR_HTTP_BAD_REQUEST,
            "Host header hostname is empty or exceeds 253 bytes",
        ));
    }

    // Valid IPv4 literal
    if let Ok(ipv4) = host_part.parse::<Ipv4Addr>() {
        return Ok(match port_opt {
            Some(port) => format!("{ipv4}:{port}"),
            None => ipv4.to_string(),
        });
    }

    validate_dns_hostname_labels(host_part)?;

    let normalized_host = host_part.to_ascii_lowercase();
    Ok(match port_opt {
        Some(port) => format!("{normalized_host}:{port}"),
        None => normalized_host,
    })
}

fn validate_dns_hostname_labels(host_part: &str) -> Result<()> {
    if host_part.starts_with('.') || host_part.ends_with('.') {
        return Err(ForgeError::new(
            ERR_HTTP_BAD_REQUEST,
            "Host header hostname must not start or end with '.'",
        ));
    }

    let mut label_count = 0_usize;
    let mut last_label_all_digits = false;
    for label in host_part.split('.') {
        label_count += 1;
        if label.is_empty() || label.len() > 63 {
            return Err(ForgeError::new(
                ERR_HTTP_BAD_REQUEST,
                "Host header contains an empty or over-63-byte label",
            ));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(ForgeError::new(
                ERR_HTTP_BAD_REQUEST,
                "Host header label must start and end with an ASCII letter or digit",
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(ForgeError::new(
                ERR_HTTP_BAD_REQUEST,
                "Host header contains invalid hostname characters",
            ));
        }
        last_label_all_digits = bytes.iter().all(u8::is_ascii_digit);
    }

    if label_count > 1 && last_label_all_digits {
        return Err(ForgeError::new(
            ERR_HTTP_BAD_REQUEST,
            "Host header contains invalid numeric top-level label",
        ));
    }

    Ok(())
}

fn parse_host_port(port_str: &str) -> Result<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ForgeError::new(
            ERR_HTTP_BAD_REQUEST,
            "Host header contains a non-numeric port",
        ));
    }
    let port = port_str.parse::<u16>().map_err(|err| {
        ForgeError::new(ERR_HTTP_BAD_REQUEST, "Host header port out of range").with_source(err)
    })?;
    if port == 0 {
        return Err(ForgeError::new(
            ERR_HTTP_BAD_REQUEST,
            "Host header port must not be 0",
        ));
    }
    Ok(port)
}

fn validate_header_value(name: &str, value: &str) -> Result<HeaderValue> {
    if value.is_empty() {
        return Err(ForgeError::new(
            ERR_WEB_INVALID_SECURITY_HEADERS,
            format!("security header '{name}' value must not be empty"),
        )
        .with_context(name));
    }
    if value
        .bytes()
        .any(|b| (b < 0x20 && b != b'\t') || b == 0x7F || b == b'\r' || b == b'\n')
    {
        return Err(ForgeError::new(
            ERR_WEB_INVALID_SECURITY_HEADERS,
            format!("security header '{name}' contains forbidden control or CRLF characters"),
        )
        .with_context(name));
    }
    HeaderValue::from_str(value).map_err(|err| {
        ForgeError::new(
            ERR_WEB_INVALID_SECURITY_HEADERS,
            format!("invalid HTTP header value for security header '{name}'"),
        )
        .with_context(name)
        .with_source(err)
    })
}

#[derive(Debug)]
struct PreparedSecurityHeaders {
    config: SecurityHeadersConfig,
    hsts_value: Option<HeaderValue>,
    referrer_policy: Option<HeaderValue>,
    csp: Option<HeaderValue>,
    permissions_policy: Option<HeaderValue>,
    coop: Option<HeaderValue>,
    normalized_allowed_hosts: Vec<String>,
}

impl PreparedSecurityHeaders {
    fn from_config(config: SecurityHeadersConfig) -> Self {
        let hsts_value = if config.hsts.enabled {
            HeaderValue::from_str(&config.hsts.header_value()).ok()
        } else {
            None
        };
        let referrer_policy = config
            .referrer_policy
            .as_deref()
            .and_then(|v| validate_header_value(HEADER_REFERRER_POLICY, v).ok());
        let csp = config
            .content_security_policy
            .as_deref()
            .and_then(|v| validate_header_value(HEADER_CONTENT_SECURITY_POLICY, v).ok());
        let permissions_policy = config
            .permissions_policy
            .as_deref()
            .and_then(|v| validate_header_value(HEADER_PERMISSIONS_POLICY, v).ok());
        let coop = config
            .cross_origin_opener_policy
            .as_deref()
            .and_then(|v| validate_header_value(HEADER_CROSS_ORIGIN_OPENER_POLICY, v).ok());
        let normalized_allowed_hosts = config
            .allowed_redirect_hosts
            .iter()
            .filter_map(|h| validate_redirect_host(h).ok())
            .collect();

        Self {
            config,
            hsts_value,
            referrer_policy,
            csp,
            permissions_policy,
            coop,
            normalized_allowed_hosts,
        }
    }

    fn is_request_https(&self, req: &HttpRequest) -> bool {
        if req
            .uri()
            .scheme_str()
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https"))
        {
            return true;
        }
        if self.config.trust_forwarded_proto
            && let Some(raw_proto) = req.header(HEADER_X_FORWARDED_PROTO)
            && let Some(first_hop) = raw_proto.split(',').next()
            && first_hop.trim().eq_ignore_ascii_case("https")
        {
            return true;
        }
        false
    }

    fn is_redirect_exempt(&self, path: &str) -> bool {
        self.config
            .https_redirect_exempt_paths
            .iter()
            .any(|exempt| exempt == path)
    }

    fn is_host_allowed_for_redirect(&self, validated_host: &str) -> bool {
        if self.normalized_allowed_hosts.is_empty() {
            return true;
        }
        let host_without_port = strip_host_port(validated_host);
        self.normalized_allowed_hosts.iter().any(|allowed| {
            allowed.eq_ignore_ascii_case(validated_host)
                || allowed.eq_ignore_ascii_case(host_without_port)
        })
    }

    fn apply_headers(&self, headers: &mut HeaderMap, emit_hsts: bool) {
        if emit_hsts && let Some(ref hsts) = self.hsts_value {
            headers.insert(header::STRICT_TRANSPORT_SECURITY, hsts.clone());
        }
        if self.config.x_content_type_options_nosniff {
            headers.insert(
                HeaderName::from_static(HEADER_X_CONTENT_TYPE_OPTIONS),
                HeaderValue::from_static("nosniff"),
            );
        }
        if let Some(frame_val) = self.config.frame_options.as_header_str() {
            headers.insert(
                HeaderName::from_static(HEADER_X_FRAME_OPTIONS),
                HeaderValue::from_static(frame_val),
            );
        }
        if let Some(ref val) = self.referrer_policy {
            headers.insert(HeaderName::from_static(HEADER_REFERRER_POLICY), val.clone());
        }
        if let Some(ref val) = self.csp {
            headers.insert(
                HeaderName::from_static(HEADER_CONTENT_SECURITY_POLICY),
                val.clone(),
            );
        }
        if let Some(ref val) = self.permissions_policy {
            headers.insert(
                HeaderName::from_static(HEADER_PERMISSIONS_POLICY),
                val.clone(),
            );
        }
        if let Some(ref val) = self.coop {
            headers.insert(
                HeaderName::from_static(HEADER_CROSS_ORIGIN_OPENER_POLICY),
                val.clone(),
            );
        }
    }

    fn build_https_redirect(&self, req: &HttpRequest) -> HttpResponse {
        let mut host_values = req.headers().get_all(header::HOST).iter();
        let Some(first_host) = host_values.next() else {
            return self.bad_host_response("HTTPS redirect requires a valid Host header");
        };
        if host_values.next().is_some() {
            return self.bad_host_response("multiple Host headers are not permitted");
        }

        let Ok(raw_host) = first_host.to_str() else {
            return self.bad_host_response("Host header is not valid ASCII/UTF-8");
        };

        let validated_host = match validate_redirect_host(raw_host) {
            Ok(host) => host,
            Err(err) => return self.bad_host_error_response(&err),
        };

        if !self.is_host_allowed_for_redirect(&validated_host) {
            return self.bad_host_response(
                "Host header is not permitted by allowed_redirect_hosts policy",
            );
        }

        let path_and_query = req.uri().path_and_query().map_or("/", |pq| pq.as_str());

        if !path_and_query.starts_with('/')
            || path_and_query.starts_with("//")
            || path_and_query
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7F || b == b'\r' || b == b'\n')
        {
            return self.bad_host_response("request target is unsafe for HTTPS redirect");
        }

        let location = format!("https://{validated_host}{path_and_query}");
        let Ok(location_val) = HeaderValue::from_str(&location) else {
            return self.bad_host_response("constructed HTTPS redirect Location header is invalid");
        };

        let mut resp = HttpResponse::new(self.config.https_redirect_status.status_code())
            .with_header(header::LOCATION, location_val);
        self.apply_headers(resp.headers_mut(), self.config.always_emit_hsts);
        resp
    }

    fn bad_host_response(&self, message: &str) -> HttpResponse {
        let err = ForgeError::new(ERR_HTTP_BAD_REQUEST, message);
        self.bad_host_error_response(&err)
    }

    fn bad_host_error_response(&self, err: &ForgeError) -> HttpResponse {
        let mut resp = HttpResponse::problem_json_with_status(StatusCode::BAD_REQUEST, err);
        self.apply_headers(resp.headers_mut(), self.config.always_emit_hsts);
        resp
    }
}

fn strip_host_port(validated_host: &str) -> &str {
    if let Some(after_open) = validated_host.strip_prefix('[')
        && let Some(end_bracket) = after_open.find(']')
    {
        return &validated_host[..=end_bracket + 1];
    }
    validated_host
        .split_once(':')
        .map_or(validated_host, |(h, _)| h)
}

/// Composable Tower [`Layer`] applying production HTTP security headers,
/// HSTS (`Strict-Transport-Security`), and optional fail-closed HTTPS redirect
/// enforcement.
#[derive(Debug, Clone)]
pub struct SecurityHeadersMiddleware {
    inner: Arc<PreparedSecurityHeaders>,
}

impl Default for SecurityHeadersMiddleware {
    fn default() -> Self {
        Self::new(SecurityHeadersConfig::default())
    }
}

impl SecurityHeadersMiddleware {
    /// Creates a [`SecurityHeadersMiddleware`] from `config`.
    pub fn new(config: SecurityHeadersConfig) -> Self {
        Self {
            inner: Arc::new(PreparedSecurityHeaders::from_config(config)),
        }
    }

    /// Validates `config` and creates a [`SecurityHeadersMiddleware`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_WEB_INVALID_SECURITY_HEADERS`] if any configured header
    /// value contains forbidden control/CRLF characters or invalid redirect
    /// host allowlist entries.
    pub fn try_new(config: SecurityHeadersConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self::new(config))
    }

    /// Returns a reference to the active [`SecurityHeadersConfig`].
    pub fn config(&self) -> &SecurityHeadersConfig {
        &self.inner.config
    }
}

impl<S> Layer<S> for SecurityHeadersMiddleware {
    type Service = SecurityHeadersService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SecurityHeadersService {
            inner,
            prepared: Arc::clone(&self.inner),
        }
    }
}

/// Tower [`Service`] produced by [`SecurityHeadersMiddleware`].
#[derive(Debug, Clone)]
pub struct SecurityHeadersService<S> {
    inner: S,
    prepared: Arc<PreparedSecurityHeaders>,
}

impl<S> Service<HttpRequest> for SecurityHeadersService<S>
where
    S: Service<HttpRequest, Response = HttpResponse, Error = ForgeError> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = HttpResponse;
    type Error = ForgeError;
    type Future = BoxHttpFuture;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: HttpRequest) -> Self::Future {
        let prepared = Arc::clone(&self.prepared);
        let is_https = prepared.is_request_https(&req);

        if prepared.config.enforce_https_redirect
            && !is_https
            && !prepared.is_redirect_exempt(req.path())
        {
            let redirect_resp = prepared.build_https_redirect(&req);
            return Box::pin(async move { Ok(redirect_resp) });
        }

        let emit_hsts = is_https || prepared.config.always_emit_hsts;
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        Box::pin(async move {
            let mut resp = match inner.call(req).await {
                Ok(resp) => resp,
                Err(err) => HttpResponse::problem_json(&err),
            };
            prepared.apply_headers(resp.headers_mut(), emit_hsts);
            Ok(resp)
        })
    }
}

#[cfg(test)]
mod tests {
    use forge_http::ProblemDetails;
    use tower::{ServiceBuilder, ServiceExt, service_fn};

    use super::*;

    #[test]
    fn hsts_formatting_and_config_validation_reject_crlf() {
        let default_hsts = HstsConfig::default();
        assert_eq!(default_hsts.max_age_secs, DEFAULT_HSTS_MAX_AGE_SECS);
        assert_eq!(
            default_hsts.header_value(),
            "max-age=31536000; includeSubDomains"
        );

        let preload_hsts = HstsConfig::new()
            .with_max_age_secs(63_072_000)
            .with_include_sub_domains(true)
            .with_preload(true);
        assert_eq!(
            preload_hsts.header_value(),
            "max-age=63072000; includeSubDomains; preload"
        );

        let bad_csp = SecurityHeadersConfig::new()
            .with_content_security_policy("default-src 'self'\r\nX-Injected: 1");
        assert!(matches!(
            SecurityHeadersMiddleware::try_new(bad_csp),
            Err(ref e) if e.code() == ERR_WEB_INVALID_SECURITY_HEADERS
        ));
    }

    #[test]
    fn validate_redirect_host_accepts_safe_hosts_and_rejects_injection() -> Result<()> {
        assert_eq!(
            validate_redirect_host("API.Forge.Local")?,
            "api.forge.local"
        );
        assert_eq!(
            validate_redirect_host("api.forge.local:8443")?,
            "api.forge.local:8443"
        );
        assert_eq!(validate_redirect_host("127.0.0.1:8080")?, "127.0.0.1:8080");
        assert_eq!(validate_redirect_host("[::1]:8443")?, "[::1]:8443");

        let bad_hosts = [
            "",
            "evil.com\r\nX-Injected: 1",
            "evil.com\nfoo",
            "good.com@evil.com",
            "evil.com/path",
            "evil.com\\path",
            "evil.com?x=1",
            "evil.com#frag",
            "host with space",
            "example.com:0",
            "example.com:99999",
            "example.com:abc",
            "bad..host",
            ".leading.dot",
            "trailing.dot.",
            "[::1",
        ];
        for bad in bad_hosts {
            let err = validate_redirect_host(bad).err();
            assert!(err.is_some(), "expected Host '{bad}' to be rejected");
            if let Some(err) = err {
                assert_eq!(err.code(), ERR_HTTP_BAD_REQUEST, "bad host: {bad}");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn middleware_emits_security_headers_hsts_and_enforces_https_redirect() -> Result<()> {
        let cfg = SecurityHeadersConfig::new()
            .with_hsts_preload(true)
            .with_trust_forwarded_proto(true)
            .with_frame_options(FrameOptions::Deny)
            .with_content_security_policy("default-src 'self'")
            .with_permissions_policy("geolocation=()")
            .with_cross_origin_opener_policy("same-origin")
            .with_enforce_https_redirect(true);

        let base = service_fn(|req: HttpRequest| async move {
            Ok::<HttpResponse, ForgeError>(HttpResponse::text(
                StatusCode::OK,
                format!("served:{}", req.path()),
            ))
        });

        let mut svc = ServiceBuilder::new()
            .layer(SecurityHeadersMiddleware::try_new(cfg)?)
            .service(base);

        // 1. Trusted HTTPS request receives full defense-in-depth headers + HSTS.
        let https_req = HttpRequest::get("/api/orders")?
            .try_with_header("host", "app.forge.local")?
            .try_with_header("x-forwarded-proto", "https")?;
        let https_resp = svc.ready().await?.call(https_req).await?;
        assert_eq!(https_resp.status(), StatusCode::OK);
        assert_eq!(
            https_resp.header("strict-transport-security"),
            Some("max-age=31536000; includeSubDomains; preload")
        );
        assert_eq!(https_resp.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(https_resp.header("x-frame-options"), Some("DENY"));
        assert_eq!(
            https_resp.header("referrer-policy"),
            Some("strict-origin-when-cross-origin")
        );
        assert_eq!(
            https_resp.header("content-security-policy"),
            Some("default-src 'self'")
        );
        assert_eq!(
            https_resp.header("permissions-policy"),
            Some("geolocation=()")
        );
        assert_eq!(
            https_resp.header("cross-origin-opener-policy"),
            Some("same-origin")
        );

        // 2. Plaintext HTTP request redirects with 308 Permanent Redirect and omits HSTS.
        let plain_req =
            HttpRequest::get("/api/orders?page=2")?.try_with_header("host", "App.Forge.Local")?;
        let redirect_resp = svc.ready().await?.call(plain_req).await?;
        assert_eq!(redirect_resp.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            redirect_resp.header("location"),
            Some("https://app.forge.local/api/orders?page=2")
        );
        assert!(redirect_resp.header("strict-transport-security").is_none());
        assert_eq!(
            redirect_resp.header("x-content-type-options"),
            Some("nosniff")
        );

        // 3. Exempt health probe path does NOT redirect.
        let live_req =
            HttpRequest::get(HEALTH_LIVE_PATH)?.try_with_header("host", "app.forge.local")?;
        let live_resp = svc.ready().await?.call(live_req).await?;
        assert_eq!(live_resp.status(), StatusCode::OK);
        assert_eq!(live_resp.body_text()?, "served:/health/live");
        assert!(live_resp.header("location").is_none());

        // 4. Malformed Host header (userinfo/path open-redirect attempt) -> 400 Bad Request.
        let evil_req = HttpRequest::get("/api/orders")?
            .try_with_header("host", "good.forge.local@evil.example")?;
        let bad_resp = svc.ready().await?.call(evil_req).await?;
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
        assert!(bad_resp.header("location").is_none());
        let problem: ProblemDetails = bad_resp.json_body()?;
        assert_eq!(problem.status, 400);

        Ok(())
    }
}
