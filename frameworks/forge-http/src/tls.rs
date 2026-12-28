//! Pure-safe, transport-agnostic TLS 1.2/1.3 transport abstractions for
//! `forge-http`.
//!
//! This module defines `#![forbid(unsafe_code)]` TLS configuration, session
//! metadata, strict RFC 6066 SNI validation, and pluggable [`TlsConnector`] /
//! [`TlsAcceptor`] contracts so `forge-http` can speak `https://` and `wss://`
//! over any injected TLS implementation (including Windows `SChannel` in
//! `platforms/` or deterministic loopback transports in tests) without
//! coupling `frameworks/forge-http` to OS-specific FFI crates or external TLS
//! dependencies.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::{
    ERR_HTTP_CLIENT_INVALID_CONFIG, ERR_HTTP_TLS_HANDSHAKE_FAILED, ERR_HTTP_TLS_INVALID_SNI,
    ERR_HTTP_TLS_VERSION_TOO_LOW,
};

/// Maximum permitted byte length of an RFC 1035 / RFC 6066 DNS hostname.
pub const MAX_SNI_HOSTNAME_BYTES: usize = 253;

/// Maximum permitted byte length of a single DNS hostname label.
pub const MAX_DNS_LABEL_BYTES: usize = 63;

/// Maximum permitted byte length of an RFC 7301 ALPN protocol identifier.
const MAX_ALPN_PROTOCOL_BYTES: usize = 255;

/// Permitted TLS protocol versions (TLS 1.0 and TLS 1.1 are intentionally
/// omitted and never permitted).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum TlsVersion {
    /// TLS 1.2 (RFC 5246) — default minimum permitted version.
    #[default]
    Tls12,
    /// TLS 1.3 (RFC 8446).
    Tls13,
}

impl TlsVersion {
    /// Returns the canonical protocol display string (`"TLSv1.2"` or `"TLSv1.3"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls12 => "TLSv1.2",
            Self::Tls13 => "TLSv1.3",
        }
    }
}

impl fmt::Display for TlsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pure-safe TLS client/server transport configuration with fail-closed
/// defaults (`min_version = Tls12`, `verify_certificates = true`,
/// `verify_hostname = true`, `alpn_protocols = ["http/1.1"]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsConfig {
    /// Minimum acceptable TLS protocol version (default: [`TlsVersion::Tls12`]).
    pub min_version: TlsVersion,
    /// Ordered Application-Layer Protocol Negotiation (RFC 7301) protocol list
    /// (default: `["http/1.1"]`).
    pub alpn_protocols: Vec<String>,
    /// Whether peer certificate chain verification MUST succeed (default: `true`).
    pub verify_certificates: bool,
    /// Whether the peer identity MUST match the target server name (default: `true`).
    pub verify_hostname: bool,
}

impl TlsConfig {
    /// Creates a [`TlsConfig`] with secure production defaults:
    /// - `min_version = TlsVersion::Tls12`
    /// - `alpn_protocols = vec!["http/1.1".to_owned()]`
    /// - `verify_certificates = true`
    /// - `verify_hostname = true`
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the minimum acceptable TLS protocol version.
    #[must_use]
    pub const fn with_min_version(mut self, min_version: TlsVersion) -> Self {
        self.min_version = min_version;
        self
    }

    /// Replaces the ordered ALPN protocol list.
    #[must_use]
    pub fn with_alpn_protocols<I, S>(mut self, protocols: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.alpn_protocols = protocols.into_iter().map(Into::into).collect();
        self
    }

    /// Appends a single ALPN protocol identifier (for example `"http/1.1"` or `"h2"`).
    #[must_use]
    pub fn with_alpn_protocol(mut self, protocol: impl Into<String>) -> Self {
        self.alpn_protocols.push(protocol.into());
        self
    }

    /// Sets whether peer certificate verification is enforced.
    #[must_use]
    pub const fn with_verify_certificates(mut self, verify_certificates: bool) -> Self {
        self.verify_certificates = verify_certificates;
        self
    }

    /// Sets whether peer hostname verification is enforced.
    #[must_use]
    pub const fn with_verify_hostname(mut self, verify_hostname: bool) -> Self {
        self.verify_hostname = verify_hostname;
        self
    }

    /// Validates all configured TLS parameters (such as RFC 7301 ALPN protocol
    /// identifiers).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_HTTP_CLIENT_INVALID_CONFIG`] if any ALPN entry is empty,
    /// exceeds 255 bytes, or contains control/CRLF bytes.
    pub fn validate(&self) -> Result<()> {
        for proto in &self.alpn_protocols {
            if proto.is_empty() || proto.len() > MAX_ALPN_PROTOCOL_BYTES {
                return Err(ForgeError::new(
                    ERR_HTTP_CLIENT_INVALID_CONFIG,
                    format!(
                        "TLS ALPN protocol identifier must be 1..={MAX_ALPN_PROTOCOL_BYTES} bytes"
                    ),
                ));
            }
            if proto
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7F || b == b'\r' || b == b'\n')
            {
                return Err(ForgeError::new(
                    ERR_HTTP_CLIENT_INVALID_CONFIG,
                    format!(
                        "TLS ALPN protocol '{proto}' contains forbidden control or whitespace bytes"
                    ),
                ));
            }
        }
        Ok(())
    }
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            min_version: TlsVersion::Tls12,
            alpn_protocols: vec![String::from("http/1.1")],
            verify_certificates: true,
            verify_hostname: true,
        }
    }
}

/// Negotiated TLS session metadata exposed after a successful TLS handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsSessionInfo {
    /// Negotiated TLS protocol version (`Tls12` or `Tls13`).
    pub protocol_version: TlsVersion,
    /// Negotiated cipher suite identifier (for example `"TLS_AES_256_GCM_SHA384"`).
    pub cipher_suite: String,
    /// Negotiated ALPN protocol, if any (for example `Some("http/1.1")`).
    pub negotiated_alpn: Option<String>,
    /// Target server name / SNI negotiated for this session.
    pub server_name: String,
    /// Whether the peer's certificate chain was successfully verified.
    pub peer_verified: bool,
}

impl TlsSessionInfo {
    /// Constructs a new [`TlsSessionInfo`] value.
    pub fn new(
        protocol_version: TlsVersion,
        cipher_suite: impl Into<String>,
        negotiated_alpn: Option<String>,
        server_name: impl Into<String>,
        peer_verified: bool,
    ) -> Self {
        Self {
            protocol_version,
            cipher_suite: cipher_suite.into(),
            negotiated_alpn,
            server_name: server_name.into(),
            peer_verified,
        }
    }
}

/// Synchronous pure-safe TLS stream abstraction over [`io::Read`] +
/// [`io::Write`].
pub trait TlsIoStream: io::Read + io::Write + Send {
    /// Returns negotiated [`TlsSessionInfo`] metadata for this stream.
    fn session_info(&self) -> &TlsSessionInfo;
}

/// Asynchronous pure-safe TLS stream abstraction over Tokio [`AsyncRead`] +
/// [`AsyncWrite`], matching the async I/O model of [`crate::ForgeHttpClient`]
/// and [`crate::WsConnection`].
pub trait AsyncTlsStream: AsyncRead + AsyncWrite + Unpin + Send {
    /// Returns negotiated [`TlsSessionInfo`] metadata for this stream.
    fn session_info(&self) -> &TlsSessionInfo;
}

/// Type-erased async TLS stream returned by [`TlsConnector`] and
/// [`TlsAcceptor`].
pub struct TlsStream {
    inner: Box<dyn AsyncTlsStream>,
}

impl TlsStream {
    /// Wraps a concrete [`AsyncTlsStream`] implementation into a [`TlsStream`].
    pub fn new<S>(stream: S) -> Self
    where
        S: AsyncTlsStream + 'static,
    {
        Self {
            inner: Box::new(stream),
        }
    }

    /// Wraps an already-boxed [`AsyncTlsStream`] into a [`TlsStream`].
    pub fn from_boxed(inner: Box<dyn AsyncTlsStream>) -> Self {
        Self { inner }
    }

    /// Returns negotiated [`TlsSessionInfo`] metadata for this TLS session.
    pub fn session_info(&self) -> &TlsSessionInfo {
        self.inner.session_info()
    }
}

impl fmt::Debug for TlsStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsStream")
            .field("session_info", self.session_info())
            .finish_non_exhaustive()
    }
}

impl AsyncRead for TlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// Boxed future type returned by [`TlsConnector::connect`] and
/// [`TlsAcceptor::accept`].
pub type TlsHandshakeFuture<'a> = Pin<Box<dyn Future<Output = Result<TlsStream>> + Send + 'a>>;

/// Pluggable client-side TLS connector abstraction.
///
/// Wraps a connected TCP stream with a TLS 1.2/1.3 session for `server_name`
/// under `config` and returns structured [`ForgeError`] values on handshake or
/// certificate verification failures.
pub trait TlsConnector: Send + Sync {
    /// Performs a client-side TLS handshake over `stream` targeting
    /// `server_name` under `config`.
    fn connect<'a>(
        &'a self,
        stream: TcpStream,
        server_name: &'a str,
        config: &'a TlsConfig,
    ) -> TlsHandshakeFuture<'a>;
}

/// Pluggable server-side TLS acceptor abstraction.
///
/// Wraps an accepted TCP stream with a server-side TLS 1.2/1.3 session under
/// `config`.
pub trait TlsAcceptor: Send + Sync {
    /// Performs a server-side TLS handshake over an accepted `stream` under
    /// `config`.
    fn accept<'a>(&'a self, stream: TcpStream, config: &'a TlsConfig) -> TlsHandshakeFuture<'a>;
}

/// Returns `true` if `host` (with or without enclosing IPv6 `[...]` brackets)
/// parses as an IPv4 or IPv6 literal address.
pub fn is_ip_literal(host: &str) -> bool {
    let trimmed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    trimmed.parse::<IpAddr>().is_ok()
}

/// Strictly validates a TLS target hostname / SNI value per RFC 1035,
/// RFC 1123, and RFC 6066.
///
/// - Rejects empty strings, CRLF/control characters, whitespace, non-ASCII
///   bytes, values longer than 253 bytes, leading/trailing dots, empty labels
///   (`..`), labels longer than 63 bytes, leading/trailing hyphens in labels,
///   and malformed IP literals with [`ERR_HTTP_TLS_INVALID_SNI`].
/// - Normalizes valid DNS hostnames to lowercase ASCII.
/// - Cleanly accepts and canonicalizes valid IPv4/IPv6 literals (stripping
///   enclosing `[...]` brackets on IPv6); callers emitting a wire RFC 6066 SNI
///   extension should use [`sni_extension_hostname`] or [`is_ip_literal`] to
///   omit the SNI extension for IP literals per RFC 6066 Section 3.
///
/// # Errors
///
/// Returns [`ERR_HTTP_TLS_INVALID_SNI`] if `host` is empty or fails validation.
pub fn validate_sni_hostname(host: &str) -> Result<String> {
    if host.is_empty() {
        return Err(ForgeError::new(
            ERR_HTTP_TLS_INVALID_SNI,
            "TLS SNI hostname must not be empty",
        ));
    }

    if host.len() > MAX_SNI_HOSTNAME_BYTES {
        return Err(ForgeError::new(
            ERR_HTTP_TLS_INVALID_SNI,
            format!(
                "TLS SNI hostname length ({}) exceeds RFC 1035 limit of {MAX_SNI_HOSTNAME_BYTES} bytes",
                host.len()
            ),
        ));
    }

    if host
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7F || b == b'\r' || b == b'\n')
    {
        return Err(ForgeError::new(
            ERR_HTTP_TLS_INVALID_SNI,
            "TLS SNI hostname contains forbidden control, whitespace, or non-ASCII bytes",
        ));
    }

    // Bracketed IPv6 literal (e.g. "[::1]")
    if let Some(after_open) = host.strip_prefix('[') {
        let Some(inner) = after_open.strip_suffix(']') else {
            return Err(ForgeError::new(
                ERR_HTTP_TLS_INVALID_SNI,
                format!("malformed bracketed IPv6 literal '{host}'"),
            ));
        };
        let ip = inner.parse::<Ipv6Addr>().map_err(|err| {
            ForgeError::new(
                ERR_HTTP_TLS_INVALID_SNI,
                format!("invalid IPv6 TLS target '{host}'"),
            )
            .with_source(err)
        })?;
        return Ok(ip.to_string());
    }

    // Unbracketed IPv6 literal (contains ':')
    if host.contains(':') {
        let ip = host.parse::<Ipv6Addr>().map_err(|err| {
            ForgeError::new(
                ERR_HTTP_TLS_INVALID_SNI,
                format!("invalid IPv6 TLS target '{host}'"),
            )
            .with_source(err)
        })?;
        return Ok(ip.to_string());
    }

    // Valid IPv4 literal (e.g. "127.0.0.1")
    if let Ok(ipv4) = host.parse::<Ipv4Addr>() {
        return Ok(ipv4.to_string());
    }

    // Reject leading/trailing dots (RFC 6066 Section 3 forbids trailing dots in SNI).
    if host.starts_with('.') || host.ends_with('.') {
        return Err(ForgeError::new(
            ERR_HTTP_TLS_INVALID_SNI,
            format!("TLS SNI hostname '{host}' must not start or end with '.'"),
        ));
    }

    let mut label_count = 0_usize;
    let mut last_label_all_digits = false;

    for label in host.split('.') {
        label_count += 1;
        if label.is_empty() || label.len() > MAX_DNS_LABEL_BYTES {
            return Err(ForgeError::new(
                ERR_HTTP_TLS_INVALID_SNI,
                format!("TLS SNI hostname '{host}' contains an empty or over-63-byte DNS label"),
            ));
        }

        let bytes = label.as_bytes();
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
            return Err(ForgeError::new(
                ERR_HTTP_TLS_INVALID_SNI,
                format!("TLS SNI label '{label}' must start and end with an ASCII letter or digit"),
            ));
        }

        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(ForgeError::new(
                ERR_HTTP_TLS_INVALID_SNI,
                format!("TLS SNI label '{label}' contains invalid hostname characters"),
            ));
        }

        last_label_all_digits = bytes.iter().all(u8::is_ascii_digit);
    }

    // Reject invalid dotted-numeric strings (such as "999.999.999.999") and all-numeric TLDs.
    if label_count > 1 && last_label_all_digits {
        return Err(ForgeError::new(
            ERR_HTTP_TLS_INVALID_SNI,
            format!("TLS SNI hostname '{host}' has an invalid numeric top-level label"),
        ));
    }

    Ok(host.to_ascii_lowercase())
}

/// Resolves the wire RFC 6066 SNI extension `HostName` value for `host`.
///
/// Returns `Ok(None)` when `host` is a valid IPv4/IPv6 literal (because
/// RFC 6066 Section 3 forbids literal IP addresses in the SNI `HostName`
/// extension), and `Ok(Some(normalized_dns_name))` for valid DNS hostnames.
///
/// # Errors
///
/// Returns [`ERR_HTTP_TLS_INVALID_SNI`] if `host` fails [`validate_sni_hostname`].
pub fn sni_extension_hostname(host: &str) -> Result<Option<String>> {
    let validated = validate_sni_hostname(host)?;
    if is_ip_literal(&validated) {
        Ok(None)
    } else {
        Ok(Some(validated))
    }
}

/// Enforces fail-closed post-handshake TLS policy checks against `session` and
/// `config` for `expected_server_name`.
///
/// Verifies:
/// 1. `session.protocol_version >= config.min_version` (otherwise returns
///    [`ERR_HTTP_TLS_VERSION_TOO_LOW`]).
/// 2. `session.peer_verified == true` whenever `config.verify_certificates` is
///    `true` (otherwise returns [`ERR_HTTP_TLS_HANDSHAKE_FAILED`]).
/// 3. When `config.verify_hostname` is `true`, verifies `session.server_name`
///    matches `expected_server_name` (case-insensitively), permitting an empty
///    wire SNI only when `expected_server_name` is an IP literal per RFC 6066.
///
/// # Errors
///
/// - [`ERR_HTTP_TLS_INVALID_SNI`] if `expected_server_name` is invalid.
/// - [`ERR_HTTP_TLS_VERSION_TOO_LOW`] if the negotiated protocol version is
///   lower than `config.min_version`.
/// - [`ERR_HTTP_TLS_HANDSHAKE_FAILED`] if peer certificate verification or
///   server-name verification fails.
pub fn verify_tls_session(
    session: &TlsSessionInfo,
    config: &TlsConfig,
    expected_server_name: &str,
) -> Result<()> {
    let expected = validate_sni_hostname(expected_server_name)?;

    if session.protocol_version < config.min_version {
        return Err(ForgeError::new(
            ERR_HTTP_TLS_VERSION_TOO_LOW,
            format!(
                "negotiated TLS version {} is below configured minimum {}",
                session.protocol_version, config.min_version
            ),
        )
        .with_context(format!(
            "negotiated={}, min={}",
            session.protocol_version, config.min_version
        )));
    }

    if config.verify_certificates && !session.peer_verified {
        return Err(ForgeError::new(
            ERR_HTTP_TLS_HANDSHAKE_FAILED,
            format!(
                "TLS peer certificate verification failed for '{expected}' (peer_verified = false)"
            ),
        )
        .with_context(expected));
    }

    if config.verify_hostname {
        if session.server_name.is_empty() {
            if !is_ip_literal(&expected) {
                return Err(ForgeError::new(
                    ERR_HTTP_TLS_HANDSHAKE_FAILED,
                    format!(
                        "TLS hostname verification failed: negotiated session omitted server_name for DNS host '{expected}'"
                    ),
                )
                .with_context(expected));
            }
        } else {
            let negotiated = validate_sni_hostname(&session.server_name).map_err(|err| {
                ForgeError::new(
                    ERR_HTTP_TLS_HANDSHAKE_FAILED,
                    format!(
                        "TLS session reported invalid server_name '{}'",
                        session.server_name
                    ),
                )
                .with_source(err)
            })?;
            if !negotiated.eq_ignore_ascii_case(&expected) {
                return Err(ForgeError::new(
                    ERR_HTTP_TLS_HANDSHAKE_FAILED,
                    format!(
                        "TLS hostname verification mismatch: expected '{expected}', negotiated '{negotiated}'"
                    ),
                )
                .with_context(format!("expected={expected}, negotiated={negotiated}")));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_version_ordering_and_config_defaults_are_fail_closed() -> Result<()> {
        assert!(TlsVersion::Tls13 > TlsVersion::Tls12);
        assert_eq!(TlsVersion::default(), TlsVersion::Tls12);
        assert_eq!(TlsVersion::Tls12.to_string(), "TLSv1.2");
        assert_eq!(TlsVersion::Tls13.to_string(), "TLSv1.3");

        let cfg = TlsConfig::default();
        assert_eq!(cfg.min_version, TlsVersion::Tls12);
        assert!(cfg.verify_certificates);
        assert!(cfg.verify_hostname);
        assert_eq!(cfg.alpn_protocols, vec!["http/1.1".to_owned()]);
        cfg.validate()?;

        let bad_alpn = TlsConfig::new().with_alpn_protocols(["http/1.1", "bad\r\nproto"]);
        assert!(matches!(
            bad_alpn.validate(),
            Err(ref e) if e.code() == ERR_HTTP_CLIENT_INVALID_CONFIG
        ));
        Ok(())
    }

    #[test]
    fn validate_sni_hostname_enforces_rfc6066_and_handles_ip_literals() -> Result<()> {
        assert_eq!(validate_sni_hostname("API.Forge.Local")?, "api.forge.local");
        assert_eq!(validate_sni_hostname("localhost")?, "localhost");
        assert_eq!(validate_sni_hostname("127.0.0.1")?, "127.0.0.1");
        assert_eq!(validate_sni_hostname("::1")?, "::1");
        assert_eq!(validate_sni_hostname("[::1]")?, "::1");

        assert!(is_ip_literal("127.0.0.1"));
        assert!(is_ip_literal("[::1]"));
        assert!(!is_ip_literal("api.forge.local"));

        assert_eq!(sni_extension_hostname("127.0.0.1")?, None);
        assert_eq!(sni_extension_hostname("[::1]")?, None);
        assert_eq!(
            sni_extension_hostname("API.Forge.Local")?,
            Some(String::from("api.forge.local"))
        );

        let overlong = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        );
        let overlong_label = format!("{}.example", "x".repeat(64));
        let rejected = [
            "",
            "bad\r\nhost",
            "bad\nhost",
            "bad host",
            "bad\thost",
            ".leading.dot",
            "trailing.dot.",
            "double..dot",
            "-leading-hyphen.example",
            "trailing-hyphen-.example",
            "under_score.example",
            "999.999.999.999",
            "[::1",
            "[not-ipv6]",
            "café.example",
            overlong.as_str(),
            overlong_label.as_str(),
        ];

        for bad in rejected {
            let err = validate_sni_hostname(bad).err();
            assert!(err.is_some(), "expected '{bad}' to be rejected");
            if let Some(err) = err {
                assert_eq!(err.code(), ERR_HTTP_TLS_INVALID_SNI, "bad host: {bad}");
            }
        }
        Ok(())
    }

    #[test]
    fn verify_tls_session_rejects_low_version_unverified_peer_and_hostname_mismatch() -> Result<()>
    {
        let cfg = TlsConfig::new().with_min_version(TlsVersion::Tls13);
        let low_ver = TlsSessionInfo::new(
            TlsVersion::Tls12,
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            Some(String::from("http/1.1")),
            "api.forge.local",
            true,
        );
        assert!(matches!(
            verify_tls_session(&low_ver, &cfg, "api.forge.local"),
            Err(ref e) if e.code() == ERR_HTTP_TLS_VERSION_TOO_LOW
        ));

        let unverified = TlsSessionInfo::new(
            TlsVersion::Tls13,
            "TLS_AES_256_GCM_SHA384",
            Some(String::from("http/1.1")),
            "api.forge.local",
            false,
        );
        assert!(matches!(
            verify_tls_session(&unverified, &cfg, "api.forge.local"),
            Err(ref e) if e.code() == ERR_HTTP_TLS_HANDSHAKE_FAILED
        ));

        let wrong_host = TlsSessionInfo::new(
            TlsVersion::Tls13,
            "TLS_AES_256_GCM_SHA384",
            Some(String::from("http/1.1")),
            "other.forge.local",
            true,
        );
        assert!(matches!(
            verify_tls_session(&wrong_host, &cfg, "api.forge.local"),
            Err(ref e) if e.code() == ERR_HTTP_TLS_HANDSHAKE_FAILED
        ));

        let valid = TlsSessionInfo::new(
            TlsVersion::Tls13,
            "TLS_AES_256_GCM_SHA384",
            Some(String::from("http/1.1")),
            "api.forge.local",
            true,
        );
        verify_tls_session(&valid, &cfg, "API.FORGE.LOCAL")?;
        Ok(())
    }
}
