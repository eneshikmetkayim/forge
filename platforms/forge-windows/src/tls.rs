//! Safe, `#![forbid(unsafe_code)]` Windows 11 OS `SChannel` TLS 1.2 / TLS 1.3 client API.
//!
//! Wraps [`forge_win32::tls`] without exposing any raw Win32 handles, SSPI pointers, or
//! `windows-rs` types to downstream crates. All connections default to TLS 1.2+ with full
//! Windows Root CA certificate chain validation and SNI hostname verification enabled.

use core::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use forge_win32::{
    PLATFORM_CODE_TLS, Win32SchannelProbe, Win32TlsConfig, Win32TlsConnectionInfo, Win32TlsStream,
    Win32TlsVersion, probe_schannel_available, validate_server_name,
};
use serde::{Deserialize, Serialize};

/// Supported modern TLS protocol versions enforced by [`WindowsTlsStream`].
///
/// Legacy SSL 2.0, SSL 3.0, TLS 1.0, and TLS 1.1 are never enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsTlsVersion {
    /// Transport Layer Security 1.2 (minimum default; permits TLS 1.2 and TLS 1.3).
    Tls12,
    /// Transport Layer Security 1.3 only.
    Tls13,
}

impl WindowsTlsVersion {
    /// Returns the canonical human-readable protocol name (`"TLS 1.2"` or `"TLS 1.3"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls12 => "TLS 1.2",
            Self::Tls13 => "TLS 1.3",
        }
    }

    const fn to_win32(self) -> Win32TlsVersion {
        match self {
            Self::Tls12 => Win32TlsVersion::Tls12,
            Self::Tls13 => Win32TlsVersion::Tls13,
        }
    }

    const fn from_win32(version: Win32TlsVersion) -> Self {
        match version {
            Win32TlsVersion::Tls12 => Self::Tls12,
            Win32TlsVersion::Tls13 => Self::Tls13,
        }
    }
}

impl fmt::Display for WindowsTlsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fail-closed TLS client configuration for [`WindowsTlsStream`].
///
/// [`Default`] enforces:
/// - `min_version`: [`WindowsTlsVersion::Tls12`] (enabling TLS 1.2 + TLS 1.3)
/// - `verify_certificates`: `true` (Windows Root CA certificate chain validation)
/// - `verify_hostname`: `true` (SNI hostname verification)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WindowsTlsConfig {
    /// Minimum permitted TLS version (default: [`WindowsTlsVersion::Tls12`]).
    pub min_version: WindowsTlsVersion,
    /// Whether Windows `SChannel` validates the peer certificate chain against the OS Root
    /// CA store (default: `true`).
    pub verify_certificates: bool,
    /// Whether Windows `SChannel` verifies the peer certificate subject/SAN against the
    /// requested SNI hostname (default: `true`).
    pub verify_hostname: bool,
}

impl Default for WindowsTlsConfig {
    fn default() -> Self {
        Self {
            min_version: WindowsTlsVersion::Tls12,
            verify_certificates: true,
            verify_hostname: true,
        }
    }
}

impl WindowsTlsConfig {
    /// Creates a secure default [`WindowsTlsConfig`] (`Tls12`, certificate & hostname
    /// verification enabled).
    pub const fn new() -> Self {
        Self {
            min_version: WindowsTlsVersion::Tls12,
            verify_certificates: true,
            verify_hostname: true,
        }
    }

    /// Sets the minimum permitted TLS protocol version.
    #[must_use]
    pub const fn with_min_version(mut self, min_version: WindowsTlsVersion) -> Self {
        self.min_version = min_version;
        self
    }

    /// Explicitly configures certificate chain validation.
    ///
    /// Disabling certificate validation weakens transport security and should only be
    /// used in explicitly controlled local test scenarios.
    #[must_use]
    pub const fn with_verify_certificates(mut self, verify_certificates: bool) -> Self {
        self.verify_certificates = verify_certificates;
        self
    }

    /// Explicitly configures peer hostname verification against the SNI target name.
    ///
    /// Disabling hostname verification weakens transport security and should only be
    /// used in explicitly controlled local test scenarios.
    #[must_use]
    pub const fn with_verify_hostname(mut self, verify_hostname: bool) -> Self {
        self.verify_hostname = verify_hostname;
        self
    }

    const fn to_win32(self) -> Win32TlsConfig {
        Win32TlsConfig {
            min_version: self.min_version.to_win32(),
            verify_certificates: self.verify_certificates,
            verify_hostname: self.verify_hostname,
        }
    }
}

/// Negotiated parameters of an active Windows `SChannel` TLS session.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WindowsTlsConnectionInfo {
    /// Negotiated TLS protocol version.
    pub protocol_version: WindowsTlsVersion,
    /// Raw Windows `SP_PROT_*` protocol bitmask.
    pub protocol_bits: u32,
    /// Negotiated symmetric cipher algorithm identifier.
    pub cipher_alg_id: u32,
    /// Negotiated symmetric cipher strength in bits.
    pub cipher_strength: u32,
    /// Negotiated hash algorithm identifier.
    pub hash_alg_id: u32,
    /// Negotiated hash strength in bits.
    pub hash_strength: u32,
    /// Negotiated key-exchange algorithm identifier.
    pub key_exchange_alg_id: u32,
    /// Negotiated key-exchange strength in bits.
    pub key_exchange_strength: u32,
    /// Validated SNI hostname requested during the handshake.
    pub server_name: String,
    /// `true` iff both certificate chain validation and hostname verification were enabled.
    pub peer_verified: bool,
}

impl From<&Win32TlsConnectionInfo> for WindowsTlsConnectionInfo {
    fn from(info: &Win32TlsConnectionInfo) -> Self {
        Self {
            protocol_version: WindowsTlsVersion::from_win32(info.protocol_version),
            protocol_bits: info.protocol_bits,
            cipher_alg_id: info.cipher_alg_id,
            cipher_strength: info.cipher_strength,
            hash_alg_id: info.hash_alg_id,
            hash_strength: info.hash_strength,
            key_exchange_alg_id: info.key_exchange_alg_id,
            key_exchange_strength: info.key_exchange_strength,
            server_name: info.server_name.clone(),
            peer_verified: info.peer_verified,
        }
    }
}

/// Offline diagnostic status of the native Windows 11 `SChannel` TLS stack.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WindowsSchannelStatus {
    /// `true` when Windows `SChannel` outbound credentials initialized cleanly.
    pub available: bool,
    /// `true` when TLS 1.2+ outbound credential acquisition succeeded.
    pub tls12_supported: bool,
    /// `true` when TLS 1.3-only outbound credential acquisition succeeded.
    pub tls13_supported: bool,
    /// Security package comment reported by Windows `SChannel`.
    pub package_comment: String,
}

impl From<Win32SchannelProbe> for WindowsSchannelStatus {
    fn from(probe: Win32SchannelProbe) -> Self {
        Self {
            available: probe.available,
            tls12_supported: probe.tls12_supported,
            tls13_supported: probe.tls13_supported,
            package_comment: probe.package_comment,
        }
    }
}

/// Probes native Windows 11 `SChannel` TLS 1.2/1.3 availability completely offline without
/// opening any network sockets.
///
/// # Errors
///
/// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if Windows `SChannel` outbound
/// credentials cannot be initialized.
pub fn probe_windows_tls() -> Result<WindowsSchannelStatus> {
    probe_schannel_available().map(WindowsSchannelStatus::from)
}

/// Pure-safe Windows 11 `SChannel` TLS 1.2 / TLS 1.3 client stream implementing
/// [`Read`] and [`Write`].
pub struct WindowsTlsStream<S: Read + Write> {
    inner: Win32TlsStream<S>,
    connection_info: WindowsTlsConnectionInfo,
}

impl<S: Read + Write> fmt::Debug for WindowsTlsStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsTlsStream")
            .field("connection_info", &self.connection_info)
            .finish_non_exhaustive()
    }
}

impl<S: Read + Write> WindowsTlsStream<S> {
    /// Establishes a Windows 11 `SChannel` TLS 1.2/1.3 client session over an existing
    /// synchronous transport `stream`.
    ///
    /// Validates `server_name` strictly before invoking `SChannel` and fails closed if
    /// certificate validation, hostname verification, or the minimum TLS version requirement
    /// is not satisfied.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] with [`PLATFORM_CODE_TLS`] on
    /// invalid SNI hostname, handshake failure, certificate/hostname mismatch, or transport
    /// I/O error.
    pub fn connect(stream: S, server_name: &str, config: &WindowsTlsConfig) -> Result<Self> {
        validate_server_name(server_name)?;
        let win32_cfg = config.to_win32();
        let inner = Win32TlsStream::connect(stream, server_name, &win32_cfg)?;
        let connection_info = WindowsTlsConnectionInfo::from(inner.connection_info());
        Ok(Self {
            inner,
            connection_info,
        })
    }

    /// Returns the negotiated TLS protocol and cipher parameters for this session.
    pub fn connection_info(&self) -> &WindowsTlsConnectionInfo {
        &self.connection_info
    }

    /// Sends a TLS `close_notify` alert and flushes the underlying transport.
    ///
    /// Calling `shutdown` more than once is an idempotent no-op.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if sending `close_notify` fails.
    pub fn shutdown(&mut self) -> Result<()> {
        self.inner.shutdown()
    }

    /// Returns a shared reference to the underlying transport stream.
    pub fn get_ref(&self) -> &S {
        self.inner.get_ref()
    }

    /// Returns a mutable reference to the underlying transport stream.
    pub fn get_mut(&mut self) -> &mut S {
        self.inner.get_mut()
    }

    /// Consumes the TLS stream wrapper and returns the underlying transport stream.
    pub fn into_inner(self) -> S {
        self.inner.into_inner()
    }
}

impl WindowsTlsStream<TcpStream> {
    /// Opens a TCP connection to `(host, port)` and completes a Windows 11 `SChannel` TLS
    /// 1.2/1.3 client handshake using `host` as the validated SNI server name.
    ///
    /// Validates `host` and `port` strictly before attempting any DNS resolution or TCP
    /// socket connection.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] with [`PLATFORM_CODE_TLS`] if
    /// `host` is not a valid SNI hostname, `port == 0`, TCP connection fails, or the TLS
    /// handshake fails.
    pub fn connect_tcp(host: &str, port: u16, config: &WindowsTlsConfig) -> Result<Self> {
        validate_server_name(host)?;
        if port == 0 {
            return Err(ForgeError::new(
                ErrorCode::new(ErrorDomain::Platform, PLATFORM_CODE_TLS),
                "TLS target TCP port must be non-zero",
            )
            .with_context("WindowsTlsStream::connect_tcp"));
        }

        let tcp = TcpStream::connect((host, port)).map_err(|err| {
            ForgeError::new(
                ErrorCode::new(ErrorDomain::Platform, PLATFORM_CODE_TLS),
                format!("failed to connect TCP stream to {host}:{port}: {err}"),
            )
            .with_context("WindowsTlsStream::connect_tcp")
            .with_source(err)
        })?;

        Self::connect(tcp, host, config)
    }
}

impl<S: Read + Write> Read for WindowsTlsStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<S: Read + Write> Write for WindowsTlsStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_fail_closed() {
        let cfg = WindowsTlsConfig::default();
        assert_eq!(cfg.min_version, WindowsTlsVersion::Tls12);
        assert!(cfg.verify_certificates);
        assert!(cfg.verify_hostname);
        assert_eq!(cfg.min_version.as_str(), "TLS 1.2");
        assert_eq!(WindowsTlsVersion::Tls13.as_str(), "TLS 1.3");
        assert!(WindowsTlsVersion::Tls13 > WindowsTlsVersion::Tls12);
    }

    #[test]
    fn connect_tcp_rejects_invalid_host_and_zero_port_before_networking() {
        let err =
            WindowsTlsStream::connect_tcp("bad\r\nhost", 443, &WindowsTlsConfig::default()).err();
        assert!(err.is_some());
        if let Some(e) = err {
            assert_eq!(e.domain(), ErrorDomain::Platform);
            assert_eq!(e.code().number(), PLATFORM_CODE_TLS);
        }

        let zero_port =
            WindowsTlsStream::connect_tcp("localhost", 0, &WindowsTlsConfig::default()).err();
        assert!(zero_port.is_some());
        if let Some(e) = zero_port {
            assert_eq!(e.domain(), ErrorDomain::Platform);
            assert_eq!(e.code().number(), PLATFORM_CODE_TLS);
        }
    }
}
