//! Native Windows 11 OS `SChannel` SSPI TLS 1.2 / TLS 1.3 client engine.
//!
//! Uses Windows' built-in FIPS-validated `SChannel` Security Support Provider
//! (`Microsoft Unified Security Protocol Provider`) and the Windows Root CA certificate
//! store through `windows-rs` SSPI bindings (`AcquireCredentialsHandleW`,
//! `InitializeSecurityContextW`, `DecryptMessage`, `EncryptMessage`,
//! `QueryContextAttributesW`, `ApplyControlToken`).
//!
//! All `unsafe` SSPI calls and RAII handle guards are strictly isolated inside the
//! private [`ffi`] submodule with explicit `// SAFETY:` invariants.

use core::fmt;
use std::io::{self, Read, Write};

use forge_foundation::Result;
use serde::{Deserialize, Serialize};

use crate::error::{PLATFORM_CODE_TLS, platform_message};

/// Maximum valid DNS/SNI hostname length in bytes (RFC 1035 / RFC 6066).
pub const MAX_SNI_HOSTNAME_LEN: usize = 253;

/// Maximum buffered incoming handshake ciphertext bytes before failing closed (`256 KiB`).
pub const MAX_HANDSHAKE_BUFFER_BYTES: usize = 256 * 1024;

/// Maximum buffered incoming application ciphertext bytes during `Read` (`256 KiB`).
const MAX_READ_CIPHERTEXT_BYTES: usize = 256 * 1024;

/// Maximum `InitializeSecurityContextW` handshake round-trips before failing closed.
const MAX_HANDSHAKE_STEPS: usize = 64;

/// Chunk size used when reading ciphertext from the underlying transport stream.
const READ_CHUNK_BYTES: usize = 16 * 1024;

/// Supported modern TLS protocol versions enforced by the Windows `SChannel` client engine.
///
/// Legacy protocols (SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1) are unconditionally disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Win32TlsVersion {
    /// Transport Layer Security 1.2 (`SP_PROT_TLS1_2_CLIENT`).
    Tls12,
    /// Transport Layer Security 1.3 (`SP_PROT_TLS1_3_CLIENT`).
    Tls13,
}

impl Win32TlsVersion {
    /// Maps a Windows `SChannel` `SP_PROT_*` protocol bitmask to a [`Win32TlsVersion`].
    ///
    /// Returns `None` for any legacy or unrecognized protocol bitmask (fail-closed).
    pub const fn from_sp_prot(protocol_bits: u32) -> Option<Self> {
        if (protocol_bits & ffi::SP_PROT_TLS1_3_CLIENT_BIT) != 0 {
            Some(Self::Tls13)
        } else if (protocol_bits & ffi::SP_PROT_TLS1_2_CLIENT_BIT) != 0 {
            Some(Self::Tls12)
        } else {
            None
        }
    }

    /// Returns the canonical human-readable protocol name (`"TLS 1.2"` or `"TLS 1.3"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls12 => "TLS 1.2",
            Self::Tls13 => "TLS 1.3",
        }
    }

    /// Returns the `TLS_PARAMETERS::grbitDisabledProtocols` mask enforcing this minimum
    /// TLS version while unconditionally disabling PCT 1.0, SSL 2.0, SSL 3.0, TLS 1.0,
    /// and TLS 1.1.
    pub const fn disabled_protocol_mask(self) -> u32 {
        ffi::disabled_protocol_mask(self)
    }
}

impl fmt::Display for Win32TlsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configuration for a Windows 11 `SChannel` outbound TLS client session.
///
/// [`Default`] enforces fail-closed modern security settings:
/// - `min_version = Win32TlsVersion::Tls12` (enabling TLS 1.2 and TLS 1.3 only)
/// - `verify_certificates = true` (Windows Root CA chain validation enabled)
/// - `verify_hostname = true` (SNI / peer certificate hostname verification enabled)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Win32TlsConfig {
    /// Minimum permitted TLS protocol version (default: [`Win32TlsVersion::Tls12`]).
    pub min_version: Win32TlsVersion,
    /// Whether `SChannel` automatically validates the server certificate chain against the
    /// Windows Root CA store (default: `true`).
    pub verify_certificates: bool,
    /// Whether `SChannel` verifies that the server certificate matches the requested SNI
    /// hostname (default: `true`).
    pub verify_hostname: bool,
}

impl Default for Win32TlsConfig {
    fn default() -> Self {
        Self {
            min_version: Win32TlsVersion::Tls12,
            verify_certificates: true,
            verify_hostname: true,
        }
    }
}

impl Win32TlsConfig {
    /// Creates a secure default [`Win32TlsConfig`] (TLS 1.2+, certificate & hostname
    /// verification enabled).
    pub const fn new() -> Self {
        Self {
            min_version: Win32TlsVersion::Tls12,
            verify_certificates: true,
            verify_hostname: true,
        }
    }

    /// Sets the minimum permitted TLS protocol version.
    #[must_use]
    pub const fn with_min_version(mut self, min_version: Win32TlsVersion) -> Self {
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
}

/// Negotiated cryptographic parameters of an established Windows `SChannel` TLS session
/// queried via `QueryContextAttributesW(SECPKG_ATTR_CONNECTION_INFO)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Win32TlsConnectionInfo {
    /// Negotiated TLS version ([`Win32TlsVersion::Tls12`] or [`Win32TlsVersion::Tls13`]).
    pub protocol_version: Win32TlsVersion,
    /// Raw Windows `SP_PROT_*` protocol bitmask returned by `SecPkgContext_ConnectionInfo`.
    pub protocol_bits: u32,
    /// Windows CryptoAPI/CNG cipher algorithm identifier (`aiCipher`).
    pub cipher_alg_id: u32,
    /// Negotiated symmetric cipher strength in bits (`dwCipherStrength`).
    pub cipher_strength: u32,
    /// Windows CryptoAPI/CNG hash algorithm identifier (`aiHash`).
    pub hash_alg_id: u32,
    /// Negotiated hash/MAC strength in bits (`dwHashStrength`).
    pub hash_strength: u32,
    /// Windows CryptoAPI/CNG key-exchange algorithm identifier (`aiExch`).
    pub key_exchange_alg_id: u32,
    /// Negotiated key-exchange strength in bits (`dwExchStrength`).
    pub key_exchange_strength: u32,
    /// Validated SNI server hostname requested during the handshake.
    pub server_name: String,
    /// `true` iff both certificate chain validation and hostname verification were enabled.
    pub peer_verified: bool,
}

/// Offline probe report describing native Windows `SChannel` SSPI availability.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Win32SchannelProbe {
    /// `true` when Windows `SChannel` outbound credentials initialized cleanly.
    pub available: bool,
    /// `true` when TLS 1.2+ outbound credential acquisition succeeded.
    pub tls12_supported: bool,
    /// `true` when TLS 1.3-only outbound credential acquisition succeeded.
    pub tls13_supported: bool,
    /// Package comment string queried from `QuerySecurityPackageInfoW(UNISP_NAME_W)`.
    pub package_comment: String,
}

/// Parsed summary of a TLS record carrying a `ClientHello` handshake message.
///
/// Used by deterministic pure-safe tests and diagnostics to inspect authentic `SChannel`
/// `ClientHello` frames without requiring external network access.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TlsClientHelloSummary {
    /// TLS record content type (must be `0x16` for Handshake).
    pub record_content_type: u8,
    /// TLS record major version byte (must be `0x03`).
    pub record_major_version: u8,
    /// TLS record minor version byte (`0x01..=0x03`).
    pub record_minor_version: u8,
    /// TLS handshake message type (must be `0x01` for `ClientHello`).
    pub handshake_type: u8,
    /// SNI `host_name` extracted from TLS extension `0x0000`, if present.
    pub sni_hostname: Option<String>,
}

/// Validates a TLS SNI server hostname before invoking any Win32 SSPI API.
///
/// Rejects empty hostnames, hostnames exceeding [`MAX_SNI_HOSTNAME_LEN`] (`253` bytes),
/// NUL bytes, CR/LF, whitespace, ASCII control characters, non-ASCII characters, invalid
/// label separators (leading/trailing `.` or `..`), labels longer than 63 bytes, and any
/// characters outside `[A-Za-z0-9.-]`.
///
/// # Errors
///
/// Returns a [`ForgeError`](forge_foundation::ForgeError) in
/// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) with
/// [`PLATFORM_CODE_TLS`] when `server_name` is invalid.
pub fn validate_server_name(server_name: &str) -> Result<()> {
    if server_name.is_empty() {
        return Err(platform_message(
            PLATFORM_CODE_TLS,
            "validate_server_name",
            "TLS SNI server name must not be empty",
        ));
    }
    if server_name.len() > MAX_SNI_HOSTNAME_LEN {
        return Err(platform_message(
            PLATFORM_CODE_TLS,
            "validate_server_name",
            format!(
                "TLS SNI server name length {} exceeds maximum {} bytes",
                server_name.len(),
                MAX_SNI_HOSTNAME_LEN
            ),
        ));
    }
    if server_name.bytes().any(|b| b == 0) {
        return Err(platform_message(
            PLATFORM_CODE_TLS,
            "validate_server_name",
            "TLS SNI server name must not contain NUL bytes",
        ));
    }
    if server_name
        .chars()
        .any(|c| c == '\r' || c == '\n' || c.is_whitespace() || c.is_control())
    {
        return Err(platform_message(
            PLATFORM_CODE_TLS,
            "validate_server_name",
            "TLS SNI server name must not contain whitespace, CR/LF, or control characters",
        ));
    }
    if !server_name.is_ascii()
        || !server_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(platform_message(
            PLATFORM_CODE_TLS,
            "validate_server_name",
            "TLS SNI server name contains invalid characters (allowed: ASCII letters, digits, '.', '-')",
        ));
    }
    if server_name.starts_with('.') || server_name.ends_with('.') || server_name.contains("..") {
        return Err(platform_message(
            PLATFORM_CODE_TLS,
            "validate_server_name",
            "TLS SNI server name must not have leading, trailing, or empty labels",
        ));
    }
    for label in server_name.split('.') {
        if label.len() > 63 {
            return Err(platform_message(
                PLATFORM_CODE_TLS,
                "validate_server_name",
                format!(
                    "TLS SNI server name label `{label}` exceeds maximum 63-byte DNS label length"
                ),
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(platform_message(
                PLATFORM_CODE_TLS,
                "validate_server_name",
                format!("TLS SNI server name label `{label}` must not start or end with '-'"),
            ));
        }
    }
    Ok(())
}

/// Pure-safe parser that inspects a raw TLS record buffer for a valid `ClientHello`
/// handshake message and extracts its RFC 6066 SNI (`server_name`, extension `0x0000`)
/// host name when present.
///
/// Returns `None` if `bytes` does not begin with a well-formed TLS Handshake `ClientHello`
/// record.
pub fn inspect_tls_client_hello(bytes: &[u8]) -> Option<TlsClientHelloSummary> {
    if bytes.len() < 5 {
        return None;
    }
    let record_content_type = bytes[0];
    let record_major_version = bytes[1];
    let record_minor_version = bytes[2];
    let record_len = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));

    if record_content_type != 0x16
        || record_major_version != 0x03
        || !(0x01..=0x03).contains(&record_minor_version)
    {
        return None;
    }

    let payload = bytes.get(5..5_usize.checked_add(record_len)?)?;
    if payload.len() < 4 {
        return None;
    }
    let handshake_type = payload[0];
    if handshake_type != 0x01 {
        return None;
    }
    let hs_len =
        (usize::from(payload[1]) << 16) | (usize::from(payload[2]) << 8) | usize::from(payload[3]);
    let body = payload.get(4..4_usize.checked_add(hs_len)?)?;

    let sni_hostname = parse_client_hello_sni(body);

    Some(TlsClientHelloSummary {
        record_content_type,
        record_major_version,
        record_minor_version,
        handshake_type,
        sni_hostname,
    })
}

fn parse_client_hello_sni(body: &[u8]) -> Option<String> {
    // ClientHello layout:
    //   2 bytes legacy_version + 32 bytes random
    //   1 byte session_id_len + session_id
    //   2 bytes cipher_suites_len + cipher_suites
    //   1 byte compression_methods_len + compression_methods
    //   2 bytes extensions_len + extensions
    let mut cursor = 2_usize.checked_add(32)?;
    let session_id_len = usize::from(*body.get(cursor)?);
    cursor = cursor.checked_add(1)?.checked_add(session_id_len)?;

    let cs_hi = *body.get(cursor)?;
    let cs_lo = *body.get(cursor.checked_add(1)?)?;
    let cipher_suites_len = usize::from(u16::from_be_bytes([cs_hi, cs_lo]));
    cursor = cursor.checked_add(2)?.checked_add(cipher_suites_len)?;

    let comp_len = usize::from(*body.get(cursor)?);
    cursor = cursor.checked_add(1)?.checked_add(comp_len)?;

    let ext_hi = *body.get(cursor)?;
    let ext_lo = *body.get(cursor.checked_add(1)?)?;
    let extensions_len = usize::from(u16::from_be_bytes([ext_hi, ext_lo]));
    let ext_start = cursor.checked_add(2)?;
    let ext_end = ext_start.checked_add(extensions_len)?;
    let mut ext = body.get(ext_start..ext_end)?;

    while ext.len() >= 4 {
        let ext_type = u16::from_be_bytes([ext[0], ext[1]]);
        let ext_len = usize::from(u16::from_be_bytes([ext[2], ext[3]]));
        let data = ext.get(4..4_usize.checked_add(ext_len)?)?;
        if ext_type == 0x0000 {
            return parse_sni_extension_data(data);
        }
        ext = ext.get(4_usize.checked_add(ext_len)?..)?;
    }
    None
}

fn parse_sni_extension_data(data: &[u8]) -> Option<String> {
    if data.len() < 2 {
        return None;
    }
    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    let mut list = data.get(2..2_usize.checked_add(list_len)?)?;
    while list.len() >= 3 {
        let name_type = list[0];
        let name_len = usize::from(u16::from_be_bytes([list[1], list[2]]));
        let name_bytes = list.get(3..3_usize.checked_add(name_len)?)?;
        if name_type == 0x00 {
            return std::str::from_utf8(name_bytes).ok().map(str::to_owned);
        }
        list = list.get(3_usize.checked_add(name_len)?..)?;
    }
    None
}

/// Pure-safe helper that retains the trailing `extra_len` bytes of `buf` in place
/// (corresponding to an SSPI `SECBUFFER_EXTRA` remainder) or clears `buf` when
/// `extra_len == 0`.
///
/// Returns `false` if `extra_len > buf.len()`, leaving `buf` unmodified.
fn retain_trailing_extra(buf: &mut Vec<u8>, extra_len: usize) -> bool {
    if extra_len == 0 {
        buf.clear();
        return true;
    }
    if extra_len > buf.len() {
        return false;
    }
    let start = buf.len() - extra_len;
    if start > 0 {
        buf.copy_within(start.., 0);
        buf.truncate(extra_len);
    }
    true
}

/// Pure-safe helper that computes the slice range `(start, end)` of an interior pointer
/// within `base..base + total_len`, rejecting any out-of-bounds or overflowing range.
fn compute_interior_range(
    base_addr: usize,
    total_len: usize,
    ptr_addr: usize,
    sub_len: usize,
) -> Option<(usize, usize)> {
    let start = ptr_addr.checked_sub(base_addr)?;
    let end = start.checked_add(sub_len)?;
    if end <= total_len {
        Some((start, end))
    } else {
        None
    }
}

/// Probes native Windows 11 `SChannel` availability completely offline (zero network access)
/// by querying `UNISP_NAME_W` package metadata and acquiring/releasing real outbound TLS
/// 1.2 and TLS 1.3 SSPI credential handles via RAII guards.
///
/// # Errors
///
/// Returns a [`ForgeError`](forge_foundation::ForgeError) in
/// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) with
/// [`PLATFORM_CODE_TLS`] if `SChannel` credential acquisition fails for both TLS 1.2 and
/// TLS 1.3.
pub fn probe_schannel_available() -> Result<Win32SchannelProbe> {
    ffi::probe_schannel()
}

/// Authenticated and encrypted Windows 11 `SChannel` TLS 1.2 / TLS 1.3 client stream
/// wrapping any synchronous [`Read`] + [`Write`] byte transport.
///
/// All underlying SSPI handles (`CredHandle` and `CtxtHandle`) are owned by RAII drop
/// guards and released deterministically when the stream is dropped.
pub struct Win32TlsStream<S: Read + Write> {
    stream: S,
    cred: ffi::CredHandleGuard,
    ctxt: ffi::CtxtHandleGuard,
    server_name_utf16: Vec<u16>,
    config: Win32TlsConfig,
    stream_sizes: ffi::StreamSizes,
    connection_info: Win32TlsConnectionInfo,
    encrypted_in: Vec<u8>,
    plaintext_out: Vec<u8>,
    plaintext_offset: usize,
    eof: bool,
    shutdown_sent: bool,
}

impl<S: Read + Write> fmt::Debug for Win32TlsStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Win32TlsStream")
            .field("connection_info", &self.connection_info)
            .field("buffered_ciphertext_bytes", &self.encrypted_in.len())
            .field(
                "buffered_plaintext_bytes",
                &self
                    .plaintext_out
                    .len()
                    .saturating_sub(self.plaintext_offset),
            )
            .field("eof", &self.eof)
            .field("shutdown_sent", &self.shutdown_sent)
            .finish_non_exhaustive()
    }
}

impl<S: Read + Write> Win32TlsStream<S> {
    /// Performs a full Windows `SChannel` TLS 1.2/1.3 client handshake over `stream` for
    /// `server_name` using `config`.
    ///
    /// Rejects invalid SNI hostnames before invoking Win32 SSPI, enforces
    /// `connection_info.protocol_version >= config.min_version` fail-closed, and releases
    /// all SSPI handles cleanly on any error.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) with
    /// [`PLATFORM_CODE_TLS`] if `server_name` is invalid, credential acquisition fails,
    /// the TLS handshake or certificate/hostname verification fails, the negotiated TLS
    /// protocol is below `config.min_version`, or the underlying transport returns an I/O
    /// error.
    pub fn connect(mut stream: S, server_name: &str, config: &Win32TlsConfig) -> Result<Self> {
        validate_server_name(server_name)?;
        let server_name_utf16 = crate::clipboard::encode_utf16_nul(server_name);
        let cred = ffi::acquire_outbound_credentials(*config)?;
        let mut encrypted_in = Vec::new();
        let ctxt = ffi::perform_client_handshake(
            &mut stream,
            &cred,
            None,
            &server_name_utf16,
            *config,
            &mut encrypted_in,
        )?;
        let stream_sizes = ffi::query_stream_sizes(&ctxt)?;
        let connection_info = ffi::query_connection_info(&ctxt, server_name, *config)?;

        if connection_info.protocol_version < config.min_version {
            return Err(platform_message(
                PLATFORM_CODE_TLS,
                "Win32TlsStream::connect",
                format!(
                    "negotiated TLS version {} is below required minimum {}",
                    connection_info.protocol_version, config.min_version
                ),
            ));
        }

        Ok(Self {
            stream,
            cred,
            ctxt,
            server_name_utf16,
            config: *config,
            stream_sizes,
            connection_info,
            encrypted_in,
            plaintext_out: Vec::new(),
            plaintext_offset: 0,
            eof: false,
            shutdown_sent: false,
        })
    }

    /// Returns the negotiated TLS protocol, cipher, hash, key exchange, and verification
    /// metadata for this active session.
    pub fn connection_info(&self) -> &Win32TlsConnectionInfo {
        &self.connection_info
    }

    /// Sends a standards-compliant TLS `close_notify` alert via
    /// `ApplyControlToken(SCHANNEL_SHUTDOWN)` + `InitializeSecurityContextW` and flushes
    /// the underlying transport.
    ///
    /// Calling `shutdown` more than once is an idempotent no-op.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`](forge_foundation::ForgeError) in
    /// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) with
    /// [`PLATFORM_CODE_TLS`] if generating or transmitting the `close_notify` record fails.
    pub fn shutdown(&mut self) -> Result<()> {
        if self.shutdown_sent {
            return Ok(());
        }
        ffi::send_close_notify(
            &mut self.stream,
            &self.cred,
            &mut self.ctxt,
            &self.server_name_utf16,
            self.config,
        )?;
        self.shutdown_sent = true;
        Ok(())
    }

    /// Returns a shared reference to the underlying byte transport.
    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// Returns a mutable reference to the underlying byte transport.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// Consumes the TLS wrapper and returns the underlying byte transport after releasing
    /// the `SChannel` context and credential handles.
    pub fn into_inner(self) -> S {
        self.stream
    }

    fn drain_plaintext(&mut self, buf: &mut [u8]) -> usize {
        let available = self
            .plaintext_out
            .len()
            .saturating_sub(self.plaintext_offset);
        if available == 0 {
            return 0;
        }
        let to_copy = available.min(buf.len());
        let end = self.plaintext_offset + to_copy;
        buf[..to_copy].copy_from_slice(&self.plaintext_out[self.plaintext_offset..end]);
        self.plaintext_offset = end;
        if self.plaintext_offset >= self.plaintext_out.len() {
            self.plaintext_out.clear();
            self.plaintext_offset = 0;
        }
        to_copy
    }

    fn read_more_ciphertext(&mut self) -> io::Result<usize> {
        let remaining_cap = MAX_READ_CIPHERTEXT_BYTES.saturating_sub(self.encrypted_in.len());
        if remaining_cap == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "incoming TLS record exceeded maximum buffer capacity ({MAX_READ_CIPHERTEXT_BYTES} bytes)"
                ),
            ));
        }
        let chunk_len = READ_CHUNK_BYTES.min(remaining_cap);
        let mut temp = vec![0_u8; chunk_len];
        let n = self.stream.read(&mut temp)?;
        self.encrypted_in.extend_from_slice(&temp[..n]);
        Ok(n)
    }

    fn handle_renegotiate(&mut self) -> io::Result<()> {
        let existing_ctxt = self.ctxt.clone_raw_handle();
        let new_ctxt = ffi::perform_client_handshake(
            &mut self.stream,
            &self.cred,
            Some(existing_ctxt),
            &self.server_name_utf16,
            self.config,
            &mut self.encrypted_in,
        )
        .map_err(io::Error::other)?;
        // `perform_client_handshake` reuses the same SSPI context handle during renegotiation;
        // disarm the temporary ownership wrapper and update our stored handle in place.
        self.ctxt.replace_renegotiated_handle(new_ctxt);
        let sizes = ffi::query_stream_sizes(&self.ctxt).map_err(io::Error::other)?;
        let info =
            ffi::query_connection_info(&self.ctxt, &self.connection_info.server_name, self.config)
                .map_err(io::Error::other)?;
        if info.protocol_version < self.config.min_version {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "renegotiated TLS version {} is below required minimum {}",
                    info.protocol_version, self.config.min_version
                ),
            ));
        }
        self.stream_sizes = sizes;
        self.connection_info = info;
        Ok(())
    }
}

impl<S: Read + Write> Read for Win32TlsStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let copied = self.drain_plaintext(buf);
        if copied > 0 {
            return Ok(copied);
        }
        if self.eof {
            return Ok(0);
        }

        let mut need_more_bytes = self.encrypted_in.is_empty();
        loop {
            if need_more_bytes {
                let n = self.read_more_ciphertext()?;
                if n == 0 {
                    if self.encrypted_in.is_empty() {
                        self.eof = true;
                        return Ok(0);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed transport connection mid-TLS record",
                    ));
                }
            }

            match ffi::decrypt_record(&self.ctxt, &mut self.encrypted_in, &mut self.plaintext_out)?
            {
                ffi::DecryptOutcome::Data => {
                    let copied = self.drain_plaintext(buf);
                    if copied > 0 {
                        return Ok(copied);
                    }
                    // Zero-length decrypted payload (e.g. TLS 1.3 post-handshake ticket);
                    // continue draining buffered ciphertext or reading the next record.
                    need_more_bytes = self.encrypted_in.is_empty();
                }
                ffi::DecryptOutcome::Incomplete => {
                    need_more_bytes = true;
                }
                ffi::DecryptOutcome::ContextExpired => {
                    self.encrypted_in.clear();
                    self.eof = true;
                    return Ok(0);
                }
                ffi::DecryptOutcome::Renegotiate => {
                    self.handle_renegotiate()?;
                    need_more_bytes = self.encrypted_in.is_empty();
                }
            }
        }
    }
}

impl<S: Read + Write> Write for Win32TlsStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.shutdown_sent {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "cannot write to a Windows SChannel TLS stream after shutdown",
            ));
        }

        let max_msg = self.stream_sizes.max_message.max(1);
        let chunk = &buf[..buf.len().min(max_msg)];
        let record = ffi::encrypt_chunk(&self.ctxt, &self.stream_sizes, chunk)?;
        self.stream.write_all(&record)?;
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[allow(unsafe_code)]
mod ffi {
    use core::ffi::c_void;
    use core::mem::ManuallyDrop;
    use core::ptr;
    use core::slice;
    use std::io::{self, Read, Write};

    use forge_foundation::Result;
    use windows::Win32::Foundation::{
        SEC_E_INCOMPLETE_MESSAGE, SEC_E_OK, SEC_I_CONTEXT_EXPIRED, SEC_I_CONTINUE_NEEDED,
        SEC_I_RENEGOTIATE,
    };
    use windows::Win32::Security::Authentication::Identity::{
        AcquireCredentialsHandleW, ApplyControlToken, DecryptMessage, DeleteSecurityContext,
        EncryptMessage, FreeContextBuffer, FreeCredentialsHandle, ISC_REQ_ALLOCATE_MEMORY,
        ISC_REQ_CONFIDENTIALITY, ISC_REQ_EXTENDED_ERROR, ISC_REQ_FLAGS,
        ISC_REQ_MANUAL_CRED_VALIDATION, ISC_REQ_REPLAY_DETECT, ISC_REQ_SEQUENCE_DETECT,
        ISC_REQ_STREAM, ISC_REQ_USE_SUPPLIED_CREDS, InitializeSecurityContextW,
        QueryContextAttributesW, QuerySecurityPackageInfoW, SCH_CRED_AUTO_CRED_VALIDATION,
        SCH_CRED_MANUAL_CRED_VALIDATION, SCH_CRED_NO_SERVERNAME_CHECK, SCH_CREDENTIALS,
        SCH_CREDENTIALS_VERSION, SCH_USE_STRONG_CRYPTO, SCHANNEL_SHUTDOWN, SECBUFFER_ALERT,
        SECBUFFER_DATA, SECBUFFER_EMPTY, SECBUFFER_EXTRA, SECBUFFER_STREAM_HEADER,
        SECBUFFER_STREAM_TRAILER, SECBUFFER_TOKEN, SECBUFFER_VERSION, SECPKG_ATTR_CONNECTION_INFO,
        SECPKG_ATTR_STREAM_SIZES, SECPKG_CRED_OUTBOUND, SECURITY_NATIVE_DREP, SP_PROT_PCT1_CLIENT,
        SP_PROT_SSL2_CLIENT, SP_PROT_SSL3_CLIENT, SP_PROT_TLS1_0_CLIENT, SP_PROT_TLS1_1_CLIENT,
        SP_PROT_TLS1_2_CLIENT, SP_PROT_TLS1_3_CLIENT, SecBuffer, SecBufferDesc,
        SecPkgContext_ConnectionInfo, SecPkgContext_StreamSizes, SecPkgInfoW, TLS_PARAMETERS,
        UNISP_NAME_W,
    };
    use windows::Win32::Security::Credentials::SecHandle;
    use windows_core::PCWSTR;

    use super::{
        MAX_HANDSHAKE_BUFFER_BYTES, MAX_HANDSHAKE_STEPS, READ_CHUNK_BYTES, Win32SchannelProbe,
        Win32TlsConfig, Win32TlsConnectionInfo, Win32TlsVersion, compute_interior_range,
        retain_trailing_extra,
    };
    use crate::error::{PLATFORM_CODE_TLS, from_hresult, from_windows_error, platform_message};

    pub(super) const SP_PROT_TLS1_2_CLIENT_BIT: u32 = SP_PROT_TLS1_2_CLIENT;
    pub(super) const SP_PROT_TLS1_3_CLIENT_BIT: u32 = SP_PROT_TLS1_3_CLIENT;

    const MAX_PACKAGE_COMMENT_UTF16_UNITS: usize = 4096;

    pub(super) const fn disabled_protocol_mask(min_version: Win32TlsVersion) -> u32 {
        let legacy_disabled = SP_PROT_PCT1_CLIENT
            | SP_PROT_SSL2_CLIENT
            | SP_PROT_SSL3_CLIENT
            | SP_PROT_TLS1_0_CLIENT
            | SP_PROT_TLS1_1_CLIENT;
        match min_version {
            Win32TlsVersion::Tls12 => legacy_disabled,
            Win32TlsVersion::Tls13 => legacy_disabled | SP_PROT_TLS1_2_CLIENT,
        }
    }

    const fn build_schannel_cred_flags(config: Win32TlsConfig) -> u32 {
        let mut flags = SCH_USE_STRONG_CRYPTO.0;
        if config.verify_certificates {
            flags |= SCH_CRED_AUTO_CRED_VALIDATION.0;
        } else {
            flags |= SCH_CRED_MANUAL_CRED_VALIDATION.0;
        }
        if !config.verify_hostname {
            flags |= SCH_CRED_NO_SERVERNAME_CHECK.0;
        }
        flags
    }

    fn build_isc_req_flags(config: Win32TlsConfig) -> ISC_REQ_FLAGS {
        let mut flags = ISC_REQ_SEQUENCE_DETECT
            | ISC_REQ_REPLAY_DETECT
            | ISC_REQ_CONFIDENTIALITY
            | ISC_REQ_ALLOCATE_MEMORY
            | ISC_REQ_STREAM
            | ISC_REQ_USE_SUPPLIED_CREDS
            | ISC_REQ_EXTENDED_ERROR;
        if !config.verify_certificates {
            flags |= ISC_REQ_MANUAL_CRED_VALIDATION;
        }
        flags
    }

    /// Validated `SecPkgContext_StreamSizes` converted to `usize` for safe buffer math.
    #[derive(Debug, Clone, Copy)]
    pub(super) struct StreamSizes {
        pub(super) header: usize,
        pub(super) trailer: usize,
        pub(super) max_message: usize,
    }

    /// Outcome of a single `DecryptMessage` invocation.
    pub(super) enum DecryptOutcome {
        Data,
        Incomplete,
        ContextExpired,
        Renegotiate,
    }

    /// RAII guard for an SSPI `CredHandle` freed via `FreeCredentialsHandle` on drop.
    pub(super) struct CredHandleGuard {
        handle: SecHandle,
    }

    impl Drop for CredHandleGuard {
        fn drop(&mut self) {
            // SAFETY: `self.handle` was initialized by a successful `AcquireCredentialsHandleW`
            // call and has not been freed yet; `FreeCredentialsHandle` releases it exactly once.
            let _ = unsafe { FreeCredentialsHandle(&raw const self.handle) };
        }
    }

    /// RAII guard for an SSPI `CtxtHandle` freed via `DeleteSecurityContext` on drop.
    pub(super) struct CtxtHandleGuard {
        handle: SecHandle,
    }

    impl CtxtHandleGuard {
        pub(super) fn clone_raw_handle(&self) -> SecHandle {
            self.handle
        }

        pub(super) fn replace_renegotiated_handle(&mut self, updated: Self) {
            // Transfer the updated handle value without running `DeleteSecurityContext`
            // twice on the same underlying SSPI security context.
            let updated = ManuallyDrop::new(updated);
            self.handle = updated.handle;
        }
    }

    impl Drop for CtxtHandleGuard {
        fn drop(&mut self) {
            // SAFETY: `self.handle` was initialized by `InitializeSecurityContextW` and is
            // owned exclusively by this guard; `DeleteSecurityContext` releases it once.
            let _ = unsafe { DeleteSecurityContext(&raw const self.handle) };
        }
    }

    /// RAII guard for a buffer allocated by SSPI (`ISC_REQ_ALLOCATE_MEMORY`), released
    /// via `FreeContextBuffer` on drop.
    struct SecBufferGuard {
        ptr: *mut c_void,
        len: usize,
    }

    impl SecBufferGuard {
        fn from_sec_buffer(buf: &SecBuffer) -> Self {
            Self {
                ptr: buf.pvBuffer,
                len: usize::try_from(buf.cbBuffer).unwrap_or(0),
            }
        }

        fn as_slice(&self) -> &[u8] {
            if self.ptr.is_null() || self.len == 0 {
                return &[];
            }
            // SAFETY: `self.ptr` is a non-null SSPI-allocated buffer of `self.len` readable
            // bytes valid until `FreeContextBuffer` runs in `Drop`.
            unsafe { slice::from_raw_parts(self.ptr.cast::<u8>(), self.len) }
        }
    }

    impl Drop for SecBufferGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `self.ptr` was allocated by SSPI (`ISC_REQ_ALLOCATE_MEMORY`) and
                // must be released exactly once via `FreeContextBuffer`.
                let _ = unsafe { FreeContextBuffer(self.ptr) };
            }
        }
    }

    /// RAII guard for a `SecPkgInfoW` allocation returned by `QuerySecurityPackageInfoW`.
    struct SecPkgInfoGuard {
        ptr: *mut SecPkgInfoW,
    }

    impl SecPkgInfoGuard {
        fn read_comment(&self) -> String {
            if self.ptr.is_null() {
                return String::new();
            }
            // SAFETY: `self.ptr` is a valid `SecPkgInfoW` pointer returned by
            // `QuerySecurityPackageInfoW` and alive until `Drop`.
            let comment_ptr = unsafe { (*self.ptr).Comment };
            if comment_ptr.is_null() {
                return String::new();
            }
            // SAFETY: `comment_ptr` is a non-null, NUL-terminated UTF-16 string owned by
            // `SecPkgInfoW`; we bound scanning by `MAX_PACKAGE_COMMENT_UTF16_UNITS`.
            let units = unsafe {
                let mut len = 0_usize;
                while len < MAX_PACKAGE_COMMENT_UTF16_UNITS && *comment_ptr.add(len) != 0 {
                    len += 1;
                }
                slice::from_raw_parts(comment_ptr, len)
            };
            String::from_utf16_lossy(units)
        }
    }

    impl Drop for SecPkgInfoGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `self.ptr` was allocated by `QuerySecurityPackageInfoW` and must
                // be freed exactly once via `FreeContextBuffer`.
                let _ = unsafe { FreeContextBuffer(self.ptr.cast()) };
            }
        }
    }

    fn query_package_comment() -> String {
        // SAFETY: `UNISP_NAME_W` is a static NUL-terminated UTF-16 string constant;
        // `QuerySecurityPackageInfoW` returns a `FreeContextBuffer`-managed pointer on success.
        let Ok(info_ptr) = (unsafe { QuerySecurityPackageInfoW(UNISP_NAME_W) }) else {
            return String::new();
        };
        let guard = SecPkgInfoGuard { ptr: info_ptr };
        guard.read_comment()
    }

    pub(super) fn acquire_outbound_credentials(config: Win32TlsConfig) -> Result<CredHandleGuard> {
        let mut tls_params = TLS_PARAMETERS {
            grbitDisabledProtocols: disabled_protocol_mask(config.min_version),
            ..Default::default()
        };
        let sch_creds = SCH_CREDENTIALS {
            dwVersion: SCH_CREDENTIALS_VERSION,
            dwFlags: build_schannel_cred_flags(config),
            cTlsParameters: 1,
            pTlsParameters: &raw mut tls_params,
            ..Default::default()
        };

        let mut handle = SecHandle::default();
        let mut expiry = 0_i64;

        // SAFETY: `UNISP_NAME_W` is a valid static NUL-terminated UTF-16 package name,
        // `sch_creds` and `tls_params` remain live for the entire duration of the call,
        // and `handle` / `expiry` are valid writable out-parameters.
        unsafe {
            AcquireCredentialsHandleW(
                PCWSTR::null(),
                UNISP_NAME_W,
                SECPKG_CRED_OUTBOUND,
                None,
                Some((&raw const sch_creds).cast()),
                None,
                None,
                &raw mut handle,
                Some(&raw mut expiry),
            )
        }
        .map_err(|err| from_windows_error(PLATFORM_CODE_TLS, "AcquireCredentialsHandleW", err))?;

        Ok(CredHandleGuard { handle })
    }

    pub(super) fn probe_schannel() -> Result<Win32SchannelProbe> {
        let package_comment = query_package_comment();

        let tls12_cfg = Win32TlsConfig::new().with_min_version(Win32TlsVersion::Tls12);
        let tls12_err = match acquire_outbound_credentials(tls12_cfg) {
            Ok(guard) => {
                drop(guard);
                None
            }
            Err(err) => Some(err),
        };
        let tls12_supported = tls12_err.is_none();

        let tls13_cfg = Win32TlsConfig::new().with_min_version(Win32TlsVersion::Tls13);
        let tls13_supported = match acquire_outbound_credentials(tls13_cfg) {
            Ok(guard) => {
                drop(guard);
                true
            }
            Err(_) => false,
        };

        if !tls12_supported
            && !tls13_supported
            && let Some(err) = tls12_err
        {
            return Err(err);
        }

        Ok(Win32SchannelProbe {
            available: tls12_supported || tls13_supported,
            tls12_supported,
            tls13_supported,
            package_comment,
        })
    }

    fn write_all_io<W: Write>(stream: &mut W, bytes: &[u8], op: &str) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        stream
            .write_all(bytes)
            .and_then(|()| stream.flush())
            .map_err(|err| {
                platform_message(
                    PLATFORM_CODE_TLS,
                    op,
                    format!("TLS transport write failed: {err}"),
                )
                .with_source(err)
            })
    }

    fn read_handshake_chunk<R: Read>(stream: &mut R, encrypted_in: &mut Vec<u8>) -> Result<()> {
        let remaining = MAX_HANDSHAKE_BUFFER_BYTES.saturating_sub(encrypted_in.len());
        if remaining == 0 {
            return Err(platform_message(
                PLATFORM_CODE_TLS,
                "Win32TlsStream::handshake",
                format!(
                    "TLS handshake buffer exceeded maximum limit ({MAX_HANDSHAKE_BUFFER_BYTES} bytes)"
                ),
            ));
        }
        let mut temp = vec![0_u8; READ_CHUNK_BYTES.min(remaining)];
        let n = stream.read(&mut temp).map_err(|err| {
            platform_message(
                PLATFORM_CODE_TLS,
                "Win32TlsStream::handshake",
                format!("TLS handshake transport read failed: {err}"),
            )
            .with_source(err)
        })?;
        if n == 0 {
            return Err(platform_message(
                PLATFORM_CODE_TLS,
                "Win32TlsStream::handshake",
                "peer closed connection before TLS handshake completed",
            ));
        }
        encrypted_in.extend_from_slice(&temp[..n]);
        Ok(())
    }

    fn invoke_isc_step(
        cred: &CredHandleGuard,
        existing_ctxt: Option<&SecHandle>,
        target_utf16: &[u16],
        flags: ISC_REQ_FLAGS,
        encrypted_in: Option<&mut [u8]>,
    ) -> (
        windows_core::HRESULT,
        SecHandle,
        SecBufferGuard,
        SecBufferGuard,
        usize,
    ) {
        let mut out_buffers = [
            SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: ptr::null_mut(),
            },
            SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_ALERT,
                pvBuffer: ptr::null_mut(),
            },
        ];
        let mut out_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 2,
            pBuffers: out_buffers.as_mut_ptr(),
        };

        let mut in_buffers = [
            SecBuffer::default(),
            SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_EMPTY,
                pvBuffer: ptr::null_mut(),
            },
        ];
        let in_desc = encrypted_in.map(|slice_in| {
            in_buffers[0] = SecBuffer {
                cbBuffer: u32::try_from(slice_in.len()).unwrap_or(u32::MAX),
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: slice_in.as_mut_ptr().cast(),
            };
            SecBufferDesc {
                ulVersion: SECBUFFER_VERSION,
                cBuffers: 2,
                pBuffers: in_buffers.as_mut_ptr(),
            }
        });

        let mut new_ctxt = existing_ctxt.copied().unwrap_or_default();
        let mut out_attr = 0_u32;
        let mut expiry = 0_i64;

        // SAFETY: `cred.handle` is a live outbound SChannel credential handle,
        // `target_utf16` is NUL-terminated UTF-16, `in_desc` (when `Some`) points to
        // `in_buffers` whose slice remains live across the call, `out_desc` points to
        // `out_buffers`, and `new_ctxt` does not alias `existing_ctxt`.
        let status = unsafe {
            InitializeSecurityContextW(
                Some(&raw const cred.handle),
                existing_ctxt.map(ptr::from_ref),
                Some(target_utf16.as_ptr()),
                flags,
                0,
                SECURITY_NATIVE_DREP,
                in_desc.as_ref().map(ptr::from_ref),
                0,
                Some(&raw mut new_ctxt),
                Some(&raw mut out_desc),
                &raw mut out_attr,
                Some(&raw mut expiry),
            )
        };

        // Immediately wrap both potential SSPI-allocated output buffers in RAII guards.
        let token_guard = SecBufferGuard::from_sec_buffer(&out_buffers[0]);
        let alert_guard = SecBufferGuard::from_sec_buffer(&out_buffers[1]);

        let extra_len = if in_buffers[1].BufferType == SECBUFFER_EXTRA {
            usize::try_from(in_buffers[1].cbBuffer).unwrap_or(0)
        } else {
            0
        };

        (status, new_ctxt, token_guard, alert_guard, extra_len)
    }

    pub(super) fn perform_client_handshake<S: Read + Write>(
        stream: &mut S,
        cred: &CredHandleGuard,
        renegotiate_ctxt: Option<SecHandle>,
        target_utf16: &[u16],
        config: Win32TlsConfig,
        encrypted_in: &mut Vec<u8>,
    ) -> Result<CtxtHandleGuard> {
        let flags = build_isc_req_flags(config);
        let mut ctxt_guard: Option<CtxtHandleGuard> =
            renegotiate_ctxt.map(|handle| CtxtHandleGuard { handle });

        // Initial handshake turn (ClientHello) when establishing a new session.
        if ctxt_guard.is_none() {
            let (status, new_handle, token_guard, _alert_guard, _) =
                invoke_isc_step(cred, None, target_utf16, flags, None);

            if status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED {
                ctxt_guard = Some(CtxtHandleGuard { handle: new_handle });
            } else {
                return Err(from_hresult(
                    PLATFORM_CODE_TLS,
                    "InitializeSecurityContextW",
                    status,
                ));
            }

            write_all_io(stream, token_guard.as_slice(), "InitializeSecurityContextW")?;
            if status == SEC_E_OK {
                return ctxt_guard.ok_or_else(|| {
                    platform_message(
                        PLATFORM_CODE_TLS,
                        "InitializeSecurityContextW",
                        "SChannel completed handshake without a valid context handle",
                    )
                });
            }
        }

        let mut need_more_bytes = encrypted_in.is_empty();
        for _step in 0..MAX_HANDSHAKE_STEPS {
            if need_more_bytes {
                read_handshake_chunk(stream, encrypted_in)?;
            }

            let existing = ctxt_guard.as_ref().map(|g| g.handle);
            let (status, updated_handle, token_guard, _alert_guard, extra_len) = invoke_isc_step(
                cred,
                existing.as_ref(),
                target_utf16,
                flags,
                Some(encrypted_in),
            );

            if let Some(guard) = ctxt_guard.as_mut() {
                guard.handle = updated_handle;
            }

            if status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED {
                write_all_io(stream, token_guard.as_slice(), "InitializeSecurityContextW")?;
                if !retain_trailing_extra(encrypted_in, extra_len) {
                    return Err(platform_message(
                        PLATFORM_CODE_TLS,
                        "InitializeSecurityContextW",
                        "SChannel reported out-of-bounds SECBUFFER_EXTRA length during handshake",
                    ));
                }
                if status == SEC_E_OK {
                    return ctxt_guard.ok_or_else(|| {
                        platform_message(
                            PLATFORM_CODE_TLS,
                            "InitializeSecurityContextW",
                            "SChannel completed handshake without a valid context handle",
                        )
                    });
                }
                need_more_bytes = encrypted_in.is_empty();
            } else if status == SEC_E_INCOMPLETE_MESSAGE {
                need_more_bytes = true;
            } else {
                // Best-effort flush of any fatal TLS alert generated by SChannel before failing closed.
                let alert_bytes = token_guard.as_slice();
                if !alert_bytes.is_empty() {
                    let _ = stream.write_all(alert_bytes).and_then(|()| stream.flush());
                }
                return Err(from_hresult(
                    PLATFORM_CODE_TLS,
                    "InitializeSecurityContextW",
                    status,
                ));
            }
        }

        Err(platform_message(
            PLATFORM_CODE_TLS,
            "Win32TlsStream::handshake",
            format!("TLS handshake did not complete within {MAX_HANDSHAKE_STEPS} steps"),
        ))
    }

    pub(super) fn query_stream_sizes(ctxt: &CtxtHandleGuard) -> Result<StreamSizes> {
        let mut raw = SecPkgContext_StreamSizes::default();
        // SAFETY: `ctxt.handle` is a completed SChannel context handle and `raw` is a
        // properly aligned `SecPkgContext_StreamSizes` out-buffer matching `SECPKG_ATTR_STREAM_SIZES`.
        unsafe {
            QueryContextAttributesW(
                &raw const ctxt.handle,
                SECPKG_ATTR_STREAM_SIZES,
                (&raw mut raw).cast(),
            )
        }
        .map_err(|err| {
            from_windows_error(
                PLATFORM_CODE_TLS,
                "QueryContextAttributesW(SECPKG_ATTR_STREAM_SIZES)",
                err,
            )
        })?;

        let header = usize::try_from(raw.cbHeader).map_err(|_| {
            platform_message(
                PLATFORM_CODE_TLS,
                "QueryContextAttributesW(SECPKG_ATTR_STREAM_SIZES)",
                "invalid SChannel stream header size",
            )
        })?;
        let trailer = usize::try_from(raw.cbTrailer).map_err(|_| {
            platform_message(
                PLATFORM_CODE_TLS,
                "QueryContextAttributesW(SECPKG_ATTR_STREAM_SIZES)",
                "invalid SChannel stream trailer size",
            )
        })?;
        let max_message = usize::try_from(raw.cbMaximumMessage).map_err(|_| {
            platform_message(
                PLATFORM_CODE_TLS,
                "QueryContextAttributesW(SECPKG_ATTR_STREAM_SIZES)",
                "invalid SChannel maximum message size",
            )
        })?;

        if max_message == 0 {
            return Err(platform_message(
                PLATFORM_CODE_TLS,
                "QueryContextAttributesW(SECPKG_ATTR_STREAM_SIZES)",
                "SChannel reported zero cbMaximumMessage",
            ));
        }

        Ok(StreamSizes {
            header,
            trailer,
            max_message,
        })
    }

    pub(super) fn query_connection_info(
        ctxt: &CtxtHandleGuard,
        server_name: &str,
        config: Win32TlsConfig,
    ) -> Result<Win32TlsConnectionInfo> {
        let mut raw = SecPkgContext_ConnectionInfo::default();
        // SAFETY: `ctxt.handle` is a completed SChannel context handle and `raw` is a
        // properly aligned `SecPkgContext_ConnectionInfo` out-buffer matching
        // `SECPKG_ATTR_CONNECTION_INFO`.
        unsafe {
            QueryContextAttributesW(
                &raw const ctxt.handle,
                SECPKG_ATTR_CONNECTION_INFO,
                (&raw mut raw).cast(),
            )
        }
        .map_err(|err| {
            from_windows_error(
                PLATFORM_CODE_TLS,
                "QueryContextAttributesW(SECPKG_ATTR_CONNECTION_INFO)",
                err,
            )
        })?;

        let Some(protocol_version) = Win32TlsVersion::from_sp_prot(raw.dwProtocol) else {
            return Err(platform_message(
                PLATFORM_CODE_TLS,
                "QueryContextAttributesW(SECPKG_ATTR_CONNECTION_INFO)",
                format!(
                    "SChannel negotiated unsupported or legacy TLS protocol bitmask 0x{:08X}",
                    raw.dwProtocol
                ),
            ));
        };

        Ok(Win32TlsConnectionInfo {
            protocol_version,
            protocol_bits: raw.dwProtocol,
            cipher_alg_id: raw.aiCipher.0,
            cipher_strength: raw.dwCipherStrength,
            hash_alg_id: raw.aiHash.0,
            hash_strength: raw.dwHashStrength,
            key_exchange_alg_id: raw.aiExch.0,
            key_exchange_strength: raw.dwExchStrength,
            server_name: server_name.to_owned(),
            peer_verified: config.verify_certificates && config.verify_hostname,
        })
    }

    pub(super) fn decrypt_record(
        ctxt: &CtxtHandleGuard,
        encrypted_in: &mut Vec<u8>,
        plaintext_out: &mut Vec<u8>,
    ) -> io::Result<DecryptOutcome> {
        let total_len = encrypted_in.len();
        let cb_len = u32::try_from(total_len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "ciphertext buffer length exceeds u32::MAX",
            )
        })?;
        let base_addr = encrypted_in.as_ptr() as usize;

        let mut buffers = [
            SecBuffer {
                cbBuffer: cb_len,
                BufferType: SECBUFFER_DATA,
                pvBuffer: encrypted_in.as_mut_ptr().cast(),
            },
            SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_EMPTY,
                pvBuffer: ptr::null_mut(),
            },
            SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_EMPTY,
                pvBuffer: ptr::null_mut(),
            },
            SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_EMPTY,
                pvBuffer: ptr::null_mut(),
            },
        ];
        let desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 4,
            pBuffers: buffers.as_mut_ptr(),
        };

        // SAFETY: `ctxt.handle` is a completed SChannel context handle and `desc` points to
        // 4 valid `SecBuffer` entries referencing the live mutable slice `encrypted_in`.
        let status = unsafe { DecryptMessage(&raw const ctxt.handle, &raw const desc, 0, None) };

        if status == SEC_E_INCOMPLETE_MESSAGE {
            return Ok(DecryptOutcome::Incomplete);
        }
        if status == SEC_I_CONTEXT_EXPIRED {
            return Ok(DecryptOutcome::ContextExpired);
        }

        let mut data_range: Option<(usize, usize)> = None;
        let mut extra_len = 0_usize;

        for buf in &buffers {
            if buf.BufferType == SECBUFFER_DATA && buf.cbBuffer > 0 && !buf.pvBuffer.is_null() {
                let sub_len = usize::try_from(buf.cbBuffer).unwrap_or(0);
                let ptr_addr = buf.pvBuffer as usize;
                data_range = compute_interior_range(base_addr, total_len, ptr_addr, sub_len);
                if data_range.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "DecryptMessage returned out-of-bounds SECBUFFER_DATA range",
                    ));
                }
            } else if buf.BufferType == SECBUFFER_EXTRA && buf.cbBuffer > 0 {
                extra_len = usize::try_from(buf.cbBuffer).unwrap_or(usize::MAX);
            }
        }

        if status == SEC_E_OK {
            if let Some((start, end)) = data_range {
                plaintext_out.extend_from_slice(&encrypted_in[start..end]);
            }
            if !retain_trailing_extra(encrypted_in, extra_len) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DecryptMessage returned out-of-bounds SECBUFFER_EXTRA length",
                ));
            }
            return Ok(DecryptOutcome::Data);
        }

        if status == SEC_I_RENEGOTIATE {
            if !retain_trailing_extra(encrypted_in, extra_len) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DecryptMessage returned out-of-bounds SECBUFFER_EXTRA length on renegotiate",
                ));
            }
            return Ok(DecryptOutcome::Renegotiate);
        }

        Err(io::Error::other(from_hresult(
            PLATFORM_CODE_TLS,
            "DecryptMessage",
            status,
        )))
    }

    pub(super) fn encrypt_chunk(
        ctxt: &CtxtHandleGuard,
        sizes: &StreamSizes,
        plaintext: &[u8],
    ) -> io::Result<Vec<u8>> {
        let total_len = sizes
            .header
            .checked_add(plaintext.len())
            .and_then(|v| v.checked_add(sizes.trailer))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TLS record allocation size overflow",
                )
            })?;

        let header_u32 = u32::try_from(sizes.header)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "TLS header size overflow"))?;
        let data_u32 = u32::try_from(plaintext.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "TLS payload size overflow")
        })?;
        let trailer_u32 = u32::try_from(sizes.trailer).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "TLS trailer size overflow")
        })?;

        let mut record = vec![0_u8; total_len];
        let data_end = sizes.header + plaintext.len();
        record[sizes.header..data_end].copy_from_slice(plaintext);

        let base_ptr = record.as_mut_ptr();
        // SAFETY: `sizes.header` and `data_end` are both `<= record.len()`, so the
        // disjoint interior pointers lie strictly within the allocated `record` buffer.
        let (data_ptr, trailer_ptr) =
            unsafe { (base_ptr.add(sizes.header), base_ptr.add(data_end)) };

        let mut buffers = [
            SecBuffer {
                cbBuffer: header_u32,
                BufferType: SECBUFFER_STREAM_HEADER,
                pvBuffer: base_ptr.cast(),
            },
            SecBuffer {
                cbBuffer: data_u32,
                BufferType: SECBUFFER_DATA,
                pvBuffer: data_ptr.cast(),
            },
            SecBuffer {
                cbBuffer: trailer_u32,
                BufferType: SECBUFFER_STREAM_TRAILER,
                pvBuffer: trailer_ptr.cast(),
            },
            SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_EMPTY,
                pvBuffer: ptr::null_mut(),
            },
        ];
        let desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 4,
            pBuffers: buffers.as_mut_ptr(),
        };

        // SAFETY: `ctxt.handle` is a completed SChannel context handle and `desc` describes
        // the disjoint header/data/trailer regions within `record`.
        let status = unsafe { EncryptMessage(&raw const ctxt.handle, 0, &raw const desc, 0) };
        if status != SEC_E_OK {
            return Err(io::Error::other(from_hresult(
                PLATFORM_CODE_TLS,
                "EncryptMessage",
                status,
            )));
        }

        let written = usize::try_from(buffers[0].cbBuffer)
            .ok()
            .and_then(|h| {
                let d = usize::try_from(buffers[1].cbBuffer).ok()?;
                let t = usize::try_from(buffers[2].cbBuffer).ok()?;
                h.checked_add(d)?.checked_add(t)
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "EncryptMessage returned overflowing output buffer sizes",
                )
            })?;

        if written > record.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "EncryptMessage reported output length exceeding allocated TLS record buffer",
            ));
        }
        record.truncate(written);
        Ok(record)
    }

    pub(super) fn send_close_notify<S: Read + Write>(
        stream: &mut S,
        cred: &CredHandleGuard,
        ctxt: &mut CtxtHandleGuard,
        target_utf16: &[u16],
        config: Win32TlsConfig,
    ) -> Result<()> {
        let mut shutdown_type: u32 = SCHANNEL_SHUTDOWN;
        let mut ctrl_buffer = SecBuffer {
            cbBuffer: u32::try_from(size_of::<u32>()).unwrap_or(4),
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: (&raw mut shutdown_type).cast(),
        };
        let ctrl_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &raw mut ctrl_buffer,
        };

        // SAFETY: `ctxt.handle` is a live SChannel context handle and `ctrl_desc` points
        // to the stack-allocated `SCHANNEL_SHUTDOWN` u32 token for the duration of the call.
        unsafe { ApplyControlToken(&raw const ctxt.handle, &raw const ctrl_desc) }.map_err(
            |err| {
                from_windows_error(
                    PLATFORM_CODE_TLS,
                    "ApplyControlToken(SCHANNEL_SHUTDOWN)",
                    err,
                )
            },
        )?;

        let flags = build_isc_req_flags(config);
        let existing = ctxt.handle;
        let (status, updated_handle, token_guard, _alert_guard, _) =
            invoke_isc_step(cred, Some(&existing), target_utf16, flags, None);
        ctxt.handle = updated_handle;

        if status != SEC_E_OK && status != SEC_I_CONTEXT_EXPIRED && status != SEC_I_CONTINUE_NEEDED
        {
            return Err(from_hresult(
                PLATFORM_CODE_TLS,
                "InitializeSecurityContextW(shutdown)",
                status,
            ));
        }

        write_all_io(
            stream,
            token_guard.as_slice(),
            "InitializeSecurityContextW(shutdown)",
        )
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read, Write};

    use forge_foundation::ErrorDomain;

    use super::*;

    /// Deterministic in-memory byte transport that captures client writes (e.g. `SChannel`
    /// `ClientHello`) and feeds back scripted server response bytes.
    struct ScriptedTransport {
        written: Vec<u8>,
        reply: Vec<u8>,
        read_pos: usize,
    }

    struct RefTransport<'a>(&'a mut ScriptedTransport);

    impl Read for RefTransport<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for RefTransport<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    impl ScriptedTransport {
        fn new(reply: Vec<u8>) -> Self {
            Self {
                written: Vec::new(),
                reply,
                read_pos: 0,
            }
        }
    }

    impl Read for ScriptedTransport {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let remaining = self.reply.len().saturating_sub(self.read_pos);
            if remaining == 0 {
                return Ok(0);
            }
            let n = remaining.min(buf.len());
            buf[..n].copy_from_slice(&self.reply[self.read_pos..self.read_pos + n]);
            self.read_pos += n;
            Ok(n)
        }
    }

    impl Write for ScriptedTransport {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn pure_safe_version_config_and_buffer_helpers() {
        let cfg = Win32TlsConfig::default();
        assert_eq!(cfg.min_version, Win32TlsVersion::Tls12);
        assert!(cfg.verify_certificates);
        assert!(cfg.verify_hostname);
        assert!(Win32TlsVersion::Tls13 > Win32TlsVersion::Tls12);
        assert_eq!(Win32TlsVersion::Tls12.as_str(), "TLS 1.2");
        assert_eq!(Win32TlsVersion::Tls13.as_str(), "TLS 1.3");

        // Legacy protocols are never mapped to a valid Win32TlsVersion.
        assert_eq!(Win32TlsVersion::from_sp_prot(0x0000_0008), None); // SSL 2.0
        assert_eq!(Win32TlsVersion::from_sp_prot(0x0000_0020), None); // SSL 3.0
        assert_eq!(Win32TlsVersion::from_sp_prot(0x0000_0080), None); // TLS 1.0
        assert_eq!(Win32TlsVersion::from_sp_prot(0x0000_0200), None); // TLS 1.1
        assert_eq!(
            Win32TlsVersion::from_sp_prot(0x0000_0800),
            Some(Win32TlsVersion::Tls12)
        );
        assert_eq!(
            Win32TlsVersion::from_sp_prot(0x0000_2000),
            Some(Win32TlsVersion::Tls13)
        );

        // Disabled protocol mask must disable legacy protocols and only disable TLS 1.2 when min=Tls13.
        let mask12 = Win32TlsVersion::Tls12.disabled_protocol_mask();
        let mask13 = Win32TlsVersion::Tls13.disabled_protocol_mask();
        assert_eq!(mask12 & 0x0000_0800, 0); // TLS 1.2 allowed
        assert_eq!(mask12 & 0x0000_2000, 0); // TLS 1.3 allowed
        assert_ne!(mask12 & 0x0000_0200, 0); // TLS 1.1 disabled
        assert_ne!(mask13 & 0x0000_0800, 0); // TLS 1.2 disabled when min=Tls13
        assert_eq!(mask13 & 0x0000_2000, 0); // TLS 1.3 allowed

        // Trailing SECBUFFER_EXTRA retention & interior range arithmetic.
        let mut buf = vec![10, 20, 30, 40, 50];
        assert!(retain_trailing_extra(&mut buf, 2));
        assert_eq!(buf, vec![40, 50]);
        assert!(!retain_trailing_extra(&mut buf, 5));
        assert!(retain_trailing_extra(&mut buf, 0));
        assert_eq!(buf, Vec::<u8>::new());

        assert_eq!(compute_interior_range(1000, 64, 1016, 12), Some((16, 28)));
        assert_eq!(compute_interior_range(1000, 64, 999, 1), None);
        assert_eq!(compute_interior_range(1000, 64, 1060, 8), None);
    }

    #[test]
    fn validate_server_name_enforces_sni_hygiene() {
        assert!(validate_server_name("example.com").is_ok());
        assert!(validate_server_name("api-1.sub.forge.local").is_ok());
        assert!(validate_server_name("localhost").is_ok());

        let too_long = "a".repeat(MAX_SNI_HOSTNAME_LEN + 1);
        let long_label = format!("{}.example.com", "a".repeat(64));
        for bad in [
            "",
            "example.com\r\nHost: evil",
            "example.com\n",
            "example .com",
            " example.com",
            "example.com\0evil",
            ".leading.com",
            "trailing.com.",
            "double..dot.com",
            "-bad.example.com",
            "bad-.example.com",
            "bad/path.com",
            too_long.as_str(),
            long_label.as_str(),
        ] {
            let err = validate_server_name(bad).err();
            assert!(err.is_some(), "expected rejection for SNI `{bad:?}`");
            if let Some(e) = err {
                assert_eq!(e.domain(), ErrorDomain::Platform);
                assert_eq!(e.code().number(), PLATFORM_CODE_TLS);
            }
        }
    }

    #[test]
    fn offline_schannel_probe_and_real_client_hello_inspection() -> Result<()> {
        let probe = probe_schannel_available()?;
        assert!(probe.available);
        assert!(probe.tls12_supported);

        // Drive real Windows SChannel against an in-memory transport that returns a TLS
        // fatal handshake_failure alert after receiving ClientHello.
        let fatal_alert = vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        let mut transport = ScriptedTransport::new(fatal_alert);
        let host = "offline-unit.forge.internal";

        let res = Win32TlsStream::connect(
            RefTransport(&mut transport),
            host,
            &Win32TlsConfig::default(),
        );
        let err = res.err();
        assert!(err.is_some(), "fatal TLS alert must fail handshake closed");
        if let Some(e) = err {
            assert_eq!(e.domain(), ErrorDomain::Platform);
            assert_eq!(e.code().number(), PLATFORM_CODE_TLS);
        }

        let summary = inspect_tls_client_hello(&transport.written);
        assert!(
            summary.is_some(),
            "SChannel must emit a valid TLS ClientHello record before failing on server reply"
        );
        if let Some(hello) = summary {
            assert_eq!(hello.record_content_type, 0x16);
            assert_eq!(hello.record_major_version, 0x03);
            assert!((0x01..=0x03).contains(&hello.record_minor_version));
            assert_eq!(hello.handshake_type, 0x01);
            assert_eq!(hello.sni_hostname.as_deref(), Some(host));
        }

        // Invalid SNI must fail before writing a single byte to the transport.
        let mut untouched = ScriptedTransport::new(Vec::new());
        let bad_res = Win32TlsStream::connect(
            RefTransport(&mut untouched),
            "bad\r\nhost",
            &Win32TlsConfig::default(),
        );
        assert!(bad_res.is_err());
        assert_eq!(untouched.written, Vec::<u8>::new());
        Ok(())
    }
}
