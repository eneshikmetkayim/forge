//! Pure-safe C ABI version and capability handshake negotiation for **FORGE**.
//!
//! Enforces strict major-version equality, bidirectional minimum minor-version
//! compatibility, and required-capability intersection between a FORGE host and a
//! native plugin or cross-plane peer without any `unsafe` code.

#![forbid(unsafe_code)]

use core::fmt;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use forge_foundation::ForgeError;
use serde::{Deserialize, Serialize};

use crate::ERR_INTEROP_ABI_MISMATCH;
use crate::types::ForgeStatusCode;

/// Current canonical FORGE C ABI version (`1.0.0`).
pub const CURRENT_ABI_VERSION: AbiVersion = AbiVersion::new(1, 0, 0);

/// C ABI semantic version descriptor (`#[repr(C)]`, 6 bytes, 2-byte aligned).
#[repr(C)]
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct AbiVersion {
    /// Breaking ABI major version (must match strictly between host and plugin).
    pub major: u16,
    /// Backwards-compatible additive ABI minor version.
    pub minor: u16,
    /// Non-breaking bug-fix patch level.
    pub patch: u16,
}

/// Alias matching the generated C header typedef `ForgeAbiVersion`.
pub type ForgeAbiVersion = AbiVersion;

impl AbiVersion {
    /// Constructs a new [`AbiVersion`].
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl fmt::Display for AbiVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Pure-safe `u64` capability bitflag mask exchanged during ABI handshake negotiation.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct AbiCapabilities(u64);

impl AbiCapabilities {
    /// No capabilities set (`0`).
    pub const NONE: Self = Self(0);
    /// Borrowed UTF-8 string view marshaling (`ForgeStringView`).
    pub const STRING_VIEW: Self = Self(1 << 0);
    /// Borrowed byte slice marshaling (`ForgeByteSlice`).
    pub const BYTE_SLICE: Self = Self(1 << 1);
    /// Owned buffer allocation and release v1 (`ForgeOwnedBuffer` / `ForgeOwnedUtf16Buffer`).
    pub const ALLOCATOR_V1: Self = Self(1 << 2);
    /// Structured caller-provided error detail buffer support (`ForgeFfiResult`).
    pub const ERROR_BUFFER: Self = Self(1 << 3);
    /// Distributed telemetry / W3C trace context propagation across the ABI boundary.
    pub const TELEMETRY_CONTEXT: Self = Self(1 << 4);
    /// Union of all defined v1 FORGE ABI capability bits.
    pub const ALL: Self = Self(
        Self::STRING_VIEW.0
            | Self::BYTE_SLICE.0
            | Self::ALLOCATOR_V1.0
            | Self::ERROR_BUFFER.0
            | Self::TELEMETRY_CONTEXT.0,
    );

    /// Creates an [`AbiCapabilities`] value from raw `u64` bits without truncating unknown bits.
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// Creates an [`AbiCapabilities`] value retaining only known bits from [`Self::ALL`].
    pub const fn from_bits_truncate(bits: u64) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Returns the raw `u64` bitmask representation.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns `true` if no capability bits are set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if every bit set in `other` is also set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if `self` and `other` share at least one capability bit.
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Returns the bitwise union (`self | other`).
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns the bitwise intersection (`self & other`).
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Returns bits present in `self` that are absent in `other` (`self & !other`).
    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Returns any bits set outside [`Self::ALL`].
    pub const fn unknown_bits(self) -> u64 {
        self.0 & !Self::ALL.0
    }
}

impl BitOr for AbiCapabilities {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for AbiCapabilities {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for AbiCapabilities {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

impl BitAndAssign for AbiCapabilities {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl fmt::Display for AbiCapabilities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return f.write_str("NONE");
        }
        let mut first = true;
        for (flag, name) in [
            (Self::STRING_VIEW, "STRING_VIEW"),
            (Self::BYTE_SLICE, "BYTE_SLICE"),
            (Self::ALLOCATOR_V1, "ALLOCATOR_V1"),
            (Self::ERROR_BUFFER, "ERROR_BUFFER"),
            (Self::TELEMETRY_CONTEXT, "TELEMETRY_CONTEXT"),
        ] {
            if self.contains(flag) {
                if !first {
                    f.write_str("|")?;
                }
                f.write_str(name)?;
                first = false;
            }
        }
        let unknown = self.unknown_bits();
        if unknown != 0 {
            if !first {
                f.write_str("|")?;
            }
            write!(f, "UNKNOWN(0x{unknown:x})")?;
        }
        Ok(())
    }
}

/// Identifies which side of an ABI handshake failed a precondition check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandshakeSide {
    /// The FORGE runtime host.
    Host,
    /// The external plugin or cross-plane peer.
    Plugin,
}

impl fmt::Display for HandshakeSide {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host => f.write_str("host"),
            Self::Plugin => f.write_str("plugin"),
        }
    }
}

/// Handshake descriptor advertised by either the host or plugin peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AbiHandshakeRequest {
    /// Semantic ABI version implemented by this peer.
    pub abi_version: AbiVersion,
    /// Minimum ABI minor version accepted from the remote peer (within the same major).
    pub min_compatible_minor: u16,
    /// Full set of capabilities supported by this peer.
    pub supported_capabilities: AbiCapabilities,
    /// Subset of capabilities strictly required from the remote peer.
    pub required_capabilities: AbiCapabilities,
}

impl AbiHandshakeRequest {
    /// Creates a new [`AbiHandshakeRequest`] with `min_compatible_minor = 0` and no required flags.
    pub const fn new(abi_version: AbiVersion, supported_capabilities: AbiCapabilities) -> Self {
        Self {
            abi_version,
            min_compatible_minor: 0,
            supported_capabilities,
            required_capabilities: AbiCapabilities::NONE,
        }
    }

    /// Sets the minimum acceptable remote minor version within the same major version.
    #[must_use]
    pub const fn with_min_compatible_minor(mut self, min_minor: u16) -> Self {
        self.min_compatible_minor = min_minor;
        self
    }

    /// Sets the capabilities strictly required from the remote peer.
    #[must_use]
    pub const fn with_required_capabilities(mut self, required: AbiCapabilities) -> Self {
        self.required_capabilities = required;
        self
    }
}

/// Agreed ABI version and capability intersection produced by [`negotiate_abi`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NegotiatedAbi {
    /// Effective negotiated ABI version (shared major, lower minor, deterministic patch).
    pub version: AbiVersion,
    /// Exact intersection of host and plugin supported capabilities.
    pub capabilities: AbiCapabilities,
}

/// Structured handshake negotiation failure returned by [`negotiate_abi`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AbiHandshakeError {
    /// Host and plugin advertised incompatible ABI major versions.
    MajorVersionMismatch {
        /// ABI version advertised by the host.
        host: AbiVersion,
        /// ABI version advertised by the plugin.
        plugin: AbiVersion,
    },
    /// One side's minor version is older than the other side's `min_compatible_minor`.
    MinorVersionTooOld {
        /// Which side failed the minimum minor-version check.
        side: HandshakeSide,
        /// Actual ABI version advertised by `side`.
        actual: AbiVersion,
        /// Minimum minor version required by the remote peer.
        min_required_minor: u16,
    },
    /// One or both peers lacked capabilities strictly required by the other.
    MissingRequiredCapabilities {
        /// Capabilities required by the plugin that the host does not support.
        missing_on_host: AbiCapabilities,
        /// Capabilities required by the host that the plugin does not support.
        missing_on_plugin: AbiCapabilities,
    },
    /// A peer requested a required capability that it does not itself advertise as supported.
    InvalidRequiredCapabilities {
        /// Which peer submitted the self-inconsistent request.
        side: HandshakeSide,
        /// Required capability bits absent from that peer's own `supported_capabilities`.
        unsupported_required: AbiCapabilities,
    },
}

impl fmt::Display for AbiHandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MajorVersionMismatch { host, plugin } => write!(
                f,
                "ABI major version mismatch: host={host}, plugin={plugin}"
            ),
            Self::MinorVersionTooOld {
                side,
                actual,
                min_required_minor,
            } => write!(
                f,
                "{side} ABI version {actual} is older than minimum required minor {min_required_minor}"
            ),
            Self::MissingRequiredCapabilities {
                missing_on_host,
                missing_on_plugin,
            } => write!(
                f,
                "missing required ABI capabilities (missing_on_host={missing_on_host}, missing_on_plugin={missing_on_plugin})"
            ),
            Self::InvalidRequiredCapabilities {
                side,
                unsupported_required,
            } => write!(
                f,
                "{side} requires capabilities it does not support: {unsupported_required}"
            ),
        }
    }
}

impl std::error::Error for AbiHandshakeError {}

impl From<AbiHandshakeError> for ForgeError {
    fn from(err: AbiHandshakeError) -> Self {
        Self::new(ERR_INTEROP_ABI_MISMATCH, err.to_string())
    }
}

/// Complete serializable response envelope summarizing an ABI handshake outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbiHandshakeResponse {
    /// C ABI status code (`Ok` on success, `InvalidArgument` on incompatibility).
    pub status: ForgeStatusCode,
    /// Whether negotiation succeeded and the peer may proceed.
    pub accepted: bool,
    /// Negotiated ABI version and capabilities when `accepted == true`.
    pub negotiated: Option<NegotiatedAbi>,
    /// Structured incompatibility reason when `accepted == false`.
    pub error: Option<AbiHandshakeError>,
}

impl AbiHandshakeResponse {
    /// Wraps a [`negotiate_abi`] outcome into an [`AbiHandshakeResponse`].
    pub const fn from_result(result: Result<NegotiatedAbi, AbiHandshakeError>) -> Self {
        match result {
            Ok(negotiated) => Self {
                status: ForgeStatusCode::Ok,
                accepted: true,
                negotiated: Some(negotiated),
                error: None,
            },
            Err(err) => Self {
                status: ForgeStatusCode::InvalidArgument,
                accepted: false,
                negotiated: None,
                error: Some(err),
            },
        }
    }
}

/// Negotiates a mutually compatible ABI version and capability set between `host` and `plugin`.
///
/// Enforces:
/// 1. Each side's `required_capabilities` is a subset of its own `supported_capabilities`.
/// 2. Strict major-version equality (`host.abi_version.major == plugin.abi_version.major`).
/// 3. Bidirectional minimum minor-version checks (`plugin.minor >= host.min_compatible_minor`
///    and `host.minor >= plugin.min_compatible_minor`).
/// 4. Required-capability intersection: every capability required by either side must be
///    present in `host.supported_capabilities & plugin.supported_capabilities`.
///
/// # Errors
///
/// Returns [`AbiHandshakeError`] detailing the exact version or capability mismatch.
pub const fn negotiate_abi(
    host: &AbiHandshakeRequest,
    plugin: &AbiHandshakeRequest,
) -> Result<NegotiatedAbi, AbiHandshakeError> {
    let host_invalid = host
        .required_capabilities
        .difference(host.supported_capabilities);
    if !host_invalid.is_empty() {
        return Err(AbiHandshakeError::InvalidRequiredCapabilities {
            side: HandshakeSide::Host,
            unsupported_required: host_invalid,
        });
    }

    let plugin_invalid = plugin
        .required_capabilities
        .difference(plugin.supported_capabilities);
    if !plugin_invalid.is_empty() {
        return Err(AbiHandshakeError::InvalidRequiredCapabilities {
            side: HandshakeSide::Plugin,
            unsupported_required: plugin_invalid,
        });
    }

    if host.abi_version.major != plugin.abi_version.major {
        return Err(AbiHandshakeError::MajorVersionMismatch {
            host: host.abi_version,
            plugin: plugin.abi_version,
        });
    }

    if plugin.abi_version.minor < host.min_compatible_minor {
        return Err(AbiHandshakeError::MinorVersionTooOld {
            side: HandshakeSide::Plugin,
            actual: plugin.abi_version,
            min_required_minor: host.min_compatible_minor,
        });
    }

    if host.abi_version.minor < plugin.min_compatible_minor {
        return Err(AbiHandshakeError::MinorVersionTooOld {
            side: HandshakeSide::Host,
            actual: host.abi_version,
            min_required_minor: plugin.min_compatible_minor,
        });
    }

    let missing_on_plugin = host
        .required_capabilities
        .difference(plugin.supported_capabilities);
    let missing_on_host = plugin
        .required_capabilities
        .difference(host.supported_capabilities);
    if !missing_on_host.is_empty() || !missing_on_plugin.is_empty() {
        return Err(AbiHandshakeError::MissingRequiredCapabilities {
            missing_on_host,
            missing_on_plugin,
        });
    }

    let agreed_capabilities = host
        .supported_capabilities
        .intersection(plugin.supported_capabilities);

    let (agreed_minor, agreed_patch) = if host.abi_version.minor < plugin.abi_version.minor {
        (host.abi_version.minor, host.abi_version.patch)
    } else if plugin.abi_version.minor < host.abi_version.minor {
        (plugin.abi_version.minor, plugin.abi_version.patch)
    } else {
        let patch = if host.abi_version.patch < plugin.abi_version.patch {
            host.abi_version.patch
        } else {
            plugin.abi_version.patch
        };
        (host.abi_version.minor, patch)
    };

    Ok(NegotiatedAbi {
        version: AbiVersion::new(host.abi_version.major, agreed_minor, agreed_patch),
        capabilities: agreed_capabilities,
    })
}

/// Runs [`negotiate_abi`] and wraps the outcome into an [`AbiHandshakeResponse`].
pub const fn negotiate_abi_response(
    host: &AbiHandshakeRequest,
    plugin: &AbiHandshakeRequest,
) -> AbiHandshakeResponse {
    AbiHandshakeResponse::from_result(negotiate_abi(host, plugin))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiates_compatible_versions_and_intersects_capabilities() -> Result<(), AbiHandshakeError>
    {
        let host = AbiHandshakeRequest::new(
            AbiVersion::new(1, 4, 2),
            AbiCapabilities::STRING_VIEW
                | AbiCapabilities::BYTE_SLICE
                | AbiCapabilities::ALLOCATOR_V1
                | AbiCapabilities::TELEMETRY_CONTEXT,
        )
        .with_min_compatible_minor(2)
        .with_required_capabilities(AbiCapabilities::STRING_VIEW | AbiCapabilities::BYTE_SLICE);

        let plugin = AbiHandshakeRequest::new(
            AbiVersion::new(1, 3, 9),
            AbiCapabilities::STRING_VIEW
                | AbiCapabilities::BYTE_SLICE
                | AbiCapabilities::ERROR_BUFFER,
        )
        .with_min_compatible_minor(1)
        .with_required_capabilities(AbiCapabilities::STRING_VIEW);

        let negotiated = negotiate_abi(&host, &plugin)?;
        assert_eq!(negotiated.version, AbiVersion::new(1, 3, 9));
        assert_eq!(
            negotiated.capabilities,
            AbiCapabilities::STRING_VIEW | AbiCapabilities::BYTE_SLICE
        );

        let response = negotiate_abi_response(&host, &plugin);
        assert!(response.accepted);
        assert_eq!(response.status, ForgeStatusCode::Ok);
        assert_eq!(response.negotiated, Some(negotiated));
        assert_eq!(response.error, None);
        Ok(())
    }

    #[test]
    fn rejects_major_mismatch_old_minor_and_missing_required_capabilities() {
        let host = AbiHandshakeRequest::new(AbiVersion::new(2, 3, 0), AbiCapabilities::ALL)
            .with_min_compatible_minor(2)
            .with_required_capabilities(AbiCapabilities::ALLOCATOR_V1);

        // Major mismatch.
        let wrong_major = AbiHandshakeRequest::new(AbiVersion::new(1, 3, 0), AbiCapabilities::ALL);
        assert_eq!(
            negotiate_abi(&host, &wrong_major),
            Err(AbiHandshakeError::MajorVersionMismatch {
                host: AbiVersion::new(2, 3, 0),
                plugin: AbiVersion::new(1, 3, 0),
            })
        );

        // Plugin minor too old.
        let old_plugin = AbiHandshakeRequest::new(AbiVersion::new(2, 1, 5), AbiCapabilities::ALL);
        assert_eq!(
            negotiate_abi(&host, &old_plugin),
            Err(AbiHandshakeError::MinorVersionTooOld {
                side: HandshakeSide::Plugin,
                actual: AbiVersion::new(2, 1, 5),
                min_required_minor: 2,
            })
        );

        // Host minor too old for plugin requirement.
        let strict_plugin =
            AbiHandshakeRequest::new(AbiVersion::new(2, 5, 0), AbiCapabilities::ALL)
                .with_min_compatible_minor(4);
        assert_eq!(
            negotiate_abi(&host, &strict_plugin),
            Err(AbiHandshakeError::MinorVersionTooOld {
                side: HandshakeSide::Host,
                actual: AbiVersion::new(2, 3, 0),
                min_required_minor: 4,
            })
        );

        // Missing required capability on plugin.
        let partial_plugin = AbiHandshakeRequest::new(
            AbiVersion::new(2, 3, 0),
            AbiCapabilities::STRING_VIEW | AbiCapabilities::BYTE_SLICE,
        );
        let cap_err = negotiate_abi(&host, &partial_plugin);
        assert_eq!(
            cap_err,
            Err(AbiHandshakeError::MissingRequiredCapabilities {
                missing_on_host: AbiCapabilities::NONE,
                missing_on_plugin: AbiCapabilities::ALLOCATOR_V1,
            })
        );

        let resp = negotiate_abi_response(&host, &partial_plugin);
        assert!(!resp.accepted);
        assert_eq!(resp.status, ForgeStatusCode::InvalidArgument);
        assert!(resp.negotiated.is_none());
        assert_eq!(resp.error, cap_err.err());

        // Self-inconsistent peer requiring a capability it does not support.
        let bogus_plugin =
            AbiHandshakeRequest::new(AbiVersion::new(2, 3, 0), AbiCapabilities::STRING_VIEW)
                .with_required_capabilities(AbiCapabilities::TELEMETRY_CONTEXT);
        assert_eq!(
            negotiate_abi(&host, &bogus_plugin),
            Err(AbiHandshakeError::InvalidRequiredCapabilities {
                side: HandshakeSide::Plugin,
                unsupported_required: AbiCapabilities::TELEMETRY_CONTEXT,
            })
        );
    }

    #[test]
    fn capability_bitflag_operations_and_display_are_deterministic() {
        let mut caps = AbiCapabilities::STRING_VIEW | AbiCapabilities::ERROR_BUFFER;
        assert!(caps.contains(AbiCapabilities::STRING_VIEW));
        assert!(caps.intersects(AbiCapabilities::ERROR_BUFFER));
        assert!(!caps.contains(AbiCapabilities::TELEMETRY_CONTEXT));
        assert_eq!(caps.to_string(), "STRING_VIEW|ERROR_BUFFER");

        caps |= AbiCapabilities::TELEMETRY_CONTEXT;
        assert!(caps.contains(AbiCapabilities::TELEMETRY_CONTEXT));
        caps &= AbiCapabilities::STRING_VIEW | AbiCapabilities::TELEMETRY_CONTEXT;
        assert_eq!(caps.to_string(), "STRING_VIEW|TELEMETRY_CONTEXT");
        assert_eq!(AbiCapabilities::NONE.to_string(), "NONE");
        assert_eq!(
            AbiCapabilities::from_bits_truncate(u64::MAX),
            AbiCapabilities::ALL
        );
    }
}
