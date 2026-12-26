//! Structured domain-classified error taxonomy for FORGE.
//!
//! Every crate in the workspace maps failures into [`ForgeError`] with an explicit
//! [`ErrorDomain`] and [`ErrorCode`], keeping Rust-native errors distinct from
//! managed CLR exceptions and avoiding panic-driven control flow.

use core::fmt;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::contracts::ExecutionPlane;

/// Subsystem domain that originated a [`ForgeError`].
///
/// Each domain has a stable short prefix used in formatted [`ErrorCode`] identifiers
/// (for example `FORGE-META-0001`) and a default [`ExecutionPlane`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorDomain {
    /// Core contracts, configuration, and shared primitives (`crates/`).
    Foundation,
    /// PE32/PE32+ and ECMA-335 CLI metadata parsing (`runtime/`).
    Metadata,
    /// CIL bytecode decoding and verification (`runtime/`).
    Cil,
    /// `ForgeCLR` managed execution, heap, GC, exceptions, and JIT (`runtime/`).
    Runtime,
    /// Windows 11 OS, Win32, COM, Direct2D, DirectWrite, DXGI, and SEH (`platforms/`).
    Platform,
    /// C ABI, COM ABI, P/Invoke, and cross-plane boundary enforcement.
    Interop,
    /// CLI runner, differential harness, and developer diagnostics (`tools/`).
    Tooling,
}

impl ErrorDomain {
    /// Returns all error domains in canonical order.
    pub const fn all() -> [Self; 7] {
        [
            Self::Foundation,
            Self::Metadata,
            Self::Cil,
            Self::Runtime,
            Self::Platform,
            Self::Interop,
            Self::Tooling,
        ]
    }

    /// Returns the short uppercase code prefix for this domain.
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Foundation => "FND",
            Self::Metadata => "META",
            Self::Cil => "CIL",
            Self::Runtime => "RT",
            Self::Platform => "PLAT",
            Self::Interop => "FFI",
            Self::Tooling => "TOOL",
        }
    }

    /// Returns the canonical snake-case name for this domain.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Foundation => "foundation",
            Self::Metadata => "metadata",
            Self::Cil => "cil",
            Self::Runtime => "runtime",
            Self::Platform => "platform",
            Self::Interop => "interop",
            Self::Tooling => "tooling",
        }
    }

    /// Returns the default [`ExecutionPlane`] associated with this error domain.
    pub const fn default_execution_plane(self) -> ExecutionPlane {
        match self {
            Self::Metadata | Self::Cil | Self::Runtime => ExecutionPlane::ForgeClr,
            Self::Foundation | Self::Platform | Self::Interop | Self::Tooling => {
                ExecutionPlane::RustNative
            }
        }
    }
}

impl fmt::Display for ErrorDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Strongly typed, domain-scoped diagnostic code formatted as `FORGE-<PREFIX>-<NNNN>`.
///
/// # Examples
///
/// ```
/// use forge_foundation::{ErrorCode, ErrorDomain};
///
/// let code = ErrorCode::new(ErrorDomain::Metadata, 42);
/// assert_eq!(code.domain(), ErrorDomain::Metadata);
/// assert_eq!(code.number(), 42);
/// assert_eq!(code.to_string(), "FORGE-META-0042");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ErrorCode {
    domain: ErrorDomain,
    number: u16,
}

impl ErrorCode {
    /// Generic invalid contract or precondition failure in the foundation layer.
    pub const INVALID_CONTRACT: Self = Self::new(ErrorDomain::Foundation, 1);
    /// Requested feature or operation is not yet implemented or intentionally unsupported.
    pub const UNSUPPORTED_OPERATION: Self = Self::new(ErrorDomain::Foundation, 2);
    /// Internal invariant failure within foundation types.
    pub const INTERNAL_INVARIANT: Self = Self::new(ErrorDomain::Foundation, 3);
    /// Invalid or malformed ECMA-335 / PE metadata stream.
    pub const INVALID_METADATA: Self = Self::new(ErrorDomain::Metadata, 1);
    /// Invalid or unsupported CIL instruction or stack transition.
    pub const INVALID_CIL: Self = Self::new(ErrorDomain::Cil, 1);
    /// Managed runtime execution failure or trapped CLR exception at host boundary.
    pub const RUNTIME_FAILURE: Self = Self::new(ErrorDomain::Runtime, 1);
    /// Native OS / Win32 / COM / graphics failure isolated in `platforms/`.
    pub const PLATFORM_FAILURE: Self = Self::new(ErrorDomain::Platform, 1);
    /// Execution-plane or FFI/COM/P/Invoke boundary contract violation.
    pub const BOUNDARY_VIOLATION: Self = Self::new(ErrorDomain::Interop, 1);
    /// CLI, differential test harness, or tooling invocation failure.
    pub const TOOLING_FAILURE: Self = Self::new(ErrorDomain::Tooling, 1);

    /// Constructs a new [`ErrorCode`] for `domain` and numeric identifier `number`.
    pub const fn new(domain: ErrorDomain, number: u16) -> Self {
        Self { domain, number }
    }

    /// Returns the [`ErrorDomain`] that owns this error code.
    pub const fn domain(self) -> ErrorDomain {
        self.domain
    }

    /// Returns the numeric code within the owning domain.
    pub const fn number(self) -> u16 {
        self.number
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FORGE-{}-{:04}", self.domain.prefix(), self.number)
    }
}

/// Structured error type shared across FORGE crates and execution boundaries.
///
/// `ForgeError` implements [`std::error::Error`], [`fmt::Display`], [`fmt::Debug`],
/// [`serde::Serialize`], and [`serde::Deserialize`]. An optional underlying
/// `std::error::Error` cause is preserved for in-process error chaining via
/// [`std::error::Error::source`], while its formatted text is also captured in
/// `source_message` so serialized diagnostics remain informative across process or
/// FFI boundaries.
///
/// # Examples
///
/// ```
/// use std::error::Error;
/// use forge_foundation::{ErrorCode, ErrorDomain, ExecutionPlane, ForgeError};
///
/// let err = ForgeError::metadata(7, "truncated BSJB header")
///     .with_context("offset 0x120");
///
/// assert_eq!(err.code(), ErrorCode::new(ErrorDomain::Metadata, 7));
/// assert_eq!(err.domain(), ErrorDomain::Metadata);
/// assert_eq!(err.execution_plane(), ExecutionPlane::ForgeClr);
/// assert_eq!(err.context(), Some("offset 0x120"));
/// assert!(err.source().is_none());
/// assert_eq!(
///     err.to_string(),
///     "FORGE-META-0007 [metadata/forge_clr]: truncated BSJB header (context: offset 0x120)"
/// );
/// ```
#[derive(Debug, Serialize, Deserialize, Error)]
#[error("{}", self.render_display())]
pub struct ForgeError {
    code: ErrorCode,
    domain: ErrorDomain,
    execution_plane: ExecutionPlane,
    message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_message: Option<String>,
    #[source]
    #[serde(skip)]
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl ForgeError {
    /// Creates a new [`ForgeError`] from a strongly typed [`ErrorCode`] and message.
    ///
    /// The error's [`ErrorDomain`] is derived directly from `code.domain()`, and its
    /// [`ExecutionPlane`] defaults to `code.domain().default_execution_plane()`.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        let domain = code.domain();
        Self {
            code,
            domain,
            execution_plane: domain.default_execution_plane(),
            message: message.into(),
            context: None,
            source_message: None,
            source: None,
        }
    }

    /// Creates a [`ErrorDomain::Foundation`] error with the given numeric code and message.
    pub fn foundation(number: u16, message: impl Into<String>) -> Self {
        Self::new(ErrorCode::new(ErrorDomain::Foundation, number), message)
    }

    /// Creates a [`ErrorDomain::Metadata`] error with the given numeric code and message.
    pub fn metadata(number: u16, message: impl Into<String>) -> Self {
        Self::new(ErrorCode::new(ErrorDomain::Metadata, number), message)
    }

    /// Creates a [`ErrorDomain::Cil`] error with the given numeric code and message.
    pub fn cil(number: u16, message: impl Into<String>) -> Self {
        Self::new(ErrorCode::new(ErrorDomain::Cil, number), message)
    }

    /// Creates a [`ErrorDomain::Runtime`] error with the given numeric code and message.
    pub fn runtime(number: u16, message: impl Into<String>) -> Self {
        Self::new(ErrorCode::new(ErrorDomain::Runtime, number), message)
    }

    /// Creates a [`ErrorDomain::Platform`] error with the given numeric code and message.
    pub fn platform(number: u16, message: impl Into<String>) -> Self {
        Self::new(ErrorCode::new(ErrorDomain::Platform, number), message)
    }

    /// Creates a [`ErrorDomain::Interop`] error with the given numeric code and message.
    pub fn interop(number: u16, message: impl Into<String>) -> Self {
        Self::new(ErrorCode::new(ErrorDomain::Interop, number), message)
    }

    /// Creates a [`ErrorDomain::Tooling`] error with the given numeric code and message.
    pub fn tooling(number: u16, message: impl Into<String>) -> Self {
        Self::new(ErrorCode::new(ErrorDomain::Tooling, number), message)
    }

    /// Attaches structured diagnostic context to this error.
    #[must_use]
    pub fn with_context(mut self, context: impl Into<String>) -> Self {
        self.context = Some(context.into());
        self
    }

    /// Overrides the [`ExecutionPlane`] recorded for this error.
    #[must_use]
    pub const fn with_execution_plane(mut self, execution_plane: ExecutionPlane) -> Self {
        self.execution_plane = execution_plane;
        self
    }

    /// Attaches a lower-level underlying cause error while also capturing its display
    /// string in [`Self::source_message`] for serialization.
    #[must_use]
    pub fn with_source<E>(mut self, source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        self.source_message = Some(source.to_string());
        self.source = Some(Box::new(source));
        self
    }

    /// Returns the error's strongly typed [`ErrorCode`].
    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    /// Returns the [`ErrorDomain`] that originated this error.
    pub const fn domain(&self) -> ErrorDomain {
        self.domain
    }

    /// Returns the [`ExecutionPlane`] associated with this error.
    pub const fn execution_plane(&self) -> ExecutionPlane {
        self.execution_plane
    }

    /// Returns the primary human-readable error message.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns optional structured context attached to this error.
    pub fn context(&self) -> Option<&str> {
        self.context.as_deref()
    }

    /// Returns the serialized display text of the underlying cause error, if any.
    pub fn source_message(&self) -> Option<&str> {
        self.source_message.as_deref()
    }

    /// Returns `true` if two [`ForgeError`] values carry identical serializable
    /// diagnostic fields (code, domain, execution plane, message, context, and
    /// `source_message`).
    pub fn matches_diagnostic(&self, other: &Self) -> bool {
        self.code == other.code
            && self.domain == other.domain
            && self.execution_plane == other.execution_plane
            && self.message == other.message
            && self.context == other.context
            && self.source_message == other.source_message
    }

    fn render_display(&self) -> String {
        let mut rendered = format!(
            "{} [{}/{}]: {}",
            self.code, self.domain, self.execution_plane, self.message
        );
        if let Some(context) = &self.context {
            rendered.push_str(" (context: ");
            rendered.push_str(context);
            rendered.push(')');
        }
        if let Some(source_message) = &self.source_message {
            rendered.push_str(" | caused by: ");
            rendered.push_str(source_message);
        }
        rendered
    }
}

/// Convenience result alias using [`ForgeError`].
pub type Result<T> = core::result::Result<T, ForgeError>;

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io;

    use super::*;

    #[test]
    fn domain_prefixes_and_default_planes() {
        let expected = [
            (ErrorDomain::Foundation, "FND", ExecutionPlane::RustNative),
            (ErrorDomain::Metadata, "META", ExecutionPlane::ForgeClr),
            (ErrorDomain::Cil, "CIL", ExecutionPlane::ForgeClr),
            (ErrorDomain::Runtime, "RT", ExecutionPlane::ForgeClr),
            (ErrorDomain::Platform, "PLAT", ExecutionPlane::RustNative),
            (ErrorDomain::Interop, "FFI", ExecutionPlane::RustNative),
            (ErrorDomain::Tooling, "TOOL", ExecutionPlane::RustNative),
        ];

        assert_eq!(ErrorDomain::all().len(), expected.len());
        for (domain, prefix, plane) in expected {
            assert_eq!(domain.prefix(), prefix);
            assert_eq!(domain.default_execution_plane(), plane);
            assert_eq!(domain.to_string(), domain.as_str());
        }
    }

    #[test]
    fn error_code_formatting_and_accessors() {
        let code = ErrorCode::new(ErrorDomain::Cil, 19);
        assert_eq!(code.domain(), ErrorDomain::Cil);
        assert_eq!(code.number(), 19);
        assert_eq!(code.to_string(), "FORGE-CIL-0019");

        assert_eq!(ErrorCode::INVALID_CONTRACT.to_string(), "FORGE-FND-0001");
        assert_eq!(ErrorCode::BOUNDARY_VIOLATION.to_string(), "FORGE-FFI-0001");
        assert_eq!(ErrorCode::PLATFORM_FAILURE.to_string(), "FORGE-PLAT-0001");
    }

    #[test]
    fn domain_constructors_and_chaining() {
        let errors = [
            (
                ForgeError::foundation(1, "bad arg"),
                ErrorDomain::Foundation,
            ),
            (ForgeError::metadata(2, "bad pe"), ErrorDomain::Metadata),
            (ForgeError::cil(3, "bad opcode"), ErrorDomain::Cil),
            (ForgeError::runtime(4, "trap"), ErrorDomain::Runtime),
            (ForgeError::platform(5, "hresult"), ErrorDomain::Platform),
            (ForgeError::interop(6, "abi"), ErrorDomain::Interop),
            (ForgeError::tooling(7, "cli"), ErrorDomain::Tooling),
        ];

        for (err, expected_domain) in errors {
            assert_eq!(err.domain(), expected_domain);
            assert_eq!(err.code().domain(), expected_domain);
            assert_eq!(
                err.execution_plane(),
                expected_domain.default_execution_plane()
            );
        }

        let io_err = io::Error::new(io::ErrorKind::NotFound, "missing assembly");
        let chained = ForgeError::tooling(12, "failed to load fixture")
            .with_context("fixtures/hello.dll")
            .with_execution_plane(ExecutionPlane::RustNative)
            .with_source(io_err);

        assert_eq!(chained.code(), ErrorCode::new(ErrorDomain::Tooling, 12));
        assert_eq!(chained.context(), Some("fixtures/hello.dll"));
        assert_eq!(chained.source_message(), Some("missing assembly"));
        assert!(chained.source().is_some());
        assert_eq!(
            chained.to_string(),
            "FORGE-TOOL-0012 [tooling/rust_native]: failed to load fixture (context: fixtures/hello.dll) | caused by: missing assembly"
        );
    }

    #[test]
    fn forge_error_serde_json_round_trip() -> std::result::Result<(), Box<dyn Error>> {
        let io_err = io::Error::new(io::ErrorKind::InvalidData, "corrupt stream");
        let original = ForgeError::new(ErrorCode::INVALID_METADATA, "invalid #~ table header")
            .with_context("table 0x02")
            .with_source(io_err);

        let json = serde_json::to_string(&original)?;
        let restored: ForgeError = serde_json::from_str(&json)?;

        assert!(original.matches_diagnostic(&restored));
        assert_eq!(restored.code(), ErrorCode::INVALID_METADATA);
        assert_eq!(restored.domain(), ErrorDomain::Metadata);
        assert_eq!(restored.execution_plane(), ExecutionPlane::ForgeClr);
        assert_eq!(restored.message(), "invalid #~ table header");
        assert_eq!(restored.context(), Some("table 0x02"));
        assert_eq!(restored.source_message(), Some("corrupt stream"));
        // Trait object `source` is intentionally skipped during serialization while
        // `source_message` retains the diagnostic cause text.
        assert!(restored.source().is_none());
        Ok(())
    }

    #[test]
    fn result_alias_works_ergonomically() {
        fn fallible(flag: bool) -> Result<u32> {
            if flag {
                Ok(42)
            } else {
                Err(ForgeError::new(
                    ErrorCode::UNSUPPORTED_OPERATION,
                    "not implemented yet",
                ))
            }
        }

        assert!(matches!(fallible(true), Ok(42)));
        let err = fallible(false).err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code(), ErrorCode::UNSUPPORTED_OPERATION);
            assert_eq!(err.domain(), ErrorDomain::Foundation);
        }
    }
}
