//! Shared foundation crate for the **FORGE** platform and **`ForgeCLR`** runtime.
//!
//! `forge-foundation` sits at Layer 1 (`crates/`) of the FORGE workspace dependency
//! graph. It is strictly `#![forbid(unsafe_code)]` and free of OS-specific or CLR
//! runtime dependencies, providing:
//!
//! - A structured, domain-classified error model ([`ForgeError`], [`ErrorDomain`],
//!   [`ErrorCode`], and [`Result`]).
//! - Explicit architectural contracts separating the Rust-native and managed CLR
//!   execution planes ([`ExecutionPlane`]), defining `.NET 10 LTS` compatibility tiers
//!   ([`CompatibilityLevel`]), describing build/runtime targets ([`PlatformTarget`]),
//!   and exposing honest workspace metadata ([`WorkspaceInfo`]).
//! - A fail-closed operating-system CSPRNG entropy provider ([`EntropySource`],
//!   [`OsEntropySource`], [`fill_os_random_bytes`], and [`os_random_array`]) backed
//!   by `getrandom` (`ProcessPrng` / `BCryptGenRandom` on Windows x64).
//!
//! # Examples
//!
//! ```
//! use forge_foundation::{
//!     CompatibilityLevel, ErrorCode, ErrorDomain, ExecutionPlane, ForgeError, PlatformTarget,
//!     Result, WorkspaceInfo,
//! };
//!
//! fn validate_cross_plane_call(caller: ExecutionPlane, callee: ExecutionPlane) -> Result<()> {
//!     if caller.requires_explicit_ffi_boundary(callee) {
//!         return Err(
//!             ForgeError::new(
//!                 ErrorCode::BOUNDARY_VIOLATION,
//!                 "cross-plane call requires explicit C ABI, COM ABI, or P/Invoke boundary",
//!             )
//!             .with_context("RustNative -> ForgeClr"),
//!         );
//!     }
//!     Ok(())
//! }
//!
//! let err = validate_cross_plane_call(ExecutionPlane::RustNative, ExecutionPlane::ForgeClr)
//!     .err();
//! assert!(err.is_some());
//! if let Some(err) = err {
//!     assert_eq!(err.domain(), ErrorDomain::Interop);
//!     assert_eq!(err.code(), ErrorCode::BOUNDARY_VIOLATION);
//! }
//!
//! let info = WorkspaceInfo::current();
//! assert_eq!(info.primary_target(), PlatformTarget::windows_x64());
//! assert_eq!(info.verified_percent(CompatibilityLevel::L1Cli), 0);
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod contracts;
pub mod entropy;
pub mod error;
pub mod timestamp;
pub mod uuid;

pub use contracts::{
    CompatibilityLevel, CompatibilityStatus, ExecutionPlane, PlatformTarget, TargetAbi, TargetArch,
    TargetOs, WorkspaceInfo,
};
pub use entropy::{
    ERR_OS_ENTROPY_FAILED, EntropySource, OsEntropySource, fill_os_random_bytes, os_random_array,
};
pub use error::{ErrorCode, ErrorDomain, ForgeError, Result};
pub use timestamp::{
    ERR_INVALID_TIMESTAMP, MAX_RFC3339_YEAR, MIN_RFC3339_YEAR, TimestampError, UtcTimestamp,
    days_in_month, is_leap_year,
};
pub use uuid::{
    ERR_INVALID_UUID, EntropyError, MAX_V7_TIMESTAMP_MILLIS, MonotonicUuidV7Generator, Uuid,
    UuidParseError, UuidVariant,
};
