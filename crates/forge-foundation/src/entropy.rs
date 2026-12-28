//! Shared operating-system CSPRNG entropy provider for **FORGE**.
//!
//! All security-sensitive random byte generation across FORGE crates (such as MFA
//! recovery codes, opaque session/refresh tokens, salts, and nonces) delegates
//! through this module so entropy acquisition is centralized, auditable,
//! `#![forbid(unsafe_code)]`, and strictly **fail-closed**.
//!
//! On Windows x64, [`OsEntropySource`], [`fill_os_random_bytes`], and
//! [`os_random_array`] delegate directly to the operating-system CSPRNG
//! (`ProcessPrng` / `BCryptGenRandom` via the `getrandom` crate). If the OS
//! entropy provider returns an error, every API returns a structured
//! [`ForgeError`] with [`ERR_OS_ENTROPY_FAILED`] and **never** falls back to
//! `RandomState`, wall-clock timestamps, process IDs, counters, or hashes.

use core::fmt;

use crate::error::{ErrorCode, ErrorDomain, ForgeError, Result};

#[derive(Debug)]
struct OsEntropyCause(getrandom::Error);

impl fmt::Display for OsEntropyCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for OsEntropyCause {}

/// Error code returned when the operating-system CSPRNG fails to fill random bytes.
pub const ERR_OS_ENTROPY_FAILED: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 4);

/// Cryptographic random byte source abstraction for fail-closed entropy acquisition
/// and deterministic failure-injection testing.
///
/// Production callers MUST use [`OsEntropySource`] (or [`fill_os_random_bytes`] /
/// [`os_random_array`]). Custom implementations are intended strictly for tests
/// verifying fail-closed error handling when OS entropy is unavailable.
pub trait EntropySource: Send + Sync {
    /// Fills `dest` completely with cryptographically secure random bytes.
    ///
    /// Implementations MUST fail closed by returning `Err` if the full buffer
    /// cannot be filled with cryptographically secure randomness.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] (typically [`ERR_OS_ENTROPY_FAILED`])
    /// if the underlying CSPRNG fails.
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<()>;
}

/// Production [`EntropySource`] backed directly by the operating-system CSPRNG.
///
/// On Windows x64 this delegates directly to the OS CSPRNG (`ProcessPrng` /
/// `BCryptGenRandom` via `getrandom`) and fails closed with
/// [`ERR_OS_ENTROPY_FAILED`] on any OS error.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OsEntropySource;

impl EntropySource for OsEntropySource {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<()> {
        fill_os_random_bytes(dest)
    }
}

/// Fills `dest` directly from the operating-system CSPRNG.
///
/// On Windows x64 this delegates to the OS CSPRNG (`ProcessPrng` /
/// `BCryptGenRandom` via `getrandom`). An empty slice succeeds immediately
/// without issuing an OS call.
///
/// # Errors
///
/// Fails closed with [`ERR_OS_ENTROPY_FAILED`] if the operating-system CSPRNG
/// returns an error. There is no fallback entropy generator.
///
/// # Examples
///
/// ```
/// use forge_foundation::fill_os_random_bytes;
///
/// let mut buf = [0_u8; 32];
/// fill_os_random_bytes(&mut buf)?;
/// # Ok::<(), forge_foundation::ForgeError>(())
/// ```
pub fn fill_os_random_bytes(dest: &mut [u8]) -> Result<()> {
    if dest.is_empty() {
        return Ok(());
    }
    getrandom::fill(dest).map_err(|err| {
        ForgeError::new(
            ERR_OS_ENTROPY_FAILED,
            "operating-system CSPRNG failed to produce random bytes",
        )
        .with_context(format!("requested {} byte(s)", dest.len()))
        .with_source(OsEntropyCause(err))
    })
}

/// Allocates and returns a fixed-size `[u8; N]` array filled directly from the
/// operating-system CSPRNG.
///
/// On Windows x64 this delegates to the OS CSPRNG (`ProcessPrng` /
/// `BCryptGenRandom` via `getrandom`).
///
/// # Errors
///
/// Fails closed with [`ERR_OS_ENTROPY_FAILED`] if the operating-system CSPRNG
/// returns an error. There is no fallback entropy generator.
///
/// # Examples
///
/// ```
/// use forge_foundation::os_random_array;
///
/// let nonce: [u8; 16] = os_random_array()?;
/// assert_eq!(nonce.len(), 16);
/// # Ok::<(), forge_foundation::ForgeError>(())
/// ```
pub fn os_random_array<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0_u8; N];
    fill_os_random_bytes(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingEntropySource;

    impl EntropySource for FailingEntropySource {
        fn fill_bytes(&self, dest: &mut [u8]) -> Result<()> {
            Err(
                ForgeError::new(ERR_OS_ENTROPY_FAILED, "simulated OS CSPRNG failure")
                    .with_context(format!("requested {} byte(s)", dest.len())),
            )
        }
    }

    #[test]
    fn fill_os_random_bytes_handles_zero_and_standard_lengths() -> Result<()> {
        let mut empty = [];
        fill_os_random_bytes(&mut empty)?;

        let mut b16 = [0_u8; 16];
        fill_os_random_bytes(&mut b16)?;
        assert_ne!(b16, [0_u8; 16]);

        let mut b32_first = [0_u8; 32];
        let mut b32_second = [0_u8; 32];
        fill_os_random_bytes(&mut b32_first)?;
        fill_os_random_bytes(&mut b32_second)?;
        assert_ne!(b32_first, [0_u8; 32]);
        assert_ne!(b32_second, [0_u8; 32]);
        assert_ne!(b32_first, b32_second);

        let mut b64 = [0_u8; 64];
        fill_os_random_bytes(&mut b64)?;
        assert_ne!(b64, [0_u8; 64]);
        Ok(())
    }

    #[test]
    fn os_random_array_and_trait_object_succeed() -> Result<()> {
        let arr0: [u8; 0] = os_random_array()?;
        assert_eq!(arr0, [0_u8; 0]);

        let arr16: [u8; 16] = os_random_array()?;
        let arr32: [u8; 32] = os_random_array()?;
        let arr64: [u8; 64] = os_random_array()?;
        assert_ne!(arr16, [0_u8; 16]);
        assert_ne!(arr32, [0_u8; 32]);
        assert_ne!(arr64, [0_u8; 64]);

        let source: &dyn EntropySource = &OsEntropySource;
        let mut out = [0_u8; 32];
        source.fill_bytes(&mut out)?;
        assert_ne!(out, [0_u8; 32]);
        Ok(())
    }

    #[test]
    fn failing_entropy_source_propagates_fail_closed_error() {
        let source: &dyn EntropySource = &FailingEntropySource;
        let mut buf = [0xaa_u8; 32];
        let err = source.fill_bytes(&mut buf).err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code(), ERR_OS_ENTROPY_FAILED);
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.context(), Some("requested 32 byte(s)"));
        }
        assert_eq!(buf, [0xaa_u8; 32]);
    }
}
