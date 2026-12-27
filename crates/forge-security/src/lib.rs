//! Security and audited cryptographic foundations for **FORGE**.
//!
//! `forge-security` sits at Layer 1 (`crates/`) of the FORGE workspace dependency
//! graph. It is strictly `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, and
//! relies exclusively on audited `RustCrypto` and Dalek crates (`zeroize`, `subtle`,
//! `sha2`, `hmac`)—never hand-rolled cryptographic primitives or compiler-elidable
//! zeroization/comparisons.
//!
//! # Provided Capabilities
//!
//! - **Zeroizing Redacted Secrets:** [`SecretString`] and [`SecretBytes`] backed by
//!   `zeroize::Zeroize` / `ZeroizeOnDrop`. Both `Debug` and `Display` unconditionally
//!   emit `"[REDACTED]"` without leaking length or content, and equality comparisons
//!   are constant-time via [`subtle::ConstantTimeEq`].
//! - **Constant-Time Helpers:** [`ct_eq_bytes`] and [`constant_time_verify_token`].
//! - **Audited SHA-256 & HMAC-SHA256:** [`sha256`], [`sha256_hex`], [`hmac_sha256`],
//!   [`hmac_sha256_hex`], [`verify_hmac_sha256`], and [`verify_hmac_sha256_truncated`].
//! - **Key Derivation Functions (KDF):** RFC 5869 HKDF-SHA256 ([`hkdf_extract`],
//!   [`hkdf_expand`], [`hkdf_sha256`]) and RFC 2898 / NIST SP 800-132 PBKDF2-HMAC-SHA256
//!   ([`pbkdf2_hmac_sha256`]).
//! - **Constant-Time Password Hashing:** Salted PBKDF2-HMAC-SHA256 via [`PasswordHasher`]
//!   and PHC-style [`PasswordHash`] encoding with a minimum iteration floor and
//!   [`zeroize::Zeroizing`] derived key buffers.
//! - **Authenticated Encryption (`SealBox`):** Domain-separated HKDF-SHA256 +
//!   SHA-256-CTR + HMAC-SHA256 Encrypt-then-MAC sealing with verify-before-decrypt
//!   constant-time tag authentication via [`SealBox`].
//!
//! # Examples
//!
//! ```
//! use forge_security::{
//!     SecretString, constant_time_verify_token, hmac_sha256, sha256_hex, verify_hmac_sha256,
//! };
//!
//! let token = SecretString::new("super-secret-api-token");
//! assert_eq!(format!("{token}"), "[REDACTED]");
//! assert_eq!(format!("{token:?}"), "[REDACTED]");
//! assert!(constant_time_verify_token(
//!     &token,
//!     &SecretString::new("super-secret-api-token"),
//! ));
//!
//! assert_eq!(
//!     sha256_hex(b"abc"),
//!     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
//! );
//!
//! let tag = hmac_sha256(b"signing-key", b"payload")?;
//! assert!(verify_hmac_sha256(b"signing-key", b"payload", &tag)?);
//! # Ok::<(), forge_foundation::ForgeError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod crypto;
pub mod kdf;
pub mod password;
pub mod seal;
pub mod secret;
pub mod totp;

use forge_foundation::{ErrorCode, ErrorDomain};

pub use crypto::{
    MIN_TRUNCATED_HMAC_LEN, SHA256_DIGEST_LEN, constant_time_verify_token, decode_hex,
    encode_hex_lower, hmac_sha256, hmac_sha256_hex, sha256, sha256_hex, verify_hmac_sha256,
    verify_hmac_sha256_truncated,
};
pub use kdf::{
    HKDF_SHA256_MAX_OUTPUT_LEN, hkdf_expand, hkdf_extract, hkdf_sha256, pbkdf2_hmac_sha256,
};
pub use password::{
    DEFAULT_PASSWORD_ITERATIONS, MIN_PASSWORD_ITERATIONS, MIN_PASSWORD_SALT_LEN, PASSWORD_HASH_LEN,
    PASSWORD_HASH_SCHEME, PasswordHash, PasswordHasher,
};
pub use seal::{
    SEAL_KEY_LEN, SEAL_MAX_PLAINTEXT_LEN, SEAL_NONCE_LEN, SEAL_OVERHEAD_LEN, SEAL_TAG_LEN,
    SEAL_VERSION_V1, SealBox,
};
pub use secret::{REDACTED_PLACEHOLDER, SecretBytes, SecretString, ct_eq_bytes};
pub use totp::{
    DEFAULT_TOTP_PERIOD_SECS, DEFAULT_TOTP_SKEW_STEPS, MAX_OTP_DIGITS, MAX_RECOVERY_CODE_COUNT,
    MIN_OTP_DIGITS, MIN_RECOVERY_SEED_LEN, OtpAlgorithm, ProvisioningUri, RecoveryCodeSet,
    TotpAuthenticator, TotpConfig, TotpReplayGuard, decode_base32, encode_base32,
    encode_base32_nopad,
};
pub use zeroize::Zeroizing;

/// Error code for an invalid cryptographic key length or initialization failure.
pub const ERR_SECURITY_INVALID_KEY: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1000);

/// Error code for malformed hexadecimal input passed to [`decode_hex`].
pub const ERR_SECURITY_INVALID_HEX: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1001);

/// Error code for invalid HKDF, PBKDF2, or password hashing parameters.
pub const ERR_SECURITY_INVALID_KDF_PARAMS: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 1002);

/// Error code for malformed or policy-violating PHC password hashes.
pub const ERR_SECURITY_INVALID_PASSWORD_HASH: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 1003);

/// Error code when authenticated decryption fails tag, version, or integrity verification.
pub const ERR_SECURITY_AUTHENTICATION_FAILED: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 1004);

/// Error code for malformed or non-canonical RFC 4648 Base32 input.
pub const ERR_SECURITY_INVALID_BASE32: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 1005);

/// Error code for invalid HOTP/TOTP configuration parameters.
pub const ERR_SECURITY_INVALID_OTP_CONFIG: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 1006);

/// Error code for malformed `otpauth://` provisioning URI input.
pub const ERR_SECURITY_INVALID_PROVISIONING_URI: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 1007);

/// Error code for invalid MFA recovery code generation or salt parameters.
pub const ERR_SECURITY_INVALID_RECOVERY_CODE_PARAMS: ErrorCode =
    ErrorCode::new(ErrorDomain::Foundation, 1008);
