//! RFC 7636 OAuth 2.0 Proof Key for Code Exchange (PKCE).
//!
//! Enforces `S256` (SHA-256 + unpadded `Base64URL`) by default and rejects the
//! weak `plain` method unless explicitly opted in. Code verifiers are generated
//! from the OS CSPRNG via [`forge_foundation::fill_os_random_bytes`], wrapped
//! in zeroizing redacted [`SecretString`], and verified in constant time via
//! [`forge_security::ct_eq_bytes`].

use forge_foundation::{ForgeError, fill_os_random_bytes};
use forge_security::{SecretString, Zeroizing, ct_eq_bytes, sha256};

use crate::base64url::encode_base64url;
use crate::{AuthError, ERR_AUTH_INVALID_PKCE, ERR_AUTH_PKCE_MISMATCH};

/// Minimum allowed length of an RFC 7636 §4.1 `code_verifier` (43 octets).
pub const PKCE_VERIFIER_MIN_LEN: usize = 43;

/// Maximum allowed length of an RFC 7636 §4.1 `code_verifier` (128 octets).
pub const PKCE_VERIFIER_MAX_LEN: usize = 128;

/// Number of OS CSPRNG entropy bytes encoded into a generated `code_verifier`
/// (32 bytes -> 43 `Base64URL` characters, matching RFC 7636 §4.1 recommendation).
const PKCE_ENTROPY_BYTES: usize = 32;

/// RFC 7636 PKCE `code_challenge_method`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PkceMethod {
    /// `S256` (`BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))`). Mandatory default.
    S256,
    /// Weak `plain` method (`code_challenge == code_verifier`). Rejected by default.
    Plain,
}

impl PkceMethod {
    /// Returns the RFC 7636 wire string (`"S256"` or `"plain"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::S256 => "S256",
            Self::Plain => "plain",
        }
    }

    /// Parses an RFC 7636 `code_challenge_method` wire string.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_PKCE`] if `value` is neither `"S256"` nor `"plain"`.
    pub fn parse(value: &str) -> Result<Self, AuthError> {
        match value {
            "S256" => Ok(Self::S256),
            "plain" => Ok(Self::Plain),
            _ => Err(ForgeError::new(
                ERR_AUTH_INVALID_PKCE,
                format!("unsupported PKCE code_challenge_method '{value}'"),
            )),
        }
    }
}

/// Generated or constructed RFC 7636 PKCE `(code_verifier, code_challenge)` pair.
///
/// The `code_verifier` is held inside a zeroizing, redacted [`SecretString`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkceChallenge {
    verifier: SecretString,
    challenge: String,
    method: PkceMethod,
}

impl PkceChallenge {
    /// Generates a fresh RFC 7636 `S256` PKCE pair using 256 bits of OS CSPRNG
    /// entropy via [`forge_foundation::fill_os_random_bytes`].
    ///
    /// # Errors
    ///
    /// Propagates OS entropy errors if the CSPRNG is unavailable.
    pub fn generate() -> Result<Self, AuthError> {
        let mut entropy = Zeroizing::new([0_u8; PKCE_ENTROPY_BYTES]);
        fill_os_random_bytes(&mut *entropy)?;
        let verifier = encode_base64url(entropy.as_slice());
        Self::from_verifier(verifier)
    }

    /// Constructs an `S256` [`PkceChallenge`] from an existing RFC 7636 `verifier`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_PKCE`] if `verifier` violates RFC 7636 §4.1
    /// length (`43..=128`) or unreserved-charset rules.
    pub fn from_verifier(verifier: impl Into<String>) -> Result<Self, AuthError> {
        Self::from_verifier_with_method(verifier, PkceMethod::S256)
    }

    /// Constructs a [`PkceChallenge`] using an explicit [`PkceMethod`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_PKCE`] if `verifier` fails RFC 7636 §4.1 validation.
    pub fn from_verifier_with_method(
        verifier: impl Into<String>,
        method: PkceMethod,
    ) -> Result<Self, AuthError> {
        let verifier = verifier.into();
        validate_pkce_verifier(&verifier)?;
        let challenge = match method {
            PkceMethod::S256 => compute_s256_challenge(&verifier)?,
            PkceMethod::Plain => verifier.clone(),
        };
        Ok(Self {
            verifier: SecretString::new(verifier),
            challenge,
            method,
        })
    }

    /// Returns the redacted, zeroizing `code_verifier` secret.
    pub const fn verifier(&self) -> &SecretString {
        &self.verifier
    }

    /// Exposes the raw `code_verifier` string for submission to the token endpoint.
    pub fn expose_verifier(&self) -> &str {
        self.verifier.expose_secret()
    }

    /// Returns the derived `code_challenge` string for the authorization request.
    pub fn challenge(&self) -> &str {
        &self.challenge
    }

    /// Returns the [`PkceMethod`] used to derive [`Self::challenge`].
    pub const fn method(&self) -> PkceMethod {
        self.method
    }
}

/// Validates that `verifier` conforms strictly to RFC 7636 §4.1:
/// length `43..=128` and characters solely from `[A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"`.
///
/// # Errors
///
/// Returns [`ERR_AUTH_INVALID_PKCE`] if `verifier` is too short, too long, or
/// contains any character outside the RFC 7636 unreserved set.
pub fn validate_pkce_verifier(verifier: &str) -> Result<(), AuthError> {
    let bytes = verifier.as_bytes();
    if !(PKCE_VERIFIER_MIN_LEN..=PKCE_VERIFIER_MAX_LEN).contains(&bytes.len()) {
        return Err(ForgeError::new(
            ERR_AUTH_INVALID_PKCE,
            format!(
                "PKCE code_verifier length must be in {PKCE_VERIFIER_MIN_LEN}..={PKCE_VERIFIER_MAX_LEN}, got {}",
                bytes.len()
            ),
        ));
    }

    if !bytes.iter().all(|&b| is_rfc7636_unreserved(b)) {
        return Err(ForgeError::new(
            ERR_AUTH_INVALID_PKCE,
            "PKCE code_verifier contains characters outside RFC 7636 unreserved charset",
        ));
    }
    Ok(())
}

/// Computes the RFC 7636 §4.2 `S256` `code_challenge` (`BASE64URL-NO-PAD(SHA-256(verifier))`).
///
/// # Errors
///
/// Returns [`ERR_AUTH_INVALID_PKCE`] if `verifier` fails RFC 7636 §4.1 validation.
pub fn compute_s256_challenge(verifier: &str) -> Result<String, AuthError> {
    validate_pkce_verifier(verifier)?;
    let digest = sha256(verifier.as_bytes());
    Ok(encode_base64url(&digest))
}

/// Verifies `verifier` against `expected_challenge` using `S256` and constant-time
/// comparison via [`forge_security::ct_eq_bytes`].
///
/// # Errors
///
/// - Returns [`ERR_AUTH_INVALID_PKCE`] if `verifier` fails RFC 7636 §4.1 validation
///   or `expected_challenge` is empty.
/// - Returns [`ERR_AUTH_PKCE_MISMATCH`] if the computed challenge does not match
///   `expected_challenge`.
pub fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> Result<(), AuthError> {
    if expected_challenge.is_empty() {
        return Err(ForgeError::new(
            ERR_AUTH_INVALID_PKCE,
            "PKCE expected_challenge must not be empty",
        ));
    }
    let actual = compute_s256_challenge(verifier)?;
    if !ct_eq_bytes(actual.as_bytes(), expected_challenge.as_bytes()) {
        return Err(ForgeError::new(
            ERR_AUTH_PKCE_MISMATCH,
            "PKCE S256 code_verifier does not match expected code_challenge",
        ));
    }
    Ok(())
}

/// Verifies a PKCE `verifier` and `expected_challenge` under `method`.
///
/// Rejects [`PkceMethod::Plain`] unless `allow_plain` is explicitly set to `true`.
///
/// # Errors
///
/// - Returns [`ERR_AUTH_INVALID_PKCE`] if `method` is [`PkceMethod::Plain`] and
///   `allow_plain` is `false`, or if `verifier`/`expected_challenge` are malformed.
/// - Returns [`ERR_AUTH_PKCE_MISMATCH`] if verification fails.
pub fn verify_pkce(
    verifier: &str,
    expected_challenge: &str,
    method: PkceMethod,
    allow_plain: bool,
) -> Result<(), AuthError> {
    match method {
        PkceMethod::S256 => verify_pkce_s256(verifier, expected_challenge),
        PkceMethod::Plain => {
            if !allow_plain {
                return Err(ForgeError::new(
                    ERR_AUTH_INVALID_PKCE,
                    "weak PKCE 'plain' method is disabled by default; use S256",
                ));
            }
            validate_pkce_verifier(verifier)?;
            if expected_challenge.is_empty() {
                return Err(ForgeError::new(
                    ERR_AUTH_INVALID_PKCE,
                    "PKCE expected_challenge must not be empty",
                ));
            }
            if !ct_eq_bytes(verifier.as_bytes(), expected_challenge.as_bytes()) {
                return Err(ForgeError::new(
                    ERR_AUTH_PKCE_MISMATCH,
                    "PKCE plain code_verifier does not match expected code_challenge",
                ));
            }
            Ok(())
        }
    }
}

const fn is_rfc7636_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_security::REDACTED_PLACEHOLDER;

    #[test]
    fn rfc_7636_appendix_b_official_vector() -> Result<(), AuthError> {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        assert_eq!(compute_s256_challenge(verifier)?, expected_challenge);
        verify_pkce_s256(verifier, expected_challenge)?;
        verify_pkce(verifier, expected_challenge, PkceMethod::S256, false)?;

        // Tampered challenge or verifier must fail.
        assert!(verify_pkce_s256(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN").is_err());
        Ok(())
    }

    #[test]
    fn generate_validates_charset_redaction_and_rejects_plain_by_default() -> Result<(), AuthError>
    {
        let pkce = PkceChallenge::generate()?;
        assert_eq!(pkce.method(), PkceMethod::S256);
        assert!(
            (PKCE_VERIFIER_MIN_LEN..=PKCE_VERIFIER_MAX_LEN).contains(&pkce.expose_verifier().len())
        );
        assert!(format!("{pkce:?}").contains(REDACTED_PLACEHOLDER));
        assert!(!format!("{pkce:?}").contains(pkce.expose_verifier()));

        verify_pkce_s256(pkce.expose_verifier(), pkce.challenge())?;

        // Weak plain method rejected by default, accepted only when explicitly enabled.
        let plain = PkceChallenge::from_verifier_with_method(
            pkce.expose_verifier().to_owned(),
            PkceMethod::Plain,
        )?;
        assert!(
            verify_pkce(
                plain.expose_verifier(),
                plain.challenge(),
                PkceMethod::Plain,
                false
            )
            .is_err()
        );
        verify_pkce(
            plain.expose_verifier(),
            plain.challenge(),
            PkceMethod::Plain,
            true,
        )?;

        // Invalid lengths & characters rejected.
        assert!(compute_s256_challenge(&"a".repeat(42)).is_err());
        assert!(compute_s256_challenge(&"a".repeat(129)).is_err());
        assert!(compute_s256_challenge(&format!("{}=", "a".repeat(43))).is_err());
        Ok(())
    }
}
