//! Constant-time salted password hashing backed by PBKDF2-HMAC-SHA256 and PHC-style encoding.
//!
//! Encoded hashes use the structured PHC-style format:
//! `$forge-pbkdf2-sha256$i=<iterations>$<salt_hex>$<hash_hex>`.
//!
//! Derived key material is always held in [`zeroize::Zeroizing`] buffers and verified
//! in constant time via [`crate::ct_eq_bytes`] (`subtle::ConstantTimeEq`).

use core::fmt;

use forge_foundation::{ForgeError, Result};
use zeroize::Zeroizing;

use crate::crypto::{SHA256_DIGEST_LEN, decode_hex, encode_hex_lower};
use crate::kdf::pbkdf2_hmac_sha256;
use crate::secret::{REDACTED_PLACEHOLDER, SecretString, ct_eq_bytes};
use crate::{ERR_SECURITY_INVALID_KDF_PARAMS, ERR_SECURITY_INVALID_PASSWORD_HASH};

/// Scheme identifier embedded in FORGE PHC-style password hash strings.
pub const PASSWORD_HASH_SCHEME: &str = "forge-pbkdf2-sha256";

/// Minimum production PBKDF2-HMAC-SHA256 iteration floor enforced by [`PasswordHasher::new`].
pub const MIN_PASSWORD_ITERATIONS: u32 = 100_000;

/// Default production iteration count used by [`PasswordHasher::default`].
pub const DEFAULT_PASSWORD_ITERATIONS: u32 = 210_000;

/// Minimum recommended salt length in bytes (128 bits).
pub const MIN_PASSWORD_SALT_LEN: usize = 16;

/// Output digest length in bytes for FORGE PBKDF2-HMAC-SHA256 password hashes.
pub const PASSWORD_HASH_LEN: usize = SHA256_DIGEST_LEN;

/// Parsed, zeroizing PBKDF2-HMAC-SHA256 password hash representation.
///
/// Formats to the canonical PHC-style string
/// `$forge-pbkdf2-sha256$i=<iterations>$<salt_hex>$<hash_hex>` via [`Self::to_phc_string`]
/// and [`fmt::Display`], while [`fmt::Debug`] redacts the derived hash bytes.
#[derive(Clone)]
pub struct PasswordHash {
    iterations: u32,
    salt: Vec<u8>,
    digest: Zeroizing<Vec<u8>>,
}

impl PasswordHash {
    /// Parses a PHC-style password hash string of the form
    /// `$forge-pbkdf2-sha256$i=<iterations>$<salt_hex>$<hash_hex>`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_PASSWORD_HASH`] if the string format,
    /// scheme identifier, iteration count, salt hex, or digest hex is malformed.
    pub fn parse(encoded: &str) -> Result<Self> {
        let mut parts = encoded.split('$');
        let (Some(leading), Some(scheme), Some(params), Some(salt_hex), Some(hash_hex), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PASSWORD_HASH,
                "malformed PHC password hash structure",
            ));
        };

        if !leading.is_empty() || scheme != PASSWORD_HASH_SCHEME {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PASSWORD_HASH,
                format!("unsupported password hash scheme '{scheme}'"),
            ));
        }

        let Some(iters_str) = params.strip_prefix("i=") else {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PASSWORD_HASH,
                "missing 'i=<iterations>' parameter in password hash",
            ));
        };
        let iterations = iters_str.parse::<u32>().map_err(|_| {
            ForgeError::new(
                ERR_SECURITY_INVALID_PASSWORD_HASH,
                "invalid iteration count in password hash",
            )
        })?;
        if iterations == 0 {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PASSWORD_HASH,
                "password hash iteration count must be at least 1",
            ));
        }

        if salt_hex.is_empty() || hash_hex.is_empty() {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PASSWORD_HASH,
                "password hash salt and digest must not be empty",
            ));
        }

        let salt = decode_hex(salt_hex).map_err(|_| {
            ForgeError::new(
                ERR_SECURITY_INVALID_PASSWORD_HASH,
                "invalid hexadecimal salt in password hash",
            )
        })?;
        let digest_raw = decode_hex(hash_hex).map_err(|_| {
            ForgeError::new(
                ERR_SECURITY_INVALID_PASSWORD_HASH,
                "invalid hexadecimal digest in password hash",
            )
        })?;
        if digest_raw.len() != PASSWORD_HASH_LEN {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PASSWORD_HASH,
                format!(
                    "password hash digest must be {PASSWORD_HASH_LEN} bytes, got {}",
                    digest_raw.len()
                ),
            ));
        }

        Ok(Self {
            iterations,
            salt,
            digest: Zeroizing::new(digest_raw),
        })
    }

    /// Serializes this [`PasswordHash`] into its canonical PHC-style string:
    /// `$forge-pbkdf2-sha256$i=<iterations>$<salt_hex>$<hash_hex>`.
    pub fn to_phc_string(&self) -> String {
        format!(
            "${PASSWORD_HASH_SCHEME}$i={}${}${}",
            self.iterations,
            encode_hex_lower(&self.salt),
            encode_hex_lower(self.digest.as_slice()),
        )
    }

    /// Returns the PBKDF2-HMAC-SHA256 iteration count recorded in this hash.
    pub const fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Returns the raw salt bytes recorded in this hash.
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    /// Returns the derived digest bytes recorded in this hash.
    pub fn digest(&self) -> &[u8] {
        self.digest.as_slice()
    }
}

impl PartialEq for PasswordHash {
    fn eq(&self, other: &Self) -> bool {
        self.iterations == other.iterations
            && self.salt == other.salt
            && ct_eq_bytes(self.digest.as_slice(), other.digest.as_slice())
    }
}

impl Eq for PasswordHash {}

impl fmt::Display for PasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_phc_string())
    }
}

impl fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordHash")
            .field("scheme", &PASSWORD_HASH_SCHEME)
            .field("iterations", &self.iterations)
            .field("salt_len", &self.salt.len())
            .field("digest", &REDACTED_PLACEHOLDER)
            .finish()
    }
}

/// Salted PBKDF2-HMAC-SHA256 password hasher enforcing a minimum iteration floor,
/// zeroizing derived key buffers, and constant-time verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordHasher {
    iterations: u32,
    min_iterations: u32,
    min_salt_len: usize,
}

impl Default for PasswordHasher {
    fn default() -> Self {
        Self {
            iterations: DEFAULT_PASSWORD_ITERATIONS,
            min_iterations: MIN_PASSWORD_ITERATIONS,
            min_salt_len: MIN_PASSWORD_SALT_LEN,
        }
    }
}

impl PasswordHasher {
    /// Creates a production [`PasswordHasher`] with the specified `iterations`.
    ///
    /// Enforces `iterations >= MIN_PASSWORD_ITERATIONS` (`100_000`) and a minimum
    /// salt length of [`MIN_PASSWORD_SALT_LEN`] (`16` bytes / 128 bits).
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_KDF_PARAMS`] if `iterations < MIN_PASSWORD_ITERATIONS`.
    pub fn new(iterations: u32) -> Result<Self> {
        if iterations < MIN_PASSWORD_ITERATIONS {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_KDF_PARAMS,
                format!(
                    "password hasher iterations ({iterations}) below minimum production floor ({MIN_PASSWORD_ITERATIONS})"
                ),
            ));
        }

        Ok(Self {
            iterations,
            min_iterations: MIN_PASSWORD_ITERATIONS,
            min_salt_len: MIN_PASSWORD_SALT_LEN,
        })
    }

    /// Creates a fast [`PasswordHasher`] with an explicit reduced iteration floor
    /// strictly for deterministic unit tests and local benchmarks.
    ///
    /// **WARNING:** Never use this constructor in production; use [`Self::new`] or
    /// [`Self::default`] instead so the [`MIN_PASSWORD_ITERATIONS`] floor is enforced.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_KDF_PARAMS`] if `iterations == 0`.
    pub fn for_testing(iterations: u32) -> Result<Self> {
        if iterations == 0 {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_KDF_PARAMS,
                "test password hasher iterations must be at least 1",
            ));
        }

        Ok(Self {
            iterations,
            min_iterations: iterations,
            min_salt_len: MIN_PASSWORD_SALT_LEN,
        })
    }

    /// Returns the iteration count used when hashing new passwords.
    pub const fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Returns the minimum iteration floor enforced during verification.
    pub const fn min_iterations(&self) -> u32 {
        self.min_iterations
    }

    /// Hashes `password` with `salt` using PBKDF2-HMAC-SHA256 and returns a
    /// structured [`PasswordHash`].
    ///
    /// Callers must generate a unique cryptographically random `salt` of at least
    /// [`MIN_PASSWORD_SALT_LEN`] (16) bytes per password.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_KDF_PARAMS`] if `password` is empty or
    /// `salt.len() < MIN_PASSWORD_SALT_LEN`.
    pub fn hash_password(&self, password: &SecretString, salt: &[u8]) -> Result<PasswordHash> {
        self.hash_password_bytes(password.expose_secret().as_bytes(), salt)
    }

    /// Hashes raw `password` bytes with `salt` using PBKDF2-HMAC-SHA256.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_KDF_PARAMS`] if `password` is empty or
    /// `salt.len() < MIN_PASSWORD_SALT_LEN`.
    pub fn hash_password_bytes(&self, password: &[u8], salt: &[u8]) -> Result<PasswordHash> {
        if password.is_empty() {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_KDF_PARAMS,
                "password must not be empty",
            ));
        }
        if salt.len() < self.min_salt_len {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_KDF_PARAMS,
                format!(
                    "password salt must be at least {} bytes, got {}",
                    self.min_salt_len,
                    salt.len()
                ),
            ));
        }

        let digest = pbkdf2_hmac_sha256(password, salt, self.iterations, PASSWORD_HASH_LEN)?;
        Ok(PasswordHash {
            iterations: self.iterations,
            salt: salt.to_vec(),
            digest,
        })
    }

    /// Verifies `password` against `expected` in constant time via
    /// [`subtle::ConstantTimeEq`], storing the derived candidate digest inside a
    /// [`Zeroizing`] buffer.
    ///
    /// Rejects hashes whose iteration count falls below this hasher's
    /// [`Self::min_iterations`] floor or whose salt is shorter than
    /// [`MIN_PASSWORD_SALT_LEN`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_PASSWORD_HASH`] if `expected` violates the
    /// configured minimum iteration or salt length floor.
    pub fn verify_password(
        &self,
        password: &SecretString,
        expected: &PasswordHash,
    ) -> Result<bool> {
        self.verify_password_bytes(password.expose_secret().as_bytes(), expected)
    }

    /// Verifies raw `password` bytes against `expected` in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_PASSWORD_HASH`] if `expected` violates the
    /// configured minimum iteration or salt length floor.
    pub fn verify_password_bytes(&self, password: &[u8], expected: &PasswordHash) -> Result<bool> {
        if expected.iterations < self.min_iterations {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PASSWORD_HASH,
                format!(
                    "stored password hash iterations ({}) below required floor ({})",
                    expected.iterations, self.min_iterations
                ),
            ));
        }
        if expected.salt.len() < self.min_salt_len {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_PASSWORD_HASH,
                format!(
                    "stored password hash salt ({} bytes) below required minimum ({} bytes)",
                    expected.salt.len(),
                    self.min_salt_len
                ),
            ));
        }

        let derived = pbkdf2_hmac_sha256(
            password,
            &expected.salt,
            expected.iterations,
            expected.digest.len(),
        )?;
        Ok(ct_eq_bytes(derived.as_slice(), expected.digest.as_slice()))
    }

    /// Parses a PHC-style string and verifies `password` against it in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_PASSWORD_HASH`] if `phc` is malformed or fails
    /// the configured security floor.
    pub fn verify_phc(&self, password: &SecretString, phc: &str) -> Result<bool> {
        let parsed = PasswordHash::parse(phc)?;
        self.verify_password(password, &parsed)
    }

    /// Returns `true` if `stored` uses fewer iterations than this hasher's target
    /// [`Self::iterations`] and should be upgraded on next successful login.
    pub const fn needs_rehash(&self, stored: &PasswordHash) -> bool {
        stored.iterations < self.iterations
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SALT: [u8; 16] = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe,
        0x0f,
    ];

    #[test]
    fn production_constructor_enforces_minimum_iteration_floor() -> Result<()> {
        let below = PasswordHasher::new(MIN_PASSWORD_ITERATIONS - 1);
        assert!(below.is_err());
        if let Err(err) = below {
            assert_eq!(err.code(), ERR_SECURITY_INVALID_KDF_PARAMS);
        }

        let at_floor = PasswordHasher::new(MIN_PASSWORD_ITERATIONS)?;
        assert_eq!(at_floor.iterations(), MIN_PASSWORD_ITERATIONS);
        assert_eq!(at_floor.min_iterations(), MIN_PASSWORD_ITERATIONS);

        let default_hasher = PasswordHasher::default();
        assert!(default_hasher.iterations() >= MIN_PASSWORD_ITERATIONS);
        assert_eq!(default_hasher.min_iterations(), MIN_PASSWORD_ITERATIONS);
        Ok(())
    }

    #[test]
    fn password_hash_phc_round_trip_and_constant_time_verification() -> Result<()> {
        let hasher = PasswordHasher::for_testing(512)?;
        let password = SecretString::new("correct-horse-battery-staple");
        let wrong_password = SecretString::new("correct-horse-battery-staplE");

        let hash = hasher.hash_password(&password, &TEST_SALT)?;
        let phc = hash.to_phc_string();
        assert!(phc.starts_with("$forge-pbkdf2-sha256$i=512$102132435465768798a9bacbdcedfe0f$"));
        assert_eq!(format!("{hash}"), phc);

        // Debug must redact the derived digest bytes.
        let debug_str = format!("{hash:?}");
        assert!(debug_str.contains(REDACTED_PLACEHOLDER));
        assert!(!debug_str.contains(&encode_hex_lower(hash.digest())));

        // Parse back from PHC string and verify constant-time equality & password checks.
        let parsed = PasswordHash::parse(&phc)?;
        assert_eq!(parsed, hash);
        assert_eq!(parsed.iterations(), 512);
        assert_eq!(parsed.salt(), &TEST_SALT);

        assert!(hasher.verify_password(&password, &parsed)?);
        assert!(hasher.verify_phc(&password, &phc)?);
        assert!(!hasher.verify_password(&wrong_password, &parsed)?);
        assert!(!hasher.verify_phc(&wrong_password, &phc)?);

        // Tampered digest byte must fail verification.
        let mut tampered_phc = phc;
        let replacement = if tampered_phc.ends_with('a') {
            'b'
        } else {
            'a'
        };
        tampered_phc.pop();
        tampered_phc.push(replacement);
        assert!(!hasher.verify_phc(&password, &tampered_phc)?);
        Ok(())
    }

    #[test]
    fn rejects_downgraded_iterations_short_salts_empty_passwords_and_malformed_phc() -> Result<()> {
        let weak_hasher = PasswordHasher::for_testing(100)?;
        let strong_hasher = PasswordHasher::new(MIN_PASSWORD_ITERATIONS)?;
        let password = SecretString::new("enterprise-passphrase");

        // Hash produced with 100 iterations is rejected by production verifier (floor 100_000).
        let weak_hash = weak_hasher.hash_password(&password, &TEST_SALT)?;
        assert!(strong_hasher.needs_rehash(&weak_hash));
        let downgrade_err = strong_hasher.verify_password(&password, &weak_hash);
        assert!(downgrade_err.is_err());
        if let Err(err) = downgrade_err {
            assert_eq!(err.code(), ERR_SECURITY_INVALID_PASSWORD_HASH);
        }

        // Empty password and short salt are rejected.
        assert!(
            weak_hasher
                .hash_password(&SecretString::new(""), &TEST_SALT)
                .is_err()
        );
        assert!(
            weak_hasher
                .hash_password(&password, &[0x11_u8; 15])
                .is_err()
        );

        // Malformed PHC strings are rejected.
        let malformed = [
            "",
            "forge-pbkdf2-sha256$i=100$00$00",
            "$argon2id$i=100$102132435465768798a9bacbdcedfe0f$00",
            "$forge-pbkdf2-sha256$t=100$102132435465768798a9bacbdcedfe0f$00",
            "$forge-pbkdf2-sha256$i=0$102132435465768798a9bacbdcedfe0f$00",
            "$forge-pbkdf2-sha256$i=100$zz$00",
            "$forge-pbkdf2-sha256$i=100$102132435465768798a9bacbdcedfe0f$abcd", // digest != 32 bytes
            "$forge-pbkdf2-sha256$i=100$102132435465768798a9bacbdcedfe0f$00$extra",
        ];
        for bad in malformed {
            let err = PasswordHash::parse(bad);
            assert!(err.is_err(), "expected PHC parse failure for '{bad}'");
            if let Err(err) = err {
                assert_eq!(err.code(), ERR_SECURITY_INVALID_PASSWORD_HASH);
            }
        }
        Ok(())
    }

    #[test]
    fn production_floor_hash_and_verify_succeeds_end_to_end() -> Result<()> {
        let hasher = PasswordHasher::new(MIN_PASSWORD_ITERATIONS)?;
        let password = SecretString::new("production-grade-secret");
        let hash = hasher.hash_password(&password, &TEST_SALT)?;
        assert!(!hasher.needs_rehash(&hash));
        assert!(hasher.verify_phc(&password, &hash.to_phc_string())?);
        assert!(!hasher.verify_phc(&SecretString::new("wrong"), &hash.to_phc_string())?);
        Ok(())
    }
}
