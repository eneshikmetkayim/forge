//! Zeroizing, redacted secret wrappers and constant-time byte comparisons.

use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Placeholder emitted by [`fmt::Debug`] and [`fmt::Display`] for all secret types.
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

/// Compares two byte slices for equality without short-circuiting on content.
///
/// Backed by [`subtle::ConstantTimeEq`]. Slices of unequal length safely return
/// `false` without panicking, and equal-length slices are always compared in
/// constant time across every byte so secret contents are never leaked through
/// early-exit timing.
///
/// # Examples
///
/// ```
/// use forge_security::ct_eq_bytes;
///
/// assert!(ct_eq_bytes(b"token-1234", b"token-1234"));
/// assert!(!ct_eq_bytes(b"token-1234", b"token-1235"));
/// assert!(!ct_eq_bytes(b"short", b"longer-slice"));
/// ```
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// A UTF-8 secret string whose backing memory is zeroized on drop and whose
/// [`fmt::Debug`] and [`fmt::Display`] implementations always emit `"[REDACTED]"`.
///
/// Secret access is explicit via [`SecretString::expose_secret`], making every
/// boundary where secret material leaves the wrapper easy to audit.
///
/// # Examples
///
/// ```
/// use forge_security::SecretString;
///
/// let secret = SecretString::new("hunter2");
/// assert_eq!(format!("{secret}"), "[REDACTED]");
/// assert_eq!(format!("{secret:?}"), "[REDACTED]");
/// assert_eq!(secret.expose_secret(), "hunter2");
/// assert!(secret.ct_eq(&SecretString::new("hunter2")));
/// assert!(!secret.ct_eq(&SecretString::new("hunter3")));
/// ```
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString {
    inner: String,
}

impl SecretString {
    /// Wraps `secret` in a zeroizing, redacted [`SecretString`].
    pub fn new(secret: impl Into<String>) -> Self {
        Self {
            inner: secret.into(),
        }
    }

    /// Exposes the underlying secret string slice.
    ///
    /// Callers should avoid logging, formatting, or persisting the returned slice
    /// without explicit authorization.
    pub fn expose_secret(&self) -> &str {
        &self.inner
    }

    /// Returns the byte length of the secret.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Performs a constant-time equality check against `other` using [`subtle::ConstantTimeEq`].
    pub fn ct_eq(&self, other: &Self) -> bool {
        ct_eq_bytes(self.inner.as_bytes(), other.inner.as_bytes())
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

/// A secret byte buffer whose backing memory is zeroized on drop and whose
/// [`fmt::Debug`] and [`fmt::Display`] implementations always emit `"[REDACTED]"`.
///
/// # Examples
///
/// ```
/// use forge_security::SecretBytes;
///
/// let key = SecretBytes::new(vec![0x11, 0x22, 0x33, 0x44]);
/// assert_eq!(format!("{key}"), "[REDACTED]");
/// assert_eq!(format!("{key:?}"), "[REDACTED]");
/// assert_eq!(key.expose_secret(), &[0x11, 0x22, 0x33, 0x44]);
/// assert!(key.ct_eq(&SecretBytes::new([0x11, 0x22, 0x33, 0x44])));
/// ```
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes {
    inner: Vec<u8>,
}

impl SecretBytes {
    /// Wraps `bytes` in a zeroizing, redacted [`SecretBytes`].
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            inner: bytes.into(),
        }
    }

    /// Exposes the underlying secret byte slice.
    pub fn expose_secret(&self) -> &[u8] {
        &self.inner
    }

    /// Returns the number of bytes stored in this secret buffer.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the secret buffer contains zero bytes.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Performs a constant-time equality check against `other` using [`subtle::ConstantTimeEq`].
    pub fn ct_eq(&self, other: &Self) -> bool {
        ct_eq_bytes(&self.inner, &other.inner)
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(value: Vec<u8>) -> Self {
        Self::new(value)
    }
}

impl From<&[u8]> for SecretBytes {
    fn from(value: &[u8]) -> Self {
        Self::new(value.to_vec())
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_redacts_debug_and_display_without_leaking_content_or_length() {
        let short = SecretString::new("s");
        let long = SecretString::new("top-secret-production-password-987654321");

        for secret in [&short, &long] {
            let display_out = format!("{secret}");
            let debug_out = format!("{secret:?}");
            let pretty_debug_out = format!("{secret:#?}");

            assert_eq!(display_out, REDACTED_PLACEHOLDER);
            assert_eq!(debug_out, REDACTED_PLACEHOLDER);
            assert_eq!(pretty_debug_out, REDACTED_PLACEHOLDER);

            assert!(!display_out.contains(secret.expose_secret()));
            assert!(!debug_out.contains(secret.expose_secret()));
            assert!(!display_out.contains(&secret.len().to_string()));
            assert!(!debug_out.contains(&secret.len().to_string()));
        }
    }

    #[test]
    fn secret_bytes_redacts_debug_and_display_without_leaking_content_or_length() {
        let raw = b"raw-key-material-0xdeadbeef";
        let secret = SecretBytes::new(raw.as_slice());

        let display_out = format!("{secret}");
        let debug_out = format!("{secret:?}");

        assert_eq!(display_out, REDACTED_PLACEHOLDER);
        assert_eq!(debug_out, REDACTED_PLACEHOLDER);
        assert!(!display_out.contains("deadbeef"));
        assert!(!debug_out.contains("deadbeef"));
        assert!(!display_out.contains(&raw.len().to_string()));
        assert!(!debug_out.contains(&raw.len().to_string()));
        assert_eq!(secret.expose_secret(), raw);
        assert_eq!(secret.len(), raw.len());
        assert!(!secret.is_empty());
    }

    #[test]
    fn constant_time_equality_handles_equal_different_and_unequal_lengths() {
        assert!(ct_eq_bytes(b"", b""));
        assert!(ct_eq_bytes(b"forge-secret", b"forge-secret"));
        assert!(!ct_eq_bytes(b"forge-secret", b"forge-secreT"));
        assert!(!ct_eq_bytes(b"forge-secret", b"forge-secret!"));
        assert!(!ct_eq_bytes(b"short", b"much-longer-value"));

        let s1 = SecretString::from("alpha-token");
        let s2 = SecretString::from(String::from("alpha-token"));
        let s3 = SecretString::from("alpha-tokeN");
        let s4 = SecretString::from("alpha");

        assert!(s1.ct_eq(&s2));
        assert_eq!(s1, s2);
        assert!(!s1.ct_eq(&s3));
        assert_ne!(s1, s3);
        assert!(!s1.ct_eq(&s4));

        let b1 = SecretBytes::from([1_u8, 2, 3, 4].as_slice());
        let b2 = SecretBytes::from(vec![1_u8, 2, 3, 4]);
        let b3 = SecretBytes::from(vec![1_u8, 2, 3, 5]);
        let b4 = SecretBytes::from(vec![1_u8, 2, 3]);

        assert!(b1.ct_eq(&b2));
        assert_eq!(b1, b2);
        assert!(!b1.ct_eq(&b3));
        assert!(!b1.ct_eq(&b4));
    }

    #[test]
    fn zeroize_clears_backing_buffers_explicitly() {
        let mut s = SecretString::new("clear-me-from-memory");
        let mut b = SecretBytes::new(vec![0xAA_u8; 32]);

        s.zeroize();
        b.zeroize();

        assert!(s.is_empty());
        assert!(b.is_empty());
    }
}
