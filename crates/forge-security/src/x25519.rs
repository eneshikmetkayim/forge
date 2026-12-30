//! Pure-safe RFC 7748 X25519 elliptic-curve Diffie-Hellman key agreement over
//! `GF(2^255 - 19)`.
//!
//! This module implements the RFC 7748 §5 Montgomery ladder with zero `unsafe`
//! code and zero external elliptic-curve dependencies:
//!
//! - Reuses `forge-security`'s audited radix-`2^51` field arithmetic over
//!   `GF(2^255 - 19)`.
//! - Executes a constant-time 255-step Montgomery ladder using
//!   [`subtle::ConditionallySelectable::conditional_swap`] to prevent secret-dependent
//!   branching or memory access patterns.
//! - Generates secret keys exclusively via OS CSPRNG
//!   ([`forge_foundation::fill_os_random_bytes`]).
//! - Wraps secret keys and shared secrets in [`zeroize::Zeroizing`] with
//!   unconditionally redacted `Debug` and `Display` formatting (`"[REDACTED]"`).
//! - Enforces RFC 7748 §6.1 all-zero shared-secret rejection in constant time
//!   ([`ERR_SECURITY_LOW_ORDER_POINT`]) to reject low-order Curve25519 points.

use core::fmt;

use forge_foundation::{ForgeError, fill_os_random_bytes};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::crypto::encode_hex_lower;
use crate::ed25519::FieldElement;
use crate::secret::REDACTED_PLACEHOLDER;
use crate::{ERR_SECURITY_INVALID_X25519_KEY, ERR_SECURITY_LOW_ORDER_POINT, SecurityError};

/// Byte length of an X25519 secret key, public key, or shared secret (256 bits).
pub const X25519_KEY_LEN: usize = 32;

/// Canonical X25519 Montgomery basepoint `u = 9` (little-endian, RFC 7748 §4.1).
pub const X25519_BASEPOINT: [u8; X25519_KEY_LEN] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Montgomery curve constant `a24 = (486662 - 2) / 4 = 121665` (RFC 7748 §5).
const A24: FieldElement = FieldElement::from_u64(121_665);

/// Computes the raw RFC 7748 §5 X25519 scalar multiplication `X25519(scalar, u_coord)`.
///
/// Applies RFC 7748 scalar clamping (`decodeScalar25519`) to a zeroizing local
/// copy of `scalar`, clears bit 255 of `u_coord` (`decodeUCoordinate`), and
/// executes the constant-time 255-step Montgomery ladder over `GF(2^255 - 19)`.
///
/// For key exchange, callers should prefer [`X25519SecretKey::diffie_hellman`],
/// which additionally rejects all-zero low-order shared secrets per RFC 7748 §6.1.
pub fn x25519(
    scalar: &[u8; X25519_KEY_LEN],
    u_coord: &[u8; X25519_KEY_LEN],
) -> [u8; X25519_KEY_LEN] {
    let mut clamped = Zeroizing::new(*scalar);
    clamped[0] &= 0xf8;
    clamped[31] &= 0x7f;
    clamped[31] |= 0x40;

    let x_1 = FieldElement::from_bytes_unreduced(u_coord);
    let mut x_2 = FieldElement::ONE;
    let mut z_2 = FieldElement::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = FieldElement::ONE;
    let mut swap: u8 = 0;

    for bit_idx in (0..255_usize).rev() {
        let k_t = (clamped[bit_idx / 8] >> (bit_idx % 8)) & 1;
        swap ^= k_t;
        let choice = Choice::from(swap);
        FieldElement::conditional_swap(&mut x_2, &mut x_3, choice);
        FieldElement::conditional_swap(&mut z_2, &mut z_3, choice);
        swap = k_t;

        let sum_2 = x_2.add(z_2);
        let aa = sum_2.square();
        let diff_2 = x_2.sub(z_2);
        let bb = diff_2.square();
        let delta = aa.sub(bb);
        let sum_3 = x_3.add(z_3);
        let diff_3 = x_3.sub(z_3);
        let da = diff_3.mul(sum_2);
        let cb = sum_3.mul(diff_2);
        x_3 = da.add(cb).square();
        z_3 = x_1.mul(da.sub(cb).square());
        x_2 = aa.mul(bb);
        z_2 = delta.mul(aa.add(A24.mul(delta)));
    }

    let final_choice = Choice::from(swap);
    FieldElement::conditional_swap(&mut x_2, &mut x_3, final_choice);
    FieldElement::conditional_swap(&mut z_2, &mut z_3, final_choice);

    x_2.mul(z_2.invert()).to_bytes()
}

/// Computes `X25519(scalar, 9)`, deriving the public key u-coordinate for `scalar`.
pub fn x25519_basepoint(scalar: &[u8; X25519_KEY_LEN]) -> [u8; X25519_KEY_LEN] {
    x25519(scalar, &X25519_BASEPOINT)
}

/// An RFC 7748 X25519 public key (32-byte little-endian Montgomery u-coordinate).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct X25519PublicKey {
    bytes: [u8; X25519_KEY_LEN],
}

impl X25519PublicKey {
    /// Wraps a 32-byte X25519 public key u-coordinate.
    pub const fn from_bytes(bytes: [u8; X25519_KEY_LEN]) -> Self {
        Self { bytes }
    }

    /// Constructs an [`X25519PublicKey`] from a byte slice of exact length 32.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_X25519_KEY`] if `bytes.len() != 32`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, SecurityError> {
        let arr: [u8; X25519_KEY_LEN] = bytes.try_into().map_err(|_| {
            ForgeError::new(
                ERR_SECURITY_INVALID_X25519_KEY,
                format!(
                    "invalid X25519 public key length: expected {X25519_KEY_LEN} bytes, got {}",
                    bytes.len()
                ),
            )
        })?;
        Ok(Self::from_bytes(arr))
    }

    /// Returns the raw 32-byte public key array.
    pub const fn to_bytes(&self) -> [u8; X25519_KEY_LEN] {
        self.bytes
    }

    /// Returns a reference to the underlying 32-byte public key array.
    pub const fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.bytes
    }
}

impl fmt::Debug for X25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "X25519PublicKey({})", encode_hex_lower(&self.bytes))
    }
}

/// An RFC 7748 X25519 Diffie-Hellman shared secret wrapped in [`Zeroizing`].
///
/// Always guaranteed to be non-zero when produced by
/// [`X25519SecretKey::diffie_hellman`]. Both [`fmt::Debug`] and [`fmt::Display`]
/// emit `"[REDACTED]"`.
#[derive(Clone)]
pub struct X25519SharedSecret {
    bytes: Zeroizing<[u8; X25519_KEY_LEN]>,
}

impl X25519SharedSecret {
    /// Returns a reference to the 32-byte shared secret.
    pub fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.bytes
    }

    /// Returns a zeroizing copy of the 32-byte shared secret.
    pub fn to_bytes(&self) -> Zeroizing<[u8; X25519_KEY_LEN]> {
        self.bytes.clone()
    }

    /// Compares two shared secrets in constant time.
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.as_slice().ct_eq(other.bytes.as_slice()))
    }
}

impl fmt::Debug for X25519SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

impl fmt::Display for X25519SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

/// An RFC 7748 X25519 secret key wrapped in [`Zeroizing`].
///
/// Secret key bytes are deterministically scrubbed on drop, and both
/// [`fmt::Debug`] and [`fmt::Display`] unconditionally emit `"[REDACTED]"`.
#[derive(Clone)]
pub struct X25519SecretKey {
    bytes: Zeroizing<[u8; X25519_KEY_LEN]>,
}

impl X25519SecretKey {
    /// Generates a fresh 32-byte X25519 secret key using the OS CSPRNG
    /// ([`fill_os_random_bytes`]).
    ///
    /// # Errors
    ///
    /// Propagates OS CSPRNG errors if entropy collection fails.
    pub fn generate() -> Result<Self, SecurityError> {
        let mut raw = Zeroizing::new([0_u8; X25519_KEY_LEN]);
        fill_os_random_bytes(&mut *raw)?;
        Ok(Self { bytes: raw })
    }

    /// Constructs an [`X25519SecretKey`] from a raw 32-byte scalar seed.
    ///
    /// RFC 7748 §5 clamping is applied deterministically during scalar
    /// multiplication.
    pub fn from_bytes(bytes: [u8; X25519_KEY_LEN]) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
        }
    }

    /// Constructs an [`X25519SecretKey`] from a byte slice of exact length 32.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_X25519_KEY`] if `bytes.len() != 32`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, SecurityError> {
        let arr: [u8; X25519_KEY_LEN] = bytes.try_into().map_err(|_| {
            ForgeError::new(
                ERR_SECURITY_INVALID_X25519_KEY,
                format!(
                    "invalid X25519 secret key length: expected {X25519_KEY_LEN} bytes, got {}",
                    bytes.len()
                ),
            )
        })?;
        Ok(Self::from_bytes(arr))
    }

    /// Returns a zeroizing copy of the underlying 32-byte secret key.
    pub fn to_bytes(&self) -> Zeroizing<[u8; X25519_KEY_LEN]> {
        self.bytes.clone()
    }

    /// Derives the corresponding [`X25519PublicKey`] (`X25519(self, 9)`).
    pub fn public_key(&self) -> X25519PublicKey {
        X25519PublicKey::from_bytes(x25519_basepoint(&self.bytes))
    }

    /// Performs RFC 7748 §6.1 X25519 Diffie-Hellman key agreement with
    /// `peer_public`.
    ///
    /// Per RFC 7748 §6.1, if the resulting shared secret is all-zero
    /// (indicating a low-order Curve25519 peer public key), this method
    /// rejects it in constant time with [`ERR_SECURITY_LOW_ORDER_POINT`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_LOW_ORDER_POINT`] if the computed shared secret
    /// is all zeros.
    pub fn diffie_hellman(
        &self,
        peer_public: &X25519PublicKey,
    ) -> Result<X25519SharedSecret, SecurityError> {
        let raw = Zeroizing::new(x25519(&self.bytes, peer_public.as_bytes()));
        let is_all_zero = bool::from(raw.as_slice().ct_eq(&[0_u8; X25519_KEY_LEN]));
        if is_all_zero {
            return Err(ForgeError::new(
                ERR_SECURITY_LOW_ORDER_POINT,
                "X25519 Diffie-Hellman produced an all-zero shared secret (low-order point)",
            ));
        }
        Ok(X25519SharedSecret { bytes: raw })
    }
}

impl fmt::Debug for X25519SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

impl fmt::Display for X25519SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{decode_hex, encode_hex_lower};

    fn decode_32(hex: &str) -> Result<[u8; 32], SecurityError> {
        let bytes = decode_hex(hex)?;
        bytes
            .try_into()
            .map_err(|_| ForgeError::new(ERR_SECURITY_INVALID_X25519_KEY, "expected 32 bytes"))
    }

    #[test]
    fn rfc_7748_section_5_2_scalar_multiplication_vectors() -> Result<(), SecurityError> {
        // Vector 1
        let k1 = decode_32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")?;
        let u1 = decode_32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")?;
        let out1 = x25519(&k1, &u1);
        assert_eq!(
            encode_hex_lower(&out1),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );

        // Vector 2
        let k2 = decode_32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d")?;
        let u2 = decode_32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")?;
        let out2 = x25519(&k2, &u2);
        assert_eq!(
            encode_hex_lower(&out2),
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        );

        // Iterated vector (1 and 1,000 iterations)
        let mut k = X25519_BASEPOINT;
        let mut u = X25519_BASEPOINT;
        for iter in 1..=1_000_u32 {
            let next = x25519(&k, &u);
            u = k;
            k = next;
            if iter == 1 {
                assert_eq!(
                    encode_hex_lower(&k),
                    "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
                );
            }
        }
        assert_eq!(
            encode_hex_lower(&k),
            "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
        );
        Ok(())
    }

    #[test]
    fn rfc_7748_section_6_1_diffie_hellman_vector() -> Result<(), SecurityError> {
        let alice_secret = X25519SecretKey::from_bytes(decode_32(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        )?);
        let bob_secret = X25519SecretKey::from_bytes(decode_32(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        )?);

        let alice_public = alice_secret.public_key();
        let bob_public = bob_secret.public_key();
        assert_eq!(
            encode_hex_lower(alice_public.as_bytes()),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            encode_hex_lower(bob_public.as_bytes()),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );

        let shared_a = alice_secret.diffie_hellman(&bob_public)?;
        let shared_b = bob_secret.diffie_hellman(&alice_public)?;
        assert!(shared_a.ct_eq(&shared_b));
        assert_eq!(
            encode_hex_lower(shared_a.as_bytes()),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
        assert_eq!(format!("{alice_secret:?}"), REDACTED_PLACEHOLDER);
        assert_eq!(format!("{alice_secret}"), REDACTED_PLACEHOLDER);
        assert_eq!(format!("{shared_a:?}"), REDACTED_PLACEHOLDER);
        assert_eq!(format!("{shared_a}"), REDACTED_PLACEHOLDER);
        Ok(())
    }

    #[test]
    fn rejects_all_zero_and_known_low_order_points() -> Result<(), SecurityError> {
        let sk = X25519SecretKey::generate()?;
        let low_order_hex = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ];

        for hex in low_order_hex {
            let pk = X25519PublicKey::from_bytes(decode_32(hex)?);
            let res = sk.diffie_hellman(&pk);
            assert!(
                matches!(res, Err(ref err) if err.code() == ERR_SECURITY_LOW_ORDER_POINT),
                "expected low-order rejection for {hex}"
            );
        }
        Ok(())
    }
}
