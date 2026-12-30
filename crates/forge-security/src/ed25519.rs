//! Pure-safe RFC 8032 Ed25519 digital signatures over `GF(2^255 - 19)`.
//!
//! This module implements Ed25519 with zero `unsafe` code and zero external
//! elliptic-curve dependencies, using:
//!
//! - Radix-`2^51` field arithmetic over `GF(2^255 - 19)`.
//! - Extended homogeneous twisted Edwards coordinates `(X : Y : Z : T)` with
//!   complete unified addition formulas (RFC 8032 §5.1.4).
//! - Constant-time scalar multiplication for signing and key derivation via
//!   [`subtle::ConditionallySelectable`].
//! - Audited `sha2::Sha512` for secret expansion, deterministic nonce
//!   generation (`r = SHA-512(prefix || M) mod L`), and challenge computation
//!   (`k = SHA-512(R || A || M) mod L`).
//! - OS CSPRNG key generation via [`forge_foundation::fill_os_random_bytes`].
//! - Strict verification rejecting non-canonical `S >= L`, non-canonical
//!   field encodings `y >= p`, off-curve encodings, and small-order torsion
//!   points (`8 * P == O`) for both public keys and signature `R` points to
//!   prevent signature malleability.

use core::fmt;

use forge_foundation::{ForgeError, fill_os_random_bytes};
use sha2::{Digest, Sha512};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::secret::{REDACTED_PLACEHOLDER, ct_eq_bytes};
use crate::{
    ERR_SECURITY_INVALID_ED25519_KEY, ERR_SECURITY_INVALID_ED25519_SIGNATURE, SecurityError,
};

/// Byte length of an Ed25519 private seed (256 bits).
pub const ED25519_SEED_LEN: usize = 32;

/// Byte length of an Ed25519 compressed verifying (public) key (256 bits).
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Byte length of an Ed25519 signature (`R || S`, 512 bits).
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// 51-bit limb mask (`2^51 - 1`).
const MASK51: u64 = (1_u64 << 51) - 1;

/// `2 * p` limbs in radix `2^51` (`p = 2^255 - 19`) for underflow-free subtraction.
const TWO_P0: u64 = ((1_u64 << 51) - 19) * 2;
const TWO_P1234: u64 = ((1_u64 << 51) - 1) * 2;

/// Twisted Edwards curve constant `d = -121665 / 121666 mod p` (little-endian).
const EDWARDS_D_BYTES: [u8; 32] = [
    0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
    0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52,
];

/// Square root of `-1` in `GF(2^255 - 19)`: `2^((p - 1) / 4) mod p` (little-endian).
const SQRT_M1_BYTES: [u8; 32] = [
    0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
    0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b,
];

/// Base point `B` coordinate `x` (little-endian).
const BASEPOINT_X_BYTES: [u8; 32] = [
    0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9, 0xb2, 0xa7, 0x25, 0x95, 0x60, 0xc7, 0x2c, 0x69,
    0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2, 0xa4, 0xc0, 0xfe, 0x53, 0x6e, 0xcd, 0xd3, 0x36, 0x69, 0x21,
];

/// Base point `B` coordinate `y = 4 / 5 mod p` (little-endian).
const BASEPOINT_Y_BYTES: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// Prime order `L = 2^252 + 27742317777372353535851937790883648493` in 4 × `u64` little-endian limbs.
const ORDER_L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

// =============================================================================
// Field Element GF(2^255 - 19) in 5 × 51-bit limbs
// =============================================================================

#[derive(Clone, Copy)]
pub(crate) struct FieldElement([u64; 5]);

impl FieldElement {
    pub(crate) const ZERO: Self = Self([0, 0, 0, 0, 0]);
    pub(crate) const ONE: Self = Self([1, 0, 0, 0, 0]);

    pub(crate) const fn from_u64(value: u64) -> Self {
        Self::reduce_limbs([value, 0, 0, 0, 0])
    }

    pub(crate) fn from_bytes_unreduced(bytes: &[u8; 32]) -> Self {
        Self(Self::unpack_limbs_masked(bytes))
    }

    const fn reduce_limbs(mut h: [u64; 5]) -> Self {
        h[1] += h[0] >> 51;
        h[0] &= MASK51;
        h[2] += h[1] >> 51;
        h[1] &= MASK51;
        h[3] += h[2] >> 51;
        h[2] &= MASK51;
        h[4] += h[3] >> 51;
        h[3] &= MASK51;
        h[0] += (h[4] >> 51) * 19;
        h[4] &= MASK51;
        h[1] += h[0] >> 51;
        h[0] &= MASK51;
        Self(h)
    }

    /// Decodes 32 little-endian bytes, masking bit 255, and verifies strictly that
    /// the decoded integer is `< p = 2^255 - 19` (RFC 8032 §5.1.3).
    fn from_bytes_strict(bytes: &[u8; 32]) -> Option<Self> {
        let h = Self::unpack_limbs_masked(bytes);
        let q = Self::ge_p_flag(h);
        if q != 0 {
            return None;
        }
        Some(Self(h))
    }

    fn from_const_bytes(bytes: &[u8; 32]) -> Self {
        Self(Self::unpack_limbs_masked(bytes))
    }

    fn unpack_limbs_masked(bytes: &[u8; 32]) -> [u64; 5] {
        let load8 = |offset: usize| -> u64 {
            u64::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
                bytes[offset + 4],
                bytes[offset + 5],
                bytes[offset + 6],
                bytes[offset + 7],
            ])
        };

        let h0 = load8(0) & MASK51;
        let h1 = (load8(6) >> 3) & MASK51;
        let h2 = (load8(12) >> 6) & MASK51;
        let h3 = (load8(19) >> 1) & MASK51;
        let h4 = (load8(24) >> 12) & MASK51;
        [h0, h1, h2, h3, h4]
    }

    /// Returns `1` if the reduced 255-bit integer represented by `h` is `>= p`, else `0`.
    const fn ge_p_flag(h: [u64; 5]) -> u64 {
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        (h[4] + q) >> 51
    }

    pub(crate) fn to_bytes(self) -> [u8; 32] {
        let mut h = Self::reduce_limbs(self.0).0;
        let q = Self::ge_p_flag(h);

        h[0] += 19 * q;
        h[1] += h[0] >> 51;
        h[0] &= MASK51;
        h[2] += h[1] >> 51;
        h[1] &= MASK51;
        h[3] += h[2] >> 51;
        h[2] &= MASK51;
        h[4] += h[3] >> 51;
        h[3] &= MASK51;
        h[4] &= MASK51;

        let mut out = [0_u8; 32];
        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);

        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    pub(crate) const fn add(self, rhs: Self) -> Self {
        Self::reduce_limbs([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    pub(crate) const fn sub(self, rhs: Self) -> Self {
        Self::reduce_limbs([
            (self.0[0] + TWO_P0) - rhs.0[0],
            (self.0[1] + TWO_P1234) - rhs.0[1],
            (self.0[2] + TWO_P1234) - rhs.0[2],
            (self.0[3] + TWO_P1234) - rhs.0[3],
            (self.0[4] + TWO_P1234) - rhs.0[4],
        ])
    }

    const fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn mul(self, rhs: Self) -> Self {
        let a0 = u128::from(self.0[0]);
        let a1 = u128::from(self.0[1]);
        let a2 = u128::from(self.0[2]);
        let a3 = u128::from(self.0[3]);
        let a4 = u128::from(self.0[4]);

        let b0 = u128::from(rhs.0[0]);
        let b1 = u128::from(rhs.0[1]);
        let b2 = u128::from(rhs.0[2]);
        let b3 = u128::from(rhs.0[3]);
        let b4 = u128::from(rhs.0[4]);

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let mut c0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut c1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut c2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut c3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut c4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        c1 += c0 >> 51;
        let r0_initial = (c0 as u64) & MASK51;
        c2 += c1 >> 51;
        let mut r1 = (c1 as u64) & MASK51;
        c3 += c2 >> 51;
        let mut r2 = (c2 as u64) & MASK51;
        c4 += c3 >> 51;
        let mut r3 = (c3 as u64) & MASK51;
        let carry4 = c4 >> 51;
        let mut r4 = (c4 as u64) & MASK51;

        c0 = u128::from(r0_initial) + carry4 * 19;
        let mut r0 = (c0 as u64) & MASK51;
        r1 += (c0 >> 51) as u64;

        r2 += r1 >> 51;
        r1 &= MASK51;
        r3 += r2 >> 51;
        r2 &= MASK51;
        r4 += r3 >> 51;
        r3 &= MASK51;
        r0 += (r4 >> 51) * 19;
        r4 &= MASK51;
        r1 += r0 >> 51;
        r0 &= MASK51;

        Self([r0, r1, r2, r3, r4])
    }

    pub(crate) fn square(self) -> Self {
        self.mul(self)
    }

    fn pow2k(self, k: u32) -> Self {
        let mut acc = self;
        for _ in 0..k {
            acc = acc.square();
        }
        acc
    }

    /// Computes `self^(2^252 - 3)` used in both inversion and `(p - 5) / 8` exponentiation.
    fn pow22523(self) -> Self {
        let t0 = self.square();
        let t1 = t0.pow2k(2);
        let t2 = self.mul(t1);
        let t3 = t0.mul(t2);
        let t4 = t3.square();
        let t5 = t2.mul(t4);
        let t6 = t5.pow2k(5);
        let t7 = t6.mul(t5);
        let t8 = t7.pow2k(10);
        let t9 = t8.mul(t7);
        let t10 = t9.pow2k(20);
        let t11 = t10.mul(t9);
        let t12 = t11.pow2k(10);
        let t13 = t12.mul(t7);
        let t14 = t13.pow2k(50);
        let t15 = t14.mul(t13);
        let t16 = t15.pow2k(100);
        let t17 = t16.mul(t15);
        let t18 = t17.pow2k(50);
        let t19 = t18.mul(t13);
        let t20 = t19.pow2k(2);
        t20.mul(self)
    }

    /// Computes `self^(p - 2) mod p` (`p - 2 = 2^255 - 21`).
    pub(crate) fn invert(self) -> Self {
        let t0 = self.square(); // x^2
        let t1 = t0.pow2k(2); // x^8
        let t2 = self.mul(t1); // x^9
        let t3 = t0.mul(t2); // x^11
        let t4 = t3.square(); // x^22
        let t5 = t2.mul(t4); // x^(2^5 - 1)
        let t6 = t5.pow2k(5).mul(t5); // x^(2^10 - 1)
        let t7 = t6.pow2k(10).mul(t6); // x^(2^20 - 1)
        let t8 = t7.pow2k(20).mul(t7); // x^(2^40 - 1)
        let t9 = t8.pow2k(10).mul(t6); // x^(2^50 - 1)
        let t10 = t9.pow2k(50).mul(t9); // x^(2^100 - 1)
        let t11 = t10.pow2k(100).mul(t10); // x^(2^200 - 1)
        let t12 = t11.pow2k(50).mul(t9); // x^(2^250 - 1)
        t12.pow2k(5).mul(t3) // x^(2^255 - 32 + 11) = x^(2^255 - 21)
    }

    fn ct_eq(self, other: Self) -> Choice {
        self.to_bytes().ct_eq(&other.to_bytes())
    }

    fn is_zero(self) -> bool {
        bool::from(self.ct_eq(Self::ZERO))
    }

    fn is_negative(self) -> u8 {
        self.to_bytes()[0] & 1
    }
}

impl ConditionallySelectable for FieldElement {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self([
            u64::conditional_select(&a.0[0], &b.0[0], choice),
            u64::conditional_select(&a.0[1], &b.0[1], choice),
            u64::conditional_select(&a.0[2], &b.0[2], choice),
            u64::conditional_select(&a.0[3], &b.0[3], choice),
            u64::conditional_select(&a.0[4], &b.0[4], choice),
        ])
    }
}

// =============================================================================
// Extended Homogeneous Edwards Point (X : Y : Z : T)
// =============================================================================

#[derive(Clone, Copy)]
struct EdwardsPoint {
    x: FieldElement,
    y: FieldElement,
    z: FieldElement,
    t: FieldElement,
}

impl EdwardsPoint {
    const IDENTITY: Self = Self {
        x: FieldElement::ZERO,
        y: FieldElement::ONE,
        z: FieldElement::ONE,
        t: FieldElement::ZERO,
    };

    fn basepoint() -> Self {
        let x = FieldElement::from_const_bytes(&BASEPOINT_X_BYTES);
        let y = FieldElement::from_const_bytes(&BASEPOINT_Y_BYTES);
        let t = x.mul(y);
        Self {
            x,
            y,
            z: FieldElement::ONE,
            t,
        }
    }

    fn edwards_d() -> FieldElement {
        FieldElement::from_const_bytes(&EDWARDS_D_BYTES)
    }

    fn edwards_2d() -> FieldElement {
        let d = Self::edwards_d();
        d.add(d)
    }

    fn sqrt_m1() -> FieldElement {
        FieldElement::from_const_bytes(&SQRT_M1_BYTES)
    }

    /// Complete unified addition in extended coordinates (RFC 8032 §5.1.4).
    #[allow(clippy::many_single_char_names)]
    fn add(self, rhs: Self) -> Self {
        let a = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
        let b = self.y.add(self.x).mul(rhs.y.add(rhs.x));
        let c = self.t.mul(Self::edwards_2d()).mul(rhs.t);
        let d = self.z.add(self.z).mul(rhs.z);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);

        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// Point doubling in extended coordinates (RFC 8032 §5.1.4).
    #[allow(clippy::many_single_char_names)]
    fn double(self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let z2 = self.z.square();
        let c = z2.add(z2);
        let h = a.add(b);
        let e = h.sub(self.x.add(self.y).square());
        let g = a.sub(b);
        let f = c.add(g);

        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// Constant-time scalar multiplication using 256-bit double-and-always-add.
    fn scalar_mul_bytes(self, scalar_le: &[u8; 32]) -> Self {
        let mut acc = Self::IDENTITY;
        for byte_idx in (0..32).rev() {
            let byte = scalar_le[byte_idx];
            for bit_idx in (0..8).rev() {
                acc = acc.double();
                let candidate = acc.add(self);
                let bit = Choice::from((byte >> bit_idx) & 1);
                acc = Self::conditional_select(&acc, &candidate, bit);
            }
        }
        acc
    }

    /// Compresses this point to canonical 32-byte RFC 8032 §5.1.2 encoding.
    pub(crate) fn to_bytes(self) -> [u8; 32] {
        let recip = self.z.invert();
        let x = self.x.mul(recip);
        let y = self.y.mul(recip);
        let mut encoded = y.to_bytes();
        encoded[31] |= x.is_negative() << 7;
        encoded
    }

    /// Strictly decodes a 32-byte compressed point per RFC 8032 §5.1.3.
    ///
    /// Rejects non-canonical `y >= p`, off-curve points, and the non-canonical
    /// negative zero encoding (`x == 0 && sign == 1`).
    #[allow(clippy::many_single_char_names)]
    fn from_bytes_strict(bytes: &[u8; 32]) -> Option<Self> {
        let x_sign = bytes[31] >> 7;
        let y = FieldElement::from_bytes_strict(bytes)?;

        let y2 = y.square();
        let u = y2.sub(FieldElement::ONE);
        let v = Self::edwards_d().mul(y2).add(FieldElement::ONE);

        // Candidate x = u * v^3 * (u * v^7)^((p - 5) / 8)
        let v2 = v.square();
        let v3 = v2.mul(v);
        let v7 = v3.square().mul(v);
        let uv7 = u.mul(v7);
        let mut x = u.mul(v3).mul(uv7.pow22523());

        let vx2 = v.mul(x.square());
        if !bool::from(vx2.ct_eq(u)) {
            if bool::from(vx2.ct_eq(u.neg())) {
                x = x.mul(Self::sqrt_m1());
            } else {
                return None;
            }
        }

        // RFC 8032 §5.1.3 step 4: reject x == 0 with sign bit == 1.
        if x.is_zero() && x_sign == 1 {
            return None;
        }
        if x.is_negative() != x_sign {
            x = x.neg();
        }

        let t = x.mul(y);
        Some(Self {
            x,
            y,
            z: FieldElement::ONE,
            t,
        })
    }

    /// Returns `true` if `self` equals the identity element `(0, 1)`.
    fn is_identity(self) -> bool {
        let x_zero = self.x.ct_eq(FieldElement::ZERO);
        let y_eq_z = self.y.ct_eq(self.z);
        bool::from(x_zero & y_eq_z)
    }

    /// Returns `true` if `self` is a small-order torsion point (`8 * self == O`).
    fn is_small_order(self) -> bool {
        self.double().double().double().is_identity()
    }

    /// Constant-time projective equality check (`X1 * Z2 == X2 * Z1` and `Y1 * Z2 == Y2 * Z1`).
    fn ct_eq(self, other: Self) -> bool {
        let eq_x = self.x.mul(other.z).ct_eq(other.x.mul(self.z));
        let eq_y = self.y.mul(other.z).ct_eq(other.y.mul(self.z));
        bool::from(eq_x & eq_y)
    }
}

impl ConditionallySelectable for EdwardsPoint {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            x: FieldElement::conditional_select(&a.x, &b.x, choice),
            y: FieldElement::conditional_select(&a.y, &b.y, choice),
            z: FieldElement::conditional_select(&a.z, &b.z, choice),
            t: FieldElement::conditional_select(&a.t, &b.t, choice),
        }
    }
}

// =============================================================================
// Scalar Arithmetic mod L (Zeroizing)
// =============================================================================

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct Scalar([u64; 4]);

impl Scalar {
    /// Decodes a 32-byte little-endian integer strictly enforcing `S < L`.
    fn from_bytes_canonical(bytes: &[u8; 32]) -> Option<Self> {
        let limbs = bytes_to_u64x4(bytes);
        let (_, borrow) = sub_256(limbs, ORDER_L);
        if borrow == 0 {
            // limbs >= L -> non-canonical
            return None;
        }
        Some(Self(limbs))
    }

    /// Reduces a 64-byte (512-bit) little-endian integer modulo `L` in constant time.
    fn from_bytes_mod_order_wide(bytes: &[u8; 64]) -> Self {
        let mut rem = [0_u64; 4];
        for byte_idx in (0..64).rev() {
            let byte = bytes[byte_idx];
            for bit_idx in (0..8).rev() {
                let bit = u64::from((byte >> bit_idx) & 1);
                // Shift rem left by 1 bit and insert `bit` into LSB.
                // Invariant: rem < L < 2^253, so (rem << 1) | bit < 2^254 < 2^256 (no overflow).
                let c0 = rem[0] >> 63;
                let c1 = rem[1] >> 63;
                let c2 = rem[2] >> 63;
                rem[0] = (rem[0] << 1) | bit;
                rem[1] = (rem[1] << 1) | c0;
                rem[2] = (rem[2] << 1) | c1;
                rem[3] = (rem[3] << 1) | c2;

                let (diff, borrow) = sub_256(rem, ORDER_L);
                let do_sub = Choice::from(u8::from(borrow == 0));
                for idx in 0..4 {
                    rem[idx] = u64::conditional_select(&rem[idx], &diff[idx], do_sub);
                }
            }
        }
        Self(rem)
    }

    /// Computes `(k * a_clamped + r) mod L` where `k` and `r` are reduced scalars
    /// and `a_clamped` is an arbitrary 256-bit little-endian integer.
    #[allow(clippy::cast_possible_truncation)]
    fn mul_add_256(k: &Self, a_le: &[u8; 32], r: &Self) -> Self {
        let a_limbs = Zeroizing::new(bytes_to_u64x4(a_le));
        let mut acc = Zeroizing::new([0_u64; 8]);

        // Add r into low 4 limbs.
        acc[0] = r.0[0];
        acc[1] = r.0[1];
        acc[2] = r.0[2];
        acc[3] = r.0[3];

        // Schoolbook 256x256 -> 512-bit multiply-accumulate.
        for i in 0..4 {
            let mut carry = 0_u128;
            for j in 0..4 {
                let prod =
                    u128::from(k.0[i]) * u128::from(a_limbs[j]) + u128::from(acc[i + j]) + carry;
                acc[i + j] = prod as u64;
                carry = prod >> 64;
            }
            let mut idx = i + 4;
            while carry > 0 && idx < 8 {
                let sum = u128::from(acc[idx]) + carry;
                acc[idx] = sum as u64;
                carry = sum >> 64;
                idx += 1;
            }
        }

        let mut wide = Zeroizing::new([0_u8; 64]);
        for (i, limb) in acc.iter().enumerate() {
            wide[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
        }
        Self::from_bytes_mod_order_wide(&wide)
    }

    fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0_u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
        }
        out
    }
}

fn bytes_to_u64x4(bytes: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
        u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
    ]
}

const fn sub_256(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], u64) {
    let (d0, b0) = a[0].overflowing_sub(b[0]);
    let (t1, b1a) = a[1].overflowing_sub(b[1]);
    let (d1, b1b) = t1.overflowing_sub(b0 as u64);
    let b1 = b1a | b1b;
    let (t2, b2a) = a[2].overflowing_sub(b[2]);
    let (d2, b2b) = t2.overflowing_sub(b1 as u64);
    let b2 = b2a | b2b;
    let (t3, b3a) = a[3].overflowing_sub(b[3]);
    let (d3, b3b) = t3.overflowing_sub(b2 as u64);
    let borrow = (b3a | b3b) as u64;
    ([d0, d1, d2, d3], borrow)
}

fn expand_seed(seed: &[u8; ED25519_SEED_LEN]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut hasher = Sha512::new();
    hasher.update(seed);
    let digest = Zeroizing::new(<[u8; 64]>::from(hasher.finalize()));

    let mut scalar_bytes = Zeroizing::new([0_u8; 32]);
    scalar_bytes.copy_from_slice(&digest[..32]);
    // RFC 8032 §5.1.5 clamping.
    scalar_bytes[0] &= 0xf8;
    scalar_bytes[31] &= 0x7f;
    scalar_bytes[31] |= 0x40;

    let mut prefix = Zeroizing::new([0_u8; 32]);
    prefix.copy_from_slice(&digest[32..64]);

    (scalar_bytes, prefix)
}

// =============================================================================
// Public Ed25519 API
// =============================================================================

/// An RFC 8032 Ed25519 64-byte detached signature (`R || S`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ed25519Signature {
    bytes: [u8; ED25519_SIGNATURE_LEN],
}

impl Ed25519Signature {
    /// Wraps a raw 64-byte Ed25519 signature (`R || S`).
    pub const fn from_bytes(bytes: [u8; ED25519_SIGNATURE_LEN]) -> Self {
        Self { bytes }
    }

    /// Constructs an [`Ed25519Signature`] from a byte slice of exact length 64.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_ED25519_SIGNATURE`] if `bytes.len() != 64`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, SecurityError> {
        let arr: [u8; ED25519_SIGNATURE_LEN] = bytes.try_into().map_err(|_| {
            ForgeError::new(
                ERR_SECURITY_INVALID_ED25519_SIGNATURE,
                format!(
                    "invalid Ed25519 signature length: expected {ED25519_SIGNATURE_LEN} bytes, got {}",
                    bytes.len()
                ),
            )
        })?;
        Ok(Self::from_bytes(arr))
    }

    /// Returns the raw 64-byte signature array.
    pub const fn to_bytes(&self) -> [u8; ED25519_SIGNATURE_LEN] {
        self.bytes
    }

    /// Returns a reference to the underlying 64-byte signature array.
    pub const fn as_bytes(&self) -> &[u8; ED25519_SIGNATURE_LEN] {
        &self.bytes
    }
}

impl fmt::Debug for Ed25519Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Ed25519Signature({})",
            crate::crypto::encode_hex_lower(&self.bytes)
        )
    }
}

/// An RFC 8032 Ed25519 public verifying key, pre-validated to be a canonical,
/// non-small-order point on Edwards25519.
#[derive(Clone, Copy)]
pub struct Ed25519VerifyingKey {
    bytes: [u8; ED25519_PUBLIC_KEY_LEN],
    point: EdwardsPoint,
}

impl Ed25519VerifyingKey {
    /// Decodes and strictly validates a 32-byte Ed25519 compressed public key.
    ///
    /// Rejects non-canonical `y >= p`, off-curve points, and small-order
    /// torsion points (`8 * A == O`) to prevent signature malleability attacks.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_ED25519_KEY`] if `bytes` does not encode
    /// a valid non-small-order Edwards25519 point.
    pub fn from_bytes(bytes: [u8; ED25519_PUBLIC_KEY_LEN]) -> Result<Self, SecurityError> {
        let Some(point) = EdwardsPoint::from_bytes_strict(&bytes) else {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_ED25519_KEY,
                "invalid or non-canonical Ed25519 verifying key point",
            ));
        };
        if point.is_small_order() {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_ED25519_KEY,
                "Ed25519 verifying key is a small-order torsion point",
            ));
        }
        Ok(Self { bytes, point })
    }

    /// Decodes and strictly validates an Ed25519 verifying key from a byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_ED25519_KEY`] if the slice length is not 32
    /// or the point fails strict validation.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, SecurityError> {
        let arr: [u8; ED25519_PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| {
            ForgeError::new(
                ERR_SECURITY_INVALID_ED25519_KEY,
                format!(
                    "invalid Ed25519 verifying key length: expected {ED25519_PUBLIC_KEY_LEN} bytes, got {}",
                    bytes.len()
                ),
            )
        })?;
        Self::from_bytes(arr)
    }

    /// Returns the compressed 32-byte public key representation.
    pub const fn to_bytes(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        self.bytes
    }

    /// Returns a reference to the compressed 32-byte public key bytes.
    pub const fn as_bytes(&self) -> &[u8; ED25519_PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// Strictly verifies `signature` over `message` under this verifying key.
    ///
    /// Enforces:
    /// - Canonical `S < L` (rejecting malleable `S + L` signatures).
    /// - Canonical `R` encoding (`y < p`, valid curve point, no negative zero).
    /// - Non-small-order `R` and `A` (`8 * R != O`, `8 * A != O`).
    /// - Exact un-cofactored verification equation `[S]B == R + [k]A`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_SECURITY_INVALID_ED25519_SIGNATURE`] if any check fails.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &Ed25519Signature,
    ) -> Result<(), SecurityError> {
        let mut r_bytes = [0_u8; 32];
        let mut s_bytes = [0_u8; 32];
        r_bytes.copy_from_slice(&signature.bytes[..32]);
        s_bytes.copy_from_slice(&signature.bytes[32..]);

        // 1. Canonical S < L check.
        let Some(s_scalar) = Scalar::from_bytes_canonical(&s_bytes) else {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_ED25519_SIGNATURE,
                "Ed25519 signature scalar S is non-canonical (S >= L)",
            ));
        };

        // 2. Strict R decoding and small-order rejection.
        let Some(r_point) = EdwardsPoint::from_bytes_strict(&r_bytes) else {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_ED25519_SIGNATURE,
                "Ed25519 signature point R is invalid or non-canonical",
            ));
        };
        if r_point.is_small_order() {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_ED25519_SIGNATURE,
                "Ed25519 signature point R is a small-order torsion point",
            ));
        }

        // 3. Challenge k = SHA-512(R || A || M) mod L.
        let mut hasher = Sha512::new();
        hasher.update(r_bytes);
        hasher.update(self.bytes);
        hasher.update(message);
        let h_bytes: [u8; 64] = hasher.finalize().into();
        let k_scalar = Scalar::from_bytes_mod_order_wide(&h_bytes);

        // 4. Verify [S]B == R + [k]A directly (strict un-cofactored equation).
        let lhs = EdwardsPoint::basepoint().scalar_mul_bytes(&s_scalar.to_bytes());
        let rhs = r_point.add(self.point.scalar_mul_bytes(&k_scalar.to_bytes()));

        if !lhs.ct_eq(rhs) {
            return Err(ForgeError::new(
                ERR_SECURITY_INVALID_ED25519_SIGNATURE,
                "Ed25519 signature verification failed",
            ));
        }

        Ok(())
    }
}

impl PartialEq for Ed25519VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_bytes(&self.bytes, &other.bytes)
    }
}

impl Eq for Ed25519VerifyingKey {}

impl fmt::Debug for Ed25519VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Ed25519VerifyingKey({})",
            crate::crypto::encode_hex_lower(&self.bytes)
        )
    }
}

/// An RFC 8032 Ed25519 private signing key backed by a zeroizing 32-byte seed.
///
/// The private seed and all expanded scalar intermediates are wrapped in
/// [`Zeroizing`] and automatically scrubbed on drop. [`fmt::Debug`] always
/// redacts the private seed.
#[derive(Clone, ZeroizeOnDrop)]
pub struct Ed25519SigningKey {
    seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    #[zeroize(skip)]
    verifying_key: Ed25519VerifyingKey,
}

impl Ed25519SigningKey {
    /// Generates a fresh Ed25519 signing key from the OS CSPRNG via
    /// [`forge_foundation::fill_os_random_bytes`].
    ///
    /// # Errors
    ///
    /// Propagates OS entropy errors if the CSPRNG is unavailable.
    pub fn generate() -> Result<Self, SecurityError> {
        let mut seed = Zeroizing::new([0_u8; ED25519_SEED_LEN]);
        fill_os_random_bytes(&mut *seed)?;
        Ok(Self::from_seed(*seed))
    }

    /// Derives an [`Ed25519SigningKey`] deterministically from a 32-byte seed
    /// per RFC 8032 §5.1.5.
    pub fn from_seed(seed: [u8; ED25519_SEED_LEN]) -> Self {
        let seed_box = Zeroizing::new(seed);
        let (scalar_bytes, _prefix) = expand_seed(&seed_box);
        let public_point = EdwardsPoint::basepoint().scalar_mul_bytes(&scalar_bytes);
        let public_bytes = public_point.to_bytes();

        Self {
            seed: seed_box,
            verifying_key: Ed25519VerifyingKey {
                bytes: public_bytes,
                point: public_point,
            },
        }
    }

    /// Returns the corresponding public [`Ed25519VerifyingKey`].
    pub const fn verifying_key(&self) -> Ed25519VerifyingKey {
        self.verifying_key
    }

    /// Computes the deterministic RFC 8032 §5.1.6 Ed25519 signature over `message`.
    pub fn sign(&self, message: &[u8]) -> Ed25519Signature {
        let (a_bytes, prefix) = expand_seed(&self.seed);

        // r = SHA-512(prefix || M) mod L
        let mut r_hasher = Sha512::new();
        r_hasher.update(*prefix);
        r_hasher.update(message);
        let r_digest = Zeroizing::new(<[u8; 64]>::from(r_hasher.finalize()));
        let r_scalar = Scalar::from_bytes_mod_order_wide(&r_digest);

        // R = [r]B
        let r_point = EdwardsPoint::basepoint().scalar_mul_bytes(&r_scalar.to_bytes());
        let r_bytes = r_point.to_bytes();

        // k = SHA-512(R || A || M) mod L
        let mut k_hasher = Sha512::new();
        k_hasher.update(r_bytes);
        k_hasher.update(self.verifying_key.bytes);
        k_hasher.update(message);
        let k_digest: [u8; 64] = k_hasher.finalize().into();
        let k_scalar = Scalar::from_bytes_mod_order_wide(&k_digest);

        // S = (r + k * a) mod L
        let s_scalar = Scalar::mul_add_256(&k_scalar, &a_bytes, &r_scalar);
        let s_bytes = s_scalar.to_bytes();

        let mut sig = [0_u8; ED25519_SIGNATURE_LEN];
        sig[..32].copy_from_slice(&r_bytes);
        sig[32..].copy_from_slice(&s_bytes);
        Ed25519Signature::from_bytes(sig)
    }
}

impl fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519SigningKey")
            .field("seed", &REDACTED_PLACEHOLDER)
            .field("verifying_key", &self.verifying_key)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{decode_hex, encode_hex_lower};

    fn decode_array<const N: usize>(hex: &str) -> Result<[u8; N], SecurityError> {
        let bytes = decode_hex(hex)?;
        bytes
            .try_into()
            .map_err(|_| ForgeError::new(ERR_SECURITY_INVALID_ED25519_KEY, "unexpected hex length"))
    }

    #[test]
    fn curve_constants_satisfy_ed25519_algebraic_invariants() {
        // Check SQRT_M1^2 == -1 mod p.
        let i = EdwardsPoint::sqrt_m1();
        assert!(bool::from(i.square().ct_eq(FieldElement::ONE.neg())));

        // Check d * 121666 == -121665 mod p.
        let d = EdwardsPoint::edwards_d();
        let c121666 = FieldElement([121_666, 0, 0, 0, 0]);
        let c121665 = FieldElement([121_665, 0, 0, 0, 0]);
        assert!(bool::from(d.mul(c121666).ct_eq(c121665.neg())));

        // Check basepoint lies on curve: -x^2 + y^2 == 1 + d * x^2 * y^2, and 5 * y == 4.
        let b = EdwardsPoint::basepoint();
        let x2 = b.x.square();
        let y2 = b.y.square();
        let lhs = y2.sub(x2);
        let rhs = FieldElement::ONE.add(d.mul(x2).mul(y2));
        assert!(bool::from(lhs.ct_eq(rhs)));
        let five = FieldElement([5, 0, 0, 0, 0]);
        let four = FieldElement([4, 0, 0, 0, 0]);
        assert!(bool::from(b.y.mul(five).ct_eq(four)));

        // Check L * B == Identity.
        let l_bytes = Scalar(ORDER_L).to_bytes();
        assert!(b.scalar_mul_bytes(&l_bytes).is_identity());
    }

    #[test]
    fn rfc_8032_section_7_1_test_vectors_1_2_3_and_4() -> Result<(), SecurityError> {
        // Official RFC 8032 Section 7.1 public test vectors.
        let vectors: &[(&str, &str, &str, &str, &str)] = &[
            (
                "TEST 1 (empty message)",
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "TEST 2 (1-byte message 0x72)",
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "TEST 3 (2-byte message 0xaf82)",
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
            (
                "TEST 4 / SHA(abc) (64-byte SHA-512('abc') message)",
                "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
                "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
            ),
        ];

        for &(name, sk_hex, pk_hex, msg_hex, sig_hex) in vectors {
            let seed = decode_array::<32>(sk_hex)?;
            let expected_pk = decode_array::<32>(pk_hex)?;
            let message = decode_hex(msg_hex)?;
            let expected_sig = decode_array::<64>(sig_hex)?;

            let signing_key = Ed25519SigningKey::from_seed(seed);
            let verifying_key = signing_key.verifying_key();
            assert_eq!(
                verifying_key.to_bytes(),
                expected_pk,
                "{name}: public key mismatch"
            );

            let sig = signing_key.sign(&message);
            assert_eq!(
                encode_hex_lower(sig.as_bytes()),
                sig_hex,
                "{name}: signature mismatch"
            );
            assert_eq!(sig.to_bytes(), expected_sig);

            let parsed_vk = Ed25519VerifyingKey::from_bytes(expected_pk)?;
            parsed_vk.verify(&message, &sig)?;
        }

        Ok(())
    }

    #[test]
    fn rejects_non_canonical_s_small_order_points_and_redacts_debug() -> Result<(), SecurityError> {
        let sk = Ed25519SigningKey::generate()?;
        let vk = sk.verifying_key();

        let dbg = format!("{sk:?}");
        assert!(dbg.contains(REDACTED_PLACEHOLDER));

        // Reject identity and known small-order torsion points as verifying keys.
        let small_order_points: &[[u8; 32]] = &[
            // Identity (0, 1)
            [
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ],
            // Order-2 point (0, -1) = (0, p - 1)
            [
                0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
            // Non-canonical y == p (2^255 - 19)
            [
                0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
        ];
        for bad_pk in small_order_points {
            assert!(Ed25519VerifyingKey::from_bytes(*bad_pk).is_err());
        }

        // Reject non-canonical S == L and S + L malleability.
        let msg = b"canonical-check";
        let sig = sk.sign(msg);
        vk.verify(msg, &sig)?;

        let mut malleable = sig.to_bytes();
        // Add L to S (S < L < 2^253, so S + L fits in 32 bytes).
        let s_limbs = bytes_to_u64x4(&malleable[32..64].try_into().unwrap_or([0_u8; 32]));
        let mut carry = 0_u128;
        let mut sum_limbs = [0_u64; 4];
        for i in 0..4 {
            let sum = u128::from(s_limbs[i]) + u128::from(ORDER_L[i]) + carry;
            sum_limbs[i] = u64::try_from(sum & u128::from(u64::MAX)).unwrap_or(0);
            carry = sum >> 64;
        }
        for (i, limb) in sum_limbs.iter().enumerate() {
            malleable[32 + i * 8..32 + (i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
        }
        assert!(
            vk.verify(msg, &Ed25519Signature::from_bytes(malleable))
                .is_err()
        );
        Ok(())
    }
}
