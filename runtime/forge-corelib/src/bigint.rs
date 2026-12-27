//! Pure-safe arbitrary-precision signed `System.Numerics.BigInteger` implementation and
//! BCL intrinsic dispatch (`#![forbid(unsafe_code)]`).

use core::cmp::Ordering;

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcRef, SpanBacking};
use forge_metadata::{ElementType, MethodSig};

use crate::encoding::{alloc_byte_array, read_byte_array};
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Pure-safe arbitrary-precision signed integer matching `.NET 10` `System.Numerics.BigInteger`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeBigInt {
    /// Sign flag: `-1` (negative), `0` (zero), or `+1` (positive).
    pub sign: i8,
    /// Little-endian base-`2^32` unsigned magnitude limbs (`limbs.is_empty()` iff `sign == 0`,
    /// and the most significant limb is always non-zero).
    pub limbs: Vec<u32>,
}

impl ForgeBigInt {
    /// `BigInteger.Zero` (`0`).
    pub const fn zero() -> Self {
        Self {
            sign: 0,
            limbs: Vec::new(),
        }
    }

    /// `BigInteger.One` (`1`).
    pub fn one() -> Self {
        Self {
            sign: 1,
            limbs: vec![1],
        }
    }

    /// `BigInteger.MinusOne` (`-1`).
    pub fn minus_one() -> Self {
        Self {
            sign: -1,
            limbs: vec![1],
        }
    }

    /// Constructs a normalized [`ForgeBigInt`] from raw `(sign, limbs)`.
    pub fn from_parts(sign: i8, limbs: Vec<u32>) -> Self {
        let mut out = Self { sign, limbs };
        out.normalize();
        out
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
        if self.limbs.is_empty() {
            self.sign = 0;
        } else if self.sign == 0 {
            self.sign = 1;
        } else {
            self.sign = if self.sign < 0 { -1 } else { 1 };
        }
    }

    /// Returns `true` if this value is zero.
    pub const fn is_zero(&self) -> bool {
        self.sign == 0
    }

    /// Returns `true` if this value is `1`.
    pub fn is_one(&self) -> bool {
        self.sign == 1 && self.limbs.as_slice() == [1]
    }

    /// Returns `true` if this value is even.
    pub fn is_even(&self) -> bool {
        self.limbs.first().copied().unwrap_or(0) & 1 == 0
    }

    /// Returns `true` if this value is a positive power of two.
    pub fn is_power_of_two(&self) -> bool {
        if self.sign <= 0 {
            return false;
        }
        let mut ones = 0u32;
        for &w in &self.limbs {
            ones += w.count_ones();
            if ones > 1 {
                return false;
            }
        }
        ones == 1
    }

    /// Constructs from signed 32-bit integer.
    pub fn from_i32(v: i32) -> Self {
        match v.cmp(&0) {
            Ordering::Equal => Self::zero(),
            Ordering::Less => Self {
                sign: -1,
                limbs: vec![v.unsigned_abs()],
            },
            Ordering::Greater => Self {
                sign: 1,
                limbs: vec![v.cast_unsigned()],
            },
        }
    }

    /// Constructs from unsigned 32-bit integer.
    pub fn from_u32(v: u32) -> Self {
        if v == 0 {
            Self::zero()
        } else {
            Self {
                sign: 1,
                limbs: vec![v],
            }
        }
    }

    /// Constructs from signed 64-bit integer.
    pub fn from_i64(v: i64) -> Self {
        if v == 0 {
            return Self::zero();
        }
        let sign = if v < 0 { -1 } else { 1 };
        let mag = v.unsigned_abs();
        Self::from_sign_u64(sign, mag)
    }

    /// Constructs from unsigned 64-bit integer.
    pub fn from_u64(v: u64) -> Self {
        if v == 0 {
            Self::zero()
        } else {
            Self::from_sign_u64(1, v)
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn from_sign_u64(sign: i8, mag: u64) -> Self {
        let lo = mag as u32;
        let hi = (mag >> 32) as u32;
        let limbs = if hi == 0 { vec![lo] } else { vec![lo, hi] };
        Self::from_parts(sign, limbs)
    }

    /// Constructs from a two's-complement little-endian signed byte slice matching
    /// `.NET` `new BigInteger(byte[])`.
    pub fn from_signed_bytes_le(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            return Self::zero();
        }
        let negative = (bytes[bytes.len() - 1] & 0x80) != 0;
        let mag_bytes: Vec<u8> = if negative {
            let mut out = Vec::with_capacity(bytes.len() + 1);
            let mut carry: u16 = 1;
            for &b in bytes {
                let sum = u16::from(!b) + carry;
                #[allow(clippy::cast_possible_truncation)]
                out.push(sum as u8);
                carry = sum >> 8;
            }
            if carry != 0 {
                #[allow(clippy::cast_possible_truncation)]
                out.push(carry as u8);
            }
            out
        } else {
            bytes.to_vec()
        };
        let limbs = bytes_le_to_limbs(&mag_bytes);
        Self::from_parts(if negative { -1 } else { 1 }, limbs)
    }

    /// Constructs from bytes with explicit unsigned/endianness flags matching
    /// `.NET` `new BigInteger(ReadOnlySpan<byte>, bool isUnsigned, bool isBigEndian)`.
    pub fn from_bytes_ex(bytes: &[u8], is_unsigned: bool, is_big_endian: bool) -> Self {
        if bytes.is_empty() {
            return Self::zero();
        }
        let ordered: Vec<u8> = if is_big_endian {
            bytes.iter().copied().rev().collect()
        } else {
            bytes.to_vec()
        };
        if is_unsigned {
            Self::from_parts(1, bytes_le_to_limbs(&ordered))
        } else {
            Self::from_signed_bytes_le(&ordered)
        }
    }

    /// Encodes this value into minimal two's-complement little-endian bytes matching
    /// `.NET` `BigInteger.ToByteArray()`.
    pub fn to_signed_bytes_le(&self) -> Vec<u8> {
        if self.sign == 0 {
            return vec![0u8];
        }
        let mut mag = limbs_to_bytes_le(&self.limbs);
        while mag.last() == Some(&0) {
            mag.pop();
        }
        if self.sign > 0 {
            if mag.is_empty() {
                return vec![0u8];
            }
            if (mag[mag.len() - 1] & 0x80) != 0 {
                mag.push(0x00);
            }
            mag
        } else {
            let mut out = Vec::with_capacity(mag.len() + 1);
            let mut carry: u16 = 1;
            for &b in &mag {
                let sum = u16::from(!b) + carry;
                #[allow(clippy::cast_possible_truncation)]
                out.push(sum as u8);
                carry = sum >> 8;
            }
            while out.len() > 1 && out[out.len() - 1] == 0xFF && (out[out.len() - 2] & 0x80) != 0 {
                out.pop();
            }
            if (out[out.len() - 1] & 0x80) == 0 {
                out.push(0xFF);
            }
            out
        }
    }

    /// Encodes this value into bytes with explicit unsigned/endianness flags matching
    /// `.NET` `BigInteger.ToByteArray(bool isUnsigned, bool isBigEndian)`.
    ///
    /// # Errors
    ///
    /// Returns [`BuiltInExceptionKind::OverflowException`] if `is_unsigned` is `true` and
    /// `self` is negative.
    pub fn to_bytes_ex(
        &self,
        is_unsigned: bool,
        is_big_endian: bool,
    ) -> core::result::Result<Vec<u8>, BuiltInExceptionKind> {
        let mut out = if is_unsigned {
            if self.sign < 0 {
                return Err(BuiltInExceptionKind::OverflowException);
            }
            if self.sign == 0 {
                vec![0u8]
            } else {
                let mut mag = limbs_to_bytes_le(&self.limbs);
                while mag.len() > 1 && mag.last() == Some(&0) {
                    mag.pop();
                }
                mag
            }
        } else {
            self.to_signed_bytes_le()
        };
        if is_big_endian {
            out.reverse();
        }
        Ok(out)
    }

    /// Parses a base-10 signed integer string matching `.NET` `BigInteger.Parse(string)`.
    ///
    /// # Errors
    ///
    /// Returns [`BuiltInExceptionKind::FormatException`] on invalid input.
    pub fn parse(input: &str) -> core::result::Result<Self, BuiltInExceptionKind> {
        let s = input.trim();
        if s.is_empty() {
            return Err(BuiltInExceptionKind::FormatException);
        }
        let bytes = s.as_bytes();
        let (negative, digits) = if bytes[0] == b'-' {
            (true, &bytes[1..])
        } else if bytes[0] == b'+' {
            (false, &bytes[1..])
        } else {
            (false, bytes)
        };
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return Err(BuiltInExceptionKind::FormatException);
        }

        let mut limbs: Vec<u32> = Vec::new();
        let mut idx = 0usize;
        while idx < digits.len() {
            let chunk_len = (digits.len() - idx).min(9);
            let mut chunk_val: u32 = 0;
            let mut chunk_mul: u32 = 1;
            for &b in &digits[idx..idx + chunk_len] {
                chunk_val = chunk_val * 10 + u32::from(b - b'0');
                chunk_mul *= 10;
            }
            mag_mul_u32_add_u32(&mut limbs, chunk_mul, chunk_val);
            idx += chunk_len;
        }
        Ok(Self::from_parts(if negative { -1 } else { 1 }, limbs))
    }

    /// Formats this value as an exact base-10 signed decimal string.
    pub fn to_decimal_string(&self) -> String {
        if self.sign == 0 {
            return String::from("0");
        }
        let mut tmp = self.limbs.clone();
        let mut chunks: Vec<u32> = Vec::new();
        while !tmp.is_empty() {
            let rem = mag_div_rem_u32(&mut tmp, 1_000_000_000);
            chunks.push(rem);
        }
        let mut out = String::with_capacity(chunks.len() * 9 + 1);
        if self.sign < 0 {
            out.push('-');
        }
        if let Some(&top) = chunks.last() {
            out.push_str(&top.to_string());
        }
        for &c in chunks.iter().rev().skip(1) {
            use core::fmt::Write as _;
            let _ = write!(&mut out, "{c:09}");
        }
        out
    }

    /// Formats this value using standard `.NET` format specifiers (`G`, `D`, `R`, `X`, `x`).
    pub fn format_with_spec(&self, spec: &str) -> String {
        let trimmed = spec.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("G")
            || trimmed.eq_ignore_ascii_case("R")
            || trimmed.eq_ignore_ascii_case("D")
        {
            return self.to_decimal_string();
        }
        let mut chars = trimmed.chars();
        let Some(kind) = chars.next() else {
            return self.to_decimal_string();
        };
        let prec: usize = chars.as_str().parse().unwrap_or(0);
        match kind {
            'X' | 'x' => {
                let bytes = self.to_signed_bytes_le();
                let upper = kind == 'X';
                let mut hex = String::with_capacity(bytes.len() * 2);
                for &b in bytes.iter().rev() {
                    use core::fmt::Write as _;
                    if upper {
                        let _ = write!(&mut hex, "{b:02X}");
                    } else {
                        let _ = write!(&mut hex, "{b:02x}");
                    }
                }
                // Strip redundant leading '0' nibbles for non-negative (keeping at least one)
                // or leading 'F' nibbles for negative matching `.NET` `BigInteger.ToString("X")`.
                let mut s = if self.sign >= 0 {
                    let trimmed_z = hex.trim_start_matches('0');
                    if trimmed_z.is_empty() {
                        String::from("0")
                    } else if matches!(
                        trimmed_z.as_bytes()[0],
                        b'8'..=b'9' | b'A'..=b'F' | b'a'..=b'f'
                    ) {
                        format!("0{trimmed_z}")
                    } else {
                        trimmed_z.to_owned()
                    }
                } else {
                    hex
                };
                if prec > s.len() {
                    let pad_ch = if self.sign < 0 {
                        if upper { 'F' } else { 'f' }
                    } else {
                        '0'
                    };
                    let pad: String = core::iter::repeat_n(pad_ch, prec - s.len()).collect();
                    s.insert_str(0, &pad);
                }
                s
            }
            'D' | 'd' => {
                let abs_str = self.abs().to_decimal_string();
                let padded = if prec > abs_str.len() {
                    let pad: String = core::iter::repeat_n('0', prec - abs_str.len()).collect();
                    format!("{pad}{abs_str}")
                } else {
                    abs_str
                };
                if self.sign < 0 {
                    format!("-{padded}")
                } else {
                    padded
                }
            }
            _ => self.to_decimal_string(),
        }
    }

    /// Negates this integer (`-x`).
    #[must_use]
    pub fn negate(&self) -> Self {
        Self {
            sign: -self.sign,
            limbs: self.limbs.clone(),
        }
    }

    /// Returns the absolute value (`|x|`).
    #[must_use]
    pub fn abs(&self) -> Self {
        Self {
            sign: i8::from(self.sign != 0),
            limbs: self.limbs.clone(),
        }
    }

    /// Exact comparison matching `BigInteger.Compare`.
    pub fn cmp_exact(&self, other: &Self) -> Ordering {
        match self.sign.cmp(&other.sign) {
            Ordering::Equal => {}
            ord => return ord,
        }
        if self.sign == 0 {
            return Ordering::Equal;
        }
        let mag = mag_cmp(&self.limbs, &other.limbs);
        if self.sign < 0 { mag.reverse() } else { mag }
    }

    /// Exact addition (`self + other`).
    #[must_use]
    pub fn add(&self, other: &Self) -> Self {
        if self.sign == 0 {
            return other.clone();
        }
        if other.sign == 0 {
            return self.clone();
        }
        if self.sign == other.sign {
            Self::from_parts(self.sign, mag_add(&self.limbs, &other.limbs))
        } else {
            match mag_cmp(&self.limbs, &other.limbs) {
                Ordering::Equal => Self::zero(),
                Ordering::Greater => {
                    Self::from_parts(self.sign, mag_sub(&self.limbs, &other.limbs))
                }
                Ordering::Less => Self::from_parts(other.sign, mag_sub(&other.limbs, &self.limbs)),
            }
        }
    }

    /// Exact subtraction (`self - other`).
    #[must_use]
    pub fn sub(&self, other: &Self) -> Self {
        self.add(&other.negate())
    }

    /// Exact multiplication (`self * other`).
    #[must_use]
    pub fn mul(&self, other: &Self) -> Self {
        if self.sign == 0 || other.sign == 0 {
            return Self::zero();
        }
        let sign = self.sign * other.sign;
        Self::from_parts(sign, mag_mul(&self.limbs, &other.limbs))
    }

    /// Exact truncated division and remainder matching `.NET` `BigInteger.DivRem`.
    ///
    /// # Errors
    ///
    /// Returns [`BuiltInExceptionKind::DivideByZeroException`] when `divisor == 0`.
    pub fn div_rem(
        &self,
        divisor: &Self,
    ) -> core::result::Result<(Self, Self), BuiltInExceptionKind> {
        if divisor.sign == 0 {
            return Err(BuiltInExceptionKind::DivideByZeroException);
        }
        if self.sign == 0 {
            return Ok((Self::zero(), Self::zero()));
        }
        let (q_limbs, r_limbs) = mag_div_rem(&self.limbs, &divisor.limbs);
        let q_sign = self.sign * divisor.sign;
        let r_sign = self.sign;
        Ok((
            Self::from_parts(q_sign, q_limbs),
            Self::from_parts(r_sign, r_limbs),
        ))
    }

    /// Exact truncated division (`self / divisor`).
    ///
    /// # Errors
    ///
    /// Returns [`BuiltInExceptionKind::DivideByZeroException`] when `divisor == 0`.
    pub fn div(&self, divisor: &Self) -> core::result::Result<Self, BuiltInExceptionKind> {
        self.div_rem(divisor).map(|(q, _)| q)
    }

    /// Exact truncated remainder (`self % divisor`).
    ///
    /// # Errors
    ///
    /// Returns [`BuiltInExceptionKind::DivideByZeroException`] when `divisor == 0`.
    pub fn rem(&self, divisor: &Self) -> core::result::Result<Self, BuiltInExceptionKind> {
        self.div_rem(divisor).map(|(_, r)| r)
    }

    /// Raises `self` to non-negative `exponent` (`BigInteger.Pow`).
    ///
    /// # Errors
    ///
    /// Returns [`BuiltInExceptionKind::ArgumentOutOfRangeException`] if `exponent < 0`.
    pub fn pow(&self, exponent: i32) -> core::result::Result<Self, BuiltInExceptionKind> {
        let Ok(mut exp) = u32::try_from(exponent) else {
            return Err(BuiltInExceptionKind::ArgumentOutOfRangeException);
        };
        if exp == 0 {
            return Ok(Self::one());
        }
        if exp == 1 {
            return Ok(self.clone());
        }
        if self.sign == 0 {
            return Ok(Self::zero());
        }
        let mut result = Self::one();
        let mut base = self.clone();
        while exp > 0 {
            if (exp & 1) == 1 {
                result = result.mul(&base);
            }
            exp >>= 1;
            if exp > 0 {
                base = base.mul(&base);
            }
        }
        Ok(result)
    }

    /// Fast binary modular exponentiation (`BigInteger.ModPow(value, exponent, modulus)`).
    ///
    /// # Errors
    ///
    /// Returns [`BuiltInExceptionKind::ArgumentOutOfRangeException`] if `exponent < 0`, or
    /// [`BuiltInExceptionKind::DivideByZeroException`] if `modulus == 0`.
    pub fn mod_pow(
        &self,
        exponent: &Self,
        modulus: &Self,
    ) -> core::result::Result<Self, BuiltInExceptionKind> {
        if exponent.sign < 0 {
            return Err(BuiltInExceptionKind::ArgumentOutOfRangeException);
        }
        if modulus.sign == 0 {
            return Err(BuiltInExceptionKind::DivideByZeroException);
        }
        // In .NET, ModPow(x, e, ±1) is always 0 (including when e == 0).
        if modulus.limbs.as_slice() == [1] {
            return Ok(Self::zero());
        }
        if exponent.sign == 0 {
            return Ok(Self::one());
        }
        let mut base = self.rem(modulus)?;
        let mut acc = Self::one();
        let total_bits = exponent.bit_length();
        for bit_idx in 0..total_bits {
            if exponent.get_mag_bit(bit_idx) {
                acc = acc.mul(&base).rem(modulus)?;
            }
            if bit_idx + 1 < total_bits {
                base = base.mul(&base).rem(modulus)?;
            }
        }
        Ok(acc)
    }

    /// Computes non-negative greatest common divisor (`BigInteger.GreatestCommonDivisor`).
    #[must_use]
    pub fn gcd(&self, other: &Self) -> Self {
        let mut a = self.abs();
        let mut b = other.abs();
        while !b.is_zero() {
            let Ok((_, r)) = a.div_rem(&b) else {
                break;
            };
            a = b;
            b = r;
        }
        a
    }

    /// Ones' complement (`~x == -(x + 1)`).
    #[must_use]
    pub fn bitwise_not(&self) -> Self {
        self.add(&Self::one()).negate()
    }

    /// Two's-complement bitwise AND (`self & other`).
    #[must_use]
    pub fn bitand(&self, other: &Self) -> Self {
        let (a_tc, b_tc) = to_aligned_twos_complement(self, other);
        let res: Vec<u32> = a_tc.iter().zip(b_tc.iter()).map(|(&a, &b)| a & b).collect();
        from_twos_complement_limbs(&res)
    }

    /// Two's-complement bitwise OR (`self | other`).
    #[must_use]
    pub fn bitor(&self, other: &Self) -> Self {
        let (a_tc, b_tc) = to_aligned_twos_complement(self, other);
        let res: Vec<u32> = a_tc.iter().zip(b_tc.iter()).map(|(&a, &b)| a | b).collect();
        from_twos_complement_limbs(&res)
    }

    /// Two's-complement bitwise XOR (`self ^ other`).
    #[must_use]
    pub fn bitxor(&self, other: &Self) -> Self {
        let (a_tc, b_tc) = to_aligned_twos_complement(self, other);
        let res: Vec<u32> = a_tc.iter().zip(b_tc.iter()).map(|(&a, &b)| a ^ b).collect();
        from_twos_complement_limbs(&res)
    }

    /// Arithmetic left shift (`self << shift`, negative `shift` shifts right).
    #[must_use]
    pub fn shl(&self, shift: i32) -> Self {
        if self.sign == 0 || shift == 0 {
            return self.clone();
        }
        if shift < 0 {
            let amount = shift.unsigned_abs();
            return self.shr_unsigned(amount);
        }
        self.shl_unsigned(shift.cast_unsigned())
    }

    /// Arithmetic right shift (`self >> shift`, negative `shift` shifts left).
    #[must_use]
    pub fn shr(&self, shift: i32) -> Self {
        if self.sign == 0 || shift == 0 {
            return self.clone();
        }
        if shift < 0 {
            let amount = shift.unsigned_abs();
            return self.shl_unsigned(amount);
        }
        self.shr_unsigned(shift.cast_unsigned())
    }

    fn shl_unsigned(&self, bits: u32) -> Self {
        let word_shift = (bits / 32) as usize;
        let bit_shift = bits % 32;
        let mut out = vec![0u32; word_shift + self.limbs.len() + usize::from(bit_shift > 0)];
        if bit_shift == 0 {
            out[word_shift..word_shift + self.limbs.len()].copy_from_slice(&self.limbs);
        } else {
            let mut carry: u32 = 0;
            for (i, &w) in self.limbs.iter().enumerate() {
                out[word_shift + i] = (w << bit_shift) | carry;
                carry = w >> (32 - bit_shift);
            }
            if carry != 0 {
                out[word_shift + self.limbs.len()] = carry;
            }
        }
        Self::from_parts(self.sign, out)
    }

    fn shr_unsigned(&self, bits: u32) -> Self {
        let word_shift = (bits / 32) as usize;
        let bit_shift = bits % 32;
        if word_shift >= self.limbs.len() {
            return if self.sign < 0 {
                Self::minus_one()
            } else {
                Self::zero()
            };
        }

        // Check whether any shifted-out bit is non-zero (for negative floor rounding).
        let mut discarded_nonzero = self.limbs[..word_shift].iter().any(|&w| w != 0);
        if bit_shift > 0 && (self.limbs[word_shift] & ((1u32 << bit_shift) - 1)) != 0 {
            discarded_nonzero = true;
        }

        let rem_len = self.limbs.len() - word_shift;
        let mut out = vec![0u32; rem_len];
        if bit_shift == 0 {
            out.copy_from_slice(&self.limbs[word_shift..]);
        } else {
            for i in 0..rem_len {
                let lo = self.limbs[word_shift + i] >> bit_shift;
                let hi = if word_shift + i + 1 < self.limbs.len() {
                    self.limbs[word_shift + i + 1] << (32 - bit_shift)
                } else {
                    0
                };
                out[i] = lo | hi;
            }
        }
        if self.sign < 0 && discarded_nonzero {
            let one = [1u32];
            out = mag_add(&out, &one);
        }
        Self::from_parts(self.sign, out)
    }

    /// Converts to `i32` if in range.
    pub fn to_i32(&self) -> Option<i32> {
        let v = self.to_i64()?;
        i32::try_from(v).ok()
    }

    /// Converts to `u32` if in range.
    pub fn to_u32(&self) -> Option<u32> {
        if self.sign < 0 {
            return None;
        }
        match self.limbs.as_slice() {
            [] => Some(0),
            [lo] => Some(*lo),
            _ => None,
        }
    }

    /// Converts to `i64` if in range.
    pub fn to_i64(&self) -> Option<i64> {
        if self.sign == 0 {
            return Some(0);
        }
        if self.limbs.len() > 2 {
            return None;
        }
        let mag =
            u64::from(self.limbs[0]) | (u64::from(self.limbs.get(1).copied().unwrap_or(0)) << 32);
        if self.sign < 0 {
            if mag == i64::MIN.unsigned_abs() {
                Some(i64::MIN)
            } else if mag <= i64::MAX.cast_unsigned() {
                Some(-(mag.cast_signed()))
            } else {
                None
            }
        } else {
            i64::try_from(mag).ok()
        }
    }

    /// Converts to `u64` if in range.
    pub fn to_u64(&self) -> Option<u64> {
        if self.sign < 0 || self.limbs.len() > 2 {
            return None;
        }
        let lo = u64::from(self.limbs.first().copied().unwrap_or(0));
        let hi = u64::from(self.limbs.get(1).copied().unwrap_or(0));
        Some(lo | (hi << 32))
    }

    /// Converts to IEEE-754 `f64` (saturating to `±Infinity` on overflow).
    #[allow(clippy::cast_precision_loss)]
    pub fn to_f64(&self) -> f64 {
        if self.sign == 0 {
            return 0.0;
        }
        let mut acc = 0.0_f64;
        for &w in self.limbs.iter().rev() {
            acc = acc * 4_294_967_296.0_f64 + f64::from(w);
        }
        if self.sign < 0 { -acc } else { acc }
    }

    /// Computes a deterministic hash code consistent with `cmp_exact`.
    pub fn hash_code(&self) -> i32 {
        let mut h: u32 = self.sign.cast_unsigned().into();
        for &w in &self.limbs {
            h = h.wrapping_mul(31).wrapping_add(w);
        }
        h.cast_signed()
    }

    fn bit_length(&self) -> usize {
        let Some(&top) = self.limbs.last() else {
            return 0;
        };
        (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
    }

    fn get_mag_bit(&self, bit_idx: usize) -> bool {
        let word = bit_idx / 32;
        let bit = bit_idx % 32;
        self.limbs.get(word).is_some_and(|&w| ((w >> bit) & 1) != 0)
    }
}

// ============================================================================
// Pure-Safe Arbitrary-Precision Limb Arithmetic Helpers
// ============================================================================

fn bytes_le_to_limbs(bytes: &[u8]) -> Vec<u32> {
    let mut limbs = Vec::with_capacity(bytes.len().div_ceil(4));
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = u32::from(bytes[i]);
        let b1 = u32::from(bytes.get(i + 1).copied().unwrap_or(0));
        let b2 = u32::from(bytes.get(i + 2).copied().unwrap_or(0));
        let b3 = u32::from(bytes.get(i + 3).copied().unwrap_or(0));
        limbs.push(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24));
        i += 4;
    }
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
    limbs
}

fn limbs_to_bytes_le(limbs: &[u32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(limbs.len() * 4);
    for &w in limbs {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    bytes
}

fn to_twos_complement_limbs(val: &ForgeBigInt, target_len: usize) -> Vec<u32> {
    if val.sign >= 0 {
        let mut out = vec![0u32; target_len];
        let copy_len = val.limbs.len().min(target_len);
        out[..copy_len].copy_from_slice(&val.limbs[..copy_len]);
        out
    } else {
        let mut out = vec![0u32; target_len];
        let mut carry: u64 = 1;
        for (i, slot) in out.iter_mut().enumerate() {
            let w = val.limbs.get(i).copied().unwrap_or(0);
            let sum = u64::from(!w) + carry;
            #[allow(clippy::cast_possible_truncation)]
            {
                *slot = sum as u32;
            }
            carry = sum >> 32;
        }
        out
    }
}

fn to_aligned_twos_complement(a: &ForgeBigInt, b: &ForgeBigInt) -> (Vec<u32>, Vec<u32>) {
    // Include one extra sign-extension limb so the MSB bit of the last limb unambiguously
    // identifies the sign of both operands and the bitwise result.
    let len = a.limbs.len().max(b.limbs.len()) + 1;
    (
        to_twos_complement_limbs(a, len),
        to_twos_complement_limbs(b, len),
    )
}

fn from_twos_complement_limbs(tc: &[u32]) -> ForgeBigInt {
    let Some(&last) = tc.last() else {
        return ForgeBigInt::zero();
    };
    let negative = (last & 0x8000_0000) != 0;
    if !negative {
        return ForgeBigInt::from_parts(1, tc.to_vec());
    }
    let mut mag = Vec::with_capacity(tc.len() + 1);
    let mut carry: u64 = 1;
    for &w in tc {
        let sum = u64::from(!w) + carry;
        #[allow(clippy::cast_possible_truncation)]
        mag.push(sum as u32);
        carry = sum >> 32;
    }
    if carry != 0 {
        #[allow(clippy::cast_possible_truncation)]
        mag.push(carry as u32);
    }
    ForgeBigInt::from_parts(-1, mag)
}

fn mag_cmp(a: &[u32], b: &[u32]) -> Ordering {
    match a.len().cmp(&b.len()) {
        Ordering::Equal => {}
        ord => return ord,
    }
    for (&x, &y) in a.iter().rev().zip(b.iter().rev()) {
        match x.cmp(&y) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }
    Ordering::Equal
}

fn mag_add(a: &[u32], b: &[u32]) -> Vec<u32> {
    let len = a.len().max(b.len());
    let mut out = Vec::with_capacity(len + 1);
    let mut carry: u64 = 0;
    for i in 0..len {
        let av = u64::from(a.get(i).copied().unwrap_or(0));
        let bv = u64::from(b.get(i).copied().unwrap_or(0));
        let sum = av + bv + carry;
        #[allow(clippy::cast_possible_truncation)]
        out.push(sum as u32);
        carry = sum >> 32;
    }
    if carry != 0 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(carry as u32);
    }
    out
}

/// Computes `a - b` assuming `a >= b`.
fn mag_sub(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len());
    let mut borrow: u64 = 0;
    for (i, &limb) in a.iter().enumerate() {
        let av = u64::from(limb);
        let bv = u64::from(b.get(i).copied().unwrap_or(0)) + borrow;
        if av >= bv {
            #[allow(clippy::cast_possible_truncation)]
            out.push((av - bv) as u32);
            borrow = 0;
        } else {
            #[allow(clippy::cast_possible_truncation)]
            out.push(((1u64 << 32) + av - bv) as u32);
            borrow = 1;
        }
    }
    while out.last() == Some(&0) {
        out.pop();
    }
    out
}

fn mag_mul(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut out = vec![0u32; a.len() + b.len()];
    for (i, &av) in a.iter().enumerate() {
        let av64 = u64::from(av);
        let mut carry: u64 = 0;
        for (j, &bv) in b.iter().enumerate() {
            let prod = av64 * u64::from(bv) + u64::from(out[i + j]) + carry;
            #[allow(clippy::cast_possible_truncation)]
            {
                out[i + j] = prod as u32;
            }
            carry = prod >> 32;
        }
        #[allow(clippy::cast_possible_truncation)]
        {
            out[i + b.len()] = carry as u32;
        }
    }
    while out.last() == Some(&0) {
        out.pop();
    }
    out
}

fn mag_mul_u32_add_u32(limbs: &mut Vec<u32>, mul: u32, add: u32) {
    let mul64 = u64::from(mul);
    let mut carry = u64::from(add);
    for w in limbs.iter_mut() {
        let prod = u64::from(*w) * mul64 + carry;
        #[allow(clippy::cast_possible_truncation)]
        {
            *w = prod as u32;
        }
        carry = prod >> 32;
    }
    if carry != 0 {
        #[allow(clippy::cast_possible_truncation)]
        limbs.push(carry as u32);
    }
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
}

fn mag_div_rem_u32(limbs: &mut Vec<u32>, divisor: u32) -> u32 {
    let d64 = u64::from(divisor);
    let mut rem: u64 = 0;
    for w in limbs.iter_mut().rev() {
        let cur = (rem << 32) | u64::from(*w);
        #[allow(clippy::cast_possible_truncation)]
        {
            *w = (cur / d64) as u32;
        }
        rem = cur % d64;
    }
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
    #[allow(clippy::cast_possible_truncation)]
    {
        rem as u32
    }
}

/// Knuth Algorithm D unsigned multi-limb division (`u / v`, `u % v`) in base `2^32`.
#[allow(clippy::too_many_lines, clippy::many_single_char_names)]
fn mag_div_rem(u: &[u32], v: &[u32]) -> (Vec<u32>, Vec<u32>) {
    match mag_cmp(u, v) {
        Ordering::Less => return (Vec::new(), u.to_vec()),
        Ordering::Equal => return (vec![1], Vec::new()),
        Ordering::Greater => {}
    }
    if v.len() == 1 {
        let mut q = u.to_vec();
        let rem = mag_div_rem_u32(&mut q, v[0]);
        let r = if rem == 0 { Vec::new() } else { vec![rem] };
        return (q, r);
    }

    let n = v.len();
    let m = u.len() - n;
    let shift = v[n - 1].leading_zeros();

    // Normalize divisor `vn` so bit 31 of `vn[n - 1]` is 1.
    let mut vn = vec![0u32; n];
    if shift == 0 {
        vn.copy_from_slice(v);
    } else {
        for i in (1..n).rev() {
            vn[i] = (v[i] << shift) | (v[i - 1] >> (32 - shift));
        }
        vn[0] = v[0] << shift;
    }

    // Normalize dividend `un` with an extra top limb `un[u.len()]`.
    let mut un = vec![0u32; u.len() + 1];
    if shift == 0 {
        un[..u.len()].copy_from_slice(u);
    } else {
        un[u.len()] = u[u.len() - 1] >> (32 - shift);
        for i in (1..u.len()).rev() {
            un[i] = (u[i] << shift) | (u[i - 1] >> (32 - shift));
        }
        un[0] = u[0] << shift;
    }

    let mut q = vec![0u32; m + 1];
    let vn1 = u64::from(vn[n - 1]);
    let vn2 = u64::from(vn[n - 2]);
    let base: u64 = 1u64 << 32;

    for j in (0..=m).rev() {
        let num = (u64::from(un[j + n]) << 32) | u64::from(un[j + n - 1]);
        let mut qhat = num / vn1;
        let mut rhat = num % vn1;
        while qhat >= base
            || u128::from(qhat) * u128::from(vn2)
                > (u128::from(rhat) << 32) | u128::from(un[j + n - 2])
        {
            qhat -= 1;
            rhat += vn1;
            if rhat >= base {
                break;
            }
        }

        // Multiply and subtract `qhat * vn` from `un[j..=j + n]`.
        let mut borrow: i64 = 0;
        for i in 0..n {
            let p = qhat * u64::from(vn[i]);
            let t = i64::from(un[j + i]) - borrow - (p & 0xFFFF_FFFF).cast_signed();
            #[allow(clippy::cast_possible_truncation)]
            {
                un[j + i] = t.cast_unsigned() as u32;
            }
            borrow = (p >> 32).cast_signed() - (t >> 32);
        }
        let t = i64::from(un[j + n]) - borrow;
        #[allow(clippy::cast_possible_truncation)]
        {
            un[j + n] = t.cast_unsigned() as u32;
        }

        // Rare add-back when `qhat` overestimated by 1.
        if t < 0 {
            qhat -= 1;
            let mut carry: u64 = 0;
            for i in 0..n {
                let sum = u64::from(un[j + i]) + u64::from(vn[i]) + carry;
                #[allow(clippy::cast_possible_truncation)]
                {
                    un[j + i] = sum as u32;
                }
                carry = sum >> 32;
            }
            #[allow(clippy::cast_possible_truncation)]
            {
                un[j + n] = un[j + n].wrapping_add(carry as u32);
            }
        }

        #[allow(clippy::cast_possible_truncation)]
        {
            q[j] = qhat as u32;
        }
    }

    // Unnormalize remainder `un[0..n]`.
    let mut r = vec![0u32; n];
    if shift == 0 {
        r.copy_from_slice(&un[..n]);
    } else {
        for i in 0..(n - 1) {
            r[i] = (un[i] >> shift) | (un[i + 1] << (32 - shift));
        }
        r[n - 1] = un[n - 1] >> shift;
    }

    while q.last() == Some(&0) {
        q.pop();
    }
    while r.last() == Some(&0) {
        r.pop();
    }
    (q, r)
}

// ============================================================================
// CoreLib BCL Dispatch (`System.Numerics.BigInteger`)
// ============================================================================

fn alloc_bigint_val(
    ctx: &mut CoreLibContext<'_>,
    val: ForgeBigInt,
    roots: &[GcRef],
) -> Result<CoreValue> {
    ctx.maybe_gc(roots)?;
    let r = ctx.heap.alloc_bigint(val.sign, val.limbs)?;
    Ok(CoreValue::ObjectRef(r))
}

fn read_bigint_arg(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
    param_ty: Option<&ElementType>,
) -> Result<ForgeBigInt> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match resolved {
        CoreValue::Null => Ok(ForgeBigInt::zero()),
        CoreValue::ObjectRef(r) => {
            let (sign, limbs) = ctx.heap.get_bigint(r)?;
            Ok(ForgeBigInt::from_parts(sign, limbs.to_vec()))
        }
        CoreValue::I32(v) => match param_ty {
            Some(ElementType::U1 | ElementType::U2 | ElementType::U4) => {
                Ok(ForgeBigInt::from_u32(v.cast_unsigned()))
            }
            _ => Ok(ForgeBigInt::from_i32(v)),
        },
        CoreValue::I64(v) => match param_ty {
            Some(ElementType::U8 | ElementType::UIntPtr) => {
                Ok(ForgeBigInt::from_u64(v.cast_unsigned()))
            }
            _ => Ok(ForgeBigInt::from_i64(v)),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.Numerics.BigInteger, found {other}"),
        )),
    }
}

fn read_span_bytes(ctx: &CoreLibContext<'_>, span_val: CoreValue) -> Result<Vec<u8>> {
    let resolved = match span_val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match resolved {
        CoreValue::Null => Ok(Vec::new()),
        CoreValue::ObjectRef(r) => {
            let (_, _, _, backing, offset, length) = ctx.heap.span_info(r)?;
            if length == 0 {
                return Ok(Vec::new());
            }
            match backing {
                SpanBacking::Empty => Ok(Vec::new()),
                SpanBacking::Array(arr_ref) => {
                    let all = read_byte_array(ctx, arr_ref)?;
                    Ok(all[offset..offset + length].to_vec())
                }
                SpanBacking::String(_) => Err(ForgeError::runtime(
                    509,
                    "ReadOnlySpan<byte> cannot be backed by System.String",
                )),
            }
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected ReadOnlySpan<byte>, found {other}"),
        )),
    }
}

pub(crate) fn dispatch_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    let val = match sig.params.as_slice() {
        [ElementType::I4] => {
            ForgeBigInt::from_i32(require_arg(args, 0)?.expect_i32("BigInteger..ctor(int)")?)
        }
        [ElementType::U4] => ForgeBigInt::from_u32(
            require_arg(args, 0)?
                .expect_i32("BigInteger..ctor(uint)")?
                .cast_unsigned(),
        ),
        [ElementType::I8] => {
            ForgeBigInt::from_i64(require_arg(args, 0)?.expect_i64("BigInteger..ctor(long)")?)
        }
        [ElementType::U8] => ForgeBigInt::from_u64(
            require_arg(args, 0)?
                .expect_i64("BigInteger..ctor(ulong)")?
                .cast_unsigned(),
        ),
        [ElementType::SzArray(_)] => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'value')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("BigInteger..ctor(byte[]) expected byte[], found {arg}"),
                ));
            };
            let bytes = read_byte_array(ctx, arr_ref)?;
            ForgeBigInt::from_signed_bytes_le(&bytes)
        }
        [
            ElementType::GenericInst { .. },
            ElementType::Boolean,
            ElementType::Boolean,
        ] => {
            let bytes = read_span_bytes(ctx, require_arg(args, 0)?)?;
            let is_unsigned = require_arg(args, 1)?
                .expect_i32("BigInteger..ctor(ReadOnlySpan<byte>, bool, bool)")?
                != 0;
            let is_big_endian = require_arg(args, 2)?
                .expect_i32("BigInteger..ctor(ReadOnlySpan<byte>, bool, bool)")?
                != 0;
            ForgeBigInt::from_bytes_ex(&bytes, is_unsigned, is_big_endian)
        }
        _ => return Ok(CoreLibOutcome::NotHandled),
    };
    Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
        ctx, val, &roots,
    )?)))
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == ".ctor" {
        let target = receiver.expect_byref("BigInteger..ctor")?;
        let outcome = dispatch_ctor(ctx, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let roots = collect_roots(Some(receiver), args);
    let bi = read_bigint_arg(ctx, receiver, None)?;

    match (method_name, sig.params.as_slice()) {
        ("get_IsZero", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            bi.is_zero(),
        ))))),
        ("get_IsOne", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            bi.is_one(),
        ))))),
        ("get_IsEven", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            bi.is_even(),
        ))))),
        ("get_IsPowerOfTwo", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            bi.is_power_of_two(),
        ))))),
        ("get_Sign", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            bi.sign,
        ))))),
        ("ToString", [] | [ElementType::Class(_) | ElementType::Object]) => {
            let text = bi.to_decimal_string();
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        (
            "ToString",
            [ElementType::String]
            | [
                ElementType::String,
                ElementType::Class(_) | ElementType::Object,
            ],
        ) => {
            let fmt = match require_arg(args, 0)? {
                CoreValue::Null => String::new(),
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("BigInteger.ToString(string) expected string, found {other}"),
                    ));
                }
            };
            let text = bi.format_with_spec(&fmt);
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("ToByteArray", []) => {
            let bytes = bi.to_signed_bytes_le();
            let arr = alloc_byte_array(ctx, &bytes, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        ("ToByteArray", [ElementType::Boolean, ElementType::Boolean]) => {
            let is_unsigned =
                require_arg(args, 0)?.expect_i32("BigInteger.ToByteArray(bool, bool)")? != 0;
            let is_big_endian =
                require_arg(args, 1)?.expect_i32("BigInteger.ToByteArray(bool, bool)")? != 0;
            match bi.to_bytes_ex(is_unsigned, is_big_endian) {
                Ok(bytes) => {
                    let arr = alloc_byte_array(ctx, &bytes, &roots)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("CompareTo", [ElementType::ValueType(_) | ElementType::I8 | ElementType::U8]) => {
            let rhs = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let ord = match bi.cmp_exact(&rhs) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
        }
        ("CompareTo", [ElementType::Object]) => {
            let arg = require_arg(args, 0)?;
            if arg == CoreValue::Null {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))));
            }
            let CoreValue::ObjectRef(r) = arg else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            };
            let Ok((sign, limbs)) = ctx.heap.get_bigint(r) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            };
            let rhs = ForgeBigInt::from_parts(sign, limbs.to_vec());
            let ord = match bi.cmp_exact(&rhs) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
        }
        ("Equals", [ElementType::ValueType(_) | ElementType::I8 | ElementType::U8]) => {
            let rhs = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let eq = bi.cmp_exact(&rhs) == Ordering::Equal;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("Equals", [ElementType::Object]) => {
            let eq = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => ctx.heap.get_bigint(r).is_ok_and(|(s, l)| {
                    bi.cmp_exact(&ForgeBigInt::from_parts(s, l.to_vec())) == Ordering::Equal
                }),
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            bi.hash_code(),
        )))),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        // --- Constants ---
        ("get_Zero", [], _) => Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
            ctx,
            ForgeBigInt::zero(),
            &roots,
        )?))),
        ("get_One", [], _) => Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
            ctx,
            ForgeBigInt::one(),
            &roots,
        )?))),
        ("get_MinusOne", [], _) => Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
            ctx,
            ForgeBigInt::minus_one(),
            &roots,
        )?))),

        // --- Implicit conversions into BigInteger ---
        ("op_Implicit", [ElementType::I1 | ElementType::I2 | ElementType::I4], _) => {
            let v = require_arg(args, 0)?.expect_i32("BigInteger::op_Implicit(signed int)")?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                ForgeBigInt::from_i32(v),
                &roots,
            )?)))
        }
        ("op_Implicit", [ElementType::U1 | ElementType::U2 | ElementType::U4], _) => {
            let v = require_arg(args, 0)?.expect_i32("BigInteger::op_Implicit(unsigned int)")?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                ForgeBigInt::from_u32(v.cast_unsigned()),
                &roots,
            )?)))
        }
        ("op_Implicit", [ElementType::I8], _) => {
            let v = require_arg(args, 0)?.expect_i64("BigInteger::op_Implicit(long)")?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                ForgeBigInt::from_i64(v),
                &roots,
            )?)))
        }
        ("op_Implicit", [ElementType::U8], _) => {
            let v = require_arg(args, 0)?.expect_i64("BigInteger::op_Implicit(ulong)")?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                ForgeBigInt::from_u64(v.cast_unsigned()),
                &roots,
            )?)))
        }

        // --- Explicit conversions from BigInteger ---
        ("op_Explicit", [_], ElementType::I4) => {
            let bi = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            match bi.to_i32() {
                Some(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(v)))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("op_Explicit", [_], ElementType::U4) => {
            let bi = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            match bi.to_u32() {
                Some(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                    v.cast_signed(),
                )))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("op_Explicit", [_], ElementType::I8) => {
            let bi = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            match bi.to_i64() {
                Some(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(v)))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("op_Explicit", [_], ElementType::U8) => {
            let bi = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            match bi.to_u64() {
                Some(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(
                    v.cast_signed(),
                )))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("op_Explicit", [_], ElementType::R8) => {
            let bi = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
                bi.to_f64(),
            ))))
        }

        // --- Parse / TryParse ---
        ("Parse", [ElementType::String] | [ElementType::String, _], _) => {
            let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'value')",
                ));
            };
            let text = ctx.heap.get_string(s_ref)?.to_owned();
            match ForgeBigInt::parse(&text) {
                Ok(bi) => Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                    ctx, bi, &roots,
                )?))),
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        (
            "TryParse",
            [ElementType::String, ElementType::ByRef(_)]
            | [ElementType::String, _, ElementType::ByRef(_)],
            ElementType::Boolean,
        ) => {
            let out_idx = sig.params.len() - 1;
            let out_target =
                require_arg(args, out_idx)?.expect_byref("BigInteger::TryParse out")?;
            let parsed = match require_arg(args, 0)? {
                CoreValue::ObjectRef(s_ref) => {
                    let text = ctx.heap.get_string(s_ref)?.to_owned();
                    ForgeBigInt::parse(&text).ok()
                }
                _ => None,
            };
            if let Some(bi) = parsed {
                let val = alloc_bigint_val(ctx, bi, &roots)?;
                ctx.store_byref(out_target, val)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let zero = alloc_bigint_val(ctx, ForgeBigInt::zero(), &roots)?;
                ctx.store_byref(out_target, zero)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }

        // --- Arithmetic ---
        ("op_Addition" | "Add", [_, _], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let b = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                a.add(&b),
                &roots,
            )?)))
        }
        ("op_Subtraction" | "Subtract", [_, _], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let b = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                a.sub(&b),
                &roots,
            )?)))
        }
        ("op_Multiply" | "Multiply", [_, _], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let b = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                a.mul(&b),
                &roots,
            )?)))
        }
        ("op_Division" | "Divide", [_, _], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let b = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            match a.div(&b) {
                Ok(q) => Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                    ctx, q, &roots,
                )?))),
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("op_Modulus" | "Remainder", [_, _], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let b = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            match a.rem(&b) {
                Ok(r) => Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                    ctx, r, &roots,
                )?))),
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("DivRem", [_, _, ElementType::ByRef(_)], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let b = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            let rem_out = require_arg(args, 2)?.expect_byref("BigInteger::DivRem out")?;
            match a.div_rem(&b) {
                Ok((q, r)) => {
                    let q_val = alloc_bigint_val(ctx, q, &roots)?;
                    let mut rem_roots = roots;
                    if let Some(qr) = q_val.as_gc_ref() {
                        rem_roots.push(qr);
                    }
                    let r_val = alloc_bigint_val(ctx, r, &rem_roots)?;
                    ctx.store_byref(rem_out, r_val)?;
                    Ok(CoreLibOutcome::Returned(Some(q_val)))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("op_UnaryNegation" | "Negate", [_], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                a.negate(),
                &roots,
            )?)))
        }
        ("op_UnaryPlus", [_], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx, a, &roots,
            )?)))
        }
        ("op_Increment", [_], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                a.add(&ForgeBigInt::one()),
                &roots,
            )?)))
        }
        ("op_Decrement", [_], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                a.sub(&ForgeBigInt::one()),
                &roots,
            )?)))
        }
        ("Abs", [_], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                a.abs(),
                &roots,
            )?)))
        }
        ("Pow", [_, ElementType::I4], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let exp = require_arg(args, 1)?.expect_i32("BigInteger::Pow(BigInteger, int)")?;
            match a.pow(exp) {
                Ok(res) => Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                    ctx, res, &roots,
                )?))),
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("ModPow", [_, _, _], _) => {
            let val = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let exp = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            let modulus = read_bigint_arg(ctx, require_arg(args, 2)?, sig.params.get(2))?;
            match val.mod_pow(&exp, &modulus) {
                Ok(res) => Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                    ctx, res, &roots,
                )?))),
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("GreatestCommonDivisor", [_, _], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let b = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                a.gcd(&b),
                &roots,
            )?)))
        }
        ("Min", [_, _], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let b = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            let res = if a.cmp_exact(&b) == Ordering::Greater {
                b
            } else {
                a
            };
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx, res, &roots,
            )?)))
        }
        ("Max", [_, _], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let b = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            let res = if a.cmp_exact(&b) == Ordering::Less {
                b
            } else {
                a
            };
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx, res, &roots,
            )?)))
        }
        ("Clamp", [_, _, _], _) => {
            let v = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let min = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            let max = read_bigint_arg(ctx, require_arg(args, 2)?, sig.params.get(2))?;
            if min.cmp_exact(&max) == Ordering::Greater {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let res = if v.cmp_exact(&min) == Ordering::Less {
                min
            } else if v.cmp_exact(&max) == Ordering::Greater {
                max
            } else {
                v
            };
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx, res, &roots,
            )?)))
        }

        // --- Bitwise operators ---
        ("op_BitwiseAnd", [_, _], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let b = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                a.bitand(&b),
                &roots,
            )?)))
        }
        ("op_BitwiseOr", [_, _], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let b = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                a.bitor(&b),
                &roots,
            )?)))
        }
        ("op_ExclusiveOr", [_, _], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let b = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                a.bitxor(&b),
                &roots,
            )?)))
        }
        ("op_OnesComplement", [_], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                a.bitwise_not(),
                &roots,
            )?)))
        }
        ("op_LeftShift", [_, ElementType::I4], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let shift = require_arg(args, 1)?.expect_i32("BigInteger::op_LeftShift")?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                a.shl(shift),
                &roots,
            )?)))
        }
        ("op_RightShift", [_, ElementType::I4], _) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let shift = require_arg(args, 1)?.expect_i32("BigInteger::op_RightShift")?;
            Ok(CoreLibOutcome::Returned(Some(alloc_bigint_val(
                ctx,
                a.shr(shift),
                &roots,
            )?)))
        }

        // --- Comparisons ---
        (
            "op_Equality"
            | "op_Inequality"
            | "op_LessThan"
            | "op_LessThanOrEqual"
            | "op_GreaterThan"
            | "op_GreaterThanOrEqual",
            [_, _],
            ElementType::Boolean,
        ) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let b = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            let ord = a.cmp_exact(&b);
            let res = match method_name {
                "op_Equality" => ord == Ordering::Equal,
                "op_Inequality" => ord != Ordering::Equal,
                "op_LessThan" => ord == Ordering::Less,
                "op_LessThanOrEqual" => ord != Ordering::Greater,
                "op_GreaterThan" => ord == Ordering::Greater,
                "op_GreaterThanOrEqual" => ord != Ordering::Less,
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                res,
            )))))
        }
        ("Compare", [_, _], ElementType::I4) => {
            let a = read_bigint_arg(ctx, require_arg(args, 0)?, sig.params.first())?;
            let b = read_bigint_arg(ctx, require_arg(args, 1)?, sig.params.get(1))?;
            let ord = match a.cmp_exact(&b) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
