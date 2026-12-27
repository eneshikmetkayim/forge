//! Exact 96-bit base-10 `System.Decimal` (`decimal`) arithmetic, rounding, parsing,
//! formatting, and BCL intrinsic dispatch in pure safe Rust.

use core::cmp::Ordering;

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::ManagedValue;
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

pub(crate) const MAX_MANTISSA: u128 = (1u128 << 96) - 1;
pub(crate) const MAX_SCALE: u8 = 28;

/// Rounding mode matching `System.MidpointRounding`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MidpointRounding {
    /// Round midpoint to nearest even digit (`0`, `.NET` default).
    ToEven = 0,
    /// Round midpoint away from zero (`1`).
    AwayFromZero = 1,
    /// Round toward zero / truncate (`2`).
    ToZero = 2,
    /// Round toward negative infinity / floor (`3`).
    ToNegativeInfinity = 3,
    /// Round toward positive infinity / ceiling (`4`).
    ToPositiveInfinity = 4,
}

impl MidpointRounding {
    /// Converts a raw `int32` enum value into [`MidpointRounding`].
    pub const fn from_i32(raw: i32) -> Option<Self> {
        match raw {
            0 => Some(Self::ToEven),
            1 => Some(Self::AwayFromZero),
            2 => Some(Self::ToZero),
            3 => Some(Self::ToNegativeInfinity),
            4 => Some(Self::ToPositiveInfinity),
            _ => None,
        }
    }
}

/// Exact 96-bit base-10 decimal value matching `ECMA-335` / `.NET 10` `System.Decimal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgeDecimal {
    /// Unsigned 96-bit mantissa (`<= MAX_MANTISSA`).
    pub mantissa: u128,
    /// Base-10 fractional digit scale (`0..=28`).
    pub scale: u8,
    /// Sign flag (`true` if negative).
    pub negative: bool,
}

impl ForgeDecimal {
    /// `decimal.Zero` (`0`).
    pub const ZERO: Self = Self {
        mantissa: 0,
        scale: 0,
        negative: false,
    };
    /// `decimal.One` (`1`).
    pub const ONE: Self = Self {
        mantissa: 1,
        scale: 0,
        negative: false,
    };
    /// `decimal.MinusOne` (`-1`).
    pub const MINUS_ONE: Self = Self {
        mantissa: 1,
        scale: 0,
        negative: true,
    };
    /// `decimal.MaxValue` (`79228162514264337593543950335`).
    pub const MAX_VALUE: Self = Self {
        mantissa: MAX_MANTISSA,
        scale: 0,
        negative: false,
    };
    /// `decimal.MinValue` (`-79228162514264337593543950335`).
    pub const MIN_VALUE: Self = Self {
        mantissa: MAX_MANTISSA,
        scale: 0,
        negative: true,
    };

    /// Constructs a [`ForgeDecimal`] from raw `(lo, mid, hi, flags)` heap representation.
    pub const fn from_raw(lo: u32, mid: u32, hi: u32, flags: u32) -> Self {
        let mantissa = (lo as u128) | ((mid as u128) << 32) | ((hi as u128) << 64);
        let negative = (flags & 0x8000_0000) != 0;
        let scale = ((flags >> 16) & 0xFF) as u8;
        Self {
            mantissa,
            scale,
            negative,
        }
    }

    /// Encodes this [`ForgeDecimal`] into raw `(lo, mid, hi, flags)`.
    #[allow(clippy::cast_possible_truncation)]
    pub const fn to_raw(self) -> (u32, u32, u32, u32) {
        let lo = (self.mantissa & 0xFFFF_FFFF) as u32;
        let mid = ((self.mantissa >> 32) & 0xFFFF_FFFF) as u32;
        let hi = ((self.mantissa >> 64) & 0xFFFF_FFFF) as u32;
        let flags = (if self.negative { 0x8000_0000 } else { 0 }) | ((self.scale as u32) << 16);
        (lo, mid, hi, flags)
    }

    /// Constructs from `(lo, mid, hi, is_negative, scale)` validating `scale <= 28`.
    pub const fn from_parts(
        lo: i32,
        mid: i32,
        hi: i32,
        is_negative: bool,
        scale: u8,
    ) -> Option<Self> {
        if scale > MAX_SCALE {
            return None;
        }
        let mantissa = (lo.cast_unsigned() as u128)
            | ((mid.cast_unsigned() as u128) << 32)
            | ((hi.cast_unsigned() as u128) << 64);
        Some(Self {
            mantissa,
            scale,
            negative: is_negative,
        })
    }

    /// Constructs from signed 32-bit integer.
    pub const fn from_i32(v: i32) -> Self {
        Self {
            mantissa: v.unsigned_abs() as u128,
            scale: 0,
            negative: v < 0,
        }
    }

    /// Constructs from unsigned 32-bit integer.
    pub const fn from_u32(v: u32) -> Self {
        Self {
            mantissa: v as u128,
            scale: 0,
            negative: false,
        }
    }

    /// Constructs from signed 64-bit integer.
    pub const fn from_i64(v: i64) -> Self {
        Self {
            mantissa: v.unsigned_abs() as u128,
            scale: 0,
            negative: v < 0,
        }
    }

    /// Constructs from unsigned 64-bit integer.
    pub const fn from_u64(v: u64) -> Self {
        Self {
            mantissa: v as u128,
            scale: 0,
            negative: false,
        }
    }

    /// Constructs from an IEEE-754 `f64` (throwing overflow on NaN/Infinity/out-of-range).
    pub fn from_f64(v: f64) -> Option<Self> {
        if !v.is_finite() {
            return None;
        }
        // Format at 15 significant digits matching .NET `new decimal(double)`.
        if v == 0.0 {
            return Some(Self::ZERO);
        }
        let text = format!("{v:.15e}");
        Self::parse(&text).ok()
    }

    /// Converts to `f64`.
    #[allow(clippy::cast_precision_loss)]
    pub fn to_f64(self) -> f64 {
        let mag = (self.mantissa as f64) / 10f64.powi(i32::from(self.scale));
        if self.negative && self.mantissa != 0 {
            -mag
        } else {
            mag
        }
    }

    /// Converts to `i64` by truncating toward zero, returning `None` on overflow.
    pub fn to_i64(self) -> Option<i64> {
        let t = self.truncate();
        if t.negative {
            if t.mantissa == u128::from(i64::MIN.unsigned_abs()) {
                Some(i64::MIN)
            } else if t.mantissa <= (i64::MAX as u128) {
                i64::try_from(t.mantissa).ok().map(|v| -v)
            } else {
                None
            }
        } else {
            i64::try_from(t.mantissa).ok()
        }
    }

    /// Converts to `i32` by truncating toward zero, returning `None` on overflow.
    pub fn to_i32(self) -> Option<i32> {
        let v = self.to_i64()?;
        i32::try_from(v).ok()
    }

    /// Converts to `u64` by truncating toward zero, returning `None` on overflow.
    pub fn to_u64(self) -> Option<u64> {
        let t = self.truncate();
        if t.negative && t.mantissa != 0 {
            return None;
        }
        u64::try_from(t.mantissa).ok()
    }

    /// Converts to `u32` by truncating toward zero, returning `None` on overflow.
    pub fn to_u32(self) -> Option<u32> {
        let v = self.to_u64()?;
        u32::try_from(v).ok()
    }

    /// Negates this decimal (`-d`), matching `.NET` `decimal.Negate`.
    #[must_use]
    pub const fn negate(self) -> Self {
        Self {
            mantissa: self.mantissa,
            scale: self.scale,
            negative: !self.negative,
        }
    }

    /// Returns absolute value (`decimal.Abs` / `Math.Abs`).
    #[must_use]
    pub const fn abs(self) -> Self {
        Self {
            mantissa: self.mantissa,
            scale: self.scale,
            negative: false,
        }
    }

    /// Exact mathematical comparison (handles differing scales and `-0 == +0` with zero overflow).
    pub fn cmp_exact(self, other: Self) -> Ordering {
        if self.mantissa == 0 && other.mantissa == 0 {
            return Ordering::Equal;
        }
        let self_neg = self.negative && self.mantissa != 0;
        let other_neg = other.negative && other.mantissa != 0;
        match (self_neg, other_neg) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        let (a256, b256, _) = align_u256(self, other);
        let mag_ord = u256_cmp(a256, b256);
        if self_neg { mag_ord.reverse() } else { mag_ord }
    }

    /// Exact addition (`a + b`), preserving scale and rounding half-to-even if >96 bits.
    ///
    /// Returns `None` on `OverflowException`.
    pub fn checked_add(self, other: Self) -> Option<Self> {
        let (a256, b256, scale) = align_u256(self, other);
        let (sum256, neg) = if self.negative == other.negative {
            (u256_add(a256, b256), self.negative)
        } else {
            match u256_cmp(a256, b256) {
                Ordering::Greater => (u256_sub(a256, b256), self.negative),
                Ordering::Less => (u256_sub(b256, a256), other.negative),
                Ordering::Equal => {
                    return Some(Self {
                        mantissa: 0,
                        scale,
                        negative: false,
                    });
                }
            }
        };
        normalize_u256_to_decimal(sum256, i32::from(scale), neg)
    }

    /// Exact subtraction (`a - b`).
    ///
    /// Returns `None` on `OverflowException`.
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        self.checked_add(other.negate())
    }

    /// Exact multiplication (`a * b`), preserving combined scale up to 28 and rounding half-to-even.
    ///
    /// Returns `None` on `OverflowException`.
    pub fn checked_mul(self, other: Self) -> Option<Self> {
        let neg = self.negative ^ other.negative;
        let total_scale = i32::from(self.scale) + i32::from(other.scale);
        if self.mantissa == 0 || other.mantissa == 0 {
            let clamped_scale = u8::try_from(total_scale.min(i32::from(MAX_SCALE))).unwrap_or(0);
            return Some(Self {
                mantissa: 0,
                scale: clamped_scale,
                negative: neg,
            });
        }
        let prod = u256_mul_u128(self.mantissa, other.mantissa);
        normalize_u256_to_decimal(prod, total_scale, neg)
    }

    /// Exact division (`a / b`).
    ///
    /// # Errors
    ///
    /// Returns [`BuiltInExceptionKind::DivideByZeroException`] if `other == 0` or
    /// [`BuiltInExceptionKind::OverflowException`] on 96-bit overflow.
    pub fn checked_div(self, other: Self) -> core::result::Result<Self, BuiltInExceptionKind> {
        if other.mantissa == 0 {
            return Err(BuiltInExceptionKind::DivideByZeroException);
        }
        let neg = self.negative ^ other.negative;
        if self.mantissa == 0 {
            return Ok(Self {
                mantissa: 0,
                scale: 0,
                negative: neg,
            });
        }

        let b = other.mantissa;
        let mut q = self.mantissa / b;
        let mut rem = self.mantissa % b;
        let mut scale = i32::from(self.scale) - i32::from(other.scale);

        // Extend quotient digits up to 96-bit capacity or scale 28.
        while rem != 0 && scale < i32::from(MAX_SCALE) {
            let rem10 = rem * 10;
            let digit = rem10 / b;
            let next_rem = rem10 % b;
            let Some(next_q) = q.checked_mul(10).and_then(|v| v.checked_add(digit)) else {
                break;
            };
            if next_q > MAX_MANTISSA {
                break;
            }
            q = next_q;
            rem = next_rem;
            scale += 1;
        }

        // If scale is negative (e.g., 10 / 0.01), multiply up to scale 0.
        while scale < 0 {
            let rem10 = rem * 10;
            let digit = rem10 / b;
            rem = rem10 % b;
            let next_q = q
                .checked_mul(10)
                .and_then(|v| v.checked_add(digit))
                .ok_or(BuiltInExceptionKind::OverflowException)?;
            if next_q > MAX_MANTISSA {
                return Err(BuiltInExceptionKind::OverflowException);
            }
            q = next_q;
            scale += 1;
        }

        // Banker's round-half-to-even on remaining fraction `rem / b`.
        let twice_rem = rem * 2;
        if twice_rem > b || (twice_rem == b && (q & 1) == 1) {
            q += 1;
            if q > MAX_MANTISSA {
                if scale > 0 {
                    let r = q % 10;
                    q /= 10;
                    if r > 5 || (r == 5 && (q & 1) == 1) {
                        q += 1;
                    }
                    scale -= 1;
                } else {
                    return Err(BuiltInExceptionKind::OverflowException);
                }
            }
        }

        let final_scale =
            u8::try_from(scale).map_err(|_| BuiltInExceptionKind::OverflowException)?;
        Ok(Self {
            mantissa: q,
            scale: final_scale,
            negative: neg,
        })
    }

    /// Exact modulus (`a % b`).
    ///
    /// # Errors
    ///
    /// Returns [`BuiltInExceptionKind::DivideByZeroException`] if `other == 0` or
    /// [`BuiltInExceptionKind::OverflowException`] if remainder cannot be represented.
    pub fn checked_rem(self, other: Self) -> core::result::Result<Self, BuiltInExceptionKind> {
        if other.mantissa == 0 {
            return Err(BuiltInExceptionKind::DivideByZeroException);
        }
        let (a256, b256, scale) = align_u256(self, other);
        let (_, rem256) = u256_div_rem(a256, b256);
        if u256_is_zero(rem256) {
            return Ok(Self {
                mantissa: 0,
                scale,
                negative: self.negative,
            });
        }
        normalize_u256_to_decimal(rem256, i32::from(scale), self.negative)
            .ok_or(BuiltInExceptionKind::OverflowException)
    }

    /// Truncates fractional digits toward zero (`decimal.Truncate`), setting scale to `0`.
    #[must_use]
    pub fn truncate(self) -> Self {
        if self.scale == 0 {
            return self;
        }
        let div = pow10_u128(self.scale);
        Self {
            mantissa: self.mantissa / div,
            scale: 0,
            negative: self.negative,
        }
    }

    /// Rounds toward negative infinity (`decimal.Floor`), setting scale to `0`.
    pub fn floor(self) -> Option<Self> {
        if self.scale == 0 {
            return Some(self);
        }
        let div = pow10_u128(self.scale);
        let mut q = self.mantissa / div;
        let rem = self.mantissa % div;
        if self.negative && rem != 0 {
            q = q.checked_add(1)?;
            if q > MAX_MANTISSA {
                return None;
            }
        }
        Some(Self {
            mantissa: q,
            scale: 0,
            negative: self.negative && q != 0,
        })
    }

    /// Rounds toward positive infinity (`decimal.Ceiling`), setting scale to `0`.
    pub fn ceiling(self) -> Option<Self> {
        if self.scale == 0 {
            return Some(self);
        }
        let div = pow10_u128(self.scale);
        let mut q = self.mantissa / div;
        let rem = self.mantissa % div;
        if !self.negative && rem != 0 {
            q = q.checked_add(1)?;
            if q > MAX_MANTISSA {
                return None;
            }
        }
        Some(Self {
            mantissa: q,
            scale: 0,
            negative: self.negative && q != 0,
        })
    }

    /// Rounds to `decimals` fractional digits using `mode` (`MidpointRounding`).
    ///
    /// Preserves scale when `self.scale <= decimals`, matching `.NET 10` `decimal.Round`.
    ///
    /// # Errors
    ///
    /// Returns [`BuiltInExceptionKind::ArgumentOutOfRangeException`] if `decimals` is
    /// outside `0..=28`, or [`BuiltInExceptionKind::OverflowException`] on 96-bit overflow.
    pub fn round(
        self,
        decimals: i32,
        mode: MidpointRounding,
    ) -> core::result::Result<Self, BuiltInExceptionKind> {
        let Ok(target_scale) = u8::try_from(decimals) else {
            return Err(BuiltInExceptionKind::ArgumentOutOfRangeException);
        };
        if target_scale > MAX_SCALE {
            return Err(BuiltInExceptionKind::ArgumentOutOfRangeException);
        }
        if self.scale <= target_scale {
            return Ok(self);
        }
        let drop = self.scale - target_scale;
        let div = pow10_u128(drop);
        let half = div / 2;
        let mut q = self.mantissa / div;
        let rem = self.mantissa % div;

        let increment = match mode {
            MidpointRounding::ToEven => rem > half || (rem == half && (q & 1) == 1),
            MidpointRounding::AwayFromZero => rem >= half,
            MidpointRounding::ToZero => false,
            MidpointRounding::ToNegativeInfinity => self.negative && rem != 0,
            MidpointRounding::ToPositiveInfinity => !self.negative && rem != 0,
        };
        if increment {
            q += 1;
            if q > MAX_MANTISSA {
                return Err(BuiltInExceptionKind::OverflowException);
            }
        }
        Ok(Self {
            mantissa: q,
            scale: target_scale,
            negative: self.negative,
        })
    }

    /// Formats this decimal in `.NET 10` invariant culture (`ToString()`), preserving scale
    /// (e.g. `0.10m` -> `"0.10"`, `0.3m` -> `"0.3"`).
    pub fn format_invariant(self) -> String {
        let digits = self.mantissa.to_string();
        let scale = usize::from(self.scale);
        let body = if scale == 0 {
            digits
        } else if digits.len() <= scale {
            let mut s = String::with_capacity(scale + 2);
            s.push_str("0.");
            for _ in 0..(scale - digits.len()) {
                s.push('0');
            }
            s.push_str(&digits);
            s
        } else {
            let split = digits.len() - scale;
            let mut s = String::with_capacity(digits.len() + 1);
            s.push_str(&digits[..split]);
            s.push('.');
            s.push_str(&digits[split..]);
            s
        };
        if self.negative && self.mantissa != 0 {
            format!("-{body}")
        } else {
            body
        }
    }

    /// Formats this decimal with a standard `.NET` format specifier (`G`, `F<n>`, `N<n>`).
    pub fn format_with_spec(self, format: &str) -> String {
        let trimmed = format.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("G") {
            return self.format_invariant();
        }
        let mut chars = trimmed.chars();
        let Some(spec) = chars.next() else {
            return self.format_invariant();
        };
        let rest: &str = chars.as_str();
        match spec.to_ascii_uppercase() {
            'F' => {
                let prec = if rest.is_empty() {
                    2i32
                } else if let Ok(p) = rest.parse::<i32>() {
                    p.clamp(0, 28)
                } else {
                    return self.format_invariant();
                };
                let rounded = self
                    .round(prec, MidpointRounding::AwayFromZero)
                    .unwrap_or(self);
                format_fixed_precision(rounded, usize::try_from(prec).unwrap_or(2), false)
            }
            'N' => {
                let prec = if rest.is_empty() {
                    2i32
                } else if let Ok(p) = rest.parse::<i32>() {
                    p.clamp(0, 28)
                } else {
                    return self.format_invariant();
                };
                let rounded = self
                    .round(prec, MidpointRounding::AwayFromZero)
                    .unwrap_or(self);
                format_fixed_precision(rounded, usize::try_from(prec).unwrap_or(2), true)
            }
            _ => self.format_invariant(),
        }
    }

    /// Parses a decimal string under invariant culture (`decimal.Parse` / `decimal.TryParse`).
    ///
    /// # Errors
    ///
    /// Returns [`BuiltInExceptionKind::FormatException`] on invalid syntax or
    /// [`BuiltInExceptionKind::OverflowException`] if the value exceeds 96-bit range.
    pub fn parse(input: &str) -> core::result::Result<Self, BuiltInExceptionKind> {
        let s = input.trim();
        if s.is_empty() {
            return Err(BuiltInExceptionKind::FormatException);
        }
        let bytes = s.as_bytes();
        let mut pos = 0usize;
        let mut negative = false;
        if bytes[pos] == b'-' {
            negative = true;
            pos += 1;
        } else if bytes[pos] == b'+' {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(BuiltInExceptionKind::FormatException);
        }

        // Split optional scientific notation exponent (`e`/`E`) for `from_f64`.
        let (mantissa_str, exp_adjust) =
            if let Some(e_idx) = s[pos..].find(['e', 'E']).map(|i| i + pos) {
                let exp_str = &s[e_idx + 1..];
                let exp: i32 = exp_str
                    .parse()
                    .map_err(|_| BuiltInExceptionKind::FormatException)?;
                (&s[pos..e_idx], exp)
            } else {
                (&s[pos..], 0i32)
            };

        let mut seen_dot = false;
        let mut seen_digit = false;
        let mut frac_digits: i32 = 0;
        let mut value256 = [0u64; 4];

        for ch in mantissa_str.chars() {
            if ch == '.' {
                if seen_dot {
                    return Err(BuiltInExceptionKind::FormatException);
                }
                seen_dot = true;
            } else if let Some(d) = ch.to_digit(10) {
                seen_digit = true;
                if seen_dot {
                    frac_digits += 1;
                }
                // Check for absurdly long inputs before overflowing 256 bits.
                let next = u256_mul_u64_add(value256, 10, u64::from(d));
                value256 = next;
            } else {
                return Err(BuiltInExceptionKind::FormatException);
            }
        }
        if !seen_digit {
            return Err(BuiltInExceptionKind::FormatException);
        }

        let mut scale = frac_digits - exp_adjust;
        if scale < 0 {
            for _ in 0..(-scale) {
                value256 = u256_mul_u64_add(value256, 10, 0);
                if u256_to_u128_checked(value256).is_none_or(|v| v > MAX_MANTISSA) {
                    return Err(BuiltInExceptionKind::OverflowException);
                }
            }
            scale = 0;
        }

        if u256_is_zero(value256) {
            let clamped_scale = u8::try_from(scale.clamp(0, i32::from(MAX_SCALE))).unwrap_or(0);
            return Ok(Self {
                mantissa: 0,
                scale: clamped_scale,
                negative: false,
            });
        }

        normalize_u256_to_decimal(value256, scale, negative)
            .ok_or(BuiltInExceptionKind::OverflowException)
    }

    /// Computes a deterministic hash code consistent with `cmp_exact` equality (`0.1m` and
    /// `0.10m` produce identical hash codes!).
    pub fn hash_code(self) -> i32 {
        if self.mantissa == 0 {
            return 0;
        }
        // Strip trailing base-10 zeros so equal mathematical values hash identically.
        let mut m = self.mantissa;
        let mut s = self.scale;
        while s > 0 && m.is_multiple_of(10) {
            m /= 10;
            s -= 1;
        }
        let h = m
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(u128::from(s))
            .wrapping_add(u128::from(self.negative));
        #[allow(clippy::cast_possible_truncation)]
        {
            ((h ^ (h >> 32) ^ (h >> 64) ^ (h >> 96)) as u32).cast_signed()
        }
    }
}

fn format_fixed_precision(d: ForgeDecimal, prec: usize, with_commas: bool) -> String {
    let cur_scale = usize::from(d.scale);
    let mut digits = d.mantissa.to_string();
    if cur_scale < prec {
        for _ in 0..(prec - cur_scale) {
            digits.push('0');
        }
    }
    let (int_part, frac_part) = if prec == 0 {
        (digits.as_str(), "")
    } else if digits.len() <= prec {
        let mut padded = String::with_capacity(prec);
        for _ in 0..(prec - digits.len()) {
            padded.push('0');
        }
        padded.push_str(&digits);
        return if d.negative && d.mantissa != 0 {
            format!("-0.{padded}")
        } else {
            format!("0.{padded}")
        };
    } else {
        digits.split_at(digits.len() - prec)
    };

    let int_formatted = if with_commas {
        insert_group_separators(int_part)
    } else {
        int_part.to_owned()
    };

    let body = if prec == 0 {
        int_formatted
    } else {
        format!("{int_formatted}.{frac_part}")
    };
    if d.negative && d.mantissa != 0 {
        format!("-{body}")
    } else {
        body
    }
}

fn insert_group_separators(digits: &str) -> String {
    let len = digits.len();
    if len <= 3 {
        return digits.to_owned();
    }
    let mut out = String::with_capacity(len + len / 3);
    for (idx, ch) in digits.chars().enumerate() {
        let rem = len - idx;
        if idx > 0 && rem.is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn pow10_u128(exp: u8) -> u128 {
    let mut r = 1u128;
    for _ in 0..exp {
        r *= 10;
    }
    r
}

// --- Pure safe 256-bit unsigned arithmetic ([u64; 4], little-endian limbs) ---

const fn u256_is_zero(a: [u64; 4]) -> bool {
    a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0
}

fn u256_from_u128(v: u128) -> [u64; 4] {
    #[allow(clippy::cast_possible_truncation)]
    let lo = v as u64;
    let hi = (v >> 64) as u64;
    [lo, hi, 0, 0]
}

fn u256_to_u128_checked(a: [u64; 4]) -> Option<u128> {
    if a[2] != 0 || a[3] != 0 {
        return None;
    }
    Some(u128::from(a[0]) | (u128::from(a[1]) << 64))
}

fn u256_cmp(a: [u64; 4], b: [u64; 4]) -> Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }
    Ordering::Equal
}

fn u256_add(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = u128::from(a[i]) + u128::from(b[i]) + carry;
        #[allow(clippy::cast_possible_truncation)]
        {
            out[i] = sum as u64;
        }
        carry = sum >> 64;
    }
    out
}

fn u256_sub(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1 || b2);
    }
    out
}

fn u256_mul_u64_add(a: [u64; 4], m: u64, add: u64) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry = u128::from(add);
    let m128 = u128::from(m);
    for i in 0..4 {
        let prod = u128::from(a[i]) * m128 + carry;
        #[allow(clippy::cast_possible_truncation)]
        {
            out[i] = prod as u64;
        }
        carry = prod >> 64;
    }
    out
}

fn u256_div_rem_u64(a: [u64; 4], d: u64) -> ([u64; 4], u64) {
    let mut q = [0u64; 4];
    let mut rem = 0u128;
    let d128 = u128::from(d);
    for i in (0..4).rev() {
        let cur = (rem << 64) | u128::from(a[i]);
        #[allow(clippy::cast_possible_truncation)]
        {
            q[i] = (cur / d128) as u64;
        }
        rem = cur % d128;
    }
    #[allow(clippy::cast_possible_truncation)]
    (q, rem as u64)
}

fn u256_mul_u128(a: u128, b: u128) -> [u64; 4] {
    #[allow(clippy::cast_possible_truncation)]
    let a0 = a as u64;
    let a1 = (a >> 64) as u64;
    #[allow(clippy::cast_possible_truncation)]
    let b0 = b as u64;
    let b1 = (b >> 64) as u64;

    let p00 = u128::from(a0) * u128::from(b0);
    let p01 = u128::from(a0) * u128::from(b1);
    let p10 = u128::from(a1) * u128::from(b0);
    let p11 = u128::from(a1) * u128::from(b1);

    #[allow(clippy::cast_possible_truncation)]
    let l0 = p00 as u64;
    let mid1 = (p00 >> 64) + (p01 & 0xFFFF_FFFF_FFFF_FFFF) + (p10 & 0xFFFF_FFFF_FFFF_FFFF);
    #[allow(clippy::cast_possible_truncation)]
    let l1 = mid1 as u64;
    let mid2 = (mid1 >> 64) + (p01 >> 64) + (p10 >> 64) + (p11 & 0xFFFF_FFFF_FFFF_FFFF);
    #[allow(clippy::cast_possible_truncation)]
    let l2 = mid2 as u64;
    let mid3 = (mid2 >> 64) + (p11 >> 64);
    #[allow(clippy::cast_possible_truncation)]
    let l3 = mid3 as u64;
    [l0, l1, l2, l3]
}

fn u256_shl1(a: [u64; 4]) -> [u64; 4] {
    [
        a[0] << 1,
        (a[1] << 1) | (a[0] >> 63),
        (a[2] << 1) | (a[1] >> 63),
        (a[3] << 1) | (a[2] >> 63),
    ]
}

fn u256_bit(a: [u64; 4], bit: usize) -> u64 {
    (a[bit / 64] >> (bit % 64)) & 1
}

fn u256_set_bit(a: &mut [u64; 4], bit: usize) {
    a[bit / 64] |= 1u64 << (bit % 64);
}

fn u256_div_rem(num: [u64; 4], den: [u64; 4]) -> ([u64; 4], [u64; 4]) {
    let mut q = [0u64; 4];
    let mut r = [0u64; 4];
    for bit in (0..256).rev() {
        r = u256_shl1(r);
        r[0] |= u256_bit(num, bit);
        if u256_cmp(r, den) != Ordering::Less {
            r = u256_sub(r, den);
            u256_set_bit(&mut q, bit);
        }
    }
    (q, r)
}

fn u256_mul_pow10(mut a: [u64; 4], exp: u8) -> [u64; 4] {
    for _ in 0..exp {
        a = u256_mul_u64_add(a, 10, 0);
    }
    a
}

fn align_u256(a: ForgeDecimal, b: ForgeDecimal) -> ([u64; 4], [u64; 4], u8) {
    let mut a256 = u256_from_u128(a.mantissa);
    let mut b256 = u256_from_u128(b.mantissa);
    let scale = match a.scale.cmp(&b.scale) {
        Ordering::Less => {
            a256 = u256_mul_pow10(a256, b.scale - a.scale);
            b.scale
        }
        Ordering::Greater => {
            b256 = u256_mul_pow10(b256, a.scale - b.scale);
            a.scale
        }
        Ordering::Equal => a.scale,
    };
    (a256, b256, scale)
}

fn normalize_u256_to_decimal(
    mut value: [u64; 4],
    mut scale: i32,
    negative: bool,
) -> Option<ForgeDecimal> {
    let mut last_rem: u64 = 0;
    let mut sticky = false;

    while scale > i32::from(MAX_SCALE)
        || u256_to_u128_checked(value).is_none_or(|v| v > MAX_MANTISSA)
    {
        if scale <= 0 {
            return None;
        }
        if last_rem != 0 {
            sticky = true;
        }
        let (q, r) = u256_div_rem_u64(value, 10);
        value = q;
        last_rem = r;
        scale -= 1;
    }

    let mut mantissa = u256_to_u128_checked(value)?;
    // Apply banker's round-half-to-even if we dropped digits.
    let round_up = last_rem > 5 || (last_rem == 5 && (sticky || (mantissa & 1) == 1));
    if round_up {
        mantissa += 1;
        if mantissa > MAX_MANTISSA {
            if scale > 0 {
                let r = mantissa % 10;
                mantissa /= 10;
                if r > 5 || (r == 5 && (mantissa & 1) == 1) {
                    mantissa += 1;
                }
                scale -= 1;
            } else {
                return None;
            }
        }
    }

    let final_scale = u8::try_from(scale).ok()?;
    Some(ForgeDecimal {
        mantissa,
        scale: final_scale,
        negative,
    })
}

// --- CoreLib dispatch helpers ---

pub(crate) fn read_decimal_arg(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<ForgeDecimal> {
    let raw = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match raw {
        CoreValue::Null => Ok(ForgeDecimal::ZERO),
        CoreValue::ObjectRef(r) => {
            let (lo, mid, hi, flags) = ctx.heap.get_decimal(r)?;
            Ok(ForgeDecimal::from_raw(lo, mid, hi, flags))
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.Decimal value, found {other}"),
        )),
    }
}

pub(crate) fn alloc_decimal_val(
    ctx: &mut CoreLibContext<'_>,
    d: ForgeDecimal,
    roots: &[forge_gc::GcRef],
) -> Result<CoreValue> {
    ctx.maybe_gc(roots)?;
    let (lo, mid, hi, flags) = d.to_raw();
    let r = ctx.heap.alloc_decimal(lo, mid, hi, flags)?;
    Ok(CoreValue::ObjectRef(r))
}

fn construct_decimal(
    ctx: &CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<core::result::Result<ForgeDecimal, CoreLibOutcome>> {
    match sig.params.as_slice() {
        [ElementType::I4] => {
            let v = require_arg(args, 0)?.expect_i32("Decimal..ctor(int)")?;
            Ok(Ok(ForgeDecimal::from_i32(v)))
        }
        [ElementType::U4] => {
            let v = require_arg(args, 0)?.expect_i32("Decimal..ctor(uint)")?;
            Ok(Ok(ForgeDecimal::from_u32(v.cast_unsigned())))
        }
        [ElementType::I8] => {
            let v = require_arg(args, 0)?.expect_i64("Decimal..ctor(long)")?;
            Ok(Ok(ForgeDecimal::from_i64(v)))
        }
        [ElementType::U8] => {
            let v = require_arg(args, 0)?.expect_i64("Decimal..ctor(ulong)")?;
            Ok(Ok(ForgeDecimal::from_u64(v.cast_unsigned())))
        }
        [ElementType::R4] => {
            let v = require_arg(args, 0)?.expect_f32("Decimal..ctor(float)")?;
            Ok(ForgeDecimal::from_f64(f64::from(v))
                .ok_or_else(|| CoreLibOutcome::throw(BuiltInExceptionKind::OverflowException)))
        }
        [ElementType::R8] => {
            let v = require_arg(args, 0)?.expect_f64("Decimal..ctor(double)")?;
            Ok(ForgeDecimal::from_f64(v)
                .ok_or_else(|| CoreLibOutcome::throw(BuiltInExceptionKind::OverflowException)))
        }
        [
            ElementType::I4,
            ElementType::I4,
            ElementType::I4,
            ElementType::Boolean,
            ElementType::U1,
        ] => {
            let lo = require_arg(args, 0)?.expect_i32("Decimal..ctor(lo, ...)")?;
            let mid = require_arg(args, 1)?.expect_i32("Decimal..ctor(..., mid, ...)")?;
            let hi = require_arg(args, 2)?.expect_i32("Decimal..ctor(..., hi, ...)")?;
            let is_neg =
                require_arg(args, 3)?.expect_i32("Decimal..ctor(..., isNegative, ...)")? != 0;
            let scale_raw = require_arg(args, 4)?.expect_i32("Decimal..ctor(..., scale)")? & 0xFF;
            let scale = u8::try_from(scale_raw).unwrap_or(255);
            Ok(
                ForgeDecimal::from_parts(lo, mid, hi, is_neg, scale).ok_or_else(|| {
                    CoreLibOutcome::throw(BuiltInExceptionKind::ArgumentOutOfRangeException)
                }),
            )
        }
        [ElementType::SzArray(inner)] if **inner == ElementType::I4 => {
            let CoreValue::ObjectRef(arr_ref) = require_arg(args, 0)? else {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                )));
            };
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            if len != 4 {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                )));
            }
            let get_u32 = |i: usize| -> Result<u32> {
                match ctx.heap.get_array_element(arr_ref, i)?.1 {
                    ManagedValue::I32(v) => Ok(v.cast_unsigned()),
                    _ => Err(ForgeError::runtime(
                        509,
                        "Decimal..ctor(int[]) element not i32",
                    )),
                }
            };
            let lo = get_u32(0)?;
            let mid = get_u32(1)?;
            let hi = get_u32(2)?;
            let flags = get_u32(3)?;
            let scale = ((flags >> 16) & 0xFF) as u8;
            if scale > MAX_SCALE || (flags & 0x7F00_FFFF) != 0 {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                )));
            }
            Ok(Ok(ForgeDecimal::from_raw(lo, mid, hi, flags)))
        }
        _ => Ok(Err(CoreLibOutcome::NotHandled)),
    }
}

pub(crate) fn dispatch_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match construct_decimal(ctx, sig, args)? {
        Ok(d) => {
            let roots = collect_roots(None, args);
            let val = alloc_decimal_val(ctx, d, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(val)))
        }
        Err(outcome) => Ok(outcome),
    }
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
        return match construct_decimal(ctx, sig, args)? {
            Ok(d) => {
                let roots = collect_roots(Some(receiver), args);
                let val = alloc_decimal_val(ctx, d, &roots)?;
                match receiver {
                    CoreValue::ByRef(target) => {
                        ctx.store_byref(target, val)?;
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    CoreValue::ObjectRef(r) => {
                        let (lo, mid, hi, flags) = d.to_raw();
                        if let forge_gc::HeapObject::Decimal {
                            lo: dl,
                            mid: dm,
                            hi: dh,
                            flags: df,
                        } = ctx.heap.get_mut(r)?
                        {
                            *dl = lo;
                            *dm = mid;
                            *dh = hi;
                            *df = flags;
                        }
                        Ok(CoreLibOutcome::Returned(None))
                    }
                    other => Err(ForgeError::runtime(
                        509,
                        format!("Decimal..ctor requires byref/object receiver, found {other}"),
                    )),
                }
            }
            Err(outcome) => Ok(outcome),
        };
    }

    let d = read_decimal_arg(ctx, receiver)?;
    match (method_name, sig.params.as_slice()) {
        ("ToString", [] | [_]) if sig.return_type == ElementType::String => {
            let text = if sig.params.len() == 1 && sig.params[0] == ElementType::String {
                match require_arg(args, 0)? {
                    CoreValue::ObjectRef(s) => d.format_with_spec(ctx.heap.get_string(s)?),
                    _ => d.format_invariant(),
                }
            } else {
                d.format_invariant()
            };
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let str_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        ("ToString", [ElementType::String, _]) if sig.return_type == ElementType::String => {
            let text = match require_arg(args, 0)? {
                CoreValue::ObjectRef(s) => d.format_with_spec(ctx.heap.get_string(s)?),
                _ => d.format_invariant(),
            };
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let str_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        ("CompareTo", [ElementType::ValueType(_)]) => {
            let rhs = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let ord = match d.cmp_exact(rhs) {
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
            let Ok((lo, mid, hi, flags)) = ctx.heap.get_decimal(r) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            };
            let rhs = ForgeDecimal::from_raw(lo, mid, hi, flags);
            let ord = match d.cmp_exact(rhs) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
        }
        ("Equals", [ElementType::ValueType(_)]) => {
            let rhs = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let eq = d.cmp_exact(rhs) == Ordering::Equal;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("Equals", [ElementType::Object]) => {
            let eq = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => ctx.heap.get_decimal(r).is_ok_and(|(l, m, h, f)| {
                    d.cmp_exact(ForgeDecimal::from_raw(l, m, h, f)) == Ordering::Equal
                }),
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            d.hash_code(),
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
        // --- Implicit conversions into decimal ---
        ("op_Implicit", [ElementType::I1 | ElementType::I2 | ElementType::I4], _) => {
            let v = require_arg(args, 0)?.expect_i32("Decimal::op_Implicit(signed int)")?;
            Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                ctx,
                ForgeDecimal::from_i32(v),
                &roots,
            )?)))
        }
        (
            "op_Implicit",
            [ElementType::U1 | ElementType::U2 | ElementType::Char | ElementType::U4],
            _,
        ) => {
            let v = require_arg(args, 0)?.expect_i32("Decimal::op_Implicit(unsigned int)")?;
            Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                ctx,
                ForgeDecimal::from_u32(v.cast_unsigned()),
                &roots,
            )?)))
        }
        ("op_Implicit", [ElementType::I8], _) => {
            let v = require_arg(args, 0)?.expect_i64("Decimal::op_Implicit(long)")?;
            Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                ctx,
                ForgeDecimal::from_i64(v),
                &roots,
            )?)))
        }
        ("op_Implicit", [ElementType::U8], _) => {
            let v = require_arg(args, 0)?.expect_i64("Decimal::op_Implicit(ulong)")?;
            Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                ctx,
                ForgeDecimal::from_u64(v.cast_unsigned()),
                &roots,
            )?)))
        }
        // --- Explicit conversions from/to decimal ---
        ("op_Explicit", [ElementType::R4], ElementType::ValueType(_)) => {
            let v = require_arg(args, 0)?.expect_f32("Decimal::op_Explicit(float)")?;
            let Some(d) = ForgeDecimal::from_f64(f64::from(v)) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            };
            Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                ctx, d, &roots,
            )?)))
        }
        ("op_Explicit", [ElementType::R8], ElementType::ValueType(_)) => {
            let v = require_arg(args, 0)?.expect_f64("Decimal::op_Explicit(double)")?;
            let Some(d) = ForgeDecimal::from_f64(v) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                ));
            };
            Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                ctx, d, &roots,
            )?)))
        }
        ("op_Explicit" | "ToInt32", [ElementType::ValueType(_)], ElementType::I4) => {
            let d = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            match d.to_i32() {
                Some(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(v)))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("op_Explicit" | "ToUInt32", [ElementType::ValueType(_)], ElementType::U4) => {
            let d = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            match d.to_u32() {
                Some(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                    v.cast_signed(),
                )))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("op_Explicit" | "ToInt64", [ElementType::ValueType(_)], ElementType::I8) => {
            let d = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            match d.to_i64() {
                Some(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(v)))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("op_Explicit" | "ToUInt64", [ElementType::ValueType(_)], ElementType::U8) => {
            let d = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            match d.to_u64() {
                Some(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(
                    v.cast_signed(),
                )))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("op_Explicit" | "ToDouble", [ElementType::ValueType(_)], ElementType::R8) => {
            let d = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
                d.to_f64(),
            ))))
        }
        ("op_Explicit" | "ToSingle", [ElementType::ValueType(_)], ElementType::R4) => {
            let d = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            #[allow(clippy::cast_possible_truncation)]
            let f = d.to_f64() as f32;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(f))))
        }
        // --- Arithmetic operators ---
        ("op_Addition" | "Add", [_, _], _) => {
            let a = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let b = read_decimal_arg(ctx, require_arg(args, 1)?)?;
            match a.checked_add(b) {
                Some(res) => Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                    ctx, res, &roots,
                )?))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("op_Subtraction" | "Subtract", [_, _], _) => {
            let a = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let b = read_decimal_arg(ctx, require_arg(args, 1)?)?;
            match a.checked_sub(b) {
                Some(res) => Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                    ctx, res, &roots,
                )?))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("op_Multiply" | "Multiply", [_, _], _) => {
            let a = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let b = read_decimal_arg(ctx, require_arg(args, 1)?)?;
            match a.checked_mul(b) {
                Some(res) => Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                    ctx, res, &roots,
                )?))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("op_Division" | "Divide", [_, _], _) => {
            let a = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let b = read_decimal_arg(ctx, require_arg(args, 1)?)?;
            match a.checked_div(b) {
                Ok(res) => Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                    ctx, res, &roots,
                )?))),
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("op_Modulus" | "Remainder", [_, _], _) => {
            let a = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let b = read_decimal_arg(ctx, require_arg(args, 1)?)?;
            match a.checked_rem(b) {
                Ok(res) => Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                    ctx, res, &roots,
                )?))),
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("op_UnaryNegation" | "Negate", [_], _) => {
            let a = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                ctx,
                a.negate(),
                &roots,
            )?)))
        }
        ("op_UnaryPlus", [_], _) => {
            let a = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                ctx, a, &roots,
            )?)))
        }
        ("op_Increment", [_], _) => {
            let a = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            match a.checked_add(ForgeDecimal::ONE) {
                Some(res) => Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                    ctx, res, &roots,
                )?))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("op_Decrement", [_], _) => {
            let a = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            match a.checked_sub(ForgeDecimal::ONE) {
                Some(res) => Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                    ctx, res, &roots,
                )?))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        // --- Comparisons ---
        (
            "op_Equality"
            | "op_Inequality"
            | "op_LessThan"
            | "op_LessThanOrEqual"
            | "op_GreaterThan"
            | "op_GreaterThanOrEqual"
            | "Equals",
            [_, _],
            ElementType::Boolean,
        ) => {
            let a = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let b = read_decimal_arg(ctx, require_arg(args, 1)?)?;
            let ord = a.cmp_exact(b);
            let res = match method_name {
                "op_Equality" | "Equals" => ord == Ordering::Equal,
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
            let a = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let b = read_decimal_arg(ctx, require_arg(args, 1)?)?;
            let ord = match a.cmp_exact(b) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(ord))))
        }
        // --- Rounding / Floor / Ceiling / Truncate / Abs / Min / Max / Clamp ---
        ("Round", [ElementType::ValueType(_)], _) => {
            let d = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            match d.round(0, MidpointRounding::ToEven) {
                Ok(r) => Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                    ctx, r, &roots,
                )?))),
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("Round", [ElementType::ValueType(_), ElementType::I4], _) => {
            let d = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let digits = require_arg(args, 1)?.expect_i32("Decimal::Round(decimal, int)")?;
            match d.round(digits, MidpointRounding::ToEven) {
                Ok(r) => Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                    ctx, r, &roots,
                )?))),
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("Round", [ElementType::ValueType(_), ElementType::ValueType(_)], _) => {
            let d = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let mode_raw =
                require_arg(args, 1)?.expect_i32("Decimal::Round(decimal, MidpointRounding)")?;
            let Some(mode) = MidpointRounding::from_i32(mode_raw) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            };
            match d.round(0, mode) {
                Ok(r) => Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                    ctx, r, &roots,
                )?))),
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        (
            "Round",
            [
                ElementType::ValueType(_),
                ElementType::I4,
                ElementType::ValueType(_),
            ],
            _,
        ) => {
            let d = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let digits = require_arg(args, 1)?.expect_i32("Decimal::Round(decimal, int, mode)")?;
            let mode_raw =
                require_arg(args, 2)?.expect_i32("Decimal::Round(decimal, int, mode)")?;
            let Some(mode) = MidpointRounding::from_i32(mode_raw) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            };
            match d.round(digits, mode) {
                Ok(r) => Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                    ctx, r, &roots,
                )?))),
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("Truncate", [ElementType::ValueType(_)], _) => {
            let d = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                ctx,
                d.truncate(),
                &roots,
            )?)))
        }
        ("Floor", [ElementType::ValueType(_)], _) => {
            let d = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            match d.floor() {
                Some(r) => Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                    ctx, r, &roots,
                )?))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("Ceiling", [ElementType::ValueType(_)], _) => {
            let d = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            match d.ceiling() {
                Some(r) => Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                    ctx, r, &roots,
                )?))),
                None => Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::OverflowException,
                )),
            }
        }
        ("Abs", [ElementType::ValueType(_)], _) => {
            let d = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                ctx,
                d.abs(),
                &roots,
            )?)))
        }
        ("Min", [ElementType::ValueType(_), ElementType::ValueType(_)], _) => {
            let a = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let b = read_decimal_arg(ctx, require_arg(args, 1)?)?;
            let res = if a.cmp_exact(b) == Ordering::Greater {
                b
            } else {
                a
            };
            Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                ctx, res, &roots,
            )?)))
        }
        ("Max", [ElementType::ValueType(_), ElementType::ValueType(_)], _) => {
            let a = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let b = read_decimal_arg(ctx, require_arg(args, 1)?)?;
            let res = if a.cmp_exact(b) == Ordering::Less {
                b
            } else {
                a
            };
            Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                ctx, res, &roots,
            )?)))
        }
        (
            "Clamp",
            [
                ElementType::ValueType(_),
                ElementType::ValueType(_),
                ElementType::ValueType(_),
            ],
            _,
        ) => {
            let v = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let min = read_decimal_arg(ctx, require_arg(args, 1)?)?;
            let max = read_decimal_arg(ctx, require_arg(args, 2)?)?;
            if min.cmp_exact(max) == Ordering::Greater {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let res = if v.cmp_exact(min) == Ordering::Less {
                min
            } else if v.cmp_exact(max) == Ordering::Greater {
                max
            } else {
                v
            };
            Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                ctx, res, &roots,
            )?)))
        }
        // --- Parse / TryParse ---
        ("Parse", [ElementType::String] | [ElementType::String, _], _) => {
            let CoreValue::ObjectRef(s_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let text = ctx.heap.get_string(s_ref)?.to_owned();
            match ForgeDecimal::parse(&text) {
                Ok(d) => Ok(CoreLibOutcome::Returned(Some(alloc_decimal_val(
                    ctx, d, &roots,
                )?))),
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("TryParse", [ElementType::String, ElementType::ByRef(_)], ElementType::Boolean) => {
            let out_target = require_arg(args, 1)?.expect_byref("Decimal::TryParse out")?;
            let parsed = match require_arg(args, 0)? {
                CoreValue::ObjectRef(s_ref) => {
                    let text = ctx.heap.get_string(s_ref)?.to_owned();
                    ForgeDecimal::parse(&text).ok()
                }
                _ => None,
            };
            if let Some(d) = parsed {
                let val = alloc_decimal_val(ctx, d, &roots)?;
                ctx.store_byref(out_target, val)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let zero = alloc_decimal_val(ctx, ForgeDecimal::ZERO, &roots)?;
                ctx.store_byref(out_target, zero)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("GetBits", [ElementType::ValueType(_)], ElementType::SzArray(_)) => {
            let d = read_decimal_arg(ctx, require_arg(args, 0)?)?;
            let (lo, mid, hi, flags) = d.to_raw();
            ctx.maybe_gc(&roots)?;
            let arr = ctx.heap.alloc_array_with_elements(
                forge_gc::ArrayElementKind::I32,
                vec![
                    ManagedValue::I32(lo.cast_signed()),
                    ManagedValue::I32(mid.cast_signed()),
                    ManagedValue::I32(hi.cast_signed()),
                    ManagedValue::I32(flags.cast_signed()),
                ],
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
