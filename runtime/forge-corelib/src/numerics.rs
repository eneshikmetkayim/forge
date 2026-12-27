//! Pure-safe IEEE-754 `System.Numerics` scientific and 3D geometry value types:
//! `Complex`, `Vector2`, `Vector3`, `Vector4`, `Matrix4x4`, and `Quaternion`
//! (`#![forbid(unsafe_code)]`).

use forge_foundation::{ForgeError, Result};
use forge_gc::{GcRef, ManagedValue, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::float::{format_f32_invariant, format_f64_invariant};
use crate::interpolated::format_value_with_spec;
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

// ============================================================================
// Pure-Safe Mathematical Value Structs & Exact IEEE-754 / .NET 10 Operations
// ============================================================================

/// Pure-safe `System.Numerics.Complex` (`double Real`, `double Imaginary`).
#[must_use]
#[derive(Debug, Clone, Copy)]
pub struct ForgeComplex {
    /// Real component (`m_real`).
    pub real: f64,
    /// Imaginary component (`m_imaginary`).
    pub imag: f64,
}

impl ForgeComplex {
    /// `Complex.Zero` (`0 + 0i`).
    pub const ZERO: Self = Self {
        real: 0.0,
        imag: 0.0,
    };
    /// `Complex.One` (`1 + 0i`).
    pub const ONE: Self = Self {
        real: 1.0,
        imag: 0.0,
    };
    /// `Complex.ImaginaryOne` (`0 + 1i`).
    pub const IMAGINARY_ONE: Self = Self {
        real: 0.0,
        imag: 1.0,
    };
    /// `Complex.NaN`.
    pub const NAN: Self = Self {
        real: f64::NAN,
        imag: f64::NAN,
    };
    /// `Complex.Infinity`.
    pub const INFINITY: Self = Self {
        real: f64::INFINITY,
        imag: f64::INFINITY,
    };

    /// Constructs a new `Complex(real, imaginary)`.
    pub const fn new(real: f64, imag: f64) -> Self {
        Self { real, imag }
    }

    /// `Complex.FromPolarCoordinates(magnitude, phase)`.
    pub fn from_polar(magnitude: f64, phase: f64) -> Self {
        Self::new(magnitude * phase.cos(), magnitude * phase.sin())
    }

    /// `Complex.Abs` / `Magnitude`: overflow-safe Euclidean modulus matching `.NET 10`.
    pub fn abs(self) -> f64 {
        if self.real.is_infinite() || self.imag.is_infinite() {
            return f64::INFINITY;
        }
        self.real.hypot(self.imag)
    }

    /// `Complex.Phase`: `atan2(imaginary, real)`.
    pub fn phase(self) -> f64 {
        self.imag.atan2(self.real)
    }

    /// `Complex.Conjugate`.
    pub const fn conjugate(self) -> Self {
        Self::new(self.real, -self.imag)
    }

    /// `Complex.Negate` / unary `-`.
    pub const fn negate(self) -> Self {
        Self::new(-self.real, -self.imag)
    }

    /// `Complex.Add` / `+`.
    #[allow(clippy::should_implement_trait)]
    pub fn add(self, other: Self) -> Self {
        Self::new(self.real + other.real, self.imag + other.imag)
    }

    /// `Complex.Subtract` / `-`.
    #[allow(clippy::should_implement_trait)]
    pub fn sub(self, other: Self) -> Self {
        Self::new(self.real - other.real, self.imag - other.imag)
    }

    /// `Complex.Multiply` / `*`.
    #[allow(clippy::should_implement_trait)]
    pub fn mul(self, other: Self) -> Self {
        Self::new(
            self.real * other.real - self.imag * other.imag,
            self.imag * other.real + self.real * other.imag,
        )
    }

    /// `Complex.Divide` / `/` using Smith's overflow-resistant formula matching `.NET 10`.
    #[allow(clippy::should_implement_trait)]
    pub fn div(self, other: Self) -> Self {
        let a = self.real;
        let b = self.imag;
        let c = other.real;
        let d = other.imag;
        if d.abs() < c.abs() {
            let doc = d / c;
            let denom = c + d * doc;
            Self::new((a + b * doc) / denom, (b - a * doc) / denom)
        } else {
            let cod = c / d;
            let denom = d + c * cod;
            Self::new((b + a * cod) / denom, (-a + b * cod) / denom)
        }
    }

    /// `Complex.Reciprocal`.
    pub fn reciprocal(self) -> Self {
        if self.real == 0.0 && self.imag == 0.0 {
            Self::ZERO
        } else {
            Self::ONE.div(self)
        }
    }

    /// `Complex.Sqrt` (principal square root, overflow- and cancellation-safe).
    pub fn sqrt(self) -> Self {
        if self.imag == 0.0 {
            if self.real < 0.0 {
                return Self::new(0.0, (-self.real).sqrt());
            }
            return Self::new(self.real.sqrt(), 0.0);
        }
        if self.imag.is_infinite() {
            return Self::new(f64::INFINITY, self.imag);
        }
        if self.real.is_nan() || self.imag.is_nan() {
            return Self::NAN;
        }
        let r = self.abs();
        if self.real >= 0.0 {
            let re = r.midpoint(self.real).sqrt();
            let im = self.imag / (2.0 * re);
            Self::new(re, im)
        } else {
            let im_abs = r.midpoint(-self.real).sqrt();
            let im = im_abs.copysign(self.imag);
            let re = self.imag.abs() / (2.0 * im_abs);
            Self::new(re, im)
        }
    }

    /// `Complex.Exp`.
    pub fn exp(self) -> Self {
        let factor = self.real.exp();
        Self::new(factor * self.imag.cos(), factor * self.imag.sin())
    }

    /// `Complex.Log` (principal natural logarithm).
    pub fn ln(self) -> Self {
        Self::new(self.abs().ln(), self.phase())
    }

    /// `Complex.Log(value, baseValue)`.
    pub fn log_base(self, base: f64) -> Self {
        self.ln().div(Self::new(base, 0.0).ln())
    }

    /// `Complex.Pow(Complex, Complex)` matching `.NET 10`.
    pub fn pow(self, power: Self) -> Self {
        if power.real == 0.0 && power.imag == 0.0 {
            return Self::ONE;
        }
        if self.real == 0.0 && self.imag == 0.0 {
            return Self::ZERO;
        }
        let rho = self.abs();
        let theta = self.phase();
        let new_rho = power.real * theta + power.imag * rho.ln();
        let t = rho.powf(power.real) * (-power.imag * theta).exp();
        Self::new(t * new_rho.cos(), t * new_rho.sin())
    }

    /// IEEE-754 operator `==`.
    #[allow(clippy::float_cmp)]
    pub fn op_eq(self, other: Self) -> bool {
        self.real == other.real && self.imag == other.imag
    }

    /// `.NET` `Complex.Equals(Complex)` (treats `NaN` equal to `NaN`).
    pub fn dotnet_equals(self, other: Self) -> bool {
        f64_dotnet_equals(self.real, other.real) && f64_dotnet_equals(self.imag, other.imag)
    }

    /// Formats matching `.NET 10` `Complex.ToString()` (`<Real; Imaginary>`).
    pub fn format_default(self) -> String {
        format!(
            "<{}; {}>",
            format_f64_invariant(self.real),
            format_f64_invariant(self.imag)
        )
    }

    /// Hash code consistent with `dotnet_equals`.
    pub fn hash_code(self) -> i32 {
        let h1 = hash_f64(self.real);
        let h2 = hash_f64(self.imag);
        h1.wrapping_mul(31).wrapping_add(h2)
    }
}

/// Pure-safe `System.Numerics.Vector2` (`float X, Y`).
#[must_use]
#[derive(Debug, Clone, Copy)]
pub struct ForgeVec2 {
    /// X component.
    pub x: f32,
    /// Y component.
    pub y: f32,
}

impl ForgeVec2 {
    /// Constructs a `Vector2(x, y)`.
    pub const fn new(x: f32, y: f32) -> Self {
        Self { x, y }
    }

    /// `LengthSquared()`.
    pub fn length_squared(self) -> f32 {
        self.x * self.x + self.y * self.y
    }

    /// `Length()`.
    pub fn length(self) -> f32 {
        self.length_squared().sqrt()
    }

    /// `Dot`.
    pub fn dot(self, other: Self) -> f32 {
        self.x * other.x + self.y * other.y
    }

    /// `Normalize`.
    pub fn normalize(self) -> Self {
        let len = self.length();
        Self::new(self.x / len, self.y / len)
    }

    /// `Lerp`.
    pub fn lerp(self, other: Self, amount: f32) -> Self {
        let inv = 1.0 - amount;
        Self::new(
            self.x * inv + other.x * amount,
            self.y * inv + other.y * amount,
        )
    }

    /// `Reflect`.
    pub fn reflect(self, normal: Self) -> Self {
        let dot2 = 2.0 * self.dot(normal);
        Self::new(self.x - normal.x * dot2, self.y - normal.y * dot2)
    }

    /// Formats matching `.NET 10` `Vector2.ToString()` (`<X, Y>`).
    pub fn format_default(self) -> String {
        format!(
            "<{}, {}>",
            format_f32_invariant(self.x),
            format_f32_invariant(self.y)
        )
    }
}

/// Pure-safe `System.Numerics.Vector3` (`float X, Y, Z`).
#[must_use]
#[derive(Debug, Clone, Copy)]
pub struct ForgeVec3 {
    /// X component.
    pub x: f32,
    /// Y component.
    pub y: f32,
    /// Z component.
    pub z: f32,
}

impl ForgeVec3 {
    /// Constructs a `Vector3(x, y, z)`.
    pub const fn new(x: f32, y: f32, z: f32) -> Self {
        Self { x, y, z }
    }

    /// `LengthSquared()`.
    pub fn length_squared(self) -> f32 {
        self.x * self.x + self.y * self.y + self.z * self.z
    }

    /// `Length()`.
    pub fn length(self) -> f32 {
        self.length_squared().sqrt()
    }

    /// `Dot`.
    pub fn dot(self, other: Self) -> f32 {
        self.x * other.x + self.y * other.y + self.z * other.z
    }

    /// `Cross`.
    pub fn cross(self, other: Self) -> Self {
        Self::new(
            self.y * other.z - self.z * other.y,
            self.z * other.x - self.x * other.z,
            self.x * other.y - self.y * other.x,
        )
    }

    /// `Normalize`.
    pub fn normalize(self) -> Self {
        let len = self.length();
        Self::new(self.x / len, self.y / len, self.z / len)
    }

    /// `Lerp`.
    pub fn lerp(self, other: Self, amount: f32) -> Self {
        let inv = 1.0 - amount;
        Self::new(
            self.x * inv + other.x * amount,
            self.y * inv + other.y * amount,
            self.z * inv + other.z * amount,
        )
    }

    /// `Reflect`.
    pub fn reflect(self, normal: Self) -> Self {
        let dot2 = 2.0 * self.dot(normal);
        Self::new(
            self.x - normal.x * dot2,
            self.y - normal.y * dot2,
            self.z - normal.z * dot2,
        )
    }

    /// `Vector3.Transform(Vector3, Matrix4x4)`.
    pub fn transform_matrix(self, m: &ForgeMat4) -> Self {
        Self::new(
            self.x * m.m[0] + self.y * m.m[4] + self.z * m.m[8] + m.m[12],
            self.x * m.m[1] + self.y * m.m[5] + self.z * m.m[9] + m.m[13],
            self.x * m.m[2] + self.y * m.m[6] + self.z * m.m[10] + m.m[14],
        )
    }

    /// `Vector3.TransformNormal(Vector3, Matrix4x4)`.
    pub fn transform_normal(self, m: &ForgeMat4) -> Self {
        Self::new(
            self.x * m.m[0] + self.y * m.m[4] + self.z * m.m[8],
            self.x * m.m[1] + self.y * m.m[5] + self.z * m.m[9],
            self.x * m.m[2] + self.y * m.m[6] + self.z * m.m[10],
        )
    }

    /// `Vector3.Transform(Vector3, Quaternion)`.
    pub fn transform_quaternion(self, q: ForgeQuat) -> Self {
        let x2 = q.x + q.x;
        let y2 = q.y + q.y;
        let z2 = q.z + q.z;

        let wx2 = q.w * x2;
        let wy2 = q.w * y2;
        let wz2 = q.w * z2;
        let xx2 = q.x * x2;
        let xy2 = q.x * y2;
        let xz2 = q.x * z2;
        let yy2 = q.y * y2;
        let yz2 = q.y * z2;
        let zz2 = q.z * z2;

        Self::new(
            self.x * (1.0 - yy2 - zz2) + self.y * (xy2 - wz2) + self.z * (xz2 + wy2),
            self.x * (xy2 + wz2) + self.y * (1.0 - xx2 - zz2) + self.z * (yz2 - wx2),
            self.x * (xz2 - wy2) + self.y * (yz2 + wx2) + self.z * (1.0 - xx2 - yy2),
        )
    }

    /// Formats matching `.NET 10` `Vector3.ToString()` (`<X, Y, Z>`).
    pub fn format_default(self) -> String {
        format!(
            "<{}, {}, {}>",
            format_f32_invariant(self.x),
            format_f32_invariant(self.y),
            format_f32_invariant(self.z)
        )
    }
}

/// Pure-safe `System.Numerics.Vector4` (`float X, Y, Z, W`).
#[must_use]
#[derive(Debug, Clone, Copy)]
pub struct ForgeVec4 {
    /// X component.
    pub x: f32,
    /// Y component.
    pub y: f32,
    /// Z component.
    pub z: f32,
    /// W component.
    pub w: f32,
}

impl ForgeVec4 {
    /// Constructs a `Vector4(x, y, z, w)`.
    pub const fn new(x: f32, y: f32, z: f32, w: f32) -> Self {
        Self { x, y, z, w }
    }

    /// `LengthSquared()`.
    pub fn length_squared(self) -> f32 {
        self.x * self.x + self.y * self.y + self.z * self.z + self.w * self.w
    }

    /// `Length()`.
    pub fn length(self) -> f32 {
        self.length_squared().sqrt()
    }

    /// `Dot`.
    pub fn dot(self, other: Self) -> f32 {
        self.x * other.x + self.y * other.y + self.z * other.z + self.w * other.w
    }

    /// `Normalize`.
    pub fn normalize(self) -> Self {
        let len = self.length();
        Self::new(self.x / len, self.y / len, self.z / len, self.w / len)
    }

    /// `Lerp`.
    pub fn lerp(self, other: Self, amount: f32) -> Self {
        let inv = 1.0 - amount;
        Self::new(
            self.x * inv + other.x * amount,
            self.y * inv + other.y * amount,
            self.z * inv + other.z * amount,
            self.w * inv + other.w * amount,
        )
    }

    /// `Vector4.Transform(Vector4, Matrix4x4)`.
    pub fn transform_matrix(self, m: &ForgeMat4) -> Self {
        Self::new(
            self.x * m.m[0] + self.y * m.m[4] + self.z * m.m[8] + self.w * m.m[12],
            self.x * m.m[1] + self.y * m.m[5] + self.z * m.m[9] + self.w * m.m[13],
            self.x * m.m[2] + self.y * m.m[6] + self.z * m.m[10] + self.w * m.m[14],
            self.x * m.m[3] + self.y * m.m[7] + self.z * m.m[11] + self.w * m.m[15],
        )
    }

    /// `Vector4.Transform(Vector4, Quaternion)`.
    pub fn transform_quaternion(self, q: ForgeQuat) -> Self {
        let x2 = q.x + q.x;
        let y2 = q.y + q.y;
        let z2 = q.z + q.z;

        let wx2 = q.w * x2;
        let wy2 = q.w * y2;
        let wz2 = q.w * z2;
        let xx2 = q.x * x2;
        let xy2 = q.x * y2;
        let xz2 = q.x * z2;
        let yy2 = q.y * y2;
        let yz2 = q.y * z2;
        let zz2 = q.z * z2;

        Self::new(
            self.x * (1.0 - yy2 - zz2) + self.y * (xy2 - wz2) + self.z * (xz2 + wy2),
            self.x * (xy2 + wz2) + self.y * (1.0 - xx2 - zz2) + self.z * (yz2 - wx2),
            self.x * (xz2 - wy2) + self.y * (yz2 + wx2) + self.z * (1.0 - xx2 - yy2),
            self.w,
        )
    }

    /// Formats matching `.NET 10` `Vector4.ToString()` (`<X, Y, Z, W>`).
    pub fn format_default(self) -> String {
        format!(
            "<{}, {}, {}, {}>",
            format_f32_invariant(self.x),
            format_f32_invariant(self.y),
            format_f32_invariant(self.z),
            format_f32_invariant(self.w)
        )
    }
}

/// Pure-safe `System.Numerics.Quaternion` (`float X, Y, Z, W`).
#[must_use]
#[derive(Debug, Clone, Copy)]
pub struct ForgeQuat {
    /// X component.
    pub x: f32,
    /// Y component.
    pub y: f32,
    /// Z component.
    pub z: f32,
    /// W component.
    pub w: f32,
}

impl ForgeQuat {
    /// `Quaternion.Identity` `(0, 0, 0, 1)`.
    pub const IDENTITY: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        w: 1.0,
    };
    /// `Quaternion.Zero` `(0, 0, 0, 0)`.
    pub const ZERO: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        w: 0.0,
    };

    /// Constructs a `Quaternion(x, y, z, w)`.
    pub const fn new(x: f32, y: f32, z: f32, w: f32) -> Self {
        Self { x, y, z, w }
    }

    /// `Quaternion.CreateFromAxisAngle(Vector3 axis, float angle)`.
    pub fn from_axis_angle(axis: ForgeVec3, angle: f32) -> Self {
        let half = angle * 0.5;
        let s = half.sin();
        let c = half.cos();
        Self::new(axis.x * s, axis.y * s, axis.z * s, c)
    }

    /// `LengthSquared()`.
    pub fn length_squared(self) -> f32 {
        self.x * self.x + self.y * self.y + self.z * self.z + self.w * self.w
    }

    /// `Length()`.
    pub fn length(self) -> f32 {
        self.length_squared().sqrt()
    }

    /// `Normalize`.
    pub fn normalize(self) -> Self {
        let inv = 1.0 / self.length();
        Self::new(self.x * inv, self.y * inv, self.z * inv, self.w * inv)
    }

    /// `Conjugate`.
    pub const fn conjugate(self) -> Self {
        Self::new(-self.x, -self.y, -self.z, self.w)
    }

    /// `Inverse`.
    pub fn inverse(self) -> Self {
        let inv = 1.0 / self.length_squared();
        Self::new(-self.x * inv, -self.y * inv, -self.z * inv, self.w * inv)
    }

    /// `Dot`.
    pub fn dot(self, other: Self) -> f32 {
        self.x * other.x + self.y * other.y + self.z * other.z + self.w * other.w
    }

    /// `Multiply` / `*` (Hamilton product matching `.NET 10`).
    #[allow(clippy::should_implement_trait)]
    pub fn mul(self, other: Self) -> Self {
        let q1x = self.x;
        let q1y = self.y;
        let q1z = self.z;
        let q1w = self.w;
        let q2x = other.x;
        let q2y = other.y;
        let q2z = other.z;
        let q2w = other.w;

        let cx = q1y * q2z - q1z * q2y;
        let cy = q1z * q2x - q1x * q2z;
        let cz = q1x * q2y - q1y * q2x;
        let dot = q1x * q2x + q1y * q2y + q1z * q2z;

        Self::new(
            q1x * q2w + q2x * q1w + cx,
            q1y * q2w + q2y * q1w + cy,
            q1z * q2w + q2z * q1w + cz,
            q1w * q2w - dot,
        )
    }

    /// `Slerp` matching `.NET 10` `Quaternion.Slerp`.
    pub fn slerp(self, other: Self, amount: f32) -> Self {
        const SLERP_EPSILON: f32 = 1e-6;
        let mut cos_omega = self.dot(other);
        let mut flip = false;
        if cos_omega < 0.0 {
            flip = true;
            cos_omega = -cos_omega;
        }
        let (s1, s2) = if cos_omega > (1.0 - SLERP_EPSILON) {
            let s1 = 1.0 - amount;
            let s2 = if flip { -amount } else { amount };
            (s1, s2)
        } else {
            let omega = cos_omega.acos();
            let inv_sin = 1.0 / omega.sin();
            let s1 = ((1.0 - amount) * omega).sin() * inv_sin;
            let s2 = if flip {
                -(amount * omega).sin() * inv_sin
            } else {
                (amount * omega).sin() * inv_sin
            };
            (s1, s2)
        };
        Self::new(
            s1 * self.x + s2 * other.x,
            s1 * self.y + s2 * other.y,
            s1 * self.z + s2 * other.z,
            s1 * self.w + s2 * other.w,
        )
    }

    /// `Lerp` matching `.NET 10` `Quaternion.Lerp`.
    pub fn lerp(self, other: Self, amount: f32) -> Self {
        let t1 = 1.0 - amount;
        let dot = self.dot(other);
        let r = if dot >= 0.0 {
            Self::new(
                t1 * self.x + amount * other.x,
                t1 * self.y + amount * other.y,
                t1 * self.z + amount * other.z,
                t1 * self.w + amount * other.w,
            )
        } else {
            Self::new(
                t1 * self.x - amount * other.x,
                t1 * self.y - amount * other.y,
                t1 * self.z - amount * other.z,
                t1 * self.w - amount * other.w,
            )
        };
        r.normalize()
    }

    /// Formats matching `.NET 10` `Quaternion.ToString()` (`{X:.. Y:.. Z:.. W:..}`).
    pub fn format_default(self) -> String {
        format!(
            "{{X:{} Y:{} Z:{} W:{}}}",
            format_f32_invariant(self.x),
            format_f32_invariant(self.y),
            format_f32_invariant(self.z),
            format_f32_invariant(self.w)
        )
    }
}

/// Pure-safe `System.Numerics.Matrix4x4` stored in row-major order `M11..M44`.
#[must_use]
#[derive(Debug, Clone, Copy)]
pub struct ForgeMat4 {
    /// 16 row-major float elements `[M11..M14, M21..M24, M31..M34, M41..M44]`.
    pub m: [f32; 16],
}

impl ForgeMat4 {
    /// `Matrix4x4.Identity`.
    pub const IDENTITY: Self = Self {
        m: [
            1.0, 0.0, 0.0, 0.0, // row 1
            0.0, 1.0, 0.0, 0.0, // row 2
            0.0, 0.0, 1.0, 0.0, // row 3
            0.0, 0.0, 0.0, 1.0, // row 4
        ],
    };

    /// Constructs a `Matrix4x4` from 16 row-major elements.
    pub const fn new(m: [f32; 16]) -> Self {
        Self { m }
    }

    /// `Matrix4x4.CreateTranslation(x, y, z)`.
    pub const fn create_translation(x: f32, y: f32, z: f32) -> Self {
        Self {
            m: [
                1.0, 0.0, 0.0, 0.0, //
                0.0, 1.0, 0.0, 0.0, //
                0.0, 0.0, 1.0, 0.0, //
                x, y, z, 1.0,
            ],
        }
    }

    /// `Matrix4x4.CreateScale(x, y, z)`.
    pub const fn create_scale(x: f32, y: f32, z: f32) -> Self {
        Self {
            m: [
                x, 0.0, 0.0, 0.0, //
                0.0, y, 0.0, 0.0, //
                0.0, 0.0, z, 0.0, //
                0.0, 0.0, 0.0, 1.0,
            ],
        }
    }

    /// `Matrix4x4.CreateRotationX(radians)`.
    pub fn create_rotation_x(radians: f32) -> Self {
        let c = radians.cos();
        let s = radians.sin();
        Self {
            m: [
                1.0, 0.0, 0.0, 0.0, //
                0.0, c, s, 0.0, //
                0.0, -s, c, 0.0, //
                0.0, 0.0, 0.0, 1.0,
            ],
        }
    }

    /// `Matrix4x4.CreateRotationY(radians)`.
    pub fn create_rotation_y(radians: f32) -> Self {
        let c = radians.cos();
        let s = radians.sin();
        Self {
            m: [
                c, 0.0, -s, 0.0, //
                0.0, 1.0, 0.0, 0.0, //
                s, 0.0, c, 0.0, //
                0.0, 0.0, 0.0, 1.0,
            ],
        }
    }

    /// `Matrix4x4.CreateRotationZ(radians)`.
    pub fn create_rotation_z(radians: f32) -> Self {
        let c = radians.cos();
        let s = radians.sin();
        Self {
            m: [
                c, s, 0.0, 0.0, //
                -s, c, 0.0, 0.0, //
                0.0, 0.0, 1.0, 0.0, //
                0.0, 0.0, 0.0, 1.0,
            ],
        }
    }

    /// `Matrix4x4.CreateFromQuaternion(Quaternion)`.
    pub fn create_from_quaternion(q: ForgeQuat) -> Self {
        let xx = q.x * q.x;
        let yy = q.y * q.y;
        let zz = q.z * q.z;
        let xy = q.x * q.y;
        let wz = q.z * q.w;
        let xz = q.z * q.x;
        let wy = q.y * q.w;
        let yz = q.y * q.z;
        let wx = q.x * q.w;
        Self {
            m: [
                1.0 - 2.0 * (yy + zz),
                2.0 * (xy + wz),
                2.0 * (xz - wy),
                0.0,
                2.0 * (xy - wz),
                1.0 - 2.0 * (zz + xx),
                2.0 * (yz + wx),
                0.0,
                2.0 * (xz + wy),
                2.0 * (yz - wx),
                1.0 - 2.0 * (yy + xx),
                0.0,
                0.0,
                0.0,
                0.0,
                1.0,
            ],
        }
    }

    /// `Matrix4x4.Multiply(Matrix4x4, Matrix4x4)`.
    pub fn multiply(&self, other: &Self) -> Self {
        let mut out = [0.0f32; 16];
        for r in 0..4 {
            for c in 0..4 {
                out[r * 4 + c] = self.m[r * 4] * other.m[c]
                    + self.m[r * 4 + 1] * other.m[4 + c]
                    + self.m[r * 4 + 2] * other.m[8 + c]
                    + self.m[r * 4 + 3] * other.m[12 + c];
            }
        }
        Self { m: out }
    }

    /// `Matrix4x4.Transpose(Matrix4x4)`.
    pub const fn transpose(&self) -> Self {
        let a = &self.m;
        Self {
            m: [
                a[0], a[4], a[8], a[12], //
                a[1], a[5], a[9], a[13], //
                a[2], a[6], a[10], a[14], //
                a[3], a[7], a[11], a[15],
            ],
        }
    }

    /// `Matrix4x4.GetDeterminant()` matching `.NET 10`.
    #[allow(clippy::many_single_char_names)]
    pub fn determinant(&self) -> f32 {
        let [
            a,
            b,
            c,
            d, //
            e,
            f,
            g,
            h, //
            i,
            j,
            k,
            l, //
            m,
            n,
            o,
            p,
        ] = self.m;

        let kp_lo = k * p - l * o;
        let jp_ln = j * p - l * n;
        let jo_kn = j * o - k * n;
        let ip_lm = i * p - l * m;
        let io_km = i * o - k * m;
        let in_jm = i * n - j * m;

        a * (f * kp_lo - g * jp_ln + h * jo_kn) - b * (e * kp_lo - g * ip_lm + h * io_km)
            + c * (e * jp_ln - f * ip_lm + h * in_jm)
            - d * (e * jo_kn - f * io_km + g * in_jm)
    }

    /// `Matrix4x4.Invert(Matrix4x4, out Matrix4x4)` matching `.NET 10`.
    ///
    /// Returns `Some(inverse)` when invertible, or `None` when singular (`.NET` writes all
    /// `f32::NAN` into the `out` parameter in the singular case).
    #[allow(clippy::many_single_char_names)]
    pub fn invert(&self) -> Option<Self> {
        let [
            a,
            b,
            c,
            d, //
            e,
            f,
            g,
            h, //
            i,
            j,
            k,
            l, //
            m,
            n,
            o,
            p,
        ] = self.m;

        let kp_lo = k * p - l * o;
        let jp_ln = j * p - l * n;
        let jo_kn = j * o - k * n;
        let ip_lm = i * p - l * m;
        let io_km = i * o - k * m;
        let in_jm = i * n - j * m;

        let a11 = f * kp_lo - g * jp_ln + h * jo_kn;
        let a12 = -(e * kp_lo - g * ip_lm + h * io_km);
        let a13 = e * jp_ln - f * ip_lm + h * in_jm;
        let a14 = -(e * jo_kn - f * io_km + g * in_jm);

        let det = a * a11 + b * a12 + c * a13 + d * a14;
        if det.abs() < f32::from_bits(1) {
            return None;
        }
        let inv_det = 1.0 / det;

        let gp_ho = g * p - h * o;
        let fp_hn = f * p - h * n;
        let fo_gn = f * o - g * n;
        let ep_hm = e * p - h * m;
        let eo_gm = e * o - g * m;
        let en_fm = e * n - f * m;

        let gl_hk = g * l - h * k;
        let fl_hj = f * l - h * j;
        let fk_gj = f * k - g * j;
        let el_hi = e * l - h * i;
        let ek_gi = e * k - g * i;
        let ej_fi = e * j - f * i;

        Some(Self {
            m: [
                a11 * inv_det,
                -(b * kp_lo - c * jp_ln + d * jo_kn) * inv_det,
                (b * gp_ho - c * fp_hn + d * fo_gn) * inv_det,
                -(b * gl_hk - c * fl_hj + d * fk_gj) * inv_det,
                a12 * inv_det,
                (a * kp_lo - c * ip_lm + d * io_km) * inv_det,
                -(a * gp_ho - c * ep_hm + d * eo_gm) * inv_det,
                (a * gl_hk - c * el_hi + d * ek_gi) * inv_det,
                a13 * inv_det,
                -(a * jp_ln - b * ip_lm + d * in_jm) * inv_det,
                (a * fp_hn - b * ep_hm + d * en_fm) * inv_det,
                -(a * fl_hj - b * el_hi + d * ej_fi) * inv_det,
                a14 * inv_det,
                (a * jo_kn - b * io_km + c * in_jm) * inv_det,
                -(a * fo_gn - b * eo_gm + c * en_fm) * inv_det,
                (a * fk_gj - b * ek_gi + c * ej_fi) * inv_det,
            ],
        })
    }

    /// Returns `true` if this matrix is identically equal to `Matrix4x4.Identity`.
    #[allow(clippy::float_cmp)]
    pub fn is_identity(&self) -> bool {
        self.m == Self::IDENTITY.m
    }

    /// Formats matching `.NET 10` `Matrix4x4.ToString()`.
    pub fn format_default(&self) -> String {
        let f = |idx: usize| format_f32_invariant(self.m[idx]);
        format!(
            "{{ {{M11:{} M12:{} M13:{} M14:{}}} {{M21:{} M22:{} M23:{} M24:{}}} {{M31:{} M32:{} M33:{} M34:{}}} {{M41:{} M42:{} M43:{} M44:{}}} }}",
            f(0),
            f(1),
            f(2),
            f(3),
            f(4),
            f(5),
            f(6),
            f(7),
            f(8),
            f(9),
            f(10),
            f(11),
            f(12),
            f(13),
            f(14),
            f(15),
        )
    }
}

// ============================================================================
// Float Comparison & Hashing Helpers
// ============================================================================

#[allow(clippy::float_cmp)]
fn f64_dotnet_equals(a: f64, b: f64) -> bool {
    a == b || (a.is_nan() && b.is_nan())
}

#[allow(clippy::float_cmp)]
fn f32_dotnet_equals(a: f32, b: f32) -> bool {
    a == b || (a.is_nan() && b.is_nan())
}

fn hash_f64(v: f64) -> i32 {
    let bits = if v == 0.0 {
        0u64
    } else if v.is_nan() {
        f64::NAN.to_bits()
    } else {
        v.to_bits()
    };
    #[allow(clippy::cast_possible_truncation)]
    ((bits ^ (bits >> 32)) as u32).cast_signed()
}

fn hash_f32(v: f32) -> i32 {
    let bits = if v == 0.0 {
        0u32
    } else if v.is_nan() {
        f32::NAN.to_bits()
    } else {
        v.to_bits()
    };
    bits.cast_signed()
}

fn f32_min_vec(a: f32, b: f32) -> f32 {
    if a < b { a } else { b }
}

fn f32_max_vec(a: f32, b: f32) -> f32 {
    if a > b { a } else { b }
}

fn f32_clamp_vec(v: f32, min: f32, max: f32) -> f32 {
    f32_min_vec(f32_max_vec(v, min), max)
}

// ============================================================================
// Heap Instance Allocation & Reading Helpers
// ============================================================================

fn resolve_struct_ref(ctx: &CoreLibContext<'_>, val: CoreValue, name: &str) -> Result<GcRef> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match resolved {
        CoreValue::ObjectRef(r) => Ok(r),
        other => Err(ForgeError::runtime(
            509,
            format!("expected {name} value, found {other}"),
        )),
    }
}

fn read_f64_field(ctx: &CoreLibContext<'_>, r: GcRef, slot: usize) -> Result<f64> {
    match ctx.heap.get_field(r, slot)? {
        ManagedValue::F64(bits) => Ok(f64::from_bits(bits)),
        ManagedValue::F32(bits) => Ok(f64::from(f32::from_bits(bits))),
        other => Err(ForgeError::runtime(
            509,
            format!("expected f64 field at slot {slot}, found {other}"),
        )),
    }
}

fn read_f32_field(ctx: &CoreLibContext<'_>, r: GcRef, slot: usize) -> Result<f32> {
    match ctx.heap.get_field(r, slot)? {
        ManagedValue::F32(bits) => Ok(f32::from_bits(bits)),
        #[allow(clippy::cast_possible_truncation)]
        ManagedValue::F64(bits) => Ok(f64::from_bits(bits) as f32),
        other => Err(ForgeError::runtime(
            509,
            format!("expected f32 field at slot {slot}, found {other}"),
        )),
    }
}

pub(crate) fn read_complex(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<ForgeComplex> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    if resolved == CoreValue::Null {
        return Ok(ForgeComplex::ZERO);
    }
    let r = resolve_struct_ref(ctx, resolved, "Complex")?;
    Ok(ForgeComplex::new(
        read_f64_field(ctx, r, 0)?,
        read_f64_field(ctx, r, 1)?,
    ))
}

pub(crate) fn alloc_complex(
    ctx: &mut CoreLibContext<'_>,
    c: ForgeComplex,
    roots: &[GcRef],
) -> Result<GcRef> {
    ctx.maybe_gc(roots)?;
    ctx.heap.alloc_instance(
        TypeId::COMPLEX,
        vec![
            ManagedValue::from_f64(c.real),
            ManagedValue::from_f64(c.imag),
        ],
    )
}

pub(crate) fn read_vec2(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<ForgeVec2> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    if resolved == CoreValue::Null {
        return Ok(ForgeVec2::new(0.0, 0.0));
    }
    let r = resolve_struct_ref(ctx, resolved, "Vector2")?;
    Ok(ForgeVec2::new(
        read_f32_field(ctx, r, 0)?,
        read_f32_field(ctx, r, 1)?,
    ))
}

pub(crate) fn alloc_vec2(
    ctx: &mut CoreLibContext<'_>,
    v: ForgeVec2,
    roots: &[GcRef],
) -> Result<GcRef> {
    ctx.maybe_gc(roots)?;
    ctx.heap.alloc_instance(
        TypeId::VECTOR2,
        vec![ManagedValue::from_f32(v.x), ManagedValue::from_f32(v.y)],
    )
}

pub(crate) fn read_vec3(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<ForgeVec3> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    if resolved == CoreValue::Null {
        return Ok(ForgeVec3::new(0.0, 0.0, 0.0));
    }
    let r = resolve_struct_ref(ctx, resolved, "Vector3")?;
    Ok(ForgeVec3::new(
        read_f32_field(ctx, r, 0)?,
        read_f32_field(ctx, r, 1)?,
        read_f32_field(ctx, r, 2)?,
    ))
}

pub(crate) fn alloc_vec3(
    ctx: &mut CoreLibContext<'_>,
    v: ForgeVec3,
    roots: &[GcRef],
) -> Result<GcRef> {
    ctx.maybe_gc(roots)?;
    ctx.heap.alloc_instance(
        TypeId::VECTOR3,
        vec![
            ManagedValue::from_f32(v.x),
            ManagedValue::from_f32(v.y),
            ManagedValue::from_f32(v.z),
        ],
    )
}

pub(crate) fn read_vec4(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<ForgeVec4> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    if resolved == CoreValue::Null {
        return Ok(ForgeVec4::new(0.0, 0.0, 0.0, 0.0));
    }
    let r = resolve_struct_ref(ctx, resolved, "Vector4")?;
    Ok(ForgeVec4::new(
        read_f32_field(ctx, r, 0)?,
        read_f32_field(ctx, r, 1)?,
        read_f32_field(ctx, r, 2)?,
        read_f32_field(ctx, r, 3)?,
    ))
}

pub(crate) fn alloc_vec4(
    ctx: &mut CoreLibContext<'_>,
    v: ForgeVec4,
    roots: &[GcRef],
) -> Result<GcRef> {
    ctx.maybe_gc(roots)?;
    ctx.heap.alloc_instance(
        TypeId::VECTOR4,
        vec![
            ManagedValue::from_f32(v.x),
            ManagedValue::from_f32(v.y),
            ManagedValue::from_f32(v.z),
            ManagedValue::from_f32(v.w),
        ],
    )
}

pub(crate) fn read_mat4(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<ForgeMat4> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    if resolved == CoreValue::Null {
        return Ok(ForgeMat4::new([0.0; 16]));
    }
    let r = resolve_struct_ref(ctx, resolved, "Matrix4x4")?;
    let mut m = [0.0f32; 16];
    for (slot, item) in m.iter_mut().enumerate() {
        *item = read_f32_field(ctx, r, slot)?;
    }
    Ok(ForgeMat4::new(m))
}

pub(crate) fn alloc_mat4(
    ctx: &mut CoreLibContext<'_>,
    mat: ForgeMat4,
    roots: &[GcRef],
) -> Result<GcRef> {
    ctx.maybe_gc(roots)?;
    let fields = mat.m.iter().map(|&v| ManagedValue::from_f32(v)).collect();
    ctx.heap.alloc_instance(TypeId::MATRIX4X4, fields)
}

pub(crate) fn read_quat(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<ForgeQuat> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    if resolved == CoreValue::Null {
        return Ok(ForgeQuat::ZERO);
    }
    let r = resolve_struct_ref(ctx, resolved, "Quaternion")?;
    Ok(ForgeQuat::new(
        read_f32_field(ctx, r, 0)?,
        read_f32_field(ctx, r, 1)?,
        read_f32_field(ctx, r, 2)?,
        read_f32_field(ctx, r, 3)?,
    ))
}

pub(crate) fn alloc_quat(
    ctx: &mut CoreLibContext<'_>,
    q: ForgeQuat,
    roots: &[GcRef],
) -> Result<GcRef> {
    ctx.maybe_gc(roots)?;
    ctx.heap.alloc_instance(
        TypeId::QUATERNION,
        vec![
            ManagedValue::from_f32(q.x),
            ManagedValue::from_f32(q.y),
            ManagedValue::from_f32(q.z),
            ManagedValue::from_f32(q.w),
        ],
    )
}

/// Formats a `HeapObject::Instance` representing one of the `System.Numerics` structs
/// (`Complex`, `Vector2`, `Vector3`, `Vector4`, `Matrix4x4`, `Quaternion`) for `ToString()`.
pub(crate) fn format_numerics_instance(type_id: TypeId, fields: &[ManagedValue]) -> Option<String> {
    match type_id {
        TypeId::COMPLEX if fields.len() == 2 => {
            let r = fields[0].as_f64().unwrap_or(0.0);
            let i = fields[1].as_f64().unwrap_or(0.0);
            Some(ForgeComplex::new(r, i).format_default())
        }
        TypeId::VECTOR2 if fields.len() == 2 => {
            let x = fields[0].as_f32().unwrap_or(0.0);
            let y = fields[1].as_f32().unwrap_or(0.0);
            Some(ForgeVec2::new(x, y).format_default())
        }
        TypeId::VECTOR3 if fields.len() == 3 => {
            let x = fields[0].as_f32().unwrap_or(0.0);
            let y = fields[1].as_f32().unwrap_or(0.0);
            let z = fields[2].as_f32().unwrap_or(0.0);
            Some(ForgeVec3::new(x, y, z).format_default())
        }
        TypeId::VECTOR4 if fields.len() == 4 => {
            let x = fields[0].as_f32().unwrap_or(0.0);
            let y = fields[1].as_f32().unwrap_or(0.0);
            let z = fields[2].as_f32().unwrap_or(0.0);
            let w = fields[3].as_f32().unwrap_or(0.0);
            Some(ForgeVec4::new(x, y, z, w).format_default())
        }
        TypeId::QUATERNION if fields.len() == 4 => {
            let x = fields[0].as_f32().unwrap_or(0.0);
            let y = fields[1].as_f32().unwrap_or(0.0);
            let z = fields[2].as_f32().unwrap_or(0.0);
            let w = fields[3].as_f32().unwrap_or(0.0);
            Some(ForgeQuat::new(x, y, z, w).format_default())
        }
        TypeId::MATRIX4X4 if fields.len() == 16 => {
            let mut m = [0.0f32; 16];
            for (i, slot) in m.iter_mut().enumerate() {
                *slot = fields[i].as_f32().unwrap_or(0.0);
            }
            Some(ForgeMat4::new(m).format_default())
        }
        _ => None,
    }
}

fn extract_format_spec(
    ctx: &CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Option<String> {
    if sig.params.first() == Some(&ElementType::String)
        && let Some(CoreValue::ObjectRef(r)) = args.first().copied()
    {
        return ctx.heap.get_string(r).ok().map(str::to_owned);
    }
    None
}

fn format_f32_with_opt_spec(
    ctx: &mut CoreLibContext<'_>,
    v: f32,
    spec: Option<&str>,
) -> Result<String> {
    match spec {
        Some(s) if !s.is_empty() => {
            format_value_with_spec(ctx, CoreValue::from_f32(v), Some(&ElementType::R4), Some(s))
        }
        _ => Ok(format_f32_invariant(v)),
    }
}

fn format_f64_with_opt_spec(
    ctx: &mut CoreLibContext<'_>,
    v: f64,
    spec: Option<&str>,
) -> Result<String> {
    match spec {
        Some(s) if !s.is_empty() => {
            format_value_with_spec(ctx, CoreValue::from_f64(v), Some(&ElementType::R8), Some(s))
        }
        _ => Ok(format_f64_invariant(v)),
    }
}

// ============================================================================
// System.Numerics.Complex Dispatch
// ============================================================================

pub(crate) fn dispatch_complex_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [ElementType::R8, ElementType::R8] => {
            let real = require_arg(args, 0)?.expect_f64("Complex..ctor(double, double)")?;
            let imag = require_arg(args, 1)?.expect_f64("Complex..ctor(double, double)")?;
            let r = alloc_complex(ctx, ForgeComplex::new(real, imag), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_complex_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == ".ctor" {
        let target = receiver.expect_byref("Complex..ctor")?;
        let outcome = dispatch_complex_ctor(ctx, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let roots = collect_roots(Some(receiver), args);
    let c = read_complex(ctx, receiver)?;
    match (method_name, sig.params.len()) {
        ("get_Real", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(c.real)))),
        ("get_Imaginary", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(c.imag)))),
        ("get_Magnitude", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(c.abs())))),
        ("get_Phase", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(
            c.phase(),
        )))),
        ("Equals", 1) => {
            let arg = require_arg(args, 0)?;
            let eq = if sig.params.first() == Some(&ElementType::Object) {
                match arg {
                    CoreValue::ObjectRef(r)
                        if ctx.heap.object_type_id(r).ok() == Some(TypeId::COMPLEX) =>
                    {
                        c.dotnet_equals(read_complex(ctx, arg)?)
                    }
                    _ => false,
                }
            } else {
                c.dotnet_equals(read_complex(ctx, arg)?)
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            c.hash_code(),
        )))),
        ("ToString", 0..=2) => {
            let spec = extract_format_spec(ctx, sig, args);
            let s_real = format_f64_with_opt_spec(ctx, c.real, spec.as_deref())?;
            let s_imag = format_f64_with_opt_spec(ctx, c.imag, spec.as_deref())?;
            ctx.maybe_gc(&roots)?;
            let str_ref = ctx.heap.alloc_string(format!("<{s_real}; {s_imag}>"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_complex_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("get_Zero", []) => {
            let r = alloc_complex(ctx, ForgeComplex::ZERO, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_One", []) => {
            let r = alloc_complex(ctx, ForgeComplex::ONE, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_ImaginaryOne", []) => {
            let r = alloc_complex(ctx, ForgeComplex::IMAGINARY_ONE, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_NaN", []) => {
            let r = alloc_complex(ctx, ForgeComplex::NAN, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_Infinity", []) => {
            let r = alloc_complex(ctx, ForgeComplex::INFINITY, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("FromPolarCoordinates", [ElementType::R8, ElementType::R8]) => {
            let mag = require_arg(args, 0)?.expect_f64("Complex.FromPolarCoordinates mag")?;
            let phase = require_arg(args, 1)?.expect_f64("Complex.FromPolarCoordinates phase")?;
            let r = alloc_complex(ctx, ForgeComplex::from_polar(mag, phase), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Abs", [_]) => {
            let c = read_complex(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(c.abs()))))
        }
        ("Conjugate", [_]) => {
            let c = read_complex(ctx, require_arg(args, 0)?)?;
            let r = alloc_complex(ctx, c.conjugate(), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Reciprocal", [_]) => {
            let c = read_complex(ctx, require_arg(args, 0)?)?;
            let r = alloc_complex(ctx, c.reciprocal(), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Sqrt", [_]) => {
            let c = read_complex(ctx, require_arg(args, 0)?)?;
            let r = alloc_complex(ctx, c.sqrt(), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Exp", [_]) => {
            let c = read_complex(ctx, require_arg(args, 0)?)?;
            let r = alloc_complex(ctx, c.exp(), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Log", [_]) => {
            let c = read_complex(ctx, require_arg(args, 0)?)?;
            let r = alloc_complex(ctx, c.ln(), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Log", [_, ElementType::R8]) => {
            let c = read_complex(ctx, require_arg(args, 0)?)?;
            let base = require_arg(args, 1)?.expect_f64("Complex.Log(Complex, double)")?;
            let r = alloc_complex(ctx, c.log_base(base), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Log10", [_]) => {
            let c = read_complex(ctx, require_arg(args, 0)?)?;
            let r = alloc_complex(ctx, c.log_base(10.0), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Pow", [_, ElementType::R8]) => {
            let c = read_complex(ctx, require_arg(args, 0)?)?;
            let p = require_arg(args, 1)?.expect_f64("Complex.Pow(Complex, double)")?;
            let r = alloc_complex(ctx, c.pow(ForgeComplex::new(p, 0.0)), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Pow", [_, _]) => {
            let c = read_complex(ctx, require_arg(args, 0)?)?;
            let p = read_complex(ctx, require_arg(args, 1)?)?;
            let r = alloc_complex(ctx, c.pow(p), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Negate" | "op_UnaryNegation", [_]) => {
            let c = read_complex(ctx, require_arg(args, 0)?)?;
            let r = alloc_complex(ctx, c.negate(), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("op_UnaryPlus", [_]) => {
            let c = read_complex(ctx, require_arg(args, 0)?)?;
            let r = alloc_complex(ctx, c, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Add" | "op_Addition", [p0, p1]) => {
            let a = read_complex_or_real(ctx, require_arg(args, 0)?, p0)?;
            let b = read_complex_or_real(ctx, require_arg(args, 1)?, p1)?;
            let r = alloc_complex(ctx, a.add(b), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Subtract" | "op_Subtraction", [p0, p1]) => {
            let a = read_complex_or_real(ctx, require_arg(args, 0)?, p0)?;
            let b = read_complex_or_real(ctx, require_arg(args, 1)?, p1)?;
            let r = alloc_complex(ctx, a.sub(b), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Multiply" | "op_Multiply", [p0, p1]) => {
            let a = read_complex_or_real(ctx, require_arg(args, 0)?, p0)?;
            let b = read_complex_or_real(ctx, require_arg(args, 1)?, p1)?;
            let r = alloc_complex(ctx, a.mul(b), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Divide" | "op_Division", [p0, p1]) => {
            let a = read_complex_or_real(ctx, require_arg(args, 0)?, p0)?;
            let b = read_complex_or_real(ctx, require_arg(args, 1)?, p1)?;
            let r = alloc_complex(ctx, a.div(b), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("op_Equality", [_, _]) => {
            let a = read_complex(ctx, require_arg(args, 0)?)?;
            let b = read_complex(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a.op_eq(b),
            )))))
        }
        ("op_Inequality", [_, _]) => {
            let a = read_complex(ctx, require_arg(args, 0)?)?;
            let b = read_complex(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                !a.op_eq(b),
            )))))
        }
        ("op_Implicit", [p0]) => {
            let c = read_complex_or_real(ctx, require_arg(args, 0)?, p0)?;
            let r = alloc_complex(ctx, c, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn read_complex_or_real(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
    ty: &ElementType,
) -> Result<ForgeComplex> {
    match ty {
        ElementType::R8 => Ok(ForgeComplex::new(
            val.expect_f64("Complex double arg")?,
            0.0,
        )),
        ElementType::R4 => Ok(ForgeComplex::new(
            f64::from(val.expect_f32("Complex float arg")?),
            0.0,
        )),
        ElementType::I1 | ElementType::I2 | ElementType::I4 => Ok(ForgeComplex::new(
            f64::from(val.expect_i32("Complex int arg")?),
            0.0,
        )),
        ElementType::U1 | ElementType::U2 | ElementType::U4 => Ok(ForgeComplex::new(
            f64::from(val.expect_i32("Complex uint arg")?.cast_unsigned()),
            0.0,
        )),
        #[allow(clippy::cast_precision_loss)]
        ElementType::I8 => Ok(ForgeComplex::new(
            val.expect_i64("Complex long arg")? as f64,
            0.0,
        )),
        #[allow(clippy::cast_precision_loss)]
        ElementType::U8 => Ok(ForgeComplex::new(
            val.expect_i64("Complex ulong arg")?.cast_unsigned() as f64,
            0.0,
        )),
        _ => read_complex(ctx, val),
    }
}

// ============================================================================
// System.Numerics.Vector2 Dispatch
// ============================================================================

pub(crate) fn dispatch_vec2_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [ElementType::R4] => {
            let v = require_arg(args, 0)?.expect_f32("Vector2..ctor(float)")?;
            let r = alloc_vec2(ctx, ForgeVec2::new(v, v), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [ElementType::R4, ElementType::R4] => {
            let x = require_arg(args, 0)?.expect_f32("Vector2..ctor(float, float)")?;
            let y = require_arg(args, 1)?.expect_f32("Vector2..ctor(float, float)")?;
            let r = alloc_vec2(ctx, ForgeVec2::new(x, y), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_vec2_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == ".ctor" {
        let target = receiver.expect_byref("Vector2..ctor")?;
        let outcome = dispatch_vec2_ctor(ctx, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let roots = collect_roots(Some(receiver), args);
    let v = read_vec2(ctx, receiver)?;
    match (method_name, sig.params.len()) {
        ("Length", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
            v.length(),
        )))),
        ("LengthSquared", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
            v.length_squared(),
        )))),
        ("Equals", 1) => {
            let arg = require_arg(args, 0)?;
            let eq = if sig.params.first() == Some(&ElementType::Object) {
                match arg {
                    CoreValue::ObjectRef(r)
                        if ctx.heap.object_type_id(r).ok() == Some(TypeId::VECTOR2) =>
                    {
                        let o = read_vec2(ctx, arg)?;
                        f32_dotnet_equals(v.x, o.x) && f32_dotnet_equals(v.y, o.y)
                    }
                    _ => false,
                }
            } else {
                let o = read_vec2(ctx, arg)?;
                f32_dotnet_equals(v.x, o.x) && f32_dotnet_equals(v.y, o.y)
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 0) => {
            let h = hash_f32(v.x).wrapping_mul(31).wrapping_add(hash_f32(v.y));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(h))))
        }
        ("ToString", 0..=2) => {
            let spec = extract_format_spec(ctx, sig, args);
            let sx = format_f32_with_opt_spec(ctx, v.x, spec.as_deref())?;
            let sy = format_f32_with_opt_spec(ctx, v.y, spec.as_deref())?;
            ctx.maybe_gc(&roots)?;
            let str_ref = ctx.heap.alloc_string(format!("<{sx}, {sy}>"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines, clippy::float_cmp)]
pub(crate) fn dispatch_vec2_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("get_Zero", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_vec2(ctx, ForgeVec2::new(0.0, 0.0), &roots)?,
        )))),
        ("get_One", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_vec2(ctx, ForgeVec2::new(1.0, 1.0), &roots)?,
        )))),
        ("get_UnitX", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_vec2(ctx, ForgeVec2::new(1.0, 0.0), &roots)?,
        )))),
        ("get_UnitY", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_vec2(ctx, ForgeVec2::new(0.0, 1.0), &roots)?,
        )))),
        ("Dot", [_, _]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            let b = read_vec2(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
                a.dot(b),
            ))))
        }
        ("Distance", [_, _]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            let b = read_vec2(ctx, require_arg(args, 1)?)?;
            let d = ForgeVec2::new(a.x - b.x, a.y - b.y).length();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(d))))
        }
        ("DistanceSquared", [_, _]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            let b = read_vec2(ctx, require_arg(args, 1)?)?;
            let d = ForgeVec2::new(a.x - b.x, a.y - b.y).length_squared();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(d))))
        }
        ("Normalize", [_]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, a.normalize(), &roots)?,
            ))))
        }
        ("Lerp", [_, _, ElementType::R4]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            let b = read_vec2(ctx, require_arg(args, 1)?)?;
            let t = require_arg(args, 2)?.expect_f32("Vector2.Lerp amount")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, a.lerp(b, t), &roots)?,
            ))))
        }
        ("Clamp", [_, _, _]) => {
            let v = read_vec2(ctx, require_arg(args, 0)?)?;
            let min = read_vec2(ctx, require_arg(args, 1)?)?;
            let max = read_vec2(ctx, require_arg(args, 2)?)?;
            let res = ForgeVec2::new(
                f32_clamp_vec(v.x, min.x, max.x),
                f32_clamp_vec(v.y, min.y, max.y),
            );
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, res, &roots)?,
            ))))
        }
        ("Min", [_, _]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            let b = read_vec2(ctx, require_arg(args, 1)?)?;
            let res = ForgeVec2::new(f32_min_vec(a.x, b.x), f32_min_vec(a.y, b.y));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, res, &roots)?,
            ))))
        }
        ("Max", [_, _]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            let b = read_vec2(ctx, require_arg(args, 1)?)?;
            let res = ForgeVec2::new(f32_max_vec(a.x, b.x), f32_max_vec(a.y, b.y));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, res, &roots)?,
            ))))
        }
        ("Abs", [_]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            let res = ForgeVec2::new(a.x.abs(), a.y.abs());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, res, &roots)?,
            ))))
        }
        ("SquareRoot", [_]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            let res = ForgeVec2::new(a.x.sqrt(), a.y.sqrt());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, res, &roots)?,
            ))))
        }
        ("Negate" | "op_UnaryNegation", [_]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            let res = ForgeVec2::new(-a.x, -a.y);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, res, &roots)?,
            ))))
        }
        ("Reflect", [_, _]) => {
            let v = read_vec2(ctx, require_arg(args, 0)?)?;
            let n = read_vec2(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, v.reflect(n), &roots)?,
            ))))
        }
        ("Add" | "op_Addition", [_, _]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            let b = read_vec2(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, ForgeVec2::new(a.x + b.x, a.y + b.y), &roots)?,
            ))))
        }
        ("Subtract" | "op_Subtraction", [_, _]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            let b = read_vec2(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, ForgeVec2::new(a.x - b.x, a.y - b.y), &roots)?,
            ))))
        }
        ("Multiply" | "op_Multiply", [ElementType::R4, _]) => {
            let s = require_arg(args, 0)?.expect_f32("Vector2 * scalar")?;
            let v = read_vec2(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, ForgeVec2::new(s * v.x, s * v.y), &roots)?,
            ))))
        }
        ("Multiply" | "op_Multiply", [_, ElementType::R4]) => {
            let v = read_vec2(ctx, require_arg(args, 0)?)?;
            let s = require_arg(args, 1)?.expect_f32("Vector2 * scalar")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, ForgeVec2::new(v.x * s, v.y * s), &roots)?,
            ))))
        }
        ("Multiply" | "op_Multiply", [_, _]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            let b = read_vec2(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, ForgeVec2::new(a.x * b.x, a.y * b.y), &roots)?,
            ))))
        }
        ("Divide" | "op_Division", [_, ElementType::R4]) => {
            let v = read_vec2(ctx, require_arg(args, 0)?)?;
            let s = require_arg(args, 1)?.expect_f32("Vector2 / scalar")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, ForgeVec2::new(v.x / s, v.y / s), &roots)?,
            ))))
        }
        ("Divide" | "op_Division", [_, _]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            let b = read_vec2(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, ForgeVec2::new(a.x / b.x, a.y / b.y), &roots)?,
            ))))
        }
        ("op_Equality", [_, _]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            let b = read_vec2(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a.x == b.x && a.y == b.y,
            )))))
        }
        ("op_Inequality", [_, _]) => {
            let a = read_vec2(ctx, require_arg(args, 0)?)?;
            let b = read_vec2(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a.x != b.x || a.y != b.y,
            )))))
        }
        ("Transform", [_, _]) => {
            let v = read_vec2(ctx, require_arg(args, 0)?)?;
            let xform_arg = require_arg(args, 1)?;
            let r1 = resolve_struct_ref(ctx, xform_arg, "Matrix4x4/Quaternion")?;
            let res = match ctx.heap.object_type_id(r1)? {
                TypeId::MATRIX4X4 => {
                    let m = read_mat4(ctx, xform_arg)?;
                    ForgeVec2::new(
                        v.x * m.m[0] + v.y * m.m[4] + m.m[12],
                        v.x * m.m[1] + v.y * m.m[5] + m.m[13],
                    )
                }
                TypeId::QUATERNION => {
                    let q = read_quat(ctx, xform_arg)?;
                    let v3 = ForgeVec3::new(v.x, v.y, 0.0).transform_quaternion(q);
                    ForgeVec2::new(v3.x, v3.y)
                }
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec2(ctx, res, &roots)?,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Numerics.Vector3 Dispatch
// ============================================================================

pub(crate) fn dispatch_vec3_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [ElementType::R4] => {
            let v = require_arg(args, 0)?.expect_f32("Vector3..ctor(float)")?;
            let r = alloc_vec3(ctx, ForgeVec3::new(v, v, v), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [ElementType::R4, ElementType::R4, ElementType::R4] => {
            let x = require_arg(args, 0)?.expect_f32("Vector3..ctor(float, float, float)")?;
            let y = require_arg(args, 1)?.expect_f32("Vector3..ctor(float, float, float)")?;
            let z = require_arg(args, 2)?.expect_f32("Vector3..ctor(float, float, float)")?;
            let r = alloc_vec3(ctx, ForgeVec3::new(x, y, z), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [ElementType::ValueType(_), ElementType::R4] => {
            let v2 = read_vec2(ctx, require_arg(args, 0)?)?;
            let z = require_arg(args, 1)?.expect_f32("Vector3..ctor(Vector2, float)")?;
            let r = alloc_vec3(ctx, ForgeVec3::new(v2.x, v2.y, z), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_vec3_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == ".ctor" {
        let target = receiver.expect_byref("Vector3..ctor")?;
        let outcome = dispatch_vec3_ctor(ctx, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let roots = collect_roots(Some(receiver), args);
    let v = read_vec3(ctx, receiver)?;
    match (method_name, sig.params.len()) {
        ("Length", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
            v.length(),
        )))),
        ("LengthSquared", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
            v.length_squared(),
        )))),
        ("Equals", 1) => {
            let arg = require_arg(args, 0)?;
            let eq = if sig.params.first() == Some(&ElementType::Object) {
                match arg {
                    CoreValue::ObjectRef(r)
                        if ctx.heap.object_type_id(r).ok() == Some(TypeId::VECTOR3) =>
                    {
                        let o = read_vec3(ctx, arg)?;
                        f32_dotnet_equals(v.x, o.x)
                            && f32_dotnet_equals(v.y, o.y)
                            && f32_dotnet_equals(v.z, o.z)
                    }
                    _ => false,
                }
            } else {
                let o = read_vec3(ctx, arg)?;
                f32_dotnet_equals(v.x, o.x)
                    && f32_dotnet_equals(v.y, o.y)
                    && f32_dotnet_equals(v.z, o.z)
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 0) => {
            let h = hash_f32(v.x)
                .wrapping_mul(31)
                .wrapping_add(hash_f32(v.y))
                .wrapping_mul(31)
                .wrapping_add(hash_f32(v.z));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(h))))
        }
        ("ToString", 0..=2) => {
            let spec = extract_format_spec(ctx, sig, args);
            let sx = format_f32_with_opt_spec(ctx, v.x, spec.as_deref())?;
            let sy = format_f32_with_opt_spec(ctx, v.y, spec.as_deref())?;
            let sz = format_f32_with_opt_spec(ctx, v.z, spec.as_deref())?;
            ctx.maybe_gc(&roots)?;
            let str_ref = ctx.heap.alloc_string(format!("<{sx}, {sy}, {sz}>"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines, clippy::float_cmp)]
pub(crate) fn dispatch_vec3_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("get_Zero", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_vec3(ctx, ForgeVec3::new(0.0, 0.0, 0.0), &roots)?,
        )))),
        ("get_One", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_vec3(ctx, ForgeVec3::new(1.0, 1.0, 1.0), &roots)?,
        )))),
        ("get_UnitX", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_vec3(ctx, ForgeVec3::new(1.0, 0.0, 0.0), &roots)?,
        )))),
        ("get_UnitY", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_vec3(ctx, ForgeVec3::new(0.0, 1.0, 0.0), &roots)?,
        )))),
        ("get_UnitZ", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_vec3(ctx, ForgeVec3::new(0.0, 0.0, 1.0), &roots)?,
        )))),
        ("Dot", [_, _]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let b = read_vec3(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
                a.dot(b),
            ))))
        }
        ("Cross", [_, _]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let b = read_vec3(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, a.cross(b), &roots)?,
            ))))
        }
        ("Distance", [_, _]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let b = read_vec3(ctx, require_arg(args, 1)?)?;
            let d = ForgeVec3::new(a.x - b.x, a.y - b.y, a.z - b.z).length();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(d))))
        }
        ("DistanceSquared", [_, _]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let b = read_vec3(ctx, require_arg(args, 1)?)?;
            let d = ForgeVec3::new(a.x - b.x, a.y - b.y, a.z - b.z).length_squared();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(d))))
        }
        ("Normalize", [_]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, a.normalize(), &roots)?,
            ))))
        }
        ("Lerp", [_, _, ElementType::R4]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let b = read_vec3(ctx, require_arg(args, 1)?)?;
            let t = require_arg(args, 2)?.expect_f32("Vector3.Lerp amount")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, a.lerp(b, t), &roots)?,
            ))))
        }
        ("Clamp", [_, _, _]) => {
            let v = read_vec3(ctx, require_arg(args, 0)?)?;
            let min = read_vec3(ctx, require_arg(args, 1)?)?;
            let max = read_vec3(ctx, require_arg(args, 2)?)?;
            let res = ForgeVec3::new(
                f32_clamp_vec(v.x, min.x, max.x),
                f32_clamp_vec(v.y, min.y, max.y),
                f32_clamp_vec(v.z, min.z, max.z),
            );
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, res, &roots)?,
            ))))
        }
        ("Min", [_, _]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let b = read_vec3(ctx, require_arg(args, 1)?)?;
            let res = ForgeVec3::new(
                f32_min_vec(a.x, b.x),
                f32_min_vec(a.y, b.y),
                f32_min_vec(a.z, b.z),
            );
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, res, &roots)?,
            ))))
        }
        ("Max", [_, _]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let b = read_vec3(ctx, require_arg(args, 1)?)?;
            let res = ForgeVec3::new(
                f32_max_vec(a.x, b.x),
                f32_max_vec(a.y, b.y),
                f32_max_vec(a.z, b.z),
            );
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, res, &roots)?,
            ))))
        }
        ("Abs", [_]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let res = ForgeVec3::new(a.x.abs(), a.y.abs(), a.z.abs());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, res, &roots)?,
            ))))
        }
        ("SquareRoot", [_]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let res = ForgeVec3::new(a.x.sqrt(), a.y.sqrt(), a.z.sqrt());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, res, &roots)?,
            ))))
        }
        ("Negate" | "op_UnaryNegation", [_]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let res = ForgeVec3::new(-a.x, -a.y, -a.z);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, res, &roots)?,
            ))))
        }
        ("Reflect", [_, _]) => {
            let v = read_vec3(ctx, require_arg(args, 0)?)?;
            let n = read_vec3(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, v.reflect(n), &roots)?,
            ))))
        }
        ("Add" | "op_Addition", [_, _]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let b = read_vec3(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, ForgeVec3::new(a.x + b.x, a.y + b.y, a.z + b.z), &roots)?,
            ))))
        }
        ("Subtract" | "op_Subtraction", [_, _]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let b = read_vec3(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, ForgeVec3::new(a.x - b.x, a.y - b.y, a.z - b.z), &roots)?,
            ))))
        }
        ("Multiply" | "op_Multiply", [ElementType::R4, _]) => {
            let s = require_arg(args, 0)?.expect_f32("Vector3 * scalar")?;
            let v = read_vec3(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, ForgeVec3::new(s * v.x, s * v.y, s * v.z), &roots)?,
            ))))
        }
        ("Multiply" | "op_Multiply", [_, ElementType::R4]) => {
            let v = read_vec3(ctx, require_arg(args, 0)?)?;
            let s = require_arg(args, 1)?.expect_f32("Vector3 * scalar")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, ForgeVec3::new(v.x * s, v.y * s, v.z * s), &roots)?,
            ))))
        }
        ("Multiply" | "op_Multiply", [_, _]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let b = read_vec3(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, ForgeVec3::new(a.x * b.x, a.y * b.y, a.z * b.z), &roots)?,
            ))))
        }
        ("Divide" | "op_Division", [_, ElementType::R4]) => {
            let v = read_vec3(ctx, require_arg(args, 0)?)?;
            let s = require_arg(args, 1)?.expect_f32("Vector3 / scalar")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, ForgeVec3::new(v.x / s, v.y / s, v.z / s), &roots)?,
            ))))
        }
        ("Divide" | "op_Division", [_, _]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let b = read_vec3(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, ForgeVec3::new(a.x / b.x, a.y / b.y, a.z / b.z), &roots)?,
            ))))
        }
        ("op_Equality", [_, _]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let b = read_vec3(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a.x == b.x && a.y == b.y && a.z == b.z,
            )))))
        }
        ("op_Inequality", [_, _]) => {
            let a = read_vec3(ctx, require_arg(args, 0)?)?;
            let b = read_vec3(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a.x != b.x || a.y != b.y || a.z != b.z,
            )))))
        }
        ("Transform", [_, _]) => {
            let v = read_vec3(ctx, require_arg(args, 0)?)?;
            let xform_arg = require_arg(args, 1)?;
            let r1 = resolve_struct_ref(ctx, xform_arg, "Matrix4x4/Quaternion")?;
            let res = match ctx.heap.object_type_id(r1)? {
                TypeId::MATRIX4X4 => {
                    let m = read_mat4(ctx, xform_arg)?;
                    v.transform_matrix(&m)
                }
                TypeId::QUATERNION => {
                    let q = read_quat(ctx, xform_arg)?;
                    v.transform_quaternion(q)
                }
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, res, &roots)?,
            ))))
        }
        ("TransformNormal", [_, _]) => {
            let v = read_vec3(ctx, require_arg(args, 0)?)?;
            let m = read_mat4(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec3(ctx, v.transform_normal(&m), &roots)?,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Numerics.Vector4 Dispatch
// ============================================================================

pub(crate) fn dispatch_vec4_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [ElementType::R4] => {
            let v = require_arg(args, 0)?.expect_f32("Vector4..ctor(float)")?;
            let r = alloc_vec4(ctx, ForgeVec4::new(v, v, v, v), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [
            ElementType::R4,
            ElementType::R4,
            ElementType::R4,
            ElementType::R4,
        ] => {
            let x = require_arg(args, 0)?.expect_f32("Vector4..ctor x")?;
            let y = require_arg(args, 1)?.expect_f32("Vector4..ctor y")?;
            let z = require_arg(args, 2)?.expect_f32("Vector4..ctor z")?;
            let w = require_arg(args, 3)?.expect_f32("Vector4..ctor w")?;
            let inst = alloc_vec4(ctx, ForgeVec4::new(x, y, z, w), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(inst))))
        }
        [ElementType::ValueType(_), ElementType::R4, ElementType::R4] => {
            let v2 = read_vec2(ctx, require_arg(args, 0)?)?;
            let z = require_arg(args, 1)?.expect_f32("Vector4..ctor(Vector2, float, float) z")?;
            let w = require_arg(args, 2)?.expect_f32("Vector4..ctor(Vector2, float, float) w")?;
            let r = alloc_vec4(ctx, ForgeVec4::new(v2.x, v2.y, z, w), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [ElementType::ValueType(_), ElementType::R4] => {
            let v3 = read_vec3(ctx, require_arg(args, 0)?)?;
            let w = require_arg(args, 1)?.expect_f32("Vector4..ctor(Vector3, float) w")?;
            let r = alloc_vec4(ctx, ForgeVec4::new(v3.x, v3.y, v3.z, w), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_vec4_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == ".ctor" {
        let target = receiver.expect_byref("Vector4..ctor")?;
        let outcome = dispatch_vec4_ctor(ctx, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let roots = collect_roots(Some(receiver), args);
    let v = read_vec4(ctx, receiver)?;
    match (method_name, sig.params.len()) {
        ("Length", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
            v.length(),
        )))),
        ("LengthSquared", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
            v.length_squared(),
        )))),
        ("Equals", 1) => {
            let arg = require_arg(args, 0)?;
            let eq = if sig.params.first() == Some(&ElementType::Object) {
                match arg {
                    CoreValue::ObjectRef(r)
                        if ctx.heap.object_type_id(r).ok() == Some(TypeId::VECTOR4) =>
                    {
                        let o = read_vec4(ctx, arg)?;
                        f32_dotnet_equals(v.x, o.x)
                            && f32_dotnet_equals(v.y, o.y)
                            && f32_dotnet_equals(v.z, o.z)
                            && f32_dotnet_equals(v.w, o.w)
                    }
                    _ => false,
                }
            } else {
                let o = read_vec4(ctx, arg)?;
                f32_dotnet_equals(v.x, o.x)
                    && f32_dotnet_equals(v.y, o.y)
                    && f32_dotnet_equals(v.z, o.z)
                    && f32_dotnet_equals(v.w, o.w)
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 0) => {
            let h = hash_f32(v.x)
                .wrapping_mul(31)
                .wrapping_add(hash_f32(v.y))
                .wrapping_mul(31)
                .wrapping_add(hash_f32(v.z))
                .wrapping_mul(31)
                .wrapping_add(hash_f32(v.w));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(h))))
        }
        ("ToString", 0..=2) => {
            let spec = extract_format_spec(ctx, sig, args);
            let sx = format_f32_with_opt_spec(ctx, v.x, spec.as_deref())?;
            let sy = format_f32_with_opt_spec(ctx, v.y, spec.as_deref())?;
            let sz = format_f32_with_opt_spec(ctx, v.z, spec.as_deref())?;
            let sw = format_f32_with_opt_spec(ctx, v.w, spec.as_deref())?;
            ctx.maybe_gc(&roots)?;
            let str_ref = ctx.heap.alloc_string(format!("<{sx}, {sy}, {sz}, {sw}>"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines, clippy::float_cmp)]
pub(crate) fn dispatch_vec4_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("get_Zero", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_vec4(ctx, ForgeVec4::new(0.0, 0.0, 0.0, 0.0), &roots)?,
        )))),
        ("get_One", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_vec4(ctx, ForgeVec4::new(1.0, 1.0, 1.0, 1.0), &roots)?,
        )))),
        ("get_UnitX", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_vec4(ctx, ForgeVec4::new(1.0, 0.0, 0.0, 0.0), &roots)?,
        )))),
        ("get_UnitY", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_vec4(ctx, ForgeVec4::new(0.0, 1.0, 0.0, 0.0), &roots)?,
        )))),
        ("get_UnitZ", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_vec4(ctx, ForgeVec4::new(0.0, 0.0, 1.0, 0.0), &roots)?,
        )))),
        ("get_UnitW", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_vec4(ctx, ForgeVec4::new(0.0, 0.0, 0.0, 1.0), &roots)?,
        )))),
        ("Dot", [_, _]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            let b = read_vec4(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
                a.dot(b),
            ))))
        }
        ("Distance", [_, _]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            let b = read_vec4(ctx, require_arg(args, 1)?)?;
            let d = ForgeVec4::new(a.x - b.x, a.y - b.y, a.z - b.z, a.w - b.w).length();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(d))))
        }
        ("DistanceSquared", [_, _]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            let b = read_vec4(ctx, require_arg(args, 1)?)?;
            let d = ForgeVec4::new(a.x - b.x, a.y - b.y, a.z - b.z, a.w - b.w).length_squared();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(d))))
        }
        ("Normalize", [_]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(ctx, a.normalize(), &roots)?,
            ))))
        }
        ("Lerp", [_, _, ElementType::R4]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            let b = read_vec4(ctx, require_arg(args, 1)?)?;
            let t = require_arg(args, 2)?.expect_f32("Vector4.Lerp amount")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(ctx, a.lerp(b, t), &roots)?,
            ))))
        }
        ("Clamp", [_, _, _]) => {
            let v = read_vec4(ctx, require_arg(args, 0)?)?;
            let min = read_vec4(ctx, require_arg(args, 1)?)?;
            let max = read_vec4(ctx, require_arg(args, 2)?)?;
            let res = ForgeVec4::new(
                f32_clamp_vec(v.x, min.x, max.x),
                f32_clamp_vec(v.y, min.y, max.y),
                f32_clamp_vec(v.z, min.z, max.z),
                f32_clamp_vec(v.w, min.w, max.w),
            );
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(ctx, res, &roots)?,
            ))))
        }
        ("Min", [_, _]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            let b = read_vec4(ctx, require_arg(args, 1)?)?;
            let res = ForgeVec4::new(
                f32_min_vec(a.x, b.x),
                f32_min_vec(a.y, b.y),
                f32_min_vec(a.z, b.z),
                f32_min_vec(a.w, b.w),
            );
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(ctx, res, &roots)?,
            ))))
        }
        ("Max", [_, _]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            let b = read_vec4(ctx, require_arg(args, 1)?)?;
            let res = ForgeVec4::new(
                f32_max_vec(a.x, b.x),
                f32_max_vec(a.y, b.y),
                f32_max_vec(a.z, b.z),
                f32_max_vec(a.w, b.w),
            );
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(ctx, res, &roots)?,
            ))))
        }
        ("Abs", [_]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            let res = ForgeVec4::new(a.x.abs(), a.y.abs(), a.z.abs(), a.w.abs());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(ctx, res, &roots)?,
            ))))
        }
        ("SquareRoot", [_]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            let res = ForgeVec4::new(a.x.sqrt(), a.y.sqrt(), a.z.sqrt(), a.w.sqrt());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(ctx, res, &roots)?,
            ))))
        }
        ("Negate" | "op_UnaryNegation", [_]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            let res = ForgeVec4::new(-a.x, -a.y, -a.z, -a.w);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(ctx, res, &roots)?,
            ))))
        }
        ("Add" | "op_Addition", [_, _]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            let b = read_vec4(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(
                    ctx,
                    ForgeVec4::new(a.x + b.x, a.y + b.y, a.z + b.z, a.w + b.w),
                    &roots,
                )?,
            ))))
        }
        ("Subtract" | "op_Subtraction", [_, _]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            let b = read_vec4(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(
                    ctx,
                    ForgeVec4::new(a.x - b.x, a.y - b.y, a.z - b.z, a.w - b.w),
                    &roots,
                )?,
            ))))
        }
        ("Multiply" | "op_Multiply", [ElementType::R4, _]) => {
            let s = require_arg(args, 0)?.expect_f32("Vector4 * scalar")?;
            let v = read_vec4(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(
                    ctx,
                    ForgeVec4::new(s * v.x, s * v.y, s * v.z, s * v.w),
                    &roots,
                )?,
            ))))
        }
        ("Multiply" | "op_Multiply", [_, ElementType::R4]) => {
            let v = read_vec4(ctx, require_arg(args, 0)?)?;
            let s = require_arg(args, 1)?.expect_f32("Vector4 * scalar")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(
                    ctx,
                    ForgeVec4::new(v.x * s, v.y * s, v.z * s, v.w * s),
                    &roots,
                )?,
            ))))
        }
        ("Multiply" | "op_Multiply", [_, _]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            let b = read_vec4(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(
                    ctx,
                    ForgeVec4::new(a.x * b.x, a.y * b.y, a.z * b.z, a.w * b.w),
                    &roots,
                )?,
            ))))
        }
        ("Divide" | "op_Division", [_, ElementType::R4]) => {
            let v = read_vec4(ctx, require_arg(args, 0)?)?;
            let s = require_arg(args, 1)?.expect_f32("Vector4 / scalar")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(
                    ctx,
                    ForgeVec4::new(v.x / s, v.y / s, v.z / s, v.w / s),
                    &roots,
                )?,
            ))))
        }
        ("Divide" | "op_Division", [_, _]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            let b = read_vec4(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(
                    ctx,
                    ForgeVec4::new(a.x / b.x, a.y / b.y, a.z / b.z, a.w / b.w),
                    &roots,
                )?,
            ))))
        }
        ("op_Equality", [_, _]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            let b = read_vec4(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a.x == b.x && a.y == b.y && a.z == b.z && a.w == b.w,
            )))))
        }
        ("op_Inequality", [_, _]) => {
            let a = read_vec4(ctx, require_arg(args, 0)?)?;
            let b = read_vec4(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a.x != b.x || a.y != b.y || a.z != b.z || a.w != b.w,
            )))))
        }
        ("Transform", [_, _]) => {
            let vec_arg = require_arg(args, 0)?;
            let xform_arg = require_arg(args, 1)?;
            let r0 = resolve_struct_ref(ctx, vec_arg, "Vector")?;
            let r1 = resolve_struct_ref(ctx, xform_arg, "Matrix4x4/Quaternion")?;
            let v4 = match ctx.heap.object_type_id(r0)? {
                TypeId::VECTOR4 => read_vec4(ctx, vec_arg)?,
                TypeId::VECTOR3 => {
                    let v3 = read_vec3(ctx, vec_arg)?;
                    ForgeVec4::new(v3.x, v3.y, v3.z, 1.0)
                }
                TypeId::VECTOR2 => {
                    let v2 = read_vec2(ctx, vec_arg)?;
                    ForgeVec4::new(v2.x, v2.y, 0.0, 1.0)
                }
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            let res = match ctx.heap.object_type_id(r1)? {
                TypeId::MATRIX4X4 => {
                    let m = read_mat4(ctx, xform_arg)?;
                    v4.transform_matrix(&m)
                }
                TypeId::QUATERNION => {
                    let q = read_quat(ctx, xform_arg)?;
                    v4.transform_quaternion(q)
                }
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_vec4(ctx, res, &roots)?,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Numerics.Matrix4x4 Dispatch
// ============================================================================

pub(crate) fn dispatch_mat4_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    if sig.params.len() == 16 && sig.params.iter().all(|t| *t == ElementType::R4) {
        let mut m = [0.0f32; 16];
        for (i, item) in m.iter_mut().enumerate() {
            *item = require_arg(args, i)?.expect_f32("Matrix4x4..ctor(16 floats)")?;
        }
        let r = alloc_mat4(ctx, ForgeMat4::new(m), &roots)?;
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))));
    }
    Ok(CoreLibOutcome::NotHandled)
}

pub(crate) fn dispatch_mat4_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == ".ctor" {
        let target = receiver.expect_byref("Matrix4x4..ctor")?;
        let outcome = dispatch_mat4_ctor(ctx, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let roots = collect_roots(Some(receiver), args);
    let mat = read_mat4(ctx, receiver)?;
    match (method_name, sig.params.len()) {
        ("get_IsIdentity", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            mat.is_identity(),
        ))))),
        ("get_Translation", 0) => {
            let v = ForgeVec3::new(mat.m[12], mat.m[13], mat.m[14]);
            let r = alloc_vec3(ctx, v, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("set_Translation", 1) => {
            let v = read_vec3(ctx, require_arg(args, 0)?)?;
            let r = resolve_struct_ref(ctx, receiver, "Matrix4x4")?;
            ctx.heap.set_field(r, 12, ManagedValue::from_f32(v.x))?;
            ctx.heap.set_field(r, 13, ManagedValue::from_f32(v.y))?;
            ctx.heap.set_field(r, 14, ManagedValue::from_f32(v.z))?;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("GetDeterminant", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
            mat.determinant(),
        )))),
        ("Equals", 1) => {
            let arg = require_arg(args, 0)?;
            let eq = if sig.params.first() == Some(&ElementType::Object) {
                match arg {
                    CoreValue::ObjectRef(r)
                        if ctx.heap.object_type_id(r).ok() == Some(TypeId::MATRIX4X4) =>
                    {
                        let o = read_mat4(ctx, arg)?;
                        mat.m
                            .iter()
                            .zip(o.m.iter())
                            .all(|(&a, &b)| f32_dotnet_equals(a, b))
                    }
                    _ => false,
                }
            } else {
                let o = read_mat4(ctx, arg)?;
                mat.m
                    .iter()
                    .zip(o.m.iter())
                    .all(|(&a, &b)| f32_dotnet_equals(a, b))
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 0) => {
            let mut h = 0i32;
            for &v in &mat.m {
                h = h.wrapping_mul(31).wrapping_add(hash_f32(v));
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(h))))
        }
        ("ToString", 0) => {
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(mat.format_default())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines, clippy::float_cmp)]
pub(crate) fn dispatch_mat4_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("get_Identity", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_mat4(ctx, ForgeMat4::IDENTITY, &roots)?,
        )))),
        ("CreateTranslation", [ElementType::R4, ElementType::R4, ElementType::R4]) => {
            let x = require_arg(args, 0)?.expect_f32("Matrix4x4.CreateTranslation x")?;
            let y = require_arg(args, 1)?.expect_f32("Matrix4x4.CreateTranslation y")?;
            let z = require_arg(args, 2)?.expect_f32("Matrix4x4.CreateTranslation z")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, ForgeMat4::create_translation(x, y, z), &roots)?,
            ))))
        }
        ("CreateTranslation", [_]) => {
            let v = read_vec3(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, ForgeMat4::create_translation(v.x, v.y, v.z), &roots)?,
            ))))
        }
        ("CreateScale", [ElementType::R4]) => {
            let s = require_arg(args, 0)?.expect_f32("Matrix4x4.CreateScale")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, ForgeMat4::create_scale(s, s, s), &roots)?,
            ))))
        }
        ("CreateScale", [ElementType::R4, ElementType::R4, ElementType::R4]) => {
            let x = require_arg(args, 0)?.expect_f32("Matrix4x4.CreateScale x")?;
            let y = require_arg(args, 1)?.expect_f32("Matrix4x4.CreateScale y")?;
            let z = require_arg(args, 2)?.expect_f32("Matrix4x4.CreateScale z")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, ForgeMat4::create_scale(x, y, z), &roots)?,
            ))))
        }
        ("CreateScale", [_]) => {
            let v = read_vec3(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, ForgeMat4::create_scale(v.x, v.y, v.z), &roots)?,
            ))))
        }
        ("CreateRotationX", [ElementType::R4]) => {
            let rad = require_arg(args, 0)?.expect_f32("Matrix4x4.CreateRotationX")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, ForgeMat4::create_rotation_x(rad), &roots)?,
            ))))
        }
        ("CreateRotationY", [ElementType::R4]) => {
            let rad = require_arg(args, 0)?.expect_f32("Matrix4x4.CreateRotationY")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, ForgeMat4::create_rotation_y(rad), &roots)?,
            ))))
        }
        ("CreateRotationZ", [ElementType::R4]) => {
            let rad = require_arg(args, 0)?.expect_f32("Matrix4x4.CreateRotationZ")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, ForgeMat4::create_rotation_z(rad), &roots)?,
            ))))
        }
        ("CreateFromQuaternion", [_]) => {
            let q = read_quat(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, ForgeMat4::create_from_quaternion(q), &roots)?,
            ))))
        }
        ("Multiply" | "op_Multiply", [_, ElementType::R4]) => {
            let a = read_mat4(ctx, require_arg(args, 0)?)?;
            let s = require_arg(args, 1)?.expect_f32("Matrix4x4 * float")?;
            let mut m = a.m;
            for item in &mut m {
                *item *= s;
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, ForgeMat4::new(m), &roots)?,
            ))))
        }
        ("Multiply" | "op_Multiply", [_, _]) => {
            let a = read_mat4(ctx, require_arg(args, 0)?)?;
            let b = read_mat4(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, a.multiply(&b), &roots)?,
            ))))
        }
        ("Add" | "op_Addition", [_, _]) => {
            let a = read_mat4(ctx, require_arg(args, 0)?)?;
            let b = read_mat4(ctx, require_arg(args, 1)?)?;
            let mut m = [0.0f32; 16];
            for i in 0..16 {
                m[i] = a.m[i] + b.m[i];
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, ForgeMat4::new(m), &roots)?,
            ))))
        }
        ("Subtract" | "op_Subtraction", [_, _]) => {
            let a = read_mat4(ctx, require_arg(args, 0)?)?;
            let b = read_mat4(ctx, require_arg(args, 1)?)?;
            let mut m = [0.0f32; 16];
            for i in 0..16 {
                m[i] = a.m[i] - b.m[i];
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, ForgeMat4::new(m), &roots)?,
            ))))
        }
        ("Negate" | "op_UnaryNegation", [_]) => {
            let a = read_mat4(ctx, require_arg(args, 0)?)?;
            let mut m = [0.0f32; 16];
            for i in 0..16 {
                m[i] = -a.m[i];
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, ForgeMat4::new(m), &roots)?,
            ))))
        }
        ("Transpose", [_]) => {
            let a = read_mat4(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, a.transpose(), &roots)?,
            ))))
        }
        ("Lerp", [_, _, ElementType::R4]) => {
            let a = read_mat4(ctx, require_arg(args, 0)?)?;
            let b = read_mat4(ctx, require_arg(args, 1)?)?;
            let t = require_arg(args, 2)?.expect_f32("Matrix4x4.Lerp amount")?;
            let mut m = [0.0f32; 16];
            for i in 0..16 {
                m[i] = a.m[i] + (b.m[i] - a.m[i]) * t;
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_mat4(ctx, ForgeMat4::new(m), &roots)?,
            ))))
        }
        ("Invert", [_, ElementType::ByRef(_)]) => {
            let a = read_mat4(ctx, require_arg(args, 0)?)?;
            let out_target = require_arg(args, 1)?.expect_byref("Matrix4x4.Invert out result")?;
            if let Some(inv) = a.invert() {
                let r = alloc_mat4(ctx, inv, &roots)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let nan_mat = ForgeMat4::new([f32::NAN; 16]);
                let r = alloc_mat4(ctx, nan_mat, &roots)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(r))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("op_Equality", [_, _]) => {
            let a = read_mat4(ctx, require_arg(args, 0)?)?;
            let b = read_mat4(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a.m == b.m,
            )))))
        }
        ("op_Inequality", [_, _]) => {
            let a = read_mat4(ctx, require_arg(args, 0)?)?;
            let b = read_mat4(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a.m != b.m,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// System.Numerics.Quaternion Dispatch
// ============================================================================

pub(crate) fn dispatch_quat_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [
            ElementType::R4,
            ElementType::R4,
            ElementType::R4,
            ElementType::R4,
        ] => {
            let x = require_arg(args, 0)?.expect_f32("Quaternion..ctor x")?;
            let y = require_arg(args, 1)?.expect_f32("Quaternion..ctor y")?;
            let z = require_arg(args, 2)?.expect_f32("Quaternion..ctor z")?;
            let w = require_arg(args, 3)?.expect_f32("Quaternion..ctor w")?;
            let inst = alloc_quat(ctx, ForgeQuat::new(x, y, z, w), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(inst))))
        }
        [ElementType::ValueType(_), ElementType::R4] => {
            let v3 = read_vec3(ctx, require_arg(args, 0)?)?;
            let w = require_arg(args, 1)?.expect_f32("Quaternion..ctor(Vector3, float) w")?;
            let r = alloc_quat(ctx, ForgeQuat::new(v3.x, v3.y, v3.z, w), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::float_cmp)]
pub(crate) fn dispatch_quat_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == ".ctor" {
        let target = receiver.expect_byref("Quaternion..ctor")?;
        let outcome = dispatch_quat_ctor(ctx, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let roots = collect_roots(Some(receiver), args);
    let q = read_quat(ctx, receiver)?;
    match (method_name, sig.params.len()) {
        ("get_IsIdentity", 0) => {
            let is_id = q.x == 0.0 && q.y == 0.0 && q.z == 0.0 && q.w == 1.0;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                is_id,
            )))))
        }
        ("Length", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
            q.length(),
        )))),
        ("LengthSquared", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
            q.length_squared(),
        )))),
        ("Equals", 1) => {
            let arg = require_arg(args, 0)?;
            let eq = if sig.params.first() == Some(&ElementType::Object) {
                match arg {
                    CoreValue::ObjectRef(r)
                        if ctx.heap.object_type_id(r).ok() == Some(TypeId::QUATERNION) =>
                    {
                        let o = read_quat(ctx, arg)?;
                        f32_dotnet_equals(q.x, o.x)
                            && f32_dotnet_equals(q.y, o.y)
                            && f32_dotnet_equals(q.z, o.z)
                            && f32_dotnet_equals(q.w, o.w)
                    }
                    _ => false,
                }
            } else {
                let o = read_quat(ctx, arg)?;
                f32_dotnet_equals(q.x, o.x)
                    && f32_dotnet_equals(q.y, o.y)
                    && f32_dotnet_equals(q.z, o.z)
                    && f32_dotnet_equals(q.w, o.w)
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 0) => {
            let h = hash_f32(q.x)
                .wrapping_mul(31)
                .wrapping_add(hash_f32(q.y))
                .wrapping_mul(31)
                .wrapping_add(hash_f32(q.z))
                .wrapping_mul(31)
                .wrapping_add(hash_f32(q.w));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(h))))
        }
        ("ToString", 0) => {
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(q.format_default())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines, clippy::float_cmp)]
pub(crate) fn dispatch_quat_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("get_Identity", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_quat(ctx, ForgeQuat::IDENTITY, &roots)?,
        )))),
        ("get_Zero", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_quat(ctx, ForgeQuat::ZERO, &roots)?,
        )))),
        ("CreateFromAxisAngle", [_, ElementType::R4]) => {
            let axis = read_vec3(ctx, require_arg(args, 0)?)?;
            let angle = require_arg(args, 1)?.expect_f32("Quaternion.CreateFromAxisAngle")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_quat(ctx, ForgeQuat::from_axis_angle(axis, angle), &roots)?,
            ))))
        }
        ("Normalize", [_]) => {
            let q = read_quat(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_quat(ctx, q.normalize(), &roots)?,
            ))))
        }
        ("Conjugate", [_]) => {
            let q = read_quat(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_quat(ctx, q.conjugate(), &roots)?,
            ))))
        }
        ("Inverse", [_]) => {
            let q = read_quat(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_quat(ctx, q.inverse(), &roots)?,
            ))))
        }
        ("Dot", [_, _]) => {
            let a = read_quat(ctx, require_arg(args, 0)?)?;
            let b = read_quat(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(
                a.dot(b),
            ))))
        }
        ("Slerp", [_, _, ElementType::R4]) => {
            let a = read_quat(ctx, require_arg(args, 0)?)?;
            let b = read_quat(ctx, require_arg(args, 1)?)?;
            let t = require_arg(args, 2)?.expect_f32("Quaternion.Slerp amount")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_quat(ctx, a.slerp(b, t), &roots)?,
            ))))
        }
        ("Lerp", [_, _, ElementType::R4]) => {
            let a = read_quat(ctx, require_arg(args, 0)?)?;
            let b = read_quat(ctx, require_arg(args, 1)?)?;
            let t = require_arg(args, 2)?.expect_f32("Quaternion.Lerp amount")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_quat(ctx, a.lerp(b, t), &roots)?,
            ))))
        }
        ("Multiply" | "op_Multiply", [_, ElementType::R4]) => {
            let q = read_quat(ctx, require_arg(args, 0)?)?;
            let s = require_arg(args, 1)?.expect_f32("Quaternion * float")?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_quat(
                    ctx,
                    ForgeQuat::new(q.x * s, q.y * s, q.z * s, q.w * s),
                    &roots,
                )?,
            ))))
        }
        ("Multiply" | "op_Multiply", [_, _]) => {
            let a = read_quat(ctx, require_arg(args, 0)?)?;
            let b = read_quat(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_quat(ctx, a.mul(b), &roots)?,
            ))))
        }
        ("Concatenate", [_, _]) => {
            let a = read_quat(ctx, require_arg(args, 0)?)?;
            let b = read_quat(ctx, require_arg(args, 1)?)?;
            // Concatenate(value1, value2) applies value1 then value2 = value2 * value1
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_quat(ctx, b.mul(a), &roots)?,
            ))))
        }
        ("Divide" | "op_Division", [_, _]) => {
            let a = read_quat(ctx, require_arg(args, 0)?)?;
            let b = read_quat(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_quat(ctx, a.mul(b.inverse()), &roots)?,
            ))))
        }
        ("Add" | "op_Addition", [_, _]) => {
            let a = read_quat(ctx, require_arg(args, 0)?)?;
            let b = read_quat(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_quat(
                    ctx,
                    ForgeQuat::new(a.x + b.x, a.y + b.y, a.z + b.z, a.w + b.w),
                    &roots,
                )?,
            ))))
        }
        ("Subtract" | "op_Subtraction", [_, _]) => {
            let a = read_quat(ctx, require_arg(args, 0)?)?;
            let b = read_quat(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_quat(
                    ctx,
                    ForgeQuat::new(a.x - b.x, a.y - b.y, a.z - b.z, a.w - b.w),
                    &roots,
                )?,
            ))))
        }
        ("Negate" | "op_UnaryNegation", [_]) => {
            let a = read_quat(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                alloc_quat(ctx, ForgeQuat::new(-a.x, -a.y, -a.z, -a.w), &roots)?,
            ))))
        }
        ("op_Equality", [_, _]) => {
            let a = read_quat(ctx, require_arg(args, 0)?)?;
            let b = read_quat(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a.x == b.x && a.y == b.y && a.z == b.z && a.w == b.w,
            )))))
        }
        ("op_Inequality", [_, _]) => {
            let a = read_quat(ctx, require_arg(args, 0)?)?;
            let b = read_quat(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a.x != b.x || a.y != b.y || a.z != b.z || a.w != b.w,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
