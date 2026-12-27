//! Automated `.NET 10 LTS` vs `ForgeCLR` Debug + Release differential test suite for
//! Phase 25C:
//!
//! 1. `diff_25c_01_numerics_complex_vectors_matrix_quaternion`: `System.Numerics.Complex`,
//!    `Vector2`, `Vector3`, `Vector4`, `Matrix4x4`, and `Quaternion` verified against real
//!    `.NET 10` in both `Debug` and `Release` builds.
//! 2. `diff_25c_02_crypto_sha384_sha512_hmac_pbkdf2_hkdf`: pure-safe FIPS `SHA384`,
//!    `SHA512`, `HMACSHA512`, `HashAlgorithmName`, `Rfc2898DeriveBytes.Pbkdf2` (SHA256 +
//!    SHA512), and `HKDF` (`Extract`/`Expand`/`DeriveKey` with SHA256 + SHA512) verified
//!    with exact hex output parity against `.NET 10` (Debug + Release).
//! 3. `jit25c_03_math_clamp_rounding_and_divrem_4way`: 4-way (`.NET 10 == T0 == T1 == T2`,
//!    Debug + Release) hot compute loop exercising `Math.Clamp` (`int`/`long`/`float`/
//!    `double`), `Math.Floor`/`Ceiling`/`Truncate`, `MathF.Floor`/`Ceiling`/`Truncate`,
//!    `Math.Sign`, and `Math.DivRem` (`out` hot loop promoted to Tier 1 & Tier 2 + tuple
//!    overload), with W^X `PAGE_EXECUTE_READ`, PE32+ SEH, and `ArgumentException` unwind
//!    verified!

#![forbid(unsafe_code)]

use std::error::Error;

use forge_clr::{
    ExecutionConfig, ExecutionMode, ForgeClrRuntime, ManagedAssembly, TieredConfig, Value,
};
use forge_differential::{BuildConfiguration, DifferentialRunner};
use forge_jit::{CompileReport, JitEngine, JitValue, OptLevel};
use forge_metadata::Metadata;
use forge_pe::PeImage;

const DIFF_25C_01_NUMERICS_CS: &str = r#"using System;
using System.Globalization;
using System.Numerics;

namespace Phase25CNumericsDiff
{
    public static class Program
    {
        private static string F4(double v)
        {
            if (Math.Abs(v) < 1e-6) v = 0.0;
            return v.ToString("F4", CultureInfo.InvariantCulture);
        }

        private static string F3(float v)
        {
            if (MathF.Abs(v) < 1e-5f) v = 0.0f;
            return v.ToString("F3", CultureInfo.InvariantCulture);
        }

        public static int Main()
        {
            // 1. System.Numerics.Complex
            Complex c1 = new Complex(3.0, 4.0);
            Complex c2 = new Complex(1.0, -2.0);
            Complex polar = Complex.FromPolarCoordinates(2.0, Math.PI / 3.0);
            Complex sum = c1 + c2;
            Complex diff = c1 - c2;
            Complex prod = c1 * c2;
            Complex quot = c1 / c2;
            Complex neg = -c1;
            Complex conj = Complex.Conjugate(c1);
            Complex recip = Complex.Reciprocal(c1);
            Complex sq = Complex.Sqrt(c1);
            Complex ex = Complex.Exp(new Complex(1.0, Math.PI / 4.0));
            Complex lg = Complex.Log(c1);
            Complex pw = Complex.Pow(new Complex(2.0, 1.0), new Complex(1.5, 0.5));

            bool cEq = (Complex.Zero + Complex.One + Complex.ImaginaryOne) == new Complex(1.0, 1.0);
            bool cNeq = c1 != c2;
            bool cEquals = c1.Equals(new Complex(3.0, 4.0));

            Console.WriteLine("c1:" + F4(c1.Real) + "," + F4(c1.Imaginary) + "|mag=" + F4(c1.Magnitude) + "|abs=" + F4(Complex.Abs(c1)) + "|ph=" + F4(c1.Phase));
            Console.WriteLine("cops:" + F4(sum.Real) + "," + F4(sum.Imaginary)
                + "|" + F4(diff.Real) + "," + F4(diff.Imaginary)
                + "|" + F4(prod.Real) + "," + F4(prod.Imaginary)
                + "|" + F4(quot.Real) + "," + F4(quot.Imaginary)
                + "|" + F4(neg.Real) + "," + F4(neg.Imaginary)
                + "|" + F4(conj.Real) + "," + F4(conj.Imaginary)
                + "|" + F4(recip.Real) + "," + F4(recip.Imaginary));
            Console.WriteLine("ctrans:" + F4(polar.Real) + "," + F4(polar.Imaginary)
                + "|" + F4(sq.Real) + "," + F4(sq.Imaginary)
                + "|" + F4(ex.Real) + "," + F4(ex.Imaginary)
                + "|" + F4(lg.Real) + "," + F4(lg.Imaginary)
                + "|" + F4(pw.Real) + "," + F4(pw.Imaginary)
                + "|eq=" + cEq + "," + cNeq + "," + cEquals);

            // 2. Vector2 / Vector3 / Vector4
            Vector2 v2a = new Vector2(3.0f, 4.0f);
            Vector2 v2b = new Vector2(1.0f, -2.0f);
            Vector2 v2Refl = Vector2.Reflect(new Vector2(1.0f, -1.0f), Vector2.UnitY);
            Vector2 v2Lerp = Vector2.Lerp(Vector2.Zero, v2a, 0.25f);
            Vector2 v2Clamp = Vector2.Clamp(new Vector2(-5.0f, 10.0f), Vector2.Zero, Vector2.One * 4.0f);
            Console.WriteLine("v2:len=" + F3(v2a.Length()) + ",lsq=" + F3(v2a.LengthSquared())
                + ",dot=" + F3(Vector2.Dot(v2a, v2b)) + ",dist=" + F3(Vector2.Distance(v2a, v2b))
                + ",norm=" + F3(Vector2.Normalize(v2a).X) + "," + F3(Vector2.Normalize(v2a).Y)
                + ",refl=" + F3(v2Refl.X) + "," + F3(v2Refl.Y)
                + ",lerp=" + F3(v2Lerp.X) + "," + F3(v2Lerp.Y)
                + ",clamp=" + F3(v2Clamp.X) + "," + F3(v2Clamp.Y)
                + ",eq=" + ((v2a + v2b - v2b) == v2a) + "," + (v2a != v2b));

            Vector3 v3a = new Vector3(new Vector2(1.0f, 2.0f), 3.0f);
            Vector3 v3b = new Vector3(4.0f, -5.0f, 6.0f);
            Vector3 v3Cross = Vector3.Cross(Vector3.UnitX, Vector3.UnitY);
            Vector3 v3Abs = Vector3.Abs(Vector3.Negate(v3b));
            Vector3 v3Min = Vector3.Min(v3a, v3b);
            Vector3 v3Max = Vector3.Max(v3a, v3b);
            Vector3 v3Refl = Vector3.Reflect(new Vector3(1.0f, -2.0f, 0.0f), Vector3.UnitY);
            Vector3 v3Div = (v3a * 2.0f) / 2.0f;
            Console.WriteLine("v3:cross=" + F3(v3Cross.X) + "," + F3(v3Cross.Y) + "," + F3(v3Cross.Z)
                + ",dot=" + F3(Vector3.Dot(v3a, v3b))
                + ",dsq=" + F3(Vector3.DistanceSquared(v3a, v3b))
                + ",abs=" + F3(v3Abs.X) + "," + F3(v3Abs.Y) + "," + F3(v3Abs.Z)
                + ",min=" + F3(v3Min.X) + "," + F3(v3Min.Y) + "," + F3(v3Min.Z)
                + ",max=" + F3(v3Max.X) + "," + F3(v3Max.Y) + "," + F3(v3Max.Z)
                + ",refl=" + F3(v3Refl.X) + "," + F3(v3Refl.Y) + "," + F3(v3Refl.Z)
                + ",divEq=" + (v3Div == v3a));

            Vector4 v4a = new Vector4(v3a, 1.0f);
            Vector4 v4b = new Vector4(2.0f);
            Vector4 v4Sum = v4a + v4b;
            Console.WriteLine("v4:len=" + F3(v4a.Length()) + ",dot=" + F3(Vector4.Dot(v4a, v4b))
                + ",sum=" + F3(v4Sum.X) + "," + F3(v4Sum.Y) + "," + F3(v4Sum.Z) + "," + F3(v4Sum.W)
                + ",unitW=" + F3(Vector4.UnitW.W));

            // 3. Matrix4x4 (Translation, Scale, RotationZ, Multiply, Transpose, Determinant, Invert, Transform)
            Matrix4x4 mScale = Matrix4x4.CreateScale(2.0f, 3.0f, 4.0f);
            Matrix4x4 mRotZ = Matrix4x4.CreateRotationZ(MathF.PI / 2.0f);
            Matrix4x4 mTrans = Matrix4x4.CreateTranslation(10.0f, 20.0f, 30.0f);
            Matrix4x4 mWorld = mScale * mRotZ * mTrans;
            float det = mWorld.GetDeterminant();
            bool inverted = Matrix4x4.Invert(mWorld, out Matrix4x4 mInv);
            Matrix4x4 mCheck = Matrix4x4.Multiply(mWorld, mInv);
            Matrix4x4 mT = Matrix4x4.Transpose(mTrans);
            Vector3 p = new Vector3(1.0f, 2.0f, 3.0f);
            Vector3 pWorld = Vector3.Transform(p, mWorld);
            Vector3 pBack = Vector3.Transform(pWorld, mInv);
            Vector4 p4World = Vector4.Transform(new Vector4(p, 1.0f), mWorld);
            bool singularInv = Matrix4x4.Invert(new Matrix4x4(), out Matrix4x4 _);

            Console.WriteLine("mat:det=" + F3(det) + ",inv=" + inverted + ",sing=" + singularInv
                + ",idDiag=" + F3(mCheck.M11) + "," + F3(mCheck.M22) + "," + F3(mCheck.M33) + "," + F3(mCheck.M44)
                + ",mT14=" + F3(mT.M14) + "," + F3(mT.M24) + "," + F3(mT.M34)
                + ",pW=" + F3(pWorld.X) + "," + F3(pWorld.Y) + "," + F3(pWorld.Z)
                + ",pB=" + F3(pBack.X) + "," + F3(pBack.Y) + "," + F3(pBack.Z)
                + ",p4=" + F3(p4World.X) + "," + F3(p4World.Y) + "," + F3(p4World.Z) + "," + F3(p4World.W));

            // 4. Quaternion (CreateFromAxisAngle, Normalize, Conjugate, Inverse, Dot, Slerp, Multiply, Transform)
            Quaternion qId = Quaternion.Identity;
            Quaternion qZ90 = Quaternion.CreateFromAxisAngle(Vector3.UnitZ, MathF.PI / 2.0f);
            Quaternion qX90 = Quaternion.CreateFromAxisAngle(Vector3.UnitX, MathF.PI / 2.0f);
            Quaternion qMul = qZ90 * qX90;
            Quaternion qHalf = Quaternion.Slerp(qId, qZ90, 0.5f);
            Quaternion qInv = Quaternion.Inverse(qZ90);
            Quaternion qConj = Quaternion.Conjugate(qZ90);
            Vector3 vRotQ = Vector3.Transform(Vector3.UnitX, qZ90);
            Matrix4x4 mFromQ = Matrix4x4.CreateFromQuaternion(qZ90);
            Vector3 vRotM = Vector3.Transform(Vector3.UnitX, mFromQ);
            Vector3 vBackQ = Vector3.Transform(vRotQ, qInv);

            Console.WriteLine("quat:len=" + F3(qZ90.Length()) + ",dot=" + F3(Quaternion.Dot(qZ90, qConj))
                + ",half=" + F3(qHalf.X) + "," + F3(qHalf.Y) + "," + F3(qHalf.Z) + "," + F3(qHalf.W)
                + ",mul=" + F3(qMul.X) + "," + F3(qMul.Y) + "," + F3(qMul.Z) + "," + F3(qMul.W)
                + ",vQ=" + F3(vRotQ.X) + "," + F3(vRotQ.Y) + "," + F3(vRotQ.Z)
                + ",vM=" + F3(vRotM.X) + "," + F3(vRotM.Y) + "," + F3(vRotM.Z)
                + ",vB=" + F3(vBackQ.X) + "," + F3(vBackQ.Y) + "," + F3(vBackQ.Z));
            return 0;
        }
    }
}
"#;

const DIFF_25C_02_CRYPTO_CS: &str = r#"using System;
using System.Security.Cryptography;
using System.Text;

namespace Phase25CCryptoDiff
{
    public static class Program
    {
        private static string Hex(byte[] data)
        {
            StringBuilder sb = new StringBuilder(data.Length * 2);
            for (int i = 0; i < data.Length; i++)
            {
                sb.Append(data[i].ToString("x2"));
            }
            return sb.ToString();
        }

        public static int Main()
        {
            byte[] msg = Encoding.UTF8.GetBytes("FORGE Phase 25C pure-safe FIPS crypto verification!");
            byte[] empty = Array.Empty<byte>();
            byte[] key = Encoding.UTF8.GetBytes("super-secret-hmac-key-2026");

            // 1. SHA384 & SHA512 static HashData (byte[] + ReadOnlySpan<byte>) and Create() + ComputeHash()
            byte[] s384Static = SHA384.HashData(msg);
            byte[] s384Span = SHA384.HashData(new ReadOnlySpan<byte>(msg));
            byte[] s384Empty = SHA384.HashData(empty);
            byte[] s384Inst;
            using (SHA384 hasher = SHA384.Create())
            {
                s384Inst = hasher.ComputeHash(msg);
            }

            byte[] s512Static = SHA512.HashData(msg);
            byte[] s512Span = SHA512.HashData(new ReadOnlySpan<byte>(msg));
            byte[] s512Inst;
            using (SHA512 hasher = SHA512.Create())
            {
                s512Inst = hasher.ComputeHash(msg);
            }

            Console.WriteLine("sha384:" + Hex(s384Static) + "|eq=" + (Hex(s384Static) == Hex(s384Span)) + "," + (Hex(s384Static) == Hex(s384Inst)));
            Console.WriteLine("sha384_empty:" + Hex(s384Empty));
            Console.WriteLine("sha512:" + Hex(s512Static) + "|eq=" + (Hex(s512Static) == Hex(s512Span)) + "," + (Hex(s512Static) == Hex(s512Inst)));

            // 2. HMACSHA512 static HashData + instance ComputeHash
            byte[] hmacStatic = HMACSHA512.HashData(key, msg);
            byte[] hmacInst;
            using (HMACSHA512 h = new HMACSHA512(key))
            {
                hmacInst = h.ComputeHash(msg);
            }
            Console.WriteLine("hmac512:" + Hex(hmacStatic) + "|eq=" + (Hex(hmacStatic) == Hex(hmacInst)));

            // 3. HashAlgorithmName + Rfc2898DeriveBytes.Pbkdf2 (SHA256, SHA384, SHA512; byte[] & string overloads)
            byte[] salt = Encoding.UTF8.GetBytes("forge-pbkdf2-salt-v1");
            byte[] pwBytes = Encoding.UTF8.GetBytes("correct-horse-battery-staple");
            byte[] dk256 = Rfc2898DeriveBytes.Pbkdf2(pwBytes, salt, 64, HashAlgorithmName.SHA256, 32);
            byte[] dk256Str = Rfc2898DeriveBytes.Pbkdf2("correct-horse-battery-staple", salt, 64, HashAlgorithmName.SHA256, 32);
            byte[] dk384 = Rfc2898DeriveBytes.Pbkdf2("correct-horse-battery-staple", salt, 32, HashAlgorithmName.SHA384, 48);
            byte[] dk512 = Rfc2898DeriveBytes.Pbkdf2(pwBytes, salt, 32, HashAlgorithmName.SHA512, 64);

            Console.WriteLine("alg:" + HashAlgorithmName.SHA256.Name + "," + HashAlgorithmName.SHA384.Name + "," + HashAlgorithmName.SHA512.Name);
            Console.WriteLine("pbkdf2_256:" + Hex(dk256) + "|strEq=" + (Hex(dk256) == Hex(dk256Str)));
            Console.WriteLine("pbkdf2_384:" + Hex(dk384));
            Console.WriteLine("pbkdf2_512:" + Hex(dk512));

            // 4. HKDF (Extract, Expand, DeriveKey with SHA256 + SHA384 + SHA512, including null salt/info)
            byte[] ikm = Encoding.UTF8.GetBytes("input-key-material-0123456789");
            byte[] info = Encoding.UTF8.GetBytes("forge-context-info");
            byte[] prk256 = HKDF.Extract(HashAlgorithmName.SHA256, ikm, salt);
            byte[] exp256 = HKDF.Expand(HashAlgorithmName.SHA256, prk256, 42, info);
            byte[] drv256 = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 42, salt, info);
            byte[] drv512 = HKDF.DeriveKey(HashAlgorithmName.SHA512, ikm, 80, salt, info);
            byte[] drvNull = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, null, null);

            Console.WriteLine("hkdf256:" + Hex(drv256) + "|splitEq=" + (Hex(exp256) == Hex(drv256)));
            Console.WriteLine("hkdf512:" + Hex(drv512));
            Console.WriteLine("hkdf_null:" + Hex(drvNull));

            // 5. Validation exceptions parity
            int exMask = 0;
            try { _ = Rfc2898DeriveBytes.Pbkdf2(pwBytes, salt, 0, HashAlgorithmName.SHA256, 32); }
            catch (ArgumentOutOfRangeException) { exMask |= 1 << 0; }
            try { _ = Rfc2898DeriveBytes.Pbkdf2(pwBytes, salt, 10, HashAlgorithmName.SHA256, -1); }
            catch (ArgumentOutOfRangeException) { exMask |= 1 << 1; }
            Console.WriteLine("ex:" + exMask);
            return 0;
        }
    }
}
"#;

const JIT25C_03_MATH_CLAMP_ROUND_DIVREM_CS: &str = r#"using System;

namespace Phase25CJitMathDiff
{
    public static class Program
    {
        public static int HotClampSignDivRemI32(int n, int lo, int hi)
        {
            int acc = 0;
            for (int i = -n; i <= n; i++)
            {
                int c = Math.Clamp(i * 3 - 5, lo, hi);
                int s = Math.Sign(c);
                int q = Math.DivRem(c * 17 + i, 7, out int rem);
                acc = unchecked(acc + q * 3 + rem * 5 + s);
            }
            return acc;
        }

        public static long HotClampSignDivRemI64(int n, long lo, long hi)
        {
            long acc = 0L;
            for (int i = -n; i <= n; i++)
            {
                long v = (long)i * 1000000007L;
                long c = Math.Clamp(v, lo, hi);
                int s = Math.Sign(c);
                long q = Math.DivRem(c, 13L, out long rem);
                acc = unchecked(acc + q + rem * 3L + (long)s);
            }
            return acc;
        }

        public static double HotClampRoundingF64(int n)
        {
            double acc = 0.0;
            for (int i = -n; i <= n; i++)
            {
                double x = (double)i * 0.37 - 0.15;
                double fl = Math.Floor(x);
                double ce = Math.Ceiling(x);
                double tr = Math.Truncate(x);
                double cl = Math.Clamp(fl + ce * 0.5 - tr * 0.25, -4.5, 4.5);
                acc += cl;
            }
            return acc;
        }

        public static float HotClampRoundingF32(int n)
        {
            float acc = 0.0f;
            for (int i = -n; i <= n; i++)
            {
                float x = (float)i * 0.45f - 0.2f;
                float fl = MathF.Floor(x);
                float ce = MathF.Ceiling(x);
                float tr = MathF.Truncate(x);
                float cl = Math.Clamp(fl + ce - tr, -3.5f, 3.5f);
                acc += cl;
            }
            return acc;
        }

        public static double EvalClampF64(double v, double lo, double hi) => Math.Clamp(v, lo, hi);
        public static double EvalFloorF64(double v) => Math.Floor(v);
        public static double EvalCeilF64(double v) => Math.Ceiling(v);
        public static double EvalTruncF64(double v) => Math.Truncate(v);
        public static int EvalClampI32(int v, int lo, int hi) => Math.Clamp(v, lo, hi);

        public static int Main()
        {
            int r32 = 0;
            long r64 = 0L;
            double rd = 0.0;
            float rf = 0.0f;
            for (int r = 0; r < 5; r++)
            {
                r32 = HotClampSignDivRemI32(40, -25, 30);
                r64 = HotClampSignDivRemI64(30, -5000000000L, 5000000000L);
                rd = HotClampRoundingF64(35);
                rf = HotClampRoundingF32(30);
            }

            // Edge cases: -0.0, NaN, negative fractions
            double[] edges = new double[] { -0.5, -0.0, 0.0, 0.5, -2.7, 2.7, double.NaN };
            long edgeMask = 0L;
            for (int r = 0; r < 4; r++)
            {
                edgeMask = 0L;
                for (int i = 0; i < edges.Length; i++)
                {
                    double x = edges[i];
                    long bf = BitConverter.DoubleToInt64Bits(EvalFloorF64(x));
                    long bc = BitConverter.DoubleToInt64Bits(EvalCeilF64(x));
                    long bt = BitConverter.DoubleToInt64Bits(EvalTruncF64(x));
                    long bcl = BitConverter.DoubleToInt64Bits(EvalClampF64(x, 0.0, 1.0));
                    if (!double.IsNaN(x))
                    {
                        edgeMask ^= bf ^ (bc << 1) ^ (bt << 2) ^ (bcl << 3);
                    }
                    else
                    {
                        if (double.IsNaN(EvalClampF64(x, 0.0, 1.0))) edgeMask ^= 0x5555L;
                    }
                }
            }

            // Negative-soundness: min > max throws ArgumentException cleanly even after JIT promotion!
            int exMask = 0;
            for (int r = 0; r < 4; r++)
            {
                _ = EvalClampI32(5, 0, 10);
                _ = EvalClampF64(0.5, 0.0, 1.0);
                try { _ = EvalClampI32(5, 10, 0); }
                catch (ArgumentException) { exMask |= 1 << 0; }
                try { _ = EvalClampF64(0.5, 2.0, 1.0); }
                catch (ArgumentException) { exMask |= 1 << 1; }
            }

            // Tuple Math.DivRem overloads (int & long) + float/double Math.Sign
            (int q32, int rem32) = Math.DivRem(-12345, 97);
            (long q64, long rem64) = Math.DivRem(-9876543210123L, 10007L);
            int sD = Math.Sign(-3.5) + Math.Sign(0.0) * 10 + Math.Sign(7.2) * 100;
            int sF = Math.Sign(-1.2f) + MathF.Sign(4.5f) * 10;

            Console.WriteLine(r32);
            Console.WriteLine(r64);
            Console.WriteLine(BitConverter.DoubleToInt64Bits(rd));
            Console.WriteLine(BitConverter.SingleToInt32Bits(rf));
            Console.WriteLine(edgeMask);
            Console.WriteLine(exMask);
            Console.WriteLine(q32 + "," + rem32 + "|" + q64 + "," + rem64 + "|" + sD + "," + sF);
            return 0;
        }
    }
}
"#;

fn to_jit_value(v: Value) -> Result<JitValue, Box<dyn Error>> {
    match v {
        Value::I32(x) => Ok(JitValue::I32(x)),
        Value::I64(x) => Ok(JitValue::I64(x)),
        Value::F32(b) => Ok(JitValue::F32(b)),
        Value::F64(b) => Ok(JitValue::F64(b)),
        other => Err(format!("unsupported test arg value {other:?}").into()),
    }
}

fn from_jit_value(v: Option<JitValue>) -> Result<Option<Value>, Box<dyn Error>> {
    match v {
        None => Ok(None),
        Some(JitValue::I32(x)) => Ok(Some(Value::I32(x))),
        Some(JitValue::I64(x)) => Ok(Some(Value::I64(x))),
        Some(JitValue::F32(b)) => Ok(Some(Value::F32(b))),
        Some(JitValue::F64(b)) => Ok(Some(Value::F64(b))),
        other => Err(format!("unexpected JIT return value {other:?}").into()),
    }
}

fn run_method_t0_t1_t2(
    assembly: &ManagedAssembly,
    method_name: &str,
    args: &[Value],
) -> Result<(Option<Value>, CompileReport, CompileReport), Box<dyn Error>> {
    let pe = PeImage::parse(assembly.bytes())?;
    let metadata = Metadata::from_pe(&pe)?;
    let token = assembly.find_method_token(method_name)?;

    let mut interp = ForgeClrRuntime::with_config(ExecutionConfig::default())
        .with_execution_mode(ExecutionMode::InterpreterOnly);
    let t0_val = interp.invoke_method(assembly, method_name, args)?;

    let jit_args: Vec<JitValue> = args
        .iter()
        .copied()
        .map(to_jit_value)
        .collect::<Result<_, _>>()?;

    let mut engine = JitEngine::new();
    let (m1, r1) = engine.compile_assembly_method_with_level(
        &pe,
        &metadata,
        token,
        OptLevel::Tier1Baseline,
    )?;
    assert_eq!(r1.opt_level, OptLevel::Tier1Baseline);
    assert!(r1.unwind_entry_verified);
    assert!(m1.is_execute_read_only()?);

    let (m2, r2) = engine.compile_assembly_method_with_level(
        &pe,
        &metadata,
        token,
        OptLevel::Tier2Optimizing,
    )?;
    assert_eq!(r2.opt_level, OptLevel::Tier2Optimizing);
    assert!(r2.unwind_entry_verified);
    assert!(m2.is_execute_read_only()?);

    let t1_val = from_jit_value(m1.invoke(&jit_args)?)?;
    let t2_val = from_jit_value(m2.invoke(&jit_args)?)?;
    assert_eq!(
        t0_val, t1_val,
        "{method_name}: Tier 1 x64 JIT diverged from Tier 0 Interpreter"
    );
    assert_eq!(
        t0_val, t2_val,
        "{method_name}: Tier 2 Optimizing x64 JIT diverged from Tier 0 Interpreter"
    );
    Ok((t0_val, r1, r2))
}

#[test]
fn diff_25c_01_numerics_complex_vectors_matrix_quaternion() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("Phase25CNumericsDiff", DIFF_25C_01_NUMERICS_CS, cfg)?;
        assert!(
            outcome.matched,
            "diff_25c_01 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
            outcome.dotnet_exit_code,
            outcome.dotnet_stdout,
            outcome.forge_exit_code,
            outcome.forge_stdout,
            outcome.forge_cli_exit_code,
            outcome.forge_cli_stdout,
            outcome.forge_cli_stderr
        );
    }
    Ok(())
}

#[test]
fn diff_25c_02_crypto_sha384_sha512_hmac_pbkdf2_hkdf() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("Phase25CCryptoDiff", DIFF_25C_02_CRYPTO_CS, cfg)?;
        assert!(
            outcome.matched,
            "diff_25c_02 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
            outcome.dotnet_exit_code,
            outcome.dotnet_stdout,
            outcome.forge_exit_code,
            outcome.forge_stdout,
            outcome.forge_cli_exit_code,
            outcome.forge_cli_stdout,
            outcome.forge_cli_stderr
        );
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn jit25c_03_math_clamp_rounding_and_divrem_4way() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "Phase25CJitMathDiff",
            JIT25C_03_MATH_CLAMP_ROUND_DIVREM_CS,
            cfg,
        )?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({cfg}): {}",
            dotnet.stderr
        );

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // 1. Tier 0 Interpreter == .NET 10
        let mut t0_rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let t0_res = t0_rt.execute_entry_point(&assembly)?;
        assert_eq!(t0_res.exit_code, dotnet.exit_code);
        assert_eq!(
            t0_res.stdout, dotnet.stdout,
            "jit25c_03 ({cfg}) Tier 0 mismatch vs .NET 10"
        );

        // 2. Direct 4-way T0 == T1 == T2 verification on every hot compute loop & edge case!
        let (_, _, r2_i32) = run_method_t0_t1_t2(
            &assembly,
            "HotClampSignDivRemI32",
            &[Value::I32(40), Value::I32(-25), Value::I32(30)],
        )?;
        assert!(r2_i32.unwind_entry_verified);
        assert!(r2_i32.registers_allocated > 0);

        let (_, _, r2_i64) = run_method_t0_t1_t2(
            &assembly,
            "HotClampSignDivRemI64",
            &[
                Value::I32(30),
                Value::I64(-5_000_000_000),
                Value::I64(5_000_000_000),
            ],
        )?;
        assert!(r2_i64.unwind_entry_verified);
        assert!(r2_i64.registers_allocated > 0);

        let (_, _, rep_double) =
            run_method_t0_t1_t2(&assembly, "HotClampRoundingF64", &[Value::I32(35)])?;
        assert!(rep_double.unwind_entry_verified);
        assert!(rep_double.registers_allocated > 0);

        let (_, _, rep_single) =
            run_method_t0_t1_t2(&assembly, "HotClampRoundingF32", &[Value::I32(30)])?;
        assert!(rep_single.unwind_entry_verified);
        assert!(rep_single.registers_allocated > 0);

        for x in [-0.5_f64, -0.0, 0.0, 0.5, -2.7, 2.7] {
            let v = Value::from_f64(x);
            let _ = run_method_t0_t1_t2(&assembly, "EvalFloorF64", &[v])?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalCeilF64", &[v])?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalTruncF64", &[v])?;
            let _ = run_method_t0_t1_t2(
                &assembly,
                "EvalClampF64",
                &[v, Value::from_f64(0.0), Value::from_f64(1.0)],
            )?;
        }

        // 3. Full TieredJit execution at BOTH Tier 1 & Tier 2 (including ArgumentException unwind!)
        for opt_level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
            let mut tiered_rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
                .with_execution_mode(ExecutionMode::TieredJit(
                    TieredConfig::new(2).with_opt_level(opt_level),
                ));
            let res = tiered_rt.execute_entry_point(&assembly)?;
            assert_eq!(res.exit_code, dotnet.exit_code);
            assert_eq!(
                res.stdout, dotnet.stdout,
                "jit25c_03 ({cfg}, {opt_level:?}) tiered stdout mismatch vs .NET 10"
            );
            let stats = tiered_rt.tiered_stats();
            assert!(
                stats.promoted_methods >= 9,
                "jit25c_03 ({cfg}, {opt_level:?}) expected >= 9 promoted methods, got {stats:?}"
            );
            assert!(
                stats.jit_exceptions_unwound >= 4,
                "jit25c_03 ({cfg}, {opt_level:?}) expected >= 4 unwound ArgumentExceptions from JIT, got {stats:?}"
            );
        }
    }
    Ok(())
}
