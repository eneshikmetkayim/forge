//! Automated 4-way `.NET 10 LTS` vs `ForgeCLR` Tier 0 Interpreter vs Tier 1 Baseline
//! Windows x64 SSE2 JIT vs Tier 2 Optimizing Windows x64 SSE2 JIT differential test suite
//! for IEEE-754 `float`/`double` (`r4`/`r8`) support (Phase 14A).
//!
//! Each test compiles real `net10.0` C# programs in BOTH `Debug` and `Release`
//! configurations using Microsoft's `.NET 10` SDK and asserts exact bit-for-bit and
//! stdout/exit-code equivalence across:
//!
//! 1. Microsoft `.NET 10 LTS` (`dotnet <dll>`, invariant globalization)
//! 2. `ForgeCLR` Tier 0 Reference Interpreter (`ExecutionMode::InterpreterOnly`)
//! 3. `ForgeCLR` Tier 1 Baseline Custom Windows x64 SSE2 JIT (`OptLevel::Tier1Baseline`)
//! 4. `ForgeCLR` Tier 2 Optimizing Custom Windows x64 SSE2 JIT (`OptLevel::Tier2Optimizing`)

#![forbid(unsafe_code)]

use std::error::Error;

use forge_clr::{
    ExecutionConfig, ExecutionMode, ForgeClrRuntime, GcHeap, GcPolicy, ManagedAssembly,
    StaticStorage, TieredConfig, TypeTable, Value,
};
use forge_differential::{BuildConfiguration, DifferentialRunner};
use forge_jit::{CompileReport, JitEngine, JitFaultKind, JitRuntimeContext, JitValue, OptLevel};
use forge_metadata::Metadata;
use forge_pe::PeImage;

const FP_DIFF_01_CS: &str = r"using System;

namespace Phase14AFpDiff01
{
    public sealed class Measurement
    {
        public float SingleVal;
        public double DoubleVal;
        public static double StaticBias = 1.25;
        public static float StaticScale = 2.5f;

        public Measurement(float s, double d)
        {
            SingleVal = s;
            DoubleVal = d;
        }
    }

    public static class Program
    {
        public static double MixedArithmetic(int a, uint b, long c, ulong d, float f, double g)
        {
            double x = (double)a + (double)b * 0.5 + (double)c * 0.25 + (double)d * 0.125;
            float fs = f * 3.0f - 1.5f;
            double y = (double)fs + g / 2.0;
            return (x + y) - ((double)a % 3.0);
        }

        public static long ConvertRoundTrip(double v, float f)
        {
            int i4 = (int)v;
            uint u4 = (uint)(v > 0 ? v : -v);
            long i8 = (long)(v * 1000.0);
            ulong u8 = (ulong)(v > 0 ? v * 100.0 : -v * 100.0);
            int fi4 = (int)f;
            float narrowed = (float)v;
            double widened = (double)narrowed;
            return (long)i4 + (long)u4 + i8 + (long)u8 + (long)fi4 + (long)(widened * 10.0);
        }

        public static double SumDoubleArray(int n)
        {
            double[] arr = new double[n];
            for (int i = 0; i < arr.Length; i++)
            {
                arr[i] = (double)i * 1.5 - 3.25;
            }
            double sum = 0.0;
            for (int i = 0; i < arr.Length; i++)
            {
                sum += arr[i];
            }
            return sum;
        }

        public static float SumFloatArray(int n)
        {
            float[] arr = new float[n];
            for (int i = 0; i < arr.Length; i++)
            {
                arr[i] = (float)i * 0.5f + 0.25f;
            }
            float sum = 0.0f;
            for (int i = 0; i < arr.Length; i++)
            {
                sum += arr[i];
            }
            return sum;
        }

        public static int Main()
        {
            double m1 = MixedArithmetic(-17, 42u, 1000L, 4000UL, 4.5f, 9.25);
            long rt = ConvertRoundTrip(123.75, -19.25f);
            double dsum = SumDoubleArray(16);
            float fsum = SumFloatArray(12);

            double[] initD = new double[] { 1.5, -2.25, 3.75, 0.5 };
            float[] initF = new float[] { 0.25f, 1.5f, -0.75f };
            double initDSum = 0.0;
            for (int i = 0; i < initD.Length; i++) initDSum += initD[i];
            float initFSum = 0.0f;
            for (int i = 0; i < initF.Length; i++) initFSum += initF[i];

            Measurement m = new Measurement(1.5f, 4.75);
            double fieldExpr = (double)m.SingleVal * (double)Measurement.StaticScale
                + m.DoubleVal + Measurement.StaticBias;

            object boxedD = 6.25;
            object boxedF = 2.5f;
            double unboxedD = (double)boxedD;
            float unboxedF = (float)boxedF;

            Console.WriteLine(m1);
            Console.WriteLine(rt);
            Console.WriteLine(dsum);
            Console.WriteLine(fsum);
            Console.WriteLine(initDSum);
            Console.WriteLine(initFSum);
            Console.WriteLine(fieldExpr);
            Console.WriteLine(unboxedD);
            Console.WriteLine(unboxedF);
            Console.WriteLine(boxedD.ToString());
            Console.WriteLine(boxedF.ToString());
            return 0;
        }
    }
}
";

const FP_DIFF_02_CS: &str = r"using System;

namespace Phase14AFpDiff02
{
    public static class Program
    {
        public static int ClassifyComparisons(double a, double b)
        {
            int mask = 0;
            if (a == b) mask |= 1 << 0;
            if (a != b) mask |= 1 << 1;
            if (a < b) mask |= 1 << 2;
            if (a <= b) mask |= 1 << 3;
            if (a > b) mask |= 1 << 4;
            if (a >= b) mask |= 1 << 5;

            bool eq = (a == b);
            bool ne = (a != b);
            bool lt = (a < b);
            bool le = (a <= b);
            bool gt = (a > b);
            bool ge = (a >= b);
            if (eq) mask |= 1 << 6;
            if (ne) mask |= 1 << 7;
            if (lt) mask |= 1 << 8;
            if (le) mask |= 1 << 9;
            if (gt) mask |= 1 << 10;
            if (ge) mask |= 1 << 11;
            return mask;
        }

        public static int ClassifyComparisonsF32(float a, float b)
        {
            int mask = 0;
            if (a == b) mask |= 1 << 0;
            if (a != b) mask |= 1 << 1;
            if (a < b) mask |= 1 << 2;
            if (a <= b) mask |= 1 << 3;
            if (a > b) mask |= 1 << 4;
            if (a >= b) mask |= 1 << 5;
            return mask;
        }

        public static double SignedZeroAndInfExpr(double a, double b)
        {
            double neg = -a;
            double div = neg / b;
            return div;
        }

        public static double FloatRemainder(double a, double b)
        {
            return a % b;
        }

        public static int Main()
        {
            double posZero = 0.0;
            double negZero = -0.0;
            double posInf = 1.0 / posZero;
            double negInf = -1.0 / posZero;
            double nan = 0.0 / posZero;

            float fPosZero = 0.0f;
            float fNegZero = -0.0f;
            float fPosInf = 1.0f / fPosZero;
            float fNegInf = -1.0f / fPosZero;
            float fNan = 0.0f / fPosZero;

            Console.WriteLine(ClassifyComparisons(nan, nan));
            Console.WriteLine(ClassifyComparisons(nan, 1.0));
            Console.WriteLine(ClassifyComparisons(1.0, nan));
            Console.WriteLine(ClassifyComparisons(negZero, posZero));
            Console.WriteLine(ClassifyComparisons(negInf, posInf));
            Console.WriteLine(ClassifyComparisons(posInf, posInf));
            Console.WriteLine(ClassifyComparisonsF32(fNan, 1.0f));
            Console.WriteLine(ClassifyComparisonsF32(fNegZero, fPosZero));
            Console.WriteLine(ClassifyComparisonsF32(fNegInf, fPosInf));

            Console.WriteLine(Double.IsNaN(nan));
            Console.WriteLine(Double.IsNaN(1.5));
            Console.WriteLine(Double.IsInfinity(posInf));
            Console.WriteLine(Double.IsInfinity(negInf));
            Console.WriteLine(Double.IsPositiveInfinity(posInf));
            Console.WriteLine(Double.IsPositiveInfinity(negInf));
            Console.WriteLine(Double.IsNegativeInfinity(negInf));
            Console.WriteLine(Double.IsNegativeInfinity(posInf));
            Console.WriteLine(Single.IsNaN(fNan));
            Console.WriteLine(Single.IsInfinity(fPosInf));
            Console.WriteLine(Single.IsNegativeInfinity(fNegInf));

            Console.WriteLine(BitConverter.DoubleToInt64Bits(posZero));
            Console.WriteLine(BitConverter.DoubleToInt64Bits(negZero));
            Console.WriteLine(BitConverter.DoubleToInt64Bits(posInf));
            Console.WriteLine(BitConverter.DoubleToInt64Bits(negInf));
            Console.WriteLine(BitConverter.DoubleToInt64Bits(SignedZeroAndInfExpr(0.0, 2.0)));
            Console.WriteLine(BitConverter.DoubleToInt64Bits(BitConverter.Int64BitsToDouble(BitConverter.DoubleToInt64Bits(-3.75))));

            Console.WriteLine(BitConverter.SingleToInt32Bits(fPosZero));
            Console.WriteLine(BitConverter.SingleToInt32Bits(fNegZero));
            Console.WriteLine(BitConverter.SingleToInt32Bits(BitConverter.Int32BitsToSingle(BitConverter.SingleToInt32Bits(2.5f))));

            Console.WriteLine(FloatRemainder(7.5, 2.0));
            Console.WriteLine(FloatRemainder(-7.5, 2.0));
            Console.WriteLine(Double.IsNaN(FloatRemainder(5.0, 0.0)));
            Console.WriteLine(Double.IsNaN(FloatRemainder(posInf, 2.0)));

            Console.WriteLine(posZero);
            Console.WriteLine(negZero);
            Console.WriteLine(posInf);
            Console.WriteLine(negInf);
            Console.WriteLine(nan);
            return 0;
        }
    }
}
";

const FP_DIFF_03_CS: &str = r"using System;

namespace Phase14AFpDiff03
{
    public static class Program
    {
        public static double DotProductLoop(int n)
        {
            double[] a = new double[n];
            double[] b = new double[n];
            for (int i = 0; i < n; i++)
            {
                a[i] = (double)(i + 1) * 0.5;
                b[i] = (double)(n - i) * 0.25;
            }
            double acc = 0.0;
            for (int i = 0; i < n; i++)
            {
                acc += a[i] * b[i];
            }
            return acc;
        }

        public static double NewtonSqrtPoly(double x, int steps)
        {
            double guess = x * 0.5 + 1.0;
            for (int i = 0; i < steps; i++)
            {
                guess = 0.5 * (guess + x / guess);
            }
            double err = Math.Abs(guess - Math.Sqrt(x));
            return guess + err;
        }

        public static double SimpsonIntegrate(int n)
        {
            double a = 0.0;
            double b = 4.0;
            double h = (b - a) / (double)n;
            double sum = 0.0;
            for (int i = 0; i <= n; i++)
            {
                double x = a + (double)i * h;
                double fx = (x * x * x) - (2.0 * x * x) + (3.0 * x) + 1.0;
                double w = (i == 0 || i == n) ? 1.0 : ((i % 2 == 0) ? 2.0 : 4.0);
                sum += w * fx;
            }
            return (h / 3.0) * sum;
        }

        public static float FloatPolyLoop(float x, int n)
        {
            float acc = 0.0f;
            float p = 1.0f;
            for (int i = 0; i < n; i++)
            {
                acc += p * ((float)(i + 1) * 0.25f);
                p *= x;
            }
            return acc;
        }

        public static int Main()
        {
            double dot = 0.0;
            double newton = 0.0;
            double integ = 0.0;
            float fpoly = 0.0f;
            for (int iter = 0; iter < 5; iter++)
            {
                dot = DotProductLoop(64);
                newton = NewtonSqrtPoly(144.0 + (double)iter, 12);
                integ = SimpsonIntegrate(40);
                fpoly = FloatPolyLoop(0.5f, 10);
            }

            Console.WriteLine(BitConverter.DoubleToInt64Bits(dot));
            Console.WriteLine(BitConverter.DoubleToInt64Bits(newton));
            Console.WriteLine(BitConverter.DoubleToInt64Bits(integ));
            Console.WriteLine(BitConverter.SingleToInt32Bits(fpoly));

            Console.WriteLine(Math.Floor(2.7));
            Console.WriteLine(Math.Floor(-2.3));
            Console.WriteLine(Math.Ceiling(2.3));
            Console.WriteLine(Math.Ceiling(-2.7));
            Console.WriteLine(Math.Round(2.5));
            Console.WriteLine(Math.Round(3.5));
            Console.WriteLine(Math.Truncate(-3.9));
            Console.WriteLine(Math.Min(3.5, -1.25));
            Console.WriteLine(Math.Max(3.5, -1.25));
            Console.WriteLine(Math.Clamp(12.5, 0.0, 10.0));
            Console.WriteLine(Math.Sqrt(81.0));
            Console.WriteLine(Math.Pow(2.0, 10.0));
            Console.WriteLine(Math.Round(Math.Sin(0.0) * 1000.0));
            Console.WriteLine(Math.Round(Math.Cos(0.0) * 1000.0));
            Console.WriteLine(Math.Round(Math.Exp(0.0) * 1000.0));
            Console.WriteLine(Math.Round(Math.Log(1.0) * 1000.0));
            Console.WriteLine(MathF.Abs(-4.5f));
            Console.WriteLine(MathF.Sqrt(16.0f));
            Console.WriteLine(MathF.Round(2.5f));
            Console.WriteLine(MathF.Round(3.5f));
            return 0;
        }
    }
}
";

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
    with_gc_context: bool,
) -> Result<(Option<Value>, CompileReport, CompileReport), Box<dyn Error>> {
    let pe = PeImage::parse(assembly.bytes())?;
    let metadata = Metadata::from_pe(&pe)?;
    let token = assembly.find_method_token(method_name)?;

    // Tier 0 Interpreter
    let mut interp = ForgeClrRuntime::with_config(ExecutionConfig::default())
        .with_execution_mode(ExecutionMode::InterpreterOnly);
    let t0_val = interp.invoke_method(assembly, method_name, args)?;

    let jit_args: Vec<JitValue> = args
        .iter()
        .copied()
        .map(to_jit_value)
        .collect::<Result<_, _>>()?;

    // Tier 1 Baseline SSE2 x64 JIT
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

    // Tier 2 Optimizing SSE2 x64 JIT
    let (m2, r2) = engine.compile_assembly_method_with_level(
        &pe,
        &metadata,
        token,
        OptLevel::Tier2Optimizing,
    )?;
    assert_eq!(r2.opt_level, OptLevel::Tier2Optimizing);
    assert!(r2.unwind_entry_verified);
    assert!(m2.is_execute_read_only()?);

    let (t1_raw, t2_raw) = if with_gc_context {
        let types = TypeTable::from_metadata(&metadata)?;
        let mut heap1 = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
        let mut statics1 = StaticStorage::default();
        let mut ctx1 = JitRuntimeContext::new(&mut heap1, &mut statics1, &[], &[])
            .with_type_table(&types)
            .with_force_collect_once(true);
        let v1 = m1.invoke_with_context(&jit_args, &mut ctx1)?;
        assert_eq!(ctx1.fault(), JitFaultKind::None);

        let mut heap2 = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
        let mut statics2 = StaticStorage::default();
        let mut ctx2 = JitRuntimeContext::new(&mut heap2, &mut statics2, &[], &[])
            .with_type_table(&types)
            .with_force_collect_once(true);
        let v2 = m2.invoke_with_context(&jit_args, &mut ctx2)?;
        assert_eq!(ctx2.fault(), JitFaultKind::None);
        (v1, v2)
    } else {
        (m1.invoke(&jit_args)?, m2.invoke(&jit_args)?)
    };

    let t1_val = from_jit_value(t1_raw)?;
    let t2_val = from_jit_value(t2_raw)?;
    assert_eq!(
        t0_val, t1_val,
        "{method_name}: Tier 1 SSE2 JIT diverged from Tier 0 Interpreter"
    );
    assert_eq!(
        t0_val, t2_val,
        "{method_name}: Tier 2 Optimizing SSE2 JIT diverged from Tier 0 Interpreter"
    );
    Ok((t0_val, r1, r2))
}

#[test]
fn fp_diff_01_arithmetic_conversions_and_arrays() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source("Phase14AFpDiff01", FP_DIFF_01_CS, cfg)?;
        let outcome = runner.compare_compiled(&compiled)?;
        assert!(
            outcome.matched,
            "fp_diff_01 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}",
            outcome.dotnet_exit_code,
            outcome.dotnet_stdout,
            outcome.forge_exit_code,
            outcome.forge_stdout
        );

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;
        let (_, _, r2_mix) = run_method_t0_t1_t2(
            &assembly,
            "MixedArithmetic",
            &[
                Value::I32(-17),
                Value::I32(42),
                Value::I64(1000),
                Value::I64(4000),
                Value::from_f32(4.5),
                Value::from_f64(9.25),
            ],
            false,
        )?;
        assert!(r2_mix.unwind_entry_verified);

        let _ = run_method_t0_t1_t2(
            &assembly,
            "ConvertRoundTrip",
            &[Value::from_f64(123.75), Value::from_f32(-19.25)],
            false,
        )?;
        let (_, _, double_arr_report) =
            run_method_t0_t1_t2(&assembly, "SumDoubleArray", &[Value::I32(16)], true)?;
        assert!(double_arr_report.registers_allocated > 0);
        let (_, _, single_arr_report) =
            run_method_t0_t1_t2(&assembly, "SumFloatArray", &[Value::I32(12)], true)?;
        assert!(single_arr_report.registers_allocated > 0);
    }
    Ok(())
}

#[test]
fn fp_diff_02_ieee754_edge_cases_nan_inf_signed_zero() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source("Phase14AFpDiff02", FP_DIFF_02_CS, cfg)?;
        let outcome = runner.compare_compiled(&compiled)?;
        assert!(
            outcome.matched,
            "fp_diff_02 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}",
            outcome.dotnet_exit_code,
            outcome.dotnet_stdout,
            outcome.forge_exit_code,
            outcome.forge_stdout
        );

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;
        let pairs_f64 = [
            (f64::NAN, f64::NAN),
            (f64::NAN, 1.0),
            (1.0, f64::NAN),
            (-0.0, 0.0),
            (f64::NEG_INFINITY, f64::INFINITY),
            (f64::INFINITY, f64::INFINITY),
            (1.5, 2.5),
            (2.5, 1.5),
        ];
        for (a, b) in pairs_f64 {
            let _ = run_method_t0_t1_t2(
                &assembly,
                "ClassifyComparisons",
                &[Value::from_f64(a), Value::from_f64(b)],
                false,
            )?;
        }
        for (a, b) in [(f32::NAN, 1.0f32), (-0.0f32, 0.0f32), (1.0f32, 2.0f32)] {
            let _ = run_method_t0_t1_t2(
                &assembly,
                "ClassifyComparisonsF32",
                &[Value::from_f32(a), Value::from_f32(b)],
                false,
            )?;
        }
        // Verify bit-exact -0.0 and frem across Tier 0, Tier 1, Tier 2.
        let (neg_z, _, _) = run_method_t0_t1_t2(
            &assembly,
            "SignedZeroAndInfExpr",
            &[Value::from_f64(0.0), Value::from_f64(2.0)],
            false,
        )?;
        assert_eq!(neg_z, Some(Value::from_f64(-0.0)));

        let _ = run_method_t0_t1_t2(
            &assembly,
            "FloatRemainder",
            &[Value::from_f64(-7.5), Value::from_f64(2.0)],
            false,
        )?;
    }
    Ok(())
}

#[test]
fn fp_diff_03_math_and_4way_sse2_jit_hot_loops() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source("Phase14AFpDiff03", FP_DIFF_03_CS, cfg)?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(dotnet.exit_code, 0, "dotnet failed: {}", dotnet.stderr);

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // 1. Tier 0 Interpreter
        let mut t0_rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let t0_res = t0_rt.execute_entry_point(&assembly)?;
        assert_eq!(t0_res.exit_code, dotnet.exit_code);
        assert_eq!(
            t0_res.stdout, dotnet.stdout,
            "fp_diff_03 ({cfg}) Tier 0 stdout mismatch vs .NET 10"
        );

        // 2. Direct 4-way verification (Tier 0 == Tier 1 SSE2 JIT == Tier 2 Optimizing SSE2 JIT)
        // on every hot float/double kernel, proving real SSE2 compilation + XMM regalloc!
        let (_, _, r2_dot) =
            run_method_t0_t1_t2(&assembly, "DotProductLoop", &[Value::I32(64)], true)?;
        assert!(
            r2_dot.registers_allocated > 0,
            "DotProductLoop ({cfg}) must allocate registers in Tier 2"
        );

        let (_, _, r2_newton) = run_method_t0_t1_t2(
            &assembly,
            "NewtonSqrtPoly",
            &[Value::from_f64(144.0), Value::I32(12)],
            false,
        )?;
        assert!(
            r2_newton.registers_allocated > 0,
            "NewtonSqrtPoly ({cfg}) must allocate registers in Tier 2"
        );

        let (_, _, r2_simpson) =
            run_method_t0_t1_t2(&assembly, "SimpsonIntegrate", &[Value::I32(40)], false)?;
        assert!(
            r2_simpson.registers_allocated > 0,
            "SimpsonIntegrate ({cfg}) must allocate registers in Tier 2"
        );

        let (_, _, r2_fpoly) = run_method_t0_t1_t2(
            &assembly,
            "FloatPolyLoop",
            &[Value::from_f32(0.5), Value::I32(10)],
            false,
        )?;
        assert!(
            r2_fpoly.registers_allocated > 0,
            "FloatPolyLoop ({cfg}) must allocate registers in Tier 2"
        );

        // 3. Tiered execution through ForgeClrRuntime (Tier 1 & Tier 2) proving hot float
        // methods are ACTUALLY promoted & dispatched to native SSE2 JIT (zero silent fallback!).
        for opt_level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
            let mut tiered_rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
                .with_execution_mode(ExecutionMode::TieredJit(
                    TieredConfig::new(2).with_opt_level(opt_level),
                ));
            let res = tiered_rt.execute_entry_point(&assembly)?;
            assert_eq!(res.exit_code, dotnet.exit_code);
            assert_eq!(
                res.stdout, dotnet.stdout,
                "fp_diff_03 ({cfg}, {opt_level:?}) tiered stdout mismatch vs .NET 10"
            );
            let stats = tiered_rt.tiered_stats();
            assert!(
                stats.promoted_methods >= 4,
                "fp_diff_03 ({cfg}, {opt_level:?}) expected >= 4 promoted float/double methods, got {stats:?}"
            );
            assert!(
                stats.tier1_jit_calls >= 12,
                "fp_diff_03 ({cfg}, {opt_level:?}) expected >= 12 native SSE2 JIT calls, got {stats:?}"
            );
        }
    }
    Ok(())
}
