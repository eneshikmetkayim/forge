//! Automated 4-way `.NET 10 LTS` vs `ForgeCLR` Tier 0 Interpreter vs Tier 1 Baseline
//! Windows x64 SSE2 JIT vs Tier 2 Optimizing Windows x64 SSE2 JIT differential test suite
//! for Phase 16D:
//!
//! 1. `double[]` & `float[]` SSE2 managed array loops + `NullReferenceException` /
//!    `IndexOutOfRangeException` clean unwind through `forge-eh`.
//! 2. Native SSE2 `System.Math` / `System.MathF` intrinsics (`Sqrt`, `Abs`, `Min`, `Max`)
//!    with 100% bit-exact `NaN`, `-0.0`, `+0.0`, `+Inf`, and `-Inf` parity.
//! 3. Tier 2 SSA optimization passes: small-leaf function inlining (`functions_inlined`),
//!    loop-invariant code motion (`loop_invariants_hoisted`), and integer algebraic strength
//!    reduction (`strength_reductions`) with W^X + PE32+ SEH verification.
//!
//! Every test compiles real `net10.0` C# programs in BOTH `Debug` and `Release`
//! configurations using Microsoft's `.NET 10` SDK (`10.0.405`) and verifies 4-way
//! equivalence: `.NET 10.0.405 == Tier 0 == Tier 1 == Tier 2`.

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

const JIT16D_01_ARRAYS_SSE2_CS: &str = r"using System;

namespace Phase16DJitArraysSse2
{
    public static class Program
    {
        public static double DoubleDotProduct(int n)
        {
            double[] a = new double[n];
            double[] b = new double[n];
            for (int i = 0; i < a.Length; i++)
            {
                a[i] = (double)(i + 1) * 0.75 - 2.5;
                b[i] = (double)(n - i) * 0.125 + 1.0;
            }
            double acc = 0.0;
            for (int i = 0; i < a.Length; i++)
            {
                acc += a[i] * b[i];
            }
            return acc;
        }

        public static float FloatScaleAndSum(int n, float scale)
        {
            float[] arr = new float[n];
            for (int i = 0; i < arr.Length; i++)
            {
                arr[i] = ((float)i * 0.5f - 1.25f) * scale;
            }
            float sum = 0.0f;
            for (int i = 0; i < arr.Length; i++)
            {
                sum += arr[i];
            }
            return sum;
        }

        public static double ReadDoubleElem(double[] arr, int index)
        {
            return arr[index];
        }

        public static float WriteAndReadFloatElem(float[] arr, int index, float val)
        {
            arr[index] = val;
            return arr[index];
        }

        public static int DoubleArrayLen(double[] arr)
        {
            return arr.Length;
        }

        public static int Main()
        {
            double dot = 0.0;
            float fsum = 0.0f;
            for (int r = 0; r < 4; r++)
            {
                dot = DoubleDotProduct(48);
                fsum = FloatScaleAndSum(32, 1.75f);
            }

            double[] dArr = new double[] { 1.25, -2.5, 3.75, 4.5 };
            float[] fArr = new float[] { 0.5f, -1.5f, 2.25f };

            double okRead = 0.0;
            float okWrite = 0.0f;
            int okLen = 0;
            // Warm up helpers so tiered JIT compiles them natively before triggering faults.
            for (int i = 0; i < 3; i++)
            {
                okRead = ReadDoubleElem(dArr, i);
                okWrite = WriteAndReadFloatElem(fArr, i, (float)(i + 1) * 0.5f);
                okLen = DoubleArrayLen(dArr);
            }

            int faultMask = 0;
            try
            {
                double[]? nullD = null;
                _ = ReadDoubleElem(nullD!, 0);
            }
            catch (NullReferenceException)
            {
                faultMask |= 1 << 0;
            }

            try
            {
                double[]? nullD2 = null;
                _ = DoubleArrayLen(nullD2!);
            }
            catch (NullReferenceException)
            {
                faultMask |= 1 << 1;
            }

            try
            {
                _ = ReadDoubleElem(dArr, -1);
            }
            catch (IndexOutOfRangeException)
            {
                faultMask |= 1 << 2;
            }

            try
            {
                _ = ReadDoubleElem(dArr, 4);
            }
            catch (IndexOutOfRangeException)
            {
                faultMask |= 1 << 3;
            }

            try
            {
                float[]? nullF = null;
                _ = WriteAndReadFloatElem(nullF!, 0, 1.0f);
            }
            catch (NullReferenceException)
            {
                faultMask |= 1 << 4;
            }

            try
            {
                _ = WriteAndReadFloatElem(fArr, 9, 1.0f);
            }
            catch (IndexOutOfRangeException)
            {
                faultMask |= 1 << 5;
            }

            Console.WriteLine(BitConverter.DoubleToInt64Bits(dot));
            Console.WriteLine(BitConverter.SingleToInt32Bits(fsum));
            Console.WriteLine(BitConverter.DoubleToInt64Bits(okRead));
            Console.WriteLine(BitConverter.SingleToInt32Bits(okWrite));
            Console.WriteLine(okLen);
            Console.WriteLine(faultMask);
            return 0;
        }
    }
}
";

const JIT16D_02_MATH_INTRINSICS_CS: &str = r"using System;

namespace Phase16DJitMathIntrinsics
{
    public static class Program
    {
        public static double EvalSqrtF64(double x) => Math.Sqrt(x);
        public static float EvalSqrtF32(float x) => MathF.Sqrt(x);
        public static double EvalAbsF64(double x) => Math.Abs(x);
        public static float EvalAbsF32(float x) => MathF.Abs(x);
        public static double EvalMinF64(double a, double b) => Math.Min(a, b);
        public static double EvalMaxF64(double a, double b) => Math.Max(a, b);
        public static float EvalMinF32(float a, float b) => MathF.Min(a, b);
        public static float EvalMaxF32(float a, float b) => MathF.Max(a, b);

        public static double CombinedMathLoop(double x, double y, int n)
        {
            double acc = 0.0;
            for (int i = 1; i <= n; i++)
            {
                double v = Math.Abs(x - (double)i * 0.5);
                double s = Math.Sqrt(v + 0.25);
                double lo = Math.Min(s, y);
                double hi = Math.Max(s, y);
                acc += hi - lo;
            }
            return acc;
        }

        public static int Main()
        {
            double posZero = 0.0;
            double negZero = -0.0;
            double posInf = double.PositiveInfinity;
            double negInf = double.NegativeInfinity;
            double nan = double.NaN;

            double[] f64Vals = new double[] { -9.0, -0.0, 0.0, 4.0, 144.0, posInf, negInf, nan };
            for (int i = 0; i < f64Vals.Length; i++)
            {
                double x = f64Vals[i];
                Console.WriteLine(BitConverter.DoubleToInt64Bits(EvalSqrtF64(x)));
                Console.WriteLine(BitConverter.DoubleToInt64Bits(EvalAbsF64(x)));
            }

            double[] pairsA = new double[] { 2.5, -3.5, negZero, posZero, negZero, posZero, nan, 1.5, nan, negInf, posInf };
            double[] pairsB = new double[] { -1.25, 4.0, posZero, negZero, negZero, posZero, 1.5, nan, nan, posInf, negInf };
            for (int i = 0; i < pairsA.Length; i++)
            {
                Console.WriteLine(BitConverter.DoubleToInt64Bits(EvalMinF64(pairsA[i], pairsB[i])));
                Console.WriteLine(BitConverter.DoubleToInt64Bits(EvalMaxF64(pairsA[i], pairsB[i])));
            }

            float fPosZero = 0.0f;
            float fNegZero = -0.0f;
            float fPosInf = float.PositiveInfinity;
            float fNegInf = float.NegativeInfinity;
            float fNan = float.NaN;

            float[] f32Vals = new float[] { -16.0f, fNegZero, fPosZero, 9.0f, fPosInf, fNegInf, fNan };
            for (int i = 0; i < f32Vals.Length; i++)
            {
                float x = f32Vals[i];
                Console.WriteLine(BitConverter.SingleToInt32Bits(EvalSqrtF32(x)));
                Console.WriteLine(BitConverter.SingleToInt32Bits(EvalAbsF32(x)));
            }

            float[] fPairsA = new float[] { 3.5f, -2.0f, fNegZero, fPosZero, fNan, 2.0f, fNegInf };
            float[] fPairsB = new float[] { 1.25f, 5.0f, fPosZero, fNegZero, 2.0f, fNan, fPosInf };
            for (int i = 0; i < fPairsA.Length; i++)
            {
                Console.WriteLine(BitConverter.SingleToInt32Bits(EvalMinF32(fPairsA[i], fPairsB[i])));
                Console.WriteLine(BitConverter.SingleToInt32Bits(EvalMaxF32(fPairsA[i], fPairsB[i])));
            }

            double loopRes = 0.0;
            for (int r = 0; r < 4; r++)
            {
                loopRes = CombinedMathLoop(12.5, 2.5, 24);
            }
            Console.WriteLine(BitConverter.DoubleToInt64Bits(loopRes));
            return 0;
        }
    }
}
";

const JIT16D_03_OPT_PASSES_CS: &str = r"using System;

namespace Phase16DJitOptPasses
{
    public static class Program
    {
        // Small pure single-block leaf helper (inlined into hot loop at Tier 2).
        public static int LeafMix(int x, int y)
        {
            return (x * 8) + (y * 16) + 7;
        }

        // Small pure multi-block leaf helper (inlined into hot loop at Tier 2).
        public static int LeafClampPositive(int v)
        {
            if (v < 0)
            {
                return -v;
            }
            return v;
        }

        // Hot compute loop exercising:
        // - Small-leaf function inlining (LeafMix + LeafClampPositive)
        // - LICM (loop-invariant expressions (a * 7 + b) and ((a ^ 0x55) + (b * 3)))
        // - Integer algebraic strength reduction (* 8, * 16, unsigned / 8, unsigned % 16)
        public static long HotOptimizeKernel(int a, int b, int n)
        {
            long acc = 0L;
            for (int i = 0; i < n; i++)
            {
                int inv1 = (a * 7) + (b * 3);
                int inv2 = (a ^ 0x55) + (b - 11);
                int mixed = LeafMix(i, inv1);
                int clamped = LeafClampPositive(mixed - inv2);
                uint u = (uint)(clamped + i);
                uint reduced = (u / 8u) + (u % 16u);
                acc += (long)(clamped * 4) + (long)reduced;
            }
            return acc;
        }

        public static double HotFloatInlinedLicm(double scale, double bias, int n)
        {
            double acc = 0.0;
            for (int i = 1; i <= n; i++)
            {
                double invFactor = Math.Sqrt(Math.Abs(scale)) + bias * 2.5;
                acc += (double)i * invFactor;
            }
            return acc;
        }

        public static int Main()
        {
            long k1 = 0L;
            long k2 = 0L;
            double f1 = 0.0;
            for (int r = 0; r < 4; r++)
            {
                k1 = HotOptimizeKernel(13, -7, 128);
                k2 = HotOptimizeKernel(-29, 17, 96);
                f1 = HotFloatInlinedLicm(-16.0, 1.5, 64);
            }
            Console.WriteLine(k1);
            Console.WriteLine(k2);
            Console.WriteLine(BitConverter.DoubleToInt64Bits(f1));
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
fn jit16d_01_double_float_array_sse2_loops_4way() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("Phase16DJitArraysSse2", JIT16D_01_ARRAYS_SSE2_CS, cfg)?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({cfg}): {}",
            dotnet.stderr
        );
        assert!(
            dotnet.stdout.contains("63"),
            "expected all 6 fault bits caught"
        );

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // 1. Tier 0 Interpreter == .NET 10
        let mut t0_rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let t0_res = t0_rt.execute_entry_point(&assembly)?;
        assert_eq!(t0_res.exit_code, dotnet.exit_code);
        assert_eq!(
            t0_res.stdout, dotnet.stdout,
            "jit16d_01 ({cfg}) Tier 0 mismatch"
        );

        // 2. Direct T0 == T1 == T2 on double[] dot product & float[] scaling (W^X + SEH + GC!)
        let (_, _, r2_dot) =
            run_method_t0_t1_t2(&assembly, "DoubleDotProduct", &[Value::I32(48)], true)?;
        assert!(r2_dot.registers_allocated > 0);
        assert!(r2_dot.unwind_entry_verified);

        let (_, _, r2_fscale) = run_method_t0_t1_t2(
            &assembly,
            "FloatScaleAndSum",
            &[Value::I32(32), Value::from_f32(1.75)],
            true,
        )?;
        assert!(r2_fscale.registers_allocated > 0);
        assert!(r2_fscale.unwind_entry_verified);

        // 3. Full TieredJit execution at BOTH Tier 1 & Tier 2: verifies real JIT promotion,
        //    double[]/float[] loops, and NullReferenceException / IndexOutOfRangeException
        //    unwinding cleanly from native JIT frames through forge-eh!
        for opt_level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
            let mut tiered_rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
                .with_execution_mode(ExecutionMode::TieredJit(
                    TieredConfig::new(2).with_opt_level(opt_level),
                ));
            let res = tiered_rt.execute_entry_point(&assembly)?;
            assert_eq!(res.exit_code, dotnet.exit_code);
            assert_eq!(
                res.stdout, dotnet.stdout,
                "jit16d_01 ({cfg}, {opt_level:?}) tiered stdout mismatch vs .NET 10"
            );
            let stats = tiered_rt.tiered_stats();
            assert!(
                stats.promoted_methods >= 5,
                "jit16d_01 ({cfg}, {opt_level:?}) expected >= 5 promoted array methods, got {stats:?}"
            );
            assert!(
                stats.jit_exceptions_unwound >= 6,
                "jit16d_01 ({cfg}, {opt_level:?}) expected >= 6 unwound JIT array exceptions, got {stats:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn jit16d_02_sse2_math_intrinsics_bit_exact_4way() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "Phase16DJitMathIntrinsics",
            JIT16D_02_MATH_INTRINSICS_CS,
            cfg,
        )?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({cfg}): {}",
            dotnet.stderr
        );

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // 1. Tier 0 Interpreter == .NET 10 (bit-for-bit across NaN, -0.0, +0.0, +/-Inf!)
        let mut t0_rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let t0_res = t0_rt.execute_entry_point(&assembly)?;
        assert_eq!(t0_res.exit_code, dotnet.exit_code);
        assert_eq!(
            t0_res.stdout, dotnet.stdout,
            "jit16d_02 ({cfg}) Tier 0 bit-exact stdout mismatch vs .NET 10"
        );

        // 2. Direct T0 == T1 == T2 bit-exact verification on every SSE2 Math/MathF intrinsic!
        let dotnet_nan_f64 = Value::F64(0xFFF8_0000_0000_0000);
        let dotnet_nan_f32 = Value::F32(0xFFC0_0000);
        for v in [
            Value::from_f64(-9.0),
            Value::from_f64(-0.0),
            Value::from_f64(0.0),
            Value::from_f64(144.0),
            Value::from_f64(f64::INFINITY),
            Value::from_f64(f64::NEG_INFINITY),
            dotnet_nan_f64,
        ] {
            let _ = run_method_t0_t1_t2(&assembly, "EvalSqrtF64", &[v], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalAbsF64", &[v], false)?;
        }
        for (a, b) in [
            (Value::from_f64(-0.0), Value::from_f64(0.0)),
            (Value::from_f64(0.0), Value::from_f64(-0.0)),
            (dotnet_nan_f64, Value::from_f64(1.5)),
            (Value::from_f64(1.5), dotnet_nan_f64),
            (
                Value::from_f64(f64::NEG_INFINITY),
                Value::from_f64(f64::INFINITY),
            ),
        ] {
            let _ = run_method_t0_t1_t2(&assembly, "EvalMinF64", &[a, b], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalMaxF64", &[a, b], false)?;
        }
        for v in [
            Value::from_f32(-16.0),
            Value::from_f32(-0.0),
            Value::from_f32(0.0),
            Value::from_f32(9.0),
            Value::from_f32(f32::INFINITY),
            Value::from_f32(f32::NEG_INFINITY),
            dotnet_nan_f32,
        ] {
            let _ = run_method_t0_t1_t2(&assembly, "EvalSqrtF32", &[v], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalAbsF32", &[v], false)?;
        }
        for (a, b) in [
            (Value::from_f32(-0.0), Value::from_f32(0.0)),
            (Value::from_f32(0.0), Value::from_f32(-0.0)),
            (dotnet_nan_f32, Value::from_f32(2.0)),
            (Value::from_f32(2.0), dotnet_nan_f32),
        ] {
            let _ = run_method_t0_t1_t2(&assembly, "EvalMinF32", &[a, b], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalMaxF32", &[a, b], false)?;
        }
        let (_, _, r2_loop) = run_method_t0_t1_t2(
            &assembly,
            "CombinedMathLoop",
            &[Value::from_f64(12.5), Value::from_f64(2.5), Value::I32(24)],
            false,
        )?;
        assert!(r2_loop.registers_allocated > 0);
        assert!(r2_loop.unwind_entry_verified);

        // 3. Full TieredJit execution at BOTH Tier 1 & Tier 2: proves ALL 9 Math/MathF
        //    methods promote cleanly to native SSE2 JIT with zero silent fallback!
        for opt_level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
            let mut tiered_rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
                .with_execution_mode(ExecutionMode::TieredJit(
                    TieredConfig::new(2).with_opt_level(opt_level),
                ));
            let res = tiered_rt.execute_entry_point(&assembly)?;
            assert_eq!(res.exit_code, dotnet.exit_code);
            assert_eq!(
                res.stdout, dotnet.stdout,
                "jit16d_02 ({cfg}, {opt_level:?}) tiered bit-exact stdout mismatch vs .NET 10"
            );
            let stats = tiered_rt.tiered_stats();
            assert!(
                stats.promoted_methods >= 9,
                "jit16d_02 ({cfg}, {opt_level:?}) expected >= 9 promoted SSE2 Math methods, got {stats:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn jit16d_03_tier2_inlining_licm_strength_reduction_4way() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("Phase16DJitOptPasses", JIT16D_03_OPT_PASSES_CS, cfg)?;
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
            "jit16d_03 ({cfg}) Tier 0 mismatch"
        );

        // 2. Direct T0 == T1 == T2 on HotOptimizeKernel asserting REAL Tier 2 OptStats hits:
        //    functions_inlined > 0, loop_invariants_hoisted > 0, strength_reductions > 0!
        let (_, _r1_kernel, r2_kernel) = run_method_t0_t1_t2(
            &assembly,
            "HotOptimizeKernel",
            &[Value::I32(13), Value::I32(-7), Value::I32(128)],
            false,
        )?;
        assert!(r2_kernel.unwind_entry_verified);
        assert!(r2_kernel.registers_allocated > 0);
        assert!(
            r2_kernel.opt_stats.functions_inlined >= 2,
            "HotOptimizeKernel ({cfg}) expected >= 2 inlined leaf helpers, got {:?}",
            r2_kernel.opt_stats
        );
        assert!(
            r2_kernel.opt_stats.loop_invariants_hoisted >= 2,
            "HotOptimizeKernel ({cfg}) expected >= 2 hoisted loop invariants, got {:?}",
            r2_kernel.opt_stats
        );
        assert!(
            r2_kernel.opt_stats.strength_reductions >= 3,
            "HotOptimizeKernel ({cfg}) expected >= 3 strength reductions, got {:?}",
            r2_kernel.opt_stats
        );

        let (_, _, r2_float) = run_method_t0_t1_t2(
            &assembly,
            "HotFloatInlinedLicm",
            &[Value::from_f64(-16.0), Value::from_f64(1.5), Value::I32(64)],
            false,
        )?;
        assert!(r2_float.unwind_entry_verified);
        assert!(r2_float.registers_allocated > 0);
        assert!(
            r2_float.opt_stats.loop_invariants_hoisted >= 2,
            "HotFloatInlinedLicm ({cfg}) expected >= 2 hoisted float/SSE2 loop invariants, got {:?}",
            r2_float.opt_stats
        );

        // 3. Full TieredJit execution at BOTH Tier 1 & Tier 2 matching .NET 10 stdout!
        for opt_level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
            let mut tiered_rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
                .with_execution_mode(ExecutionMode::TieredJit(
                    TieredConfig::new(2).with_opt_level(opt_level),
                ));
            let res = tiered_rt.execute_entry_point(&assembly)?;
            assert_eq!(res.exit_code, dotnet.exit_code);
            assert_eq!(
                res.stdout, dotnet.stdout,
                "jit16d_03 ({cfg}, {opt_level:?}) tiered stdout mismatch vs .NET 10"
            );
            let stats = tiered_rt.tiered_stats();
            assert!(
                stats.promoted_methods >= 2,
                "jit16d_03 ({cfg}, {opt_level:?}) expected >= 2 promoted hot kernels, got {stats:?}"
            );
        }
    }
    Ok(())
}
