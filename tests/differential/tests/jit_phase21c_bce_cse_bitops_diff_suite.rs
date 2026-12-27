//! Automated 4-way `.NET 10 LTS` vs `ForgeCLR` Tier 0 Interpreter vs Tier 1 Baseline
//! Windows x64 JIT vs Tier 2 Optimizing Windows x64 JIT differential test suite for
//! Phase 21C:
//!
//! 1. `jit21c_01_bce_and_cse_array_loops_4way`: Counted `int[]`, `float[]`, and `double[]`
//!    loops + repeated pure subexpressions verified 4-way (`.NET 10.0.405 == T0 == T1 == T2`,
//!    Debug + Release), asserting `bounds_checks_eliminated > 0` and `cse_eliminated > 0`
//!    in Tier 2 `OptStats`, plus mismatched-length `IndexOutOfRangeException` and
//!    `NullReferenceException` clean unwind tests through `forge-eh`.
//! 2. `jit21c_02_bit_operations_4way_x64_jit`: `System.Numerics.BitOperations` (`PopCount`,
//!    `LeadingZeroCount`, `TrailingZeroCount`, `RotateLeft`, `RotateRight`, `IsPow2`, `Log2`)
//!    including a hot `RotateLeft`/`RotateRight` hash/mixing loop promoted to Tier 1 & Tier 2
//!    native Windows x64 JIT (W^X & PE32+ SEH verified!).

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

const JIT21C_01_BCE_CSE_LOOPS_CS: &str = r"using System;

namespace Phase21CJitBceCseLoops
{
    public static class Program
    {
        public static double DoubleDotAndCse(int n, int seed)
        {
            double[] a = new double[n];
            double[] b = new double[n];
            for (int i = 0; i < a.Length; i++)
            {
                int k1 = (seed * 3) + (i ^ 0x5A);
                int k2 = (i ^ 0x5A) + (seed * 3);
                int combined = (k1 * 5) + (k2 * 5);
                a[i] = (double)(combined + 1) * 0.125 - 1.5;
                b[i] = (double)(n - i) * 0.25 + 0.5;
            }

            double acc = 0.0;
            for (int i = 0; i < a.Length; i++)
            {
                double prod = a[i] * b[i];
                acc += prod;
            }
            return acc;
        }

        public static float FloatScaleCse(int n, float bias)
        {
            float[] arr = new float[n];
            for (int i = 0; i < arr.Length; i++)
            {
                float s1 = ((float)i * 0.5f) + bias;
                float s2 = ((float)i * 0.5f) + bias;
                arr[i] = (s1 + s2) * 0.5f;
            }
            float total = 0.0f;
            for (int i = 0; i < arr.Length; i++)
            {
                total += arr[i];
            }
            return total;
        }

        public static int IntSumCse(int n, int k)
        {
            int[] data = new int[n];
            for (int i = 0; i < data.Length; i++)
            {
                int x1 = (i * 7) ^ (k + 13);
                int x2 = (k + 13) ^ (i * 7);
                data[i] = x1 + x2 + i;
            }
            int sum = 0;
            for (int i = 0; i < data.Length; i++)
            {
                sum += data[i];
            }
            return sum;
        }

        public static int SumMismatchedPair(int[] a, int[] b)
        {
            int acc = 0;
            for (int i = 0; i < a.Length; i++)
            {
                acc += a[i] + b[i];
            }
            return acc;
        }

        public static int SumInclusiveOob(int[] a)
        {
            int acc = 0;
            for (int i = 0; i <= a.Length; i++)
            {
                acc += a[i];
            }
            return acc;
        }

        public static int SumMinusOneOob(int[] a)
        {
            int acc = 0;
            for (int i = 0; i < a.Length; i++)
            {
                acc += a[i - 1];
            }
            return acc;
        }

        public static int Main()
        {
            double d = 0.0;
            float f = 0.0f;
            int iv = 0;
            for (int r = 0; r < 4; r++)
            {
                d = DoubleDotAndCse(64, 17);
                f = FloatScaleCse(48, 2.25f);
                iv = IntSumCse(56, 11);
            }

            int[] a4 = new int[] { 10, 20, 30, 40 };
            int[] b4 = new int[] { 1, 2, 3, 4 };
            int[] b2 = new int[] { 1, 2 };
            int pairOk = 0;
            for (int r = 0; r < 4; r++)
            {
                pairOk = SumMismatchedPair(a4, b4);
            }

            // Warm up negative-soundness methods too so they promote to JIT before trapping.
            int faultMask = 0;
            for (int r = 0; r < 4; r++)
            {
                try
                {
                    _ = SumMismatchedPair(a4, b2);
                }
                catch (IndexOutOfRangeException)
                {
                    faultMask |= 1 << 0;
                }

                try
                {
                    int[]? nullA = null;
                    _ = SumMismatchedPair(nullA!, b4);
                }
                catch (NullReferenceException)
                {
                    faultMask |= 1 << 1;
                }

                try
                {
                    int[]? nullB = null;
                    _ = SumMismatchedPair(a4, nullB!);
                }
                catch (NullReferenceException)
                {
                    faultMask |= 1 << 2;
                }

                try
                {
                    _ = SumInclusiveOob(a4);
                }
                catch (IndexOutOfRangeException)
                {
                    faultMask |= 1 << 3;
                }

                try
                {
                    _ = SumMinusOneOob(a4);
                }
                catch (IndexOutOfRangeException)
                {
                    faultMask |= 1 << 4;
                }
            }

            Console.WriteLine(BitConverter.DoubleToInt64Bits(d));
            Console.WriteLine(BitConverter.SingleToInt32Bits(f));
            Console.WriteLine(iv);
            Console.WriteLine(pairOk);
            Console.WriteLine(faultMask);
            return 0;
        }
    }
}
";

const JIT21C_02_BIT_OPS_CS: &str = r"using System;
using System.Numerics;

namespace Phase21CBitOperations
{
    public static class Program
    {
        public static int EvalPop32(uint x) => BitOperations.PopCount(x);
        public static int EvalPop64(ulong x) => BitOperations.PopCount(x);
        public static int EvalLzc32(uint x) => BitOperations.LeadingZeroCount(x);
        public static int EvalLzc64(ulong x) => BitOperations.LeadingZeroCount(x);
        public static int EvalTzcU32(uint x) => BitOperations.TrailingZeroCount(x);
        public static int EvalTzcI32(int x) => BitOperations.TrailingZeroCount(x);
        public static int EvalTzcU64(ulong x) => BitOperations.TrailingZeroCount(x);
        public static int EvalTzcI64(long x) => BitOperations.TrailingZeroCount(x);
        public static uint EvalRol32(uint x, int shift) => BitOperations.RotateLeft(x, shift);
        public static ulong EvalRol64(ulong x, int shift) => BitOperations.RotateLeft(x, shift);
        public static uint EvalRor32(uint x, int shift) => BitOperations.RotateRight(x, shift);
        public static ulong EvalRor64(ulong x, int shift) => BitOperations.RotateRight(x, shift);
        public static bool EvalIsPow2I32(int x) => BitOperations.IsPow2(x);
        public static bool EvalIsPow2U32(uint x) => BitOperations.IsPow2(x);
        public static bool EvalIsPow2I64(long x) => BitOperations.IsPow2(x);
        public static bool EvalIsPow2U64(ulong x) => BitOperations.IsPow2(x);
        public static int EvalLog2U32(uint x) => BitOperations.Log2(x);
        public static int EvalLog2U64(ulong x) => BitOperations.Log2(x);

        public static uint HotMixHash32(uint seed, int rounds)
        {
            uint h = seed;
            for (int i = 0; i < rounds; i++)
            {
                uint r1 = BitOperations.RotateLeft(h ^ (uint)(i * 0x9E3779B9u), 13);
                uint r2 = BitOperations.RotateRight(r1 + 0x85EBCA6Bu, (i & 15) + 1);
                int p = BitOperations.PopCount(r2);
                int lg = BitOperations.Log2(r2 | 1u);
                h = r2 ^ (uint)(p * 31 + lg);
            }
            return h;
        }

        public static ulong HotMixHash64(ulong seed, int rounds)
        {
            ulong h = seed;
            for (int i = 0; i < rounds; i++)
            {
                ulong r1 = BitOperations.RotateLeft(h ^ ((ulong)i * 0x9E3779B97F4A7C15UL), 27);
                ulong r2 = BitOperations.RotateRight(r1 + 0xBF58476D1CE4E5B9UL, (i & 31) + 3);
                int z = BitOperations.LeadingZeroCount(r2) + BitOperations.TrailingZeroCount(r2);
                h = r2 ^ (ulong)z;
            }
            return h;
        }

        public static int Main()
        {
            uint[] u32Cases = new uint[] { 0u, 1u, 2u, 3u, 16u, 0x7FFFFFFFu, 0x80000000u, 0xA5A55A5Au, uint.MaxValue };
            int[] i32Cases = new int[] { int.MinValue, -16, -1, 0, 1, 2, 3, 1024, int.MaxValue };
            ulong[] u64Cases = new ulong[] { 0UL, 1UL, 2UL, 3UL, 1UL << 32, 1UL << 63, 0x0123456789ABCDEFUL, ulong.MaxValue };
            long[] i64Cases = new long[] { long.MinValue, -64L, -1L, 0L, 1L, 2L, 1L << 40, long.MaxValue };
            int[] shifts = new int[] { -65, -1, 0, 1, 7, 31, 32, 63, 64, 71 };

            for (int i = 0; i < u32Cases.Length; i++)
            {
                uint v = u32Cases[i];
                Console.WriteLine(EvalPop32(v));
                Console.WriteLine(EvalLzc32(v));
                Console.WriteLine(EvalTzcU32(v));
                Console.WriteLine(EvalIsPow2U32(v) ? 1 : 0);
                Console.WriteLine(EvalLog2U32(v));
            }
            for (int i = 0; i < i32Cases.Length; i++)
            {
                int v = i32Cases[i];
                Console.WriteLine(EvalTzcI32(v));
                Console.WriteLine(EvalIsPow2I32(v) ? 1 : 0);
            }
            for (int i = 0; i < u64Cases.Length; i++)
            {
                ulong v = u64Cases[i];
                Console.WriteLine(EvalPop64(v));
                Console.WriteLine(EvalLzc64(v));
                Console.WriteLine(EvalTzcU64(v));
                Console.WriteLine(EvalIsPow2U64(v) ? 1 : 0);
                Console.WriteLine(EvalLog2U64(v));
            }
            for (int i = 0; i < i64Cases.Length; i++)
            {
                long v = i64Cases[i];
                Console.WriteLine(EvalTzcI64(v));
                Console.WriteLine(EvalIsPow2I64(v) ? 1 : 0);
            }
            for (int i = 0; i < shifts.Length; i++)
            {
                int s = shifts[i];
                Console.WriteLine(EvalRol32(0x12345678u, s));
                Console.WriteLine(EvalRor32(0x12345678u, s));
                Console.WriteLine(EvalRol64(0x0123456789ABCDEFUL, s));
                Console.WriteLine(EvalRor64(0x0123456789ABCDEFUL, s));
            }

            uint h32 = 0u;
            ulong h64 = 0UL;
            for (int r = 0; r < 4; r++)
            {
                h32 = HotMixHash32(0xCAFEBABEu, 128);
                h64 = HotMixHash64(0x0123456789ABCDEFUL, 128);
            }
            Console.WriteLine(h32);
            Console.WriteLine(h64);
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
        "{method_name}: Tier 1 x64 JIT diverged from Tier 0 Interpreter"
    );
    assert_eq!(
        t0_val, t2_val,
        "{method_name}: Tier 2 Optimizing x64 JIT diverged from Tier 0 Interpreter"
    );
    Ok((t0_val, r1, r2))
}

#[test]
#[allow(clippy::too_many_lines)]
fn jit21c_01_bce_and_cse_array_loops_4way() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "Phase21CJitBceCseLoops",
            JIT21C_01_BCE_CSE_LOOPS_CS,
            cfg,
        )?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({cfg}): {}",
            dotnet.stderr
        );
        assert!(
            dotnet.stdout.lines().last() == Some("31"),
            "expected all 5 fault bits caught, stdout={}",
            dotnet.stdout
        );

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // 1. Tier 0 Interpreter == .NET 10
        let mut t0_rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let t0_res = t0_rt.execute_entry_point(&assembly)?;
        assert_eq!(t0_res.exit_code, dotnet.exit_code);
        assert_eq!(
            t0_res.stdout, dotnet.stdout,
            "jit21c_01 ({cfg}) Tier 0 mismatch vs .NET 10"
        );

        // 2. Direct T0 == T1 == T2 verification + OptStats assertions on BCE & CSE!
        let (_, _, r2_dot) = run_method_t0_t1_t2(
            &assembly,
            "DoubleDotAndCse",
            &[Value::I32(64), Value::I32(17)],
            true,
        )?;
        assert!(
            r2_dot.opt_stats.bounds_checks_eliminated >= 4,
            "DoubleDotAndCse ({cfg}) expected >= 4 BCE eliminations (a/b write + a/b read), got {:?}",
            r2_dot.opt_stats
        );
        assert!(
            r2_dot.opt_stats.cse_eliminated > 0,
            "DoubleDotAndCse ({cfg}) expected cse_eliminated > 0, got {:?}",
            r2_dot.opt_stats
        );

        let (_, _, r2_f32) = run_method_t0_t1_t2(
            &assembly,
            "FloatScaleCse",
            &[Value::I32(48), Value::from_f32(2.25)],
            true,
        )?;
        assert!(
            r2_f32.opt_stats.bounds_checks_eliminated >= 2,
            "FloatScaleCse ({cfg}) expected >= 2 BCE eliminations, got {:?}",
            r2_f32.opt_stats
        );
        assert!(
            r2_f32.opt_stats.cse_eliminated > 0,
            "FloatScaleCse ({cfg}) expected cse_eliminated > 0, got {:?}",
            r2_f32.opt_stats
        );

        let (_, _, r2_int) = run_method_t0_t1_t2(
            &assembly,
            "IntSumCse",
            &[Value::I32(56), Value::I32(11)],
            true,
        )?;
        assert!(
            r2_int.opt_stats.bounds_checks_eliminated >= 2,
            "IntSumCse ({cfg}) expected >= 2 BCE eliminations, got {:?}",
            r2_int.opt_stats
        );
        assert!(
            r2_int.opt_stats.cse_eliminated > 0,
            "IntSumCse ({cfg}) expected cse_eliminated > 0, got {:?}",
            r2_int.opt_stats
        );

        // Verify negative-soundness methods compile at Tier 2 with exact expected BCE counts.
        let pe = PeImage::parse(assembly.bytes())?;
        let metadata = Metadata::from_pe(&pe)?;
        let mut engine = JitEngine::new();
        let (_, r2_inclusive) = engine.compile_assembly_method_with_level(
            &pe,
            &metadata,
            assembly.find_method_token("SumInclusiveOob")?,
            OptLevel::Tier2Optimizing,
        )?;
        assert_eq!(
            r2_inclusive.opt_stats.bounds_checks_eliminated, 0,
            "SumInclusiveOob ({cfg}) must NEVER eliminate i <= Length bounds check"
        );
        let (_, r2_m1) = engine.compile_assembly_method_with_level(
            &pe,
            &metadata,
            assembly.find_method_token("SumMinusOneOob")?,
            OptLevel::Tier2Optimizing,
        )?;
        assert_eq!(
            r2_m1.opt_stats.bounds_checks_eliminated, 0,
            "SumMinusOneOob ({cfg}) must NEVER eliminate a[i - 1] bounds check"
        );
        let (_, r2_pair) = engine.compile_assembly_method_with_level(
            &pe,
            &metadata,
            assembly.find_method_token("SumMismatchedPair")?,
            OptLevel::Tier2Optimizing,
        )?;
        assert_eq!(
            r2_pair.opt_stats.bounds_checks_eliminated, 1,
            "SumMismatchedPair ({cfg}) must prove a[i] ONLY and keep b[i] checked"
        );

        // 3. Full TieredJit execution at BOTH Tier 1 & Tier 2 (including exception unwinds!).
        for opt_level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
            let mut tiered_rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
                .with_execution_mode(ExecutionMode::TieredJit(
                    TieredConfig::new(2).with_opt_level(opt_level),
                ));
            let res = tiered_rt.execute_entry_point(&assembly)?;
            assert_eq!(res.exit_code, dotnet.exit_code);
            assert_eq!(
                res.stdout, dotnet.stdout,
                "jit21c_01 ({cfg}, {opt_level:?}) tiered stdout mismatch vs .NET 10"
            );
            let stats = tiered_rt.tiered_stats();
            assert!(
                stats.promoted_methods >= 6,
                "jit21c_01 ({cfg}, {opt_level:?}) expected >= 6 promoted methods, got {stats:?}"
            );
            assert!(
                stats.jit_exceptions_unwound >= 10,
                "jit21c_01 ({cfg}, {opt_level:?}) expected >= 10 unwound JIT exceptions, got {stats:?}"
            );
        }
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn jit21c_02_bit_operations_4way_x64_jit() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("Phase21CBitOperations", JIT21C_02_BIT_OPS_CS, cfg)?;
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
            "jit21c_02 ({cfg}) Tier 0 mismatch vs .NET 10"
        );

        // 2. Direct T0 == T1 == T2 on hot RotateLeft/RotateRight mixing loops + edge cases!
        let (_, _, r2_h32) = run_method_t0_t1_t2(
            &assembly,
            "HotMixHash32",
            &[Value::I32(0xCAFE_BABEu32.cast_signed()), Value::I32(128)],
            false,
        )?;
        assert!(r2_h32.registers_allocated > 0);
        assert!(r2_h32.unwind_entry_verified);

        let (_, _, r2_h64) = run_method_t0_t1_t2(
            &assembly,
            "HotMixHash64",
            &[
                Value::I64(0x0123_4567_89AB_CDEFu64.cast_signed()),
                Value::I32(128),
            ],
            false,
        )?;
        assert!(r2_h64.registers_allocated > 0);
        assert!(r2_h64.unwind_entry_verified);

        for u in [0u32, 1, 0x8000_0000, u32::MAX] {
            let v = Value::I32(u.cast_signed());
            let _ = run_method_t0_t1_t2(&assembly, "EvalPop32", &[v], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalLzc32", &[v], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalTzcU32", &[v], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalIsPow2U32", &[v], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalLog2U32", &[v], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalRol32", &[v, Value::I32(-5)], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalRor32", &[v, Value::I32(37)], false)?;
        }
        for u in [0u64, 1, 1u64 << 63, u64::MAX] {
            let v = Value::I64(u.cast_signed());
            let _ = run_method_t0_t1_t2(&assembly, "EvalPop64", &[v], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalLzc64", &[v], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalTzcU64", &[v], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalIsPow2U64", &[v], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalLog2U64", &[v], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalRol64", &[v, Value::I32(-11)], false)?;
            let _ = run_method_t0_t1_t2(&assembly, "EvalRor64", &[v, Value::I32(71)], false)?;
        }

        // 3. Full TieredJit execution at BOTH Tier 1 & Tier 2!
        for opt_level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
            let mut tiered_rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
                .with_execution_mode(ExecutionMode::TieredJit(
                    TieredConfig::new(2).with_opt_level(opt_level),
                ));
            let res = tiered_rt.execute_entry_point(&assembly)?;
            assert_eq!(res.exit_code, dotnet.exit_code);
            assert_eq!(
                res.stdout, dotnet.stdout,
                "jit21c_02 ({cfg}, {opt_level:?}) tiered stdout mismatch vs .NET 10"
            );
            let stats = tiered_rt.tiered_stats();
            assert!(
                stats.promoted_methods >= 18,
                "jit21c_02 ({cfg}, {opt_level:?}) expected >= 18 promoted BitOperations methods, got {stats:?}"
            );
        }
    }
    Ok(())
}
