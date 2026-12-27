//! Automated 4-way `.NET 10 LTS` vs `ForgeCLR` Tier 0 Interpreter vs Tier 1 Baseline x64
//! JIT vs Tier 2 Optimizing x64 JIT differential equivalence suite (Phase 7D — ADR-005).
//!
//! Each test compiles a real `net10.0` C# program in BOTH `Debug` and `Release`
//! configurations via Microsoft's `.NET 10` SDK, then executes the exact same `.dll`
//! through all four engines:
//!
//! 1. Microsoft `.NET 10 LTS` (`dotnet <dll>`)
//! 2. `ForgeCLR` Tier 0 Reference Interpreter (`ExecutionMode::InterpreterOnly`)
//! 3. `ForgeCLR` Tier 1 Baseline Custom Windows x64 JIT (`OptLevel::Tier1Baseline`)
//! 4. `ForgeCLR` Tier 2 Optimizing Custom Windows x64 JIT (`OptLevel::Tier2Optimizing`)
//!
//! Verifies 100% identical outputs across all four engines, `registers_allocated > 0`,
//! `unwind_entry_verified == true`, strict W^X `PAGE_EXECUTE_READ`, non-zero SSA
//! optimizations, and reduced Tier 2 x64 code size on hot compute loops.

#![forbid(unsafe_code)]

use std::error::Error;

use forge_clr::{
    ExecutionConfig, ExecutionMode, ForgeClrRuntime, GcHeap, GcPolicy, ManagedAssembly,
    StaticStorage, TypeTable, Value,
};
use forge_differential::{BuildConfiguration, DifferentialRunner};
use forge_foundation::ErrorDomain;
use forge_jit::{CompileReport, JitEngine, JitFaultKind, JitRuntimeContext, JitValue, OptLevel};
use forge_metadata::Metadata;
use forge_pe::PeImage;

const TIER2_CONST_ALGEBRAIC_CS: &str = r"namespace Tier2DiffConstAlgebraic
{
    public static class Program
    {
        public static int AlgebraicTransform(int x, int y)
        {
            int zero = 0;
            int one = 1;
            int negOne = -1;
            int a = ((x + zero) - zero) * one;
            int b = (a | zero) ^ zero;
            int c = (b & negOne) / one;
            int scaled = (c * 8) + (y * 16) + (x * 2);
            int cancel = (x - x) + (y ^ y) + (x * zero);
            int constFold = (((17 + 25) * 3) - 6) / 4 + (1 << 5) + (0xFF & 0x3C);
            int bitMix = ((scaled ^ 0x5A5A) & 0x7FFF) + ((y >> 1) | (x << 1));
            return scaled + cancel + constFold + bitMix;
        }

        public static long AlgebraicTransform64(long a, long b)
        {
            long z = 0L;
            long o = 1L;
            long p = ((a + z) * o) * 32L;
            long q = ((b - z) | z) ^ z;
            long cancel = (a ^ a) + (b - b) + (b * z);
            long folded = (1000L * 42L - 2000L) / 8L + (1L << 10);
            return p + (q * 4L) + cancel + folded;
        }

        public static int Main()
        {
            int r1 = AlgebraicTransform(37, -19);
            int r2 = AlgebraicTransform(-123, 456);
            long r3 = AlgebraicTransform64(9876543L, -123456L);
            long combined = (long)r1 ^ ((long)r2 * 7L) ^ r3;
            return (int)((combined ^ (combined >> 32)) & 0x3F) + 1;
        }
    }
}
";

const TIER2_HOT_LOOPS_CS: &str = r"namespace Tier2DiffHotLoops
{
    public static class Program
    {
        public static long FibIter(int n, int repeats)
        {
            long checksum = 0L;
            for (int r = 0; r < repeats; r++)
            {
                long prev = 0L;
                long curr = 1L;
                for (int i = 2; i <= n; i++)
                {
                    long next = prev + curr;
                    prev = curr;
                    curr = next;
                }
                checksum = (checksum * 31L) + (curr ^ (long)r);
            }
            return checksum;
        }

        public static int PrimeCount(int limit)
        {
            int count = 0;
            for (int n = 2; n <= limit; n++)
            {
                bool isPrime = true;
                for (int d = 2; d * d <= n; d++)
                {
                    if (n % d == 0)
                    {
                        isPrime = false;
                        break;
                    }
                }
                if (isPrime)
                {
                    count++;
                }
            }
            return count;
        }

        public static long SumLoop(int n)
        {
            long acc = 0L;
            for (int i = 1; i <= n; i++)
            {
                long x = (long)i;
                acc = (acc + (x * 3L) + 1L) ^ (x >> 1);
            }
            return acc;
        }

        public static int Main()
        {
            long fib = FibIter(50, 12);
            int primes = PrimeCount(500);
            long sum = SumLoop(2000);
            long combined = fib ^ ((long)primes * 131L) ^ sum;
            return (int)((combined ^ (combined >> 32)) & 0x3F) + 1;
        }
    }
}
";

const TIER2_RECURSION_WIN64_ABI_CS: &str = r"namespace Tier2DiffRecursionWin64
{
    public static class Program
    {
        public static int RecGcd(int a, int b)
        {
            if (b == 0)
            {
                return a < 0 ? -a : a;
            }
            return RecGcd(b, a % b);
        }

        public static int RecFib(int n)
        {
            if (n <= 1)
            {
                return n;
            }
            return RecFib(n - 1) + RecFib(n - 2);
        }

        public static int Nested4(int a, int b, int c, int d)
        {
            int g1 = RecGcd(a + b * 3, c + d * 5);
            int f1 = RecFib((a & 7) + 4);
            int g2 = RecGcd(c * 7 + d, a * 11 + b);
            return (a * 3) + (b * 5) - (c * 7) + (d * 11) + g1 + f1 + g2;
        }

        public static int Main()
        {
            int gcd = RecGcd(1071, 462);
            int fib = RecFib(17);
            int nested = Nested4(19, 23, 29, 31);
            int acc = 0;
            for (int i = 1; i <= 25; i++)
            {
                acc += RecGcd((i * 7919) + 104729, (i * 1009) + 12345);
            }
            int combined = (gcd * 13) ^ (fib * 7) ^ nested ^ acc;
            return (combined & 0x3F) + 1;
        }
    }
}
";

const TIER2_ARRAYS_AND_FAULTS_CS: &str = r"namespace Tier2DiffArraysFaults
{
    public static class Program
    {
        public static int AllocAndSumArray(int n)
        {
            int[] arr = new int[n];
            for (int i = 0; i < arr.Length; i++)
            {
                arr[i] = (i * 4) + 3;
            }
            int sum = 0;
            for (int i = 0; i < arr.Length; i++)
            {
                sum += arr[i];
            }
            return sum + arr.Length;
        }

        public static int SafeDiv(int a, int b)
        {
            return a / b;
        }

        public static int Main()
        {
            int s1 = AllocAndSumArray(32);
            int s2 = AllocAndSumArray(64);
            int q = SafeDiv(s2, 7);
            return ((s1 ^ s2 ^ q) & 0x3F) + 1;
        }
    }
}
";

fn to_jit_value(v: Value) -> Result<JitValue, Box<dyn Error>> {
    match v {
        Value::I32(x) => Ok(JitValue::I32(x)),
        Value::I64(x) => Ok(JitValue::I64(x)),
        other => Err(format!("unsupported test arg value {other:?}").into()),
    }
}

fn from_jit_value(v: Option<JitValue>) -> Result<Option<Value>, Box<dyn Error>> {
    match v {
        None => Ok(None),
        Some(JitValue::I32(x)) => Ok(Some(Value::I32(x))),
        Some(JitValue::I64(x)) => Ok(Some(Value::I64(x))),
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

    // Tier 1 Baseline x64 JIT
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

    // Tier 2 Optimizing x64 JIT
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
        assert!(ctx2.jit_allocations() > 0);
        assert!(ctx2.safepoint_gc_cycles() >= 1);
        (v1, v2)
    } else {
        (m1.invoke(&jit_args)?, m2.invoke(&jit_args)?)
    };

    let t1_val = from_jit_value(t1_raw)?;
    let t2_val = from_jit_value(t2_raw)?;

    assert_eq!(
        t0_val, t1_val,
        "Tier 0 vs Tier 1 mismatch for `{method_name}`"
    );
    assert_eq!(
        t0_val, t2_val,
        "Tier 0 vs Tier 2 mismatch for `{method_name}`"
    );
    Ok((t2_val, r1, r2))
}

#[test]
fn tier2_diff_01_constant_folding_and_algebraic() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);

    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "Tier2DiffConstAlgebraic",
            TIER2_CONST_ALGEBRAIC_CS,
            config,
        )?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // 1. Microsoft .NET 10 LTS oracle
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert!(
            dotnet.stderr.is_empty(),
            "unexpected dotnet stderr ({config}): {}",
            dotnet.stderr
        );

        // 2-4. Tier 0 == Tier 1 == Tier 2 on Main + individual methods
        let (main_val, _r1_main, r2_main) = run_method_t0_t1_t2(&assembly, "Main", &[], false)?;
        assert_eq!(main_val, Some(Value::I32(dotnet.exit_code)));
        assert!(r2_main.registers_allocated > 0);
        assert!(
            r2_main.opt_stats.total_optimizations() > 0,
            "expected non-zero SSA optimizations on Tier2DiffConstAlgebraic ({config})"
        );

        let (_v1, _, r2_a) = run_method_t0_t1_t2(
            &assembly,
            "AlgebraicTransform",
            &[Value::I32(37), Value::I32(-19)],
            false,
        )?;
        assert!(r2_a.registers_allocated > 0);
        assert!(r2_a.opt_stats.total_optimizations() > 0);

        let (_v2, _, r2_b) = run_method_t0_t1_t2(
            &assembly,
            "AlgebraicTransform64",
            &[Value::I64(9_876_543), Value::I64(-123_456)],
            false,
        )?;
        assert!(r2_b.registers_allocated > 0);
        assert!(r2_b.opt_stats.total_optimizations() > 0);
    }
    Ok(())
}

#[test]
fn tier2_diff_02_hot_loops_regalloc() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);

    for config in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("Tier2DiffHotLoops", TIER2_HOT_LOOPS_CS, config)?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(dotnet.stderr, "");

        let (main_val, r1_main, r2_main) = run_method_t0_t1_t2(&assembly, "Main", &[], false)?;
        assert_eq!(main_val, Some(Value::I32(dotnet.exit_code)));
        assert!(r2_main.registers_allocated > 0);
        assert!(r2_main.unwind_entry_verified);
        assert!(
            r2_main.code_size_bytes < r1_main.code_size_bytes,
            "expected Tier 2 code ({}B) < Tier 1 ({}B) on HotLoops ({config})",
            r2_main.code_size_bytes,
            r1_main.code_size_bytes
        );

        let (_fib, r1_fib, r2_fib) = run_method_t0_t1_t2(
            &assembly,
            "FibIter",
            &[Value::I32(50), Value::I32(12)],
            false,
        )?;
        assert!(r2_fib.registers_allocated >= 4);
        assert!(r2_fib.code_size_bytes < r1_fib.code_size_bytes);

        let (primes, r1_pr, r2_pr) =
            run_method_t0_t1_t2(&assembly, "PrimeCount", &[Value::I32(500)], false)?;
        assert_eq!(primes, Some(Value::I32(95)));
        assert!(r2_pr.registers_allocated >= 3);
        assert!(r2_pr.code_size_bytes < r1_pr.code_size_bytes);

        let (_sum, r1_sum, r2_sum) =
            run_method_t0_t1_t2(&assembly, "SumLoop", &[Value::I32(2000)], false)?;
        assert!(r2_sum.registers_allocated >= 3);
        assert!(r2_sum.code_size_bytes < r1_sum.code_size_bytes);
    }
    Ok(())
}

#[test]
fn tier2_diff_03_recursion_and_win64_abi() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);

    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "Tier2DiffRecursionWin64",
            TIER2_RECURSION_WIN64_ABI_CS,
            config,
        )?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(dotnet.stderr, "");

        let (main_val, _, r2_main) = run_method_t0_t1_t2(&assembly, "Main", &[], false)?;
        assert_eq!(main_val, Some(Value::I32(dotnet.exit_code)));
        assert!(r2_main.registers_allocated > 0);
        assert!(r2_main.unwind_entry_verified);

        let (gcd, _, r2_gcd) = run_method_t0_t1_t2(
            &assembly,
            "RecGcd",
            &[Value::I32(1071), Value::I32(462)],
            false,
        )?;
        assert_eq!(gcd, Some(Value::I32(21)));
        assert!(r2_gcd.registers_allocated > 0);

        let (fib, _, r2_fib) = run_method_t0_t1_t2(&assembly, "RecFib", &[Value::I32(17)], false)?;
        assert_eq!(fib, Some(Value::I32(1597)));
        assert!(r2_fib.registers_allocated > 0);

        let (_nested, _, r2_n4) = run_method_t0_t1_t2(
            &assembly,
            "Nested4",
            &[
                Value::I32(19),
                Value::I32(23),
                Value::I32(29),
                Value::I32(31),
            ],
            false,
        )?;
        assert!(r2_n4.registers_allocated >= 4);
    }
    Ok(())
}

#[test]
fn tier2_diff_04_arrays_and_guarded_faults() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);

    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "Tier2DiffArraysFaults",
            TIER2_ARRAYS_AND_FAULTS_CS,
            config,
        )?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(dotnet.stderr, "");

        // 4-way exact parity for array allocation + loop summation under active GC safepoints!
        let (main_val, _, r2_main) = run_method_t0_t1_t2(&assembly, "Main", &[], true)?;
        assert_eq!(main_val, Some(Value::I32(dotnet.exit_code)));
        assert!(r2_main.registers_allocated > 0);
        assert!(r2_main.unwind_entry_verified);

        let (arr_sum, _, r2_arr) =
            run_method_t0_t1_t2(&assembly, "AllocAndSumArray", &[Value::I32(32)], true)?;
        // sum_{i=0..31} (4i + 3) + 32 = 4*(31*32/2) + 3*32 + 32 = 1984 + 96 + 32 = 2112
        assert_eq!(arr_sum, Some(Value::I32(2112)));
        assert!(r2_arr.registers_allocated > 0);

        // Guarded divide-by-zero & i32::MIN / -1 error parity across Tier 0, Tier 1, and Tier 2!
        let pe = PeImage::parse(assembly.bytes())?;
        let metadata = Metadata::from_pe(&pe)?;
        let div_tok = assembly.find_method_token("SafeDiv")?;

        let mut interp = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let t0_dz = interp
            .invoke_method(&assembly, "SafeDiv", &[Value::I32(100), Value::I32(0)])
            .err()
            .ok_or("expected Tier 0 divide-by-zero error")?;

        let mut engine = JitEngine::new();
        let (div_t1, _) = engine.compile_assembly_method_with_level(
            &pe,
            &metadata,
            div_tok,
            OptLevel::Tier1Baseline,
        )?;
        let (div_t2, r2_div) = engine.compile_assembly_method_with_level(
            &pe,
            &metadata,
            div_tok,
            OptLevel::Tier2Optimizing,
        )?;
        assert!(r2_div.unwind_entry_verified);

        let t1_dz = div_t1
            .invoke_i32_2(100, 0)
            .err()
            .ok_or("expected Tier 1 divide-by-zero error")?;
        let t2_dz = div_t2
            .invoke_i32_2(100, 0)
            .err()
            .ok_or("expected Tier 2 divide-by-zero error")?;

        assert_eq!(t0_dz.domain(), ErrorDomain::Runtime);
        assert_eq!(t1_dz.domain(), ErrorDomain::Runtime);
        assert_eq!(t2_dz.domain(), ErrorDomain::Runtime);
        assert!(
            t0_dz.message().contains("DivideByZeroException"),
            "unexpected Tier 0 divide-by-zero message: {}",
            t0_dz.message()
        );
        assert!(t1_dz.message().contains("DivideByZeroException"));
        assert!(t2_dz.message().contains("DivideByZeroException"));
        assert_eq!(t1_dz.code().number(), 522);
        assert_eq!(t2_dz.code().number(), 522);

        let t1_ovf = div_t1
            .invoke_i32_2(i32::MIN, -1)
            .err()
            .ok_or("expected Tier 1 overflow error")?;
        let t2_ovf = div_t2
            .invoke_i32_2(i32::MIN, -1)
            .err()
            .ok_or("expected Tier 2 overflow error")?;
        assert_eq!(t1_ovf.code().number(), 523);
        assert_eq!(t2_ovf.code().number(), 523);

        // Subsequent valid call after traps succeeds cleanly!
        assert_eq!(div_t2.invoke_i32_2(100, 4)?, 25);
    }
    Ok(())
}
