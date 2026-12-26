//! Automated 3-way `.NET 10 LTS` vs `ForgeCLR` Reference Interpreter vs `ForgeCLR` Custom
//! Windows x64 Native JIT differential equivalence suite (Phase 7A — ADR-005).
//!
//! Each test compiles a real `net10.0` C# program in BOTH `Debug` and `Release`
//! configurations via Microsoft's `.NET 10` SDK, then executes the exact same `.dll`
//! through all three engines:
//!
//! 1. Microsoft `.NET 10 LTS` (`dotnet <dll>`)
//! 2. `ForgeCLR` Reference Interpreter (`ExecutionMode::InterpreterOnly`)
//! 3. `ForgeCLR` Custom Windows x64 Native JIT (`ExecutionMode::JitWithInterpreterFallback`)
//!
//! Verifies 100% identical results across all 3 engines, confirms `jit_compiled_methods > 0`
//! and Windows OS `RtlLookupFunctionEntry` SEH verification (`unwind_entry_verified == true`),
//! and proves clean fallback to `forge-interpreter` for non-JIT-eligible managed methods.

#![forbid(unsafe_code)]

use std::error::Error;

use forge_clr::{
    ExecutionConfig, ExecutionMode, ForgeClrRuntime, ManagedAssembly, TieredConfig, Value,
};
use forge_differential::{BuildConfiguration, DifferentialRunner};
use forge_foundation::ErrorDomain;

const JIT_ARITHMETIC_PROGRAM_CS: &str = r"namespace JitDiffArithmetic
{
    public static class Program
    {
        public static int SignedOps32(int a, int b)
        {
            int sum = a + b;
            int diff = a - b;
            int prod = (a / 3) * (b % 5);
            int neg = -b;
            return sum + diff + prod + neg;
        }

        public static long SignedOps64(long a, long b)
        {
            long sum = a + b;
            long diff = a - b;
            long quot = a / b;
            long rem = a % b;
            long neg = -rem;
            return (sum - diff) + (quot * 3L) + neg;
        }

        public static int BitwiseAndShifts32(int x, int y)
        {
            int a = (x & y) | (x ^ y);
            int b = (~a) & 0xFFFF;
            int c = (b << 3) >> 2;
            uint u = (uint)x;
            uint shrUn = u >> 4;
            return c ^ (int)shrUn;
        }

        public static long BitwiseAndShifts64(long x, long y)
        {
            long a = (x & y) ^ (~y);
            long b = (a << 5) >> 3;
            ulong u = (ulong)x;
            ulong shrUn = u >> 7;
            return b ^ (long)shrUn;
        }

        public static int UnsignedMath32(uint a, uint b)
        {
            uint q = a / b;
            uint r = a % b;
            if (a > b && r < b)
            {
                return (int)(q + r);
            }
            return (int)q;
        }

        public static long UnsignedMath64(ulong a, ulong b)
        {
            ulong q = a / b;
            ulong r = a % b;
            if (a >= b && r <= b)
            {
                return (long)(q + r);
            }
            return (long)r;
        }

        public static int Conversions(long big, int neg)
        {
            sbyte sb = (sbyte)neg;
            byte ub = (byte)neg;
            short sh = (short)big;
            ushort ush = (ushort)big;
            int low = (int)big;
            long widened = (long)neg;
            ulong zeroExt = (ulong)(uint)neg;
            return (int)sb + (int)ub + (int)sh + (int)ush + low + (int)(widened ^ (long)zeroExt);
        }

        public static int Main()
        {
            int s32 = SignedOps32(-37, 13);
            long s64 = SignedOps64(-9000000007L, 1234567L);
            int bit32 = BitwiseAndShifts32(-0x1234567, 0x0F0F0F0F);
            long bit64 = BitwiseAndShifts64(-0x123456789ABCDEF0L, 0x0F0F0F0F0F0F0F0FL);
            int u32 = UnsignedMath32(0xF0000011u, 17u);
            long u64 = UnsignedMath64(0xF000000000000029UL, 29UL);
            int conv = Conversions(0x1234_5678_9ABC_DEF1L, -42);

            long combined = (long)s32 ^ s64 ^ (long)bit32 ^ bit64 ^ (long)u32 ^ u64 ^ (long)conv;
            return (int)((combined ^ (combined >> 32)) & 0x3F) + 1;
        }
    }
}
";

const JIT_LOOPS_BRANCHES_PROGRAM_CS: &str = r"namespace JitDiffLoopsBranches
{
    public static class Program
    {
        public static int IterativeFib(int n)
        {
            if (n <= 1)
            {
                return n;
            }
            int prev = 0;
            int curr = 1;
            for (int i = 2; i <= n; i++)
            {
                int next = prev + curr;
                prev = curr;
                curr = next;
            }
            return curr;
        }

        public static long Factorial64(int n)
        {
            long acc = 1L;
            for (int i = 2; i <= n; i++)
            {
                acc *= (long)i;
            }
            return acc;
        }

        public static int CountPrimes(int limit)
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
                count += isPrime ? 1 : 0;
            }
            return count;
        }

        public static int Main()
        {
            int fib = IterativeFib(25);
            long fact = Factorial64(12);
            int primes = CountPrimes(200);
            int mixed = (fib ^ (int)(fact & 0x7FFFFFFFL) ^ (primes * 31));
            return (mixed & 0x3F) + 1;
        }
    }
}
";

const JIT_MULTI_CALL_RECURSION_PROGRAM_CS: &str = r"namespace JitDiffMultiCallRecursion
{
    public static class Program
    {
        public static int RecFib(int n)
        {
            if (n <= 1)
            {
                return n;
            }
            return RecFib(n - 1) + RecFib(n - 2);
        }

        public static int RecGcd(int a, int b)
        {
            if (b == 0)
            {
                return a < 0 ? -a : a;
            }
            return RecGcd(b, a % b);
        }

        public static int WeightedCombine4(int a, int b, int c, int d)
        {
            return (a * 3) + (b * 5) - (c * 7) + (d * 11);
        }

        public static int WeightedCombine6(int a, int b, int c, int d, int e, int f)
        {
            return WeightedCombine4(a, b, c, d) + (e * 13) - (f * 17);
        }

        public static int Main()
        {
            int fib = RecFib(16);
            int gcd = RecGcd(1071, 462);
            int w4 = WeightedCombine4(11, 22, 33, 44);
            int w6 = WeightedCombine6(3, 5, 7, 11, 13, 17);
            int combined = (fib * 3) ^ (gcd * 19) ^ w4 ^ w6;
            return (combined & 0x3F) + 1;
        }
    }
}
";

const JIT_FALLBACK_PROGRAM_CS: &str = r#"using System;
using System.Collections.Generic;

namespace JitDiffFallback
{
    public static class Program
    {
        public static int ComputeBonus(int a, int b)
        {
            return (a * a) + (b * 3);
        }

        public static int Main()
        {
            List<string> labels = new List<string>();
            labels.Add("alpha");
            labels.Add("beta");
            int bonus = ComputeBonus(7, 5);
            Console.WriteLine(labels[0] + ":" + labels[1] + ":" + bonus.ToString());
            return bonus;
        }
    }
}
"#;

const JIT_DIV_ZERO_PROGRAM_CS: &str = r"namespace JitDiffDivZero
{
    public static class Program
    {
        public static int Divide(int a, int b)
        {
            return a / b;
        }

        public static int Main()
        {
            return Divide(100, 4);
        }
    }
}
";

fn assert_method_parity_interp_vs_jit(
    assembly: &ManagedAssembly,
    method_name: &str,
    args: &[Value],
) -> Result<Option<Value>, Box<dyn Error>> {
    let mut interp = ForgeClrRuntime::with_config(ExecutionConfig::default())
        .with_execution_mode(ExecutionMode::InterpreterOnly);
    let mut jit = ForgeClrRuntime::with_config(ExecutionConfig::default())
        .with_execution_mode(ExecutionMode::JitWithInterpreterFallback);

    let interp_val = interp.invoke_method(assembly, method_name, args)?;
    let jit_val = jit.invoke_method(assembly, method_name, args)?;

    assert!(
        jit.last_execution_used_jit(),
        "expected `{method_name}` to execute via native x64 JIT (fallback={:?})",
        jit.last_jit_fallback_reason()
    );
    assert!(
        jit.last_unwind_entry_verified(),
        "expected Windows RtlLookupFunctionEntry to verify SEH unwind entry for `{method_name}`"
    );
    assert!(jit.jit_stats().jit_compiled_methods > 0);
    assert_eq!(
        interp_val, jit_val,
        "interpreter vs JIT mismatch for `{method_name}` with args {args:?}"
    );
    Ok(jit_val)
}

#[test]
fn jit_diff_01_arithmetic_bitwise_unsigned_3way_debug_and_release() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);

    for config in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("JitDiffArithmetic", JIT_ARITHMETIC_PROGRAM_CS, config)?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // 1. Microsoft .NET 10 LTS oracle
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert!(
            dotnet.stderr.is_empty(),
            "unexpected dotnet stderr ({config}): {}",
            dotnet.stderr
        );

        // 2. ForgeCLR Reference Interpreter
        let mut interp = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let interp_res = interp.execute_entry_point(&assembly)?;
        assert!(!interp.last_execution_used_jit());

        // 3. ForgeCLR Custom Windows x64 Native JIT
        let mut jit = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::JitWithInterpreterFallback);
        let jit_res = jit.execute_entry_point(&assembly)?;

        assert!(
            jit.last_execution_used_jit(),
            "expected Main() in JitDiffArithmetic ({config}) to run via JIT, fallback={:?}",
            jit.last_jit_fallback_reason()
        );
        assert!(jit.last_unwind_entry_verified());
        assert!(
            jit.jit_stats().jit_compiled_methods >= 8,
            "expected Main + 7 compute helpers compiled (got {})",
            jit.jit_stats().jit_compiled_methods
        );

        // 100% 3-way parity!
        assert_eq!(dotnet.exit_code, interp_res.exit_code);
        assert_eq!(dotnet.exit_code, jit_res.exit_code);
        assert_eq!(dotnet.stdout, interp_res.stdout);
        assert_eq!(dotnet.stdout, jit_res.stdout);

        // Verify exact full-width i32/i64 parity for every individual helper method.
        assert_method_parity_interp_vs_jit(
            &assembly,
            "SignedOps32",
            &[Value::I32(-37), Value::I32(13)],
        )?;
        assert_method_parity_interp_vs_jit(
            &assembly,
            "SignedOps64",
            &[Value::I64(-9_000_000_007), Value::I64(1_234_567)],
        )?;
        assert_method_parity_interp_vs_jit(
            &assembly,
            "BitwiseAndShifts32",
            &[Value::I32(-0x0123_4567), Value::I32(0x0F0F_0F0F)],
        )?;
        assert_method_parity_interp_vs_jit(
            &assembly,
            "BitwiseAndShifts64",
            &[
                Value::I64(-0x1234_5678_9ABC_DEF0),
                Value::I64(0x0F0F_0F0F_0F0F_0F0F),
            ],
        )?;
        assert_method_parity_interp_vs_jit(
            &assembly,
            "UnsignedMath32",
            &[Value::I32(0xF000_0011u32.cast_signed()), Value::I32(17)],
        )?;
        assert_method_parity_interp_vs_jit(
            &assembly,
            "UnsignedMath64",
            &[
                Value::I64(0xF000_0000_0000_0029u64.cast_signed()),
                Value::I64(29),
            ],
        )?;
        assert_method_parity_interp_vs_jit(
            &assembly,
            "Conversions",
            &[Value::I64(0x1234_5678_9ABC_DEF1), Value::I32(-42)],
        )?;
    }

    Ok(())
}

#[test]
fn jit_diff_02_loops_branches_3way_debug_and_release() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);

    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "JitDiffLoopsBranches",
            JIT_LOOPS_BRANCHES_PROGRAM_CS,
            config,
        )?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(dotnet.stderr, "");

        let mut interp = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let interp_res = interp.execute_entry_point(&assembly)?;

        let mut jit = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::JitWithInterpreterFallback);
        let jit_res = jit.execute_entry_point(&assembly)?;

        assert!(
            jit.last_execution_used_jit(),
            "expected JitDiffLoopsBranches ({config}) to run via JIT, fallback={:?}",
            jit.last_jit_fallback_reason()
        );
        assert!(jit.last_unwind_entry_verified());
        assert!(jit.jit_stats().jit_compiled_methods >= 4);
        assert!(
            jit.jit_stats().safepoints_recorded > 0,
            "expected loop back-edge safepoints to be recorded"
        );

        assert_eq!(dotnet.exit_code, interp_res.exit_code);
        assert_eq!(dotnet.exit_code, jit_res.exit_code);

        assert_eq!(
            assert_method_parity_interp_vs_jit(&assembly, "IterativeFib", &[Value::I32(25)])?,
            Some(Value::I32(75_025))
        );
        assert_eq!(
            assert_method_parity_interp_vs_jit(&assembly, "Factorial64", &[Value::I32(12)])?,
            Some(Value::I64(479_001_600))
        );
        assert_eq!(
            assert_method_parity_interp_vs_jit(&assembly, "CountPrimes", &[Value::I32(200)])?,
            Some(Value::I32(46))
        );
    }

    Ok(())
}

#[test]
fn jit_diff_03_multi_call_recursion_win64_abi_3way_debug_and_release() -> Result<(), Box<dyn Error>>
{
    let runner = DifferentialRunner::new().with_cli_verification(false);

    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "JitDiffMultiCallRecursion",
            JIT_MULTI_CALL_RECURSION_PROGRAM_CS,
            config,
        )?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(dotnet.stderr, "");

        let mut interp = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let interp_res = interp.execute_entry_point(&assembly)?;

        let mut jit = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::JitWithInterpreterFallback);
        let jit_res = jit.execute_entry_point(&assembly)?;

        assert!(
            jit.last_execution_used_jit(),
            "expected JitDiffMultiCallRecursion ({config}) to run via JIT, fallback={:?}",
            jit.last_jit_fallback_reason()
        );
        assert!(jit.last_unwind_entry_verified());
        assert!(jit.jit_stats().jit_compiled_methods >= 5);

        assert_eq!(dotnet.exit_code, interp_res.exit_code);
        assert_eq!(dotnet.exit_code, jit_res.exit_code);

        assert_eq!(
            assert_method_parity_interp_vs_jit(&assembly, "RecFib", &[Value::I32(16)])?,
            Some(Value::I32(987))
        );
        assert_eq!(
            assert_method_parity_interp_vs_jit(
                &assembly,
                "RecGcd",
                &[Value::I32(1071), Value::I32(462)]
            )?,
            Some(Value::I32(21))
        );
        // Exercises RCX, RDX, R8, R9 Win64 ABI registers directly.
        assert_eq!(
            assert_method_parity_interp_vs_jit(
                &assembly,
                "WeightedCombine4",
                &[
                    Value::I32(11),
                    Value::I32(22),
                    Value::I32(33),
                    Value::I32(44)
                ]
            )?,
            Some(Value::I32(11 * 3 + 22 * 5 - 33 * 7 + 44 * 11))
        );
        // Exercises RCX, RDX, R8, R9 plus 2 outgoing Win64 stack arguments.
        assert_eq!(
            assert_method_parity_interp_vs_jit(
                &assembly,
                "WeightedCombine6",
                &[
                    Value::I32(3),
                    Value::I32(5),
                    Value::I32(7),
                    Value::I32(11),
                    Value::I32(13),
                    Value::I32(17)
                ]
            )?,
            Some(Value::I32(
                3 * 3 + 5 * 5 - 7 * 7 + 11 * 11 + 13 * 13 - 17 * 17
            ))
        );
    }

    Ok(())
}

#[test]
fn jit_diff_04_clean_fallback_to_interpreter_for_console_and_list() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);

    for config in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("JitDiffFallback", JIT_FALLBACK_PROGRAM_CS, config)?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(dotnet.stderr, "");

        let mut runtime = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::JitWithInterpreterFallback);

        // Main() uses List<string> + Console.WriteLine -> MUST cleanly fall back to interpreter.
        let main_res = runtime.execute_entry_point(&assembly)?;
        assert!(
            !runtime.last_execution_used_jit(),
            "Main() with List<string> and Console.WriteLine must fall back to interpreter"
        );
        assert!(runtime.last_jit_fallback_reason().is_some());
        assert!(runtime.jit_stats().interpreter_fallbacks > 0);
        assert_eq!(dotnet.exit_code, main_res.exit_code);
        assert_eq!(dotnet.stdout, main_res.stdout);
        assert_eq!(main_res.exit_code, 64);

        // Pure static helper ComputeBonus in the SAME assembly MUST JIT-compile and run natively!
        let bonus =
            runtime.invoke_method(&assembly, "ComputeBonus", &[Value::I32(7), Value::I32(5)])?;
        assert!(runtime.last_execution_used_jit());
        assert!(runtime.last_unwind_entry_verified());
        assert!(runtime.jit_stats().jit_compiled_methods > 0);
        assert_eq!(bonus, Some(Value::I32(64)));
    }

    Ok(())
}

#[test]
fn jit_diff_05_divide_by_zero_clean_error_parity() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);

    for config in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("JitDiffDivZero", JIT_DIV_ZERO_PROGRAM_CS, config)?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        let mut interp = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let mut jit = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::JitWithInterpreterFallback);

        let interp_err = interp
            .invoke_method(&assembly, "Divide", &[Value::I32(100), Value::I32(0)])
            .err();
        let jit_err = jit
            .invoke_method(&assembly, "Divide", &[Value::I32(100), Value::I32(0)])
            .err();

        assert!(interp_err.is_some());
        assert!(jit_err.is_some());
        if let (Some(ie), Some(je)) = (interp_err, jit_err) {
            assert_eq!(ie.domain(), ErrorDomain::Runtime);
            assert_eq!(je.domain(), ErrorDomain::Runtime);
        }

        // Valid division still succeeds natively.
        let ok = jit.invoke_method(&assembly, "Divide", &[Value::I32(100), Value::I32(4)])?;
        assert!(jit.last_execution_used_jit());
        assert!(jit.last_unwind_entry_verified());
        assert_eq!(ok, Some(Value::I32(25)));
    }

    Ok(())
}

const JIT_TIERED_HOT_PROMOTION_PROGRAM_CS: &str = r#"using System;

namespace JitDiffTieredPromotion
{
    public static class Program
    {
        public static int MixStep(int x, int y)
        {
            int a = (x * 31) ^ (y * 17);
            int b = (a >> 3) + (x & 0xFF);
            return b ^ (y << 2);
        }

        public static long SumRange(int start, int count)
        {
            long acc = 0L;
            for (int i = 0; i < count; i++)
            {
                acc += (long)(start + i) * 3L;
            }
            return acc;
        }

        public static int Main()
        {
            int mixedAcc = 0;
            long rangeAcc = 0L;
            for (int i = 1; i <= 35; i++)
            {
                mixedAcc ^= MixStep(i * 7, i + 13);
                rangeAcc += SumRange(i, (i % 9) + 3);
            }
            Console.WriteLine("Mixed=" + mixedAcc.ToString());
            Console.WriteLine("Range=" + rangeAcc.ToString());
            return (int)((rangeAcc ^ (long)mixedAcc) & 0x3F) + 1;
        }
    }
}
"#;

const JIT_TIERED_STATIC_MUTATION_PROGRAM_CS: &str = r#"using System;

namespace JitDiffTieredStatics
{
    public static class CounterState
    {
        public static int Counter = 10;
        public static long Accumulator = 1000L;

        public static long Advance(int step)
        {
            Counter = Counter + step;
            Accumulator = Accumulator + ((long)Counter * 3L);
            return Accumulator;
        }

        public static int ResetBonus(int divisor)
        {
            int bonus = Counter / divisor;
            Counter = Counter - bonus;
            return bonus;
        }
    }

    public static class Program
    {
        public static int Main()
        {
            long lastAcc = 0L;
            int bonusSum = 0;
            for (int i = 1; i <= 32; i++)
            {
                lastAcc = CounterState.Advance((i % 5) + 1);
                if (i == 3 || i == 4 || i == 16 || i == 32)
                {
                    // Tier 0 reads static fields immediately after Tier 0 and Tier 1 mutations!
                    int curC = CounterState.Counter;
                    long curA = CounterState.Accumulator;
                    Console.WriteLine(
                        "Step" + i.ToString()
                        + ":C=" + curC.ToString()
                        + ":A=" + curA.ToString()
                    );
                }
                if ((i % 4) == 0)
                {
                    bonusSum += CounterState.ResetBonus(4);
                }
            }

            int finalC = CounterState.Counter;
            long finalA = CounterState.Accumulator;
            Console.WriteLine("FinalCounter=" + finalC.ToString());
            Console.WriteLine("FinalAccumulator=" + finalA.ToString());
            Console.WriteLine("LastAcc=" + lastAcc.ToString());
            Console.WriteLine("BonusSum=" + bonusSum.ToString());
            return (int)((finalA ^ (long)finalC ^ (long)bonusSum) & 0x3F) + 1;
        }
    }
}
"#;

#[test]
fn jit_diff_06_tiered_hot_method_promotion_3way_debug_and_release() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);

    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "JitDiffTieredPromotion",
            JIT_TIERED_HOT_PROMOTION_PROGRAM_CS,
            config,
        )?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // 1. Microsoft .NET 10 LTS oracle
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(dotnet.stderr, "", "unexpected dotnet stderr ({config})");

        // 2. ForgeCLR Tier 0 Reference Interpreter
        let mut interp = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let interp_res = interp.execute_entry_point(&assembly)?;
        assert!(!interp.last_execution_used_jit());

        // 3. ForgeCLR Tiered Custom Windows x64 JIT (threshold = 4)
        let mut tiered = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::TieredJit(TieredConfig::new(4)));
        let tiered_res = tiered.execute_entry_point(&assembly)?;

        // Exact 3-way parity across .NET 10, Tier 0 Interpreter, and Tiered x64 JIT!
        assert_eq!(dotnet.exit_code, interp_res.exit_code, "config={config}");
        assert_eq!(dotnet.exit_code, tiered_res.exit_code, "config={config}");
        assert_eq!(dotnet.stdout, interp_res.stdout, "config={config}");
        assert_eq!(dotnet.stdout, tiered_res.stdout, "config={config}");

        // Verify hot-method promotion, cache hits, and Windows SEH registration.
        let stats = tiered.tiered_stats();
        assert!(
            stats.promoted_methods >= 2,
            "expected MixStep and SumRange promoted ({config}), got {stats:?}"
        );
        assert!(
            stats.tier0_calls > 0,
            "expected cold Tier 0 calls ({config})"
        );
        assert!(
            stats.tier1_jit_calls >= 64,
            "expected >= 64 Tier 1 JIT calls across 35x2 invocations ({config}), got {stats:?}"
        );
        assert!(
            stats.jit_cache_hits >= 62,
            "expected >= 62 JitCodeCache hits ({config}), got {stats:?}"
        );
        assert!(tiered.last_execution_used_jit());
        assert!(
            tiered.last_unwind_entry_verified(),
            "expected RtlLookupFunctionEntry verification for all Tier 1 methods ({config})"
        );
    }

    Ok(())
}

#[test]
fn jit_diff_07_static_field_mutation_across_tier0_and_tier1_3way_debug_and_release()
-> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);

    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "JitDiffTieredStatics",
            JIT_TIERED_STATIC_MUTATION_PROGRAM_CS,
            config,
        )?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // 1. Microsoft .NET 10 LTS oracle
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(dotnet.stderr, "", "unexpected dotnet stderr ({config})");

        // 2. ForgeCLR Tier 0 Reference Interpreter
        let mut interp = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let interp_res = interp.execute_entry_point(&assembly)?;

        // 3. ForgeCLR Tiered Custom Windows x64 JIT (threshold = 4)
        let mut tiered = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::TieredJit(TieredConfig::new(4)));
        let tiered_res = tiered.execute_entry_point(&assembly)?;

        // 100% state coherence and stdout/exit-code parity across Tier 0 <-> Tier 1 <-> .NET 10!
        assert_eq!(dotnet.exit_code, interp_res.exit_code, "config={config}");
        assert_eq!(dotnet.exit_code, tiered_res.exit_code, "config={config}");
        assert_eq!(dotnet.stdout, interp_res.stdout, "config={config}");
        assert_eq!(dotnet.stdout, tiered_res.stdout, "config={config}");

        let stats = tiered.tiered_stats();
        assert!(
            stats.promoted_methods >= 2,
            "expected Advance and ResetBonus promoted ({config}), got {stats:?}"
        );
        assert!(stats.tier0_calls > 0);
        assert!(stats.tier1_jit_calls > 0);
        assert!(stats.jit_cache_hits > 0);
        assert!(tiered.last_execution_used_jit());
        assert!(tiered.last_unwind_entry_verified());
    }

    Ok(())
}

const JIT_DIFF_08_ARRAY_PROGRAM_CS: &str = r#"using System;

namespace JitDiff08IntArray
{
    public static class Program
    {
        public static int AllocateFillAndSum(int n)
        {
            int[] arr = new int[n];
            for (int i = 0; i < arr.Length; i++)
            {
                arr[i] = ((i * 7) ^ (n * 3)) + 5;
            }
            // Second pass mutates and sums elements using arr.Length.
            int sum = 0;
            for (int i = 0; i < arr.Length; i++)
            {
                arr[i] = arr[i] + i;
                sum += arr[i];
            }
            return sum + arr.Length;
        }

        public static int Main()
        {
            int grandTotal = 0;
            for (int round = 1; round <= 12; round++)
            {
                grandTotal += AllocateFillAndSum((round % 7) + 4);
            }
            Console.WriteLine("ArrayGrandTotal=" + grandTotal.ToString());
            return (grandTotal & 0x3F) + 1;
        }
    }
}
"#;

const JIT_DIFF_09_OBJECTS_WRITE_BARRIER_PROGRAM_CS: &str = r#"using System;

namespace JitDiff09ObjectsWriteBarrier
{
    public class Node
    {
        public int Value;
        public Node Next;

        public Node(int value, Node next)
        {
            Value = value;
            Next = next;
        }
    }

    public static class Program
    {
        public static void CreateCyclicGarbage()
        {
            Node a = new Node(11, null);
            Node b = new Node(22, a);
            a.Next = b;
        }

        public static int BuildAndWalkChain(int count, int seed)
        {
            Node head = null;
            for (int i = 1; i <= count; i++)
            {
                Node n = new Node((i * seed) + 3, head);
                head = n;
            }

            // Explicit reference-field mutation exercising write barrier outside .ctor too.
            Node cap = new Node(seed * 10, null);
            cap.Next = head;
            head = cap;

            int sum = 0;
            Node cur = head;
            while (cur != null)
            {
                sum += cur.Value;
                cur = cur.Next;
            }
            return sum;
        }

        public static int Main()
        {
            int total = 0;
            for (int round = 1; round <= 10; round++)
            {
                CreateCyclicGarbage();
                total += BuildAndWalkChain(6, round + 2);
            }
            Console.WriteLine("ChainTotal=" + total.ToString());
            return (total & 0x3F) + 1;
        }
    }
}
"#;

const JIT_DIFF_10_EH_UNWINDING_PROGRAM_CS: &str = r#"using System;

namespace JitDiff10EhUnwinding
{
    public static class Program
    {
        public static int HotDivide(int a, int b)
        {
            return a / b;
        }

        public static int HotIndexRead(int length, int index)
        {
            int[] data = new int[length];
            for (int i = 0; i < data.Length; i++)
            {
                data[i] = (i + 1) * 11;
            }
            return data[index];
        }

        public static int Main()
        {
            int warmSum = 0;
            for (int i = 1; i <= 5; i++)
            {
                warmSum += HotDivide(100, i);
                warmSum += HotIndexRead(5, i - 1);
            }

            int score = 0;
            try
            {
                int bad = HotDivide(100, 0);
                Console.WriteLine("UnexpectedDiv=" + bad.ToString());
            }
            catch (DivideByZeroException)
            {
                Console.WriteLine("Caught:DivideByZero");
                score += 10;
            }
            finally
            {
                Console.WriteLine("Finally:Div");
                score += 1;
            }

            try
            {
                int bad = HotIndexRead(4, 17);
                Console.WriteLine("UnexpectedIdx=" + bad.ToString());
            }
            catch (IndexOutOfRangeException)
            {
                Console.WriteLine("Caught:IndexOutOfRange");
                score += 20;
            }
            finally
            {
                Console.WriteLine("Finally:Idx");
                score += 2;
            }

            // Confirm Tier 1 JIT methods continue working cleanly after exception unwinds.
            int afterOk = HotDivide(84, 2) + HotIndexRead(4, 2);
            Console.WriteLine("Warm=" + warmSum.ToString() + ":After=" + afterOk.ToString() + ":Score=" + score.ToString());
            return score;
        }
    }
}
"#;

#[test]
fn jit_diff_08_jit_int_array_alloc_mutation_summation_3way_debug_and_release()
-> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);

    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "JitDiff08IntArray",
            JIT_DIFF_08_ARRAY_PROGRAM_CS,
            config,
        )?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // 1. Microsoft .NET 10 LTS oracle
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(dotnet.stderr, "", "unexpected dotnet stderr ({config})");

        // 2. ForgeCLR Tier 0 Reference Interpreter
        let mut interp = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let interp_res = interp.execute_entry_point(&assembly)?;

        // 3. ForgeCLR Tiered Custom Windows x64 JIT (threshold = 3)
        let mut tiered = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::TieredJit(TieredConfig::new(3)));
        let tiered_res = tiered.execute_entry_point(&assembly)?;

        assert_eq!(dotnet.exit_code, interp_res.exit_code, "config={config}");
        assert_eq!(dotnet.exit_code, tiered_res.exit_code, "config={config}");
        assert_eq!(dotnet.stdout, interp_res.stdout, "config={config}");
        assert_eq!(dotnet.stdout, tiered_res.stdout, "config={config}");

        let stats = tiered.tiered_stats();
        assert!(
            stats.jit_allocations > 0,
            "expected jit_allocations > 0 ({config}), got {stats:?}"
        );
        assert!(
            stats.tier1_jit_calls > 0,
            "expected tier1_jit_calls > 0 ({config}), got {stats:?}"
        );
        assert!(tiered.last_execution_used_jit());
        assert!(
            tiered.last_unwind_entry_verified(),
            "expected unwind_entry_verified == true ({config})"
        );
    }

    Ok(())
}

#[test]
fn jit_diff_09_jit_object_alloc_write_barrier_gc_survival_3way_debug_and_release()
-> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);

    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "JitDiff09ObjectsWriteBarrier",
            JIT_DIFF_09_OBJECTS_WRITE_BARRIER_PROGRAM_CS,
            config,
        )?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // 1. Microsoft .NET 10 LTS oracle
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(dotnet.stderr, "", "unexpected dotnet stderr ({config})");

        // 2. ForgeCLR Tier 0 Reference Interpreter (with tight GC threshold to exercise GC)
        let mut interp = ForgeClrRuntime::with_config(
            ExecutionConfig::default().with_gc_collection_threshold(Some(12)),
        )
        .with_execution_mode(ExecutionMode::InterpreterOnly);
        let interp_res = interp.execute_entry_point(&assembly)?;

        // 3. ForgeCLR Tiered Custom Windows x64 JIT (threshold = 3, tight GC threshold = 12)
        let mut tiered = ForgeClrRuntime::with_config(
            ExecutionConfig::default().with_gc_collection_threshold(Some(12)),
        )
        .with_execution_mode(ExecutionMode::TieredJit(TieredConfig::new(3)));
        let tiered_res = tiered.execute_entry_point(&assembly)?;

        assert_eq!(dotnet.exit_code, interp_res.exit_code, "config={config}");
        assert_eq!(dotnet.exit_code, tiered_res.exit_code, "config={config}");
        assert_eq!(dotnet.stdout, interp_res.stdout, "config={config}");
        assert_eq!(dotnet.stdout, tiered_res.stdout, "config={config}");

        let stats = tiered.tiered_stats();
        assert!(
            stats.jit_allocations > 0,
            "expected jit_allocations > 0 ({config}), got {stats:?}"
        );
        assert!(
            stats.write_barrier_hits > 0,
            "expected write_barrier_hits > 0 ({config}), got {stats:?}"
        );
        assert!(
            stats.safepoint_gc_cycles >= 1,
            "expected >= 1 live GC cycle during JIT object allocations ({config}), got {stats:?}"
        );
        assert!(
            stats.tier1_jit_calls > 0,
            "expected tier1_jit_calls > 0 ({config}), got {stats:?}"
        );
        assert!(tiered.last_execution_used_jit());
        assert!(
            tiered.last_unwind_entry_verified(),
            "expected unwind_entry_verified == true ({config})"
        );
    }

    Ok(())
}

#[test]
fn jit_diff_10_jit_to_managed_try_catch_finally_unwinding_3way_debug_and_release()
-> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);

    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "JitDiff10EhUnwinding",
            JIT_DIFF_10_EH_UNWINDING_PROGRAM_CS,
            config,
        )?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // 1. Microsoft .NET 10 LTS oracle
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(dotnet.stderr, "", "unexpected dotnet stderr ({config})");

        // 2. ForgeCLR Tier 0 Reference Interpreter
        let mut interp = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let interp_res = interp.execute_entry_point(&assembly)?;

        // 3. ForgeCLR Tiered Custom Windows x64 JIT (threshold = 3)
        let mut tiered = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::TieredJit(TieredConfig::new(3)));
        let tiered_res = tiered.execute_entry_point(&assembly)?;

        assert_eq!(dotnet.exit_code, interp_res.exit_code, "config={config}");
        assert_eq!(dotnet.exit_code, tiered_res.exit_code, "config={config}");
        assert_eq!(dotnet.stdout, interp_res.stdout, "config={config}");
        assert_eq!(dotnet.stdout, tiered_res.stdout, "config={config}");
        assert_eq!(tiered_res.exit_code, 33);

        let stats = tiered.tiered_stats();
        assert!(
            stats.jit_exceptions_unwound >= 2,
            "expected jit_exceptions_unwound >= 2 ({config}), got {stats:?}"
        );
        assert!(
            stats.jit_allocations > 0,
            "expected jit_allocations > 0 ({config}), got {stats:?}"
        );
        assert!(
            stats.tier1_jit_calls > 0,
            "expected tier1_jit_calls > 0 ({config}), got {stats:?}"
        );
        assert!(tiered.last_execution_used_jit());
        assert!(
            tiered.last_unwind_entry_verified(),
            "expected unwind_entry_verified == true ({config})"
        );
    }

    Ok(())
}
