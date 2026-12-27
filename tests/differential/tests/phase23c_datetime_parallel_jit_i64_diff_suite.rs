//! Automated `.NET 10 LTS` vs `ForgeCLR` Debug + Release differential test suite for
//! Phase 23C:
//!
//! 1. `diff_23c_01_dateonly_timeonly_datetimeoffset`: leap-year `System.DateOnly`,
//!    midnight-wrapping `System.TimeOnly.IsBetween`, ISO-8601 `System.DateTimeOffset`
//!    parse/format/UnixTime/offset conversion, and `ArgumentOutOfRangeException` parity.
//! 2. `diff_23c_02_parallel_for_foreach_invoke`: real OS multi-threaded `Parallel.For`
//!    (`int` & `long`), `Parallel.ForEach<T>`, `Parallel.Invoke`,
//!    `ParallelOptions { MaxDegreeOfParallelism = 4 }`, `Interlocked.Add` +
//!    `ConcurrentDictionary` aggregation, `AggregateException`, and `CancellationToken`
//!    cancellation (`OperationCanceledException`).
//! 3. `jit23c_03_i64_array_fast_path_and_bce_4way`: 4-way (`.NET 10 == T0 == T1 == T2`,
//!    Debug + Release) `long[]` hot accumulation + bit-rotation mixing loop proving
//!    `bounds_checks_eliminated > 0`, exact 64-bit results, W^X & PE32+ SEH verification,
//!    and `NullReferenceException`/`IndexOutOfRangeException` traps on unproven accesses.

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

const DIFF_23C_01_CALENDAR_CS: &str = r#"using System;

namespace Phase23CCalendar
{
    public static class Program
    {
        public static int Main()
        {
            // 1. DateOnly: leap years, DayOfWeek/DayOfYear/DayNumber, Add*, Parse/TryParse, ToDateTime
            DateOnly leap = new DateOnly(2024, 2, 29);
            DateOnly plus1Day = leap.AddDays(1);
            DateOnly plus1Year = leap.AddYears(1);
            DateOnly jan31 = new DateOnly(2024, 1, 31);
            DateOnly febLeap = jan31.AddMonths(1);
            DateOnly febNonLeap = new DateOnly(2023, 1, 31).AddMonths(1);
            DateOnly fromDt = DateOnly.FromDateTime(new DateTime(2025, 11, 5, 18, 45, 0));
            DateOnly fromDn = DateOnly.FromDayNumber(leap.DayNumber);
            DateOnly parsedDate = DateOnly.Parse("2026-07-04");
            bool tryDateOk = DateOnly.TryParse("2024-02-29", out DateOnly parsedLeap);
            bool tryDateBad = DateOnly.TryParse("2023-02-29", out DateOnly _);

            Console.WriteLine(
                "date:" + leap.ToString("O") + "|" + leap.ToString() + "|"
                + leap.Year + "," + leap.Month + "," + leap.Day + ","
                + (int)leap.DayOfWeek + "," + leap.DayOfYear + "," + leap.DayNumber + "|"
                + plus1Day.ToString("O") + "|" + plus1Year.ToString("O") + "|"
                + febLeap.ToString("O") + "|" + febNonLeap.ToString("O") + "|"
                + fromDt.ToString("yyyy-MM-dd") + "|" + (fromDn == leap) + "|"
                + (DateOnly.MinValue.DayNumber == 0) + "," + (DateOnly.MaxValue.Year == 9999) + "|"
                + parsedDate.ToString("O") + "|" + tryDateOk + ":" + (parsedLeap == leap) + ":" + tryDateBad + "|"
                + (leap < plus1Day) + "," + (leap <= leap) + "," + (plus1Day > leap) + "," + (leap != plus1Day) + ","
                + leap.CompareTo(plus1Day) + "," + leap.Equals(fromDn));

            // 2. TimeOnly: ctors, FromTimeSpan/FromDateTime, Add*, IsBetween wrap-around, Parse/TryParse
            TimeOnly t1 = new TimeOnly(22, 30);
            TimeOnly t2 = new TimeOnly(23, 59, 59);
            TimeOnly t3 = new TimeOnly(14, 30, 45, 125);
            TimeOnly tTicks = new TimeOnly(t3.Ticks);
            TimeOnly fromTs = TimeOnly.FromTimeSpan(new TimeSpan(6, 15, 0));
            TimeOnly fromDtTime = TimeOnly.FromDateTime(new DateTime(2025, 1, 1, 8, 5, 9));
            TimeOnly wrappedFwd = t1.Add(TimeSpan.FromHours(3));
            TimeOnly wrappedHrs = t1.AddHours(2.5);
            TimeOnly wrappedBack = new TimeOnly(0, 15).AddMinutes(-30);
            TimeOnly parsedTime = TimeOnly.Parse("09:45:12");
            bool tryTimeOk = TimeOnly.TryParse("14:30:45.125", out TimeOnly pt);
            bool tryTimeBad = TimeOnly.TryParse("25:10:00", out TimeOnly _);

            TimeOnly nightStart = new TimeOnly(22, 0);
            TimeOnly nightEnd = new TimeOnly(6, 0);
            TimeOnly dayStart = new TimeOnly(9, 0);
            TimeOnly dayEnd = new TimeOnly(17, 0);
            DateTime combined = leap.ToDateTime(t3);

            Console.WriteLine(
                "time:" + t1.ToString() + "|" + t2.ToString("HH:mm:ss") + "|" + t3.ToString("O") + "|"
                + t3.Hour + "," + t3.Minute + "," + t3.Second + "," + t3.Millisecond + "," + (tTicks == t3) + "|"
                + fromTs.ToString("HH:mm:ss") + "|" + fromDtTime.ToString("HH:mm:ss") + "|"
                + (TimeOnly.MinValue.Ticks == 0) + "," + (TimeOnly.MaxValue.Hour == 23) + "|"
                + wrappedFwd.ToString("HH:mm:ss") + "|" + wrappedHrs.ToString("HH:mm:ss") + "|" + wrappedBack.ToString("HH:mm:ss") + "|"
                + t3.ToTimeSpan().ToString() + "|"
                + parsedTime.ToString("HH:mm:ss") + "|" + tryTimeOk + ":" + (pt == t3) + ":" + tryTimeBad + "|"
                + new TimeOnly(22, 0).IsBetween(nightStart, nightEnd) + ","
                + new TimeOnly(23, 30).IsBetween(nightStart, nightEnd) + ","
                + new TimeOnly(0, 0).IsBetween(nightStart, nightEnd) + ","
                + new TimeOnly(5, 59).IsBetween(nightStart, nightEnd) + ","
                + new TimeOnly(6, 0).IsBetween(nightStart, nightEnd) + ","
                + new TimeOnly(12, 0).IsBetween(nightStart, nightEnd) + "|"
                + new TimeOnly(9, 0).IsBetween(dayStart, dayEnd) + ","
                + new TimeOnly(17, 0).IsBetween(dayStart, dayEnd) + ","
                + new TimeOnly(10, 0).IsBetween(new TimeOnly(10, 0), new TimeOnly(10, 0)) + "|"
                + combined.ToString("O") + "|"
                + (t1 < t2) + "," + (t2 > t1) + "," + t1.CompareTo(t2));

            // 3. DateTimeOffset: ctors, UnixTime, ToOffset, Add*, subtraction, ISO-8601 Parse/TryParse, UTC instant equality
            DateTimeOffset dtoPlus3 = new DateTimeOffset(2024, 2, 29, 17, 30, 45, TimeSpan.FromHours(3));
            DateTimeOffset dtoMs = new DateTimeOffset(2024, 2, 29, 9, 30, 45, 500, TimeSpan.FromHours(-5));
            DateTimeOffset dtoFromDt = new DateTimeOffset(new DateTime(2024, 2, 29, 14, 30, 45, DateTimeKind.Utc), TimeSpan.Zero);
            DateTimeOffset dtoConverted = dtoPlus3.ToOffset(TimeSpan.FromHours(-5));
            DateTimeOffset unix0 = DateTimeOffset.FromUnixTimeSeconds(0);
            DateTimeOffset unixNeg = DateTimeOffset.FromUnixTimeSeconds(-86400);
            DateTimeOffset unixMs = DateTimeOffset.FromUnixTimeMilliseconds(1709217045500L);
            DateTimeOffset parsedZ = DateTimeOffset.Parse("2024-02-29T14:30:45Z");
            DateTimeOffset parsedOff = DateTimeOffset.Parse("2024-02-29T17:30:45+03:00");
            bool tryDtoOk = DateTimeOffset.TryParse("2024-02-29T09:30:45-05:00", out DateTimeOffset parsedNeg);
            bool tryDtoBad = DateTimeOffset.TryParse("not-an-offset", out DateTimeOffset _);
            DateTimeOffset added = dtoPlus3.AddDays(1).AddHours(2).AddMinutes(15).AddSeconds(10).AddMilliseconds(250);
            TimeSpan diff = added - dtoPlus3;
            DateTimeOffset utcNow = DateTimeOffset.UtcNow;

            Console.WriteLine(
                "dto:" + dtoPlus3.ToString("O") + "|" + dtoPlus3.ToString() + "|"
                + dtoPlus3.Year + "," + dtoPlus3.Month + "," + dtoPlus3.Day + ","
                + dtoPlus3.Hour + "," + dtoPlus3.Minute + "," + dtoPlus3.Second + "," + dtoMs.Millisecond + "|"
                + dtoPlus3.DateTime.ToString("yyyy-MM-dd HH:mm:ss") + "|"
                + dtoPlus3.UtcDateTime.ToString("O") + "|"
                + dtoPlus3.Offset.ToString() + "|"
                + (dtoPlus3.Ticks - dtoPlus3.UtcTicks == TimeSpan.FromHours(3).Ticks) + "|"
                + dtoConverted.ToString("O") + "|"
                + (dtoPlus3 == dtoFromDt) + "," + (dtoPlus3 == dtoConverted) + ","
                + dtoPlus3.Equals(dtoConverted) + "," + dtoPlus3.CompareTo(dtoConverted) + "|"
                + (dtoMs > dtoPlus3) + "|"
                + unix0.ToString("O") + "," + unix0.ToUnixTimeSeconds() + "|"
                + unixNeg.ToString("O") + "," + unixNeg.ToUnixTimeSeconds() + "|"
                + unixMs.ToUnixTimeMilliseconds() + "|"
                + (parsedZ == parsedOff) + "," + tryDtoOk + ":" + (parsedNeg == dtoPlus3) + ":" + tryDtoBad + "|"
                + added.ToString("O") + "|" + diff.ToString() + "|"
                + (utcNow > unixMs));

            // 4. ArgumentOutOfRangeException parity across all three types
            int exMask = 0;
            try { _ = new DateOnly(2023, 2, 29); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 0; }
            try { _ = DateOnly.FromDayNumber(-1); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 1; }
            try { _ = new TimeOnly(24, 0); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 2; }
            try { _ = TimeOnly.FromTimeSpan(TimeSpan.FromHours(-1)); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 3; }
            try { _ = new DateTimeOffset(2024, 1, 1, 0, 0, 0, TimeSpan.FromHours(15)); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 4; }
            try { _ = DateTimeOffset.FromUnixTimeSeconds(9999999999999L); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 5; }
            Console.WriteLine("ex:" + exMask);
            return 0;
        }
    }
}
"#;

const DIFF_23C_02_PARALLEL_CS: &str = r#"using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace Phase23CParallel
{
    public static class Program
    {
        public static int Main()
        {
            // 1. Parallel.For(int) with ParallelOptions { MaxDegreeOfParallelism = 4 } + Interlocked.Add
            long sumInt = 0;
            var opts4 = new ParallelOptions { MaxDegreeOfParallelism = 4 };
            ParallelLoopResult r1 = Parallel.For(1, 201, opts4, i =>
            {
                Interlocked.Add(ref sumInt, (long)i * (long)i);
            });

            // 2. Parallel.For(long) without options + ConcurrentDictionary aggregation
            long sumLong = 0;
            var buckets = new ConcurrentDictionary<int, int>();
            ParallelLoopResult r2 = Parallel.For(1000L, 1120L, idx =>
            {
                Interlocked.Add(ref sumLong, idx);
                int key = (int)(idx % 8L);
                buckets.AddOrUpdate(key, 1, (k, oldVal) => oldVal + 1);
            });

            int bucketTotal = 0;
            for (int k = 0; k < 8; k++)
            {
                bucketTotal += buckets[k];
            }

            // 3. Parallel.ForEach<T> with Monitor lock + ParallelOptions
            var words = new List<string> { "alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta" };
            int totalChars = 0;
            object gate = new object();
            ParallelLoopResult r3 = Parallel.ForEach(words, opts4, w =>
            {
                lock (gate)
                {
                    totalChars += w.Length;
                }
            });

            // 4. Parallel.Invoke with 4 independent actions
            int invokeMask = 0;
            Parallel.Invoke(
                opts4,
                () => Interlocked.Add(ref invokeMask, 1),
                () => Interlocked.Add(ref invokeMask, 2),
                () => Interlocked.Add(ref invokeMask, 4),
                () => Interlocked.Add(ref invokeMask, 8)
            );

            // 5. Empty range completes cleanly
            ParallelLoopResult rEmpty = Parallel.For(10, 10, i => Interlocked.Add(ref sumInt, 999999));

            // 6. CancellationToken pre-canceled & mid-execution throws OperationCanceledException
            int cancelMask = 0;
            using (var ctsPre = new CancellationTokenSource())
            {
                ctsPre.Cancel();
                var optsCancel = new ParallelOptions { MaxDegreeOfParallelism = 2, CancellationToken = ctsPre.Token };
                try
                {
                    Parallel.For(0, 50, optsCancel, i => { });
                }
                catch (OperationCanceledException)
                {
                    cancelMask |= 1 << 0;
                }
            }

            using (var ctsMid = new CancellationTokenSource())
            {
                var optsMid = new ParallelOptions { MaxDegreeOfParallelism = 2, CancellationToken = ctsMid.Token };
                try
                {
                    Parallel.For(0, 400, optsMid, i =>
                    {
                        if (i == 5)
                        {
                            ctsMid.Cancel();
                        }
                        optsMid.CancellationToken.ThrowIfCancellationRequested();
                    });
                }
                catch (OperationCanceledException)
                {
                    cancelMask |= 1 << 1;
                }
            }

            // 7. Unhandled iteration exception wraps in AggregateException & invalid MaxDegreeOfParallelism throws ArgumentOutOfRangeException
            int errMask = 0;
            try
            {
                Parallel.For(0, 16, opts4, i =>
                {
                    if (i == 7)
                    {
                        throw new InvalidOperationException("boom-7");
                    }
                });
            }
            catch (AggregateException agg)
            {
                if (agg.InnerExceptions.Count >= 1)
                {
                    errMask |= 1 << 0;
                }
            }

            try
            {
                var bad = new ParallelOptions();
                bad.MaxDegreeOfParallelism = 0;
            }
            catch (ArgumentOutOfRangeException)
            {
                errMask |= 1 << 1;
            }

            Console.WriteLine(
                "par:" + r1.IsCompleted + "," + sumInt + "|"
                + r2.IsCompleted + "," + sumLong + "," + bucketTotal + "|"
                + r3.IsCompleted + "," + totalChars + "|"
                + invokeMask + "|"
                + rEmpty.IsCompleted + "|"
                + cancelMask + "|"
                + errMask);
            return 0;
        }
    }
}
"#;

const JIT23C_03_I64_ARRAY_BCE_CS: &str = r"using System;
using System.Numerics;

namespace Phase23CJitI64Arrays
{
    public static class Program
    {
        public static long HotMixAndSumI64(int n, long seed)
        {
            long[] a = new long[n];
            long[] b = new long[n];
            for (int i = 0; i < a.Length; i++)
            {
                ulong x = (ulong)seed ^ ((ulong)i * 0x9E3779B97F4A7C15UL);
                ulong r = BitOperations.RotateLeft(x, (i & 31) + 7);
                a[i] = (long)r;
                b[i] = (long)BitOperations.RotateRight(r ^ 0xBF58476D1CE4E5B9UL, 19);
            }

            long acc = seed;
            for (int i = 0; i < a.Length; i++)
            {
                ulong mixed = BitOperations.RotateLeft((ulong)(a[i] ^ b[i]), 13);
                long next = (long)mixed + ((long)i * 31L);
                a[i] = next;
                acc = (acc * 6364136223846793005L) ^ next;
            }

            long total = acc;
            for (int i = 0; i < a.Length; i++)
            {
                total += a[i];
            }
            return total;
        }

        public static long SumPairI64(long[] a, long[] b)
        {
            long acc = 0;
            for (int i = 0; i < a.Length; i++)
            {
                acc += a[i] ^ b[i];
            }
            return acc;
        }

        public static long SumInclusiveOobI64(long[] a)
        {
            long acc = 0;
            for (int i = 0; i <= a.Length; i++)
            {
                acc += a[i];
            }
            return acc;
        }

        public static int Main()
        {
            long h = 0;
            for (int r = 0; r < 4; r++)
            {
                h = HotMixAndSumI64(64, 0x0123456789ABCDEFL);
            }

            long[] a4 = new long[] { 0x1000000000000001L, -0x2000000000000002L, 0x3000000000000003L, long.MinValue };
            long[] b4 = new long[] { 0x0000000011111111L, 0x0000000022222222L, -1L, 0x7FFFFFFFFFFFFFFFL };
            long[] b2 = new long[] { 1L, 2L };

            long pairOk = 0;
            for (int r = 0; r < 4; r++)
            {
                pairOk = SumPairI64(a4, b4);
            }

            int faultMask = 0;
            for (int r = 0; r < 4; r++)
            {
                try { _ = SumPairI64(a4, b2); } catch (IndexOutOfRangeException) { faultMask |= 1 << 0; }
                try
                {
                    long[] nullA = null;
                    _ = SumPairI64(nullA, b4);
                }
                catch (NullReferenceException)
                {
                    faultMask |= 1 << 1;
                }
                try
                {
                    long[] nullB = null;
                    _ = SumPairI64(a4, nullB);
                }
                catch (NullReferenceException)
                {
                    faultMask |= 1 << 2;
                }
                try { _ = SumInclusiveOobI64(a4); } catch (IndexOutOfRangeException) { faultMask |= 1 << 3; }
            }

            Console.WriteLine(h);
            Console.WriteLine(pairOk);
            Console.WriteLine(faultMask);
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

    let t1_val = from_jit_value(v1)?;
    let t2_val = from_jit_value(v2)?;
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
fn diff_23c_01_dateonly_timeonly_datetimeoffset() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("Phase23CCalendar", DIFF_23C_01_CALENDAR_CS, cfg)?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({cfg}): {}",
            dotnet.stderr
        );
        assert!(
            dotnet.stdout.contains("ex:63"),
            "expected all 6 ArgumentOutOfRangeException bits, stdout={}",
            dotnet.stdout
        );

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;
        let mut rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let forge = rt.execute_entry_point(&assembly)?;
        assert_eq!(forge.exit_code, dotnet.exit_code);
        assert_eq!(
            forge.stdout, dotnet.stdout,
            "diff_23c_01 ({cfg}) stdout mismatch vs .NET 10"
        );
    }
    Ok(())
}

#[test]
fn diff_23c_02_parallel_for_foreach_invoke() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("Phase23CParallel", DIFF_23C_02_PARALLEL_CS, cfg)?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({cfg}): {}",
            dotnet.stderr
        );
        assert!(
            dotnet.stdout.contains("|3|3"),
            "expected cancelMask=3 and errMask=3, stdout={}",
            dotnet.stdout
        );

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;
        let mut rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let forge = rt.execute_entry_point(&assembly)?;
        assert_eq!(forge.exit_code, dotnet.exit_code);
        assert_eq!(
            forge.stdout, dotnet.stdout,
            "diff_23c_02 ({cfg}) stdout mismatch vs .NET 10"
        );
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn jit23c_03_i64_array_fast_path_and_bce_4way() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "Phase23CJitI64Arrays",
            JIT23C_03_I64_ARRAY_BCE_CS,
            cfg,
        )?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({cfg}): {}",
            dotnet.stderr
        );
        assert!(
            dotnet.stdout.lines().last() == Some("15"),
            "expected all 4 fault bits caught, stdout={}",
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
            "jit23c_03 ({cfg}) Tier 0 mismatch vs .NET 10"
        );

        // 2. Direct T0 == T1 == T2 verification + OptStats BCE assertion on `long[]`!
        let (_, _, r2_hot) = run_method_t0_t1_t2(
            &assembly,
            "HotMixAndSumI64",
            &[Value::I32(64), Value::I64(0x0123_4567_89AB_CDEF_i64)],
        )?;
        assert!(
            r2_hot.opt_stats.array_views_hoisted >= 2,
            "HotMixAndSumI64 ({cfg}) expected >= 2 hoisted long[] views, got {:?}",
            r2_hot.opt_stats
        );
        assert!(
            r2_hot.opt_stats.bounds_checks_eliminated >= 5,
            "HotMixAndSumI64 ({cfg}) expected >= 5 BCE eliminations on long[] loops, got {:?}",
            r2_hot.opt_stats
        );

        // Verify negative soundness on unproven accesses (`SumPairI64` & `SumInclusiveOobI64`).
        let pe = PeImage::parse(assembly.bytes())?;
        let metadata = Metadata::from_pe(&pe)?;
        let mut engine = JitEngine::new();
        let (m_oob, r2_oob) = engine.compile_assembly_method_with_level(
            &pe,
            &metadata,
            assembly.find_method_token("SumInclusiveOobI64")?,
            OptLevel::Tier2Optimizing,
        )?;
        assert!(r2_oob.unwind_entry_verified);
        assert!(m_oob.is_execute_read_only()?);
        assert_eq!(
            r2_oob.opt_stats.bounds_checks_eliminated, 0,
            "SumInclusiveOobI64 ({cfg}) must NEVER eliminate i <= a.Length bounds check"
        );
        let (m_pair, r2_pair) = engine.compile_assembly_method_with_level(
            &pe,
            &metadata,
            assembly.find_method_token("SumPairI64")?,
            OptLevel::Tier2Optimizing,
        )?;
        assert!(r2_pair.unwind_entry_verified);
        assert!(m_pair.is_execute_read_only()?);
        assert_eq!(
            r2_pair.opt_stats.bounds_checks_eliminated, 1,
            "SumPairI64 ({cfg}) must prove a[i] ONLY and keep b[i] bounds-checked"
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
                "jit23c_03 ({cfg}, {opt_level:?}) tiered stdout mismatch vs .NET 10"
            );
            let stats = tiered_rt.tiered_stats();
            assert!(
                stats.promoted_methods >= 3,
                "jit23c_03 ({cfg}, {opt_level:?}) expected >= 3 promoted long[] methods, got {stats:?}"
            );
            assert!(
                stats.jit_exceptions_unwound >= 8,
                "jit23c_03 ({cfg}, {opt_level:?}) expected >= 8 unwound JIT exceptions, got {stats:?}"
            );
        }
    }
    Ok(())
}
