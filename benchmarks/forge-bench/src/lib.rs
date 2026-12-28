//! Reproducible **`ForgeCLR`** Tier 0 Interpreter vs Tier 1 Baseline x64 JIT vs Tier 2
//! Optimizing Custom Windows x64 JIT benchmark suite (`benchmarks/forge-bench`).
//!
//! Compiles real `net10.0` C# Release compute kernels via Microsoft's `.NET 10` SDK in an
//! RAII-cleaned temporary directory, proves exact numeric output parity (`Tier 0 == Tier 1 == Tier 2`)
//! and Windows x64 SEH / W^X verification (`jit_compiled_methods > 0`,
//! `unwind_entry_verified == true`, `wx_execute_read_only == true`) BEFORE timing, and emits
//! either an aligned Markdown/text summary table or deterministic `--json` output explicitly
//! tagged with `"build_profile"` (`"release"` or `"debug"`).
//!
//! # Examples
//!
//! ```
//! use forge_bench::{BenchOptions, current_build_profile, parse_args};
//!
//! # fn main() -> forge_foundation::Result<()> {
//! let opts = parse_args(["--warmup", "3", "--iterations", "25", "--json"])?;
//! assert_eq!(opts.warmup, 3);
//! assert_eq!(opts.iterations, 25);
//! assert!(opts.json);
//! assert!(matches!(current_build_profile(), "release" | "debug"));
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use forge_clr::{GcHeap, GcPolicy, ManagedAssembly, StaticStorage, TypeTable};
use forge_foundation::{ForgeError, PlatformTarget, Result};
use forge_interpreter::{BufferedHostIo, ExecutionConfig, Interpreter, Value};
use forge_jit::{JitEngine, JitFaultKind, JitRuntimeContext, JitValue, OptLevel};
use forge_metadata::Metadata;
use forge_pe::PeImage;
use serde::{Deserialize, Serialize};

/// Default warmup iterations executed before timing in standard mode.
pub const DEFAULT_WARMUP: usize = 3;
/// Default measured iterations per kernel in standard mode.
pub const DEFAULT_ITERATIONS: usize = 25;
/// Default warmup iterations in `--smoke` mode.
pub const SMOKE_WARMUP: usize = 1;
/// Default measured iterations per kernel in `--smoke` mode.
pub const SMOKE_ITERATIONS: usize = 3;

/// Generous Tier 0 instruction budget so compute-intensive kernels never trip step limits.
const BENCH_MAX_STEPS: u64 = 100_000_000;
/// Generous managed call-stack depth budget for recursive kernels.
const BENCH_MAX_CALL_DEPTH: usize = 1_024;

const USAGE: &str = "usage: forge-bench [--warmup <n>] [--iterations <n>] [--filter <substring>] [--smoke] [--json] [--help]";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Returns `"debug"` when compiled with `debug_assertions` enabled, or `"release"` otherwise.
pub const fn current_build_profile() -> &'static str {
    if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    }
}

/// Parsed CLI options for `forge-bench`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchOptions {
    /// Number of untimed warmup iterations executed before measurement for each kernel.
    pub warmup: usize,
    /// Number of timed measurement iterations per kernel.
    pub iterations: usize,
    /// Optional case-sensitive substring filter matching kernel names (runs all 14 kernels when `None`).
    pub filter: Option<String>,
    /// When `true`, uses compact workload inputs suitable for fast CI verification.
    pub smoke: bool,
    /// When `true`, emits deterministic machine-readable JSON instead of a Markdown table.
    pub json: bool,
    /// When `true`, prints CLI usage help and exits immediately.
    pub help: bool,
}

impl Default for BenchOptions {
    fn default() -> Self {
        Self {
            warmup: DEFAULT_WARMUP,
            iterations: DEFAULT_ITERATIONS,
            filter: None,
            smoke: false,
            json: false,
            help: false,
        }
    }
}

/// Renders CLI usage text for `forge-bench --help`.
pub fn render_help() -> String {
    String::from(
        "FORGE Reproducible Tier 0 vs Tier 1 vs Tier 2 x64 JIT Benchmark Suite (forge-bench)\n\
         \n\
         Usage:\n\
           forge-bench [--warmup <n>] [--iterations <n>] [--filter <substring>] [--smoke] [--json] [--help]\n\
         \n\
         Options:\n\
           --warmup <n>          Untimed warmup iterations per kernel (default: 3; smoke: 1)\n\
           --iterations <n>      Timed iterations per kernel (default: 25; smoke: 3)\n\
           --filter <substring>  Run only kernels whose name contains <substring> (default: all 14 kernels)\n\
           --smoke               Use compact inputs and low iteration counts for fast CI checks\n\
           --json                Emit deterministic machine-readable JSON output\n\
           -h, --help            Display this help message\n",
    )
}

/// Parses command-line arguments (excluding `argv[0]`) into [`BenchOptions`].
///
/// # Errors
///
/// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Tooling`] if an option is
/// unrecognized, missing a value, invalid, or specifies `--iterations 0`.
pub fn parse_args<I, S>(args: I) -> Result<BenchOptions>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let mut warmup: Option<usize> = None;
    let mut iterations: Option<usize> = None;
    let mut filter: Option<String> = None;
    let mut smoke = false;
    let mut json = false;
    let mut idx = 0;

    while let Some(arg) = items.get(idx) {
        match arg.as_str() {
            "-h" | "--help" => {
                return Ok(BenchOptions {
                    help: true,
                    ..BenchOptions::default()
                });
            }
            "--smoke" => smoke = true,
            "--json" => json = true,
            "--warmup" => {
                idx += 1;
                let raw = items.get(idx).ok_or_else(|| {
                    ForgeError::tooling(810, "--warmup requires a non-negative integer value")
                        .with_context(USAGE)
                })?;
                warmup = Some(parse_usize_flag("--warmup", raw)?);
            }
            other if other.starts_with("--warmup=") => {
                let raw = other.trim_start_matches("--warmup=");
                warmup = Some(parse_usize_flag("--warmup", raw)?);
            }
            "--iterations" => {
                idx += 1;
                let raw = items.get(idx).ok_or_else(|| {
                    ForgeError::tooling(811, "--iterations requires a positive integer value")
                        .with_context(USAGE)
                })?;
                iterations = Some(parse_usize_flag("--iterations", raw)?);
            }
            other if other.starts_with("--iterations=") => {
                let raw = other.trim_start_matches("--iterations=");
                iterations = Some(parse_usize_flag("--iterations", raw)?);
            }
            "--filter" => {
                idx += 1;
                let raw = items.get(idx).ok_or_else(|| {
                    ForgeError::tooling(815, "--filter requires a non-empty kernel substring")
                        .with_context(USAGE)
                })?;
                filter = Some(parse_filter_flag(raw)?);
            }
            other if other.starts_with("--filter=") => {
                let raw = other.trim_start_matches("--filter=");
                filter = Some(parse_filter_flag(raw)?);
            }
            other => {
                return Err(ForgeError::tooling(
                    812,
                    format!("unrecognized option for `forge-bench`: {other}"),
                )
                .with_context(USAGE));
            }
        }
        idx += 1;
    }

    let resolved_warmup = warmup.unwrap_or(if smoke { SMOKE_WARMUP } else { DEFAULT_WARMUP });
    let resolved_iterations = iterations.unwrap_or(if smoke {
        SMOKE_ITERATIONS
    } else {
        DEFAULT_ITERATIONS
    });

    if resolved_iterations == 0 {
        return Err(ForgeError::tooling(813, "--iterations must be at least 1").with_context(USAGE));
    }

    Ok(BenchOptions {
        warmup: resolved_warmup,
        iterations: resolved_iterations,
        filter,
        smoke,
        json,
        help: false,
    })
}

fn parse_filter_flag(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            ForgeError::tooling(815, "--filter requires a non-empty kernel substring")
                .with_context(USAGE),
        );
    }
    Ok(trimmed.to_owned())
}

fn parse_usize_flag(flag: &str, raw: &str) -> Result<usize> {
    raw.parse::<usize>().map_err(|err| {
        ForgeError::tooling(814, format!("invalid {flag} value: {raw}"))
            .with_context(USAGE)
            .with_source(err)
    })
}

/// Host hardware and toolchain metadata captured alongside benchmark measurements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkEnvironment {
    /// Compiled Rust target triple (e.g. `"x86_64-pc-windows-msvc"`).
    pub target_triple: String,
    /// Host operating system (`"windows"`, `"linux"`, etc.).
    pub os: String,
    /// Host CPU architecture (`"x86_64"`, etc.).
    pub arch: String,
    /// Available logical CPU threads reported by the OS.
    pub cpu_logical_cores: usize,
    /// Output of `rustc --version`, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rustc_version: Option<String>,
    /// Output of `dotnet --version`, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dotnet_version: Option<String>,
}

/// Exact per-kernel timing, verification, and speedup measurements.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct KernelBenchmarkResult {
    /// Canonical kernel identifier (`fib_iter`, `prime_count`, `gcd_batch`, `sum_loop`,
    /// `horner_poly_f64`, `harmonic_sum_f64`, `newton_sqrt_f64`, `array_dot_f64`,
    /// `sqrt_inlined_norm_f64`, `array_mix_i64`, `bitops_hash_u64`, `byte_fnv1a_u8`,
    /// `checked_sum_ovf_i32`, `clamp_round_f64`).
    pub name: String,
    /// Return value representation kind (`"i64"` or `"f64"`).
    pub value_kind: String,
    /// Brief description of the computational pattern benchmarked.
    pub description: String,
    /// Human-readable summary of the kernel input parameters.
    pub input_summary: String,
    /// Build profile tag (`"release"` or `"debug"` via `cfg!(debug_assertions)`).
    pub build_profile: String,
    /// Number of warmup iterations executed before timing.
    pub warmup: usize,
    /// Number of timed iterations collected for each execution tier.
    pub iterations: usize,
    /// Exact numeric output (or raw IEEE-754 bit pattern as `i64` for `f64` kernels) returned by Tier 0 (`forge-interpreter`).
    pub tier0_output: i64,
    /// Exact numeric output (or raw IEEE-754 bit pattern as `i64` for `f64` kernels) returned by Tier 1 (`forge-jit` baseline).
    pub tier1_output: i64,
    /// Exact numeric output (or raw IEEE-754 bit pattern as `i64` for `f64` kernels) returned by Tier 2 (`forge-jit` optimizing).
    pub tier2_output: i64,
    /// Exact IEEE-754 `f64` output returned by Tier 0 for floating-point kernels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier0_f64: Option<f64>,
    /// Exact IEEE-754 `f64` output returned by Tier 1 for floating-point kernels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier1_f64: Option<f64>,
    /// Exact IEEE-754 `f64` output returned by Tier 2 for floating-point kernels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier2_f64: Option<f64>,
    /// Exact canonical hex IEEE-754 bit representation (`0x...`) of Tier 0 `f64` output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier0_f64_bits: Option<String>,
    /// Exact canonical hex IEEE-754 bit representation (`0x...`) of Tier 1 `f64` output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier1_f64_bits: Option<String>,
    /// Exact canonical hex IEEE-754 bit representation (`0x...`) of Tier 2 `f64` output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier2_f64_bits: Option<String>,
    /// Whether Tier 0, Tier 1, and Tier 2 outputs matched bit-for-bit on every iteration.
    pub verified_equal: bool,
    /// Number of managed methods compiled to native x64 code for this kernel.
    pub jit_compiled_methods: usize,
    /// Whether `RtlLookupFunctionEntry` verified every compiled Tier 1 method's SEH entry.
    pub unwind_entry_verified: bool,
    /// Whether Windows `VirtualQuery` confirmed strict `PAGE_EXECUTE_READ` for Tier 1 pages.
    pub wx_execute_read_only: bool,
    /// Whether `RtlLookupFunctionEntry` verified every compiled Tier 2 method's SEH entry.
    pub tier2_unwind_entry_verified: bool,
    /// Whether Windows `VirtualQuery` confirmed strict `PAGE_EXECUTE_READ` for Tier 2 pages.
    pub tier2_wx_execute_read_only: bool,
    /// One-time Tier 1 JIT compilation + W^X sealing duration in microseconds.
    pub jit_compile_us: f64,
    /// One-time Tier 2 IR optimization + regalloc + x64 compilation + W^X sealing duration in microseconds.
    pub tier2_compile_us: f64,
    /// Emitted Tier 1 baseline x86-64 machine code size in bytes.
    pub tier1_code_size_bytes: usize,
    /// Emitted Tier 2 optimizing x86-64 machine code size in bytes.
    pub tier2_code_size_bytes: usize,
    /// Hardware register assignments allocated by Tier 2 across compiled methods.
    pub tier2_registers_allocated: usize,
    /// Total SSA IR optimizations applied by `forge-ir` before Tier 2 codegen.
    pub tier2_opt_total: usize,
    /// Small pure leaf functions inlined into callers by Tier 2 `forge-ir`.
    #[serde(default)]
    pub tier2_functions_inlined: usize,
    /// Pure loop-invariant expressions hoisted into loop preheaders by Tier 2 `forge-ir`.
    #[serde(default)]
    pub tier2_loop_invariants_hoisted: usize,
    /// Array element bounds checks eliminated by Tier 2 inductive BCE (`forge-ir`).
    #[serde(default)]
    pub tier2_bounds_checks_eliminated: usize,
    /// Redundant pure operations eliminated by Tier 2 Dominator CSE (`forge-ir`).
    #[serde(default)]
    pub tier2_cse_eliminated: usize,
    /// Median Tier 0 interpreter execution latency in microseconds.
    pub tier0_median_us: f64,
    /// 95th-percentile Tier 0 interpreter execution latency in microseconds.
    pub tier0_p95_us: f64,
    /// Median Tier 1 baseline custom Windows x64 JIT execution latency in microseconds.
    pub tier1_median_us: f64,
    /// 95th-percentile Tier 1 baseline custom Windows x64 JIT execution latency in microseconds.
    pub tier1_p95_us: f64,
    /// Median Tier 2 optimizing custom Windows x64 JIT execution latency in microseconds.
    pub tier2_median_us: f64,
    /// 95th-percentile Tier 2 optimizing custom Windows x64 JIT execution latency in microseconds.
    pub tier2_p95_us: f64,
    /// Median Tier 1 vs Tier 0 speedup ratio (`tier0_median_us / tier1_median_us`).
    pub speedup_median_x: f64,
    /// Median Tier 2 vs Tier 0 speedup ratio (`tier0_median_us / tier2_median_us`).
    pub tier2_vs_tier0_speedup_x: f64,
    /// Median Tier 2 vs Tier 1 speedup ratio (`tier1_median_us / tier2_median_us`).
    pub tier2_vs_tier1_speedup_x: f64,
}

/// Complete machine-readable benchmark report emitted by `forge-bench --json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkReport {
    /// Build profile tag (`"release"` or `"debug"` via `cfg!(debug_assertions)`).
    pub build_profile: String,
    /// Whether `--smoke` compact inputs were used.
    pub smoke_mode: bool,
    /// Optional kernel substring filter applied via `--filter`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// Configured warmup iterations per kernel.
    pub warmup_iterations: usize,
    /// Configured timed iterations per kernel.
    pub measured_iterations: usize,
    /// Captured host and toolchain metadata.
    pub environment: BenchmarkEnvironment,
    /// Per-kernel verified Tier 0 vs Tier 1 vs Tier 2 benchmark results.
    pub kernels: Vec<KernelBenchmarkResult>,
}

/// RAII temporary directory automatically deleted on drop.
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "forge_bench_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).map_err(|err| {
            ForgeError::tooling(820, format!("failed to create temp dir {}", path.display()))
                .with_source(err)
        })?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

const KERNELS_CSPROJ: &str = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Library</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>ForgeBenchKernels</AssemblyName>
  </PropertyGroup>
</Project>
"#;

const KERNELS_CS: &str = r"namespace ForgeBenchKernels
{
    public static class Kernels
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

        public static int RecGcd(int a, int b)
        {
            if (b == 0)
            {
                return a < 0 ? -a : a;
            }
            return RecGcd(b, a % b);
        }

        public static long GcdBatch(int count)
        {
            long acc = 0L;
            for (int i = 1; i <= count; i++)
            {
                int a = (i * 7919) + 104729;
                int b = (i * 1009) + 12345;
                acc += (long)RecGcd(a, b);
            }
            return acc;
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

        public static double HornerPolyF64(double x, int repeats)
        {
            double total = 0.0;
            for (int r = 0; r < repeats; r++)
            {
                double t = x + ((double)(r & 7) * 0.03125);
                double acc = 0.125;
                acc = (acc * t) - 0.375;
                acc = (acc * t) + 1.25;
                acc = (acc * t) - 2.5;
                acc = (acc * t) + 3.125;
                acc = (acc * t) - 1.75;
                acc = (acc * t) + 0.875;
                acc = (acc * t) + 0.5;
                total = total + acc;
            }
            return total;
        }

        public static double HarmonicSumF64(int n)
        {
            double sum = 0.0;
            double sign = 1.0;
            for (int i = 1; i <= n; i++)
            {
                double denom = (double)i + 0.5;
                sum = sum + (sign / denom);
                sign = -sign;
            }
            return sum;
        }

        public static double NewtonSqrtF64(int count)
        {
            double total = 0.0;
            for (int i = 1; i <= count; i++)
            {
                double target = ((double)i * 1.25) + 0.5;
                double guess = (target * 0.5) + 1.0;
                for (int iter = 0; iter < 12; iter++)
                {
                    double next = 0.5 * (guess + (target / guess));
                    double diff = next - guess;
                    if (diff < 0.0)
                    {
                        diff = -diff;
                    }
                    guess = next;
                    if (diff <= 1e-14)
                    {
                        break;
                    }
                }
                total = total + guess;
            }
            return total;
        }

        public static double ArrayDotF64(int length, int repeats)
        {
            double[] a = new double[length];
            double[] b = new double[length];
            for (int i = 0; i < a.Length; i++)
            {
                a[i] = ((double)(i + 1) * 0.75) - 2.5;
                b[i] = ((double)(length - i) * 0.125) + 1.0;
            }
            double total = 0.0;
            for (int r = 0; r < repeats; r++)
            {
                double acc = 0.0;
                for (int i = 0; i < a.Length; i++)
                {
                    acc = acc + (a[i] * b[i]);
                }
                total = total + (acc * 0.001);
            }
            return total;
        }

        public static double LeafNormStep(double x, double y)
        {
            double ax = System.Math.Abs(x);
            double ay = System.Math.Abs(y);
            return System.Math.Sqrt((ax * ax) + (ay * ay));
        }

        public static double SqrtInlinedNormF64(double scale, double bias, int count)
        {
            double total = 0.0;
            for (int i = 1; i <= count; i++)
            {
                double invScale = System.Math.Sqrt(System.Math.Abs(scale)) + (bias * 1.25);
                double x = ((double)i * 0.25) - 10.0;
                double y = (((double)(i & 15)) * 0.5) + 1.0;
                total = total + (LeafNormStep(x, y) * invScale);
            }
            return total;
        }

        public static long ArrayMixI64(int length, int repeats)
        {
            long[] data = new long[length];
            for (int i = 0; i < data.Length; i++)
            {
                long v = ((long)(i + 1) * 0x0101_0101_0001_0003L) ^ 0x5A5A_A5A5_1234_5678L;
                data[i] = v;
            }
            long total = 0L;
            for (int r = 0; r < repeats; r++)
            {
                ulong acc = (ulong)r + 0x9E37_79B9_7F4A_7C15UL;
                for (int i = 0; i < data.Length; i++)
                {
                    ulong elem = (ulong)data[i];
                    ulong rotL = System.Numerics.BitOperations.RotateLeft(elem, 13);
                    ulong rotR = System.Numerics.BitOperations.RotateRight(acc, 7);
                    acc = (acc ^ rotL) + rotR + 1UL;
                }
                total = total ^ (long)acc;
            }
            return total;
        }

        public static long BitopsHashU64(long seed, int rounds)
        {
            ulong state = (ulong)seed ^ 0x9E37_79B9_7F4A_7C15UL;
            ulong acc = 0x243F_6A88_85A3_08D3UL;
            for (int i = 1; i <= rounds; i++)
            {
                ulong mixed = state ^ ((ulong)(uint)i * 0xBF58_476D_1CE4_E5B9UL);
                ulong r1 = System.Numerics.BitOperations.RotateLeft(mixed, 17);
                ulong r2 = System.Numerics.BitOperations.RotateRight(mixed, 23);
                ulong r1Dup = System.Numerics.BitOperations.RotateLeft(mixed, 17);
                int popA = System.Numerics.BitOperations.PopCount(r1 ^ r2);
                int popB = System.Numerics.BitOperations.PopCount(r1Dup ^ r2);
                int lz = System.Numerics.BitOperations.LeadingZeroCount(mixed | 1UL);
                int tz = System.Numerics.BitOperations.TrailingZeroCount(mixed | 1UL);
                int lg = System.Numerics.BitOperations.Log2(mixed | 1UL);
                ulong bits = (ulong)(uint)(popA + popB + lz + tz + lg);
                state = System.Numerics.BitOperations.RotateLeft(state + r1 + bits, 9) ^ r2;
                acc = (acc + state) ^ System.Numerics.BitOperations.RotateRight(r1Dup + bits, 5);
            }
            return (long)(acc ^ state);
        }

        public static long ByteFnv1aU8(int length, int repeats)
        {
            byte[] buf = new byte[length];
            for (int i = 0; i < buf.Length; i++)
            {
                // Populate full 0x00..=0xFF range, heavily exercising high bytes 0x80..=0xFF.
                buf[i] = (byte)(((i * 37) + 0x85) & 0xFF);
            }
            long total = 0L;
            for (int r = 0; r < repeats; r++)
            {
                ulong hash = 14695981039346656037UL ^ (ulong)(uint)r;
                int unsignedSum = 0;
                for (int i = 0; i < buf.Length; i++)
                {
                    int b = buf[i];
                    unsignedSum += b;
                    buf[i] = (byte)(((b ^ ((r * 13) + i)) + 0x91) & 0xFF);
                    hash ^= (ulong)(uint)b;
                    hash *= 1099511628211UL;
                }
                total ^= (long)hash ^ ((long)unsignedSum << 17);
            }
            return total;
        }

        public static int CheckedSumOvfI32(int count)
        {
            int acc = 17;
            int running = 3;
            for (int i = 1; i <= count; i++)
            {
                int step = (i & 63) + 1;
                checked
                {
                    int prod = step * 13;
                    int delta = prod - 7;
                    int term = running + delta;
                    running = (term & 1023) - 256;
                    acc = (acc & 0x00FF_FFFF) + (term - running);
                }
            }
            return acc;
        }

        public static double ClampRoundF64(int count)
        {
            double total = 0.0;
            for (int i = 1; i <= count; i++)
            {
                double raw = (((double)(i & 127)) * 0.375) - 24.125;
                double clamped = System.Math.Clamp(raw, -12.5, 12.5);
                double fl = System.Math.Floor(clamped + 0.25);
                double ce = System.Math.Ceiling(clamped - 0.25);
                double tr = System.Math.Truncate(clamped * 1.5);
                total = total + (clamped + (fl * 0.5) + (ce * 0.25) + (tr * 0.125));
            }
            return total;
        }
    }
}
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KernelReturnKind {
    Int,
    F64,
}

impl KernelReturnKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Int => "i64",
            Self::F64 => "f64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KernelOutput {
    Int(i64),
    F64Bits(u64),
}

impl KernelOutput {
    const fn as_i64_bits(self) -> i64 {
        match self {
            Self::Int(v) => v,
            Self::F64Bits(bits) => bits.cast_signed(),
        }
    }

    const fn as_f64(self) -> Option<f64> {
        match self {
            Self::Int(_) => None,
            Self::F64Bits(bits) => Some(f64::from_bits(bits)),
        }
    }

    fn as_f64_bits_hex(self) -> Option<String> {
        match self {
            Self::Int(_) => None,
            Self::F64Bits(bits) => Some(format!("0x{bits:016x}")),
        }
    }
}

struct KernelSpec {
    name: &'static str,
    method_name: &'static str,
    return_kind: KernelReturnKind,
    needs_gc_context: bool,
    description: &'static str,
    input_summary: String,
    interp_args: Vec<Value>,
    jit_args: Vec<JitValue>,
}

fn kernel_specs(smoke: bool) -> Vec<KernelSpec> {
    let mut specs = int_kernel_specs(smoke);
    specs.extend(f64_kernel_specs(smoke));
    specs.extend(bitops_and_i64_array_kernel_specs(smoke));
    specs.extend(checked_ovf_and_clamp_round_kernel_specs(smoke));
    specs
}

fn int_kernel_specs(smoke: bool) -> Vec<KernelSpec> {
    if smoke {
        vec![
            KernelSpec {
                name: "fib_iter",
                method_name: "FibIter",
                return_kind: KernelReturnKind::Int,
                needs_gc_context: false,
                description: "Iterative 64-bit Fibonacci loop (integer arithmetic + branches)",
                input_summary: String::from("n=90, repeats=10"),
                interp_args: vec![Value::I32(90), Value::I32(10)],
                jit_args: vec![JitValue::I32(90), JitValue::I32(10)],
            },
            KernelSpec {
                name: "prime_count",
                method_name: "PrimeCount",
                return_kind: KernelReturnKind::Int,
                needs_gc_context: false,
                description: "Trial-division prime counter up to N (nested loops + rem)",
                input_summary: String::from("limit=200"),
                interp_args: vec![Value::I32(200)],
                jit_args: vec![JitValue::I32(200)],
            },
            KernelSpec {
                name: "gcd_batch",
                method_name: "GcdBatch",
                return_kind: KernelReturnKind::Int,
                needs_gc_context: false,
                description: "Repeated recursive Euclidean GCD calls (Win64 call ABI)",
                input_summary: String::from("count=40"),
                interp_args: vec![Value::I32(40)],
                jit_args: vec![JitValue::I32(40)],
            },
            KernelSpec {
                name: "sum_loop",
                method_name: "SumLoop",
                return_kind: KernelReturnKind::Int,
                needs_gc_context: false,
                description: "Tight i64 arithmetic accumulation loop",
                input_summary: String::from("n=500"),
                interp_args: vec![Value::I32(500)],
                jit_args: vec![JitValue::I32(500)],
            },
        ]
    } else {
        vec![
            KernelSpec {
                name: "fib_iter",
                method_name: "FibIter",
                return_kind: KernelReturnKind::Int,
                needs_gc_context: false,
                description: "Iterative 64-bit Fibonacci loop (integer arithmetic + branches)",
                input_summary: String::from("n=90, repeats=400"),
                interp_args: vec![Value::I32(90), Value::I32(400)],
                jit_args: vec![JitValue::I32(90), JitValue::I32(400)],
            },
            KernelSpec {
                name: "prime_count",
                method_name: "PrimeCount",
                return_kind: KernelReturnKind::Int,
                needs_gc_context: false,
                description: "Trial-division prime counter up to N (nested loops + rem)",
                input_summary: String::from("limit=4000"),
                interp_args: vec![Value::I32(4_000)],
                jit_args: vec![JitValue::I32(4_000)],
            },
            KernelSpec {
                name: "gcd_batch",
                method_name: "GcdBatch",
                return_kind: KernelReturnKind::Int,
                needs_gc_context: false,
                description: "Repeated recursive Euclidean GCD calls (Win64 call ABI)",
                input_summary: String::from("count=2000"),
                interp_args: vec![Value::I32(2_000)],
                jit_args: vec![JitValue::I32(2_000)],
            },
            KernelSpec {
                name: "sum_loop",
                method_name: "SumLoop",
                return_kind: KernelReturnKind::Int,
                needs_gc_context: false,
                description: "Tight i64 arithmetic accumulation loop",
                input_summary: String::from("n=50000"),
                interp_args: vec![Value::I32(50_000)],
                jit_args: vec![JitValue::I32(50_000)],
            },
        ]
    }
}

fn f64_kernel_specs(smoke: bool) -> Vec<KernelSpec> {
    let (horner_repeats, harmonic_n, newton_count, dot_len, dot_repeats, norm_count) = if smoke {
        (200, 200, 40, 64, 4, 100)
    } else {
        (20_000, 25_000, 4_000, 512, 40, 15_000)
    };
    vec![
        KernelSpec {
            name: "horner_poly_f64",
            method_name: "HornerPolyF64",
            return_kind: KernelReturnKind::F64,
            needs_gc_context: false,
            description: "IEEE-754 f64 Horner polynomial chain (mulsd/addsd/subsd SSE2)",
            input_summary: format!("x=1.05, repeats={horner_repeats}"),
            interp_args: vec![Value::F64(1.05_f64.to_bits()), Value::I32(horner_repeats)],
            jit_args: vec![JitValue::from_f64(1.05), JitValue::I32(horner_repeats)],
        },
        KernelSpec {
            name: "harmonic_sum_f64",
            method_name: "HarmonicSumF64",
            return_kind: KernelReturnKind::F64,
            needs_gc_context: false,
            description: "IEEE-754 f64 alternating harmonic series (divsd/addsd/cvtsi2sd SSE2)",
            input_summary: format!("n={harmonic_n}"),
            interp_args: vec![Value::I32(harmonic_n)],
            jit_args: vec![JitValue::I32(harmonic_n)],
        },
        KernelSpec {
            name: "newton_sqrt_f64",
            method_name: "NewtonSqrtF64",
            return_kind: KernelReturnKind::F64,
            needs_gc_context: false,
            description: "IEEE-754 f64 Newton-Raphson sqrt convergence loop (divsd/subsd/ucomisd SSE2)",
            input_summary: format!("count={newton_count}"),
            interp_args: vec![Value::I32(newton_count)],
            jit_args: vec![JitValue::I32(newton_count)],
        },
        KernelSpec {
            name: "array_dot_f64",
            method_name: "ArrayDotF64",
            return_kind: KernelReturnKind::F64,
            needs_gc_context: true,
            description: "Phase 16D double[] SSE2 array allocation, population & dot-product loop (newarr/stelem.r8/ldelem.r8)",
            input_summary: format!("len={dot_len}, rep={dot_repeats}"),
            interp_args: vec![Value::I32(dot_len), Value::I32(dot_repeats)],
            jit_args: vec![JitValue::I32(dot_len), JitValue::I32(dot_repeats)],
        },
        KernelSpec {
            name: "sqrt_inlined_norm_f64",
            method_name: "SqrtInlinedNormF64",
            return_kind: KernelReturnKind::F64,
            needs_gc_context: false,
            description: "Phase 16D Tier 2 inlined leaf norm + LICM + native SSE2 Math.Sqrt (SQRTSD) & Math.Abs",
            input_summary: format!("count={norm_count}"),
            interp_args: vec![
                Value::F64((-16.0_f64).to_bits()),
                Value::F64(1.5_f64.to_bits()),
                Value::I32(norm_count),
            ],
            jit_args: vec![
                JitValue::from_f64(-16.0),
                JitValue::from_f64(1.5),
                JitValue::I32(norm_count),
            ],
        },
    ]
}

fn bitops_and_i64_array_kernel_specs(smoke: bool) -> Vec<KernelSpec> {
    let (mix_len, mix_repeats, bitops_rounds, byte_len, byte_repeats) = if smoke {
        (64, 4, 400, 64, 4)
    } else {
        (512, 40, 25_000, 512, 40)
    };
    let seed: i64 = 0x1234_5678_9ABC_DEF0_u64.cast_signed();
    vec![
        KernelSpec {
            name: "array_mix_i64",
            method_name: "ArrayMixI64",
            return_kind: KernelReturnKind::Int,
            needs_gc_context: true,
            description: "Phase 23C long[] ArrayStorage::I64 + inductive BCE + BitOperations.RotateLeft/Right x64 rol/ror",
            input_summary: format!("len={mix_len}, rep={mix_repeats}"),
            interp_args: vec![Value::I32(mix_len), Value::I32(mix_repeats)],
            jit_args: vec![JitValue::I32(mix_len), JitValue::I32(mix_repeats)],
        },
        KernelSpec {
            name: "bitops_hash_u64",
            method_name: "BitopsHashU64",
            return_kind: KernelReturnKind::Int,
            needs_gc_context: false,
            description: "Phase 21C BitOperations (RotateLeft/Right, PopCount, LZCNT/TZCNT, Log2) + Tier 2 Dominator CSE",
            input_summary: format!("rounds={bitops_rounds}"),
            interp_args: vec![Value::I64(seed), Value::I32(bitops_rounds)],
            jit_args: vec![JitValue::I64(seed), JitValue::I32(bitops_rounds)],
        },
        KernelSpec {
            name: "byte_fnv1a_u8",
            method_name: "ByteFnv1aU8",
            return_kind: KernelReturnKind::Int,
            needs_gc_context: true,
            description: "Phase 28B byte[] ArrayStorage::U8 + native x64 movzx + inductive BCE + 64-bit FNV-1a pass",
            input_summary: format!("len={byte_len}, rep={byte_repeats}"),
            interp_args: vec![Value::I32(byte_len), Value::I32(byte_repeats)],
            jit_args: vec![JitValue::I32(byte_len), JitValue::I32(byte_repeats)],
        },
    ]
}

fn checked_ovf_and_clamp_round_kernel_specs(smoke: bool) -> Vec<KernelSpec> {
    let (ovf_count, clamp_count) = if smoke { (400, 200) } else { (50_000, 20_000) };
    vec![
        KernelSpec {
            name: "checked_sum_ovf_i32",
            method_name: "CheckedSumOvfI32",
            return_kind: KernelReturnKind::Int,
            needs_gc_context: false,
            description: "Phase 31A checked i32 overflow arithmetic loop (add.ovf/sub.ovf/mul.ovf x64 JO traps)",
            input_summary: format!("count={ovf_count}"),
            interp_args: vec![Value::I32(ovf_count)],
            jit_args: vec![JitValue::I32(ovf_count)],
        },
        KernelSpec {
            name: "clamp_round_f64",
            method_name: "ClampRoundF64",
            return_kind: KernelReturnKind::F64,
            needs_gc_context: false,
            description: "Phase 25C IEEE-754 f64 SSE2 Math.Clamp + Floor/Ceiling/Truncate loop",
            input_summary: format!("count={clamp_count}"),
            interp_args: vec![Value::I32(clamp_count)],
            jit_args: vec![JitValue::I32(clamp_count)],
        },
    ]
}

fn compile_kernels_assembly(temp_dir: &Path) -> Result<ManagedAssembly> {
    let csproj_path = temp_dir.join("ForgeBenchKernels.csproj");
    let source_path = temp_dir.join("Kernels.cs");
    fs::write(&csproj_path, KERNELS_CSPROJ).map_err(|err| {
        ForgeError::tooling(821, "failed to write benchmark .csproj").with_source(err)
    })?;
    fs::write(&source_path, KERNELS_CS).map_err(|err| {
        ForgeError::tooling(822, "failed to write benchmark C# source").with_source(err)
    })?;

    let out_dir = temp_dir.join("out");
    let output = Command::new("dotnet")
        .args(["build"])
        .arg(&csproj_path)
        .args([
            "-c",
            "Release",
            "--nologo",
            "-p:RestoreIgnoreFailedSources=true",
            "--output",
        ])
        .arg(&out_dir)
        .output()
        .map_err(|err| {
            ForgeError::tooling(823, "failed to invoke `dotnet build` for benchmark kernels")
                .with_source(err)
        })?;

    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ForgeError::tooling(
            824,
            format!(
                "`dotnet build` failed while compiling benchmark kernels:\nstdout:\n{stdout}\nstderr:\n{stderr}"
            ),
        ));
    }

    let dll_path = out_dir.join("ForgeBenchKernels.dll");
    ManagedAssembly::from_file(&dll_path)
}

/// Runs the full Tier 0 vs Tier 1 vs Tier 2 benchmark suite and returns a verified
/// [`BenchmarkReport`].
///
/// # Errors
///
/// Returns a [`ForgeError`] if `.NET 10` compilation fails, `--filter` matches zero kernels,
/// JIT compilation fails or reports unverified W^X/SEH state, or Tier 0, Tier 1, and Tier 2
/// outputs diverge on any kernel.
pub fn run_benchmarks(options: BenchOptions) -> Result<BenchmarkReport> {
    let all_specs = kernel_specs(options.smoke);
    let specs: Vec<KernelSpec> = if let Some(ref filter) = options.filter {
        let matched: Vec<KernelSpec> = all_specs
            .into_iter()
            .filter(|spec| spec.name.contains(filter.as_str()))
            .collect();
        if matched.is_empty() {
            let names: Vec<&str> = kernel_specs(options.smoke)
                .into_iter()
                .map(|s| s.name)
                .collect();
            return Err(ForgeError::tooling(
                816,
                format!(
                    "no benchmark kernels matched --filter `{filter}` (available: {})",
                    names.join(", ")
                ),
            ));
        }
        matched
    } else {
        all_specs
    };

    let temp = TempDirGuard::create("kernels")?;
    let assembly = compile_kernels_assembly(temp.path())?;
    let pe = PeImage::parse(assembly.bytes())?;
    let metadata = Metadata::from_pe(&pe)?;
    let types = TypeTable::from_metadata(&metadata)?;

    let exec_config = ExecutionConfig::new()
        .with_max_steps(BENCH_MAX_STEPS)
        .with_max_call_depth(BENCH_MAX_CALL_DEPTH);
    let mut interp = Interpreter::new(&pe, &metadata, exec_config, BufferedHostIo::new())?;

    let profile = current_build_profile();
    let mut results = Vec::with_capacity(specs.len());

    for spec in &specs {
        results.push(benchmark_single_kernel(
            &assembly,
            &pe,
            &metadata,
            &types,
            &mut interp,
            spec,
            &options,
            profile,
        )?);
    }

    Ok(BenchmarkReport {
        build_profile: profile.to_owned(),
        smoke_mode: options.smoke,
        filter: options.filter,
        warmup_iterations: options.warmup,
        measured_iterations: options.iterations,
        environment: probe_environment(),
        kernels: results,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn benchmark_single_kernel(
    assembly: &ManagedAssembly,
    pe: &PeImage<'_>,
    metadata: &Metadata<'_>,
    types: &TypeTable,
    interp: &mut Interpreter<'_, BufferedHostIo>,
    spec: &KernelSpec,
    options: &BenchOptions,
    profile: &str,
) -> Result<KernelBenchmarkResult> {
    let token = assembly.find_method_token(spec.method_name)?;

    // 1. Pre-timing correctness & JIT metadata verification across Tier 0, Tier 1, and Tier 2.
    let tier0_verify = extract_interp_output(
        interp
            .execute_method(token, spec.interp_args.clone())?
            .return_value,
        spec.return_kind,
        spec.name,
    )?;

    let mut jit_engine_t1 = JitEngine::new();
    let compile_t1_start = Instant::now();
    let (compiled_t1, report_t1) = jit_engine_t1.compile_assembly_method_with_level(
        pe,
        metadata,
        token,
        OptLevel::Tier1Baseline,
    )?;
    let jit_compile_us = duration_to_us(compile_t1_start.elapsed());

    let jit_compiled_methods = jit_engine_t1.stats().jit_compiled_methods;
    let unwind_entry_verified = report_t1.unwind_entry_verified;
    let wx_execute_read_only = compiled_t1.is_execute_read_only()?;
    verify_compiled_kernel(
        spec.name,
        jit_compiled_methods,
        unwind_entry_verified,
        wx_execute_read_only,
    )?;

    let mut jit_engine_t2 = JitEngine::new();
    let compile_t2_start = Instant::now();
    let (compiled_t2, report_t2) = jit_engine_t2.compile_assembly_method_with_level(
        pe,
        metadata,
        token,
        OptLevel::Tier2Optimizing,
    )?;
    let tier2_compile_us = duration_to_us(compile_t2_start.elapsed());

    let tier2_compiled_methods = jit_engine_t2.stats().jit_compiled_methods;
    let tier2_unwind_entry_verified = report_t2.unwind_entry_verified;
    let tier2_wx_execute_read_only = compiled_t2.is_execute_read_only()?;
    verify_compiled_kernel(
        spec.name,
        tier2_compiled_methods,
        tier2_unwind_entry_verified,
        tier2_wx_execute_read_only,
    )?;

    let tier1_verify = extract_jit_output(
        invoke_jit_once(&compiled_t1, spec, types, true, "Tier 1")?,
        spec.return_kind,
        spec.name,
        "Tier 1",
    )?;
    let tier2_verify = extract_jit_output(
        invoke_jit_once(&compiled_t2, spec, types, true, "Tier 2")?,
        spec.return_kind,
        spec.name,
        "Tier 2",
    )?;
    if tier0_verify != tier1_verify || tier0_verify != tier2_verify {
        return Err(ForgeError::runtime(
            834,
            format!(
                "Tier 0 vs Tier 1 vs Tier 2 bit-exact output mismatch on kernel `{}`: tier0={tier0_verify:?}, tier1={tier1_verify:?}, tier2={tier2_verify:?}",
                spec.name
            ),
        ));
    }

    // 2. Warmup iterations (untimed) on all three tiers.
    warmup_kernel(
        interp,
        &compiled_t1,
        &compiled_t2,
        token,
        types,
        spec,
        options.warmup,
        tier0_verify,
    )?;

    // 3. Timed Tier 0, Tier 1, and Tier 2 iterations.
    let tier0_samples = measure_tier0(
        interp,
        token,
        &spec.interp_args,
        options.iterations,
        tier0_verify,
        spec.return_kind,
        spec.name,
    )?;
    let tier1_samples = measure_jit(
        &compiled_t1,
        types,
        spec,
        options.iterations,
        tier1_verify,
        "Tier 1",
    )?;
    let tier2_samples = measure_jit(
        &compiled_t2,
        types,
        spec,
        options.iterations,
        tier2_verify,
        "Tier 2",
    )?;

    let tier0_median_us = round_3(percentile_median(&tier0_samples));
    let tier0_p95_us = round_3(percentile_p95(&tier0_samples));
    let tier1_median_us = round_3(percentile_median(&tier1_samples));
    let tier1_p95_us = round_3(percentile_p95(&tier1_samples));
    let tier2_median_us = round_3(percentile_median(&tier2_samples));
    let tier2_p95_us = round_3(percentile_p95(&tier2_samples));

    let speedup_median_x = if tier1_median_us > 0.0 {
        round_2(tier0_median_us / tier1_median_us)
    } else {
        0.0
    };
    let tier2_vs_tier0_speedup_x = if tier2_median_us > 0.0 {
        round_2(tier0_median_us / tier2_median_us)
    } else {
        0.0
    };
    let tier2_vs_tier1_speedup_x = if tier2_median_us > 0.0 {
        round_2(tier1_median_us / tier2_median_us)
    } else {
        0.0
    };

    Ok(KernelBenchmarkResult {
        name: spec.name.to_owned(),
        value_kind: spec.return_kind.as_str().to_owned(),
        description: spec.description.to_owned(),
        input_summary: spec.input_summary.clone(),
        build_profile: profile.to_owned(),
        warmup: options.warmup,
        iterations: options.iterations,
        tier0_output: tier0_verify.as_i64_bits(),
        tier1_output: tier1_verify.as_i64_bits(),
        tier2_output: tier2_verify.as_i64_bits(),
        tier0_f64: tier0_verify.as_f64(),
        tier1_f64: tier1_verify.as_f64(),
        tier2_f64: tier2_verify.as_f64(),
        tier0_f64_bits: tier0_verify.as_f64_bits_hex(),
        tier1_f64_bits: tier1_verify.as_f64_bits_hex(),
        tier2_f64_bits: tier2_verify.as_f64_bits_hex(),
        verified_equal: tier0_verify == tier1_verify && tier0_verify == tier2_verify,
        jit_compiled_methods,
        unwind_entry_verified,
        wx_execute_read_only,
        tier2_unwind_entry_verified,
        tier2_wx_execute_read_only,
        jit_compile_us: round_3(jit_compile_us),
        tier2_compile_us: round_3(tier2_compile_us),
        tier1_code_size_bytes: report_t1.code_size_bytes,
        tier2_code_size_bytes: report_t2.code_size_bytes,
        tier2_registers_allocated: report_t2.registers_allocated,
        tier2_opt_total: report_t2.opt_stats.total_optimizations(),
        tier2_functions_inlined: report_t2.opt_stats.functions_inlined,
        tier2_loop_invariants_hoisted: report_t2.opt_stats.loop_invariants_hoisted,
        tier2_bounds_checks_eliminated: report_t2.opt_stats.bounds_checks_eliminated,
        tier2_cse_eliminated: report_t2.opt_stats.cse_eliminated,
        tier0_median_us,
        tier0_p95_us,
        tier1_median_us,
        tier1_p95_us,
        tier2_median_us,
        tier2_p95_us,
        speedup_median_x,
        tier2_vs_tier0_speedup_x,
        tier2_vs_tier1_speedup_x,
    })
}

fn invoke_jit_once(
    compiled: &forge_jit::CompiledModule,
    spec: &KernelSpec,
    types: &TypeTable,
    force_gc_once: bool,
    tier_label: &str,
) -> Result<Option<JitValue>> {
    if !spec.needs_gc_context {
        return compiled.invoke(&spec.jit_args);
    }
    let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
    let mut statics = StaticStorage::default();
    let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &[], &[])
        .with_type_table(types)
        .with_force_collect_once(force_gc_once);
    let outcome = compiled.invoke_with_context(&spec.jit_args, &mut ctx)?;
    if ctx.fault() != JitFaultKind::None {
        return Err(ForgeError::runtime(
            839,
            format!(
                "{tier_label} raised managed fault {:?} on kernel `{}`",
                ctx.fault(),
                spec.name
            ),
        ));
    }
    if let Some(err) = ctx.take_error() {
        return Err(err);
    }
    Ok(outcome)
}

#[allow(clippy::too_many_arguments)]
fn warmup_kernel(
    interp: &mut Interpreter<'_, BufferedHostIo>,
    compiled_t1: &forge_jit::CompiledModule,
    compiled_t2: &forge_jit::CompiledModule,
    token: forge_metadata::MetadataToken,
    types: &TypeTable,
    spec: &KernelSpec,
    warmup: usize,
    expected: KernelOutput,
) -> Result<()> {
    for _ in 0..warmup {
        let w0 = extract_interp_output(
            interp
                .execute_method(token, spec.interp_args.clone())?
                .return_value,
            spec.return_kind,
            spec.name,
        )?;
        let w1 = extract_jit_output(
            invoke_jit_once(compiled_t1, spec, types, false, "Tier 1")?,
            spec.return_kind,
            spec.name,
            "Tier 1",
        )?;
        let w2 = extract_jit_output(
            invoke_jit_once(compiled_t2, spec, types, false, "Tier 2")?,
            spec.return_kind,
            spec.name,
            "Tier 2",
        )?;
        if black_box(w0) != expected || black_box(w1) != expected || black_box(w2) != expected {
            return Err(ForgeError::runtime(
                835,
                format!("warmup parity check failed for kernel `{}`", spec.name),
            ));
        }
    }
    Ok(())
}

fn verify_compiled_kernel(
    kernel_name: &str,
    jit_compiled_methods: usize,
    unwind_entry_verified: bool,
    wx_execute_read_only: bool,
) -> Result<()> {
    if jit_compiled_methods == 0 {
        return Err(ForgeError::runtime(
            831,
            format!("benchmark kernel `{kernel_name}` reported 0 JIT-compiled methods"),
        ));
    }
    if !unwind_entry_verified {
        return Err(ForgeError::runtime(
            832,
            format!(
                "benchmark kernel `{kernel_name}` failed Windows RtlLookupFunctionEntry SEH verification"
            ),
        ));
    }
    if !wx_execute_read_only {
        return Err(ForgeError::runtime(
            833,
            format!(
                "benchmark kernel `{kernel_name}` failed strict W^X PAGE_EXECUTE_READ verification"
            ),
        ));
    }
    Ok(())
}

fn measure_tier0(
    interp: &mut Interpreter<'_, BufferedHostIo>,
    token: forge_metadata::MetadataToken,
    args: &[Value],
    iterations: usize,
    expected: KernelOutput,
    return_kind: KernelReturnKind,
    kernel_name: &str,
) -> Result<Vec<f64>> {
    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        let outcome = interp.execute_method(token, args.to_vec())?;
        let elapsed_us = duration_to_us(start.elapsed());
        let val = extract_interp_output(outcome.return_value, return_kind, kernel_name)?;
        if black_box(val) != expected {
            return Err(ForgeError::runtime(
                836,
                format!("Tier 0 result drifted during timing for kernel `{kernel_name}`"),
            ));
        }
        samples.push(elapsed_us);
    }
    Ok(samples)
}

fn measure_jit(
    compiled: &forge_jit::CompiledModule,
    types: &TypeTable,
    spec: &KernelSpec,
    iterations: usize,
    expected: KernelOutput,
    tier_label: &str,
) -> Result<Vec<f64>> {
    let mut samples = Vec::with_capacity(iterations);
    let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
    let mut statics = StaticStorage::default();
    for _ in 0..iterations {
        let (elapsed_us, outcome) = if spec.needs_gc_context {
            let mut ctx =
                JitRuntimeContext::new(&mut heap, &mut statics, &[], &[]).with_type_table(types);
            let start = Instant::now();
            let outcome = compiled.invoke_with_context(&spec.jit_args, &mut ctx)?;
            let elapsed_us = duration_to_us(start.elapsed());
            if ctx.fault() != JitFaultKind::None {
                return Err(ForgeError::runtime(
                    839,
                    format!(
                        "{tier_label} raised managed fault {:?} during timing for kernel `{}`",
                        ctx.fault(),
                        spec.name
                    ),
                ));
            }
            if let Some(err) = ctx.take_error() {
                return Err(err);
            }
            (elapsed_us, outcome)
        } else {
            let start = Instant::now();
            let outcome = compiled.invoke(&spec.jit_args)?;
            let elapsed_us = duration_to_us(start.elapsed());
            (elapsed_us, outcome)
        };
        let val = extract_jit_output(outcome, spec.return_kind, spec.name, tier_label)?;
        if black_box(val) != expected {
            return Err(ForgeError::runtime(
                837,
                format!(
                    "{tier_label} result drifted during timing for kernel `{}`",
                    spec.name
                ),
            ));
        }
        samples.push(elapsed_us);
    }
    Ok(samples)
}

/// Renders a [`BenchmarkReport`] as an aligned Markdown/text summary table.
pub fn format_markdown_table(report: &BenchmarkReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "FORGE Tier 0 Interpreter vs Tier 1 Baseline vs Tier 2 Optimizing Windows x64 JIT Benchmark"
    );
    let _ = writeln!(
        out,
        "Build Profile: {} | Target: {} | Logical Cores: {} | Warmup: {} | Iterations: {}",
        report.build_profile,
        report.environment.target_triple,
        report.environment.cpu_logical_cores,
        report.warmup_iterations,
        report.measured_iterations
    );
    if let Some(filter) = &report.filter {
        let _ = writeln!(out, "Filter: {filter}");
    }
    if let Some(rustc) = &report.environment.rustc_version {
        let _ = writeln!(out, "Rust: {rustc}");
    }
    if let Some(dotnet) = &report.environment.dotnet_version {
        let _ = writeln!(out, ".NET SDK: {dotnet}");
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Kernel                | Type | Inputs                | Tier 0 Med (us) | Tier 1 Med (us) | Tier 2 Med (us) | Tier 2 P95 (us) |   T2/T0 | T2/T1 | Code B (T1->T2) | Regs | BCE | CSE | Parity | W^X | SEH |"
    );
    let _ = writeln!(
        out,
        "|-----------------------|------|-----------------------|----------------:|----------------:|----------------:|----------------:|--------:|------:|----------------:|-----:|----:|----:|:------:|:---:|:---:|"
    );
    for k in &report.kernels {
        let code_col = format!("{}->{}", k.tier1_code_size_bytes, k.tier2_code_size_bytes);
        let _ = writeln!(
            out,
            "| {:<21} | {:<4} | {:<21} | {:>15.3} | {:>15.3} | {:>15.3} | {:>15.3} | {:>6.1}x | {:>4.2}x | {:>15} | {:>4} | {:>3} | {:>3} | {:^6} | {:^3} | {:^3} |",
            k.name,
            k.value_kind,
            k.input_summary,
            k.tier0_median_us,
            k.tier1_median_us,
            k.tier2_median_us,
            k.tier2_p95_us,
            k.tier2_vs_tier0_speedup_x,
            k.tier2_vs_tier1_speedup_x,
            code_col,
            k.tier2_registers_allocated,
            k.tier2_bounds_checks_eliminated,
            k.tier2_cse_eliminated,
            if k.verified_equal { "EXACT" } else { "FAIL" },
            if k.wx_execute_read_only && k.tier2_wx_execute_read_only {
                "OK"
            } else {
                "NO"
            },
            if k.unwind_entry_verified && k.tier2_unwind_entry_verified {
                "OK"
            } else {
                "NO"
            }
        );
    }
    out
}

fn extract_interp_output(
    value: Option<Value>,
    kind: KernelReturnKind,
    kernel_name: &str,
) -> Result<KernelOutput> {
    match (kind, value) {
        (KernelReturnKind::Int, Some(Value::I32(v))) => Ok(KernelOutput::Int(i64::from(v))),
        (KernelReturnKind::Int, Some(Value::I64(v))) => Ok(KernelOutput::Int(v)),
        (KernelReturnKind::F64, Some(Value::F64(bits))) => {
            if !f64::from_bits(bits).is_finite() {
                return Err(ForgeError::runtime(
                    838,
                    format!("non-finite Tier 0 f64 output for `{kernel_name}`: bits=0x{bits:016x}"),
                ));
            }
            Ok(KernelOutput::F64Bits(bits))
        }
        (_, other) => Err(ForgeError::runtime(
            838,
            format!("unexpected Tier 0 return value for `{kernel_name}`: {other:?}"),
        )),
    }
}

fn extract_jit_output(
    value: Option<JitValue>,
    kind: KernelReturnKind,
    kernel_name: &str,
    tier_label: &str,
) -> Result<KernelOutput> {
    match (kind, value) {
        (KernelReturnKind::Int, Some(JitValue::I32(v))) => Ok(KernelOutput::Int(i64::from(v))),
        (KernelReturnKind::Int, Some(JitValue::I64(v))) => Ok(KernelOutput::Int(v)),
        (KernelReturnKind::F64, Some(JitValue::F64(bits))) => {
            if !f64::from_bits(bits).is_finite() {
                return Err(ForgeError::runtime(
                    839,
                    format!(
                        "non-finite {tier_label} f64 output for `{kernel_name}`: bits=0x{bits:016x}"
                    ),
                ));
            }
            Ok(KernelOutput::F64Bits(bits))
        }
        (_, other) => Err(ForgeError::runtime(
            839,
            format!("unexpected {tier_label} return value for `{kernel_name}`: {other:?}"),
        )),
    }
}

fn probe_environment() -> BenchmarkEnvironment {
    let target = PlatformTarget::current_compiled();
    let cpu_logical_cores =
        std::thread::available_parallelism().map_or(1, core::num::NonZeroUsize::get);
    BenchmarkEnvironment {
        target_triple: target.target_triple().to_owned(),
        os: target.os().as_str().to_owned(),
        arch: target.arch().as_str().to_owned(),
        cpu_logical_cores,
        rustc_version: probe_first_line("rustc", &["--version"]),
        dotnet_version: probe_first_line("dotnet", &["--version"]),
    }
}

fn probe_first_line(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(ToOwned::to_owned)
}

#[allow(clippy::cast_precision_loss)]
fn duration_to_us(duration: core::time::Duration) -> f64 {
    (duration.as_nanos() as f64) / 1_000.0
}

fn round_2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

fn round_3(val: f64) -> f64 {
    (val * 1_000.0).round() / 1_000.0
}

/// Computes the exact median of `samples` (`0.0` when empty).
pub fn percentile_median(samples: &[f64]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        f64::midpoint(sorted[mid - 1], sorted[mid])
    }
}

/// Computes the nearest-rank 95th percentile (`P95`) of `samples` (`0.0` when empty).
pub fn percentile_p95(samples: &[f64]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = (sorted.len() * 95).div_ceil(100);
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bench_cli_arguments_and_rejects_invalid_values() -> Result<()> {
        let def = parse_args::<[&str; 0], &str>([])?;
        assert_eq!(def, BenchOptions::default());

        let custom = parse_args([
            "--warmup",
            "5",
            "--iterations=10",
            "--filter",
            "f64",
            "--json",
        ])?;
        assert_eq!(custom.warmup, 5);
        assert_eq!(custom.iterations, 10);
        assert_eq!(custom.filter.as_deref(), Some("f64"));
        assert!(custom.json);
        assert!(!custom.smoke);

        let eq_filter = parse_args(["--filter=newton"])?;
        assert_eq!(eq_filter.filter.as_deref(), Some("newton"));

        let smoke = parse_args(["--smoke"])?;
        assert!(smoke.smoke);
        assert_eq!(smoke.warmup, SMOKE_WARMUP);
        assert_eq!(smoke.iterations, SMOKE_ITERATIONS);
        assert_eq!(smoke.filter, None);

        let help = parse_args(["--help"])?;
        assert!(help.help);

        assert!(parse_args(["--iterations", "0"]).is_err());
        assert!(parse_args(["--warmup", "abc"]).is_err());
        assert!(parse_args(["--filter"]).is_err());
        assert!(parse_args(["--filter="]).is_err());
        assert!(parse_args(["--unknown"]).is_err());
        Ok(())
    }

    #[test]
    fn computes_exact_median_and_p95_percentiles() {
        let odd = [50.0, 10.0, 30.0, 20.0, 40.0];
        assert!((percentile_median(&odd) - 30.0).abs() < f64::EPSILON);
        assert!((percentile_p95(&odd) - 50.0).abs() < f64::EPSILON);

        let even = [40.0, 10.0, 20.0, 30.0];
        assert!((percentile_median(&even) - 25.0).abs() < f64::EPSILON);

        let twenty: Vec<f64> = (1..=20).map(f64::from).collect();
        assert!((percentile_median(&twenty) - 10.5).abs() < f64::EPSILON);
        assert!((percentile_p95(&twenty) - 19.0).abs() < f64::EPSILON);
    }

    #[test]
    fn build_profile_tag_matches_debug_assertions() {
        let expected = if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        };
        assert_eq!(current_build_profile(), expected);
    }
}
