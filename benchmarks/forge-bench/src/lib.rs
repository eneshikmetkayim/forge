//! Reproducible **`ForgeCLR`** Tier 0 Interpreter vs Tier 1 Custom Windows x64 JIT benchmark
//! suite (`benchmarks/forge-bench`).
//!
//! Compiles real `net10.0` C# Release compute kernels via Microsoft's `.NET 10` SDK in an
//! RAII-cleaned temporary directory, proves exact numeric output parity and Windows x64 SEH /
//! W^X verification (`jit_compiled_methods > 0`, `unwind_entry_verified == true`,
//! `wx_execute_read_only == true`) BEFORE timing, and emits either an aligned Markdown/text
//! summary table or deterministic `--json` output explicitly tagged with `"build_profile"`
//! (`"release"` or `"debug"`).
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

use forge_clr::ManagedAssembly;
use forge_foundation::{ForgeError, PlatformTarget, Result};
use forge_interpreter::{BufferedHostIo, ExecutionConfig, Interpreter, Value};
use forge_jit::{JitCompileOutcome, JitExecutionEngine, JitValue};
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

const USAGE: &str =
    "usage: forge-bench [--warmup <n>] [--iterations <n>] [--smoke] [--json] [--help]";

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BenchOptions {
    /// Number of untimed warmup iterations executed before measurement for each kernel.
    pub warmup: usize,
    /// Number of timed measurement iterations per kernel.
    pub iterations: usize,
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
            smoke: false,
            json: false,
            help: false,
        }
    }
}

/// Renders CLI usage text for `forge-bench --help`.
pub fn render_help() -> String {
    String::from(
        "FORGE Reproducible Tier 0 vs Tier 1 x64 JIT Benchmark Suite (forge-bench)\n\
         \n\
         Usage:\n\
           forge-bench [--warmup <n>] [--iterations <n>] [--smoke] [--json] [--help]\n\
         \n\
         Options:\n\
           --warmup <n>      Untimed warmup iterations per kernel (default: 3; smoke: 1)\n\
           --iterations <n>  Timed iterations per kernel (default: 25; smoke: 3)\n\
           --smoke           Use compact inputs and low iteration counts for fast CI checks\n\
           --json            Emit deterministic machine-readable JSON output\n\
           -h, --help        Display this help message\n",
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
        smoke,
        json,
        help: false,
    })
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
pub struct KernelBenchmarkResult {
    /// Canonical kernel identifier (`fib_iter`, `prime_count`, `gcd_batch`, `sum_loop`).
    pub name: String,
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
    /// Exact numeric output returned by Tier 0 (`forge-interpreter`).
    pub tier0_output: i64,
    /// Exact numeric output returned by Tier 1 (`forge-jit`).
    pub tier1_output: i64,
    /// Whether Tier 0 and Tier 1 outputs matched identically on verification and every iteration.
    pub verified_equal: bool,
    /// Number of managed methods compiled to native x64 code for this kernel.
    pub jit_compiled_methods: usize,
    /// Whether `RtlLookupFunctionEntry` verified every compiled method's Windows x64 SEH entry.
    pub unwind_entry_verified: bool,
    /// Whether Windows `VirtualQuery` confirmed strict `PAGE_EXECUTE_READ` (zero RWX) pages.
    pub wx_execute_read_only: bool,
    /// One-time Tier 1 JIT compilation + W^X sealing duration in microseconds.
    pub jit_compile_us: f64,
    /// Median Tier 0 interpreter execution latency in microseconds.
    pub tier0_median_us: f64,
    /// 95th-percentile Tier 0 interpreter execution latency in microseconds.
    pub tier0_p95_us: f64,
    /// Median Tier 1 custom Windows x64 JIT execution latency in microseconds.
    pub tier1_median_us: f64,
    /// 95th-percentile Tier 1 custom Windows x64 JIT execution latency in microseconds.
    pub tier1_p95_us: f64,
    /// Median speedup ratio (`tier0_median_us / tier1_median_us`).
    pub speedup_median_x: f64,
}

/// Complete machine-readable benchmark report emitted by `forge-bench --json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkReport {
    /// Build profile tag (`"release"` or `"debug"` via `cfg!(debug_assertions)`).
    pub build_profile: String,
    /// Whether `--smoke` compact inputs were used.
    pub smoke_mode: bool,
    /// Configured warmup iterations per kernel.
    pub warmup_iterations: usize,
    /// Configured timed iterations per kernel.
    pub measured_iterations: usize,
    /// Captured host and toolchain metadata.
    pub environment: BenchmarkEnvironment,
    /// Per-kernel verified Tier 0 vs Tier 1 benchmark results.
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
    }
}
";

struct KernelSpec {
    name: &'static str,
    method_name: &'static str,
    description: &'static str,
    input_summary: String,
    interp_args: Vec<Value>,
    jit_args: Vec<JitValue>,
}

fn kernel_specs(smoke: bool) -> Vec<KernelSpec> {
    if smoke {
        vec![
            KernelSpec {
                name: "fib_iter",
                method_name: "FibIter",
                description: "Iterative 64-bit Fibonacci loop (integer arithmetic + branches)",
                input_summary: String::from("n=90, repeats=10"),
                interp_args: vec![Value::I32(90), Value::I32(10)],
                jit_args: vec![JitValue::I32(90), JitValue::I32(10)],
            },
            KernelSpec {
                name: "prime_count",
                method_name: "PrimeCount",
                description: "Trial-division prime counter up to N (nested loops + rem)",
                input_summary: String::from("limit=200"),
                interp_args: vec![Value::I32(200)],
                jit_args: vec![JitValue::I32(200)],
            },
            KernelSpec {
                name: "gcd_batch",
                method_name: "GcdBatch",
                description: "Repeated recursive Euclidean GCD calls (Win64 call ABI)",
                input_summary: String::from("count=40"),
                interp_args: vec![Value::I32(40)],
                jit_args: vec![JitValue::I32(40)],
            },
            KernelSpec {
                name: "sum_loop",
                method_name: "SumLoop",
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
                description: "Iterative 64-bit Fibonacci loop (integer arithmetic + branches)",
                input_summary: String::from("n=90, repeats=400"),
                interp_args: vec![Value::I32(90), Value::I32(400)],
                jit_args: vec![JitValue::I32(90), JitValue::I32(400)],
            },
            KernelSpec {
                name: "prime_count",
                method_name: "PrimeCount",
                description: "Trial-division prime counter up to N (nested loops + rem)",
                input_summary: String::from("limit=4000"),
                interp_args: vec![Value::I32(4_000)],
                jit_args: vec![JitValue::I32(4_000)],
            },
            KernelSpec {
                name: "gcd_batch",
                method_name: "GcdBatch",
                description: "Repeated recursive Euclidean GCD calls (Win64 call ABI)",
                input_summary: String::from("count=2000"),
                interp_args: vec![Value::I32(2_000)],
                jit_args: vec![JitValue::I32(2_000)],
            },
            KernelSpec {
                name: "sum_loop",
                method_name: "SumLoop",
                description: "Tight i64 arithmetic accumulation loop",
                input_summary: String::from("n=50000"),
                interp_args: vec![Value::I32(50_000)],
                jit_args: vec![JitValue::I32(50_000)],
            },
        ]
    }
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

/// Runs the full Tier 0 vs Tier 1 benchmark suite and returns a verified [`BenchmarkReport`].
///
/// # Errors
///
/// Returns a [`ForgeError`] if `.NET 10` compilation fails, JIT compilation fails or reports
/// unverified W^X/SEH state, or Tier 0 and Tier 1 outputs diverge on any kernel.
pub fn run_benchmarks(options: BenchOptions) -> Result<BenchmarkReport> {
    let temp = TempDirGuard::create("kernels")?;
    let assembly = compile_kernels_assembly(temp.path())?;
    let pe = PeImage::parse(assembly.bytes())?;
    let metadata = Metadata::from_pe(&pe)?;

    let exec_config = ExecutionConfig::new()
        .with_max_steps(BENCH_MAX_STEPS)
        .with_max_call_depth(BENCH_MAX_CALL_DEPTH);
    let mut interp = Interpreter::new(&pe, &metadata, exec_config, BufferedHostIo::new())?;

    let profile = current_build_profile();
    let specs = kernel_specs(options.smoke);
    let mut results = Vec::with_capacity(specs.len());

    for spec in &specs {
        results.push(benchmark_single_kernel(
            &assembly,
            &pe,
            &metadata,
            &mut interp,
            spec,
            options,
            profile,
        )?);
    }

    Ok(BenchmarkReport {
        build_profile: profile.to_owned(),
        smoke_mode: options.smoke,
        warmup_iterations: options.warmup,
        measured_iterations: options.iterations,
        environment: probe_environment(),
        kernels: results,
    })
}

fn benchmark_single_kernel(
    assembly: &ManagedAssembly,
    pe: &PeImage<'_>,
    metadata: &Metadata<'_>,
    interp: &mut Interpreter<'_, BufferedHostIo>,
    spec: &KernelSpec,
    options: BenchOptions,
    profile: &str,
) -> Result<KernelBenchmarkResult> {
    let token = assembly.find_method_token(spec.method_name)?;

    // 1. Pre-timing correctness & JIT metadata verification.
    let tier0_verify = extract_interp_i64(
        interp
            .execute_method(token, spec.interp_args.clone())?
            .return_value,
        spec.name,
    )?;

    let mut jit_engine = JitExecutionEngine::new();
    let compile_start = Instant::now();
    let compiled = match jit_engine.try_compile_method(pe, metadata, token)? {
        JitCompileOutcome::Compiled(module) => module,
        JitCompileOutcome::Fallback(elig) => {
            return Err(ForgeError::runtime(
                830,
                format!(
                    "benchmark kernel `{}` unexpectedly fell back to interpreter: {:?}",
                    spec.name,
                    elig.unsupported_reason()
                ),
            ));
        }
    };
    let jit_compile_us = duration_to_us(compile_start.elapsed());

    let jit_compiled_methods = jit_engine.stats().jit_compiled_methods;
    let unwind_entry_verified = compiled.unwind_entry_verified();
    let wx_execute_read_only = compiled.is_execute_read_only()?;
    verify_compiled_kernel(
        spec.name,
        jit_compiled_methods,
        unwind_entry_verified,
        wx_execute_read_only,
    )?;

    let tier1_verify = extract_jit_i64(compiled.invoke(&spec.jit_args)?, spec.name)?;
    if tier0_verify != tier1_verify {
        return Err(ForgeError::runtime(
            834,
            format!(
                "Tier 0 vs Tier 1 output mismatch on kernel `{}`: tier0={tier0_verify}, tier1={tier1_verify}",
                spec.name
            ),
        ));
    }

    // 2. Warmup iterations (untimed) on both tiers.
    warmup_kernel(
        interp,
        &compiled,
        token,
        spec,
        options.warmup,
        tier0_verify,
        tier1_verify,
    )?;

    // 3. Timed Tier 0 & Tier 1 iterations.
    let tier0_samples = measure_tier0(
        interp,
        token,
        &spec.interp_args,
        options.iterations,
        tier0_verify,
        spec.name,
    )?;
    let tier1_samples = measure_tier1(
        &compiled,
        &spec.jit_args,
        options.iterations,
        tier1_verify,
        spec.name,
    )?;

    let tier0_median_us = round_3(percentile_median(&tier0_samples));
    let tier0_p95_us = round_3(percentile_p95(&tier0_samples));
    let tier1_median_us = round_3(percentile_median(&tier1_samples));
    let tier1_p95_us = round_3(percentile_p95(&tier1_samples));
    let speedup_median_x = if tier1_median_us > 0.0 {
        round_2(tier0_median_us / tier1_median_us)
    } else {
        0.0
    };

    Ok(KernelBenchmarkResult {
        name: spec.name.to_owned(),
        description: spec.description.to_owned(),
        input_summary: spec.input_summary.clone(),
        build_profile: profile.to_owned(),
        warmup: options.warmup,
        iterations: options.iterations,
        tier0_output: tier0_verify,
        tier1_output: tier1_verify,
        verified_equal: tier0_verify == tier1_verify,
        jit_compiled_methods,
        unwind_entry_verified,
        wx_execute_read_only,
        jit_compile_us: round_3(jit_compile_us),
        tier0_median_us,
        tier0_p95_us,
        tier1_median_us,
        tier1_p95_us,
        speedup_median_x,
    })
}

fn warmup_kernel(
    interp: &mut Interpreter<'_, BufferedHostIo>,
    compiled: &forge_jit::CompiledModule,
    token: forge_metadata::MetadataToken,
    spec: &KernelSpec,
    warmup: usize,
    tier0_expected: i64,
    tier1_expected: i64,
) -> Result<()> {
    for _ in 0..warmup {
        let w0 = extract_interp_i64(
            interp
                .execute_method(token, spec.interp_args.clone())?
                .return_value,
            spec.name,
        )?;
        let w1 = extract_jit_i64(compiled.invoke(&spec.jit_args)?, spec.name)?;
        if black_box(w0) != tier0_expected || black_box(w1) != tier1_expected {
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
    expected: i64,
    kernel_name: &str,
) -> Result<Vec<f64>> {
    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        let outcome = interp.execute_method(token, args.to_vec())?;
        let elapsed_us = duration_to_us(start.elapsed());
        let val = extract_interp_i64(outcome.return_value, kernel_name)?;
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

fn measure_tier1(
    compiled: &forge_jit::CompiledModule,
    args: &[JitValue],
    iterations: usize,
    expected: i64,
    kernel_name: &str,
) -> Result<Vec<f64>> {
    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        let outcome = compiled.invoke(args)?;
        let elapsed_us = duration_to_us(start.elapsed());
        let val = extract_jit_i64(outcome, kernel_name)?;
        if black_box(val) != expected {
            return Err(ForgeError::runtime(
                837,
                format!("Tier 1 result drifted during timing for kernel `{kernel_name}`"),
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
        "FORGE Tier 0 Interpreter vs Tier 1 Custom Windows x64 JIT Benchmark"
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
    if let Some(rustc) = &report.environment.rustc_version {
        let _ = writeln!(out, "Rust: {rustc}");
    }
    if let Some(dotnet) = &report.environment.dotnet_version {
        let _ = writeln!(out, ".NET SDK: {dotnet}");
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Kernel      | Inputs            | Tier 0 Median (us) | Tier 0 P95 (us) | Tier 1 Median (us) | Tier 1 P95 (us) | Speedup (Median) | Parity | JIT Methods | SEH |"
    );
    let _ = writeln!(
        out,
        "|-------------|-------------------|-------------------:|----------------:|-------------------:|----------------:|-----------------:|:------:|------------:|:---:|"
    );
    for k in &report.kernels {
        let _ = writeln!(
            out,
            "| {:<11} | {:<17} | {:>18.3} | {:>15.3} | {:>18.3} | {:>15.3} | {:>15.2}x | {:^6} | {:>11} | {:^3} |",
            k.name,
            k.input_summary,
            k.tier0_median_us,
            k.tier0_p95_us,
            k.tier1_median_us,
            k.tier1_p95_us,
            k.speedup_median_x,
            if k.verified_equal { "EXACT" } else { "FAIL" },
            k.jit_compiled_methods,
            if k.unwind_entry_verified { "OK" } else { "NO" }
        );
    }
    out
}

fn extract_interp_i64(value: Option<Value>, kernel_name: &str) -> Result<i64> {
    match value {
        Some(Value::I32(v)) => Ok(i64::from(v)),
        Some(Value::I64(v)) => Ok(v),
        other => Err(ForgeError::runtime(
            838,
            format!("unexpected Tier 0 return value for `{kernel_name}`: {other:?}"),
        )),
    }
}

fn extract_jit_i64(value: Option<JitValue>, kernel_name: &str) -> Result<i64> {
    match value {
        Some(JitValue::I32(v)) => Ok(i64::from(v)),
        Some(JitValue::I64(v)) => Ok(v),
        other => Err(ForgeError::runtime(
            839,
            format!("unexpected Tier 1 return value for `{kernel_name}`: {other:?}"),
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

        let custom = parse_args(["--warmup", "5", "--iterations=10", "--json"])?;
        assert_eq!(custom.warmup, 5);
        assert_eq!(custom.iterations, 10);
        assert!(custom.json);
        assert!(!custom.smoke);

        let smoke = parse_args(["--smoke"])?;
        assert!(smoke.smoke);
        assert_eq!(smoke.warmup, SMOKE_WARMUP);
        assert_eq!(smoke.iterations, SMOKE_ITERATIONS);

        let help = parse_args(["--help"])?;
        assert!(help.help);

        assert!(parse_args(["--iterations", "0"]).is_err());
        assert!(parse_args(["--warmup", "abc"]).is_err());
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
