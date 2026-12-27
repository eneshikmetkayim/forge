//! Phase 13 / P13-03 End-to-End Managed `.NET 10` Workloads & `forge-cli` Boundary Suite.
//!
//! Validates the complete `ForgeCLR` runtime stack and `forge` CLI through realistic,
//! combined `.NET 10` applications compiled with real Roslyn (`dotnet build`) in both
//! `Debug` and `Release` configurations:
//!
//! 1. `e2e_01_combined_runtime_4way_debug_and_release`:
//!    Single coherent `.NET 10` program combining hot compute/array/object loops across
//!    Tier 0 Interpreter, Tier 1 Baseline x64 JIT, and Tier 2 Optimizing x64 JIT, active GC
//!    collection cycles with write barriers and shadow-stack root preservation across JIT
//!    frames, managed `try`/`catch`/`finally`/`rethrow` across BOTH JIT-compiled and
//!    interpreted frames, generics, interface dispatch (`callvirt`), delegates, boxing and
//!    unboxing, `List<T>`, `Dictionary<K,V>`, and `StringBuilder`. Verified 4-way:
//!    `.NET 10.0.405` == Tier 0 == Tier 1 JIT == Tier 2 Optimizing JIT.
//! 2. `e2e_02_concurrency_bcl_debug_and_release`:
//!    Single coherent `.NET 10` program combining real OS `Thread`s, `Monitor`/`lock`,
//!    `Interlocked` atomics + CAS, `Task.Run` / `Task.WhenAll` + background exception
//!    handling, `System.Text.Json.JsonSerializer` round-trips, Reflection (`typeof`,
//!    `GetType`, `GetMethod`, `MethodBase.Invoke`), `System.IO` (`Path`, `File`, `Directory`
//!    in an isolated temp directory cleaned up on exit), and loopback `HttpClient` against
//!    an ephemeral `127.0.0.1:0` server. Verified across `.NET 10.0.405`, Tier 0, Tier 1
//!    Tiered JIT, Tier 2 Tiered JIT, and `forge-run`.
//! 3. `e2e_03_forge_cli_boundaries_against_e2e_assembly`:
//!    Invokes the unified `forge` CLI binary (`doctor`, `compat`, `inspect`, `run`,
//!    `run --jit`, `run --tiered`) against the compiled `.NET 10` E2E assembly and verifies
//!    deterministic exit codes, JSON reports, and exact stdout parity with `.NET 10.0.405`.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_clr::{
    ExecutionConfig, ExecutionMode, ForgeClrRuntime, ManagedAssembly, OptLevel, TieredConfig,
};
use forge_differential::{BuildConfiguration, DifferentialRunner, resolve_workspace_binary};

static E2E_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = E2E_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "forge_p13_03_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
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

// ============================================================================
// Workload 1 — Combined Managed Runtime Application (4-way verified)
// ============================================================================

const E2E_01_COMBINED_RUNTIME_CS: &str = r##"using System;
using System.Collections.Generic;
using System.Text;

namespace ForgeE2E01CombinedRuntime
{
    public sealed class WorkNode
    {
        public int Value;
        public WorkNode Next;

        public WorkNode(int value, WorkNode next)
        {
            Value = value;
            Next = next;
        }
    }

    public interface IMetricRule
    {
        string RuleName { get; }
        int Apply(int input);
    }

    public sealed class ScaleRule : IMetricRule
    {
        private readonly int _factor;

        public ScaleRule(int factor)
        {
            _factor = factor;
        }

        public string RuleName => "scale";

        public int Apply(int input)
        {
            return (input * _factor) + 7;
        }
    }

    public sealed class XorMixRule : IMetricRule
    {
        private readonly int _mask;

        public XorMixRule(int mask)
        {
            _mask = mask;
        }

        public string RuleName => "xormix";

        public int Apply(int input)
        {
            return (input ^ _mask) + (input & 0x1F);
        }
    }

    public sealed class MetricEnvelope<TKey, TValue>
    {
        public TKey Key { get; }
        public TValue Payload { get; }
        public int Sequence { get; }

        public MetricEnvelope(TKey key, TValue payload, int sequence)
        {
            Key = key;
            Payload = payload;
            Sequence = sequence;
        }

        public string FormatHeader()
        {
            return Key.ToString() + "#" + Sequence.ToString();
        }
    }

    public delegate int ScoreTransform(int value);

    public sealed class OffsetAdjuster
    {
        private readonly int _bias;

        public OffsetAdjuster(int bias)
        {
            _bias = bias;
        }

        public int ApplyBias(int value)
        {
            return value + _bias;
        }
    }

    public static class Program
    {
        private static int _hotKernelCalls = 0;

        // Hot pure compute loop with algebraic/constant-folding opportunities for Tier 2 JIT.
        public static int HotComputeKernel(int seed, int iterations)
        {
            _hotKernelCalls = _hotKernelCalls + 1;
            int zero = 0;
            int one = 1;
            int acc = ((seed + zero) * one) + ((17 + 25) * 2);
            for (int i = 1; i <= iterations; i++)
            {
                int scaled = (i * 8) + ((seed & 0x3F) * 2);
                int cancel = (i - i) + (seed ^ seed);
                acc = ((acc * 3) + scaled + cancel) ^ (i << 1);
            }
            return acc;
        }

        // Hot array allocation, mutation, and summation loop under JIT + GC safepoints.
        public static int HotArrayReduce(int length, int seed)
        {
            int[] data = new int[length];
            for (int i = 0; i < data.Length; i++)
            {
                data[i] = ((i * 5) ^ (seed * 3)) + 11;
            }
            int sum = 0;
            for (int i = 0; i < data.Length; i++)
            {
                data[i] = data[i] + i;
                sum += data[i];
            }
            return sum + data.Length;
        }

        // Allocates cyclic garbage to exercise write barriers and GC reclamation.
        public static void CreateTransientCycle(int tag)
        {
            WorkNode a = new WorkNode(tag + 1, null);
            WorkNode b = new WorkNode(tag + 2, a);
            a.Next = b;
        }

        // Exercises JIT newobj, shadow-stack root preservation across calls, write barriers,
        // and GC survival under active collection pressure.
        public static int HotBuildAndWalkChain(int count, int seed)
        {
            WorkNode head = null;
            for (int i = 1; i <= count; i++)
            {
                // Call another JIT helper while `head` is live across the call frame!
                CreateTransientCycle(seed + i);
                WorkNode node = new WorkNode((i * seed) + 5, head);
                head = node;
            }

            // Explicit reference-field mutation exercising write barrier outside .ctor.
            WorkNode cap = new WorkNode(seed * 13, null);
            cap.Next = head;
            head = cap;

            int sum = 0;
            WorkNode cur = head;
            while (cur != null)
            {
                sum += cur.Value;
                cur = cur.Next;
            }
            return sum;
        }

        public static int HotCheckedDivide(int a, int b)
        {
            return a / b;
        }

        public static int HotCheckedArrayRead(int length, int index)
        {
            int[] arr = new int[length];
            for (int i = 0; i < arr.Length; i++)
            {
                arr[i] = (i + 1) * 9;
            }
            return arr[index];
        }

        private static int StaticTransform(int value)
        {
            return (value * 2) - 15;
        }

        private static int RunDelegateChain(int initial, ScoreTransform first, ScoreTransform second)
        {
            return second(first(initial));
        }

        private static void ThrowInnerValidationError(int code)
        {
            throw new InvalidOperationException("validation-code:" + code.ToString());
        }

        private static int RunInterpretedNestedException(int code, StringBuilder trace)
        {
            int score = 0;
            try
            {
                try
                {
                    ThrowInnerValidationError(code);
                }
                catch (InvalidOperationException)
                {
                    trace.Append("inner-catch;");
                    score += 5;
                    throw;
                }
                finally
                {
                    trace.Append("inner-finally;");
                    score += 1;
                }
            }
            catch (InvalidOperationException ex)
            {
                trace.Append("outer-catch=").Append(ex.Message).Append(';');
                score += 10;
            }
            finally
            {
                trace.Append("outer-finally");
                score += 2;
            }
            return score;
        }

        public static int Main()
        {
            // 1. Hot compute, array, and object-chain loops exercising Tier 0 -> Tier 1 / Tier 2 JIT + GC.
            int computeTotal = 0;
            int arrayTotal = 0;
            int chainTotal = 0;
            for (int round = 1; round <= 10; round++)
            {
                computeTotal ^= HotComputeKernel(round * 11 + 3, 24);
                arrayTotal += HotArrayReduce((round % 5) + 6, round + 4);
                chainTotal += HotBuildAndWalkChain(5, round + 2);
            }

            // 2. Warm up faulting JIT helpers, then trigger JIT-to-managed EH unwinding.
            int warmJitEh = 0;
            for (int i = 1; i <= 5; i++)
            {
                warmJitEh += HotCheckedDivide(120, i);
                warmJitEh += HotCheckedArrayRead(5, i - 1);
            }

            int ehScore = 0;
            try
            {
                int bad = HotCheckedDivide(100, 0);
                Console.WriteLine("unexpected_div=" + bad.ToString());
            }
            catch (DivideByZeroException)
            {
                ehScore += 10;
            }
            finally
            {
                ehScore += 1;
            }

            try
            {
                int bad = HotCheckedArrayRead(4, 19);
                Console.WriteLine("unexpected_idx=" + bad.ToString());
            }
            catch (IndexOutOfRangeException)
            {
                ehScore += 20;
            }
            finally
            {
                ehScore += 2;
            }

            // Confirm JIT helpers still run cleanly after unwinding.
            int postEhJit = HotCheckedDivide(96, 3) + HotCheckedArrayRead(4, 2);

            // 3. Interpreted nested try/catch/rethrow/finally across call frames.
            StringBuilder ehTrace = new StringBuilder();
            int interpEhScore = RunInterpretedNestedException(404, ehTrace);

            // 4. Interface dispatch (callvirt) + List<T>.
            List<IMetricRule> rules = new List<IMetricRule>();
            rules.Add(new ScaleRule(3));
            rules.Add(new XorMixRule(0x55));

            int pipelineVal = (computeTotal & 0x3FF) + 17;
            StringBuilder ruleNames = new StringBuilder();
            for (int i = 0; i < rules.Count; i++)
            {
                IMetricRule rule = rules[i];
                if (i > 0)
                {
                    ruleNames.Append(',');
                }
                ruleNames.Append(rule.RuleName);
                pipelineVal = rule.Apply(pipelineVal);
            }

            // 5. Delegates (static + instance).
            OffsetAdjuster adjuster = new OffsetAdjuster(29);
            ScoreTransform staticDel = StaticTransform;
            ScoreTransform instDel = adjuster.ApplyBias;
            int delegateVal = RunDelegateChain(pipelineVal, staticDel, instDel);

            // 6. Boxing & unboxing through object references.
            List<object> boxedItems = new List<object>();
            boxedItems.Add(delegateVal);
            boxedItems.Add(true);
            boxedItems.Add(postEhJit);
            int unboxedDelegate = (int)boxedItems[0];
            bool unboxedFlag = (bool)boxedItems[1];
            int unboxedPostEh = (int)boxedItems[2];

            // 7. Closed generics (MetricEnvelope<TKey, TValue>) + Dictionary<string, int>.
            Dictionary<string, int> metrics = new Dictionary<string, int>();
            metrics["compute"] = computeTotal;
            metrics["array"] = arrayTotal;
            metrics["chain"] = chainTotal;
            metrics["delegate"] = unboxedDelegate;
            metrics["eh_total"] = ehScore + interpEhScore;

            bool caughtMissingKey = false;
            try
            {
                int missing = metrics["does_not_exist"];
                Console.WriteLine("unexpected_key=" + missing.ToString());
            }
            catch (KeyNotFoundException)
            {
                caughtMissingKey = true;
            }

            MetricEnvelope<string, int> envelope =
                new MetricEnvelope<string, int>("combined", metrics["chain"] + metrics["array"], _hotKernelCalls);

            // 8. Assemble deterministic summary report with StringBuilder.
            StringBuilder report = new StringBuilder();
            report.Append("envelope=").Append(envelope.FormatHeader()).Append('|');
            report.Append("payload=").Append(envelope.Payload).Append('|');
            report.Append("compute=").Append(metrics["compute"]).Append('|');
            report.Append("array=").Append(metrics["array"]).Append('|');
            report.Append("chain=").Append(metrics["chain"]).Append('|');
            report.Append("warm_eh=").Append(warmJitEh).Append('|');
            report.Append("post_eh=").Append(unboxedPostEh).Append('|');
            report.Append("eh_score=").Append(metrics["eh_total"]).Append('|');
            report.Append("rules=").Append(ruleNames.ToString()).Append('|');
            report.Append("delegate=").Append(unboxedDelegate).Append('|');
            report.Append("boxed_ok=").Append(unboxedFlag && unboxedDelegate == delegateVal).Append('|');
            report.Append("missing_key_caught=").Append(caughtMissingKey).Append('|');
            report.Append("eh_trace=").Append(ehTrace.ToString());

            Console.WriteLine(report.ToString());

            bool ok = _hotKernelCalls == 10
                && ehScore == 33
                && interpEhScore == 18
                && unboxedFlag
                && unboxedDelegate == delegateVal
                && caughtMissingKey
                && metrics.ContainsKey("compute")
                && metrics.Count == 5;
            return ok ? 0 : 1;
        }
    }
}
"##;

#[test]
#[allow(clippy::too_many_lines)]
fn e2e_01_combined_runtime_4way_debug_and_release() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);
    // Tight GC threshold guarantees active collection cycles across both interpreted and JIT frames.
    let gc_config = ExecutionConfig::default().with_gc_collection_threshold(Some(16));

    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "ForgeE2E01CombinedRuntime",
            E2E_01_COMBINED_RUNTIME_CS,
            config,
        )?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // 1. Microsoft .NET 10.0.405 oracle
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert!(
            dotnet.stderr.is_empty(),
            "unexpected dotnet stderr ({config}): {}",
            dotnet.stderr
        );
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({config}): stdout={}",
            dotnet.stdout
        );

        // 2. ForgeCLR Tier 0 Reference Interpreter
        let mut tier0 = ForgeClrRuntime::with_config(gc_config)
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let t0_res = tier0.execute_entry_point(&assembly)?;
        assert!(!tier0.last_execution_used_jit());
        assert!(
            tier0.gc_stats().collections_run >= 1,
            "expected Tier 0 GC cycles ({config}), got {:?}",
            tier0.gc_stats()
        );
        assert!(tier0.gc_stats().total_reclaimed > 0);

        // 3. ForgeCLR Tier 1 Baseline Custom Windows x64 JIT (threshold = 2)
        let mut tier1 = ForgeClrRuntime::with_config(gc_config).with_execution_mode(
            ExecutionMode::TieredJit(TieredConfig::new(2).with_opt_level(OptLevel::Tier1Baseline)),
        );
        let t1_res = tier1.execute_entry_point(&assembly)?;

        // 4. ForgeCLR Tier 2 Optimizing Custom Windows x64 JIT (threshold = 2)
        let mut tier2 =
            ForgeClrRuntime::with_config(gc_config).with_execution_mode(ExecutionMode::TieredJit(
                TieredConfig::new(2).with_opt_level(OptLevel::Tier2Optimizing),
            ));
        let t2_res = tier2.execute_entry_point(&assembly)?;

        // Exact 4-way stdout & exit code parity!
        assert_eq!(t0_res.exit_code, dotnet.exit_code, "T0 exit ({config})");
        assert_eq!(t1_res.exit_code, dotnet.exit_code, "T1 exit ({config})");
        assert_eq!(t2_res.exit_code, dotnet.exit_code, "T2 exit ({config})");
        assert_eq!(t0_res.stdout, dotnet.stdout, "T0 stdout ({config})");
        assert_eq!(t1_res.stdout, dotnet.stdout, "T1 stdout ({config})");
        assert_eq!(t2_res.stdout, dotnet.stdout, "T2 stdout ({config})");

        // Verify expected report markers.
        assert!(t2_res.stdout.contains("envelope=combined#10|"));
        assert!(t2_res.stdout.contains("eh_score=51|"));
        assert!(t2_res.stdout.contains("rules=scale,xormix|"));
        assert!(t2_res.stdout.contains("boxed_ok=True|"));
        assert!(t2_res.stdout.contains("missing_key_caught=True|"));
        assert!(t2_res.stdout.contains(
            "eh_trace=inner-catch;inner-finally;outer-catch=validation-code:404;outer-finally"
        ));

        // Verify Tier 1 & Tier 2 JIT telemetry, write barriers, GC survival, SEH, and EH unwinds.
        for (label, rt) in [("Tier1", &tier1), ("Tier2", &tier2)] {
            let stats = rt.tiered_stats();
            assert!(
                stats.promoted_methods >= 5,
                "{label} ({config}) expected >=5 promoted methods, got {stats:?}"
            );
            assert!(
                stats.tier0_calls > 0 && stats.tier1_jit_calls > 0 && stats.jit_cache_hits > 0,
                "{label} ({config}) expected Tier 0 + JIT + cache hits, got {stats:?}"
            );
            assert!(
                stats.jit_allocations > 0,
                "{label} ({config}) expected JIT allocations > 0, got {stats:?}"
            );
            assert!(
                stats.write_barrier_hits > 0,
                "{label} ({config}) expected write barrier hits > 0, got {stats:?}"
            );
            assert!(
                stats.safepoint_gc_cycles >= 1,
                "{label} ({config}) expected active GC cycles in JIT frames, got {stats:?}"
            );
            assert!(
                stats.safepoint_reclaimed_objects > 0,
                "{label} ({config}) expected reclaimed cyclic garbage in JIT frames, got {stats:?}"
            );
            assert!(
                stats.jit_exceptions_unwound >= 2,
                "{label} ({config}) expected >=2 JIT-to-managed EH unwinds, got {stats:?}"
            );
            assert!(rt.last_execution_used_jit(), "{label} ({config})");
            assert!(rt.last_unwind_entry_verified(), "{label} ({config})");
        }

        // Verify Tier 2 optimizing compiler actually ran SSA optimization + register allocation
        // and produced smaller total machine code than Tier 1 baseline across promoted methods.
        let t1_reports = tier1.jit_cache().compiled_reports();
        let t2_reports = tier2.jit_cache().compiled_reports();
        assert_eq!(t1_reports.len(), t2_reports.len());
        assert!(
            t1_reports
                .iter()
                .all(|r| r.opt_level == OptLevel::Tier1Baseline && r.unwind_entry_verified)
        );
        assert!(
            t2_reports
                .iter()
                .all(|r| r.opt_level == OptLevel::Tier2Optimizing && r.unwind_entry_verified)
        );
        let t2_total_regs: usize = t2_reports.iter().map(|r| r.registers_allocated).sum();
        let t2_total_opts: usize = t2_reports
            .iter()
            .map(|r| r.opt_stats.total_optimizations())
            .sum();
        let t1_total_bytes: usize = t1_reports.iter().map(|r| r.code_size_bytes).sum();
        let t2_total_bytes: usize = t2_reports.iter().map(|r| r.code_size_bytes).sum();
        assert!(
            t2_total_regs > 0,
            "expected Tier 2 register allocations > 0 ({config})"
        );
        assert!(
            t2_total_opts > 0,
            "expected Tier 2 SSA optimizations > 0 ({config})"
        );
        assert!(
            t2_total_bytes < t1_total_bytes,
            "expected Tier 2 total code size ({t2_total_bytes}B) < Tier 1 ({t1_total_bytes}B) ({config})"
        );
    }

    Ok(())
}

// ============================================================================
// Workload 2 — Concurrency + BCL + I/O + Reflection + JSON + Loopback HTTP
// ============================================================================

struct E2ELoopbackServer {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl E2ELoopbackServer {
    fn start() -> Result<Self, Box<dyn Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown);

        let handle = thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if flag.load(Ordering::SeqCst) {
                    break;
                }
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, content_type, body) = if first_line.contains("GET /api/job ") {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"JobName":"forge-e2e-02","WorkerCount":4,"Iterations":100,"Multiplier":3}"#,
                    )
                } else if first_line.contains("GET /api/ack?") {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"Accepted":true,"Code":200,"Tag":"verified"}"#,
                    )
                } else {
                    ("404 Not Found", "text/plain", "Not Found")
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        Ok(Self {
            addr,
            shutdown,
            handle: Some(handle),
        })
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }
}

impl Drop for E2ELoopbackServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[allow(clippy::too_many_lines)]
fn build_e2e_02_concurrency_bcl_cs(
    base_url: &str,
    closed_port: u16,
    io_root_escaped: &str,
) -> String {
    format!(
        r#"using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace ForgeE2E02ConcurrencyBcl
{{
    public sealed class JobSpec
    {{
        public string JobName {{ get; set; }}
        public int WorkerCount {{ get; set; }}
        public int Iterations {{ get; set; }}
        public int Multiplier {{ get; set; }}
    }}

    public sealed class AckDto
    {{
        public bool Accepted {{ get; set; }}
        public int Code {{ get; set; }}
        public string Tag {{ get; set; }}
    }}

    public sealed class JobReport
    {{
        public string JobName {{ get; set; }}
        public int LockedCounter {{ get; set; }}
        public int CasTotal {{ get; set; }}
        public int TaskSum {{ get; set; }}
        public int FinalDigest {{ get; set; }}
        public bool Verified {{ get; set; }}
    }}

    public sealed class SharedCounters
    {{
        public int InstanceOps;
        public int CasScore;
    }}

    public sealed class DigestEngine
    {{
        public int Salt {{ get; set; }}

        public DigestEngine(int salt)
        {{
            Salt = salt;
        }}

        public int ComputeDigest(int lockedVal, int atomicVal, int taskSum)
        {{
            return (lockedVal * 3) + (atomicVal * 2) + taskSum + Salt;
        }}

        public static int CombineChecksum(int digest, int multiplier)
        {{
            return (digest * multiplier) ^ 0x1357;
        }}
    }}

    public static class Program
    {{
        private const string BaseUrl = "{base_url}";
        private const string ClosedUrl = "http://127.0.0.1:{closed_port}/closed";
        private const string IoRoot = "{io_root_escaped}";

        private static readonly object Gate = new object();
        private static int _lockedCounter = 0;
        private static long _atomicSum = 0L;
        private static int _voidTaskAccum = 0;

        // Hot pure compute helper called repeatedly from the async/main flow to also exercise
        // Tiered JIT + GC rooting alongside Thread.CurrentThread and async state machines.
        public static int HotFoldStep(int seed, int step)
        {{
            int[] scratch = new int[8];
            int sum = 0;
            for (int i = 0; i < scratch.Length; i++)
            {{
                scratch[i] = ((seed + i) * 3) ^ (step * 7);
                sum += scratch[i];
            }}
            return sum;
        }}

        private static int ComputeShard(int index, int multiplier)
        {{
            int acc = 0;
            for (int k = 1; k <= 10; k++)
            {{
                acc += (index + 1) * k * multiplier;
            }}
            return acc;
        }}

        public static async Task<int> Main()
        {{
            // 1. Loopback HttpClient + JsonSerializer deserialization.
            using HttpClient client = new HttpClient();
            string jobJson = await client.GetStringAsync(BaseUrl + "/api/job");
            JobSpec job = JsonSerializer.Deserialize<JobSpec>(jobJson);
            Console.WriteLine("job_name=" + job.JobName);
            Console.WriteLine("job_workers=" + job.WorkerCount + ",iters=" + job.Iterations + ",mult=" + job.Multiplier);

            using HttpResponseMessage missingResp = await client.GetAsync(BaseUrl + "/api/missing");
            Console.WriteLine("missing_status=" + (int)missingResp.StatusCode + ",ok=" + missingResp.IsSuccessStatusCode);

            bool caughtHttp = false;
            try
            {{
                await client.GetStringAsync(ClosedUrl);
            }}
            catch (HttpRequestException)
            {{
                caughtHttp = true;
            }}
            Console.WriteLine("caught_http=" + caughtHttp);

            // 2. Real OS Threads + Monitor/lock + Interlocked (Add/Increment/CompareExchange) + Join.
            int mainTid = Thread.CurrentThread.ManagedThreadId;
            SharedCounters counters = new SharedCounters();
            Thread[] workers = new Thread[job.WorkerCount];
            int[] observedTids = new int[job.WorkerCount];
            bool[] monitorChecks = new bool[job.WorkerCount];

            for (int w = 0; w < job.WorkerCount; w++)
            {{
                int slot = w;
                workers[w] = new Thread(() =>
                {{
                    observedTids[slot] = Thread.CurrentThread.ManagedThreadId;
                    bool enteredOk = true;
                    for (int i = 0; i < job.Iterations; i++)
                    {{
                        lock (Gate)
                        {{
                            if (!Monitor.IsEntered(Gate))
                            {{
                                enteredOk = false;
                            }}
                            _lockedCounter = _lockedCounter + 1;
                        }}
                        Interlocked.Add(ref _atomicSum, (long)job.Multiplier);
                        Interlocked.Increment(ref counters.InstanceOps);
                    }}
                    for (int c = 0; c < 25; c++)
                    {{
                        int snap;
                        do
                        {{
                            snap = counters.CasScore;
                        }}
                        while (Interlocked.CompareExchange(ref counters.CasScore, snap + 2, snap) != snap);
                    }}
                    monitorChecks[slot] = enteredOk;
                }});
            }}

            for (int w = 0; w < job.WorkerCount; w++)
            {{
                workers[w].Start();
            }}
            for (int w = 0; w < job.WorkerCount; w++)
            {{
                workers[w].Join();
            }}

            bool threadsValid = !Monitor.IsEntered(Gate);
            for (int i = 0; i < job.WorkerCount; i++)
            {{
                if (observedTids[i] <= 0 || observedTids[i] == mainTid || !monitorChecks[i])
                {{
                    threadsValid = false;
                }}
                for (int j = i + 1; j < job.WorkerCount; j++)
                {{
                    if (observedTids[i] == observedTids[j])
                    {{
                        threadsValid = false;
                    }}
                }}
            }}

            // 3. Parallel Task.Run + Task.WhenAll (Task<int>[] and Task[]) + async exception propagation.
            Task<int>[] shardTasks = new Task<int>[4];
            for (int i = 0; i < 4; i++)
            {{
                int idx = i;
                shardTasks[i] = Task.Run(() => ComputeShard(idx, job.Multiplier));
            }}
            int[] shardResults = await Task.WhenAll(shardTasks);
            int taskSum = 0;
            for (int i = 0; i < shardResults.Length; i++)
            {{
                taskSum += shardResults[i];
            }}

            Task[] voidTasks = new Task[3];
            for (int i = 0; i < 3; i++)
            {{
                int delta = (i + 1) * 5;
                voidTasks[i] = Task.Run(() =>
                {{
                    Interlocked.Add(ref _voidTaskAccum, delta);
                }});
            }}
            await Task.WhenAll(voidTasks);

            string bgError = "none";
            try
            {{
                Func<int> failWork = () =>
                {{
                    throw new InvalidOperationException("bg-task-fail");
                }};
                int unreachable = await Task.Run<int>(failWork);
                Console.WriteLine("unreachable=" + unreachable);
            }}
            catch (InvalidOperationException ex)
            {{
                bgError = ex.Message;
            }}

            // Exercise hot helper under JIT + GC after Thread.CurrentThread & async tasks ran.
            int hotFold = 0;
            for (int r = 1; r <= 8; r++)
            {{
                hotFold ^= HotFoldStep(r * 13, r);
            }}
            bool currentTidValid = Thread.CurrentThread.ManagedThreadId > 0;

            // 4. Reflection: typeof, GetType, GetProperties, GetMethod, MethodBase.Invoke (instance + static).
            DigestEngine engine = new DigestEngine(19);
            Type tStatic = typeof(DigestEngine);
            Type tDyn = engine.GetType();
            bool sameType = (tStatic == tDyn) && object.ReferenceEquals(tStatic, tDyn);
            PropertyInfo[] engineProps = tStatic.GetProperties();

            MethodInfo computeMi = tStatic.GetMethod("ComputeDigest");
            int rawDigest = (int)computeMi.Invoke(engine, new object[] {{ _lockedCounter, (int)_atomicSum, taskSum }});

            MethodInfo combineMi = tStatic.GetMethod("CombineChecksum");
            int finalDigest = (int)combineMi.Invoke(null, new object[] {{ rawDigest, job.Multiplier }});

            // 5. Loopback HTTP verification call + JsonSerializer ack decode.
            string ackJson = await client.GetStringAsync(BaseUrl + "/api/ack?digest=" + finalDigest.ToString());
            AckDto ack = JsonSerializer.Deserialize<AckDto>(ackJson);

            // 6. System.IO (Path, Directory, File) + JsonSerializer round-trip to disk + cleanup in finally.
            string workDir = Path.Combine(IoRoot, "run_workspace");
            string reportFile = Path.Combine(workDir, "report.json");
            string logFile = Path.Combine(workDir, "audit.log");
            bool existedBeforeCleanup = false;
            bool cleanedUp = false;
            JobReport roundTripped = null;
            string reportFileName = Path.GetFileName(reportFile);
            string reportExt = Path.GetExtension(reportFile);
            string auditText = "";

            try
            {{
                if (Directory.Exists(workDir))
                {{
                    Directory.Delete(workDir, true);
                }}
                Directory.CreateDirectory(workDir);

                JobReport outReport = new JobReport
                {{
                    JobName = job.JobName,
                    LockedCounter = _lockedCounter,
                    CasTotal = counters.CasScore,
                    TaskSum = taskSum,
                    FinalDigest = finalDigest,
                    Verified = ack.Accepted
                }};

                string serialized = JsonSerializer.Serialize(outReport);
                File.WriteAllText(reportFile, serialized);
                File.WriteAllText(logFile, "phase=13;");
                File.AppendAllText(logFile, "status=" + ack.Tag);

                existedBeforeCleanup = Directory.Exists(workDir) && File.Exists(reportFile) && File.Exists(logFile);
                string readJson = File.ReadAllText(reportFile);
                roundTripped = JsonSerializer.Deserialize<JobReport>(readJson);
                auditText = File.ReadAllText(logFile);
            }}
            finally
            {{
                if (File.Exists(reportFile))
                {{
                    File.Delete(reportFile);
                }}
                if (File.Exists(logFile))
                {{
                    File.Delete(logFile);
                }}
                if (Directory.Exists(workDir))
                {{
                    Directory.Delete(workDir, true);
                }}
                cleanedUp = !Directory.Exists(workDir) && !File.Exists(reportFile);
            }}

            bool caughtJsonErr = false;
            try
            {{
                JsonSerializer.Deserialize<JobReport>("{{broken");
            }}
            catch (JsonException)
            {{
                caughtJsonErr = true;
            }}

            Console.WriteLine("threads_valid=" + threadsValid + ",current_tid_valid=" + currentTidValid);
            Console.WriteLine("locked=" + _lockedCounter + ",atomic=" + _atomicSum + ",inst_ops=" + counters.InstanceOps + ",cas=" + counters.CasScore);
            Console.WriteLine("task_sum=" + taskSum + ",void_accum=" + _voidTaskAccum + ",bg_err=" + bgError);
            Console.WriteLine("hot_fold=" + hotFold);
            Console.WriteLine("refl_same=" + sameType + ",props=" + engineProps.Length + ",raw_digest=" + rawDigest + ",final_digest=" + finalDigest);
            Console.WriteLine("ack=" + ack.Accepted + ":" + ack.Code + ":" + ack.Tag);
            Console.WriteLine("io_file=" + reportFileName + ",ext=" + reportExt + ",audit=" + auditText);
            Console.WriteLine("io_existed=" + existedBeforeCleanup + ",cleaned=" + cleanedUp + ",json_err=" + caughtJsonErr);
            Console.WriteLine("rt_digest=" + roundTripped.FinalDigest + ",rt_verified=" + roundTripped.Verified);

            bool ok = threadsValid
                && currentTidValid
                && _lockedCounter == 400
                && _atomicSum == 1200L
                && counters.InstanceOps == 400
                && counters.CasScore == 200
                && taskSum == 1650
                && _voidTaskAccum == 30
                && bgError == "bg-task-fail"
                && sameType
                && engineProps.Length == 1
                && ack.Accepted
                && existedBeforeCleanup
                && cleanedUp
                && caughtJsonErr
                && caughtHttp
                && roundTripped != null
                && roundTripped.FinalDigest == finalDigest
                && roundTripped.LockedCounter == 400
                && auditText == "phase=13;status=verified";

            return ok ? 0 : 1;
        }}
    }}
}}
"#
    )
}

#[test]
#[allow(clippy::too_many_lines)]
fn e2e_02_concurrency_bcl_debug_and_release() -> Result<(), Box<dyn Error>> {
    let server = E2ELoopbackServer::start()?;
    let base_url = server.base_url();
    let closed_port = {
        let tmp = TcpListener::bind("127.0.0.1:0")?;
        tmp.local_addr()?.port()
    };
    let io_guard = TempDirGuard::create("e2e02_io")?;
    let io_root_escaped = io_guard.path().display().to_string().replace('\\', "\\\\");
    let program_cs = build_e2e_02_concurrency_bcl_cs(&base_url, closed_port, &io_root_escaped);

    let runner = DifferentialRunner::new();
    let gc_config = ExecutionConfig::default().with_gc_collection_threshold(Some(16));

    for config in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("ForgeE2E02ConcurrencyBcl", &program_cs, config)?;
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // 1. Microsoft .NET 10.0.405 oracle + Tier 0 + standalone `forge-run` CLI via harness
        let outcome = runner.compare_compiled(&compiled)?;
        assert!(
            outcome.matched,
            "E2E 02 differential mismatch ({config}):\n\
             dotnet_exit={}\nforge_exit={}\ncli_exit={:?}\n\
             dotnet_stdout={:?}\nforge_stdout={:?}\ncli_stdout={:?}\n\
             dotnet_stderr={:?}\ncli_stderr={:?}",
            outcome.dotnet_exit_code,
            outcome.forge_exit_code,
            outcome.forge_cli_exit_code,
            outcome.dotnet_stdout,
            outcome.forge_stdout,
            outcome.forge_cli_stdout,
            outcome.dotnet_stderr,
            outcome.forge_cli_stderr,
        );
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert_eq!(outcome.cli_matched, Some(true));

        // 2. ForgeCLR Tier 1 Tiered JIT with tight GC (stress-tests Thread/Async + JIT safepoint rooting)
        let mut tier1 = ForgeClrRuntime::with_config(gc_config).with_execution_mode(
            ExecutionMode::TieredJit(TieredConfig::new(2).with_opt_level(OptLevel::Tier1Baseline)),
        );
        let t1_res = tier1.execute_entry_point(&assembly)?;
        assert_eq!(t1_res.exit_code, outcome.dotnet_exit_code, "T1 ({config})");
        assert_eq!(t1_res.stdout, outcome.dotnet_stdout, "T1 ({config})");
        assert!(
            tier1.tiered_stats().promoted_methods >= 1,
            "expected HotFoldStep promoted on Tier 1 ({config}): {:?}",
            tier1.tiered_stats()
        );

        // 3. ForgeCLR Tier 2 Optimizing Tiered JIT with tight GC
        let mut tier2 =
            ForgeClrRuntime::with_config(gc_config).with_execution_mode(ExecutionMode::TieredJit(
                TieredConfig::new(2).with_opt_level(OptLevel::Tier2Optimizing),
            ));
        let t2_res = tier2.execute_entry_point(&assembly)?;
        assert_eq!(t2_res.exit_code, outcome.dotnet_exit_code, "T2 ({config})");
        assert_eq!(t2_res.stdout, outcome.dotnet_stdout, "T2 ({config})");
        assert!(
            tier2.tiered_stats().promoted_methods >= 1,
            "expected HotFoldStep promoted on Tier 2 ({config}): {:?}",
            tier2.tiered_stats()
        );
        assert!(
            tier2
                .jit_cache()
                .compiled_reports()
                .iter()
                .all(|r| r.opt_level == OptLevel::Tier2Optimizing && r.unwind_entry_verified)
        );

        // Verify all key subsystem outputs and clean temp directory teardown.
        assert!(outcome.forge_stdout.contains("job_name=forge-e2e-02"));
        assert!(outcome.forge_stdout.contains("missing_status=404,ok=False"));
        assert!(outcome.forge_stdout.contains("caught_http=True"));
        assert!(
            outcome
                .forge_stdout
                .contains("threads_valid=True,current_tid_valid=True")
        );
        assert!(
            outcome
                .forge_stdout
                .contains("locked=400,atomic=1200,inst_ops=400,cas=200")
        );
        assert!(
            outcome
                .forge_stdout
                .contains("task_sum=1650,void_accum=30,bg_err=bg-task-fail")
        );
        assert!(outcome.forge_stdout.contains("refl_same=True,props=1"));
        assert!(outcome.forge_stdout.contains("ack=True:200:verified"));
        assert!(
            outcome
                .forge_stdout
                .contains("io_file=report.json,ext=.json,audit=phase=13;status=verified")
        );
        assert!(
            outcome
                .forge_stdout
                .contains("io_existed=True,cleaned=True,json_err=True")
        );
        assert!(
            !io_guard.path().join("run_workspace").exists(),
            "expected managed System.IO finally block to delete temp workspace ({config})"
        );
    }

    Ok(())
}

// ============================================================================
// Workload 3 (CLI Boundary) — `forge` CLI End-to-End Against Compiled E2E DLL
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn e2e_03_forge_cli_boundaries_against_e2e_assembly() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new().with_cli_verification(false);
    let compiled = runner.compile_csharp_source(
        "ForgeE2E01CombinedRuntime",
        E2E_01_COMBINED_RUNTIME_CS,
        BuildConfiguration::Release,
    )?;
    let dll_str = compiled.dll_path().to_string_lossy().into_owned();
    let dotnet = runner.run_dotnet(compiled.dll_path())?;
    assert_eq!(dotnet.exit_code, 0);
    assert_eq!(dotnet.stderr, "");

    let forge_exe = resolve_workspace_binary("forge")?;

    // 1. `forge doctor` & `forge doctor --json`
    let doctor_json = Command::new(&forge_exe)
        .args(["doctor", "--json"])
        .output()?;
    assert!(
        doctor_json.status.success(),
        "forge doctor --json failed: {}",
        String::from_utf8_lossy(&doctor_json.stderr)
    );
    let doctor_val: serde_json::Value = serde_json::from_slice(&doctor_json.stdout)?;
    assert_eq!(doctor_val["healthy"], true);
    assert_eq!(doctor_val["dotnet"]["dotnet_10_lts_available"], true);

    let doctor_text = Command::new(&forge_exe).arg("doctor").output()?;
    assert!(doctor_text.status.success());
    assert!(String::from_utf8_lossy(&doctor_text.stdout).contains("FORGE Environment Doctor"));

    // 2. `forge compat` & `forge compat --json`
    let compat_json = Command::new(&forge_exe)
        .args(["compat", "--json"])
        .output()?;
    assert!(
        compat_json.status.success(),
        "forge compat --json failed: {}",
        String::from_utf8_lossy(&compat_json.stderr)
    );
    let compat_val: serde_json::Value = serde_json::from_slice(&compat_json.stdout)?;
    assert_eq!(compat_val["reference_runtime"], ".NET 10 LTS");
    assert_eq!(compat_val["tiers"].as_array().map(Vec::len), Some(4));

    let compat_text = Command::new(&forge_exe).arg("compat").output()?;
    assert!(compat_text.status.success());
    assert!(String::from_utf8_lossy(&compat_text.stdout).contains("FORGE Compatibility Profile"));

    // 3. `forge inspect <dll> --disasm --json` & `forge inspect <dll>`
    let inspect_json = Command::new(&forge_exe)
        .args(["inspect", &dll_str, "--disasm", "--json"])
        .output()?;
    assert!(
        inspect_json.status.success(),
        "forge inspect --disasm --json failed: {}",
        String::from_utf8_lossy(&inspect_json.stderr)
    );
    let inspect_val: serde_json::Value = serde_json::from_slice(&inspect_json.stdout)?;
    assert_eq!(inspect_val["assembly"]["name"], "ForgeE2E01CombinedRuntime");
    let type_names: Vec<&str> = inspect_val["type_defs"].as_array().map_or_default(|arr| {
        arr.iter()
            .filter_map(|t| t["name"].as_str())
            .collect::<Vec<_>>()
    });
    for expected_type in [
        "WorkNode",
        "IMetricRule",
        "ScaleRule",
        "XorMixRule",
        "Program",
    ] {
        assert!(
            type_names.contains(&expected_type),
            "expected TypeDef `{expected_type}` in inspect output: {type_names:?}"
        );
    }
    let has_main_disasm = inspect_val["method_defs"]
        .as_array()
        .is_some_and(|methods| {
            methods.iter().any(|m| {
                m["name"] == "Main"
                    && m["disasm"]["instructions"]
                        .as_array()
                        .is_some_and(|insns| insns.len() > 20)
            })
        });
    assert!(has_main_disasm, "expected disassembled Main method body");

    let inspect_text = Command::new(&forge_exe)
        .args(["inspect", &dll_str])
        .output()?;
    assert!(inspect_text.status.success());
    assert!(
        String::from_utf8_lossy(&inspect_text.stdout).contains("=== FORGE Assembly Inspection ===")
    );

    // 4. `forge run <dll>` (text & JSON — Tier 0 interpreter)
    let run_text = Command::new(&forge_exe).args(["run", &dll_str]).output()?;
    assert!(
        run_text.status.success(),
        "forge run failed: {}",
        String::from_utf8_lossy(&run_text.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run_text.stdout), dotnet.stdout);
    assert_eq!(String::from_utf8_lossy(&run_text.stderr), "");

    let run_json = Command::new(&forge_exe)
        .args(["run", &dll_str, "--json"])
        .output()?;
    assert!(run_json.status.success());
    let run_val: serde_json::Value = serde_json::from_slice(&run_json.stdout)?;
    assert_eq!(run_val["execution_mode"], "interpreter");
    assert_eq!(run_val["exit_code"], 0);
    assert_eq!(run_val["stdout"], dotnet.stdout);
    assert!(run_val["instructions_executed"].as_u64().unwrap_or(0) > 0);
    assert!(
        run_val["gc_stats"]["total_allocations"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    // 5. `forge run <dll> --jit` (text & JSON — eager JIT with clean fallback for Main)
    let jit_text = Command::new(&forge_exe)
        .args(["run", &dll_str, "--jit"])
        .output()?;
    assert!(
        jit_text.status.success(),
        "forge run --jit failed: {}",
        String::from_utf8_lossy(&jit_text.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&jit_text.stdout), dotnet.stdout);
    assert_eq!(String::from_utf8_lossy(&jit_text.stderr), "");

    let jit_json = Command::new(&forge_exe)
        .args(["run", &dll_str, "--jit", "--json"])
        .output()?;
    assert!(jit_json.status.success());
    let jit_val: serde_json::Value = serde_json::from_slice(&jit_json.stdout)?;
    assert_eq!(jit_val["execution_mode"], "jit");
    assert_eq!(jit_val["exit_code"], 0);
    assert_eq!(jit_val["stdout"], dotnet.stdout);

    // 6. `forge run <dll> --tiered --hot-threshold 2` (text & JSON — hot promotion + cache hits)
    let tiered_text = Command::new(&forge_exe)
        .args(["run", &dll_str, "--tiered", "--hot-threshold", "2"])
        .output()?;
    assert!(
        tiered_text.status.success(),
        "forge run --tiered failed: {}",
        String::from_utf8_lossy(&tiered_text.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&tiered_text.stdout), dotnet.stdout);
    assert_eq!(String::from_utf8_lossy(&tiered_text.stderr), "");

    let tiered_json = Command::new(&forge_exe)
        .args([
            "run",
            &dll_str,
            "--tiered",
            "--hot-threshold",
            "2",
            "--json",
        ])
        .output()?;
    assert!(tiered_json.status.success());
    let tiered_val: serde_json::Value = serde_json::from_slice(&tiered_json.stdout)?;
    assert_eq!(tiered_val["execution_mode"], "tiered");
    assert_eq!(tiered_val["hot_call_threshold"], 2);
    assert_eq!(tiered_val["exit_code"], 0);
    assert_eq!(tiered_val["stdout"], dotnet.stdout);
    assert!(
        tiered_val["tiered_stats"]["promoted_methods"]
            .as_u64()
            .unwrap_or(0)
            >= 5,
        "expected >=5 promoted methods in `forge run --tiered`: {tiered_val}"
    );
    assert!(
        tiered_val["tiered_stats"]["tier1_jit_calls"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    assert!(
        tiered_val["tiered_stats"]["jit_cache_hits"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    Ok(())
}
