//! Phase 13 / P13-04 repeatable concurrency, GC, JIT, EH, W^X, and SEH reliability stress
//! suite (`#![forbid(unsafe_code)]`).
//!
//! Fast by default inside `cargo test --workspace` (`FORGE_STRESS_SCALE=1`), and linearly
//! scalable for deep Release soak verification via `FORGE_STRESS_SCALE=<N>` (e.g. `5` or `10`):
//!
//! 1. `stress_01_multithreaded_monitor_interlocked_task_run_and_gc_waves`:
//!    Concurrent `System.Threading.Thread`s + `Task.Run` + `Task.WhenAll` racing on
//!    `Monitor`/`lock`, `Interlocked.Increment`/`Add`/`CompareExchange`, and heavy heap
//!    allocations with aggressive GC waves (`threshold = 12`), asserting zero lost updates,
//!    zero deadlocks, zero memory corruption, and exact deterministic sums across repeated rounds.
//! 2. `stress_02_task_run_and_thread_fault_inside_lock_runs_finally_without_deadlock`:
//!    Regression stress test proving that uncaught exceptions thrown inside `lock (gate)` on
//!    concurrent `Task.Run` and `Thread` workers ALWAYS execute `finally { Monitor.Exit(gate); }`
//!    before faulting/propagating, leaving zero abandoned monitors and zero deadlocks.
//! 3. `stress_03_jit_tier1_tier2_nested_shadow_stack_write_barriers_and_eh_unwind`:
//!    Repeated Tier 1 & Tier 2 JIT compilation + execution with deep nested JIT-to-JIT calls,
//!    sparse null/non-null object slots on the shadow root stack under tight GC (`threshold = 8`),
//!    heavy generational write-barrier mutations, and managed EH unwinding across JIT frames.
//! 4. `stress_04_wx_and_windows_seh_table_lifecycle_zero_leaks`:
//!    Repeatedly compiles, verifies `PAGE_EXECUTE_READ` (zero RWX), verifies live
//!    `RtlLookupFunctionEntry` registration, executes natively, drops `CompiledModule`, and
//!    verifies `RtlLookupFunctionEntry` returns `false` after drop (zero SEH table leaks).

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_cil::CilDecoder;
use forge_clr::{
    ExecutionConfig, ExecutionMode, ForgeClrRuntime, ManagedAssembly, OptLevel, TieredConfig,
};
use forge_ir::{IrModule, IrType, lower_cil_instructions};
use forge_jit::{JitExecutionEngine, JitValue};
use forge_windows::verify_unwind_entry_registered;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn stress_scale() -> usize {
    std::env::var("FORGE_STRESS_SCALE")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map_or(1, |n| n.clamp(1, 50))
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "forge_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn build_csharp_assembly(
    temp_dir: &Path,
    project_name: &str,
    program_cs: &str,
    configuration: &str,
) -> Result<ManagedAssembly, Box<dyn Error>> {
    let csproj = format!(
        r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>{project_name}</AssemblyName>
  </PropertyGroup>
</Project>
"#
    );
    let csproj_path = temp_dir.join(format!("{project_name}.csproj"));
    let program_path = temp_dir.join("Program.cs");
    fs::write(&csproj_path, csproj)?;
    fs::write(&program_path, program_cs)?;

    let out_dir = temp_dir.join("out");
    let output = Command::new("dotnet")
        .args(["build", "--configuration", configuration, "--output"])
        .arg(&out_dir)
        .arg(&csproj_path)
        .output()?;

    assert!(
        output.status.success(),
        "dotnet build ({configuration}) failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    Ok(ManagedAssembly::from_file(
        out_dir.join(format!("{project_name}.dll")),
    )?)
}

const CONCURRENCY_STRESS_CS: &str = r#"using System;
using System.Threading;
using System.Threading.Tasks;

namespace Phase13ConcurrencyStress
{
    public sealed class WorkItem
    {
        public int Value;
        public WorkItem Next;
        public WorkItem(int v, WorkItem next)
        {
            Value = v;
            Next = next;
        }
    }

    public static class Program
    {
        private static readonly object GateA = new object();
        private static readonly object GateB = new object();
        private static int _lockedSum = 0;
        private static int _gateBSum = 0;
        private static int _interlockedInc = 0;
        private static int _casSum = 0;

        private static int AllocateShortLivedGraph(int seed)
        {
            WorkItem head = null;
            for (int i = 1; i <= 4; i++)
            {
                head = new WorkItem(seed + i, head);
            }
            int acc = 0;
            WorkItem cur = head;
            while (cur != null)
            {
                acc += cur.Value;
                cur = cur.Next;
            }
            return acc;
        }

        public static async Task<int> Main()
        {
            int waveTotal = 0;
            // Execute 3 waves so GC runs aggressively between waves (active_worker_threads == 0)
            // while concurrent Thread + Task.Run workers contend within each wave!
            for (int wave = 0; wave < 3; wave++)
            {
                // Allocate garbage on Main to force frequent GC cycles between waves.
                for (int g = 0; g < 16; g++)
                {
                    waveTotal += AllocateShortLivedGraph(wave + g);
                }

                Thread[] threads = new Thread[4];
                for (int t = 0; t < 4; t++)
                {
                    int tid = t;
                    threads[t] = new Thread(() =>
                    {
                        for (int i = 0; i < 40; i++)
                        {
                            lock (GateA)
                            {
                                if (!Monitor.IsEntered(GateA))
                                {
                                    throw new InvalidOperationException("GateA not entered");
                                }
                                int next = _lockedSum + 1;
                                _lockedSum = next;
                            }

                            Interlocked.Increment(ref _interlockedInc);

                            int snap;
                            do
                            {
                                snap = _casSum;
                            }
                            while (Interlocked.CompareExchange(ref _casSum, snap + 2, snap) != snap);

                            if ((i & 7) == 0)
                            {
                                int localSum = AllocateShortLivedGraph(tid);
                                lock (GateB)
                                {
                                    if (!Monitor.IsEntered(GateB))
                                    {
                                        throw new InvalidOperationException("GateB not entered");
                                    }
                                    _gateBSum += localSum;
                                }
                            }
                        }
                    });
                }

                Task<int>[] tasks = new Task<int>[4];
                for (int k = 0; k < 4; k++)
                {
                    int captured = k;
                    tasks[k] = Task.Run(() =>
                    {
                        int local = 0;
                        for (int i = 0; i < 25; i++)
                        {
                            lock (GateA)
                            {
                                _lockedSum += 1;
                            }
                            Interlocked.Increment(ref _interlockedInc);
                            local += AllocateShortLivedGraph(captured);
                        }
                        return local;
                    });
                }

                for (int t = 0; t < 4; t++)
                {
                    threads[t].Start();
                }

                int[] taskResults = await Task.WhenAll(tasks);
                for (int t = 0; t < 4; t++)
                {
                    threads[t].Join();
                }

                for (int k = 0; k < taskResults.Length; k++)
                {
                    waveTotal += taskResults[k];
                }
            }

            // Expected deterministic sums across 3 waves:
            // - Threads: 3 waves * 4 threads * 40 iters = 480 lock increments + 480 Interlocked + 960 CAS
            // - GateB: 3 waves * 5 hits (i=0,8,16,24,32) * sum_{tid=0..3}(4*tid+10 = 64) = 960
            // - Tasks: 3 waves * 4 tasks * 25 iters = 300 lock increments + 300 Interlocked
            // Total _lockedSum = 780, _gateBSum = 960, _interlockedInc = 780, _casSum = 960
            // AllocateShortLivedGraph(x) = 4*x + 10:
            //   Main garbage per wave w: sum_{g=0..15} (4*(w+g)+10) = 64*w + 640
            //   Sum over w=0..2: 64*3 + 3*640 = 2112
            //   Tasks per wave: sum_{k=0..3} 25*(4*k+10) = 25*(10+14+18+22) = 1600 -> 3 waves = 4800
            //   Total waveTotal = 2112 + 4800 = 6912
            bool ok = (_lockedSum == 780)
                && (_gateBSum == 960)
                && (_interlockedInc == 780)
                && (_casSum == 960)
                && (waveTotal == 6912)
                && !Monitor.IsEntered(GateA)
                && !Monitor.IsEntered(GateB);

            Console.WriteLine(
                "locked=" + _lockedSum.ToString()
                + ",gateB=" + _gateBSum.ToString()
                + ",inc=" + _interlockedInc.ToString()
                + ",cas=" + _casSum.ToString()
                + ",wave=" + waveTotal.ToString()
                + ",ok=" + ok.ToString()
            );
            return ok ? 0 : 1;
        }
    }
}
"#;

#[test]
fn stress_01_multithreaded_monitor_interlocked_task_run_and_gc_waves() -> Result<(), Box<dyn Error>>
{
    let temp = TempDirGuard::create("p13_concurrency_stress")?;
    let assembly = build_csharp_assembly(
        &temp.path,
        "Phase13ConcurrencyStress",
        CONCURRENCY_STRESS_CS,
        "Release",
    )?;

    let rounds = 2 * stress_scale();
    let cfg = ExecutionConfig::new()
        .with_max_steps(2_000_000)
        .with_max_call_depth(64)
        .with_max_heap_objects(65_536)
        .with_gc_collection_threshold(Some(12));

    for round in 0..rounds {
        let mut runtime =
            ForgeClrRuntime::with_config(cfg).with_execution_mode(ExecutionMode::InterpreterOnly);
        let result = runtime.execute_entry_point(&assembly)?;
        assert_eq!(
            result.exit_code, 0,
            "round {round} failed: stdout={}",
            result.stdout
        );
        assert!(
            result
                .stdout
                .contains("locked=780,gateB=960,inc=780,cas=960,wave=6912,ok=True"),
            "round {round} deterministic sum mismatch: {}",
            result.stdout
        );
        let gc = runtime.gc_stats();
        assert!(
            gc.collections_run >= 2,
            "round {round} expected >= 2 GC cycles under tight threshold=12, got {gc:?}"
        );
        assert!(
            gc.total_reclaimed > 0,
            "round {round} expected unreachable wave objects reclaimed, got {gc:?}"
        );
    }

    Ok(())
}

const FAULT_INSIDE_LOCK_CS: &str = r#"using System;
using System.Threading;
using System.Threading.Tasks;

namespace Phase13FaultInsideLock
{
    public static class Program
    {
        private static readonly object Gate = new object();
        private static int _entered = 0;
        private static int _finallyRan = 0;

        public static async Task<int> Main()
        {
            // 1. Concurrent Task.Run workers that acquire `lock (Gate)` and throw uncaught
            //    InvalidOperationException inside the lock! C# compiles `lock` to try/finally
            //    Monitor.Exit(Gate) — if Pass-2 finally unwinding did NOT run on Task fault,
            //    Gate would remain permanently locked and deadlock all subsequent workers/Main!
            Task<int>[] tasks = new Task<int>[4];
            for (int i = 0; i < 4; i++)
            {
                int id = i;
                tasks[i] = Task.Run((Func<int>)(() =>
                {
                    try
                    {
                        lock (Gate)
                        {
                            _entered++;
                            throw new InvalidOperationException("task-lock-boom-" + id.ToString());
                        }
                    }
                    finally
                    {
                        Interlocked.Increment(ref _finallyRan);
                    }
                }));
            }

            int caughtTasks = 0;
            for (int i = 0; i < 4; i++)
            {
                try
                {
                    await tasks[i];
                }
                catch (InvalidOperationException ex)
                {
                    if (ex.Message.StartsWith("task-lock-boom-"))
                    {
                        caughtTasks++;
                    }
                }
            }

            // 2. Raw Thread throwing inside `lock (Gate)`: `finally` MUST release Gate before
            //    Thread.Join propagates the uncaught exception back to Main!
            Thread faultThread = new Thread(() =>
            {
                try
                {
                    lock (Gate)
                    {
                        _entered++;
                        throw new InvalidOperationException("thread-lock-boom");
                    }
                }
                finally
                {
                    Interlocked.Increment(ref _finallyRan);
                }
            });
            faultThread.Start();

            bool caughtThread = false;
            try
            {
                faultThread.Join();
            }
            catch (InvalidOperationException ex)
            {
                caughtThread = ex.Message == "thread-lock-boom";
            }

            // 3. Main MUST acquire Gate immediately without deadlocking!
            bool mainLocked = false;
            lock (Gate)
            {
                mainLocked = Monitor.IsEntered(Gate);
                _entered++;
            }

            bool ok = caughtTasks == 4
                && caughtThread
                && mainLocked
                && !Monitor.IsEntered(Gate)
                && _entered == 6
                && _finallyRan == 5;

            Console.WriteLine(
                "caughtTasks=" + caughtTasks.ToString()
                + ",caughtThread=" + caughtThread.ToString()
                + ",entered=" + _entered.ToString()
                + ",fin=" + _finallyRan.ToString()
                + ",ok=" + ok.ToString()
            );
            return ok ? 0 : 1;
        }
    }
}
"#;

#[test]
fn stress_02_task_run_and_thread_fault_inside_lock_runs_finally_without_deadlock()
-> Result<(), Box<dyn Error>> {
    let temp = TempDirGuard::create("p13_fault_inside_lock")?;
    let assembly = build_csharp_assembly(
        &temp.path,
        "Phase13FaultInsideLock",
        FAULT_INSIDE_LOCK_CS,
        "Release",
    )?;

    let rounds = 3 * stress_scale();
    for round in 0..rounds {
        let mut rt = ForgeClrRuntime::with_config(
            ExecutionConfig::new().with_gc_collection_threshold(Some(10)),
        );
        let res = rt.execute_entry_point(&assembly)?;
        assert_eq!(
            res.exit_code, 0,
            "round {round} failed: stdout={}",
            res.stdout
        );
        assert!(
            res.stdout
                .contains("caughtTasks=4,caughtThread=True,entered=6,fin=5,ok=True"),
            "round {round} unexpected stdout: {}",
            res.stdout
        );
    }

    Ok(())
}

const JIT_GC_EH_STRESS_CS: &str = r#"using System;

namespace Phase13JitGcEhStress
{
    public sealed class TreeNode
    {
        public int Weight;
        public TreeNode Left;
        public TreeNode Right;

        public TreeNode(int w, TreeNode left, TreeNode right)
        {
            Weight = w;
            Left = left;
            Right = right;
        }
    }

    public static class Program
    {
        public static TreeNode AllocSparseInner(int depth, int seed)
        {
            // Keep sparse null/non-null object slots live across nested JIT-to-JIT calls
            // and aggressive GC cycles!
            TreeNode maybeNull = (depth & 1) == 0 ? null : new TreeNode(seed, null, null);
            int[] scratch = new int[4];
            int s = 0;
            for (int i = 0; i < scratch.Length; i++)
            {
                scratch[i] = seed + i;
                s += scratch[i];
            }

            TreeNode child = null;
            if (depth > 0)
            {
                child = AllocSparseInner(depth - 1, seed + 1);
            }

            TreeNode parent = new TreeNode(s, maybeNull, child);
            // Exercise generational write barriers by mutating reference fields after allocation.
            if (maybeNull != null)
            {
                maybeNull.Right = child;
            }
            parent.Left = maybeNull;
            parent.Right = child;
            return parent;
        }

        public static int SumTree(TreeNode root)
        {
            if (root == null)
            {
                return 0;
            }
            int acc = root.Weight;
            TreeNode cur = root.Right;
            while (cur != null)
            {
                acc += cur.Weight;
                if (cur.Left != null)
                {
                    acc += cur.Left.Weight;
                }
                cur = cur.Right;
            }
            return acc;
        }

        public static int JitDivide(int a, int b)
        {
            return a / b;
        }

        public static int JitIndex(int len, int idx)
        {
            int[] arr = new int[len];
            for (int i = 0; i < arr.Length; i++)
            {
                arr[i] = (i + 1) * 7;
            }
            return arr[idx];
        }

        public static int JitDeref(int makeNull)
        {
            TreeNode n = makeNull != 0 ? null : new TreeNode(11, null, null);
            return n.Weight;
        }

        public static int Main()
        {
            int checksum = 0;
            for (int iter = 0; iter < 8; iter++)
            {
                TreeNode tree = AllocSparseInner(4, iter + 1);
                checksum += SumTree(tree);
            }

            // Warm up fault helpers past Tier 1/2 promotion threshold (2).
            int warm = JitDivide(100, 5) + JitDivide(80, 4)
                + JitIndex(4, 2) + JitIndex(4, 3)
                + JitDeref(0) + JitDeref(0);

            int caught = 0;
            int fin = 0;
            for (int k = 0; k < 3; k++)
            {
                try { JitDivide(10, 0); }
                catch (DivideByZeroException) { caught += 1; }
                finally { fin += 1; }

                try { JitIndex(3, 10); }
                catch (IndexOutOfRangeException) { caught += 10; }
                finally { fin += 10; }

                try { JitIndex(-5, 0); }
                catch (OverflowException) { caught += 100; }
                finally { fin += 100; }

                try { JitDeref(1); }
                catch (NullReferenceException) { caught += 1000; }
                finally { fin += 1000; }
            }

            Console.WriteLine(
                "sum=" + checksum.ToString()
                + ",warm=" + warm.ToString()
                + ",caught=" + caught.ToString()
                + ",fin=" + fin.ToString()
            );
            return (caught == 3333 && fin == 3333 && warm == 111) ? 0 : 1;
        }
    }
}
"#;

#[test]
fn stress_03_jit_tier1_tier2_nested_shadow_stack_write_barriers_and_eh_unwind()
-> Result<(), Box<dyn Error>> {
    let temp = TempDirGuard::create("p13_jit_gc_eh_stress")?;
    let assembly = build_csharp_assembly(
        &temp.path,
        "Phase13JitGcEhStress",
        JIT_GC_EH_STRESS_CS,
        "Release",
    )?;

    let tight_gc = ExecutionConfig::new()
        .with_max_steps(2_000_000)
        .with_gc_collection_threshold(Some(8));

    // Reference Tier 0 output for exact parity checking.
    let mut interp =
        ForgeClrRuntime::with_config(tight_gc).with_execution_mode(ExecutionMode::InterpreterOnly);
    let expected = interp.execute_entry_point(&assembly)?;
    assert_eq!(expected.exit_code, 0);

    let rounds = 2 * stress_scale();
    for round in 0..rounds {
        for level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
            let mut tiered = ForgeClrRuntime::with_config(tight_gc).with_execution_mode(
                ExecutionMode::TieredJit(TieredConfig::new(2).with_opt_level(level)),
            );
            let res = tiered.execute_entry_point(&assembly)?;
            assert_eq!(res.exit_code, 0, "round={round}, level={level:?}");
            assert_eq!(
                res.stdout, expected.stdout,
                "Tiered JIT parity mismatch on round={round}, level={level:?}"
            );
            assert!(tiered.last_execution_used_jit());
            assert!(tiered.last_unwind_entry_verified());

            let stats = tiered.tiered_stats();
            assert!(
                stats.jit_allocations > 0,
                "expected JIT allocations > 0 (round={round}, level={level:?})"
            );
            assert!(
                stats.write_barrier_hits > 0,
                "expected write barrier hits > 0 (round={round}, level={level:?})"
            );
            assert!(
                stats.jit_exceptions_unwound >= 12,
                "expected >= 12 JIT exceptions unwound (round={round}, level={level:?}), got {}",
                stats.jit_exceptions_unwound
            );
            assert!(
                stats.safepoint_gc_cycles >= 1,
                "expected >= 1 JIT GC cycle under threshold=8 (round={round}, level={level:?})"
            );
            assert!(
                tiered
                    .jit_cache()
                    .compiled_reports()
                    .iter()
                    .all(|r| r.opt_level == level && r.unwind_entry_verified)
            );
        }
    }

    Ok(())
}

#[test]
fn stress_04_wx_and_windows_seh_table_lifecycle_zero_leaks() -> Result<(), Box<dyn Error>> {
    // Compiled CIL loop: sum_{i=1..=n} (i * 3 + 1)
    // ldc.i4.0; stloc.0 (acc)
    // ldc.i4.1; stloc.1 (i)
    // loop: ldloc.1; ldarg.0; bgt.s end
    //       ldloc.0; ldloc.1; ldc.i4.3; mul; ldc.i4.1; add; add; stloc.0
    //       ldloc.1; ldc.i4.1; add; stloc.1
    //       br.s loop
    // end:  ldloc.0; ret
    let cil: &[u8] = &[
        0x16, 0x0A, // ldc.i4.0; stloc.0 (offsets 0..2)
        0x17, 0x0B, // ldc.i4.1; stloc.1 (offsets 2..4)
        0x07, 0x02, 0x30, 0x0E, // ldloc.1; ldarg.0; bgt.s +14 -> offset 22 (offsets 4..8)
        0x06, 0x07, 0x19, 0x5A, 0x17, 0x58, 0x58,
        0x0A, // ldloc.0; ldloc.1; ldc.i4.3; mul; ldc.i4.1; add; add; stloc.0 (offsets 8..16)
        0x07, 0x17, 0x58, 0x0B, // ldloc.1; ldc.i4.1; add; stloc.1 (offsets 16..20)
        0x2B, 0xEE, // br.s -18 -> offset 4 (offsets 20..22)
        0x06, 0x2A, // ldloc.0; ret (offsets 22..24)
    ];
    let decoded = CilDecoder::decode_all(cil)?;
    let ir_fn = lower_cil_instructions(
        "WxSehStressLoop",
        vec![IrType::I32],
        Some(IrType::I32),
        vec![IrType::I32, IrType::I32],
        &decoded,
        &HashMap::new(),
    )?
    .as_lowered()
    .cloned()
    .ok_or("expected eligible IR function")?;

    let ir_mod = IrModule {
        functions: vec![ir_fn],
        entry_index: 0,
        method_tokens: Vec::new(),
        static_fields: Vec::new(),
    };

    let cycles = 24 * stress_scale();
    let mut engine = JitExecutionEngine::new();
    let mut dropped_addrs = Vec::with_capacity(cycles);

    for cycle in 0..cycles {
        let level = if (cycle & 1) == 0 {
            OptLevel::Tier1Baseline
        } else {
            OptLevel::Tier2Optimizing
        };

        let (compiled, report) = engine.compile_ir_module_with_level(&ir_mod, level)?;
        assert_eq!(report.opt_level, level);
        assert!(report.unwind_entry_verified);
        let code_addr = compiled.code_addr();
        assert_ne!(code_addr, 0);

        // Strict W^X check via Windows VirtualQuery: MUST be PAGE_EXECUTE_READ (never RWX).
        assert!(
            compiled.is_execute_read_only()?,
            "cycle {cycle} ({level:?}) violated strict W^X PAGE_EXECUTE_READ invariant"
        );
        // Live Windows SEH registration check via RtlLookupFunctionEntry.
        assert!(compiled.unwind_entry_verified());
        assert!(compiled.verify_unwind_registered());
        assert!(verify_unwind_entry_registered(code_addr));

        // Execute natively and check exact mathematical sum: sum_{i=1..=n} (3i + 1) = 3*n*(n+1)/2 + n
        let n = i32::try_from((cycle % 20) + 1)?;
        let expected = (3 * n * (n + 1)) / 2 + n;
        let actual = compiled.invoke(&[JitValue::I32(n)])?;
        assert_eq!(actual, Some(JitValue::I32(expected)));

        // Drop CompiledModule: MUST call RtlDeleteFunctionTable BEFORE VirtualFree!
        drop(compiled);

        assert!(
            !verify_unwind_entry_registered(code_addr),
            "cycle {cycle} ({level:?}) leaked Windows SEH RtlAddFunctionTable entry at 0x{code_addr:X}"
        );
        dropped_addrs.push(code_addr);
    }

    // Re-check all previously dropped code addresses are still unregistered.
    for addr in dropped_addrs {
        assert!(!verify_unwind_entry_registered(addr));
    }

    Ok(())
}
