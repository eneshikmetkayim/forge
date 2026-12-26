//! Automated `.NET 10 LTS` vs `ForgeCLR` Phase 11C multi-threaded differential test suite:
//!
//! 1. `thread_diff_01_lock_contention_and_join`: 4 real `System.Threading.Thread` instances
//!    concurrently incrementing a shared `static int` counter 250 times each under C#
//!    `lock (gate)` (`Monitor.Enter`/`Exit`), `Join()`ing all 4 threads, verifying exact
//!    final sum `== 1000`, `Monitor.IsEntered`, and distinct `ManagedThreadId` values.
//! 2. `thread_diff_02_interlocked_atomics`: 4 real `Thread`s concurrently invoking
//!    `Interlocked.Increment`, `Interlocked.Decrement`, `Interlocked.Add`,
//!    `Interlocked.CompareExchange` (lock-free CAS retry loop), and `Interlocked.Exchange`
//!    on shared `static` (`ldsflda`) and instance (`ldflda`) `int` & `long` fields.
//! 3. `thread_diff_03_task_run_when_all_and_exception`: `async Task<int> Main` spawning
//!    parallel `Task.Run(() => Compute(i))` workers via `await Task.WhenAll(tasks)`,
//!    summing the returned `int[]` deterministically, running `Task.Run(Action)` +
//!    `await Task.WhenAll(Task[])`, and catching an exception thrown inside
//!    `await Task.Run<int>(() => { throw new InvalidOperationException("bg-boom"); })`
//!    in a `try`/`catch`/`finally` block.
//!
//! Every test compiles the exact same C# `net10.0` source in **both** `Debug` and `Release`
//! configurations and verifies byte-for-byte identical `stdout` and exit code across
//! Microsoft `.NET 10 LTS`, in-process `ForgeClrRuntime`, and the standalone `forge-run` CLI.

#![forbid(unsafe_code)]

use std::error::Error;

use forge_differential::{BuildConfiguration, DifferentialOutcome, DifferentialRunner};

fn assert_differential_parity(outcome: &DifferentialOutcome) {
    assert!(
        outcome.matched,
        "differential mismatch for `{}` ({}):\n\
         dotnet_exit_code = {}\n\
         forge_exit_code  = {}\n\
         cli_exit_code    = {:?}\n\
         dotnet_stdout    = {:?}\n\
         forge_stdout     = {:?}\n\
         cli_stdout       = {:?}\n\
         dotnet_stderr    = {:?}\n\
         cli_stderr       = {:?}",
        outcome.program_name,
        outcome.configuration,
        outcome.dotnet_exit_code,
        outcome.forge_exit_code,
        outcome.forge_cli_exit_code,
        outcome.dotnet_stdout,
        outcome.forge_stdout,
        outcome.forge_cli_stdout,
        outcome.dotnet_stderr,
        outcome.forge_cli_stderr,
    );
    assert_eq!(outcome.dotnet_exit_code, outcome.forge_exit_code);
    assert_eq!(outcome.dotnet_stdout, outcome.forge_stdout);
    assert_eq!(outcome.cli_matched, Some(true));
    assert!(
        outcome.forge_instructions_executed > 0,
        "expected ForgeCLR to execute CIL instructions for `{}` ({})",
        outcome.program_name,
        outcome.configuration
    );
}

const THREAD_DIFF_01_LOCK_CONTENTION_CS: &str = r#"using System;
using System.Threading;

namespace DiffPhase11CLockContention
{
    public static class Program
    {
        private static readonly object Gate = new object();
        private static int _counter = 0;
        private static readonly int[] ObservedThreadIds = new int[4];
        private static readonly bool[] EnteredChecks = new bool[4];

        public static int Main()
        {
            int mainTid = Thread.CurrentThread.ManagedThreadId;
            Thread[] workers = new Thread[4];

            for (int w = 0; w < 4; w++)
            {
                int slot = w;
                workers[w] = new Thread(() =>
                {
                    ObservedThreadIds[slot] = Thread.CurrentThread.ManagedThreadId;
                    bool sawEntered = true;
                    for (int i = 0; i < 250; i++)
                    {
                        lock (Gate)
                        {
                            if (!Monitor.IsEntered(Gate))
                            {
                                sawEntered = false;
                            }
                            int next = _counter + 1;
                            _counter = next;
                        }
                    }
                    EnteredChecks[slot] = sawEntered;
                });
            }

            for (int w = 0; w < 4; w++)
            {
                workers[w].Start();
            }

            for (int w = 0; w < 4; w++)
            {
                workers[w].Join();
            }

            bool allDistinctFromMain = true;
            bool allMutuallyDistinct = true;
            bool allEnteredOk = true;
            for (int i = 0; i < 4; i++)
            {
                if (ObservedThreadIds[i] <= 0 || ObservedThreadIds[i] == mainTid)
                {
                    allDistinctFromMain = false;
                }
                if (ObservedThreadIds[i] != workers[i].ManagedThreadId)
                {
                    allDistinctFromMain = false;
                }
                if (!EnteredChecks[i])
                {
                    allEnteredOk = false;
                }
                for (int j = i + 1; j < 4; j++)
                {
                    if (ObservedThreadIds[i] == ObservedThreadIds[j])
                    {
                        allMutuallyDistinct = false;
                    }
                }
            }

            Console.WriteLine("final_counter=" + _counter);
            Console.WriteLine("distinct_from_main=" + allDistinctFromMain);
            Console.WriteLine("mutually_distinct=" + allMutuallyDistinct);
            Console.WriteLine("monitor_entered_ok=" + allEnteredOk);
            Console.WriteLine("unlocked_after_join=" + (!Monitor.IsEntered(Gate)));

            return (_counter == 1000 && allDistinctFromMain && allMutuallyDistinct && allEnteredOk && !Monitor.IsEntered(Gate)) ? 0 : 1;
        }
    }
}
"#;

#[test]
fn thread_diff_01_lock_contention_and_join_debug_and_release() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();

    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "ThreadDiff01LockContention",
            THREAD_DIFF_01_LOCK_CONTENTION_CS,
            config,
        )?;
        assert_differential_parity(&outcome);
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert!(outcome.forge_stdout.contains("final_counter=1000"));
        assert!(outcome.forge_stdout.contains("distinct_from_main=True"));
        assert!(outcome.forge_stdout.contains("mutually_distinct=True"));
        assert!(outcome.forge_stdout.contains("monitor_entered_ok=True"));
        assert!(outcome.forge_stdout.contains("unlocked_after_join=True"));
    }

    Ok(())
}

const THREAD_DIFF_02_INTERLOCKED_ATOMICS_CS: &str = r#"using System;
using System.Threading;

namespace DiffPhase11CInterlocked
{
    public sealed class CounterBox
    {
        public int InstanceCount;
        public int CasTotal;
    }

    public static class Program
    {
        private static int _staticInc = 0;
        private static long _staticLongAdd = 0;

        public static int Main()
        {
            CounterBox box = new CounterBox();
            Thread[] workers = new Thread[4];

            for (int w = 0; w < 4; w++)
            {
                workers[w] = new Thread(() =>
                {
                    for (int i = 0; i < 250; i++)
                    {
                        Interlocked.Increment(ref _staticInc);
                    }
                    for (int i = 0; i < 100; i++)
                    {
                        Interlocked.Add(ref _staticLongAdd, 7L);
                        Interlocked.Increment(ref box.InstanceCount);
                    }
                    for (int i = 0; i < 10; i++)
                    {
                        Interlocked.Decrement(ref box.InstanceCount);
                    }
                    for (int i = 0; i < 50; i++)
                    {
                        int snapshot;
                        do
                        {
                            snapshot = box.CasTotal;
                        }
                        while (Interlocked.CompareExchange(ref box.CasTotal, snapshot + 3, snapshot) != snapshot);
                    }
                });
            }

            for (int w = 0; w < 4; w++)
            {
                workers[w].Start();
            }
            for (int w = 0; w < 4; w++)
            {
                workers[w].Join();
            }

            Console.WriteLine("static_inc=" + _staticInc);
            Console.WriteLine("static_long_add=" + _staticLongAdd);
            Console.WriteLine("instance_count=" + box.InstanceCount);
            Console.WriteLine("cas_total=" + box.CasTotal);

            int prevStatic = Interlocked.Exchange(ref _staticInc, 42);
            long prevLong = Interlocked.Exchange(ref _staticLongAdd, 99L);
            int casMiss = Interlocked.CompareExchange(ref _staticInc, 777, 999);
            int casHit = Interlocked.CompareExchange(ref _staticInc, 777, 42);

            Console.WriteLine("exchange_prev_int=" + prevStatic);
            Console.WriteLine("exchange_prev_long=" + prevLong);
            Console.WriteLine("cas_miss=" + casMiss);
            Console.WriteLine("cas_hit=" + casHit);
            Console.WriteLine("final_static_int=" + _staticInc);
            Console.WriteLine("final_static_long=" + _staticLongAdd);

            return (_staticInc == 777
                && _staticLongAdd == 99L
                && box.InstanceCount == 360
                && box.CasTotal == 600
                && prevStatic == 1000
                && prevLong == 2800L
                && casMiss == 42
                && casHit == 42) ? 0 : 1;
        }
    }
}
"#;

#[test]
fn thread_diff_02_interlocked_atomics_debug_and_release() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();

    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "ThreadDiff02Interlocked",
            THREAD_DIFF_02_INTERLOCKED_ATOMICS_CS,
            config,
        )?;
        assert_differential_parity(&outcome);
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert!(outcome.forge_stdout.contains("static_inc=1000"));
        assert!(outcome.forge_stdout.contains("static_long_add=2800"));
        assert!(outcome.forge_stdout.contains("instance_count=360"));
        assert!(outcome.forge_stdout.contains("cas_total=600"));
        assert!(outcome.forge_stdout.contains("exchange_prev_int=1000"));
        assert!(outcome.forge_stdout.contains("exchange_prev_long=2800"));
        assert!(outcome.forge_stdout.contains("final_static_int=777"));
        assert!(outcome.forge_stdout.contains("final_static_long=99"));
    }

    Ok(())
}

const THREAD_DIFF_03_TASK_RUN_WHEN_ALL_AND_EXCEPTION_CS: &str = r#"using System;
using System.Threading;
using System.Threading.Tasks;

namespace DiffPhase11CTaskRunWhenAll
{
    public static class Program
    {
        private static int _actionAccum = 0;

        private static int Compute(int index)
        {
            int acc = 0;
            for (int k = 1; k <= 10; k++)
            {
                acc += (index + 1) * k;
            }
            return acc;
        }

        public static async Task<int> Main()
        {
            Task<int>[] tasks = new Task<int>[4];
            for (int i = 0; i < 4; i++)
            {
                int captured = i;
                tasks[i] = Task.Run(() => Compute(captured));
            }

            int[] results = await Task.WhenAll(tasks);
            int sum = 0;
            for (int i = 0; i < results.Length; i++)
            {
                Console.WriteLine("task[" + i + "]=" + results[i]);
                sum += results[i];
            }
            Console.WriteLine("when_all_sum=" + sum);

            Task[] voidTasks = new Task[3];
            for (int i = 0; i < 3; i++)
            {
                int addVal = (i + 1) * 10;
                voidTasks[i] = Task.Run(() =>
                {
                    Interlocked.Add(ref _actionAccum, addVal);
                });
            }
            await Task.WhenAll(voidTasks);
            Console.WriteLine("action_accum=" + _actionAccum);

            string caughtMsg = "none";
            bool finallyRan = false;
            try
            {
                Func<int> failingWork = () =>
                {
                    throw new InvalidOperationException("bg-boom");
                };
                int unreachable = await Task.Run<int>(failingWork);
                Console.WriteLine("unreachable=" + unreachable);
            }
            catch (InvalidOperationException ex)
            {
                caughtMsg = ex.Message;
            }
            finally
            {
                finallyRan = true;
            }

            Console.WriteLine("caught_msg=" + caughtMsg);
            Console.WriteLine("finally_ran=" + finallyRan);

            return (sum == 550 && _actionAccum == 60 && caughtMsg == "bg-boom" && finallyRan) ? 0 : 1;
        }
    }
}
"#;

#[test]
fn thread_diff_03_task_run_when_all_and_exception_debug_and_release() -> Result<(), Box<dyn Error>>
{
    let runner = DifferentialRunner::new();

    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "ThreadDiff03TaskRunWhenAll",
            THREAD_DIFF_03_TASK_RUN_WHEN_ALL_AND_EXCEPTION_CS,
            config,
        )?;
        assert_differential_parity(&outcome);
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert!(outcome.forge_stdout.contains("task[0]=55"));
        assert!(outcome.forge_stdout.contains("task[1]=110"));
        assert!(outcome.forge_stdout.contains("task[2]=165"));
        assert!(outcome.forge_stdout.contains("task[3]=220"));
        assert!(outcome.forge_stdout.contains("when_all_sum=550"));
        assert!(outcome.forge_stdout.contains("action_accum=60"));
        assert!(outcome.forge_stdout.contains("caught_msg=bg-boom"));
        assert!(outcome.forge_stdout.contains("finally_ran=True"));
    }

    Ok(())
}
