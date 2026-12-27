//! Automated `.NET 10 LTS` vs `ForgeCLR` Phase 16A modern async, cancellation,
//! `TaskCompletionSource<T>`, `SemaphoreSlim`, and `Channel<T>` differential test suite:
//!
//! 1. `ac_diff_01_cancellation_and_task_completion_source`: `CancellationTokenSource`,
//!    `CreateLinkedTokenSource`, `Register` callbacks + `Dispose()`, `ThrowIfCancellationRequested`
//!    (`OperationCanceledException`), `TaskCompletionSource<T>` (`SetResult`/`SetException`/
//!    `SetCanceled`/`TrySetResult`), `Task.FromResult`/`FromException`/`FromCanceled`,
//!    `Task.WhenAny` (deterministic winner via `TaskCompletionSource`), and canceled
//!    `Task.Delay(..., ct)` (`TaskCanceledException`), both Debug & Release.
//! 2. `ac_diff_02_semaphore_slim_concurrency_gate`: `SemaphoreSlim(2, 2)` bounding max
//!    concurrency across 6 real `Task.Run` async/sync workers (`Wait`/`WaitAsync`/`Release`,
//!    proving `peakConcurrency <= 2` via `Interlocked` atomic max tracking, `Wait(0)` timeout
//!    false, canceled `WaitAsync(ct)`, and `SemaphoreFullException`), both Debug & Release.
//! 3. `ac_diff_03_bounded_and_unbounded_channels_pipeline`: Multi-stage concurrent
//!    producer-consumer pipeline over `Channel.CreateBounded<int>(3)` and
//!    `Channel.CreateUnbounded<string>()` with `WriteAsync`/`WaitToReadAsync`/`TryRead`/
//!    `ReadAsync`/`Complete`/`Completion` + `ChannelClosedException` parity, producing exact
//!    deterministic aggregated output across `.NET 10` and `ForgeCLR` (Debug + Release +
//!    `forge-run` CLI).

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

const AC_DIFF_01_CANCELLATION_AND_TCS_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace DiffPhase16ACancellationAndTcs
{
    public static class Program
    {
        private static async Task<int> DoubleAfterAsync(Task<int> source)
        {
            int val = await source;
            return val * 2;
        }

        public static async Task<int> Main()
        {
            // 1. CancellationToken.None
            CancellationToken none = CancellationToken.None;
            Console.WriteLine("none_can_cancel=" + none.CanBeCanceled);
            Console.WriteLine("none_is_canceled=" + none.IsCancellationRequested);
            none.ThrowIfCancellationRequested();

            // 2. CancellationTokenSource + Register + Dispose + LIFO order + immediate callback
            var cbLog = new List<string>();
            using (var cts1 = new CancellationTokenSource())
            using (var cts2 = new CancellationTokenSource())
            using (var linked = CancellationTokenSource.CreateLinkedTokenSource(cts1.Token, cts2.Token))
            {
                Console.WriteLine("cts1_can_cancel=" + cts1.Token.CanBeCanceled);
                Console.WriteLine("linked_initial=" + linked.IsCancellationRequested);

                var reg1 = cts1.Token.Register(() => cbLog.Add("cb1"));
                var reg2 = cts1.Token.Register(() => cbLog.Add("cb2-disposed"));
                var reg3 = cts1.Token.Register(() => cbLog.Add("cb3"));
                var linkedReg = linked.Token.Register(() => cbLog.Add("linked"));
                reg2.Dispose();

                cts1.Cancel();

                Console.WriteLine("cts1_canceled=" + cts1.IsCancellationRequested);
                Console.WriteLine("cts2_canceled=" + cts2.IsCancellationRequested);
                Console.WriteLine("linked_canceled=" + linked.IsCancellationRequested);

                // Registering on an already-canceled token invokes callback immediately
                cts1.Token.Register(() => cbLog.Add("immediate"));
                linkedReg.Dispose();
                reg1.Dispose();
                reg3.Dispose();

                // ThrowIfCancellationRequested -> OperationCanceledException
                string oceCaught = "none";
                try
                {
                    linked.Token.ThrowIfCancellationRequested();
                }
                catch (OperationCanceledException)
                {
                    oceCaught = "OperationCanceledException";
                }
                Console.WriteLine("throw_if_canceled=" + oceCaught);
            }
            Console.WriteLine("callbacks=" + string.Join(",", cbLog));

            // 3. TaskCompletionSource<T>: SetResult / TrySetResult / SetException / SetCanceled
            var tcsOk = new TaskCompletionSource<int>();
            Task<int> doubledTask = DoubleAfterAsync(tcsOk.Task);
            Console.WriteLine("tcs_before_completed=" + tcsOk.Task.IsCompleted);
            tcsOk.SetResult(21);
            bool secondTry = tcsOk.TrySetResult(99);
            int doubled = await doubledTask;
            Console.WriteLine("tcs_doubled=" + doubled);
            Console.WriteLine("tcs_second_try=" + secondTry);
            Console.WriteLine("tcs_ok_flags=" + tcsOk.Task.IsCompleted + "," + tcsOk.Task.IsCompletedSuccessfully + "," + tcsOk.Task.IsFaulted + "," + tcsOk.Task.IsCanceled);

            var tcsEx = new TaskCompletionSource<string>();
            tcsEx.SetException(new InvalidOperationException("tcs-boom"));
            Console.WriteLine("tcs_ex_flags=" + tcsEx.Task.IsCompleted + "," + tcsEx.Task.IsCompletedSuccessfully + "," + tcsEx.Task.IsFaulted + "," + tcsEx.Task.IsCanceled);
            string caughtTcsEx = "none";
            try
            {
                await tcsEx.Task;
            }
            catch (InvalidOperationException ex)
            {
                caughtTcsEx = ex.Message;
            }
            Console.WriteLine("tcs_ex_msg=" + caughtTcsEx);

            var tcsCancel = new TaskCompletionSource<int>();
            tcsCancel.SetCanceled();
            Console.WriteLine("tcs_cancel_flags=" + tcsCancel.Task.IsCompleted + "," + tcsCancel.Task.IsCompletedSuccessfully + "," + tcsCancel.Task.IsFaulted + "," + tcsCancel.Task.IsCanceled);
            string caughtTcsCancel = "none";
            try
            {
                await tcsCancel.Task;
            }
            catch (TaskCanceledException)
            {
                caughtTcsCancel = "TaskCanceledException";
            }
            Console.WriteLine("tcs_cancel_caught=" + caughtTcsCancel);

            // Non-generic TaskCompletionSource
            var tcsVoid = new TaskCompletionSource();
            bool tryVoid1 = tcsVoid.TrySetResult();
            bool tryVoid2 = tcsVoid.TrySetResult();
            await tcsVoid.Task;
            Console.WriteLine("tcs_void=" + tryVoid1 + "," + tryVoid2);

            // 4. Task.FromResult / FromException / FromCanceled
            int fromRes = await Task.FromResult(123);
            Console.WriteLine("from_result=" + fromRes);

            Task fromExTask = Task.FromException(new ArgumentException("bad-arg"));
            string fromExMsg = "none";
            try
            {
                await fromExTask;
            }
            catch (ArgumentException ex)
            {
                fromExMsg = ex.Message;
            }
            Console.WriteLine("from_ex=" + fromExMsg + ",faulted=" + fromExTask.IsFaulted);

            using (var preCanceled = new CancellationTokenSource())
            {
                preCanceled.Cancel();
                Task<int> fromCancT = Task.FromCanceled<int>(preCanceled.Token);
                Console.WriteLine("from_canceled_flags=" + fromCancT.IsCanceled + "," + fromCancT.IsFaulted + "," + fromCancT.IsCompletedSuccessfully);
                bool caughtFromCanc = false;
                try
                {
                    await fromCancT;
                }
                catch (TaskCanceledException)
                {
                    caughtFromCanc = true;
                }
                Console.WriteLine("from_canceled_caught=" + caughtFromCanc);
            }

            // 5. Deterministic Task.WhenAny via TaskCompletionSource<T>
            var slowTcs = new TaskCompletionSource<int>();
            var fastTcs = new TaskCompletionSource<int>();
            Task<Task<int>> whenAnyT = Task.WhenAny(slowTcs.Task, fastTcs.Task);
            fastTcs.SetResult(777);
            Task<int> winnerT = await whenAnyT;
            Console.WriteLine("when_any_t_winner=" + (winnerT == fastTcs.Task) + ",val=" + (await winnerT));
            slowTcs.SetResult(111);

            var v1 = new TaskCompletionSource();
            var v2 = new TaskCompletionSource();
            var v3 = new TaskCompletionSource();
            Task<Task> whenAnyArr = Task.WhenAny(new Task[] { v1.Task, v2.Task, v3.Task });
            v2.SetResult();
            Task winnerVoid = await whenAnyArr;
            Console.WriteLine("when_any_arr_winner=" + (winnerVoid == v2.Task));
            v1.SetResult();
            v3.SetResult();

            // 6. Canceled Task.Delay(..., ct) -> wakes immediately with TaskCanceledException
            using (var delayCts = new CancellationTokenSource())
            {
                Task longDelay = Task.Delay(60000, delayCts.Token);
                delayCts.Cancel();
                string delayCaught = "none";
                try
                {
                    await longDelay;
                }
                catch (TaskCanceledException)
                {
                    delayCaught = "TaskCanceledException";
                }
                Console.WriteLine("delay_canceled=" + delayCaught + ",is_canceled=" + longDelay.IsCanceled);
            }

            // Short Task.Delay completes normally
            await Task.Delay(10);
            Console.WriteLine("short_delay_ok=True");

            // CancelAfter(int) cancels promptly
            using (var afterCts = new CancellationTokenSource())
            {
                afterCts.CancelAfter(15);
                bool afterCaught = false;
                try
                {
                    await Task.Delay(60000, afterCts.Token);
                }
                catch (OperationCanceledException)
                {
                    afterCaught = true;
                }
                Console.WriteLine("cancel_after_ok=" + (afterCaught && afterCts.IsCancellationRequested));
            }

            return 0;
        }
    }
}
"#;

#[test]
fn ac_diff_01_cancellation_and_task_completion_source_debug_and_release()
-> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();

    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "AcDiff01CancellationAndTcs",
            AC_DIFF_01_CANCELLATION_AND_TCS_CS,
            config,
        )?;
        assert_differential_parity(&outcome);
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert!(outcome.forge_stdout.contains("none_can_cancel=False"));
        assert!(outcome.forge_stdout.contains("linked_canceled=True"));
        assert!(
            outcome
                .forge_stdout
                .contains("throw_if_canceled=OperationCanceledException")
        );
        assert!(outcome.forge_stdout.contains("tcs_doubled=42"));
        assert!(outcome.forge_stdout.contains("tcs_second_try=False"));
        assert!(
            outcome
                .forge_stdout
                .contains("when_any_t_winner=True,val=777")
        );
        assert!(outcome.forge_stdout.contains("when_any_arr_winner=True"));
        assert!(
            outcome
                .forge_stdout
                .contains("delay_canceled=TaskCanceledException,is_canceled=True")
        );
        assert!(outcome.forge_stdout.contains("cancel_after_ok=True"));
    }

    Ok(())
}

const AC_DIFF_02_SEMAPHORE_SLIM_CS: &str = r#"using System;
using System.Threading;
using System.Threading.Tasks;

namespace DiffPhase16ASemaphoreSlim
{
    public static class Program
    {
        private static int _active = 0;
        private static int _peak = 0;
        private static int _completed = 0;

        private static void RecordPeak(int current)
        {
            int observed;
            do
            {
                observed = _peak;
                if (current <= observed)
                {
                    return;
                }
            }
            while (Interlocked.CompareExchange(ref _peak, current, observed) != observed);
        }

        public static async Task<int> Main()
        {
            // 1. Bounds validation
            bool badInitCaught = false;
            try
            {
                using var _ = new SemaphoreSlim(-1, 2);
            }
            catch (ArgumentOutOfRangeException)
            {
                badInitCaught = true;
            }
            bool badMaxCaught = false;
            try
            {
                using var _ = new SemaphoreSlim(3, 2);
            }
            catch (ArgumentOutOfRangeException)
            {
                badMaxCaught = true;
            }
            Console.WriteLine("bounds_validated=" + (badInitCaught && badMaxCaught));

            // 2. SemaphoreSlim(2, 2) bounding 6 real Task.Run workers (3 async + 3 sync)
            using (var sem = new SemaphoreSlim(2, 2))
            {
                Console.WriteLine("initial_count=" + sem.CurrentCount);

                Task[] workers = new Task[6];
                for (int i = 0; i < 6; i++)
                {
                    int idx = i;
                    if (idx % 2 == 0)
                    {
                        workers[i] = Task.Run(async () =>
                        {
                            await sem.WaitAsync();
                            try
                            {
                                int now = Interlocked.Increment(ref _active);
                                RecordPeak(now);
                                await Task.Delay(15);
                                Interlocked.Increment(ref _completed);
                            }
                            finally
                            {
                                Interlocked.Decrement(ref _active);
                                sem.Release();
                            }
                        });
                    }
                    else
                    {
                        workers[i] = Task.Run(() =>
                        {
                            sem.Wait();
                            try
                            {
                                int now = Interlocked.Increment(ref _active);
                                RecordPeak(now);
                                Thread.Sleep(15);
                                Interlocked.Increment(ref _completed);
                            }
                            finally
                            {
                                Interlocked.Decrement(ref _active);
                                sem.Release();
                            }
                        });
                    }
                }

                await Task.WhenAll(workers);

                Console.WriteLine("completed_workers=" + _completed);
                Console.WriteLine("active_after=" + _active);
                Console.WriteLine("peak_bounded=" + (_peak >= 1 && _peak <= 2));
                Console.WriteLine("count_restored=" + sem.CurrentCount);

                // 3. Exhaust semaphore, verify Wait(0) == false and canceled WaitAsync(ct)
                sem.Wait();
                sem.Wait();
                Console.WriteLine("exhausted_count=" + sem.CurrentCount);
                bool waitZero = sem.Wait(0);
                Console.WriteLine("wait_zero=" + waitZero);

                using (var cts = new CancellationTokenSource())
                {
                    Task blockedWaitAsync = sem.WaitAsync(cts.Token);
                    cts.Cancel();
                    bool waitAsyncCanceled = false;
                    try
                    {
                        await blockedWaitAsync;
                    }
                    catch (OperationCanceledException)
                    {
                        waitAsyncCanceled = true;
                    }
                    Console.WriteLine("wait_async_canceled=" + waitAsyncCanceled);
                }

                // Release(2) restores to maxCount == 2; one more Release() throws SemaphoreFullException
                int prevBeforeRelease = sem.Release(2);
                Console.WriteLine("release2_prev=" + prevBeforeRelease + ",after=" + sem.CurrentCount);

                bool fullCaught = false;
                try
                {
                    sem.Release();
                }
                catch (SemaphoreFullException)
                {
                    fullCaught = true;
                }
                Console.WriteLine("semaphore_full_caught=" + fullCaught);
            }

            return (_completed == 6 && _active == 0 && _peak >= 1 && _peak <= 2) ? 0 : 1;
        }
    }
}
"#;

#[test]
fn ac_diff_02_semaphore_slim_concurrency_gate_debug_and_release() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();

    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "AcDiff02SemaphoreSlim",
            AC_DIFF_02_SEMAPHORE_SLIM_CS,
            config,
        )?;
        assert_differential_parity(&outcome);
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert!(outcome.forge_stdout.contains("bounds_validated=True"));
        assert!(outcome.forge_stdout.contains("completed_workers=6"));
        assert!(outcome.forge_stdout.contains("peak_bounded=True"));
        assert!(outcome.forge_stdout.contains("wait_zero=False"));
        assert!(outcome.forge_stdout.contains("wait_async_canceled=True"));
        assert!(outcome.forge_stdout.contains("semaphore_full_caught=True"));
    }

    Ok(())
}

const AC_DIFF_03_CHANNELS_PIPELINE_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;

namespace DiffPhase16AChannelsPipeline
{
    public static class Program
    {
        public static async Task<int> Main()
        {
            // 1. Bounded capacity validation (.NET 10 throws ArgumentOutOfRangeException on < 0)
            bool badCapCaught = false;
            try
            {
                Channel.CreateBounded<int>(-1);
            }
            catch (ArgumentOutOfRangeException)
            {
                badCapCaught = true;
            }
            Console.WriteLine("bad_capacity_caught=" + badCapCaught);

            // 2. Two-stage concurrent pipeline:
            //    Stage 1: Channel.CreateBounded<int>(3) (backpressure on 12 items!)
            //    Stage 2: Channel.CreateUnbounded<string>()
            Channel<int> stage1 = Channel.CreateBounded<int>(3);
            Channel<string> stage2 = Channel.CreateUnbounded<string>();

            Task producer = Task.Run(async () =>
            {
                for (int i = 1; i <= 12; i++)
                {
                    await stage1.Writer.WriteAsync(i);
                }
                stage1.Writer.Complete();
            });

            Task transformer = Task.Run(async () =>
            {
                while (await stage1.Reader.WaitToReadAsync())
                {
                    while (stage1.Reader.TryRead(out int val))
                    {
                        string label = "k" + val.ToString("D2") + "=" + (val * val);
                        await stage2.Writer.WriteAsync(label);
                    }
                }
                stage2.Writer.Complete();
            });

            var received = new List<string>();
            int sumOfSquares = 0;
            bool closedCaughtOnRead = false;
            Task consumer = Task.Run(async () =>
            {
                while (true)
                {
                    try
                    {
                        string item = await stage2.Reader.ReadAsync();
                        received.Add(item);
                        int eq = item.IndexOf('=');
                        int sq = int.Parse(item.Substring(eq + 1));
                        sumOfSquares += sq;
                    }
                    catch (ChannelClosedException)
                    {
                        closedCaughtOnRead = true;
                        break;
                    }
                }
            });

            await Task.WhenAll(new Task[] { producer, transformer, consumer });
            await stage1.Reader.Completion;
            await stage2.Reader.Completion;

            Console.WriteLine("received_count=" + received.Count);
            Console.WriteLine("sum_of_squares=" + sumOfSquares);
            Console.WriteLine("closed_on_read=" + closedCaughtOnRead);
            Console.WriteLine("items=" + string.Join("|", received));
            Console.WriteLine("stage1_done=" + stage1.Reader.Completion.IsCompletedSuccessfully);
            Console.WriteLine("stage2_done=" + stage2.Reader.Completion.IsCompletedSuccessfully);

            // 3. TryWrite / TryComplete / Complete on closed channel + canceled ReadAsync
            bool tryWriteClosed = stage1.Writer.TryWrite(999);
            bool tryCompleteAgain = stage1.Writer.TryComplete();
            bool completeAgainCaught = false;
            try
            {
                stage1.Writer.Complete();
            }
            catch (ChannelClosedException)
            {
                completeAgainCaught = true;
            }
            Console.WriteLine("closed_writer=" + tryWriteClosed + "," + tryCompleteAgain + "," + completeAgainCaught);

            Channel<int> cancelChan = Channel.CreateUnbounded<int>();
            using (var cts = new CancellationTokenSource())
            {
                ValueTask<int> pendingRead = cancelChan.Reader.ReadAsync(cts.Token);
                cts.Cancel();
                bool readCanceled = false;
                try
                {
                    await pendingRead;
                }
                catch (OperationCanceledException)
                {
                    readCanceled = true;
                }
                Console.WriteLine("read_async_canceled=" + readCanceled);
            }

            return (received.Count == 12 && sumOfSquares == 650 && closedCaughtOnRead && completeAgainCaught) ? 0 : 1;
        }
    }
}
"#;

#[test]
fn ac_diff_03_bounded_and_unbounded_channels_pipeline_debug_and_release()
-> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();

    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "AcDiff03ChannelsPipeline",
            AC_DIFF_03_CHANNELS_PIPELINE_CS,
            config,
        )?;
        assert_differential_parity(&outcome);
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert!(outcome.forge_stdout.contains("bad_capacity_caught=True"));
        assert!(outcome.forge_stdout.contains("received_count=12"));
        assert!(outcome.forge_stdout.contains("sum_of_squares=650"));
        assert!(outcome.forge_stdout.contains("closed_on_read=True"));
        assert!(outcome.forge_stdout.contains("stage1_done=True"));
        assert!(outcome.forge_stdout.contains("stage2_done=True"));
        assert!(
            outcome
                .forge_stdout
                .contains("closed_writer=False,False,True")
        );
        assert!(outcome.forge_stdout.contains("read_async_canceled=True"));
    }

    Ok(())
}
