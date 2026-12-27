//! Automated `.NET 10 LTS` vs `ForgeCLR` Debug + Release differential test suite for
//! Phase 27C:
//!
//! 1. `diff_27c_01_periodic_timer_and_activity_tracing`:
//!    - `System.Threading.PeriodicTimer`: argument validation (`TimeSpan.Zero` / negative ->
//!      `ArgumentOutOfRangeException`), `Period` get/set, 3 real monotonic ticks returning
//!      `true`, `Dispose()` returning `false` cleanly (including waking a pending waiter),
//!      and `CancellationToken` cancellation throwing `OperationCanceledException` both
//!      pre-canceled and mid-wait.
//!    - W3C distributed tracing (`System.Diagnostics.ActivitySource`, `Activity`,
//!      `ActivityListener`, `ActivityEvent`, `ActivityTraceId`, `ActivitySpanId`,
//!      `ActivityKind`, `ActivityStatusCode`, `ActivitySamplingResult`): listener filtering
//!      (`ShouldListenTo`), sampling (`Sample` -> `AllDataAndRecorded`), started/stopped
//!      callbacks, parent/child `Activity.Current` stack, W3C `TraceId` inheritance,
//!      `ParentSpanId == parent.SpanId`, `Id` format (`00-<traceId>-<spanId>-01`), fluent
//!      `SetTag`/`GetTagItem`/`Tags`, `AddEvent`/`Events`, `SetStatus`/`StatusDescription`,
//!      `Duration`, and exact `Activity.Current` restoration on `Dispose()`.
//! 2. `diff_27c_02_concurrent_collections_and_loopback_client_websocket`:
//!    - Multi-threaded `ConcurrentQueue<int>`, `ConcurrentBag<int>`, and bounded
//!      `BlockingCollection<int>(boundedCapacity: 4)` producer/consumer with real
//!      backpressure, `GetConsumingEnumerable()`, `CompleteAdding()`, `TryAdd`/`TryTake`,
//!      `ToArray()`, `foreach` + LINQ, and exception parity.
//!    - Pure-safe `127.0.0.1:0` loopback RFC 6455 echo server (in Rust harness) validating
//!      identical behavior between Microsoft `.NET 10` `ClientWebSocket` and `ForgeCLR`
//!      `ClientWebSocket` across `ConnectAsync`, text & binary `SendAsync`/`ReceiveAsync`
//!      (including server-initiated RFC 6455 Ping -> automatic Pong!), and clean
//!      `CloseAsync(WebSocketCloseStatus.NormalClosure, "bye")` handshake in both Debug
//!      and Release builds.

#![forbid(unsafe_code)]

use std::error::Error;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use forge_differential::{BuildConfiguration, DifferentialRunner};

#[allow(clippy::many_single_char_names)]
fn sha1_rfc6455(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let compress = |h: &mut [u32; 5], block: &[u8]| {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    };
    let full = data.len() / 64;
    for b in 0..full {
        compress(&mut h, &data[b * 64..(b + 1) * 64]);
    }
    let rem = &data[full * 64..];
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total = if rem.len() < 56 { 64 } else { 128 };
    tail[total - 8..total].copy_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    compress(&mut h, &tail[..64]);
    if total == 128 {
        compress(&mut h, &tail[64..128]);
    }
    let mut out = [0u8; 20];
    for (i, w) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

fn base64_encode_rfc6455(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0u32, u32::from);
        let b2 = chunk.get(2).copied().map_or(0u32, u32::from);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn compute_sec_websocket_accept(client_key: &str) -> String {
    let combined = format!("{}258EAFA5-E914-47DA-95CA-C5AB0DC85B11", client_key.trim());
    base64_encode_rfc6455(&sha1_rfc6455(combined.as_bytes()))
}

const DIFF_27C_01_TIMER_AND_ACTIVITY_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace Phase27CTimerAndActivityDiff
{
    public static class Program
    {
        private static bool IsLowerHex(string s, int expectedLen)
        {
            if (s == null || s.Length != expectedLen)
            {
                return false;
            }
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
                if (!ok)
                {
                    return false;
                }
            }
            return true;
        }

        public static async Task<int> Main()
        {
            // =================================================================
            // 1. System.Threading.PeriodicTimer
            // =================================================================
            int timerExMask = 0;
            try { using (var _ = new PeriodicTimer(TimeSpan.Zero)) { } }
            catch (ArgumentOutOfRangeException) { timerExMask |= 1 << 0; }
            try { using (var _ = new PeriodicTimer(TimeSpan.FromMilliseconds(-5))) { } }
            catch (ArgumentOutOfRangeException) { timerExMask |= 1 << 1; }

            int ticks = 0;
            bool afterDisposeResult;
            long initialMs;
            long updatedMs;
            using (PeriodicTimer pt = new PeriodicTimer(TimeSpan.FromMilliseconds(15)))
            {
                initialMs = (long)pt.Period.TotalMilliseconds;
                try { pt.Period = TimeSpan.Zero; }
                catch (ArgumentOutOfRangeException) { timerExMask |= 1 << 2; }

                pt.Period = TimeSpan.FromMilliseconds(12);
                updatedMs = (long)pt.Period.TotalMilliseconds;

                while (ticks < 3 && await pt.WaitForNextTickAsync())
                {
                    ticks++;
                }

                // Dispose wakes a pending waiter cleanly with false
                using (PeriodicTimer pt2 = new PeriodicTimer(TimeSpan.FromSeconds(10)))
                {
                    ValueTask<bool> pendingWait = pt2.WaitForNextTickAsync();
                    pt2.Dispose();
                    bool pendingOutcome = await pendingWait;
                    if (!pendingOutcome)
                    {
                        timerExMask |= 1 << 3;
                    }
                }

                pt.Dispose();
                afterDisposeResult = await pt.WaitForNextTickAsync();
            }

            // Pre-canceled and mid-wait CancellationToken cancellation
            using (PeriodicTimer ptCancel = new PeriodicTimer(TimeSpan.FromSeconds(10)))
            {
                using (CancellationTokenSource preCts = new CancellationTokenSource())
                {
                    preCts.Cancel();
                    try
                    {
                        await ptCancel.WaitForNextTickAsync(preCts.Token);
                    }
                    catch (OperationCanceledException)
                    {
                        timerExMask |= 1 << 4;
                    }
                }

                using (CancellationTokenSource midCts = new CancellationTokenSource())
                {
                    midCts.CancelAfter(20);
                    try
                    {
                        await ptCancel.WaitForNextTickAsync(midCts.Token);
                    }
                    catch (OperationCanceledException)
                    {
                        timerExMask |= 1 << 5;
                    }
                }
            }

            Console.WriteLine(
                "timer:init=" + initialMs + "|upd=" + updatedMs
                + "|ticks=" + ticks
                + "|afterDispose=" + afterDisposeResult
                + "|mask=" + timerExMask);

            // =================================================================
            // 2. W3C ActivitySource / Activity / ActivityListener / ActivityEvent
            // =================================================================
            List<string> lifecycle = new List<string>();
            using (ActivitySource src = new ActivitySource("Forge.Orders", "2.1.0"))
            using (ActivitySource ignoredSrc = new ActivitySource("Other.Service", "1.0.0"))
            {
                bool beforeListenerNull = src.StartActivity("unobserved") == null;
                bool currentInitiallyNull = Activity.Current == null;

                using (ActivityListener listener = new ActivityListener())
                {
                    listener.ShouldListenTo = s => s.Name == "Forge.Orders";
                    listener.Sample = (ref ActivityCreationOptions<ActivityContext> _) =>
                        ActivitySamplingResult.AllDataAndRecorded;
                    listener.ActivityStarted = a => lifecycle.Add("start:" + a.OperationName);
                    listener.ActivityStopped = a => lifecycle.Add("stop:" + a.OperationName);
                    ActivitySource.AddActivityListener(listener);

                    bool ignoredStillNull = ignoredSrc.StartActivity("skip") == null;

                    bool parentTraceOk;
                    bool parentSpanOk;
                    bool parentIdOk;
                    bool parentRootSpanZero;
                    bool childInheritsTrace;
                    bool childParentSpanMatches;
                    bool childDifferentSpan;
                    bool childIdOk;
                    bool childParentRefOk;
                    bool currentDuringParent;
                    bool currentDuringChild;
                    bool currentRestoredToParent;
                    bool currentRestoredToNull;
                    string parentSummary;
                    string childSummary;
                    bool parentDurationNonNeg;

                    Activity capturedParent = null;
                    using (Activity parent = src.StartActivity("http.request", ActivityKind.Server))
                    {
                        capturedParent = parent;
                        currentDuringParent = object.ReferenceEquals(Activity.Current, parent);
                        string pTrace = parent.TraceId.ToString();
                        string pSpan = parent.SpanId.ToString();
                        string pParentSpan = parent.ParentSpanId.ToString();

                        parentTraceOk = IsLowerHex(pTrace, 32) && pTrace != "00000000000000000000000000000000";
                        parentSpanOk = IsLowerHex(pSpan, 16) && pSpan != "0000000000000000";
                        parentRootSpanZero = pParentSpan == "0000000000000000";
                        parentIdOk = parent.Id == ("00-" + pTrace + "-" + pSpan + "-01");

                        parent.SetTag("http.method", "POST")
                              .SetTag("http.status", 201)
                              .AddEvent(new ActivityEvent("auth.verified"))
                              .SetStatus(ActivityStatusCode.Ok, "ignored-for-ok");

                        using (Activity child = src.StartActivity("db.insert", ActivityKind.Client))
                        {
                            currentDuringChild = object.ReferenceEquals(Activity.Current, child);
                            childParentRefOk = object.ReferenceEquals(child.Parent, parent);
                            childInheritsTrace = child.TraceId == parent.TraceId
                                && child.TraceId.ToString() == pTrace;
                            childParentSpanMatches = child.ParentSpanId == parent.SpanId
                                && child.ParentSpanId.ToString() == pSpan;
                            childDifferentSpan = child.SpanId != parent.SpanId
                                && IsLowerHex(child.SpanId.ToString(), 16);
                            childIdOk = child.Id == ("00-" + child.TraceId.ToString() + "-" + child.SpanId.ToString() + "-01");

                            child.DisplayName = "INSERT orders";
                            child.SetTag("db.system", "forge-wal")
                                 .SetTag("temp.tag", "drop-me")
                                 .SetTag("temp.tag", null)
                                 .SetStatus(ActivityStatusCode.Error, "timeout")
                                 .AddEvent(new ActivityEvent("retry.1"))
                                 .AddEvent(new ActivityEvent("retry.2"));

                            string childTags = string.Join(",", child.Tags.Select(kv => kv.Key + "=" + kv.Value));
                            string childEvents = string.Join(",", child.Events.Select(e => e.Name));
                            childSummary = child.OperationName + "|" + child.DisplayName
                                + "|" + child.Kind + "|" + child.Status + "|" + child.StatusDescription
                                + "|tag=" + child.GetTagItem("db.system")
                                + "|dropped=" + (child.GetTagItem("temp.tag") == null)
                                + "|tags=" + childTags
                                + "|events=" + childEvents;
                        }

                        currentRestoredToParent = object.ReferenceEquals(Activity.Current, parent);
                        string parentTags = string.Join(",", parent.Tags.Select(kv => kv.Key + "=" + kv.Value));
                        string parentEvents = string.Join(",", parent.Events.Select(e => e.Name));
                        parentSummary = parent.OperationName + "|" + parent.Kind
                            + "|" + parent.Status + "|descNull=" + (parent.StatusDescription == null)
                            + "|m=" + parent.GetTagItem("http.method")
                            + "|s=" + parent.GetTagItem("http.status")
                            + "|tags=" + parentTags
                            + "|events=" + parentEvents;
                    }

                    currentRestoredToNull = Activity.Current == null;
                    parentDurationNonNeg = capturedParent.Duration >= TimeSpan.Zero;

                    Console.WriteLine(
                        "act:src=" + src.Name + ":" + src.Version
                        + "|pre=" + beforeListenerNull + ":" + currentInitiallyNull + ":" + ignoredStillNull
                        + "|pW3c=" + parentTraceOk + ":" + parentSpanOk + ":" + parentRootSpanZero + ":" + parentIdOk
                        + "|cW3c=" + childInheritsTrace + ":" + childParentSpanMatches + ":" + childDifferentSpan + ":" + childIdOk + ":" + childParentRefOk
                        + "|cur=" + currentDuringParent + ":" + currentDuringChild + ":" + currentRestoredToParent + ":" + currentRestoredToNull
                        + "|dur=" + parentDurationNonNeg
                        + "|life=" + string.Join(",", lifecycle));
                    Console.WriteLine("act-p:" + parentSummary);
                    Console.WriteLine("act-c:" + childSummary);
                }

                bool afterDisposeListenerNull = src.StartActivity("after-listener-disposed") == null;
                Console.WriteLine("act-after:" + afterDisposeListenerNull);
            }

            return 0;
        }
    }
}
"#;

const DIFF_27C_02_CONCURRENT_AND_WS_CS_TEMPLATE: &str = r#"using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net.WebSockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Phase27CConcurrentAndWsDiff
{
    public static class Program
    {
        private const int WsPort = __WS_PORT__;

        public static async Task<int> Main()
        {
            // =================================================================
            // 1. Multi-threaded ConcurrentQueue<int>
            // =================================================================
            ConcurrentQueue<int> cq = new ConcurrentQueue<int>();
            bool cqInitEmpty = cq.IsEmpty;
            bool cqEmptyDeq = cq.TryDequeue(out int cqEmptyVal);
            bool cqEmptyPeek = cq.TryPeek(out int cqEmptyPeekVal);

            Task[] qTasks = new Task[4];
            for (int w = 0; w < 4; w++)
            {
                int worker = w;
                qTasks[w] = Task.Run(() =>
                {
                    int start = worker * 25 + 1;
                    for (int i = 0; i < 25; i++)
                    {
                        cq.Enqueue(start + i);
                    }
                });
            }
            await Task.WhenAll(qTasks);

            int cqCountAfter = cq.Count;
            bool cqIsEmptyAfter = cq.IsEmpty;
            int cqSumLinq = cq.Sum();
            int[] cqArr = cq.ToArray().Order().ToArray();
            int cqMin = cqArr[0];
            int cqMax = cqArr[cqArr.Length - 1];

            int cqDrainedCount = 0;
            int cqDrainedSum = 0;
            while (cq.TryDequeue(out int v))
            {
                cqDrainedCount++;
                cqDrainedSum += v;
            }

            ConcurrentQueue<int> cqFromSeq = new ConcurrentQueue<int>(new[] { 10, 20, 30 });
            bool cqFromPeek = cqFromSeq.TryPeek(out int cqFirst);
            string cqFromOrder = string.Join(",", cqFromSeq);
            cqFromSeq.Clear();

            Console.WriteLine(
                "cq:init=" + cqInitEmpty + ":" + cqEmptyDeq + ":" + cqEmptyVal + ":" + cqEmptyPeek + ":" + cqEmptyPeekVal
                + "|cnt=" + cqCountAfter + ":" + cqIsEmptyAfter + "|sum=" + cqSumLinq
                + "|rng=" + cqMin + ".." + cqMax
                + "|drain=" + cqDrainedCount + ":" + cqDrainedSum + ":" + cq.IsEmpty
                + "|seq=" + cqFromPeek + ":" + cqFirst + ":" + cqFromOrder + ":clr=" + cqFromSeq.Count);

            // =================================================================
            // 2. Multi-threaded ConcurrentBag<int>
            // =================================================================
            ConcurrentBag<int> bag = new ConcurrentBag<int>();
            bool bagInitEmpty = bag.IsEmpty;
            bool bagEmptyTake = bag.TryTake(out int bagEmptyVal);

            Task[] bTasks = new Task[4];
            for (int w = 0; w < 4; w++)
            {
                int worker = w;
                bTasks[w] = Task.Run(() =>
                {
                    int start = worker * 20 + 1;
                    for (int i = 0; i < 20; i++)
                    {
                        bag.Add(start + i);
                    }
                });
            }
            await Task.WhenAll(bTasks);

            int bagCount = bag.Count;
            bool bagPeekOk = bag.TryPeek(out int _);
            int bagLinqSum = bag.Sum();
            int[] bagSorted = bag.ToArray().Order().ToArray();

            int bagDrainedCount = 0;
            int bagDrainedSum = 0;
            while (bag.TryTake(out int bv))
            {
                bagDrainedCount++;
                bagDrainedSum += bv;
            }

            ConcurrentBag<int> bagFromSeq = new ConcurrentBag<int>(new[] { 7, 3, 9 });
            string bagSeqSorted = string.Join(",", bagFromSeq.Order());
            bagFromSeq.Clear();

            Console.WriteLine(
                "bag:init=" + bagInitEmpty + ":" + bagEmptyTake + ":" + bagEmptyVal
                + "|cnt=" + bagCount + ":" + bagPeekOk + "|sum=" + bagLinqSum
                + "|rng=" + bagSorted[0] + ".." + bagSorted[bagSorted.Length - 1]
                + "|drain=" + bagDrainedCount + ":" + bagDrainedSum + ":" + bag.IsEmpty
                + "|seq=" + bagSeqSorted + ":clr=" + bagFromSeq.Count);

            // =================================================================
            // 3. Multi-threaded Bounded BlockingCollection<int>(capacity: 4)
            // =================================================================
            int bcExMask = 0;
            try { using (var _ = new BlockingCollection<int>(0)) { } }
            catch (ArgumentOutOfRangeException) { bcExMask |= 1 << 0; }
            try { using (var _ = new BlockingCollection<int>(-3)) { } }
            catch (ArgumentOutOfRangeException) { bcExMask |= 1 << 1; }

            List<int> consumed = new List<int>();
            int bcCap;
            bool bcAddingDone;
            bool bcCompleted;
            bool bcTryTakeAfterDone;
            int bcTryTakeOut;
            using (BlockingCollection<int> bc = new BlockingCollection<int>(4))
            {
                bcCap = bc.BoundedCapacity;
                Task producer = Task.Run(() =>
                {
                    for (int i = 1; i <= 20; i++)
                    {
                        bc.Add(i);
                    }
                    bc.CompleteAdding();
                    try { bc.Add(999); }
                    catch (InvalidOperationException) { Interlocked.Add(ref bcExMask, 1 << 2); }
                });

                foreach (int item in bc.GetConsumingEnumerable())
                {
                    consumed.Add(item);
                }

                await producer;
                bcAddingDone = bc.IsAddingCompleted;
                bcCompleted = bc.IsCompleted;
                bcTryTakeAfterDone = bc.TryTake(out bcTryTakeOut);
                try { int _ = bc.Take(); }
                catch (InvalidOperationException) { bcExMask |= 1 << 3; }

                using (CancellationTokenSource cts = new CancellationTokenSource())
                {
                    cts.Cancel();
                    try { int _ = bc.Take(cts.Token); }
                    catch (OperationCanceledException) { bcExMask |= 1 << 4; }
                }
            }

            // TryAdd on full bounded collection returns false
            bool fullTryAdd;
            using (BlockingCollection<int> fullBc = new BlockingCollection<int>(2))
            {
                fullBc.Add(1);
                fullBc.Add(2);
                fullTryAdd = fullBc.TryAdd(3);
            }

            Console.WriteLine(
                "bc:cap=" + bcCap + "|done=" + bcAddingDone + ":" + bcCompleted
                + "|items=" + string.Join(",", consumed)
                + "|afterTake=" + bcTryTakeAfterDone + ":" + bcTryTakeOut
                + "|fullTryAdd=" + fullTryAdd
                + "|ex=" + bcExMask);

            // =================================================================
            // 4. Loopback RFC 6455 ClientWebSocket (Text, Binary + Ping/Pong, Close)
            // =================================================================
            using (ClientWebSocket ws = new ClientWebSocket())
            {
                WebSocketState s0 = ws.State;
                Uri uri = new Uri("ws://127.0.0.1:" + WsPort + "/echo");
                await ws.ConnectAsync(uri, CancellationToken.None);
                WebSocketState s1 = ws.State;

                // Text echo
                byte[] textOut = Encoding.UTF8.GetBytes("Hello FORGE 27C!");
                await ws.SendAsync(
                    new ArraySegment<byte>(textOut),
                    WebSocketMessageType.Text,
                    true,
                    CancellationToken.None);

                byte[] recvBuf = new byte[256];
                WebSocketReceiveResult r1 = await ws.ReceiveAsync(
                    new ArraySegment<byte>(recvBuf),
                    CancellationToken.None);
                string echoedText = Encoding.UTF8.GetString(recvBuf, 0, r1.Count);

                // Binary echo (server also sends a Ping before echoing binary, verifying auto-Pong!)
                byte[] binOut = new byte[] { 10, 20, 30, 40, 255 };
                await ws.SendAsync(
                    new ArraySegment<byte>(binOut),
                    WebSocketMessageType.Binary,
                    true,
                    CancellationToken.None);

                WebSocketReceiveResult r2 = await ws.ReceiveAsync(
                    new ArraySegment<byte>(recvBuf),
                    CancellationToken.None);
                List<string> binHex = new List<string>();
                for (int i = 0; i < r2.Count; i++)
                {
                    binHex.Add(recvBuf[i].ToString());
                }

                // Clean RFC 6455 NormalClosure handshake
                await ws.CloseAsync(
                    WebSocketCloseStatus.NormalClosure,
                    "bye",
                    CancellationToken.None);
                WebSocketState s2 = ws.State;

                Console.WriteLine(
                    "ws:states=" + s0 + "->" + s1 + "->" + s2
                    + "|text=" + r1.MessageType + ":" + r1.EndOfMessage + ":" + r1.Count + ":" + echoedText
                    + "|bin=" + r2.MessageType + ":" + r2.EndOfMessage + ":" + r2.Count + ":" + string.Join(",", binHex)
                    + "|close=" + ws.CloseStatus.HasValue + ":" + ws.CloseStatus.Value + ":" + ws.CloseStatusDescription);
            }

            return 0;
        }
    }
}
"#;

/// Pure-safe minimal RFC 6455 loopback echo server used to verify identical WebSocket
/// wire behavior between Microsoft `.NET 10` `ClientWebSocket` and `ForgeCLR`.
fn encode_server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x80 | (opcode & 0x0F));
    let len = payload.len();
    if let Ok(len_u8) = u8::try_from(len)
        && len_u8 <= 125
    {
        out.push(len_u8);
    } else if let Ok(len_u16) = u16::try_from(len) {
        out.push(126);
        out.extend_from_slice(&len_u16.to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

fn read_exact_or_eof(stream: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<bool> {
    let mut off = 0usize;
    while off < buf.len() {
        match stream.read(&mut buf[off..]) {
            Ok(0) => return Ok(false),
            Ok(n) => off += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

#[allow(clippy::too_many_lines)]
fn handle_ws_client(mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_nodelay(true);

    // 1. Read HTTP/1.1 Upgrade request
    let mut req_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    let header_end = loop {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                req_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
                if req_buf.len() > 8192 {
                    return;
                }
            }
        }
    };

    let req_str = String::from_utf8_lossy(&req_buf[..header_end]);
    let mut sec_key = None;
    for line in req_str.split("\r\n") {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("sec-websocket-key")
        {
            sec_key = Some(v.trim().to_owned());
        }
    }
    let Some(key) = sec_key else {
        return;
    };
    let accept = compute_sec_websocket_accept(&key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if stream.write_all(resp.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    // 2. Serve RFC 6455 frames until Close handshake completes
    loop {
        let mut hdr = [0u8; 2];
        match read_exact_or_eof(&mut stream, &mut hdr) {
            Ok(true) => {}
            _ => return,
        }
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let len7 = hdr[1] & 0x7F;
        let payload_len = match len7 {
            0..=125 => usize::from(len7),
            126 => {
                let mut ext = [0u8; 2];
                if !matches!(read_exact_or_eof(&mut stream, &mut ext), Ok(true)) {
                    return;
                }
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                if !matches!(read_exact_or_eof(&mut stream, &mut ext), Ok(true)) {
                    return;
                }
                usize::try_from(u64::from_be_bytes(ext)).unwrap_or(0)
            }
            _ => return,
        };
        let mask = if masked {
            let mut m = [0u8; 4];
            if !matches!(read_exact_or_eof(&mut stream, &mut m), Ok(true)) {
                return;
            }
            Some(m)
        } else {
            None
        };
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 && !matches!(read_exact_or_eof(&mut stream, &mut payload), Ok(true)) {
            return;
        }
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i & 3];
            }
        }

        match opcode {
            0x1 => {
                // Text frame: echo with "ECHO:" prefix
                let mut reply = b"ECHO:".to_vec();
                reply.extend_from_slice(&payload);
                let frame = encode_server_frame(0x1, &reply);
                if stream.write_all(&frame).is_err() || stream.flush().is_err() {
                    return;
                }
            }
            0x2 => {
                // Binary frame: first send a Ping to exercise automatic Pong handling, then echo!
                let ping = encode_server_frame(0x9, b"hb");
                if stream.write_all(&ping).is_err() || stream.flush().is_err() {
                    return;
                }
                let reply = encode_server_frame(0x2, &payload);
                if stream.write_all(&reply).is_err() || stream.flush().is_err() {
                    return;
                }
            }
            0xA => {
                // Client Pong received; continue loop.
            }
            0x8 => {
                // Close frame: echo back identical Close status + description and end cleanly.
                let close_ack = encode_server_frame(0x8, &payload);
                let _ = stream.write_all(&close_ack);
                let _ = stream.flush();
                return;
            }
            _ => return,
        }
    }
}

#[test]
fn diff_27c_01_periodic_timer_and_activity_tracing() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "Phase27CTimerAndActivityDiff",
            DIFF_27C_01_TIMER_AND_ACTIVITY_CS,
            cfg,
        )?;
        assert!(
            outcome.matched,
            "diff_27c_01 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
            outcome.dotnet_exit_code,
            outcome.dotnet_stdout,
            outcome.forge_exit_code,
            outcome.forge_stdout,
            outcome.forge_cli_exit_code,
            outcome.forge_cli_stdout,
            outcome.forge_cli_stderr
        );
    }
    Ok(())
}

#[test]
fn diff_27c_02_concurrent_collections_and_loopback_client_websocket() -> Result<(), Box<dyn Error>>
{
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv_handle = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    handle_ws_client(stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let csharp_src =
        DIFF_27C_02_CONCURRENT_AND_WS_CS_TEMPLATE.replace("__WS_PORT__", &port.to_string());
    let runner = DifferentialRunner::new();
    let mut test_res: Result<(), Box<dyn Error>> = Ok(());
    for cfg in BuildConfiguration::all() {
        match runner.compare_csharp_source("Phase27CConcurrentAndWsDiff", &csharp_src, cfg) {
            Ok(outcome) => {
                if !outcome.matched {
                    test_res = Err(format!(
                        "diff_27c_02 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
                        outcome.dotnet_exit_code,
                        outcome.dotnet_stdout,
                        outcome.forge_exit_code,
                        outcome.forge_stdout,
                        outcome.forge_cli_exit_code,
                        outcome.forge_cli_stdout,
                        outcome.forge_cli_stderr
                    )
                    .into());
                    break;
                }
            }
            Err(e) => {
                test_res = Err(Box::new(e));
                break;
            }
        }
    }

    stop.store(true, Ordering::Release);
    let _ = srv_handle.join();
    test_res
}
