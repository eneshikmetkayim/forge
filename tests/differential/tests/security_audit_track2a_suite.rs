//! Security Audit Remediation — Track 2A end-to-end regression & `.NET 10 LTS` differential
//! verification suite covering `F-01`, `F-02`, `F-03`, `F-05`, `F-06`, `F-07`, `F-08`, `F-12`,
//! and `F-13`.

#![forbid(unsafe_code)]

use forge_clr::{
    ExecutionConfig, ExecutionMode, ForgeClrRuntime, ManagedAssembly, OptLevel, PInvokePolicy,
    TieredConfig,
};
use forge_differential::{BuildConfiguration, DifferentialRunner};
use forge_foundation::{ErrorDomain, ForgeError, Result};

const F01_TCP_LOOPBACK_CS: &str = r#"using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace AuditTrack2AF01
{
    public static class Program
    {
        public static int Main()
        {
            int mask = 0;

            // 1. All synchronous & asynchronous TcpClient overloads reject non-loopback IPv4/IPv6
            try { using var c = new TcpClient("8.8.8.8", 80); }
            catch (SocketException) { mask |= 1 << 0; }

            try { using var c = new TcpClient(); c.Connect("192.168.1.1", 80); }
            catch (SocketException) { mask |= 1 << 1; }

            try { using var c = new TcpClient(); c.Connect(IPAddress.Parse("8.8.8.8"), 80); }
            catch (SocketException) { mask |= 1 << 2; }

            try { using var c = new TcpClient(); c.Connect(new IPEndPoint(IPAddress.Parse("192.168.1.1"), 80)); }
            catch (SocketException) { mask |= 1 << 3; }

            try { using var c = new TcpClient(); c.Connect(IPAddress.Parse("2001:4860:4860::8888"), 80); }
            catch (SocketException) { mask |= 1 << 4; }

            try { using var c = new TcpClient(); c.ConnectAsync("8.8.8.8", 80).GetAwaiter().GetResult(); }
            catch (SocketException) { mask |= 1 << 5; }

            try { using var c = new TcpClient(); c.ConnectAsync(IPAddress.Parse("2001:4860:4860::8888"), 80).GetAwaiter().GetResult(); }
            catch (SocketException) { mask |= 1 << 6; }

            // 2. Valid loopback 127.0.0.1 succeeds across constructor, Connect(IPAddress), Connect(IPEndPoint), ConnectAsync
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;

            var server = new Thread(() =>
            {
                for (int i = 0; i < 4; i++)
                {
                    using var accepted = listener.AcceptTcpClient();
                }
            });
            server.Start();

            using (var c1 = new TcpClient("127.0.0.1", port))
            {
                if (c1.Connected) mask |= 1 << 7;
            }
            using (var c2 = new TcpClient())
            {
                c2.Connect(IPAddress.Loopback, port);
                if (c2.Connected) mask |= 1 << 8;
            }
            using (var c3 = new TcpClient())
            {
                c3.Connect(new IPEndPoint(IPAddress.Loopback, port));
                if (c3.Connected) mask |= 1 << 9;
            }
            using (var c4 = new TcpClient())
            {
                c4.ConnectAsync("127.0.0.1", port).GetAwaiter().GetResult();
                if (c4.Connected) mask |= 1 << 10;
            }

            server.Join();
            listener.Stop();

            Console.WriteLine("f01_mask=" + mask);
            return mask == ((1 << 11) - 1) ? 0 : 1;
        }
    }
}
"#;

const F02_PINVOKE_POLICY_CS: &str = r#"using System;
using System.Runtime.InteropServices;

namespace AuditTrack2AF02
{
    public static class Program
    {
        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentProcessId();

        public static int Main()
        {
            uint pid = GetCurrentProcessId();
            Console.WriteLine("pid_nonzero=" + (pid > 0 ? 1 : 0));
            return pid > 0 ? 0 : 1;
        }
    }
}
"#;

const F03_MULTIWORKER_GC_STRESS_CS: &str = r#"using System;
using System.Threading;

namespace AuditTrack2AF03Stress
{
    public sealed class Box
    {
        public string Tag;
        public int Value;
        public Box(string tag, int value) { Tag = tag; Value = value; }
    }

    public static class Program
    {
        public static int Main()
        {
            // Part A: 4 concurrent workers allocating far more total objects than max_heap_objects (512)
            int workerCount = 4;
            int[] sums = new int[workerCount];
            Thread[] workers = new Thread[workerCount];

            for (int w = 0; w < workerCount; w++)
            {
                int id = w;
                workers[w] = new Thread(() =>
                {
                    Box pinnedLocal = new Box("worker-" + id, id * 100);
                    int acc = 0;
                    for (int i = 0; i < 400; i++)
                    {
                        // Allocate temporary unreachable objects + strings + byte arrays
                        var tmp = new Box("temp-" + i, i);
                        byte[] scratch = new byte[64];
                        scratch[0] = (byte)(i & 0xFF);
                        acc += tmp.Value + scratch[0];
                    }
                    // Verify private stack-only object survived every GC cycle!
                    if (pinnedLocal.Tag == ("worker-" + id) && pinnedLocal.Value == id * 100)
                    {
                        sums[id] = acc + 1;
                    }
                });
                workers[w].Start();
            }

            for (int w = 0; w < workerCount; w++)
            {
                workers[w].Join();
            }

            // Part B: Parked worker holding stack-only live root during Sleep & Monitor.Wait
            object gate = new object();
            bool ready = false;
            bool released = false;
            string survived = "";

            Thread waiter = new Thread(() =>
            {
                Box secret = new Box("parked-live-root", 777);
                Thread.Sleep(15);
                lock (gate)
                {
                    ready = true;
                    Monitor.Pulse(gate);
                    while (!released)
                    {
                        Monitor.Wait(gate);
                    }
                }
                survived = secret.Tag + ":" + secret.Value;
            });
            waiter.Start();

            lock (gate)
            {
                while (!ready)
                {
                    Monitor.Wait(gate);
                }
            }

            // Force repeated allocations + explicit GC.Collect while waiter is parked in Monitor.Wait
            for (int i = 0; i < 250; i++)
            {
                _ = new Box("garbage-" + i, i);
            }
            GC.Collect();

            lock (gate)
            {
                released = true;
                Monitor.Pulse(gate);
            }
            waiter.Join();

            bool allOk = survived == "parked-live-root:777";
            for (int w = 0; w < workerCount; w++)
            {
                if (sums[w] <= 0) allOk = false;
            }
            Console.WriteLine("f03_ok=" + (allOk ? 1 : 0) + "|survived=" + survived);
            return allOk ? 0 : 1;
        }
    }
}
"#;

const F05_INFINITE_LOOP_CS: &str = r"namespace AuditTrack2AF05Inf
{
    public static class Program
    {
        public static int Spin(int seed)
        {
            int x = seed;
            while (x >= 0)
            {
                x = (x + 1) & 0x7FFF;
            }
            return x;
        }

        public static int Main()
        {
            // Call twice with a safe negative seed? No: call directly with 1 to hit infinite loop!
            return Spin(1);
        }
    }
}
";

const F05_HOT_INFINITE_LOOP_CS: &str = r"namespace AuditTrack2AF05HotInf
{
    public static class Program
    {
        public static int Work(int n)
        {
            int acc = 0;
            if (n < 0)
            {
                while (acc >= 0)
                {
                    acc = (acc + 1) & 0x7FFF;
                }
            }
            for (int i = 0; i < n; i++)
            {
                acc += i;
            }
            return acc;
        }

        public static int Main()
        {
            // Warm up past hot_call_threshold=2 so Work promotes to Tier 1 / Tier 2 JIT!
            int s = Work(5) + Work(5) + Work(5);
            // Now invoke the JIT-compiled infinite loop!
            return s + Work(-1);
        }
    }
}
";

const F05_TIERED_CUMULATIVE_BUDGET_CS: &str = r"namespace AuditTrack2AF05Cumul
{
    public static class Program
    {
        public static int LoopStep(int iters)
        {
            int sum = 0;
            for (int i = 0; i < iters; i++)
            {
                sum += (i & 7);
            }
            return sum;
        }

        public static int Main()
        {
            int total = 0;
            // Repeatedly invoke hot JIT method so cumulative steps across transitions exceed 2000
            for (int r = 0; r < 100; r++)
            {
                total += LoopStep(50);
            }
            return total;
        }
    }
}
";

const F06_F12_RESOURCE_BOUNDS_CS: &str = r#"using System;
using System.Security.Cryptography;

namespace AuditTrack2AF06F12
{
    public static class Program
    {
        public static int Main()
        {
            int mask = 0;
            var rng = new Random(123);
            int[] choices = new int[] { 10, 20, 30 };

            // Random.GetItems<int>(int[], int) adversarial sizes
            try { _ = rng.GetItems(choices, int.MaxValue); }
            catch (OutOfMemoryException) { mask |= 1 << 0; }

            try { _ = rng.GetItems(choices, 100_000_000); }
            catch (OutOfMemoryException) { mask |= 1 << 1; }

            try { _ = rng.GetItems(choices, -1); }
            catch (ArgumentOutOfRangeException) { mask |= 1 << 2; }

            // Random.GetItems<int>(ReadOnlySpan<int>, int) adversarial sizes
            try { _ = rng.GetItems(new ReadOnlySpan<int>(choices), int.MaxValue); }
            catch (OutOfMemoryException) { mask |= 1 << 3; }

            // RandomNumberGenerator.GetBytes adversarial sizes + negative + valid small
            try { _ = RandomNumberGenerator.GetBytes(int.MaxValue); }
            catch (OutOfMemoryException) { mask |= 1 << 4; }

            try { _ = RandomNumberGenerator.GetBytes(100_000_000); }
            catch (OutOfMemoryException) { mask |= 1 << 5; }

            try { _ = RandomNumberGenerator.GetBytes(1_048_577); }
            catch (OutOfMemoryException) { mask |= 1 << 6; }

            try { _ = RandomNumberGenerator.GetBytes(-5); }
            catch (ArgumentOutOfRangeException) { mask |= 1 << 7; }

            byte[] validRng = RandomNumberGenerator.GetBytes(32);
            if (validRng.Length == 32) mask |= 1 << 8;

            // PBKDF2 adversarial outputLength across byte[], string, and ReadOnlySpan<byte> (F-12)
            byte[] pw = new byte[] { 1, 2, 3 };
            byte[] salt = new byte[] { 4, 5, 6 };
            try { _ = Rfc2898DeriveBytes.Pbkdf2(pw, salt, 1, HashAlgorithmName.SHA256, int.MaxValue); }
            catch (OutOfMemoryException) { mask |= 1 << 9; }

            try { _ = Rfc2898DeriveBytes.Pbkdf2(pw, salt, 1, HashAlgorithmName.SHA256, 1_048_577); }
            catch (OutOfMemoryException) { mask |= 1 << 10; }

            try { _ = Rfc2898DeriveBytes.Pbkdf2("password", salt, 1, HashAlgorithmName.SHA256, 1_048_577); }
            catch (OutOfMemoryException) { mask |= 1 << 11; }

            try { _ = Rfc2898DeriveBytes.Pbkdf2(new ReadOnlySpan<byte>(pw), new ReadOnlySpan<byte>(salt), 1, HashAlgorithmName.SHA256, int.MaxValue); }
            catch (OutOfMemoryException) { mask |= 1 << 12; }

            Console.WriteLine("f12_mask=" + mask);
            return mask == ((1 << 13) - 1) ? 0 : 1;
        }
    }
}
"#;

const F06_HEAP_BYTE_BUDGET_CS: &str = r"using System;

namespace AuditTrack2AF06HeapBytes
{
    public static class Program
    {
        public static int Main()
        {
            // Allocate dead 256 KiB byte arrays in a loop; GC must reclaim them under 2 MiB budget.
            int sum = 0;
            for (int i = 0; i < 16; i++)
            {
                byte[] dead = new byte[256 * 1024];
                dead[0] = (byte)i;
                sum += dead[0];
            }
            // Now retain arrays until exceeding 2 MiB live heap budget.
            byte[][] live = new byte[12][];
            for (int i = 0; i < 12; i++)
            {
                live[i] = new byte[256 * 1024];
            }
            return sum + live.Length;
        }
    }
}
";

const F07_EXCEPTION_FILTER_CS: &str = r#"using System;

namespace AuditTrack2AF07Filter
{
    public static class Program
    {
        public static int Main()
        {
            try
            {
                throw new InvalidOperationException("actual");
            }
            catch (InvalidOperationException ex) when (ex.Message == "never-matches")
            {
                Console.WriteLine("SILENTLY_MATCHED_FILTER_BUG");
                return 99;
            }
            catch (Exception)
            {
                Console.WriteLine("OUTER_CATCH");
                return 0;
            }
        }
    }
}
"#;

const F08_JIT_FALLBACK_MIX_CS: &str = r#"using System;

namespace AuditTrack2AF08JitFallback
{
    public abstract class Transform
    {
        public abstract int Apply(int value);
    }

    public sealed class ScaleTransform : Transform
    {
        private readonly int _factor;
        public ScaleTransform(int factor) { _factor = factor; }
        public override int Apply(int value) => value * _factor + 1;
    }

    public sealed class OffsetTransform : Transform
    {
        private readonly int _offset;
        public OffsetTransform(int offset) { _offset = offset; }
        public override int Apply(int value) => value + _offset;
    }

    public static class Program
    {
        // Pure compute hot method eligible for Tier 1 / Tier 2 native x64 JIT
        public static int HotCompute(int n)
        {
            int acc = 0;
            for (int i = 1; i <= n; i++)
            {
                acc += (i * 3) ^ (i >> 1);
            }
            return acc;
        }

        // Interpreter-fallback method exercising CallVirt, Box, CastClass, and Throw/Catch
        public static int FallbackDispatch(Transform t, object boxedArg, int threshold)
        {
            int unboxed = (int)boxedArg;
            int transformed = t.Apply(unboxed);
            if (transformed > threshold)
            {
                throw new InvalidOperationException("above:" + transformed);
            }
            return transformed;
        }

        public static int Main()
        {
            Transform t1 = new ScaleTransform(3);
            Transform t2 = new OffsetTransform(17);
            int total = 0;
            int caught = 0;
            int castFails = 0;

            for (int i = 0; i < 6; i++)
            {
                int hot = HotCompute(10 + i);
                object boxed = hot;
                Transform active = (i % 2 == 0) ? t1 : t2;
                try
                {
                    total += FallbackDispatch(active, boxed, 400);
                }
                catch (InvalidOperationException ex)
                {
                    caught++;
                    total += ex.Message.Length;
                }
            }

            try
            {
                object notScale = t2;
                _ = (ScaleTransform)notScale;
            }
            catch (InvalidCastException)
            {
                castFails++;
            }

            Console.WriteLine("total=" + total + "|caught=" + caught + "|castFails=" + castFails);
            return 0;
        }
    }
}
"#;

const F13_PBKDF2_ZERO_LEN_CS: &str = r#"using System;
using System.Security.Cryptography;
using System.Text;

namespace AuditTrack2AF13Pbkdf2
{
    public static class Program
    {
        private static string Hex(byte[] data) => Convert.ToHexStringLower(data);

        public static int Main()
        {
            byte[] pwBytes = Encoding.UTF8.GetBytes("password");
            byte[] salt = Encoding.UTF8.GetBytes("salt");
            int mask = 0;

            // Match real .NET 10.0.405 oracle behavior for static Rfc2898DeriveBytes.Pbkdf2:
            // - outputLength < 0 throws ArgumentOutOfRangeException across byte[], string, ReadOnlySpan<byte>
            // - outputLength == 0 returns Array.Empty<byte>() (Length == 0) across all 3 overloads
            try { _ = Rfc2898DeriveBytes.Pbkdf2(pwBytes, salt, 2, HashAlgorithmName.SHA256, -1); }
            catch (ArgumentOutOfRangeException) { mask |= 1 << 0; }

            byte[] zBytes = Rfc2898DeriveBytes.Pbkdf2(pwBytes, salt, 2, HashAlgorithmName.SHA256, 0);
            if (zBytes != null && zBytes.Length == 0) { mask |= 1 << 1; }

            try { _ = Rfc2898DeriveBytes.Pbkdf2("password", salt, 2, HashAlgorithmName.SHA256, -1); }
            catch (ArgumentOutOfRangeException) { mask |= 1 << 2; }

            byte[] zStr = Rfc2898DeriveBytes.Pbkdf2("password", salt, 2, HashAlgorithmName.SHA256, 0);
            if (zStr != null && zStr.Length == 0) { mask |= 1 << 3; }

            try { _ = Rfc2898DeriveBytes.Pbkdf2(new ReadOnlySpan<byte>(pwBytes), new ReadOnlySpan<byte>(salt), 2, HashAlgorithmName.SHA256, -1); }
            catch (ArgumentOutOfRangeException) { mask |= 1 << 4; }

            byte[] zSpan = Rfc2898DeriveBytes.Pbkdf2(new ReadOnlySpan<byte>(pwBytes), new ReadOnlySpan<byte>(salt), 2, HashAlgorithmName.SHA256, 0);
            if (zSpan != null && zSpan.Length == 0) { mask |= 1 << 5; }

            // Destination Span<byte> overload with empty destination also succeeds as a no-op
            Rfc2898DeriveBytes.Pbkdf2(new ReadOnlySpan<byte>(pwBytes), new ReadOnlySpan<byte>(salt), Span<byte>.Empty, 2, HashAlgorithmName.SHA256);
            mask |= 1 << 6;

            // Valid boundary lengths: 1, 32, 64
            byte[] d1 = Rfc2898DeriveBytes.Pbkdf2(pwBytes, salt, 2, HashAlgorithmName.SHA256, 1);
            byte[] d32 = Rfc2898DeriveBytes.Pbkdf2("password", salt, 2, HashAlgorithmName.SHA256, 32);
            byte[] d64 = Rfc2898DeriveBytes.Pbkdf2(new ReadOnlySpan<byte>(pwBytes), new ReadOnlySpan<byte>(salt), 2, HashAlgorithmName.SHA256, 64);

            Console.WriteLine("mask=" + mask + "|d1=" + Hex(d1) + "|d32=" + Hex(d32) + "|d64=" + Hex(d64));
            return 0;
        }
    }
}
"#;

#[test]
fn f01_tcp_client_loopback_policy_enforced_across_all_overloads() -> Result<()> {
    let runner = DifferentialRunner::new();
    let compiled = runner.compile_csharp_source(
        "AuditF01Tcp",
        F01_TCP_LOOPBACK_CS,
        BuildConfiguration::Release,
    )?;
    let assembly = ManagedAssembly::from_file(compiled.dll_path())?;
    let mut rt = ForgeClrRuntime::new();
    let res = rt.execute_entry_point(&assembly)?;
    assert_eq!(res.exit_code, 0, "stdout={}", res.stdout);
    assert_eq!(res.stdout.trim(), "f01_mask=2047");
    Ok(())
}

#[test]
fn f02_pinvoke_policy_disabled_allowlist_and_unrestricted_trusted() -> Result<()> {
    let runner = DifferentialRunner::new();
    let compiled = runner.compile_csharp_source(
        "AuditF02PInvoke",
        F02_PINVOKE_POLICY_CS,
        BuildConfiguration::Release,
    )?;
    let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

    // (a) Disabled & ExecutionConfig::restricted() block DllImport before LoadLibraryW
    for blocked_cfg in [
        ExecutionConfig::new().with_pinvoke_policy(PInvokePolicy::Disabled),
        ExecutionConfig::restricted(),
        ExecutionConfig::new().with_pinvoke_policy(PInvokePolicy::allowlist(["user32.dll"])),
    ] {
        let mut rt = ForgeClrRuntime::with_config(blocked_cfg);
        let Err(err) = rt.execute_entry_point(&assembly) else {
            return Err(ForgeError::runtime(
                590,
                "P/Invoke call must be denied by PInvokePolicy",
            ));
        };
        assert_eq!(err.domain(), ErrorDomain::Interop);
        assert!(
            err.to_string().contains("pinvoke_policy"),
            "unexpected error: {err}"
        );
    }

    // (b) Allowlist permits normalized library name (case-insensitive & optional .dll)
    for allowed_cfg in [
        ExecutionConfig::new().with_pinvoke_policy(PInvokePolicy::allowlist(["KERNEL32"])),
        ExecutionConfig::new().with_pinvoke_policy(PInvokePolicy::allowlist(["kernel32.dll"])),
        // (c) UnrestrictedTrusted default preserves existing trusted-app interop
        ExecutionConfig::default(),
    ] {
        let mut rt = ForgeClrRuntime::with_config(allowed_cfg);
        let res = rt.execute_entry_point(&assembly)?;
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.stdout.trim(), "pid_nonzero=1");
    }
    Ok(())
}

#[test]
fn f03_multi_worker_gc_safepoint_reclaims_garbage_and_preserves_live_roots() -> Result<()> {
    let runner = DifferentialRunner::new();
    let compiled = runner.compile_csharp_source(
        "AuditF03GcStress",
        F03_MULTIWORKER_GC_STRESS_CS,
        BuildConfiguration::Release,
    )?;
    let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

    // Tight max_heap_objects=512 while 4 concurrent workers allocate >3,200 objects total!
    let cfg = ExecutionConfig::new()
        .with_max_heap_objects(512)
        .with_gc_collection_threshold(Some(64));
    let mut rt = ForgeClrRuntime::with_config(cfg);
    let res = rt.execute_entry_point(&assembly)?;
    assert_eq!(res.exit_code, 0, "stdout={}", res.stdout);
    assert_eq!(res.stdout.trim(), "f03_ok=1|survived=parked-live-root:777");

    let stats = rt.gc_stats();
    assert!(
        stats.total_allocations > 2_000,
        "expected >2000 allocations across workers, got {}",
        stats.total_allocations
    );
    assert!(
        stats.collections_run > 0,
        "expected multi-worker threshold GC cycles to run, got 0"
    );
    assert!(
        stats.total_reclaimed > 1_500,
        "expected substantial multi-worker garbage reclamation, got {}",
        stats.total_reclaimed
    );
    assert!(
        stats.peak_live_objects <= 512,
        "peak live objects {} exceeded cap 512",
        stats.peak_live_objects
    );
    Ok(())
}

#[test]
fn f05_unified_max_steps_across_tier0_tier1_tier2_and_tiered_transitions() -> Result<()> {
    let runner = DifferentialRunner::new();
    let inf_compiled = runner.compile_csharp_source(
        "AuditF05Inf",
        F05_INFINITE_LOOP_CS,
        BuildConfiguration::Release,
    )?;
    let inf_asm = ManagedAssembly::from_file(inf_compiled.dll_path())?;

    // 1. Tier 0 interpreter infinite loop terminates via max_steps (code 518)
    let mut rt0 = ForgeClrRuntime::with_config(ExecutionConfig::new().with_max_steps(2_000))
        .with_execution_mode(ExecutionMode::InterpreterOnly);
    let Err(err0) = rt0.execute_entry_point(&inf_asm) else {
        return Err(ForgeError::runtime(
            590,
            "Tier 0 infinite loop must terminate via max_steps",
        ));
    };
    assert_eq!(err0.code().number(), 518, "unexpected Tier 0 error: {err0}");

    // 2. Hot infinite loop terminates via max_steps in Tier 1 JIT AND Tier 2 JIT!
    let hot_inf_compiled = runner.compile_csharp_source(
        "AuditF05HotInf",
        F05_HOT_INFINITE_LOOP_CS,
        BuildConfiguration::Release,
    )?;
    let hot_inf_asm = ManagedAssembly::from_file(hot_inf_compiled.dll_path())?;
    for level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
        let mut rt = ForgeClrRuntime::with_config(ExecutionConfig::new().with_max_steps(3_000))
            .with_execution_mode(ExecutionMode::TieredJit(
                TieredConfig::new(2).with_opt_level(level),
            ));
        let Err(err) = rt.execute_entry_point(&hot_inf_asm) else {
            return Err(ForgeError::runtime(
                590,
                "hot JIT infinite loop must terminate via max_steps",
            ));
        };
        assert_eq!(
            err.code().number(),
            518,
            "unexpected {level:?} error: {err}"
        );
    }

    // 3. Tiered transitions preserve cumulative step accounting without resetting budget
    let cumul_compiled = runner.compile_csharp_source(
        "AuditF05Cumul",
        F05_TIERED_CUMULATIVE_BUDGET_CS,
        BuildConfiguration::Release,
    )?;
    let cumul_asm = ManagedAssembly::from_file(cumul_compiled.dll_path())?;
    for level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
        let mut rt = ForgeClrRuntime::with_config(ExecutionConfig::new().with_max_steps(2_000))
            .with_execution_mode(ExecutionMode::TieredJit(
                TieredConfig::new(2).with_opt_level(level),
            ));
        let Err(err) = rt.execute_entry_point(&cumul_asm) else {
            return Err(ForgeError::runtime(
                590,
                "cumulative tiered steps across transitions must enforce max_steps",
            ));
        };
        assert_eq!(
            err.code().number(),
            518,
            "unexpected cumulative {level:?} error: {err}"
        );
    }
    Ok(())
}

#[test]
fn f06_and_f12_heap_byte_budget_and_adversarial_crypto_random_limits() -> Result<()> {
    let runner = DifferentialRunner::new();

    // 1. Adversarial crypto/random allocation sizes rejected cleanly BEFORE allocation
    let f12_compiled = runner.compile_csharp_source(
        "AuditF12Bounds",
        F06_F12_RESOURCE_BOUNDS_CS,
        BuildConfiguration::Release,
    )?;
    let f12_asm = ManagedAssembly::from_file(f12_compiled.dll_path())?;
    let mut rt = ForgeClrRuntime::new();
    let res = rt.execute_entry_point(&f12_asm)?;
    assert_eq!(res.exit_code, 0, "stdout={}", res.stdout);
    assert_eq!(res.stdout.trim(), "f12_mask=8191");

    // 2. Managed heap byte budget reclaims dead arrays first, then cleanly rejects live overrun
    let f06_compiled = runner.compile_csharp_source(
        "AuditF06HeapBytes",
        F06_HEAP_BYTE_BUDGET_CS,
        BuildConfiguration::Release,
    )?;
    let f06_asm = ManagedAssembly::from_file(f06_compiled.dll_path())?;
    let mut rt_bytes =
        ForgeClrRuntime::with_config(ExecutionConfig::new().with_max_heap_bytes(2 * 1024 * 1024));
    let Err(err) = rt_bytes.execute_entry_point(&f06_asm) else {
        return Err(ForgeError::runtime(
            590,
            "retaining 3 MiB of live byte[] under 2 MiB max_heap_bytes must fail cleanly",
        ));
    };
    assert_eq!(
        err.code().number(),
        503,
        "unexpected heap byte error: {err}"
    );
    assert!(
        rt_bytes.gc_stats().collections_run > 0,
        "expected GC to run and reclaim dead arrays before live byte-budget OOM"
    );
    Ok(())
}

#[test]
fn f07_exception_filter_when_clause_is_explicitly_rejected() -> Result<()> {
    let runner = DifferentialRunner::new();
    let compiled = runner.compile_csharp_source(
        "AuditF07Filter",
        F07_EXCEPTION_FILTER_CS,
        BuildConfiguration::Release,
    )?;
    let assembly = ManagedAssembly::from_file(compiled.dll_path())?;
    let mut rt = ForgeClrRuntime::new();
    let Err(err) = rt.execute_entry_point(&assembly) else {
        return Err(ForgeError::runtime(
            590,
            "exception filter (`when`) clause must be explicitly rejected",
        ));
    };
    assert_eq!(err.code().number(), 535, "unexpected filter error: {err}");
    assert!(
        err.to_string().contains("filter"),
        "expected diagnostic mentioning exception filter, got: {err}"
    );
    Ok(())
}

#[test]
fn f08_jit_fallback_mixed_workloads_match_dotnet10_debug_and_release() -> Result<()> {
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("AuditF08JitFallback", F08_JIT_FALLBACK_MIX_CS, config)?;
        let dotnet_out = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet_out.exit_code, 0,
            "dotnet stderr={}",
            dotnet_out.stderr
        );

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;
        for level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
            let mut rt = ForgeClrRuntime::new().with_execution_mode(ExecutionMode::TieredJit(
                TieredConfig::new(2).with_opt_level(level),
            ));
            let forge_res = rt.execute_entry_point(&assembly)?;
            assert_eq!(
                forge_res.exit_code, dotnet_out.exit_code,
                "exit code mismatch for {config:?}/{level:?}"
            );
            assert_eq!(
                forge_res.stdout, dotnet_out.stdout,
                "stdout mismatch for {config:?}/{level:?}"
            );
            assert!(
                rt.last_execution_used_jit(),
                "expected HotCompute to promote to {level:?} while FallbackDispatch stays on interpreter"
            );
        }
    }
    Ok(())
}

#[test]
fn f13_pbkdf2_zero_and_negative_output_length_matches_dotnet10() -> Result<()> {
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("AuditF13Pbkdf2", F13_PBKDF2_ZERO_LEN_CS, config)?;
        assert!(
            outcome.matched,
            "PBKDF2 differential mismatch ({config:?}): dotnet={:?}, forge={:?}",
            outcome.dotnet_stdout, outcome.forge_stdout
        );
        assert!(
            outcome.forge_stdout.contains("mask=127|"),
            "expected -1 to throw ArgumentOutOfRangeException and 0 to return empty byte[] across all overloads matching .NET 10.0.405, got: {}",
            outcome.forge_stdout
        );
    }
    Ok(())
}

const F14_RNG_AND_RANDOM_SEPARATION_CS: &str = r#"using System;
using System.Security.Cryptography;

namespace AuditTrack2BF14
{
    public static class Program
    {
        public static int Main()
        {
            int mask = 0;

            // 1. Static GetBytes across boundary lengths
            byte[] b0 = RandomNumberGenerator.GetBytes(0);
            byte[] b1 = RandomNumberGenerator.GetBytes(1);
            byte[] b16 = RandomNumberGenerator.GetBytes(16);
            byte[] b32a = RandomNumberGenerator.GetBytes(32);
            byte[] b32b = RandomNumberGenerator.GetBytes(32);
            byte[] b64 = RandomNumberGenerator.GetBytes(64);
            if (b0.Length == 0 && b1.Length == 1 && b16.Length == 16 && b32a.Length == 32 && b64.Length == 64)
            {
                mask |= 1 << 0;
            }
            bool diff = false;
            for (int i = 0; i < 32; i++)
            {
                if (b32a[i] != b32b[i]) { diff = true; break; }
            }
            if (diff) mask |= 1 << 1;

            // 2. Fill(Span<byte>)
            byte[] fillBuf = new byte[32];
            RandomNumberGenerator.Fill(fillBuf.AsSpan());
            bool anyNonZero = false;
            for (int i = 0; i < fillBuf.Length; i++)
            {
                if (fillBuf[i] != 0) { anyNonZero = true; break; }
            }
            if (anyNonZero) mask |= 1 << 2;

            // 3. GetInt32(int) and GetInt32(int, int) bounds + exceptions
            bool int32Ok = RandomNumberGenerator.GetInt32(1) == 0 && RandomNumberGenerator.GetInt32(7, 8) == 7;
            for (int i = 0; i < 16; i++)
            {
                int v1 = RandomNumberGenerator.GetInt32(50);
                int v2 = RandomNumberGenerator.GetInt32(-20, 20);
                if (v1 < 0 || v1 >= 50 || v2 < -20 || v2 >= 20) int32Ok = false;
            }
            if (int32Ok) mask |= 1 << 3;

            try { _ = RandomNumberGenerator.GetInt32(0); }
            catch (ArgumentOutOfRangeException) { mask |= 1 << 4; }

            try { _ = RandomNumberGenerator.GetInt32(5, 5); }
            catch (ArgumentException) { mask |= 1 << 5; }

            // 4. Instance Create(), GetBytes overloads, and using Dispose()
            byte[] inst1 = new byte[32];
            byte[] inst2 = new byte[24];
            byte[] inst3 = new byte[16];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(inst1);
                rng.GetBytes(inst2, 4, 16);
                rng.GetBytes(inst3.AsSpan());
            }
            bool sliceUntouched = inst2[0] == 0 && inst2[1] == 0 && inst2[2] == 0 && inst2[3] == 0
                && inst2[20] == 0 && inst2[21] == 0 && inst2[22] == 0 && inst2[23] == 0;
            bool sliceFilled = false;
            for (int i = 4; i < 20; i++)
            {
                if (inst2[i] != 0) { sliceFilled = true; break; }
            }
            if (sliceUntouched && sliceFilled) mask |= 1 << 6;

            // 5. Default HMACSHA256/384/512 key generation uses OS CSPRNG
            using var h256 = new HMACSHA256();
            using var h384 = new HMACSHA384();
            using var h512 = new HMACSHA512();
            if (h256.Key.Length == 64 && h384.Key.Length == 128 && h512.Key.Length == 128)
            {
                mask |= 1 << 7;
            }

            // 6. Deterministic System.Random(seed) stays distinct from cryptographic RNG
            var rA = new Random(1337);
            var rB = new Random(1337);
            if (rA.Next(1000) == rB.Next(1000) && rA.Next(1000) == rB.Next(1000))
            {
                mask |= 1 << 8;
            }

            Console.WriteLine("f14_mask=" + mask);
            return mask == ((1 << 9) - 1) ? 0 : 1;
        }
    }
}
"#;

#[test]
fn f14_managed_rng_overloads_and_random_separation_matches_dotnet10() -> Result<()> {
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "AuditF14Rng",
            F14_RNG_AND_RANDOM_SEPARATION_CS,
            config,
        )?;
        assert!(
            outcome.matched,
            "F-14 RNG differential mismatch ({config:?}): dotnet={:?}, forge={:?}",
            outcome.dotnet_stdout, outcome.forge_stdout
        );
        assert_eq!(outcome.forge_stdout.trim(), "f14_mask=511");
    }
    Ok(())
}
