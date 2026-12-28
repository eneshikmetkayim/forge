//! Automated `.NET 10.0.405` vs `ForgeCLR` Debug + Release differential test suite for
//! Phase 31C:
//!
//! 1. `eh_filter_diff`: Real ECMA-335 §I.12.4.2.5 2-pass exception filters (`catch ... when`),
//!    proving Pass-1 filter evaluation runs BEFORE inner `finally` blocks, cross-method
//!    propagation, nested exception inside a filter treated as `false` without swallowing the
//!    original exception, chained `when` filters, local capture/mutation, Debug + Release +
//!    Tier 0 / Tier 1 / Tier 2 parity with `.NET 10.0.405`, and deterministic `max_steps`
//!    termination on infinite filter loops.
//! 2. `threading_lock_rwl_countdown_diff`: Real multi-threaded C# 13 `lock (new Lock())`
//!    (`EnterScope`/`Scope.Dispose`), reentrant `Lock`, `ReaderWriterLockSlim` (concurrent
//!    readers, exclusive writers, upgradeable read-to-write promotion, `NoRecursion` vs
//!    `SupportsRecursion`), `CountdownEvent` (fan-out/fan-in, `AddCount`/`TryAddCount`/
//!    `Signal`/`Reset`/`Wait`/`CancellationToken`), and concurrent GC pressure verifying zero
//!    STW safepoint deadlocks (Debug + Release parity with `.NET 10.0.405`).
//! 3. `chacha20_rng_diff`: Pure-safe RFC 8439 `ChaCha20Poly1305` byte-for-byte parity with
//!    `.NET 10.0.405` (RFC 8439 §2.8.2 vector, empty/large/AAD/in-place/`Span` overloads,
//!    tampered tag/ciphertext/AAD zeroizing plaintext & throwing
//!    `AuthenticationTagMismatchException`, `Dispose` -> `ObjectDisposedException`, validation
//!    errors) + `.NET 8–10` `RandomNumberGenerator.{GetHexString,GetString,GetItems,Shuffle}`
//!    structural, charset, and permutation parity with `.NET 10.0.405`.

#![forbid(unsafe_code)]

use std::error::Error;

use forge_clr::{ExecutionConfig, ExecutionMode, ForgeClrRuntime, ManagedAssembly, TieredConfig};
use forge_differential::{BuildConfiguration, DifferentialRunner};
use forge_jit::OptLevel;

const SUITE1_EH_FILTER_CS: &str = r#"using System;
using System.Collections.Generic;

namespace Phase31CEhFilterDiff
{
    public static class Program
    {
        private static readonly List<string> Trace = new List<string>();

        // Hot pure-compute helper eligible for Tier 1 / Tier 2 JIT promotion alongside filter methods
        private static int HotChecksum(int n)
        {
            int acc = 0;
            for (int i = 1; i <= n; i++)
            {
                acc = (acc * 31 + i) & 0x7FFF;
            }
            return acc;
        }

        private static bool LogFilter(string tag, bool result)
        {
            Trace.Add("filter:" + tag + "=" + (result ? "T" : "F"));
            return result;
        }

        private static bool ThrowingFilter(string tag)
        {
            Trace.Add("filter_throw:" + tag);
            try
            {
                throw new ArgumentException("boom-inside-filter");
            }
            finally
            {
                Trace.Add("filter_inner_finally:" + tag);
            }
        }

        private static bool FilterWithHandledInnerTry(Exception ex)
        {
            Trace.Add("filter_handled_enter");
            try
            {
                throw new FormatException("caught-inside-filter");
            }
            catch (FormatException fex)
            {
                Trace.Add("filter_handled_caught:" + fex.Message);
            }
            return ex.Message.Contains("target");
        }

        private static void InnerThrows(string msg)
        {
            try
            {
                Trace.Add("inner_try:" + msg);
                throw new InvalidOperationException(msg);
            }
            finally
            {
                Trace.Add("inner_finally:" + msg);
            }
        }

        public static int Main()
        {
            int hot = 0;
            for (int i = 0; i < 6; i++)
            {
                hot += HotChecksum(12 + i);
            }

            // Case 1: Cross-method 2-pass proof: outer filters run BEFORE inner finally!
            int localCounter = 10;
            try
            {
                InnerThrows("match-target");
            }
            catch (InvalidOperationException ex) when (LogFilter("c1_first", ex.Message.Contains("nope")))
            {
                Trace.Add("WRONG_C1_FIRST");
            }
            catch (InvalidOperationException ex) when (LogFilter("c1_second", ex.Message.Contains("target")) && (++localCounter == 11))
            {
                Trace.Add("caught_c1_second:" + ex.Message + ":cnt=" + localCounter);
            }
            finally
            {
                Trace.Add("outer_finally_c1");
            }

            // Case 2: Non-matching filter falls through to outer catch; inner finally still runs AFTER filter!
            try
            {
                try
                {
                    InnerThrows("fallthrough-msg");
                }
                catch (InvalidOperationException ex) when (LogFilter("c2_inner", ex.Message == "other"))
                {
                    Trace.Add("WRONG_C2_INNER");
                }
                finally
                {
                    Trace.Add("mid_finally_c2");
                }
            }
            catch (Exception ex) when (LogFilter("c2_outer", ex.Message.Contains("fallthrough")))
            {
                Trace.Add("caught_c2_outer:" + ex.Message);
            }

            // Case 3: Unhandled exception inside filter is treated as `false` (no match) without
            // swallowing the original exception!
            try
            {
                try
                {
                    InnerThrows("orig-preserved");
                }
                catch (InvalidOperationException) when (ThrowingFilter("c3"))
                {
                    Trace.Add("WRONG_C3_THROWING");
                }
            }
            catch (InvalidOperationException ex)
            {
                Trace.Add("caught_c3_orig:" + ex.Message);
            }

            // Case 4: Exception caught INSIDE a filter helper does NOT abort the filter!
            try
            {
                InnerThrows("handled-target");
            }
            catch (InvalidOperationException ex) when (FilterWithHandledInnerTry(ex))
            {
                Trace.Add("caught_c4:" + ex.Message);
            }

            Console.WriteLine("hot=" + hot);
            Console.WriteLine(string.Join("|", Trace));
            return 0;
        }
    }
}
"#;

const SUITE1_INFINITE_FILTER_CS: &str = r#"using System;

namespace Phase31CInfiniteFilter
{
    public static class Program
    {
        private static bool SpinForever()
        {
            int x = 1;
            while (x >= 0)
            {
                x = (x + 1) & 0x7FFF;
            }
            return true;
        }

        public static int Main()
        {
            try
            {
                throw new InvalidOperationException("inf");
            }
            catch (InvalidOperationException) when (SpinForever())
            {
                return 1;
            }
        }
    }
}
"#;

const SUITE2_THREADING_SYNC_CS: &str = r#"using System;
using System.Threading;

namespace Phase31CThreadingSyncDiff
{
    public static class Program
    {
        public static int Main()
        {
            int mask = 0;

            // 1. C# 13 `lock (new Lock())` (`EnterScope` + `Scope.Dispose`) multi-threaded contention
            var cs13Lock = new Lock();
            int sharedCounter = 0;
            const int lockWorkers = 4;
            const int lockIters = 150;
            var lockThreads = new Thread[lockWorkers];
            for (int w = 0; w < lockWorkers; w++)
            {
                lockThreads[w] = new Thread(() =>
                {
                    for (int i = 0; i < lockIters; i++)
                    {
                        lock (cs13Lock)
                        {
                            sharedCounter++;
                        }
                    }
                });
                lockThreads[w].Start();
            }
            for (int w = 0; w < lockWorkers; w++) lockThreads[w].Join();
            if (sharedCounter == lockWorkers * lockIters && !cs13Lock.IsHeldByCurrentThread)
            {
                mask |= 1 << 0;
            }

            // 2. Reentrant Lock + TryEnter(int / TimeSpan) + SynchronizationLockException on unheld Exit
            bool lockApiOk = !cs13Lock.IsHeldByCurrentThread;
            cs13Lock.Enter();
            lockApiOk &= cs13Lock.IsHeldByCurrentThread;
            lockApiOk &= cs13Lock.TryEnter();
            lockApiOk &= cs13Lock.TryEnter(10);
            lockApiOk &= cs13Lock.TryEnter(TimeSpan.FromMilliseconds(10));
            using (var scope = cs13Lock.EnterScope())
            {
                lockApiOk &= cs13Lock.IsHeldByCurrentThread;
                // Another thread must fail TryEnter(0) while we hold the lock
                bool otherGotLock = true;
                var probe = new Thread(() => { otherGotLock = cs13Lock.TryEnter(0); });
                probe.Start();
                probe.Join();
                lockApiOk &= !otherGotLock;
            }
            cs13Lock.Exit();
            cs13Lock.Exit();
            cs13Lock.Exit();
            cs13Lock.Exit();
            lockApiOk &= !cs13Lock.IsHeldByCurrentThread;
            bool syncLockExThrown = false;
            try
            {
                cs13Lock.Exit();
            }
            catch (SynchronizationLockException)
            {
                syncLockExThrown = true;
            }
            if (lockApiOk && syncLockExThrown)
            {
                mask |= 1 << 1;
            }

            // 3. ReaderWriterLockSlim: concurrent readers + exclusive writer + upgradeable promotion
            using (var rwl = new ReaderWriterLockSlim(LockRecursionPolicy.NoRecursion))
            {
                // Prove two readers hold read lock concurrently via deterministic CountdownEvent rendezvous!
                using var bothInRead = new CountdownEvent(2);
                using var bothObserved = new CountdownEvent(2);
                using var releaseReaders = new CountdownEvent(1);
                int maxObservedReaders = 0;
                var obsLock = new Lock();

                var r1 = new Thread(() =>
                {
                    rwl.EnterReadLock();
                    try
                    {
                        bothInRead.Signal();
                        bothInRead.Wait();
                        int cur = rwl.CurrentReadCount;
                        lock (obsLock) { if (cur > maxObservedReaders) maxObservedReaders = cur; }
                        bothObserved.Signal();
                        releaseReaders.Wait();
                    }
                    finally
                    {
                        rwl.ExitReadLock();
                    }
                });
                var r2 = new Thread(() =>
                {
                    rwl.EnterReadLock();
                    try
                    {
                        bothInRead.Signal();
                        bothInRead.Wait();
                        int cur = rwl.CurrentReadCount;
                        lock (obsLock) { if (cur > maxObservedReaders) maxObservedReaders = cur; }
                        bothObserved.Signal();
                        releaseReaders.Wait();
                    }
                    finally
                    {
                        rwl.ExitReadLock();
                    }
                });
                r1.Start();
                r2.Start();
                bothObserved.Wait();
                bool writerBlockedWhileReading = !rwl.TryEnterWriteLock(0);
                releaseReaders.Signal();
                r1.Join();
                r2.Join();

                // Upgradeable-read-to-write promotion
                bool upgOk = false;
                rwl.EnterUpgradeableReadLock();
                try
                {
                    bool heldUpg = rwl.IsUpgradeableReadLockHeld && !rwl.IsWriteLockHeld;
                    rwl.EnterWriteLock();
                    try
                    {
                        bool heldWrite = rwl.IsWriteLockHeld && rwl.IsUpgradeableReadLockHeld;
                        bool otherReadBlocked = true;
                        var p = new Thread(() => { otherReadBlocked = !rwl.TryEnterReadLock(0); });
                        p.Start();
                        p.Join();
                        upgOk = heldUpg && heldWrite && otherReadBlocked;
                    }
                    finally
                    {
                        rwl.ExitWriteLock();
                    }
                }
                finally
                {
                    rwl.ExitUpgradeableReadLock();
                }

                // NoRecursion throws LockRecursionException on recursive EnterReadLock
                bool recThrown = false;
                rwl.EnterReadLock();
                try
                {
                    rwl.EnterReadLock();
                }
                catch (LockRecursionException)
                {
                    recThrown = true;
                }
                finally
                {
                    rwl.ExitReadLock();
                }

                if (maxObservedReaders >= 2 && writerBlockedWhileReading && upgOk && recThrown && rwl.CurrentReadCount == 0)
                {
                    mask |= 1 << 2;
                }
            }

            // 4. ReaderWriterLockSlim with SupportsRecursion
            using (var rwlRec = new ReaderWriterLockSlim(LockRecursionPolicy.SupportsRecursion))
            {
                rwlRec.EnterWriteLock();
                rwlRec.EnterWriteLock();
                bool ok = rwlRec.IsWriteLockHeld && rwlRec.TryEnterReadLock(0) && rwlRec.IsReadLockHeld;
                rwlRec.ExitReadLock();
                rwlRec.ExitWriteLock();
                ok &= rwlRec.IsWriteLockHeld;
                rwlRec.ExitWriteLock();
                ok &= !rwlRec.IsWriteLockHeld;
                if (ok) mask |= 1 << 3;
            }

            // 5. CountdownEvent fan-out/fan-in + AddCount/TryAddCount/Signal(int)/Reset/CancellationToken + GC pressure
            using (var cd = new CountdownEvent(1))
            {
                bool cdOk = cd.InitialCount == 1 && cd.CurrentCount == 1 && !cd.IsSet;
                cd.AddCount(3); // now 4
                cdOk &= cd.CurrentCount == 4 && cd.TryAddCount(1) && cd.CurrentCount == 5;

                using var startGate = new CountdownEvent(1);
                int workerDone = 0;
                int zeroSignals = 0;
                var workers = new Thread[4];
                for (int w = 0; w < 4; w++)
                {
                    int id = w;
                    workers[w] = new Thread(() =>
                    {
                        startGate.Wait();
                        // Allocate garbage under contention to exercise GC safepoints while Main waits!
                        for (int k = 0; k < 25; k++)
                        {
                            byte[] tmp = new byte[1024];
                            tmp[0] = (byte)(id + k);
                        }
                        if (id == 0) GC.Collect();
                        Interlocked.Increment(ref workerDone);
                        if (cd.Signal()) Interlocked.Increment(ref zeroSignals);
                    });
                    workers[w].Start();
                }

                // Deterministically signal our own initial count (5 -> 4) BEFORE releasing workers via startGate!
                bool becameZeroEarly = cd.Signal();
                startGate.Signal();
                cd.Wait();
                for (int w = 0; w < 4; w++) workers[w].Join();

                cdOk &= !becameZeroEarly && zeroSignals == 1 && cd.IsSet && cd.CurrentCount == 0 && workerDone == 4;
                cdOk &= !cd.TryAddCount();

                // Reset(2) + Signal(2) + canceled Wait(CancellationToken)
                cd.Reset(2);
                cdOk &= cd.InitialCount == 2 && cd.CurrentCount == 2 && !cd.IsSet;
                using var cts = new CancellationTokenSource();
                cts.Cancel();
                bool canceledCaught = false;
                try
                {
                    cd.Wait(cts.Token);
                }
                catch (OperationCanceledException)
                {
                    canceledCaught = true;
                }
                bool timedOut = !cd.Wait(0);
                bool signaled = cd.Signal(2);
                cdOk &= canceledCaught && timedOut && signaled && cd.IsSet;

                // Reset() back to InitialCount (2)
                cd.Reset();
                cdOk &= cd.CurrentCount == 2 && !cd.IsSet;

                if (cdOk) mask |= 1 << 4;
            }

            // 6. Disposed CountdownEvent & ReaderWriterLockSlim throw ObjectDisposedException
            var disposedCd = new CountdownEvent(1);
            disposedCd.Dispose();
            bool cdDisposedOk = false;
            try { disposedCd.Signal(); }
            catch (ObjectDisposedException) { cdDisposedOk = true; }

            var disposedRwl = new ReaderWriterLockSlim();
            disposedRwl.Dispose();
            bool rwlDisposedOk = false;
            try { disposedRwl.EnterReadLock(); }
            catch (ObjectDisposedException) { rwlDisposedOk = true; }

            if (cdDisposedOk && rwlDisposedOk)
            {
                mask |= 1 << 5;
            }

            Console.WriteLine("sync_mask=" + mask);
            return mask == ((1 << 6) - 1) ? 0 : 1;
        }
    }
}
"#;

const SUITE3_CHACHA20_RNG_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace Phase31CChaCha20RngDiff
{
    public static class Program
    {
        private static string Hex(byte[] data) => Convert.ToHexStringLower(data);
        private static byte[] FromHex(string hex) => Convert.FromHexString(hex);

        private static bool AllZero(byte[] buf)
        {
            for (int i = 0; i < buf.Length; i++)
            {
                if (buf[i] != 0) return false;
            }
            return true;
        }

        public static int Main()
        {
            Console.WriteLine($"cc_supported:{ChaCha20Poly1305.IsSupported}");

            // 1. Official RFC 8439 Section 2.8.2 AEAD test vector (byte[] overload)
            byte[] key = FromHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
            byte[] nonce = FromHex("070000004041424344454647");
            byte[] aad = FromHex("50515253c0c1c2c3c4c5c6c7");
            byte[] pt = Encoding.UTF8.GetBytes("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
            byte[] ct = new byte[pt.Length];
            byte[] tag = new byte[16];
            byte[] dec = new byte[pt.Length];

            using (var cc = new ChaCha20Poly1305(key))
            {
                cc.Encrypt(nonce, pt, ct, tag, aad);
                Console.WriteLine($"rfc8439_ct:{Hex(ct)}");
                Console.WriteLine($"rfc8439_tag:{Hex(tag)}");

                cc.Decrypt(nonce, ct, tag, dec, aad);
                Console.WriteLine($"rfc8439_rt:{Hex(dec) == Hex(pt)}");

                // 2. Empty plaintext + null AAD
                byte[] ePt = Array.Empty<byte>();
                byte[] eCt = Array.Empty<byte>();
                byte[] eTag = new byte[16];
                byte[] eDec = Array.Empty<byte>();
                cc.Encrypt(nonce, ePt, eCt, eTag, null);
                cc.Decrypt(nonce, eCt, eTag, eDec, null);
                Console.WriteLine($"empty_tag:{Hex(eTag)}");

                // 3. Large multi-block payload (4096 bytes) via Span/ReadOnlySpan + in-place decrypt!
                byte[] large = new byte[4096];
                for (int i = 0; i < large.Length; i++) large[i] = (byte)((i * 73 + 19) & 0xFF);
                byte[] largeBuf = (byte[])large.Clone();
                byte[] largeTag = new byte[16];
                byte[] largeAad = Encoding.UTF8.GetBytes("phase31c-aad-large");

                // In-place Encrypt (plaintext == ciphertext buffer)
                cc.Encrypt(
                    (ReadOnlySpan<byte>)nonce,
                    (ReadOnlySpan<byte>)largeBuf,
                    (Span<byte>)largeBuf,
                    (Span<byte>)largeTag,
                    (ReadOnlySpan<byte>)largeAad);
                Console.WriteLine($"large_tag:{Hex(largeTag)}");
                Console.WriteLine($"large_head:{Hex(largeBuf[..16])}");

                // In-place Decrypt (ciphertext == plaintext buffer)
                cc.Decrypt(
                    (ReadOnlySpan<byte>)nonce,
                    (ReadOnlySpan<byte>)largeBuf,
                    (ReadOnlySpan<byte>)largeTag,
                    (Span<byte>)largeBuf,
                    (ReadOnlySpan<byte>)largeAad);
                Console.WriteLine($"large_inplace_rt:{Hex(largeBuf) == Hex(large)}");

                // 4. Tampered tag -> AuthenticationTagMismatchException & destination zeroized
                byte[] badTag = (byte[])tag.Clone();
                badTag[0] ^= 0x40;
                for (int i = 0; i < dec.Length; i++) dec[i] = 0x5A;
                string tamperTag = "none";
                try
                {
                    cc.Decrypt(nonce, ct, badTag, dec, aad);
                }
                catch (AuthenticationTagMismatchException)
                {
                    tamperTag = "auth_mismatch";
                }
                Console.WriteLine($"tamper_tag:{tamperTag}:zeroed={AllZero(dec)}");

                // 5. Tampered ciphertext -> caught via CryptographicException & destination zeroized
                byte[] badCt = (byte[])ct.Clone();
                badCt[10] ^= 0x04;
                for (int i = 0; i < dec.Length; i++) dec[i] = 0xBB;
                string tamperCt = "none";
                try
                {
                    cc.Decrypt(nonce, badCt, tag, dec, aad);
                }
                catch (CryptographicException ex)
                {
                    tamperCt = ex is AuthenticationTagMismatchException ? "auth_as_crypto" : "other";
                }
                Console.WriteLine($"tamper_ct:{tamperCt}:zeroed={AllZero(dec)}");

                // 6. Tampered AAD -> AuthenticationTagMismatchException & destination zeroized (Span overload)
                byte[] badAad = Encoding.UTF8.GetBytes("tampered-aad");
                for (int i = 0; i < dec.Length; i++) dec[i] = 0x33;
                string tamperAad = "none";
                try
                {
                    cc.Decrypt((ReadOnlySpan<byte>)nonce, (ReadOnlySpan<byte>)ct, (ReadOnlySpan<byte>)tag, (Span<byte>)dec, (ReadOnlySpan<byte>)badAad);
                }
                catch (AuthenticationTagMismatchException)
                {
                    tamperAad = "auth_mismatch";
                }
                Console.WriteLine($"tamper_aad:{tamperAad}:zeroed={AllZero(dec)}");
            }

            // 7. Dispose() -> ObjectDisposedException & ReadOnlySpan<byte> ctor
            var disp = new ChaCha20Poly1305((ReadOnlySpan<byte>)key);
            disp.Dispose();
            string dispRes = "none";
            try
            {
                disp.Encrypt(nonce, pt, ct, tag, aad);
            }
            catch (ObjectDisposedException)
            {
                dispRes = "disposed";
            }
            Console.WriteLine($"dispose:{dispRes}");

            // 8. Validation errors (key size, nonce size, tag size, length mismatch)
            string badKey = "none";
            try { using var _ = new ChaCha20Poly1305(new byte[16]); }
            catch (CryptographicException) { badKey = "crypto_ex"; }

            string badNonce = "none";
            using (var v = new ChaCha20Poly1305(key))
            {
                try { v.Encrypt(new byte[8], pt, ct, tag, aad); }
                catch (ArgumentException) { badNonce = "arg_ex"; }
            }
            Console.WriteLine($"validation:{badKey}:{badNonce}");

            // 9. .NET 8-10 RandomNumberGenerator convenience helpers
            int rngMask = 0;

            string hexUpper = RandomNumberGenerator.GetHexString(15, false);
            string hexLower = RandomNumberGenerator.GetHexString(16, true);
            string hexEmpty = RandomNumberGenerator.GetHexString(0, false);
            bool hexOk = hexUpper.Length == 15 && hexLower.Length == 16 && hexEmpty.Length == 0;
            for (int i = 0; i < hexUpper.Length; i++)
            {
                char c = hexUpper[i];
                if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) hexOk = false;
            }
            for (int i = 0; i < hexLower.Length; i++)
            {
                char c = hexLower[i];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) hexOk = false;
            }
            if (hexOk) rngMask |= 1 << 0;

            char[] hexSpanBuf = new char[11];
            RandomNumberGenerator.GetHexString(hexSpanBuf.AsSpan(), true);
            bool hexSpanOk = true;
            for (int i = 0; i < hexSpanBuf.Length; i++)
            {
                char c = hexSpanBuf[i];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) hexSpanOk = false;
            }
            if (hexSpanOk) rngMask |= 1 << 1;

            string rs = RandomNumberGenerator.GetString("XYZ789".AsSpan(), 40);
            bool rsOk = rs.Length == 40;
            for (int i = 0; i < rs.Length; i++)
            {
                if ("XYZ789".IndexOf(rs[i]) < 0) rsOk = false;
            }
            if (rsOk) rngMask |= 1 << 2;

            int[] itemChoices = new int[] { 11, 22, 33, 44 };
            int[] picked = RandomNumberGenerator.GetItems<int>(itemChoices.AsSpan(), 30);
            bool pickedOk = picked.Length == 30;
            for (int i = 0; i < picked.Length; i++)
            {
                int v = picked[i];
                if (v != 11 && v != 22 && v != 33 && v != 44) pickedOk = false;
            }
            int[] pickedDst = new int[20];
            RandomNumberGenerator.GetItems<int>(itemChoices.AsSpan(), pickedDst.AsSpan());
            for (int i = 0; i < pickedDst.Length; i++)
            {
                int v = pickedDst[i];
                if (v != 11 && v != 22 && v != 33 && v != 44) pickedOk = false;
            }
            if (pickedOk) rngMask |= 1 << 3;

            int[] deck = new int[32];
            for (int i = 0; i < deck.Length; i++) deck[i] = i;
            RandomNumberGenerator.Shuffle<int>(deck.AsSpan());
            bool[] seen = new bool[32];
            bool moved = false;
            for (int i = 0; i < deck.Length; i++)
            {
                int v = deck[i];
                if (v >= 0 && v < 32) seen[v] = true;
                if (v != i) moved = true;
            }
            bool permOk = moved;
            for (int i = 0; i < 32; i++) if (!seen[i]) permOk = false;
            if (permOk) rngMask |= 1 << 4;

            bool exOk = true;
            try { _ = RandomNumberGenerator.GetHexString(-1); exOk = false; }
            catch (ArgumentOutOfRangeException) { }
            try { _ = RandomNumberGenerator.GetString(ReadOnlySpan<char>.Empty, 5); exOk = false; }
            catch (ArgumentException) { }
            try { _ = RandomNumberGenerator.GetString("ab".AsSpan(), -1); exOk = false; }
            catch (ArgumentOutOfRangeException) { }
            try { _ = RandomNumberGenerator.GetItems<int>(ReadOnlySpan<int>.Empty, 5); exOk = false; }
            catch (ArgumentException) { }
            try { _ = RandomNumberGenerator.GetItems<int>(itemChoices.AsSpan(), -2); exOk = false; }
            catch (ArgumentOutOfRangeException) { }
            if (exOk) rngMask |= 1 << 5;

            Console.WriteLine($"rng_mask:{rngMask}");
            return rngMask == ((1 << 6) - 1) ? 0 : 1;
        }
    }
}
"#;

#[test]
fn eh_filter_diff() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("Phase31CEhFilter", SUITE1_EH_FILTER_CS, config)?;
        let dotnet_out = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet_out.exit_code, 0,
            ".NET 10 failed ({config:?}): stderr={}",
            dotnet_out.stderr
        );

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // Tier 0 (InterpreterOnly)
        let mut rt0 = ForgeClrRuntime::new().with_execution_mode(ExecutionMode::InterpreterOnly);
        let res0 = rt0.execute_entry_point(&assembly)?;
        assert_eq!(res0.exit_code, dotnet_out.exit_code);
        assert_eq!(
            res0.stdout, dotnet_out.stdout,
            "Tier 0 mismatch ({config:?}): dotnet={:?}, forge={:?}",
            dotnet_out.stdout, res0.stdout
        );

        // Verify canonical 2-pass ordering proof is present in output:
        // outer filters run BEFORE `inner_finally:match-target`!
        let idx_f1 = res0
            .stdout
            .find("filter:c1_first=F")
            .ok_or("missing filter:c1_first=F")?;
        let idx_f2 = res0
            .stdout
            .find("filter:c1_second=T")
            .ok_or("missing filter:c1_second=T")?;
        let idx_fin = res0
            .stdout
            .find("inner_finally:match-target")
            .ok_or("missing inner_finally:match-target")?;
        let idx_catch = res0
            .stdout
            .find("caught_c1_second:match-target:cnt=11")
            .ok_or("missing caught_c1_second")?;
        assert!(
            idx_f1 < idx_f2 && idx_f2 < idx_fin && idx_fin < idx_catch,
            "2-pass ordering violated: stdout={}",
            res0.stdout
        );

        // Tier 1 & Tier 2 JIT parity (HotChecksum promotes to JIT while EH filter methods run cleanly)
        for level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
            let mut rt = ForgeClrRuntime::new().with_execution_mode(ExecutionMode::TieredJit(
                TieredConfig::new(2).with_opt_level(level),
            ));
            let res = rt.execute_entry_point(&assembly)?;
            assert_eq!(res.exit_code, dotnet_out.exit_code);
            assert_eq!(
                res.stdout, dotnet_out.stdout,
                "{level:?} mismatch ({config:?}): dotnet={:?}, forge={:?}",
                dotnet_out.stdout, res.stdout
            );
            assert!(
                rt.last_execution_used_jit(),
                "expected HotChecksum to promote to {level:?}"
            );
        }
    }

    // Verify deterministic max_steps enforcement inside an infinite `when` filter loop!
    let inf_compiled = runner.compile_csharp_source(
        "Phase31CInfFilter",
        SUITE1_INFINITE_FILTER_CS,
        BuildConfiguration::Release,
    )?;
    let inf_asm = ManagedAssembly::from_file(inf_compiled.dll_path())?;
    let mut rt_inf = ForgeClrRuntime::with_config(ExecutionConfig::new().with_max_steps(3_000));
    let Err(err) = rt_inf.execute_entry_point(&inf_asm) else {
        return Err("infinite filter loop must terminate via max_steps".into());
    };
    assert_eq!(
        err.code().number(),
        518,
        "expected step-budget error 518, got {err}"
    );
    Ok(())
}

#[test]
fn threading_lock_rwl_countdown_diff() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "Phase31CThreadingSync",
            SUITE2_THREADING_SYNC_CS,
            config,
        )?;
        assert!(
            outcome.matched,
            "Phase 31C threading sync differential mismatch ({config:?}): dotnet={:?} (exit {}), forge={:?} (exit {})",
            outcome.dotnet_stdout,
            outcome.dotnet_exit_code,
            outcome.forge_stdout,
            outcome.forge_exit_code
        );
        assert_eq!(outcome.forge_exit_code, 0);
        assert_eq!(outcome.forge_stdout.trim(), "sync_mask=63");
    }
    Ok(())
}

#[test]
fn chacha20_rng_diff() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("Phase31CChaCha20Rng", SUITE3_CHACHA20_RNG_CS, config)?;
        assert!(
            outcome.matched,
            "Phase 31C ChaCha20Poly1305/RNG differential mismatch ({config:?}): dotnet={:?} (exit {}), forge={:?} (exit {})",
            outcome.dotnet_stdout,
            outcome.dotnet_exit_code,
            outcome.forge_stdout,
            outcome.forge_exit_code
        );
        assert_eq!(outcome.forge_exit_code, 0);
        assert!(outcome.forge_stdout.contains("cc_supported:True"));
        assert!(outcome.forge_stdout.contains("rfc8439_rt:True"));
        assert!(outcome.forge_stdout.contains("large_inplace_rt:True"));
        assert!(
            outcome
                .forge_stdout
                .contains("tamper_tag:auth_mismatch:zeroed=True")
        );
        assert!(
            outcome
                .forge_stdout
                .contains("tamper_ct:auth_as_crypto:zeroed=True")
        );
        assert!(
            outcome
                .forge_stdout
                .contains("tamper_aad:auth_mismatch:zeroed=True")
        );
        assert!(outcome.forge_stdout.contains("dispose:disposed"));
        assert!(outcome.forge_stdout.contains("rng_mask:63"));
    }
    Ok(())
}
