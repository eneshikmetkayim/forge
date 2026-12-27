//! Automated `.NET 10 LTS` vs `ForgeCLR` differential test suite for Phase 23A:
//!
//! 1. `System.Index`, `System.Range`, modern C# slicing (`^1`, `1..^2`, `RuntimeHelpers.GetSubArray<T>`),
//!    and pure-safe GC-traced `System.Memory<T>` / `System.ReadOnlyMemory<T>`
//! 2. `System.Buffers.ArrayPool<T>.Shared` (`Rent` / `Return(clearArray: true)`) and
//!    `System.Collections.Immutable` (`ImmutableArray<T>`, `ImmutableList<T>`,
//!    `ImmutableDictionary<TKey, TValue>`, builders, LINQ materializers, and active GC pressure)
//!
//! Every test compiles real `net10.0` C# programs in BOTH `Debug` and `Release`
//! configurations using Microsoft's `.NET 10` SDK and asserts exact stdout and exit-code
//! equivalence against Microsoft `.NET 10 LTS` (both in-process and via `forge-run` CLI).

#![forbid(unsafe_code)]

use std::error::Error;

use forge_differential::{BuildConfiguration, DifferentialRunner};

const DIFF_23A_01_CS: &str = r#"using System;

namespace Phase23ADiff01
{
    public static class Program
    {
        private static string JoinInts(int[] arr)
        {
            string s = "";
            for (int i = 0; i < arr.Length; i++)
            {
                if (i > 0) s += ",";
                s += arr[i];
            }
            return s;
        }

        private static string JoinSpan(ReadOnlySpan<int> span)
        {
            string s = "";
            for (int i = 0; i < span.Length; i++)
            {
                if (i > 0) s += ",";
                s += span[i];
            }
            return s;
        }

        public static int Main()
        {
            // 1. System.Index value semantics
            Index iStart = Index.Start;
            Index iEnd = Index.End;
            Index iFromStart = Index.FromStart(2);
            Index iFromEnd = Index.FromEnd(3);
            Index iHat = ^1;
            Index iImplicit = 4;
            Index iCtor = new Index(2, true);

            Console.WriteLine("idx:"
                + iStart.Value + ":" + iStart.IsFromEnd + ":" + iStart.ToString() + "|"
                + iEnd.Value + ":" + iEnd.IsFromEnd + ":" + iEnd.ToString() + "|"
                + iFromStart.GetOffset(10) + ":" + iFromEnd.GetOffset(10) + "|"
                + iHat.Value + ":" + iHat.IsFromEnd + ":" + iHat.GetOffset(6) + ":" + iHat.ToString() + "|"
                + iImplicit.GetOffset(10) + ":" + iCtor.ToString() + "|"
                + iCtor.Equals(Index.FromEnd(2)) + ":" + iCtor.Equals(iFromStart) + ":" + iCtor.Equals((object)^2));

            // 2. System.Range value semantics & GetOffsetAndLength
            Range rAll = Range.All;
            Range rStartAt = Range.StartAt(2);
            Range rEndAt = Range.EndAt(^1);
            Range rSlice = 1..^2;
            Range rCtor = new Range(new Index(1), new Index(2, true));

            (int off1, int len1) = rSlice.GetOffsetAndLength(6);
            (int off2, int len2) = rAll.GetOffsetAndLength(6);
            (int off3, int len3) = rStartAt.GetOffsetAndLength(6);
            (int off4, int len4) = rEndAt.GetOffsetAndLength(6);

            Console.WriteLine("rng:"
                + rAll.ToString() + "|" + rStartAt.ToString() + "|" + rEndAt.ToString() + "|"
                + rSlice.ToString() + "|" + rSlice.Start.ToString() + ".." + rSlice.End.ToString() + "|"
                + off1 + ":" + len1 + "," + off2 + ":" + len2 + "," + off3 + ":" + len3 + "," + off4 + ":" + len4 + "|"
                + rSlice.Equals(rCtor) + ":" + rSlice.Equals(rAll) + ":" + rSlice.Equals((object)rCtor));

            // 3. Array slicing (RuntimeHelpers.GetSubArray<T>) and ^1 indexing
            int[] nums = new int[] { 10, 20, 30, 40, 50, 60 };
            int[] sub1 = nums[1..^2];
            int[] sub2 = nums[..2];
            int[] sub3 = nums[^2..];
            int[] sub4 = nums[rSlice];
            int[] subEmpty = nums[3..3];
            Console.WriteLine("arr:"
                + nums[^1] + "|" + nums[iFromEnd] + "|"
                + JoinInts(sub1) + "|" + JoinInts(sub2) + "|" + JoinInts(sub3) + "|"
                + JoinInts(sub4) + "|" + subEmpty.Length);

            string[] words = new string[] { "zero", "one", "two", "three", "four" };
            string[] wSub = words[1..^1];
            Console.WriteLine("sarr:" + words[^1] + "|" + wSub.Length + ":" + wSub[0] + "," + wSub[^1]);

            // 4. string Index & Range slicing
            string greeting = "ForgeCLR-2026!";
            Console.WriteLine("str:"
                + greeting[^1] + "|" + greeting[iFromEnd] + "|"
                + greeting[..^1] + "|" + greeting[^5..] + "|" + greeting[1..5] + "|" + greeting[rSlice]);

            // 5. Span<T> & ReadOnlySpan<T> Index & Range slicing
            Span<int> sp = nums.AsSpan();
            ReadOnlySpan<int> rosp = nums;
            Span<int> spSlice = sp[1..^1];
            ReadOnlySpan<int> roSlice = rosp[rSlice];
            Console.WriteLine("span:"
                + sp[^1] + "|" + sp[iFromEnd] + "|" + rosp[^2] + "|"
                + JoinSpan(spSlice) + "|" + JoinSpan(roSlice));

            // 6. Memory<T> & ReadOnlyMemory<T> construction, conversions, slicing, Span mutation, ToString
            int[] buf = new int[] { 1, 2, 3, 4, 5, 6, 7 };
            Memory<int> mFull = new Memory<int>(buf);
            Memory<int> mSub = new Memory<int>(buf, 1, 5); // [2, 3, 4, 5, 6]
            Memory<int> mImp = buf;
            ReadOnlyMemory<int> rmFromArr = buf;
            ReadOnlyMemory<int> rmFromMem = mSub;
            Memory<int> mEmpty = Memory<int>.Empty;
            ReadOnlyMemory<int> rmEmpty = ReadOnlyMemory<int>.Empty;

            Console.WriteLine("mem-meta:"
                + mFull.Length + "," + mFull.IsEmpty + ","
                + mSub.Length + "," + mImp.Length + ","
                + rmFromArr.Length + "," + rmFromMem.Length + ","
                + mEmpty.IsEmpty + "," + rmEmpty.IsEmpty);

            // Slice via int, (int, int), Range, and MemoryExtensions.AsMemory
            Memory<int> mSliced = mSub[1..^1]; // [3, 4, 5] -> buf[2..5]
            Memory<int> mAsMem = buf.AsMemory(1..^1); // [2, 3, 4, 5, 6]
            Memory<int> mAsMem2 = buf.AsMemory(2, 3); // [3, 4, 5]
            // Mutate through memory.Span -> MUST be visible in backing array & ReadOnlyMemory!
            mSliced.Span[0] = 300;
            mSliced.Span[^1] = 500;
            Console.WriteLine("mem-alias:"
                + buf[2] + "," + buf[4] + ","
                + rmFromArr.Span[2] + "," + rmFromMem.Span[1] + "," + rmFromMem.Span[3] + ","
                + JoinSpan(mAsMem.Span) + "|" + JoinInts(mAsMem2.ToArray()));

            // CopyTo & TryCopyTo
            int[] dstSmall = new int[2];
            int[] dstOk = new int[3];
            bool tryFail = mSliced.TryCopyTo(dstSmall);
            bool tryOk = mSliced.TryCopyTo(dstOk);
            int[] dstCopy = new int[3];
            mSliced.CopyTo(dstCopy);
            Console.WriteLine("mem-copy:" + tryFail + "," + tryOk + "," + JoinInts(dstOk) + "|" + JoinInts(dstCopy));

            // ReadOnlyMemory<char> over string + ToString()
            string sample = "Hello, Modern .NET 10!";
            ReadOnlyMemory<char> smFull = sample.AsMemory();
            ReadOnlyMemory<char> smPart = sample.AsMemory(7, 6); // "Modern"
            ReadOnlyMemory<char> smRange = sample.AsMemory(7..^1); // "Modern .NET 10"
            ReadOnlyMemory<char> smSlice = smRange[..6]; // "Modern"
            Console.WriteLine("mem-char:"
                + smFull.Length + "|" + smPart.ToString() + "|"
                + smRange.ToString() + "|" + smSlice.ToString() + "|"
                + smSlice.Span[^1]);

            // 7. Out-of-range & null exception parity
            int exMask = 0;
            try { var _ = new Index(-1); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 0; }
            try { var _ = Index.FromStart(-2); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 1; }
            try { var _ = Index.FromEnd(-3); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 2; }
            try { var _ = (4..2).GetOffsetAndLength(5); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 3; }
            try { var _ = (0..10).GetOffsetAndLength(5); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 4; }
            try { var _ = (^10..^1).GetOffsetAndLength(5); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 5; }
            try { var _ = nums[4..2]; } catch (ArgumentOutOfRangeException) { exMask |= 1 << 6; }
            try { int[] nullArr = null; var _ = nullArr[..]; } catch (ArgumentNullException) { exMask |= 1 << 7; }
            try { var _ = new Memory<int>(buf, -1, 2); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 8; }
            try { var _ = new ReadOnlyMemory<int>(buf, 5, 5); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 9; }
            try { var _ = mSliced.Slice(10); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 10; }
            try { var _ = sample.AsMemory(20..30); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 11; }
            try { mSliced.CopyTo(dstSmall); } catch (ArgumentException) { exMask |= 1 << 12; }
            Console.WriteLine("ex-mask:" + exMask);
            return 0;
        }
    }
}
"#;

const DIFF_23A_02_CS: &str = r#"using System;
using System.Buffers;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;

namespace Phase23ADiff02
{
    public sealed class BoxItem
    {
        public string Name;
        public int Score;

        public BoxItem(string name, int score)
        {
            Name = name;
            Score = score;
        }
    }

    public static class Program
    {
        private static string JoinSeq(IEnumerable<int> seq)
        {
            string s = "";
            bool first = true;
            foreach (int x in seq)
            {
                if (!first) s += ",";
                first = false;
                s += x;
            }
            return s;
        }

        private static void TriggerGcPressure()
        {
            for (int i = 0; i < 64; i++)
            {
                var tmp = new BoxItem("tmp-" + i, i);
                if (tmp.Score < 0) Console.WriteLine(tmp.Name);
            }
        }

        public static int Main()
        {
            // 1. ArrayPool<int>.Shared Rent / Return(clearArray: true) & exceptions
            ArrayPool<int> pool = ArrayPool<int>.Shared;
            int[] emptyRent = pool.Rent(0);
            int[] rented1 = pool.Rent(20);
            bool lenOk = rented1.Length >= 20;
            for (int i = 0; i < 20; i++) rented1[i] = 100 + i;
            pool.Return(rented1, clearArray: true);

            TriggerGcPressure();

            int[] rented2 = pool.Rent(20);
            bool allZero = true;
            for (int i = 0; i < 20; i++)
            {
                if (rented2[i] != 0) allZero = false;
            }
            bool sameBucketLen = rented2.Length >= 20;
            pool.Return(rented2, clearArray: true);

            int poolExMask = 0;
            try { pool.Rent(-1); } catch (ArgumentOutOfRangeException) { poolExMask |= 1 << 0; }
            try { pool.Return(null); } catch (ArgumentNullException) { poolExMask |= 1 << 1; }
            Console.WriteLine("pool:" + emptyRent.Length + "," + lenOk + "," + allZero + "," + sameBucketLen + "," + poolExMask);

            // 2. ImmutableArray<T>: Empty, default, Create, CreateRange, Builder, snapshot isolation, AsSpan, AsMemory, Sort, foreach, LINQ
            ImmutableArray<int> iaDef = default;
            ImmutableArray<int> iaEmpty = ImmutableArray<int>.Empty;
            ImmutableArray<int> ia0 = ImmutableArray.Create<int>();
            ImmutableArray<int> ia1 = ImmutableArray.Create(42);
            ImmutableArray<int> iaMany = ImmutableArray.Create(30, 10, 20);
            ImmutableArray<int> iaFromArr = ImmutableArray.Create(new int[] { 5, 15, 25 });
            ImmutableArray<int> iaFromSpan = ImmutableArray.Create((ReadOnlySpan<int>)new int[] { 7, 8, 9 });
            ImmutableArray<int> iaRange = ImmutableArray.CreateRange(Enumerable.Range(1, 4));

            Console.WriteLine("ia-init:"
                + iaDef.IsDefault + "," + iaDef.IsDefaultOrEmpty + "|"
                + iaEmpty.IsDefault + "," + iaEmpty.IsEmpty + "," + iaEmpty.IsDefaultOrEmpty + "," + iaEmpty.Length + "|"
                + ia0.Length + "," + ia1[0] + "|"
                + JoinSeq(iaMany) + "|" + JoinSeq(iaFromArr) + "|" + JoinSeq(iaFromSpan) + "|" + JoinSeq(iaRange));

            // Snapshot isolation on ImmutableArray<T>
            ImmutableArray<int> iaAdded = iaMany.Add(40);
            ImmutableArray<int> iaInserted = iaAdded.Insert(1, 99);
            ImmutableArray<int> iaSet = iaInserted.SetItem(0, 77);
            ImmutableArray<int> iaRem = iaSet.Remove(10);
            ImmutableArray<int> iaRemAt = iaRem.RemoveAt(0);
            ImmutableArray<int> iaSorted = iaRemAt.Sort();
            ImmutableArray<int> iaAddRange = ia1.AddRange(iaRange);

            TriggerGcPressure();

            // Verify original iaMany untouched!
            Console.WriteLine("ia-ops:"
                + JoinSeq(iaMany) + "|"
                + JoinSeq(iaAdded) + "|"
                + JoinSeq(iaInserted) + "|"
                + JoinSeq(iaSet) + "|"
                + JoinSeq(iaRem) + "|"
                + JoinSeq(iaRemAt) + "|"
                + JoinSeq(iaSorted) + "|"
                + JoinSeq(iaAddRange) + "|"
                + iaSorted.Contains(20) + "," + iaSorted.Contains(999) + "," + iaSorted.IndexOf(40));

            // AsSpan() & AsMemory()
            ReadOnlySpan<int> iaSpan = iaSorted.AsSpan();
            ReadOnlyMemory<int> iaMem = iaSorted.AsMemory();
            int iaForEachSum = 0;
            foreach (int v in iaSorted) iaForEachSum += v;
            Console.WriteLine("ia-views:" + iaSpan.Length + "," + iaSpan[^1] + "," + iaMem.Length + "," + iaMem.Span[0] + "," + iaForEachSum);

            // Builder + ToImmutable + MoveToImmutable
            ImmutableArray<int>.Builder iaBuilder = ImmutableArray.CreateBuilder<int>(3);
            iaBuilder.Add(3);
            iaBuilder.Add(1);
            iaBuilder.Add(2);
            iaBuilder[1] = 11;
            ImmutableArray<int> fromToImm = iaBuilder.ToImmutable();
            ImmutableArray<int> fromMove = iaBuilder.MoveToImmutable();
            Console.WriteLine("ia-builder:" + fromToImm.Length + ":" + JoinSeq(fromToImm) + "|" + fromMove.Length + ":" + JoinSeq(fromMove) + "|afterMove=" + iaBuilder.Count);

            // LINQ ToImmutableArray
            ImmutableArray<int> linqIa = Enumerable.Range(1, 10).Where(x => x % 2 == 0).Select(x => x * 10).ToImmutableArray();
            Console.WriteLine("ia-linq:" + JoinSeq(linqIa));

            // 3. ImmutableList<T>: Empty, Create, CreateRange, Builder, snapshot isolation, foreach, LINQ
            ImmutableList<int> ilEmpty = ImmutableList<int>.Empty;
            ImmutableList<int> il1 = ilEmpty.Add(10).Add(20).Add(30);
            ImmutableList<int> il2 = il1.SetItem(1, 200);
            ImmutableList<int> il3 = il2.Insert(0, 5);
            ImmutableList<int> il4 = il3.RemoveAt(2);
            ImmutableList<int> il5 = il4.Remove(30);
            ImmutableList<int> il6 = il5.AddRange(new int[] { 50, 60 });
            ImmutableList<int> ilCleared = il6.Clear();
            ImmutableList<int> ilCreated = ImmutableList.Create(1, 2, 3);
            ImmutableList<int> ilRange = ImmutableList.CreateRange(Enumerable.Range(10, 3));

            ImmutableList<int>.Builder ilBuilder = ImmutableList.CreateBuilder<int>();
            ilBuilder.Add(7);
            ilBuilder.Add(8);
            ImmutableList<int> ilBuilt = ilBuilder.ToImmutable();
            ilBuilder.Add(9); // mutating builder must NOT affect ilBuilt!

            TriggerGcPressure();

            int ilSum = 0;
            foreach (int v in il6) ilSum += v;
            ImmutableList<int> linqIl = Enumerable.Range(1, 5).Select(x => x * x).ToImmutableList();

            Console.WriteLine("il:"
                + ilEmpty.IsEmpty + "," + ilEmpty.Count + "|"
                + JoinSeq(il1) + "|"
                + JoinSeq(il2) + "|"
                + JoinSeq(il3) + "|"
                + JoinSeq(il4) + "|"
                + JoinSeq(il5) + "|"
                + JoinSeq(il6) + "|"
                + ilCleared.IsEmpty + "|"
                + il6.Contains(50) + "," + il6.IndexOf(60) + "," + il6[2] + "," + ilSum + "|"
                + JoinSeq(ilCreated) + "|" + JoinSeq(ilRange) + "|" + JoinSeq(ilBuilt) + "|" + JoinSeq(linqIl));

            // 4. ImmutableDictionary<string, int> with StringComparer.OrdinalIgnoreCase + Builder + LINQ
            ImmutableDictionary<string, int> idEmpty = ImmutableDictionary<string, int>.Empty;
            ImmutableDictionary<string, int> id0 = ImmutableDictionary.Create<string, int>(StringComparer.OrdinalIgnoreCase);
            ImmutableDictionary<string, int> id1 = id0.Add("Alpha", 1).Add("Beta", 2);
            ImmutableDictionary<string, int> id2 = id1.SetItem("ALPHA", 10).SetItem("Gamma", 3);
            ImmutableDictionary<string, int> id3 = id2.Remove("beta");

            bool hasAlpha1 = id1.ContainsKey("alpha");
            int gotAlpha1;
            bool tryA1 = id1.TryGetValue("ALPHA", out gotAlpha1);
            int gotMissing;
            bool tryMiss = id3.TryGetValue("BETA", out gotMissing);

            bool keyNotFound = false;
            try { int _ = id3["beta"]; } catch (KeyNotFoundException) { keyNotFound = true; }

            // Builder
            ImmutableDictionary<string, int>.Builder idBuilder = ImmutableDictionary.CreateBuilder<string, int>(StringComparer.OrdinalIgnoreCase);
            idBuilder.Add("One", 100);
            idBuilder["Two"] = 200;
            ImmutableDictionary<string, int> idBuilt = idBuilder.ToImmutable();
            idBuilder["Three"] = 300; // must NOT mutate idBuilt!

            TriggerGcPressure();

            // foreach (KeyValuePair) + Keys + Values (sorted for deterministic output matching .NET!)
            List<string> kvPairs = new List<string>();
            foreach (KeyValuePair<string, int> kv in id3)
            {
                kvPairs.Add(kv.Key + "=" + kv.Value);
            }
            kvPairs.Sort();
            string kvStr = string.Join(",", kvPairs);

            List<string> keyList = id3.Keys.OrderBy(k => k).ToList();
            int valSum = id3.Values.Sum();

            // LINQ ToImmutableDictionary
            BoxItem[] items = new BoxItem[]
            {
                new BoxItem("Red", 10),
                new BoxItem("Blue", 20),
                new BoxItem("Green", 30)
            };
            ImmutableDictionary<string, int> linqId = items.ToImmutableDictionary(b => b.Name, b => b.Score, StringComparer.OrdinalIgnoreCase);

            Console.WriteLine("id:"
                + idEmpty.IsEmpty + "," + idEmpty.Count + "|"
                + id1.Count + ":" + id1["alpha"] + ":" + hasAlpha1 + ":" + tryA1 + ":" + gotAlpha1 + "|"
                + id2.Count + ":" + id2["alpha"] + ":" + id2["gamma"] + "|"
                + id3.Count + ":" + tryMiss + ":" + gotMissing + ":" + keyNotFound + "|"
                + kvStr + "|" + string.Join(";", keyList) + ":" + valSum + "|"
                + idBuilt.Count + ":" + idBuilt["one"] + ":" + idBuilt["TWO"] + "|"
                + linqId.Count + ":" + linqId["RED"] + ":" + linqId["blue"] + ":" + linqId["GREEN"]);

            return 0;
        }
    }
}
"#;

#[test]
fn diff_23a_01_index_range_and_memory_slicing() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("Phase23ADiff01", DIFF_23A_01_CS, cfg)?;
        assert!(
            outcome.matched,
            "diff_23a_01 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
fn diff_23a_02_array_pool_and_immutable_collections() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("Phase23ADiff02", DIFF_23A_02_CS, cfg)?;
        assert!(
            outcome.matched,
            "diff_23a_02 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
