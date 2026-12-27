//! Automated `.NET 10 LTS` vs `ForgeCLR` Debug + Release differential test suite for
//! Phase 27A:
//!
//! 1. `diff_27a_01_ordered_frozen_and_searchvalues`:
//!    - `.NET 9 / .NET 10` `System.Collections.Generic.OrderedDictionary<TKey, TValue>`
//!      (constructors, `Add`/`TryAdd`/`Insert`/`SetAt`/`GetAt`/`RemoveAt`/`IndexOf`,
//!      `Remove(K)`/`Remove(K, out V)`, `ContainsKey`/`ContainsValue`/`TryGetValue`,
//!      `Keys`/`Values`, indexer update-in-place vs append, exception parity, insertion order,
//!      `foreach` + LINQ interop).
//!    - `.NET 8–10` `System.Collections.Frozen.FrozenDictionary<TKey, TValue>` & `FrozenSet<T>`
//!      (`Empty`, `ToFrozenDictionary` KVP/keySelector/elementSelector/comparer, `ToFrozenSet`,
//!      case-sensitive `Ordinal` + `OrdinalIgnoreCase`, `Keys`/`Values`/`ContainsKey`/`TryGetValue`/
//!      indexer, `IsSubsetOf`/`IsSupersetOf`/`Overlaps`/`SetEquals`, `foreach` + LINQ interop).
//!    - `.NET 8–10` `System.Buffers.SearchValues<char>` & `SearchValues<byte>` with
//!      `MemoryExtensions` (`IndexOfAny`, `IndexOfAnyExcept`, `LastIndexOfAny`,
//!      `LastIndexOfAnyExcept`, `ContainsAny`, `ContainsAnyExcept`) over `ReadOnlySpan<T>` and
//!      `Span<T>`.
//! 2. `diff_27a_02_dotnet10_modern_linq_operators`:
//!    - `Chunk`, `DistinctBy`, `MinBy`, `MaxBy`, `ExceptBy`, `IntersectBy`, `UnionBy`,
//!      `CountBy`, `AggregateBy` (seed & seed-factory), `Index()` tuple destructuring
//!      (`foreach (var (idx, item) in ...)`), `Order()`/`OrderDescending()`, and `Take(Range)`
//!      (`1..^1`, `^3..^1`, `..3`, `2..`, clamped/empty ranges).

#![forbid(unsafe_code)]

use std::error::Error;

use forge_differential::{BuildConfiguration, DifferentialRunner};

const DIFF_27A_01_ORDERED_FROZEN_SEARCHVALUES_CS: &str = r#"using System;
using System.Buffers;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;

namespace Phase27AOrderedFrozenSearchValuesDiff
{
    public static class Program
    {
        public static int Main()
        {
            // =================================================================
            // 1. OrderedDictionary<string, int> (.NET 9 / .NET 10)
            // =================================================================
            OrderedDictionary<string, int> od = new OrderedDictionary<string, int>(4);
            od.Add("first", 10);
            od.Add("second", 20);
            od.Add("third", 30);
            bool tryAddDup = od.TryAdd("second", 99);
            bool tryAddNew = od.TryAdd("fourth", 40);

            // In-place indexer update preserves index; new key appends at end
            od["second"] = 25;
            od["fifth"] = 50;

            // Insert at index 1 -> ["first":10, "inserted":15, "second":25, "third":30, "fourth":40, "fifth":50]
            od.Insert(1, "inserted", 15);

            // SetAt(index, value) and SetAt(index, key, value)
            od.SetAt(3, 35); // "third" -> 35
            od.SetAt(4, "FOURTH", 45); // index 4 key renamed to "FOURTH", val 45

            // GetAt, IndexOf, ContainsKey, ContainsValue, TryGetValue
            KeyValuePair<string, int> at1 = od.GetAt(1);
            KeyValuePair<string, int> at4 = od.GetAt(4);
            int idxInserted = od.IndexOf("inserted");
            int idxMissing = od.IndexOf("nope");
            bool hasVal35 = od.ContainsValue(35);
            bool hasVal999 = od.ContainsValue(999);
            bool gotThird = od.TryGetValue("third", out int thirdVal);
            bool gotMiss = od.TryGetValue("missing", out int missVal);

            // RemoveAt and Remove(K, out V) and Remove(K)
            od.RemoveAt(0); // removes "first"
            bool remOutOk = od.Remove("third", out int remOutVal);
            bool remOutMiss = od.Remove("third", out int remOutVal2);
            bool remBoolOk = od.Remove("fifth");

            // Exact remaining order via foreach, Keys, Values, and LINQ
            List<string> odPairs = new List<string>();
            foreach (KeyValuePair<string, int> kv in od)
            {
                odPairs.Add(kv.Key + "=" + kv.Value);
            }
            string odKeys = string.Join(",", od.Keys);
            string odVals = string.Join(",", od.Values);
            string odLinq = string.Join(";", od.Where(kv => kv.Value >= 25).Select(kv => kv.Key + ":" + kv.Value));

            Console.WriteLine(
                "od:" + od.Count + ":" + tryAddDup + ":" + tryAddNew
                + "|at1=" + at1.Key + ":" + at1.Value
                + "|at4=" + at4.Key + ":" + at4.Value
                + "|idx=" + idxInserted + ":" + idxMissing
                + "|cv=" + hasVal35 + ":" + hasVal999
                + "|tgv=" + gotThird + ":" + thirdVal + ":" + gotMiss + ":" + missVal
                + "|rem=" + remOutOk + ":" + remOutVal + ":" + remOutMiss + ":" + remOutVal2 + ":" + remBoolOk
                + "|pairs=" + string.Join(",", odPairs)
                + "|keys=" + odKeys + "|vals=" + odVals
                + "|linq=" + odLinq);

            // OrderedDictionary with IEqualityComparer & IEnumerable<KVP> ctor + Clear + exceptions
            OrderedDictionary<string, int> odCi = new OrderedDictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            odCi.Add("Alpha", 1);
            odCi["ALPHA"] = 2; // updates in-place
            int ciIdx = odCi.IndexOf("alpha");
            bool ciHas = odCi.ContainsKey("AlPhA");

            OrderedDictionary<string, int> odFromDict = new OrderedDictionary<string, int>(od);
            int fromCount = odFromDict.Count;
            string fromOrder = string.Join(",", odFromDict.Select(kv => kv.Key + "=" + kv.Value));
            odFromDict.Clear();

            OrderedDictionary<string, int> odFromEnum = new OrderedDictionary<string, int>(
                od.Where(kv => kv.Value >= 20));
            string fromEnumOrder = string.Join(",", odFromEnum.Select(kv => kv.Key + "=" + kv.Value));

            int odExMask = 0;
            try { od.Add("inserted", 1); } catch (ArgumentException) { odExMask |= 1 << 0; }
            try { int _ = od["missing"]; } catch (KeyNotFoundException) { odExMask |= 1 << 1; }
            try { od.Insert(-1, "bad", 0); } catch (ArgumentOutOfRangeException) { odExMask |= 1 << 2; }
            try { od.Insert(od.Count + 1, "bad", 0); } catch (ArgumentOutOfRangeException) { odExMask |= 1 << 3; }
            try { od.Insert(0, "second", 0); } catch (ArgumentException) { odExMask |= 1 << 4; }
            try { od.GetAt(od.Count); } catch (ArgumentOutOfRangeException) { odExMask |= 1 << 5; }
            try { od.RemoveAt(od.Count); } catch (ArgumentOutOfRangeException) { odExMask |= 1 << 6; }
            try { od.SetAt(0, "second", 1); } catch (ArgumentException) { odExMask |= 1 << 7; }

            Console.WriteLine(
                "od2:" + odCi.Count + ":" + odCi["alpha"] + ":" + ciIdx + ":" + ciHas
                + "|from=" + fromCount + ":" + fromOrder + ":cleared=" + odFromDict.Count
                + "|enum=" + fromEnumOrder
                + "|ex=" + odExMask);

            // =================================================================
            // 2. FrozenDictionary<string, int> & FrozenSet<string> (.NET 8-10)
            // =================================================================
            FrozenDictionary<string, int> fdEmpty = FrozenDictionary<string, int>.Empty;
            FrozenDictionary<string, int> fdOrd = od.ToFrozenDictionary(StringComparer.Ordinal);
            FrozenDictionary<string, int> fdCi = new[]
            {
                new KeyValuePair<string, int>("Host", 80),
                new KeyValuePair<string, int>("Port", 443),
                new KeyValuePair<string, int>("host", 8080) // last wins under OrdinalIgnoreCase
            }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

            string[] words = new[] { "pear", "apple", "fig" };
            FrozenDictionary<string, string> fdSel1 = words.ToFrozenDictionary(w => w.ToUpperInvariant());
            FrozenDictionary<string, int> fdSel2 = words.ToFrozenDictionary(
                w => w,
                w => w.Length,
                StringComparer.OrdinalIgnoreCase);

            bool fdGotHost = fdCi.TryGetValue("HOST", out int fdHostVal);
            bool fdGotMiss = fdCi.TryGetValue("NONE", out int fdMissVal);
            int fdExMask = 0;
            try { int _ = fdOrd["SECOND"]; } catch (KeyNotFoundException) { fdExMask |= 1 << 0; }
            try { int _ = fdEmpty["x"]; } catch (KeyNotFoundException) { fdExMask |= 1 << 1; }

            List<string> fdOrdSorted = new List<string>();
            foreach (KeyValuePair<string, int> kv in fdOrd)
            {
                fdOrdSorted.Add(kv.Key + "=" + kv.Value);
            }
            fdOrdSorted.Sort(StringComparer.Ordinal);

            string fdKeysSorted = string.Join(",", fdOrd.Keys.Order(StringComparer.Ordinal));
            string fdValsSorted = string.Join(",", fdOrd.Values.Order());
            string fdLinq = string.Join(",", fdSel2.Where(kv => kv.Value >= 4).Select(kv => kv.Key + ":" + kv.Value).Order(StringComparer.Ordinal));

            Console.WriteLine(
                "fd:" + fdEmpty.Count + ":" + fdOrd.Count + ":" + fdCi.Count
                + "|ordHas=" + fdOrd.ContainsKey("second") + ":" + fdOrd.ContainsKey("SECOND")
                + "|ci=" + fdGotHost + ":" + fdHostVal + ":" + fdGotMiss + ":" + fdMissVal + ":" + fdCi["port"]
                + "|sel1=" + fdSel1["APPLE"] + ":" + fdSel1.Count
                + "|sel2=" + fdSel2["PEAR"] + ":" + fdSel2["FIG"]
                + "|sorted=" + string.Join(",", fdOrdSorted)
                + "|keys=" + fdKeysSorted + "|vals=" + fdValsSorted
                + "|linq=" + fdLinq + "|ex=" + fdExMask);

            FrozenSet<string> fsEmpty = FrozenSet<string>.Empty;
            FrozenSet<string> fsOrd = new[] { "alpha", "beta", "alpha", "gamma" }.ToFrozenSet(StringComparer.Ordinal);
            FrozenSet<string> fsCi = new[] { "Alpha", "BETA", "alpha" }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

            List<string> fsItems = new List<string>();
            foreach (string s in fsOrd)
            {
                fsItems.Add(s);
            }
            fsItems.Sort(StringComparer.Ordinal);

            Console.WriteLine(
                "fs:" + fsEmpty.Count + ":" + fsOrd.Count + ":" + fsCi.Count
                + "|ord=" + fsOrd.Contains("alpha") + ":" + fsOrd.Contains("ALPHA")
                + "|ci=" + fsCi.Contains("alpha") + ":" + fsCi.Contains("beta") + ":" + fsCi.Contains("delta")
                + "|sub=" + fsCi.IsSubsetOf(new[] { "ALPHA", "beta", "gamma" })
                + ":" + fsCi.IsSubsetOf(new[] { "ALPHA" })
                + "|sup=" + fsOrd.IsSupersetOf(new[] { "alpha", "gamma" })
                + ":" + fsOrd.IsSupersetOf(new[] { "alpha", "delta" })
                + "|ov=" + fsCi.Overlaps(new[] { "zzz", "BETA" })
                + ":" + fsCi.Overlaps(new[] { "zzz", "yyy" })
                + "|eq=" + fsCi.SetEquals(new[] { "beta", "ALPHA", "beta" })
                + ":" + fsCi.SetEquals(new[] { "beta" })
                + "|items=" + string.Join(",", fsItems)
                + "|linq=" + string.Join(",", fsOrd.Where(s => s.Length >= 5).Order(StringComparer.Ordinal)));

            // =================================================================
            // 3. SearchValues<char> & SearchValues<byte> + MemoryExtensions
            // =================================================================
            SearchValues<char> vowels = SearchValues.Create("aeiouğ");
            SearchValues<char> digits = SearchValues.Create("0123456789".AsSpan());
            SearchValues<byte> crlf = SearchValues.Create(new byte[] { 0x0D, 0x0A, 0xFF });
            SearchValues<byte> asciiDigits = SearchValues.Create(new ReadOnlySpan<byte>(new byte[] { (byte)'0', (byte)'1', (byte)'2' }));

            ReadOnlySpan<char> roText = "rhythm ğ blues".AsSpan();
            char[] mutableChars = "00123a99".ToCharArray();
            Span<char> mutCharSpan = mutableChars.AsSpan();
            ReadOnlySpan<char> emptyChars = ReadOnlySpan<char>.Empty;

            byte[] rawBytes = new byte[] { 0x41, 0x42, 0x0D, 0x43, 0x0A, 0xFF, 0x44 };
            ReadOnlySpan<byte> roBytes = rawBytes.AsSpan();
            Span<byte> mutBytes = new byte[] { (byte)'0', (byte)'1', (byte)'2', (byte)'0' }.AsSpan();

            int svExMask = 0;
            try
            {
                SearchValues<char> nullSv = null;
                int _ = roText.IndexOfAny(nullSv);
            }
            catch (ArgumentNullException)
            {
                svExMask |= 1 << 0;
            }

            Console.WriteLine(
                "svc:" + vowels.Contains('e') + ":" + vowels.Contains('ğ') + ":" + vowels.Contains('z')
                + "|ioa=" + roText.IndexOfAny(vowels)
                + "|ioae=" + mutCharSpan.IndexOfAnyExcept(digits)
                + "|lioa=" + roText.LastIndexOfAny(vowels)
                + "|lioae=" + mutCharSpan.LastIndexOfAnyExcept(digits)
                + "|ca=" + roText.ContainsAny(vowels) + ":" + roText.ContainsAny(digits)
                + "|cae=" + mutCharSpan.ContainsAnyExcept(digits) + ":" + "12345".AsSpan().ContainsAnyExcept(digits)
                + "|empty=" + emptyChars.IndexOfAny(vowels) + ":" + emptyChars.IndexOfAnyExcept(vowels)
                + ":" + emptyChars.LastIndexOfAny(vowels) + ":" + emptyChars.LastIndexOfAnyExcept(vowels)
                + ":" + emptyChars.ContainsAny(vowels) + ":" + emptyChars.ContainsAnyExcept(vowels)
                + "|ex=" + svExMask);

            Console.WriteLine(
                "svb:" + crlf.Contains((byte)0x0A) + ":" + crlf.Contains((byte)0xFF) + ":" + crlf.Contains((byte)0x00)
                + "|ioa=" + roBytes.IndexOfAny(crlf)
                + "|ioae=" + roBytes.IndexOfAnyExcept(crlf)
                + "|lioa=" + roBytes.LastIndexOfAny(crlf)
                + "|lioae=" + roBytes.LastIndexOfAnyExcept(crlf)
                + "|ca=" + roBytes.ContainsAny(crlf) + ":" + mutBytes.ContainsAny(crlf)
                + "|cae=" + mutBytes.ContainsAnyExcept(asciiDigits) + ":" + roBytes.ContainsAnyExcept(crlf));

            return 0;
        }
    }
}
"#;

const DIFF_27A_02_MODERN_LINQ_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Linq;

namespace Phase27AModernLinqDiff
{
    public sealed class Item
    {
        public string Category;
        public string Name;
        public int Score;

        public Item(string category, string name, int score)
        {
            Category = category;
            Name = name;
            Score = score;
        }
    }

    public static class Program
    {
        public static int Main()
        {
            // 1. Chunk(size) + invalid size exception
            int[] nums = new[] { 1, 2, 3, 4, 5, 6, 7 };
            List<string> chunks = new List<string>();
            foreach (int[] c in nums.Chunk(3))
            {
                chunks.Add("[" + string.Join(",", c) + "]");
            }
            int emptyChunkCount = Array.Empty<int>().Chunk(2).Count();
            int chunkExMask = 0;
            try { _ = nums.Chunk(0).ToList(); } catch (ArgumentOutOfRangeException) { chunkExMask |= 1 << 0; }
            try { _ = nums.Chunk(-2).ToList(); } catch (ArgumentOutOfRangeException) { chunkExMask |= 1 << 1; }
            Console.WriteLine("chunk:" + string.Join("|", chunks) + ":empty=" + emptyChunkCount + ":ex=" + chunkExMask);

            // 2. DistinctBy, MinBy, MaxBy
            Item[] catalog = new[]
            {
                new Item("fruit", "apple", 50),
                new Item("veg", "carrot", 30),
                new Item("FRUIT", "apricot", 90),
                new Item("grain", "oat", 30),
                new Item("veg", "celery", 90),
                new Item("fruit", "banana", 40)
            };

            string distinctOrd = string.Join(",", catalog.DistinctBy(x => x.Category).Select(x => x.Name));
            string distinctCi = string.Join(",", catalog.DistinctBy(x => x.Category, StringComparer.OrdinalIgnoreCase).Select(x => x.Name));

            Item minScore = catalog.MinBy(x => x.Score); // tie 30 -> first seen ("carrot")
            Item maxScore = catalog.MaxBy(x => x.Score); // tie 90 -> first seen ("apricot")
            Item emptyRefMin = Array.Empty<Item>().MinBy(x => x.Score);
            Item emptyRefMax = Array.Empty<Item>().MaxBy(x => x.Score);

            int minMaxExMask = 0;
            try { _ = Array.Empty<int>().MinBy(x => x); } catch (InvalidOperationException) { minMaxExMask |= 1 << 0; }
            try { _ = Array.Empty<int>().MaxBy(x => x); } catch (InvalidOperationException) { minMaxExMask |= 1 << 1; }

            Console.WriteLine(
                "by:" + distinctOrd + "|" + distinctCi
                + "|min=" + minScore.Name + ":" + minScore.Score
                + "|max=" + maxScore.Name + ":" + maxScore.Score
                + "|emptyRef=" + (emptyRefMin == null) + ":" + (emptyRefMax == null)
                + "|ex=" + minMaxExMask);

            // 3. ExceptBy, IntersectBy, UnionBy
            Item[] secondCatalog = new[]
            {
                new Item("dairy", "milk", 60),
                new Item("fruit", "mango", 70),
                new Item("spice", "cumin", 80)
            };
            string exceptOrd = string.Join(",", catalog.ExceptBy(new[] { "veg", "grain" }, x => x.Category).Select(x => x.Name));
            string exceptCi = string.Join(",", catalog.ExceptBy(new[] { "fruit", "grain" }, x => x.Category, StringComparer.OrdinalIgnoreCase).Select(x => x.Name));
            string intersectOrd = string.Join(",", catalog.IntersectBy(new[] { "grain", "fruit", "missing" }, x => x.Category).Select(x => x.Name));
            string intersectCi = string.Join(",", catalog.IntersectBy(new[] { "FRUIT", "VEG" }, x => x.Category, StringComparer.OrdinalIgnoreCase).Select(x => x.Name));
            string unionOrd = string.Join(",", catalog.UnionBy(secondCatalog, x => x.Category).Select(x => x.Name));
            string unionCi = string.Join(",", catalog.UnionBy(secondCatalog, x => x.Category, StringComparer.OrdinalIgnoreCase).Select(x => x.Name));

            Console.WriteLine(
                "setby:ex=" + exceptOrd + "|" + exceptCi
                + "|in=" + intersectOrd + "|" + intersectCi
                + "|un=" + unionOrd + "|" + unionCi);

            // 4. .NET 9 / .NET 10 CountBy
            string countOrd = string.Join(",", catalog.CountBy(x => x.Category).Select(kv => kv.Key + "=" + kv.Value));
            string countCi = string.Join(",", catalog.CountBy(x => x.Category, StringComparer.OrdinalIgnoreCase).Select(kv => kv.Key + "=" + kv.Value));
            int countEmpty = Array.Empty<Item>().CountBy(x => x.Category).Count();
            Console.WriteLine("countby:" + countOrd + "|" + countCi + ":empty=" + countEmpty);

            // 5. .NET 9 / .NET 10 AggregateBy (static seed + seed-factory + comparer)
            string aggSeed = string.Join(
                ",",
                catalog.AggregateBy(
                    x => x.Category,
                    0,
                    (acc, item) => acc + item.Score,
                    StringComparer.OrdinalIgnoreCase)
                .Select(kv => kv.Key + "=" + kv.Value));

            string aggFactory = string.Join(
                ";",
                catalog.AggregateBy(
                    x => x.Category.ToLowerInvariant(),
                    key => key + ":",
                    (acc, item) => acc + item.Name + "(" + item.Score + ")+")
                .Select(kv => kv.Key + "=>" + kv.Value));

            int aggEmpty = Array.Empty<Item>().AggregateBy(x => x.Category, 0, (a, b) => a + b.Score).Count();
            Console.WriteLine("aggby:" + aggSeed + "|" + aggFactory + ":empty=" + aggEmpty);

            // 6. .NET 9 / .NET 10 Index() with tuple destructuring
            string[] letters = new[] { "alpha", "beta", "gamma", "delta" };
            List<string> indexed = new List<string>();
            foreach (var (idx, item) in letters.Index())
            {
                indexed.Add(idx + ":" + item);
            }
            string indexedFiltered = string.Join(",", letters.Index().Where(t => t.Index % 2 == 1).Select(t => t.Index + "=" + t.Item));
            Console.WriteLine("index:" + string.Join(",", indexed) + "|odd=" + indexedFiltered);

            // 7. .NET 7-10 Order() / OrderDescending() + Take(Range)
            int[] unsorted = new[] { 42, 7, 19, 7, 100, 3 };
            string ordAsc = string.Join(",", unsorted.Order());
            string ordDesc = string.Join(",", unsorted.OrderDescending());
            string[] mixedCase = new[] { "banana", "Apple", "cherry", "apricot" };
            string strOrdCi = string.Join(",", mixedCase.Order(StringComparer.OrdinalIgnoreCase));
            string strOrdDescCi = string.Join(",", mixedCase.OrderDescending(StringComparer.OrdinalIgnoreCase));

            int[] seq = new[] { 10, 20, 30, 40, 50, 60 };
            string r1 = string.Join(",", seq.Take(1..^1));
            string r2 = string.Join(",", seq.Take(^3..^1));
            string r3 = string.Join(",", seq.Take(..3));
            string r4 = string.Join(",", seq.Take(4..));
            string r5 = string.Join(",", seq.Take(4..2));    // inverted -> empty
            string r6 = string.Join(",", seq.Take(0..100));  // clamped -> full
            string r7 = string.Join(",", seq.Take(^10..^8)); // clamped -> empty

            Console.WriteLine(
                "order:" + ordAsc + "|" + ordDesc + "|" + strOrdCi + "|" + strOrdDescCi
                + "|range:" + r1 + "|" + r2 + "|" + r3 + "|" + r4 + "|e1=" + r5 + "|full=" + r6 + "|e2=" + r7);

            return 0;
        }
    }
}
"#;

#[test]
fn diff_27a_01_ordered_frozen_and_searchvalues() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "Phase27AOrderedFrozenSearchValuesDiff",
            DIFF_27A_01_ORDERED_FROZEN_SEARCHVALUES_CS,
            cfg,
        )?;
        assert!(
            outcome.matched,
            "diff_27a_01 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
fn diff_27a_02_dotnet10_modern_linq_operators() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "Phase27AModernLinqDiff",
            DIFF_27A_02_MODERN_LINQ_CS,
            cfg,
        )?;
        assert!(
            outcome.matched,
            "diff_27a_02 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
