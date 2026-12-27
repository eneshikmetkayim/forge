//! Automated `.NET 10 LTS` vs `ForgeCLR` Debug + Release differential test suite for
//! Phase 25A:
//!
//! 1. `diff_25a_01_zip_archive_and_bidirectional_interop`: pure-safe PKWARE
//!    `System.IO.Compression.ZipArchive` & `ZipArchiveEntry` across `MemoryStream` and
//!    `FileStream`, `Optimal`/`Fastest`/`NoCompression`/`SmallestSize`, nested paths,
//!    UTF-8 + binary + empty payloads, `Update` mode (`Delete` + `CreateEntry`),
//!    `leaveOpen`, `InvalidDataException` & `NotSupportedException` parity, PLUS real
//!    bidirectional `.NET 10` <-> `ForgeCLR` ZIP byte interoperability in BOTH directions!
//! 2. `diff_25a_02_sorted_collections_linkedlist_and_lazy`: GC-traced
//!    `SortedDictionary<TKey, TValue>` (default + `StringComparer.OrdinalIgnoreCase` +
//!    custom `IComparer<T>`), `SortedSet<T>` (`Min`/`Max`/`GetViewBetween`/set algebra/
//!    `Reverse`/LINQ), `LinkedList<T>` & `LinkedListNode<T>` (`AddFirst`/`AddLast`/
//!    `AddBefore`/`AddAfter`/`Remove`/`Find`/`FindLast`/`Next`/`Previous`/`List`/LINQ),
//!    and multi-threaded `System.Lazy<T>` single-init + cached-exception proof with
//!    `Task.Run` + `Interlocked.Increment` (Debug + Release).

#![forbid(unsafe_code)]

use std::error::Error;

use forge_differential::{BuildConfiguration, DifferentialRunner};

const DIFF_25A_01_ZIP_CS: &str = r#"using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;

namespace Phase25AZipArchiveDiff
{
    public static class Program
    {
        public static int Main()
        {
            // 1. Multi-entry MemoryStream ZIP creation (Optimal, Fastest, NoCompression, SmallestSize, nested UTF-8, binary, empty)
            StringBuilder readmeSb = new StringBuilder();
            for (int r = 0; r < 12; r++)
            {
                readmeSb.Append("FORGE Phase 25A ZIP Archive! Türkçe: şğiüöç ŞĞİÜÖÇ.\n");
            }
            string readmeText = readmeSb.ToString();
            string notesText = "Fastest compression entry with nested path!";
            byte[] rawBinary = new byte[256];
            for (int i = 0; i < 256; i++)
            {
                rawBinary[i] = (byte)((i * 37 + 13) & 0xFF);
            }

            byte[] zipBytes;
            using (MemoryStream ms = new MemoryStream())
            {
                using (ZipArchive archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
                {
                    if (archive.Mode != ZipArchiveMode.Create) return 11;

                    ZipArchiveEntry e1 = archive.CreateEntry("docs/readme.txt", CompressionLevel.Optimal);
                    using (Stream s = e1.Open())
                    using (StreamWriter sw = new StreamWriter(s))
                    {
                        sw.Write(readmeText);
                    }

                    ZipArchiveEntry e2 = archive.CreateEntry("docs/sub/notlar_türkçe.txt", CompressionLevel.Fastest);
                    using (Stream s = e2.Open())
                    using (StreamWriter sw = new StreamWriter(s))
                    {
                        sw.Write(notesText);
                    }

                    ZipArchiveEntry e3 = archive.CreateEntry("data/bin/payload.bin", CompressionLevel.NoCompression);
                    using (Stream s = e3.Open())
                    {
                        s.Write(rawBinary, 0, rawBinary.Length);
                    }

                    ZipArchiveEntry e4 = archive.CreateEntry("empty/zero.txt", CompressionLevel.SmallestSize);
                    using (Stream s = e4.Open())
                    {
                        // intentionally empty
                    }
                }
                // leaveOpen: true kept ms alive & readable
                zipBytes = ms.ToArray();
            }

            // 2. Read back from MemoryStream and validate metadata, CRC32, names, and payloads
            List<string> readSummary = new List<string>();
            using (MemoryStream readMs = new MemoryStream(zipBytes))
            using (ZipArchive readArch = new ZipArchive(readMs, ZipArchiveMode.Read))
            {
                int count = readArch.Entries.Count;
                ZipArchiveEntry missing = readArch.GetEntry("does/not/exist.txt");
                ZipArchiveEntry readmeEntry = readArch.GetEntry("docs/readme.txt");
                ZipArchiveEntry binEntry = readArch.GetEntry("data/bin/payload.bin");
                ZipArchiveEntry emptyEntry = readArch.GetEntry("empty/zero.txt");

                string readmeOut;
                using (StreamReader sr = new StreamReader(readmeEntry.Open(), Encoding.UTF8))
                {
                    readmeOut = sr.ReadToEnd();
                }

                byte[] binOut;
                using (Stream bs = binEntry.Open())
                using (MemoryStream copy = new MemoryStream())
                {
                    bs.CopyTo(copy);
                    binOut = copy.ToArray();
                }
                bool binMatch = binOut.Length == rawBinary.Length;
                for (int i = 0; i < rawBinary.Length && binMatch; i++)
                {
                    if (binOut[i] != rawBinary[i]) binMatch = false;
                }

                byte[] emptyOut;
                using (Stream es = emptyEntry.Open())
                using (MemoryStream copy = new MemoryStream())
                {
                    es.CopyTo(copy);
                    emptyOut = copy.ToArray();
                }

                foreach (ZipArchiveEntry e in readArch.Entries)
                {
                    readSummary.Add(e.FullName + "|" + e.Name + "|" + e.Length + "|" + e.Crc32);
                }

                Console.WriteLine(
                    "read:" + readArch.Mode + ":" + count + ":" + (missing == null)
                    + "|readme=" + (readmeOut == readmeText) + ":" + (readmeEntry.CompressedLength < readmeEntry.Length)
                    + "|bin=" + binMatch + ":" + (binEntry.CompressedLength == binEntry.Length)
                    + "|empty=" + emptyOut.Length
                    + "|entries=" + string.Join(";", readSummary));
            }

            // 3. Update mode on a real FileStream (Delete + CreateEntry + verify re-open)
            string tempZip = Path.Combine(Path.GetTempPath(), "forge_p25a_" + Guid.NewGuid().ToString("N") + ".zip");
            try
            {
                using (FileStream fs = new FileStream(tempZip, FileMode.Create, FileAccess.ReadWrite))
                {
                    fs.Write(zipBytes, 0, zipBytes.Length);
                }

                using (FileStream fs = new FileStream(tempZip, FileMode.Open, FileAccess.ReadWrite))
                using (ZipArchive upd = new ZipArchive(fs, ZipArchiveMode.Update))
                {
                    ZipArchiveEntry toDelete = upd.GetEntry("empty/zero.txt");
                    toDelete.Delete();

                    ZipArchiveEntry added = upd.CreateEntry("added/patch.txt", CompressionLevel.Optimal);
                    using (StreamWriter sw = new StreamWriter(added.Open()))
                    {
                        sw.Write("Updated via ZipArchiveMode.Update!");
                    }
                }

                using (FileStream fs = new FileStream(tempZip, FileMode.Open, FileAccess.Read))
                using (ZipArchive verify = new ZipArchive(fs, ZipArchiveMode.Read))
                {
                    List<string> names = verify.Entries.Select(e => e.FullName).ToList();
                    string patchText;
                    using (StreamReader sr = new StreamReader(verify.GetEntry("added/patch.txt").Open(), Encoding.UTF8))
                    {
                        patchText = sr.ReadToEnd();
                    }
                    Console.WriteLine(
                        "update:" + verify.Entries.Count + ":" + (verify.GetEntry("empty/zero.txt") == null)
                        + ":" + string.Join(",", names)
                        + "|patch=" + patchText);
                }
            }
            finally
            {
                if (File.Exists(tempZip))
                {
                    File.Delete(tempZip);
                }
            }

            // 4. Exception & leaveOpen parity checks
            int exMask = 0;
            try
            {
                using (MemoryStream bad = new MemoryStream(new byte[] { 1, 2, 3, 4, 5, 6 }))
                using (ZipArchive _ = new ZipArchive(bad, ZipArchiveMode.Read)) { }
            }
            catch (InvalidDataException) { exMask |= 1 << 0; }

            try
            {
                using (MemoryStream ms = new MemoryStream(zipBytes))
                using (ZipArchive ro = new ZipArchive(ms, ZipArchiveMode.Read))
                {
                    ro.CreateEntry("nope.txt");
                }
            }
            catch (NotSupportedException) { exMask |= 1 << 1; }

            try
            {
                using (MemoryStream ms = new MemoryStream())
                using (ZipArchive cw = new ZipArchive(ms, ZipArchiveMode.Create))
                {
                    _ = cw.Entries;
                }
            }
            catch (NotSupportedException) { exMask |= 1 << 2; }

            try
            {
                MemoryStream closedMs = new MemoryStream();
                using (ZipArchive _ = new ZipArchive(closedMs, ZipArchiveMode.Create, leaveOpen: false)) { }
                _ = closedMs.Position;
            }
            catch (ObjectDisposedException) { exMask |= 1 << 3; }

            Console.WriteLine("ex:" + exMask);
            return 0;
        }
    }
}
"#;

const ZIP_BIDIR_PRODUCER_CS: &str = r#"using System;
using System.IO;
using System.IO.Compression;
using System.Text;

namespace Phase25AZipBidirProducer
{
    public static class Program
    {
        public static int Main()
        {
            byte[] zipBytes;
            using (MemoryStream ms = new MemoryStream())
            {
                using (ZipArchive arch = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
                {
                    // Dynamic-Huffman-inducing diverse + repetitive UTF-8 text (Optimal)
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < 40; i++)
                    {
                        sb.Append("FORGE<->DOTNET10 ZipArchive Interop #");
                        sb.Append(i);
                        sb.Append(" Türkçe: şğiüöç ŞĞİÜÖÇ ");
                        sb.Append((char)('A' + (i % 26)));
                        sb.Append('\n');
                    }
                    ZipArchiveEntry e1 = arch.CreateEntry("interop/text.txt", CompressionLevel.Optimal);
                    using (StreamWriter sw = new StreamWriter(e1.Open()))
                    {
                        sw.Write(sb.ToString());
                    }

                    // Stored binary payload
                    byte[] bin = new byte[128];
                    for (int i = 0; i < bin.Length; i++) bin[i] = (byte)(255 - i);
                    ZipArchiveEntry e2 = arch.CreateEntry("interop/bytes.bin", CompressionLevel.NoCompression);
                    using (Stream s = e2.Open())
                    {
                        s.Write(bin, 0, bin.Length);
                    }

                    // Empty entry
                    ZipArchiveEntry e3 = arch.CreateEntry("interop/empty.dat", CompressionLevel.Fastest);
                    using (Stream s = e3.Open()) { }
                }
                zipBytes = ms.ToArray();
            }

            Console.WriteLine(Convert.ToBase64String(zipBytes));
            return 0;
        }
    }
}
"#;

const DIFF_25A_02_SORTED_LINKED_LAZY_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace Phase25ASortedLinkedLazyDiff
{
    public sealed class DescendingIntComparer : IComparer<int>
    {
        public int Compare(int x, int y)
        {
            if (x == y) return 0;
            return x < y ? 1 : -1;
        }
    }

    public sealed class LazyDefaultPayload
    {
        public string Tag { get; }
        public LazyDefaultPayload()
        {
            Tag = "default-ctor-ok";
        }
    }

    public sealed class SharedLazyToken
    {
        public int Id { get; }
        public SharedLazyToken(int id)
        {
            Id = id;
        }
    }

    public static class Program
    {
        public static int Main()
        {
            // 1. SortedDictionary<string, int>: default ordinal order + StringComparer.OrdinalIgnoreCase + custom comparer
            var sd = new SortedDictionary<string, int>();
            sd.Add("cherry", 30);
            sd.Add("apple", 10);
            sd["banana"] = 20;
            sd["banana"] = 25; // upsert
            sd.Add("date", 40);

            bool hasApple = sd.ContainsKey("apple");
            bool hasVal25 = sd.ContainsValue(25);
            bool tryOk = sd.TryGetValue("cherry", out int cherryVal);
            bool tryMiss = sd.TryGetValue("fig", out int figVal);
            bool removedDate = sd.Remove("date");
            bool removedMiss = sd.Remove("fig");

            List<string> sdPairs = new List<string>();
            foreach (KeyValuePair<string, int> kv in sd)
            {
                sdPairs.Add(kv.Key + "=" + kv.Value);
            }
            string sdKeys = string.Join(",", sd.Keys);
            string sdVals = string.Join(",", sd.Values);
            int sdLinqSum = sd.Where(kv => kv.Value >= 20).Select(kv => kv.Value).Sum();

            int sdExMask = 0;
            try { sd.Add("apple", 99); } catch (ArgumentException) { sdExMask |= 1 << 0; }
            try { _ = sd["missing"]; } catch (KeyNotFoundException) { sdExMask |= 1 << 1; }

            var sdCi = new SortedDictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            sdCi.Add("Bravo", 2);
            sdCi.Add("alpha", 1);
            sdCi["ALPHA"] = 100; // case-insensitive upsert
            sdCi.Add("charlie", 3);
            string sdCiOrder = string.Join(",", sdCi.Select(kv => kv.Key + ":" + kv.Value));

            var sdDesc = new SortedDictionary<int, string>(new DescendingIntComparer());
            sdDesc.Add(1, "one");
            sdDesc.Add(3, "three");
            sdDesc.Add(2, "two");
            string sdDescOrder = string.Join(",", sdDesc.Select(kv => kv.Key + ":" + kv.Value));

            sd.Clear();
            Console.WriteLine(
                "sd:" + string.Join(";", sdPairs) + "|keys=" + sdKeys + "|vals=" + sdVals
                + "|linq=" + sdLinqSum + "|flags=" + hasApple + "," + hasVal25 + "," + tryOk + ":" + cherryVal
                + "," + tryMiss + ":" + figVal + "," + removedDate + "," + removedMiss + "|afterClear=" + sd.Count
                + "|ci=" + sdCiOrder + "|desc=" + sdDescOrder + "|ex=" + sdExMask);

            // 2. SortedSet<int> & SortedSet<string>(OrdinalIgnoreCase)
            var setA = new SortedSet<int>(new[] { 50, 10, 30, 20, 40, 30, 10 });
            bool addNew = setA.Add(25);
            bool addDup = setA.Add(20);
            bool remOk = setA.Remove(50);
            bool remMiss = setA.Remove(99);
            SortedSet<int> view = setA.GetViewBetween(20, 40);
            int viewMin = view.Min;
            int viewMax = view.Max;
            string viewStr = string.Join(",", view);
            string revStr = string.Join(",", setA.Reverse());
            int ssLinqSum = setA.Where(x => x > 15).Sum();

            var setB = new SortedSet<int>(new[] { 20, 25, 30 });
            bool isSub = setB.IsSubsetOf(setA);
            var setC = new SortedSet<int>(new[] { 10, 20, 25, 30, 40 });
            bool eqBefore = setA.SetEquals(setC);
            setA.UnionWith(new[] { 5, 60, 20 });
            string afterUnion = string.Join(",", setA);
            setA.ExceptWith(new[] { 5, 25 });
            string afterExcept = string.Join(",", setA);
            setA.IntersectWith(new[] { 10, 30, 60, 100 });
            string afterIntersect = string.Join(",", setA);

            var setStr = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            setStr.Add("Delta");
            setStr.Add("alpha");
            bool ciDup = setStr.Add("ALPHA");
            setStr.Add("charlie");
            string ciSetOrder = string.Join(",", setStr);

            int ssExMask = 0;
            try { _ = setA.GetViewBetween(100, 10); } catch (ArgumentException) { ssExMask |= 1 << 0; }
            setA.Clear();
            Console.WriteLine(
                "ss:min=" + viewMin + ",max=" + viewMax + "|view=" + viewStr + "|rev=" + revStr
                + "|linq=" + ssLinqSum + "|ops=" + addNew + "," + addDup + "," + remOk + "," + remMiss
                + "," + isSub + "," + eqBefore + "|u=" + afterUnion + "|e=" + afterExcept + "|i=" + afterIntersect
                + "|ci=" + ciSetOrder + ":" + ciDup + "|afterClear=" + setA.Count + ":" + setA.Min + ":" + setA.Max
                + "|ex=" + ssExMask);

            // 3. LinkedList<string> & LinkedListNode<string>
            var ll = new LinkedList<string>(new[] { "beta", "gamma" });
            LinkedListNode<string> firstNode = ll.AddFirst("alpha");
            LinkedListNode<string> lastNode = ll.AddLast("omega");
            LinkedListNode<string> gammaNode = ll.Find("gamma");
            LinkedListNode<string> beforeGamma = ll.AddBefore(gammaNode, "beta2");
            LinkedListNode<string> afterGamma = ll.AddAfter(gammaNode, "delta");
            beforeGamma.Value = "beta-two";
            ll.AddLast("alpha");
            LinkedListNode<string> lastAlpha = ll.FindLast("alpha");
            bool sameNode = ReferenceEquals(firstNode, lastAlpha);
            string nav = firstNode.Value + "->" + firstNode.Next.Value + "|" + lastNode.Previous.Value + "->" + lastNode.Value;
            ll.Remove(lastAlpha);
            bool detachedNull = (lastAlpha.List == null && lastAlpha.Next == null && lastAlpha.Previous == null);
            bool remVal = ll.Remove("beta-two");
            ll.RemoveFirst();
            ll.RemoveLast();
            string llItems = string.Join(",", ll);
            string llLinq = string.Join("-", ll.Select(s => s.ToUpperInvariant()));
            bool llHasGamma = ll.Contains("gamma");
            ll.Clear();
            bool clearedDetached = (gammaNode.List == null && ll.First == null && ll.Last == null && ll.Count == 0);

            int llExMask = 0;
            try { ll.RemoveFirst(); } catch (InvalidOperationException) { llExMask |= 1 << 0; }
            try { ll.RemoveLast(); } catch (InvalidOperationException) { llExMask |= 1 << 1; }
            Console.WriteLine(
                "ll:" + llItems + "|linq=" + llLinq + "|nav=" + nav + "|same=" + sameNode
                + "|det=" + detachedNull + "," + remVal + "," + llHasGamma + "," + clearedDetached
                + "|ex=" + llExMask);

            // 4. Thread-safe Lazy<T>: default ctor, non-thread-safe, multi-threaded single-init proof, cached exception
            var lazyDef = new Lazy<LazyDefaultPayload>();
            bool defBefore = lazyDef.IsValueCreated;
            string defTag = lazyDef.Value.Tag;
            bool defAfter = lazyDef.IsValueCreated;

            var lazyInt = new Lazy<int>(() => 42, isThreadSafe: false);
            bool intBefore = lazyInt.IsValueCreated;
            int intVal = lazyInt.Value;
            bool intAfter = lazyInt.IsValueCreated;

            int initCount = 0;
            var sharedLazy = new Lazy<SharedLazyToken>(() =>
            {
                int n = Interlocked.Increment(ref initCount);
                Thread.Sleep(25);
                return new SharedLazyToken(n * 100);
            }, isThreadSafe: true);

            Task<SharedLazyToken>[] tasks = new Task<SharedLazyToken>[8];
            for (int t = 0; t < tasks.Length; t++)
            {
                tasks[t] = Task.Run(() => sharedLazy.Value);
            }
            SharedLazyToken[] results = Task.WhenAll(tasks).Result;

            SharedLazyToken firstToken = results[0];
            bool allSameRef = true;
            for (int t = 1; t < results.Length; t++)
            {
                if (!ReferenceEquals(firstToken, results[t]))
                {
                    allSameRef = false;
                }
            }

            // Cached exception under ExecutionAndPublication
            int faultRuns = 0;
            var faultLazy = new Lazy<int>(() =>
            {
                Interlocked.Increment(ref faultRuns);
                throw new InvalidOperationException("lazy-boom");
            });
            int faultCatches = 0;
            for (int attempt = 0; attempt < 2; attempt++)
            {
                try { _ = faultLazy.Value; }
                catch (InvalidOperationException) { faultCatches++; }
            }

            Console.WriteLine(
                "lazy:def=" + defBefore + "->" + defAfter + ":" + defTag
                + "|ns=" + intBefore + "->" + intAfter + ":" + intVal
                + "|mt=" + initCount + ":" + firstToken.Id + ":" + allSameRef + ":" + sharedLazy.IsValueCreated
                + "|fault=" + faultRuns + ":" + faultCatches + ":" + faultLazy.IsValueCreated);
            return 0;
        }
    }
}
"#;

fn build_zip_bidir_consumer_cs(zip_b64: &str) -> String {
    format!(
        r#"using System;
using System.IO;
using System.IO.Compression;
using System.Text;

namespace Phase25AZipBidirConsumer
{{
    public static class Program
    {{
        public static int Main()
        {{
            byte[] zip = Convert.FromBase64String("{zip_b64}");

            StringBuilder expectedSb = new StringBuilder();
            for (int i = 0; i < 40; i++)
            {{
                expectedSb.Append("FORGE<->DOTNET10 ZipArchive Interop #");
                expectedSb.Append(i);
                expectedSb.Append(" Türkçe: şğiüöç ŞĞİÜÖÇ ");
                expectedSb.Append((char)('A' + (i % 26)));
                expectedSb.Append('\n');
            }}
            string expectedText = expectedSb.ToString();

            using (MemoryStream ms = new MemoryStream(zip))
            using (ZipArchive arch = new ZipArchive(ms, ZipArchiveMode.Read))
            {{
                if (arch.Entries.Count != 3) return 1;

                ZipArchiveEntry e1 = arch.GetEntry("interop/text.txt");
                string actualText;
                using (StreamReader sr = new StreamReader(e1.Open(), Encoding.UTF8))
                {{
                    actualText = sr.ReadToEnd();
                }}

                ZipArchiveEntry e2 = arch.GetEntry("interop/bytes.bin");
                byte[] actualBin;
                using (Stream bs = e2.Open())
                using (MemoryStream copy = new MemoryStream())
                {{
                    bs.CopyTo(copy);
                    actualBin = copy.ToArray();
                }}
                bool binOk = actualBin.Length == 128;
                for (int i = 0; i < 128 && binOk; i++)
                {{
                    if (actualBin[i] != (byte)(255 - i)) binOk = false;
                }}

                ZipArchiveEntry e3 = arch.GetEntry("interop/empty.dat");
                byte[] actualEmpty;
                using (Stream es = e3.Open())
                using (MemoryStream copy = new MemoryStream())
                {{
                    es.CopyTo(copy);
                    actualEmpty = copy.ToArray();
                }}

                bool ok = (actualText == expectedText) && binOk && (actualEmpty.Length == 0)
                    && (e1.Name == "text.txt") && (e2.Name == "bytes.bin") && (e3.Name == "empty.dat");
                Console.WriteLine("bidir:" + ok + ":" + e1.Crc32 + ":" + e2.Crc32 + ":" + e3.Crc32);
                return ok ? 0 : 2;
            }}
        }}
    }}
}}
"#
    )
}

#[test]
fn diff_25a_01_zip_archive_and_bidirectional_interop() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("Phase25AZipArchiveDiff", DIFF_25A_01_ZIP_CS, cfg)?;
        assert!(
            outcome.matched,
            "diff_25a_01 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
            outcome.dotnet_exit_code,
            outcome.dotnet_stdout,
            outcome.forge_exit_code,
            outcome.forge_stdout,
            outcome.forge_cli_exit_code,
            outcome.forge_cli_stdout,
            outcome.forge_cli_stderr
        );
    }

    // Real bidirectional `.NET 10` <-> `ForgeCLR` ZIP byte interop!
    let producer_asm = runner.compile_csharp_source(
        "Phase25AZipBidirProducer",
        ZIP_BIDIR_PRODUCER_CS,
        BuildConfiguration::Release,
    )?;

    // Direction A: Real `.NET 10` produces ZIP (dynamic Huffman BTYPE=2 + Stored + Empty) -> ForgeCLR reads & validates!
    let dotnet_produced = runner.run_dotnet(producer_asm.dll_path())?;
    assert_eq!(dotnet_produced.exit_code, 0);
    let dotnet_zip_b64 = dotnet_produced.stdout.trim();
    assert_ne!(dotnet_zip_b64, "");

    let consume_dotnet_cs = build_zip_bidir_consumer_cs(dotnet_zip_b64);
    let consume_dotnet_asm = runner.compile_csharp_source(
        "Phase25AZipConsumeDotnet",
        &consume_dotnet_cs,
        BuildConfiguration::Release,
    )?;
    let forge_read_dotnet = runner.run_forge_in_process(consume_dotnet_asm.dll_path())?;
    let dotnet_read_dotnet = runner.run_dotnet(consume_dotnet_asm.dll_path())?;
    assert_eq!(forge_read_dotnet.exit_code, 0);
    assert_eq!(dotnet_read_dotnet.exit_code, 0);
    assert_eq!(
        forge_read_dotnet.stdout.trim(),
        dotnet_read_dotnet.stdout.trim(),
        "ForgeCLR failed to read real .NET 10 ZIP identically"
    );
    assert!(forge_read_dotnet.stdout.trim().starts_with("bidir:True:"));

    // Direction B: ForgeCLR produces ZIP -> real `.NET 10` reads & validates!
    let forge_produced = runner.run_forge_in_process(producer_asm.dll_path())?;
    assert_eq!(forge_produced.exit_code, 0);
    let forge_zip_b64 = forge_produced.stdout.trim();
    assert_ne!(forge_zip_b64, "");

    let consume_forge_cs = build_zip_bidir_consumer_cs(forge_zip_b64);
    let consume_forge_asm = runner.compile_csharp_source(
        "Phase25AZipConsumeForge",
        &consume_forge_cs,
        BuildConfiguration::Release,
    )?;
    let dotnet_read_forge = runner.run_dotnet(consume_forge_asm.dll_path())?;
    assert_eq!(
        dotnet_read_forge.exit_code, 0,
        ".NET 10 failed to read ForgeCLR-produced ZIP: stdout={:?} stderr={:?}",
        dotnet_read_forge.stdout, dotnet_read_forge.stderr
    );
    assert_eq!(
        dotnet_read_forge.stdout.trim(),
        dotnet_read_dotnet.stdout.trim(),
        "CRC32/content mismatch when real .NET 10 read ForgeCLR-produced ZIP"
    );
    Ok(())
}

#[test]
fn diff_25a_02_sorted_collections_linkedlist_and_lazy() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "Phase25ASortedLinkedLazyDiff",
            DIFF_25A_02_SORTED_LINKED_LAZY_CS,
            cfg,
        )?;
        assert!(
            outcome.matched,
            "diff_25a_02 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
