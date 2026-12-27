//! Automated `.NET 10 LTS` vs `ForgeCLR` differential test suite for Phase 15C:
//!
//! 1. `HashSet<T>` set algebra + LINQ, `Queue<T>` / `Stack<T>` FIFO/LIFO + `TryDequeue`/`TryPop`
//!    and empty `InvalidOperationException`, and multi-threaded `ConcurrentDictionary<string, int>`
//!    across real `Task.Run` workers (`AddOrUpdate`, `GetOrAdd`, `TryAdd`, `TryUpdate`, `TryRemove`,
//!    `Keys`/`Values`, snapshot `foreach` + LINQ).
//! 2. `Encoding.UTF8` / `Encoding.ASCII` (including multi-byte Unicode Turkish `Kayım`),
//!    `Convert.ToBase64String`/`FromBase64String`/`ToHexString`/`FromHexString` + `FormatException`
//!    parity + `Convert.ToInt32`/`ToInt64`/`ToDouble`/`ToBoolean`, `MemoryStream` seek/read/write,
//!    `StreamWriter`/`StreamReader` `using` disposal round-trips (in-memory & file), and
//!    `Stopwatch` + `Environment` invariants.
//! 3. Pure-safe `Regex`: `IsMatch`, `Match` with capturing groups & UTF-16 indices, `NextMatch`,
//!    `Matches` + `foreach`/LINQ, `Regex.Replace` with `$1`/`$2`, `Regex.Split`,
//!    `RegexOptions.IgnoreCase | Multiline`, greedy vs lazy quantifiers, and invalid pattern
//!    `ArgumentException` / `RegexParseException` parity.
//!
//! Every test compiles real `net10.0` C# programs in BOTH `Debug` and `Release`
//! configurations using Microsoft's `.NET 10` SDK and asserts exact stdout and exit-code
//! equivalence against Microsoft `.NET 10 LTS` (both in-process and `forge-run` CLI).

#![forbid(unsafe_code)]

use std::error::Error;

use forge_differential::{BuildConfiguration, DifferentialRunner};

const CSR_DIFF_01_CS: &str = r#"using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace Phase15CCsrDiff01
{
    public static class Program
    {
        public static int Main()
        {
            // 1. HashSet<T>: Add, Remove, Contains, set algebra, foreach & LINQ
            HashSet<int> setA = new HashSet<int>(new int[] { 1, 2, 3, 2, 1 });
            bool addNew = setA.Add(4);
            bool addDup = setA.Add(2);
            bool remHit = setA.Remove(1);
            bool remMiss = setA.Remove(99);
            Console.WriteLine("hs-basic:" + addNew + "," + addDup + "," + remHit + "," + remMiss
                + ",cnt=" + setA.Count + ",has3=" + setA.Contains(3)
                + ",sorted=" + string.Join(",", setA.OrderBy(x => x)));

            HashSet<int> setB = new HashSet<int>(Enumerable.Range(3, 4)); // {3, 4, 5, 6}
            HashSet<int> unionSet = new HashSet<int>(setA);
            unionSet.UnionWith(setB);
            HashSet<int> interSet = new HashSet<int>(setA);
            interSet.IntersectWith(setB);
            HashSet<int> exceptSet = new HashSet<int>(unionSet);
            exceptSet.ExceptWith(setA);
            Console.WriteLine("hs-alg:"
                + "u=" + string.Join(",", unionSet.OrderBy(x => x))
                + "|i=" + string.Join(",", interSet.OrderBy(x => x))
                + "|e=" + string.Join(",", exceptSet.OrderBy(x => x))
                + "|sub=" + interSet.IsSubsetOf(setA) + "," + unionSet.IsSubsetOf(setA)
                + "|eq=" + interSet.SetEquals(new int[] { 4, 3, 4 }) + "," + setA.SetEquals(setB));

            int hsForeachSum = 0;
            foreach (int v in setA)
            {
                hsForeachSum += v;
            }
            setA.Clear();
            Console.WriteLine("hs-clear:" + hsForeachSum + "," + setA.Count);

            // 2. Queue<T>: FIFO, TryDequeue/TryPeek, ToArray, foreach, LINQ, empty exceptions
            Queue<string> q = new Queue<string>(new string[] { "alpha", "beta" });
            q.Enqueue("gamma");
            string qPeek = q.Peek();
            string qFirst = q.Dequeue();
            bool qTryPeek = q.TryPeek(out string qSecondPeek);
            string[] qArr = q.ToArray();
            List<string> qForeach = new List<string>();
            foreach (string item in q)
            {
                qForeach.Add(item);
            }
            string qLinq = string.Join("-", q.Select(s => s.ToUpperInvariant()));
            bool qHasGamma = q.Contains("gamma");
            bool qTryDeq1 = q.TryDequeue(out string dq1);
            bool qTryDeq2 = q.TryDequeue(out string dq2);
            bool qTryDeqEmpty = q.TryDequeue(out string dqEmpty);
            bool qTryPeekEmpty = q.TryPeek(out string pkEmpty);
            Console.WriteLine("queue:" + qPeek + "|" + qFirst + "|" + qTryPeek + ":" + qSecondPeek
                + "|arr=" + string.Join(",", qArr)
                + "|fe=" + string.Join(",", qForeach)
                + "|linq=" + qLinq
                + "|has=" + qHasGamma
                + "|deq=" + qTryDeq1 + ":" + dq1 + "," + qTryDeq2 + ":" + dq2
                + ",empty=" + qTryDeqEmpty + ":" + (dqEmpty == null) + "," + qTryPeekEmpty + ":" + (pkEmpty == null)
                + ",cnt=" + q.Count);

            // 3. Stack<T>: LIFO, TryPop/TryPeek, ToArray (LIFO order!), foreach, LINQ, empty exceptions
            Stack<int> st = new Stack<int>(new int[] { 10, 20, 30 }); // top is 30
            st.Push(40);
            int stPeek = st.Peek();
            int stPop = st.Pop();
            bool stTryPeek = st.TryPeek(out int stNextPeek);
            int[] stArr = st.ToArray(); // [30, 20, 10]
            List<int> stFe = new List<int>();
            foreach (int x in st)
            {
                stFe.Add(x);
            }
            int stSum = st.Where(x => x >= 20).Sum();
            bool stHas20 = st.Contains(20);
            bool stTryPop1 = st.TryPop(out int p1);
            st.Clear();
            bool stTryPopEmpty = st.TryPop(out int pEmpty);
            Console.WriteLine("stack:" + stPeek + "|" + stPop + "|" + stTryPeek + ":" + stNextPeek
                + "|arr=" + string.Join(",", stArr)
                + "|fe=" + string.Join(",", stFe)
                + "|sum=" + stSum + "|has=" + stHas20
                + "|pop1=" + stTryPop1 + ":" + p1
                + "|empty=" + stTryPopEmpty + ":" + pEmpty + ",cnt=" + st.Count);

            // Empty Queue / Stack InvalidOperationException parity
            int emptyExMask = 0;
            try { q.Dequeue(); } catch (InvalidOperationException) { emptyExMask |= 1 << 0; }
            try { q.Peek(); } catch (InvalidOperationException) { emptyExMask |= 1 << 1; }
            try { st.Pop(); } catch (InvalidOperationException) { emptyExMask |= 1 << 2; }
            try { st.Peek(); } catch (InvalidOperationException) { emptyExMask |= 1 << 3; }
            Console.WriteLine("empty-ex:" + emptyExMask);

            // 4. Thread-safe ConcurrentDictionary<string, int> across real Task.Run workers
            ConcurrentDictionary<string, int> cd = new ConcurrentDictionary<string, int>();
            bool startEmpty = cd.IsEmpty;
            bool ta1 = cd.TryAdd("init", 10);
            bool ta2 = cd.TryAdd("init", 20);
            bool tuBad = cd.TryUpdate("init", 30, 999);
            bool tuOk = cd.TryUpdate("init", 30, 10);
            int goaExisting = cd.GetOrAdd("init", 500);
            int goaFactory = cd.GetOrAdd("computed", k => k.Length * 10); // 8 * 10 = 80
            int aou2Factory = cd.AddOrUpdate("dyn", k => k.Length, (k, old) => old + 100); // 3
            int aou2Update = cd.AddOrUpdate("dyn", k => 0, (k, old) => old + 100); // 103
            cd["direct"] = 7;

            Task[] workers = new Task[4];
            for (int w = 0; w < 4; w++)
            {
                int workerId = w;
                workers[w] = Task.Run(() =>
                {
                    for (int i = 0; i < 25; i++)
                    {
                        cd.AddOrUpdate("hits", 1, (k, oldVal) => oldVal + 1);
                        string bucket = "w" + workerId;
                        cd.AddOrUpdate(bucket, 1, (k, oldVal) => oldVal + 1);
                    }
                });
            }
            Task.WhenAll(workers).Wait();

            bool tryRemOk = cd.TryRemove("direct", out int remVal);
            bool tryRemMiss = cd.TryRemove("missing", out int remMissVal);
            bool tryGetOk = cd.TryGetValue("hits", out int totalHits);

            // Snapshot foreach + LINQ + Keys/Values
            List<string> pairs = new List<string>();
            foreach (KeyValuePair<string, int> kv in cd)
            {
                pairs.Add(kv.Key + "=" + kv.Value);
            }
            pairs.Sort();
            var sortedKeys = cd.Keys.OrderBy(k => k).ToList();
            int valSum = cd.Values.Sum();
            int linqFilteredCount = cd.Where(kv => kv.Value >= 25).Count();

            Console.WriteLine("cd-ops:" + startEmpty + "," + cd.IsEmpty + "," + ta1 + "," + ta2
                + "," + tuBad + "," + tuOk + "," + goaExisting + "," + goaFactory
                + "," + aou2Factory + "," + aou2Update
                + "|rem=" + tryRemOk + ":" + remVal + "," + tryRemMiss + ":" + remMissVal
                + "|hits=" + tryGetOk + ":" + totalHits
                + "|hasInit=" + cd.ContainsKey("init")
                + "|cnt=" + cd.Count + "|kcnt=" + cd.Keys.Count + "|vsum=" + valSum
                + "|filt=" + linqFilteredCount);
            Console.WriteLine("cd-keys:" + string.Join(",", sortedKeys));
            Console.WriteLine("cd-pairs:" + string.Join("|", pairs));
            return 0;
        }
    }
}
"#;

const CSR_DIFF_02_CS: &str = r#"using System;
using System.Diagnostics;
using System.IO;
using System.Text;

namespace Phase15CCsrDiff02
{
    public static class Program
    {
        public static int Main()
        {
            // 1. Encoding.UTF8 & Encoding.ASCII (including Turkish multi-byte UTF-8 "Kayım")
            string unicode = "FORGE Kayım! \u0131\u00FC\u015F";
            byte[] utf8Bytes = Encoding.UTF8.GetBytes(unicode);
            int utf8Count = Encoding.UTF8.GetByteCount(unicode);
            string utf8RoundTrip = Encoding.UTF8.GetString(utf8Bytes);
            string utf8Slice = Encoding.UTF8.GetString(utf8Bytes, 0, 5); // "FORGE"

            string asciiSrc = "Hi-Kayım";
            byte[] asciiBytes = Encoding.ASCII.GetBytes(asciiSrc);
            int asciiCount = Encoding.ASCII.GetByteCount(asciiSrc);
            string asciiDecoded = Encoding.ASCII.GetString(asciiBytes);
            string asciiSlice = Encoding.ASCII.GetString(asciiBytes, 0, 2);

            Console.WriteLine("enc:"
                + utf8Count + ":" + utf8Bytes.Length + ":" + (utf8RoundTrip == unicode) + ":" + utf8Slice
                + "|ascii=" + asciiCount + ":" + asciiBytes.Length + ":" + asciiDecoded + ":" + asciiSlice);

            // 2. Convert Base64, Hex, FormatException parity, and primitive conversions
            string b64 = Convert.ToBase64String(utf8Bytes);
            byte[] fromB64 = Convert.FromBase64String(b64);
            string fromB64Str = Encoding.UTF8.GetString(fromB64);

            string hex = Convert.ToHexString(new byte[] { 0x00, 0x0F, 0xA5, 0xFF });
            byte[] fromHex = Convert.FromHexString("000fa5FF");
            string hexRoundTrip = Convert.ToHexString(fromHex);

            int fmtExMask = 0;
            try { Convert.FromBase64String("not!valid@base64"); } catch (FormatException) { fmtExMask |= 1 << 0; }
            try { Convert.FromBase64String("abc"); } catch (FormatException) { fmtExMask |= 1 << 1; }
            try { Convert.FromHexString("ABC"); } catch (FormatException) { fmtExMask |= 1 << 2; }
            try { Convert.FromHexString("ZZZZ"); } catch (FormatException) { fmtExMask |= 1 << 3; }

            Console.WriteLine("conv:"
                + b64 + "|" + (fromB64Str == unicode)
                + "|hex=" + hex + "|" + hexRoundTrip
                + "|fmtex=" + fmtExMask
                + "|prim=" + Convert.ToInt32("42") + "," + Convert.ToInt32("FF", 16)
                + "," + Convert.ToInt32(2.5) + "," + Convert.ToInt32(3.5)
                + "," + Convert.ToInt64("9000000000")
                + "," + Convert.ToDouble("1.5")
                + "," + Convert.ToBoolean("true") + "," + Convert.ToBoolean(0) + "," + Convert.ToBoolean(5));

            // 3. MemoryStream: Write, WriteByte, Seek (Begin/Current/End), Position, Length, Read, ReadByte, ToArray, Dispose
            byte[] msFinal;
            using (MemoryStream ms = new MemoryStream())
            {
                byte[] hello = Encoding.UTF8.GetBytes("Hello");
                ms.Write(hello, 0, hello.Length);
                ms.WriteByte((byte)'!');
                long lenAfterWrite = ms.Length;
                long posAfterWrite = ms.Position;

                long seekBegin = ms.Seek(0, SeekOrigin.Begin);
                int firstByte = ms.ReadByte();
                long seekCur = ms.Seek(2, SeekOrigin.Current); // now at index 3 ('l')
                byte[] buf = new byte[3];
                int readCount = ms.Read(buf, 0, 3); // "lo!"
                long seekEnd = ms.Seek(-1, SeekOrigin.End);
                int lastByte = ms.ReadByte();
                int eofByte = ms.ReadByte();

                Console.WriteLine("ms:"
                    + lenAfterWrite + "," + posAfterWrite + "," + seekBegin
                    + "," + (char)firstByte + "," + seekCur + "," + readCount + ":" + Encoding.ASCII.GetString(buf)
                    + "," + seekEnd + "," + (char)lastByte + "," + eofByte);
                ms.Flush();
                msFinal = ms.ToArray();
            }
            Console.WriteLine("ms-arr:" + Encoding.UTF8.GetString(msFinal));

            // 4. StreamWriter & StreamReader over MemoryStream (using disposal flush!)
            byte[] writtenBytes;
            using (MemoryStream ms = new MemoryStream())
            {
                using (StreamWriter sw = new StreamWriter(ms))
                {
                    sw.Write("Line1");
                    sw.WriteLine("-End");
                    sw.WriteLine("Kayım");
                    sw.Write("Tail");
                }
                writtenBytes = ms.ToArray();
            }

            using (MemoryStream readMs = new MemoryStream(writtenBytes))
            using (StreamReader sr = new StreamReader(readMs))
            {
                bool eof0 = sr.EndOfStream;
                string l1 = sr.ReadLine();
                string l2 = sr.ReadLine();
                string rest = sr.ReadToEnd();
                bool eofEnd = sr.EndOfStream;
                string afterEof = sr.ReadLine();
                Console.WriteLine("sr-ms:" + eof0 + "|" + l1 + "|" + l2 + "|" + rest + "|" + eofEnd + "|" + (afterEof == null));
            }

            // 5. StreamWriter & StreamReader over real temp file
            string tempFile = Path.Combine(Path.GetTempPath(), "forge_p15c_stream_" + Guid.NewGuid().ToString("N") + ".txt");
            try
            {
                using (StreamWriter fsw = new StreamWriter(tempFile))
                {
                    fsw.WriteLine("row-A");
                    fsw.WriteLine("row-B");
                }
                using (StreamReader fsr = new StreamReader(tempFile))
                {
                    string r1 = fsr.ReadLine();
                    string r2 = fsr.ReadLine();
                    string r3 = fsr.ReadLine();
                    Console.WriteLine("sr-file:" + r1 + "|" + r2 + "|" + (r3 == null) + "|" + fsr.EndOfStream);
                }
            }
            finally
            {
                if (File.Exists(tempFile))
                {
                    File.Delete(tempFile);
                }
            }

            // 6. Stopwatch & Environment invariants (deterministic boolean/structural assertions)
            Stopwatch swNew = Stopwatch.StartNew();
            bool wasRunning = swNew.IsRunning;
            long ts1 = Stopwatch.GetTimestamp();
            int spin = 0;
            for (int i = 0; i < 5000; i++)
            {
                spin += i;
            }
            long ts2 = Stopwatch.GetTimestamp();
            swNew.Stop();
            bool stoppedRunning = swNew.IsRunning;
            long ticks = swNew.ElapsedTicks;
            long msElapsed = swNew.ElapsedMilliseconds;
            TimeSpan elapsedTs = swNew.Elapsed;
            swNew.Reset();
            bool resetZero = swNew.ElapsedTicks == 0 && !swNew.IsRunning;
            swNew.Restart();
            bool restartedRunning = swNew.IsRunning;
            swNew.Stop();

            Stopwatch swIdle = new Stopwatch();
            bool idleInit = !swIdle.IsRunning && swIdle.ElapsedTicks == 0;
            swIdle.Start();
            swIdle.Stop();

            Environment.SetEnvironmentVariable("FORGE_P15C_TEST_VAR", "forge-ok");
            string envRead = Environment.GetEnvironmentVariable("FORGE_P15C_TEST_VAR");
            Environment.SetEnvironmentVariable("FORGE_P15C_TEST_VAR", null);
            string envCleared = Environment.GetEnvironmentVariable("FORGE_P15C_TEST_VAR");

            Console.WriteLine("sw-env:"
                + wasRunning + "," + stoppedRunning + "," + (ts2 >= ts1) + "," + (Stopwatch.Frequency > 0)
                + "," + (ticks >= 0) + "," + (msElapsed >= 0) + "," + (elapsedTs >= TimeSpan.Zero)
                + "," + resetZero + "," + restartedRunning + "," + idleInit + "," + (spin > 0)
                + "|env=" + (Environment.ProcessorCount >= 1)
                + "," + !string.IsNullOrEmpty(Environment.NewLine)
                + "," + !string.IsNullOrEmpty(Environment.CurrentDirectory)
                + "," + !string.IsNullOrEmpty(Environment.MachineName)
                + "," + (Environment.TickCount64 > 0)
                + "," + envRead + "," + (envCleared == null));
            return 0;
        }
    }
}
"#;

const CSR_DIFF_03_CS: &str = r##"using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace Phase15CCsrDiff03
{
    public static class Program
    {
        public static int Main()
        {
            // 1. Static & instance Regex.IsMatch + RegexOptions.IgnoreCase + Multiline
            bool m1 = Regex.IsMatch("order-4209", @"^[a-z]+-\d{4}$");
            bool m2 = Regex.IsMatch("order-42", @"^[a-z]+-\d{4}$");
            bool m3 = Regex.IsMatch("ForgeCLR", @"forgeclr", RegexOptions.IgnoreCase);
            bool m4 = Regex.IsMatch("ForgeCLR", @"forgeclr", RegexOptions.None);
            bool m5 = Regex.IsMatch("first\nsecond\nthird", @"^second$", RegexOptions.Multiline);
            bool m6 = Regex.IsMatch("first\nsecond\nthird", @"^second$", RegexOptions.None);
            Regex rxWord = new Regex(@"\bfoo\b", RegexOptions.IgnoreCase);
            bool m7 = rxWord.IsMatch("say FOO bar");
            bool m8 = rxWord.IsMatch("foobar");
            Console.WriteLine("is-match:" + m1 + "," + m2 + "," + m3 + "," + m4 + "," + m5 + "," + m6 + "," + m7 + "," + m8);

            // 2. Match with capturing groups, non-capturing groups, GroupCollection, Index, Length, NextMatch
            string log = "id=101 user=alice; id=202 user=bob";
            Match first = Regex.Match(log, @"(?:id)=(\d+)\s+user=([a-z]+)");
            Match second = first.NextMatch();
            Match third = second.NextMatch();
            Console.WriteLine("match:"
                + first.Success + ":" + first.Value + "@" + first.Index + "+" + first.Length
                + "|gcnt=" + first.Groups.Count
                + "|g1=" + first.Groups[1].Success + ":" + first.Groups[1].Value + "@" + first.Groups[1].Index + "+" + first.Groups[1].Length
                + "|g2=" + first.Groups[2].Value
                + "|next=" + second.Success + ":" + second.Groups[1].Value + "/" + second.Groups[2].Value
                + "|end=" + third.Success);

            // 3. Greedy vs Lazy quantifiers & alternation & character classes
            string html = "<b>one</b><b>two</b>";
            string greedy = Regex.Match(html, @"<b>.*</b>").Value;
            string lazy = Regex.Match(html, @"<b>.*?</b>").Value;
            string alt = Regex.Match("cat dog bird", @"fox|dog|cat").Value;
            string negClass = Regex.Match("123-abc!456", @"[^0-9-]+").Value;
            Console.WriteLine("quant:" + greedy + "|" + lazy + "|" + alt + "|" + negClass);

            // 4. Matches + foreach + LINQ interop
            MatchCollection matches = Regex.Matches("a10 b25 c300", @"([a-z])(\d+)");
            List<string> feList = new List<string>();
            foreach (Match m in matches)
            {
                feList.Add(m.Groups[1].Value + ":" + m.Groups[2].Value);
            }
            var linqVals = matches.Select(m => m.Value).ToList();
            var castVals = matches.Cast<Match>().Where(m => m.Length >= 3).Select(m => m.Value).ToList();
            Console.WriteLine("matches:"
                + matches.Count + "|" + matches[1].Value
                + "|fe=" + string.Join(",", feList)
                + "|linq=" + string.Join(",", linqVals)
                + "|cast=" + string.Join(",", castVals));

            // 5. Regex.Replace with $1/$2 group backrefs + $$ literal + instance Replace
            string swapped = Regex.Replace("2026-12-27 and 2025-01-09", @"(\d{4})-(\d{2})-(\d{2})", "$3/$2/$1");
            string dollarLit = Regex.Replace("price=50", @"(\d+)", "$$$1.00");
            Regex rxVowels = new Regex(@"[aeiou]+", RegexOptions.IgnoreCase);
            string masked = rxVowels.Replace("Hello FORGE", "*");
            Console.WriteLine("replace:" + swapped + "|" + dollarLit + "|" + masked);

            // 6. Regex.Split (non-capturing delimiter & whitespace/comma)
            string[] split1 = Regex.Split("one,  two ,three,\tfour", @"\s*,\s*");
            Regex rxDash = new Regex(@"-+");
            string[] split2 = rxDash.Split("a--b---c-d");
            Console.WriteLine("split:" + string.Join("|", split1) + "#" + string.Join("|", split2));

            // 7. Invalid regex pattern exception parity (ArgumentException / RegexParseException)
            int badMask = 0;
            try { Regex.IsMatch("abc", "[unclosed"); } catch (ArgumentException) { badMask |= 1 << 0; }
            try { Regex.IsMatch("abc", "(unclosed"); } catch (RegexParseException) { badMask |= 1 << 1; }
            try { new Regex("*invalid"); } catch (ArgumentException) { badMask |= 1 << 2; }
            try { new Regex("[z-a]"); } catch (ArgumentException) { badMask |= 1 << 3; }
            Console.WriteLine("bad-regex:" + badMask);
            return 0;
        }
    }
}
"##;

#[test]
fn csr_diff_01_hashset_queue_stack_and_concurrent_dictionary() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("Phase15CCsrDiff01", CSR_DIFF_01_CS, cfg)?;
        assert!(
            outcome.matched,
            "csr_diff_01 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
fn csr_diff_02_encoding_base64_hex_and_streams() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("Phase15CCsrDiff02", CSR_DIFF_02_CS, cfg)?;
        assert!(
            outcome.matched,
            "csr_diff_02 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
fn csr_diff_03_regex_matching_groups_replace_split() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("Phase15CCsrDiff03", CSR_DIFF_03_CS, cfg)?;
        assert!(
            outcome.matched,
            "csr_diff_03 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
