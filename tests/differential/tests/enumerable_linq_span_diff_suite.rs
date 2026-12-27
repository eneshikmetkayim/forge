//! Automated `.NET 10 LTS` vs `ForgeCLR` differential test suite for Phase 14C:
//!
//! 1. `IEnumerable<T>` / `IEnumerator<T>` / `IDisposable` & `foreach` (arrays, `List<T>`,
//!    `Dictionary<K, V>`, `Keys`/`Values`, `string`, and real Roslyn `yield return` /
//!    `yield break` iterator state machines with `try`/`finally` disposal)
//! 2. Core `System.Linq.Enumerable` deferred & terminal operators + exception parity
//! 3. Safe, GC-rooted `Span<T>` & `ReadOnlySpan<T>` slices, aliasing, `MemoryExtensions`,
//!    and bounds-check exception parity
//!
//! Every test compiles real `net10.0` C# programs in BOTH `Debug` and `Release`
//! configurations using Microsoft's `.NET 10` SDK and asserts exact stdout and exit-code
//! equivalence against Microsoft `.NET 10 LTS` (both in-process and via `forge-run` CLI).

#![forbid(unsafe_code)]

use std::error::Error;

use forge_differential::{BuildConfiguration, DifferentialRunner};

const ELS_DIFF_01_CS: &str = r#"using System;
using System.Collections.Generic;

namespace Phase14CElsDiff01
{
    public sealed class Widget
    {
        public string Name;
        public int Weight;

        public Widget(string name, int weight)
        {
            Name = name;
            Weight = weight;
        }
    }

    public static class Program
    {
        private static int _cleanupCount = 0;

        private static IEnumerable<int> CountWithCleanup(int limit, int breakAt)
        {
            try
            {
                for (int i = 0; i < limit; i++)
                {
                    if (i == breakAt)
                    {
                        yield break;
                    }
                    yield return (i + 1) * 10;
                }
            }
            finally
            {
                _cleanupCount++;
                Console.WriteLine("finally:" + _cleanupCount);
            }
        }

        private static IEnumerable<int> NestedYield(int outer)
        {
            for (int i = 1; i <= outer; i++)
            {
                foreach (int v in CountWithCleanup(i + 1, -1))
                {
                    yield return i * 100 + v;
                }
            }
        }

        private static IEnumerable<int> ThrowingYield()
        {
            try
            {
                yield return 11;
                yield return 22;
                throw new InvalidOperationException("iter-boom");
            }
            finally
            {
                _cleanupCount += 10;
                Console.WriteLine("throwing-finally:" + _cleanupCount);
            }
        }

        private static int SumEnumerable(IEnumerable<int> seq)
        {
            int total = 0;
            foreach (int x in seq)
            {
                total += x;
            }
            return total;
        }

        private static int CountChars(IEnumerable<char> chars)
        {
            int sum = 0;
            foreach (char c in chars)
            {
                sum += (int)c;
            }
            return sum;
        }

        public static int Main()
        {
            // 1. Arrays (int[], string[], double[], reference-type[])
            int[] intArr = new int[] { 2, 4, 6, 8 };
            int arrSum = 0;
            foreach (int v in intArr) arrSum += v;
            Console.WriteLine("arr-int:" + arrSum + ":" + SumEnumerable(intArr));

            string[] strArr = new string[] { "alpha", "beta", "gamma" };
            string joined = "";
            foreach (string s in strArr) joined += s + "|";
            Console.WriteLine("arr-str:" + joined);

            double[] dblArr = new double[] { 1.5, 2.25, 3.75 };
            double dblSum = 0.0;
            foreach (double d in dblArr) dblSum += d;
            Console.WriteLine("arr-dbl:" + dblSum);

            Widget[] widgets = new Widget[] { new Widget("A", 3), new Widget("B", 7) };
            string wOut = "";
            foreach (Widget w in widgets) wOut += w.Name + "=" + w.Weight + ";";
            Console.WriteLine("arr-ref:" + wOut);

            // 2. List<T> direct struct enumerator + IEnumerable<T> interface dispatch
            List<int> list = new List<int>();
            list.Add(5);
            list.Add(15);
            list.Add(25);
            int listSum = 0;
            foreach (int v in list) listSum += v;
            Console.WriteLine("list:" + listSum + ":" + SumEnumerable(list));

            // 3. Dictionary<string, int> KeyValuePair + Keys + Values
            Dictionary<string, int> dict = new Dictionary<string, int>();
            dict.Add("one", 1);
            dict.Add("two", 2);
            dict.Add("three", 3);
            string kvOut = "";
            foreach (KeyValuePair<string, int> kv in dict)
            {
                kvOut += kv.Key + ":" + kv.Value + ",";
            }
            Console.WriteLine("dict-kv:" + kvOut);

            string keysOut = "";
            foreach (string k in dict.Keys) keysOut += k + ";";
            int valsSum = 0;
            foreach (int v in dict.Values) valsSum += v;
            Console.WriteLine("dict-proj:" + keysOut + valsSum);

            // 4. string foreach + IEnumerable<char> interface dispatch
            string word = "FORGE";
            int charDirect = 0;
            foreach (char c in word) charDirect += (int)c;
            Console.WriteLine("str-chars:" + charDirect + ":" + CountChars(word));

            // 5. Roslyn yield return + yield break + re-enumeration + nested yield
            IEnumerable<int> seq = CountWithCleanup(6, 3);
            int pass1 = SumEnumerable(seq);
            int pass2 = SumEnumerable(seq);
            Console.WriteLine("yield-reiterate:" + pass1 + ":" + pass2);

            int nestedSum = 0;
            foreach (int x in NestedYield(2)) nestedSum += x;
            Console.WriteLine("yield-nested:" + nestedSum);

            // 6. Early break inside foreach MUST execute yield finally block
            int earlySum = 0;
            foreach (int x in CountWithCleanup(10, -1))
            {
                earlySum += x;
                if (x == 30) break;
            }
            Console.WriteLine("yield-break:" + earlySum);

            // 7. Exception inside foreach body MUST execute yield finally block
            try
            {
                foreach (int x in CountWithCleanup(10, -1))
                {
                    if (x == 20) throw new InvalidOperationException("body-boom");
                }
            }
            catch (InvalidOperationException ex)
            {
                Console.WriteLine("caught-body:" + ex.Message);
            }

            // 8. Exception thrown inside yield return body MUST execute yield fault/finally
            int beforeThrow = 0;
            try
            {
                foreach (int x in ThrowingYield())
                {
                    beforeThrow += x;
                }
            }
            catch (InvalidOperationException ex)
            {
                Console.WriteLine("caught-iter:" + beforeThrow + ":" + ex.Message);
            }

            Console.WriteLine("cleanup-total:" + _cleanupCount);
            return 0;
        }
    }
}
"#;

const ELS_DIFF_02_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Linq;

namespace Phase14CElsDiff02
{
    public sealed class Record
    {
        public string Tag;
        public int Group;
        public int Order;

        public Record(string tag, int group, int order)
        {
            Tag = tag;
            Group = group;
            Order = order;
        }
    }

    public static class Program
    {
        private static int _streamDisposed = 0;

        private static IEnumerable<int> InfiniteSquares()
        {
            try
            {
                int n = 1;
                while (true)
                {
                    yield return n * n;
                    n++;
                }
            }
            finally
            {
                _streamDisposed++;
            }
        }

        private static IEnumerable<int> ExpandPair(int x)
        {
            yield return x;
            yield return x * 10;
        }

        public static int Main()
        {
            // 1. Chained pipeline over Enumerable.Range
            List<int> top5 = Enumerable.Range(1, 50)
                .Where(x => x % 2 == 0)
                .Select(x => x * 3)
                .OrderByDescending(x => x % 10)
                .Take(5)
                .ToList();
            string top5Str = "";
            for (int i = 0; i < top5.Count; i++) top5Str += top5[i] + ",";
            Console.WriteLine("pipeline:" + top5Str);

            // 2. Infinite yield return stream proves genuine deferred/streaming execution + disposal!
            int[] first4EvenSquares = InfiniteSquares()
                .Where(x => x % 2 == 0)
                .Take(4)
                .ToArray();
            string sqStr = "";
            foreach (int v in first4EvenSquares) sqStr += v + ",";
            Console.WriteLine("infinite:" + sqStr + "disposed=" + _streamDisposed);

            // 3. OrderBy & OrderByDescending stability check!
            Record[] recs = new Record[]
            {
                new Record("a1", 2, 1),
                new Record("b1", 1, 2),
                new Record("a2", 2, 3),
                new Record("b2", 1, 4),
                new Record("c1", 3, 5),
                new Record("a3", 2, 6),
            };
            string ascOrder = "";
            foreach (Record r in recs.OrderBy(r => r.Group)) ascOrder += r.Tag + ",";
            string descOrder = "";
            foreach (Record r in recs.OrderByDescending(r => r.Group)) descOrder += r.Tag + ",";
            Console.WriteLine("stable-asc:" + ascOrder);
            Console.WriteLine("stable-desc:" + descOrder);

            // 4. SelectMany, Skip, Take, Distinct, Reverse, Concat, Repeat, Empty
            int[] baseArr = new int[] { 3, 1, 2, 3, 2, 4 };
            int[] distRev = baseArr.Distinct().Reverse().Skip(1).Take(2).ToArray();
            Console.WriteLine("dist-rev:" + distRev[0] + "," + distRev[1]);

            List<int> sm = new int[] { 1, 2, 3 }.SelectMany(x => ExpandPair(x)).ToList();
            string smStr = "";
            foreach (int v in sm) smStr += v + ",";
            Console.WriteLine("selectmany:" + smStr);

            int[] concatArr = Enumerable.Repeat(7, 3).Concat(Enumerable.Range(10, 2)).Concat(Enumerable.Empty<int>()).ToArray();
            string ccStr = "";
            foreach (int v in concatArr) ccStr += v + ",";
            Console.WriteLine("concat-rep-empty:" + ccStr);

            // 5. Quantifiers & Element operators
            List<int> nums = new List<int>();
            nums.Add(4);
            nums.Add(8);
            nums.Add(15);
            nums.Add(16);
            nums.Add(23);
            nums.Add(42);

            Console.WriteLine("elem:"
                + nums.First() + ","
                + nums.First(x => x > 10) + ","
                + nums.Last() + ","
                + nums.Last(x => x < 20) + ","
                + nums.Single(x => x == 23) + ","
                + nums.FirstOrDefault(x => x > 100) + ","
                + nums.LastOrDefault(x => x < 0));

            Console.WriteLine("quant:"
                + nums.Any() + ","
                + nums.Any(x => x == 16) + ","
                + nums.Any(x => x == 99) + ","
                + nums.All(x => x > 0) + ","
                + nums.All(x => x % 2 == 0) + ","
                + nums.Contains(15) + ","
                + nums.Contains(14) + ","
                + Enumerable.Empty<int>().Any());

            // 6. Aggregations: Count, Sum (int/long/double), Min, Max, Average (int/double), Aggregate
            long[] longs = new long[] { 10000000000L, 20000000000L, 30000000000L };
            double[] doubles = new double[] { 1.5, 2.5, 4.0, 8.0 };
            Console.WriteLine("agg-int:"
                + nums.Count() + ","
                + nums.Count(x => x % 2 == 0) + ","
                + nums.Sum() + ","
                + nums.Min() + ","
                + nums.Max() + ","
                + nums.Average());
            Console.WriteLine("agg-long-dbl:"
                + longs.Sum() + ","
                + doubles.Sum() + ","
                + doubles.Min() + ","
                + doubles.Max() + ","
                + doubles.Average());

            int aggNoSeed = new int[] { 1, 2, 3, 4 }.Aggregate((a, b) => a * b);
            int aggSeed = new int[] { 1, 2, 3, 4 }.Aggregate(10, (a, b) => a + b);
            string aggResultSel = new int[] { 1, 2, 3 }.Aggregate(0, (a, b) => a + b, total => "sum=" + total);
            Console.WriteLine("aggregate:" + aggNoSeed + "," + aggSeed + "," + aggResultSel);

            // 7. ToDictionary (keySelector and keySelector + elementSelector)
            Dictionary<string, Record> d1 = recs.ToDictionary(r => r.Tag);
            Dictionary<string, int> d2 = recs.ToDictionary(r => r.Tag, r => r.Group * 10 + r.Order);
            Console.WriteLine("todict:" + d1.Count + "," + d1["a2"].Order + "," + d2["c1"] + "," + d2.Values.Sum());

            // 8. Exception parity: InvalidOperationException & ArgumentNullException
            int exMask = 0;
            try { Enumerable.Empty<int>().First(); } catch (InvalidOperationException) { exMask |= 1 << 0; }
            try { Enumerable.Empty<int>().Last(); } catch (InvalidOperationException) { exMask |= 1 << 1; }
            try { Enumerable.Empty<int>().Single(); } catch (InvalidOperationException) { exMask |= 1 << 2; }
            try { nums.Single(); } catch (InvalidOperationException) { exMask |= 1 << 3; }
            try { Enumerable.Empty<int>().Min(); } catch (InvalidOperationException) { exMask |= 1 << 4; }
            try { Enumerable.Empty<int>().Average(); } catch (InvalidOperationException) { exMask |= 1 << 5; }
            try { Enumerable.Empty<int>().Aggregate((a, b) => a + b); } catch (InvalidOperationException) { exMask |= 1 << 6; }
            try { ((IEnumerable<int>)null).Where(x => x > 0); } catch (ArgumentNullException) { exMask |= 1 << 7; }
            try { nums.Where((Func<int, bool>)null); } catch (ArgumentNullException) { exMask |= 1 << 8; }
            Console.WriteLine("ex-mask:" + exMask);
            return 0;
        }
    }
}
"#;

const ELS_DIFF_03_CS: &str = r#"using System;

namespace Phase14CElsDiff03
{
    public static class Program
    {
        public static int Main()
        {
            // 1. Construction, implicit conversions, Length, IsEmpty, Empty
            int[] data = new int[] { 10, 20, 30, 40, 50, 60 };
            Span<int> fullSpan = new Span<int>(data);
            Span<int> subSpan = new Span<int>(data, 1, 4); // [20, 30, 40, 50]
            Span<int> implicitSpan = data;
            ReadOnlySpan<int> roFromArr = data;
            ReadOnlySpan<int> roFromSpan = subSpan;
            Span<int> emptySpan = Span<int>.Empty;
            ReadOnlySpan<int> emptyRo = ReadOnlySpan<int>.Empty;
            Span<int> nullSpan = new Span<int>(null);

            Console.WriteLine("lens:"
                + fullSpan.Length + "," + fullSpan.IsEmpty + ","
                + subSpan.Length + "," + implicitSpan.Length + ","
                + roFromArr.Length + "," + roFromSpan.Length + ","
                + emptySpan.IsEmpty + "," + emptyRo.IsEmpty + "," + nullSpan.IsEmpty);

            // 2. Zero-copy aliasing proof!
            subSpan[1] = 333; // mutates data[2]!
            Span<int> nestedSlice = subSpan.Slice(2, 2); // [40, 50] -> data[3..5]
            nestedSlice[0] += 5; // data[3] = 45!
            Console.WriteLine("alias-write:" + data[2] + "," + data[3] + "," + roFromSpan[1] + "," + roFromArr[3]);

            data[4] = 555; // mutates underlying array -> visible through ReadOnlySpan!
            Console.WriteLine("alias-read:" + roFromSpan[3] + "," + nestedSlice[1]);

            // 3. Fill, Clear, CopyTo (including overlapping!), TryCopyTo, ToArray
            double[] dArr = new double[] { 1.0, 2.0, 3.0, 4.0, 5.0 };
            Span<double> dSpan = dArr.AsSpan(1, 3);
            dSpan.Fill(7.5);
            Console.WriteLine("fill:" + dArr[0] + "," + dArr[1] + "," + dArr[2] + "," + dArr[3] + "," + dArr[4]);
            dSpan.Slice(1, 1).Clear();
            Console.WriteLine("clear:" + dArr[1] + "," + dArr[2] + "," + dArr[3]);

            int[] ov = new int[] { 1, 2, 3, 4, 5 };
            ov.AsSpan(0, 3).CopyTo(ov.AsSpan(2, 3)); // overlap right-shift -> [1, 2, 1, 2, 3]
            Console.WriteLine("overlap:" + ov[0] + "," + ov[1] + "," + ov[2] + "," + ov[3] + "," + ov[4]);

            int[] smallDst = new int[2];
            int[] bigDst = new int[4];
            bool tryFail = subSpan.TryCopyTo(smallDst);
            bool tryOk = subSpan.TryCopyTo(bigDst);
            int[] copied = subSpan.Slice(1).ToArray();
            Console.WriteLine("copy:" + tryFail + "," + tryOk + "," + bigDst[0] + "," + bigDst[3] + "," + copied.Length + "," + copied[0]);

            // 4. SequenceEqual, IndexOf, StartsWith, EndsWith on int spans & char spans (string.AsSpan)
            int[] p1 = new int[] { 20, 333, 45, 555 };
            int[] prefix = new int[] { 20, 333 };
            int[] suffix = new int[] { 45, 555 };
            int[] mid = new int[] { 333, 45 };
            Console.WriteLine("search-int:"
                + roFromSpan.SequenceEqual(p1) + ","
                + roFromSpan.IndexOf(45) + ","
                + roFromSpan.IndexOf(999) + ","
                + roFromSpan.IndexOf(mid) + ","
                + roFromSpan.StartsWith(prefix) + ","
                + roFromSpan.EndsWith(suffix));

            string text = "Hello, ForgeCLR World!";
            ReadOnlySpan<char> fullText = text.AsSpan();
            ReadOnlySpan<char> forgePart = text.AsSpan(7, 8);
            ReadOnlySpan<char> slicePart = fullText.Slice(16, 5);
            Console.WriteLine("char-span:"
                + forgePart.ToString() + "|"
                + slicePart.ToString() + "|"
                + fullText.StartsWith("Hello".AsSpan()) + "|"
                + fullText.EndsWith("World!".AsSpan()) + "|"
                + fullText.IndexOf("Forge".AsSpan()) + "|"
                + fullText.IndexOf('C') + "|"
                + forgePart.SequenceEqual("ForgeCLR".AsSpan()));

            // 5. foreach over Span<int>, Span<double>, ReadOnlySpan<int>, ReadOnlySpan<char>
            int sIntSum = 0;
            foreach (int v in subSpan) sIntSum += v;
            double sDblSum = 0.0;
            foreach (double v in dSpan) sDblSum += v;
            int roIntSum = 0;
            foreach (int v in roFromSpan) roIntSum += v;
            int roCharSum = 0;
            foreach (char c in forgePart) roCharSum += (int)c;
            Console.WriteLine("foreach:" + sIntSum + "," + sDblSum + "," + roIntSum + "," + roCharSum);

            // 6. Bounds-check exception parity
            int exMask = 0;
            try { int _ = subSpan[-1]; } catch (IndexOutOfRangeException) { exMask |= 1 << 0; }
            try { int _ = subSpan[4]; } catch (IndexOutOfRangeException) { exMask |= 1 << 1; }
            try { int _ = roFromSpan[99]; } catch (IndexOutOfRangeException) { exMask |= 1 << 2; }
            try { char _ = forgePart[8]; } catch (IndexOutOfRangeException) { exMask |= 1 << 3; }
            try { var _ = subSpan.Slice(5); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 4; }
            try { var _ = subSpan.Slice(2, 3); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 5; }
            try { var _ = new Span<int>(data, -1, 2); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 6; }
            try { var _ = text.AsSpan(10, 50); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 7; }
            try { subSpan.CopyTo(smallDst); } catch (ArgumentException) { exMask |= 1 << 8; }
            Console.WriteLine("ex-mask:" + exMask);
            return 0;
        }
    }
}
"#;

#[test]
fn els_diff_01_foreach_and_yield_iterators() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("Phase14CElsDiff01", ELS_DIFF_01_CS, cfg)?;
        assert!(
            outcome.matched,
            "els_diff_01 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
fn els_diff_02_system_linq_pipelines_and_exceptions() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("Phase14CElsDiff02", ELS_DIFF_02_CS, cfg)?;
        assert!(
            outcome.matched,
            "els_diff_02 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
fn els_diff_03_span_and_readonly_span_slices() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("Phase14CElsDiff03", ELS_DIFF_03_CS, cfg)?;
        assert!(
            outcome.matched,
            "els_diff_03 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
