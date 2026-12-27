//! Automated `.NET 10 LTS` vs `ForgeCLR` differential test suite for Phase 15A:
//!
//! 1. Custom `struct` / `record struct` value semantics, copy isolation vs `ref`/`out`/`in`
//!    mutation, `struct[]`, `ValueType.Equals`, `constrained.` calls, and `Nullable<T>`
//!    with ECMA-335 III.4.1 / III.4.33 null-boxing & unboxing + lifted operators.
//! 2. Exact 96-bit base-10 `System.Decimal` (`0.1m + 0.2m == 0.3m`, scale preservation,
//!    financial rounding `ToEven`/`AwayFromZero`, exceptions, `decimal[]`/`List<decimal>`/`decimal?`),
//!    `System.TimeSpan`, `System.DateTime` (leap-year & ISO-8601), and `System.Guid`.
//! 3. Rich `System.String` (`Split`, `Join`, `Trim*`, `Replace`, `OrdinalIgnoreCase`,
//!    `PadLeft`/`PadRight`, `string.Format`) and C# 10+ `$"{...}"`
//!    (`DefaultInterpolatedStringHandler`) across `int`/`double`/`decimal`/`DateTime`/`Guid`/`string`/structs.
//!
//! Every test compiles real `net10.0` C# programs in BOTH `Debug` and `Release`
//! configurations using Microsoft's `.NET 10` SDK and asserts exact stdout and exit-code
//! equivalence against Microsoft `.NET 10 LTS`.

#![forbid(unsafe_code)]

use std::error::Error;

use forge_differential::{BuildConfiguration, DifferentialRunner};

const VT_DIFF_01_CS: &str = r#"using System;

namespace Phase15AVtDiff01
{
    public struct Point
    {
        public int X;
        public int Y;

        public Point(int x, int y)
        {
            X = x;
            Y = y;
        }

        public void Translate(int dx, int dy)
        {
            X += dx;
            Y += dy;
        }

        public int Sum()
        {
            return X + Y;
        }

        public override string ToString()
        {
            return "(" + X + "," + Y + ")";
        }
    }

    public struct PairPlain
    {
        public int A;
        public int B;

        public PairPlain(int a, int b)
        {
            A = a;
            B = b;
        }
    }

    public record struct Vec2(int X, int Y);

    public sealed class BoxHolder
    {
        public Point Location;

        public BoxHolder(Point loc)
        {
            Location = loc;
        }
    }

    public static class Program
    {
        private static void MutateByValue(Point p)
        {
            p.X = 999;
            p.Translate(100, 100);
        }

        private static void MutateByRef(ref Point p)
        {
            p.Translate(5, 7);
        }

        private static void InitOut(out Point p)
        {
            p = new Point(11, 22);
        }

        private static int ReadIn(in Point p)
        {
            return p.X * 10 + p.Y;
        }

        public static int Main()
        {
            // 1. Copy-by-value isolation across locals, args, returns, class fields, and arrays
            Point a = new Point(1, 2);
            Point b = a;
            b.X = 50;
            MutateByValue(a);
            Console.WriteLine("copy:" + a.ToString() + "|" + b.ToString());

            // 2. ref / out / in mutation semantics
            MutateByRef(ref a);
            InitOut(out Point c);
            Console.WriteLine("ref-out-in:" + a.ToString() + "|" + c.ToString() + "|" + ReadIn(in c));

            // 3. Struct field inside class (copy on read vs in-place mutation)
            BoxHolder holder = new BoxHolder(new Point(3, 4));
            Point copyFromField = holder.Location;
            copyFromField.X = 777;
            holder.Location.Translate(10, 20);
            Console.WriteLine("holder:" + holder.Location.ToString() + "|" + copyFromField.ToString());

            // 4. struct[] array copy vs in-place mutation
            Point[] pts = new Point[3];
            pts[0] = new Point(2, 3);
            pts[1].Translate(8, 9);
            Point arrCopy = pts[0];
            arrCopy.Y = 888;
            Console.WriteLine("arr:" + pts[0].ToString() + "|" + pts[1].ToString() + "|" + pts[2].ToString() + "|" + arrCopy.ToString());

            // 5. ValueType.Equals structural equality + boxing/unboxing copy isolation
            PairPlain p1 = new PairPlain(7, 9);
            PairPlain p2 = new PairPlain(7, 9);
            PairPlain p3 = new PairPlain(7, 10);
            object boxed1 = p1;
            p1.A = 999; // must NOT mutate boxed1!
            PairPlain unboxed = (PairPlain)boxed1;
            unboxed.B = 888; // must NOT mutate boxed1!
            PairPlain unboxedAgain = (PairPlain)boxed1;
            Console.WriteLine("vt-eq:"
                + boxed1.Equals(p2) + ","
                + p2.Equals(p3) + ","
                + (boxed1.GetHashCode() == p2.GetHashCode()) + ","
                + unboxedAgain.A + ":" + unboxedAgain.B + ","
                + p1.A);

            // 6. record struct structural equality & ToString
            Vec2 v1 = new Vec2(3, 4);
            Vec2 v2 = new Vec2(3, 4);
            Vec2 v3 = new Vec2(5, 6);
            Console.WriteLine("rec:" + (v1 == v2) + "," + (v1 != v3) + "," + v1.Equals(v2) + "," + (v1.GetHashCode() == v2.GetHashCode()) + "," + v1.ToString());

            // 7. Nullable<T> primitives + custom struct? + lifted operators
            int? nEmpty = null;
            int? nVal = 42;
            int? nOther = 8;
            int? nSum = nVal + nOther;
            int? nNullSum = nVal + nEmpty;
            long? lVal = 10000000000L;
            double? dVal = 2.5;
            bool? bVal = true;
            Point? pNull = null;
            Point? pSome = new Point(4, 5);

            Console.WriteLine("null-basic:"
                + nEmpty.HasValue + "," + nVal.HasValue + "," + nVal.Value + ","
                + nEmpty.GetValueOrDefault() + "," + nEmpty.GetValueOrDefault(-1) + ","
                + nVal.GetValueOrDefault(-1) + ","
                + (nSum ?? -9) + "," + (nNullSum ?? -9) + ","
                + (nEmpty == null) + "," + (nVal == 42) + "," + (nEmpty == nNullSum) + ","
                + lVal.Value + "," + dVal.Value + "," + bVal.Value + ","
                + (pNull?.X ?? -1) + "," + (pSome?.Sum() ?? -1));

            // 8. ECMA-335 III.4.1 / III.4.33 box & unbox.any rules for Nullable<T>
            object boxedNull = nEmpty;
            object boxedInt = nVal;
            object boxedPtNull = pNull;
            object boxedPtSome = pSome;
            int? unboxedNull = (int?)boxedNull;
            int? unboxedInt = (int?)boxedInt;
            int plainInt = (int)boxedInt;
            Point? unboxedPtNull = (Point?)boxedPtNull;
            Point? unboxedPtSome = (Point?)boxedPtSome;

            Console.WriteLine("null-box:"
                + (boxedNull == null) + ","
                + (boxedInt != null) + ","
                + (boxedInt.GetType() == typeof(int)) + ","
                + (boxedPtNull == null) + ","
                + (boxedPtSome != null) + ","
                + unboxedNull.HasValue + ","
                + unboxedInt.HasValue + ":" + unboxedInt.Value + ","
                + plainInt + ","
                + unboxedPtNull.HasValue + ","
                + unboxedPtSome.Value.ToString() + ","
                + "[" + nEmpty.ToString() + "]|[" + nVal.ToString() + "]");

            // 9. Exception parity: Nullable<T>.Value on null & invalid unbox
            int exMask = 0;
            try { int _ = nEmpty.Value; } catch (InvalidOperationException) { exMask |= 1 << 0; }
            try { Point _ = pNull.Value; } catch (InvalidOperationException) { exMask |= 1 << 1; }
            try { object s = "not-an-int"; int? _ = (int?)s; } catch (InvalidCastException) { exMask |= 1 << 2; }
            try { object oNull = null; Point _ = (Point)oNull; } catch (NullReferenceException) { exMask |= 1 << 3; }
            Console.WriteLine("ex-mask:" + exMask);
            return 0;
        }
    }
}
"#;

const VT_DIFF_02_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Globalization;

namespace Phase15AVtDiff02
{
    public static class Program
    {
        public static int Main()
        {
            // 1. Exact 96-bit base-10 decimal arithmetic & scale preservation
            decimal a = 0.1m;
            decimal b = 0.2m;
            decimal sum = a + b;
            decimal scaledA = 0.10m;
            decimal scaledB = 0.20m;
            decimal scaledSum = scaledA + scaledB;
            Console.WriteLine("dec-exact:"
                + (sum == 0.3m) + ","
                + sum.ToString(CultureInfo.InvariantCulture) + ","
                + scaledSum.ToString(CultureInfo.InvariantCulture) + ","
                + (sum == scaledSum));

            // 2. Constructors, implicit/explicit conversions, invoice tax rounding
            decimal ctorParts = new decimal(12345, 0, 0, true, 2); // -123.45
            decimal fromInt = 42;
            decimal fromLong = 9000000000000L;
            int toInt = (int)123.99m;
            long toLong = (long)fromLong;
            double toDbl = (double)2.5m;
            decimal fromDbl = (decimal)1.25;
            Console.WriteLine("dec-conv:"
                + ctorParts.ToString(CultureInfo.InvariantCulture) + ","
                + fromInt + "," + fromLong + "," + toInt + "," + toLong + "," + toDbl + "," + fromDbl);

            decimal[] prices = new decimal[] { 19.99m, 5.50m, 12.75m };
            List<decimal> ledger = new List<decimal>();
            decimal subtotal = 0.00m;
            for (int i = 0; i < prices.Length; i++)
            {
                ledger.Add(prices[i]);
                subtotal += prices[i];
            }
            decimal taxRate = 0.0825m;
            decimal taxRaw = subtotal * taxRate;
            decimal taxEven = Math.Round(taxRaw, 2, MidpointRounding.ToEven);
            decimal taxAway = Math.Round(taxRaw, 2, MidpointRounding.AwayFromZero);
            decimal? discount = 2.50m;
            decimal? noDiscount = null;
            decimal grandTotal = subtotal + taxEven - (discount ?? 0m) - (noDiscount ?? 0m);
            Console.WriteLine("dec-invoice:"
                + subtotal.ToString(CultureInfo.InvariantCulture) + ","
                + taxRaw.ToString(CultureInfo.InvariantCulture) + ","
                + taxEven.ToString(CultureInfo.InvariantCulture) + ","
                + taxAway.ToString(CultureInfo.InvariantCulture) + ","
                + grandTotal.ToString(CultureInfo.InvariantCulture) + ","
                + ledger.Contains(5.50m));

            // 3. Rounding modes, Truncate, Floor, Ceiling, Division, Modulus, Parse/TryParse
            Console.WriteLine("dec-round:"
                + decimal.Round(2.5m, 0, MidpointRounding.ToEven) + ","
                + decimal.Round(3.5m, 0, MidpointRounding.ToEven) + ","
                + decimal.Round(2.5m, 0, MidpointRounding.AwayFromZero) + ","
                + decimal.Round(1.225m, 2, MidpointRounding.ToEven) + ","
                + decimal.Round(1.235m, 2, MidpointRounding.ToEven) + ","
                + decimal.Round(1.225m, 2, MidpointRounding.AwayFromZero) + ","
                + decimal.Truncate(-3.75m) + ","
                + decimal.Floor(-3.1m) + ","
                + decimal.Ceiling(3.1m) + ","
                + (10m / 4m) + ","
                + (10.5m % 3m));

            decimal parsedDec = decimal.Parse("  -9876543210.1250  ", CultureInfo.InvariantCulture);
            bool okDec = decimal.TryParse("42.05", out decimal tryDec);
            bool badDec = decimal.TryParse("not-a-dec", out decimal failDec);
            Console.WriteLine("dec-parse:" + parsedDec + "," + okDec + ":" + tryDec + "," + badDec + ":" + failDec);

            // 4. TimeSpan
            TimeSpan ts1 = new TimeSpan(1, 2, 3);
            TimeSpan ts2 = new TimeSpan(2, 3, 4, 5);
            TimeSpan tsMs = TimeSpan.FromMilliseconds(1500);
            TimeSpan tsAdd = ts1 + ts2;
            TimeSpan tsNeg = -ts1;
            Console.WriteLine("ts:"
                + ts1.ToString() + "|"
                + ts2.ToString() + "|"
                + tsMs.ToString() + "|"
                + tsAdd.Days + ":" + tsAdd.Hours + ":" + tsAdd.Minutes + ":" + tsAdd.Seconds + "|"
                + tsMs.TotalSeconds + "|"
                + tsNeg.ToString() + "|"
                + tsNeg.Duration().ToString() + "|"
                + (TimeSpan.Zero < ts1));

            // 5. DateTime leap-year calendar math & ISO-8601
            DateTime leapDay = new DateTime(2024, 2, 29, 14, 30, 45, DateTimeKind.Utc);
            DateTime nextYear = leapDay.AddYears(1);
            DateTime plusMonth = new DateTime(2024, 1, 31).AddMonths(1);
            DateTime diffBase = new DateTime(2024, 3, 1, 14, 30, 45, DateTimeKind.Utc);
            TimeSpan diff = diffBase - leapDay;
            DateTime parsedDt = DateTime.Parse("2025-11-05T08:15:30Z", CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
            DateTime parsedLocalFree = DateTime.Parse("2025-11-05T08:15:30", CultureInfo.InvariantCulture);
            bool tryDtOk = DateTime.TryParse("2026-07-04", out DateTime july4);
            bool tryDtBad = DateTime.TryParse("not-a-date", out DateTime _);
            DateTime utcNow = DateTime.UtcNow;

            Console.WriteLine("dt:"
                + leapDay.ToString("O") + "|"
                + nextYear.ToString("yyyy-MM-dd") + "|"
                + plusMonth.ToString("yyyy-MM-dd") + "|"
                + leapDay.DayOfWeek + "|"
                + leapDay.DayOfYear + "|"
                + diff.TotalHours + "|"
                + DateTime.IsLeapYear(2000) + "," + DateTime.IsLeapYear(1900) + "," + DateTime.IsLeapYear(2024) + "," + DateTime.IsLeapYear(2100) + "|"
                + DateTime.UnixEpoch.ToString("yyyy-MM-dd HH:mm:ss") + "|"
                + parsedDt.ToString("O") + "|"
                + parsedLocalFree.ToString("yyyy-MM-dd HH:mm:ss") + "|"
                + tryDtOk + ":" + july4.ToString("yyyy-MM-dd") + ":" + tryDtBad + "|"
                + (utcNow.Kind == DateTimeKind.Utc && utcNow > DateTime.UnixEpoch));

            // 6. Guid
            Guid g1 = Guid.Parse("6F9619FF-8B86-D011-B42D-00C04FC964FF");
            bool gOk = Guid.TryParse("6f9619ff8b86d011b42d00c04fc964ff", out Guid g2);
            bool gBad = Guid.TryParse("invalid-guid", out Guid _);
            byte[] gBytes = g1.ToByteArray();
            Guid fresh = Guid.NewGuid();
            string freshD = fresh.ToString("D");
            char verChar = freshD[14];
            char varChar = freshD[19];
            bool validV4 = fresh != Guid.Empty
                && freshD.Length == 36
                && verChar == '4'
                && (varChar == '8' || varChar == '9' || varChar == 'a' || varChar == 'b')
                && Guid.Parse(fresh.ToString("N")) == fresh;

            Console.WriteLine("guid:"
                + (Guid.Empty.ToString("N") == "00000000000000000000000000000000") + "|"
                + g1.ToString("D") + "|"
                + g1.ToString("N") + "|"
                + g1.ToString("B") + "|"
                + gOk + ":" + (g1 == g2) + ":" + gBad + "|"
                + gBytes.Length + ":" + gBytes[0] + ":" + gBytes[3] + ":" + gBytes[8] + "|"
                + validV4);

            // 7. Exception parity: DivideByZeroException & OverflowException
            int exMask = 0;
            decimal one = 1m;
            decimal zero = 0m;
            decimal maxDec = decimal.MaxValue;
            try { decimal _ = one / zero; } catch (DivideByZeroException) { exMask |= 1 << 0; }
            try { decimal _ = one % zero; } catch (DivideByZeroException) { exMask |= 1 << 1; }
            try { decimal _ = maxDec + one; } catch (OverflowException) { exMask |= 1 << 2; }
            try { DateTime _ = new DateTime(2023, 2, 29); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 3; }
            Console.WriteLine("ex-mask:" + exMask);
            return 0;
        }
    }
}
"#;

const VT_DIFF_03_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace Phase15AVtDiff03
{
    public struct Tag
    {
        public string Key;
        public int Version;

        public Tag(string key, int version)
        {
            Key = key;
            Version = version;
        }

        public override string ToString()
        {
            return Key + "@v" + Version;
        }
    }

    public static class Program
    {
        public static int Main()
        {
            // 1. Split & Join
            string csv = " alpha , , beta , gamma , ";
            string[] splitBasic = csv.Split(',');
            string[] splitClean = csv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            string[] splitMulti = "a::b::::c".Split("::", StringSplitOptions.RemoveEmptyEntries);
            string[] splitChars = "one;two,three".Split(new char[] { ';', ',' }, StringSplitOptions.None);

            List<int> nums = new List<int>();
            nums.Add(10);
            nums.Add(20);
            nums.Add(30);

            Console.WriteLine("split-join:"
                + splitBasic.Length + "|"
                + string.Join("|", splitClean) + "|"
                + string.Join("-", splitMulti) + "|"
                + string.Join('/', splitChars) + "|"
                + string.Join(", ", nums) + "|"
                + string.Join(":", Enumerable.Range(1, 4).Select(x => x * 2)));

            // 2. Trim, TrimStart, TrimEnd, Replace
            string raw = "  ***Hello, World!***  ";
            Console.WriteLine("trim-rep:"
                + "[" + raw.Trim() + "]|"
                + "[" + raw.Trim().Trim('*') + "]|"
                + "[" + "0004200".TrimStart('0') + "]|"
                + "[" + "path/to/dir///".TrimEnd('/') + "]|"
                + "a-b-c".Replace('-', '_') + "|"
                + "foo bar foo".Replace("foo", "baz"));

            // 3. Ordinal & OrdinalIgnoreCase comparisons + LastIndexOf
            string sample = "ForgeCLR Runtime Engine";
            Console.WriteLine("cmp:"
                + sample.StartsWith("forgeclr", StringComparison.Ordinal) + ","
                + sample.StartsWith("forgeclr", StringComparison.OrdinalIgnoreCase) + ","
                + sample.EndsWith("ENGINE", StringComparison.OrdinalIgnoreCase) + ","
                + sample.Contains("RUNTIME", StringComparison.OrdinalIgnoreCase) + ","
                + sample.Equals("FORGECLR RUNTIME ENGINE", StringComparison.OrdinalIgnoreCase) + ","
                + string.Equals("AbC", "aBc", StringComparison.OrdinalIgnoreCase) + ","
                + sample.IndexOf("runtime", StringComparison.OrdinalIgnoreCase) + ","
                + "ababa".LastIndexOf('a') + ","
                + "ababa".LastIndexOf("BA", StringComparison.OrdinalIgnoreCase));

            // 4. Case conversion, PadLeft/PadRight, IsNullOrEmpty/IsNullOrWhiteSpace
            Console.WriteLine("pad-case:"
                + "Forge123".ToUpperInvariant() + "|"
                + "Forge123".ToLowerInvariant() + "|"
                + "42".PadLeft(5, '0') + "|"
                + "hi".PadRight(5, '.') + "|"
                + string.IsNullOrEmpty("") + ","
                + string.IsNullOrEmpty(null) + ","
                + string.IsNullOrWhiteSpace("   \t ") + ","
                + string.IsNullOrWhiteSpace(" x "));

            // 5. string.Format (composite format, alignment, specifiers, escaped braces)
            string fmt3 = string.Format(
                CultureInfo.InvariantCulture,
                "{{item={0,-6}|qty={1,3}|price={2:F2}}}",
                "Bolt",
                7,
                12.5m);
            string fmtArr = string.Format(
                CultureInfo.InvariantCulture,
                "{{item={0,-6}|qty={1,3}|price={2:F2}|hex={3:X4}}}",
                new object[] { "Bolt", 7, 12.5m, 255 });
            Console.WriteLine("format:" + fmt3 + "|" + fmtArr);

            // 6. C# 10+ interpolated strings (`DefaultInterpolatedStringHandler`)
            int count = 5;
            double ratio = 0.75;
            decimal total = 199.95m;
            DateTime when = new DateTime(2026, 6, 15, 9, 30, 0, DateTimeKind.Utc);
            TimeSpan dur = new TimeSpan(1, 15, 0);
            Guid id = Guid.Parse("11223344-5566-7788-99aa-bbccddeeff00");
            int? opt = 99;
            int? optNull = null;
            Tag tag = new Tag("release", 15);

            string interp1 = $"cnt={count}|ratio={ratio:F2}|total={total:F2}|date={when:yyyy-MM-dd}|dur={dur}|id={id:N}";
            string interp2 = $"opt={opt}|empty=[{optNull}]|tag={tag}|pad=[{"ok",5}]|left=[{"ok",-5}]|hex={48879:X}";
            Console.WriteLine("interp1:" + interp1);
            Console.WriteLine("interp2:" + interp2);
            return 0;
        }
    }
}
"#;

#[test]
fn vt_diff_01_structs_record_structs_and_nullable() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("Phase15AVtDiff01", VT_DIFF_01_CS, cfg)?;
        assert!(
            outcome.matched,
            "vt_diff_01 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
fn vt_diff_02_exact_decimal_and_datetime_guid() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("Phase15AVtDiff02", VT_DIFF_02_CS, cfg)?;
        assert!(
            outcome.matched,
            "vt_diff_02 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
fn vt_diff_03_rich_string_and_interpolated_handlers() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("Phase15AVtDiff03", VT_DIFF_03_CS, cfg)?;
        assert!(
            outcome.matched,
            "vt_diff_03 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
