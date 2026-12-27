//! Automated `.NET 10 LTS` vs `ForgeCLR` differential test suite (`VS-007`).
//!
//! Each positive corpus test compiles a real `net10.0` C# program in **both** `Debug` and
//! `Release` configurations using the locally installed Microsoft `.NET 10 LTS` SDK, then
//! executes the exact same `.dll` across:
//! - Microsoft `.NET 10 LTS` (`dotnet <dll>`)
//! - In-process `ForgeCLR` (`forge_clr::ForgeClrRuntime`)
//! - Out-of-process `forge-run` CLI binary (without loading Microsoft `CoreCLR`)
//!
//! Negative tests prove honest failure semantics (structured errors, zero panics) for
//! runtime faults (`DivideByZeroException`) and explicitly unsupported BCL/CIL constructs.

#![forbid(unsafe_code)]

use std::error::Error;
use std::process::Command;

use forge_clr::{ExecutionConfig, ForgeClrRuntime, ManagedAssembly};
use forge_differential::{
    BuildConfiguration, DifferentialOutcome, DifferentialRunner, resolve_workspace_binary,
    workspace_root,
};
use forge_foundation::ErrorDomain;

fn assert_differential_parity(outcome: &DifferentialOutcome) -> Result<(), Box<dyn Error>> {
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

    // Ensure every differential outcome serializes cleanly as a machine-readable JSON report.
    let json = serde_json::to_string(outcome)?;
    assert!(json.contains(&outcome.program_name));
    assert!(json.contains("\"matched\":true"));
    Ok(())
}

#[test]
fn diff_01_examples_managed_hello_debug_and_release() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    let project_dir = workspace_root()?.join("examples").join("managed-hello");

    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csproj_dir(&project_dir, "ManagedHello", config)?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert!(outcome.forge_stdout.contains("Hello from ForgeCLR!"));
        assert!(outcome.forge_stdout.contains("Sum(1..10) = 55"));
        assert!(outcome.forge_stdout.contains("Factorial(5) = 120"));
        assert!(outcome.forge_stdout.contains("Status: OK"));
    }

    Ok(())
}

const ARITHMETIC_PROGRAM_CS: &str = r#"using System;

namespace DiffArithmetic
{
    public static class Program
    {
        public static int SignedOps(int a, int b)
        {
            int sum = a + b;
            int diff = a - b;
            int prod = (a / 3) * (b % 5);
            int neg = -b;
            return sum + diff + prod + neg;
        }

        public static long SignedOps64(long a, long b)
        {
            long sum = a + b;
            long diff = a - b;
            long quot = a / b;
            long rem = a % b;
            long neg = -rem;
            return (sum - diff) + (quot * 3L) + neg;
        }

        public static int Bitwise32(int x, int y)
        {
            int a = (x & y) | (x ^ y);
            int b = (~a) & 0xFFFF;
            int c = (b << 3) >> 2;
            uint u = (uint)x;
            uint shrUn = u >> 4;
            return c ^ (int)shrUn;
        }

        public static long Bitwise64(long x, long y)
        {
            long a = (x & y) ^ (~y);
            long b = (a << 5) >> 3;
            ulong u = (ulong)x;
            ulong shrUn = u >> 7;
            return b ^ (long)shrUn;
        }

        public static uint UnsignedMath32(uint a, uint b)
        {
            uint q = a / b;
            uint r = a % b;
            if (a > b && r < b)
            {
                return q + r;
            }
            return q;
        }

        public static ulong UnsignedMath64(ulong a, ulong b)
        {
            ulong q = a / b;
            ulong r = a % b;
            if (a >= b && r <= b)
            {
                return q + r;
            }
            return r;
        }

        public static int WrappingOverflow32(int maxVal, int minVal)
        {
            int w1 = unchecked(maxVal + 1);
            int w2 = unchecked(minVal - 1);
            int w3 = unchecked(w1 * 3);
            return w1 ^ w2 ^ w3;
        }

        public static long WrappingOverflow64(long maxVal, long minVal)
        {
            long w1 = unchecked(maxVal + 1L);
            long w2 = unchecked(minVal - 1L);
            return w1 + w2;
        }

        public static int Main()
        {
            int s32 = SignedOps(-37, 13);
            long s64 = SignedOps64(-9000000007L, 1234567L);
            int bit32 = Bitwise32(-0x1234567, 0x0F0F0F0F);
            long bit64 = Bitwise64(-0x123456789ABCDEF0L, 0x0F0F0F0F0F0F0F0FL);
            uint u32 = UnsignedMath32(0xF0000011u, 17u);
            ulong u64 = UnsignedMath64(0xF000000000000029UL, 29UL);
            int wrap32 = WrappingOverflow32(2147483647, -2147483648);
            long wrap64 = WrappingOverflow64(9223372036854775807L, -9223372036854775808L);

            Console.Write("s32=");
            Console.WriteLine(s32);
            Console.Write("s64=");
            Console.WriteLine(s64);
            Console.Write("bit32=");
            Console.WriteLine(bit32);
            Console.Write("bit64=");
            Console.WriteLine(bit64);
            Console.Write("u32=");
            Console.WriteLine(u32);
            Console.Write("u64=");
            Console.WriteLine(u64);
            Console.Write("wrap32=");
            Console.WriteLine(wrap32);
            Console.Write("wrap64=");
            Console.WriteLine(wrap64);

            // Deterministic non-zero exit code derived from computed results.
            return ((s32 ^ bit32 ^ wrap32) & 0x3F) + 1;
        }
    }
}
"#;

const CONTROL_FLOW_PROGRAM_CS: &str = r#"using System;

namespace DiffControlFlow
{
    public static class Program
    {
        public static long IterativeFib(int n)
        {
            if (n <= 0)
            {
                return 0L;
            }
            if (n == 1)
            {
                return 1L;
            }
            long prev = 0L;
            long curr = 1L;
            for (int i = 2; i <= n; i++)
            {
                long next = prev + curr;
                prev = curr;
                curr = next;
            }
            return curr;
        }

        public static long IterativeFactorial(int n)
        {
            long acc = 1L;
            int i = 2;
            while (i <= n)
            {
                acc = acc * (long)i;
                i = i + 1;
            }
            return acc;
        }

        public static bool IsPrime(int n)
        {
            if (n < 2)
            {
                return false;
            }
            if (n == 2)
            {
                return true;
            }
            if ((n % 2) == 0)
            {
                return false;
            }
            int d = 3;
            while (d * d <= n)
            {
                if ((n % d) == 0)
                {
                    return false;
                }
                d = d + 2;
            }
            return true;
        }

        public static int CountPrimes(int limit)
        {
            int count = 0;
            for (int n = 2; n <= limit; n++)
            {
                if (IsPrime(n))
                {
                    count = count + 1;
                }
            }
            return count;
        }

        public static int ClassifyNested(int x, int y)
        {
            if (x < 0)
            {
                if (y < 0) return -3;
                else if (y == 0) return -2;
                else return -1;
            }
            else if (x == 0)
            {
                if (y == 0) return 0;
                else return 1;
            }
            else
            {
                if (x > y) return 2;
                else if (x == y) return 3;
                else return 4;
            }
        }

        public static int Main()
        {
            long fib30 = IterativeFib(30);
            long fact12 = IterativeFactorial(12);
            int primes100 = CountPrimes(100);

            int nestedSum = 0;
            for (int x = -1; x <= 2; x++)
            {
                for (int y = -1; y <= 2; y++)
                {
                    nestedSum = nestedSum + ClassifyNested(x, y);
                }
            }

            Console.Write("fib30=");
            Console.WriteLine(fib30);
            Console.Write("fact12=");
            Console.WriteLine(fact12);
            Console.Write("primes100=");
            Console.WriteLine(primes100);
            Console.Write("nestedSum=");
            Console.WriteLine(nestedSum);
            Console.Write("is97Prime=");
            Console.WriteLine(IsPrime(97));
            Console.Write("is99Prime=");
            Console.WriteLine(IsPrime(99));

            if (fib30 == 832040L && fact12 == 479001600L && primes100 == 25)
            {
                return 0;
            }
            return 9;
        }
    }
}
"#;

#[test]
fn diff_02_arithmetic_bitwise_unsigned_and_wrapping_debug_and_release() -> Result<(), Box<dyn Error>>
{
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("DiffArithmetic", ARITHMETIC_PROGRAM_CS, config)?;
        assert_differential_parity(&outcome)?;
        assert_ne!(
            outcome.dotnet_exit_code, 0,
            "arithmetic corpus should verify non-zero exit code parity"
        );
    }

    Ok(())
}

#[test]
fn diff_03_branching_comparisons_and_loops_debug_and_release() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("DiffControlFlow", CONTROL_FLOW_PROGRAM_CS, config)?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
    }

    Ok(())
}

#[test]
fn diff_04_static_calls_locals_and_recursion_debug_and_release() -> Result<(), Box<dyn Error>> {
    let program_cs = r#"using System;

namespace DiffCallsAndRecursion
{
    public static class Program
    {
        public static int WeightedCombine(int a, int b, int c, int d, int e, int f)
        {
            int t0 = a * 2;
            int t1 = b * 3;
            int t2 = c * 5;
            int t3 = d * 7;
            int t4 = e * 11;
            int t5 = f * 13;
            return (t0 - t1) + (t2 - t3) + (t4 - t5);
        }

        public static int ChainLevel3(int x)
        {
            return (x * 3) + 1;
        }

        public static int ChainLevel2(int x, int y)
        {
            return ChainLevel3(x) - ChainLevel3(y);
        }

        public static int ChainLevel1(int a, int b, int c)
        {
            int left = ChainLevel2(a, b);
            int right = ChainLevel2(b, c);
            return WeightedCombine(a, b, c, left, right, left + right);
        }

        public static int RecursiveGcd(int a, int b)
        {
            if (b == 0)
            {
                return a < 0 ? -a : a;
            }
            return RecursiveGcd(b, a % b);
        }

        public static int RecursiveFib(int n)
        {
            if (n <= 1)
            {
                return n;
            }
            return RecursiveFib(n - 1) + RecursiveFib(n - 2);
        }

        public static int Main()
        {
            int chain = ChainLevel1(4, 9, 2);
            int gcd1 = RecursiveGcd(1071, 462);
            int gcd2 = RecursiveGcd(8191, 131);
            int rfib = RecursiveFib(12);

            Console.Write("chain=");
            Console.WriteLine(chain);
            Console.Write("gcd1=");
            Console.WriteLine(gcd1);
            Console.Write("gcd2=");
            Console.WriteLine(gcd2);
            Console.Write("rfib12=");
            Console.WriteLine(rfib);

            return (gcd1 == 21 && gcd2 == 1 && rfib == 144) ? 0 : 7;
        }
    }
}
"#;

    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("DiffCallsAndRecursion", program_cs, config)?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
    }

    Ok(())
}

#[test]
fn diff_05_strings_and_console_formatting_debug_and_release() -> Result<(), Box<dyn Error>> {
    let program_cs = r#"using System;

namespace DiffStringsConsole
{
    public static class Program
    {
        public static string JoinTwo(string a, string b)
        {
            return a + b;
        }

        public static string JoinThree(string a, string b, string c)
        {
            return string.Concat(a, b, c);
        }

        public static string JoinFour(string a, string b, string c, string d)
        {
            return string.Concat(a, b, c, d);
        }

        public static int Main()
        {
            Console.Write("Header: ");
            Console.WriteLine("FORGE");
            Console.WriteLine();

            string s2 = JoinTwo("Differential ", "Testing");
            Console.WriteLine(s2);

            string s3 = JoinThree("[", "NET10", "]");
            Console.WriteLine(s3);

            string s4 = JoinFour("a", "-", "b", "-c");
            Console.WriteLine(s4);

            string withNull = JoinTwo(null, "after-null");
            Console.WriteLine(withNull);

            Console.Write("int=");
            Console.Write(-42);
            Console.Write(", max=");
            Console.WriteLine(2147483647);

            Console.Write("long=");
            Console.Write(-9000000000000L);
            Console.Write(", big=");
            Console.WriteLine(9000000000000L);

            Console.Write("bools=");
            Console.Write(true);
            Console.Write("/");
            Console.WriteLine(false);

            return 0;
        }
    }
}
"#;

    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("DiffStringsConsole", program_cs, config)?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
    }

    Ok(())
}

#[test]
fn diff_06a_negative_divide_by_zero_honest_failure_parity() -> Result<(), Box<dyn Error>> {
    let program_cs = r#"using System;

namespace DiffDivByZero
{
    public static class Program
    {
        public static int Divide(int a, int b)
        {
            return a / b;
        }

        public static int Main()
        {
            Console.WriteLine("Before divide");
            int result = Divide(42, 0);
            Console.WriteLine(result);
            return 0;
        }
    }
}
"#;

    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source("DiffDivByZero", program_cs, config)?;

        // .NET 10 LTS fails with non-zero exit code and DivideByZeroException diagnostic.
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_ne!(
            dotnet.exit_code, 0,
            "expected .NET 10 ({config}) to fail on divide by zero"
        );
        assert!(
            dotnet.stderr.contains("DivideByZeroException")
                || dotnet.stdout.contains("DivideByZeroException"),
            "expected DivideByZeroException in .NET 10 output ({config}): stdout={:?}, stderr={:?}",
            dotnet.stdout,
            dotnet.stderr
        );

        // ForgeCLR in-process fails cleanly with structured ErrorDomain::Runtime error (no panic).
        let forge_err = runner.run_forge_in_process(compiled.dll_path()).err();
        assert!(
            forge_err.is_some(),
            "expected ForgeCLR ({config}) to return Err on divide by zero"
        );
        if let Some(err) = forge_err {
            assert_eq!(err.domain(), ErrorDomain::Runtime);
            assert!(
                err.message().contains("DivideByZeroException"),
                "unexpected ForgeCLR error message ({config}): {}",
                err.message()
            );
        }

        // forge-run CLI exits non-zero and prints structured diagnostic to stderr.
        let cli = runner.run_forge_cli(compiled.dll_path())?;
        assert_ne!(cli.exit_code, 0);
        assert!(
            cli.stderr.contains("DivideByZeroException"),
            "unexpected forge-run stderr ({config}): {:?}",
            cli.stderr
        );
    }

    Ok(())
}

#[test]
fn diff_06b_negative_unsupported_bcl_and_reflection_honest_failure() -> Result<(), Box<dyn Error>> {
    let unsupported_bcl_cs = r#"using System;
using System.Xml.Linq;

namespace DiffUnsupportedBcl
{
    public static class Program
    {
        public static int Main()
        {
            XDocument doc = XDocument.Parse("<a/>");
            Console.WriteLine(doc.Root != null);
            return 0;
        }
    }
}
"#;

    let unsupported_reflection_cs = r#"using System;
using System.Reflection;
using System.Reflection.Emit;

namespace DiffUnsupportedReflection
{
    public static class Program
    {
        public static int Main()
        {
            AssemblyBuilder ab = AssemblyBuilder.DefineDynamicAssembly(
                new AssemblyName("ForgeDynamicTest"),
                AssemblyBuilderAccess.Run);
            Console.WriteLine(ab != null);
            return 0;
        }
    }
}
"#;

    let runner = DifferentialRunner::new();

    for config in BuildConfiguration::all() {
        // Case 1: System.Xml.Linq.XDocument.Parse — succeeds on .NET 10,
        // explicitly rejected by ForgeCLR (BigInteger was implemented in Phase 17B).
        let bcl_compiled =
            runner.compile_csharp_source("DiffUnsupportedBcl", unsupported_bcl_cs, config)?;
        let dotnet_bcl = runner.run_dotnet(bcl_compiled.dll_path())?;
        assert_eq!(
            dotnet_bcl.exit_code, 0,
            ".NET 10 should execute XDocument.Parse cleanly ({config})"
        );

        let forge_bcl_err = runner.run_forge_in_process(bcl_compiled.dll_path()).err();
        assert!(
            forge_bcl_err.is_some(),
            "ForgeCLR must explicitly reject XDocument.Parse ({config})"
        );
        if let Some(err) = forge_bcl_err {
            assert!(
                matches!(err.domain(), ErrorDomain::Runtime | ErrorDomain::Cil),
                "expected Runtime or Cil error domain, got {:?} ({})",
                err.domain(),
                err
            );
            assert_ne!(
                err.message(),
                "",
                "error message must name unsupported construct"
            );
        }

        // Case 2: Unsupported reflection API (`System.Reflection.Emit.AssemblyBuilder.DefineDynamicAssembly`)
        // — succeeds on .NET 10, explicitly rejected by ForgeCLR without panicking
        // (`Assembly.GetExecutingAssembly()` was implemented in Phase 19C).
        let refl_compiled = runner.compile_csharp_source(
            "DiffUnsupportedReflection",
            unsupported_reflection_cs,
            config,
        )?;
        let dotnet_refl = runner.run_dotnet(refl_compiled.dll_path())?;
        assert_eq!(
            dotnet_refl.exit_code, 0,
            ".NET 10 should execute AssemblyBuilder.DefineDynamicAssembly cleanly ({config})"
        );

        let forge_refl_err = runner.run_forge_in_process(refl_compiled.dll_path()).err();
        assert!(
            forge_refl_err.is_some(),
            "ForgeCLR must explicitly reject `AssemblyBuilder.DefineDynamicAssembly` ({config})"
        );
        if let Some(err) = forge_refl_err {
            assert!(
                matches!(err.domain(), ErrorDomain::Cil | ErrorDomain::Runtime),
                "expected Cil or Runtime error domain for `AssemblyBuilder.DefineDynamicAssembly`, got {:?} ({})",
                err.domain(),
                err
            );
            assert!(
                err.message().contains("DefineDynamicAssembly")
                    || err.message().contains("AssemblyBuilder")
                    || err.message().contains("AssemblyName"),
                "expected error naming `AssemblyBuilder` / `DefineDynamicAssembly`, got: {}",
                err.message()
            );
        }
    }

    Ok(())
}

#[test]
fn diff_07_independent_dual_plane_verification() -> Result<(), Box<dyn Error>> {
    // Plane 1 (Rust-Native Windows 11 Direct2D/DirectWrite): forge-native-window --smoke-test
    let native_exe = resolve_workspace_binary("forge-native-window")?;
    let native_output = Command::new(&native_exe).arg("--smoke-test").output()?;
    let native_stdout = String::from_utf8(native_output.stdout)?;
    let native_stderr = String::from_utf8(native_output.stderr)?;

    assert!(
        native_output.status.success(),
        "forge-native-window --smoke-test failed ({:?}):\nstdout:\n{native_stdout}\nstderr:\n{native_stderr}",
        native_output.status
    );
    assert!(native_stdout.contains("FORGE VS-006 Smoke Test: PASS"));
    assert!(native_stdout.contains("windows_11=true"));
    assert!(native_stdout.contains("frames_rendered=2"));

    // Plane 2 (Managed CLR — ForgeCLR): forge-run executing examples/managed-hello without CoreCLR
    let runner = DifferentialRunner::new();
    let project_dir = workspace_root()?.join("examples").join("managed-hello");
    let compiled =
        runner.compile_csproj_dir(&project_dir, "ManagedHello", BuildConfiguration::Release)?;

    let dotnet = runner.run_dotnet(compiled.dll_path())?;
    let forge_cli = runner.run_forge_cli(compiled.dll_path())?;

    assert_eq!(dotnet.exit_code, 0);
    assert_eq!(forge_cli.exit_code, 0);
    assert_eq!(forge_cli.stdout, dotnet.stdout);
    assert_eq!(forge_cli.stderr, "");

    Ok(())
}

const PHASE5A_CLASSES_FIELDS_CCTOR_CS: &str = r#"using System;

namespace DiffObjectsAndStatics
{
    public class Counter
    {
        public static int TotalCreated;
        public static long SeedOffset;
        public static string Prefix;

        static Counter()
        {
            TotalCreated = 100;
            SeedOffset = 1000L;
            Prefix = "CTR:";
        }

        public int Value;
        public long Accumulated;
        public bool Active;
        public string Label;

        public Counter(string label, int initial)
        {
            TotalCreated = TotalCreated + 1;
            Label = label;
            Value = initial;
            Accumulated = SeedOffset + (long)initial;
            Active = initial > 0;
        }

        public void Add(int delta)
        {
            Value = Value + delta;
            Accumulated = Accumulated + (long)delta;
            Active = Value > 0;
        }

        public string Describe()
        {
            return Prefix + Label;
        }
    }

    public static class Program
    {
        public static int Main()
        {
            object rawObj = new object();
            Console.WriteLine(rawObj != null);
            Console.WriteLine(rawObj.ToString());

            Counter a = new Counter("alpha", 10);
            Counter b = new Counter("beta", -5);
            a.Add(15);
            b.Add(12);

            Console.Write(a.Describe());
            Console.Write(" val=");
            Console.Write(a.Value);
            Console.Write(" acc=");
            Console.Write(a.Accumulated);
            Console.Write(" active=");
            Console.WriteLine(a.Active);

            Console.Write(b.Describe());
            Console.Write(" val=");
            Console.Write(b.Value);
            Console.Write(" acc=");
            Console.Write(b.Accumulated);
            Console.Write(" active=");
            Console.WriteLine(b.Active);

            Console.Write("TotalCreated=");
            Console.WriteLine(Counter.TotalCreated);

            return (a.Value + b.Value == 32 && Counter.TotalCreated == 102) ? 0 : 5;
        }
    }
}
"#;

const PHASE5A_INHERITANCE_CALLVIRT_CS: &str = r#"using System;

namespace DiffVirtualDispatch
{
    public class Shape
    {
        public string Name;
        public int Scale;

        public Shape(string name, int scale)
        {
            Name = name;
            Scale = scale;
        }

        public virtual int Area()
        {
            return Scale;
        }

        public virtual string Describe()
        {
            return "Shape:" + Name;
        }

        public override string ToString()
        {
            return Describe();
        }
    }

    public class Rect : Shape
    {
        public int Width;
        public int Height;

        public Rect(string name, int width, int height)
            : base(name, 1)
        {
            Width = width;
            Height = height;
        }

        public override int Area()
        {
            return Width * Height * Scale;
        }

        public override string Describe()
        {
            return base.Describe() + "/Rect";
        }
    }

    public class Square : Rect
    {
        public Square(string name, int side)
            : base(name, side, side)
        {
        }

        public override string Describe()
        {
            return base.Describe() + "/Square";
        }
    }

    public class Triangle : Shape
    {
        public int BaseLen;
        public int Height;

        public Triangle(string name, int baseLen, int height)
            : base(name, 1)
        {
            BaseLen = baseLen;
            Height = height;
        }

        public override int Area()
        {
            return (BaseLen * Height) / 2;
        }

        public override string Describe()
        {
            return "Tri:" + Name;
        }
    }

    public static class Program
    {
        public static int TotalArea(Shape s1, Shape s2, Shape s3, Shape s4)
        {
            return s1.Area() + s2.Area() + s3.Area() + s4.Area();
        }

        public static int Main()
        {
            Shape s1 = new Shape("unit", 7);
            Shape s2 = new Rect("box", 4, 6);
            Shape s3 = new Square("tile", 5);
            Shape s4 = new Triangle("roof", 10, 8);

            Console.WriteLine(s1.ToString());
            Console.WriteLine(s2.ToString());
            Console.WriteLine(s3.ToString());
            Console.WriteLine(s4.ToString());

            int total = TotalArea(s1, s2, s3, s4);
            Console.Write("TotalArea=");
            Console.WriteLine(total);

            // Polymorphic `isinst` (`is` / `as`) and `castclass` checks.
            Console.Write("s3 is Rect=");
            Console.WriteLine(s3 is Rect);
            Console.Write("s3 is Square=");
            Console.WriteLine(s3 is Square);
            Console.Write("s4 is Rect=");
            Console.WriteLine(s4 is Rect);

            Rect asRect = s3 as Rect;
            Rect nullRect = s4 as Rect;
            Console.Write("asRect!=null:");
            Console.WriteLine(asRect != null);
            Console.Write("nullRect==null:");
            Console.WriteLine(nullRect == null);

            Rect castRect = (Rect)s2;
            Console.Write("castRect.Width=");
            Console.WriteLine(castRect.Width);

            return total == 96 ? 0 : 9;
        }
    }
}
"#;

const PHASE5A_ARRAYS_CS: &str = r#"using System;

namespace DiffArrays1D
{
    public class Item
    {
        public string Name;
        public int Weight;

        public Item(string name, int weight)
        {
            Name = name;
            Weight = weight;
        }

        public virtual int Score()
        {
            return Weight * 2;
        }
    }

    public class BonusItem : Item
    {
        public int Bonus;

        public BonusItem(string name, int weight, int bonus)
            : base(name, weight)
        {
            Bonus = bonus;
        }

        public override int Score()
        {
            return base.Score() + Bonus;
        }
    }

    public static class Program
    {
        public static void ReverseInts(int[] arr)
        {
            int left = 0;
            int right = arr.Length - 1;
            while (left < right)
            {
                int tmp = arr[left];
                arr[left] = arr[right];
                arr[right] = tmp;
                left = left + 1;
                right = right - 1;
            }
        }

        public static int Main()
        {
            int[] nums = new int[6];
            for (int i = 0; i < nums.Length; i++)
            {
                nums[i] = (i + 1) * 10;
            }
            ReverseInts(nums);

            int sum32 = 0;
            for (int i = 0; i < nums.Length; i++)
            {
                sum32 = sum32 + nums[i];
                Console.Write(nums[i]);
                if (i + 1 < nums.Length)
                {
                    Console.Write(",");
                }
            }
            Console.WriteLine();

            long[] bigs = new long[4];
            bigs[0] = 10000000000L;
            bigs[1] = 20000000000L;
            bigs[2] = -5000000000L;
            bigs[3] = 7L;
            long sum64 = 0L;
            for (int i = 0; i < bigs.Length; i++)
            {
                sum64 = sum64 + bigs[i];
            }
            Console.Write("sum64=");
            Console.WriteLine(sum64);

            string[] words = new string[3];
            words[0] = "Forge";
            words[1] = "CLR";
            words[2] = "Arrays";
            Console.WriteLine(words[0] + "-" + words[1] + "-" + words[2]);

            object[] objs = new object[3];
            objs[0] = words[0];
            objs[1] = new Item("plain", 5);
            objs[2] = new BonusItem("gold", 5, 11);
            Console.Write("objs.Length=");
            Console.WriteLine(objs.Length);

            Item[] items = new Item[2];
            items[0] = (Item)objs[1];
            items[1] = (Item)objs[2];
            int totalScore = items[0].Score() + items[1].Score();
            Console.Write("totalScore=");
            Console.WriteLine(totalScore);

            return (sum32 == 210 && sum64 == 25000000007L && totalScore == 31) ? 0 : 8;
        }
    }
}
"#;

const PHASE5A_GC_STRESS_CYCLES_CS: &str = r#"using System;

namespace DiffGcStressCycles
{
    public class Node
    {
        public int Id;
        public Node Next;
        public Node Peer;

        public Node(int id)
        {
            Id = id;
        }
    }

    public static class Program
    {
        public static Node StaticAnchor;

        public static int SumChain(Node head)
        {
            int sum = 0;
            Node cur = head;
            while (cur != null)
            {
                sum = sum + cur.Id;
                cur = cur.Next;
            }
            return sum;
        }

        public static Node BuildRecursiveWithChurn(int depth)
        {
            Node current = new Node(depth * 3);
            // Trigger GC churn while `current` lives in this recursive frame's local slot.
            for (int i = 0; i < 40; i++)
            {
                Node g1 = new Node(i);
                Node g2 = new Node(i + 1);
                g1.Peer = g2;
                g2.Peer = g1;
            }
            if (depth > 1)
            {
                current.Next = BuildRecursiveWithChurn(depth - 1);
            }
            return current;
        }

        public static int Main()
        {
            // Retained static root anchor.
            StaticAnchor = new Node(777);
            StaticAnchor.Peer = new Node(888);

            // Retained live array of 16 objects.
            Node[] kept = new Node[16];
            for (int i = 0; i < kept.Length; i++)
            {
                kept[i] = new Node((i + 1) * 100);
            }

            // Retained live linked list of 20 nodes built recursively under heavy GC churn.
            Node liveHead = BuildRecursiveWithChurn(20);

            // Allocate and discard 1,500 cyclic object graphs (3,000 unreachable nodes).
            int checksum = 0;
            for (int round = 0; round < 1500; round++)
            {
                Node a = new Node(round);
                Node b = new Node(round + 1);
                a.Peer = b;
                b.Peer = a; // cycle A <-> B
                checksum = checksum + (a.Peer.Id - b.Peer.Id);
            }

            int arraySum = 0;
            for (int i = 0; i < kept.Length; i++)
            {
                arraySum = arraySum + kept[i].Id;
            }
            int chainSum = SumChain(liveHead);
            int staticSum = StaticAnchor.Id + StaticAnchor.Peer.Id;

            Console.Write("checksum=");
            Console.WriteLine(checksum);
            Console.Write("arraySum=");
            Console.WriteLine(arraySum);
            Console.Write("chainSum=");
            Console.WriteLine(chainSum);
            Console.Write("staticSum=");
            Console.WriteLine(staticSum);

            return (checksum == 1500 && arraySum == 13600 && chainSum == 630 && staticSum == 1665)
                ? 0
                : 11;
        }
    }
}
"#;

#[test]
fn diff_08_classes_constructors_fields_and_cctor_debug_and_release() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "DiffObjectsAndStatics",
            PHASE5A_CLASSES_FIELDS_CCTOR_CS,
            config,
        )?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
    }
    Ok(())
}

#[test]
fn diff_09_inheritance_virtual_dispatch_and_casts_debug_and_release() -> Result<(), Box<dyn Error>>
{
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "DiffVirtualDispatch",
            PHASE5A_INHERITANCE_CALLVIRT_CS,
            config,
        )?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
    }
    Ok(())
}

#[test]
fn diff_10_1d_arrays_primitives_strings_and_objects_debug_and_release() -> Result<(), Box<dyn Error>>
{
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("DiffArrays1D", PHASE5A_ARRAYS_CS, config)?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
    }
    Ok(())
}

#[test]
fn diff_11_gc_stress_cyclic_graphs_reclamation_and_parity_debug_and_release()
-> Result<(), Box<dyn Error>> {
    let gc_config = ExecutionConfig::new()
        .with_max_steps(2_000_000)
        .with_max_heap_objects(4_096)
        .with_gc_collection_threshold(Some(256));
    let runner = DifferentialRunner::new().with_config(gc_config);

    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "DiffGcStressCycles",
            PHASE5A_GC_STRESS_CYCLES_CS,
            config,
        )?;

        // Differential parity across .NET 10, in-process ForgeCLR, and forge-run CLI.
        let outcome = runner.compare_compiled(&compiled)?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);

        // Observe ForgeClrRuntime::gc_stats() directly to prove cyclic garbage was actually
        // reclaimed during execution and static roots survive manual post-run GC.
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;
        let mut runtime = ForgeClrRuntime::with_config(gc_config);
        let exec = runtime.execute_entry_point(&assembly)?;
        assert_eq!(exec.exit_code, 0);

        let stats_after_run = runtime.gc_stats();
        assert!(
            stats_after_run.collections_run >= 8,
            "expected multiple GC cycles during stress run ({config}), got {stats_after_run:?}"
        );
        assert!(
            stats_after_run.total_reclaimed >= 2_500,
            "expected unreachable cyclic graphs to be reclaimed ({config}), got {stats_after_run:?}"
        );
        assert!(
            stats_after_run.total_allocations >= 3_000,
            "expected >3,000 total allocations ({config}), got {stats_after_run:?}"
        );

        // After Main returns, the call stack is empty so manual collect_garbage() retains
        // StaticAnchor + StaticAnchor.Peer (2 objects) and sweeps remaining local objects.
        let post_report = runtime.collect_garbage()?;
        assert_eq!(
            post_report.live_after, 2,
            "expected only StaticAnchor and StaticAnchor.Peer to survive post-Main GC ({config})"
        );
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn diff_12_negative_null_bounds_negative_length_and_invalid_cast_parity()
-> Result<(), Box<dyn Error>> {
    let cases: &[(&str, &str, &str, &str)] = &[
        (
            "DiffNullField",
            r"using System;
public class Boxed { public int X; }
public static class Program {
    public static int ReadNull(Boxed b) { return b.X; }
    public static int Main() { return ReadNull(null); }
}",
            "NullReferenceException",
            "NullReferenceException",
        ),
        (
            "DiffNullCallVirt",
            r"using System;
public class Greeter { public virtual int Ping() { return 1; } }
public static class Program {
    public static int CallNull(Greeter g) { return g.Ping(); }
    public static int Main() { return CallNull(null); }
}",
            "NullReferenceException",
            "NullReferenceException",
        ),
        (
            "DiffArrayOob",
            r"using System;
public static class Program {
    public static int ReadAt(int[] arr, int idx) { return arr[idx]; }
    public static int Main() {
        int[] a = new int[3];
        return ReadAt(a, 5);
    }
}",
            "IndexOutOfRangeException",
            "IndexOutOfRangeException",
        ),
        (
            "DiffNegativeArrayLen",
            r"using System;
public static class Program {
    public static int[] Make(int n) { return new int[n]; }
    public static int Main() {
        int[] a = Make(-4);
        return a.Length;
    }
}",
            "OverflowException",
            "OverflowException",
        ),
        (
            "DiffInvalidCast",
            r"using System;
public class Alpha { }
public class Beta { }
public static class Program {
    public static Beta CastIt(object o) { return (Beta)o; }
    public static int Main() {
        object a = new Alpha();
        Beta b = CastIt(a);
        return b != null ? 1 : 0;
    }
}",
            "InvalidCastException",
            "InvalidCastException",
        ),
    ];

    let runner = DifferentialRunner::new();
    for &(name, src, dotnet_expected, forge_expected) in cases {
        for config in BuildConfiguration::all() {
            let compiled = runner.compile_csharp_source(name, src, config)?;

            let dotnet = runner.run_dotnet(compiled.dll_path())?;
            assert_ne!(
                dotnet.exit_code, 0,
                "expected .NET 10 ({config}) to fail for `{name}`"
            );
            assert!(
                dotnet.stderr.contains(dotnet_expected) || dotnet.stdout.contains(dotnet_expected),
                "expected `{dotnet_expected}` from .NET 10 for `{name}` ({config}): stdout={:?}, stderr={:?}",
                dotnet.stdout,
                dotnet.stderr
            );

            let forge_err = runner.run_forge_in_process(compiled.dll_path()).err();
            assert!(
                forge_err.is_some(),
                "expected ForgeCLR ({config}) to return Err for `{name}`"
            );
            if let Some(err) = forge_err {
                assert_eq!(err.domain(), ErrorDomain::Runtime);
                assert!(
                    err.message().contains(forge_expected),
                    "expected `{forge_expected}` in ForgeCLR error for `{name}` ({config}), got: {}",
                    err.message()
                );
            }

            let cli = runner.run_forge_cli(compiled.dll_path())?;
            assert_ne!(cli.exit_code, 0, "expected forge-run non-zero for `{name}`");
            assert!(
                cli.stderr.contains(forge_expected),
                "expected `{forge_expected}` in forge-run stderr for `{name}` ({config}), got: {:?}",
                cli.stderr
            );
        }
    }

    Ok(())
}

const PHASE5B_EXCEPTIONS_CS: &str = r#"using System;

namespace DiffExceptions
{
    public class DomainException : Exception
    {
        public int ErrorCode;

        public DomainException(string message, int code)
            : base(message)
        {
            ErrorCode = code;
        }
    }

    public class SpecificDomainException : DomainException
    {
        public SpecificDomainException(string message, int code)
            : base(message, code)
        {
        }
    }

    public class Holder
    {
        public int Value;
    }

    public static class Program
    {
        public static void LeafThrow(bool specific)
        {
            try
            {
                if (specific)
                {
                    throw new SpecificDomainException("specific-boom", 404);
                }
                throw new DomainException("domain-boom", 500);
            }
            finally
            {
                // Allocate garbage during Pass-2 finally unwind to prove the in-flight
                // exception GcRef is preserved as a precise GC root!
                for (int i = 0; i < 300; i++)
                {
                    Holder trash = new Holder();
                    trash.Value = i;
                }
                Console.WriteLine("leaf-finally");
            }
        }

        public static void MiddleRethrow(bool specific)
        {
            try
            {
                LeafThrow(specific);
            }
            catch (DomainException ex)
            {
                Console.Write("middle-saw:");
                Console.WriteLine(ex.Message);
                throw;
            }
            finally
            {
                Console.WriteLine("middle-finally");
            }
        }

        public static int SafeDivide(int a, int b)
        {
            try
            {
                return a / b;
            }
            catch (DivideByZeroException)
            {
                Console.WriteLine("caught-div0");
                return -1;
            }
            finally
            {
                Console.WriteLine("div-finally");
            }
        }

        public static int SafeReadNull(Holder h)
        {
            try
            {
                return h.Value;
            }
            catch (NullReferenceException)
            {
                Console.WriteLine("caught-nre");
                return -2;
            }
        }

        public static int SafeArrayRead(int[] arr, int idx)
        {
            try
            {
                return arr[idx];
            }
            catch (IndexOutOfRangeException)
            {
                Console.WriteLine("caught-oob");
                return -3;
            }
        }

        public static int Main()
        {
            // 1. Normal leave executing nested finally blocks.
            int trace = 0;
            try
            {
                try
                {
                    trace = trace + 1;
                    Console.WriteLine("normal-try");
                }
                finally
                {
                    trace = trace + 10;
                    Console.WriteLine("normal-inner-finally");
                }
            }
            finally
            {
                trace = trace + 100;
                Console.WriteLine("normal-outer-finally");
            }

            // 2. Cross-method throw, finally unwinding, rethrow, and subclass catch.
            try
            {
                MiddleRethrow(true);
            }
            catch (SpecificDomainException ex)
            {
                Console.Write("outer-specific:");
                Console.Write(ex.Message);
                Console.Write(":");
                Console.WriteLine(ex.ErrorCode);
            }
            catch (Exception ex)
            {
                Console.Write("outer-base:");
                Console.WriteLine(ex.Message);
            }

            // 3. Base Exception catch on non-specific DomainException.
            try
            {
                MiddleRethrow(false);
            }
            catch (SpecificDomainException)
            {
                Console.WriteLine("wrong-catch");
            }
            catch (Exception ex)
            {
                Console.Write("outer-base:");
                Console.WriteLine(ex.Message);
            }

            // 4. Runtime-thrown CLR faults caught in managed C#.
            int d1 = SafeDivide(20, 4);
            int d2 = SafeDivide(20, 0);
            int n1 = SafeReadNull(null);
            int[] nums = new int[2];
            nums[0] = 77;
            int a1 = SafeArrayRead(nums, 0);
            int a2 = SafeArrayRead(nums, 5);

            Console.Write("results=");
            Console.Write(trace);
            Console.Write(",");
            Console.Write(d1);
            Console.Write(",");
            Console.Write(d2);
            Console.Write(",");
            Console.Write(n1);
            Console.Write(",");
            Console.Write(a1);
            Console.Write(",");
            Console.WriteLine(a2);

            return (trace == 111 && d1 == 5 && d2 == -1 && n1 == -2 && a1 == 77 && a2 == -3)
                ? 0
                : 13;
        }
    }
}
"#;

const PHASE5B_BOXING_CS: &str = r#"using System;

namespace DiffBoxing
{
    public static class Program
    {
        public static object BoxInt(int v) { return v; }
        public static object BoxUInt(uint v) { return v; }
        public static object BoxLong(long v) { return v; }
        public static object BoxULong(ulong v) { return v; }
        public static object BoxBool(bool v) { return v; }

        public static int UnboxInt(object o) { return (int)o; }
        public static uint UnboxUInt(object o) { return (uint)o; }
        public static long UnboxLong(object o) { return (long)o; }
        public static ulong UnboxULong(object o) { return (ulong)o; }

        public static int Main()
        {
            object bi = BoxInt(-12345);
            object bu = BoxUInt(4000000001u);
            object bl = BoxLong(9876543210123L);
            object bul = BoxULong(18000000000000000005UL);
            object bb = BoxBool(true);
            object bs = "boxed-str";

            Console.WriteLine(bi);
            Console.WriteLine(bu);
            Console.WriteLine(bl);
            Console.WriteLine(bul);
            Console.WriteLine(bb);
            Console.Write("inline:");
            Console.Write(bi);
            Console.Write("|");
            Console.Write(bu);
            Console.Write("|");
            Console.WriteLine(bs);

            int ui = UnboxInt(bi);
            uint uu = UnboxUInt(bu);
            long ul = UnboxLong(bl);
            ulong uul = UnboxULong(bul);
            bool ub = (bool)bb;
            Console.Write("unboxed=");
            Console.Write(ui);
            Console.Write(",");
            Console.Write(uu);
            Console.Write(",");
            Console.Write(ul);
            Console.Write(",");
            Console.Write(uul);
            Console.Write(",");
            Console.WriteLine(ub);

            // Mismatched unbox -> InvalidCastException
            int castFails = 0;
            try
            {
                long wrong = UnboxLong(bi);
                Console.WriteLine(wrong);
            }
            catch (InvalidCastException)
            {
                castFails = castFails + 1;
                Console.WriteLine("caught-invalid-cast-1");
            }

            try
            {
                int wrong2 = UnboxInt(bs);
                Console.WriteLine(wrong2);
            }
            catch (InvalidCastException)
            {
                castFails = castFails + 1;
                Console.WriteLine("caught-invalid-cast-2");
            }

            // Null unbox to value type -> NullReferenceException
            int nullFails = 0;
            try
            {
                int fromNull = UnboxInt(null);
                Console.WriteLine(fromNull);
            }
            catch (NullReferenceException)
            {
                nullFails = nullFails + 1;
                Console.WriteLine("caught-null-unbox");
            }

            return (ui == -12345
                && uu == 4000000001u
                && ul == 9876543210123L
                && uul == 18000000000000000005UL
                && ub
                && castFails == 2
                && nullFails == 1)
                ? 0
                : 14;
        }
    }
}
"#;

const PHASE5B_DELEGATES_CS: &str = r#"using System;

namespace DiffDelegates
{
    public delegate int IntOp(int a, int b);

    public class Adder
    {
        public int Bias;

        public Adder(int bias)
        {
            Bias = bias;
        }

        public int Add(int a, int b)
        {
            return a + b + Bias;
        }

        public virtual int Compute(int a, int b)
        {
            return (a + b) * Bias;
        }
    }

    public class SubAdder : Adder
    {
        public SubAdder(int bias)
            : base(bias)
        {
        }

        public override int Compute(int a, int b)
        {
            return (a - b) * Bias;
        }
    }

    public static class Program
    {
        public static int Multiply(int a, int b)
        {
            return a * b;
        }

        public static int ApplyTwice(IntOp op, int x, int y)
        {
            int first = op(x, y);
            return op(first, y);
        }

        public static int Main()
        {
            IntOp staticDel = Multiply;
            Adder adder = new Adder(10);
            IntOp instanceDel = adder.Add;
            Adder poly = new SubAdder(3);
            IntOp virtualDel = poly.Compute;

            // Churn garbage to prove bound delegate targets survive precise GC!
            for (int i = 0; i < 600; i++)
            {
                Adder tmp = new Adder(i);
                if (tmp.Bias < 0)
                {
                    Console.WriteLine(tmp.Bias);
                }
            }

            int r1 = ApplyTwice(staticDel, 3, 4);   // (3*4)*4 = 48
            int r2 = ApplyTwice(instanceDel, 3, 4); // (3+4+10)+4+10 = 31
            int r3 = ApplyTwice(virtualDel, 10, 4); // ((10-4)*3 - 4)*3 = (18-4)*3 = 42

            Console.Write("r1=");
            Console.WriteLine(r1);
            Console.Write("r2=");
            Console.WriteLine(r2);
            Console.Write("r3=");
            Console.WriteLine(r3);

            return (r1 == 48 && r2 == 31 && r3 == 42) ? 0 : 15;
        }
    }
}
"#;

const PHASE5B_GENERICS_CS: &str = r#"using System;

namespace DiffGenerics
{
    public class Box<T>
    {
        public T Value;

        public Box(T value)
        {
            Value = value;
        }

        public T GetValue()
        {
            return Value;
        }

        public void SetValue(T next)
        {
            Value = next;
        }
    }

    public class Pair<TFirst, TSecond>
    {
        public TFirst First;
        public TSecond Second;

        public Pair(TFirst first, TSecond second)
        {
            First = first;
            Second = second;
        }

        public TFirst GetFirst()
        {
            return First;
        }

        public TSecond GetSecond()
        {
            return Second;
        }
    }

    public static class Program
    {
        public static T Identity<T>(T x)
        {
            return x;
        }

        public static Box<T> Wrap<T>(T x)
        {
            return new Box<T>(x);
        }

        public static T PickSecond<T>(T a, T b)
        {
            return b;
        }

        public static int Main()
        {
            Box<int> intBox = new Box<int>(42);
            Box<string> strBox = new Box<string>("ForgeGenerics");
            Pair<int, string> pair = new Pair<int, string>(7, "seven");

            // GC churn while generic instances hold both primitives and heap references.
            for (int i = 0; i < 400; i++)
            {
                Box<string> trash = new Box<string>("trash");
                if (trash.Value == null)
                {
                    Console.WriteLine("unexpected");
                }
            }

            intBox.SetValue(intBox.GetValue() + 8);
            int v1 = Identity<int>(intBox.GetValue());
            string s1 = Identity<string>(strBox.GetValue());
            Box<int> wrappedInt = Wrap<int>(99);
            Box<string> wrappedStr = Wrap<string>("wrapped");
            int pickedInt = PickSecond<int>(1, 2);
            string pickedStr = PickSecond<string>("first", "second");

            Console.WriteLine(v1);
            Console.WriteLine(s1);
            Console.Write(pair.GetFirst());
            Console.Write(":");
            Console.WriteLine(pair.GetSecond());
            Console.WriteLine(wrappedInt.GetValue());
            Console.WriteLine(wrappedStr.GetValue());
            Console.Write(pickedInt);
            Console.Write(":");
            Console.WriteLine(pickedStr);

            return (v1 == 50 && pair.First == 7 && wrappedInt.Value == 99 && pickedInt == 2)
                ? 0
                : 16;
        }
    }
}
"#;

#[test]
fn diff_13_managed_exceptions_try_catch_finally_rethrow_and_faults_debug_and_release()
-> Result<(), Box<dyn Error>> {
    let gc_config = ExecutionConfig::new()
        .with_max_steps(2_000_000)
        .with_max_heap_objects(4_096)
        .with_gc_collection_threshold(Some(128));
    let runner = DifferentialRunner::new().with_config(gc_config);
    for config in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("DiffExceptions", PHASE5B_EXCEPTIONS_CS, config)?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
    }
    Ok(())
}

#[test]
fn diff_14_boxing_unboxing_and_invalid_cast_debug_and_release() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("DiffBoxing", PHASE5B_BOXING_CS, config)?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
    }
    Ok(())
}

#[test]
fn diff_15_delegates_static_instance_virtual_and_higher_order_debug_and_release()
-> Result<(), Box<dyn Error>> {
    let gc_config = ExecutionConfig::new()
        .with_max_steps(2_000_000)
        .with_max_heap_objects(4_096)
        .with_gc_collection_threshold(Some(128));
    let runner = DifferentialRunner::new().with_config(gc_config);
    for config in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("DiffDelegates", PHASE5B_DELEGATES_CS, config)?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
    }
    Ok(())
}

#[test]
fn diff_16_generics_closed_classes_and_generic_methods_debug_and_release()
-> Result<(), Box<dyn Error>> {
    let gc_config = ExecutionConfig::new()
        .with_max_steps(2_000_000)
        .with_max_heap_objects(4_096)
        .with_gc_collection_threshold(Some(128));
    let runner = DifferentialRunner::new().with_config(gc_config);
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("DiffGenerics", PHASE5B_GENERICS_CS, config)?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
    }
    Ok(())
}

const PHASE6A_INTERFACES_CS: &str = r#"using System;

namespace DiffInterfaces
{
    public interface IIdentifiable
    {
        string GetId();
    }

    public interface IGreeter : IIdentifiable
    {
        string Greet(string target);
        int Weight();
    }

    public class Robot : IGreeter
    {
        private readonly string _serial;
        private readonly int _weight;

        public Robot(string serial, int weight)
        {
            _serial = serial;
            _weight = weight;
        }

        public string GetId()
        {
            return _serial;
        }

        public string Greet(string target)
        {
            return "BEEP:" + _serial + "->" + target;
        }

        public int Weight()
        {
            return _weight;
        }
    }

    public class Person : IGreeter
    {
        protected readonly string _name;

        public Person(string name)
        {
            _name = name;
        }

        public string GetId()
        {
            return "person:" + _name;
        }

        public virtual string Greet(string target)
        {
            return "Hello " + target + " from " + _name;
        }

        public virtual int Weight()
        {
            return 10;
        }
    }

    public class FormalPerson : Person
    {
        private readonly string _title;

        public FormalPerson(string title, string name)
            : base(name)
        {
            _title = title;
        }

        public override string Greet(string target)
        {
            return "Good day " + target + ", " + _title + " " + _name;
        }

        public override int Weight()
        {
            return 25;
        }
    }

    public class Rock
    {
        public int Mass;
        public Rock(int mass) { Mass = mass; }
    }

    public static class Program
    {
        public static string InvokeGreeter(IGreeter g, string who)
        {
            return g.GetId() + "|" + g.Greet(who);
        }

        public static int SumWeights(IGreeter[] greeters)
        {
            int total = 0;
            for (int i = 0; i < greeters.Length; i++)
            {
                total = total + greeters[i].Weight();
            }
            return total;
        }

        public static int Main()
        {
            IGreeter[] list = new IGreeter[3];
            list[0] = new Robot("R2", 5);
            list[1] = new Person("Ada");
            list[2] = new FormalPerson("Dr.", "Lovelace");

            for (int i = 0; i < list.Length; i++)
            {
                Console.WriteLine(InvokeGreeter(list[i], "Forge"));
            }

            int totalWeight = SumWeights(list);
            Console.Write("weight=");
            Console.WriteLine(totalWeight);

            // Interface `is` / `as` checks including inherited interface & super-interface.
            object o1 = new FormalPerson("Prof.", "Turing");
            object o2 = new Rock(99);
            bool isGreeter1 = o1 is IGreeter;
            bool isId1 = o1 is IIdentifiable;
            bool isGreeter2 = o2 is IGreeter;
            IGreeter as1 = o1 as IGreeter;
            IGreeter as2 = o2 as IGreeter;

            Console.Write("checks=");
            Console.Write(isGreeter1);
            Console.Write(",");
            Console.Write(isId1);
            Console.Write(",");
            Console.Write(isGreeter2);
            Console.Write(",");
            Console.Write(as1 != null);
            Console.Write(",");
            Console.WriteLine(as2 == null);

            if (as1 != null)
            {
                Console.WriteLine(as1.Greet("World"));
            }

            int badCasts = 0;
            try
            {
                IGreeter fail = (IGreeter)o2;
                Console.WriteLine(fail.Weight());
            }
            catch (InvalidCastException)
            {
                badCasts = badCasts + 1;
                Console.WriteLine("caught-iface-cast");
            }

            return (totalWeight == 40 && isGreeter1 && isId1 && !isGreeter2 && badCasts == 1) ? 0 : 17;
        }
    }
}
"#;

const PHASE6A_STRING_AND_SB_CS: &str = r#"using System;
using System.Text;

namespace DiffStringAndSb
{
    public static class Program
    {
        public static int Main()
        {
            string raw = "  Hello, ForgeCLR 2026!  ";
            string trimmed = raw.Trim();
            string upper = trimmed.ToUpperInvariant();
            string lower = trimmed.ToLowerInvariant();
            string sub1 = trimmed.Substring(7);
            string sub2 = trimmed.Substring(7, 8);

            Console.WriteLine(trimmed);
            Console.WriteLine(trimmed.Length);
            Console.WriteLine(upper);
            Console.WriteLine(lower);
            Console.WriteLine(sub1);
            Console.WriteLine(sub2);

            bool c1 = trimmed.Contains("ForgeCLR");
            bool c2 = trimmed.Contains("Missing");
            bool sw = trimmed.StartsWith("Hello");
            bool ew = trimmed.EndsWith("2026!");
            int idxStr = trimmed.IndexOf("Forge");
            int idxMissing = trimmed.IndexOf("XYZ");
            int idxChar = trimmed.IndexOf('!');

            Console.Write("pred=");
            Console.Write(c1);
            Console.Write(",");
            Console.Write(c2);
            Console.Write(",");
            Console.Write(sw);
            Console.Write(",");
            Console.Write(ew);
            Console.Write(",");
            Console.Write(idxStr);
            Console.Write(",");
            Console.Write(idxMissing);
            Console.Write(",");
            Console.WriteLine(idxChar);

            string built = "Forge" + "CLR";
            bool eqOp = built == sub2;
            bool neqOp = built != "Other";
            bool eqStatic = string.Equals(built, sub2);
            bool eqInst = built.Equals(sub2);
            Console.Write("eq=");
            Console.Write(eqOp);
            Console.Write(",");
            Console.Write(neqOp);
            Console.Write(",");
            Console.Write(eqStatic);
            Console.Write(",");
            Console.WriteLine(eqInst);

            int oobCaught = 0;
            try
            {
                string bad = trimmed.Substring(100);
                Console.WriteLine(bad);
            }
            catch (ArgumentOutOfRangeException)
            {
                oobCaught = oobCaught + 1;
                Console.WriteLine("caught-substr-oob-1");
            }

            try
            {
                string bad2 = trimmed.Substring(5, 50);
                Console.WriteLine(bad2);
            }
            catch (ArgumentOutOfRangeException)
            {
                oobCaught = oobCaught + 1;
                Console.WriteLine("caught-substr-oob-2");
            }

            // StringBuilder loop assembly
            StringBuilder sb = new StringBuilder("Items:");
            for (int i = 1; i <= 5; i++)
            {
                if (i > 1)
                {
                    sb.Append(',');
                }
                sb.Append(i);
            }
            sb.Append(" ok=");
            sb.Append(true);
            sb.Append(" big=");
            sb.Append(123456789012L);
            int sbLen = sb.Length;
            string assembled = sb.ToString();
            Console.WriteLine(assembled);
            Console.Write("sbLen=");
            Console.WriteLine(sbLen);

            sb.Clear();
            sb.AppendLine("LineA");
            sb.Append("LineB");
            sb.AppendLine();
            string multi = sb.ToString();
            string expectedMulti = "LineA" + Environment.NewLine + "LineB" + Environment.NewLine;
            bool nlMatch = multi == expectedMulti;
            Console.Write("nlMatch=");
            Console.WriteLine(nlMatch);
            Console.Write(multi);

            return (oobCaught == 2 && nlMatch && eqOp && neqOp && eqStatic && eqInst && idxStr == 7) ? 0 : 18;
        }
    }
}
"#;

const PHASE6A_LIST_AND_GC_CS: &str = r#"using System;
using System.Collections.Generic;

namespace DiffListAndGc
{
    public class Tag
    {
        public string Label;
        public int Id;

        public Tag(string label, int id)
        {
            Label = label;
            Id = id;
        }
    }

    public static class Program
    {
        public static int Main()
        {
            List<int> nums = new List<int>(4);
            for (int i = 1; i <= 6; i++)
            {
                nums.Add(i * 10);
            }
            nums[2] = 999; // replace 30 with 999
            nums.RemoveAt(0); // remove 10 -> [20, 999, 40, 50, 60]

            int sum = 0;
            for (int i = 0; i < nums.Count; i++)
            {
                sum = sum + nums[i];
            }
            bool has999 = nums.Contains(999);
            bool has10 = nums.Contains(10);
            Console.Write("nums=");
            Console.Write(nums.Count);
            Console.Write(",");
            Console.Write(sum);
            Console.Write(",");
            Console.Write(has999);
            Console.Write(",");
            Console.WriteLine(has10);

            // List<string> + List<Tag> under heavy GC stress!
            List<string> words = new List<string>();
            List<Tag> tags = new List<Tag>();
            for (int i = 0; i < 12; i++)
            {
                string label = "item-" + i.ToString();
                words.Add(label);
                tags.Add(new Tag(label, i * 3));
            }

            // Allocate heavy temporary garbage to trigger multiple mark-sweep GC cycles.
            for (int g = 0; g < 600; g++)
            {
                Tag temp = new Tag("garbage", g);
                if (temp.Id < 0)
                {
                    Console.WriteLine(temp.Label);
                }
            }

            bool hasItem7 = words.Contains("item-" + "7");
            bool hasMissing = words.Contains("nope");
            words.RemoveAt(0); // remove "item-0"
            words[0] = "updated-1";

            Console.Write("words=");
            Console.Write(words.Count);
            Console.Write(",");
            Console.Write(words[0]);
            Console.Write(",");
            Console.Write(words[words.Count - 1]);
            Console.Write(",");
            Console.Write(hasItem7);
            Console.Write(",");
            Console.WriteLine(hasMissing);

            int tagSum = 0;
            for (int i = 0; i < tags.Count; i++)
            {
                tagSum = tagSum + tags[i].Id;
            }
            Console.Write("tags=");
            Console.Write(tags.Count);
            Console.Write(",");
            Console.Write(tags[5].Label);
            Console.Write(",");
            Console.WriteLine(tagSum);

            int oobCount = 0;
            try
            {
                int bad = nums[99];
                Console.WriteLine(bad);
            }
            catch (ArgumentOutOfRangeException)
            {
                oobCount = oobCount + 1;
                Console.WriteLine("caught-list-get-oob");
            }

            try
            {
                nums[-1] = 5;
            }
            catch (ArgumentOutOfRangeException)
            {
                oobCount = oobCount + 1;
                Console.WriteLine("caught-list-set-oob");
            }

            nums.Clear();
            Console.Write("cleared=");
            Console.WriteLine(nums.Count);

            return (sum == 1169 && has999 && !has10 && hasItem7 && !hasMissing && tagSum == 198 && oobCount == 2 && nums.Count == 0)
                ? 0
                : 19;
        }
    }
}
"#;

const PHASE6A_MONITOR_AND_MATH_CS: &str = r#"using System;
using System.Threading;

namespace DiffMonitorAndMath
{
    public static class Program
    {
        public static int NestedLockWork(object gate, int depth)
        {
            lock (gate)
            {
                if (depth <= 1)
                {
                    return Monitor.IsEntered(gate) ? 1 : 0;
                }
                return 1 + NestedLockWork(gate, depth - 1);
            }
        }

        public static int Main()
        {
            object gate = new object();
            bool before = Monitor.IsEntered(gate);
            int depthSum = NestedLockWork(gate, 4);
            bool after = Monitor.IsEntered(gate);

            Console.Write("nested=");
            Console.Write(before);
            Console.Write(",");
            Console.Write(depthSum);
            Console.Write(",");
            Console.WriteLine(after);

            // Exception inside `lock` must release the monitor via `finally`!
            int caughtInside = 0;
            try
            {
                lock (gate)
                {
                    if (Monitor.IsEntered(gate))
                    {
                        throw new Exception("boom-inside-lock");
                    }
                }
            }
            catch (Exception ex)
            {
                caughtInside = 1;
                Console.WriteLine(ex.Message);
            }

            bool afterEx = Monitor.IsEntered(gate);
            int reacquired = 0;
            lock (gate)
            {
                if (Monitor.IsEntered(gate))
                {
                    reacquired = 1;
                }
            }

            // Calling Monitor.Exit without holding lock throws SynchronizationLockException.
            int syncFault = 0;
            try
            {
                Monitor.Exit(gate);
            }
            catch (SynchronizationLockException)
            {
                syncFault = 1;
                Console.WriteLine("caught-sync-lock");
            }

            // Calling Monitor.Enter(null) throws ArgumentNullException.
            int nullFault = 0;
            try
            {
                Monitor.Enter(null);
            }
            catch (ArgumentNullException)
            {
                nullFault = 1;
                Console.WriteLine("caught-monitor-null");
            }

            Console.Write("lockState=");
            Console.Write(afterEx);
            Console.Write(",");
            Console.Write(reacquired);
            Console.Write(",");
            Console.Write(syncFault);
            Console.Write(",");
            Console.WriteLine(nullFault);

            // System.Math intrinsics
            int a32 = Math.Abs(-42);
            long a64 = Math.Abs(-9000000000123L);
            int min32 = Math.Min(17, -9);
            long min64 = Math.Min(10000000000L, -5000000000L);
            int max32 = Math.Max(17, -9);
            long max64 = Math.Max(10000000000L, -5000000000L);
            int cl32a = Math.Clamp(-5, 0, 100);
            int cl32b = Math.Clamp(50, 0, 100);
            int cl32c = Math.Clamp(250, 0, 100);
            long cl64 = Math.Clamp(50000000000L, -10L, 9999999999L);

            Console.Write("math32=");
            Console.Write(a32);
            Console.Write(",");
            Console.Write(min32);
            Console.Write(",");
            Console.Write(max32);
            Console.Write(",");
            Console.Write(cl32a);
            Console.Write(",");
            Console.Write(cl32b);
            Console.Write(",");
            Console.WriteLine(cl32c);

            Console.Write("math64=");
            Console.Write(a64);
            Console.Write(",");
            Console.Write(min64);
            Console.Write(",");
            Console.Write(max64);
            Console.Write(",");
            Console.WriteLine(cl64);

            // Object.ReferenceEquals
            object other = new object();
            bool refSame = object.ReferenceEquals(gate, gate);
            bool refDiff = object.ReferenceEquals(gate, other);
            Console.Write("refEq=");
            Console.Write(refSame);
            Console.Write(",");
            Console.WriteLine(refDiff);

            return (!before
                && depthSum == 4
                && !after
                && caughtInside == 1
                && !afterEx
                && reacquired == 1
                && syncFault == 1
                && nullFault == 1
                && a32 == 42
                && a64 == 9000000000123L
                && cl32a == 0
                && cl32b == 50
                && cl32c == 100
                && cl64 == 9999999999L
                && refSame
                && !refDiff)
                ? 0
                : 20;
        }
    }
}
"#;

#[test]
fn diff_17_interfaces_dispatch_inheritance_and_casts_debug_and_release()
-> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("DiffInterfaces", PHASE6A_INTERFACES_CS, config)?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
    }
    Ok(())
}

#[test]
fn diff_18_string_and_stringbuilder_corelib_debug_and_release() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("DiffStringAndSb", PHASE6A_STRING_AND_SB_CS, config)?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
    }
    Ok(())
}

#[test]
fn diff_19_list_generic_operations_and_gc_survival_debug_and_release() -> Result<(), Box<dyn Error>>
{
    let gc_config = ExecutionConfig::new()
        .with_max_steps(2_000_000)
        .with_max_heap_objects(4_096)
        .with_gc_collection_threshold(Some(64));
    let runner = DifferentialRunner::new().with_config(gc_config);
    for config in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("DiffListAndGc", PHASE6A_LIST_AND_GC_CS, config)?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
    }
    Ok(())
}

#[test]
fn diff_20_monitor_lock_reentrancy_exception_release_and_math_debug_and_release()
-> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "DiffMonitorAndMath",
            PHASE6A_MONITOR_AND_MATH_CS,
            config,
        )?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
    }
    Ok(())
}

const PHASE6B_DICTIONARY_AND_GC_CS: &str = r#"using System;
using System.Collections.Generic;

namespace DiffDictionaryAndGc
{
    public class EntryNode
    {
        public string Label;
        public int Score;
        public EntryNode Peer;

        public EntryNode(string label, int score)
        {
            Label = label;
            Score = score;
        }
    }

    public static class Program
    {
        public static int Main()
        {
            Dictionary<string, int> scores = new Dictionary<string, int>(4);
            scores.Add("alpha", 10);
            scores.Add("beta", 20);
            scores["gamma"] = 30;
            scores["beta"] = 25;

            int dupCaught = 0;
            try
            {
                scores.Add("al" + "pha", 99);
            }
            catch (ArgumentException)
            {
                dupCaught = 1;
                Console.WriteLine("caught-dict-dup");
            }

            bool hasAlpha = scores.ContainsKey("al" + "pha");
            bool hasDelta = scores.ContainsKey("delta");

            int foundVal = -1;
            bool tryHit = scores.TryGetValue("be" + "ta", out foundVal);
            int missVal = 777;
            bool tryMiss = scores.TryGetValue("missing", out missVal);

            int knfCaught = 0;
            try
            {
                int bad = scores["nope"];
                Console.WriteLine(bad);
            }
            catch (KeyNotFoundException)
            {
                knfCaught = 1;
                Console.WriteLine("caught-dict-knf");
            }

            bool rem1 = scores.Remove("gamma");
            bool rem2 = scores.Remove("gamma");

            Console.Write("scores=");
            Console.Write(scores.Count);
            Console.Write(",");
            Console.Write(scores["alpha"]);
            Console.Write(",");
            Console.Write(foundVal);
            Console.Write(",");
            Console.Write(missVal);
            Console.Write(",");
            Console.Write(hasAlpha);
            Console.Write(",");
            Console.Write(hasDelta);
            Console.Write(",");
            Console.Write(tryHit);
            Console.Write(",");
            Console.Write(tryMiss);
            Console.Write(",");
            Console.Write(rem1);
            Console.Write(",");
            Console.WriteLine(rem2);

            // Dictionary<string, string> + Dictionary<string, EntryNode> under GC stress
            Dictionary<string, string> meta = new Dictionary<string, string>();
            Dictionary<string, EntryNode> nodes = new Dictionary<string, EntryNode>();
            for (int i = 0; i < 10; i++)
            {
                string k = "key-" + i.ToString();
                string v = "val-" + (i * 10).ToString();
                meta.Add(k, v);
                nodes.Add(k, new EntryNode("node-" + i.ToString(), i * 5));
            }

            // Allocate heavy cyclic garbage (A <-> B) to trigger multiple mark-sweep GC cycles.
            for (int g = 0; g < 600; g++)
            {
                EntryNode a = new EntryNode("garb-a", g);
                EntryNode b = new EntryNode("garb-b", -g);
                a.Peer = b;
                b.Peer = a;
                if (a.Score < 0)
                {
                    Console.WriteLine(a.Label);
                }
            }

            string meta7 = null;
            bool metaHit = meta.TryGetValue("key-" + "7", out meta7);
            int nodeScoreSum = 0;
            for (int i = 0; i < 10; i++)
            {
                EntryNode n = nodes["key-" + i.ToString()];
                nodeScoreSum = nodeScoreSum + n.Score;
            }
            string node4Label = nodes["key-4"].Label;

            Console.Write("gc=");
            Console.Write(meta.Count);
            Console.Write(",");
            Console.Write(metaHit);
            Console.Write(",");
            Console.Write(meta7);
            Console.Write(",");
            Console.Write(node4Label);
            Console.Write(",");
            Console.WriteLine(nodeScoreSum);

            scores.Clear();
            Console.Write("cleared=");
            Console.WriteLine(scores.Count);

            return (dupCaught == 1
                && knfCaught == 1
                && hasAlpha
                && !hasDelta
                && tryHit
                && !tryMiss
                && foundVal == 25
                && missVal == 0
                && rem1
                && !rem2
                && metaHit
                && meta7 == "val-70"
                && node4Label == "node-4"
                && nodeScoreSum == 225
                && scores.Count == 0)
                ? 0
                : 21;
        }
    }
}
"#;

const PHASE6B_SYSTEM_IO_CS: &str = r#"using System;
using System.IO;

namespace DiffSystemIo
{
    public static class Program
    {
        public static int Main()
        {
            // Pure System.IO.Path manipulations
            string p2 = Path.Combine("alpha", "beta");
            string p3 = Path.Combine("alpha", "beta", "archive.tar.gz");
            string sample = "C:\\work\\sub\\archive.tar.gz";
            string fn = Path.GetFileName(sample);
            string stem = Path.GetFileNameWithoutExtension(sample);
            string ext = Path.GetExtension(sample);
            string noExt = Path.GetExtension("C:\\work\\sub\\readme");
            string dirName = Path.GetDirectoryName(sample);
            string rootDir = Path.GetDirectoryName("C:\\root.txt");

            Console.WriteLine(p2);
            Console.WriteLine(p3);
            Console.Write("path=");
            Console.Write(fn);
            Console.Write("|");
            Console.Write(stem);
            Console.Write("|");
            Console.Write(ext);
            Console.Write("|");
            Console.Write(noExt.Length);
            Console.Write("|");
            Console.Write(dirName);
            Console.Write("|");
            Console.WriteLine(rootDir);

            // Unique OS temp directory lifecycle cleaned up strictly in `finally`
            string tempRoot = Path.GetTempPath();
            bool tempExists = Directory.Exists(tempRoot);
            string workDir = Path.Combine(tempRoot, "forge_phase6b_diff_io_test");
            string filePath = Path.Combine(workDir, "sample.txt");
            string missingPath = Path.Combine(workDir, "never_created.txt");

            bool existsBefore = false;
            bool existsAfterWrite = false;
            string readBack = "";
            bool existsAfterDelete = true;
            int fnfCaught = 0;
            int ioBaseCaught = 0;

            try
            {
                if (Directory.Exists(workDir))
                {
                    Directory.Delete(workDir, true);
                }
                Directory.CreateDirectory(workDir);
                existsBefore = File.Exists(filePath);
                File.WriteAllText(filePath, "FORGE-IO:");
                File.AppendAllText(filePath, "Phase6B-OK");
                existsAfterWrite = File.Exists(filePath);
                readBack = File.ReadAllText(filePath);
                File.Delete(filePath);
                existsAfterDelete = File.Exists(filePath);

                try
                {
                    string nope = File.ReadAllText(missingPath);
                    Console.WriteLine(nope);
                }
                catch (FileNotFoundException)
                {
                    fnfCaught = 1;
                    Console.WriteLine("caught-fnf");
                }

                try
                {
                    string nope2 = File.ReadAllText(missingPath);
                    Console.WriteLine(nope2);
                }
                catch (IOException)
                {
                    ioBaseCaught = 1;
                    Console.WriteLine("caught-io-base");
                }
            }
            finally
            {
                if (Directory.Exists(workDir))
                {
                    Directory.Delete(workDir, true);
                }
            }

            bool dirExistsAfterCleanup = Directory.Exists(workDir);
            Console.Write("io=");
            Console.Write(tempExists);
            Console.Write(",");
            Console.Write(existsBefore);
            Console.Write(",");
            Console.Write(existsAfterWrite);
            Console.Write(",");
            Console.Write(readBack);
            Console.Write(",");
            Console.Write(existsAfterDelete);
            Console.Write(",");
            Console.Write(dirExistsAfterCleanup);
            Console.Write(",");
            Console.Write(fnfCaught);
            Console.Write(",");
            Console.WriteLine(ioBaseCaught);

            return (tempExists
                && !existsBefore
                && existsAfterWrite
                && readBack == "FORGE-IO:Phase6B-OK"
                && !existsAfterDelete
                && !dirExistsAfterCleanup
                && fnfCaught == 1
                && ioBaseCaught == 1)
                ? 0
                : 22;
        }
    }
}
"#;

const PHASE6B_PINVOKE_KERNEL32_CS: &str = r#"using System;
using System.Runtime.InteropServices;

namespace DiffPInvokeKernel32
{
    public static class NativeMethods
    {
        [DllImport("kernel32.dll", ExactSpelling = true)]
        public static extern int MulDiv(int nNumber, int nNumerator, int nDenominator);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        public static extern int lstrlenW(string lpString);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "lstrlen")]
        public static extern int StrLenUnicodeAuto(string lpString);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true)]
        public static extern int lstrlenA(string lpString);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        public static extern uint GetCurrentProcessId();

        [DllImport("forge_missing_pinvoke_library_phase6b.dll", ExactSpelling = true)]
        public static extern int MissingDllCall();

        [DllImport("kernel32.dll", EntryPoint = "ForgeMissingKernel32Symbol_Phase6B", ExactSpelling = true)]
        public static extern int MissingEntryPointCall();
    }

    public static class Program
    {
        public static int Main()
        {
            int mul1 = NativeMethods.MulDiv(10, 20, 4);
            int mul2 = NativeMethods.MulDiv(-7, 6, 2);
            int wlen = NativeMethods.lstrlenW("FORGE P/Invoke 2026");
            int wlenAuto = NativeMethods.StrLenUnicodeAuto("Unicode-Probe");
            int alen = NativeMethods.lstrlenA("FORGE");
            uint pid = NativeMethods.GetCurrentProcessId();
            bool pidPositive = pid > 0u;

            Console.Write("pinvoke=");
            Console.Write(mul1);
            Console.Write(",");
            Console.Write(mul2);
            Console.Write(",");
            Console.Write(wlen);
            Console.Write(",");
            Console.Write(wlenAuto);
            Console.Write(",");
            Console.Write(alen);
            Console.Write(",");
            Console.WriteLine(pidPositive);

            int dllNotFound = 0;
            try
            {
                int r = NativeMethods.MissingDllCall();
                Console.WriteLine(r);
            }
            catch (DllNotFoundException)
            {
                dllNotFound = 1;
                Console.WriteLine("caught-dll-not-found");
            }

            int entryNotFound = 0;
            try
            {
                int r = NativeMethods.MissingEntryPointCall();
                Console.WriteLine(r);
            }
            catch (EntryPointNotFoundException)
            {
                entryNotFound = 1;
                Console.WriteLine("caught-entry-point-not-found");
            }

            return (mul1 == 50
                && mul2 == -21
                && wlen == 19
                && wlenAuto == 13
                && alen == 5
                && pidPositive
                && dllNotFound == 1
                && entryNotFound == 1)
                ? 0
                : 23;
        }
    }
}
"#;

#[test]
fn diff_21_dictionary_generic_operations_and_gc_survival_debug_and_release()
-> Result<(), Box<dyn Error>> {
    let gc_config = ExecutionConfig::new()
        .with_max_steps(2_000_000)
        .with_max_heap_objects(4_096)
        .with_gc_collection_threshold(Some(64));
    let runner = DifferentialRunner::new().with_config(gc_config);
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "DiffDictionaryAndGc",
            PHASE6B_DICTIONARY_AND_GC_CS,
            config,
        )?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
    }
    Ok(())
}

#[test]
fn diff_22_system_io_path_file_and_directory_debug_and_release() -> Result<(), Box<dyn Error>> {
    struct TempDirCleanup(std::path::PathBuf);
    impl Drop for TempDirCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let work_dir = std::env::temp_dir().join("forge_phase6b_diff_io_test");
    let _guard = TempDirCleanup(work_dir.clone());

    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("DiffSystemIo", PHASE6B_SYSTEM_IO_CS, config)?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert!(
            !work_dir.exists(),
            "C# finally block should have removed temp directory {}",
            work_dir.display()
        );
    }
    Ok(())
}

#[test]
fn diff_23_real_windows_kernel32_pinvoke_debug_and_release() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "DiffPInvokeKernel32",
            PHASE6B_PINVOKE_KERNEL32_CS,
            config,
        )?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert!(outcome.forge_stdout.contains("pinvoke=50,-21,19,13,5,True"));
        assert!(outcome.forge_stdout.contains("caught-dll-not-found"));
        assert!(
            outcome
                .forge_stdout
                .contains("caught-entry-point-not-found")
        );
    }
    Ok(())
}

const PHASE11A_ASYNC_CHAINED_TASK_T_CS: &str = r#"using System;
using System.Threading.Tasks;

namespace DiffAsyncTaskT
{
    public static class Program
    {
        public static async Task<int> LeafDoubleAsync(int x)
        {
            int v = await Task.FromResult(x);
            return v * 2;
        }

        public static async Task<int> SumLoopAsync(int n)
        {
            int acc = await Task.FromResult(1);
            for (int i = 1; i <= n; i++)
            {
                if ((i % 2) == 0)
                {
                    acc = acc + await LeafDoubleAsync(i);
                }
                else
                {
                    acc = acc + await Task.FromResult(i + 3);
                }
            }
            int bonus = await LeafDoubleAsync(acc);
            return acc + bonus;
        }

        public static async Task<string> BuildPipelineAsync(int count)
        {
            string head = await Task.FromResult("HEAD");
            string acc = head;
            for (int i = 0; i < count; i++)
            {
                string step = await Task.FromResult("-" + i.ToString());
                acc = acc + step;
            }
            int score = await SumLoopAsync(count + 2);
            string tail = await Task.FromResult(":SCORE=" + score.ToString());
            return acc + tail;
        }

        public static int Main()
        {
            Task<int> numTask = SumLoopAsync(6);
            Console.Write("numCompleted=");
            Console.WriteLine(numTask.IsCompleted);
            Console.Write("numOk=");
            Console.WriteLine(numTask.IsCompletedSuccessfully);
            Console.Write("numFaulted=");
            Console.WriteLine(numTask.IsFaulted);
            int num = numTask.Result;
            Console.Write("num=");
            Console.WriteLine(num);

            Task<string> strTask = BuildPipelineAsync(4);
            string summary = strTask.GetAwaiter().GetResult();
            Console.WriteLine(summary);

            return (num == 129 && summary == "HEAD-0-1-2-3:SCORE=129") ? 0 : 11;
        }
    }
}
"#;

const PHASE11A_ASYNC_VOID_TASK_CS: &str = r#"using System;
using System.Threading.Tasks;

namespace DiffAsyncVoidTask
{
    public class Ledger
    {
        public int Steps;
        public int Balance;
        public string Trace;

        public Ledger()
        {
            Steps = 0;
            Balance = 10;
            Trace = "INIT";
        }
    }

    public static class Program
    {
        public static async Task DepositAsync(Ledger ledger, int amount, string tag)
        {
            await Task.CompletedTask;
            int delta = await Task.FromResult(amount);
            ledger.Balance = ledger.Balance + delta;
            ledger.Steps = ledger.Steps + 1;
            ledger.Trace = ledger.Trace + ">" + tag;
        }

        public static async Task RunWorkflowAsync(Ledger ledger)
        {
            await Task.CompletedTask;
            await DepositAsync(ledger, 25, "A");
            await Task.CompletedTask;
            await DepositAsync(ledger, 15, "B");
            await DepositAsync(ledger, -5, "C");
            await Task.CompletedTask;
        }

        public static int Main()
        {
            Ledger ledger = new Ledger();
            Task workflow = RunWorkflowAsync(ledger);
            workflow.Wait();

            Console.Write("completed=");
            Console.WriteLine(workflow.IsCompleted);
            Console.Write("ok=");
            Console.WriteLine(workflow.IsCompletedSuccessfully);
            Console.Write("faulted=");
            Console.WriteLine(workflow.IsFaulted);
            Console.Write("steps=");
            Console.WriteLine(ledger.Steps);
            Console.Write("balance=");
            Console.WriteLine(ledger.Balance);
            Console.Write("trace=");
            Console.WriteLine(ledger.Trace);

            Task completed = Task.CompletedTask;
            completed.GetAwaiter().GetResult();
            Console.Write("completedTask=");
            Console.WriteLine(completed.IsCompletedSuccessfully);

            return (ledger.Steps == 3 && ledger.Balance == 45) ? 0 : 12;
        }
    }
}
"#;

const PHASE11A_ASYNC_EXCEPTIONS_CS: &str = r#"using System;
using System.Threading.Tasks;

namespace DiffAsyncExceptions
{
    public class AsyncPipelineException : InvalidOperationException
    {
        public int Stage;

        public AsyncPipelineException(string message, int stage) : base(message)
        {
            Stage = stage;
        }
    }

    public static class Program
    {
        public static async Task<int> FailingIntAsync(int stage)
        {
            await Task.CompletedTask;
            int computed = await Task.FromResult(stage * 10);
            if (computed > 0)
            {
                throw new AsyncPipelineException("stage-failed-" + stage.ToString(), stage);
            }
            return computed;
        }

        public static async Task FailingVoidAsync()
        {
            await Task.CompletedTask;
            await Task.FromException(new InvalidOperationException("void-fault"));
        }

        public static async Task<int> CatchingWrapperAsync()
        {
            int outcome = 0;
            try
            {
                outcome = await FailingIntAsync(4);
            }
            catch (AsyncPipelineException ex)
            {
                Console.Write("caught-sub=");
                Console.Write(ex.Message);
                Console.Write(",stage=");
                Console.WriteLine(ex.Stage);
                outcome = ex.Stage * 100;
            }
            finally
            {
                Console.WriteLine("finally-wrapper");
            }

            try
            {
                await FailingVoidAsync();
            }
            catch (InvalidOperationException ex)
            {
                Console.Write("caught-void=");
                Console.WriteLine(ex.Message);
                outcome = outcome + 7;
            }
            finally
            {
                Console.WriteLine("finally-void");
            }

            try
            {
                int x = await Task.FromException<int>(new InvalidOperationException("from-ex-t"));
                outcome = outcome + x;
            }
            catch (InvalidOperationException ex)
            {
                Console.Write("caught-from-ex=");
                Console.WriteLine(ex.Message);
                outcome = outcome + 2;
            }

            return outcome;
        }

        public static int Main()
        {
            int result = CatchingWrapperAsync().GetAwaiter().GetResult();
            Console.Write("result=");
            Console.WriteLine(result);

            Task<int> rawFaulted = FailingIntAsync(2);
            Console.Write("rawFaulted=");
            Console.WriteLine(rawFaulted.IsFaulted);
            Console.Write("rawCompleted=");
            Console.WriteLine(rawFaulted.IsCompleted);
            Console.Write("rawSuccess=");
            Console.WriteLine(rawFaulted.IsCompletedSuccessfully);

            int aggCaught = 0;
            try
            {
                rawFaulted.Wait();
            }
            catch (AggregateException)
            {
                aggCaught = 1;
                Console.WriteLine("caught-aggregate");
            }

            return (result == 409 && aggCaught == 1) ? 0 : 13;
        }
    }
}
"#;

#[test]
fn diff_24_async_task_int_and_string_chained_state_machines_debug_and_release()
-> Result<(), Box<dyn Error>> {
    // Low GC threshold proves HeapObject::Task result tracing survives real GC cycles
    // during both Debug (class) and Release (struct) async state-machine execution.
    let gc_config = ExecutionConfig::new()
        .with_max_steps(2_000_000)
        .with_max_heap_objects(4_096)
        .with_gc_collection_threshold(Some(32));
    let runner = DifferentialRunner::new().with_config(gc_config);
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "DiffAsyncTaskT",
            PHASE11A_ASYNC_CHAINED_TASK_T_CS,
            config,
        )?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert!(outcome.forge_stdout.contains("HEAD-0-1-2-3:SCORE=129"));
    }
    Ok(())
}

#[test]
fn diff_25_async_void_like_task_and_completed_task_debug_and_release() -> Result<(), Box<dyn Error>>
{
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "DiffAsyncVoidTask",
            PHASE11A_ASYNC_VOID_TASK_CS,
            config,
        )?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert!(outcome.forge_stdout.contains("trace=INIT>A>B>C"));
        assert!(outcome.forge_stdout.contains("balance=45"));
    }
    Ok(())
}

#[test]
fn diff_26_async_await_exception_propagation_and_finally_debug_and_release()
-> Result<(), Box<dyn Error>> {
    let gc_config = ExecutionConfig::new()
        .with_max_steps(2_000_000)
        .with_max_heap_objects(4_096)
        .with_gc_collection_threshold(Some(32));
    let runner = DifferentialRunner::new().with_config(gc_config);
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "DiffAsyncExceptions",
            PHASE11A_ASYNC_EXCEPTIONS_CS,
            config,
        )?;
        assert_differential_parity(&outcome)?;
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert!(
            outcome
                .forge_stdout
                .contains("caught-sub=stage-failed-4,stage=4")
        );
        assert!(outcome.forge_stdout.contains("finally-wrapper"));
        assert!(outcome.forge_stdout.contains("caught-void=void-fault"));
        assert!(outcome.forge_stdout.contains("finally-void"));
        assert!(outcome.forge_stdout.contains("caught-from-ex=from-ex-t"));
        assert!(outcome.forge_stdout.contains("caught-aggregate"));
        assert!(outcome.forge_stdout.contains("result=409"));
    }
    Ok(())
}
