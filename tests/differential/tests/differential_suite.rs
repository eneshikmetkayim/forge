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
fn diff_06b_negative_unsupported_bcl_and_heap_allocation_honest_failure()
-> Result<(), Box<dyn Error>> {
    let unsupported_bcl_cs = r"using System;

namespace DiffUnsupportedBcl
{
    public static class Program
    {
        public static int Main()
        {
            long ticks = DateTime.UtcNow.Ticks;
            Console.WriteLine(ticks > 0L);
            return 0;
        }
    }
}
";

    let unsupported_newobj_cs = r"using System;

namespace DiffUnsupportedNewObj
{
    public static class Program
    {
        public static int Main()
        {
            object obj = new object();
            Console.WriteLine(obj != null);
            return 0;
        }
    }
}
";

    let runner = DifferentialRunner::new();

    for config in BuildConfiguration::all() {
        // Case 1: System.DateTime.UtcNow — succeeds on .NET 10, explicitly rejected by ForgeCLR.
        let bcl_compiled =
            runner.compile_csharp_source("DiffUnsupportedBcl", unsupported_bcl_cs, config)?;
        let dotnet_bcl = runner.run_dotnet(bcl_compiled.dll_path())?;
        assert_eq!(
            dotnet_bcl.exit_code, 0,
            ".NET 10 should execute DateTime.UtcNow cleanly ({config})"
        );

        let forge_bcl_err = runner.run_forge_in_process(bcl_compiled.dll_path()).err();
        assert!(
            forge_bcl_err.is_some(),
            "ForgeCLR must explicitly reject DateTime.UtcNow ({config})"
        );
        if let Some(err) = forge_bcl_err {
            assert!(
                matches!(err.domain(), ErrorDomain::Runtime | ErrorDomain::Cil),
                "expected Runtime or Cil error domain, got {:?} ({})",
                err.domain(),
                err
            );
            assert!(
                !err.message().is_empty(),
                "error message must name unsupported construct"
            );
        }

        // Case 2: Heap allocation with `new object()` (`newobj`) — succeeds on .NET 10,
        // explicitly rejected by ForgeCLR naming `newobj`.
        let newobj_compiled =
            runner.compile_csharp_source("DiffUnsupportedNewObj", unsupported_newobj_cs, config)?;
        let dotnet_newobj = runner.run_dotnet(newobj_compiled.dll_path())?;
        assert_eq!(
            dotnet_newobj.exit_code, 0,
            ".NET 10 should execute `new object()` cleanly ({config})"
        );

        let forge_newobj_err = runner
            .run_forge_in_process(newobj_compiled.dll_path())
            .err();
        assert!(
            forge_newobj_err.is_some(),
            "ForgeCLR must explicitly reject `new object()` ({config})"
        );
        if let Some(err) = forge_newobj_err {
            assert_eq!(err.domain(), ErrorDomain::Runtime);
            assert!(
                err.message().contains("newobj"),
                "expected error naming `newobj`, got: {}",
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
