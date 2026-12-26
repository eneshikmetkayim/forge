//! End-to-end `VS-004` and `VS-005` integration tests compiling real `.NET 10 LTS`
//! (`net10.0`) C# console applications using the locally installed `dotnet` SDK and
//! executing the resulting `.dll` assemblies independently inside `ForgeClrRuntime`
//! without Microsoft's `CoreCLR`.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_clr::{
    ExecutionConfig, ForgeClrRuntime, HostIo, ManagedAssembly, PLATFORM_NEWLINE, Value,
};
use forge_foundation::{ErrorDomain, Result as ForgeResult};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII temporary build directory guard preventing `bin/`/`obj/` pollution and test races.
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "forge_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn build_csharp_project(
    temp_dir: &Path,
    project_name: &str,
    csproj: &str,
    program_cs: &str,
    configuration: &str,
) -> Result<PathBuf, Box<dyn Error>> {
    let csproj_path = temp_dir.join(format!("{project_name}.csproj"));
    let program_path = temp_dir.join("Program.cs");
    fs::write(&csproj_path, csproj)?;
    fs::write(&program_path, program_cs)?;

    let out_dir = temp_dir.join("out");
    let output = Command::new("dotnet")
        .args(["build", "--configuration", configuration, "--output"])
        .arg(&out_dir)
        .arg(&csproj_path)
        .output()?;

    assert!(
        output.status.success(),
        "dotnet build ({configuration}) failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    Ok(out_dir.join(format!("{project_name}.dll")))
}

fn build_managed_hello_fixture(
    temp_dir: &Path,
    configuration: &str,
) -> Result<PathBuf, Box<dyn Error>> {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to locate workspace root")?;
    let fixture_dir = workspace_root.join("examples").join("managed-hello");
    let csproj = fs::read_to_string(fixture_dir.join("ManagedHello.csproj"))?;
    let program_cs = fs::read_to_string(fixture_dir.join("Program.cs"))?;
    build_csharp_project(
        temp_dir,
        "ManagedHello",
        &csproj,
        &program_cs,
        configuration,
    )
}

#[test]
fn executes_managed_hello_example_in_release_and_debug_without_coreclr()
-> Result<(), Box<dyn Error>> {
    let nl = PLATFORM_NEWLINE;
    let expected_stdout =
        format!("Hello from ForgeCLR!{nl}Sum(1..10) = 55{nl}Factorial(5) = 120{nl}Status: OK{nl}");

    for config in ["Release", "Debug"] {
        let temp = TempDirGuard::create(&format!("vs005_managed_hello_{config}"))?;
        let dll_path = build_managed_hello_fixture(&temp.path, config)?;
        let bytes = fs::read(&dll_path)?;

        let assembly = ManagedAssembly::from_bytes(&bytes)?;
        assert_eq!(assembly.assembly_name(), Some("ManagedHello"));

        // VS-005: execute entry point purely in Rust via ForgeCLR.
        let mut runtime = ForgeClrRuntime::new();
        let result = runtime.execute_entry_point(&assembly)?;
        assert_eq!(result.exit_code, 0, "config={config}");
        assert_eq!(result.stdout, expected_stdout, "config={config}");
        assert!(
            result.instructions_executed > 50,
            "expected substantial CIL execution in {config}, got {}",
            result.instructions_executed
        );

        // VS-004: invoke individual static methods directly.
        assert_eq!(
            runtime.invoke_method(&assembly, "Add", &[Value::I32(19), Value::I32(23)])?,
            Some(Value::I32(42))
        );
        assert_eq!(
            runtime.invoke_method(
                &assembly,
                "ManagedHello.Program::SumUpTo",
                &[Value::I32(10)]
            )?,
            Some(Value::I32(55))
        );
        assert_eq!(
            runtime.invoke_method(&assembly, "Factorial", &[Value::I32(6)])?,
            Some(Value::I32(720))
        );
        let greeting_val = runtime.invoke_method(&assembly, "BuildGreeting", &[Value::Null])?;
        assert!(matches!(greeting_val, Some(Value::ObjectRef(_))));
        if let Some(Value::ObjectRef(id)) = greeting_val {
            assert_eq!(runtime.heap().get_string(id)?, "Hello from ");
        }
    }

    Ok(())
}

#[test]
fn executes_void_main_nonzero_exit_and_64bit_operations() -> Result<(), Box<dyn Error>> {
    let csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>ExitAndMathApp</AssemblyName>
  </PropertyGroup>
</Project>
"#;

    let program_cs = r#"using System;

namespace ExitAndMath
{
    public static class Program
    {
        public static long MultiplyBig(long a, long b)
        {
            return (a * b) + 7L;
        }

        public static int BitOps(int x)
        {
            return ((x << 2) ^ 0xFF) & 0x3FF;
        }

        public static int Main()
        {
            long big = MultiplyBig(100000L, 50000L);
            Console.Write("Big=");
            Console.WriteLine(big);
            Console.Write("Bits=");
            Console.Write(BitOps(21));
            Console.WriteLine();
            Console.WriteLine(big > 0L);
            return 42;
        }
    }
}
"#;

    let temp = TempDirGuard::create("vs005_exit_math")?;
    let dll_path =
        build_csharp_project(&temp.path, "ExitAndMathApp", csproj, program_cs, "Release")?;
    let assembly = ManagedAssembly::from_file(&dll_path)?;

    let mut runtime = ForgeClrRuntime::new();
    let result = runtime.execute_entry_point(&assembly)?;
    assert_eq!(result.exit_code, 42);
    let nl = PLATFORM_NEWLINE;
    assert_eq!(
        result.stdout,
        format!("Big=5000000007{nl}Bits=171{nl}True{nl}")
    );
    assert!(result.instructions_executed > 0);
    Ok(())
}

#[test]
fn executes_void_main_returning_zero_and_forwards_to_custom_host_io() -> Result<(), Box<dyn Error>>
{
    struct RecordingSink {
        chunks: Arc<Mutex<Vec<String>>>,
    }

    impl HostIo for RecordingSink {
        fn write_stdout(&mut self, text: &str) -> ForgeResult<()> {
            if let Ok(mut guard) = self.chunks.lock() {
                guard.push(text.to_owned());
            }
            Ok(())
        }
    }

    let csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>VoidMainApp</AssemblyName>
  </PropertyGroup>
</Project>
"#;

    let program_cs = r#"using System;

public static class Program
{
    public static void Main()
    {
        Console.WriteLine("Line 1");
        Console.WriteLine();
        Console.WriteLine("Line 3");
    }
}
"#;

    let temp = TempDirGuard::create("vs005_void_main")?;
    let dll_path = build_csharp_project(&temp.path, "VoidMainApp", csproj, program_cs, "Release")?;
    let assembly = ManagedAssembly::from_file(&dll_path)?;

    let recorded = Arc::new(Mutex::new(Vec::new()));
    let sink = RecordingSink {
        chunks: Arc::clone(&recorded),
    };
    let mut runtime = ForgeClrRuntime::with_host_io(ExecutionConfig::default(), sink);
    let result = runtime.execute_entry_point(&assembly)?;
    assert_eq!(result.exit_code, 0);
    let nl = PLATFORM_NEWLINE;
    let expected = format!("Line 1{nl}{nl}Line 3{nl}");
    assert_eq!(result.stdout, expected);
    assert!(result.instructions_executed > 0);
    if let Ok(guard) = recorded.lock() {
        assert_eq!(guard.concat(), expected);
    }
    Ok(())
}

#[test]
fn traps_runtime_faults_and_unsupported_bcl_calls_in_real_dotnet10_assemblies()
-> Result<(), Box<dyn Error>> {
    let csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>FaultApp</AssemblyName>
  </PropertyGroup>
</Project>
"#;

    let program_cs = "using System;

public static class Program
{
    public static int Divide(int a, int b)
    {
        return a / b;
    }

    public static int Spin(int n)
    {
        int i = 0;
        while (i < n)
        {
            i = i + 1;
        }
        return i;
    }

    public static int UnsupportedApi()
    {
        return Environment.ProcessId;
    }

    public static int Main()
    {
        return Divide(10, 0);
    }
}
";

    let temp = TempDirGuard::create("vs004_faults")?;
    let dll_path = build_csharp_project(&temp.path, "FaultApp", csproj, program_cs, "Release")?;
    let assembly = ManagedAssembly::from_file(&dll_path)?;

    let mut runtime = ForgeClrRuntime::with_config(ExecutionConfig::new().with_max_steps(200));

    // Division by zero via entry point returns structured Runtime error, never panics.
    let div_err = runtime.execute_entry_point(&assembly).err();
    assert!(div_err.is_some());
    if let Some(err) = div_err {
        assert_eq!(err.domain(), ErrorDomain::Runtime);
        assert!(err.message().contains("DivideByZeroException"));
    }

    // Step limit exceeded on loop.
    let step_err = runtime
        .invoke_method(&assembly, "Spin", &[Value::I32(1000)])
        .err();
    assert!(step_err.is_some());
    if let Some(err) = step_err {
        assert_eq!(err.domain(), ErrorDomain::Runtime);
        assert!(err.message().contains("maximum instruction step limit"));
    }

    // Unsupported BCL API fails deterministically naming the symbol.
    let api_err = runtime
        .invoke_method(&assembly, "UnsupportedApi", &[])
        .err();
    assert!(api_err.is_some());
    if let Some(err) = api_err {
        assert_eq!(err.domain(), ErrorDomain::Runtime);
        assert!(
            err.message().contains("System.Environment::get_ProcessId"),
            "unexpected error message: {}",
            err.message()
        );
    }

    Ok(())
}
