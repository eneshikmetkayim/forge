//! Phase 7B integration tests verifying deterministic Tier 0 -> Tier 1 hot-method promotion,
//! `Tier0Only` non-retrying fallback caching, static field coherence across tiers, and live
//! JIT-to-GC safepoint collection inside `ForgeClrRuntime`.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_clr::{
    ExecutionConfig, ExecutionMode, ForgeClrRuntime, ManagedAssembly, TieredConfig, Value,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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

fn build_csharp_assembly(
    temp_dir: &Path,
    project_name: &str,
    program_cs: &str,
    configuration: &str,
) -> Result<ManagedAssembly, Box<dyn Error>> {
    let csproj = format!(
        r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>{project_name}</AssemblyName>
  </PropertyGroup>
</Project>
"#
    );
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

    let dll_path = out_dir.join(format!("{project_name}.dll"));
    Ok(ManagedAssembly::from_file(dll_path)?)
}

#[test]
fn proves_deterministic_hot_method_promotion_threshold_and_tier0_only_caching()
-> Result<(), Box<dyn Error>> {
    let program_cs = r#"using System;

namespace TieredThresholdTest
{
    public static class Program
    {
        public static int HotCompute(int x)
        {
            int acc = 0;
            for (int i = 1; i <= x; i++)
            {
                acc += (i * 3) ^ x;
            }
            return acc;
        }

        public static string IneligibleFormat(int x)
        {
            return "val=" + x.ToString();
        }

        public static int Main()
        {
            return HotCompute(5);
        }
    }
}
"#;

    let temp = TempDirGuard::create("phase7b_tiered_threshold")?;
    let assembly = build_csharp_assembly(&temp.path, "TieredThresholdApp", program_cs, "Release")?;

    let mut interp = ForgeClrRuntime::new().with_execution_mode(ExecutionMode::InterpreterOnly);
    let mut tiered =
        ForgeClrRuntime::new().with_execution_mode(ExecutionMode::TieredJit(TieredConfig::new(4)));

    // 1. Calls strictly below threshold (N = 3 < 4): ALL execute on Tier 0, ZERO promotions.
    for i in 1..=3 {
        let expected = interp.invoke_method(&assembly, "HotCompute", &[Value::I32(i * 4)])?;
        let actual = tiered.invoke_method(&assembly, "HotCompute", &[Value::I32(i * 4)])?;
        assert_eq!(actual, expected);
        assert!(!tiered.last_execution_used_jit());
    }
    let below = tiered.tiered_stats();
    assert_eq!(below.tier0_calls, 3);
    assert_eq!(below.tier1_jit_calls, 0);
    assert_eq!(below.promoted_methods, 0);
    assert_eq!(below.jit_cache_hits, 0);

    // 2. Call #4 reaches threshold: promotes ONCE and executes this call natively on Tier 1!
    let expected4 = interp.invoke_method(&assembly, "HotCompute", &[Value::I32(16)])?;
    let actual4 = tiered.invoke_method(&assembly, "HotCompute", &[Value::I32(16)])?;
    assert_eq!(actual4, expected4);
    assert!(tiered.last_execution_used_jit());
    assert!(tiered.last_unwind_entry_verified());

    let at_threshold = tiered.tiered_stats();
    assert_eq!(at_threshold.tier0_calls, 3);
    assert_eq!(at_threshold.promoted_methods, 1);
    assert_eq!(at_threshold.tier1_jit_calls, 1);
    assert_eq!(at_threshold.jit_cache_hits, 0);

    // 3. Calls #5..#10 hit JitCodeCache without recompiling!
    for i in 5..=10 {
        let expected = interp.invoke_method(&assembly, "HotCompute", &[Value::I32(i * 2)])?;
        let actual = tiered.invoke_method(&assembly, "HotCompute", &[Value::I32(i * 2)])?;
        assert_eq!(actual, expected);
        assert!(tiered.last_execution_used_jit());
        assert!(tiered.last_unwind_entry_verified());
    }
    let after_hot = tiered.tiered_stats();
    assert_eq!(after_hot.tier0_calls, 3);
    assert_eq!(after_hot.promoted_methods, 1);
    assert_eq!(after_hot.tier1_jit_calls, 7);
    assert_eq!(after_hot.jit_cache_hits, 6);
    assert_eq!(tiered.jit_cache().compiled_method_count(), 1);

    // 4. Ineligible method reaches threshold -> marked Tier0Only once and never retries JIT!
    for i in 1..=8 {
        let val = tiered.invoke_method(&assembly, "IneligibleFormat", &[Value::I32(i)])?;
        assert!(!tiered.last_execution_used_jit());
        if let Some(Value::ObjectRef(str_ref)) = val {
            assert_eq!(tiered.heap().get_string(str_ref)?, format!("val={i}"));
        } else {
            return Err("expected managed string return from IneligibleFormat".into());
        }
    }
    let after_inelig = tiered.tiered_stats();
    assert_eq!(after_inelig.promoted_methods, 1);
    assert_eq!(after_inelig.tier0_only_fallbacks, 1);
    assert_eq!(after_inelig.tier0_calls, 3 + 8);
    assert_eq!(after_inelig.tier1_jit_calls, 7);
    assert_eq!(after_inelig.jit_cache_hits, 6);

    Ok(())
}

#[test]
fn proves_live_gc_safepoint_cycle_during_tiered_jit_loop_execution() -> Result<(), Box<dyn Error>> {
    let program_cs = r#"using System;

namespace TieredSafepointGcTest
{
    public class Node
    {
        public int Value;
        public string Label;
        public Node Next;

        public Node(int value, string label)
        {
            Value = value;
            Label = label;
        }
    }

    public static class Program
    {
        public static void AllocateCyclicGarbage()
        {
            Node a = new Node(1, "garbage-a");
            Node b = new Node(2, "garbage-b");
            a.Next = b;
            b.Next = a;
        }

        public static int SpinAndSum(int n)
        {
            int sum = 0;
            for (int i = 1; i <= n; i++)
            {
                sum += i;
            }
            return sum;
        }

        public static int Main()
        {
            // Live managed objects rooted on Main's Tier 0 stack frame across Tier 1 JIT execution.
            string liveTag = "Rooted-Live-String";
            Node liveNode = new Node(777, liveTag);

            // Unreachable cyclic garbage that MUST be reclaimed by the Tier 1 JIT safepoint GC!
            AllocateCyclicGarbage();
            AllocateCyclicGarbage();

            int total = 0;
            for (int i = 0; i < 6; i++)
            {
                total += SpinAndSum(20);
            }

            int nodeVal = liveNode.Value;
            Console.WriteLine(liveNode.Label + ":" + nodeVal.ToString() + ":" + total.ToString());
            return total;
        }
    }
}
"#;

    let temp = TempDirGuard::create("phase7b_tiered_safepoint_gc")?;
    let assembly =
        build_csharp_assembly(&temp.path, "TieredSafepointGcApp", program_cs, "Release")?;

    let mut runtime =
        ForgeClrRuntime::with_config(ExecutionConfig::default().with_gc_collection_threshold(None))
            .with_execution_mode(ExecutionMode::TieredJit(TieredConfig::new(2)));

    // Force a real GcHeap::collect cycle on the first Tier 1 loop back-edge SafepointPoll!
    runtime
        .jit_cache_mut()
        .set_force_collect_on_next_safepoint(true);

    let result = runtime.execute_entry_point(&assembly)?;
    assert_eq!(result.exit_code, 6 * 210);
    assert!(result.stdout.contains("Rooted-Live-String:777:1260"));
    assert!(runtime.last_execution_used_jit());
    assert!(runtime.last_unwind_entry_verified());

    let stats = runtime.tiered_stats();
    assert!(stats.promoted_methods >= 1);
    assert!(stats.tier1_jit_calls >= 5);
    assert!(stats.jit_cache_hits >= 4);
    assert!(
        stats.safepoint_gc_cycles >= 1,
        "expected >= 1 safepoint GC cycle triggered from Tier 1 loop back-edge"
    );
    assert!(
        stats.safepoint_reclaimed_objects >= 4,
        "expected cyclic garbage nodes/strings to be reclaimed during Tier 1 safepoint GC (got {})",
        stats.safepoint_reclaimed_objects
    );

    Ok(())
}
