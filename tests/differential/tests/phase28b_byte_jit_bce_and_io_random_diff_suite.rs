//! Automated `.NET 10 LTS` vs `ForgeCLR` Debug + Release differential test suite for
//! Phase 28B:
//!
//! 1. `jit28b_01_u8_byte_array_fast_path_and_bce_4way`: 4-way (`.NET 10 == T0 == T1 == T2`,
//!    Debug + Release) `byte[]` hot FNV-1a checksum & in-place transform loop covering high
//!    bytes (`0x80..=0xFF`, proving unsigned `movzx` zero-extension and REX byte-register
//!    store encoding), `bounds_checks_eliminated > 0`, exact parity, W^X `PAGE_EXECUTE_READ`,
//!    PE32+ SEH, and `NullReferenceException`/`IndexOutOfRangeException` traps on unproven
//!    accesses.
//! 2. `diff_28b_02_file_directory_path_random_hex_composite`: real `.NET 10` C# program
//!    (using an RAII-cleaned temp directory) verifying `Directory`/`File`/`Path` operations,
//!    deterministic `new Random(42)` `Shuffle`/`GetItems` + `Random.Shared`,
//!    `Convert.ToHexStringLower`/`FromHexString`, and `CompositeFormat.Parse` +
//!    `string.Format` in both `Debug` and `Release`.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_clr::{
    ExecutionConfig, ExecutionMode, ForgeClrRuntime, GcHeap, GcPolicy, ManagedAssembly,
    StaticStorage, TieredConfig, TypeTable, Value,
};
use forge_differential::{BuildConfiguration, DifferentialRunner};
use forge_jit::{CompileReport, JitEngine, JitFaultKind, JitRuntimeContext, JitValue, OptLevel};
use forge_metadata::Metadata;
use forge_pe::PeImage;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("{prefix}_{}_{nanos}_{seq}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const JIT28B_01_U8_ARRAY_BCE_CS: &str = r"using System;

namespace Phase28BJitU8Arrays
{
    public static class Program
    {
        public static long HotFnv1aAndTransformU8(int n, int seed)
        {
            byte[] buf = new byte[n];
            byte[] mask = new byte[n];
            for (int i = 0; i < buf.Length; i++)
            {
                // Populate full 0x00..=0xFF range, heavily exercising 0x80..=0xFF high bytes.
                buf[i] = (byte)((i * 37 + seed + 0x80) & 0xFF);
                mask[i] = (byte)(((i * 13) ^ 0xA5) & 0xFF);
            }

            for (int i = 0; i < buf.Length; i++)
            {
                int b = buf[i];
                int m = mask[i];
                // Deliberately produce values > 0xFF before byte cast to verify low-8-bit store.
                buf[i] = (byte)(((b ^ m) + i * 7 + 0x300) & 0xFF);
            }

            // FNV-1a 64-bit hash + unsigned byte sum: any signed movsx on 0x80..=0xFF diverges!
            ulong hash = 14695981039346656037UL;
            int unsignedSum = 0;
            for (int i = 0; i < buf.Length; i++)
            {
                int v = buf[i];
                unsignedSum += v;
                hash ^= (ulong)v;
                hash *= 1099511628211UL;
            }
            return (long)hash ^ ((long)unsignedSum << 17);
        }

        public static int PairXorSumU8(byte[] a, byte[] b)
        {
            int acc = 0;
            for (int i = 0; i < a.Length; i++)
            {
                int av = a[i];
                int bv = b[i];
                acc += (av ^ bv) + av;
            }
            return acc;
        }

        public static int SumInclusiveOobU8(byte[] a)
        {
            int acc = 0;
            for (int i = 0; i <= a.Length; i++)
            {
                acc += a[i];
            }
            return acc;
        }

        public static int Main()
        {
            long h = 0;
            for (int r = 0; r < 4; r++)
            {
                h = HotFnv1aAndTransformU8(256, 0x5A);
            }

            byte[] a4 = new byte[] { 0x80, 0xA5, 0xFE, 0xFF };
            byte[] b4 = new byte[] { 0xFF, 0x5A, 0x01, 0x80 };
            byte[] b2 = new byte[] { 0x10, 0x20 };

            int pairOk = 0;
            for (int r = 0; r < 4; r++)
            {
                pairOk = PairXorSumU8(a4, b4);
            }

            int faultMask = 0;
            for (int r = 0; r < 4; r++)
            {
                try { _ = PairXorSumU8(a4, b2); } catch (IndexOutOfRangeException) { faultMask |= 1 << 0; }
                try
                {
                    byte[] nullA = null;
                    _ = PairXorSumU8(nullA, b4);
                }
                catch (NullReferenceException)
                {
                    faultMask |= 1 << 1;
                }
                try
                {
                    byte[] nullB = null;
                    _ = PairXorSumU8(a4, nullB);
                }
                catch (NullReferenceException)
                {
                    faultMask |= 1 << 2;
                }
                try { _ = SumInclusiveOobU8(a4); } catch (IndexOutOfRangeException) { faultMask |= 1 << 3; }
            }

            Console.WriteLine(h);
            Console.WriteLine(pairOk);
            Console.WriteLine(faultMask);
            return 0;
        }
    }
}
";

const DIFF_28B_02_TEMPLATE_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;

namespace Phase28BIoRandomHexComposite
{
    public static class Program
    {
        public static int Main()
        {
            string root = Path.Combine("__BASE_DIR__", "run_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(root);
            try
            {
                // 1. Directory / File / Path operations
                string subA = Path.Combine(root, "alpha");
                string subB = Path.Combine(root, "beta");
                Directory.CreateDirectory(subA);
                Directory.CreateDirectory(subB);

                string log1 = Path.Combine(subA, "a1.txt");
                string log2 = Path.Combine(subA, "a2.txt");
                string cfgFile = Path.Combine(subA, "config.json");

                File.WriteAllLines(log1, new string[] { "line1", "line2" });
                File.AppendAllLines(log1, new List<string> { "line3" });
                File.AppendAllText(log1, "tail");
                File.WriteAllText(log2, "second");
                File.WriteAllText(cfgFile, "{}");

                string[] readLines = File.ReadAllLines(log1);

                string copyPath = Path.Combine(subB, "copied.txt");
                File.Copy(log1, copyPath);
                int ioExMask = 0;
                try { File.Copy(log1, copyPath); } catch (IOException) { ioExMask |= 1 << 0; }
                File.Copy(log2, copyPath, true);
                string afterOverwriteCopy = File.ReadAllText(copyPath);

                string movedPath = Path.Combine(subB, "moved.txt");
                File.Move(copyPath, movedPath);
                bool copyGoneAfterMove = !File.Exists(copyPath);
                bool movedExists = File.Exists(movedPath);

                string copy2 = Path.Combine(subB, "temp2.txt");
                File.WriteAllText(copy2, "fresh");
                try { File.Move(copy2, movedPath); } catch (IOException) { ioExMask |= 1 << 1; }
                File.Move(copy2, movedPath, true);
                string afterOverwriteMove = File.ReadAllText(movedPath);

                string[] txtFiles = Directory.GetFiles(subA, "a?.txt")
                    .OrderBy(p => Path.GetFileName(p), StringComparer.Ordinal)
                    .ToArray();
                string[] allSubAFiles = Directory.GetFiles(subA);
                string[] enumJson = Directory.EnumerateFiles(subA, "*.json").ToArray();
                string[] rootDirs = Directory.GetDirectories(root)
                    .OrderBy(d => Path.GetFileName(d), StringComparer.Ordinal)
                    .ToArray();

                string rel = Path.GetRelativePath(subA, movedPath).Replace('\\', '/');
                string relSame = Path.GetRelativePath(subA, subA);
                string changed1 = Path.GetFileName(Path.ChangeExtension(cfgFile, ".yaml"));
                string changed2 = Path.GetFileName(Path.ChangeExtension(cfgFile, null));
                string changed3 = Path.GetFileName(Path.ChangeExtension(cfgFile, ""));
                bool pathExistsDir = Path.Exists(subA);
                bool pathExistsFile = Path.Exists(log1);
                bool pathExistsMissing = Path.Exists(Path.Combine(root, "nope"));
                bool hasExt1 = Path.HasExtension(cfgFile);
                bool hasExt2 = Path.HasExtension(Path.Combine(subA, "README"));
                bool isRooted1 = Path.IsPathRooted(log1);
                bool isRooted2 = Path.IsPathRooted("relative/file.txt");
                string fullNorm = Path.GetFullPath(Path.Combine(subA, "..", "beta", "moved.txt"));
                bool fullMatches = string.Equals(fullNorm, Path.GetFullPath(movedPath), StringComparison.OrdinalIgnoreCase);
                bool tempPathNonEmpty = !string.IsNullOrEmpty(Path.GetTempPath()) && Directory.Exists(Path.GetTempPath());

                File.Delete(movedPath);
                bool deletedOk = !File.Exists(movedPath);
                Directory.Delete(subB);
                bool subBDeleted = !Directory.Exists(subB);

                Console.WriteLine(
                    "io:" + string.Join(",", readLines) + "|"
                    + afterOverwriteCopy + "|" + copyGoneAfterMove + "," + movedExists + "|"
                    + afterOverwriteMove + "|" + ioExMask + "|"
                    + txtFiles.Length + "," + allSubAFiles.Length + "," + enumJson.Length + "," + rootDirs.Length + "|"
                    + string.Join(",", txtFiles.Select(p => Path.GetFileName(p))) + "|"
                    + Path.GetFileName(enumJson[0]) + "|"
                    + string.Join(",", rootDirs.Select(d => Path.GetFileName(d))) + "|"
                    + rel + "|" + relSame + "|"
                    + changed1 + "," + changed2 + "," + changed3 + "|"
                    + pathExistsDir + "," + pathExistsFile + "," + pathExistsMissing + "|"
                    + hasExt1 + "," + hasExt2 + "|" + isRooted1 + "," + isRooted2 + "|"
                    + fullMatches + "," + tempPathNonEmpty + "," + deletedOk + "," + subBDeleted);

                // 2. Deterministic seeded Random(42) Shuffle<T> & GetItems<T> + Random.Shared
                Random r1 = new Random(42);
                int[] nums = new int[] { 1, 2, 3, 4, 5, 6, 7, 8 };
                r1.Shuffle(nums);

                string[] words = new string[] { "ant", "bat", "cat", "dog", "elk" };
                r1.Shuffle(words.AsSpan());

                int[] sampledInts = r1.GetItems(new int[] { 10, 20, 30, 40, 50 }, 6);
                string[] sampledSpan = r1.GetItems((ReadOnlySpan<string>)words.AsSpan(), 4);

                bool sharedSame = object.ReferenceEquals(Random.Shared, Random.Shared);
                int sharedRoll = Random.Shared.Next(10, 20);
                bool sharedInRange = sharedRoll >= 10 && sharedRoll < 20;
                int[] sharedPool = new int[] { 7, 8, 9 };
                int[] sharedItems = Random.Shared.GetItems(sharedPool, 5);
                bool sharedItemsOk = sharedItems.Length == 5 && sharedItems.All(x => x >= 7 && x <= 9);

                int rndExMask = 0;
                try { _ = r1.GetItems(Array.Empty<int>(), 2); } catch (ArgumentException) { rndExMask |= 1 << 0; }
                try { _ = r1.GetItems(nums, -1); } catch (ArgumentOutOfRangeException) { rndExMask |= 1 << 1; }
                try { r1.Shuffle((int[])null); } catch (ArgumentNullException) { rndExMask |= 1 << 2; }

                Console.WriteLine(
                    "rnd:" + string.Join(",", nums) + "|"
                    + string.Join(",", words) + "|"
                    + string.Join(",", sampledInts) + "|"
                    + string.Join(",", sampledSpan) + "|"
                    + sharedSame + "," + sharedInRange + "," + sharedItemsOk + "|"
                    + rndExMask);

                // 3. Convert.ToHexStringLower / ToHexString / FromHexString (byte[] + ReadOnlySpan<byte>)
                byte[] sampleBytes = new byte[] { 0x00, 0x0A, 0x7F, 0x80, 0xBE, 0xEF, 0xFF };
                string lowerArr = Convert.ToHexStringLower(sampleBytes);
                string lowerSlice = Convert.ToHexStringLower(sampleBytes, 2, 4);
                string lowerSpan = Convert.ToHexStringLower(sampleBytes.AsSpan(1, 5));
                string upperArr = Convert.ToHexString(sampleBytes);
                byte[] roundTrip = Convert.FromHexString(lowerArr);
                bool roundTripEq = roundTrip.Length == sampleBytes.Length;
                for (int i = 0; i < sampleBytes.Length; i++)
                {
                    if (roundTrip[i] != sampleBytes[i]) roundTripEq = false;
                }

                Console.WriteLine("hex:" + lowerArr + "|" + lowerSlice + "|" + lowerSpan + "|" + upperArr + "|" + roundTripEq);

                // 4. CompositeFormat.Parse + string.Format overloads (generic TArg0..TArg2 & params object[])
                CompositeFormat cf1 = CompositeFormat.Parse("Hello {{world}} {0}!");
                CompositeFormat cf2 = CompositeFormat.Parse("k={0,-5}|v={1:X4}");
                CompositeFormat cf3 = CompositeFormat.Parse("{0}:{1}:{2}");
                CompositeFormat cf4 = CompositeFormat.Parse("{0}-{1}-{2}-{3}");

                string s1 = string.Format(CultureInfo.InvariantCulture, cf1, "FORGE");
                string s2 = string.Format(CultureInfo.InvariantCulture, cf2, "id", 0x2A);
                string s3 = string.Format(CultureInfo.InvariantCulture, cf3, 'A', true, 123);
                string s4 = string.Format(CultureInfo.InvariantCulture, cf4, new object[] { 1, "two", 3, "four" });

                int fmtExMask = 0;
                try { _ = CompositeFormat.Parse("bad {0"); } catch (FormatException) { fmtExMask |= 1 << 0; }
                try { _ = CompositeFormat.Parse("bad }"); } catch (FormatException) { fmtExMask |= 1 << 1; }
                try { _ = CompositeFormat.Parse("bad { 0 }"); } catch (FormatException) { fmtExMask |= 1 << 2; }
                try { _ = CompositeFormat.Parse((string)null); } catch (ArgumentNullException) { fmtExMask |= 1 << 3; }
                try { _ = string.Format(null, cf3, new object[] { 1, 2 }); } catch (FormatException) { fmtExMask |= 1 << 4; }

                Console.WriteLine(
                    "fmt:" + cf1.Format + "," + cf1.MinimumArgumentCount + "," + cf3.MinimumArgumentCount + "|"
                    + s1 + "|" + s2 + "|" + s3 + "|" + s4 + "|" + fmtExMask);

                return 0;
            }
            finally
            {
                if (Directory.Exists(root))
                {
                    Directory.Delete(root, true);
                }
            }
        }
    }
}
"#;

fn build_io_random_hex_composite_cs(base_dir: &str) -> String {
    let escaped_dir = base_dir.replace('\\', "\\\\").replace('"', "\\\"");
    DIFF_28B_02_TEMPLATE_CS.replace("__BASE_DIR__", &escaped_dir)
}

fn to_jit_value(v: Value) -> Result<JitValue, Box<dyn Error>> {
    match v {
        Value::I32(x) => Ok(JitValue::I32(x)),
        Value::I64(x) => Ok(JitValue::I64(x)),
        Value::F32(b) => Ok(JitValue::F32(b)),
        Value::F64(b) => Ok(JitValue::F64(b)),
        other => Err(format!("unsupported test arg value {other:?}").into()),
    }
}

fn from_jit_value(v: Option<JitValue>) -> Result<Option<Value>, Box<dyn Error>> {
    match v {
        None => Ok(None),
        Some(JitValue::I32(x)) => Ok(Some(Value::I32(x))),
        Some(JitValue::I64(x)) => Ok(Some(Value::I64(x))),
        Some(JitValue::F32(b)) => Ok(Some(Value::F32(b))),
        Some(JitValue::F64(b)) => Ok(Some(Value::F64(b))),
        other => Err(format!("unexpected JIT return value {other:?}").into()),
    }
}

fn run_method_t0_t1_t2(
    assembly: &ManagedAssembly,
    method_name: &str,
    args: &[Value],
) -> Result<(Option<Value>, CompileReport, CompileReport), Box<dyn Error>> {
    let pe = PeImage::parse(assembly.bytes())?;
    let metadata = Metadata::from_pe(&pe)?;
    let token = assembly.find_method_token(method_name)?;

    let mut interp = ForgeClrRuntime::with_config(ExecutionConfig::default())
        .with_execution_mode(ExecutionMode::InterpreterOnly);
    let t0_val = interp.invoke_method(assembly, method_name, args)?;

    let jit_args: Vec<JitValue> = args
        .iter()
        .copied()
        .map(to_jit_value)
        .collect::<Result<_, _>>()?;

    let mut engine = JitEngine::new();
    let (m1, r1) = engine.compile_assembly_method_with_level(
        &pe,
        &metadata,
        token,
        OptLevel::Tier1Baseline,
    )?;
    assert_eq!(r1.opt_level, OptLevel::Tier1Baseline);
    assert!(r1.unwind_entry_verified);
    assert!(m1.is_execute_read_only()?);

    let (m2, r2) = engine.compile_assembly_method_with_level(
        &pe,
        &metadata,
        token,
        OptLevel::Tier2Optimizing,
    )?;
    assert_eq!(r2.opt_level, OptLevel::Tier2Optimizing);
    assert!(r2.unwind_entry_verified);
    assert!(m2.is_execute_read_only()?);

    let types = TypeTable::from_metadata(&metadata)?;
    let mut heap1 = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
    let mut statics1 = StaticStorage::default();
    let mut ctx1 = JitRuntimeContext::new(&mut heap1, &mut statics1, &[], &[])
        .with_type_table(&types)
        .with_force_collect_once(true);
    let v1 = m1.invoke_with_context(&jit_args, &mut ctx1)?;
    assert_eq!(ctx1.fault(), JitFaultKind::None);

    let mut heap2 = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
    let mut statics2 = StaticStorage::default();
    let mut ctx2 = JitRuntimeContext::new(&mut heap2, &mut statics2, &[], &[])
        .with_type_table(&types)
        .with_force_collect_once(true);
    let v2 = m2.invoke_with_context(&jit_args, &mut ctx2)?;
    assert_eq!(ctx2.fault(), JitFaultKind::None);

    let t1_val = from_jit_value(v1)?;
    let t2_val = from_jit_value(v2)?;
    assert_eq!(
        t0_val, t1_val,
        "{method_name}: Tier 1 x64 JIT diverged from Tier 0 Interpreter"
    );
    assert_eq!(
        t0_val, t2_val,
        "{method_name}: Tier 2 Optimizing x64 JIT diverged from Tier 0 Interpreter"
    );
    Ok((t0_val, r1, r2))
}

#[test]
#[allow(clippy::too_many_lines)]
fn jit28b_01_u8_byte_array_fast_path_and_bce_4way() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("Phase28BJitU8Arrays", JIT28B_01_U8_ARRAY_BCE_CS, cfg)?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({cfg}): {}",
            dotnet.stderr
        );
        assert_eq!(
            dotnet.stdout.lines().last(),
            Some("15"),
            "expected all 4 fault bits caught, stdout={}",
            dotnet.stdout
        );

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;

        // 1. Tier 0 Interpreter == .NET 10
        let mut t0_rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let t0_res = t0_rt.execute_entry_point(&assembly)?;
        assert_eq!(t0_res.exit_code, dotnet.exit_code);
        assert_eq!(
            t0_res.stdout, dotnet.stdout,
            "jit28b_01 ({cfg}) Tier 0 mismatch vs .NET 10"
        );

        // 2. Direct T0 == T1 == T2 verification + OptStats BCE assertion on `byte[]`!
        let (_, _, r2_hot) = run_method_t0_t1_t2(
            &assembly,
            "HotFnv1aAndTransformU8",
            &[Value::I32(256), Value::I32(0x5A)],
        )?;
        assert!(
            r2_hot.opt_stats.array_views_hoisted >= 2,
            "HotFnv1aAndTransformU8 ({cfg}) expected >= 2 hoisted byte[] views, got {:?}",
            r2_hot.opt_stats
        );
        assert!(
            r2_hot.opt_stats.bounds_checks_eliminated >= 4,
            "HotFnv1aAndTransformU8 ({cfg}) expected >= 4 BCE eliminations on byte[] loops, got {:?}",
            r2_hot.opt_stats
        );

        // Negative soundness on unproven accesses (`SumInclusiveOobU8` & `PairXorSumU8`).
        let pe = PeImage::parse(assembly.bytes())?;
        let metadata = Metadata::from_pe(&pe)?;
        let mut engine = JitEngine::new();
        let (m_oob, r2_oob) = engine.compile_assembly_method_with_level(
            &pe,
            &metadata,
            assembly.find_method_token("SumInclusiveOobU8")?,
            OptLevel::Tier2Optimizing,
        )?;
        assert!(r2_oob.unwind_entry_verified);
        assert!(m_oob.is_execute_read_only()?);
        assert_eq!(
            r2_oob.opt_stats.bounds_checks_eliminated, 0,
            "SumInclusiveOobU8 ({cfg}) must NEVER eliminate i <= a.Length bounds check"
        );
        let (m_pair, r2_pair) = engine.compile_assembly_method_with_level(
            &pe,
            &metadata,
            assembly.find_method_token("PairXorSumU8")?,
            OptLevel::Tier2Optimizing,
        )?;
        assert!(r2_pair.unwind_entry_verified);
        assert!(m_pair.is_execute_read_only()?);
        assert_eq!(
            r2_pair.opt_stats.bounds_checks_eliminated, 1,
            "PairXorSumU8 ({cfg}) must prove a[i] ONLY and keep b[i] bounds-checked"
        );

        // 3. Full TieredJit execution at BOTH Tier 1 & Tier 2 (including exception unwinds!).
        for opt_level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
            let mut tiered_rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
                .with_execution_mode(ExecutionMode::TieredJit(
                    TieredConfig::new(2).with_opt_level(opt_level),
                ));
            let res = tiered_rt.execute_entry_point(&assembly)?;
            assert_eq!(res.exit_code, dotnet.exit_code);
            assert_eq!(
                res.stdout, dotnet.stdout,
                "jit28b_01 ({cfg}, {opt_level:?}) tiered stdout mismatch vs .NET 10"
            );
            let stats = tiered_rt.tiered_stats();
            assert!(
                stats.promoted_methods >= 3,
                "jit28b_01 ({cfg}, {opt_level:?}) expected >= 3 promoted byte[] methods, got {stats:?}"
            );
            assert!(
                stats.jit_exceptions_unwound >= 8,
                "jit28b_01 ({cfg}, {opt_level:?}) expected >= 8 unwound JIT exceptions, got {stats:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn diff_28b_02_file_directory_path_random_hex_composite() -> Result<(), Box<dyn Error>> {
    let temp_guard = TempDirGuard::create("forge_p28b_diff_io")?;
    let source = build_io_random_hex_composite_cs(&temp_guard.0.to_string_lossy());
    let runner = DifferentialRunner::new();

    for cfg in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("Phase28BIoRandomHexComposite", &source, cfg)?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({cfg}): {}",
            dotnet.stderr
        );
        assert!(
            dotnet.stdout.contains("|31"),
            "expected all 5 CompositeFormat exception bits (31), stdout={}",
            dotnet.stdout
        );
        assert!(
            dotnet.stdout.contains("|7\r\n") || dotnet.stdout.contains("|7\n"),
            "expected all 3 Random exception bits (7), stdout={}",
            dotnet.stdout
        );

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;
        let mut rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let forge = rt.execute_entry_point(&assembly)?;
        assert_eq!(forge.exit_code, dotnet.exit_code);
        assert_eq!(
            forge.stdout, dotnet.stdout,
            "diff_28b_02 ({cfg}) stdout mismatch vs .NET 10"
        );
    }
    Ok(())
}
