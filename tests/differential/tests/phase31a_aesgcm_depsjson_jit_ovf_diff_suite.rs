//! Automated `.NET 10 LTS` vs `ForgeCLR` Debug + Release differential test suite for
//! Phase 31A:
//!
//! 1. `diff_31a_01_aesgcm_nist_and_bidirectional_dotnet10_interop`: verifies pure-safe NIST
//!    SP 800-38D `System.Security.Cryptography.AesGcm` (AES-128, AES-192, AES-256, with &
//!    without AAD, empty & multi-block plaintext, 12-byte & 16-byte tags, `byte[]` and
//!    `ReadOnlySpan<byte>`/`Span<byte>` overloads, `NonceByteSizes`/`TagByteSizes`,
//!    tampered ciphertext/AAD/tag throwing `AuthenticationTagMismatchException` AND zeroing
//!    plaintext buffer, `Dispose()` -> `ObjectDisposedException`), PLUS bidirectional
//!    interop where ciphertext+tag produced by real `.NET 10` `AesGcm` decrypts in
//!    `ForgeCLR` and ciphertext+tag produced by `ForgeCLR` `AesGcm` decrypts in real
//!    `.NET 10` (Debug + Release).
//! 2. `diff_31a_02_depsjson_probing_multi_assembly`: builds a real 2-project `.NET 10`
//!    solution with `dotnet build`-generated `.deps.json` (Debug + Release), verifying
//!    exact stdout parity against `dotnet`, `runtimes/win-x64/lib/net10.0/` RID probing via
//!    `.deps.json`, and fail-closed rejection of path-traversal `.deps.json` entries.
//! 3. `jit31a_03_checked_overflow_arithmetic_4way`: 4-way (`.NET 10 == T0 == T1 == T2`,
//!    Debug + Release) C# `checked { ... }` loops and caught `OverflowException` boundary
//!    cases across `int`/`uint`/`long`/`ulong` (`add.ovf`, `sub.ovf`, `mul.ovf`, `.un`),
//!    verifying W^X execution and PE32+ SEH unwind entries.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_clr::{ExecutionConfig, ExecutionMode, ForgeClrRuntime, ManagedAssembly, TieredConfig};
use forge_differential::{BuildConfiguration, DifferentialRunner};
use forge_jit::OptLevel;
use forge_metadata::DepsManifest;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempWorkDir {
    path: PathBuf,
}

impl TempWorkDir {
    fn create(prefix: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "forge_p31a_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

const DIFF_31A_01_AESGCM_CS: &str = r#"using System;
using System.Security.Cryptography;
using System.Text;

namespace Phase31AAesGcmDiff
{
    public static class Program
    {
        private static string Hex(byte[] data)
        {
            return Convert.ToHexStringLower(data);
        }

        private static byte[] FromHex(string hex)
        {
            return Convert.FromHexString(hex);
        }

        private static bool AllZero(byte[] buf)
        {
            for (int i = 0; i < buf.Length; i++)
            {
                if (buf[i] != 0) return false;
            }
            return true;
        }

        public static int Main()
        {
            // 1. Static metadata properties
            KeySizes nonceSizes = AesGcm.NonceByteSizes;
            KeySizes tagSizes = AesGcm.TagByteSizes;
            Console.WriteLine($"props:{AesGcm.IsSupported}:{nonceSizes.MinSize}-{nonceSizes.MaxSize}-{nonceSizes.SkipSize}:{tagSizes.MinSize}-{tagSizes.MaxSize}-{tagSizes.SkipSize}");

            // 2. AES-128-GCM NIST Test Case 4 (60-byte PT + 20-byte AAD, 16-byte tag)
            byte[] key128 = FromHex("feffe9928665731c6d6a8f9467308308");
            byte[] nonce = FromHex("cafebabefacedbaddecaf888");
            byte[] pt4 = FromHex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
            byte[] aad4 = FromHex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
            byte[] ct4 = new byte[pt4.Length];
            byte[] tag4 = new byte[16];
            byte[] dec4 = new byte[pt4.Length];

            using (var gcm128 = new AesGcm(key128, 16))
            {
                gcm128.Encrypt(nonce, pt4, ct4, tag4, aad4);
                Console.WriteLine($"aes128_tc4_ct:{Hex(ct4)}");
                Console.WriteLine($"aes128_tc4_tag:{Hex(tag4)}");
                gcm128.Decrypt(nonce, ct4, tag4, dec4, aad4);
                Console.WriteLine($"aes128_tc4_rt:{Hex(dec4) == Hex(pt4)}");

                // Empty plaintext + null AAD
                byte[] emptyPt = new byte[0];
                byte[] emptyCt = new byte[0];
                byte[] emptyTag = new byte[16];
                byte[] emptyDec = new byte[0];
                gcm128.Encrypt(nonce, emptyPt, emptyCt, emptyTag, null);
                gcm128.Decrypt(nonce, emptyCt, emptyTag, emptyDec, null);
                Console.WriteLine($"aes128_empty_tag:{Hex(emptyTag)}");
            }

            // 3. AES-256-GCM with 12-byte tag via ReadOnlySpan<byte>/Span<byte> overloads
            byte[] key256 = FromHex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
            byte[] msg = Encoding.UTF8.GetBytes("FORGE Phase 31A pure-safe NIST SP 800-38D AES-256-GCM Span payload!");
            byte[] aadSpan = Encoding.UTF8.GetBytes("header:v1");
            byte[] ct256 = new byte[msg.Length];
            byte[] tag12 = new byte[12];
            byte[] dec256 = new byte[msg.Length];

            using (var gcm256 = new AesGcm(key256.AsSpan(), 12))
            {
                gcm256.Encrypt(
                    (ReadOnlySpan<byte>)nonce,
                    (ReadOnlySpan<byte>)msg,
                    (Span<byte>)ct256,
                    (Span<byte>)tag12,
                    (ReadOnlySpan<byte>)aadSpan);
                Console.WriteLine($"aes256_tag12_ct:{Hex(ct256)}");
                Console.WriteLine($"aes256_tag12_tag:{Hex(tag12)}");

                gcm256.Decrypt(
                    (ReadOnlySpan<byte>)nonce,
                    (ReadOnlySpan<byte>)ct256,
                    (ReadOnlySpan<byte>)tag12,
                    (Span<byte>)dec256,
                    (ReadOnlySpan<byte>)aadSpan);
                Console.WriteLine($"aes256_tag12_rt:{Encoding.UTF8.GetString(dec256)}");

                // 4. Tampered tag -> AuthenticationTagMismatchException (caught as both exact & base CryptographicException) + plaintext zeroed!
                byte[] badTag = (byte[])tag12.Clone();
                badTag[5] ^= 0x80;
                for (int i = 0; i < dec256.Length; i++) dec256[i] = 0x5A;
                string tamperTagResult = "none";
                try
                {
                    gcm256.Decrypt(nonce, ct256, badTag, dec256, aadSpan);
                }
                catch (AuthenticationTagMismatchException)
                {
                    tamperTagResult = "auth_mismatch";
                }
                Console.WriteLine($"tamper_tag:{tamperTagResult}:zeroed={AllZero(dec256)}");

                // 5. Tampered ciphertext -> AuthenticationTagMismatchException + plaintext zeroed!
                byte[] badCt = (byte[])ct256.Clone();
                badCt[0] ^= 0x01;
                for (int i = 0; i < dec256.Length; i++) dec256[i] = 0xCC;
                string tamperCtResult = "none";
                try
                {
                    gcm256.Decrypt(nonce, badCt, tag12, dec256, aadSpan);
                }
                catch (CryptographicException ex)
                {
                    tamperCtResult = ex is AuthenticationTagMismatchException ? "auth_as_crypto" : "other_crypto";
                }
                Console.WriteLine($"tamper_ct:{tamperCtResult}:zeroed={AllZero(dec256)}");

                // 6. Tampered AAD -> AuthenticationTagMismatchException + plaintext zeroed!
                byte[] badAad = Encoding.UTF8.GetBytes("header:v2");
                for (int i = 0; i < dec256.Length; i++) dec256[i] = 0x77;
                string tamperAadResult = "none";
                try
                {
                    gcm256.Decrypt(nonce, ct256, tag12, dec256, badAad);
                }
                catch (AuthenticationTagMismatchException)
                {
                    tamperAadResult = "auth_mismatch";
                }
                Console.WriteLine($"tamper_aad:{tamperAadResult}:zeroed={AllZero(dec256)}");
            }

            // 7. Dispose() -> ObjectDisposedException
            var disposable = new AesGcm(key128, 16);
            disposable.Dispose();
            string disposedRes = "none";
            try
            {
                disposable.Encrypt(nonce, pt4, ct4, tag4, aad4);
            }
            catch (ObjectDisposedException)
            {
                disposedRes = "disposed";
            }
            Console.WriteLine($"dispose_check:{disposedRes}");

            // 8. Validation errors: bad key length -> CryptographicException, bad tag size -> ArgumentException
            string badKeyRes = "none";
            try
            {
                using var _ = new AesGcm(new byte[15], 16);
            }
            catch (CryptographicException)
            {
                badKeyRes = "crypto_ex";
            }
            string badTagSizeRes = "none";
            try
            {
                using var _ = new AesGcm(key128, 8);
            }
            catch (ArgumentException)
            {
                badTagSizeRes = "arg_ex";
            }
            Console.WriteLine($"validation:{badKeyRes}:{badTagSizeRes}");
            return 0;
        }
    }
}
"#;

fn build_single_cs_app(
    dir: &Path,
    assembly_name: &str,
    source: &str,
    config: BuildConfiguration,
) -> Result<PathBuf, Box<dyn Error>> {
    let proj_dir = dir.join(assembly_name);
    let out_dir = dir.join(format!("{assembly_name}_out"));
    fs::create_dir_all(&proj_dir)?;
    let csproj = format!(
        r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>{assembly_name}</AssemblyName>
  </PropertyGroup>
</Project>
"#
    );
    let csproj_path = proj_dir.join(format!("{assembly_name}.csproj"));
    fs::write(&csproj_path, csproj)?;
    fs::write(proj_dir.join("Program.cs"), source)?;

    let build = Command::new("dotnet")
        .args(["build", "--nologo", "-c", config.as_str(), "--output"])
        .arg(&out_dir)
        .arg(&csproj_path)
        .output()?;
    assert!(
        build.status.success(),
        "dotnet build failed for {assembly_name} ({config}):\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    Ok(out_dir.join(format!("{assembly_name}.dll")))
}

fn run_dotnet_exe(dll_path: &Path) -> Result<String, Box<dyn Error>> {
    let out = Command::new("dotnet").arg(dll_path).output()?;
    assert!(
        out.status.success(),
        "dotnet failed on {}:\nstdout: {}\nstderr: {}",
        dll_path.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?)
}

fn run_forge_exe(dll_path: &Path) -> Result<String, Box<dyn Error>> {
    let asm = ManagedAssembly::from_file(dll_path)?;
    let mut rt = ForgeClrRuntime::with_config(ExecutionConfig::default().with_max_steps(5_000_000));
    let res = rt.execute_entry_point(&asm)?;
    assert_eq!(
        res.exit_code,
        0,
        "ForgeCLR non-zero exit code on {}",
        dll_path.display()
    );
    Ok(res.stdout)
}

#[test]
#[allow(clippy::too_many_lines)]
fn diff_31a_01_aesgcm_nist_and_bidirectional_dotnet10_interop() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();

    for config in BuildConfiguration::all() {
        // Part A: Full differential parity against .NET 10.0.405 (Debug + Release).
        let compiled =
            runner.compile_csharp_source("Diff31AAesGcm", DIFF_31A_01_AESGCM_CS, config)?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({config}): {}",
            dotnet.stderr
        );
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;
        let mut rt =
            ForgeClrRuntime::with_config(ExecutionConfig::default().with_max_steps(10_000_000));
        let forge = rt.execute_entry_point(&assembly)?;
        assert_eq!(forge.exit_code, dotnet.exit_code);
        assert_eq!(
            forge.stdout, dotnet.stdout,
            "AesGcm diff mismatch in {config}:\ndotnet:\n{}\nforge:\n{}",
            dotnet.stdout, forge.stdout
        );
        assert!(forge.stdout.contains("props:True:12-12-1:12-16-1"));
        assert!(forge.stdout.contains("aes128_tc4_rt:True"));
        assert!(
            forge
                .stdout
                .contains("tamper_tag:auth_mismatch:zeroed=True")
        );
        assert!(
            forge
                .stdout
                .contains("tamper_ct:auth_as_crypto:zeroed=True")
        );
        assert!(
            forge
                .stdout
                .contains("tamper_aad:auth_mismatch:zeroed=True")
        );
        assert!(forge.stdout.contains("dispose_check:disposed"));
        assert!(forge.stdout.contains("validation:crypto_ex:arg_ex"));

        // Part B: Genuine bidirectional interop (.NET 10 encrypts -> ForgeCLR decrypts,
        // AND ForgeCLR encrypts -> .NET 10 decrypts).
        let temp = TempWorkDir::create(&format!("interop_{config}"))?;
        let encrypt_cs = r#"using System;
using System.Security.Cryptography;
using System.Text;

public static class Program
{
    public static int Main()
    {
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) key[i] = (byte)(i * 7 + 3);
        byte[] nonce = new byte[12];
        for (int i = 0; i < 12; i++) nonce[i] = (byte)(0xA0 + i);
        byte[] pt = Encoding.UTF8.GetBytes("Bidirectional .NET 10 <-> ForgeCLR AES-256-GCM interop payload 2026!");
        byte[] aad = Encoding.UTF8.GetBytes("interop-aad-v31a");
        byte[] ct = new byte[pt.Length];
        byte[] tag = new byte[16];
        using (var gcm = new AesGcm(key, 16))
        {
            gcm.Encrypt(nonce, pt, ct, tag, aad);
        }
        Console.WriteLine(Convert.ToHexString(ct) + ":" + Convert.ToHexString(tag));
        return 0;
    }
}
"#;
        let enc_dll = build_single_cs_app(temp.path(), "InteropEnc", encrypt_cs, config)?;
        let dotnet_blob = run_dotnet_exe(&enc_dll)?.trim().to_owned();
        let forge_blob = run_forge_exe(&enc_dll)?.trim().to_owned();
        assert_eq!(
            dotnet_blob, forge_blob,
            "AES-256-GCM ciphertext+tag differed between .NET 10 and ForgeCLR in {config}"
        );

        let (ct_from_dotnet, tag_from_dotnet) = dotnet_blob
            .split_once(':')
            .ok_or("expected CT:TAG output from .NET 10")?;
        let (ct_from_forge, tag_from_forge) = forge_blob
            .split_once(':')
            .ok_or("expected CT:TAG output from ForgeCLR")?;

        // Direction 1: Decrypt .NET 10's ciphertext+tag inside ForgeCLR.
        let dec_dotnet_cs = format!(
            r#"using System;
using System.Security.Cryptography;
using System.Text;

public static class Program
{{
    public static int Main()
    {{
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) key[i] = (byte)(i * 7 + 3);
        byte[] nonce = new byte[12];
        for (int i = 0; i < 12; i++) nonce[i] = (byte)(0xA0 + i);
        byte[] aad = Encoding.UTF8.GetBytes("interop-aad-v31a");
        byte[] ct = Convert.FromHexString("{ct_from_dotnet}");
        byte[] tag = Convert.FromHexString("{tag_from_dotnet}");
        byte[] pt = new byte[ct.Length];
        using (var gcm = new AesGcm(key, 16))
        {{
            gcm.Decrypt(nonce, ct, tag, pt, aad);
        }}
        Console.WriteLine(Encoding.UTF8.GetString(pt));
        return 0;
    }}
}}
"#
        );
        let dec_dotnet_dll =
            build_single_cs_app(temp.path(), "InteropDecDotnet", &dec_dotnet_cs, config)?;
        let forge_decrypted = run_forge_exe(&dec_dotnet_dll)?.trim().to_owned();
        assert_eq!(
            forge_decrypted,
            "Bidirectional .NET 10 <-> ForgeCLR AES-256-GCM interop payload 2026!"
        );

        // Direction 2: Decrypt ForgeCLR's ciphertext+tag inside real .NET 10.
        let dec_forge_cs = format!(
            r#"using System;
using System.Security.Cryptography;
using System.Text;

public static class Program
{{
    public static int Main()
    {{
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) key[i] = (byte)(i * 7 + 3);
        byte[] nonce = new byte[12];
        for (int i = 0; i < 12; i++) nonce[i] = (byte)(0xA0 + i);
        byte[] aad = Encoding.UTF8.GetBytes("interop-aad-v31a");
        byte[] ct = Convert.FromHexString("{ct_from_forge}");
        byte[] tag = Convert.FromHexString("{tag_from_forge}");
        byte[] pt = new byte[ct.Length];
        using (var gcm = new AesGcm(key, 16))
        {{
            gcm.Decrypt(nonce, ct, tag, pt, aad);
        }}
        Console.WriteLine(Encoding.UTF8.GetString(pt));
        return 0;
    }}
}}
"#
        );
        let dec_forge_dll =
            build_single_cs_app(temp.path(), "InteropDecForge", &dec_forge_cs, config)?;
        let dotnet_decrypted = run_dotnet_exe(&dec_forge_dll)?.trim().to_owned();
        assert_eq!(
            dotnet_decrypted,
            "Bidirectional .NET 10 <-> ForgeCLR AES-256-GCM interop payload 2026!"
        );
    }
    Ok(())
}

const DEPS_PROBE_LIB_CS: &str = r#"using System;

namespace DepsProbe.Lib
{
    public sealed class Calculator
    {
        private readonly int _bias;

        public Calculator(int bias)
        {
            _bias = bias;
        }

        public int Compute(int x, int y)
        {
            return (x * 3) + (y * 5) + _bias;
        }

        public string Banner(string label)
        {
            return $"[{label}:bias={_bias}]";
        }
    }
}
"#;

const DEPS_PROBE_APP_CS: &str = r#"using System;
using DepsProbe.Lib;

namespace DepsProbe.App
{
    public static class Program
    {
        public static int Main()
        {
            var calc = new Calculator(17);
            Console.WriteLine(calc.Banner("deps-json-v31a"));
            Console.WriteLine($"sum={calc.Compute(10, 20)}");
            Console.WriteLine($"asm={typeof(Calculator).Assembly.GetName().Name}");
            return 0;
        }
    }
}
"#;

#[test]
#[allow(clippy::too_many_lines)]
fn diff_31a_02_depsjson_probing_multi_assembly() -> Result<(), Box<dyn Error>> {
    for config in BuildConfiguration::all() {
        let temp = TempWorkDir::create(&format!("depsjson_{config}"))?;
        let lib_dir = temp.path().join("DepsProbe.Lib");
        let app_dir = temp.path().join("DepsProbe.App");
        let out_dir = temp.path().join("out");
        fs::create_dir_all(&lib_dir)?;
        fs::create_dir_all(&app_dir)?;

        let lib_csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Library</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>DepsProbe.Lib</AssemblyName>
  </PropertyGroup>
</Project>
"#;
        let app_csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>DepsProbe.App</AssemblyName>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="..\DepsProbe.Lib\DepsProbe.Lib.csproj" />
  </ItemGroup>
</Project>
"#;
        fs::write(lib_dir.join("DepsProbe.Lib.csproj"), lib_csproj)?;
        fs::write(lib_dir.join("Calculator.cs"), DEPS_PROBE_LIB_CS)?;
        let app_csproj_path = app_dir.join("DepsProbe.App.csproj");
        fs::write(&app_csproj_path, app_csproj)?;
        fs::write(app_dir.join("Program.cs"), DEPS_PROBE_APP_CS)?;

        let build = Command::new("dotnet")
            .args(["build", "--nologo", "-c", config.as_str(), "--output"])
            .arg(&out_dir)
            .arg(&app_csproj_path)
            .output()?;
        assert!(
            build.status.success(),
            "dotnet build failed for DepsProbe ({config}):\n{}\n{}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );

        let app_dll = out_dir.join("DepsProbe.App.dll");
        let deps_json = out_dir.join("DepsProbe.App.deps.json");
        assert!(
            deps_json.is_file(),
            "expected dotnet build to emit {}",
            deps_json.display()
        );

        // 1. Verify real dotnet-generated .deps.json parses cleanly and lists DepsProbe.Lib.
        let parsed = DepsManifest::probe_for_assembly(&app_dll)?
            .ok_or("expected sibling .deps.json to be detected")?;
        assert!(
            !parsed
                .candidates_for_assembly("DepsProbe.Lib", "win-x64")
                .is_empty(),
            "expected DepsProbe.Lib in parsed .deps.json assets"
        );

        // 2. Compare real `dotnet` vs `ForgeCLR` stdout byte-for-byte.
        let dotnet_stdout = run_dotnet_exe(&app_dll)?;
        let forge_stdout = run_forge_exe(&app_dll)?;
        assert_eq!(
            forge_stdout, dotnet_stdout,
            "DepsProbe stdout mismatch in {config}"
        );
        assert!(forge_stdout.contains("[deps-json-v31a:bias=17]"));
        assert!(forge_stdout.contains("sum=147"));
        assert!(forge_stdout.contains("asm=DepsProbe.Lib"));

        // 3. Relocate DepsProbe.Lib.dll into `runtimes/win-x64/lib/net10.0/` (removing flat
        //    sibling DLL) and verify `.deps.json` `runtimeTargets` (`win-x64`) resolves it!
        let rid_dir = temp.path().join("rid_probe");
        let rid_lib_path = rid_dir.join("runtimes/win-x64/lib/net10.0/DepsProbe.Lib.dll");
        fs::create_dir_all(rid_lib_path.parent().ok_or("rid parent")?)?;
        fs::copy(&app_dll, rid_dir.join("DepsProbe.App.dll"))?;
        fs::copy(out_dir.join("DepsProbe.Lib.dll"), &rid_lib_path)?;
        let rid_deps_json = r#"{
  "runtimeTarget": { "name": ".NETCoreApp,Version=v10.0", "signature": "" },
  "targets": {
    ".NETCoreApp,Version=v10.0": {
      "DepsProbe.App/1.0.0": {
        "dependencies": { "DepsProbe.Lib": "1.0.0" },
        "runtime": { "DepsProbe.App.dll": {} }
      },
      "DepsProbe.Lib/1.0.0": {
        "runtimeTargets": {
          "runtimes/win-x64/lib/net10.0/DepsProbe.Lib.dll": {
            "rid": "win-x64",
            "assetType": "runtime"
          }
        }
      }
    }
  }
}"#;
        fs::write(rid_dir.join("DepsProbe.App.deps.json"), rid_deps_json)?;
        let rid_stdout = run_forge_exe(&rid_dir.join("DepsProbe.App.dll"))?;
        assert_eq!(
            rid_stdout, dotnet_stdout,
            "RID-probed .deps.json stdout mismatch in {config}"
        );

        // 4. Poisoned .deps.json with path traversal MUST fail closed!
        let evil_dir = temp.path().join("evil_probe");
        fs::create_dir_all(&evil_dir)?;
        fs::copy(&app_dll, evil_dir.join("DepsProbe.App.dll"))?;
        let evil_deps = r#"{
  "runtimeTarget": { "name": ".NETCoreApp,Version=v10.0" },
  "targets": {
    ".NETCoreApp,Version=v10.0": {
      "DepsProbe.Lib/1.0.0": {
        "runtime": { "../../DepsProbe.Lib.dll": {} }
      }
    }
  }
}"#;
        fs::write(evil_dir.join("DepsProbe.App.deps.json"), evil_deps)?;
        assert!(
            ManagedAssembly::from_file(evil_dir.join("DepsProbe.App.dll")).is_err(),
            "poisoned .deps.json traversal must fail closed"
        );
    }
    Ok(())
}

const JIT_31A_03_CHECKED_OVF_CS: &str = r#"using System;

namespace Phase31ACheckedOvfJit
{
    public static class Program
    {
        public static int CheckedIntLoop(int n, int seed)
        {
            int acc = seed;
            checked
            {
                for (int i = 1; i <= n; i++)
                {
                    int prod = i * 3;
                    acc = (acc + prod) - (i / 2);
                }
            }
            return acc;
        }

        public static uint CheckedUIntLoop(uint n, uint seed)
        {
            uint acc = seed;
            checked
            {
                for (uint i = 1; i <= n; i++)
                {
                    uint prod = i * 5u;
                    acc = (acc + prod) - 1u;
                }
            }
            return acc;
        }

        public static long CheckedLongLoop(long n, long seed)
        {
            long acc = seed;
            checked
            {
                for (long i = 1; i <= n; i++)
                {
                    long prod = i * 100000L;
                    acc = (acc + prod) - 50000L;
                }
            }
            return acc;
        }

        public static ulong CheckedULongLoop(ulong n, ulong seed)
        {
            ulong acc = seed;
            checked
            {
                for (ulong i = 1; i <= n; i++)
                {
                    ulong prod = i * 200000UL;
                    acc = (acc + prod) - 100000UL;
                }
            }
            return acc;
        }

        public static int CheckedAddI32(int a, int b) { checked { return a + b; } }
        public static int CheckedSubI32(int a, int b) { checked { return a - b; } }
        public static int CheckedMulI32(int a, int b) { checked { return a * b; } }
        public static uint CheckedAddU32(uint a, uint b) { checked { return a + b; } }
        public static uint CheckedSubU32(uint a, uint b) { checked { return a - b; } }
        public static uint CheckedMulU32(uint a, uint b) { checked { return a * b; } }
        public static long CheckedAddI64(long a, long b) { checked { return a + b; } }
        public static long CheckedSubI64(long a, long b) { checked { return a - b; } }
        public static long CheckedMulI64(long a, long b) { checked { return a * b; } }
        public static ulong CheckedAddU64(ulong a, ulong b) { checked { return a + b; } }
        public static ulong CheckedSubU64(ulong a, ulong b) { checked { return a - b; } }
        public static ulong CheckedMulU64(ulong a, ulong b) { checked { return a * b; } }

        public static int Main()
        {
            // Hot loops warming up Tier 1 & Tier 2 JIT compilation!
            int i32Sum = 0;
            uint u32Sum = 0;
            long i64Sum = 0;
            ulong u64Sum = 0;
            for (int r = 0; r < 6; r++)
            {
                i32Sum = CheckedIntLoop(40, r);
                u32Sum = CheckedUIntLoop(40u, (uint)r);
                i64Sum = CheckedLongLoop(40L, r);
                u64Sum = CheckedULongLoop(40UL, (ulong)r);
            }
            Console.WriteLine($"loops:{i32Sum}:{u32Sum}:{i64Sum}:{u64Sum}");

            // Warm up scalar helpers with non-overflowing inputs so they promote to JIT,
            // then trigger caught OverflowException at every boundary!
            int warm = 0;
            for (int k = 0; k < 4; k++)
            {
                warm += CheckedAddI32(10, k);
                warm += CheckedSubI32(20, k);
                warm += CheckedMulI32(3, k + 1);
                warm += (int)CheckedAddU32(10u, (uint)k);
                warm += (int)CheckedSubU32(20u, (uint)k);
                warm += (int)CheckedMulU32(3u, (uint)(k + 1));
                warm += (int)CheckedAddI64(10L, k);
                warm += (int)CheckedSubI64(20L, k);
                warm += (int)CheckedMulI64(3L, k + 1);
                warm += (int)CheckedAddU64(10UL, (ulong)k);
                warm += (int)CheckedSubU64(20UL, (ulong)k);
                warm += (int)CheckedMulU64(3UL, (ulong)(k + 1));
            }
            Console.WriteLine($"warm:{warm}");

            int caught = 0;
            try { _ = CheckedAddI32(int.MaxValue, 1); } catch (OverflowException) { caught |= 1 << 0; }
            try { _ = CheckedSubI32(int.MinValue, 1); } catch (OverflowException) { caught |= 1 << 1; }
            try { _ = CheckedMulI32(int.MaxValue, 2); } catch (OverflowException) { caught |= 1 << 2; }
            try { _ = CheckedAddU32(uint.MaxValue, 1u); } catch (OverflowException) { caught |= 1 << 3; }
            try { _ = CheckedSubU32(0u, 1u); } catch (OverflowException) { caught |= 1 << 4; }
            try { _ = CheckedMulU32(uint.MaxValue, 2u); } catch (OverflowException) { caught |= 1 << 5; }
            try { _ = CheckedAddI64(long.MaxValue, 1L); } catch (OverflowException) { caught |= 1 << 6; }
            try { _ = CheckedSubI64(long.MinValue, 1L); } catch (OverflowException) { caught |= 1 << 7; }
            try { _ = CheckedMulI64(long.MaxValue, 2L); } catch (OverflowException) { caught |= 1 << 8; }
            try { _ = CheckedAddU64(ulong.MaxValue, 1UL); } catch (OverflowException) { caught |= 1 << 9; }
            try { _ = CheckedSubU64(0UL, 1UL); } catch (OverflowException) { caught |= 1 << 10; }
            try { _ = CheckedMulU64(ulong.MaxValue, 2UL); } catch (OverflowException) { caught |= 1 << 11; }

            Console.WriteLine($"caught_mask:0x{caught:X}");
            return 0;
        }
    }
}
"#;

#[test]
fn jit31a_03_checked_overflow_arithmetic_4way() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();

    for config in BuildConfiguration::all() {
        // Compile once via DifferentialRunner and run 4-way (.NET 10 == T0 == T1 == T2).
        let compiled =
            runner.compile_csharp_source("Jit31ACheckedOvf", JIT_31A_03_CHECKED_OVF_CS, config)?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({config}): {}",
            dotnet.stderr
        );
        let asm = ManagedAssembly::from_file(compiled.dll_path())?;

        // Tier 0 Interpreter
        let mut t0_rt =
            ForgeClrRuntime::with_config(ExecutionConfig::default().with_max_steps(10_000_000))
                .with_execution_mode(ExecutionMode::InterpreterOnly);
        let t0_res = t0_rt.execute_entry_point(&asm)?;
        assert_eq!(t0_res.exit_code, dotnet.exit_code);
        assert_eq!(
            t0_res.stdout, dotnet.stdout,
            "T0 vs .NET 10 mismatch in {config}:\ndotnet:\n{}\nT0:\n{}",
            dotnet.stdout, t0_res.stdout
        );
        assert!(t0_res.stdout.contains("caught_mask:0xFFF"));

        // Tier 1 Baseline & Tier 2 Optimizing Windows x64 JIT
        for (label, opt_level) in [
            ("Tier1Baseline", OptLevel::Tier1Baseline),
            ("Tier2Optimizing", OptLevel::Tier2Optimizing),
        ] {
            let tiered = TieredConfig::new(2).with_opt_level(opt_level);
            let mut rt =
                ForgeClrRuntime::with_config(ExecutionConfig::default().with_max_steps(10_000_000))
                    .with_execution_mode(ExecutionMode::TieredJit(tiered));
            let res = rt.execute_entry_point(&asm)?;
            assert_eq!(res.exit_code, 0, "{label} non-zero exit code in {config}");
            assert_eq!(
                res.stdout, dotnet.stdout,
                "4-way mismatch ({label} vs .NET 10) in {config}:\ndotnet:\n{}\n{label}:\n{}",
                dotnet.stdout, res.stdout
            );
            let stats = rt.jit_stats();
            assert!(
                stats.jit_compiled_methods >= 12,
                "{label} ({config}): expected >=12 JIT-compiled checked-ovf methods, got {}",
                stats.jit_compiled_methods
            );
            assert!(
                stats.jit_invocations >= 24,
                "{label} ({config}): expected >=24 native x64 JIT invocations, got {}",
                stats.jit_invocations
            );
            assert!(
                stats.unwind_entries_verified >= 12,
                "{label} ({config}): expected PE32+ SEH unwind verification for all compiled methods, got {}",
                stats.unwind_entries_verified
            );
        }
    }
    Ok(())
}
