//! Automated `.NET 10 LTS` vs `ForgeCLR` Debug + Release differential test suite for
//! Phase 33D:
//!
//! 1. `jit_u16_char_array_bce_4way_diff`: 4-way (`.NET 10 == T0 == T1 == T2`, Debug + Release)
//!    on hot `char[]` and `ushort[]` loops (ASCII uppercase transform + UTF-16 FNV-1a checksum
//!    covering high UTF-16 code units `0x8000..=0xFFFF` to prove unsigned `movzx r32, word`
//!    zero-extension and 16-bit `mov word` store encoding), asserting `bounds_checks_eliminated > 0`,
//!    `array_views_hoisted > 0`, W^X `PAGE_EXECUTE_READ`, Windows SEH registration, negative BCE
//!    soundness, and `IndexOutOfRangeException`/`NullReferenceException` traps.
//! 2. `base64url_rune_guidv7_diff`: Debug + Release `.NET 10` differential parity for
//!    `System.Buffers.Text.Base64Url`, `System.Text.Rune` + `string.EnumerateRunes()`, and
//!    `System.Guid.CreateVersion7()` / `Guid.CreateVersion7(DateTimeOffset)`.

#![forbid(unsafe_code)]

use std::error::Error;

use forge_clr::{
    ExecutionConfig, ExecutionMode, ForgeClrRuntime, GcHeap, GcPolicy, ManagedAssembly,
    StaticStorage, TieredConfig, TypeTable, Value,
};
use forge_differential::{BuildConfiguration, DifferentialRunner};
use forge_jit::{CompileReport, JitEngine, JitFaultKind, JitRuntimeContext, JitValue, OptLevel};
use forge_metadata::Metadata;
use forge_pe::PeImage;

const JIT_U16_CHAR_ARRAY_BCE_CS: &str = r"using System;

namespace Phase33DJitU16Arrays
{
    public static class Program
    {
        public static long HotCharUpperAndChecksumU16(int n, int seed)
        {
            char[] text = new char[n];
            ushort[] weights = new ushort[n];
            for (int i = 0; i < text.Length; i++)
            {
                // Mix ASCII lowercase ('a'..'z') and high UTF-16 code units (0x8000..0xFFFF)
                // so any accidental signed 16-bit sign-extension (movsx) diverges immediately!
                int mod = i % 3;
                if (mod == 0)
                {
                    text[i] = (char)('a' + ((i + seed) % 26));
                }
                else if (mod == 1)
                {
                    text[i] = (char)(0x8000 + ((i * 257 + seed) & 0x7FFF));
                }
                else
                {
                    text[i] = (char)('0' + ((i + seed) % 10));
                }
                weights[i] = (ushort)((i * 131 + seed + 0x9000) & 0xFFFF);
            }

            // In-place ASCII lowercase -> uppercase transform on char[].
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (c >= 'a' && c <= 'z')
                {
                    // Add 0x10000 before cast to verify low-16-bit truncation on stelem.i2.
                    text[i] = (char)((c - 32) + 0x10000);
                }
            }

            // Combined unsigned UTF-16 FNV-1a checksum across both char[] and ushort[].
            ulong hash = 14695981039346656037UL;
            long unsignedSum = 0;
            for (int i = 0; i < text.Length; i++)
            {
                int ch = text[i];
                int w = weights[i];
                unsignedSum += (long)(ch + w);
                hash ^= (ulong)((ch ^ w) & 0xFFFF);
                hash *= 1099511628211UL;
            }
            return (long)hash ^ (unsignedSum << 13);
        }

        public static int PairXorSumU16(ushort[] a, ushort[] b)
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

        public static int SumInclusiveOobChar(char[] a)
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
                h = HotCharUpperAndChecksumU16(256, 0x37);
            }

            ushort[] a4 = new ushort[] { 0x8000, 0xA55A, 0xFFFE, 0xFFFF };
            ushort[] b4 = new ushort[] { 0xFFFF, 0x5AA5, 0x0001, 0x8000 };
            ushort[] b2 = new ushort[] { 0x0100, 0x0200 };
            char[] c4 = new char[] { 'A', '\u0130', '\u8001', '\uFFFF' };

            int pairOk = 0;
            for (int r = 0; r < 4; r++)
            {
                pairOk = PairXorSumU16(a4, b4);
            }

            int faultMask = 0;
            for (int r = 0; r < 4; r++)
            {
                try { _ = PairXorSumU16(a4, b2); } catch (IndexOutOfRangeException) { faultMask |= 1 << 0; }
                try
                {
                    ushort[] nullA = null;
                    _ = PairXorSumU16(nullA, b4);
                }
                catch (NullReferenceException)
                {
                    faultMask |= 1 << 1;
                }
                try
                {
                    ushort[] nullB = null;
                    _ = PairXorSumU16(a4, nullB);
                }
                catch (NullReferenceException)
                {
                    faultMask |= 1 << 2;
                }
                try { _ = SumInclusiveOobChar(c4); } catch (IndexOutOfRangeException) { faultMask |= 1 << 3; }
            }

            Console.WriteLine(h);
            Console.WriteLine(pairOk);
            Console.WriteLine(faultMask);
            return 0;
        }
    }
}
";

const BASE64URL_RUNE_GUIDV7_CS: &str = r#"using System;
using System.Buffers;
using System.Buffers.Text;
using System.Text;

namespace Phase33DBase64UrlRuneGuidV7
{
    public static class Program
    {
        private static string BytesToHex(byte[] data)
        {
            StringBuilder sb = new StringBuilder(data.Length * 2);
            for (int i = 0; i < data.Length; i++)
            {
                sb.Append(data[i].ToString("x2"));
            }
            return sb.ToString();
        }

        public static int Main()
        {
            // ---- 1. System.Buffers.Text.Base64Url ----
            byte[] emptyBytes = new byte[0];
            byte[] oneByte = new byte[] { 0x41 };
            byte[] twoBytes = new byte[] { 0x41, 0x42 };
            byte[] threeBytes = new byte[] { 0xFB, 0xFF, 0xBF }; // exercises '-' and '_' alphabet!
            byte[] bytes64 = new byte[64];
            for (int i = 0; i < 64; i++)
            {
                bytes64[i] = (byte)((i * 37 + 0xC0) & 0xFF);
            }

            string e0 = Base64Url.EncodeToString(emptyBytes);
            string e1 = Base64Url.EncodeToString(oneByte);
            string e2 = Base64Url.EncodeToString(twoBytes);
            string e3 = Base64Url.EncodeToString(threeBytes);
            string e64 = Base64Url.EncodeToString(bytes64);
            string eSpan = Base64Url.EncodeToString(new ReadOnlySpan<byte>(threeBytes));

            byte[] d0 = Base64Url.DecodeFromChars(e0);
            byte[] d1 = Base64Url.DecodeFromChars(e1);
            byte[] d2 = Base64Url.DecodeFromChars(e2);
            byte[] d3 = Base64Url.DecodeFromChars(e3.AsSpan());
            byte[] d64 = Base64Url.DecodeFromChars(e64);
            byte[] dPad = Base64Url.DecodeFromChars("QQ==");
            byte[] dWs = Base64Url.DecodeFromChars("QUJ\t\r\nD ");

            bool vEmpty = Base64Url.IsValid("");
            bool vValid = Base64Url.IsValid(e3);
            bool vSpan = Base64Url.IsValid(e64.AsSpan());
            bool vPad = Base64Url.IsValid("QQ==");
            bool vWs = Base64Url.IsValid("Q Q");
            bool vPlus = Base64Url.IsValid("a+b_");
            bool vSlash = Base64Url.IsValid("a/b_");
            bool vLen1 = Base64Url.IsValid("A");
            bool vBadPad = Base64Url.IsValid("QQ===");
            bool vNonCanon = Base64Url.IsValid("QB");
            bool vVtab = Base64Url.IsValid("Q\vQ");

            int b64FmtMask = 0;
            string[] badInputs = new string[] { "a+b_", "a/b_", "A", "QQ===", "QB", "QQ==QQ==" };
            for (int i = 0; i < badInputs.Length; i++)
            {
                try
                {
                    _ = Base64Url.DecodeFromChars(badInputs[i]);
                }
                catch (FormatException)
                {
                    b64FmtMask |= 1 << i;
                }
            }

            Console.WriteLine(
                "b64:" + e0 + "|" + e1 + "|" + e2 + "|" + e3 + "|" + (e3 == eSpan) + "|" + e64 + "|"
                + d0.Length + "," + BytesToHex(d1) + "," + BytesToHex(d2) + "," + BytesToHex(d3) + ","
                + (BytesToHex(d64) == BytesToHex(bytes64)) + "," + BytesToHex(dPad) + "," + BytesToHex(dWs) + "|"
                + vEmpty + "," + vValid + "," + vSpan + "," + vPad + "," + vWs + ","
                + vPlus + "," + vSlash + "," + vLen1 + "," + vBadPad + "," + vNonCanon + "," + vVtab + "|"
                + b64FmtMask
            );

            // ---- 2. System.Text.Rune + string.EnumerateRunes() ----
            Rune rAscii = new Rune('a');
            Rune rDigit = new Rune('7');
            Rune rSup2 = new Rune('\u00B2');
            Rune rSpace = new Rune(' ');
            Rune rTrLower = new Rune('\u00E7'); // 'ç'
            Rune rDotless = new Rune('\u0131'); // 'ı'
            Rune rDottedCap = new Rune('\u0130'); // 'İ'
            Rune rRocket = new Rune('\uD83D', '\uDE80'); // U+1F680 🚀
            Rune rClef = new Rune(0x1D11E); // U+1D11E 𝄞

            bool tcOk1 = Rune.TryCreate('Z', out Rune outZ);
            bool tcOk2 = Rune.TryCreate('\uD83D', '\uDE80', out Rune outRocket);
            bool tcBadSurr = Rune.TryCreate('\uD800', out Rune outBad1);
            bool tcBadPair = Rune.TryCreate('\uD800', 'A', out Rune outBad2);
            bool tcBadInt = Rune.TryCreate(0x110000, out Rune outBad3);

            int runeArgExMask = 0;
            try { _ = new Rune('\uD800'); } catch (ArgumentOutOfRangeException) { runeArgExMask |= 1 << 0; }
            try { _ = new Rune('\uD800', 'X'); } catch (ArgumentOutOfRangeException) { runeArgExMask |= 1 << 1; }
            try { _ = new Rune(-1); } catch (ArgumentOutOfRangeException) { runeArgExMask |= 1 << 2; }
            try { _ = new Rune(0x110000); } catch (ArgumentOutOfRangeException) { runeArgExMask |= 1 << 3; }

            byte[] utf8Buf = new byte[4];
            int rocketBytes = rRocket.EncodeToUtf8(new Span<byte>(utf8Buf));
            byte[] smallBuf = new byte[2];
            bool trySmallOk = rRocket.TryEncodeToUtf8(new Span<byte>(smallBuf), out int trySmallWritten);
            try { _ = rRocket.EncodeToUtf8(new Span<byte>(smallBuf)); } catch (ArgumentException) { runeArgExMask |= 1 << 4; }

            OperationStatus decOk = Rune.DecodeFromUtf8(new ReadOnlySpan<byte>(utf8Buf), out Rune decRocket, out int decConsumed);
            OperationStatus decEmpty = Rune.DecodeFromUtf8(ReadOnlySpan<byte>.Empty, out Rune decEmptyR, out int decEmptyC);
            OperationStatus decTrunc = Rune.DecodeFromUtf8(new byte[] { 0xF0, 0x9F }, out Rune decTruncR, out int decTruncC);
            OperationStatus decBad = Rune.DecodeFromUtf8(new byte[] { 0xE0, 0x80, 0x80 }, out Rune decBadR, out int decBadC);

            // EnumerateRunes: ASCII + Turkish BMP + astral surrogate pairs + lone surrogate replacement!
            string mixed = "Hi" + "\u00E7\u011F\u00F6\u015F\u00FC" + "\uD83D\uDE80" + "\uD834\uDD1E" + new string(new char[] { '!', '\uD800', 'Z' });
            StringBuilder enumHex = new StringBuilder();
            foreach (Rune r in mixed.EnumerateRunes())
            {
                if (enumHex.Length > 0) enumHex.Append(',');
                enumHex.Append(r.Value.ToString("X"));
            }

            Console.WriteLine(
                "rune:"
                + rAscii.Value + "," + rAscii.IsAscii + "," + rAscii.IsBmp + "," + rAscii.Plane + ","
                + rAscii.Utf8SequenceLength + "," + rAscii.Utf16SequenceLength + "|"
                + rRocket.Value + "," + rRocket.IsAscii + "," + rRocket.IsBmp + "," + rRocket.Plane + ","
                + rRocket.Utf8SequenceLength + "," + rRocket.Utf16SequenceLength + "," + (rRocket == outRocket) + ","
                + rRocket.Equals((object)outRocket) + "," + rRocket.CompareTo(rClef) + "," + rRocket.GetHashCode() + "|"
                + Rune.IsValid(0x1F680) + "," + Rune.IsValid(0xD800) + "," + Rune.IsValid(-5) + "," + Rune.IsValid(0x110000) + "|"
                + tcOk1 + ":" + outZ.Value + "," + tcOk2 + ":" + outRocket.Value + ","
                + tcBadSurr + ":" + outBad1.Value + "," + tcBadPair + ":" + outBad2.Value + "," + tcBadInt + ":" + outBad3.Value + "|"
                + Rune.IsLetter(rAscii) + "," + Rune.IsLetter(rTrLower) + "," + Rune.IsLetter(rRocket) + ","
                + Rune.IsDigit(rDigit) + "," + Rune.IsDigit(rSup2) + "," + Rune.IsWhiteSpace(rSpace) + ","
                + Rune.ToUpperInvariant(rAscii).ToString() + "," + Rune.ToUpperInvariant(rTrLower).Value.ToString("X") + ","
                + Rune.ToUpperInvariant(rDotless).Value.ToString("X") + "," + Rune.ToLowerInvariant(rDottedCap).Value.ToString("X") + ","
                + Rune.ToLowerInvariant(new Rune('Q')).ToString() + "|"
                + rocketBytes + ":" + BytesToHex(utf8Buf) + "," + trySmallOk + ":" + trySmallWritten + "|"
                + decOk + "/" + decRocket.Value.ToString("X") + "/" + decConsumed + ","
                + decEmpty + "/" + decEmptyR.Value.ToString("X") + "/" + decEmptyC + ","
                + decTrunc + "/" + decTruncR.Value.ToString("X") + "/" + decTruncC + ","
                + decBad + "/" + decBadR.Value.ToString("X") + "/" + decBadC + "|"
                + enumHex.ToString() + "|"
                + runeArgExMask
            );

            // ---- 3. System.Guid.CreateVersion7 ----
            DateTimeOffset ts1 = DateTimeOffset.FromUnixTimeMilliseconds(0x0193ABCDEF12L);
            DateTimeOffset tsEpoch = DateTimeOffset.FromUnixTimeMilliseconds(0L);
            Guid g1 = Guid.CreateVersion7(ts1);
            Guid gEpoch = Guid.CreateVersion7(tsEpoch);
            Guid gNow1 = Guid.CreateVersion7();
            Guid gNow2 = Guid.CreateVersion7();

            string s1 = g1.ToString("D");
            string sEpoch = gEpoch.ToString("D");
            string sNow1 = gNow1.ToString("D");

            bool v1PrefixOk = s1.StartsWith("0193abcd-ef12-7", StringComparison.Ordinal);
            bool v1VarOk = (s1[19] == '8' || s1[19] == '9' || s1[19] == 'a' || s1[19] == 'b');
            bool epPrefixOk = sEpoch.StartsWith("00000000-0000-7", StringComparison.Ordinal);
            bool epVarOk = (sEpoch[19] == '8' || sEpoch[19] == '9' || sEpoch[19] == 'a' || sEpoch[19] == 'b');
            bool nowOk = sNow1.Length == 36
                && sNow1[14] == '7'
                && (sNow1[19] == '8' || sNow1[19] == '9' || sNow1[19] == 'a' || sNow1[19] == 'b')
                && gNow1 != gNow2
                && gNow1.Version == 7
                && gNow1.Variant >= 8 && gNow1.Variant <= 11;

            bool negThrew = false;
            try
            {
                _ = Guid.CreateVersion7(DateTimeOffset.FromUnixTimeMilliseconds(-1L));
            }
            catch (ArgumentOutOfRangeException)
            {
                negThrew = true;
            }

            Console.WriteLine(
                "guidv7:" + v1PrefixOk + "," + v1VarOk + "," + g1.Version + "," + (g1.Variant >= 8 && g1.Variant <= 11) + "|"
                + epPrefixOk + "," + epVarOk + "," + gEpoch.Version + "|"
                + nowOk + "|" + negThrew
            );
            return 0;
        }
    }
}
"#;

fn to_jit_value(v: Value) -> Result<JitValue, Box<dyn Error>> {
    match v {
        Value::I32(x) => Ok(JitValue::I32(x)),
        Value::I64(x) => Ok(JitValue::I64(x)),
        Value::F32(b) => Ok(JitValue::F32(b)),
        Value::F64(b) => Ok(JitValue::F64(b)),
        other => Err(format!("unsupported direct JIT arg {other}").into()),
    }
}

fn from_jit_value(v: Option<JitValue>) -> Result<Option<Value>, Box<dyn Error>> {
    match v {
        None => Ok(None),
        Some(JitValue::I32(x)) => Ok(Some(Value::I32(x))),
        Some(JitValue::I64(x)) => Ok(Some(Value::I64(x))),
        Some(JitValue::F32(b)) => Ok(Some(Value::F32(b))),
        Some(JitValue::F64(b)) => Ok(Some(Value::F64(b))),
        other => Err(format!("unexpected direct JIT return {other:?}").into()),
    }
}

fn run_method_t0_t1_t2(
    assembly: &ManagedAssembly,
    method_name: &str,
    args: &[Value],
) -> Result<(Option<Value>, CompileReport, CompileReport), Box<dyn Error>> {
    let token = assembly.find_method_token(method_name)?;
    let mut rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
        .with_execution_mode(ExecutionMode::InterpreterOnly);
    let t0_val = rt.invoke_method(assembly, method_name, args)?;

    let pe = PeImage::parse(assembly.bytes())?;
    let metadata = Metadata::from_pe(&pe)?;
    let types = TypeTable::from_metadata(&metadata)?;
    let mut engine = JitEngine::new();
    let jit_args: Vec<JitValue> = args
        .iter()
        .copied()
        .map(to_jit_value)
        .collect::<Result<_, _>>()?;

    let (m1, r1) = engine.compile_assembly_method_with_level(
        &pe,
        &metadata,
        token,
        OptLevel::Tier1Baseline,
    )?;
    assert!(r1.unwind_entry_verified);
    assert!(m1.is_execute_read_only()?);

    let mut heap1 = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
    let mut statics1 = StaticStorage::default();
    let mut ctx1 = JitRuntimeContext::new(&mut heap1, &mut statics1, &[], &[])
        .with_type_table(&types)
        .with_force_collect_once(true);
    let v1 = m1.invoke_with_context(&jit_args, &mut ctx1)?;
    assert_eq!(ctx1.fault(), JitFaultKind::None);

    let (m2, r2) = engine.compile_assembly_method_with_level(
        &pe,
        &metadata,
        token,
        OptLevel::Tier2Optimizing,
    )?;
    assert!(r2.unwind_entry_verified);
    assert!(m2.is_execute_read_only()?);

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
fn jit_u16_char_array_bce_4way_diff() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("Phase33DJitU16Arrays", JIT_U16_CHAR_ARRAY_BCE_CS, cfg)?;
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
            "jit_u16 ({cfg}) Tier 0 mismatch vs .NET 10"
        );

        // 2. Direct T0 == T1 == T2 verification + OptStats BCE assertion on `char[]` & `ushort[]`!
        let (_, _, r2_hot) = run_method_t0_t1_t2(
            &assembly,
            "HotCharUpperAndChecksumU16",
            &[Value::I32(256), Value::I32(0x37)],
        )?;
        assert!(
            r2_hot.opt_stats.array_views_hoisted >= 2,
            "HotCharUpperAndChecksumU16 ({cfg}) expected >= 2 hoisted U16 views, got {:?}",
            r2_hot.opt_stats
        );
        assert!(
            r2_hot.opt_stats.bounds_checks_eliminated >= 4,
            "HotCharUpperAndChecksumU16 ({cfg}) expected >= 4 BCE eliminations on char[]/ushort[] loops, got {:?}",
            r2_hot.opt_stats
        );

        // Negative soundness on unproven accesses (`SumInclusiveOobChar` & `PairXorSumU16`).
        let pe = PeImage::parse(assembly.bytes())?;
        let metadata = Metadata::from_pe(&pe)?;
        let mut engine = JitEngine::new();
        let (m_oob, r2_oob) = engine.compile_assembly_method_with_level(
            &pe,
            &metadata,
            assembly.find_method_token("SumInclusiveOobChar")?,
            OptLevel::Tier2Optimizing,
        )?;
        assert!(r2_oob.unwind_entry_verified);
        assert!(m_oob.is_execute_read_only()?);
        assert_eq!(
            r2_oob.opt_stats.bounds_checks_eliminated, 0,
            "SumInclusiveOobChar ({cfg}) must NEVER eliminate i <= a.Length bounds check"
        );
        let (m_pair, r2_pair) = engine.compile_assembly_method_with_level(
            &pe,
            &metadata,
            assembly.find_method_token("PairXorSumU16")?,
            OptLevel::Tier2Optimizing,
        )?;
        assert!(r2_pair.unwind_entry_verified);
        assert!(m_pair.is_execute_read_only()?);
        assert_eq!(
            r2_pair.opt_stats.bounds_checks_eliminated, 1,
            "PairXorSumU16 ({cfg}) must prove a[i] ONLY and keep b[i] bounds-checked"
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
                "jit_u16 ({cfg}, {opt_level:?}) tiered stdout mismatch vs .NET 10"
            );
            let stats = tiered_rt.tiered_stats();
            assert!(
                stats.promoted_methods >= 3,
                "jit_u16 ({cfg}, {opt_level:?}) expected >= 3 promoted U16 methods, got {stats:?}"
            );
            assert!(
                stats.jit_exceptions_unwound >= 8,
                "jit_u16 ({cfg}, {opt_level:?}) expected >= 8 unwound JIT exceptions, got {stats:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn base64url_rune_guidv7_diff() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "Phase33DBase64UrlRuneGuidV7",
            BASE64URL_RUNE_GUIDV7_CS,
            cfg,
        )?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({cfg}): {}",
            dotnet.stderr
        );
        assert!(
            dotnet
                .stdout
                .contains("guidv7:True,True,7,True|True,True,7|True|True"),
            "unexpected dotnet guidv7 output ({cfg}): {}",
            dotnet.stdout
        );

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;
        let mut rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let forge = rt.execute_entry_point(&assembly)?;
        assert_eq!(forge.exit_code, dotnet.exit_code);
        assert_eq!(
            forge.stdout, dotnet.stdout,
            "base64url_rune_guidv7_diff ({cfg}) stdout mismatch vs .NET 10"
        );
    }
    Ok(())
}
