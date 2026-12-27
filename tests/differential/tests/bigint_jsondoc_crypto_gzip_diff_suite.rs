//! Automated `.NET 10 LTS` vs `ForgeCLR` differential test suite for Phase 17B:
//!
//! 1. `System.Numerics.BigInteger`: 256-bit+ arbitrary-precision arithmetic, `Pow`, `ModPow`
//!    (RSA-style modular exponentiation), `GreatestCommonDivisor`, `DivRem`, bitwise shifts &
//!    masking, `ToByteArray`, negative numbers, `DivideByZeroException` & `FormatException`
//!    parity.
//! 2. `System.Text.Json.JsonDocument` / `JsonElement` DOM (`Parse`, `RootElement`, `Dispose`,
//!    `ValueKind`, `GetProperty`, `TryGetProperty`, `EnumerateArray`, `EnumerateObject`,
//!    `GetRawText`, `KeyNotFoundException`, `JsonException`) + `System.Security.Cryptography`
//!    (`SHA256`, `HMACSHA256`, `CryptographicOperations.FixedTimeEquals`,
//!    `RandomNumberGenerator`) + `System.Random` (`Next`, `NextDouble`, `NextBytes`, seeded
//!    determinism, `ArgumentOutOfRangeException`).
//! 3. Pure-safe RFC 1951/1952 `System.IO.Compression.GZipStream` & `DeflateStream`: compress ->
//!    `MemoryStream` -> decompress round-trips (repetitive text + UTF-8 multi-byte Turkish text +
//!    empty payload + `StreamWriter`/`StreamReader` + `CopyTo` + decompressing a pre-encoded real
//!    `.NET 10` dynamic-Huffman `BTYPE=2` `GZip` Base64 payload + corrupt CRC32
//!    `InvalidDataException` parity + bidirectional ForgeCLR-compressed -> `.NET 10`-decompressed
//!    verification).
//!
//! Every test compiles real `net10.0` C# programs in BOTH `Debug` and `Release`
//! configurations using Microsoft's `.NET 10` SDK and asserts exact stdout and exit-code
//! equivalence against Microsoft `.NET 10 LTS` (both in-process and `forge-run` CLI).

#![forbid(unsafe_code)]

use std::error::Error;

use forge_differential::{BuildConfiguration, DifferentialRunner};

const BJCG_DIFF_01_CS: &str = r#"using System;
using System.Numerics;

namespace Phase17BBigIntDiff01
{
    public static class Program
    {
        public static int Main()
        {
            // 1. Constants, constructors, implicit conversions, Parse / TryParse
            BigInteger zero = BigInteger.Zero;
            BigInteger one = BigInteger.One;
            BigInteger minusOne = BigInteger.MinusOne;
            BigInteger fromInt = new BigInteger(-123456789);
            BigInteger fromLong = new BigInteger(9_223_372_036_854_775_000L);
            BigInteger impInt = 42;
            BigInteger impLong = -9_000_000_000_000L;
            bool tpOk = BigInteger.TryParse("  -987654321098765432109876543210  ", out BigInteger tpVal);
            bool tpBad = BigInteger.TryParse("123abc", out BigInteger tpBadVal);
            Console.WriteLine("init:" + zero + "," + one + "," + minusOne
                + "|" + fromInt + "|" + fromLong + "|" + impInt + "|" + impLong
                + "|tp=" + tpOk + ":" + tpVal + "," + tpBad + ":" + tpBadVal
                + "|flags=" + zero.IsZero + "," + one.IsOne + "," + impInt.IsEven + "," + minusOne.Sign);

            // 2. Large 256-bit+ arithmetic, DivRem, negative division/remainder
            BigInteger a = BigInteger.Parse("3402823669209384634633746074317682114560000000000000000012345");
            BigInteger b = BigInteger.Parse("184467440737095516159999999999999999999");
            BigInteger sum = a + b;
            BigInteger diff = b - a;
            BigInteger prod = a * b;
            BigInteger quot = BigInteger.DivRem(a, b, out BigInteger rem);
            bool divRemCheck = (quot * b + rem) == a;

            BigInteger negDiv = (-a) / b;
            BigInteger negRem = (-a) % b;
            BigInteger absNeg = BigInteger.Abs(diff);
            Console.WriteLine("arith:" + sum + "|" + diff + "|" + prod);
            Console.WriteLine("div:" + quot + "|" + rem + "|" + divRemCheck + "|" + negDiv + "|" + negRem + "|" + (absNeg == (a - b)));

            // 3. Pow, ModPow (RSA-style 256-bit modular exponentiation), GreatestCommonDivisor
            BigInteger pow2_256 = BigInteger.Pow(2, 256);
            BigInteger p = BigInteger.Parse("115792089237316195423570985008687907853269984665640564039457584007913129639747");
            BigInteger g = BigInteger.Parse("65537");
            BigInteger exp = BigInteger.Parse("123456789012345678901234567890123456789");
            BigInteger mp1 = BigInteger.ModPow(g, exp, p);
            BigInteger mpFermat = BigInteger.ModPow(g, p - 1, p); // Fermat's Little Theorem: 1 (mod prime p)
            BigInteger mpMod1 = BigInteger.ModPow(g, 0, 1);       // .NET: 0
            BigInteger gcd1 = BigInteger.GreatestCommonDivisor(
                BigInteger.Parse("123456789012345678901234567890") * 97,
                BigInteger.Parse("987654321098765432109876543210") * 97);
            BigInteger gcdNeg = BigInteger.GreatestCommonDivisor(-48, 18);
            Console.WriteLine("nt:" + pow2_256 + "|" + mp1 + "|" + mpFermat + "|" + mpMod1 + "|" + gcd1 + "|" + gcdNeg);

            // 4. Bitwise ops & shifts (positive and negative) + ToByteArray round-trip
            BigInteger shl = BigInteger.One << 130;
            BigInteger shrPos = (shl + 7) >> 2;
            BigInteger shrNeg1 = new BigInteger(-1) >> 5;
            BigInteger shrNeg3 = new BigInteger(-3) >> 1;
            BigInteger bwAnd = new BigInteger(-5) & new BigInteger(15);
            BigInteger bwOr = new BigInteger(0xF0) | new BigInteger(0x0A);
            BigInteger bwXor = (shl + 0xAA) ^ (shl + 0x55);

            byte[] bPos = BigInteger.Parse("123456789012345678901234567890").ToByteArray();
            BigInteger rtPos = new BigInteger(bPos);
            byte[] bNeg = BigInteger.Parse("-123456789012345678901234567890").ToByteArray();
            BigInteger rtNeg = new BigInteger(bNeg);
            byte[] bEdge128 = new BigInteger(128).ToByteArray();
            byte[] bEdgeM129 = new BigInteger(-129).ToByteArray();
            Console.WriteLine("bits:" + shl + "|" + shrPos + "|" + shrNeg1 + "," + shrNeg3
                + "|" + bwAnd + "," + bwOr + "," + bwXor
                + "|ba=" + Convert.ToHexString(bPos) + ":" + (rtPos == BigInteger.Parse("123456789012345678901234567890"))
                + "|" + Convert.ToHexString(bNeg) + ":" + (rtNeg == BigInteger.Parse("-123456789012345678901234567890"))
                + "|edge=" + Convert.ToHexString(bEdge128) + "," + Convert.ToHexString(bEdgeM129));

            // 5. Exact comparisons & exceptions parity
            bool cmpAll = (a > b) && (b < a) && (a >= a) && (b <= a) && (a != b)
                && (a.CompareTo(b) > 0) && (b.CompareTo(a) < 0) && a.Equals(a);
            int exMask = 0;
            try { BigInteger _ = a / BigInteger.Zero; } catch (DivideByZeroException) { exMask |= 1 << 0; }
            try { BigInteger _ = a % BigInteger.Zero; } catch (DivideByZeroException) { exMask |= 1 << 1; }
            try { BigInteger _ = BigInteger.Parse("not-valid"); } catch (FormatException) { exMask |= 1 << 2; }
            try { BigInteger _ = BigInteger.Pow(2, -3); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 3; }
            try { BigInteger _ = BigInteger.ModPow(2, -1, 5); } catch (ArgumentOutOfRangeException) { exMask |= 1 << 4; }
            try { BigInteger _ = BigInteger.ModPow(2, 3, 0); } catch (DivideByZeroException) { exMask |= 1 << 5; }
            Console.WriteLine("cmp-ex:" + cmpAll + "|mask=" + exMask);
            return 0;
        }
    }
}
"#;

const BJCG_DIFF_02_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Phase17BJsonCryptoDiff02
{
    public static class Program
    {
        public static int Main()
        {
            // 1. JsonDocument & JsonElement DOM inspection
            string json = "{\"name\":\"FORGE\",\"version\":10,\"big\":9000000000123,\"pi\":3.14159,\"active\":true,\"beta\":false,\"extra\":null,\"tags\":[\"clr\",\"jit\",\"bcl\"],\"nested\":{\"owner\":\"Kay\\u0131m\",\"scores\":[10,20,30]}}";
            using (JsonDocument doc = JsonDocument.Parse(json))
            {
                JsonElement root = doc.RootElement;
                string name = root.GetProperty("name").GetString();
                int ver = root.GetProperty("version").GetInt32();
                long big = root.GetProperty("big").GetInt64();
                double pi = root.GetProperty("pi").GetDouble();
                bool active = root.GetProperty("active").GetBoolean();
                bool beta = root.GetProperty("beta").GetBoolean();
                JsonElement extra = root.GetProperty("extra");

                bool hasName = root.TryGetProperty("name", out JsonElement nameEl);
                bool hasMissing = root.TryGetProperty("doesNotExist", out JsonElement missEl);

                JsonElement tags = root.GetProperty("tags");
                int tagLen = tags.GetArrayLength();
                string tag1 = tags[1].GetString();
                List<string> enumTags = new List<string>();
                foreach (JsonElement item in tags.EnumerateArray())
                {
                    enumTags.Add(item.GetString());
                }

                JsonElement nested = root.GetProperty("nested");
                List<string> objProps = new List<string>();
                foreach (JsonProperty prop in nested.EnumerateObject())
                {
                    objProps.Add(prop.Name + ":" + prop.Value.ValueKind + "=" + prop.Value.GetRawText());
                }

                Console.WriteLine("json-dom:" + root.ValueKind + "|" + name + "|" + ver + "|" + big
                    + "|" + pi + "|" + active + "," + beta + "|" + extra.ValueKind + ":" + (extra.GetString() == null)
                    + "|try=" + hasName + ":" + nameEl.GetRawText() + "," + hasMissing + ":" + missEl.ValueKind
                    + "|arr=" + tagLen + ":" + tag1 + ":" + string.Join("-", enumTags)
                    + "|obj=" + string.Join(";", objProps));

                // Missing property KeyNotFoundException & malformed JsonException
                int jsonExMask = 0;
                try { root.GetProperty("missing_key"); } catch (KeyNotFoundException) { jsonExMask |= 1 << 0; }
                try { using (JsonDocument _ = JsonDocument.Parse("{bad json")) { } } catch (JsonException) { jsonExMask |= 1 << 1; }
                try { using (JsonDocument _ = JsonDocument.Parse("[1, 2,]")) { } } catch (JsonException) { jsonExMask |= 1 << 2; }
                Console.WriteLine("json-ex:" + jsonExMask);
            }

            // 2. SHA256, HMACSHA256, CryptographicOperations.FixedTimeEquals
            byte[] msg = Encoding.UTF8.GetBytes("FORGE-Phase-17B-Crypto-Check");
            byte[] shaStatic = SHA256.HashData(msg);
            byte[] shaInstance;
            using (SHA256 hasher = SHA256.Create())
            {
                shaInstance = hasher.ComputeHash(msg);
            }
            byte[] shaEmpty = SHA256.HashData(Array.Empty<byte>());

            byte[] key = Encoding.UTF8.GetBytes("super-secret-hmac-key-2026");
            byte[] hmacStatic = HMACSHA256.HashData(key, msg);
            byte[] hmacInstance;
            using (HMACSHA256 hmac = new HMACSHA256(key))
            {
                hmacInstance = hmac.ComputeHash(msg);
            }

            byte[] tampered = (byte[])hmacStatic.Clone();
            tampered[0] ^= 0x01;
            bool fteSame = CryptographicOperations.FixedTimeEquals(shaStatic, shaInstance);
            bool fteHmacSame = CryptographicOperations.FixedTimeEquals(hmacStatic, hmacInstance);
            bool fteDiff = CryptographicOperations.FixedTimeEquals(hmacStatic, tampered);
            bool fteLenDiff = CryptographicOperations.FixedTimeEquals(shaStatic, new byte[16]);

            Console.WriteLine("sha256:" + Convert.ToHexString(shaEmpty) + "|" + Convert.ToHexString(shaStatic));
            Console.WriteLine("hmac256:" + Convert.ToHexString(hmacStatic) + "|fte=" + fteSame + "," + fteHmacSame + "," + fteDiff + "," + fteLenDiff);

            // 3. RandomNumberGenerator & System.Random (seeded determinism + bounds + exceptions)
            byte[] rng1 = RandomNumberGenerator.GetBytes(32);
            byte[] rng2 = new byte[24];
            RandomNumberGenerator.Fill(rng2);
            bool rngNonZero = false;
            for (int i = 0; i < rng1.Length; i++) { if (rng1[i] != 0) rngNonZero = true; }
            bool rngFillNonZero = false;
            for (int i = 0; i < rng2.Length; i++) { if (rng2[i] != 0) rngFillNonZero = true; }

            Random r1 = new Random(1337);
            Random r2 = new Random(1337);
            bool seededMatch = true;
            bool rangeOk = true;
            for (int i = 0; i < 20; i++)
            {
                int a = r1.Next();
                int b = r2.Next();
                if (a != b || a < 0) seededMatch = false;
                int c = r1.Next(100);
                int d = r2.Next(100);
                if (c != d || c < 0 || c >= 100) rangeOk = false;
                int e = r1.Next(-50, 50);
                int f = r2.Next(-50, 50);
                if (e != f || e < -50 || e >= 50) rangeOk = false;
                double dv1 = r1.NextDouble();
                double dv2 = r2.NextDouble();
                if (dv1 != dv2 || dv1 < 0.0 || dv1 >= 1.0) rangeOk = false;
            }
            byte[] rb1 = new byte[16];
            byte[] rb2 = new byte[16];
            r1.NextBytes(rb1);
            r2.NextBytes(rb2);
            bool bytesMatch = CryptographicOperations.FixedTimeEquals(rb1, rb2);

            Random unseeded = new Random();
            int uVal = unseeded.Next(10, 20);
            int sVal = Random.Shared.Next(100, 200);
            double sDbl = Random.Shared.NextDouble();
            bool sharedOk = (uVal >= 10 && uVal < 20) && (sVal >= 100 && sVal < 200) && (sDbl >= 0.0 && sDbl < 1.0);

            int randExMask = 0;
            try { r1.Next(-1); } catch (ArgumentOutOfRangeException) { randExMask |= 1 << 0; }
            try { r1.Next(50, 10); } catch (ArgumentOutOfRangeException) { randExMask |= 1 << 1; }
            try { RandomNumberGenerator.GetBytes(-5); } catch (ArgumentOutOfRangeException) { randExMask |= 1 << 2; }

            Console.WriteLine("rng-rand:" + rng1.Length + ":" + rngNonZero + "," + rng2.Length + ":" + rngFillNonZero
                + "|det=" + seededMatch + "," + rangeOk + "," + bytesMatch
                + "|shared=" + sharedOk + "|ex=" + randExMask);
            return 0;
        }
    }
}
"#;

const BJCG_DIFF_03_CS: &str = r#"using System;
using System.IO;
using System.IO.Compression;
using System.Text;

namespace Phase17BGzipDeflateDiff03
{
    public static class Program
    {
        public static int Main()
        {
            // 1. GZipStream round-trip via StreamWriter / StreamReader (repetitive + UTF-8 Turkish text)
            string payload = "FORGE Kayım! Türkçe UTF-8 sıkıştırma: şğiüöç ŞĞİÜÖÇ! ";
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 20; i++)
            {
                sb.Append(payload);
                sb.Append(i);
                sb.Append('\n');
            }
            string fullText = sb.ToString();

            byte[] gzBytes;
            using (MemoryStream ms = new MemoryStream())
            {
                using (GZipStream gz = new GZipStream(ms, CompressionMode.Compress, true))
                using (StreamWriter sw = new StreamWriter(gz, Encoding.UTF8))
                {
                    sw.Write(fullText);
                }
                gzBytes = ms.ToArray();
            }

            string gzDecompressed;
            using (MemoryStream inMs = new MemoryStream(gzBytes))
            using (GZipStream gz = new GZipStream(inMs, CompressionMode.Decompress))
            using (StreamReader sr = new StreamReader(gz, Encoding.UTF8))
            {
                gzDecompressed = sr.ReadToEnd();
            }

            // 2. DeflateStream round-trip via CopyTo
            byte[] rawUtf8 = Encoding.UTF8.GetBytes(fullText);
            byte[] defBytes;
            using (MemoryStream outMs = new MemoryStream())
            {
                using (DeflateStream ds = new DeflateStream(outMs, CompressionMode.Compress, true))
                using (MemoryStream srcMs = new MemoryStream(rawUtf8))
                {
                    srcMs.CopyTo(ds);
                }
                defBytes = outMs.ToArray();
            }

            byte[] defOut;
            using (MemoryStream inMs = new MemoryStream(defBytes))
            using (DeflateStream ds = new DeflateStream(inMs, CompressionMode.Decompress))
            using (MemoryStream dstMs = new MemoryStream())
            {
                ds.CopyTo(dstMs);
                defOut = dstMs.ToArray();
            }
            string defDecompressed = Encoding.UTF8.GetString(defOut);

            // 3. Empty payload round-trip for both GZipStream and DeflateStream
            byte[] emptyGz;
            using (MemoryStream ms = new MemoryStream())
            {
                using (GZipStream gz = new GZipStream(ms, CompressionMode.Compress, true))
                {
                    gz.Flush();
                }
                emptyGz = ms.ToArray();
            }
            byte[] emptyGzOut;
            using (MemoryStream inMs = new MemoryStream(emptyGz))
            using (GZipStream gz = new GZipStream(inMs, CompressionMode.Decompress))
            using (MemoryStream dstMs = new MemoryStream())
            {
                gz.CopyTo(dstMs);
                emptyGzOut = dstMs.ToArray();
            }

            byte[] emptyDef;
            using (MemoryStream ms = new MemoryStream())
            {
                using (DeflateStream ds = new DeflateStream(ms, CompressionMode.Compress, true))
                {
                }
                emptyDef = ms.ToArray();
            }
            byte[] emptyDefOut;
            using (MemoryStream inMs = new MemoryStream(emptyDef))
            using (DeflateStream ds = new DeflateStream(inMs, CompressionMode.Decompress))
            using (MemoryStream dstMs = new MemoryStream())
            {
                ds.CopyTo(dstMs);
                emptyDefOut = dstMs.ToArray();
            }

            // 4. Decompress pre-encoded real .NET 10 dynamic-Huffman (BTYPE=2) GZip Base64 payload
            string dotnetDynamicB64 = "H4sIAAAAAAAEAK3WXUoDMRDA8avkAguZybfQF8EP8EHxAsvYpjawuy12W1zx8Cru5AKZt0Dg/zS/ZO6fXx/u1MuBzllBuFW7ZaKxbNXjZb8faVLX/FH2ZUtzOU7qRMtwpN2NKnMeO91dabjkje7m/DlvaDgdqH/LM/XvNI7U7/Lwe86ncxmOU//1d/FESxl7DWis8yEm9f2fgjVlQnsL11aw7S2ztgCgPWY5ZmN7zHEsuvaYX2OI2B4LHHOpPRY5lnx7LPGUGSMwsrrOrAQAFmC1AAFgA9YKIABWYKOAAmAGDgQYADtwTsABMASXBCAAS/AoIAGYgvcCFIAtBC1gAXV9cwUsIFsIQeI7YAsRBCwgW4hOwAKyhRgFLCBbSChgAdlC8gIWsP4KAi2WYARYYYUgoMroui8IqDLsAJyAKoN1YxBQZUxdGSTWLHaAXkCVcXVpaFD1Ax3Nm6QZCwAA";
            byte[] dotnetGz = Convert.FromBase64String(dotnetDynamicB64);
            string dotnetText;
            using (MemoryStream inMs = new MemoryStream(dotnetGz))
            using (GZipStream gz = new GZipStream(inMs, CompressionMode.Decompress))
            using (StreamReader sr = new StreamReader(gz, Encoding.UTF8))
            {
                dotnetText = sr.ReadToEnd();
            }

            // 5. Corrupt CRC32 and corrupt header InvalidDataException parity
            byte[] corruptCrc = (byte[])dotnetGz.Clone();
            corruptCrc[corruptCrc.Length - 5] ^= 0xFF;
            int exMask = 0;
            try
            {
                using (MemoryStream inMs = new MemoryStream(corruptCrc))
                using (GZipStream gz = new GZipStream(inMs, CompressionMode.Decompress))
                using (MemoryStream dstMs = new MemoryStream())
                {
                    gz.CopyTo(dstMs);
                }
            }
            catch (InvalidDataException)
            {
                exMask |= 1 << 0;
            }

            byte[] corruptHeader = new byte[] { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11 };
            try
            {
                using (MemoryStream inMs = new MemoryStream(corruptHeader))
                using (GZipStream gz = new GZipStream(inMs, CompressionMode.Decompress))
                {
                    byte[] tmp = new byte[16];
                    gz.Read(tmp, 0, tmp.Length);
                }
            }
            catch (InvalidDataException)
            {
                exMask |= 1 << 1;
            }

            Console.WriteLine("gzip-rt:" + (gzDecompressed == fullText) + ":" + (gzBytes.Length < rawUtf8.Length)
                + "|def-rt:" + (defDecompressed == fullText) + ":" + (defBytes.Length < rawUtf8.Length)
                + "|empty:" + emptyGzOut.Length + "," + emptyDefOut.Length
                + "|dotnet-dyn:" + dotnetText.Length + ":" + dotnetText.StartsWith("FORGE Phase 17B dynamic Huffman") + ":" + dotnetText.EndsWith("0123456789")
                + "|ex:" + exMask);
            return 0;
        }
    }
}
"#;

const BJCG_BIDIR_COMPRESS_CS: &str = r#"using System;
using System.IO;
using System.IO.Compression;
using System.Text;

namespace Phase17BBidirCompress
{
    public static class Program
    {
        public static int Main()
        {
            string payload = "FORGE->DOTNET10 bidirectional GZip & Deflate check! Kayım 2026! " + new string('A', 64);
            byte[] raw = Encoding.UTF8.GetBytes(payload);

            byte[] gzBytes;
            using (MemoryStream ms = new MemoryStream())
            {
                using (GZipStream gz = new GZipStream(ms, CompressionMode.Compress, true))
                {
                    gz.Write(raw, 0, raw.Length);
                }
                gzBytes = ms.ToArray();
            }

            byte[] defBytes;
            using (MemoryStream ms = new MemoryStream())
            {
                using (DeflateStream ds = new DeflateStream(ms, CompressionMode.Compress, true))
                {
                    ds.Write(raw, 0, raw.Length);
                }
                defBytes = ms.ToArray();
            }

            Console.WriteLine(Convert.ToBase64String(gzBytes));
            Console.WriteLine(Convert.ToBase64String(defBytes));
            return 0;
        }
    }
}
"#;

#[test]
fn bjcg_diff_01_biginteger_arithmetic_modpow_gcd() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("Phase17BBigIntDiff01", BJCG_DIFF_01_CS, cfg)?;
        assert!(
            outcome.matched,
            "bjcg_diff_01 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
fn bjcg_diff_02_jsondocument_dom_and_crypto_sha256_hmac() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("Phase17BJsonCryptoDiff02", BJCG_DIFF_02_CS, cfg)?;
        assert!(
            outcome.matched,
            "bjcg_diff_02 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
fn bjcg_diff_03_gzip_and_deflate_streams_roundtrip() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("Phase17BGzipDeflateDiff03", BJCG_DIFF_03_CS, cfg)?;
        assert!(
            outcome.matched,
            "bjcg_diff_03 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
            outcome.dotnet_exit_code,
            outcome.dotnet_stdout,
            outcome.forge_exit_code,
            outcome.forge_stdout,
            outcome.forge_cli_exit_code,
            outcome.forge_cli_stdout,
            outcome.forge_cli_stderr
        );
    }

    // Bidirectional interoperability test: ForgeCLR compresses GZip & Deflate streams, then
    // Microsoft `.NET 10` natively decompresses ForgeCLR's exact output bytes!
    let compiled_comp = runner.compile_csharp_source(
        "Phase17BBidirCompress",
        BJCG_BIDIR_COMPRESS_CS,
        BuildConfiguration::Release,
    )?;
    let forge_comp = runner.run_forge_in_process(compiled_comp.dll_path())?;
    assert_eq!(forge_comp.exit_code, 0);
    let lines: Vec<&str> = forge_comp.stdout.lines().map(str::trim).collect();
    assert_eq!(
        lines.len(),
        2,
        "expected GZip and Deflate Base64 lines from ForgeCLR, got: {lines:?}"
    );
    let forge_gz_b64 = lines[0];
    let forge_def_b64 = lines[1];

    let dotnet_verify_cs = format!(
        r#"using System;
using System.IO;
using System.IO.Compression;
using System.Text;

namespace Phase17BBidirVerifyDotnet
{{
    public static class Program
    {{
        public static int Main()
        {{
            byte[] gz = Convert.FromBase64String("{forge_gz_b64}");
            byte[] df = Convert.FromBase64String("{forge_def_b64}");
            string expected = "FORGE->DOTNET10 bidirectional GZip & Deflate check! Kayım 2026! " + new string('A', 64);

            string gzOut;
            using (MemoryStream ms = new MemoryStream(gz))
            using (GZipStream s = new GZipStream(ms, CompressionMode.Decompress))
            using (StreamReader sr = new StreamReader(s, Encoding.UTF8))
            {{
                gzOut = sr.ReadToEnd();
            }}

            string dfOut;
            using (MemoryStream ms = new MemoryStream(df))
            using (DeflateStream s = new DeflateStream(ms, CompressionMode.Decompress))
            using (StreamReader sr = new StreamReader(s, Encoding.UTF8))
            {{
                dfOut = sr.ReadToEnd();
            }}

            Console.WriteLine("bidir:" + (gzOut == expected) + "," + (dfOut == expected));
            return (gzOut == expected && dfOut == expected) ? 0 : 1;
        }}
    }}
}}
"#
    );
    let compiled_verify = runner.compile_csharp_source(
        "Phase17BBidirVerifyDotnet",
        &dotnet_verify_cs,
        BuildConfiguration::Release,
    )?;
    let dotnet_verify = runner.run_dotnet(compiled_verify.dll_path())?;
    assert_eq!(
        dotnet_verify.exit_code, 0,
        ".NET 10 failed to decompress ForgeCLR-produced GZip/Deflate streams: stdout={:?} stderr={:?}",
        dotnet_verify.stdout, dotnet_verify.stderr
    );
    assert_eq!(dotnet_verify.stdout.trim(), "bidir:True,True");
    Ok(())
}
