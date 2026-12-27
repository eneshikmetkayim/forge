//! Automated `.NET 10 LTS` vs `ForgeCLR` differential test suite for Phase 18A:
//!
//! 1. `subr_diff_01_loopback_tcp_and_uri`: Real multi-threaded `127.0.0.1:0`
//!    `TcpListener` + `TcpClient` + `NetworkStream` exchanging framed
//!    `BinaryWriter`/`BinaryReader` messages (server on `Task.Run`, client on main thread,
//!    plus `AcceptTcpClientAsync`/`ConnectAsync`), paired with RFC 3986 `System.Uri` &
//!    `System.UriBuilder` parsing, escaping, equality, and `UriFormatException` parity.
//! 2. `subr_diff_02_filestream_binary_reader_writer`: `FileStream` + `BinaryWriter` /
//!    `BinaryReader` round-trip in an isolated temp file (cleaned up in `finally`) covering
//!    all primitive types, 7-bit-length-prefixed UTF-8 strings (including >128-byte and
//!    multi-byte Unicode), `Seek`/`Position`/`Length`/`SetLength`, `EndOfStreamException`,
//!    `FileNotFoundException`, and `IOException` parity.
//! 3. `subr_diff_03_reflection_members_activator_and_custom_attributes`: Custom
//!    `[Route("/api/items", Order = 2)]` and `[Column("unit_price", Required = true)]`
//!    attributes on classes, methods, properties, and fields decoded from `ECMA-335` `0x0C`
//!    `CustomAttribute` blobs and instantiated via `GetCustomAttributes`/`IsDefined`, plus
//!    `Activator.CreateInstance`, `ConstructorInfo.Invoke`, `PropertyInfo.GetValue`/`SetValue`,
//!    and `FieldInfo.GetValue`/`SetValue` (instance & static).
//!
//! Every test compiles real `net10.0` C# programs in BOTH `Debug` and `Release`
//! configurations using Microsoft's `.NET 10` SDK and asserts exact stdout and exit-code
//! equivalence against Microsoft `.NET 10 LTS` (both in-process and `forge-run` CLI).

#![forbid(unsafe_code)]

use std::error::Error;

use forge_differential::{BuildConfiguration, DifferentialRunner};

const SUBR_DIFF_01_CS: &str = r#"using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

namespace Phase18ALoopbackTcpUriDiff01
{
    public static class Program
    {
        public static int Main()
        {
            // 1. IPAddress & IPEndPoint basics
            IPAddress loopback = IPAddress.Loopback;
            IPAddress any = IPAddress.Any;
            IPAddress parsed = IPAddress.Parse("127.0.0.1");
            IPEndPoint sampleEp = new IPEndPoint(parsed, 9090);
            Console.WriteLine("net-addr:" + loopback.ToString() + "|" + any.ToString()
                + "|eq=" + loopback.Equals(parsed)
                + "|ep=" + sampleEp.Address.ToString() + ":" + sampleEp.Port + "=" + sampleEp.ToString());

            // 2. Multi-threaded 127.0.0.1:0 TcpListener + TcpClient + NetworkStream + BinaryWriter/BinaryReader
            TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            IPEndPoint boundEp = (IPEndPoint)listener.LocalEndpoint;
            int port = boundEp.Port;

            Task<string> serverTask = Task.Run(() =>
            {
                using (TcpClient serverClient = listener.AcceptTcpClient())
                using (NetworkStream ns = serverClient.GetStream())
                using (BinaryReader br = new BinaryReader(ns, Encoding.UTF8, true))
                using (BinaryWriter bw = new BinaryWriter(ns, Encoding.UTF8, true))
                {
                    int reqId = br.ReadInt32();
                    long ticks = br.ReadInt64();
                    double score = br.ReadDouble();
                    string msg = br.ReadString();

                    bw.Write(reqId + 100);
                    bw.Write(ticks * 2L);
                    bw.Write(score + 0.5);
                    bw.Write("ECHO:" + msg);
                    bw.Flush();
                    return "srv:" + reqId + ":" + msg;
                }
            });

            string clientSummary;
            using (TcpClient client = new TcpClient("127.0.0.1", port))
            {
                bool isConn = client.Connected;
                using (NetworkStream ns = client.GetStream())
                using (BinaryWriter bw = new BinaryWriter(ns, Encoding.UTF8, true))
                using (BinaryReader br = new BinaryReader(ns, Encoding.UTF8, true))
                {
                    bw.Write(42);
                    bw.Write(9000000001L);
                    bw.Write(3.25);
                    bw.Write("Merhaba FORGE! Kayım 2026");
                    bw.Flush();

                    int rId = br.ReadInt32();
                    long rTicks = br.ReadInt64();
                    double rScore = br.ReadDouble();
                    string rMsg = br.ReadString();
                    clientSummary = "cli:conn=" + isConn + "|" + rId + "|" + rTicks + "|" + rScore + "|" + rMsg;
                }
            }
            string serverSummary = serverTask.Result;
            listener.Stop();
            listener.Dispose();
            Console.WriteLine("tcp-sync:portOk=" + (port > 0) + "|host=" + boundEp.Address.ToString()
                + "|" + serverSummary + "|" + clientSummary);

            // 3. Async AcceptTcpClientAsync + ConnectAsync over 127.0.0.1:0
            TcpListener asyncListener = new TcpListener(IPAddress.Loopback, 0);
            asyncListener.Start();
            int asyncPort = ((IPEndPoint)asyncListener.LocalEndpoint).Port;
            Task<TcpClient> acceptTask = asyncListener.AcceptTcpClientAsync();
            using (TcpClient asyncClient = new TcpClient())
            {
                asyncClient.ConnectAsync("127.0.0.1", asyncPort).Wait();
                using (TcpClient accepted = acceptTask.Result)
                using (NetworkStream clientNs = asyncClient.GetStream())
                using (NetworkStream serverNs = accepted.GetStream())
                {
                    byte[] ping = Encoding.UTF8.GetBytes("PING-ASYNC");
                    clientNs.Write(ping, 0, ping.Length);
                    byte[] buf = new byte[32];
                    int n = serverNs.Read(buf, 0, buf.Length);
                    string got = Encoding.UTF8.GetString(buf, 0, n);
                    Console.WriteLine("tcp-async:ok=" + (asyncPort > 0) + "|conn=" + asyncClient.Connected + "|msg=" + got);
                }
            }
            asyncListener.Stop();

            // 4. RFC 3986 System.Uri & System.UriBuilder + UriFormatException parity
            Uri u1 = new Uri("https://EXAMPLE.COM:443/api/v1/../v2/items?q=hello%20world&tag=clr#sec1");
            Uri u2 = new Uri("https://example.com/api/v2/items?q=hello%20world&tag=clr#other");
            Uri u3 = new Uri("http://127.0.0.1:8080/status?ok=1");
            bool tryOk = Uri.TryCreate("http://localhost/health", UriKind.Absolute, out Uri uTry);
            bool tryBad = Uri.TryCreate(":::bad-uri:::", UriKind.Absolute, out Uri uBad);

            string rawText = "hello world & Kayım=100% /a+b~_.-";
            string escaped = Uri.EscapeDataString(rawText);
            string unescaped = Uri.UnescapeDataString(escaped);

            UriBuilder ub = new UriBuilder("https", "api.forge.local", 8443, "/v1/jobs");
            ub.Query = "limit=10";
            ub.Fragment = "top";
            Uri built = ub.Uri;

            int uriExMask = 0;
            try { Uri _ = new Uri("not a valid uri"); } catch (UriFormatException) { uriExMask |= 1 << 0; }
            try { Uri _ = new Uri("http://example.com:99999/bad"); } catch (UriFormatException) { uriExMask |= 1 << 1; }
            try { Uri _ = new Uri((string)null); } catch (ArgumentNullException) { uriExMask |= 1 << 2; }

            Console.WriteLine("uri-1:" + u1.Scheme + "|" + u1.Host + "|" + u1.Port + "|" + u1.IsDefaultPort
                + "|" + u1.AbsolutePath + "|" + u1.Query + "|" + u1.Fragment
                + "|" + u1.PathAndQuery + "|" + u1.AbsoluteUri + "|eq=" + u1.Equals(u2));
            Console.WriteLine("uri-2:" + u3.Host + ":" + u3.Port + "|def=" + u3.IsDefaultPort
                + "|try=" + tryOk + ":" + uTry.AbsoluteUri + "," + tryBad + ":" + (uBad == null)
                + "|esc=" + escaped + "|rt=" + (unescaped == rawText)
                + "|ub=" + built.AbsoluteUri + "|ex=" + uriExMask);
            return 0;
        }
    }
}
"#;

const SUBR_DIFF_02_CS: &str = r#"using System;
using System.IO;
using System.Text;

namespace Phase18AFileStreamBinaryDiff02
{
    public static class Program
    {
        public static int Main()
        {
            string path = Path.Combine(Path.GetTempPath(), "forge_p18a_fs_" + Guid.NewGuid().ToString("N") + ".bin");
            string missingPath = Path.Combine(Path.GetTempPath(), "forge_p18a_missing_" + Guid.NewGuid().ToString("N") + ".bin");
            try
            {
                string longStr = new string('K', 160) + "-Kayım-şğiüöç";
                byte[] rawPayload = new byte[] { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02 };

                long writtenLen;
                long posAfterWrite;
                using (FileStream fs = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite))
                using (BinaryWriter bw = new BinaryWriter(fs, Encoding.UTF8, true))
                {
                    bw.Write(true);
                    bw.Write(false);
                    bw.Write((byte)251);
                    bw.Write((sbyte)-42);
                    bw.Write((short)-12345);
                    bw.Write((ushort)54321);
                    bw.Write(-987654321);
                    bw.Write(3000000000U);
                    bw.Write(-900000000012345L);
                    bw.Write(18000000000123456UL);
                    bw.Write(1.5f);
                    bw.Write(-3.14159265358979);
                    bw.Write("");
                    bw.Write("FORGE Binary UTF-8: Kayım şğiüöç!");
                    bw.Write(longStr);
                    bw.Write(rawPayload);
                    bw.Flush();
                    posAfterWrite = fs.Position;
                    writtenLen = fs.Length;
                }

                // Append 4 more bytes using FileMode.Append
                using (FileStream fsAppend = new FileStream(path, FileMode.Append, FileAccess.Write))
                using (BinaryWriter bwAppend = new BinaryWriter(fsAppend, Encoding.UTF8, false))
                {
                    bwAppend.Write(0x11223344);
                }

                // Read back and test Seek, Position, Length, ReadBytes, and EndOfStreamException
                int exMask = 0;
                using (FileStream fsRead = new FileStream(path, FileMode.Open, FileAccess.Read))
                using (BinaryReader br = new BinaryReader(fsRead, Encoding.UTF8, false))
                {
                    long totalLen = fsRead.Length;
                    bool b1 = br.ReadBoolean();
                    bool b2 = br.ReadBoolean();
                    byte u8 = br.ReadByte();
                    sbyte i8 = br.ReadSByte();
                    short i16 = br.ReadInt16();
                    ushort u16 = br.ReadUInt16();
                    int i32 = br.ReadInt32();
                    uint u32 = br.ReadUInt32();
                    long i64 = br.ReadInt64();
                    ulong u64 = br.ReadUInt64();
                    float f32 = br.ReadSingle();
                    double f64 = br.ReadDouble();
                    string sEmpty = br.ReadString();
                    string sUni = br.ReadString();
                    string sLong = br.ReadString();
                    byte[] gotRaw = br.ReadBytes(rawPayload.Length);
                    int tailInt = br.ReadInt32();
                    long posAtEnd = fsRead.Position;

                    // Seek back 4 bytes from end and re-read tailInt
                    long seekPos = fsRead.Seek(-4, SeekOrigin.End);
                    int tailAgain = br.ReadInt32();

                    // Truncated read past EOF must throw EndOfStreamException
                    try
                    {
                        br.ReadInt32();
                    }
                    catch (EndOfStreamException)
                    {
                        exMask |= 1 << 0;
                    }

                    // Partial ReadBytes past EOF returns empty array (no exception)
                    byte[] eofBytes = br.ReadBytes(8);

                    Console.WriteLine("bin-prims:" + b1 + "," + b2 + "," + u8 + "," + i8
                        + "|" + i16 + "," + u16 + "|" + i32 + "," + u32
                        + "|" + i64 + "," + u64 + "|" + f32 + "|" + f64);
                    Console.WriteLine("bin-str:empty=" + sEmpty.Length + "|uni=" + sUni
                        + "|longOk=" + (sLong == longStr) + ":" + sLong.Length
                        + "|raw=" + Convert.ToHexString(gotRaw)
                        + "|tail=" + tailInt + ":" + tailAgain
                        + "|len=" + writtenLen + ":" + posAfterWrite + ":" + totalLen + ":" + posAtEnd + ":" + seekPos
                        + "|eofLen=" + eofBytes.Length);
                }

                // FileMode.CreateNew on existing file -> IOException
                try
                {
                    using (FileStream _ = new FileStream(path, FileMode.CreateNew, FileAccess.Write)) { }
                }
                catch (IOException)
                {
                    exMask |= 1 << 1;
                }

                // FileMode.Open on missing file -> FileNotFoundException
                try
                {
                    using (FileStream _ = new FileStream(missingPath, FileMode.Open, FileAccess.Read)) { }
                }
                catch (FileNotFoundException)
                {
                    exMask |= 1 << 2;
                }

                // FileMode.Truncate + SetLength check
                using (FileStream fsTrunc = new FileStream(path, FileMode.Truncate, FileAccess.ReadWrite))
                {
                    long afterTrunc = fsTrunc.Length;
                    fsTrunc.SetLength(12);
                    long afterSetLen = fsTrunc.Length;
                    Console.WriteLine("fs-trunc:" + afterTrunc + "->" + afterSetLen + "|ex=" + exMask);
                }
            }
            finally
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            return 0;
        }
    }
}
"#;

const SUBR_DIFF_03_CS: &str = r#"using System;
using System.Reflection;

namespace Phase18AReflectionAttrsDiff03
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = false)]
    public sealed class RouteAttribute : Attribute
    {
        public string Template { get; }
        public int Order { get; set; }

        public RouteAttribute(string template)
        {
            Template = template;
        }
    }

    [AttributeUsage(AttributeTargets.Property | AttributeTargets.Field, AllowMultiple = false)]
    public sealed class ColumnAttribute : Attribute
    {
        public string ColumnName { get; }
        public bool Required { get; set; }
        public int MaxLen;

        public ColumnAttribute(string columnName)
        {
            ColumnName = columnName;
        }
    }

    [Route("/api/items", Order = 2)]
    public class ItemModel
    {
        public static int GlobalCounter = 7;

        [Column("sku_code", Required = false, MaxLen = 16)]
        public string Sku;

        [Column("unit_price", Required = true, MaxLen = 32)]
        public double Price { get; set; }

        public string Title { get; set; }

        public ItemModel()
        {
            Sku = "DEFAULT";
            Title = "Untitled";
            Price = 1.0;
        }

        public ItemModel(string title, double price)
        {
            Sku = "CTOR-" + title;
            Title = title;
            Price = price;
        }

        [Route("/api/items/detail", Order = 5)]
        public string Describe(string prefix)
        {
            return prefix + ":" + Sku + ":" + Title + ":" + Price;
        }
    }

    public static class Program
    {
        public static int Main()
        {
            Type t = typeof(ItemModel);

            // 1. Class-level CustomAttribute decoding (constructor arg + named property)
            bool hasRouteOnClass = t.IsDefined(typeof(RouteAttribute), false);
            bool hasColOnClass = t.IsDefined(typeof(ColumnAttribute), false);
            object[] classAttrs = t.GetCustomAttributes(typeof(RouteAttribute), false);
            RouteAttribute clsRoute = (RouteAttribute)classAttrs[0];
            Console.WriteLine("attr-cls:" + hasRouteOnClass + "," + hasColOnClass
                + "|cnt=" + classAttrs.Length
                + "|tpl=" + clsRoute.Template + "|ord=" + clsRoute.Order);

            // 2. Method-level CustomAttribute decoding
            MethodInfo descMethod = t.GetMethod("Describe");
            bool hasRouteOnMethod = descMethod.IsDefined(typeof(RouteAttribute), false);
            object[] methAttrs = descMethod.GetCustomAttributes(typeof(RouteAttribute), false);
            RouteAttribute methRoute = (RouteAttribute)methAttrs[0];
            Console.WriteLine("attr-meth:" + hasRouteOnMethod + "|cnt=" + methAttrs.Length
                + "|tpl=" + methRoute.Template + "|ord=" + methRoute.Order);

            // 3. PropertyInfo & FieldInfo CustomAttributes (named property + named field!) + metadata
            PropertyInfo priceProp = t.GetProperty("Price");
            bool hasColOnProp = priceProp.IsDefined(typeof(ColumnAttribute), false);
            ColumnAttribute propCol = (ColumnAttribute)priceProp.GetCustomAttributes(typeof(ColumnAttribute), false)[0];

            FieldInfo skuField = t.GetField("Sku");
            bool hasColOnField = skuField.IsDefined(typeof(ColumnAttribute), false);
            ColumnAttribute fieldCol = (ColumnAttribute)skuField.GetCustomAttributes(typeof(ColumnAttribute), false)[0];

            FieldInfo counterField = t.GetField("GlobalCounter");

            Console.WriteLine("attr-members:prop=" + hasColOnProp + ":" + propCol.ColumnName
                + ":" + propCol.Required + ":" + propCol.MaxLen
                + "|field=" + hasColOnField + ":" + fieldCol.ColumnName
                + ":" + fieldCol.Required + ":" + fieldCol.MaxLen);
            Console.WriteLine("meta:prop=" + priceProp.Name + ":" + priceProp.PropertyType.FullName
                + ":" + priceProp.CanRead + ":" + priceProp.CanWrite
                + "|sku=" + skuField.Name + ":" + skuField.FieldType.FullName + ":" + skuField.IsStatic + ":" + skuField.IsPublic
                + "|ctr=" + counterField.Name + ":" + counterField.FieldType.FullName + ":" + counterField.IsStatic + ":" + counterField.IsPublic);

            // 4. Activator.CreateInstance (parameterless + parameterized) & ConstructorInfo.Invoke
            object inst0 = Activator.CreateInstance(t);
            object inst1 = Activator.CreateInstance(t, new object[] { "Alpha", 12.5 });
            ConstructorInfo[] allCtors = t.GetConstructors();
            ConstructorInfo ctor2 = t.GetConstructor(new Type[] { typeof(string), typeof(double) });
            object inst2 = ctor2.Invoke(new object[] { "Beta", 25.0 });

            // 5. PropertyInfo.GetValue/SetValue & FieldInfo.GetValue/SetValue (instance + static)
            priceProp.SetValue(inst0, 99.25);
            skuField.SetValue(inst0, "SKU-99");
            object pVal0 = priceProp.GetValue(inst0);
            object sVal0 = skuField.GetValue(inst0);

            object oldGlobal = counterField.GetValue(null);
            counterField.SetValue(null, 42);
            object newGlobal = counterField.GetValue(null);

            string d0 = (string)descMethod.Invoke(inst0, new object[] { "A" });
            string d1 = (string)descMethod.Invoke(inst1, new object[] { "B" });
            string d2 = (string)descMethod.Invoke(inst2, new object[] { "C" });

            Console.WriteLine("act-ctor:ctors=" + allCtors.Length
                + "|p0=" + pVal0 + "|s0=" + sVal0
                + "|static=" + oldGlobal + "->" + newGlobal);
            Console.WriteLine("inv:" + d0 + "|" + d1 + "|" + d2);
            return 0;
        }
    }
}
"#;

#[test]
fn subr_diff_01_loopback_tcp_and_uri() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("Phase18ALoopbackTcpUriDiff01", SUBR_DIFF_01_CS, cfg)?;
        assert!(
            outcome.matched,
            "subr_diff_01 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
fn subr_diff_02_filestream_binary_reader_writer() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("Phase18AFileStreamBinaryDiff02", SUBR_DIFF_02_CS, cfg)?;
        assert!(
            outcome.matched,
            "subr_diff_02 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
fn subr_diff_03_reflection_members_activator_and_custom_attributes() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let outcome =
            runner.compare_csharp_source("Phase18AReflectionAttrsDiff03", SUBR_DIFF_03_CS, cfg)?;
        assert!(
            outcome.matched,
            "subr_diff_03 ({cfg}) mismatch:\n.NET 10 exit={} stdout:\n{}\nForgeCLR exit={} stdout:\n{}\nCLI exit={:?} stdout={:?} stderr={:?}",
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
