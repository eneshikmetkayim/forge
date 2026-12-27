//! Automated `.NET 10 LTS` vs `ForgeCLR` 2-Project Multi-Assembly Capstone Differential
//! Suite (`Phase 19C`):
//!
//! 1. `mac_diff_01_multi_assembly_cross_dll_oop_and_attributes`: Real 2-project `.NET 10`
//!    solution (`Capstone.Domain.csproj` class library + `Capstone.App.csproj` console app
//!    referencing `<ProjectReference Include="..\Capstone.Domain\Capstone.Domain.csproj" />`)
//!    testing cross-assembly classes, cross-assembly inheritance & virtual overrides,
//!    interfaces, custom `struct`s, generic types/methods, static fields & `.cctor`,
//!    `[CustomAttribute]` metadata across assemblies, `Assembly.GetExecutingAssembly()`, and
//!    `Type.Assembly` in BOTH `Debug` and `Release` (in-process `ForgeClrRuntime` +
//!    out-of-process `forge-run` CLI).
//! 2. `mac_diff_02_symbolic_enum_and_string_comparer_collections`: Cross-assembly user
//!    `enum` + `[Flags]` `enum` (`ToString()`, boxed `ToString()`, `$"{status}"`
//!    interpolation, unnamed fallback, `HasFlag`, `Enum.Parse` / `Enum.Parse<TEnum>`,
//!    `Enum.TryParse<TEnum>`, `Enum.GetNames` / `Enum.GetNames<TEnum>`, `Enum.GetName` /
//!    `Enum.GetName<TEnum>`, `Enum.IsDefined` / `Enum.IsDefined<TEnum>`, `ArgumentException`
//!    on invalid enum name) + `System.StringComparer` (`Ordinal`, `OrdinalIgnoreCase`) in
//!    `Dictionary<string, int>`, `HashSet<string>`, and LINQ (`Distinct`, `ToDictionary`,
//!    `ToHashSet`) in BOTH `Debug` and `Release` (in-process + `forge-run` CLI).
//! 3. `mac_diff_03_full_stack_capstone_application`: Realistic 2-project mini-application
//!    spanning `Capstone.Domain.dll` + `Capstone.App.dll` combining cross-assembly domain
//!    models, `Enum`, `StringComparer.OrdinalIgnoreCase`, `LINQ`, `decimal` totals,
//!    `JsonDocument`, `SHA256`/`HMACSHA256`, `GZipStream`, `Channel<T>` async processing,
//!    and a `127.0.0.1:0` loopback TCP verification round-trip — asserting 100% byte-for-byte
//!    stdout and exit-code parity against `.NET 10 LTS` in BOTH `Debug` and `Release`
//!    (in-process + `forge-run` CLI).

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_differential::{BuildConfiguration, DifferentialRunner};

static SOLUTION_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempSolutionDir {
    path: PathBuf,
}

impl TempSolutionDir {
    fn create(prefix: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = SOLUTION_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "forge_p19c_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempSolutionDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn verify_two_project_capstone(
    suite_name: &str,
    domain_cs: &str,
    app_cs: &str,
) -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();

    for config in BuildConfiguration::all() {
        let temp = TempSolutionDir::create(&format!("{suite_name}_{config}"))?;
        let domain_dir = temp.path().join("Capstone.Domain");
        let app_dir = temp.path().join("Capstone.App");
        let out_dir = temp.path().join("out");
        fs::create_dir_all(&domain_dir)?;
        fs::create_dir_all(&app_dir)?;

        let domain_csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Library</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>Capstone.Domain</AssemblyName>
  </PropertyGroup>
</Project>
"#;
        let app_csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AssemblyName>Capstone.App</AssemblyName>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="..\Capstone.Domain\Capstone.Domain.csproj" />
  </ItemGroup>
</Project>
"#;

        fs::write(domain_dir.join("Capstone.Domain.csproj"), domain_csproj)?;
        fs::write(domain_dir.join("Domain.cs"), domain_cs)?;
        let app_csproj_path = app_dir.join("Capstone.App.csproj");
        fs::write(&app_csproj_path, app_csproj)?;
        fs::write(app_dir.join("Program.cs"), app_cs)?;

        let build = Command::new("dotnet")
            .args(["build", "--nologo", "-c", config.as_str(), "--output"])
            .arg(&out_dir)
            .arg(&app_csproj_path)
            .output()?;
        assert!(
            build.status.success(),
            "dotnet build -c {config} failed for `{suite_name}`:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );

        let app_dll = out_dir.join("Capstone.App.dll");
        let domain_dll = out_dir.join("Capstone.Domain.dll");
        assert!(
            app_dll.is_file(),
            "missing entry assembly {}",
            app_dll.display()
        );
        assert!(
            domain_dll.is_file(),
            "missing sibling assembly {}",
            domain_dll.display()
        );

        let dotnet = runner.run_dotnet(&app_dll)?;
        assert_eq!(
            dotnet.exit_code, 0,
            ".NET 10 oracle failed for `{suite_name}` ({config}): stderr={}",
            dotnet.stderr
        );
        assert!(
            dotnet.stderr.is_empty(),
            ".NET 10 oracle produced stderr for `{suite_name}` ({config}): {}",
            dotnet.stderr
        );

        let forge = runner.run_forge_in_process(&app_dll)?;
        assert_eq!(
            forge.exit_code, dotnet.exit_code,
            "in-process exit code mismatch for `{suite_name}` ({config})"
        );
        assert_eq!(
            forge.stdout, dotnet.stdout,
            "in-process stdout mismatch for `{suite_name}` ({config})\n--- .NET 10 ---\n{}\n--- ForgeCLR ---\n{}",
            dotnet.stdout, forge.stdout
        );

        let cli = runner.run_forge_cli(&app_dll)?;
        assert!(
            cli.stderr.is_empty(),
            "forge-run CLI produced stderr for `{suite_name}` ({config}): {}",
            cli.stderr
        );
        assert_eq!(
            cli.exit_code, dotnet.exit_code,
            "forge-run CLI exit code mismatch for `{suite_name}` ({config})"
        );
        assert_eq!(
            cli.stdout, dotnet.stdout,
            "forge-run CLI stdout mismatch for `{suite_name}` ({config})\n--- .NET 10 ---\n{}\n--- forge-run ---\n{}",
            dotnet.stdout, cli.stdout
        );
    }

    Ok(())
}

const MAC_DIFF_01_DOMAIN_CS: &str = r#"using System;
using System.Reflection;

namespace Capstone.Domain
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = false)]
    public sealed class ComponentMetaAttribute : Attribute
    {
        public string Tag { get; }
        public int Revision { get; }
        public string Owner { get; set; }

        public ComponentMetaAttribute(string tag, int revision)
        {
            Tag = tag;
            Revision = revision;
            Owner = "Unassigned";
        }
    }

    public interface IReportable
    {
        string RenderSummary();
    }

    public struct MoneyAmount
    {
        public decimal Value;
        public string Currency;

        public MoneyAmount(decimal value, string currency)
        {
            Value = value;
            Currency = currency;
        }

        public MoneyAmount Add(MoneyAmount other)
        {
            return new MoneyAmount(Value + other.Value, Currency);
        }

        public override string ToString()
        {
            return Value.ToString("F2") + " " + Currency;
        }
    }

    public class EntityBase : IReportable
    {
        public static int InitializedCount;
        private static int _seq;

        static EntityBase()
        {
            InitializedCount = 7;
            _seq = 100;
        }

        public int Id { get; }
        public string Name { get; }

        public EntityBase(int id, string name)
        {
            Id = id;
            Name = name;
        }

        public static int NextSequence()
        {
            _seq += 5;
            return _seq;
        }

        public virtual string Describe()
        {
            return "Base#" + Id + ":" + Name;
        }

        public string RenderSummary()
        {
            return "[Report] " + Describe();
        }
    }

    public class Envelope<T>
    {
        public string Label { get; }
        public T Payload { get; }

        public Envelope(string label, T payload)
        {
            Label = label;
            Payload = payload;
        }

        public Envelope<TOut> Map<TOut>(Func<T, TOut> mapper)
        {
            return new Envelope<TOut>(Label + "->mapped", mapper(Payload));
        }
    }

    public static class DomainInspector
    {
        public static string GetDomainAssemblyName()
        {
            return Assembly.GetExecutingAssembly().GetName().Name;
        }
    }
}
"#;

const MAC_DIFF_01_APP_CS: &str = r#"using System;
using System.Reflection;
using Capstone.Domain;

namespace Capstone.App
{
    [ComponentMeta("invoice-entity", 3, Owner = "Billing")]
    public sealed class InvoiceEntity : EntityBase
    {
        public MoneyAmount Total { get; }

        public InvoiceEntity(int id, string name, MoneyAmount total)
            : base(id, name)
        {
            Total = total;
        }

        public override string Describe()
        {
            return "Invoice#" + Id + ":" + Name + "=" + Total.ToString();
        }

        [ComponentMeta("compute-line", 1, Owner = "Ledger")]
        public MoneyAmount ComputeWithTax(decimal tax)
        {
            return Total.Add(new MoneyAmount(tax, Total.Currency));
        }
    }

    public static class Program
    {
        public static int Main()
        {
            // 1. Static .cctor and static method across assemblies
            int initCount = EntityBase.InitializedCount;
            int seq1 = EntityBase.NextSequence();
            int seq2 = EntityBase.NextSequence();
            Console.WriteLine("cctor:" + initCount + "|seq=" + seq1 + "," + seq2);

            // 2. Cross-assembly custom struct (value-copy semantics)
            MoneyAmount m1 = new MoneyAmount(120.50m, "USD");
            MoneyAmount m2 = m1;
            m2.Value = 999.00m;
            MoneyAmount m3 = m1.Add(new MoneyAmount(19.50m, "USD"));
            Console.WriteLine("struct:" + m1.ToString() + "|" + m2.ToString() + "|" + m3.ToString());

            // 3. Cross-assembly inheritance, virtual dispatch, interface dispatch, isinst/castclass
            InvoiceEntity inv = new InvoiceEntity(42, "ForgeSub", m3);
            EntityBase asBase = inv;
            IReportable asReportable = inv;
            bool isBase = (object)inv is EntityBase;
            bool isReportable = (object)inv is IReportable;
            MoneyAmount withTax = inv.ComputeWithTax(10.00m);
            Console.WriteLine("oop:" + asBase.Describe() + "|" + asReportable.RenderSummary()
                + "|is=" + isBase + "," + isReportable + "|tax=" + withTax.ToString());

            // 4. Cross-assembly generic class and generic method
            Envelope<MoneyAmount> env1 = new Envelope<MoneyAmount>("amt", withTax);
            Envelope<string> env2 = env1.Map<string>(a => a.ToString());
            Envelope<InvoiceEntity> env3 = new Envelope<InvoiceEntity>("inv", inv);
            Console.WriteLine("gen:" + env1.Label + ":" + env1.Payload.ToString()
                + "|" + env2.Label + ":" + env2.Payload
                + "|" + env3.Payload.Describe());

            // 5. Cross-assembly custom attributes & Assembly reflection
            object[] typeAttrs = typeof(InvoiceEntity).GetCustomAttributes(typeof(ComponentMetaAttribute), false);
            ComponentMetaAttribute typeMeta = (ComponentMetaAttribute)typeAttrs[0];
            MethodInfo mi = typeof(InvoiceEntity).GetMethod("ComputeWithTax");
            object[] methodAttrs = mi.GetCustomAttributes(typeof(ComponentMetaAttribute), false);
            ComponentMetaAttribute methodMeta = (ComponentMetaAttribute)methodAttrs[0];

            string appAsm = Assembly.GetExecutingAssembly().GetName().Name;
            string domAsm = DomainInspector.GetDomainAssemblyName();
            string invTypeAsm = typeof(InvoiceEntity).Assembly.GetName().Name;
            string baseTypeAsm = typeof(EntityBase).Assembly.GetName().Name;
            Console.WriteLine("attr:" + typeMeta.Tag + ":" + typeMeta.Revision + ":" + typeMeta.Owner
                + "|" + methodMeta.Tag + ":" + methodMeta.Revision + ":" + methodMeta.Owner);
            Console.WriteLine("asm:" + appAsm + "|" + domAsm + "|" + invTypeAsm + "|" + baseTypeAsm);
            return 0;
        }
    }
}
"#;

const MAC_DIFF_02_DOMAIN_CS: &str = r#"using System;

namespace Capstone.Domain
{
    public enum OrderState
    {
        Pending = 0,
        Validated = 1,
        Running = 2,
        Completed = 5,
        Cancelled = 9
    }

    [Flags]
    public enum AccessFlags
    {
        None = 0,
        Read = 1,
        Write = 2,
        Execute = 4,
        Admin = 8
    }

    public static class EnumHelpers
    {
        public static string FormatInDomain(OrderState state, AccessFlags flags)
        {
            return $"{state}|{flags}";
        }
    }
}
"#;

const MAC_DIFF_02_APP_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Linq;
using Capstone.Domain;

namespace Capstone.App
{
    public static class Program
    {
        public static int Main()
        {
            // 1. Symbolic Enum.ToString(), boxed ToString(), interpolation, unnamed fallback, [Flags]
            OrderState running = OrderState.Running;
            object boxedCompleted = OrderState.Completed;
            OrderState unnamed = (OrderState)77;
            AccessFlags rw = AccessFlags.Read | AccessFlags.Write;
            AccessFlags rxa = AccessFlags.Read | AccessFlags.Execute | AccessFlags.Admin;
            AccessFlags unnamedFlags = (AccessFlags)17;
            Console.WriteLine("enum-fmt:" + running.ToString()
                + "|" + boxedCompleted.ToString()
                + "|" + $"{OrderState.Validated}:{OrderState.Cancelled}"
                + "|" + unnamed.ToString()
                + "|" + EnumHelpers.FormatInDomain(OrderState.Pending, rw));
            Console.WriteLine("flags:" + AccessFlags.None.ToString()
                + "|" + rw.ToString()
                + "|" + rxa.ToString()
                + "|" + unnamedFlags.ToString()
                + "|has=" + rxa.HasFlag(AccessFlags.Execute) + "," + rxa.HasFlag(AccessFlags.Write));

            // 2. Enum.Parse / Enum.Parse<TEnum> / Enum.TryParse<TEnum> / GetNames / GetName / IsDefined
            OrderState p1 = Enum.Parse<OrderState>("Running");
            OrderState p2 = Enum.Parse<OrderState>("completed", true);
            OrderState p3 = (OrderState)Enum.Parse(typeof(OrderState), "Validated");
            AccessFlags p4 = (AccessFlags)Enum.Parse(typeof(AccessFlags), "read, execute", true);

            bool tp1 = Enum.TryParse<OrderState>("Pending", out OrderState v1);
            bool tp2 = Enum.TryParse<OrderState>("running", true, out OrderState v2);
            bool tp3 = Enum.TryParse<OrderState>("NoSuchState", out OrderState v3);
            bool tp4 = Enum.TryParse<OrderState>("running", false, out OrderState v4);

            string[] stateNames = Enum.GetNames<OrderState>();
            string[] flagNames = Enum.GetNames(typeof(AccessFlags));
            string name1 = Enum.GetName<OrderState>(OrderState.Completed);
            string name2 = Enum.GetName(typeof(OrderState), OrderState.Running);
            string nameNone = Enum.GetName<OrderState>((OrderState)99);

            bool def1 = Enum.IsDefined<OrderState>(OrderState.Running);
            bool def2 = Enum.IsDefined<OrderState>((OrderState)99);
            bool def3 = Enum.IsDefined(typeof(OrderState), 5);
            bool def4 = Enum.IsDefined(typeof(OrderState), "Pending");
            bool def5 = Enum.IsDefined(typeof(OrderState), "Bogus");

            int exMask = 0;
            try { Enum.Parse<OrderState>("DoesNotExist"); } catch (ArgumentException) { exMask |= 1; }
            try { Enum.Parse<OrderState>("running", false); } catch (ArgumentException) { exMask |= 2; }

            Console.WriteLine("enum-parse:" + p1 + "," + p2 + "," + p3 + "," + p4
                + "|try=" + tp1 + ":" + v1 + "," + tp2 + ":" + v2 + "," + tp3 + ":" + v3 + "," + tp4 + ":" + v4
                + "|ex=" + exMask);
            Console.WriteLine("enum-meta:" + string.Join(",", stateNames)
                + "|" + string.Join(",", flagNames)
                + "|name=" + name1 + "," + name2 + "," + (nameNone == null)
                + "|def=" + def1 + "," + def2 + "," + def3 + "," + def4 + "," + def5);

            // 3. StringComparer.Ordinal & StringComparer.OrdinalIgnoreCase
            StringComparer ord = StringComparer.Ordinal;
            StringComparer ci = StringComparer.OrdinalIgnoreCase;
            bool cmpChecks = ord.Equals("Forge", "Forge")
                && !ord.Equals("Forge", "forge")
                && ci.Equals("Forge", "FORGE")
                && ci.Compare("alpha", "ALPHA") == 0
                && ord.Compare("A", "a") < 0
                && ci.GetHashCode("Content-Type") == ci.GetHashCode("content-type");
            Console.WriteLine("cmp:" + cmpChecks);

            // 4. Dictionary<string, int>(StringComparer.OrdinalIgnoreCase) & HashSet<string>(StringComparer.OrdinalIgnoreCase)
            Dictionary<string, int> headers = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            headers["Content-Type"] = 10;
            headers["X-Forge-Mode"] = 25;
            bool dupAdd = headers.TryAdd("CONTENT-TYPE", 99);
            bool hasLower = headers.ContainsKey("content-type");
            bool tryFound = headers.TryGetValue("x-forge-mode", out int modeVal);
            headers["content-type"] = 42;
            int updatedVal = headers["CONTENT-TYPE"];
            bool removed = headers.Remove("X-FORGE-MODE");
            Console.WriteLine("dict:" + dupAdd + "," + hasLower + "," + tryFound + ":" + modeVal
                + "|upd=" + updatedVal + "|rem=" + removed + "|cnt=" + headers.Count);

            HashSet<string> tags = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool a1 = tags.Add("FORGE");
            bool a2 = tags.Add("forge");
            bool a3 = tags.Add("CLR");
            bool hasForge = tags.Contains("Forge");
            bool remClr = tags.Remove("clr");
            Console.WriteLine("set:" + a1 + "," + a2 + "," + a3 + "|has=" + hasForge + "|rem=" + remClr + "|cnt=" + tags.Count);

            // 5. LINQ Distinct & ToDictionary with StringComparer.OrdinalIgnoreCase
            string[] rawTags = new string[] { "Net10", "NET10", "Forge", "forge", "JIT" };
            string[] distinctTags = rawTags.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            Dictionary<string, int> tagLens = distinctTags.ToDictionary(t => t, t => t.Length, StringComparer.OrdinalIgnoreCase);
            Console.WriteLine("linq-cmp:" + string.Join(",", distinctTags) + "|lookup=" + tagLens["net10"] + "," + tagLens["FORGE"]);
            return 0;
        }
    }
}
"#;

const MAC_DIFF_03_DOMAIN_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Reflection;

namespace Capstone.Domain
{
    [AttributeUsage(AttributeTargets.Class, AllowMultiple = false)]
    public sealed class ServiceTagAttribute : Attribute
    {
        public string ServiceName { get; }
        public int SchemaVersion { get; }

        public ServiceTagAttribute(string serviceName, int schemaVersion)
        {
            ServiceName = serviceName;
            SchemaVersion = schemaVersion;
        }
    }

    public enum OrderStatus
    {
        Draft = 0,
        Approved = 1,
        Fulfilled = 2,
        Rejected = 3
    }

    [Flags]
    public enum ProcessingFlags
    {
        None = 0,
        Audited = 1,
        Compressed = 2,
        Signed = 4
    }

    public interface IAuditable
    {
        string AuditLine();
    }

    public struct LineItem
    {
        public string Sku;
        public int Qty;
        public decimal UnitPrice;

        public LineItem(string sku, int qty, decimal unitPrice)
        {
            Sku = sku;
            Qty = qty;
            UnitPrice = unitPrice;
        }

        public decimal Subtotal()
        {
            return UnitPrice * Qty;
        }
    }

    public sealed class OrderRecord : IAuditable
    {
        public string OrderId { get; }
        public OrderStatus Status { get; }
        public ProcessingFlags Flags { get; }
        public LineItem Item { get; }

        public OrderRecord(string orderId, OrderStatus status, ProcessingFlags flags, LineItem item)
        {
            OrderId = orderId;
            Status = status;
            Flags = flags;
            Item = item;
        }

        public string AuditLine()
        {
            return $"{OrderId}:{Status}:{Flags}:{Item.Sku}={Item.Subtotal():F2}";
        }
    }

    public static class OrderCalculator
    {
        public static readonly decimal TaxRate;

        static OrderCalculator()
        {
            TaxRate = 0.10m;
        }

        public static decimal ApplyTax(decimal subtotal)
        {
            return subtotal + (subtotal * TaxRate);
        }

        public static string DomainAssemblyName()
        {
            return Assembly.GetExecutingAssembly().GetName().Name;
        }
    }
}
"#;

const MAC_DIFF_03_APP_CS: &str = r#"using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using System.Threading.Tasks;
using Capstone.Domain;

namespace Capstone.App
{
    [ServiceTag("forge-order-pipeline", 19)]
    public sealed class OrderPipelineService
    {
        public static async Task<string> RunAsync()
        {
            // 1. Parse JSON batch into cross-assembly domain models
            string batchJson = "{\"orders\":["
                + "{\"id\":\"ORD-01\",\"sku\":\"GPU-X1\",\"qty\":2,\"price\":\"125.50\",\"status\":\"approved\",\"tag\":\"Priority\"},"
                + "{\"id\":\"ORD-02\",\"sku\":\"gpu-x1\",\"qty\":1,\"price\":\"125.50\",\"status\":\"FULFILLED\",\"tag\":\"priority\"},"
                + "{\"id\":\"ORD-03\",\"sku\":\"SSD-2T\",\"qty\":3,\"price\":\"80.00\",\"status\":\"Rejected\",\"tag\":\"Archive\"},"
                + "{\"id\":\"ORD-04\",\"sku\":\"RAM-64\",\"qty\":4,\"price\":\"45.25\",\"status\":\"approved\",\"tag\":\"Express\"}"
                + "]}";

            List<OrderRecord> orders = new List<OrderRecord>();
            HashSet<string> uniqueTags = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (JsonDocument doc = JsonDocument.Parse(batchJson))
            {
                JsonElement arr = doc.RootElement.GetProperty("orders");
                foreach (JsonElement el in arr.EnumerateArray())
                {
                    string id = el.GetProperty("id").GetString();
                    string sku = el.GetProperty("sku").GetString();
                    int qty = el.GetProperty("qty").GetInt32();
                    decimal price = decimal.Parse(el.GetProperty("price").GetString());
                    OrderStatus status = Enum.Parse<OrderStatus>(el.GetProperty("status").GetString(), true);
                    string tag = el.GetProperty("tag").GetString();
                    uniqueTags.Add(tag);

                    ProcessingFlags flags = status == OrderStatus.Rejected
                        ? ProcessingFlags.Audited
                        : (ProcessingFlags.Audited | ProcessingFlags.Compressed | ProcessingFlags.Signed);
                    orders.Add(new OrderRecord(id, status, flags, new LineItem(sku, qty, price)));
                }
            }

            // 2. Case-insensitive SKU totals + LINQ filtering & ordering
            Dictionary<string, decimal> skuTotals = new Dictionary<string, decimal>(StringComparer.OrdinalIgnoreCase);
            OrderRecord[] active = orders
                .Where(o => o.Status != OrderStatus.Rejected)
                .OrderBy(o => o.OrderId)
                .ToArray();
            foreach (OrderRecord rec in active)
            {
                decimal sub = rec.Item.Subtotal();
                if (skuTotals.TryGetValue(rec.Item.Sku, out decimal existing))
                {
                    skuTotals[rec.Item.Sku] = existing + sub;
                }
                else
                {
                    skuTotals[rec.Item.Sku] = sub;
                }
            }

            decimal grandSubtotal = active.Select(o => o.Item.Subtotal()).Sum();
            decimal grandWithTax = OrderCalculator.ApplyTax(grandSubtotal);

            // 3. Async Channel<string> producer/consumer formatting audit lines
            Channel<string> ch = Channel.CreateUnbounded<string>();
            Task producer = Task.Run(async () =>
            {
                foreach (OrderRecord rec in active)
                {
                    IAuditable aud = rec;
                    await ch.Writer.WriteAsync(aud.AuditLine());
                }
                ch.Writer.Complete();
            });

            List<string> auditLines = new List<string>();
            while (await ch.Reader.WaitToReadAsync())
            {
                while (ch.Reader.TryRead(out string line))
                {
                    auditLines.Add(line);
                }
            }
            await producer;

            // 4. Canonical payload -> SHA256 + HMACSHA256 + GZipStream compression
            string canonical = string.Join(";", auditLines)
                + "|gpu=" + skuTotals["gpu-x1"].ToString("F2")
                + "|ram=" + skuTotals["RAM-64"].ToString("F2")
                + "|taxed=" + grandWithTax.ToString("F2")
                + "|tags=" + uniqueTags.Count;
            byte[] plainBytes = Encoding.UTF8.GetBytes(canonical);
            byte[] sha = SHA256.HashData(plainBytes);
            byte[] key = Encoding.UTF8.GetBytes("forge-p19c-capstone-key");
            byte[] mac = HMACSHA256.HashData(key, plainBytes);

            byte[] compressed;
            using (MemoryStream ms = new MemoryStream())
            {
                using (GZipStream gz = new GZipStream(ms, CompressionMode.Compress, true))
                {
                    gz.Write(plainBytes, 0, plainBytes.Length);
                }
                compressed = ms.ToArray();
            }

            // 5. Loopback 127.0.0.1:0 TCP transport + receiver HMAC & GZip verification
            TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;

            Task<string> serverTask = Task.Run(async () =>
            {
                using (TcpClient accepted = await listener.AcceptTcpClientAsync())
                using (NetworkStream ns = accepted.GetStream())
                using (BinaryReader br = new BinaryReader(ns))
                using (BinaryWriter bw = new BinaryWriter(ns))
                {
                    int macLen = br.ReadInt32();
                    byte[] rxMac = br.ReadBytes(macLen);
                    int gzLen = br.ReadInt32();
                    byte[] rxGz = br.ReadBytes(gzLen);

                    byte[] restored;
                    using (MemoryStream inMs = new MemoryStream(rxGz))
                    using (GZipStream ungz = new GZipStream(inMs, CompressionMode.Decompress))
                    using (MemoryStream outMs = new MemoryStream())
                    {
                        ungz.CopyTo(outMs);
                        restored = outMs.ToArray();
                    }

                    byte[] expectedMac = HMACSHA256.HashData(key, restored);
                    bool macOk = CryptographicOperations.FixedTimeEquals(rxMac, expectedMac);
                    string decoded = Encoding.UTF8.GetString(restored);
                    bw.Write(macOk ? "VERIFIED" : "INVALID");
                    bw.Flush();
                    return macOk + "|" + decoded;
                }
            });

            string ack;
            using (TcpClient client = new TcpClient())
            {
                await client.ConnectAsync("127.0.0.1", port);
                using (NetworkStream ns = client.GetStream())
                using (BinaryWriter bw = new BinaryWriter(ns))
                using (BinaryReader br = new BinaryReader(ns))
                {
                    bw.Write(mac.Length);
                    bw.Write(mac);
                    bw.Write(compressed.Length);
                    bw.Write(compressed);
                    bw.Flush();
                    ack = br.ReadString();
                }
            }

            string serverResult = await serverTask;
            listener.Stop();

            object[] attrs = typeof(OrderPipelineService).GetCustomAttributes(typeof(ServiceTagAttribute), false);
            ServiceTagAttribute svc = (ServiceTagAttribute)attrs[0];
            string appAsm = Assembly.GetExecutingAssembly().GetName().Name;
            string domAsm = OrderCalculator.DomainAssemblyName();

            return "svc=" + svc.ServiceName + "@v" + svc.SchemaVersion + "(" + appAsm + "->" + domAsm + ")\n"
                + "sha=" + Convert.ToHexString(sha) + "\n"
                + "mac=" + Convert.ToHexString(mac) + "\n"
                + "ack=" + ack + "\n"
                + "rx=" + serverResult;
        }
    }

    public static class Program
    {
        public static int Main()
        {
            string report = OrderPipelineService.RunAsync().GetAwaiter().GetResult();
            Console.WriteLine(report);
            return 0;
        }
    }
}
"#;

#[test]
fn mac_diff_01_multi_assembly_cross_dll_oop_and_attributes() -> Result<(), Box<dyn Error>> {
    verify_two_project_capstone("mac_diff_01", MAC_DIFF_01_DOMAIN_CS, MAC_DIFF_01_APP_CS)
}

#[test]
fn mac_diff_02_symbolic_enum_and_string_comparer_collections() -> Result<(), Box<dyn Error>> {
    verify_two_project_capstone("mac_diff_02", MAC_DIFF_02_DOMAIN_CS, MAC_DIFF_02_APP_CS)
}

#[test]
fn mac_diff_03_full_stack_capstone_application() -> Result<(), Box<dyn Error>> {
    verify_two_project_capstone("mac_diff_03", MAC_DIFF_03_DOMAIN_CS, MAC_DIFF_03_APP_CS)
}
