//! Implementation of `forge compat [--json]` honest compatibility reporting.

use core::fmt::Write as _;

use forge_foundation::{CompatibilityLevel, WorkspaceInfo};
use serde::{Deserialize, Serialize};

/// Compatibility tier coverage entry in a [`CompatReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityTierReport {
    /// Strongly typed tier enum from `forge-foundation`.
    pub level: CompatibilityLevel,
    /// Short tier identifier (`"L1"`, `"L2"`, `"L3"`, `"L4"`).
    pub code: String,
    /// Scope description from [`CompatibilityLevel::summary`].
    pub scope: String,
    /// Honest verification status label.
    pub status: String,
    /// Verified full-tier percentage when a tier is unstarted (`0`), or `None` when only a
    /// documented subset is verified (avoiding inflated percentage claims).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_percent: Option<u8>,
    /// Baseline percentage recorded in [`WorkspaceInfo::current`].
    pub foundation_baseline_percent: u8,
    /// Verified capabilities currently backed by automated tests in this tier.
    pub verified_capabilities: Vec<String>,
}

/// Structured machine-readable output of `forge compat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatReport {
    /// Project codename (`"FORGE"`).
    pub codename: String,
    /// Workspace version string.
    pub workspace_version: String,
    /// Target reference runtime (`".NET 10 LTS"`).
    pub reference_runtime: String,
    /// Normative specification (`"ECMA-335 6th Edition"`).
    pub normative_spec: String,
    /// Compatibility coverage broken down by `L1`-`L4`.
    pub tiers: Vec<CompatibilityTierReport>,
    /// Explicitly unsupported runtime and ecosystem areas.
    pub unsupported_areas: Vec<String>,
}

/// Builds FORGE's honest, evidence-backed compatibility report sourced from
/// [`WorkspaceInfo::current`] and verified workspace capabilities.
pub fn build_compat_report() -> CompatReport {
    let info = WorkspaceInfo::current();

    let tiers = CompatibilityLevel::all()
        .into_iter()
        .map(|level| build_tier_report(&info, level))
        .collect();

    let unsupported_areas = vec![
        String::from(
            "Full System.Net TLS/HTTPS, DNS, UDP, and non-loopback network sockets (loopback HTTP/1.1 HttpClient, loopback TCP TcpListener/TcpClient/NetworkStream, and pure-safe RFC 6455 loopback ClientWebSocket are verified)",
        ),
        String::from(
            "Remaining BCL & runtime gaps (arbitrary user ref structs, custom IEqualityComparer<T> LINQ GroupBy/Join, PLINQ, EH filter clauses)",
        ),
        String::from("Reflection.Emit / dynamic code generation"),
        String::from("COM ABI interop & Windows Runtime (WinRT) projections"),
        String::from("Hardware SIMD intrinsics (SSE/AVX2) & EventPipe/CLR diagnostics"),
        String::from("Windows ARM64 (aarch64-pc-windows-msvc) native JIT & P/Invoke target"),
        String::from(
            "Managed ASP.NET Core / EF Core (Rust-native web/data frameworks operate on the Rust-native plane)",
        ),
        String::from(
            "WinForms / WPF / WinUI 3 (excluded by ADR-004; custom Direct2D/DirectWrite Fluent 2 engine)",
        ),
        String::from(
            "Cranelift (excluded by ADR-005; custom Windows x64 Tier 1 + Tier 2 JIT implemented in forge-ir/forge-jit)",
        ),
    ];

    CompatReport {
        codename: info.codename().to_owned(),
        workspace_version: info.workspace_version().to_owned(),
        reference_runtime: info.reference_runtime().to_owned(),
        normative_spec: info.normative_spec().to_owned(),
        tiers,
        unsupported_areas,
    }
}

fn build_tier_report(info: &WorkspaceInfo, level: CompatibilityLevel) -> CompatibilityTierReport {
    let baseline = info.verified_percent(level);
    let (status, verified_percent, verified_capabilities) = match level {
        CompatibilityLevel::L1Cli => (
            "Core Subset + Multi-Assembly + Multi-Threaded Runtime + Custom x64 Tier 1/2 JIT Verified",
            None,
            l1_capabilities(),
        ),
        CompatibilityLevel::L2ModernDotNet => (
            "Broad CoreLib, Multi-Assembly/Enum/Comparer, Ordered/Frozen/SearchValues/.NET 6-10 LINQ, Index/Range/Memory/Immutable, ZipArchive/Sorted/LinkedList/Lazy, XML/JSON/PriorityQueue, Value Types/Calendar, Collections/Streams/Regex, System.Numerics/BitOps/FIPS Crypto/KDF/GZip, PeriodicTimer/W3C Activity/Concurrent Collections, LINQ/Span, Async/Parallel, Reflection, Multi-Threading & Loopback HTTP/TCP/WebSocket Subset Verified",
            None,
            l2_capabilities(),
        ),
        CompatibilityLevel::L3Framework => ("0% (Not Started)", Some(0), Vec::new()),
        CompatibilityLevel::L4Advanced => (
            "0% (Custom x64 Tier 1+2 JIT Verified on Compute/Array/Object/EH Subsets; Full L4 Not Started)",
            Some(0),
            l4_capabilities(),
        ),
    };

    CompatibilityTierReport {
        level,
        code: level.code().to_owned(),
        scope: level.summary().to_owned(),
        status: String::from(status),
        verified_percent,
        foundation_baseline_percent: baseline,
        verified_capabilities,
    }
}

fn l1_capabilities() -> Vec<String> {
    vec![
        String::from("PE32/PE32+ image and CLI runtime header parsing (forge-pe)"),
        String::from(
            "ECMA-335 metadata tables and heaps (#Strings, #US, #Blob, #GUID, CustomAttribute 0x0C, InterfaceImpl, ImplMap, ModuleRef, Property, MethodSemantics) (forge-metadata)",
        ),
        String::from(
            "CIL bytecode decoding and Tier 0 stack-machine interpretation (forge-cil, forge-interpreter)",
        ),
        String::from(
            "Managed objects, fields, 1D arrays (including packed primitive ArrayStorage for int[]/long[]/float[]/double[]), VTable callvirt, InterfaceImpl dispatch, and isinst/castclass checks (forge-cts, forge-gc)",
        ),
        String::from("Two-pass try/catch/finally/fault structured exception handling (forge-eh)"),
        String::from(
            "Custom struct / record struct value semantics (copy-by-value isolation, ref/out/in, struct[], ValueType.Equals, constrained. calls) and Nullable<T> ECMA-335 III.4.1/III.4.33 box/unbox.any + lifted operators",
        ),
        String::from("Boxing/unboxing, delegates, and closed generic instantiations"),
        String::from("Deterministic non-moving mark-sweep garbage collection (forge-gc)"),
        String::from(
            "Multi-threaded OS execution runtime with lock-ordered SharedRuntimeState, MonitorTable, and ThreadRegistry (forge-threading, forge-interpreter)",
        ),
        String::from(
            "IEEE-754 single/double floating-point (`float`/`double`, `r4`/`r8`) CIL arithmetic, comparisons, conversions, arrays, fields, and boxing",
        ),
        String::from(
            "Multi-assembly sibling user .dll resolution and cross-assembly type/method/field execution (forge-clr, forge-cts)",
        ),
        String::from(
            "Custom Windows x64 Tier 1 baseline & Tier 2 optimizing JIT (forge-ir SSA passes incl. dominator CSE & sound inductive BCE + forge-jit GPR/SSE2 XMM register allocation, inline bounds-checked primitive arrays, BitOperations x64 rol/ror/bsf/bsr, guarded Math.Clamp, pure-SSE2 Floor/Ceiling/Truncate, Sign, DivRem & L1-cached safepoint poll, W^X, PE32+ SEH including UWOP_SAVE_XMM128, JIT GC allocation/write barriers & JIT-to-managed EH unwinding)",
        ),
    ]
}

fn l2_capabilities() -> Vec<String> {
    vec![
        String::from(
            "System.Console (Write, WriteLine overloads) and System.Object (ToString, GetType, ReferenceEquals)",
        ),
        String::from(
            "System.String (Split, Join, Trim/TrimStart/TrimEnd, Replace, PadLeft/PadRight, OrdinalIgnoreCase, string.Format), C# 10+ DefaultInterpolatedStringHandler, and System.Text.StringBuilder",
        ),
        String::from(
            "Multi-assembly sibling user .dll resolution (Assembly.GetExecutingAssembly(), Type.Assembly), symbolic System.Enum ([Flags], ToString, Parse/TryParse, GetNames, IsDefined), and StringComparer.Ordinal / OrdinalIgnoreCase",
        ),
        String::from(
            "Exact 96-bit base-10 System.Decimal (ToEven/AwayFromZero rounding, scale preservation), System.Numerics (BigInteger, BitOperations, Complex, Vector2, Vector3, Vector4, Matrix4x4, Quaternion), System.DateTime, System.DateOnly, System.TimeOnly, System.DateTimeOffset, System.TimeSpan, System.Guid, System.Nullable<T>, and thread-safe System.Lazy<T>",
        ),
        String::from(
            "System.Collections.Generic (List<T>, Dictionary<K,V>, HashSet<T> set algebra, Queue<T>, Stack<T>, PriorityQueue<TElement, TPriority>, SortedDictionary<K,V>, SortedSet<T>, LinkedList<T>/LinkedListNode<T>, .NET 9/10 OrderedDictionary<K,V>), .NET 8-10 System.Collections.Frozen (FrozenDictionary<K,V>, FrozenSet<T>), System.Collections.Immutable (ImmutableArray<T>, ImmutableList<T>, ImmutableDictionary<K, V> with builders & LINQ materializers), and thread-safe System.Collections.Concurrent (ConcurrentDictionary<K,V>, ConcurrentQueue<T>, ConcurrentBag<T>, bounded BlockingCollection<T>)",
        ),
        String::from(
            "System.Text.Encoding (UTF8/ASCII), System.Convert (Base64/Hex + primitive conversions), System.IO.Path / File / Directory / FileStream / MemoryStream / StreamReader / StreamWriter / BinaryReader / BinaryWriter, RFC 1951/1952 System.IO.Compression.GZipStream & DeflateStream, pure-safe PKWARE System.IO.Compression.ZipArchive / ZipArchiveEntry / ZipFile (bidirectional .NET 10 byte interop), and pure-safe bounded System.Text.RegularExpressions.Regex (IsMatch, Match/NextMatch/Matches, groups, Replace, Split, IgnoreCase/Multiline)",
        ),
        String::from(
            "System.Security.Cryptography (pure-safe FIPS SHA256, SHA384, SHA512, HMACSHA256, HMACSHA384, HMACSHA512, HashAlgorithmName, Rfc2898DeriveBytes.Pbkdf2, HKDF, CryptographicOperations.FixedTimeEquals, RandomNumberGenerator) and System.Random (Next, NextDouble, NextBytes)",
        ),
        String::from(
            "IEnumerable<T> / IEnumerator<T> / IDisposable & foreach (arrays, List<T>, Dictionary<K,V>, HashSet<T>, Queue<T>, Stack<T>, ConcurrentDictionary<K,V>, string, and real Roslyn yield return / yield break iterator state machines with try/finally disposal)",
        ),
        String::from(
            "System.Linq.Enumerable core & .NET 6-10 deferred/terminal streaming operators (Where, Select, SelectMany, OrderBy/ThenBy, Order/OrderDescending, Take/Take(Range)/Skip, Distinct/DistinctBy, MinBy/MaxBy, ExceptBy/IntersectBy/UnionBy, Chunk, CountBy, AggregateBy, Index(), Concat, Zip, Range/Repeat/Empty, Count/Sum/Min/Max/Average/Aggregate, First/Last/Single, Any/All/Contains, ToList/ToArray/ToDictionary)",
        ),
        String::from(
            "Pure-safe GC-rooted System.Span<T>, System.ReadOnlySpan<T>, System.MemoryExtensions (AsSpan, Slice, IndexOf, IndexOfAny, IndexOfAnyExcept, LastIndexOfAny, LastIndexOfAnyExcept, Contains, ContainsAny, ContainsAnyExcept, SequenceEqual, CopyTo, Fill, Clear, bounds-checked indexing), .NET 8-10 System.Buffers.SearchValues<char> / SearchValues<byte>, System.Index / System.Range (^1, 1..^2, RuntimeHelpers.GetSubArray<T>), GC-traced System.Memory<T> / System.ReadOnlyMemory<T> / System.ArraySegment<T>, and System.Buffers.ArrayPool<T>.Shared (Rent/Return)",
        ),
        String::from(
            "System.Math / System.MathF (Abs, Min, Max, Clamp, Sign, DivRem, Sqrt, Pow, Floor, Ceiling, Round, Truncate, Sin/Cos/Tan/Exp/Log), System.Single/Double (IsNaN, IsInfinity), System.BitConverter, System.Diagnostics.Stopwatch, W3C System.Diagnostics.ActivitySource / Activity / ActivityListener / ActivityEvent, and System.Environment (NewLine, CurrentManagedThreadId, ProcessorCount, TickCount64, GetEnvironmentVariable)",
        ),
        String::from(
            "Pure-safe XML 1.0 System.Xml.Linq (XDocument, XElement, XAttribute, XmlException), System.Text.Json.JsonSerializer with JsonSerializerOptions (CamelCase, WriteIndented, PropertyNameCaseInsensitive), [JsonPropertyName]/[JsonIgnore], Utf8JsonWriter, and JsonDocument / JsonElement DOM (Parse, RootElement, ValueKind, GetProperty, TryGetProperty, EnumerateArray, EnumerateObject, GetRawText, Dispose)",
        ),
        String::from(
            "System.Reflection / forge-reflection (ldtoken, typeof, Object.GetType, Assembly.GetExecutingAssembly, Type.Assembly, Type, PropertyInfo, FieldInfo, ConstructorInfo, MethodBase.Invoke, Activator.CreateInstance, and ECMA-335 0x0C CustomAttribute GetCustomAttributes/IsDefined)",
        ),
        String::from(
            "System.Uri / System.UriBuilder (RFC 3986 parsing, escaping, equality, UriFormatException), System.Net.Http.HttpClient loopback HTTP/1.1 (127.0.0.1 / localhost), loopback System.Net.Sockets (IPAddress, IPEndPoint, TcpListener, TcpClient, NetworkStream), and pure-safe RFC 6455 loopback System.Net.WebSockets.ClientWebSocket",
        ),
        String::from(
            "System.Threading.Thread (real OS threads, Start/Join/Sleep), Monitor/lock (re-entrant & cross-thread Wait/Pulse), Interlocked atomics, and System.Threading.PeriodicTimer",
        ),
        String::from(
            "System.Threading.Tasks.Task / Task<T> / ValueTask<T> real C# async/await state machines, TaskCompletionSource<T>, Task.Run, Task.Delay, Task.WhenAll, Task.WhenAny, and real OS-threaded System.Threading.Tasks.Parallel (For, ForEach<T>, Invoke, ParallelOptions, CancellationToken, AggregateException)",
        ),
        String::from(
            "System.Threading.CancellationTokenSource / CancellationToken (CreateLinkedTokenSource, Register, ThrowIfCancellationRequested, OperationCanceledException), SemaphoreSlim (Wait/WaitAsync/Release, SemaphoreFullException), and bounded/unbounded System.Threading.Channels.Channel<T> (ChannelClosedException)",
        ),
        String::from(
            "Win64 [DllImport] P/Invoke via forge-interop (with DllNotFoundException / EntryPointNotFoundException)",
        ),
    ]
}

fn l4_capabilities() -> Vec<String> {
    vec![
        String::from(
            "Custom Windows x64 Tier 1 baseline & Tier 2 optimizing JIT per ADR-005 (forge-ir SSA optimizer + forge-jit linear-scan/loop-weighted register allocation, zero Cranelift)",
        ),
        String::from(
            "Strict W^X executable code sealing (PAGE_READWRITE -> PAGE_EXECUTE_READ) & PE32+ RtlAddFunctionTable SEH unwind registration (including UWOP_PUSH_NONVOL and UWOP_SAVE_XMM128)",
        ),
        String::from(
            "Scalar Windows x64 SSE2 floating-point (`float`/`double`) & `float[]`/`double[]` SSE2 array Tier 1 & Tier 2 JIT codegen, XMM register allocation, and Win64 entry-adapter thunk marshaling",
        ),
        String::from(
            "Phase 16D native Windows x64 SSE2 Math/MathF intrinsics (Sqrt SQRTSD/SQRTSS, branchless Abs, Min/Max with bit-exact NaN/-0.0/+/-Inf parity) plus Tier 2 small-leaf function inlining, LICM, and integer strength reduction",
        ),
        String::from(
            "Phase 18D/23C packed primitive ArrayStorage (`int[]`/`long[]`/`float[]`/`double[]`, incl. ArrayStorage::I64) + x64/SSE2 fast-path inline bounds-checked array loads/stores, loop-preheader array view hoisting (`helper_resolve_array_view`), and L1-cached inline GC safepoint poll (`ActiveHelperContext.gc_poll_needed`)",
        ),
        String::from(
            "Phase 21C/23C Tier 2 dominator-scoped CSE, sound inductive loop Bounds-Check Elimination (BCE) across double[] & long[], and System.Numerics.BitOperations native x64 rol/ror/bsf/bsr lowering",
        ),
        String::from(
            "Phase 25C Tier 1 & Tier 2 Windows x64 JIT Math.Clamp (guarded min > max with ArgumentException unwind), pure-SSE2 Floor/Ceiling/Truncate, Sign, and DivRem lowering",
        ),
        String::from(
            "Tiered Tier 0 -> Tier 1 & Tier 2 hot-method promotion (JitCodeCache, forge run --tiered / --tier2), static field helpers, and live JIT-to-GC safepoint root preservation",
        ),
        String::from(
            "Native JIT GC object/array allocation, generational write barriers, and JIT-to-managed try/catch/finally EH unwinding",
        ),
    ]
}

/// Renders a [`CompatReport`] in clean human-readable text format.
pub fn format_compat_text(report: &CompatReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== FORGE Compatibility Profile ===");
    let _ = writeln!(
        out,
        "Workspace: {} v{} | Reference: {} | Spec: {}",
        report.codename, report.workspace_version, report.reference_runtime, report.normative_spec
    );

    let _ = writeln!(out, "\nCompatibility Tiers:");
    for tier in &report.tiers {
        let _ = writeln!(out, "  [{}] {:<32} {}", tier.code, tier.status, tier.scope);
        for cap in &tier.verified_capabilities {
            let _ = writeln!(out, "      + {cap}");
        }
    }

    let _ = writeln!(out, "\nExplicitly Unsupported Areas:");
    for area in &report.unsupported_areas {
        let _ = writeln!(out, "  - {area}");
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains_any(items: &[String], needle: &str) -> bool {
        items.iter().any(|item| item.contains(needle))
    }

    const L2_EXPECTED_CAPABILITIES: &[&str] = &[
        "Assembly.GetExecutingAssembly",
        "System.Enum",
        "StringComparer.Ordinal",
        "DefaultInterpolatedStringHandler",
        "System.Decimal",
        "System.Numerics",
        "BigInteger",
        "BitOperations",
        "Complex",
        "Vector2",
        "Vector3",
        "Vector4",
        "Matrix4x4",
        "Quaternion",
        "System.DateTime",
        "System.DateOnly",
        "System.TimeOnly",
        "System.DateTimeOffset",
        "System.TimeSpan",
        "System.Guid",
        "System.Nullable<T>",
        "System.Lazy<T>",
        "Dictionary<K,V>",
        "HashSet<T>",
        "Queue<T>",
        "Stack<T>",
        "PriorityQueue<TElement, TPriority>",
        "SortedDictionary<K,V>",
        "SortedSet<T>",
        "LinkedList<T>",
        "OrderedDictionary<K,V>",
        "FrozenDictionary<K,V>",
        "FrozenSet<T>",
        "ImmutableArray<T>",
        "ImmutableList<T>",
        "ImmutableDictionary<K, V>",
        "ConcurrentDictionary<K,V>",
        "ConcurrentQueue<T>",
        "ConcurrentBag<T>",
        "BlockingCollection<T>",
        "System.Text.Encoding",
        "System.Convert",
        "FileStream",
        "MemoryStream",
        "StreamReader",
        "BinaryReader",
        "BinaryWriter",
        "GZipStream",
        "DeflateStream",
        "ZipArchive",
        "ZipArchiveEntry",
        "ZipFile",
        "SHA256",
        "SHA384",
        "SHA512",
        "HMACSHA256",
        "HMACSHA384",
        "HMACSHA512",
        "HashAlgorithmName",
        "Rfc2898DeriveBytes.Pbkdf2",
        "HKDF",
        "FixedTimeEquals",
        "RandomNumberGenerator",
        "System.Random",
        "System.Text.RegularExpressions.Regex",
        "IEnumerable<T>",
        "yield return",
        "System.Linq.Enumerable",
        "DistinctBy",
        "CountBy",
        "AggregateBy",
        "Take(Range)",
        "System.Span<T>",
        "MemoryExtensions",
        "SearchValues<char>",
        "SearchValues<byte>",
        "System.Index",
        "System.Range",
        "RuntimeHelpers.GetSubArray<T>",
        "System.Memory<T>",
        "System.ReadOnlyMemory<T>",
        "System.ArraySegment<T>",
        "ArrayPool<T>.Shared",
        "System.IO.Path",
        "System.MathF",
        "BitConverter",
        "System.Diagnostics.Stopwatch",
        "ActivitySource",
        "ActivityListener",
        "ActivityEvent",
        "System.Xml.Linq",
        "XDocument",
        "JsonSerializer",
        "JsonSerializerOptions",
        "Utf8JsonWriter",
        "JsonDocument",
        "forge-reflection",
        "ConstructorInfo",
        "Activator.CreateInstance",
        "CustomAttribute",
        "System.Uri",
        "HttpClient",
        "TcpListener",
        "NetworkStream",
        "ClientWebSocket",
        "System.Threading.Thread",
        "PeriodicTimer",
        "Task.WhenAll",
        "Task.WhenAny",
        "Task.Delay",
        "ValueTask<T>",
        "TaskCompletionSource<T>",
        "System.Threading.Tasks.Parallel",
        "ParallelOptions",
        "CancellationTokenSource",
        "SemaphoreSlim",
        "Channel<T>",
        "[DllImport]",
    ];

    fn assert_l2_tier(l2: &CompatibilityTierReport) {
        assert_eq!(l2.level, CompatibilityLevel::L2ModernDotNet);
        for token in [
            "CoreLib",
            "Multi-Assembly/Enum/Comparer",
            "Ordered/Frozen/SearchValues/.NET 6-10 LINQ",
            "Index/Range/Memory/Immutable",
            "ZipArchive/Sorted/LinkedList/Lazy",
            "XML/JSON/PriorityQueue",
            "Value Types/Calendar",
            "Collections/Streams/Regex",
            "System.Numerics/BitOps/FIPS Crypto/KDF/GZip",
            "PeriodicTimer/W3C Activity/Concurrent Collections",
            "LINQ/Span",
            "Async/Parallel",
            "Reflection",
            "Multi-Threading",
            "Loopback HTTP/TCP/WebSocket",
        ] {
            assert!(l2.status.contains(token), "missing L2 status `{token}`");
        }
        for needle in L2_EXPECTED_CAPABILITIES {
            assert!(
                contains_any(&l2.verified_capabilities, needle),
                "missing L2 capability `{needle}`"
            );
        }
    }

    fn assert_unsupported_areas(unsupported: &[String]) {
        for needle in [
            "WinUI 3",
            "Cranelift",
            "Reflection.Emit",
            "COM ABI",
            "SIMD",
            "EventPipe",
            "TLS/HTTPS",
            "PLINQ",
            "ARM64",
        ] {
            assert!(
                contains_any(unsupported, needle),
                "missing unsupported area `{needle}`"
            );
        }
        for implemented in [
            "OrderedDictionary<K,V>",
            "FrozenDictionary<K,V>",
            "FrozenSet<T>",
            "SearchValues<char>",
            "PeriodicTimer",
            "ActivitySource",
            "ConcurrentQueue<T>",
            "ConcurrentBag<T>",
            "BlockingCollection<T>",
            "ZipArchive",
            "SortedDictionary<K,V>",
            "SortedSet<T>",
            "LinkedList<T>",
            "System.Lazy<T>",
            "System.Numerics.Complex",
            "SHA384",
            "SHA512",
            "Rfc2898DeriveBytes",
            "HKDF",
            "System.Index",
            "Memory<T>",
            "ImmutableArray<T>",
            "multi-assembly",
            "Enum.ToString",
            "StringComparer.OrdinalIgnoreCase",
            "XDocument",
            "BigInteger",
            "JsonDocument",
            "GZipStream",
            "CancellationToken",
            "Channel<T>",
            "floating-point",
            "System.Decimal",
            "Nullable<T>",
            "DateTime",
            "HashSet<T>",
            "Multi-threaded OS scheduler",
            "Task / async / await",
        ] {
            assert!(
                !contains_any(unsupported, implemented),
                "stale unsupported area `{implemented}`"
            );
        }
    }

    #[test]
    fn compat_report_is_honest_and_round_trips_json() -> Result<(), Box<dyn std::error::Error>> {
        let report = build_compat_report();
        assert_eq!(report.tiers.len(), 4);

        let (l1, l2, l3, l4) = (
            &report.tiers[0],
            &report.tiers[1],
            &report.tiers[2],
            &report.tiers[3],
        );

        assert_eq!(l1.level, CompatibilityLevel::L1Cli);
        assert!(l1.status.contains("Core Subset"));
        assert!(l1.status.contains("Multi-Threaded Runtime"));
        assert!(l1.status.contains("Tier 1/2 JIT"));
        assert!(l1.verified_capabilities.len() >= 8);

        assert_l2_tier(l2);

        assert_eq!(l3.level, CompatibilityLevel::L3Framework);
        assert_eq!(l3.verified_percent, Some(0));
        assert!(l3.status.contains("0%"));

        assert_eq!(l4.level, CompatibilityLevel::L4Advanced);
        assert_eq!(l4.verified_percent, Some(0));
        assert!(l4.status.contains("0%"));
        for needle in [
            "Tier 2 optimizing JIT",
            "RtlAddFunctionTable",
            "UWOP_SAVE_XMM128",
            "SSE2",
            "double[]",
            "SQRTSD",
            "small-leaf function inlining",
            "LICM",
            "strength reduction",
            "ArrayStorage",
            "ArrayStorage::I64",
            "long[]",
            "inline bounds-checked",
            "safepoint poll",
            "dominator-scoped CSE",
            "Bounds-Check Elimination (BCE)",
            "BitOperations",
            "Math.Clamp",
            "Floor/Ceiling/Truncate",
            "DivRem",
            "write barriers",
        ] {
            assert!(
                contains_any(&l4.verified_capabilities, needle),
                "missing L4 capability `{needle}`"
            );
        }

        assert_unsupported_areas(&report.unsupported_areas);

        let json = serde_json::to_string_pretty(&report)?;
        let decoded: CompatReport = serde_json::from_str(&json)?;
        assert_eq!(decoded, report);

        let text = format_compat_text(&report);
        assert!(text.contains("FORGE Compatibility Profile"));
        assert!(text.contains("0% (Not Started)"));
        Ok(())
    }
}
