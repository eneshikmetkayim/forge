//! Automated `.NET 10 LTS` vs `ForgeCLR` Debug + Release differential test suites for
//! Phase 34B:
//!
//! 1. `json_nodes_diff`: Mutable `System.Text.Json.Nodes` DOM (`JsonNode`, `JsonObject`,
//!    `JsonArray`, `JsonValue`) — parse, mutate, nested indexers, `Parent`/`Root`/`GetPath`,
//!    `DeepClone`, `DeepEquals`, `foreach` enumeration, compact & indented `ToJsonString`,
//!    single-parent enforcement, and GC-safety verified against `.NET 10` Debug + Release.
//! 2. `pipelines_diff`: `System.IO.Pipelines` bounded backpressure streaming (`Pipe`,
//!    `PipeOptions`, `PipeWriter`, `PipeReader`, `ReadResult`, `FlushResult`,
//!    `ReadOnlySequence<byte>`, `SequencePosition`) — async producer/consumer line framing
//!    with partial chunks, `AdvanceTo(consumed, examined)`, backpressure pause/resume,
//!    `TryRead`, `Complete()`, and `Pipe.Reset()` verified against `.NET 10` Debug + Release.
//! 3. `jit_string_chars_bce_4way_diff`: Tier 1 & Tier 2 Windows x64 JIT `String.get_Chars`
//!    and `String.get_Length` fast-path + inductive BCE verified 4-way (`.NET 10 == T0 == T1
//!    == T2`, Debug + Release) with `bounds_checks_eliminated > 0`, `array_views_hoisted > 0`,
//!    W^X `PAGE_EXECUTE_READ`, Windows SEH registration, negative BCE soundness, and OOB
//!    `IndexOutOfRangeException` / `NullReferenceException` parity.

#![forbid(unsafe_code)]

use std::error::Error;

use forge_clr::{ExecutionConfig, ExecutionMode, ForgeClrRuntime, ManagedAssembly, TieredConfig};
use forge_differential::{BuildConfiguration, DifferentialRunner};
use forge_jit::{JitEngine, OptLevel};
use forge_metadata::Metadata;
use forge_pe::PeImage;

const JSON_NODES_DIFF_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Phase34BJsonNodes
{
    public static class Program
    {
        public static int Main()
        {
            // 1. Parse strict RFC 8259 JSON into mutable DOM
            string raw = "{\"name\":\"forge\",\"version\":34,\"active\":true,\"ratio\":3.5,\"big\":9007199254740991,\"nil\":null,\"tags\":[\"clr\",\"jit\"],\"meta\":{\"env\":\"dev\"}}";
            JsonNode root = JsonNode.Parse(raw);
            JsonObject obj = root.AsObject();

            // Verify null parse returns null
            JsonNode parsedNull = JsonNode.Parse("null");
            bool nullIsNull = parsedNull == null;

            // Verify malformed JSON throws JsonException
            int exMask = 0;
            try { _ = JsonNode.Parse("{bad}"); } catch (JsonException) { exMask |= 1 << 0; }

            // 2. Read values via GetValue<T> & TryGetValue<T>
            string name = root["name"].GetValue<string>();
            int version = root["version"].GetValue<int>();
            bool active = root["active"].GetValue<bool>();
            double ratio = root["ratio"].GetValue<double>();
            long big = root["big"].GetValue<long>();

            JsonValue vInt = JsonValue.Create<int>(123);
            JsonValue vLong = JsonValue.Create<long>(5000000000L);
            JsonValue vDbl = JsonValue.Create<double>(2.25);
            JsonValue vBool = JsonValue.Create<bool>(false);
            JsonValue vStr = JsonValue.Create<string>("hello");
            JsonValue vNull = JsonValue.Create<string>(null);

            bool tvIntOk = vInt.TryGetValue<int>(out int tvInt);
            bool tvIntAsStr = vInt.TryGetValue<string>(out string tvStrBad);
            bool tvLongOk = vLong.TryGetValue<long>(out long tvLong);
            bool tvDblOk = vDbl.TryGetValue<double>(out double tvDbl);
            bool tvBoolOk = vBool.TryGetValue<bool>(out bool tvBool);
            bool tvStrOk = vStr.TryGetValue<string>(out string tvStr);

            // 3. Mutate JsonObject & JsonArray + nested indexers + GC pressure
            obj["version"] = JsonValue.Create<int>(35);
            root["meta"]["env"] = JsonValue.Create<string>("prod");
            obj.Add("extra", JsonValue.Create<bool>(true));
            bool hasExtra = obj.ContainsKey("extra");
            bool tryMeta = obj.TryGetPropertyValue("meta", out JsonNode metaNode);
            bool tryMissing = obj.TryGetPropertyValue("nope", out JsonNode missingNode);
            bool removedNil = obj.Remove("nil");
            bool removedMissing = obj.Remove("nope");

            JsonArray tags = root["tags"].AsArray();
            tags.Add(JsonValue.Create<string>("bce"));
            tags.Insert(1, JsonValue.Create<string>("gc"));
            tags.RemoveAt(0);
            tags[0] = JsonValue.Create<string>("gc-traced");

            // Allocate temporary garbage to force GC cycles while DOM tree is live
            for (int g = 0; g < 600; g++)
            {
                string tmp = "garbage-" + g.ToString();
                if (tmp.Length < 0) Console.WriteLine(tmp);
            }

            // 4. Parent, Root, GetPath(), single-parent ownership enforcement
            JsonNode envNode = root["meta"]["env"];
            JsonNode tag1 = tags[1];
            string pathRoot = root.GetPath();
            string pathEnv = envNode.GetPath();
            string pathTag1 = tag1.GetPath();
            bool envRootMatch = object.ReferenceEquals(envNode.Root, root);
            bool envParentMatch = object.ReferenceEquals(envNode.Parent, metaNode);
            bool tag1ParentMatch = object.ReferenceEquals(tag1.Parent, tags);
            bool rootParentNull = root.Parent == null;

            // Adding an already-parented node must throw InvalidOperationException
            JsonObject dupTarget = new JsonObject();
            try { dupTarget.Add("dupParent", envNode); } catch (InvalidOperationException) { exMask |= 1 << 1; }
            // Adding duplicate key must throw ArgumentException
            try { obj.Add("name", JsonValue.Create<string>("x")); } catch (ArgumentException) { exMask |= 1 << 2; }
            // Wrong As* cast must throw InvalidOperationException
            try { _ = root.AsArray(); } catch (InvalidOperationException) { exMask |= 1 << 3; }

            // 5. DeepClone & DeepEquals (including property-order independence)
            JsonNode clone = root.DeepClone();
            bool eqBefore = JsonNode.DeepEquals(root, clone);
            bool cloneParentNull = clone.Parent == null;
            bool cloneRefDiff = !object.ReferenceEquals(root, clone);
            clone["version"] = JsonValue.Create<int>(99);
            bool eqAfter = JsonNode.DeepEquals(root, clone);

            // Property-order independent DeepEquals
            JsonObject o1 = new JsonObject();
            o1["a"] = JsonValue.Create<int>(1);
            o1["b"] = JsonValue.Create<string>("two");
            JsonObject o2 = new JsonObject();
            o2["b"] = JsonValue.Create<string>("two");
            o2["a"] = JsonValue.Create<int>(1);
            bool orderIndepEq = JsonNode.DeepEquals(o1, o2);

            // 6. foreach enumeration over JsonObject and JsonArray
            StringBuilder objEnum = new StringBuilder();
            foreach (KeyValuePair<string, JsonNode> kvp in o1)
            {
                if (objEnum.Length > 0) objEnum.Append(',');
                objEnum.Append(kvp.Key).Append('=').Append(kvp.Value.ToJsonString());
            }
            StringBuilder arrEnum = new StringBuilder();
            foreach (JsonNode item in tags)
            {
                if (arrEnum.Length > 0) arrEnum.Append(',');
                arrEnum.Append(item.GetValue<string>());
            }

            // Clear checks
            int o2BeforeClear = o2.Count;
            o2.Clear();
            int o2AfterClear = o2.Count;
            JsonArray scratchArr = new JsonArray();
            scratchArr.Add(JsonValue.Create<int>(10));
            scratchArr.Add(JsonValue.Create<int>(20));
            int saBefore = scratchArr.Count;
            scratchArr.Clear();
            int saAfter = scratchArr.Count;

            // 7. Compact & Indented ToJsonString
            string compact = root.ToJsonString();
            JsonSerializerOptions indentedOpts = new JsonSerializerOptions();
            indentedOpts.WriteIndented = true;
            string indented = o1.ToJsonString(indentedOpts);

            Console.WriteLine(
                "vals:" + nullIsNull + "," + name + "," + version + "," + active + "," + ratio + "," + big + "|"
                + tvIntOk + ":" + tvInt + "," + tvIntAsStr + ":" + (tvStrBad == null) + ","
                + tvLongOk + ":" + tvLong + "," + tvDblOk + ":" + tvDbl + ","
                + tvBoolOk + ":" + tvBool + "," + tvStrOk + ":" + tvStr + "," + (vNull == null)
            );
            Console.WriteLine(
                "mut:" + hasExtra + "," + tryMeta + "," + tryMissing + "," + (missingNode == null) + ","
                + removedNil + "," + removedMissing + "," + obj.Count + "," + tags.Count
            );
            Console.WriteLine(
                "tree:" + pathRoot + "|" + pathEnv + "|" + pathTag1 + "|"
                + envRootMatch + "," + envParentMatch + "," + tag1ParentMatch + "," + rootParentNull + "|"
                + exMask
            );
            Console.WriteLine(
                "clone:" + eqBefore + "," + cloneParentNull + "," + cloneRefDiff + "," + eqAfter + ","
                + orderIndepEq + "|" + objEnum.ToString() + "|" + arrEnum.ToString() + "|"
                + o2BeforeClear + "->" + o2AfterClear + "," + saBefore + "->" + saAfter
            );
            Console.WriteLine("compact:" + compact);
            Console.WriteLine("indented:" + indented);
            return 0;
        }
    }
}
"#;

const PIPELINES_DIFF_CS: &str = r#"using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO.Pipelines;
using System.Text;
using System.Threading.Tasks;

namespace Phase34BPipelines
{
    public static class Program
    {
        private static async Task ProduceLinesAsync(PipeWriter writer, string[] chunks)
        {
            for (int i = 0; i < chunks.Length; i++)
            {
                byte[] bytes = Encoding.UTF8.GetBytes(chunks[i]);
                if (i % 2 == 0)
                {
                    // Alternate GetMemory + Advance + FlushAsync
                    Memory<byte> mem = writer.GetMemory(bytes.Length);
                    bytes.AsSpan().CopyTo(mem.Span);
                    writer.Advance(bytes.Length);
                    FlushResult fr = await writer.FlushAsync();
                    if (fr.IsCompleted)
                    {
                        break;
                    }
                }
                else
                {
                    // Alternate WriteAsync(ReadOnlyMemory<byte>)
                    FlushResult fr = await writer.WriteAsync(new ReadOnlyMemory<byte>(bytes));
                    if (fr.IsCompleted)
                    {
                        break;
                    }
                }
            }
            writer.Complete();
        }

        private static async Task<List<string>> ConsumeLinesAsync(PipeReader reader)
        {
            List<string> lines = new List<string>();
            while (true)
            {
                ReadResult result = await reader.ReadAsync();
                ReadOnlySequence<byte> buffer = result.Buffer;

                while (true)
                {
                    SequencePosition? nl = buffer.PositionOf((byte)'\n');
                    if (!nl.HasValue)
                    {
                        break;
                    }
                    ReadOnlySequence<byte> lineSeq = buffer.Slice(0, nl.Value);
                    string line = Encoding.UTF8.GetString(lineSeq.ToArray());
                    lines.Add(line);
                    buffer = buffer.Slice(buffer.GetPosition(1, nl.Value));
                }

                // Mark remaining partial frame as examined (not consumed)
                reader.AdvanceTo(buffer.Start, buffer.End);

                if (result.IsCompleted)
                {
                    if (!buffer.IsEmpty)
                    {
                        lines.Add("TAIL:" + Encoding.UTF8.GetString(buffer.ToArray()));
                    }
                    break;
                }
            }
            reader.Complete();
            return lines;
        }

        public static int Main()
        {
            // 1. Default PipeOptions properties
            PipeOptions defOpts = PipeOptions.Default;
            PipeOptions bpOpts = new PipeOptions(
                pauseWriterThreshold: 32,
                resumeWriterThreshold: 16,
                minimumSegmentSize: 16);

            // 2. Synchronous TryRead + GetSpan + Advance + FlushAsync + ReadOnlySequence slicing
            Pipe syncPipe = new Pipe();
            bool tryEmpty = syncPipe.Reader.TryRead(out ReadResult emptyRes);
            Span<byte> sp = syncPipe.Writer.GetSpan(8);
            byte[] hi = Encoding.UTF8.GetBytes("hi\n");
            hi.AsSpan().CopyTo(sp);
            syncPipe.Writer.Advance(hi.Length);
            FlushResult syncFlush = syncPipe.Writer.FlushAsync().AsTask().Result;
            bool tryGot = syncPipe.Reader.TryRead(out ReadResult gotRes);
            long gotLen = gotRes.Buffer.Length;
            bool gotEmpty = gotRes.Buffer.IsEmpty;
            string firstSpanStr = Encoding.UTF8.GetString(gotRes.Buffer.FirstSpan);
            syncPipe.Reader.AdvanceTo(gotRes.Buffer.End);
            syncPipe.Writer.Complete();
            syncPipe.Reader.Complete();

            // 3. Backpressure producer/consumer async streaming with partial chunks & line framing
            Pipe pipe = new Pipe(bpOpts);
            string[] chunks = new string[]
            {
                "alpha-",
                "01\nbeta-02\ngam",
                "ma-03-long-payload-to-trigger-backpressure\n",
                "delta-04-more-bytes-exceeding-32b-threshold\neps",
                "ilon-05\nzeta-",
                "06\nlast"
            };

            Task producer = Task.Run(() => ProduceLinesAsync(pipe.Writer, chunks));
            Task<List<string>> consumer = Task.Run(() => ConsumeLinesAsync(pipe.Reader));
            producer.Wait();
            List<string> lines = consumer.Result;

            // 4. Pipe.Reset() + second round reuse
            pipe.Reset();
            string[] round2Chunks = new string[] { "reset-", "ok\n" };
            Task p2 = Task.Run(() => ProduceLinesAsync(pipe.Writer, round2Chunks));
            Task<List<string>> c2 = Task.Run(() => ConsumeLinesAsync(pipe.Reader));
            p2.Wait();
            List<string> round2 = c2.Result;

            Console.WriteLine(
                "opts:" + defOpts.PauseWriterThreshold + "," + defOpts.ResumeWriterThreshold + "," + defOpts.MinimumSegmentSize
                + "|" + bpOpts.PauseWriterThreshold + "," + bpOpts.ResumeWriterThreshold + "," + bpOpts.MinimumSegmentSize
            );
            Console.WriteLine(
                "sync:" + tryEmpty + "," + emptyRes.Buffer.IsEmpty + "," + syncFlush.IsCompleted + ","
                + tryGot + "," + gotLen + "," + gotEmpty + "," + firstSpanStr.Replace("\n", "\\n")
            );
            Console.WriteLine("stream:" + lines.Count + "|" + string.Join("|", lines));
            Console.WriteLine("reset:" + round2.Count + "|" + string.Join("|", round2));
            return 0;
        }
    }
}
"#;

const JIT_STRING_CHARS_BCE_CS: &str = r#"using System;

namespace Phase34BJitStringChars
{
    public static class Program
    {
        public static long HotStringUtf16HashAndScan(string s)
        {
            ulong hash = 14695981039346656037UL;
            long sum = 0;
            int asciiUpper = 0;
            // Loop 1: canonical `i < s.Length` with inline `String.get_Length` + `String.get_Chars`.
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                int code = (int)c;
                if (c >= 'A' && c <= 'Z')
                {
                    asciiUpper++;
                }
                sum += code;
                hash ^= (ulong)code;
                hash *= 1099511628211UL;
            }

            // Loop 2: pre-loop `int len = s.Length` bound + `s[i]`.
            int len = s.Length;
            long weighted = 0;
            for (int i = 0; i < len; i++)
            {
                int u = s[i];
                weighted += (long)u * (long)(i + 1);
            }

            return (long)hash ^ (sum << 9) ^ (weighted << 3) ^ asciiUpper;
        }

        public static int PairStringXorSum(string a, string b)
        {
            int acc = 0;
            for (int i = 0; i < a.Length; i++)
            {
                int ca = a[i];
                int cb = b[i];
                acc += (ca ^ cb) + ca;
            }
            return acc;
        }

        public static int SumInclusiveOobString(string s)
        {
            int acc = 0;
            for (int i = 0; i <= s.Length; i++)
            {
                acc += s[i];
            }
            return acc;
        }

        public static int CharAt(string s, int index)
        {
            return s[index];
        }

        public static int Main()
        {
            // Mix ASCII, Turkish BMP (U+0130, U+0131), high UTF-16 code units (U+8000..U+FFFF),
            // and astral surrogate pairs (U+1F680 -> 0xD83D, 0xDE80) to prove unsigned movzx!
            string sample = "FORGE-Phase34B!\u0130\u0131\u8001\uA55A\uFFFE\uFFFF\uD83D\uDE80"
                + "TheQuickBrownFoxJumpsOverTheLazyDog0123456789";

            long h = 0;
            for (int r = 0; r < 5; r++)
            {
                h = HotStringUtf16HashAndScan(sample);
            }

            string a4 = "A\u0130\u8001\uFFFF";
            string b4 = "Z\u0131\uFFFE\u8000";
            string b2 = "XY";

            int pairOk = 0;
            for (int r = 0; r < 5; r++)
            {
                pairOk = PairStringXorSum(a4, b4);
            }

            int faultMask = 0;
            for (int r = 0; r < 5; r++)
            {
                try { _ = PairStringXorSum(a4, b2); } catch (IndexOutOfRangeException) { faultMask |= 1 << 0; }
                try { _ = SumInclusiveOobString(a4); } catch (IndexOutOfRangeException) { faultMask |= 1 << 1; }
                try { _ = CharAt(a4, -1); } catch (IndexOutOfRangeException) { faultMask |= 1 << 2; }
                try { _ = CharAt(a4, a4.Length); } catch (IndexOutOfRangeException) { faultMask |= 1 << 3; }
                try { _ = CharAt("", 0); } catch (IndexOutOfRangeException) { faultMask |= 1 << 4; }
                try
                {
                    string nilStr = null;
                    _ = HotStringUtf16HashAndScan(nilStr);
                }
                catch (NullReferenceException)
                {
                    faultMask |= 1 << 5;
                }
                try
                {
                    string nilStr = null;
                    _ = CharAt(nilStr, 0);
                }
                catch (NullReferenceException)
                {
                    faultMask |= 1 << 6;
                }
            }

            Console.WriteLine(h);
            Console.WriteLine(pairOk);
            Console.WriteLine(faultMask);
            return 0;
        }
    }
}
"#;

#[test]
fn json_nodes_diff() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("Phase34BJsonNodes", JSON_NODES_DIFF_CS, cfg)?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({cfg}): {}",
            dotnet.stderr
        );
        assert!(
            dotnet
                .stdout
                .contains("tree:$|$.meta.env|$.tags[1]|True,True,True,True|15"),
            "unexpected dotnet json_nodes tree output ({cfg}): {}",
            dotnet.stdout
        );

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;
        let mut rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let forge = rt.execute_entry_point(&assembly)?;
        assert_eq!(forge.exit_code, dotnet.exit_code);
        assert_eq!(
            forge.stdout, dotnet.stdout,
            "json_nodes_diff ({cfg}) stdout mismatch vs .NET 10"
        );
    }
    Ok(())
}

#[test]
fn pipelines_diff() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source("Phase34BPipelines", PIPELINES_DIFF_CS, cfg)?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({cfg}): {}",
            dotnet.stderr
        );
        assert!(
            dotnet.stdout.contains("reset:1|reset-ok"),
            "unexpected dotnet pipelines output ({cfg}): {}",
            dotnet.stdout
        );

        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;
        let mut rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let forge = rt.execute_entry_point(&assembly)?;
        assert_eq!(forge.exit_code, dotnet.exit_code);
        assert_eq!(
            forge.stdout, dotnet.stdout,
            "pipelines_diff ({cfg}) stdout mismatch vs .NET 10"
        );
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn jit_string_chars_bce_4way_diff() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for cfg in BuildConfiguration::all() {
        let compiled =
            runner.compile_csharp_source("Phase34BJitStringChars", JIT_STRING_CHARS_BCE_CS, cfg)?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({cfg}): {}",
            dotnet.stderr
        );
        assert_eq!(
            dotnet.stdout.lines().last(),
            Some("127"),
            "expected all 7 fault bits caught, stdout={}",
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
            "jit_string_chars ({cfg}) Tier 0 mismatch vs .NET 10"
        );

        // 2. Direct Tier 2 compile verification: hoisted UTF-16 string views + BCE + W^X + SEH!
        let pe = PeImage::parse(assembly.bytes())?;
        let metadata = Metadata::from_pe(&pe)?;
        let mut engine = JitEngine::new();

        let (m_hot, r2_hot) = engine.compile_assembly_method_with_level(
            &pe,
            &metadata,
            assembly.find_method_token("HotStringUtf16HashAndScan")?,
            OptLevel::Tier2Optimizing,
        )?;
        assert!(r2_hot.unwind_entry_verified);
        assert!(m_hot.is_execute_read_only()?);
        assert!(
            r2_hot.opt_stats.array_views_hoisted >= 2,
            "HotStringUtf16HashAndScan ({cfg}) expected >= 2 hoisted StringUtf16 views, got {:?}",
            r2_hot.opt_stats
        );
        assert!(
            r2_hot.opt_stats.bounds_checks_eliminated >= 2,
            "HotStringUtf16HashAndScan ({cfg}) expected >= 2 BCE eliminations on String.get_Chars loops, got {:?}",
            r2_hot.opt_stats
        );

        // Negative BCE soundness checks:
        let (m_oob, r2_oob) = engine.compile_assembly_method_with_level(
            &pe,
            &metadata,
            assembly.find_method_token("SumInclusiveOobString")?,
            OptLevel::Tier2Optimizing,
        )?;
        assert!(r2_oob.unwind_entry_verified);
        assert!(m_oob.is_execute_read_only()?);
        assert_eq!(
            r2_oob.opt_stats.bounds_checks_eliminated, 0,
            "SumInclusiveOobString ({cfg}) must NEVER eliminate i <= s.Length bounds check"
        );

        let (m_pair, r2_pair) = engine.compile_assembly_method_with_level(
            &pe,
            &metadata,
            assembly.find_method_token("PairStringXorSum")?,
            OptLevel::Tier2Optimizing,
        )?;
        assert!(r2_pair.unwind_entry_verified);
        assert!(m_pair.is_execute_read_only()?);
        assert_eq!(
            r2_pair.opt_stats.bounds_checks_eliminated, 1,
            "PairStringXorSum ({cfg}) must prove a[i] ONLY and keep b[i] bounds-checked"
        );

        // 3. Full 4-way TieredJit execution at BOTH Tier 1 & Tier 2 (including exception unwinds!).
        for opt_level in [OptLevel::Tier1Baseline, OptLevel::Tier2Optimizing] {
            let mut tiered_rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
                .with_execution_mode(ExecutionMode::TieredJit(
                    TieredConfig::new(2).with_opt_level(opt_level),
                ));
            let res = tiered_rt.execute_entry_point(&assembly)?;
            assert_eq!(res.exit_code, dotnet.exit_code);
            assert_eq!(
                res.stdout, dotnet.stdout,
                "jit_string_chars ({cfg}, {opt_level:?}) tiered stdout mismatch vs .NET 10"
            );
            let stats = tiered_rt.tiered_stats();
            assert!(
                stats.promoted_methods >= 4,
                "jit_string_chars ({cfg}, {opt_level:?}) expected >= 4 promoted String methods, got {stats:?}"
            );
            assert!(
                stats.jit_exceptions_unwound >= 20,
                "jit_string_chars ({cfg}, {opt_level:?}) expected >= 20 unwound JIT exceptions, got {stats:?}"
            );
        }
    }
    Ok(())
}
