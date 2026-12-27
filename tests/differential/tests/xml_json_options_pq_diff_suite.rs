//! Automated `.NET 10 LTS` vs `ForgeCLR` differential test suite for Phase 20C:
//!
//! 1. `xjp_diff_01_xdocument_xelement_linq_and_xml_exception`: Pure-safe XML 1.0 DOM
//!    (`System.Xml.Linq`: `XDocument.Parse`, `XElement`, `XAttribute`, `XName`), XML
//!    declaration, comments, CDATA, predefined entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`,
//!    `&apos;`) & numeric character references (`&#65;`, `&#x41;`), self-closing tags,
//!    `Elements()`/`Descendants()`/`Attributes()` queried via `foreach` & `System.Linq`,
//!    constructing/mutating `XElement` trees (`Add`, `SetAttributeValue`, `ToString`), and
//!    malformed XML `System.Xml.XmlException` parity (Debug + Release + `forge-run` CLI).
//! 2. `xjp_diff_02_json_options_attributes_and_utf8_writer`: `JsonSerializerOptions`
//!    (`JsonNamingPolicy.CamelCase`, `WriteIndented`, `PropertyNameCaseInsensitive`),
//!    `[JsonPropertyName]` (taking precedence over `CamelCase`) + `[JsonIgnore]` round-trip
//!    serialization/deserialization, and `System.Text.Json.Utf8JsonWriter` writing nested
//!    compact and indented JSON objects/arrays directly into `MemoryStream`, parsed back via
//!    `JsonDocument.Parse` (Debug + Release + `forge-run` CLI).
//! 3. `xjp_diff_03_priority_queue_heap_and_dijkstra`: `PriorityQueue<string, int>`,
//!    `PriorityQueue<int, double>`, and `PriorityQueue<string, DateTime>` (`Enqueue`,
//!    `Dequeue`, `Peek`, `TryDequeue`, `TryPeek`, `EnqueueDequeue`, `Count`, `Clear`, empty
//!    `InvalidOperationException`, plus a deterministic Dijkstra shortest-path graph
//!    workload proving exact heap ordering parity), Debug + Release + `forge-run` CLI.

#![forbid(unsafe_code)]

use std::error::Error;

use forge_differential::{BuildConfiguration, DifferentialRunner};

const XJP_DIFF_01_XML_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Linq;
using System.Xml;
using System.Xml.Linq;

namespace Phase20CXmlDiff01
{
    public static class Program
    {
        public static int Main()
        {
            string xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
                + "<!-- catalog header -->\n"
                + "<catalog version='2' region=\"eu\">\n"
                + "  <section name=\"books\">\n"
                + "    <item id=\"1\" active=\"true\">\n"
                + "      <title>A &amp; B &lt;101&gt; &#65;&#x42;</title>\n"
                + "      <price>29</price>\n"
                + "      <note><![CDATA[raw <tag> & \"quotes\"]]></note>\n"
                + "    </item>\n"
                + "    <item id=\"2\" active=\"false\">\n"
                + "      <title>Gamma</title>\n"
                + "      <price>45</price>\n"
                + "    </item>\n"
                + "    <tag code=\"x\" />\n"
                + "  </section>\n"
                + "  <section name=\"tools\">\n"
                + "    <item id=\"3\" active=\"true\">\n"
                + "      <title>Wrench &apos;Pro&apos;</title>\n"
                + "      <price>12</price>\n"
                + "    </item>\n"
                + "  </section>\n"
                + "</catalog>";

            XDocument doc = XDocument.Parse(xml);
            XElement root = doc.Root;
            Console.WriteLine("root:" + root.Name.LocalName + "|ver=" + root.Attribute("version").Value + "|reg=" + root.Attribute("region").Value);

            // foreach over Attributes()
            List<string> rootAttrs = new List<string>();
            foreach (XAttribute attr in root.Attributes())
            {
                rootAttrs.Add(attr.Name.LocalName + "=" + attr.Value);
            }
            Console.WriteLine("attrs:" + string.Join(",", rootAttrs));

            // LINQ over Elements() and Descendants()
            List<string> activeTitles = root
                .Descendants("item")
                .Where(e => e.Attribute("active").Value == "true")
                .OrderBy(e => int.Parse(e.Element("price").Value))
                .Select(e => e.Attribute("id").Value + ":" + e.Element("title").Value + "@" + e.Element("price").Value)
                .ToList();
            Console.WriteLine("active:" + string.Join("|", activeTitles));

            int sectionCount = root.Elements("section").Count();
            int totalDescendants = root.Descendants().Count();
            string cdataNote = root.Descendants("note").First().Value;
            bool selfClosingEmpty = root.Descendants("tag").First().IsEmpty;
            Console.WriteLine("counts:" + sectionCount + "," + totalDescendants + "|cdata=" + cdataNote + "|empty=" + selfClosingEmpty);

            // Construct and mutate XElement tree
            XElement built = new XElement("order",
                new XAttribute("id", 77),
                new XAttribute("currency", "EUR"),
                new XElement("line", new XAttribute("sku", "K-1"), "Alpha & Beta"),
                new XElement("line", new XAttribute("sku", "K-2"), 250),
                new XElement("marker"));
            built.SetAttributeValue("currency", "USD");
            built.SetAttributeValue("status", "open");
            built.SetAttributeValue("id", null);
            built.Add(new XElement("total", 999));

            string builtXml = built.ToString();
            XElement reparsed = XElement.Parse(builtXml);
            Console.WriteLine("built:" + reparsed.Name.LocalName
                + "|attrs=" + string.Join(",", reparsed.Attributes().Select(a => a.Name.LocalName + "=" + a.Value))
                + "|lines=" + string.Join(";", reparsed.Elements("line").Select(l => l.Attribute("sku").Value + ":" + l.Value))
                + "|total=" + reparsed.Element("total").Value
                + "|same=" + (builtXml == reparsed.ToString()));

            // XDocument.ToString() parity check (round-trip & exact string output)
            string docStr = doc.ToString();
            Console.WriteLine("doclen:" + docStr.Length + "|builtstr:" + builtXml);

            // Malformed XML must throw System.Xml.XmlException
            int exMask = 0;
            try { XDocument.Parse("<unclosed>"); } catch (XmlException) { exMask |= 1 << 0; }
            try { XDocument.Parse("<a></b>"); } catch (XmlException) { exMask |= 1 << 1; }
            try { XDocument.Parse("<a x=\"1\" x=\"2\" />"); } catch (XmlException) { exMask |= 1 << 2; }
            try { XElement.Parse("<a>&bogus;</a>"); } catch (XmlException) { exMask |= 1 << 3; }
            try { XDocument.Parse("<a/><b/>"); } catch (XmlException) { exMask |= 1 << 4; }
            try { XDocument.Parse("   "); } catch (XmlException) { exMask |= 1 << 5; }
            Console.WriteLine("xmlex:" + exMask);
            return 0;
        }
    }
}
"#;

const XJP_DIFF_02_JSON_CS: &str = r#"using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Phase20CJsonDiff02
{
    public sealed class LineItemDto
    {
        public string SkuCode { get; set; }
        public int UnitCount { get; set; }
        [JsonPropertyName("unit_price")]
        public decimal UnitPrice { get; set; }
    }

    public sealed class OrderEnvelopeDto
    {
        public int OrderId { get; set; }
        [JsonPropertyName("wire_key")]
        public string DisplayName { get; set; }
        public bool IsUrgent { get; set; }
        [JsonIgnore]
        public string InternalSecret { get; set; }
        public List<LineItemDto> Items { get; set; }
    }

    public static class Program
    {
        public static int Main()
        {
            OrderEnvelopeDto dto = new OrderEnvelopeDto
            {
                OrderId = 404,
                DisplayName = "Priority Box",
                IsUrgent = true,
                InternalSecret = "TOP_SECRET_DO_NOT_EMIT",
                Items = new List<LineItemDto>
                {
                    new LineItemDto { SkuCode = "A-10", UnitCount = 2, UnitPrice = 19.50m },
                    new LineItemDto { SkuCode = "B-20", UnitCount = 1, UnitPrice = 5.25m }
                }
            };

            // 1. Default options: PascalCase except [JsonPropertyName], [JsonIgnore] omitted
            string defaultJson = JsonSerializer.Serialize(dto);
            Console.WriteLine("default:" + defaultJson);

            // 2. CamelCase + WriteIndented + PropertyNameCaseInsensitive
            JsonSerializerOptions opts = new JsonSerializerOptions
            {
                WriteIndented = true,
                PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                PropertyNameCaseInsensitive = true
            };
            string camelIndented = JsonSerializer.Serialize(dto, opts);
            Console.WriteLine("camel_indented_begin");
            Console.WriteLine(camelIndented);
            Console.WriteLine("camel_indented_end");

            // 3. Case-insensitive deserialization + [JsonPropertyName] override + [JsonIgnore] exclusion
            string mixedCaseInput = "{\"ORDERID\":909,\"WIRE_KEY\":\"Case Test\",\"isurgent\":false,\"internalSecret\":\"SHOULD_STAY_NULL\",\"InternalSecret\":\"ALSO_IGNORED\",\"ITEMS\":[{\"skucode\":\"Z-9\",\"UNITCOUNT\":3,\"UNIT_PRICE\":12.75}]}";
            OrderEnvelopeDto parsedInsensitive = JsonSerializer.Deserialize<OrderEnvelopeDto>(mixedCaseInput, opts);
            Console.WriteLine("ci:" + parsedInsensitive.OrderId
                + "|" + parsedInsensitive.DisplayName
                + "|" + parsedInsensitive.IsUrgent
                + "|" + (parsedInsensitive.InternalSecret == null)
                + "|" + parsedInsensitive.Items.Count
                + "|" + parsedInsensitive.Items[0].SkuCode
                + ":" + parsedInsensitive.Items[0].UnitCount
                + ":" + parsedInsensitive.Items[0].UnitPrice);

            // 4. Case-sensitive deserialization rejects wrong-case keys (leaves default values)
            JsonSerializerOptions strictCamel = new JsonSerializerOptions
            {
                PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                PropertyNameCaseInsensitive = false
            };
            OrderEnvelopeDto parsedStrict = JsonSerializer.Deserialize<OrderEnvelopeDto>(mixedCaseInput, strictCamel);
            Console.WriteLine("strict:" + parsedStrict.OrderId + "|" + (parsedStrict.DisplayName == null) + "|" + (parsedStrict.Items == null));

            // 5. Utf8JsonWriter (compact + indented) -> MemoryStream -> JsonDocument.Parse
            MemoryStream compactStream = new MemoryStream();
            using (Utf8JsonWriter writer = new Utf8JsonWriter(compactStream))
            {
                writer.WriteStartObject();
                writer.WriteString("service", "forge-clr");
                writer.WriteNumber("port", 8080);
                writer.WriteNumber("uptime", 9_000_000_000L);
                writer.WriteNumber("ratio", 0.75);
                writer.WriteNumber("cost", 42.95m);
                writer.WriteBoolean("ready", true);
                writer.WriteNull("error");
                writer.WriteStartArray("tags");
                writer.WriteStringValue("xml");
                writer.WriteStringValue("json");
                writer.WriteStringValue((string)null);
                writer.WriteEndArray();
                writer.WriteStartObject("metrics");
                writer.WriteStartArray("samples");
                writer.WriteNumberValue(10);
                writer.WriteNumberValue(20.5);
                writer.WriteEndArray();
                writer.WriteEndObject();
                writer.WriteEndObject();
                writer.Flush();
            }
            string compactOut = Encoding.UTF8.GetString(compactStream.ToArray());
            Console.WriteLine("writer_compact:" + compactOut);

            using (JsonDocument doc = JsonDocument.Parse(compactOut))
            {
                JsonElement root = doc.RootElement;
                Console.WriteLine("doc_verify:"
                    + root.GetProperty("service").GetString() + "|"
                    + root.GetProperty("port").GetInt32() + "|"
                    + root.GetProperty("uptime").GetInt64() + "|"
                    + root.GetProperty("cost").GetDecimal() + "|"
                    + root.GetProperty("ready").GetBoolean() + "|"
                    + root.GetProperty("error").ValueKind + "|"
                    + root.GetProperty("tags").GetArrayLength() + "|"
                    + root.GetProperty("metrics").GetProperty("samples")[1].GetDouble());
            }

            MemoryStream indentedStream = new MemoryStream();
            JsonWriterOptions writerOpts = new JsonWriterOptions { Indented = true };
            using (Utf8JsonWriter w2 = new Utf8JsonWriter(indentedStream, writerOpts))
            {
                w2.WriteStartObject();
                w2.WriteString("mode", "pretty");
                w2.WriteStartArray("emptyArr");
                w2.WriteEndArray();
                w2.WriteStartObject("nested");
                w2.WriteNumber("v", 7);
                w2.WriteEndObject();
                w2.WriteEndObject();
            }
            string indentedOut = Encoding.UTF8.GetString(indentedStream.ToArray());
            Console.WriteLine("writer_indented_begin");
            Console.WriteLine(indentedOut);
            Console.WriteLine("writer_indented_end");
            return 0;
        }
    }
}
"#;

const XJP_DIFF_03_PQ_CS: &str = r#"using System;
using System.Collections.Generic;

namespace Phase20CPriorityQueueDiff03
{
    public static class Program
    {
        public static int Main()
        {
            // 1. PriorityQueue<string, int> core operations
            PriorityQueue<string, int> pq = new PriorityQueue<string, int>();
            bool emptyTryDeq = pq.TryDequeue(out string e0, out int p0);
            bool emptyTryPeek = pq.TryPeek(out string e1, out int p1);
            int exMask = 0;
            try { pq.Dequeue(); } catch (InvalidOperationException) { exMask |= 1 << 0; }
            try { pq.Peek(); } catch (InvalidOperationException) { exMask |= 1 << 1; }

            // EnqueueDequeue on empty returns incoming element directly
            string direct = pq.EnqueueDequeue("solo", 50);
            Console.WriteLine("empty:" + emptyTryDeq + "," + emptyTryPeek + "," + (e0 == null) + "," + p0 + "," + (e1 == null) + "," + p1 + "|direct=" + direct + "|cnt=" + pq.Count + "|ex=" + exMask);

            pq.Enqueue("low", 30);
            pq.Enqueue("critical", 1);
            pq.Enqueue("medium", 15);
            pq.Enqueue("high", 5);

            string peeked = pq.Peek();
            bool tpOk = pq.TryPeek(out string tpElem, out int tpPrio);
            // EnqueueDequeue with smaller priority (0 < 1) returns incoming element
            string edSmall = pq.EnqueueDequeue("urgent", 0);
            // EnqueueDequeue with larger priority (10 > 1) swaps out "critical" and inserts "mid-high"@10
            string edSwap = pq.EnqueueDequeue("mid-high", 10);

            List<string> drained = new List<string>();
            while (pq.TryDequeue(out string item, out int prio))
            {
                drained.Add(item + ":" + prio);
            }
            Console.WriteLine("str_int:peek=" + peeked + "|tp=" + tpOk + ":" + tpElem + ":" + tpPrio + "|ed=" + edSmall + "," + edSwap + "|drain=" + string.Join(",", drained) + "|cnt=" + pq.Count);

            // 2. Clear + string & DateTime & decimal priorities
            pq.Enqueue("temp1", 2);
            pq.Enqueue("temp2", 1);
            pq.Clear();
            Console.WriteLine("cleared:" + pq.Count);

            PriorityQueue<int, decimal> decPq = new PriorityQueue<int, decimal>();
            decPq.Enqueue(100, 12.50m);
            decPq.Enqueue(200, 3.25m);
            decPq.Enqueue(300, 7.75m);
            Console.WriteLine("dec:" + decPq.Dequeue() + "," + decPq.Dequeue() + "," + decPq.Dequeue());

            PriorityQueue<string, DateTime> dtPq = new PriorityQueue<string, DateTime>();
            dtPq.Enqueue("t3", new DateTime(2026, 6, 15, 0, 0, 0, DateTimeKind.Utc));
            dtPq.Enqueue("t1", new DateTime(2026, 1, 10, 0, 0, 0, DateTimeKind.Utc));
            dtPq.Enqueue("t2", new DateTime(2026, 3, 20, 0, 0, 0, DateTimeKind.Utc));
            Console.WriteLine("dt:" + dtPq.Dequeue() + "," + dtPq.Dequeue() + "," + dtPq.Dequeue());

            PriorityQueue<int, string> strPrioPq = new PriorityQueue<int, string>();
            strPrioPq.Enqueue(3, "charlie");
            strPrioPq.Enqueue(1, "alpha");
            strPrioPq.Enqueue(2, "bravo");
            Console.WriteLine("strprio:" + strPrioPq.Dequeue() + "," + strPrioPq.Dequeue() + "," + strPrioPq.Dequeue());

            // 3. Deterministic Dijkstra shortest-path workload using PriorityQueue<int, double>
            // 6-node directed weighted graph (unique shortest paths to every vertex)
            int n = 6;
            List<int>[] adjTo = new List<int>[n];
            List<double>[] adjW = new List<double>[n];
            for (int i = 0; i < n; i++)
            {
                adjTo[i] = new List<int>();
                adjW[i] = new List<double>();
            }
            AddEdge(adjTo, adjW, 0, 1, 2.5);
            AddEdge(adjTo, adjW, 0, 2, 6.0);
            AddEdge(adjTo, adjW, 1, 2, 2.0);
            AddEdge(adjTo, adjW, 1, 3, 7.5);
            AddEdge(adjTo, adjW, 2, 3, 1.5);
            AddEdge(adjTo, adjW, 2, 4, 4.25);
            AddEdge(adjTo, adjW, 3, 4, 1.0);
            AddEdge(adjTo, adjW, 3, 5, 5.0);
            AddEdge(adjTo, adjW, 4, 5, 2.5);

            double[] dist = new double[n];
            int[] prev = new int[n];
            for (int i = 0; i < n; i++)
            {
                dist[i] = double.PositiveInfinity;
                prev[i] = -1;
            }
            dist[0] = 0.0;

            PriorityQueue<int, double> frontier = new PriorityQueue<int, double>();
            frontier.Enqueue(0, 0.0);

            List<int> settledOrder = new List<int>();
            while (frontier.TryDequeue(out int u, out double d))
            {
                if (d > dist[u])
                {
                    continue;
                }
                settledOrder.Add(u);
                for (int i = 0; i < adjTo[u].Count; i++)
                {
                    int v = adjTo[u][i];
                    double nd = d + adjW[u][i];
                    if (nd < dist[v])
                    {
                        dist[v] = nd;
                        prev[v] = u;
                        frontier.Enqueue(v, nd);
                    }
                }
            }

            List<int> path = new List<int>();
            for (int cur = 5; cur != -1; cur = prev[cur])
            {
                path.Add(cur);
            }
            path.Reverse();

            Console.WriteLine("dijkstra:settled=" + string.Join(",", settledOrder)
                + "|dist=" + string.Join(",", dist)
                + "|path=" + string.Join("->", path));
            return 0;
        }

        private static void AddEdge(List<int>[] to, List<double>[] w, int u, int v, double weight)
        {
            to[u].Add(v);
            w[u].Add(weight);
        }
    }
}
"#;

fn run_diff_suite(name: &str, source: &str) -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(name, source, config)?;

        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            ".NET 10 oracle failed for `{name}` ({config}): stderr={}",
            dotnet.stderr
        );
        assert!(
            dotnet.stderr.is_empty(),
            ".NET 10 oracle produced stderr for `{name}` ({config}): {}",
            dotnet.stderr
        );

        let forge = runner.run_forge_in_process(compiled.dll_path())?;
        assert_eq!(
            forge.exit_code, dotnet.exit_code,
            "in-process exit code mismatch for `{name}` ({config})"
        );
        assert_eq!(
            forge.stdout, dotnet.stdout,
            "in-process stdout mismatch for `{name}` ({config})\n--- .NET 10 ---\n{}\n--- ForgeCLR ---\n{}",
            dotnet.stdout, forge.stdout
        );

        let cli = runner.run_forge_cli(compiled.dll_path())?;
        assert!(
            cli.stderr.is_empty(),
            "forge-run CLI produced stderr for `{name}` ({config}): {}",
            cli.stderr
        );
        assert_eq!(
            cli.exit_code, dotnet.exit_code,
            "forge-run CLI exit code mismatch for `{name}` ({config})"
        );
        assert_eq!(
            cli.stdout, dotnet.stdout,
            "forge-run CLI stdout mismatch for `{name}` ({config})\n--- .NET 10 ---\n{}\n--- forge-run ---\n{}",
            dotnet.stdout, cli.stdout
        );
    }
    Ok(())
}

#[test]
fn xjp_diff_01_xdocument_xelement_linq_and_xml_exception() -> Result<(), Box<dyn Error>> {
    run_diff_suite("Phase20CXmlDiff01", XJP_DIFF_01_XML_CS)
}

#[test]
fn xjp_diff_02_json_options_attributes_and_utf8_writer() -> Result<(), Box<dyn Error>> {
    run_diff_suite("Phase20CJsonDiff02", XJP_DIFF_02_JSON_CS)
}

#[test]
fn xjp_diff_03_priority_queue_heap_and_dijkstra() -> Result<(), Box<dyn Error>> {
    run_diff_suite("Phase20CPriorityQueueDiff03", XJP_DIFF_03_PQ_CS)
}
