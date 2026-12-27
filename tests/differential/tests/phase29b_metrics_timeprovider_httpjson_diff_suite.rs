//! Automated `.NET 10 LTS` vs `ForgeCLR` Debug + Release differential test suite for
//! Phase 29B:
//!
//! 1. `diff_29b_01_metrics_and_timeprovider`: verifies managed `System.Diagnostics.Metrics`
//!    (`Meter`, `Counter<long>`, `UpDownCounter<int>`, `Histogram<double>`, `MeterListener`
//!    with tags, state, retroactive + live `InstrumentPublished`, and disposal) AND
//!    `System.TimeProvider` (`TimeProvider.System` singleton + custom `FakeTimeProvider`
//!    subclass overriding `GetUtcNow`, `GetTimestamp`, and `TimestampFrequency` +
//!    `GetElapsedTime`) in both `Debug` and `Release`.
//! 2. `diff_29b_02_httpclient_json_extensions_loopback`: spins up a real `127.0.0.1:0`
//!    loopback HTTP/1.1 JSON API server and runs a `.NET 10` C# client exercising
//!    `HttpClientJsonExtensions.GetFromJsonAsync<T>`,
//!    `HttpClientJsonExtensions.PostAsJsonAsync<T>`,
//!    `HttpContentJsonExtensions.ReadFromJsonAsync<T>`, and `JsonContent.Create<T>` with
//!    `JsonSerializerOptions { PropertyNameCaseInsensitive = true }`, verifying exact stdout
//!    parity against `dotnet` in both `Debug` and `Release`.

#![forbid(unsafe_code)]

use std::error::Error;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use forge_clr::{ExecutionConfig, ExecutionMode, ForgeClrRuntime, ManagedAssembly};
use forge_differential::{BuildConfiguration, DifferentialRunner};

const DIFF_29B_01_METRICS_AND_TIMEPROVIDER_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Diagnostics.Metrics;
using System.Globalization;

namespace Phase29BMetricsTimeProvider
{
    public sealed class FakeTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;
        private long _timestamp;
        private readonly long _frequency;

        public FakeTimeProvider(DateTimeOffset startUtc, long frequency)
        {
            _utcNow = startUtc;
            _frequency = frequency;
        }

        public override long TimestampFrequency => _frequency;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public override long GetTimestamp() => _timestamp;

        public void Advance(TimeSpan delta)
        {
            _utcNow = _utcNow + delta;
            _timestamp += (long)(delta.Ticks * ((double)_frequency / TimeSpan.TicksPerSecond));
        }
    }

    public sealed class DefaultFreqFakeTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;
        private long _timestamp;

        public DefaultFreqFakeTimeProvider(DateTimeOffset startUtc)
        {
            _utcNow = startUtc;
        }

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public override long GetTimestamp() => _timestamp;

        public void AdvanceTicks(long ticks)
        {
            _timestamp += ticks;
            _utcNow = _utcNow.AddTicks(ticks);
        }
    }

    public sealed class BadFreqTimeProvider : TimeProvider
    {
        public override long TimestampFrequency => 0;
    }

    public static class Program
    {
        private static string FormatTags(ReadOnlySpan<KeyValuePair<string, object>> tags)
        {
            if (tags.Length == 0)
            {
                return "-";
            }
            string acc = "";
            for (int i = 0; i < tags.Length; i++)
            {
                if (i > 0) acc += ",";
                acc += tags[i].Key + "=" + tags[i].Value;
            }
            return acc;
        }

        public static int Main()
        {
            // -----------------------------------------------------------------
            // 1. System.Diagnostics.Metrics
            // -----------------------------------------------------------------
            var published = new List<string>();
            var events = new List<string>();
            long counterTotal = 0;
            int upDownTotal = 0;
            double histogramTotal = 0.0;

            using (var meter = new Meter("Forge.Demo.Metrics", "1.2.3"))
            {
                // Created BEFORE listener.Start() -> tests retroactive publication.
                Counter<long> reqCounter = meter.CreateCounter<long>("http.requests", "req", "Total HTTP requests");

                using (var listener = new MeterListener())
                {
                    listener.InstrumentPublished = (instrument, l) =>
                    {
                        if (instrument.Meter.Name == "Forge.Demo.Metrics")
                        {
                            published.Add(instrument.Name + ":" + instrument.Unit + ":" + instrument.Description);
                            l.EnableMeasurementEvents(instrument, "st:" + instrument.Name);
                        }
                    };

                    listener.SetMeasurementEventCallback<long>((inst, val, tags, state) =>
                    {
                        counterTotal += val;
                        events.Add("L:" + inst.Name + "=" + val + "[" + FormatTags(tags) + "]@" + state);
                    });
                    listener.SetMeasurementEventCallback<int>((inst, val, tags, state) =>
                    {
                        upDownTotal += val;
                        events.Add("I:" + inst.Name + "=" + val + "[" + FormatTags(tags) + "]@" + state);
                    });
                    listener.SetMeasurementEventCallback<double>((inst, val, tags, state) =>
                    {
                        histogramTotal += val;
                        events.Add("D:" + inst.Name + "=" + val.ToString("F1", CultureInfo.InvariantCulture) + "[" + FormatTags(tags) + "]@" + state);
                    });

                    listener.Start();

                    // Created AFTER listener.Start() -> tests live publication.
                    UpDownCounter<int> queueDepth = meter.CreateUpDownCounter<int>("queue.depth", "items", "Active queue depth");
                    Histogram<double> latency = meter.CreateHistogram<double>("latency.ms", "ms", "Request latency");

                    bool enabledBefore = reqCounter.Enabled && queueDepth.Enabled && latency.Enabled;

                    reqCounter.Add(1L);
                    reqCounter.Add(5L, new KeyValuePair<string, object>("route", "/api"));
                    reqCounter.Add(
                        3L,
                        new KeyValuePair<string, object>("route", "/health"),
                        new KeyValuePair<string, object>("status", 200));
                    reqCounter.Add(
                        2L,
                        new KeyValuePair<string, object>[]
                        {
                            new KeyValuePair<string, object>("env", "prod"),
                            new KeyValuePair<string, object>("tier", 1),
                        });

                    queueDepth.Add(10, new KeyValuePair<string, object>("q", "jobs"));
                    queueDepth.Add(-4, new KeyValuePair<string, object>("q", "jobs"));
                    queueDepth.Add(-9);

                    latency.Record(12.5, new KeyValuePair<string, object>("op", "read"));
                    latency.Record(37.5, new KeyValuePair<string, object>("op", "write"));

                    Console.WriteLine("meter:" + meter.Name + "|" + meter.Version + "|" + enabledBefore);
                    Console.WriteLine("pub:" + string.Join(";", published));
                    Console.WriteLine("ev:" + string.Join("|", events));
                    Console.WriteLine(
                        "sums:" + counterTotal + "," + upDownTotal + ","
                        + histogramTotal.ToString("F1", CultureInfo.InvariantCulture));
                }

                // After listener disposal, recording must be a no-op and Enabled must be false.
                reqCounter.Add(999L);
                Console.WriteLine("post:" + reqCounter.Enabled + "," + counterTotal);
            }

            // -----------------------------------------------------------------
            // 2. System.TimeProvider (TimeProvider.System + FakeTimeProvider)
            // -----------------------------------------------------------------
            bool sysSame = object.ReferenceEquals(TimeProvider.System, TimeProvider.System);
            bool sysFreqPos = TimeProvider.System.TimestampFrequency > 0;
            DateTimeOffset sysUtc = TimeProvider.System.GetUtcNow();
            DateTimeOffset sysLocal = TimeProvider.System.GetLocalNow();
            bool sysYearOk = sysUtc.Year >= 2024;
            bool sysLocalClose = Math.Abs((sysLocal - sysUtc).TotalSeconds) < 5.0;
            long st0 = TimeProvider.System.GetTimestamp();
            long st1 = TimeProvider.System.GetTimestamp();
            bool sysMono = st1 >= st0
                && TimeProvider.System.GetElapsedTime(st0, st1) >= TimeSpan.Zero
                && TimeProvider.System.GetElapsedTime(st0) >= TimeSpan.Zero;

            Console.WriteLine(
                "sys:" + sysSame + "," + sysFreqPos + "," + sysYearOk + "," + sysLocalClose + "," + sysMono);

            // Polymorphic base-typed FakeTimeProvider (custom 1 kHz frequency).
            var fake = new FakeTimeProvider(new DateTimeOffset(2026, 6, 15, 12, 30, 0, TimeSpan.Zero), 1000L);
            TimeProvider tp = fake;
            long t0 = tp.GetTimestamp();
            DateTimeOffset u0 = tp.GetUtcNow();
            DateTimeOffset l0 = tp.GetLocalNow();
            fake.Advance(TimeSpan.FromMilliseconds(250));
            long t1 = tp.GetTimestamp();
            TimeSpan e01 = tp.GetElapsedTime(t0, t1);
            TimeSpan e0Now = tp.GetElapsedTime(t0);
            TimeSpan eNeg = tp.GetElapsedTime(t1, t0);
            fake.Advance(TimeSpan.FromSeconds(1.5));
            TimeSpan eTotal = tp.GetElapsedTime(t0);

            // Default-frequency subclass (inherits TimeProvider.TimestampFrequency = 10_000_000).
            var defFake = new DefaultFreqFakeTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
            TimeProvider defTp = defFake;
            long d0 = defTp.GetTimestamp();
            defFake.AdvanceTicks(TimeSpan.FromMilliseconds(500).Ticks);
            TimeSpan dElapsed = defTp.GetElapsedTime(d0);

            int tpExMask = 0;
            TimeProvider badTp = new BadFreqTimeProvider();
            try
            {
                _ = badTp.GetElapsedTime(0L, 10L);
            }
            catch (InvalidOperationException)
            {
                tpExMask |= 1;
            }

            Console.WriteLine(
                "fake:" + u0.ToString("O") + "|" + (l0 == u0) + "|" + l0.ToUniversalTime().ToString("O")
                + "|" + tp.TimestampFrequency + "|" + t0 + "->" + t1
                + "|" + ((long)e01.TotalMilliseconds) + "," + ((long)e0Now.TotalMilliseconds)
                + "," + ((long)eNeg.TotalMilliseconds) + "," + ((long)eTotal.TotalMilliseconds)
                + "|" + defTp.GetUtcNow().ToString("O") + "|" + ((long)dElapsed.TotalMilliseconds)
                + "|" + tpExMask);

            return 0;
        }
    }
}
"#;

struct JsonApiLoopbackServer {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl JsonApiLoopbackServer {
    fn start() -> Result<Self, Box<dyn Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown);

        let handle = thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if flag.load(Ordering::SeqCst) {
                    break;
                }
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = handle_json_api_connection(&mut stream);
            }
        });

        Ok(Self {
            addr,
            shutdown,
            handle: Some(handle),
        })
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }
}

impl Drop for JsonApiLoopbackServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_json_api_connection(stream: &mut TcpStream) -> std::io::Result<()> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    let header_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = header_str.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let mut content_length = 0usize;
    let mut is_chunked = false;
    let mut req_content_type = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k.trim().eq_ignore_ascii_case("content-type") {
                req_content_type = v.trim().to_ascii_lowercase();
            }
        }
    }

    let body_start = header_end + 4;
    let mut body = raw[body_start..].to_vec();
    if is_chunked {
        while !body.windows(5).any(|w| w == b"0\r\n\r\n") {
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body = decode_chunked_request_body(&body);
    } else {
        while body.len() < content_length {
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(content_length);
    }

    if first_line.starts_with("GET /api/item/42 ") {
        let resp_body = r#"{"id":42,"name":"ForgeItem","score":98.5,"active":true}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        stream.write_all(resp.as_bytes())?;
    } else if first_line.starts_with("POST /api/items ") {
        let parsed: serde_json::Value =
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        let name = parsed
            .get("Name")
            .or_else(|| parsed.get("name"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        let score = parsed
            .get("Score")
            .or_else(|| parsed.get("score"))
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.0);
        let active = parsed
            .get("Active")
            .or_else(|| parsed.get("active"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let ct_is_json = req_content_type.starts_with("application/json");
        let resp_body = format!(
            r#"{{"id":101,"name":"{name}","score":{score},"active":{active},"status":"created","jsonContentType":{ct_is_json}}}"#
        );
        let resp = format!(
            "HTTP/1.1 201 Created\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        stream.write_all(resp.as_bytes())?;
    } else {
        let resp_body = r#"{"error":"not_found"}"#;
        let resp = format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        stream.write_all(resp.as_bytes())?;
    }
    stream.flush()
}

fn decode_chunked_request_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&raw[pos..pos + rel_crlf]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        pos += rel_crlf + 2;
        if chunk_size == 0 {
            break;
        }
        let end = (pos + chunk_size).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    out
}

#[test]
fn diff_29b_01_metrics_and_timeprovider() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source(
            "Diff29BMetricsTimeProvider",
            DIFF_29B_01_METRICS_AND_TIMEPROVIDER_CS,
            config,
        )?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({config}): {}",
            dotnet.stderr
        );
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;
        let mut rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let forge = rt.execute_entry_point(&assembly)?;
        assert_eq!(forge.exit_code, dotnet.exit_code);
        assert_eq!(
            forge.stdout, dotnet.stdout,
            "diff_29b_01_metrics_and_timeprovider mismatch in {config}"
        );
        assert!(
            dotnet
                .stdout
                .contains("meter:Forge.Demo.Metrics|1.2.3|True")
        );
        assert!(dotnet.stdout.contains("sums:11,-3,50.0"));
        assert!(dotnet.stdout.contains("post:False,11"));
        assert!(dotnet.stdout.contains("sys:True,True,True,True,True"));
        assert!(
            dotnet
                .stdout
                .contains("fake:2026-06-15T12:30:00.0000000+00:00|True|")
        );
        assert!(
            dotnet
                .stdout
                .contains("|1000|0->250|250,250,-250,1750|2026-01-01T00:00:00.5000000+00:00|500|1")
        );
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn diff_29b_02_httpclient_json_extensions_loopback() -> Result<(), Box<dyn Error>> {
    let server = JsonApiLoopbackServer::start()?;
    let base_url = server.base_url();

    let program_cs = format!(
        r#"using System;
using System.Globalization;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading.Tasks;

namespace Phase29BHttpJson
{{
    public class ItemDto
    {{
        public int Id {{ get; set; }}
        public string Name {{ get; set; }}
        public double Score {{ get; set; }}
        public bool Active {{ get; set; }}
    }}

    public class CreateItemRequest
    {{
        public string Name {{ get; set; }}
        public double Score {{ get; set; }}
        public bool Active {{ get; set; }}
    }}

    public class CreateItemResponse
    {{
        public int Id {{ get; set; }}
        public string Name {{ get; set; }}
        public double Score {{ get; set; }}
        public bool Active {{ get; set; }}
        public string Status {{ get; set; }}
        public bool JsonContentType {{ get; set; }}
    }}

    public static class Program
    {{
        public static async Task<int> Main()
        {{
            var opts = new JsonSerializerOptions {{ PropertyNameCaseInsensitive = true }};
            using (var client = new HttpClient())
            {{
                // 1. GetFromJsonAsync<T> with PropertyNameCaseInsensitive = true
                ItemDto item = await client.GetFromJsonAsync<ItemDto>("{base_url}/api/item/42", opts);
                Console.WriteLine(
                    "get:" + item.Id + "|" + item.Name + "|"
                    + item.Score.ToString("F1", CultureInfo.InvariantCulture) + "|" + item.Active);

                // 2. PostAsJsonAsync<T> + HttpContent.ReadFromJsonAsync<T>
                var req = new CreateItemRequest {{ Name = "Rocket", Score = 77.25, Active = true }};
                using (HttpResponseMessage postResp = await client.PostAsJsonAsync("{base_url}/api/items", req, opts))
                {{
                    CreateItemResponse created = await postResp.Content.ReadFromJsonAsync<CreateItemResponse>(opts);
                    Console.WriteLine(
                        "post:" + (int)postResp.StatusCode + "|" + postResp.IsSuccessStatusCode + "|"
                        + created.Id + "|" + created.Name + "|"
                        + created.Score.ToString("F2", CultureInfo.InvariantCulture) + "|"
                        + created.Active + "|" + created.Status + "|" + created.JsonContentType);
                }}

                // 3. JsonContent.Create<T> sets Content-Type: application/json; charset=utf-8
                //    and round-trips via ReadFromJsonAsync<T> and PostAsync
                using (JsonContent jc = JsonContent.Create(new CreateItemRequest {{ Name = "Direct", Score = 12.5, Active = false }}))
                {{
                    string ctStr = jc.Headers.ContentType.ToString();
                    string mt = jc.Headers.ContentType.MediaType;
                    string cs = jc.Headers.ContentType.CharSet;
                    CreateItemRequest localRead = await jc.ReadFromJsonAsync<CreateItemRequest>(opts);
                    using (HttpResponseMessage directResp = await client.PostAsync("{base_url}/api/items", jc))
                    {{
                        CreateItemResponse directCreated = await directResp.Content.ReadFromJsonAsync<CreateItemResponse>(opts);
                        Console.WriteLine(
                            "jc:" + ctStr + "|" + mt + "|" + cs + "|"
                            + localRead.Name + "," + localRead.Score.ToString("F1", CultureInfo.InvariantCulture) + "," + localRead.Active
                            + "|" + (int)directResp.StatusCode + "|" + directCreated.Name + "|" + directCreated.JsonContentType);
                    }}
                }}

                // 4. Non-2xx status code faults GetFromJsonAsync<T> with HttpRequestException
                bool caught404 = false;
                try
                {{
                    _ = await client.GetFromJsonAsync<ItemDto>("{base_url}/api/missing", opts);
                }}
                catch (HttpRequestException)
                {{
                    caught404 = true;
                }}
                Console.WriteLine("err404:" + caught404);
            }}
            return 0;
        }}
    }}
}}
"#
    );

    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let compiled = runner.compile_csharp_source("Diff29BHttpJson", &program_cs, config)?;
        let dotnet = runner.run_dotnet(compiled.dll_path())?;
        assert_eq!(
            dotnet.exit_code, 0,
            "dotnet failed ({config}): {}",
            dotnet.stderr
        );
        let assembly = ManagedAssembly::from_file(compiled.dll_path())?;
        let mut rt = ForgeClrRuntime::with_config(ExecutionConfig::default())
            .with_execution_mode(ExecutionMode::InterpreterOnly);
        let forge = rt.execute_entry_point(&assembly)?;
        assert_eq!(forge.exit_code, dotnet.exit_code);
        assert_eq!(
            forge.stdout, dotnet.stdout,
            "diff_29b_02_httpclient_json_extensions_loopback mismatch in {config}"
        );
        assert!(dotnet.stdout.contains("get:42|ForgeItem|98.5|True"));
        assert!(
            dotnet
                .stdout
                .contains("post:201|True|101|Rocket|77.25|True|created|True")
        );
        assert!(dotnet.stdout.contains("jc:application/json; charset=utf-8|application/json|utf-8|Direct,12.5,False|201|Direct|True"));
        assert!(dotnet.stdout.contains("err404:True"));
    }
    Ok(())
}
