//! Automated `.NET 10 LTS` vs `ForgeCLR` Phase 11B differential test suite covering:
//!
//! 1. `bcl_diff_01`: `System.Text.Json.JsonSerializer` (POCOs, `List<int>`,
//!    `Dictionary<string, int>`, arrays, string escaping, and catchable `JsonException`).
//! 2. `bcl_diff_02`: `System.Reflection` + `ldtoken` + `Object.GetType` + `MethodInfo.Invoke`
//!    (instance and static reflection dispatch, properties, fields, primitives).
//! 3. `bcl_diff_03`: `System.Net.Http.HttpClient` + `async`/`await` + `JsonSerializer` over
//!    an ephemeral in-process loopback server (`127.0.0.1:0`) with zero external network access.
//!
//! Every test compiles the exact same C# `net10.0` source in **both** `Debug` and `Release`
//! configurations and verifies byte-for-byte identical `stdout` and exit code across
//! Microsoft `.NET 10 LTS`, in-process `ForgeClrRuntime`, and the standalone `forge-run` CLI.

#![forbid(unsafe_code)]

use std::error::Error;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use forge_differential::{BuildConfiguration, DifferentialOutcome, DifferentialRunner};

fn assert_differential_parity(outcome: &DifferentialOutcome) {
    assert!(
        outcome.matched,
        "differential mismatch for `{}` ({}):\n\
         dotnet_exit_code = {}\n\
         forge_exit_code  = {}\n\
         cli_exit_code    = {:?}\n\
         dotnet_stdout    = {:?}\n\
         forge_stdout     = {:?}\n\
         cli_stdout       = {:?}\n\
         dotnet_stderr    = {:?}\n\
         cli_stderr       = {:?}",
        outcome.program_name,
        outcome.configuration,
        outcome.dotnet_exit_code,
        outcome.forge_exit_code,
        outcome.forge_cli_exit_code,
        outcome.dotnet_stdout,
        outcome.forge_stdout,
        outcome.forge_cli_stdout,
        outcome.dotnet_stderr,
        outcome.forge_cli_stderr,
    );
    assert_eq!(outcome.dotnet_exit_code, outcome.forge_exit_code);
    assert_eq!(outcome.dotnet_stdout, outcome.forge_stdout);
    assert_eq!(outcome.cli_matched, Some(true));
    assert!(
        outcome.forge_instructions_executed > 0,
        "expected ForgeCLR to execute CIL instructions for `{}` ({})",
        outcome.program_name,
        outcome.configuration
    );
}

const BCL_DIFF_01_JSON_CS: &str = r#"using System;
using System.Collections.Generic;
using System.Text.Json;

namespace DiffPhase11BJson
{
    public class ServiceInfo
    {
        public string Name { get; set; }
        public int Version { get; set; }
        public bool Active { get; set; }
    }

    public static class Program
    {
        public static int Main()
        {
            ServiceInfo original = new ServiceInfo
            {
                Name = "FORGE \"v11\"\nLine2\\End",
                Version = 10,
                Active = true
            };

            string pocoJson = JsonSerializer.Serialize(original);
            Console.WriteLine("poco_json=" + pocoJson);

            ServiceInfo decoded = JsonSerializer.Deserialize<ServiceInfo>(pocoJson);
            Console.WriteLine("decoded_name=" + decoded.Name);
            Console.WriteLine("decoded_version=" + decoded.Version);
            Console.WriteLine("decoded_active=" + decoded.Active);

            List<int> nums = new List<int>();
            nums.Add(3);
            nums.Add(14);
            nums.Add(159);
            string listJson = JsonSerializer.Serialize(nums);
            Console.WriteLine("list_json=" + listJson);

            List<int> numsBack = JsonSerializer.Deserialize<List<int>>(listJson);
            Console.WriteLine("list_count=" + numsBack.Count);
            Console.WriteLine("list_sum=" + (numsBack[0] + numsBack[1] + numsBack[2]));

            Dictionary<string, int> scores = new Dictionary<string, int>();
            scores["alpha"] = 100;
            scores["beta"] = 250;
            string dictJson = JsonSerializer.Serialize(scores);
            Console.WriteLine("dict_json=" + dictJson);

            Dictionary<string, int> scoresBack = JsonSerializer.Deserialize<Dictionary<string, int>>(dictJson);
            Console.WriteLine("dict_count=" + scoresBack.Count);
            Console.WriteLine("dict_alpha=" + scoresBack["alpha"]);
            Console.WriteLine("dict_beta=" + scoresBack["beta"]);

            int[] arr = new int[] { 7, 8, 9 };
            string arrJson = JsonSerializer.Serialize(arr);
            Console.WriteLine("arr_json=" + arrJson);
            int[] arrBack = JsonSerializer.Deserialize<int[]>(arrJson);
            Console.WriteLine("arr_len=" + arrBack.Length + ",arr_last=" + arrBack[2]);

            bool caughtJsonEx = false;
            try
            {
                JsonSerializer.Deserialize<ServiceInfo>("{not_valid_json");
            }
            catch (JsonException)
            {
                caughtJsonEx = true;
            }
            Console.WriteLine("caught_json_exception=" + caughtJsonEx);

            return caughtJsonEx && decoded.Version == 10 && decoded.Active ? 0 : 1;
        }
    }
}
"#;

#[test]
fn bcl_diff_01_system_text_json_debug_and_release() -> Result<(), Box<dyn Error>> {
    let runner = DifferentialRunner::new();

    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("BclDiff01Json", BCL_DIFF_01_JSON_CS, config)?;
        assert_differential_parity(&outcome);
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert!(outcome.forge_stdout.contains(
            r#"poco_json={"Name":"FORGE \u0022v11\u0022\nLine2\\End","Version":10,"Active":true}"#
        ));
        assert!(outcome.forge_stdout.contains("list_json=[3,14,159]"));
        assert!(
            outcome
                .forge_stdout
                .contains(r#"dict_json={"alpha":100,"beta":250}"#)
        );
        assert!(outcome.forge_stdout.contains("arr_json=[7,8,9]"));
        assert!(outcome.forge_stdout.contains("caught_json_exception=True"));
    }

    Ok(())
}

const BCL_DIFF_02_REFLECTION_CS: &str = r#"using System;
using System.Reflection;

namespace DiffPhase11BReflection
{
    public class MyService
    {
        public int Tag;
        public string Label { get; set; }
        public int Scale { get; set; }

        public MyService(string label, int scale)
        {
            Label = label;
            Scale = scale;
            Tag = 99;
        }

        public int Compute(int a, int b)
        {
            return (a * b) * Scale;
        }

        public static int AddStatic(int x, int y)
        {
            return x + y;
        }
    }

    public static class Program
    {
        public static int Main()
        {
            MyService instance = new MyService("forge-svc", 1);

            Type t1 = typeof(MyService);
            Type t2 = instance.GetType();
            Console.WriteLine("same_type=" + (t1 == t2));
            Console.WriteLine("ref_eq=" + object.ReferenceEquals(t1, t2));
            Console.WriteLine("name=" + t1.Name);
            Console.WriteLine("full_name=" + t1.FullName);
            Console.WriteLine("namespace=" + t1.Namespace);
            Console.WriteLine("is_class=" + t1.IsClass);
            Console.WriteLine("is_value_type=" + t1.IsValueType);

            PropertyInfo[] props = t1.GetProperties();
            Console.WriteLine("prop_count=" + props.Length);
            Console.WriteLine("prop0=" + props[0].Name);
            Console.WriteLine("prop1=" + props[1].Name);

            FieldInfo[] fields = t1.GetFields();
            Console.WriteLine("field_count=" + fields.Length);
            Console.WriteLine("field0=" + fields[0].Name);

            MethodInfo computeMethod = t1.GetMethod("Compute");
            Console.WriteLine("method_name=" + computeMethod.Name);
            object resultObj = computeMethod.Invoke(instance, new object[] { 6, 7 });
            int result = (int)resultObj;
            Console.WriteLine("invoke_result=" + result);

            MethodInfo staticMethod = t1.GetMethod("AddStatic");
            int staticResult = (int)staticMethod.Invoke(null, new object[] { 19, 23 });
            Console.WriteLine("static_invoke=" + staticResult);

            Console.WriteLine("int_full=" + typeof(int).FullName);
            Console.WriteLine("str_name=" + typeof(string).Name);
            Console.WriteLine("bool_vt=" + typeof(bool).IsValueType);
            Console.WriteLine("boxed_get_type=" + 42.GetType().FullName);

            return (result == 42 && staticResult == 42 && props.Length == 2) ? 0 : 1;
        }
    }
}
"#;

#[test]
fn bcl_diff_02_system_reflection_ldtoken_and_invoke_debug_and_release() -> Result<(), Box<dyn Error>>
{
    let runner = DifferentialRunner::new();

    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source(
            "BclDiff02Reflection",
            BCL_DIFF_02_REFLECTION_CS,
            config,
        )?;
        assert_differential_parity(&outcome);
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert!(outcome.forge_stdout.contains("same_type=True"));
        assert!(outcome.forge_stdout.contains("ref_eq=True"));
        assert!(outcome.forge_stdout.contains("name=MyService"));
        assert!(
            outcome
                .forge_stdout
                .contains("full_name=DiffPhase11BReflection.MyService")
        );
        assert!(
            outcome
                .forge_stdout
                .contains("namespace=DiffPhase11BReflection")
        );
        assert!(outcome.forge_stdout.contains("prop_count=2"));
        assert!(outcome.forge_stdout.contains("invoke_result=42"));
        assert!(outcome.forge_stdout.contains("static_invoke=42"));
        assert!(outcome.forge_stdout.contains("boxed_get_type=System.Int32"));
    }

    Ok(())
}

struct LoopbackHttpServer {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LoopbackHttpServer {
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
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.contains("GET /api/status ") {
                    let body = r#"{"Name":"FORGE","Version":10,"Active":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    let body = "Not Found";
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                let _ = stream.flush();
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

impl Drop for LoopbackHttpServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[test]
fn bcl_diff_03_loopback_httpclient_async_and_json_debug_and_release() -> Result<(), Box<dyn Error>>
{
    let server = LoopbackHttpServer::start()?;
    let base_url = server.base_url();

    // Reserve and immediately release an ephemeral loopback port to test HttpRequestException
    // deterministically with zero external network traffic.
    let closed_port = {
        let tmp = TcpListener::bind("127.0.0.1:0")?;
        tmp.local_addr()?.port()
    };

    let program_cs = format!(
        r#"using System;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;

namespace DiffPhase11BHttp
{{
    public class StatusDto
    {{
        public string Name {{ get; set; }}
        public int Version {{ get; set; }}
        public bool Active {{ get; set; }}
    }}

    public static class Program
    {{
        private const string BaseUrl = "{base_url}";
        private const string ClosedUrl = "http://127.0.0.1:{closed_port}/fail";

        public static async Task<int> Main()
        {{
            using HttpClient client = new HttpClient();

            string json = await client.GetStringAsync(BaseUrl + "/api/status");
            Console.WriteLine("raw_json=" + json);

            StatusDto dto = JsonSerializer.Deserialize<StatusDto>(json);
            Console.WriteLine("dto_name=" + dto.Name);
            Console.WriteLine("dto_version=" + dto.Version);
            Console.WriteLine("dto_active=" + dto.Active);

            using HttpResponseMessage okResp = await client.GetAsync(BaseUrl + "/api/status");
            Console.WriteLine("ok_status=" + (int)okResp.StatusCode);
            Console.WriteLine("ok_success=" + okResp.IsSuccessStatusCode);
            string contentBody = await okResp.Content.ReadAsStringAsync();
            Console.WriteLine("content_matches=" + (contentBody == json));

            using HttpResponseMessage missingResp = await client.GetAsync(BaseUrl + "/missing");
            Console.WriteLine("missing_status=" + (int)missingResp.StatusCode);
            Console.WriteLine("missing_success=" + missingResp.IsSuccessStatusCode);

            bool caughtHttpError = false;
            try
            {{
                await client.GetStringAsync(ClosedUrl);
            }}
            catch (HttpRequestException)
            {{
                caughtHttpError = true;
            }}
            Console.WriteLine("caught_http_exception=" + caughtHttpError);

            return (dto.Name == "FORGE"
                && dto.Version == 10
                && dto.Active
                && okResp.IsSuccessStatusCode
                && !missingResp.IsSuccessStatusCode
                && (int)missingResp.StatusCode == 404
                && caughtHttpError) ? 0 : 1;
        }}
    }}
}}
"#
    );

    let runner = DifferentialRunner::new();
    for config in BuildConfiguration::all() {
        let outcome = runner.compare_csharp_source("BclDiff03Http", &program_cs, config)?;
        assert_differential_parity(&outcome);
        assert_eq!(outcome.dotnet_exit_code, 0);
        assert!(
            outcome
                .forge_stdout
                .contains(r#"raw_json={"Name":"FORGE","Version":10,"Active":true}"#)
        );
        assert!(outcome.forge_stdout.contains("dto_name=FORGE"));
        assert!(outcome.forge_stdout.contains("dto_version=10"));
        assert!(outcome.forge_stdout.contains("dto_active=True"));
        assert!(outcome.forge_stdout.contains("ok_status=200"));
        assert!(outcome.forge_stdout.contains("ok_success=True"));
        assert!(outcome.forge_stdout.contains("content_matches=True"));
        assert!(outcome.forge_stdout.contains("missing_status=404"));
        assert!(outcome.forge_stdout.contains("missing_success=False"));
        assert!(outcome.forge_stdout.contains("caught_http_exception=True"));
    }

    Ok(())
}
