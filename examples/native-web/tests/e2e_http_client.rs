//! Phase 20B End-to-End Loopback Integration Tests for [`ForgeHttpClient`].
//!
//! Spins up a real [`WebApp`] on ephemeral `127.0.0.1:0` and exercises
//! [`ForgeHttpClient`] end-to-end strictly over local loopback:
//!
//! - `GET /health/live` -> `200 OK` JSON deserialized via `resp.json::<HealthReport>()`
//! - `POST /api/users` with invalid JSON -> `422 Unprocessable Entity` [`ValidationProblemDetails`]
//! - `GET /api/catalog` with `ETag` middleware -> `200 OK` with `ETag` -> repeat with
//!   `If-None-Match` -> `304 Not Modified` with empty body
//! - `GET /api/protected` without bearer -> `401 Unauthorized` -> with `.bearer_auth(...)` -> `200 OK`
//! - `GET /api/large` exceeding `max_response_bytes` -> cleanly rejected with
//!   [`ERR_HTTP_CLIENT_RESPONSE_TOO_LARGE`]
//! - `GET /api/slow` stalled handler -> cleanly rejected with [`ERR_HTTP_CLIENT_TIMEOUT`]
//! - Strict pre-flight URL scheme & CRLF header injection rejection with zero external network I/O

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::time::Duration;
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;

use forge_auth::{
    AuthPolicy, Claims, Hs256Auth, ManualAuthClock, TokenValidationConfig, WWW_AUTHENTICATE_BEARER,
    authorize_request,
};
use forge_foundation::Result as ForgeResult;
use forge_hosting::ShutdownToken;
use forge_http::{
    ERR_HTTP_CLIENT_INVALID_URL, ERR_HTTP_CLIENT_RESPONSE_TOO_LARGE, ERR_HTTP_CLIENT_TIMEOUT,
    ERR_HTTP_INVALID_HEADER, ERR_HTTP_TLS_NOT_CONFIGURED, ForgeHttpClient, HttpClientConfig,
    HttpResponse, REQUEST_ID_HEADER, StatusCode,
};
use forge_security::SecretBytes;
use forge_web::{
    CONTENT_TYPE_PROBLEM_JSON, HEALTH_LIVE_PATH, HealthReport, HealthStatus, RequestContext,
    ValidationProblemDetails, WebApp, WebAppBuilder,
};
use serde::{Deserialize, Serialize};

const FIXED_UNIX_TIME: u64 = 1_760_000_000;
const ISSUER: &str = "forge-p20b-e2e";
const AUDIENCE: &str = "forge-p20b-api";
const SIGNING_KEY: &[u8] = b"forge_p20b_http_client_e2e_signing_key_32b";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CreateUserRequest {
    email: String,
    display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CreatedUserResponse {
    id: u64,
    email: String,
    display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CatalogResponse {
    version: u32,
    items: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ProtectedResponse {
    subject: String,
    authorized: bool,
    client_tag: Option<String>,
}

async fn handle_create_user(ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let input: CreateUserRequest = match ctx.json() {
        Ok(parsed) => parsed,
        Err(err) => {
            let problem = ValidationProblemDetails::new("Invalid JSON request payload")
                .with_detail(err.message())
                .with_instance("/api/users")
                .field_error("body", "must be a valid CreateUserRequest JSON object");
            return problem.into_response();
        }
    };

    let mut problem =
        ValidationProblemDetails::new("User validation failed").with_instance("/api/users");
    if !input.email.contains('@') {
        problem.add_field_error("email", "must contain '@'");
    }
    if input.display_name.trim().is_empty() {
        problem.add_field_error("display_name", "must be non-empty");
    }
    if !problem.is_empty() {
        return problem.into_response();
    }

    let created = CreatedUserResponse {
        id: 1,
        email: input.email,
        display_name: input.display_name,
    };
    HttpResponse::json(StatusCode::CREATED, &created)
}

async fn handle_catalog(_ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let payload = CatalogResponse {
        version: 1,
        items: vec![String::from("forge-http"), String::from("forge-hosting")],
    };
    HttpResponse::json(StatusCode::OK, &payload)?
        .try_with_header("cache-control", "public, max-age=60")
}

async fn handle_protected(ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let auth = ctx.services().resolve::<Hs256Auth>()?;
    let policy = AuthPolicy::RequireRole(String::from("admin"));
    let principal = match authorize_request(&auth, ctx.request(), &policy) {
        Ok(p) => p,
        Err(rejection) => return Ok(rejection.into_http_response()),
    };

    let payload = ProtectedResponse {
        subject: principal.sub().to_owned(),
        authorized: true,
        client_tag: ctx.request().header("x-client-tag").map(ToOwned::to_owned),
    };
    HttpResponse::json(StatusCode::OK, &payload)
}

async fn handle_large(_ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let oversized = "Z".repeat(16 * 1024);
    Ok(HttpResponse::text(StatusCode::OK, oversized))
}

async fn handle_slow(ctx: RequestContext) -> ForgeResult<HttpResponse> {
    let shutdown = ctx.services().resolve::<ShutdownToken>()?;
    tokio::select! {
        () = tokio::time::sleep(Duration::from_secs(5)) => {}
        () = shutdown.cancelled() => {}
    }
    Ok(HttpResponse::text(StatusCode::OK, "slow-completed"))
}

fn build_e2e_app() -> ForgeResult<(WebApp, Arc<Hs256Auth>)> {
    let validation = TokenValidationConfig::new()
        .with_issuer(ISSUER)
        .with_audience(AUDIENCE);
    let clock = Arc::new(ManualAuthClock::new(FIXED_UNIX_TIME));
    let auth = Arc::new(
        Hs256Auth::new(SecretBytes::new(SIGNING_KEY))?
            .with_validation(validation)
            .with_clock(clock),
    );
    let auth_for_di = Arc::clone(&auth);

    let app = WebAppBuilder::new()
        .with_in_memory_telemetry()
        .configure_services(move |services, _cfg| {
            services.add_singleton_instance(Arc::clone(&auth_for_di));
        })
        .with_etag(false)
        .add_health_probes()
        .post("/api/users", handle_create_user)
        .get("/api/catalog", handle_catalog)
        .get("/api/protected", handle_protected)
        .get("/api/large", handle_large)
        .get("/api/slow", handle_slow)
        .build()?;

    Ok((app, auth))
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn p20b_forge_http_client_loopback_end_to_end() -> Result<(), Box<dyn Error>> {
    let (app, auth) = build_e2e_app()?;
    let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let base_url = format!("http://{}", running.addr());

    let client = ForgeHttpClient::new(
        HttpClientConfig::new()
            .with_base_url(&base_url)
            .with_default_header("x-client-tag", "p20b-loopback")
            .with_timeout_ms(5_000)
            .with_max_response_bytes(1024),
    )?;

    // 1. GET /health/live -> 200 OK JSON deserialized via resp.json::<HealthReport>().
    let health_resp = client.get(HEALTH_LIVE_PATH).send().await?;
    assert_eq!(health_resp.status(), 200);
    assert!(health_resp.is_success());
    assert!(health_resp.header(REQUEST_ID_HEADER).is_some());
    let health: HealthReport = health_resp.json()?;
    assert_eq!(health.status, HealthStatus::Healthy);

    // 2. POST invalid JSON -> 422 ValidationProblemDetails (and valid JSON -> 201 Created).
    let invalid_json_resp = client
        .post("/api/users")
        .header("content-type", "application/json")
        .body("{not-valid-json")
        .send()
        .await?;
    assert_eq!(invalid_json_resp.status(), 422);
    assert!(!invalid_json_resp.is_success());
    assert_eq!(
        invalid_json_resp.header("content-type"),
        Some(CONTENT_TYPE_PROBLEM_JSON)
    );
    let problem: ValidationProblemDetails = invalid_json_resp.json()?;
    assert_eq!(problem.status, 422);
    assert_eq!(problem.instance.as_deref(), Some("/api/users"));
    assert!(problem.errors.contains_key("body"));

    let valid_user_resp = client
        .post("/api/users")
        .json_body(&CreateUserRequest {
            email: String::from("engineer@forge.local"),
            display_name: String::from("FORGE Engineer"),
        })
        .send()
        .await?;
    assert_eq!(valid_user_resp.status(), 201);
    assert!(valid_user_resp.is_success());
    let created: CreatedUserResponse = valid_user_resp.json()?;
    assert_eq!(created.email, "engineer@forge.local");

    // 3. GET ETag endpoint -> 200 with ETag -> repeat with If-None-Match -> 304 Not Modified (empty body).
    let catalog_first = client.get("/api/catalog").send().await?;
    assert_eq!(catalog_first.status(), 200);
    assert!(catalog_first.is_success());
    let etag = catalog_first
        .header("etag")
        .map(ToOwned::to_owned)
        .ok_or("expected ETag header on /api/catalog response")?;
    assert!(etag.starts_with('"') && etag.ends_with('"'));
    let catalog: CatalogResponse = catalog_first.json()?;
    assert_eq!(catalog.version, 1);
    assert_eq!(catalog.items.len(), 2);

    let catalog_cached = client
        .get("/api/catalog")
        .header("if-none-match", &etag)
        .send()
        .await?;
    assert_eq!(catalog_cached.status(), 304);
    assert!(!catalog_cached.is_success());
    assert_eq!(catalog_cached.body_bytes(), b"");
    assert_eq!(catalog_cached.header("etag"), Some(etag.as_str()));
    assert_eq!(
        catalog_cached.header("cache-control"),
        Some("public, max-age=60")
    );

    // 4. Protected route without bearer -> 401 -> with .bearer_auth(...) -> 200 OK.
    let unauth_resp = client.get("/api/protected").send().await?;
    assert_eq!(unauth_resp.status(), 401);
    assert_eq!(
        unauth_resp.header("www-authenticate"),
        Some(WWW_AUTHENTICATE_BEARER)
    );

    let admin_token = auth.issue_token(
        &Claims::new("p20b-admin", FIXED_UNIX_TIME + 600)
            .with_issuer(ISSUER)
            .with_audience(AUDIENCE)
            .with_role("admin"),
    )?;
    let auth_resp = client
        .get("/api/protected")
        .bearer_auth(&admin_token)
        .send()
        .await?;
    assert_eq!(auth_resp.status(), 200);
    assert!(auth_resp.is_success());
    let protected: ProtectedResponse = auth_resp.json()?;
    assert_eq!(protected.subject, "p20b-admin");
    assert!(protected.authorized);
    assert_eq!(protected.client_tag.as_deref(), Some("p20b-loopback"));

    // 5. Oversized response (16 KiB) rejected cleanly by max_response_bytes (1024).
    let oversized_err = client.get("/api/large").send().await;
    assert!(matches!(
        oversized_err,
        Err(ref e) if e.code() == ERR_HTTP_CLIENT_RESPONSE_TOO_LARGE
    ));

    // Same endpoint succeeds when per-request max_response_bytes accommodates it.
    let large_ok = client
        .get("/api/large")
        .max_response_bytes(32 * 1024)
        .send()
        .await?;
    assert_eq!(large_ok.status(), 200);
    assert_eq!(large_ok.body_bytes().len(), 16 * 1024);

    // 6. Stalled handler rejected cleanly by per-request timeout.
    let timeout_err = client
        .get("/api/slow")
        .timeout(Duration::from_millis(75))
        .send()
        .await;
    assert!(matches!(
        timeout_err,
        Err(ref e) if e.code() == ERR_HTTP_CLIENT_TIMEOUT
    ));

    // 7. Pre-flight security validation rejects unsupported schemes, fails closed on
    //    https:// without a TlsConnector, and blocks CRLF injection with zero network I/O.
    let bad_scheme = client.get("ftp://127.0.0.1:21/nope").send().await;
    assert!(matches!(
        bad_scheme,
        Err(ref e) if e.code() == ERR_HTTP_CLIENT_INVALID_URL
    ));

    let unconfigured_tls = client.get("https://127.0.0.1:443/nope").send().await;
    assert!(matches!(
        unconfigured_tls,
        Err(ref e) if e.code() == ERR_HTTP_TLS_NOT_CONFIGURED
    ));

    let crlf_header = client
        .get("/health/live")
        .header("x-inject", "safe\r\nX-Smuggled: 1")
        .send()
        .await;
    assert!(matches!(
        crlf_header,
        Err(ref e) if e.code() == ERR_HTTP_INVALID_HEADER
    ));

    // Graceful shutdown of the loopback server.
    let telemetry = running.telemetry().clone();
    running.shutdown().await?;
    telemetry.shutdown()?;
    Ok(())
}
