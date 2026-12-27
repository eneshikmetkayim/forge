//! First-class RFC 6455 WebSocket route registration, typed connection context,
//! and dual-protocol HTTP + WebSocket listener dispatch for `forge-web`.
//!
//! Enables registering WebSocket routes directly on [`crate::WebAppBuilder`]
//! (via `.ws("/ws/events", handler)` or `.ws_with_config(...)`) alongside
//! regular HTTP routes, middleware, health probes, and Prometheus `/metrics`
//! on the exact same bound [`SocketAddr`].

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use forge_config::ConfigRoot;
use forge_di::{ServiceProvider, ServiceScope};
use forge_foundation::{ForgeError, Result};
use forge_hosting::ShutdownToken;
use forge_http::{HeaderMap, HttpRequest, WsConfig, WsConnection, accept_websocket};
use forge_telemetry::TelemetryProvider;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::{ERR_WEB_DUPLICATE_ROUTE, ERR_WEB_INVALID_ROUTE, ERR_WEB_MISSING_PARAM};

/// Maximum number of leading HTTP/1.1 header bytes inspected when classifying
/// an incoming connection as a WebSocket upgrade vs standard HTTP traffic.
const MAX_INSPECT_HEADER_BYTES: usize = 16 * 1024;

/// Pure-safe [`AsyncRead`] + [`AsyncWrite`] transport stream wrapping a
/// [`TcpStream`] with an optional pre-read byte prefix replayed to
/// [`forge_http::websocket::accept_websocket`].
pub struct WsStream {
    stream: TcpStream,
    prefix: Vec<u8>,
    prefix_pos: usize,
}

impl WsStream {
    /// Creates a [`WsStream`] that replays `prefix` bytes before reading from `stream`.
    pub const fn with_prefix(stream: TcpStream, prefix: Vec<u8>) -> Self {
        Self {
            stream,
            prefix,
            prefix_pos: 0,
        }
    }

    /// Consumes this wrapper and returns the underlying [`TcpStream`].
    pub fn into_inner(self) -> TcpStream {
        self.stream
    }
}

impl fmt::Debug for WsStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsStream")
            .field("peer_addr", &self.stream.peer_addr().ok())
            .field(
                "buffered_prefix_bytes",
                &self.prefix.len().saturating_sub(self.prefix_pos),
            )
            .finish()
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix_pos < self.prefix.len() {
            let remaining = &self.prefix[self.prefix_pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.prefix_pos += to_copy;
            if self.prefix_pos >= self.prefix.len() {
                self.prefix.clear();
                self.prefix.shrink_to_fit();
                self.prefix_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Type alias for a server-side RFC 6455 [`WsConnection`] backed by [`WsStream`].
pub type ServerWsConnection = WsConnection<WsStream>;

/// Per-connection WebSocket execution context passed to every registered
/// `forge-web` WebSocket route handler alongside [`ServerWsConnection`].
pub struct WsContext {
    request: HttpRequest,
    scope: ServiceScope,
    config: Arc<ConfigRoot>,
    telemetry: TelemetryProvider,
    shutdown_token: ShutdownToken,
}

impl WsContext {
    pub(crate) const fn new(
        request: HttpRequest,
        scope: ServiceScope,
        config: Arc<ConfigRoot>,
        telemetry: TelemetryProvider,
        shutdown_token: ShutdownToken,
    ) -> Self {
        Self {
            request,
            scope,
            config,
            telemetry,
            shutdown_token,
        }
    }

    /// Returns the parsed HTTP/1.1 WebSocket upgrade [`HttpRequest`].
    pub const fn request(&self) -> &HttpRequest {
        &self.request
    }

    /// Returns the upgrade request path (for example `"/ws/events"`).
    pub fn path(&self) -> &str {
        self.request.path()
    }

    /// Returns the decoded query string parameter `name`, if present.
    pub fn query(&self, name: &str) -> Option<&str> {
        self.request.query(name)
    }

    /// Returns the matched named route parameter `name`, if present.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.request.param(name)
    }

    /// Returns the matched named route parameter `name` or a structured
    /// [`ERR_WEB_MISSING_PARAM`] error if absent.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_WEB_MISSING_PARAM`] when parameter `name` is not present.
    pub fn required_param(&self, name: &str) -> Result<&str> {
        self.param(name).ok_or_else(|| {
            ForgeError::new(
                ERR_WEB_MISSING_PARAM,
                format!("required WebSocket path parameter '{name}' is missing"),
            )
            .with_context(name)
        })
    }

    /// Returns the string value of upgrade request header `name`, if present.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.request.header(name)
    }

    /// Returns all HTTP headers sent on the WebSocket upgrade request.
    pub const fn headers(&self) -> &HeaderMap {
        self.request.headers()
    }

    /// Returns the `x-request-id` correlation header value if supplied on upgrade.
    pub fn request_id(&self) -> &str {
        self.request.request_id().unwrap_or("")
    }

    /// Returns the remote TCP peer [`SocketAddr`], if known.
    pub const fn peer_addr(&self) -> Option<SocketAddr> {
        self.request.peer_addr()
    }

    /// Returns the per-connection [`ServiceScope`] for resolving DI services.
    pub const fn services(&self) -> &ServiceScope {
        &self.scope
    }

    /// Returns the shared layered application [`ConfigRoot`].
    pub fn config(&self) -> &ConfigRoot {
        &self.config
    }

    /// Returns the application's [`TelemetryProvider`].
    pub const fn telemetry(&self) -> &TelemetryProvider {
        &self.telemetry
    }

    /// Returns the application's cooperative [`ShutdownToken`].
    pub const fn shutdown_token(&self) -> &ShutdownToken {
        &self.shutdown_token
    }
}

impl fmt::Debug for WsContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsContext")
            .field("path", &self.request.path())
            .field("params", self.request.params())
            .field("peer_addr", &self.request.peer_addr())
            .finish_non_exhaustive()
    }
}

/// Heap-allocated future returned by `forge-web` WebSocket route handlers.
pub type WsFuture = Pin<Box<dyn Future<Output = Result<()>> + Send + 'static>>;

/// Type-erased async WebSocket route handler stored in [`WsRouteRegistry`].
pub type BoxWsHandler = Arc<dyn Fn(WsContext, ServerWsConnection) -> WsFuture + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum WsSegment {
    Static(String),
    Param(String),
}

#[derive(Clone)]
struct CompiledWsRoute {
    pattern: String,
    segments: Vec<WsSegment>,
    config: WsConfig,
    handler: BoxWsHandler,
}

impl CompiledWsRoute {
    fn matches(&self, path_segments: &[&str]) -> Option<(usize, BTreeMap<String, String>)> {
        if self.segments.len() != path_segments.len() {
            return None;
        }
        let mut static_score = 0_usize;
        let mut params = BTreeMap::new();
        for (route_seg, actual_seg) in self.segments.iter().zip(path_segments.iter()) {
            match route_seg {
                WsSegment::Static(expected) => {
                    if expected != actual_seg {
                        return None;
                    }
                    static_score += 1;
                }
                WsSegment::Param(name) => {
                    if actual_seg.is_empty() {
                        return None;
                    }
                    params.insert(name.clone(), (*actual_seg).to_owned());
                }
            }
        }
        Some((static_score, params))
    }
}

struct PendingWsRoute {
    pattern: String,
    config: WsConfig,
    handler: BoxWsHandler,
}

/// Declarative registry of RFC 6455 WebSocket routes supporting static path
/// segments and named `:param` parameters.
#[derive(Default)]
pub struct WsRouteRegistry {
    pending: Vec<PendingWsRoute>,
}

impl WsRouteRegistry {
    /// Creates an empty [`WsRouteRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a WebSocket handler for `pattern` (for example `"/ws/events"`
    /// or `"/ws/rooms/:room"`) using default [`WsConfig::server`] settings.
    #[must_use]
    pub fn route<F, Fut>(self, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(WsContext, ServerWsConnection) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        self.route_with_config(pattern, WsConfig::server(), handler)
    }

    /// Registers a WebSocket handler for `pattern` with an explicit [`WsConfig`].
    #[must_use]
    pub fn route_with_config<F, Fut>(
        mut self,
        pattern: impl Into<String>,
        config: WsConfig,
        handler: F,
    ) -> Self
    where
        F: Fn(WsContext, ServerWsConnection) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let boxed: BoxWsHandler = Arc::new(move |ctx, conn| Box::pin(handler(ctx, conn)));
        self.pending.push(PendingWsRoute {
            pattern: pattern.into(),
            config,
            handler: boxed,
        });
        self
    }

    /// Merges all WebSocket routes from `other` into this registry.
    #[must_use]
    pub fn merge(mut self, other: Self) -> Self {
        self.pending.extend(other.pending);
        self
    }

    /// Returns `true` if no WebSocket routes have been registered.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Returns the registered WebSocket route patterns in registration order.
    pub fn routes(&self) -> Vec<String> {
        self.pending.iter().map(|r| r.pattern.clone()).collect()
    }

    pub(crate) fn compile(self) -> Result<CompiledWsRouter> {
        let mut routes = Vec::with_capacity(self.pending.len());
        let mut seen = BTreeSet::new();

        for pending in self.pending {
            let (normalized, segments) = parse_ws_pattern(&pending.pattern)?;
            let shape = ws_route_shape(&segments);
            if !seen.insert(shape) {
                return Err(ForgeError::new(
                    ERR_WEB_DUPLICATE_ROUTE,
                    format!("duplicate WebSocket route registered for '{normalized}'"),
                )
                .with_context(normalized));
            }
            routes.push(CompiledWsRoute {
                pattern: normalized,
                segments,
                config: pending.config,
                handler: pending.handler,
            });
        }

        Ok(CompiledWsRouter {
            routes: Arc::new(routes),
        })
    }
}

impl fmt::Debug for WsRouteRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsRouteRegistry")
            .field("routes", &self.routes())
            .finish()
    }
}

#[derive(Clone)]
pub(crate) struct CompiledWsRouter {
    routes: Arc<Vec<CompiledWsRoute>>,
}

pub(crate) struct MatchedWsRoute {
    pub(crate) pattern: String,
    pub(crate) params: BTreeMap<String, String>,
    pub(crate) config: WsConfig,
    pub(crate) handler: BoxWsHandler,
}

impl CompiledWsRouter {
    pub(crate) fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    pub(crate) fn resolve(&self, path: &str) -> Option<MatchedWsRoute> {
        let path_segments = split_path_segments(path);
        let mut best: Option<(usize, &CompiledWsRoute, BTreeMap<String, String>)> = None;

        for route in self.routes.iter() {
            if let Some((score, params)) = route.matches(&path_segments) {
                let replace = best
                    .as_ref()
                    .is_none_or(|(best_score, _, _)| score > *best_score);
                if replace {
                    best = Some((score, route, params));
                }
            }
        }

        best.map(|(_, route, params)| MatchedWsRoute {
            pattern: route.pattern.clone(),
            params,
            config: route.config,
            handler: Arc::clone(&route.handler),
        })
    }
}

pub(crate) struct MultiplexContext {
    pub(crate) internal_http_addr: SocketAddr,
    pub(crate) ws_router: CompiledWsRouter,
    pub(crate) services: ServiceProvider,
    pub(crate) config: Arc<ConfigRoot>,
    pub(crate) telemetry: TelemetryProvider,
    pub(crate) shutdown: ShutdownToken,
    pub(crate) drain_timeout: Duration,
}

struct ActiveConnectionGuard {
    active: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.notify.notify_waiters();
        }
    }
}

/// Spawns a dual-protocol TCP accept loop that upgrades matching RFC 6455
/// `Upgrade: websocket` connections via [`accept_websocket`] and transparently
/// tunnels all other HTTP/1.1 & HTTP/2 connections to the co-hosted internal
/// `HttpServer`.
pub(crate) fn spawn_ws_multiplex_listener(
    listener: TcpListener,
    ctx: MultiplexContext,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let active = Arc::new(AtomicUsize::new(0));
        let drain_notify = Arc::new(Notify::new());
        let shutdown = ctx.shutdown.clone();
        let drain_timeout = ctx.drain_timeout;
        let shared = Arc::new(ctx);

        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                accept_res = listener.accept() => {
                    let (stream, peer_addr) = match accept_res {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(error = %err, "failed to accept incoming connection on WebApp listener");
                            continue;
                        }
                    };

                    active.fetch_add(1, Ordering::AcqRel);
                    let guard = ActiveConnectionGuard {
                        active: Arc::clone(&active),
                        notify: Arc::clone(&drain_notify),
                    };
                    let conn_ctx = Arc::clone(&shared);

                    tokio::spawn(async move {
                        let _guard = guard;
                        handle_multiplexed_connection(stream, peer_addr, conn_ctx).await;
                    });
                }
            }
        }

        // Wait up to drain_timeout for active connections to conclude cleanly.
        if active.load(Ordering::Acquire) > 0 {
            let wait_for_zero = async {
                loop {
                    let notified = drain_notify.notified();
                    if active.load(Ordering::Acquire) == 0 {
                        break;
                    }
                    notified.await;
                }
            };
            let _ = tokio::time::timeout(drain_timeout, wait_for_zero).await;
        }
    })
}

async fn handle_multiplexed_connection(
    mut client_stream: TcpStream,
    peer_addr: SocketAddr,
    ctx: Arc<MultiplexContext>,
) {
    let mut prefix = Vec::with_capacity(512);
    let mut scratch = vec![0_u8; 1024];

    // Inspect the leading bytes only long enough to determine if this is an
    // HTTP/1.1 `GET` WebSocket upgrade request.
    let inspect_outcome = loop {
        let read_res = tokio::select! {
            () = ctx.shutdown.cancelled() => return,
            res = read_chunk(&mut client_stream, &mut scratch) => res,
        };
        let n = match read_res {
            Ok(0) => break InspectOutcome::Forward,
            Ok(n) => n,
            Err(_) => return,
        };
        prefix.extend_from_slice(&scratch[..n]);

        // Any non-GET request (POST, PUT, DELETE, HEAD, HTTP/2 preface, etc.)
        // is immediately forwarded to the internal HTTP server without waiting.
        if !could_be_http_get(&prefix) {
            break InspectOutcome::Forward;
        }

        if let Some(end_pos) = find_crlf_crlf(&prefix) {
            let header_block = &prefix[..end_pos + 4];
            if let Some(path) = detect_websocket_upgrade_path(header_block)
                && let Some(matched) = ctx.ws_router.resolve(&path)
            {
                break InspectOutcome::WebSocket(matched);
            }
            break InspectOutcome::Forward;
        }

        if prefix.len() >= MAX_INSPECT_HEADER_BYTES {
            break InspectOutcome::Forward;
        }
    };

    match inspect_outcome {
        InspectOutcome::WebSocket(matched) => {
            let ws_stream = WsStream::with_prefix(client_stream, prefix);
            match accept_websocket(ws_stream, matched.config).await {
                Ok((mut upgrade_req, ws_conn)) => {
                    upgrade_req.set_params(matched.params);
                    upgrade_req.set_route_pattern(matched.pattern);
                    upgrade_req.set_peer_addr(peer_addr);
                    let scope = ctx.services.create_scope();
                    let ws_ctx = WsContext::new(
                        upgrade_req,
                        scope,
                        Arc::clone(&ctx.config),
                        ctx.telemetry.clone(),
                        ctx.shutdown.clone(),
                    );
                    if let Err(err) = (matched.handler)(ws_ctx, ws_conn).await {
                        tracing::debug!(
                            peer = %peer_addr,
                            error = %err,
                            "WebSocket route handler returned error"
                        );
                    }
                }
                Err(err) => {
                    tracing::debug!(
                        peer = %peer_addr,
                        error = %err,
                        "WebSocket upgrade handshake failed"
                    );
                }
            }
        }
        InspectOutcome::Forward => {
            if prefix.is_empty() {
                return;
            }
            let Ok(mut upstream) = TcpStream::connect(ctx.internal_http_addr).await else {
                return;
            };
            if write_all_bytes(&mut upstream, &prefix).await.is_err() {
                return;
            }
            let _ = flush_stream(&mut upstream).await;
            relay_bidirectional(client_stream, upstream).await;
        }
    }
}

enum InspectOutcome {
    WebSocket(MatchedWsRoute),
    Forward,
}

fn could_be_http_get(buf: &[u8]) -> bool {
    const GET_PREFIX: &[u8] = b"GET ";
    let check_len = buf.len().min(GET_PREFIX.len());
    buf[..check_len] == GET_PREFIX[..check_len]
}

fn find_crlf_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Checks whether a raw HTTP/1.1 header block is a `GET` request carrying
/// `Upgrade: websocket` (case-insensitive token match) and returns its
/// path portion (excluding any `?query`).
fn detect_websocket_upgrade_path(header_bytes: &[u8]) -> Option<String> {
    let text = core::str::from_utf8(header_bytes).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_ascii_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if method != "GET" || version != "HTTP/1.1" || parts.next().is_some() {
        return None;
    }

    let mut has_upgrade_websocket = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("upgrade")
            && value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
        {
            has_upgrade_websocket = true;
            break;
        }
    }

    if !has_upgrade_websocket {
        return None;
    }

    let path = target.split('?').next().unwrap_or(target);
    Some(path.to_owned())
}

async fn relay_bidirectional(client: TcpStream, upstream: TcpStream) {
    let (mut client_read, mut client_write) = client.into_split();
    let (mut upstream_read, mut upstream_write) = upstream.into_split();

    let c_to_u = copy_half(&mut client_read, &mut upstream_write);
    let u_to_c = copy_half(&mut upstream_read, &mut client_write);
    let _ = tokio::join!(c_to_u, u_to_c);
}

async fn copy_half<R, W>(reader: &mut R, writer: &mut W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0_u8; 8192];
    loop {
        let n = read_chunk(reader, &mut buf).await?;
        if n == 0 {
            let _ = poll_fn(|cx| Pin::new(&mut *writer).poll_shutdown(cx)).await;
            return Ok(());
        }
        write_all_bytes(writer, &buf[..n]).await?;
    }
}

async fn read_chunk<R: AsyncRead + Unpin>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    poll_fn(|cx| {
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

async fn write_all_bytes<W: AsyncWrite + Unpin>(writer: &mut W, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let written = poll_fn(|cx| Pin::new(&mut *writer).poll_write(cx, data)).await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write all bytes to stream",
            ));
        }
        data = &data[written..];
    }
    Ok(())
}

async fn flush_stream<W: AsyncWrite + Unpin>(writer: &mut W) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *writer).poll_flush(cx)).await
}

fn split_path_segments(path: &str) -> Vec<&str> {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    }
}

fn parse_ws_pattern(raw: &str) -> Result<(String, Vec<WsSegment>)> {
    if !raw.starts_with('/') {
        return Err(ForgeError::new(
            ERR_WEB_INVALID_ROUTE,
            format!("WebSocket route pattern '{raw}' must start with '/'"),
        )
        .with_context(raw));
    }

    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(("/".to_owned(), Vec::new()));
    }

    let mut segments = Vec::new();
    let mut param_names = BTreeSet::new();
    let mut normalized_parts = Vec::new();

    for part in trimmed[1..].split('/') {
        if part.is_empty() {
            return Err(ForgeError::new(
                ERR_WEB_INVALID_ROUTE,
                format!("WebSocket route pattern '{raw}' contains an empty path segment"),
            )
            .with_context(raw));
        }

        if let Some(param_name) = part.strip_prefix(':') {
            if param_name.is_empty()
                || !param_name
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            {
                return Err(ForgeError::new(
                    ERR_WEB_INVALID_ROUTE,
                    format!(
                        "WebSocket route pattern '{raw}' has invalid parameter segment '{part}'"
                    ),
                )
                .with_context(raw));
            }
            if !param_names.insert(param_name.to_owned()) {
                return Err(ForgeError::new(
                    ERR_WEB_INVALID_ROUTE,
                    format!(
                        "WebSocket route pattern '{raw}' contains duplicate parameter ':{param_name}'"
                    ),
                )
                .with_context(raw));
            }
            segments.push(WsSegment::Param(param_name.to_owned()));
            normalized_parts.push(format!(":{param_name}"));
        } else {
            segments.push(WsSegment::Static(part.to_owned()));
            normalized_parts.push(part.to_owned());
        }
    }

    let normalized = format!("/{}", normalized_parts.join("/"));
    Ok((normalized, segments))
}

fn ws_route_shape(segments: &[WsSegment]) -> String {
    if segments.is_empty() {
        return "/".to_owned();
    }
    let parts: Vec<&str> = segments
        .iter()
        .map(|seg| match seg {
            WsSegment::Static(s) => s.as_str(),
            WsSegment::Param(_) => ":*",
        })
        .collect();
    format!("/{}", parts.join("/"))
}

#[cfg(test)]
mod tests {
    use forge_http::client::send_http1_request;
    use forge_http::{HttpRequest, HttpResponse, StatusCode, WsOpcode, connect_websocket};

    use crate::WebAppBuilder;

    use super::*;

    #[test]
    fn ws_registry_resolves_static_and_param_routes_and_rejects_duplicates() -> Result<()> {
        let compiled = WsRouteRegistry::new()
            .route("/ws/events", |_ctx, _conn| async { Ok(()) })
            .route("/ws/rooms/:room_id", |_ctx, _conn| async { Ok(()) })
            .compile()?;

        let exact = compiled
            .resolve("/ws/events")
            .ok_or_else(|| ForgeError::foundation(790, "expected /ws/events match"))?;
        assert_eq!(exact.pattern, "/ws/events");
        assert!(exact.params.is_empty());

        let param = compiled
            .resolve("/ws/rooms/general")
            .ok_or_else(|| ForgeError::foundation(791, "expected /ws/rooms/:room_id match"))?;
        assert_eq!(param.pattern, "/ws/rooms/:room_id");
        assert_eq!(
            param.params.get("room_id").map(String::as_str),
            Some("general")
        );

        assert!(compiled.resolve("/ws/other").is_none());

        let dup = WsRouteRegistry::new()
            .route("/ws/:a", |_ctx, _conn| async { Ok(()) })
            .route("/ws/:b", |_ctx, _conn| async { Ok(()) })
            .compile();
        assert_eq!(dup.err().map(|e| e.code()), Some(ERR_WEB_DUPLICATE_ROUTE));
        Ok(())
    }

    #[tokio::test]
    async fn web_app_cohosts_websocket_routes_and_http_routes_on_same_listener() -> Result<()> {
        let app = WebAppBuilder::new()
            .with_in_memory_telemetry()
            .get("/api/ping", |_ctx| async {
                Ok(HttpResponse::text(StatusCode::OK, "pong"))
            })
            .ws("/ws/echo/:channel", |ctx, mut ws| async move {
                let channel = ctx.required_param("channel")?.to_owned();
                let tag = ctx.query("tag").unwrap_or("default").to_owned();
                ws.send_text(format!("welcome:{channel}:{tag}")).await?;
                while let Some(frame) = ws.recv_frame().await? {
                    match frame.opcode {
                        WsOpcode::Text => {
                            let text = frame.as_text()?;
                            ws.send_text(format!("{channel}:{text}")).await?;
                        }
                        WsOpcode::Ping => ws.send_pong(frame.payload).await?,
                        WsOpcode::Close => {
                            ws.send_close(Some(1000), "bye").await?;
                            break;
                        }
                        _ => {}
                    }
                }
                Ok(())
            })
            .build()?;

        let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let addr = running.addr();

        // Connect WebSocket client while simultaneously issuing HTTP requests on the same addr.
        let mut client =
            connect_websocket(addr, "/ws/echo/alerts?tag=v1", WsConfig::client()).await?;
        let welcome = client
            .recv_frame()
            .await?
            .ok_or_else(|| ForgeError::foundation(792, "expected welcome frame"))?;
        assert_eq!(welcome.as_text()?, "welcome:alerts:v1");

        // Concurrent HTTP request on the exact same listener while WS is open!
        let http_resp = send_http1_request(addr, HttpRequest::get("/api/ping")?).await?;
        assert_eq!(http_resp.status(), StatusCode::OK);
        assert_eq!(http_resp.body_text()?, "pong");

        // Bidirectional WS text + ping/pong + close.
        client.send_text("hello").await?;
        let reply = client
            .recv_frame()
            .await?
            .ok_or_else(|| ForgeError::foundation(793, "expected text reply"))?;
        assert_eq!(reply.as_text()?, "alerts:hello");

        client.send_ping(b"hb".to_vec()).await?;
        let pong = client
            .recv_frame()
            .await?
            .ok_or_else(|| ForgeError::foundation(794, "expected pong"))?;
        assert_eq!(pong.opcode, WsOpcode::Pong);
        assert_eq!(pong.payload, b"hb");

        client.send_close(Some(1000), "done").await?;
        let close = client
            .recv_frame()
            .await?
            .ok_or_else(|| ForgeError::foundation(795, "expected close"))?;
        assert_eq!(close.opcode, WsOpcode::Close);
        drop(client);

        let telemetry = running.telemetry().clone();
        running.shutdown().await?;
        telemetry.shutdown()?;
        Ok(())
    }
}
