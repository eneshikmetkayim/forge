//! HTTP method and path-pattern routing with named parameter extraction and
//! structured `404 Not Found` / `405 Method Not Allowed` responses.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use forge_foundation::{ForgeError, Result};
use forge_http::{
    ERR_HTTP_METHOD_NOT_ALLOWED, ERR_HTTP_NOT_FOUND, HttpResponse, Method, StatusCode, header,
};

use crate::context::RequestContext;
use crate::{ERR_WEB_DUPLICATE_ROUTE, ERR_WEB_INVALID_ROUTE};

/// Heap-allocated async result returned by `forge-web` route handlers.
pub type WebFuture = Pin<Box<dyn Future<Output = Result<HttpResponse>> + Send + 'static>>;

/// Type-erased async handler stored inside a [`Router`].
pub type BoxHandler = Arc<dyn Fn(RequestContext) -> WebFuture + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Static(String),
    Param(String),
}

#[derive(Clone)]
struct CompiledRoute {
    method: Method,
    pattern: String,
    segments: Vec<Segment>,
    handler: BoxHandler,
}

impl CompiledRoute {
    fn matches(&self, path_segments: &[&str]) -> Option<(usize, BTreeMap<String, String>)> {
        if self.segments.len() != path_segments.len() {
            return None;
        }

        let mut static_score = 0_usize;
        let mut params = BTreeMap::new();

        for (route_seg, actual_seg) in self.segments.iter().zip(path_segments.iter()) {
            match route_seg {
                Segment::Static(expected) => {
                    if expected != actual_seg {
                        return None;
                    }
                    static_score += 1;
                }
                Segment::Param(name) => {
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

struct PendingRoute {
    method: Method,
    pattern: String,
    handler: BoxHandler,
}

/// Result of matching an incoming `(Method, path)` against a compiled [`Router`].
pub(crate) enum RouteMatch {
    Matched {
        pattern: String,
        params: BTreeMap<String, String>,
        handler: BoxHandler,
    },
    MethodNotAllowed {
        allowed: Vec<Method>,
    },
    NotFound,
}

/// Declarative HTTP router supporting `GET`, `POST`, `PUT`, `DELETE`, static
/// path segments, and named `:param` path parameters.
#[derive(Default)]
pub struct Router {
    pending: Vec<PendingRoute>,
}

impl Router {
    /// Creates an empty [`Router`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a handler for `method` and `pattern` (for example `"/api/items/:id"`).
    ///
    /// Pattern syntax and duplicate route checks are validated when the router
    /// is compiled during [`crate::WebAppBuilder::build`].
    #[must_use]
    pub fn route<F, Fut>(mut self, method: Method, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        let boxed: BoxHandler = Arc::new(move |ctx| Box::pin(handler(ctx)));
        self.pending.push(PendingRoute {
            method,
            pattern: pattern.into(),
            handler: boxed,
        });
        self
    }

    /// Registers a `GET` handler for `pattern`.
    #[must_use]
    pub fn get<F, Fut>(self, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::GET, pattern, handler)
    }

    /// Registers a `POST` handler for `pattern`.
    #[must_use]
    pub fn post<F, Fut>(self, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::POST, pattern, handler)
    }

    /// Registers a `PUT` handler for `pattern`.
    #[must_use]
    pub fn put<F, Fut>(self, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::PUT, pattern, handler)
    }

    /// Registers a `DELETE` handler for `pattern`.
    #[must_use]
    pub fn delete<F, Fut>(self, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::DELETE, pattern, handler)
    }

    /// Registers a `HEAD` handler for `pattern`.
    #[must_use]
    pub fn head<F, Fut>(self, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::HEAD, pattern, handler)
    }

    /// Appends all routes from `other` into this router.
    #[must_use]
    pub fn merge(mut self, other: Self) -> Self {
        self.pending.extend(other.pending);
        self
    }

    /// Mounts all routes (with normalized paths and scoped middleware wrappers)
    /// from a [`crate::RouteGroup`] into this router.
    #[must_use]
    pub fn mount_group(self, group: crate::group::RouteGroup) -> Self {
        self.merge(group.into_router())
    }

    pub(crate) fn push_boxed_route(
        &mut self,
        method: Method,
        pattern: String,
        handler: BoxHandler,
    ) {
        self.pending.push(PendingRoute {
            method,
            pattern,
            handler,
        });
    }

    /// Returns the list of registered `(Method, pattern)` pairs in registration order.
    pub fn routes(&self) -> Vec<(Method, String)> {
        self.pending
            .iter()
            .map(|r| (r.method.clone(), r.pattern.clone()))
            .collect()
    }

    /// Validates and compiles all registered routes into an immutable routing table.
    ///
    /// # Errors
    ///
    /// - [`ERR_WEB_INVALID_ROUTE`] if a route pattern does not start with `/`,
    ///   contains an empty parameter name (`/:`), or repeats a parameter name.
    /// - [`ERR_WEB_DUPLICATE_ROUTE`] if two routes share the same method and
    ///   normalized pattern shape.
    pub(crate) fn compile(self) -> Result<CompiledRouter> {
        let mut routes = Vec::with_capacity(self.pending.len());
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();

        for pending in self.pending {
            let (normalized, segments) = parse_pattern(&pending.pattern)?;
            let shape = route_shape(&segments);
            let key = (pending.method.as_str().to_owned(), shape);
            if !seen.insert(key) {
                return Err(ForgeError::new(
                    ERR_WEB_DUPLICATE_ROUTE,
                    format!(
                        "duplicate route registered for {} '{normalized}'",
                        pending.method
                    ),
                )
                .with_context(normalized));
            }
            routes.push(CompiledRoute {
                method: pending.method,
                pattern: normalized,
                segments,
                handler: pending.handler,
            });
        }

        Ok(CompiledRouter {
            routes: Arc::new(routes),
        })
    }
}

impl fmt::Debug for Router {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Router")
            .field("routes", &self.routes())
            .finish()
    }
}

#[derive(Clone)]
pub(crate) struct CompiledRouter {
    routes: Arc<Vec<CompiledRoute>>,
}

impl CompiledRouter {
    pub(crate) fn resolve(&self, method: &Method, path: &str) -> RouteMatch {
        let path_segments = split_path_segments(path);
        let mut best_match: Option<(usize, &CompiledRoute, BTreeMap<String, String>)> = None;
        let mut allowed_methods: Vec<Method> = Vec::new();

        for route in self.routes.iter() {
            if let Some((score, params)) = route.matches(&path_segments) {
                if route.method == *method {
                    let replace = best_match
                        .as_ref()
                        .is_none_or(|(best_score, _, _)| score > *best_score);
                    if replace {
                        best_match = Some((score, route, params));
                    }
                } else if !allowed_methods.contains(&route.method) {
                    allowed_methods.push(route.method.clone());
                }
            }
        }

        if let Some((_, route, params)) = best_match {
            return RouteMatch::Matched {
                pattern: route.pattern.clone(),
                params,
                handler: Arc::clone(&route.handler),
            };
        }

        if !allowed_methods.is_empty() {
            return RouteMatch::MethodNotAllowed {
                allowed: allowed_methods,
            };
        }

        RouteMatch::NotFound
    }

    pub(crate) fn match_pattern(&self, method: &Method, path: &str) -> Option<String> {
        match self.resolve(method, path) {
            RouteMatch::Matched { pattern, .. } => Some(pattern),
            RouteMatch::MethodNotAllowed { .. } | RouteMatch::NotFound => None,
        }
    }
}

pub(crate) fn not_found_response(path: &str) -> HttpResponse {
    let err = ForgeError::new(
        ERR_HTTP_NOT_FOUND,
        format!("no route matched path '{path}'"),
    )
    .with_context(path);
    HttpResponse::problem_json_with_status(StatusCode::NOT_FOUND, &err)
}

pub(crate) fn method_not_allowed_response(
    method: &Method,
    path: &str,
    allowed: &[Method],
) -> HttpResponse {
    let allow_header = allowed
        .iter()
        .map(Method::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    let err = ForgeError::new(
        ERR_HTTP_METHOD_NOT_ALLOWED,
        format!("method '{method}' is not allowed for path '{path}' (allowed: {allow_header})"),
    )
    .with_context(path);
    let resp = HttpResponse::problem_json_with_status(StatusCode::METHOD_NOT_ALLOWED, &err);
    match forge_http::HeaderValue::from_str(&allow_header) {
        Ok(val) => resp.with_header(header::ALLOW, val),
        Err(_) => resp,
    }
}

fn split_path_segments(path: &str) -> Vec<&str> {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    }
}

fn parse_pattern(raw: &str) -> Result<(String, Vec<Segment>)> {
    if !raw.starts_with('/') {
        return Err(ForgeError::new(
            ERR_WEB_INVALID_ROUTE,
            format!("route pattern '{raw}' must start with '/'"),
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
                format!("route pattern '{raw}' contains an empty path segment"),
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
                    format!("route pattern '{raw}' has invalid parameter segment '{part}'"),
                )
                .with_context(raw));
            }
            if !param_names.insert(param_name.to_owned()) {
                return Err(ForgeError::new(
                    ERR_WEB_INVALID_ROUTE,
                    format!("route pattern '{raw}' contains duplicate parameter ':{param_name}'"),
                )
                .with_context(raw));
            }
            segments.push(Segment::Param(param_name.to_owned()));
            normalized_parts.push(format!(":{param_name}"));
        } else {
            segments.push(Segment::Static(part.to_owned()));
            normalized_parts.push(part.to_owned());
        }
    }

    let normalized = format!("/{}", normalized_parts.join("/"));
    Ok((normalized, segments))
}

fn route_shape(segments: &[Segment]) -> String {
    if segments.is_empty() {
        return "/".to_owned();
    }
    let parts: Vec<&str> = segments
        .iter()
        .map(|seg| match seg {
            Segment::Static(s) => s.as_str(),
            Segment::Param(_) => ":*",
        })
        .collect();
    format!("/{}", parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_prioritizes_static_segments_extracts_params_and_detects_405() -> Result<()> {
        let router = Router::new()
            .get("/api/items/featured", |_ctx| async {
                Ok(HttpResponse::text(StatusCode::OK, "featured"))
            })
            .get("/api/items/:id", |_ctx| async {
                Ok(HttpResponse::text(StatusCode::OK, "by-id"))
            })
            .post("/api/items/:id", |_ctx| async {
                Ok(HttpResponse::text(StatusCode::CREATED, "created"))
            })
            .compile()?;

        match router.resolve(&Method::GET, "/api/items/featured") {
            RouteMatch::Matched {
                pattern, params, ..
            } => {
                assert_eq!(pattern, "/api/items/featured");
                assert_eq!(params.len(), 0);
            }
            _ => return Err(ForgeError::foundation(790, "expected static route match")),
        }

        match router.resolve(&Method::GET, "/api/items/42") {
            RouteMatch::Matched {
                pattern, params, ..
            } => {
                assert_eq!(pattern, "/api/items/:id");
                assert_eq!(params.get("id").map(String::as_str), Some("42"));
            }
            _ => return Err(ForgeError::foundation(791, "expected param route match")),
        }

        match router.resolve(&Method::DELETE, "/api/items/42") {
            RouteMatch::MethodNotAllowed { allowed } => {
                assert!(allowed.contains(&Method::GET));
                assert!(allowed.contains(&Method::POST));
            }
            _ => return Err(ForgeError::foundation(792, "expected 405 MethodNotAllowed")),
        }

        assert!(matches!(
            router.resolve(&Method::GET, "/does/not/exist"),
            RouteMatch::NotFound
        ));
        Ok(())
    }

    #[test]
    fn router_rejects_invalid_and_duplicate_patterns() {
        let missing_slash = Router::new()
            .get("api/no-leading-slash", |_ctx| async {
                Ok(HttpResponse::new(StatusCode::OK))
            })
            .compile();
        assert_eq!(
            missing_slash.err().map(|e| e.code()),
            Some(ERR_WEB_INVALID_ROUTE)
        );

        let dup_param = Router::new()
            .get("/api/:id/sub/:id", |_ctx| async {
                Ok(HttpResponse::new(StatusCode::OK))
            })
            .compile();
        assert_eq!(
            dup_param.err().map(|e| e.code()),
            Some(ERR_WEB_INVALID_ROUTE)
        );

        let dup_route = Router::new()
            .get("/api/items/:id", |_ctx| async {
                Ok(HttpResponse::new(StatusCode::OK))
            })
            .get("/api/items/:item_id", |_ctx| async {
                Ok(HttpResponse::new(StatusCode::OK))
            })
            .compile();
        assert_eq!(
            dup_route.err().map(|e| e.code()),
            Some(ERR_WEB_DUPLICATE_ROUTE)
        );
    }
}
