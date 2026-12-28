//! Scoped, nestable [`RouteGroup`] with group-scoped middleware wrapping and
//! double-slash-safe path normalization for `forge-web`.
//!
//! # Examples
//!
//! ```
//! use forge_http::{HttpResponse, StatusCode, header};
//! use forge_web::{RequestContext, RouteGroup, WebAppBuilder};
//!
//! let api = RouteGroup::new("/api/v1")
//!     .middleware(|ctx, next| async move {
//!         let mut resp = next(ctx).await?;
//!         resp.headers_mut().insert(
//!             header::HeaderName::from_static("x-api-version"),
//!             header::HeaderValue::from_static("v1"),
//!         );
//!         Ok(resp)
//!     })
//!     .group("/users", |users| {
//!         users.get("/:id", |ctx: RequestContext| async move {
//!             let id = ctx.required_param("id")?.to_owned();
//!             Ok(HttpResponse::text(StatusCode::OK, id))
//!         })
//!     });
//!
//! let _app = WebAppBuilder::new()
//!     .with_in_memory_telemetry()
//!     .mount_group(api)
//!     .build()?;
//! # Ok::<(), forge_foundation::ForgeError>(())
//! ```

use core::fmt;
use core::future::Future;
use std::sync::Arc;

use forge_foundation::Result;
use forge_http::{HttpResponse, Method};

use crate::context::RequestContext;
use crate::router::{BoxHandler, Router, WebFuture};

/// Type-erased route-group middleware wrapping a downstream [`BoxHandler`].
pub type GroupMiddleware = Arc<dyn Fn(BoxHandler) -> BoxHandler + Send + Sync>;

#[derive(Clone)]
struct GroupRoute {
    method: Method,
    path: String,
    handler: BoxHandler,
}

/// Normalizes and joins a route group `prefix` and relative `suffix` into a
/// clean leading-slash path without duplicate slashes (`//`) or extraneous
/// trailing slashes (preserving `"/"` for root).
///
/// # Examples
///
/// ```
/// use forge_web::normalize_group_path;
///
/// assert_eq!(normalize_group_path("/api/v1/", "/users/"), "/api/v1/users");
/// assert_eq!(normalize_group_path("/api/v1", "/"), "/api/v1");
/// assert_eq!(normalize_group_path("/", "/users/:id"), "/users/:id");
/// assert_eq!(normalize_group_path("///api///", "///items///"), "/api/items");
/// ```
pub fn normalize_group_path(prefix: &str, suffix: &str) -> String {
    let mut segments = Vec::new();
    for raw in [prefix, suffix] {
        for seg in raw.split('/') {
            if !seg.is_empty() {
                segments.push(seg);
            }
        }
    }
    if segments.is_empty() {
        String::from("/")
    } else {
        format!("/{}", segments.join("/"))
    }
}

/// Declarative, nestable route group supporting shared path prefixes and
/// group-scoped async middleware wrapping.
///
/// Middleware registered on an outer [`RouteGroup`] wraps all routes in that
/// group AND any nested child groups (executing outer-to-inner on request entry
/// and inner-to-outer on response exit). Routes outside the group are unaffected.
#[derive(Clone)]
pub struct RouteGroup {
    prefix: String,
    routes: Vec<GroupRoute>,
    children: Vec<Self>,
    middlewares: Vec<GroupMiddleware>,
}

impl RouteGroup {
    /// Creates a new [`RouteGroup`] rooted at `prefix` (normalized to a leading
    /// `/` without duplicate or trailing slashes).
    pub fn new(prefix: impl Into<String>) -> Self {
        let normalized = normalize_group_path(&prefix.into(), "");
        Self {
            prefix: normalized,
            routes: Vec::new(),
            children: Vec::new(),
            middlewares: Vec::new(),
        }
    }

    /// Returns the normalized path prefix of this group.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Attaches a group-scoped async middleware function `(ctx, next) -> Future<Output = Result<HttpResponse>>`.
    ///
    /// Middlewares execute in registration order (first registered runs outermost).
    #[must_use]
    pub fn middleware<M, Fut>(mut self, middleware: M) -> Self
    where
        M: Fn(RequestContext, BoxHandler) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        let mw = Arc::new(middleware);
        let wrapper: GroupMiddleware = Arc::new(move |next: BoxHandler| {
            let mw = Arc::clone(&mw);
            let next = Arc::clone(&next);
            Arc::new(move |ctx: RequestContext| -> WebFuture {
                let mw = Arc::clone(&mw);
                let next = Arc::clone(&next);
                Box::pin(async move { mw(ctx, next).await })
            })
        });
        self.middlewares.push(wrapper);
        self
    }

    /// Attaches a pre-built type-erased [`GroupMiddleware`] wrapper to this group.
    #[must_use]
    pub fn with_middleware(mut self, wrapper: GroupMiddleware) -> Self {
        self.middlewares.push(wrapper);
        self
    }

    /// Registers a route handler for `method` and `path` relative to this group's prefix.
    #[must_use]
    pub fn route<F, Fut>(mut self, method: Method, path: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        let boxed: BoxHandler = Arc::new(move |ctx| Box::pin(handler(ctx)));
        self.routes.push(GroupRoute {
            method,
            path: path.into(),
            handler: boxed,
        });
        self
    }

    /// Registers a `GET` handler relative to this group's prefix.
    #[must_use]
    pub fn get<F, Fut>(self, path: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::GET, path, handler)
    }

    /// Registers a `POST` handler relative to this group's prefix.
    #[must_use]
    pub fn post<F, Fut>(self, path: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::POST, path, handler)
    }

    /// Registers a `PUT` handler relative to this group's prefix.
    #[must_use]
    pub fn put<F, Fut>(self, path: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::PUT, path, handler)
    }

    /// Registers a `DELETE` handler relative to this group's prefix.
    #[must_use]
    pub fn delete<F, Fut>(self, path: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::DELETE, path, handler)
    }

    /// Registers a `PATCH` handler relative to this group's prefix.
    #[must_use]
    pub fn patch<F, Fut>(self, path: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::PATCH, path, handler)
    }

    /// Registers a `HEAD` handler relative to this group's prefix.
    #[must_use]
    pub fn head<F, Fut>(self, path: impl Into<String>, handler: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpResponse>> + Send + 'static,
    {
        self.route(Method::HEAD, path, handler)
    }

    /// Creates and configures a nested child [`RouteGroup`] under `sub_prefix`.
    #[must_use]
    pub fn group<F>(mut self, sub_prefix: impl Into<String>, configure: F) -> Self
    where
        F: FnOnce(Self) -> Self,
    {
        let child = configure(Self::new(sub_prefix));
        self.children.push(child);
        self
    }

    /// Nests an already-constructed child [`RouteGroup`] under this group's prefix
    /// and middleware chain.
    #[must_use]
    pub fn nest(mut self, child: Self) -> Self {
        self.children.push(child);
        self
    }

    /// Returns all flattened `(Method, normalized_path)` pairs contained in this
    /// group and its nested child groups.
    pub fn routes(&self) -> Vec<(Method, String)> {
        let mut out = Vec::new();
        self.collect_route_patterns("", &mut out);
        out
    }

    /// Flattens this [`RouteGroup`] (including all nested child groups and
    /// middleware chains) into a [`Router`].
    pub fn into_router(self) -> Router {
        let mut router = Router::new();
        self.flatten_into("", &[], &mut router);
        router
    }

    fn collect_route_patterns(&self, parent_prefix: &str, out: &mut Vec<(Method, String)>) {
        let current_prefix = normalize_group_path(parent_prefix, &self.prefix);
        for route in &self.routes {
            let full = normalize_group_path(&current_prefix, &route.path);
            out.push((route.method.clone(), full));
        }
        for child in &self.children {
            child.collect_route_patterns(&current_prefix, out);
        }
    }

    fn flatten_into(
        self,
        parent_prefix: &str,
        inherited_middlewares: &[GroupMiddleware],
        router: &mut Router,
    ) {
        let current_prefix = normalize_group_path(parent_prefix, &self.prefix);
        let mut chain = Vec::with_capacity(inherited_middlewares.len() + self.middlewares.len());
        chain.extend(inherited_middlewares.iter().cloned());
        chain.extend(self.middlewares);

        for route in self.routes {
            let full_path = normalize_group_path(&current_prefix, &route.path);
            let wrapped = wrap_handler(route.handler, &chain);
            router.push_boxed_route(route.method, full_path, wrapped);
        }

        for child in self.children {
            child.flatten_into(&current_prefix, &chain, router);
        }
    }
}

fn wrap_handler(handler: BoxHandler, middlewares: &[GroupMiddleware]) -> BoxHandler {
    middlewares.iter().rev().fold(handler, |acc, mw| mw(acc))
}

impl fmt::Debug for RouteGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteGroup")
            .field("prefix", &self.prefix)
            .field("routes", &self.routes())
            .field("middlewares", &self.middlewares.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use forge_http::{ForgeHttpClient, HeaderName, HeaderValue, StatusCode};

    use crate::WebAppBuilder;

    use super::*;

    #[test]
    fn normalizes_paths_without_double_slashes() {
        assert_eq!(normalize_group_path("/api/v1/", "/users/"), "/api/v1/users");
        assert_eq!(
            normalize_group_path("/api/v1", "users/:id"),
            "/api/v1/users/:id"
        );
        assert_eq!(normalize_group_path("/api/v1/", "/"), "/api/v1");
        assert_eq!(normalize_group_path("/api/v1", ""), "/api/v1");
        assert_eq!(normalize_group_path("/", "/"), "/");
        assert_eq!(
            normalize_group_path("///api///v1///", "///users///:id///"),
            "/api/v1/users/:id"
        );
    }

    #[tokio::test]
    async fn nested_route_groups_apply_scoped_middleware_in_outer_to_inner_order() -> Result<()> {
        let api = RouteGroup::new("/api/v1/")
            .middleware(|ctx, next| async move {
                let mut resp = next(ctx).await?;
                resp.headers_mut().insert(
                    HeaderName::from_static("x-api-scope"),
                    HeaderValue::from_static("v1"),
                );
                Ok(resp)
            })
            .get("/ping", |_ctx| async {
                Ok(HttpResponse::text(StatusCode::OK, "api-ping"))
            })
            .group("/users/", |users| {
                users
                    .middleware(|ctx, next| async move {
                        if ctx.header("x-user-guard") != Some("allow") {
                            return Ok(HttpResponse::text(
                                StatusCode::FORBIDDEN,
                                "blocked by users middleware",
                            ));
                        }
                        let mut resp = next(ctx).await?;
                        resp.headers_mut().insert(
                            HeaderName::from_static("x-users-scope"),
                            HeaderValue::from_static("active"),
                        );
                        Ok(resp)
                    })
                    .get("/", |_ctx| async {
                        Ok(HttpResponse::text(StatusCode::OK, "users-list"))
                    })
                    .get("/:id", |ctx| async move {
                        let id = ctx.required_param("id")?.to_owned();
                        Ok(HttpResponse::text(StatusCode::OK, format!("user:{id}")))
                    })
            });

        assert_eq!(
            api.routes(),
            vec![
                (Method::GET, "/api/v1/ping".to_owned()),
                (Method::GET, "/api/v1/users".to_owned()),
                (Method::GET, "/api/v1/users/:id".to_owned()),
            ]
        );

        let app = WebAppBuilder::new()
            .with_in_memory_telemetry()
            .get("/public", |_ctx| async {
                Ok(HttpResponse::text(StatusCode::OK, "public-ok"))
            })
            .mount_group(api)
            .build()?;

        let running = app.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let client = ForgeHttpClient::with_base_url(format!("http://{}", running.addr()))?;

        // Public route gets neither group header
        let pub_resp = client.get("/public").send().await?;
        assert_eq!(pub_resp.status(), 200);
        assert_eq!(pub_resp.header("x-api-scope"), None);
        assert_eq!(pub_resp.header("x-users-scope"), None);

        // /api/v1/ping gets outer middleware only
        let ping_resp = client.get("/api/v1/ping").send().await?;
        assert_eq!(ping_resp.status(), 200);
        assert_eq!(ping_resp.text()?, "api-ping");
        assert_eq!(ping_resp.header("x-api-scope"), Some("v1"));
        assert_eq!(ping_resp.header("x-users-scope"), None);

        // /api/v1/users without guard header -> blocked by inner middleware, still gets outer header!
        let blocked = client.get("/api/v1/users").send().await?;
        assert_eq!(blocked.status(), 403);
        assert_eq!(blocked.header("x-api-scope"), Some("v1"));
        assert_eq!(blocked.header("x-users-scope"), None);

        // /api/v1/users/42 with guard header -> gets both headers + param extraction
        let allowed = client
            .get("/api/v1/users/42")
            .header("x-user-guard", "allow")
            .send()
            .await?;
        assert_eq!(allowed.status(), 200);
        assert_eq!(allowed.text()?, "user:42");
        assert_eq!(allowed.header("x-api-scope"), Some("v1"));
        assert_eq!(allowed.header("x-users-scope"), Some("active"));

        let telemetry = running.telemetry().clone();
        running.shutdown().await?;
        telemetry.shutdown()?;
        Ok(())
    }
}
