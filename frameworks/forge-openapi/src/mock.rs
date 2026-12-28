//! Contract-driven deterministic mock HTTP responder backed by an
//! [`OpenApiDocument`].
//!
//! [`OpenApiMockResponder`] matches `(method, path)` pairs against `OpenAPI`
//! path templates (including `{param}` placeholders), validates required path
//! and query parameters as well as `application/json` request bodies against
//! the declared `OpenAPI` 3.1.0 schemas, and returns either:
//!
//! - `404 Not Found` (RFC 9457 `application/problem+json`) when no path template matches.
//! - `405 Method Not Allowed` (RFC 9457 `application/problem+json` + `allow` header)
//!   when the path matches but the HTTP method is not declared on that path.
//! - `422 Unprocessable Content` (RFC 9457 `application/problem+json` listing all
//!   validation issues) when required parameters or JSON request bodies violate
//!   the operation schema.
//! - A deterministic, schema-valid JSON response matching the operation's
//!   declared `200`/`201` (or lowest `2xx`) response schema, preferring explicit
//!   `example` and `default` values when specified.

use std::collections::BTreeMap;

use forge_foundation::{ForgeError, Result};
use forge_http::{HttpRequest, HttpResponse, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

use crate::ERR_OPENAPI_SERIALIZE;
use crate::model::{
    MEDIA_TYPE_JSON, MEDIA_TYPE_PROBLEM_JSON, OpenApiDocument, OperationObject, ParameterLocation,
    PathItemObject, SchemaObject,
};
use crate::validator::{SchemaValidator, ValidationIssue, append_json_pointer};

const COMPONENT_SCHEMA_REF_PREFIX: &str = "#/components/schemas/";
const MAX_SYNTHESIS_DEPTH: usize = 32;

/// Response produced by [`OpenApiMockResponder`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockResponse {
    /// HTTP status code (for example `200`, `201`, `404`, `405`, `422`).
    pub status: u16,
    /// Response `Content-Type` header value (`application/json` or
    /// `application/problem+json`).
    pub content_type: String,
    /// Additional deterministic HTTP response headers (such as `allow` on `405`).
    pub headers: BTreeMap<String, String>,
    /// Synthesized response payload or RFC 9457 problem JSON body.
    pub body: Value,
}

impl MockResponse {
    /// Converts this [`MockResponse`] into a [`forge_http::HttpResponse`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_OPENAPI_SERIALIZE`] if the status code or headers cannot be
    /// converted into a valid [`HttpResponse`].
    pub fn to_http_response(&self) -> Result<HttpResponse> {
        let status = StatusCode::from_u16(self.status).map_err(|err| {
            ForgeError::new(
                ERR_OPENAPI_SERIALIZE,
                format!("invalid HTTP status code {}", self.status),
            )
            .with_source(err)
        })?;

        let mut resp = if self.status == 204 && self.body.is_null() {
            HttpResponse::new(status)
        } else {
            let bytes = serde_json::to_vec(&self.body).map_err(|err| {
                ForgeError::new(
                    ERR_OPENAPI_SERIALIZE,
                    "failed to serialize mock response JSON body",
                )
                .with_source(err)
            })?;
            HttpResponse::new(status)
                .try_with_header("content-type", &self.content_type)?
                .with_body(bytes)
        };

        for (name, value) in &self.headers {
            resp = resp.try_with_header(name, value)?;
        }
        Ok(resp)
    }
}

#[derive(Debug, Clone)]
enum PathSegment {
    Literal(String),
    Param(String),
}

#[derive(Debug, Clone)]
struct CompiledRoute {
    template: String,
    segments: Vec<PathSegment>,
    literal_count: usize,
}

/// Deterministic `OpenAPI` 3.1.0 contract mock responder.
#[derive(Debug, Clone)]
pub struct OpenApiMockResponder {
    doc: OpenApiDocument,
    routes: Vec<CompiledRoute>,
}

impl OpenApiMockResponder {
    /// Creates a new [`OpenApiMockResponder`] backed by `doc`.
    pub fn new(doc: OpenApiDocument) -> Self {
        let mut routes: Vec<CompiledRoute> = doc
            .paths
            .keys()
            .map(|template| compile_route(template))
            .collect();

        // Sort routes so more specific routes (more literal segments, then
        // lexicographically smaller template) match deterministically first.
        routes.sort_by(|a, b| {
            b.literal_count
                .cmp(&a.literal_count)
                .then_with(|| a.template.cmp(&b.template))
        });

        Self { doc, routes }
    }

    /// Returns a reference to the underlying [`OpenApiDocument`].
    pub const fn document(&self) -> &OpenApiDocument {
        &self.doc
    }

    /// Handles a request specified by HTTP `method`, `path_and_query`
    /// (for example `"/api/items/42?expand=true"`), and optional JSON `body`.
    pub fn handle(&self, method: &str, path_and_query: &str, body: Option<&Value>) -> MockResponse {
        let (path, query_params) = split_path_and_query(path_and_query);
        let normalized_method = method.trim().to_ascii_uppercase();

        let Some((template, path_params)) = self.match_route(path) else {
            return problem_response(
                404,
                "urn:forge:openapi:not-found",
                "Not Found",
                format!("No OpenAPI route matched path '{path}'"),
                path,
                None,
                BTreeMap::new(),
            );
        };

        let Some(path_item) = self.doc.paths.get(template) else {
            return problem_response(
                404,
                "urn:forge:openapi:not-found",
                "Not Found",
                format!("No OpenAPI route matched path '{path}'"),
                path,
                None,
                BTreeMap::new(),
            );
        };

        let Some(operation) = lookup_operation(path_item, &normalized_method) else {
            let allowed = allowed_methods(path_item);
            let allow_header = allowed.join(", ");
            let mut headers = BTreeMap::new();
            if !allow_header.is_empty() {
                headers.insert(String::from("allow"), allow_header.clone());
            }
            return problem_response(
                405,
                "urn:forge:openapi:method-not-allowed",
                "Method Not Allowed",
                format!(
                    "HTTP method '{normalized_method}' is not allowed for path '{path}' (allowed: {allow_header})"
                ),
                path,
                None,
                headers,
            );
        };

        let validator = SchemaValidator::from_document(&self.doc);
        let mut issues = Vec::new();
        validate_parameters(
            operation,
            &path_params,
            &query_params,
            &validator,
            &mut issues,
        );
        validate_request_body(operation, body, &validator, &mut issues);

        if !issues.is_empty() {
            return problem_response(
                422,
                "urn:forge:openapi:validation-failed",
                "Unprocessable Content",
                format!(
                    "Request failed OpenAPI contract validation with {} issue(s)",
                    issues.len()
                ),
                path,
                Some(&issues),
                BTreeMap::new(),
            );
        }

        self.synthesize_success_response(operation)
    }

    /// Handles a [`forge_http::HttpRequest`] and returns a [`forge_http::HttpResponse`].
    ///
    /// Invalid JSON request bodies on operations declaring a request body yield
    /// a `422 Unprocessable Content` RFC 9457 problem response.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_OPENAPI_SERIALIZE`] if response construction fails.
    pub fn handle_http(&self, req: &HttpRequest) -> Result<HttpResponse> {
        let method = req.method().as_str();
        let path_and_query = req
            .uri()
            .path_and_query()
            .map_or_else(|| req.path(), |pq| pq.as_str());

        let parsed_body = if req.body().is_empty() {
            None
        } else {
            match serde_json::from_slice::<Value>(req.body()) {
                Ok(val) => Some(val),
                Err(err) => {
                    let issue = ValidationIssue::new(
                        "/body",
                        "json",
                        format!("malformed JSON request body: {err}"),
                    );
                    let resp = problem_response(
                        422,
                        "urn:forge:openapi:validation-failed",
                        "Unprocessable Content",
                        "Request body is not valid JSON".to_owned(),
                        req.path(),
                        Some(&[issue]),
                        BTreeMap::new(),
                    );
                    return resp.to_http_response();
                }
            }
        };

        self.handle(method, path_and_query, parsed_body.as_ref())
            .to_http_response()
    }

    fn match_route(&self, path: &str) -> Option<(&str, BTreeMap<String, String>)> {
        let incoming = split_segments(path);
        for route in &self.routes {
            if route.segments.len() != incoming.len() {
                continue;
            }
            let mut params = BTreeMap::new();
            let mut matched = true;
            for (seg, actual) in route.segments.iter().zip(incoming.iter()) {
                match seg {
                    PathSegment::Literal(lit) => {
                        if lit != actual {
                            matched = false;
                            break;
                        }
                    }
                    PathSegment::Param(name) => {
                        if actual.is_empty() {
                            matched = false;
                            break;
                        }
                        params.insert(name.clone(), percent_decode(actual));
                    }
                }
            }
            if matched {
                return Some((route.template.as_str(), params));
            }
        }
        None
    }

    fn synthesize_success_response(&self, operation: &OperationObject) -> MockResponse {
        let (status, resp_opt) = select_success_response(operation);
        let Some(resp) = resp_opt else {
            return MockResponse {
                status,
                content_type: MEDIA_TYPE_JSON.to_owned(),
                headers: BTreeMap::new(),
                body: Value::Null,
            };
        };

        let Some((media_type, media_obj)) = resp
            .content
            .get(MEDIA_TYPE_JSON)
            .map(|m| (MEDIA_TYPE_JSON, m))
            .or_else(|| resp.content.iter().next().map(|(k, v)| (k.as_str(), v)))
        else {
            return MockResponse {
                status,
                content_type: MEDIA_TYPE_JSON.to_owned(),
                headers: BTreeMap::new(),
                body: Value::Null,
            };
        };

        let schemas = self.doc.components.as_ref().map(|c| &c.schemas);
        let mut active_refs = Vec::new();
        let body = synthesize_value(&media_obj.schema, schemas, 0, &mut active_refs);

        MockResponse {
            status,
            content_type: media_type.to_owned(),
            headers: BTreeMap::new(),
            body,
        }
    }
}

fn compile_route(template: &str) -> CompiledRoute {
    let raw_segments = split_segments(template);
    let mut segments = Vec::with_capacity(raw_segments.len());
    let mut literal_count = 0_usize;

    for seg in raw_segments {
        if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
            && !inner.is_empty()
        {
            segments.push(PathSegment::Param(inner.to_owned()));
        } else {
            literal_count += 1;
            segments.push(PathSegment::Literal(seg.to_owned()));
        }
    }

    CompiledRoute {
        template: template.to_owned(),
        segments,
        literal_count,
    }
}

fn split_segments(path: &str) -> Vec<&str> {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    }
}

fn split_path_and_query(path_and_query: &str) -> (&str, BTreeMap<String, String>) {
    match path_and_query.split_once('?') {
        Some((path, query)) => (path, parse_query_string(query)),
        None => (path_and_query, BTreeMap::new()),
    }
}

fn parse_query_string(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(raw_k);
        if !key.is_empty() {
            map.insert(key, percent_decode(raw_v));
        }
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

const fn lookup_operation<'a>(
    item: &'a PathItemObject,
    method: &str,
) -> Option<&'a OperationObject> {
    match method.as_bytes() {
        b"GET" => item.get.as_ref(),
        b"POST" => item.post.as_ref(),
        b"PUT" => item.put.as_ref(),
        b"DELETE" => item.delete.as_ref(),
        b"PATCH" => item.patch.as_ref(),
        _ => None,
    }
}

fn allowed_methods(item: &PathItemObject) -> Vec<&'static str> {
    let mut methods = Vec::new();
    if item.get.is_some() {
        methods.push("GET");
    }
    if item.post.is_some() {
        methods.push("POST");
    }
    if item.put.is_some() {
        methods.push("PUT");
    }
    if item.delete.is_some() {
        methods.push("DELETE");
    }
    if item.patch.is_some() {
        methods.push("PATCH");
    }
    methods
}

fn validate_parameters(
    operation: &OperationObject,
    path_params: &BTreeMap<String, String>,
    query_params: &BTreeMap<String, String>,
    validator: &SchemaValidator<'_>,
    issues: &mut Vec<ValidationIssue>,
) {
    for param in &operation.parameters {
        let (prefix, map) = match param.location {
            ParameterLocation::Path => ("/path", path_params),
            ParameterLocation::Query => ("/query", query_params),
            ParameterLocation::Header | ParameterLocation::Cookie => continue,
        };

        let pointer = append_json_pointer(prefix, &param.name);
        let Some(raw_val) = map.get(&param.name) else {
            if param.required {
                issues.push(ValidationIssue::new(
                    pointer,
                    "required",
                    format!("missing required parameter '{}'", param.name),
                ));
            }
            continue;
        };

        match coerce_param_value(raw_val, &param.schema) {
            Ok(json_val) => {
                if let Err(param_issues) = validator.validate(&param.schema, &json_val) {
                    for mut issue in param_issues {
                        issue.pointer = if issue.pointer.is_empty() {
                            pointer.clone()
                        } else {
                            format!("{pointer}{}", issue.pointer)
                        };
                        issues.push(issue);
                    }
                }
            }
            Err(expected_type) => {
                issues.push(ValidationIssue::new(
                    pointer,
                    "type",
                    format!(
                        "parameter '{}' value '{raw_val}' is not a valid '{expected_type}'",
                        param.name
                    ),
                ));
            }
        }
    }
}

fn coerce_param_value(
    raw: &str,
    schema: &SchemaObject,
) -> core::result::Result<Value, &'static str> {
    match schema.schema_type.as_deref() {
        Some("integer") => raw
            .trim()
            .parse::<i64>()
            .map(|n| Value::Number(Number::from(n)))
            .map_err(|_| "integer"),
        Some("number") => raw
            .trim()
            .parse::<f64>()
            .ok()
            .and_then(Number::from_f64)
            .map(Value::Number)
            .ok_or("number"),
        Some("boolean") => match raw.trim().to_ascii_lowercase().as_str() {
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            _ => Err("boolean"),
        },
        _ => Ok(Value::String(raw.to_owned())),
    }
}

fn validate_request_body(
    operation: &OperationObject,
    body: Option<&Value>,
    validator: &SchemaValidator<'_>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(req_body) = &operation.request_body else {
        return;
    };

    let Some(body_val) = body else {
        if req_body.required {
            issues.push(ValidationIssue::new(
                "/body",
                "required",
                "missing required JSON request body",
            ));
        }
        return;
    };

    if let Some(media) = req_body
        .content
        .get(MEDIA_TYPE_JSON)
        .or_else(|| req_body.content.values().next())
        && let Err(body_issues) = validator.validate(&media.schema, body_val)
    {
        for mut issue in body_issues {
            issue.pointer = if issue.pointer.is_empty() {
                String::from("/body")
            } else {
                format!("/body{}", issue.pointer)
            };
            issues.push(issue);
        }
    }
}

fn select_success_response(
    operation: &OperationObject,
) -> (u16, Option<&crate::model::ResponseObject>) {
    if let Some(resp) = operation.responses.get("200") {
        return (200, Some(resp));
    }
    if let Some(resp) = operation.responses.get("201") {
        return (201, Some(resp));
    }
    for (status, resp) in &operation.responses {
        if status.len() == 3
            && status.starts_with('2')
            && let Ok(code) = status.parse::<u16>()
        {
            return (code, Some(resp));
        }
    }
    (200, None)
}

fn problem_response(
    status: u16,
    problem_type: &str,
    title: &str,
    detail: String,
    instance: &str,
    errors: Option<&[ValidationIssue]>,
    headers: BTreeMap<String, String>,
) -> MockResponse {
    let mut map = Map::new();
    map.insert(String::from("type"), Value::String(problem_type.to_owned()));
    map.insert(String::from("title"), Value::String(title.to_owned()));
    map.insert(String::from("status"), Value::Number(Number::from(status)));
    map.insert(String::from("detail"), Value::String(detail));
    map.insert(String::from("instance"), Value::String(instance.to_owned()));

    if let Some(issues) = errors {
        let rendered: Vec<Value> = issues
            .iter()
            .map(|issue| {
                let mut item = Map::new();
                item.insert(
                    String::from("pointer"),
                    Value::String(issue.pointer.clone()),
                );
                item.insert(String::from("rule"), Value::String(issue.rule.clone()));
                item.insert(
                    String::from("message"),
                    Value::String(issue.message.clone()),
                );
                Value::Object(item)
            })
            .collect();
        map.insert(String::from("errors"), Value::Array(rendered));
    }

    MockResponse {
        status,
        content_type: MEDIA_TYPE_PROBLEM_JSON.to_owned(),
        headers,
        body: Value::Object(map),
    }
}

fn synthesize_value<'a>(
    schema: &'a SchemaObject,
    schemas: Option<&'a BTreeMap<String, SchemaObject>>,
    depth: usize,
    active_refs: &mut Vec<&'a str>,
) -> Value {
    if depth > MAX_SYNTHESIS_DEPTH {
        return Value::Null;
    }

    if let Some(example) = &schema.example {
        return example.clone();
    }
    if let Some(default) = &schema.default {
        return default.clone();
    }

    if let Some(ref_ptr) = schema.reference.as_deref() {
        if active_refs.contains(&ref_ptr) {
            return Value::Null;
        }
        if let Some(name) = ref_ptr.strip_prefix(COMPONENT_SCHEMA_REF_PREFIX)
            && let Some(target) = schemas.and_then(|map| map.get(name))
        {
            active_refs.push(ref_ptr);
            let value = synthesize_value(target, schemas, depth + 1, active_refs);
            active_refs.pop();
            return value;
        }
        return Value::Null;
    }

    if let Some(first_enum) = schema.enum_values.first() {
        return first_enum.clone();
    }

    match schema.schema_type.as_deref() {
        Some("null") => Value::Null,
        Some("boolean") => Value::Bool(true),
        Some("integer") => synthesize_integer(schema),
        Some("number") => synthesize_number(schema),
        Some("string") => Value::String(synthesize_string(schema)),
        Some("array") => synthesize_array(schema, schemas, depth, active_refs),
        Some("object") => synthesize_object(schema, schemas, depth, active_refs),
        _ => {
            if schema.properties.is_empty() {
                Value::Object(Map::new())
            } else {
                synthesize_object(schema, schemas, depth, active_refs)
            }
        }
    }
}

fn synthesize_integer(schema: &SchemaObject) -> Value {
    let min_i64 = schema.minimum.as_ref().and_then(|n| {
        n.as_i64().or_else(|| {
            n.as_f64().and_then(|f| {
                #[allow(clippy::cast_possible_truncation)]
                let rounded = f.ceil() as i64;
                if f.is_finite() { Some(rounded) } else { None }
            })
        })
    });
    let max_i64 = schema.maximum.as_ref().and_then(|n| {
        n.as_i64().or_else(|| {
            n.as_f64().and_then(|f| {
                #[allow(clippy::cast_possible_truncation)]
                let rounded = f.floor() as i64;
                if f.is_finite() { Some(rounded) } else { None }
            })
        })
    });

    let mut candidate = 1_i64;
    if let Some(min) = min_i64
        && candidate < min
    {
        candidate = min;
    }
    if let Some(max) = max_i64
        && candidate > max
    {
        candidate = max;
    }
    Value::Number(Number::from(candidate))
}

fn synthesize_number(schema: &SchemaObject) -> Value {
    let min_f = schema.minimum.as_ref().and_then(Number::as_f64);
    let max_f = schema.maximum.as_ref().and_then(Number::as_f64);

    let mut candidate = 1.0_f64;
    if let Some(min) = min_f
        && candidate < min
    {
        candidate = min;
    }
    if let Some(max) = max_f
        && candidate > max
    {
        candidate = max;
    }

    Number::from_f64(candidate).map_or_else(|| Value::Number(Number::from(0)), Value::Number)
}

fn synthesize_string(schema: &SchemaObject) -> String {
    let base = match schema.format.as_deref() {
        Some("uuid") => "00000000-0000-4000-8000-000000000000",
        Some("date-time") => "2026-01-01T00:00:00Z",
        Some("date") => "2026-01-01",
        Some("email") => "user@example.test",
        Some("uri" | "url") => "https://example.test/resource",
        _ => "sample",
    };

    let mut text = base.to_owned();
    if let Some(min_len) = schema.min_length {
        while text.chars().count() < min_len {
            text.push('a');
        }
    }
    if let Some(max_len) = schema.max_length
        && text.chars().count() > max_len
    {
        text = text.chars().take(max_len).collect();
    }
    text
}

fn synthesize_array<'a>(
    schema: &'a SchemaObject,
    schemas: Option<&'a BTreeMap<String, SchemaObject>>,
    depth: usize,
    active_refs: &mut Vec<&'a str>,
) -> Value {
    let desired = schema.min_items.unwrap_or(1);
    let count = schema
        .max_items
        .map_or(desired, |max_items| desired.min(max_items));

    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        if let Some(item_schema) = schema.items.as_deref() {
            items.push(synthesize_value(
                item_schema,
                schemas,
                depth + 1,
                active_refs,
            ));
        } else {
            items.push(Value::String(String::from("sample")));
        }
    }
    Value::Array(items)
}

fn synthesize_object<'a>(
    schema: &'a SchemaObject,
    schemas: Option<&'a BTreeMap<String, SchemaObject>>,
    depth: usize,
    active_refs: &mut Vec<&'a str>,
) -> Value {
    let mut map = Map::new();
    for (prop_name, prop_schema) in &schema.properties {
        let val = synthesize_value(prop_schema, schemas, depth + 1, active_refs);
        map.insert(prop_name.clone(), val);
    }
    Value::Object(map)
}
