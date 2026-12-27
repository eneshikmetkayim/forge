//! Deterministic `OpenAPI` 3.1.0 breaking-change diff detector and Markdown
//! summary generator for CI pull-request gates.

use core::fmt::{self, Write as _};
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::{
    OpenApiDocument, OperationObject, ParameterLocation, ParameterObject, PathItemObject,
    RequestBodyObject, ResponseObject, SchemaObject,
};

const COMPONENT_SCHEMA_REF_PREFIX: &str = "#/components/schemas/";
const MAX_DIFF_DEPTH: usize = 32;

/// Compatibility impact severity assigned to a detected `OpenAPI` change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiChangeSeverity {
    /// Backward-incompatible contract change that may break existing API clients.
    Breaking,
    /// Backward-compatible additive or relaxing contract change.
    NonBreaking,
    /// Documentation or metadata update without wire-format impact.
    Info,
}

impl ApiChangeSeverity {
    /// Returns the uppercase human-readable severity label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Breaking => "BREAKING",
            Self::NonBreaking => "NON-BREAKING",
            Self::Info => "INFO",
        }
    }
}

impl fmt::Display for ApiChangeSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Single structured change entry emitted by [`diff_documents`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ApiChange {
    /// Compatibility impact severity.
    pub severity: ApiChangeSeverity,
    /// Logical endpoint, parameter, or schema location within the `OpenAPI` document.
    pub path: String,
    /// Machine-readable change category (for example `"path_removed"`,
    /// `"operation_removed"`, `"required_parameter_added"`, `"schema_type_changed"`).
    pub kind: String,
    /// Human-readable description of the change.
    pub message: String,
}

impl ApiChange {
    /// Creates a new [`ApiChange`].
    pub fn new(
        severity: ApiChangeSeverity,
        path: impl Into<String>,
        kind: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity,
            path: path.into(),
            kind: kind.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ApiChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} ({}): {}",
            self.severity, self.path, self.kind, self.message
        )
    }
}

/// Complete deterministic diff report produced by [`diff_documents`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiDiffReport {
    /// Deterministically sorted list of detected API changes.
    pub changes: Vec<ApiChange>,
    /// Number of [`ApiChangeSeverity::Breaking`] changes detected.
    pub breaking_count: usize,
    /// Number of [`ApiChangeSeverity::NonBreaking`] changes detected.
    pub non_breaking_count: usize,
    /// Number of [`ApiChangeSeverity::Info`] changes detected.
    pub info_count: usize,
}

impl ApiDiffReport {
    /// Returns `true` when at least one breaking change was detected.
    pub const fn has_breaking(&self) -> bool {
        self.breaking_count > 0
    }

    /// Returns `true` when no changes of any severity were detected.
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// Iterates over all breaking changes in deterministic order.
    pub fn breaking_changes(&self) -> impl Iterator<Item = &ApiChange> {
        self.changes
            .iter()
            .filter(|c| c.severity == ApiChangeSeverity::Breaking)
    }

    /// Iterates over all non-breaking changes in deterministic order.
    pub fn non_breaking_changes(&self) -> impl Iterator<Item = &ApiChange> {
        self.changes
            .iter()
            .filter(|c| c.severity == ApiChangeSeverity::NonBreaking)
    }

    /// Iterates over all informational changes in deterministic order.
    pub fn info_changes(&self) -> impl Iterator<Item = &ApiChange> {
        self.changes
            .iter()
            .filter(|c| c.severity == ApiChangeSeverity::Info)
    }

    /// Renders a deterministic Markdown diff report suitable for CI pull-request gates.
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# OpenAPI Diff Report\n");
        let status = if self.has_breaking() {
            "Breaking changes detected"
        } else {
            "No breaking changes detected"
        };
        let _ = writeln!(out, "- **Status:** {status}");
        let _ = writeln!(out, "- **Breaking:** {}", self.breaking_count);
        let _ = writeln!(out, "- **Non-Breaking:** {}", self.non_breaking_count);
        let _ = writeln!(out, "- **Info:** {}", self.info_count);

        if self.changes.is_empty() {
            let _ = writeln!(out, "\nNo API changes detected.");
            return out;
        }

        let _ = writeln!(out, "\n## Changes\n");
        let _ = writeln!(out, "| Severity | Location | Kind | Message |");
        let _ = writeln!(out, "| --- | --- | --- | --- |");
        for change in &self.changes {
            let _ = writeln!(
                out,
                "| {} | `{}` | `{}` | {} |",
                change.severity,
                escape_md_cell(&change.path),
                escape_md_cell(&change.kind),
                escape_md_cell(&change.message),
            );
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchemaContext {
    Request,
    Response,
    Standalone,
}

struct DiffContext<'a> {
    before_schemas: Option<&'a BTreeMap<String, SchemaObject>>,
    after_schemas: Option<&'a BTreeMap<String, SchemaObject>>,
    visited_components: BTreeSet<String>,
    changes: Vec<ApiChange>,
}

impl<'a> DiffContext<'a> {
    fn new(before: &'a OpenApiDocument, after: &'a OpenApiDocument) -> Self {
        Self {
            before_schemas: before.components.as_ref().map(|c| &c.schemas),
            after_schemas: after.components.as_ref().map(|c| &c.schemas),
            visited_components: BTreeSet::new(),
            changes: Vec::new(),
        }
    }

    fn push(
        &mut self,
        severity: ApiChangeSeverity,
        path: impl Into<String>,
        kind: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.changes
            .push(ApiChange::new(severity, path, kind, message));
    }

    fn resolve_before(&mut self, schema: &'a SchemaObject) -> &'a SchemaObject {
        if let Some(ref_ptr) = schema.reference.as_deref()
            && let Some(name) = ref_ptr.strip_prefix(COMPONENT_SCHEMA_REF_PREFIX)
            && let Some(target) = self.before_schemas.and_then(|map| map.get(name))
        {
            self.visited_components.insert(name.to_owned());
            return target;
        }
        schema
    }

    fn resolve_after(&mut self, schema: &'a SchemaObject) -> &'a SchemaObject {
        if let Some(ref_ptr) = schema.reference.as_deref()
            && let Some(name) = ref_ptr.strip_prefix(COMPONENT_SCHEMA_REF_PREFIX)
            && let Some(target) = self.after_schemas.and_then(|map| map.get(name))
        {
            self.visited_components.insert(name.to_owned());
            return target;
        }
        schema
    }
}

/// Computes a deterministic breaking-change and additive diff report between
/// `before` (baseline) and `after` (candidate) `OpenAPI` 3.1.0 documents.
pub fn diff_documents(before: &OpenApiDocument, after: &OpenApiDocument) -> ApiDiffReport {
    let mut ctx = DiffContext::new(before, after);

    diff_info(before, after, &mut ctx);
    diff_paths(before, after, &mut ctx);
    diff_unvisited_components(before, after, &mut ctx);

    ctx.changes.sort();

    let mut breaking_count = 0_usize;
    let mut non_breaking_count = 0_usize;
    let mut info_count = 0_usize;
    for change in &ctx.changes {
        match change.severity {
            ApiChangeSeverity::Breaking => breaking_count += 1,
            ApiChangeSeverity::NonBreaking => non_breaking_count += 1,
            ApiChangeSeverity::Info => info_count += 1,
        }
    }

    ApiDiffReport {
        changes: ctx.changes,
        breaking_count,
        non_breaking_count,
        info_count,
    }
}

fn diff_info(before: &OpenApiDocument, after: &OpenApiDocument, ctx: &mut DiffContext<'_>) {
    if before.info.title != after.info.title {
        ctx.push(
            ApiChangeSeverity::Info,
            "/info/title",
            "title_updated",
            format!(
                "API title updated from '{}' to '{}'",
                before.info.title, after.info.title
            ),
        );
    }
    if before.info.version != after.info.version {
        ctx.push(
            ApiChangeSeverity::Info,
            "/info/version",
            "version_updated",
            format!(
                "API version updated from '{}' to '{}'",
                before.info.version, after.info.version
            ),
        );
    }
    if before.info.description != after.info.description {
        ctx.push(
            ApiChangeSeverity::Info,
            "/info/description",
            "description_updated",
            "API info description updated",
        );
    }
}

fn diff_paths<'a>(
    before: &'a OpenApiDocument,
    after: &'a OpenApiDocument,
    ctx: &mut DiffContext<'a>,
) {
    for path in before.paths.keys() {
        if !after.paths.contains_key(path) {
            ctx.push(
                ApiChangeSeverity::Breaking,
                path.clone(),
                "path_removed",
                format!("removed path '{path}'"),
            );
        }
    }

    for path in after.paths.keys() {
        if !before.paths.contains_key(path) {
            ctx.push(
                ApiChangeSeverity::NonBreaking,
                path.clone(),
                "path_added",
                format!("added path '{path}'"),
            );
        }
    }

    for (path, before_item) in &before.paths {
        if let Some(after_item) = after.paths.get(path) {
            diff_path_item(path, before_item, after_item, ctx);
        }
    }
}

fn iter_methods(item: &PathItemObject) -> [(&'static str, Option<&OperationObject>); 5] {
    [
        ("GET", item.get.as_ref()),
        ("POST", item.post.as_ref()),
        ("PUT", item.put.as_ref()),
        ("DELETE", item.delete.as_ref()),
        ("PATCH", item.patch.as_ref()),
    ]
}

fn diff_path_item<'a>(
    path: &str,
    before: &'a PathItemObject,
    after: &'a PathItemObject,
    ctx: &mut DiffContext<'a>,
) {
    let before_ops = iter_methods(before);
    let after_ops = iter_methods(after);

    for ((method, b_opt), (_, a_opt)) in before_ops.into_iter().zip(after_ops) {
        let op_path = format!("{method} {path}");
        match (b_opt, a_opt) {
            (Some(_), None) => {
                ctx.push(
                    ApiChangeSeverity::Breaking,
                    op_path,
                    "operation_removed",
                    format!("removed HTTP {method} operation on '{path}'"),
                );
            }
            (None, Some(_)) => {
                ctx.push(
                    ApiChangeSeverity::NonBreaking,
                    op_path,
                    "operation_added",
                    format!("added HTTP {method} operation on '{path}'"),
                );
            }
            (Some(b_op), Some(a_op)) => {
                diff_operation(&op_path, b_op, a_op, ctx);
            }
            (None, None) => {}
        }
    }
}

fn diff_operation<'a>(
    op_path: &str,
    before: &'a OperationObject,
    after: &'a OperationObject,
    ctx: &mut DiffContext<'a>,
) {
    if before.summary != after.summary {
        ctx.push(
            ApiChangeSeverity::Info,
            op_path,
            "summary_updated",
            format!("updated summary for '{op_path}'"),
        );
    }
    if before.description != after.description {
        ctx.push(
            ApiChangeSeverity::Info,
            op_path,
            "description_updated",
            format!("updated description for '{op_path}'"),
        );
    }

    diff_parameters(op_path, &before.parameters, &after.parameters, ctx);
    diff_request_body(
        op_path,
        before.request_body.as_ref(),
        after.request_body.as_ref(),
        ctx,
    );
    diff_responses(op_path, &before.responses, &after.responses, ctx);
}

const fn param_location_label(loc: ParameterLocation) -> &'static str {
    match loc {
        ParameterLocation::Path => "path",
        ParameterLocation::Query => "query",
        ParameterLocation::Header => "header",
        ParameterLocation::Cookie => "cookie",
    }
}

fn diff_parameters<'a>(
    op_path: &str,
    before: &'a [ParameterObject],
    after: &'a [ParameterObject],
    ctx: &mut DiffContext<'a>,
) {
    let before_map: BTreeMap<(&'static str, &str), &'a ParameterObject> = before
        .iter()
        .map(|p| ((param_location_label(p.location), p.name.as_str()), p))
        .collect();
    let after_map: BTreeMap<(&'static str, &str), &'a ParameterObject> = after
        .iter()
        .map(|p| ((param_location_label(p.location), p.name.as_str()), p))
        .collect();

    for (loc, name) in before_map.keys() {
        if !after_map.contains_key(&(*loc, *name)) {
            ctx.push(
                ApiChangeSeverity::Breaking,
                format!("{op_path} param:{loc}:{name}"),
                "parameter_removed",
                format!("removed {loc} parameter '{name}'"),
            );
        }
    }

    for ((loc, name), after_param) in &after_map {
        let param_path = format!("{op_path} param:{loc}:{name}");
        if let Some(before_param) = before_map.get(&(*loc, *name)) {
            if !before_param.required && after_param.required {
                ctx.push(
                    ApiChangeSeverity::Breaking,
                    param_path.clone(),
                    "parameter_became_required",
                    format!("{loc} parameter '{name}' changed from optional to required"),
                );
            } else if before_param.required && !after_param.required {
                ctx.push(
                    ApiChangeSeverity::NonBreaking,
                    param_path.clone(),
                    "parameter_became_optional",
                    format!("{loc} parameter '{name}' changed from required to optional"),
                );
            }
            if before_param.description != after_param.description {
                ctx.push(
                    ApiChangeSeverity::Info,
                    param_path.clone(),
                    "description_updated",
                    format!("updated description for {loc} parameter '{name}'"),
                );
            }
            let mut active = Vec::new();
            diff_schema(
                &param_path,
                &before_param.schema,
                &after_param.schema,
                SchemaContext::Request,
                0,
                &mut active,
                ctx,
            );
        } else if after_param.required {
            ctx.push(
                ApiChangeSeverity::Breaking,
                param_path,
                "required_parameter_added",
                format!("added new required {loc} parameter '{name}'"),
            );
        } else {
            ctx.push(
                ApiChangeSeverity::NonBreaking,
                param_path,
                "optional_parameter_added",
                format!("added new optional {loc} parameter '{name}'"),
            );
        }
    }
}

fn diff_request_body<'a>(
    op_path: &str,
    before: Option<&'a RequestBodyObject>,
    after: Option<&'a RequestBodyObject>,
    ctx: &mut DiffContext<'a>,
) {
    let rb_path = format!("{op_path} requestBody");
    match (before, after) {
        (None, Some(after_rb)) => {
            if after_rb.required {
                ctx.push(
                    ApiChangeSeverity::Breaking,
                    rb_path,
                    "required_request_body_added",
                    "added required request body",
                );
            } else {
                ctx.push(
                    ApiChangeSeverity::NonBreaking,
                    rb_path,
                    "optional_request_body_added",
                    "added optional request body",
                );
            }
        }
        (Some(_), None) => {
            ctx.push(
                ApiChangeSeverity::Breaking,
                rb_path,
                "request_body_removed",
                "removed request body",
            );
        }
        (Some(before_rb), Some(after_rb)) => {
            if !before_rb.required && after_rb.required {
                ctx.push(
                    ApiChangeSeverity::Breaking,
                    rb_path.clone(),
                    "request_body_became_required",
                    "request body changed from optional to required",
                );
            } else if before_rb.required && !after_rb.required {
                ctx.push(
                    ApiChangeSeverity::NonBreaking,
                    rb_path.clone(),
                    "request_body_became_optional",
                    "request body changed from required to optional",
                );
            }
            if before_rb.description != after_rb.description {
                ctx.push(
                    ApiChangeSeverity::Info,
                    rb_path.clone(),
                    "description_updated",
                    "updated request body description",
                );
            }
            for media in before_rb.content.keys() {
                if !after_rb.content.contains_key(media) {
                    ctx.push(
                        ApiChangeSeverity::Breaking,
                        format!("{rb_path} [{media}]"),
                        "request_media_type_removed",
                        format!("removed request body media type '{media}'"),
                    );
                }
            }
            for (media, after_mt) in &after_rb.content {
                let media_path = format!("{rb_path} [{media}]");
                if let Some(before_mt) = before_rb.content.get(media) {
                    let mut active = Vec::new();
                    diff_schema(
                        &media_path,
                        &before_mt.schema,
                        &after_mt.schema,
                        SchemaContext::Request,
                        0,
                        &mut active,
                        ctx,
                    );
                } else {
                    ctx.push(
                        ApiChangeSeverity::NonBreaking,
                        media_path,
                        "request_media_type_added",
                        format!("added request body media type '{media}'"),
                    );
                }
            }
        }
        (None, None) => {}
    }
}

fn is_success_status(status: &str) -> bool {
    let trimmed = status.trim();
    if trimmed.eq_ignore_ascii_case("2xx") {
        return true;
    }
    trimmed.len() == 3 && trimmed.starts_with('2') && trimmed.bytes().all(|b| b.is_ascii_digit())
}

fn diff_responses<'a>(
    op_path: &str,
    before: &'a BTreeMap<String, ResponseObject>,
    after: &'a BTreeMap<String, ResponseObject>,
    ctx: &mut DiffContext<'a>,
) {
    for status in before.keys() {
        if !after.contains_key(status) {
            let resp_path = format!("{op_path} response:{status}");
            if is_success_status(status) {
                ctx.push(
                    ApiChangeSeverity::Breaking,
                    resp_path,
                    "success_response_removed",
                    format!("removed 2xx success response status '{status}'"),
                );
            } else {
                ctx.push(
                    ApiChangeSeverity::NonBreaking,
                    resp_path,
                    "response_removed",
                    format!("removed response status '{status}'"),
                );
            }
        }
    }

    for (status, after_resp) in after {
        let resp_path = format!("{op_path} response:{status}");
        let Some(before_resp) = before.get(status) else {
            ctx.push(
                ApiChangeSeverity::NonBreaking,
                resp_path,
                "response_added",
                format!("added response status '{status}'"),
            );
            continue;
        };

        if before_resp.description != after_resp.description {
            ctx.push(
                ApiChangeSeverity::Info,
                resp_path.clone(),
                "description_updated",
                format!("updated description for response status '{status}'"),
            );
        }

        for media in before_resp.content.keys() {
            if !after_resp.content.contains_key(media) {
                let severity = if is_success_status(status) {
                    ApiChangeSeverity::Breaking
                } else {
                    ApiChangeSeverity::NonBreaking
                };
                ctx.push(
                    severity,
                    format!("{resp_path} [{media}]"),
                    "response_media_type_removed",
                    format!("removed response media type '{media}' for status '{status}'"),
                );
            }
        }

        for (media, after_mt) in &after_resp.content {
            let media_path = format!("{resp_path} [{media}]");
            if let Some(before_mt) = before_resp.content.get(media) {
                let mut active = Vec::new();
                diff_schema(
                    &media_path,
                    &before_mt.schema,
                    &after_mt.schema,
                    SchemaContext::Response,
                    0,
                    &mut active,
                    ctx,
                );
            } else {
                ctx.push(
                    ApiChangeSeverity::NonBreaking,
                    media_path,
                    "response_media_type_added",
                    format!("added response media type '{media}' for status '{status}'"),
                );
            }
        }
    }
}

fn diff_unvisited_components<'a>(
    before: &'a OpenApiDocument,
    after: &'a OpenApiDocument,
    ctx: &mut DiffContext<'a>,
) {
    let b_map = before.components.as_ref().map(|c| &c.schemas);
    let a_map = after.components.as_ref().map(|c| &c.schemas);

    if let Some(before_schemas) = b_map {
        for name in before_schemas.keys() {
            let still_exists = a_map.is_some_and(|m| m.contains_key(name));
            if !still_exists && !ctx.visited_components.contains(name) {
                ctx.push(
                    ApiChangeSeverity::Breaking,
                    format!("/components/schemas/{name}"),
                    "schema_removed",
                    format!("removed component schema '{name}'"),
                );
            }
        }
    }

    if let Some(after_schemas) = a_map {
        for (name, after_schema) in after_schemas {
            if ctx.visited_components.contains(name) {
                continue;
            }
            let loc = format!("/components/schemas/{name}");
            if let Some(before_schema) = b_map.and_then(|m| m.get(name)) {
                let mut active = Vec::new();
                diff_schema(
                    &loc,
                    before_schema,
                    after_schema,
                    SchemaContext::Standalone,
                    0,
                    &mut active,
                    ctx,
                );
            } else {
                ctx.push(
                    ApiChangeSeverity::NonBreaking,
                    loc,
                    "schema_added",
                    format!("added component schema '{name}'"),
                );
            }
        }
    }
}

fn diff_schema<'a>(
    loc: &str,
    before_raw: &'a SchemaObject,
    after_raw: &'a SchemaObject,
    schema_ctx: SchemaContext,
    depth: usize,
    active_refs: &mut Vec<(Option<&'a str>, Option<&'a str>)>,
    ctx: &mut DiffContext<'a>,
) {
    if depth > MAX_DIFF_DEPTH {
        return;
    }

    let ref_pair = (
        before_raw.reference.as_deref(),
        after_raw.reference.as_deref(),
    );
    if (ref_pair.0.is_some() || ref_pair.1.is_some()) && active_refs.contains(&ref_pair) {
        return;
    }

    let before = ctx.resolve_before(before_raw);
    let after = ctx.resolve_after(after_raw);

    if ref_pair.0.is_some() || ref_pair.1.is_some() {
        active_refs.push(ref_pair);
    }

    if before.description != after.description {
        ctx.push(
            ApiChangeSeverity::Info,
            loc,
            "description_updated",
            "updated schema description",
        );
    }

    if before.schema_type != after.schema_type {
        let from_ty = before.schema_type.as_deref().unwrap_or("unspecified");
        let to_ty = after.schema_type.as_deref().unwrap_or("unspecified");
        ctx.push(
            ApiChangeSeverity::Breaking,
            loc,
            "schema_type_changed",
            format!("schema type changed from '{from_ty}' to '{to_ty}'"),
        );
    }

    diff_schema_enum(loc, &before.enum_values, &after.enum_values, ctx);
    diff_schema_object_properties(loc, before, after, schema_ctx, depth, active_refs, ctx);

    if let (Some(b_items), Some(a_items)) = (before.items.as_deref(), after.items.as_deref()) {
        diff_schema(
            &format!("{loc}[]"),
            b_items,
            a_items,
            schema_ctx,
            depth + 1,
            active_refs,
            ctx,
        );
    }

    if ref_pair.0.is_some() || ref_pair.1.is_some() {
        active_refs.pop();
    }
}

fn diff_schema_enum(loc: &str, before: &[Value], after: &[Value], ctx: &mut DiffContext<'_>) {
    if before.is_empty() && !after.is_empty() {
        ctx.push(
            ApiChangeSeverity::Breaking,
            loc,
            "enum_constraint_added",
            "restricted open schema to a closed enum set",
        );
        return;
    }

    for val in before {
        if !after.contains(val) {
            ctx.push(
                ApiChangeSeverity::Breaking,
                loc,
                "enum_value_removed",
                format!("removed enum value {val}"),
            );
        }
    }

    for val in after {
        if !before.contains(val) {
            ctx.push(
                ApiChangeSeverity::NonBreaking,
                loc,
                "enum_value_added",
                format!("added enum value {val}"),
            );
        }
    }
}

fn diff_schema_object_properties<'a>(
    loc: &str,
    before: &'a SchemaObject,
    after: &'a SchemaObject,
    schema_ctx: SchemaContext,
    depth: usize,
    active_refs: &mut Vec<(Option<&'a str>, Option<&'a str>)>,
    ctx: &mut DiffContext<'a>,
) {
    let before_req: BTreeSet<&str> = before.required.iter().map(String::as_str).collect();
    let after_req: BTreeSet<&str> = after.required.iter().map(String::as_str).collect();

    for prop in before.properties.keys() {
        if !after.properties.contains_key(prop) {
            ctx.push(
                ApiChangeSeverity::Breaking,
                format!("{loc}.{prop}"),
                "property_removed",
                format!("removed property '{prop}'"),
            );
        }
    }

    for (prop, after_prop) in &after.properties {
        let prop_loc = format!("{loc}.{prop}");
        let is_req_after = after_req.contains(prop.as_str());

        if let Some(before_prop) = before.properties.get(prop) {
            let is_req_before = before_req.contains(prop.as_str());
            if !is_req_before && is_req_after {
                let severity = match schema_ctx {
                    SchemaContext::Request | SchemaContext::Standalone => {
                        ApiChangeSeverity::Breaking
                    }
                    SchemaContext::Response => ApiChangeSeverity::NonBreaking,
                };
                ctx.push(
                    severity,
                    prop_loc.clone(),
                    "property_became_required",
                    format!("property '{prop}' changed from optional to required"),
                );
            } else if is_req_before && !is_req_after {
                let severity = match schema_ctx {
                    SchemaContext::Response => ApiChangeSeverity::Breaking,
                    SchemaContext::Request | SchemaContext::Standalone => {
                        ApiChangeSeverity::NonBreaking
                    }
                };
                ctx.push(
                    severity,
                    prop_loc.clone(),
                    "property_became_optional",
                    format!("property '{prop}' changed from required to optional"),
                );
            }
            diff_schema(
                &prop_loc,
                before_prop,
                after_prop,
                schema_ctx,
                depth + 1,
                active_refs,
                ctx,
            );
        } else if is_req_after {
            let severity = match schema_ctx {
                SchemaContext::Request | SchemaContext::Standalone => ApiChangeSeverity::Breaking,
                SchemaContext::Response => ApiChangeSeverity::NonBreaking,
            };
            ctx.push(
                severity,
                prop_loc,
                "required_property_added",
                format!("added new required property '{prop}'"),
            );
        } else {
            ctx.push(
                ApiChangeSeverity::NonBreaking,
                prop_loc,
                "optional_property_added",
                format!("added new optional property '{prop}'"),
            );
        }
    }

    for req_name in &after_req {
        if !before_req.contains(req_name) && !after.properties.contains_key(*req_name) {
            let severity = match schema_ctx {
                SchemaContext::Request | SchemaContext::Standalone => ApiChangeSeverity::Breaking,
                SchemaContext::Response => ApiChangeSeverity::NonBreaking,
            };
            ctx.push(
                severity,
                format!("{loc}.{req_name}"),
                "required_property_added",
                format!("added new required property '{req_name}'"),
            );
        }
    }
}

fn escape_md_cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\r', '\n'], " ")
}
