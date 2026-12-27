//! Deterministic Markdown API reference generator for `OpenAPI` 3.1.0 documents.

use core::fmt::Write as _;

use crate::model::{
    OpenApiDocument, OperationObject, ParameterLocation, PathItemObject, SchemaObject,
};

/// Deterministically renders an [`OpenApiDocument`] as a Markdown API reference.
///
/// Emits:
/// - Document title, API version, `OpenAPI` version, and optional summary/description.
/// - Optional server list.
/// - Sorted endpoint index table.
/// - Per-path and per-method sections detailing parameters, request body schemas,
///   and response status codes.
/// - Reusable component schemas (when defined).
pub fn render_markdown(doc: &OpenApiDocument) -> String {
    let mut out = String::new();

    let _ = writeln!(out, "# {} (v{})", doc.info.title, doc.info.version);
    let _ = writeln!(out, "\n_OpenAPI {}_\n", doc.openapi);

    if let Some(description) = &doc.info.description {
        let _ = writeln!(out, "{description}\n");
    }

    if !doc.servers.is_empty() {
        let _ = writeln!(out, "## Servers\n");
        for server in &doc.servers {
            if let Some(desc) = &server.description {
                let _ = writeln!(out, "- `{}` — {desc}", server.url);
            } else {
                let _ = writeln!(out, "- `{}`", server.url);
            }
        }
        out.push('\n');
    }

    render_endpoint_index(doc, &mut out);
    render_endpoint_details(doc, &mut out);
    render_component_schemas(doc, &mut out);

    out
}

fn iter_operations(item: &PathItemObject) -> [(&'static str, Option<&OperationObject>); 5] {
    [
        ("GET", item.get.as_ref()),
        ("POST", item.post.as_ref()),
        ("PUT", item.put.as_ref()),
        ("DELETE", item.delete.as_ref()),
        ("PATCH", item.patch.as_ref()),
    ]
}

fn render_endpoint_index(doc: &OpenApiDocument, out: &mut String) {
    let _ = writeln!(out, "## Endpoints\n");
    if doc.paths.is_empty() {
        let _ = writeln!(out, "_No endpoints defined._\n");
        return;
    }

    let _ = writeln!(out, "| Method | Path | Operation ID | Summary |");
    let _ = writeln!(out, "| --- | --- | --- | --- |");

    for (path, item) in &doc.paths {
        for (method, op_opt) in iter_operations(item) {
            if let Some(op) = op_opt {
                let op_id = op.operation_id.as_deref().unwrap_or("-");
                let summary = op.summary.as_deref().unwrap_or("-");
                let _ = writeln!(
                    out,
                    "| `{method}` | `{}` | `{}` | {} |",
                    escape_cell(path),
                    escape_cell(op_id),
                    escape_cell(summary),
                );
            }
        }
    }
    out.push('\n');
}

fn render_endpoint_details(doc: &OpenApiDocument, out: &mut String) {
    if doc.paths.is_empty() {
        return;
    }

    let _ = writeln!(out, "## Endpoint Details\n");
    for (path, item) in &doc.paths {
        for (method, op_opt) in iter_operations(item) {
            if let Some(op) = op_opt {
                render_operation_section(method, path, op, out);
            }
        }
    }
}

fn render_operation_section(method: &str, path: &str, op: &OperationObject, out: &mut String) {
    let _ = writeln!(out, "### `{method} {path}`\n");
    if let Some(summary) = &op.summary {
        let _ = writeln!(out, "**Summary:** {summary}\n");
    }
    if let Some(description) = &op.description {
        let _ = writeln!(out, "{description}\n");
    }
    if let Some(op_id) = &op.operation_id {
        let _ = writeln!(out, "- **Operation ID:** `{op_id}`");
    }
    if !op.tags.is_empty() {
        let _ = writeln!(out, "- **Tags:** {}", op.tags.join(", "));
    }
    if !op.security.is_empty() {
        let schemes: Vec<String> = op
            .security
            .iter()
            .flat_map(|req| req.keys().cloned())
            .collect();
        let _ = writeln!(out, "- **Security:** {}", schemes.join(", "));
    }
    if op.operation_id.is_some() || !op.tags.is_empty() || !op.security.is_empty() {
        out.push('\n');
    }

    if !op.parameters.is_empty() {
        let _ = writeln!(out, "#### Parameters\n");
        let _ = writeln!(out, "| Name | In | Required | Schema | Description |");
        let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
        for param in &op.parameters {
            let loc = match param.location {
                ParameterLocation::Path => "path",
                ParameterLocation::Query => "query",
                ParameterLocation::Header => "header",
                ParameterLocation::Cookie => "cookie",
            };
            let req = if param.required { "yes" } else { "no" };
            let schema_desc = describe_schema_brief(&param.schema);
            let desc = param.description.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "| `{}` | `{loc}` | {req} | `{}` | {} |",
                escape_cell(&param.name),
                escape_cell(&schema_desc),
                escape_cell(desc),
            );
        }
        out.push('\n');
    }

    if let Some(rb) = &op.request_body {
        let _ = writeln!(out, "#### Request Body\n");
        let req = if rb.required { "required" } else { "optional" };
        if let Some(desc) = &rb.description {
            let _ = writeln!(out, "- **Required:** {req} — {desc}");
        } else {
            let _ = writeln!(out, "- **Required:** {req}");
        }
        for (media_type, media_obj) in &rb.content {
            let _ = writeln!(
                out,
                "- **`{media_type}`:** `{}`",
                describe_schema_brief(&media_obj.schema)
            );
            render_inline_object_properties(&media_obj.schema, out);
        }
        out.push('\n');
    }

    if !op.responses.is_empty() {
        let _ = writeln!(out, "#### Responses\n");
        let _ = writeln!(out, "| Status | Description | Content |");
        let _ = writeln!(out, "| --- | --- | --- |");
        for (status, resp) in &op.responses {
            let content = if resp.content.is_empty() {
                String::from("-")
            } else {
                resp.content
                    .iter()
                    .map(|(mt, obj)| format!("`{mt}` (`{}`)", describe_schema_brief(&obj.schema)))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let _ = writeln!(
                out,
                "| `{}` | {} | {} |",
                escape_cell(status),
                escape_cell(&resp.description),
                escape_cell(&content),
            );
        }
        out.push('\n');
    }
}

fn render_inline_object_properties(schema: &SchemaObject, out: &mut String) {
    if schema.properties.is_empty() {
        return;
    }
    for (prop_name, prop_schema) in &schema.properties {
        let req_tag = if schema.required.contains(prop_name) {
            "required"
        } else {
            "optional"
        };
        let _ = writeln!(
            out,
            "  - `{prop_name}` (`{}`, {req_tag})",
            describe_schema_brief(prop_schema)
        );
    }
}

fn render_component_schemas(doc: &OpenApiDocument, out: &mut String) {
    let Some(components) = &doc.components else {
        return;
    };
    if components.schemas.is_empty() {
        return;
    }

    let _ = writeln!(out, "## Schemas\n");
    for (name, schema) in &components.schemas {
        let _ = writeln!(out, "### `{name}`\n");
        if let Some(desc) = &schema.description {
            let _ = writeln!(out, "{desc}\n");
        }
        let _ = writeln!(out, "- **Type:** `{}`", describe_schema_brief(schema));
        if !schema.enum_values.is_empty() {
            let vals: Vec<String> = schema.enum_values.iter().map(ToString::to_string).collect();
            let _ = writeln!(out, "- **Enum:** {}", vals.join(", "));
        }
        out.push('\n');

        if !schema.properties.is_empty() {
            let _ = writeln!(out, "| Property | Type | Required | Description |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for (prop_name, prop_schema) in &schema.properties {
                let req = if schema.required.contains(prop_name) {
                    "yes"
                } else {
                    "no"
                };
                let desc = prop_schema.description.as_deref().unwrap_or("-");
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | {req} | {} |",
                    escape_cell(prop_name),
                    escape_cell(&describe_schema_brief(prop_schema)),
                    escape_cell(desc),
                );
            }
            out.push('\n');
        }
    }
}

fn describe_schema_brief(schema: &SchemaObject) -> String {
    if let Some(ref_ptr) = &schema.reference {
        return ref_ptr
            .strip_prefix("#/components/schemas/")
            .map_or_else(|| ref_ptr.clone(), |name| format!("$ref:{name}"));
    }
    let base = schema.schema_type.as_deref().unwrap_or("any");
    if base == "array"
        && let Some(items) = schema.items.as_deref()
    {
        return format!("array<{}>", describe_schema_brief(items));
    }
    if let Some(fmt) = &schema.format {
        return format!("{base}({fmt})");
    }
    if !schema.enum_values.is_empty() {
        let vals: Vec<String> = schema.enum_values.iter().map(ToString::to_string).collect();
        return format!("{base} enum[{}]", vals.join(", "));
    }
    base.to_owned()
}

fn escape_cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\r', '\n'], " ")
}
