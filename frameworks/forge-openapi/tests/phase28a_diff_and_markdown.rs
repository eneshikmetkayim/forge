//! Phase 28A integration tests for `forge-openapi` breaking-change diff detection
//! and deterministic Markdown API reference rendering.

#![forbid(unsafe_code)]

use forge_openapi::{
    ApiChangeSeverity, OpenApiBuilder, OpenApiDocument, OperationObject, ParameterObject,
    SchemaObject, SecurityScheme, diff_documents, render_markdown,
};

fn build_baseline_api() -> OpenApiDocument {
    let create_order_schema = SchemaObject::object()
        .with_description("Order creation payload")
        .with_property(
            "sku",
            SchemaObject::string().with_description("Product SKU"),
            true,
        )
        .with_property(
            "quantity",
            SchemaObject::integer().with_format("int32"),
            true,
        )
        .with_property(
            "status",
            SchemaObject::string().with_enum_strings(["pending", "confirmed", "cancelled"]),
            false,
        )
        .with_property("note", SchemaObject::string(), false);

    let order_response_schema = SchemaObject::object()
        .with_property("id", SchemaObject::string(), true)
        .with_property("sku", SchemaObject::string(), true);

    OpenApiBuilder::new("FORGE Commerce API", "1.0.0")
        .description("Baseline commerce API contract.")
        .server("https://api.forge.local", Some("Production".to_owned()))
        .schema("CreateOrderRequest", create_order_schema)
        .schema("OrderResponse", order_response_schema)
        .add_security_scheme(SecurityScheme::http_bearer("bearerAuth", "JWT"))
        .get(
            "/api/orders/{id}",
            OperationObject::new("Get order")
                .with_description("Retrieves an existing order by ID.")
                .with_operation_id("getOrder")
                .with_tag("orders")
                .require_bearer_auth("bearerAuth")
                .with_parameter(
                    ParameterObject::path("id", SchemaObject::string())
                        .with_description("Order identifier"),
                )
                .with_parameter(
                    ParameterObject::query("expand", false, SchemaObject::boolean())
                        .with_description("Expand line items"),
                )
                .with_json_response(
                    "200",
                    "Order found",
                    SchemaObject::component_ref("OrderResponse"),
                )
                .with_json_response("404", "Not found", SchemaObject::object()),
        )
        .post(
            "/api/orders",
            OperationObject::new("Create order")
                .with_operation_id("createOrder")
                .with_tag("orders")
                .with_json_request_body(
                    "New order details",
                    true,
                    SchemaObject::component_ref("CreateOrderRequest"),
                )
                .with_json_response(
                    "201",
                    "Order created",
                    SchemaObject::component_ref("OrderResponse"),
                ),
        )
        .delete(
            "/api/orders/{id}",
            OperationObject::new("Cancel order")
                .with_operation_id("deleteOrder")
                .with_parameter(ParameterObject::path("id", SchemaObject::string()))
                .with_json_response("204", "Order cancelled", SchemaObject::null()),
        )
        .get(
            "/api/legacy",
            OperationObject::new("Legacy endpoint")
                .with_operation_id("getLegacy")
                .with_json_response("200", "Legacy response", SchemaObject::object()),
        )
        .build()
}

#[test]
fn identical_documents_produce_empty_non_breaking_diff_report() {
    let baseline = build_baseline_api();
    let report = diff_documents(&baseline, &baseline);

    assert!(report.is_empty());
    assert!(!report.has_breaking());
    assert_eq!(report.breaking_count, 0);
    assert_eq!(report.non_breaking_count, 0);
    assert_eq!(report.info_count, 0);

    let md = report.to_markdown();
    assert!(md.contains("No breaking changes detected"));
    assert!(md.contains("No API changes detected."));
}

#[test]
fn detects_all_breaking_contract_changes_deterministically() {
    let before = build_baseline_api();

    // Build an incompatible candidate document exercising every breaking rule:
    // 1. Removed path `/api/legacy`
    // 2. Removed operation `DELETE /api/orders/{id}`
    // 3. Added required query parameter `tenant_id` on `GET /api/orders/{id}`
    // 4. Changed schema primitive type (`quantity`: integer -> string)
    // 5. Removed enum variant `"cancelled"` from `status`
    // 6. Added newly required request-body property `currency` and promoted `note` to required
    // 7. Removed 2xx success response `"201"` from `POST /api/orders`
    let after_create_schema = SchemaObject::object()
        .with_description("Order creation payload")
        .with_property(
            "sku",
            SchemaObject::string().with_description("Product SKU"),
            true,
        )
        .with_property("quantity", SchemaObject::string(), true)
        .with_property(
            "status",
            SchemaObject::string().with_enum_strings(["pending", "confirmed"]),
            false,
        )
        .with_property("note", SchemaObject::string(), true)
        .with_property("currency", SchemaObject::string(), true);

    let after = OpenApiBuilder::new("FORGE Commerce API", "2.0.0")
        .description("Baseline commerce API contract.")
        .server("https://api.forge.local", Some("Production".to_owned()))
        .schema("CreateOrderRequest", after_create_schema)
        .schema(
            "OrderResponse",
            SchemaObject::object()
                .with_property("id", SchemaObject::string(), true)
                .with_property("sku", SchemaObject::string(), true),
        )
        .add_security_scheme(SecurityScheme::http_bearer("bearerAuth", "JWT"))
        .get(
            "/api/orders/{id}",
            OperationObject::new("Get order")
                .with_description("Retrieves an existing order by ID.")
                .with_operation_id("getOrder")
                .with_tag("orders")
                .require_bearer_auth("bearerAuth")
                .with_parameter(
                    ParameterObject::path("id", SchemaObject::string())
                        .with_description("Order identifier"),
                )
                .with_parameter(
                    ParameterObject::query("expand", false, SchemaObject::boolean())
                        .with_description("Expand line items"),
                )
                .with_parameter(ParameterObject::query(
                    "tenant_id",
                    true,
                    SchemaObject::string(),
                ))
                .with_json_response(
                    "200",
                    "Order found",
                    SchemaObject::component_ref("OrderResponse"),
                )
                .with_json_response("404", "Not found", SchemaObject::object()),
        )
        .post(
            "/api/orders",
            OperationObject::new("Create order")
                .with_operation_id("createOrder")
                .with_tag("orders")
                .with_json_request_body(
                    "New order details",
                    true,
                    SchemaObject::component_ref("CreateOrderRequest"),
                )
                .with_json_response("400", "Bad request", SchemaObject::object()),
        )
        .build();

    let report = diff_documents(&before, &after);
    let report_repeat = diff_documents(&before, &after);
    assert_eq!(report, report_repeat);

    assert!(report.has_breaking());
    assert!(report.breaking_count >= 8);

    let breaking_kinds: Vec<&str> = report.breaking_changes().map(|c| c.kind.as_str()).collect();
    for expected_kind in [
        "path_removed",
        "operation_removed",
        "required_parameter_added",
        "schema_type_changed",
        "enum_value_removed",
        "required_property_added",
        "property_became_required",
        "success_response_removed",
    ] {
        assert!(
            breaking_kinds.contains(&expected_kind),
            "expected breaking kind '{expected_kind}' in {breaking_kinds:?}"
        );
    }

    // Breaking changes are sorted before NonBreaking and Info changes.
    let severities: Vec<ApiChangeSeverity> = report.changes.iter().map(|c| c.severity).collect();
    let mut sorted = severities.clone();
    sorted.sort();
    assert_eq!(severities, sorted);

    let md = report.to_markdown();
    assert!(md.contains("Breaking changes detected"));
    assert!(md.contains("path_removed"));
    assert!(md.contains("success_response_removed"));
    assert_eq!(md, report_repeat.to_markdown());
}

#[test]
fn classifies_additive_and_documentation_changes_as_non_breaking_or_info() {
    let before = build_baseline_api();
    let mut after = before.clone();

    // Info updates: title, version, description
    after.info.title = String::from("FORGE Commerce Platform API");
    after.info.version = String::from("1.1.0");
    after.info.description = Some(String::from("Updated documentation description."));

    // Non-breaking additions:
    // - new optional query parameter on GET /api/orders/{id}
    // - new response status code 429 on GET /api/orders/{id}
    // - new optional property & enum value on CreateOrderRequest
    // - new PUT operation on /api/orders/{id}
    // - new path /api/health
    if let Some(orders_item) = after.paths.get_mut("/api/orders/{id}") {
        if let Some(get_op) = orders_item.get.as_mut() {
            get_op.parameters.push(ParameterObject::query(
                "locale",
                false,
                SchemaObject::string(),
            ));
            get_op.responses.insert(
                String::from("429"),
                forge_openapi::ResponseObject::new("Rate limit exceeded"),
            );
        }
        orders_item.put = Some(
            OperationObject::new("Update order")
                .with_operation_id("updateOrder")
                .with_json_response("200", "Updated", SchemaObject::object()),
        );
    }

    after.paths.insert(
        String::from("/api/health"),
        forge_openapi::PathItemObject {
            get: Some(
                OperationObject::new("Health check")
                    .with_operation_id("getHealth")
                    .with_json_response("200", "Healthy", SchemaObject::object()),
            ),
            ..forge_openapi::PathItemObject::default()
        },
    );

    if let Some(components) = after.components.as_mut()
        && let Some(req_schema) = components.schemas.get_mut("CreateOrderRequest")
    {
        req_schema
            .properties
            .insert(String::from("coupon_code"), SchemaObject::string());
        if let Some(status_schema) = req_schema.properties.get_mut("status") {
            status_schema
                .enum_values
                .push(serde_json::Value::String(String::from("shipped")));
        }
    }

    let report = diff_documents(&before, &after);
    assert!(
        !report.has_breaking(),
        "expected zero breaking changes, got: {:?}",
        report.changes
    );
    assert_eq!(report.breaking_count, 0);
    assert!(report.non_breaking_count >= 6);
    assert!(report.info_count >= 3);

    let non_breaking_kinds: Vec<&str> = report
        .non_breaking_changes()
        .map(|c| c.kind.as_str())
        .collect();
    for expected in [
        "path_added",
        "operation_added",
        "optional_parameter_added",
        "optional_property_added",
        "response_added",
        "enum_value_added",
    ] {
        assert!(
            non_breaking_kinds.contains(&expected),
            "expected non-breaking kind '{expected}' in {non_breaking_kinds:?}"
        );
    }

    let info_kinds: Vec<&str> = report.info_changes().map(|c| c.kind.as_str()).collect();
    assert!(info_kinds.contains(&"title_updated"));
    assert!(info_kinds.contains(&"version_updated"));
    assert!(info_kinds.contains(&"description_updated"));

    let md = report.to_markdown();
    assert!(md.contains("No breaking changes detected"));
    assert!(md.contains("NON-BREAKING"));
    assert!(md.contains("INFO"));
}

#[test]
fn renders_deterministic_markdown_api_reference() {
    let doc = build_baseline_api();
    let md_first = render_markdown(&doc);
    let md_second = render_markdown(&doc);
    assert_eq!(md_first, md_second);

    assert!(md_first.contains("# FORGE Commerce API (v1.0.0)"));
    assert!(md_first.contains("_OpenAPI 3.1.0_"));
    assert!(md_first.contains("Baseline commerce API contract."));
    assert!(md_first.contains("https://api.forge.local"));
    assert!(md_first.contains("## Endpoints"));
    assert!(md_first.contains("| `GET` | `/api/orders/{id}` | `getOrder` | Get order |"));
    assert!(md_first.contains("| `POST` | `/api/orders` | `createOrder` | Create order |"));
    assert!(md_first.contains("### `GET /api/orders/{id}`"));
    assert!(md_first.contains("#### Parameters"));
    assert!(md_first.contains("| `id` | `path` | yes | `string` | Order identifier |"));
    assert!(md_first.contains("#### Request Body"));
    assert!(md_first.contains("$ref:CreateOrderRequest"));
    assert!(md_first.contains("#### Responses"));
    assert!(md_first.contains("| `201` | Order created |"));
    assert!(md_first.contains("## Schemas"));
    assert!(md_first.contains("### `CreateOrderRequest`"));
}
