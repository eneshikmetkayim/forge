//! Phase 32C integration tests for `forge-openapi`:
//! - Deterministic Rust & C# 13 / `.NET 10` typed client code generation.
//! - Contract-driven `OpenApiMockResponder` route matching, validation (`404`,
//!   `405`, `422` RFC 9457 problem payloads), and schema-valid JSON synthesis.

#![forbid(unsafe_code)]

use forge_foundation::Result;
use forge_http::{HttpRequest, StatusCode};
use forge_openapi::{
    OpenApiBuilder, OpenApiDocument, OpenApiMockResponder, OperationObject, ParameterObject,
    SchemaObject, SchemaValidator, generate_csharp_client, generate_rust_client,
};
use serde_json::{Value, json};

fn build_orders_api() -> OpenApiDocument {
    let status_enum = SchemaObject::string()
        .with_description("Order lifecycle status")
        .with_enum_strings(["pending", "confirmed", "shipped"]);

    let create_order_req = SchemaObject::object()
        .with_description("Payload to create a new order")
        .with_property(
            "customerId",
            SchemaObject::string()
                .with_min_length(3)
                .with_description("Customer identifier"),
            true,
        )
        .with_property(
            "quantity",
            SchemaObject::integer()
                .with_format("uint32")
                .with_minimum_int(1)
                .with_maximum_int(100)
                .with_description("Ordered unit count"),
            true,
        )
        .with_property(
            "notes",
            SchemaObject::string().with_description("Optional delivery notes"),
            false,
        )
        .with_additional_properties(false);

    let order_dto = SchemaObject::object()
        .with_description("Persisted order record")
        .with_property(
            "orderId",
            SchemaObject::string()
                .with_format("uuid")
                .with_example(json!("11111111-2222-4333-8444-555555555555")),
            true,
        )
        .with_property("status", SchemaObject::component_ref("OrderStatus"), true)
        .with_property(
            "quantity",
            SchemaObject::integer()
                .with_format("uint32")
                .with_minimum_int(1)
                .with_default(json!(5)),
            true,
        )
        .with_property(
            "tags",
            SchemaObject::array(SchemaObject::string().with_min_length(2)).with_min_items(1),
            true,
        );

    OpenApiBuilder::new("Forge Orders", "1.2.0")
        .description("Orders contract used for codegen and mock verification")
        .schema("OrderStatus", status_enum)
        .schema("CreateOrderRequest", create_order_req)
        .schema("OrderDto", order_dto)
        .get(
            "/api/orders/{orderId}",
            OperationObject::new("Fetch an order by ID")
                .with_operation_id("getOrderById")
                .with_parameter(ParameterObject::path(
                    "orderId",
                    SchemaObject::string().with_min_length(3),
                ))
                .with_parameter(ParameterObject::query(
                    "includeAudit",
                    false,
                    SchemaObject::boolean(),
                ))
                .with_parameter(ParameterObject::query(
                    "region",
                    true,
                    SchemaObject::string().with_enum_strings(["us", "eu"]),
                ))
                .with_json_response(
                    "200",
                    "Resolved order",
                    SchemaObject::component_ref("OrderDto"),
                ),
        )
        .post(
            "/api/orders",
            OperationObject::new("Create an order")
                .with_operation_id("createOrder")
                .with_json_request_body(
                    "New order payload",
                    true,
                    SchemaObject::component_ref("CreateOrderRequest"),
                )
                .with_json_response(
                    "201",
                    "Created order",
                    SchemaObject::component_ref("OrderDto"),
                ),
        )
        .build()
}

#[test]
fn rust_and_csharp_codegen_are_deterministic_and_emit_typed_dtos_and_methods() {
    let doc = build_orders_api();

    let rust_a = generate_rust_client(&doc, "orders_client");
    let rust_b = generate_rust_client(&doc, "orders_client");
    assert_eq!(
        rust_a, rust_b,
        "Rust codegen must be byte-for-byte deterministic"
    );

    assert!(rust_a.contains("pub mod orders_client {"));
    assert!(rust_a.contains("pub struct CreateOrderRequest {"));
    assert!(rust_a.contains("pub struct OrderDto {"));
    assert!(rust_a.contains("pub enum OrderStatus {"));
    assert!(rust_a.contains("#[serde(rename = \"customerId\")]"));
    assert!(rust_a.contains("pub customer_id: String,"));
    assert!(rust_a.contains("pub quantity: u32,"));
    assert!(rust_a.contains("pub notes: Option<String>,"));
    assert!(rust_a.contains("pub struct ForgeOrdersClient {"));
    assert!(rust_a.contains(
        "pub fn get_order_by_id(&self, order_id: &str, include_audit: Option<bool>, region: &str) -> EndpointRequest<OrderDto>"
    ));
    assert!(rust_a.contains(
        "pub fn create_order(&self, body: &CreateOrderRequest) -> EndpointRequest<OrderDto>"
    ));
    assert!(rust_a.contains("expected_status: 201"));

    // Verify deterministic BTreeMap schema ordering: CreateOrderRequest < OrderDto < OrderStatus.
    let idx_req = rust_a.find("pub struct CreateOrderRequest");
    let idx_dto = rust_a.find("pub struct OrderDto");
    let idx_status = rust_a.find("pub enum OrderStatus");
    assert!(idx_req < idx_dto && idx_dto < idx_status);

    let cs_a = generate_csharp_client(&doc, "Forge.Orders.Client");
    let cs_b = generate_csharp_client(&doc, "Forge.Orders.Client");
    assert_eq!(cs_a, cs_b, "C# codegen must be byte-for-byte deterministic");

    assert!(cs_a.contains("namespace Forge.Orders.Client;"));
    assert!(cs_a.contains("using System.Net.Http.Json;"));
    assert!(cs_a.contains("public enum OrderStatus"));
    assert!(cs_a.contains("public sealed record CreateOrderRequest("));
    assert!(cs_a.contains("[property: JsonPropertyName(\"customerId\")] string CustomerId,"));
    assert!(cs_a.contains("[property: JsonPropertyName(\"notes\")] string? Notes = default"));
    assert!(cs_a.contains("public sealed record OrderDto("));
    assert!(cs_a.contains("public sealed class ForgeOrdersClient"));
    assert!(cs_a.contains("GetFromJsonAsync<OrderDto>"));
    assert!(cs_a.contains("PostAsJsonAsync"));
    assert!(cs_a.contains("GetOrderByIdAsync("));
    assert!(cs_a.contains("CreateOrderAsync("));
}

#[test]
fn mock_responder_validates_routes_methods_params_and_bodies_and_synthesizes_valid_json()
-> Result<()> {
    let doc = build_orders_api();
    let responder = OpenApiMockResponder::new(doc.clone());
    let validator = SchemaValidator::from_document(&doc);

    // 1. 404 on unknown route (RFC 9457 problem+json)
    let not_found = responder.handle("GET", "/api/unknown", None);
    assert_eq!(not_found.status, 404);
    assert_eq!(not_found.content_type, "application/problem+json");
    assert_eq!(not_found.body["status"], 404);
    assert_eq!(not_found.body["title"], "Not Found");

    // 2. 405 on method mismatch with Allow header
    let wrong_method = responder.handle("DELETE", "/api/orders/ord-123", None);
    assert_eq!(wrong_method.status, 405);
    assert_eq!(wrong_method.content_type, "application/problem+json");
    assert_eq!(
        wrong_method.headers.get("allow").map(String::as_str),
        Some("GET")
    );

    // 3. 422 on missing required query param + invalid path param length
    let bad_params = responder.handle("GET", "/api/orders/ab", None);
    assert_eq!(bad_params.status, 422);
    assert_eq!(bad_params.content_type, "application/problem+json");
    assert_eq!(bad_params.body["status"], 422);
    let param_errors = bad_params.body["errors"].as_array().map_or(0, Vec::len);
    assert_eq!(param_errors, 2);

    // 4. 422 on invalid boolean query param
    let bad_bool = responder.handle(
        "GET",
        "/api/orders/ord-100?region=us&includeAudit=notabool",
        None,
    );
    assert_eq!(bad_bool.status, 422);

    // 5. 200 valid GET with deterministic synthesis using example/default/enum
    let ok_get_a = responder.handle(
        "GET",
        "/api/orders/ord-100?region=eu&includeAudit=true",
        None,
    );
    let ok_get_b = responder.handle(
        "GET",
        "/api/orders/ord-100?region=eu&includeAudit=true",
        None,
    );
    assert_eq!(ok_get_a, ok_get_b);
    assert_eq!(ok_get_a.status, 200);
    assert_eq!(ok_get_a.content_type, "application/json");
    assert_eq!(
        ok_get_a.body["orderId"],
        "11111111-2222-4333-8444-555555555555"
    );
    assert_eq!(ok_get_a.body["quantity"], 5);
    assert_eq!(ok_get_a.body["status"], "pending");
    assert!(validator.validate_named("OrderDto", &ok_get_a.body).is_ok());

    // 6. 422 on POST with missing body or schema-violating body
    let missing_body = responder.handle("POST", "/api/orders", None);
    assert_eq!(missing_body.status, 422);

    let invalid_body = json!({
        "customerId": "x",
        "quantity": 0,
        "unexpectedField": true
    });
    let rejected_body = responder.handle("POST", "/api/orders", Some(&invalid_body));
    assert_eq!(rejected_body.status, 422);
    assert!(
        rejected_body.body["errors"]
            .as_array()
            .is_some_and(|errs| errs.len() >= 3)
    );

    // 7. 201 valid POST through forge-http HttpRequest / HttpResponse bridge
    let valid_payload = json!({
        "customerId": "cust-001",
        "quantity": 3
    });
    let http_req = HttpRequest::post_json("/api/orders", &valid_payload)?;
    let http_resp = responder.handle_http(&http_req)?;
    assert_eq!(http_resp.status(), StatusCode::CREATED);
    let parsed: Value = http_resp.json_body()?;
    assert!(validator.validate_named("OrderDto", &parsed).is_ok());
    Ok(())
}
