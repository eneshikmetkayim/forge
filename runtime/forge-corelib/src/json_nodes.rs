//! Mutable `System.Text.Json.Nodes` DOM (`JsonNode`, `JsonObject`, `JsonArray`,
//! `JsonValue`, `JsonNodeOptions`) backed by GC-traced [`forge_gc::HeapObject`] nodes
//! (`#![forbid(unsafe_code)]`).
//!
//! Preserves `.NET 10` semantics including strict RFC 8259 parsing (respecting
//! `RuntimeResourcePolicy` size and nesting depth limits), single-parent ownership
//! enforcement, `JSONPath` `GetPath()`, structural `DeepClone()` / `DeepEquals()`,
//! compact & indented `ToJsonString(JsonSerializerOptions?)`, and `foreach` enumeration.

use forge_cts::default_value_for_element_type;
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcHeap, GcRef, HeapObject, JsonDomNode, JsonNodeScalar, ManagedValue, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::float::{format_f32_invariant, format_f64_invariant};
use crate::json::{parse_json_dom, push_escaped_json_string};
use crate::{
    CoreLibContext, CoreLibOutcome, CoreValue, PLATFORM_NEWLINE, collect_roots, require_arg,
};

/// Maximum recursive traversal depth for `JsonNode` cloning, equality, and serialization.
const MAX_NODE_TRAVERSAL_DEPTH: usize = 256;

/// Returns `true` if `r` refers to any mutable `JsonNode` subclass (`JsonObject`,
/// `JsonArray`, or `JsonValue`).
pub(crate) fn is_json_node(heap: &GcHeap, r: GcRef) -> bool {
    matches!(
        heap.get(r),
        Ok(HeapObject::JsonObject { .. }
            | HeapObject::JsonArray { .. }
            | HeapObject::JsonValue { .. })
    )
}

fn node_parent(heap: &GcHeap, r: GcRef) -> Result<Option<GcRef>> {
    match heap.get(r)? {
        HeapObject::JsonObject { parent, .. }
        | HeapObject::JsonArray { parent, .. }
        | HeapObject::JsonValue { parent, .. } => Ok(*parent),
        other => Err(ForgeError::runtime(
            506,
            format!("expected JsonNode, found {}", other.runtime_type_id()),
        )),
    }
}

fn set_node_parent(heap: &mut GcHeap, r: GcRef, new_parent: Option<GcRef>) -> Result<()> {
    match heap.get_mut(r)? {
        HeapObject::JsonObject { parent, .. }
        | HeapObject::JsonArray { parent, .. }
        | HeapObject::JsonValue { parent, .. } => {
            *parent = new_parent;
            Ok(())
        }
        other => Err(ForgeError::runtime(
            506,
            format!("expected JsonNode, found {}", other.runtime_type_id()),
        )),
    }
}

/// Validates single-parent ownership before attaching `child_opt` to `parent_ref`.
fn check_can_attach_child(
    heap: &GcHeap,
    child_opt: Option<GcRef>,
) -> Result<core::result::Result<(), CoreLibOutcome>> {
    let Some(child_ref) = child_opt else {
        return Ok(Ok(()));
    };
    if node_parent(heap, child_ref)?.is_some() {
        return Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::InvalidOperationException,
            "The node already has a parent.",
        )));
    }
    Ok(Ok(()))
}

fn keys_equal(a: &str, b: &str, case_insensitive: bool) -> bool {
    if case_insensitive {
        a.eq_ignore_ascii_case(b) || a.to_lowercase() == b.to_lowercase()
    } else {
        a == b
    }
}

fn find_object_property_index(
    properties: &[(String, Option<GcRef>)],
    key: &str,
    case_insensitive: bool,
) -> Option<usize> {
    properties
        .iter()
        .position(|(k, _)| keys_equal(k, key, case_insensitive))
}

fn extract_node_ref_arg(val: CoreValue, context: &str) -> Result<Option<GcRef>> {
    match val {
        CoreValue::Null => Ok(None),
        CoreValue::ObjectRef(r) => Ok(Some(r)),
        other => Err(ForgeError::runtime(
            509,
            format!("{context} expected JsonNode or null, found {other}"),
        )),
    }
}

fn extract_case_insensitive_option(heap: &GcHeap, opt_arg: Option<CoreValue>) -> bool {
    let Some(arg) = opt_arg else {
        return false;
    };
    match arg {
        CoreValue::ObjectRef(r) => match heap.get(r) {
            Ok(HeapObject::JsonNodeOptions {
                property_name_case_insensitive,
            }) => *property_name_case_insensitive,
            Ok(HeapObject::Nullable {
                has_value: true,
                value: ManagedValue::Object(inner),
                ..
            }) => matches!(
                heap.get(*inner),
                Ok(HeapObject::JsonNodeOptions {
                    property_name_case_insensitive: true
                })
            ),
            _ => false,
        },
        _ => false,
    }
}

fn extract_write_indented_option(heap: &GcHeap, opt_arg: Option<CoreValue>) -> bool {
    let Some(CoreValue::ObjectRef(r)) = opt_arg else {
        return false;
    };
    matches!(
        heap.get(r),
        Ok(HeapObject::JsonSerializerOptions {
            write_indented: true,
            ..
        })
    )
}

fn build_node_from_dom(
    heap: &mut GcHeap,
    nodes: &[JsonDomNode],
    idx: usize,
    case_insensitive: bool,
) -> Result<Option<GcRef>> {
    match nodes.get(idx) {
        None | Some(JsonDomNode::Undefined | JsonDomNode::Null) => Ok(None),
        Some(JsonDomNode::True) => Ok(Some(heap.alloc_json_value(JsonNodeScalar::Bool(true))?)),
        Some(JsonDomNode::False) => Ok(Some(heap.alloc_json_value(JsonNodeScalar::Bool(false))?)),
        Some(JsonDomNode::String { value, .. }) => Ok(Some(
            heap.alloc_json_value(JsonNodeScalar::String(value.clone()))?,
        )),
        Some(JsonDomNode::Number { raw }) => Ok(Some(
            heap.alloc_json_value(JsonNodeScalar::ParsedNumber(raw.clone()))?,
        )),
        Some(JsonDomNode::Array { elements, .. }) => {
            let arr_ref = heap.alloc_json_array()?;
            let mut built = Vec::with_capacity(elements.len());
            for &child_idx in elements {
                let child = build_node_from_dom(heap, nodes, child_idx, case_insensitive)?;
                if let Some(c) = child {
                    set_node_parent(heap, c, Some(arr_ref))?;
                }
                built.push(child);
            }
            if let HeapObject::JsonArray { items, .. } = heap.get_mut(arr_ref)? {
                *items = built;
            }
            Ok(Some(arr_ref))
        }
        Some(JsonDomNode::Object { properties, .. }) => {
            let obj_ref = heap.alloc_json_object(case_insensitive)?;
            let mut built: Vec<(String, Option<GcRef>)> = Vec::with_capacity(properties.len());
            for (name, child_idx) in properties {
                let child = build_node_from_dom(heap, nodes, *child_idx, case_insensitive)?;
                if let Some(c) = child {
                    set_node_parent(heap, c, Some(obj_ref))?;
                }
                if let Some(existing_pos) =
                    find_object_property_index(&built, name, case_insensitive)
                {
                    if let Some(old_ref) = built[existing_pos].1 {
                        set_node_parent(heap, old_ref, None)?;
                    }
                    built[existing_pos].1 = child;
                } else {
                    built.push((name.clone(), child));
                }
            }
            if let HeapObject::JsonObject {
                properties: dst_props,
                ..
            } = heap.get_mut(obj_ref)?
            {
                *dst_props = built;
            }
            Ok(Some(obj_ref))
        }
    }
}

fn push_indent(out: &mut String, level: usize) {
    out.push_str(PLATFORM_NEWLINE);
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn write_scalar_json(scalar: &JsonNodeScalar, out: &mut String) -> Result<()> {
    match scalar {
        JsonNodeScalar::String(s) => push_escaped_json_string(s, out)?,
        JsonNodeScalar::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonNodeScalar::I32(v) => out.push_str(&v.to_string()),
        JsonNodeScalar::I64(v) => out.push_str(&v.to_string()),
        JsonNodeScalar::U32(v) => out.push_str(&v.to_string()),
        JsonNodeScalar::U64(v) => out.push_str(&v.to_string()),
        JsonNodeScalar::F32(bits) => {
            let v = f32::from_bits(*bits);
            if !v.is_finite() {
                return Err(ForgeError::runtime(
                    571,
                    "System.ArgumentException: .NET number types such as Float and Double cannot contain NaN or Infinity in JSON",
                ));
            }
            out.push_str(&format_f32_invariant(v));
        }
        JsonNodeScalar::F64(bits) => {
            let v = f64::from_bits(*bits);
            if !v.is_finite() {
                return Err(ForgeError::runtime(
                    571,
                    "System.ArgumentException: .NET number types such as Float and Double cannot contain NaN or Infinity in JSON",
                ));
            }
            out.push_str(&format_f64_invariant(v));
        }
        JsonNodeScalar::ParsedNumber(raw) => out.push_str(raw),
    }
    Ok(())
}

/// Serializes a managed `JsonNode` (`JsonObject`, `JsonArray`, or `JsonValue`) to JSON text.
pub(crate) fn serialize_json_node_to_string(
    heap: &GcHeap,
    node_ref: GcRef,
    indented: bool,
    depth: usize,
    out: &mut String,
) -> Result<()> {
    if depth > MAX_NODE_TRAVERSAL_DEPTH {
        return Err(ForgeError::runtime(
            571,
            "JsonNode serialization exceeded maximum nesting depth",
        ));
    }
    match heap.get(node_ref)? {
        HeapObject::JsonValue { scalar, .. } => write_scalar_json(scalar, out),
        HeapObject::JsonArray { items, .. } => {
            if items.is_empty() {
                out.push_str("[]");
                return Ok(());
            }
            out.push('[');
            for (idx, item_opt) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if indented {
                    push_indent(out, depth + 1);
                }
                match item_opt {
                    None => out.push_str("null"),
                    Some(child) => {
                        serialize_json_node_to_string(heap, *child, indented, depth + 1, out)?;
                    }
                }
            }
            if indented {
                push_indent(out, depth);
            }
            out.push(']');
            Ok(())
        }
        HeapObject::JsonObject { properties, .. } => {
            if properties.is_empty() {
                out.push_str("{}");
                return Ok(());
            }
            out.push('{');
            for (idx, (key, val_opt)) in properties.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if indented {
                    push_indent(out, depth + 1);
                }
                push_escaped_json_string(key, out)?;
                out.push(':');
                if indented {
                    out.push(' ');
                }
                match val_opt {
                    None => out.push_str("null"),
                    Some(child) => {
                        serialize_json_node_to_string(heap, *child, indented, depth + 1, out)?;
                    }
                }
            }
            if indented {
                push_indent(out, depth);
            }
            out.push('}');
            Ok(())
        }
        other => Err(ForgeError::runtime(
            506,
            format!("expected JsonNode, found {}", other.runtime_type_id()),
        )),
    }
}

/// Formats a `JsonNode` according to `.NET 10`'s `JsonNode.ToString()` rules:
/// - `JsonValue` string -> raw unescaped string; bool -> `"true"`/`"false"`; number -> text.
/// - `JsonObject` / `JsonArray` -> indented JSON (`WriteIndented = true`).
pub fn format_json_node_to_string(heap: &GcHeap, node_ref: GcRef) -> String {
    match heap.get(node_ref) {
        Ok(HeapObject::JsonValue { scalar, .. }) => match scalar {
            JsonNodeScalar::String(s) => s.clone(),
            JsonNodeScalar::Bool(b) => String::from(if *b { "true" } else { "false" }),
            JsonNodeScalar::I32(v) => v.to_string(),
            JsonNodeScalar::I64(v) => v.to_string(),
            JsonNodeScalar::U32(v) => v.to_string(),
            JsonNodeScalar::U64(v) => v.to_string(),
            JsonNodeScalar::F32(bits) => format_f32_invariant(f32::from_bits(*bits)),
            JsonNodeScalar::F64(bits) => format_f64_invariant(f64::from_bits(*bits)),
            JsonNodeScalar::ParsedNumber(raw) => raw.clone(),
        },
        Ok(HeapObject::JsonObject { .. } | HeapObject::JsonArray { .. }) => {
            let mut out = String::new();
            if serialize_json_node_to_string(heap, node_ref, true, 0, &mut out).is_ok() {
                out
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

fn scalar_as_f64(scalar: &JsonNodeScalar) -> Option<f64> {
    match scalar {
        JsonNodeScalar::I32(v) => Some(f64::from(*v)),
        #[allow(clippy::cast_precision_loss)]
        JsonNodeScalar::I64(v) => Some(*v as f64),
        JsonNodeScalar::U32(v) => Some(f64::from(*v)),
        #[allow(clippy::cast_precision_loss)]
        JsonNodeScalar::U64(v) => Some(*v as f64),
        JsonNodeScalar::F32(bits) => Some(f64::from(f32::from_bits(*bits))),
        JsonNodeScalar::F64(bits) => Some(f64::from_bits(*bits)),
        JsonNodeScalar::ParsedNumber(raw) => raw.parse::<f64>().ok(),
        JsonNodeScalar::String(_) | JsonNodeScalar::Bool(_) => None,
    }
}

fn scalar_as_exact_i128(scalar: &JsonNodeScalar) -> Option<i128> {
    match scalar {
        JsonNodeScalar::I32(v) => Some(i128::from(*v)),
        JsonNodeScalar::I64(v) => Some(i128::from(*v)),
        JsonNodeScalar::U32(v) => Some(i128::from(*v)),
        JsonNodeScalar::U64(v) => Some(i128::from(*v)),
        JsonNodeScalar::ParsedNumber(raw) => raw.parse::<i128>().ok(),
        _ => None,
    }
}

#[allow(clippy::float_cmp)]
fn scalars_deep_equal(a: &JsonNodeScalar, b: &JsonNodeScalar) -> bool {
    match (a, b) {
        (JsonNodeScalar::String(sa), JsonNodeScalar::String(sb)) => sa == sb,
        (JsonNodeScalar::Bool(ba), JsonNodeScalar::Bool(bb)) => ba == bb,
        (JsonNodeScalar::String(_) | JsonNodeScalar::Bool(_), _)
        | (_, JsonNodeScalar::String(_) | JsonNodeScalar::Bool(_)) => false,
        _ => {
            if let (Some(ia), Some(ib)) = (scalar_as_exact_i128(a), scalar_as_exact_i128(b)) {
                return ia == ib;
            }
            if let (Some(fa), Some(fb)) = (scalar_as_f64(a), scalar_as_f64(b)) {
                return fa == fb;
            }
            false
        }
    }
}

fn json_nodes_deep_equal(
    heap: &GcHeap,
    a: Option<GcRef>,
    b: Option<GcRef>,
    depth: usize,
) -> Result<bool> {
    if depth > MAX_NODE_TRAVERSAL_DEPTH {
        return Ok(false);
    }
    match (a, b) {
        (None, None) => Ok(true),
        (None, Some(_)) | (Some(_), None) => Ok(false),
        (Some(ra), Some(rb)) => {
            if ra == rb {
                return Ok(true);
            }
            match (heap.get(ra)?, heap.get(rb)?) {
                (
                    HeapObject::JsonValue { scalar: sa, .. },
                    HeapObject::JsonValue { scalar: sb, .. },
                ) => Ok(scalars_deep_equal(sa, sb)),
                (
                    HeapObject::JsonArray { items: ia, .. },
                    HeapObject::JsonArray { items: ib, .. },
                ) => {
                    if ia.len() != ib.len() {
                        return Ok(false);
                    }
                    for (&ea, &eb) in ia.iter().zip(ib.iter()) {
                        if !json_nodes_deep_equal(heap, ea, eb, depth + 1)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                (
                    HeapObject::JsonObject {
                        properties: pa,
                        case_insensitive: cia,
                        ..
                    },
                    HeapObject::JsonObject {
                        properties: pb,
                        case_insensitive: cib,
                        ..
                    },
                ) => {
                    if pa.len() != pb.len() {
                        return Ok(false);
                    }
                    let ci = *cia || *cib;
                    for (k, va) in pa {
                        let Some(pos) = find_object_property_index(pb, k, ci) else {
                            return Ok(false);
                        };
                        if !json_nodes_deep_equal(heap, *va, pb[pos].1, depth + 1)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                _ => Ok(false),
            }
        }
    }
}

fn deep_clone_node(heap: &mut GcHeap, node_ref: GcRef, depth: usize) -> Result<GcRef> {
    if depth > MAX_NODE_TRAVERSAL_DEPTH {
        return Err(ForgeError::runtime(
            571,
            "JsonNode.DeepClone exceeded maximum nesting depth",
        ));
    }
    let snapshot = heap.get(node_ref)?.clone();
    match snapshot {
        HeapObject::JsonValue { scalar, .. } => heap.alloc_json_value(scalar),
        HeapObject::JsonArray { items, .. } => {
            let new_arr = heap.alloc_json_array()?;
            let mut cloned = Vec::with_capacity(items.len());
            for item_opt in items {
                let c = match item_opt {
                    None => None,
                    Some(child_ref) => {
                        let c_ref = deep_clone_node(heap, child_ref, depth + 1)?;
                        set_node_parent(heap, c_ref, Some(new_arr))?;
                        Some(c_ref)
                    }
                };
                cloned.push(c);
            }
            if let HeapObject::JsonArray {
                items: dst_items, ..
            } = heap.get_mut(new_arr)?
            {
                *dst_items = cloned;
            }
            Ok(new_arr)
        }
        HeapObject::JsonObject {
            case_insensitive,
            properties,
            ..
        } => {
            let new_obj = heap.alloc_json_object(case_insensitive)?;
            let mut cloned = Vec::with_capacity(properties.len());
            for (k, val_opt) in properties {
                let c = match val_opt {
                    None => None,
                    Some(child_ref) => {
                        let c_ref = deep_clone_node(heap, child_ref, depth + 1)?;
                        set_node_parent(heap, c_ref, Some(new_obj))?;
                        Some(c_ref)
                    }
                };
                cloned.push((k, c));
            }
            if let HeapObject::JsonObject {
                properties: dst_props,
                ..
            } = heap.get_mut(new_obj)?
            {
                *dst_props = cloned;
            }
            Ok(new_obj)
        }
        other => Err(ForgeError::runtime(
            506,
            format!(
                "expected JsonNode in DeepClone, found {}",
                other.runtime_type_id()
            ),
        )),
    }
}

/// Formats a property segment for `.NET 10` `JsonNode.GetPath()`.
fn append_json_path_property(out: &mut String, prop_name: &str) {
    let needs_brackets = prop_name.is_empty()
        || prop_name.chars().any(|c| {
            matches!(
                c,
                '\'' | '.' | '[' | ']' | '$' | '*' | ' ' | '\t' | '\r' | '\n'
            ) || c.is_control()
        });
    if needs_brackets {
        out.push_str("['");
        for ch in prop_name.chars() {
            if ch == '\'' {
                out.push_str("\\'");
            } else {
                out.push(ch);
            }
        }
        out.push_str("']");
    } else {
        out.push('.');
        out.push_str(prop_name);
    }
}

fn compute_json_node_path(heap: &GcHeap, node_ref: GcRef) -> Result<String> {
    enum Step {
        Prop(String),
        Index(usize),
    }

    let mut steps = Vec::new();
    let mut cur = node_ref;
    for _ in 0..=MAX_NODE_TRAVERSAL_DEPTH {
        let Some(p) = node_parent(heap, cur)? else {
            break;
        };
        match heap.get(p)? {
            HeapObject::JsonObject { properties, .. } => {
                if let Some((key, _)) = properties.iter().find(|(_, v)| *v == Some(cur)) {
                    steps.push(Step::Prop(key.clone()));
                }
            }
            HeapObject::JsonArray { items, .. } => {
                if let Some(idx) = items.iter().position(|&v| v == Some(cur)) {
                    steps.push(Step::Index(idx));
                }
            }
            _ => break,
        }
        cur = p;
    }

    let mut path = String::from("$");
    for step in steps.into_iter().rev() {
        match step {
            Step::Prop(k) => append_json_path_property(&mut path, &k),
            Step::Index(i) => {
                path.push('[');
                path.push_str(&i.to_string());
                path.push(']');
            }
        }
    }
    Ok(path)
}

fn compute_json_node_root(heap: &GcHeap, node_ref: GcRef) -> Result<GcRef> {
    let mut cur = node_ref;
    for _ in 0..=MAX_NODE_TRAVERSAL_DEPTH {
        match node_parent(heap, cur)? {
            Some(p) => cur = p,
            None => return Ok(cur),
        }
    }
    Ok(cur)
}

fn extract_scalar_as_element_type(
    ctx: &mut CoreLibContext<'_>,
    scalar: &JsonNodeScalar,
    target_ty: &ElementType,
    roots: &[GcRef],
) -> Result<Option<CoreValue>> {
    match target_ty {
        ElementType::String => match scalar {
            JsonNodeScalar::String(s) => {
                let text = s.clone();
                ctx.maybe_gc(roots)?;
                let sr = ctx.heap.alloc_string(text)?;
                Ok(Some(CoreValue::ObjectRef(sr)))
            }
            _ => Ok(None),
        },
        ElementType::Boolean => match scalar {
            JsonNodeScalar::Bool(b) => Ok(Some(CoreValue::I32(i32::from(*b)))),
            _ => Ok(None),
        },
        ElementType::I4 => match scalar {
            JsonNodeScalar::I32(v) => Ok(Some(CoreValue::I32(*v))),
            JsonNodeScalar::ParsedNumber(raw) => Ok(raw.parse::<i32>().ok().map(CoreValue::I32)),
            _ => Ok(None),
        },
        ElementType::U4 => match scalar {
            JsonNodeScalar::U32(v) => Ok(Some(CoreValue::I32(v.cast_signed()))),
            JsonNodeScalar::ParsedNumber(raw) => Ok(raw
                .parse::<u32>()
                .ok()
                .map(|v| CoreValue::I32(v.cast_signed()))),
            _ => Ok(None),
        },
        ElementType::I8 => match scalar {
            JsonNodeScalar::I64(v) => Ok(Some(CoreValue::I64(*v))),
            JsonNodeScalar::ParsedNumber(raw) => Ok(raw.parse::<i64>().ok().map(CoreValue::I64)),
            _ => Ok(None),
        },
        ElementType::U8 => match scalar {
            JsonNodeScalar::U64(v) => Ok(Some(CoreValue::I64(v.cast_signed()))),
            JsonNodeScalar::ParsedNumber(raw) => Ok(raw
                .parse::<u64>()
                .ok()
                .map(|v| CoreValue::I64(v.cast_signed()))),
            _ => Ok(None),
        },
        ElementType::I2 => match scalar {
            JsonNodeScalar::I32(v) => {
                Ok(i16::try_from(*v).ok().map(|x| CoreValue::I32(i32::from(x))))
            }
            JsonNodeScalar::ParsedNumber(raw) => Ok(raw
                .parse::<i16>()
                .ok()
                .map(|x| CoreValue::I32(i32::from(x)))),
            _ => Ok(None),
        },
        ElementType::U1 => match scalar {
            JsonNodeScalar::I32(v) => {
                Ok(u8::try_from(*v).ok().map(|x| CoreValue::I32(i32::from(x))))
            }
            JsonNodeScalar::ParsedNumber(raw) => {
                Ok(raw.parse::<u8>().ok().map(|x| CoreValue::I32(i32::from(x))))
            }
            _ => Ok(None),
        },
        ElementType::R4 => match scalar {
            JsonNodeScalar::F32(bits) => Ok(Some(CoreValue::F32(*bits))),
            JsonNodeScalar::ParsedNumber(raw) => {
                Ok(raw.parse::<f32>().ok().map(CoreValue::from_f32))
            }
            _ => Ok(None),
        },
        ElementType::R8 => match scalar {
            JsonNodeScalar::F64(bits) => Ok(Some(CoreValue::F64(*bits))),
            JsonNodeScalar::ParsedNumber(raw) => {
                Ok(raw.parse::<f64>().ok().map(CoreValue::from_f64))
            }
            _ => Ok(None),
        },
        _ => Ok(None),
    }
}

fn json_value_from_typed_arg(
    ctx: &mut CoreLibContext<'_>,
    elem_ty: &ElementType,
    val: CoreValue,
    roots: &[GcRef],
) -> Result<CoreLibOutcome> {
    let scalar_opt = match (elem_ty, val) {
        (_, CoreValue::Null) => None,
        (ElementType::String, CoreValue::ObjectRef(r)) => {
            Some(JsonNodeScalar::String(ctx.heap.get_string(r)?.to_owned()))
        }
        (ElementType::Boolean, CoreValue::I32(v)) => Some(JsonNodeScalar::Bool(v != 0)),
        (ElementType::I1 | ElementType::I2 | ElementType::I4, CoreValue::I32(v)) => {
            Some(JsonNodeScalar::I32(v))
        }
        (ElementType::U1 | ElementType::U2 | ElementType::U4, CoreValue::I32(v)) => {
            Some(JsonNodeScalar::U32(v.cast_unsigned()))
        }
        (ElementType::I8, CoreValue::I64(v)) => Some(JsonNodeScalar::I64(v)),
        (ElementType::U8, CoreValue::I64(v)) => Some(JsonNodeScalar::U64(v.cast_unsigned())),
        (ElementType::R4, CoreValue::F32(bits)) => Some(JsonNodeScalar::F32(bits)),
        (ElementType::R8, CoreValue::F64(bits)) => Some(JsonNodeScalar::F64(bits)),
        (
            ElementType::Object | ElementType::Class(_) | ElementType::GenericInst { .. },
            CoreValue::ObjectRef(r),
        ) => match ctx.heap.get(r)? {
            HeapObject::String(s) => Some(JsonNodeScalar::String(s.clone())),
            HeapObject::Boxed { type_id, value } => match (*type_id, *value) {
                (TypeId::BOOLEAN, ManagedValue::Bool(b)) => Some(JsonNodeScalar::Bool(b)),
                (TypeId::INT32 | TypeId::INT16 | TypeId::SBYTE, ManagedValue::I32(v)) => {
                    Some(JsonNodeScalar::I32(v))
                }
                (TypeId::UINT32 | TypeId::UINT16 | TypeId::BYTE, ManagedValue::I32(v)) => {
                    Some(JsonNodeScalar::U32(v.cast_unsigned()))
                }
                (TypeId::INT64, ManagedValue::I64(v)) => Some(JsonNodeScalar::I64(v)),
                (TypeId::UINT64, ManagedValue::I64(v)) => {
                    Some(JsonNodeScalar::U64(v.cast_unsigned()))
                }
                (TypeId::SINGLE, ManagedValue::F32(bits)) => Some(JsonNodeScalar::F32(bits)),
                (TypeId::DOUBLE, ManagedValue::F64(bits)) => Some(JsonNodeScalar::F64(bits)),
                _ => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::NotSupportedException,
                        "Unsupported boxed type for JsonValue.Create.",
                    ));
                }
            },
            HeapObject::Nullable {
                has_value: false, ..
            } => None,
            HeapObject::Nullable {
                has_value: true,
                value,
                ..
            } => match *value {
                ManagedValue::Bool(b) => Some(JsonNodeScalar::Bool(b)),
                ManagedValue::I32(v) => Some(JsonNodeScalar::I32(v)),
                ManagedValue::I64(v) => Some(JsonNodeScalar::I64(v)),
                ManagedValue::F32(bits) => Some(JsonNodeScalar::F32(bits)),
                ManagedValue::F64(bits) => Some(JsonNodeScalar::F64(bits)),
                ManagedValue::Null => None,
                ManagedValue::Object(inner) => match ctx.heap.get(inner)? {
                    HeapObject::String(s) => Some(JsonNodeScalar::String(s.clone())),
                    _ => None,
                },
            },
            _ => {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::NotSupportedException,
                    "Unsupported reference type for JsonValue.Create.",
                ));
            }
        },
        _ => {
            return Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::NotSupportedException,
                format!("Unsupported type {elem_ty:?} for JsonValue.Create."),
            ));
        }
    };

    let Some(scalar) = scalar_opt else {
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)));
    };
    ctx.maybe_gc(roots)?;
    let node_ref = ctx.heap.alloc_json_value(scalar)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        node_ref,
    ))))
}

// ============================================================================
// CoreLib Dispatch: Constructors, Static, Instance, and Generic Methods
// ============================================================================

/// Dispatches `newobj` for `System.Text.Json.Nodes.JsonObject`.
pub(crate) fn dispatch_json_object_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.len() {
        0 => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_json_object(false)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        1 => {
            let ci = extract_case_insensitive_option(ctx.heap, args.first().copied());
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_json_object(ci)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `newobj` for `System.Text.Json.Nodes.JsonArray`.
pub(crate) fn dispatch_json_array_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_json_array()?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [ElementType::SzArray(_)] => {
            let items_vec = match require_arg(args, 0)? {
                CoreValue::Null => Vec::new(),
                CoreValue::ObjectRef(arr_ref) => match ctx.heap.get(arr_ref)? {
                    HeapObject::Array { elements, .. } => {
                        let mut out = Vec::with_capacity(elements.len());
                        for mv in elements.iter_managed() {
                            match mv {
                                ManagedValue::Null => out.push(None),
                                ManagedValue::Object(child) => {
                                    if let Err(outcome) =
                                        check_can_attach_child(ctx.heap, Some(child))?
                                    {
                                        return Ok(outcome);
                                    }
                                    out.push(Some(child));
                                }
                                other => {
                                    return Err(ForgeError::runtime(
                                        509,
                                        format!(
                                            "JsonArray..ctor expected JsonNode elements, found {other}"
                                        ),
                                    ));
                                }
                            }
                        }
                        out
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "JsonArray..ctor expected array, found {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                },
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("JsonArray..ctor expected array, found {other}"),
                    ));
                }
            };
            // Reject duplicate non-null nodes inside the same params array.
            for i in 0..items_vec.len() {
                if let Some(ci) = items_vec[i]
                    && items_vec[i + 1..].contains(&Some(ci))
                {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::InvalidOperationException,
                        "The node already has a parent.",
                    ));
                }
            }
            ctx.maybe_gc(&roots)?;
            let arr_ref = ctx.heap.alloc_json_array()?;
            for &child_opt in &items_vec {
                if let Some(c) = child_opt {
                    set_node_parent(ctx.heap, c, Some(arr_ref))?;
                }
            }
            if let HeapObject::JsonArray { items, .. } = ctx.heap.get_mut(arr_ref)? {
                *items = items_vec;
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }
        [_] => {
            // `new JsonArray(JsonNodeOptions?)`
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_json_array()?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches static methods on `System.Text.Json.Nodes.JsonNode`.
pub(crate) fn dispatch_json_node_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match method_name {
        "Parse" if !sig.params.is_empty() && sig.params[0] == ElementType::String => {
            let CoreValue::ObjectRef(str_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'json')",
                ));
            };
            let json_text = ctx.heap.get_string(str_ref)?.to_owned();
            let max_bytes = ctx.resource_limits().max_temp_alloc_bytes;
            if json_text.len() > max_bytes {
                return Err(ForgeError::runtime(
                    503,
                    format!(
                        "JsonNode.Parse input length {} exceeds max_temp_alloc_bytes ({max_bytes})",
                        json_text.len()
                    ),
                ));
            }
            let case_insensitive = extract_case_insensitive_option(ctx.heap, args.get(1).copied());
            let (dom_nodes, root_idx) = match parse_json_dom(&json_text) {
                Ok(parsed) => parsed,
                Err(msg) => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::JsonException,
                        msg,
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let root_opt = build_node_from_dom(ctx.heap, &dom_nodes, root_idx, case_insensitive)?;
            Ok(CoreLibOutcome::Returned(Some(
                root_opt.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        "DeepEquals" if sig.params.len() == 2 => {
            let a = extract_node_ref_arg(require_arg(args, 0)?, "JsonNode.DeepEquals")?;
            let b = extract_node_ref_arg(require_arg(args, 1)?, "JsonNode.DeepEquals")?;
            let eq = json_nodes_deep_equal(ctx.heap, a, b, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        "op_Implicit" if sig.params.len() == 1 => {
            json_value_from_typed_arg(ctx, &sig.params[0], require_arg(args, 0)?, &roots)
        }
        "op_Explicit" if sig.params.len() == 1 => {
            let node_opt = extract_node_ref_arg(require_arg(args, 0)?, "JsonNode.op_Explicit")?;
            let Some(node_ref) = node_opt else {
                if sig.return_type == ElementType::String {
                    return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)));
                }
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'value')",
                ));
            };
            let scalar = match ctx.heap.get(node_ref)? {
                HeapObject::JsonValue { scalar, .. } => scalar.clone(),
                _ => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::InvalidOperationException,
                        "An element of type JsonNode cannot be converted to the requested scalar type.",
                    ));
                }
            };
            match extract_scalar_as_element_type(ctx, &scalar, &sig.return_type, &roots)? {
                Some(v) => Ok(CoreLibOutcome::Returned(Some(v))),
                None => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The node must be of type 'JsonValue' with a compatible value.",
                )),
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches non-generic static methods on `System.Text.Json.Nodes.JsonValue`.
pub(crate) fn dispatch_json_value_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match method_name {
        "Create" if !sig.params.is_empty() => {
            json_value_from_typed_arg(ctx, &sig.params[0], require_arg(args, 0)?, &roots)
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches generic static methods on `System.Text.Json.Nodes.JsonValue` (`Create<T>`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap allocation or argument decoding fails.
pub fn dispatch_json_value_generic_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    value_type: &ElementType,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match method_name {
        "Create" if !args.is_empty() => {
            json_value_from_typed_arg(ctx, value_type, require_arg(args, 0)?, &roots)
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches generic instance methods on `JsonNode` / `JsonValue` / `JsonArray`:
/// - `JsonNode.GetValue<T>()`
/// - `JsonValue.TryGetValue<T>(out T value)`
/// - `JsonArray.Add<T>(T value)`
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap inspection or byref storage fails.
pub fn dispatch_json_node_generic_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    type_arg: &ElementType,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(node_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("JsonNode::{method_name}<T> expected object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match method_name {
        "GetValue" if args.is_empty() => {
            let scalar = match ctx.heap.get(node_ref)? {
                HeapObject::JsonValue { scalar, .. } => scalar.clone(),
                _ => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::InvalidOperationException,
                        "The node must be of type 'JsonValue'.",
                    ));
                }
            };
            match extract_scalar_as_element_type(ctx, &scalar, type_arg, &roots)? {
                Some(val) => Ok(CoreLibOutcome::Returned(Some(val))),
                None => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The value could not be converted to the requested type.",
                )),
            }
        }
        "TryGetValue" if args.len() == 1 => {
            let out_target =
                require_arg(args, 0)?.expect_byref("JsonValue.TryGetValue<T>(out T)")?;
            let scalar_opt = match ctx.heap.get(node_ref)? {
                HeapObject::JsonValue { scalar, .. } => Some(scalar.clone()),
                _ => None,
            };
            if let Some(scalar) = scalar_opt
                && let Some(val) = extract_scalar_as_element_type(ctx, &scalar, type_arg, &roots)?
            {
                ctx.store_byref(out_target, val)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))));
            }
            let def_mv = default_value_for_element_type(type_arg);
            ctx.store_byref(out_target, CoreValue::from_managed(def_mv))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
        }
        "Add" if args.len() == 1 => {
            if !matches!(ctx.heap.get(node_ref)?, HeapObject::JsonArray { .. }) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::InvalidOperationException,
                ));
            }
            let arg = require_arg(args, 0)?;
            // If T is already a JsonNode, attach directly; otherwise wrap in JsonValue.
            let child_opt = if let CoreValue::ObjectRef(r) = arg
                && is_json_node(ctx.heap, r)
            {
                if let Err(outcome) = check_can_attach_child(ctx.heap, Some(r))? {
                    return Ok(outcome);
                }
                Some(r)
            } else {
                match json_value_from_typed_arg(ctx, type_arg, arg, &roots)? {
                    CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => Some(r),
                    CoreLibOutcome::Returned(Some(CoreValue::Null)) => None,
                    other => return Ok(other),
                }
            };
            if let Some(c) = child_opt {
                set_node_parent(ctx.heap, c, Some(node_ref))?;
            }
            if let HeapObject::JsonArray { items, .. } = ctx.heap.get_mut(node_ref)? {
                items.push(child_opt);
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches non-generic instance methods on `JsonNode`, `JsonObject`, `JsonArray`, and
/// `JsonValue`.
#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_json_node_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(node_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("JsonNode::{method_name} expected object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        // ---- Common JsonNode members ----
        ("AsObject", []) => {
            if matches!(ctx.heap.get(node_ref)?, HeapObject::JsonObject { .. }) {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                    node_ref,
                ))))
            } else {
                Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The node must be of type 'JsonObject'.",
                ))
            }
        }
        ("AsArray", []) => {
            if matches!(ctx.heap.get(node_ref)?, HeapObject::JsonArray { .. }) {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                    node_ref,
                ))))
            } else {
                Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The node must be of type 'JsonArray'.",
                ))
            }
        }
        ("AsValue", []) => {
            if matches!(ctx.heap.get(node_ref)?, HeapObject::JsonValue { .. }) {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                    node_ref,
                ))))
            } else {
                Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The node must be of type 'JsonValue'.",
                ))
            }
        }
        ("get_Parent", []) => {
            let p = node_parent(ctx.heap, node_ref)?;
            Ok(CoreLibOutcome::Returned(Some(
                p.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("get_Root", []) => {
            let root = compute_json_node_root(ctx.heap, node_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(root))))
        }
        ("GetPath", []) => {
            let path = compute_json_node_path(ctx.heap, node_ref)?;
            ctx.maybe_gc(&roots)?;
            let sr = ctx.heap.alloc_string(path)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }
        ("GetPropertyName", []) => {
            let Some(p) = node_parent(ctx.heap, node_ref)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The parent node must be of type 'JsonObject'.",
                ));
            };
            let HeapObject::JsonObject { properties, .. } = ctx.heap.get(p)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The parent node must be of type 'JsonObject'.",
                ));
            };
            let Some((key, _)) = properties.iter().find(|(_, v)| *v == Some(node_ref)) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::InvalidOperationException,
                ));
            };
            let key_owned = key.clone();
            ctx.maybe_gc(&roots)?;
            let sr = ctx.heap.alloc_string(key_owned)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }
        ("GetElementIndex", []) => {
            let Some(p) = node_parent(ctx.heap, node_ref)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The parent node must be of type 'JsonArray'.",
                ));
            };
            let HeapObject::JsonArray { items, .. } = ctx.heap.get(p)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The parent node must be of type 'JsonArray'.",
                ));
            };
            let Some(idx) = items.iter().position(|&v| v == Some(node_ref)) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::InvalidOperationException,
                ));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                i32::try_from(idx).unwrap_or(i32::MAX),
            ))))
        }
        ("GetValueKind", []) => {
            let kind = match ctx.heap.get(node_ref)? {
                HeapObject::JsonObject { .. } => 1,
                HeapObject::JsonArray { .. } => 2,
                HeapObject::JsonValue { scalar, .. } => match scalar {
                    JsonNodeScalar::String(_) => 3,
                    JsonNodeScalar::Bool(true) => 5,
                    JsonNodeScalar::Bool(false) => 6,
                    _ => 4,
                },
                _ => 0,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(kind))))
        }
        ("DeepClone", []) => {
            ctx.maybe_gc(&roots)?;
            let cloned = deep_clone_node(ctx.heap, node_ref, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cloned))))
        }
        ("ToJsonString", [] | [_]) => {
            let indented = extract_write_indented_option(ctx.heap, args.first().copied());
            let mut out = String::new();
            serialize_json_node_to_string(ctx.heap, node_ref, indented, 0, &mut out)?;
            ctx.maybe_gc(&roots)?;
            let sr = ctx.heap.alloc_string(out)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }
        ("ToString", []) => {
            let text = format_json_node_to_string(ctx.heap, node_ref);
            ctx.maybe_gc(&roots)?;
            let sr = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }

        // ---- String indexer: node["key"] / obj["key"] ----
        ("get_Item", [ElementType::String]) => {
            let CoreValue::ObjectRef(key_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'propertyName')",
                ));
            };
            let key = ctx.heap.get_string(key_ref)?.to_owned();
            let HeapObject::JsonObject {
                properties,
                case_insensitive,
                ..
            } = ctx.heap.get(node_ref)?
            else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The node must be of type 'JsonObject'.",
                ));
            };
            let val = find_object_property_index(properties, &key, *case_insensitive)
                .and_then(|pos| properties[pos].1);
            Ok(CoreLibOutcome::Returned(Some(
                val.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("set_Item", [ElementType::String, _]) => {
            let CoreValue::ObjectRef(key_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'propertyName')",
                ));
            };
            let key = ctx.heap.get_string(key_ref)?.to_owned();
            let new_child = extract_node_ref_arg(require_arg(args, 1)?, "JsonObject.set_Item")?;
            let existing_pos = match ctx.heap.get(node_ref)? {
                HeapObject::JsonObject {
                    properties,
                    case_insensitive,
                    ..
                } => find_object_property_index(properties, &key, *case_insensitive),
                _ => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::InvalidOperationException,
                        "The node must be of type 'JsonObject'.",
                    ));
                }
            };
            // Check single-parent rule (unless assigning the exact same node back into the same slot).
            let same_existing = existing_pos.is_some_and(|pos| {
                matches!(
                    ctx.heap.get(node_ref),
                    Ok(HeapObject::JsonObject { properties, .. }) if properties[pos].1 == new_child
                )
            });
            if !same_existing {
                if let Err(outcome) = check_can_attach_child(ctx.heap, new_child)? {
                    return Ok(outcome);
                }
                let old_child = if let Some(pos) = existing_pos {
                    if let HeapObject::JsonObject { properties, .. } = ctx.heap.get_mut(node_ref)? {
                        let prev = properties[pos].1;
                        properties[pos].1 = new_child;
                        prev
                    } else {
                        None
                    }
                } else {
                    if let HeapObject::JsonObject { properties, .. } = ctx.heap.get_mut(node_ref)? {
                        properties.push((key, new_child));
                    }
                    None
                };
                if let Some(old_ref) = old_child {
                    set_node_parent(ctx.heap, old_ref, None)?;
                }
                if let Some(new_ref) = new_child {
                    set_node_parent(ctx.heap, new_ref, Some(node_ref))?;
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }

        // ---- Int indexer: node[i] / arr[i] ----
        ("get_Item", [ElementType::I4]) => {
            let idx = require_arg(args, 0)?.expect_i32("JsonArray.get_Item")?;
            let HeapObject::JsonArray { items, .. } = ctx.heap.get(node_ref)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The node must be of type 'JsonArray'.",
                ));
            };
            let Ok(u_idx) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(&child_opt) = items.get(u_idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            Ok(CoreLibOutcome::Returned(Some(
                child_opt.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("set_Item", [ElementType::I4, _]) => {
            let idx = require_arg(args, 0)?.expect_i32("JsonArray.set_Item")?;
            let new_child = extract_node_ref_arg(require_arg(args, 1)?, "JsonArray.set_Item")?;
            let (cur_len, prev_child) = match ctx.heap.get(node_ref)? {
                HeapObject::JsonArray { items, .. } => {
                    let Ok(u_idx) = usize::try_from(idx) else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    if u_idx >= items.len() {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    }
                    (items.len(), items[u_idx])
                }
                _ => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::InvalidOperationException,
                        "The node must be of type 'JsonArray'.",
                    ));
                }
            };
            let _ = cur_len;
            if prev_child != new_child {
                if let Err(outcome) = check_can_attach_child(ctx.heap, new_child)? {
                    return Ok(outcome);
                }
                let u_idx = usize::try_from(idx).unwrap_or(0);
                if let HeapObject::JsonArray { items, .. } = ctx.heap.get_mut(node_ref)? {
                    items[u_idx] = new_child;
                }
                if let Some(old_ref) = prev_child {
                    set_node_parent(ctx.heap, old_ref, None)?;
                }
                if let Some(new_ref) = new_child {
                    set_node_parent(ctx.heap, new_ref, Some(node_ref))?;
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }

        // ---- Count & Clear (JsonObject and JsonArray) ----
        ("get_Count", []) => {
            let count = match ctx.heap.get(node_ref)? {
                HeapObject::JsonObject { properties, .. } => properties.len(),
                HeapObject::JsonArray { items, .. } => items.len(),
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::InvalidOperationException,
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                i32::try_from(count).unwrap_or(i32::MAX),
            ))))
        }
        ("Clear", []) => {
            let detached: Vec<GcRef> = match ctx.heap.get_mut(node_ref)? {
                HeapObject::JsonObject { properties, .. } => {
                    properties.drain(..).filter_map(|(_, v)| v).collect()
                }
                HeapObject::JsonArray { items, .. } => items.drain(..).flatten().collect(),
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::InvalidOperationException,
                    ));
                }
            };
            for c in detached {
                set_node_parent(ctx.heap, c, None)?;
            }
            Ok(CoreLibOutcome::Returned(None))
        }

        // ---- JsonObject methods ----
        ("Add", [ElementType::String, _]) => {
            let CoreValue::ObjectRef(key_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'propertyName')",
                ));
            };
            let key = ctx.heap.get_string(key_ref)?.to_owned();
            let child = extract_node_ref_arg(require_arg(args, 1)?, "JsonObject.Add")?;
            let dup = match ctx.heap.get(node_ref)? {
                HeapObject::JsonObject {
                    properties,
                    case_insensitive,
                    ..
                } => find_object_property_index(properties, &key, *case_insensitive).is_some(),
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::InvalidOperationException,
                    ));
                }
            };
            if dup {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    format!("An item with the same key has already been added. Key: {key}"),
                ));
            }
            if let Err(outcome) = check_can_attach_child(ctx.heap, child)? {
                return Ok(outcome);
            }
            if let Some(c) = child {
                set_node_parent(ctx.heap, c, Some(node_ref))?;
            }
            if let HeapObject::JsonObject { properties, .. } = ctx.heap.get_mut(node_ref)? {
                properties.push((key, child));
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Remove", [ElementType::String]) => {
            let CoreValue::ObjectRef(key_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'propertyName')",
                ));
            };
            let key = ctx.heap.get_string(key_ref)?.to_owned();
            let removed = match ctx.heap.get_mut(node_ref)? {
                HeapObject::JsonObject {
                    properties,
                    case_insensitive,
                    ..
                } => {
                    let ci = *case_insensitive;
                    if let Some(pos) = find_object_property_index(properties, &key, ci) {
                        let (_, val) = properties.remove(pos);
                        Some(val)
                    } else {
                        None
                    }
                }
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::InvalidOperationException,
                    ));
                }
            };
            match removed {
                Some(child_opt) => {
                    if let Some(c) = child_opt {
                        set_node_parent(ctx.heap, c, None)?;
                    }
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
                }
                None => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0)))),
            }
        }
        ("ContainsKey", [ElementType::String]) => {
            let CoreValue::ObjectRef(key_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'propertyName')",
                ));
            };
            let key = ctx.heap.get_string(key_ref)?.to_owned();
            let found = match ctx.heap.get(node_ref)? {
                HeapObject::JsonObject {
                    properties,
                    case_insensitive,
                    ..
                } => find_object_property_index(properties, &key, *case_insensitive).is_some(),
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::InvalidOperationException,
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("TryGetPropertyValue", [ElementType::String, _]) => {
            let CoreValue::ObjectRef(key_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'propertyName')",
                ));
            };
            let out_target = require_arg(args, 1)?
                .expect_byref("JsonObject.TryGetPropertyValue(string, out)")?;
            let key = ctx.heap.get_string(key_ref)?.to_owned();
            let found_val = match ctx.heap.get(node_ref)? {
                HeapObject::JsonObject {
                    properties,
                    case_insensitive,
                    ..
                } => find_object_property_index(properties, &key, *case_insensitive)
                    .map(|pos| properties[pos].1),
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::InvalidOperationException,
                    ));
                }
            };
            if let Some(child_opt) = found_val {
                ctx.store_byref(
                    out_target,
                    child_opt.map_or(CoreValue::Null, CoreValue::ObjectRef),
                )?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                ctx.store_byref(out_target, CoreValue::Null)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }

        // ---- JsonArray methods ----
        ("Add", [_]) => {
            if !matches!(ctx.heap.get(node_ref)?, HeapObject::JsonArray { .. }) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::InvalidOperationException,
                ));
            }
            let child = extract_node_ref_arg(require_arg(args, 0)?, "JsonArray.Add")?;
            if let Err(outcome) = check_can_attach_child(ctx.heap, child)? {
                return Ok(outcome);
            }
            if let Some(c) = child {
                set_node_parent(ctx.heap, c, Some(node_ref))?;
            }
            if let HeapObject::JsonArray { items, .. } = ctx.heap.get_mut(node_ref)? {
                items.push(child);
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Insert", [ElementType::I4, _]) => {
            let idx = require_arg(args, 0)?.expect_i32("JsonArray.Insert")?;
            let child = extract_node_ref_arg(require_arg(args, 1)?, "JsonArray.Insert")?;
            let len = match ctx.heap.get(node_ref)? {
                HeapObject::JsonArray { items, .. } => items.len(),
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::InvalidOperationException,
                    ));
                }
            };
            let Ok(u_idx) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if u_idx > len {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            if let Err(outcome) = check_can_attach_child(ctx.heap, child)? {
                return Ok(outcome);
            }
            if let Some(c) = child {
                set_node_parent(ctx.heap, c, Some(node_ref))?;
            }
            if let HeapObject::JsonArray { items, .. } = ctx.heap.get_mut(node_ref)? {
                items.insert(u_idx, child);
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("RemoveAt", [ElementType::I4]) => {
            let idx = require_arg(args, 0)?.expect_i32("JsonArray.RemoveAt")?;
            let removed = match ctx.heap.get_mut(node_ref)? {
                HeapObject::JsonArray { items, .. } => {
                    let Ok(u_idx) = usize::try_from(idx) else {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    };
                    if u_idx >= items.len() {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ));
                    }
                    items.remove(u_idx)
                }
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::InvalidOperationException,
                    ));
                }
            };
            if let Some(c) = removed {
                set_node_parent(ctx.heap, c, None)?;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Remove", [_]) => {
            let target = extract_node_ref_arg(require_arg(args, 0)?, "JsonArray.Remove")?;
            let removed = match ctx.heap.get_mut(node_ref)? {
                HeapObject::JsonArray { items, .. } => items
                    .iter()
                    .position(|&v| v == target)
                    .map(|pos| items.remove(pos)),
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::InvalidOperationException,
                    ));
                }
            };
            match removed {
                Some(child_opt) => {
                    if let Some(c) = child_opt {
                        set_node_parent(ctx.heap, c, None)?;
                    }
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
                }
                None => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0)))),
            }
        }
        ("IndexOf", [_]) => {
            let target = extract_node_ref_arg(require_arg(args, 0)?, "JsonArray.IndexOf")?;
            let pos = match ctx.heap.get(node_ref)? {
                HeapObject::JsonArray { items, .. } => items
                    .iter()
                    .position(|&v| v == target)
                    .map_or(-1, |i| i32::try_from(i).unwrap_or(i32::MAX)),
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::InvalidOperationException,
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(pos))))
        }
        ("Contains", [_]) => {
            let target = extract_node_ref_arg(require_arg(args, 0)?, "JsonArray.Contains")?;
            let found = match ctx.heap.get(node_ref)? {
                HeapObject::JsonArray { items, .. } => items.contains(&target),
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::InvalidOperationException,
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `JsonNodeOptions` property getters/setters.
pub(crate) fn dispatch_json_node_options_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let resolve_opt_ref = |ctx: &mut CoreLibContext<'_>| -> Result<GcRef> {
        match receiver {
            CoreValue::ByRef(target) => match ctx.load_byref(target)? {
                CoreValue::ObjectRef(r) => Ok(r),
                CoreValue::Null => {
                    let r = ctx.heap.alloc_json_node_options(false)?;
                    ctx.store_byref(target, CoreValue::ObjectRef(r))?;
                    Ok(r)
                }
                other => Err(ForgeError::runtime(
                    509,
                    format!("expected JsonNodeOptions, found {other}"),
                )),
            },
            CoreValue::ObjectRef(r) => Ok(r),
            CoreValue::Null => ctx.heap.alloc_json_node_options(false),
            other => Err(ForgeError::runtime(
                509,
                format!("expected JsonNodeOptions, found {other}"),
            )),
        }
    };

    match (method_name, sig.params.as_slice()) {
        ("get_PropertyNameCaseInsensitive", []) => {
            let r = resolve_opt_ref(ctx)?;
            let ci = matches!(
                ctx.heap.get(r)?,
                HeapObject::JsonNodeOptions {
                    property_name_case_insensitive: true
                }
            );
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                ci,
            )))))
        }
        ("set_PropertyNameCaseInsensitive", [ElementType::Boolean]) => {
            let v = require_arg(args, 0)?
                .expect_i32("JsonNodeOptions.set_PropertyNameCaseInsensitive")?
                != 0;
            let r = resolve_opt_ref(ctx)?;
            if let HeapObject::JsonNodeOptions {
                property_name_case_insensitive,
            } = ctx.heap.get_mut(r)?
            {
                *property_name_case_insensitive = v;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
