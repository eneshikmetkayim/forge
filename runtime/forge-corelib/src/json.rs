//! `System.Text.Json.JsonSerializer` intrinsics backed by `serde_json` and
//! [`forge_reflection::ReflectionRegistry`].
//!
//! Produces `.NET 10`-compatible compact JSON (zero extra whitespace, exact property
//! declaration order for POCOs, exact insertion order for `Dictionary<string, T>`,
//! standard JSON escaping) and throws catchable `System.Text.Json.JsonException` on
//! malformed or type-incompatible JSON inputs.

use core::fmt;

use forge_cts::TypeTable;
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, GcHeap, GcRef, HeapObject, JsonDomNode, JsonNamingPolicyKind,
    JsonWriterContainer, ManagedValue, TypeId,
};
use forge_metadata::{ElementType, Metadata, MethodSig};
use forge_reflection::{CustomAttributeValue, ReflectedProperty, ReflectionRegistry};
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::decimal::ForgeDecimal;
use crate::float::{format_f32_invariant, format_f64_invariant};
use crate::streams::write_bytes_to_local_stream;
use crate::{
    CoreLibContext, CoreLibOutcome, CoreValue, PLATFORM_NEWLINE, collect_roots, require_arg,
};

/// Order-preserving JSON AST decoded via `serde_json`'s strict RFC-8259 parser.
#[derive(Debug, Clone)]
enum OrderedJson {
    Null,
    Bool(bool),
    I64(i64),
    U64(u64),
    Float(f64),
    String(String),
    Array(Vec<OrderedJson>),
    Object(Vec<(String, OrderedJson)>),
}

/// Effective `JsonSerializerOptions` snapshot extracted from a managed heap object (or defaults).
#[derive(Debug, Clone, Copy, Default)]
struct JsonOptionsView {
    write_indented: bool,
    property_name_case_insensitive: bool,
    camel_case: bool,
}

impl JsonOptionsView {
    fn from_core_value(heap: &GcHeap, opt_arg: Option<CoreValue>) -> Self {
        let Some(CoreValue::ObjectRef(opt_ref)) = opt_arg else {
            return Self::default();
        };
        let Ok(HeapObject::JsonSerializerOptions {
            write_indented,
            property_name_case_insensitive,
            property_naming_policy,
        }) = heap.get(opt_ref)
        else {
            return Self::default();
        };
        let camel_case = property_naming_policy.is_some_and(|p| {
            matches!(
                heap.get(p),
                Ok(HeapObject::JsonNamingPolicy {
                    kind: JsonNamingPolicyKind::CamelCase
                })
            )
        });
        Self {
            write_indented: *write_indented,
            property_name_case_insensitive: *property_name_case_insensitive,
            camel_case,
        }
    }
}

/// Converts a `.NET` identifier to `camelCase` following `.NET 10`'s exact
/// `JsonNamingPolicy.CamelCase` (`JsonCamelCaseNamingPolicy.ConvertName`) algorithm.
pub(crate) fn to_camel_case(name: &str) -> String {
    let mut chars: Vec<char> = name.chars().collect();
    if chars.is_empty() || !chars[0].is_uppercase() {
        return name.to_owned();
    }
    for i in 0..chars.len() {
        if i == 1 && !chars[i].is_uppercase() {
            break;
        }
        let has_next = i + 1 < chars.len();
        if i > 0 && has_next && !chars[i + 1].is_uppercase() {
            if chars[i + 1] == ' ' {
                chars[i] = chars[i].to_lowercase().next().unwrap_or(chars[i]);
            }
            break;
        }
        chars[i] = chars[i].to_lowercase().next().unwrap_or(chars[i]);
    }
    chars.into_iter().collect()
}

/// `System.Text.Json.Serialization.JsonIgnoreCondition` values.
const JSON_IGNORE_NEVER: i64 = 0;
const JSON_IGNORE_ALWAYS: i64 = 1;
const JSON_IGNORE_WHEN_WRITING_DEFAULT: i64 = 2;
const JSON_IGNORE_WHEN_WRITING_NULL: i64 = 3;

/// Resolves the effective JSON wire name and ignore condition for a reflected property,
/// honoring `[JsonPropertyName("...")]` (taking precedence over `CamelCase`) and `[JsonIgnore]`.
///
/// Returns `None` when the property is unconditionally ignored (`[JsonIgnore]` / `Always`).
fn resolve_json_property_policy(
    prop: &ReflectedProperty,
    opts: JsonOptionsView,
) -> Option<(String, i64)> {
    let mut ignore_cond = JSON_IGNORE_NEVER;
    let mut explicit_name: Option<String> = None;

    for attr in &prop.custom_attributes {
        if attr.attribute_type_name == "System.Text.Json.Serialization.JsonIgnoreAttribute" {
            let cond = attr
                .named_args
                .iter()
                .find(|na| na.name == "Condition")
                .map_or(JSON_IGNORE_ALWAYS, |na| match na.value {
                    CustomAttributeValue::Enum { raw_value, .. } => raw_value,
                    CustomAttributeValue::I32(v) => i64::from(v),
                    _ => JSON_IGNORE_ALWAYS,
                });
            ignore_cond = cond;
        } else if attr.attribute_type_name
            == "System.Text.Json.Serialization.JsonPropertyNameAttribute"
            && let Some(CustomAttributeValue::String(Some(override_name))) = attr.fixed_args.first()
        {
            explicit_name = Some(override_name.clone());
        }
    }

    if ignore_cond == JSON_IGNORE_ALWAYS {
        return None;
    }

    let wire_name = explicit_name.unwrap_or_else(|| {
        if opts.camel_case {
            to_camel_case(&prop.name)
        } else {
            prop.name.clone()
        }
    });
    Some((wire_name, ignore_cond))
}

fn is_default_managed_value(val: ManagedValue) -> bool {
    match val {
        ManagedValue::Null => true,
        ManagedValue::Bool(b) => !b,
        ManagedValue::I32(v) => v == 0,
        ManagedValue::I64(v) => v == 0,
        ManagedValue::F32(bits) => bits.trailing_zeros() >= 31,
        ManagedValue::F64(bits) => bits.trailing_zeros() >= 63,
        ManagedValue::Object(_) => false,
    }
}

fn push_json_indent(out: &mut String, level: usize) {
    out.push_str(PLATFORM_NEWLINE);
    for _ in 0..level {
        out.push_str("  ");
    }
}

impl<'de> Deserialize<'de> for OrderedJson {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OrderedJsonVisitor;

        impl<'de> Visitor<'de> for OrderedJsonVisitor {
            type Value = OrderedJson;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any valid JSON value")
            }

            fn visit_bool<E>(self, v: bool) -> core::result::Result<Self::Value, E> {
                Ok(OrderedJson::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> core::result::Result<Self::Value, E> {
                Ok(OrderedJson::I64(v))
            }

            fn visit_u64<E>(self, v: u64) -> core::result::Result<Self::Value, E> {
                Ok(OrderedJson::U64(v))
            }

            fn visit_f64<E>(self, v: f64) -> core::result::Result<Self::Value, E> {
                Ok(OrderedJson::Float(v))
            }

            fn visit_str<E>(self, v: &str) -> core::result::Result<Self::Value, E> {
                Ok(OrderedJson::String(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> core::result::Result<Self::Value, E> {
                Ok(OrderedJson::String(v))
            }

            fn visit_none<E>(self) -> core::result::Result<Self::Value, E> {
                Ok(OrderedJson::Null)
            }

            fn visit_unit<E>(self) -> core::result::Result<Self::Value, E> {
                Ok(OrderedJson::Null)
            }

            fn visit_seq<A>(self, mut seq: A) -> core::result::Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element()? {
                    items.push(elem);
                }
                Ok(OrderedJson::Array(items))
            }

            fn visit_map<A>(self, mut map: A) -> core::result::Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut entries = Vec::new();
                while let Some((k, v)) = map.next_entry::<String, OrderedJson>()? {
                    entries.push((k, v));
                }
                Ok(OrderedJson::Object(entries))
            }
        }

        deserializer.deserialize_any(OrderedJsonVisitor)
    }
}

/// Dispatches `System.Text.Json.JsonSerializer.Serialize<T>(T value, JsonSerializerOptions? options)`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if managed heap inspection or string allocation fails.
pub fn dispatch_json_serialize(
    ctx: &mut CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    metadata: &Metadata<'_>,
    value_type: &ElementType,
    value: CoreValue,
    options_arg: Option<CoreValue>,
) -> Result<CoreLibOutcome> {
    let managed = match value {
        CoreValue::Null => ManagedValue::Null,
        CoreValue::ObjectRef(r) => ManagedValue::Object(r),
        CoreValue::I32(v) => {
            if *value_type == ElementType::Boolean {
                ManagedValue::Bool(v != 0)
            } else {
                ManagedValue::I32(v)
            }
        }
        CoreValue::I64(v) => ManagedValue::I64(v),
        CoreValue::F32(bits) => ManagedValue::F32(bits),
        CoreValue::F64(bits) => ManagedValue::F64(bits),
        other @ CoreValue::ByRef(_) => {
            return Err(ForgeError::runtime(
                509,
                format!("JsonSerializer.Serialize cannot accept byref value {other}"),
            ));
        }
    };

    let opts = JsonOptionsView::from_core_value(ctx.heap, options_arg);
    let mut out = String::new();
    match serialize_managed_value(
        ctx.heap, ctx.types, reflection, metadata, value_type, managed, opts, &mut out, 0,
    )? {
        Ok(()) => {}
        Err(outcome) => return Ok(outcome),
    }

    let mut extra_roots: Vec<GcRef> = value.as_gc_ref().into_iter().collect();
    if let Some(r) = options_arg.and_then(CoreValue::as_gc_ref) {
        extra_roots.push(r);
    }
    ctx.maybe_gc(&extra_roots)?;
    let str_ref = ctx.heap.alloc_string(out)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        str_ref,
    ))))
}

/// Dispatches `System.Text.Json.JsonSerializer.Deserialize<T>(string json, JsonSerializerOptions? options)`.
///
/// Note: GC is intentionally NOT triggered mid-recursion while constructing the managed
/// object graph so newly allocated nested strings/collections/POCOs remain live until the
/// root object is pushed onto the caller's evaluation stack.
///
/// # Errors
///
/// Returns a [`ForgeError`] if managed heap allocation or type instantiation fails.
pub fn dispatch_json_deserialize(
    heap: &mut GcHeap,
    types: &mut TypeTable,
    reflection: &ReflectionRegistry,
    metadata: &Metadata<'_>,
    target_type: &ElementType,
    json_arg: CoreValue,
    options_arg: Option<CoreValue>,
) -> Result<CoreLibOutcome> {
    let json_text = match json_arg {
        CoreValue::Null => {
            return Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::ArgumentNullException,
                "Value cannot be null. (Parameter 'json')",
            ));
        }
        CoreValue::ObjectRef(r) => heap.get_string(r)?.to_owned(),
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("JsonSerializer.Deserialize expected string, found {other}"),
            ));
        }
    };

    let opts = JsonOptionsView::from_core_value(heap, options_arg);

    let parsed: OrderedJson = match serde_json::from_str(&json_text) {
        Ok(v) => v,
        Err(err) => {
            return Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::JsonException,
                format!("The JSON value could not be parsed: {err}"),
            ));
        }
    };

    match deserialize_into_element_type(
        heap,
        types,
        reflection,
        metadata,
        target_type,
        &parsed,
        opts,
        0,
    )? {
        Ok(managed) => Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
            managed,
        )))),
        Err(outcome) => Ok(outcome),
    }
}

const MAX_JSON_DEPTH: usize = 64;

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn serialize_managed_value(
    heap: &GcHeap,
    types: &TypeTable,
    reflection: &ReflectionRegistry,
    metadata: &Metadata<'_>,
    elem_ty: &ElementType,
    value: ManagedValue,
    opts: JsonOptionsView,
    out: &mut String,
    depth: usize,
) -> Result<core::result::Result<(), CoreLibOutcome>> {
    if depth > MAX_JSON_DEPTH {
        return Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::JsonException,
            "A possible object cycle was detected or maximum JSON depth exceeded.",
        )));
    }

    match (elem_ty, value) {
        (_, ManagedValue::Null) => {
            out.push_str("null");
            Ok(Ok(()))
        }
        (ElementType::Boolean, ManagedValue::I32(v)) => {
            out.push_str(if v != 0 { "true" } else { "false" });
            Ok(Ok(()))
        }
        (ElementType::U1 | ElementType::U2 | ElementType::U4, ManagedValue::I32(v)) => {
            out.push_str(&v.cast_unsigned().to_string());
            Ok(Ok(()))
        }
        (ElementType::U8 | ElementType::UIntPtr, ManagedValue::I64(v)) => {
            out.push_str(&v.cast_unsigned().to_string());
            Ok(Ok(()))
        }
        (ElementType::Char, ManagedValue::I32(v)) => {
            let ch = char::from_u32(v.cast_unsigned()).unwrap_or(char::REPLACEMENT_CHARACTER);
            let encoded = serde_json::to_string(&ch.to_string()).map_err(|err| {
                ForgeError::runtime(570, "failed escaping JSON char").with_source(err)
            })?;
            out.push_str(&encoded);
            Ok(Ok(()))
        }
        (ElementType::String, ManagedValue::Object(r)) => {
            let s = heap.get_string(r)?;
            push_escaped_json_string(s, out)?;
            Ok(Ok(()))
        }
        (ElementType::SzArray(inner), ManagedValue::Object(r)) => {
            let HeapObject::Array { elements, .. } = heap.get(r)? else {
                return Ok(Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::JsonException,
                    "Expected managed array for JSON array serialization.",
                )));
            };
            out.push('[');
            let len = elements.len();
            for (idx, elem) in elements.iter_managed().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if opts.write_indented {
                    push_json_indent(out, depth + 1);
                }
                if let Err(outcome) = serialize_managed_value(
                    heap,
                    types,
                    reflection,
                    metadata,
                    inner,
                    elem,
                    opts,
                    out,
                    depth + 1,
                )? {
                    return Ok(Err(outcome));
                }
            }
            if opts.write_indented && len > 0 {
                push_json_indent(out, depth);
            }
            out.push(']');
            Ok(Ok(()))
        }
        (
            ElementType::GenericInst {
                generic_type,
                type_args,
                ..
            },
            ManagedValue::Object(r),
        ) => {
            let def_id = types.resolve_type_token(*generic_type, metadata)?;
            if def_id == TypeId::LIST {
                let inner = type_args.first().unwrap_or(&ElementType::Object);
                let (_, items) = heap.list_items(r)?;
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    if opts.write_indented {
                        push_json_indent(out, depth + 1);
                    }
                    if let Err(outcome) = serialize_managed_value(
                        heap,
                        types,
                        reflection,
                        metadata,
                        inner,
                        *item,
                        opts,
                        out,
                        depth + 1,
                    )? {
                        return Ok(Err(outcome));
                    }
                }
                if opts.write_indented && !items.is_empty() {
                    push_json_indent(out, depth);
                }
                out.push(']');
                return Ok(Ok(()));
            }
            if def_id == TypeId::DICTIONARY {
                let val_ty = type_args.get(1).unwrap_or(&ElementType::Object);
                let entries = heap.dictionary_entries(r)?;
                out.push('{');
                for (idx, (k, v)) in entries.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    if opts.write_indented {
                        push_json_indent(out, depth + 1);
                    }
                    let key_str = match *k {
                        ManagedValue::Object(kr) => heap.get_string(kr)?,
                        _ => {
                            return Ok(Err(CoreLibOutcome::throw_with_message(
                                BuiltInExceptionKind::JsonException,
                                "Dictionary JSON serialization requires string keys.",
                            )));
                        }
                    };
                    push_escaped_json_string(key_str, out)?;
                    if opts.write_indented {
                        out.push_str(": ");
                    } else {
                        out.push(':');
                    }
                    if let Err(outcome) = serialize_managed_value(
                        heap,
                        types,
                        reflection,
                        metadata,
                        val_ty,
                        *v,
                        opts,
                        out,
                        depth + 1,
                    )? {
                        return Ok(Err(outcome));
                    }
                }
                if opts.write_indented && !entries.is_empty() {
                    push_json_indent(out, depth);
                }
                out.push('}');
                return Ok(Ok(()));
            }
            serialize_heap_object_dynamic(heap, types, reflection, metadata, r, opts, out, depth)
        }
        (
            ElementType::Object | ElementType::Class(_) | ElementType::ValueType(_),
            ManagedValue::Object(r),
        ) => serialize_heap_object_dynamic(heap, types, reflection, metadata, r, opts, out, depth),
        (_, ManagedValue::Bool(b)) => {
            out.push_str(if b { "true" } else { "false" });
            Ok(Ok(()))
        }
        (_, ManagedValue::I32(v)) => {
            out.push_str(&v.to_string());
            Ok(Ok(()))
        }
        (_, ManagedValue::I64(v)) => {
            out.push_str(&v.to_string());
            Ok(Ok(()))
        }
        (_, ManagedValue::F32(bits)) => {
            let v = f32::from_bits(bits);
            if !v.is_finite() {
                return Ok(Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::JsonException,
                    "JSON serialization does not allow non-finite Single values.",
                )));
            }
            out.push_str(&format_f32_invariant(v));
            Ok(Ok(()))
        }
        (_, ManagedValue::F64(bits)) => {
            let v = f64::from_bits(bits);
            if !v.is_finite() {
                return Ok(Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::JsonException,
                    "JSON serialization does not allow non-finite Double values.",
                )));
            }
            out.push_str(&format_f64_invariant(v));
            Ok(Ok(()))
        }
        (_, ManagedValue::Object(r)) => {
            serialize_heap_object_dynamic(heap, types, reflection, metadata, r, opts, out, depth)
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn serialize_heap_object_dynamic(
    heap: &GcHeap,
    types: &TypeTable,
    reflection: &ReflectionRegistry,
    metadata: &Metadata<'_>,
    obj_ref: GcRef,
    opts: JsonOptionsView,
    out: &mut String,
    depth: usize,
) -> Result<core::result::Result<(), CoreLibOutcome>> {
    match heap.get(obj_ref)? {
        HeapObject::String(s) => {
            push_escaped_json_string(s, out)?;
            Ok(Ok(()))
        }
        HeapObject::Decimal { lo, mid, hi, flags } => {
            out.push_str(&ForgeDecimal::from_raw(*lo, *mid, *hi, *flags).format_invariant());
            Ok(Ok(()))
        }
        HeapObject::Boxed { type_id, value } => {
            let elem = element_type_for_builtin_primitive(*type_id);
            serialize_managed_value(
                heap,
                types,
                reflection,
                metadata,
                &elem,
                *value,
                opts,
                out,
                depth + 1,
            )
        }
        HeapObject::Array {
            element_kind,
            elements,
        } => {
            let elem_ty = element_type_for_array_kind(*element_kind);
            out.push('[');
            let len = elements.len();
            for (idx, elem) in elements.iter_managed().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if opts.write_indented {
                    push_json_indent(out, depth + 1);
                }
                if let Err(outcome) = serialize_managed_value(
                    heap,
                    types,
                    reflection,
                    metadata,
                    &elem_ty,
                    elem,
                    opts,
                    out,
                    depth + 1,
                )? {
                    return Ok(Err(outcome));
                }
            }
            if opts.write_indented && len > 0 {
                push_json_indent(out, depth);
            }
            out.push(']');
            Ok(Ok(()))
        }
        HeapObject::List {
            type_id,
            element_kind,
            items,
        } => {
            let elem_ty = types
                .get(*type_id)
                .ok()
                .and_then(|d| d.generic_type_args.first().cloned())
                .unwrap_or_else(|| element_type_for_array_kind(*element_kind));
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if opts.write_indented {
                    push_json_indent(out, depth + 1);
                }
                if let Err(outcome) = serialize_managed_value(
                    heap,
                    types,
                    reflection,
                    metadata,
                    &elem_ty,
                    *item,
                    opts,
                    out,
                    depth + 1,
                )? {
                    return Ok(Err(outcome));
                }
            }
            if opts.write_indented && !items.is_empty() {
                push_json_indent(out, depth);
            }
            out.push(']');
            Ok(Ok(()))
        }
        HeapObject::Dictionary {
            type_id, entries, ..
        } => {
            let val_ty = types
                .get(*type_id)
                .ok()
                .and_then(|d| d.generic_type_args.get(1).cloned())
                .unwrap_or(ElementType::Object);
            out.push('{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if opts.write_indented {
                    push_json_indent(out, depth + 1);
                }
                let key_str = match *k {
                    ManagedValue::Object(kr) => heap.get_string(kr)?,
                    _ => {
                        return Ok(Err(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::JsonException,
                            "Dictionary JSON serialization requires string keys.",
                        )));
                    }
                };
                push_escaped_json_string(key_str, out)?;
                if opts.write_indented {
                    out.push_str(": ");
                } else {
                    out.push(':');
                }
                if let Err(outcome) = serialize_managed_value(
                    heap,
                    types,
                    reflection,
                    metadata,
                    &val_ty,
                    *v,
                    opts,
                    out,
                    depth + 1,
                )? {
                    return Ok(Err(outcome));
                }
            }
            if opts.write_indented && !entries.is_empty() {
                push_json_indent(out, depth);
            }
            out.push('}');
            Ok(Ok(()))
        }
        HeapObject::Instance { type_id, .. } => {
            let type_id = *type_id;
            let type_desc = types.get(type_id)?;
            let props = reflection.public_properties(type_id, types);

            out.push('{');
            let mut emitted = 0usize;
            for prop in props {
                let has_public_getter = prop
                    .getter_token
                    .and_then(|tok| types.method_descriptor(tok))
                    .is_some_and(|m| !m.is_static() && (m.flags & 0x0007) == 0x0006);
                if !has_public_getter {
                    continue;
                }
                let Some((wire_name, ignore_cond)) = resolve_json_property_policy(prop, opts)
                else {
                    continue;
                };
                let Some(slot) = prop.backing_field_slot else {
                    continue;
                };
                let Some(field_desc) = type_desc.instance_fields.get(slot) else {
                    continue;
                };
                let val = heap.get_field(obj_ref, slot)?;
                if (ignore_cond == JSON_IGNORE_WHEN_WRITING_NULL && val.is_null())
                    || (ignore_cond == JSON_IGNORE_WHEN_WRITING_DEFAULT
                        && is_default_managed_value(val))
                {
                    continue;
                }
                if emitted > 0 {
                    out.push(',');
                }
                if opts.write_indented {
                    push_json_indent(out, depth + 1);
                }
                emitted += 1;
                push_escaped_json_string(&wire_name, out)?;
                if opts.write_indented {
                    out.push_str(": ");
                } else {
                    out.push(':');
                }
                if let Err(outcome) = serialize_managed_value(
                    heap,
                    types,
                    reflection,
                    metadata,
                    &field_desc.field_type,
                    val,
                    opts,
                    out,
                    depth + 1,
                )? {
                    return Ok(Err(outcome));
                }
            }
            if opts.write_indented && emitted > 0 {
                push_json_indent(out, depth);
            }
            out.push('}');
            Ok(Ok(()))
        }
        other => Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::JsonException,
            format!(
                "Type '{}' is not supported by JsonSerializer.",
                other.runtime_type_id()
            ),
        ))),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn deserialize_into_element_type(
    heap: &mut GcHeap,
    types: &mut TypeTable,
    reflection: &ReflectionRegistry,
    metadata: &Metadata<'_>,
    target_type: &ElementType,
    json: &OrderedJson,
    opts: JsonOptionsView,
    depth: usize,
) -> Result<core::result::Result<ManagedValue, CoreLibOutcome>> {
    if depth > MAX_JSON_DEPTH {
        return Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::JsonException,
            "Maximum JSON deserialization depth exceeded.",
        )));
    }

    match target_type {
        ElementType::Boolean => match json {
            OrderedJson::Bool(b) => Ok(Ok(ManagedValue::Bool(*b))),
            _ => Ok(Err(json_type_mismatch("System.Boolean"))),
        },
        ElementType::I4 => match json_to_i64(json).and_then(|v| i32::try_from(v).ok()) {
            Some(v) => Ok(Ok(ManagedValue::I32(v))),
            None => Ok(Err(json_type_mismatch("System.Int32"))),
        },
        ElementType::I1 => match json_to_i64(json).and_then(|v| i8::try_from(v).ok()) {
            Some(v) => Ok(Ok(ManagedValue::I32(i32::from(v)))),
            None => Ok(Err(json_type_mismatch("System.SByte"))),
        },
        ElementType::U1 => match json_to_u64(json).and_then(|v| u8::try_from(v).ok()) {
            Some(v) => Ok(Ok(ManagedValue::I32(i32::from(v)))),
            None => Ok(Err(json_type_mismatch("System.Byte"))),
        },
        ElementType::I2 => match json_to_i64(json).and_then(|v| i16::try_from(v).ok()) {
            Some(v) => Ok(Ok(ManagedValue::I32(i32::from(v)))),
            None => Ok(Err(json_type_mismatch("System.Int16"))),
        },
        ElementType::U2 => match json_to_u64(json).and_then(|v| u16::try_from(v).ok()) {
            Some(v) => Ok(Ok(ManagedValue::I32(i32::from(v)))),
            None => Ok(Err(json_type_mismatch("System.UInt16"))),
        },
        ElementType::U4 => match json_to_u64(json).and_then(|v| u32::try_from(v).ok()) {
            Some(v) => Ok(Ok(ManagedValue::I32(v.cast_signed()))),
            None => Ok(Err(json_type_mismatch("System.UInt32"))),
        },
        ElementType::I8 | ElementType::IntPtr => match json_to_i64(json) {
            Some(v) => Ok(Ok(ManagedValue::I64(v))),
            None => Ok(Err(json_type_mismatch("System.Int64"))),
        },
        ElementType::U8 | ElementType::UIntPtr => match json_to_u64(json) {
            Some(v) => Ok(Ok(ManagedValue::I64(v.cast_signed()))),
            None => Ok(Err(json_type_mismatch("System.UInt64"))),
        },
        ElementType::R4 => match json_to_f64(json) {
            #[allow(clippy::cast_possible_truncation)]
            Some(v) => Ok(Ok(ManagedValue::from_f32(v as f32))),
            None => Ok(Err(json_type_mismatch("System.Single"))),
        },
        ElementType::R8 => match json_to_f64(json) {
            Some(v) => Ok(Ok(ManagedValue::from_f64(v))),
            None => Ok(Err(json_type_mismatch("System.Double"))),
        },
        ElementType::String => match json {
            OrderedJson::Null => Ok(Ok(ManagedValue::Null)),
            OrderedJson::String(s) => {
                let r = heap.alloc_string(s.as_str())?;
                Ok(Ok(ManagedValue::Object(r)))
            }
            _ => Ok(Err(json_type_mismatch("System.String"))),
        },
        ElementType::SzArray(inner) => match json {
            OrderedJson::Null => Ok(Ok(ManagedValue::Null)),
            OrderedJson::Array(items) => {
                let elem_kind = element_type_to_array_kind(inner, types, metadata)?;
                let mut managed_items = Vec::with_capacity(items.len());
                for item in items {
                    match deserialize_into_element_type(
                        heap,
                        types,
                        reflection,
                        metadata,
                        inner,
                        item,
                        opts,
                        depth + 1,
                    )? {
                        Ok(mv) => managed_items.push(mv),
                        Err(outcome) => return Ok(Err(outcome)),
                    }
                }
                let arr_ref = heap.alloc_array_with_elements(elem_kind, managed_items)?;
                Ok(Ok(ManagedValue::Object(arr_ref)))
            }
            _ => Ok(Err(json_type_mismatch("System.Array"))),
        },
        ElementType::GenericInst {
            generic_type,
            type_args,
            ..
        } => {
            if matches!(json, OrderedJson::Null) {
                return Ok(Ok(ManagedValue::Null));
            }
            let def_id = types.resolve_type_token(*generic_type, metadata)?;
            if def_id == TypeId::LIST {
                let OrderedJson::Array(items) = json else {
                    return Ok(Err(json_type_mismatch(
                        "System.Collections.Generic.List<T>",
                    )));
                };
                let inner = type_args.first().cloned().unwrap_or(ElementType::Object);
                let closed_id = types.instantiate_generic_type_by_id(
                    TypeId::LIST,
                    vec![inner.clone()],
                    metadata,
                )?;
                let elem_kind = element_type_to_array_kind(&inner, types, metadata)?;
                let list_ref = heap.alloc_list(closed_id, elem_kind, items.len())?;
                let mut deserialized = Vec::with_capacity(items.len());
                for item in items {
                    match deserialize_into_element_type(
                        heap,
                        types,
                        reflection,
                        metadata,
                        &inner,
                        item,
                        opts,
                        depth + 1,
                    )? {
                        Ok(mv) => deserialized.push(mv),
                        Err(outcome) => return Ok(Err(outcome)),
                    }
                }
                let (_, list_vec) = heap.list_items_mut(list_ref)?;
                *list_vec = deserialized;
                return Ok(Ok(ManagedValue::Object(list_ref)));
            }
            if def_id == TypeId::DICTIONARY {
                let OrderedJson::Object(pairs) = json else {
                    return Ok(Err(json_type_mismatch(
                        "System.Collections.Generic.Dictionary<TKey, TValue>",
                    )));
                };
                let key_ty = type_args.first().cloned().unwrap_or(ElementType::String);
                if key_ty != ElementType::String {
                    return Ok(Err(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::JsonException,
                        "Dictionary JSON deserialization requires string keys.",
                    )));
                }
                let val_ty = type_args.get(1).cloned().unwrap_or(ElementType::Object);
                let closed_id = types.instantiate_generic_type_by_id(
                    TypeId::DICTIONARY,
                    vec![key_ty, val_ty.clone()],
                    metadata,
                )?;
                let dict_ref = heap.alloc_dictionary(closed_id, pairs.len())?;
                let mut entries: Vec<(ManagedValue, ManagedValue)> =
                    Vec::with_capacity(pairs.len());
                for (k, v) in pairs {
                    let val_mv = match deserialize_into_element_type(
                        heap,
                        types,
                        reflection,
                        metadata,
                        &val_ty,
                        v,
                        opts,
                        depth + 1,
                    )? {
                        Ok(mv) => mv,
                        Err(outcome) => return Ok(Err(outcome)),
                    };
                    if let Some(existing) = entries.iter_mut().find(|(ek, _)| {
                        ek.as_gc_ref()
                            .and_then(|r| heap.get_string(r).ok())
                            .is_some_and(|s| s == k.as_str())
                    }) {
                        existing.1 = val_mv;
                    } else {
                        let key_ref = heap.alloc_string(k.as_str())?;
                        entries.push((ManagedValue::Object(key_ref), val_mv));
                    }
                }
                *heap.dictionary_entries_mut(dict_ref)? = entries;
                return Ok(Ok(ManagedValue::Object(dict_ref)));
            }
            let target_id = types.resolve_element_type_to_type_id(target_type, metadata)?;
            deserialize_poco(
                heap, types, reflection, metadata, target_id, json, opts, depth,
            )
        }
        ElementType::Class(tok) | ElementType::ValueType(tok) => {
            if matches!(json, OrderedJson::Null) {
                return Ok(Ok(ManagedValue::Null));
            }
            let target_id = types.resolve_type_token(*tok, metadata)?;
            if target_id == TypeId::DECIMAL {
                let text = match json {
                    OrderedJson::I64(v) => v.to_string(),
                    OrderedJson::U64(v) => v.to_string(),
                    OrderedJson::Float(v) => format_f64_invariant(*v),
                    _ => return Ok(Err(json_type_mismatch("System.Decimal"))),
                };
                return match ForgeDecimal::parse(&text) {
                    Ok(d) => {
                        let (lo, mid, hi, flags) = d.to_raw();
                        let r = heap.alloc_decimal(lo, mid, hi, flags)?;
                        Ok(Ok(ManagedValue::Object(r)))
                    }
                    Err(_) => Ok(Err(json_type_mismatch("System.Decimal"))),
                };
            }
            deserialize_poco(
                heap, types, reflection, metadata, target_id, json, opts, depth,
            )
        }
        ElementType::Object => match json {
            OrderedJson::Null => Ok(Ok(ManagedValue::Null)),
            OrderedJson::Bool(b) => {
                let r = heap.alloc_boxed(TypeId::BOOLEAN, ManagedValue::Bool(*b))?;
                Ok(Ok(ManagedValue::Object(r)))
            }
            OrderedJson::I64(v) => {
                let r = if let Ok(v32) = i32::try_from(*v) {
                    heap.alloc_boxed(TypeId::INT32, ManagedValue::I32(v32))?
                } else {
                    heap.alloc_boxed(TypeId::INT64, ManagedValue::I64(*v))?
                };
                Ok(Ok(ManagedValue::Object(r)))
            }
            OrderedJson::U64(v) => {
                let r = if let Ok(v32) = i32::try_from(*v) {
                    heap.alloc_boxed(TypeId::INT32, ManagedValue::I32(v32))?
                } else {
                    heap.alloc_boxed(TypeId::INT64, ManagedValue::I64(v.cast_signed()))?
                };
                Ok(Ok(ManagedValue::Object(r)))
            }
            OrderedJson::String(s) => {
                let r = heap.alloc_string(s.as_str())?;
                Ok(Ok(ManagedValue::Object(r)))
            }
            OrderedJson::Float(_) | OrderedJson::Array(_) | OrderedJson::Object(_) => {
                Ok(Err(json_type_mismatch("System.Object")))
            }
        },
        other => Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::JsonException,
            format!("Deserialization to type {other:?} is not supported."),
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn deserialize_poco(
    heap: &mut GcHeap,
    types: &mut TypeTable,
    reflection: &ReflectionRegistry,
    metadata: &Metadata<'_>,
    target_id: TypeId,
    json: &OrderedJson,
    opts: JsonOptionsView,
    depth: usize,
) -> Result<core::result::Result<ManagedValue, CoreLibOutcome>> {
    let OrderedJson::Object(pairs) = json else {
        let name = types
            .get(target_id)
            .map_or("Object", |d| d.full_name.as_str());
        return Ok(Err(json_type_mismatch(name)));
    };

    let default_fields = types.default_instance_fields(target_id)?;
    let obj_ref = heap.alloc_instance(target_id, default_fields)?;

    // Snapshot property -> (wire_name, slot, field_type) mappings before mutating `types` during recursion.
    let prop_map: Vec<(String, usize, ElementType)> = {
        let desc = types.get(target_id)?;
        reflection
            .public_properties(target_id, types)
            .into_iter()
            .filter_map(|prop| {
                let has_writable_setter = prop
                    .setter_token
                    .and_then(|tok| types.method_descriptor(tok))
                    .is_some_and(|m| !m.is_static());
                if !has_writable_setter {
                    return None;
                }
                let (wire_name, _) = resolve_json_property_policy(prop, opts)?;
                let slot = prop.backing_field_slot?;
                let field_ty = desc.instance_fields.get(slot)?.field_type.clone();
                Some((wire_name, slot, field_ty))
            })
            .collect()
    };

    for (key, val_json) in pairs {
        let matched = prop_map
            .iter()
            .find(|(name, _, _)| name == key)
            .or_else(|| {
                if opts.property_name_case_insensitive {
                    prop_map.iter().find(|(name, _, _)| {
                        name.eq_ignore_ascii_case(key) || name.to_lowercase() == key.to_lowercase()
                    })
                } else {
                    None
                }
            });
        if let Some((_, slot, field_ty)) = matched {
            let mv = match deserialize_into_element_type(
                heap,
                types,
                reflection,
                metadata,
                field_ty,
                val_json,
                opts,
                depth + 1,
            )? {
                Ok(mv) => mv,
                Err(outcome) => return Ok(Err(outcome)),
            };
            heap.set_field(obj_ref, *slot, mv)?;
        }
    }

    Ok(Ok(ManagedValue::Object(obj_ref)))
}

/// Escapes a string matching `.NET 10` `System.Text.Json` default `JavaScriptEncoder.Default`
/// semantics (escaping `"`, `<`, `>`, `&`, `'`, `+`, and backtick as `\uXXXX` while using
/// standard `\\`, `\n`, `\r`, `\t`, `\b`, `\f` escapes).
pub(crate) fn push_escaped_json_string(s: &str, out: &mut String) -> Result<()> {
    // Validate and escape control/JSON characters through serde_json first, then normalize
    // the HTML/JS-sensitive characters that .NET 10's default encoder emits as `\u00XX`.
    let base = serde_json::to_string(s).map_err(|err| {
        ForgeError::runtime(570, "failed serializing JSON string").with_source(err)
    })?;
    let inner = base
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(&base);

    out.push('"');
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some('"') => out.push_str("\\u0022"),
                Some(next) => {
                    out.push('\\');
                    out.push(next);
                }
                None => out.push('\\'),
            },
            '<' => out.push_str("\\u003C"),
            '>' => out.push_str("\\u003E"),
            '&' => out.push_str("\\u0026"),
            '\'' => out.push_str("\\u0027"),
            '+' => out.push_str("\\u002B"),
            '`' => out.push_str("\\u0060"),
            other => out.push(other),
        }
    }
    out.push('"');
    Ok(())
}

fn json_to_i64(json: &OrderedJson) -> Option<i64> {
    match *json {
        OrderedJson::I64(v) => Some(v),
        OrderedJson::U64(v) => i64::try_from(v).ok(),
        _ => None,
    }
}

fn json_to_u64(json: &OrderedJson) -> Option<u64> {
    match *json {
        OrderedJson::U64(v) => Some(v),
        OrderedJson::I64(v) => u64::try_from(v).ok(),
        _ => None,
    }
}

#[allow(clippy::cast_precision_loss)]
fn json_to_f64(json: &OrderedJson) -> Option<f64> {
    match *json {
        OrderedJson::Float(v) => Some(v),
        OrderedJson::I64(v) => Some(v as f64),
        OrderedJson::U64(v) => Some(v as f64),
        _ => None,
    }
}

fn json_type_mismatch(target_name: &str) -> CoreLibOutcome {
    CoreLibOutcome::throw_with_message(
        BuiltInExceptionKind::JsonException,
        format!("The JSON value could not be converted to {target_name}."),
    )
}

const fn element_type_for_builtin_primitive(type_id: TypeId) -> ElementType {
    match type_id {
        TypeId::BOOLEAN => ElementType::Boolean,
        TypeId::CHAR => ElementType::Char,
        TypeId::SBYTE => ElementType::I1,
        TypeId::BYTE => ElementType::U1,
        TypeId::INT16 => ElementType::I2,
        TypeId::UINT16 => ElementType::U2,
        TypeId::INT32 => ElementType::I4,
        TypeId::UINT32 => ElementType::U4,
        TypeId::INT64 => ElementType::I8,
        TypeId::UINT64 => ElementType::U8,
        TypeId::INT_PTR => ElementType::IntPtr,
        TypeId::UINT_PTR => ElementType::UIntPtr,
        TypeId::SINGLE => ElementType::R4,
        TypeId::DOUBLE => ElementType::R8,
        _ => ElementType::Object,
    }
}

const fn element_type_for_array_kind(kind: ArrayElementKind) -> ElementType {
    match kind {
        ArrayElementKind::Bool => ElementType::Boolean,
        ArrayElementKind::U8 => ElementType::U1,
        ArrayElementKind::U16 => ElementType::U2,
        ArrayElementKind::I32 => ElementType::I4,
        ArrayElementKind::I64 => ElementType::I8,
        ArrayElementKind::F32 => ElementType::R4,
        ArrayElementKind::F64 => ElementType::R8,
        ArrayElementKind::String => ElementType::String,
        ArrayElementKind::Object(_) => ElementType::Object,
    }
}

fn element_type_to_array_kind(
    elem_ty: &ElementType,
    types: &mut TypeTable,
    metadata: &Metadata<'_>,
) -> Result<ArrayElementKind> {
    match elem_ty {
        ElementType::Boolean => Ok(ArrayElementKind::Bool),
        ElementType::U1 => Ok(ArrayElementKind::U8),
        ElementType::Char | ElementType::U2 => Ok(ArrayElementKind::U16),
        ElementType::I1 | ElementType::I2 | ElementType::I4 | ElementType::U4 => {
            Ok(ArrayElementKind::I32)
        }
        ElementType::I8 | ElementType::U8 | ElementType::IntPtr | ElementType::UIntPtr => {
            Ok(ArrayElementKind::I64)
        }
        ElementType::R4 => Ok(ArrayElementKind::F32),
        ElementType::R8 => Ok(ArrayElementKind::F64),
        ElementType::String => Ok(ArrayElementKind::String),
        ElementType::Object => Ok(ArrayElementKind::Object(TypeId::OBJECT)),
        ElementType::SzArray(_) => Ok(ArrayElementKind::Object(TypeId::ARRAY)),
        ElementType::Class(_) | ElementType::ValueType(_) | ElementType::GenericInst { .. } => {
            let id = types.resolve_element_type_to_type_id(elem_ty, metadata)?;
            Ok(ArrayElementKind::Object(id))
        }
        other => Err(ForgeError::runtime(
            546,
            format!("unsupported JSON array element type {other:?}"),
        )),
    }
}

// ============================================================================
// Pure-Safe RFC 8259 DOM Parser (`System.Text.Json.JsonDocument` / `JsonElement`)
// ============================================================================

struct DomParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    nodes: Vec<JsonDomNode>,
}

impl<'a> DomParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            nodes: Vec::new(),
        }
    }

    fn parse_document(mut self) -> core::result::Result<(Vec<JsonDomNode>, usize), String> {
        self.skip_ws();
        let root = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!(
                "Unexpected trailing token at byte offset {}.",
                self.pos
            ));
        }
        Ok((self.nodes, root))
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> core::result::Result<usize, String> {
        if depth > MAX_JSON_DEPTH {
            return Err(String::from("Maximum JSON depth exceeded."));
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(String::from("Unexpected end of JSON input."));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => {
                let start = self.pos;
                let value = self.parse_string_raw()?;
                let raw = self.src[start..self.pos].to_owned();
                let idx = self.nodes.len();
                self.nodes.push(JsonDomNode::String { value, raw });
                Ok(idx)
            }
            b't' => {
                self.expect_literal(b"true")?;
                let idx = self.nodes.len();
                self.nodes.push(JsonDomNode::True);
                Ok(idx)
            }
            b'f' => {
                self.expect_literal(b"false")?;
                let idx = self.nodes.len();
                self.nodes.push(JsonDomNode::False);
                Ok(idx)
            }
            b'n' => {
                self.expect_literal(b"null")?;
                let idx = self.nodes.len();
                self.nodes.push(JsonDomNode::Null);
                Ok(idx)
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!(
                "Unexpected character 0x{other:02X} at byte offset {}.",
                self.pos
            )),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> core::result::Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("Invalid JSON token at byte offset {}.", self.pos))
        }
    }

    fn parse_object(&mut self, depth: usize) -> core::result::Result<usize, String> {
        let start = self.pos;
        self.pos += 1; // consume '{'
        let mut properties = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            let raw = self.src[start..self.pos].to_owned();
            let idx = self.nodes.len();
            self.nodes.push(JsonDomNode::Object { properties, raw });
            return Ok(idx);
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!(
                    "Expected property name string at byte offset {}.",
                    self.pos
                ));
            }
            let name = self.parse_string_raw()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("Expected ':' at byte offset {}.", self.pos));
            }
            self.pos += 1;
            let val_idx = self.parse_value(depth)?;
            properties.push((name, val_idx));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(format!(
                        "Expected ',' or '}}' in JSON object at byte offset {}.",
                        self.pos
                    ));
                }
            }
        }
        let raw = self.src[start..self.pos].to_owned();
        let idx = self.nodes.len();
        self.nodes.push(JsonDomNode::Object { properties, raw });
        Ok(idx)
    }

    fn parse_array(&mut self, depth: usize) -> core::result::Result<usize, String> {
        let start = self.pos;
        self.pos += 1; // consume '['
        let mut elements = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            let raw = self.src[start..self.pos].to_owned();
            let idx = self.nodes.len();
            self.nodes.push(JsonDomNode::Array { elements, raw });
            return Ok(idx);
        }
        loop {
            let elem_idx = self.parse_value(depth)?;
            elements.push(elem_idx);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(format!(
                        "Expected ',' or ']' in JSON array at byte offset {}.",
                        self.pos
                    ));
                }
            }
        }
        let raw = self.src[start..self.pos].to_owned();
        let idx = self.nodes.len();
        self.nodes.push(JsonDomNode::Array { elements, raw });
        Ok(idx)
    }

    fn parse_string_raw(&mut self) -> core::result::Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("Expected '\"' at byte offset {}.", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(esc) = self.peek() else {
                        return Err(String::from("Unterminated escape sequence in JSON string."));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate must be followed by `\uXXXX` low surrogate.
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(String::from(
                                        "Invalid unpaired high surrogate in JSON string.",
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(String::from(
                                        "Invalid low surrogate in JSON string.",
                                    ));
                                }
                                let cp = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| String::from("Invalid Unicode scalar value."))?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(String::from(
                                    "Unexpected unpaired low surrogate in JSON string.",
                                ));
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or_else(|| String::from("Invalid Unicode escape."))?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(format!(
                                "Invalid JSON escape character at byte offset {}.",
                                self.pos
                            ));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(format!(
                        "Unescaped control character 0x{b:02X} in JSON string at byte offset {}.",
                        self.pos
                    ));
                }
                _ => {
                    let ch = self.src[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| String::from("Invalid UTF-8 in JSON string."))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(String::from("Unterminated JSON string."))
    }

    fn parse_hex4(&mut self) -> core::result::Result<u16, String> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(String::from("Truncated \\uXXXX escape in JSON string."));
        };
        let mut val = 0u16;
        for &b in slice {
            let nibble = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(String::from("Invalid hex digit in \\uXXXX escape.")),
            };
            val = (val << 4) | nibble;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> core::result::Result<usize, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!(
                        "Leading zeros are not allowed in JSON numbers at byte offset {}.",
                        self.pos
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(format!("Invalid JSON number at byte offset {}.", self.pos));
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!(
                    "Expected fractional digit in JSON number at byte offset {}.",
                    self.pos
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!(
                    "Expected exponent digit in JSON number at byte offset {}.",
                    self.pos
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = self.src[start..self.pos].to_owned();
        let idx = self.nodes.len();
        self.nodes.push(JsonDomNode::Number { raw });
        Ok(idx)
    }
}

/// Parses a JSON string into a `(nodes, root_index)` DOM arena using strict RFC 8259 rules.
pub(crate) fn parse_json_dom(
    json: &str,
) -> core::result::Result<(Vec<JsonDomNode>, usize), String> {
    DomParser::new(json).parse_document()
}

/// Returns the `.NET` `System.Text.Json.JsonValueKind` numeric value for `node`.
const fn dom_node_value_kind(node: &JsonDomNode) -> i32 {
    match node {
        JsonDomNode::Undefined => 0,
        JsonDomNode::Object { .. } => 1,
        JsonDomNode::Array { .. } => 2,
        JsonDomNode::String { .. } => 3,
        JsonDomNode::Number { .. } => 4,
        JsonDomNode::True => 5,
        JsonDomNode::False => 6,
        JsonDomNode::Null => 7,
    }
}

fn dom_node_raw_text(node: &JsonDomNode) -> &str {
    match node {
        JsonDomNode::Undefined => "",
        JsonDomNode::Null => "null",
        JsonDomNode::True => "true",
        JsonDomNode::False => "false",
        JsonDomNode::Number { raw }
        | JsonDomNode::String { raw, .. }
        | JsonDomNode::Array { raw, .. }
        | JsonDomNode::Object { raw, .. } => raw.as_str(),
    }
}

pub(crate) fn format_json_element_to_string(
    heap: &GcHeap,
    doc: Option<GcRef>,
    node_index: usize,
) -> String {
    let Some(doc_ref) = doc else {
        return String::new();
    };
    let Ok(HeapObject::JsonDocument {
        nodes, disposed, ..
    }) = heap.get(doc_ref)
    else {
        return String::new();
    };
    if *disposed {
        return String::new();
    }
    match nodes.get(node_index) {
        None | Some(JsonDomNode::Undefined | JsonDomNode::Null) => String::new(),
        Some(JsonDomNode::True) => String::from("True"),
        Some(JsonDomNode::False) => String::from("False"),
        Some(JsonDomNode::String { value, .. }) => value.clone(),
        Some(
            JsonDomNode::Number { raw }
            | JsonDomNode::Array { raw, .. }
            | JsonDomNode::Object { raw, .. },
        ) => raw.clone(),
    }
}

fn resolve_json_element_node<'a>(
    ctx: &'a CoreLibContext<'_>,
    receiver: CoreValue,
) -> Result<core::result::Result<(Option<GcRef>, &'a JsonDomNode), CoreLibOutcome>> {
    let resolved = match receiver {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let (doc_opt, node_index) = match resolved {
        CoreValue::Null => (None, 0),
        CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
            HeapObject::JsonElement { doc, node_index } => (*doc, *node_index),
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!(
                        "expected System.Text.Json.JsonElement, found {}",
                        other.runtime_type_id()
                    ),
                ));
            }
        },
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("expected System.Text.Json.JsonElement, found {other}"),
            ));
        }
    };

    let Some(doc_ref) = doc_opt else {
        return Ok(Ok((None, &JsonDomNode::Undefined)));
    };
    match ctx.heap.get(doc_ref)? {
        HeapObject::JsonDocument {
            nodes, disposed, ..
        } => {
            if *disposed {
                return Ok(Err(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                )));
            }
            let node = nodes.get(node_index).unwrap_or(&JsonDomNode::Undefined);
            Ok(Ok((Some(doc_ref), node)))
        }
        other => Err(ForgeError::runtime(
            506,
            format!(
                "expected owning JsonDocument, found {}",
                other.runtime_type_id()
            ),
        )),
    }
}

// ============================================================================
// CoreLib Dispatch: JsonDocument, JsonElement, JsonProperty, Enumerators
// ============================================================================

pub(crate) fn dispatch_json_document_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("Parse", [ElementType::String] | [ElementType::String, _]) => {
            let CoreValue::ObjectRef(str_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'json')",
                ));
            };
            let json_text = ctx.heap.get_string(str_ref)?.to_owned();
            match parse_json_dom(&json_text) {
                Ok((nodes, root)) => {
                    ctx.maybe_gc(&roots)?;
                    let doc_ref = ctx.heap.alloc_json_document(nodes, root)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        doc_ref,
                    ))))
                }
                Err(msg) => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::JsonException,
                    msg,
                )),
            }
        }
        ("Parse", [ElementType::Class(_)] | [ElementType::Class(_), _]) => {
            let CoreValue::ObjectRef(stream_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'utf8Json')",
                ));
            };
            let bytes = match ctx.heap.get_mut(stream_ref)? {
                HeapObject::MemoryStream {
                    buffer,
                    position,
                    closed,
                    ..
                } => {
                    if *closed {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    }
                    let start = (*position).min(buffer.len());
                    let slice = buffer[start..].to_vec();
                    *position = buffer.len();
                    slice
                }
                _ => return Ok(CoreLibOutcome::NotHandled),
            };
            let Ok(json_text) = String::from_utf8(bytes) else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::JsonException,
                    "Invalid UTF-8 byte sequence in JSON stream.",
                ));
            };
            let trimmed = json_text.strip_prefix('\u{FEFF}').unwrap_or(&json_text);
            match parse_json_dom(trimmed) {
                Ok((nodes, root)) => {
                    ctx.maybe_gc(&roots)?;
                    let doc_ref = ctx.heap.alloc_json_document(nodes, root)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        doc_ref,
                    ))))
                }
                Err(msg) => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::JsonException,
                    msg,
                )),
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_json_document_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(doc_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("JsonDocument::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);
    match (method_name, sig.params.as_slice()) {
        ("get_RootElement", []) => {
            let root = match ctx.heap.get(doc_ref)? {
                HeapObject::JsonDocument { root, disposed, .. } => {
                    if *disposed {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    }
                    *root
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected JsonDocument, found {}", other.runtime_type_id()),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let elem_ref = ctx.heap.alloc_json_element(Some(doc_ref), root)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                elem_ref,
            ))))
        }
        ("Dispose", []) => {
            if let HeapObject::JsonDocument { disposed, .. } = ctx.heap.get_mut(doc_ref)? {
                *disposed = true;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_json_element_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);
    let (doc_opt, node_cloned) = match resolve_json_element_node(ctx, receiver)? {
        Ok((d, n)) => (d, n.clone()),
        Err(thrown) => return Ok(thrown),
    };

    match (method_name, sig.params.as_slice()) {
        ("get_ValueKind", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
            dom_node_value_kind(&node_cloned),
        )))),
        ("GetProperty", [ElementType::String]) => {
            let CoreValue::ObjectRef(name_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'propertyName')",
                ));
            };
            let prop_name = ctx.heap.get_string(name_ref)?.to_owned();
            let JsonDomNode::Object { properties, .. } = &node_cloned else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The requested operation requires an element of type 'Object'.",
                ));
            };
            let Some(&(_, val_idx)) = properties.iter().rev().find(|(k, _)| k == &prop_name) else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::KeyNotFoundException,
                    format!("The given key '{prop_name}' was not present in the JSON object."),
                ));
            };
            ctx.maybe_gc(&roots)?;
            let elem_ref = ctx.heap.alloc_json_element(doc_opt, val_idx)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                elem_ref,
            ))))
        }
        ("TryGetProperty", [ElementType::String, ElementType::ByRef(_)]) => {
            let CoreValue::ObjectRef(name_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'propertyName')",
                ));
            };
            let out_target =
                require_arg(args, 1)?.expect_byref("JsonElement.TryGetProperty out")?;
            let prop_name = ctx.heap.get_string(name_ref)?.to_owned();
            let JsonDomNode::Object { properties, .. } = &node_cloned else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The requested operation requires an element of type 'Object'.",
                ));
            };
            if let Some(&(_, val_idx)) = properties.iter().rev().find(|(k, _)| k == &prop_name) {
                ctx.maybe_gc(&roots)?;
                let elem_ref = ctx.heap.alloc_json_element(doc_opt, val_idx)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(elem_ref))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                ctx.maybe_gc(&roots)?;
                let undef_ref = ctx.heap.alloc_json_element(None, 0)?;
                ctx.store_byref(out_target, CoreValue::ObjectRef(undef_ref))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("GetString", []) => match &node_cloned {
            JsonDomNode::Null => Ok(CoreLibOutcome::Returned(Some(CoreValue::Null))),
            JsonDomNode::String { value, .. } => {
                ctx.maybe_gc(&roots)?;
                let s = ctx.heap.alloc_string(value.as_str())?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
            }
            _ => Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::InvalidOperationException,
                "The requested operation requires an element of type 'String'.",
            )),
        },
        ("GetInt32", []) => match &node_cloned {
            JsonDomNode::Number { raw } => match raw.parse::<i32>() {
                Ok(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(v)))),
                Err(_) => Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException)),
            },
            _ => Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::InvalidOperationException,
                "The requested operation requires an element of type 'Number'.",
            )),
        },
        ("TryGetInt32", [ElementType::ByRef(_)]) => {
            let out_target = require_arg(args, 0)?.expect_byref("JsonElement.TryGetInt32 out")?;
            match &node_cloned {
                JsonDomNode::Number { raw } => {
                    if let Ok(v) = raw.parse::<i32>() {
                        ctx.store_byref(out_target, CoreValue::I32(v))?;
                        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
                    } else {
                        ctx.store_byref(out_target, CoreValue::I32(0))?;
                        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
                    }
                }
                _ => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The requested operation requires an element of type 'Number'.",
                )),
            }
        }
        ("GetUInt32", []) => match &node_cloned {
            JsonDomNode::Number { raw } => match raw.parse::<u32>() {
                Ok(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                    v.cast_signed(),
                )))),
                Err(_) => Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException)),
            },
            _ => Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::InvalidOperationException,
                "The requested operation requires an element of type 'Number'.",
            )),
        },
        ("GetInt64", []) => match &node_cloned {
            JsonDomNode::Number { raw } => match raw.parse::<i64>() {
                Ok(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(v)))),
                Err(_) => Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException)),
            },
            _ => Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::InvalidOperationException,
                "The requested operation requires an element of type 'Number'.",
            )),
        },
        ("TryGetInt64", [ElementType::ByRef(_)]) => {
            let out_target = require_arg(args, 0)?.expect_byref("JsonElement.TryGetInt64 out")?;
            match &node_cloned {
                JsonDomNode::Number { raw } => {
                    if let Ok(v) = raw.parse::<i64>() {
                        ctx.store_byref(out_target, CoreValue::I64(v))?;
                        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
                    } else {
                        ctx.store_byref(out_target, CoreValue::I64(0))?;
                        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
                    }
                }
                _ => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The requested operation requires an element of type 'Number'.",
                )),
            }
        }
        ("GetUInt64", []) => match &node_cloned {
            JsonDomNode::Number { raw } => match raw.parse::<u64>() {
                Ok(v) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(
                    v.cast_signed(),
                )))),
                Err(_) => Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException)),
            },
            _ => Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::InvalidOperationException,
                "The requested operation requires an element of type 'Number'.",
            )),
        },
        ("GetDouble", []) => match &node_cloned {
            JsonDomNode::Number { raw } => match raw.parse::<f64>() {
                Ok(v) if v.is_finite() => {
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(v))))
                }
                _ => Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException)),
            },
            _ => Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::InvalidOperationException,
                "The requested operation requires an element of type 'Number'.",
            )),
        },
        ("TryGetDouble", [ElementType::ByRef(_)]) => {
            let out_target = require_arg(args, 0)?.expect_byref("JsonElement.TryGetDouble out")?;
            match &node_cloned {
                JsonDomNode::Number { raw } => match raw.parse::<f64>() {
                    Ok(v) if v.is_finite() => {
                        ctx.store_byref(out_target, CoreValue::from_f64(v))?;
                        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
                    }
                    _ => {
                        ctx.store_byref(out_target, CoreValue::from_f64(0.0))?;
                        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
                    }
                },
                _ => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The requested operation requires an element of type 'Number'.",
                )),
            }
        }
        ("GetSingle", []) => match &node_cloned {
            JsonDomNode::Number { raw } => match raw.parse::<f32>() {
                Ok(v) if v.is_finite() => {
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(v))))
                }
                _ => Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException)),
            },
            _ => Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::InvalidOperationException,
                "The requested operation requires an element of type 'Number'.",
            )),
        },
        ("GetDecimal", []) => match &node_cloned {
            JsonDomNode::Number { raw } => match ForgeDecimal::parse(raw) {
                Ok(d) => {
                    ctx.maybe_gc(&roots)?;
                    let (lo, mid, hi, flags) = d.to_raw();
                    let r = ctx.heap.alloc_decimal(lo, mid, hi, flags)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            },
            _ => Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::InvalidOperationException,
                "The requested operation requires an element of type 'Number'.",
            )),
        },
        ("GetBoolean", []) => match &node_cloned {
            JsonDomNode::True => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1)))),
            JsonDomNode::False => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0)))),
            _ => Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::InvalidOperationException,
                "The requested operation requires an element of type 'True' or 'False'.",
            )),
        },
        ("GetArrayLength", []) => match &node_cloned {
            JsonDomNode::Array { elements, .. } => {
                let len = i32::try_from(elements.len())
                    .map_err(|_| ForgeError::runtime(541, "JSON array length exceeds int32"))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(len))))
            }
            _ => Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::InvalidOperationException,
                "The requested operation requires an element of type 'Array'.",
            )),
        },
        ("get_Item", [ElementType::I4]) => {
            let idx_raw = require_arg(args, 0)?.expect_i32("JsonElement.get_Item(int)")?;
            let JsonDomNode::Array { elements, .. } = &node_cloned else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The requested operation requires an element of type 'Array'.",
                ));
            };
            let Ok(idx) = usize::try_from(idx_raw) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            let Some(&elem_node_idx) = elements.get(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let elem_ref = ctx.heap.alloc_json_element(doc_opt, elem_node_idx)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                elem_ref,
            ))))
        }
        ("EnumerateArray", []) => {
            let JsonDomNode::Array { elements, .. } = &node_cloned else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The requested operation requires an element of type 'Array'.",
                ));
            };
            ctx.maybe_gc(&roots)?;
            let enum_ref = ctx
                .heap
                .alloc_json_array_enumerator(doc_opt, elements.clone())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                enum_ref,
            ))))
        }
        ("EnumerateObject", []) => {
            let JsonDomNode::Object { properties, .. } = &node_cloned else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "The requested operation requires an element of type 'Object'.",
                ));
            };
            ctx.maybe_gc(&roots)?;
            let enum_ref = ctx
                .heap
                .alloc_json_object_enumerator(doc_opt, properties.clone())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                enum_ref,
            ))))
        }
        ("GetRawText", []) => {
            if matches!(node_cloned, JsonDomNode::Undefined) {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Cannot get raw text from an undefined JsonElement.",
                ));
            }
            let raw = dom_node_raw_text(&node_cloned).to_owned();
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(raw)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("ValueEquals", [ElementType::String]) => {
            let rhs = match require_arg(args, 0)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(s) => Some(ctx.heap.get_string(s)?.to_owned()),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("JsonElement.ValueEquals expected string, found {other}"),
                    ));
                }
            };
            let eq = match (&node_cloned, rhs) {
                (JsonDomNode::Null, None) => true,
                (JsonDomNode::String { value, .. }, Some(r)) => value == &r,
                (JsonDomNode::String { .. }, None) => false,
                _ => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::InvalidOperationException,
                        "The requested operation requires an element of type 'String'.",
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("Clone", []) => {
            let resolved = match receiver {
                CoreValue::ByRef(target) => ctx.load_byref(target)?,
                other => other,
            };
            if let CoreValue::ObjectRef(r) = resolved {
                let (d, idx) = match ctx.heap.get(r)? {
                    HeapObject::JsonElement { doc, node_index } => (*doc, *node_index),
                    _ => (None, 0),
                };
                ctx.maybe_gc(&roots)?;
                let copy = ctx.heap.alloc_json_element(d, idx)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(copy))))
            } else {
                ctx.maybe_gc(&roots)?;
                let copy = ctx.heap.alloc_json_element(None, 0)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(copy))))
            }
        }
        ("ToString", []) => {
            let text = match &node_cloned {
                JsonDomNode::Undefined | JsonDomNode::Null => String::new(),
                JsonDomNode::True => String::from("True"),
                JsonDomNode::False => String::from("False"),
                JsonDomNode::String { value, .. } => value.clone(),
                JsonDomNode::Number { raw }
                | JsonDomNode::Array { raw, .. }
                | JsonDomNode::Object { raw, .. } => raw.clone(),
            };
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_json_property_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let resolved = match receiver {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let roots = collect_roots(Some(receiver), args);
    let (doc_opt, name, value_index) = match resolved {
        CoreValue::Null => (None, String::new(), 0),
        CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
            HeapObject::JsonProperty {
                doc,
                name,
                value_index,
            } => (*doc, name.clone(), *value_index),
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!(
                        "expected System.Text.Json.JsonProperty, found {}",
                        other.runtime_type_id()
                    ),
                ));
            }
        },
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("expected JsonProperty, found {other}"),
            ));
        }
    };

    match (method_name, sig.params.as_slice()) {
        ("get_Name", []) => {
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("get_Value", []) => {
            ctx.maybe_gc(&roots)?;
            let elem = ctx.heap.alloc_json_element(doc_opt, value_index)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(elem))))
        }
        ("NameEquals", [ElementType::String]) => {
            let rhs = match require_arg(args, 0)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(s) => Some(ctx.heap.get_string(s)?.to_owned()),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("JsonProperty.NameEquals expected string, found {other}"),
                    ));
                }
            };
            let eq = rhs.is_some_and(|r| r == name);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("ToString", []) => {
            let raw_val = doc_opt
                .and_then(|d| ctx.heap.get(d).ok())
                .and_then(|obj| match obj {
                    HeapObject::JsonDocument {
                        nodes, disposed, ..
                    } if !disposed => nodes.get(value_index).map(dom_node_raw_text),
                    _ => None,
                })
                .unwrap_or("")
                .to_owned();
            let text = format!("\"{name}\":{raw_val}");
            ctx.maybe_gc(&roots)?;
            let s = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_json_array_enumerator_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let resolved = match receiver {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let roots = collect_roots(Some(receiver), &[]);
    let CoreValue::ObjectRef(enum_ref) = resolved else {
        if resolved == CoreValue::Null {
            return match method_name {
                "MoveNext" => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0)))),
                "Dispose" | "Reset" => Ok(CoreLibOutcome::Returned(None)),
                "GetEnumerator" => {
                    let e = ctx.heap.alloc_json_array_enumerator(None, Vec::new())?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(e))))
                }
                "get_Current" => {
                    let e = ctx.heap.alloc_json_element(None, 0)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(e))))
                }
                _ => Ok(CoreLibOutcome::NotHandled),
            };
        }
        return Err(ForgeError::runtime(
            509,
            format!("JsonElement.ArrayEnumerator::{method_name} expected enumerator"),
        ));
    };

    match (method_name, sig.params.len()) {
        ("GetEnumerator", 0) => {
            let (doc, elements) = match ctx.heap.get(enum_ref)? {
                HeapObject::JsonArrayEnumerator { doc, elements, .. } => (*doc, elements.clone()),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected JsonArrayEnumerator, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let copy = ctx.heap.alloc_json_array_enumerator(doc, elements)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(copy))))
        }
        ("MoveNext", 0) => match ctx.heap.get_mut(enum_ref)? {
            HeapObject::JsonArrayEnumerator {
                elements, cursor, ..
            } => {
                let next = *cursor + 1;
                let len_i = isize::try_from(elements.len()).unwrap_or(isize::MAX);
                if next < len_i {
                    *cursor = next;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
                } else {
                    *cursor = len_i;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
                }
            }
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "expected JsonArrayEnumerator, found {}",
                    other.runtime_type_id()
                ),
            )),
        },
        ("get_Current", 0) => {
            let (doc, node_opt) = match ctx.heap.get(enum_ref)? {
                HeapObject::JsonArrayEnumerator {
                    doc,
                    elements,
                    cursor,
                } => {
                    let idx = usize::try_from(*cursor).ok();
                    (*doc, idx.and_then(|i| elements.get(i).copied()))
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected JsonArrayEnumerator, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let elem = match node_opt {
                Some(idx) => ctx.heap.alloc_json_element(doc, idx)?,
                None => ctx.heap.alloc_json_element(None, 0)?,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(elem))))
        }
        ("Reset", 0) => {
            if let HeapObject::JsonArrayEnumerator { cursor, .. } = ctx.heap.get_mut(enum_ref)? {
                *cursor = -1;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Dispose", 0) => Ok(CoreLibOutcome::Returned(None)),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_json_object_enumerator_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let resolved = match receiver {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let roots = collect_roots(Some(receiver), &[]);
    let CoreValue::ObjectRef(enum_ref) = resolved else {
        if resolved == CoreValue::Null {
            return match method_name {
                "MoveNext" => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0)))),
                "Dispose" | "Reset" => Ok(CoreLibOutcome::Returned(None)),
                "GetEnumerator" => {
                    let e = ctx.heap.alloc_json_object_enumerator(None, Vec::new())?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(e))))
                }
                "get_Current" => {
                    let p = ctx.heap.alloc_json_property(None, String::new(), 0)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(p))))
                }
                _ => Ok(CoreLibOutcome::NotHandled),
            };
        }
        return Err(ForgeError::runtime(
            509,
            format!("JsonElement.ObjectEnumerator::{method_name} expected enumerator"),
        ));
    };

    match (method_name, sig.params.len()) {
        ("GetEnumerator", 0) => {
            let (doc, properties) = match ctx.heap.get(enum_ref)? {
                HeapObject::JsonObjectEnumerator {
                    doc, properties, ..
                } => (*doc, properties.clone()),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected JsonObjectEnumerator, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let copy = ctx.heap.alloc_json_object_enumerator(doc, properties)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(copy))))
        }
        ("MoveNext", 0) => match ctx.heap.get_mut(enum_ref)? {
            HeapObject::JsonObjectEnumerator {
                properties, cursor, ..
            } => {
                let next = *cursor + 1;
                let len_i = isize::try_from(properties.len()).unwrap_or(isize::MAX);
                if next < len_i {
                    *cursor = next;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
                } else {
                    *cursor = len_i;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
                }
            }
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "expected JsonObjectEnumerator, found {}",
                    other.runtime_type_id()
                ),
            )),
        },
        ("get_Current", 0) => {
            let (doc, entry_opt) = match ctx.heap.get(enum_ref)? {
                HeapObject::JsonObjectEnumerator {
                    doc,
                    properties,
                    cursor,
                } => {
                    let idx = usize::try_from(*cursor).ok();
                    (*doc, idx.and_then(|i| properties.get(i).cloned()))
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "expected JsonObjectEnumerator, found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let prop = match entry_opt {
                Some((name, val_idx)) => ctx.heap.alloc_json_property(doc, name, val_idx)?,
                None => ctx.heap.alloc_json_property(None, String::new(), 0)?,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(prop))))
        }
        ("Reset", 0) => {
            if let HeapObject::JsonObjectEnumerator { cursor, .. } = ctx.heap.get_mut(enum_ref)? {
                *cursor = -1;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Dispose", 0) => Ok(CoreLibOutcome::Returned(None)),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

// ============================================================================
// CoreLib Dispatch: JsonSerializerOptions, JsonNamingPolicy, JsonWriterOptions,
//                   and Utf8JsonWriter (Phase 20C)
// ============================================================================

pub(crate) fn dispatch_json_serializer_options_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let opt_ref = ctx.heap.alloc_json_serializer_options()?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                opt_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_json_serializer_options_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(opt_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("JsonSerializerOptions::{method_name} requires object receiver"),
        ));
    };

    match (method_name, sig.params.len()) {
        ("get_WriteIndented", 0) => {
            let HeapObject::JsonSerializerOptions { write_indented, .. } = ctx.heap.get(opt_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected JsonSerializerOptions"));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                *write_indented,
            )))))
        }
        ("set_WriteIndented", 1) => {
            let v =
                require_arg(args, 0)?.expect_i32("JsonSerializerOptions::set_WriteIndented")? != 0;
            if let HeapObject::JsonSerializerOptions { write_indented, .. } =
                ctx.heap.get_mut(opt_ref)?
            {
                *write_indented = v;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_PropertyNameCaseInsensitive", 0) => {
            let HeapObject::JsonSerializerOptions {
                property_name_case_insensitive,
                ..
            } = ctx.heap.get(opt_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected JsonSerializerOptions"));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                *property_name_case_insensitive,
            )))))
        }
        ("set_PropertyNameCaseInsensitive", 1) => {
            let v = require_arg(args, 0)?
                .expect_i32("JsonSerializerOptions::set_PropertyNameCaseInsensitive")?
                != 0;
            if let HeapObject::JsonSerializerOptions {
                property_name_case_insensitive,
                ..
            } = ctx.heap.get_mut(opt_ref)?
            {
                *property_name_case_insensitive = v;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_PropertyNamingPolicy", 0) => {
            let HeapObject::JsonSerializerOptions {
                property_naming_policy,
                ..
            } = ctx.heap.get(opt_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected JsonSerializerOptions"));
            };
            Ok(CoreLibOutcome::Returned(Some(
                match *property_naming_policy {
                    Some(p) => CoreValue::ObjectRef(p),
                    None => CoreValue::Null,
                },
            )))
        }
        ("set_PropertyNamingPolicy", 1) => {
            let policy_opt = match require_arg(args, 0)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(r),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "JsonSerializerOptions::set_PropertyNamingPolicy expected JsonNamingPolicy or null, found {other}"
                        ),
                    ));
                }
            };
            if let HeapObject::JsonSerializerOptions {
                property_naming_policy,
                ..
            } = ctx.heap.get_mut(opt_ref)?
            {
                *property_naming_policy = policy_opt;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_json_naming_policy_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.len()) {
        ("get_CamelCase", 0) => {
            ctx.maybe_gc(&[])?;
            let p_ref = ctx
                .heap
                .alloc_json_naming_policy(JsonNamingPolicyKind::CamelCase)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(p_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_json_naming_policy_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(policy_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("JsonNamingPolicy::{method_name} requires object receiver"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);
    match (method_name, sig.params.as_slice()) {
        ("ConvertName", [ElementType::String]) => {
            let HeapObject::JsonNamingPolicy { kind } = ctx.heap.get(policy_ref)? else {
                return Err(ForgeError::runtime(506, "expected JsonNamingPolicy"));
            };
            let kind = *kind;
            match require_arg(args, 0)? {
                CoreValue::Null => Ok(CoreLibOutcome::Returned(Some(CoreValue::Null))),
                CoreValue::ObjectRef(s_ref) => {
                    let s = ctx.heap.get_string(s_ref)?.to_owned();
                    let converted = match kind {
                        JsonNamingPolicyKind::CamelCase => to_camel_case(&s),
                    };
                    ctx.maybe_gc(&roots)?;
                    let out_ref = ctx.heap.alloc_string(converted)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        out_ref,
                    ))))
                }
                other => Err(ForgeError::runtime(
                    509,
                    format!("JsonNamingPolicy::ConvertName expected string, found {other}"),
                )),
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_json_writer_options_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);
    match (method_name, sig.params.len()) {
        ("get_Indented", 0) => {
            let resolved = match receiver {
                CoreValue::ByRef(target) => ctx.load_byref(target)?,
                other => other,
            };
            let indented = match resolved {
                CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
                    HeapObject::JsonWriterOptions { indented } => *indented,
                    _ => false,
                },
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                indented,
            )))))
        }
        ("set_Indented", 1) => {
            let v = require_arg(args, 0)?.expect_i32("JsonWriterOptions::set_Indented(bool)")? != 0;
            match receiver {
                CoreValue::ByRef(target) => {
                    ctx.maybe_gc(&roots)?;
                    let fresh = ctx.heap.alloc_json_writer_options(v)?;
                    ctx.store_byref(target, CoreValue::ObjectRef(fresh))?;
                    Ok(CoreLibOutcome::Returned(None))
                }
                CoreValue::ObjectRef(r) => {
                    if let HeapObject::JsonWriterOptions { indented } = ctx.heap.get_mut(r)? {
                        *indented = v;
                    }
                    Ok(CoreLibOutcome::Returned(None))
                }
                _ => Ok(CoreLibOutcome::Returned(None)),
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_utf8_json_writer_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.is_empty() || sig.params.len() > 2 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let CoreValue::ObjectRef(stream_ref) = require_arg(args, 0)? else {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentNullException,
            "Value cannot be null. (Parameter 'utf8Json')",
        ));
    };
    let indented = if sig.params.len() == 2 {
        match require_arg(args, 1)? {
            CoreValue::ObjectRef(opt_ref) => match ctx.heap.get(opt_ref)? {
                HeapObject::JsonWriterOptions { indented } => *indented,
                _ => false,
            },
            _ => false,
        }
    } else {
        false
    };
    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;
    let writer_ref = ctx.heap.alloc_utf8_json_writer(stream_ref, indented)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        writer_ref,
    ))))
}

/// Flushes and marks a managed `System.Text.Json.Utf8JsonWriter` as disposed.
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap inspection or underlying stream write fails.
pub fn dispose_utf8_json_writer(
    ctx: &mut CoreLibContext<'_>,
    writer_ref: GcRef,
) -> Result<CoreLibOutcome> {
    let (stream_ref, pending_bytes) = match ctx.heap.get_mut(writer_ref)? {
        HeapObject::Utf8JsonWriter {
            stream,
            buffer,
            bytes_committed,
            disposed,
            ..
        } => {
            if *disposed {
                return Ok(CoreLibOutcome::Returned(None));
            }
            *disposed = true;
            let bytes = core::mem::take(buffer);
            *bytes_committed += i64::try_from(bytes.len()).unwrap_or(0);
            (*stream, bytes)
        }
        other => {
            return Err(ForgeError::runtime(
                506,
                format!("expected Utf8JsonWriter, found {}", other.runtime_type_id()),
            ));
        }
    };
    if pending_bytes.is_empty() {
        return Ok(CoreLibOutcome::Returned(None));
    }
    write_bytes_to_local_stream(ctx, stream_ref, &pending_bytes)
}

fn writer_prepare_value_prefix(
    buffer: &mut Vec<u8>,
    stack: &mut [JsonWriterContainer],
    pending_property: &mut bool,
    indented: bool,
) -> core::result::Result<(), CoreLibOutcome> {
    if *pending_property {
        *pending_property = false;
        return Ok(());
    }
    let depth = stack.len();
    if let Some(top) = stack.last_mut() {
        match top {
            JsonWriterContainer::Array { count } => {
                if *count > 0 {
                    buffer.push(b',');
                }
                if indented {
                    buffer.extend_from_slice(PLATFORM_NEWLINE.as_bytes());
                    for _ in 0..depth {
                        buffer.extend_from_slice(b"  ");
                    }
                }
                *count += 1;
            }
            JsonWriterContainer::Object { .. } => {
                return Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Cannot write a JSON value within an object without a property name.",
                ));
            }
        }
    }
    Ok(())
}

fn writer_emit_property_name(
    buffer: &mut Vec<u8>,
    stack: &mut [JsonWriterContainer],
    pending_property: &mut bool,
    indented: bool,
    prop_name: &str,
) -> Result<core::result::Result<(), CoreLibOutcome>> {
    if *pending_property {
        return Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::InvalidOperationException,
            "Cannot write a property name when another property name is already pending.",
        )));
    }
    let depth = stack.len();
    let Some(JsonWriterContainer::Object { count }) = stack.last_mut() else {
        return Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::InvalidOperationException,
            "Cannot write a JSON property name outside of a JSON object.",
        )));
    };
    if *count > 0 {
        buffer.push(b',');
    }
    if indented {
        buffer.extend_from_slice(PLATFORM_NEWLINE.as_bytes());
        for _ in 0..depth {
            buffer.extend_from_slice(b"  ");
        }
    }
    *count += 1;
    let mut escaped = String::new();
    push_escaped_json_string(prop_name, &mut escaped)?;
    buffer.extend_from_slice(escaped.as_bytes());
    if indented {
        buffer.extend_from_slice(b": ");
    } else {
        buffer.push(b':');
    }
    *pending_property = true;
    Ok(Ok(()))
}

fn format_writer_number_arg(
    heap: &GcHeap,
    param_ty: &ElementType,
    arg: CoreValue,
) -> Result<core::result::Result<String, CoreLibOutcome>> {
    match param_ty {
        ElementType::I4 => Ok(Ok(arg
            .expect_i32("Utf8JsonWriter::WriteNumber(int)")?
            .to_string())),
        ElementType::U4 => Ok(Ok(arg
            .expect_i32("Utf8JsonWriter::WriteNumber(uint)")?
            .cast_unsigned()
            .to_string())),
        ElementType::I8 => Ok(Ok(arg
            .expect_i64("Utf8JsonWriter::WriteNumber(long)")?
            .to_string())),
        ElementType::U8 => Ok(Ok(arg
            .expect_i64("Utf8JsonWriter::WriteNumber(ulong)")?
            .cast_unsigned()
            .to_string())),
        ElementType::R4 => {
            let v = arg.expect_f32("Utf8JsonWriter::WriteNumber(float)")?;
            if !v.is_finite() {
                return Ok(Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "JsonWriter does not support non-finite Single values.",
                )));
            }
            Ok(Ok(format_f32_invariant(v)))
        }
        ElementType::R8 => {
            let v = arg.expect_f64("Utf8JsonWriter::WriteNumber(double)")?;
            if !v.is_finite() {
                return Ok(Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "JsonWriter does not support non-finite Double values.",
                )));
            }
            Ok(Ok(format_f64_invariant(v)))
        }
        ElementType::ValueType(_) => match arg {
            CoreValue::ObjectRef(r) => {
                let (lo, mid, hi, flags) = heap.get_decimal(r)?;
                Ok(Ok(
                    ForgeDecimal::from_raw(lo, mid, hi, flags).format_invariant()
                ))
            }
            other => Err(ForgeError::runtime(
                509,
                format!("Utf8JsonWriter::WriteNumber expected decimal, found {other}"),
            )),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("Utf8JsonWriter::WriteNumber unsupported numeric parameter {other:?}"),
        )),
    }
}

enum WriterOp {
    StartObject(Option<String>),
    EndObject,
    StartArray(Option<String>),
    EndArray,
    PropertyName(String),
    RawValue {
        prop: Option<String>,
        encoded_json: String,
    },
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_utf8_json_writer_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(writer_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("Utf8JsonWriter::{method_name} requires object receiver"),
        ));
    };

    match (method_name, sig.params.len()) {
        ("Dispose", 0) => return dispose_utf8_json_writer(ctx, writer_ref),
        ("Flush", 0) => {
            let (stream_ref, pending_bytes) = match ctx.heap.get_mut(writer_ref)? {
                HeapObject::Utf8JsonWriter {
                    stream,
                    buffer,
                    bytes_committed,
                    disposed,
                    ..
                } => {
                    if *disposed {
                        return Ok(CoreLibOutcome::throw(
                            BuiltInExceptionKind::ObjectDisposedException,
                        ));
                    }
                    let bytes = core::mem::take(buffer);
                    *bytes_committed += i64::try_from(bytes.len()).unwrap_or(0);
                    (*stream, bytes)
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Utf8JsonWriter, found {}", other.runtime_type_id()),
                    ));
                }
            };
            if pending_bytes.is_empty() {
                return Ok(CoreLibOutcome::Returned(None));
            }
            return write_bytes_to_local_stream(ctx, stream_ref, &pending_bytes);
        }
        ("get_BytesCommitted", 0) => {
            let HeapObject::Utf8JsonWriter {
                bytes_committed, ..
            } = ctx.heap.get(writer_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected Utf8JsonWriter"));
            };
            return Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(
                *bytes_committed,
            ))));
        }
        ("get_BytesPending", 0) => {
            let HeapObject::Utf8JsonWriter { buffer, .. } = ctx.heap.get(writer_ref)? else {
                return Err(ForgeError::runtime(506, "expected Utf8JsonWriter"));
            };
            let pending = i32::try_from(buffer.len()).unwrap_or(i32::MAX);
            return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(pending))));
        }
        ("get_CurrentDepth", 0) => {
            let HeapObject::Utf8JsonWriter { stack, .. } = ctx.heap.get(writer_ref)? else {
                return Err(ForgeError::runtime(506, "expected Utf8JsonWriter"));
            };
            let depth = i32::try_from(stack.len()).unwrap_or(i32::MAX);
            return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(depth))));
        }
        _ => {}
    }

    // Pre-extract any string/numeric arguments before mutably borrowing the writer in `ctx.heap`.
    let extract_str = |heap: &GcHeap,
                       arg: CoreValue,
                       param_name: &str|
     -> Result<core::result::Result<String, CoreLibOutcome>> {
        match arg {
            CoreValue::Null => Ok(Err(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::ArgumentNullException,
                format!("Value cannot be null. (Parameter '{param_name}')"),
            ))),
            CoreValue::ObjectRef(r) => Ok(Ok(heap.get_string(r)?.to_owned())),
            other => Err(ForgeError::runtime(
                509,
                format!("Utf8JsonWriter::{method_name} expected string, found {other}"),
            )),
        }
    };

    let extract_opt_str = |heap: &GcHeap, arg: CoreValue| -> Result<Option<String>> {
        match arg {
            CoreValue::Null => Ok(None),
            CoreValue::ObjectRef(r) => Ok(Some(heap.get_string(r)?.to_owned())),
            other => Err(ForgeError::runtime(
                509,
                format!("Utf8JsonWriter::{method_name} expected string or null, found {other}"),
            )),
        }
    };

    let op = match (method_name, sig.params.as_slice()) {
        ("WriteStartObject", []) => WriterOp::StartObject(None),
        ("WriteStartObject", [ElementType::String]) => {
            let prop = match extract_str(ctx.heap, require_arg(args, 0)?, "propertyName")? {
                Ok(s) => s,
                Err(thrown) => return Ok(thrown),
            };
            WriterOp::StartObject(Some(prop))
        }
        ("WriteEndObject", []) => WriterOp::EndObject,
        ("WriteStartArray", []) => WriterOp::StartArray(None),
        ("WriteStartArray", [ElementType::String]) => {
            let prop = match extract_str(ctx.heap, require_arg(args, 0)?, "propertyName")? {
                Ok(s) => s,
                Err(thrown) => return Ok(thrown),
            };
            WriterOp::StartArray(Some(prop))
        }
        ("WriteEndArray", []) => WriterOp::EndArray,
        ("WritePropertyName", [ElementType::String]) => {
            let prop = match extract_str(ctx.heap, require_arg(args, 0)?, "propertyName")? {
                Ok(s) => s,
                Err(thrown) => return Ok(thrown),
            };
            WriterOp::PropertyName(prop)
        }
        ("WriteString", [ElementType::String, ElementType::String]) => {
            let prop = match extract_str(ctx.heap, require_arg(args, 0)?, "propertyName")? {
                Ok(s) => s,
                Err(thrown) => return Ok(thrown),
            };
            let encoded = match extract_opt_str(ctx.heap, require_arg(args, 1)?)? {
                Some(s) => {
                    let mut buf = String::new();
                    push_escaped_json_string(&s, &mut buf)?;
                    buf
                }
                None => String::from("null"),
            };
            WriterOp::RawValue {
                prop: Some(prop),
                encoded_json: encoded,
            }
        }
        ("WriteStringValue", [ElementType::String]) => {
            let encoded = match extract_opt_str(ctx.heap, require_arg(args, 0)?)? {
                Some(s) => {
                    let mut buf = String::new();
                    push_escaped_json_string(&s, &mut buf)?;
                    buf
                }
                None => String::from("null"),
            };
            WriterOp::RawValue {
                prop: None,
                encoded_json: encoded,
            }
        }
        ("WriteNumber", [ElementType::String, num_ty]) => {
            let prop = match extract_str(ctx.heap, require_arg(args, 0)?, "propertyName")? {
                Ok(s) => s,
                Err(thrown) => return Ok(thrown),
            };
            let encoded = match format_writer_number_arg(ctx.heap, num_ty, require_arg(args, 1)?)? {
                Ok(s) => s,
                Err(thrown) => return Ok(thrown),
            };
            WriterOp::RawValue {
                prop: Some(prop),
                encoded_json: encoded,
            }
        }
        ("WriteNumberValue", [num_ty]) => {
            let encoded = match format_writer_number_arg(ctx.heap, num_ty, require_arg(args, 0)?)? {
                Ok(s) => s,
                Err(thrown) => return Ok(thrown),
            };
            WriterOp::RawValue {
                prop: None,
                encoded_json: encoded,
            }
        }
        ("WriteBoolean", [ElementType::String, ElementType::Boolean]) => {
            let prop = match extract_str(ctx.heap, require_arg(args, 0)?, "propertyName")? {
                Ok(s) => s,
                Err(thrown) => return Ok(thrown),
            };
            let b = require_arg(args, 1)?.expect_i32("Utf8JsonWriter::WriteBoolean")? != 0;
            WriterOp::RawValue {
                prop: Some(prop),
                encoded_json: String::from(if b { "true" } else { "false" }),
            }
        }
        ("WriteBooleanValue", [ElementType::Boolean]) => {
            let b = require_arg(args, 0)?.expect_i32("Utf8JsonWriter::WriteBooleanValue")? != 0;
            WriterOp::RawValue {
                prop: None,
                encoded_json: String::from(if b { "true" } else { "false" }),
            }
        }
        ("WriteNull", [ElementType::String]) => {
            let prop = match extract_str(ctx.heap, require_arg(args, 0)?, "propertyName")? {
                Ok(s) => s,
                Err(thrown) => return Ok(thrown),
            };
            WriterOp::RawValue {
                prop: Some(prop),
                encoded_json: String::from("null"),
            }
        }
        ("WriteNullValue", []) => WriterOp::RawValue {
            prop: None,
            encoded_json: String::from("null"),
        },
        _ => return Ok(CoreLibOutcome::NotHandled),
    };

    let HeapObject::Utf8JsonWriter {
        indented,
        buffer,
        stack,
        pending_property,
        disposed,
        ..
    } = ctx.heap.get_mut(writer_ref)?
    else {
        return Err(ForgeError::runtime(506, "expected Utf8JsonWriter"));
    };

    if *disposed {
        return Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::ObjectDisposedException,
        ));
    }

    let is_indented = *indented;
    match op {
        WriterOp::PropertyName(prop) => {
            if let Err(thrown) =
                writer_emit_property_name(buffer, stack, pending_property, is_indented, &prop)?
            {
                return Ok(thrown);
            }
        }
        WriterOp::StartObject(prop_opt) => {
            if let Some(prop) = prop_opt
                && let Err(thrown) =
                    writer_emit_property_name(buffer, stack, pending_property, is_indented, &prop)?
            {
                return Ok(thrown);
            }
            if let Err(thrown) =
                writer_prepare_value_prefix(buffer, stack, pending_property, is_indented)
            {
                return Ok(thrown);
            }
            buffer.push(b'{');
            stack.push(JsonWriterContainer::Object { count: 0 });
        }
        WriterOp::EndObject => {
            if *pending_property {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Cannot end JSON object while a property value is expected.",
                ));
            }
            let Some(JsonWriterContainer::Object { count }) = stack.pop() else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Mismatched WriteEndObject call.",
                ));
            };
            if is_indented && count > 0 {
                buffer.extend_from_slice(PLATFORM_NEWLINE.as_bytes());
                for _ in 0..stack.len() {
                    buffer.extend_from_slice(b"  ");
                }
            }
            buffer.push(b'}');
        }
        WriterOp::StartArray(prop_opt) => {
            if let Some(prop) = prop_opt
                && let Err(thrown) =
                    writer_emit_property_name(buffer, stack, pending_property, is_indented, &prop)?
            {
                return Ok(thrown);
            }
            if let Err(thrown) =
                writer_prepare_value_prefix(buffer, stack, pending_property, is_indented)
            {
                return Ok(thrown);
            }
            buffer.push(b'[');
            stack.push(JsonWriterContainer::Array { count: 0 });
        }
        WriterOp::EndArray => {
            let Some(JsonWriterContainer::Array { count }) = stack.pop() else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Mismatched WriteEndArray call.",
                ));
            };
            if is_indented && count > 0 {
                buffer.extend_from_slice(PLATFORM_NEWLINE.as_bytes());
                for _ in 0..stack.len() {
                    buffer.extend_from_slice(b"  ");
                }
            }
            buffer.push(b']');
        }
        WriterOp::RawValue { prop, encoded_json } => {
            if let Some(prop_name) = prop
                && let Err(thrown) = writer_emit_property_name(
                    buffer,
                    stack,
                    pending_property,
                    is_indented,
                    &prop_name,
                )?
            {
                return Ok(thrown);
            }
            if let Err(thrown) =
                writer_prepare_value_prefix(buffer, stack, pending_property, is_indented)
            {
                return Ok(thrown);
            }
            buffer.extend_from_slice(encoded_json.as_bytes());
        }
    }

    Ok(CoreLibOutcome::Returned(None))
}

#[cfg(test)]
mod tests {
    use super::to_camel_case;

    #[test]
    fn camel_case_matches_dotnet_naming_policy_rules() {
        assert_eq!(to_camel_case("FirstName"), "firstName");
        assert_eq!(to_camel_case("ID"), "id");
        assert_eq!(to_camel_case("HTMLParser"), "htmlParser");
        assert_eq!(to_camel_case("URLValue"), "urlValue");
        assert_eq!(to_camel_case("A"), "a");
        assert_eq!(to_camel_case("alreadyCamel"), "alreadyCamel");
        assert_eq!(to_camel_case("_Id"), "_Id");
        assert_eq!(to_camel_case(""), "");
    }
}
