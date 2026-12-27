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
use forge_gc::{ArrayElementKind, GcHeap, GcRef, HeapObject, ManagedValue, TypeId};
use forge_metadata::{ElementType, Metadata};
use forge_reflection::ReflectionRegistry;
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue};

/// Order-preserving JSON AST decoded via `serde_json`'s strict RFC-8259 parser.
#[derive(Debug, Clone)]
enum OrderedJson {
    Null,
    Bool(bool),
    I64(i64),
    U64(u64),
    Float,
    String(String),
    Array(Vec<OrderedJson>),
    Object(Vec<(String, OrderedJson)>),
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

            fn visit_f64<E>(self, _v: f64) -> core::result::Result<Self::Value, E> {
                Ok(OrderedJson::Float)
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

/// Dispatches `System.Text.Json.JsonSerializer.Serialize<T>(T value, ...)`.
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

    let mut out = String::new();
    match serialize_managed_value(
        ctx.heap, ctx.types, reflection, metadata, value_type, managed, &mut out, 0,
    )? {
        Ok(()) => {}
        Err(outcome) => return Ok(outcome),
    }

    let extra_roots: Vec<GcRef> = value.as_gc_ref().into_iter().collect();
    ctx.maybe_gc(&extra_roots)?;
    let str_ref = ctx.heap.alloc_string(out)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        str_ref,
    ))))
}

/// Dispatches `System.Text.Json.JsonSerializer.Deserialize<T>(string json, ...)`.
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

    let parsed: OrderedJson = match serde_json::from_str(&json_text) {
        Ok(v) => v,
        Err(err) => {
            return Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::JsonException,
                format!("The JSON value could not be parsed: {err}"),
            ));
        }
    };

    match deserialize_into_element_type(heap, types, reflection, metadata, target_type, &parsed, 0)?
    {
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
            for (idx, elem) in elements.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if let Err(outcome) = serialize_managed_value(
                    heap,
                    types,
                    reflection,
                    metadata,
                    inner,
                    *elem,
                    out,
                    depth + 1,
                )? {
                    return Ok(Err(outcome));
                }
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
                    if let Err(outcome) = serialize_managed_value(
                        heap,
                        types,
                        reflection,
                        metadata,
                        inner,
                        *item,
                        out,
                        depth + 1,
                    )? {
                        return Ok(Err(outcome));
                    }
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
                    out.push(':');
                    if let Err(outcome) = serialize_managed_value(
                        heap,
                        types,
                        reflection,
                        metadata,
                        val_ty,
                        *v,
                        out,
                        depth + 1,
                    )? {
                        return Ok(Err(outcome));
                    }
                }
                out.push('}');
                return Ok(Ok(()));
            }
            serialize_heap_object_dynamic(heap, types, reflection, metadata, r, out, depth)
        }
        (
            ElementType::Object | ElementType::Class(_) | ElementType::ValueType(_),
            ManagedValue::Object(r),
        ) => serialize_heap_object_dynamic(heap, types, reflection, metadata, r, out, depth),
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
            out.push_str(&crate::float::format_f32_invariant(v));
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
            out.push_str(&crate::float::format_f64_invariant(v));
            Ok(Ok(()))
        }
        (_, ManagedValue::Object(r)) => {
            serialize_heap_object_dynamic(heap, types, reflection, metadata, r, out, depth)
        }
    }
}

#[allow(clippy::too_many_lines)]
fn serialize_heap_object_dynamic(
    heap: &GcHeap,
    types: &TypeTable,
    reflection: &ReflectionRegistry,
    metadata: &Metadata<'_>,
    obj_ref: GcRef,
    out: &mut String,
    depth: usize,
) -> Result<core::result::Result<(), CoreLibOutcome>> {
    match heap.get(obj_ref)? {
        HeapObject::String(s) => {
            push_escaped_json_string(s, out)?;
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
            for (idx, elem) in elements.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if let Err(outcome) = serialize_managed_value(
                    heap,
                    types,
                    reflection,
                    metadata,
                    &elem_ty,
                    *elem,
                    out,
                    depth + 1,
                )? {
                    return Ok(Err(outcome));
                }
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
                if let Err(outcome) = serialize_managed_value(
                    heap,
                    types,
                    reflection,
                    metadata,
                    &elem_ty,
                    *item,
                    out,
                    depth + 1,
                )? {
                    return Ok(Err(outcome));
                }
            }
            out.push(']');
            Ok(Ok(()))
        }
        HeapObject::Dictionary { type_id, entries } => {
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
                out.push(':');
                if let Err(outcome) = serialize_managed_value(
                    heap,
                    types,
                    reflection,
                    metadata,
                    &val_ty,
                    *v,
                    out,
                    depth + 1,
                )? {
                    return Ok(Err(outcome));
                }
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
                let Some(slot) = prop.backing_field_slot else {
                    continue;
                };
                let Some(field_desc) = type_desc.instance_fields.get(slot) else {
                    continue;
                };
                let val = heap.get_field(obj_ref, slot)?;
                if emitted > 0 {
                    out.push(',');
                }
                emitted += 1;
                push_escaped_json_string(&prop.name, out)?;
                out.push(':');
                if let Err(outcome) = serialize_managed_value(
                    heap,
                    types,
                    reflection,
                    metadata,
                    &field_desc.field_type,
                    val,
                    out,
                    depth + 1,
                )? {
                    return Ok(Err(outcome));
                }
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

#[allow(clippy::too_many_lines)]
fn deserialize_into_element_type(
    heap: &mut GcHeap,
    types: &mut TypeTable,
    reflection: &ReflectionRegistry,
    metadata: &Metadata<'_>,
    target_type: &ElementType,
    json: &OrderedJson,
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
            deserialize_poco(heap, types, reflection, metadata, target_id, json, depth)
        }
        ElementType::Class(tok) | ElementType::ValueType(tok) => {
            if matches!(json, OrderedJson::Null) {
                return Ok(Ok(ManagedValue::Null));
            }
            let target_id = types.resolve_type_token(*tok, metadata)?;
            deserialize_poco(heap, types, reflection, metadata, target_id, json, depth)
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
            OrderedJson::Float | OrderedJson::Array(_) | OrderedJson::Object(_) => {
                Ok(Err(json_type_mismatch("System.Object")))
            }
        },
        other => Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::JsonException,
            format!("Deserialization to type {other:?} is not supported."),
        ))),
    }
}

fn deserialize_poco(
    heap: &mut GcHeap,
    types: &mut TypeTable,
    reflection: &ReflectionRegistry,
    metadata: &Metadata<'_>,
    target_id: TypeId,
    json: &OrderedJson,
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

    // Snapshot property -> (slot, field_type) mappings before mutating `types` during recursion.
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
                let slot = prop.backing_field_slot?;
                let field_ty = desc.instance_fields.get(slot)?.field_type.clone();
                Some((prop.name.clone(), slot, field_ty))
            })
            .collect()
    };

    for (key, val_json) in pairs {
        if let Some((_, slot, field_ty)) = prop_map.iter().find(|(name, _, _)| name == key) {
            let mv = match deserialize_into_element_type(
                heap,
                types,
                reflection,
                metadata,
                field_ty,
                val_json,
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
fn push_escaped_json_string(s: &str, out: &mut String) -> Result<()> {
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
        ElementType::Char
        | ElementType::I1
        | ElementType::U1
        | ElementType::I2
        | ElementType::U2
        | ElementType::I4
        | ElementType::U4 => Ok(ArrayElementKind::I32),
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
