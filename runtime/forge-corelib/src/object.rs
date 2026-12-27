//! `System.Object` static intrinsics and canonical string/equality helpers.

use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, GcHeap, GcRef, HeapObject, ManagedValue, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::float::{format_f32_invariant, format_f64_invariant};
use crate::span::format_span_to_string;
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, require_arg};

/// Formats a boxed primitive [`ManagedValue`] according to `.NET 10` `ToString()` conventions.
pub fn format_boxed_value(type_id: TypeId, value: ManagedValue) -> String {
    match (type_id, value) {
        (TypeId::CHAR, ManagedValue::I32(v)) => {
            char::from_u32(v.cast_unsigned()).map_or_else(|| v.to_string(), |c| c.to_string())
        }
        (TypeId::UINT32, ManagedValue::I32(v)) => v.cast_unsigned().to_string(),
        (TypeId::UINT64 | TypeId::UINT_PTR, ManagedValue::I64(v)) => v.cast_unsigned().to_string(),
        (_, ManagedValue::I32(v)) => v.to_string(),
        (_, ManagedValue::I64(v)) => v.to_string(),
        (_, ManagedValue::F32(bits)) => format_f32_invariant(f32::from_bits(bits)),
        (_, ManagedValue::F64(bits)) => format_f64_invariant(f64::from_bits(bits)),
        (_, ManagedValue::Bool(b)) => {
            if b {
                String::from("True")
            } else {
                String::from("False")
            }
        }
        (_, other) => other.to_string(),
    }
}

/// Computes the default `System.Object::ToString()` result for `receiver`, allocating a
/// new managed `System.String` when required (or returning `receiver` directly if it is
/// already a `System.String`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if `receiver` is invalid or string allocation fails.
pub fn default_object_to_string(ctx: &mut CoreLibContext<'_>, receiver: GcRef) -> Result<GcRef> {
    let display_name = match ctx.heap.get(receiver)? {
        HeapObject::String(_) => return Ok(receiver),
        HeapObject::StringBuilder { buffer } => buffer.clone(),
        HeapObject::Instance { type_id, fields } => {
            let desc = ctx.types.get(*type_id)?;
            if desc.generic_def == Some(TypeId::KEY_VALUE_PAIR) && fields.len() == 2 {
                let k = fields[0];
                let v = fields[1];
                let ks = format_core_value_to_string(ctx, CoreValue::from_managed(k))?;
                let vs = format_core_value_to_string(ctx, CoreValue::from_managed(v))?;
                format!("[{ks}, {vs}]")
            } else {
                desc.full_name.clone()
            }
        }
        HeapObject::Span {
            type_id,
            is_readonly,
            backing,
            offset,
            length,
            ..
        } => {
            let elem_type = ctx
                .types
                .get(*type_id)?
                .generic_type_args
                .first()
                .cloned()
                .unwrap_or(ElementType::Object);
            format_span_to_string(ctx, *is_readonly, &elem_type, *backing, *offset, *length)?
        }
        HeapObject::Delegate { type_id, .. }
        | HeapObject::List { type_id, .. }
        | HeapObject::Dictionary { type_id, .. }
        | HeapObject::Task { type_id, .. }
        | HeapObject::Enumerator { type_id, .. }
        | HeapObject::LinqSequence { type_id, .. } => ctx.types.get(*type_id)?.full_name.clone(),
        HeapObject::Boxed { type_id, value } => format_boxed_value(*type_id, *value),
        HeapObject::RuntimeType { full_name, .. } => full_name.clone(),
        HeapObject::MethodInfo { name, .. }
        | HeapObject::FieldInfo { name, .. }
        | HeapObject::PropertyInfo { name, .. } => name.clone(),
        HeapObject::HttpClient { .. } => String::from("System.Net.Http.HttpClient"),
        HeapObject::HttpResponseMessage { .. } => {
            String::from("System.Net.Http.HttpResponseMessage")
        }
        HeapObject::Array { element_kind, .. } => match element_kind {
            ArrayElementKind::Bool => String::from("System.Boolean[]"),
            ArrayElementKind::I32 => String::from("System.Int32[]"),
            ArrayElementKind::I64 => String::from("System.Int64[]"),
            ArrayElementKind::F32 => String::from("System.Single[]"),
            ArrayElementKind::F64 => String::from("System.Double[]"),
            ArrayElementKind::String => String::from("System.String[]"),
            ArrayElementKind::Object(ty) => {
                let elem_name = ctx
                    .types
                    .get(*ty)
                    .map_or("System.Object", |d| d.full_name.as_str());
                format!("{elem_name}[]")
            }
        },
    };
    ctx.maybe_gc(&[receiver])?;
    ctx.heap.alloc_string(display_name)
}

/// Formats any [`CoreValue`] to its Rust [`String`] representation using default object
/// formatting (null maps to empty string, matching `.NET` `String.Concat(object, ...)`).
pub(crate) fn format_core_value_to_string(
    ctx: &mut CoreLibContext<'_>,
    value: CoreValue,
) -> Result<String> {
    match value {
        CoreValue::Null => Ok(String::new()),
        CoreValue::ObjectRef(id) => {
            let str_ref = default_object_to_string(ctx, id)?;
            Ok(ctx.heap.get_string(str_ref)?.to_owned())
        }
        CoreValue::I32(v) => Ok(v.to_string()),
        CoreValue::I64(v) => Ok(v.to_string()),
        CoreValue::F32(bits) => Ok(format_f32_invariant(f32::from_bits(bits))),
        CoreValue::F64(bits) => Ok(format_f64_invariant(f64::from_bits(bits))),
        other @ CoreValue::ByRef(_) => Err(ForgeError::runtime(
            509,
            format!("cannot format value {other} as string"),
        )),
    }
}

/// Compares two [`ManagedValue`] entries using `.NET` `EqualityComparer<T>.Default`
/// semantics (content equality for strings and boxed primitives, reference equality for
/// reference objects).
#[allow(clippy::float_cmp)]
pub fn managed_values_equal(heap: &GcHeap, lhs: ManagedValue, rhs: ManagedValue) -> bool {
    match (lhs, rhs) {
        (ManagedValue::Null, ManagedValue::Null) => true,
        (ManagedValue::I32(a), ManagedValue::I32(b)) => a == b,
        (ManagedValue::I64(a), ManagedValue::I64(b)) => a == b,
        (ManagedValue::F32(a), ManagedValue::F32(b)) => {
            let (fa, fb) = (f32::from_bits(a), f32::from_bits(b));
            (fa.is_nan() && fb.is_nan()) || fa == fb
        }
        (ManagedValue::F64(a), ManagedValue::F64(b)) => {
            let (fa, fb) = (f64::from_bits(a), f64::from_bits(b));
            (fa.is_nan() && fb.is_nan()) || fa == fb
        }
        (ManagedValue::Bool(a), ManagedValue::Bool(b)) => a == b,
        (ManagedValue::Object(a), ManagedValue::Object(b)) => {
            if a == b {
                return true;
            }
            if let (Ok(s1), Ok(s2)) = (heap.get_string(a), heap.get_string(b)) {
                return s1 == s2;
            }
            if let (Ok((t1, v1)), Ok((t2, v2))) = (heap.get_boxed(a), heap.get_boxed(b)) {
                return t1 == t2 && managed_values_equal(heap, v1, v2);
            }
            if let (Ok((t1, _)), Ok((t2, _))) =
                (heap.runtime_type_info(a), heap.runtime_type_info(b))
            {
                return t1 == t2;
            }
            false
        }
        _ => false,
    }
}

pub(crate) fn dispatch_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("ReferenceEquals", [ElementType::Object, ElementType::Object], ElementType::Boolean) => {
            let lhs_arg = require_arg(args, 0)?;
            let rhs_arg = require_arg(args, 1)?;
            let eq = match (lhs_arg, rhs_arg) {
                (CoreValue::Null, CoreValue::Null) => true,
                (CoreValue::ObjectRef(a), CoreValue::ObjectRef(b)) => a == b,
                (CoreValue::Null, CoreValue::ObjectRef(_))
                | (CoreValue::ObjectRef(_), CoreValue::Null) => false,
                (a, b) => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Object.ReferenceEquals expected object refs, found ({a}, {b})"),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("Equals", [ElementType::Object, ElementType::Object], ElementType::Boolean) => {
            let lhs = match require_arg(args, 0)? {
                CoreValue::Null => ManagedValue::Null,
                CoreValue::ObjectRef(r) => ManagedValue::Object(r),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Object.Equals expected object ref, found {other}"),
                    ));
                }
            };
            let rhs = match require_arg(args, 1)? {
                CoreValue::Null => ManagedValue::Null,
                CoreValue::ObjectRef(r) => ManagedValue::Object(r),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Object.Equals expected object ref, found {other}"),
                    ));
                }
            };
            let eq = managed_values_equal(ctx.heap, lhs, rhs);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
