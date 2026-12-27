//! Runtime reflection intrinsics (`System.Type`, `System.Reflection.MemberInfo`,
//! `MethodBase`, `MethodInfo`, `FieldInfo`, `PropertyInfo`) backed by
//! [`forge_reflection::ReflectionRegistry`] and [`forge_gc::GcHeap`].

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, GcRef, HeapObject, ManagedValue, TypeId};
use forge_metadata::{ElementType, MetadataToken, MethodSig};
use forge_reflection::ReflectionRegistry;

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Returns the interned `System.Type` ([`HeapObject::RuntimeType`]) handle for `type_id`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `type_id` is unknown or heap allocation fails.
pub fn runtime_type_for_id(
    ctx: &mut CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    type_id: TypeId,
) -> Result<GcRef> {
    let full_name = reflection
        .get_by_type_id(type_id)
        .map(|rt| rt.full_name.clone())
        .or_else(|| ctx.types.get(type_id).ok().map(|d| d.full_name.clone()))
        .ok_or_else(|| ForgeError::runtime(546, format!("unknown runtime TypeId {type_id}")))?;
    ctx.host.intern_runtime_type(ctx.heap, type_id, &full_name)
}

/// Dispatches static methods on `System.Type` (`GetTypeFromHandle`, `op_Equality`,
/// `op_Inequality`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
pub fn dispatch_reflection_static(
    ctx: &mut CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    namespace: &str,
    type_name: &str,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if namespace != "System" || type_name != "Type" {
        return Ok(CoreLibOutcome::NotHandled);
    }
    match (method_name, sig.params.as_slice()) {
        ("GetTypeFromHandle", [_]) => {
            let handle_val = require_arg(args, 0)?;
            let raw_id = match handle_val {
                CoreValue::I64(v) => u32::try_from(v).map_err(|_| {
                    ForgeError::runtime(546, format!("invalid RuntimeTypeHandle value {v}"))
                })?,
                CoreValue::I32(v) => v.cast_unsigned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Type.GetTypeFromHandle expected RuntimeTypeHandle, found {other}"),
                    ));
                }
            };
            let type_id = TypeId::from_raw(raw_id);
            ctx.maybe_gc(&[])?;
            let rt_ref = runtime_type_for_id(ctx, reflection, type_id)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(rt_ref))))
        }
        ("op_Equality" | "op_Inequality", [_, _]) => {
            let lhs = require_arg(args, 0)?;
            let rhs = require_arg(args, 1)?;
            let eq = match (lhs, rhs) {
                (CoreValue::Null, CoreValue::Null) => true,
                (CoreValue::ObjectRef(a), CoreValue::ObjectRef(b)) => {
                    if a == b {
                        true
                    } else if let (Ok((t1, _)), Ok((t2, _))) =
                        (ctx.heap.runtime_type_info(a), ctx.heap.runtime_type_info(b))
                    {
                        t1 == t2
                    } else {
                        false
                    }
                }
                (CoreValue::Null, CoreValue::ObjectRef(_))
                | (CoreValue::ObjectRef(_), CoreValue::Null) => false,
                (a, b) => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("System.Type::{method_name} expected Type refs, found ({a}, {b})"),
                    ));
                }
            };
            let flag = if method_name == "op_Equality" {
                eq
            } else {
                !eq
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                flag,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Type`, `System.Reflection.MemberInfo`,
/// `MethodBase`, `MethodInfo`, `FieldInfo`, and `PropertyInfo`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/argument types mismatch or heap operations fail.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn dispatch_reflection_instance(
    ctx: &mut CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    namespace: &str,
    type_name: &str,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let is_reflection_type = matches!(
        (namespace, type_name),
        ("System", "Type")
            | (
                "System.Reflection",
                "MemberInfo" | "MethodBase" | "MethodInfo" | "FieldInfo" | "PropertyInfo"
            )
    );
    if !is_reflection_type {
        return Ok(CoreLibOutcome::NotHandled);
    }

    let recv_ref = match receiver {
        CoreValue::ObjectRef(r) => r,
        CoreValue::Null => {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        other => {
            return Err(ForgeError::runtime(
                509,
                format!(
                    "expected reflection object receiver for {type_name}::{method_name}, found {other}"
                ),
            ));
        }
    };

    match (method_name, sig.params.as_slice()) {
        ("get_Name", []) => {
            let name = match ctx.heap.get(recv_ref)? {
                HeapObject::RuntimeType { type_id, .. } => reflection
                    .get_by_type_id(*type_id)
                    .map(|rt| rt.name.clone())
                    .or_else(|| ctx.types.get(*type_id).ok().map(|d| d.name.clone()))
                    .ok_or_else(|| {
                        ForgeError::runtime(546, format!("unknown reflected TypeId {type_id}"))
                    })?,
                HeapObject::MethodInfo { name, .. }
                | HeapObject::FieldInfo { name, .. }
                | HeapObject::PropertyInfo { name, .. } => name.clone(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "MemberInfo.Name called on non-reflection object ({})",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            ctx.maybe_gc(&[recv_ref])?;
            let str_ref = ctx.heap.alloc_string(name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        ("get_FullName", []) => {
            let (_, full_name) = ctx.heap.runtime_type_info(recv_ref)?;
            let full = full_name.to_owned();
            ctx.maybe_gc(&[recv_ref])?;
            let str_ref = ctx.heap.alloc_string(full)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        ("get_Namespace", []) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let ns = reflection
                .get_by_type_id(type_id)
                .map(|rt| rt.namespace.clone())
                .or_else(|| ctx.types.get(type_id).ok().map(|d| d.namespace.clone()))
                .unwrap_or_default();
            if ns.is_empty() {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)));
            }
            ctx.maybe_gc(&[recv_ref])?;
            let str_ref = ctx.heap.alloc_string(ns)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                str_ref,
            ))))
        }
        ("get_IsClass", []) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let flag = reflection
                .get_by_type_id(type_id)
                .is_some_and(|rt| rt.is_class);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                flag,
            )))))
        }
        ("get_IsInterface", []) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let flag = reflection
                .get_by_type_id(type_id)
                .is_some_and(|rt| rt.is_interface);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                flag,
            )))))
        }
        ("get_IsValueType", []) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let flag = reflection
                .get_by_type_id(type_id)
                .is_some_and(|rt| rt.is_value_type);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                flag,
            )))))
        }
        ("get_BaseType", []) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let base = ctx.types.get(type_id).ok().and_then(|d| d.base_type);
            match base {
                Some(base_id) => {
                    ctx.maybe_gc(&[recv_ref])?;
                    let rt_ref = runtime_type_for_id(ctx, reflection, base_id)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(rt_ref))))
                }
                None => Ok(CoreLibOutcome::Returned(Some(CoreValue::Null))),
            }
        }
        ("get_DeclaringType", []) => {
            let declaring = match ctx.heap.get(recv_ref)? {
                HeapObject::MethodInfo { declaring_type, .. }
                | HeapObject::FieldInfo { declaring_type, .. }
                | HeapObject::PropertyInfo { declaring_type, .. } => *declaring_type,
                _ => return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null))),
            };
            ctx.maybe_gc(&[recv_ref])?;
            let rt_ref = runtime_type_for_id(ctx, reflection, declaring)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(rt_ref))))
        }
        ("GetMethod", [ElementType::String]) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let name_arg = require_arg(args, 0)?;
            let target_name = match name_arg {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'name')",
                    ));
                }
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Type.GetMethod expected string name, found {other}"),
                    ));
                }
            };
            let Some(found) = reflection.find_method(type_id, &target_name, ctx.types) else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)));
            };
            let token_raw = found.token.raw();
            let method_name_owned = found.name.clone();
            let owner_id = ctx.types.method_owner(found.token).unwrap_or(type_id);
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let mi_ref = ctx
                .heap
                .alloc_method_info(owner_id, token_raw, method_name_owned)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(mi_ref))))
        }
        ("GetMethods", []) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let methods: Vec<(TypeId, u32, String)> = reflection
                .public_methods(type_id, ctx.types)
                .into_iter()
                .map(|m| {
                    let owner = ctx.types.method_owner(m.token).unwrap_or(type_id);
                    (owner, m.token.raw(), m.name.clone())
                })
                .collect();
            ctx.maybe_gc(&[recv_ref])?;
            let mut elems = Vec::with_capacity(methods.len());
            for (owner, tok_raw, name) in methods {
                let mi = ctx.heap.alloc_method_info(owner, tok_raw, name)?;
                elems.push(ManagedValue::Object(mi));
            }
            let arr = ctx
                .heap
                .alloc_array_with_elements(ArrayElementKind::Object(TypeId::METHOD_INFO), elems)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        ("GetProperties", []) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let props: Vec<String> = reflection
                .public_properties(type_id, ctx.types)
                .into_iter()
                .map(|p| p.name.clone())
                .collect();
            ctx.maybe_gc(&[recv_ref])?;
            let mut elems = Vec::with_capacity(props.len());
            for name in props {
                let pi = ctx.heap.alloc_property_info(type_id, name)?;
                elems.push(ManagedValue::Object(pi));
            }
            let arr = ctx.heap.alloc_array_with_elements(
                ArrayElementKind::Object(TypeId::PROPERTY_INFO),
                elems,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        ("GetProperty", [ElementType::String]) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let name_arg = require_arg(args, 0)?;
            let target_name = match name_arg {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'name')",
                    ));
                }
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Type.GetProperty expected string name, found {other}"),
                    ));
                }
            };
            let Some(found) = reflection.find_property(type_id, &target_name, ctx.types) else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)));
            };
            let prop_name = found.name.clone();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let pi_ref = ctx.heap.alloc_property_info(type_id, prop_name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(pi_ref))))
        }
        ("GetFields", []) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let fields: Vec<(usize, String)> = reflection
                .public_fields(type_id, ctx.types)
                .into_iter()
                .map(|f| (f.slot, f.name.clone()))
                .collect();
            ctx.maybe_gc(&[recv_ref])?;
            let mut elems = Vec::with_capacity(fields.len());
            for (slot, name) in fields {
                let fi = ctx.heap.alloc_field_info(type_id, slot, name)?;
                elems.push(ManagedValue::Object(fi));
            }
            let arr = ctx
                .heap
                .alloc_array_with_elements(ArrayElementKind::Object(TypeId::FIELD_INFO), elems)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        ("GetField", [ElementType::String]) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let name_arg = require_arg(args, 0)?;
            let target_name = match name_arg {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'name')",
                    ));
                }
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Type.GetField expected string name, found {other}"),
                    ));
                }
            };
            let Some(found) = reflection.find_field(type_id, &target_name, ctx.types) else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)));
            };
            let slot = found.slot;
            let field_name = found.name.clone();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let fi_ref = ctx.heap.alloc_field_info(type_id, slot, field_name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(fi_ref))))
        }
        ("Invoke", [ElementType::Object, ElementType::SzArray(_)]) => {
            dispatch_method_base_invoke(ctx, recv_ref, args)
        }
        ("GetValue", [ElementType::Object])
            if matches!(ctx.heap.get(recv_ref)?, HeapObject::PropertyInfo { .. }) =>
        {
            dispatch_property_get_value(ctx, reflection, recv_ref, args)
        }
        ("GetValue", [ElementType::Object])
            if matches!(ctx.heap.get(recv_ref)?, HeapObject::FieldInfo { .. }) =>
        {
            dispatch_field_get_value(ctx, recv_ref, args)
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn dispatch_method_base_invoke(
    ctx: &mut CoreLibContext<'_>,
    method_info_ref: GcRef,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let (_, method_token_raw, _) = ctx.heap.method_info(method_info_ref)?;
    let method_token = MetadataToken::from_raw(method_token_raw);
    let method_desc = ctx.types.method_descriptor(method_token).ok_or_else(|| {
        ForgeError::runtime(
            546,
            format!("MethodInfo references unknown MethodDef token {method_token}"),
        )
    })?;

    let target_obj = require_arg(args, 0)?;
    let params_arr = require_arg(args, 1)?;

    let receiver = if method_desc.signature.has_this {
        match target_obj {
            CoreValue::ObjectRef(r) => Some(r),
            CoreValue::Null => {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Non-static method requires a target.",
                ));
            }
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("MethodBase.Invoke expected object target, found {other}"),
                ));
            }
        }
    } else {
        None
    };

    let raw_elements: Vec<ManagedValue> = match params_arr {
        CoreValue::Null => Vec::new(),
        CoreValue::ObjectRef(arr_ref) => match ctx.heap.get(arr_ref)? {
            HeapObject::Array { elements, .. } => elements.clone(),
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!(
                        "MethodBase.Invoke parameters argument is not an array ({})",
                        other.runtime_type_id()
                    ),
                ));
            }
        },
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("MethodBase.Invoke expected object[] parameters, found {other}"),
            ));
        }
    };

    if raw_elements.len() != method_desc.signature.params.len() {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            "Parameter count mismatch.",
        ));
    }

    let mut unboxed_args = Vec::with_capacity(raw_elements.len());
    for (elem, param_ty) in raw_elements.iter().zip(&method_desc.signature.params) {
        let converted = match unmarshal_reflected_arg(ctx, *elem, param_ty) {
            Ok(v) => v,
            Err(outcome) => return Ok(outcome),
        };
        unboxed_args.push(converted);
    }

    Ok(CoreLibOutcome::InvokeReflectedMethod {
        method_token,
        receiver,
        args: unboxed_args,
        return_type: method_desc.signature.return_type.clone(),
    })
}

fn unmarshal_reflected_arg(
    ctx: &CoreLibContext<'_>,
    elem: ManagedValue,
    param_ty: &ElementType,
) -> core::result::Result<CoreValue, CoreLibOutcome> {
    let is_primitive = matches!(
        param_ty,
        ElementType::Boolean
            | ElementType::Char
            | ElementType::I1
            | ElementType::U1
            | ElementType::I2
            | ElementType::U2
            | ElementType::I4
            | ElementType::U4
            | ElementType::I8
            | ElementType::U8
            | ElementType::R4
            | ElementType::R8
            | ElementType::IntPtr
            | ElementType::UIntPtr
    );

    if is_primitive {
        match elem {
            ManagedValue::Object(boxed_ref) => {
                let Ok((_, inner)) = ctx.heap.get_boxed(boxed_ref) else {
                    return Err(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentException,
                        "Object cannot be converted to target primitive parameter type.",
                    ));
                };
                Ok(CoreValue::from_managed(inner))
            }
            ManagedValue::Null => Ok(match param_ty {
                ElementType::I8 | ElementType::U8 | ElementType::IntPtr | ElementType::UIntPtr => {
                    CoreValue::I64(0)
                }
                ElementType::R4 => CoreValue::F32(0),
                ElementType::R8 => CoreValue::F64(0),
                _ => CoreValue::I32(0),
            }),
            other => Ok(CoreValue::from_managed(other)),
        }
    } else {
        Ok(CoreValue::from_managed(elem))
    }
}

fn dispatch_property_get_value(
    ctx: &mut CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    prop_info_ref: GcRef,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let (declaring_type, prop_name) = {
        let (ty, name) = ctx.heap.property_info(prop_info_ref)?;
        (ty, name.to_owned())
    };
    let Some(prop) = reflection.find_property(declaring_type, &prop_name, ctx.types) else {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            format!("Property '{prop_name}' was not found."),
        ));
    };

    let target = require_arg(args, 0)?;
    if let Some(getter_tok) = prop.getter_token
        && let Some(getter_desc) = ctx.types.method_descriptor(getter_tok)
    {
        let receiver = if getter_desc.signature.has_this {
            match target {
                CoreValue::ObjectRef(r) => Some(r),
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::InvalidOperationException,
                        "Non-static property requires a target.",
                    ));
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("PropertyInfo.GetValue expected object target, found {other}"),
                    ));
                }
            }
        } else {
            None
        };
        return Ok(CoreLibOutcome::InvokeReflectedMethod {
            method_token: getter_tok,
            receiver,
            args: Vec::new(),
            return_type: getter_desc.signature.return_type.clone(),
        });
    }

    Ok(CoreLibOutcome::throw_with_message(
        BuiltInExceptionKind::ArgumentException,
        format!("Property '{prop_name}' has no getter."),
    ))
}

fn dispatch_field_get_value(
    ctx: &mut CoreLibContext<'_>,
    field_info_ref: GcRef,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let (declaring_type, field_slot, _) = ctx.heap.field_info(field_info_ref)?;
    let target = require_arg(args, 0)?;
    let obj_ref = match target {
        CoreValue::ObjectRef(r) => r,
        CoreValue::Null => {
            return Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::InvalidOperationException,
                "Non-static field requires a target.",
            ));
        }
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("FieldInfo.GetValue expected object target, found {other}"),
            ));
        }
    };
    let field_ty = ctx
        .types
        .get(declaring_type)?
        .instance_fields
        .get(field_slot)
        .ok_or_else(|| ForgeError::runtime(507, "FieldInfo slot out of bounds"))?
        .field_type
        .clone();
    let mv = ctx.heap.get_field(obj_ref, field_slot)?;
    let box_ty = match field_ty {
        ElementType::Boolean => Some(TypeId::BOOLEAN),
        ElementType::Char => Some(TypeId::CHAR),
        ElementType::I1 => Some(TypeId::SBYTE),
        ElementType::U1 => Some(TypeId::BYTE),
        ElementType::I2 => Some(TypeId::INT16),
        ElementType::U2 => Some(TypeId::UINT16),
        ElementType::I4 => Some(TypeId::INT32),
        ElementType::U4 => Some(TypeId::UINT32),
        ElementType::I8 => Some(TypeId::INT64),
        ElementType::U8 => Some(TypeId::UINT64),
        ElementType::IntPtr => Some(TypeId::INT_PTR),
        ElementType::UIntPtr => Some(TypeId::UINT_PTR),
        _ => None,
    };
    if let Some(bt) = box_ty {
        ctx.maybe_gc(&[field_info_ref, obj_ref])?;
        let boxed = ctx.heap.alloc_boxed(bt, mv)?;
        Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(boxed))))
    } else {
        Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(mv))))
    }
}
