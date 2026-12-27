//! Runtime reflection intrinsics (`System.Type`, `System.Activator`, `System.Attribute`,
//! `System.Reflection.MemberInfo`, `MethodBase`, `MethodInfo`, `ConstructorInfo`,
//! `FieldInfo`, `PropertyInfo`) backed by [`forge_reflection::ReflectionRegistry`] and
//! [`forge_gc::GcHeap`].

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, GcRef, HeapObject, ManagedValue, TypeId};
use forge_metadata::{ElementType, MetadataToken, MethodSig};
use forge_reflection::{ReflectedCustomAttribute, ReflectionRegistry};

use crate::{ByRefTarget, CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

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

/// Dispatches static methods on `System.Type`, `System.Activator`, and `System.Attribute`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument types mismatch or heap allocation fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_reflection_static(
    ctx: &mut CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    namespace: &str,
    type_name: &str,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if namespace == "System" && type_name == "Activator" {
        return dispatch_activator_static(ctx, reflection, method_name, sig, args);
    }
    if namespace == "System" && type_name == "Attribute" {
        return dispatch_attribute_static(ctx, reflection, method_name, sig, args);
    }
    if namespace == "System" && type_name == "Enum" {
        return crate::enum_ops::dispatch_enum_static(ctx, reflection, method_name, sig, args);
    }
    if namespace == "System.Reflection" && type_name == "Assembly" {
        return dispatch_assembly_static(ctx, method_name, sig, args);
    }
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

fn dispatch_assembly_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice()) {
        ("GetExecutingAssembly", []) => {
            let asm_idx = ctx.host.current_assembly_index();
            let name = ctx
                .types
                .assembly_name(asm_idx)
                .unwrap_or("Assembly")
                .to_owned();
            ctx.maybe_gc(&[])?;
            let asm_ref = ctx.heap.alloc_runtime_assembly(asm_idx, name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                asm_ref,
            ))))
        }
        ("GetCallingAssembly", []) => {
            let asm_idx = ctx.host.calling_assembly_index();
            let name = ctx
                .types
                .assembly_name(asm_idx)
                .unwrap_or("Assembly")
                .to_owned();
            ctx.maybe_gc(&[])?;
            let asm_ref = ctx.heap.alloc_runtime_assembly(asm_idx, name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                asm_ref,
            ))))
        }
        ("GetEntryAssembly", []) => {
            let name = ctx.types.assembly_name(0).unwrap_or("Assembly").to_owned();
            ctx.maybe_gc(&[])?;
            let asm_ref = ctx.heap.alloc_runtime_assembly(0, name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                asm_ref,
            ))))
        }
        ("op_Equality" | "op_Inequality", [_, _]) => {
            let eq = match (require_arg(args, 0)?, require_arg(args, 1)?) {
                (CoreValue::Null, CoreValue::Null) => true,
                (CoreValue::ObjectRef(a), CoreValue::ObjectRef(b)) => {
                    if let (Ok((i1, n1)), Ok((i2, n2))) = (
                        ctx.heap.runtime_assembly_info(a),
                        ctx.heap.runtime_assembly_info(b),
                    ) {
                        i1 == i2 && n1 == n2
                    } else {
                        a == b
                    }
                }
                _ => false,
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

#[allow(clippy::too_many_lines)]
fn dispatch_assembly_instance(
    ctx: &mut CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    type_name: &str,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(recv_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("expected {type_name} receiver for {method_name}, found {receiver}"),
        ));
    };

    if type_name == "AssemblyName" {
        let name = match ctx.heap.get(recv_ref)? {
            HeapObject::AssemblyName { name } => name.clone(),
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!(
                        "AssemblyName::{method_name} called on non-AssemblyName ({})",
                        other.runtime_type_id()
                    ),
                ));
            }
        };
        return match (method_name, sig.params.as_slice()) {
            ("get_Name" | "get_FullName" | "ToString", []) => {
                ctx.maybe_gc(&[recv_ref])?;
                let s = ctx.heap.alloc_string(name)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
            }
            _ => Ok(CoreLibOutcome::NotHandled),
        };
    }

    let (asm_idx, asm_name) = {
        let (idx, name) = ctx.heap.runtime_assembly_info(recv_ref)?;
        (idx, name.to_owned())
    };
    match (method_name, sig.params.as_slice()) {
        ("GetName", []) => {
            ctx.maybe_gc(&[recv_ref])?;
            let an_ref = ctx.heap.alloc_assembly_name(asm_name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(an_ref))))
        }
        ("get_FullName" | "ToString", []) => {
            ctx.maybe_gc(&[recv_ref])?;
            let s = ctx.heap.alloc_string(asm_name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("GetTypes", []) => {
            let type_ids: Vec<TypeId> = reflection
                .types_in_assembly(asm_idx)
                .into_iter()
                .map(|rt| rt.type_id)
                .collect();
            ctx.maybe_gc(&[recv_ref])?;
            let mut elems = Vec::with_capacity(type_ids.len());
            for tid in type_ids {
                let rt = runtime_type_for_id(ctx, reflection, tid)?;
                elems.push(ManagedValue::Object(rt));
            }
            let arr = ctx
                .heap
                .alloc_array_with_elements(ArrayElementKind::Object(TypeId::TYPE), elems)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        ("GetType", [ElementType::String]) => {
            let target_name = match require_arg(args, 0)? {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'name')",
                    ));
                }
                CoreValue::ObjectRef(s) => ctx.heap.get_string(s)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Assembly.GetType expected string, found {other}"),
                    ));
                }
            };
            let Some(found) = reflection.find_type_in_assembly(asm_idx, &target_name) else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)));
            };
            let tid = found.type_id;
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let rt = runtime_type_for_id(ctx, reflection, tid)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(rt))))
        }
        ("Equals", [ElementType::Object]) => {
            let eq = match require_arg(args, 0)? {
                CoreValue::ObjectRef(other) => {
                    if let Ok((i2, n2)) = ctx.heap.runtime_assembly_info(other) {
                        asm_idx == i2 && asm_name == n2
                    } else {
                        false
                    }
                }
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
fn dispatch_activator_static(
    ctx: &mut CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name != "CreateInstance" {
        return Ok(CoreLibOutcome::NotHandled);
    }
    match sig.params.as_slice() {
        [ElementType::Class(_)] => {
            let CoreValue::ObjectRef(type_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'type')",
                ));
            };
            let (target_type, _) = ctx.heap.runtime_type_info(type_ref)?;
            if let Some(ctor) = reflection.find_constructor(target_type, &[]) {
                return Ok(CoreLibOutcome::InvokeReflectedConstructor {
                    target_type,
                    ctor_token: Some(ctor.token),
                    args: Vec::new(),
                });
            }
            if reflection
                .get_by_type_id(target_type)
                .is_some_and(|rt| rt.is_value_type)
            {
                return Ok(CoreLibOutcome::InvokeReflectedConstructor {
                    target_type,
                    ctor_token: None,
                    args: Vec::new(),
                });
            }
            Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::MissingMethodException,
                "Cannot dynamically create an instance of type without a parameterless constructor.",
            ))
        }
        [ElementType::Class(_), ElementType::SzArray(_)] => {
            let CoreValue::ObjectRef(type_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'type')",
                ));
            };
            let (target_type, _) = ctx.heap.runtime_type_info(type_ref)?;
            let raw_elements = extract_object_array_elements(ctx, require_arg(args, 1)?)?;
            if raw_elements.is_empty() {
                if let Some(ctor) = reflection.find_constructor(target_type, &[]) {
                    return Ok(CoreLibOutcome::InvokeReflectedConstructor {
                        target_type,
                        ctor_token: Some(ctor.token),
                        args: Vec::new(),
                    });
                }
                if reflection
                    .get_by_type_id(target_type)
                    .is_some_and(|rt| rt.is_value_type)
                {
                    return Ok(CoreLibOutcome::InvokeReflectedConstructor {
                        target_type,
                        ctor_token: None,
                        args: Vec::new(),
                    });
                }
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::MissingMethodException,
                    "Cannot dynamically create an instance of type without a matching constructor.",
                ));
            }

            let ctors = reflection.public_constructors(target_type);
            let mut matched_ctor = None;
            for ctor in ctors {
                if ctor.param_count != raw_elements.len() {
                    continue;
                }
                let compatible = ctor
                    .param_type_ids
                    .iter()
                    .zip(&raw_elements)
                    .all(|(param_tid, elem)| is_managed_value_compatible(ctx, *elem, *param_tid));
                if compatible {
                    matched_ctor = Some(ctor.token);
                    break;
                }
            }
            let Some(ctor_token) = matched_ctor else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::MissingMethodException,
                    "Constructor on target type not found.",
                ));
            };
            let ctor_desc = ctx.types.method_descriptor(ctor_token).ok_or_else(|| {
                ForgeError::runtime(546, format!("unknown constructor token {ctor_token}"))
            })?;
            let mut unboxed = Vec::with_capacity(raw_elements.len());
            for (elem, param_ty) in raw_elements.iter().zip(&ctor_desc.signature.params) {
                match unmarshal_reflected_arg(ctx, *elem, param_ty) {
                    Ok(v) => unboxed.push(v),
                    Err(outcome) => return Ok(outcome),
                }
            }
            Ok(CoreLibOutcome::InvokeReflectedConstructor {
                target_type,
                ctor_token: Some(ctor_token),
                args: unboxed,
            })
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn dispatch_attribute_static(
    ctx: &mut CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice()) {
        ("IsDefined", [ElementType::Class(_), ElementType::Class(_)]) => {
            let member = require_arg(args, 0)?;
            let attr_ty = require_arg(args, 1)?;
            let CoreValue::ObjectRef(member_ref) = member else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            dispatch_member_is_defined(ctx, reflection, member_ref, attr_ty, true)
        }
        (
            "IsDefined",
            [
                ElementType::Class(_),
                ElementType::Class(_),
                ElementType::Boolean,
            ],
        ) => {
            let member = require_arg(args, 0)?;
            let attr_ty = require_arg(args, 1)?;
            let inherit = require_arg(args, 2)?.expect_i32("Attribute.IsDefined")? != 0;
            let CoreValue::ObjectRef(member_ref) = member else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            dispatch_member_is_defined(ctx, reflection, member_ref, attr_ty, inherit)
        }
        ("GetCustomAttributes", [ElementType::Class(_)]) => {
            let CoreValue::ObjectRef(member_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            dispatch_member_get_custom_attributes(ctx, reflection, member_ref, None, true)
        }
        ("GetCustomAttributes", [ElementType::Class(_), ElementType::Boolean]) => {
            let CoreValue::ObjectRef(member_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let inherit = require_arg(args, 1)?.expect_i32("Attribute.GetCustomAttributes")? != 0;
            dispatch_member_get_custom_attributes(ctx, reflection, member_ref, None, inherit)
        }
        ("GetCustomAttributes", [ElementType::Class(_), ElementType::Class(_)]) => {
            let CoreValue::ObjectRef(member_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let attr_ty = require_arg(args, 1)?;
            dispatch_member_get_custom_attributes(ctx, reflection, member_ref, Some(attr_ty), true)
        }
        (
            "GetCustomAttributes",
            [
                ElementType::Class(_),
                ElementType::Class(_),
                ElementType::Boolean,
            ],
        ) => {
            let CoreValue::ObjectRef(member_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let attr_ty = require_arg(args, 1)?;
            let inherit = require_arg(args, 2)?.expect_i32("Attribute.GetCustomAttributes")? != 0;
            dispatch_member_get_custom_attributes(
                ctx,
                reflection,
                member_ref,
                Some(attr_ty),
                inherit,
            )
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Type`, `System.Reflection.MemberInfo`,
/// `MethodBase`, `MethodInfo`, `ConstructorInfo`, `FieldInfo`, and `PropertyInfo`.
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
                "MemberInfo"
                    | "MethodBase"
                    | "MethodInfo"
                    | "ConstructorInfo"
                    | "FieldInfo"
                    | "PropertyInfo"
                    | "ICustomAttributeProvider"
                    | "Assembly"
                    | "AssemblyName"
            )
    );
    if !is_reflection_type {
        return Ok(CoreLibOutcome::NotHandled);
    }

    if namespace == "System.Reflection" && matches!(type_name, "Assembly" | "AssemblyName") {
        return dispatch_assembly_instance(
            ctx,
            reflection,
            type_name,
            method_name,
            sig,
            receiver,
            args,
        );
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
                | HeapObject::ConstructorInfo { name, .. }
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
        ("get_IsEnum", []) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let flag = ctx
                .types
                .get(type_id)
                .is_ok_and(forge_cts::TypeDescriptor::is_enum);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                flag,
            )))))
        }
        ("get_Assembly", []) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let (asm_idx, asm_name) = ctx.types.get(type_id).map_or_else(
                |_| (0, String::from("System.Runtime")),
                |d| (d.assembly_index, d.assembly_name.clone()),
            );
            ctx.maybe_gc(&[recv_ref])?;
            let asm_ref = ctx.heap.alloc_runtime_assembly(asm_idx, asm_name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                asm_ref,
            ))))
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
                | HeapObject::ConstructorInfo { declaring_type, .. }
                | HeapObject::FieldInfo { declaring_type, .. }
                | HeapObject::PropertyInfo { declaring_type, .. } => *declaring_type,
                _ => return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null))),
            };
            ctx.maybe_gc(&[recv_ref])?;
            let rt_ref = runtime_type_for_id(ctx, reflection, declaring)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(rt_ref))))
        }
        ("get_IsStatic", []) => {
            let is_static = match ctx.heap.get(recv_ref)? {
                HeapObject::FieldInfo {
                    declaring_type,
                    name,
                    ..
                } => reflection
                    .find_field(*declaring_type, name, ctx.types)
                    .is_some_and(|f| f.is_static),
                HeapObject::MethodInfo {
                    declaring_type,
                    method_token,
                    ..
                }
                | HeapObject::ConstructorInfo {
                    declaring_type,
                    method_token,
                    ..
                } => {
                    let tok = MetadataToken::from_raw(*method_token);
                    reflection
                        .get_by_type_id(*declaring_type)
                        .and_then(|rt| rt.methods.iter().find(|m| m.token == tok))
                        .is_some_and(|m| m.is_static)
                }
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                is_static,
            )))))
        }
        ("get_IsPublic", []) => {
            let is_public = match ctx.heap.get(recv_ref)? {
                HeapObject::FieldInfo {
                    declaring_type,
                    name,
                    ..
                } => reflection
                    .find_field(*declaring_type, name, ctx.types)
                    .is_some_and(|f| f.is_public),
                HeapObject::MethodInfo {
                    declaring_type,
                    method_token,
                    ..
                }
                | HeapObject::ConstructorInfo {
                    declaring_type,
                    method_token,
                    ..
                } => {
                    let tok = MetadataToken::from_raw(*method_token);
                    reflection
                        .get_by_type_id(*declaring_type)
                        .and_then(|rt| rt.methods.iter().find(|m| m.token == tok))
                        .is_some_and(|m| m.is_public)
                }
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                is_public,
            )))))
        }
        ("get_IsConstructor", []) => {
            let is_ctor = matches!(ctx.heap.get(recv_ref)?, HeapObject::ConstructorInfo { .. });
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                is_ctor,
            )))))
        }
        ("get_FieldType", []) => {
            let (declaring_type, field_name) = {
                let (ty, _, name) = ctx.heap.field_info(recv_ref)?;
                (ty, name.to_owned())
            };
            let field_ty = reflection
                .find_field(declaring_type, &field_name, ctx.types)
                .and_then(|f| f.field_type_id)
                .unwrap_or(TypeId::OBJECT);
            ctx.maybe_gc(&[recv_ref])?;
            let rt_ref = runtime_type_for_id(ctx, reflection, field_ty)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(rt_ref))))
        }
        ("get_PropertyType", []) => {
            let (declaring_type, prop_name) = {
                let (ty, name) = ctx.heap.property_info(recv_ref)?;
                (ty, name.to_owned())
            };
            let prop_ty = reflection
                .find_property(declaring_type, &prop_name, ctx.types)
                .and_then(|p| p.property_type_id)
                .unwrap_or(TypeId::OBJECT);
            ctx.maybe_gc(&[recv_ref])?;
            let rt_ref = runtime_type_for_id(ctx, reflection, prop_ty)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(rt_ref))))
        }
        ("get_CanRead", []) => {
            let (declaring_type, prop_name) = {
                let (ty, name) = ctx.heap.property_info(recv_ref)?;
                (ty, name.to_owned())
            };
            let can = reflection
                .find_property(declaring_type, &prop_name, ctx.types)
                .is_some_and(|p| p.getter_token.is_some());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                can,
            )))))
        }
        ("get_CanWrite", []) => {
            let (declaring_type, prop_name) = {
                let (ty, name) = ctx.heap.property_info(recv_ref)?;
                (ty, name.to_owned())
            };
            let can = reflection
                .find_property(declaring_type, &prop_name, ctx.types)
                .is_some_and(|p| p.setter_token.is_some());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                can,
            )))))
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
        ("GetConstructors", []) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let ctors: Vec<(u32, String)> = reflection
                .public_constructors(type_id)
                .into_iter()
                .map(|c| (c.token.raw(), c.name.clone()))
                .collect();
            ctx.maybe_gc(&[recv_ref])?;
            let mut elems = Vec::with_capacity(ctors.len());
            for (tok_raw, name) in ctors {
                let ci = ctx.heap.alloc_constructor_info(type_id, tok_raw, name)?;
                elems.push(ManagedValue::Object(ci));
            }
            let arr = ctx.heap.alloc_array_with_elements(
                ArrayElementKind::Object(TypeId::CONSTRUCTOR_INFO),
                elems,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
        }
        ("GetConstructor", [ElementType::SzArray(_)]) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let CoreValue::ObjectRef(types_arr_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'types')",
                ));
            };
            let raw_elems = match ctx.heap.get(types_arr_ref)? {
                HeapObject::Array { elements, .. } => elements.to_managed_vec(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "Type.GetConstructor expected Type[], found {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            let mut param_type_ids = Vec::with_capacity(raw_elems.len());
            for elem in raw_elems {
                let ManagedValue::Object(tr) = elem else {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Type array element cannot be null.",
                    ));
                };
                let (tid, _) = ctx.heap.runtime_type_info(tr)?;
                param_type_ids.push(tid);
            }
            let Some(found) = reflection.find_constructor(type_id, &param_type_ids) else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)));
            };
            let tok_raw = found.token.raw();
            let ctor_name = found.name.clone();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let ci_ref = ctx
                .heap
                .alloc_constructor_info(type_id, tok_raw, ctor_name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ci_ref))))
        }
        ("GetProperties", []) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let props: Vec<(TypeId, String)> = reflection
                .public_properties(type_id, ctx.types)
                .into_iter()
                .map(|p| (p.declaring_type, p.name.clone()))
                .collect();
            ctx.maybe_gc(&[recv_ref])?;
            let mut elems = Vec::with_capacity(props.len());
            for (declaring, name) in props {
                let pi = ctx.heap.alloc_property_info(declaring, name)?;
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
            let declaring = found.declaring_type;
            let prop_name = found.name.clone();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let pi_ref = ctx.heap.alloc_property_info(declaring, prop_name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(pi_ref))))
        }
        ("GetFields", []) => {
            let (type_id, _) = ctx.heap.runtime_type_info(recv_ref)?;
            let fields: Vec<(TypeId, usize, String)> = reflection
                .public_fields(type_id, ctx.types)
                .into_iter()
                .map(|f| (f.declaring_type, f.slot, f.name.clone()))
                .collect();
            ctx.maybe_gc(&[recv_ref])?;
            let mut elems = Vec::with_capacity(fields.len());
            for (declaring, slot, name) in fields {
                let fi = ctx.heap.alloc_field_info(declaring, slot, name)?;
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
            let declaring = found.declaring_type;
            let slot = found.slot;
            let field_name = found.name.clone();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let fi_ref = ctx.heap.alloc_field_info(declaring, slot, field_name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(fi_ref))))
        }
        ("Invoke", [ElementType::SzArray(_)])
            if matches!(ctx.heap.get(recv_ref)?, HeapObject::ConstructorInfo { .. }) =>
        {
            dispatch_constructor_invoke(ctx, recv_ref, args)
        }
        ("Invoke", [ElementType::Object, ElementType::SzArray(_)]) => {
            dispatch_method_base_invoke(ctx, recv_ref, args)
        }
        ("GetValue", [ElementType::Object] | [ElementType::Object, ElementType::SzArray(_)])
            if matches!(ctx.heap.get(recv_ref)?, HeapObject::PropertyInfo { .. }) =>
        {
            dispatch_property_get_value(ctx, reflection, recv_ref, args)
        }
        (
            "SetValue",
            [ElementType::Object, ElementType::Object]
            | [
                ElementType::Object,
                ElementType::Object,
                ElementType::SzArray(_),
            ],
        ) if matches!(ctx.heap.get(recv_ref)?, HeapObject::PropertyInfo { .. }) => {
            dispatch_property_set_value(ctx, reflection, recv_ref, args)
        }
        ("GetValue", [ElementType::Object])
            if matches!(ctx.heap.get(recv_ref)?, HeapObject::FieldInfo { .. }) =>
        {
            dispatch_field_get_value(ctx, reflection, recv_ref, args)
        }
        ("SetValue", [ElementType::Object, ElementType::Object])
            if matches!(ctx.heap.get(recv_ref)?, HeapObject::FieldInfo { .. }) =>
        {
            dispatch_field_set_value(ctx, reflection, recv_ref, args)
        }
        ("IsDefined", [ElementType::Class(_), ElementType::Boolean]) => {
            let attr_ty = require_arg(args, 0)?;
            let inherit = require_arg(args, 1)?.expect_i32("MemberInfo.IsDefined")? != 0;
            dispatch_member_is_defined(ctx, reflection, recv_ref, attr_ty, inherit)
        }
        ("GetCustomAttributes", [ElementType::Boolean]) => {
            let inherit = require_arg(args, 0)?.expect_i32("MemberInfo.GetCustomAttributes")? != 0;
            dispatch_member_get_custom_attributes(ctx, reflection, recv_ref, None, inherit)
        }
        ("GetCustomAttributes", [ElementType::Class(_), ElementType::Boolean]) => {
            let attr_ty = require_arg(args, 0)?;
            let inherit = require_arg(args, 1)?.expect_i32("MemberInfo.GetCustomAttributes")? != 0;
            dispatch_member_get_custom_attributes(ctx, reflection, recv_ref, Some(attr_ty), inherit)
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn collect_member_custom_attributes<'a>(
    ctx: &CoreLibContext<'_>,
    reflection: &'a ReflectionRegistry,
    member_ref: GcRef,
    inherit: bool,
) -> Result<Vec<&'a ReflectedCustomAttribute>> {
    match ctx.heap.get(member_ref)? {
        HeapObject::RuntimeType { type_id, .. } => {
            Ok(reflection.type_custom_attributes(*type_id, inherit, ctx.types))
        }
        HeapObject::MethodInfo {
            declaring_type,
            method_token,
            ..
        }
        | HeapObject::ConstructorInfo {
            declaring_type,
            method_token,
            ..
        } => Ok(reflection
            .method_custom_attributes(*declaring_type, MetadataToken::from_raw(*method_token))
            .iter()
            .collect()),
        HeapObject::FieldInfo {
            declaring_type,
            name,
            ..
        } => Ok(reflection
            .field_custom_attributes(*declaring_type, name, ctx.types)
            .iter()
            .collect()),
        HeapObject::PropertyInfo {
            declaring_type,
            name,
            ..
        } => Ok(reflection
            .property_custom_attributes(*declaring_type, name, ctx.types)
            .iter()
            .collect()),
        other => Err(ForgeError::runtime(
            506,
            format!(
                "expected reflection MemberInfo, found {}",
                other.runtime_type_id()
            ),
        )),
    }
}

fn dispatch_member_is_defined(
    ctx: &CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    member_ref: GcRef,
    attr_type_val: CoreValue,
    inherit: bool,
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(attr_type_ref) = attr_type_val else {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentNullException,
            "Value cannot be null. (Parameter 'attributeType')",
        ));
    };
    let (filter_tid, filter_name) = ctx.heap.runtime_type_info(attr_type_ref)?;
    let attrs = collect_member_custom_attributes(ctx, reflection, member_ref, inherit)?;
    let found = attrs.iter().any(|a| {
        a.attribute_type_id
            .is_some_and(|tid| ctx.types.is_subtype_of(tid, filter_tid))
            || a.attribute_type_name == filter_name
    });
    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
        found,
    )))))
}

fn dispatch_member_get_custom_attributes(
    ctx: &mut CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    member_ref: GcRef,
    attr_type_filter: Option<CoreValue>,
    inherit: bool,
) -> Result<CoreLibOutcome> {
    let filter = match attr_type_filter {
        Some(CoreValue::ObjectRef(tr)) => {
            let (tid, name) = ctx.heap.runtime_type_info(tr)?;
            Some((tid, name.to_owned()))
        }
        Some(CoreValue::Null) => {
            return Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::ArgumentNullException,
                "Value cannot be null. (Parameter 'attributeType')",
            ));
        }
        Some(other) => {
            return Err(ForgeError::runtime(
                509,
                format!("GetCustomAttributes expected System.Type, found {other}"),
            ));
        }
        None => None,
    };

    let all = collect_member_custom_attributes(ctx, reflection, member_ref, inherit)?;
    let matched: Vec<ReflectedCustomAttribute> = all
        .into_iter()
        .filter(|a| {
            // Only instantiate attributes whose class & constructor are defined in the loaded
            // assembly (skipping compiler-internal BCL metadata attributes when unfiltered).
            if a.attribute_type_id.is_none() || a.ctor_token.is_none() {
                return false;
            }
            match &filter {
                Some((filter_tid, filter_name)) => {
                    a.attribute_type_id
                        .is_some_and(|tid| ctx.types.is_subtype_of(tid, *filter_tid))
                        || a.attribute_type_name == *filter_name
                }
                None => true,
            }
        })
        .cloned()
        .collect();

    if matched.is_empty() {
        ctx.maybe_gc(&[member_ref])?;
        let arr = ctx
            .heap
            .alloc_array(ArrayElementKind::Object(TypeId::OBJECT), 0)?;
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))));
    }

    Ok(CoreLibOutcome::BuildCustomAttributes {
        attributes: matched,
    })
}

fn extract_object_array_elements(
    ctx: &CoreLibContext<'_>,
    params_arr: CoreValue,
) -> Result<Vec<ManagedValue>> {
    match params_arr {
        CoreValue::Null => Ok(Vec::new()),
        CoreValue::ObjectRef(arr_ref) => match ctx.heap.get(arr_ref)? {
            HeapObject::Array { elements, .. } => Ok(elements.to_managed_vec()),
            other => Err(ForgeError::runtime(
                506,
                format!(
                    "expected object[] parameters array, found {}",
                    other.runtime_type_id()
                ),
            )),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("expected object[] parameters, found {other}"),
        )),
    }
}

fn is_managed_value_compatible(
    ctx: &CoreLibContext<'_>,
    elem: ManagedValue,
    expected_tid: Option<TypeId>,
) -> bool {
    let Some(target) = expected_tid else {
        return true;
    };
    if target == TypeId::OBJECT {
        return true;
    }
    match elem {
        ManagedValue::Null => !matches!(
            target,
            TypeId::BOOLEAN
                | TypeId::CHAR
                | TypeId::SBYTE
                | TypeId::BYTE
                | TypeId::INT16
                | TypeId::UINT16
                | TypeId::INT32
                | TypeId::UINT32
                | TypeId::INT64
                | TypeId::UINT64
                | TypeId::SINGLE
                | TypeId::DOUBLE
        ),
        ManagedValue::Bool(_) => target == TypeId::BOOLEAN,
        ManagedValue::I32(_) => matches!(
            target,
            TypeId::INT32
                | TypeId::UINT32
                | TypeId::INT16
                | TypeId::UINT16
                | TypeId::SBYTE
                | TypeId::BYTE
                | TypeId::CHAR
                | TypeId::BOOLEAN
        ),
        ManagedValue::I64(_) => matches!(target, TypeId::INT64 | TypeId::UINT64),
        ManagedValue::F32(_) => target == TypeId::SINGLE,
        ManagedValue::F64(_) => target == TypeId::DOUBLE,
        ManagedValue::Object(r) => match ctx.heap.get(r) {
            Ok(HeapObject::Boxed { type_id, .. }) => ctx.types.is_subtype_of(*type_id, target),
            Ok(other) => ctx.types.is_assignable_to(other.runtime_type_id(), target),
            Err(_) => false,
        },
    }
}

fn dispatch_constructor_invoke(
    ctx: &mut CoreLibContext<'_>,
    ctor_info_ref: GcRef,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let (declaring_type, method_token_raw, _) = ctx.heap.constructor_info(ctor_info_ref)?;
    let ctor_token = MetadataToken::from_raw(method_token_raw);
    let ctor_desc = ctx.types.method_descriptor(ctor_token).ok_or_else(|| {
        ForgeError::runtime(
            546,
            format!("ConstructorInfo references unknown MethodDef token {ctor_token}"),
        )
    })?;
    let raw_elements = extract_object_array_elements(ctx, require_arg(args, 0)?)?;
    if raw_elements.len() != ctor_desc.signature.params.len() {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            "Parameter count mismatch.",
        ));
    }
    let mut unboxed_args = Vec::with_capacity(raw_elements.len());
    for (elem, param_ty) in raw_elements.iter().zip(&ctor_desc.signature.params) {
        match unmarshal_reflected_arg(ctx, *elem, param_ty) {
            Ok(v) => unboxed_args.push(v),
            Err(outcome) => return Ok(outcome),
        }
    }
    Ok(CoreLibOutcome::InvokeReflectedConstructor {
        target_type: declaring_type,
        ctor_token: Some(ctor_token),
        args: unboxed_args,
    })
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

    let raw_elements = extract_object_array_elements(ctx, params_arr)?;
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
    } else if matches!(param_ty, ElementType::ValueType(_))
        && let ManagedValue::Object(boxed_ref) = elem
        && let Ok((_, inner)) = ctx.heap.get_boxed(boxed_ref)
    {
        Ok(CoreValue::from_managed(inner))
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

fn dispatch_property_set_value(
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
    let value_arg = require_arg(args, 1)?;
    if let Some(setter_tok) = prop.setter_token
        && let Some(setter_desc) = ctx.types.method_descriptor(setter_tok)
    {
        let receiver = if setter_desc.signature.has_this {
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
                        format!("PropertyInfo.SetValue expected object target, found {other}"),
                    ));
                }
            }
        } else {
            None
        };
        let Some(param_ty) = setter_desc.signature.params.last() else {
            return Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::ArgumentException,
                format!("Property '{prop_name}' setter has invalid signature."),
            ));
        };
        let mv = match value_arg {
            CoreValue::Null => ManagedValue::Null,
            CoreValue::ObjectRef(r) => ManagedValue::Object(r),
            CoreValue::I32(v) => ManagedValue::I32(v),
            CoreValue::I64(v) => ManagedValue::I64(v),
            CoreValue::F32(b) => ManagedValue::F32(b),
            CoreValue::F64(b) => ManagedValue::F64(b),
            other @ CoreValue::ByRef(_) => {
                return Err(ForgeError::runtime(
                    509,
                    format!("PropertyInfo.SetValue invalid value {other}"),
                ));
            }
        };
        let unboxed = match unmarshal_reflected_arg(ctx, mv, param_ty) {
            Ok(v) => v,
            Err(outcome) => return Ok(outcome),
        };
        return Ok(CoreLibOutcome::InvokeReflectedVoidMethod {
            method_token: setter_tok,
            receiver,
            args: vec![unboxed],
        });
    }

    Ok(CoreLibOutcome::throw_with_message(
        BuiltInExceptionKind::ArgumentException,
        format!("Property '{prop_name}' has no setter."),
    ))
}

fn box_type_for_element_type(ty: &ElementType) -> Option<TypeId> {
    match ty {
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
        ElementType::R4 => Some(TypeId::SINGLE),
        ElementType::R8 => Some(TypeId::DOUBLE),
        ElementType::IntPtr => Some(TypeId::INT_PTR),
        ElementType::UIntPtr => Some(TypeId::UINT_PTR),
        _ => None,
    }
}

fn dispatch_field_get_value(
    ctx: &mut CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    field_info_ref: GcRef,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let (declaring_type, field_slot, field_name) = {
        let (ty, slot, name) = ctx.heap.field_info(field_info_ref)?;
        (ty, slot, name.to_owned())
    };
    let is_static = reflection
        .find_field(declaring_type, &field_name, ctx.types)
        .is_some_and(|f| f.is_static);

    let (field_ty, mv, roots) = if is_static {
        let field_ty = ctx
            .types
            .get(declaring_type)?
            .static_fields
            .get(field_slot)
            .ok_or_else(|| ForgeError::runtime(507, "static FieldInfo slot out of bounds"))?
            .field_type
            .clone();
        let cv = ctx.load_byref(ByRefTarget::StaticField(declaring_type, field_slot))?;
        let mv = cv.into_managed(&field_ty)?;
        (field_ty, mv, vec![field_info_ref])
    } else {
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
        (field_ty, mv, vec![field_info_ref, obj_ref])
    };

    if let Some(bt) = box_type_for_element_type(&field_ty) {
        ctx.maybe_gc(&roots)?;
        let boxed = ctx.heap.alloc_boxed(bt, mv)?;
        Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(boxed))))
    } else {
        Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(mv))))
    }
}

fn dispatch_field_set_value(
    ctx: &mut CoreLibContext<'_>,
    reflection: &ReflectionRegistry,
    field_info_ref: GcRef,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let (declaring_type, field_slot, field_name) = {
        let (ty, slot, name) = ctx.heap.field_info(field_info_ref)?;
        (ty, slot, name.to_owned())
    };
    let is_static = reflection
        .find_field(declaring_type, &field_name, ctx.types)
        .is_some_and(|f| f.is_static);

    let target = require_arg(args, 0)?;
    let value_arg = require_arg(args, 1)?;
    let raw_mv = match value_arg {
        CoreValue::Null => ManagedValue::Null,
        CoreValue::ObjectRef(r) => ManagedValue::Object(r),
        CoreValue::I32(v) => ManagedValue::I32(v),
        CoreValue::I64(v) => ManagedValue::I64(v),
        CoreValue::F32(b) => ManagedValue::F32(b),
        CoreValue::F64(b) => ManagedValue::F64(b),
        other @ CoreValue::ByRef(_) => {
            return Err(ForgeError::runtime(
                509,
                format!("FieldInfo.SetValue invalid value {other}"),
            ));
        }
    };

    if is_static {
        let field_ty = ctx
            .types
            .get(declaring_type)?
            .static_fields
            .get(field_slot)
            .ok_or_else(|| ForgeError::runtime(507, "static FieldInfo slot out of bounds"))?
            .field_type
            .clone();
        let unboxed = match unmarshal_reflected_arg(ctx, raw_mv, &field_ty) {
            Ok(v) => v,
            Err(outcome) => return Ok(outcome),
        };
        ctx.store_byref(
            ByRefTarget::StaticField(declaring_type, field_slot),
            unboxed,
        )?;
        Ok(CoreLibOutcome::Returned(None))
    } else {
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
                    format!("FieldInfo.SetValue expected object target, found {other}"),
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
        let unboxed = match unmarshal_reflected_arg(ctx, raw_mv, &field_ty) {
            Ok(v) => v,
            Err(outcome) => return Ok(outcome),
        };
        let mv = unboxed.into_managed(&field_ty)?;
        ctx.heap.set_field(obj_ref, field_slot, mv)?;
        Ok(CoreLibOutcome::Returned(None))
    }
}
