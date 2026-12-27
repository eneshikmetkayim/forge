//! Pure-safe GC-traced `System.Collections.Immutable` intrinsics:
//! `ImmutableArray<T>`, `ImmutableList<T>`, `ImmutableDictionary<TKey, TValue>`,
//! their `Builder`s, and static factory helpers (`#![forbid(unsafe_code)]`).
//!
//! Every mutating operation on an immutable snapshot allocates a brand-new snapshot so
//! prior snapshots are guaranteed never to be mutated.

use forge_cts::default_value_for_element_type;
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, EnumeratorKind, GcRef, HeapObject, LinqSequenceKind, ManagedValue,
    SpanBacking, TypeId,
};
use forge_metadata::{ElementType, MethodSig};

use crate::enumerable::compare_managed_values;
use crate::object::managed_values_equal_with_types;
use crate::span::{snapshot_span_elements, validate_slice_range};
use crate::string_comparer::managed_values_equal_with_comparer;
use crate::{ByRefTarget, CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Helper reading an `ImmutableArray<T>` receiver (handling `ByRef` and `Null` as `default`).
fn read_immutable_array_backing(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
    default_elem_kind: ArrayElementKind,
) -> Result<(ArrayElementKind, Option<GcRef>)> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match resolved {
        CoreValue::Null => Ok((default_elem_kind, None)),
        CoreValue::ObjectRef(r) => {
            let (_, kind, backing) = ctx.heap.immutable_array_info(r)?;
            Ok((kind, backing))
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected ImmutableArray<T>, found {other}"),
        )),
    }
}

/// Snapshots the elements of an `ImmutableArray<T>` backing array into a `Vec<ManagedValue>`.
fn snapshot_array_elements(ctx: &CoreLibContext<'_>, arr_ref: GcRef) -> Result<Vec<ManagedValue>> {
    let (_, len) = ctx.heap.array_info(arr_ref)?;
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let (_, mv) = ctx.heap.get_array_element(arr_ref, i)?;
        out.push(mv);
    }
    Ok(out)
}

/// Allocates a brand-new `ImmutableArray<T>` backed by a newly allocated `HeapObject::Array`.
fn alloc_immutable_array_from_vec(
    ctx: &mut CoreLibContext<'_>,
    imm_arr_type_id: TypeId,
    elem_kind: ArrayElementKind,
    items: Vec<ManagedValue>,
    roots: &[GcRef],
) -> Result<GcRef> {
    let mut all_roots = roots.to_vec();
    for v in &items {
        if let ManagedValue::Object(r) = v {
            all_roots.push(*r);
        }
    }
    ctx.maybe_gc(&all_roots)?;
    let arr_ref = ctx.heap.alloc_array_with_elements(elem_kind, items)?;
    ctx.heap
        .alloc_immutable_array(imm_arr_type_id, elem_kind, Some(arr_ref))
}

/// Dispatches static generic methods on `System.Collections.Immutable.ImmutableArray`
/// (`Create<T>`, `CreateBuilder<T>`, `ToImmutableArray<T>(ImmutableArray<T>.Builder)`).
///
/// Note: `CreateRange<T>(IEnumerable<T>)` and `ToImmutableArray<T>(IEnumerable<T>)` are
/// dispatched via the interpreter's LINQ materialization path so arbitrary `IEnumerable<T>`
/// (including `yield return` iterators and deferred LINQ queries) are supported seamlessly.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn dispatch_immutable_array_static_generic(
    ctx: &mut CoreLibContext<'_>,
    imm_arr_type_id: TypeId,
    builder_type_id: TypeId,
    elem_type: &ElementType,
    elem_kind: ArrayElementKind,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.len()) {
        ("Create", 0) => {
            let r = alloc_immutable_array_from_vec(
                ctx,
                imm_arr_type_id,
                elem_kind,
                Vec::new(),
                &roots,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Create", 1) => {
            let first_arg = require_arg(args, 0)?;
            match sig.params.first() {
                // `Create<T>(params T[] items)`
                Some(ElementType::SzArray(_)) => {
                    let items = match first_arg {
                        CoreValue::Null => Vec::new(),
                        CoreValue::ObjectRef(arr_ref) => snapshot_array_elements(ctx, arr_ref)?,
                        other => {
                            return Err(ForgeError::runtime(
                                509,
                                format!("ImmutableArray.Create(T[]) expected array, found {other}"),
                            ));
                        }
                    };
                    let r = alloc_immutable_array_from_vec(
                        ctx,
                        imm_arr_type_id,
                        elem_kind,
                        items,
                        &roots,
                    )?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                // `Create<T>(ReadOnlySpan<T> items)` or `Create<T>(Span<T> items)`
                Some(ElementType::GenericInst { .. })
                    if matches!(
                        first_arg,
                        CoreValue::ObjectRef(r) if matches!(ctx.heap.get(r)?, HeapObject::Span { .. })
                    ) || first_arg == CoreValue::Null =>
                {
                    let items = match first_arg {
                        CoreValue::ObjectRef(span_ref) => {
                            let (_, _, _, backing, offset, length) =
                                ctx.heap.span_info(span_ref)?;
                            snapshot_span_elements(ctx.heap, backing, offset, length)?
                        }
                        _ => Vec::new(),
                    };
                    let r = alloc_immutable_array_from_vec(
                        ctx,
                        imm_arr_type_id,
                        elem_kind,
                        items,
                        &roots,
                    )?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
                // `Create<T>(T item)`
                _ => {
                    let mv = first_arg.into_managed(elem_type)?;
                    let r = alloc_immutable_array_from_vec(
                        ctx,
                        imm_arr_type_id,
                        elem_kind,
                        vec![mv],
                        &roots,
                    )?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
                }
            }
        }
        ("Create", 2) => {
            let v0 = require_arg(args, 0)?.into_managed(elem_type)?;
            let v1 = require_arg(args, 1)?.into_managed(elem_type)?;
            let r = alloc_immutable_array_from_vec(
                ctx,
                imm_arr_type_id,
                elem_kind,
                vec![v0, v1],
                &roots,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Create", 3) => {
            // Either `Create<T>(T[] items, int start, int length)`,
            // `Create<T>(ImmutableArray<T> items, int start, int length)`,
            // or `Create<T>(T item1, T item2, T item3)`.
            let is_slice_overload = matches!(
                sig.params.as_slice(),
                [
                    ElementType::SzArray(_) | ElementType::GenericInst { .. },
                    ElementType::I4,
                    ElementType::I4
                ]
            ) && *elem_type != ElementType::I4;
            let is_array_slice = matches!(sig.params.first(), Some(ElementType::SzArray(_)));
            if is_array_slice {
                let arr_arg = require_arg(args, 0)?;
                let start =
                    require_arg(args, 1)?.expect_i32("ImmutableArray.Create(T[],int,int)")?;
                let length =
                    require_arg(args, 2)?.expect_i32("ImmutableArray.Create(T[],int,int)")?;
                let CoreValue::ObjectRef(arr_ref) = arr_arg else {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentNullException,
                    ));
                };
                let (_, arr_len) = ctx.heap.array_info(arr_ref)?;
                let Some((off, cnt)) = validate_slice_range(arr_len, start, Some(length)) else {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    ));
                };
                let mut items = Vec::with_capacity(cnt);
                for i in 0..cnt {
                    items.push(ctx.heap.get_array_element(arr_ref, off + i)?.1);
                }
                let r =
                    alloc_immutable_array_from_vec(ctx, imm_arr_type_id, elem_kind, items, &roots)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))));
            }
            if is_slice_overload
                && let CoreValue::ObjectRef(ia_ref) = require_arg(args, 0)?
                && matches!(ctx.heap.get(ia_ref)?, HeapObject::ImmutableArray { .. })
            {
                let start =
                    require_arg(args, 1)?.expect_i32("ImmutableArray.Create(IA,int,int)")?;
                let length =
                    require_arg(args, 2)?.expect_i32("ImmutableArray.Create(IA,int,int)")?;
                let (_, _, backing) = ctx.heap.immutable_array_info(ia_ref)?;
                let Some(arr_ref) = backing else {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::NullReferenceException,
                    ));
                };
                let (_, arr_len) = ctx.heap.array_info(arr_ref)?;
                let Some((off, cnt)) = validate_slice_range(arr_len, start, Some(length)) else {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    ));
                };
                let mut items = Vec::with_capacity(cnt);
                for i in 0..cnt {
                    items.push(ctx.heap.get_array_element(arr_ref, off + i)?.1);
                }
                let r =
                    alloc_immutable_array_from_vec(ctx, imm_arr_type_id, elem_kind, items, &roots)?;
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))));
            }
            let v0 = require_arg(args, 0)?.into_managed(elem_type)?;
            let v1 = require_arg(args, 1)?.into_managed(elem_type)?;
            let v2 = require_arg(args, 2)?.into_managed(elem_type)?;
            let r = alloc_immutable_array_from_vec(
                ctx,
                imm_arr_type_id,
                elem_kind,
                vec![v0, v1, v2],
                &roots,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Create", 4) => {
            let v0 = require_arg(args, 0)?.into_managed(elem_type)?;
            let v1 = require_arg(args, 1)?.into_managed(elem_type)?;
            let v2 = require_arg(args, 2)?.into_managed(elem_type)?;
            let v3 = require_arg(args, 3)?.into_managed(elem_type)?;
            let r = alloc_immutable_array_from_vec(
                ctx,
                imm_arr_type_id,
                elem_kind,
                vec![v0, v1, v2, v3],
                &roots,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("CreateBuilder", 0) => {
            ctx.maybe_gc(&roots)?;
            let b = ctx
                .heap
                .alloc_immutable_array_builder(builder_type_id, elem_kind, 8)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(b))))
        }
        ("CreateBuilder", 1) => {
            let cap = require_arg(args, 0)?.expect_i32("ImmutableArray.CreateBuilder(int)")?;
            let Ok(cap_u) = usize::try_from(cap) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let b = ctx
                .heap
                .alloc_immutable_array_builder(builder_type_id, elem_kind, cap_u)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(b))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Collections.Immutable.ImmutableArray<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap operations fail.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn dispatch_immutable_array_instance(
    ctx: &mut CoreLibContext<'_>,
    imm_arr_type_id: TypeId,
    ro_span_type_id: TypeId,
    ro_mem_type_id: TypeId,
    builder_type_id: TypeId,
    enum_type_id: TypeId,
    elem_type: &ElementType,
    elem_kind: ArrayElementKind,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(Some(receiver), args);
    let (actual_kind, backing_opt) = read_immutable_array_backing(ctx, receiver, elem_kind)?;

    match (method_name, sig.params.len()) {
        ("get_IsDefault", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            backing_opt.is_none(),
        ))))),
        ("get_IsDefaultOrEmpty", 0) => {
            let is_empty = match backing_opt {
                None => true,
                Some(arr_ref) => ctx.heap.array_info(arr_ref)?.1 == 0,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                is_empty,
            )))))
        }
        ("get_IsEmpty", 0) => {
            let Some(arr_ref) = backing_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                ));
            };
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                len == 0,
            )))))
        }
        ("get_Length", 0) => {
            let Some(arr_ref) = backing_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                ));
            };
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            let len_i32 = i32::try_from(len)
                .map_err(|_| ForgeError::runtime(541, "ImmutableArray<T>.Length exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(len_i32))))
        }
        ("get_Item", 1) => {
            let Some(arr_ref) = backing_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                ));
            };
            let idx = require_arg(args, 0)?.expect_i32("ImmutableArray<T>::get_Item(int)")?;
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            if idx_u >= len {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            }
            let (_, mv) = ctx.heap.get_array_element(arr_ref, idx_u)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(mv))))
        }
        ("ItemRef", 1) => {
            let Some(arr_ref) = backing_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                ));
            };
            let idx = require_arg(args, 0)?.expect_i32("ImmutableArray<T>::ItemRef(int)")?;
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            if idx_u >= len {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ByRef(
                ByRefTarget::ArrayElem(arr_ref, idx_u),
            ))))
        }
        ("Add", 1) => {
            let Some(arr_ref) = backing_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                ));
            };
            let mv = require_arg(args, 0)?.into_managed(elem_type)?;
            let mut items = snapshot_array_elements(ctx, arr_ref)?;
            items.push(mv);
            let r =
                alloc_immutable_array_from_vec(ctx, imm_arr_type_id, actual_kind, items, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("AddRange", 1) => {
            // Fast path when `items` is an `ImmutableArray<T>` (or `Array`/`List`);
            // arbitrary `IEnumerable<T>` is intercepted by the interpreter's LINQ path.
            let Some(arr_ref) = backing_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                ));
            };
            let other = require_arg(args, 0)?;
            let mut items = snapshot_array_elements(ctx, arr_ref)?;
            match other {
                CoreValue::ObjectRef(or) => match ctx.heap.get(or)? {
                    HeapObject::ImmutableArray { backing, .. } => {
                        let Some(other_arr) = *backing else {
                            return Ok(CoreLibOutcome::throw(
                                BuiltInExceptionKind::ArgumentNullException,
                            ));
                        };
                        items.extend(snapshot_array_elements(ctx, other_arr)?);
                    }
                    HeapObject::Array { .. } => {
                        items.extend(snapshot_array_elements(ctx, or)?);
                    }
                    HeapObject::List {
                        items: list_items, ..
                    }
                    | HeapObject::ImmutableList {
                        items: list_items, ..
                    } => {
                        items.extend_from_slice(list_items);
                    }
                    _ => return Ok(CoreLibOutcome::NotHandled),
                },
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentNullException,
                    ));
                }
                _ => return Ok(CoreLibOutcome::NotHandled),
            }
            let r =
                alloc_immutable_array_from_vec(ctx, imm_arr_type_id, actual_kind, items, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Insert", 2) => {
            let Some(arr_ref) = backing_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                ));
            };
            let idx = require_arg(args, 0)?.expect_i32("ImmutableArray<T>::Insert(int, T)")?;
            let mv = require_arg(args, 1)?.into_managed(elem_type)?;
            let mut items = snapshot_array_elements(ctx, arr_ref)?;
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if idx_u > items.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            items.insert(idx_u, mv);
            let r =
                alloc_immutable_array_from_vec(ctx, imm_arr_type_id, actual_kind, items, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Remove", 1) => {
            let Some(arr_ref) = backing_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                ));
            };
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let mut items = snapshot_array_elements(ctx, arr_ref)?;
            if let Some(pos) = items
                .iter()
                .position(|&it| managed_values_equal_with_types(ctx.heap, ctx.types, it, needle))
            {
                let _ = items.remove(pos);
            }
            let r =
                alloc_immutable_array_from_vec(ctx, imm_arr_type_id, actual_kind, items, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("RemoveAt", 1) => {
            let Some(arr_ref) = backing_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                ));
            };
            let idx = require_arg(args, 0)?.expect_i32("ImmutableArray<T>::RemoveAt(int)")?;
            let mut items = snapshot_array_elements(ctx, arr_ref)?;
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if idx_u >= items.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let _ = items.remove(idx_u);
            let r =
                alloc_immutable_array_from_vec(ctx, imm_arr_type_id, actual_kind, items, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("SetItem", 2) => {
            let Some(arr_ref) = backing_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                ));
            };
            let idx = require_arg(args, 0)?.expect_i32("ImmutableArray<T>::SetItem(int, T)")?;
            let mv = require_arg(args, 1)?.into_managed(elem_type)?;
            let mut items = snapshot_array_elements(ctx, arr_ref)?;
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            let Some(slot) = items.get_mut(idx_u) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            *slot = mv;
            let r =
                alloc_immutable_array_from_vec(ctx, imm_arr_type_id, actual_kind, items, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Clear", 0) => {
            let r = alloc_immutable_array_from_vec(
                ctx,
                imm_arr_type_id,
                actual_kind,
                Vec::new(),
                &roots,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Contains", 1) => {
            let Some(arr_ref) = backing_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                ));
            };
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let items = snapshot_array_elements(ctx, arr_ref)?;
            let found = items
                .iter()
                .any(|&it| managed_values_equal_with_types(ctx.heap, ctx.types, it, needle));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("IndexOf", 1..=3) => {
            let Some(arr_ref) = backing_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                ));
            };
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let items = snapshot_array_elements(ctx, arr_ref)?;
            let start = if sig.params.len() >= 2 {
                require_arg(args, 1)?.expect_i32("ImmutableArray<T>::IndexOf")?
            } else {
                0
            };
            let count_opt = if sig.params.len() >= 3 {
                Some(require_arg(args, 2)?.expect_i32("ImmutableArray<T>::IndexOf")?)
            } else {
                None
            };
            let Some((off, cnt)) = validate_slice_range(items.len(), start, count_opt) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let idx = items[off..off + cnt]
                .iter()
                .position(|&it| managed_values_equal_with_types(ctx.heap, ctx.types, it, needle))
                .and_then(|p| i32::try_from(off + p).ok())
                .unwrap_or(-1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        ("Sort", 0) => {
            let Some(arr_ref) = backing_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                ));
            };
            let mut items = snapshot_array_elements(ctx, arr_ref)?;
            items.sort_by(|&a, &b| {
                compare_managed_values(ctx.heap, a, b).unwrap_or(core::cmp::Ordering::Equal)
            });
            let r =
                alloc_immutable_array_from_vec(ctx, imm_arr_type_id, actual_kind, items, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("AsSpan", 0) => {
            ctx.maybe_gc(&roots)?;
            let (backing, len) = match backing_opt {
                None => (SpanBacking::Empty, 0),
                Some(arr_ref) => (SpanBacking::Array(arr_ref), ctx.heap.array_info(arr_ref)?.1),
            };
            let span_ref =
                ctx.heap
                    .alloc_span(ro_span_type_id, true, actual_kind, backing, 0, len)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                span_ref,
            ))))
        }
        ("AsSpan", 2) => {
            let start = require_arg(args, 0)?.expect_i32("ImmutableArray<T>::AsSpan(int, int)")?;
            let length = require_arg(args, 1)?.expect_i32("ImmutableArray<T>::AsSpan(int, int)")?;
            let total = match backing_opt {
                None => 0,
                Some(arr_ref) => ctx.heap.array_info(arr_ref)?.1,
            };
            let Some((off, len)) = validate_slice_range(total, start, Some(length)) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let backing = backing_opt.map_or(SpanBacking::Empty, SpanBacking::Array);
            ctx.maybe_gc(&roots)?;
            let span_ref =
                ctx.heap
                    .alloc_span(ro_span_type_id, true, actual_kind, backing, off, len)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                span_ref,
            ))))
        }
        ("AsMemory", 0) => {
            ctx.maybe_gc(&roots)?;
            let (backing, len) = match backing_opt {
                None => (SpanBacking::Empty, 0),
                Some(arr_ref) => (SpanBacking::Array(arr_ref), ctx.heap.array_info(arr_ref)?.1),
            };
            let mem_ref =
                ctx.heap
                    .alloc_memory(ro_mem_type_id, true, actual_kind, backing, 0, len)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                mem_ref,
            ))))
        }
        ("ToBuilder", 0) => {
            let Some(arr_ref) = backing_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                ));
            };
            let items = snapshot_array_elements(ctx, arr_ref)?;
            let cap = items.len();
            ctx.maybe_gc(&roots)?;
            let b_ref =
                ctx.heap
                    .alloc_immutable_array_builder(builder_type_id, actual_kind, cap)?;
            if let HeapObject::ImmutableArrayBuilder {
                items: dst,
                capacity,
                ..
            } = ctx.heap.get_mut(b_ref)?
            {
                *dst = items;
                *capacity = cap;
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(b_ref))))
        }
        ("GetEnumerator", 0) => {
            let Some(arr_ref) = backing_opt else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::NullReferenceException,
                ));
            };
            ctx.maybe_gc(&roots)?;
            let enum_ref = ctx.heap.alloc_enumerator(
                enum_type_id,
                EnumeratorKind::Collection {
                    source: arr_ref,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                enum_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Collections.Immutable.ImmutableArray<T>.Builder`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap operations fail.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn dispatch_immutable_array_builder_instance(
    ctx: &mut CoreLibContext<'_>,
    imm_arr_type_id: TypeId,
    enum_type_id: TypeId,
    elem_type: &ElementType,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(builder_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("ImmutableArray<T>.Builder::{method_name} requires receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.len()) {
        ("get_Count", 0) => {
            let HeapObject::ImmutableArrayBuilder { items, .. } = ctx.heap.get(builder_ref)? else {
                return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
            };
            let cnt = i32::try_from(items.len()).unwrap_or(i32::MAX);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(cnt))))
        }
        ("get_Capacity", 0) => {
            let HeapObject::ImmutableArrayBuilder {
                items, capacity, ..
            } = ctx.heap.get(builder_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
            };
            let cap = i32::try_from((*capacity).max(items.len())).unwrap_or(i32::MAX);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(cap))))
        }
        ("set_Capacity", 1) => {
            let new_cap =
                require_arg(args, 0)?.expect_i32("ImmutableArray<T>.Builder::set_Capacity")?;
            let Ok(new_cap_u) = usize::try_from(new_cap) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let HeapObject::ImmutableArrayBuilder {
                items, capacity, ..
            } = ctx.heap.get_mut(builder_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
            };
            if new_cap_u < items.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            *capacity = new_cap_u;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Item", 1) => {
            let idx = require_arg(args, 0)?.expect_i32("ImmutableArray<T>.Builder::get_Item")?;
            let HeapObject::ImmutableArrayBuilder { items, .. } = ctx.heap.get(builder_ref)? else {
                return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
            };
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            let Some(&mv) = items.get(idx_u) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(mv))))
        }
        ("set_Item", 2) => {
            let idx = require_arg(args, 0)?.expect_i32("ImmutableArray<T>.Builder::set_Item")?;
            let mv = require_arg(args, 1)?.into_managed(elem_type)?;
            let HeapObject::ImmutableArrayBuilder { items, .. } = ctx.heap.get_mut(builder_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
            };
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            let Some(slot) = items.get_mut(idx_u) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            *slot = mv;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Add", 1) => {
            let mv = require_arg(args, 0)?.into_managed(elem_type)?;
            let HeapObject::ImmutableArrayBuilder {
                items, capacity, ..
            } = ctx.heap.get_mut(builder_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
            };
            items.push(mv);
            if items.len() > *capacity {
                *capacity = items.len().next_power_of_two().max(8);
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Insert", 2) => {
            let idx = require_arg(args, 0)?.expect_i32("ImmutableArray<T>.Builder::Insert")?;
            let mv = require_arg(args, 1)?.into_managed(elem_type)?;
            let HeapObject::ImmutableArrayBuilder {
                items, capacity, ..
            } = ctx.heap.get_mut(builder_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
            };
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if idx_u > items.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            items.insert(idx_u, mv);
            if items.len() > *capacity {
                *capacity = items.len().next_power_of_two().max(8);
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Remove", 1) => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let snapshot = {
                let HeapObject::ImmutableArrayBuilder { items, .. } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
                };
                items.clone()
            };
            if let Some(pos) = snapshot
                .iter()
                .position(|&it| managed_values_equal_with_types(ctx.heap, ctx.types, it, needle))
            {
                if let HeapObject::ImmutableArrayBuilder { items, .. } =
                    ctx.heap.get_mut(builder_ref)?
                {
                    let _ = items.remove(pos);
                }
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("RemoveAt", 1) => {
            let idx = require_arg(args, 0)?.expect_i32("ImmutableArray<T>.Builder::RemoveAt")?;
            let HeapObject::ImmutableArrayBuilder { items, .. } = ctx.heap.get_mut(builder_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
            };
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if idx_u >= items.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let _ = items.remove(idx_u);
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Clear", 0) => {
            let HeapObject::ImmutableArrayBuilder { items, .. } = ctx.heap.get_mut(builder_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
            };
            items.clear();
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Contains", 1) => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let snapshot = {
                let HeapObject::ImmutableArrayBuilder { items, .. } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
                };
                items.clone()
            };
            let found = snapshot
                .iter()
                .any(|&it| managed_values_equal_with_types(ctx.heap, ctx.types, it, needle));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("IndexOf", 1) => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let snapshot = {
                let HeapObject::ImmutableArrayBuilder { items, .. } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
                };
                items.clone()
            };
            let idx = snapshot
                .iter()
                .position(|&it| managed_values_equal_with_types(ctx.heap, ctx.types, it, needle))
                .and_then(|p| i32::try_from(p).ok())
                .unwrap_or(-1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        ("Sort", 0) => {
            let mut snapshot = {
                let HeapObject::ImmutableArrayBuilder { items, .. } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
                };
                items.clone()
            };
            snapshot.sort_by(|&a, &b| {
                compare_managed_values(ctx.heap, a, b).unwrap_or(core::cmp::Ordering::Equal)
            });
            if let HeapObject::ImmutableArrayBuilder { items, .. } =
                ctx.heap.get_mut(builder_ref)?
            {
                *items = snapshot;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("ToImmutable", 0) => {
            let (elem_kind, snapshot) = {
                let HeapObject::ImmutableArrayBuilder {
                    element_kind,
                    items,
                    ..
                } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
                };
                (*element_kind, items.clone())
            };
            let r =
                alloc_immutable_array_from_vec(ctx, imm_arr_type_id, elem_kind, snapshot, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("MoveToImmutable", 0) => {
            let (elem_kind, count, capacity, snapshot) = {
                let HeapObject::ImmutableArrayBuilder {
                    element_kind,
                    items,
                    capacity,
                    ..
                } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
                };
                (*element_kind, items.len(), *capacity, items.clone())
            };
            // In .NET, `MoveToImmutable()` throws `InvalidOperationException` if `Count != Capacity`.
            if count != capacity {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::InvalidOperationException,
                    "Capacity must equal Count when calling MoveToImmutable.",
                ));
            }
            if let HeapObject::ImmutableArrayBuilder {
                items, capacity, ..
            } = ctx.heap.get_mut(builder_ref)?
            {
                items.clear();
                *capacity = 0;
            }
            let r =
                alloc_immutable_array_from_vec(ctx, imm_arr_type_id, elem_kind, snapshot, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("ToArray", 0) => {
            let (elem_kind, snapshot) = {
                let HeapObject::ImmutableArrayBuilder {
                    element_kind,
                    items,
                    ..
                } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(506, "expected ImmutableArrayBuilder"));
                };
                (*element_kind, items.clone())
            };
            ctx.maybe_gc(&roots)?;
            let arr_ref = ctx.heap.alloc_array_with_elements(elem_kind, snapshot)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }
        ("GetEnumerator", 0) => {
            ctx.maybe_gc(&roots)?;
            let enum_ref = ctx.heap.alloc_enumerator(
                enum_type_id,
                EnumeratorKind::Collection {
                    source: builder_ref,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                enum_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches static generic methods on `System.Collections.Immutable.ImmutableList`
/// (`Create<T>`, `CreateBuilder<T>`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_immutable_list_static_generic(
    ctx: &mut CoreLibContext<'_>,
    imm_list_type_id: TypeId,
    builder_type_id: TypeId,
    elem_type: &ElementType,
    elem_kind: ArrayElementKind,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.len()) {
        ("Create", 0) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_list(imm_list_type_id, elem_kind, Vec::new())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Create", 1) => {
            let first_arg = require_arg(args, 0)?;
            let items = match sig.params.first() {
                Some(ElementType::SzArray(_)) => match first_arg {
                    CoreValue::Null => Vec::new(),
                    CoreValue::ObjectRef(arr_ref) => snapshot_array_elements(ctx, arr_ref)?,
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("ImmutableList.Create(T[]) expected array, found {other}"),
                        ));
                    }
                },
                Some(ElementType::GenericInst { .. })
                    if matches!(
                        first_arg,
                        CoreValue::ObjectRef(r) if matches!(ctx.heap.get(r)?, HeapObject::Span { .. })
                    ) || first_arg == CoreValue::Null =>
                {
                    match first_arg {
                        CoreValue::ObjectRef(span_ref) => {
                            let (_, _, _, backing, offset, length) =
                                ctx.heap.span_info(span_ref)?;
                            snapshot_span_elements(ctx.heap, backing, offset, length)?
                        }
                        _ => Vec::new(),
                    }
                }
                _ => vec![first_arg.into_managed(elem_type)?],
            };
            let mut all_roots = roots;
            for v in &items {
                if let ManagedValue::Object(r) = v {
                    all_roots.push(*r);
                }
            }
            ctx.maybe_gc(&all_roots)?;
            let r = ctx
                .heap
                .alloc_immutable_list(imm_list_type_id, elem_kind, items)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("CreateBuilder", 0) => {
            ctx.maybe_gc(&roots)?;
            let r =
                ctx.heap
                    .alloc_immutable_list_builder(builder_type_id, elem_kind, Vec::new())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Collections.Immutable.ImmutableList<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap operations fail.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn dispatch_immutable_list_instance(
    ctx: &mut CoreLibContext<'_>,
    imm_list_type_id: TypeId,
    builder_type_id: TypeId,
    enum_type_id: TypeId,
    elem_type: &ElementType,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(list_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("ImmutableList<T>::{method_name} requires receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.len()) {
        ("get_Count", 0) => {
            let (_, _, items) = ctx.heap.immutable_list_info(list_ref)?;
            let cnt = i32::try_from(items.len()).unwrap_or(i32::MAX);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(cnt))))
        }
        ("get_IsEmpty", 0) => {
            let (_, _, items) = ctx.heap.immutable_list_info(list_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                items.is_empty(),
            )))))
        }
        ("get_Item", 1) => {
            let idx = require_arg(args, 0)?.expect_i32("ImmutableList<T>::get_Item(int)")?;
            let (_, _, items) = ctx.heap.immutable_list_info(list_ref)?;
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(&mv) = items.get(idx_u) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(mv))))
        }
        ("Add", 1) => {
            let mv = require_arg(args, 0)?.into_managed(elem_type)?;
            let (_, kind, items) = ctx.heap.immutable_list_info(list_ref)?;
            let mut next = items.to_vec();
            next.push(mv);
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_list(imm_list_type_id, kind, next)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Insert", 2) => {
            let idx = require_arg(args, 0)?.expect_i32("ImmutableList<T>::Insert(int, T)")?;
            let mv = require_arg(args, 1)?.into_managed(elem_type)?;
            let (_, kind, items) = ctx.heap.immutable_list_info(list_ref)?;
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if idx_u > items.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let mut next = items.to_vec();
            next.insert(idx_u, mv);
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_list(imm_list_type_id, kind, next)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Remove", 1) => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let (_, kind, items) = ctx.heap.immutable_list_info(list_ref)?;
            let mut next = items.to_vec();
            if let Some(pos) = next
                .iter()
                .position(|&it| managed_values_equal_with_types(ctx.heap, ctx.types, it, needle))
            {
                let _ = next.remove(pos);
            }
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_list(imm_list_type_id, kind, next)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("RemoveAt", 1) => {
            let idx = require_arg(args, 0)?.expect_i32("ImmutableList<T>::RemoveAt(int)")?;
            let (_, kind, items) = ctx.heap.immutable_list_info(list_ref)?;
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if idx_u >= items.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let mut next = items.to_vec();
            let _ = next.remove(idx_u);
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_list(imm_list_type_id, kind, next)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("SetItem", 2) => {
            let idx = require_arg(args, 0)?.expect_i32("ImmutableList<T>::SetItem(int, T)")?;
            let mv = require_arg(args, 1)?.into_managed(elem_type)?;
            let (_, kind, items) = ctx.heap.immutable_list_info(list_ref)?;
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if idx_u >= items.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let mut next = items.to_vec();
            next[idx_u] = mv;
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_list(imm_list_type_id, kind, next)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Clear", 0) => {
            let (_, kind, _) = ctx.heap.immutable_list_info(list_ref)?;
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_list(imm_list_type_id, kind, Vec::new())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Contains", 1) => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let (_, _, items) = ctx.heap.immutable_list_info(list_ref)?;
            let snapshot = items.to_vec();
            let found = snapshot
                .iter()
                .any(|&it| managed_values_equal_with_types(ctx.heap, ctx.types, it, needle));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("IndexOf", 1..=3) => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let (_, _, items) = ctx.heap.immutable_list_info(list_ref)?;
            let snapshot = items.to_vec();
            let start = if sig.params.len() >= 2 {
                require_arg(args, 1)?.expect_i32("ImmutableList<T>::IndexOf")?
            } else {
                0
            };
            let count_opt = if sig.params.len() >= 3 {
                Some(require_arg(args, 2)?.expect_i32("ImmutableList<T>::IndexOf")?)
            } else {
                None
            };
            let Some((off, cnt)) = validate_slice_range(snapshot.len(), start, count_opt) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let idx = snapshot[off..off + cnt]
                .iter()
                .position(|&it| managed_values_equal_with_types(ctx.heap, ctx.types, it, needle))
                .and_then(|p| i32::try_from(off + p).ok())
                .unwrap_or(-1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        ("Sort", 0) => {
            let (_, kind, items) = ctx.heap.immutable_list_info(list_ref)?;
            let mut next = items.to_vec();
            next.sort_by(|&a, &b| {
                compare_managed_values(ctx.heap, a, b).unwrap_or(core::cmp::Ordering::Equal)
            });
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_list(imm_list_type_id, kind, next)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("ToBuilder", 0) => {
            let (_, kind, items) = ctx.heap.immutable_list_info(list_ref)?;
            let next = items.to_vec();
            ctx.maybe_gc(&roots)?;
            let b = ctx
                .heap
                .alloc_immutable_list_builder(builder_type_id, kind, next)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(b))))
        }
        ("GetEnumerator", 0) => {
            ctx.maybe_gc(&roots)?;
            let enum_ref = ctx.heap.alloc_enumerator(
                enum_type_id,
                EnumeratorKind::Collection {
                    source: list_ref,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                enum_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Collections.Immutable.ImmutableList<T>.Builder`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap operations fail.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn dispatch_immutable_list_builder_instance(
    ctx: &mut CoreLibContext<'_>,
    imm_list_type_id: TypeId,
    enum_type_id: TypeId,
    elem_type: &ElementType,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(builder_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("ImmutableList<T>.Builder::{method_name} requires receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.len()) {
        ("get_Count", 0) => {
            let HeapObject::ImmutableListBuilder { items, .. } = ctx.heap.get(builder_ref)? else {
                return Err(ForgeError::runtime(506, "expected ImmutableListBuilder"));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                i32::try_from(items.len()).unwrap_or(i32::MAX),
            ))))
        }
        ("get_Item", 1) => {
            let idx = require_arg(args, 0)?.expect_i32("ImmutableList<T>.Builder::get_Item")?;
            let HeapObject::ImmutableListBuilder { items, .. } = ctx.heap.get(builder_ref)? else {
                return Err(ForgeError::runtime(506, "expected ImmutableListBuilder"));
            };
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(&mv) = items.get(idx_u) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(mv))))
        }
        ("set_Item", 2) => {
            let idx = require_arg(args, 0)?.expect_i32("ImmutableList<T>.Builder::set_Item")?;
            let mv = require_arg(args, 1)?.into_managed(elem_type)?;
            let HeapObject::ImmutableListBuilder { items, .. } = ctx.heap.get_mut(builder_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ImmutableListBuilder"));
            };
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(slot) = items.get_mut(idx_u) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            *slot = mv;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Add", 1) => {
            let mv = require_arg(args, 0)?.into_managed(elem_type)?;
            let HeapObject::ImmutableListBuilder { items, .. } = ctx.heap.get_mut(builder_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ImmutableListBuilder"));
            };
            items.push(mv);
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Insert", 2) => {
            let idx = require_arg(args, 0)?.expect_i32("ImmutableList<T>.Builder::Insert")?;
            let mv = require_arg(args, 1)?.into_managed(elem_type)?;
            let HeapObject::ImmutableListBuilder { items, .. } = ctx.heap.get_mut(builder_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ImmutableListBuilder"));
            };
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if idx_u > items.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            items.insert(idx_u, mv);
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Remove", 1) => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let snapshot = {
                let HeapObject::ImmutableListBuilder { items, .. } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(506, "expected ImmutableListBuilder"));
                };
                items.clone()
            };
            if let Some(pos) = snapshot
                .iter()
                .position(|&it| managed_values_equal_with_types(ctx.heap, ctx.types, it, needle))
            {
                if let HeapObject::ImmutableListBuilder { items, .. } =
                    ctx.heap.get_mut(builder_ref)?
                {
                    let _ = items.remove(pos);
                }
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("RemoveAt", 1) => {
            let idx = require_arg(args, 0)?.expect_i32("ImmutableList<T>.Builder::RemoveAt")?;
            let HeapObject::ImmutableListBuilder { items, .. } = ctx.heap.get_mut(builder_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ImmutableListBuilder"));
            };
            let Ok(idx_u) = usize::try_from(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if idx_u >= items.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let _ = items.remove(idx_u);
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Clear", 0) => {
            let HeapObject::ImmutableListBuilder { items, .. } = ctx.heap.get_mut(builder_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ImmutableListBuilder"));
            };
            items.clear();
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Contains", 1) => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let snapshot = {
                let HeapObject::ImmutableListBuilder { items, .. } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(506, "expected ImmutableListBuilder"));
                };
                items.clone()
            };
            let found = snapshot
                .iter()
                .any(|&it| managed_values_equal_with_types(ctx.heap, ctx.types, it, needle));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("IndexOf", 1) => {
            let needle = require_arg(args, 0)?.into_managed(elem_type)?;
            let snapshot = {
                let HeapObject::ImmutableListBuilder { items, .. } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(506, "expected ImmutableListBuilder"));
                };
                items.clone()
            };
            let idx = snapshot
                .iter()
                .position(|&it| managed_values_equal_with_types(ctx.heap, ctx.types, it, needle))
                .and_then(|p| i32::try_from(p).ok())
                .unwrap_or(-1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        ("ToImmutable", 0) => {
            let (kind, snapshot) = {
                let HeapObject::ImmutableListBuilder {
                    element_kind,
                    items,
                    ..
                } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(506, "expected ImmutableListBuilder"));
                };
                (*element_kind, items.clone())
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_list(imm_list_type_id, kind, snapshot)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("GetEnumerator", 0) => {
            ctx.maybe_gc(&roots)?;
            let enum_ref = ctx.heap.alloc_enumerator(
                enum_type_id,
                EnumeratorKind::Collection {
                    source: builder_ref,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                enum_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn find_imm_dict_key_index(
    ctx: &CoreLibContext<'_>,
    comparer: Option<GcRef>,
    entries: &[(ManagedValue, ManagedValue)],
    needle: ManagedValue,
) -> Option<usize> {
    for (idx, &(k, _)) in entries.iter().enumerate() {
        if managed_values_equal_with_comparer(ctx.heap, ctx.types, comparer, k, needle) {
            return Some(idx);
        }
    }
    None
}

/// Dispatches static generic methods on `System.Collections.Immutable.ImmutableDictionary`
/// (`Create<K, V>([comparer[, valComparer]])`, `CreateBuilder<K, V>([comparer[, valComparer]])`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_immutable_dict_static_generic(
    ctx: &mut CoreLibContext<'_>,
    imm_dict_type_id: TypeId,
    builder_type_id: TypeId,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.len()) {
        ("Create", 0..=2) => {
            let comparer = args.first().copied().and_then(CoreValue::as_gc_ref);
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_dictionary(imm_dict_type_id, comparer, Vec::new())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("CreateBuilder", 0..=2) => {
            let comparer = args.first().copied().and_then(CoreValue::as_gc_ref);
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_immutable_dictionary_builder(
                builder_type_id,
                comparer,
                Vec::new(),
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Collections.Immutable.ImmutableDictionary<TKey, TValue>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap operations fail.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn dispatch_immutable_dict_instance(
    ctx: &mut CoreLibContext<'_>,
    imm_dict_type_id: TypeId,
    builder_type_id: TypeId,
    enum_type_id: TypeId,
    kvp_type_id: TypeId,
    key_type: &ElementType,
    val_type: &ElementType,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(dict_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("ImmutableDictionary<K, V>::{method_name} requires receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.len()) {
        ("get_Count", 0) => {
            let (_, _, entries) = ctx.heap.immutable_dictionary_info(dict_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                i32::try_from(entries.len()).unwrap_or(i32::MAX),
            ))))
        }
        ("get_IsEmpty", 0) => {
            let (_, _, entries) = ctx.heap.immutable_dictionary_info(dict_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                entries.is_empty(),
            )))))
        }
        ("get_KeyComparer", 0) => {
            let (_, comparer, _) = ctx.heap.immutable_dictionary_info(dict_ref)?;
            if let Some(cmp) = comparer {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cmp))))
            } else {
                ctx.maybe_gc(&roots)?;
                let cmp = ctx
                    .heap
                    .alloc_string_comparer(forge_gc::StringComparerKind::Default)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cmp))))
            }
        }
        ("get_Item", 1) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let (_, comparer, entries) = ctx.heap.immutable_dictionary_info(dict_ref)?;
            if let Some(idx) = find_imm_dict_key_index(ctx, comparer, entries, key) {
                let val = entries[idx].1;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(val))))
            } else {
                Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::KeyNotFoundException,
                ))
            }
        }
        ("ContainsKey", 1) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let (_, comparer, entries) = ctx.heap.immutable_dictionary_info(dict_ref)?;
            let found = find_imm_dict_key_index(ctx, comparer, entries, key).is_some();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("ContainsValue", 1) => {
            let needle = require_arg(args, 0)?.into_managed(val_type)?;
            let (_, _, entries) = ctx.heap.immutable_dictionary_info(dict_ref)?;
            let snapshot = entries.to_vec();
            let found = snapshot
                .iter()
                .any(|&(_, v)| managed_values_equal_with_types(ctx.heap, ctx.types, v, needle));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("TryGetValue", 2) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let out_target = require_arg(args, 1)?
                .expect_byref("ImmutableDictionary<K, V>::TryGetValue(K, out V)")?;
            let found_val = {
                let (_, comparer, entries) = ctx.heap.immutable_dictionary_info(dict_ref)?;
                find_imm_dict_key_index(ctx, comparer, entries, key).map(|idx| entries[idx].1)
            };
            if let Some(val) = found_val {
                ctx.store_byref(out_target, CoreValue::from_managed(val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let def = default_value_for_element_type(val_type);
                ctx.store_byref(out_target, CoreValue::from_managed(def))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("Add", 2) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let val = require_arg(args, 1)?.into_managed(val_type)?;
            let (_, comparer, entries) = ctx.heap.immutable_dictionary_info(dict_ref)?;
            if let Some(idx) = find_imm_dict_key_index(ctx, comparer, entries, key) {
                let existing_val = entries[idx].1;
                if managed_values_equal_with_types(ctx.heap, ctx.types, existing_val, val) {
                    return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        dict_ref,
                    ))));
                }
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "An item with the same key has already been added.",
                ));
            }
            let mut next = entries.to_vec();
            next.push((key, val));
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_dictionary(imm_dict_type_id, comparer, next)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("SetItem", 2) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let val = require_arg(args, 1)?.into_managed(val_type)?;
            let (_, comparer, entries) = ctx.heap.immutable_dictionary_info(dict_ref)?;
            let existing_idx = find_imm_dict_key_index(ctx, comparer, entries, key);
            let mut next = entries.to_vec();
            if let Some(idx) = existing_idx {
                next[idx] = (key, val);
            } else {
                next.push((key, val));
            }
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_dictionary(imm_dict_type_id, comparer, next)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Remove", 1) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let (_, comparer, entries) = ctx.heap.immutable_dictionary_info(dict_ref)?;
            let existing_idx = find_imm_dict_key_index(ctx, comparer, entries, key);
            let Some(idx) = existing_idx else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                    dict_ref,
                ))));
            };
            let mut next = entries.to_vec();
            let _ = next.remove(idx);
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_dictionary(imm_dict_type_id, comparer, next)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("Clear", 0) => {
            let (_, comparer, _) = ctx.heap.immutable_dictionary_info(dict_ref)?;
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_dictionary(imm_dict_type_id, comparer, Vec::new())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("WithComparers", 1 | 2) => {
            let new_comparer = require_arg(args, 0)?.as_gc_ref();
            let (_, _, entries) = ctx.heap.immutable_dictionary_info(dict_ref)?;
            let snapshot = entries.to_vec();
            let mut deduped: Vec<(ManagedValue, ManagedValue)> = Vec::with_capacity(snapshot.len());
            for (k, v) in snapshot {
                if find_imm_dict_key_index(ctx, new_comparer, &deduped, k).is_some() {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentException,
                        "An item with the same key has already been added.",
                    ));
                }
                deduped.push((k, v));
            }
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_dictionary(imm_dict_type_id, new_comparer, deduped)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_Keys", 0) => {
            ctx.maybe_gc(&roots)?;
            let seq = ctx.heap.alloc_linq_sequence(
                TypeId::LINQ_SEQUENCE,
                LinqSequenceKind::DictionaryKeys { dict: dict_ref },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(seq))))
        }
        ("get_Values", 0) => {
            ctx.maybe_gc(&roots)?;
            let seq = ctx.heap.alloc_linq_sequence(
                TypeId::LINQ_SEQUENCE,
                LinqSequenceKind::DictionaryValues { dict: dict_ref },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(seq))))
        }
        ("ToBuilder", 0) => {
            let (_, comparer, entries) = ctx.heap.immutable_dictionary_info(dict_ref)?;
            let next = entries.to_vec();
            ctx.maybe_gc(&roots)?;
            let b = ctx
                .heap
                .alloc_immutable_dictionary_builder(builder_type_id, comparer, next)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(b))))
        }
        ("GetEnumerator", 0) => {
            ctx.maybe_gc(&roots)?;
            let enum_ref = ctx.heap.alloc_enumerator(
                enum_type_id,
                EnumeratorKind::Dictionary {
                    dict: dict_ref,
                    kvp_type_id,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                enum_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Collections.Immutable.ImmutableDictionary<K, V>.Builder`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap operations fail.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn dispatch_immutable_dict_builder_instance(
    ctx: &mut CoreLibContext<'_>,
    imm_dict_type_id: TypeId,
    enum_type_id: TypeId,
    kvp_type_id: TypeId,
    key_type: &ElementType,
    val_type: &ElementType,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(builder_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!(
                "ImmutableDictionary<K, V>.Builder::{method_name} requires receiver, found {receiver}"
            ),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.len()) {
        ("get_Count", 0) => {
            let HeapObject::ImmutableDictionaryBuilder { entries, .. } =
                ctx.heap.get(builder_ref)?
            else {
                return Err(ForgeError::runtime(
                    506,
                    "expected ImmutableDictionaryBuilder",
                ));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                i32::try_from(entries.len()).unwrap_or(i32::MAX),
            ))))
        }
        ("get_KeyComparer", 0) => {
            let HeapObject::ImmutableDictionaryBuilder { comparer, .. } =
                ctx.heap.get(builder_ref)?
            else {
                return Err(ForgeError::runtime(
                    506,
                    "expected ImmutableDictionaryBuilder",
                ));
            };
            if let Some(cmp) = *comparer {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cmp))))
            } else {
                ctx.maybe_gc(&roots)?;
                let cmp = ctx
                    .heap
                    .alloc_string_comparer(forge_gc::StringComparerKind::Default)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cmp))))
            }
        }
        ("get_Item", 1) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let HeapObject::ImmutableDictionaryBuilder {
                comparer, entries, ..
            } = ctx.heap.get(builder_ref)?
            else {
                return Err(ForgeError::runtime(
                    506,
                    "expected ImmutableDictionaryBuilder",
                ));
            };
            if let Some(idx) = find_imm_dict_key_index(ctx, *comparer, entries, key) {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                    entries[idx].1,
                ))))
            } else {
                Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::KeyNotFoundException,
                ))
            }
        }
        ("set_Item", 2) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let val = require_arg(args, 1)?.into_managed(val_type)?;
            let existing_idx = {
                let HeapObject::ImmutableDictionaryBuilder {
                    comparer, entries, ..
                } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(
                        506,
                        "expected ImmutableDictionaryBuilder",
                    ));
                };
                find_imm_dict_key_index(ctx, *comparer, entries, key)
            };
            if let HeapObject::ImmutableDictionaryBuilder { entries, .. } =
                ctx.heap.get_mut(builder_ref)?
            {
                if let Some(idx) = existing_idx {
                    entries[idx] = (key, val);
                } else {
                    entries.push((key, val));
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Add", 2) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let val = require_arg(args, 1)?.into_managed(val_type)?;
            let existing = {
                let HeapObject::ImmutableDictionaryBuilder {
                    comparer, entries, ..
                } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(
                        506,
                        "expected ImmutableDictionaryBuilder",
                    ));
                };
                find_imm_dict_key_index(ctx, *comparer, entries, key).map(|idx| entries[idx].1)
            };
            if let Some(existing_val) = existing {
                if managed_values_equal_with_types(ctx.heap, ctx.types, existing_val, val) {
                    return Ok(CoreLibOutcome::Returned(None));
                }
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "An item with the same key has already been added.",
                ));
            }
            if let HeapObject::ImmutableDictionaryBuilder { entries, .. } =
                ctx.heap.get_mut(builder_ref)?
            {
                entries.push((key, val));
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Remove", 1) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let existing_idx = {
                let HeapObject::ImmutableDictionaryBuilder {
                    comparer, entries, ..
                } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(
                        506,
                        "expected ImmutableDictionaryBuilder",
                    ));
                };
                find_imm_dict_key_index(ctx, *comparer, entries, key)
            };
            if let Some(idx) = existing_idx {
                if let HeapObject::ImmutableDictionaryBuilder { entries, .. } =
                    ctx.heap.get_mut(builder_ref)?
                {
                    let _ = entries.remove(idx);
                }
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("ContainsKey", 1) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let HeapObject::ImmutableDictionaryBuilder {
                comparer, entries, ..
            } = ctx.heap.get(builder_ref)?
            else {
                return Err(ForgeError::runtime(
                    506,
                    "expected ImmutableDictionaryBuilder",
                ));
            };
            let found = find_imm_dict_key_index(ctx, *comparer, entries, key).is_some();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("TryGetValue", 2) => {
            let key = require_arg(args, 0)?.into_managed(key_type)?;
            if key.is_null() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let out_target = require_arg(args, 1)?
                .expect_byref("ImmutableDictionary<K, V>.Builder::TryGetValue")?;
            let found_val = {
                let HeapObject::ImmutableDictionaryBuilder {
                    comparer, entries, ..
                } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(
                        506,
                        "expected ImmutableDictionaryBuilder",
                    ));
                };
                find_imm_dict_key_index(ctx, *comparer, entries, key).map(|idx| entries[idx].1)
            };
            if let Some(val) = found_val {
                ctx.store_byref(out_target, CoreValue::from_managed(val))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1))))
            } else {
                let def = default_value_for_element_type(val_type);
                ctx.store_byref(out_target, CoreValue::from_managed(def))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))))
            }
        }
        ("Clear", 0) => {
            if let HeapObject::ImmutableDictionaryBuilder { entries, .. } =
                ctx.heap.get_mut(builder_ref)?
            {
                entries.clear();
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Keys", 0) => {
            ctx.maybe_gc(&roots)?;
            let seq = ctx.heap.alloc_linq_sequence(
                TypeId::LINQ_SEQUENCE,
                LinqSequenceKind::DictionaryKeys { dict: builder_ref },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(seq))))
        }
        ("get_Values", 0) => {
            ctx.maybe_gc(&roots)?;
            let seq = ctx.heap.alloc_linq_sequence(
                TypeId::LINQ_SEQUENCE,
                LinqSequenceKind::DictionaryValues { dict: builder_ref },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(seq))))
        }
        ("ToImmutable", 0) => {
            let (comparer, snapshot) = {
                let HeapObject::ImmutableDictionaryBuilder {
                    comparer, entries, ..
                } = ctx.heap.get(builder_ref)?
                else {
                    return Err(ForgeError::runtime(
                        506,
                        "expected ImmutableDictionaryBuilder",
                    ));
                };
                (*comparer, entries.clone())
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_immutable_dictionary(imm_dict_type_id, comparer, snapshot)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("GetEnumerator", 0) => {
            ctx.maybe_gc(&roots)?;
            let enum_ref = ctx.heap.alloc_enumerator(
                enum_type_id,
                EnumeratorKind::Dictionary {
                    dict: builder_ref,
                    kvp_type_id,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                enum_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
