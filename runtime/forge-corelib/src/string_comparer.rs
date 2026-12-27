//! `System.StringComparer` (`Ordinal`, `OrdinalIgnoreCase`) intrinsics and comparer-aware
//! equality / hashing / ordering helpers shared by `Dictionary<K, V>`, `HashSet<T>`, and
//! `System.Linq.Enumerable`.

use forge_cts::TypeTable;
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcHeap, GcRef, HeapObject, ManagedValue, StringComparerKind};
use forge_metadata::{ElementType, MethodSig};

use crate::object::{managed_value_hash_code, managed_values_equal_with_types};
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, require_arg};

/// Extracts the active [`StringComparerKind`] from an optional managed comparer handle.
pub fn comparer_kind(heap: &GcHeap, comparer: Option<GcRef>) -> StringComparerKind {
    comparer
        .and_then(|r| heap.string_comparer_kind(r))
        .unwrap_or(StringComparerKind::Default)
}

/// Ordinal case-insensitive string equality matching `.NET 10` `StringComparer.OrdinalIgnoreCase`.
pub(crate) fn eq_ordinal_ignore_case(a: &str, b: &str) -> bool {
    let mut ia = a.encode_utf16();
    let mut ib = b.encode_utf16();
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return true,
            (Some(ua), Some(ub)) => {
                if fold_utf16_unit(ua) != fold_utf16_unit(ub) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Lexicographical UTF-16 ordinal string comparison matching `.NET 10` `StringComparer.Ordinal.Compare`.
pub(crate) fn cmp_ordinal(a: &str, b: &str) -> i32 {
    let mut ia = a.encode_utf16();
    let mut ib = b.encode_utf16();
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return 0,
            (None, Some(_)) => return -1,
            (Some(_), None) => return 1,
            (Some(ua), Some(ub)) => {
                if ua != ub {
                    return i32::from(ua) - i32::from(ub);
                }
            }
        }
    }
}

/// Lexicographical case-insensitive UTF-16 ordinal string comparison matching `.NET 10`
/// `StringComparer.OrdinalIgnoreCase.Compare`.
pub(crate) fn cmp_ordinal_ignore_case(a: &str, b: &str) -> i32 {
    let mut ia = a.encode_utf16();
    let mut ib = b.encode_utf16();
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return 0,
            (None, Some(_)) => return -1,
            (Some(_), None) => return 1,
            (Some(ua), Some(ub)) => {
                let fa = fold_utf16_unit(ua);
                let fb = fold_utf16_unit(ub);
                if fa != fb {
                    return i32::from(fa) - i32::from(fb);
                }
            }
        }
    }
}

/// Deterministic FNV-1a UTF-16 hash code for `StringComparer.Ordinal.GetHashCode`.
pub(crate) fn hash_ordinal(s: &str) -> i32 {
    let mut h: u32 = 2_166_136_261;
    for unit in s.encode_utf16() {
        h ^= u32::from(unit);
        h = h.wrapping_mul(16_777_619);
    }
    h.cast_signed()
}

/// Deterministic FNV-1a folded UTF-16 hash code for `StringComparer.OrdinalIgnoreCase.GetHashCode`
/// (guaranteed identical for any two strings where [`eq_ordinal_ignore_case`] returns `true`).
pub(crate) fn hash_ordinal_ignore_case(s: &str) -> i32 {
    let mut h: u32 = 2_166_136_261;
    for unit in s.encode_utf16() {
        h ^= u32::from(fold_utf16_unit(unit));
        h = h.wrapping_mul(16_777_619);
    }
    h.cast_signed()
}

/// Compares two [`ManagedValue`] entries honoring an optional `IEqualityComparer<T>` /
/// `StringComparer` handle.
pub fn managed_values_equal_with_comparer(
    heap: &GcHeap,
    types: &TypeTable,
    comparer: Option<GcRef>,
    lhs: ManagedValue,
    rhs: ManagedValue,
) -> bool {
    if comparer_kind(heap, comparer) == StringComparerKind::OrdinalIgnoreCase
        && let (ManagedValue::Object(a), ManagedValue::Object(b)) = (lhs, rhs)
        && let (Ok(HeapObject::String(s1)), Ok(HeapObject::String(s2))) = (heap.get(a), heap.get(b))
    {
        return eq_ordinal_ignore_case(s1, s2);
    }
    managed_values_equal_with_types(heap, types, lhs, rhs)
}

/// Dispatches static properties/methods on `System.StringComparer` (`Ordinal`,
/// `OrdinalIgnoreCase`, `InvariantCulture`, `InvariantCultureIgnoreCase`, `FromComparison`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument conversion or heap allocation fails.
pub fn dispatch_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let kind = match (method_name, sig.params.as_slice()) {
        ("get_Ordinal" | "get_InvariantCulture" | "get_CurrentCulture", []) => {
            StringComparerKind::Ordinal
        }
        (
            "get_OrdinalIgnoreCase"
            | "get_InvariantCultureIgnoreCase"
            | "get_CurrentCultureIgnoreCase",
            [],
        ) => StringComparerKind::OrdinalIgnoreCase,
        ("FromComparison", [_]) => {
            let cmp = require_arg(args, 0)?.expect_i32("StringComparer.FromComparison")?;
            match cmp {
                0 | 2 | 4 => StringComparerKind::Ordinal,
                1 | 3 | 5 => StringComparerKind::OrdinalIgnoreCase,
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentException,
                    ));
                }
            }
        }
        _ => return Ok(CoreLibOutcome::NotHandled),
    };
    ctx.maybe_gc(&[])?;
    let r = ctx.heap.alloc_string_comparer(kind)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
}

/// Dispatches instance methods on `System.StringComparer` and `IEqualityComparer<T>`
/// (`Equals`, `GetHashCode`, `Compare`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if receiver/arguments mismatch or heap access fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_instance(
    ctx: &mut CoreLibContext<'_>,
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
            format!("StringComparer::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let kind = ctx
        .heap
        .string_comparer_kind(recv_ref)
        .unwrap_or(StringComparerKind::Default);

    match (method_name, sig.params.len()) {
        ("Equals", 2) if sig.return_type == ElementType::Boolean => {
            let lhs = require_arg(args, 0)?;
            let rhs = require_arg(args, 1)?;
            let eq = match (lhs, rhs) {
                (CoreValue::Null, CoreValue::Null) => true,
                (CoreValue::Null, _) | (_, CoreValue::Null) => false,
                (CoreValue::ObjectRef(a), CoreValue::ObjectRef(b)) => {
                    if let (Ok(HeapObject::String(s1)), Ok(HeapObject::String(s2))) =
                        (ctx.heap.get(a), ctx.heap.get(b))
                    {
                        match kind {
                            StringComparerKind::OrdinalIgnoreCase => eq_ordinal_ignore_case(s1, s2),
                            StringComparerKind::Default | StringComparerKind::Ordinal => s1 == s2,
                        }
                    } else {
                        managed_values_equal_with_types(
                            ctx.heap,
                            ctx.types,
                            ManagedValue::Object(a),
                            ManagedValue::Object(b),
                        )
                    }
                }
                (a, b) => {
                    let ma = a.into_managed(&ElementType::Object)?;
                    let mb = b.into_managed(&ElementType::Object)?;
                    managed_values_equal_with_types(ctx.heap, ctx.types, ma, mb)
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 1) if sig.return_type == ElementType::I4 => {
            let val = require_arg(args, 0)?;
            match val {
                CoreValue::Null => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'obj')",
                )),
                CoreValue::ObjectRef(r) => {
                    if let Ok(HeapObject::String(s)) = ctx.heap.get(r) {
                        let h = match kind {
                            StringComparerKind::OrdinalIgnoreCase => hash_ordinal_ignore_case(s),
                            StringComparerKind::Default | StringComparerKind::Ordinal => {
                                hash_ordinal(s)
                            }
                        };
                        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(h))))
                    } else {
                        let h =
                            managed_value_hash_code(ctx.heap, ctx.types, ManagedValue::Object(r));
                        Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(h))))
                    }
                }
                other => {
                    let mv = other.into_managed(&ElementType::Object)?;
                    let h = managed_value_hash_code(ctx.heap, ctx.types, mv);
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(h))))
                }
            }
        }
        ("Compare", 2) if sig.return_type == ElementType::I4 => {
            let lhs = require_arg(args, 0)?;
            let rhs = require_arg(args, 1)?;
            let cmp = match (lhs, rhs) {
                (CoreValue::Null, CoreValue::Null) => 0,
                (CoreValue::Null, CoreValue::ObjectRef(_)) => -1,
                (CoreValue::ObjectRef(_), CoreValue::Null) => 1,
                (CoreValue::ObjectRef(a), CoreValue::ObjectRef(b)) => {
                    let s1 = ctx.heap.get_string(a)?;
                    let s2 = ctx.heap.get_string(b)?;
                    match kind {
                        StringComparerKind::OrdinalIgnoreCase => cmp_ordinal_ignore_case(s1, s2),
                        StringComparerKind::Default | StringComparerKind::Ordinal => {
                            cmp_ordinal(s1, s2)
                        }
                    }
                }
                _ => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentException,
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(cmp))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[inline]
fn fold_utf16_unit(unit: u16) -> u16 {
    if (u16::from(b'a')..=u16::from(b'z')).contains(&unit) {
        return unit - 32;
    }
    if unit < 128 {
        return unit;
    }
    if let Some(ch) = char::from_u32(u32::from(unit)) {
        let mut upper = ch.to_uppercase();
        if let Some(first) = upper.next()
            && upper.next().is_none()
            && let Ok(u) = u16::try_from(u32::from(first))
        {
            return u;
        }
    }
    unit
}
