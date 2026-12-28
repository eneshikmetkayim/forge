//! `System.String` static and instance intrinsics with UTF-16 `.NET 10` indexing and
//! bounds checking.

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, ManagedValue};
use forge_metadata::{ElementType, MethodSig};

use crate::interpolated::{
    format_composite_string, format_composite_string_with_hints, format_value_with_spec,
};
use crate::object::format_core_value_to_string;
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

fn extract_string_or_empty(
    ctx: &CoreLibContext<'_>,
    value: CoreValue,
    context: &str,
) -> Result<String> {
    match value {
        CoreValue::Null => Ok(String::new()),
        CoreValue::ObjectRef(r) => Ok(ctx.heap.get_string(r)?.to_owned()),
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.String or null in {context}, found {other}"),
        )),
    }
}

fn require_string_arg(
    ctx: &CoreLibContext<'_>,
    value: CoreValue,
    context: &str,
) -> Result<Option<String>> {
    match value {
        CoreValue::Null => Ok(None),
        CoreValue::ObjectRef(r) => Ok(Some(ctx.heap.get_string(r)?.to_owned())),
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.String in {context}, found {other}"),
        )),
    }
}

fn utf16_index_of_subslice(haystack: &[u16], needle: &[u16], start_index: usize) -> i32 {
    if needle.is_empty() {
        return i32::try_from(start_index).unwrap_or(-1);
    }
    if start_index > haystack.len() || needle.len() > haystack.len() - start_index {
        return -1;
    }
    let search_slice = &haystack[start_index..];
    for (offset, window) in search_slice.windows(needle.len()).enumerate() {
        if window == needle {
            return i32::try_from(start_index + offset).unwrap_or(-1);
        }
    }
    -1
}

/// Returns `true` for `StringComparison` ignore-case variants:
/// `CurrentCultureIgnoreCase (1)`, `InvariantCultureIgnoreCase (3)`, `OrdinalIgnoreCase (5)`.
const fn is_ignore_case(comparison: i32) -> bool {
    matches!(comparison, 1 | 3 | 5)
}

fn validate_string_comparison(comparison: i32) -> bool {
    (0..=5).contains(&comparison)
}

fn fold_utf16_unit(unit: u16) -> u16 {
    if unit < 128 {
        #[allow(clippy::cast_possible_truncation)]
        return u16::from((unit as u8).to_ascii_uppercase());
    }
    if let Some(ch) = char::from_u32(u32::from(unit)) {
        let mut up = ch.to_uppercase();
        if let Some(first) = up.next()
            && up.next().is_none()
            && let Ok(u) = u16::try_from(u32::from(first))
        {
            return u;
        }
    }
    unit
}

fn utf16_units_equal(a: &[u16], b: &[u16], ignore_case: bool) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if !ignore_case {
        return a == b;
    }
    a.iter()
        .zip(b.iter())
        .all(|(&x, &y)| fold_utf16_unit(x) == fold_utf16_unit(y))
}

fn utf16_index_of_cmp(
    haystack: &[u16],
    needle: &[u16],
    start_index: usize,
    ignore_case: bool,
) -> i32 {
    if !ignore_case {
        return utf16_index_of_subslice(haystack, needle, start_index);
    }
    if needle.is_empty() {
        return i32::try_from(start_index).unwrap_or(-1);
    }
    if start_index > haystack.len() || needle.len() > haystack.len() - start_index {
        return -1;
    }
    for offset in start_index..=(haystack.len() - needle.len()) {
        if utf16_units_equal(&haystack[offset..offset + needle.len()], needle, true) {
            return i32::try_from(offset).unwrap_or(-1);
        }
    }
    -1
}

fn utf16_last_index_of_cmp(
    haystack: &[u16],
    needle: &[u16],
    start_index: usize,
    ignore_case: bool,
) -> i32 {
    if haystack.is_empty() {
        return if needle.is_empty() { 0 } else { -1 };
    }
    if needle.is_empty() {
        return i32::try_from(start_index).unwrap_or(-1);
    }
    if needle.len() > haystack.len() {
        return -1;
    }
    let max_start = start_index.min(haystack.len() - needle.len());
    for pos in (0..=max_start).rev() {
        if utf16_units_equal(&haystack[pos..pos + needle.len()], needle, ignore_case) {
            return i32::try_from(pos).unwrap_or(-1);
        }
    }
    -1
}

fn apply_split_options(parts: Vec<String>, options: i32) -> Vec<String> {
    let remove_empty = (options & 1) != 0;
    let trim_entries = (options & 2) != 0;
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        let item = if trim_entries {
            part.trim().to_owned()
        } else {
            part
        };
        if remove_empty && item.is_empty() {
            continue;
        }
        out.push(item);
    }
    out
}

fn alloc_string_array(
    ctx: &mut CoreLibContext<'_>,
    parts: Vec<String>,
    roots: &[forge_gc::GcRef],
) -> Result<CoreValue> {
    ctx.maybe_gc(roots)?;
    let mut elems = Vec::with_capacity(parts.len());
    for part in parts {
        let s = ctx.heap.alloc_string(part)?;
        elems.push(ManagedValue::Object(s));
    }
    let arr = ctx
        .heap
        .alloc_array_with_elements(ArrayElementKind::String, elems)?;
    Ok(CoreValue::ObjectRef(arr))
}

fn extract_utf16_array(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<Option<Vec<u16>>> {
    match val {
        CoreValue::Null => Ok(None),
        CoreValue::ObjectRef(arr_ref) => {
            if let forge_gc::HeapObject::Array { elements, .. } = ctx.heap.get(arr_ref)?
                && let Some(slice) = elements.as_u16_slice()
            {
                return Ok(Some(slice.to_vec()));
            }
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            let mut out = Vec::with_capacity(len);
            for i in 0..len {
                if let ManagedValue::I32(v) = ctx.heap.get_array_element(arr_ref, i)?.1 {
                    let b = v.to_le_bytes();
                    out.push(u16::from_le_bytes([b[0], b[1]]));
                }
            }
            Ok(Some(out))
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected char[] or null, found {other}"),
        )),
    }
}

/// Dispatches `new string(...)` constructors (`char[]`, `char[], int, int`, `char, int`,
/// `ReadOnlySpan<char>`).
#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [ElementType::SzArray(inner)] if **inner == ElementType::Char => {
            let text = match extract_utf16_array(ctx, require_arg(args, 0)?)? {
                None => String::new(),
                Some(units) => String::from_utf16_lossy(&units),
            };
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        [
            ElementType::SzArray(inner),
            ElementType::I4,
            ElementType::I4,
        ] if **inner == ElementType::Char => {
            let Some(units) = extract_utf16_array(ctx, require_arg(args, 0)?)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let start = require_arg(args, 1)?.expect_i32("String..ctor(char[], int, int)")?;
            let length = require_arg(args, 2)?.expect_i32("String..ctor(char[], int, int)")?;
            let (Ok(s), Ok(l)) = (usize::try_from(start), usize::try_from(length)) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(end) = s.checked_add(l) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(slice) = units.get(s..end) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let text = String::from_utf16_lossy(slice);
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        [ElementType::Char, ElementType::I4] => {
            let ch_raw = require_arg(args, 0)?.expect_i32("String..ctor(char, int)")?;
            let count = require_arg(args, 1)?.expect_i32("String..ctor(char, int)")?;
            let Ok(n) = usize::try_from(count) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let max_temp = ctx.host.resource_limits().max_temp_alloc_bytes;
            if n.saturating_mul(2) > max_temp {
                return Err(ForgeError::runtime(
                    503,
                    format!("String..ctor(char, {n}) exceeds max_temp_alloc_bytes ({max_temp})"),
                ));
            }
            let b = ch_raw.to_le_bytes();
            let unit = u16::from_le_bytes([b[0], b[1]]);
            let mut units = Vec::new();
            units.try_reserve_exact(n).map_err(|_| {
                ForgeError::runtime(503, format!("String..ctor(char, {n}) reservation failed"))
            })?;
            units.resize(n, unit);
            let text = String::from_utf16_lossy(&units);
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        [ElementType::GenericInst { .. }] => {
            let arg = require_arg(args, 0)?;
            let resolved = match arg {
                CoreValue::ByRef(target) => ctx.load_byref(target)?,
                other => other,
            };
            let text = match resolved {
                CoreValue::Null => String::new(),
                CoreValue::ObjectRef(span_ref) => {
                    let (_, _, _, backing, offset, length) = ctx.heap.span_info(span_ref)?;
                    let elems =
                        crate::span::snapshot_span_elements(ctx.heap, backing, offset, length)?;
                    let units: Vec<u16> = elems
                        .iter()
                        .map(|mv| match mv {
                            ManagedValue::I32(x) => {
                                let b = x.to_le_bytes();
                                u16::from_le_bytes([b[0], b[1]])
                            }
                            _ => 0,
                        })
                        .collect();
                    String::from_utf16_lossy(&units)
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("String..ctor(ReadOnlySpan<char>) expected span, found {other}"),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn extract_char_array(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<Option<Vec<char>>> {
    match val {
        CoreValue::Null => Ok(None),
        CoreValue::ObjectRef(arr_ref) => {
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            let mut out = Vec::with_capacity(len);
            for i in 0..len {
                if let ManagedValue::I32(v) = ctx.heap.get_array_element(arr_ref, i)?.1 {
                    let ch = char::from_u32(u32::from(u16::try_from(v & 0xFFFF).unwrap_or(0)))
                        .unwrap_or(char::REPLACEMENT_CHARACTER);
                    out.push(ch);
                }
            }
            Ok(Some(out))
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected char[] or null, found {other}"),
        )),
    }
}

fn extract_string_array_opt(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
) -> Result<Option<Vec<String>>> {
    match val {
        CoreValue::Null => Ok(None),
        CoreValue::ObjectRef(arr_ref) => {
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            let mut out = Vec::with_capacity(len);
            for i in 0..len {
                match ctx.heap.get_array_element(arr_ref, i)?.1 {
                    ManagedValue::Null => out.push(String::new()),
                    ManagedValue::Object(s) => out.push(ctx.heap.get_string(s)?.to_owned()),
                    _ => {}
                }
            }
            Ok(Some(out))
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected string[] or null, found {other}"),
        )),
    }
}

fn split_by_chars(source: &str, seps: Option<&[char]>, options: i32) -> Vec<String> {
    let raw_parts: Vec<String> = match seps {
        None | Some([]) => source
            .split(char::is_whitespace)
            .map(str::to_owned)
            .collect(),
        Some(chars) => source
            .split(|c| chars.contains(&c))
            .map(str::to_owned)
            .collect(),
    };
    apply_split_options(raw_parts, options)
}

fn split_by_strings(source: &str, seps: &[String], options: i32) -> Vec<String> {
    let active: Vec<&str> = seps
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    if active.is_empty() {
        return apply_split_options(vec![source.to_owned()], options);
    }
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < source.len() {
        let rest = &source[i..];
        if let Some(matched) = active.iter().find(|&&sep| rest.starts_with(sep)) {
            parts.push(source[start..i].to_owned());
            i += matched.len();
            start = i;
        } else if let Some(ch) = rest.chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    parts.push(source[start..].to_owned());
    apply_split_options(parts, options)
}

fn replace_ignore_case(source: &str, old_val: &str, new_val: &str) -> String {
    let hay: Vec<u16> = source.encode_utf16().collect();
    let needle: Vec<u16> = old_val.encode_utf16().collect();
    let repl: Vec<u16> = new_val.encode_utf16().collect();
    let mut out: Vec<u16> = Vec::with_capacity(hay.len());
    let mut i = 0usize;
    while i < hay.len() {
        if i + needle.len() <= hay.len()
            && utf16_units_equal(&hay[i..i + needle.len()], &needle, true)
        {
            out.extend_from_slice(&repl);
            i += needle.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    String::from_utf16_lossy(&out)
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(this_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("System.String::{method_name} requires string receiver, found {receiver}"),
        ));
    };

    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("get_Length", [], ElementType::I4) => {
            let utf16_len = ctx.heap.get_string(this_ref)?.encode_utf16().count();
            let len_i32 = i32::try_from(utf16_len)
                .map_err(|_| ForgeError::runtime(541, "string length exceeds int32"))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(len_i32))))
        }
        ("GetEnumerator", [], _) => {
            ctx.maybe_gc(&[this_ref])?;
            let enum_ref = ctx.heap.alloc_enumerator(
                forge_gc::TypeId::CHAR_ENUMERATOR,
                forge_gc::EnumeratorKind::StringChars {
                    string_ref: this_ref,
                    index: 0,
                    current: ManagedValue::I32(0),
                },
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                enum_ref,
            ))))
        }
        ("get_Chars", [ElementType::I4], ElementType::Char) => {
            let index = require_arg(args, 0)?.expect_i32("System.String::get_Chars")?;
            let units: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let Ok(idx) = usize::try_from(index) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            let Some(&unit) = units.get(idx) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::IndexOutOfRangeException,
                ));
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                unit,
            )))))
        }
        ("Equals", [ElementType::String], ElementType::Boolean) => {
            let lhs = ctx.heap.get_string(this_ref)?;
            let eq = match require_arg(args, 0)? {
                CoreValue::Null => false,
                CoreValue::ObjectRef(other_ref) => lhs == ctx.heap.get_string(other_ref)?,
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("expected string or null for String::Equals, found {other}"),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("ToCharArray", [], _) => {
            let chars: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let arr_ref = ctx.heap.alloc_array_with_storage(
                ArrayElementKind::U16,
                forge_gc::ArrayStorage::U16(chars),
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }
        ("EnumerateRunes", [], _) => {
            let roots = collect_roots(Some(receiver), args);
            let enum_ref = crate::base64url_rune::alloc_string_rune_enumerator_for_string(
                ctx, this_ref, &roots,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                enum_ref,
            ))))
        }
        ("Contains", [ElementType::String], ElementType::Boolean) => {
            let Some(needle) =
                require_string_arg(ctx, require_arg(args, 0)?, "System.String::Contains")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let found = ctx.heap.get_string(this_ref)?.contains(needle.as_str());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("Contains", [ElementType::Char], ElementType::Boolean) => {
            let ch_raw = require_arg(args, 0)?.expect_i32("System.String::Contains(char)")?;
            let needle = u16::try_from(ch_raw & 0xFFFF).unwrap_or(0);
            let found = ctx
                .heap
                .get_string(this_ref)?
                .encode_utf16()
                .any(|u| u == needle);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("StartsWith", [ElementType::String], ElementType::Boolean) => {
            let Some(prefix) =
                require_string_arg(ctx, require_arg(args, 0)?, "System.String::StartsWith")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let matched = ctx.heap.get_string(this_ref)?.starts_with(prefix.as_str());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                matched,
            )))))
        }
        ("StartsWith", [ElementType::Char], ElementType::Boolean) => {
            let ch_raw = require_arg(args, 0)?.expect_i32("System.String::StartsWith(char)")?;
            let needle = u16::try_from(ch_raw & 0xFFFF).unwrap_or(0);
            let matched = ctx
                .heap
                .get_string(this_ref)?
                .encode_utf16()
                .next()
                .is_some_and(|u| u == needle);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                matched,
            )))))
        }
        ("EndsWith", [ElementType::String], ElementType::Boolean) => {
            let Some(suffix) =
                require_string_arg(ctx, require_arg(args, 0)?, "System.String::EndsWith")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let matched = ctx.heap.get_string(this_ref)?.ends_with(suffix.as_str());
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                matched,
            )))))
        }
        ("EndsWith", [ElementType::Char], ElementType::Boolean) => {
            let ch_raw = require_arg(args, 0)?.expect_i32("System.String::EndsWith(char)")?;
            let needle = u16::try_from(ch_raw & 0xFFFF).unwrap_or(0);
            let matched = ctx
                .heap
                .get_string(this_ref)?
                .encode_utf16()
                .last()
                .is_some_and(|u| u == needle);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                matched,
            )))))
        }
        ("Substring", [ElementType::I4], ElementType::String) => {
            let start = require_arg(args, 0)?.expect_i32("System.String::Substring(int)")?;
            let units: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let Ok(start_idx) = usize::try_from(start) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if start_idx > units.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let sub = String::from_utf16_lossy(&units[start_idx..]);
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(sub)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("Substring", [ElementType::I4, ElementType::I4], ElementType::String) => {
            let start = require_arg(args, 0)?.expect_i32("System.String::Substring(int, int)")?;
            let length = require_arg(args, 1)?.expect_i32("System.String::Substring(int, int)")?;
            let units: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let (Ok(start_idx), Ok(len)) = (usize::try_from(start), usize::try_from(length)) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(end_idx) = start_idx.checked_add(len) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if end_idx > units.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let sub = String::from_utf16_lossy(&units[start_idx..end_idx]);
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(sub)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("ToUpperInvariant" | "ToUpper", [], ElementType::String) => {
            let upper = ctx.heap.get_string(this_ref)?.to_uppercase();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(upper)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("ToLowerInvariant" | "ToLower", [], ElementType::String) => {
            let lower = ctx.heap.get_string(this_ref)?.to_lowercase();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(lower)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("Trim", [], ElementType::String) => {
            let trimmed = ctx.heap.get_string(this_ref)?.trim().to_owned();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(trimmed)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("IndexOf", [ElementType::String], ElementType::I4) => {
            let Some(needle) =
                require_string_arg(ctx, require_arg(args, 0)?, "System.String::IndexOf(string)")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let haystack: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let needle_u16: Vec<u16> = needle.encode_utf16().collect();
            let idx = utf16_index_of_subslice(&haystack, &needle_u16, 0);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        ("IndexOf", [ElementType::String, ElementType::I4], ElementType::I4) => {
            let Some(needle) = require_string_arg(
                ctx,
                require_arg(args, 0)?,
                "System.String::IndexOf(string, int)",
            )?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let start = require_arg(args, 1)?.expect_i32("System.String::IndexOf(string, int)")?;
            let haystack: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let Ok(start_idx) = usize::try_from(start) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if start_idx > haystack.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let needle_u16: Vec<u16> = needle.encode_utf16().collect();
            let idx = utf16_index_of_subslice(&haystack, &needle_u16, start_idx);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        ("IndexOf", [ElementType::Char], ElementType::I4) => {
            let ch_raw = require_arg(args, 0)?.expect_i32("System.String::IndexOf(char)")?;
            let needle = u16::try_from(ch_raw & 0xFFFF).unwrap_or(0);
            let idx = ctx
                .heap
                .get_string(this_ref)?
                .encode_utf16()
                .position(|u| u == needle)
                .and_then(|pos| i32::try_from(pos).ok())
                .unwrap_or(-1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        ("IndexOf", [ElementType::Char, ElementType::I4], ElementType::I4) => {
            let ch_raw = require_arg(args, 0)?.expect_i32("System.String::IndexOf(char, int)")?;
            let start = require_arg(args, 1)?.expect_i32("System.String::IndexOf(char, int)")?;
            let needle = u16::try_from(ch_raw & 0xFFFF).unwrap_or(0);
            let haystack: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let Ok(start_idx) = usize::try_from(start) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if start_idx > haystack.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let idx = haystack[start_idx..]
                .iter()
                .position(|&u| u == needle)
                .and_then(|pos| i32::try_from(start_idx + pos).ok())
                .unwrap_or(-1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        // --- StringComparison overloads ---
        ("Equals", [ElementType::String, ElementType::ValueType(_)], ElementType::Boolean) => {
            let cmp =
                require_arg(args, 1)?.expect_i32("String::Equals(string, StringComparison)")?;
            if !validate_string_comparison(cmp) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let eq = match require_arg(args, 0)? {
                CoreValue::Null => false,
                CoreValue::ObjectRef(other_ref) => {
                    let a: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
                    let b: Vec<u16> = ctx.heap.get_string(other_ref)?.encode_utf16().collect();
                    utf16_units_equal(&a, &b, is_ignore_case(cmp))
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("expected string or null for String::Equals, found {other}"),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("StartsWith", [ElementType::String, ElementType::ValueType(_)], ElementType::Boolean) => {
            let Some(prefix) = require_string_arg(
                ctx,
                require_arg(args, 0)?,
                "String::StartsWith(string, cmp)",
            )?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let cmp = require_arg(args, 1)?.expect_i32("String::StartsWith(string, cmp)")?;
            if !validate_string_comparison(cmp) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let hay: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let pre: Vec<u16> = prefix.encode_utf16().collect();
            let matched = hay.len() >= pre.len()
                && utf16_units_equal(&hay[..pre.len()], &pre, is_ignore_case(cmp));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                matched,
            )))))
        }
        ("EndsWith", [ElementType::String, ElementType::ValueType(_)], ElementType::Boolean) => {
            let Some(suffix) =
                require_string_arg(ctx, require_arg(args, 0)?, "String::EndsWith(string, cmp)")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let cmp = require_arg(args, 1)?.expect_i32("String::EndsWith(string, cmp)")?;
            if !validate_string_comparison(cmp) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let hay: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let suf: Vec<u16> = suffix.encode_utf16().collect();
            let matched = hay.len() >= suf.len()
                && utf16_units_equal(&hay[hay.len() - suf.len()..], &suf, is_ignore_case(cmp));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                matched,
            )))))
        }
        ("Contains", [ElementType::String, ElementType::ValueType(_)], ElementType::Boolean) => {
            let Some(needle) =
                require_string_arg(ctx, require_arg(args, 0)?, "String::Contains(string, cmp)")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let cmp = require_arg(args, 1)?.expect_i32("String::Contains(string, cmp)")?;
            if !validate_string_comparison(cmp) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let hay: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let ndl: Vec<u16> = needle.encode_utf16().collect();
            let found = utf16_index_of_cmp(&hay, &ndl, 0, is_ignore_case(cmp)) >= 0;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                found,
            )))))
        }
        ("IndexOf", [ElementType::String, ElementType::ValueType(_)], ElementType::I4) => {
            let Some(needle) =
                require_string_arg(ctx, require_arg(args, 0)?, "String::IndexOf(string, cmp)")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let cmp = require_arg(args, 1)?.expect_i32("String::IndexOf(string, cmp)")?;
            if !validate_string_comparison(cmp) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let hay: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let ndl: Vec<u16> = needle.encode_utf16().collect();
            let idx = utf16_index_of_cmp(&hay, &ndl, 0, is_ignore_case(cmp));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        (
            "IndexOf",
            [
                ElementType::String,
                ElementType::I4,
                ElementType::ValueType(_),
            ],
            ElementType::I4,
        ) => {
            let Some(needle) = require_string_arg(
                ctx,
                require_arg(args, 0)?,
                "String::IndexOf(string, int, cmp)",
            )?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let start = require_arg(args, 1)?.expect_i32("String::IndexOf(string, int, cmp)")?;
            let cmp = require_arg(args, 2)?.expect_i32("String::IndexOf(string, int, cmp)")?;
            if !validate_string_comparison(cmp) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let hay: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let Ok(start_idx) = usize::try_from(start) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if start_idx > hay.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let ndl: Vec<u16> = needle.encode_utf16().collect();
            let idx = utf16_index_of_cmp(&hay, &ndl, start_idx, is_ignore_case(cmp));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        ("LastIndexOf", [ElementType::Char], ElementType::I4) => {
            let ch_raw = require_arg(args, 0)?.expect_i32("String::LastIndexOf(char)")?;
            let needle = u16::try_from(ch_raw & 0xFFFF).unwrap_or(0);
            let hay: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let idx = hay
                .iter()
                .rposition(|&u| u == needle)
                .and_then(|pos| i32::try_from(pos).ok())
                .unwrap_or(-1);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        ("LastIndexOf", [ElementType::String], ElementType::I4) => {
            let Some(needle) =
                require_string_arg(ctx, require_arg(args, 0)?, "String::LastIndexOf(string)")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let hay: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let ndl: Vec<u16> = needle.encode_utf16().collect();
            let start = hay.len().saturating_sub(1);
            let idx = utf16_last_index_of_cmp(&hay, &ndl, start, false);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        ("LastIndexOf", [ElementType::String, ElementType::ValueType(_)], ElementType::I4) => {
            let Some(needle) = require_string_arg(
                ctx,
                require_arg(args, 0)?,
                "String::LastIndexOf(string, cmp)",
            )?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let cmp = require_arg(args, 1)?.expect_i32("String::LastIndexOf(string, cmp)")?;
            if !validate_string_comparison(cmp) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let hay: Vec<u16> = ctx.heap.get_string(this_ref)?.encode_utf16().collect();
            let ndl: Vec<u16> = needle.encode_utf16().collect();
            let start = hay.len().saturating_sub(1);
            let idx = utf16_last_index_of_cmp(&hay, &ndl, start, is_ignore_case(cmp));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(idx))))
        }
        // --- Trim / TrimStart / TrimEnd ---
        ("Trim", [ElementType::Char], ElementType::String) => {
            let ch_raw = require_arg(args, 0)?.expect_i32("String::Trim(char)")?;
            let ch = char::from_u32(u32::from(u16::try_from(ch_raw & 0xFFFF).unwrap_or(0)))
                .unwrap_or(char::REPLACEMENT_CHARACTER);
            let trimmed = ctx.heap.get_string(this_ref)?.trim_matches(ch).to_owned();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(trimmed)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("Trim", [ElementType::SzArray(inner)], ElementType::String)
            if **inner == ElementType::Char =>
        {
            let chars = extract_char_array(ctx, require_arg(args, 0)?)?;
            let src = ctx.heap.get_string(this_ref)?;
            let trimmed = match chars.as_deref() {
                None | Some([]) => src.trim().to_owned(),
                Some(cs) => src.trim_matches(|c| cs.contains(&c)).to_owned(),
            };
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(trimmed)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("TrimStart", [], ElementType::String) => {
            let trimmed = ctx.heap.get_string(this_ref)?.trim_start().to_owned();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(trimmed)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("TrimStart", [ElementType::Char], ElementType::String) => {
            let ch_raw = require_arg(args, 0)?.expect_i32("String::TrimStart(char)")?;
            let ch = char::from_u32(u32::from(u16::try_from(ch_raw & 0xFFFF).unwrap_or(0)))
                .unwrap_or(char::REPLACEMENT_CHARACTER);
            let trimmed = ctx
                .heap
                .get_string(this_ref)?
                .trim_start_matches(ch)
                .to_owned();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(trimmed)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("TrimStart", [ElementType::SzArray(inner)], ElementType::String)
            if **inner == ElementType::Char =>
        {
            let chars = extract_char_array(ctx, require_arg(args, 0)?)?;
            let src = ctx.heap.get_string(this_ref)?;
            let trimmed = match chars.as_deref() {
                None | Some([]) => src.trim_start().to_owned(),
                Some(cs) => src.trim_start_matches(|c| cs.contains(&c)).to_owned(),
            };
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(trimmed)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("TrimEnd", [], ElementType::String) => {
            let trimmed = ctx.heap.get_string(this_ref)?.trim_end().to_owned();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(trimmed)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("TrimEnd", [ElementType::Char], ElementType::String) => {
            let ch_raw = require_arg(args, 0)?.expect_i32("String::TrimEnd(char)")?;
            let ch = char::from_u32(u32::from(u16::try_from(ch_raw & 0xFFFF).unwrap_or(0)))
                .unwrap_or(char::REPLACEMENT_CHARACTER);
            let trimmed = ctx
                .heap
                .get_string(this_ref)?
                .trim_end_matches(ch)
                .to_owned();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(trimmed)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("TrimEnd", [ElementType::SzArray(inner)], ElementType::String)
            if **inner == ElementType::Char =>
        {
            let chars = extract_char_array(ctx, require_arg(args, 0)?)?;
            let src = ctx.heap.get_string(this_ref)?;
            let trimmed = match chars.as_deref() {
                None | Some([]) => src.trim_end().to_owned(),
                Some(cs) => src.trim_end_matches(|c| cs.contains(&c)).to_owned(),
            };
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(trimmed)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        // --- Replace ---
        ("Replace", [ElementType::Char, ElementType::Char], ElementType::String) => {
            let old_c = char::from_u32(u32::from(
                u16::try_from(require_arg(args, 0)?.expect_i32("Replace(char, char)")? & 0xFFFF)
                    .unwrap_or(0),
            ))
            .unwrap_or(char::REPLACEMENT_CHARACTER);
            let new_c = char::from_u32(u32::from(
                u16::try_from(require_arg(args, 1)?.expect_i32("Replace(char, char)")? & 0xFFFF)
                    .unwrap_or(0),
            ))
            .unwrap_or(char::REPLACEMENT_CHARACTER);
            let replaced: String = ctx
                .heap
                .get_string(this_ref)?
                .chars()
                .map(|c| if c == old_c { new_c } else { c })
                .collect();
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(replaced)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("Replace", [ElementType::String, ElementType::String], ElementType::String) => {
            let Some(old_val) = require_string_arg(
                ctx,
                require_arg(args, 0)?,
                "String::Replace(string, string)",
            )?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if old_val.is_empty() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let new_val = extract_string_or_empty(ctx, require_arg(args, 1)?, "String::Replace")?;
            let replaced = ctx
                .heap
                .get_string(this_ref)?
                .replace(old_val.as_str(), new_val.as_str());
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(replaced)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        (
            "Replace",
            [
                ElementType::String,
                ElementType::String,
                ElementType::ValueType(_),
            ],
            ElementType::String,
        ) => {
            let Some(old_val) = require_string_arg(
                ctx,
                require_arg(args, 0)?,
                "String::Replace(string, string, cmp)",
            )?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if old_val.is_empty() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let new_val = extract_string_or_empty(ctx, require_arg(args, 1)?, "String::Replace")?;
            let cmp = require_arg(args, 2)?.expect_i32("String::Replace(string, string, cmp)")?;
            if !validate_string_comparison(cmp) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let src = ctx.heap.get_string(this_ref)?.to_owned();
            let replaced = if is_ignore_case(cmp) {
                replace_ignore_case(&src, &old_val, &new_val)
            } else {
                src.replace(old_val.as_str(), new_val.as_str())
            };
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(replaced)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        // --- Split ---
        ("Split", [ElementType::Char, ElementType::ValueType(_)], ElementType::SzArray(_)) => {
            let ch = char::from_u32(u32::from(
                u16::try_from(require_arg(args, 0)?.expect_i32("Split(char, opts)")? & 0xFFFF)
                    .unwrap_or(0),
            ))
            .unwrap_or(char::REPLACEMENT_CHARACTER);
            let opts = require_arg(args, 1)?.expect_i32("Split(char, opts)")?;
            let src = ctx.heap.get_string(this_ref)?.to_owned();
            let parts = split_by_chars(&src, Some(&[ch]), opts);
            let roots = collect_roots(Some(receiver), args);
            let arr = alloc_string_array(ctx, parts, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(arr)))
        }
        ("Split", [ElementType::SzArray(inner)], ElementType::SzArray(_))
            if **inner == ElementType::Char =>
        {
            let seps = extract_char_array(ctx, require_arg(args, 0)?)?;
            let src = ctx.heap.get_string(this_ref)?.to_owned();
            let parts = split_by_chars(&src, seps.as_deref(), 0);
            let roots = collect_roots(Some(receiver), args);
            let arr = alloc_string_array(ctx, parts, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(arr)))
        }
        (
            "Split",
            [ElementType::SzArray(inner), ElementType::ValueType(_)],
            ElementType::SzArray(_),
        ) if **inner == ElementType::Char => {
            let seps = extract_char_array(ctx, require_arg(args, 0)?)?;
            let opts = require_arg(args, 1)?.expect_i32("Split(char[], opts)")?;
            let src = ctx.heap.get_string(this_ref)?.to_owned();
            let parts = split_by_chars(&src, seps.as_deref(), opts);
            let roots = collect_roots(Some(receiver), args);
            let arr = alloc_string_array(ctx, parts, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(arr)))
        }
        ("Split", [ElementType::String, ElementType::ValueType(_)], ElementType::SzArray(_)) => {
            let sep = extract_string_or_empty(ctx, require_arg(args, 0)?, "Split(string, opts)")?;
            let opts = require_arg(args, 1)?.expect_i32("Split(string, opts)")?;
            let src = ctx.heap.get_string(this_ref)?.to_owned();
            let parts = split_by_strings(&src, &[sep], opts);
            let roots = collect_roots(Some(receiver), args);
            let arr = alloc_string_array(ctx, parts, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(arr)))
        }
        (
            "Split",
            [ElementType::SzArray(inner), ElementType::ValueType(_)],
            ElementType::SzArray(_),
        ) if **inner == ElementType::String => {
            let seps = extract_string_array_opt(ctx, require_arg(args, 0)?)?.unwrap_or_default();
            let opts = require_arg(args, 1)?.expect_i32("Split(string[], opts)")?;
            let src = ctx.heap.get_string(this_ref)?.to_owned();
            let parts = split_by_strings(&src, &seps, opts);
            let roots = collect_roots(Some(receiver), args);
            let arr = alloc_string_array(ctx, parts, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(arr)))
        }
        // --- PadLeft / PadRight / ToUpper / ToLower ---
        ("PadLeft" | "PadRight", [ElementType::I4], ElementType::String) => {
            let width = require_arg(args, 0)?.expect_i32("String::Pad*(int)")?;
            let Ok(target_w) = usize::try_from(width) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let src = ctx.heap.get_string(this_ref)?.to_owned();
            let cur_len = src.encode_utf16().count();
            let res = if cur_len >= target_w {
                src
            } else {
                let pad: String = core::iter::repeat_n(' ', target_w - cur_len).collect();
                if method_name == "PadLeft" {
                    format!("{pad}{src}")
                } else {
                    format!("{src}{pad}")
                }
            };
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(res)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("PadLeft" | "PadRight", [ElementType::I4, ElementType::Char], ElementType::String) => {
            let width = require_arg(args, 0)?.expect_i32("String::Pad*(int, char)")?;
            let Ok(target_w) = usize::try_from(width) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let ch_raw = require_arg(args, 1)?.expect_i32("String::Pad*(int, char)")?;
            let ch = char::from_u32(u32::from(u16::try_from(ch_raw & 0xFFFF).unwrap_or(0)))
                .unwrap_or(char::REPLACEMENT_CHARACTER);
            let src = ctx.heap.get_string(this_ref)?.to_owned();
            let cur_len = src.encode_utf16().count();
            let res = if cur_len >= target_w {
                src
            } else {
                let pad: String = core::iter::repeat_n(ch, target_w - cur_len).collect();
                if method_name == "PadLeft" {
                    format!("{pad}{src}")
                } else {
                    format!("{src}{pad}")
                }
            };
            let roots = collect_roots(Some(receiver), args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(res)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        (
            "Equals" | "op_Equality" | "op_Inequality",
            [ElementType::String, ElementType::String],
            ElementType::Boolean,
        ) => {
            let eq = match (require_arg(args, 0)?, require_arg(args, 1)?) {
                (CoreValue::Null, CoreValue::Null) => true,
                (CoreValue::ObjectRef(a), CoreValue::ObjectRef(b)) => {
                    ctx.heap.get_string(a)? == ctx.heap.get_string(b)?
                }
                (CoreValue::Null, CoreValue::ObjectRef(_))
                | (CoreValue::ObjectRef(_), CoreValue::Null) => false,
                (a, b) => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "expected strings for System.String::{method_name}, found ({a}, {b})"
                        ),
                    ));
                }
            };
            let result = if method_name == "op_Inequality" {
                !eq
            } else {
                eq
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                result,
            )))))
        }
        ("IsNullOrEmpty", [ElementType::String], ElementType::Boolean) => {
            let empty = match require_arg(args, 0)? {
                CoreValue::Null => true,
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.is_empty(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("expected string or null for IsNullOrEmpty, found {other}"),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                empty,
            )))))
        }
        ("IsNullOrWhiteSpace", [ElementType::String], ElementType::Boolean) => {
            let ws = match require_arg(args, 0)? {
                CoreValue::Null => true,
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.trim().is_empty(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("expected string or null for IsNullOrWhiteSpace, found {other}"),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                ws,
            )))))
        }
        (
            "Concat",
            [ElementType::String, ElementType::String]
            | [
                ElementType::String,
                ElementType::String,
                ElementType::String,
            ]
            | [
                ElementType::String,
                ElementType::String,
                ElementType::String,
                ElementType::String,
            ],
            ElementType::String,
        ) => {
            if args.len() < sig.params.len() {
                let _ = require_arg(args, sig.params.len() - 1)?;
            }
            let mut combined = String::new();
            for &arg in args {
                combined.push_str(&extract_string_or_empty(ctx, arg, "System.String::Concat")?);
            }
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(combined)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        (
            "Concat",
            [ElementType::Object, ElementType::Object]
            | [
                ElementType::Object,
                ElementType::Object,
                ElementType::Object,
            ]
            | [
                ElementType::Object,
                ElementType::Object,
                ElementType::Object,
                ElementType::Object,
            ],
            ElementType::String,
        ) => {
            if args.len() < sig.params.len() {
                let _ = require_arg(args, sig.params.len() - 1)?;
            }
            let mut combined = String::new();
            for &arg in args {
                combined.push_str(&format_core_value_to_string(ctx, arg)?);
            }
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(combined)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("Concat", [ElementType::SzArray(inner)], ElementType::String)
            if matches!(**inner, ElementType::String | ElementType::Object) =>
        {
            let mut combined = String::new();
            if let CoreValue::ObjectRef(arr_ref) = require_arg(args, 0)? {
                let (_, len) = ctx.heap.array_info(arr_ref)?;
                for idx in 0..len {
                    let (_, elem) = ctx.heap.get_array_element(arr_ref, idx)?;
                    match elem {
                        ManagedValue::Null => {}
                        ManagedValue::Object(obj_ref) => {
                            if **inner == ElementType::String {
                                combined.push_str(ctx.heap.get_string(obj_ref)?);
                            } else {
                                combined.push_str(&format_core_value_to_string(
                                    ctx,
                                    CoreValue::ObjectRef(obj_ref),
                                )?);
                            }
                        }
                        other => {
                            combined.push_str(&format_core_value_to_string(
                                ctx,
                                CoreValue::from_managed(other),
                            )?);
                        }
                    }
                }
            }
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(combined)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        (
            "Equals",
            [
                ElementType::String,
                ElementType::String,
                ElementType::ValueType(_),
            ],
            ElementType::Boolean,
        ) => {
            let cmp = require_arg(args, 2)?.expect_i32("String::Equals(string, string, cmp)")?;
            if !validate_string_comparison(cmp) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let eq = match (require_arg(args, 0)?, require_arg(args, 1)?) {
                (CoreValue::Null, CoreValue::Null) => true,
                (CoreValue::ObjectRef(a), CoreValue::ObjectRef(b)) => {
                    let ua: Vec<u16> = ctx.heap.get_string(a)?.encode_utf16().collect();
                    let ub: Vec<u16> = ctx.heap.get_string(b)?.encode_utf16().collect();
                    utf16_units_equal(&ua, &ub, is_ignore_case(cmp))
                }
                (CoreValue::Null, CoreValue::ObjectRef(_))
                | (CoreValue::ObjectRef(_), CoreValue::Null) => false,
                (a, b) => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("expected strings for String::Equals, found ({a}, {b})"),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("Join", [ElementType::String, ElementType::SzArray(inner)], ElementType::String)
            if matches!(**inner, ElementType::String | ElementType::Object) =>
        {
            let sep = extract_string_or_empty(ctx, require_arg(args, 0)?, "String::Join")?;
            let CoreValue::ObjectRef(arr_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            let mut joined = String::new();
            for idx in 0..len {
                if idx > 0 {
                    joined.push_str(&sep);
                }
                let (_, elem) = ctx.heap.get_array_element(arr_ref, idx)?;
                let item_str =
                    format_value_with_spec(ctx, CoreValue::from_managed(elem), None, None)?;
                joined.push_str(&item_str);
            }
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(joined)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("Join", [ElementType::Char, ElementType::SzArray(inner)], ElementType::String)
            if matches!(**inner, ElementType::String | ElementType::Object) =>
        {
            let ch_raw = require_arg(args, 0)?.expect_i32("String::Join(char, ...)")?;
            let sep_ch = char::from_u32(u32::from(u16::try_from(ch_raw & 0xFFFF).unwrap_or(0)))
                .unwrap_or(char::REPLACEMENT_CHARACTER);
            let CoreValue::ObjectRef(arr_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            let mut joined = String::new();
            for idx in 0..len {
                if idx > 0 {
                    joined.push(sep_ch);
                }
                let (_, elem) = ctx.heap.get_array_element(arr_ref, idx)?;
                let item_str =
                    format_value_with_spec(ctx, CoreValue::from_managed(elem), None, None)?;
                joined.push_str(&item_str);
            }
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(joined)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        // --- string.Format ---
        (
            "Format",
            [ElementType::String, ElementType::Object]
            | [
                ElementType::String,
                ElementType::Object,
                ElementType::Object,
            ]
            | [
                ElementType::String,
                ElementType::Object,
                ElementType::Object,
                ElementType::Object,
            ],
            ElementType::String,
        ) => {
            let CoreValue::ObjectRef(fmt_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let fmt = ctx.heap.get_string(fmt_ref)?.to_owned();
            let fmt_args = &args[1..];
            match format_composite_string(ctx, &fmt, fmt_args)? {
                Ok(text) => {
                    let roots = collect_roots(None, args);
                    ctx.maybe_gc(&roots)?;
                    let id = ctx.heap.alloc_string(text)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("Format", [ElementType::String, ElementType::SzArray(inner)], ElementType::String)
            if **inner == ElementType::Object =>
        {
            let CoreValue::ObjectRef(fmt_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let CoreValue::ObjectRef(arr_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let fmt = ctx.heap.get_string(fmt_ref)?.to_owned();
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            let mut fmt_args = Vec::with_capacity(len);
            for i in 0..len {
                let (_, elem) = ctx.heap.get_array_element(arr_ref, i)?;
                fmt_args.push(CoreValue::from_managed(elem));
            }
            match format_composite_string(ctx, &fmt, &fmt_args)? {
                Ok(text) => {
                    let roots = collect_roots(None, args);
                    ctx.maybe_gc(&roots)?;
                    let id = ctx.heap.alloc_string(text)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        (
            "Format",
            [_, ElementType::String, ElementType::Object]
            | [
                _,
                ElementType::String,
                ElementType::Object,
                ElementType::Object,
            ]
            | [
                _,
                ElementType::String,
                ElementType::Object,
                ElementType::Object,
                ElementType::Object,
            ],
            ElementType::String,
        ) => {
            let CoreValue::ObjectRef(fmt_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let fmt = ctx.heap.get_string(fmt_ref)?.to_owned();
            let fmt_args = &args[2..];
            match format_composite_string(ctx, &fmt, fmt_args)? {
                Ok(text) => {
                    let roots = collect_roots(None, args);
                    ctx.maybe_gc(&roots)?;
                    let id = ctx.heap.alloc_string(text)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        ("Format", [_, ElementType::String, ElementType::SzArray(inner)], ElementType::String)
            if **inner == ElementType::Object =>
        {
            let CoreValue::ObjectRef(fmt_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let CoreValue::ObjectRef(arr_ref) = require_arg(args, 2)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let fmt = ctx.heap.get_string(fmt_ref)?.to_owned();
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            let mut fmt_args = Vec::with_capacity(len);
            for i in 0..len {
                let (_, elem) = ctx.heap.get_array_element(arr_ref, i)?;
                fmt_args.push(CoreValue::from_managed(elem));
            }
            match format_composite_string(ctx, &fmt, &fmt_args)? {
                Ok(text) => {
                    let roots = collect_roots(None, args);
                    ctx.maybe_gc(&roots)?;
                    let id = ctx.heap.alloc_string(text)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        // --- string.Format(IFormatProvider?, CompositeFormat, params object?[] / ReadOnlySpan<object?>) ---
        ("Format", [_, ElementType::Class(_), ElementType::SzArray(_)], ElementType::String) => {
            let CoreValue::ObjectRef(cf_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'format')",
                ));
            };
            let CoreValue::ObjectRef(arr_ref) = require_arg(args, 2)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'args')",
                ));
            };
            let (fmt, min_args) = {
                let (f, m) = ctx.heap.get_composite_format(cf_ref)?;
                (f.to_owned(), m)
            };
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            if len < min_args {
                return Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException));
            }
            let mut fmt_args = Vec::with_capacity(len);
            for i in 0..len {
                let (_, elem) = ctx.heap.get_array_element(arr_ref, i)?;
                fmt_args.push(CoreValue::from_managed(elem));
            }
            match format_composite_string(ctx, &fmt, &fmt_args)? {
                Ok(text) => {
                    let roots = collect_roots(None, args);
                    ctx.maybe_gc(&roots)?;
                    let id = ctx.heap.alloc_string(text)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        (
            "Format",
            [_, ElementType::Class(_), ElementType::GenericInst { .. }],
            ElementType::String,
        ) => {
            let CoreValue::ObjectRef(cf_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'format')",
                ));
            };
            let (fmt, min_args) = {
                let (f, m) = ctx.heap.get_composite_format(cf_ref)?;
                (f.to_owned(), m)
            };
            let span_val = match require_arg(args, 2)? {
                CoreValue::ByRef(t) => ctx.load_byref(t)?,
                other => other,
            };
            let fmt_args = match span_val {
                CoreValue::Null => Vec::new(),
                CoreValue::ObjectRef(span_ref) => {
                    let (_, _, _, backing, offset, length) = ctx.heap.span_info(span_ref)?;
                    if length == 0 {
                        Vec::new()
                    } else {
                        match backing {
                            forge_gc::SpanBacking::Empty => Vec::new(),
                            forge_gc::SpanBacking::Array(arr_ref) => {
                                let mut out = Vec::with_capacity(length);
                                for i in 0..length {
                                    let (_, elem) =
                                        ctx.heap.get_array_element(arr_ref, offset + i)?;
                                    out.push(CoreValue::from_managed(elem));
                                }
                                out
                            }
                            forge_gc::SpanBacking::String(_) => {
                                return Err(ForgeError::runtime(
                                    509,
                                    "string.Format ReadOnlySpan<object?> cannot be backed by string",
                                ));
                            }
                        }
                    }
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("string.Format expected ReadOnlySpan<object?>, found {other}"),
                    ));
                }
            };
            if fmt_args.len() < min_args {
                return Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException));
            }
            match format_composite_string(ctx, &fmt, &fmt_args)? {
                Ok(text) => {
                    let roots = collect_roots(None, args);
                    ctx.maybe_gc(&roots)?;
                    let id = ctx.heap.alloc_string(text)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches generic `System.String.Format<TArg0[, TArg1[, TArg2]]>(IFormatProvider?, CompositeFormat, ...)`
/// calls invoked through a `MethodSpec`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument extraction or heap allocation fails.
pub fn dispatch_string_format_composite_generic(
    ctx: &mut CoreLibContext<'_>,
    type_args: &[ElementType],
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if args.len() < 2 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let CoreValue::ObjectRef(cf_ref) = require_arg(args, 1)? else {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentNullException,
            "Value cannot be null. (Parameter 'format')",
        ));
    };
    let (fmt, min_args) = {
        let (f, m) = ctx.heap.get_composite_format(cf_ref)?;
        (f.to_owned(), m)
    };
    let fmt_args = &args[2..];
    if fmt_args.len() < min_args {
        return Ok(CoreLibOutcome::throw(BuiltInExceptionKind::FormatException));
    }
    match format_composite_string_with_hints(ctx, &fmt, fmt_args, Some(type_args))? {
        Ok(text) => {
            let roots = collect_roots(None, args);
            ctx.maybe_gc(&roots)?;
            let id = ctx.heap.alloc_string(text)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        Err(kind) => Ok(CoreLibOutcome::throw(kind)),
    }
}
