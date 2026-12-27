//! `System.IO.Path`, `System.IO.File`, and `System.IO.Directory` managed BCL intrinsics.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, GcRef, HeapObject, ManagedValue, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::encoding::{alloc_byte_array, read_byte_array};
use crate::{
    CoreLibContext, CoreLibOutcome, CoreValue, PLATFORM_NEWLINE, collect_roots, require_arg,
};

const MAIN_SEP: char = if cfg!(windows) { '\\' } else { '/' };

const fn is_dir_sep(c: char) -> bool {
    if cfg!(windows) {
        c == '\\' || c == '/'
    } else {
        c == '/'
    }
}

const fn is_volume_or_dir_sep(c: char) -> bool {
    if cfg!(windows) {
        c == '\\' || c == '/' || c == ':'
    } else {
        c == '/'
    }
}

fn is_path_rooted(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if is_dir_sep(char::from(bytes[0])) {
        return true;
    }
    if cfg!(windows) && bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    false
}

fn root_length(path: &str) -> usize {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return 0;
    }
    if cfg!(windows) {
        // UNC / extended device paths: \\server\share or \\?\...
        if bytes.len() >= 2 && is_dir_sep(char::from(bytes[0])) && is_dir_sep(char::from(bytes[1]))
        {
            let mut i = 2;
            while i < bytes.len() && !is_dir_sep(char::from(bytes[i])) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
                while i < bytes.len() && !is_dir_sep(char::from(bytes[i])) {
                    i += 1;
                }
            }
            return i;
        }
        // Drive-rooted paths: C:\ or C:
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return if bytes.len() >= 3 && is_dir_sep(char::from(bytes[2])) {
                3
            } else {
                2
            };
        }
        if is_dir_sep(char::from(bytes[0])) {
            return 1;
        }
        0
    } else {
        usize::from(bytes[0] == b'/')
    }
}

fn combine_two(path1: &str, path2: &str) -> String {
    if path1.is_empty() {
        return path2.to_owned();
    }
    if path2.is_empty() {
        return path1.to_owned();
    }
    if is_path_rooted(path2) {
        return path2.to_owned();
    }
    let last = path1.chars().next_back();
    if last.is_some_and(is_volume_or_dir_sep) {
        format!("{path1}{path2}")
    } else {
        format!("{path1}{MAIN_SEP}{path2}")
    }
}

fn get_file_name(path: &str) -> &str {
    match path.rfind(is_volume_or_dir_sep) {
        Some(idx) => &path[idx + 1..],
        None => path,
    }
}

fn get_file_name_without_extension(path: &str) -> &str {
    let file_name = get_file_name(path);
    match file_name.rfind('.') {
        Some(dot) => &file_name[..dot],
        None => file_name,
    }
}

fn get_extension(path: &str) -> &str {
    let file_name = get_file_name(path);
    match file_name.rfind('.') {
        Some(dot) if dot + 1 < file_name.len() => &file_name[dot..],
        _ => "",
    }
}

fn get_directory_name(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    let root_len = root_length(path);
    if path.len() <= root_len {
        return None;
    }

    // Normalize alternate directory separators on Windows to match `.NET` `Path.GetDirectoryName`.
    let normalized = if cfg!(windows) {
        path.replace('/', "\\")
    } else {
        path.to_owned()
    };

    let mut end = normalized.len();
    // Find the last directory separator after `root_len`.
    while end > root_len && !normalized[..end].ends_with(MAIN_SEP) {
        end -= normalized[..end]
            .chars()
            .next_back()
            .map_or(1, char::len_utf8);
    }

    if end <= root_len {
        return if root_len == 0 {
            Some(String::new())
        } else {
            Some(normalized[..root_len].to_owned())
        };
    }

    // Trim redundant trailing separators down to `root_len`.
    while end > root_len && normalized[..end].ends_with(MAIN_SEP) {
        end -= MAIN_SEP.len_utf8();
    }
    Some(normalized[..end].to_owned())
}

fn get_temp_path() -> String {
    let mut temp = std::env::temp_dir().to_string_lossy().into_owned();
    if !temp.ends_with(MAIN_SEP) && !temp.ends_with('/') {
        temp.push(MAIN_SEP);
    }
    temp
}

fn change_extension(path: &str, extension: Option<&str>) -> String {
    if path.is_empty() {
        return String::new();
    }
    let sep_idx = path.rfind(is_volume_or_dir_sep);
    let file_start = sep_idx.map_or(0, |i| i + 1);
    let file_part = &path[file_start..];
    let base = match file_part.rfind('.') {
        Some(dot) => &path[..file_start + dot],
        None => path,
    };
    match extension {
        None => base.to_owned(),
        Some("") => format!("{base}."),
        Some(ext) if ext.starts_with('.') => format!("{base}{ext}"),
        Some(ext) => format!("{base}.{ext}"),
    }
}

fn split_root_and_segments(full_path: &str) -> (String, Vec<String>) {
    let normalized = if cfg!(windows) {
        full_path.replace('/', "\\")
    } else {
        full_path.to_owned()
    };
    let rlen = root_length(&normalized);
    let mut root = normalized[..rlen].to_owned();
    if cfg!(windows) && root.len() == 2 && root.as_bytes()[1] == b':' {
        root.push('\\');
    }
    let rest = &normalized[rlen..];
    let mut segs: Vec<String> = Vec::new();
    for seg in rest.split(MAIN_SEP) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let _ = segs.pop();
        } else {
            segs.push(seg.to_owned());
        }
    }
    (root, segs)
}

fn get_full_path(path: &str) -> String {
    let normalized = if cfg!(windows) {
        path.replace('/', "\\")
    } else {
        path.to_owned()
    };
    let cwd = std::env::current_dir()
        .map_or_else(|_| String::from("."), |p| p.to_string_lossy().into_owned());
    let combined = if is_path_rooted(&normalized) {
        let bytes = normalized.as_bytes();
        if cfg!(windows) && bytes.len() == 1 && bytes[0] == b'\\' {
            // `\foo` without drive letter: prepend current drive (e.g. `C:`).
            let cwd_root_len = root_length(&cwd);
            if cwd_root_len >= 2 && cwd.as_bytes()[1] == b':' {
                format!("{}{}", &cwd[..2], normalized)
            } else {
                normalized
            }
        } else if cfg!(windows) && bytes.len() >= 2 && bytes[0] == b'\\' && bytes[1] != b'\\' {
            let cwd_root_len = root_length(&cwd);
            if cwd_root_len >= 2 && cwd.as_bytes()[1] == b':' {
                format!("{}{}", &cwd[..2], normalized)
            } else {
                normalized
            }
        } else if cfg!(windows)
            && bytes.len() >= 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes.len() == 2 || bytes[2] != b'\\')
        {
            // Drive-relative `C:foo`
            if cwd.len() >= 2
                && cwd.as_bytes()[0].eq_ignore_ascii_case(&bytes[0])
                && cwd.as_bytes()[1] == b':'
            {
                combine_two(&cwd, &normalized[2..])
            } else {
                format!("{}\\{}", &normalized[..2], &normalized[2..])
            }
        } else {
            normalized
        }
    } else {
        combine_two(&cwd, &normalized)
    };
    let (root, segs) = split_root_and_segments(&combined);
    if segs.is_empty() {
        root
    } else if root.ends_with(MAIN_SEP) || root.is_empty() {
        format!("{root}{}", segs.join(&MAIN_SEP.to_string()))
    } else {
        format!("{root}{MAIN_SEP}{}", segs.join(&MAIN_SEP.to_string()))
    }
}

fn path_segment_eq(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn get_relative_path(relative_to: &str, path: &str) -> String {
    let full_from = get_full_path(relative_to);
    let full_to = get_full_path(path);
    let (root_from, segs_from) = split_root_and_segments(&full_from);
    let (root_to, segs_to) = split_root_and_segments(&full_to);
    if !path_segment_eq(&root_from, &root_to) {
        return full_to;
    }
    let mut common = 0usize;
    while common < segs_from.len()
        && common < segs_to.len()
        && path_segment_eq(&segs_from[common], &segs_to[common])
    {
        common += 1;
    }
    let up_count = segs_from.len() - common;
    let remaining = &segs_to[common..];
    if up_count == 0 && remaining.is_empty() {
        return String::from(".");
    }
    let mut parts: Vec<&str> = Vec::with_capacity(up_count + remaining.len());
    parts.extend(core::iter::repeat_n("..", up_count));
    for seg in remaining {
        parts.push(seg.as_str());
    }
    parts.join(&MAIN_SEP.to_string())
}

fn split_dotnet_lines(raw: &str) -> Vec<String> {
    let text = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let mut lines = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            lines.push(text[start..i].to_owned());
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            start = i;
        } else if bytes[i] == b'\n' {
            lines.push(text[start..i].to_owned());
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < bytes.len() {
        lines.push(text[start..].to_owned());
    }
    lines
}

fn matches_search_pattern(name: &str, pattern: &str) -> bool {
    if pattern.is_empty() || pattern == "*" || (cfg!(windows) && pattern == "*.*") {
        return true;
    }
    let name_chars: Vec<char> = if cfg!(windows) {
        name.to_lowercase().chars().collect()
    } else {
        name.chars().collect()
    };
    let pat_chars: Vec<char> = if cfg!(windows) {
        pattern.to_lowercase().chars().collect()
    } else {
        pattern.chars().collect()
    };
    let (mut ni, mut pi) = (0usize, 0usize);
    let mut star_pat_idx: Option<usize> = None;
    let mut star_name_idx = 0usize;
    while ni < name_chars.len() {
        if pi < pat_chars.len() && (pat_chars[pi] == '?' || pat_chars[pi] == name_chars[ni]) {
            ni += 1;
            pi += 1;
        } else if pi < pat_chars.len() && pat_chars[pi] == '*' {
            star_pat_idx = Some(pi);
            star_name_idx = ni;
            pi += 1;
        } else if let Some(sp) = star_pat_idx {
            pi = sp + 1;
            star_name_idx += 1;
            ni = star_name_idx;
        } else {
            return false;
        }
    }
    while pi < pat_chars.len() && pat_chars[pi] == '*' {
        pi += 1;
    }
    pi == pat_chars.len()
}

fn try_extract_lines_direct(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
) -> Result<Option<Vec<String>>> {
    let CoreValue::ObjectRef(obj_ref) = val else {
        return Ok(None);
    };
    let managed_items: Vec<ManagedValue> = match ctx.heap.get(obj_ref)? {
        HeapObject::Array { elements, .. } => elements.to_managed_vec(),
        HeapObject::List { items, .. }
        | HeapObject::HashSet { items, .. }
        | HeapObject::Stack { items, .. }
        | HeapObject::ImmutableList { items, .. }
        | HeapObject::ImmutableListBuilder { items, .. }
        | HeapObject::ImmutableArrayBuilder { items, .. }
        | HeapObject::SortedSet { items, .. }
        | HeapObject::FrozenSet { items, .. } => items.clone(),
        HeapObject::Queue { items, .. } => items.iter().copied().collect(),
        HeapObject::ImmutableArray { backing, .. } => match backing {
            Some(arr_ref) => match ctx.heap.get(*arr_ref)? {
                HeapObject::Array { elements, .. } => elements.to_managed_vec(),
                _ => return Ok(None),
            },
            None => Vec::new(),
        },
        _ => return Ok(None),
    };
    let mut lines = Vec::with_capacity(managed_items.len());
    for mv in managed_items {
        match mv {
            ManagedValue::Null => lines.push(String::new()),
            ManagedValue::Object(sr) => lines.push(ctx.heap.get_string(sr)?.to_owned()),
            other => {
                return Err(ForgeError::runtime(
                    509,
                    format!("File.*AllLines expected string elements, found {other}"),
                ));
            }
        }
    }
    Ok(Some(lines))
}

/// Writes or appends `lines` to `path` using [`PLATFORM_NEWLINE`] line terminators,
/// matching `.NET 10` `File.WriteAllLines` / `File.AppendAllLines`.
pub fn write_lines_to_path(path: &str, lines: &[String], append: bool) -> CoreLibOutcome {
    let mut payload = String::new();
    for line in lines {
        payload.push_str(line);
        payload.push_str(PLATFORM_NEWLINE);
    }
    let res = if append {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut f| f.write_all(payload.as_bytes()))
    } else {
        fs::write(path, payload.as_bytes())
    };
    match res {
        Ok(()) => CoreLibOutcome::Returned(None),
        Err(err) => map_io_error(&err, path, true),
    }
}

fn read_directory_entries(
    ctx: &mut CoreLibContext<'_>,
    path: &str,
    search_pattern: &str,
    want_dirs: bool,
    roots: &[GcRef],
) -> Result<CoreLibOutcome> {
    if path.is_empty() {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            "The value cannot be an empty string.",
        ));
    }
    let read_dir = match fs::read_dir(path) {
        Ok(rd) => rd,
        Err(err) => return Ok(map_io_error(&err, path, true)),
    };
    let mut matched_paths = Vec::new();
    for entry_res in read_dir {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => return Ok(map_io_error(&err, path, true)),
        };
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) => return Ok(map_io_error(&err, path, true)),
        };
        let is_match_kind = if want_dirs {
            file_type.is_dir()
        } else {
            file_type.is_file()
        };
        if !is_match_kind {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if matches_search_pattern(&name, search_pattern) {
            matched_paths.push(combine_two(path, &name));
        }
    }
    matched_paths.sort();
    ctx.maybe_gc(roots)?;
    let mut elems = Vec::with_capacity(matched_paths.len());
    for p in matched_paths {
        let sr = ctx.heap.alloc_string(p)?;
        elems.push(ManagedValue::Object(sr));
    }
    let arr = ctx
        .heap
        .alloc_array_with_elements(ArrayElementKind::String, elems)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
}

fn expect_optional_string(
    ctx: &CoreLibContext<'_>,
    value: CoreValue,
    context: &str,
) -> Result<Option<String>> {
    match value {
        CoreValue::Null => Ok(None),
        CoreValue::ObjectRef(r) => Ok(Some(ctx.heap.get_string(r)?.to_owned())),
        other => Err(ForgeError::runtime(
            509,
            format!("{context} expected System.String or null, found {other}"),
        )),
    }
}

fn map_io_error(err: &io::Error, path: &str, prefer_directory_not_found: bool) -> CoreLibOutcome {
    match err.kind() {
        io::ErrorKind::NotFound => {
            if prefer_directory_not_found {
                CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::DirectoryNotFoundException,
                    format!("Could not find a part of the path '{path}'."),
                )
            } else {
                let missing_parent = Path::new(path)
                    .parent()
                    .is_some_and(|p| !p.as_os_str().is_empty() && !p.exists());
                if missing_parent {
                    CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::DirectoryNotFoundException,
                        format!("Could not find a part of the path '{path}'."),
                    )
                } else {
                    CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::FileNotFoundException,
                        format!("Could not find file '{path}'."),
                    )
                }
            }
        }
        _ => CoreLibOutcome::throw_with_message(BuiltInExceptionKind::IoException, err.to_string()),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_path_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("Combine", [ElementType::String, ElementType::String], ElementType::String) => {
            let Some(p1) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Path.Combine(string, string)")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let Some(p2) =
                expect_optional_string(ctx, require_arg(args, 1)?, "Path.Combine(string, string)")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let combined = combine_two(&p1, &p2);
            ctx.maybe_gc(&roots)?;
            let out_ref = ctx.heap.alloc_string(combined)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        (
            "Combine",
            [
                ElementType::String,
                ElementType::String,
                ElementType::String,
            ],
            ElementType::String,
        ) => {
            let Some(p1) = expect_optional_string(
                ctx,
                require_arg(args, 0)?,
                "Path.Combine(string, string, string)",
            )?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let Some(p2) = expect_optional_string(
                ctx,
                require_arg(args, 1)?,
                "Path.Combine(string, string, string)",
            )?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let Some(p3) = expect_optional_string(
                ctx,
                require_arg(args, 2)?,
                "Path.Combine(string, string, string)",
            )?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let combined = combine_two(&combine_two(&p1, &p2), &p3);
            ctx.maybe_gc(&roots)?;
            let out_ref = ctx.heap.alloc_string(combined)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        ("GetFileName", [ElementType::String], ElementType::String) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Path.GetFileName")?
            else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)));
            };
            let result = get_file_name(&path).to_owned();
            ctx.maybe_gc(&roots)?;
            let out_ref = ctx.heap.alloc_string(result)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        ("GetFileNameWithoutExtension", [ElementType::String], ElementType::String) => {
            let Some(path) = expect_optional_string(
                ctx,
                require_arg(args, 0)?,
                "Path.GetFileNameWithoutExtension",
            )?
            else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)));
            };
            let result = get_file_name_without_extension(&path).to_owned();
            ctx.maybe_gc(&roots)?;
            let out_ref = ctx.heap.alloc_string(result)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        ("GetExtension", [ElementType::String], ElementType::String) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Path.GetExtension")?
            else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)));
            };
            let result = get_extension(&path).to_owned();
            ctx.maybe_gc(&roots)?;
            let out_ref = ctx.heap.alloc_string(result)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        ("GetDirectoryName", [ElementType::String], ElementType::String) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Path.GetDirectoryName")?
            else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)));
            };
            match get_directory_name(&path) {
                Some(dir) => {
                    ctx.maybe_gc(&roots)?;
                    let out_ref = ctx.heap.alloc_string(dir)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        out_ref,
                    ))))
                }
                None => Ok(CoreLibOutcome::Returned(Some(CoreValue::Null))),
            }
        }
        ("GetTempPath", [], ElementType::String) => {
            let temp = get_temp_path();
            ctx.maybe_gc(&roots)?;
            let out_ref = ctx.heap.alloc_string(temp)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        (
            "Combine",
            [
                ElementType::String,
                ElementType::String,
                ElementType::String,
                ElementType::String,
            ],
            ElementType::String,
        ) => {
            let mut acc = String::new();
            for i in 0..4 {
                let Some(part) = expect_optional_string(
                    ctx,
                    require_arg(args, i)?,
                    "Path.Combine(string, string, string, string)",
                )?
                else {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentNullException,
                    ));
                };
                acc = if i == 0 {
                    part
                } else {
                    combine_two(&acc, &part)
                };
            }
            ctx.maybe_gc(&roots)?;
            let out_ref = ctx.heap.alloc_string(acc)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        ("Combine", [ElementType::SzArray(_)], ElementType::String) => {
            let CoreValue::ObjectRef(arr_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            let mut acc = String::new();
            for i in 0..len {
                let (_, mv) = ctx.heap.get_array_element(arr_ref, i)?;
                let ManagedValue::Object(sr) = mv else {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentNullException,
                    ));
                };
                let part = ctx.heap.get_string(sr)?.to_owned();
                acc = if i == 0 {
                    part
                } else {
                    combine_two(&acc, &part)
                };
            }
            ctx.maybe_gc(&roots)?;
            let out_ref = ctx.heap.alloc_string(acc)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        ("GetRelativePath", [ElementType::String, ElementType::String], ElementType::String) => {
            let Some(relative_to) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Path.GetRelativePath")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 1)?, "Path.GetRelativePath")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if relative_to.is_empty() || path.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The path is empty.",
                ));
            }
            let rel = get_relative_path(&relative_to, &path);
            ctx.maybe_gc(&roots)?;
            let out_ref = ctx.heap.alloc_string(rel)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        ("ChangeExtension", [ElementType::String, ElementType::String], ElementType::String) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Path.ChangeExtension")?
            else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)));
            };
            let ext = expect_optional_string(ctx, require_arg(args, 1)?, "Path.ChangeExtension")?;
            let changed = change_extension(&path, ext.as_deref());
            ctx.maybe_gc(&roots)?;
            let out_ref = ctx.heap.alloc_string(changed)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        ("Exists", [ElementType::String], ElementType::Boolean) => {
            let Some(path) = expect_optional_string(ctx, require_arg(args, 0)?, "Path.Exists")?
            else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            };
            let exists = !path.is_empty() && Path::new(&path).exists();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                exists,
            )))))
        }
        ("HasExtension", [ElementType::String], ElementType::Boolean) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Path.HasExtension")?
            else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            };
            let has_ext = !get_extension(&path).is_empty();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                has_ext,
            )))))
        }
        ("IsPathRooted", [ElementType::String], ElementType::Boolean) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Path.IsPathRooted")?
            else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            };
            let rooted = is_path_rooted(&path);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                rooted,
            )))))
        }
        ("GetFullPath", [ElementType::String], ElementType::String) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Path.GetFullPath")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if path.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value cannot be an empty string.",
                ));
            }
            let full = get_full_path(&path);
            ctx.maybe_gc(&roots)?;
            let out_ref = ctx.heap.alloc_string(full)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_file_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("WriteAllText", [ElementType::String, ElementType::String], ElementType::Void) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "File.WriteAllText")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if path.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value cannot be an empty string.",
                ));
            }
            let contents = expect_optional_string(ctx, require_arg(args, 1)?, "File.WriteAllText")?
                .unwrap_or_default();
            match fs::write(&path, contents.as_bytes()) {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(err) => Ok(map_io_error(&err, &path, true)),
            }
        }
        ("ReadAllText", [ElementType::String], ElementType::String) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "File.ReadAllText")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if path.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value cannot be an empty string.",
                ));
            }
            match fs::read_to_string(&path) {
                Ok(raw) => {
                    let content = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw).to_owned();
                    ctx.maybe_gc(&roots)?;
                    let out_ref = ctx.heap.alloc_string(content)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        out_ref,
                    ))))
                }
                Err(err) => Ok(map_io_error(&err, &path, false)),
            }
        }
        ("AppendAllText", [ElementType::String, ElementType::String], ElementType::Void) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "File.AppendAllText")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if path.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value cannot be an empty string.",
                ));
            }
            let contents =
                expect_optional_string(ctx, require_arg(args, 1)?, "File.AppendAllText")?
                    .unwrap_or_default();
            let res = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .and_then(|mut file| file.write_all(contents.as_bytes()));
            match res {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(err) => Ok(map_io_error(&err, &path, true)),
            }
        }
        ("Exists", [ElementType::String], ElementType::Boolean) => {
            let Some(path) = expect_optional_string(ctx, require_arg(args, 0)?, "File.Exists")?
            else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            };
            let exists = !path.is_empty() && Path::new(&path).is_file();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                exists,
            )))))
        }
        ("Delete", [ElementType::String], ElementType::Void) => {
            let Some(path) = expect_optional_string(ctx, require_arg(args, 0)?, "File.Delete")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if path.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value cannot be an empty string.",
                ));
            }
            match fs::remove_file(&path) {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    let missing_parent = Path::new(&path)
                        .parent()
                        .is_some_and(|p| !p.as_os_str().is_empty() && !p.exists());
                    if missing_parent {
                        Ok(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::DirectoryNotFoundException,
                            format!("Could not find a part of the path '{path}'."),
                        ))
                    } else {
                        // `.NET` `File.Delete` succeeds silently if the file does not exist.
                        Ok(CoreLibOutcome::Returned(None))
                    }
                }
                Err(err) => Ok(map_io_error(&err, &path, false)),
            }
        }
        ("Open", [ElementType::String, _], ElementType::Class(_)) => {
            let Some(path) = expect_optional_string(ctx, require_arg(args, 0)?, "File.Open")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let mode = require_arg(args, 1)?.expect_i32("File.Open(string, FileMode)")?;
            let access = if mode == 6 { 2 } else { 3 };
            crate::streams::open_file_stream_for_path(ctx, &path, mode, access, &roots)
        }
        ("Open", [ElementType::String, _, _], ElementType::Class(_)) => {
            let Some(path) = expect_optional_string(ctx, require_arg(args, 0)?, "File.Open")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let mode =
                require_arg(args, 1)?.expect_i32("File.Open(string, FileMode, FileAccess)")?;
            let access =
                require_arg(args, 2)?.expect_i32("File.Open(string, FileMode, FileAccess)")?;
            crate::streams::open_file_stream_for_path(ctx, &path, mode, access, &roots)
        }
        ("OpenRead", [ElementType::String], ElementType::Class(_)) => {
            let Some(path) = expect_optional_string(ctx, require_arg(args, 0)?, "File.OpenRead")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            crate::streams::open_file_stream_for_path(ctx, &path, 3, 1, &roots)
        }
        ("OpenWrite", [ElementType::String], ElementType::Class(_)) => {
            let Some(path) = expect_optional_string(ctx, require_arg(args, 0)?, "File.OpenWrite")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            crate::streams::open_file_stream_for_path(ctx, &path, 4, 2, &roots)
        }
        ("Create", [ElementType::String], ElementType::Class(_)) => {
            let Some(path) = expect_optional_string(ctx, require_arg(args, 0)?, "File.Create")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            crate::streams::open_file_stream_for_path(ctx, &path, 2, 3, &roots)
        }
        (
            "WriteAllLines",
            [
                ElementType::String,
                ElementType::SzArray(_) | ElementType::GenericInst { .. } | ElementType::Class(_),
            ],
            ElementType::Void,
        ) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "File.WriteAllLines")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if path.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value cannot be an empty string.",
                ));
            }
            let contents_arg = require_arg(args, 1)?;
            if contents_arg == CoreValue::Null {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let Some(lines) = try_extract_lines_direct(ctx, contents_arg)? else {
                return Ok(CoreLibOutcome::NotHandled);
            };
            Ok(write_lines_to_path(&path, &lines, false))
        }
        (
            "AppendAllLines",
            [
                ElementType::String,
                ElementType::SzArray(_) | ElementType::GenericInst { .. } | ElementType::Class(_),
            ],
            ElementType::Void,
        ) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "File.AppendAllLines")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if path.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value cannot be an empty string.",
                ));
            }
            let contents_arg = require_arg(args, 1)?;
            if contents_arg == CoreValue::Null {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let Some(lines) = try_extract_lines_direct(ctx, contents_arg)? else {
                return Ok(CoreLibOutcome::NotHandled);
            };
            Ok(write_lines_to_path(&path, &lines, true))
        }
        ("ReadAllLines", [ElementType::String], ElementType::SzArray(_)) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "File.ReadAllLines")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if path.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value cannot be an empty string.",
                ));
            }
            match fs::read_to_string(&path) {
                Ok(raw) => {
                    let lines = split_dotnet_lines(&raw);
                    ctx.maybe_gc(&roots)?;
                    let mut elems = Vec::with_capacity(lines.len());
                    for line in lines {
                        let sr = ctx.heap.alloc_string(line)?;
                        elems.push(ManagedValue::Object(sr));
                    }
                    let arr = ctx
                        .heap
                        .alloc_array_with_elements(ArrayElementKind::String, elems)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
                }
                Err(err) => Ok(map_io_error(&err, &path, false)),
            }
        }
        ("ReadAllBytes", [ElementType::String], ElementType::SzArray(_)) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "File.ReadAllBytes")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if path.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value cannot be an empty string.",
                ));
            }
            match fs::read(&path) {
                Ok(bytes) => {
                    let arr = alloc_byte_array(ctx, &bytes, &roots)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))))
                }
                Err(err) => Ok(map_io_error(&err, &path, false)),
            }
        }
        ("WriteAllBytes", [ElementType::String, ElementType::SzArray(_)], ElementType::Void) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "File.WriteAllBytes")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if path.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value cannot be an empty string.",
                ));
            }
            let CoreValue::ObjectRef(arr_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let bytes = read_byte_array(ctx, arr_ref)?;
            match fs::write(&path, &bytes) {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(err) => Ok(map_io_error(&err, &path, true)),
            }
        }
        (
            "Copy",
            [ElementType::String, ElementType::String]
            | [
                ElementType::String,
                ElementType::String,
                ElementType::Boolean,
            ],
            ElementType::Void,
        ) => {
            let Some(src) = expect_optional_string(ctx, require_arg(args, 0)?, "File.Copy")? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let Some(dst) = expect_optional_string(ctx, require_arg(args, 1)?, "File.Copy")? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if src.is_empty() || dst.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value cannot be an empty string.",
                ));
            }
            let overwrite = if args.len() >= 3 {
                require_arg(args, 2)?.expect_i32("File.Copy overwrite")? != 0
            } else {
                false
            };
            if !Path::new(&src).exists() {
                return Ok(map_io_error(
                    &io::Error::new(io::ErrorKind::NotFound, "file not found"),
                    &src,
                    false,
                ));
            }
            if !overwrite && Path::new(&dst).exists() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::IoException,
                    format!("The file '{dst}' already exists."),
                ));
            }
            match fs::copy(&src, &dst) {
                Ok(_) => Ok(CoreLibOutcome::Returned(None)),
                Err(err) => Ok(map_io_error(&err, &dst, true)),
            }
        }
        (
            "Move",
            [ElementType::String, ElementType::String]
            | [
                ElementType::String,
                ElementType::String,
                ElementType::Boolean,
            ],
            ElementType::Void,
        ) => {
            let Some(src) = expect_optional_string(ctx, require_arg(args, 0)?, "File.Move")? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let Some(dst) = expect_optional_string(ctx, require_arg(args, 1)?, "File.Move")? else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if src.is_empty() || dst.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value cannot be an empty string.",
                ));
            }
            let overwrite = if args.len() >= 3 {
                require_arg(args, 2)?.expect_i32("File.Move overwrite")? != 0
            } else {
                false
            };
            if !Path::new(&src).exists() {
                return Ok(map_io_error(
                    &io::Error::new(io::ErrorKind::NotFound, "file not found"),
                    &src,
                    false,
                ));
            }
            if Path::new(&dst).exists() {
                if !overwrite {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::IoException,
                        format!("Cannot create a file when that file already exists: '{dst}'."),
                    ));
                }
                if Path::new(&dst).is_file()
                    && let Err(err) = fs::remove_file(&dst)
                {
                    return Ok(map_io_error(&err, &dst, false));
                }
            }
            match fs::rename(&src, &dst) {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(err) => Ok(map_io_error(&err, &dst, true)),
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_directory_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("CreateDirectory", [ElementType::String], ElementType::Class(_)) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Directory.CreateDirectory")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if path.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value cannot be an empty string.",
                ));
            }
            match fs::create_dir_all(&path) {
                Ok(()) => {
                    ctx.maybe_gc(&roots)?;
                    let info_obj = ctx.heap.alloc_instance(TypeId::OBJECT, Vec::new())?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        info_obj,
                    ))))
                }
                Err(err) => Ok(map_io_error(&err, &path, true)),
            }
        }
        ("Exists", [ElementType::String], ElementType::Boolean) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Directory.Exists")?
            else {
                return Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(0))));
            };
            let exists = !path.is_empty() && Path::new(&path).is_dir();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                exists,
            )))))
        }
        ("Delete", [ElementType::String], ElementType::Void) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Directory.Delete(string)")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if path.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value cannot be an empty string.",
                ));
            }
            match fs::remove_dir(&path) {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(err) => Ok(map_io_error(&err, &path, true)),
            }
        }
        ("Delete", [ElementType::String, ElementType::Boolean], ElementType::Void) => {
            let Some(path) = expect_optional_string(
                ctx,
                require_arg(args, 0)?,
                "Directory.Delete(string, bool)",
            )?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            if path.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The value cannot be an empty string.",
                ));
            }
            let recursive =
                require_arg(args, 1)?.expect_i32("Directory.Delete(string, bool)")? != 0;
            let res = if recursive {
                fs::remove_dir_all(&path)
            } else {
                fs::remove_dir(&path)
            };
            match res {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(err) => Ok(map_io_error(&err, &path, true)),
            }
        }
        ("GetFiles" | "EnumerateFiles", [ElementType::String], _) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Directory.GetFiles")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            read_directory_entries(ctx, &path, "*", false, &roots)
        }
        ("GetFiles" | "EnumerateFiles", [ElementType::String, ElementType::String], _) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Directory.GetFiles")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let Some(pattern) =
                expect_optional_string(ctx, require_arg(args, 1)?, "Directory.GetFiles")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            read_directory_entries(ctx, &path, &pattern, false, &roots)
        }
        ("GetDirectories" | "EnumerateDirectories", [ElementType::String], _) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Directory.GetDirectories")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            read_directory_entries(ctx, &path, "*", true, &roots)
        }
        (
            "GetDirectories" | "EnumerateDirectories",
            [ElementType::String, ElementType::String],
            _,
        ) => {
            let Some(path) =
                expect_optional_string(ctx, require_arg(args, 0)?, "Directory.GetDirectories")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            let Some(pattern) =
                expect_optional_string(ctx, require_arg(args, 1)?, "Directory.GetDirectories")?
            else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            };
            read_directory_entries(ctx, &path, &pattern, true, &roots)
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
