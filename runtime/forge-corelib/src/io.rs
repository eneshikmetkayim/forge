//! `System.IO.Path`, `System.IO.File`, and `System.IO.Directory` managed BCL intrinsics.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::TypeId;
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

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
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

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
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
