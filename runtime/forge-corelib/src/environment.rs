//! `System.Environment` pure-safe intrinsics (`NewLine`, `CurrentManagedThreadId`,
//! `ProcessorCount`, `CurrentDirectory`, `GetEnvironmentVariable`, `SetEnvironmentVariable`,
//! `TickCount64`, `MachineName`).

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Instant;

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, PLATFORM_NEWLINE, require_arg};

static TICK_EPOCH: OnceLock<Instant> = OnceLock::new();

/// Pure-safe, thread-safe in-process environment variable overlay so
/// `Environment.SetEnvironmentVariable` works with `#![forbid(unsafe_code)]` under Rust 2024
/// without mutating the OS process environment block unsafely.
static ENV_OVERRIDES: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();

fn env_overrides() -> &'static Mutex<HashMap<String, Option<String>>> {
    ENV_OVERRIDES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn normalize_env_key(name: &str) -> String {
    if cfg!(windows) {
        name.to_ascii_uppercase()
    } else {
        name.to_owned()
    }
}

fn get_env_var(name: &str) -> Option<String> {
    let key = normalize_env_key(name);
    let guard = env_overrides()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(override_val) = guard.get(&key) {
        return override_val.clone();
    }
    drop(guard);
    std::env::var(name).ok()
}

fn set_env_var(name: &str, value: Option<String>) {
    let key = normalize_env_key(name);
    let mut guard = env_overrides()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let stored = value.filter(|v| !v.is_empty());
    guard.insert(key, stored);
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice(), &sig.return_type) {
        ("get_NewLine", [], ElementType::String) => {
            ctx.maybe_gc(&[])?;
            let id = ctx.heap.alloc_string(PLATFORM_NEWLINE)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(id))))
        }
        ("get_CurrentManagedThreadId", [], ElementType::I4) => {
            let tid = ctx.thread_id.raw().cast_signed();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(tid))))
        }
        ("get_ProcessorCount", [], ElementType::I4) => {
            let count = std::thread::available_parallelism()
                .map_or(1, |n| i32::try_from(n.get()).unwrap_or(1));
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(count))))
        }
        ("get_CurrentDirectory", [], ElementType::String) => match std::env::current_dir() {
            Ok(dir) => {
                ctx.maybe_gc(&[])?;
                let s_ref = ctx.heap.alloc_string(dir.to_string_lossy().into_owned())?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
            }
            Err(err) => Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::IoException,
                err.to_string(),
            )),
        },
        ("set_CurrentDirectory", [ElementType::String], ElementType::Void) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(r) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'value')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("Environment.set_CurrentDirectory expected string, found {arg}"),
                ));
            };
            let path = ctx.heap.get_string(r)?.to_owned();
            if path.is_empty() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            match std::env::set_current_dir(&path) {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::DirectoryNotFoundException,
                        format!("Could not find a part of the path '{path}'."),
                    ))
                }
                Err(err) => Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::IoException,
                    err.to_string(),
                )),
            }
        }
        ("get_TickCount64", [], ElementType::I8) => {
            let epoch = TICK_EPOCH.get_or_init(Instant::now);
            let elapsed_ms = i64::try_from(epoch.elapsed().as_millis()).unwrap_or(i64::MAX - 1_000);
            // Guarantee positive monotonic millisecond count matching `.NET` `Environment.TickCount64`.
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(
                1_000_i64.saturating_add(elapsed_ms),
            ))))
        }
        ("get_MachineName", [], ElementType::String) => {
            let host = std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .unwrap_or_else(|_| String::from("localhost"));
            ctx.maybe_gc(&[])?;
            let s_ref = ctx.heap.alloc_string(host)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("GetEnvironmentVariable", [ElementType::String], ElementType::String) => {
            let arg = require_arg(args, 0)?;
            let name = match arg {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'variable')",
                    ));
                }
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "Environment.GetEnvironmentVariable expected string, found {other}"
                        ),
                    ));
                }
            };
            match get_env_var(&name) {
                Some(val) => {
                    ctx.maybe_gc(&[])?;
                    let str_ref = ctx.heap.alloc_string(val)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        str_ref,
                    ))))
                }
                None => Ok(CoreLibOutcome::Returned(Some(CoreValue::Null))),
            }
        }
        (
            "SetEnvironmentVariable",
            [ElementType::String, ElementType::String],
            ElementType::Void,
        ) => {
            let name_arg = require_arg(args, 0)?;
            let name = match name_arg {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'variable')",
                    ));
                }
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "Environment.SetEnvironmentVariable expected string name, found {other}"
                        ),
                    ));
                }
            };
            if name.is_empty() || name.contains('\0') {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Environment variable name cannot be empty or contain NUL.",
                ));
            }
            let val_arg = require_arg(args, 1)?;
            let val = match val_arg {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(ctx.heap.get_string(r)?.to_owned()),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "Environment.SetEnvironmentVariable expected string? value, found {other}"
                        ),
                    ));
                }
            };
            set_env_var(&name, val);
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
