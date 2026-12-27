//! Pure-safe W3C Trace Context distributed tracing intrinsics for `System.Diagnostics`:
//! `ActivitySource`, `Activity`, `ActivityListener`, `ActivityEvent`, `ActivityTraceId`,
//! `ActivitySpanId`, `ActivityContext`, and `ActivityCreationOptions<T>`.

use core::hash::{BuildHasher, Hasher};
use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::hash_map::RandomState;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, GcHeap, GcRef, HeapObject, ManagedValue, TypeId};
use forge_metadata::{ElementType, MethodSig};

use crate::datetime::UNIX_EPOCH_TICKS;
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Canonical zero 32-hex W3C `TraceId` (`default(ActivityTraceId)`).
pub const ZERO_TRACE_ID: &str = "00000000000000000000000000000000";

/// Canonical zero 16-hex W3C `SpanId` (`default(ActivitySpanId)`).
pub const ZERO_SPAN_ID: &str = "0000000000000000";

static TRACE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn next_random_u64() -> u64 {
    let seq = TRACE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u64, |d| {
            let secs = d.as_secs();
            let sub = u64::from(d.subsec_nanos());
            secs.rotate_left(17) ^ sub
        });
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(seq);
    hasher.write_u64(nanos);
    // SplitMix64 finalizer for uniform hex bit distribution.
    let mut z = hasher.finish().wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Generates a non-zero W3C 16-byte `TraceId` formatted as 32 lowercase hex characters.
pub fn generate_trace_id_hex() -> String {
    loop {
        let hi = next_random_u64();
        let lo = next_random_u64();
        if hi != 0 || lo != 0 {
            return format!("{hi:016x}{lo:016x}");
        }
    }
}

/// Generates a non-zero W3C 8-byte `SpanId` formatted as 16 lowercase hex characters.
pub fn generate_span_id_hex() -> String {
    loop {
        let v = next_random_u64();
        if v != 0 {
            return format!("{v:016x}");
        }
    }
}

/// Formats a W3C traceparent `Activity.Id` (`00-<traceId>-<spanId>-<flags:02x>`).
pub fn format_w3c_activity_id(trace_id: &str, span_id: &str, trace_flags: i32) -> String {
    let flags = trace_flags & 0xFF;
    format!("00-{trace_id}-{span_id}-{flags:02x}")
}

/// Returns the current UTC timestamp in `.NET` 100-nanosecond ticks since `0001-01-01T00:00:00Z`.
pub fn current_utc_ticks() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs_ticks = i64::try_from(dur.as_secs())
        .unwrap_or(0)
        .saturating_mul(10_000_000);
    let subsec_ticks = i64::from(dur.subsec_nanos() / 100);
    UNIX_EPOCH_TICKS
        .saturating_add(secs_ticks)
        .saturating_add(subsec_ticks)
}

fn read_trace_id_hex(heap: &GcHeap, val: CoreValue) -> Result<String> {
    match val {
        CoreValue::Null => Ok(String::from(ZERO_TRACE_ID)),
        CoreValue::ObjectRef(r) => match heap.get(r)? {
            HeapObject::ActivityTraceId { hex } => Ok(hex.clone()),
            other => Err(ForgeError::runtime(
                509,
                format!(
                    "expected System.Diagnostics.ActivityTraceId, found type {}",
                    other.runtime_type_id()
                ),
            )),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.Diagnostics.ActivityTraceId, found {other}"),
        )),
    }
}

fn read_span_id_hex(heap: &GcHeap, val: CoreValue) -> Result<String> {
    match val {
        CoreValue::Null => Ok(String::from(ZERO_SPAN_ID)),
        CoreValue::ObjectRef(r) => match heap.get(r)? {
            HeapObject::ActivitySpanId { hex } => Ok(hex.clone()),
            other => Err(ForgeError::runtime(
                509,
                format!(
                    "expected System.Diagnostics.ActivitySpanId, found type {}",
                    other.runtime_type_id()
                ),
            )),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("expected System.Diagnostics.ActivitySpanId, found {other}"),
        )),
    }
}

fn resolve_value(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<CoreValue> {
    match val {
        CoreValue::ByRef(t) => ctx.load_byref(t),
        other => Ok(other),
    }
}

/// Dispatches `newobj` for `System.Diagnostics.ActivitySource`.
pub(crate) fn dispatch_activity_source_newobj(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.len() {
        1 => {
            let name_arg = require_arg(args, 0)?;
            let name = match name_arg {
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
                        format!("ActivitySource..ctor expected string name, found {other}"),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let src_ref = ctx.heap.alloc_activity_source(name, Some(String::new()))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                src_ref,
            ))))
        }
        2 => {
            let name_arg = require_arg(args, 0)?;
            let name = match name_arg {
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
                        format!("ActivitySource..ctor expected string name, found {other}"),
                    ));
                }
            };
            let version = match require_arg(args, 1)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(ctx.heap.get_string(r)?.to_owned()),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("ActivitySource..ctor expected string version, found {other}"),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let src_ref = ctx.heap.alloc_activity_source(name, version)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                src_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches non-delegate instance properties on `System.Diagnostics.ActivitySource`.
pub(crate) fn dispatch_activity_source_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(src_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("ActivitySource::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    match (method_name, sig.params.len()) {
        ("get_Name", 0) => {
            let name = match ctx.heap.get(src_ref)? {
                HeapObject::ActivitySource { name, .. } => name.clone(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected ActivitySource, found {}", other.runtime_type_id()),
                    ));
                }
            };
            ctx.maybe_gc(&[src_ref])?;
            let s = ctx.heap.alloc_string(name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
        }
        ("get_Version", 0) => {
            let version = match ctx.heap.get(src_ref)? {
                HeapObject::ActivitySource { version, .. } => version.clone(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected ActivitySource, found {}", other.runtime_type_id()),
                    ));
                }
            };
            if let Some(v) = version {
                ctx.maybe_gc(&[src_ref])?;
                let s = ctx.heap.alloc_string(v)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)))
            }
        }
        ("Dispose", 0) => {
            if let HeapObject::ActivitySource { disposed, .. } = ctx.heap.get_mut(src_ref)? {
                *disposed = true;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `newobj` for `System.Diagnostics.ActivityListener`.
pub(crate) fn dispatch_activity_listener_newobj(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
) -> Result<CoreLibOutcome> {
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    ctx.maybe_gc(&[])?;
    let r = ctx.heap.alloc_activity_listener()?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
}

/// Dispatches property getters and setters on `System.Diagnostics.ActivityListener`.
#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_activity_listener_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(l_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("ActivityListener::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let read_opt_ref = |arg: CoreValue| -> Result<Option<GcRef>> {
        match arg {
            CoreValue::Null => Ok(None),
            CoreValue::ObjectRef(r) => Ok(Some(r)),
            other => Err(ForgeError::runtime(
                509,
                format!("ActivityListener::{method_name} expected delegate or null, found {other}"),
            )),
        }
    };
    match (method_name, sig.params.len()) {
        ("get_ShouldListenTo", 0) => {
            let HeapObject::ActivityListener {
                should_listen_to, ..
            } = ctx.heap.get(l_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ActivityListener"));
            };
            Ok(CoreLibOutcome::Returned(Some(
                should_listen_to.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("set_ShouldListenTo", 1) => {
            let val = read_opt_ref(require_arg(args, 0)?)?;
            if let HeapObject::ActivityListener {
                should_listen_to, ..
            } = ctx.heap.get_mut(l_ref)?
            {
                *should_listen_to = val;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Sample", 0) => {
            let HeapObject::ActivityListener { sample, .. } = ctx.heap.get(l_ref)? else {
                return Err(ForgeError::runtime(506, "expected ActivityListener"));
            };
            Ok(CoreLibOutcome::Returned(Some(
                sample.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("set_Sample", 1) => {
            let val = read_opt_ref(require_arg(args, 0)?)?;
            if let HeapObject::ActivityListener { sample, .. } = ctx.heap.get_mut(l_ref)? {
                *sample = val;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_SampleUsingParentId", 0) => {
            let HeapObject::ActivityListener {
                sample_using_parent_id,
                ..
            } = ctx.heap.get(l_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ActivityListener"));
            };
            Ok(CoreLibOutcome::Returned(Some(
                sample_using_parent_id.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("set_SampleUsingParentId", 1) => {
            let val = read_opt_ref(require_arg(args, 0)?)?;
            if let HeapObject::ActivityListener {
                sample_using_parent_id,
                ..
            } = ctx.heap.get_mut(l_ref)?
            {
                *sample_using_parent_id = val;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_ActivityStarted", 0) => {
            let HeapObject::ActivityListener {
                activity_started, ..
            } = ctx.heap.get(l_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ActivityListener"));
            };
            Ok(CoreLibOutcome::Returned(Some(
                activity_started.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("set_ActivityStarted", 1) => {
            let val = read_opt_ref(require_arg(args, 0)?)?;
            if let HeapObject::ActivityListener {
                activity_started, ..
            } = ctx.heap.get_mut(l_ref)?
            {
                *activity_started = val;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_ActivityStopped", 0) => {
            let HeapObject::ActivityListener {
                activity_stopped, ..
            } = ctx.heap.get(l_ref)?
            else {
                return Err(ForgeError::runtime(506, "expected ActivityListener"));
            };
            Ok(CoreLibOutcome::Returned(Some(
                activity_stopped.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("set_ActivityStopped", 1) => {
            let val = read_opt_ref(require_arg(args, 0)?)?;
            if let HeapObject::ActivityListener {
                activity_stopped, ..
            } = ctx.heap.get_mut(l_ref)?
            {
                *activity_stopped = val;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `newobj` for `System.Diagnostics.Activity`.
pub(crate) fn dispatch_activity_newobj(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if sig.params.len() != 1 {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let op_name = match require_arg(args, 0)? {
        CoreValue::Null => String::new(),
        CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("Activity..ctor expected string operationName, found {other}"),
            ));
        }
    };
    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;
    let act_ref = ctx.heap.alloc_activity(
        op_name,
        None,
        None,
        None,
        String::from(ZERO_TRACE_ID),
        String::from(ZERO_SPAN_ID),
        String::from(ZERO_SPAN_ID),
        0,
        0,
        true,
        0,
        None,
        false,
        Vec::new(),
    )?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        act_ref,
    ))))
}

/// Dispatches synchronous properties and mutation methods on `System.Diagnostics.Activity`
/// (everything except `Start`, `Stop`, `Dispose`, and `Current`, which interact with the
/// interpreter's thread-local `Activity.Current` stack and `ActivityListener` callbacks).
#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_activity_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(act_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("Activity::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);
    match (method_name, sig.params.len()) {
        ("get_OperationName", 0) => {
            let s = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { operation_name, .. } => operation_name.clone(),
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            ctx.maybe_gc(&roots)?;
            let sr = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }
        ("get_DisplayName", 0) => {
            let s = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { display_name, .. } => display_name.clone(),
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            ctx.maybe_gc(&roots)?;
            let sr = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }
        ("set_DisplayName", 1) => {
            let val = match require_arg(args, 0)? {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ArgumentNullException,
                    ));
                }
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Activity.set_DisplayName expected string, found {other}"),
                    ));
                }
            };
            if let HeapObject::Activity { display_name, .. } = ctx.heap.get_mut(act_ref)? {
                *display_name = val;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_TraceId", 0) => {
            let hex = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { trace_id, .. } => trace_id.clone(),
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            ctx.maybe_gc(&roots)?;
            let tid_ref = ctx.heap.alloc_activity_trace_id(hex)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                tid_ref,
            ))))
        }
        ("get_SpanId", 0) => {
            let hex = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { span_id, .. } => span_id.clone(),
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            ctx.maybe_gc(&roots)?;
            let sid_ref = ctx.heap.alloc_activity_span_id(hex)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                sid_ref,
            ))))
        }
        ("get_ParentSpanId", 0) => {
            let hex = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { parent_span_id, .. } => parent_span_id.clone(),
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            ctx.maybe_gc(&roots)?;
            let sid_ref = ctx.heap.alloc_activity_span_id(hex)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                sid_ref,
            ))))
        }
        ("get_Id", 0) => {
            let id_opt = match ctx.heap.get(act_ref)? {
                HeapObject::Activity {
                    started,
                    trace_id,
                    span_id,
                    trace_flags,
                    ..
                } => {
                    if *started {
                        Some(format_w3c_activity_id(trace_id, span_id, *trace_flags))
                    } else {
                        None
                    }
                }
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            if let Some(id_str) = id_opt {
                ctx.maybe_gc(&roots)?;
                let sr = ctx.heap.alloc_string(id_str)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)))
            }
        }
        ("get_ParentId", 0) => {
            let parent_opt = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { parent, .. } => *parent,
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            if let Some(p_ref) = parent_opt {
                let id_opt = match ctx.heap.get(p_ref)? {
                    HeapObject::Activity {
                        started: true,
                        trace_id,
                        span_id,
                        trace_flags,
                        ..
                    } => Some(format_w3c_activity_id(trace_id, span_id, *trace_flags)),
                    _ => None,
                };
                if let Some(id_str) = id_opt {
                    ctx.maybe_gc(&roots)?;
                    let sr = ctx.heap.alloc_string(id_str)?;
                    return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))));
                }
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)))
        }
        ("get_Parent", 0) => {
            let parent = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { parent, .. } => *parent,
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            Ok(CoreLibOutcome::Returned(Some(
                parent.map_or(CoreValue::Null, CoreValue::ObjectRef),
            )))
        }
        ("get_Source", 0) => {
            let src = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { source, .. } => *source,
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            if let Some(sr) = src {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
            } else {
                ctx.maybe_gc(&roots)?;
                let empty_src = ctx.heap.alloc_activity_source("", Some(String::new()))?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                    empty_src,
                ))))
            }
        }
        ("get_Kind", 0) => {
            let kind = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { kind, .. } => *kind,
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(kind))))
        }
        ("get_Status", 0) => {
            let status = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { status, .. } => *status,
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(status))))
        }
        ("get_StatusDescription", 0) => {
            let desc = match ctx.heap.get(act_ref)? {
                HeapObject::Activity {
                    status_description, ..
                } => status_description.clone(),
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            if let Some(d) = desc {
                ctx.maybe_gc(&roots)?;
                let sr = ctx.heap.alloc_string(d)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
            } else {
                Ok(CoreLibOutcome::Returned(Some(CoreValue::Null)))
            }
        }
        ("SetStatus", 1 | 2) => {
            let code = require_arg(args, 0)?.expect_i32("Activity.SetStatus(code, desc)")?;
            let desc = if args.len() >= 2 {
                match require_arg(args, 1)? {
                    CoreValue::Null => None,
                    CoreValue::ObjectRef(r) => Some(ctx.heap.get_string(r)?.to_owned()),
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!(
                                "Activity.SetStatus expected string description, found {other}"
                            ),
                        ));
                    }
                }
            } else {
                None
            };
            if let HeapObject::Activity {
                status,
                status_description,
                ..
            } = ctx.heap.get_mut(act_ref)?
            {
                *status = code;
                // In .NET 10, Activity.StatusDescription is only stored when Status == Error (2).
                *status_description = if code == 2 { desc } else { None };
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                act_ref,
            ))))
        }
        ("get_Recorded", 0) => {
            let rec = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { trace_flags, .. } => (*trace_flags & 1) != 0,
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                rec,
            )))))
        }
        ("get_ActivityTraceFlags", 0) => {
            let flags = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { trace_flags, .. } => *trace_flags,
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(flags))))
        }
        ("set_ActivityTraceFlags", 1) => {
            let flags = require_arg(args, 0)?.expect_i32("Activity.set_ActivityTraceFlags")?;
            if let HeapObject::Activity { trace_flags, .. } = ctx.heap.get_mut(act_ref)? {
                *trace_flags = flags;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_IsAllDataRequested", 0) => {
            let v = match ctx.heap.get(act_ref)? {
                HeapObject::Activity {
                    is_all_data_requested,
                    ..
                } => *is_all_data_requested,
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(v)))))
        }
        ("set_IsAllDataRequested", 1) => {
            let v = require_arg(args, 0)?.expect_i32("Activity.set_IsAllDataRequested")? != 0;
            if let HeapObject::Activity {
                is_all_data_requested,
                ..
            } = ctx.heap.get_mut(act_ref)?
            {
                *is_all_data_requested = v;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_Context", 0) => {
            let (tid, sid, flags) = match ctx.heap.get(act_ref)? {
                HeapObject::Activity {
                    trace_id,
                    span_id,
                    trace_flags,
                    ..
                } => (trace_id.clone(), span_id.clone(), *trace_flags),
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            ctx.maybe_gc(&roots)?;
            let c_ref = ctx.heap.alloc_activity_context(tid, sid, flags, false)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(c_ref))))
        }
        ("get_Duration", 0) => {
            let ticks = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { duration_ticks, .. } => *duration_ticks,
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            ctx.maybe_gc(&roots)?;
            let ts = ctx.heap.alloc_timespan(ticks)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ts))))
        }
        ("get_StartTimeUtc", 0) => {
            let ticks = match ctx.heap.get(act_ref)? {
                HeapObject::Activity {
                    start_time_utc_ticks,
                    ..
                } => *start_time_utc_ticks,
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            ctx.maybe_gc(&roots)?;
            let dt = ctx.heap.alloc_datetime(ticks, 1)?; // DateTimeKind.Utc
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(dt))))
        }
        ("SetTag", 2) => {
            let key = match require_arg(args, 0)? {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        act_ref,
                    ))));
                }
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Activity.SetTag expected string key, found {other}"),
                    ));
                }
            };
            let val_arg = require_arg(args, 1)?;
            let managed_val = val_arg.into_managed(&ElementType::Object)?;
            if let HeapObject::Activity { tags, .. } = ctx.heap.get_mut(act_ref)? {
                if managed_val == ManagedValue::Null {
                    tags.retain(|(k, _)| k != &key);
                } else if let Some(entry) = tags.iter_mut().find(|(k, _)| k == &key) {
                    entry.1 = managed_val;
                } else {
                    tags.push((key, managed_val));
                }
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                act_ref,
            ))))
        }
        ("AddTag", 2) => {
            let key = match require_arg(args, 0)? {
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        act_ref,
                    ))));
                }
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Activity.AddTag expected string key, found {other}"),
                    ));
                }
            };
            let val_arg = require_arg(args, 1)?;
            let managed_val = val_arg.into_managed(&ElementType::Object)?;
            if let HeapObject::Activity { tags, .. } = ctx.heap.get_mut(act_ref)? {
                tags.push((key, managed_val));
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                act_ref,
            ))))
        }
        ("GetTagItem", 1) => {
            let key = match require_arg(args, 0)? {
                CoreValue::Null => return Ok(CoreLibOutcome::Returned(Some(CoreValue::Null))),
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Activity.GetTagItem expected string key, found {other}"),
                    ));
                }
            };
            let found = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { tags, .. } => tags
                    .iter()
                    .rev()
                    .find(|(k, _)| k == &key)
                    .map_or(ManagedValue::Null, |(_, v)| *v),
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::from_managed(
                found,
            ))))
        }
        ("get_Tags", 0) => {
            let tag_snapshot: Vec<(String, ManagedValue)> = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { tags, .. } => tags.clone(),
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            let kvp_ty = TypeId::KEY_VALUE_PAIR;
            let list_ty = TypeId::LIST;
            let mut kvp_items = Vec::with_capacity(tag_snapshot.len());
            for (k, v) in tag_snapshot {
                // In .NET 10, `Activity.Tags` only yields entries whose value is a `string`
                // (or `null`); non-string values are exposed via `Activity.TagObjects`.
                let str_val_mv = match v {
                    ManagedValue::Null => ManagedValue::Null,
                    ManagedValue::Object(vr)
                        if matches!(ctx.heap.get(vr), Ok(HeapObject::String(_))) =>
                    {
                        ManagedValue::Object(vr)
                    }
                    _ => continue,
                };
                let mut cur_roots = roots.clone();
                for kv in &kvp_items {
                    if let ManagedValue::Object(r) = *kv {
                        cur_roots.push(r);
                    }
                }
                if let ManagedValue::Object(vr) = str_val_mv {
                    cur_roots.push(vr);
                }
                ctx.maybe_gc(&cur_roots)?;
                let k_ref = ctx.heap.alloc_string(k)?;
                cur_roots.push(k_ref);
                ctx.maybe_gc(&cur_roots)?;
                let kvp_ref = ctx
                    .heap
                    .alloc_instance(kvp_ty, vec![ManagedValue::Object(k_ref), str_val_mv])?;
                kvp_items.push(ManagedValue::Object(kvp_ref));
            }
            let mut list_roots = roots;
            for kv in &kvp_items {
                if let ManagedValue::Object(r) = *kv {
                    list_roots.push(r);
                }
            }
            ctx.maybe_gc(&list_roots)?;
            let list_ref =
                ctx.heap
                    .alloc_list(list_ty, ArrayElementKind::Object(kvp_ty), kvp_items.len())?;
            ctx.heap.list_items_mut(list_ref)?.1.extend(kvp_items);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                list_ref,
            ))))
        }
        ("get_TagObjects", 0) => {
            let tag_snapshot: Vec<(String, ManagedValue)> = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { tags, .. } => tags.clone(),
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            let kvp_ty = TypeId::KEY_VALUE_PAIR;
            let list_ty = TypeId::LIST;
            let mut kvp_items = Vec::with_capacity(tag_snapshot.len());
            for (k, v) in tag_snapshot {
                let mut cur_roots = roots.clone();
                for kv in &kvp_items {
                    if let ManagedValue::Object(r) = *kv {
                        cur_roots.push(r);
                    }
                }
                if let ManagedValue::Object(vr) = v {
                    cur_roots.push(vr);
                }
                ctx.maybe_gc(&cur_roots)?;
                let k_ref = ctx.heap.alloc_string(k)?;
                cur_roots.push(k_ref);
                ctx.maybe_gc(&cur_roots)?;
                let kvp_ref = ctx
                    .heap
                    .alloc_instance(kvp_ty, vec![ManagedValue::Object(k_ref), v])?;
                kvp_items.push(ManagedValue::Object(kvp_ref));
            }
            let mut list_roots = roots;
            for kv in &kvp_items {
                if let ManagedValue::Object(r) = *kv {
                    list_roots.push(r);
                }
            }
            ctx.maybe_gc(&list_roots)?;
            let list_ref =
                ctx.heap
                    .alloc_list(list_ty, ArrayElementKind::Object(kvp_ty), kvp_items.len())?;
            ctx.heap.list_items_mut(list_ref)?.1.extend(kvp_items);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                list_ref,
            ))))
        }
        ("AddEvent", 1) => {
            let ev_val = resolve_value(ctx, require_arg(args, 0)?)?;
            let ev_ref = match ev_val {
                CoreValue::ObjectRef(r) => r,
                CoreValue::Null => {
                    ctx.maybe_gc(&roots)?;
                    ctx.heap
                        .alloc_activity_event("", current_utc_ticks(), Vec::new())?
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Activity.AddEvent expected ActivityEvent, found {other}"),
                    ));
                }
            };
            if let HeapObject::Activity { events, .. } = ctx.heap.get_mut(act_ref)? {
                events.push(ev_ref);
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                act_ref,
            ))))
        }
        ("get_Events", 0) => {
            let ev_items: Vec<ManagedValue> = match ctx.heap.get(act_ref)? {
                HeapObject::Activity { events, .. } => {
                    events.iter().copied().map(ManagedValue::Object).collect()
                }
                _ => return Err(ForgeError::runtime(506, "expected Activity")),
            };
            ctx.maybe_gc(&roots)?;
            let list_ref = ctx.heap.alloc_list(
                TypeId::LIST,
                ArrayElementKind::Object(TypeId::ACTIVITY_EVENT),
                ev_items.len(),
            )?;
            ctx.heap.list_items_mut(list_ref)?.1.extend(ev_items);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                list_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches `newobj` for `System.Diagnostics.ActivityEvent`.
pub(crate) fn dispatch_activity_event_newobj(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.len() {
        1 => {
            let name = match require_arg(args, 0)? {
                CoreValue::Null => String::new(),
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("ActivityEvent..ctor expected string name, found {other}"),
                    ));
                }
            };
            ctx.maybe_gc(&roots)?;
            let ev = ctx
                .heap
                .alloc_activity_event(name, current_utc_ticks(), Vec::new())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ev))))
        }
        2 | 3 => {
            let name = match require_arg(args, 0)? {
                CoreValue::Null => String::new(),
                CoreValue::ObjectRef(r) => ctx.heap.get_string(r)?.to_owned(),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("ActivityEvent..ctor expected string name, found {other}"),
                    ));
                }
            };
            let ts_val = resolve_value(ctx, require_arg(args, 1)?)?;
            let ts_ticks = match ts_val {
                CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
                    HeapObject::DateTimeOffset { utc_ticks, .. } => {
                        if *utc_ticks == 0 {
                            current_utc_ticks()
                        } else {
                            *utc_ticks
                        }
                    }
                    _ => current_utc_ticks(),
                },
                _ => current_utc_ticks(),
            };
            ctx.maybe_gc(&roots)?;
            let ev = ctx.heap.alloc_activity_event(name, ts_ticks, Vec::new())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ev))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods and struct `.ctor` calls on `System.Diagnostics.ActivityEvent`.
pub(crate) fn dispatch_activity_event_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == ".ctor" {
        let target = receiver.expect_byref("ActivityEvent..ctor")?;
        let outcome = dispatch_activity_event_newobj(ctx, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }
    let resolved = resolve_value(ctx, receiver)?;
    let (name, ts_ticks) = match resolved {
        CoreValue::Null => (String::new(), 0i64),
        CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
            HeapObject::ActivityEvent {
                name,
                timestamp_utc_ticks,
                ..
            } => (name.clone(), *timestamp_utc_ticks),
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!("expected ActivityEvent, found {}", other.runtime_type_id()),
                ));
            }
        },
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("ActivityEvent::{method_name} expected ActivityEvent, found {other}"),
            ));
        }
    };
    let roots = collect_roots(Some(resolved), &[]);
    match (method_name, sig.params.len()) {
        ("get_Name", 0) => {
            ctx.maybe_gc(&roots)?;
            let sr = ctx.heap.alloc_string(name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }
        ("get_Timestamp", 0) => {
            ctx.maybe_gc(&roots)?;
            let dto = ctx.heap.alloc_datetime_offset(ts_ticks, 0)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(dto))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Diagnostics.ActivityTraceId`.
pub(crate) fn dispatch_activity_trace_id_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let resolved = resolve_value(ctx, receiver)?;
    let hex = read_trace_id_hex(ctx.heap, resolved)?;
    let roots = collect_roots(Some(resolved), args);
    match (method_name, sig.params.len()) {
        ("ToString" | "ToHexString", 0) => {
            ctx.maybe_gc(&roots)?;
            let sr = ctx.heap.alloc_string(hex)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }
        ("Equals", 1) => {
            let other_val = resolve_value(ctx, require_arg(args, 0)?)?;
            let eq = match other_val {
                CoreValue::Null => hex == ZERO_TRACE_ID,
                CoreValue::ObjectRef(r) => matches!(
                    ctx.heap.get(r)?,
                    HeapObject::ActivityTraceId { hex: h } if h == &hex
                ),
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 0) => {
            let mut h = 2_166_136_261_u32;
            for b in hex.as_bytes() {
                h ^= u32::from(*b);
                h = h.wrapping_mul(16_777_619);
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                h.cast_signed(),
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches static methods on `System.Diagnostics.ActivityTraceId`.
pub(crate) fn dispatch_activity_trace_id_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.len()) {
        ("CreateRandom", 0) => {
            ctx.maybe_gc(&[])?;
            let r = ctx.heap.alloc_activity_trace_id(generate_trace_id_hex())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("op_Equality", 2) => {
            let a = read_trace_id_hex(ctx.heap, resolve_value(ctx, require_arg(args, 0)?)?)?;
            let b = read_trace_id_hex(ctx.heap, resolve_value(ctx, require_arg(args, 1)?)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a == b,
            )))))
        }
        ("op_Inequality", 2) => {
            let a = read_trace_id_hex(ctx.heap, resolve_value(ctx, require_arg(args, 0)?)?)?;
            let b = read_trace_id_hex(ctx.heap, resolve_value(ctx, require_arg(args, 1)?)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a != b,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Diagnostics.ActivitySpanId`.
pub(crate) fn dispatch_activity_span_id_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let resolved = resolve_value(ctx, receiver)?;
    let hex = read_span_id_hex(ctx.heap, resolved)?;
    let roots = collect_roots(Some(resolved), args);
    match (method_name, sig.params.len()) {
        ("ToString" | "ToHexString", 0) => {
            ctx.maybe_gc(&roots)?;
            let sr = ctx.heap.alloc_string(hex)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }
        ("Equals", 1) => {
            let other_val = resolve_value(ctx, require_arg(args, 0)?)?;
            let eq = match other_val {
                CoreValue::Null => hex == ZERO_SPAN_ID,
                CoreValue::ObjectRef(r) => matches!(
                    ctx.heap.get(r)?,
                    HeapObject::ActivitySpanId { hex: h } if h == &hex
                ),
                _ => false,
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 0) => {
            let mut h = 2_166_136_261_u32;
            for b in hex.as_bytes() {
                h ^= u32::from(*b);
                h = h.wrapping_mul(16_777_619);
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                h.cast_signed(),
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches static methods on `System.Diagnostics.ActivitySpanId`.
pub(crate) fn dispatch_activity_span_id_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.len()) {
        ("CreateRandom", 0) => {
            ctx.maybe_gc(&[])?;
            let r = ctx.heap.alloc_activity_span_id(generate_span_id_hex())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("op_Equality", 2) => {
            let a = read_span_id_hex(ctx.heap, resolve_value(ctx, require_arg(args, 0)?)?)?;
            let b = read_span_id_hex(ctx.heap, resolve_value(ctx, require_arg(args, 1)?)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a == b,
            )))))
        }
        ("op_Inequality", 2) => {
            let a = read_span_id_hex(ctx.heap, resolve_value(ctx, require_arg(args, 0)?)?)?;
            let b = read_span_id_hex(ctx.heap, resolve_value(ctx, require_arg(args, 1)?)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a != b,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Diagnostics.ActivityContext`.
pub(crate) fn dispatch_activity_context_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let resolved = resolve_value(ctx, receiver)?;
    let (tid, sid, flags, is_remote) = match resolved {
        CoreValue::Null => (
            String::from(ZERO_TRACE_ID),
            String::from(ZERO_SPAN_ID),
            0,
            false,
        ),
        CoreValue::ObjectRef(r) => match ctx.heap.get(r)? {
            HeapObject::ActivityContext {
                trace_id,
                span_id,
                trace_flags,
                is_remote,
            } => (trace_id.clone(), span_id.clone(), *trace_flags, *is_remote),
            _ => return Err(ForgeError::runtime(506, "expected ActivityContext")),
        },
        other => {
            return Err(ForgeError::runtime(
                509,
                format!("ActivityContext::{method_name} expected ActivityContext, found {other}"),
            ));
        }
    };
    let roots = collect_roots(Some(resolved), &[]);
    match (method_name, sig.params.len()) {
        ("get_TraceId", 0) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_activity_trace_id(tid)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_SpanId", 0) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_activity_span_id(sid)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_TraceFlags", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(flags)))),
        ("get_IsRemote", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
            is_remote,
        ))))),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches instance methods on `System.Diagnostics.ActivityCreationOptions<T>`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `receiver` is not a valid `ActivityCreationOptions<T>` or
/// heap allocation fails.
pub fn dispatch_activity_creation_options_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let resolved = resolve_value(ctx, receiver)?;
    let CoreValue::ObjectRef(opt_ref) = resolved else {
        return Ok(CoreLibOutcome::NotHandled);
    };
    let HeapObject::ActivityCreationOptions {
        source,
        name,
        kind,
        parent_trace_id,
        parent_span_id,
        parent_trace_flags,
        trace_id,
        ..
    } = ctx.heap.get(opt_ref)?
    else {
        return Err(ForgeError::runtime(
            506,
            "expected ActivityCreationOptions<T>",
        ));
    };
    let source = *source;
    let name = name.clone();
    let kind = *kind;
    let parent_trace_id = parent_trace_id.clone();
    let parent_span_id = parent_span_id.clone();
    let parent_trace_flags = *parent_trace_flags;
    let trace_id = trace_id.clone();
    let roots = [opt_ref, source];
    match (method_name, sig.params.len()) {
        ("get_Source", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(source)))),
        ("get_Name", 0) => {
            ctx.maybe_gc(&roots)?;
            let sr = ctx.heap.alloc_string(name)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }
        ("get_Kind", 0) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(kind)))),
        ("get_TraceId", 0) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_activity_trace_id(trace_id)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("get_Parent", 0) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_activity_context(
                parent_trace_id,
                parent_span_id,
                parent_trace_flags,
                false,
            )?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
