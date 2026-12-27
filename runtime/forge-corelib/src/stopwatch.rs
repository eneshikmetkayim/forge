//! `System.Diagnostics.Stopwatch` monotonic high-resolution timer intrinsics (`Phase 15C`).

use std::sync::OnceLock;
use std::time::Instant;

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::HeapObject;
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots};

/// `Stopwatch.Frequency` in ticks per second (`10_000_000` ticks/sec == `TimeSpan.TicksPerSecond`,
/// matching Windows 10/11 `.NET 10` QPC frequency).
pub const STOPWATCH_FREQUENCY: i64 = 10_000_000;

static PROCESS_EPOCH: OnceLock<Instant> = OnceLock::new();

fn duration_to_stopwatch_ticks(dur: std::time::Duration) -> i64 {
    // 1 tick = 100 nanoseconds at 10_000_000 Hz.
    let ticks_u128 = dur.as_nanos() / 100;
    i64::try_from(ticks_u128).unwrap_or(i64::MAX)
}

/// Returns a monotonic `Stopwatch.GetTimestamp()` reading in [`STOPWATCH_FREQUENCY`] ticks.
pub fn stopwatch_get_timestamp() -> i64 {
    let epoch = PROCESS_EPOCH.get_or_init(Instant::now);
    duration_to_stopwatch_ticks(epoch.elapsed())
}

pub(crate) fn dispatch_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let roots = collect_roots(None, args);
    ctx.maybe_gc(&roots)?;
    let sw = ctx.heap.alloc_stopwatch(None)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sw))))
}

pub(crate) fn dispatch_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    _args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice()) {
        ("StartNew", []) => {
            ctx.maybe_gc(&[])?;
            let sw = ctx.heap.alloc_stopwatch(Some(Instant::now()))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sw))))
        }
        ("GetTimestamp", []) => {
            let ts = stopwatch_get_timestamp();
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(ts))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(sw_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("Stopwatch::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let roots = collect_roots(Some(receiver), args);

    match (method_name, &sig.return_type) {
        ("Start", ElementType::Void) => {
            match ctx.heap.get_mut(sw_ref)? {
                HeapObject::Stopwatch { started_at, .. } => {
                    if started_at.is_none() {
                        *started_at = Some(Instant::now());
                    }
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Stopwatch, found {}", other.runtime_type_id()),
                    ));
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Stop", ElementType::Void) => {
            match ctx.heap.get_mut(sw_ref)? {
                HeapObject::Stopwatch {
                    elapsed_ticks,
                    started_at,
                } => {
                    if let Some(start) = started_at.take() {
                        *elapsed_ticks = elapsed_ticks
                            .saturating_add(duration_to_stopwatch_ticks(start.elapsed()));
                    }
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Stopwatch, found {}", other.runtime_type_id()),
                    ));
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Reset", ElementType::Void) => {
            match ctx.heap.get_mut(sw_ref)? {
                HeapObject::Stopwatch {
                    elapsed_ticks,
                    started_at,
                } => {
                    *elapsed_ticks = 0;
                    *started_at = None;
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Stopwatch, found {}", other.runtime_type_id()),
                    ));
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Restart", ElementType::Void) => {
            match ctx.heap.get_mut(sw_ref)? {
                HeapObject::Stopwatch {
                    elapsed_ticks,
                    started_at,
                } => {
                    *elapsed_ticks = 0;
                    *started_at = Some(Instant::now());
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Stopwatch, found {}", other.runtime_type_id()),
                    ));
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("get_IsRunning", ElementType::Boolean) => {
            let running = match ctx.heap.get(sw_ref)? {
                HeapObject::Stopwatch { started_at, .. } => started_at.is_some(),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Stopwatch, found {}", other.runtime_type_id()),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                running,
            )))))
        }
        ("get_ElapsedTicks", ElementType::I8) => {
            let ticks = current_elapsed_ticks(ctx, sw_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(ticks))))
        }
        ("get_ElapsedMilliseconds", ElementType::I8) => {
            let ticks = current_elapsed_ticks(ctx, sw_ref)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I64(
                ticks / 10_000,
            ))))
        }
        ("get_Elapsed", _) => {
            let ticks = current_elapsed_ticks(ctx, sw_ref)?;
            ctx.maybe_gc(&roots)?;
            let ts_ref = ctx.heap.alloc_timespan(ticks)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ts_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn current_elapsed_ticks(ctx: &CoreLibContext<'_>, sw_ref: forge_gc::GcRef) -> Result<i64> {
    match ctx.heap.get(sw_ref)? {
        HeapObject::Stopwatch {
            elapsed_ticks,
            started_at,
        } => {
            let extra = started_at.map_or(0, |s| duration_to_stopwatch_ticks(s.elapsed()));
            Ok(elapsed_ticks.saturating_add(extra))
        }
        other => Err(ForgeError::runtime(
            506,
            format!("expected Stopwatch, found {}", other.runtime_type_id()),
        )),
    }
}
