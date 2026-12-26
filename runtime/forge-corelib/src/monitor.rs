//! `System.Threading.Monitor` intrinsics wired to [`forge_threading::MonitorTable`].

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_metadata::{ElementType, MethodSig};
use forge_threading::MonitorFault;

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, require_arg};

fn extract_lock_object(value: CoreValue, context: &str) -> Result<Option<forge_gc::GcRef>> {
    match value {
        CoreValue::Null => Ok(None),
        CoreValue::ObjectRef(r) => Ok(Some(r)),
        other => Err(ForgeError::runtime(
            509,
            format!("{context} expected object reference or null, found {other}"),
        )),
    }
}

fn map_monitor_fault(fault: MonitorFault) -> Result<CoreLibOutcome> {
    match fault {
        MonitorFault::ArgumentNull { .. } => Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::ArgumentNullException,
        )),
        MonitorFault::SynchronizationLock { .. } => Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::SynchronizationLockException,
        )),
        other => Err(other.into_forge_error()),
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
        ("Enter", [ElementType::Object], ElementType::Void) => {
            let obj = extract_lock_object(
                require_arg(args, 0)?,
                "System.Threading.Monitor::Enter(object)",
            )?;
            match ctx.monitors.enter(obj, ctx.thread_id) {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(fault) => map_monitor_fault(fault),
            }
        }
        ("Enter", [ElementType::Object, ElementType::ByRef(inner)], ElementType::Void)
            if **inner == ElementType::Boolean =>
        {
            let obj = extract_lock_object(
                require_arg(args, 0)?,
                "System.Threading.Monitor::Enter(object, ref bool)",
            )?;
            let flag_target = require_arg(args, 1)?
                .expect_byref("System.Threading.Monitor::Enter(object, ref bool)")?;
            let current_flag = ctx
                .load_byref(flag_target)?
                .expect_i32("Monitor.Enter ref bool lockTaken")?;
            if current_flag != 0 {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Argument must be initialized to false",
                ));
            }
            match ctx.monitors.enter_with_flag(obj, ctx.thread_id) {
                Ok(taken) => {
                    ctx.store_byref(flag_target, CoreValue::I32(i32::from(taken)))?;
                    Ok(CoreLibOutcome::Returned(None))
                }
                Err(fault) => map_monitor_fault(fault),
            }
        }
        ("TryEnter", [ElementType::Object], ElementType::Boolean) => {
            let obj = extract_lock_object(
                require_arg(args, 0)?,
                "System.Threading.Monitor::TryEnter(object)",
            )?;
            match ctx.monitors.try_enter(obj, ctx.thread_id) {
                Ok(acquired) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                    acquired,
                ))))),
                Err(fault) => map_monitor_fault(fault),
            }
        }
        ("TryEnter", [ElementType::Object, ElementType::ByRef(inner)], ElementType::Void)
            if **inner == ElementType::Boolean =>
        {
            let obj = extract_lock_object(
                require_arg(args, 0)?,
                "System.Threading.Monitor::TryEnter(object, ref bool)",
            )?;
            let flag_target = require_arg(args, 1)?
                .expect_byref("System.Threading.Monitor::TryEnter(object, ref bool)")?;
            let current_flag = ctx
                .load_byref(flag_target)?
                .expect_i32("Monitor.TryEnter ref bool lockTaken")?;
            if current_flag != 0 {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Argument must be initialized to false",
                ));
            }
            match ctx.monitors.try_enter(obj, ctx.thread_id) {
                Ok(taken) => {
                    ctx.store_byref(flag_target, CoreValue::I32(i32::from(taken)))?;
                    Ok(CoreLibOutcome::Returned(None))
                }
                Err(fault) => map_monitor_fault(fault),
            }
        }
        ("Exit", [ElementType::Object], ElementType::Void) => {
            let obj = extract_lock_object(
                require_arg(args, 0)?,
                "System.Threading.Monitor::Exit(object)",
            )?;
            match ctx.monitors.exit(obj, ctx.thread_id) {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(fault) => map_monitor_fault(fault),
            }
        }
        ("Wait", [ElementType::Object], ElementType::Boolean) => {
            let obj = extract_lock_object(
                require_arg(args, 0)?,
                "System.Threading.Monitor::Wait(object)",
            )?;
            match ctx.monitors.wait(obj, ctx.thread_id) {
                Ok(signaled) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                    signaled,
                ))))),
                Err(fault) => map_monitor_fault(fault),
            }
        }
        ("Pulse", [ElementType::Object], ElementType::Void) => {
            let obj = extract_lock_object(
                require_arg(args, 0)?,
                "System.Threading.Monitor::Pulse(object)",
            )?;
            match ctx.monitors.pulse(obj, ctx.thread_id) {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(fault) => map_monitor_fault(fault),
            }
        }
        ("PulseAll", [ElementType::Object], ElementType::Void) => {
            let obj = extract_lock_object(
                require_arg(args, 0)?,
                "System.Threading.Monitor::PulseAll(object)",
            )?;
            match ctx.monitors.pulse_all(obj, ctx.thread_id) {
                Ok(()) => Ok(CoreLibOutcome::Returned(None)),
                Err(fault) => map_monitor_fault(fault),
            }
        }
        ("IsEntered", [ElementType::Object], ElementType::Boolean) => {
            let obj = extract_lock_object(
                require_arg(args, 0)?,
                "System.Threading.Monitor::IsEntered(object)",
            )?;
            if obj.is_none() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentNullException,
                ));
            }
            let entered = ctx.monitors.is_entered(obj, ctx.thread_id);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                entered,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
