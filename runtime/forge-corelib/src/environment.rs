//! `System.Environment` intrinsics (`NewLine`, `CurrentManagedThreadId`).

use forge_foundation::Result;
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, PLATFORM_NEWLINE};

pub(crate) fn dispatch_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    _args: &[CoreValue],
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
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
