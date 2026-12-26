//! Clean-room `ECMA-335` Partition I & III stack-based `CIL` reference interpreter for
//! `ForgeCLR` (`VS-004` + `Phase 5A`).
//!
//! `forge-interpreter` executes decoded `CIL` bytecode purely in Rust using [`forge_pe`],
//! [`forge_metadata`], [`forge_cil`], [`forge_gc`], and [`forge_cts`] without hosting or
//! invoking Microsoft's `CoreCLR`.
//!
//! # Architectural Boundaries
//!
//! - **Independent Precise GC Heap:** Managed strings, class instances, and 1D arrays live
//!   inside [`GcHeap`] behind generational [`GcRef`] handles ([`Value::ObjectRef`]),
//!   decoupling managed object lifetimes from Rust stack ownership with deterministic
//!   non-moving mark-sweep collection and precise root scanning across call frames, static
//!   fields, and interned string literals.
//! - **CTS Object Model & Virtual Dispatch:** [`TypeTable`] and [`StaticStorage`] provide
//!   deterministic single-inheritance instance field layouts, `VTable`-driven `callvirt`
//!   dispatch, one-time `.cctor` execution, `isinst`/`castclass` checks, and bounds-checked
//!   zero-based 1D arrays.
//! - **Structured Runtime Errors:** All CLR runtime faults (null dereference, out-of-bounds
//!   array access, negative array length, invalid cast, division by zero, signed overflow,
//!   stack/call-depth/step limits) return [`forge_foundation::ForgeError`] in
//!   [`forge_foundation::ErrorDomain::Runtime`] rather than using Rust `panic!`.
//! - **Injectable Host I/O:** Managed `System.Console` intrinsics write through the
//!   [`HostIo`] trait ([`StandardHostIo`] for real stdout, [`BufferedHostIo`] for tests).
//!
//! # Known Limitations (Phase 5A)
//!
//! - **No Managed Exception Handling Yet (Phase 5B):** Two-pass `try`/`catch`/`finally` EH
//!   clauses and `throw`/`leave` opcodes arrive in Phase 5B; runtime faults surface directly
//!   as structured [`forge_foundation::ForgeError`] values.
//! - **No Generics, Delegates, Boxing, or Multi-Dimensional Arrays Yet (Phase 5B):**
//!   Generic instantiations (`MethodSpec`/`TypeSpec` generics), delegates, `box`/`unbox`,
//!   and arbitrary user-defined `struct` value types are deferred to Phase 5B.
//!
//! # Examples
//!
//! ```
//! use forge_interpreter::{ExecutionConfig, GcHeap, Value};
//!
//! # fn main() -> forge_foundation::Result<()> {
//! let config = ExecutionConfig::new().with_max_steps(10_000).with_max_call_depth(32);
//! let mut heap = GcHeap::new(config.gc_policy());
//! let id = heap.alloc_string("ForgeCLR")?;
//! let val = Value::ObjectRef(id);
//! assert!(val.is_truthy());
//! assert_eq!(heap.get_string(id)?, "ForgeCLR");
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod config;
mod engine;
mod frame;
mod heap;
mod io;

#[cfg(test)]
mod tests;

pub use config::{
    DEFAULT_GC_COLLECTION_THRESHOLD, DEFAULT_MAX_CALL_DEPTH, DEFAULT_MAX_HEAP_OBJECTS,
    DEFAULT_MAX_STEPS, ExecutionConfig,
};
pub use engine::{Interpreter, MethodExecutionResult};
pub use forge_cts::{StaticStorage, TypeTable};
pub use forge_gc::{
    ArrayElementKind, GcCycleReport, GcHeap, GcPolicy, GcRef, GcStats, HeapObject, ManagedValue,
    TypeId,
};
pub use frame::{CallFrame, FrameCompletion};
pub use heap::Value;
pub use io::{BufferedHostIo, HostIo, PLATFORM_NEWLINE, StandardHostIo};
