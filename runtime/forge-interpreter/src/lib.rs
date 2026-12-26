//! Clean-room `ECMA-335` Partition I & III stack-based `CIL` reference interpreter for
//! `ForgeCLR` (`VS-004`).
//!
//! `forge-interpreter` executes decoded `CIL` bytecode purely in Rust using [`forge_pe`],
//! [`forge_metadata`], and [`forge_cil`] without hosting or invoking Microsoft's `CoreCLR`.
//!
//! # Architectural Boundaries
//!
//! - **Managed Heap Separation:** Managed strings and array placeholders live inside
//!   [`ManagedHeap`] behind opaque [`HeapId`] handles ([`Value::ObjectRef`]), decoupling
//!   managed object lifetimes from Rust stack ownership.
//! - **Structured Runtime Errors:** All CLR runtime faults (division by zero, signed
//!   overflow, stack underflow/overflow, invalid branch targets, unsupported opcodes or
//!   external `MemberRef` targets, step/call-depth limits) return
//!   [`forge_foundation::ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] rather
//!   than using Rust `panic!`.
//! - **Injectable Host I/O:** Managed `System.Console` intrinsics write through the
//!   [`HostIo`] trait ([`StandardHostIo`] for real stdout, [`BufferedHostIo`] for tests).
//!
//! # Known Limitations (Phase 4 Prototype)
//!
//! - **No GC Collection Cycle Yet:** [`ManagedHeap`] is a bounded non-moving handle-table
//!   allocator; mark-sweep / generational collection arrives in Phase 5.
//! - **No Managed Exception Handling Yet:** `try`/`catch`/`finally` exception tables
//!   (`SEH`/`EH` clauses) and `throw`/`leave` opcodes are not yet implemented; runtime
//!   faults surface directly as [`forge_foundation::ForgeError`].
//! - **No Object Allocation, Fields, Generics, or Virtual Dispatch Yet:** `newobj`,
//!   `callvirt`, `ldfld`/`stfld`, `ldsfld`/`stsfld`, instance methods (`HASTHIS`), and
//!   generic instantiations fail deterministically with structured runtime errors.
//! - **Limited Host Intrinsics:** Only static `System.Console` (`WriteLine` / `Write` for
//!   empty, `string`, `int32`, `uint32`, `int64`, `uint64`, and `bool`) and
//!   `System.String::Concat` (2-, 3-, and 4-string overloads) are dispatched; all other
//!   external `MemberRef` calls fail with an explicit diagnostic naming the unsupported
//!   symbol.
//! - **Integer & Reference Stack Subset:** Floating-point (`r4`/`r8`), managed pointers
//!   (`byref`), and arbitrary user-defined value types (`struct`) are not yet modeled.
//!
//! # Examples
//!
//! ```
//! use forge_interpreter::{ExecutionConfig, ManagedHeap, Value};
//!
//! # fn main() -> forge_foundation::Result<()> {
//! let config = ExecutionConfig::new().with_max_steps(10_000).with_max_call_depth(32);
//! let mut heap = ManagedHeap::new(config.max_heap_objects);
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
    DEFAULT_MAX_CALL_DEPTH, DEFAULT_MAX_HEAP_OBJECTS, DEFAULT_MAX_STEPS, ExecutionConfig,
};
pub use engine::{Interpreter, MethodExecutionResult};
pub use frame::CallFrame;
pub use heap::{HeapId, ManagedHeap, ManagedObject, Value};
pub use io::{BufferedHostIo, HostIo, PLATFORM_NEWLINE, StandardHostIo};
