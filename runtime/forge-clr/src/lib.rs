//! High-level independent `ForgeCLR` managed execution facade (`VS-004` & `VS-005`).
//!
//! `forge-clr` combines [`forge_pe`], [`forge_metadata`], [`forge_cil`], and
//! [`forge_interpreter`] into an ergonomic pure-Rust runtime capable of loading real
//! `.NET 10 LTS` (`ECMA-335`) assemblies, invoking static methods directly, and executing
//! managed console application entry points (`Main`) without hosting or invoking
//! Microsoft's `CoreCLR`.
//!
//! # Key Types
//!
//! - [`ManagedAssembly`]: Loads and validates `PE32`/`PE32+` assemblies from bytes or disk.
//! - [`ForgeClrRuntime`]: Configures execution guardrails ([`ExecutionConfig`]) and
//!   injectable [`HostIo`], supporting [`ForgeClrRuntime::invoke_method`] and
//!   [`ForgeClrRuntime::execute_entry_point`].
//! - [`ExecutionResult`]: Captures managed exit code, stdout, and executed `CIL` instruction
//!   count.
//!
//! # Known Limitations (Phase 4 Prototype)
//!
//! - **Non-Moving Prototype Heap (No GC Cycle Yet):** Allocations live in a bounded
//!   [`ManagedHeap`] handle table without collection; precise GC arrives in Phase 5.
//! - **No Managed Exception Dispatch (`try`/`catch`/`finally`) Yet:** Faults return
//!   structured [`forge_foundation::ForgeError`] values rather than unwinding CLR EH clauses.
//! - **No Objects, Fields, Virtual Dispatch, or Generics Yet:** Only static non-generic
//!   methods and the verified `forge-cil` core instruction subset are supported.
//! - **Minimal Console Intrinsics:** External `MemberRef` resolution currently dispatches
//!   `System.Console` (`WriteLine`/`Write` overloads) and `System.String::Concat`; all other
//!   external BCL calls fail deterministically with a diagnostic error naming the symbol.
//! - **Unused `Main(string[] args)` Placeholder:** Entry points declaring `string[] args`
//!   receive an empty managed `StringArray` handle; indexing into `args` (`ldlen`/`ldelem`)
//!   is not yet implemented.
//!
//! # Examples
//!
//! ```
//! use forge_clr::{ExecutionConfig, ForgeClrRuntime, ManagedAssembly};
//! use forge_foundation::ErrorDomain;
//!
//! let err = ManagedAssembly::from_bytes(b"not a managed assembly").err();
//! assert!(err.is_some());
//! if let Some(err) = err {
//!     assert_eq!(err.domain(), ErrorDomain::Metadata);
//! }
//!
//! let runtime = ForgeClrRuntime::with_config(
//!     ExecutionConfig::new().with_max_steps(10_000).with_max_call_depth(32),
//! );
//! assert_eq!(runtime.config().max_steps, 10_000);
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod assembly;
mod runtime;

pub use assembly::ManagedAssembly;
pub use forge_interpreter::{
    BufferedHostIo, DEFAULT_MAX_CALL_DEPTH, DEFAULT_MAX_HEAP_OBJECTS, DEFAULT_MAX_STEPS,
    ExecutionConfig, HeapId, HostIo, ManagedHeap, ManagedObject, PLATFORM_NEWLINE, StandardHostIo,
    Value,
};
pub use runtime::{ExecutionResult, ForgeClrRuntime};
