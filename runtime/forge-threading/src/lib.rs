//! Clean-room managed threading identifiers, monotonic thread ID allocation,
//! safe atomic `Interlocked` helpers, and true multi-threaded re-entrant
//! `System.Threading.Monitor` synchronization primitives for `ForgeCLR` (`Phase 11C`).
//!
//! `forge-threading` models managed synchronization semantics purely as safe Rust
//! `Arc`/`Mutex`/`Condvar`/`Atomic*` primitives keyed by generational
//! [`forge_gc::GcRef`] handles—independent of raw OS handles and strictly
//! `#![forbid(unsafe_code)]`.
//!
//! # Lock Ordering Hierarchy
//!
//! Callers sharing both a runtime state mutex (e.g., `SharedRuntimeState` protecting
//! `GcHeap` and `StaticStorage`) and a [`MonitorTable`] MUST observe this strict lock
//! ordering to guarantee deadlock freedom:
//!
//! 1. **Level 1 — Runtime State (`SharedRuntimeState`):** Fast, non-blocking heap/static
//!    reads and writes. MUST NEVER block on a [`MonitorTable`] `Condvar` or OS thread join.
//! 2. **Level 2 — [`MonitorTable`] (`Mutex` + `Condvar`):** Blocking operations
//!    ([`MonitorTable::enter`], [`MonitorTable::enter_with_flag`], [`MonitorTable::wait`])
//!    MUST ONLY be called AFTER releasing any Level 1 runtime state lock.
//!
//! # Examples
//!
//! ```
//! use forge_gc::{GcHeap, GcPolicy};
//! use forge_threading::{ManagedThreadId, MonitorTable};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut heap = GcHeap::new(GcPolicy::default());
//! let gate = heap.alloc_string("gate")?;
//! let monitors = MonitorTable::new();
//! let tid = ManagedThreadId::MAIN;
//!
//! assert!(!monitors.is_entered(Some(gate), tid));
//! monitors.enter(Some(gate), tid)?;
//! assert!(monitors.enter_with_flag(Some(gate), tid)?);
//! assert!(monitors.is_entered(Some(gate), tid));
//! assert_eq!(monitors.recursion_count(gate), 2);
//!
//! monitors.exit(Some(gate), tid)?;
//! assert!(monitors.is_entered(Some(gate), tid));
//! monitors.exit(Some(gate), tid)?;
//! assert!(!monitors.is_entered(Some(gate), tid));
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod interlocked;
mod monitor;

pub use interlocked::{
    interlocked_add_i32, interlocked_add_i64, interlocked_compare_exchange_i32,
    interlocked_compare_exchange_i64, interlocked_decrement_i32, interlocked_decrement_i64,
    interlocked_exchange_i32, interlocked_exchange_i64, interlocked_increment_i32,
    interlocked_increment_i64,
};
pub use monitor::{ManagedThreadId, MonitorFault, MonitorTable, ThreadIdAllocator};
