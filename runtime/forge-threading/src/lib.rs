//! Clean-room managed threading identifiers and re-entrant `System.Threading.Monitor`
//! synchronization primitives for `ForgeCLR` (`Phase 6A`).
//!
//! `forge-threading` models managed synchronization semantics purely as safe Rust data
//! structures keyed by generational [`forge_gc::GcRef`] handles—independent of raw OS
//! handles and strictly `#![forbid(unsafe_code)]`.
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
//! let mut monitors = MonitorTable::new();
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

mod monitor;

pub use monitor::{ManagedThreadId, MonitorFault, MonitorTable};
