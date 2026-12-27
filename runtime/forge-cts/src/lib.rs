//! Clean-room Common Type System (`CTS`) loader, field layout engine, virtual method table
//! (`VTable`), and static field storage for `ForgeCLR` (`Phase 5A`).
//!
//! Built on [`forge_foundation`], [`forge_metadata`], and [`forge_gc`], `forge-cts`
//! resolves assembly `TypeDef` rows (skipping `<Module>`), validates single-inheritance
//! hierarchies topologically, assigns deterministic instance/static field slots, constructs
//! single-inheritance virtual method tables for `callvirt` dispatch, and manages per-type
//! static field storage with one-time `.cctor` (type initializer) state tracking.
//!
//! # Examples
//!
//! ```
//! use forge_cts::{ObjectIntrinsic, StaticStorage, TypeTable};
//! use forge_gc::TypeId;
//!
//! # fn main() -> forge_foundation::Result<()> {
//! let types = TypeTable::builtin_only();
//! assert!(types.is_subtype_of(TypeId::STRING, TypeId::OBJECT));
//! assert!(types.is_subtype_of(TypeId::ARRAY, TypeId::OBJECT));
//! assert!(!types.is_subtype_of(TypeId::OBJECT, TypeId::STRING));
//! let obj = types.get(TypeId::OBJECT)?;
//! assert_eq!(obj.full_name, "System.Object");
//! assert!(obj.vtable.len() >= 3);
//! let storage = StaticStorage::from_type_table(&types);
//! assert!(storage.needs_cctor(&types, TypeId::OBJECT).is_none());
//! let _ = ObjectIntrinsic::ToString;
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod layout;
mod statics;
mod table;
mod vtable;

#[cfg(test)]
mod tests;

pub use forge_gc::TypeId;
pub use layout::{
    EXCEPTION_MESSAGE_FIELD_SLOT, FieldDescriptor, FieldLayout, MethodDescriptor,
    default_value_for_element_type, substitute_element_type,
};
pub use statics::{CctorState, StaticStorage};
pub use table::{
    EnumParseError, ExternalMethodImpl, TypeDescriptor, TypeTable, resolve_type_ref_qualified_name,
};
pub use vtable::{
    NormalizedMethodSig, NormalizedType, ObjectIntrinsic, VTable, VTableSlot, VTableTarget,
};
