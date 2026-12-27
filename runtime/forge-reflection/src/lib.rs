//! Clean-room `ECMA-335` runtime reflection model for `ForgeCLR` (`Phase 11B`).
//!
//! Built strictly on [`forge_foundation`], [`forge_metadata`], [`forge_cts`], and
//! [`forge_gc`] with `#![forbid(unsafe_code)]`, `forge-reflection` provides runtime type,
//! method, field, and property metadata inspection for `System.Type`,
//! `System.Reflection.*`, and `System.Text.Json.JsonSerializer`.
//!
//! # Examples
//!
//! ```
//! use forge_cts::TypeTable;
//! use forge_gc::TypeId;
//! use forge_reflection::ReflectionRegistry;
//!
//! let type_table = TypeTable::builtin_only();
//! let registry = ReflectionRegistry::builtin_only(&type_table);
//!
//! let int32 = registry.get_by_type_id(TypeId::INT32);
//! assert!(int32.is_some());
//! if let Some(ty) = int32 {
//!     assert_eq!(ty.full_name, "System.Int32");
//!     assert!(ty.is_value_type);
//!     assert!(!ty.is_class);
//! }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod custom_attribute;
mod registry;

pub use custom_attribute::{
    CustomAttributeNamedArg, CustomAttributeValue, ReflectedCustomAttribute,
    decode_custom_attribute, decode_custom_attribute_blob, decode_custom_attribute_in_assemblies,
};
pub use registry::{
    ReflectedField, ReflectedMethod, ReflectedProperty, ReflectedType, ReflectionRegistry,
};
