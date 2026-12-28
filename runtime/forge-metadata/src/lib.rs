//! Clean-room `ECMA-335` Partition II CLI metadata reader for `ForgeCLR`.
//!
//! Built on [`forge_pe`] and [`forge_foundation`], `forge-metadata` provides zero-copy,
//! panic-free decoding of:
//!
//! - Metadata heaps: `#Strings` ([`StringsHeap`]), `#US` ([`UserStringsHeap`]),
//!   `#Blob` ([`BlobHeap`]), and `#GUID` ([`GuidHeap`])
//! - `ECMA-335` II.23.2 compressed unsigned integers ([`read_compressed_uint`]) and
//!   [`MetadataToken`] values
//! - Compressed `#~` (and `#-`) metadata table headers with exact `ECMA-335` II.22 &
//!   II.24.2.6 row-stride computation across all standard tables (`0x00..=0x37`)
//! - Typed row accessors for `Module`, `TypeRef`, `TypeDef`, `Field`, `MethodDef`,
//!   `Param`, `MemberRef`, `StandAloneSig`, `Assembly`, and `AssemblyRef`
//! - `CIL` method body headers ([`MethodBody`], Tiny and Fat formats)
//! - `ECMA-335` II.23.2 signature blobs ([`MethodSig`], [`LocalVarSig`], [`FieldSig`],
//!   [`ElementType`])
//!
//! # Examples
//!
//! ```
//! use forge_metadata::{ElementType, MethodSig, read_compressed_uint};
//!
//! # fn main() -> forge_foundation::Result<()> {
//! let (value, consumed) = read_compressed_uint(&[0x80, 0x80])?;
//! assert_eq!((value, consumed), (0x80, 2));
//!
//! let sig = MethodSig::parse(&[0x00, 0x02, 0x08, 0x08, 0x08])?;
//! assert_eq!(sig.return_type, ElementType::I4);
//! assert_eq!(sig.params, vec![ElementType::I4, ElementType::I4]);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod deps;
mod heaps;
mod method_body;
mod signature;
mod tables;
mod token;

pub use deps::{
    DEFAULT_TARGET_RID, DepsAssemblyAsset, DepsManifest, MAX_DEPS_JSON_BYTES, MAX_DEPS_JSON_DEPTH,
    validate_deps_relative_path,
};
pub use heaps::{BlobHeap, GuidHeap, StringsHeap, UserStringsHeap};
pub use method_body::{ExceptionClause, ExceptionClauseKind, MethodBody};
pub use signature::{ElementType, FieldSig, LocalVarSig, MethodSig, MethodSpecSig, TypeSpecSig};
pub use tables::{
    AssemblyRefRow, AssemblyRow, AssemblyVersion, ConstantRow, CustomAttributeRow, FieldRow,
    FieldRvaRow, GenericParamRow, ImplMapRow, InterfaceImplRow, METHOD_ATTR_PINVOKE_IMPL,
    METHOD_SEMANTICS_GETTER, METHOD_SEMANTICS_OTHER, METHOD_SEMANTICS_SETTER, MemberRefRow,
    Metadata, MethodDefRow, MethodImplRow, MethodSemanticsRow, MethodSpecRow, ModuleRefRow,
    ModuleRow, NestedClassRow, PInvokeCallConv, PInvokeCharSet, PInvokeMap, ParamRow,
    PropertyMapRow, PropertyRow, ResolvedProperty, StandAloneSigRow, TablesHeader, TypeDefRow,
    TypeRefRow, TypeSpecRow,
};
pub use token::{
    MetadataToken, SCOPED_ASSEMBLY_SHIFT, SCOPED_ROW_MASK, TableId, USER_STRING_TABLE_ID,
    read_compressed_uint, scope_token, unscope_token,
};
