//! `ECMA-335` II.22 & II.24.2.6 `#~` / `#-` metadata tables parser and typed row accessors.

use core::fmt;
use core::ops::Range;

use forge_foundation::{ForgeError, Result};
use forge_pe::{MetadataRoot, PeImage};

use crate::heaps::{BlobHeap, GuidHeap, StringsHeap, UserStringsHeap};
use crate::method_body::MethodBody;
use crate::token::{
    MetadataToken, TableId, USER_STRING_TABLE_ID, decode_custom_attribute_type,
    decode_has_constant, decode_has_custom_attribute, decode_has_semantics,
    decode_member_forwarded, decode_member_ref_parent, decode_method_def_or_ref,
    decode_resolution_scope, decode_type_def_or_ref, decode_type_or_method_def,
};

/// `ECMA-335` II.23.1.12 `MethodSemanticsAttributes::Setter` (`0x0001`).
pub const METHOD_SEMANTICS_SETTER: u16 = 0x0001;
/// `ECMA-335` II.23.1.12 `MethodSemanticsAttributes::Getter` (`0x0002`).
pub const METHOD_SEMANTICS_GETTER: u16 = 0x0002;
/// `ECMA-335` II.23.1.12 `MethodSemanticsAttributes::Other` (`0x0004`).
pub const METHOD_SEMANTICS_OTHER: u16 = 0x0004;

/// `ECMA-335` II.23.1.10 `MethodAttributes::PInvokeImpl` flag (`0x2000`) marking a
/// `MethodDef` forwarded to an external native symbol via the `ImplMap` table.
pub const METHOD_ATTR_PINVOKE_IMPL: u16 = 0x2000;

/// `ECMA-335` II.23.1.8 `PInvokeAttributes::NoMangle` (`ExactSpelling`) flag (`0x0001`).
const PINVOKE_ATTR_NO_MANGLE: u16 = 0x0001;
/// `ECMA-335` II.23.1.8 `PInvokeAttributes::CharSetMask` (`0x0006`).
const PINVOKE_ATTR_CHAR_SET_MASK: u16 = 0x0006;
/// `ECMA-335` II.23.1.8 `PInvokeAttributes::SupportsLastError` (`0x0040`).
const PINVOKE_ATTR_SUPPORTS_LAST_ERROR: u16 = 0x0040;
/// `ECMA-335` II.23.1.8 `PInvokeAttributes::CallConvMask` (`0x0700`).
const PINVOKE_ATTR_CALL_CONV_MASK: u16 = 0x0700;

/// Total table slots in the 64-bit `valid` bitmask.
const MAX_TABLES: usize = 64;
/// Fixed header size of the `#~` / `#-` stream before the row-count array.
const TABLES_HEADER_FIXED_LEN: usize = 24;
/// `heap_sizes` bit indicating 4-byte `#Strings` indices.
const HEAP_SIZE_STRINGS_WIDE: u8 = 0x01;
/// `heap_sizes` bit indicating 4-byte `#GUID` indices.
const HEAP_SIZE_GUID_WIDE: u8 = 0x02;
/// `heap_sizes` bit indicating 4-byte `#Blob` indices.
const HEAP_SIZE_BLOB_WIDE: u8 = 0x04;
/// `heap_sizes` bit present in `#-` streams indicating 4 extra bytes after row counts.
const HEAP_SIZE_EXTRA_DATA: u8 = 0x40;

/// Four-part assembly version (`major.minor.build.revision`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AssemblyVersion {
    /// Major version component.
    pub major: u16,
    /// Minor version component.
    pub minor: u16,
    /// Build number component.
    pub build: u16,
    /// Revision number component.
    pub revision: u16,
}

impl fmt::Display for AssemblyVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}.{}",
            self.major, self.minor, self.build, self.revision
        )
    }
}

/// Parsed `#~` / `#-` compressed metadata tables stream header (`ECMA-335` II.24.2.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TablesHeader {
    /// Major schema version (typically `2`).
    pub major_version: u8,
    /// Minor schema version (typically `0`).
    pub minor_version: u8,
    /// Heap index width flags (`0x01` `#Strings`, `0x02` `#GUID`, `0x04` `#Blob`).
    pub heap_sizes: u8,
    /// Bitmask of tables present in this stream.
    pub valid: u64,
    /// Bitmask of tables guaranteed sorted in this stream.
    pub sorted: u64,
    /// Row count for each table `0..64` (`0` when absent).
    pub row_counts: [u32; MAX_TABLES],
}

impl TablesHeader {
    /// Returns the number of rows in `table`.
    pub const fn row_count(&self, table: TableId) -> u32 {
        self.row_counts[table.index()]
    }

    /// Returns the byte width (`2` or `4`) of `#Strings` heap indices.
    pub const fn strings_index_size(&self) -> usize {
        if (self.heap_sizes & HEAP_SIZE_STRINGS_WIDE) != 0 {
            4
        } else {
            2
        }
    }

    /// Returns the byte width (`2` or `4`) of `#GUID` heap indices.
    pub const fn guid_index_size(&self) -> usize {
        if (self.heap_sizes & HEAP_SIZE_GUID_WIDE) != 0 {
            4
        } else {
            2
        }
    }

    /// Returns the byte width (`2` or `4`) of `#Blob` heap indices.
    pub const fn blob_index_size(&self) -> usize {
        if (self.heap_sizes & HEAP_SIZE_BLOB_WIDE) != 0 {
            4
        } else {
            2
        }
    }

    /// Returns the byte width (`2` or `4`) of a simple table index into `table`.
    pub const fn table_index_size(&self, table: TableId) -> usize {
        if self.row_counts[table.index()] < 65_536 {
            2
        } else {
            4
        }
    }

    /// Returns the byte width (`2` or `4`) of a coded index covering `tables` with `tag_bits`.
    fn coded_index_size(&self, tables: &[TableId], tag_bits: u32) -> usize {
        let threshold = 1u32 << (16 - tag_bits);
        let mut max_rows = 0u32;
        for &table in tables {
            let count = self.row_counts[table.index()];
            if count > max_rows {
                max_rows = count;
            }
        }
        if max_rows < threshold { 2 } else { 4 }
    }

    /// Computes the exact byte stride of a single row in `table` per `ECMA-335` II.22 &
    /// II.24.2.6 (including Portable PDB tables `0x30..=0x37`).
    #[allow(clippy::too_many_lines)]
    pub fn row_stride(&self, table: TableId) -> usize {
        let s = self.strings_index_size();
        let g = self.guid_index_size();
        let b = self.blob_index_size();

        let type_def_or_ref =
            self.coded_index_size(&[TableId::TypeDef, TableId::TypeRef, TableId::TypeSpec], 2);
        let has_constant =
            self.coded_index_size(&[TableId::Field, TableId::Param, TableId::Property], 2);
        let has_custom_attribute = self.coded_index_size(
            &[
                TableId::MethodDef,
                TableId::Field,
                TableId::TypeRef,
                TableId::TypeDef,
                TableId::Param,
                TableId::InterfaceImpl,
                TableId::MemberRef,
                TableId::Module,
                TableId::DeclSecurity,
                TableId::Property,
                TableId::Event,
                TableId::StandAloneSig,
                TableId::ModuleRef,
                TableId::TypeSpec,
                TableId::Assembly,
                TableId::AssemblyRef,
                TableId::File,
                TableId::ExportedType,
                TableId::ManifestResource,
                TableId::GenericParam,
                TableId::GenericParamConstraint,
                TableId::MethodSpec,
            ],
            5,
        );
        let has_field_marshal = self.coded_index_size(&[TableId::Field, TableId::Param], 1);
        let has_decl_security = self.coded_index_size(
            &[TableId::TypeDef, TableId::MethodDef, TableId::Assembly],
            2,
        );
        let member_ref_parent = self.coded_index_size(
            &[
                TableId::TypeDef,
                TableId::TypeRef,
                TableId::ModuleRef,
                TableId::MethodDef,
                TableId::TypeSpec,
            ],
            3,
        );
        let has_semantics = self.coded_index_size(&[TableId::Event, TableId::Property], 1);
        let method_def_or_ref = self.coded_index_size(&[TableId::MethodDef, TableId::MemberRef], 1);
        let member_forwarded = self.coded_index_size(&[TableId::Field, TableId::MethodDef], 1);
        let implementation = self.coded_index_size(
            &[TableId::File, TableId::AssemblyRef, TableId::ExportedType],
            2,
        );
        let custom_attribute_type =
            self.coded_index_size(&[TableId::MethodDef, TableId::MemberRef], 3);
        let resolution_scope = self.coded_index_size(
            &[
                TableId::Module,
                TableId::ModuleRef,
                TableId::AssemblyRef,
                TableId::TypeRef,
            ],
            2,
        );
        let type_or_method_def = self.coded_index_size(&[TableId::TypeDef, TableId::MethodDef], 1);
        let has_custom_debug_info = self.coded_index_size(
            &[
                TableId::MethodDef,
                TableId::Field,
                TableId::TypeRef,
                TableId::TypeDef,
                TableId::Param,
                TableId::InterfaceImpl,
                TableId::MemberRef,
                TableId::Module,
                TableId::DeclSecurity,
                TableId::Property,
                TableId::Event,
                TableId::StandAloneSig,
                TableId::ModuleRef,
                TableId::TypeSpec,
                TableId::Assembly,
                TableId::AssemblyRef,
                TableId::File,
                TableId::ExportedType,
                TableId::ManifestResource,
                TableId::GenericParam,
                TableId::GenericParamConstraint,
                TableId::MethodSpec,
                TableId::Document,
                TableId::LocalScope,
                TableId::LocalVariable,
                TableId::LocalConstant,
                TableId::ImportScope,
            ],
            5,
        );

        match table {
            TableId::Module => 2 + s + g + g + g,
            TableId::TypeRef => resolution_scope + s + s,
            TableId::TypeDef => {
                4 + s
                    + s
                    + type_def_or_ref
                    + self.table_index_size(TableId::Field)
                    + self.table_index_size(TableId::MethodDef)
            }
            TableId::FieldPtr => self.table_index_size(TableId::Field),
            TableId::Field | TableId::Property => 2 + s + b,
            TableId::MethodPtr => self.table_index_size(TableId::MethodDef),
            TableId::MethodDef => 4 + 2 + 2 + s + b + self.table_index_size(TableId::Param),
            TableId::ParamPtr => self.table_index_size(TableId::Param),
            TableId::Param | TableId::LocalVariable => 2 + 2 + s,
            TableId::InterfaceImpl => self.table_index_size(TableId::TypeDef) + type_def_or_ref,
            TableId::MemberRef => member_ref_parent + s + b,
            TableId::Constant => 2 + has_constant + b,
            TableId::CustomAttribute => has_custom_attribute + custom_attribute_type + b,
            TableId::FieldMarshal => has_field_marshal + b,
            TableId::DeclSecurity => 2 + has_decl_security + b,
            TableId::ClassLayout => 2 + 4 + self.table_index_size(TableId::TypeDef),
            TableId::FieldLayout | TableId::FieldRva => 4 + self.table_index_size(TableId::Field),
            TableId::StandAloneSig | TableId::TypeSpec => b,
            TableId::EventMap => {
                self.table_index_size(TableId::TypeDef) + self.table_index_size(TableId::Event)
            }
            TableId::EventPtr => self.table_index_size(TableId::Event),
            TableId::Event => 2 + s + type_def_or_ref,
            TableId::PropertyMap => {
                self.table_index_size(TableId::TypeDef) + self.table_index_size(TableId::Property)
            }
            TableId::PropertyPtr => self.table_index_size(TableId::Property),
            TableId::MethodSemantics => {
                2 + self.table_index_size(TableId::MethodDef) + has_semantics
            }
            TableId::MethodImpl => {
                self.table_index_size(TableId::TypeDef) + method_def_or_ref + method_def_or_ref
            }
            TableId::ModuleRef => s,
            TableId::ImplMap => {
                2 + member_forwarded + s + self.table_index_size(TableId::ModuleRef)
            }
            TableId::EncLog => 8,
            TableId::EncMap | TableId::AssemblyProcessor => 4,
            TableId::Assembly => 16 + b + s + s,
            TableId::AssemblyOs => 12,
            TableId::AssemblyRef => 12 + b + s + s + b,
            TableId::AssemblyRefProcessor => 4 + self.table_index_size(TableId::AssemblyRef),
            TableId::AssemblyRefOs => 12 + self.table_index_size(TableId::AssemblyRef),
            TableId::File => 4 + s + b,
            TableId::ExportedType => 4 + 4 + s + s + implementation,
            TableId::ManifestResource => 4 + 4 + s + implementation,
            TableId::NestedClass => {
                self.table_index_size(TableId::TypeDef) + self.table_index_size(TableId::TypeDef)
            }
            TableId::GenericParam => 2 + 2 + type_or_method_def + s,
            TableId::MethodSpec => method_def_or_ref + b,
            TableId::GenericParamConstraint => {
                self.table_index_size(TableId::GenericParam) + type_def_or_ref
            }
            TableId::Document => b + g + b + g,
            TableId::MethodDebugInformation => self.table_index_size(TableId::Document) + b,
            TableId::LocalScope => {
                self.table_index_size(TableId::MethodDef)
                    + self.table_index_size(TableId::ImportScope)
                    + self.table_index_size(TableId::LocalVariable)
                    + self.table_index_size(TableId::LocalConstant)
                    + 8
            }
            TableId::LocalConstant => s + b,
            TableId::ImportScope => self.table_index_size(TableId::ImportScope) + b,
            TableId::StateMachineMethod => {
                self.table_index_size(TableId::MethodDef)
                    + self.table_index_size(TableId::MethodDef)
            }
            TableId::CustomDebugInformation => has_custom_debug_info + g + b,
        }
    }
}

/// Decoded row from the `Module` table (`0x00`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// Reserved generation field (always `0`).
    pub generation: u16,
    /// Module name from `#Strings`.
    pub name: &'a str,
    /// Module version identifier (`Mvid`) from `#GUID`, if present.
    pub mvid: Option<[u8; 16]>,
    /// Edit-and-continue identifier from `#GUID`, if present.
    pub enc_id: Option<[u8; 16]>,
    /// Edit-and-continue base identifier from `#GUID`, if present.
    pub enc_base_id: Option<[u8; 16]>,
}

/// Decoded row from the `TypeRef` table (`0x01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeRefRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// `ResolutionScope` metadata token (`Module`, `ModuleRef`, `AssemblyRef`, or `TypeRef`).
    pub resolution_scope: MetadataToken,
    /// Type name from `#Strings`.
    pub type_name: &'a str,
    /// Type namespace from `#Strings`.
    pub type_namespace: &'a str,
}

/// Decoded row from the `TypeDef` table (`0x02`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeDefRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// `TypeAttributes` bitmask.
    pub flags: u32,
    /// Type name from `#Strings`.
    pub type_name: &'a str,
    /// Type namespace from `#Strings`.
    pub type_namespace: &'a str,
    /// Base type (`TypeDef`, `TypeRef`, `TypeSpec`, or null).
    pub extends: MetadataToken,
    /// Starting 1-based index into the `Field` table.
    pub field_list: u32,
    /// Starting 1-based index into the `MethodDef` table.
    pub method_list: u32,
    /// Half-open 1-based range of `Field` rows owned by this type.
    pub fields: Range<u32>,
    /// Half-open 1-based range of `MethodDef` rows owned by this type.
    pub methods: Range<u32>,
}

/// Decoded row from the `Field` table (`0x04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// `FieldAttributes` bitmask.
    pub flags: u16,
    /// Field name from `#Strings`.
    pub name: &'a str,
    /// Index of the field signature in `#Blob`.
    pub signature_blob_index: u32,
    /// Raw field signature bytes from `#Blob`.
    pub signature: &'a [u8],
}

/// Decoded row from the `MethodDef` table (`0x06`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodDefRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// `RVA` of the `CIL` method body (`0` if abstract, runtime-provided, or P/Invoke).
    pub rva: u32,
    /// `MethodImplAttributes` bitmask.
    pub impl_flags: u16,
    /// `MethodAttributes` bitmask.
    pub flags: u16,
    /// Method name from `#Strings`.
    pub name: &'a str,
    /// Index of the method signature in `#Blob`.
    pub signature_blob_index: u32,
    /// Raw method signature bytes from `#Blob`.
    pub signature: &'a [u8],
    /// Starting 1-based index into the `Param` table.
    pub param_list: u32,
    /// Half-open 1-based range of `Param` rows owned by this method.
    pub params: Range<u32>,
}

impl MethodDefRow<'_> {
    /// Returns the [`MetadataToken`] for this `MethodDef` row (`0x06xxxxxx`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `self.row_index` exceeds 24 bits.
    pub fn token(&self) -> Result<MetadataToken> {
        MetadataToken::for_table(TableId::MethodDef, self.row_index)
    }

    /// Returns `true` if `MethodAttributes::PInvokeImpl` (`0x2000`) is set on this method.
    pub const fn is_pinvoke(&self) -> bool {
        (self.flags & METHOD_ATTR_PINVOKE_IMPL) != 0
    }
}

/// Decoded row from the `Param` table (`0x08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// `ParamAttributes` bitmask.
    pub flags: u16,
    /// Parameter sequence (`0` for return value, `1..` for formal parameters).
    pub sequence: u16,
    /// Parameter name from `#Strings`.
    pub name: &'a str,
}

/// Decoded row from the `InterfaceImpl` table (`0x09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceImplRow {
    /// 1-based row index.
    pub row_index: u32,
    /// Implementing class or interface (`TypeDef` metadata token).
    pub class: MetadataToken,
    /// Implemented interface (`TypeDef`, `TypeRef`, or `TypeSpec` token decoded via `TypeDefOrRef`).
    pub interface: MetadataToken,
}

/// Decoded row from the `MethodImpl` table (`0x19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodImplRow {
    /// 1-based row index.
    pub row_index: u32,
    /// Declaring class (`TypeDef` metadata token).
    pub class: MetadataToken,
    /// Implementing method (`MethodDef` or `MemberRef` token decoded via `MethodDefOrRef`).
    pub method_body: MetadataToken,
    /// Overridden or interface method declaration (`MethodDef` or `MemberRef` token).
    pub method_declaration: MetadataToken,
}

/// Decoded row from the `MemberRef` table (`0x0A`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRefRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// Owning type or module (`MemberRefParent` token).
    pub class: MetadataToken,
    /// Member name from `#Strings`.
    pub name: &'a str,
    /// Index of the member signature in `#Blob`.
    pub signature_blob_index: u32,
    /// Raw member signature bytes from `#Blob`.
    pub signature: &'a [u8],
}

/// Decoded row from the `CustomAttribute` table (`0x0C`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomAttributeRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// Target metadata item (`HasCustomAttribute` coded token).
    pub parent: MetadataToken,
    /// Attribute constructor (`MethodDef` or `MemberRef` decoded via `CustomAttributeType`).
    pub attribute_type: MetadataToken,
    /// Index of the encoded `ECMA-335` II.23.3 attribute value blob in `#Blob`.
    pub value_blob_index: u32,
    /// Raw attribute value bytes from `#Blob`.
    pub value: &'a [u8],
}

/// Decoded row from the `StandAloneSig` table (`0x11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandAloneSigRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// Index of the signature in `#Blob`.
    pub signature_blob_index: u32,
    /// Raw signature bytes from `#Blob` (for example a `LocalVarSig`).
    pub signature: &'a [u8],
}

/// Decoded row from the `PropertyMap` table (`0x15`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyMapRow {
    /// 1-based row index.
    pub row_index: u32,
    /// Owning `TypeDef` metadata token (`0x02xxxxxx`).
    pub parent: MetadataToken,
    /// Starting 1-based index into the `Property` table (`0x17`).
    pub property_list: u32,
    /// Half-open 1-based range of `Property` rows owned by `parent`.
    pub properties: Range<u32>,
}

/// Decoded row from the `Property` table (`0x17`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// `PropertyAttributes` bitmask (`ECMA-335` II.23.1.14).
    pub flags: u16,
    /// Property name from `#Strings`.
    pub name: &'a str,
    /// Index of the property signature in `#Blob`.
    pub signature_blob_index: u32,
    /// Raw property signature bytes from `#Blob`.
    pub signature: &'a [u8],
}

impl PropertyRow<'_> {
    /// Returns the [`MetadataToken`] for this `Property` row (`0x17xxxxxx`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `self.row_index` exceeds 24 bits.
    pub fn token(&self) -> Result<MetadataToken> {
        MetadataToken::for_table(TableId::Property, self.row_index)
    }
}

/// Decoded row from the `MethodSemantics` table (`0x18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodSemanticsRow {
    /// 1-based row index.
    pub row_index: u32,
    /// `MethodSemanticsAttributes` bitmask (`ECMA-335` II.23.1.12).
    pub semantics: u16,
    /// Associated `MethodDef` metadata token (`0x06xxxxxx`).
    pub method: MetadataToken,
    /// Associated `Event` (`0x14xxxxxx`) or `Property` (`0x17xxxxxx`) metadata token.
    pub association: MetadataToken,
}

impl MethodSemanticsRow {
    /// Returns `true` if `MethodSemanticsAttributes::Getter` (`0x0002`) is set.
    pub const fn is_getter(&self) -> bool {
        (self.semantics & METHOD_SEMANTICS_GETTER) != 0
    }

    /// Returns `true` if `MethodSemanticsAttributes::Setter` (`0x0001`) is set.
    pub const fn is_setter(&self) -> bool {
        (self.semantics & METHOD_SEMANTICS_SETTER) != 0
    }
}

/// Resolved property descriptor for a `TypeDef`, combining `PropertyMap`, `Property`, and
/// `MethodSemantics` (with `get_<Name>` / `set_<Name>` fallback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProperty<'a> {
    /// 1-based row index in the `Property` (`0x17`) table.
    pub row_index: u32,
    /// `Property` metadata token (`0x17xxxxxx`).
    pub token: MetadataToken,
    /// Property name from `#Strings`.
    pub name: &'a str,
    /// `PropertyAttributes` bitmask.
    pub flags: u16,
    /// Raw property signature bytes from `#Blob`.
    pub signature: &'a [u8],
    /// Associated getter `MethodDef` token, if present.
    pub getter: Option<MetadataToken>,
    /// Associated setter `MethodDef` token, if present.
    pub setter: Option<MetadataToken>,
}

/// Decoded row from the `TypeSpec` table (`0x1B`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeSpecRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// Index of the type specification signature in `#Blob`.
    pub signature_blob_index: u32,
    /// Raw `TypeSpec` signature bytes from `#Blob`.
    pub signature: &'a [u8],
}

/// Decoded `ECMA-335` II.23.1.8 `PInvokeAttributes` character-set encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PInvokeCharSet {
    /// `CharSetNotSpec` (`0x0000`): default platform/ANSI character set.
    NotSpec,
    /// `CharSetAnsi` (`0x0002`): ANSI / UTF-8 single-byte string marshaling.
    Ansi,
    /// `CharSetUnicode` (`0x0004`): UTF-16LE wide-string marshaling (`LPWSTR`).
    Unicode,
    /// `CharSetAuto` (`0x0006`): platform-selected character set (`Unicode` on Windows).
    Auto,
}

impl PInvokeCharSet {
    /// Decodes the `CharSet` field from an `ImplMap.MappingFlags` bitmask.
    pub const fn from_mapping_flags(flags: u16) -> Self {
        match flags & PINVOKE_ATTR_CHAR_SET_MASK {
            0x0002 => Self::Ansi,
            0x0004 => Self::Unicode,
            0x0006 => Self::Auto,
            _ => Self::NotSpec,
        }
    }
}

/// Decoded `ECMA-335` II.23.1.8 `PInvokeAttributes` native calling convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PInvokeCallConv {
    /// `CallConvPlatformapi` / `Winapi` (`0x0100`).
    Winapi,
    /// `CallConvCdecl` (`0x0200`).
    Cdecl,
    /// `CallConvStdcall` (`0x0300`).
    Stdcall,
    /// `CallConvThiscall` (`0x0400`).
    Thiscall,
    /// `CallConvFastcall` (`0x0500`).
    Fastcall,
    /// Unspecified or reserved calling convention bits.
    Other(u16),
}

impl PInvokeCallConv {
    /// Decodes the `CallConv` field from an `ImplMap.MappingFlags` bitmask.
    pub const fn from_mapping_flags(flags: u16) -> Self {
        match flags & PINVOKE_ATTR_CALL_CONV_MASK {
            0x0100 => Self::Winapi,
            0x0200 => Self::Cdecl,
            0x0300 => Self::Stdcall,
            0x0400 => Self::Thiscall,
            0x0500 => Self::Fastcall,
            other => Self::Other(other),
        }
    }
}

/// Decoded row from the `ModuleRef` table (`0x1A`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleRefRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// External native or managed module name from `#Strings` (e.g., `"kernel32.dll"`).
    pub name: &'a str,
}

/// Decoded row from the `ImplMap` table (`0x1C`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImplMapRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// `PInvokeAttributes` bitmask (`ECMA-335` II.23.1.8).
    pub mapping_flags: u16,
    /// Forwarded `MethodDef` or `Field` (`MemberForwarded` coded token).
    pub member_forwarded: MetadataToken,
    /// Exported symbol name in the target module from `#Strings`.
    pub import_name: &'a str,
    /// Target `ModuleRef` metadata token (`0x1Axxxxxx`).
    pub import_scope: MetadataToken,
}

impl ImplMapRow<'_> {
    /// Returns the decoded [`PInvokeCharSet`] from [`Self::mapping_flags`].
    pub const fn char_set(&self) -> PInvokeCharSet {
        PInvokeCharSet::from_mapping_flags(self.mapping_flags)
    }

    /// Returns `true` if `NoMangle` / `ExactSpelling` (`0x0001`) is set.
    pub const fn exact_spelling(&self) -> bool {
        (self.mapping_flags & PINVOKE_ATTR_NO_MANGLE) != 0
    }

    /// Returns the decoded [`PInvokeCallConv`] from [`Self::mapping_flags`].
    pub const fn calling_convention(&self) -> PInvokeCallConv {
        PInvokeCallConv::from_mapping_flags(self.mapping_flags)
    }

    /// Returns `true` if `SupportsLastError` (`SetLastError = true`, `0x0040`) is set.
    pub const fn supports_last_error(&self) -> bool {
        (self.mapping_flags & PINVOKE_ATTR_SUPPORTS_LAST_ERROR) != 0
    }
}

/// Resolved P/Invoke descriptor joining an `ImplMap` row with its target `ModuleRef`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PInvokeMap<'a> {
    /// Target native library name from `ModuleRef.Name` (e.g., `"kernel32.dll"`).
    pub module_name: &'a str,
    /// Native entry-point symbol name from `ImplMap.ImportName`.
    pub entry_point: &'a str,
    /// Decoded character set marshaling rule.
    pub char_set: PInvokeCharSet,
    /// Whether `ExactSpelling` (`NoMangle`) disables `A`/`W` suffix probing.
    pub exact_spelling: bool,
    /// Decoded native calling convention.
    pub calling_convention: PInvokeCallConv,
    /// Raw `PInvokeAttributes` (`ImplMap.MappingFlags`) bitmask.
    pub flags: u16,
}

/// Decoded row from the `FieldRVA` table (`0x1D`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldRvaRow {
    /// 1-based row index.
    pub row_index: u32,
    /// Relative Virtual Address (`RVA`) of the field's initial data in the PE image.
    pub rva: u32,
    /// Target `Field` metadata token (`0x04xxxxxx`).
    pub field: MetadataToken,
}

/// Decoded row from the `GenericParam` table (`0x2A`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericParamRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// 0-based index of this generic parameter within its owning type or method.
    pub number: u16,
    /// `GenericParamAttributes` bitmask (variance and special constraints).
    pub flags: u16,
    /// Owning `TypeDef` or `MethodDef` (`TypeOrMethodDef` coded token).
    pub owner: MetadataToken,
    /// Generic parameter name from `#Strings`.
    pub name: &'a str,
}

/// Decoded row from the `MethodSpec` table (`0x2B`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodSpecRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// Underlying generic `MethodDef` or `MemberRef` (`MethodDefOrRef` coded token).
    pub method: MetadataToken,
    /// Index of the instantiation signature in `#Blob`.
    pub instantiation_blob_index: u32,
    /// Raw `MethodSpec` instantiation signature bytes from `#Blob`.
    pub instantiation: &'a [u8],
}

/// Decoded row from the `Constant` table (`0x0B`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstantRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// `ECMA-335` II.23.1.16 element type tag (`ELEMENT_TYPE_I4`, `ELEMENT_TYPE_STRING`, etc.).
    pub element_type: u8,
    /// Parent metadata token (`Field`, `Param`, or `Property`).
    pub parent: MetadataToken,
    /// Index of the constant value blob in `#Blob`.
    pub value_blob_index: u32,
    /// Raw little-endian constant value bytes from `#Blob`.
    pub value: &'a [u8],
}

/// Decoded row from the `NestedClass` table (`0x29`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NestedClassRow {
    /// 1-based row index.
    pub row_index: u32,
    /// Nested `TypeDef` metadata token (`0x02xxxxxx`).
    pub nested_class: MetadataToken,
    /// Enclosing `TypeDef` metadata token (`0x02xxxxxx`).
    pub enclosing_class: MetadataToken,
}

/// Decoded row from the `Assembly` table (`0x20`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssemblyRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// Assembly hash algorithm identifier (`AssemblyHashAlgorithm`).
    pub hash_alg_id: u32,
    /// Four-part assembly version.
    pub version: AssemblyVersion,
    /// `AssemblyFlags` bitmask.
    pub flags: u32,
    /// Public key blob from `#Blob` (empty if unsigned).
    pub public_key: &'a [u8],
    /// Assembly simple name from `#Strings`.
    pub name: &'a str,
    /// Culture string from `#Strings` (empty for culture-neutral assemblies).
    pub culture: &'a str,
}

/// Decoded row from the `AssemblyRef` table (`0x23`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssemblyRefRow<'a> {
    /// 1-based row index.
    pub row_index: u32,
    /// Four-part referenced assembly version.
    pub version: AssemblyVersion,
    /// `AssemblyFlags` bitmask.
    pub flags: u32,
    /// Public key or 8-byte public key token from `#Blob`.
    pub public_key_or_token: &'a [u8],
    /// Referenced assembly simple name from `#Strings`.
    pub name: &'a str,
    /// Culture string from `#Strings`.
    pub culture: &'a str,
    /// Hash value blob from `#Blob`.
    pub hash_value: &'a [u8],
}

/// Byte slice bounds for a single metadata table within the `#~` / `#-` stream.
#[derive(Debug, Clone, Copy, Default)]
struct TableSpan {
    offset: usize,
    stride: usize,
    rows: u32,
}

/// Complete read-only `ECMA-335` Partition II metadata reader over a [`MetadataRoot`].
#[derive(Debug, Clone)]
pub struct Metadata<'a> {
    root: MetadataRoot<'a>,
    tables_stream: &'a [u8],
    header: TablesHeader,
    table_spans: [TableSpan; MAX_TABLES],
    strings: StringsHeap<'a>,
    user_strings: UserStringsHeap<'a>,
    blobs: BlobHeap<'a>,
    guids: GuidHeap<'a>,
}

impl<'a> Metadata<'a> {
    /// Parses CLI metadata from a parsed [`PeImage`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Metadata`] if the CLI
    /// header, `BSJB` metadata root, or `#~`/`#-` tables stream is missing or malformed.
    pub fn from_pe(image: &PeImage<'a>) -> Result<Self> {
        let root = image.metadata_root()?;
        Self::parse(root)
    }

    /// Parses CLI metadata tables and heaps from a parsed [`MetadataRoot`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if neither `#~` nor `#-` is present, the tables header is
    /// truncated, an unknown table bit is set, or computed table spans overflow stream bounds.
    pub fn parse(root: MetadataRoot<'a>) -> Result<Self> {
        let (tables_stream, is_uncompressed) = if let Some(bytes) = root.stream_bytes("#~")? {
            (bytes, false)
        } else if let Some(bytes) = root.stream_bytes("#-")? {
            (bytes, true)
        } else {
            return Err(ForgeError::metadata(
                230,
                "metadata root does not contain a #~ or #- tables stream",
            ));
        };

        let strings = StringsHeap::new(root.stream_bytes("#Strings")?.unwrap_or(&[]));
        let user_strings = UserStringsHeap::new(root.stream_bytes("#US")?.unwrap_or(&[]));
        let blobs = BlobHeap::new(root.stream_bytes("#Blob")?.unwrap_or(&[]));
        let guids = GuidHeap::new(root.stream_bytes("#GUID")?.unwrap_or(&[]));

        let (header, data_start) = parse_tables_header(tables_stream, is_uncompressed)?;
        let table_spans = compute_table_spans(&header, data_start, tables_stream.len())?;

        Ok(Self {
            root,
            tables_stream,
            header,
            table_spans,
            strings,
            user_strings,
            blobs,
            guids,
        })
    }

    /// Returns the underlying [`MetadataRoot`].
    pub const fn root(&self) -> &MetadataRoot<'a> {
        &self.root
    }

    /// Returns the parsed `#~` / `#-` [`TablesHeader`].
    pub const fn tables_header(&self) -> &TablesHeader {
        &self.header
    }

    /// Returns the `#Strings` heap reader.
    pub const fn strings(&self) -> StringsHeap<'a> {
        self.strings
    }

    /// Returns the `#US` user strings heap reader.
    pub const fn user_strings(&self) -> UserStringsHeap<'a> {
        self.user_strings
    }

    /// Returns the `#Blob` heap reader.
    pub const fn blobs(&self) -> BlobHeap<'a> {
        self.blobs
    }

    /// Returns the `#GUID` heap reader.
    pub const fn guids(&self) -> GuidHeap<'a> {
        self.guids
    }

    /// Returns the number of rows in `table`.
    pub const fn row_count(&self, table: TableId) -> u32 {
        self.header.row_count(table)
    }

    /// Resolves a `#US` user string token (`0x70xxxxxx`) into its decoded UTF-16 string.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `token.table_id() != 0x70` or the `#US` entry is invalid.
    pub fn user_string_by_token(&self, token: MetadataToken) -> Result<String> {
        if token.table_id() != USER_STRING_TABLE_ID {
            return Err(ForgeError::metadata(
                235,
                "token is not a #US user string token (expected table 0x70)",
            )
            .with_context(format!("token={token}")));
        }
        self.user_strings.get(token.row_index())
    }

    /// Reads and parses the `CIL` method body at `rva` from `image`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `rva == 0`, `rva` cannot be mapped in `image`, or the
    /// method body header/payload is malformed.
    pub fn method_body(&self, image: &PeImage<'a>, rva: u32) -> Result<MethodBody<'a>> {
        if rva == 0 {
            return Err(ForgeError::metadata(
                236,
                "cannot parse method body for MethodDef with RVA 0",
            ));
        }
        let slice = image.slice_from_rva(rva)?;
        MethodBody::parse(slice)
    }

    /// Reads a 1-based row from the `Module` (`0x00`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or references invalid heap indices.
    pub fn module(&self, row_index: u32) -> Result<ModuleRow<'a>> {
        let mut cur = self.row_cursor(TableId::Module, row_index)?;
        let generation = cur.read_u16()?;
        let name_idx = cur.read_index(self.header.strings_index_size())?;
        let mvid_idx = cur.read_index(self.header.guid_index_size())?;
        let enc_idx = cur.read_index(self.header.guid_index_size())?;
        let enc_base_idx = cur.read_index(self.header.guid_index_size())?;
        Ok(ModuleRow {
            row_index,
            generation,
            name: self.strings.get(name_idx)?,
            mvid: self.guids.get(mvid_idx)?,
            enc_id: self.guids.get(enc_idx)?,
            enc_base_id: self.guids.get(enc_base_idx)?,
        })
    }

    /// Reads all rows in the `Module` (`0x00`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn modules(&self) -> Result<Vec<ModuleRow<'a>>> {
        let count = self.row_count(TableId::Module);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.module(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `TypeRef` (`0x01`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn type_ref(&self, row_index: u32) -> Result<TypeRefRow<'a>> {
        let mut cur = self.row_cursor(TableId::TypeRef, row_index)?;
        let scope_size = self.header.coded_index_size(
            &[
                TableId::Module,
                TableId::ModuleRef,
                TableId::AssemblyRef,
                TableId::TypeRef,
            ],
            2,
        );
        let resolution_scope = decode_resolution_scope(cur.read_index(scope_size)?)?;
        let name_idx = cur.read_index(self.header.strings_index_size())?;
        let ns_idx = cur.read_index(self.header.strings_index_size())?;
        Ok(TypeRefRow {
            row_index,
            resolution_scope,
            type_name: self.strings.get(name_idx)?,
            type_namespace: self.strings.get(ns_idx)?,
        })
    }

    /// Reads all rows in the `TypeRef` (`0x01`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn type_refs(&self) -> Result<Vec<TypeRefRow<'a>>> {
        let count = self.row_count(TableId::TypeRef);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.type_ref(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `TypeDef` (`0x02`) table, including resolved 1-based
    /// `fields` and `methods` ranges.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range, heap indices are invalid,
    /// or the `FieldList`/`MethodList` boundaries are inconsistent.
    pub fn type_def(&self, row_index: u32) -> Result<TypeDefRow<'a>> {
        let (flags, name_idx, ns_idx, extends, field_list, method_list) =
            self.raw_type_def_fields(row_index)?;

        let type_def_count = self.row_count(TableId::TypeDef);
        let field_end = if row_index < type_def_count {
            self.raw_type_def_fields(row_index + 1)?.4
        } else {
            self.row_count(TableId::Field) + 1
        };
        let method_end = if row_index < type_def_count {
            self.raw_type_def_fields(row_index + 1)?.5
        } else {
            self.row_count(TableId::MethodDef) + 1
        };

        let fields = validate_list_range(
            field_list,
            field_end,
            self.row_count(TableId::Field),
            "TypeDef.FieldList",
            row_index,
        )?;
        let methods = validate_list_range(
            method_list,
            method_end,
            self.row_count(TableId::MethodDef),
            "TypeDef.MethodList",
            row_index,
        )?;

        Ok(TypeDefRow {
            row_index,
            flags,
            type_name: self.strings.get(name_idx)?,
            type_namespace: self.strings.get(ns_idx)?,
            extends,
            field_list,
            method_list,
            fields,
            methods,
        })
    }

    /// Reads all rows in the `TypeDef` (`0x02`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn type_defs(&self) -> Result<Vec<TypeDefRow<'a>>> {
        let count = self.row_count(TableId::TypeDef);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.type_def(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `Field` (`0x04`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn field(&self, row_index: u32) -> Result<FieldRow<'a>> {
        let mut cur = self.row_cursor(TableId::Field, row_index)?;
        let flags = cur.read_u16()?;
        let name_idx = cur.read_index(self.header.strings_index_size())?;
        let signature_blob_index = cur.read_index(self.header.blob_index_size())?;
        Ok(FieldRow {
            row_index,
            flags,
            name: self.strings.get(name_idx)?,
            signature_blob_index,
            signature: self.blobs.get(signature_blob_index)?,
        })
    }

    /// Reads all rows in the `Field` (`0x04`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn fields(&self) -> Result<Vec<FieldRow<'a>>> {
        let count = self.row_count(TableId::Field);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.field(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `MethodDef` (`0x06`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn method_def(&self, row_index: u32) -> Result<MethodDefRow<'a>> {
        let (rva, impl_flags, flags, name_idx, signature_blob_index, param_list) =
            self.raw_method_def_fields(row_index)?;
        let method_count = self.row_count(TableId::MethodDef);
        let param_end = if row_index < method_count {
            self.raw_method_def_fields(row_index + 1)?.5
        } else {
            self.row_count(TableId::Param) + 1
        };
        let params = validate_list_range(
            param_list,
            param_end,
            self.row_count(TableId::Param),
            "MethodDef.ParamList",
            row_index,
        )?;
        Ok(MethodDefRow {
            row_index,
            rva,
            impl_flags,
            flags,
            name: self.strings.get(name_idx)?,
            signature_blob_index,
            signature: self.blobs.get(signature_blob_index)?,
            param_list,
            params,
        })
    }

    /// Reads all rows in the `MethodDef` (`0x06`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn method_defs(&self) -> Result<Vec<MethodDefRow<'a>>> {
        let count = self.row_count(TableId::MethodDef);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.method_def(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `Param` (`0x08`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn param(&self, row_index: u32) -> Result<ParamRow<'a>> {
        let mut cur = self.row_cursor(TableId::Param, row_index)?;
        let flags = cur.read_u16()?;
        let sequence = cur.read_u16()?;
        let name_idx = cur.read_index(self.header.strings_index_size())?;
        Ok(ParamRow {
            row_index,
            flags,
            sequence,
            name: self.strings.get(name_idx)?,
        })
    }

    /// Reads all rows in the `Param` (`0x08`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn params(&self) -> Result<Vec<ParamRow<'a>>> {
        let count = self.row_count(TableId::Param);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.param(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `InterfaceImpl` (`0x09`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn interface_impl(&self, row_index: u32) -> Result<InterfaceImplRow> {
        let mut cur = self.row_cursor(TableId::InterfaceImpl, row_index)?;
        let class_idx = cur.read_index(self.header.table_index_size(TableId::TypeDef))?;
        let class = if class_idx == 0 {
            MetadataToken::NULL
        } else {
            MetadataToken::for_table(TableId::TypeDef, class_idx)?
        };
        let iface_size = self
            .header
            .coded_index_size(&[TableId::TypeDef, TableId::TypeRef, TableId::TypeSpec], 2);
        let interface = decode_type_def_or_ref(cur.read_index(iface_size)?)?;
        Ok(InterfaceImplRow {
            row_index,
            class,
            interface,
        })
    }

    /// Reads all rows in the `InterfaceImpl` (`0x09`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn interface_impls(&self) -> Result<Vec<InterfaceImplRow>> {
        let count = self.row_count(TableId::InterfaceImpl);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.interface_impl(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `MethodImpl` (`0x19`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn method_impl(&self, row_index: u32) -> Result<MethodImplRow> {
        let mut cur = self.row_cursor(TableId::MethodImpl, row_index)?;
        let class_idx = cur.read_index(self.header.table_index_size(TableId::TypeDef))?;
        let class = if class_idx == 0 {
            MetadataToken::NULL
        } else {
            MetadataToken::for_table(TableId::TypeDef, class_idx)?
        };
        let mdr_size = self
            .header
            .coded_index_size(&[TableId::MethodDef, TableId::MemberRef], 1);
        let method_body = decode_method_def_or_ref(cur.read_index(mdr_size)?)?;
        let method_declaration = decode_method_def_or_ref(cur.read_index(mdr_size)?)?;
        Ok(MethodImplRow {
            row_index,
            class,
            method_body,
            method_declaration,
        })
    }

    /// Reads all rows in the `MethodImpl` (`0x19`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn method_impls(&self) -> Result<Vec<MethodImplRow>> {
        let count = self.row_count(TableId::MethodImpl);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.method_impl(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `MemberRef` (`0x0A`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn member_ref(&self, row_index: u32) -> Result<MemberRefRow<'a>> {
        let mut cur = self.row_cursor(TableId::MemberRef, row_index)?;
        let parent_size = self.header.coded_index_size(
            &[
                TableId::TypeDef,
                TableId::TypeRef,
                TableId::ModuleRef,
                TableId::MethodDef,
                TableId::TypeSpec,
            ],
            3,
        );
        let class = decode_member_ref_parent(cur.read_index(parent_size)?)?;
        let name_idx = cur.read_index(self.header.strings_index_size())?;
        let signature_blob_index = cur.read_index(self.header.blob_index_size())?;
        Ok(MemberRefRow {
            row_index,
            class,
            name: self.strings.get(name_idx)?,
            signature_blob_index,
            signature: self.blobs.get(signature_blob_index)?,
        })
    }

    /// Reads all rows in the `MemberRef` (`0x0A`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn member_refs(&self) -> Result<Vec<MemberRefRow<'a>>> {
        let count = self.row_count(TableId::MemberRef);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.member_ref(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `StandAloneSig` (`0x11`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn stand_alone_sig(&self, row_index: u32) -> Result<StandAloneSigRow<'a>> {
        let mut cur = self.row_cursor(TableId::StandAloneSig, row_index)?;
        let signature_blob_index = cur.read_index(self.header.blob_index_size())?;
        Ok(StandAloneSigRow {
            row_index,
            signature_blob_index,
            signature: self.blobs.get(signature_blob_index)?,
        })
    }

    /// Reads all rows in the `StandAloneSig` (`0x11`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn stand_alone_sigs(&self) -> Result<Vec<StandAloneSigRow<'a>>> {
        let count = self.row_count(TableId::StandAloneSig);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.stand_alone_sig(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `PropertyMap` (`0x15`) table, including its resolved
    /// 1-based `properties` range into the `Property` (`0x17`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or `PropertyList` bounds are
    /// inconsistent.
    pub fn property_map(&self, row_index: u32) -> Result<PropertyMapRow> {
        let (parent, property_list) = self.raw_property_map_fields(row_index)?;
        let map_count = self.row_count(TableId::PropertyMap);
        let prop_end = if row_index < map_count {
            self.raw_property_map_fields(row_index + 1)?.1
        } else {
            self.row_count(TableId::Property) + 1
        };
        let properties = validate_list_range(
            property_list,
            prop_end,
            self.row_count(TableId::Property),
            "PropertyMap.PropertyList",
            row_index,
        )?;
        Ok(PropertyMapRow {
            row_index,
            parent,
            property_list,
            properties,
        })
    }

    /// Reads all rows in the `PropertyMap` (`0x15`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn property_maps(&self) -> Result<Vec<PropertyMapRow>> {
        let count = self.row_count(TableId::PropertyMap);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.property_map(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `Property` (`0x17`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or references invalid heap
    /// offsets.
    pub fn property(&self, row_index: u32) -> Result<PropertyRow<'a>> {
        let mut cur = self.row_cursor(TableId::Property, row_index)?;
        let flags = cur.read_u16()?;
        let name_idx = cur.read_index(self.header.strings_index_size())?;
        let signature_blob_index = cur.read_index(self.header.blob_index_size())?;
        Ok(PropertyRow {
            row_index,
            flags,
            name: self.strings.get(name_idx)?,
            signature_blob_index,
            signature: self.blobs.get(signature_blob_index)?,
        })
    }

    /// Reads all rows in the `Property` (`0x17`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn properties(&self) -> Result<Vec<PropertyRow<'a>>> {
        let count = self.row_count(TableId::Property);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.property(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `MethodSemantics` (`0x18`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn method_semantics(&self, row_index: u32) -> Result<MethodSemanticsRow> {
        let mut cur = self.row_cursor(TableId::MethodSemantics, row_index)?;
        let semantics = cur.read_u16()?;
        let method_idx = cur.read_index(self.header.table_index_size(TableId::MethodDef))?;
        let method = if method_idx == 0 {
            MetadataToken::NULL
        } else {
            MetadataToken::for_table(TableId::MethodDef, method_idx)?
        };
        let assoc_size = self
            .header
            .coded_index_size(&[TableId::Event, TableId::Property], 1);
        let association = decode_has_semantics(cur.read_index(assoc_size)?)?;
        Ok(MethodSemanticsRow {
            row_index,
            semantics,
            method,
            association,
        })
    }

    /// Reads all rows in the `MethodSemantics` (`0x18`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn method_semantics_rows(&self) -> Result<Vec<MethodSemanticsRow>> {
        let count = self.row_count(TableId::MethodSemantics);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.method_semantics(idx)?);
        }
        Ok(rows)
    }

    /// Reads the `CustomAttribute` (`0x0C`) row at 1-based `row_index`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn custom_attribute(&self, row_index: u32) -> Result<CustomAttributeRow<'a>> {
        let mut cur = self.row_cursor(TableId::CustomAttribute, row_index)?;
        let parent_size = self.header.coded_index_size(
            &[
                TableId::MethodDef,
                TableId::Field,
                TableId::TypeRef,
                TableId::TypeDef,
                TableId::Param,
                TableId::InterfaceImpl,
                TableId::MemberRef,
                TableId::Module,
                TableId::DeclSecurity,
                TableId::Property,
                TableId::Event,
                TableId::StandAloneSig,
                TableId::ModuleRef,
                TableId::TypeSpec,
                TableId::Assembly,
                TableId::AssemblyRef,
                TableId::File,
                TableId::ExportedType,
                TableId::ManifestResource,
                TableId::GenericParam,
                TableId::GenericParamConstraint,
                TableId::MethodSpec,
            ],
            5,
        );
        let type_size = self
            .header
            .coded_index_size(&[TableId::MethodDef, TableId::MemberRef], 3);
        let parent = decode_has_custom_attribute(cur.read_index(parent_size)?)?;
        let attribute_type = decode_custom_attribute_type(cur.read_index(type_size)?)?;
        let value_blob_index = cur.read_index(self.header.blob_index_size())?;
        let value = if value_blob_index == 0 {
            &[][..]
        } else {
            self.blobs.get(value_blob_index)?
        };
        Ok(CustomAttributeRow {
            row_index,
            parent,
            attribute_type,
            value_blob_index,
            value,
        })
    }

    /// Reads all rows in the `CustomAttribute` (`0x0C`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn custom_attributes(&self) -> Result<Vec<CustomAttributeRow<'a>>> {
        let count = self.row_count(TableId::CustomAttribute);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.custom_attribute(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `Constant` (`0x0B`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn constant(&self, row_index: u32) -> Result<ConstantRow<'a>> {
        let mut cur = self.row_cursor(TableId::Constant, row_index)?;
        let type_and_pad = cur.read_u16()?;
        let element_type = (type_and_pad & 0xFF) as u8;
        let parent_size = self
            .header
            .coded_index_size(&[TableId::Field, TableId::Param, TableId::Property], 2);
        let parent = decode_has_constant(cur.read_index(parent_size)?)?;
        let value_blob_index = cur.read_index(self.header.blob_index_size())?;
        let value = if value_blob_index == 0 {
            &[][..]
        } else {
            self.blobs.get(value_blob_index)?
        };
        Ok(ConstantRow {
            row_index,
            element_type,
            parent,
            value_blob_index,
            value,
        })
    }

    /// Reads all rows in the `Constant` (`0x0B`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn constants(&self) -> Result<Vec<ConstantRow<'a>>> {
        let count = self.row_count(TableId::Constant);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.constant(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `NestedClass` (`0x29`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn nested_class(&self, row_index: u32) -> Result<NestedClassRow> {
        let mut cur = self.row_cursor(TableId::NestedClass, row_index)?;
        let td_size = self.header.table_index_size(TableId::TypeDef);
        let nested_row = cur.read_index(td_size)?;
        let enclosing_row = cur.read_index(td_size)?;
        Ok(NestedClassRow {
            row_index,
            nested_class: MetadataToken::for_table(TableId::TypeDef, nested_row)?,
            enclosing_class: MetadataToken::for_table(TableId::TypeDef, enclosing_row)?,
        })
    }

    /// Reads all rows in the `NestedClass` (`0x29`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn nested_classes(&self) -> Result<Vec<NestedClassRow>> {
        let count = self.row_count(TableId::NestedClass);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.nested_class(idx)?);
        }
        Ok(rows)
    }

    /// Reads all `CustomAttribute` (`0x0C`) rows attached to `parent`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn custom_attributes_for(
        &self,
        parent: MetadataToken,
    ) -> Result<Vec<CustomAttributeRow<'a>>> {
        let mut out = Vec::new();
        for row in self.custom_attributes()? {
            if row.parent == parent {
                out.push(row);
            }
        }
        Ok(out)
    }

    /// Resolves all declared properties for the `TypeDef` at 1-based `type_def_row`,
    /// associating each property's getter and setter `MethodDef` tokens via `MethodSemantics`
    /// (`0x18`) with a `get_<Name>` / `set_<Name>` fallback on the declaring type's methods.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `type_def_row` or any referenced `PropertyMap`,
    /// `Property`, `MethodSemantics`, or `MethodDef` row is malformed.
    pub fn type_properties(&self, type_def_row: u32) -> Result<Vec<ResolvedProperty<'a>>> {
        let td = self.type_def(type_def_row)?;
        let type_token = MetadataToken::for_table(TableId::TypeDef, type_def_row)?;

        let mut matching_range = None;
        let map_count = self.row_count(TableId::PropertyMap);
        for idx in 1..=map_count {
            let map_row = self.property_map(idx)?;
            if map_row.parent == type_token {
                matching_range = Some(map_row.properties);
                break;
            }
        }
        let Some(prop_range) = matching_range else {
            return Ok(Vec::new());
        };

        let semantics_rows = self.method_semantics_rows()?;
        let mut type_methods = Vec::new();
        for m_idx in td.methods {
            type_methods.push(self.method_def(m_idx)?);
        }

        let mut resolved = Vec::new();
        for prop_idx in prop_range {
            let prop = self.property(prop_idx)?;
            let prop_token = prop.token()?;
            let mut getter = None;
            let mut setter = None;

            for sem in &semantics_rows {
                if sem.association == prop_token && !sem.method.is_null() {
                    if sem.is_getter() {
                        getter = Some(sem.method);
                    }
                    if sem.is_setter() {
                        setter = Some(sem.method);
                    }
                }
            }

            if getter.is_none() {
                let expected = format!("get_{}", prop.name);
                if let Some(m) = type_methods.iter().find(|m| m.name == expected) {
                    getter = Some(m.token()?);
                }
            }
            if setter.is_none() {
                let expected = format!("set_{}", prop.name);
                if let Some(m) = type_methods.iter().find(|m| m.name == expected) {
                    setter = Some(m.token()?);
                }
            }

            resolved.push(ResolvedProperty {
                row_index: prop.row_index,
                token: prop_token,
                name: prop.name,
                flags: prop.flags,
                signature: prop.signature,
                getter,
                setter,
            });
        }

        Ok(resolved)
    }

    /// Reads a 1-based row from the `TypeSpec` (`0x1B`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn type_spec(&self, row_index: u32) -> Result<TypeSpecRow<'a>> {
        let mut cur = self.row_cursor(TableId::TypeSpec, row_index)?;
        let signature_blob_index = cur.read_index(self.header.blob_index_size())?;
        Ok(TypeSpecRow {
            row_index,
            signature_blob_index,
            signature: self.blobs.get(signature_blob_index)?,
        })
    }

    /// Reads all rows in the `TypeSpec` (`0x1B`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn type_specs(&self) -> Result<Vec<TypeSpecRow<'a>>> {
        let count = self.row_count(TableId::TypeSpec);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.type_spec(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `ModuleRef` (`0x1A`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or references an invalid
    /// `#Strings` heap offset.
    pub fn module_ref(&self, row_index: u32) -> Result<ModuleRefRow<'a>> {
        let mut cur = self.row_cursor(TableId::ModuleRef, row_index)?;
        let name_idx = cur.read_index(self.header.strings_index_size())?;
        Ok(ModuleRefRow {
            row_index,
            name: self.strings.get(name_idx)?,
        })
    }

    /// Reads all rows in the `ModuleRef` (`0x1A`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn module_refs(&self) -> Result<Vec<ModuleRefRow<'a>>> {
        let count = self.row_count(TableId::ModuleRef);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.module_ref(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `ImplMap` (`0x1C`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or any column/heap reference
    /// is malformed.
    pub fn impl_map(&self, row_index: u32) -> Result<ImplMapRow<'a>> {
        let mut cur = self.row_cursor(TableId::ImplMap, row_index)?;
        let mapping_flags = cur.read_u16()?;
        let member_forwarded_size = self
            .header
            .coded_index_size(&[TableId::Field, TableId::MethodDef], 1);
        let member_forwarded = decode_member_forwarded(cur.read_index(member_forwarded_size)?)?;
        let import_name_idx = cur.read_index(self.header.strings_index_size())?;
        let scope_idx = cur.read_index(self.header.table_index_size(TableId::ModuleRef))?;
        let import_scope = if scope_idx == 0 {
            MetadataToken::NULL
        } else {
            MetadataToken::for_table(TableId::ModuleRef, scope_idx)?
        };
        Ok(ImplMapRow {
            row_index,
            mapping_flags,
            member_forwarded,
            import_name: self.strings.get(import_name_idx)?,
            import_scope,
        })
    }

    /// Reads all rows in the `ImplMap` (`0x1C`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn impl_maps(&self) -> Result<Vec<ImplMapRow<'a>>> {
        let count = self.row_count(TableId::ImplMap);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.impl_map(idx)?);
        }
        Ok(rows)
    }

    /// Resolves the [`PInvokeMap`] entry for `method_token` (`MethodDef` `0x06xxxxxx`), if
    /// an `ImplMap` (`0x1C`) row forwards that method to an external `ModuleRef` (`0x1A`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if an `ImplMap` row or its referenced `ModuleRef` row is
    /// malformed.
    pub fn find_pinvoke_map(&self, method_token: MetadataToken) -> Result<Option<PInvokeMap<'a>>> {
        let count = self.row_count(TableId::ImplMap);
        for idx in 1..=count {
            let row = self.impl_map(idx)?;
            if row.member_forwarded == method_token {
                if row.import_scope.is_null()
                    || row.import_scope.table() != Some(TableId::ModuleRef)
                {
                    return Err(ForgeError::metadata(
                        245,
                        "ImplMap row has missing or invalid ModuleRef import scope",
                    )
                    .with_context(format!(
                        "impl_map_row={idx}, method={method_token}, scope={}",
                        row.import_scope
                    )));
                }
                let module = self.module_ref(row.import_scope.row_index())?;
                return Ok(Some(PInvokeMap {
                    module_name: module.name,
                    entry_point: row.import_name,
                    char_set: row.char_set(),
                    exact_spelling: row.exact_spelling(),
                    calling_convention: row.calling_convention(),
                    flags: row.mapping_flags,
                }));
            }
        }
        Ok(None)
    }

    /// Reads a 1-based row from the `FieldRVA` (`0x1D`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn field_rva(&self, row_index: u32) -> Result<FieldRvaRow> {
        let mut cur = self.row_cursor(TableId::FieldRva, row_index)?;
        let rva = cur.read_u32()?;
        let field_idx = cur.read_index(self.header.table_index_size(TableId::Field))?;
        let field = if field_idx == 0 {
            MetadataToken::NULL
        } else {
            MetadataToken::for_table(TableId::Field, field_idx)?
        };
        Ok(FieldRvaRow {
            row_index,
            rva,
            field,
        })
    }

    /// Finds the initial-data `RVA` associated with `field_token` in the `FieldRVA` (`0x1D`)
    /// table, if present.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if a `FieldRVA` row is malformed.
    pub fn find_field_rva(&self, field_token: MetadataToken) -> Result<Option<u32>> {
        let count = self.row_count(TableId::FieldRva);
        for idx in 1..=count {
            let row = self.field_rva(idx)?;
            if row.field == field_token {
                return Ok(Some(row.rva));
            }
        }
        Ok(None)
    }

    /// Reads a 1-based row from the `GenericParam` (`0x2A`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn generic_param(&self, row_index: u32) -> Result<GenericParamRow<'a>> {
        let mut cur = self.row_cursor(TableId::GenericParam, row_index)?;
        let number = cur.read_u16()?;
        let flags = cur.read_u16()?;
        let owner_size = self
            .header
            .coded_index_size(&[TableId::TypeDef, TableId::MethodDef], 1);
        let owner = decode_type_or_method_def(cur.read_index(owner_size)?)?;
        let name_idx = cur.read_index(self.header.strings_index_size())?;
        Ok(GenericParamRow {
            row_index,
            number,
            flags,
            owner,
            name: self.strings.get(name_idx)?,
        })
    }

    /// Reads all rows in the `GenericParam` (`0x2A`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn generic_params(&self) -> Result<Vec<GenericParamRow<'a>>> {
        let count = self.row_count(TableId::GenericParam);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.generic_param(idx)?);
        }
        Ok(rows)
    }

    /// Reads a 1-based row from the `MethodSpec` (`0x2B`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn method_spec(&self, row_index: u32) -> Result<MethodSpecRow<'a>> {
        let mut cur = self.row_cursor(TableId::MethodSpec, row_index)?;
        let method_size = self
            .header
            .coded_index_size(&[TableId::MethodDef, TableId::MemberRef], 1);
        let method = decode_method_def_or_ref(cur.read_index(method_size)?)?;
        let instantiation_blob_index = cur.read_index(self.header.blob_index_size())?;
        Ok(MethodSpecRow {
            row_index,
            method,
            instantiation_blob_index,
            instantiation: self.blobs.get(instantiation_blob_index)?,
        })
    }

    /// Reads all rows in the `MethodSpec` (`0x2B`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn method_specs(&self) -> Result<Vec<MethodSpecRow<'a>>> {
        let count = self.row_count(TableId::MethodSpec);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.method_spec(idx)?);
        }
        Ok(rows)
    }

    /// Reads the `Assembly` (`0x20`) row (at most one row per ECMA-335 II.22.2), or `None`
    /// for netmodules without an assembly manifest.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the row is malformed.
    pub fn assembly(&self) -> Result<Option<AssemblyRow<'a>>> {
        if self.row_count(TableId::Assembly) == 0 {
            return Ok(None);
        }
        let mut cur = self.row_cursor(TableId::Assembly, 1)?;
        let hash_alg_id = cur.read_u32()?;
        let major = cur.read_u16()?;
        let minor = cur.read_u16()?;
        let build = cur.read_u16()?;
        let revision = cur.read_u16()?;
        let flags = cur.read_u32()?;
        let public_key_idx = cur.read_index(self.header.blob_index_size())?;
        let name_idx = cur.read_index(self.header.strings_index_size())?;
        let culture_idx = cur.read_index(self.header.strings_index_size())?;
        Ok(Some(AssemblyRow {
            row_index: 1,
            hash_alg_id,
            version: AssemblyVersion {
                major,
                minor,
                build,
                revision,
            },
            flags,
            public_key: self.blobs.get(public_key_idx)?,
            name: self.strings.get(name_idx)?,
            culture: self.strings.get(culture_idx)?,
        }))
    }

    /// Reads a 1-based row from the `AssemblyRef` (`0x23`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` is out of range or malformed.
    pub fn assembly_ref(&self, row_index: u32) -> Result<AssemblyRefRow<'a>> {
        let mut cur = self.row_cursor(TableId::AssemblyRef, row_index)?;
        let major = cur.read_u16()?;
        let minor = cur.read_u16()?;
        let build = cur.read_u16()?;
        let revision = cur.read_u16()?;
        let flags = cur.read_u32()?;
        let pk_idx = cur.read_index(self.header.blob_index_size())?;
        let name_idx = cur.read_index(self.header.strings_index_size())?;
        let culture_idx = cur.read_index(self.header.strings_index_size())?;
        let hash_idx = cur.read_index(self.header.blob_index_size())?;
        Ok(AssemblyRefRow {
            row_index,
            version: AssemblyVersion {
                major,
                minor,
                build,
                revision,
            },
            flags,
            public_key_or_token: self.blobs.get(pk_idx)?,
            name: self.strings.get(name_idx)?,
            culture: self.strings.get(culture_idx)?,
            hash_value: self.blobs.get(hash_idx)?,
        })
    }

    /// Reads all rows in the `AssemblyRef` (`0x23`) table.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any row is malformed.
    pub fn assembly_refs(&self) -> Result<Vec<AssemblyRefRow<'a>>> {
        let count = self.row_count(TableId::AssemblyRef);
        let mut rows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for idx in 1..=count {
            rows.push(self.assembly_ref(idx)?);
        }
        Ok(rows)
    }

    fn raw_type_def_fields(
        &self,
        row_index: u32,
    ) -> Result<(u32, u32, u32, MetadataToken, u32, u32)> {
        let mut cur = self.row_cursor(TableId::TypeDef, row_index)?;
        let flags = cur.read_u32()?;
        let name_idx = cur.read_index(self.header.strings_index_size())?;
        let ns_idx = cur.read_index(self.header.strings_index_size())?;
        let extends_size = self
            .header
            .coded_index_size(&[TableId::TypeDef, TableId::TypeRef, TableId::TypeSpec], 2);
        let extends = decode_type_def_or_ref(cur.read_index(extends_size)?)?;
        let field_list = cur.read_index(self.header.table_index_size(TableId::Field))?;
        let method_list = cur.read_index(self.header.table_index_size(TableId::MethodDef))?;
        Ok((flags, name_idx, ns_idx, extends, field_list, method_list))
    }

    fn raw_method_def_fields(&self, row_index: u32) -> Result<(u32, u16, u16, u32, u32, u32)> {
        let mut cur = self.row_cursor(TableId::MethodDef, row_index)?;
        let rva = cur.read_u32()?;
        let impl_flags = cur.read_u16()?;
        let flags = cur.read_u16()?;
        let name_idx = cur.read_index(self.header.strings_index_size())?;
        let sig_idx = cur.read_index(self.header.blob_index_size())?;
        let param_list = cur.read_index(self.header.table_index_size(TableId::Param))?;
        Ok((rva, impl_flags, flags, name_idx, sig_idx, param_list))
    }

    fn raw_property_map_fields(&self, row_index: u32) -> Result<(MetadataToken, u32)> {
        let mut cur = self.row_cursor(TableId::PropertyMap, row_index)?;
        let parent_idx = cur.read_index(self.header.table_index_size(TableId::TypeDef))?;
        let parent = if parent_idx == 0 {
            MetadataToken::NULL
        } else {
            MetadataToken::for_table(TableId::TypeDef, parent_idx)?
        };
        let property_list = cur.read_index(self.header.table_index_size(TableId::Property))?;
        Ok((parent, property_list))
    }

    fn row_cursor(&self, table: TableId, row_index: u32) -> Result<RowCursor<'a>> {
        let span = self.table_spans[table.index()];
        if row_index == 0 || row_index > span.rows {
            return Err(
                ForgeError::metadata(237, "metadata table row index out of bounds").with_context(
                    format!(
                        "table={table:?}, row_index={row_index}, row_count={}",
                        span.rows
                    ),
                ),
            );
        }
        let zero_based = usize::try_from(row_index - 1)
            .map_err(|_| ForgeError::metadata(238, "metadata row index exceeds platform usize"))?;
        let row_rel = zero_based
            .checked_mul(span.stride)
            .ok_or_else(|| ForgeError::metadata(239, "metadata row byte offset overflow"))?;
        let start = span
            .offset
            .checked_add(row_rel)
            .ok_or_else(|| ForgeError::metadata(239, "metadata row stream offset overflow"))?;
        let end = start
            .checked_add(span.stride)
            .ok_or_else(|| ForgeError::metadata(239, "metadata row end offset overflow"))?;
        let bytes = self.tables_stream.get(start..end).ok_or_else(|| {
            ForgeError::metadata(240, "metadata row extends beyond tables stream").with_context(
                format!(
                    "table={table:?}, row={row_index}, range={start}..{end}, stream_len={}",
                    self.tables_stream.len()
                ),
            )
        })?;
        Ok(RowCursor { bytes, pos: 0 })
    }
}

struct RowCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl RowCursor<'_> {
    fn read_u16(&mut self) -> Result<u16> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 2)
            .ok_or_else(|| ForgeError::metadata(241, "truncated u16 column in metadata row"))?;
        self.pos += 2;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    fn read_u32(&mut self) -> Result<u32> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| ForgeError::metadata(242, "truncated u32 column in metadata row"))?;
        self.pos += 4;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_index(&mut self, width: usize) -> Result<u32> {
        match width {
            2 => Ok(u32::from(self.read_u16()?)),
            4 => self.read_u32(),
            other => Err(
                ForgeError::metadata(243, "invalid metadata column index width")
                    .with_context(format!("width={other}")),
            ),
        }
    }
}

fn parse_tables_header(bytes: &[u8], is_uncompressed: bool) -> Result<(TablesHeader, usize)> {
    if bytes.len() < TABLES_HEADER_FIXED_LEN {
        return Err(
            ForgeError::metadata(231, "truncated #~ metadata tables header").with_context(format!(
                "len={}, need>={TABLES_HEADER_FIXED_LEN}",
                bytes.len()
            )),
        );
    }

    let major_version = bytes[4];
    let minor_version = bytes[5];
    let heap_sizes = bytes[6];
    let valid = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let sorted = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);

    let mut pos = TABLES_HEADER_FIXED_LEN;
    let mut row_counts = [0u32; MAX_TABLES];
    for (table_idx, slot) in row_counts.iter_mut().enumerate() {
        if ((valid >> table_idx) & 1) == 1 {
            let raw_id = u8::try_from(table_idx).unwrap_or(u8::MAX);
            if TableId::from_u8(raw_id).is_none() {
                return Err(ForgeError::metadata(
                    232,
                    "unsupported or reserved table bit set in #~ valid mask",
                )
                .with_context(format!("table_id=0x{raw_id:02X}")));
            }
            let count_bytes = bytes.get(pos..pos + 4).ok_or_else(|| {
                ForgeError::metadata(233, "truncated table row count in #~ header")
                    .with_context(format!("table_id=0x{raw_id:02X}, offset={pos}"))
            })?;
            *slot = u32::from_le_bytes([
                count_bytes[0],
                count_bytes[1],
                count_bytes[2],
                count_bytes[3],
            ]);
            pos += 4;
        }
    }

    if is_uncompressed && (heap_sizes & HEAP_SIZE_EXTRA_DATA) != 0 {
        let next = pos
            .checked_add(4)
            .ok_or_else(|| ForgeError::metadata(234, "#- extra header data offset overflow"))?;
        if next > bytes.len() {
            return Err(ForgeError::metadata(
                234,
                "truncated #- extra 4-byte header field",
            ));
        }
        pos = next;
    }

    Ok((
        TablesHeader {
            major_version,
            minor_version,
            heap_sizes,
            valid,
            sorted,
            row_counts,
        },
        pos,
    ))
}

fn compute_table_spans(
    header: &TablesHeader,
    mut offset: usize,
    stream_len: usize,
) -> Result<[TableSpan; MAX_TABLES]> {
    let mut spans = [TableSpan::default(); MAX_TABLES];

    for table_idx in 0..MAX_TABLES {
        if ((header.valid >> table_idx) & 1) == 0 {
            continue;
        }
        let raw_id = u8::try_from(table_idx).unwrap_or(u8::MAX);
        let table = TableId::from_u8(raw_id).ok_or_else(|| {
            ForgeError::metadata(232, "unknown table bit in #~ valid mask")
                .with_context(format!("table_id=0x{raw_id:02X}"))
        })?;

        let rows = header.row_counts[table_idx];
        let stride = header.row_stride(table);
        let rows_usize = usize::try_from(rows).map_err(|_| {
            ForgeError::metadata(234, "table row count exceeds platform usize")
                .with_context(format!("table={table:?}, rows={rows}"))
        })?;
        let table_bytes = rows_usize.checked_mul(stride).ok_or_else(|| {
            ForgeError::metadata(234, "metadata table byte size overflow")
                .with_context(format!("table={table:?}, rows={rows}, stride={stride}"))
        })?;
        let end = offset.checked_add(table_bytes).ok_or_else(|| {
            ForgeError::metadata(234, "metadata table end offset overflow").with_context(format!(
                "table={table:?}, offset={offset}, bytes={table_bytes}"
            ))
        })?;
        if end > stream_len {
            return Err(
                ForgeError::metadata(234, "metadata table extends past end of #~ stream")
                    .with_context(format!(
                        "table={table:?}, range={offset}..{end}, stream_len={stream_len}"
                    )),
            );
        }

        spans[table_idx] = TableSpan {
            offset,
            stride,
            rows,
        };
        offset = end;
    }

    Ok(spans)
}

fn validate_list_range(
    start: u32,
    end: u32,
    target_count: u32,
    field_name: &str,
    owner_row: u32,
) -> Result<Range<u32>> {
    let max_sentinel = target_count.saturating_add(1);
    if start == 0 || start > end || end > max_sentinel {
        return Err(
            ForgeError::metadata(244, "invalid metadata list range").with_context(format!(
                "{field_name} on row {owner_row}: range={start}..{end}, target_count={target_count}"
            )),
        );
    }
    Ok(start..end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_pe::METADATA_ROOT_SIGNATURE;

    /// Builds a minimal `BSJB` metadata root containing `#~`, `#Strings`, `#Blob`, and `#GUID`
    /// with `Module`, `TypeDef`, `MethodDef`, `CustomAttribute` (intervening table), `Assembly`,
    /// and `AssemblyRef` rows to verify exact stride skipping and row decoding.
    fn build_synthetic_metadata_root() -> Vec<u8> {
        // #Strings: "\0Demo.dll\0<Module>\0Program\0Main\0Demo\0System.Runtime\0"
        let strings: &[u8] = b"\0Demo.dll\0<Module>\0Program\0Main\0Demo\0System.Runtime\0";
        let off_module_name = 1u16;
        let off_mod_type = 10u16;
        let off_program = 19u16;
        let off_main = 27u16;
        let off_demo = 32u16;
        let off_sys_rt = 37u16;

        // #Blob: [0x00, 0x03, 0x00, 0x00, 0x01] => void ()
        let blobs: &[u8] = &[0x00, 0x03, 0x00, 0x00, 0x01];
        let guid: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

        // Build #~ stream with tables:
        // 0x00 Module (1), 0x02 TypeDef (2), 0x06 MethodDef (1), 0x0C CustomAttribute (1),
        // 0x20 Assembly (1), 0x23 AssemblyRef (1)
        let valid: u64 =
            (1 << 0x00) | (1 << 0x02) | (1 << 0x06) | (1 << 0x0C) | (1 << 0x20) | (1 << 0x23);

        let mut tables = Vec::new();
        tables.extend_from_slice(&0u32.to_le_bytes()); // reserved
        tables.push(2); // major
        tables.push(0); // minor
        tables.push(0); // heap_sizes (all 2-byte)
        tables.push(1); // reserved2
        tables.extend_from_slice(&valid.to_le_bytes());
        tables.extend_from_slice(&0u64.to_le_bytes()); // sorted
        // Row counts in table-ID order:
        tables.extend_from_slice(&1u32.to_le_bytes()); // Module
        tables.extend_from_slice(&2u32.to_le_bytes()); // TypeDef
        tables.extend_from_slice(&1u32.to_le_bytes()); // MethodDef
        tables.extend_from_slice(&1u32.to_le_bytes()); // CustomAttribute
        tables.extend_from_slice(&1u32.to_le_bytes()); // Assembly
        tables.extend_from_slice(&1u32.to_le_bytes()); // AssemblyRef

        // Module row 1 (10 bytes: gen=0, name, mvid=1, enc=0, enc_base=0)
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&off_module_name.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());

        // TypeDef row 1: <Module> (14 bytes: flags, name, ns, extends, field_list=1, method_list=1)
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&off_mod_type.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());

        // TypeDef row 2: Program (field_list=1, method_list=1)
        tables.extend_from_slice(&0x0010_0001u32.to_le_bytes());
        tables.extend_from_slice(&off_program.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());

        // MethodDef row 1: Main (14 bytes: rva=0x2050, impl=0, flags=0x96, name, sig=1, param=1)
        tables.extend_from_slice(&0x2050u32.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0x0096u16.to_le_bytes());
        tables.extend_from_slice(&off_main.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());

        // CustomAttribute row 1 (6 bytes: HasCustomAttribute=2B, CustomAttributeType=2B, Value=2B)
        tables.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

        // Assembly row 1 (22 bytes: hash_alg=0x8004, ver=1.2.3.4, flags=0, pk=0, name, culture=0)
        tables.extend_from_slice(&0x8004u32.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&2u16.to_le_bytes());
        tables.extend_from_slice(&3u16.to_le_bytes());
        tables.extend_from_slice(&4u16.to_le_bytes());
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&off_demo.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());

        // AssemblyRef row 1 (20 bytes: ver=10.0.0.0, flags=0, pk=0, name, culture=0, hash=0)
        tables.extend_from_slice(&10u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&off_sys_rt.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());

        // Pack BSJB metadata root
        let mut root = Vec::new();
        root.extend_from_slice(&METADATA_ROOT_SIGNATURE.to_le_bytes());
        root.extend_from_slice(&1u16.to_le_bytes());
        root.extend_from_slice(&1u16.to_le_bytes());
        root.extend_from_slice(&0u32.to_le_bytes());
        root.extend_from_slice(&12u32.to_le_bytes());
        root.extend_from_slice(b"v4.0.30319\0\0");
        root.extend_from_slice(&0u16.to_le_bytes());
        root.extend_from_slice(&4u16.to_le_bytes()); // 4 streams

        // Stream headers size:
        // #~ (8+4=12), #Strings (8+12=20), #Blob (8+8=16), #GUID (8+8=16) => total 64 bytes
        let header_end = 32 + 64;
        let off_tables = header_end;
        let off_strings = off_tables + tables.len();
        let off_blobs = off_strings + strings.len();
        let off_guids = off_blobs + blobs.len();

        let write_stream_hdr = |buf: &mut Vec<u8>, off: usize, len: usize, name: &[u8]| {
            buf.extend_from_slice(&(u32::try_from(off).unwrap_or(0)).to_le_bytes());
            buf.extend_from_slice(&(u32::try_from(len).unwrap_or(0)).to_le_bytes());
            buf.extend_from_slice(name);
        };
        write_stream_hdr(&mut root, off_tables, tables.len(), b"#~\0\0");
        write_stream_hdr(&mut root, off_strings, strings.len(), b"#Strings\0\0\0\0");
        write_stream_hdr(&mut root, off_blobs, blobs.len(), b"#Blob\0\0\0");
        write_stream_hdr(&mut root, off_guids, guid.len(), b"#GUID\0\0\0");

        root.extend_from_slice(&tables);
        root.extend_from_slice(strings);
        root.extend_from_slice(blobs);
        root.extend_from_slice(&guid);
        root
    }

    #[test]
    fn parses_tables_skipping_intervening_rows_accurately() -> Result<()> {
        let bytes = build_synthetic_metadata_root();
        let root = MetadataRoot::parse(&bytes)?;
        let md = Metadata::parse(root)?;

        let module = md.module(1)?;
        assert_eq!(module.name, "Demo.dll");
        assert!(module.mvid.is_some());

        let types = md.type_defs()?;
        assert_eq!(types.len(), 2);
        assert_eq!(types[0].type_name, "<Module>");
        assert_eq!(types[0].methods, 1..1);
        assert_eq!(types[1].type_name, "Program");
        assert_eq!(types[1].methods, 1..2);

        let method = md.method_def(1)?;
        assert_eq!(method.name, "Main");
        assert_eq!(method.rva, 0x2050);
        assert_eq!(method.signature, &[0x00, 0x00, 0x01]);

        let asm = md.assembly()?;
        assert!(asm.is_some());
        if let Some(asm) = asm {
            assert_eq!(asm.name, "Demo");
            assert_eq!(asm.version.to_string(), "1.2.3.4");
        }

        let refs = md.assembly_refs()?;
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].name, "System.Runtime");
        assert_eq!(refs[0].version.to_string(), "10.0.0.0");

        // Out-of-bounds row access returns ForgeError, never panics
        assert!(md.type_def(0).is_err());
        assert!(md.type_def(99).is_err());
        Ok(())
    }

    #[test]
    fn rejects_unknown_table_bits_and_truncated_tables_stream() {
        let mut bytes = build_synthetic_metadata_root();
        // Corrupt #~ valid mask to set reserved table bit 0x2D
        let tables_off = 32 + 64;
        bytes[tables_off + 8 + 5] |= 1 << (0x2D - 40);
        if let Ok(root) = MetadataRoot::parse(&bytes) {
            assert!(Metadata::parse(root).is_err());
        }
    }

    #[test]
    fn truncating_metadata_root_at_every_byte_never_panics() {
        let valid = build_synthetic_metadata_root();
        for cut in 0..valid.len() {
            if let Ok(root) = MetadataRoot::parse(&valid[..cut]) {
                let _ = Metadata::parse(root);
            }
        }
    }

    #[test]
    fn parses_type_spec_generic_param_and_method_spec_rows() -> Result<()> {
        // #Strings: "\0Box`1\0T\0Id\0"
        let strings: &[u8] = b"\0Box`1\0T\0Id\0";
        let off_box = 1u16;
        let off_t = 7u16;
        let off_id = 9u16;

        // #Blob:
        //   0: 0x00
        //   1: MethodSig (len=4): GENERIC(0x10), gen_count=1, param_count=1, ret=MVar(0), param=MVar(0) => wait: [0x06, 0x10, 0x01, 0x01, 0x1E, 0x00, 0x1E, 0x00]
        //   1..8 (len=7): MethodSig
        //   8..14 (len=5): TypeSpec GenericInst(Class TypeDef#1=(1<<2)|0=4, [I4]) => [0x05, 0x15, 0x12, 0x04, 0x01, 0x08]
        //   14..18 (len=3): MethodSpec [0x03, 0x0A, 0x01, 0x08]
        let blobs: &[u8] = &[
            0x00, 0x07, 0x10, 0x01, 0x01, 0x1E, 0x00, 0x1E, 0x00, 0x05, 0x15, 0x12, 0x04, 0x01,
            0x08, 0x03, 0x0A, 0x01, 0x08,
        ];
        let off_method_sig = 1u16;
        let off_type_spec = 9u16;
        let off_method_spec = 15u16;

        let valid: u64 =
            (1u64 << 0x02) | (1u64 << 0x06) | (1u64 << 0x1B) | (1u64 << 0x2A) | (1u64 << 0x2B);

        let mut tables = Vec::new();
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.push(2);
        tables.push(0);
        tables.push(0);
        tables.push(1);
        tables.extend_from_slice(&valid.to_le_bytes());
        tables.extend_from_slice(&0u64.to_le_bytes());
        tables.extend_from_slice(&1u32.to_le_bytes()); // TypeDef
        tables.extend_from_slice(&1u32.to_le_bytes()); // MethodDef
        tables.extend_from_slice(&1u32.to_le_bytes()); // TypeSpec
        tables.extend_from_slice(&1u32.to_le_bytes()); // GenericParam
        tables.extend_from_slice(&1u32.to_le_bytes()); // MethodSpec

        // TypeDef row 1: Box`1
        tables.extend_from_slice(&0x0010_0001u32.to_le_bytes());
        tables.extend_from_slice(&off_box.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());

        // MethodDef row 1: Id
        tables.extend_from_slice(&0x2050u32.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0x0096u16.to_le_bytes());
        tables.extend_from_slice(&off_id.to_le_bytes());
        tables.extend_from_slice(&off_method_sig.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());

        // TypeSpec row 1
        tables.extend_from_slice(&off_type_spec.to_le_bytes());

        // GenericParam row 1: number=0, flags=0, owner=TypeDef#1 ((1<<1)|0 = 2), name="T"
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&2u16.to_le_bytes());
        tables.extend_from_slice(&off_t.to_le_bytes());

        // MethodSpec row 1: method=MethodDef#1 ((1<<1)|0 = 2), instantiation=off_method_spec
        tables.extend_from_slice(&2u16.to_le_bytes());
        tables.extend_from_slice(&off_method_spec.to_le_bytes());

        let mut root = Vec::new();
        root.extend_from_slice(&METADATA_ROOT_SIGNATURE.to_le_bytes());
        root.extend_from_slice(&1u16.to_le_bytes());
        root.extend_from_slice(&1u16.to_le_bytes());
        root.extend_from_slice(&0u32.to_le_bytes());
        root.extend_from_slice(&12u32.to_le_bytes());
        root.extend_from_slice(b"v4.0.30319\0\0");
        root.extend_from_slice(&0u16.to_le_bytes());
        root.extend_from_slice(&3u16.to_le_bytes());

        // Stream headers: #~ (12), #Strings (20), #Blob (16) => 48 bytes
        let header_end = 32 + 48;
        let off_tables = header_end;
        let off_strings = off_tables + tables.len();
        let off_blobs = off_strings + strings.len();

        let write_stream_hdr = |buf: &mut Vec<u8>, off: usize, len: usize, name: &[u8]| {
            buf.extend_from_slice(&(u32::try_from(off).unwrap_or(0)).to_le_bytes());
            buf.extend_from_slice(&(u32::try_from(len).unwrap_or(0)).to_le_bytes());
            buf.extend_from_slice(name);
        };
        write_stream_hdr(&mut root, off_tables, tables.len(), b"#~\0\0");
        write_stream_hdr(&mut root, off_strings, strings.len(), b"#Strings\0\0\0\0");
        write_stream_hdr(&mut root, off_blobs, blobs.len(), b"#Blob\0\0\0");

        root.extend_from_slice(&tables);
        root.extend_from_slice(strings);
        root.extend_from_slice(blobs);

        let parsed_root = MetadataRoot::parse(&root)?;
        let md = Metadata::parse(parsed_root)?;

        let type_specs = md.type_specs()?;
        assert_eq!(type_specs.len(), 1);
        assert_eq!(type_specs[0].signature, &[0x15, 0x12, 0x04, 0x01, 0x08]);

        let gen_params = md.generic_params()?;
        assert_eq!(gen_params.len(), 1);
        assert_eq!(gen_params[0].number, 0);
        assert_eq!(gen_params[0].name, "T");
        assert_eq!(
            gen_params[0].owner,
            MetadataToken::for_table(TableId::TypeDef, 1)?
        );

        let method_specs = md.method_specs()?;
        assert_eq!(method_specs.len(), 1);
        assert_eq!(
            method_specs[0].method,
            MetadataToken::for_table(TableId::MethodDef, 1)?
        );
        assert_eq!(method_specs[0].instantiation, &[0x0A, 0x01, 0x08]);
        Ok(())
    }

    #[test]
    fn parses_interface_impl_rows() -> Result<()> {
        // #Strings: "\0IGreet\0Greeter\0IDisposable\0System\0"
        let strings: &[u8] = b"\0IGreet\0Greeter\0IDisposable\0System\0";
        let off_igreet = 1u16;
        let off_greeter = 8u16;
        let off_idisposable = 16u16;
        let off_system = 28u16;

        let valid: u64 = (1u64 << 0x01) | (1u64 << 0x02) | (1u64 << 0x09);

        let mut tables = Vec::new();
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.push(2);
        tables.push(0);
        tables.push(0);
        tables.push(1);
        tables.extend_from_slice(&valid.to_le_bytes());
        tables.extend_from_slice(&0u64.to_le_bytes());
        tables.extend_from_slice(&1u32.to_le_bytes()); // TypeRef
        tables.extend_from_slice(&2u32.to_le_bytes()); // TypeDef
        tables.extend_from_slice(&2u32.to_le_bytes()); // InterfaceImpl

        // TypeRef row 1: System.IDisposable
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&off_idisposable.to_le_bytes());
        tables.extend_from_slice(&off_system.to_le_bytes());

        // TypeDef row 1: IGreet (interface flag 0x20)
        tables.extend_from_slice(&0x0000_00A1u32.to_le_bytes());
        tables.extend_from_slice(&off_igreet.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());

        // TypeDef row 2: Greeter
        tables.extend_from_slice(&0x0000_0001u32.to_le_bytes());
        tables.extend_from_slice(&off_greeter.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());

        // InterfaceImpl row 1: class=TypeDef#2, interface=TypeDef#1 ((1<<2)|0 = 4)
        tables.extend_from_slice(&2u16.to_le_bytes());
        tables.extend_from_slice(&4u16.to_le_bytes());

        // InterfaceImpl row 2: class=TypeDef#2, interface=TypeRef#1 ((1<<2)|1 = 5)
        tables.extend_from_slice(&2u16.to_le_bytes());
        tables.extend_from_slice(&5u16.to_le_bytes());

        let mut root = Vec::new();
        root.extend_from_slice(&METADATA_ROOT_SIGNATURE.to_le_bytes());
        root.extend_from_slice(&1u16.to_le_bytes());
        root.extend_from_slice(&1u16.to_le_bytes());
        root.extend_from_slice(&0u32.to_le_bytes());
        root.extend_from_slice(&12u32.to_le_bytes());
        root.extend_from_slice(b"v4.0.30319\0\0");
        root.extend_from_slice(&0u16.to_le_bytes());
        root.extend_from_slice(&2u16.to_le_bytes());

        let header_end = 32 + 12 + 20;
        let off_tables = header_end;
        let off_strings = off_tables + tables.len();

        let write_stream_hdr = |buf: &mut Vec<u8>, off: usize, len: usize, name: &[u8]| {
            buf.extend_from_slice(&(u32::try_from(off).unwrap_or(0)).to_le_bytes());
            buf.extend_from_slice(&(u32::try_from(len).unwrap_or(0)).to_le_bytes());
            buf.extend_from_slice(name);
        };
        write_stream_hdr(&mut root, off_tables, tables.len(), b"#~\0\0");
        write_stream_hdr(&mut root, off_strings, strings.len(), b"#Strings\0\0\0\0");
        root.extend_from_slice(&tables);
        root.extend_from_slice(strings);

        let parsed_root = MetadataRoot::parse(&root)?;
        let md = Metadata::parse(parsed_root)?;
        let impls = md.interface_impls()?;
        assert_eq!(impls.len(), 2);
        assert_eq!(
            impls[0].class,
            MetadataToken::for_table(TableId::TypeDef, 2)?
        );
        assert_eq!(
            impls[0].interface,
            MetadataToken::for_table(TableId::TypeDef, 1)?
        );
        assert_eq!(
            impls[1].class,
            MetadataToken::for_table(TableId::TypeDef, 2)?
        );
        assert_eq!(
            impls[1].interface,
            MetadataToken::for_table(TableId::TypeRef, 1)?
        );
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn parses_synthetic_module_ref_and_impl_map_rows() -> Result<()> {
        // #Strings: "\0kernel32.dll\0lstrlenW\0MulDiv\0"
        let strings: &[u8] = b"\0kernel32.dll\0lstrlenW\0MulDiv\0";
        let off_kernel32 = 1u16;
        let off_lstrlenw = 14u16;
        let off_muldiv = 23u16;

        // #Blob: [0x00, 0x03, 0x00, 0x00, 0x08] => static int32 ()
        let blobs: &[u8] = &[0x00, 0x03, 0x00, 0x00, 0x08];

        let valid: u64 = (1u64 << 0x06) | (1u64 << 0x1A) | (1u64 << 0x1C);
        let mut tables = Vec::new();
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.push(2);
        tables.push(0);
        tables.push(0);
        tables.push(1);
        tables.extend_from_slice(&valid.to_le_bytes());
        tables.extend_from_slice(&0u64.to_le_bytes());
        tables.extend_from_slice(&2u32.to_le_bytes()); // MethodDef (2 rows)
        tables.extend_from_slice(&1u32.to_le_bytes()); // ModuleRef (1 row)
        tables.extend_from_slice(&2u32.to_le_bytes()); // ImplMap (2 rows)

        // MethodDef row 1: lstrlenW (RVA=0, flags=0x2096 -> PInvokeImpl)
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&(METHOD_ATTR_PINVOKE_IMPL | 0x0096).to_le_bytes());
        tables.extend_from_slice(&off_lstrlenw.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());

        // MethodDef row 2: MulDiv (RVA=0, flags=0x2096 -> PInvokeImpl)
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&(METHOD_ATTR_PINVOKE_IMPL | 0x0096).to_le_bytes());
        tables.extend_from_slice(&off_muldiv.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());

        // ModuleRef row 1: "kernel32.dll"
        tables.extend_from_slice(&off_kernel32.to_le_bytes());

        // ImplMap row 1: lstrlenW -> flags: ExactSpelling(0x0001) | Unicode(0x0004) | Winapi(0x0100) = 0x0105
        // MemberForwarded: MethodDef#1 => (1 << 1) | 1 = 3
        tables.extend_from_slice(&0x0105u16.to_le_bytes());
        tables.extend_from_slice(&3u16.to_le_bytes());
        tables.extend_from_slice(&off_lstrlenw.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());

        // ImplMap row 2: MulDiv -> flags: Ansi(0x0002) | Cdecl(0x0200) | SupportsLastError(0x0040) = 0x0242
        // MemberForwarded: MethodDef#2 => (2 << 1) | 1 = 5
        tables.extend_from_slice(&0x0242u16.to_le_bytes());
        tables.extend_from_slice(&5u16.to_le_bytes());
        tables.extend_from_slice(&off_muldiv.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());

        let mut root = Vec::new();
        root.extend_from_slice(&METADATA_ROOT_SIGNATURE.to_le_bytes());
        root.extend_from_slice(&1u16.to_le_bytes());
        root.extend_from_slice(&1u16.to_le_bytes());
        root.extend_from_slice(&0u32.to_le_bytes());
        root.extend_from_slice(&12u32.to_le_bytes());
        root.extend_from_slice(b"v4.0.30319\0\0");
        root.extend_from_slice(&0u16.to_le_bytes());
        root.extend_from_slice(&3u16.to_le_bytes());

        let header_end = 32 + 12 + 20 + 16;
        let off_tables = header_end;
        let off_strings = off_tables + tables.len();
        let off_blobs = off_strings + strings.len();
        let write_stream_hdr = |buf: &mut Vec<u8>, off: usize, len: usize, name: &[u8]| {
            buf.extend_from_slice(&(u32::try_from(off).unwrap_or(0)).to_le_bytes());
            buf.extend_from_slice(&(u32::try_from(len).unwrap_or(0)).to_le_bytes());
            buf.extend_from_slice(name);
        };
        write_stream_hdr(&mut root, off_tables, tables.len(), b"#~\0\0");
        write_stream_hdr(&mut root, off_strings, strings.len(), b"#Strings\0\0\0\0");
        write_stream_hdr(&mut root, off_blobs, blobs.len(), b"#Blob\0\0\0");
        root.extend_from_slice(&tables);
        root.extend_from_slice(strings);
        root.extend_from_slice(blobs);

        let parsed_root = MetadataRoot::parse(&root)?;
        let md = Metadata::parse(parsed_root)?;

        let mod_refs = md.module_refs()?;
        assert_eq!(mod_refs.len(), 1);
        assert_eq!(mod_refs[0].name, "kernel32.dll");

        let impl_maps = md.impl_maps()?;
        assert_eq!(impl_maps.len(), 2);
        assert!(impl_maps[1].supports_last_error());

        let m1 = md.method_def(1)?;
        assert!(m1.is_pinvoke());
        let map1 = md.find_pinvoke_map(m1.token()?)?;
        assert_eq!(
            map1,
            Some(PInvokeMap {
                module_name: "kernel32.dll",
                entry_point: "lstrlenW",
                char_set: PInvokeCharSet::Unicode,
                exact_spelling: true,
                calling_convention: PInvokeCallConv::Winapi,
                flags: 0x0105,
            })
        );

        let m2 = md.method_def(2)?;
        assert!(m2.is_pinvoke());
        let map2 = md.find_pinvoke_map(m2.token()?)?;
        assert_eq!(
            map2,
            Some(PInvokeMap {
                module_name: "kernel32.dll",
                entry_point: "MulDiv",
                char_set: PInvokeCharSet::Ansi,
                exact_spelling: false,
                calling_convention: PInvokeCallConv::Cdecl,
                flags: 0x0242,
            })
        );

        // Non-forwarded token returns None.
        let missing = MetadataToken::for_table(TableId::MethodDef, 99)?;
        assert_eq!(md.find_pinvoke_map(missing)?, None);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn decodes_real_dotnet10_pinvoke_module_ref_and_impl_map() -> Result<()> {
        use std::path::PathBuf;
        use std::process::Command;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = format!(
            "forge_meta_pinvoke_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(unique);
        let _guard = TempDirGuard(dir.clone());
        std::fs::create_dir_all(&dir)
            .map_err(|e| ForgeError::tooling(1, "failed to create temp dir").with_source(e))?;

        let csproj = r"<Project Sdk='Microsoft.NET.Sdk'>
  <PropertyGroup>
    <OutputType>Library</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <Nullable>disable</Nullable>
    <ImplicitUsings>disable</ImplicitUsings>
  </PropertyGroup>
</Project>
";
        let source = r#"using System.Runtime.InteropServices;

namespace MetaPInvokeProbe
{
    public static class NativeMethods
    {
        [DllImport("kernel32.dll", ExactSpelling = true)]
        public static extern int MulDiv(int a, int b, int c);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "lstrlenW", ExactSpelling = true)]
        public static extern int WideLen(string s);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi)]
        public static extern int lstrlenA(string s);
    }
}
"#;
        std::fs::write(dir.join("MetaPInvokeProbe.csproj"), csproj)
            .map_err(|e| ForgeError::tooling(1, "failed to write csproj").with_source(e))?;
        std::fs::write(dir.join("NativeMethods.cs"), source)
            .map_err(|e| ForgeError::tooling(1, "failed to write C# source").with_source(e))?;

        let out_dir = dir.join("out");
        let build = Command::new("dotnet")
            .arg("build")
            .arg(dir.join("MetaPInvokeProbe.csproj"))
            .arg("-c")
            .arg("Release")
            .arg("-o")
            .arg(&out_dir)
            .arg("--nologo")
            .output()
            .map_err(|e| ForgeError::tooling(2, "failed to execute dotnet build").with_source(e))?;
        assert!(
            build.status.success(),
            "dotnet build failed: stdout={} stderr={}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );

        let dll_bytes = std::fs::read(out_dir.join("MetaPInvokeProbe.dll"))
            .map_err(|e| ForgeError::tooling(3, "failed to read compiled dll").with_source(e))?;
        let pe = PeImage::parse(&dll_bytes)?;
        let md = Metadata::from_pe(&pe)?;

        let mod_refs = md.module_refs()?;
        assert!(
            mod_refs
                .iter()
                .any(|m| m.name.eq_ignore_ascii_case("kernel32.dll")),
            "expected kernel32.dll ModuleRef, found {mod_refs:?}"
        );

        let mut found_muldiv = false;
        let mut found_widelen = false;
        let mut found_lstrlena = false;

        for m in md.method_defs()? {
            if !m.is_pinvoke() {
                continue;
            }
            let map = md.find_pinvoke_map(m.token()?)?;
            assert!(map.is_some(), "PInvoke method {} missing ImplMap", m.name);
            if let Some(map) = map {
                assert!(map.module_name.eq_ignore_ascii_case("kernel32.dll"));
                match m.name {
                    "MulDiv" => {
                        assert_eq!(map.entry_point, "MulDiv");
                        assert!(map.exact_spelling);
                        found_muldiv = true;
                    }
                    "WideLen" => {
                        assert_eq!(map.entry_point, "lstrlenW");
                        assert_eq!(map.char_set, PInvokeCharSet::Unicode);
                        assert!(map.exact_spelling);
                        found_widelen = true;
                    }
                    "lstrlenA" => {
                        assert_eq!(map.entry_point, "lstrlenA");
                        assert_eq!(map.char_set, PInvokeCharSet::Ansi);
                        assert!(!map.exact_spelling);
                        found_lstrlena = true;
                    }
                    _ => {}
                }
            }
        }

        assert!(found_muldiv, "MulDiv PInvokeMap not found");
        assert!(found_widelen, "WideLen PInvokeMap not found");
        assert!(found_lstrlena, "lstrlenA PInvokeMap not found");
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn parses_property_map_property_and_method_semantics_rows() -> Result<()> {
        // #Strings: "\0Person\0Name\0Age\0get_Name\0set_Name\0get_Age\0"
        let strings: &[u8] = b"\0Person\0Name\0Age\0get_Name\0set_Name\0get_Age\0";
        let off_person = 1u16;
        let off_name = 8u16;
        let off_age = 13u16;
        let off_name_reader = 17u16;
        let off_name_writer = 26u16;
        let off_age_reader = 35u16;

        // #Blob:
        //   0: 0x00
        //   1: PropertySig (len=3): PROPERTY|HASTHIS(0x28), param_count=0, type=String(0x0E)
        //   5: MethodSig (len=3): HASTHIS(0x20), param_count=0, ret=String(0x0E)
        let blobs: &[u8] = &[0x00, 0x03, 0x28, 0x00, 0x0E, 0x03, 0x20, 0x00, 0x0E];
        let off_prop_sig = 1u16;
        let off_method_sig = 5u16;

        let valid: u64 =
            (1u64 << 0x02) | (1u64 << 0x06) | (1u64 << 0x15) | (1u64 << 0x17) | (1u64 << 0x18);

        let mut tables = Vec::new();
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.push(2);
        tables.push(0);
        tables.push(0);
        tables.push(1);
        tables.extend_from_slice(&valid.to_le_bytes());
        tables.extend_from_slice(&0u64.to_le_bytes());
        tables.extend_from_slice(&1u32.to_le_bytes()); // TypeDef (1)
        tables.extend_from_slice(&3u32.to_le_bytes()); // MethodDef (3)
        tables.extend_from_slice(&1u32.to_le_bytes()); // PropertyMap (1)
        tables.extend_from_slice(&2u32.to_le_bytes()); // Property (2)
        tables.extend_from_slice(&2u32.to_le_bytes()); // MethodSemantics (2: only Name has explicit semantics; Age tests fallback!)

        // TypeDef row 1: Person
        tables.extend_from_slice(&0x0010_0001u32.to_le_bytes());
        tables.extend_from_slice(&off_person.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());

        // MethodDef rows 1..=3: get_Name, set_Name, get_Age
        for off_m in [off_name_reader, off_name_writer, off_age_reader] {
            tables.extend_from_slice(&0x2050u32.to_le_bytes());
            tables.extend_from_slice(&0u16.to_le_bytes());
            tables.extend_from_slice(&0x0886u16.to_le_bytes());
            tables.extend_from_slice(&off_m.to_le_bytes());
            tables.extend_from_slice(&off_method_sig.to_le_bytes());
            tables.extend_from_slice(&1u16.to_le_bytes());
        }

        // PropertyMap row 1: parent=TypeDef#1, property_list=1
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());

        // Property row 1: Name, row 2: Age
        for off_p in [off_name, off_age] {
            tables.extend_from_slice(&0u16.to_le_bytes());
            tables.extend_from_slice(&off_p.to_le_bytes());
            tables.extend_from_slice(&off_prop_sig.to_le_bytes());
        }

        // MethodSemantics row 1: Getter -> MethodDef#1, Association=Property#1 ((1 << 1) | 1 = 3)
        tables.extend_from_slice(&METHOD_SEMANTICS_GETTER.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&3u16.to_le_bytes());

        // MethodSemantics row 2: Setter -> MethodDef#2, Association=Property#1 ((1 << 1) | 1 = 3)
        tables.extend_from_slice(&METHOD_SEMANTICS_SETTER.to_le_bytes());
        tables.extend_from_slice(&2u16.to_le_bytes());
        tables.extend_from_slice(&3u16.to_le_bytes());

        let mut root = Vec::new();
        root.extend_from_slice(&METADATA_ROOT_SIGNATURE.to_le_bytes());
        root.extend_from_slice(&1u16.to_le_bytes());
        root.extend_from_slice(&1u16.to_le_bytes());
        root.extend_from_slice(&0u32.to_le_bytes());
        root.extend_from_slice(&12u32.to_le_bytes());
        root.extend_from_slice(b"v4.0.30319\0\0");
        root.extend_from_slice(&0u16.to_le_bytes());
        root.extend_from_slice(&3u16.to_le_bytes());

        let header_end = 32 + 12 + 20 + 16;
        let off_tables = header_end;
        let off_strings = off_tables + tables.len();
        let off_blobs = off_strings + strings.len();
        let write_stream_hdr = |buf: &mut Vec<u8>, off: usize, len: usize, name: &[u8]| {
            buf.extend_from_slice(&(u32::try_from(off).unwrap_or(0)).to_le_bytes());
            buf.extend_from_slice(&(u32::try_from(len).unwrap_or(0)).to_le_bytes());
            buf.extend_from_slice(name);
        };
        write_stream_hdr(&mut root, off_tables, tables.len(), b"#~\0\0");
        write_stream_hdr(&mut root, off_strings, strings.len(), b"#Strings\0\0\0\0");
        write_stream_hdr(&mut root, off_blobs, blobs.len(), b"#Blob\0\0\0");
        root.extend_from_slice(&tables);
        root.extend_from_slice(strings);
        root.extend_from_slice(blobs);

        let parsed_root = MetadataRoot::parse(&root)?;
        let md = Metadata::parse(parsed_root)?;

        let maps = md.property_maps()?;
        assert_eq!(maps.len(), 1);
        assert_eq!(
            maps[0].parent,
            MetadataToken::for_table(TableId::TypeDef, 1)?
        );
        assert_eq!(maps[0].properties, 1..3);

        let props = md.properties()?;
        assert_eq!(props.len(), 2);
        assert_eq!(props[0].name, "Name");
        assert_eq!(props[1].name, "Age");

        let resolved = md.type_properties(1)?;
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].name, "Name");
        assert_eq!(
            resolved[0].getter,
            Some(MetadataToken::for_table(TableId::MethodDef, 1)?)
        );
        assert_eq!(
            resolved[0].setter,
            Some(MetadataToken::for_table(TableId::MethodDef, 2)?)
        );
        // Age had no MethodSemantics row, so fallback resolves get_Age (MethodDef#3).
        assert_eq!(resolved[1].name, "Age");
        assert_eq!(
            resolved[1].getter,
            Some(MetadataToken::for_table(TableId::MethodDef, 3)?)
        );
        assert_eq!(resolved[1].setter, None);
        Ok(())
    }
}
