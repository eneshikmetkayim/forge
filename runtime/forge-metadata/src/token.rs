//! Metadata tokens, table identifiers (`0x00..=0x37`), coded index decoders, and
//! `ECMA-335` II.23.2 compressed unsigned integers.

use core::fmt;

use forge_foundation::{ForgeError, Result};

/// High byte of a `#US` user string token (`0x70`).
pub const USER_STRING_TABLE_ID: u8 = 0x70;

/// Bit shift separating the 8-bit assembly index from the 16-bit local row index inside a
/// multi-assembly scoped [`MetadataToken`].
pub const SCOPED_ASSEMBLY_SHIFT: u32 = 16;

/// Mask extracting the 16-bit local row index inside a multi-assembly scoped [`MetadataToken`].
pub const SCOPED_ROW_MASK: u32 = 0x0000_FFFF;

/// Maximum 24-bit row index encodable in a [`MetadataToken`].
const MAX_ROW_INDEX: u32 = 0x00FF_FFFF;

/// Encodes an `(assembly_index, local_token)` pair into a globally unique [`MetadataToken`].
///
/// For `assembly_index == 0` (the entry assembly) or a null token (`row_index == 0`),
/// `local_token` is returned unchanged so single-assembly tokens retain their full 24-bit
/// row space.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `assembly_index` exceeds `255` or if a non-entry assembly's
/// row index exceeds `65_535`.
pub fn scope_token(assembly_index: usize, local_token: MetadataToken) -> Result<MetadataToken> {
    if assembly_index == 0 || local_token.is_null() {
        return Ok(local_token);
    }
    let asm_u32 = u32::try_from(assembly_index).map_err(|_| {
        ForgeError::metadata(208, "assembly index exceeds 8-bit scoped token limit")
    })?;
    if asm_u32 > 0xFF {
        return Err(ForgeError::metadata(
            208,
            format!("assembly index {assembly_index} exceeds maximum supported assemblies (255)"),
        ));
    }
    let local_row = local_token.row_index();
    if local_row > SCOPED_ROW_MASK {
        return Err(ForgeError::metadata(
            208,
            format!(
                "row index {local_row} in sibling assembly #{assembly_index} exceeds 16-bit scoped token limit"
            ),
        ));
    }
    let scoped_row = (asm_u32 << SCOPED_ASSEMBLY_SHIFT) | local_row;
    MetadataToken::new(local_token.table_id(), scoped_row)
}

/// Decodes a globally unique [`MetadataToken`] back into `(assembly_index, local_token)`.
///
/// When `assembly_count <= 1`, always returns `(0, token)` so single-assembly 24-bit row
/// indices remain unrestricted.
pub const fn unscope_token(token: MetadataToken, assembly_count: usize) -> (usize, MetadataToken) {
    if assembly_count <= 1 || token.is_null() {
        return (0, token);
    }
    let row = token.row_index();
    let asm_idx = (row >> SCOPED_ASSEMBLY_SHIFT) as usize;
    if asm_idx == 0 {
        return (0, token);
    }
    let local_row = row & SCOPED_ROW_MASK;
    let decoded_token = (token.raw() & 0xFF00_0000) | local_row;
    (asm_idx, MetadataToken::from_raw(decoded_token))
}

/// Standard `ECMA-335` Partition II and Portable PDB metadata table identifiers (`0x00..=0x37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TableId {
    /// `0x00`: `Module` table.
    Module = 0x00,
    /// `0x01`: `TypeRef` table.
    TypeRef = 0x01,
    /// `0x02`: `TypeDef` table.
    TypeDef = 0x02,
    /// `0x03`: `FieldPtr` table (uncompressed `#-` stream only).
    FieldPtr = 0x03,
    /// `0x04`: `Field` table.
    Field = 0x04,
    /// `0x05`: `MethodPtr` table (uncompressed `#-` stream only).
    MethodPtr = 0x05,
    /// `0x06`: `MethodDef` table.
    MethodDef = 0x06,
    /// `0x07`: `ParamPtr` table (uncompressed `#-` stream only).
    ParamPtr = 0x07,
    /// `0x08`: `Param` table.
    Param = 0x08,
    /// `0x09`: `InterfaceImpl` table.
    InterfaceImpl = 0x09,
    /// `0x0A`: `MemberRef` table.
    MemberRef = 0x0A,
    /// `0x0B`: `Constant` table.
    Constant = 0x0B,
    /// `0x0C`: `CustomAttribute` table.
    CustomAttribute = 0x0C,
    /// `0x0D`: `FieldMarshal` table.
    FieldMarshal = 0x0D,
    /// `0x0E`: `DeclSecurity` table.
    DeclSecurity = 0x0E,
    /// `0x0F`: `ClassLayout` table.
    ClassLayout = 0x0F,
    /// `0x10`: `FieldLayout` table.
    FieldLayout = 0x10,
    /// `0x11`: `StandAloneSig` table.
    StandAloneSig = 0x11,
    /// `0x12`: `EventMap` table.
    EventMap = 0x12,
    /// `0x13`: `EventPtr` table (uncompressed `#-` stream only).
    EventPtr = 0x13,
    /// `0x14`: `Event` table.
    Event = 0x14,
    /// `0x15`: `PropertyMap` table.
    PropertyMap = 0x15,
    /// `0x16`: `PropertyPtr` table (uncompressed `#-` stream only).
    PropertyPtr = 0x16,
    /// `0x17`: `Property` table.
    Property = 0x17,
    /// `0x18`: `MethodSemantics` table.
    MethodSemantics = 0x18,
    /// `0x19`: `MethodImpl` table.
    MethodImpl = 0x19,
    /// `0x1A`: `ModuleRef` table.
    ModuleRef = 0x1A,
    /// `0x1B`: `TypeSpec` table.
    TypeSpec = 0x1B,
    /// `0x1C`: `ImplMap` table.
    ImplMap = 0x1C,
    /// `0x1D`: `FieldRVA` table.
    FieldRva = 0x1D,
    /// `0x1E`: `ENCLog` table (uncompressed `#-` stream only).
    EncLog = 0x1E,
    /// `0x1F`: `ENCMap` table (uncompressed `#-` stream only).
    EncMap = 0x1F,
    /// `0x20`: `Assembly` table.
    Assembly = 0x20,
    /// `0x21`: `AssemblyProcessor` table.
    AssemblyProcessor = 0x21,
    /// `0x22`: `AssemblyOS` table.
    AssemblyOs = 0x22,
    /// `0x23`: `AssemblyRef` table.
    AssemblyRef = 0x23,
    /// `0x24`: `AssemblyRefProcessor` table.
    AssemblyRefProcessor = 0x24,
    /// `0x25`: `AssemblyRefOS` table.
    AssemblyRefOs = 0x25,
    /// `0x26`: `File` table.
    File = 0x26,
    /// `0x27`: `ExportedType` table.
    ExportedType = 0x27,
    /// `0x28`: `ManifestResource` table.
    ManifestResource = 0x28,
    /// `0x29`: `NestedClass` table.
    NestedClass = 0x29,
    /// `0x2A`: `GenericParam` table.
    GenericParam = 0x2A,
    /// `0x2B`: `MethodSpec` table.
    MethodSpec = 0x2B,
    /// `0x2C`: `GenericParamConstraint` table.
    GenericParamConstraint = 0x2C,
    /// `0x30`: Portable PDB `Document` table.
    Document = 0x30,
    /// `0x31`: Portable PDB `MethodDebugInformation` table.
    MethodDebugInformation = 0x31,
    /// `0x32`: Portable PDB `LocalScope` table.
    LocalScope = 0x32,
    /// `0x33`: Portable PDB `LocalVariable` table.
    LocalVariable = 0x33,
    /// `0x34`: Portable PDB `LocalConstant` table.
    LocalConstant = 0x34,
    /// `0x35`: Portable PDB `ImportScope` table.
    ImportScope = 0x35,
    /// `0x36`: Portable PDB `StateMachineMethod` table.
    StateMachineMethod = 0x36,
    /// `0x37`: Portable PDB `CustomDebugInformation` table.
    CustomDebugInformation = 0x37,
}

impl TableId {
    /// Converts a raw byte into a known [`TableId`], returning `None` for reserved or
    /// non-table identifiers.
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Module),
            0x01 => Some(Self::TypeRef),
            0x02 => Some(Self::TypeDef),
            0x03 => Some(Self::FieldPtr),
            0x04 => Some(Self::Field),
            0x05 => Some(Self::MethodPtr),
            0x06 => Some(Self::MethodDef),
            0x07 => Some(Self::ParamPtr),
            0x08 => Some(Self::Param),
            0x09 => Some(Self::InterfaceImpl),
            0x0A => Some(Self::MemberRef),
            0x0B => Some(Self::Constant),
            0x0C => Some(Self::CustomAttribute),
            0x0D => Some(Self::FieldMarshal),
            0x0E => Some(Self::DeclSecurity),
            0x0F => Some(Self::ClassLayout),
            0x10 => Some(Self::FieldLayout),
            0x11 => Some(Self::StandAloneSig),
            0x12 => Some(Self::EventMap),
            0x13 => Some(Self::EventPtr),
            0x14 => Some(Self::Event),
            0x15 => Some(Self::PropertyMap),
            0x16 => Some(Self::PropertyPtr),
            0x17 => Some(Self::Property),
            0x18 => Some(Self::MethodSemantics),
            0x19 => Some(Self::MethodImpl),
            0x1A => Some(Self::ModuleRef),
            0x1B => Some(Self::TypeSpec),
            0x1C => Some(Self::ImplMap),
            0x1D => Some(Self::FieldRva),
            0x1E => Some(Self::EncLog),
            0x1F => Some(Self::EncMap),
            0x20 => Some(Self::Assembly),
            0x21 => Some(Self::AssemblyProcessor),
            0x22 => Some(Self::AssemblyOs),
            0x23 => Some(Self::AssemblyRef),
            0x24 => Some(Self::AssemblyRefProcessor),
            0x25 => Some(Self::AssemblyRefOs),
            0x26 => Some(Self::File),
            0x27 => Some(Self::ExportedType),
            0x28 => Some(Self::ManifestResource),
            0x29 => Some(Self::NestedClass),
            0x2A => Some(Self::GenericParam),
            0x2B => Some(Self::MethodSpec),
            0x2C => Some(Self::GenericParamConstraint),
            0x30 => Some(Self::Document),
            0x31 => Some(Self::MethodDebugInformation),
            0x32 => Some(Self::LocalScope),
            0x33 => Some(Self::LocalVariable),
            0x34 => Some(Self::LocalConstant),
            0x35 => Some(Self::ImportScope),
            0x36 => Some(Self::StateMachineMethod),
            0x37 => Some(Self::CustomDebugInformation),
            _ => None,
        }
    }

    /// Returns the numeric table identifier (`0x00..=0x37`) as a `usize` index.
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// 32-bit `ECMA-335` metadata token combining an 8-bit table/heap identifier and a
/// 24-bit 1-based row index (or `#US` byte offset when `table_id == 0x70`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MetadataToken {
    raw: u32,
}

impl MetadataToken {
    /// Null token (`0x0000_0000`).
    pub const NULL: Self = Self { raw: 0 };

    /// Creates a [`MetadataToken`] from a raw 32-bit integer.
    pub const fn from_raw(raw: u32) -> Self {
        Self { raw }
    }

    /// Creates a [`MetadataToken`] from a `table_id` and 24-bit `row_index`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` exceeds 24 bits (`0x00FF_FFFF`).
    pub fn new(table_id: u8, row_index: u32) -> Result<Self> {
        if row_index > MAX_ROW_INDEX {
            return Err(
                ForgeError::metadata(200, "metadata token row index exceeds 24-bit limit")
                    .with_context(format!("table=0x{table_id:02X}, row={row_index}")),
            );
        }
        Ok(Self {
            raw: (u32::from(table_id) << 24) | row_index,
        })
    }

    /// Creates a [`MetadataToken`] for a typed [`TableId`] and 1-based `row_index`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `row_index` exceeds 24 bits.
    pub fn for_table(table: TableId, row_index: u32) -> Result<Self> {
        Self::new(table as u8, row_index)
    }

    /// Returns the raw 32-bit token value.
    pub const fn raw(self) -> u32 {
        self.raw
    }

    /// Returns the top 8 bits identifying the target metadata table or heap.
    pub const fn table_id(self) -> u8 {
        (self.raw >> 24) as u8
    }

    /// Returns the typed [`TableId`] if the top byte identifies a standard metadata table.
    pub const fn table(self) -> Option<TableId> {
        TableId::from_u8(self.table_id())
    }

    /// Returns the lower 24 bits (`1`-based row index, or byte offset for `#US` tokens).
    pub const fn row_index(self) -> u32 {
        self.raw & MAX_ROW_INDEX
    }

    /// Returns `true` if `row_index == 0` (null/absent reference).
    pub const fn is_null(self) -> bool {
        self.row_index() == 0
    }

    /// Returns `true` if this token references the `#US` user strings heap (`0x70`).
    pub const fn is_user_string(self) -> bool {
        self.table_id() == USER_STRING_TABLE_ID
    }
}

impl fmt::Display for MetadataToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:08X}", self.raw)
    }
}

/// Decodes an `ECMA-335` II.23.2 compressed unsigned integer from the start of `bytes`,
/// returning `(value, bytes_consumed)`.
///
/// # Errors
///
/// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Metadata`] if `bytes` is
/// truncated or has the invalid prefix `0b111xxxxx`.
pub fn read_compressed_uint(bytes: &[u8]) -> Result<(u32, usize)> {
    let first = *bytes.first().ok_or_else(|| {
        ForgeError::metadata(201, "unexpected end of input reading compressed uint")
    })?;

    if (first & 0x80) == 0 {
        return Ok((u32::from(first), 1));
    }

    if (first & 0xC0) == 0x80 {
        let second = *bytes.get(1).ok_or_else(|| {
            ForgeError::metadata(202, "truncated 2-byte compressed unsigned integer")
        })?;
        let value = (u32::from(first & 0x3F) << 8) | u32::from(second);
        return Ok((value, 2));
    }

    if (first & 0xE0) == 0xC0 {
        let b1 = *bytes.get(1).ok_or_else(|| {
            ForgeError::metadata(203, "truncated 4-byte compressed unsigned integer")
        })?;
        let b2 = *bytes.get(2).ok_or_else(|| {
            ForgeError::metadata(203, "truncated 4-byte compressed unsigned integer")
        })?;
        let b3 = *bytes.get(3).ok_or_else(|| {
            ForgeError::metadata(203, "truncated 4-byte compressed unsigned integer")
        })?;
        let value = (u32::from(first & 0x1F) << 24)
            | (u32::from(b1) << 16)
            | (u32::from(b2) << 8)
            | u32::from(b3);
        return Ok((value, 4));
    }

    Err(
        ForgeError::metadata(204, "invalid compressed unsigned integer prefix")
            .with_context(format!("first_byte=0x{first:02X}")),
    )
}

/// Decodes a `HasConstant` coded index (`2` tag bits).
pub(crate) fn decode_has_constant(encoded: u32) -> Result<MetadataToken> {
    if encoded == 0 {
        return Ok(MetadataToken::NULL);
    }
    let tag = encoded & 0x03;
    let row = encoded >> 2;
    let table = match tag {
        0 => TableId::Field,
        1 => TableId::Param,
        2 => TableId::Property,
        _ => {
            return Err(
                ForgeError::metadata(205, "invalid HasConstant coded index tag")
                    .with_context(format!("encoded=0x{encoded:08X}, tag={tag}")),
            );
        }
    };
    MetadataToken::for_table(table, row)
}

/// Decodes a `TypeDefOrRef` coded index (`2` tag bits).
pub(crate) fn decode_type_def_or_ref(encoded: u32) -> Result<MetadataToken> {
    if encoded == 0 {
        return Ok(MetadataToken::NULL);
    }
    let tag = encoded & 0x03;
    let row = encoded >> 2;
    let table = match tag {
        0 => TableId::TypeDef,
        1 => TableId::TypeRef,
        2 => TableId::TypeSpec,
        _ => {
            return Err(
                ForgeError::metadata(205, "invalid TypeDefOrRef coded index tag")
                    .with_context(format!("encoded=0x{encoded:08X}, tag={tag}")),
            );
        }
    };
    MetadataToken::for_table(table, row)
}

/// Decodes a `ResolutionScope` coded index (`2` tag bits).
pub(crate) fn decode_resolution_scope(encoded: u32) -> Result<MetadataToken> {
    if encoded == 0 {
        return Ok(MetadataToken::NULL);
    }
    let tag = encoded & 0x03;
    let row = encoded >> 2;
    let table = match tag {
        0 => TableId::Module,
        1 => TableId::ModuleRef,
        2 => TableId::AssemblyRef,
        3 => TableId::TypeRef,
        _ => unreachable!(),
    };
    MetadataToken::for_table(table, row)
}

/// Decodes a `MemberRefParent` coded index (`3` tag bits).
pub(crate) fn decode_member_ref_parent(encoded: u32) -> Result<MetadataToken> {
    if encoded == 0 {
        return Ok(MetadataToken::NULL);
    }
    let tag = encoded & 0x07;
    let row = encoded >> 3;
    let table = match tag {
        0 => TableId::TypeDef,
        1 => TableId::TypeRef,
        2 => TableId::ModuleRef,
        3 => TableId::MethodDef,
        4 => TableId::TypeSpec,
        _ => {
            return Err(
                ForgeError::metadata(206, "invalid MemberRefParent coded index tag")
                    .with_context(format!("encoded=0x{encoded:08X}, tag={tag}")),
            );
        }
    };
    MetadataToken::for_table(table, row)
}

/// Decodes a `TypeOrMethodDef` coded index (`1` tag bit).
pub(crate) fn decode_type_or_method_def(encoded: u32) -> Result<MetadataToken> {
    if encoded == 0 {
        return Ok(MetadataToken::NULL);
    }
    let tag = encoded & 0x01;
    let row = encoded >> 1;
    let table = match tag {
        0 => TableId::TypeDef,
        1 => TableId::MethodDef,
        _ => unreachable!(),
    };
    MetadataToken::for_table(table, row)
}

/// Decodes a `MethodDefOrRef` coded index (`1` tag bit).
pub(crate) fn decode_method_def_or_ref(encoded: u32) -> Result<MetadataToken> {
    if encoded == 0 {
        return Ok(MetadataToken::NULL);
    }
    let tag = encoded & 0x01;
    let row = encoded >> 1;
    let table = match tag {
        0 => TableId::MethodDef,
        1 => TableId::MemberRef,
        _ => unreachable!(),
    };
    MetadataToken::for_table(table, row)
}

/// Decodes a `MemberForwarded` coded index (`1` tag bit: `0 => Field`, `1 => MethodDef`).
pub(crate) fn decode_member_forwarded(encoded: u32) -> Result<MetadataToken> {
    if encoded == 0 {
        return Ok(MetadataToken::NULL);
    }
    let tag = encoded & 0x01;
    let row = encoded >> 1;
    let table = match tag {
        0 => TableId::Field,
        1 => TableId::MethodDef,
        _ => unreachable!(),
    };
    MetadataToken::for_table(table, row)
}

/// Decodes a `HasSemantics` coded index (`1` tag bit: `0 => Event`, `1 => Property`).
pub(crate) fn decode_has_semantics(encoded: u32) -> Result<MetadataToken> {
    if encoded == 0 {
        return Ok(MetadataToken::NULL);
    }
    let tag = encoded & 0x01;
    let row = encoded >> 1;
    let table = match tag {
        0 => TableId::Event,
        1 => TableId::Property,
        _ => unreachable!(),
    };
    MetadataToken::for_table(table, row)
}

/// Decodes a `HasCustomAttribute` coded index (`5` tag bits, `ECMA-335` II.24.2.6).
pub(crate) fn decode_has_custom_attribute(encoded: u32) -> Result<MetadataToken> {
    if encoded == 0 {
        return Ok(MetadataToken::NULL);
    }
    let tag = encoded & 0x1F;
    let row = encoded >> 5;
    let table = match tag {
        0 => TableId::MethodDef,
        1 => TableId::Field,
        2 => TableId::TypeRef,
        3 => TableId::TypeDef,
        4 => TableId::Param,
        5 => TableId::InterfaceImpl,
        6 => TableId::MemberRef,
        7 => TableId::Module,
        8 => TableId::DeclSecurity,
        9 => TableId::Property,
        10 => TableId::Event,
        11 => TableId::StandAloneSig,
        12 => TableId::ModuleRef,
        13 => TableId::TypeSpec,
        14 => TableId::Assembly,
        15 => TableId::AssemblyRef,
        16 => TableId::File,
        17 => TableId::ExportedType,
        18 => TableId::ManifestResource,
        19 => TableId::GenericParam,
        20 => TableId::GenericParamConstraint,
        21 => TableId::MethodSpec,
        _ => {
            return Err(
                ForgeError::metadata(207, "invalid HasCustomAttribute coded index tag")
                    .with_context(format!("encoded=0x{encoded:08X}, tag={tag}")),
            );
        }
    };
    MetadataToken::for_table(table, row)
}

/// Decodes a `CustomAttributeType` coded index (`3` tag bits, `ECMA-335` II.24.2.6:
/// `2 => MethodDef`, `3 => MemberRef`).
pub(crate) fn decode_custom_attribute_type(encoded: u32) -> Result<MetadataToken> {
    if encoded == 0 {
        return Ok(MetadataToken::NULL);
    }
    let tag = encoded & 0x07;
    let row = encoded >> 3;
    let table = match tag {
        2 => TableId::MethodDef,
        3 => TableId::MemberRef,
        _ => {
            return Err(
                ForgeError::metadata(208, "invalid CustomAttributeType coded index tag")
                    .with_context(format!("encoded=0x{encoded:08X}, tag={tag}")),
            );
        }
    };
    MetadataToken::for_table(table, row)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_uint_decodes_1_2_and_4_byte_forms() -> Result<()> {
        assert_eq!(read_compressed_uint(&[0x03])?, (0x03, 1));
        assert_eq!(read_compressed_uint(&[0x7F])?, (0x7F, 1));
        assert_eq!(read_compressed_uint(&[0x80, 0x80])?, (0x80, 2));
        assert_eq!(read_compressed_uint(&[0xAE, 0x57])?, (0x2E57, 2));
        assert_eq!(read_compressed_uint(&[0xBF, 0xFF])?, (0x3FFF, 2));
        assert_eq!(
            read_compressed_uint(&[0xC0, 0x00, 0x40, 0x00])?,
            (0x4000, 4)
        );
        assert_eq!(
            read_compressed_uint(&[0xDF, 0xFF, 0xFF, 0xFF])?,
            (0x1FFF_FFFF, 4)
        );
        Ok(())
    }

    #[test]
    fn compressed_uint_rejects_invalid_and_truncated() {
        assert!(read_compressed_uint(&[]).is_err());
        assert!(read_compressed_uint(&[0x80]).is_err());
        assert!(read_compressed_uint(&[0xC0, 0x01, 0x02]).is_err());
        assert!(read_compressed_uint(&[0xE0, 0x00, 0x00, 0x00]).is_err());
    }

    #[test]
    fn metadata_token_round_trips() -> Result<()> {
        let token = MetadataToken::for_table(TableId::MethodDef, 7)?;
        assert_eq!(token.raw(), 0x0600_0007);
        assert_eq!(token.table_id(), 0x06);
        assert_eq!(token.table(), Some(TableId::MethodDef));
        assert_eq!(token.row_index(), 7);
        assert!(!token.is_null());
        assert_eq!(token.to_string(), "0x06000007");
        assert!(MetadataToken::new(0x06, 0x0100_0000).is_err());
        Ok(())
    }

    #[test]
    fn custom_attribute_coded_indices_decode_accurately() -> Result<()> {
        // HasCustomAttribute: tag 3 => TypeDef, tag 0 => MethodDef, tag 1 => Field, tag 9 => Property
        assert_eq!(
            decode_has_custom_attribute((4 << 5) | 3)?,
            MetadataToken::for_table(TableId::TypeDef, 4)?
        );
        assert_eq!(
            decode_has_custom_attribute(7 << 5)?,
            MetadataToken::for_table(TableId::MethodDef, 7)?
        );
        assert_eq!(
            decode_has_custom_attribute((2 << 5) | 1)?,
            MetadataToken::for_table(TableId::Field, 2)?
        );
        assert_eq!(
            decode_has_custom_attribute((5 << 5) | 9)?,
            MetadataToken::for_table(TableId::Property, 5)?
        );
        assert!(decode_has_custom_attribute((1 << 5) | 31).is_err());

        // CustomAttributeType: tag 2 => MethodDef, tag 3 => MemberRef
        assert_eq!(
            decode_custom_attribute_type((9 << 3) | 2)?,
            MetadataToken::for_table(TableId::MethodDef, 9)?
        );
        assert_eq!(
            decode_custom_attribute_type((12 << 3) | 3)?,
            MetadataToken::for_table(TableId::MemberRef, 12)?
        );
        assert!(decode_custom_attribute_type((1 << 3) | 1).is_err());
        Ok(())
    }
}
