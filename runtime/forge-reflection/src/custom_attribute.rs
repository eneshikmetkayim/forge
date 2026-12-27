//! `ECMA-335` II.23.3 `CustomAttribute` binary `#Blob` decoder.

use forge_cts::{TypeTable, resolve_type_ref_qualified_name};
use forge_gc::TypeId;
use forge_metadata::{
    CustomAttributeRow, ElementType, Metadata, MetadataToken, MethodSig, TableId,
    read_compressed_uint, scope_token,
};

/// Decoded value of a `CustomAttribute` fixed constructor argument or named argument
/// (`ECMA-335` II.23.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustomAttributeValue {
    /// Null reference value.
    Null,
    /// `System.Boolean`.
    Bool(bool),
    /// `System.Char` (UTF-16 code unit).
    Char(u16),
    /// `System.SByte`.
    I8(i8),
    /// `System.Byte`.
    U8(u8),
    /// `System.Int16`.
    I16(i16),
    /// `System.UInt16`.
    U16(u16),
    /// `System.Int32`.
    I32(i32),
    /// `System.UInt32`.
    U32(u32),
    /// `System.Int64`.
    I64(i64),
    /// `System.UInt64`.
    U64(u64),
    /// `System.Single` raw IEEE-754 bits.
    F32(u32),
    /// `System.Double` raw IEEE-754 bits.
    F64(u64),
    /// `System.String` (`None` encodes `null`).
    String(Option<String>),
    /// `System.Type` serialized type name (`None` encodes `null`).
    TypeName(Option<String>),
    /// Enum value preserving optional enum type name and integer payload.
    Enum {
        /// Fully qualified enum type name when known.
        type_name: Option<String>,
        /// Underlying integer value sign-extended to `i64`.
        raw_value: i64,
    },
    /// Single-dimensional array (`None` encodes `null`).
    Array(Option<Vec<Self>>),
}

/// Decoded `NamedArg` (`FIELD` or `PROPERTY`) in an `ECMA-335` II.23.3 `CustomAttribute` blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomAttributeNamedArg {
    /// `true` for `PROPERTY` (`0x54`), `false` for `FIELD` (`0x53`).
    pub is_property: bool,
    /// Target field or property name.
    pub name: String,
    /// Decoded argument value.
    pub value: CustomAttributeValue,
}

/// Fully decoded `ECMA-335` `CustomAttribute` (`0x0C`) entry attached to a metadata item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReflectedCustomAttribute {
    /// Resolved runtime [`TypeId`] of the attribute class (when defined or built-in).
    pub attribute_type_id: Option<TypeId>,
    /// Fully qualified `.NET` attribute class name (e.g., `"MyApp.RouteAttribute"`).
    pub attribute_type_name: String,
    /// Attribute constructor `MethodDef` token when defined in the loaded assembly.
    pub ctor_token: Option<MetadataToken>,
    /// Decoded fixed positional constructor arguments.
    pub fixed_args: Vec<CustomAttributeValue>,
    /// Decoded named field and property assignments.
    pub named_args: Vec<CustomAttributeNamedArg>,
}

struct BlobCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BlobCursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Option<u8> {
        let &b = self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_u16(&mut self) -> Option<u16> {
        let slice = self.data.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_le_bytes([slice[0], slice[1]]))
    }

    fn read_u32(&mut self) -> Option<u32> {
        let slice = self.data.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_u64(&mut self) -> Option<u64> {
        let slice = self.data.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    /// Reads an `ECMA-335` II.23.3 `SerString`: `0xFF` => `None`, `0x00` => `Some("")`,
    /// otherwise compressed unsigned UTF-8 byte length followed by UTF-8 bytes.
    #[allow(clippy::option_option)]
    fn read_ser_string(&mut self) -> Option<Option<String>> {
        let first = *self.data.get(self.pos)?;
        if first == 0xFF {
            self.pos += 1;
            return Some(None);
        }
        if first == 0x00 {
            self.pos += 1;
            return Some(Some(String::new()));
        }
        let (len, consumed) = read_compressed_uint(&self.data[self.pos..]).ok()?;
        self.pos += consumed;
        let len_usize = usize::try_from(len).ok()?;
        let bytes = self.data.get(self.pos..self.pos + len_usize)?;
        self.pos += len_usize;
        Some(Some(String::from_utf8_lossy(bytes).into_owned()))
    }
}

#[derive(Debug, Clone)]
enum BlobFieldOrPropType {
    Bool,
    Char,
    I1,
    U1,
    I2,
    U2,
    I4,
    U4,
    I8,
    U8,
    R4,
    R8,
    String,
    SystemType,
    BoxedObject,
    Enum(String),
    SzArray(Box<Self>),
}

fn read_field_or_prop_type(cur: &mut BlobCursor<'_>) -> Option<BlobFieldOrPropType> {
    let tag = cur.read_u8()?;
    match tag {
        0x02 => Some(BlobFieldOrPropType::Bool),
        0x03 => Some(BlobFieldOrPropType::Char),
        0x04 => Some(BlobFieldOrPropType::I1),
        0x05 => Some(BlobFieldOrPropType::U1),
        0x06 => Some(BlobFieldOrPropType::I2),
        0x07 => Some(BlobFieldOrPropType::U2),
        0x08 => Some(BlobFieldOrPropType::I4),
        0x09 => Some(BlobFieldOrPropType::U4),
        0x0A => Some(BlobFieldOrPropType::I8),
        0x0B => Some(BlobFieldOrPropType::U8),
        0x0C => Some(BlobFieldOrPropType::R4),
        0x0D => Some(BlobFieldOrPropType::R8),
        0x0E => Some(BlobFieldOrPropType::String),
        0x1D => {
            let inner = read_field_or_prop_type(cur)?;
            Some(BlobFieldOrPropType::SzArray(Box::new(inner)))
        }
        0x50 => Some(BlobFieldOrPropType::SystemType),
        0x51 => Some(BlobFieldOrPropType::BoxedObject),
        0x55 => {
            let name = cur.read_ser_string()?.unwrap_or_default();
            Some(BlobFieldOrPropType::Enum(name))
        }
        _ => None,
    }
}

fn enum_underlying_type_by_name(type_name: &str, type_table: &TypeTable) -> ElementType {
    let stripped = type_name.split(',').next().unwrap_or(type_name).trim();
    if let Some(desc) = type_table.find_by_full_name(stripped)
        && let Some(val_field) = desc
            .instance_fields
            .fields()
            .iter()
            .find(|f| f.name == "value__")
    {
        return val_field.field_type.clone();
    }
    ElementType::I4
}

fn enum_underlying_type_by_token(
    asm_idx: usize,
    tok: MetadataToken,
    type_table: &TypeTable,
    assemblies: &[&Metadata<'_>],
) -> (Option<String>, ElementType) {
    if let Ok(tid) = type_table.resolve_type_token_in_assemblies(asm_idx, tok, assemblies)
        && let Ok(desc) = type_table.get(tid)
    {
        let underlying = desc
            .enum_underlying_type
            .clone()
            .or_else(|| {
                desc.instance_fields
                    .fields()
                    .iter()
                    .find(|f| f.name == "value__")
                    .map(|f| f.field_type.clone())
            })
            .unwrap_or(ElementType::I4);
        return (Some(desc.full_name.clone()), underlying);
    }
    (None, ElementType::I4)
}

fn read_enum_raw_value(cur: &mut BlobCursor<'_>, underlying: &ElementType) -> Option<i64> {
    match underlying {
        ElementType::I1 => Some(i64::from(cur.read_u8()?.cast_signed())),
        ElementType::U1 => Some(i64::from(cur.read_u8()?)),
        ElementType::I2 => Some(i64::from(cur.read_u16()?.cast_signed())),
        ElementType::U2 => Some(i64::from(cur.read_u16()?)),
        ElementType::U4 => Some(i64::from(cur.read_u32()?)),
        ElementType::I8 | ElementType::U8 => Some(cur.read_u64()?.cast_signed()),
        _ => Some(i64::from(cur.read_u32()?.cast_signed())),
    }
}

fn decode_value_by_blob_type(
    cur: &mut BlobCursor<'_>,
    ty: &BlobFieldOrPropType,
    type_table: &TypeTable,
) -> Option<CustomAttributeValue> {
    match ty {
        BlobFieldOrPropType::Bool => Some(CustomAttributeValue::Bool(cur.read_u8()? != 0)),
        BlobFieldOrPropType::Char => Some(CustomAttributeValue::Char(cur.read_u16()?)),
        BlobFieldOrPropType::I1 => Some(CustomAttributeValue::I8(cur.read_u8()?.cast_signed())),
        BlobFieldOrPropType::U1 => Some(CustomAttributeValue::U8(cur.read_u8()?)),
        BlobFieldOrPropType::I2 => Some(CustomAttributeValue::I16(cur.read_u16()?.cast_signed())),
        BlobFieldOrPropType::U2 => Some(CustomAttributeValue::U16(cur.read_u16()?)),
        BlobFieldOrPropType::I4 => Some(CustomAttributeValue::I32(cur.read_u32()?.cast_signed())),
        BlobFieldOrPropType::U4 => Some(CustomAttributeValue::U32(cur.read_u32()?)),
        BlobFieldOrPropType::I8 => Some(CustomAttributeValue::I64(cur.read_u64()?.cast_signed())),
        BlobFieldOrPropType::U8 => Some(CustomAttributeValue::U64(cur.read_u64()?)),
        BlobFieldOrPropType::R4 => Some(CustomAttributeValue::F32(cur.read_u32()?)),
        BlobFieldOrPropType::R8 => Some(CustomAttributeValue::F64(cur.read_u64()?)),
        BlobFieldOrPropType::String => Some(CustomAttributeValue::String(cur.read_ser_string()?)),
        BlobFieldOrPropType::SystemType => {
            Some(CustomAttributeValue::TypeName(cur.read_ser_string()?))
        }
        BlobFieldOrPropType::BoxedObject => {
            let actual = read_field_or_prop_type(cur)?;
            decode_value_by_blob_type(cur, &actual, type_table)
        }
        BlobFieldOrPropType::Enum(name) => {
            let underlying = enum_underlying_type_by_name(name, type_table);
            let raw = read_enum_raw_value(cur, &underlying)?;
            Some(CustomAttributeValue::Enum {
                type_name: Some(name.clone()),
                raw_value: raw,
            })
        }
        BlobFieldOrPropType::SzArray(inner) => {
            let count = cur.read_u32()?;
            if count == u32::MAX {
                return Some(CustomAttributeValue::Array(None));
            }
            let cnt = usize::try_from(count).ok()?;
            if cnt > 10_000 {
                return None;
            }
            let mut elems = Vec::with_capacity(cnt);
            for _ in 0..cnt {
                elems.push(decode_value_by_blob_type(cur, inner, type_table)?);
            }
            Some(CustomAttributeValue::Array(Some(elems)))
        }
    }
}

fn decode_fixed_arg(
    cur: &mut BlobCursor<'_>,
    param_ty: &ElementType,
    type_table: &TypeTable,
    asm_idx: usize,
    assemblies: &[&Metadata<'_>],
) -> Option<CustomAttributeValue> {
    let metadata = assemblies.get(asm_idx).copied()?;
    match param_ty {
        ElementType::Boolean => Some(CustomAttributeValue::Bool(cur.read_u8()? != 0)),
        ElementType::Char => Some(CustomAttributeValue::Char(cur.read_u16()?)),
        ElementType::I1 => Some(CustomAttributeValue::I8(cur.read_u8()?.cast_signed())),
        ElementType::U1 => Some(CustomAttributeValue::U8(cur.read_u8()?)),
        ElementType::I2 => Some(CustomAttributeValue::I16(cur.read_u16()?.cast_signed())),
        ElementType::U2 => Some(CustomAttributeValue::U16(cur.read_u16()?)),
        ElementType::I4 => Some(CustomAttributeValue::I32(cur.read_u32()?.cast_signed())),
        ElementType::U4 => Some(CustomAttributeValue::U32(cur.read_u32()?)),
        ElementType::I8 => Some(CustomAttributeValue::I64(cur.read_u64()?.cast_signed())),
        ElementType::U8 => Some(CustomAttributeValue::U64(cur.read_u64()?)),
        ElementType::R4 => Some(CustomAttributeValue::F32(cur.read_u32()?)),
        ElementType::R8 => Some(CustomAttributeValue::F64(cur.read_u64()?)),
        ElementType::String => Some(CustomAttributeValue::String(cur.read_ser_string()?)),
        ElementType::Object => {
            let actual = read_field_or_prop_type(cur)?;
            decode_value_by_blob_type(cur, &actual, type_table)
        }
        ElementType::Class(tok) => {
            let is_system_type = tok.table() == Some(TableId::TypeRef)
                && resolve_type_ref_qualified_name(metadata, *tok)
                    .is_ok_and(|(ns, name)| ns == "System" && name == "Type");
            if is_system_type {
                Some(CustomAttributeValue::TypeName(cur.read_ser_string()?))
            } else {
                // Unknown class reference in attribute signature (best-effort skip)
                None
            }
        }
        ElementType::ValueType(tok) => {
            let (type_name, underlying) =
                enum_underlying_type_by_token(asm_idx, *tok, type_table, assemblies);
            let raw = read_enum_raw_value(cur, &underlying)?;
            Some(CustomAttributeValue::Enum {
                type_name,
                raw_value: raw,
            })
        }
        ElementType::SzArray(inner) => {
            let count = cur.read_u32()?;
            if count == u32::MAX {
                return Some(CustomAttributeValue::Array(None));
            }
            let cnt = usize::try_from(count).ok()?;
            if cnt > 10_000 {
                return None;
            }
            let mut elems = Vec::with_capacity(cnt);
            for _ in 0..cnt {
                elems.push(decode_fixed_arg(
                    cur, inner, type_table, asm_idx, assemblies,
                )?);
            }
            Some(CustomAttributeValue::Array(Some(elems)))
        }
        _ => None,
    }
}

/// Decodes a single `CustomAttribute` (`0x0C`) table row into a [`ReflectedCustomAttribute`].
///
/// Always succeeds for well-formed metadata rows; if an external compiler-generated
/// attribute uses an unsupported parameter signature, its type identity is still preserved
/// while its arguments fall back to empty vectors.
pub fn decode_custom_attribute(
    row: &CustomAttributeRow<'_>,
    metadata: &Metadata<'_>,
    type_table: &TypeTable,
) -> Option<ReflectedCustomAttribute> {
    decode_custom_attribute_in_assemblies(0, row, &[metadata], type_table)
}

/// Multi-assembly variant of [`decode_custom_attribute`] resolving cross-assembly custom
/// attribute classes and constructors across all loaded user assemblies.
pub fn decode_custom_attribute_in_assemblies(
    asm_idx: usize,
    row: &CustomAttributeRow<'_>,
    assemblies: &[&Metadata<'_>],
    type_table: &TypeTable,
) -> Option<ReflectedCustomAttribute> {
    let metadata = assemblies.get(asm_idx).copied()?;
    let (attribute_type_id, attribute_type_name, ctor_token, ctor_sig) =
        match row.attribute_type.table() {
            Some(TableId::MethodDef) => {
                let md = metadata.method_def(row.attribute_type.row_index()).ok()?;
                let sig = MethodSig::parse(md.signature).ok()?;
                let scoped_ctor = scope_token(asm_idx, row.attribute_type).ok()?;
                let owner_id = type_table.method_owner(scoped_ctor);
                let full_name = owner_id
                    .and_then(|id| type_table.get(id).ok())
                    .map_or_else(String::new, |d| d.full_name.clone());
                (owner_id, full_name, Some(scoped_ctor), sig)
            }
            Some(TableId::MemberRef) => {
                let mr = metadata.member_ref(row.attribute_type.row_index()).ok()?;
                let sig = MethodSig::parse(mr.signature).ok()?;
                let (full_name, type_id) = match mr.class.table() {
                    Some(TableId::TypeRef) => {
                        let (ns, name) =
                            resolve_type_ref_qualified_name(metadata, mr.class).ok()?;
                        let full = if ns.is_empty() {
                            name
                        } else {
                            format!("{ns}.{name}")
                        };
                        let tid = type_table
                            .resolve_type_token_in_assemblies(asm_idx, mr.class, assemblies)
                            .ok()
                            .or_else(|| type_table.find_by_full_name(&full).map(|d| d.id));
                        (full, tid)
                    }
                    Some(TableId::TypeDef) => {
                        let scoped = scope_token(asm_idx, mr.class).ok()?;
                        let desc = type_table.resolve_type_def(scoped).ok()?;
                        (desc.full_name.clone(), Some(desc.id))
                    }
                    _ => return None,
                };
                // Resolve cross-assembly user attribute constructor MethodDef token if defined
                // in a loaded sibling user assembly!
                let resolved_ctor =
                    type_id.and_then(|tid| type_table.find_method_on_type(tid, mr.name, &sig));
                (type_id, full_name, resolved_ctor, sig)
            }
            _ => return None,
        };

    let (fixed_args, named_args) = decode_custom_attribute_blob_in_assemblies(
        row.value,
        &ctor_sig.params,
        type_table,
        asm_idx,
        assemblies,
    )
    .unwrap_or_default();

    Some(ReflectedCustomAttribute {
        attribute_type_id,
        attribute_type_name,
        ctor_token,
        fixed_args,
        named_args,
    })
}

/// Decodes an `ECMA-335` II.23.3 `CustomAttribute` `#Blob` slice given the constructor's
/// formal parameter types.
pub fn decode_custom_attribute_blob(
    blob: &[u8],
    ctor_params: &[ElementType],
    type_table: &TypeTable,
    metadata: &Metadata<'_>,
) -> Option<(Vec<CustomAttributeValue>, Vec<CustomAttributeNamedArg>)> {
    decode_custom_attribute_blob_in_assemblies(blob, ctor_params, type_table, 0, &[metadata])
}

fn decode_custom_attribute_blob_in_assemblies(
    blob: &[u8],
    ctor_params: &[ElementType],
    type_table: &TypeTable,
    asm_idx: usize,
    assemblies: &[&Metadata<'_>],
) -> Option<(Vec<CustomAttributeValue>, Vec<CustomAttributeNamedArg>)> {
    if blob.is_empty() {
        return Some((Vec::new(), Vec::new()));
    }
    let mut cur = BlobCursor::new(blob);
    let prolog = cur.read_u16()?;
    if prolog != 0x0001 {
        return None;
    }

    let mut fixed_args = Vec::with_capacity(ctor_params.len());
    for param_ty in ctor_params {
        let val = decode_fixed_arg(&mut cur, param_ty, type_table, asm_idx, assemblies)?;
        fixed_args.push(val);
    }

    if cur.remaining() < 2 {
        return Some((fixed_args, Vec::new()));
    }
    let num_named = usize::from(cur.read_u16()?);
    let mut named_args = Vec::with_capacity(num_named);
    for _ in 0..num_named {
        let kind_tag = cur.read_u8()?;
        let is_property = match kind_tag {
            0x53 => false, // FIELD
            0x54 => true,  // PROPERTY
            _ => return None,
        };
        let field_or_prop_ty = read_field_or_prop_type(&mut cur)?;
        let name = cur.read_ser_string()?.unwrap_or_default();
        let value = decode_value_by_blob_type(&mut cur, &field_or_prop_ty, type_table)?;
        named_args.push(CustomAttributeNamedArg {
            is_property,
            name,
            value,
        });
    }

    Some((fixed_args, named_args))
}
