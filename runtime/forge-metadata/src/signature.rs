//! Minimal `ECMA-335` II.23.2 signature blob decoder (`MethodSig`, `LocalVarSig`,
//! `FieldSig`, and `ElementType`).

use forge_foundation::{ForgeError, Result};

use crate::token::{MetadataToken, decode_type_def_or_ref, read_compressed_uint};

/// Maximum nesting depth allowed when decoding recursive type signatures to prevent
/// stack overflow on adversarial inputs.
const MAX_SIGNATURE_DEPTH: usize = 64;

/// Calling convention flag indicating an implicit `this` parameter (`HASTHIS`).
const CALLCONV_HAS_THIS: u8 = 0x20;
/// Calling convention flag indicating an explicit `this` parameter (`EXPLICITTHIS`).
const CALLCONV_EXPLICIT_THIS: u8 = 0x40;
/// Calling convention flag indicating a generic method signature (`GENERIC`).
const CALLCONV_GENERIC: u8 = 0x10;
/// `GENERICINST` leading byte (`0x0A`) for `MethodSpec` instantiation blobs (`ECMA-335` II.23.2.15).
const CALLCONV_GENERIC_INST: u8 = 0x0A;
/// `FIELD` signature leading byte (`0x06`).
const CALLCONV_FIELD: u8 = 0x06;
/// `LOCAL_SIG` leading byte (`0x07`).
const CALLCONV_LOCAL_SIG: u8 = 0x07;
/// `ELEMENT_TYPE_SENTINEL` (`0x41`) for `VARARG` signatures.
const ELEMENT_TYPE_SENTINEL: u8 = 0x41;
/// `ELEMENT_TYPE_PINNED` (`0x45`) modifier in local variable signatures.
const ELEMENT_TYPE_PINNED: u8 = 0x45;
/// `ELEMENT_TYPE_CMOD_REQD` (`0x1F`).
const ELEMENT_TYPE_CMOD_REQD: u8 = 0x1F;
/// `ELEMENT_TYPE_CMOD_OPT` (`0x20`).
const ELEMENT_TYPE_CMOD_OPT: u8 = 0x20;

/// Decoded `ECMA-335` II.23.1.16 `ELEMENT_TYPE_*` type descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ElementType {
    /// `0x01`: `System.Void`.
    Void,
    /// `0x02`: `System.Boolean`.
    Boolean,
    /// `0x03`: `System.Char`.
    Char,
    /// `0x04`: `System.SByte` (`i8`).
    I1,
    /// `0x05`: `System.Byte` (`u8`).
    U1,
    /// `0x06`: `System.Int16` (`i16`).
    I2,
    /// `0x07`: `System.UInt16` (`u16`).
    U2,
    /// `0x08`: `System.Int32` (`i32`).
    I4,
    /// `0x09`: `System.UInt32` (`u32`).
    U4,
    /// `0x0A`: `System.Int64` (`i64`).
    I8,
    /// `0x0B`: `System.UInt64` (`u64`).
    U8,
    /// `0x0C`: `System.Single` (`f32`).
    R4,
    /// `0x0D`: `System.Double` (`f64`).
    R8,
    /// `0x0E`: `System.String`.
    String,
    /// `0x0F`: Unmanaged pointer (`T*`).
    Ptr(Box<Self>),
    /// `0x10`: Managed reference (`ref T`).
    ByRef(Box<Self>),
    /// `0x11`: Value type (`TypeDef`, `TypeRef`, or `TypeSpec` token).
    ValueType(MetadataToken),
    /// `0x12`: Reference class (`TypeDef`, `TypeRef`, or `TypeSpec` token).
    Class(MetadataToken),
    /// `0x13`: Generic type parameter (`!n`).
    Var(u32),
    /// `0x15`: Generic instantiation (`Class<T1, ...>` or `ValueType<T1, ...>`).
    GenericInst {
        /// `true` for value-type generic instantiations, `false` for reference classes.
        is_value_type: bool,
        /// Token of the generic type definition/reference.
        generic_type: MetadataToken,
        /// Generic type argument list.
        type_args: Vec<Self>,
    },
    /// `0x16`: `System.TypedReference`.
    TypedByRef,
    /// `0x18`: `System.IntPtr` (`native int`).
    IntPtr,
    /// `0x19`: `System.UIntPtr` (`native uint`).
    UIntPtr,
    /// `0x1C`: `System.Object`.
    Object,
    /// `0x1D`: Zero-based single-dimensional array (`T[]`).
    SzArray(Box<Self>),
    /// `0x1E`: Generic method parameter (`!!n`).
    MVar(u32),
    /// Unrecognized or not-yet-decoded `ELEMENT_TYPE_*` byte.
    Unsupported(u8),
}

/// Decoded `ECMA-335` II.23.2.1 / II.23.2.2 method signature (`MethodDefSig` / `MethodRefSig`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodSig {
    /// Raw calling convention byte.
    pub calling_convention: u8,
    /// Whether the method has an implicit `this` pointer (`HASTHIS`).
    pub has_this: bool,
    /// Whether the `this` pointer is explicitly listed in parameters (`EXPLICITTHIS`).
    pub explicit_this: bool,
    /// Number of generic method parameters (`0` if non-generic).
    pub generic_param_count: u32,
    /// Decoded return type.
    pub return_type: ElementType,
    /// Decoded parameter types.
    pub params: Vec<ElementType>,
}

impl MethodSig {
    /// Decodes a method signature from a `#Blob` byte slice.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Metadata`] if the blob
    /// is empty, truncated, exceeds maximum nesting depth, or contains an invalid token.
    pub fn parse(blob: &[u8]) -> Result<Self> {
        let mut cursor = SigCursor::new(blob);
        let calling_convention = cursor.read_u8("method signature calling convention")?;
        let has_this = (calling_convention & CALLCONV_HAS_THIS) != 0;
        let explicit_this = (calling_convention & CALLCONV_EXPLICIT_THIS) != 0;

        let generic_param_count = if (calling_convention & CALLCONV_GENERIC) != 0 {
            cursor.read_compressed_u32("method generic_param_count")?
        } else {
            0
        };

        let param_count_u32 = cursor.read_compressed_u32("method param_count")?;
        let param_count = usize::try_from(param_count_u32).map_err(|_| {
            ForgeError::metadata(270, "method signature param_count exceeds platform usize")
                .with_context(format!("param_count={param_count_u32}"))
        })?;
        // Guard against adversarial allocation sizes: each parameter needs at least 1 byte.
        if param_count > cursor.remaining() {
            return Err(ForgeError::metadata(
                271,
                "method signature param_count exceeds remaining bytes",
            )
            .with_context(format!(
                "param_count={param_count}, remaining={}",
                cursor.remaining()
            )));
        }

        let return_type = cursor.read_type(0, false)?;
        let mut params = Vec::with_capacity(param_count);
        for _ in 0..param_count {
            if cursor.peek() == Some(ELEMENT_TYPE_SENTINEL) {
                let _ = cursor.read_u8("vararg sentinel")?;
            }
            params.push(cursor.read_type(0, false)?);
        }

        Ok(Self {
            calling_convention,
            has_this,
            explicit_this,
            generic_param_count,
            return_type,
            params,
        })
    }
}

/// Decoded `ECMA-335` II.23.2.6 local variable signature (`LocalVarSig`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalVarSig {
    /// Decoded types of all local variable slots in index order.
    pub locals: Vec<ElementType>,
}

impl LocalVarSig {
    /// Decodes a `LocalVarSig` from a `#Blob` byte slice.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the leading byte is not `0x07` (`LOCAL_SIG`) or any
    /// local variable type is truncated or malformed.
    pub fn parse(blob: &[u8]) -> Result<Self> {
        let mut cursor = SigCursor::new(blob);
        let tag = cursor.read_u8("LocalVarSig tag")?;
        if tag != CALLCONV_LOCAL_SIG {
            return Err(ForgeError::metadata(
                272,
                "invalid LocalVarSig leading byte (expected 0x07)",
            )
            .with_context(format!("found=0x{tag:02X}")));
        }
        let count_u32 = cursor.read_compressed_u32("LocalVarSig count")?;
        let count = usize::try_from(count_u32).map_err(|_| {
            ForgeError::metadata(273, "LocalVarSig count exceeds platform usize")
                .with_context(format!("count={count_u32}"))
        })?;
        if count > cursor.remaining() {
            return Err(ForgeError::metadata(
                274,
                "LocalVarSig count exceeds remaining blob bytes",
            )
            .with_context(format!("count={count}, remaining={}", cursor.remaining())));
        }

        let mut locals = Vec::with_capacity(count);
        for _ in 0..count {
            locals.push(cursor.read_type(0, true)?);
        }
        Ok(Self { locals })
    }
}

/// Decoded `ECMA-335` II.23.2.4 field signature (`FieldSig`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSig {
    /// Decoded field type.
    pub field_type: ElementType,
}

impl FieldSig {
    /// Decodes a `FieldSig` from a `#Blob` byte slice.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the leading byte is not `0x06` (`FIELD`) or the type
    /// encoding is truncated or malformed.
    pub fn parse(blob: &[u8]) -> Result<Self> {
        let mut cursor = SigCursor::new(blob);
        let tag = cursor.read_u8("FieldSig tag")?;
        if tag != CALLCONV_FIELD {
            return Err(
                ForgeError::metadata(275, "invalid FieldSig leading byte (expected 0x06)")
                    .with_context(format!("found=0x{tag:02X}")),
            );
        }
        let field_type = cursor.read_type(0, false)?;
        Ok(Self { field_type })
    }
}

/// Decoded `ECMA-335` II.23.2.14 `TypeSpec` signature blob.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TypeSpecSig {
    /// Decoded type specification (for example `GenericInst`, `SzArray`, `Var`, or `MVar`).
    pub element_type: ElementType,
}

impl TypeSpecSig {
    /// Decodes a `TypeSpec` signature from a `#Blob` byte slice.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the blob is empty, truncated, or exceeds maximum nesting depth.
    pub fn parse(blob: &[u8]) -> Result<Self> {
        let mut cursor = SigCursor::new(blob);
        let element_type = cursor.read_type(0, false)?;
        Ok(Self { element_type })
    }
}

/// Decoded `ECMA-335` II.23.2.15 `MethodSpec` generic instantiation blob.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MethodSpecSig {
    /// Concrete or open type arguments supplied to the generic method.
    pub type_args: Vec<ElementType>,
}

impl MethodSpecSig {
    /// Decodes a `MethodSpec` instantiation signature from a `#Blob` byte slice.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the leading byte is not `0x0A` (`GENERICINST`), the argument
    /// count exceeds remaining bytes, or any type argument is malformed.
    pub fn parse(blob: &[u8]) -> Result<Self> {
        let mut cursor = SigCursor::new(blob);
        let tag = cursor.read_u8("MethodSpecSig tag")?;
        if tag != CALLCONV_GENERIC_INST {
            return Err(ForgeError::metadata(
                281,
                "invalid MethodSpecSig leading byte (expected 0x0A GENERICINST)",
            )
            .with_context(format!("found=0x{tag:02X}")));
        }
        let count_u32 = cursor.read_compressed_u32("MethodSpecSig gen_arg_count")?;
        let count = usize::try_from(count_u32).map_err(|_| {
            ForgeError::metadata(282, "MethodSpecSig gen_arg_count exceeds platform usize")
                .with_context(format!("count={count_u32}"))
        })?;
        if count > cursor.remaining() {
            return Err(ForgeError::metadata(
                283,
                "MethodSpecSig gen_arg_count exceeds remaining blob bytes",
            )
            .with_context(format!("count={count}, remaining={}", cursor.remaining())));
        }
        let mut type_args = Vec::with_capacity(count);
        for _ in 0..count {
            type_args.push(cursor.read_type(0, false)?);
        }
        Ok(Self { type_args })
    }
}

struct SigCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SigCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn read_u8(&mut self, context: &str) -> Result<u8> {
        let byte = *self.bytes.get(self.pos).ok_or_else(|| {
            ForgeError::metadata(276, "unexpected end of signature blob").with_context(format!(
                "{context}: offset={}, len={}",
                self.pos,
                self.bytes.len()
            ))
        })?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_compressed_u32(&mut self, context: &str) -> Result<u32> {
        let tail = self.bytes.get(self.pos..).ok_or_else(|| {
            ForgeError::metadata(276, "unexpected end of signature blob")
                .with_context(context.to_owned())
        })?;
        let (value, consumed) = read_compressed_uint(tail)?;
        self.pos += consumed;
        Ok(value)
    }

    fn read_type_def_or_ref(&mut self, context: &str) -> Result<MetadataToken> {
        let encoded = self.read_compressed_u32(context)?;
        decode_type_def_or_ref(encoded)
    }

    fn skip_modifiers(&mut self, allow_pinned: bool) -> Result<()> {
        loop {
            match self.peek() {
                Some(ELEMENT_TYPE_CMOD_REQD | ELEMENT_TYPE_CMOD_OPT) => {
                    let _ = self.read_u8("custom modifier")?;
                    let _ = self.read_type_def_or_ref("custom modifier token")?;
                }
                Some(ELEMENT_TYPE_PINNED) if allow_pinned => {
                    let _ = self.read_u8("pinned constraint")?;
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn read_type(&mut self, depth: usize, allow_pinned: bool) -> Result<ElementType> {
        if depth > MAX_SIGNATURE_DEPTH {
            return Err(
                ForgeError::metadata(277, "signature type nesting exceeds maximum depth")
                    .with_context(format!("depth={depth}, max={MAX_SIGNATURE_DEPTH}")),
            );
        }

        self.skip_modifiers(allow_pinned)?;
        let elem = self.read_u8("ELEMENT_TYPE")?;
        match elem {
            0x01 => Ok(ElementType::Void),
            0x02 => Ok(ElementType::Boolean),
            0x03 => Ok(ElementType::Char),
            0x04 => Ok(ElementType::I1),
            0x05 => Ok(ElementType::U1),
            0x06 => Ok(ElementType::I2),
            0x07 => Ok(ElementType::U2),
            0x08 => Ok(ElementType::I4),
            0x09 => Ok(ElementType::U4),
            0x0A => Ok(ElementType::I8),
            0x0B => Ok(ElementType::U8),
            0x0C => Ok(ElementType::R4),
            0x0D => Ok(ElementType::R8),
            0x0E => Ok(ElementType::String),
            0x0F => Ok(ElementType::Ptr(Box::new(
                self.read_type(depth + 1, false)?,
            ))),
            0x10 => Ok(ElementType::ByRef(Box::new(
                self.read_type(depth + 1, false)?,
            ))),
            0x11 => Ok(ElementType::ValueType(
                self.read_type_def_or_ref("ValueType token")?,
            )),
            0x12 => Ok(ElementType::Class(
                self.read_type_def_or_ref("Class token")?,
            )),
            0x13 => Ok(ElementType::Var(self.read_compressed_u32("Var index")?)),
            0x15 => {
                let kind = self.read_u8("GenericInst kind")?;
                let is_value_type = match kind {
                    0x11 => true,
                    0x12 => false,
                    other => {
                        return Err(ForgeError::metadata(
                            278,
                            "invalid GenericInst kind byte (expected 0x11 ValueType or 0x12 Class)",
                        )
                        .with_context(format!("found=0x{other:02X}")));
                    }
                };
                let generic_type = self.read_type_def_or_ref("GenericInst type token")?;
                let arg_count_u32 = self.read_compressed_u32("GenericInst arg count")?;
                let arg_count = usize::try_from(arg_count_u32).map_err(|_| {
                    ForgeError::metadata(279, "GenericInst arg count exceeds platform usize")
                })?;
                if arg_count > self.remaining() {
                    return Err(ForgeError::metadata(
                        280,
                        "GenericInst arg count exceeds remaining signature bytes",
                    ));
                }
                let mut type_args = Vec::with_capacity(arg_count);
                for _ in 0..arg_count {
                    type_args.push(self.read_type(depth + 1, false)?);
                }
                Ok(ElementType::GenericInst {
                    is_value_type,
                    generic_type,
                    type_args,
                })
            }
            0x16 => Ok(ElementType::TypedByRef),
            0x18 => Ok(ElementType::IntPtr),
            0x19 => Ok(ElementType::UIntPtr),
            0x1C => Ok(ElementType::Object),
            0x1D => Ok(ElementType::SzArray(Box::new(
                self.read_type(depth + 1, false)?,
            ))),
            0x1E => Ok(ElementType::MVar(self.read_compressed_u32("MVar index")?)),
            other => Ok(ElementType::Unsupported(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::TableId;

    #[test]
    fn decodes_method_local_and_field_signatures() -> Result<()> {
        // static int32 Add(int32, int32): DEFAULT (0x00), 2 params, ret I4 (0x08), I4, I4
        let method_sig = MethodSig::parse(&[0x00, 0x02, 0x08, 0x08, 0x08])?;
        assert!(!method_sig.has_this);
        assert_eq!(method_sig.generic_param_count, 0);
        assert_eq!(method_sig.return_type, ElementType::I4);
        assert_eq!(method_sig.params, vec![ElementType::I4, ElementType::I4]);

        // instance void Main(string[]): HASTHIS (0x20), 1 param, ret Void (0x01), SzArray(String)
        let inst_sig = MethodSig::parse(&[0x20, 0x01, 0x01, 0x1D, 0x0E])?;
        assert!(inst_sig.has_this);
        assert_eq!(inst_sig.return_type, ElementType::Void);
        assert_eq!(
            inst_sig.params,
            vec![ElementType::SzArray(Box::new(ElementType::String))]
        );

        // LocalVarSig: 0x07, 2 locals: I4 and Class(TypeRef #3 => (3 << 2) | 1 = 0x0D)
        let local_sig = LocalVarSig::parse(&[0x07, 0x02, 0x08, 0x12, 0x0D])?;
        assert_eq!(
            local_sig.locals,
            vec![
                ElementType::I4,
                ElementType::Class(MetadataToken::for_table(TableId::TypeRef, 3)?),
            ]
        );

        // FieldSig: 0x06, String
        let field_sig = FieldSig::parse(&[0x06, 0x0E])?;
        assert_eq!(field_sig.field_type, ElementType::String);

        // Unsupported fallback
        let fallback = FieldSig::parse(&[0x06, 0xFF])?;
        assert_eq!(fallback.field_type, ElementType::Unsupported(0xFF));

        // TypeSpecSig with GenericInst(Class TypeDef #4, [I4, String])
        // TypeDef #4 => (4 << 2) | 0 = 0x10
        let ts = TypeSpecSig::parse(&[0x15, 0x12, 0x10, 0x02, 0x08, 0x0E])?;
        assert_eq!(
            ts.element_type,
            ElementType::GenericInst {
                is_value_type: false,
                generic_type: MetadataToken::for_table(TableId::TypeDef, 4)?,
                type_args: vec![ElementType::I4, ElementType::String],
            }
        );

        // MethodSpecSig with [Var(0), MVar(1)]
        let ms = MethodSpecSig::parse(&[0x0A, 0x02, 0x13, 0x00, 0x1E, 0x01])?;
        assert_eq!(
            ms.type_args,
            vec![ElementType::Var(0), ElementType::MVar(1)]
        );
        Ok(())
    }

    #[test]
    fn rejects_malformed_and_deeply_nested_signatures() {
        assert!(MethodSig::parse(&[]).is_err());
        assert!(MethodSig::parse(&[0x00, 0x7F]).is_err());
        assert!(LocalVarSig::parse(&[0x06, 0x01, 0x08]).is_err());
        assert!(FieldSig::parse(&[0x07, 0x08]).is_err());

        // Deeply nested SzArray exceeding MAX_SIGNATURE_DEPTH
        let mut deep = vec![0x06];
        deep.extend(core::iter::repeat_n(0x1D, 100));
        deep.push(0x08);
        assert!(FieldSig::parse(&deep).is_err());
    }
}
