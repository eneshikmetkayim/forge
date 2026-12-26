//! `ECMA-335` II.25.4.5 `CIL` method body header and II.25.4.6 exception-handling data
//! section parser (Tiny and Fat formats).

use forge_foundation::{ForgeError, Result};

use crate::token::MetadataToken;

/// Tiny format mask (`flags & 0x03 == 0x02`).
const COR_ILMETHOD_TINY_FORMAT: u8 = 0x02;
/// Fat format mask (`flags & 0x03 == 0x03`).
const COR_ILMETHOD_FAT_FORMAT: u8 = 0x03;
/// Fat header flag indicating additional data sections follow the CIL code.
const COR_ILMETHOD_MORE_SECTS: u16 = 0x0008;
/// Fat header flag indicating local variables must be zero-initialized.
const COR_ILMETHOD_INIT_LOCALS: u16 = 0x0010;
/// Default evaluation stack depth for Tiny method headers (`ECMA-335` II.25.4.2).
const TINY_MAX_STACK: u16 = 8;
/// Minimum Fat header size in 32-bit words (`3 * 4 = 12` bytes).
const FAT_MIN_HEADER_DWORDS: usize = 3;

/// Extra data section kind mask (`ECMA-335` II.25.4.6).
const COR_ILMETHOD_SECT_KIND_MASK: u8 = 0x3F;
/// Extra data section kind for exception handling tables (`CorILMethod_Sect_EHTable`).
const COR_ILMETHOD_SECT_EH_TABLE: u8 = 0x01;
/// Extra data section flag indicating fat format (`CorILMethod_Sect_FatFormat`).
const COR_ILMETHOD_SECT_FAT_FORMAT: u8 = 0x40;
/// Extra data section flag indicating another section follows (`CorILMethod_Sect_MoreSects`).
const COR_ILMETHOD_SECT_MORE_SECTS: u8 = 0x80;

/// Small EH clause encoded byte size (`ECMA-335` II.25.4.6).
const SMALL_EH_CLAUSE_BYTES: usize = 12;
/// Fat EH clause encoded byte size (`ECMA-335` II.25.4.6).
const FAT_EH_CLAUSE_BYTES: usize = 24;

/// `COR_ILEXCEPTION_CLAUSE_EXCEPTION` (`0x0000`).
const EH_CLAUSE_EXCEPTION: u32 = 0x0000;
/// `COR_ILEXCEPTION_CLAUSE_FILTER` (`0x0001`).
const EH_CLAUSE_FILTER: u32 = 0x0001;
/// `COR_ILEXCEPTION_CLAUSE_FINALLY` (`0x0002`).
const EH_CLAUSE_FINALLY: u32 = 0x0002;
/// `COR_ILEXCEPTION_CLAUSE_FAULT` (`0x0004`).
const EH_CLAUSE_FAULT: u32 = 0x0004;

/// Kind of an `ECMA-335` II.25.4.6 exception handling clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExceptionClauseKind {
    /// Typed exception catch handler (`COR_ILEXCEPTION_CLAUSE_EXCEPTION`) matching the
    /// class token (`TypeDef`, `TypeRef`, or `TypeSpec`).
    Catch(MetadataToken),
    /// Finally handler (`COR_ILEXCEPTION_CLAUSE_FINALLY`) executed on both normal `leave`
    /// and exception unwind.
    Finally,
    /// Fault handler (`COR_ILEXCEPTION_CLAUSE_FAULT`) executed only on exception unwind.
    Fault,
    /// User-filtered exception handler (`COR_ILEXCEPTION_CLAUSE_FILTER`) starting filter
    /// evaluation at `filter_offset`.
    Filter {
        /// Byte offset of the filter block within the method's `CIL` bytecode.
        filter_offset: u32,
    },
}

/// Decoded `ECMA-335` II.25.4.6 exception-handling clause (`CorILMethod_Sect_EHTable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExceptionClause {
    /// Clause kind (`Catch`, `Finally`, `Fault`, or `Filter`).
    pub kind: ExceptionClauseKind,
    /// Byte offset of the start of the protected `try` block.
    pub try_offset: u32,
    /// Length in bytes of the protected `try` block.
    pub try_length: u32,
    /// Byte offset of the start of the handler block.
    pub handler_offset: u32,
    /// Length in bytes of the handler block.
    pub handler_length: u32,
}

impl ExceptionClause {
    /// Returns `true` if `byte_offset` lies within `[try_offset, try_offset + try_length)`.
    pub const fn covers_try(&self, byte_offset: u32) -> bool {
        let Some(end) = self.try_offset.checked_add(self.try_length) else {
            return false;
        };
        byte_offset >= self.try_offset && byte_offset < end
    }

    /// Returns `true` if `byte_offset` lies within `[handler_offset, handler_offset + handler_length)`.
    pub const fn covers_handler(&self, byte_offset: u32) -> bool {
        let Some(end) = self.handler_offset.checked_add(self.handler_length) else {
            return false;
        };
        byte_offset >= self.handler_offset && byte_offset < end
    }
}

/// Parsed `CIL` method body header, bytecode slice, and exception clauses
/// (`ECMA-335` II.25.4.5 & II.25.4.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodBody<'a> {
    /// Raw `CIL` instruction bytes.
    pub code: &'a [u8],
    /// Maximum number of evaluation stack slots required by this method.
    pub max_stack: u16,
    /// `StandAloneSig` metadata token describing local variables, or [`MetadataToken::NULL`].
    pub local_var_sig_token: MetadataToken,
    /// Whether the runtime must zero-initialize local variables on method entry.
    pub init_locals: bool,
    /// Whether exception-handling or extra data sections follow the `CIL` bytecode.
    pub has_more_sections: bool,
    /// Decoded `ECMA-335` exception-handling clauses in table order (innermost-to-outermost).
    pub exception_clauses: Vec<ExceptionClause>,
}

impl<'a> MethodBody<'a> {
    /// Parses a Tiny or Fat `CIL` method body starting at byte 0 of `bytes`, including any
    /// 4-byte-aligned trailing `CorILMethod_Sect_EHTable` extra sections when
    /// `has_more_sections` is set.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Metadata`] if `bytes`
    /// is empty, has an invalid header format tag, specifies an invalid Fat header size,
    /// truncates the `CIL` code payload, or contains malformed/truncated extra data sections.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let first = *bytes.first().ok_or_else(|| {
            ForgeError::metadata(260, "empty buffer when parsing CIL method body header")
        })?;

        match first & 0x03 {
            COR_ILMETHOD_TINY_FORMAT => {
                let code_size = usize::from(first >> 2);
                let end = 1usize
                    .checked_add(code_size)
                    .ok_or_else(|| ForgeError::metadata(261, "tiny method body size overflow"))?;
                let code = bytes.get(1..end).ok_or_else(|| {
                    ForgeError::metadata(262, "truncated tiny CIL method body").with_context(
                        format!(
                            "code_size={code_size}, available={}",
                            bytes.len().saturating_sub(1)
                        ),
                    )
                })?;
                Ok(Self {
                    code,
                    max_stack: TINY_MAX_STACK,
                    local_var_sig_token: MetadataToken::NULL,
                    init_locals: false,
                    has_more_sections: false,
                    exception_clauses: Vec::new(),
                })
            }
            COR_ILMETHOD_FAT_FORMAT => {
                if bytes.len() < 12 {
                    return Err(
                        ForgeError::metadata(263, "truncated fat CIL method body header")
                            .with_context(format!("len={}, need>=12", bytes.len())),
                    );
                }
                let flags_and_size = u16::from_le_bytes([bytes[0], bytes[1]]);
                let header_dwords = usize::from(flags_and_size >> 12);
                if header_dwords < FAT_MIN_HEADER_DWORDS {
                    return Err(ForgeError::metadata(
                        264,
                        "fat CIL method header size is smaller than 3 dwords (12 bytes)",
                    )
                    .with_context(format!("header_dwords={header_dwords}")));
                }
                let header_bytes = header_dwords * 4;
                let flags = flags_and_size & 0x0FFF;
                let max_stack = u16::from_le_bytes([bytes[2], bytes[3]]);
                let code_size_u32 = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                let code_size = usize::try_from(code_size_u32).map_err(|_| {
                    ForgeError::metadata(265, "fat CIL method code size exceeds platform usize")
                        .with_context(format!("code_size={code_size_u32}"))
                })?;
                let local_var_sig_token = MetadataToken::from_raw(u32::from_le_bytes([
                    bytes[8], bytes[9], bytes[10], bytes[11],
                ]));
                let code_end = header_bytes.checked_add(code_size).ok_or_else(|| {
                    ForgeError::metadata(266, "fat CIL method body end offset overflow")
                        .with_context(format!("header={header_bytes}, code_size={code_size}"))
                })?;
                let code = bytes.get(header_bytes..code_end).ok_or_else(|| {
                    ForgeError::metadata(267, "truncated fat CIL method body payload").with_context(
                        format!(
                            "need range {header_bytes}..{code_end}, available={}",
                            bytes.len()
                        ),
                    )
                })?;
                let has_more_sections = (flags & COR_ILMETHOD_MORE_SECTS) != 0;
                let exception_clauses = if has_more_sections {
                    parse_extra_sections(bytes, code_end)?
                } else {
                    Vec::new()
                };
                Ok(Self {
                    code,
                    max_stack,
                    local_var_sig_token,
                    init_locals: (flags & COR_ILMETHOD_INIT_LOCALS) != 0,
                    has_more_sections,
                    exception_clauses,
                })
            }
            tag => Err(
                ForgeError::metadata(268, "invalid CIL method body header format tag")
                    .with_context(format!("first_byte=0x{first:02X}, tag=0x{tag:02X}")),
            ),
        }
    }
}

fn align4(offset: usize) -> Result<usize> {
    offset
        .checked_add(3)
        .map(|v| v & !3)
        .ok_or_else(|| ForgeError::metadata(269, "CIL method section 4-byte alignment overflow"))
}

fn parse_extra_sections(bytes: &[u8], code_end: usize) -> Result<Vec<ExceptionClause>> {
    let mut clauses = Vec::new();
    let mut pos = align4(code_end)?;

    loop {
        let header = bytes.get(pos..pos + 4).ok_or_else(|| {
            ForgeError::metadata(269, "truncated CIL method extra section header")
                .with_context(format!("offset={pos}, len={}", bytes.len()))
        })?;
        let kind_flags = header[0];
        let kind = kind_flags & COR_ILMETHOD_SECT_KIND_MASK;
        let is_fat = (kind_flags & COR_ILMETHOD_SECT_FAT_FORMAT) != 0;
        let has_more = (kind_flags & COR_ILMETHOD_SECT_MORE_SECTS) != 0;

        let data_size = if is_fat {
            usize::from(header[1]) | (usize::from(header[2]) << 8) | (usize::from(header[3]) << 16)
        } else {
            usize::from(header[1])
        };

        if data_size < 4 {
            return Err(ForgeError::metadata(
                269,
                "CIL method extra section data_size smaller than 4",
            )
            .with_context(format!("offset={pos}, data_size={data_size}")));
        }

        let section_end = pos.checked_add(data_size).ok_or_else(|| {
            ForgeError::metadata(269, "CIL method extra section end offset overflow")
                .with_context(format!("offset={pos}, data_size={data_size}"))
        })?;
        let payload = bytes.get(pos + 4..section_end).ok_or_else(|| {
            ForgeError::metadata(269, "truncated CIL method extra section payload").with_context(
                format!(
                    "need range {}..{section_end}, available={}",
                    pos + 4,
                    bytes.len()
                ),
            )
        })?;

        if kind == COR_ILMETHOD_SECT_EH_TABLE {
            if is_fat {
                let (chunks, remainder) = payload.as_chunks::<FAT_EH_CLAUSE_BYTES>();
                if !remainder.is_empty() {
                    return Err(ForgeError::metadata(
                        269,
                        "fat EH section payload length is not a multiple of 24 bytes",
                    )
                    .with_context(format!("payload_len={}", payload.len())));
                }
                for chunk in chunks {
                    let flags = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                    let try_offset = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                    let try_length = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
                    let handler_offset =
                        u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]);
                    let handler_length =
                        u32::from_le_bytes([chunk[16], chunk[17], chunk[18], chunk[19]]);
                    let class_or_filter =
                        u32::from_le_bytes([chunk[20], chunk[21], chunk[22], chunk[23]]);
                    clauses.push(ExceptionClause {
                        kind: decode_eh_clause_kind(flags, class_or_filter)?,
                        try_offset,
                        try_length,
                        handler_offset,
                        handler_length,
                    });
                }
            } else {
                let (chunks, remainder) = payload.as_chunks::<SMALL_EH_CLAUSE_BYTES>();
                if !remainder.is_empty() {
                    return Err(ForgeError::metadata(
                        269,
                        "small EH section payload length is not a multiple of 12 bytes",
                    )
                    .with_context(format!("payload_len={}", payload.len())));
                }
                for chunk in chunks {
                    let flags = u32::from(u16::from_le_bytes([chunk[0], chunk[1]]));
                    let try_offset = u32::from(u16::from_le_bytes([chunk[2], chunk[3]]));
                    let try_length = u32::from(chunk[4]);
                    let handler_offset = u32::from(u16::from_le_bytes([chunk[5], chunk[6]]));
                    let handler_length = u32::from(chunk[7]);
                    let class_or_filter =
                        u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
                    clauses.push(ExceptionClause {
                        kind: decode_eh_clause_kind(flags, class_or_filter)?,
                        try_offset,
                        try_length,
                        handler_offset,
                        handler_length,
                    });
                }
            }
        }

        if !has_more {
            break;
        }
        pos = align4(section_end)?;
    }

    Ok(clauses)
}

fn decode_eh_clause_kind(flags: u32, class_or_filter: u32) -> Result<ExceptionClauseKind> {
    match flags {
        EH_CLAUSE_EXCEPTION => Ok(ExceptionClauseKind::Catch(MetadataToken::from_raw(
            class_or_filter,
        ))),
        EH_CLAUSE_FILTER => Ok(ExceptionClauseKind::Filter {
            filter_offset: class_or_filter,
        }),
        EH_CLAUSE_FINALLY => Ok(ExceptionClauseKind::Finally),
        EH_CLAUSE_FAULT => Ok(ExceptionClauseKind::Fault),
        other => Err(
            ForgeError::metadata(269, "unsupported CIL exception clause flags")
                .with_context(format!("flags=0x{other:08X}")),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tiny_and_fat_method_bodies() -> Result<()> {
        // Tiny body: 2 bytes of CIL (`ldc.i4.1`, `ret`) => header = (2 << 2) | 0x02 = 0x0A
        let tiny_bytes = [0x0Au8, 0x17, 0x2A];
        let tiny = MethodBody::parse(&tiny_bytes)?;
        assert_eq!(tiny.code, &[0x17, 0x2A]);
        assert_eq!(tiny.max_stack, 8);
        assert!(tiny.local_var_sig_token.is_null());
        assert!(!tiny.init_locals);
        assert!(!tiny.has_more_sections);
        assert_eq!(tiny.exception_clauses.len(), 0);

        // Fat body: size = 3 dwords (0x3000), flags = 0x0013 (Fat | InitLocals)
        let mut fat_bytes = Vec::new();
        fat_bytes.extend_from_slice(&0x3013u16.to_le_bytes()); // flags_and_size
        fat_bytes.extend_from_slice(&12u16.to_le_bytes()); // max_stack
        fat_bytes.extend_from_slice(&3u32.to_le_bytes()); // code_size
        fat_bytes.extend_from_slice(&0x1100_0001u32.to_le_bytes()); // local_var_sig_token
        fat_bytes.extend_from_slice(&[0x00, 0x16, 0x2A]); // nop; ldc.i4.0; ret

        let fat = MethodBody::parse(&fat_bytes)?;
        assert_eq!(fat.code, &[0x00, 0x16, 0x2A]);
        assert_eq!(fat.max_stack, 12);
        assert_eq!(fat.local_var_sig_token.raw(), 0x1100_0001);
        assert!(fat.init_locals);
        assert!(!fat.has_more_sections);
        assert_eq!(fat.exception_clauses.len(), 0);
        Ok(())
    }

    #[test]
    fn parses_small_and_fat_eh_sections_with_chaining_and_alignment() -> Result<()> {
        // Fat body with 3 bytes of code + 1 byte alignment pad, followed by chained small & fat EH sections.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x301Bu16.to_le_bytes()); // Fat | MoreSects | InitLocals
        bytes.extend_from_slice(&8u16.to_le_bytes()); // max_stack
        bytes.extend_from_slice(&3u32.to_le_bytes()); // code_size (12 + 3 = 15, needs 1 pad byte to 16)
        bytes.extend_from_slice(&0u32.to_le_bytes()); // local_var_sig_token
        bytes.extend_from_slice(&[0x00, 0x00, 0x2A]); // 3 bytes of CIL
        bytes.push(0x00); // 4-byte alignment padding

        // Section 1: Small EH table (2 clauses => data_size = 4 + 24 = 28) with MoreSects set
        bytes.push(COR_ILMETHOD_SECT_EH_TABLE | COR_ILMETHOD_SECT_MORE_SECTS);
        bytes.push(28);
        bytes.extend_from_slice(&0u16.to_le_bytes());
        // Clause 0: Catch(0x01000005), try 0x00..0x10, handler 0x10..0x18
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0x0000u16.to_le_bytes());
        bytes.push(0x10);
        bytes.extend_from_slice(&0x0010u16.to_le_bytes());
        bytes.push(0x08);
        bytes.extend_from_slice(&0x0100_0005u32.to_le_bytes());
        // Clause 1: Finally, try 0x00..0x18, handler 0x18..0x20
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&0x0000u16.to_le_bytes());
        bytes.push(0x18);
        bytes.extend_from_slice(&0x0018u16.to_le_bytes());
        bytes.push(0x08);
        bytes.extend_from_slice(&0u32.to_le_bytes());

        // Section 2: Fat EH table (2 clauses => data_size = 4 + 48 = 52)
        bytes.push(COR_ILMETHOD_SECT_EH_TABLE | COR_ILMETHOD_SECT_FAT_FORMAT);
        bytes.push(52);
        bytes.push(0);
        bytes.push(0);
        // Clause 2: Fault, try 0x0000..0x0100, handler 0x0100..0x0120
        bytes.extend_from_slice(&EH_CLAUSE_FAULT.to_le_bytes());
        bytes.extend_from_slice(&0x0000u32.to_le_bytes());
        bytes.extend_from_slice(&0x0100u32.to_le_bytes());
        bytes.extend_from_slice(&0x0100u32.to_le_bytes());
        bytes.extend_from_slice(&0x0020u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        // Clause 3: Filter(0x0120), try 0x0000..0x0120, handler 0x0130..0x0150
        bytes.extend_from_slice(&EH_CLAUSE_FILTER.to_le_bytes());
        bytes.extend_from_slice(&0x0000u32.to_le_bytes());
        bytes.extend_from_slice(&0x0120u32.to_le_bytes());
        bytes.extend_from_slice(&0x0130u32.to_le_bytes());
        bytes.extend_from_slice(&0x0020u32.to_le_bytes());
        bytes.extend_from_slice(&0x0120u32.to_le_bytes());

        let body = MethodBody::parse(&bytes)?;
        assert!(body.has_more_sections);
        assert_eq!(body.exception_clauses.len(), 4);
        assert_eq!(
            body.exception_clauses[0],
            ExceptionClause {
                kind: ExceptionClauseKind::Catch(MetadataToken::from_raw(0x0100_0005)),
                try_offset: 0,
                try_length: 0x10,
                handler_offset: 0x10,
                handler_length: 0x08,
            }
        );
        assert!(body.exception_clauses[0].covers_try(0x0F));
        assert!(!body.exception_clauses[0].covers_try(0x10));
        assert!(body.exception_clauses[0].covers_handler(0x10));
        assert_eq!(body.exception_clauses[1].kind, ExceptionClauseKind::Finally);
        assert_eq!(body.exception_clauses[2].kind, ExceptionClauseKind::Fault);
        assert_eq!(
            body.exception_clauses[3].kind,
            ExceptionClauseKind::Filter {
                filter_offset: 0x0120
            }
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_or_truncated_method_bodies() {
        assert!(MethodBody::parse(&[]).is_err());
        assert!(MethodBody::parse(&[0x00]).is_err());
        assert!(MethodBody::parse(&[0x01]).is_err());
        // Tiny claiming 10 bytes but only 1 follows
        assert!(MethodBody::parse(&[(10 << 2) | 0x02, 0x2A]).is_err());
        // Truncated fat header
        assert!(MethodBody::parse(&[0x03, 0x30, 0x08]).is_err());
        // Fat header claiming 2 dwords (< 3)
        let mut bad_dwords = [0u8; 16];
        bad_dwords[0..2].copy_from_slice(&0x2003u16.to_le_bytes());
        assert!(MethodBody::parse(&bad_dwords).is_err());
        // Fat header with MoreSects set but missing extra section
        let mut missing_eh = Vec::new();
        missing_eh.extend_from_slice(&0x301Bu16.to_le_bytes());
        missing_eh.extend_from_slice(&8u16.to_le_bytes());
        missing_eh.extend_from_slice(&1u32.to_le_bytes());
        missing_eh.extend_from_slice(&0u32.to_le_bytes());
        missing_eh.push(0x2A);
        assert!(MethodBody::parse(&missing_eh).is_err());
    }
}
