//! `ECMA-335` II.25.4.5 `CIL` method body header parser (Tiny and Fat formats).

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

/// Parsed `CIL` method body header and bytecode slice (`ECMA-335` II.25.4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
}

impl<'a> MethodBody<'a> {
    /// Parses a Tiny or Fat `CIL` method body starting at byte 0 of `bytes`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Metadata`] if `bytes`
    /// is empty, has an invalid header format tag, specifies an invalid Fat header size, or
    /// truncates the `CIL` code payload.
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
                Ok(Self {
                    code,
                    max_stack,
                    local_var_sig_token,
                    init_locals: (flags & COR_ILMETHOD_INIT_LOCALS) != 0,
                    has_more_sections: (flags & COR_ILMETHOD_MORE_SECTS) != 0,
                })
            }
            tag => Err(
                ForgeError::metadata(268, "invalid CIL method body header format tag")
                    .with_context(format!("first_byte=0x{first:02X}, tag=0x{tag:02X}")),
            ),
        }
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

        // Fat body: size = 3 dwords (0x3000), flags = 0x001B (Fat | MoreSects | InitLocals)
        let mut fat_bytes = Vec::new();
        fat_bytes.extend_from_slice(&0x301Bu16.to_le_bytes()); // flags_and_size
        fat_bytes.extend_from_slice(&12u16.to_le_bytes()); // max_stack
        fat_bytes.extend_from_slice(&3u32.to_le_bytes()); // code_size
        fat_bytes.extend_from_slice(&0x1100_0001u32.to_le_bytes()); // local_var_sig_token
        fat_bytes.extend_from_slice(&[0x00, 0x16, 0x2A]); // nop; ldc.i4.0; ret

        let fat = MethodBody::parse(&fat_bytes)?;
        assert_eq!(fat.code, &[0x00, 0x16, 0x2A]);
        assert_eq!(fat.max_stack, 12);
        assert_eq!(fat.local_var_sig_token.raw(), 0x1100_0001);
        assert!(fat.init_locals);
        assert!(fat.has_more_sections);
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
    }
}
