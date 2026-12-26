//! Clean-room `ECMA-335` Partition III `CIL` instruction decoder for `ForgeCLR`.
//!
//! `forge-cil` decodes the verified core `CIL` instruction subset required by `VS-003`
//! through `VS-005` with zero unsafe code and zero panics. Any truncated immediate,
//! malformed branch target, or unknown/unsupported opcode returns a structured
//! [`forge_foundation::ForgeError`] in [`forge_foundation::ErrorDomain::Cil`] naming the
//! byte offset and opcode byte(s).
//!
//! # Examples
//!
//! ```
//! use forge_cil::{CilDecoder, Instruction};
//!
//! # fn main() -> forge_foundation::Result<()> {
//! let instructions = CilDecoder::decode_all(&[0x02, 0x03, 0x58, 0x2A])?;
//! assert_eq!(instructions.len(), 4);
//! assert_eq!(instructions[0].instruction, Instruction::LdArg(0));
//! assert_eq!(instructions[1].instruction, Instruction::LdArg(1));
//! assert_eq!(instructions[2].instruction, Instruction::Add);
//! assert_eq!(instructions[3].instruction, Instruction::Ret);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod decoder;

pub use decoder::{CilDecoder, DecodedInstruction, Instruction};
