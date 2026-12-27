//! PE32+ Windows x64 `UNWIND_INFO` & `UNWIND_CODE` binary encoder.
//!
//! Produces exact Microsoft x64 Exception Handling metadata (`Version = 1`, `PrologSize`,
//! `UWOP_PUSH_NONVOL`, `UWOP_ALLOC_SMALL`, `UWOP_ALLOC_LARGE`, `UWOP_SET_FPREG`, 4-byte
//! padded) for registration with `RtlAddFunctionTable`.

use forge_foundation::{ForgeError, Result};

use crate::x64::{Reg, Xmm};

/// `UWOP_PUSH_NONVOL` (`0`): push a non-volatile integer register.
const UWOP_PUSH_NONVOL: u8 = 0;
/// `UWOP_ALLOC_LARGE` (`1`): allocate a large-sized area on the stack (`> 128` bytes).
const UWOP_ALLOC_LARGE: u8 = 1;
/// `UWOP_ALLOC_SMALL` (`2`): allocate a small-sized area on the stack (`8..=128` bytes).
const UWOP_ALLOC_SMALL: u8 = 2;
/// `UWOP_SET_FPREG` (`3`): establish the frame pointer register from `RSP`.
const UWOP_SET_FPREG: u8 = 3;
/// `UWOP_SAVE_XMM128` (`8`): save a non-volatile 128-bit XMM register at a 16-byte-scaled offset.
const UWOP_SAVE_XMM128: u8 = 8;

/// Single prologue unwind operation recorded for PE32+ x64 `UNWIND_INFO` encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnwindOp {
    /// Non-volatile register push completing at `prolog_offset` bytes from function entry.
    PushNonVol {
        /// Byte offset immediately after the `push` instruction in the prologue.
        prolog_offset: u8,
        /// Non-volatile register pushed (`RBX`, `RBP`, `RDI`, `RSI`, `R12`..`R15`).
        reg: Reg,
    },
    /// Frame pointer establishment (`mov rbp, rsp`) completing at `prolog_offset`.
    SetFpReg {
        /// Byte offset immediately after `mov <fp>, rsp` in the prologue.
        prolog_offset: u8,
    },
    /// Stack allocation (`sub rsp, size`) completing at `prolog_offset` (`size` must be a
    /// non-zero multiple of 8 bytes).
    AllocStack {
        /// Byte offset immediately after `sub rsp, size` in the prologue.
        prolog_offset: u8,
        /// Allocation size in bytes (non-zero multiple of 8).
        size: u32,
    },
    /// Non-volatile 128-bit XMM register save (`movaps [rsp + offset], xmmN`) completing at
    /// `prolog_offset` (`offset` must be a 16-byte-aligned displacement from `RSP`).
    SaveXmm128 {
        /// Byte offset immediately after the `movaps` instruction in the prologue.
        prolog_offset: u8,
        /// Non-volatile XMM register saved (`Xmm6..=Xmm15`).
        xmm: Xmm,
        /// 16-byte-aligned byte offset from `RSP`.
        offset: u32,
    },
}

impl UnwindOp {
    const fn prolog_offset(self) -> u8 {
        match self {
            Self::PushNonVol { prolog_offset, .. }
            | Self::SetFpReg { prolog_offset }
            | Self::AllocStack { prolog_offset, .. }
            | Self::SaveXmm128 { prolog_offset, .. } => prolog_offset,
        }
    }
}

/// Builder for PE32+ Windows x64 `UNWIND_INFO` byte arrays.
#[derive(Debug, Clone, Default)]
pub struct UnwindInfoBuilder {
    frame_register: u8,
    frame_offset_scaled: u8,
    ops: Vec<UnwindOp>,
}

impl UnwindInfoBuilder {
    /// Creates a new [`UnwindInfoBuilder`] with no frame pointer configured.
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures the frame pointer register (for example [`Reg::Rbp`]) and scaled offset
    /// (`offset_bytes / 16`, in `0..=15`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `frame_offset_scaled > 15`.
    pub fn with_frame_register(mut self, reg: Reg, frame_offset_scaled: u8) -> Result<Self> {
        if frame_offset_scaled > 15 {
            return Err(ForgeError::runtime(
                750,
                format!("x64 UNWIND_INFO frame offset {frame_offset_scaled} exceeds 15"),
            ));
        }
        self.frame_register = reg.code();
        self.frame_offset_scaled = frame_offset_scaled;
        Ok(self)
    }

    /// Appends a prologue [`UnwindOp`]. Operations may be added in emission order; [`Self::build`]
    /// automatically emits `UNWIND_CODE` slots in descending `prolog_offset` order as required
    /// by the Windows x64 SEH specification.
    pub fn push_op(&mut self, op: UnwindOp) {
        self.ops.push(op);
    }

    /// Encodes the PE32+ `UNWIND_INFO` header and 4-byte-aligned `UNWIND_CODE` slot array.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any `AllocStack` size is zero or not 8-byte aligned, any
    /// operation offset exceeds `prolog_size`, or the total `UNWIND_CODE` slot count exceeds
    /// `u8::MAX`.
    pub fn build(&self, prolog_size: u8) -> Result<Vec<u8>> {
        // Windows x64 SEH requires unwind codes sorted in descending order of prolog offset.
        let mut sorted: Vec<(usize, UnwindOp)> = self.ops.iter().copied().enumerate().collect();
        sorted.sort_by(|(idx_a, a), (idx_b, b)| {
            b.prolog_offset()
                .cmp(&a.prolog_offset())
                .then_with(|| idx_b.cmp(idx_a))
        });

        let mut slots: Vec<u16> = Vec::new();
        for (_, op) in sorted {
            if op.prolog_offset() > prolog_size {
                return Err(ForgeError::runtime(
                    751,
                    format!(
                        "unwind op offset {} exceeds prologue size {prolog_size}",
                        op.prolog_offset()
                    ),
                ));
            }
            match op {
                UnwindOp::PushNonVol { prolog_offset, reg } => {
                    let op_byte = (reg.code() << 4) | UWOP_PUSH_NONVOL;
                    slots.push(u16::from_le_bytes([prolog_offset, op_byte]));
                }
                UnwindOp::SetFpReg { prolog_offset } => {
                    let op_byte = UWOP_SET_FPREG;
                    slots.push(u16::from_le_bytes([prolog_offset, op_byte]));
                }
                UnwindOp::AllocStack {
                    prolog_offset,
                    size,
                } => {
                    if size == 0 || !size.is_multiple_of(8) {
                        return Err(ForgeError::runtime(
                            752,
                            format!(
                                "x64 UNWIND_INFO stack allocation ({size}) must be a non-zero multiple of 8"
                            ),
                        ));
                    }
                    if size <= 128 {
                        // UWOP_ALLOC_SMALL: OpInfo = (size - 8) / 8 (fits in 0..=15).
                        let op_info = u8::try_from((size - 8) / 8).map_err(|_| {
                            ForgeError::runtime(752, "UWOP_ALLOC_SMALL encoding overflow")
                        })?;
                        let op_byte = (op_info << 4) | UWOP_ALLOC_SMALL;
                        slots.push(u16::from_le_bytes([prolog_offset, op_byte]));
                    } else if let Ok(scaled) = u16::try_from(size / 8) {
                        // UWOP_ALLOC_LARGE with OpInfo = 0: 1 extra u16 slot = size / 8.
                        let op_byte = UWOP_ALLOC_LARGE;
                        slots.push(u16::from_le_bytes([prolog_offset, op_byte]));
                        slots.push(scaled);
                    } else {
                        // UWOP_ALLOC_LARGE with OpInfo = 1: 2 extra u16 slots = raw u32 size.
                        let op_byte = (1u8 << 4) | UWOP_ALLOC_LARGE;
                        let raw_bytes = size.to_le_bytes();
                        slots.push(u16::from_le_bytes([prolog_offset, op_byte]));
                        slots.push(u16::from_le_bytes([raw_bytes[0], raw_bytes[1]]));
                        slots.push(u16::from_le_bytes([raw_bytes[2], raw_bytes[3]]));
                    }
                }
                UnwindOp::SaveXmm128 {
                    prolog_offset,
                    xmm,
                    offset,
                } => {
                    if !offset.is_multiple_of(16) {
                        return Err(ForgeError::runtime(
                            752,
                            format!(
                                "x64 UWOP_SAVE_XMM128 offset ({offset}) must be a multiple of 16"
                            ),
                        ));
                    }
                    let scaled = u16::try_from(offset / 16).map_err(|_| {
                        ForgeError::runtime(752, "UWOP_SAVE_XMM128 scaled offset exceeds u16::MAX")
                    })?;
                    let op_byte = (xmm.code() << 4) | UWOP_SAVE_XMM128;
                    slots.push(u16::from_le_bytes([prolog_offset, op_byte]));
                    slots.push(scaled);
                }
            }
        }

        let count_of_codes = u8::try_from(slots.len())
            .map_err(|_| ForgeError::runtime(753, "x64 UNWIND_INFO slot count exceeds u8::MAX"))?;

        let padded_slots = if slots.len() % 2 == 1 {
            slots.len() + 1
        } else {
            slots.len()
        };
        let mut out = Vec::with_capacity(4 + padded_slots * 2);

        // Byte 0: Version = 1 (bits 0..3), Flags = 0 (bits 3..8).
        out.push(0x01);
        // Byte 1: SizeOfProlog.
        out.push(prolog_size);
        // Byte 2: CountOfCodes (unpadded slot count).
        out.push(count_of_codes);
        // Byte 3: FrameRegister (bits 0..4) | FrameOffset (bits 4..8).
        out.push((self.frame_offset_scaled << 4) | (self.frame_register & 0x0F));

        for slot in &slots {
            out.extend_from_slice(&slot.to_le_bytes());
        }
        // Pad to 4-byte boundary when CountOfCodes is odd (required by PE32+ x64 SEH).
        if slots.len() % 2 == 1 {
            out.extend_from_slice(&0u16.to_le_bytes());
        }

        Ok(out)
    }
}
