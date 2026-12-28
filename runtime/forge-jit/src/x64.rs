//! Clean-room Windows x64 (`x86-64`) machine code assembler (`#![forbid(unsafe_code)]` via
//! workspace lint).
//!
//! Supports full REX (`W/R/X/B`), ModR/M, SIB, disp8/disp32, imm32/imm64 encoding, and
//! forward/backward `rel32` label relocation patching for jumps and calls.

use forge_foundation::{ForgeError, Result};

/// General-purpose 64-bit x86-64 architectural registers in hardware encoding order (`0..=15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Reg {
    /// `RAX` / `EAX` / `AL` (encoding `0`, volatile return register).
    Rax = 0,
    /// `RCX` / `ECX` / `CL` (encoding `1`, Win64 arg 0, shift count).
    Rcx = 1,
    /// `RDX` / `EDX` / `DL` (encoding `2`, Win64 arg 1, div/rem high word).
    Rdx = 2,
    /// `RBX` / `EBX` / `BL` (encoding `3`, non-volatile).
    Rbx = 3,
    /// `RSP` / `ESP` / `SPL` (encoding `4`, stack pointer).
    Rsp = 4,
    /// `RBP` / `EBP` / `BPL` (encoding `5`, non-volatile frame pointer).
    Rbp = 5,
    /// `RSI` / `ESI` / `SIL` (encoding `6`, non-volatile on Win64).
    Rsi = 6,
    /// `RDI` / `EDI` / `DIL` (encoding `7`, non-volatile on Win64).
    Rdi = 7,
    /// `R8` / `R8D` / `R8B` (encoding `8`, Win64 arg 2).
    R8 = 8,
    /// `R9` / `R9D` / `R9B` (encoding `9`, Win64 arg 3).
    R9 = 9,
    /// `R10` / `R10D` / `R10B` (encoding `10`, volatile scratch).
    R10 = 10,
    /// `R11` / `R11D` / `R11B` (encoding `11`, volatile scratch).
    R11 = 11,
    /// `R12` / `R12D` / `R12B` (encoding `12`, non-volatile).
    R12 = 12,
    /// `R13` / `R13D` / `R13B` (encoding `13`, non-volatile).
    R13 = 13,
    /// `R14` / `R14D` / `R14B` (encoding `14`, non-volatile).
    R14 = 14,
    /// `R15` / `R15D` / `R15B` (encoding `15`, non-volatile).
    R15 = 15,
}

/// 128-bit SSE2 XMM architectural registers in hardware encoding order (`0..=15`).
///
/// Under the Windows x64 ABI, `Xmm0..=Xmm5` are volatile (`Xmm0..=Xmm3` carry float/double
/// arguments 0..3 and `Xmm0` carries float/double return values), while `Xmm6..=Xmm15` are
/// non-volatile (callee-saved).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Xmm {
    /// `XMM0` (volatile, Win64 float arg 0 and float return register).
    Xmm0 = 0,
    /// `XMM1` (volatile, Win64 float arg 1).
    Xmm1 = 1,
    /// `XMM2` (volatile, Win64 float arg 2).
    Xmm2 = 2,
    /// `XMM3` (volatile, Win64 float arg 3).
    Xmm3 = 3,
    /// `XMM4` (volatile scratch).
    Xmm4 = 4,
    /// `XMM5` (volatile scratch).
    Xmm5 = 5,
    /// `XMM6` (non-volatile on Win64).
    Xmm6 = 6,
    /// `XMM7` (non-volatile on Win64).
    Xmm7 = 7,
    /// `XMM8` (non-volatile on Win64).
    Xmm8 = 8,
    /// `XMM9` (non-volatile on Win64).
    Xmm9 = 9,
    /// `XMM10` (non-volatile on Win64).
    Xmm10 = 10,
    /// `XMM11` (non-volatile on Win64).
    Xmm11 = 11,
    /// `XMM12` (non-volatile on Win64).
    Xmm12 = 12,
    /// `XMM13` (non-volatile on Win64).
    Xmm13 = 13,
    /// `XMM14` (non-volatile on Win64).
    Xmm14 = 14,
    /// `XMM15` (non-volatile on Win64).
    Xmm15 = 15,
}

impl Xmm {
    /// Returns the 4-bit hardware XMM register number (`0..=15`).
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Returns the low 3 bits (`0..=7`) encoded in ModR/M.
    pub const fn low3(self) -> u8 {
        (self as u8) & 0x07
    }

    /// Returns `true` if this register requires a REX extension bit (`Xmm8..=Xmm15`).
    pub const fn is_ext(self) -> bool {
        (self as u8) >= 8
    }
}

impl Reg {
    /// Returns the 4-bit hardware register number (`0..=15`), also used in PE32+ `UNWIND_CODE`.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Returns the low 3 bits (`0..=7`) encoded in ModR/M, SIB, or opcode `+rd`.
    pub const fn low3(self) -> u8 {
        (self as u8) & 0x07
    }

    /// Returns `true` if this register requires a REX extension bit (`R8..=R15`).
    pub const fn is_ext(self) -> bool {
        (self as u8) >= 8
    }

    /// Returns `true` if accessing this register's low 8-bit subregister requires a REX
    /// prefix (`SPL`, `BPL`, `SIL`, `DIL`, or `R8B..=R15B`).
    pub const fn needs_rex_for_byte(self) -> bool {
        (self as u8) >= 4
    }
}

/// x86-64 condition code nibbles (`cc` in `0F 80+cc` `Jcc` and `0F 90+cc` `SETcc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Cond {
    /// Overflow (`OF == 1`, `0x0`, set on signed arithmetic overflow and `mul` high-half != 0).
    O = 0x0,
    /// Equal / Zero (`ZF == 1`, `0x4`).
    E = 0x4,
    /// Not equal / Not zero (`ZF == 0`, `0x5`).
    Ne = 0x5,
    /// Signed greater (`ZF == 0 && SF == OF`, `0xF`).
    G = 0xF,
    /// Signed greater-or-equal (`SF == OF`, `0xD`).
    Ge = 0xD,
    /// Signed less (`SF != OF`, `0xC`).
    L = 0xC,
    /// Signed less-or-equal (`ZF == 1 || SF != OF`, `0xE`).
    Le = 0xE,
    /// Unsigned above (`CF == 0 && ZF == 0`, `0x7`).
    A = 0x7,
    /// Unsigned above-or-equal (`CF == 0`, `0x3`).
    Ae = 0x3,
    /// Unsigned below (`CF == 1`, `0x2`).
    B = 0x2,
    /// Unsigned below-or-equal (`CF == 1 || ZF == 1`, `0x6`).
    Be = 0x6,
    /// Parity / unordered (`PF == 1`, `0xA`, set by `ucomisd`/`ucomiss` on `NaN`).
    P = 0xA,
    /// Not parity / ordered (`PF == 0`, `0xB`, clear on ordered `ucomisd`/`ucomiss`).
    Np = 0xB,
    /// Not sign / non-negative (`SF == 0`, `0x9`).
    Ns = 0x9,
}

impl Cond {
    /// Returns the 4-bit x86-64 condition code nibble.
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// Symbolic code label bound inside an [`Assembler`] buffer for jump and call patching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Label(usize);

#[derive(Debug, Clone, Copy)]
struct Reloc {
    /// Offset of the 4-byte `rel32` field inside `buf`.
    patch_offset: usize,
    /// Target label to resolve.
    target: Label,
}

/// Clean-room x86-64 machine code assembler with `rel32` branch/call relocation patching.
#[derive(Debug, Default)]
pub struct Assembler {
    buf: Vec<u8>,
    labels: Vec<Option<usize>>,
    relocs: Vec<Reloc>,
}

impl Assembler {
    /// Creates an empty [`Assembler`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current byte offset in the emitted machine code stream.
    pub const fn offset(&self) -> usize {
        self.buf.len()
    }

    /// Allocates a new unbound [`Label`].
    pub fn create_label(&mut self) -> Label {
        let id = self.labels.len();
        self.labels.push(None);
        Label(id)
    }

    /// Binds `label` to the current byte offset in the code stream.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `label` was already bound or is invalid.
    pub fn bind_label(&mut self, label: Label) -> Result<()> {
        let slot = self.labels.get_mut(label.0).ok_or_else(|| {
            ForgeError::runtime(740, format!("invalid assembler label {}", label.0))
        })?;
        if slot.is_some() {
            return Err(ForgeError::runtime(
                741,
                format!("assembler label {} bound more than once", label.0),
            ));
        }
        *slot = Some(self.buf.len());
        Ok(())
    }

    /// Resolves all recorded `rel32` jump and call relocations and returns the finalized
    /// machine code bytes.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any referenced label is unbound or a `rel32` displacement
    /// overflows `i32`.
    pub fn finish(mut self) -> Result<Vec<u8>> {
        for reloc in &self.relocs {
            let target_offset = self
                .labels
                .get(reloc.target.0)
                .and_then(|opt| *opt)
                .ok_or_else(|| {
                    ForgeError::runtime(
                        742,
                        format!(
                            "unbound assembler label {} referenced by branch/call",
                            reloc.target.0
                        ),
                    )
                })?;
            let next_rip = reloc
                .patch_offset
                .checked_add(4)
                .ok_or_else(|| ForgeError::runtime(743, "rel32 next_rip overflow"))?;
            let target_i64 = i64::try_from(target_offset)
                .map_err(|_| ForgeError::runtime(743, "target offset exceeds i64"))?;
            let next_i64 = i64::try_from(next_rip)
                .map_err(|_| ForgeError::runtime(743, "next_rip exceeds i64"))?;
            let disp_i64 = target_i64 - next_i64;
            let disp = i32::try_from(disp_i64).map_err(|_| {
                ForgeError::runtime(
                    744,
                    format!("x64 rel32 displacement out of range: {disp_i64}"),
                )
            })?;
            self.buf[reloc.patch_offset..reloc.patch_offset + 4]
                .copy_from_slice(&disp.to_le_bytes());
        }
        Ok(self.buf)
    }

    /// Emits `nop` (`90`).
    pub fn nop(&mut self) {
        self.buf.push(0x90);
    }

    /// Emits `ret` (`C3`).
    pub fn ret(&mut self) {
        self.buf.push(0xC3);
    }

    /// Emits `push reg`.
    pub fn push(&mut self, reg: Reg) {
        if reg.is_ext() {
            self.buf.push(0x41);
        }
        self.buf.push(0x50 + reg.low3());
    }

    /// Emits `pop reg`.
    pub fn pop(&mut self, reg: Reg) {
        if reg.is_ext() {
            self.buf.push(0x41);
        }
        self.buf.push(0x58 + reg.low3());
    }

    /// Emits `mov dst, src` (64-bit register-to-register).
    pub fn mov_rr64(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, src.is_ext(), false, dst.is_ext(), false);
        self.buf.push(0x89);
        self.buf.push(modrm(3, src.low3(), dst.low3()));
    }

    /// Emits `mov dst32, src32` (32-bit register-to-register, zero-extending into 64-bit `dst`).
    pub fn mov_rr32(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(false, src.is_ext(), false, dst.is_ext(), false);
        self.buf.push(0x89);
        self.buf.push(modrm(3, src.low3(), dst.low3()));
    }

    /// Emits `mov dst32, imm32` (zero-extends `imm32` into 64-bit `dst`).
    pub fn mov_ri32(&mut self, dst: Reg, imm: i32) {
        if dst.is_ext() {
            self.buf.push(0x41);
        }
        self.buf.push(0xB8 + dst.low3());
        self.buf.extend_from_slice(&imm.to_le_bytes());
    }

    /// Emits `mov dst64, imm64` (`REX.W B8+rd id/io`).
    pub fn mov_ri64(&mut self, dst: Reg, imm: i64) {
        self.emit_rex(true, false, false, dst.is_ext(), false);
        self.buf.push(0xB8 + dst.low3());
        self.buf.extend_from_slice(&imm.to_le_bytes());
    }

    /// Emits `mov dst64, [base + disp]`.
    pub fn mov_rm64(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(true, dst.is_ext(), false, base.is_ext(), false);
        self.buf.push(0x8B);
        self.emit_mem(dst.low3(), base, disp);
    }

    /// Emits `mov [base + disp], src64`.
    pub fn mov_mr64(&mut self, base: Reg, disp: i32, src: Reg) {
        self.emit_rex(true, src.is_ext(), false, base.is_ext(), false);
        self.buf.push(0x89);
        self.emit_mem(src.low3(), base, disp);
    }

    /// Emits `mov dst32, [base + disp]` (zero-extends into 64-bit `dst`).
    pub fn mov_rm32(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(false, dst.is_ext(), false, base.is_ext(), false);
        self.buf.push(0x8B);
        self.emit_mem(dst.low3(), base, disp);
    }

    /// Emits `mov [base + disp], src32`.
    pub fn mov_mr32(&mut self, base: Reg, disp: i32, src: Reg) {
        self.emit_rex(false, src.is_ext(), false, base.is_ext(), false);
        self.buf.push(0x89);
        self.emit_mem(src.low3(), base, disp);
    }

    /// Emits `mov dst32, [base + index*scale]` (scale must be `1`, `2`, `4`, or `8`;
    /// `index` must not be `Reg::Rsp`; zero-extends 32-bit result into 64-bit `dst`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `index == Reg::Rsp` or `scale` is not in `{1, 2, 4, 8}`.
    pub fn mov_rm32_indexed(&mut self, dst: Reg, base: Reg, index: Reg, scale: u8) -> Result<()> {
        let ss = sib_scale_bits(scale)?;
        if index == Reg::Rsp {
            return Err(ForgeError::runtime(
                745,
                "x64 SIB index register cannot be RSP",
            ));
        }
        self.emit_rex(false, dst.is_ext(), index.is_ext(), base.is_ext(), false);
        self.buf.push(0x8B);
        self.emit_sib_mem(dst.low3(), base, index, ss);
        Ok(())
    }

    /// Emits `mov [base + index*scale], src32` (scale must be `1`, `2`, `4`, or `8`;
    /// `index` must not be `Reg::Rsp`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `index == Reg::Rsp` or `scale` is not in `{1, 2, 4, 8}`.
    pub fn mov_mr32_indexed(&mut self, base: Reg, index: Reg, scale: u8, src: Reg) -> Result<()> {
        let ss = sib_scale_bits(scale)?;
        if index == Reg::Rsp {
            return Err(ForgeError::runtime(
                745,
                "x64 SIB index register cannot be RSP",
            ));
        }
        self.emit_rex(false, src.is_ext(), index.is_ext(), base.is_ext(), false);
        self.buf.push(0x89);
        self.emit_sib_mem(src.low3(), base, index, ss);
        Ok(())
    }

    /// Emits `mov dst64, [base + index*scale]` (scale must be `1`, `2`, `4`, or `8`;
    /// `index` must not be `Reg::Rsp`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `index == Reg::Rsp` or `scale` is not in `{1, 2, 4, 8}`.
    pub fn mov_rm64_indexed(&mut self, dst: Reg, base: Reg, index: Reg, scale: u8) -> Result<()> {
        let ss = sib_scale_bits(scale)?;
        if index == Reg::Rsp {
            return Err(ForgeError::runtime(
                745,
                "x64 SIB index register cannot be RSP",
            ));
        }
        self.emit_rex(true, dst.is_ext(), index.is_ext(), base.is_ext(), false);
        self.buf.push(0x8B);
        self.emit_sib_mem(dst.low3(), base, index, ss);
        Ok(())
    }

    /// Emits `mov [base + index*scale], src64` (scale must be `1`, `2`, `4`, or `8`;
    /// `index` must not be `Reg::Rsp`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `index == Reg::Rsp` or `scale` is not in `{1, 2, 4, 8}`.
    pub fn mov_mr64_indexed(&mut self, base: Reg, index: Reg, scale: u8, src: Reg) -> Result<()> {
        let ss = sib_scale_bits(scale)?;
        if index == Reg::Rsp {
            return Err(ForgeError::runtime(
                745,
                "x64 SIB index register cannot be RSP",
            ));
        }
        self.emit_rex(true, src.is_ext(), index.is_ext(), base.is_ext(), false);
        self.buf.push(0x89);
        self.emit_sib_mem(src.low3(), base, index, ss);
        Ok(())
    }

    /// Emits `movzx dst32, byte ptr [base + index*scale]` (scale must be `1`, `2`, `4`, or `8`;
    /// `index` must not be `Reg::Rsp`; zero-extends unsigned 8-bit element into 64-bit `dst`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `index == Reg::Rsp` or `scale` is not in `{1, 2, 4, 8}`.
    pub fn movzx_rm8_indexed(&mut self, dst: Reg, base: Reg, index: Reg, scale: u8) -> Result<()> {
        let ss = sib_scale_bits(scale)?;
        if index == Reg::Rsp {
            return Err(ForgeError::runtime(
                745,
                "x64 SIB index register cannot be RSP",
            ));
        }
        self.emit_rex(false, dst.is_ext(), index.is_ext(), base.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0xB6]);
        self.emit_sib_mem(dst.low3(), base, index, ss);
        Ok(())
    }

    /// Emits `mov byte ptr [base + index*scale], src8` (scale must be `1`, `2`, `4`, or `8`;
    /// `index` must not be `Reg::Rsp`). Automatically forces a REX prefix when `src` is
    /// `SPL`/`BPL`/`SIL`/`DIL` or `R8B..=R15B` so low byte registers are encoded rather than
    /// `AH`/`CH`/`DH`/`BH`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `index == Reg::Rsp` or `scale` is not in `{1, 2, 4, 8}`.
    pub fn mov_mr8_indexed(&mut self, base: Reg, index: Reg, scale: u8, src: Reg) -> Result<()> {
        let ss = sib_scale_bits(scale)?;
        if index == Reg::Rsp {
            return Err(ForgeError::runtime(
                745,
                "x64 SIB index register cannot be RSP",
            ));
        }
        self.emit_rex(
            false,
            src.is_ext(),
            index.is_ext(),
            base.is_ext(),
            src.needs_rex_for_byte(),
        );
        self.buf.push(0x88);
        self.emit_sib_mem(src.low3(), base, index, ss);
        Ok(())
    }

    /// Emits `movzx dst32, word ptr [base + index*scale]` (scale must be `1`, `2`, `4`, or `8`;
    /// `index` must not be `Reg::Rsp`; zero-extends unsigned 16-bit element into 64-bit `dst`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `index == Reg::Rsp` or `scale` is not in `{1, 2, 4, 8}`.
    pub fn movzx_rm16_indexed(&mut self, dst: Reg, base: Reg, index: Reg, scale: u8) -> Result<()> {
        let ss = sib_scale_bits(scale)?;
        if index == Reg::Rsp {
            return Err(ForgeError::runtime(
                745,
                "x64 SIB index register cannot be RSP",
            ));
        }
        self.emit_rex(false, dst.is_ext(), index.is_ext(), base.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0xB7]);
        self.emit_sib_mem(dst.low3(), base, index, ss);
        Ok(())
    }

    /// Emits `mov word ptr [base + index*scale], src16` (scale must be `1`, `2`, `4`, or `8`;
    /// `index` must not be `Reg::Rsp`). Emits the legacy `0x66` operand-size override prefix
    /// before any optional REX prefix as required by the x86-64 encoding rules.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `index == Reg::Rsp` or `scale` is not in `{1, 2, 4, 8}`.
    pub fn mov_mr16_indexed(&mut self, base: Reg, index: Reg, scale: u8, src: Reg) -> Result<()> {
        let ss = sib_scale_bits(scale)?;
        if index == Reg::Rsp {
            return Err(ForgeError::runtime(
                745,
                "x64 SIB index register cannot be RSP",
            ));
        }
        self.buf.push(0x66);
        self.emit_rex(false, src.is_ext(), index.is_ext(), base.is_ext(), false);
        self.buf.push(0x89);
        self.emit_sib_mem(src.low3(), base, index, ss);
        Ok(())
    }

    /// Emits `mov dword ptr [base + disp], imm32`.
    pub fn mov_mi32(&mut self, base: Reg, disp: i32, imm: i32) {
        if base.is_ext() {
            self.buf.push(0x41);
        }
        self.buf.push(0xC7);
        self.emit_mem(0, base, disp);
        self.buf.extend_from_slice(&imm.to_le_bytes());
    }

    /// Emits `lea dst64, [base + disp]`.
    pub fn lea_rm64(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(true, dst.is_ext(), false, base.is_ext(), false);
        self.buf.push(0x8D);
        self.emit_mem(dst.low3(), base, disp);
    }

    /// Emits `movsxd dst64, src32` (sign-extend 32-bit to 64-bit).
    pub fn movsxd(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, dst.is_ext(), false, src.is_ext(), false);
        self.buf.push(0x63);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `movsx dst32, src8` (sign-extend 8-bit to 32-bit).
    pub fn movsx_r32_r8(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(
            false,
            dst.is_ext(),
            false,
            src.is_ext(),
            src.needs_rex_for_byte(),
        );
        self.buf.extend_from_slice(&[0x0F, 0xBE]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `movsx dst32, src16` (sign-extend 16-bit to 32-bit).
    pub fn movsx_r32_r16(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(false, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0xBF]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `movzx dst32, src8` (zero-extend 8-bit to 32-bit).
    pub fn movzx_r32_r8(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(
            false,
            dst.is_ext(),
            false,
            src.is_ext(),
            src.needs_rex_for_byte(),
        );
        self.buf.extend_from_slice(&[0x0F, 0xB6]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `movzx dst32, src16` (zero-extend 16-bit to 32-bit).
    pub fn movzx_r32_r16(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(false, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0xB7]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `add dst32, src32`.
    pub fn add_rr32(&mut self, dst: Reg, src: Reg) {
        self.emit_alu_rr(false, 0x01, dst, src);
    }

    /// Emits `add dst64, src64`.
    pub fn add_rr64(&mut self, dst: Reg, src: Reg) {
        self.emit_alu_rr(true, 0x01, dst, src);
    }

    /// Emits `add dst64, imm32` (uses compact `imm8` encoding when in `i8` range).
    pub fn add_ri64(&mut self, dst: Reg, imm: i32) {
        self.emit_alu_ri(true, 0, dst, imm);
    }

    /// Emits `add dst32, imm32` (uses compact `imm8` encoding when in `i8` range).
    pub fn add_ri32(&mut self, dst: Reg, imm: i32) {
        self.emit_alu_ri(false, 0, dst, imm);
    }

    /// Emits `sub dst32, src32`.
    pub fn sub_rr32(&mut self, dst: Reg, src: Reg) {
        self.emit_alu_rr(false, 0x29, dst, src);
    }

    /// Emits `sub dst64, src64`.
    pub fn sub_rr64(&mut self, dst: Reg, src: Reg) {
        self.emit_alu_rr(true, 0x29, dst, src);
    }

    /// Emits `sub dst64, imm32` (uses compact `imm8` encoding when in `i8` range).
    pub fn sub_ri64(&mut self, dst: Reg, imm: i32) {
        self.emit_alu_ri(true, 5, dst, imm);
    }

    /// Emits `sub dst32, imm32` (uses compact `imm8` encoding when in `i8` range).
    pub fn sub_ri32(&mut self, dst: Reg, imm: i32) {
        self.emit_alu_ri(false, 5, dst, imm);
    }

    /// Emits `imul dst32, src32`.
    pub fn imul_rr32(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(false, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0xAF]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `imul dst64, src64`.
    pub fn imul_rr64(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0xAF]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `imul dst32, src32, imm32` (uses compact `imm8` `6B` when in `i8` range).
    pub fn imul_rri32(&mut self, dst: Reg, src: Reg, imm: i32) {
        self.emit_imul_rri(false, dst, src, imm);
    }

    /// Emits `imul dst64, src64, imm32` (sign-extended `imm32`, compact `6B` in `i8` range).
    pub fn imul_rri64(&mut self, dst: Reg, src: Reg, imm: i32) {
        self.emit_imul_rri(true, dst, src, imm);
    }

    /// Emits `mul src32` (unsigned `EDX:EAX = EAX * src32`, setting `CF = OF = 1` iff `EDX != 0`).
    pub fn mul32(&mut self, src: Reg) {
        self.emit_unary_f7(false, 4, src);
    }

    /// Emits `mul src64` (unsigned `RDX:RAX = RAX * src64`, setting `CF = OF = 1` iff `RDX != 0`).
    pub fn mul64(&mut self, src: Reg) {
        self.emit_unary_f7(true, 4, src);
    }

    /// Emits `cdq` (sign-extend `EAX` into `EDX:EAX`).
    pub fn cdq(&mut self) {
        self.buf.push(0x99);
    }

    /// Emits `cqo` (sign-extend `RAX` into `RDX:RAX`).
    pub fn cqo(&mut self) {
        self.buf.extend_from_slice(&[0x48, 0x99]);
    }

    /// Emits `idiv src32` (`EDX:EAX / src32 -> EAX quot, EDX rem`).
    pub fn idiv32(&mut self, src: Reg) {
        self.emit_unary_f7(false, 7, src);
    }

    /// Emits `idiv src64` (`RDX:RAX / src64 -> RAX quot, RDX rem`).
    pub fn idiv64(&mut self, src: Reg) {
        self.emit_unary_f7(true, 7, src);
    }

    /// Emits `div src32` (unsigned `EDX:EAX / src32 -> EAX quot, EDX rem`).
    pub fn div32(&mut self, src: Reg) {
        self.emit_unary_f7(false, 6, src);
    }

    /// Emits `div src64` (unsigned `RDX:RAX / src64 -> RAX quot, RDX rem`).
    pub fn div64(&mut self, src: Reg) {
        self.emit_unary_f7(true, 6, src);
    }

    /// Emits `neg dst32`.
    pub fn neg32(&mut self, dst: Reg) {
        self.emit_unary_f7(false, 3, dst);
    }

    /// Emits `neg dst64`.
    pub fn neg64(&mut self, dst: Reg) {
        self.emit_unary_f7(true, 3, dst);
    }

    /// Emits `not dst32`.
    pub fn not32(&mut self, dst: Reg) {
        self.emit_unary_f7(false, 2, dst);
    }

    /// Emits `not dst64`.
    pub fn not64(&mut self, dst: Reg) {
        self.emit_unary_f7(true, 2, dst);
    }

    /// Emits `and dst32, src32`.
    pub fn and_rr32(&mut self, dst: Reg, src: Reg) {
        self.emit_alu_rr(false, 0x21, dst, src);
    }

    /// Emits `and dst64, src64`.
    pub fn and_rr64(&mut self, dst: Reg, src: Reg) {
        self.emit_alu_rr(true, 0x21, dst, src);
    }

    /// Emits `and dst32, imm32`.
    pub fn and_ri32(&mut self, dst: Reg, imm: i32) {
        self.emit_alu_ri(false, 4, dst, imm);
    }

    /// Emits `and dst64, imm32` (sign-extended `imm32`).
    pub fn and_ri64(&mut self, dst: Reg, imm: i32) {
        self.emit_alu_ri(true, 4, dst, imm);
    }

    /// Emits `or dst32, src32`.
    pub fn or_rr32(&mut self, dst: Reg, src: Reg) {
        self.emit_alu_rr(false, 0x09, dst, src);
    }

    /// Emits `or dst64, src64`.
    pub fn or_rr64(&mut self, dst: Reg, src: Reg) {
        self.emit_alu_rr(true, 0x09, dst, src);
    }

    /// Emits `or dst32, imm32`.
    pub fn or_ri32(&mut self, dst: Reg, imm: i32) {
        self.emit_alu_ri(false, 1, dst, imm);
    }

    /// Emits `or dst64, imm32` (sign-extended `imm32`).
    pub fn or_ri64(&mut self, dst: Reg, imm: i32) {
        self.emit_alu_ri(true, 1, dst, imm);
    }

    /// Emits `xor dst32, src32`.
    pub fn xor_rr32(&mut self, dst: Reg, src: Reg) {
        self.emit_alu_rr(false, 0x31, dst, src);
    }

    /// Emits `xor dst64, src64`.
    pub fn xor_rr64(&mut self, dst: Reg, src: Reg) {
        self.emit_alu_rr(true, 0x31, dst, src);
    }

    /// Emits `xor dst32, imm32`.
    pub fn xor_ri32(&mut self, dst: Reg, imm: i32) {
        self.emit_alu_ri(false, 6, dst, imm);
    }

    /// Emits `xor dst64, imm32` (sign-extended `imm32`).
    pub fn xor_ri64(&mut self, dst: Reg, imm: i32) {
        self.emit_alu_ri(true, 6, dst, imm);
    }

    /// Emits `shl dst32, cl`.
    pub fn shl_cl32(&mut self, dst: Reg) {
        self.emit_shift_cl(false, 4, dst);
    }

    /// Emits `shl dst64, cl`.
    pub fn shl_cl64(&mut self, dst: Reg) {
        self.emit_shift_cl(true, 4, dst);
    }

    /// Emits `shl dst32, imm8` (`imm8` masked to `0..32`).
    pub fn shl_ri32(&mut self, dst: Reg, imm: u8) {
        self.emit_shift_ri(false, 4, dst, imm);
    }

    /// Emits `shl dst64, imm8` (`imm8` masked to `0..64`).
    pub fn shl_ri64(&mut self, dst: Reg, imm: u8) {
        self.emit_shift_ri(true, 4, dst, imm);
    }

    /// Emits `sar dst32, cl` (arithmetic right shift).
    pub fn sar_cl32(&mut self, dst: Reg) {
        self.emit_shift_cl(false, 7, dst);
    }

    /// Emits `sar dst64, cl` (arithmetic right shift).
    pub fn sar_cl64(&mut self, dst: Reg) {
        self.emit_shift_cl(true, 7, dst);
    }

    /// Emits `sar dst32, imm8` (arithmetic right shift, `imm8` masked to `0..32`).
    pub fn sar_ri32(&mut self, dst: Reg, imm: u8) {
        self.emit_shift_ri(false, 7, dst, imm);
    }

    /// Emits `sar dst64, imm8` (arithmetic right shift, `imm8` masked to `0..64`).
    pub fn sar_ri64(&mut self, dst: Reg, imm: u8) {
        self.emit_shift_ri(true, 7, dst, imm);
    }

    /// Emits `shr dst32, cl` (logical right shift).
    pub fn shr_cl32(&mut self, dst: Reg) {
        self.emit_shift_cl(false, 5, dst);
    }

    /// Emits `shr dst64, cl` (logical right shift).
    pub fn shr_cl64(&mut self, dst: Reg) {
        self.emit_shift_cl(true, 5, dst);
    }

    /// Emits `shr dst32, imm8` (logical right shift, `imm8` masked to `0..32`).
    pub fn shr_ri32(&mut self, dst: Reg, imm: u8) {
        self.emit_shift_ri(false, 5, dst, imm);
    }

    /// Emits `shr dst64, imm8` (logical right shift, `imm8` masked to `0..64`).
    pub fn shr_ri64(&mut self, dst: Reg, imm: u8) {
        self.emit_shift_ri(true, 5, dst, imm);
    }

    /// Emits `rol dst32, cl` (32-bit rotate left by `CL & 31`, `D3 /0`).
    pub fn rol_cl32(&mut self, dst: Reg) {
        self.emit_shift_cl(false, 0, dst);
    }

    /// Emits `rol dst64, cl` (64-bit rotate left by `CL & 63`, `REX.W D3 /0`).
    pub fn rol_cl64(&mut self, dst: Reg) {
        self.emit_shift_cl(true, 0, dst);
    }

    /// Emits `rol dst32, imm8` (32-bit rotate left, `imm8` masked to `0..32`, `D1 /0` or `C1 /0 ib`).
    pub fn rol_ri32(&mut self, dst: Reg, imm: u8) {
        self.emit_shift_ri(false, 0, dst, imm);
    }

    /// Emits `rol dst64, imm8` (64-bit rotate left, `imm8` masked to `0..64`, `REX.W D1 /0` or `REX.W C1 /0 ib`).
    pub fn rol_ri64(&mut self, dst: Reg, imm: u8) {
        self.emit_shift_ri(true, 0, dst, imm);
    }

    /// Emits `ror dst32, cl` (32-bit rotate right by `CL & 31`, `D3 /1`).
    pub fn ror_cl32(&mut self, dst: Reg) {
        self.emit_shift_cl(false, 1, dst);
    }

    /// Emits `ror dst64, cl` (64-bit rotate right by `CL & 63`, `REX.W D3 /1`).
    pub fn ror_cl64(&mut self, dst: Reg) {
        self.emit_shift_cl(true, 1, dst);
    }

    /// Emits `ror dst32, imm8` (32-bit rotate right, `imm8` masked to `0..32`, `D1 /1` or `C1 /1 ib`).
    pub fn ror_ri32(&mut self, dst: Reg, imm: u8) {
        self.emit_shift_ri(false, 1, dst, imm);
    }

    /// Emits `ror dst64, imm8` (64-bit rotate right, `imm8` masked to `0..64`, `REX.W D1 /1` or `REX.W C1 /1 ib`).
    pub fn ror_ri64(&mut self, dst: Reg, imm: u8) {
        self.emit_shift_ri(true, 1, dst, imm);
    }

    /// Emits `bsf dst32, src32` (bit scan forward, `0F BC /r`; sets `ZF=1` iff `src == 0`).
    pub fn bsf32(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(false, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0xBC]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `bsf dst64, src64` (bit scan forward, `REX.W 0F BC /r`; sets `ZF=1` iff `src == 0`).
    pub fn bsf64(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0xBC]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `bsr dst32, src32` (bit scan reverse, `0F BD /r`; sets `ZF=1` iff `src == 0`).
    pub fn bsr32(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(false, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0xBD]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `bsr dst64, src64` (bit scan reverse, `REX.W 0F BD /r`; sets `ZF=1` iff `src == 0`).
    pub fn bsr64(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0xBD]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `cmp lhs32, rhs32` (sets flags for `lhs - rhs`).
    pub fn cmp_rr32(&mut self, lhs: Reg, rhs: Reg) {
        self.emit_alu_rr(false, 0x39, lhs, rhs);
    }

    /// Emits `cmp lhs64, rhs64` (sets flags for `lhs - rhs`).
    pub fn cmp_rr64(&mut self, lhs: Reg, rhs: Reg) {
        self.emit_alu_rr(true, 0x39, lhs, rhs);
    }

    /// Emits `cmp lhs32, imm32`.
    pub fn cmp_ri32(&mut self, lhs: Reg, imm: i32) {
        self.emit_alu_ri(false, 7, lhs, imm);
    }

    /// Emits `cmp lhs64, imm32` (sign-extended `imm32`).
    pub fn cmp_ri64(&mut self, lhs: Reg, imm: i32) {
        self.emit_alu_ri(true, 7, lhs, imm);
    }

    /// Emits `test lhs32, rhs32`.
    pub fn test_rr32(&mut self, lhs: Reg, rhs: Reg) {
        self.emit_alu_rr(false, 0x85, lhs, rhs);
    }

    /// Emits `test lhs64, rhs64`.
    pub fn test_rr64(&mut self, lhs: Reg, rhs: Reg) {
        self.emit_alu_rr(true, 0x85, lhs, rhs);
    }

    /// Emits `set<cond> dst8` (sets low byte of `dst` to `1` if `cond`, else `0`).
    pub fn setcc(&mut self, cond: Cond, dst: Reg) {
        self.emit_rex(false, false, false, dst.is_ext(), dst.needs_rex_for_byte());
        self.buf.extend_from_slice(&[0x0F, 0x90 | cond.code()]);
        self.buf.push(modrm(3, 0, dst.low3()));
    }

    /// Emits `jmp rel32` to `target`.
    pub fn jmp(&mut self, target: Label) {
        self.buf.push(0xE9);
        self.emit_rel32(target);
    }

    /// Emits `j<cond> rel32` to `target`.
    pub fn jcc(&mut self, cond: Cond, target: Label) {
        self.buf.extend_from_slice(&[0x0F, 0x80 | cond.code()]);
        self.emit_rel32(target);
    }

    /// Emits `call rel32` to `target`.
    pub fn call(&mut self, target: Label) {
        self.buf.push(0xE8);
        self.emit_rel32(target);
    }

    /// Emits `call reg` (indirect 64-bit call through a general-purpose register, `FF /2`).
    pub fn call_reg(&mut self, reg: Reg) {
        if reg.is_ext() {
            self.buf.push(0x41);
        }
        self.buf.push(0xFF);
        self.buf.push(modrm(3, 2, reg.low3()));
    }

    // --- SSE2 Scalar & Packed Floating-Point Encodings ---

    /// Emits `movsd dst, src` (scalar 64-bit float register-to-register: `F2 0F 10 /r`).
    pub fn movsd_rr(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF2), false, 0x10, dst, src);
    }

    /// Emits `movsd dst, [base + disp]` (load 64-bit float: `F2 0F 10 /r`).
    pub fn movsd_rm(&mut self, dst: Xmm, base: Reg, disp: i32) {
        self.emit_sse_rm(Some(0xF2), 0x10, dst, base, disp);
    }

    /// Emits `movsd [base + disp], src` (store 64-bit float: `F2 0F 11 /r`).
    pub fn movsd_mr(&mut self, base: Reg, disp: i32, src: Xmm) {
        self.emit_sse_rm(Some(0xF2), 0x11, src, base, disp);
    }

    /// Emits `movss dst, src` (scalar 32-bit float register-to-register: `F3 0F 10 /r`).
    pub fn movss_rr(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF3), false, 0x10, dst, src);
    }

    /// Emits `movss dst, [base + disp]` (load 32-bit float: `F3 0F 10 /r`).
    pub fn movss_rm(&mut self, dst: Xmm, base: Reg, disp: i32) {
        self.emit_sse_rm(Some(0xF3), 0x10, dst, base, disp);
    }

    /// Emits `movss [base + disp], src` (store 32-bit float: `F3 0F 11 /r`).
    pub fn movss_mr(&mut self, base: Reg, disp: i32, src: Xmm) {
        self.emit_sse_rm(Some(0xF3), 0x11, src, base, disp);
    }

    /// Emits `movsd dst, [base + index*scale]` (load 64-bit float via SIB: `F2 0F 10 /r`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `index == Reg::Rsp` or `scale` is not in `{1, 2, 4, 8}`.
    pub fn movsd_rm_indexed(&mut self, dst: Xmm, base: Reg, index: Reg, scale: u8) -> Result<()> {
        self.emit_sse_rm_indexed(Some(0xF2), 0x10, dst, base, index, scale)
    }

    /// Emits `movsd [base + index*scale], src` (store 64-bit float via SIB: `F2 0F 11 /r`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `index == Reg::Rsp` or `scale` is not in `{1, 2, 4, 8}`.
    pub fn movsd_mr_indexed(&mut self, base: Reg, index: Reg, scale: u8, src: Xmm) -> Result<()> {
        self.emit_sse_rm_indexed(Some(0xF2), 0x11, src, base, index, scale)
    }

    /// Emits `movss dst, [base + index*scale]` (load 32-bit float via SIB: `F3 0F 10 /r`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `index == Reg::Rsp` or `scale` is not in `{1, 2, 4, 8}`.
    pub fn movss_rm_indexed(&mut self, dst: Xmm, base: Reg, index: Reg, scale: u8) -> Result<()> {
        self.emit_sse_rm_indexed(Some(0xF3), 0x10, dst, base, index, scale)
    }

    /// Emits `movss [base + index*scale], src` (store 32-bit float via SIB: `F3 0F 11 /r`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `index == Reg::Rsp` or `scale` is not in `{1, 2, 4, 8}`.
    pub fn movss_mr_indexed(&mut self, base: Reg, index: Reg, scale: u8, src: Xmm) -> Result<()> {
        self.emit_sse_rm_indexed(Some(0xF3), 0x11, src, base, index, scale)
    }

    /// Emits `movaps dst, [base + disp]` (aligned 128-bit XMM load: `0F 28 /r`).
    pub fn movaps_rm(&mut self, dst: Xmm, base: Reg, disp: i32) {
        self.emit_sse_rm(None, 0x28, dst, base, disp);
    }

    /// Emits `movaps [base + disp], src` (aligned 128-bit XMM store: `0F 29 /r`).
    pub fn movaps_mr(&mut self, base: Reg, disp: i32, src: Xmm) {
        self.emit_sse_rm(None, 0x29, src, base, disp);
    }

    /// Emits `movq dst_xmm, src_gpr64` (`66 REX.W 0F 6E /r`).
    pub fn movq_xmm_gpr(&mut self, dst: Xmm, src: Reg) {
        self.buf.push(0x66);
        self.emit_rex(true, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0x6E]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `movq dst_gpr64, src_xmm` (`66 REX.W 0F 7E /r`).
    pub fn movq_gpr_xmm(&mut self, dst: Reg, src: Xmm) {
        self.buf.push(0x66);
        self.emit_rex(true, src.is_ext(), false, dst.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0x7E]);
        self.buf.push(modrm(3, src.low3(), dst.low3()));
    }

    /// Emits `movd dst_xmm, src_gpr32` (`66 0F 6E /r`, zeroing upper 96 bits of `dst`).
    pub fn movd_xmm_gpr(&mut self, dst: Xmm, src: Reg) {
        self.buf.push(0x66);
        self.emit_rex(false, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0x6E]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `movd dst_gpr32, src_xmm` (`66 0F 7E /r`, zero-extending into 64-bit `dst`).
    pub fn movd_gpr_xmm(&mut self, dst: Reg, src: Xmm) {
        self.buf.push(0x66);
        self.emit_rex(false, src.is_ext(), false, dst.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0x7E]);
        self.buf.push(modrm(3, src.low3(), dst.low3()));
    }

    /// Emits `addsd dst, src` (`F2 0F 58 /r`).
    pub fn addsd(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF2), false, 0x58, dst, src);
    }

    /// Emits `subsd dst, src` (`F2 0F 5C /r`).
    pub fn subsd(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF2), false, 0x5C, dst, src);
    }

    /// Emits `mulsd dst, src` (`F2 0F 59 /r`).
    pub fn mulsd(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF2), false, 0x59, dst, src);
    }

    /// Emits `divsd dst, src` (`F2 0F 5E /r`).
    pub fn divsd(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF2), false, 0x5E, dst, src);
    }

    /// Emits `sqrtsd dst, src` (`F2 0F 51 /r`).
    pub fn sqrtsd(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF2), false, 0x51, dst, src);
    }

    /// Emits `addss dst, src` (`F3 0F 58 /r`).
    pub fn addss(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF3), false, 0x58, dst, src);
    }

    /// Emits `subss dst, src` (`F3 0F 5C /r`).
    pub fn subss(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF3), false, 0x5C, dst, src);
    }

    /// Emits `mulss dst, src` (`F3 0F 59 /r`).
    pub fn mulss(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF3), false, 0x59, dst, src);
    }

    /// Emits `divss dst, src` (`F3 0F 5E /r`).
    pub fn divss(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF3), false, 0x5E, dst, src);
    }

    /// Emits `sqrtss dst, src` (`F3 0F 51 /r`).
    pub fn sqrtss(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF3), false, 0x51, dst, src);
    }

    /// Emits `minsd dst, src` (`F2 0F 5D /r`).
    pub fn minsd(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF2), false, 0x5D, dst, src);
    }

    /// Emits `maxsd dst, src` (`F2 0F 5F /r`).
    pub fn maxsd(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF2), false, 0x5F, dst, src);
    }

    /// Emits `minss dst, src` (`F3 0F 5D /r`).
    pub fn minss(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF3), false, 0x5D, dst, src);
    }

    /// Emits `maxss dst, src` (`F3 0F 5F /r`).
    pub fn maxss(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF3), false, 0x5F, dst, src);
    }

    /// Emits `xorpd dst, src` (`66 0F 57 /r`).
    pub fn xorpd(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0x66), false, 0x57, dst, src);
    }

    /// Emits `xorps dst, src` (`0F 57 /r`).
    pub fn xorps(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(None, false, 0x57, dst, src);
    }

    /// Emits `pxor dst, src` (`66 0F EF /r`).
    pub fn pxor(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0x66), false, 0xEF, dst, src);
    }

    /// Emits `andpd dst, src` (`66 0F 54 /r`).
    pub fn andpd(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0x66), false, 0x54, dst, src);
    }

    /// Emits `andps dst, src` (`0F 54 /r`).
    pub fn andps(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(None, false, 0x54, dst, src);
    }

    /// Emits `orpd dst, src` (`66 0F 56 /r`).
    pub fn orpd(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0x66), false, 0x56, dst, src);
    }

    /// Emits `orps dst, src` (`0F 56 /r`).
    pub fn orps(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(None, false, 0x56, dst, src);
    }

    /// Emits `ucomisd lhs, rhs` (`66 0F 2E /r`).
    pub fn ucomisd(&mut self, lhs: Xmm, rhs: Xmm) {
        self.emit_sse_rr(Some(0x66), false, 0x2E, lhs, rhs);
    }

    /// Emits `ucomiss lhs, rhs` (`0F 2E /r`).
    pub fn ucomiss(&mut self, lhs: Xmm, rhs: Xmm) {
        self.emit_sse_rr(None, false, 0x2E, lhs, rhs);
    }

    /// Emits `cvtsi2sd dst_xmm, src_gpr32` (signed `i32` -> `f64`: `F2 0F 2A /r`).
    pub fn cvtsi2sd_32(&mut self, dst: Xmm, src: Reg) {
        self.buf.push(0xF2);
        self.emit_rex(false, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0x2A]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `cvtsi2sd dst_xmm, src_gpr64` (signed `i64` -> `f64`: `F2 REX.W 0F 2A /r`).
    pub fn cvtsi2sd_64(&mut self, dst: Xmm, src: Reg) {
        self.buf.push(0xF2);
        self.emit_rex(true, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0x2A]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `cvtsi2ss dst_xmm, src_gpr32` (signed `i32` -> `f32`: `F3 0F 2A /r`).
    pub fn cvtsi2ss_32(&mut self, dst: Xmm, src: Reg) {
        self.buf.push(0xF3);
        self.emit_rex(false, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0x2A]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `cvtsi2ss dst_xmm, src_gpr64` (signed `i64` -> `f32`: `F3 REX.W 0F 2A /r`).
    pub fn cvtsi2ss_64(&mut self, dst: Xmm, src: Reg) {
        self.buf.push(0xF3);
        self.emit_rex(true, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0x2A]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `cvttsd2si dst_gpr32, src_xmm` (`f64` -> `i32` truncating: `F2 0F 2C /r`).
    pub fn cvttsd2si_32(&mut self, dst: Reg, src: Xmm) {
        self.buf.push(0xF2);
        self.emit_rex(false, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0x2C]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `cvttsd2si dst_gpr64, src_xmm` (`f64` -> `i64` truncating: `F2 REX.W 0F 2C /r`).
    pub fn cvttsd2si_64(&mut self, dst: Reg, src: Xmm) {
        self.buf.push(0xF2);
        self.emit_rex(true, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0x2C]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `cvttss2si dst_gpr32, src_xmm` (`f32` -> `i32` truncating: `F3 0F 2C /r`).
    pub fn cvttss2si_32(&mut self, dst: Reg, src: Xmm) {
        self.buf.push(0xF3);
        self.emit_rex(false, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0x2C]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `cvttss2si dst_gpr64, src_xmm` (`f32` -> `i64` truncating: `F3 REX.W 0F 2C /r`).
    pub fn cvttss2si_64(&mut self, dst: Reg, src: Xmm) {
        self.buf.push(0xF3);
        self.emit_rex(true, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, 0x2C]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    /// Emits `cvtss2sd dst, src` (`f32` -> `f64`: `F3 0F 5A /r`).
    pub fn cvtss2sd(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF3), false, 0x5A, dst, src);
    }

    /// Emits `cvtsd2ss dst, src` (`f64` -> `f32`: `F2 0F 5A /r`).
    pub fn cvtsd2ss(&mut self, dst: Xmm, src: Xmm) {
        self.emit_sse_rr(Some(0xF2), false, 0x5A, dst, src);
    }

    fn emit_sse_rr(&mut self, prefix: Option<u8>, wide: bool, opcode: u8, dst: Xmm, src: Xmm) {
        if let Some(p) = prefix {
            self.buf.push(p);
        }
        self.emit_rex(wide, dst.is_ext(), false, src.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, opcode]);
        self.buf.push(modrm(3, dst.low3(), src.low3()));
    }

    fn emit_sse_rm(&mut self, prefix: Option<u8>, opcode: u8, xmm: Xmm, base: Reg, disp: i32) {
        if let Some(p) = prefix {
            self.buf.push(p);
        }
        self.emit_rex(false, xmm.is_ext(), false, base.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, opcode]);
        self.emit_mem(xmm.low3(), base, disp);
    }

    fn emit_sse_rm_indexed(
        &mut self,
        prefix: Option<u8>,
        opcode: u8,
        xmm: Xmm,
        base: Reg,
        index: Reg,
        scale: u8,
    ) -> Result<()> {
        let ss = sib_scale_bits(scale)?;
        if index == Reg::Rsp {
            return Err(ForgeError::runtime(
                745,
                "x64 SIB index register cannot be RSP",
            ));
        }
        if let Some(p) = prefix {
            self.buf.push(p);
        }
        self.emit_rex(false, xmm.is_ext(), index.is_ext(), base.is_ext(), false);
        self.buf.extend_from_slice(&[0x0F, opcode]);
        self.emit_sib_mem(xmm.low3(), base, index, ss);
        Ok(())
    }

    fn emit_sib_mem(&mut self, reg_field: u8, base: Reg, index: Reg, scale_bits: u8) {
        let base_low3 = base.low3();
        let index_low3 = index.low3();
        if base_low3 == 5 {
            // RBP (5) or R13 (13) with mod=00 means [disp32 + idx*scale] (no base);
            // encode mod=01 with disp8=0 instead.
            self.buf.push(modrm(1, reg_field, 4));
            self.buf.push(sib(scale_bits, index_low3, base_low3));
            self.buf.push(0x00);
        } else {
            self.buf.push(modrm(0, reg_field, 4));
            self.buf.push(sib(scale_bits, index_low3, base_low3));
        }
    }

    #[allow(clippy::fn_params_excessive_bools)]
    fn emit_rex(&mut self, w: bool, r: bool, x: bool, b: bool, force: bool) {
        if w || r || x || b || force {
            let byte =
                0x40 | (u8::from(w) << 3) | (u8::from(r) << 2) | (u8::from(x) << 1) | u8::from(b);
            self.buf.push(byte);
        }
    }

    fn emit_alu_rr(&mut self, wide: bool, opcode: u8, dst: Reg, src: Reg) {
        self.emit_rex(wide, src.is_ext(), false, dst.is_ext(), false);
        self.buf.push(opcode);
        self.buf.push(modrm(3, src.low3(), dst.low3()));
    }

    fn emit_alu_ri(&mut self, wide: bool, ext_op: u8, dst: Reg, imm: i32) {
        self.emit_rex(wide, false, false, dst.is_ext(), false);
        if let Ok(imm8) = i8::try_from(imm) {
            self.buf.push(0x83);
            self.buf.push(modrm(3, ext_op, dst.low3()));
            self.buf.push(imm8.cast_unsigned());
        } else {
            self.buf.push(0x81);
            self.buf.push(modrm(3, ext_op, dst.low3()));
            self.buf.extend_from_slice(&imm.to_le_bytes());
        }
    }

    fn emit_unary_f7(&mut self, wide: bool, ext_op: u8, reg: Reg) {
        self.emit_rex(wide, false, false, reg.is_ext(), false);
        self.buf.push(0xF7);
        self.buf.push(modrm(3, ext_op, reg.low3()));
    }

    fn emit_shift_cl(&mut self, wide: bool, ext_op: u8, dst: Reg) {
        self.emit_rex(wide, false, false, dst.is_ext(), false);
        self.buf.push(0xD3);
        self.buf.push(modrm(3, ext_op, dst.low3()));
    }

    fn emit_shift_ri(&mut self, wide: bool, ext_op: u8, dst: Reg, imm: u8) {
        let amt = imm & if wide { 63 } else { 31 };
        self.emit_rex(wide, false, false, dst.is_ext(), false);
        if amt == 1 {
            self.buf.push(0xD1);
            self.buf.push(modrm(3, ext_op, dst.low3()));
        } else {
            self.buf.push(0xC1);
            self.buf.push(modrm(3, ext_op, dst.low3()));
            self.buf.push(amt);
        }
    }

    fn emit_imul_rri(&mut self, wide: bool, dst: Reg, src: Reg, imm: i32) {
        self.emit_rex(wide, dst.is_ext(), false, src.is_ext(), false);
        if let Ok(imm8) = i8::try_from(imm) {
            self.buf.push(0x6B);
            self.buf.push(modrm(3, dst.low3(), src.low3()));
            self.buf.push(imm8.cast_unsigned());
        } else {
            self.buf.push(0x69);
            self.buf.push(modrm(3, dst.low3(), src.low3()));
            self.buf.extend_from_slice(&imm.to_le_bytes());
        }
    }

    fn emit_mem(&mut self, reg_field: u8, base: Reg, disp: i32) {
        let rm = base.low3();
        let needs_sib = rm == 4; // RSP or R12
        if disp == 0 && rm != 5 {
            self.buf.push(modrm(0, reg_field, rm));
            if needs_sib {
                self.buf.push(0x24);
            }
        } else if let Ok(disp8) = i8::try_from(disp) {
            self.buf.push(modrm(1, reg_field, rm));
            if needs_sib {
                self.buf.push(0x24);
            }
            self.buf.push(disp8.cast_unsigned());
        } else {
            self.buf.push(modrm(2, reg_field, rm));
            if needs_sib {
                self.buf.push(0x24);
            }
            self.buf.extend_from_slice(&disp.to_le_bytes());
        }
    }

    fn emit_rel32(&mut self, target: Label) {
        let patch_offset = self.buf.len();
        self.buf.extend_from_slice(&0i32.to_le_bytes());
        self.relocs.push(Reloc {
            patch_offset,
            target,
        });
    }
}

const fn modrm(md: u8, reg: u8, rm: u8) -> u8 {
    ((md & 0x03) << 6) | ((reg & 0x07) << 3) | (rm & 0x07)
}

const fn sib(scale_bits: u8, index_low3: u8, base_low3: u8) -> u8 {
    ((scale_bits & 0x03) << 6) | ((index_low3 & 0x07) << 3) | (base_low3 & 0x07)
}

fn sib_scale_bits(scale: u8) -> Result<u8> {
    match scale {
        1 => Ok(0),
        2 => Ok(1),
        4 => Ok(2),
        8 => Ok(3),
        other => Err(ForgeError::runtime(
            745,
            format!("invalid x64 SIB scale factor {other} (expected 1, 2, 4, or 8)"),
        )),
    }
}
