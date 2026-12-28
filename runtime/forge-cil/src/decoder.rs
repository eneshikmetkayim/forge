//! `ECMA-335` Partition III `CIL` bytecode decoding.

use core::fmt;

use forge_foundation::{ForgeError, Result};
use forge_metadata::MetadataToken;

/// Decoded `CIL` instruction from the verified core `ForgeCLR` subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Instruction {
    // --- Stack & constants ---
    /// `0x00`: Do nothing (`nop`).
    Nop,
    /// `0x25`: Duplicate top stack value (`dup`).
    Dup,
    /// `0x26`: Discard top stack value (`pop`).
    Pop,
    /// `0x14`: Push null reference (`ldnull`).
    LdNull,
    /// `0x15..=0x20`: Push 32-bit signed integer constant (`ldc.i4.*`, `ldc.i4.s`, `ldc.i4`).
    LdcI4(i32),
    /// `0x21`: Push 64-bit signed integer constant (`ldc.i8`).
    LdcI8(i64),
    /// `0x22`: Push 32-bit IEEE-754 floating-point constant stored as raw bits (`ldc.r4`).
    LdcR4(u32),
    /// `0x23`: Push 64-bit IEEE-754 floating-point constant stored as raw bits (`ldc.r8`).
    LdcR8(u64),
    /// `0x72`: Push string literal referenced by `#US` token (`ldstr`).
    LdStr(MetadataToken),

    // --- Arguments & locals ---
    /// `0x02..=0x05`, `0x0E`, `0xFE 0x09`: Load argument onto stack (`ldarg.*`).
    LdArg(u16),
    /// `0x0F`, `0xFE 0x0A`: Load address of argument (`ldarga.s` / `ldarga`).
    LdArgA(u16),
    /// `0x10`, `0xFE 0x0B`: Store top stack value into argument (`starg.*`).
    StArg(u16),
    /// `0x06..=0x09`, `0x11`, `0xFE 0x0C`: Load local variable onto stack (`ldloc.*`).
    LdLoc(u16),
    /// `0x12`, `0xFE 0x0D`: Load address of local variable (`ldloca.s` / `ldloca`).
    LdLocA(u16),
    /// `0x0A..=0x0D`, `0x13`, `0xFE 0x0E`: Store top stack value into local variable (`stloc.*`).
    StLoc(u16),

    // --- Indirect managed-pointer load/store ---
    /// `0x46`: Load `int8` indirectly via managed pointer (`ldind.i1`).
    LdIndI1,
    /// `0x47`: Load `uint8` / `bool` indirectly via managed pointer (`ldind.u1`).
    LdIndU1,
    /// `0x48`: Load `int16` indirectly via managed pointer (`ldind.i2`).
    LdIndI2,
    /// `0x49`: Load `uint16` / `char` indirectly via managed pointer (`ldind.u2`).
    LdIndU2,
    /// `0x4A`: Load `int32` indirectly via managed pointer (`ldind.i4`).
    LdIndI4,
    /// `0x4B`: Load `uint32` indirectly via managed pointer (`ldind.u4`).
    LdIndU4,
    /// `0x4C`: Load `int64` indirectly via managed pointer (`ldind.i8`).
    LdIndI8,
    /// `0x4D`: Load `native int` indirectly via managed pointer (`ldind.i`).
    LdIndI,
    /// `0x4E`: Load `float32` indirectly via managed pointer (`ldind.r4`).
    LdIndR4,
    /// `0x4F`: Load `float64` indirectly via managed pointer (`ldind.r8`).
    LdIndR8,
    /// `0x50`: Load object reference indirectly via managed pointer (`ldind.ref`).
    LdIndRef,
    /// `0x51`: Store object reference indirectly via managed pointer (`stind.ref`).
    StIndRef,
    /// `0x52`: Store `int8` / `bool` indirectly via managed pointer (`stind.i1`).
    StIndI1,
    /// `0x53`: Store `int16` / `char` indirectly via managed pointer (`stind.i2`).
    StIndI2,
    /// `0x54`: Store `int32` indirectly via managed pointer (`stind.i4`).
    StIndI4,
    /// `0x55`: Store `int64` indirectly via managed pointer (`stind.i8`).
    StIndI8,
    /// `0x56`: Store `float32` indirectly via managed pointer (`stind.r4`).
    StIndR4,
    /// `0x57`: Store `float64` indirectly via managed pointer (`stind.r8`).
    StIndR8,
    /// `0xDF`: Store `native int` indirectly via managed pointer (`stind.i`).
    StIndI,

    // --- Arithmetic & bitwise ---
    /// `0x58`: Add two values (`add`).
    Add,
    /// `0x59`: Subtract two values (`sub`).
    Sub,
    /// `0x5A`: Multiply two values (`mul`).
    Mul,
    /// `0xD6`: Signed checked integer addition throwing `OverflowException` (`add.ovf`).
    AddOvf,
    /// `0xD7`: Unsigned checked integer addition throwing `OverflowException` (`add.ovf.un`).
    AddOvfUn,
    /// `0xD8`: Signed checked integer multiplication throwing `OverflowException` (`mul.ovf`).
    MulOvf,
    /// `0xD9`: Unsigned checked integer multiplication throwing `OverflowException` (`mul.ovf.un`).
    MulOvfUn,
    /// `0xDA`: Signed checked integer subtraction throwing `OverflowException` (`sub.ovf`).
    SubOvf,
    /// `0xDB`: Unsigned checked integer subtraction throwing `OverflowException` (`sub.ovf.un`).
    SubOvfUn,
    /// `0x5B`: Signed divide (`div`).
    Div,
    /// `0x5C`: Unsigned divide (`div.un`).
    DivUn,
    /// `0x5D`: Signed remainder (`rem`).
    Rem,
    /// `0x5E`: Unsigned remainder (`rem.un`).
    RemUn,
    /// `0x65`: Arithmetic negation (`neg`).
    Neg,
    /// `0x5F`: Bitwise AND (`and`).
    And,
    /// `0x60`: Bitwise OR (`or`).
    Or,
    /// `0x61`: Bitwise XOR (`xor`).
    Xor,
    /// `0x66`: Bitwise NOT (`not`).
    Not,
    /// `0x62`: Shift left (`shl`).
    Shl,
    /// `0x63`: Arithmetic shift right (`shr`).
    Shr,
    /// `0x64`: Logical/unsigned shift right (`shr.un`).
    ShrUn,

    // --- Comparisons (`0xFE` prefix) ---
    /// `0xFE 0x01`: Push `1` if equal, else `0` (`ceq`).
    Ceq,
    /// `0xFE 0x02`: Push `1` if signed greater-than, else `0` (`cgt`).
    Cgt,
    /// `0xFE 0x03`: Push `1` if unsigned/unordered greater-than, else `0` (`cgt.un`).
    CgtUn,
    /// `0xFE 0x04`: Push `1` if signed less-than, else `0` (`clt`).
    Clt,
    /// `0xFE 0x05`: Push `1` if unsigned/unordered less-than, else `0` (`clt.un`).
    CltUn,

    // --- Conversions ---
    /// `0x67`: Convert to `int8` (`conv.i1`).
    ConvI1,
    /// `0x68`: Convert to `int16` (`conv.i2`).
    ConvI2,
    /// `0x69`: Convert to `int32` (`conv.i4`).
    ConvI4,
    /// `0x6A`: Convert to `int64` (`conv.i8`).
    ConvI8,
    /// `0x6B`: Convert to `float32` (`conv.r4`).
    ConvR4,
    /// `0x6C`: Convert to `float64` (`conv.r8`).
    ConvR8,
    /// `0x6D`: Convert to `uint32` (`conv.u4`).
    ConvU4,
    /// `0x6E`: Convert to `uint64` (`conv.u8`).
    ConvU8,
    /// `0x76`: Convert unsigned integer to floating-point (`conv.r.un`).
    ConvRUn,
    /// `0xD1`: Convert to `uint16` (`conv.u2`).
    ConvU2,
    /// `0xD2`: Convert to `uint8` (`conv.u1`).
    ConvU1,
    /// `0xD3`: Convert to `native int` (`conv.i`).
    ConvI,
    /// `0xE0`: Convert to `native uint` (`conv.u`).
    ConvU,

    // --- Control flow (signed byte delta relative to next instruction offset) ---
    /// `0x2B` / `0x38`: Unconditional branch (`br.s` / `br`).
    Br(i32),
    /// `0x2C` / `0x39`: Branch if false/null/zero (`brfalse.s` / `brfalse`).
    BrFalse(i32),
    /// `0x2D` / `0x3A`: Branch if true/non-null/non-zero (`brtrue.s` / `brtrue`).
    BrTrue(i32),
    /// `0x2E` / `0x3B`: Branch if equal (`beq.s` / `beq`).
    Beq(i32),
    /// `0x2F` / `0x3C`: Branch if signed greater-or-equal (`bge.s` / `bge`).
    Bge(i32),
    /// `0x30` / `0x3D`: Branch if signed greater-than (`bgt.s` / `bgt`).
    Bgt(i32),
    /// `0x31` / `0x3E`: Branch if signed less-or-equal (`ble.s` / `ble`).
    Ble(i32),
    /// `0x32` / `0x3F`: Branch if signed less-than (`blt.s` / `blt`).
    Blt(i32),
    /// `0x33` / `0x40`: Branch if not-equal / unordered (`bne.un.s` / `bne.un`).
    BneUn(i32),
    /// `0x34` / `0x41`: Branch if unsigned/unordered greater-or-equal (`bge.un.s` / `bge.un`).
    BgeUn(i32),
    /// `0x35` / `0x42`: Branch if unsigned/unordered greater-than (`bgt.un.s` / `bgt.un`).
    BgtUn(i32),
    /// `0x36` / `0x43`: Branch if unsigned/unordered less-or-equal (`ble.un.s` / `ble.un`).
    BleUn(i32),
    /// `0x37` / `0x44`: Branch if unsigned/unordered less-than (`blt.un.s` / `blt.un`).
    BltUn(i32),
    /// `0x45`: Jump-table branch with `N` 4-byte signed deltas (`switch`).
    Switch(u32),

    // --- Calls, fields, objects, casts, arrays, return ---
    /// `0x28`: Direct method call (`call`).
    Call(MetadataToken),
    /// `0x6F`: Virtual/late-bound method call (`callvirt`).
    CallVirt(MetadataToken),
    /// `0x71`: Copy value type from managed address (`ldobj <typeTok>`).
    LdObj(MetadataToken),
    /// `0x73`: Allocate object and invoke constructor (`newobj`).
    NewObj(MetadataToken),
    /// `0x74`: Cast object reference to target class (`castclass`).
    CastClass(MetadataToken),
    /// `0x75`: Test object reference against target class (`isinst`).
    IsInst(MetadataToken),
    /// `0x7B`: Load instance field (`ldfld`).
    LdFld(MetadataToken),
    /// `0x7C`: Load address of instance field (`ldflda`).
    LdFldA(MetadataToken),
    /// `0x7D`: Store instance field (`stfld`).
    StFld(MetadataToken),
    /// `0x7E`: Load static field (`ldsfld`).
    LdSFld(MetadataToken),
    /// `0x7F`: Load address of static field (`ldsflda`).
    LdSFldA(MetadataToken),
    /// `0x80`: Store static field (`stsfld`).
    StSFld(MetadataToken),
    /// `0x81`: Store value type to managed address (`stobj <typeTok>`).
    StObj(MetadataToken),
    /// `0x8D`: Allocate zero-based 1D array (`newarr`).
    NewArr(MetadataToken),
    /// `0x8E`: Push length of zero-based 1D array (`ldlen`).
    LdLen,
    /// `0x8F`: Load address of array element (`ldelema <typeTok>`).
    LdElemA(MetadataToken),
    /// `0x90`: Load `int8` array element (`ldelem.i1`).
    LdElemI1,
    /// `0x91`: Load `uint8` / `bool` array element (`ldelem.u1`).
    LdElemU1,
    /// `0x92`: Load `int16` array element (`ldelem.i2`).
    LdElemI2,
    /// `0x93`: Load `uint16` / `char` array element (`ldelem.u2`).
    LdElemU2,
    /// `0x94`: Load `int32` array element (`ldelem.i4`).
    LdElemI4,
    /// `0x95`: Load `uint32` array element (`ldelem.u4`).
    LdElemU4,
    /// `0x96`: Load `int64` array element (`ldelem.i8`).
    LdElemI8,
    /// `0x97`: Load `native int` array element (`ldelem.i`).
    LdElemI,
    /// `0x98`: Load `float32` array element (`ldelem.r4`).
    LdElemR4,
    /// `0x99`: Load `float64` array element (`ldelem.r8`).
    LdElemR8,
    /// `0x9A`: Load object reference array element (`ldelem.ref`).
    LdElemRef,
    /// `0x9B`: Store `native int` array element (`stelem.i`).
    StElemI,
    /// `0x9C`: Store `int8` / `bool` array element (`stelem.i1`).
    StElemI1,
    /// `0x9D`: Store `int16` array element (`stelem.i2`).
    StElemI2,
    /// `0x9E`: Store `int32` array element (`stelem.i4`).
    StElemI4,
    /// `0x9F`: Store `int64` array element (`stelem.i8`).
    StElemI8,
    /// `0xA0`: Store `float32` array element (`stelem.r4`).
    StElemR4,
    /// `0xA1`: Store `float64` array element (`stelem.r8`).
    StElemR8,
    /// `0xA2`: Store object reference array element (`stelem.ref`).
    StElemRef,
    /// `0xA3`: Load typed array element (`ldelem <typeTok>`).
    LdElem(MetadataToken),
    /// `0xA4`: Store typed array element (`stelem <typeTok>`).
    StElem(MetadataToken),

    // --- Exception handling ---
    /// `0x7A`: Throw managed exception object (`throw`).
    Throw,
    /// `0xFE 0x1A`: Rethrow current active catch exception (`rethrow`).
    Rethrow,
    /// `0xDD` / `0xDE`: Exit protected region via `finally` chain (`leave` / `leave.s`).
    Leave(i32),
    /// `0xDC`: End `finally` or `fault` handler (`endfinally` / `endfault`).
    EndFinally,
    /// `0xFE 0x11`: End exception filter clause (`endfilter`).
    EndFilter,

    // --- Boxing, delegates & generic helpers ---
    /// `0x8C`: Box value type to object reference (`box <typeTok>`).
    Box(MetadataToken),
    /// `0xA5`: Unbox value type or cast reference type (`unbox.any <typeTok>`).
    UnboxAny(MetadataToken),
    /// `0xD0`: Load runtime representation of metadata token (`ldtoken <token>`).
    LdToken(MetadataToken),
    /// `0xFE 0x06`: Load static or instance method function pointer (`ldftn <method>`).
    LdFtn(MetadataToken),
    /// `0xFE 0x07`: Load virtual method function pointer for receiver (`ldvirtftn <method>`).
    LdVirtFtn(MetadataToken),
    /// `0xFE 0x13`: Mark subsequent pointer/field operation as volatile (`volatile.`).
    Volatile,
    /// `0xFE 0x14`: Mark subsequent call as tail call (`tail.`).
    Tail,
    /// `0xFE 0x15`: Initialize value at managed address to default value (`initobj <typeTok>`).
    InitObj(MetadataToken),
    /// `0xFE 0x16`: Constrain type of receiver for immediately following `callvirt` (`constrained.`).
    Constrained(MetadataToken),
    /// `0xFE 0x1E`: Specify that subsequent array address operation performs no type check (`readonly.`).
    ReadOnly,

    /// `0x2A`: Return from current method (`ret`).
    Ret,
}

impl Instruction {
    /// Returns the signed branch delta if this instruction is a branch or `leave`, or `None` otherwise.
    pub const fn branch_delta(self) -> Option<i32> {
        match self {
            Self::Br(d)
            | Self::BrFalse(d)
            | Self::BrTrue(d)
            | Self::Beq(d)
            | Self::Bge(d)
            | Self::Bgt(d)
            | Self::Ble(d)
            | Self::Blt(d)
            | Self::BneUn(d)
            | Self::BgeUn(d)
            | Self::BgtUn(d)
            | Self::BleUn(d)
            | Self::BltUn(d)
            | Self::Leave(d) => Some(d),
            _ => None,
        }
    }
}

impl fmt::Display for Instruction {
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Nop => f.write_str("nop"),
            Self::Dup => f.write_str("dup"),
            Self::Pop => f.write_str("pop"),
            Self::LdNull => f.write_str("ldnull"),
            Self::LdcI4(v) => write!(f, "ldc.i4 {v}"),
            Self::LdcI8(v) => write!(f, "ldc.i8 {v}"),
            Self::LdcR4(bits) => write!(f, "ldc.r4 {}", f32::from_bits(*bits)),
            Self::LdcR8(bits) => write!(f, "ldc.r8 {}", f64::from_bits(*bits)),
            Self::LdStr(tok) => write!(f, "ldstr {tok}"),
            Self::LdArg(idx) => write!(f, "ldarg {idx}"),
            Self::LdArgA(idx) => write!(f, "ldarga {idx}"),
            Self::StArg(idx) => write!(f, "starg {idx}"),
            Self::LdLoc(idx) => write!(f, "ldloc {idx}"),
            Self::LdLocA(idx) => write!(f, "ldloca {idx}"),
            Self::StLoc(idx) => write!(f, "stloc {idx}"),
            Self::LdIndI1 => f.write_str("ldind.i1"),
            Self::LdIndU1 => f.write_str("ldind.u1"),
            Self::LdIndI2 => f.write_str("ldind.i2"),
            Self::LdIndU2 => f.write_str("ldind.u2"),
            Self::LdIndI4 => f.write_str("ldind.i4"),
            Self::LdIndU4 => f.write_str("ldind.u4"),
            Self::LdIndI8 => f.write_str("ldind.i8"),
            Self::LdIndI => f.write_str("ldind.i"),
            Self::LdIndR4 => f.write_str("ldind.r4"),
            Self::LdIndR8 => f.write_str("ldind.r8"),
            Self::LdIndRef => f.write_str("ldind.ref"),
            Self::StIndRef => f.write_str("stind.ref"),
            Self::StIndI1 => f.write_str("stind.i1"),
            Self::StIndI2 => f.write_str("stind.i2"),
            Self::StIndI4 => f.write_str("stind.i4"),
            Self::StIndI8 => f.write_str("stind.i8"),
            Self::StIndR4 => f.write_str("stind.r4"),
            Self::StIndR8 => f.write_str("stind.r8"),
            Self::StIndI => f.write_str("stind.i"),
            Self::Add => f.write_str("add"),
            Self::Sub => f.write_str("sub"),
            Self::Mul => f.write_str("mul"),
            Self::AddOvf => f.write_str("add.ovf"),
            Self::AddOvfUn => f.write_str("add.ovf.un"),
            Self::MulOvf => f.write_str("mul.ovf"),
            Self::MulOvfUn => f.write_str("mul.ovf.un"),
            Self::SubOvf => f.write_str("sub.ovf"),
            Self::SubOvfUn => f.write_str("sub.ovf.un"),
            Self::Div => f.write_str("div"),
            Self::DivUn => f.write_str("div.un"),
            Self::Rem => f.write_str("rem"),
            Self::RemUn => f.write_str("rem.un"),
            Self::Neg => f.write_str("neg"),
            Self::And => f.write_str("and"),
            Self::Or => f.write_str("or"),
            Self::Xor => f.write_str("xor"),
            Self::Not => f.write_str("not"),
            Self::Shl => f.write_str("shl"),
            Self::Shr => f.write_str("shr"),
            Self::ShrUn => f.write_str("shr.un"),
            Self::Ceq => f.write_str("ceq"),
            Self::Cgt => f.write_str("cgt"),
            Self::CgtUn => f.write_str("cgt.un"),
            Self::Clt => f.write_str("clt"),
            Self::CltUn => f.write_str("clt.un"),
            Self::ConvI1 => f.write_str("conv.i1"),
            Self::ConvI2 => f.write_str("conv.i2"),
            Self::ConvI4 => f.write_str("conv.i4"),
            Self::ConvI8 => f.write_str("conv.i8"),
            Self::ConvR4 => f.write_str("conv.r4"),
            Self::ConvR8 => f.write_str("conv.r8"),
            Self::ConvU4 => f.write_str("conv.u4"),
            Self::ConvU8 => f.write_str("conv.u8"),
            Self::ConvRUn => f.write_str("conv.r.un"),
            Self::ConvU2 => f.write_str("conv.u2"),
            Self::ConvU1 => f.write_str("conv.u1"),
            Self::ConvI => f.write_str("conv.i"),
            Self::ConvU => f.write_str("conv.u"),
            Self::Br(d) => write!(f, "br {d:+}"),
            Self::BrFalse(d) => write!(f, "brfalse {d:+}"),
            Self::BrTrue(d) => write!(f, "brtrue {d:+}"),
            Self::Beq(d) => write!(f, "beq {d:+}"),
            Self::Bge(d) => write!(f, "bge {d:+}"),
            Self::Bgt(d) => write!(f, "bgt {d:+}"),
            Self::Ble(d) => write!(f, "ble {d:+}"),
            Self::Blt(d) => write!(f, "blt {d:+}"),
            Self::BneUn(d) => write!(f, "bne.un {d:+}"),
            Self::BgeUn(d) => write!(f, "bge.un {d:+}"),
            Self::BgtUn(d) => write!(f, "bgt.un {d:+}"),
            Self::BleUn(d) => write!(f, "ble.un {d:+}"),
            Self::BltUn(d) => write!(f, "blt.un {d:+}"),
            Self::Switch(count) => write!(f, "switch ({count} targets)"),
            Self::Call(tok) => write!(f, "call {tok}"),
            Self::CallVirt(tok) => write!(f, "callvirt {tok}"),
            Self::LdObj(tok) => write!(f, "ldobj {tok}"),
            Self::NewObj(tok) => write!(f, "newobj {tok}"),
            Self::CastClass(tok) => write!(f, "castclass {tok}"),
            Self::IsInst(tok) => write!(f, "isinst {tok}"),
            Self::LdFld(tok) => write!(f, "ldfld {tok}"),
            Self::LdFldA(tok) => write!(f, "ldflda {tok}"),
            Self::StFld(tok) => write!(f, "stfld {tok}"),
            Self::LdSFld(tok) => write!(f, "ldsfld {tok}"),
            Self::LdSFldA(tok) => write!(f, "ldsflda {tok}"),
            Self::StSFld(tok) => write!(f, "stsfld {tok}"),
            Self::StObj(tok) => write!(f, "stobj {tok}"),
            Self::NewArr(tok) => write!(f, "newarr {tok}"),
            Self::LdLen => f.write_str("ldlen"),
            Self::LdElemA(tok) => write!(f, "ldelema {tok}"),
            Self::LdElemI1 => f.write_str("ldelem.i1"),
            Self::LdElemU1 => f.write_str("ldelem.u1"),
            Self::LdElemI2 => f.write_str("ldelem.i2"),
            Self::LdElemU2 => f.write_str("ldelem.u2"),
            Self::LdElemI4 => f.write_str("ldelem.i4"),
            Self::LdElemU4 => f.write_str("ldelem.u4"),
            Self::LdElemI8 => f.write_str("ldelem.i8"),
            Self::LdElemI => f.write_str("ldelem.i"),
            Self::LdElemR4 => f.write_str("ldelem.r4"),
            Self::LdElemR8 => f.write_str("ldelem.r8"),
            Self::LdElemRef => f.write_str("ldelem.ref"),
            Self::StElemI => f.write_str("stelem.i"),
            Self::StElemI1 => f.write_str("stelem.i1"),
            Self::StElemI2 => f.write_str("stelem.i2"),
            Self::StElemI4 => f.write_str("stelem.i4"),
            Self::StElemI8 => f.write_str("stelem.i8"),
            Self::StElemR4 => f.write_str("stelem.r4"),
            Self::StElemR8 => f.write_str("stelem.r8"),
            Self::StElemRef => f.write_str("stelem.ref"),
            Self::LdElem(tok) => write!(f, "ldelem {tok}"),
            Self::StElem(tok) => write!(f, "stelem {tok}"),
            Self::Throw => f.write_str("throw"),
            Self::Rethrow => f.write_str("rethrow"),
            Self::Leave(d) => write!(f, "leave {d:+}"),
            Self::EndFinally => f.write_str("endfinally"),
            Self::EndFilter => f.write_str("endfilter"),
            Self::Box(tok) => write!(f, "box {tok}"),
            Self::UnboxAny(tok) => write!(f, "unbox.any {tok}"),
            Self::LdToken(tok) => write!(f, "ldtoken {tok}"),
            Self::LdFtn(tok) => write!(f, "ldftn {tok}"),
            Self::LdVirtFtn(tok) => write!(f, "ldvirtftn {tok}"),
            Self::Volatile => f.write_str("volatile."),
            Self::Tail => f.write_str("tail."),
            Self::InitObj(tok) => write!(f, "initobj {tok}"),
            Self::Constrained(tok) => write!(f, "constrained. {tok}"),
            Self::ReadOnly => f.write_str("readonly."),
            Self::Ret => f.write_str("ret"),
        }
    }
}

/// A decoded `CIL` instruction annotated with its byte offset and encoded byte length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DecodedInstruction {
    /// Byte offset of this instruction within the `CIL` method body.
    pub offset: usize,
    /// Encoded length in bytes (opcode plus immediate operand).
    pub length: usize,
    /// Decoded instruction variant.
    pub instruction: Instruction,
}

impl DecodedInstruction {
    /// Computes the resolved target byte offset for branch instructions using checked
    /// signed arithmetic (`offset + length + delta`), or returns `Ok(None)` for non-branch
    /// instructions.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Cil`] if the branch
    /// target underflows below zero or overflows `usize`.
    pub fn branch_target(&self) -> Result<Option<usize>> {
        let Some(delta) = self.instruction.branch_delta() else {
            return Ok(None);
        };
        let next_offset = self.offset.checked_add(self.length).ok_or_else(|| {
            ForgeError::cil(310, "branch next-instruction offset overflow")
                .with_context(format!("offset=0x{:04X}, len={}", self.offset, self.length))
        })?;
        let base = i64::try_from(next_offset).map_err(|_| {
            ForgeError::cil(311, "branch base offset exceeds i64 range")
                .with_context(format!("next_offset=0x{next_offset:04X}"))
        })?;
        let target_i64 = base.checked_add(i64::from(delta)).ok_or_else(|| {
            ForgeError::cil(312, "branch target signed arithmetic overflow")
                .with_context(format!("base=0x{base:04X}, delta={delta}"))
        })?;
        let target = usize::try_from(target_i64).map_err(|_| {
            ForgeError::cil(
                313,
                "branch target resolves to negative or out-of-range offset",
            )
            .with_context(format!(
                "instruction_offset=0x{:04X}, delta={delta}, target={target_i64}",
                self.offset
            ))
        })?;
        Ok(Some(target))
    }

    /// Resolves all target byte offsets of a [`Instruction::Switch`] jump table from the
    /// original method `code` slice (`offset + length + delta_i` for each entry).
    ///
    /// Returns `Ok(Vec::new())` for non-switch instructions.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Cil`] if the switch table
    /// is out of bounds or any branch target underflows below zero or overflows `usize`.
    pub fn switch_targets(&self, code: &[u8]) -> Result<Vec<usize>> {
        let Instruction::Switch(count) = self.instruction else {
            return Ok(Vec::new());
        };
        let count_usize = usize::try_from(count).map_err(|_| {
            ForgeError::cil(314, "switch target count exceeds platform usize")
                .with_context(format!("offset=0x{:04X}, count={count}", self.offset))
        })?;
        let next_offset = self.offset.checked_add(self.length).ok_or_else(|| {
            ForgeError::cil(310, "switch next-instruction offset overflow")
                .with_context(format!("offset=0x{:04X}, len={}", self.offset, self.length))
        })?;
        let base = i64::try_from(next_offset).map_err(|_| {
            ForgeError::cil(311, "switch base offset exceeds i64 range")
                .with_context(format!("next_offset=0x{next_offset:04X}"))
        })?;
        let table_start = self.offset.checked_add(5).ok_or_else(|| {
            ForgeError::cil(314, "switch table start offset overflow")
                .with_context(format!("offset=0x{:04X}", self.offset))
        })?;
        let table_bytes = count_usize.checked_mul(4).ok_or_else(|| {
            ForgeError::cil(314, "switch table byte length overflow")
                .with_context(format!("offset=0x{:04X}, count={count}", self.offset))
        })?;
        let table_end = table_start.checked_add(table_bytes).ok_or_else(|| {
            ForgeError::cil(314, "switch table end offset overflow")
                .with_context(format!("offset=0x{:04X}, count={count}", self.offset))
        })?;
        let slice = code.get(table_start..table_end).ok_or_else(|| {
            ForgeError::cil(
                307,
                format!(
                    "truncated switch jump table ({count} targets) at offset 0x{:04X}",
                    self.offset
                ),
            )
            .with_context(format!(
                "offset=0x{:04X}, need={table_bytes}, remaining={}",
                self.offset,
                code.len().saturating_sub(table_start)
            ))
        })?;

        let (chunks, _) = slice.as_chunks::<4>();
        let mut targets = Vec::with_capacity(chunks.len());
        for (idx, chunk) in chunks.iter().enumerate() {
            let delta = i32::from_le_bytes(*chunk);
            let target_i64 = base.checked_add(i64::from(delta)).ok_or_else(|| {
                ForgeError::cil(312, "switch branch target signed arithmetic overflow")
                    .with_context(format!("base=0x{base:04X}, case={idx}, delta={delta}"))
            })?;
            let target = usize::try_from(target_i64).map_err(|_| {
                ForgeError::cil(
                    313,
                    "switch branch target resolves to negative or out-of-range offset",
                )
                .with_context(format!(
                    "instruction_offset=0x{:04X}, case={idx}, delta={delta}, target={target_i64}",
                    self.offset
                ))
            })?;
            targets.push(target);
        }
        Ok(targets)
    }
}

impl fmt::Display for DecodedInstruction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IL_{:04X}: {}", self.offset, self.instruction)
    }
}

/// Stateless `ECMA-335` Partition III `CIL` instruction decoder.
#[derive(Debug, Clone, Copy, Default)]
pub struct CilDecoder;

impl CilDecoder {
    /// Decodes every `CIL` instruction in `code` from offset `0` through `code.len()`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Cil`] if any opcode is
    /// unknown/unsupported or any immediate operand is truncated.
    pub fn decode_all(code: &[u8]) -> Result<Vec<DecodedInstruction>> {
        let mut instructions = Vec::new();
        let mut offset = 0usize;
        while offset < code.len() {
            let decoded = Self::decode_one(code, offset)?;
            offset = offset.checked_add(decoded.length).ok_or_else(|| {
                ForgeError::cil(300, "CIL instruction offset overflow")
                    .with_context(format!("offset=0x{offset:04X}, len={}", decoded.length))
            })?;
            instructions.push(decoded);
        }
        Ok(instructions)
    }

    /// Decodes a single `CIL` instruction starting at `offset` within `code`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Cil`] naming the byte
    /// offset and opcode byte(s) if `offset` is out of bounds, an immediate is truncated, or
    /// the opcode is unknown/unsupported.
    #[allow(clippy::too_many_lines)]
    pub fn decode_one(code: &[u8], offset: usize) -> Result<DecodedInstruction> {
        let opcode = *code.get(offset).ok_or_else(|| {
            ForgeError::cil(301, "unexpected end of CIL stream while reading opcode")
                .with_context(format!("offset=0x{offset:04X}, len={}", code.len()))
        })?;

        let (instruction, length) = match opcode {
            // Stack & constants
            0x00 => (Instruction::Nop, 1),
            0x14 => (Instruction::LdNull, 1),
            0x15 => (Instruction::LdcI4(-1), 1),
            0x16 => (Instruction::LdcI4(0), 1),
            0x17 => (Instruction::LdcI4(1), 1),
            0x18 => (Instruction::LdcI4(2), 1),
            0x19 => (Instruction::LdcI4(3), 1),
            0x1A => (Instruction::LdcI4(4), 1),
            0x1B => (Instruction::LdcI4(5), 1),
            0x1C => (Instruction::LdcI4(6), 1),
            0x1D => (Instruction::LdcI4(7), 1),
            0x1E => (Instruction::LdcI4(8), 1),
            0x1F => (
                Instruction::LdcI4(i32::from(read_i8(code, offset, 1, opcode)?)),
                2,
            ),
            0x20 => (Instruction::LdcI4(read_i32(code, offset, 1, opcode)?), 5),
            0x21 => (Instruction::LdcI8(read_i64(code, offset, 1, opcode)?), 9),
            0x22 => (Instruction::LdcR4(read_u32(code, offset, 1, opcode)?), 5),
            0x23 => (Instruction::LdcR8(read_u64(code, offset, 1, opcode)?), 9),
            0x25 => (Instruction::Dup, 1),
            0x26 => (Instruction::Pop, 1),
            0x72 => (Instruction::LdStr(read_token(code, offset, 1, opcode)?), 5),

            // Arguments & locals
            0x02 => (Instruction::LdArg(0), 1),
            0x03 => (Instruction::LdArg(1), 1),
            0x04 => (Instruction::LdArg(2), 1),
            0x05 => (Instruction::LdArg(3), 1),
            0x06 => (Instruction::LdLoc(0), 1),
            0x07 => (Instruction::LdLoc(1), 1),
            0x08 => (Instruction::LdLoc(2), 1),
            0x09 => (Instruction::LdLoc(3), 1),
            0x0A => (Instruction::StLoc(0), 1),
            0x0B => (Instruction::StLoc(1), 1),
            0x0C => (Instruction::StLoc(2), 1),
            0x0D => (Instruction::StLoc(3), 1),
            0x0E => (
                Instruction::LdArg(u16::from(read_u8(code, offset, 1, opcode)?)),
                2,
            ),
            0x0F => (
                Instruction::LdArgA(u16::from(read_u8(code, offset, 1, opcode)?)),
                2,
            ),
            0x10 => (
                Instruction::StArg(u16::from(read_u8(code, offset, 1, opcode)?)),
                2,
            ),
            0x11 => (
                Instruction::LdLoc(u16::from(read_u8(code, offset, 1, opcode)?)),
                2,
            ),
            0x12 => (
                Instruction::LdLocA(u16::from(read_u8(code, offset, 1, opcode)?)),
                2,
            ),
            0x13 => (
                Instruction::StLoc(u16::from(read_u8(code, offset, 1, opcode)?)),
                2,
            ),

            // Control flow: short branches (1-byte signed delta)
            0x2A => (Instruction::Ret, 1),
            0x2B => (
                Instruction::Br(i32::from(read_i8(code, offset, 1, opcode)?)),
                2,
            ),
            0x2C => (
                Instruction::BrFalse(i32::from(read_i8(code, offset, 1, opcode)?)),
                2,
            ),
            0x2D => (
                Instruction::BrTrue(i32::from(read_i8(code, offset, 1, opcode)?)),
                2,
            ),
            0x2E => (
                Instruction::Beq(i32::from(read_i8(code, offset, 1, opcode)?)),
                2,
            ),
            0x2F => (
                Instruction::Bge(i32::from(read_i8(code, offset, 1, opcode)?)),
                2,
            ),
            0x30 => (
                Instruction::Bgt(i32::from(read_i8(code, offset, 1, opcode)?)),
                2,
            ),
            0x31 => (
                Instruction::Ble(i32::from(read_i8(code, offset, 1, opcode)?)),
                2,
            ),
            0x32 => (
                Instruction::Blt(i32::from(read_i8(code, offset, 1, opcode)?)),
                2,
            ),
            0x33 => (
                Instruction::BneUn(i32::from(read_i8(code, offset, 1, opcode)?)),
                2,
            ),
            0x34 => (
                Instruction::BgeUn(i32::from(read_i8(code, offset, 1, opcode)?)),
                2,
            ),
            0x35 => (
                Instruction::BgtUn(i32::from(read_i8(code, offset, 1, opcode)?)),
                2,
            ),
            0x36 => (
                Instruction::BleUn(i32::from(read_i8(code, offset, 1, opcode)?)),
                2,
            ),
            0x37 => (
                Instruction::BltUn(i32::from(read_i8(code, offset, 1, opcode)?)),
                2,
            ),

            // Control flow: long branches (4-byte signed delta)
            0x38 => (Instruction::Br(read_i32(code, offset, 1, opcode)?), 5),
            0x39 => (Instruction::BrFalse(read_i32(code, offset, 1, opcode)?), 5),
            0x3A => (Instruction::BrTrue(read_i32(code, offset, 1, opcode)?), 5),
            0x3B => (Instruction::Beq(read_i32(code, offset, 1, opcode)?), 5),
            0x3C => (Instruction::Bge(read_i32(code, offset, 1, opcode)?), 5),
            0x3D => (Instruction::Bgt(read_i32(code, offset, 1, opcode)?), 5),
            0x3E => (Instruction::Ble(read_i32(code, offset, 1, opcode)?), 5),
            0x3F => (Instruction::Blt(read_i32(code, offset, 1, opcode)?), 5),
            0x40 => (Instruction::BneUn(read_i32(code, offset, 1, opcode)?), 5),
            0x41 => (Instruction::BgeUn(read_i32(code, offset, 1, opcode)?), 5),
            0x42 => (Instruction::BgtUn(read_i32(code, offset, 1, opcode)?), 5),
            0x43 => (Instruction::BleUn(read_i32(code, offset, 1, opcode)?), 5),
            0x44 => (Instruction::BltUn(read_i32(code, offset, 1, opcode)?), 5),
            0x45 => decode_switch(code, offset)?,

            // Indirect managed-pointer load/store
            0x46 => (Instruction::LdIndI1, 1),
            0x47 => (Instruction::LdIndU1, 1),
            0x48 => (Instruction::LdIndI2, 1),
            0x49 => (Instruction::LdIndU2, 1),
            0x4A => (Instruction::LdIndI4, 1),
            0x4B => (Instruction::LdIndU4, 1),
            0x4C => (Instruction::LdIndI8, 1),
            0x4D => (Instruction::LdIndI, 1),
            0x4E => (Instruction::LdIndR4, 1),
            0x4F => (Instruction::LdIndR8, 1),
            0x50 => (Instruction::LdIndRef, 1),
            0x51 => (Instruction::StIndRef, 1),
            0x52 => (Instruction::StIndI1, 1),
            0x53 => (Instruction::StIndI2, 1),
            0x54 => (Instruction::StIndI4, 1),
            0x55 => (Instruction::StIndI8, 1),
            0x56 => (Instruction::StIndR4, 1),
            0x57 => (Instruction::StIndR8, 1),
            0xDF => (Instruction::StIndI, 1),

            // Arithmetic & bitwise
            0x58 => (Instruction::Add, 1),
            0x59 => (Instruction::Sub, 1),
            0x5A => (Instruction::Mul, 1),
            0xD6 => (Instruction::AddOvf, 1),
            0xD7 => (Instruction::AddOvfUn, 1),
            0xD8 => (Instruction::MulOvf, 1),
            0xD9 => (Instruction::MulOvfUn, 1),
            0xDA => (Instruction::SubOvf, 1),
            0xDB => (Instruction::SubOvfUn, 1),
            0x5B => (Instruction::Div, 1),
            0x5C => (Instruction::DivUn, 1),
            0x5D => (Instruction::Rem, 1),
            0x5E => (Instruction::RemUn, 1),
            0x5F => (Instruction::And, 1),
            0x60 => (Instruction::Or, 1),
            0x61 => (Instruction::Xor, 1),
            0x62 => (Instruction::Shl, 1),
            0x63 => (Instruction::Shr, 1),
            0x64 => (Instruction::ShrUn, 1),
            0x65 => (Instruction::Neg, 1),
            0x66 => (Instruction::Not, 1),

            // Conversions
            0x67 => (Instruction::ConvI1, 1),
            0x68 => (Instruction::ConvI2, 1),
            0x69 => (Instruction::ConvI4, 1),
            0x6A => (Instruction::ConvI8, 1),
            0x6B => (Instruction::ConvR4, 1),
            0x6C => (Instruction::ConvR8, 1),
            0x6D => (Instruction::ConvU4, 1),
            0x6E => (Instruction::ConvU8, 1),
            0x76 => (Instruction::ConvRUn, 1),
            0xD1 => (Instruction::ConvU2, 1),
            0xD2 => (Instruction::ConvU1, 1),
            0xD3 => (Instruction::ConvI, 1),
            0xE0 => (Instruction::ConvU, 1),

            // Calls, fields, objects, casts & 1D arrays
            0x28 => (Instruction::Call(read_token(code, offset, 1, opcode)?), 5),
            0x6F => (
                Instruction::CallVirt(read_token(code, offset, 1, opcode)?),
                5,
            ),
            0x71 => (Instruction::LdObj(read_token(code, offset, 1, opcode)?), 5),
            0x73 => (Instruction::NewObj(read_token(code, offset, 1, opcode)?), 5),
            0x74 => (
                Instruction::CastClass(read_token(code, offset, 1, opcode)?),
                5,
            ),
            0x75 => (Instruction::IsInst(read_token(code, offset, 1, opcode)?), 5),
            0x7B => (Instruction::LdFld(read_token(code, offset, 1, opcode)?), 5),
            0x7C => (Instruction::LdFldA(read_token(code, offset, 1, opcode)?), 5),
            0x7D => (Instruction::StFld(read_token(code, offset, 1, opcode)?), 5),
            0x7E => (Instruction::LdSFld(read_token(code, offset, 1, opcode)?), 5),
            0x7F => (
                Instruction::LdSFldA(read_token(code, offset, 1, opcode)?),
                5,
            ),
            0x80 => (Instruction::StSFld(read_token(code, offset, 1, opcode)?), 5),
            0x81 => (Instruction::StObj(read_token(code, offset, 1, opcode)?), 5),
            0x8D => (Instruction::NewArr(read_token(code, offset, 1, opcode)?), 5),
            0x8E => (Instruction::LdLen, 1),
            0x8F => (
                Instruction::LdElemA(read_token(code, offset, 1, opcode)?),
                5,
            ),
            0x90 => (Instruction::LdElemI1, 1),
            0x91 => (Instruction::LdElemU1, 1),
            0x92 => (Instruction::LdElemI2, 1),
            0x93 => (Instruction::LdElemU2, 1),
            0x94 => (Instruction::LdElemI4, 1),
            0x95 => (Instruction::LdElemU4, 1),
            0x96 => (Instruction::LdElemI8, 1),
            0x97 => (Instruction::LdElemI, 1),
            0x98 => (Instruction::LdElemR4, 1),
            0x99 => (Instruction::LdElemR8, 1),
            0x9A => (Instruction::LdElemRef, 1),
            0x9B => (Instruction::StElemI, 1),
            0x9C => (Instruction::StElemI1, 1),
            0x9D => (Instruction::StElemI2, 1),
            0x9E => (Instruction::StElemI4, 1),
            0x9F => (Instruction::StElemI8, 1),
            0xA0 => (Instruction::StElemR4, 1),
            0xA1 => (Instruction::StElemR8, 1),
            0xA2 => (Instruction::StElemRef, 1),
            0xA3 => (Instruction::LdElem(read_token(code, offset, 1, opcode)?), 5),
            0xA4 => (Instruction::StElem(read_token(code, offset, 1, opcode)?), 5),

            // Exception handling & boxing
            0x7A => (Instruction::Throw, 1),
            0x8C => (Instruction::Box(read_token(code, offset, 1, opcode)?), 5),
            0xA5 => (
                Instruction::UnboxAny(read_token(code, offset, 1, opcode)?),
                5,
            ),
            0xD0 => (
                Instruction::LdToken(read_token(code, offset, 1, opcode)?),
                5,
            ),
            0xDC => (Instruction::EndFinally, 1),
            0xDD => (Instruction::Leave(read_i32(code, offset, 1, opcode)?), 5),
            0xDE => (
                Instruction::Leave(i32::from(read_i8(code, offset, 1, opcode)?)),
                2,
            ),

            // Two-byte 0xFE prefixed opcodes
            0xFE => decode_fe_prefixed(code, offset)?,

            other => {
                return Err(ForgeError::cil(
                    302,
                    format!(
                        "unsupported or unknown CIL opcode 0x{other:02X} at offset 0x{offset:04X}"
                    ),
                )
                .with_context(format!("offset=0x{offset:04X}, opcode=0x{other:02X}")));
            }
        };

        Ok(DecodedInstruction {
            offset,
            length,
            instruction,
        })
    }
}

fn decode_switch(code: &[u8], offset: usize) -> Result<(Instruction, usize)> {
    let count_bytes = read_operand_slice(code, offset, 1, 4, "0x45")?;
    let count = u32::from_le_bytes([
        count_bytes[0],
        count_bytes[1],
        count_bytes[2],
        count_bytes[3],
    ]);
    let count_usize = usize::try_from(count).map_err(|_| {
        ForgeError::cil(314, "switch target count exceeds platform usize")
            .with_context(format!("offset=0x{offset:04X}, count={count}"))
    })?;
    let table_bytes = count_usize.checked_mul(4).ok_or_else(|| {
        ForgeError::cil(314, "switch jump table byte size overflow")
            .with_context(format!("offset=0x{offset:04X}, count={count}"))
    })?;
    // Verify the full jump table fits within `code` without allocating.
    let _ = read_operand_slice(code, offset, 5, table_bytes, "0x45")?;
    let total_len = 5usize.checked_add(table_bytes).ok_or_else(|| {
        ForgeError::cil(314, "switch instruction total length overflow")
            .with_context(format!("offset=0x{offset:04X}, count={count}"))
    })?;
    Ok((Instruction::Switch(count), total_len))
}

fn decode_fe_prefixed(code: &[u8], offset: usize) -> Result<(Instruction, usize)> {
    let second_pos = offset.checked_add(1).ok_or_else(|| {
        ForgeError::cil(303, "CIL 0xFE prefix offset overflow")
            .with_context(format!("offset=0x{offset:04X}"))
    })?;
    let second = *code.get(second_pos).ok_or_else(|| {
        ForgeError::cil(
            304,
            format!("truncated 0xFE prefixed CIL opcode at offset 0x{offset:04X}"),
        )
        .with_context(format!("offset=0x{offset:04X}, prefix=0xFE"))
    })?;

    match second {
        0x01 => Ok((Instruction::Ceq, 2)),
        0x02 => Ok((Instruction::Cgt, 2)),
        0x03 => Ok((Instruction::CgtUn, 2)),
        0x04 => Ok((Instruction::Clt, 2)),
        0x05 => Ok((Instruction::CltUn, 2)),
        0x06 => Ok((Instruction::LdFtn(read_token_fe(code, offset, second)?), 6)),
        0x07 => Ok((
            Instruction::LdVirtFtn(read_token_fe(code, offset, second)?),
            6,
        )),
        0x09 => Ok((Instruction::LdArg(read_u16_fe(code, offset, second)?), 4)),
        0x0A => Ok((Instruction::LdArgA(read_u16_fe(code, offset, second)?), 4)),
        0x0B => Ok((Instruction::StArg(read_u16_fe(code, offset, second)?), 4)),
        0x0C => Ok((Instruction::LdLoc(read_u16_fe(code, offset, second)?), 4)),
        0x0D => Ok((Instruction::LdLocA(read_u16_fe(code, offset, second)?), 4)),
        0x0E => Ok((Instruction::StLoc(read_u16_fe(code, offset, second)?), 4)),
        0x11 => Ok((Instruction::EndFilter, 2)),
        0x13 => Ok((Instruction::Volatile, 2)),
        0x14 => Ok((Instruction::Tail, 2)),
        0x15 => Ok((
            Instruction::InitObj(read_token_fe(code, offset, second)?),
            6,
        )),
        0x16 => Ok((
            Instruction::Constrained(read_token_fe(code, offset, second)?),
            6,
        )),
        0x1A => Ok((Instruction::Rethrow, 2)),
        0x1E => Ok((Instruction::ReadOnly, 2)),
        other => Err(ForgeError::cil(
            305,
            format!(
                "unsupported or unknown 2-byte CIL opcode 0xFE 0x{other:02X} at offset 0x{offset:04X}"
            ),
        )
        .with_context(format!(
            "offset=0x{offset:04X}, opcode=0xFE 0x{other:02X}"
        ))),
    }
}

fn read_operand_slice<'a>(
    code: &'a [u8],
    inst_offset: usize,
    rel_offset: usize,
    len: usize,
    opcode_desc: &str,
) -> Result<&'a [u8]> {
    let start = inst_offset.checked_add(rel_offset).ok_or_else(|| {
        ForgeError::cil(306, "CIL immediate operand offset overflow")
            .with_context(format!("offset=0x{inst_offset:04X}, opcode={opcode_desc}"))
    })?;
    let end = start.checked_add(len).ok_or_else(|| {
        ForgeError::cil(306, "CIL immediate operand end offset overflow")
            .with_context(format!("offset=0x{inst_offset:04X}, opcode={opcode_desc}"))
    })?;
    code.get(start..end).ok_or_else(|| {
        ForgeError::cil(
            307,
            format!(
                "truncated {len}-byte immediate for opcode {opcode_desc} at offset 0x{inst_offset:04X}"
            ),
        )
        .with_context(format!(
            "offset=0x{inst_offset:04X}, opcode={opcode_desc}, need={len}, remaining={}",
            code.len().saturating_sub(start)
        ))
    })
}

fn read_u8(code: &[u8], inst_offset: usize, rel: usize, opcode: u8) -> Result<u8> {
    let bytes = read_operand_slice(code, inst_offset, rel, 1, &format!("0x{opcode:02X}"))?;
    Ok(bytes[0])
}

fn read_i8(code: &[u8], inst_offset: usize, rel: usize, opcode: u8) -> Result<i8> {
    let byte = read_u8(code, inst_offset, rel, opcode)?;
    Ok(i8::from_le_bytes([byte]))
}

fn read_u16_fe(code: &[u8], inst_offset: usize, second: u8) -> Result<u16> {
    let bytes = read_operand_slice(code, inst_offset, 2, 2, &format!("0xFE 0x{second:02X}"))?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_i32(code: &[u8], inst_offset: usize, rel: usize, opcode: u8) -> Result<i32> {
    let bytes = read_operand_slice(code, inst_offset, rel, 4, &format!("0x{opcode:02X}"))?;
    Ok(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_i64(code: &[u8], inst_offset: usize, rel: usize, opcode: u8) -> Result<i64> {
    let bytes = read_operand_slice(code, inst_offset, rel, 8, &format!("0x{opcode:02X}"))?;
    Ok(i64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn read_u32(code: &[u8], inst_offset: usize, rel: usize, opcode: u8) -> Result<u32> {
    let bytes = read_operand_slice(code, inst_offset, rel, 4, &format!("0x{opcode:02X}"))?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(code: &[u8], inst_offset: usize, rel: usize, opcode: u8) -> Result<u64> {
    let bytes = read_operand_slice(code, inst_offset, rel, 8, &format!("0x{opcode:02X}"))?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn read_token(code: &[u8], inst_offset: usize, rel: usize, opcode: u8) -> Result<MetadataToken> {
    let bytes = read_operand_slice(code, inst_offset, rel, 4, &format!("0x{opcode:02X}"))?;
    Ok(MetadataToken::from_raw(u32::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3],
    ])))
}

fn read_token_fe(code: &[u8], inst_offset: usize, second: u8) -> Result<MetadataToken> {
    let bytes = read_operand_slice(code, inst_offset, 2, 4, &format!("0xFE 0x{second:02X}"))?;
    Ok(MetadataToken::from_raw(u32::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3],
    ])))
}

#[cfg(test)]
mod tests {
    use forge_foundation::ErrorDomain;

    use super::*;

    #[test]
    fn decodes_core_stack_arithmetic_branch_and_call_instructions() -> Result<()> {
        let mut code = vec![
            0x00, // nop
            0x02, // ldarg.0
            0x03, // ldarg.1
            0x58, // add
            0x0A, // stloc.0
            0x06, // ldloc.0
            0x1F, 10, // ldc.i4.s 10
        ];
        code.extend_from_slice(&[0xFE, 0x04]); // clt
        code.extend_from_slice(&[0x2C, 0x05]); // brfalse.s +5
        code.push(0x72);
        code.extend_from_slice(&0x7000_0001u32.to_le_bytes()); // ldstr 0x70000001
        code.push(0x28);
        code.extend_from_slice(&0x0A00_0001u32.to_le_bytes()); // call 0x0A000001
        code.push(0x2A); // ret

        let decoded = CilDecoder::decode_all(&code)?;
        assert_eq!(decoded.len(), 12);
        assert_eq!(decoded[0].instruction, Instruction::Nop);
        assert_eq!(decoded[1].instruction, Instruction::LdArg(0));
        assert_eq!(decoded[2].instruction, Instruction::LdArg(1));
        assert_eq!(decoded[3].instruction, Instruction::Add);
        assert_eq!(decoded[4].instruction, Instruction::StLoc(0));
        assert_eq!(decoded[5].instruction, Instruction::LdLoc(0));
        assert_eq!(decoded[6].instruction, Instruction::LdcI4(10));
        assert_eq!(decoded[7].instruction, Instruction::Clt);
        assert_eq!(decoded[8].instruction, Instruction::BrFalse(5));
        assert_eq!(decoded[8].branch_target()?, Some(decoded[8].offset + 2 + 5));
        assert_eq!(
            decoded[9].instruction,
            Instruction::LdStr(MetadataToken::from_raw(0x7000_0001))
        );
        assert_eq!(
            decoded[10].instruction,
            Instruction::Call(MetadataToken::from_raw(0x0A00_0001))
        );
        assert_eq!(decoded[11].instruction, Instruction::Ret);
        Ok(())
    }

    #[test]
    fn decodes_fe_wide_arg_local_and_all_comparison_opcodes() -> Result<()> {
        let code = [
            0xFE, 0x01, // ceq
            0xFE, 0x02, // cgt
            0xFE, 0x03, // cgt.un
            0xFE, 0x04, // clt
            0xFE, 0x05, // clt.un
            0xFE, 0x09, 0x05, 0x01, // ldarg 261
            0xFE, 0x0B, 0x06, 0x00, // starg 6
            0xFE, 0x0C, 0x07, 0x00, // ldloc 7
            0xFE, 0x0E, 0x08, 0x00, // stloc 8
            0x21, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // ldc.i8
            0x2A, // ret
        ];
        let decoded = CilDecoder::decode_all(&code)?;
        assert_eq!(decoded[0].instruction, Instruction::Ceq);
        assert_eq!(decoded[1].instruction, Instruction::Cgt);
        assert_eq!(decoded[2].instruction, Instruction::CgtUn);
        assert_eq!(decoded[3].instruction, Instruction::Clt);
        assert_eq!(decoded[4].instruction, Instruction::CltUn);
        assert_eq!(decoded[5].instruction, Instruction::LdArg(261));
        assert_eq!(decoded[6].instruction, Instruction::StArg(6));
        assert_eq!(decoded[7].instruction, Instruction::LdLoc(7));
        assert_eq!(decoded[8].instruction, Instruction::StLoc(8));
        assert_eq!(
            decoded[9].instruction,
            Instruction::LdcI8(0x0807_0605_0403_0201)
        );
        assert_eq!(decoded[10].instruction, Instruction::Ret);
        Ok(())
    }

    #[test]
    fn decodes_ldtoken_instruction_and_rejects_truncated_operand() -> Result<()> {
        let local_type = MetadataToken::from_raw(0x0200_0003);
        let external_type = MetadataToken::from_raw(0x0100_0007);
        let mut code = Vec::new();
        code.push(0xD0);
        code.extend_from_slice(&local_type.raw().to_le_bytes());
        code.push(0xD0);
        code.extend_from_slice(&external_type.raw().to_le_bytes());
        code.push(0x2A);

        let decoded = CilDecoder::decode_all(&code)?;
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded[0].instruction, Instruction::LdToken(local_type));
        assert_eq!(decoded[0].offset, 0);
        assert_eq!(decoded[0].length, 5);
        assert_eq!(decoded[0].instruction.to_string(), "ldtoken 0x02000003");
        assert_eq!(decoded[1].instruction, Instruction::LdToken(external_type));
        assert_eq!(decoded[1].offset, 5);
        assert_eq!(decoded[1].length, 5);
        assert_eq!(decoded[2].instruction, Instruction::Ret);

        // Truncated ldtoken immediate returns structured CIL error.
        let trunc = CilDecoder::decode_all(&[0xD0, 0x01, 0x02]).err();
        assert!(trunc.is_some());
        if let Some(err) = trunc {
            assert_eq!(err.domain(), ErrorDomain::Cil);
            assert!(err.message().contains("0xD0"));
        }
        Ok(())
    }

    #[test]
    fn reports_structured_cil_errors_for_unknown_and_truncated_opcodes() {
        // Unknown single-byte opcode 0xC2 (refanyval)
        let err = CilDecoder::decode_all(&[0x00, 0xC2]).err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.domain(), ErrorDomain::Cil);
            assert!(err.message().contains("0xC2"));
            assert!(err.message().contains("0x0001"));
        }

        // Unknown 0xFE two-byte opcode
        let err_fe = CilDecoder::decode_all(&[0xFE, 0x1F]).err();
        assert!(err_fe.is_some());
        if let Some(err) = err_fe {
            assert_eq!(err.domain(), ErrorDomain::Cil);
            assert!(err.message().contains("0xFE 0x1F"));
        }

        // Truncated 0xFE prefix
        assert!(CilDecoder::decode_all(&[0xFE]).is_err());
        // Truncated ldc.i4 immediate
        assert!(CilDecoder::decode_all(&[0x20, 0x01, 0x02]).is_err());
        // Truncated call token
        assert!(CilDecoder::decode_all(&[0x28, 0x01]).is_err());
        // Truncated br.s delta
        assert!(CilDecoder::decode_all(&[0x2B]).is_err());
        // Negative resolved branch target
        let neg_branch = DecodedInstruction {
            offset: 0,
            length: 2,
            instruction: Instruction::Br(-10),
        };
        assert!(neg_branch.branch_target().is_err());
    }

    #[test]
    fn decodes_unsigned_short_and_long_conditional_branches() -> Result<()> {
        let mut code = vec![
            0x34, 0x02, // bge.un.s +2
            0x35, 0x04, // bgt.un.s +4
            0x36, 0x06, // ble.un.s +6
            0x37, 0x08, // blt.un.s +8
        ];
        code.push(0x41);
        code.extend_from_slice(&100i32.to_le_bytes()); // bge.un +100
        code.push(0x42);
        code.extend_from_slice(&200i32.to_le_bytes()); // bgt.un +200
        code.push(0x43);
        code.extend_from_slice(&(-4i32).to_le_bytes()); // ble.un -4
        code.push(0x44);
        code.extend_from_slice(&(-8i32).to_le_bytes()); // blt.un -8

        let decoded = CilDecoder::decode_all(&code)?;
        assert_eq!(decoded.len(), 8);
        assert_eq!(decoded[0].instruction, Instruction::BgeUn(2));
        assert_eq!(decoded[1].instruction, Instruction::BgtUn(4));
        assert_eq!(decoded[2].instruction, Instruction::BleUn(6));
        assert_eq!(decoded[3].instruction, Instruction::BltUn(8));
        assert_eq!(decoded[4].instruction, Instruction::BgeUn(100));
        assert_eq!(decoded[5].instruction, Instruction::BgtUn(200));
        assert_eq!(decoded[6].instruction, Instruction::BleUn(-4));
        assert_eq!(decoded[7].instruction, Instruction::BltUn(-8));
        assert_eq!(decoded[0].instruction.branch_delta(), Some(2));
        assert_eq!(decoded[6].instruction.branch_delta(), Some(-4));
        Ok(())
    }

    #[test]
    fn decodes_objects_fields_casts_and_1d_array_opcodes() -> Result<()> {
        let tok_ctor = MetadataToken::from_raw(0x0600_0001);
        let tok_virt = MetadataToken::from_raw(0x0600_0002);
        let tok_instance_field = MetadataToken::from_raw(0x0400_0001);
        let tok_static_field = MetadataToken::from_raw(0x0400_0002);
        let tok_type = MetadataToken::from_raw(0x0200_0002);

        let mut code = Vec::new();
        for (op, tok) in [
            (0x73u8, tok_ctor),
            (0x6F, tok_virt),
            (0x7B, tok_instance_field),
            (0x7D, tok_instance_field),
            (0x7E, tok_static_field),
            (0x80, tok_static_field),
            (0x74, tok_type),
            (0x75, tok_type),
            (0x8D, tok_type),
        ] {
            code.push(op);
            code.extend_from_slice(&tok.raw().to_le_bytes());
        }
        code.extend_from_slice(&[
            0x8E, // ldlen
            0xD3, // conv.i
            0xE0, // conv.u
            0x67, // conv.i1
            0x68, // conv.i2
            0xD1, // conv.u2
            0xD2, // conv.u1
            0x90, // ldelem.i1
            0x91, // ldelem.u1
            0x92, // ldelem.i2
            0x93, // ldelem.u2
            0x94, // ldelem.i4
            0x95, // ldelem.u4
            0x96, // ldelem.i8
            0x97, // ldelem.i
            0x9A, // ldelem.ref
            0x9B, // stelem.i
            0x9C, // stelem.i1
            0x9D, // stelem.i2
            0x9E, // stelem.i4
            0x9F, // stelem.i8
            0xA2, // stelem.ref
            0x2A, // ret
        ]);

        let decoded = CilDecoder::decode_all(&code)?;
        let expected = [
            Instruction::NewObj(tok_ctor),
            Instruction::CallVirt(tok_virt),
            Instruction::LdFld(tok_instance_field),
            Instruction::StFld(tok_instance_field),
            Instruction::LdSFld(tok_static_field),
            Instruction::StSFld(tok_static_field),
            Instruction::CastClass(tok_type),
            Instruction::IsInst(tok_type),
            Instruction::NewArr(tok_type),
            Instruction::LdLen,
            Instruction::ConvI,
            Instruction::ConvU,
            Instruction::ConvI1,
            Instruction::ConvI2,
            Instruction::ConvU2,
            Instruction::ConvU1,
            Instruction::LdElemI1,
            Instruction::LdElemU1,
            Instruction::LdElemI2,
            Instruction::LdElemU2,
            Instruction::LdElemI4,
            Instruction::LdElemU4,
            Instruction::LdElemI8,
            Instruction::LdElemI,
            Instruction::LdElemRef,
            Instruction::StElemI,
            Instruction::StElemI1,
            Instruction::StElemI2,
            Instruction::StElemI4,
            Instruction::StElemI8,
            Instruction::StElemRef,
            Instruction::Ret,
        ];
        assert_eq!(decoded.len(), expected.len());
        for (dec, exp) in decoded.iter().zip(expected) {
            assert_eq!(dec.instruction, exp);
            assert_ne!(dec.to_string(), "");
        }
        Ok(())
    }

    #[test]
    fn decodes_phase5b_eh_boxing_delegates_and_generic_opcodes() -> Result<()> {
        let tok_type = MetadataToken::from_raw(0x0100_0005);
        let tok_method = MetadataToken::from_raw(0x0600_0003);

        let mut code = vec![
            0x7A, // throw
            0xFE, 0x1A, // rethrow
            0xDC, // endfinally
            0xDE, 0x06, // leave.s +6
        ];
        code.push(0xDD);
        code.extend_from_slice(&(-12i32).to_le_bytes()); // leave -12
        code.push(0x8C);
        code.extend_from_slice(&tok_type.raw().to_le_bytes()); // box
        code.push(0xA5);
        code.extend_from_slice(&tok_type.raw().to_le_bytes()); // unbox.any
        code.extend_from_slice(&[0xFE, 0x06]);
        code.extend_from_slice(&tok_method.raw().to_le_bytes()); // ldftn
        code.extend_from_slice(&[0xFE, 0x07]);
        code.extend_from_slice(&tok_method.raw().to_le_bytes()); // ldvirtftn
        code.extend_from_slice(&[0x0F, 0x01]); // ldarga.s 1
        code.extend_from_slice(&[0x12, 0x02]); // ldloca.s 2
        code.extend_from_slice(&[0xFE, 0x0A, 0x03, 0x01]); // ldarga 259
        code.extend_from_slice(&[0xFE, 0x0D, 0x04, 0x01]); // ldloca 260
        code.extend_from_slice(&[0xFE, 0x15]);
        code.extend_from_slice(&tok_type.raw().to_le_bytes()); // initobj
        code.extend_from_slice(&[0xFE, 0x16]);
        code.extend_from_slice(&tok_type.raw().to_le_bytes()); // constrained.
        code.push(0xA3);
        code.extend_from_slice(&tok_type.raw().to_le_bytes()); // ldelem
        code.push(0xA4);
        code.extend_from_slice(&tok_type.raw().to_le_bytes()); // stelem

        let decoded = CilDecoder::decode_all(&code)?;
        let expected = [
            Instruction::Throw,
            Instruction::Rethrow,
            Instruction::EndFinally,
            Instruction::Leave(6),
            Instruction::Leave(-12),
            Instruction::Box(tok_type),
            Instruction::UnboxAny(tok_type),
            Instruction::LdFtn(tok_method),
            Instruction::LdVirtFtn(tok_method),
            Instruction::LdArgA(1),
            Instruction::LdLocA(2),
            Instruction::LdArgA(259),
            Instruction::LdLocA(260),
            Instruction::InitObj(tok_type),
            Instruction::Constrained(tok_type),
            Instruction::LdElem(tok_type),
            Instruction::StElem(tok_type),
        ];
        assert_eq!(decoded.len(), expected.len());
        for (dec, exp) in decoded.iter().zip(expected) {
            assert_eq!(dec.instruction, exp);
            assert_ne!(dec.to_string(), "");
        }
        assert_eq!(decoded[3].instruction.branch_delta(), Some(6));
        assert_eq!(decoded[4].instruction.branch_delta(), Some(-12));
        Ok(())
    }

    #[test]
    fn decodes_indirect_load_and_store_opcodes() -> Result<()> {
        let code = [
            0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55,
            0xDF,
        ];
        let decoded = CilDecoder::decode_all(&code)?;
        let expected = [
            Instruction::LdIndI1,
            Instruction::LdIndU1,
            Instruction::LdIndI2,
            Instruction::LdIndU2,
            Instruction::LdIndI4,
            Instruction::LdIndU4,
            Instruction::LdIndI8,
            Instruction::LdIndI,
            Instruction::LdIndRef,
            Instruction::StIndRef,
            Instruction::StIndI1,
            Instruction::StIndI2,
            Instruction::StIndI4,
            Instruction::StIndI8,
            Instruction::StIndI,
        ];
        assert_eq!(decoded.len(), expected.len());
        for (dec, exp) in decoded.iter().zip(expected) {
            assert_eq!(dec.instruction, exp);
            assert_ne!(dec.to_string(), "");
        }
        Ok(())
    }

    #[test]
    fn decodes_switch_ldflda_ldobj_and_stobj_opcodes() -> Result<()> {
        let field_tok = MetadataToken::from_raw(0x0400_0005);
        let type_tok = MetadataToken::from_raw(0x0200_0003);

        let mut code = vec![0x45]; // switch
        code.extend_from_slice(&2u32.to_le_bytes()); // 2 targets
        code.extend_from_slice(&0i32.to_le_bytes()); // case 0 -> next inst (offset 13)
        code.extend_from_slice(&5i32.to_le_bytes()); // case 1 -> offset 18
        code.push(0x7C);
        code.extend_from_slice(&field_tok.raw().to_le_bytes()); // ldflda at offset 13 (len 5)
        code.push(0x7F);
        code.extend_from_slice(&field_tok.raw().to_le_bytes()); // ldsflda at offset 18 (len 5)
        code.push(0x71);
        code.extend_from_slice(&type_tok.raw().to_le_bytes()); // ldobj at offset 23 (len 5)
        code.push(0x81);
        code.extend_from_slice(&type_tok.raw().to_le_bytes()); // stobj at offset 28 (len 5)
        code.push(0x2A); // ret

        let decoded = CilDecoder::decode_all(&code)?;
        assert_eq!(decoded.len(), 6);
        assert_eq!(decoded[0].instruction, Instruction::Switch(2));
        assert_eq!(decoded[0].length, 13);
        assert_eq!(decoded[0].switch_targets(&code)?, vec![13, 18]);
        assert_eq!(decoded[1].instruction, Instruction::LdFldA(field_tok));
        assert_eq!(decoded[2].instruction, Instruction::LdSFldA(field_tok));
        assert_eq!(decoded[3].instruction, Instruction::LdObj(type_tok));
        assert_eq!(decoded[4].instruction, Instruction::StObj(type_tok));
        assert_eq!(decoded[5].instruction, Instruction::Ret);

        // Overflowing switch count (0xFFFF_FFFF) and truncated switch tables fail cleanly.
        let mut overflow_switch = vec![0x45];
        overflow_switch.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(CilDecoder::decode_all(&overflow_switch).is_err());
        assert!(CilDecoder::decode_all(&[0x45, 0x02, 0x00, 0x00, 0x00, 0x00]).is_err());

        // Negative switch target resolves to Err without panicking.
        let mut neg_switch = vec![0x45];
        neg_switch.extend_from_slice(&1u32.to_le_bytes());
        neg_switch.extend_from_slice(&(-100i32).to_le_bytes());
        let neg_dec = CilDecoder::decode_all(&neg_switch)?;
        assert!(neg_dec[0].switch_targets(&neg_switch).is_err());
        Ok(())
    }

    #[test]
    fn decodes_checked_overflow_opcodes() -> Result<()> {
        let code = [0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0x2A];
        let decoded = CilDecoder::decode_all(&code)?;
        let expected = [
            (Instruction::AddOvf, "add.ovf"),
            (Instruction::AddOvfUn, "add.ovf.un"),
            (Instruction::MulOvf, "mul.ovf"),
            (Instruction::MulOvfUn, "mul.ovf.un"),
            (Instruction::SubOvf, "sub.ovf"),
            (Instruction::SubOvfUn, "sub.ovf.un"),
            (Instruction::Ret, "ret"),
        ];
        assert_eq!(decoded.len(), expected.len());
        for (dec, (inst, text)) in decoded.iter().zip(expected) {
            assert_eq!(dec.instruction, inst);
            assert_eq!(dec.instruction.to_string(), text);
        }
        Ok(())
    }

    #[test]
    fn decodes_ieee754_float_double_opcodes_and_rejects_truncated() -> Result<()> {
        let f32_bits = 3.5f32.to_bits();
        let f64_bits = (-12.75f64).to_bits();
        let mut code = Vec::new();
        code.push(0x22);
        code.extend_from_slice(&f32_bits.to_le_bytes());
        code.push(0x23);
        code.extend_from_slice(&f64_bits.to_le_bytes());
        code.extend_from_slice(&[
            0x4E, // ldind.r4
            0x4F, // ldind.r8
            0x56, // stind.r4
            0x57, // stind.r8
            0x6B, // conv.r4
            0x6C, // conv.r8
            0x76, // conv.r.un
            0x98, // ldelem.r4
            0x99, // ldelem.r8
            0xA0, // stelem.r4
            0xA1, // stelem.r8
            0x2A, // ret
        ]);

        let decoded = CilDecoder::decode_all(&code)?;
        let expected = [
            Instruction::LdcR4(f32_bits),
            Instruction::LdcR8(f64_bits),
            Instruction::LdIndR4,
            Instruction::LdIndR8,
            Instruction::StIndR4,
            Instruction::StIndR8,
            Instruction::ConvR4,
            Instruction::ConvR8,
            Instruction::ConvRUn,
            Instruction::LdElemR4,
            Instruction::LdElemR8,
            Instruction::StElemR4,
            Instruction::StElemR8,
            Instruction::Ret,
        ];
        assert_eq!(decoded.len(), expected.len());
        for (dec, exp) in decoded.iter().zip(expected) {
            assert_eq!(dec.instruction, exp);
            assert_ne!(dec.to_string(), "");
        }
        assert_eq!(decoded[0].length, 5);
        assert_eq!(decoded[1].length, 9);
        assert!(CilDecoder::decode_all(&[0x22, 0x01, 0x02]).is_err());
        assert!(CilDecoder::decode_all(&[0x23, 0x01, 0x02, 0x03, 0x04]).is_err());
        Ok(())
    }

    #[test]
    fn decodes_endfilter_opcode() -> Result<()> {
        let code = [0x17, 0xFE, 0x11, 0x2A]; // ldc.i4.1; endfilter; ret
        let decoded = CilDecoder::decode_all(&code)?;
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded[1].offset, 1);
        assert_eq!(decoded[1].length, 2);
        assert_eq!(decoded[1].instruction, Instruction::EndFilter);
        assert_eq!(decoded[1].instruction.to_string(), "endfilter");
        Ok(())
    }

    #[test]
    fn decodes_readonly_volatile_and_tail_prefix_opcodes() -> Result<()> {
        let code = [0xFE, 0x13, 0xFE, 0x14, 0xFE, 0x1E, 0x2A];
        let decoded = CilDecoder::decode_all(&code)?;
        assert_eq!(decoded.len(), 4);
        assert_eq!(decoded[0].instruction, Instruction::Volatile);
        assert_eq!(decoded[1].instruction, Instruction::Tail);
        assert_eq!(decoded[2].instruction, Instruction::ReadOnly);
        assert_eq!(decoded[3].instruction, Instruction::Ret);
        assert_eq!(decoded[0].instruction.to_string(), "volatile.");
        assert_eq!(decoded[1].instruction.to_string(), "tail.");
        assert_eq!(decoded[2].instruction.to_string(), "readonly.");
        Ok(())
    }

    #[test]
    fn sweeping_all_single_and_fe_opcodes_never_panics() {
        for op in 0u8..=u8::MAX {
            let _ = CilDecoder::decode_all(&[op]);
            let _ = CilDecoder::decode_all(&[op, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
        for op2 in 0u8..=u8::MAX {
            let _ = CilDecoder::decode_all(&[0xFE, op2]);
            let _ = CilDecoder::decode_all(&[0xFE, op2, 0, 0, 0, 0]);
        }
    }
}
