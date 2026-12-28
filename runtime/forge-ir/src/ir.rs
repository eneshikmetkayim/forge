//! Typed SSA/CFG intermediate representation data structures and structural validator.

use core::fmt;

use forge_foundation::{ForgeError, Result};
use forge_metadata::MetadataToken;

use crate::types::{BlockId, IrType, SafepointId, SafepointMetadata, ValueId};

/// Overflow-checked integer binary operation kind matching `ECMA-335` Partition III
/// `add.ovf`, `add.ovf.un`, `sub.ovf`, `sub.ovf.un`, `mul.ovf`, and `mul.ovf.un`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CheckedBinOpKind {
    /// Signed checked addition (`add.ovf`).
    AddSigned,
    /// Unsigned checked addition (`add.ovf.un`).
    AddUnsigned,
    /// Signed checked subtraction (`sub.ovf`).
    SubSigned,
    /// Unsigned checked subtraction (`sub.ovf.un`).
    SubUnsigned,
    /// Signed checked multiplication (`mul.ovf`).
    MulSigned,
    /// Unsigned checked multiplication (`mul.ovf.un`).
    MulUnsigned,
}

impl fmt::Display for CheckedBinOpKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AddSigned => f.write_str("add.ovf"),
            Self::AddUnsigned => f.write_str("add.ovf.un"),
            Self::SubSigned => f.write_str("sub.ovf"),
            Self::SubUnsigned => f.write_str("sub.ovf.un"),
            Self::MulSigned => f.write_str("mul.ovf"),
            Self::MulUnsigned => f.write_str("mul.ovf.un"),
        }
    }
}

/// Rounding direction for IEEE-754 floating-point rounding intrinsics (`Math.Floor`,
/// `Math.Ceiling`, `Math.Truncate`, and `MathF.*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FloatRoundMode {
    /// Round toward negative infinity (`Math.Floor` / `MathF.Floor`).
    Floor,
    /// Round toward positive infinity (`Math.Ceiling` / `MathF.Ceiling`).
    Ceiling,
    /// Round toward zero (`Math.Truncate` / `MathF.Truncate`).
    Truncate,
}

impl fmt::Display for FloatRoundMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Floor => f.write_str("floor"),
            Self::Ceiling => f.write_str("ceil"),
            Self::Truncate => f.write_str("trunc"),
        }
    }
}

/// Element classification for fast-path inline bounds-checked native array access
/// (`ResolveArrayDataPtr` / `ResolveArrayLen` / `FastLoadArrayElem*` / `FastStoreArrayElem*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum FastArrayElemKind {
    /// 32-bit signed/unsigned integer array (`int[]`, 4-byte elements).
    I32 = 0,
    /// 32-bit IEEE-754 single-precision float array (`float[]`, 4-byte elements).
    F32 = 1,
    /// 64-bit IEEE-754 double-precision float array (`double[]`, 8-byte elements).
    F64 = 2,
    /// 64-bit signed/unsigned integer array (`long[]` / `ulong[]`, 8-byte elements).
    I64 = 3,
    /// Unsigned 8-bit integer array (`byte[]`, 1-byte elements).
    U8 = 4,
    /// Unsigned 16-bit integer / UTF-16 code unit array (`char[]` / `ushort[]`, 2-byte elements).
    U16 = 5,
    /// Immutable `System.String` UTF-16 code-unit buffer (`char` / `u16`, 2-byte elements).
    StringUtf16 = 6,
}

impl FastArrayElemKind {
    /// Returns the element byte stride (`1` for `U8`, `2` for `U16`/`StringUtf16`, `4` for `I32`/`F32`, `8` for `I64`/`F64`).
    pub const fn stride_bytes(self) -> u8 {
        match self {
            Self::U8 => 1,
            Self::U16 | Self::StringUtf16 => 2,
            Self::I32 | Self::F32 => 4,
            Self::I64 | Self::F64 => 8,
        }
    }

    /// Returns the query code used by the JIT `resolve_array_view` helper for data pointers
    /// (`0 = I32`, `1 = F32`, `2 = F64`, `6 = I64`, `8 = U8`, `10 = U16`, `12 = StringUtf16`).
    pub const fn data_ptr_query_code(self) -> u32 {
        match self {
            Self::I32 => 0,
            Self::F32 => 1,
            Self::F64 => 2,
            Self::I64 => 6,
            Self::U8 => 8,
            Self::U16 => 10,
            Self::StringUtf16 => 12,
        }
    }

    /// Returns the query code used by the JIT `resolve_array_view` helper for lengths
    /// (`3 = I32`, `4 = F32`, `5 = F64`, `7 = I64`, `9 = U8`, `11 = U16`, `13 = StringUtf16`).
    pub const fn len_query_code(self) -> u32 {
        match self {
            Self::I32 => 3,
            Self::F32 => 4,
            Self::F64 => 5,
            Self::I64 => 7,
            Self::U8 => 9,
            Self::U16 => 11,
            Self::StringUtf16 => 13,
        }
    }
}

/// Two-operand conditional branch predicate matching `ECMA-335` Partition III branch opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CondBranchKind {
    /// Branch if equal (`beq`).
    Beq,
    /// Branch if signed greater-or-equal (`bge`).
    Bge,
    /// Branch if unsigned greater-or-equal (`bge.un`).
    BgeUn,
    /// Branch if signed greater-than (`bgt`).
    Bgt,
    /// Branch if unsigned greater-than (`bgt.un`).
    BgtUn,
    /// Branch if signed less-or-equal (`ble`).
    Ble,
    /// Branch if unsigned less-or-equal (`ble.un`).
    BleUn,
    /// Branch if signed less-than (`blt`).
    Blt,
    /// Branch if unsigned less-than (`blt.un`).
    BltUn,
    /// Branch if not-equal (`bne.un`).
    BneUn,
}

/// Single non-terminating SSA instruction within a [`BasicBlock`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrInst {
    /// Materialize a 32-bit signed integer constant.
    ConstI32 {
        /// Destination SSA value.
        dst: ValueId,
        /// Constant value.
        value: i32,
    },
    /// Materialize a 64-bit signed integer constant.
    ConstI64 {
        /// Destination SSA value.
        dst: ValueId,
        /// Constant value.
        value: i64,
    },
    /// Materialize a 32-bit IEEE-754 floating-point constant stored as raw bits.
    ConstF32 {
        /// Destination `F32` SSA value.
        dst: ValueId,
        /// IEEE-754 single-precision bit pattern.
        bits: u32,
    },
    /// Materialize a 64-bit IEEE-754 floating-point constant stored as raw bits.
    ConstF64 {
        /// Destination `F64` SSA value.
        dst: ValueId,
        /// IEEE-754 double-precision bit pattern.
        bits: u64,
    },
    /// Materialize a null managed GC reference (`0`, `IrType::GC_REF`).
    ConstNull {
        /// Destination GC-tracked SSA value.
        dst: ValueId,
    },
    /// Load parameter slot `index`.
    LoadArg {
        /// Destination SSA value.
        dst: ValueId,
        /// Zero-based parameter index.
        index: u16,
        /// Parameter IR type.
        ty: IrType,
    },
    /// Store `value` into parameter slot `index`.
    StoreArg {
        /// Zero-based parameter index.
        index: u16,
        /// Source SSA value.
        value: ValueId,
        /// Parameter IR type.
        ty: IrType,
    },
    /// Load local variable slot `index`.
    LoadLocal {
        /// Destination SSA value.
        dst: ValueId,
        /// Zero-based local slot index.
        index: u16,
        /// Local IR type.
        ty: IrType,
    },
    /// Store `value` into local variable slot `index`.
    StoreLocal {
        /// Zero-based local slot index.
        index: u16,
        /// Source SSA value.
        value: ValueId,
        /// Local IR type.
        ty: IrType,
    },
    /// Wrapping integer addition (`add`).
    Add {
        /// Destination SSA value.
        dst: ValueId,
        /// Left-hand operand.
        lhs: ValueId,
        /// Right-hand operand.
        rhs: ValueId,
        /// Operand and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Wrapping integer subtraction (`sub`).
    Sub {
        /// Destination SSA value.
        dst: ValueId,
        /// Left-hand operand.
        lhs: ValueId,
        /// Right-hand operand.
        rhs: ValueId,
        /// Operand and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Wrapping integer multiplication (`mul`).
    Mul {
        /// Destination SSA value.
        dst: ValueId,
        /// Left-hand operand.
        lhs: ValueId,
        /// Right-hand operand.
        rhs: ValueId,
        /// Operand and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Overflow-checked integer binary arithmetic (`add.ovf`, `sub.ovf`, `mul.ovf`, `.un`),
    /// trapping [`crate::JitFaultKind::ArithmeticOverflow`] (`System.OverflowException`).
    CheckedBinOp {
        /// Destination SSA value.
        dst: ValueId,
        /// Left-hand operand.
        lhs: ValueId,
        /// Right-hand operand.
        rhs: ValueId,
        /// Operand and result integer type (`I32` or `I64`).
        ty: IrType,
        /// Specific checked arithmetic operation kind.
        op: CheckedBinOpKind,
    },
    /// Signed integer division (`div`), guarding divide-by-zero and `MIN / -1` overflow.
    Div {
        /// Destination SSA value.
        dst: ValueId,
        /// Dividend operand.
        lhs: ValueId,
        /// Divisor operand.
        rhs: ValueId,
        /// Operand and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Unsigned integer division (`div.un`), guarding divide-by-zero.
    DivUn {
        /// Destination SSA value.
        dst: ValueId,
        /// Dividend operand.
        lhs: ValueId,
        /// Divisor operand.
        rhs: ValueId,
        /// Operand and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Signed integer remainder (`rem`), guarding divide-by-zero and `MIN % -1` overflow.
    Rem {
        /// Destination SSA value.
        dst: ValueId,
        /// Dividend operand.
        lhs: ValueId,
        /// Divisor operand.
        rhs: ValueId,
        /// Operand and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Unsigned integer remainder (`rem.un`), guarding divide-by-zero.
    RemUn {
        /// Destination SSA value.
        dst: ValueId,
        /// Dividend operand.
        lhs: ValueId,
        /// Divisor operand.
        rhs: ValueId,
        /// Operand and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Two's-complement wrapping negation or IEEE-754 floating-point sign negation (`neg`).
    Neg {
        /// Destination SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Operand and result type (`I32`, `I64`, `F32`, or `F64`).
        ty: IrType,
    },
    /// IEEE-754 scalar square root (`System.Math::Sqrt` / `System.MathF::Sqrt`, SSE2 `sqrtsd`/`sqrtss`).
    Sqrt {
        /// Destination `F32` or `F64` SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Floating-point operand and result type (`F32` or `F64`).
        ty: IrType,
    },
    /// IEEE-754 scalar absolute value (`System.Math::Abs` / `System.MathF::Abs`, clears sign bit).
    FAbs {
        /// Destination `F32` or `F64` SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Floating-point operand and result type (`F32` or `F64`).
        ty: IrType,
    },
    /// IEEE-754-2019 scalar minimum (`System.Math::Min` / `System.MathF::Min`), propagating
    /// `NaN` (`lhs` then `rhs`) and ordering `-0.0 < +0.0` (SSE2 `minsd`/`minss` fast path).
    FMin {
        /// Destination `F32` or `F64` SSA value.
        dst: ValueId,
        /// Left-hand operand.
        lhs: ValueId,
        /// Right-hand operand.
        rhs: ValueId,
        /// Floating-point operand and result type (`F32` or `F64`).
        ty: IrType,
    },
    /// IEEE-754-2019 scalar maximum (`System.Math::Max` / `System.MathF::Max`), propagating
    /// `NaN` (`lhs` then `rhs`) and ordering `+0.0 > -0.0` (SSE2 `maxsd`/`maxss` fast path).
    FMax {
        /// Destination `F32` or `F64` SSA value.
        dst: ValueId,
        /// Left-hand operand.
        lhs: ValueId,
        /// Right-hand operand.
        rhs: ValueId,
        /// Floating-point operand and result type (`F32` or `F64`).
        ty: IrType,
    },
    /// IEEE-754 scalar rounding (`System.Math::Floor`/`Ceiling`/`Truncate`,
    /// `System.MathF::Floor`/`Ceiling`/`Truncate`) lowered via bit-exact pure SSE2 x64 code.
    FRound {
        /// Destination `F32` or `F64` SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Floating-point operand and result type (`F32` or `F64`).
        ty: IrType,
        /// Rounding mode (`Floor`, `Ceiling`, or `Truncate`).
        mode: FloatRoundMode,
    },
    /// Clamps `value` to `[min, max]` (`System.Math::Clamp` for `int`, `long`, `float`, `double`),
    /// trapping [`JitFaultKind::Argument`](crate::JitFaultKind::Argument) (`System.ArgumentException`)
    /// when `min > max`.
    Clamp {
        /// Destination SSA value (`ty`).
        dst: ValueId,
        /// Input value to clamp.
        value: ValueId,
        /// Lower inclusive bound.
        min: ValueId,
        /// Upper inclusive bound.
        max: ValueId,
        /// Operand and result type (`I32`, `I64`, `F32`, or `F64`).
        ty: IrType,
    },
    /// Integer signum (`System.Math::Sign(int)` / `System.Math::Sign(long)`), producing
    /// `-1`, `0`, or `+1` as `I32`.
    Sign {
        /// Destination `I32` SSA value (`-1`, `0`, or `1`).
        dst: ValueId,
        /// Source integer operand (`src_ty`).
        src: ValueId,
        /// Source operand width (`I32` or `I64`).
        src_ty: IrType,
    },
    /// Bitwise AND (`and`).
    And {
        /// Destination SSA value.
        dst: ValueId,
        /// Left-hand operand.
        lhs: ValueId,
        /// Right-hand operand.
        rhs: ValueId,
        /// Operand and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Bitwise OR (`or`).
    Or {
        /// Destination SSA value.
        dst: ValueId,
        /// Left-hand operand.
        lhs: ValueId,
        /// Right-hand operand.
        rhs: ValueId,
        /// Operand and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Bitwise XOR (`xor`).
    Xor {
        /// Destination SSA value.
        dst: ValueId,
        /// Left-hand operand.
        lhs: ValueId,
        /// Right-hand operand.
        rhs: ValueId,
        /// Operand and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Bitwise one's-complement NOT (`not`).
    Not {
        /// Destination SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Operand and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Shift left (`shl`), masking shift amount by width (`& 31` for `I32`, `& 63` for `I64`).
    Shl {
        /// Destination SSA value.
        dst: ValueId,
        /// Value to shift (`ty`).
        lhs: ValueId,
        /// Shift count (`I32` or `I64`).
        rhs: ValueId,
        /// Value and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Arithmetic shift right (`shr`), preserving sign bit.
    Shr {
        /// Destination SSA value.
        dst: ValueId,
        /// Value to shift (`ty`).
        lhs: ValueId,
        /// Shift count (`I32` or `I64`).
        rhs: ValueId,
        /// Value and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Logical/unsigned shift right (`shr.un`), zero-filling upper bits.
    ShrUn {
        /// Destination SSA value.
        dst: ValueId,
        /// Value to shift (`ty`).
        lhs: ValueId,
        /// Shift count (`I32` or `I64`).
        rhs: ValueId,
        /// Value and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Bitwise rotate left (`System.Numerics.BitOperations::RotateLeft`, x64 `rol`),
    /// masking rotation amount by width (`& 31` for `I32`, `& 63` for `I64`).
    Rol {
        /// Destination SSA value.
        dst: ValueId,
        /// Value to rotate (`ty`).
        lhs: ValueId,
        /// Rotation count (`I32` or `I64`).
        rhs: ValueId,
        /// Value and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Bitwise rotate right (`System.Numerics.BitOperations::RotateRight`, x64 `ror`),
    /// masking rotation amount by width (`& 31` for `I32`, `& 63` for `I64`).
    Ror {
        /// Destination SSA value.
        dst: ValueId,
        /// Value to rotate (`ty`).
        lhs: ValueId,
        /// Rotation count (`I32` or `I64`).
        rhs: ValueId,
        /// Value and result type (`I32` or `I64`).
        ty: IrType,
    },
    /// Population count of set bits (`System.Numerics.BitOperations::PopCount`), producing `I32`.
    PopCount {
        /// Destination `I32` SSA value (`0..=32` or `0..=64`).
        dst: ValueId,
        /// Source integer operand (`src_ty`).
        src: ValueId,
        /// Source operand width (`I32` or `I64`).
        src_ty: IrType,
    },
    /// Count of leading zero bits (`System.Numerics.BitOperations::LeadingZeroCount`),
    /// producing `I32` (`32` for `0u32`, `64` for `0u64`).
    LeadingZeroCount {
        /// Destination `I32` SSA value (`0..=32` or `0..=64`).
        dst: ValueId,
        /// Source integer operand (`src_ty`).
        src: ValueId,
        /// Source operand width (`I32` or `I64`).
        src_ty: IrType,
    },
    /// Count of trailing zero bits (`System.Numerics.BitOperations::TrailingZeroCount`),
    /// producing `I32` (`32` for `0u32`, `64` for `0u64`).
    TrailingZeroCount {
        /// Destination `I32` SSA value (`0..=32` or `0..=64`).
        dst: ValueId,
        /// Source integer operand (`src_ty`).
        src: ValueId,
        /// Source operand width (`I32` or `I64`).
        src_ty: IrType,
    },
    /// Floor base-2 logarithm (`System.Numerics.BitOperations::Log2`), producing `I32`
    /// (`0` for input `0`, matching `.NET 10` semantics).
    BitLog2 {
        /// Destination `I32` SSA value (`0..=31` or `0..=63`).
        dst: ValueId,
        /// Source integer operand (`src_ty`).
        src: ValueId,
        /// Source operand width (`I32` or `I64`).
        src_ty: IrType,
    },
    /// Compare equal (`ceq`), producing `I32` (`0` or `1`).
    Ceq {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Left-hand operand.
        lhs: ValueId,
        /// Right-hand operand.
        rhs: ValueId,
        /// Operand comparison width (`I32` or `I64`).
        operand_ty: IrType,
    },
    /// Compare signed greater-than (`cgt`), producing `I32` (`0` or `1`).
    Cgt {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Left-hand operand.
        lhs: ValueId,
        /// Right-hand operand.
        rhs: ValueId,
        /// Operand comparison width (`I32` or `I64`).
        operand_ty: IrType,
    },
    /// Compare unsigned greater-than (`cgt.un`), producing `I32` (`0` or `1`).
    CgtUn {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Left-hand operand.
        lhs: ValueId,
        /// Right-hand operand.
        rhs: ValueId,
        /// Operand comparison width (`I32` or `I64`).
        operand_ty: IrType,
    },
    /// Compare signed less-than (`clt`), producing `I32` (`0` or `1`).
    Clt {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Left-hand operand.
        lhs: ValueId,
        /// Right-hand operand.
        rhs: ValueId,
        /// Operand comparison width (`I32` or `I64`).
        operand_ty: IrType,
    },
    /// Compare unsigned less-than (`clt.un`), producing `I32` (`0` or `1`).
    CltUn {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Left-hand operand.
        lhs: ValueId,
        /// Right-hand operand.
        rhs: ValueId,
        /// Operand comparison width (`I32` or `I64`).
        operand_ty: IrType,
    },
    /// Convert to signed `int8` sign-extended to `I32` (`conv.i1`).
    ConvI1 {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Source operand type.
        src_ty: IrType,
    },
    /// Convert to signed `int16` sign-extended to `I32` (`conv.i2`).
    ConvI2 {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Source operand type.
        src_ty: IrType,
    },
    /// Convert to `I32` (`conv.i4`).
    ConvI4 {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Source operand type.
        src_ty: IrType,
    },
    /// Convert to `I64` with sign extension from `I32` (`conv.i8` / `conv.i`).
    ConvI8 {
        /// Destination `I64` SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Source operand type.
        src_ty: IrType,
    },
    /// Convert to unsigned `uint8` zero-extended to `I32` (`conv.u1`).
    ConvU1 {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Source operand type.
        src_ty: IrType,
    },
    /// Convert to unsigned `uint16` zero-extended to `I32` (`conv.u2`).
    ConvU2 {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Source operand type.
        src_ty: IrType,
    },
    /// Convert to unsigned `uint32` stored in `I32` (`conv.u4`).
    ConvU4 {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Source operand type.
        src_ty: IrType,
    },
    /// Convert to unsigned `uint64` stored in `I64`, zero-extending from `I32` (`conv.u8` / `conv.u`).
    ConvU8 {
        /// Destination `I64` SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Source operand type.
        src_ty: IrType,
    },
    /// Convert signed integer or float to IEEE-754 `F32` (`conv.r4`).
    ConvR4 {
        /// Destination `F32` SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Source operand type (`I32`, `I64`, `F32`, or `F64`).
        src_ty: IrType,
    },
    /// Convert signed integer or float to IEEE-754 `F64` (`conv.r8`).
    ConvR8 {
        /// Destination `F64` SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Source operand type (`I32`, `I64`, `F32`, or `F64`).
        src_ty: IrType,
    },
    /// Convert unsigned integer (`I32` or `I64`) to IEEE-754 `F64` (`conv.r.un`).
    ConvRUn {
        /// Destination `F64` SSA value.
        dst: ValueId,
        /// Source operand.
        src: ValueId,
        /// Source operand type (`I32` or `I64`).
        src_ty: IrType,
    },
    /// Direct intra-module native call to function `callee_index` in [`IrModule::functions`].
    Call {
        /// Optional destination SSA value (`None` for `void` callees).
        dst: Option<ValueId>,
        /// Target function index within [`IrModule::functions`].
        callee_index: usize,
        /// Argument SSA values in parameter order.
        args: Vec<ValueId>,
        /// Callee return type (`None` for `void`).
        return_type: Option<IrType>,
    },
    /// Load a 32-bit managed static field from `StaticStorage` via the JIT runtime helper.
    LoadStaticI32 {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Dense static field slot index within [`IrModule::static_fields`].
        field_slot: u32,
    },
    /// Store a 32-bit value into a managed static field in `StaticStorage` via the JIT helper.
    StoreStaticI32 {
        /// Dense static field slot index within [`IrModule::static_fields`].
        field_slot: u32,
        /// Source `I32` SSA value.
        value: ValueId,
    },
    /// Load a 64-bit managed static field from `StaticStorage` via the JIT runtime helper.
    LoadStaticI64 {
        /// Destination `I64` SSA value.
        dst: ValueId,
        /// Dense static field slot index within [`IrModule::static_fields`].
        field_slot: u32,
    },
    /// Store a 64-bit value into a managed static field in `StaticStorage` via the JIT helper.
    StoreStaticI64 {
        /// Dense static field slot index within [`IrModule::static_fields`].
        field_slot: u32,
        /// Source `I64` SSA value.
        value: ValueId,
    },
    /// Load a 32-bit float managed static field from `StaticStorage` via the JIT helper.
    LoadStaticF32 {
        /// Destination `F32` SSA value.
        dst: ValueId,
        /// Dense static field slot index within [`IrModule::static_fields`].
        field_slot: u32,
    },
    /// Store a 32-bit float into a managed static field in `StaticStorage` via the JIT helper.
    StoreStaticF32 {
        /// Dense static field slot index within [`IrModule::static_fields`].
        field_slot: u32,
        /// Source `F32` SSA value.
        value: ValueId,
    },
    /// Load a 64-bit double managed static field from `StaticStorage` via the JIT helper.
    LoadStaticF64 {
        /// Destination `F64` SSA value.
        dst: ValueId,
        /// Dense static field slot index within [`IrModule::static_fields`].
        field_slot: u32,
    },
    /// Store a 64-bit double into a managed static field in `StaticStorage` via the JIT helper.
    StoreStaticF64 {
        /// Dense static field slot index within [`IrModule::static_fields`].
        field_slot: u32,
        /// Source `F64` SSA value.
        value: ValueId,
    },
    /// Allocate a zero-based 1D managed `int[]` array in `GcHeap` via the JIT allocation
    /// helper (passing all live JIT frame `GcRef` roots for GC safety).
    AllocArrayI32 {
        /// Destination GC-tracked SSA value (`IrType::GC_REF`).
        dst: ValueId,
        /// Requested element count (`IrType::I32`); negative values fault with
        /// [`crate::JitFaultKind::NegativeArrayLength`].
        length: ValueId,
    },
    /// Allocate a zero-based 1D managed `float[]` array in `GcHeap` via the JIT helper.
    AllocArrayF32 {
        /// Destination GC-tracked SSA value (`IrType::GC_REF`).
        dst: ValueId,
        /// Requested element count (`IrType::I32`).
        length: ValueId,
    },
    /// Allocate a zero-based 1D managed `double[]` array in `GcHeap` via the JIT helper.
    AllocArrayF64 {
        /// Destination GC-tracked SSA value (`IrType::GC_REF`).
        dst: ValueId,
        /// Requested element count (`IrType::I32`).
        length: ValueId,
    },
    /// Allocate a zero-based 1D managed `long[]` array in `GcHeap` via the JIT helper.
    AllocArrayI64 {
        /// Destination GC-tracked SSA value (`IrType::GC_REF`).
        dst: ValueId,
        /// Requested element count (`IrType::I32`).
        length: ValueId,
    },
    /// Allocate a zero-based 1D managed `byte[]` array in `GcHeap` via the JIT helper.
    AllocArrayU8 {
        /// Destination GC-tracked SSA value (`IrType::GC_REF`).
        dst: ValueId,
        /// Requested element count (`IrType::I32`).
        length: ValueId,
    },
    /// Allocate a zero-based 1D managed `char[]`/`ushort[]` array in `GcHeap` via the JIT helper.
    AllocArrayU16 {
        /// Destination GC-tracked SSA value (`IrType::GC_REF`).
        dst: ValueId,
        /// Requested element count (`IrType::I32`).
        length: ValueId,
    },
    /// Load the element length of a 1D managed array (`ldlen`); null references fault with
    /// [`crate::JitFaultKind::NullReference`].
    LoadArrayLen {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Managed array reference (`IrType::GC_REF`).
        array: ValueId,
    },
    /// Load `System.String.get_Length()` into `dst` (`IrType::I32`); null references fault
    /// with [`crate::JitFaultKind::NullReference`].
    LoadStringLen {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Managed `System.String` reference (`IrType::GC_REF`).
        string: ValueId,
    },
    /// Load a UTF-16 code unit from `System.String.get_Chars(int)` (`char`, zero-extended to
    /// `I32`); null/out-of-bounds references fault with `NullReference` / `IndexOutOfRange`.
    LoadStringChar {
        /// Destination `I32` SSA value (unsigned 16-bit UTF-16 code unit).
        dst: ValueId,
        /// Managed `System.String` reference (`IrType::GC_REF`).
        string: ValueId,
        /// Zero-based UTF-16 code-unit index (`IrType::I32`).
        index: ValueId,
    },
    /// Load a 32-bit integer element from a 1D `int[]` array (`ldelem.i4`); performs null
    /// and bounds checks (`NullReference` / `IndexOutOfRange`).
    LoadArrayElemI32 {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Managed `int[]` array reference (`IrType::GC_REF`).
        array: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
    },
    /// Store a 32-bit integer element into a 1D `int[]` array (`stelem.i4`); performs null
    /// and bounds checks (`NullReference` / `IndexOutOfRange`).
    StoreArrayElemI32 {
        /// Managed `int[]` array reference (`IrType::GC_REF`).
        array: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// Value to store (`IrType::I32`).
        value: ValueId,
    },
    /// Load a 32-bit float element from a 1D `float[]` array (`ldelem.r4`).
    LoadArrayElemF32 {
        /// Destination `F32` SSA value.
        dst: ValueId,
        /// Managed `float[]` array reference (`IrType::GC_REF`).
        array: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
    },
    /// Store a 32-bit float element into a 1D `float[]` array (`stelem.r4`).
    StoreArrayElemF32 {
        /// Managed `float[]` array reference (`IrType::GC_REF`).
        array: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// Value to store (`IrType::F32`).
        value: ValueId,
    },
    /// Load a 64-bit double element from a 1D `double[]` array (`ldelem.r8`).
    LoadArrayElemF64 {
        /// Destination `F64` SSA value.
        dst: ValueId,
        /// Managed `double[]` array reference (`IrType::GC_REF`).
        array: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
    },
    /// Store a 64-bit double element into a 1D `double[]` array (`stelem.r8`).
    StoreArrayElemF64 {
        /// Managed `double[]` array reference (`IrType::GC_REF`).
        array: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// Value to store (`IrType::F64`).
        value: ValueId,
    },
    /// Load a 64-bit integer element from a 1D `long[]` array (`ldelem.i8`).
    LoadArrayElemI64 {
        /// Destination `I64` SSA value.
        dst: ValueId,
        /// Managed `long[]` array reference (`IrType::GC_REF`).
        array: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
    },
    /// Store a 64-bit integer element into a 1D `long[]` array (`stelem.i8`).
    StoreArrayElemI64 {
        /// Managed `long[]` array reference (`IrType::GC_REF`).
        array: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// Value to store (`IrType::I64`).
        value: ValueId,
    },
    /// Load an unsigned 8-bit integer element from a 1D `byte[]` array (`ldelem.u1`),
    /// zero-extended to `IrType::I32` (`0..=255`).
    LoadArrayElemU8 {
        /// Destination `I32` SSA value (`0..=255`).
        dst: ValueId,
        /// Managed `byte[]` array reference (`IrType::GC_REF`).
        array: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
    },
    /// Store the low 8 bits of an `IrType::I32` value into a 1D `byte[]` array (`stelem.i1`).
    StoreArrayElemU8 {
        /// Managed `byte[]` array reference (`IrType::GC_REF`).
        array: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// Value to store (`IrType::I32`, low 8 bits written).
        value: ValueId,
    },
    /// Load an unsigned 16-bit integer / UTF-16 code unit element from a 1D `char[]`/`ushort[]`
    /// array (`ldelem.u2`), zero-extended to `IrType::I32` (`0..=65535`).
    LoadArrayElemU16 {
        /// Destination `I32` SSA value (`0..=65535`).
        dst: ValueId,
        /// Managed `char[]`/`ushort[]` array reference (`IrType::GC_REF`).
        array: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
    },
    /// Store the low 16 bits of an `IrType::I32` value into a 1D `char[]`/`ushort[]` array
    /// (`stelem.i2`).
    StoreArrayElemU16 {
        /// Managed `char[]`/`ushort[]` array reference (`IrType::GC_REF`).
        array: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// Value to store (`IrType::I32`, low 16 bits written).
        value: ValueId,
    },
    /// Non-throwing fast-path helper resolving the contiguous backing buffer pointer
    /// (`IrType::RAW_PTR`) of a live packed 1D primitive array (`0` if `array` is null or
    /// unavailable). Safe to hoist into loop preheaders even for zero-trip loops.
    ResolveArrayDataPtr {
        /// Destination raw buffer pointer (`IrType::RAW_PTR`).
        dst: ValueId,
        /// Managed array reference (`IrType::GC_REF`).
        array: ValueId,
        /// Expected packed primitive element kind (`I32`, `F32`, or `F64`).
        elem_kind: FastArrayElemKind,
    },
    /// Non-throwing fast-path helper resolving the element length (`IrType::I32`) of a live
    /// packed 1D primitive array (`0` if `array` is null or unavailable). Safe to hoist into
    /// loop preheaders even for zero-trip loops.
    ResolveArrayLen {
        /// Destination element length (`IrType::I32`).
        dst: ValueId,
        /// Managed array reference (`IrType::GC_REF`).
        array: ValueId,
        /// Expected packed primitive element kind (`I32`, `F32`, or `F64`).
        elem_kind: FastArrayElemKind,
    },
    /// Inline null-checked array length load using a hoisted `(data_ptr, len)` view.
    /// Keeps `array` live for precise GC stack-map rooting and traps with
    /// [`crate::JitFaultKind::NullReference`] when `data_ptr == 0`.
    FastLoadArrayLen {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Rooted managed array reference (`IrType::GC_REF`, keeps array live across safepoints).
        array: ValueId,
        /// Hoisted raw data pointer (`IrType::RAW_PTR`, `0` when null).
        data_ptr: ValueId,
        /// Hoisted element length (`IrType::I32`).
        len: ValueId,
    },
    /// Inline bounds-checked native `int[]` element load (`mov r32, [data_ptr + index*4]`).
    /// Traps with `NullReference` when `data_ptr == 0` or `IndexOutOfRange` when
    /// `(index as u32) >= (len as u32)`, unless `bounds_proven` was verified by BCE.
    FastLoadArrayElemI32 {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Rooted managed `int[]` reference (`IrType::GC_REF`).
        array: ValueId,
        /// Hoisted raw data pointer (`IrType::RAW_PTR`).
        data_ptr: ValueId,
        /// Hoisted element length (`IrType::I32`).
        len: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// `true` when inductive BCE has proven `data_ptr != 0` and `0 <= index < len`.
        bounds_proven: bool,
    },
    /// Inline bounds-checked native `int[]` element store (`mov [data_ptr + index*4], r32`).
    FastStoreArrayElemI32 {
        /// Rooted managed `int[]` reference (`IrType::GC_REF`).
        array: ValueId,
        /// Hoisted raw data pointer (`IrType::RAW_PTR`).
        data_ptr: ValueId,
        /// Hoisted element length (`IrType::I32`).
        len: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// Value to store (`IrType::I32`).
        value: ValueId,
        /// `true` when inductive BCE has proven `data_ptr != 0` and `0 <= index < len`.
        bounds_proven: bool,
    },
    /// Inline bounds-checked native `float[]` element load (`movss xmm, [data_ptr + index*4]`).
    FastLoadArrayElemF32 {
        /// Destination `F32` SSA value.
        dst: ValueId,
        /// Rooted managed `float[]` reference (`IrType::GC_REF`).
        array: ValueId,
        /// Hoisted raw data pointer (`IrType::RAW_PTR`).
        data_ptr: ValueId,
        /// Hoisted element length (`IrType::I32`).
        len: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// `true` when inductive BCE has proven `data_ptr != 0` and `0 <= index < len`.
        bounds_proven: bool,
    },
    /// Inline bounds-checked native `float[]` element store (`movss [data_ptr + index*4], xmm`).
    FastStoreArrayElemF32 {
        /// Rooted managed `float[]` reference (`IrType::GC_REF`).
        array: ValueId,
        /// Hoisted raw data pointer (`IrType::RAW_PTR`).
        data_ptr: ValueId,
        /// Hoisted element length (`IrType::I32`).
        len: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// Value to store (`IrType::F32`).
        value: ValueId,
        /// `true` when inductive BCE has proven `data_ptr != 0` and `0 <= index < len`.
        bounds_proven: bool,
    },
    /// Inline bounds-checked native `double[]` element load (`movsd xmm, [data_ptr + index*8]`).
    FastLoadArrayElemF64 {
        /// Destination `F64` SSA value.
        dst: ValueId,
        /// Rooted managed `double[]` reference (`IrType::GC_REF`).
        array: ValueId,
        /// Hoisted raw data pointer (`IrType::RAW_PTR`).
        data_ptr: ValueId,
        /// Hoisted element length (`IrType::I32`).
        len: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// `true` when inductive BCE has proven `data_ptr != 0` and `0 <= index < len`.
        bounds_proven: bool,
    },
    /// Inline bounds-checked native `double[]` element store (`movsd [data_ptr + index*8], xmm`).
    FastStoreArrayElemF64 {
        /// Rooted managed `double[]` reference (`IrType::GC_REF`).
        array: ValueId,
        /// Hoisted raw data pointer (`IrType::RAW_PTR`).
        data_ptr: ValueId,
        /// Hoisted element length (`IrType::I32`).
        len: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// Value to store (`IrType::F64`).
        value: ValueId,
        /// `true` when inductive BCE has proven `data_ptr != 0` and `0 <= index < len`.
        bounds_proven: bool,
    },
    /// Inline bounds-checked native `long[]` element load (`mov r64, [data_ptr + index*8]`).
    FastLoadArrayElemI64 {
        /// Destination `I64` SSA value.
        dst: ValueId,
        /// Rooted managed `long[]` reference (`IrType::GC_REF`).
        array: ValueId,
        /// Hoisted raw data pointer (`IrType::RAW_PTR`).
        data_ptr: ValueId,
        /// Hoisted element length (`IrType::I32`).
        len: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// `true` when inductive BCE has proven `data_ptr != 0` and `0 <= index < len`.
        bounds_proven: bool,
    },
    /// Inline bounds-checked native `long[]` element store (`mov [data_ptr + index*8], r64`).
    FastStoreArrayElemI64 {
        /// Rooted managed `long[]` reference (`IrType::GC_REF`).
        array: ValueId,
        /// Hoisted raw data pointer (`IrType::RAW_PTR`).
        data_ptr: ValueId,
        /// Hoisted element length (`IrType::I32`).
        len: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// Value to store (`IrType::I64`).
        value: ValueId,
        /// `true` when inductive BCE has proven `data_ptr != 0` and `0 <= index < len`.
        bounds_proven: bool,
    },
    /// Inline bounds-checked native `byte[]` element load (`movzx r32, byte [data_ptr + index]`),
    /// producing a zero-extended `IrType::I32` (`0..=255`).
    FastLoadArrayElemU8 {
        /// Destination `I32` SSA value (`0..=255`).
        dst: ValueId,
        /// Rooted managed `byte[]` reference (`IrType::GC_REF`).
        array: ValueId,
        /// Hoisted raw data pointer (`IrType::RAW_PTR`).
        data_ptr: ValueId,
        /// Hoisted element length (`IrType::I32`).
        len: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// `true` when inductive BCE has proven `data_ptr != 0` and `0 <= index < len`.
        bounds_proven: bool,
    },
    /// Inline bounds-checked native `byte[]` element store (`mov byte [data_ptr + index], r8`),
    /// truncating the low 8 bits of `value`.
    FastStoreArrayElemU8 {
        /// Rooted managed `byte[]` reference (`IrType::GC_REF`).
        array: ValueId,
        /// Hoisted raw data pointer (`IrType::RAW_PTR`).
        data_ptr: ValueId,
        /// Hoisted element length (`IrType::I32`).
        len: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// Value to store (`IrType::I32`, low 8 bits written).
        value: ValueId,
        /// `true` when inductive BCE has proven `data_ptr != 0` and `0 <= index < len`.
        bounds_proven: bool,
    },
    /// Inline bounds-checked native `char[]`/`ushort[]` element load
    /// (`movzx r32, word [data_ptr + index*2]`), producing a zero-extended `IrType::I32`
    /// (`0..=65535`).
    FastLoadArrayElemU16 {
        /// Destination `I32` SSA value (`0..=65535`).
        dst: ValueId,
        /// Rooted managed `char[]`/`ushort[]` reference (`IrType::GC_REF`).
        array: ValueId,
        /// Hoisted raw data pointer (`IrType::RAW_PTR`).
        data_ptr: ValueId,
        /// Hoisted element length (`IrType::I32`).
        len: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// `true` when inductive BCE has proven `data_ptr != 0` and `0 <= index < len`.
        bounds_proven: bool,
    },
    /// Inline bounds-checked native `char[]`/`ushort[]` element store
    /// (`mov word [data_ptr + index*2], r16`), truncating the low 16 bits of `value`.
    FastStoreArrayElemU16 {
        /// Rooted managed `char[]`/`ushort[]` reference (`IrType::GC_REF`).
        array: ValueId,
        /// Hoisted raw data pointer (`IrType::RAW_PTR`).
        data_ptr: ValueId,
        /// Hoisted element length (`IrType::I32`).
        len: ValueId,
        /// Zero-based element index (`IrType::I32`).
        index: ValueId,
        /// Value to store (`IrType::I32`, low 16 bits written).
        value: ValueId,
        /// `true` when inductive BCE has proven `data_ptr != 0` and `0 <= index < len`.
        bounds_proven: bool,
    },
    /// Inline bounds-checked native `System.String` UTF-16 code-unit load
    /// (`movzx dst32, word ptr [data_ptr + index*2]`), skipping the bounds check when
    /// `bounds_proven` is `true` via inductive BCE.
    FastLoadStringChar {
        /// Rooted managed `System.String` reference (`IrType::GC_REF`).
        string: ValueId,
        /// Destination `I32` SSA value (zero-extended `u16`).
        dst: ValueId,
        /// Hoisted raw UTF-16 data pointer (`IrType::RAW_PTR`).
        data_ptr: ValueId,
        /// Hoisted UTF-16 code-unit length (`IrType::I32`).
        len: ValueId,
        /// Zero-based UTF-16 code-unit index (`IrType::I32`).
        index: ValueId,
        /// `true` when inductive BCE has proven `data_ptr != 0` and `0 <= index < len`.
        bounds_proven: bool,
    },
    /// Allocate a managed class instance (`HeapObject::Instance`) in `GcHeap` via the JIT
    /// allocation helper (passing all live JIT frame `GcRef` roots for GC safety).
    AllocInstance {
        /// Destination GC-tracked SSA value (`IrType::GC_REF`).
        dst: ValueId,
        /// Runtime `TypeId` raw numeric identifier assigned by `forge-cts`.
        type_id: u32,
        /// Number of instance field slots to initialize.
        field_count: u32,
    },
    /// Load a 32-bit integer instance field from a managed object (`ldfld`); null references
    /// fault with [`crate::JitFaultKind::NullReference`].
    LoadFieldI32 {
        /// Destination `I32` SSA value.
        dst: ValueId,
        /// Managed object instance reference (`IrType::GC_REF`).
        object: ValueId,
        /// Zero-based instance field slot index.
        field_slot: u32,
    },
    /// Store a 32-bit integer instance field on a managed object (`stfld`); null references
    /// fault with [`crate::JitFaultKind::NullReference`].
    StoreFieldI32 {
        /// Managed object instance reference (`IrType::GC_REF`).
        object: ValueId,
        /// Zero-based instance field slot index.
        field_slot: u32,
        /// Value to store (`IrType::I32`).
        value: ValueId,
    },
    /// Load a 32-bit float instance field from a managed object (`ldfld`).
    LoadFieldF32 {
        /// Destination `F32` SSA value.
        dst: ValueId,
        /// Managed object instance reference (`IrType::GC_REF`).
        object: ValueId,
        /// Zero-based instance field slot index.
        field_slot: u32,
    },
    /// Store a 32-bit float instance field on a managed object (`stfld`).
    StoreFieldF32 {
        /// Managed object instance reference (`IrType::GC_REF`).
        object: ValueId,
        /// Zero-based instance field slot index.
        field_slot: u32,
        /// Value to store (`IrType::F32`).
        value: ValueId,
    },
    /// Load a 64-bit double instance field from a managed object (`ldfld`).
    LoadFieldF64 {
        /// Destination `F64` SSA value.
        dst: ValueId,
        /// Managed object instance reference (`IrType::GC_REF`).
        object: ValueId,
        /// Zero-based instance field slot index.
        field_slot: u32,
    },
    /// Store a 64-bit double instance field on a managed object (`stfld`).
    StoreFieldF64 {
        /// Managed object instance reference (`IrType::GC_REF`).
        object: ValueId,
        /// Zero-based instance field slot index.
        field_slot: u32,
        /// Value to store (`IrType::F64`).
        value: ValueId,
    },
    /// Load a managed reference instance field from a managed object (`ldfld`); null
    /// references fault with [`crate::JitFaultKind::NullReference`].
    LoadFieldRef {
        /// Destination GC-tracked SSA value (`IrType::GC_REF`).
        dst: ValueId,
        /// Managed object instance reference (`IrType::GC_REF`).
        object: ValueId,
        /// Zero-based instance field slot index.
        field_slot: u32,
    },
    /// Store a managed reference instance field on a managed object (`stfld`), automatically
    /// invoking the runtime generational write-barrier hook; null containers fault with
    /// [`crate::JitFaultKind::NullReference`].
    StoreFieldRef {
        /// Managed container object reference (`IrType::GC_REF`).
        object: ValueId,
        /// Zero-based instance field slot index.
        field_slot: u32,
        /// Stored managed reference value (`IrType::GC_REF`, may be null).
        value: ValueId,
    },
    /// Passive GC safepoint metadata marker recording live GC-tracked stack slots.
    Safepoint {
        /// Unique safepoint identifier referencing [`IrFunction::safepoints`].
        id: SafepointId,
        /// Local variable slot indices containing live GC references at this safepoint.
        live_gc_slots: Vec<u16>,
    },
    /// Active GC safepoint poll emitted at loop back-edges or explicit safepoint sites.
    ///
    /// Records exact `GcStackMap` `RBP` offsets and emits a Win64 ABI helper call into the
    /// runtime GC safepoint poll passing all live GC reference handles from the JIT frame.
    SafepointPoll {
        /// Unique safepoint identifier referencing [`IrFunction::safepoints`].
        id: SafepointId,
        /// Local variable slot indices containing live GC references at this poll site.
        live_gc_slots: Vec<u16>,
    },
}

/// Control-flow terminator ending a [`BasicBlock`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Terminator {
    /// Unconditional branch to `target`.
    Br {
        /// Target basic block.
        target: BlockId,
    },
    /// Branch to `target` if `cond == 0`, otherwise jump to `fallthrough`.
    BrFalse {
        /// Condition SSA value.
        cond: ValueId,
        /// Type of `cond` (`I32`, `I64`, or `Ptr`).
        cond_ty: IrType,
        /// Target taken when `cond == 0`.
        target: BlockId,
        /// Target taken when `cond != 0`.
        fallthrough: BlockId,
    },
    /// Branch to `target` if `cond != 0`, otherwise jump to `fallthrough`.
    BrTrue {
        /// Condition SSA value.
        cond: ValueId,
        /// Type of `cond` (`I32`, `I64`, or `Ptr`).
        cond_ty: IrType,
        /// Target taken when `cond != 0`.
        target: BlockId,
        /// Target taken when `cond == 0`.
        fallthrough: BlockId,
    },
    /// Two-operand conditional branch (`beq`, `bge`, `bgt`, `ble`, `blt`, unsigned variants).
    CondBr {
        /// Comparison predicate.
        kind: CondBranchKind,
        /// Left-hand operand.
        lhs: ValueId,
        /// Right-hand operand.
        rhs: ValueId,
        /// Operand comparison type (`I32` or `I64`).
        operand_ty: IrType,
        /// Target taken when predicate holds.
        target: BlockId,
        /// Target taken when predicate is false.
        fallthrough: BlockId,
    },
    /// Return from the current function with an optional typed value.
    Ret(Option<(ValueId, IrType)>),
}

/// Basic block in an [`IrFunction`] control-flow graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicBlock {
    /// Dense zero-based block identifier.
    pub id: BlockId,
    /// Originating `CIL` byte offset where this block begins.
    pub il_start_offset: usize,
    /// Straight-line SSA instructions executed in sequence.
    pub instructions: Vec<IrInst>,
    /// Control-flow transfer ending this block.
    pub terminator: Terminator,
}

/// Complete typed SSA/CFG intermediate representation of a single compiled managed method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrFunction {
    /// Diagnostic method name (typically `Type::Method` or bare method name).
    pub name: String,
    /// Parameter types in positional order (`0..params.len()`).
    pub params: Vec<IrType>,
    /// Optional return type (`None` for `void`).
    pub return_type: Option<IrType>,
    /// Local variable slot types (declared CIL locals followed by any CFG stack-spill slots).
    pub locals: Vec<IrType>,
    /// Type table indexed by [`ValueId::0`] for all SSA values defined in this function.
    pub value_types: Vec<IrType>,
    /// Control-flow graph basic blocks (`blocks[0]` is always the function entry block).
    pub blocks: Vec<BasicBlock>,
    /// GC safepoint descriptors recorded during lowering.
    pub safepoints: Vec<SafepointMetadata>,
}

impl IrFunction {
    /// Validates structural invariants of this [`IrFunction`]: non-empty CFG, valid block
    /// targets, valid argument/local/value indices, and matching return type.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if any IR
    /// structural invariant is violated.
    #[allow(clippy::too_many_lines)]
    pub fn validate(&self) -> Result<()> {
        if self.blocks.is_empty() {
            return Err(ForgeError::runtime(
                700,
                format!("IR function `{}` has no basic blocks", self.name),
            ));
        }

        let block_count = self.blocks.len();
        let value_count = self.value_types.len();

        // Pre-index ResolveArrayDataPtr and ResolveArrayLen definitions so `bounds_proven`
        // fast array ops can be structurally validated against matching hoisted views.
        let mut resolved_data_ptrs: std::collections::HashMap<
            ValueId,
            Option<(ValueId, FastArrayElemKind)>,
        > = std::collections::HashMap::new();
        let mut resolved_lens: std::collections::HashMap<
            ValueId,
            Option<(ValueId, FastArrayElemKind)>,
        > = std::collections::HashMap::new();
        for block in &self.blocks {
            for inst in &block.instructions {
                match *inst {
                    IrInst::ResolveArrayDataPtr {
                        dst,
                        array,
                        elem_kind,
                    } => {
                        resolved_data_ptrs
                            .entry(dst)
                            .and_modify(|slot| *slot = None)
                            .or_insert(Some((array, elem_kind)));
                    }
                    IrInst::ResolveArrayLen {
                        dst,
                        array,
                        elem_kind,
                    } => {
                        resolved_lens
                            .entry(dst)
                            .and_modify(|slot| *slot = None)
                            .or_insert(Some((array, elem_kind)));
                    }
                    _ => {}
                }
            }
        }

        let check_bounds_proven = |array: ValueId,
                                   data_ptr: ValueId,
                                   len: ValueId,
                                   index: ValueId,
                                   expected_kind: FastArrayElemKind,
                                   ctx: &str|
         -> Result<()> {
            if self.value_types[index.0 as usize] != IrType::I32 {
                return Err(ForgeError::runtime(
                    701,
                    format!(
                        "IR function `{}` {ctx} with bounds_proven=true requires I32 index",
                        self.name
                    ),
                ));
            }
            if resolved_data_ptrs.get(&data_ptr).copied().flatten() != Some((array, expected_kind))
            {
                return Err(ForgeError::runtime(
                    701,
                    format!(
                        "IR function `{}` {ctx} with bounds_proven=true requires matching unique ResolveArrayDataPtr",
                        self.name
                    ),
                ));
            }
            if resolved_lens.get(&len).copied().flatten() != Some((array, expected_kind)) {
                return Err(ForgeError::runtime(
                    701,
                    format!(
                        "IR function `{}` {ctx} with bounds_proven=true requires matching unique ResolveArrayLen",
                        self.name
                    ),
                ));
            }
            Ok(())
        };

        let check_val = |v: ValueId, ctx: &str| -> Result<()> {
            if usize::try_from(v.0).unwrap_or(usize::MAX) >= value_count {
                return Err(ForgeError::runtime(
                    701,
                    format!(
                        "IR function `{}` references out-of-bounds value {v} (count={value_count})",
                        self.name
                    ),
                )
                .with_context(ctx.to_owned()));
            }
            Ok(())
        };

        let check_block = |b: BlockId, ctx: &str| -> Result<()> {
            if usize::try_from(b.0).unwrap_or(usize::MAX) >= block_count {
                return Err(ForgeError::runtime(
                    702,
                    format!(
                        "IR function `{}` branches to out-of-bounds block {b} (count={block_count})",
                        self.name
                    ),
                )
                .with_context(ctx.to_owned()));
            }
            Ok(())
        };

        for (expected_idx, block) in self.blocks.iter().enumerate() {
            if usize::try_from(block.id.0).unwrap_or(usize::MAX) != expected_idx {
                return Err(ForgeError::runtime(
                    703,
                    format!(
                        "IR function `{}` has misaligned block id {} at index {expected_idx}",
                        self.name, block.id
                    ),
                ));
            }

            for inst in &block.instructions {
                match inst {
                    IrInst::ConstI32 { dst, .. } => {
                        check_val(*dst, "const_i32")?;
                        if self.value_types[dst.0 as usize].is_gc_ref() {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` ConstI32 dst {dst} cannot have is_gc_ref=true",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::ConstI64 { dst, .. } => {
                        check_val(*dst, "const_i64")?;
                        if self.value_types[dst.0 as usize].is_gc_ref()
                            || self.value_types[dst.0 as usize].is_float()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` ConstI64 dst {dst} must have integer type",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::ConstF32 { dst, .. } => {
                        check_val(*dst, "const_f32")?;
                        if self.value_types[dst.0 as usize] != IrType::F32 {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` ConstF32 dst {dst} must have type f32, got {}",
                                    self.name, self.value_types[dst.0 as usize]
                                ),
                            ));
                        }
                    }
                    IrInst::ConstF64 { dst, .. } => {
                        check_val(*dst, "const_f64")?;
                        if self.value_types[dst.0 as usize] != IrType::F64 {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` ConstF64 dst {dst} must have type f64, got {}",
                                    self.name, self.value_types[dst.0 as usize]
                                ),
                            ));
                        }
                    }
                    IrInst::ConstNull { dst } => {
                        check_val(*dst, "const_null")?;
                        if !self.value_types[dst.0 as usize].is_gc_ref() {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` ConstNull dst {dst} must have is_gc_ref=true",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::LoadArg { dst, index, ty } => {
                        check_val(*dst, "load_arg")?;
                        let Some(&param_ty) = self.params.get(usize::from(*index)) else {
                            return Err(ForgeError::runtime(
                                704,
                                format!(
                                    "IR function `{}` loads out-of-bounds arg {index}",
                                    self.name
                                ),
                            ));
                        };
                        if param_ty != *ty || self.value_types[dst.0 as usize] != *ty {
                            return Err(ForgeError::runtime(
                                704,
                                format!(
                                    "IR function `{}` LoadArg {index} type mismatch: param={param_ty}, inst={ty}, dst={}",
                                    self.name, self.value_types[dst.0 as usize]
                                ),
                            ));
                        }
                    }
                    IrInst::StoreArg { index, value, ty } => {
                        check_val(*value, "store_arg")?;
                        let Some(&param_ty) = self.params.get(usize::from(*index)) else {
                            return Err(ForgeError::runtime(
                                704,
                                format!(
                                    "IR function `{}` stores out-of-bounds arg {index}",
                                    self.name
                                ),
                            ));
                        };
                        if param_ty != *ty || self.value_types[value.0 as usize] != *ty {
                            return Err(ForgeError::runtime(
                                704,
                                format!(
                                    "IR function `{}` StoreArg {index} type mismatch: param={param_ty}, inst={ty}, val={}",
                                    self.name, self.value_types[value.0 as usize]
                                ),
                            ));
                        }
                    }
                    IrInst::LoadLocal { dst, index, ty } => {
                        check_val(*dst, "load_local")?;
                        let Some(&local_ty) = self.locals.get(usize::from(*index)) else {
                            return Err(ForgeError::runtime(
                                705,
                                format!(
                                    "IR function `{}` loads out-of-bounds local {index}",
                                    self.name
                                ),
                            ));
                        };
                        if local_ty != *ty || self.value_types[dst.0 as usize] != *ty {
                            return Err(ForgeError::runtime(
                                705,
                                format!(
                                    "IR function `{}` LoadLocal {index} type mismatch: local={local_ty}, inst={ty}, dst={}",
                                    self.name, self.value_types[dst.0 as usize]
                                ),
                            ));
                        }
                    }
                    IrInst::StoreLocal { index, value, ty } => {
                        check_val(*value, "store_local")?;
                        let Some(&local_ty) = self.locals.get(usize::from(*index)) else {
                            return Err(ForgeError::runtime(
                                705,
                                format!(
                                    "IR function `{}` stores out-of-bounds local {index}",
                                    self.name
                                ),
                            ));
                        };
                        if local_ty != *ty || self.value_types[value.0 as usize] != *ty {
                            return Err(ForgeError::runtime(
                                705,
                                format!(
                                    "IR function `{}` StoreLocal {index} type mismatch: local={local_ty}, inst={ty}, val={}",
                                    self.name, self.value_types[value.0 as usize]
                                ),
                            ));
                        }
                    }
                    IrInst::Add { dst, lhs, rhs, ty }
                    | IrInst::Sub { dst, lhs, rhs, ty }
                    | IrInst::Mul { dst, lhs, rhs, ty }
                    | IrInst::Div { dst, lhs, rhs, ty }
                    | IrInst::Rem { dst, lhs, rhs, ty } => {
                        check_val(*dst, "binary_dst")?;
                        check_val(*lhs, "binary_lhs")?;
                        check_val(*rhs, "binary_rhs")?;
                        let d_ty = self.value_types[dst.0 as usize];
                        let l_ty = self.value_types[lhs.0 as usize];
                        let r_ty = self.value_types[rhs.0 as usize];
                        if ty.is_gc_ref()
                            || d_ty.is_gc_ref()
                            || l_ty.is_gc_ref()
                            || r_ty.is_gc_ref()
                            || (ty.is_float() && (d_ty != *ty || l_ty != *ty || r_ty != *ty))
                            || (!ty.is_float()
                                && (d_ty.is_float() || l_ty.is_float() || r_ty.is_float()))
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` arithmetic binary op type violation (ty={ty}, dst={d_ty}, lhs={l_ty}, rhs={r_ty})",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::DivUn { dst, lhs, rhs, ty }
                    | IrInst::RemUn { dst, lhs, rhs, ty }
                    | IrInst::CheckedBinOp {
                        dst, lhs, rhs, ty, ..
                    }
                    | IrInst::And { dst, lhs, rhs, ty }
                    | IrInst::Or { dst, lhs, rhs, ty }
                    | IrInst::Xor { dst, lhs, rhs, ty } => {
                        check_val(*dst, "binary_dst")?;
                        check_val(*lhs, "binary_lhs")?;
                        check_val(*rhs, "binary_rhs")?;
                        if !ty.is_int()
                            || !self.value_types[dst.0 as usize].is_int()
                            || !self.value_types[lhs.0 as usize].is_int()
                            || !self.value_types[rhs.0 as usize].is_int()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` integer-only binary op cannot operate on GC reference or float",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::Shl { dst, lhs, rhs, ty }
                    | IrInst::Shr { dst, lhs, rhs, ty }
                    | IrInst::ShrUn { dst, lhs, rhs, ty }
                    | IrInst::Rol { dst, lhs, rhs, ty }
                    | IrInst::Ror { dst, lhs, rhs, ty } => {
                        check_val(*dst, "shift_dst")?;
                        check_val(*lhs, "shift_lhs")?;
                        check_val(*rhs, "shift_rhs")?;
                        if !ty.is_int()
                            || !self.value_types[dst.0 as usize].is_int()
                            || !self.value_types[lhs.0 as usize].is_int()
                            || !self.value_types[rhs.0 as usize].is_int()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` shift/rotate op requires integer operands",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::PopCount { dst, src, src_ty }
                    | IrInst::LeadingZeroCount { dst, src, src_ty }
                    | IrInst::TrailingZeroCount { dst, src, src_ty }
                    | IrInst::BitLog2 { dst, src, src_ty }
                    | IrInst::Sign { dst, src, src_ty } => {
                        check_val(*dst, "bitop_dst")?;
                        check_val(*src, "bitop_src")?;
                        if !src_ty.is_int()
                            || self.value_types[src.0 as usize] != *src_ty
                            || self.value_types[dst.0 as usize] != IrType::I32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` bit-counting op requires matching integer src and I32 dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::Ceq {
                        dst,
                        lhs,
                        rhs,
                        operand_ty,
                    }
                    | IrInst::Cgt {
                        dst,
                        lhs,
                        rhs,
                        operand_ty,
                    }
                    | IrInst::CgtUn {
                        dst,
                        lhs,
                        rhs,
                        operand_ty,
                    }
                    | IrInst::Clt {
                        dst,
                        lhs,
                        rhs,
                        operand_ty,
                    }
                    | IrInst::CltUn {
                        dst,
                        lhs,
                        rhs,
                        operand_ty,
                    } => {
                        check_val(*dst, "cmp_dst")?;
                        check_val(*lhs, "cmp_lhs")?;
                        check_val(*rhs, "cmp_rhs")?;
                        if self.value_types[dst.0 as usize].is_gc_ref() {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` comparison dst {dst} cannot be a GC reference",
                                    self.name
                                ),
                            ));
                        }
                        if operand_ty.is_gc_ref()
                            && !matches!(inst, IrInst::Ceq { .. } | IrInst::CgtUn { .. })
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` ordered comparison cannot operate on GC reference",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::Neg { dst, src, ty } => {
                        check_val(*dst, "unary_dst")?;
                        check_val(*src, "unary_src")?;
                        let d_ty = self.value_types[dst.0 as usize];
                        let s_ty = self.value_types[src.0 as usize];
                        if ty.is_gc_ref()
                            || d_ty.is_gc_ref()
                            || s_ty.is_gc_ref()
                            || (ty.is_float() && (d_ty != *ty || s_ty != *ty))
                            || (!ty.is_float() && (d_ty.is_float() || s_ty.is_float()))
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` neg op type violation (ty={ty}, dst={d_ty}, src={s_ty})",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::Not { dst, src, ty } => {
                        check_val(*dst, "unary_dst")?;
                        check_val(*src, "unary_src")?;
                        if !ty.is_int()
                            || !self.value_types[dst.0 as usize].is_int()
                            || !self.value_types[src.0 as usize].is_int()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` bitwise not requires integer operands",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::Sqrt { dst, src, ty }
                    | IrInst::FAbs { dst, src, ty }
                    | IrInst::FRound { dst, src, ty, .. } => {
                        check_val(*dst, "float_unary_dst")?;
                        check_val(*src, "float_unary_src")?;
                        if !ty.is_float()
                            || self.value_types[dst.0 as usize] != *ty
                            || self.value_types[src.0 as usize] != *ty
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` float unary op requires matching F32/F64 types",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::FMin { dst, lhs, rhs, ty } | IrInst::FMax { dst, lhs, rhs, ty } => {
                        check_val(*dst, "float_minmax_dst")?;
                        check_val(*lhs, "float_minmax_lhs")?;
                        check_val(*rhs, "float_minmax_rhs")?;
                        if !ty.is_float()
                            || self.value_types[dst.0 as usize] != *ty
                            || self.value_types[lhs.0 as usize] != *ty
                            || self.value_types[rhs.0 as usize] != *ty
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` float min/max op requires matching F32/F64 types",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::Clamp {
                        dst,
                        value,
                        min,
                        max,
                        ty,
                    } => {
                        check_val(*dst, "clamp_dst")?;
                        check_val(*value, "clamp_value")?;
                        check_val(*min, "clamp_min")?;
                        check_val(*max, "clamp_max")?;
                        if ty.is_gc_ref()
                            || self.value_types[dst.0 as usize] != *ty
                            || self.value_types[value.0 as usize] != *ty
                            || self.value_types[min.0 as usize] != *ty
                            || self.value_types[max.0 as usize] != *ty
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` clamp op requires matching numeric types",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::ConvI1 { dst, src, src_ty }
                    | IrInst::ConvI2 { dst, src, src_ty }
                    | IrInst::ConvI4 { dst, src, src_ty }
                    | IrInst::ConvI8 { dst, src, src_ty }
                    | IrInst::ConvU1 { dst, src, src_ty }
                    | IrInst::ConvU2 { dst, src, src_ty }
                    | IrInst::ConvU4 { dst, src, src_ty }
                    | IrInst::ConvU8 { dst, src, src_ty } => {
                        check_val(*dst, "conv_dst")?;
                        check_val(*src, "conv_src")?;
                        if src_ty.is_gc_ref()
                            || self.value_types[src.0 as usize].is_gc_ref()
                            || !self.value_types[dst.0 as usize].is_int()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` integer conversion cannot operate on GC reference",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::ConvR4 { dst, src, src_ty } => {
                        check_val(*dst, "conv_r4_dst")?;
                        check_val(*src, "conv_r4_src")?;
                        if src_ty.is_gc_ref()
                            || self.value_types[src.0 as usize].is_gc_ref()
                            || self.value_types[dst.0 as usize] != IrType::F32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` ConvR4 requires non-GC source and F32 dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::ConvR8 { dst, src, src_ty } => {
                        check_val(*dst, "conv_r8_dst")?;
                        check_val(*src, "conv_r8_src")?;
                        if src_ty.is_gc_ref()
                            || self.value_types[src.0 as usize].is_gc_ref()
                            || self.value_types[dst.0 as usize] != IrType::F64
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` ConvR8 requires non-GC source and F64 dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::ConvRUn { dst, src, src_ty } => {
                        check_val(*dst, "conv_r_un_dst")?;
                        check_val(*src, "conv_r_un_src")?;
                        if !src_ty.is_int()
                            || !self.value_types[src.0 as usize].is_int()
                            || self.value_types[dst.0 as usize] != IrType::F64
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` ConvRUn requires integer source and F64 dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::Call { dst, args, .. } => {
                        if let Some(d) = dst {
                            check_val(*d, "call_dst")?;
                        }
                        for &arg in args {
                            check_val(arg, "call_arg")?;
                        }
                    }
                    IrInst::LoadStaticI32 { dst, .. } | IrInst::LoadStaticI64 { dst, .. } => {
                        check_val(*dst, "load_static")?;
                    }
                    IrInst::StoreStaticI32 { value, .. } | IrInst::StoreStaticI64 { value, .. } => {
                        check_val(*value, "store_static")?;
                    }
                    IrInst::LoadStaticF32 { dst, .. } => {
                        check_val(*dst, "load_static_f32")?;
                        if self.value_types[dst.0 as usize] != IrType::F32 {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` LoadStaticF32 dst must be f32",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::StoreStaticF32 { value, .. } => {
                        check_val(*value, "store_static_f32")?;
                        if self.value_types[value.0 as usize] != IrType::F32 {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` StoreStaticF32 value must be f32",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::LoadStaticF64 { dst, .. } => {
                        check_val(*dst, "load_static_f64")?;
                        if self.value_types[dst.0 as usize] != IrType::F64 {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` LoadStaticF64 dst must be f64",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::StoreStaticF64 { value, .. } => {
                        check_val(*value, "store_static_f64")?;
                        if self.value_types[value.0 as usize] != IrType::F64 {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` StoreStaticF64 value must be f64",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::AllocArrayI32 { dst, length }
                    | IrInst::AllocArrayI64 { dst, length }
                    | IrInst::AllocArrayU8 { dst, length }
                    | IrInst::AllocArrayU16 { dst, length }
                    | IrInst::AllocArrayF32 { dst, length }
                    | IrInst::AllocArrayF64 { dst, length } => {
                        check_val(*dst, "alloc_array_dst")?;
                        check_val(*length, "alloc_array_len")?;
                        if !self.value_types[dst.0 as usize].is_gc_ref() {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` AllocArray dst {dst} must have is_gc_ref=true",
                                    self.name
                                ),
                            ));
                        }
                        if !self.value_types[length.0 as usize].is_int() {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` AllocArray length {length} must be integer",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::LoadArrayLen { dst, array } => {
                        check_val(*dst, "load_array_len_dst")?;
                        check_val(*array, "load_array_len_arr")?;
                        if !self.value_types[array.0 as usize].is_gc_ref() {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` LoadArrayLen receiver {array} must have is_gc_ref=true",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::LoadStringLen { dst, string } => {
                        check_val(*dst, "load_string_len_dst")?;
                        check_val(*string, "load_string_len_str")?;
                        if !self.value_types[string.0 as usize].is_gc_ref()
                            || self.value_types[dst.0 as usize] != IrType::I32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` LoadStringLen requires GC_REF string and i32 dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::LoadStringChar { dst, string, index } => {
                        check_val(*dst, "load_string_char_dst")?;
                        check_val(*string, "load_string_char_str")?;
                        check_val(*index, "load_string_char_idx")?;
                        if !self.value_types[string.0 as usize].is_gc_ref()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[dst.0 as usize] != IrType::I32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` LoadStringChar requires GC_REF string, int index, and i32 dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::LoadArrayElemI32 { dst, array, index } => {
                        check_val(*dst, "load_array_elem_dst")?;
                        check_val(*array, "load_array_elem_arr")?;
                        check_val(*index, "load_array_elem_idx")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[index.0 as usize].is_gc_ref()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` LoadArrayElemI32 requires GC_REF array and integer index",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::StoreArrayElemI32 {
                        array,
                        index,
                        value,
                    } => {
                        check_val(*array, "store_array_elem_arr")?;
                        check_val(*index, "store_array_elem_idx")?;
                        check_val(*value, "store_array_elem_val")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[index.0 as usize].is_gc_ref()
                            || self.value_types[value.0 as usize].is_gc_ref()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` StoreArrayElemI32 requires GC_REF array and integer index/value",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::LoadArrayElemF32 { dst, array, index } => {
                        check_val(*dst, "load_array_elem_f32_dst")?;
                        check_val(*array, "load_array_elem_f32_arr")?;
                        check_val(*index, "load_array_elem_f32_idx")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[dst.0 as usize] != IrType::F32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` LoadArrayElemF32 requires GC_REF array, int index, and f32 dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::StoreArrayElemF32 {
                        array,
                        index,
                        value,
                    } => {
                        check_val(*array, "store_array_elem_f32_arr")?;
                        check_val(*index, "store_array_elem_f32_idx")?;
                        check_val(*value, "store_array_elem_f32_val")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[value.0 as usize] != IrType::F32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` StoreArrayElemF32 requires GC_REF array, int index, and f32 value",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::LoadArrayElemF64 { dst, array, index } => {
                        check_val(*dst, "load_array_elem_f64_dst")?;
                        check_val(*array, "load_array_elem_f64_arr")?;
                        check_val(*index, "load_array_elem_f64_idx")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[dst.0 as usize] != IrType::F64
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` LoadArrayElemF64 requires GC_REF array, int index, and f64 dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::StoreArrayElemF64 {
                        array,
                        index,
                        value,
                    } => {
                        check_val(*array, "store_array_elem_f64_arr")?;
                        check_val(*index, "store_array_elem_f64_idx")?;
                        check_val(*value, "store_array_elem_f64_val")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[value.0 as usize] != IrType::F64
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` StoreArrayElemF64 requires GC_REF array, int index, and f64 value",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::LoadArrayElemI64 { dst, array, index } => {
                        check_val(*dst, "load_array_elem_i64_dst")?;
                        check_val(*array, "load_array_elem_i64_arr")?;
                        check_val(*index, "load_array_elem_i64_idx")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[dst.0 as usize] != IrType::I64
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` LoadArrayElemI64 requires GC_REF array, int index, and i64 dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::StoreArrayElemI64 {
                        array,
                        index,
                        value,
                    } => {
                        check_val(*array, "store_array_elem_i64_arr")?;
                        check_val(*index, "store_array_elem_i64_idx")?;
                        check_val(*value, "store_array_elem_i64_val")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[value.0 as usize] != IrType::I64
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` StoreArrayElemI64 requires GC_REF array, int index, and i64 value",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::LoadArrayElemU8 { dst, array, index } => {
                        check_val(*dst, "load_array_elem_u8_dst")?;
                        check_val(*array, "load_array_elem_u8_arr")?;
                        check_val(*index, "load_array_elem_u8_idx")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[dst.0 as usize] != IrType::I32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` LoadArrayElemU8 requires GC_REF array, int index, and i32 dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::StoreArrayElemU8 {
                        array,
                        index,
                        value,
                    } => {
                        check_val(*array, "store_array_elem_u8_arr")?;
                        check_val(*index, "store_array_elem_u8_idx")?;
                        check_val(*value, "store_array_elem_u8_val")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || !self.value_types[index.0 as usize].is_int()
                            || !self.value_types[value.0 as usize].is_int()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` StoreArrayElemU8 requires GC_REF array, int index, and int value",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::LoadArrayElemU16 { dst, array, index } => {
                        check_val(*dst, "load_array_elem_u16_dst")?;
                        check_val(*array, "load_array_elem_u16_arr")?;
                        check_val(*index, "load_array_elem_u16_idx")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[dst.0 as usize] != IrType::I32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` LoadArrayElemU16 requires GC_REF array, int index, and i32 dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::StoreArrayElemU16 {
                        array,
                        index,
                        value,
                    } => {
                        check_val(*array, "store_array_elem_u16_arr")?;
                        check_val(*index, "store_array_elem_u16_idx")?;
                        check_val(*value, "store_array_elem_u16_val")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || !self.value_types[index.0 as usize].is_int()
                            || !self.value_types[value.0 as usize].is_int()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` StoreArrayElemU16 requires GC_REF array, int index, and int value",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::ResolveArrayDataPtr { dst, array, .. } => {
                        check_val(*dst, "resolve_array_data_ptr_dst")?;
                        check_val(*array, "resolve_array_data_ptr_arr")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[dst.0 as usize] != IrType::RAW_PTR
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` ResolveArrayDataPtr requires GC_REF array and RAW_PTR dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::ResolveArrayLen { dst, array, .. } => {
                        check_val(*dst, "resolve_array_len_dst")?;
                        check_val(*array, "resolve_array_len_arr")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[dst.0 as usize] != IrType::I32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` ResolveArrayLen requires GC_REF array and I32 dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::FastLoadArrayLen {
                        dst,
                        array,
                        data_ptr,
                        len,
                    } => {
                        check_val(*dst, "fast_load_array_len_dst")?;
                        check_val(*array, "fast_load_array_len_arr")?;
                        check_val(*data_ptr, "fast_load_array_len_ptr")?;
                        check_val(*len, "fast_load_array_len_len")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[data_ptr.0 as usize] != IrType::RAW_PTR
                            || !self.value_types[len.0 as usize].is_int()
                            || !self.value_types[dst.0 as usize].is_int()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` FastLoadArrayLen requires GC_REF array, RAW_PTR data_ptr, and int len/dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::FastLoadArrayElemI32 {
                        dst,
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven,
                    } => {
                        check_val(*dst, "fast_load_array_i32_dst")?;
                        check_val(*array, "fast_load_array_i32_arr")?;
                        check_val(*data_ptr, "fast_load_array_i32_ptr")?;
                        check_val(*len, "fast_load_array_i32_len")?;
                        check_val(*index, "fast_load_array_i32_idx")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[data_ptr.0 as usize] != IrType::RAW_PTR
                            || !self.value_types[len.0 as usize].is_int()
                            || !self.value_types[index.0 as usize].is_int()
                            || !self.value_types[dst.0 as usize].is_int()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` FastLoadArrayElemI32 requires GC_REF array, RAW_PTR data_ptr, and int len/index/dst",
                                    self.name
                                ),
                            ));
                        }
                        if *bounds_proven {
                            check_bounds_proven(
                                *array,
                                *data_ptr,
                                *len,
                                *index,
                                FastArrayElemKind::I32,
                                "FastLoadArrayElemI32",
                            )?;
                        }
                    }
                    IrInst::FastStoreArrayElemI32 {
                        array,
                        data_ptr,
                        len,
                        index,
                        value,
                        bounds_proven,
                    } => {
                        check_val(*array, "fast_store_array_i32_arr")?;
                        check_val(*data_ptr, "fast_store_array_i32_ptr")?;
                        check_val(*len, "fast_store_array_i32_len")?;
                        check_val(*index, "fast_store_array_i32_idx")?;
                        check_val(*value, "fast_store_array_i32_val")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[data_ptr.0 as usize] != IrType::RAW_PTR
                            || !self.value_types[len.0 as usize].is_int()
                            || !self.value_types[index.0 as usize].is_int()
                            || !self.value_types[value.0 as usize].is_int()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` FastStoreArrayElemI32 requires GC_REF array, RAW_PTR data_ptr, and int len/index/value",
                                    self.name
                                ),
                            ));
                        }
                        if *bounds_proven {
                            check_bounds_proven(
                                *array,
                                *data_ptr,
                                *len,
                                *index,
                                FastArrayElemKind::I32,
                                "FastStoreArrayElemI32",
                            )?;
                        }
                    }
                    IrInst::FastLoadArrayElemF32 {
                        dst,
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven,
                    } => {
                        check_val(*dst, "fast_load_array_f32_dst")?;
                        check_val(*array, "fast_load_array_f32_arr")?;
                        check_val(*data_ptr, "fast_load_array_f32_ptr")?;
                        check_val(*len, "fast_load_array_f32_len")?;
                        check_val(*index, "fast_load_array_f32_idx")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[data_ptr.0 as usize] != IrType::RAW_PTR
                            || !self.value_types[len.0 as usize].is_int()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[dst.0 as usize] != IrType::F32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` FastLoadArrayElemF32 requires GC_REF array, RAW_PTR data_ptr, int len/index, and f32 dst",
                                    self.name
                                ),
                            ));
                        }
                        if *bounds_proven {
                            check_bounds_proven(
                                *array,
                                *data_ptr,
                                *len,
                                *index,
                                FastArrayElemKind::F32,
                                "FastLoadArrayElemF32",
                            )?;
                        }
                    }
                    IrInst::FastStoreArrayElemF32 {
                        array,
                        data_ptr,
                        len,
                        index,
                        value,
                        bounds_proven,
                    } => {
                        check_val(*array, "fast_store_array_f32_arr")?;
                        check_val(*data_ptr, "fast_store_array_f32_ptr")?;
                        check_val(*len, "fast_store_array_f32_len")?;
                        check_val(*index, "fast_store_array_f32_idx")?;
                        check_val(*value, "fast_store_array_f32_val")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[data_ptr.0 as usize] != IrType::RAW_PTR
                            || !self.value_types[len.0 as usize].is_int()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[value.0 as usize] != IrType::F32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` FastStoreArrayElemF32 requires GC_REF array, RAW_PTR data_ptr, int len/index, and f32 value",
                                    self.name
                                ),
                            ));
                        }
                        if *bounds_proven {
                            check_bounds_proven(
                                *array,
                                *data_ptr,
                                *len,
                                *index,
                                FastArrayElemKind::F32,
                                "FastStoreArrayElemF32",
                            )?;
                        }
                    }
                    IrInst::FastLoadArrayElemF64 {
                        dst,
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven,
                    } => {
                        check_val(*dst, "fast_load_array_f64_dst")?;
                        check_val(*array, "fast_load_array_f64_arr")?;
                        check_val(*data_ptr, "fast_load_array_f64_ptr")?;
                        check_val(*len, "fast_load_array_f64_len")?;
                        check_val(*index, "fast_load_array_f64_idx")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[data_ptr.0 as usize] != IrType::RAW_PTR
                            || !self.value_types[len.0 as usize].is_int()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[dst.0 as usize] != IrType::F64
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` FastLoadArrayElemF64 requires GC_REF array, RAW_PTR data_ptr, int len/index, and f64 dst",
                                    self.name
                                ),
                            ));
                        }
                        if *bounds_proven {
                            check_bounds_proven(
                                *array,
                                *data_ptr,
                                *len,
                                *index,
                                FastArrayElemKind::F64,
                                "FastLoadArrayElemF64",
                            )?;
                        }
                    }
                    IrInst::FastStoreArrayElemF64 {
                        array,
                        data_ptr,
                        len,
                        index,
                        value,
                        bounds_proven,
                    } => {
                        check_val(*array, "fast_store_array_f64_arr")?;
                        check_val(*data_ptr, "fast_store_array_f64_ptr")?;
                        check_val(*len, "fast_store_array_f64_len")?;
                        check_val(*index, "fast_store_array_f64_idx")?;
                        check_val(*value, "fast_store_array_f64_val")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[data_ptr.0 as usize] != IrType::RAW_PTR
                            || !self.value_types[len.0 as usize].is_int()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[value.0 as usize] != IrType::F64
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` FastStoreArrayElemF64 requires GC_REF array, RAW_PTR data_ptr, int len/index, and f64 value",
                                    self.name
                                ),
                            ));
                        }
                        if *bounds_proven {
                            check_bounds_proven(
                                *array,
                                *data_ptr,
                                *len,
                                *index,
                                FastArrayElemKind::F64,
                                "FastStoreArrayElemF64",
                            )?;
                        }
                    }
                    IrInst::FastLoadArrayElemI64 {
                        dst,
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven,
                    } => {
                        check_val(*dst, "fast_load_array_i64_dst")?;
                        check_val(*array, "fast_load_array_i64_arr")?;
                        check_val(*data_ptr, "fast_load_array_i64_ptr")?;
                        check_val(*len, "fast_load_array_i64_len")?;
                        check_val(*index, "fast_load_array_i64_idx")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[data_ptr.0 as usize] != IrType::RAW_PTR
                            || !self.value_types[len.0 as usize].is_int()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[dst.0 as usize] != IrType::I64
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` FastLoadArrayElemI64 requires GC_REF array, RAW_PTR data_ptr, int len/index, and i64 dst",
                                    self.name
                                ),
                            ));
                        }
                        if *bounds_proven {
                            check_bounds_proven(
                                *array,
                                *data_ptr,
                                *len,
                                *index,
                                FastArrayElemKind::I64,
                                "FastLoadArrayElemI64",
                            )?;
                        }
                    }
                    IrInst::FastStoreArrayElemI64 {
                        array,
                        data_ptr,
                        len,
                        index,
                        value,
                        bounds_proven,
                    } => {
                        check_val(*array, "fast_store_array_i64_arr")?;
                        check_val(*data_ptr, "fast_store_array_i64_ptr")?;
                        check_val(*len, "fast_store_array_i64_len")?;
                        check_val(*index, "fast_store_array_i64_idx")?;
                        check_val(*value, "fast_store_array_i64_val")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[data_ptr.0 as usize] != IrType::RAW_PTR
                            || !self.value_types[len.0 as usize].is_int()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[value.0 as usize] != IrType::I64
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` FastStoreArrayElemI64 requires GC_REF array, RAW_PTR data_ptr, int len/index, and i64 value",
                                    self.name
                                ),
                            ));
                        }
                        if *bounds_proven {
                            check_bounds_proven(
                                *array,
                                *data_ptr,
                                *len,
                                *index,
                                FastArrayElemKind::I64,
                                "FastStoreArrayElemI64",
                            )?;
                        }
                    }
                    IrInst::FastLoadArrayElemU8 {
                        dst,
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven,
                    } => {
                        check_val(*dst, "fast_load_array_u8_dst")?;
                        check_val(*array, "fast_load_array_u8_arr")?;
                        check_val(*data_ptr, "fast_load_array_u8_ptr")?;
                        check_val(*len, "fast_load_array_u8_len")?;
                        check_val(*index, "fast_load_array_u8_idx")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[data_ptr.0 as usize] != IrType::RAW_PTR
                            || !self.value_types[len.0 as usize].is_int()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[dst.0 as usize] != IrType::I32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` FastLoadArrayElemU8 requires GC_REF array, RAW_PTR data_ptr, int len/index, and i32 dst",
                                    self.name
                                ),
                            ));
                        }
                        if *bounds_proven {
                            check_bounds_proven(
                                *array,
                                *data_ptr,
                                *len,
                                *index,
                                FastArrayElemKind::U8,
                                "FastLoadArrayElemU8",
                            )?;
                        }
                    }
                    IrInst::FastStoreArrayElemU8 {
                        array,
                        data_ptr,
                        len,
                        index,
                        value,
                        bounds_proven,
                    } => {
                        check_val(*array, "fast_store_array_u8_arr")?;
                        check_val(*data_ptr, "fast_store_array_u8_ptr")?;
                        check_val(*len, "fast_store_array_u8_len")?;
                        check_val(*index, "fast_store_array_u8_idx")?;
                        check_val(*value, "fast_store_array_u8_val")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[data_ptr.0 as usize] != IrType::RAW_PTR
                            || !self.value_types[len.0 as usize].is_int()
                            || !self.value_types[index.0 as usize].is_int()
                            || !self.value_types[value.0 as usize].is_int()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` FastStoreArrayElemU8 requires GC_REF array, RAW_PTR data_ptr, int len/index, and int value",
                                    self.name
                                ),
                            ));
                        }
                        if *bounds_proven {
                            check_bounds_proven(
                                *array,
                                *data_ptr,
                                *len,
                                *index,
                                FastArrayElemKind::U8,
                                "FastStoreArrayElemU8",
                            )?;
                        }
                    }
                    IrInst::FastLoadArrayElemU16 {
                        dst,
                        array,
                        data_ptr,
                        len,
                        index,
                        bounds_proven,
                    } => {
                        check_val(*dst, "fast_load_array_u16_dst")?;
                        check_val(*array, "fast_load_array_u16_arr")?;
                        check_val(*data_ptr, "fast_load_array_u16_ptr")?;
                        check_val(*len, "fast_load_array_u16_len")?;
                        check_val(*index, "fast_load_array_u16_idx")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[data_ptr.0 as usize] != IrType::RAW_PTR
                            || !self.value_types[len.0 as usize].is_int()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[dst.0 as usize] != IrType::I32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` FastLoadArrayElemU16 requires GC_REF array, RAW_PTR data_ptr, int len/index, and i32 dst",
                                    self.name
                                ),
                            ));
                        }
                        if *bounds_proven {
                            check_bounds_proven(
                                *array,
                                *data_ptr,
                                *len,
                                *index,
                                FastArrayElemKind::U16,
                                "FastLoadArrayElemU16",
                            )?;
                        }
                    }
                    IrInst::FastStoreArrayElemU16 {
                        array,
                        data_ptr,
                        len,
                        index,
                        value,
                        bounds_proven,
                    } => {
                        check_val(*array, "fast_store_array_u16_arr")?;
                        check_val(*data_ptr, "fast_store_array_u16_ptr")?;
                        check_val(*len, "fast_store_array_u16_len")?;
                        check_val(*index, "fast_store_array_u16_idx")?;
                        check_val(*value, "fast_store_array_u16_val")?;
                        if !self.value_types[array.0 as usize].is_gc_ref()
                            || self.value_types[data_ptr.0 as usize] != IrType::RAW_PTR
                            || !self.value_types[len.0 as usize].is_int()
                            || !self.value_types[index.0 as usize].is_int()
                            || !self.value_types[value.0 as usize].is_int()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` FastStoreArrayElemU16 requires GC_REF array, RAW_PTR data_ptr, int len/index, and int value",
                                    self.name
                                ),
                            ));
                        }
                        if *bounds_proven {
                            check_bounds_proven(
                                *array,
                                *data_ptr,
                                *len,
                                *index,
                                FastArrayElemKind::U16,
                                "FastStoreArrayElemU16",
                            )?;
                        }
                    }
                    IrInst::FastLoadStringChar {
                        dst,
                        string,
                        data_ptr,
                        len,
                        index,
                        bounds_proven,
                    } => {
                        check_val(*dst, "fast_load_string_char_dst")?;
                        check_val(*string, "fast_load_string_char_str")?;
                        check_val(*data_ptr, "fast_load_string_char_ptr")?;
                        check_val(*len, "fast_load_string_char_len")?;
                        check_val(*index, "fast_load_string_char_idx")?;
                        if !self.value_types[string.0 as usize].is_gc_ref()
                            || self.value_types[data_ptr.0 as usize] != IrType::RAW_PTR
                            || !self.value_types[len.0 as usize].is_int()
                            || !self.value_types[index.0 as usize].is_int()
                            || self.value_types[dst.0 as usize] != IrType::I32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` FastLoadStringChar requires GC_REF string, RAW_PTR data_ptr, int len/index, and i32 dst",
                                    self.name
                                ),
                            ));
                        }
                        if *bounds_proven {
                            check_bounds_proven(
                                *string,
                                *data_ptr,
                                *len,
                                *index,
                                FastArrayElemKind::StringUtf16,
                                "FastLoadStringChar",
                            )?;
                        }
                    }
                    IrInst::AllocInstance { dst, .. } => {
                        check_val(*dst, "alloc_instance_dst")?;
                        if !self.value_types[dst.0 as usize].is_gc_ref() {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` AllocInstance dst {dst} must have is_gc_ref=true",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::LoadFieldI32 { dst, object, .. } => {
                        check_val(*dst, "load_field_i32_dst")?;
                        check_val(*object, "load_field_i32_obj")?;
                        if !self.value_types[object.0 as usize].is_gc_ref()
                            || self.value_types[dst.0 as usize].is_gc_ref()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` LoadFieldI32 requires GC_REF receiver and integer dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::StoreFieldI32 { object, value, .. } => {
                        check_val(*object, "store_field_i32_obj")?;
                        check_val(*value, "store_field_i32_val")?;
                        if !self.value_types[object.0 as usize].is_gc_ref()
                            || self.value_types[value.0 as usize].is_gc_ref()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` StoreFieldI32 requires GC_REF receiver and integer value",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::LoadFieldF32 { dst, object, .. } => {
                        check_val(*dst, "load_field_f32_dst")?;
                        check_val(*object, "load_field_f32_obj")?;
                        if !self.value_types[object.0 as usize].is_gc_ref()
                            || self.value_types[dst.0 as usize] != IrType::F32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` LoadFieldF32 requires GC_REF receiver and f32 dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::StoreFieldF32 { object, value, .. } => {
                        check_val(*object, "store_field_f32_obj")?;
                        check_val(*value, "store_field_f32_val")?;
                        if !self.value_types[object.0 as usize].is_gc_ref()
                            || self.value_types[value.0 as usize] != IrType::F32
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` StoreFieldF32 requires GC_REF receiver and f32 value",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::LoadFieldF64 { dst, object, .. } => {
                        check_val(*dst, "load_field_f64_dst")?;
                        check_val(*object, "load_field_f64_obj")?;
                        if !self.value_types[object.0 as usize].is_gc_ref()
                            || self.value_types[dst.0 as usize] != IrType::F64
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` LoadFieldF64 requires GC_REF receiver and f64 dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::StoreFieldF64 { object, value, .. } => {
                        check_val(*object, "store_field_f64_obj")?;
                        check_val(*value, "store_field_f64_val")?;
                        if !self.value_types[object.0 as usize].is_gc_ref()
                            || self.value_types[value.0 as usize] != IrType::F64
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` StoreFieldF64 requires GC_REF receiver and f64 value",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::LoadFieldRef { dst, object, .. } => {
                        check_val(*dst, "load_field_ref_dst")?;
                        check_val(*object, "load_field_ref_obj")?;
                        if !self.value_types[object.0 as usize].is_gc_ref()
                            || !self.value_types[dst.0 as usize].is_gc_ref()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` LoadFieldRef requires GC_REF receiver and GC_REF dst",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::StoreFieldRef { object, value, .. } => {
                        check_val(*object, "store_field_ref_obj")?;
                        check_val(*value, "store_field_ref_val")?;
                        if !self.value_types[object.0 as usize].is_gc_ref()
                            || !self.value_types[value.0 as usize].is_gc_ref()
                        {
                            return Err(ForgeError::runtime(
                                701,
                                format!(
                                    "IR function `{}` StoreFieldRef requires GC_REF receiver and GC_REF value",
                                    self.name
                                ),
                            ));
                        }
                    }
                    IrInst::Safepoint { id, live_gc_slots }
                    | IrInst::SafepointPoll { id, live_gc_slots } => {
                        let sp_idx = usize::try_from(id.0).unwrap_or(usize::MAX);
                        if sp_idx >= self.safepoints.len() {
                            return Err(ForgeError::runtime(
                                706,
                                format!(
                                    "IR function `{}` references unknown safepoint {id}",
                                    self.name
                                ),
                            ));
                        }
                        for &slot in live_gc_slots {
                            if usize::from(slot) >= self.locals.len() {
                                return Err(ForgeError::runtime(
                                    707,
                                    format!(
                                        "IR function `{}` safepoint {id} references invalid slot {slot}",
                                        self.name
                                    ),
                                ));
                            }
                        }
                    }
                }
            }

            match block.terminator {
                Terminator::Br { target } => check_block(target, "br")?,
                Terminator::BrFalse {
                    cond,
                    target,
                    fallthrough,
                    ..
                }
                | Terminator::BrTrue {
                    cond,
                    target,
                    fallthrough,
                    ..
                } => {
                    check_val(cond, "branch_cond")?;
                    check_block(target, "branch_target")?;
                    check_block(fallthrough, "branch_fallthrough")?;
                }
                Terminator::CondBr {
                    lhs,
                    rhs,
                    target,
                    fallthrough,
                    ..
                } => {
                    check_val(lhs, "cond_br_lhs")?;
                    check_val(rhs, "cond_br_rhs")?;
                    check_block(target, "cond_br_target")?;
                    check_block(fallthrough, "cond_br_fallthrough")?;
                }
                Terminator::Ret(ret_val) => match (self.return_type, ret_val) {
                    (None, None) => {}
                    (Some(expected), Some((val, actual))) if expected == actual => {
                        check_val(val, "ret")?;
                    }
                    (expected, actual) => {
                        return Err(ForgeError::runtime(
                            708,
                            format!(
                                "IR function `{}` return terminator mismatch: expected {expected:?}, got {actual:?}",
                                self.name
                            ),
                        ));
                    }
                },
            }
        }

        Ok(())
    }
}

/// Reference to an intra-assembly managed static field lowered into a dense `field_slot`
/// for [`IrInst::LoadStaticI32`], [`IrInst::StoreStaticI32`], [`IrInst::LoadStaticI64`],
/// and [`IrInst::StoreStaticI64`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StaticFieldRef {
    /// Originating `ECMA-335` `Field` metadata token (`0x04xxxxxx`).
    pub token: MetadataToken,
    /// Lowered IR storage type (`IrType::I32` or `IrType::I64`).
    pub ty: IrType,
}

/// Self-contained group of intra-assembly static [`IrFunction`]s lowered together for
/// native compilation with direct intra-module calls (`call rel32`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrModule {
    /// All lowered functions in the compilation unit (`functions[entry_index]` is the root).
    pub functions: Vec<IrFunction>,
    /// Index of the requested entry function inside [`Self::functions`].
    pub entry_index: usize,
    /// `MethodDef` metadata tokens corresponding 1:1 with [`Self::functions`].
    pub method_tokens: Vec<MetadataToken>,
    /// Static fields referenced by [`IrInst::LoadStaticI32`]/[`IrInst::StoreStaticI32`]
    /// and [`IrInst::LoadStaticI64`]/[`IrInst::StoreStaticI64`], indexed by `field_slot`.
    pub static_fields: Vec<StaticFieldRef>,
}

impl IrModule {
    /// Validates every function in this [`IrModule`] as well as all intra-module `Call`
    /// targets and argument arities/types.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if any
    /// function or call target fails validation.
    #[allow(clippy::too_many_lines)]
    pub fn validate(&self) -> Result<()> {
        if self.functions.is_empty() || self.entry_index >= self.functions.len() {
            return Err(ForgeError::runtime(
                709,
                "IR module must contain at least one function and a valid entry_index",
            ));
        }

        for func in &self.functions {
            func.validate()?;
            for block in &func.blocks {
                for inst in &block.instructions {
                    if let IrInst::Call {
                        callee_index,
                        args,
                        return_type,
                        ..
                    } = inst
                    {
                        let Some(callee) = self.functions.get(*callee_index) else {
                            return Err(ForgeError::runtime(
                                710,
                                format!(
                                    "IR function `{}` calls out-of-bounds callee_index {callee_index}",
                                    func.name
                                ),
                            ));
                        };
                        if callee.params.len() != args.len() {
                            return Err(ForgeError::runtime(
                                711,
                                format!(
                                    "IR call from `{}` to `{}` passes {} args, expected {}",
                                    func.name,
                                    callee.name,
                                    args.len(),
                                    callee.params.len()
                                ),
                            ));
                        }
                        for (arg_idx, (&arg_val, &expected_ty)) in
                            args.iter().zip(callee.params.iter()).enumerate()
                        {
                            let actual_ty = func.value_types[arg_val.0 as usize];
                            if actual_ty != expected_ty {
                                return Err(ForgeError::runtime(
                                    711,
                                    format!(
                                        "IR call from `{}` to `{}` arg #{arg_idx} type mismatch: expected {expected_ty}, got {actual_ty}",
                                        func.name, callee.name
                                    ),
                                ));
                            }
                        }
                        if callee.return_type != *return_type {
                            return Err(ForgeError::runtime(
                                712,
                                format!(
                                    "IR call from `{}` to `{}` return type mismatch: expected {:?}, got {:?}",
                                    func.name, callee.name, callee.return_type, return_type
                                ),
                            ));
                        }
                    } else if !self.static_fields.is_empty() {
                        match inst {
                            IrInst::LoadStaticI32 { field_slot, .. }
                            | IrInst::StoreStaticI32 { field_slot, .. } => {
                                validate_static_slot(
                                    &func.name,
                                    &self.static_fields,
                                    *field_slot,
                                    IrType::I32,
                                )?;
                            }
                            IrInst::LoadStaticI64 { field_slot, .. }
                            | IrInst::StoreStaticI64 { field_slot, .. } => {
                                validate_static_slot(
                                    &func.name,
                                    &self.static_fields,
                                    *field_slot,
                                    IrType::I64,
                                )?;
                            }
                            IrInst::LoadStaticF32 { field_slot, .. }
                            | IrInst::StoreStaticF32 { field_slot, .. } => {
                                validate_static_slot(
                                    &func.name,
                                    &self.static_fields,
                                    *field_slot,
                                    IrType::F32,
                                )?;
                            }
                            IrInst::LoadStaticF64 { field_slot, .. }
                            | IrInst::StoreStaticF64 { field_slot, .. } => {
                                validate_static_slot(
                                    &func.name,
                                    &self.static_fields,
                                    *field_slot,
                                    IrType::F64,
                                )?;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

fn validate_static_slot(
    fn_name: &str,
    static_fields: &[StaticFieldRef],
    field_slot: u32,
    expected_ty: IrType,
) -> Result<()> {
    let idx = usize::try_from(field_slot).unwrap_or(usize::MAX);
    let Some(field) = static_fields.get(idx) else {
        return Err(ForgeError::runtime(
            713,
            format!(
                "IR function `{fn_name}` references out-of-bounds static field slot {field_slot} (count={})",
                static_fields.len()
            ),
        ));
    };
    if field.ty != expected_ty {
        return Err(ForgeError::runtime(
            714,
            format!(
                "IR function `{fn_name}` static field slot {field_slot} type mismatch: expected {}, got {}",
                field.ty, expected_ty
            ),
        ));
    }
    Ok(())
}
