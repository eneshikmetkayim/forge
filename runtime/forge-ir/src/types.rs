//! Core IR value types, identifier newtypes, GC safepoint metadata, and JIT eligibility
//! classification for `forge-ir`.

use core::fmt;

use forge_metadata::ElementType;

/// Typed value representation in `forge-ir`.
///
/// Phase 7A compiles integer compute (`I32`, `I64`) natively on Windows x64 while
/// preserving explicit `Ptr { is_gc_ref }` tagging so Phase 7B can emit precise GC stack
/// maps and write barriers without changing the IR type system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IrType {
    /// 32-bit integer value (covers `bool`, `char`, `i8`, `u8`, `i16`, `u16`, `i32`, `u32`).
    I32,
    /// 64-bit integer value (covers `i64`, `u64`, `nint`, `nuint`).
    I64,
    /// 64-bit pointer value, tagged with whether it tracks a managed GC object reference.
    Ptr {
        /// `true` if this slot holds a precise GC root reference tracked in safepoint maps.
        is_gc_ref: bool,
    },
}

impl IrType {
    /// Convenience constructor for a GC-tracked managed reference pointer type.
    pub const GC_REF: Self = Self::Ptr { is_gc_ref: true };
    /// Convenience constructor for an unmanaged/raw pointer type.
    pub const RAW_PTR: Self = Self::Ptr { is_gc_ref: false };

    /// Returns `true` if this type represents a GC-tracked managed reference.
    pub const fn is_gc_ref(self) -> bool {
        matches!(self, Self::Ptr { is_gc_ref: true })
    }

    /// Returns `true` if this type occupies 64 bits in registers and stack slots.
    pub const fn is_64_bit(self) -> bool {
        matches!(self, Self::I64 | Self::Ptr { .. })
    }

    /// Returns the storage size in bytes (4 for `I32`, 8 for `I64`/`Ptr`).
    pub const fn byte_size(self) -> usize {
        match self {
            Self::I32 => 4,
            Self::I64 | Self::Ptr { .. } => 8,
        }
    }

    /// Maps a Phase 7A-supported `ECMA-335` [`ElementType`] into an [`IrType`], returning
    /// `None` for types outside the Phase 7A JIT subset (e.g., `String`, `Class`, `SzArray`,
    /// floating-point, `ValueType`, `ByRef`, or `Void`).
    pub const fn from_element_type(elem: &ElementType) -> Option<Self> {
        match elem {
            ElementType::Boolean
            | ElementType::Char
            | ElementType::I1
            | ElementType::U1
            | ElementType::I2
            | ElementType::U2
            | ElementType::I4
            | ElementType::U4 => Some(Self::I32),
            ElementType::I8 | ElementType::U8 | ElementType::IntPtr | ElementType::UIntPtr => {
                Some(Self::I64)
            }
            _ => None,
        }
    }
}

impl fmt::Display for IrType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::I32 => f.write_str("i32"),
            Self::I64 => f.write_str("i64"),
            Self::Ptr { is_gc_ref: true } => f.write_str("ptr<gc>"),
            Self::Ptr { is_gc_ref: false } => f.write_str("ptr<raw>"),
        }
    }
}

/// Dense zero-based identifier for an SSA value produced by an instruction in an
/// [`IrFunction`](crate::IrFunction).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValueId(pub u32);

impl fmt::Display for ValueId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}", self.0)
    }
}

/// Dense zero-based identifier for a [`BasicBlock`](crate::BasicBlock) in an
/// [`IrFunction`](crate::IrFunction).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockId(pub u32);

impl fmt::Display for BlockId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bb{}", self.0)
    }
}

/// Dense zero-based identifier for a GC safepoint emitted inside an
/// [`IrFunction`](crate::IrFunction).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SafepointId(pub u32);

impl fmt::Display for SafepointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sp{}", self.0)
    }
}

/// Metadata recorded for each GC safepoint in an [`IrFunction`](crate::IrFunction),
/// enabling `forge-jit` to emit precise `code_offset -> live_stack_slots` GC stack maps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafepointMetadata {
    /// Unique identifier matching [`IrInst::Safepoint`](crate::IrInst::Safepoint).
    pub id: SafepointId,
    /// Basic block containing this safepoint.
    pub block: BlockId,
    /// Originating `CIL` byte offset (loop back-edge or call site).
    pub il_offset: usize,
    /// Local variable slot indices tagged `is_gc_ref == true` that are live at this point.
    pub live_gc_slots: Vec<u16>,
}

/// Classification of whether a managed `CIL` method is eligible for Phase 7A native JIT
/// compilation or should cleanly fall back to `forge-interpreter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JitEligibility {
    /// Method falls within the verified Phase 7A native JIT subset.
    Eligible,
    /// Method uses constructs outside Phase 7A (e.g., strings, heap allocations, arrays,
    /// EH clauses, `CoreLib` calls) and must cleanly fall back to `forge-interpreter`.
    Unsupported {
        /// Human-readable diagnostic explaining why JIT compilation was declined.
        reason: String,
    },
}

impl JitEligibility {
    /// Returns `true` if the method is eligible for JIT compilation.
    pub const fn is_eligible(&self) -> bool {
        matches!(self, Self::Eligible)
    }

    /// Returns the diagnostic reason if ineligible, or `None` if eligible.
    pub fn unsupported_reason(&self) -> Option<&str> {
        match self {
            Self::Eligible => None,
            Self::Unsupported { reason } => Some(reason.as_str()),
        }
    }
}
