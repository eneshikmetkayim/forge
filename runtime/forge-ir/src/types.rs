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
    /// 32-bit IEEE-754 single-precision floating-point value (`float` / `r4`).
    F32,
    /// 64-bit IEEE-754 double-precision floating-point value (`double` / `r8`).
    F64,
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

    /// Returns `true` if this type represents an IEEE-754 floating-point value (`F32` or `F64`).
    pub const fn is_float(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }

    /// Returns `true` if this type represents a scalar integer value (`I32` or `I64`).
    pub const fn is_int(self) -> bool {
        matches!(self, Self::I32 | Self::I64)
    }

    /// Returns `true` if this type occupies 64 bits in registers and stack slots.
    pub const fn is_64_bit(self) -> bool {
        matches!(self, Self::I64 | Self::F64 | Self::Ptr { .. })
    }

    /// Returns the storage size in bytes (4 for `I32`/`F32`, 8 for `I64`/`F64`/`Ptr`).
    pub const fn byte_size(self) -> usize {
        match self {
            Self::I32 | Self::F32 => 4,
            Self::I64 | Self::F64 | Self::Ptr { .. } => 8,
        }
    }

    /// Maps a JIT-supported `ECMA-335` [`ElementType`] into an [`IrType`], returning
    /// `None` for types outside the active JIT subset (e.g., `string[]`,
    /// `ValueType`, `ByRef`, `GenericInst`, or `Void`).
    pub fn from_element_type(elem: &ElementType) -> Option<Self> {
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
            ElementType::R4 => Some(Self::F32),
            ElementType::R8 => Some(Self::F64),
            ElementType::String | ElementType::Object | ElementType::Class(_) => Some(Self::GC_REF),
            ElementType::SzArray(inner)
                if matches!(
                    **inner,
                    ElementType::U1
                        | ElementType::Char
                        | ElementType::U2
                        | ElementType::I4
                        | ElementType::I8
                        | ElementType::U8
                        | ElementType::R4
                        | ElementType::R8
                ) =>
            {
                Some(Self::GC_REF)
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
            Self::F32 => f.write_str("f32"),
            Self::F64 => f.write_str("f64"),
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

/// Explicit managed fault status recorded by native Windows x64 JIT guard stubs and
/// `extern "win64"` runtime helpers so JIT frames unwind cleanly into the managed
/// `forge-eh` two-pass exception dispatcher without hardware `#DE` traps or Rust panics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum JitFaultKind {
    /// No runtime fault occurred during native execution.
    #[default]
    None = 0,
    /// Guarded integer divide-by-zero (`System.DivideByZeroException`).
    DivideByZero = 1,
    /// Guarded signed division `MIN / -1` overflow (`System.OverflowException`).
    ArithmeticOverflow = 2,
    /// Null managed object or array dereference (`System.NullReferenceException`).
    NullReference = 3,
    /// Array element index `< 0` or `>= Length` (`System.IndexOutOfRangeException`).
    IndexOutOfRange = 4,
    /// Negative array length passed to `newarr` (`System.OverflowException`).
    NegativeArrayLength = 5,
    /// Unrecoverable runtime helper error (e.g., OOM, missing context, invalid handle).
    RuntimeError = 6,
    /// Guarded invalid argument trap (e.g., `Math.Clamp` with `min > max`, `System.ArgumentException`).
    Argument = 7,
    /// Unified execution step budget (`ExecutionConfig::max_steps`) exhausted inside native JIT code (`F-05`).
    StepBudgetExceeded = 8,
}

impl JitFaultKind {
    /// Converts this fault kind to its stable `u32` trap-slot encoding.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Decodes a `u32` trap-slot status code back into a [`JitFaultKind`].
    pub const fn from_u32(code: u32) -> Self {
        match code {
            0 => Self::None,
            1 => Self::DivideByZero,
            2 => Self::ArithmeticOverflow,
            3 => Self::NullReference,
            4 => Self::IndexOutOfRange,
            5 => Self::NegativeArrayLength,
            7 => Self::Argument,
            8 => Self::StepBudgetExceeded,
            _ => Self::RuntimeError,
        }
    }

    /// Returns `true` if a fault occurred (`self != Self::None`).
    pub const fn is_fault(self) -> bool {
        !matches!(self, Self::None)
    }

    /// Returns `true` if this fault maps directly to a catchable managed CLR exception.
    pub const fn is_managed_exception(self) -> bool {
        matches!(
            self,
            Self::DivideByZero
                | Self::ArithmeticOverflow
                | Self::NullReference
                | Self::IndexOutOfRange
                | Self::NegativeArrayLength
                | Self::Argument
        )
    }

    /// Returns the canonical `ForgeError` runtime error code corresponding to this fault,
    /// or `None` for [`Self::None`].
    pub const fn runtime_error_code(self) -> Option<u32> {
        match self {
            Self::None => None,
            Self::DivideByZero => Some(522),
            Self::ArithmeticOverflow | Self::NegativeArrayLength => Some(523),
            Self::NullReference => Some(540),
            Self::IndexOutOfRange => Some(542),
            Self::Argument => Some(548),
            Self::StepBudgetExceeded => Some(518),
            Self::RuntimeError => Some(787),
        }
    }
}

impl fmt::Display for JitFaultKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::DivideByZero => f.write_str("DivideByZero"),
            Self::ArithmeticOverflow => f.write_str("ArithmeticOverflow"),
            Self::NullReference => f.write_str("NullReference"),
            Self::IndexOutOfRange => f.write_str("IndexOutOfRange"),
            Self::NegativeArrayLength => f.write_str("NegativeArrayLength"),
            Self::Argument => f.write_str("Argument"),
            Self::StepBudgetExceeded => f.write_str("StepBudgetExceeded"),
            Self::RuntimeError => f.write_str("RuntimeError"),
        }
    }
}
