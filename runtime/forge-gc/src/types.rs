//! Core managed value, handle, and heap object definitions for `forge-gc`.

use core::fmt;

/// Runtime type identifier assigned by `forge-cts` (with reserved well-known built-in IDs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TypeId(u32);

impl TypeId {
    /// Built-in runtime type identifier for `System.Object`.
    pub const OBJECT: Self = Self(1);
    /// Built-in runtime type identifier for `System.String`.
    pub const STRING: Self = Self(2);
    /// Built-in runtime type identifier for `System.Array`.
    pub const ARRAY: Self = Self(3);
    /// First runtime type identifier allocated for user-defined assembly `TypeDef` rows.
    pub const FIRST_USER_TYPE_ID: u32 = 16;

    /// Constructs a [`TypeId`] from a raw non-zero numeric identifier.
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw numeric identifier.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl fmt::Display for TypeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "type#{}", self.0)
    }
}

/// Opaque generational handle referencing a managed object inside [`crate::GcHeap`].
///
/// Pairing a slot index with a non-zero generation tag allows deterministic detection of
/// stale or dangling references after a slot is swept and reused without `unsafe` memory
/// access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GcRef {
    slot: u32,
    generation: u32,
}

impl GcRef {
    pub(crate) const fn new(slot: u32, generation: u32) -> Self {
        Self { slot, generation }
    }

    /// Returns the 0-based slot index within [`crate::GcHeap`].
    pub const fn slot(self) -> u32 {
        self.slot
    }

    /// Returns the non-zero generation tag of this handle.
    pub const fn generation(self) -> u32 {
        self.generation
    }

    /// Returns a deterministic 64-bit ordering key combining slot and generation.
    pub const fn order_key(self) -> u64 {
        ((self.slot as u64) << 32) | (self.generation as u64)
    }
}

impl fmt::Display for GcRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "gc#{}@g{}", self.slot, self.generation)
    }
}

/// Managed value stored in object fields, static storage, and array elements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ManagedValue {
    /// Null managed object reference (`null`).
    Null,
    /// 32-bit integer value (`int32`, `uint32`, `char`, `sbyte`, `byte`, `int16`, `uint16`).
    I32(i32),
    /// 64-bit integer value (`int64`, `uint64`, `nint`, `nuint`).
    I64(i64),
    /// Managed boolean value (`System.Boolean`).
    Bool(bool),
    /// Non-null managed object reference into [`crate::GcHeap`].
    Object(GcRef),
}

impl ManagedValue {
    /// Returns the referenced [`GcRef`] if this value is [`ManagedValue::Object`].
    pub const fn as_gc_ref(self) -> Option<GcRef> {
        match self {
            Self::Object(r) => Some(r),
            Self::Null | Self::I32(_) | Self::I64(_) | Self::Bool(_) => None,
        }
    }

    /// Returns `true` if this value is [`ManagedValue::Null`].
    pub const fn is_null(self) -> bool {
        matches!(self, Self::Null)
    }

    /// Returns `true` if this value is truthy under `ECMA-335` semantics.
    pub const fn is_truthy(self) -> bool {
        match self {
            Self::Null => false,
            Self::I32(v) => v != 0,
            Self::I64(v) => v != 0,
            Self::Bool(b) => b,
            Self::Object(_) => true,
        }
    }
}

impl fmt::Display for ManagedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("null"),
            Self::I32(v) => write!(f, "i32({v})"),
            Self::I64(v) => write!(f, "i64({v})"),
            Self::Bool(b) => write!(f, "bool({b})"),
            Self::Object(r) => write!(f, "obj({r})"),
        }
    }
}

/// Element classification for zero-based 1D managed arrays (`T[]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArrayElementKind {
    /// `System.Boolean` (`bool[]`).
    Bool,
    /// 32-bit integer element (`int[]`, `uint[]`, or narrower integer arrays).
    I32,
    /// 64-bit integer element (`long[]`, `ulong[]`, `nint[]`, `nuint[]`).
    I64,
    /// `System.String` element (`string[]`).
    String,
    /// Reference class/object element (`object[]`, `MyClass[]`), carrying declared [`TypeId`].
    Object(TypeId),
}

impl ArrayElementKind {
    /// Returns the default zero/null [`ManagedValue`] for newly allocated array elements.
    pub const fn default_value(self) -> ManagedValue {
        match self {
            Self::Bool => ManagedValue::Bool(false),
            Self::I32 => ManagedValue::I32(0),
            Self::I64 => ManagedValue::I64(0),
            Self::String | Self::Object(_) => ManagedValue::Null,
        }
    }

    /// Returns `true` if array elements may hold [`ManagedValue::Object`] references.
    pub const fn is_reference(self) -> bool {
        matches!(self, Self::String | Self::Object(_))
    }
}

/// Managed object allocated inside [`crate::GcHeap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeapObject {
    /// Immutable managed `System.String` instance.
    String(String),
    /// Managed class instance with its runtime [`TypeId`] and field slots.
    Instance {
        /// Runtime [`TypeId`] of this instance.
        type_id: TypeId,
        /// Instance field values ordered by `FieldLayout` slot index.
        fields: Vec<ManagedValue>,
    },
    /// Zero-based single-dimensional managed array (`T[]`).
    Array {
        /// Element kind of this array.
        element_kind: ArrayElementKind,
        /// Element storage slots.
        elements: Vec<ManagedValue>,
    },
}

impl HeapObject {
    /// Returns the runtime [`TypeId`] of this heap object.
    pub const fn runtime_type_id(&self) -> TypeId {
        match self {
            Self::String(_) => TypeId::STRING,
            Self::Instance { type_id, .. } => *type_id,
            Self::Array { .. } => TypeId::ARRAY,
        }
    }
}
