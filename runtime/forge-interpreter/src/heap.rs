//! Explicit managed heap and runtime value model for the Phase 4 `ForgeCLR` interpreter.
//!
//! Managed objects live exclusively inside [`ManagedHeap`] and are referenced from the
//! evaluation stack, arguments, and locals via opaque [`HeapId`] handles wrapped in
//! [`Value::ObjectRef`]. This preserves strict separation between Rust ownership and the
//! managed CLR object model ahead of the Phase 5 precise garbage collector.
//!
//! # Phase 4 Prototype Scope
//!
//! [`ManagedHeap`] is currently a **non-moving handle-table allocator** without a mark/sweep
//! collection cycle. Allocation capacity is bounded by
//! [`crate::ExecutionConfig::max_heap_objects`].

use core::fmt;

use forge_foundation::{ForgeError, Result};
use forge_metadata::ElementType;

use crate::config::DEFAULT_MAX_HEAP_OBJECTS;

/// Opaque handle referencing an object allocated in [`ManagedHeap`].
///
/// Handle `0` is never issued so raw zero remains distinguishable from valid managed
/// references.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeapId(u32);

impl HeapId {
    /// Returns the underlying 1-based raw handle identifier.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl fmt::Display for HeapId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "heap#{}", self.0)
    }
}

/// Runtime value residing on the `ECMA-335` evaluation stack, argument slots, or locals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Value {
    /// 32-bit integer value (`int32`, `uint32`, `bool`, `char`, and narrower integer types).
    I32(i32),
    /// 64-bit integer value (`int64`, `uint64`, `nint`, `nuint`).
    I64(i64),
    /// Null managed object reference (`ldnull`).
    Null,
    /// Managed object reference handle into [`ManagedHeap`].
    ObjectRef(HeapId),
}

impl Value {
    /// Returns the default zero-initialized [`Value`] for `element_type`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if
    /// `element_type` is not yet modeled by the Phase 4 interpreter.
    pub fn default_for_element_type(element_type: &ElementType) -> Result<Self> {
        match element_type {
            ElementType::Boolean
            | ElementType::Char
            | ElementType::I1
            | ElementType::U1
            | ElementType::I2
            | ElementType::U2
            | ElementType::I4
            | ElementType::U4 => Ok(Self::I32(0)),
            ElementType::I8 | ElementType::U8 | ElementType::IntPtr | ElementType::UIntPtr => {
                Ok(Self::I64(0))
            }
            ElementType::String
            | ElementType::Object
            | ElementType::Class(_)
            | ElementType::SzArray(_)
            | ElementType::GenericInst {
                is_value_type: false,
                ..
            } => Ok(Self::Null),
            other => Err(ForgeError::runtime(
                508,
                format!("unsupported managed type for local/slot initialization: {other:?}"),
            )),
        }
    }

    /// Checks whether this runtime value is type-compatible with the given signature
    /// [`ElementType`].
    pub const fn is_compatible_with(&self, element_type: &ElementType) -> bool {
        matches!(
            (self, element_type),
            (
                Self::I32(_),
                ElementType::Boolean
                    | ElementType::Char
                    | ElementType::I1
                    | ElementType::U1
                    | ElementType::I2
                    | ElementType::U2
                    | ElementType::I4
                    | ElementType::U4,
            ) | (
                Self::I64(_),
                ElementType::I8 | ElementType::U8 | ElementType::IntPtr | ElementType::UIntPtr,
            ) | (
                Self::Null | Self::ObjectRef(_),
                ElementType::String
                    | ElementType::Object
                    | ElementType::Class(_)
                    | ElementType::SzArray(_)
                    | ElementType::GenericInst {
                        is_value_type: false,
                        ..
                    },
            )
        )
    }

    /// Extracts an `i32` value or returns a structured runtime type mismatch error.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `self` is
    /// not [`Value::I32`].
    pub fn expect_i32(self, context: &str) -> Result<i32> {
        match self {
            Self::I32(v) => Ok(v),
            other => Err(ForgeError::runtime(
                509,
                format!("expected int32 value on evaluation stack, found {other}"),
            )
            .with_context(context.to_owned())),
        }
    }

    /// Extracts an `i64` value or returns a structured runtime type mismatch error.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `self` is
    /// not [`Value::I64`].
    pub fn expect_i64(self, context: &str) -> Result<i64> {
        match self {
            Self::I64(v) => Ok(v),
            other => Err(ForgeError::runtime(
                509,
                format!("expected int64 value on evaluation stack, found {other}"),
            )
            .with_context(context.to_owned())),
        }
    }

    /// Returns `true` if this value is truthy according to `ECMA-335` branch rules
    /// (`brtrue` / `brfalse`): non-zero integer or non-null object reference.
    pub const fn is_truthy(self) -> bool {
        match self {
            Self::I32(v) => v != 0,
            Self::I64(v) => v != 0,
            Self::Null => false,
            Self::ObjectRef(_) => true,
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::I32(v) => write!(f, "i32({v})"),
            Self::I64(v) => write!(f, "i64({v})"),
            Self::Null => f.write_str("null"),
            Self::ObjectRef(id) => write!(f, "ref({id})"),
        }
    }
}

/// Object stored inside [`ManagedHeap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagedObject {
    /// Immutable managed `System.String` instance.
    String(String),
    /// Managed `System.String[]` array placeholder (for example `Main(string[] args)`).
    StringArray(Vec<Option<HeapId>>),
}

/// Explicit non-moving handle-table managed heap (Phase 4 prototype foundation ahead of
/// Phase 5 precise garbage collection).
#[derive(Debug, Clone)]
pub struct ManagedHeap {
    objects: Vec<ManagedObject>,
    max_objects: usize,
}

impl Default for ManagedHeap {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_HEAP_OBJECTS)
    }
}

impl ManagedHeap {
    /// Creates an empty [`ManagedHeap`] allowing at most `max_objects` allocations.
    pub const fn new(max_objects: usize) -> Self {
        Self {
            objects: Vec::new(),
            max_objects,
        }
    }

    /// Returns the number of currently allocated managed objects.
    pub const fn len(&self) -> usize {
        self.objects.len()
    }

    /// Returns `true` if no objects have been allocated on the heap.
    pub const fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// Allocates a managed `System.String` on the heap and returns its [`HeapId`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the heap
    /// reaches its configured allocation limit.
    pub fn alloc_string(&mut self, value: impl Into<String>) -> Result<HeapId> {
        self.alloc(ManagedObject::String(value.into()))
    }

    /// Allocates a managed `System.String[]` on the heap and returns its [`HeapId`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the heap
    /// reaches its configured allocation limit.
    pub fn alloc_string_array(&mut self, elements: Vec<Option<HeapId>>) -> Result<HeapId> {
        self.alloc(ManagedObject::StringArray(elements))
    }

    /// Looks up an allocated [`ManagedObject`] by its [`HeapId`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `id` is
    /// invalid or out of bounds.
    pub fn get(&self, id: HeapId) -> Result<&ManagedObject> {
        let index = usize::try_from(
            id.0.checked_sub(1)
                .ok_or_else(|| ForgeError::runtime(504, "invalid zero HeapId dereference"))?,
        )
        .map_err(|_| ForgeError::runtime(504, "HeapId exceeds platform usize"))?;
        self.objects.get(index).ok_or_else(|| {
            ForgeError::runtime(505, format!("dangling or invalid managed heap handle {id}"))
                .with_context(format!("heap_len={}", self.objects.len()))
        })
    }

    /// Looks up a managed `System.String` by its [`HeapId`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `id` is
    /// invalid or does not refer to a [`ManagedObject::String`].
    pub fn get_string(&self, id: HeapId) -> Result<&str> {
        match self.get(id)? {
            ManagedObject::String(s) => Ok(s.as_str()),
            other @ ManagedObject::StringArray(_) => Err(ForgeError::runtime(
                506,
                format!("managed object {id} is not a System.String"),
            )
            .with_context(format!("actual={other:?}"))),
        }
    }

    fn alloc(&mut self, obj: ManagedObject) -> Result<HeapId> {
        if self.objects.len() >= self.max_objects {
            return Err(
                ForgeError::runtime(503, "managed heap object allocation limit exceeded")
                    .with_context(format!("max_heap_objects={}", self.max_objects)),
            );
        }
        let next_raw = u32::try_from(self.objects.len() + 1).map_err(|_| {
            ForgeError::runtime(503, "managed heap handle space exhausted (exceeds u32)")
        })?;
        self.objects.push(obj);
        Ok(HeapId(next_raw))
    }
}
