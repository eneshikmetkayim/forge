//! Runtime evaluation-stack value model bridging the `ECMA-335` interpreter stack with
//! [`forge_gc::GcHeap`] and [`forge_gc::ManagedValue`].

use core::fmt;

use forge_corelib::{ByRefTarget, CoreValue};
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcRef, ManagedValue, MethodHandle, TypeId};
use forge_metadata::ElementType;

/// Runtime value residing on the `ECMA-335` evaluation stack, argument slots, or locals.
///
/// Per `ECMA-335` Partition I §12.3.2.1, `bool`, `char`, `sbyte`, `byte`, `int16`, and
/// `uint16` widen to `int32` (`Value::I32`) on the evaluation stack, while managed object
/// references carry generational [`GcRef`] handles into [`forge_gc::GcHeap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Value {
    /// 32-bit integer value (`int32`, `uint32`, `bool`, `char`, and narrower integer types).
    I32(i32),
    /// 64-bit integer value (`int64`, `uint64`, `nint`, `nuint`).
    I64(i64),
    /// Null managed object reference (`ldnull`).
    Null,
    /// Managed object reference handle into [`forge_gc::GcHeap`].
    ObjectRef(GcRef),
    /// Managed method pointer loaded via `ldftn` or `ldvirtftn` (`native int` / `IntPtr`).
    MethodPtr(MethodHandle),
    /// Managed address of a local variable slot in the current frame (`ldloca`).
    LocalRef(u16),
    /// Managed address of an argument slot in the current frame (`ldarga`).
    ArgRef(u16),
    /// Managed address of an instance field slot on a heap object (`ldflda`).
    FieldRef(GcRef, usize),
    /// Managed address of a static field slot on a runtime type (`ldsflda`).
    StaticFieldRef(TypeId, usize),
    /// Managed address of an array element (`ldelema`).
    ArrayElemRef(GcRef, usize),
}

impl Value {
    /// Converts a [`CoreValue`] returned by `forge-corelib` back onto the interpreter stack.
    pub const fn from_core_value(value: CoreValue) -> Self {
        match value {
            CoreValue::I32(v) => Self::I32(v),
            CoreValue::I64(v) => Self::I64(v),
            CoreValue::Null => Self::Null,
            CoreValue::ObjectRef(r) => Self::ObjectRef(r),
            CoreValue::ByRef(ByRefTarget::Local(idx)) => Self::LocalRef(idx),
            CoreValue::ByRef(ByRefTarget::Arg(idx)) => Self::ArgRef(idx),
            CoreValue::ByRef(ByRefTarget::Field(obj, slot)) => Self::FieldRef(obj, slot),
            CoreValue::ByRef(ByRefTarget::StaticField(ty, slot)) => Self::StaticFieldRef(ty, slot),
            CoreValue::ByRef(ByRefTarget::ArrayElem(arr, idx)) => Self::ArrayElemRef(arr, idx),
        }
    }

    /// Converts this interpreter stack [`Value`] into a [`CoreValue`] for `forge-corelib`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `self` is a raw [`Value::MethodPtr`] that cannot be
    /// passed directly to a `CoreLib` intrinsic.
    pub fn to_core_value(self) -> Result<CoreValue> {
        match self {
            Self::I32(v) => Ok(CoreValue::I32(v)),
            Self::I64(v) => Ok(CoreValue::I64(v)),
            Self::Null => Ok(CoreValue::Null),
            Self::ObjectRef(r) => Ok(CoreValue::ObjectRef(r)),
            Self::LocalRef(idx) => Ok(CoreValue::ByRef(ByRefTarget::Local(idx))),
            Self::ArgRef(idx) => Ok(CoreValue::ByRef(ByRefTarget::Arg(idx))),
            Self::FieldRef(obj, slot) => Ok(CoreValue::ByRef(ByRefTarget::Field(obj, slot))),
            Self::StaticFieldRef(ty, slot) => {
                Ok(CoreValue::ByRef(ByRefTarget::StaticField(ty, slot)))
            }
            Self::ArrayElemRef(arr, idx) => Ok(CoreValue::ByRef(ByRefTarget::ArrayElem(arr, idx))),
            Self::MethodPtr(h) => Err(ForgeError::runtime(
                509,
                format!("method pointer {h} cannot be passed as a CoreLib intrinsic argument"),
            )),
        }
    }

    /// Converts a heap/storage [`ManagedValue`] onto the `ECMA-335` evaluation stack.
    pub const fn from_managed(value: ManagedValue) -> Self {
        match value {
            ManagedValue::Null => Self::Null,
            ManagedValue::I32(v) => Self::I32(v),
            ManagedValue::I64(v) => Self::I64(v),
            ManagedValue::Bool(b) => Self::I32(if b { 1 } else { 0 }),
            ManagedValue::Object(r) => Self::ObjectRef(r),
        }
    }

    /// Converts this evaluation-stack [`Value`] into a [`ManagedValue`] suitable for
    /// storing into a field or storage slot of type `element_type`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `self` is
    /// incompatible with `element_type`.
    pub fn into_managed(self, element_type: &ElementType) -> Result<ManagedValue> {
        match (self, element_type) {
            (Self::I32(v), ElementType::Boolean) => Ok(ManagedValue::Bool(v != 0)),
            (Self::I32(v), ElementType::I1) => {
                let b = v.to_le_bytes()[0];
                Ok(ManagedValue::I32(i32::from(i8::from_le_bytes([b]))))
            }
            (Self::I32(v), ElementType::U1) => Ok(ManagedValue::I32(v & 0xFF)),
            (Self::I32(v), ElementType::I2) => {
                let bytes = v.to_le_bytes();
                Ok(ManagedValue::I32(i32::from(i16::from_le_bytes([
                    bytes[0], bytes[1],
                ]))))
            }
            (Self::I32(v), ElementType::U2 | ElementType::Char) => {
                Ok(ManagedValue::I32(v & 0xFFFF))
            }
            (Self::I32(v), ElementType::I4 | ElementType::U4 | ElementType::ValueType(_)) => {
                Ok(ManagedValue::I32(v))
            }
            (
                Self::I64(v),
                ElementType::I8
                | ElementType::U8
                | ElementType::IntPtr
                | ElementType::UIntPtr
                | ElementType::ValueType(_),
            ) => Ok(ManagedValue::I64(v)),
            (Self::I32(v), ElementType::IntPtr | ElementType::UIntPtr) => {
                Ok(ManagedValue::I64(i64::from(v)))
            }
            (Self::MethodPtr(h), ElementType::IntPtr | ElementType::UIntPtr) => {
                Ok(ManagedValue::I64(i64::from(h.raw())))
            }
            (
                Self::Null,
                ElementType::String
                | ElementType::Object
                | ElementType::Class(_)
                | ElementType::ValueType(_)
                | ElementType::SzArray(_)
                | ElementType::GenericInst { .. },
            ) => Ok(ManagedValue::Null),
            (
                Self::ObjectRef(r),
                ElementType::String
                | ElementType::Object
                | ElementType::Class(_)
                | ElementType::ValueType(_)
                | ElementType::SzArray(_)
                | ElementType::GenericInst { .. },
            ) => Ok(ManagedValue::Object(r)),
            (other, ty) => Err(ForgeError::runtime(
                509,
                format!("value {other} is incompatible with field/slot type {ty:?}"),
            )),
        }
    }

    /// Returns the default zero-initialized [`Value`] for `element_type`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if
    /// `element_type` is not yet modeled by the interpreter.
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
            | ElementType::ValueType(_)
            | ElementType::SzArray(_)
            | ElementType::GenericInst { .. } => Ok(Self::Null),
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
                    | ElementType::U4
                    | ElementType::IntPtr
                    | ElementType::UIntPtr
                    | ElementType::ValueType(_),
            ) | (
                Self::I64(_),
                ElementType::I8
                    | ElementType::U8
                    | ElementType::IntPtr
                    | ElementType::UIntPtr
                    | ElementType::ValueType(_),
            ) | (
                Self::MethodPtr(_),
                ElementType::IntPtr | ElementType::UIntPtr,
            ) | (
                Self::LocalRef(_)
                    | Self::ArgRef(_)
                    | Self::FieldRef(_, _)
                    | Self::StaticFieldRef(_, _)
                    | Self::ArrayElemRef(_, _),
                ElementType::ByRef(_),
            ) | (
                Self::Null | Self::ObjectRef(_),
                ElementType::String
                    | ElementType::Object
                    | ElementType::Class(_)
                    | ElementType::ValueType(_)
                    | ElementType::SzArray(_)
                    | ElementType::GenericInst { .. },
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

    /// Extracts a non-null [`GcRef`], returning a structured `NullReferenceException` for
    /// [`Value::Null`] or a type mismatch error for primitive stack values.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`].
    pub fn expect_non_null_ref(self, context: &str) -> Result<GcRef> {
        match self {
            Self::ObjectRef(r) => Ok(r),
            Self::Null => Err(ForgeError::runtime(
                540,
                format!("System.NullReferenceException: null object reference in {context}"),
            )),
            other => Err(ForgeError::runtime(
                509,
                format!("expected managed object reference in {context}, found {other}"),
            )),
        }
    }

    /// Returns `true` if this value is truthy according to `ECMA-335` branch rules
    /// (`brtrue` / `brfalse`): non-zero integer or non-null object/method reference.
    pub const fn is_truthy(self) -> bool {
        match self {
            Self::I32(v) => v != 0,
            Self::I64(v) => v != 0,
            Self::Null => false,
            Self::ObjectRef(_)
            | Self::MethodPtr(_)
            | Self::LocalRef(_)
            | Self::ArgRef(_)
            | Self::FieldRef(_, _)
            | Self::StaticFieldRef(_, _)
            | Self::ArrayElemRef(_, _) => true,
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
            Self::MethodPtr(h) => write!(f, "ftn({h})"),
            Self::LocalRef(idx) => write!(f, "&loc({idx})"),
            Self::ArgRef(idx) => write!(f, "&arg({idx})"),
            Self::FieldRef(obj, slot) => write!(f, "&field({obj}#{slot})"),
            Self::StaticFieldRef(ty, slot) => write!(f, "&sfield({ty}#{slot})"),
            Self::ArrayElemRef(arr, idx) => write!(f, "&elem({arr}[{idx}])"),
        }
    }
}
