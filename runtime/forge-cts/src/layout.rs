//! Instance/static field descriptors, deterministic instance field layout, and method
//! metadata descriptors for `forge-cts`.

use forge_foundation::{ForgeError, Result};
use forge_gc::{ManagedValue, TypeId};
use forge_metadata::{ElementType, MetadataToken, MethodSig};

/// Deterministic instance field slot index of `System.Exception._message` (`0`).
pub const EXCEPTION_MESSAGE_FIELD_SLOT: usize = 0;

/// Maximum nesting depth permitted when substituting generic type arguments.
const MAX_SUBSTITUTION_DEPTH: usize = 64;

/// `ECMA-335` II.23.1.5 `FieldAttributes::Static`.
pub(crate) const FIELD_ATTR_STATIC: u16 = 0x0010;
/// `ECMA-335` II.23.1.5 `FieldAttributes::Literal` (compile-time constant, no runtime slot).
pub(crate) const FIELD_ATTR_LITERAL: u16 = 0x0040;

/// `ECMA-335` II.23.1.10 `MethodAttributes::Static`.
pub(crate) const METHOD_ATTR_STATIC: u16 = 0x0010;
/// `ECMA-335` II.23.1.10 `MethodAttributes::Final`.
pub(crate) const METHOD_ATTR_FINAL: u16 = 0x0020;
/// `ECMA-335` II.23.1.10 `MethodAttributes::Virtual`.
pub(crate) const METHOD_ATTR_VIRTUAL: u16 = 0x0040;
/// `ECMA-335` II.23.1.10 `MethodAttributes::NewSlot`.
pub(crate) const METHOD_ATTR_NEW_SLOT: u16 = 0x0100;
/// `ECMA-335` II.23.1.10 `MethodAttributes::Abstract`.
pub(crate) const METHOD_ATTR_ABSTRACT: u16 = 0x0400;

/// Substitutes `ElementType::Var(n)` with `type_args[n]` and `ElementType::MVar(n)` with
/// `method_args[n]` recursively through compound types (`SzArray`, `ByRef`, `Ptr`,
/// `GenericInst`).
///
/// # Errors
///
/// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if a generic
/// parameter index is out of bounds or nesting depth exceeds the safety limit.
pub fn substitute_element_type(
    ty: &ElementType,
    type_args: &[ElementType],
    method_args: &[ElementType],
) -> Result<ElementType> {
    substitute_element_type_depth(ty, type_args, method_args, 0)
}

fn substitute_element_type_depth(
    ty: &ElementType,
    type_args: &[ElementType],
    method_args: &[ElementType],
    depth: usize,
) -> Result<ElementType> {
    if depth > MAX_SUBSTITUTION_DEPTH {
        return Err(ForgeError::runtime(
            549,
            "generic type substitution exceeded maximum nesting depth",
        ));
    }
    match ty {
        ElementType::Var(idx) => {
            let i = usize::try_from(*idx).map_err(|_| {
                ForgeError::runtime(549, format!("generic type parameter !{idx} exceeds usize"))
            })?;
            type_args.get(i).cloned().ok_or_else(|| {
                ForgeError::runtime(
                    549,
                    format!(
                        "generic type parameter !{idx} out of bounds (available={})",
                        type_args.len()
                    ),
                )
            })
        }
        ElementType::MVar(idx) => {
            let i = usize::try_from(*idx).map_err(|_| {
                ForgeError::runtime(
                    549,
                    format!("generic method parameter !!{idx} exceeds usize"),
                )
            })?;
            method_args.get(i).cloned().ok_or_else(|| {
                ForgeError::runtime(
                    549,
                    format!(
                        "generic method parameter !!{idx} out of bounds (available={})",
                        method_args.len()
                    ),
                )
            })
        }
        ElementType::SzArray(inner) => Ok(ElementType::SzArray(Box::new(
            substitute_element_type_depth(inner, type_args, method_args, depth + 1)?,
        ))),
        ElementType::ByRef(inner) => Ok(ElementType::ByRef(Box::new(
            substitute_element_type_depth(inner, type_args, method_args, depth + 1)?,
        ))),
        ElementType::Ptr(inner) => Ok(ElementType::Ptr(Box::new(substitute_element_type_depth(
            inner,
            type_args,
            method_args,
            depth + 1,
        )?))),
        ElementType::GenericInst {
            is_value_type,
            generic_type,
            type_args: inner_args,
        } => {
            let mut substituted = Vec::with_capacity(inner_args.len());
            for arg in inner_args {
                substituted.push(substitute_element_type_depth(
                    arg,
                    type_args,
                    method_args,
                    depth + 1,
                )?);
            }
            Ok(ElementType::GenericInst {
                is_value_type: *is_value_type,
                generic_type: *generic_type,
                type_args: substituted,
            })
        }
        other => Ok(other.clone()),
    }
}

/// Returns the default zero/null [`ManagedValue`] for `element_type`.
///
/// Types not yet modeled as value types (such as compiler-generated fixed-size buffers)
/// default to [`ManagedValue::Null`] during metadata loading and are validated on runtime
/// access.
pub const fn default_value_for_element_type(element_type: &ElementType) -> ManagedValue {
    match element_type {
        ElementType::Boolean => ManagedValue::Bool(false),
        ElementType::Char
        | ElementType::I1
        | ElementType::U1
        | ElementType::I2
        | ElementType::U2
        | ElementType::I4
        | ElementType::U4 => ManagedValue::I32(0),
        ElementType::I8 | ElementType::U8 | ElementType::IntPtr | ElementType::UIntPtr => {
            ManagedValue::I64(0)
        }
        ElementType::R4 => ManagedValue::F32(0),
        ElementType::R8 => ManagedValue::F64(0),
        _ => ManagedValue::Null,
    }
}

/// Resolved descriptor for an instance or static field declared on a `TypeDef`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDescriptor {
    /// `Field` metadata token (`0x04xxxxxx`).
    pub token: MetadataToken,
    /// Runtime [`TypeId`] of the type that declares this field.
    pub owner_type_id: TypeId,
    /// Field name from `#Strings`.
    pub name: String,
    /// Raw `FieldAttributes` bitmask.
    pub flags: u16,
    /// `true` if this is a static field, `false` if this is an instance field.
    pub is_static: bool,
    /// Deterministic 0-based slot index (within instance layout or owning type's static storage).
    pub slot_index: usize,
    /// Decoded `ECMA-335` field signature type.
    pub field_type: ElementType,
    /// Default zero/null [`ManagedValue`] assigned on allocation or type initialization.
    pub default_value: ManagedValue,
}

/// Deterministic instance field layout for a reference class.
///
/// Base-class instance fields occupy slots `0..base_count` in declaration order, followed
/// by derived-class instance fields at `base_count..`, ensuring a base field token always
/// maps to the exact same slot index on every derived instance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldLayout {
    fields: Vec<FieldDescriptor>,
}

impl FieldLayout {
    /// Creates an empty [`FieldLayout`].
    pub const fn new() -> Self {
        Self { fields: Vec::new() }
    }

    /// Creates a [`FieldLayout`] from an ordered vector of [`FieldDescriptor`] entries.
    pub const fn from_fields(fields: Vec<FieldDescriptor>) -> Self {
        Self { fields }
    }

    /// Returns the number of instance field slots in this layout.
    pub const fn len(&self) -> usize {
        self.fields.len()
    }

    /// Returns `true` if this type has no instance fields.
    pub const fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// Returns all instance field descriptors in deterministic slot order.
    pub fn fields(&self) -> &[FieldDescriptor] {
        &self.fields
    }

    /// Returns the field descriptor at `slot_index`, if present.
    pub fn get(&self, slot_index: usize) -> Option<&FieldDescriptor> {
        self.fields.get(slot_index)
    }

    /// Allocates a vector of default [`ManagedValue`]s matching this layout's slot order.
    pub fn default_values(&self) -> Vec<ManagedValue> {
        self.fields.iter().map(|f| f.default_value).collect()
    }

    /// Finds an instance field descriptor by its `Field` metadata token.
    pub fn find_by_token(&self, token: MetadataToken) -> Option<&FieldDescriptor> {
        self.fields.iter().find(|f| f.token == token)
    }

    /// Finds the most-derived instance field descriptor matching `name`.
    pub fn find_by_name(&self, name: &str) -> Option<&FieldDescriptor> {
        self.fields.iter().rev().find(|f| f.name == name)
    }

    pub(crate) fn push(&mut self, field: FieldDescriptor) {
        self.fields.push(field);
    }
}

/// Resolved descriptor for a `MethodDef` declared on a `TypeDef`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodDescriptor {
    /// `MethodDef` metadata token (`0x06xxxxxx`).
    pub token: MetadataToken,
    /// Runtime [`TypeId`] of the declaring type.
    pub owner_type_id: TypeId,
    /// Method name from `#Strings`.
    pub name: String,
    /// Raw `MethodAttributes` bitmask.
    pub flags: u16,
    /// Decoded `ECMA-335` method signature.
    pub signature: MethodSig,
    /// Assigned [`crate::VTable`] slot index if this method participates in virtual dispatch.
    pub vtable_slot: Option<usize>,
}

impl MethodDescriptor {
    /// Returns `true` if `MethodAttributes::Static` is set.
    pub const fn is_static(&self) -> bool {
        (self.flags & METHOD_ATTR_STATIC) != 0
    }

    /// Returns `true` if `MethodAttributes::Virtual` is set.
    pub const fn is_virtual(&self) -> bool {
        (self.flags & METHOD_ATTR_VIRTUAL) != 0
    }

    /// Returns `true` if `MethodAttributes::NewSlot` is set.
    pub const fn is_new_slot(&self) -> bool {
        (self.flags & METHOD_ATTR_NEW_SLOT) != 0
    }

    /// Returns `true` if `MethodAttributes::Abstract` is set.
    pub const fn is_abstract(&self) -> bool {
        (self.flags & METHOD_ATTR_ABSTRACT) != 0
    }

    /// Returns `true` if `MethodAttributes::Final` is set.
    pub const fn is_final(&self) -> bool {
        (self.flags & METHOD_ATTR_FINAL) != 0
    }
}
