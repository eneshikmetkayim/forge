//! Virtual method table (`VTable`) representation and normalized method signature
//! matching for single-inheritance `callvirt` dispatch.

use forge_gc::TypeId;
use forge_metadata::{ElementType, Metadata, MetadataToken, MethodSig, TableId};

/// Built-in `System.Object` virtual method intrinsics occupying slots `0..=2` of every
/// reference type's [`VTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObjectIntrinsic {
    /// `public virtual string System.Object::ToString()` (slot 0).
    ToString,
    /// `public virtual bool System.Object::Equals(object obj)` (slot 1).
    Equals,
    /// `public virtual int System.Object::GetHashCode()` (slot 2).
    GetHashCode,
}

impl ObjectIntrinsic {
    /// Returns the deterministic `System.Object` [`VTable`] slot index for this intrinsic.
    pub const fn vtable_slot(self) -> usize {
        match self {
            Self::ToString => 0,
            Self::Equals => 1,
            Self::GetHashCode => 2,
        }
    }

    /// Returns the `System.Object` method name for this intrinsic.
    pub const fn method_name(self) -> &'static str {
        match self {
            Self::ToString => "ToString",
            Self::Equals => "Equals",
            Self::GetHashCode => "GetHashCode",
        }
    }
}

/// Dispatch target stored in a [`VTableSlot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VTableTarget {
    /// Built-in `System.Object` virtual intrinsic.
    Intrinsic(ObjectIntrinsic),
    /// Managed `MethodDef` implementation in the loaded assembly.
    MethodDef(MetadataToken),
}

/// Canonicalized type representation used for reliable override signature matching across
/// `TypeDef` / `TypeRef` encodings.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NormalizedType {
    /// `System.Void`.
    Void,
    /// `System.Boolean`.
    Boolean,
    /// `System.Char`.
    Char,
    /// `System.SByte`.
    I1,
    /// `System.Byte`.
    U1,
    /// `System.Int16`.
    I2,
    /// `System.UInt16`.
    U2,
    /// `System.Int32`.
    I4,
    /// `System.UInt32`.
    U4,
    /// `System.Int64`.
    I8,
    /// `System.UInt64`.
    U8,
    /// `System.Single`.
    R4,
    /// `System.Double`.
    R8,
    /// `System.String`.
    String,
    /// `System.Object`.
    Object,
    /// `System.IntPtr`.
    IntPtr,
    /// `System.UIntPtr`.
    UIntPtr,
    /// Resolved runtime [`TypeId`].
    Type(TypeId),
    /// Unresolved external class or value-type metadata token.
    ExternalToken {
        /// `true` for value types, `false` for reference classes.
        is_value_type: bool,
        /// Raw metadata token.
        token: u32,
    },
    /// Zero-based 1D array (`T[]`).
    SzArray(Box<Self>),
    /// Managed reference (`ref T`).
    ByRef(Box<Self>),
    /// Unmanaged pointer (`T*`).
    Ptr(Box<Self>),
    /// Generic type parameter (`!n`).
    Var(u32),
    /// Generic method parameter (`!!n`).
    MVar(u32),
    /// Generic instantiation.
    GenericInst {
        /// `true` for value types.
        is_value_type: bool,
        /// Generic type token.
        generic_type: u32,
        /// Type arguments.
        type_args: Vec<Self>,
    },
    /// `System.TypedReference`.
    TypedByRef,
    /// Unrecognized element type byte.
    Unsupported(u8),
}

impl NormalizedType {
    /// Normalizes a decoded [`ElementType`] using a `TypeDef` token-to-[`TypeId`] resolver.
    pub fn from_element_type(
        ty: &ElementType,
        metadata: Option<&Metadata<'_>>,
        resolve_def: &dyn Fn(MetadataToken) -> Option<TypeId>,
    ) -> Self {
        match ty {
            ElementType::Void => Self::Void,
            ElementType::Boolean => Self::Boolean,
            ElementType::Char => Self::Char,
            ElementType::I1 => Self::I1,
            ElementType::U1 => Self::U1,
            ElementType::I2 => Self::I2,
            ElementType::U2 => Self::U2,
            ElementType::I4 => Self::I4,
            ElementType::U4 => Self::U4,
            ElementType::I8 => Self::I8,
            ElementType::U8 => Self::U8,
            ElementType::R4 => Self::R4,
            ElementType::R8 => Self::R8,
            ElementType::String => Self::String,
            ElementType::Object => Self::Object,
            ElementType::IntPtr => Self::IntPtr,
            ElementType::UIntPtr => Self::UIntPtr,
            ElementType::Class(tok) => normalize_class_token(*tok, false, metadata, resolve_def),
            ElementType::ValueType(tok) => normalize_class_token(*tok, true, metadata, resolve_def),
            ElementType::SzArray(inner) => Self::SzArray(Box::new(Self::from_element_type(
                inner,
                metadata,
                resolve_def,
            ))),
            ElementType::ByRef(inner) => Self::ByRef(Box::new(Self::from_element_type(
                inner,
                metadata,
                resolve_def,
            ))),
            ElementType::Ptr(inner) => Self::Ptr(Box::new(Self::from_element_type(
                inner,
                metadata,
                resolve_def,
            ))),
            ElementType::Var(n) => Self::Var(*n),
            ElementType::MVar(n) => Self::MVar(*n),
            ElementType::GenericInst {
                is_value_type,
                generic_type,
                type_args,
            } => Self::GenericInst {
                is_value_type: *is_value_type,
                generic_type: generic_type.raw(),
                type_args: type_args
                    .iter()
                    .map(|arg| Self::from_element_type(arg, metadata, resolve_def))
                    .collect(),
            },
            ElementType::TypedByRef => Self::TypedByRef,
            ElementType::Unsupported(b) => Self::Unsupported(*b),
        }
    }
}

fn normalize_class_token(
    tok: MetadataToken,
    is_value_type: bool,
    metadata: Option<&Metadata<'_>>,
    resolve_def: &dyn Fn(MetadataToken) -> Option<TypeId>,
) -> NormalizedType {
    if let Some(id) = resolve_def(tok) {
        return match id {
            TypeId::OBJECT => NormalizedType::Object,
            TypeId::STRING => NormalizedType::String,
            other => NormalizedType::Type(other),
        };
    }
    if tok.table() == Some(TableId::TypeRef)
        && let Some(md) = metadata
        && let Ok(tr) = md.type_ref(tok.row_index())
    {
        match (tr.type_namespace, tr.type_name) {
            ("System", "Object") => return NormalizedType::Object,
            ("System", "String") => return NormalizedType::String,
            ("System", "Array") => return NormalizedType::Type(TypeId::ARRAY),
            ("System", "Enum") => return NormalizedType::Type(TypeId::ENUM),
            ("System", "ValueType") => return NormalizedType::Type(TypeId::VALUE_TYPE),
            ("System", "Decimal") => return NormalizedType::Type(TypeId::DECIMAL),
            ("System", "DateTime") => return NormalizedType::Type(TypeId::DATE_TIME),
            ("System", "TimeSpan") => return NormalizedType::Type(TypeId::TIME_SPAN),
            ("System", "DateOnly") => return NormalizedType::Type(TypeId::DATE_ONLY),
            ("System", "TimeOnly") => return NormalizedType::Type(TypeId::TIME_ONLY),
            ("System", "DateTimeOffset") => return NormalizedType::Type(TypeId::DATE_TIME_OFFSET),
            ("System", "Guid") => return NormalizedType::Type(TypeId::GUID),
            _ => {}
        }
    }
    NormalizedType::ExternalToken {
        is_value_type,
        token: tok.raw(),
    }
}

/// Normalized method signature key used to match virtual `override` methods to inherited
/// [`VTable`] slots.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NormalizedMethodSig {
    /// Generic method parameter count.
    pub generic_param_count: u32,
    /// Normalized return type.
    pub return_type: NormalizedType,
    /// Normalized formal parameter types (excluding implicit `this`).
    pub params: Vec<NormalizedType>,
}

impl NormalizedMethodSig {
    /// Normalizes a decoded [`MethodSig`].
    pub fn from_method_sig(
        sig: &MethodSig,
        metadata: Option<&Metadata<'_>>,
        resolve_def: &dyn Fn(MetadataToken) -> Option<TypeId>,
    ) -> Self {
        Self {
            generic_param_count: sig.generic_param_count,
            return_type: NormalizedType::from_element_type(&sig.return_type, metadata, resolve_def),
            params: sig
                .params
                .iter()
                .map(|p| NormalizedType::from_element_type(p, metadata, resolve_def))
                .collect(),
        }
    }
}

/// A single slot in a type's [`VTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VTableSlot {
    /// Deterministic 0-based virtual slot index.
    pub slot_index: usize,
    /// Virtual method name.
    pub name: String,
    /// Normalized signature introduced for this slot.
    pub signature: NormalizedMethodSig,
    /// Concrete dispatch target for the owning runtime type.
    pub target: VTableTarget,
    /// Runtime [`TypeId`] that originally introduced this virtual slot.
    pub declaring_type_id: TypeId,
}

/// Single-inheritance virtual method table (`VTable`) for a managed reference type.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VTable {
    slots: Vec<VTableSlot>,
}

impl VTable {
    /// Constructs the canonical `System.Object` [`VTable`] containing built-in virtual
    /// slots for `ToString()`, `Equals(object)`, and `GetHashCode()`.
    pub fn system_object() -> Self {
        let slots = vec![
            VTableSlot {
                slot_index: ObjectIntrinsic::ToString.vtable_slot(),
                name: String::from("ToString"),
                signature: NormalizedMethodSig {
                    generic_param_count: 0,
                    return_type: NormalizedType::String,
                    params: Vec::new(),
                },
                target: VTableTarget::Intrinsic(ObjectIntrinsic::ToString),
                declaring_type_id: TypeId::OBJECT,
            },
            VTableSlot {
                slot_index: ObjectIntrinsic::Equals.vtable_slot(),
                name: String::from("Equals"),
                signature: NormalizedMethodSig {
                    generic_param_count: 0,
                    return_type: NormalizedType::Boolean,
                    params: vec![NormalizedType::Object],
                },
                target: VTableTarget::Intrinsic(ObjectIntrinsic::Equals),
                declaring_type_id: TypeId::OBJECT,
            },
            VTableSlot {
                slot_index: ObjectIntrinsic::GetHashCode.vtable_slot(),
                name: String::from("GetHashCode"),
                signature: NormalizedMethodSig {
                    generic_param_count: 0,
                    return_type: NormalizedType::I4,
                    params: Vec::new(),
                },
                target: VTableTarget::Intrinsic(ObjectIntrinsic::GetHashCode),
                declaring_type_id: TypeId::OBJECT,
            },
        ];
        Self { slots }
    }

    /// Returns the number of virtual slots in this table.
    pub const fn len(&self) -> usize {
        self.slots.len()
    }

    /// Returns `true` if this table has zero slots.
    pub const fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Returns all slots in slot-index order.
    pub fn slots(&self) -> &[VTableSlot] {
        &self.slots
    }

    /// Returns the slot at `slot_index`, if in bounds.
    pub fn get(&self, slot_index: usize) -> Option<&VTableSlot> {
        self.slots.get(slot_index)
    }

    /// Appends a brand-new virtual slot (`newslot`) and returns its assigned index.
    pub(crate) fn add_slot(
        &mut self,
        name: String,
        signature: NormalizedMethodSig,
        target: VTableTarget,
        declaring_type_id: TypeId,
    ) -> usize {
        let slot_index = self.slots.len();
        self.slots.push(VTableSlot {
            slot_index,
            name,
            signature,
            target,
            declaring_type_id,
        });
        slot_index
    }

    /// Finds the most-recently introduced matching slot for an `override` (`REUSE_SLOT`)
    /// method by exact `(name, signature)` match, falling back to `(name, params,
    /// generic_param_count)` for covariant return overrides.
    pub(crate) fn find_override_slot(
        &self,
        name: &str,
        signature: &NormalizedMethodSig,
    ) -> Option<usize> {
        if let Some(slot) = self
            .slots
            .iter()
            .rev()
            .find(|s| s.name == name && s.signature == *signature)
        {
            return Some(slot.slot_index);
        }

        self.slots
            .iter()
            .rev()
            .find(|s| {
                s.name == name
                    && s.signature.generic_param_count == signature.generic_param_count
                    && s.signature.params == signature.params
            })
            .map(|s| s.slot_index)
    }

    /// Replaces the target of an existing slot `slot_index` with `target`.
    pub(crate) fn override_slot(&mut self, slot_index: usize, target: VTableTarget) {
        if let Some(slot) = self.slots.get_mut(slot_index) {
            slot.target = target;
        }
    }
}
