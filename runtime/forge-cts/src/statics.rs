//! Per-type static field storage and one-time `.cctor` (type initializer) state tracking.

use std::collections::HashMap;

use forge_foundation::{ForgeError, Result};
use forge_gc::{GcRef, ManagedValue, TypeId};

use crate::layout::FieldDescriptor;
use crate::table::{TypeDescriptor, TypeTable};
use forge_metadata::MetadataToken;

/// Initialization lifecycle state for a type's static constructor (`.cctor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CctorState {
    /// Static constructor has not yet started executing.
    Uninitialized,
    /// Static constructor is currently executing on the active call stack (prevents re-entry).
    Running,
    /// Static constructor has completed (or the type declares no `.cctor`).
    Initialized,
}

#[derive(Debug, Clone)]
struct TypeStaticEntry {
    fields: Vec<ManagedValue>,
    cctor_state: CctorState,
}

/// Per-type managed static field storage with precise GC root enumeration and `.cctor`
/// lifecycle tracking.
#[derive(Debug, Clone, Default)]
pub struct StaticStorage {
    entries: HashMap<TypeId, TypeStaticEntry>,
}

impl StaticStorage {
    /// Initializes zero/null static field storage for every type registered in `types`.
    pub fn from_type_table(types: &TypeTable) -> Self {
        let mut entries = HashMap::new();
        for desc in types.types() {
            let fields = desc.static_fields.iter().map(|f| f.default_value).collect();
            let cctor_state = if desc.cctor.is_some() {
                CctorState::Uninitialized
            } else {
                CctorState::Initialized
            };
            entries.insert(
                desc.id,
                TypeStaticEntry {
                    fields,
                    cctor_state,
                },
            );
        }
        Self { entries }
    }

    /// Returns the current [`CctorState`] for `type_id`.
    pub fn cctor_state(&self, type_id: TypeId) -> CctorState {
        self.entries
            .get(&type_id)
            .map_or(CctorState::Initialized, |entry| entry.cctor_state)
    }

    /// Ensures static storage and `.cctor` tracking exist for dynamically registered types
    /// (such as closed generic instantiations).
    pub fn ensure_type(&mut self, desc: &TypeDescriptor) {
        self.entries.entry(desc.id).or_insert_with(|| {
            let fields = desc.static_fields.iter().map(|f| f.default_value).collect();
            let cctor_state = if desc.cctor.is_some() {
                CctorState::Uninitialized
            } else {
                CctorState::Initialized
            };
            TypeStaticEntry {
                fields,
                cctor_state,
            }
        });
    }

    /// Returns `Some(cctor_token)` if `type_id` declares a `.cctor` that has not yet started
    /// executing, or `None` if no type initializer needs to run.
    pub fn needs_cctor(&self, types: &TypeTable, type_id: TypeId) -> Option<MetadataToken> {
        if self.cctor_state(type_id) != CctorState::Uninitialized {
            return None;
        }
        types.get(type_id).ok().and_then(|desc| desc.cctor)
    }

    /// Transitions `type_id`'s `.cctor` state to [`CctorState::Running`].
    pub fn mark_cctor_running(&mut self, type_id: TypeId) {
        if let Some(entry) = self.entries.get_mut(&type_id) {
            entry.cctor_state = CctorState::Running;
        }
    }

    /// Transitions `type_id`'s `.cctor` state to [`CctorState::Initialized`].
    pub fn mark_cctor_initialized(&mut self, type_id: TypeId) {
        if let Some(entry) = self.entries.get_mut(&type_id) {
            entry.cctor_state = CctorState::Initialized;
        }
    }

    /// Reads the current [`ManagedValue`] of static field `field`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `field` is
    /// not static or its owning type/slot is missing from storage.
    pub fn get_field(&self, field: &FieldDescriptor) -> Result<ManagedValue> {
        if !field.is_static {
            return Err(ForgeError::runtime(
                544,
                format!("field `{}` is not a static field", field.name),
            )
            .with_context(format!("token={}", field.token)));
        }
        let entry = self.entries.get(&field.owner_type_id).ok_or_else(|| {
            ForgeError::runtime(
                544,
                format!(
                    "static storage missing for type {} while reading `{}`",
                    field.owner_type_id, field.name
                ),
            )
        })?;
        entry.fields.get(field.slot_index).copied().ok_or_else(|| {
            ForgeError::runtime(
                544,
                format!(
                    "static field slot {} out of bounds for `{}` on {}",
                    field.slot_index, field.name, field.owner_type_id
                ),
            )
        })
    }

    /// Writes `value` into static field `field`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `field` is
    /// not static or its owning type/slot is missing from storage.
    pub fn set_field(&mut self, field: &FieldDescriptor, value: ManagedValue) -> Result<()> {
        if !field.is_static {
            return Err(ForgeError::runtime(
                544,
                format!("field `{}` is not a static field", field.name),
            )
            .with_context(format!("token={}", field.token)));
        }
        let entry = self.entries.get_mut(&field.owner_type_id).ok_or_else(|| {
            ForgeError::runtime(
                544,
                format!(
                    "static storage missing for type {} while writing `{}`",
                    field.owner_type_id, field.name
                ),
            )
        })?;
        let slot = entry.fields.get_mut(field.slot_index).ok_or_else(|| {
            ForgeError::runtime(
                544,
                format!(
                    "static field slot {} out of bounds for `{}` on {}",
                    field.slot_index, field.name, field.owner_type_id
                ),
            )
        })?;
        *slot = value;
        Ok(())
    }

    /// Reads the [`ManagedValue`] stored at `(owner_type_id, slot_index)`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the type
    /// or static field slot index is out of bounds.
    pub fn get_field_by_slot(
        &self,
        owner_type_id: TypeId,
        slot_index: usize,
    ) -> Result<ManagedValue> {
        let entry = self.entries.get(&owner_type_id).ok_or_else(|| {
            ForgeError::runtime(
                544,
                format!("static storage missing for type {owner_type_id}"),
            )
        })?;
        entry.fields.get(slot_index).copied().ok_or_else(|| {
            ForgeError::runtime(
                544,
                format!("static field slot {slot_index} out of bounds on {owner_type_id}"),
            )
        })
    }

    /// Writes `value` into the static field slot `(owner_type_id, slot_index)`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the type
    /// or static field slot index is out of bounds.
    pub fn set_field_by_slot(
        &mut self,
        owner_type_id: TypeId,
        slot_index: usize,
        value: ManagedValue,
    ) -> Result<()> {
        let entry = self.entries.get_mut(&owner_type_id).ok_or_else(|| {
            ForgeError::runtime(
                544,
                format!("static storage missing for type {owner_type_id}"),
            )
        })?;
        let slot = entry.fields.get_mut(slot_index).ok_or_else(|| {
            ForgeError::runtime(
                544,
                format!("static field slot {slot_index} out of bounds on {owner_type_id}"),
            )
        })?;
        *slot = value;
        Ok(())
    }

    /// Appends every live [`GcRef`] stored in any static field to `out` for precise GC root
    /// scanning.
    pub fn collect_roots(&self, out: &mut Vec<GcRef>) {
        for entry in self.entries.values() {
            for val in &entry.fields {
                if let ManagedValue::Object(r) = val {
                    out.push(*r);
                }
            }
        }
    }
}
