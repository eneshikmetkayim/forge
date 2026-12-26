//! Pure-safe generational handle table for opaque FFI object ownership.

#![forbid(unsafe_code)]

use forge_foundation::{ForgeError, Result};

use crate::types::OpaqueHandle;
use crate::{ERR_INTEROP_CAPACITY_EXCEEDED, ERR_INTEROP_STALE_HANDLE};

#[derive(Debug)]
struct Slot<T> {
    /// Current valid generation for this slot (1-based; 0 means permanently retired).
    generation: u32,
    value: Option<T>,
}

/// Generational handle table mapping [`OpaqueHandle`] values to owned Rust values `T`.
///
/// Each allocated slot starts at generation `1`. When a handle is removed, its slot's
/// generation increments monotonically before the slot index is returned to the free list.
/// Any subsequent lookup or removal using an older handle (use-after-free or double-free),
/// [`OpaqueHandle::NULL`], or an out-of-bounds index deterministically fails with
/// [`ERR_INTEROP_STALE_HANDLE`].
#[derive(Debug)]
pub struct HandleTable<T> {
    slots: Vec<Slot<T>>,
    free_list: Vec<u32>,
    active_count: usize,
    max_capacity: Option<usize>,
}

impl<T> Default for HandleTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> HandleTable<T> {
    /// Creates an unbounded generational [`HandleTable`].
    pub const fn new() -> Self {
        Self {
            slots: Vec::new(),
            free_list: Vec::new(),
            active_count: 0,
            max_capacity: None,
        }
    }

    /// Creates a generational [`HandleTable`] enforcing a maximum active entry limit.
    pub const fn with_capacity_limit(max_entries: usize) -> Self {
        Self {
            slots: Vec::new(),
            free_list: Vec::new(),
            active_count: 0,
            max_capacity: Some(max_entries),
        }
    }

    /// Inserts `value` and returns a fresh non-null [`OpaqueHandle`].
    ///
    /// Freed slot indices are reused with a strictly greater generation counter.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INTEROP_CAPACITY_EXCEEDED`] if the table reached its configured
    /// `max_capacity` or exceeded `u32::MAX` addressable slots.
    pub fn insert(&mut self, value: T) -> Result<OpaqueHandle> {
        if let Some(limit) = self.max_capacity
            && self.active_count >= limit
        {
            return Err(ForgeError::new(
                ERR_INTEROP_CAPACITY_EXCEEDED,
                format!("handle table reached maximum capacity of {limit} active entries"),
            ));
        }

        if let Some(index) = self.free_list.pop() {
            let slot_idx = usize::try_from(index).map_err(|_| {
                ForgeError::new(ERR_INTEROP_CAPACITY_EXCEEDED, "handle index exceeds usize")
            })?;
            if let Some(slot) = self.slots.get_mut(slot_idx)
                && slot.generation > 0
                && slot.value.is_none()
            {
                slot.value = Some(value);
                self.active_count += 1;
                return Ok(OpaqueHandle::new(index, slot.generation));
            }
        }

        let index = u32::try_from(self.slots.len()).map_err(|_| {
            ForgeError::new(
                ERR_INTEROP_CAPACITY_EXCEEDED,
                "handle table exceeded maximum u32 slot address space",
            )
        })?;
        self.slots.push(Slot {
            generation: 1,
            value: Some(value),
        });
        self.active_count += 1;
        Ok(OpaqueHandle::new(index, 1))
    }

    /// Resolves `handle` to a shared reference `&T`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INTEROP_STALE_HANDLE`] if `handle` is null, out of bounds,
    /// stale (use-after-free), or refers to an empty slot.
    pub fn get(&self, handle: OpaqueHandle) -> Result<&T> {
        let slot = self.resolve_slot(handle)?;
        slot.value.as_ref().ok_or_else(|| {
            ForgeError::new(ERR_INTEROP_STALE_HANDLE, "handle refers to a freed slot").with_context(
                format!("index={}, generation={}", handle.index, handle.generation),
            )
        })
    }

    /// Resolves `handle` to a mutable reference `&mut T`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INTEROP_STALE_HANDLE`] if `handle` is null, out of bounds,
    /// stale (use-after-free), or refers to an empty slot.
    pub fn get_mut(&mut self, handle: OpaqueHandle) -> Result<&mut T> {
        let slot = self.resolve_slot_mut(handle)?;
        slot.value.as_mut().ok_or_else(|| {
            ForgeError::new(ERR_INTEROP_STALE_HANDLE, "handle refers to a freed slot").with_context(
                format!("index={}, generation={}", handle.index, handle.generation),
            )
        })
    }

    /// Removes and returns the value owned by `handle`, bumping the slot's generation.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_INTEROP_STALE_HANDLE`] if `handle` is null, out of bounds,
    /// already removed (double-free), or stale.
    pub fn remove(&mut self, handle: OpaqueHandle) -> Result<T> {
        let slot = self.resolve_slot_mut(handle)?;
        let value = slot.value.take().ok_or_else(|| {
            ForgeError::new(
                ERR_INTEROP_STALE_HANDLE,
                "handle was already removed (double-free detected)",
            )
            .with_context(format!(
                "index={}, generation={}",
                handle.index, handle.generation
            ))
        })?;

        let next_gen = slot.generation.checked_add(1);
        if let Some(next) = next_gen {
            slot.generation = next;
        } else {
            // Retire slot permanently once generation reaches u32::MAX so an older
            // generation can never wrap around and alias.
            slot.generation = 0;
        }

        self.active_count = self.active_count.saturating_sub(1);
        if next_gen.is_some() {
            self.free_list.push(handle.index);
        }
        Ok(value)
    }

    /// Returns `true` if `handle` currently resolves to a live value.
    pub fn contains(&self, handle: OpaqueHandle) -> bool {
        self.get(handle).is_ok()
    }

    /// Returns the number of currently active live handles.
    pub const fn len(&self) -> usize {
        self.active_count
    }

    /// Returns `true` when there are no active live handles.
    pub const fn is_empty(&self) -> bool {
        self.active_count == 0
    }

    /// Returns the total number of backing slots allocated (active + reusable + retired).
    pub const fn slot_count(&self) -> usize {
        self.slots.len()
    }

    fn resolve_slot(&self, handle: OpaqueHandle) -> Result<&Slot<T>> {
        if handle.is_null() {
            return Err(ForgeError::new(
                ERR_INTEROP_STALE_HANDLE,
                "null opaque handle cannot be dereferenced",
            ));
        }
        let slot_idx = usize::try_from(handle.index).map_err(|_| {
            ForgeError::new(
                ERR_INTEROP_STALE_HANDLE,
                "opaque handle index out of bounds",
            )
        })?;
        let slot = self.slots.get(slot_idx).ok_or_else(|| {
            ForgeError::new(
                ERR_INTEROP_STALE_HANDLE,
                "opaque handle index out of bounds",
            )
            .with_context(format!("index={}", handle.index))
        })?;
        if slot.generation != handle.generation {
            return Err(ForgeError::new(
                ERR_INTEROP_STALE_HANDLE,
                "stale opaque handle generation (use-after-free detected)",
            )
            .with_context(format!(
                "index={}, handle_gen={}, current_gen={}",
                handle.index, handle.generation, slot.generation
            )));
        }
        Ok(slot)
    }

    fn resolve_slot_mut(&mut self, handle: OpaqueHandle) -> Result<&mut Slot<T>> {
        if handle.is_null() {
            return Err(ForgeError::new(
                ERR_INTEROP_STALE_HANDLE,
                "null opaque handle cannot be dereferenced",
            ));
        }
        let slot_idx = usize::try_from(handle.index).map_err(|_| {
            ForgeError::new(
                ERR_INTEROP_STALE_HANDLE,
                "opaque handle index out of bounds",
            )
        })?;
        let slot = self.slots.get_mut(slot_idx).ok_or_else(|| {
            ForgeError::new(
                ERR_INTEROP_STALE_HANDLE,
                "opaque handle index out of bounds",
            )
            .with_context(format!("index={}", handle.index))
        })?;
        if slot.generation != handle.generation {
            return Err(ForgeError::new(
                ERR_INTEROP_STALE_HANDLE,
                "stale opaque handle generation (use-after-free detected)",
            )
            .with_context(format!(
                "index={}, handle_gen={}, current_gen={}",
                handle.index, handle.generation, slot.generation
            )));
        }
        Ok(slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ForgeStatusCode;

    #[test]
    fn insert_get_mutate_remove_and_slot_reuse_bumps_generation() -> Result<()> {
        let mut table = HandleTable::new();
        assert!(table.is_empty());

        let h1 = table.insert(String::from("alpha"))?;
        assert_eq!(h1, OpaqueHandle::new(0, 1));
        assert_eq!(table.len(), 1);
        assert_eq!(table.get(h1)?.as_str(), "alpha");

        table.get_mut(h1)?.push_str("-updated");
        assert_eq!(table.get(h1)?.as_str(), "alpha-updated");

        let removed = table.remove(h1)?;
        assert_eq!(removed, "alpha-updated");
        assert!(table.is_empty());

        // Use-after-free and double-free on h1 must fail cleanly with StaleHandle.
        let uaf = table.get(h1).err();
        assert!(uaf.is_some());
        if let Some(err) = uaf {
            assert_eq!(err.code(), ERR_INTEROP_STALE_HANDLE);
            assert_eq!(
                ForgeStatusCode::from_error(&err),
                ForgeStatusCode::StaleHandle
            );
        }

        let double_free = table.remove(h1).err();
        assert!(double_free.is_some());
        if let Some(err) = double_free {
            assert_eq!(err.code(), ERR_INTEROP_STALE_HANDLE);
        }

        // Re-inserting reuses slot 0 with generation 2; h1 stays stale.
        let h2 = table.insert(String::from("beta"))?;
        assert_eq!(h2, OpaqueHandle::new(0, 2));
        assert_eq!(table.slot_count(), 1);
        assert_eq!(table.get(h2)?.as_str(), "beta");
        assert!(!table.contains(h1));
        assert!(table.contains(h2));
        assert!(table.get(h1).is_err());
        assert!(table.remove(h1).is_err());
        Ok(())
    }

    #[test]
    fn rejects_null_out_of_bounds_and_capacity_limit() -> Result<()> {
        let mut table = HandleTable::with_capacity_limit(1);

        let null_err = table.get(OpaqueHandle::NULL).err();
        assert!(null_err.is_some());
        if let Some(err) = null_err {
            assert_eq!(err.code(), ERR_INTEROP_STALE_HANDLE);
        }

        let oob_err = table.get(OpaqueHandle::new(99, 1)).err();
        assert!(oob_err.is_some());
        if let Some(err) = oob_err {
            assert_eq!(err.code(), ERR_INTEROP_STALE_HANDLE);
        }

        let h1 = table.insert(42_u32)?;
        assert_eq!(*table.get(h1)?, 42);

        let cap_err = table.insert(43_u32).err();
        assert!(cap_err.is_some());
        if let Some(err) = cap_err {
            assert_eq!(err.code(), ERR_INTEROP_CAPACITY_EXCEEDED);
            assert_eq!(
                ForgeStatusCode::from_error(&err),
                ForgeStatusCode::CapacityExceeded
            );
        }
        Ok(())
    }
}
