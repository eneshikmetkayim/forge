//! Pure-safe deterministic fencing-token lease manager (`LeaseManager`)
//! preventing split-brain writes by stale lease holders.
//!
//! Every successful acquisition ([`LeaseManager::try_acquire`]) and renewal
//! ([`LeaseManager::renew`]) allocates a strictly monotonically increasing
//! `fencing_token` per resource. Even after a lease expires or is explicitly
//! released, the per-resource watermark is preserved so subsequent grants
//! ALWAYS receive a strictly higher token, allowing storage and downstream
//! coordinators to reject stale holders via [`LeaseManager::validate_token`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

/// Active ownership grant returned by [`LeaseManager::try_acquire`] and
/// [`LeaseManager::renew`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseGrant {
    /// Logical resource identifier covered by this lease.
    pub resource: String,
    /// Identifier of the current lease holder.
    pub holder: String,
    /// Strictly monotonic fencing token for this ownership epoch (`>= 1`).
    pub fencing_token: u64,
    /// Deterministic expiration timestamp in milliseconds (exclusive: valid
    /// while `now_ms < expires_at_ms`).
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone)]
struct ActiveLease {
    holder: String,
    fencing_token: u64,
    expires_at_ms: u64,
}

#[derive(Debug, Default)]
struct ResourceSlot {
    highest_token: u64,
    active: Option<ActiveLease>,
}

/// Thread-safe, pure-safe deterministic fencing-token lease manager.
///
/// Cloning a [`LeaseManager`] shares the underlying synchronized lease state.
#[derive(Debug, Clone, Default)]
pub struct LeaseManager {
    slots: Arc<Mutex<HashMap<String, ResourceSlot>>>,
}

impl LeaseManager {
    /// Creates an empty [`LeaseManager`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Attempts to acquire a lease on `resource` for `holder` with duration
    /// `ttl_ms` at deterministic clock timestamp `now_ms`.
    ///
    /// Returns `Some(LeaseGrant)` with a strictly greater `fencing_token` if
    /// no active lease exists or the previous lease has already expired
    /// (`now_ms >= expires_at_ms`).
    ///
    /// Returns `None` if `resource` or `holder` is empty/whitespace-only,
    /// `ttl_ms == 0`, an active lease is still held (`now_ms < expires_at_ms`),
    /// or the resource's fencing token counter has reached `u64::MAX`.
    pub fn try_acquire(
        &self,
        resource: &str,
        holder: &str,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Option<LeaseGrant> {
        if resource.trim().is_empty() || holder.trim().is_empty() || ttl_ms == 0 {
            return None;
        }

        let mut guard = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = guard.entry(resource.to_owned()).or_default();

        if let Some(active) = &slot.active
            && now_ms < active.expires_at_ms
        {
            return None;
        }

        let next_token = slot.highest_token.checked_add(1)?;
        let expires_at_ms = now_ms.saturating_add(ttl_ms);

        slot.highest_token = next_token;
        slot.active = Some(ActiveLease {
            holder: holder.to_owned(),
            fencing_token: next_token,
            expires_at_ms,
        });

        Some(LeaseGrant {
            resource: resource.to_owned(),
            holder: holder.to_owned(),
            fencing_token: next_token,
            expires_at_ms,
        })
    }

    /// Renews an active, non-expired lease on `resource` held by `holder`
    /// presenting the exact current `fencing_token`, extending its lease by
    /// `ttl_ms` from `now_ms` and issuing a strictly greater `fencing_token`.
    ///
    /// Returns `None` if `ttl_ms == 0`, no active lease exists, the lease has
    /// already expired (`now_ms >= expires_at_ms`), `holder` does not match,
    /// `fencing_token` is stale, or the token counter has reached `u64::MAX`.
    pub fn renew(
        &self,
        resource: &str,
        holder: &str,
        fencing_token: u64,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Option<LeaseGrant> {
        if ttl_ms == 0 {
            return None;
        }

        let mut guard = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = guard.get_mut(resource)?;
        let active = slot.active.as_ref()?;

        if now_ms >= active.expires_at_ms
            || active.holder != holder
            || active.fencing_token != fencing_token
        {
            return None;
        }

        let next_token = slot.highest_token.checked_add(1)?;
        let expires_at_ms = now_ms.saturating_add(ttl_ms);

        slot.highest_token = next_token;
        slot.active = Some(ActiveLease {
            holder: holder.to_owned(),
            fencing_token: next_token,
            expires_at_ms,
        });

        Some(LeaseGrant {
            resource: resource.to_owned(),
            holder: holder.to_owned(),
            fencing_token: next_token,
            expires_at_ms,
        })
    }

    /// Explicitly releases an active, non-expired lease on `resource` if and
    /// only if `holder` and `fencing_token` match the current owner.
    ///
    /// Preserves the per-resource `fencing_token` high-water mark so future
    /// acquisitions remain strictly monotonic.
    pub fn release(&self, resource: &str, holder: &str, fencing_token: u64, now_ms: u64) -> bool {
        let mut guard = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(slot) = guard.get_mut(resource) else {
            return false;
        };
        let Some(active) = &slot.active else {
            return false;
        };

        if now_ms >= active.expires_at_ms
            || active.holder != holder
            || active.fencing_token != fencing_token
        {
            return false;
        }

        slot.active = None;
        true
    }

    /// Validates whether `fencing_token` is the currently active, non-expired
    /// fencing token for `resource` at `now_ms`.
    pub fn validate_token(&self, resource: &str, fencing_token: u64, now_ms: u64) -> bool {
        let guard = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        guard.get(resource).is_some_and(|slot| {
            slot.active.as_ref().is_some_and(|active| {
                active.fencing_token == fencing_token && now_ms < active.expires_at_ms
            })
        })
    }

    /// Returns the currently active, non-expired [`LeaseGrant`] for `resource`
    /// at `now_ms`, if any.
    pub fn current_lease(&self, resource: &str, now_ms: u64) -> Option<LeaseGrant> {
        let guard = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = guard.get(resource)?;
        let active = slot.active.as_ref()?;
        if now_ms >= active.expires_at_ms {
            return None;
        }
        Some(LeaseGrant {
            resource: resource.to_owned(),
            holder: active.holder.clone(),
            fencing_token: active.fencing_token,
            expires_at_ms: active.expires_at_ms,
        })
    }

    /// Returns the highest fencing token ever issued for `resource` (`0` if
    /// `resource` has never been leased).
    pub fn highest_fencing_token(&self, resource: &str) -> u64 {
        let guard = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        guard.get(resource).map_or(0, |slot| slot.highest_token)
    }

    /// Clears expired active lease records at `now_ms` while preserving every
    /// resource's `highest_fencing_token` high-water mark. Returns the number
    /// of expired leases cleared.
    pub fn purge_expired(&self, now_ms: u64) -> usize {
        let mut guard = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let mut purged = 0_usize;
        for slot in guard.values_mut() {
            if slot
                .active
                .as_ref()
                .is_some_and(|active| now_ms >= active.expires_at_ms)
            {
                slot.active = None;
                purged += 1;
            }
        }
        purged
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_fencing_tokens_across_renew_release_and_expiry() {
        let mgr = LeaseManager::new();

        let Some(g1) = mgr.try_acquire("shard-0", "node-a", 1_000, 100) else {
            return;
        };
        assert_eq!(g1.fencing_token, 1);
        assert_eq!(g1.expires_at_ms, 1_100);
        assert!(mgr.validate_token("shard-0", 1, 500));

        // Contention while active is rejected.
        assert!(mgr.try_acquire("shard-0", "node-b", 1_000, 500).is_none());

        // Renewal advances fencing token strictly and invalidates previous token.
        let Some(g2) = mgr.renew("shard-0", "node-a", g1.fencing_token, 1_000, 900) else {
            return;
        };
        assert_eq!(g2.fencing_token, 2);
        assert_eq!(g2.expires_at_ms, 1_900);
        assert!(!mgr.validate_token("shard-0", g1.fencing_token, 900));
        assert!(mgr.validate_token("shard-0", g2.fencing_token, 900));

        // After expiry, node-b acquires token 3 and stale node-a token 2 is rejected.
        assert!(!mgr.validate_token("shard-0", g2.fencing_token, 1_900));
        let Some(g3) = mgr.try_acquire("shard-0", "node-b", 500, 1_900) else {
            return;
        };
        assert_eq!(g3.fencing_token, 3);
        assert!(mgr.validate_token("shard-0", 3, 2_000));
        assert!(!mgr.validate_token("shard-0", 2, 2_000));

        // Release preserves high-water mark so next acquisition gets token 4.
        assert!(mgr.release("shard-0", "node-b", 3, 2_000));
        assert!(!mgr.validate_token("shard-0", 3, 2_000));
        assert_eq!(mgr.highest_fencing_token("shard-0"), 3);
        let Some(g4) = mgr.try_acquire("shard-0", "node-c", 500, 2_000) else {
            return;
        };
        assert_eq!(g4.fencing_token, 4);
    }
}
