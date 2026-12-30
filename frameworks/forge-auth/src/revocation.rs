//! Thread-safe, capacity-bounded JWT ID (`jti`) revocation list with
//! deterministic expiry pruning and earliest-expiry eviction.
//!
//! [`TokenRevocationList`] bounds memory strictly to `max_entries`, evicting
//! the entry with the earliest expiration timestamp whenever a newly revoked
//! token would otherwise exceed capacity. Lookups are `O(1)` and eviction /
//! expiry pruning are `O(log N)` backed by a deterministic `BTreeSet` index.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, PoisonError, RwLock};

use forge_foundation::ForgeError;

use crate::{AuthError, ERR_AUTH_INVALID_REVOCATION_CONFIG};

/// Diagnostic metrics snapshot for [`TokenRevocationList`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RevocationStats {
    /// Current number of entries stored (including any not-yet-pruned expired entries).
    pub stored_entries: usize,
    /// Configured maximum capacity (`stored_entries <= max_entries` always holds).
    pub max_entries: usize,
    /// Total number of `revoke` calls accepted.
    pub total_revocations: u64,
    /// Total number of entries evicted to enforce `max_entries`.
    pub evicted_entries: u64,
    /// Total number of entries removed via [`TokenRevocationList::prune_expired`].
    pub pruned_entries: u64,
}

#[derive(Debug, Clone, Copy)]
struct RevocationEntry {
    expires_at_unix: u64,
    seq: u64,
}

#[derive(Debug)]
struct RevocationInner {
    max_entries: usize,
    next_seq: u64,
    entries: HashMap<String, RevocationEntry>,
    /// Ordered by `(expires_at_unix, seq, jti)` for deterministic earliest-expiry eviction.
    expiry_index: BTreeSet<(u64, u64, String)>,
    total_revocations: u64,
    evicted_entries: u64,
    pruned_entries: u64,
}

/// Thread-safe, capacity-bounded `jti` revocation list.
///
/// Cloning a [`TokenRevocationList`] shares the underlying synchronized state.
#[derive(Debug, Clone)]
pub struct TokenRevocationList {
    inner: Arc<RwLock<RevocationInner>>,
}

impl TokenRevocationList {
    /// Creates a new [`TokenRevocationList`] bounded to at most `max_entries`
    /// stored token IDs.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_REVOCATION_CONFIG`] if `max_entries == 0`.
    pub fn new(max_entries: usize) -> Result<Self, AuthError> {
        if max_entries == 0 {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_REVOCATION_CONFIG,
                "TokenRevocationList max_entries must be at least 1",
            ));
        }
        Ok(Self {
            inner: Arc::new(RwLock::new(RevocationInner {
                max_entries,
                next_seq: 0,
                entries: HashMap::new(),
                expiry_index: BTreeSet::new(),
                total_revocations: 0,
                evicted_entries: 0,
                pruned_entries: 0,
            })),
        })
    }

    /// Records `jti` as revoked until `expires_at_unix` (exclusive: active
    /// while `now_unix < expires_at_unix`).
    ///
    /// - If `jti` is already present, its expiration timestamp is extended to
    ///   `max(existing, expires_at_unix)`.
    /// - If inserting a new `jti` would exceed `max_entries`, the existing
    ///   entry with the earliest `expires_at_unix` (tie-broken by insertion
    ///   order) is evicted so memory remains strictly bounded.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_AUTH_INVALID_REVOCATION_CONFIG`] if `jti` is empty or
    /// whitespace-only.
    pub fn revoke(&self, jti: impl Into<String>, expires_at_unix: u64) -> Result<(), AuthError> {
        let jti = jti.into();
        if jti.trim().is_empty() {
            return Err(ForgeError::new(
                ERR_AUTH_INVALID_REVOCATION_CONFIG,
                "revoked jti must not be empty or whitespace-only",
            ));
        }

        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        guard.total_revocations = guard.total_revocations.saturating_add(1);

        if let Some(existing) = guard.entries.get(&jti).copied() {
            let updated_exp = existing.expires_at_unix.max(expires_at_unix);
            if updated_exp != existing.expires_at_unix {
                guard
                    .expiry_index
                    .remove(&(existing.expires_at_unix, existing.seq, jti.clone()));
                guard.entries.insert(
                    jti.clone(),
                    RevocationEntry {
                        expires_at_unix: updated_exp,
                        seq: existing.seq,
                    },
                );
                guard.expiry_index.insert((updated_exp, existing.seq, jti));
            }
            return Ok(());
        }

        while guard.entries.len() >= guard.max_entries {
            if let Some((_, _, evicted_jti)) = guard.expiry_index.pop_first() {
                guard.entries.remove(&evicted_jti);
                guard.evicted_entries = guard.evicted_entries.saturating_add(1);
            } else {
                break;
            }
        }

        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        guard.entries.insert(
            jti.clone(),
            RevocationEntry {
                expires_at_unix,
                seq,
            },
        );
        guard.expiry_index.insert((expires_at_unix, seq, jti));
        Ok(())
    }

    /// Returns `true` if `jti` is currently revoked at `now_unix`
    /// (`now_unix < expires_at_unix`).
    pub fn is_revoked(&self, jti: &str, now_unix: u64) -> bool {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .entries
            .get(jti)
            .is_some_and(|entry| now_unix < entry.expires_at_unix)
    }

    /// Removes all entries whose expiration timestamp is `<= now_unix` and
    /// returns the number of pruned entries.
    pub fn prune_expired(&self, now_unix: u64) -> usize {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let mut pruned = 0_usize;

        while let Some((exp, _, _)) = guard.expiry_index.first() {
            if *exp > now_unix {
                break;
            }
            if let Some((_, _, jti)) = guard.expiry_index.pop_first() {
                guard.entries.remove(&jti);
                pruned += 1;
            }
        }

        guard.pruned_entries = guard
            .pruned_entries
            .saturating_add(u64::try_from(pruned).unwrap_or(u64::MAX));
        pruned
    }

    /// Returns the number of entries currently stored.
    pub fn len(&self) -> usize {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.entries.len()
    }

    /// Returns `true` if no entries are currently stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the configured maximum capacity.
    pub fn capacity(&self) -> usize {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.max_entries
    }

    /// Returns a diagnostic [`RevocationStats`] snapshot.
    pub fn stats(&self) -> RevocationStats {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        RevocationStats {
            stored_entries: guard.entries.len(),
            max_entries: guard.max_entries,
            total_revocations: guard.total_revocations,
            evicted_entries: guard.evicted_entries,
            pruned_entries: guard.pruned_entries,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_expiry_pruning_and_earliest_expiry_eviction() -> Result<(), AuthError> {
        let list = TokenRevocationList::new(2)?;
        list.revoke("jti-soon", 1_050)?;
        list.revoke("jti-later", 2_000)?;
        assert!(list.is_revoked("jti-soon", 1_000));
        assert!(!list.is_revoked("jti-soon", 1_050));

        // Third entry evicts the earliest-expiring entry ("jti-soon").
        list.revoke("jti-mid", 1_500)?;
        assert_eq!(list.len(), 2);
        assert!(!list.is_revoked("jti-soon", 1_000));
        assert!(list.is_revoked("jti-mid", 1_000));
        assert!(list.is_revoked("jti-later", 1_000));

        let pruned = list.prune_expired(1_500);
        assert_eq!(pruned, 1);
        assert_eq!(list.len(), 1);
        assert!(!list.is_revoked("jti-mid", 1_500));
        assert!(list.is_revoked("jti-later", 1_500));
        Ok(())
    }

    #[test]
    fn rejects_zero_capacity_and_empty_jti() {
        assert!(matches!(
            TokenRevocationList::new(0),
            Err(err) if err.code() == ERR_AUTH_INVALID_REVOCATION_CONFIG
        ));
        if let Ok(list) = TokenRevocationList::new(4) {
            assert!(matches!(
                list.revoke("   ", 2_000),
                Err(err) if err.code() == ERR_AUTH_INVALID_REVOCATION_CONFIG
            ));
        }
    }
}
