//! Deterministic clock abstraction and bounded thread-safe TTL + LRU cache for **FORGE**.
//!
//! `forge-cache` sits in Layer 4 (`frameworks/`) of the FORGE dependency graph. It is
//! strictly `#![forbid(unsafe_code)]` and provides:
//!
//! - A deterministic monotonic time model ([`MonotonicTime`], [`Clock`], [`SystemClock`],
//!   and thread-safe controllable [`ManualClock`]) so expiration logic is tested with zero
//!   real-time sleeps.
//! - A bounded, thread-safe, O(1) LRU + TTL [`MemoryCache`] supporting default and
//!   per-entry expirations, lazy expiration on access, explicit [`MemoryCache::purge_expired`],
//!   tag-based atomic group invalidation ([`MemoryCache::insert_with_tags`],
//!   [`MemoryCache::invalidate_tag`]) with leak-free reverse index cleanup, cache-aside
//!   helpers ([`MemoryCache::get_or_insert_with`], [`MemoryCache::try_get_or_insert_with`]),
//!   and structured [`CacheStats`] counters.
//!
//! # Examples
//!
//! ```
//! use core::time::Duration;
//! use forge_cache::{CacheConfig, ManualClock, MemoryCache};
//!
//! let clock = ManualClock::new();
//! let config = CacheConfig::new(2).with_default_ttl(Duration::from_secs(10));
//! let cache = MemoryCache::with_clock(config, clock.clone())?;
//!
//! cache.insert("a", 1_u32);
//! cache.insert("b", 2_u32);
//! assert_eq!(cache.get(&"a"), Some(1));
//!
//! // Inserting "c" evicts "b" (least recently used because "a" was accessed).
//! cache.insert("c", 3_u32);
//! assert_eq!(cache.get(&"b"), None);
//! assert_eq!(cache.get(&"a"), Some(1));
//!
//! // Advancing deterministic clock expires entries without sleeping.
//! clock.advance(Duration::from_secs(10));
//! assert_eq!(cache.get(&"a"), None);
//! # Ok::<(), forge_foundation::ForgeError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod cache;
pub mod clock;
pub mod sharded;
pub mod singleflight;
pub mod snapshot;
pub mod write_behind;

use forge_foundation::{ErrorCode, ErrorDomain};

pub use cache::{CacheConfig, CacheStats, MemoryCache};
pub use clock::{Clock, ManualClock, MonotonicTime, SystemClock};
pub use sharded::{ShardedCache, ShardedCacheConfig, ShardedCacheStats, SwrResult};
pub use singleflight::{SingleflightGroup, SingleflightStats};
pub use snapshot::{SNAPSHOT_MAGIC, SNAPSHOT_VERSION, SnapshotCodec, SnapshotSummary, ieee_crc32};
pub use write_behind::{
    FlushBatchReport, WriteBehindBuffer, WriteBehindError, WriteBehindStats, WriteEnqueueOutcome,
};

/// Canonical alias for [`MemoryCache`] in FORGE applications.
pub type ForgeCache<K, V, C = SystemClock> = MemoryCache<K, V, C>;

/// Error code for invalid [`CacheConfig`] parameters (e.g., `max_entries == 0`).
pub const ERR_CACHE_INVALID_CONFIG: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 800);
/// Error code returned to coalesced [`SingleflightGroup`] waiters when the leader panics.
pub const ERR_CACHE_SINGLEFLIGHT_PANICKED: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 801);
/// Error code returned when a binary cache snapshot fails magic, version, bounds, or CRC32 verification.
pub const ERR_CACHE_SNAPSHOT_CORRUPT: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 802);
/// Error code returned when persisting or reading a cache snapshot file fails due to I/O.
pub const ERR_CACHE_SNAPSHOT_IO: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 803);
/// Error code returned when a [`WriteBehindBuffer`] rejects a new key due to backpressure.
pub const ERR_CACHE_WRITE_BEHIND_FULL: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 804);
