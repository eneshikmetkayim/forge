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

use forge_foundation::{ErrorCode, ErrorDomain};

pub use cache::{CacheConfig, CacheStats, MemoryCache};
pub use clock::{Clock, ManualClock, MonotonicTime, SystemClock};

/// Error code for invalid [`CacheConfig`] parameters (e.g., `max_entries == 0`).
pub const ERR_CACHE_INVALID_CONFIG: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 800);
