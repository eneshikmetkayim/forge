//! Phase 13 / P13-04 `forge-interop` C ABI, generational handle table, ABA-reuse, and
//! zero-unwind panic-trapping concurrency stress suite.
//!
//! Fast by default inside `cargo test --workspace` (`FORGE_STRESS_SCALE=1`), and scalable
//! via `FORGE_STRESS_SCALE=<N>` for deeper soak testing.

#![allow(unsafe_code)]

use std::error::Error;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, PoisonError};
use std::thread;

use forge_interop::{
    ERR_INTEROP_CAPACITY_EXCEEDED, ERR_INTEROP_STALE_HANDLE, FfiStringStore, ForgeByteSlice,
    ForgeFfiResult, ForgeOwnedBuffer, ForgeStatusCode, HandleTable, OpaqueHandle, catch_ffi_result,
    catch_ffi_unwind, forge_interop_buffer_free, forge_interop_store_create,
    forge_interop_store_destroy, forge_interop_store_insert_utf8, forge_interop_store_insert_utf16,
    forge_interop_store_read_utf8, forge_interop_store_read_utf16, forge_interop_store_remove,
    forge_interop_store_take_owned_utf8,
};

fn stress_scale() -> usize {
    std::env::var("FORGE_STRESS_SCALE")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map_or(1, |n| n.clamp(1, 50))
}

#[derive(Debug, Clone, Copy)]
struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    const fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        let bound_u64 = u64::try_from(bound).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % bound_u64).unwrap_or(0)
    }
}

/// Synchronized wrapper around an owned raw [`FfiStringStore`] pointer so multiple OS
/// threads can contend over the exact same C ABI entry points while upholding exclusive
/// access invariants at every `extern "C"` call.
struct SharedCAbiStore {
    raw: *mut FfiStringStore,
}

// SAFETY: Access to `raw` is serialized exclusively by the enclosing `Mutex<SharedCAbiStore>`
// across threads and destroyed exactly once in `Drop`.
unsafe impl Send for SharedCAbiStore {}

impl SharedCAbiStore {
    fn create() -> Option<Self> {
        let raw = forge_interop_store_create();
        if raw.is_null() {
            None
        } else {
            Some(Self { raw })
        }
    }
}

impl Drop for SharedCAbiStore {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` was created by `forge_interop_store_create` and is destroyed
            // exclusively once here when the last `Arc` drops.
            let status = unsafe { forge_interop_store_destroy(self.raw) };
            assert_eq!(status, ForgeStatusCode::Ok);
            self.raw = ptr::null_mut();
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn ffi_stress_01_multithreaded_generational_handle_aba_uaf_and_double_free() {
    let thread_count = 6usize;
    let iters_per_thread = 300 * stress_scale();
    let table = Arc::new(Mutex::new(HandleTable::<String>::with_capacity_limit(64)));
    let barrier = Arc::new(Barrier::new(thread_count));
    let uaf_rejections = Arc::new(AtomicUsize::new(0));
    let double_free_rejections = Arc::new(AtomicUsize::new(0));
    let aba_reuses_observed = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::with_capacity(thread_count);
    for tid in 0..thread_count {
        let table = Arc::clone(&table);
        let barrier = Arc::clone(&barrier);
        let uaf_count = Arc::clone(&uaf_rejections);
        let df_count = Arc::clone(&double_free_rejections);
        let aba_count = Arc::clone(&aba_reuses_observed);

        handles.push(thread::spawn(move || {
            let mut rng =
                XorShift64::new(0xFF10_0001_u64.wrapping_add(u64::try_from(tid).unwrap_or(0) * 97));
            let mut owned_live: Vec<(OpaqueHandle, String)> = Vec::new();
            let mut retired: Vec<OpaqueHandle> = Vec::new();

            barrier.wait();

            for iter in 0..iters_per_thread {
                let mut guard = table.lock().unwrap_or_else(PoisonError::into_inner);

                // Always reject NULL and out-of-bounds handles cleanly.
                let null_err = guard.get(OpaqueHandle::NULL).err();
                assert!(null_err.is_some_and(|e| e.code() == ERR_INTEROP_STALE_HANDLE));
                let oob_err = guard.get(OpaqueHandle::new(u32::MAX, 1)).err();
                assert!(oob_err.is_some_and(|e| e.code() == ERR_INTEROP_STALE_HANDLE));

                // Allocate a fresh entry when under our per-thread budget.
                if owned_live.len() < 8 {
                    let payload = format!("t{tid}:iter{iter}");
                    match guard.insert(payload.clone()) {
                        Ok(h) => {
                            if h.generation > 1 {
                                aba_count.fetch_add(1, Ordering::Relaxed);
                            }
                            assert_eq!(
                                guard.get(h).map(String::as_str).ok(),
                                Some(payload.as_str())
                            );
                            owned_live.push((h, payload));
                        }
                        Err(err) => {
                            assert_eq!(err.code(), ERR_INTEROP_CAPACITY_EXCEEDED);
                        }
                    }
                }

                // Resolve a live handle and mutate it safely.
                if !owned_live.is_empty() {
                    let idx = rng.next_usize(owned_live.len());
                    let (h, expected) = &mut owned_live[idx];
                    let got = guard.get(*h).map(String::as_str).ok();
                    assert_eq!(got, Some(expected.as_str()));
                    if let Ok(slot_str) = guard.get_mut(*h) {
                        slot_str.push('!');
                        expected.push('!');
                    }
                }

                // Free a handle and immediately hammer use-after-free & double-free.
                if owned_live.len() >= 4 || (iter % 3 == 0 && !owned_live.is_empty()) {
                    let idx = rng.next_usize(owned_live.len());
                    let (h, expected) = owned_live.swap_remove(idx);
                    let removed = guard.remove(h).ok();
                    assert_eq!(removed.as_deref(), Some(expected.as_str()));

                    if guard
                        .get(h)
                        .err()
                        .is_some_and(|e| e.code() == ERR_INTEROP_STALE_HANDLE)
                    {
                        uaf_count.fetch_add(1, Ordering::Relaxed);
                    } else {
                        assert!(guard.get(h).is_err(), "UAF must fail");
                    }

                    if guard
                        .remove(h)
                        .err()
                        .is_some_and(|e| e.code() == ERR_INTEROP_STALE_HANDLE)
                    {
                        df_count.fetch_add(1, Ordering::Relaxed);
                    } else {
                        assert!(guard.remove(h).is_err(), "double-free must fail");
                    }

                    retired.push(h);
                    if retired.len() > 32 {
                        let _ = retired.swap_remove(0);
                    }
                }

                // Re-probe a previously retired handle (which may now have its slot reused at
                // a higher generation: classic ABA probe!) — MUST still return StaleHandle.
                if !retired.is_empty() {
                    let old_h = retired[rng.next_usize(retired.len())];
                    let stale_get = guard.get(old_h).err();
                    assert!(
                        stale_get.is_some_and(|e| e.code() == ERR_INTEROP_STALE_HANDLE),
                        "retired handle {old_h:?} must remain stale even after ABA slot reuse"
                    );
                    let stale_rm = guard.remove(old_h).err();
                    assert!(stale_rm.is_some_and(|e| e.code() == ERR_INTEROP_STALE_HANDLE));
                }
            }

            // Cleanly release all remaining owned live handles.
            let mut guard = table.lock().unwrap_or_else(PoisonError::into_inner);
            for (h, expected) in owned_live {
                assert_eq!(guard.remove(h).ok().as_deref(), Some(expected.as_str()));
            }
        }));
    }

    for handle in handles {
        assert!(handle.join().is_ok(), "handle table stress worker panicked");
    }

    let final_guard = table.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(
        final_guard.is_empty(),
        "expected 0 leaked handles after stress run, found {}",
        final_guard.len()
    );
    assert!(final_guard.slot_count() <= 64);
    assert!(uaf_rejections.load(Ordering::Relaxed) >= thread_count * 100);
    assert!(double_free_rejections.load(Ordering::Relaxed) >= thread_count * 100);
    assert!(
        aba_reuses_observed.load(Ordering::Relaxed) > 0,
        "expected generational slot reuse (ABA defense) to trigger"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn ffi_stress_02_multithreaded_extern_c_store_utf8_utf16_and_owned_buffers()
-> Result<(), Box<dyn Error>> {
    let thread_count = 4usize;
    let iters_per_thread = 150 * stress_scale();
    let shared_store =
        SharedCAbiStore::create().ok_or("forge_interop_store_create returned null")?;
    let store = Arc::new(Mutex::new(shared_store));
    let barrier = Arc::new(Barrier::new(thread_count));

    let mut workers = Vec::with_capacity(thread_count);
    for tid in 0..thread_count {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);

        workers.push(thread::spawn(move || {
            let mut retired: Vec<OpaqueHandle> = Vec::new();
            barrier.wait();

            for iter in 0..iters_per_thread {
                let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                let raw = guard.raw;

                // 1. Adversarial invalid UTF-8 & unpaired UTF-16 surrogates MUST fail cleanly.
                let mut bogus_handle = OpaqueHandle::NULL;
                let bad_utf8 = [0xFFu8, 0xFE, 0xC3, 0x28];
                // SAFETY: `raw` is exclusively locked, `bad_utf8` and `bogus_handle` are valid.
                let st_bad8 = unsafe {
                    forge_interop_store_insert_utf8(
                        raw,
                        ForgeByteSlice::from_slice(&bad_utf8),
                        &raw mut bogus_handle,
                    )
                };
                assert_eq!(st_bad8, ForgeStatusCode::InvalidUtf8);

                let bad_utf16 = [0xD800u16, 0x0041];
                // SAFETY: `raw` is exclusively locked, `bad_utf16` and `bogus_handle` are valid.
                let st_bad16 = unsafe {
                    forge_interop_store_insert_utf16(
                        raw,
                        bad_utf16.as_ptr(),
                        bad_utf16.len(),
                        &raw mut bogus_handle,
                    )
                };
                assert_eq!(st_bad16, ForgeStatusCode::InvalidUtf16);

                // 2. Valid UTF-8 insert -> BufferTooSmall probe -> exact read -> take owned -> free.
                let msg = format!("forge-ffi-t{tid}-i{iter}-✓");
                let mut h8 = OpaqueHandle::NULL;
                // SAFETY: `raw` is exclusively locked; `msg` and `h8` are valid pointers.
                let ins8 = unsafe {
                    forge_interop_store_insert_utf8(
                        raw,
                        ForgeByteSlice::from_slice(msg.as_bytes()),
                        &raw mut h8,
                    )
                };
                assert_eq!(ins8, ForgeStatusCode::Ok);
                assert!(!h8.is_null());

                let mut tiny = [0u8; 3];
                // SAFETY: `raw` is locked; `tiny` is valid writable storage.
                let small_res = unsafe {
                    forge_interop_store_read_utf8(
                        raw.cast_const(),
                        h8,
                        tiny.as_mut_ptr(),
                        tiny.len(),
                    )
                };
                assert_eq!(small_res.status, ForgeStatusCode::BufferTooSmall);
                assert_eq!(small_res.detail_len, msg.len());

                let mut exact = vec![0u8; small_res.detail_len];
                // SAFETY: `raw` is locked; `exact` has required length.
                let ok_res = unsafe {
                    forge_interop_store_read_utf8(
                        raw.cast_const(),
                        h8,
                        exact.as_mut_ptr(),
                        exact.len(),
                    )
                };
                assert_eq!(ok_res, ForgeFfiResult::ok(msg.len()));
                assert_eq!(exact.as_slice(), msg.as_bytes());

                let mut owned = ForgeOwnedBuffer::EMPTY;
                // SAFETY: `raw` is locked; `owned` is valid writable storage.
                let take_st =
                    unsafe { forge_interop_store_take_owned_utf8(raw, h8, &raw mut owned) };
                assert_eq!(take_st, ForgeStatusCode::Ok);
                assert_eq!(owned.len, msg.len());
                // SAFETY: `owned` was produced by `forge_interop_store_take_owned_utf8`.
                assert_eq!(
                    unsafe { forge_interop_buffer_free(owned) },
                    ForgeStatusCode::Ok
                );

                // Stale UAF & double-remove via C ABI must return StaleHandle.
                // SAFETY: `raw` is locked; `exact` is valid.
                let stale_read = unsafe {
                    forge_interop_store_read_utf8(
                        raw.cast_const(),
                        h8,
                        exact.as_mut_ptr(),
                        exact.len(),
                    )
                };
                assert_eq!(stale_read.status, ForgeStatusCode::StaleHandle);
                // SAFETY: `raw` is locked.
                assert_eq!(
                    unsafe { forge_interop_store_remove(raw, h8) },
                    ForgeStatusCode::StaleHandle
                );

                // 3. Valid UTF-16 insert -> read -> remove.
                let wide: Vec<u16> = format!("W16-{tid}-{iter}-🔥").encode_utf16().collect();
                let mut h16 = OpaqueHandle::NULL;
                // SAFETY: `raw` is locked; `wide` and `h16` are valid aligned pointers.
                let ins16 = unsafe {
                    forge_interop_store_insert_utf16(raw, wide.as_ptr(), wide.len(), &raw mut h16)
                };
                assert_eq!(ins16, ForgeStatusCode::Ok);

                let mut out16 = vec![0u16; wide.len()];
                // SAFETY: `raw` is locked; `out16` is valid aligned buffer.
                let read16 = unsafe {
                    forge_interop_store_read_utf16(
                        raw.cast_const(),
                        h16,
                        out16.as_mut_ptr(),
                        out16.len(),
                    )
                };
                assert_eq!(read16, ForgeFfiResult::ok(wide.len()));
                assert_eq!(out16, wide);

                // SAFETY: `raw` is locked.
                assert_eq!(
                    unsafe { forge_interop_store_remove(raw, h16) },
                    ForgeStatusCode::Ok
                );

                // Re-probe older retired handles under ABA reuse.
                for &old_h in &retired {
                    // SAFETY: `raw` is locked.
                    assert_eq!(
                        unsafe { forge_interop_store_remove(raw, old_h) },
                        ForgeStatusCode::StaleHandle
                    );
                }
                retired.push(h8);
                retired.push(h16);
                if retired.len() > 16 {
                    retired.drain(0..2);
                }
            }
        }));
    }

    for worker in workers {
        assert!(worker.join().is_ok(), "C ABI store stress worker panicked");
    }

    // Confirm zero live entries remain before Drop destroys the store.
    {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: `guard.raw` is non-null, locked exclusively, and alive.
        let store_ref = unsafe { &*guard.raw };
        assert!(
            store_ref.is_empty(),
            "expected 0 leaked FfiStringStore handles, found {}",
            store_ref.len()
        );
    }
    Ok(())
}

#[test]
fn ffi_stress_03_concurrent_extern_c_panic_trapped_boundary_never_unwinds() {
    extern "C" fn panicking_status_entry(mode: u32) -> ForgeStatusCode {
        catch_ffi_unwind(|| {
            assert!(
                !mode.is_multiple_of(2),
                "simulated Rust panic across extern \"C\" (mode={mode})"
            );
            ForgeStatusCode::Ok
        })
    }

    extern "C" fn panicking_result_entry(mode: u32) -> ForgeFfiResult {
        catch_ffi_result(|| {
            assert!(
                !mode.is_multiple_of(2),
                "simulated ForgeFfiResult panic across extern \"C\" (mode={mode})"
            );
            ForgeFfiResult::ok(usize::try_from(mode).unwrap_or(0))
        })
    }

    let thread_count = 4usize;
    let iters = 40 * stress_scale();
    let barrier = Arc::new(Barrier::new(thread_count));
    let mut workers = Vec::with_capacity(thread_count);

    for tid in 0..thread_count {
        let barrier = Arc::clone(&barrier);
        workers.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..iters {
                let mode = u32::try_from(tid * 1000 + i).unwrap_or(0);
                let st = panicking_status_entry(mode);
                let res = panicking_result_entry(mode);
                if mode.is_multiple_of(2) {
                    assert_eq!(st, ForgeStatusCode::PanicTrapped);
                    assert_eq!(res, ForgeFfiResult::err(ForgeStatusCode::PanicTrapped));
                } else {
                    assert_eq!(st, ForgeStatusCode::Ok);
                    assert_eq!(res, ForgeFfiResult::ok(usize::try_from(mode).unwrap_or(0)));
                }
            }
        }));
    }

    for worker in workers {
        assert!(worker.join().is_ok(), "panic-trapping FFI worker panicked");
    }
}
