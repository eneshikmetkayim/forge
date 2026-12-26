# FORGE Workspace Security & `unsafe` Code Audit

> **Audit Date:** 2026-12-26 (Phase 12A)  
> **Audit Method:** 100% programmatic Rust source scan via `forge-pack::audit::audit_workspace` (comment- and string-literal-aware tokenizer enforced in CI by `tools/forge-pack/tests/pack_integration.rs::workspace_unsafe_boundary_audit_passes`).  
> **Scope:** All **43 workspace crates** (`187` `.rs` files) across `crates/`, `platforms/`, `runtime/`, `frameworks/`, `desktop/`, `tools/`, `benchmarks/`, `tests/`, and `examples/`.

## 1. Executive Summary

| Metric | Verified Result |
|---|---:|
| **Total Workspace Crates Audited** | **43** |
| **Crates Enforcing `#![forbid(unsafe_code)]`** | **40 / 43** (`93.0%`) |
| **Crates Permitted Audited `unsafe` Boundaries** | **3 / 43** (`crates/forge-interop`, `platforms/forge-win32`, `runtime/forge-jit`) |
| **Total `.rs` Source Files Scanned** | **187** |
| **Unapproved `unsafe` Sites Outside Allowlist** | **0** |
| **Audited Non-Test `src/` `unsafe` Sites (Allowlisted Crates)** | **224** (`88` in `forge-interop`, `105` in `forge-win32`, `31` in `forge-jit`) |
| **Audited Sites With Documented `// SAFETY:` or `# Safety` Invariants** | **224 / 224** (`100%`) |
| **Workspace Policy Violations** | **0** |

### Findings Fixed During This Audit

The programmatic scan flagged 3 `unsafe` items in `crates/forge-interop` that previously lacked an adjacent `// SAFETY:` or `# Safety` annotation, all remediated in Phase 12A:
1. `crates/forge-interop/src/boundary.rs:75` — Added `// SAFETY:` documenting unique exported C ABI symbol `forge_interop_store_create` above `#[unsafe(no_mangle)]`.
2. `crates/forge-interop/src/pinvoke.rs:26` — Added `// SAFETY:` documenting Win64 `kernel32.dll` ABI signature parity above `unsafe extern "system"`.
3. `crates/forge-interop/src/pinvoke.rs:564` — Added `// SAFETY:` documenting the non-Windows fallback `unsafe fn invoke_win64_raw` stub.

---

## 2. Crate-by-Crate `unsafe` Boundary Verification Table

Every crate outside the 3-crate allowlist (`crates/forge-interop`, `platforms/forge-win32`, `runtime/forge-jit`) declares `#![forbid(unsafe_code)]` in its crate root(s) and has been verified to contain **0** `unsafe` tokens across both `src/` and `tests/`.

| Layer | Crate | `#![forbid(unsafe_code)]` | Allowlisted | Non-Test `src/` `unsafe` Sites | Notes |
|---|---|---:|---:|---:|---|
| Layer 1 (`crates/`) | `crates/forge-config` | Yes | No | `0` | Pure safe Rust configuration loader |
| Layer 1 (`crates/`) | `crates/forge-foundation` | Yes | No | `0` | Shared error & contract primitives |
| Layer 1 (`crates/`) | `crates/forge-interop` | No | **Yes** | **`88`** | C ABI marshaling, `extern "C"` handle store, Win64 P/Invoke (`abi.rs`, `boundary.rs`, `pinvoke.rs`) |
| Layer 1 (`crates/`) | `crates/forge-logging` | Yes | No | `0` | Structured `tracing` logging |
| Layer 1 (`crates/`) | `crates/forge-security` | Yes | No | `0` | Audited RustCrypto `zeroize`/`subtle`/`sha2`/`hmac` |
| Layer 1 (`crates/`) | `crates/forge-telemetry` | Yes | No | `0` | OpenTelemetry traces & metrics |
| Layer 2 (`platforms/`) | `platforms/forge-win32` | No | **Yes** | **`105`** | Isolated `windows-rs` (`0.101.x`) Win32, Direct2D, DirectWrite, UIA, W^X & SEH FFI |
| Layer 2 (`platforms/`) | `platforms/forge-windows` | Yes | No | `0` | Safe high-level Windows 11 window & W^X wrapper |
| Layer 3 (`runtime/`) | `runtime/forge-cil` | Yes | No | `0` | Pure safe CIL instruction decoder |
| Layer 3 (`runtime/`) | `runtime/forge-clr` | Yes | No | `0` | Safe `ForgeClrRuntime` execution facade |
| Layer 3 (`runtime/`) | `runtime/forge-corelib` | Yes | No | `0` | Safe CoreLib / BCL intrinsics & `Task<T>` |
| Layer 3 (`runtime/`) | `runtime/forge-cts` | Yes | No | `0` | Safe CTS loader, VTables, interfaces, generics |
| Layer 3 (`runtime/`) | `runtime/forge-eh` | Yes | No | `0` | Safe two-pass managed EH state machine |
| Layer 3 (`runtime/`) | `runtime/forge-gc` | Yes | No | `0` | Safe non-moving generational mark-sweep GC |
| Layer 3 (`runtime/`) | `runtime/forge-interpreter` | Yes | No | `0` | Safe Tier 0 CIL interpreter & async state machines |
| Layer 3 (`runtime/`) | `runtime/forge-ir` | Yes | No | `0` | Safe SSA/CFG IR and CIL-to-IR lowering |
| Layer 3 (`runtime/`) | `runtime/forge-jit` | No | **Yes** | **`31`** | Isolated strictly in `src/trampoline.rs`; encoder (`x64.rs`), `unwind.rs`, `compiler.rs`, `engine.rs`, `tiered.rs` inherit `deny(unsafe_code)` |
| Layer 3 (`runtime/`) | `runtime/forge-metadata` | Yes | No | `0` | Safe `#~`/`#-` metadata tables & heaps |
| Layer 3 (`runtime/`) | `runtime/forge-pe` | Yes | No | `0` | Safe PE32/PE32+ & `BSJB` parser |
| Layer 3 (`runtime/`) | `runtime/forge-threading` | Yes | No | `0` | Safe re-entrant `MonitorTable` |
| Layer 4 (`frameworks/`) | `frameworks/forge-auth` | Yes | No | `0` | Safe HS256 JWT & RBAC middleware |
| Layer 4 (`frameworks/`) | `frameworks/forge-cache` | Yes | No | `0` | Safe deterministic TTL/LRU `MemoryCache` |
| Layer 4 (`frameworks/`) | `frameworks/forge-data` | Yes | No | `0` | Safe parameterized query builder, migrations & store |
| Layer 4 (`frameworks/`) | `frameworks/forge-di` | Yes | No | `0` | Safe typed DI container |
| Layer 4 (`frameworks/`) | `frameworks/forge-hosting` | Yes | No | `0` | Safe async host lifecycle |
| Layer 4 (`frameworks/`) | `frameworks/forge-http` | Yes | No | `0` | Safe HTTP/1.1 & HTTP/2 client/server |
| Layer 4 (`frameworks/`) | `frameworks/forge-openapi` | Yes | No | `0` | Safe OpenAPI 3.1.0 schema builder |
| Layer 4 (`frameworks/`) | `frameworks/forge-resilience` | Yes | No | `0` | Safe Retry, Circuit Breaker, Timeout |
| Layer 4 (`frameworks/`) | `frameworks/forge-web` | Yes | No | `0` | Safe web router & middleware |
| Layer 5 (`desktop/`) | `desktop/forge-ui-accessibility` | Yes | No | `0` | Safe UIA accessibility tree & session |
| Layer 5 (`desktop/`) | `desktop/forge-ui-core` | Yes | No | `0` | Safe scene graph, animations, virtualized scroll |
| Layer 5 (`desktop/`) | `desktop/forge-ui-d2d` | Yes | No | `0` | Safe Direct2D/DirectWrite display-list renderer |
| Layer 5 (`desktop/`) | `desktop/forge-ui-fluent` | Yes | No | `0` | Safe Fluent 2 tokens & widgets |
| Layer 6 (`tools/`) | `tools/forge-cli` | Yes | No | `0` | Unified `forge` CLI & SDK |
| Layer 6 (`tools/`) | `tools/forge-inspect` | Yes | No | `0` | Standalone PE/CIL inspector CLI |
| Layer 6 (`tools/`) | `tools/forge-pack` | Yes | No | `0` | Deterministic ZIP bundler, MSIX manifest & `unsafe` auditor |
| Layer 6 (`tools/`) | `tools/forge-run` | Yes | No | `0` | Standalone `ForgeCLR` runner CLI |
| Layer 6 (`benchmarks/`) | `benchmarks/forge-bench` | Yes | No | `0` | Reproducible Tier 0 vs Tier 1 JIT benchmarks |
| Layer 6 (`tests/`) | `tests/differential` | Yes | No | `0` | `.NET 10` differential & adversarial fuzz suite |
| Layer 6 (`examples/`) | `examples/fluent-gallery` | Yes | No | `0` | Fluent 2 interactive desktop gallery |
| Layer 6 (`examples/`) | `examples/native-service` | Yes | No | `0` | Hosted background service example |
| Layer 6 (`examples/`) | `examples/native-web` | Yes | No | `0` | Web + HS256 auth + OpenAPI 3.1.0 example |
| Layer 6 (`examples/`) | `examples/native-window` | Yes | No | `0` | Native Windows 11 Direct2D window example |

---

## 3. Complete Itemized Inventory of All 224 Audited `src/` `unsafe` Sites

### 3.1 `crates/forge-interop` (88 sites across 3 files)

#### `crates/forge-interop/src/abi.rs` (14 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `crates/forge-interop/src/abi.rs:59` | `unsafe fn` | `free_owned_buffer`: `# Safety` requires `(ptr, len, cap)` from `into_owned_buffer` freed once |
| `crates/forge-interop/src/abi.rs:72` | `unsafe block` | `Vec::from_raw_parts` reclaiming owned byte buffer after null and `len <= cap` validation |
| `crates/forge-interop/src/abi.rs:103` | `unsafe fn` | `free_owned_utf16_buffer`: `# Safety` requires `(ptr, len, cap)` from `into_owned_utf16_buffer` freed once |
| `crates/forge-interop/src/abi.rs:116` | `unsafe block` | `Vec::from_raw_parts` reclaiming owned `u16` buffer after null, `len <= cap`, and 2-byte alignment checks |
| `crates/forge-interop/src/abi.rs:134` | `unsafe fn` | `read_byte_slice`: `# Safety` requires valid readable initialized byte range for `'a` |
| `crates/forge-interop/src/abi.rs:152` | `unsafe block` | `slice::from_raw_parts` after non-null and `len <= isize::MAX` validation |
| `crates/forge-interop/src/abi.rs:166` | `unsafe fn` | `read_utf8_slice`: `# Safety` forwards `read_byte_slice` preconditions |
| `crates/forge-interop/src/abi.rs:168` | `unsafe block` | Delegates to `read_byte_slice` prior to UTF-8 validation |
| `crates/forge-interop/src/abi.rs:192` | `unsafe fn` | `read_utf16_slice`: `# Safety` requires valid readable `u16` slice for call duration |
| `crates/forge-interop/src/abi.rs:222` | `unsafe block` | `slice::from_raw_parts` after non-null, 2-byte alignment, and `len * 2 <= isize::MAX` checks |
| `crates/forge-interop/src/abi.rs:245` | `unsafe fn` | `write_utf8_into_caller_buffer`: `# Safety` requires `out_cap` non-overlapping writable bytes |
| `crates/forge-interop/src/abi.rs:264` | `unsafe block` | `ptr::copy_nonoverlapping` after non-null and `out_cap >= bytes.len()` validation |
| `crates/forge-interop/src/abi.rs:284` | `unsafe fn` | `write_utf16_into_caller_buffer`: `# Safety` requires aligned writable `u16` buffer |
| `crates/forge-interop/src/abi.rs:306` | `unsafe block` | `ptr::copy_nonoverlapping` after non-null, 2-byte alignment, and `out_cap >= units.len()` checks |

#### `crates/forge-interop/src/boundary.rs` (35 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `crates/forge-interop/src/boundary.rs:75` | `#[unsafe(no_mangle)]` | Exports unique C ABI symbol `forge_interop_store_create` wrapped in `catch_unwind` |
| `crates/forge-interop/src/boundary.rs:89` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_store_destroy` |
| `crates/forge-interop/src/boundary.rs:90` | `unsafe extern "C" fn` | `forge_interop_store_destroy`: `# Safety` requires valid exclusive pointer from `store_create` |
| `crates/forge-interop/src/boundary.rs:99` | `unsafe block` | `Box::from_raw(store)` inside `catch_ffi_unwind` after null check |
| `crates/forge-interop/src/boundary.rs:113` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_store_insert_utf8` |
| `crates/forge-interop/src/boundary.rs:114` | `unsafe extern "C" fn` | `forge_interop_store_insert_utf8`: `# Safety` requires valid store, `out_handle`, and `input` |
| `crates/forge-interop/src/boundary.rs:124` | `unsafe block` | `read_utf8_slice(input)` inside `catch_ffi_unwind` |
| `crates/forge-interop/src/boundary.rs:129` | `unsafe block` | Dereference exclusive `&mut *store` after null check |
| `crates/forge-interop/src/boundary.rs:133` | `unsafe block` | `out_handle.write(handle)` to validated non-null output slot |
| `crates/forge-interop/src/boundary.rs:151` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_store_insert_utf16` |
| `crates/forge-interop/src/boundary.rs:152` | `unsafe extern "C" fn` | `forge_interop_store_insert_utf16`: `# Safety` requires valid store, `out_handle`, and UTF-16 slice |
| `crates/forge-interop/src/boundary.rs:163` | `unsafe block` | `read_utf16_slice(ptr, len)` inside `catch_ffi_unwind` |
| `crates/forge-interop/src/boundary.rs:168` | `unsafe block` | Dereference exclusive `&mut *store` after null check |
| `crates/forge-interop/src/boundary.rs:172` | `unsafe block` | `out_handle.write(handle)` to validated non-null output slot |
| `crates/forge-interop/src/boundary.rs:191` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_store_read_utf8` |
| `crates/forge-interop/src/boundary.rs:192` | `unsafe extern "C" fn` | `forge_interop_store_read_utf8`: `# Safety` requires valid shared store and output buffer |
| `crates/forge-interop/src/boundary.rs:203` | `unsafe block` | Dereference shared `&*store` after null check |
| `crates/forge-interop/src/boundary.rs:207` | `unsafe block` | `write_utf8_into_caller_buffer` inside `catch_ffi_result` |
| `crates/forge-interop/src/boundary.rs:221` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_store_read_utf16` |
| `crates/forge-interop/src/boundary.rs:222` | `unsafe extern "C" fn` | `forge_interop_store_read_utf16`: `# Safety` requires valid shared store and `u16` output buffer |
| `crates/forge-interop/src/boundary.rs:233` | `unsafe block` | Dereference shared `&*store` after null check |
| `crates/forge-interop/src/boundary.rs:237` | `unsafe block` | `write_utf16_into_caller_buffer` inside `catch_ffi_result` |
| `crates/forge-interop/src/boundary.rs:251` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_store_take_owned_utf8` |
| `crates/forge-interop/src/boundary.rs:252` | `unsafe extern "C" fn` | `forge_interop_store_take_owned_utf8`: `# Safety` requires valid exclusive store and `out_buf` |
| `crates/forge-interop/src/boundary.rs:262` | `unsafe block` | Dereference exclusive `&mut *store` after null check |
| `crates/forge-interop/src/boundary.rs:267` | `unsafe block` | `out_buf.write(owned)` transferring owned buffer descriptor |
| `crates/forge-interop/src/boundary.rs:282` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_store_remove` |
| `crates/forge-interop/src/boundary.rs:283` | `unsafe extern "C" fn` | `forge_interop_store_remove`: `# Safety` requires valid exclusive store pointer |
| `crates/forge-interop/src/boundary.rs:292` | `unsafe block` | Dereference exclusive `&mut *store` after null check |
| `crates/forge-interop/src/boundary.rs:305` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_buffer_free` |
| `crates/forge-interop/src/boundary.rs:306` | `unsafe extern "C" fn` | `forge_interop_buffer_free`: `# Safety` forwards `free_owned_buffer` ownership rules |
| `crates/forge-interop/src/boundary.rs:309` | `unsafe block` | Delegates to `free_owned_buffer` inside `catch_ffi_unwind` |
| `crates/forge-interop/src/boundary.rs:318` | `#[unsafe(no_mangle)]` | Exports C ABI symbol `forge_interop_utf16_buffer_free` |
| `crates/forge-interop/src/boundary.rs:319` | `unsafe extern "C" fn` | `forge_interop_utf16_buffer_free`: `# Safety` forwards `free_owned_utf16_buffer` ownership rules |
| `crates/forge-interop/src/boundary.rs:324` | `unsafe block` | Delegates to `free_owned_utf16_buffer` inside `catch_ffi_unwind` |

#### `crates/forge-interop/src/pinvoke.rs` (39 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `crates/forge-interop/src/pinvoke.rs:26` | `unsafe extern "system"` | Declares Win64 `kernel32.dll` imports (`LoadLibraryW`, `GetProcAddress`, `FreeLibrary`, `GetLastError`) |
| `crates/forge-interop/src/pinvoke.rs:214` | `unsafe block` | `LoadLibraryW` with live NUL-terminated UTF-16LE buffer; null checked |
| `crates/forge-interop/src/pinvoke.rs:218` | `unsafe block` | `GetLastError` reading thread-local Win32 error code |
| `crates/forge-interop/src/pinvoke.rs:287` | `unsafe block` | `GetProcAddress` with owned `HMODULE` and NUL-terminated symbol bytes |
| `crates/forge-interop/src/pinvoke.rs:292` | `unsafe block` | `GetLastError` capturing symbol resolution error code |
| `crates/forge-interop/src/pinvoke.rs:317` | `unsafe block` | `FreeLibrary` inside RAII `Drop` releasing `HMODULE` once |
| `crates/forge-interop/src/pinvoke.rs:426` | `unsafe block` | `invoke_win64_raw` call with live `library` and pinned `owned_utf8`/`owned_utf16` buffers |
| `crates/forge-interop/src/pinvoke.rs:444` | `unsafe fn` | `invoke_win64_raw` (Win64): `# Safety` requires ABI-compatible non-null `proc_addr` and live args |
| `crates/forge-interop/src/pinvoke.rs:454, 456` | `unsafe block` (×2) | 0-arg `Void` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:461, 463` | `unsafe block` (×2) | 0-arg `I32` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:467, 469` | `unsafe block` (×2) | 0-arg `I64` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:473, 475` | `unsafe block` (×2) | 1-arg `Void` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:480, 482` | `unsafe block` (×2) | 1-arg `I32` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:486, 488` | `unsafe block` (×2) | 1-arg `I64` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:492, 494` | `unsafe block` (×2) | 2-arg `Void` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:499, 501` | `unsafe block` (×2) | 2-arg `I32` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:505, 507` | `unsafe block` (×2) | 2-arg `I64` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:511, 513` | `unsafe block` (×2) | 3-arg `Void` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:519, 521` | `unsafe block` (×2) | 3-arg `I32` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:526, 528` | `unsafe block` (×2) | 3-arg `I64` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:532, 534` | `unsafe block` (×2) | 4-arg `Void` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:540, 542` | `unsafe block` (×2) | 4-arg `I32` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:549, 551` | `unsafe block` (×2) | 4-arg `I64` Win64 `transmute` + `extern "system"` invocation |
| `crates/forge-interop/src/pinvoke.rs:564` | `unsafe fn` | Non-Windows `invoke_win64_raw` stub returning `UnsupportedSignature` without dereferencing pointers |

---

### 3.2 `platforms/forge-win32` (105 sites across 6 files)

#### `platforms/forge-win32/src/clipboard.rs` (15 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/clipboard.rs:70` | `unsafe block` | `OpenClipboard(None)` paired with RAII `ClipboardGuard` |
| `platforms/forge-win32/src/clipboard.rs:80` | `unsafe block` | `CloseClipboard()` in `ClipboardGuard::drop` (1:1 paired) |
| `platforms/forge-win32/src/clipboard.rs:88` | `unsafe block` | `IsClipboardFormatAvailable(CF_UNICODETEXT)` read-only query |
| `platforms/forge-win32/src/clipboard.rs:97` | `unsafe block` | `GetClipboardData(CF_UNICODETEXT)` while `_guard` holds clipboard open |
| `platforms/forge-win32/src/clipboard.rs:104` | `unsafe block` | `GlobalSize(hglobal)` on OS-owned clipboard handle |
| `platforms/forge-win32/src/clipboard.rs:110` | `unsafe block` | `GlobalLock(hglobal)` checked for null before read |
| `platforms/forge-win32/src/clipboard.rs:122` | `unsafe block` | `slice::from_raw_parts` over locked aligned `u16` buffer |
| `platforms/forge-win32/src/clipboard.rs:126` | `unsafe block` | `GlobalUnlock(hglobal)` prior to `CloseClipboard` |
| `platforms/forge-win32/src/clipboard.rs:145` | `unsafe block` | `EmptyClipboard()` while `_guard` holds clipboard open |
| `platforms/forge-win32/src/clipboard.rs:150` | `unsafe block` | `GlobalAlloc(GMEM_MOVEABLE, byte_len)` for clipboard payload |
| `platforms/forge-win32/src/clipboard.rs:154` | `unsafe block` | `GlobalLock(hglobal)` to copy NUL-terminated UTF-16 units |
| `platforms/forge-win32/src/clipboard.rs:158` | `unsafe block` | `GlobalFree(Some(hglobal))` on `GlobalLock` error path |
| `platforms/forge-win32/src/clipboard.rs:169` | `unsafe block` | `ptr::copy_nonoverlapping` + `GlobalUnlock(hglobal)` |
| `platforms/forge-win32/src/clipboard.rs:175` | `unsafe block` | `SetClipboardData(CF_UNICODETEXT, ...)` transferring ownership to OS on success |
| `platforms/forge-win32/src/clipboard.rs:177` | `unsafe block` | `GlobalFree(Some(hglobal))` on `SetClipboardData` failure path |

#### `platforms/forge-win32/src/direct2d.rs` (24 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/direct2d.rs:545` | `unsafe block` | `D2D1CreateFactory(SINGLE_THREADED, None)` COM factory creation |
| `platforms/forge-win32/src/direct2d.rs:550` | `unsafe block` | `DWriteCreateFactory(SHARED)` COM factory creation |
| `platforms/forge-win32/src/direct2d.rs:587` | `unsafe block` | `ID2D1Factory::CreateHwndRenderTarget` with initialized stack structs |
| `platforms/forge-win32/src/direct2d.rs:605` | `unsafe block` | `IDWriteFactory::CreateTextFormat` with `'static` UTF-16 literals |
| `platforms/forge-win32/src/direct2d.rs:640` | `unsafe block` | `SetTextAlignment` & `SetParagraphAlignment` on valid `IDWriteTextFormat` |
| `platforms/forge-win32/src/direct2d.rs:729` | `unsafe block` | `IDWriteFactory::CreateTextLayout` with live `utf16` slice |
| `platforms/forge-win32/src/direct2d.rs:741` | `unsafe block` | `IDWriteTextLayout::GetMetrics` into stack `DWRITE_TEXT_METRICS` |
| `platforms/forge-win32/src/direct2d.rs:761` | `unsafe block` | `ID2D1HwndRenderTarget::Resize` with stack `D2D_SIZE_U` |
| `platforms/forge-win32/src/direct2d.rs:769` | `unsafe block` | `ID2D1HwndRenderTarget::SetDpi` |
| `platforms/forge-win32/src/direct2d.rs:776` | `unsafe block` | `ID2D1HwndRenderTarget::GetSize` |
| `platforms/forge-win32/src/direct2d.rs:787` | `unsafe block` | `CreateSolidColorBrush` with stack `D2D1_COLOR_F` |
| `platforms/forge-win32/src/direct2d.rs:807` | `unsafe block` | `target.DrawText` with live UTF-16 slice, format, rect, and brush |
| `platforms/forge-win32/src/direct2d.rs:854` | `unsafe block` | `target.Clear` inside active `BeginDraw..EndDraw` batch |
| `platforms/forge-win32/src/direct2d.rs:868` | `unsafe block` | `brush.SetColor` + `target.FillRoundedRectangle` inside batch |
| `platforms/forge-win32/src/direct2d.rs:886` | `unsafe block` | `brush.SetColor` + `target.DrawRoundedRectangle` inside batch |
| `platforms/forge-win32/src/direct2d.rs:903` | `unsafe block` | `brush.SetColor` before `draw_utf16_text` |
| `platforms/forge-win32/src/direct2d.rs:924` | `unsafe block` | `brush.SetColor` + `target.DrawLine` inside batch |
| `platforms/forge-win32/src/direct2d.rs:937` | `unsafe block` | `target.PushAxisAlignedClip` tracked by `clip_depth` |
| `platforms/forge-win32/src/direct2d.rs:948` | `unsafe block` | `target.PopAxisAlignedClip` guarded by `*clip_depth > 0` |
| `platforms/forge-win32/src/direct2d.rs:965` | `unsafe block` | `target.BeginDraw` paired unconditionally with `EndDraw` |
| `platforms/forge-win32/src/direct2d.rs:975` | `unsafe block` | Unwinds any remaining pushed clips before `EndDraw` |
| `platforms/forge-win32/src/direct2d.rs:982` | `unsafe block` | `target.EndDraw` closing `draw_display_list` batch |
| `platforms/forge-win32/src/direct2d.rs:1109` | `unsafe block` | `target.BeginDraw` + geometry calls in `draw_frame` |
| `platforms/forge-win32/src/direct2d.rs:1166` | `unsafe block` | `target.EndDraw` closing `draw_frame` batch |

#### `platforms/forge-win32/src/jit_mem.rs` (17 sites — Strict W^X & Windows x64 SEH)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/jit_mem.rs:350` | `unsafe impl` | `Send for RawWritableBuffer`: exclusive ownership of `VirtualAlloc` region |
| `platforms/forge-win32/src/jit_mem.rs:358` | `unsafe block` | `VirtualAlloc(..., PAGE_READWRITE)` strictly non-executable staging buffer (zero RWX) |
| `platforms/forge-win32/src/jit_mem.rs:379` | `unsafe block` | `slice::from_raw_parts` over committed `PAGE_READWRITE` buffer |
| `platforms/forge-win32/src/jit_mem.rs:385` | `unsafe block` | `slice::from_raw_parts_mut` with exclusive `&mut self` |
| `platforms/forge-win32/src/jit_mem.rs:393` | `unsafe block` | `VirtualFree(..., 0, MEM_RELEASE)` on unsealed staging buffer `Drop` |
| `platforms/forge-win32/src/jit_mem.rs:410` | `unsafe impl` | `Send for RawExecutableRegion`: owns immutable `PAGE_EXECUTE_READ` region & SEH table |
| `platforms/forge-win32/src/jit_mem.rs:412` | `unsafe impl` | `Sync for RawExecutableRegion`: strictly immutable after sealing |
| `platforms/forge-win32/src/jit_mem.rs:435` | `unsafe block` | `VirtualQuery` verifying live `PAGE_EXECUTE_READ` protection |
| `platforms/forge-win32/src/jit_mem.rs:460` | `unsafe block` | `RtlDeleteFunctionTable` unregistering SEH table strictly BEFORE `VirtualFree` |
| `platforms/forge-win32/src/jit_mem.rs:466` | `unsafe block` | `VirtualFree(..., 0, MEM_RELEASE)` after SEH unregistration |
| `platforms/forge-win32/src/jit_mem.rs:523` | `unsafe block` | Reading initialized `entry.Anonymous.UnwindInfoAddress` union field |
| `platforms/forge-win32/src/jit_mem.rs:537` | `unsafe block` | `VirtualProtect(..., PAGE_EXECUTE_READ)` enforcing strict W^X transition |
| `platforms/forge-win32/src/jit_mem.rs:556` | `unsafe block` | `FlushInstructionCache(GetCurrentProcess(), ...)` after RX seal |
| `platforms/forge-win32/src/jit_mem.rs:580` | `unsafe block` | Computing 8-byte-aligned `IMAGE_RUNTIME_FUNCTION_ENTRY` table pointer inside sealed region |
| `platforms/forge-win32/src/jit_mem.rs:591` | `unsafe block` | `slice::from_raw_parts` over initialized `IMAGE_RUNTIME_FUNCTION_ENTRY` table |
| `platforms/forge-win32/src/jit_mem.rs:597` | `unsafe block` | `RtlAddFunctionTable` registering x64 unwind table for lifetime of `RawExecutableRegion` |
| `platforms/forge-win32/src/jit_mem.rs:615` | `unsafe block` | `RtlLookupFunctionEntry` querying OS SEH table without dereferencing PC |

#### `platforms/forge-win32/src/probe.rs` (5 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/probe.rs:258` | `unsafe block` | `RtlGetVersion(&raw mut info)` with sized stack `OSVERSIONINFOW` |
| `platforms/forge-win32/src/probe.rs:281` | `unsafe block` | `RegGetValueW(..., RRF_RT_REG_DWORD, ...)` reading `AppsUseLightTheme` into stack `u32` |
| `platforms/forge-win32/src/probe.rs:307` | `unsafe block` | `SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)` |
| `platforms/forge-win32/src/probe.rs:320` | `unsafe block` | `GetDpiForSystem()` thread-safe Win32 query |
| `platforms/forge-win32/src/probe.rs:326` | `unsafe block` | `GetDpiForWindow(hwnd)` after validating non-null `HWND` |

#### `platforms/forge-win32/src/uia.rs` (3 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/uia.rs:175` | `unsafe block` | `UiaClientsAreListening()` query taking no pointers |
| `platforms/forge-win32/src/uia.rs:299` | `unsafe block` | `UiaHostProviderFromHwnd(hwnd)` for hosting Win32 window |
| `platforms/forge-win32/src/uia.rs:324` | `unsafe block` | `UiaReturnRawElementProvider` returning valid COM `IRawElementProviderSimple` on `WM_GETOBJECT` |

#### `platforms/forge-win32/src/window.rs` (41 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `platforms/forge-win32/src/window.rs:662` | `unsafe block` | `GetKeyState` querying Shift/Ctrl/Alt virtual keys on UI thread |
| `platforms/forge-win32/src/window.rs:718` | `unsafe block` | `PCWSTR::from_raw(ptr).to_string()` reading `WM_SETTINGCHANGE` string after null check |
| `platforms/forge-win32/src/window.rs:731` | `unsafe block` | `TrackMouseEvent(&raw mut tme)` for `WM_MOUSELEAVE` notifications |
| `platforms/forge-win32/src/window.rs:754` | `unsafe block` | `GetModuleHandleW(None)` retrieving current executable `HMODULE` |
| `platforms/forge-win32/src/window.rs:758` | `unsafe block` | `LoadCursorW(None, IDC_ARROW)` loading built-in arrow cursor |
| `platforms/forge-win32/src/window.rs:782` | `unsafe block` | `RegisterClassExW(&raw const wc)` serialized under `CLASS_REGISTRATION_LOCK` |
| `platforms/forge-win32/src/window.rs:835` | `unsafe block` | `AdjustWindowRectExForDpi` on stack `RECT` |
| `platforms/forge-win32/src/window.rs:846` | `unsafe block` | `GetModuleHandleW(None)` in `create_window` |
| `platforms/forge-win32/src/window.rs:868` | `unsafe block` | `CreateWindowExW` passing pinned `WindowState` pointer owned by `Win32Window` |
| `platforms/forge-win32/src/window.rs:925` | `unsafe block` | `DwmSetWindowAttribute(DWMWA_SYSTEMBACKDROP_TYPE)` for Mica/MicaAlt/Acrylic |
| `platforms/forge-win32/src/window.rs:960` | `unsafe block` | `DwmSetWindowAttribute(DWMWA_USE_IMMERSIVE_DARK_MODE)` |
| `platforms/forge-win32/src/window.rs:995` | `unsafe block` | `DwmSetWindowAttribute(DWMWA_WINDOW_CORNER_PREFERENCE)` |
| `platforms/forge-win32/src/window.rs:1015` | `unsafe block` | `GetClientRect` into stack `RECT` |
| `platforms/forge-win32/src/window.rs:1026` | `unsafe block` | `ShowWindow` / `UpdateWindow` on live owned `HWND` |
| `platforms/forge-win32/src/window.rs:1041` | `unsafe block` | `GetDpiForWindow(hwnd)` on live owned `HWND` |
| `platforms/forge-win32/src/window.rs:1053` | `unsafe block` | `SetWindowPos` resizing client area |
| `platforms/forge-win32/src/window.rs:1070` | `unsafe block` | `InvalidateRect` marking client area dirty |
| `platforms/forge-win32/src/window.rs:1081` | `unsafe block` | `PeekMessageW(..., PM_REMOVE)` non-blocking message drain |
| `platforms/forge-win32/src/window.rs:1091` | `unsafe block` | `TranslateMessage` + `DispatchMessageW` in `pump_pending_messages` |
| `platforms/forge-win32/src/window.rs:1112` | `unsafe block` | `GetMessageW` in `run_message_loop` |
| `platforms/forge-win32/src/window.rs:1126` | `unsafe block` | `TranslateMessage` + `DispatchMessageW` in `run_message_loop` |
| `platforms/forge-win32/src/window.rs:1150` | `unsafe block` | `GetMessageW` in `run_event_message_loop` |
| `platforms/forge-win32/src/window.rs:1164` | `unsafe block` | `TranslateMessage` + `DispatchMessageW` in `run_event_message_loop` |
| `platforms/forge-win32/src/window.rs:1186` | `unsafe block` | Clears `GWLP_USERDATA` to `0` strictly before `DestroyWindow` in `Drop` |
| `platforms/forge-win32/src/window.rs:1197` | `unsafe block` | `GetWindowLongPtrW(hwnd, GWLP_USERDATA)` retrieving pinned `WindowState` pointer |
| `platforms/forge-win32/src/window.rs:1203` | `unsafe block` | Dereference `&*ptr` after null check on live pinned `WindowState` |
| `platforms/forge-win32/src/window.rs:1222` | `unsafe block` | `DefWindowProcW` fallback when `catch_unwind` traps a panic inside `window_proc` |
| `platforms/forge-win32/src/window.rs:1254` | `unsafe block` | `SetCapture(hwnd)` on `WM_LBUTTONDOWN` |
| `platforms/forge-win32/src/window.rs:1265` | `unsafe block` | `ReleaseCapture()` on `WM_LBUTTONUP` |
| `platforms/forge-win32/src/window.rs:1282` | `unsafe block` | `ScreenToClient(hwnd, &raw mut pt)` on `WM_MOUSEWHEEL` |
| `platforms/forge-win32/src/window.rs:1329` | `unsafe block` | Dereference suggested `*suggested_rect` on `WM_DPICHANGED` after null check |
| `platforms/forge-win32/src/window.rs:1331` | `unsafe block` | `SetWindowPos` applying DPI-scaled window bounds |
| `platforms/forge-win32/src/window.rs:1356` | `unsafe block` | Reading `(*create_struct).lpCreateParams` on `WM_NCCREATE` after null check |
| `platforms/forge-win32/src/window.rs:1359` | `unsafe block` | `SetWindowLongPtrW(hwnd, GWLP_USERDATA, user_data)` attaching pinned state |
| `platforms/forge-win32/src/window.rs:1364` | `unsafe block` | `DefWindowProcW` completing `WM_NCCREATE` |
| `platforms/forge-win32/src/window.rs:1376` | `unsafe block` | `DefWindowProcW` forwarding `WM_SETTINGCHANGE` |
| `platforms/forge-win32/src/window.rs:1398` | `unsafe block` | `BeginPaint` / `EndPaint` validating client region on `WM_PAINT` |
| `platforms/forge-win32/src/window.rs:1413` | `unsafe block` | `PostQuitMessage(0)` waking `GetMessageW` on `WM_CLOSE` |
| `platforms/forge-win32/src/window.rs:1426` | `unsafe block` | `DefWindowProcW` forwarding non-UIA `WM_GETOBJECT` |
| `platforms/forge-win32/src/window.rs:1433` | `unsafe block` | Detaches `GWLP_USERDATA` (`0`) and calls `DefWindowProcW` on `WM_NCDESTROY` |
| `platforms/forge-win32/src/window.rs:1440` | `unsafe block` | `DefWindowProcW` for all unhandled Win32 messages |

---

### 3.3 `runtime/forge-jit` (31 sites — isolated strictly in `src/trampoline.rs`)

All other `forge-jit` modules (`x64.rs`, `unwind.rs`, `compiler.rs`, `engine.rs`, `tiered.rs`, `lib.rs`) inherit workspace `#![deny(unsafe_code)]`.

#### `runtime/forge-jit/src/trampoline.rs` (31 sites)
| File:Line | Construct | Purpose & `// SAFETY:` Invariant Summary |
|---|---|---|
| `runtime/forge-jit/src/trampoline.rs:95` | `unsafe block` | `helper_load_static_i64`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check |
| `runtime/forge-jit/src/trampoline.rs:118` | `unsafe block` | `helper_store_static_i64`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check |
| `runtime/forge-jit/src/trampoline.rs:144` | `unsafe block` | `helper_safepoint_poll`: dereferences stack-pinned `ActiveHelperContext` under `invoke_lock` after null check |
| `runtime/forge-jit/src/trampoline.rs:167` | `unsafe block` | `core::slice::from_raw_parts(roots_ptr, len)` reading 8-byte-aligned spilled GC root slots from live JIT stack frame |
| `runtime/forge-jit/src/trampoline.rs:236` | `unsafe fn` | `invoke_void`: `# Safety` requires live sealed `PAGE_EXECUTE_READ` Win64 entry matching arity |
| `runtime/forge-jit/src/trampoline.rs:240, 246, 252, 258, 264, 270, 277` | `unsafe block` (×7) | `transmute(entry_addr)` to `extern "win64" fn(...)` for 0..=6 args returning `void` |
| `runtime/forge-jit/src/trampoline.rs:298` | `unsafe fn` | `invoke_i32`: `# Safety` requires live sealed `PAGE_EXECUTE_READ` Win64 entry returning `i32` |
| `runtime/forge-jit/src/trampoline.rs:302, 307, 312, 317, 322, 328, 334` | `unsafe block` (×7) | `transmute(entry_addr)` to `extern "win64" fn(...) -> i32` for 0..=6 args |
| `runtime/forge-jit/src/trampoline.rs:354` | `unsafe fn` | `invoke_i64`: `# Safety` requires live sealed `PAGE_EXECUTE_READ` Win64 entry returning `i64` |
| `runtime/forge-jit/src/trampoline.rs:358, 363, 368, 373, 378, 384, 390` | `unsafe block` (×7) | `transmute(entry_addr)` to `extern "win64" fn(...) -> i64` for 0..=6 args |
| `runtime/forge-jit/src/trampoline.rs:414` | `unsafe block` | `invoke_sealed` calling `invoke_void` on validated live `ExecutableCodeBuffer` |
| `runtime/forge-jit/src/trampoline.rs:419` | `unsafe block` | `invoke_sealed` calling `invoke_i32` on validated live `ExecutableCodeBuffer` |
| `runtime/forge-jit/src/trampoline.rs:424` | `unsafe block` | `invoke_sealed` calling `invoke_i64` on validated live `ExecutableCodeBuffer` |

---

## 4. Security Controls Verified by Automated Tests

1. **Strict W^X Executable Memory Enforcement (Zero RWX):**
   - `platforms/forge-win32/src/jit_mem.rs` allocates staging memory exclusively with `PAGE_READWRITE`, seals atomically to `PAGE_EXECUTE_READ` + `FlushInstructionCache`, and verifies live OS page protection via `VirtualQuery` (`strict_wx_seal_and_seh_lifecycle` and `benchmarks/forge-bench`).
2. **Windows x64 SEH Unwind Lifecycle:**
   - `RtlAddFunctionTable` registration is verified live via `RtlLookupFunctionEntry`, and `RawExecutableRegion::drop` unconditionally executes `RtlDeleteFunctionTable` strictly **before** `VirtualFree(..., MEM_RELEASE)` (verified by `strict_wx_seal_and_seh_lifecycle` and `runtime/forge-jit`).
3. **Zero-Panic FFI Unwind Boundaries:**
   - All `extern "C"` exports in `crates/forge-interop/src/boundary.rs` wrap bodies in `catch_ffi_unwind` / `catch_ffi_result`, `window_proc` in `platforms/forge-win32/src/window.rs` traps panics via `catch_unwind`, and `forge-jit` `extern "win64"` helpers record structured errors into trap slots without unwinding.
4. **Audited RustCrypto & Dalek Primitives (`crates/forge-security`):**
   - Uses audited `zeroize`, `subtle`, `sha2`, and `hmac` crates exclusively (zero hand-rolled cryptography). Verified against NIST FIPS 180-4 SHA-256 and RFC 4231 HMAC-SHA256 test vectors, redacted `SecretString`/`SecretBytes` formatting (`"[REDACTED]"`), and constant-time equality (`ct_eq_bytes`).
5. **Strict JWT `alg=HS256` Algorithm Pinning & RBAC (`frameworks/forge-auth`):**
   - Rejects `alg=none`, RS256/asymmetric confusion, tampered signatures, expired (`exp`) / premature (`nbf`) tokens, and wrong `iss`/`aud` claims using constant-time HMAC verification and deterministic clock injection.
6. **SQL Identifier Injection Rejection & Parameterized Queries (`frameworks/forge-data`):**
   - `Identifier` strictly enforces `[A-Za-z_][A-Za-z0-9_]*` (`1..=128`), rejecting quotes, semicolons, comments, and control characters; `QueryBuilder` binds all user values strictly as typed `ParamValue` parameters.
7. **2,400+ Deterministic Adversarial PE / Metadata / CIL / Runtime Fuzz Cases (`tests/differential/tests/adversarial_fuzz_suite.rs`):**
   - Verified zero panics, zero OOM crashes, and structured error returns across 600 mutated PE/CLI cases, 600 mutated metadata table/heap/signature cases, 600 mutated CIL decoder cases, 600 mutated runtime execution cases, plus targeted infinite-loop, deep-recursion, and integer-overflow bomb guardrails.
8. **Deterministic Bundle Integrity & XML Injection Rejection (`tools/forge-pack`):**
   - Deterministic Stored ZIP + IEEE CRC-32 + constant-time `SHA256SUMS.txt` verification rejects single-bit tampering; `AppxManifest.xml` generator/validator rejects path traversal, invalid versions/publishers, and raw XML injection.
9. **Continuous CI Enforcement of `unsafe` Policy:**
   - `tools/forge-pack/tests/pack_integration.rs::workspace_unsafe_boundary_audit_passes` runs on every `cargo test --workspace` invocation to block any new unapproved `unsafe` code or missing `// SAFETY:` comment.

---

## 5. Production-Readiness Gaps — `NOT VERIFIED / PENDING`

In accordance with FORGE's strict honesty policy, the following production-readiness items are **explicitly NOT VERIFIED / PENDING** and MUST NOT be claimed as complete:

| Item | Status | Details |
|---|---|---|
| **External Third-Party Security Audit** | **`NOT VERIFIED / PENDING`** | No independent external security firm has audited `forge-win32`, `forge-interop`, `forge-jit`, `forge-security`, or `forge-auth` yet. |
| **Authenticode Code-Signing & Signed `MakeAppx` MSIX Packaging** | **`NOT VERIFIED / PENDING`** | `tools/forge-pack` generates deterministic portable ZIP bundles, `SHA256SUMS.txt`, and validated `AppxManifest.xml`, but **no Authenticode signing certificate, `signtool.exe` signing pipeline, or signed `MakeAppx.exe` `.msix` binary packaging** has been executed or verified. |
| **Windows ARM64 (`aarch64-pc-windows-msvc`) Support** | **`NOT VERIFIED / PENDING`** | All native JIT codegen, SEH unwind generation, Win64 P/Invoke dispatch, and CI runs target `x86_64-pc-windows-msvc` exclusively. |
| **Full L3 / L4 `.NET 10 LTS` Compatibility Parity** | **`NOT VERIFIED / PENDING`** | Managed L3 framework parity (`System.Net`, `System.Text.Json`, full BCL, multi-threaded OS scheduler) and full L4 parity (JIT heap allocation/write barriers, JIT-to-managed EH unwinding, Tier 2 optimizing JIT, COM interop, Reflection Emit, SIMD) remain unimplemented. |
| **Continuous Coverage-Guided Native Fuzzing (e.g. `cargo-fuzz` / OSS-Fuzz)** | **`NOT VERIFIED / PENDING`** | Current fuzzing is a 2,400-case deterministic PRNG suite in CI; long-running coverage-guided fuzzing infrastructure is not yet deployed. |
