//! Pure-safe deterministic C11/C++17 header generator (`forge_interop.h`).
//!
//! Emits a self-contained, include-guarded header matching FORGE's exact `#[repr(C)]`
//! boundary types and `extern "C"` handle-store exports in [`crate::boundary`].

#![forbid(unsafe_code)]

use core::fmt::Write as _;

use crate::handshake::{AbiCapabilities, CURRENT_ABI_VERSION};
use crate::types::ForgeStatusCode;

/// Canonical C preprocessor include guard emitted by [`generate_c_header`].
pub const FORGE_INTEROP_HEADER_GUARD: &str = "FORGE_INTEROP_H";

/// Generates the deterministic C11/C++17 header text (`forge_interop.h`) describing
/// FORGE's exact `#[repr(C)]` FFI structs, status codes, capability flags, and
/// `extern "C"` entry points.
///
/// Repeated calls always return byte-for-byte identical output with zero timestamps
/// or environment-dependent metadata.
pub fn generate_c_header() -> String {
    let mut out = String::with_capacity(4_096);
    write_preamble(&mut out);
    write_constants(&mut out);
    write_typedefs(&mut out);
    write_extern_c_declarations(&mut out);
    write_epilogue(&mut out);
    out
}

fn write_preamble(out: &mut String) {
    let _ = writeln!(out, "/*");
    let _ = writeln!(
        out,
        " * forge_interop.h -- Auto-generated FORGE C11/C++17 Interop ABI Header"
    );
    let _ = writeln!(
        out,
        " * ABI Version: {CURRENT_ABI_VERSION} (deterministic; do not edit manually)"
    );
    let _ = writeln!(out, " */");
    let _ = writeln!(out, "#ifndef {FORGE_INTEROP_HEADER_GUARD}");
    let _ = writeln!(out, "#define {FORGE_INTEROP_HEADER_GUARD}");
    let _ = writeln!(out);
    let _ = writeln!(out, "#include <stddef.h>");
    let _ = writeln!(out, "#include <stdint.h>");
    let _ = writeln!(out);
    let _ = writeln!(out, "#ifdef __cplusplus");
    let _ = writeln!(out, "extern \"C\" {{");
    let _ = writeln!(out, "#endif");
    let _ = writeln!(out);
}

fn write_constants(out: &mut String) {
    let _ = writeln!(out, "/* Semantic ABI version constants */");
    let _ = writeln!(
        out,
        "#define FORGE_ABI_VERSION_MAJOR ((uint16_t){}u)",
        CURRENT_ABI_VERSION.major
    );
    let _ = writeln!(
        out,
        "#define FORGE_ABI_VERSION_MINOR ((uint16_t){}u)",
        CURRENT_ABI_VERSION.minor
    );
    let _ = writeln!(
        out,
        "#define FORGE_ABI_VERSION_PATCH ((uint16_t){}u)",
        CURRENT_ABI_VERSION.patch
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "/* Stable C ABI status codes (repr(u32)) */");
    let _ = writeln!(out, "typedef uint32_t ForgeStatusCode;");
    for (name, code) in [
        ("FORGE_STATUS_OK", ForgeStatusCode::Ok),
        (
            "FORGE_STATUS_INVALID_ARGUMENT",
            ForgeStatusCode::InvalidArgument,
        ),
        ("FORGE_STATUS_NULL_POINTER", ForgeStatusCode::NullPointer),
        ("FORGE_STATUS_STALE_HANDLE", ForgeStatusCode::StaleHandle),
        (
            "FORGE_STATUS_BUFFER_TOO_SMALL",
            ForgeStatusCode::BufferTooSmall,
        ),
        ("FORGE_STATUS_INVALID_UTF8", ForgeStatusCode::InvalidUtf8),
        ("FORGE_STATUS_INVALID_UTF16", ForgeStatusCode::InvalidUtf16),
        ("FORGE_STATUS_RUNTIME_ERROR", ForgeStatusCode::RuntimeError),
        ("FORGE_STATUS_PANIC_TRAPPED", ForgeStatusCode::PanicTrapped),
        (
            "FORGE_STATUS_CAPACITY_EXCEEDED",
            ForgeStatusCode::CapacityExceeded,
        ),
    ] {
        let _ = writeln!(out, "#define {name} ((ForgeStatusCode){}u)", code.as_u32());
    }
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "/* ABI capability bitmask flags (repr(transparent) u64) */"
    );
    let _ = writeln!(out, "typedef uint64_t ForgeAbiCapabilities;");
    for (name, flag) in [
        ("FORGE_ABI_CAP_NONE", AbiCapabilities::NONE),
        ("FORGE_ABI_CAP_STRING_VIEW", AbiCapabilities::STRING_VIEW),
        ("FORGE_ABI_CAP_BYTE_SLICE", AbiCapabilities::BYTE_SLICE),
        ("FORGE_ABI_CAP_ALLOCATOR_V1", AbiCapabilities::ALLOCATOR_V1),
        ("FORGE_ABI_CAP_ERROR_BUFFER", AbiCapabilities::ERROR_BUFFER),
        (
            "FORGE_ABI_CAP_TELEMETRY_CONTEXT",
            AbiCapabilities::TELEMETRY_CONTEXT,
        ),
        ("FORGE_ABI_CAP_ALL", AbiCapabilities::ALL),
    ] {
        let _ = writeln!(
            out,
            "#define {name} ((ForgeAbiCapabilities)0x{:016x}ULL)",
            flag.bits()
        );
    }
    let _ = writeln!(out);
}

fn write_typedefs(out: &mut String) {
    let _ = writeln!(out, "/* Semantic ABI version struct (repr(C)) */");
    let _ = writeln!(out, "typedef struct ForgeAbiVersion {{");
    let _ = writeln!(out, "    uint16_t major;");
    let _ = writeln!(out, "    uint16_t minor;");
    let _ = writeln!(out, "    uint16_t patch;");
    let _ = writeln!(out, "}} ForgeAbiVersion;");
    let _ = writeln!(out);

    let _ = writeln!(out, "/* FFI status + length result struct (repr(C)) */");
    let _ = writeln!(out, "typedef struct ForgeFfiResult {{");
    let _ = writeln!(out, "    ForgeStatusCode status;");
    let _ = writeln!(out, "    size_t detail_len;");
    let _ = writeln!(out, "}} ForgeFfiResult;");
    let _ = writeln!(out);

    let _ = writeln!(out, "/* Generational opaque handle (repr(C)) */");
    let _ = writeln!(out, "typedef struct OpaqueHandle {{");
    let _ = writeln!(out, "    uint32_t index;");
    let _ = writeln!(out, "    uint32_t generation;");
    let _ = writeln!(out, "}} OpaqueHandle;");
    let _ = writeln!(out);

    let _ = writeln!(out, "/* Borrowed byte slice descriptor (repr(C)) */");
    let _ = writeln!(out, "typedef struct ForgeByteSlice {{");
    let _ = writeln!(out, "    const uint8_t* ptr;");
    let _ = writeln!(out, "    size_t len;");
    let _ = writeln!(out, "}} ForgeByteSlice;");
    let _ = writeln!(out);

    let _ = writeln!(out, "/* Borrowed UTF-8 string view descriptor (repr(C)) */");
    let _ = writeln!(out, "typedef struct ForgeStringView {{");
    let _ = writeln!(out, "    const uint8_t* ptr;");
    let _ = writeln!(out, "    size_t len;");
    let _ = writeln!(out, "}} ForgeStringView;");
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "/* Owned UTF-8/byte heap buffer transferred from FORGE (repr(C)) */"
    );
    let _ = writeln!(out, "typedef struct ForgeOwnedBuffer {{");
    let _ = writeln!(out, "    uint8_t* ptr;");
    let _ = writeln!(out, "    size_t len;");
    let _ = writeln!(out, "    size_t cap;");
    let _ = writeln!(out, "}} ForgeOwnedBuffer;");
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "/* Owned UTF-16 heap buffer transferred from FORGE (repr(C)) */"
    );
    let _ = writeln!(out, "typedef struct ForgeOwnedUtf16Buffer {{");
    let _ = writeln!(out, "    uint16_t* ptr;");
    let _ = writeln!(out, "    size_t len;");
    let _ = writeln!(out, "    size_t cap;");
    let _ = writeln!(out, "}} ForgeOwnedUtf16Buffer;");
    let _ = writeln!(out);

    let _ = writeln!(out, "/* Opaque handle-store pointer type */");
    let _ = writeln!(out, "typedef struct FfiStringStore FfiStringStore;");
    let _ = writeln!(out);
}

fn write_extern_c_declarations(out: &mut String) {
    let _ = writeln!(out, "/* Zero-panic FORGE C ABI entry points */");
    let _ = writeln!(out, "FfiStringStore* forge_interop_store_create(void);");
    let _ = writeln!(
        out,
        "ForgeStatusCode forge_interop_store_destroy(FfiStringStore* store);"
    );
    let _ = writeln!(
        out,
        "ForgeStatusCode forge_interop_store_insert_utf8(FfiStringStore* store, ForgeByteSlice input, OpaqueHandle* out_handle);"
    );
    let _ = writeln!(
        out,
        "ForgeStatusCode forge_interop_store_insert_utf16(FfiStringStore* store, const uint16_t* ptr, size_t len, OpaqueHandle* out_handle);"
    );
    let _ = writeln!(
        out,
        "ForgeFfiResult forge_interop_store_read_utf8(const FfiStringStore* store, OpaqueHandle handle, uint8_t* out_buf, size_t out_cap);"
    );
    let _ = writeln!(
        out,
        "ForgeFfiResult forge_interop_store_read_utf16(const FfiStringStore* store, OpaqueHandle handle, uint16_t* out_buf, size_t out_cap);"
    );
    let _ = writeln!(
        out,
        "ForgeStatusCode forge_interop_store_take_owned_utf8(FfiStringStore* store, OpaqueHandle handle, ForgeOwnedBuffer* out_buf);"
    );
    let _ = writeln!(
        out,
        "ForgeStatusCode forge_interop_store_remove(FfiStringStore* store, OpaqueHandle handle);"
    );
    let _ = writeln!(
        out,
        "ForgeStatusCode forge_interop_buffer_free(ForgeOwnedBuffer buffer);"
    );
    let _ = writeln!(
        out,
        "ForgeStatusCode forge_interop_utf16_buffer_free(ForgeOwnedUtf16Buffer buffer);"
    );
    let _ = writeln!(out);
}

fn write_epilogue(out: &mut String) {
    let _ = writeln!(out, "#ifdef __cplusplus");
    let _ = writeln!(out, "}} /* extern \"C\" */");
    let _ = writeln!(out, "#endif");
    let _ = writeln!(out);
    let _ = writeln!(out, "#endif /* {FORGE_INTEROP_HEADER_GUARD} */");
}

#[cfg(test)]
mod tests {
    use core::mem::{align_of, size_of};

    use super::*;
    use crate::handshake::{AbiCapabilities, AbiVersion, ForgeAbiVersion};
    use crate::types::{
        ForgeByteSlice, ForgeFfiResult, ForgeOwnedBuffer, ForgeOwnedUtf16Buffer, ForgeStatusCode,
        ForgeStringView, OpaqueHandle,
    };

    #[test]
    fn generated_c_header_is_deterministic_include_guarded_and_complete() {
        let first = generate_c_header();
        let second = generate_c_header();
        assert_eq!(
            first, second,
            "header generator must be strictly deterministic"
        );

        for expected in [
            "#ifndef FORGE_INTEROP_H",
            "#define FORGE_INTEROP_H",
            "#endif /* FORGE_INTEROP_H */",
            "#include <stddef.h>",
            "#include <stdint.h>",
            "#ifdef __cplusplus",
            "extern \"C\" {",
            "} /* extern \"C\" */",
            "typedef uint32_t ForgeStatusCode;",
            "typedef uint64_t ForgeAbiCapabilities;",
            "typedef struct ForgeAbiVersion {",
            "typedef struct ForgeFfiResult {",
            "typedef struct OpaqueHandle {",
            "typedef struct ForgeByteSlice {",
            "typedef struct ForgeStringView {",
            "typedef struct ForgeOwnedBuffer {",
            "typedef struct ForgeOwnedUtf16Buffer {",
            "typedef struct FfiStringStore FfiStringStore;",
            "FfiStringStore* forge_interop_store_create(void);",
            "ForgeStatusCode forge_interop_store_destroy(FfiStringStore* store);",
            "ForgeStatusCode forge_interop_store_insert_utf8(FfiStringStore* store, ForgeByteSlice input, OpaqueHandle* out_handle);",
            "ForgeStatusCode forge_interop_store_insert_utf16(FfiStringStore* store, const uint16_t* ptr, size_t len, OpaqueHandle* out_handle);",
            "ForgeFfiResult forge_interop_store_read_utf8(const FfiStringStore* store, OpaqueHandle handle, uint8_t* out_buf, size_t out_cap);",
            "ForgeFfiResult forge_interop_store_read_utf16(const FfiStringStore* store, OpaqueHandle handle, uint16_t* out_buf, size_t out_cap);",
            "ForgeStatusCode forge_interop_store_take_owned_utf8(FfiStringStore* store, OpaqueHandle handle, ForgeOwnedBuffer* out_buf);",
            "ForgeStatusCode forge_interop_store_remove(FfiStringStore* store, OpaqueHandle handle);",
            "ForgeStatusCode forge_interop_buffer_free(ForgeOwnedBuffer buffer);",
            "ForgeStatusCode forge_interop_utf16_buffer_free(ForgeOwnedUtf16Buffer buffer);",
        ] {
            assert!(
                first.contains(expected),
                "missing expected C declaration `{expected}` in generated header"
            );
        }
    }

    #[test]
    fn repr_c_layout_invariants_match_generated_c_typedefs() {
        let ptr_size = size_of::<*const u8>();
        let ptr_align = align_of::<*const u8>();
        let usize_size = size_of::<usize>();
        let usize_align = align_of::<usize>();

        assert_eq!(size_of::<ForgeStatusCode>(), size_of::<u32>());
        assert_eq!(align_of::<ForgeStatusCode>(), align_of::<u32>());

        assert_eq!(size_of::<AbiCapabilities>(), size_of::<u64>());
        assert_eq!(align_of::<AbiCapabilities>(), align_of::<u64>());

        assert_eq!(size_of::<ForgeAbiVersion>(), 3 * size_of::<u16>());
        assert_eq!(align_of::<ForgeAbiVersion>(), align_of::<u16>());
        assert_eq!(size_of::<AbiVersion>(), size_of::<ForgeAbiVersion>());

        assert_eq!(size_of::<OpaqueHandle>(), 2 * size_of::<u32>());
        assert_eq!(align_of::<OpaqueHandle>(), align_of::<u32>());

        // ForgeFfiResult { u32 status, usize detail_len } aligns to max(align(u32), align(usize)).
        let ffi_res_align = align_of::<u32>().max(usize_align);
        assert_eq!(align_of::<ForgeFfiResult>(), ffi_res_align);
        assert_eq!(size_of::<ForgeFfiResult>(), 2 * usize_size);

        assert_eq!(size_of::<ForgeByteSlice>(), ptr_size + usize_size);
        assert_eq!(align_of::<ForgeByteSlice>(), ptr_align.max(usize_align));

        assert_eq!(size_of::<ForgeStringView>(), size_of::<ForgeByteSlice>());
        assert_eq!(align_of::<ForgeStringView>(), align_of::<ForgeByteSlice>());

        assert_eq!(size_of::<ForgeOwnedBuffer>(), ptr_size + 2 * usize_size);
        assert_eq!(align_of::<ForgeOwnedBuffer>(), ptr_align.max(usize_align));

        assert_eq!(
            size_of::<ForgeOwnedUtf16Buffer>(),
            size_of::<*mut u16>() + 2 * usize_size
        );
        assert_eq!(
            align_of::<ForgeOwnedUtf16Buffer>(),
            align_of::<*mut u16>().max(usize_align)
        );

        let view = ForgeStringView::from_str("forge-abi");
        assert!(!view.is_empty());
        assert_eq!(view.len, 9);
        assert_eq!(view.as_byte_slice().len, 9);
        assert!(ForgeStringView::empty().is_empty());
    }
}
