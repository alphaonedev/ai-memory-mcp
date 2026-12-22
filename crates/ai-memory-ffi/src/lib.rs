// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! C-ABI FFI surface for `ai-memory` (ARCH-10, Epic #10749).

// ---------------------------------------------------------------------------
// ARCH-10 (FX-C4-batch2, 2026-05-26) — minimal FFI self-identification
// symbol.
#![allow(clippy::pedantic, clippy::all)]
#![deny(clippy::disallowed_methods)]

//
// `cbindgen.toml` at v0.7.0 advertises a `staticlib`/`cdylib` build
// surface for the iOS / Android cross-compile lanes (`mobile-cross-
// compile` CI workflow + `mobile-ios` / `mobile-android` release
// jobs) that previously produced artifacts with ZERO callable
// `extern "C"` symbols. Operators linking the artifact via Xcode /
// AGP would find nothing to call and have no way to confirm the
// linker actually pulled in the substrate.
//
// This symbol gives the artifact a self-identification entry point
// so consumers can at minimum link-and-validate the symbol table
// before the full C ABI surface lands in a v0.7.x follow-up
// (issue #1068 Layer 2 / #1069 wrapper SDK). The function returns
// the substrate's Cargo.toml `version` field as a NUL-terminated
// C string pointer with `'static` lifetime.
//
// Naming convention: `ai_memory_<verb>` matches the
// `cbindgen.toml` namespace contract; the function name will be the
// stable ABI handle for downstream consumers.
// ---------------------------------------------------------------------------

/// FFI: returns the substrate's Cargo.toml `version` field as a
/// NUL-terminated UTF-8 C string with `'static` lifetime.
///
/// # Safety
///
/// The returned pointer is valid for the lifetime of the program;
/// callers MUST NOT free it. The pointed-to bytes are immutable.
///
/// Stable since v0.7.0 (ARCH-10).
#[unsafe(no_mangle)]
pub extern "C" fn ai_memory_version() -> *const std::os::raw::c_char {
    // `concat!` with a trailing nul byte gives a `&'static [u8]` of
    // exactly the right shape; CStr::from_bytes_with_nul produces
    // the pointer without an allocation.
    const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");
    VERSION.as_ptr().cast::<std::os::raw::c_char>()
}

#[cfg(test)]
mod tests {
    use super::ai_memory_version;
    use std::ffi::CStr;

    #[test]
    fn ai_memory_version_returns_non_null_pkg_version() {
        let ptr = ai_memory_version();
        assert!(!ptr.is_null(), "ai_memory_version returned a null pointer");

        // SAFETY: `ai_memory_version` guarantees a valid, NUL-terminated,
        // immutable `'static` UTF-8 C string pointer.
        let version = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .expect("ai_memory_version returned non-UTF-8 bytes");
        assert_eq!(version, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn ai_memory_version_pointer_is_stable_across_calls() {
        let p1 = ai_memory_version();
        let p2 = ai_memory_version();
        assert_eq!(p1, p2, "ai_memory_version pointer must be 'static-stable");
    }
}
