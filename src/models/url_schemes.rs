// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L0 store-URL scheme prefix constants lifted from `src/store_url.rs`
//! (`#10749` Wave 4C) so `url_display` (L0) avoids importing upward into
//! `store_url` (L1). `crate::store_url::SQLITE_URL_SCHEME` remains as a
//! `pub use` shim.

/// Store-URL scheme prefix for the sqlite adapter.
///
/// \#2444 — HOISTED out of `crate::migrate` (which is
/// `#[cfg(feature = "sal")]`-gated, so it does not exist in a default build)
/// because the ungated `backup` / `restore` fail-closed store guard has to
/// sniff the configured store's scheme on EVERY build leg. `crate::store_url`
/// and `crate::migrate` re-export this const verbatim, so every pre-existing
/// call site is unchanged and the literal still lives in exactly one place.
pub const SQLITE_URL_SCHEME: &str = "sqlite://";
