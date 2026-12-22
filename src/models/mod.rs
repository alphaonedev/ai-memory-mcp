// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Re-export shim for `ai_memory_core::models` (#10749 Wave 1).
//!
//! `fs_durability` and `snapshot_durability` stay in the root crate
//! because `fs_durability` uses `unsafe` `libc::renameat2`/`renamex_np`
//! and the L3 `crate::storage::snapshot_file::seam` fault hook.

pub use ai_memory_core::models::*;
pub(crate) mod fs_durability;
pub(crate) mod snapshot_durability;
