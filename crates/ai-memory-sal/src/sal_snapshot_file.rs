// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure durability outcome types for no-follow staged file publication
//! (#10214, re-exported from L0 `ai_memory_security::models::fs_durability`).
//!
//! Zero `rusqlite`/`sqlx` dependencies and zero process-global statics (test
//! seams remain in `crate::storage::snapshot_file`). Re-exported here and in
//! `crate::storage::snapshot_file` so existing callers compile unchanged.

#[cfg(feature = "sal")]
pub(crate) use ai_memory_security::models::fs_durability::require_durable;
