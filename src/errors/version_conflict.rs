// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 optimistic-concurrency conflict error lifted from
//! `src/storage/crud_read.rs` (`#10749` Wave 4B) so `crate::errors` (L0)
//! never imports upward into `crate::storage` (L3).
//!
//! Re-exported verbatim by `crate::storage::crud_read`.

/// Optimistic-concurrency conflict raised when a write's `expected_version`
/// does not match the stored row's version.
#[derive(Debug, Clone)]
pub struct VersionConflict {
    pub id: String,
    pub expected: i64,
    pub current: i64,
}

impl std::fmt::Display for VersionConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CONFLICT: memory {} expected_version={} but stored version={}",
            self.id, self.expected, self.current
        )
    }
}

impl std::error::Error for VersionConflict {}
