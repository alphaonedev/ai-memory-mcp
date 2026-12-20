// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 storage conflict-resolution DTOs lifted out of `crate::store::sal_types`.
//!
//! Lifted into L0 so `crate::visibility::title_slot_disposition` takes
//! [`InsertConflictArm`] without an upward edge to L3. Re-exported verbatim by
//! `crate::store::sal_types` and `crate::storage`.

/// Conflict-resolution arm applied by the shared `insert_inner` funnel (#2771/#2887).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertConflictArm {
    Merge,
    Refuse,
    RestoreSameId,
}
