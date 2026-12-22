// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 storage wiring for [`crate::spawn_audit`] (#1937 / #10749): seeds the
//! process-wide audit DB target with `crate::storage::open` so L1 `spawn_audit`
//! carries zero upward dependency on L3 `storage`.

use std::path::Path;

/// Seed the process-wide audit DB path for best-effort spawn-audit emission
/// using `crate::storage::open`. Idempotent (first writer wins).
pub fn seed_spawn_audit_db_path(path: &Path) {
    crate::spawn_audit::seed_spawn_audit_db_with(path, crate::storage::open);
}
