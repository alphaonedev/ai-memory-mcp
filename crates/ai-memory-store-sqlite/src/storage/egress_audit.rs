// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite entrypoints for audited inference-egress refusals (`#1963`,
//! `#4121`, `#9175`), lifted out of `src/egress/audit.rs` so `egress` (L1)
//! never references `storage` / `db` (L3).

use crate::egress::{EgressClass, audit_refusal_on, emit_unrecorded};

/// Best-effort audited refusal used by the boot chokepoints, which hold a
/// db PATH (not an open connection). Opens a short-lived connection, appends
/// the signed refusal, and WARNs on any failure without disturbing the
/// enforcement (the caller has already decided to return a `None` client).
/// The WARN reaches stderr even on a verb with no tracing subscriber
/// (#9175 D-L2, see [`emit_unrecorded`]).
pub fn refuse_inference_egress_audited(
    db_path: &std::path::Path,
    class: EgressClass,
    target: &str,
    reason: &str,
) {
    if let Some(line) = audit_refusal_on(crate::db::open(db_path), class, target, reason) {
        emit_unrecorded(&line);
    }
}

/// #4121 — the audited refusal for a caller that must not create or migrate
/// the database (`doctor`, which writes nothing but this one signed refusal
/// row). It opens the EXISTING file through
/// [`crate::storage::connection::open_existing_unmigrated`] (#9175 D-M1): no
/// `SQLITE_OPEN_CREATE`, keyed like every other open, refused when the
/// schema stamp is ahead of or behind the binary, and no migration, schema
/// init or watermark write. A refused open or a failed append appends zero
/// rows and returns the exact NOT-recorded line, which the caller prints on
/// its own output channel (#9175 D-L2); `None` means the row was appended.
#[must_use]
pub fn refuse_inference_egress_audited_existing(
    db_path: &std::path::Path,
    class: EgressClass,
    target: &str,
    reason: &str,
) -> Option<String> {
    let opened = crate::storage::connection::open_existing_unmigrated(db_path);
    let line = audit_refusal_on(opened, class, target, reason);
    if let Some(unrecorded) = &line {
        tracing::warn!("{unrecorded}");
    }
    line
}
