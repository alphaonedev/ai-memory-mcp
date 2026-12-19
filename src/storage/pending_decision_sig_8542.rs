// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8542 — at-rest cryptographic attestation of `pending_actions` approval /
//! rejection decisions and consensus votes.
//!
//! Every decision write (`decide_pending_action`, `approve_execute_pending_action`,
//! and consensus vote appends) signs a versioned canonical preimage covering
//! `(pending_id, status, decided_by, decided_at, approvals)` with the daemon's
//! Ed25519 key under [`crate::governance::daemon_signer::DaemonDomain::PendingDecision`]
//! and persists `(decision_sig, decision_sig_version)` in `pending_actions`
//! (schema `v109`).
//!
//! Every read path (`GET /api/v1/pending`, MCP `memory_pending_list`,
//! `get_pending_action`, `list_pending_actions`) verifies the stored signature
//! against the installed daemon verifying key and reports `decision_attestation`:
//! - `"verified"` — signature present, version `1`, and Ed25519 verification
//!   succeeded over the canonical preimage of the stored row.
//! - `"invalid"` — signature present (or half-populated `(sig, version)` pair)
//!   but verification failed (tampered `decided_by`/`decided_at`/`status`/`approvals`,
//!   unknown layout version, or no daemon verifying key installed).
//! - `"legacy_unsigned"` — pre-migration / unsigned decided or voted row
//!   (`decision_sig IS NULL AND decision_sig_version IS NULL`); never `"verified"`.

use anyhow::Result;
use rusqlite::Connection;

pub use crate::models::sal_pure::{format_utc_micros, utc_now_micros};
pub use crate::models::vocab::{COL_DECISION_SIG, COL_DECISION_SIG_VERSION};
pub use crate::store::sal_signing::{
    DECISION_SIG_VERSION_V1, DecisionAttestation, attest_decision_row, canonical_decision_bytes,
    sign_decision,
};

/// SQLite v109 migration (#8542): idempotently add `decision_sig` and
/// `decision_sig_version` to `pending_actions` (canonical DDL:
/// `migrations/sqlite/0092_v109_pending_decision_sig.sql`; Postgres twin:
/// `migrations/postgres/0065_v109_pending_decision_sig.sql`).
///
/// # Errors
/// Propagates any SQLite pragma or `ALTER TABLE` error.
pub(super) fn migrate_v109(conn: &Connection) -> Result<()> {
    let mut has_sig = false;
    let mut has_ver = false;
    {
        let mut stmt = conn.prepare("PRAGMA table_info(pending_actions)")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            if name == COL_DECISION_SIG {
                has_sig = true;
            } else if name == COL_DECISION_SIG_VERSION {
                has_ver = true;
            }
        }
    }
    if !has_sig {
        conn.execute(
            "ALTER TABLE pending_actions ADD COLUMN decision_sig BLOB",
            [],
        )?;
    }
    if !has_ver {
        conn.execute(
            "ALTER TABLE pending_actions ADD COLUMN decision_sig_version INTEGER",
            [],
        )?;
    }
    Ok(())
}
