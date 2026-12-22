// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite helper for recording forensic-sink outages (`#4199`, `#10749` Wave 5-2).
//!
//! Moved from `src/governance/audit/tail.rs` so L1 `governance::audit` does not
//! import upward into `crate::storage::{open_unmigrated, probe_schema_stamp,
//! migrations::current_schema_version, schema_guard::SchemaStamp}`.

use std::path::Path;

use anyhow::Result;

use crate::governance::audit::{
    ForensicTailUnreadable, OutageRecord, emit_forensic_sink_unavailable,
};
use crate::storage::schema_guard::SchemaStamp;

/// #4199 — record the forensic-sink outage in the database at `db_path`.
///
/// The store is opened with the NON-migrating funnel
/// ([`crate::storage::open_unmigrated`]) and written only when it already
/// carries this binary's schema version: the recorder runs before the verb,
/// so it must never be the thing that creates, bootstraps or upgrades a
/// store. Callers restrict it to the ledger-writing verbs; `doctor` and the
/// egress / remediation verbs never reach it.
///
/// # Errors
/// An open, probe, read or append failure; best-effort for the caller.
pub fn record_forensic_sink_unavailable(
    db_path: &Path,
    err: &ForensicTailUnreadable,
) -> Result<OutageRecord> {
    if !db_path.exists() {
        return Ok(OutageRecord::Skipped(format!(
            "no database exists at {} yet",
            db_path.display()
        )));
    }
    let conn = crate::storage::open_unmigrated(db_path)?;
    let current = crate::storage::migrations::current_schema_version();
    match crate::storage::probe_schema_stamp(&conn)? {
        SchemaStamp::Known(v) if v == current => {}
        other => {
            return Ok(OutageRecord::Skipped(format!(
                "the database at {} is not at this binary's schema version {current} \
                 ({other:?}); the recorder never migrates a store, so this boot's outage \
                 is reported only on stderr, by the metric and by `ai-memory doctor`",
                db_path.display()
            )));
        }
    }
    Ok(if emit_forensic_sink_unavailable(&conn, err)? {
        OutageRecord::Recorded
    } else {
        OutageRecord::Duplicate
    })
}
