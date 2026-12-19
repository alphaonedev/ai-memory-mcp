// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Fleet-wide BLAKE3 content-id (`--cid`) sweep for `verify-reflection-chain`.

use rusqlite::Connection;

use super::print::Printed;
use super::report::{
    CidSweepReport, GenesisReadErrorClass, MAX_SWEEP_DETAIL_ROWS, ReadFault, ReadStage,
    UnreadableRow,
};

/// The tracing target of every `--cid` sweep event.
const CID_LOG_TARGET: &str = "cid.enforce";

/// The three swept columns of one row.
type SweepColumns = (String, Option<String>, Option<Vec<u8>>);

/// #9634 — decode one swept row, classifying a column that does not decode
/// by the error's type (never its text) with the root check's classifier.
fn sweep_columns(row: &rusqlite::Row<'_>) -> Result<SweepColumns, GenesisReadErrorClass> {
    let classify = |e: rusqlite::Error| GenesisReadErrorClass::of(&anyhow::Error::new(e));
    Ok((
        row.get(0).map_err(classify)?,
        row.get(1).map_err(classify)?,
        row.get(2).map_err(classify)?,
    ))
}

/// v0.9.0 G8 (#1825) — run the fleet-wide cid sweep. Reads `(id, cid,
/// cid_genesis)` for every row and verifies each stamped pair. Pure read;
/// never mutates. A mismatch is logged at `WARN` when
/// `AI_MEMORY_CID_ENFORCE` is truthy, else at `INFO`. #9634: a row whose
/// columns do not decode is counted `cid_unreadable` with its class and the
/// sweep goes on; the verb folds the report into its one verdict
/// ([`super::report::ChainReport::with_cid_sweep`]).
///
/// # Errors
///
/// A query that cannot be prepared or stepped is a [`ReadFault`] at stage
/// [`ReadStage::CidSweepPrepare`] or [`ReadStage::CidSweepStep`], with the
/// error classified by type; the verb reports it as UNREADABLE, exit 2.
pub fn run_cid_sweep(conn: &Connection) -> Result<CidSweepReport, ReadFault> {
    run_cid_sweep_query(conn, CID_SWEEP_SQL)
}

/// The fleet-wide sweep query: `(id, cid, cid_genesis)` of every stamped row.
pub(super) const CID_SWEEP_SQL: &str =
    "SELECT id, cid, cid_genesis FROM memories WHERE cid IS NOT NULL";

/// [`run_cid_sweep`] over `sql`, which selects the same three columns (the
/// unit cells pass a query that cannot be prepared or stepped).
pub(super) fn run_cid_sweep_query(
    conn: &Connection,
    sql: &str,
) -> Result<CidSweepReport, ReadFault> {
    let enforce = crate::config::cid_enforce_enabled();
    let prepare_fault = |e| ReadFault::of_sqlite(ReadStage::CidSweepPrepare, e);
    let mut stmt = conn.prepare(sql).map_err(prepare_fault)?;
    let mut rows = stmt.query([]).map_err(prepare_fault)?;

    let mut report = CidSweepReport {
        checked: 0,
        cid_verified: 0,
        cid_mismatched: 0,
        cid_unreadable: 0,
        cid_unverifiable: 0,
        mismatches: Vec::new(),
        unreadable: Vec::new(),
    };
    while let Some(row) = rows
        .next()
        .map_err(|e| ReadFault::of_sqlite(ReadStage::CidSweepStep, e))?
    {
        let (id, cid, genesis) = match sweep_columns(row) {
            Ok(columns) => columns,
            Err(error_class) => {
                report.cid_unreadable += 1;
                // The id is detail only: an id that does not decode is
                // reported as absent, the row is still counted.
                let id = row.get::<_, String>(0).ok();
                tracing::warn!(
                    target: CID_LOG_TARGET,
                    memory_id = %Printed::field(id.as_deref().unwrap_or("")),
                    "cid row unreadable ({})",
                    error_class.label()
                );
                if report.unreadable.len() < MAX_SWEEP_DETAIL_ROWS {
                    report.unreadable.push(UnreadableRow { id, error_class });
                }
                continue;
            }
        };
        let (Some(cid), Some(genesis)) = (cid, genesis) else {
            report.cid_unverifiable += 1;
            continue;
        };
        report.checked += 1;
        match crate::identity::cid::verify_cid(&cid, &genesis) {
            Ok(()) => report.cid_verified += 1,
            Err(mismatch) => {
                report.cid_mismatched += 1;
                let detail = format!("{id}: {mismatch}");
                if enforce {
                    tracing::warn!(target: CID_LOG_TARGET, "cid mismatch: {}", Printed::field(&detail));
                } else {
                    tracing::info!(target: CID_LOG_TARGET, "cid mismatch (detect-only): {}", Printed::field(&detail));
                }
                if report.mismatches.len() < MAX_SWEEP_DETAIL_ROWS {
                    report.mismatches.push(detail);
                }
            }
        }
    }
    Ok(report)
}
