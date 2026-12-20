// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L1 SQLite `checkpoints` row mapping and gated insert helpers (`#10749` Wave 5-2).
//!
//! Lifted from `src/checkpoints/mod.rs` so L1 modules (`governance`,
//! `signed_events`) can read and insert checkpoints without importing upward
//! into L3 `crate::checkpoints`. `crate::checkpoints` re-exports
//! [`row_to_checkpoint`] and delegates `insert` to [`insert_gated`] with
//! `crate::storage::record_stop::write_gate_err_to_rusqlite`.

use crate::models::{Checkpoint, CheckpointState, ConditionType};
use rusqlite::{Connection, params};

use super::record_stop_gate::WriteGateError;

/// Error mapper converting an L1 [`WriteGateError`] to a `rusqlite::Error`.
///
/// L3 `crate::checkpoints::insert` maps to `StorageError` inside
/// `ToSqlConversionFailure` for ERRORS-09 parity; L1 callers map
/// [`WriteGateError`] directly. The write gate itself always runs
/// unconditionally inside [`insert_gated`] and cannot be bypassed by callers.
pub type CheckpointGateErrMapper = fn(WriteGateError) -> rusqlite::Error;

/// Map a `rusqlite` row (the `CHECKPOINT_SELECT_SQL` column order) to a
/// [`Checkpoint`].
///
/// # Errors
/// Propagates the `rusqlite` column-access error.
pub fn row_to_checkpoint(r: &rusqlite::Row<'_>) -> rusqlite::Result<Checkpoint> {
    Ok(Checkpoint {
        id: r.get(0)?,
        namespace: r.get(1)?,
        title: r.get(2)?,
        condition_type: ConditionType::from_str(&r.get::<_, String>(3)?).unwrap_or_default(),
        condition: serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or(serde_json::Value::Null),
        state: CheckpointState::from_str(&r.get::<_, String>(5)?).unwrap_or_default(),
        created_by: r.get(6)?,
        resolved_by: r.get(7)?,
        resolution: r.get(8)?,
        resolution_note: r.get(9)?,
        // The `signature` / `resolver_pubkey` columns are nullable BLOB —
        // read as `Option<Vec<u8>>` and collapse NULL to an empty vec so a
        // pre-resolution (unattested) row round-trips without a column-type
        // error. INSERT always writes a non-NULL (possibly empty) vec.
        signature: r.get::<_, Option<Vec<u8>>>(10)?.unwrap_or_default(),
        resolver_pubkey: r.get::<_, Option<Vec<u8>>>(11)?.unwrap_or_default(),
        created_at: r.get(12)?,
        deadline_at: r.get(13)?,
        resolved_at: r.get(14)?,
        metadata: serde_json::from_str(&r.get::<_, String>(15)?).unwrap_or(serde_json::Value::Null),
    })
}

/// Insert a checkpoint after unconditionally enforcing
/// [`super::record_stop_gate::gate_storage_conn_rusqlite`]. Returns the
/// checkpoint id.
///
/// Callers may only customize how a gate refusal is wrapped into
/// `rusqlite::Error` via `map_gate_err`; the gate itself is never skipped.
///
/// # Errors
/// Propagates the write-gate or `rusqlite` insert error.
pub fn insert_gated(
    conn: &Connection,
    cp: &Checkpoint,
    map_gate_err: CheckpointGateErrMapper,
) -> rusqlite::Result<String> {
    super::record_stop_gate::gate_storage_conn_rusqlite(conn, map_gate_err)?;
    conn.execute(
        "INSERT INTO checkpoints \
            (id, namespace, title, condition_type, condition, state, created_by, \
             resolved_by, resolution, resolution_note, signature, resolver_pubkey, \
             created_at, deadline_at, resolved_at, metadata) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            cp.id,
            cp.namespace,
            cp.title,
            cp.condition_type.as_str(),
            cp.condition.to_string(),
            cp.state.as_str(),
            cp.created_by,
            cp.resolved_by,
            cp.resolution,
            cp.resolution_note,
            cp.signature,
            cp.resolver_pubkey,
            cp.created_at,
            cp.deadline_at,
            cp.resolved_at,
            cp.metadata.to_string(),
        ],
    )?;
    Ok(cp.id.clone())
}

/// Insert a checkpoint from L1 (`governance` / `signed_events`) under the L1
/// record-stop / audit-trail / schema-ahead write gate.
///
/// # Errors
/// Propagates the write-gate or `rusqlite` insert error.
pub(crate) fn insert_l1_gated(conn: &Connection, cp: &Checkpoint) -> rusqlite::Result<String> {
    insert_gated(
        conn,
        cp,
        super::record_stop_gate::write_gate_err_to_rusqlite,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_gated_enforces_write_gate_unconditionally() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let conn = crate::storage::open(&tmp.path().join("cp_gate.db")).expect("open db");
        let key = crate::signed_events::record_stop_gate::conn_key(&conn);
        crate::signed_events::record_stop_gate::flag_for_key(&key).engage(
            "ai:cp-stopper",
            crate::signed_events::record_stop_gate::SCOPE_RECORD_PLANE,
        );
        let cp = Checkpoint {
            id: "cp-refused-1".into(),
            namespace: "ns".into(),
            title: "t".into(),
            condition_type: ConditionType::default(),
            condition: serde_json::json!({}),
            state: CheckpointState::Pending,
            created_by: "ai:test".into(),
            resolved_by: None,
            resolution: None,
            resolution_note: None,
            signature: vec![],
            resolver_pubkey: vec![],
            created_at: 1,
            deadline_at: None,
            resolved_at: None,
            metadata: serde_json::json!({}),
        };
        let err = insert_gated(&conn, &cp, |e| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(e))
        })
        .expect_err("engaged record-stop must unconditionally refuse checkpoint insert");
        assert!(err.to_string().contains("ai:cp-stopper"));
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM checkpoints WHERE id = 'cp-refused-1'",
                [],
                |r| r.get(0),
            )
            .expect("count checkpoints");
        assert_eq!(count, 0, "refused insert must write zero rows");
        crate::signed_events::record_stop_gate::flag_for_key(&key).release();
    }
}
