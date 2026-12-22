// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Payload encoding/decoding, bundle currency checks, single-row bundling,
//! reconstruct-on-read restore, and best-effort bundle removal for
//! `erasure::archive_sync`.

use anyhow::{Context, Result};
use rusqlite::types::{Value, ValueRef};
use rusqlite::{Connection, OptionalExtension as _};

use crate::erasure::store::{ERASURE_TRACE_TARGET, ErasureStore};
use crate::models::field_names::ARCHIVED_AT;

/// The live memories table — the second existence lane the orphan reconciler
/// consults so a bundle whose row was restored back to `memories` is left
/// alone (never a caller input; a fixed const alongside [`ARCHIVED_TABLE`]).
pub(super) const MEMORIES_TABLE: &str = crate::storage::TABLE_MEMORIES;

/// The protected table.
pub(super) const ARCHIVED_TABLE: &str = crate::storage::TABLE_ARCHIVED_MEMORIES;

/// Payload JSON: top-level key naming the source table.
const PAYLOAD_KEY_TABLE: &str = "table";
/// Payload JSON: top-level key for the minting schema version.
const PAYLOAD_KEY_SCHEMA_VERSION: &str = "schema_version";
/// Payload JSON: top-level key holding the column-name → value map.
const PAYLOAD_KEY_COLUMNS: &str = "columns";
/// Payload JSON: blob wrapper key (`{"$b64": "..."}`).
const PAYLOAD_KEY_B64: &str = "$b64";

/// Existence probe against one of the two FIXED tables (`archived_memories` /
/// `memories`) — never a caller-supplied name, so the interpolation is safe.
pub(super) fn row_exists(conn: &Connection, table: &str, id: &str) -> rusqlite::Result<bool> {
    let sql = format!("SELECT COUNT(*) > 0 FROM {table} WHERE id = ?1");
    conn.query_row(&sql, [id], |r| r.get::<_, bool>(0))
}

/// Cheap currency check: manifest present AND its recorded `archived_at`
/// matches the row's. (Payload-level verification happens on read.)
///
/// # Archived-row immutability invariant (F5)
/// Keying currency on the manifest `archived_at` stamp is sound ONLY because
/// an archived row is IMMUTABLE post-mint EXCEPT the #2167 in-place
/// `embedding_space` heal-stamp (an `UPDATE archived_memories SET
/// embedding_space = …` that does NOT bump `archived_at`). That single
/// mutation is harmless here: the restore INSERT-SELECT's S8 CASE NULLs any
/// foreign/legacy-space vector on the way back to the live table, so a bundle
/// carrying the pre-stamp `embedding_space` still re-materializes correctly.
/// Any FUTURE in-place mutator of `archived_memories` MUST bump `archived_at`
/// (or otherwise invalidate the bundle) or this check will silently serve a
/// stale bundle. The torn-bundle case (manifest stamp matches but shards are
/// corrupt) is covered independently by the scrub lane in
/// [`crate::erasure::archive_sync::reconcile_and_scrub`], which the
/// frontier-skip cannot mask.
pub(super) fn bundle_is_current(store: &ErasureStore, id: &str, archived_at: Option<&str>) -> bool {
    if !store.contains(id) {
        return false;
    }
    // Read just the manifest via get()? That would verify shards too —
    // too costly per tick. Compare the manifest meta stamp instead.
    match store.get_manifest_meta(id) {
        Some(meta) => meta.get(ARCHIVED_AT).and_then(|v| v.as_str()) == archived_at,
        None => false,
    }
}

/// Serialize one committed archived row into the self-describing payload.
fn archived_row_payload(conn: &Connection, id: &str) -> Result<(Vec<u8>, serde_json::Value)> {
    let mut stmt = conn
        .prepare("SELECT * FROM archived_memories WHERE id = ?1")
        .context("erasure payload: prepare")?;
    let column_names: Vec<String> = stmt
        .column_names()
        .into_iter()
        .map(ToString::to_string)
        .collect();
    let mut rows = stmt.query([id]).context("erasure payload: query")?;
    let row = rows
        .next()
        .context("erasure payload: row read")?
        .ok_or_else(|| anyhow::anyhow!("archived row {id} vanished during bundling"))?;
    let mut columns = serde_json::Map::new();
    let mut archived_at_meta = serde_json::Value::Null;
    for (i, name) in column_names.iter().enumerate() {
        let v = match row.get_ref(i).context("erasure payload: column read")? {
            ValueRef::Null => serde_json::Value::Null,
            ValueRef::Integer(n) => serde_json::Value::from(n),
            // F4 — a non-finite REAL (NaN/±Inf) maps to JSON `null` under
            // `serde_json::Value::from(f64)`, silently ALTERING the archived
            // value on encode + any reconstruct. Refuse LOUDLY instead, so the
            // sweep never bakes a lossy value into a bundle (matching the
            // decode side's "refuses … never guesses" posture).
            ValueRef::Real(x) if !x.is_finite() => {
                anyhow::bail!(
                    "erasure payload: column {name} holds a non-finite REAL ({x}) — \
                     refusing to encode a value JSON cannot represent without loss"
                );
            }
            ValueRef::Real(x) => serde_json::Value::from(x),
            ValueRef::Text(t) => serde_json::Value::from(
                std::str::from_utf8(t).context("erasure payload: non-UTF-8 TEXT column")?,
            ),
            ValueRef::Blob(b) => serde_json::json!({
                PAYLOAD_KEY_B64: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b)
            }),
        };
        if name == ARCHIVED_AT {
            archived_at_meta = v.clone();
        }
        columns.insert(name.clone(), v);
    }
    let payload = serde_json::json!({
        PAYLOAD_KEY_TABLE: ARCHIVED_TABLE,
        PAYLOAD_KEY_SCHEMA_VERSION: crate::storage::current_schema_version_for_tests(),
        PAYLOAD_KEY_COLUMNS: columns,
    });
    let meta = serde_json::json!({
        ARCHIVED_AT: archived_at_meta,
        PAYLOAD_KEY_SCHEMA_VERSION: crate::storage::current_schema_version_for_tests(),
    });
    Ok((serde_json::to_vec(&payload)?, meta))
}

/// Bundle one committed archived row into the store.
pub(super) fn bundle_one_row(
    conn: &Connection,
    store: &ErasureStore,
    id: &str,
    pause_before_publish_lock: impl FnOnce(),
) -> Result<bool> {
    // Expensive encode + shard fsync happen before entering the publication
    // exclusion domain. Nothing under the temp directory is serving-visible.
    let (payload, meta) = archived_row_payload(conn, id)?;
    let expected_archived_at = meta.get(ARCHIVED_AT).cloned().unwrap_or_default();
    let prepared = store
        .prepare_put(id, &payload, meta)
        .map_err(|e| anyhow::anyhow!("bundle preparation failed: {e}"))?;
    pause_before_publish_lock();

    // The short critical section closes the purge-marker ABA: purge and
    // marker compaction participate in the same per-store OS lock. Re-read
    // the durable DB row after locking so a stale WAL snapshot can never be
    // published after DELETE (or after an id was re-archived at a new stamp).
    let _guard = store
        .lock_exclusive()
        .map_err(|e| anyhow::anyhow!("bundle publication lock failed: {e}"))?;
    if store.is_purge_intended(id) {
        return Ok(false);
    }
    let current_archived_at: Option<Option<String>> = conn
        .query_row(
            "SELECT archived_at FROM archived_memories WHERE id = ?1",
            [id],
            |row| row.get(0),
        )
        .optional()
        .context("erasure publication: recheck archived row")?;
    let Some(current_archived_at) = current_archived_at else {
        return Ok(false);
    };
    if serde_json::to_value(current_archived_at)? != expected_archived_at {
        anyhow::bail!("archived row {id} changed while its bundle was prepared; retrying");
    }
    store
        .publish_prepared(prepared)
        .map_err(|e| anyhow::anyhow!("bundle publication failed: {e}"))?;
    Ok(true)
}

/// Convert one payload JSON value back to a rusqlite [`Value`]. Refuses
/// (loud) anything outside the closed encoding produced by
/// [`archived_row_payload`] — never guesses at ambiguous data.
fn json_to_sql_value(name: &str, v: &serde_json::Value) -> Result<Value> {
    match v {
        serde_json::Value::Null => Ok(Value::Null),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Value::Integer(i))
            } else if let Some(f) = n.as_f64() {
                Ok(Value::Real(f))
            } else {
                anyhow::bail!("column {name}: unrepresentable number {n}")
            }
        }
        serde_json::Value::String(s) => Ok(Value::Text(s.clone())),
        serde_json::Value::Object(map) => {
            let b64 = map
                .get(PAYLOAD_KEY_B64)
                .and_then(|x| x.as_str())
                .ok_or_else(|| anyhow::anyhow!("column {name}: unrecognized object encoding"))?;
            let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64)
                .with_context(|| format!("column {name}: bad base64 blob"))?;
            Ok(Value::Blob(bytes))
        }
        other => anyhow::bail!("column {name}: unsupported payload value {other}"),
    }
}

/// Parse + sanity-check a bundle payload, returning the column map.
fn parse_payload(id: &str, payload: &[u8]) -> Result<serde_json::Map<String, serde_json::Value>> {
    let v: serde_json::Value =
        serde_json::from_slice(payload).context("erasure restore: payload parse")?;
    if v.get(PAYLOAD_KEY_TABLE).and_then(|t| t.as_str()) != Some(ARCHIVED_TABLE) {
        anyhow::bail!("erasure restore: bundle {id} does not carry an {ARCHIVED_TABLE} row");
    }
    let columns = v
        .get(PAYLOAD_KEY_COLUMNS)
        .and_then(|c| c.as_object())
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("erasure restore: bundle {id} lacks a columns map"))?;
    // Identity binding: the row's own id must match the bundle id (defense
    // against a renamed/moved bundle directory masquerading as another row).
    match columns.get("id").and_then(|x| x.as_str()) {
        Some(row_id) if row_id == id => Ok(columns),
        other => anyhow::bail!(
            "erasure restore: bundle {id} carries row id {other:?} — refusing mismatched identity"
        ),
    }
}

/// Re-insert an archived row from its verified bundle payload. Runs inside
/// the CALLER's transaction. Unknown (dropped) columns are skipped with a
/// WARN; known columns re-insert verbatim.
fn insert_archived_row_from_payload(conn: &Connection, id: &str, payload: &[u8]) -> Result<()> {
    let columns = parse_payload(id, payload)?;
    // Current live column set for additive-schema-drift tolerance.
    let mut stmt = conn
        .prepare("SELECT name FROM pragma_table_info(?1)")
        .context("erasure restore: table_info prepare")?;
    let live: std::collections::HashSet<String> = stmt
        .query_map([ARCHIVED_TABLE], |r| r.get::<_, String>(0))
        .context("erasure restore: table_info")?
        .collect::<std::result::Result<_, _>>()
        .context("erasure restore: table_info rows")?;
    let mut names: Vec<&str> = Vec::with_capacity(columns.len());
    let mut values: Vec<Value> = Vec::with_capacity(columns.len());
    for (name, v) in &columns {
        if !live.contains(name) {
            tracing::warn!(
                target: ERASURE_TRACE_TARGET,
                bundle_id = %id,
                column = %name,
                "erasure restore: bundle column absent from current schema — skipping"
            );
            continue;
        }
        names.push(name.as_str());
        values.push(json_to_sql_value(name, v)?);
    }
    if names.is_empty() {
        anyhow::bail!("erasure restore: bundle {id} has no columns matching the current schema");
    }
    let placeholders: Vec<String> = (1..=names.len()).map(|i| format!("?{i}")).collect();
    let sql = format!(
        "INSERT INTO {ARCHIVED_TABLE} ({}) VALUES ({})",
        names.join(", "),
        placeholders.join(", ")
    );
    conn.execute(&sql, rusqlite::params_from_iter(values))
        .context("erasure restore: archived row re-insert")?;
    Ok(())
}

/// Ownership predicate for materialising a bundle on a caller's behalf: the
/// ONE #3124 mutation predicate in its side-effect-free form
/// ([`crate::identity::owner_stamp::metadata_would_admit`]) — the caller owns
/// the row, is the inbox target of a STAMPED row, or the row is unstamped and
/// `AI_MEMORY_UNSTAMPED_MUTATION` admits it. The restore gate re-decides (and
/// reports) the same row afterwards, so this pre-check records nothing.
fn payload_owned_by(columns: &serde_json::Map<String, serde_json::Value>, caller: &str) -> bool {
    let meta: serde_json::Value = columns
        .get("metadata")
        .and_then(|m| m.as_str())
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(serde_json::Value::Null);
    crate::identity::owner_stamp::metadata_would_admit(
        &meta,
        caller,
        true,
        crate::identity::owner_stamp::mode(),
    )
}

/// Reconstruct-on-read core executed once the caller has resolved `store`.
pub(super) fn restore_archived_row_from_store(
    conn: &Connection,
    store: &ErasureStore,
    id: &str,
    caller: Option<&str>,
) -> Result<bool> {
    // R1 — a recorded purge intent means this id was DESTROYED on purpose;
    // refuse to resurrect it even though the bundle still lingers (the
    // reconciler hard-reaps it next tick). Closes the purge→reconcile window.
    if store.is_purge_intended(id) {
        return Ok(false);
    }
    let Some(bundle) = store
        .get(id)
        .map_err(|e| anyhow::anyhow!("erasure reconstruct-on-read for {id} failed: {e}"))?
    else {
        return Ok(false);
    };
    let columns = parse_payload(id, &bundle.payload)?;
    if let Some(caller) = caller
        && !payload_owned_by(&columns, caller)
    {
        // Owner-scoped surface: an un-owned bundle is invisible, exactly
        // like an un-owned row (no existence oracle, no side effects).
        return Ok(false);
    }
    insert_archived_row_from_payload(conn, id, &bundle.payload)?;
    tracing::info!(
        target: ERASURE_TRACE_TARGET,
        bundle_id = %id,
        was_degraded = bundle.was_degraded,
        "erasure cold tier: archived row re-materialized from shards (reconstruct-on-read)"
    );
    Ok(true)
}

/// Best-effort bundle removal core executed once the caller has resolved `store`.
pub(super) fn remove_bundles_from_store(store: &ErasureStore, ids: &[String]) {
    for id in ids {
        match store.remove(id) {
            // Keep the marker even on success. The reconciler compacts it only
            // after both bundle and DB row are verifiably gone, preventing a
            // racing process with a stale row snapshot from re-minting (#2246).
            Ok(_) => {}
            // A failed removal KEEPS the marker so the reconciler hard-reaps
            // the (journaled) survivor rather than quarantining it.
            Err(e) => tracing::warn!(
                target: ERASURE_TRACE_TARGET,
                bundle_id = %id,
                "erasure cold tier: purged row's bundle removal failed \
                 (reconciler will reap the journaled survivor): {e}"
            ),
        }
    }
}
