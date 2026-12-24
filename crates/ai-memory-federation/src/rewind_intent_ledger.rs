// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Durable SQLite & PostgreSQL `fleet_control_ledger` persistence and puller
//! consumption helpers for signed `RewindIntent` and `FleetRecordStop`
//! control-plane envelopes (`#10830` `SEC-P0-1`).
//!
//! Replaces the volatile in-memory `VecDeque` cache with a restart-durable
//! table on both SQLite and PostgreSQL, enforcing claim-after-apply semantics
//! so transient actuation errors or missing cascade roots never permanently
//! lock out future retries.

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension as _, params};

use super::rewind_intent::{
    FleetRecordStopAction, MAX_CONTROL_LOG_ENTRIES, SignedFleetRecordStop, SignedRewindIntent,
    verify_fleet_record_stop, verify_rewind_intent,
};

/// Ledger `entry_kind` for [`SignedRewindIntent`] envelopes.
pub const CONTROL_KIND_REWIND_INTENT: &str = "rewind_intent";
/// Ledger `entry_kind` for [`SignedFleetRecordStop`] envelopes.
pub const CONTROL_KIND_FLEET_RECORD_STOP: &str = "fleet_record_stop";
/// Ledger `direction` recording a durably actuated inbound envelope.
pub const CONTROL_DIR_APPLIED: &str = "applied";
/// Ledger `direction` recording an outbound/gossip envelope for `/sync/since`.
pub const CONTROL_DIR_OUTBOUND: &str = "outbound";

const SQLITE_DDL: &str = "\
CREATE TABLE IF NOT EXISTS fleet_control_ledger (
    entry_kind     TEXT NOT NULL,
    entry_id       TEXT NOT NULL,
    direction      TEXT NOT NULL,
    issued_at      TEXT NOT NULL,
    root_namespace TEXT,
    envelope_json  TEXT NOT NULL,
    recorded_at    TEXT NOT NULL,
    PRIMARY KEY (entry_kind, entry_id, direction)
);
CREATE INDEX IF NOT EXISTS idx_fleet_control_ledger_outbound
    ON fleet_control_ledger (entry_kind, direction, issued_at);";

#[cfg(feature = "sal-postgres")]
const PG_DDL_TABLE: &str = "\
CREATE TABLE IF NOT EXISTS fleet_control_ledger (
    entry_kind     TEXT NOT NULL,
    entry_id       TEXT NOT NULL,
    direction      TEXT NOT NULL,
    issued_at      TEXT NOT NULL,
    root_namespace TEXT,
    envelope_json  TEXT NOT NULL,
    recorded_at    TEXT NOT NULL,
    PRIMARY KEY (entry_kind, entry_id, direction)
)";

#[cfg(feature = "sal-postgres")]
const PG_DDL_INDEX: &str = "\
CREATE INDEX IF NOT EXISTS idx_fleet_control_ledger_outbound
    ON fleet_control_ledger (entry_kind, direction, issued_at)";

/// Ensure the `fleet_control_ledger` table exists on a SQLite connection.
///
/// # Errors
///
/// Returns an error if SQLite DDL execution fails.
pub fn ensure_fleet_control_ledger_sqlite(conn: &Connection) -> Result<()> {
    conn.execute_batch(SQLITE_DDL)
        .context("ensure sqlite fleet_control_ledger")
}

/// Return `true` if `(entry_kind, entry_id)` was already durably applied on
/// this SQLite store.
///
/// # Errors
///
/// Returns an error if the query fails.
pub fn is_control_applied_sqlite(
    conn: &Connection,
    entry_kind: &str,
    entry_id: &str,
) -> Result<bool> {
    ensure_fleet_control_ledger_sqlite(conn)?;
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM fleet_control_ledger \
             WHERE entry_kind = ?1 AND entry_id = ?2 AND direction = ?3",
            params![entry_kind, entry_id, CONTROL_DIR_APPLIED],
            |r| r.get(0),
        )
        .optional()
        .context("query sqlite fleet_control_ledger applied")?;
    Ok(exists.is_some())
}

/// Durably record `(entry_kind, entry_id)` as applied **after** successful
/// local actuation (claim-after-apply). Returns `true` if newly inserted,
/// `false` if already present.
///
/// # Errors
///
/// Returns an error if the insert fails.
pub fn record_applied_control_sqlite(
    conn: &Connection,
    entry_kind: &str,
    entry_id: &str,
    issued_at: &str,
    root_namespace: Option<&str>,
    envelope_json: &str,
) -> Result<bool> {
    ensure_fleet_control_ledger_sqlite(conn)?;
    let now = chrono::Utc::now().to_rfc3339();
    let n = conn
        .execute(
            "INSERT OR IGNORE INTO fleet_control_ledger \
             (entry_kind, entry_id, direction, issued_at, root_namespace, envelope_json, recorded_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry_kind,
                entry_id,
                CONTROL_DIR_APPLIED,
                issued_at,
                root_namespace,
                envelope_json,
                now
            ],
        )
        .context("insert sqlite fleet_control_ledger applied")?;
    Ok(n == 1)
}

fn record_outbound_sqlite(
    conn: &Connection,
    entry_kind: &str,
    entry_id: &str,
    issued_at: &str,
    root_namespace: Option<&str>,
    envelope_json: &str,
) -> Result<()> {
    ensure_fleet_control_ledger_sqlite(conn)?;
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "INSERT OR IGNORE INTO fleet_control_ledger \
         (entry_kind, entry_id, direction, issued_at, root_namespace, envelope_json, recorded_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            entry_kind,
            entry_id,
            CONTROL_DIR_OUTBOUND,
            issued_at,
            root_namespace,
            envelope_json,
            now
        ],
    )
    .context("insert sqlite fleet_control_ledger outbound")?;
    // Keep outbound catch-up log bounded to `MAX_CONTROL_LOG_ENTRIES` per kind.
    let cap = i64::try_from(MAX_CONTROL_LOG_ENTRIES).unwrap_or(256);
    conn.execute(
        "DELETE FROM fleet_control_ledger \
         WHERE entry_kind = ?1 AND direction = ?2 \
           AND rowid NOT IN ( \
             SELECT rowid FROM fleet_control_ledger \
             WHERE entry_kind = ?1 AND direction = ?2 \
             ORDER BY issued_at DESC, rowid DESC \
             LIMIT ?3 \
           )",
        params![entry_kind, CONTROL_DIR_OUTBOUND, cap],
    )
    .context("prune sqlite fleet_control_ledger outbound")?;
    Ok(())
}

/// Durably record an outbound [`SignedRewindIntent`] and its cascade root
/// namespace on SQLite for `/sync/since` scoped catch-up.
///
/// # Errors
///
/// Returns an error if serialization or SQLite persistence fails.
pub fn record_outbound_rewind_intent_sqlite(
    conn: &Connection,
    intent: &SignedRewindIntent,
    root_namespace: Option<&str>,
) -> Result<()> {
    let json = serde_json::to_string(intent).context("serialize SignedRewindIntent")?;
    record_outbound_sqlite(
        conn,
        CONTROL_KIND_REWIND_INTENT,
        &intent.intent_id,
        &intent.issued_at,
        root_namespace,
        &json,
    )
}

/// Durably record an outbound [`SignedFleetRecordStop`] on SQLite for
/// `/sync/since` catch-up.
///
/// # Errors
///
/// Returns an error if serialization or SQLite persistence fails.
pub fn record_outbound_fleet_record_stop_sqlite(
    conn: &Connection,
    stop: &SignedFleetRecordStop,
) -> Result<()> {
    let json = serde_json::to_string(stop).context("serialize SignedFleetRecordStop")?;
    record_outbound_sqlite(
        conn,
        CONTROL_KIND_FLEET_RECORD_STOP,
        &stop.stop_id,
        &stop.issued_at,
        None,
        &json,
    )
}

/// Read recent outbound [`SignedRewindIntent`] rows and their recorded root
/// namespaces from SQLite `fleet_control_ledger`.
#[must_use]
pub fn recent_rewind_intents_sqlite(
    conn: &Connection,
    since: Option<&str>,
) -> Vec<(SignedRewindIntent, Option<String>)> {
    if ensure_fleet_control_ledger_sqlite(conn).is_err() {
        return Vec::new();
    }
    let since_filter = since.filter(|s| !s.is_empty());
    let sql = if since_filter.is_some() {
        "SELECT envelope_json, root_namespace FROM fleet_control_ledger \
         WHERE entry_kind = ?1 AND direction = ?2 AND issued_at > ?3 \
         ORDER BY issued_at ASC"
    } else {
        "SELECT envelope_json, root_namespace FROM fleet_control_ledger \
         WHERE entry_kind = ?1 AND direction = ?2 \
         ORDER BY issued_at ASC"
    };
    let Ok(mut stmt) = conn.prepare(sql) else {
        return Vec::new();
    };
    let rows: rusqlite::Result<Vec<(String, Option<String>)>> = if let Some(ts) = since_filter {
        stmt.query_map(
            params![CONTROL_KIND_REWIND_INTENT, CONTROL_DIR_OUTBOUND, ts],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .and_then(Iterator::collect)
    } else {
        stmt.query_map(
            params![CONTROL_KIND_REWIND_INTENT, CONTROL_DIR_OUTBOUND],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .and_then(Iterator::collect)
    };
    rows.unwrap_or_default()
        .into_iter()
        .filter_map(|(raw, ns)| serde_json::from_str(&raw).ok().map(|i| (i, ns)))
        .collect()
}

/// Read recent outbound [`SignedFleetRecordStop`] rows from SQLite
/// `fleet_control_ledger`.
#[must_use]
pub fn recent_fleet_record_stops_sqlite(
    conn: &Connection,
    since: Option<&str>,
) -> Vec<SignedFleetRecordStop> {
    if ensure_fleet_control_ledger_sqlite(conn).is_err() {
        return Vec::new();
    }
    let since_filter = since.filter(|s| !s.is_empty());
    let sql = if since_filter.is_some() {
        "SELECT envelope_json FROM fleet_control_ledger \
         WHERE entry_kind = ?1 AND direction = ?2 AND issued_at > ?3 \
         ORDER BY issued_at ASC"
    } else {
        "SELECT envelope_json FROM fleet_control_ledger \
         WHERE entry_kind = ?1 AND direction = ?2 \
         ORDER BY issued_at ASC"
    };
    let Ok(mut stmt) = conn.prepare(sql) else {
        return Vec::new();
    };
    let rows: rusqlite::Result<Vec<String>> = if let Some(ts) = since_filter {
        stmt.query_map(
            params![CONTROL_KIND_FLEET_RECORD_STOP, CONTROL_DIR_OUTBOUND, ts],
            |r| r.get(0),
        )
        .and_then(Iterator::collect)
    } else {
        stmt.query_map(
            params![CONTROL_KIND_FLEET_RECORD_STOP, CONTROL_DIR_OUTBOUND],
            |r| r.get(0),
        )
        .and_then(Iterator::collect)
    };
    rows.unwrap_or_default()
        .into_iter()
        .filter_map(|raw| serde_json::from_str(&raw).ok())
        .collect()
}

// ---------------------------------------------------------------------------
// PostgreSQL `fleet_control_ledger` helpers (`--features sal-postgres`)
// ---------------------------------------------------------------------------

/// Ensure the `fleet_control_ledger` table exists on PostgreSQL.
///
/// # Errors
///
/// Returns an error if PostgreSQL DDL execution fails.
#[cfg(feature = "sal-postgres")]
pub async fn ensure_fleet_control_ledger_pg(pool: &sqlx::PgPool) -> Result<()> {
    sqlx::query(PG_DDL_TABLE)
        .execute(pool)
        .await
        .context("ensure postgres fleet_control_ledger table")?;
    sqlx::query(PG_DDL_INDEX)
        .execute(pool)
        .await
        .context("ensure postgres fleet_control_ledger index")?;
    Ok(())
}

/// Return `true` if `(entry_kind, entry_id)` was already durably applied on
/// PostgreSQL.
///
/// # Errors
///
/// Returns an error if the query fails.
#[cfg(feature = "sal-postgres")]
pub async fn is_control_applied_pg(
    pool: &sqlx::PgPool,
    entry_kind: &str,
    entry_id: &str,
) -> Result<bool> {
    ensure_fleet_control_ledger_pg(pool).await?;
    let row: Option<(i32,)> = sqlx::query_as(
        "SELECT 1 FROM fleet_control_ledger \
         WHERE entry_kind = $1 AND entry_id = $2 AND direction = $3",
    )
    .bind(entry_kind)
    .bind(entry_id)
    .bind(CONTROL_DIR_APPLIED)
    .fetch_optional(pool)
    .await
    .context("query postgres fleet_control_ledger applied")?;
    Ok(row.is_some())
}

/// Durably record `(entry_kind, entry_id)` as applied on PostgreSQL **after**
/// successful actuation.
///
/// # Errors
///
/// Returns an error if the insert fails.
#[cfg(feature = "sal-postgres")]
pub async fn record_applied_control_pg(
    pool: &sqlx::PgPool,
    entry_kind: &str,
    entry_id: &str,
    issued_at: &str,
    root_namespace: Option<&str>,
    envelope_json: &str,
) -> Result<bool> {
    ensure_fleet_control_ledger_pg(pool).await?;
    let now = chrono::Utc::now().to_rfc3339();
    let res = sqlx::query(
        "INSERT INTO fleet_control_ledger \
         (entry_kind, entry_id, direction, issued_at, root_namespace, envelope_json, recorded_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (entry_kind, entry_id, direction) DO NOTHING",
    )
    .bind(entry_kind)
    .bind(entry_id)
    .bind(CONTROL_DIR_APPLIED)
    .bind(issued_at)
    .bind(root_namespace)
    .bind(envelope_json)
    .bind(now)
    .execute(pool)
    .await
    .context("insert postgres fleet_control_ledger applied")?;
    Ok(res.rows_affected() == 1)
}

#[cfg(feature = "sal-postgres")]
async fn record_outbound_pg(
    pool: &sqlx::PgPool,
    entry_kind: &str,
    entry_id: &str,
    issued_at: &str,
    root_namespace: Option<&str>,
    envelope_json: &str,
) -> Result<()> {
    ensure_fleet_control_ledger_pg(pool).await?;
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO fleet_control_ledger \
         (entry_kind, entry_id, direction, issued_at, root_namespace, envelope_json, recorded_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (entry_kind, entry_id, direction) DO NOTHING",
    )
    .bind(entry_kind)
    .bind(entry_id)
    .bind(CONTROL_DIR_OUTBOUND)
    .bind(issued_at)
    .bind(root_namespace)
    .bind(envelope_json)
    .bind(now)
    .execute(pool)
    .await
    .context("insert postgres fleet_control_ledger outbound")?;
    let cap = i64::try_from(MAX_CONTROL_LOG_ENTRIES).unwrap_or(256);
    sqlx::query(
        "DELETE FROM fleet_control_ledger \
         WHERE entry_kind = $1 AND direction = $2 \
           AND entry_id NOT IN ( \
             SELECT entry_id FROM fleet_control_ledger \
             WHERE entry_kind = $1 AND direction = $2 \
             ORDER BY issued_at DESC, entry_id DESC \
             LIMIT $3 \
           )",
    )
    .bind(entry_kind)
    .bind(CONTROL_DIR_OUTBOUND)
    .bind(cap)
    .execute(pool)
    .await
    .context("prune postgres fleet_control_ledger outbound")?;
    Ok(())
}

/// Durably record an outbound [`SignedRewindIntent`] on PostgreSQL.
///
/// # Errors
///
/// Returns an error if serialization or persistence fails.
#[cfg(feature = "sal-postgres")]
pub async fn record_outbound_rewind_intent_pg(
    pool: &sqlx::PgPool,
    intent: &SignedRewindIntent,
    root_namespace: Option<&str>,
) -> Result<()> {
    let json = serde_json::to_string(intent).context("serialize SignedRewindIntent")?;
    record_outbound_pg(
        pool,
        CONTROL_KIND_REWIND_INTENT,
        &intent.intent_id,
        &intent.issued_at,
        root_namespace,
        &json,
    )
    .await
}

/// Durably record an outbound [`SignedFleetRecordStop`] on PostgreSQL.
///
/// # Errors
///
/// Returns an error if serialization or persistence fails.
#[cfg(feature = "sal-postgres")]
pub async fn record_outbound_fleet_record_stop_pg(
    pool: &sqlx::PgPool,
    stop: &SignedFleetRecordStop,
) -> Result<()> {
    let json = serde_json::to_string(stop).context("serialize SignedFleetRecordStop")?;
    record_outbound_pg(
        pool,
        CONTROL_KIND_FLEET_RECORD_STOP,
        &stop.stop_id,
        &stop.issued_at,
        None,
        &json,
    )
    .await
}

/// Read recent outbound [`SignedRewindIntent`] rows from PostgreSQL.
#[cfg(feature = "sal-postgres")]
pub async fn recent_rewind_intents_pg(
    pool: &sqlx::PgPool,
    since: Option<&str>,
) -> Vec<(SignedRewindIntent, Option<String>)> {
    if ensure_fleet_control_ledger_pg(pool).await.is_err() {
        return Vec::new();
    }
    let rows: Vec<(String, Option<String>)> = match since.filter(|s| !s.is_empty()) {
        Some(ts) => sqlx::query_as(
            "SELECT envelope_json, root_namespace FROM fleet_control_ledger \
             WHERE entry_kind = $1 AND direction = $2 AND issued_at > $3 \
             ORDER BY issued_at ASC",
        )
        .bind(CONTROL_KIND_REWIND_INTENT)
        .bind(CONTROL_DIR_OUTBOUND)
        .bind(ts)
        .fetch_all(pool)
        .await
        .unwrap_or_default(),
        None => sqlx::query_as(
            "SELECT envelope_json, root_namespace FROM fleet_control_ledger \
             WHERE entry_kind = $1 AND direction = $2 \
             ORDER BY issued_at ASC",
        )
        .bind(CONTROL_KIND_REWIND_INTENT)
        .bind(CONTROL_DIR_OUTBOUND)
        .fetch_all(pool)
        .await
        .unwrap_or_default(),
    };
    rows.into_iter()
        .filter_map(|(raw, ns)| serde_json::from_str(&raw).ok().map(|i| (i, ns)))
        .collect()
}

/// Read recent outbound [`SignedFleetRecordStop`] rows from PostgreSQL.
#[cfg(feature = "sal-postgres")]
pub async fn recent_fleet_record_stops_pg(
    pool: &sqlx::PgPool,
    since: Option<&str>,
) -> Vec<SignedFleetRecordStop> {
    if ensure_fleet_control_ledger_pg(pool).await.is_err() {
        return Vec::new();
    }
    let rows: Vec<(String,)> = match since.filter(|s| !s.is_empty()) {
        Some(ts) => sqlx::query_as(
            "SELECT envelope_json FROM fleet_control_ledger \
             WHERE entry_kind = $1 AND direction = $2 AND issued_at > $3 \
             ORDER BY issued_at ASC",
        )
        .bind(CONTROL_KIND_FLEET_RECORD_STOP)
        .bind(CONTROL_DIR_OUTBOUND)
        .bind(ts)
        .fetch_all(pool)
        .await
        .unwrap_or_default(),
        None => sqlx::query_as(
            "SELECT envelope_json FROM fleet_control_ledger \
             WHERE entry_kind = $1 AND direction = $2 \
             ORDER BY issued_at ASC",
        )
        .bind(CONTROL_KIND_FLEET_RECORD_STOP)
        .bind(CONTROL_DIR_OUTBOUND)
        .fetch_all(pool)
        .await
        .unwrap_or_default(),
    };
    rows.into_iter()
        .filter_map(|(raw,)| serde_json::from_str(&raw).ok())
        .collect()
}

// ---------------------------------------------------------------------------
// Puller consumption helpers (`receive/sal.rs`, `receive/legacy.rs`, `sync_cycle_once`)
// ---------------------------------------------------------------------------

/// Parse `fleet_record_stops` and `rewind_intents` arrays from a `/sync/since`
/// JSON envelope (missing arrays yield empty vectors for backward compat).
#[must_use]
pub fn extract_pulled_fleet_control(
    body: &serde_json::Value,
) -> (Vec<SignedFleetRecordStop>, Vec<SignedRewindIntent>) {
    let stops = body
        .get(crate::receive_auth::LANE_FLEET_RECORD_STOPS)
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| serde_json::from_value::<SignedFleetRecordStop>(v.clone()).ok())
                .collect()
        })
        .unwrap_or_default();
    let intents = body
        .get(crate::receive_auth::LANE_REWIND_INTENTS)
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| serde_json::from_value::<SignedRewindIntent>(v.clone()).ok())
                .collect()
        })
        .unwrap_or_default();
    (stops, intents)
}

/// Apply verified `rewind_intents` and `fleet_record_stops` pulled from
/// `/sync/since` onto a SQLite connection with claim-after-apply durability
/// and namespace scope enforcement (`#10830` `SEC-P0-1`).
///
/// Rewind intents run before record-stops so a catch-up batch carrying both a
/// quarantine cascade and a subsequent emergency `Engage` stop applies the
/// contamination before locking the record plane.
pub fn apply_pulled_fleet_control_sqlite(
    conn: &Connection,
    stops: &[SignedFleetRecordStop],
    intents: &[SignedRewindIntent],
    peer_id: &str,
    attest_cfg: &crate::peer_attestation::PeerAttestationConfig,
    require_push_ns_scope: bool,
) -> (usize, usize) {
    let by_id_needs_stored =
        crate::receive_auth::peer_declares_namespace_scope(Some(peer_id), attest_cfg);
    let mut intents_applied = 0usize;
    for intent in intents {
        if let Err(e) = verify_rewind_intent(intent) {
            const M_PI_REJ: &str = "catchup: rejected pulled SignedRewindIntent";
            tracing::warn!(intent_id = %intent.intent_id, peer_id = %peer_id, error = %e, "{M_PI_REJ}");
            continue;
        }
        match is_control_applied_sqlite(conn, CONTROL_KIND_REWIND_INTENT, &intent.intent_id) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => {
                const M_PI_CHK: &str = "catchup: fleet_control_ledger check failed for intent";
                tracing::warn!(intent_id = %intent.intent_id, error = %e, "{M_PI_CHK}");
                continue;
            }
        }
        let stored_ns = match crate::storage::namespace_by_id(conn, &intent.root_id) {
            Ok(Some(ns)) => ns,
            Ok(None) => continue, // root not replicated yet; leave unclaimed for retry
            Err(e) => {
                const M_PI_NS: &str = "catchup: root namespace lookup failed for pulled intent";
                tracing::warn!(intent_id = %intent.intent_id, root_id = %intent.root_id, error = %e, "{M_PI_NS}");
                continue;
            }
        };
        if !crate::receive_auth::inbound_by_id_namespace_authorized(
            crate::receive_auth::LANE_REWIND_INTENTS,
            &intent.root_id,
            by_id_needs_stored.then_some(stored_ns.as_str()),
            attest_cfg,
            Some(peer_id),
            require_push_ns_scope,
        ) {
            continue;
        }
        let depth = intent.max_depth.clamp(1, crate::storage::LINEAGE_MAX_DEPTH);
        let issued_by = format!("fleet:{}", intent.origin_node_id);
        match crate::storage::swarm_rewind(
            conn,
            &intent.root_id,
            depth,
            &issued_by,
            "memory",
            &[],
            false,
        ) {
            Ok(_) => {
                if let Ok(json) = serde_json::to_string(intent) {
                    let _ = record_applied_control_sqlite(
                        conn,
                        CONTROL_KIND_REWIND_INTENT,
                        &intent.intent_id,
                        &intent.issued_at,
                        Some(&stored_ns),
                        &json,
                    );
                }
                let _ = record_outbound_rewind_intent_sqlite(conn, intent, Some(&stored_ns));
                intents_applied += 1;
            }
            Err(e) => {
                const M_PI_ACT: &str =
                    "catchup: failed to execute pulled SignedRewindIntent; leaving unclaimed";
                tracing::warn!(intent_id = %intent.intent_id, root_id = %intent.root_id, error = %e, "{M_PI_ACT}");
            }
        }
    }

    let mut stops_applied = 0usize;
    for stop in stops {
        if let Err(e) = verify_fleet_record_stop(stop) {
            const M_PS_REJ: &str = "catchup: rejected pulled SignedFleetRecordStop";
            tracing::warn!(stop_id = %stop.stop_id, peer_id = %peer_id, error = %e, "{M_PS_REJ}");
            continue;
        }
        match is_control_applied_sqlite(conn, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => {
                const M_PS_CHK: &str = "catchup: fleet_control_ledger check failed for stop";
                tracing::warn!(stop_id = %stop.stop_id, error = %e, "{M_PS_CHK}");
                continue;
            }
        }
        let engage = matches!(stop.action, FleetRecordStopAction::Engage);
        let scope = if engage && stop.freeze_reads {
            crate::storage::record_stop::SCOPE_RECORD_AND_READ_PLANE
        } else {
            crate::storage::record_stop::SCOPE_RECORD_PLANE
        };
        let issued_by = format!("fleet:{}", stop.origin_node_id);
        match crate::storage::record_stop::actuate_sqlite(conn, engage, &issued_by, scope) {
            Ok(_) => {
                if let Ok(json) = serde_json::to_string(stop) {
                    let _ = record_applied_control_sqlite(
                        conn,
                        CONTROL_KIND_FLEET_RECORD_STOP,
                        &stop.stop_id,
                        &stop.issued_at,
                        None,
                        &json,
                    );
                }
                let _ = record_outbound_fleet_record_stop_sqlite(conn, stop);
                stops_applied += 1;
            }
            Err(e) => {
                const M_PS_ACT: &str =
                    "catchup: failed to actuate pulled SignedFleetRecordStop; leaving unclaimed";
                tracing::warn!(stop_id = %stop.stop_id, error = %e, "{M_PS_ACT}");
            }
        }
    }

    (stops_applied, intents_applied)
}

/// Apply verified `fleet_record_stops` and `rewind_intents` pulled from
/// `/sync/since` through a SAL `MemoryStore` (PostgreSQL or SQLite-via-SAL)
/// with claim-after-apply durability (`#10830` `SEC-P0-1`).
#[cfg(feature = "sal")]
pub async fn apply_pulled_fleet_control_store(
    store: &dyn crate::store::MemoryStore,
    db: &crate::db_handle::Db,
    stops: &[SignedFleetRecordStop],
    intents: &[SignedRewindIntent],
    peer_id: &str,
    attest_cfg: &crate::peer_attestation::PeerAttestationConfig,
    require_push_ns_scope: bool,
) -> (usize, usize) {
    if stops.is_empty() && intents.is_empty() {
        return (0, 0);
    }
    #[cfg(feature = "sal-postgres")]
    let pg_pool = store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
        .map(|pg| pg.pool().clone());
    #[cfg(not(feature = "sal-postgres"))]
    let pg_pool: Option<()> = None;

    let by_id_needs_stored =
        crate::receive_auth::peer_declares_namespace_scope(Some(peer_id), attest_cfg);
    let probe_ctx =
        crate::store::CallerContext::for_admin(crate::identity::sentinels::FEDERATION_CATCHUP);
    let mut intents_applied = 0usize;
    for intent in intents {
        if let Err(e) = verify_rewind_intent(intent) {
            const M_PI_REJ: &str = "catchup (SAL): rejected pulled SignedRewindIntent";
            tracing::warn!(intent_id = %intent.intent_id, peer_id = %peer_id, error = %e, "{M_PI_REJ}");
            continue;
        }
        let already_applied = {
            #[cfg(feature = "sal-postgres")]
            if let Some(ref pool) = pg_pool {
                is_control_applied_pg(pool, CONTROL_KIND_REWIND_INTENT, &intent.intent_id)
                    .await
                    .unwrap_or(true)
            } else {
                let lock = db.lock().await;
                is_control_applied_sqlite(&lock.0, CONTROL_KIND_REWIND_INTENT, &intent.intent_id)
                    .unwrap_or(true)
            }
            #[cfg(not(feature = "sal-postgres"))]
            {
                let _ = &pg_pool;
                let lock = db.lock().await;
                is_control_applied_sqlite(&lock.0, CONTROL_KIND_REWIND_INTENT, &intent.intent_id)
                    .unwrap_or(true)
            }
        };
        if already_applied {
            continue;
        }
        let stored_ns = match store.namespace_by_id(&probe_ctx, &intent.root_id).await {
            Ok(Some(ns)) => ns,
            Ok(None) => continue, // root not replicated yet; leave unclaimed for retry
            Err(e) => {
                const M_PI_NS: &str =
                    "catchup (SAL): root namespace lookup failed for pulled intent";
                tracing::warn!(intent_id = %intent.intent_id, root_id = %intent.root_id, error = %e, "{M_PI_NS}");
                continue;
            }
        };
        if !crate::receive_auth::inbound_by_id_namespace_authorized(
            crate::receive_auth::LANE_REWIND_INTENTS,
            &intent.root_id,
            by_id_needs_stored.then_some(stored_ns.as_str()),
            attest_cfg,
            Some(peer_id),
            require_push_ns_scope,
        ) {
            continue;
        }
        let depth = intent.max_depth.clamp(1, crate::storage::LINEAGE_MAX_DEPTH);
        let issued_by = format!("fleet:{}", intent.origin_node_id);
        let verified_fleet_admin = true;
        let admin_ctx =
            crate::store::CallerContext::for_admin_checked(issued_by, verified_fleet_admin);
        match store
            .swarm_rewind(&admin_ctx, &intent.root_id, depth, "memory", &[], false)
            .await
        {
            Ok(_) => {
                if let Ok(json) = serde_json::to_string(intent) {
                    #[cfg(feature = "sal-postgres")]
                    if let Some(ref pool) = pg_pool {
                        let _ = record_applied_control_pg(
                            pool,
                            CONTROL_KIND_REWIND_INTENT,
                            &intent.intent_id,
                            &intent.issued_at,
                            Some(&stored_ns),
                            &json,
                        )
                        .await;
                        let _ =
                            record_outbound_rewind_intent_pg(pool, intent, Some(&stored_ns)).await;
                    } else {
                        let lock = db.lock().await;
                        let _ = record_applied_control_sqlite(
                            &lock.0,
                            CONTROL_KIND_REWIND_INTENT,
                            &intent.intent_id,
                            &intent.issued_at,
                            Some(&stored_ns),
                            &json,
                        );
                        let _ =
                            record_outbound_rewind_intent_sqlite(&lock.0, intent, Some(&stored_ns));
                    }
                    #[cfg(not(feature = "sal-postgres"))]
                    {
                        let lock = db.lock().await;
                        let _ = record_applied_control_sqlite(
                            &lock.0,
                            CONTROL_KIND_REWIND_INTENT,
                            &intent.intent_id,
                            &intent.issued_at,
                            Some(&stored_ns),
                            &json,
                        );
                        let _ =
                            record_outbound_rewind_intent_sqlite(&lock.0, intent, Some(&stored_ns));
                    }
                }
                intents_applied += 1;
            }
            Err(e) => {
                const M_PI_ACT: &str =
                    "catchup (SAL): failed to execute pulled SignedRewindIntent; leaving unclaimed";
                tracing::warn!(intent_id = %intent.intent_id, root_id = %intent.root_id, error = %e, "{M_PI_ACT}");
            }
        }
    }

    let mut stops_applied = 0usize;
    for stop in stops {
        if let Err(e) = verify_fleet_record_stop(stop) {
            const M_PS_REJ: &str = "catchup (SAL): rejected pulled SignedFleetRecordStop";
            tracing::warn!(stop_id = %stop.stop_id, peer_id = %peer_id, error = %e, "{M_PS_REJ}");
            continue;
        }
        let already_applied = {
            #[cfg(feature = "sal-postgres")]
            if let Some(ref pool) = pg_pool {
                is_control_applied_pg(pool, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id)
                    .await
                    .unwrap_or(true)
            } else {
                let lock = db.lock().await;
                is_control_applied_sqlite(&lock.0, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id)
                    .unwrap_or(true)
            }
            #[cfg(not(feature = "sal-postgres"))]
            {
                let lock = db.lock().await;
                is_control_applied_sqlite(&lock.0, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id)
                    .unwrap_or(true)
            }
        };
        if already_applied {
            continue;
        }
        let engage = matches!(stop.action, FleetRecordStopAction::Engage);
        let scope = if engage && stop.freeze_reads {
            crate::storage::record_stop::SCOPE_RECORD_AND_READ_PLANE
        } else {
            crate::storage::record_stop::SCOPE_RECORD_PLANE
        };
        let issued_by = format!("fleet:{}", stop.origin_node_id);
        let verified_fleet_admin = true;
        let admin_ctx =
            crate::store::CallerContext::for_admin_checked(issued_by.clone(), verified_fleet_admin);
        match store
            .record_stop(&admin_ctx, engage, &issued_by, scope)
            .await
        {
            Ok(_) => {
                if let Ok(json) = serde_json::to_string(stop) {
                    #[cfg(feature = "sal-postgres")]
                    if let Some(ref pool) = pg_pool {
                        let _ = record_applied_control_pg(
                            pool,
                            CONTROL_KIND_FLEET_RECORD_STOP,
                            &stop.stop_id,
                            &stop.issued_at,
                            None,
                            &json,
                        )
                        .await;
                        let _ = record_outbound_fleet_record_stop_pg(pool, stop).await;
                    } else {
                        let lock = db.lock().await;
                        let _ = record_applied_control_sqlite(
                            &lock.0,
                            CONTROL_KIND_FLEET_RECORD_STOP,
                            &stop.stop_id,
                            &stop.issued_at,
                            None,
                            &json,
                        );
                        let _ = record_outbound_fleet_record_stop_sqlite(&lock.0, stop);
                    }
                    #[cfg(not(feature = "sal-postgres"))]
                    {
                        let lock = db.lock().await;
                        let _ = record_applied_control_sqlite(
                            &lock.0,
                            CONTROL_KIND_FLEET_RECORD_STOP,
                            &stop.stop_id,
                            &stop.issued_at,
                            None,
                            &json,
                        );
                        let _ = record_outbound_fleet_record_stop_sqlite(&lock.0, stop);
                    }
                }
                stops_applied += 1;
            }
            Err(e) => {
                const M_PS_ACT: &str = "catchup (SAL): failed to actuate pulled SignedFleetRecordStop; leaving unclaimed";
                tracing::warn!(stop_id = %stop.stop_id, error = %e, "{M_PS_ACT}");
            }
        }
    }
    (stops_applied, intents_applied)
}
