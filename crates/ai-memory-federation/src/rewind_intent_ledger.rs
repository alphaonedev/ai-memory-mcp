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
//!
//! Hot-path reads execute pure `SELECT`s without running `CREATE TABLE` DDL
//! (returning empty / `false` if the table has not yet been provisioned);
//! writes execute `INSERT` directly and lazily create the table ONLY on a
//! missing-table error.

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension as _, params};

use super::rewind_intent::{
    FLEET_CONTROL_CATCHUP_MAX_AGE_SECS, FleetRecordStopAction, MAX_CONTROL_LOG_ENTRIES,
    SignedFleetRecordStop, SignedRewindIntent, verify_fleet_record_stop_for_catchup,
    verify_rewind_intent_for_catchup,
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

fn is_sqlite_missing_table(err: &rusqlite::Error) -> bool {
    err.to_string().contains("no such table")
}

#[cfg(feature = "sal-postgres")]
fn is_pg_undefined_table(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|code| code == "42P01")
}

fn catchup_cutoff_rfc3339() -> String {
    (chrono::Utc::now() - chrono::Duration::seconds(FLEET_CONTROL_CATCHUP_MAX_AGE_SECS))
        .to_rfc3339()
}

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
/// this SQLite store. Runs a pure `SELECT` with zero DDL on the hot path.
///
/// # Errors
///
/// Returns an error if SQLite fails for a reason other than a not-yet-created
/// ledger table.
pub fn is_control_applied_sqlite(
    conn: &Connection,
    entry_kind: &str,
    entry_id: &str,
) -> Result<bool> {
    let res: rusqlite::Result<Option<i64>> = conn
        .query_row(
            "SELECT 1 FROM fleet_control_ledger \
             WHERE entry_kind = ?1 AND entry_id = ?2 AND direction = ?3",
            params![entry_kind, entry_id, CONTROL_DIR_APPLIED],
            |r| r.get(0),
        )
        .optional();
    match res {
        Ok(exists) => Ok(exists.is_some()),
        Err(ref e) if is_sqlite_missing_table(e) => Ok(false),
        Err(e) => Err(e).context("query sqlite fleet_control_ledger applied"),
    }
}

fn insert_applied_sqlite_once(
    conn: &Connection,
    entry_kind: &str,
    entry_id: &str,
    issued_at: &str,
    root_namespace: Option<&str>,
    envelope_json: &str,
    now: &str,
) -> rusqlite::Result<usize> {
    conn.execute(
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
}

/// Durably record `(entry_kind, entry_id)` as applied **after** successful
/// local actuation (claim-after-apply). Returns `true` if newly inserted,
/// `false` if already present. Lazily creates the table ONLY if missing.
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
    let now = chrono::Utc::now().to_rfc3339();
    let n = match insert_applied_sqlite_once(
        conn,
        entry_kind,
        entry_id,
        issued_at,
        root_namespace,
        envelope_json,
        &now,
    ) {
        Ok(n) => n,
        Err(ref e) if is_sqlite_missing_table(e) => {
            ensure_fleet_control_ledger_sqlite(conn)?;
            insert_applied_sqlite_once(
                conn,
                entry_kind,
                entry_id,
                issued_at,
                root_namespace,
                envelope_json,
                &now,
            )
            .context("insert sqlite fleet_control_ledger applied")?
        }
        Err(e) => return Err(e).context("insert sqlite fleet_control_ledger applied"),
    };
    Ok(n == 1)
}

fn insert_outbound_sqlite_once(
    conn: &Connection,
    entry_kind: &str,
    entry_id: &str,
    issued_at: &str,
    root_namespace: Option<&str>,
    envelope_json: &str,
    now: &str,
) -> rusqlite::Result<usize> {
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
}

fn record_outbound_sqlite(
    conn: &Connection,
    entry_kind: &str,
    entry_id: &str,
    issued_at: &str,
    root_namespace: Option<&str>,
    envelope_json: &str,
) -> Result<()> {
    let now = chrono::Utc::now().to_rfc3339();
    match insert_outbound_sqlite_once(
        conn,
        entry_kind,
        entry_id,
        issued_at,
        root_namespace,
        envelope_json,
        &now,
    ) {
        Ok(_) => {}
        Err(ref e) if is_sqlite_missing_table(e) => {
            ensure_fleet_control_ledger_sqlite(conn)?;
            insert_outbound_sqlite_once(
                conn,
                entry_kind,
                entry_id,
                issued_at,
                root_namespace,
                envelope_json,
                &now,
            )
            .context("insert sqlite fleet_control_ledger outbound")?;
        }
        Err(e) => return Err(e).context("insert sqlite fleet_control_ledger outbound"),
    }
    // Keep outbound catch-up log bounded both by age (24h) and count cap.
    let cutoff = catchup_cutoff_rfc3339();
    let cap = i64::try_from(MAX_CONTROL_LOG_ENTRIES).unwrap_or(256);
    conn.execute(
        "DELETE FROM fleet_control_ledger \
         WHERE entry_kind = ?1 AND direction = ?2 \
           AND (issued_at < ?3 OR rowid NOT IN ( \
             SELECT rowid FROM fleet_control_ledger \
             WHERE entry_kind = ?1 AND direction = ?2 \
             ORDER BY issued_at DESC, rowid DESC \
             LIMIT ?4 \
           ))",
        params![entry_kind, CONTROL_DIR_OUTBOUND, cutoff, cap],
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
/// namespaces from SQLite `fleet_control_ledger` within the 24h catch-up
/// window (pure read, zero DDL).
#[must_use]
pub fn recent_rewind_intents_sqlite(
    conn: &Connection,
    since: Option<&str>,
) -> Vec<(SignedRewindIntent, Option<String>)> {
    let cutoff = catchup_cutoff_rfc3339();
    let since_filter = since.filter(|s| !s.is_empty());
    let sql = if since_filter.is_some() {
        "SELECT envelope_json, root_namespace FROM fleet_control_ledger \
         WHERE entry_kind = ?1 AND direction = ?2 AND issued_at >= ?3 AND issued_at > ?4 \
         ORDER BY issued_at ASC"
    } else {
        "SELECT envelope_json, root_namespace FROM fleet_control_ledger \
         WHERE entry_kind = ?1 AND direction = ?2 AND issued_at >= ?3 \
         ORDER BY issued_at ASC"
    };
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(ref e) if is_sqlite_missing_table(e) => return Vec::new(),
        Err(e) => {
            tracing::warn!(error = %e, "fleet_control_ledger: prepare recent_rewind_intents failed");
            return Vec::new();
        }
    };
    let rows: rusqlite::Result<Vec<(String, Option<String>)>> = if let Some(ts) = since_filter {
        stmt.query_map(
            params![CONTROL_KIND_REWIND_INTENT, CONTROL_DIR_OUTBOUND, cutoff, ts],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .and_then(Iterator::collect)
    } else {
        stmt.query_map(
            params![CONTROL_KIND_REWIND_INTENT, CONTROL_DIR_OUTBOUND, cutoff],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .and_then(Iterator::collect)
    };
    match rows {
        Ok(list) => list
            .into_iter()
            .filter_map(|(raw, ns)| serde_json::from_str(&raw).ok().map(|i| (i, ns)))
            .collect(),
        Err(ref e) if is_sqlite_missing_table(e) => Vec::new(),
        Err(e) => {
            tracing::warn!(error = %e, "fleet_control_ledger: query recent_rewind_intents failed");
            Vec::new()
        }
    }
}

/// Read recent outbound [`SignedFleetRecordStop`] rows from SQLite
/// `fleet_control_ledger` within the 24h catch-up window (pure read, zero DDL).
#[must_use]
pub fn recent_fleet_record_stops_sqlite(
    conn: &Connection,
    since: Option<&str>,
) -> Vec<SignedFleetRecordStop> {
    let cutoff = catchup_cutoff_rfc3339();
    let since_filter = since.filter(|s| !s.is_empty());
    let sql = if since_filter.is_some() {
        "SELECT envelope_json FROM fleet_control_ledger \
         WHERE entry_kind = ?1 AND direction = ?2 AND issued_at >= ?3 AND issued_at > ?4 \
         ORDER BY issued_at ASC"
    } else {
        "SELECT envelope_json FROM fleet_control_ledger \
         WHERE entry_kind = ?1 AND direction = ?2 AND issued_at >= ?3 \
         ORDER BY issued_at ASC"
    };
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(ref e) if is_sqlite_missing_table(e) => return Vec::new(),
        Err(e) => {
            tracing::warn!(error = %e, "fleet_control_ledger: prepare recent_fleet_record_stops failed");
            return Vec::new();
        }
    };
    let rows: rusqlite::Result<Vec<String>> = if let Some(ts) = since_filter {
        stmt.query_map(
            params![
                CONTROL_KIND_FLEET_RECORD_STOP,
                CONTROL_DIR_OUTBOUND,
                cutoff,
                ts
            ],
            |r| r.get(0),
        )
        .and_then(Iterator::collect)
    } else {
        stmt.query_map(
            params![CONTROL_KIND_FLEET_RECORD_STOP, CONTROL_DIR_OUTBOUND, cutoff],
            |r| r.get(0),
        )
        .and_then(Iterator::collect)
    };
    match rows {
        Ok(list) => list
            .into_iter()
            .filter_map(|raw| serde_json::from_str(&raw).ok())
            .collect(),
        Err(ref e) if is_sqlite_missing_table(e) => Vec::new(),
        Err(e) => {
            tracing::warn!(error = %e, "fleet_control_ledger: query recent_fleet_record_stops failed");
            Vec::new()
        }
    }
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

/// Acquire a PostgreSQL session advisory lock keyed on `(entry_kind, entry_id)`
/// to serialize concurrent check-actuate-claim deliveries (`#10830` `SEC-P0-1`).
/// Callers MUST pair every `Ok(conn)` with [`release_pg_control_lock`].
///
/// # Errors
///
/// Returns an error if acquiring a pooled connection or advisory lock fails.
#[cfg(feature = "sal-postgres")]
pub async fn acquire_pg_control_lock(
    pool: &sqlx::PgPool,
    entry_kind: &str,
    entry_id: &str,
) -> Result<sqlx::pool::PoolConnection<sqlx::Postgres>> {
    let mut conn = pool
        .acquire()
        .await
        .context("acquire pg connection for fleet control advisory lock")?;
    sqlx::query("SELECT pg_advisory_lock(hashtext($1), hashtext($2))")
        .bind(entry_kind)
        .bind(entry_id)
        .execute(&mut *conn)
        .await
        .context("acquire pg_advisory_lock for fleet control")?;
    Ok(conn)
}

/// Release a PostgreSQL session advisory lock previously acquired by
/// [`acquire_pg_control_lock`].
#[cfg(feature = "sal-postgres")]
pub async fn release_pg_control_lock(
    mut conn: sqlx::pool::PoolConnection<sqlx::Postgres>,
    entry_kind: &str,
    entry_id: &str,
) {
    if let Err(e) = sqlx::query("SELECT pg_advisory_unlock(hashtext($1), hashtext($2))")
        .bind(entry_kind)
        .bind(entry_id)
        .execute(&mut *conn)
        .await
    {
        tracing::warn!(
            entry_kind,
            entry_id,
            error = %e,
            "fleet_control_ledger: pg_advisory_unlock failed"
        );
    }
}

/// Return `true` if `(entry_kind, entry_id)` was already durably applied on
/// PostgreSQL. Pure `SELECT` with zero DDL on the hot path.
///
/// # Errors
///
/// Returns an error if PostgreSQL fails for a reason other than a missing
/// ledger table (`42P01`).
#[cfg(feature = "sal-postgres")]
pub async fn is_control_applied_pg(
    pool: &sqlx::PgPool,
    entry_kind: &str,
    entry_id: &str,
) -> Result<bool> {
    let res: std::result::Result<Option<(i32,)>, sqlx::Error> = sqlx::query_as(
        "SELECT 1 FROM fleet_control_ledger \
         WHERE entry_kind = $1 AND entry_id = $2 AND direction = $3",
    )
    .bind(entry_kind)
    .bind(entry_id)
    .bind(CONTROL_DIR_APPLIED)
    .fetch_optional(pool)
    .await;
    match res {
        Ok(row) => Ok(row.is_some()),
        Err(ref e) if is_pg_undefined_table(e) => Ok(false),
        Err(e) => Err(e).context("query postgres fleet_control_ledger applied"),
    }
}

#[cfg(feature = "sal-postgres")]
async fn insert_applied_pg_once(
    pool: &sqlx::PgPool,
    entry_kind: &str,
    entry_id: &str,
    issued_at: &str,
    root_namespace: Option<&str>,
    envelope_json: &str,
    now: &str,
) -> std::result::Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
    sqlx::query(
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
}

/// Durably record `(entry_kind, entry_id)` as applied on PostgreSQL **after**
/// successful actuation. Lazily creates the table ONLY if missing (`42P01`).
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
    let now = chrono::Utc::now().to_rfc3339();
    let res = match insert_applied_pg_once(
        pool,
        entry_kind,
        entry_id,
        issued_at,
        root_namespace,
        envelope_json,
        &now,
    )
    .await
    {
        Ok(r) => r,
        Err(ref e) if is_pg_undefined_table(e) => {
            ensure_fleet_control_ledger_pg(pool).await?;
            insert_applied_pg_once(
                pool,
                entry_kind,
                entry_id,
                issued_at,
                root_namespace,
                envelope_json,
                &now,
            )
            .await
            .context("insert postgres fleet_control_ledger applied")?
        }
        Err(e) => return Err(e).context("insert postgres fleet_control_ledger applied"),
    };
    Ok(res.rows_affected() == 1)
}

#[cfg(feature = "sal-postgres")]
async fn insert_outbound_pg_once(
    pool: &sqlx::PgPool,
    entry_kind: &str,
    entry_id: &str,
    issued_at: &str,
    root_namespace: Option<&str>,
    envelope_json: &str,
    now: &str,
) -> std::result::Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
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
    let now = chrono::Utc::now().to_rfc3339();
    match insert_outbound_pg_once(
        pool,
        entry_kind,
        entry_id,
        issued_at,
        root_namespace,
        envelope_json,
        &now,
    )
    .await
    {
        Ok(_) => {}
        Err(ref e) if is_pg_undefined_table(e) => {
            ensure_fleet_control_ledger_pg(pool).await?;
            insert_outbound_pg_once(
                pool,
                entry_kind,
                entry_id,
                issued_at,
                root_namespace,
                envelope_json,
                &now,
            )
            .await
            .context("insert postgres fleet_control_ledger outbound")?;
        }
        Err(e) => return Err(e).context("insert postgres fleet_control_ledger outbound"),
    }
    let cutoff = catchup_cutoff_rfc3339();
    let cap = i64::try_from(MAX_CONTROL_LOG_ENTRIES).unwrap_or(256);
    sqlx::query(
        "DELETE FROM fleet_control_ledger \
         WHERE entry_kind = $1 AND direction = $2 \
           AND (issued_at < $3 OR entry_id NOT IN ( \
             SELECT entry_id FROM fleet_control_ledger \
             WHERE entry_kind = $1 AND direction = $2 \
             ORDER BY issued_at DESC, entry_id DESC \
             LIMIT $4 \
           ))",
    )
    .bind(entry_kind)
    .bind(CONTROL_DIR_OUTBOUND)
    .bind(cutoff)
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

/// Read recent outbound [`SignedRewindIntent`] rows from PostgreSQL within the
/// 24h catch-up window (pure read, zero DDL).
#[cfg(feature = "sal-postgres")]
pub async fn recent_rewind_intents_pg(
    pool: &sqlx::PgPool,
    since: Option<&str>,
) -> Vec<(SignedRewindIntent, Option<String>)> {
    let cutoff = catchup_cutoff_rfc3339();
    let res: std::result::Result<Vec<(String, Option<String>)>, sqlx::Error> =
        match since.filter(|s| !s.is_empty()) {
            Some(ts) => {
                sqlx::query_as(
                    "SELECT envelope_json, root_namespace FROM fleet_control_ledger \
                     WHERE entry_kind = $1 AND direction = $2 AND issued_at >= $3 AND issued_at > $4 \
                     ORDER BY issued_at ASC",
                )
                .bind(CONTROL_KIND_REWIND_INTENT)
                .bind(CONTROL_DIR_OUTBOUND)
                .bind(&cutoff)
                .bind(ts)
                .fetch_all(pool)
                .await
            }
            None => {
                sqlx::query_as(
                    "SELECT envelope_json, root_namespace FROM fleet_control_ledger \
                     WHERE entry_kind = $1 AND direction = $2 AND issued_at >= $3 \
                     ORDER BY issued_at ASC",
                )
                .bind(CONTROL_KIND_REWIND_INTENT)
                .bind(CONTROL_DIR_OUTBOUND)
                .bind(&cutoff)
                .fetch_all(pool)
                .await
            }
        };
    match res {
        Ok(rows) => rows
            .into_iter()
            .filter_map(|(raw, ns)| serde_json::from_str(&raw).ok().map(|i| (i, ns)))
            .collect(),
        Err(ref e) if is_pg_undefined_table(e) => Vec::new(),
        Err(e) => {
            tracing::warn!(error = %e, "fleet_control_ledger(pg): query recent_rewind_intents failed");
            Vec::new()
        }
    }
}

/// Read recent outbound [`SignedFleetRecordStop`] rows from PostgreSQL within
/// the 24h catch-up window (pure read, zero DDL).
#[cfg(feature = "sal-postgres")]
pub async fn recent_fleet_record_stops_pg(
    pool: &sqlx::PgPool,
    since: Option<&str>,
) -> Vec<SignedFleetRecordStop> {
    let cutoff = catchup_cutoff_rfc3339();
    let res: std::result::Result<Vec<(String,)>, sqlx::Error> =
        match since.filter(|s| !s.is_empty()) {
            Some(ts) => {
                sqlx::query_as(
                    "SELECT envelope_json FROM fleet_control_ledger \
                     WHERE entry_kind = $1 AND direction = $2 AND issued_at >= $3 AND issued_at > $4 \
                     ORDER BY issued_at ASC",
                )
                .bind(CONTROL_KIND_FLEET_RECORD_STOP)
                .bind(CONTROL_DIR_OUTBOUND)
                .bind(&cutoff)
                .bind(ts)
                .fetch_all(pool)
                .await
            }
            None => {
                sqlx::query_as(
                    "SELECT envelope_json FROM fleet_control_ledger \
                     WHERE entry_kind = $1 AND direction = $2 AND issued_at >= $3 \
                     ORDER BY issued_at ASC",
                )
                .bind(CONTROL_KIND_FLEET_RECORD_STOP)
                .bind(CONTROL_DIR_OUTBOUND)
                .bind(&cutoff)
                .fetch_all(pool)
                .await
            }
        };
    match res {
        Ok(rows) => rows
            .into_iter()
            .filter_map(|(raw,)| serde_json::from_str(&raw).ok())
            .collect(),
        Err(ref e) if is_pg_undefined_table(e) => Vec::new(),
        Err(e) => {
            tracing::warn!(error = %e, "fleet_control_ledger(pg): query recent_fleet_record_stops failed");
            Vec::new()
        }
    }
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
        .map(|items| {
            items
                .iter()
                .filter_map(|v| serde_json::from_value::<SignedFleetRecordStop>(v.clone()).ok())
                .collect()
        })
        .unwrap_or_default();
    let intents = body
        .get(crate::receive_auth::LANE_REWIND_INTENTS)
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| serde_json::from_value::<SignedRewindIntent>(v.clone()).ok())
                .collect()
        })
        .unwrap_or_default();
    (stops, intents)
}

/// Apply verified pulled `fleet_record_stops` matching `action_filter` (`None`
/// = all actions) onto SQLite with 24h catch-up verification and
/// claim-after-apply durability (`#10830` `SEC-P0-1`).
pub fn apply_pulled_fleet_stops_sqlite(
    conn: &Connection,
    stops: &[SignedFleetRecordStop],
    peer_id: &str,
    action_filter: Option<FleetRecordStopAction>,
) -> usize {
    let mut stops_applied = 0usize;
    for stop in stops {
        if action_filter.is_some_and(|want| stop.action != want) {
            continue;
        }
        if let Err(e) = verify_fleet_record_stop_for_catchup(stop) {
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
                match serde_json::to_string(stop) {
                    Ok(json) => {
                        if let Err(e) = record_applied_control_sqlite(
                            conn,
                            CONTROL_KIND_FLEET_RECORD_STOP,
                            &stop.stop_id,
                            &stop.issued_at,
                            None,
                            &json,
                        ) {
                            tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup: failed to persist applied stop claim");
                        }
                    }
                    Err(e) => {
                        tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup: failed to serialize stop for ledger");
                    }
                }
                if let Err(e) = record_outbound_fleet_record_stop_sqlite(conn, stop) {
                    tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup: failed to record outbound stop");
                }
                stops_applied += 1;
            }
            Err(e) => {
                const M_PS_ACT: &str =
                    "catchup: failed to actuate pulled SignedFleetRecordStop; leaving unclaimed";
                tracing::warn!(stop_id = %stop.stop_id, error = %e, "{M_PS_ACT}");
            }
        }
    }
    stops_applied
}

/// Apply verified pulled `rewind_intents` onto SQLite with 24h catch-up
/// verification, namespace scope enforcement, and claim-after-apply durability
/// (`#10830` `SEC-P0-1`).
pub fn apply_pulled_rewind_intents_sqlite(
    conn: &Connection,
    intents: &[SignedRewindIntent],
    peer_id: &str,
    attest_cfg: &crate::peer_attestation::PeerAttestationConfig,
    require_push_ns_scope: bool,
) -> usize {
    let by_id_needs_stored =
        crate::receive_auth::peer_declares_namespace_scope(Some(peer_id), attest_cfg);
    let mut intents_applied = 0usize;
    for intent in intents {
        if let Err(e) = verify_rewind_intent_for_catchup(intent) {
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
                match serde_json::to_string(intent) {
                    Ok(json) => {
                        if let Err(e) = record_applied_control_sqlite(
                            conn,
                            CONTROL_KIND_REWIND_INTENT,
                            &intent.intent_id,
                            &intent.issued_at,
                            Some(&stored_ns),
                            &json,
                        ) {
                            tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup: failed to persist applied intent claim");
                        }
                    }
                    Err(e) => {
                        tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup: failed to serialize intent for ledger");
                    }
                }
                if let Err(e) = record_outbound_rewind_intent_sqlite(conn, intent, Some(&stored_ns))
                {
                    tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup: failed to record outbound intent");
                }
                intents_applied += 1;
            }
            Err(e) => {
                const M_PI_ACT: &str =
                    "catchup: failed to execute pulled SignedRewindIntent; leaving unclaimed";
                tracing::warn!(intent_id = %intent.intent_id, root_id = %intent.root_id, error = %e, "{M_PI_ACT}");
            }
        }
    }
    intents_applied
}

/// Convenience wrapper applying pulled `Lift` stops, then `rewind_intents`,
/// then `Engage` stops onto SQLite (`#10830` `SEC-P0-1`).
pub fn apply_pulled_fleet_control_sqlite(
    conn: &Connection,
    stops: &[SignedFleetRecordStop],
    intents: &[SignedRewindIntent],
    peer_id: &str,
    attest_cfg: &crate::peer_attestation::PeerAttestationConfig,
    require_push_ns_scope: bool,
) -> (usize, usize) {
    let lifted =
        apply_pulled_fleet_stops_sqlite(conn, stops, peer_id, Some(FleetRecordStopAction::Lift));
    let intents_applied = apply_pulled_rewind_intents_sqlite(
        conn,
        intents,
        peer_id,
        attest_cfg,
        require_push_ns_scope,
    );
    let engaged =
        apply_pulled_fleet_stops_sqlite(conn, stops, peer_id, Some(FleetRecordStopAction::Engage));
    (lifted + engaged, intents_applied)
}

/// Apply verified pulled `fleet_record_stops` matching `action_filter` through
/// a SAL `MemoryStore` with Postgres advisory-lock serialization (`#10830`).
#[cfg(feature = "sal")]
pub async fn apply_pulled_fleet_stops_store(
    store: &dyn crate::store::MemoryStore,
    db: &crate::db_handle::Db,
    stops: &[SignedFleetRecordStop],
    peer_id: &str,
    action_filter: Option<FleetRecordStopAction>,
) -> usize {
    if stops.is_empty() {
        return 0;
    }
    #[cfg(feature = "sal-postgres")]
    let pg_pool = store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
        .map(|pg| pg.pool().clone());
    #[cfg(not(feature = "sal-postgres"))]
    let pg_pool: Option<()> = None;

    let mut stops_applied = 0usize;
    for stop in stops {
        if action_filter.is_some_and(|want| stop.action != want) {
            continue;
        }
        if let Err(e) = verify_fleet_record_stop_for_catchup(stop) {
            const M_PS_REJ: &str = "catchup (SAL): rejected pulled SignedFleetRecordStop";
            tracing::warn!(stop_id = %stop.stop_id, peer_id = %peer_id, error = %e, "{M_PS_REJ}");
            continue;
        }
        #[cfg(feature = "sal-postgres")]
        let pg_lock = if let Some(ref pool) = pg_pool {
            match acquire_pg_control_lock(pool, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id).await
            {
                Ok(c) => Some(c),
                Err(e) => {
                    tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup (SAL): failed to acquire pg advisory lock for stop");
                    continue;
                }
            }
        } else {
            None
        };

        let check_res = {
            #[cfg(feature = "sal-postgres")]
            if let Some(ref pool) = pg_pool {
                is_control_applied_pg(pool, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id).await
            } else {
                let lock = db.lock().await;
                is_control_applied_sqlite(&lock.0, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id)
            }
            #[cfg(not(feature = "sal-postgres"))]
            {
                let _ = &pg_pool;
                let lock = db.lock().await;
                is_control_applied_sqlite(&lock.0, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id)
            }
        };
        let already_applied = match check_res {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup (SAL): fleet_control_ledger check failed for stop");
                #[cfg(feature = "sal-postgres")]
                if let Some(conn) = pg_lock {
                    release_pg_control_lock(conn, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id)
                        .await;
                }
                continue;
            }
        };
        if already_applied {
            #[cfg(feature = "sal-postgres")]
            if let Some(conn) = pg_lock {
                release_pg_control_lock(conn, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id).await;
            }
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
                match serde_json::to_string(stop) {
                    Ok(json) => {
                        #[cfg(feature = "sal-postgres")]
                        if let Some(ref pool) = pg_pool {
                            if let Err(e) = record_applied_control_pg(
                                pool,
                                CONTROL_KIND_FLEET_RECORD_STOP,
                                &stop.stop_id,
                                &stop.issued_at,
                                None,
                                &json,
                            )
                            .await
                            {
                                tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup (SAL): failed to persist applied stop claim on pg");
                            }
                            if let Err(e) = record_outbound_fleet_record_stop_pg(pool, stop).await {
                                tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup (SAL): failed to record outbound stop on pg");
                            }
                        } else {
                            let lock = db.lock().await;
                            if let Err(e) = record_applied_control_sqlite(
                                &lock.0,
                                CONTROL_KIND_FLEET_RECORD_STOP,
                                &stop.stop_id,
                                &stop.issued_at,
                                None,
                                &json,
                            ) {
                                tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup (SAL): failed to persist applied stop claim on sqlite");
                            }
                            if let Err(e) = record_outbound_fleet_record_stop_sqlite(&lock.0, stop)
                            {
                                tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup (SAL): failed to record outbound stop on sqlite");
                            }
                        }
                        #[cfg(not(feature = "sal-postgres"))]
                        {
                            let lock = db.lock().await;
                            if let Err(e) = record_applied_control_sqlite(
                                &lock.0,
                                CONTROL_KIND_FLEET_RECORD_STOP,
                                &stop.stop_id,
                                &stop.issued_at,
                                None,
                                &json,
                            ) {
                                tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup (SAL): failed to persist applied stop claim on sqlite");
                            }
                            if let Err(e) = record_outbound_fleet_record_stop_sqlite(&lock.0, stop)
                            {
                                tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup (SAL): failed to record outbound stop on sqlite");
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup (SAL): failed to serialize stop for ledger");
                    }
                }
                stops_applied += 1;
            }
            Err(e) => {
                const M_PS_ACT: &str = "catchup (SAL): failed to actuate pulled SignedFleetRecordStop; leaving unclaimed";
                tracing::warn!(stop_id = %stop.stop_id, error = %e, "{M_PS_ACT}");
            }
        }
        #[cfg(feature = "sal-postgres")]
        if let Some(conn) = pg_lock {
            release_pg_control_lock(conn, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id).await;
        }
    }
    stops_applied
}

/// Apply verified pulled `rewind_intents` through a SAL `MemoryStore` using
/// the caller's existing allowlisted `probe_ctx` (C8) and Postgres advisory
/// lock serialization (`#10830` `SEC-P0-1`).
#[cfg(feature = "sal")]
pub async fn apply_pulled_rewind_intents_store(
    store: &dyn crate::store::MemoryStore,
    db: &crate::db_handle::Db,
    probe_ctx: &crate::store::CallerContext,
    intents: &[SignedRewindIntent],
    peer_id: &str,
    attest_cfg: &crate::peer_attestation::PeerAttestationConfig,
    require_push_ns_scope: bool,
) -> usize {
    if intents.is_empty() {
        return 0;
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
    let mut intents_applied = 0usize;
    for intent in intents {
        if let Err(e) = verify_rewind_intent_for_catchup(intent) {
            const M_PI_REJ: &str = "catchup (SAL): rejected pulled SignedRewindIntent";
            tracing::warn!(intent_id = %intent.intent_id, peer_id = %peer_id, error = %e, "{M_PI_REJ}");
            continue;
        }
        #[cfg(feature = "sal-postgres")]
        let pg_lock = if let Some(ref pool) = pg_pool {
            match acquire_pg_control_lock(pool, CONTROL_KIND_REWIND_INTENT, &intent.intent_id).await
            {
                Ok(c) => Some(c),
                Err(e) => {
                    tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup (SAL): failed to acquire pg advisory lock for intent");
                    continue;
                }
            }
        } else {
            None
        };

        let check_res = {
            #[cfg(feature = "sal-postgres")]
            if let Some(ref pool) = pg_pool {
                is_control_applied_pg(pool, CONTROL_KIND_REWIND_INTENT, &intent.intent_id).await
            } else {
                let lock = db.lock().await;
                is_control_applied_sqlite(&lock.0, CONTROL_KIND_REWIND_INTENT, &intent.intent_id)
            }
            #[cfg(not(feature = "sal-postgres"))]
            {
                let _ = &pg_pool;
                let lock = db.lock().await;
                is_control_applied_sqlite(&lock.0, CONTROL_KIND_REWIND_INTENT, &intent.intent_id)
            }
        };
        let already_applied = match check_res {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup (SAL): fleet_control_ledger check failed for intent");
                #[cfg(feature = "sal-postgres")]
                if let Some(conn) = pg_lock {
                    release_pg_control_lock(conn, CONTROL_KIND_REWIND_INTENT, &intent.intent_id)
                        .await;
                }
                continue;
            }
        };
        if already_applied {
            #[cfg(feature = "sal-postgres")]
            if let Some(conn) = pg_lock {
                release_pg_control_lock(conn, CONTROL_KIND_REWIND_INTENT, &intent.intent_id).await;
            }
            continue;
        }
        let stored_ns = match store.namespace_by_id(probe_ctx, &intent.root_id).await {
            Ok(Some(ns)) => ns,
            Ok(None) => {
                #[cfg(feature = "sal-postgres")]
                if let Some(conn) = pg_lock {
                    release_pg_control_lock(conn, CONTROL_KIND_REWIND_INTENT, &intent.intent_id)
                        .await;
                }
                continue;
            }
            Err(e) => {
                const M_PI_NS: &str =
                    "catchup (SAL): root namespace lookup failed for pulled intent";
                tracing::warn!(intent_id = %intent.intent_id, root_id = %intent.root_id, error = %e, "{M_PI_NS}");
                #[cfg(feature = "sal-postgres")]
                if let Some(conn) = pg_lock {
                    release_pg_control_lock(conn, CONTROL_KIND_REWIND_INTENT, &intent.intent_id)
                        .await;
                }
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
            #[cfg(feature = "sal-postgres")]
            if let Some(conn) = pg_lock {
                release_pg_control_lock(conn, CONTROL_KIND_REWIND_INTENT, &intent.intent_id).await;
            }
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
                match serde_json::to_string(intent) {
                    Ok(json) => {
                        #[cfg(feature = "sal-postgres")]
                        if let Some(ref pool) = pg_pool {
                            if let Err(e) = record_applied_control_pg(
                                pool,
                                CONTROL_KIND_REWIND_INTENT,
                                &intent.intent_id,
                                &intent.issued_at,
                                Some(&stored_ns),
                                &json,
                            )
                            .await
                            {
                                tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup (SAL): failed to persist applied intent claim on pg");
                            }
                            if let Err(e) =
                                record_outbound_rewind_intent_pg(pool, intent, Some(&stored_ns))
                                    .await
                            {
                                tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup (SAL): failed to record outbound intent on pg");
                            }
                        } else {
                            let lock = db.lock().await;
                            if let Err(e) = record_applied_control_sqlite(
                                &lock.0,
                                CONTROL_KIND_REWIND_INTENT,
                                &intent.intent_id,
                                &intent.issued_at,
                                Some(&stored_ns),
                                &json,
                            ) {
                                tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup (SAL): failed to persist applied intent claim on sqlite");
                            }
                            if let Err(e) = record_outbound_rewind_intent_sqlite(
                                &lock.0,
                                intent,
                                Some(&stored_ns),
                            ) {
                                tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup (SAL): failed to record outbound intent on sqlite");
                            }
                        }
                        #[cfg(not(feature = "sal-postgres"))]
                        {
                            let lock = db.lock().await;
                            if let Err(e) = record_applied_control_sqlite(
                                &lock.0,
                                CONTROL_KIND_REWIND_INTENT,
                                &intent.intent_id,
                                &intent.issued_at,
                                Some(&stored_ns),
                                &json,
                            ) {
                                tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup (SAL): failed to persist applied intent claim on sqlite");
                            }
                            if let Err(e) = record_outbound_rewind_intent_sqlite(
                                &lock.0,
                                intent,
                                Some(&stored_ns),
                            ) {
                                tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup (SAL): failed to record outbound intent on sqlite");
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup (SAL): failed to serialize intent for ledger");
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
        #[cfg(feature = "sal-postgres")]
        if let Some(conn) = pg_lock {
            release_pg_control_lock(conn, CONTROL_KIND_REWIND_INTENT, &intent.intent_id).await;
        }
    }
    intents_applied
}

/// Convenience wrapper applying pulled `Lift` stops, then `rewind_intents`,
/// then `Engage` stops through a SAL `MemoryStore` (`#10830` `SEC-P0-1`).
#[cfg(feature = "sal")]
#[allow(clippy::too_many_arguments)]
pub async fn apply_pulled_fleet_control_store(
    store: &dyn crate::store::MemoryStore,
    db: &crate::db_handle::Db,
    probe_ctx: &crate::store::CallerContext,
    stops: &[SignedFleetRecordStop],
    intents: &[SignedRewindIntent],
    peer_id: &str,
    attest_cfg: &crate::peer_attestation::PeerAttestationConfig,
    require_push_ns_scope: bool,
) -> (usize, usize) {
    let lifted = apply_pulled_fleet_stops_store(
        store,
        db,
        stops,
        peer_id,
        Some(FleetRecordStopAction::Lift),
    )
    .await;
    let intents_applied = apply_pulled_rewind_intents_store(
        store,
        db,
        probe_ctx,
        intents,
        peer_id,
        attest_cfg,
        require_push_ns_scope,
    )
    .await;
    let engaged = apply_pulled_fleet_stops_store(
        store,
        db,
        stops,
        peer_id,
        Some(FleetRecordStopAction::Engage),
    )
    .await;
    (lifted + engaged, intents_applied)
}
