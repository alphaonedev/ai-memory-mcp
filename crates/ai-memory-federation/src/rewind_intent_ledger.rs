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

fn is_sqlite_missing_table(err: &rusqlite::Error) -> bool {
    err.to_string()
        .contains(crate::models::field_names::SQLITE_NO_SUCH_TABLE)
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
// SAL `fleet_control_ledger` helpers (`--features sal`) — zero downcasting
// ---------------------------------------------------------------------------

/// Record an outbound [`SignedRewindIntent`] through the SAL [`MemoryStore`].
///
/// # Errors
///
/// Returns an error if serialization or store persistence fails.
#[cfg(feature = "sal")]
pub async fn record_outbound_rewind_intent_store(
    store: &dyn crate::store::MemoryStore,
    intent: &SignedRewindIntent,
    root_namespace: Option<&str>,
) -> Result<()> {
    let json = serde_json::to_string(intent).context("serialize rewind intent")?;
    let cutoff = catchup_cutoff_rfc3339();
    store
        .fleet_control_record_outbound(
            CONTROL_KIND_REWIND_INTENT,
            &intent.intent_id,
            &intent.issued_at,
            root_namespace,
            &json,
            &cutoff,
            MAX_CONTROL_LOG_ENTRIES,
        )
        .await
        .map_err(anyhow::Error::from)
        .context("fleet_control_ledger(sal): record outbound intent")
}

/// Record an outbound [`SignedFleetRecordStop`] through the SAL [`MemoryStore`].
///
/// # Errors
///
/// Returns an error if serialization or store persistence fails.
#[cfg(feature = "sal")]
pub async fn record_outbound_fleet_record_stop_store(
    store: &dyn crate::store::MemoryStore,
    stop: &SignedFleetRecordStop,
) -> Result<()> {
    let json = serde_json::to_string(stop).context("serialize fleet record stop")?;
    let cutoff = catchup_cutoff_rfc3339();
    store
        .fleet_control_record_outbound(
            CONTROL_KIND_FLEET_RECORD_STOP,
            &stop.stop_id,
            &stop.issued_at,
            None,
            &json,
            &cutoff,
            MAX_CONTROL_LOG_ENTRIES,
        )
        .await
        .map_err(anyhow::Error::from)
        .context("fleet_control_ledger(sal): record outbound stop")
}

/// Read recent outbound [`SignedRewindIntent`] rows through the SAL [`MemoryStore`].
#[cfg(feature = "sal")]
pub async fn recent_rewind_intents_store(
    store: &dyn crate::store::MemoryStore,
    since: Option<&str>,
) -> Vec<(SignedRewindIntent, Option<String>)> {
    let cutoff = catchup_cutoff_rfc3339();
    match store
        .fleet_control_recent_outbound(
            CONTROL_KIND_REWIND_INTENT,
            since,
            &cutoff,
            MAX_CONTROL_LOG_ENTRIES,
        )
        .await
    {
        Ok(rows) => rows
            .into_iter()
            .filter_map(|(raw, ns)| serde_json::from_str(&raw).ok().map(|i| (i, ns)))
            .collect(),
        Err(e) => {
            tracing::warn!(error = %e, "fleet_control_ledger(sal): query recent_rewind_intents failed");
            Vec::new()
        }
    }
}

/// Read recent outbound [`SignedFleetRecordStop`] rows through the SAL [`MemoryStore`].
#[cfg(feature = "sal")]
pub async fn recent_fleet_record_stops_store(
    store: &dyn crate::store::MemoryStore,
    since: Option<&str>,
) -> Vec<SignedFleetRecordStop> {
    let cutoff = catchup_cutoff_rfc3339();
    match store
        .fleet_control_recent_outbound(
            CONTROL_KIND_FLEET_RECORD_STOP,
            since,
            &cutoff,
            MAX_CONTROL_LOG_ENTRIES,
        )
        .await
    {
        Ok(rows) => rows
            .into_iter()
            .filter_map(|(raw, _)| serde_json::from_str(&raw).ok())
            .collect(),
        Err(e) => {
            tracing::warn!(error = %e, "fleet_control_ledger(sal): query recent_fleet_record_stops failed");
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
/// a SAL `MemoryStore` with backend-provided advisory-lock serialization (`#10830`).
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
        let ctrl_lock = match store
            .fleet_control_acquire_lock(CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id)
            .await
        {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup (SAL): failed to acquire control lock for stop");
                continue;
            }
        };

        let check_res = match store
            .fleet_control_is_applied(CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id)
            .await
        {
            Ok(v) => Ok(v),
            Err(crate::store::StoreError::UnsupportedCapability { .. }) => {
                let lock = db.lock().await;
                is_control_applied_sqlite(&lock.0, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id)
            }
            Err(e) => Err(anyhow::anyhow!(e)),
        };
        let already_applied = match check_res {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup (SAL): fleet_control_ledger check failed for stop");
                if let Some(tx) = ctrl_lock {
                    tx.release().await;
                }
                continue;
            }
        };
        if already_applied {
            if let Some(tx) = ctrl_lock {
                tx.release().await;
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
                        match store
                            .fleet_control_record_applied(
                                CONTROL_KIND_FLEET_RECORD_STOP,
                                &stop.stop_id,
                                &stop.issued_at,
                                None,
                                &json,
                            )
                            .await
                        {
                            Ok(_) => {}
                            Err(crate::store::StoreError::UnsupportedCapability { .. }) => {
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
                            }
                            Err(e) => {
                                tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup (SAL): failed to persist applied stop claim");
                            }
                        }
                        match record_outbound_fleet_record_stop_store(store, stop).await {
                            Ok(()) => {}
                            Err(e)
                                if matches!(
                                    e.downcast_ref::<crate::store::StoreError>(),
                                    Some(crate::store::StoreError::UnsupportedCapability { .. })
                                ) =>
                            {
                                let lock = db.lock().await;
                                if let Err(sq_err) =
                                    record_outbound_fleet_record_stop_sqlite(&lock.0, stop)
                                {
                                    tracing::warn!(stop_id = %stop.stop_id, error = %sq_err, "catchup (SAL): failed to record outbound stop on sqlite");
                                }
                            }
                            Err(e) => {
                                tracing::warn!(stop_id = %stop.stop_id, error = %e, "catchup (SAL): failed to record outbound stop on SAL store");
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
        if let Some(tx) = ctrl_lock {
            tx.release().await;
        }
    }
    stops_applied
}

/// Apply verified pulled `rewind_intents` through a SAL `MemoryStore` using
/// the caller's existing allowlisted `probe_ctx` (C8) and backend advisory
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
    let by_id_needs_stored =
        crate::receive_auth::peer_declares_namespace_scope(Some(peer_id), attest_cfg);
    let mut intents_applied = 0usize;
    for intent in intents {
        if let Err(e) = verify_rewind_intent_for_catchup(intent) {
            const M_PI_REJ: &str = "catchup (SAL): rejected pulled SignedRewindIntent";
            tracing::warn!(intent_id = %intent.intent_id, peer_id = %peer_id, error = %e, "{M_PI_REJ}");
            continue;
        }
        let ctrl_lock = match store
            .fleet_control_acquire_lock(CONTROL_KIND_REWIND_INTENT, &intent.intent_id)
            .await
        {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup (SAL): failed to acquire control lock for intent");
                continue;
            }
        };

        let check_res = match store
            .fleet_control_is_applied(CONTROL_KIND_REWIND_INTENT, &intent.intent_id)
            .await
        {
            Ok(v) => Ok(v),
            Err(crate::store::StoreError::UnsupportedCapability { .. }) => {
                let lock = db.lock().await;
                is_control_applied_sqlite(&lock.0, CONTROL_KIND_REWIND_INTENT, &intent.intent_id)
            }
            Err(e) => Err(anyhow::anyhow!(e)),
        };
        let already_applied = match check_res {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup (SAL): fleet_control_ledger check failed for intent");
                if let Some(tx) = ctrl_lock {
                    tx.release().await;
                }
                continue;
            }
        };
        if already_applied {
            if let Some(tx) = ctrl_lock {
                tx.release().await;
            }
            continue;
        }
        let stored_ns = match store.namespace_by_id(probe_ctx, &intent.root_id).await {
            Ok(Some(ns)) => ns,
            Ok(None) => {
                if let Some(tx) = ctrl_lock {
                    tx.release().await;
                }
                continue;
            }
            Err(e) => {
                const M_PI_NS: &str =
                    "catchup (SAL): root namespace lookup failed for pulled intent";
                tracing::warn!(intent_id = %intent.intent_id, root_id = %intent.root_id, error = %e, "{M_PI_NS}");
                if let Some(tx) = ctrl_lock {
                    tx.release().await;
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
            if let Some(tx) = ctrl_lock {
                tx.release().await;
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
                        match store
                            .fleet_control_record_applied(
                                CONTROL_KIND_REWIND_INTENT,
                                &intent.intent_id,
                                &intent.issued_at,
                                Some(&stored_ns),
                                &json,
                            )
                            .await
                        {
                            Ok(_) => {}
                            Err(crate::store::StoreError::UnsupportedCapability { .. }) => {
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
                            }
                            Err(e) => {
                                tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup (SAL): failed to persist applied intent claim");
                            }
                        }
                        match record_outbound_rewind_intent_store(store, intent, Some(&stored_ns))
                            .await
                        {
                            Ok(()) => {}
                            Err(e)
                                if matches!(
                                    e.downcast_ref::<crate::store::StoreError>(),
                                    Some(crate::store::StoreError::UnsupportedCapability { .. })
                                ) =>
                            {
                                let lock = db.lock().await;
                                if let Err(sq_err) = record_outbound_rewind_intent_sqlite(
                                    &lock.0,
                                    intent,
                                    Some(&stored_ns),
                                ) {
                                    tracing::warn!(intent_id = %intent.intent_id, error = %sq_err, "catchup (SAL): failed to record outbound intent on sqlite");
                                }
                            }
                            Err(e) => {
                                tracing::warn!(intent_id = %intent.intent_id, error = %e, "catchup (SAL): failed to record outbound intent on SAL store");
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
        if let Some(tx) = ctrl_lock {
            tx.release().await;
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

#[cfg(test)]
mod ledger_unit_tests {
    use super::*;
    use serde_json::json;

    fn sample_stop(stop_id: &str, issued_at: &str) -> SignedFleetRecordStop {
        SignedFleetRecordStop {
            stop_id: stop_id.to_string(),
            origin_node_id: "node-a".to_string(),
            action: FleetRecordStopAction::Engage,
            freeze_reads: false,
            reason: "test-stop".to_string(),
            issued_at: issued_at.to_string(),
            signer_key_id: "ai:op".to_string(),
            ed25519_sig: String::new(),
        }
    }

    fn sample_intent(intent_id: &str, root_id: &str, issued_at: &str) -> SignedRewindIntent {
        SignedRewindIntent {
            intent_id: intent_id.to_string(),
            origin_node_id: "node-a".to_string(),
            root_id: root_id.to_string(),
            max_depth: 4,
            include_recall_consumers: false,
            reason: "test-rewind".to_string(),
            issued_at: issued_at.to_string(),
            signer_key_id: "ai:op".to_string(),
            ed25519_sig: String::new(),
        }
    }

    #[test]
    fn sqlite_fleet_control_ledger_lazy_ddl_since_filters_and_extract() {
        let conn = crate::db::open(std::path::Path::new(":memory:")).expect("mem conn");
        conn.execute("DROP TABLE IF EXISTS fleet_control_ledger", [])
            .expect("drop ledger");
        let now = chrono::Utc::now().to_rfc3339();
        let earlier = (chrono::Utc::now() - chrono::Duration::minutes(5)).to_rfc3339();

        // Pure reads on fresh DB without table return empty/false (zero DDL).
        assert!(!is_control_applied_sqlite(&conn, CONTROL_KIND_REWIND_INTENT, "i1").unwrap());
        assert!(recent_rewind_intents_sqlite(&conn, None).is_empty());
        assert!(recent_rewind_intents_sqlite(&conn, Some(&earlier)).is_empty());
        assert!(recent_fleet_record_stops_sqlite(&conn, None).is_empty());
        assert!(recent_fleet_record_stops_sqlite(&conn, Some(&earlier)).is_empty());

        // Lazy-create on write (applied + duplicate)
        assert!(
            record_applied_control_sqlite(
                &conn,
                CONTROL_KIND_REWIND_INTENT,
                "i1",
                &now,
                Some("ns-a"),
                "{}"
            )
            .unwrap()
        );
        assert!(
            !record_applied_control_sqlite(
                &conn,
                CONTROL_KIND_REWIND_INTENT,
                "i1",
                &now,
                Some("ns-a"),
                "{}"
            )
            .unwrap()
        );
        assert!(is_control_applied_sqlite(&conn, CONTROL_KIND_REWIND_INTENT, "i1").unwrap());

        // Outbound rewind intents + fleet record stops + since filtering
        let conn2 = crate::db::open(std::path::Path::new(":memory:")).expect("mem conn2");
        conn2
            .execute("DROP TABLE IF EXISTS fleet_control_ledger", [])
            .expect("drop ledger2");
        let intent = sample_intent("intent-1", "root-1", &now);
        let stop = sample_stop("stop-1", &now);
        record_outbound_rewind_intent_sqlite(&conn2, &intent, Some("ns-a")).unwrap();
        record_outbound_fleet_record_stop_sqlite(&conn2, &stop).unwrap();

        assert_eq!(recent_rewind_intents_sqlite(&conn2, None).len(), 1);
        assert_eq!(
            recent_rewind_intents_sqlite(&conn2, Some(&earlier)).len(),
            1
        );
        assert_eq!(recent_fleet_record_stops_sqlite(&conn2, None).len(), 1);
        assert_eq!(
            recent_fleet_record_stops_sqlite(&conn2, Some(&earlier)).len(),
            1
        );

        // extract_pulled_fleet_control handles empty + populated envelopes
        let (empty_s, empty_i) = extract_pulled_fleet_control(&json!({}));
        assert!(empty_s.is_empty() && empty_i.is_empty());
        let body = json!({
            (crate::receive_auth::LANE_FLEET_RECORD_STOPS): [stop, {"bad": 1}],
            (crate::receive_auth::LANE_REWIND_INTENTS): [intent, {"bad": 2}],
        });
        let (stops, intents) = extract_pulled_fleet_control(&body);
        assert_eq!(stops.len(), 1);
        assert_eq!(intents.len(), 1);

        // Unsigned pulled envelopes are rejected fail-closed (0 applied)
        let db_conn = crate::db::open(std::path::Path::new(":memory:")).expect("open db");
        assert_eq!(
            apply_pulled_fleet_stops_sqlite(
                &db_conn,
                &stops,
                "peer-x",
                Some(FleetRecordStopAction::Lift)
            ),
            0
        );
        assert_eq!(
            apply_pulled_fleet_stops_sqlite(&db_conn, &stops, "peer-x", None),
            0
        );
        let attest_cfg = crate::peer_attestation::PeerAttestationConfig::default();
        assert_eq!(
            apply_pulled_rewind_intents_sqlite(&db_conn, &intents, "peer-x", &attest_cfg, false),
            0
        );
    }

    #[cfg(feature = "sal")]
    #[tokio::test]
    async fn sal_fleet_control_ledger_round_trip_and_rejected_envelopes() {
        let base = std::env::var_os("TMPDIR")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let dir = tempfile::tempdir_in(base).expect("disk-backed tempdir");
        let path = dir.path().join("sal_ledger.db");
        let store = ai_memory_store_sqlite::sqlite::SqliteStore::open(&path).expect("open store");
        let now = chrono::Utc::now().to_rfc3339();
        let earlier = (chrono::Utc::now() - chrono::Duration::minutes(5)).to_rfc3339();

        let intent = sample_intent("sal-intent-1", "root-sal", &now);
        let stop = sample_stop("sal-stop-1", &now);

        record_outbound_rewind_intent_store(&store, &intent, Some("ns-sal"))
            .await
            .expect("record outbound intent");
        record_outbound_fleet_record_stop_store(&store, &stop)
            .await
            .expect("record outbound stop");

        assert_eq!(recent_rewind_intents_store(&store, None).await.len(), 1);
        assert_eq!(
            recent_rewind_intents_store(&store, Some(&earlier))
                .await
                .len(),
            1
        );
        assert_eq!(recent_fleet_record_stops_store(&store, None).await.len(), 1);
        assert_eq!(
            recent_fleet_record_stops_store(&store, Some(&earlier))
                .await
                .len(),
            1
        );

        let raw_conn = crate::db::open(&path).expect("open raw");
        let db_handle: crate::db_handle::Db = std::sync::Arc::new(tokio::sync::Mutex::new((
            raw_conn,
            path,
            crate::config::ResolvedTtl::default(),
            true,
        )));
        let ctx = crate::store::CallerContext::for_admin("ai:admin");
        let attest_cfg = crate::peer_attestation::PeerAttestationConfig::default();
        let (s_cnt, i_cnt) = apply_pulled_fleet_control_store(
            &store,
            &db_handle,
            &ctx,
            &[stop],
            &[intent],
            "peer-sal",
            &attest_cfg,
            false,
        )
        .await;
        assert_eq!((s_cnt, i_cnt), (0, 0));
    }
}
