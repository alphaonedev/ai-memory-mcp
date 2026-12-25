// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result, anyhow};
use rusqlite::{Connection, params};

use crate::models::field_names;

use super::{DlqEntry, SubscriptionEvent, audit_status};

/// v0.7.0 #1072 — kept for the existing test harness and the
/// public-API contract. Production dispatch routes through
/// [`load_secret_hash_with_conn`] to reuse the caller's connection.
#[allow(dead_code)]
pub(super) fn load_secret_hash(db_path: &std::path::Path, sub_id: &str) -> Result<Option<String>> {
    let conn = crate::storage::open_armed(db_path).context("load_secret_hash open")?;
    load_secret_hash_with_conn(&conn, sub_id)
}

/// v0.7.0 #1072 — `Connection`-reuse variant of [`load_secret_hash`].
/// Lets the per-subscription dispatch worker open ONE
/// `Connection::open` per delivery (instead of 4-5 across the
/// secret-load / event-audit / status-update / dispatch-counter /
/// DLQ sites). Same pattern as the #1017 hook-sink fix.
pub(super) fn load_secret_hash_with_conn(
    conn: &Connection,
    sub_id: &str,
) -> Result<Option<String>> {
    conn.query_row(
        "SELECT secret_hash FROM subscriptions WHERE id = ?1",
        params![sub_id],
        |r| r.get::<_, Option<String>>(0),
    )
    .context("load_secret_hash query")
}

/// v0.7.0 K6 — append a `subscription_events` audit row for one
/// outgoing delivery. Called from the dispatch worker BEFORE the
/// network send so replay-from-cursor (K7) sees a stable record even
/// if the dispatcher process crashes mid-retry. The row is created
/// with `delivery_status = 'pending'`; [`update_event_status`]
/// transitions it to `'ack'` / `'failed'` once the retry ladder
/// settles.
pub fn record_subscription_event(
    db_path: &std::path::Path,
    sub_id: &str,
    correlation_id: &str,
    event_type: &str,
    payload: &str,
) -> Result<()> {
    let conn = crate::storage::open_armed(db_path).context("subscription_events open")?;
    record_subscription_event_with_conn(&conn, sub_id, correlation_id, event_type, payload)
}

/// v0.7.0 #1072 — `Connection`-reuse variant. Used by the per-
/// subscription dispatch worker so a single thread-local connection
/// covers every sqlite write in the delivery path.
pub fn record_subscription_event_with_conn(
    conn: &Connection,
    sub_id: &str,
    correlation_id: &str,
    event_type: &str,
    payload: &str,
) -> Result<()> {
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO subscription_events \
         (subscription_id, correlation_id, event_type, payload, delivered_at, delivery_status) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'pending')",
        params![sub_id, correlation_id, event_type, payload, now],
    )
    .context("subscription_events insert")?;
    Ok(())
}

/// v0.7.0 K6 — transition the audit row's `delivery_status` after the
/// retry ladder settles. Best-effort: the dispatcher loop never blocks on
/// the audit table. #3659 — but never SILENT: an open failure is logged
/// with the subscription + correlation identity and counted at stage
/// `open` (`audit_status`), so the persisted history can no longer
/// disagree with the wire without anyone knowing.
pub(super) fn update_event_status(
    db_path: &std::path::Path,
    sub_id: &str,
    correlation_id: &str,
    ok: bool,
) {
    match crate::storage::open_armed(db_path) {
        Ok(conn) => {
            update_event_status_with_conn(&conn, sub_id, correlation_id, ok);
        }
        Err(e) => audit_status::note_failure(
            audit_status::AuditStage::Open,
            sub_id,
            correlation_id,
            &e.to_string(),
        ),
    }
}

/// v0.7.0 #1072 — `Connection`-reuse variant of
/// [`update_event_status`]. #3659 — the UPDATE's result is observed
/// (SQL error and zero-rows-matched are distinct counted stages).
pub(super) fn update_event_status_with_conn(
    conn: &Connection,
    sub_id: &str,
    correlation_id: &str,
    ok: bool,
) {
    audit_status::persist_event_status(conn, sub_id, correlation_id, ok);
}

/// v0.7.0 K6 — append a `subscription_dlq` row for a delivery that
/// exhausted the [200ms, 1s, 5s] retry ladder. K7's inspector tool
/// surfaces these rows to operators; K6 only ships the writer.
#[allow(clippy::too_many_arguments)]
pub fn record_dlq(
    db_path: &std::path::Path,
    sub_id: &str,
    correlation_id: &str,
    event_type: &str,
    payload: &str,
    retry_count: i64,
    last_error: &str,
    first_failed_at: &str,
    last_failed_at: &str,
) -> Result<()> {
    let conn = crate::storage::open_armed(db_path).context("subscription_dlq open")?;
    record_dlq_with_conn(
        &conn,
        sub_id,
        correlation_id,
        event_type,
        payload,
        retry_count,
        last_error,
        first_failed_at,
        last_failed_at,
    )
}

/// #1253 (MED, 2026-05-25) — operator-disk-fill DoS guard. Hard cap
/// on the per-subscription `subscription_dlq` depth. Pre-#1253 the
/// DLQ grew unboundedly when a hostile (or simply broken) webhook
/// target failed every delivery — a single bad subscriber could
/// exhaust the operator's disk by sustaining a high failure rate.
/// Past this cap [`record_dlq_with_conn`] refuses the insert with
/// the typed `dlq_overflow` error, increments the
/// `ai_memory_subscription_dlq_overflow_total` counter, and emits a
/// `tracing::warn!`. Operators drain the queue via
/// `memory_subscription_dlq_list` + the planned `... dlq drain`
/// admin tool before resetting. 10_000 rows is well above realistic
/// transient-failure depths (a healthy peer recovers in minutes, not
/// thousands of events) while still bounded enough that a hostile
/// peer can write at most ~10 MB before being capped (the payload
/// column is itself bounded by the webhook JSON-body cap upstream).
pub const MAX_SUBSCRIPTION_DLQ_ROWS: i64 = 10_000;

/// v0.7.0 #1072 — `Connection`-reuse variant of [`record_dlq`].
#[allow(clippy::too_many_arguments)]
pub fn record_dlq_with_conn(
    conn: &Connection,
    sub_id: &str,
    correlation_id: &str,
    event_type: &str,
    payload: &str,
    retry_count: i64,
    last_error: &str,
    first_failed_at: &str,
    last_failed_at: &str,
) -> Result<()> {
    // #3191 F-4 / #1253 — enforce the per-subscription DLQ cap ATOMICALLY. The
    // pre-fix code ran a `SELECT COUNT(*)` probe and then a SEPARATE `INSERT` as
    // two autocommit statements; its claim that "the SQLite single-writer lock
    // serialises this read+write pair" was FALSE — the shared lock is not held
    // across the two statements, and [`record_dlq`] opens a FRESH connection per
    // call, so two concurrent dispatch workers could both observe depth ==
    // cap-1, both pass the guard, and both INSERT — OVERSHOOTING the cap (the
    // #1253 disk-fill DoS the cap exists to stop). The compare now lives INSIDE
    // the insert: `INSERT ... SELECT ... WHERE (SELECT COUNT(*) ...) < cap` is a
    // single statement, so the count and the insert can never be split and the
    // cap holds exactly under any concurrency.
    let inserted = conn
        .execute(
            "INSERT INTO subscription_dlq \
             (subscription_id, correlation_id, event_type, payload, retry_count, last_error, first_failed_at, last_failed_at) \
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8 \
             WHERE (SELECT COUNT(*) FROM subscription_dlq WHERE subscription_id = ?1) < ?9",
            params![
                sub_id,
                correlation_id,
                event_type,
                payload,
                retry_count,
                last_error,
                first_failed_at,
                last_failed_at,
                MAX_SUBSCRIPTION_DLQ_ROWS,
            ],
        )
        .context("subscription_dlq insert")?;
    if inserted == 0 {
        // The atomic `< cap` guard refused the row: the per-subscription DLQ is
        // at cap. Emit the typed overflow signal (metric + WARN + typed error)
        // so an operator drains it before further inserts.
        crate::metrics::record_subscription_dlq_overflow();
        tracing::warn!(
            subscription_id = %sub_id,
            correlation_id = %correlation_id,
            event_type = %event_type,
            cap = MAX_SUBSCRIPTION_DLQ_ROWS,
            "dlq_overflow: refusing subscription_dlq insert — per-subscription cap reached",
        );
        return Err(anyhow!(
            "dlq_overflow: subscription {sub_id} dlq at cap ({MAX_SUBSCRIPTION_DLQ_ROWS}); drain before further inserts"
        ));
    }
    Ok(())
}

/// v1.0.0 #2592 — reserved `subscription_dlq.subscription_id` under which a
/// TRUNCATED subscriber scan is recorded.
///
/// It is deliberately not a real subscription id: when the scan is cut at
/// `SUBSCRIPTION_DISPATCH_LIMIT` the dispatcher does not
/// know WHICH subscribers it failed to see, so the loss cannot be attributed
/// to one of them. Filing it under a reserved id keeps the fact that an event
/// went undelivered DURABLE and inspectable through the existing
/// `memory_subscription_dlq_list` surface instead of living only in a log
/// line. The leading `_` matches the `_subscriptions/` reserved-namespace
/// convention and cannot collide with a UUID subscription id.
///
/// The #1253 per-subscription depth cap applies to this id like any other, so
/// a deployment that truncates on every write cannot fill the operator's disk:
/// past the cap the inserts are refused with the typed `dlq_overflow` error
/// and its own counter/WARN.
pub const DISPATCH_SCAN_TRUNCATED_SUB_ID: &str = "_dispatch_scan_truncated";

/// v1.0.0 #2592 — record one truncated subscriber scan: WARN + metric + a
/// durable `subscription_dlq` row.
///
/// The postgres dispatch path pulls subscription mirror rows with a hard
/// `LIMIT` and an `ORDER BY namespace`. Past that ceiling, subscribers
/// sorting after the first `scanned` rows received NO event, with no error,
/// no metric and no DLQ entry — and because the scan is ordered and
/// cursor-less, the SAME tail is cut on every subsequent write, so the loss
/// is permanent rather than transient. This makes it loud on all three
/// surfaces an operator actually watches.
///
/// Best-effort and never panics: a DLQ write failure is itself logged. The
/// WARN and the counter fire regardless, so the signal survives a DLQ that
/// is full or unwritable.
pub fn record_dispatch_scan_truncation(
    db_path: &std::path::Path,
    event_type: &str,
    memory_id: &str,
    namespace: &str,
    scanned: usize,
    limit: usize,
) {
    crate::metrics::record_subscription_dispatch_truncated();
    tracing::warn!(
        event_type = %event_type,
        memory_id = %memory_id,
        namespace = %namespace,
        scanned = scanned,
        limit = limit,
        "subscription dispatch scan TRUNCATED at the {limit}-row ceiling — subscribers \
         sorting after it received NO event for this write and will not receive one for \
         any future write either (the scan is ordered and cursor-less). Reduce the \
         subscription population or split the deployment (#2592)"
    );
    let now = chrono::Utc::now().to_rfc3339();
    let correlation_id = uuid::Uuid::new_v4().to_string();
    let payload = serde_json::json!({
        "memory_id": memory_id,
        "namespace": namespace,
        "scanned": scanned,
        "limit": limit,
    })
    .to_string();
    if let Err(e) = record_dlq(
        db_path,
        DISPATCH_SCAN_TRUNCATED_SUB_ID,
        &correlation_id,
        event_type,
        &payload,
        0,
        &format!(
            "subscriber scan truncated at {limit} rows; subscribers past the ceiling were \
             never consulted (#2592)"
        ),
        &now,
        &now,
    ) {
        tracing::warn!(
            correlation_id = %correlation_id,
            error = %e,
            "could not record the truncated-dispatch DLQ row (the WARN + metric still stand)"
        );
    }
}

/// v0.7.0 K6 — list `subscription_dlq` rows. Used by the K7
/// inspector tool (not registered in MCP yet) and by the K6
/// integration test suite.
pub fn list_dlq(conn: &Connection, subscription_id: Option<&str>) -> Result<Vec<DlqEntry>> {
    let mut out = Vec::new();
    if let Some(sub_id) = subscription_id {
        let mut stmt = conn.prepare(
            "SELECT id, subscription_id, correlation_id, event_type, payload, retry_count, last_error, first_failed_at, last_failed_at \
             FROM subscription_dlq WHERE subscription_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![sub_id], dlq_row_to_entry)?;
        for r in rows {
            out.push(r?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, subscription_id, correlation_id, event_type, payload, retry_count, last_error, first_failed_at, last_failed_at \
             FROM subscription_dlq ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], dlq_row_to_entry)?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok(out)
}

fn dlq_row_to_entry(row: &rusqlite::Row) -> rusqlite::Result<DlqEntry> {
    Ok(DlqEntry {
        id: row.get(0)?,
        subscription_id: row.get(1)?,
        correlation_id: row.get(2)?,
        event_type: row.get(3)?,
        payload: row.get(4)?,
        retry_count: row.get(5)?,
        last_error: row.get(6)?,
        first_failed_at: row.get(7)?,
        last_failed_at: row.get(8)?,
    })
}

/// v0.7.0 K6 — replay subscription events for a single subscription
/// since `since_rfc3339`. Returns the audit rows ordered by
/// `delivered_at` ascending (so cursor-by-time scans are stable).
///
/// **MCP wiring (v0.7 K7, landed):** the companion
/// `memory_subscription_replay` MCP tool IS registered in the
/// dispatch table — see `MEMORY_SUBSCRIPTION_REPLAY` in
/// `src/mcp/registry.rs` (entry in `tool_names::ALL`) and the
/// `handle_subscription_replay` handler in
/// `src/mcp/tools/subscribe.rs`. The "K6 deferred to K7" gating
/// noted in the original comment is closed; this docstring was
/// stale per the v0.7.0 multi-agent literal-sweep (scanner B
/// finding F-B6.x).
pub fn replay_subscription_events(
    conn: &Connection,
    subscription_id: &str,
    since_rfc3339: &str,
) -> Result<Vec<SubscriptionEvent>> {
    // v1.0.0 #3366 — `delivered_at >= ?2` is TEXT; bind the fixed-width
    // UTC form so an RFC3339 offset is compared as an instant.
    crate::validate::validate_rfc3339_timestamp("since", since_rfc3339)?;
    let since = crate::validate::canonical_rfc3339(since_rfc3339);
    let mut stmt = conn.prepare(
        "SELECT id, subscription_id, correlation_id, event_type, payload, delivered_at, delivery_status \
         FROM subscription_events \
         WHERE subscription_id = ?1 AND delivered_at >= ?2 \
         ORDER BY delivered_at ASC, id ASC",
    )?;
    let rows = stmt.query_map(params![subscription_id, since], |row| {
        Ok(SubscriptionEvent {
            id: row.get(0)?,
            subscription_id: row.get(1)?,
            correlation_id: row.get(2)?,
            event_type: row.get(3)?,
            payload: row.get(4)?,
            delivered_at: row.get(5)?,
            delivery_status: row.get(6)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.context("subscription_events row decode")?);
    }
    Ok(out)
}

/// v0.7.0 K6 — handler for `memory_subscription_replay`. K7 wired
/// this into the MCP dispatch table behind the existing
/// `memory_subscription_*` family — see
/// `src/mcp/tools/subscribe.rs::handle_subscription_replay` for the
/// thin MCP wrapper that delegates here. The K6-vintage "DO NOT add
/// to MCP dispatch table" warning in the prior docstring was stale
/// per the v0.7.0 multi-agent literal-sweep (scanner B finding
/// F-B6.x); registration has been in tree since K7.
///
/// v1.0.0 #3366 — the envelope's `since` field echoes the CANONICAL bound
/// that was applied (micros + `Z`), not the caller's spelling of it, so a
/// cutoff written `+05:00` and the same instant written `Z` report the same
/// value. Pinned by `tests/k7_replay_tool.rs` (#3508).
pub fn memory_subscription_replay(
    conn: &Connection,
    subscription_id: &str,
    since_rfc3339: &str,
) -> Result<serde_json::Value> {
    crate::validate::validate_rfc3339_timestamp("since", since_rfc3339)?;
    let since = crate::validate::canonical_rfc3339(since_rfc3339);
    let events = replay_subscription_events(conn, subscription_id, &since)?;
    Ok(serde_json::json!({
        (field_names::SUBSCRIPTION_ID): subscription_id,
        "since": since,
        "count": events.len(),
        "events": events,
    }))
}

pub(super) fn record_dispatch(
    db_path: &std::path::Path,
    sub_id: &str,
    correlation_id: &str,
    ok: bool,
) {
    match crate::storage::open_armed(db_path) {
        Ok(conn) => record_dispatch_with_conn(&conn, sub_id, correlation_id, ok),
        Err(e) => {
            record_webhook_delivery_metrics(ok);
            audit_status::note_failure(
                audit_status::AuditStage::Open,
                sub_id,
                correlation_id,
                &e.to_string(),
            );
        }
    }
}

/// #10830 (`SRE-P1-2`) — wire `ai_memory_webhook_dispatched_total` and
/// `ai_memory_webhook_failed_total` at the single webhook dispatch outcome sink.
fn record_webhook_delivery_metrics(ok: bool) {
    let m = crate::metrics::registry();
    m.webhook_dispatched_total.inc();
    if !ok {
        m.webhook_failed_total.inc();
    }
}

/// v0.7.0 #1072 — `Connection`-reuse variant of [`record_dispatch`].
/// #3659 — the counter UPDATE's result is observed (stage
/// `dispatch_counter`) instead of discarded.
pub(super) fn record_dispatch_with_conn(
    conn: &Connection,
    sub_id: &str,
    correlation_id: &str,
    ok: bool,
) {
    record_webhook_delivery_metrics(ok);
    audit_status::persist_dispatch_counter(conn, sub_id, correlation_id, ok);
}
