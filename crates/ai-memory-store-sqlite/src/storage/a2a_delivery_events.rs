// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10813 (v1.1.0, CV-A3 Option B) — content-free append-only delivery event
//! log for the A2A SSE push plane (SQLite SSOT; postgres twin is
//! `PostgresStore::a2a_delivery_*`).
//!
//! Every row stores routing identifiers and a monotonic `seq` ONLY — never
//! message bodies, titles, or payloads. Reads are always scoped by the
//! authenticated caller's `recipient_agent_id`.

use anyhow::Result;
use rusqlite::{Connection, params};

pub use ai_memory_sal::sal_a2a::{
    A2A_DELIVERY_DEFAULT_LIMIT, A2A_DELIVERY_DEFAULT_RETENTION, A2A_DELIVERY_MAX_LIMIT,
    A2aDeliveryEvent, A2aDeliveryEventKind, A2aDeliveryPage, NewA2aDeliveryEvent,
};

const MIGRATION_V111_SQLITE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/sqlite/0094_v111_a2a_delivery_events.sql"
));

/// Apply SQLite schema migration v111 (`a2a_delivery_events` + `a2a_delivery_meta`).
///
/// # Errors
///
/// Propagates any SQLite DDL failure.
pub(super) fn migrate_v111(conn: &Connection) -> Result<()> {
    debug_assert!(
        MIGRATION_V111_SQLITE.contains("CREATE TABLE IF NOT EXISTS a2a_delivery_events"),
        "v111 doc twin must define a2a_delivery_events"
    );
    debug_assert!(
        MIGRATION_V111_SQLITE.contains("ON DELETE CASCADE"),
        "v111 doc twin must cascade deletes from a2a_tasks"
    );
    conn.execute_batch(MIGRATION_V111_SQLITE)?;
    Ok(())
}

fn row_to_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<A2aDeliveryEvent> {
    Ok(A2aDeliveryEvent {
        seq: row.get(0)?,
        message_id: row.get(1)?,
        task_id: row.get(2)?,
        recipient_agent_id: row.get(3)?,
        namespace: row.get(4)?,
        event_kind: row.get(5)?,
        created_at: row.get(6)?,
    })
}

/// Append one content-free delivery event and return the persisted row with
/// its server-assigned monotonic `seq`.
///
/// # Errors
///
/// Surfaces the record-stop refusal and any SQL failure (including FK
/// violations if `task_id` does not exist in `a2a_tasks`).
pub fn a2a_delivery_append(
    conn: &Connection,
    event: &NewA2aDeliveryEvent,
) -> Result<A2aDeliveryEvent> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let kind = event.event_kind.as_str();
    let seq: i64 = conn.query_row(
        "INSERT INTO a2a_delivery_events \
         (message_id, task_id, recipient_agent_id, namespace, event_kind, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
         RETURNING seq",
        params![
            event.message_id,
            event.task_id,
            event.recipient_agent_id,
            event.namespace,
            kind,
            event.created_at,
        ],
        |r| r.get(0),
    )?;
    Ok(A2aDeliveryEvent {
        seq,
        message_id: event.message_id.clone(),
        task_id: event.task_id.clone(),
        recipient_agent_id: event.recipient_agent_id.clone(),
        namespace: event.namespace.clone(),
        event_kind: kind.to_string(),
        created_at: event.created_at.clone(),
    })
}

/// `#10813` (M-5) — Returns `true` when `a2a_delivery_events` contains at least
/// one event for `(task_id, recipient_agent_id)`, proving the caller is the
/// intended delivery recipient (distinct from `a2a_tasks.agent_id`, which
/// records the sender on cross-agent sends).
///
/// # Errors
///
/// Propagates any SQL failure.
pub fn a2a_delivery_has_recipient_task(
    conn: &Connection,
    recipient_agent_id: &str,
    task_id: &str,
) -> Result<bool> {
    use rusqlite::OptionalExtension as _;
    let present: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM a2a_delivery_events \
             WHERE task_id = ?1 AND recipient_agent_id = ?2 \
             LIMIT 1",
            params![task_id, recipient_agent_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(present.is_some())
}

/// Read the current bounded-retention watermark `min_retained_seq` (`0` when
/// no events have been evicted yet).
///
/// # Errors
///
/// Propagates any SQL failure.
pub fn a2a_delivery_min_retained_seq(conn: &Connection) -> Result<i64> {
    use rusqlite::OptionalExtension as _;
    let seq: Option<i64> = conn
        .query_row(
            ai_memory_sal::sal_a2a::SQL_SELECT_MIN_RETAINED_SEQ,
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(seq.unwrap_or(0))
}

/// Replay delivery events owned by `recipient_agent_id` strictly after
/// `since_seq`, ascending by `seq`, capped at [`A2A_DELIVERY_MAX_LIMIT`].
///
/// Sets `lagged = true` whenever `since_seq < min_retained_seq`.
///
/// # Errors
///
/// Propagates any SQL failure.
pub fn a2a_delivery_query_since(
    conn: &Connection,
    recipient_agent_id: &str,
    since_seq: i64,
    namespace: Option<&str>,
    limit: usize,
) -> Result<A2aDeliveryPage> {
    let min_retained_seq = a2a_delivery_min_retained_seq(conn)?;
    let clamped_since = since_seq.max(0);
    let lagged = min_retained_seq > 0 && clamped_since < min_retained_seq;
    let effective_limit = i64::try_from(limit.clamp(1, A2A_DELIVERY_MAX_LIMIT))
        .unwrap_or(i64::try_from(A2A_DELIVERY_MAX_LIMIT).unwrap_or(500));
    let mut stmt = conn.prepare(
        "SELECT seq, message_id, task_id, recipient_agent_id, namespace, event_kind, created_at \
         FROM a2a_delivery_events \
         WHERE recipient_agent_id = ?1 \
           AND seq > ?2 \
           AND (?3 IS NULL OR namespace = ?3) \
         ORDER BY seq ASC \
         LIMIT ?4",
    )?;
    let events = stmt
        .query_map(
            params![
                recipient_agent_id,
                clamped_since,
                namespace,
                effective_limit
            ],
            row_to_event,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(A2aDeliveryPage {
        events,
        min_retained_seq,
        lagged,
    })
}

/// Delete delivery events with `seq < cutoff_seq` and advance
/// `a2a_delivery_meta.min_retained_seq` monotonically to at least `cutoff_seq`.
///
/// # Errors
///
/// Surfaces the record-stop refusal and any SQL failure.
pub fn a2a_delivery_prune_before(conn: &Connection, cutoff_seq: i64) -> Result<usize> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let cutoff = cutoff_seq.max(0);
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    let deleted = tx.execute(
        "DELETE FROM a2a_delivery_events WHERE seq < ?1",
        params![cutoff],
    )?;
    tx.execute(
        "INSERT INTO a2a_delivery_meta (singleton, min_retained_seq) VALUES (1, ?1) \
         ON CONFLICT(singleton) DO UPDATE SET \
             min_retained_seq = MAX(min_retained_seq, excluded.min_retained_seq)",
        params![cutoff],
    )?;
    tx.commit()?;
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::a2a_tasks::{A2aTaskRow, a2a_task_insert};

    fn open_db() -> Connection {
        crate::db::open(std::path::Path::new(":memory:")).expect("open migrated db")
    }

    fn insert_task(conn: &Connection, id: &str, agent_id: &str) {
        let now = "2026-12-22T00:00:00.000Z".to_string();
        a2a_task_insert(
            conn,
            &A2aTaskRow {
                id: id.to_string(),
                context_id: "ctx".to_string(),
                agent_id: agent_id.to_string(),
                state: "TASK_STATE_SUBMITTED".to_string(),
                status_timestamp: now.clone(),
                history: serde_json::json!([]),
                artifacts: serde_json::json!([]),
                metadata: serde_json::json!({}),
                created_at: now.clone(),
                updated_at: now,
            },
        )
        .expect("insert task");
    }

    fn new_event(msg: &str, task: &str, recipient: &str, ns: &str) -> NewA2aDeliveryEvent {
        NewA2aDeliveryEvent {
            message_id: msg.to_string(),
            task_id: task.to_string(),
            recipient_agent_id: recipient.to_string(),
            namespace: ns.to_string(),
            event_kind: A2aDeliveryEventKind::MessageDelivered,
            created_at: "2026-12-22T00:00:01.000Z".to_string(),
        }
    }

    #[test]
    fn append_is_monotonic_content_free_and_isolated() {
        let conn = open_db();
        insert_task(&conn, "t1", "alice");
        insert_task(&conn, "t2", "bob");

        let e1 = a2a_delivery_append(&conn, &new_event("m1", "t1", "alice", "default")).unwrap();
        let e2 = a2a_delivery_append(&conn, &new_event("m2", "t2", "bob", "default")).unwrap();
        let e3 = a2a_delivery_append(&conn, &new_event("m3", "t1", "alice", "work")).unwrap();
        assert!(e1.seq < e2.seq && e2.seq < e3.seq);
        assert_eq!(e1.event_kind, "message_delivered");

        // Schema must remain content-free.
        let mut stmt = conn
            .prepare("PRAGMA table_info(a2a_delivery_events)")
            .unwrap();
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            cols,
            vec![
                "seq",
                "message_id",
                "task_id",
                "recipient_agent_id",
                "namespace",
                "event_kind",
                "created_at",
            ]
        );

        // Append-only trigger must abort UPDATE while leaving rows intact.
        let upd_err = conn.execute(
            "UPDATE a2a_delivery_events SET event_kind = 'tampered' WHERE seq = ?1",
            params![e1.seq],
        );
        assert!(upd_err.is_err(), "UPDATE on a2a_delivery_events must abort");

        // Recipient isolation and namespace filtering.
        let alice_all = a2a_delivery_query_since(&conn, "alice", 0, None, 100).unwrap();
        assert_eq!(alice_all.events.len(), 2);
        assert_eq!(alice_all.events[0].message_id, "m1");
        assert_eq!(alice_all.events[1].message_id, "m3");
        assert!(!alice_all.lagged);
        assert_eq!(alice_all.min_retained_seq, 0);

        let alice_work = a2a_delivery_query_since(&conn, "alice", 0, Some("work"), 100).unwrap();
        assert_eq!(alice_work.events.len(), 1);
        assert_eq!(alice_work.events[0].message_id, "m3");

        let bob_after_e2 = a2a_delivery_query_since(&conn, "bob", e2.seq, None, 100).unwrap();
        assert!(bob_after_e2.events.is_empty());
    }

    #[test]
    fn delete_task_cascades_delivery_events() {
        let conn = open_db();
        insert_task(&conn, "t-del", "alice");
        a2a_delivery_append(&conn, &new_event("m1", "t-del", "alice", "default")).unwrap();
        assert_eq!(
            a2a_delivery_query_since(&conn, "alice", 0, None, 10)
                .unwrap()
                .events
                .len(),
            1
        );

        conn.execute("DELETE FROM a2a_tasks WHERE id = 't-del'", [])
            .unwrap();
        assert!(
            a2a_delivery_query_since(&conn, "alice", 0, None, 10)
                .unwrap()
                .events
                .is_empty()
        );
    }

    #[test]
    fn prune_advances_min_retained_seq_and_flags_lagged_cursors() {
        let conn = open_db();
        insert_task(&conn, "t1", "alice");
        let e1 = a2a_delivery_append(&conn, &new_event("m1", "t1", "alice", "default")).unwrap();
        let e2 = a2a_delivery_append(&conn, &new_event("m2", "t1", "alice", "default")).unwrap();
        let e3 = a2a_delivery_append(&conn, &new_event("m3", "t1", "alice", "default")).unwrap();

        let deleted = a2a_delivery_prune_before(&conn, e3.seq).unwrap();
        assert_eq!(deleted, 2);
        assert_eq!(a2a_delivery_min_retained_seq(&conn).unwrap(), e3.seq);

        // Pruning backwards is a no-op on the watermark.
        a2a_delivery_prune_before(&conn, e1.seq).unwrap();
        assert_eq!(a2a_delivery_min_retained_seq(&conn).unwrap(), e3.seq);

        // Cursor below min_retained_seq is flagged lagged.
        let lagged = a2a_delivery_query_since(&conn, "alice", e2.seq, None, 10).unwrap();
        assert!(lagged.lagged);
        assert_eq!(lagged.min_retained_seq, e3.seq);
        assert_eq!(lagged.events.len(), 1);
        assert_eq!(lagged.events[0].seq, e3.seq);

        // Cursor at or above min_retained_seq is not lagged.
        let fresh = a2a_delivery_query_since(&conn, "alice", e3.seq, None, 10).unwrap();
        assert!(!fresh.lagged);
        assert!(fresh.events.is_empty());
    }
}
