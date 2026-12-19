// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::support_tests::*;
use super::*;

#[tokio::test]
async fn sqlite_sink_appends_governance_refusal_row() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("def-audit-test.db");
    // Pre-create the schema via crate::db::open (applies
    // migrations including signed_events).
    let _ = crate::db::open(&db_path).expect("init db");

    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let db_path_buf = db_path.clone();
    let supervisor = spawn_supervised_drainer(
        rx,
        move || SqliteSignedEventsSink::new(db_path_buf.clone()),
        metrics.clone(),
        u32::MAX,
    );

    let event =
        DeferredAuditEvent::from_refusal("agent:int", &refusal_action(), &refusal_decision())
            .unwrap();
    queue.submit(event);

    close_and_flush(queue, supervisor).await.unwrap();
    assert_eq!(metrics.appended_count(), 1);

    // Verify the row landed with event_type=governance.refusal.
    let conn = crate::db::open(&db_path).expect("reopen db");
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, "agent:int"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "drainer must have written the row");
}

#[test]
fn sqlite_sink_duplicate_live_submissions_each_advance_chain() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("def-audit-duplicate-live.db");
    let _ = crate::db::open(&db_path).expect("init db");
    let mut sink = SqliteSignedEventsSink::new(db_path.clone());
    let event =
        DeferredAuditEvent::from_refusal("agent:duplicate", &refusal_action(), &refusal_decision())
            .unwrap();
    let mut second_occurrence = event.clone();
    second_occurrence.occurrence_id = Some(uuid::Uuid::new_v4().to_string());

    assert_eq!(sink.append(&event).unwrap(), AppendOutcome::Appended);
    assert_eq!(
        sink.append(&second_occurrence).unwrap(),
        AppendOutcome::Appended
    );

    let conn = crate::db::open(&db_path).expect("reopen db");
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, "agent:duplicate"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 2, "two live submissions are two audit occurrences");
}

#[test]
fn sqlite_sink_retry_is_idempotent_by_canonical_payload() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("def-audit-idempotent-retry.db");
    let _ = crate::db::open(&db_path).expect("init db");
    let mut sink = SqliteSignedEventsSink::new(db_path.clone());
    let event =
        DeferredAuditEvent::from_refusal("agent:retry", &refusal_action(), &refusal_decision())
            .unwrap();

    assert_eq!(sink.append(&event).unwrap(), AppendOutcome::Appended);
    assert_eq!(sink.append_retry(&event).unwrap(), AppendOutcome::Appended);

    let conn = crate::db::open(&db_path).expect("reopen db");
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, "agent:retry"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "panic retry must not duplicate the chain row");
}

#[test]
fn sqlite_sink_retry_rejects_occurrence_id_payload_collision() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("retry-id-collision.db");
    let _ = crate::db::open(&db_path).expect("init db");
    let mut sink = SqliteSignedEventsSink::new(db_path);
    let first =
        DeferredAuditEvent::from_refusal("agent:first", &refusal_action(), &refusal_decision())
            .unwrap();
    let mut collision =
        DeferredAuditEvent::from_refusal("agent:different", &refusal_action(), &refusal_decision())
            .unwrap();
    collision.occurrence_id.clone_from(&first.occurrence_id);
    assert_eq!(sink.append(&first).unwrap(), AppendOutcome::Appended);
    assert!(sink.append_retry(&collision).is_err());
}

#[test]
fn sqlite_sink_retry_recognizes_matching_dlq_residence() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("retry-dlq-residence.db");
    let conn = crate::db::open(&db_path).expect("init db");
    let event =
        DeferredAuditEvent::from_refusal("agent:retry-dlq", &refusal_action(), &refusal_decision())
            .unwrap();
    let hash = payload_hash(&event.canonical_bytes().unwrap());
    conn.execute(
            "INSERT INTO signed_events_dlq (id, agent_id, event_type, payload_hash, attest_level, timestamp, failure_reason, failed_at) VALUES (?1, ?2, ?3, ?4, 'unsigned', ?5, 'injected', ?5)",
            rusqlite::params![event.occurrence_id, event.agent_id, GOVERNANCE_REFUSAL_EVENT_TYPE, hash, event.timestamp.to_rfc3339()],
        ).unwrap();
    drop(conn);
    let mut sink = SqliteSignedEventsSink::new(db_path.clone());
    assert_eq!(sink.append_retry(&event).unwrap(), AppendOutcome::DlqLanded);
    let conn = crate::db::open(&db_path).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM signed_events_dlq", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn sqlite_sink_retry_checks_every_dlq_hash_and_preserves_spool() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("retry-mismatched-dlq.db");
    let conn = crate::db::open(&db_path).expect("init db");
    let journal =
        Arc::new(DeferredAuditJournal::open(deferred_audit_journal_path(&db_path)).unwrap());
    let mut event = DeferredAuditEvent::from_refusal(
        "agent:mismatched-dlq",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    event.occurrence_id = Some(uuid::Uuid::new_v4().to_string());
    journal.append(&event).unwrap();
    let spool_path = journal
        .find_spool_path(event.occurrence_id.as_deref().unwrap())
        .unwrap()
        .unwrap();
    let expected_hash = payload_hash(&event.canonical_bytes().unwrap());
    let mismatched_hash = vec![0xA5_u8; 32];
    conn.execute(
        "INSERT INTO signed_events_dlq \
             (id, agent_id, event_type, payload_hash, attest_level, timestamp, \
              failure_reason, failed_at) \
             VALUES (?1, ?2, ?3, ?4, 'unsigned', ?5, 'injected matching', ?5)",
        rusqlite::params![
            event.occurrence_id,
            event.agent_id,
            GOVERNANCE_REFUSAL_EVENT_TYPE,
            expected_hash,
            event.timestamp.to_rfc3339(),
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO signed_events_dlq \
             (id, agent_id, event_type, payload_hash, attest_level, timestamp, \
              failure_reason, failed_at) \
             VALUES (?1, ?2, ?3, ?4, 'unsigned', ?5, 'injected', ?5)",
        rusqlite::params![
            event.occurrence_id,
            event.agent_id,
            GOVERNANCE_REFUSAL_EVENT_TYPE,
            mismatched_hash,
            event.timestamp.to_rfc3339(),
        ],
    )
    .unwrap();
    drop(conn);

    let mut sink = SqliteSignedEventsSink::with_metrics_and_journal(
        db_path.clone(),
        DeferredAuditMetrics::default(),
        Some(Arc::clone(&journal)),
    );
    let error = sink.append_retry(&event).unwrap_err();
    assert_eq!(
        error.to_string(),
        "deferred-audit occurrence-id collision with different payload"
    );
    assert!(
        spool_path.exists(),
        "collision must preserve spool evidence"
    );

    let conn = crate::db::open(&db_path).unwrap();
    let hashes: Vec<Vec<u8>> = conn
        .prepare(
            "SELECT payload_hash FROM signed_events_dlq \
                 WHERE id = ?1 ORDER BY dlq_id",
        )
        .unwrap()
        .query_map([event.occurrence_id.as_deref().unwrap()], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(hashes, vec![expected_hash, vec![0xA5_u8; 32]]);
    let chain_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE id = ?1",
            [event.occurrence_id.as_deref().unwrap()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(chain_count, 0);
}

#[test]
fn sqlite_sink_retry_rejects_dual_residence_and_preserves_spool() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("retry-dual-residence.db");
    let conn = crate::db::open(&db_path).expect("init db");
    let journal =
        Arc::new(DeferredAuditJournal::open(deferred_audit_journal_path(&db_path)).unwrap());
    let mut event = DeferredAuditEvent::from_refusal(
        "agent:dual-residence",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    event.occurrence_id = Some(uuid::Uuid::new_v4().to_string());
    journal.append(&event).unwrap();
    let spool_path = journal
        .find_spool_path(event.occurrence_id.as_deref().unwrap())
        .unwrap()
        .unwrap();
    let signed = signed_refusal_for_test(&event);
    assert_eq!(
        append_occurrence_serialized(&conn, &signed).unwrap(),
        AppendOutcome::Appended
    );
    conn.execute(
        "INSERT INTO signed_events_dlq \
             (id, agent_id, event_type, payload_hash, attest_level, timestamp, \
              failure_reason, failed_at) \
             VALUES (?1, ?2, ?3, ?4, 'unsigned', ?5, 'injected', ?5)",
        rusqlite::params![
            signed.id,
            signed.agent_id,
            signed.event_type,
            signed.payload_hash,
            signed.timestamp,
        ],
    )
    .unwrap();
    drop(conn);

    let mut sink = SqliteSignedEventsSink::with_metrics_and_journal(
        db_path.clone(),
        DeferredAuditMetrics::default(),
        Some(Arc::clone(&journal)),
    );
    let error = sink.append_retry(&event).unwrap_err();
    assert_eq!(
        error.to_string(),
        "deferred-audit occurrence has dual chain/DLQ residence"
    );
    assert!(
        spool_path.exists(),
        "dual residence must preserve spool evidence"
    );

    let conn = crate::db::open(&db_path).unwrap();
    let chain_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE id = ?1",
            [&signed.id],
            |row| row.get(0),
        )
        .unwrap();
    let dlq_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events_dlq WHERE id = ?1",
            [&signed.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!((chain_count, dlq_count), (1, 1));
}

#[test]
fn serialized_dlq_fallback_rechecks_peer_chain_commit() {
    use std::sync::mpsc::sync_channel;
    use std::time::Duration;

    let dir = fresh_tempdir();
    let db_path = dir.path().join("busy-peer-commit.db");
    let conn_a = crate::db::open(&db_path).expect("init writer A");
    let conn_b = crate::db::open(&db_path).expect("open writer B");
    conn_b
        .busy_timeout(Duration::from_millis(10))
        .expect("short deterministic busy timeout");
    let mut event =
        DeferredAuditEvent::from_refusal("agent:busy-peer", &refusal_action(), &refusal_decision())
            .unwrap();
    event.occurrence_id = Some(uuid::Uuid::new_v4().to_string());
    let signed = signed_refusal_for_test(&event);

    let tx_a =
        rusqlite::Transaction::new_unchecked(&conn_a, rusqlite::TransactionBehavior::Immediate)
            .unwrap();
    let anchor_a = append_signed_event_no_tx(&tx_a, &signed).unwrap();

    let signed_for_b = signed.clone();
    let (busy_seen_tx, busy_seen_rx) = sync_channel(0);
    let (peer_committed_tx, peer_committed_rx) = sync_channel(0);
    let writer_b = std::thread::spawn(move || {
        assert!(append_occurrence_serialized(&conn_b, &signed_for_b).is_err());
        busy_seen_tx.send(()).unwrap();
        peer_committed_rx.recv().unwrap();
        land_occurrence_in_dlq_serialized(&conn_b, &signed_for_b, "database is locked")
    });

    busy_seen_rx.recv().unwrap();
    crate::signed_events::commit_and_emit(tx_a, anchor_a).unwrap();
    peer_committed_tx.send(()).unwrap();
    let (outcome, freshly_landed) = writer_b.join().unwrap().unwrap();
    assert_eq!(outcome, AppendOutcome::Appended);
    assert!(!freshly_landed);

    let chain_count: i64 = conn_a
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE id = ?1",
            [&signed.id],
            |row| row.get(0),
        )
        .unwrap();
    let dlq_count: i64 = conn_a
        .query_row(
            "SELECT COUNT(*) FROM signed_events_dlq WHERE id = ?1",
            [&signed.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!((chain_count, dlq_count), (1, 0));
}

#[tokio::test]
async fn sqlite_sink_lazy_open_only_on_first_append() {
    // Construct a sink against a path that doesn't exist yet; if
    // we never call append, ensure_conn must never run.
    let nonexistent = std::path::PathBuf::from("/this/path/does/not/exist/db.sqlite");
    let sink = SqliteSignedEventsSink::new(nonexistent);
    // Just verifying construction doesn't open the DB — no
    // assertion needed; if `new` opened eagerly, this would
    // already have errored.
    drop(sink);
}

#[tokio::test]
async fn sqlite_sink_append_fails_on_bad_path_metrics_increments() {
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    // Build a sink pointing at a path that can't be opened (a
    // directory that doesn't exist + a non-creatable subdir
    // would do it; under macOS/Linux we use a path under /sys
    // which is read-only).
    let bad_path =
        std::path::PathBuf::from("/nonexistent-readonly-dir-for-deferred-audit-test/db.sqlite");
    let supervisor = spawn_supervised_drainer(
        rx,
        move || SqliteSignedEventsSink::new(bad_path.clone()),
        metrics.clone(),
        0,
    );
    let event =
        DeferredAuditEvent::from_refusal("agent:bad", &refusal_action(), &refusal_decision())
            .unwrap();
    queue.submit(event);
    // Allow the drainer to attempt the append.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(close_and_flush(queue, supervisor).await.is_err());
    assert!(
        metrics.append_failure_count() >= 1,
        "append failure on bad path must be recorded; got {}",
        metrics.append_failure_count()
    );
    assert_eq!(metrics.appended_count(), 0);
}

// -----------------------------------------------------------------
// install_deferred_audit_drainer end-to-end (the daemon-facing
// installer)
// -----------------------------------------------------------------

#[tokio::test]
async fn installer_returns_open_queue_and_running_supervisor() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("installer-test.db");
    let _ = crate::db::open(&db_path).expect("init db");

    let (queue, supervisor) = install_deferred_audit_drainer(&db_path);
    assert!(queue.is_open());

    let event =
        DeferredAuditEvent::from_refusal("agent:installer", &refusal_action(), &refusal_decision())
            .unwrap();
    queue.submit(event);

    close_and_flush(queue, supervisor).await.unwrap();

    let conn = crate::db::open(&db_path).expect("reopen db");
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn journaled_installer_acknowledges_live_spool_after_durable_append() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("journaled-installer.db");
    let _ = crate::db::open(&db_path).expect("init db");
    let journal_path = deferred_audit_journal_path(&db_path);
    let (queue, supervisor) = install_deferred_audit_drainer_with_journal(&db_path);
    assert!(queue.submit_refusal("agent:ack", &refusal_action(), &refusal_decision()));
    close_and_flush(queue, supervisor).await.unwrap();
    assert!(
        DeferredAuditJournal::open(journal_path)
            .unwrap()
            .replay()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn shutdown_barrier_drains_prefix_and_preserves_late_submit_for_recovery() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("shutdown-barrier.db");
    let _ = crate::db::open(&db_path).expect("init db");
    let journal_path = deferred_audit_journal_path(&db_path);
    let (queue, shutdown) = install_deferred_audit_drainer_with_shutdown(&db_path);

    assert!(queue.submit_refusal("agent:prefix", &refusal_action(), &refusal_decision()));
    assert!(
        shutdown
            .close_and_flush(std::time::Duration::from_secs(5))
            .await
            .unwrap()
    );

    assert!(!queue.submit_refusal("agent:late", &refusal_action(), &refusal_decision()));
    let replay = DeferredAuditJournal::open(journal_path)
        .unwrap()
        .replay()
        .unwrap();
    assert_eq!(replay.len(), 1, "late refusal must remain recoverable");

    let conn = crate::db::open(&db_path).expect("reopen db");
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "accepted prefix must drain before close returns");
}

#[tokio::test]
async fn journal_open_failure_returns_closed_queue_not_volatile_fallback() {
    let dir = fresh_tempdir();
    let blocker = dir.path().join("not-a-directory");
    std::fs::write(&blocker, b"block").unwrap();
    let (queue, supervisor) =
        install_deferred_audit_drainer_with_journal(&blocker.join("db.sqlite"));
    assert!(!queue.is_open());
    assert!(!queue.submit_refusal("agent:closed", &refusal_action(), &refusal_decision()));
    supervisor
        .await
        .expect("supervisor join")
        .expect("#3164: the fail-closed stub supervisor must exit with Ok");
}

// -----------------------------------------------------------------
// Cluster-C SEC-3 (issue #767) — DLQ + race-retry coverage
// -----------------------------------------------------------------

/// When the sink hits a non-race rusqlite error on the
/// `signed_events` INSERT, the event MUST land in
/// `signed_events_dlq` (NOT silently dropped) and the
/// `dlq_landed` counter MUST bump.
///
/// Failure injection: a `BEFORE INSERT` trigger rejects only the chain
/// insert while leaving residence queries and the DLQ healthy.
#[tokio::test]
async fn sqlite_sink_lands_event_in_dlq_on_unrecoverable_error() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("dlq-test.db");
    let _ = crate::db::open(&db_path).expect("init db");

    // Inject an unrecoverable non-race chain failure without damaging the
    // schema used by the serialized residence check.
    {
        let conn = crate::db::open(&db_path).expect("open for fault inject");
        conn.execute_batch(
            "CREATE TRIGGER reject_deferred_audit_chain \
                 BEFORE INSERT ON signed_events \
                 BEGIN SELECT RAISE(FAIL, 'injected chain failure'); END;",
        )
        .expect("fault-inject chain trigger");
    }

    // Spawn drainer + submit one event. The sink will fail the
    // append (trigger rejection is an unrecoverable non-race failure)
    // and land it in DLQ.
    let (queue, supervisor) = install_deferred_audit_drainer(&db_path);
    let metrics = queue.metrics();
    let event =
        DeferredAuditEvent::from_refusal("agent:dlq-test", &refusal_action(), &refusal_decision())
            .unwrap();
    queue.submit(event);
    close_and_flush(queue, supervisor).await.unwrap();

    // Assert: chain row NOT written, DLQ row present, counters
    // reflect the outcome.
    let conn = crate::db::open(&db_path).expect("reopen db");
    let chain_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM signed_events", [], |r| r.get(0))
        .unwrap_or(0);
    assert_eq!(
        chain_count, 0,
        "signed_events chain MUST NOT advance when sink fails"
    );
    let dlq_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM signed_events_dlq", [], |r| r.get(0))
        .unwrap();
    assert_eq!(dlq_count, 1, "exactly one DLQ row expected");
    let dlq_size_live = dlq_size(&conn).expect("dlq_size");
    assert_eq!(dlq_size_live, 1, "dlq_size helper must reflect live count");
    assert!(
        metrics.dlq_landed_count() >= 1,
        "dlq_landed metric must bump on DLQ landing"
    );
}

/// `is_unique_constraint_race` MUST return true for a synthetic
/// `SQLITE_CONSTRAINT_UNIQUE` error and false for other rusqlite
/// errors. Pins the classification helper against rusqlite
/// version drift.
#[test]
fn is_unique_constraint_race_classifies_correctly() {
    let unique_err = rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE),
        Some("UNIQUE constraint failed: signed_events.sequence".to_string()),
    );
    let other_err = rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
        Some("database is locked".to_string()),
    );
    let wrapped_unique: anyhow::Error =
        anyhow::Error::from(unique_err).context("append signed_event");
    let wrapped_other: anyhow::Error =
        anyhow::Error::from(other_err).context("append signed_event");
    assert!(is_unique_constraint_race(&wrapped_unique));
    assert!(!is_unique_constraint_race(&wrapped_other));
    // Non-rusqlite errors are never UNIQUE races.
    let plain: anyhow::Error = anyhow::anyhow!("plain error");
    assert!(!is_unique_constraint_race(&plain));
}

/// `dlq_size` MUST return 0 on a fresh DB (no DLQ rows).
#[tokio::test]
async fn dlq_size_returns_zero_on_fresh_db() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("dlq-empty.db");
    let conn = crate::db::open(&db_path).expect("init db");
    assert_eq!(dlq_size(&conn).expect("dlq_size on fresh"), 0);
}

// -----------------------------------------------------------------
// Metrics — getter coverage
// -----------------------------------------------------------------

#[test]
fn metrics_default_returns_zeroes() {
    let m = DeferredAuditMetrics::default();
    assert_eq!(m.submitted_count(), 0);
    assert_eq!(m.appended_count(), 0);
    assert_eq!(m.send_failure_count(), 0);
    assert_eq!(m.append_failure_count(), 0);
    assert_eq!(m.panic_count(), 0);
    assert_eq!(m.dlq_landed_count(), 0);
    assert_eq!(m.unique_race_retry_count(), 0);
}

#[test]
fn metrics_clone_shares_counters() {
    let m1 = DeferredAuditMetrics::default();
    let m2 = m1.clone();
    m1.submitted.fetch_add(7, Ordering::Relaxed);
    // m2 sees the same counter — Arc<Atomic> semantics.
    assert_eq!(m2.submitted_count(), 7);
}

// -----------------------------------------------------------------
// GOVERNANCE_REFUSAL_EVENT_TYPE is a stable wire string
// -----------------------------------------------------------------

#[test]
fn governance_refusal_event_type_is_stable() {
    assert_eq!(GOVERNANCE_REFUSAL_EVENT_TYPE, "governance.refusal");
}
