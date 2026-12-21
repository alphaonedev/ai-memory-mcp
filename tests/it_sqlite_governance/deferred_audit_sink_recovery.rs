// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::governance::deferred_audit::sink_tests` (20 tests) and
//! `ai_memory::governance::deferred_audit::recovery_tests` (7 tests) (#10749 Phase
//! 3c security test-ref reduction): SQLite sink, DLQ, drainer installer, and
//! journal recovery tests.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use ai_memory::governance::agent_action::{AgentAction, Decision};
use ai_memory::governance::deferred_audit::test_support::{
    append_occurrence_serialized, close_and_flush_shutdown, find_spool_path,
    install_deferred_audit_drainer_with_shutdown_and_opener, is_unique_constraint_race,
    land_occurrence_in_dlq_serialized, sink_with_metrics_journal_and_opener,
};
use ai_memory::governance::deferred_audit::{
    AppendOutcome, DeferredAuditEvent, DeferredAuditJournal, DeferredAuditMetrics,
    DeferredAuditQueue, DeferredAuditSink, GOVERNANCE_REFUSAL_EVENT_TYPE, SqliteSignedEventsSink,
    close_and_flush, deferred_audit_journal_path, dlq_size, spawn_supervised_drainer,
};
use ai_memory::models::AttestLevel;
use ai_memory::signed_events::{SignedEvent, append_signed_event_no_tx, payload_hash};
use ai_memory::storage::deferred_audit::{
    install_deferred_audit_drainer, install_deferred_audit_drainer_with_journal,
    recover_deferred_audit,
};

fn refusal_action() -> AgentAction {
    AgentAction::Custom {
        custom_kind: "memory_write".to_string(),
        payload: serde_json::json!({"namespace": "secrets/api"}),
    }
}

fn refusal_decision() -> Decision {
    Decision::Refuse {
        rule_id: "R001".to_string(),
        reason: "no writes to secrets/*".to_string(),
    }
}

#[cfg(unix)]
fn first_untrusted_ancestor(start: &Path) -> Option<(PathBuf, u32)> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let effective_uid =
        ai_memory::governance::deferred_audit::test_support::current_euid_for_test();
    start.ancestors().find_map(|ancestor| {
        let metadata = std::fs::metadata(ancestor).ok()?;
        let mode = metadata.permissions().mode();
        (!ai_memory::governance::deferred_audit::test_support::spool_ancestor_permissions_trusted(
            metadata.uid(),
            mode,
            effective_uid,
        ))
        .then(|| (ancestor.to_path_buf(), mode))
    })
}

#[cfg(unix)]
const REPORTED_MODE_MASK: u32 = 0o7777;

#[cfg(unix)]
fn assert_checkout_ancestors_trusted() {
    let manifest =
        std::fs::canonicalize(env!("CARGO_MANIFEST_DIR")).expect("resolve the checkout root");
    if let Some((path, mode)) = first_untrusted_ancestor(&manifest) {
        panic!(
            "checkout ancestor {} is group/world-writable or not owned by this user \
             (mode {:o}); the #2271 spool guard rejects it. Run `chmod g-w {}` \
             or clone the checkout under umask 022 (docs/DEVELOPER_SETUP_NOTES.md)",
            path.display(),
            mode & REPORTED_MODE_MASK,
            path.display()
        );
    }
}

fn fresh_tempdir() -> tempfile::TempDir {
    #[cfg(unix)]
    assert_checkout_ancestors_trusted();
    let runs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    let scratch = runs.join("test-tmp");
    std::fs::create_dir_all(&scratch).expect("create repository-owned test scratch");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for owned in [&runs, &scratch] {
            std::fs::set_permissions(owned, std::fs::Permissions::from_mode(0o700))
                .expect("secure repository-owned test scratch");
        }
    }
    let dir = tempfile::Builder::new()
        .prefix("deferred-audit-")
        .tempdir_in(&scratch)
        .expect("repository-owned deferred-audit tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("secure repository-owned deferred-audit tempdir");
    }
    dir
}

fn signed_refusal_for_test(event: &DeferredAuditEvent) -> SignedEvent {
    SignedEvent {
        id: event.occurrence_id.clone().unwrap(),
        agent_id: event.agent_id.clone(),
        event_type: GOVERNANCE_REFUSAL_EVENT_TYPE.to_string(),
        payload_hash: payload_hash(&event.canonical_bytes().unwrap()),
        attest_level: AttestLevel::Unsigned.as_str().to_string(),
        timestamp: event.timestamp.to_rfc3339(),
        ..SignedEvent::default()
    }
}

fn wait_for_test_path(path: &Path) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !path.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "marker timeout: {path:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

// ---------------------------------------------------------------------------
// Tests moved verbatim from `ai_memory::governance::deferred_audit::sink_tests`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sqlite_sink_appends_governance_refusal_row() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("def-audit-test.db");
    let _ = ai_memory::db::open(&db_path).expect("init db");

    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let db_path_buf = db_path.clone();
    let supervisor = spawn_supervised_drainer(
        rx,
        move || {
            SqliteSignedEventsSink::new_with_opener(db_path_buf.clone(), ai_memory::storage::open)
        },
        metrics.clone(),
        u32::MAX,
    );

    let event =
        DeferredAuditEvent::from_refusal("agent:int", &refusal_action(), &refusal_decision())
            .unwrap();
    queue.submit(event);

    close_and_flush(queue, supervisor).await.unwrap();
    assert_eq!(metrics.appended_count(), 1);

    let conn = ai_memory::db::open(&db_path).expect("reopen db");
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
    let _ = ai_memory::db::open(&db_path).expect("init db");
    let mut sink =
        SqliteSignedEventsSink::new_with_opener(db_path.clone(), ai_memory::storage::open);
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

    let conn = ai_memory::db::open(&db_path).expect("reopen db");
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
    let _ = ai_memory::db::open(&db_path).expect("init db");
    let mut sink =
        SqliteSignedEventsSink::new_with_opener(db_path.clone(), ai_memory::storage::open);
    let event =
        DeferredAuditEvent::from_refusal("agent:retry", &refusal_action(), &refusal_decision())
            .unwrap();

    assert_eq!(sink.append(&event).unwrap(), AppendOutcome::Appended);
    assert_eq!(sink.append_retry(&event).unwrap(), AppendOutcome::Appended);

    let conn = ai_memory::db::open(&db_path).expect("reopen db");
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
    let _ = ai_memory::db::open(&db_path).expect("init db");
    let mut sink = SqliteSignedEventsSink::new_with_opener(db_path, ai_memory::storage::open);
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
    let conn = ai_memory::db::open(&db_path).expect("init db");
    let event =
        DeferredAuditEvent::from_refusal("agent:retry-dlq", &refusal_action(), &refusal_decision())
            .unwrap();
    let hash = payload_hash(&event.canonical_bytes().unwrap());
    conn.execute(
            "INSERT INTO signed_events_dlq (id, agent_id, event_type, payload_hash, attest_level, timestamp, failure_reason, failed_at) VALUES (?1, ?2, ?3, ?4, 'unsigned', ?5, 'injected', ?5)",
            rusqlite::params![event.occurrence_id, event.agent_id, GOVERNANCE_REFUSAL_EVENT_TYPE, hash, event.timestamp.to_rfc3339()],
        ).unwrap();
    drop(conn);
    let mut sink =
        SqliteSignedEventsSink::new_with_opener(db_path.clone(), ai_memory::storage::open);
    assert_eq!(sink.append_retry(&event).unwrap(), AppendOutcome::DlqLanded);
    let conn = ai_memory::db::open(&db_path).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM signed_events_dlq", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn sqlite_sink_retry_checks_every_dlq_hash_and_preserves_spool() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("retry-mismatched-dlq.db");
    let conn = ai_memory::db::open(&db_path).expect("init db");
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
    let spool_path = find_spool_path(&journal, event.occurrence_id.as_deref().unwrap())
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

    let mut sink = sink_with_metrics_journal_and_opener(
        db_path.clone(),
        DeferredAuditMetrics::default(),
        Some(Arc::clone(&journal)),
        ai_memory::storage::open,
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

    let conn = ai_memory::db::open(&db_path).unwrap();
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
    let conn = ai_memory::db::open(&db_path).expect("init db");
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
    let spool_path = find_spool_path(&journal, event.occurrence_id.as_deref().unwrap())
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

    let mut sink = sink_with_metrics_journal_and_opener(
        db_path.clone(),
        DeferredAuditMetrics::default(),
        Some(Arc::clone(&journal)),
        ai_memory::storage::open,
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

    let conn = ai_memory::db::open(&db_path).unwrap();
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
    let conn_a = ai_memory::db::open(&db_path).expect("init writer A");
    let conn_b = ai_memory::db::open(&db_path).expect("open writer B");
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
    ai_memory::signed_events::commit_and_emit(tx_a, anchor_a).unwrap();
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
    let nonexistent = std::path::PathBuf::from("/this/path/does/not/exist/db.sqlite");
    let sink = SqliteSignedEventsSink::new_with_opener(nonexistent, ai_memory::storage::open);
    drop(sink);
}

#[tokio::test]
async fn sqlite_sink_append_fails_on_bad_path_metrics_increments() {
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let bad_path =
        std::path::PathBuf::from("/nonexistent-readonly-dir-for-deferred-audit-test/db.sqlite");
    let supervisor = spawn_supervised_drainer(
        rx,
        move || SqliteSignedEventsSink::new_with_opener(bad_path.clone(), ai_memory::storage::open),
        metrics.clone(),
        0,
    );
    let event =
        DeferredAuditEvent::from_refusal("agent:bad", &refusal_action(), &refusal_decision())
            .unwrap();
    queue.submit(event);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(close_and_flush(queue, supervisor).await.is_err());
    assert!(
        metrics.append_failure_count() >= 1,
        "append failure on bad path must be recorded; got {}",
        metrics.append_failure_count()
    );
    assert_eq!(metrics.appended_count(), 0);
}

#[tokio::test]
async fn installer_returns_open_queue_and_running_supervisor() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("installer-test.db");
    let _ = ai_memory::db::open(&db_path).expect("init db");

    let (queue, supervisor) = install_deferred_audit_drainer(&db_path);
    assert!(queue.is_open());

    let event =
        DeferredAuditEvent::from_refusal("agent:installer", &refusal_action(), &refusal_decision())
            .unwrap();
    queue.submit(event);

    close_and_flush(queue, supervisor).await.unwrap();

    let conn = ai_memory::db::open(&db_path).expect("reopen db");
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
    let _ = ai_memory::db::open(&db_path).expect("init db");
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
    let _ = ai_memory::db::open(&db_path).expect("init db");
    let journal_path = deferred_audit_journal_path(&db_path);
    let (queue, shutdown) =
        install_deferred_audit_drainer_with_shutdown_and_opener(&db_path, ai_memory::storage::open);

    assert!(queue.submit_refusal("agent:prefix", &refusal_action(), &refusal_decision()));
    assert!(
        close_and_flush_shutdown(shutdown, std::time::Duration::from_secs(5))
            .await
            .unwrap()
    );

    assert!(!queue.submit_refusal("agent:late", &refusal_action(), &refusal_decision()));
    let replay = DeferredAuditJournal::open(journal_path)
        .unwrap()
        .replay()
        .unwrap();
    assert_eq!(replay.len(), 1, "late refusal must remain recoverable");

    let conn = ai_memory::db::open(&db_path).expect("reopen db");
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

#[tokio::test]
async fn sqlite_sink_lands_event_in_dlq_on_unrecoverable_error() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("dlq-test.db");
    let _ = ai_memory::db::open(&db_path).expect("init db");

    {
        let conn = ai_memory::db::open(&db_path).expect("open for fault inject");
        conn.execute_batch(
            "CREATE TRIGGER reject_deferred_audit_chain \
                 BEFORE INSERT ON signed_events \
                 BEGIN SELECT RAISE(FAIL, 'injected chain failure'); END;",
        )
        .expect("fault-inject chain trigger");
    }

    let (queue, supervisor) = install_deferred_audit_drainer(&db_path);
    let metrics = queue.metrics();
    let event =
        DeferredAuditEvent::from_refusal("agent:dlq-test", &refusal_action(), &refusal_decision())
            .unwrap();
    queue.submit(event);
    close_and_flush(queue, supervisor).await.unwrap();

    let conn = ai_memory::db::open(&db_path).expect("reopen db");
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
    let plain: anyhow::Error = anyhow::anyhow!("plain error");
    assert!(!is_unique_constraint_race(&plain));
}

#[tokio::test]
async fn dlq_size_returns_zero_on_fresh_db() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("dlq-empty.db");
    let conn = ai_memory::db::open(&db_path).expect("init db");
    assert_eq!(dlq_size(&conn).expect("dlq_size on fresh"), 0);
}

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
    assert_eq!(m2.submitted_count(), 7);
}

#[test]
fn governance_refusal_event_type_is_stable() {
    assert_eq!(GOVERNANCE_REFUSAL_EVENT_TYPE, "governance.refusal");
}

// ---------------------------------------------------------------------------
// Tests moved verbatim from `ai_memory::governance::deferred_audit::recovery_tests`
// ---------------------------------------------------------------------------

#[test]
fn journal_recovery_is_idempotent_no_duplicate_1732() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("idem.db");
    let _ = ai_memory::db::open(&db_path).expect("init db");
    let journal_path = deferred_audit_journal_path(&db_path);
    let ev = DeferredAuditEvent::from_refusal("agent:idem", &refusal_action(), &refusal_decision())
        .unwrap();

    DeferredAuditJournal::open(&journal_path)
        .unwrap()
        .append(&ev)
        .unwrap();
    assert_eq!(
        recover_deferred_audit(&journal_path, &db_path).unwrap(),
        1,
        "first recovery chains the refusal"
    );

    DeferredAuditJournal::open(&journal_path)
        .unwrap()
        .append(&ev)
        .unwrap();
    assert_eq!(
        recover_deferred_audit(&journal_path, &db_path).unwrap(),
        0,
        "an already-chained occurrence must not be re-appended"
    );

    let conn = ai_memory::db::open(&db_path).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, "agent:idem"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "exactly one row despite two recovery passes");
}

#[test]
fn journal_replay_preserves_admission_order_not_occurrence_hash_order() {
    let dir = fresh_tempdir();
    let journal = DeferredAuditJournal::open(dir.path().join("ordered.journal")).unwrap();
    let first_id = uuid::Uuid::from_u128(1).to_string();
    let first_hash = payload_hash(first_id.as_bytes());
    let second_id = (2_u128..)
        .map(|value| uuid::Uuid::from_u128(value).to_string())
        .find(|candidate| payload_hash(candidate.as_bytes()) < first_hash)
        .expect("find occurrence hash that sorts before the first");

    let mut first = DeferredAuditEvent::from_refusal(
        "agent:admission-first",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    first.occurrence_id = Some(first_id);
    let mut second = DeferredAuditEvent::from_refusal(
        "agent:admission-second",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    second.occurrence_id = Some(second_id);

    journal.append(&first).unwrap();
    journal.append(&second).unwrap();
    drop(journal);

    let replayed = DeferredAuditJournal::open(dir.path().join("ordered.journal"))
        .unwrap()
        .replay()
        .unwrap();
    assert_eq!(
        replayed
            .iter()
            .map(|event| event.agent_id.as_str())
            .collect::<Vec<_>>(),
        ["agent:admission-first", "agent:admission-second"]
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: re-runs this test binary inside an env-cleared disk-backed sandbox to prove cross-process recovery serialization (#10176)"
)]
fn journal_recovery_serializes_occurrence_and_legacy_claims_across_processes() {
    const ROLE_ENV: &str = "AI_MEMORY_TEST_RECOVERY_ROLE";
    const JOURNAL_ENV: &str = "AI_MEMORY_TEST_RECOVERY_JOURNAL";
    const DB_ENV: &str = "AI_MEMORY_TEST_RECOVERY_DB";
    const RESULT_ENV: &str = "AI_MEMORY_TEST_RECOVERY_RESULT";
    const STARTED_ENV: &str = "AI_MEMORY_TEST_RECOVERY_STARTED";
    const READY_ENV: &str = "AI_MEMORY_TEST_RECOVERY_SNAPSHOT_READY";
    const RELEASE_ENV: &str = "AI_MEMORY_TEST_RECOVERY_SNAPSHOT_RELEASE";

    if std::env::var_os(ROLE_ENV).is_some() {
        let journal = PathBuf::from(std::env::var_os(JOURNAL_ENV).unwrap());
        let db = PathBuf::from(std::env::var_os(DB_ENV).unwrap());
        let result = PathBuf::from(std::env::var_os(RESULT_ENV).unwrap());
        std::fs::write(std::env::var_os(STARTED_ENV).unwrap(), b"started").unwrap();
        let recovered = recover_deferred_audit(&journal, &db).unwrap();
        std::fs::write(result, recovered.to_string()).unwrap();
        return;
    }

    let tmp_dir = fresh_tempdir();
    let dir = tmp_dir.path();
    let db_path = dir.join("cross-process-recovery.db");
    let _ = ai_memory::db::open(&db_path).expect("init db");
    let journal_path = deferred_audit_journal_path(&db_path);
    let occurrence = DeferredAuditEvent::from_refusal(
        "agent:recovery-occurrence",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    let mut legacy = DeferredAuditEvent::from_refusal(
        "agent:recovery-legacy",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    legacy.occurrence_id = None;
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    journal.append(&occurrence).unwrap();
    journal.append(&legacy).unwrap();
    drop(journal);

    struct ChildGuard(Option<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    let read_lossy = |path: &Path| {
        std::fs::read(path)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default()
    };
    let wait_child_bounded =
        |guard: &mut ChildGuard, what: &str, stdout_path: &Path, stderr_path: &Path| {
            let timeout = std::time::Duration::from_secs(30);
            let deadline = std::time::Instant::now() + timeout;
            loop {
                let child = guard.0.as_mut().expect("child still owned");
                match child.try_wait() {
                    Ok(Some(status)) => {
                        guard.0.take();
                        let stdout = read_lossy(stdout_path);
                        let stderr = read_lossy(stderr_path);
                        assert!(
                            status.success(),
                            "{what} failed ({status}):\nstdout:\n{stdout}\nstderr:\n{stderr}"
                        );
                        return;
                    }
                    Ok(None) if std::time::Instant::now() < deadline => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Ok(None) => {
                        let mut child = guard.0.take().expect("child still owned");
                        let _ = child.kill();
                        let _ = child.wait();
                        let stdout = read_lossy(stdout_path);
                        let stderr = read_lossy(stderr_path);
                        panic!(
                            "{what} timed out after {timeout:?} (#3140):\n\
                             stdout:\n{stdout}\nstderr:\n{stderr}"
                        );
                    }
                    Err(err) => {
                        let stdout = read_lossy(stdout_path);
                        let stderr = read_lossy(stderr_path);
                        panic!(
                            "{what} try_wait failed: {err}\n\
                             stdout:\n{stdout}\nstderr:\n{stderr}"
                        );
                    }
                }
            }
        };

    let exe = std::env::current_exe().expect("current_exe");
    let spawn_child = |role: &str| {
        let home = dir.join(format!("home-{role}"));
        let xdg_config = home.join(".config");
        let tmp = dir.join(format!("tmp-{role}"));
        let keys = dir.join(format!("keys-{role}"));
        let witness = dir.join(format!("witness-{role}"));
        for p in [&home, &xdg_config, &tmp, &keys, &witness] {
            crate::key_dir_sandbox::mkdir_0700(p);
        }
        let stdout_path = dir.join(format!("stdout-{role}.log"));
        let stderr_path = dir.join(format!("stderr-{role}.log"));
        let stdout_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&stdout_path)
            .expect("create child stdout log");
        let stderr_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&stderr_path)
            .expect("create child stderr log");
        let ready = dir.join(format!("ready-{role}"));
        let release = dir.join(format!("release-{role}"));
        let result = dir.join(format!("result-{role}"));
        let started = dir.join(format!("started-{role}"));
        let mut cmd = std::process::Command::new(&exe);
        cmd.env_clear()
            .args([
                "--exact",
                "deferred_audit_sink_recovery::journal_recovery_serializes_occurrence_and_legacy_claims_across_processes",
                "--nocapture",
            ])
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &xdg_config)
            .env("TMPDIR", &tmp)
            .env("AI_MEMORY_KEY_DIR", &keys)
            .env("AI_MEMORY_WITNESS_KEY_DIR", &witness)
            .env(ai_memory::identity::test_key_dir::TEST_KEY_GUARD_ENV, "1")
            .env(ROLE_ENV, role)
            .env(JOURNAL_ENV, &journal_path)
            .env(DB_ENV, &db_path)
            .env(RESULT_ENV, &result)
            .env(STARTED_ENV, &started)
            .env(READY_ENV, &ready)
            .env(RELEASE_ENV, &release)
            .stdout(stdout_file)
            .stderr(stderr_file);
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        let child = ChildGuard(Some(cmd.spawn().unwrap()));
        (
            child,
            started,
            ready,
            release,
            result,
            stdout_path,
            stderr_path,
        )
    };
    let (
        mut first,
        first_started,
        first_ready,
        first_release,
        first_result,
        first_stdout,
        first_stderr,
    ) = spawn_child("first");
    wait_for_test_path(&first_started);
    wait_for_test_path(&first_ready);
    let (
        mut second,
        second_started,
        second_ready,
        second_release,
        second_result,
        second_stdout,
        second_stderr,
    ) = spawn_child("second");
    wait_for_test_path(&second_started);
    std::thread::sleep(std::time::Duration::from_millis(250));
    assert!(
        !second_ready.exists(),
        "a second recovery must not snapshot while the first claim is active"
    );
    std::fs::write(&first_release, b"release").unwrap();
    wait_child_bounded(
        &mut first,
        "first recovery claim",
        &first_stdout,
        &first_stderr,
    );
    wait_for_test_path(&second_ready);
    std::fs::write(&second_release, b"release").unwrap();
    wait_child_bounded(
        &mut second,
        "second recovery claim",
        &second_stdout,
        &second_stderr,
    );

    let recovered: usize = [&first_result, &second_result]
        .iter()
        .map(|path| {
            std::fs::read_to_string(path)
                .unwrap()
                .parse::<usize>()
                .unwrap()
        })
        .sum();
    assert_eq!(recovered, 2);
    let conn = ai_memory::db::open(&db_path).unwrap();
    let chained: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id IN (?2, ?3)",
            rusqlite::params![
                GOVERNANCE_REFUSAL_EVENT_TYPE,
                occurrence.agent_id,
                legacy.agent_id
            ],
            |row| row.get(0),
        )
        .unwrap();
    let dlq: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events_dlq WHERE event_type = ?1 AND agent_id IN (?2, ?3)",
            rusqlite::params![
                GOVERNANCE_REFUSAL_EVENT_TYPE,
                occurrence.agent_id,
                legacy.agent_id
            ],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(chained, 2);
    assert_eq!(dlq, 0);
    assert_eq!(std::fs::metadata(&journal_path).unwrap().len(), 0);
    assert!(
        DeferredAuditJournal::open(&journal_path)
            .unwrap()
            .replay()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn journal_recovery_preserves_identical_occurrence_multiplicity() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("journal-occurrence-multiplicity.db");
    let _ = ai_memory::db::open(&db_path).expect("init db");
    let journal_path = deferred_audit_journal_path(&db_path);
    let first =
        DeferredAuditEvent::from_refusal("agent:multi", &refusal_action(), &refusal_decision())
            .unwrap();
    let mut second = first.clone();
    second.occurrence_id = Some(uuid::Uuid::new_v4().to_string());
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    journal.append(&first).unwrap();
    journal.append(&second).unwrap();
    drop(journal);

    assert_eq!(recover_deferred_audit(&journal_path, &db_path).unwrap(), 2);
    let conn = ai_memory::db::open(&db_path).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, "agent:multi"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 2);
}

#[test]
fn legacy_journal_recovery_uses_cardinality_not_existence() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("journal-legacy-cardinality.db");
    let _ = ai_memory::db::open(&db_path).expect("init db");
    let journal_path = deferred_audit_journal_path(&db_path);
    let mut legacy = DeferredAuditEvent::from_refusal(
        "agent:legacy-multi",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    legacy.occurrence_id = None;
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    journal.append(&legacy).unwrap();
    journal.append(&legacy).unwrap();
    drop(journal);

    assert_eq!(recover_deferred_audit(&journal_path, &db_path).unwrap(), 2);
    let conn = ai_memory::db::open(&db_path).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, "agent:legacy-multi"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 2);
}

#[test]
fn legacy_journal_recovery_counts_matching_dlq_as_terminal() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("journal-legacy-dlq.db");
    let conn = ai_memory::db::open(&db_path).expect("init db");
    let journal_path = deferred_audit_journal_path(&db_path);
    let mut legacy = DeferredAuditEvent::from_refusal(
        "agent:legacy-dlq",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    legacy.occurrence_id = None;
    let hash = payload_hash(&legacy.canonical_bytes().unwrap());
    conn.execute(
            "INSERT INTO signed_events_dlq (id, agent_id, event_type, payload_hash, attest_level, timestamp, failure_reason, failed_at) VALUES ('legacy-id', ?1, ?2, ?3, 'unsigned', ?4, 'injected', ?4)",
            rusqlite::params![legacy.agent_id, GOVERNANCE_REFUSAL_EVENT_TYPE, hash, legacy.timestamp.to_rfc3339()],
        ).unwrap();
    drop(conn);
    DeferredAuditJournal::open(&journal_path)
        .unwrap()
        .append(&legacy)
        .unwrap();
    assert_eq!(recover_deferred_audit(&journal_path, &db_path).unwrap(), 0);
    let conn = ai_memory::db::open(&db_path).unwrap();
    let chained: i64 = conn
        .query_row("SELECT COUNT(*) FROM signed_events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(chained, 0);
}

#[test]
fn journal_recovery_retains_records_after_unrecoverable_sink_error() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("journal-retain-on-error.db");
    let conn = ai_memory::db::open(&db_path).expect("init db");
    conn.execute_batch(
        "CREATE TRIGGER reject_signed_event BEFORE INSERT ON signed_events \
             BEGIN SELECT RAISE(FAIL, 'injected signed event failure'); END; \
             CREATE TRIGGER reject_signed_dlq BEFORE INSERT ON signed_events_dlq \
             BEGIN SELECT RAISE(FAIL, 'injected dlq failure'); END;",
    )
    .unwrap();
    drop(conn);
    let journal_path = deferred_audit_journal_path(&db_path);
    let event =
        DeferredAuditEvent::from_refusal("agent:retain", &refusal_action(), &refusal_decision())
            .unwrap();
    DeferredAuditJournal::open(&journal_path)
        .unwrap()
        .append(&event)
        .unwrap();

    assert_eq!(recover_deferred_audit(&journal_path, &db_path).unwrap(), 0);
    let replayed = DeferredAuditJournal::open(&journal_path)
        .unwrap()
        .replay()
        .unwrap();
    assert_eq!(replayed.len(), 1, "unresolved event must remain durable");
    assert_eq!(replayed[0].occurrence_id, event.occurrence_id);
}
