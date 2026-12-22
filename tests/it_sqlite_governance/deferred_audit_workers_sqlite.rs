// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::governance::deferred_audit::{drainer,journal,spool}_tests`
//! (#10749 Phase 3c): SQLite-backed drainer, journal, and spool recovery tests.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Result;

use ai_memory::governance::agent_action::{AgentAction, Decision};
use ai_memory::governance::deferred_audit::test_support::journal_frame;
use ai_memory::governance::deferred_audit::{
    AppendOutcome, DeferredAuditEvent, DeferredAuditJournal, DeferredAuditQueue, DeferredAuditSink,
    GOVERNANCE_REFUSAL_EVENT_TYPE, SqliteSignedEventsSink, close_and_flush,
    deferred_audit_journal_path, spawn_supervised_drainer,
};
use ai_memory::storage::deferred_audit::recover_deferred_audit;

fn fresh_tempdir() -> tempfile::TempDir {
    let runs = ai_memory::workspace_paths::workspace_local_runs();
    let root = runs.join("deferred-audit-workers");
    crate::key_dir_sandbox::mkdir_0700(&runs);
    crate::key_dir_sandbox::mkdir_0700(&root);
    let dir = tempfile::tempdir_in(&root).expect("tempdir");
    crate::key_dir_sandbox::mkdir_0700(dir.path());
    dir
}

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

struct PanicAfterCommitSqliteSink {
    inner: SqliteSignedEventsSink,
    calls: Arc<AtomicU64>,
}

struct PanicBeforeCommitSqliteSink {
    inner: SqliteSignedEventsSink,
    calls: Arc<AtomicU64>,
}

impl DeferredAuditSink for PanicBeforeCommitSqliteSink {
    fn append(&mut self, event: &DeferredAuditEvent) -> Result<AppendOutcome> {
        assert_ne!(
            self.calls.fetch_add(1, Ordering::SeqCst),
            0,
            "injected panic before SQLite commit"
        );
        self.inner.append(event)
    }

    fn append_retry(&mut self, event: &DeferredAuditEvent) -> Result<AppendOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.append_retry(event)
    }
}

impl DeferredAuditSink for PanicAfterCommitSqliteSink {
    fn append(&mut self, event: &DeferredAuditEvent) -> Result<AppendOutcome> {
        let outcome = self.inner.append(event)?;
        assert_ne!(
            self.calls.fetch_add(1, Ordering::SeqCst),
            0,
            "injected panic after durable SQLite commit"
        );
        Ok(outcome)
    }

    fn append_retry(&mut self, event: &DeferredAuditEvent) -> Result<AppendOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.append_retry(event)
    }
}

#[tokio::test]
async fn supervisor_retry_after_commit_is_exactly_once() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("def-audit-panic-after-commit.db");
    let _ = ai_memory::db::open(&db_path).expect("init db");
    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let calls = Arc::new(AtomicU64::new(0));
    let calls_for_factory = calls.clone();
    let db_for_factory = db_path.clone();
    let supervisor = spawn_supervised_drainer(
        rx,
        move || PanicAfterCommitSqliteSink {
            inner: ai_memory::storage::deferred_audit::new_sqlite_signed_events_sink(
                db_for_factory.clone(),
            ),
            calls: calls_for_factory.clone(),
        },
        metrics.clone(),
        1,
    );
    let event = DeferredAuditEvent::from_refusal(
        "agent:post-commit",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    assert!(queue.submit(event));

    close_and_flush(queue, supervisor)
        .await
        .expect("post-commit panic retry must drain successfully");
    assert_eq!(metrics.panic_count(), 1);
    assert_eq!(metrics.appended_count(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    let conn = ai_memory::db::open(&db_path).expect("reopen db");
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, "agent:post-commit"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "post-commit retry must not duplicate chain row");
}

#[tokio::test]
async fn precommit_panic_does_not_collapse_prior_identical_occurrence() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("def-audit-panic-before-commit.db");
    let _ = ai_memory::db::open(&db_path).expect("init db");
    let event = DeferredAuditEvent::from_refusal(
        "agent:pre-commit",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    let mut first_sink =
        ai_memory::storage::deferred_audit::new_sqlite_signed_events_sink(db_path.clone());
    assert_eq!(first_sink.append(&event).unwrap(), AppendOutcome::Appended);

    let (queue, rx) = DeferredAuditQueue::new();
    let metrics = queue.metrics();
    let calls = Arc::new(AtomicU64::new(0));
    let calls_for_factory = calls.clone();
    let db_for_factory = db_path.clone();
    let supervisor = spawn_supervised_drainer(
        rx,
        move || PanicBeforeCommitSqliteSink {
            inner: ai_memory::storage::deferred_audit::new_sqlite_signed_events_sink(
                db_for_factory.clone(),
            ),
            calls: calls_for_factory.clone(),
        },
        metrics.clone(),
        1,
    );
    assert!(queue.submit(event.clone()));

    close_and_flush(queue, supervisor)
        .await
        .expect("pre-commit panic retry must drain successfully");
    assert_eq!(metrics.panic_count(), 1);
    assert_eq!(metrics.appended_count(), 1);

    let conn = ai_memory::db::open(&db_path).expect("reopen db");
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, "agent:pre-commit"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        count, 2,
        "both identical occurrences must advance the chain"
    );
}

#[test]
fn journal_submit_then_crash_recovers_on_boot_1732() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("crash-recover.db");
    let _ = ai_memory::db::open(&db_path).expect("init db schema");
    let journal_path = deferred_audit_journal_path(&db_path);

    {
        let journal = DeferredAuditJournal::open(&journal_path).expect("open journal");
        let ev =
            DeferredAuditEvent::from_refusal("agent:crash", &refusal_action(), &refusal_decision())
                .unwrap();
        journal.append(&ev).expect("durable append");
    }

    let recovered = recover_deferred_audit(&journal_path, &db_path).expect("recover");
    assert_eq!(recovered, 1, "the pre-crash refusal must be recovered");

    let conn = ai_memory::db::open(&db_path).expect("reopen");
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, "agent:crash"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        count, 1,
        "recovered refusal must be chained into signed_events"
    );

    let after = DeferredAuditJournal::open(&journal_path)
        .unwrap()
        .replay()
        .unwrap();
    assert!(after.is_empty(), "journal must be truncated post-recovery");
}

#[test]
fn recovery_replays_surviving_spool_when_legacy_journal_is_missing() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("orphan-spool.db");
    let _ = ai_memory::db::open(&db_path).expect("init db schema");
    let journal_path = deferred_audit_journal_path(&db_path);
    let event = DeferredAuditEvent::from_refusal(
        "agent:orphan-spool",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    journal.append(&event).unwrap();
    drop(journal);
    std::fs::remove_file(&journal_path).unwrap();

    assert_eq!(recover_deferred_audit(&journal_path, &db_path).unwrap(), 1);
    let conn = ai_memory::db::open(&db_path).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE agent_id = ?1",
            ["agent:orphan-spool"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

#[cfg(unix)]
#[test]
fn recovery_rejects_nonprivate_legacy_journal_without_import_or_repair() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = fresh_tempdir();
    let db_path = dir.path().join("nonprivate-legacy.db");
    let _ = ai_memory::db::open(&db_path).expect("init db");
    let journal_path = deferred_audit_journal_path(&db_path);
    let mut planted = DeferredAuditEvent::from_refusal(
        "agent:planted-legacy",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    planted.occurrence_id = None;
    std::fs::write(
        &journal_path,
        journal_frame(&planted.canonical_bytes().unwrap()).unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&journal_path, std::fs::Permissions::from_mode(0o666)).unwrap();

    assert!(recover_deferred_audit(&journal_path, &db_path).is_err());
    assert_eq!(
        std::fs::metadata(&journal_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o666,
        "an exposed journal must fail closed, not be repaired and replayed"
    );
    let conn = ai_memory::db::open(&db_path).unwrap();
    let imported: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, planted.agent_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(imported, 0);
}
