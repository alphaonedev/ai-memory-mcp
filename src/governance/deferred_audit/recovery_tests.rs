// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::support_tests::*;
use super::*;

#[test]
fn journal_recovery_is_idempotent_no_duplicate_1732() {
    // A refusal already chained pre-crash must NOT be re-appended on a
    // second recovery pass (dedup on stable occurrence ID).
    let dir = fresh_tempdir();
    let db_path = dir.path().join("idem.db");
    let _ = crate::db::open(&db_path).expect("init db");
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

    // Same event re-journaled (stale/duplicate) → recovery dedups.
    DeferredAuditJournal::open(&journal_path)
        .unwrap()
        .append(&ev)
        .unwrap();
    assert_eq!(
        recover_deferred_audit(&journal_path, &db_path).unwrap(),
        0,
        "an already-chained occurrence must not be re-appended"
    );

    let conn = crate::db::open(&db_path).unwrap();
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

    let sandbox = crate::test_support::TestSandbox::new();
    let dir = sandbox.work();
    let db_path = dir.join("cross-process-recovery.db");
    let _ = crate::db::open(&db_path).expect("init db");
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

    // Every child shares the one sandbox the journal and database live
    // in; each handle borrows it, so it outlives them (#10176).
    let spawn_child = |role: &str| {
        let ready = dir.join(format!("ready-{role}"));
        let release = dir.join(format!("release-{role}"));
        let result = dir.join(format!("result-{role}"));
        let started = dir.join(format!("started-{role}"));
        let child = crate::test_support::SandboxedTestChild::new(
                "governance::deferred_audit::recovery_claims_child",
                &sandbox,
            )
            .args([
                "--exact",
                "governance::deferred_audit::recovery_tests::journal_recovery_serializes_occurrence_and_legacy_claims_across_processes",
                "--nocapture",
            ])
            .env(ROLE_ENV, role)
            .env(JOURNAL_ENV, &journal_path)
            .env(DB_ENV, &db_path)
            .env(RESULT_ENV, &result)
            .env(STARTED_ENV, &started)
            .env(READY_ENV, &ready)
            .env(RELEASE_ENV, &release)
            .spawn()
            .unwrap();
        (child, started, ready, release, result)
    };
    let (first, first_started, first_ready, first_release, first_result) = spawn_child("first");
    wait_for_test_path(&first_started);
    wait_for_test_path(&first_ready);
    let (second, second_started, second_ready, second_release, second_result) =
        spawn_child("second");
    wait_for_test_path(&second_started);
    std::thread::sleep(std::time::Duration::from_millis(250));
    assert!(
        !second_ready.exists(),
        "a second recovery must not snapshot while the first claim is active"
    );
    std::fs::write(&first_release, b"release").unwrap();
    assert!(super::spool_fs::wait_for_test_child(first, "first recovery claim").success());
    wait_for_test_path(&second_ready);
    std::fs::write(&second_release, b"release").unwrap();
    assert!(super::spool_fs::wait_for_test_child(second, "second recovery claim").success());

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
    let conn = crate::db::open(&db_path).unwrap();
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
    let _ = crate::db::open(&db_path).expect("init db");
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
    let conn = crate::db::open(&db_path).unwrap();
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
    let _ = crate::db::open(&db_path).expect("init db");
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
    let conn = crate::db::open(&db_path).unwrap();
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
    let conn = crate::db::open(&db_path).expect("init db");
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
    let conn = crate::db::open(&db_path).unwrap();
    let chained: i64 = conn
        .query_row("SELECT COUNT(*) FROM signed_events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(chained, 0);
}

#[test]
fn journal_recovery_retains_records_after_unrecoverable_sink_error() {
    let dir = fresh_tempdir();
    let db_path = dir.path().join("journal-retain-on-error.db");
    let conn = crate::db::open(&db_path).expect("init db");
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
