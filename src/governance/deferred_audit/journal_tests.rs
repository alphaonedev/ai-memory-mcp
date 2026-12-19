// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::support_tests::*;
use super::*;

// ── PE-4 (#1732) crash-durable journal ───────────────────────────────

#[test]
fn journal_submit_then_crash_recovers_on_boot_1732() {
    // Refusal durably journaled → SIGKILL before the drainer processed
    // it (journal dropped without draining) → recover_deferred_audit on
    // next boot chains it into signed_events.
    let dir = fresh_tempdir();
    let db_path = dir.path().join("crash-recover.db");
    let _ = crate::db::open(&db_path).expect("init db schema");
    let journal_path = deferred_audit_journal_path(&db_path);

    {
        let journal = DeferredAuditJournal::open(&journal_path).expect("open journal");
        let ev =
            DeferredAuditEvent::from_refusal("agent:crash", &refusal_action(), &refusal_decision())
                .unwrap();
        journal.append(&ev).expect("durable append");
        // journal dropped here = process SIGKILL'd; event never drained.
    }

    let recovered = recover_deferred_audit(&journal_path, &db_path).expect("recover");
    assert_eq!(recovered, 1, "the pre-crash refusal must be recovered");

    let conn = crate::db::open(&db_path).expect("reopen");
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

    // Journal truncated after recovery.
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
    let _ = crate::db::open(&db_path).expect("init db schema");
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
    let conn = crate::db::open(&db_path).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE agent_id = ?1",
            ["agent:orphan-spool"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn submit_with_journal_is_durable_before_return_1912() {
    // #1912 — the corrected `submit` doc states that when a journal is
    // configured the event is durably fsync'd BEFORE `submit` returns
    // (it is NOT the "non-blocking" fire-and-forget the old doc
    // claimed). Lock that contract: after `submit` returns, replaying
    // the journal from an INDEPENDENT handle must already observe the
    // event — i.e. it hit stable storage synchronously on this thread,
    // before the channel send, with no drainer involved.
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("durable-submit.journal");
    let journal = Arc::new(DeferredAuditJournal::open(&journal_path).expect("open journal"));
    let (queue, _rx) = DeferredAuditQueue::new_with_journal(Some(journal));

    let queued = queue.submit_refusal("agent:durable", &refusal_action(), &refusal_decision());
    assert!(queued, "submit must enqueue while the receiver is alive");

    // Independent handle → proves the bytes are on disk, not merely in
    // the writer's in-process buffer.
    let replayed = DeferredAuditJournal::open(&journal_path)
        .expect("reopen journal")
        .replay()
        .expect("replay");
    assert_eq!(
        replayed.len(),
        1,
        "the refusal must be durably journaled before submit() returns"
    );
    assert_eq!(replayed[0].agent_id, "agent:durable");
}

#[test]
fn submit_escalation_with_journal_is_durable_before_return() {
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("durable-escalation.journal");
    let journal = Arc::new(DeferredAuditJournal::open(&journal_path).expect("open journal"));
    let (queue, _rx) = DeferredAuditQueue::new_with_journal(Some(journal));

    assert!(queue.submit_refusal("agent:escalated", &refusal_action(), &escalation_decision(),));

    let replayed = DeferredAuditJournal::open(&journal_path)
        .expect("reopen journal")
        .replay()
        .expect("replay");
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].agent_id, "agent:escalated");
    assert_eq!(replayed[0].rule_id(), Some("E001"));
    assert_eq!(replayed[0].reason(), Some("operator approval required"));
}

#[test]
fn journal_torn_trailing_record_discarded_1732() {
    // Two intact records + a torn trailing frame (crash mid-write) →
    // replay returns the 2 intact, discards the torn tail.
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("torn.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let mut ev =
        DeferredAuditEvent::from_refusal("agent:a", &refusal_action(), &refusal_decision())
            .unwrap();
    ev.occurrence_id = None;
    journal.append(&ev).unwrap();
    journal.append(&ev).unwrap();
    // Append a TORN frame: a u32 length header claiming 999 bytes but
    // only a few payload bytes present (the crash-mid-append shape).
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&journal_path)
            .unwrap();
        f.write_all(&999u32.to_le_bytes()).unwrap();
        f.write_all(b"partial").unwrap();
        f.sync_all().unwrap();
    }
    let recovered = journal.replay().unwrap();
    assert_eq!(
        recovered.len(),
        2,
        "the 2 intact records replay; the torn trailing frame is discarded"
    );
}

#[test]
fn legacy_append_waits_through_snapshot_and_truncate() {
    use std::sync::mpsc::{RecvTimeoutError, sync_channel};
    use std::time::Duration;

    let dir = fresh_tempdir();
    let journal_path = dir.path().join("legacy-snapshot-truncate.journal");
    let snapshot_handle = DeferredAuditJournal::open(&journal_path).unwrap();
    let append_handle = DeferredAuditJournal::open(&journal_path).unwrap();
    let mut first = DeferredAuditEvent::from_refusal(
        "agent:legacy-before-snapshot",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    let mut second = DeferredAuditEvent::from_refusal(
        "agent:legacy-after-snapshot",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    first.occurrence_id = None;
    second.occurrence_id = None;
    snapshot_handle.append(&first).unwrap();

    let spool_guard = snapshot_handle.lock_spool().unwrap();
    let snapshot = snapshot_handle.replay_locked().unwrap();
    assert_eq!(snapshot.len(), 1);
    let (started_tx, started_rx) = sync_channel(0);
    let (finished_tx, finished_rx) = sync_channel(0);
    let appender = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        let result = append_handle.append(&second);
        finished_tx.send(result).unwrap();
    });
    started_rx.recv().unwrap();
    assert!(matches!(
        finished_rx.recv_timeout(Duration::from_millis(100)),
        Err(RecvTimeoutError::Timeout)
    ));

    snapshot_handle.truncate().unwrap();
    drop(spool_guard);
    finished_rx.recv().unwrap().unwrap();
    appender.join().unwrap();
    let remaining = snapshot_handle.replay().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].agent_id, "agent:legacy-after-snapshot");
}

#[test]
fn simultaneous_legacy_appends_from_two_handles_preserve_multiplicity() {
    use std::sync::{Arc, Barrier};

    let dir = fresh_tempdir();
    let journal_path = dir.path().join("legacy-two-handles.journal");
    let first_handle = DeferredAuditJournal::open(&journal_path).unwrap();
    let second_handle = DeferredAuditJournal::open(&journal_path).unwrap();
    let barrier = Arc::new(Barrier::new(3));
    let spawn_append = |handle: DeferredAuditJournal, agent_id: &'static str| {
        let barrier = Arc::clone(&barrier);
        std::thread::spawn(move || {
            let mut event =
                DeferredAuditEvent::from_refusal(agent_id, &refusal_action(), &refusal_decision())
                    .unwrap();
            event.occurrence_id = None;
            barrier.wait();
            handle.append(&event).unwrap();
        })
    };
    let first = spawn_append(first_handle, "agent:legacy-handle-one");
    let second = spawn_append(second_handle, "agent:legacy-handle-two");
    barrier.wait();
    first.join().unwrap();
    second.join().unwrap();

    let replay = DeferredAuditJournal::open(&journal_path)
        .unwrap()
        .replay()
        .unwrap();
    let agents: std::collections::HashSet<_> =
        replay.iter().map(|event| event.agent_id.as_str()).collect();
    assert_eq!(replay.len(), 2);
    assert_eq!(agents.len(), 2);
    assert!(agents.contains("agent:legacy-handle-one"));
    assert!(agents.contains("agent:legacy-handle-two"));
}

#[test]
fn journal_corrupt_complete_frame_fails_closed() {
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("corrupt.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let mut ev =
        DeferredAuditEvent::from_refusal("agent:a", &refusal_action(), &refusal_decision())
            .unwrap();
    ev.occurrence_id = None;
    journal.append(&ev).unwrap();
    drop(journal);
    let mut bytes = std::fs::read(&journal_path).unwrap();
    bytes[4] ^= 1;
    std::fs::write(&journal_path, bytes).unwrap();
    assert!(
        DeferredAuditJournal::open(&journal_path)
            .unwrap()
            .replay()
            .is_err()
    );
}

#[test]
fn journal_ignores_incomplete_staging_files() {
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("staging.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let ev =
        DeferredAuditEvent::from_refusal("agent:valid", &refusal_action(), &refusal_decision())
            .unwrap();
    journal.append(&ev).unwrap();
    let pending = journal
        .spool_dir
        .join(format!(".{}.pending", uuid::Uuid::new_v4()));
    let mut pending_file =
        create_new_private_file(&pending, "test deferred-audit staging frame").unwrap();
    pending_file.write_all(b"partial").unwrap();
    pending_file.sync_all().unwrap();
    drop(pending_file);
    drop(journal);
    let reopened = DeferredAuditJournal::open(&journal_path).unwrap();
    assert!(
        !pending.exists(),
        "torn staging is reclaimed under the spool lock"
    );
    assert_eq!(reopened.spool_usage.lock().unwrap().entries, 1);
    let replayed = reopened.replay().unwrap();
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].agent_id, "agent:valid");
}

#[test]
fn journal_reconciles_complete_pending_frame_on_open() {
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("pending-reconcile.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let event =
        DeferredAuditEvent::from_refusal("agent:pending", &refusal_action(), &refusal_decision())
            .unwrap();
    let pending = journal
        .spool_dir
        .join(format!(".{}.pending", uuid::Uuid::new_v4()));
    let mut pending_file =
        create_new_private_file(&pending, "test deferred-audit staging frame").unwrap();
    pending_file
        .write_all(&journal_frame(&event.canonical_bytes().unwrap()).unwrap())
        .unwrap();
    pending_file.sync_all().unwrap();
    drop(pending_file);
    drop(journal);
    let reopened = DeferredAuditJournal::open(&journal_path).unwrap();
    assert!(!pending.exists());
    assert_eq!(reopened.spool_usage.lock().unwrap().entries, 1);
    let replayed = reopened.replay().unwrap();
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].occurrence_id, event.occurrence_id);
}

#[test]
fn journal_reconciles_sequence_bearing_pending_frames_in_admission_order() {
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("pending-order.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let first = DeferredAuditEvent::from_refusal(
        "agent:published-first",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    journal.append(&first).unwrap();

    for (sequence, agent_id) in [(2_u64, "agent:pending-second"), (3, "agent:pending-third")] {
        let event =
            DeferredAuditEvent::from_refusal(agent_id, &refusal_action(), &refusal_decision())
                .unwrap();
        let pending = journal
            .spool_dir
            .join(format!(".{sequence:020}-{}.pending", uuid::Uuid::new_v4()));
        let mut pending_file =
            create_new_private_file(&pending, "test deferred-audit staging frame").unwrap();
        pending_file
            .write_all(&journal_frame(&event.canonical_bytes().unwrap()).unwrap())
            .unwrap();
        pending_file.sync_all().unwrap();
    }
    drop(journal);

    let replayed = DeferredAuditJournal::open(&journal_path)
        .unwrap()
        .replay()
        .unwrap();
    assert_eq!(
        replayed
            .iter()
            .map(|event| event.agent_id.as_str())
            .collect::<Vec<_>>(),
        [
            "agent:published-first",
            "agent:pending-second",
            "agent:pending-third"
        ]
    );
}

#[test]
fn journal_reclaims_abandoned_publication_probe_on_open() {
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("probe-reconcile.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let probe = journal
        .spool_dir
        .join(format!(".{}.probe", uuid::Uuid::new_v4()));
    create_new_private_file(&probe, "test deferred-audit publication probe")
        .unwrap()
        .sync_all()
        .unwrap();
    drop(journal);

    let reopened = DeferredAuditJournal::open(&journal_path).unwrap();
    assert!(!probe.exists());
    assert_eq!(reopened.spool_usage.lock().unwrap().entries, 0);
}

#[test]
fn journal_reclaims_oversized_sparse_pending_without_reading_it() {
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("oversized-pending.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let pending = journal.spool_dir.join(".oversized.pending");
    let file = create_new_private_file(&pending, "test deferred-audit staging frame").unwrap();
    file.set_len(JOURNAL_MAX_FRAME_BYTES + 1).unwrap();
    drop(file);
    drop(journal);

    let reopened = DeferredAuditJournal::open(&journal_path).unwrap();
    assert!(!pending.exists());
    assert_eq!(reopened.spool_usage.lock().unwrap().entries, 0);
}

#[test]
fn journal_bounds_existing_event_reads_for_append_and_acknowledge() {
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("oversized-event.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let event = DeferredAuditEvent::from_refusal(
        "agent:oversized-event",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    let event_path = journal.spool_path(event.occurrence_id.as_deref().unwrap(), 1);
    let file = create_new_private_file(&event_path, "test deferred-audit journal frame").unwrap();
    file.set_len(JOURNAL_MAX_FRAME_BYTES + 1).unwrap();
    drop(file);

    assert!(journal.append(&event).is_err());
    assert!(journal.acknowledge(&event).is_err());
}

#[cfg(unix)]
#[test]
fn journal_rejects_symlink_event_without_following_it() {
    use std::os::unix::fs::symlink;

    let dir = fresh_tempdir();
    let journal_path = dir.path().join("symlink-event.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let outside = dir.path().join("outside-frame");
    std::fs::write(&outside, b"outside").unwrap();
    let event_link = journal.spool_dir.join("hostile.event");
    symlink(&outside, &event_link).unwrap();
    drop(journal);

    assert!(DeferredAuditJournal::open(&journal_path).is_err());
    assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
}

#[cfg(unix)]
#[test]
fn journal_rejects_fifo_event_without_opening_it() {
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("fifo-event.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let event_fifo = journal.spool_dir.join("hostile.event");
    let status = super::spool_fs::test_os_helpers::make_fifo_for_test(&event_fifo);
    assert!(status.success());
    drop(journal);

    assert!(DeferredAuditJournal::open(&journal_path).is_err());
}

#[cfg(unix)]
#[test]
fn journal_spool_permissions_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("private.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let ev =
        DeferredAuditEvent::from_refusal("agent:private", &refusal_action(), &refusal_decision())
            .unwrap();
    journal.append(&ev).unwrap();
    assert_eq!(
        std::fs::metadata(&journal.spool_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        journal
            .file
            .lock()
            .unwrap()
            .metadata()
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        journal.spool_lock.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    let event_path = journal
        .find_spool_path(ev.occurrence_id.as_deref().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        std::fs::metadata(event_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[cfg(unix)]
#[test]
fn journal_spool_creation_is_private_with_permissive_umask() {
    use std::os::unix::fs::PermissionsExt as _;

    const ROLE_ENV: &str = "AI_MEMORY_TEST_PRIVATE_SPOOL_ROLE";
    const SPOOL_ENV: &str = "AI_MEMORY_TEST_PRIVATE_SPOOL_PATH";

    if std::env::var_os(ROLE_ENV).is_some() {
        use std::os::unix::fs::MetadataExt as _;

        let spool = PathBuf::from(std::env::var_os(SPOOL_ENV).unwrap());
        // Permissive umask so the test verifies spool creation forces 0o700.
        let previous = super::spool_fs::set_umask_for_test(0);
        let (created, _directory, _ancestor_guards) = create_or_validate_spool_dir(&spool).unwrap();
        // Restore the prior umask after spool creation.
        super::spool_fs::set_umask_for_test(previous);
        assert!(created);
        let metadata = std::fs::metadata(spool).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        // Confirm the created spool directory is owned by the current effective UID.
        assert_eq!(metadata.uid(), super::spool_fs::current_euid_for_test());
        return;
    }

    let sandbox = crate::test_support::TestSandbox::new();
    let spool = sandbox.work().join("atomic-private-spool");
    const SPOOL_TEST: &str = "governance::deferred_audit::journal_tests::journal_spool_creation_is_private_with_permissive_umask";
    let output = crate::test_support::SandboxedTestChild::new(
        "governance::deferred_audit::spool_umask_child",
        &sandbox,
    )
    .args(["--exact", SPOOL_TEST, "--nocapture"])
    .env(ROLE_ENV, "child")
    .env(SPOOL_ENV, &spool)
    .run_bounded(crate::test_support::TEST_CHILD_TIMEOUT, SPOOL_TEST)
    .unwrap();
    assert!(
        output.status.success(),
        "spool umask child failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::metadata(spool).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[cfg(unix)]
#[test]
fn journal_rejects_preexisting_nonprivate_spool_without_repairing_it() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = fresh_tempdir();
    let spool = dir.path().join("preexisting-broad-spool");
    std::fs::create_dir(&spool).unwrap();
    std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(0o777)).unwrap();

    assert!(create_or_validate_spool_dir(&spool).is_err());
    assert_eq!(
        std::fs::metadata(spool).unwrap().permissions().mode() & 0o777,
        0o777,
        "an exposed legacy spool must fail closed, not be repaired and trusted"
    );
}

#[cfg(unix)]
#[test]
fn journal_rejects_spool_beneath_untrusted_world_writable_ancestor() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = fresh_tempdir();
    let exposed_parent = dir.path().join("exposed-parent");
    std::fs::create_dir(&exposed_parent).unwrap();
    std::fs::set_permissions(&exposed_parent, std::fs::Permissions::from_mode(0o777)).unwrap();
    let journal_path = exposed_parent.join("audit.journal");

    assert!(DeferredAuditJournal::open(&journal_path).is_err());
    assert!(
        !journal_spool_dir(&journal_path).exists(),
        "the spool must not be created beneath a rename-capable ancestor"
    );

    std::fs::set_permissions(&exposed_parent, std::fs::Permissions::from_mode(0o700)).unwrap();
}
