// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::support_tests::*;
use super::*;

/// #4443 — an extended ACL a cell adds, removed again (`chmod -N`) when the
/// guard drops: at the end of the cell, on a panic, and BEFORE the cell's
/// `TempDir` (declared earlier, so dropped later). An `everyone deny delete`
/// entry left in place made the tempdir undeletable: `TempDir`'s drop
/// ignores the error, so every macOS run leaked one directory that a plain
/// `rm -rf` could not remove.
#[cfg(target_os = "macos")]
struct AclGuard(PathBuf);

#[cfg(target_os = "macos")]
impl Drop for AclGuard {
    fn drop(&mut self) {
        let _ = super::spool_fs::test_os_helpers::run_chmod_for_test(&["-N"], &self.0);
    }
}

/// Add one extended ACL entry to `path` (asserting `chmod +a` succeeded)
/// and return the guard that removes it.
#[cfg(target_os = "macos")]
fn add_acl(path: &Path, entry: &str) -> AclGuard {
    let status = super::spool_fs::test_os_helpers::run_chmod_for_test(&["+a", entry], path)
        .expect("run chmod +a");
    assert!(status.success(), "chmod +a {entry:?} {}", path.display());
    AclGuard(path.to_path_buf())
}

#[cfg(target_os = "macos")]
#[test]
fn journal_macos_rejects_extended_acl_ancestor_despite_private_mode() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = fresh_tempdir();
    let exposed_parent = dir.path().join("extended-acl-parent");
    std::fs::create_dir(&exposed_parent).unwrap();
    std::fs::set_permissions(&exposed_parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let _acl = add_acl(&exposed_parent, "everyone allow add_file,delete_child");
    let journal_path = exposed_parent.join("audit.journal");

    let error = DeferredAuditJournal::open(&journal_path)
        .err()
        .expect("extended ACL ancestor must fail closed");
    assert!(
        error
            .chain()
            .any(|cause| cause.to_string().contains("authority-granting entry"))
    );
    assert!(!journal_spool_dir(&journal_path).exists());
}

#[cfg(target_os = "macos")]
#[test]
fn journal_macos_accepts_deny_only_extended_acl_ancestor() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = fresh_tempdir();
    let protected_parent = dir.path().join("deny-only-acl-parent");
    std::fs::create_dir(&protected_parent).unwrap();
    std::fs::set_permissions(&protected_parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let _acl = add_acl(&protected_parent, "everyone deny delete");

    let journal_path = protected_parent.join("audit.journal");
    let journal = DeferredAuditJournal::open(&journal_path)
        .expect("a deny-only ancestor ACL cannot grant rename authority");
    assert!(journal_path.exists());
    assert!(journal.spool_dir.exists());
    // #4443 — once the guard drops, the tempdir is removable again.
    drop(journal);
    drop(_acl);
    dir.close()
        .expect("the tempdir is removable after the ACL guard drops (#4443)");
}

#[cfg(target_os = "macos")]
#[test]
fn journal_macos_rejects_extended_acl_on_existing_journal_without_repair() {
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("extended-acl.journal");
    drop(DeferredAuditJournal::open(&journal_path).unwrap());
    let _acl = add_acl(&journal_path, "everyone allow write,delete");

    let error = DeferredAuditJournal::open(&journal_path)
        .err()
        .expect("extended ACL journal must fail closed");
    assert!(
        error
            .chain()
            .any(|cause| cause.to_string().contains("nontrivial macOS extended ACL"))
    );
    assert!(journal_path.exists(), "untrusted journal must be preserved");
}

#[cfg(target_os = "macos")]
#[test]
fn journal_macos_rejects_extended_acl_on_existing_spool_without_mutation() {
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("extended-spool.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let spool_dir = journal.spool_dir.clone();
    let sentinel = spool_dir.join("preserve.pending");
    drop(journal);
    std::fs::write(&sentinel, b"untrusted evidence").unwrap();
    let _acl = add_acl(&spool_dir, "everyone allow add_file,delete_child");

    let error = DeferredAuditJournal::open(&journal_path)
        .err()
        .expect("extended ACL spool directory must fail closed");
    assert!(
        error
            .chain()
            .any(|cause| cause.to_string().contains("nontrivial macOS extended ACL"))
    );
    assert!(spool_dir.exists(), "untrusted spool must be preserved");
    assert_eq!(
        std::fs::read(&sentinel).unwrap(),
        b"untrusted evidence",
        "untrusted spool contents must not be repaired or deleted"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn journal_macos_rejects_extended_acl_pending_frame_without_deleting_it() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = fresh_tempdir();
    let journal_path = dir.path().join("extended-pending.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let pending = journal.spool_dir.join("planted.pending");
    drop(journal);
    std::fs::write(&pending, b"torn").unwrap();
    std::fs::set_permissions(&pending, std::fs::Permissions::from_mode(0o600)).unwrap();
    let _acl = add_acl(&pending, "everyone allow write,delete");

    let error = DeferredAuditJournal::open(&journal_path)
        .err()
        .expect("extended ACL pending frame must fail closed");
    assert!(
        error
            .chain()
            .any(|cause| cause.to_string().contains("nontrivial macOS extended ACL"))
    );
    assert!(
        pending.exists(),
        "untrusted pending frame must be preserved"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn journal_macos_rejects_extended_acl_probe_without_deleting_it() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = fresh_tempdir();
    let journal_path = dir.path().join("extended-probe.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let probe = journal
        .spool_dir
        .join(format!(".{}.probe", uuid::Uuid::new_v4()));
    drop(journal);
    std::fs::write(&probe, []).unwrap();
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o600)).unwrap();
    let _acl = add_acl(&probe, "everyone allow write,delete");

    let error = DeferredAuditJournal::open(&journal_path)
        .err()
        .expect("extended ACL probe must fail closed");
    assert!(
        error
            .chain()
            .any(|cause| cause.to_string().contains("nontrivial macOS extended ACL"))
    );
    assert!(probe.exists(), "untrusted probe must be preserved");
}

#[cfg(unix)]
#[test]
fn spool_ancestor_permission_policy_rejects_rename_capable_foreign_owners() {
    let daemon_uid = 1_000;

    assert!(!spool_ancestor_permissions_trusted(
        2_000, 0o755, daemon_uid
    ));
    assert!(!spool_ancestor_permissions_trusted(
        2_000, 0o555, daemon_uid
    ));
    assert!(spool_ancestor_permissions_trusted(
        daemon_uid, 0o755, daemon_uid
    ));
    assert!(!spool_ancestor_permissions_trusted(
        daemon_uid, 0o775, daemon_uid
    ));
    assert!(!spool_ancestor_permissions_trusted(
        daemon_uid, 0o770, daemon_uid
    ));
    assert!(spool_ancestor_permissions_trusted(0, 0o1777, daemon_uid));
    assert!(spool_ancestor_permissions_trusted(
        daemon_uid, 0o1770, daemon_uid
    ));
    assert!(!spool_ancestor_permissions_trusted(0, 0o777, daemon_uid));
}

#[cfg(unix)]
#[test]
fn journal_rejects_group_writable_primary_gid_ancestor() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = fresh_tempdir();
    let group_writable = dir.path().join("primary-group-writable");
    std::fs::create_dir(&group_writable).unwrap();
    std::fs::set_permissions(&group_writable, std::fs::Permissions::from_mode(0o770)).unwrap();
    let journal_path = group_writable.join("audit.journal");

    let error = DeferredAuditJournal::open(&journal_path)
        .err()
        .expect("primary-group-writable ancestor must fail closed");
    assert!(
        error
            .chain()
            .any(|cause| cause.to_string().contains("permits untrusted rename"))
    );
    assert!(
        !journal_spool_dir(&journal_path).exists(),
        "the spool must not be created beneath a group-writable ancestor"
    );
}

#[cfg(unix)]
#[test]
fn journal_rejects_symlink_ancestor_inside_sticky_directory() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let dir = fresh_tempdir();
    let sticky = dir.path().join("sticky-parent");
    let target = dir.path().join("symlink-target");
    std::fs::create_dir(&sticky).unwrap();
    std::fs::set_permissions(&sticky, std::fs::Permissions::from_mode(0o1777)).unwrap();
    std::fs::create_dir(&target).unwrap();
    let link = sticky.join("replaceable-link");
    symlink(&target, &link).unwrap();
    let journal_path = link.join("audit.journal");

    let error = DeferredAuditJournal::open(&journal_path)
        .err()
        .expect("a lexical symlink ancestor must fail closed");
    assert!(
        error
            .chain()
            .any(|cause| cause.to_string().contains("ancestor is a symlink"))
    );
    assert!(
        !journal_spool_dir(&target.join("audit.journal")).exists(),
        "validation must fail before creating a spool through the symlink"
    );
}

#[cfg(unix)]
#[test]
fn recovery_rejects_nonprivate_legacy_journal_without_import_or_repair() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = fresh_tempdir();
    let db_path = dir.path().join("nonprivate-legacy.db");
    let _ = crate::db::open(&db_path).expect("init db");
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
    let conn = crate::db::open(&db_path).unwrap();
    let imported: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            rusqlite::params![GOVERNANCE_REFUSAL_EVENT_TYPE, planted.agent_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(imported, 0);
}

#[test]
fn journal_quota_refuses_unjournaled_queue_delivery() {
    let dir = fresh_tempdir();
    let journal = Arc::new(DeferredAuditJournal::open(dir.path().join("quota.journal")).unwrap());
    // Populate the filesystem itself because admission deliberately rescans
    // under the OS lock instead of trusting the process-local cache.
    let quota_filler = journal.spool_dir.join(format!("{}.event", "0".repeat(64)));
    let filler =
        create_new_private_file(&quota_filler, "test deferred-audit journal frame").unwrap();
    filler.set_len(JOURNAL_SPOOL_MAX_BYTES).unwrap();
    filler.sync_all().unwrap();
    journal.sync_spool_dir().unwrap();
    let (queue, mut receiver) = DeferredAuditQueue::new_with_journal(Some(Arc::clone(&journal)));
    assert!(!queue.submit_refusal("agent:quota", &refusal_action(), &refusal_decision()));
    assert!(receiver.try_recv().is_err());
    assert_eq!(queue.metrics().send_failure_count(), 1);
    assert!(
        journal
            .spool_dir
            .join(format!("{JOURNAL_OVERFLOW_PREFIX}000"))
            .exists()
    );
}

#[test]
fn journal_handles_rescan_authoritative_usage_under_os_lock() {
    let dir = fresh_tempdir();
    let path = dir.path().join("multi-handle.journal");
    let first_handle = DeferredAuditJournal::open(&path).unwrap();
    let second_handle = DeferredAuditJournal::open(&path).unwrap();
    let first =
        DeferredAuditEvent::from_refusal("agent:first", &refusal_action(), &refusal_decision())
            .unwrap();
    let second =
        DeferredAuditEvent::from_refusal("agent:second", &refusal_action(), &refusal_decision())
            .unwrap();
    first_handle.append(&first).unwrap();
    second_handle.append(&second).unwrap();
    assert_eq!(second_handle.spool_usage.lock().unwrap().entries, 2);
    first_handle.acknowledge(&first).unwrap();
    assert_eq!(first_handle.spool_usage.lock().unwrap().entries, 1);
}

#[test]
fn journal_cross_process_lock_prevents_simultaneous_quota_overshoot() {
    const ROLE_ENV: &str = "AI_MEMORY_TEST_SPOOL_LOCK_ROLE";
    const JOURNAL_ENV: &str = "AI_MEMORY_TEST_SPOOL_LOCK_JOURNAL";
    const READY_ENV: &str = "AI_MEMORY_TEST_SPOOL_LOCK_READY";
    const START_ENV: &str = "AI_MEMORY_TEST_SPOOL_LOCK_START";
    const RESULT_ENV: &str = "AI_MEMORY_TEST_SPOOL_LOCK_RESULT";

    if let Ok(role) = std::env::var(ROLE_ENV) {
        let journal_path = PathBuf::from(std::env::var_os(JOURNAL_ENV).unwrap());
        let ready_path = PathBuf::from(std::env::var_os(READY_ENV).unwrap());
        let start_path = PathBuf::from(std::env::var_os(START_ENV).unwrap());
        let result_path = PathBuf::from(std::env::var_os(RESULT_ENV).unwrap());
        let journal = DeferredAuditJournal::open(journal_path).unwrap();
        std::fs::write(&ready_path, b"ready").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !start_path.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "start barrier timeout"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let mut event = DeferredAuditEvent::from_refusal(
            &format!("agent:quota-race-{role}"),
            &refusal_action(),
            &refusal_decision(),
        )
        .unwrap();
        event.timestamp = "2026-07-20T00:00:00.123456789Z".parse().unwrap();
        let result = if journal.append(&event).is_ok() {
            b"ok".as_slice()
        } else {
            b"full".as_slice()
        };
        std::fs::write(result_path, result).unwrap();
        return;
    }

    let sandbox = crate::test_support::TestSandbox::new();
    let dir = sandbox.work();
    let journal_path = dir.join("cross-process-quota.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let mut sample = DeferredAuditEvent::from_refusal(
        "agent:quota-race-a",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();
    sample.timestamp = "2026-07-20T00:00:00.123456789Z".parse().unwrap();
    let sample_len = u64::try_from(
        journal_frame(&sample.canonical_bytes().unwrap())
            .unwrap()
            .len(),
    )
    .unwrap();
    let mut remaining = JOURNAL_SPOOL_MAX_BYTES - sample_len;
    let mut index = 0_u32;
    while remaining > 0 {
        let chunk = remaining.min(JOURNAL_MAX_FRAME_BYTES);
        let filler = create_new_private_file(
            &journal.spool_dir.join(format!("{index:064x}.event")),
            "test deferred-audit journal frame",
        )
        .unwrap();
        filler.set_len(chunk).unwrap();
        remaining -= chunk;
        index += 1;
    }
    journal.sync_spool_dir().unwrap();
    drop(journal);

    let start_path = dir.join("start");
    // Both children share the one sandbox the journal lives in; each
    // handle borrows it, so it outlives them (#10176).
    let mut children = Vec::new();
    let mut result_paths = Vec::new();
    for role in ["a", "b"] {
        let ready_path = dir.join(format!("ready-{role}"));
        let result_path = dir.join(format!("result-{role}"));
        let child = crate::test_support::SandboxedTestChild::new(
                "governance::deferred_audit::quota_overshoot_child",
                &sandbox,
            )
            .args([
                "--exact",
                "governance::deferred_audit::spool_tests::journal_cross_process_lock_prevents_simultaneous_quota_overshoot",
                "--nocapture",
            ])
            .env(ROLE_ENV, role)
            .env(JOURNAL_ENV, &journal_path)
            .env(READY_ENV, &ready_path)
            .env(START_ENV, &start_path)
            .env(RESULT_ENV, &result_path)
            .spawn()
            .unwrap();
        children.push((child, ready_path));
        result_paths.push(result_path);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while children.iter().any(|(_, ready)| !ready.exists()) {
        assert!(
            std::time::Instant::now() < deadline,
            "ready barrier timeout"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let blocker = DeferredAuditJournal::open(&journal_path).unwrap();
    fs2::FileExt::lock_exclusive(&blocker.spool_lock).unwrap();
    std::fs::write(&start_path, b"start").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(250));
    assert!(
        result_paths.iter().all(|result| !result.exists()),
        "admission must remain blocked while another process holds the spool lock"
    );
    fs2::FileExt::unlock(&blocker.spool_lock).unwrap();
    for (child, _) in children {
        assert!(super::spool_fs::wait_for_test_child(child, "spool-lock admission").success());
    }
    let admitted = result_paths
        .iter()
        .filter(|path| std::fs::read(path).unwrap() == b"ok")
        .count();
    assert_eq!(admitted, 1);
    let final_usage = scan_spool_usage(&journal_spool_dir(&journal_path)).unwrap();
    assert!(final_usage.bytes <= JOURNAL_SPOOL_MAX_BYTES);
}

#[test]
fn journal_rejects_replaced_lock_identity() {
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("replaced-lock.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let displaced = journal.spool_dir.join(".lock.displaced");
    std::fs::rename(&journal.lock_path, &displaced).unwrap();
    let replacement =
        create_new_private_file(&journal.lock_path, "test replacement spool lock").unwrap();
    fs2::FileExt::lock_exclusive(&replacement).unwrap();
    let event = DeferredAuditEvent::from_refusal(
        "agent:replaced-lock",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();

    assert!(journal.append(&event).is_err());
}

#[cfg(unix)]
#[test]
fn journal_rejects_replaced_spool_directory_identity() {
    let dir = fresh_tempdir();
    let journal_path = dir.path().join("replaced-spool.journal");
    let journal = DeferredAuditJournal::open(&journal_path).unwrap();
    let displaced = dir.path().join("displaced-spool");
    std::fs::rename(&journal.spool_dir, &displaced).unwrap();
    std::fs::create_dir(&journal.spool_dir).unwrap();
    std::fs::hard_link(displaced.join(".lock"), journal.spool_dir.join(".lock")).unwrap();
    let event = DeferredAuditEvent::from_refusal(
        "agent:replaced-spool",
        &refusal_action(),
        &refusal_decision(),
    )
    .unwrap();

    assert!(journal.append(&event).is_err());
}
