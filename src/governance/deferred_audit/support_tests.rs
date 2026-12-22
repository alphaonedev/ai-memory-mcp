// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
pub(super) use std::sync::Mutex;

pub(super) fn refusal_action() -> AgentAction {
    AgentAction::Custom {
        custom_kind: "memory_write".to_string(),
        payload: serde_json::json!({"namespace": "secrets/api"}),
    }
}

pub(super) fn refusal_decision() -> Decision {
    Decision::Refuse {
        rule_id: "R001".to_string(),
        reason: "no writes to secrets/*".to_string(),
    }
}

pub(super) fn escalation_decision() -> Decision {
    Decision::Escalate {
        rule_id: "E001".to_string(),
        reason: "operator approval required".to_string(),
    }
}

#[derive(Clone, Default)]
/// Mock sink: stores every received event in an owned Vec for
/// post-condition assertions; optionally panics on the Nth
/// event to drive supervisor-recovery tests.
pub(super) struct MockSink {
    // Recorded events, behind a mutex so the test can read while
    // the drainer writes.
    pub(super) recorded: Arc<Mutex<Vec<DeferredAuditEvent>>>,
    // Optional: panic on the Nth append (zero-indexed).
    pub(super) panic_on: Option<usize>,
    // Optional: error on the Nth append (zero-indexed).
    pub(super) error_on: Option<usize>,
    // Counter (shared across clones for supervisor-restart
    // counting).
    pub(super) call_count: Arc<AtomicU64>,
}

impl DeferredAuditSink for MockSink {
    fn append(&mut self, event: &DeferredAuditEvent) -> Result<AppendOutcome> {
        let prior = self.call_count.fetch_add(1, Ordering::SeqCst) as usize;
        if Some(prior) == self.panic_on {
            panic!("mock sink: configured panic at call {prior}");
        }
        if Some(prior) == self.error_on {
            return Err(anyhow::anyhow!(
                "mock sink: configured error at call {prior}"
            ));
        }
        self.recorded.lock().unwrap().push(event.clone());
        Ok(AppendOutcome::Appended)
    }
}

#[derive(Clone, Copy)]
pub(super) struct AlwaysPanicSink;

impl DeferredAuditSink for AlwaysPanicSink {
    fn append(&mut self, _event: &DeferredAuditEvent) -> Result<AppendOutcome> {
        panic!("always-panic sink")
    }
}

#[derive(Clone)]
pub(super) struct BlockingSink {
    pub(super) entered: Arc<std::sync::atomic::AtomicBool>,
    pub(super) release: Arc<(Mutex<bool>, std::sync::Condvar)>,
}

impl DeferredAuditSink for BlockingSink {
    fn append(&mut self, _event: &DeferredAuditEvent) -> Result<AppendOutcome> {
        self.entered.store(true, Ordering::SeqCst);
        let (lock, condition) = &*self.release;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = condition.wait(released).unwrap();
        }
        Ok(AppendOutcome::Appended)
    }
}

#[derive(Clone)]
pub(super) struct AlwaysErrorSink {
    pub(super) attempts: Arc<Mutex<Vec<String>>>,
}

impl DeferredAuditSink for AlwaysErrorSink {
    fn append(&mut self, event: &DeferredAuditEvent) -> Result<AppendOutcome> {
        self.attempts.lock().unwrap().push(event.agent_id.clone());
        anyhow::bail!("always-error sink")
    }
}

pub(super) struct PanicAfterCommitSqliteSink {
    pub(super) inner: SqliteSignedEventsSink,
    pub(super) calls: Arc<AtomicU64>,
}

pub(super) struct PanicBeforeCommitSqliteSink {
    pub(super) inner: SqliteSignedEventsSink,
    pub(super) calls: Arc<AtomicU64>,
}

impl DeferredAuditSink for PanicBeforeCommitSqliteSink {
    fn append(&mut self, event: &DeferredAuditEvent) -> Result<AppendOutcome> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            panic!("injected panic before SQLite commit");
        }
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
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            panic!("injected panic after durable SQLite commit");
        }
        Ok(outcome)
    }

    fn append_retry(&mut self, event: &DeferredAuditEvent) -> Result<AppendOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.append_retry(event)
    }
}

/// #7281 (TEST-01): the first ancestor of `start` (itself included) that the
/// production spool guard would reject, with its mode. Uses
/// `spool_ancestor_permissions_trusted`, the production predicate, so the
/// fixture and the guard cannot drift apart.
#[cfg(unix)]
pub(super) fn first_untrusted_ancestor(start: &Path) -> Option<(PathBuf, u32)> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    // Read the current effective UID via the safe test helper.
    let effective_uid = super::spool_fs::current_euid_for_test();
    start.ancestors().find_map(|ancestor| {
        let metadata = std::fs::metadata(ancestor).ok()?;
        let mode = metadata.permissions().mode();
        (!spool_ancestor_permissions_trusted(metadata.uid(), mode, effective_uid))
            .then(|| (ancestor.to_path_buf(), mode))
    })
}

/// Octal mask kept when reporting a mode (permission and sticky bits).
#[cfg(unix)]
pub(super) const REPORTED_MODE_MASK: u32 = 0o7777;

/// #7281: the checkout itself is an ancestor of every fixture spool and
/// the production guard (correctly) rejects a group- or world-writable
/// one, which used to surface as dozens of opaque `unwrap` failures.
/// Fail once, naming the path, its mode and the fix.
#[cfg(unix)]
pub(super) fn assert_checkout_ancestors_trusted() {
    let manifest = std::fs::canonicalize(crate::workspace_paths::workspace_root())
        .expect("resolve the checkout root");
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

/// #7281 - a group-writable ancestor is reported, a private one is not.
#[cfg(unix)]
#[test]
fn untrusted_checkout_ancestor_is_named_with_its_mode_7281() {
    use std::os::unix::fs::PermissionsExt as _;
    const GROUP_WRITABLE: u32 = 0o775;
    const PRIVATE: u32 = 0o700;
    let dir = fresh_tempdir();
    let loose = dir.path().join("loose");
    let child = loose.join("child");
    std::fs::create_dir_all(&child).expect("create nested dirs");
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(GROUP_WRITABLE))
        .expect("loosen");
    let (path, mode) = first_untrusted_ancestor(&child).expect("loose ancestor reported");
    assert_eq!(path, loose);
    assert_eq!(mode & REPORTED_MODE_MASK, GROUP_WRITABLE);
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(PRIVATE)).expect("tighten");
    assert!(
        first_untrusted_ancestor(&child).is_none_or(|(p, _)| p != loose && p != child),
        "a private ancestor must not be reported"
    );
}

pub(super) fn fresh_tempdir() -> tempfile::TempDir {
    #[cfg(unix)]
    assert_checkout_ancestors_trusted();
    let runs = crate::workspace_paths::workspace_local_runs();
    let scratch = runs.join("test-tmp");
    std::fs::create_dir_all(&scratch).expect("create repository-owned test scratch");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // #7241 (G4): the spool ancestor check rejects a group-writable
        // ancestor, and `.local-runs` is created by the fixtures (mode
        // 0775 under umask 002), so the fixture owns and secures it too.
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

pub(super) fn signed_refusal_for_test(event: &DeferredAuditEvent) -> SignedEvent {
    SignedEvent {
        id: event.occurrence_id.clone().unwrap(),
        agent_id: event.agent_id.clone(),
        event_type: GOVERNANCE_REFUSAL_EVENT_TYPE.to_string(),
        payload_hash: payload_hash(&event.canonical_bytes().unwrap()),
        attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
        timestamp: event.timestamp.to_rfc3339(),
        ..SignedEvent::default()
    }
}

pub(super) fn wait_for_test_path(path: &Path) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !path.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "marker timeout: {path:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
