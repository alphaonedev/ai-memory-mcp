// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(any(test, feature = "test-support"))]

#![allow(dead_code)]
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use crate::models::Tier;
use crate::runtime_context::RuntimeContext;

use super::sink::{AuditSink, SinkInner};
use super::*;

mod chain_and_emit_tests;
mod verify_and_config_tests;

/// Test-only helper: install an in-memory sink that captures every
/// emitted line into the supplied `Arc<Mutex<Vec<u8>>>`. Bypasses the
/// filesystem entirely so tests run in any sandbox.
pub fn init_for_test(buf: std::sync::Arc<Mutex<Vec<u8>>>) {
    struct VecWriter(std::sync::Arc<Mutex<Vec<u8>>>);
    impl Write for VecWriter {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("test sink poisoned")
                .extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    init_for_test_with_writer(Box::new(VecWriter(buf)));
}

/// Test-only: install an in-memory sink over an arbitrary writer (#3975
/// drives a writer that fails like a full disk).
pub fn init_for_test_with_writer(writer: Box<dyn Write + Send>) {
    let sink = AuditSink {
        inner: Mutex::new(SinkInner {
            writer,
            last_hash: CHAIN_HEAD_PREV_HASH.to_string(),
            path: None,
            seq_mark: None,
            trail: None,
            torn: None,
        }),
        redact_content: true,
    };
    let audit = &RuntimeContext::global().audit;
    audit.sequence.store(0, Ordering::SeqCst);
    if let Ok(mut guard) = audit.sink.write() {
        *guard = Some(std::sync::Arc::new(sink));
    }
}

/// #4021 test helper: produce a flat audit trail with ONE real lost event.
/// Events 1 and 2 are written, event 3 hits a failing write (its sequence is
/// consumed, the chain head does not move), and event 4 is written. The trail
/// therefore verifies its hash chain cleanly and carries exactly the gap 3-3,
/// through the same mechanism a full disk produces. Takes the sink lock.
pub fn gapped_trail_for_test() -> Vec<u8> {
    use std::sync::atomic::AtomicBool;
    struct Toggle {
        buf: std::sync::Arc<Mutex<Vec<u8>>>,
        fail: std::sync::Arc<AtomicBool>,
    }
    impl Write for Toggle {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(std::io::Error::from_raw_os_error(28)); // ENOSPC
            }
            self.buf
                .lock()
                .expect("test buffer")
                .extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let _g = sink_test_lock();
    let buf = std::sync::Arc::new(Mutex::new(Vec::new()));
    let fail = std::sync::Arc::new(AtomicBool::new(false));
    init_for_test_with_writer(Box::new(Toggle {
        buf: std::sync::Arc::clone(&buf),
        fail: std::sync::Arc::clone(&fail),
    }));
    let one = || {
        emit(EventBuilder::new(
            AuditAction::Store,
            actor("ai:gap-4021", "explicit", None),
            target_memory("m", "ns", None, None, None),
        ));
    };
    one();
    one();
    fail.store(true, Ordering::SeqCst);
    one();
    fail.store(false, Ordering::SeqCst);
    one();
    shutdown_for_test();
    buf.lock().expect("test buffer").clone()
}

/// Test-only helper to remove the active sink so subsequent emissions
/// no-op.
pub fn shutdown_for_test() {
    let audit = &RuntimeContext::global().audit;
    if let Ok(mut guard) = audit.sink.write() {
        *guard = None;
    }
    audit.sequence.store(0, Ordering::SeqCst);
}

/// Serialize tests that mutate the process-wide audit sink so
/// concurrent test runners don't stomp on each other. Tests that
/// touch the live SINK should hold this lock for their duration.
pub(super) fn sample_event(seq: u64, prev: &str) -> AuditEvent {
    let mut ev = AuditEvent {
        schema_version: SCHEMA_VERSION,
        timestamp: "2026-04-30T00:00:00+00:00".to_string(),
        sequence: seq,
        actor: actor("ai:test@host:pid-1", "host_fallback", None),
        action: AuditAction::Store,
        target: target_memory(
            format!("mem-{seq}"),
            "ns-x",
            Some("title".to_string()),
            Some(Tier::Mid.as_str().to_string()),
            None,
        ),
        outcome: AuditOutcome::Allow,
        auth: None,
        session_id: None,
        request_id: None,
        error: None,
        prev_hash: prev.to_string(),
        self_hash: String::new(),
    };
    ev.self_hash = compute_self_hash(&ev);
    ev
}

pub(super) fn sink_lock() -> std::sync::MutexGuard<'static, ()> {
    super::sink_test_lock()
}

/// #3975: a writer that behaves like a disk that fills after `budget`
/// bytes (`ENOSPC` on write), and optionally fails every flush.
pub(super) struct FillingDisk {
    pub(super) budget: usize,
    pub(super) fail_flush: bool,
}

impl std::io::Write for FillingDisk {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.len() > self.budget {
            return Err(std::io::Error::from_raw_os_error(28)); // ENOSPC
        }
        self.budget -= data.len();
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if self.fail_flush {
            Err(std::io::Error::other("flush failed"))
        } else {
            Ok(())
        }
    }
}

pub(super) fn emit_one() {
    super::emit(EventBuilder::new(
        AuditAction::Store,
        actor("a", "explicit", None),
        target_memory("m", "ns", None, None, None),
    ));
}

// ---------------------------------------------------------------------------
// Coverage top-up (#10779 / cov-topup-i): audit.rs + audit/sink.rs edge paths
// ---------------------------------------------------------------------------

struct SeamReset;
impl Drop for SeamReset {
    fn drop(&mut self) {
        REFUSE_TRUNCATION_FOR_TEST.store(false, Ordering::SeqCst);
        REFUSE_MARK_WRITE_FOR_TEST.store(false, Ordering::SeqCst);
        REFUSE_WRITE_AHEAD_FOR_TEST.store(false, Ordering::SeqCst);
    }
}

#[test]
fn cov_i_seq_mark_read_open_advance_record_and_errors() {
    let _guard = sink_test_lock();
    let _reset = SeamReset;
    let dir = tempfile::TempDir::new().expect("tempdir");

    // Path without filename falls back to audit.log.seq.
    let root_mark = seq_mark_path(Path::new("/"));
    assert_eq!(root_mark, PathBuf::from("/audit.log.seq"));

    // Missing mark -> Ok(None).
    let missing = dir.path().join("missing.log.seq");
    assert_eq!(read_seq_mark(&missing).expect("missing ok"), None);

    // Directory path -> non-NotFound I/O error.
    let subdir = dir.path().join("dir.seq");
    std::fs::create_dir_all(&subdir).expect("mkdir");
    assert!(read_seq_mark(&subdir).is_err());

    // Corrupt non-numeric mark -> Err.
    let corrupt = dir.path().join("corrupt.log.seq");
    std::fs::write(&corrupt, "not-a-number\n").expect("write corrupt");
    assert!(read_seq_mark(&corrupt).is_err());

    // Out-of-range mark -> Err.
    let huge = dir.path().join("huge.log.seq");
    std::fs::write(&huge, format!("{}\n", MAX_AUDIT_SEQUENCE + 1)).expect("write huge");
    assert!(read_seq_mark(&huge).is_err());

    // Non-fixed-width existing mark is recreated in fixed-width form.
    let short = dir.path().join("short.log.seq");
    std::fs::write(&short, "5\n").expect("write short");
    let mut mark = open_seq_mark(&short, Some(5), 7).expect("recreate mark");
    assert_eq!(read_seq_mark(&short).expect("read recreated"), Some(7));

    // Fixed-width existing mark opened with same value (no overwrite) and higher value (overwrite).
    drop(mark);
    mark = open_seq_mark(&short, Some(7), 7).expect("open same");
    mark.advance(7).expect("advance <= recorded is noop");
    mark.record(7).expect("record <= synced is noop");
    drop(mark);

    let mut mark2 = open_seq_mark(&short, Some(7), 12).expect("open overwrite");
    assert_eq!(read_seq_mark(&short).expect("read overwritten"), Some(12));

    // Write-ahead and durable-mark refusal seams.
    REFUSE_WRITE_AHEAD_FOR_TEST.store(true, Ordering::SeqCst);
    assert!(mark2.advance(15).is_err());
    REFUSE_WRITE_AHEAD_FOR_TEST.store(false, Ordering::SeqCst);

    REFUSE_MARK_WRITE_FOR_TEST.store(true, Ordering::SeqCst);
    assert!(mark2.record(15).is_err());
    REFUSE_MARK_WRITE_FOR_TEST.store(false, Ordering::SeqCst);
}

#[test]
fn cov_i_init_from_config_validation_and_helpers() {
    let _guard = sink_test_lock();
    let dir = tempfile::TempDir::new().expect("tempdir");

    // Disabled config clears sink.
    let off = crate::config::AuditConfig {
        enabled: Some(false),
        ..Default::default()
    };
    init_from_config(&off).expect("disabled ok");
    assert!(!is_enabled());
    assert_eq!(audit_trail_status().state, AuditTrailState::NotActive);

    // Mismatched schema_version fails closed.
    let bad_ver = crate::config::AuditConfig {
        enabled: Some(true),
        schema_version: Some(SCHEMA_VERSION + 99),
        ..Default::default()
    };
    let err = init_from_config(&bad_ver).expect_err("bad schema_version");
    assert!(boot_refusal_message(&err).contains("[audit]"));
    assert!(boot_refusal_message(&err).contains("doctor"));

    // Explicit hash_chain = false fails closed.
    let no_chain = crate::config::AuditConfig {
        enabled: Some(true),
        hash_chain: Some(false),
        ..Default::default()
    };
    assert!(init_from_config(&no_chain).is_err());

    // Valid config with attestation cadence triggers reserved-once WARN and activates sink.
    let log_file = dir.path().join("custom.audit");
    let valid = crate::config::AuditConfig {
        enabled: Some(true),
        path: Some(log_file.to_string_lossy().into_owned()),
        attestation_cadence_minutes: Some(5),
        append_only: Some(false),
        ..Default::default()
    };
    init_from_config(&valid).expect("valid config ok");
    assert!(is_enabled());
    assert_eq!(audit_trail_status().state, AuditTrailState::Active);
    // Calling again exercises Once idempotence.
    warn_attestation_reserved_once(5);
    assert!(
        format!(
            "{:?}",
            RuntimeContext::global()
                .audit
                .sink
                .read()
                .unwrap()
                .as_ref()
                .unwrap()
        )
        .contains("AuditSink")
    );

    // finalize_audit_file & expand_tilde & resolve_audit_path_with_override.
    assert_eq!(
        finalize_audit_file(PathBuf::from("/x/y/"), Some("/x/y/")),
        PathBuf::from("/x/y/audit.log")
    );
    assert_eq!(
        finalize_audit_file(PathBuf::from("/x/y"), None),
        PathBuf::from("/x/y/audit.log")
    );
    assert_eq!(
        finalize_audit_file(PathBuf::from("/x/y.log"), Some("/x/y.log")),
        PathBuf::from("/x/y.log")
    );
    assert_eq!(expand_tilde("plain/path"), "plain/path");
    let (resolved, _) = resolve_audit_path_with_override(Some(dir.path()), &off).expect("override");
    assert!(resolved.ends_with("audit.log"));
    let _ = resolve_audit_path(&valid);

    // mark_append_only error paths: interior NUL byte and missing file.
    #[cfg(unix)]
    {
        assert!(mark_append_only(Path::new("bad\0path")).is_err());
        assert!(mark_append_only(&dir.path().join("does-not-exist.log")).is_err());
    }

    shutdown_for_test();
}

#[test]
fn cov_i_sink_init_rejects_overflow_tail_and_undo_failed_append_branches() {
    let _guard = sink_test_lock();
    let _reset = SeamReset;
    let dir = tempfile::TempDir::new().expect("tempdir");

    // Tail sequence beyond MAX_AUDIT_SEQUENCE refuses init.
    let overflow_log = dir.path().join("overflow.log");
    let mut ev = AuditEvent {
        schema_version: SCHEMA_VERSION,
        timestamp: "2026-01-01T00:00:00Z".to_string(),
        sequence: MAX_AUDIT_SEQUENCE + 1,
        actor: actor("a", "explicit", None),
        action: AuditAction::Store,
        target: target_memory("m", "ns", None, None, None),
        outcome: AuditOutcome::Allow,
        auth: None,
        session_id: None,
        request_id: None,
        error: None,
        prev_hash: CHAIN_HEAD_PREV_HASH.to_string(),
        self_hash: String::new(),
    };
    ev.self_hash = compute_self_hash(&ev);
    std::fs::write(
        &overflow_log,
        format!("{}\n", serde_json::to_string(&ev).expect("ser")),
    )
    .expect("write overflow");
    assert!(init(&overflow_log, true, false).is_err());

    // Direct init with a valid gapped trail triggers stderr notice and resumes past high-water.
    let gapped = dir.path().join("gapped.log");
    let mut ok_ev = ev;
    ok_ev.sequence = 1;
    ok_ev.self_hash = compute_self_hash(&ok_ev);
    std::fs::write(
        &gapped,
        format!("{}\n", serde_json::to_string(&ok_ev).expect("ser")),
    )
    .expect("write gapped");
    std::fs::write(seq_mark_path(&gapped), format!("{:020}\n", 4)).expect("write mark");
    init(&gapped, true, true).expect("init gapped ok");
    emit_one();
    shutdown_for_test();

    // Exercise undo_failed_append via real SinkInner + sink::write_event_for_test-free path:
    // use try_emit with a custom writer failing after partial / exact / foreign bytes.
    struct FailingWriter {
        path: PathBuf,
        write_bytes: Vec<u8>,
    }
    impl Write for FailingWriter {
        fn write(&mut self, _data: &[u8]) -> std::io::Result<usize> {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            if !self.write_bytes.is_empty() {
                f.write_all(&self.write_bytes)?;
            }
            Err(std::io::Error::from_raw_os_error(28))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let trail_path = dir.path().join("undo.log");
    let mark_path = seq_mark_path(&trail_path);
    std::fs::write(&trail_path, b"").expect("create trail");
    let mk_sink = |bytes: Vec<u8>| {
        let trail = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&trail_path)
            .expect("open trail");
        let existing = read_seq_mark(&mark_path).expect("read mark");
        let mark = open_seq_mark(&mark_path, existing, 0).expect("open mark");
        let sink = AuditSink {
            inner: Mutex::new(SinkInner {
                writer: Box::new(FailingWriter {
                    path: trail_path.clone(),
                    write_bytes: bytes,
                }),
                last_hash: CHAIN_HEAD_PREV_HASH.to_string(),
                path: Some(trail_path.clone()),
                seq_mark: Some(mark),
                trail: Some(trail),
                torn: None,
            }),
            redact_content: true,
        };
        if let Ok(mut g) = RuntimeContext::global().audit.sink.write() {
            *g = Some(std::sync::Arc::new(sink));
        }
    };

    // No bytes written -> Undo::Clean.
    mk_sink(vec![]);
    assert!(
        try_emit(EventBuilder::new(
            AuditAction::Store,
            actor("a", "explicit", None),
            target_memory("m", "ns", None, None, None),
        ))
        .is_err()
    );

    // Foreign bytes written -> Undo::Torn(Fragment).
    mk_sink(b"FOREIGN_BYTES".to_vec());
    assert!(
        try_emit(EventBuilder::new(
            AuditAction::Store,
            actor("a", "explicit", None),
            target_memory("m", "ns", None, None, None),
        ))
        .is_err()
    );
    // Subsequent emit hits torn line-alignment path.
    assert!(
        try_emit(EventBuilder::new(
            AuditAction::Store,
            actor("a", "explicit", None),
            target_memory("m2", "ns", None, None, None),
        ))
        .is_err()
    );

    // In-memory sink with None trail + failing flush hits try_emit error + note_emit_failure.
    init_for_test_with_writer(Box::new(FillingDisk {
        budget: 1024,
        fail_flush: true,
    }));
    assert!(
        try_emit(EventBuilder::new(
            AuditAction::Store,
            actor("a", "explicit", None),
            target_memory("m3", "ns", None, None, None),
        ))
        .is_err()
    );
    shutdown_for_test();
}

#[test]
fn cov_m_seq_mark_io_errors_and_append_only_ioctl() {
    let dir = tempfile::tempdir().expect("tempdir");
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"not-a-dir").expect("write blocker");

    // Parent is a regular file -> non-NotFound ENOTDIR on read_seq_mark (227-228).
    assert!(read_seq_mark(&blocker.join("x.seq")).is_err());

    // Missing parent dir -> create_seq_mark error (295).
    let missing_parent = dir.path().join("no-such-dir").join("x.seq");
    assert!(open_seq_mark(&missing_parent, None, 1).is_err());

    // Read-only File handle hits write_in_place error in advance (155-160), record (178), overwrite (192-197).
    let ro_path = dir.path().join("ro.seq");
    std::fs::write(&ro_path, seq_mark_record(1)).expect("seed ro.seq");
    let ro_file = std::fs::File::open(&ro_path).expect("open read-only");
    let mut ro_mark = SeqMark {
        file: ro_file,
        path: ro_path.clone(),
        recorded: 1,
        synced: 1,
    };
    assert!(ro_mark.advance(2).is_err());
    assert!(ro_mark.record(3).is_err());
    assert!(ro_mark.overwrite(4).is_err());

    // Non-file path with existing=Some(1) -> open_seq_mark error (263).
    assert!(open_seq_mark(&dir.path().join("missing-existing.seq"), Some(1), 2).is_err());

    // Real file under unix exercises mark_append_only ioctl path (560-574).
    // #5752: AppendOnlyScratch clears UF_APPEND / FS_APPEND_FL on every exit
    // path (including panic) before `dir` drops so runners never keep an
    // undeletable file.
    #[cfg(unix)]
    {
        let target = dir.path().join("append.log");
        std::fs::write(&target, b"line\n").expect("write target");
        let _scratch =
            super::append_only_scratch_5752_tests::AppendOnlyScratch::new(target.clone());
        let _ = mark_append_only(&target);
    }
}
