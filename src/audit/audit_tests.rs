// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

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
pub(crate) fn init_for_test_with_writer(writer: Box<dyn Write + Send>) {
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
pub(crate) fn gapped_trail_for_test() -> Vec<u8> {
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
