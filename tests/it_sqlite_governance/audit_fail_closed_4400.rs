// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::audit::fail_closed_4400_tests` (#10749 Phase 3c security
//! test-ref reduction): end-to-end #4400 fail-closed audit trail tests.
//! Every cell mutating the process-global latch runs in an isolated child
//! process (#7321) via `crate::isolated_child`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ai_memory::audit::{
    AuditAction, EventBuilder, REQUIRE_AUDIT_TRAIL_ENV, actor, audit_trail_gate,
    audit_trail_latched, emit, force_on_for_test, init_for_test_with_writer_for_it,
    reset_probe_clock_for_test, shutdown_for_test_for_it, sink_test_lock, target_memory,
};

fn child_tempdir() -> tempfile::TempDir {
    if let Some(base) = std::env::var_os("TMPDIR").filter(|v| !v.is_empty()) {
        let base = PathBuf::from(base);
        crate::key_dir_sandbox::mkdir_0700(&base);
        let dir = tempfile::Builder::new()
            .prefix("audit-4400-cell-")
            .tempdir_in(&base)
            .expect("create child tempdir under TMPDIR");
        crate::key_dir_sandbox::mkdir_0700(dir.path());
        return dir;
    }
    crate::isolated_child::scratch_tempdir("audit-4400-cell-")
}

/// Spawn `exact_path` via the shared env-cleared disk-backed isolated child helper
/// so latch mutations never leak into sibling tests (#7321, #10122, #10176, #3140).
fn run_isolated_child_or_spawn(exact_path: &str) -> bool {
    crate::isolated_child::run_isolated_child_or_spawn(
        exact_path,
        "audit-4400-child-",
        crate::isolated_child::DEFAULT_CHILD_TIMEOUT,
        "1 passed",
    )
}

/// A sink whose writes fail (like a full disk) while `fail` is set.
struct Toggle {
    buf: Arc<Mutex<Vec<u8>>>,
    fail: Arc<AtomicBool>,
}

impl std::io::Write for Toggle {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(std::io::Error::from_raw_os_error(28)); // ENOSPC
        }
        self.buf.lock().expect("buffer").extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Install a toggleable sink; returns (captured bytes, failure switch).
fn install() -> (Arc<Mutex<Vec<u8>>>, Arc<AtomicBool>) {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let fail = Arc::new(AtomicBool::new(false));
    init_for_test_with_writer_for_it(Box::new(Toggle {
        buf: Arc::clone(&buf),
        fail: Arc::clone(&fail),
    }));
    (buf, fail)
}

fn emit_store() {
    emit(EventBuilder::new(
        AuditAction::Store,
        actor("ai:t4400", "explicit", None),
        target_memory("m", "ns", None, None, None),
    ));
}

fn memory(title: &str) -> ai_memory::models::Memory {
    ai_memory::models::Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "t4400".to_string(),
        title: title.to_string(),
        content: format!("content {title}"),
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        ..ai_memory::models::Memory::default()
    }
}

/// Mode on + a failed append: the db funnel refuses the next insert with the
/// typed audit-trail refusal, and a read is still served. Red before #4400:
/// the insert succeeded (the failure was only counted).
#[test]
fn a_failed_audit_append_refuses_the_next_write_but_not_reads_4400() {
    if run_isolated_child_or_spawn(
        "audit_fail_closed_4400::a_failed_audit_append_refuses_the_next_write_but_not_reads_4400",
    ) {
        return;
    }
    let _g = sink_test_lock();
    force_on_for_test(true);
    let (_buf, fail) = install();
    let tmp = child_tempdir();
    let conn = ai_memory::storage::open(&tmp.path().join("t.db")).expect("open");
    let id = ai_memory::storage::insert(&conn, &memory("before")).expect("first write");

    fail.store(true, Ordering::SeqCst);
    emit_store();
    assert!(
        audit_trail_latched(),
        "the failed append latched the process"
    );

    let refused = ai_memory::storage::insert(&conn, &memory("during"));
    let err = refused.expect_err("a mutation is refused while latched");
    let typed = err
        .downcast_ref::<ai_memory::storage::StorageError>()
        .expect("typed storage error");
    assert!(
        matches!(
            typed,
            ai_memory::storage::StorageError::AuditTrailUnavailable { .. }
        ),
        "{typed:?}"
    );
    assert_eq!(
        typed.code(),
        ai_memory::errors::error_codes::AUDIT_TRAIL_UNAVAILABLE
    );
    assert!(
        ai_memory::storage::get(&conn, &id).expect("read").is_some(),
        "reads stay live"
    );

    shutdown_for_test_for_it();
    force_on_for_test(false);
}

/// The trail recovers: the next gated write retries it with a real
/// `trail_resumed` append, the latch clears, and the write goes through.
#[test]
fn a_recovered_trail_clears_the_latch_and_records_the_resumption_4400() {
    if run_isolated_child_or_spawn(
        "audit_fail_closed_4400::a_recovered_trail_clears_the_latch_and_records_the_resumption_4400",
    ) {
        return;
    }
    let _g = sink_test_lock();
    force_on_for_test(true);
    let (buf, fail) = install();
    let tmp = child_tempdir();
    let conn = ai_memory::storage::open(&tmp.path().join("t.db")).expect("open");

    fail.store(true, Ordering::SeqCst);
    emit_store();
    assert!(audit_trail_latched());
    // The first retry runs on the first gated write after latching: still
    // failing, so refused.
    assert!(ai_memory::storage::insert(&conn, &memory("still-down")).is_err());

    fail.store(false, Ordering::SeqCst);
    // Past the retry interval.
    reset_probe_clock_for_test();
    ai_memory::storage::insert(&conn, &memory("recovered")).expect("the retry succeeded");
    assert!(
        !audit_trail_latched(),
        "a successful retry clears the latch"
    );
    let trail = String::from_utf8(buf.lock().expect("buffer").clone()).expect("utf8");
    assert!(
        trail.contains("\"trail_resumed\""),
        "the retry is a real record in the trail: {trail}"
    );

    shutdown_for_test_for_it();
    force_on_for_test(false);
}

/// Mode off: a failed append is counted and nothing is refused (the
/// byte-identical pre-#4400 behaviour).
#[test]
fn with_the_mode_off_a_failure_never_latches_4400() {
    if run_isolated_child_or_spawn(
        "audit_fail_closed_4400::with_the_mode_off_a_failure_never_latches_4400",
    ) {
        return;
    }
    let _g = sink_test_lock();
    force_on_for_test(false);
    let (_buf, fail) = install();
    fail.store(true, Ordering::SeqCst);
    emit_store();
    assert!(!audit_trail_latched());
    assert!(audit_trail_gate().is_ok());
    let tmp = child_tempdir();
    let conn = ai_memory::storage::open(&tmp.path().join("t.db")).expect("open");
    ai_memory::storage::insert(&conn, &memory("unaffected")).expect("writes proceed");
    shutdown_for_test_for_it();
}

/// The SAL surface (both backends share `gate_flag`) refuses with its own
/// typed variant, mapped to 503.
#[cfg(feature = "sal")]
#[test]
fn the_store_gate_refuses_with_its_own_variant_4400() {
    if run_isolated_child_or_spawn(
        "audit_fail_closed_4400::the_store_gate_refuses_with_its_own_variant_4400",
    ) {
        return;
    }
    let _g = sink_test_lock();
    force_on_for_test(true);
    let (_buf, fail) = install();
    fail.store(true, Ordering::SeqCst);
    emit_store();
    let flag = ai_memory::storage::record_stop::RecordStopFlag::default();
    let err = ai_memory::store::record_stop::gate_flag(&flag).expect_err("refused while latched");
    assert!(
        matches!(
            err,
            ai_memory::store::StoreError::AuditTrailUnavailable { .. }
        ),
        "{err:?}"
    );
    assert_eq!(
        err.code(),
        ai_memory::errors::error_codes::AUDIT_TRAIL_UNAVAILABLE
    );
    shutdown_for_test_for_it();
    force_on_for_test(false);
}

/// The general error type carries it as a retryable 503 whose text names the
/// knob, and MCP passes the text through (own vocabulary, not flattened).
#[test]
fn the_refusal_is_a_503_that_names_the_knob_4400() {
    let se = ai_memory::storage::StorageError::AuditTrailUnavailable {
        reason: format!("x {REQUIRE_AUDIT_TRAIL_ENV} y"),
    };
    let me = ai_memory::errors::MemoryError::from(anyhow::Error::new(se));
    assert_eq!(me.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        me.code(),
        ai_memory::errors::error_codes::AUDIT_TRAIL_UNAVAILABLE
    );
    assert!(ai_memory::mcp::error_text::mcp_error_text(&me).contains(REQUIRE_AUDIT_TRAIL_ENV));
}
