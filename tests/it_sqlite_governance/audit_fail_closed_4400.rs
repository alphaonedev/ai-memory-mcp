// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::audit::fail_closed_4400_tests` (#10749 Phase 3c security
//! test-ref reduction): end-to-end #4400 fail-closed audit trail tests.
//! Every cell mutating the process-global latch runs in an isolated child
//! process (#7321) spawned from `current_exe()`.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ai_memory::audit::{
    AuditAction, EventBuilder, REQUIRE_AUDIT_TRAIL_ENV, actor, audit_trail_gate,
    audit_trail_latched, emit, force_on_for_test, init_for_test_with_writer_for_it,
    reset_probe_clock_for_test, shutdown_for_test_for_it, sink_test_lock, target_memory,
};

const ISOLATION_ROLE_ENV: &str = "AI_MEMORY_TEST_ENV_ISOLATION_ROLE";
const CHILD_TIMEOUT: Duration = Duration::from_secs(30);

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn scratch_tempdir(prefix: &str) -> tempfile::TempDir {
    let runs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    let scratch = runs.join("test-tmp");
    crate::key_dir_sandbox::mkdir_0700(&runs);
    crate::key_dir_sandbox::mkdir_0700(&scratch);
    let dir = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(&scratch)
        .expect("create disk-backed test tempdir");
    crate::key_dir_sandbox::mkdir_0700(dir.path());
    dir
}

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
    scratch_tempdir("audit-4400-cell-")
}

fn create_log_file(path: &Path) -> std::fs::File {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .expect("create child log file")
}

fn read_lossy(path: &Path) -> String {
    std::fs::read(path)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

fn wait_child_bounded(
    guard: &mut ChildGuard,
    what: &str,
    stdout_path: &Path,
    stderr_path: &Path,
) -> ExitStatus {
    let deadline = Instant::now() + CHILD_TIMEOUT;
    loop {
        let child = guard.0.as_mut().expect("child still owned");
        match child.try_wait() {
            Ok(Some(status)) => {
                guard.0.take();
                return status;
            }
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                let mut child = guard.0.take().expect("child still owned");
                let _ = child.kill();
                let _ = child.wait();
                let stdout = read_lossy(stdout_path);
                let stderr = read_lossy(stderr_path);
                panic!(
                    "isolated child {what} timed out after {CHILD_TIMEOUT:?} (#3140):\n\
                     stdout:\n{stdout}\nstderr:\n{stderr}"
                );
            }
            Err(err) => {
                let stdout = read_lossy(stdout_path);
                let stderr = read_lossy(stderr_path);
                panic!(
                    "isolated child {what} try_wait failed: {err}\n\
                     stdout:\n{stdout}\nstderr:\n{stderr}"
                );
            }
        }
    }
}

/// Spawn the current integration-test binary running `exact_path` alone inside
/// an env-cleared disk-backed sandbox with `AI_MEMORY_TEST_ENV_ISOLATION_ROLE=child`
/// so latch mutations never leak into sibling tests and the child never touches
/// host `HOME`, `AI_MEMORY_*`, or custody keys (#7321, #10122, #10176, #3140).
/// Returns `true` in the parent (after asserting the child passed exactly 1 test)
/// and `false` in the child.
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: re-runs this test binary inside an env-cleared disk-backed sandbox (#7321, #10176)"
)]
fn run_isolated_child_or_spawn(exact_path: &str) -> bool {
    if std::env::var(ISOLATION_ROLE_ENV).as_deref() == Ok("child") {
        return false;
    }
    let sandbox = scratch_tempdir("audit-4400-child-");
    let root = sandbox.path();
    let home = root.join("home");
    let xdg_config = home.join(".config");
    let tmp = root.join("tmp");
    let keys = root.join("keys");
    let witness = root.join("witness");
    for p in [&home, &xdg_config, &tmp, &keys, &witness] {
        crate::key_dir_sandbox::mkdir_0700(p);
    }
    let stdout_path = root.join("stdout.log");
    let stderr_path = root.join("stderr.log");
    let stdout_file = create_log_file(&stdout_path);
    let stderr_file = create_log_file(&stderr_path);

    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.env_clear()
        .args(["--exact", exact_path, "--nocapture", "--test-threads=1"])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("TMPDIR", &tmp)
        .env("AI_MEMORY_KEY_DIR", &keys)
        .env("AI_MEMORY_WITNESS_KEY_DIR", &witness)
        .env(ai_memory::identity::test_key_dir::TEST_KEY_GUARD_ENV, "1")
        .env(ISOLATION_ROLE_ENV, "child")
        .stdout(stdout_file)
        .stderr(stderr_file);
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    let mut guard = ChildGuard(Some(
        cmd.spawn().expect("spawn isolated child test process"),
    ));
    let status = wait_child_bounded(&mut guard, exact_path, &stdout_path, &stderr_path);
    let stdout = read_lossy(&stdout_path);
    let stderr = read_lossy(&stderr_path);
    assert!(
        status.success(),
        "isolated child {exact_path} failed ({status}):\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("1 passed"),
        "isolated child {exact_path} did not report `1 passed`:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    true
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
