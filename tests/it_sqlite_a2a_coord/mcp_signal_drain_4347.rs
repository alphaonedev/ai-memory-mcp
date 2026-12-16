// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #4347 — `ai-memory mcp` stopped by a signal still drains its forensic
//! writer.
//!
//! #4319 keeps the background forensic writer for `mcp` and drains it at exit
//! (`atexit`). A process that ends by a signal's DEFAULT disposition never
//! runs `atexit`, so a SIGTERM (supervisor stop, `kill`), SIGINT (Ctrl-C) or
//! SIGHUP (terminal hang-up) lost every row still queued. These cells spawn
//! the real binary as an MCP child, make an acknowledged write and a forensic
//! row, slow the background writer so the row is certainly still queued
//! (`AI_MEMORY_TEST_FORENSIC_WRITER_DELAY_MS`), signal the child by pid, and
//! require: the forensic row on disk, one unbroken chain, the acknowledged
//! write durable, and the conventional exit code (128 + signal number).
//!
//! Every wait is bounded: a child that does not exit is killed by pid and the
//! cell fails, it never hangs.

// consolidated: promoted inner attribute to parent module

use std::collections::{BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use ai_memory::governance::audit::{
    CHAIN_HEAD_PREV_HASH, EXIT_DRAIN_BUDGET, ForensicDecision, TEST_FORENSIC_WRITER_DELAY_ENV,
    TEST_FORENSIC_WRITER_HOLD_DIR_ENV, TEST_FORENSIC_WRITER_HOLD_FILE,
};
use serde_json::{Value, json};
// #9906 F1: every spawned child is owned by one guard (kill + reap + stderr on
// every failure path), shared by the three drain test files.
//
#[allow(unused_imports)] use crate::common::child_stdin_report;
//
#[allow(unused_imports)] use crate::mcp_child_guard;
use mcp_child_guard::{ChildGuard, TIER_LINE, pid_exists, requested_tiers, spawn_line_reader};

/// Writer delay that makes a queued row certainly outlive a signalled process.
const WRITER_DELAY_MS: &str = "600";

/// Steady-state hang guard: how long a child that is already serving may take
/// to exit after a signal before the cell fails. Generous because eleven cells
/// share one loaded host, but still a bound (a hung drain must fail the cell).
const EXIT_BOUND: Duration = Duration::from_secs(60);

/// Start-up limit: how long a freshly spawned debug binary may take to reach
/// its first observable point (initialize response, held request, a stderr
/// line, the start-up refusal exit). Child start-up is scheduler-bound, not
/// product-bound, so it gets its own far larger but still finite limit (#6108
/// F-1/F-6: a fixed 30 s overran on a loaded host and failed the burst cell
/// before it reached the behaviour under test).
const STARTUP_BOUND: Duration = Duration::from_secs(300);

/// Title of the acknowledged write each cell must find durable.
const ACKED_TITLE: &str = "acked-before-signal-4347";

const SIGHUP_CODE: i32 = 129;
const SIGINT_CODE: i32 = 130;
const SIGTERM_CODE: i32 = 143;

fn sandbox() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    std::fs::create_dir_all(&root).expect("create test scratch root");
    tempfile::tempdir_in(root).expect("isolated test directory")
}

fn forensic_dir(home: &Path) -> PathBuf {
    home.join("audit")
}

fn db_path(home: &Path) -> PathBuf {
    home.join("signal.db")
}

/// An MCP child, isolated: own config (flat trail off, forensic dir here),
/// own key dir, own db, the writer slowed.
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn spawn_mcp(home: &Path, extra_env: &[(&str, String)], ignored: &[libc::c_int]) -> Child {
    let config_root = home.join(".config").join("ai-memory");
    std::fs::create_dir_all(&config_root).expect("create config root");
    std::fs::write(
        config_root.join("config.toml"),
        format!(
            "schema_version = 2\ntier = \"{CHILD_TIER}\"\n\n[audit]\nenabled = false\npath = \"{}\"\n",
            forensic_dir(home).display()
        ),
    )
    .expect("write config");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env(
            "AI_MEMORY_KEY_DIR",
            ai_memory::identity::test_key_dir::install(),
        )
        .env(TEST_FORENSIC_WRITER_DELAY_ENV, WRITER_DELAY_MS)
        .current_dir(home)
        .arg("--db")
        .arg(db_path(home))
        // #9906 — the tier on the command line: `mcp --tier` has a clap
        // default that shadows the config file's tier (#9913).
        .args(["mcp", "--profile", "full", "--tier", CHILD_TIER])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    // SAFETY: the closure runs between fork and exec and only calls
    // `signal(2)`, which is async-signal-safe. It resets the dispositions the
    // cells signal to SIG_DFL, so a runner started with SIGHUP/SIGINT ignored
    // (nohup, a background job) cannot change which cells are red on a
    // carrier without a handler.
    let ignored = ignored.to_vec();
    unsafe {
        cmd.pre_exec(move || {
            for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                libc::signal(sig, libc::SIG_DFL);
            }
            // #4473 — the cells that pin an inherited ignore set it here.
            for sig in &ignored {
                libc::signal(*sig, libc::SIG_IGN);
            }
            Ok(())
        });
    }
    cmd.spawn().expect("spawn mcp")
}

/// How long a serving child may take to answer one request line. Steady-state
/// work on a loaded host, so it is generous; still a bound (a hung child must
/// fail the cell with its stderr, never block it forever, #9906 F1).
const REQUEST_BOUND: Duration = Duration::from_secs(120);

struct Session {
    /// Owns the child and its stderr reader: killed and reaped on every
    /// failure path and on drop.
    guard: ChildGuard,
    stdin: Option<ChildStdin>,
    /// Stdout lines, read on a thread so every read is bounded.
    lines: Receiver<String>,
}

impl Session {
    /// Spawn, initialize, make one acknowledged write and one forensic row.
    fn start(home: &Path) -> Self {
        Self::start_with(home, &[])
    }

    fn start_with(home: &Path, extra_env: &[(&str, String)]) -> Self {
        Self::start_full(home, extra_env, &[])
    }

    fn start_full(home: &Path, extra_env: &[(&str, String)], ignored: &[libc::c_int]) -> Self {
        let mut s = Self::attach(spawn_mcp(home, extra_env, ignored));
        s.handshake();
        s
    }

    /// Wrap a spawned child: the guard captures its stderr on a reader thread.
    fn attach(child: Child) -> Self {
        Self::attach_gated(child, Arc::new(std::sync::atomic::AtomicBool::new(true)))
    }

    fn attach_gated(child: Child, gate: Arc<std::sync::atomic::AtomicBool>) -> Self {
        let mut guard = ChildGuard::new_gated(child, gate);
        let stdin = guard.take_stdin().expect("stdin");
        let lines = spawn_line_reader(guard.take_stdout().expect("stdout"));
        Self {
            guard,
            stdin: Some(stdin),
            lines,
        }
    }

    /// Initialize, make one acknowledged write and one forensic row.
    fn handshake(&mut self) {
        let s = self;
        let init = s.request(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2024-11-05","capabilities":{},
            "clientInfo":{"name":"probe4347","version":"1"}}}),
        );
        assert!(init.get("error").is_none(), "initialize: {init}");
        let stored = s.request(
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
            "name":"memory_store","arguments":{
                "title":ACKED_TITLE,"content":"acknowledged before the signal",
                "namespace":"t4347","tier":"long"}}}),
        );
        assert!(stored.get("error").is_none(), "memory_store: {stored}");
        // `memory_delete` records its forensic row before the permission
        // gate, so deleting an id that does not exist still writes one row.
        let _ = s.request(
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{
            "name":"memory_delete","arguments":{"id":"00000000-0000-4000-8000-000000004347"}}}),
        );
    }

    /// Send one request line without waiting for its response; a failed
    /// write kills and reaps the child and fails with its stderr.
    fn send(&mut self, req: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        self.guard.write_line(stdin, "request", &req.to_string());
    }

    /// Read one response line, bounded by `REQUEST_BOUND`; `None` at end of
    /// stream or when the line is not JSON.
    fn read_response(&mut self) -> Option<Value> {
        let line = self
            .guard
            .recv_line(&self.lines, REQUEST_BOUND, "a response line")?;
        serde_json::from_str(&line).ok()
    }

    fn request(&mut self, req: &Value) -> Value {
        self.send(req);
        let Some(line) = self
            .guard
            .recv_line(&self.lines, REQUEST_BOUND, "a response line")
        else {
            self.guard.fail("a response line (stdout closed)", None)
        };
        serde_json::from_str(&line).expect("json response")
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "runs the system tool kill, a binary not built from this repo, so outside the #10176 isolation gate"
    )]
    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args(["-s", name, &self.guard.id().to_string()])
            .status()
            .expect("run kill");
        assert!(status.success(), "kill -s {name} failed");
    }

    /// Wait for exit, bounded; the guard kills the child and fails with its
    /// stderr and `EXIT_BOUND` when it does not exit.
    fn wait_bounded(&mut self) -> std::process::ExitStatus {
        self.guard
            .wait_exit_bounded(EXIT_BOUND, "mcp to exit after the signal")
    }

    /// All of the child's stderr (call after it exited: joins the reader).
    fn stderr_text(&mut self) -> String {
        self.guard.stderr_final()
    }

    /// Wait (bounded) until the child has written `needle` to stderr; fails
    /// fast, with its exit status and stderr, if the child exits first
    /// (#4347 L-2, TEST-02).
    fn fail_if_exited(&mut self, what: &str) {
        if !self.guard.is_running() {
            self.guard.fail(what, None);
        }
    }

    fn wait_stderr_contains(&mut self, needle: &str) {
        self.guard.wait_stderr_contains(needle, STARTUP_BOUND);
    }

    /// Wait (bounded) for the child to reach the held point; fails fast if
    /// the child exits first.
    fn wait_entered(&mut self, dir: &Path) {
        let deadline = Instant::now() + STARTUP_BOUND;
        while !dir.join("entered").exists() {
            if !self.guard.is_running() {
                // #6142 — drain stderr to EOF before re-checking the marker.
                let _ = self.guard.stderr_final();
                if dir.join("entered").exists() {
                    return;
                }
                self.guard.fail("the held request", None);
            }
            if Instant::now() >= deadline {
                self.guard.fail("the held request", Some(STARTUP_BOUND));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Every parseable forensic row, in file (chain) order.
fn rows(home: &Path) -> Vec<ForensicDecision> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(forensic_dir(home))
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.extension().is_some_and(|e| e == "jsonl")
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.starts_with("forensic-"))
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
        .iter()
        .flat_map(|p| {
            std::fs::read_to_string(p)
                .unwrap_or_default()
                .lines()
                .filter_map(|l| serde_json::from_str::<ForensicDecision>(l).ok())
                .collect::<Vec<_>>()
        })
        .collect()
}

fn assert_one_unbroken_chain(recs: &[ForensicDecision]) {
    assert!(!recs.is_empty(), "no forensic rows on disk");
    assert_eq!(
        recs[0].prev_hash, CHAIN_HEAD_PREV_HASH,
        "the chain starts at genesis"
    );
    for pair in recs.windows(2) {
        assert_eq!(
            pair[1].prev_hash,
            pair[0].self_hash(),
            "each row continues the previous one"
        );
    }
}

/// The acknowledged write is durable: it is in the database after exit.
fn assert_acked_write_durable(home: &Path) {
    let conn = rusqlite::Connection::open(db_path(home)).expect("reopen db after exit");
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE title = ?1",
            [ACKED_TITLE],
            |r| r.get(0),
        )
        .expect("count acknowledged row");
    assert_eq!(n, 1, "the write acknowledged before the signal is lost");
}

fn delete_rows(recs: &[ForensicDecision]) -> usize {
    recs.iter().filter(|r| r.kind == "memory_delete").count()
}

/// Signal the session and assert the drain, the chain, the data and the code.
fn signalled_exit_drains(home: &Path, signal: &str, code: i32) {
    let mut s = Session::start(home);
    s.signal(signal);
    let status = s.wait_bounded();
    assert_eq!(
        status.code(),
        Some(code),
        "SIG{signal} must end mcp with exit code {code} (signal-killed: {:?}); stderr: {}",
        std::os::unix::process::ExitStatusExt::signal(&status),
        s.stderr_text()
    );
    let recs = rows(home);
    assert_eq!(
        delete_rows(&recs),
        1,
        "the row queued before SIG{signal} must be on disk; rows: {:?}",
        recs.iter().map(|r| r.kind.clone()).collect::<Vec<_>>()
    );
    assert_one_unbroken_chain(&recs);
    assert_acked_write_durable(home);
}

#[test]
fn sigterm_drains_the_forensic_writer_and_exits_143_4347() {
    let home = sandbox();
    signalled_exit_drains(home.path(), "TERM", SIGTERM_CODE);
}

#[test]
fn sigint_drains_the_forensic_writer_and_exits_130_4347() {
    let home = sandbox();
    signalled_exit_drains(home.path(), "INT", SIGINT_CODE);
}

#[test]
fn sighup_drains_the_forensic_writer_and_exits_129_4347() {
    let home = sandbox();
    signalled_exit_drains(home.path(), "HUP", SIGHUP_CODE);
}

/// A signal racing stdin EOF: both the signal path and the normal-exit path
/// want to drain. The row is written exactly once (one row, unbroken chain),
/// the process exits promptly with either the normal or the signal code, and
/// the stop line is logged at most once.
#[test]
fn a_signal_racing_stdin_eof_drains_exactly_once_4347() {
    for _ in 0..5 {
        let home = sandbox();
        let mut s = Session::start(home.path());
        s.signal("TERM");
        drop(s.stdin.take());
        let status = s.wait_bounded();
        let code = status.code();
        assert!(
            code == Some(0) || code == Some(SIGTERM_CODE),
            "exit code must be normal or 143, got {code:?}"
        );
        let stderr = s.stderr_text();
        assert!(
            stderr.matches("forensic exit drain").count() <= 1,
            "the drain announcement must appear at most once: {stderr}"
        );
        let recs = rows(home.path());
        assert_eq!(delete_rows(&recs), 1, "the row is written exactly once");
        assert_one_unbroken_chain(&recs);
        assert_acked_write_durable(home.path());
    }
}

/// Control: a normal stdin-EOF exit still drains and still exits 0.
#[test]
fn stdin_eof_still_drains_and_exits_zero_4347() {
    let home = sandbox();
    let mut s = Session::start(home.path());
    drop(s.stdin.take());
    let status = s.wait_bounded();
    assert_eq!(status.code(), Some(0), "stderr: {}", s.stderr_text());
    let recs = rows(home.path());
    assert_eq!(delete_rows(&recs), 1);
    assert_one_unbroken_chain(&recs);
    assert_acked_write_durable(home.path());
}

fn count_title(home: &Path, title: &str) -> i64 {
    let conn = rusqlite::Connection::open(db_path(home)).expect("reopen db after exit");
    conn.query_row(
        "SELECT COUNT(*) FROM memories WHERE title = ?1",
        [title],
        |r| r.get(0),
    )
    .expect("count rows")
}

/// A fresh directory for the hold barrier files.
fn barrier_dir(home: &Path) -> PathBuf {
    let dir = home.join("barrier");
    std::fs::create_dir_all(&dir).expect("create barrier dir");
    dir
}

fn hold_env(id: u64, dir: &Path) -> (&'static str, String) {
    (
        "AI_MEMORY_TEST_HOLD_IN_FLIGHT",
        format!("{id}:{}", dir.display()),
    )
}

/// Request id the cells hold in flight.
const HELD_ID: u64 = 7777;
const HELD_TITLE: &str = "held-in-flight-4347";
const AFTER_TITLE: &str = "sent-after-the-signal-4347";

fn store_request(id: u64, title: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
        "name":"memory_store","arguments":{
            "title":title,"content":"in flight","namespace":"t4347","tier":"long"}}})
}

/// B2 — a request IN FLIGHT at the signal: held after it ran and before its
/// ack, signalled mid-request, released inside the budget. It completes, is
/// acknowledged, and is durable; a request sent after the signal is never
/// processed. The `InFlight` claim proves the real loop guard is engaged.
#[test]
fn an_in_flight_request_is_acknowledged_and_durable_after_the_signal_4347() {
    let home = sandbox();
    let dir = barrier_dir(home.path());
    let mut s = Session::start_with(home.path(), &[hold_env(HELD_ID, &dir)]);
    s.send(&store_request(HELD_ID, HELD_TITLE));
    s.wait_entered(&dir);
    s.signal("TERM");
    // Wait for the stop claim, so the line sent next is certainly read after
    // it (event-driven, not a sleep).
    s.wait_stderr_contains("(InFlight)");
    // Sent after the signal: the loop must not process it.
    s.send(&store_request(HELD_ID + 1, AFTER_TITLE));
    std::fs::write(dir.join("release"), b"").expect("release the held request");
    let held = s
        .read_response()
        .expect("the in-flight request is acknowledged");
    assert_eq!(held["id"], json!(HELD_ID), "{held}");
    assert!(held.get("error").is_none(), "{held}");
    let status = s.wait_bounded();
    let stderr = s.stderr_text();
    assert_eq!(status.code(), Some(SIGTERM_CODE), "stderr: {stderr}");
    assert!(
        stderr.contains("(InFlight)"),
        "the stop must have found a request in flight: {stderr}"
    );
    assert_eq!(
        count_title(home.path(), HELD_TITLE),
        1,
        "acknowledged write lost"
    );
    assert_eq!(
        count_title(home.path(), AFTER_TITLE),
        0,
        "a request read after the stop must not be processed"
    );
    assert_one_unbroken_chain(&rows(home.path()));
    assert_acked_write_durable(home.path());
}

/// F2 — a request still running when its budget expires is never
/// acknowledged, and the drain still covers its forensic row. Held after the
/// `memory_delete` ran (its row is queued) and never released before the
/// stop: the in-flight budget is shortened by the debug seam.
///
/// This cell pins the budget expiry only; the fence end to end (a request
/// released after the fence while the drain runs) is pinned by
/// `a_fenced_request_released_mid_drain_is_never_acknowledged_4347`.
#[test]
fn a_request_past_its_budget_is_never_acknowledged_and_keeps_its_row_4347() {
    let home = sandbox();
    let dir = barrier_dir(home.path());
    let mut s = Session::start_with(
        home.path(),
        &[
            hold_env(HELD_ID, &dir),
            ("AI_MEMORY_TEST_IN_FLIGHT_BUDGET_MS", "300".to_string()),
        ],
    );
    s.send(
        &json!({"jsonrpc":"2.0","id":HELD_ID,"method":"tools/call","params":{
        "name":"memory_delete","arguments":{"id":"00000000-0000-4000-8000-000000007777"}}}),
    );
    s.wait_entered(&dir);
    s.signal("TERM");
    let status = s.wait_bounded();
    let stderr = s.stderr_text();
    assert_eq!(status.code(), Some(SIGTERM_CODE), "stderr: {stderr}");
    assert!(
        stderr.contains("did not finish within"),
        "budget expired: {stderr}"
    );
    // Never an acknowledgement for the fenced request.
    assert!(
        s.read_response().is_none(),
        "a request past its budget must not be acknowledged"
    );
    // Its forensic row (queued before the hold) is on disk: 1 pre-signal row
    // from the session start plus this one.
    let recs = rows(home.path());
    assert_eq!(
        delete_rows(&recs),
        2,
        "rows: {:?}",
        recs.iter().map(|r| r.kind.clone()).collect::<Vec<_>>()
    );
    assert_one_unbroken_chain(&recs);
    assert_acked_write_durable(home.path());
}

/// F2 (mid-drain) — the fenced request is released AFTER the budget fence and
/// BEFORE the exit, while the drain is slowed by the writer-delay seam. Only
/// the `commit_ack` refusal keeps it unacknowledged now (the process is still
/// alive and the loop thread wakes up), so removing that refusal turns this
/// cell red. Its forensic row (queued before the hold) is still on disk.
#[test]
fn a_fenced_request_released_mid_drain_is_never_acknowledged_4347() {
    let home = sandbox();
    let dir = barrier_dir(home.path());
    let mut s = Session::start_with(
        home.path(),
        &[
            hold_env(HELD_ID, &dir),
            ("AI_MEMORY_TEST_IN_FLIGHT_BUDGET_MS", "300".to_string()),
            (TEST_FORENSIC_WRITER_DELAY_ENV, "1000".to_string()),
        ],
    );
    s.send(
        &json!({"jsonrpc":"2.0","id":HELD_ID,"method":"tools/call","params":{
        "name":"memory_delete","arguments":{"id":"00000000-0000-4000-8000-000000007777"}}}),
    );
    s.wait_entered(&dir);
    s.signal("TERM");
    // The fence has fired and the (slowed) drain is running: release now.
    s.wait_stderr_contains("the in-flight request did not finish within");
    std::fs::write(dir.join("release"), b"").expect("release mid-drain");
    let resp = s.read_response();
    let status = s.wait_bounded();
    let stderr = s.stderr_text();
    assert_eq!(status.code(), Some(SIGTERM_CODE), "stderr: {stderr}");
    assert!(
        resp.is_none(),
        "a fenced request released mid-drain was acknowledged: {resp:?}; stderr: {stderr}"
    );
    let recs = rows(home.path());
    assert_eq!(
        delete_rows(&recs),
        2,
        "rows: {:?}",
        recs.iter().map(|r| r.kind.clone()).collect::<Vec<_>>()
    );
    assert_one_unbroken_chain(&recs);
    assert_acked_write_durable(home.path());
}

/// B1 — a stop listener that cannot be installed means `mcp` REFUSES TO
/// START: non-zero exit, a clear message, and not one response served.
#[test]
fn an_unavailable_stop_handler_refuses_to_start_4347() {
    for failing in ["SIGTERM", "SIGINT", "SIGHUP"] {
        let home = sandbox();
        let mut guard = ChildGuard::new(spawn_mcp(
            home.path(),
            &[(
                "AI_MEMORY_TEST_FAIL_STOP_SIGNAL_INSTALL",
                failing.to_string(),
            )],
            &[],
        ));
        // Offer work; a server that started would acknowledge it. A write to
        // an already-exited child may fail: that is the refusal too.
        if let Some(mut stdin) = guard.take_stdin() {
            let _ = writeln!(
                stdin,
                "{}",
                json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                    "protocolVersion":"2024-11-05","capabilities":{},
                    "clientInfo":{"name":"probe4347","version":"1"}}})
            );
        }
        let status = guard.wait_exit_bounded(
            STARTUP_BOUND,
            &format!("mcp to refuse to start with the {failing} handler unavailable"),
        );
        let mut out = String::new();
        if let Some(mut o) = guard.take_stdout() {
            let _ = o.read_to_string(&mut out);
        }
        let err = guard.stderr_final();
        assert!(
            matches!(status.code(), Some(c) if c != 0),
            "{failing}: must exit non-zero, got {status:?}; stderr: {err}"
        );
        assert!(out.trim().is_empty(), "{failing}: served a response: {out}");
        assert!(
            err.contains("refusing to start") && err.contains(failing),
            "{failing}: stderr must say why: {err}"
        );
    }
}

/// #4473 — a SIGHUP / SIGINT the parent left ignored (`nohup`, a background
/// job) stays ignored: the server keeps serving. SIGTERM still stops it
/// gracefully, with the drain.
#[test]
fn an_inherited_ignored_hup_and_int_are_honoured_but_term_still_drains_4347() {
    let home = sandbox();
    let mut s = Session::start_full(home.path(), &[], &[libc::SIGHUP, libc::SIGINT]);
    s.signal("HUP");
    s.signal("INT");
    // Still serving: a round trip after both signals proves they were
    // ignored (a stop would have ended the loop and the process).
    let alive = s.request(&store_request(4000, "served-after-ignored-signals-4347"));
    assert!(alive.get("error").is_none(), "{alive}");
    assert!(
        s.guard.is_running(),
        "an ignored SIGHUP/SIGINT must not stop the server"
    );
    s.signal("TERM");
    let status = s.wait_bounded();
    let stderr = s.stderr_text();
    assert_eq!(status.code(), Some(SIGTERM_CODE), "stderr: {stderr}");
    let recs = rows(home.path());
    assert_eq!(delete_rows(&recs), 1, "the queued row is drained");
    assert_one_unbroken_chain(&recs);
    assert_acked_write_durable(home.path());
    assert_eq!(
        count_title(home.path(), "served-after-ignored-signals-4347"),
        1
    );
}

/// Request id for the `i`-th request of a pipelined burst.
const BURST_BASE_ID: u64 = 100;

/// The memory id a burst request `id` deletes: the one definition of the id
/// layout, used to build the request and the expected id set (#9906 F3).
fn burst_memory_id(id: u64) -> String {
    format!("00000000-0000-4000-8000-{id:012}")
}

fn burst_delete(id: u64) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
        "name":"memory_delete","arguments":{"id":burst_memory_id(id)}}})
}

/// Requests of one pipelined burst after its leading `memory_delete` (id 2);
/// every third one is a store, the rest are deletes.
const BURST: u64 = 120;

/// Rounds of the burst cell; round `r` signals once `burst_cut(r)` tool
/// calls are acknowledged, so the cut walks across the whole burst.
const BURST_ROUNDS: u64 = 6;

/// #9906 slow path: the stress cell repeats a burst cut this late, when the
/// most rows are queued behind the writer at the signal.
const BURST_STRESS_CUT: usize = 100;

/// #9906 slow path: how many late-cut bursts the stress cell runs.
const BURST_STRESS_ITERATIONS: u64 = 3;

/// #9906 — the burst cells' forensic writer delay per row. Every row the
/// burst can queue must drain well inside `EXIT_DRAIN_BUDGET` (checked at
/// compile time below), so a late cut tests the drain, not the budget; the
/// 600 ms `WRITER_DELAY_MS` of the single-row cells would queue a minute.
const BURST_WRITER_DELAY_MS: u64 = 10;

/// Factor by which the burst's whole writer delay must stay under the exit
/// drain budget, for the per-row work the delay does not model.
const BURST_DRAIN_HEADROOM: u64 = 3;

const MS_PER_SEC: u64 = 1_000;

#[allow(dead_code)]
const BURST_DRAIN_BUDGET_CHECK_9906: () = assert!(
    (BURST + 1) * BURST_WRITER_DELAY_MS * BURST_DRAIN_HEADROOM
        < EXIT_DRAIN_BUDGET.as_secs() * MS_PER_SEC,
    "the burst writer delay must drain inside EXIT_DRAIN_BUDGET with headroom"
);

/// How long a serving burst child may take to acknowledge the tool calls a
/// cut waits for. Steady-state work, not start-up, but many requests on a
/// loaded host, so it is generous; still a bound.
const BURST_ACK_BOUND: Duration = Duration::from_secs(120);

/// Longest a response wait sleeps on its condvar before it re-checks that the
/// child is still alive; a response wakes it at once.
const RESPONSE_WAKE_SLICE: Duration = Duration::from_millis(50);

/// Prefix of the line `ai-memory mcp` writes after its signal-stop drain
/// (`src/mcp/shutdown.rs::supervise`); the `DrainOutcome` follows.
const EXIT_DRAIN_LINE: &str = "ai-memory: mcp forensic exit drain: ";

/// Responses of a burst child by request id, and the condvar its stdout
/// reader notifies after each one (and at end of stream).
type Responses = Arc<(Mutex<HashMap<u64, Value>>, Condvar)>;

/// The acknowledged tool calls (every response except `initialize`, id 1).
fn tool_acks(map: &HashMap<u64, Value>) -> usize {
    map.keys().filter(|id| **id != 1).count()
}

/// Wait on the reader's condvar until `done` holds, bounded by `bound`. When
/// the child exits first, or the bound passes, the guard kills and reaps the
/// child and the panic carries its stderr, the exit or the named deadline
/// (#9906 F1).
fn wait_responses(
    responses: &Responses,
    guard: &mut ChildGuard,
    bound: Duration,
    what: &str,
    done: impl Fn(&HashMap<u64, Value>) -> bool,
) {
    let deadline = Instant::now() + bound;
    let (lock, cvar) = &**responses;
    let mut map = lock.lock().expect("responses lock");
    while !done(&map) {
        let timed_out = Instant::now() >= deadline;
        if timed_out || !guard.is_running() {
            // Release the map first: the stdout reader thread needs it to end.
            drop(map);
            let bound_named = timed_out.then_some(bound);
            guard.fail(what, bound_named);
        }
        let now = Instant::now();
        map = cvar
            .wait_timeout(map, RESPONSE_WAKE_SLICE.min(deadline - now))
            .expect("responses lock")
            .0;
    }
}

/// The cut of burst round `round`: how many acknowledged tool calls it waits
/// for before the signal (0 for round 0, then evenly across the burst).
fn burst_cut(round: u64) -> usize {
    usize::try_from(round * (BURST + 1) / BURST_ROUNDS).expect("burst cut fits usize")
}

/// The `DrainOutcome` the child reported after its signal stop.
fn exit_drain_outcome(stderr: &str) -> Vec<&str> {
    stderr
        .lines()
        .filter_map(|l| l.strip_prefix(EXIT_DRAIN_LINE))
        .map(|rest| rest.split_whitespace().next().unwrap_or_default())
        .collect()
}

/// One burst round: initialize, queue the whole burst on stdin, SIGTERM the
/// child once `cut` tool calls are acknowledged (an event, never a fixed
/// sleep), then require the conventional exit code, an exit drain that did
/// not time out, every acknowledged store durable, and the forensic
/// `memory_delete` rows naming exactly the acknowledged deletes.
#[expect(
    clippy::disallowed_methods,
    reason = "runs the system tool kill, a binary not built from this repo, so outside the #10176 isolation gate"
)]
fn burst_round(label: &str, cut: usize) {
    let home = sandbox();
    let mut guard = ChildGuard::new(spawn_mcp(
        home.path(),
        &[(
            TEST_FORENSIC_WRITER_DELAY_ENV,
            BURST_WRITER_DELAY_MS.to_string(),
        )],
        &[],
    ));
    let mut stdin = guard.take_stdin().expect("stdin");
    let stdout = BufReader::new(guard.take_stdout().expect("stdout"));
    let responses: Responses = Arc::new((Mutex::new(HashMap::new()), Condvar::new()));
    let sink = Arc::clone(&responses);
    let reader = std::thread::spawn(move || {
        let (lock, cvar) = &*sink;
        for line in stdout.lines() {
            let Ok(line) = line else { break };
            if let Ok(v) = serde_json::from_str::<Value>(&line)
                && let Some(id) = v.get("id").and_then(Value::as_u64)
                && let Ok(mut map) = lock.lock()
            {
                map.insert(id, v);
                cvar.notify_all();
            }
        }
        cvar.notify_all();
    });
    // Initialize first and wait for the answer: the stop handlers are
    // installed before the loop serves, so from here a signal is a graceful
    // stop (a signal before that has nothing queued to lose).
    guard.write_line(
        &mut stdin,
        "initialize",
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2024-11-05","capabilities":{},
            "clientInfo":{"name":"probe4347","version":"1"}}})
        .to_string(),
    );
    wait_responses(
        &responses,
        &mut guard,
        STARTUP_BOUND,
        &format!("{label}: the initialize response"),
        |m| m.contains_key(&1),
    );
    let mut payload = String::new();
    payload.push_str(&burst_delete(2).to_string());
    payload.push('\n');
    for k in 0..BURST {
        let id = BURST_BASE_ID + k;
        let req = if k % 3 == 2 {
            store_request(id, &format!("burst-{label}-{id}"))
        } else {
            burst_delete(id)
        };
        payload.push_str(&req.to_string());
        payload.push('\n');
    }
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(payload.as_bytes());
        let _ = stdin.flush();
        stdin
    });
    wait_responses(
        &responses,
        &mut guard,
        BURST_ACK_BOUND,
        &format!("{label}: {cut} acknowledged tool calls"),
        |m| tool_acks(m) >= cut,
    );
    let acked_at_signal = tool_acks(&responses.0.lock().expect("responses lock"));
    let status = Command::new("kill")
        .args(["-s", "TERM", &guard.id().to_string()])
        .status()
        .expect("run kill");
    assert!(status.success(), "kill -s TERM failed");
    let exit = guard.wait_exit_bounded(EXIT_BOUND, &format!("{label}: mcp to exit after SIGTERM"));
    let _stdin = writer.join().expect("writer thread");
    reader.join().expect("reader thread");
    let err = guard.stderr_final();
    // The cut is where it says: the signal followed `cut` acknowledgements.
    assert!(
        acked_at_signal >= cut,
        "{label}: signalled after {acked_at_signal} acknowledged tool calls, the cut is {cut}"
    );
    // A signal that arrives before the loop starts reading, or after EOF
    // wins the race, is still a graceful stop with the conventional code.
    assert_eq!(exit.code(), Some(SIGTERM_CODE), "{label}: {err}");
    let resp = responses.0.lock().expect("responses lock").clone();
    let mut acked_delete_ids = BTreeSet::new();
    if resp.contains_key(&2) {
        acked_delete_ids.insert(burst_memory_id(2));
    }
    for k in 0..BURST {
        let id = BURST_BASE_ID + k;
        let Some(r) = resp.get(&id) else { continue };
        if k % 3 == 2 {
            assert!(r.get("error").is_none(), "{label}: {r}");
            assert_eq!(
                count_title(home.path(), &format!("burst-{label}-{id}")),
                1,
                "{label}: acknowledged store {id} lost"
            );
        } else {
            acked_delete_ids.insert(burst_memory_id(id));
        }
    }
    let recs = rows(home.path());
    // #9906 — a drain that ran out of EXIT_DRAIN_BUDGET is named here, not
    // only as missing rows below.
    let outcomes = exit_drain_outcome(&err);
    let want: &[&str] = if recs.is_empty() {
        &["Drained", "NoWriter"]
    } else {
        &["Drained"]
    };
    assert_eq!(
        outcomes.len(),
        1,
        "{label}: exit drain outcome {outcomes:?}, want one of {want:?}; \
         {acked_at_signal} tool calls acknowledged at the signal; stderr:\n{err}"
    );
    assert!(
        want.contains(&outcomes[0]),
        "{label}: exit drain outcome {outcomes:?}, want one of {want:?}; \
         {acked_at_signal} tool calls acknowledged at the signal; stderr:\n{err}"
    );
    if recs.is_empty() {
        // The signal beat the first delete: no row exists, so no TOOL call
        // may have been acknowledged. The initialize response (id 1) is
        // always acknowledged first and is not a tool call.
        let mut acked: Vec<u64> = resp.keys().copied().filter(|id| *id != 1).collect();
        acked.sort_unstable();
        assert!(
            acked.is_empty(),
            "{label}: tool-call ids {acked:?} acknowledged without a forensic row; {err}"
        );
        return;
    }
    assert_one_unbroken_chain(&recs);
    let row_ids: BTreeSet<String> = recs
        .iter()
        .filter(|r| r.kind == "memory_delete")
        .filter_map(|r| {
            r.payload
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect();
    assert_eq!(
        delete_rows(&recs),
        row_ids.len(),
        "{label}: every forensic delete row names one distinct id"
    );
    let missing: Vec<&String> = acked_delete_ids.difference(&row_ids).collect();
    let unacked: Vec<&String> = row_ids.difference(&acked_delete_ids).collect();
    assert!(
        missing.is_empty() && unacked.is_empty(),
        "{label}: forensic delete rows must name exactly the acknowledged deletes; \
         acknowledged without a row {missing:?}; row without an acknowledgement {unacked:?}; \
         stderr:\n{err}"
    );
}

/// B2 (pipelined form) — 120 requests are queued on stdin and SIGTERM lands
/// at a different point of the burst on every round (after `burst_cut(r)`
/// acknowledgements), so some request is in flight at the signal. Whatever
/// the point: every ACKNOWLEDGED store is durable, the forensic
/// `memory_delete` rows name exactly the ACKNOWLEDGED deletes (no processed
/// request went unacknowledged, no acknowledged one lost its row), the exit
/// drain finished, and the chain is unbroken.
#[test]
fn a_pipelined_burst_cut_by_sigterm_loses_no_acknowledged_write_4347() {
    for round in 0..BURST_ROUNDS {
        burst_round(&format!("round {round}"), burst_cut(round));
    }
}

/// #9906 — the slow path of the burst cell, repeated: SIGTERM only after
/// `BURST_STRESS_CUT` acknowledgements, when the most rows are queued behind
/// the writer. The exit drain must still finish within `EXIT_DRAIN_BUDGET`
/// and lose no acknowledged row.
#[test]
fn a_late_burst_cut_drains_every_acknowledged_row_within_the_budget_9906() {
    for iteration in 0..BURST_STRESS_ITERATIONS {
        burst_round(&format!("stress {iteration}"), BURST_STRESS_CUT);
    }
}

/// The tier every child of this file must serve: keyword needs no model, so
/// start-up never waits on an embedder download (#9906).
const CHILD_TIER: &str = "keyword";

/// #9906 — every MCP child of this file serves the keyword tier. The config
/// file's `tier = "keyword"` alone does not reach `mcp` (its `--tier` has a
/// clap default that shadows the file, #9913), so the spawn pins the tier on
/// the command line; this cell is red when it does not. Every cell spawns
/// through `spawn_mcp`, the one spawn site of this file.
#[test]
fn every_mcp_child_of_the_drain_cells_serves_the_keyword_tier_9906() {
    let home = sandbox();
    let mut s = Session::start(home.path());
    s.wait_stderr_contains(TIER_LINE);
    drop(s.stdin.take());
    let exit = s.wait_bounded();
    let err = s.stderr_text();
    assert_eq!(
        requested_tiers(&err),
        [CHILD_TIER],
        "requested tier lines; stderr:\n{err}"
    );
    assert_eq!(exit.code(), Some(0), "stdin EOF exit; stderr:\n{err}");
}

/// #4347 L-2 (negative check) - a child that exits at start-up makes each
/// start-up wait fail at once, with its exit status and stderr, instead of
/// burning the full `STARTUP_BOUND`. The child is the stop-handler refusal
/// (exits at start-up). Elapsed seconds are printed (`--nocapture`).
#[test]
fn a_child_that_exits_at_start_up_fails_every_start_up_wait_fast_4347() {
    for wait in ["stderr", "entered"] {
        let home = sandbox();
        let mut s = Session::attach(spawn_mcp(
            home.path(),
            &[(
                "AI_MEMORY_TEST_FAIL_STOP_SIGNAL_INSTALL",
                "SIGTERM".to_string(),
            )],
            &[],
        ));
        let dir = barrier_dir(home.path());
        let started = Instant::now();
        let msg = panic_text(|| {
            if wait == "stderr" {
                s.wait_stderr_contains("never-written-needle-4347");
            } else {
                s.wait_entered(&dir);
            }
        });
        let elapsed = started.elapsed();
        println!("L-2 negative check ({wait}): failed after {elapsed:?}: {msg}");
        assert!(
            msg.contains("the child exited"),
            "{wait}: must name the exit, not a timeout: {msg}"
        );
        assert!(
            msg.contains("refusing to start"),
            "{wait}: must carry the child's stderr: {msg}"
        );
        assert!(
            elapsed < Duration::from_secs(30),
            "{wait}: took {elapsed:?}; STARTUP_BOUND is {STARTUP_BOUND:?}"
        );
    }
}

/// The panic text of `f`, which must panic.
fn panic_text(f: impl FnOnce()) -> String {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(()) => panic!("the wait returned although it had to fail"),
        Err(p) => p
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| p.downcast_ref::<&str>().map(|m| (*m).to_string()))
            .unwrap_or_default(),
    }
}

/// #9906 F1 - the short deadline of the failure-path cells below (those cells
/// only; the real waits keep their long bounds).
const FAILURE_CELL_DEADLINE: Duration = Duration::from_secs(2);

/// Drive `wait_responses` to a failure against a child that never gets a
/// request: returns the exact panic text and whether the pid still existed
/// right after the panic (before the guard is dropped).
fn burst_wait_failure(extra_env: &[(&str, String)], marker: &str) -> (String, bool) {
    let home = sandbox();
    let mut guard = ChildGuard::new(spawn_mcp(home.path(), extra_env, &[]));
    let pid = guard.id();
    guard.wait_stderr_contains(marker, STARTUP_BOUND);
    let responses: Responses = Arc::new((Mutex::new(HashMap::new()), Condvar::new()));
    let text = panic_text(|| {
        wait_responses(
            &responses,
            &mut guard,
            FAILURE_CELL_DEADLINE,
            "a response that is never sent",
            |_| false,
        );
    });
    (text, pid_exists(pid))
}

/// #9906 F1 - a burst wait that hits its deadline kills and reaps the child
/// and panics with the child's stderr and the named deadline.
#[test]
fn a_burst_wait_that_hits_its_deadline_kills_the_child_and_reports_its_stderr_9906() {
    let (text, alive) = burst_wait_failure(&[], TIER_LINE);
    assert!(
        text.contains("requested tier = keyword"),
        "the panic must carry the child's stderr: {text}"
    );
    assert!(
        text.contains("no a response that is never sent within 2s"),
        "the panic must name the wait and its deadline: {text}"
    );
    assert!(
        !alive,
        "the child must be gone after the failed wait: {text}"
    );
}

/// #9906 F1 - a burst wait whose child exited names the exit and carries its
/// stderr.
#[test]
fn a_burst_wait_whose_child_exited_reports_its_stderr_9906() {
    let (text, alive) = burst_wait_failure(
        &[(
            "AI_MEMORY_TEST_FAIL_STOP_SIGNAL_INSTALL",
            "SIGTERM".to_string(),
        )],
        "refusing to start",
    );
    assert!(text.contains("the child exited"), "names the exit: {text}");
    assert!(
        text.contains("refusing to start"),
        "the panic must carry the child's stderr: {text}"
    );
    assert!(!alive, "the child must be reaped: {text}");
}

/// #9906 F1 - the guard reaps by construction: a guard dropped while its child
/// runs (the path of any panic, including ones added later) kills and reaps it.
#[test]
fn dropping_the_guard_kills_and_reaps_a_running_child_9906() {
    let home = sandbox();
    let mut guard = ChildGuard::new(spawn_mcp(home.path(), &[], &[]));
    let pid = guard.id();
    assert!(guard.is_running(), "the child runs before the drop");
    assert!(pid_exists(pid), "the pid exists before the drop");
    drop(guard);
    assert!(!pid_exists(pid), "the dropped guard must reap its child");
}

/// #9906 F1 - a request that is never answered fails the request wait with
/// the child's stderr and the named bound, never a hang.
#[test]
fn a_bounded_line_read_that_hits_its_deadline_reports_stderr_and_kills_9906() {
    let home = sandbox();
    let mut s = Session::attach(spawn_mcp(home.path(), &[], &[]));
    let pid = s.guard.id();
    s.wait_stderr_contains(TIER_LINE);
    let text = panic_text(|| {
        let _ = s.guard.recv_line(
            &s.lines,
            FAILURE_CELL_DEADLINE,
            "a response that is never sent",
        );
    });
    assert!(
        text.contains("no a response that is never sent within 2s")
            && text.contains("requested tier = keyword"),
        "bound and stderr named: {text}"
    );
    assert!(!pid_exists(pid), "the child must be reaped: {text}");
}

/// #9864 — the directory of the writer hold for one cell.
fn hold_dir(home: &Path) -> PathBuf {
    let dir = home.join("writer-hold");
    std::fs::create_dir_all(&dir).expect("create writer hold dir");
    dir
}

/// #9864 — wait (bounded, on a condition) until `n` forensic delete rows are
/// on disk, so a hold created next cannot catch a handshake row.
fn wait_delete_rows(s: &mut Session, home: &Path, n: usize) {
    let deadline = Instant::now() + STARTUP_BOUND;
    while delete_rows(&rows(home)) < n {
        s.fail_if_exited("the handshake rows");
        assert!(
            Instant::now() < deadline,
            "the handshake rows never reached disk"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// #9864 — the JSON-RPC code of the not-durable reply, written by hand.
const AUDIT_NOT_DURABLE_CODE: i64 = -32_010;

/// #9864 — a reply acknowledges its request unless it is the named
/// not-durable error (`-32010`, the only reply that says "not acknowledged").
fn acknowledged(resp: &Value) -> bool {
    resp.get("error")
        .and_then(|e| e.get("code"))
        .and_then(Value::as_i64)
        != Some(AUDIT_NOT_DURABLE_CODE)
}

/// #9864 — an acknowledgement is written only after the forensic row is
/// durable. The writer is held (a hold file, not a sleep) with the delete's
/// row queued and nothing on disk; SIGTERM then runs the exit drain, which
/// times out on the held writer. Every delete the child acknowledged must
/// still have its forensic row on disk after exit. The carrier acknowledges
/// once the row is QUEUED, so the held row is acknowledged and lost (CI run
/// 44973448614: left 6, right 31).
#[test]
fn an_acknowledged_delete_keeps_its_forensic_row_past_the_exit_drain_9864() {
    let home = sandbox();
    let dir = hold_dir(home.path());
    let mut s = Session::start_with(
        home.path(),
        &[
            (TEST_FORENSIC_WRITER_DELAY_ENV, "0".to_string()),
            (TEST_FORENSIC_WRITER_HOLD_DIR_ENV, dir.display().to_string()),
        ],
    );
    wait_delete_rows(&mut s, home.path(), 1);
    std::fs::write(dir.join(TEST_FORENSIC_WRITER_HOLD_FILE), b"hold\n").expect("create hold");
    // The handshake's delete is acknowledged and on disk.
    let mut acked_deletes = 1_usize;
    let resp = s.request(&json!({"jsonrpc":"2.0","id":100,"method":"tools/call",
        "params":{"name":"memory_delete","arguments":{
            "id":"00000000-0000-4000-8000-000000009864"}}}));
    assert_eq!(resp.get("id"), Some(&json!(100)), "no reply: {resp}");
    if acknowledged(&resp) {
        acked_deletes += 1;
    }
    s.signal("TERM");
    let status = s.wait_bounded();
    let err = s.stderr_text();
    assert_eq!(
        status.code(),
        Some(SIGTERM_CODE),
        "SIGTERM exit code; stderr: {err}"
    );
    let recs = rows(home.path());
    assert_eq!(
        delete_rows(&recs),
        acked_deletes,
        "every acknowledged delete must have its forensic row after SIGTERM \
         (reply: {resp}); stderr: {err}"
    );
    assert_one_unbroken_chain(&recs);
    assert_acked_write_durable(home.path());
}

/// #9864 — how a mixed burst is ended.
#[derive(Clone, Copy, Debug)]
enum Stop {
    /// Graceful: the exit drain runs.
    Term,
    /// Ungraceful: nothing runs after the signal.
    Kill,
}

/// #9864 — rounds per mixed burst cell (the vote's K-3 asks for 30).
const MIXED_ROUNDS: u64 = 30;
/// #9864 — requests per mixed burst.
const MIXED_BURST: u64 = 32;
/// #9864 — the cut points cycle through this many milliseconds.
const MIXED_CUT_SPAN_MS: u64 = 700;
/// #9864 — the cut the vote names: the signal 400 ms into the burst.
const MIXED_FIRST_CUT_MS: u64 = 400;
const MIXED_NAMESPACE: &str = "t9864";
const LINK_SOURCE_TITLE: &str = "link-source-9864";
const LINK_TARGET_TITLE: &str = "link-target-9864";

fn memory_id(home: &Path, title: &str) -> String {
    let conn = rusqlite::Connection::open(db_path(home)).expect("open db");
    conn.query_row("SELECT id FROM memories WHERE title = ?1", [title], |r| {
        r.get(0)
    })
    .expect("memory id")
}

fn memory_content(home: &Path, id: &str) -> String {
    let conn = rusqlite::Connection::open(db_path(home)).expect("open db");
    conn.query_row("SELECT content FROM memories WHERE id = ?1", [id], |r| {
        r.get(0)
    })
    .expect("memory content")
}

fn link_count(home: &Path, source: &str, target: &str) -> i64 {
    let conn = rusqlite::Connection::open(db_path(home)).expect("open db");
    conn.query_row(
        "SELECT COUNT(*) FROM memory_links WHERE source_id = ?1 AND target_id = ?2",
        [source, target],
        |r| r.get(0),
    )
    .expect("count links")
}

/// The `k`-th request of a mixed burst: store, update, delete, link in turn.
fn mixed_request(round: u64, k: u64, source: &str, target: &str) -> Value {
    let id = BURST_BASE_ID + k;
    let (name, args) = match k % 4 {
        0 => (
            "memory_store",
            json!({"title":format!("mixed-{round}-{id}"),"content":"burst",
                   "namespace":MIXED_NAMESPACE,"tier":"long"}),
        ),
        1 => (
            "memory_update",
            json!({"id":source,"content":format!("update-{id}")}),
        ),
        2 => (
            "memory_delete",
            json!({"id":format!("00000000-0000-4000-8000-{id:012}")}),
        ),
        _ => (
            "memory_link",
            json!({"source_id":source,"target_id":target,"relation":"related_to"}),
        ),
    };
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
           "params":{"name":name,"arguments":args}})
}

/// #9864 K-3 — a pipelined burst of every write kind (store, update, delete,
/// link) cut by `stop` at a different instant each round. Whatever the
/// timing, everything acknowledged is on disk: each acknowledged store's
/// memory, the content of an update at least as late as the last
/// acknowledged one, the link once any link was acknowledged (and never
/// twice: K-2), and at least one forensic delete row per acknowledged delete.
/// After SIGTERM the delete rows EQUAL the acknowledged deletes (the in-flight
/// request is answered inside the stop budget) and the chain is unbroken.
fn mixed_burst_cut(stop: Stop) {
    for round in 0..MIXED_ROUNDS {
        let home = sandbox();
        let mut s = Session::start_with(
            home.path(),
            &[(TEST_FORENSIC_WRITER_DELAY_ENV, "0".to_string())],
        );
        for (rid, title) in [(10_u64, LINK_SOURCE_TITLE), (11, LINK_TARGET_TITLE)] {
            let r = s.request(&json!({"jsonrpc":"2.0","id":rid,"method":"tools/call",
                "params":{"name":"memory_store","arguments":{
                    "title":title,"content":"seed","namespace":MIXED_NAMESPACE,"tier":"long"}}}));
            assert!(r.get("error").is_none(), "seed store: {r}");
        }
        let source = memory_id(home.path(), LINK_SOURCE_TITLE);
        let target = memory_id(home.path(), LINK_TARGET_TITLE);
        let mut payload = String::new();
        for k in 0..MIXED_BURST {
            payload.push_str(&mixed_request(round, k, &source, &target).to_string());
            payload.push('\n');
        }
        let stdin = s.stdin.take().expect("stdin");
        let writer = std::thread::spawn(move || {
            child_stdin_report::write_burst_ignoring_signal_eof(stdin, payload.as_bytes())
        });
        let cut_ms = if round == 0 {
            MIXED_FIRST_CUT_MS
        } else {
            (round * 47) % MIXED_CUT_SPAN_MS
        };
        std::thread::sleep(Duration::from_millis(cut_ms));
        match stop {
            Stop::Term => s.signal("TERM"),
            Stop::Kill => s.signal("KILL"),
        }
        let status = s.wait_bounded();
        let _stdin = writer.join().expect("writer thread");
        // The replies of MIXED_BURST requests fit the pipe buffer, so the
        // child never blocks on stdout; read them all after it exited.
        let mut resp = std::collections::HashMap::new();
        while let Some(v) = s.read_response() {
            if let Some(id) = v.get("id").and_then(Value::as_u64) {
                resp.insert(id, v);
            }
        }
        let err = s.stderr_text();
        match stop {
            Stop::Term => assert_eq!(status.code(), Some(SIGTERM_CODE), "round {round}: {err}"),
            Stop::Kill => assert_eq!(
                std::os::unix::process::ExitStatusExt::signal(&status),
                Some(libc::SIGKILL),
                "round {round}"
            ),
        }
        let mut acked_deletes = 1_usize; // the handshake's delete
        let mut last_update = None;
        let mut any_link = false;
        for k in 0..MIXED_BURST {
            let id = BURST_BASE_ID + k;
            let Some(r) = resp.get(&id).filter(|r| acknowledged(r)) else {
                continue;
            };
            // A delete of an unknown id is refused by its gate, but its
            // forensic row is written first, so any acknowledged reply
            // counts; every other kind counts when it succeeded.
            let succeeded =
                r.get("error").is_none() && r["result"]["isError"].as_bool() != Some(true);
            assert!(
                k % 4 == 2 || succeeded,
                "round {round}: request {id} failed: {r}"
            );
            match k % 4 {
                0 => assert_eq!(
                    count_title(home.path(), &format!("mixed-{round}-{id}")),
                    1,
                    "round {round}: acknowledged store {id} lost; {err}"
                ),
                1 => last_update = Some(id),
                2 => acked_deletes += 1,
                _ => any_link = true,
            }
        }
        if let Some(want) = last_update {
            let content = memory_content(home.path(), &source);
            let got: u64 = content
                .strip_prefix("update-")
                .and_then(|n| n.parse().ok())
                .unwrap_or_else(|| panic!("round {round}: update {want} lost: {content:?}"));
            assert!(
                got >= want,
                "round {round}: update {want} lost, content is update {got}"
            );
        }
        let links = link_count(home.path(), &source, &target);
        assert!(
            links <= 1,
            "round {round}: a retried link made {links} links (K-2)"
        );
        if any_link {
            assert_eq!(links, 1, "round {round}: an acknowledged link was lost");
        }
        let recs = rows(home.path());
        match stop {
            Stop::Term => {
                assert_eq!(
                    delete_rows(&recs),
                    acked_deletes,
                    "round {round} (cut {cut_ms} ms): forensic delete rows must equal \
                     acknowledged deletes after SIGTERM; {err}"
                );
                assert_one_unbroken_chain(&recs);
            }
            Stop::Kill => assert!(
                delete_rows(&recs) >= acked_deletes,
                "round {round} (cut {cut_ms} ms): {} forensic delete rows on disk, \
                 {acked_deletes} deletes acknowledged before SIGKILL",
                delete_rows(&recs)
            ),
        }
        assert_acked_write_durable(home.path());
    }
}

#[test]
fn a_mixed_burst_cut_by_sigterm_keeps_every_acknowledged_write_9864() {
    mixed_burst_cut(Stop::Term);
}

#[test]
fn a_mixed_burst_cut_by_sigkill_keeps_every_acknowledged_write_9864() {
    mixed_burst_cut(Stop::Kill);
}

/// #6142 (TEST-02) - a child that wrote the awaited line and then exited must
/// not fail the wait just because the stderr reader thread had not yet
/// appended that line when `try_wait` reported the exit. The reader is held
/// shut (`attach_gated`) until the child is observed exited, so the
/// "exited, buffer still empty" state is fixed rather than a race. The awaited
/// line is one the refusing child DOES print; the wait must return, not panic.
#[test]
fn a_child_that_exits_after_writing_the_awaited_line_does_not_false_red_the_wait_6142() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let home = sandbox();
    let gate = Arc::new(AtomicBool::new(false));
    let mut s = Session::attach_gated(
        spawn_mcp(
            home.path(),
            &[(
                "AI_MEMORY_TEST_FAIL_STOP_SIGNAL_INSTALL",
                "SIGTERM".to_string(),
            )],
            &[],
        ),
        Arc::clone(&gate),
    );
    let deadline = Instant::now() + STARTUP_BOUND;
    while s.guard.is_running() {
        assert!(Instant::now() < deadline, "the refusing child never exited");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        s.guard.stderr_so_far().is_empty(),
        "precondition: the reader is gated, the buffer is still empty"
    );
    let opener = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        gate.store(true, Ordering::Release);
    });
    s.wait_stderr_contains("refusing to start");
    opener.join().expect("opener thread");
}

/// #6142 (TEST-02) - pins the `wait_entered` re-check. The child has exited and
/// the `entered` marker is absent when the wait starts; a helper thread then
/// writes the marker and opens the gate. The wait's loop check sees no marker,
/// `is_running` sees the exit, `stderr_final()` blocks on the gated reader, and
/// the re-check runs only after the marker exists, so the wait must return.
#[test]
fn a_child_that_exits_after_writing_the_entered_marker_does_not_false_red_the_wait_6142() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let home = sandbox();
    let dir = barrier_dir(home.path());
    let gate = Arc::new(AtomicBool::new(false));
    let mut s = Session::attach_gated(
        spawn_mcp(
            home.path(),
            &[(
                "AI_MEMORY_TEST_FAIL_STOP_SIGNAL_INSTALL",
                "SIGTERM".to_string(),
            )],
            &[],
        ),
        Arc::clone(&gate),
    );
    let deadline = Instant::now() + STARTUP_BOUND;
    while s.guard.is_running() {
        assert!(Instant::now() < deadline, "the refusing child never exited");
        std::thread::sleep(Duration::from_millis(10));
    }
    let marker = dir.join("entered");
    assert!(
        !marker.exists(),
        "precondition: the marker is not written yet"
    );
    let opener = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        std::fs::write(&marker, b"x").expect("write the entered marker");
        gate.store(true, Ordering::Release);
    });
    s.wait_entered(&dir);
    opener.join().expect("opener thread");
}
