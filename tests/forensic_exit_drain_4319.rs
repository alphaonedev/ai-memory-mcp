// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #4319 — a forensic row is never lost because its process exited.
//!
//! `governance::audit::append_row` advanced the chain head and only ENQUEUED
//! the row to the background writer (#1472); nothing drained that queue
//! before exit, so a short-lived command could exit with its row still
//! queued: 41 contended `archive purge` runs left 38 rows (r1). The vote
//! (decision 5c424459) chose: every process writes its rows INLINE before
//! recording returns, except the long-running request servers (`serve`,
//! `mcp`), which keep the background writer and drain it at exit, bounded.
//!
//! The debug-build knob `AI_MEMORY_TEST_FORENSIC_WRITER_DELAY_MS` delays the
//! background writer, which turns "the process exits while its row is still
//! queued" from a race into a certainty. Red on the carrier: with the delay,
//! every short-lived run loses its row.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use ai_memory::governance::audit::{
    CHAIN_HEAD_PREV_HASH, ForensicDecision, TEST_FORENSIC_WRITER_DELAY_ENV,
};
use serde_json::{Value, json};
// #9906 F1: the one guard of every spawned child, shared by the three drain
// test files.
#[path = "common/mcp_child_guard.rs"]
mod mcp_child_guard;
use mcp_child_guard::{ChildGuard, TIER_LINE, requested_tiers, spawn_line_reader};

/// The namespace every probe purges (the forensic row is written before the
/// storage call, so an empty archive is fine).
const PROBE_NAMESPACE: &str = "t4319";

/// Writer delay that makes a queued row certainly outlive a short process.
const WRITER_DELAY_MS: &str = "400";

/// #9906 — the tier every child serves (config file and `mcp --tier`).
const CHILD_TIER: &str = "keyword";

/// Short-lived runs per cell.
const RUNS: usize = 12;

fn sandbox() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    std::fs::create_dir_all(&root).expect("create test scratch root");
    tempfile::tempdir_in(root).expect("isolated test directory")
}

fn forensic_dir(home: &Path) -> PathBuf {
    home.join("audit")
}

/// The CLI, isolated: its own config (flat trail off, forensic dir here),
/// its own key dir, the given extra env.
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn command(home: &Path, env: &[(&str, &str)]) -> Command {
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
        );
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.current_dir(home)
        .arg("--db")
        .arg(home.join("forensic.db"));
    cmd
}

fn purge(home: &Path, env: &[(&str, &str)]) {
    let out = command(home, env)
        .args(["archive", "purge", "--namespace", PROBE_NAMESPACE])
        .output()
        .expect("run archive purge");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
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

/// `RUNS` short-lived commands, each one forensic row, with the background
/// writer slowed so a queued row certainly outlives its process: every row
/// must still be on disk. Red on the carrier (each process exited with its
/// row in the queue: 0 rows).
#[test]
fn short_lived_commands_never_lose_their_forensic_row_4319() {
    let home = sandbox();
    let env = [(TEST_FORENSIC_WRITER_DELAY_ENV, WRITER_DELAY_MS)];
    for _ in 0..RUNS {
        purge(home.path(), &env);
    }
    let recs = rows(home.path());
    assert_eq!(
        recs.len(),
        RUNS,
        "every short-lived run must leave its forensic row ({} of {RUNS})",
        recs.len()
    );
    assert_one_unbroken_chain(&recs);
}

/// Control: without the delay the same holds (the inline path is the normal
/// path, not a test artefact).
#[test]
fn short_lived_commands_write_their_row_without_the_delay_4319() {
    let home = sandbox();
    for _ in 0..RUNS {
        purge(home.path(), &[]);
    }
    let recs = rows(home.path());
    assert_eq!(recs.len(), RUNS);
    assert_one_unbroken_chain(&recs);
}

/// How long a child may take to answer one request line (start-up included:
/// scheduler-bound on a loaded host, so generous, but a bound).
const RESPONSE_BOUND: Duration = Duration::from_secs(300);

/// How long a child may take to exit after stdin EOF (its exit drain is
/// bounded by `EXIT_DRAIN_BUDGET`).
const EXIT_BOUND: Duration = Duration::from_secs(60);

/// The one spawn site of an `mcp` child in this file: the guard owns it, so
/// every failed wait kills and reaps it and reports its stderr (#9906 F1).
fn spawn_mcp(home: &Path, env: &[(&str, &str)]) -> ChildGuard {
    let child = command(home, env)
        // #9906 — the tier on the command line: `mcp --tier` has a clap default
        // that shadows the config file's tier (#9913).
        .args(["mcp", "--profile", "full", "--tier", CHILD_TIER])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    ChildGuard::new(child)
}

/// The background mode: `mcp` queues its rows on the background writer, and
/// the exit drain must persist them when the process ends (stdin EOF), even
/// with the writer slowed. Red on the carrier: the row was still queued.
#[test]
fn mcp_drains_its_queued_forensic_rows_at_exit_4319() {
    let home = sandbox();
    let mut guard = spawn_mcp(
        home.path(),
        &[(TEST_FORENSIC_WRITER_DELAY_ENV, WRITER_DELAY_MS)],
    );
    let mut stdin = guard.take_stdin().expect("stdin");
    let lines = spawn_line_reader(guard.take_stdout().expect("stdout"));
    let mut request = |req: &Value| -> Value {
        guard.write_line(&mut stdin, "request", &req.to_string());
        let Some(line) = guard.recv_line(&lines, RESPONSE_BOUND, "a response line") else {
            guard.fail("a response line (stdout closed)", None)
        };
        serde_json::from_str(&line).expect("json response")
    };
    let init = request(
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":"2024-11-05","capabilities":{},
        "clientInfo":{"name":"probe4319","version":"1"}}}),
    );
    assert!(init.get("error").is_none(), "initialize: {init}");
    // `memory_delete` records its forensic row before the permission gate,
    // so a delete of an id that does not exist still writes one row.
    let _ = request(
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
        "name":"memory_delete","arguments":{"id":"00000000-0000-4000-8000-000000004319"}}}),
    );
    drop(stdin);
    let status = guard.wait_exit_bounded(EXIT_BOUND, "mcp to exit after stdin EOF");
    assert!(status.success(), "mcp exit status: {status}");

    let recs = rows(home.path());
    assert!(
        recs.iter().any(|r| r.kind == "memory_delete"),
        "the row queued by the mcp process must be on disk after it exits; rows: {:?}",
        recs.iter().map(|r| r.kind.clone()).collect::<Vec<_>>()
    );
    assert_one_unbroken_chain(&recs);
}

/// #9906 — the `mcp` child of this file serves the keyword tier. The config
/// file's `tier = "keyword"` alone does not reach `mcp` (#9913), so the spawn
/// pins it on the command line; this cell is red when it does not.
#[test]
fn the_mcp_child_serves_the_keyword_tier_9906() {
    let home = sandbox();
    let mut guard = spawn_mcp(home.path(), &[]);
    guard.wait_stderr_contains(TIER_LINE, RESPONSE_BOUND);
    drop(guard.take_stdin());
    let status = guard.wait_exit_bounded(EXIT_BOUND, "mcp to exit after stdin EOF");
    let err = guard.stderr_final();
    assert_eq!(
        requested_tiers(&err),
        [CHILD_TIER],
        "requested tier lines; stderr:\n{err}"
    );
    assert!(
        status.success(),
        "mcp exit status: {status}; stderr:\n{err}"
    );
}
