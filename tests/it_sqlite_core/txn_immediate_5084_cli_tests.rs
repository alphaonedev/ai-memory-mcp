// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #5084 (CLI-path tests relocated from `ai_memory::storage::txn_immediate_5084_tests`,
//! #10749 Phase 3C A13).

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use ai_memory::models::{Memory, Tier};
use ai_memory::storage::{insert, open, set_open_trace_5084_for_test};

thread_local! {
    static HOOK_5084: RefCell<Option<(std::path::PathBuf, Rc<Cell<bool>>)>> = const { RefCell::new(None) };
    /// `None`: the hook fires at the first write statement. `Some(n)`: only
    /// `INSERT INTO memories` statements count, and the hook fires at the
    /// `(n + 1)`th (used to land inside `mine`'s SECOND chunk transaction).
    static SKIP_INSERTS_5084: Cell<Option<usize>> = const { Cell::new(None) };
}

fn is_write_statement(sql: &str) -> bool {
    let s = sql.trim_start();
    ["UPDATE", "INSERT", "DELETE", "REPLACE"]
        .iter()
        .any(|p| s.starts_with(p))
}

fn trace_cb_5084(sql: &str) {
    if !is_write_statement(sql) {
        return;
    }
    if let Some(skip) = SKIP_INSERTS_5084.with(Cell::get) {
        if !sql.trim_start().starts_with("INSERT INTO memories") {
            return;
        }
        if skip > 0 {
            SKIP_INSERTS_5084.with(|c| c.set(Some(skip - 1)));
            return;
        }
    }
    if let Some((path, flag)) = HOOK_5084.with(|h| h.borrow_mut().take()) {
        let Ok(b) = open(&path) else { return };
        // A short timeout: on the fixed tip the function holds the write
        // lock, so B must be refused rather than wait out the default.
        if b.busy_timeout(Duration::from_millis(150)).is_err() {
            return;
        }
        flag.set(insert(&b, &memory_5084("interleaved-writer-5084")).is_ok());
    }
}

fn memory_5084(title: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "txn-5084".to_string(),
        title: title.to_string(),
        content: format!("body {title}"),
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        created_at: now.clone(),
        updated_at: now,
        ..Memory::default()
    }
}

fn install_hook_5084(path: &std::path::Path) -> Rc<Cell<bool>> {
    let committed = Rc::new(Cell::new(false));
    let flag = Rc::clone(&committed);
    let path = path.to_path_buf();
    HOOK_5084.with(|h| {
        *h.borrow_mut() = Some((path, flag));
    });
    committed
}

fn take_hook_fired_5084() -> bool {
    SKIP_INSERTS_5084.with(|c| c.set(None));
    HOOK_5084.with(|h| h.borrow_mut().take()).is_none()
}

fn arm_on_open_5084(path: &std::path::Path, skip_inserts: Option<usize>) -> Rc<Cell<bool>> {
    SKIP_INSERTS_5084.with(|c| c.set(skip_inserts));
    let committed = install_hook_5084(path);
    set_open_trace_5084_for_test(Some(trace_cb_5084));
    committed
}

#[must_use = "assert the hook fired, or the race test can pass vacuously"]
fn disarm_on_open_5084() -> bool {
    set_open_trace_5084_for_test(None);
    take_hook_fired_5084()
}

fn run_path_race<T>(
    skip_inserts: Option<usize>,
    seed: impl FnOnce(&std::path::Path),
    f: impl FnOnce(&std::path::Path) -> T,
) -> (T, bool) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("race-5084.db");
    seed(&path);
    let committed = arm_on_open_5084(&path, skip_inserts);
    let out = f(&path);
    assert!(
        disarm_on_open_5084(),
        "#5084: the interleaving hook never fired, so this race test proved nothing"
    );
    (out, committed.get())
}

#[test]
fn run_repair_schema_version_is_immediate_5084() {
    let (out, b_committed) = run_path_race(
        None,
        |path| {
            let Ok(conn) = open(path) else {
                panic!("#5084: seed open failed");
            };
            drop(conn);
        },
        |path| {
            let mut so: Vec<u8> = Vec::new();
            let mut se: Vec<u8> = Vec::new();
            let code = {
                let mut cli_out = ai_memory::cli::CliOutput::from_std(&mut so, &mut se);
                ai_memory::cli::doctor::run_repair_schema_version(
                    path,
                    ai_memory::storage::migrations::current_schema_version(),
                    &mut cli_out,
                )
            };
            (code, String::from_utf8_lossy(&se).into_owned())
        },
    );
    assert!(
        matches!(out.0, Ok(0)) && !b_committed,
        "#5084 run_repair_schema_version: stderr={} b_committed={b_committed}",
        out.1
    );
}

fn write_claude_export_5084(dir: &std::path::Path, conversations: usize) -> std::path::PathBuf {
    let mut body = String::new();
    for i in 0..conversations {
        let conv = serde_json::json!({
            "uuid": format!("conv-{i}"),
            "name": format!("Conversation number {i}"),
            "created_at": "2026-01-01T00:00:00.000Z",
            "updated_at": "2026-01-01T00:00:00.000Z",
            "chat_messages": [
                {"uuid": format!("a{i}"), "text": "hello", "sender": "human", "created_at": "2026-01-01T00:00:00.000Z"},
                {"uuid": format!("b{i}"), "text": "hi", "sender": "assistant", "created_at": "2026-01-01T00:00:00.000Z"},
                {"uuid": format!("c{i}"), "text": "bye", "sender": "human", "created_at": "2026-01-01T00:00:00.000Z"}
            ]
        });
        body.push_str(&conv.to_string());
        body.push('\n');
    }
    let path = dir.join("claude.jsonl");
    std::fs::write(&path, body).expect("write export");
    path
}

/// Run `mine` over `conversations` conversations with the interleaver firing at
/// the `(skip_inserts + 1)`th memory INSERT. `mine` counts a failed store as a
/// warning and returns Ok, so the failure shows up on stderr and in the count.
fn mine_race_5084(conversations: usize, skip_inserts: usize) -> (String, i64, bool) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("ai-memory.db");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let export_dir = tempfile::tempdir().expect("export dir");
    let export = write_claude_export_5084(export_dir.path(), conversations);
    let cfg = ai_memory::config::AppConfig::default();
    let committed = arm_on_open_5084(&db_path, Some(skip_inserts));
    let result = {
        let mut out = ai_memory::cli::CliOutput::from_std(&mut stdout, &mut stderr);
        ai_memory::cli::io::mine(
            &db_path,
            ai_memory::cli::io::MineArgs {
                path: export,
                format: "claude".to_string(),
                namespace: Some("mine-5084".to_string()),
                tier: "mid".to_string(),
                min_messages: 3,
                dry_run: false,
                on_conflict: ai_memory::cli::io::OnConflict::Version,
            },
            false,
            &cfg,
            Some("miner"),
            &mut out,
        )
    };
    assert!(
        disarm_on_open_5084(),
        "#5084: the interleaving hook never fired, so this race test proved nothing"
    );
    assert!(result.is_ok(), "#5084: mine must succeed");
    let stderr = String::from_utf8(stderr).expect("stderr utf-8");
    let Ok(reopened) = open(&db_path) else {
        panic!("#5084: reopen failed");
    };
    let stored: i64 = reopened
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = 'mine-5084'",
            [],
            |r| r.get(0),
        )
        .expect("count");
    (stderr, stored, committed.get())
}

fn run_mine_in_sandbox(test_name: &str, conversations: usize, skip_inserts: usize) {
    const ROLE_ENV: &str = "AI_MEMORY_TEST_5084_MINE_CHILD";
    if std::env::var_os(ROLE_ENV).is_none() {
        let sandbox = crate::sandboxed_child::TestSandbox::new();
        let output = crate::sandboxed_child::spawn_test_child(
            &sandbox,
            &format!("txn_immediate_5084_cli_tests::{test_name}"),
            &[
                (ROLE_ENV, "1"),
                ("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "0"),
            ],
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "isolated child failed ({:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        );
        return;
    }
    let (stderr, stored, b_committed) = mine_race_5084(conversations, skip_inserts);
    let want = i64::try_from(conversations).expect("conversations fits i64");
    assert!(
        !b_committed && stored == want && !stderr.contains("failed to store"),
        "#5084 {test_name}: b_committed={b_committed} stored={stored} stderr={stderr}"
    );
}

#[test]
fn mine_first_chunk_is_immediate_5084() {
    run_mine_in_sandbox("mine_first_chunk_is_immediate_5084", 2, 0);
}

#[test]
fn mine_second_chunk_is_immediate_5084() {
    // The chunk is closed and reopened after every 100 imports; the interleaver
    // fires at the 101st INSERT, i.e. inside the REOPENED transaction.
    run_mine_in_sandbox("mine_second_chunk_is_immediate_5084", 101, 100);
}
