// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! CLI-layer `#5084` BEGIN IMMEDIATE interleaving regressions split out of
//! `crates/ai-memory-store-sqlite/src/storage/txn_immediate_5084_tests.rs`
//! (#10749 Phase 3C Wave 5b) so L3b does not depend on `crate::cli`.

use super::open;
use crate::storage::txn_immediate_5084_tests::{
    arm_on_open_5084, disarm_on_open_5084, run_path_race,
};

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
                let mut cli_out = crate::cli::CliOutput::from_std(&mut so, &mut se);
                crate::cli::doctor::run_repair_schema_version(
                    path,
                    crate::storage::migrations::current_schema_version(),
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
    let mut env = crate::cli::test_utils::TestEnv::fresh();
    let db_path = env.db_path.clone();
    let export_dir = tempfile::tempdir().expect("export dir");
    let export = write_claude_export_5084(export_dir.path(), conversations);
    let cfg = crate::config::AppConfig::default();
    let committed = arm_on_open_5084(&db_path, Some(skip_inserts));
    let result = {
        let mut out = env.output();
        crate::cli::io::mine(
            &db_path,
            crate::cli::io::MineArgs {
                path: export,
                format: "claude".to_string(),
                namespace: Some("mine-5084".to_string()),
                tier: "mid".to_string(),
                min_messages: 3,
                dry_run: false,
                on_conflict: crate::cli::io::OnConflict::Version,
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
    let stderr = env.stderr_str().to_string();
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

#[test]
fn mine_first_chunk_is_immediate_5084() {
    let (stderr, stored, b_committed) = mine_race_5084(2, 0);
    assert!(
        !b_committed && stored == 2 && !stderr.contains("failed to store"),
        "#5084 mine (first chunk): b_committed={b_committed} stored={stored} stderr={stderr}"
    );
}

#[test]
fn mine_second_chunk_is_immediate_5084() {
    // The chunk is closed and reopened after every 100 imports; the interleaver
    // fires at the 101st INSERT, i.e. inside the REOPENED transaction.
    let (stderr, stored, b_committed) = mine_race_5084(101, 100);
    assert!(
        !b_committed && stored == 101 && !stderr.contains("failed to store"),
        "#5084 mine (second chunk): b_committed={b_committed} stored={stored} stderr={stderr}"
    );
}
