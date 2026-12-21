// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `cli::shell::handle_command`.
//!
//! The `with_stdin_lines` helper (`STDIN_LOCK`, `libc` fd-0 redirect) and the
//! three `shell_run_*` tests remain in `src/cli/shell.rs` so the pinned
//! static, libc census rows, and `check-test-stdin-reads.sh` carve-out stay
//! anchored there.

use super::*;
use crate::cli::test_utils::{TestEnv, seed_memory};

fn fresh_conn(env: &TestEnv) -> Connection {
    // Seed at least once so the schema is materialised, then reopen.
    seed_memory(&env.db_path, "shell-ns", "seed", "seed-content");
    db::open(&env.db_path).unwrap()
}

#[test]
fn test_shell_quit_command_returns_quit() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let action = handle_command(&["quit"], &conn, &mut out);
    assert_eq!(action, ShellAction::Quit);
    let action = handle_command(&["exit"], &conn, &mut out);
    assert_eq!(action, ShellAction::Quit);
    let action = handle_command(&["q"], &conn, &mut out);
    assert_eq!(action, ShellAction::Quit);
}

#[test]
fn test_shell_recall_runs_recall() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let action = handle_command(&["recall", "seed"], &conn, &mut out);
    assert_eq!(action, ShellAction::Continue);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("result(s)"));
}

#[test]
fn test_shell_recall_empty_args_writes_usage() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["recall"], &conn, &mut out);
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("usage: recall"));
}

#[test]
fn test_shell_search_runs_search() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let action = handle_command(&["search", "seed"], &conn, &mut out);
    assert_eq!(action, ShellAction::Continue);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("result(s)"));
}

#[test]
fn test_shell_help_writes_help_text() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["help"], &conn, &mut out);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("recall"));
    assert!(stdout_str.contains("search"));
    assert!(stdout_str.contains("quit"));
}

#[test]
fn test_shell_unknown_command_writes_error() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let action = handle_command(&["frobnicate"], &conn, &mut out);
    assert_eq!(action, ShellAction::Continue);
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("unknown command"));
}

#[test]
fn test_shell_empty_parts_continues() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let action = handle_command(&[], &conn, &mut out);
    assert_eq!(action, ShellAction::Continue);
}

#[test]
fn test_shell_list_runs_list() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let action = handle_command(&["list"], &conn, &mut out);
    assert_eq!(action, ShellAction::Continue);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("memory(ies)"));
}

#[test]
fn test_shell_namespaces_runs() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let action = handle_command(&["namespaces"], &conn, &mut out);
    assert_eq!(action, ShellAction::Continue);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("shell-ns"));
}

#[test]
fn test_shell_get_invalid_id_writes_error() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    // Trigger "id contains invalid characters" via a control character.
    handle_command(&["get", "bad\x07id"], &conn, &mut out);
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("invalid id"), "stderr: {stderr_str}");
}

#[test]
fn test_shell_get_missing_arg_writes_usage() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["get"], &conn, &mut out);
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("usage: get"));
}

#[test]
fn test_shell_delete_missing_arg() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["delete"], &conn, &mut out);
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("usage: delete"));
}

// ----------------------------------------------------------------
// L0.7-3 chunk-e2 — coverage uplift to ≥95%.
// ----------------------------------------------------------------

/// Look up a seeded memory id directly so we can drive the
/// `get`/`delete` happy paths without guessing UUIDs.
fn lookup_seeded_id(env: &TestEnv) -> String {
    let conn = db::open(&env.db_path).unwrap();
    let all = db::export_all(&conn).unwrap();
    all.first()
        .expect("seed should have inserted one row")
        .id
        .clone()
}

#[test]
fn shell_recall_emits_result_row_with_score() {
    let _guard = crate::identity::agent_id_env_test_lock();
    // Drives the recall result-printing branch (lines 67-79). The
    // seed memory's title matches "seed" so we get a hit.
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let action = handle_command(&["recall", "seed"], &conn, &mut out);
    assert_eq!(action, ShellAction::Continue);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("score="), "got: {stdout_str}");
    // Result count line at the end.
    assert!(stdout_str.contains("result(s)"));
}

#[test]
fn shell_recall_r_alias_works() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let action = handle_command(&["r", "seed"], &conn, &mut out);
    assert_eq!(action, ShellAction::Continue);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("result(s)"));
}

#[test]
fn shell_search_emits_result_row() {
    let _guard = crate::identity::agent_id_env_test_lock();
    // Drives the search result-printing branch (lines 94-103).
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let action = handle_command(&["search", "seed"], &conn, &mut out);
    assert_eq!(action, ShellAction::Continue);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("p="), "got: {stdout_str}");
    assert!(stdout_str.contains("result(s)"));
}

#[test]
fn shell_search_empty_args_writes_usage() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let action = handle_command(&["search"], &conn, &mut out);
    assert_eq!(action, ShellAction::Continue);
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("usage: search"));
}

#[test]
fn shell_list_emits_result_row() {
    let _guard = crate::identity::agent_id_env_test_lock();
    // Drives the list result-printing branch (lines 114-125).
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let action = handle_command(&["list"], &conn, &mut out);
    assert_eq!(action, ShellAction::Continue);
    let stdout_str = String::from_utf8(stdout).unwrap();
    // Each row carries "ns=" and the trailing count line.
    assert!(stdout_str.contains("ns="), "got: {stdout_str}");
    assert!(stdout_str.contains("memory(ies)"));
}

#[test]
fn shell_list_namespace_filter() {
    let _guard = crate::identity::agent_id_env_test_lock();
    // Drives the `parts.get(1)` namespace argument path.
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["list", "shell-ns"], &conn, &mut out);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("shell-ns"));
}

#[test]
fn shell_list_ls_alias_works() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["ls"], &conn, &mut out);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("memory(ies)"));
}

#[test]
fn shell_get_returns_memory_details() {
    let _guard = crate::identity::agent_id_env_test_lock();
    // Drives the get(success) JSON-pretty-print branch (lines 143-148).
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let id = lookup_seeded_id(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["get", &id], &conn, &mut out);
    let stdout_str = String::from_utf8(stdout).unwrap();
    // JSON pretty includes the title field literal.
    assert!(stdout_str.contains("\"title\""), "got: {stdout_str}");
    assert!(stdout_str.contains("seed"), "got: {stdout_str}");
}

#[test]
fn shell_get_not_found_writes_stderr() {
    let _guard = crate::identity::agent_id_env_test_lock();
    // Drives the get(Ok(None)) branch (line 151).
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    // A syntactically-valid id that does not exist.
    handle_command(
        &["get", "00000000-0000-0000-0000-000000000000"],
        &conn,
        &mut out,
    );
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("not found"));
}

#[test]
fn shell_stats_runs() {
    let _guard = crate::identity::agent_id_env_test_lock();
    // Drives the stats success branch (lines 159-168).
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let action = handle_command(&["stats"], &conn, &mut out);
    assert_eq!(action, ShellAction::Continue);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("total:"));
}

#[test]
fn shell_delete_success() {
    let _guard = crate::identity::agent_id_env_test_lock();
    // Drives the delete(Ok(true)) branch (line 195-197).
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let id = lookup_seeded_id(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["delete", &id], &conn, &mut out);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("deleted"));
}

#[test]
fn shell_delete_not_found_writes_stderr() {
    let _guard = crate::identity::agent_id_env_test_lock();
    // Drives the delete(Ok(false)) branch (line 198-200).
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(
        &["delete", "00000000-0000-0000-0000-000000000000"],
        &conn,
        &mut out,
    );
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("not found"));
}

#[test]
fn shell_delete_invalid_id() {
    let _guard = crate::identity::agent_id_env_test_lock();
    // Drives the validate_id-error branch on delete (line 191-192).
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["delete", "bad\x07id"], &conn, &mut out);
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("invalid id"));
}

#[test]
fn shell_help_h_alias() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["h"], &conn, &mut out);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("recall"));
}

#[test]
fn shell_namespaces_ns_alias() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["ns"], &conn, &mut out);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("shell-ns"));
}

#[test]
fn shell_delete_aliases() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let id = lookup_seeded_id(&env);
    // `del` alias.
    {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        handle_command(&["del", &id], &conn, &mut out);
        assert!(String::from_utf8(stdout).unwrap().contains("deleted"));
    }
    // Re-seed for the second alias.
    seed_memory(&env.db_path, "shell-ns", "seed2", "seed-content-2");
    let conn2 = db::open(&env.db_path).unwrap();
    let id2 = {
        let all = db::export_all(&conn2).unwrap();
        all.iter().find(|m| m.title == "seed2").unwrap().id.clone()
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["rm", &id2], &conn2, &mut out);
    assert!(String::from_utf8(stdout).unwrap().contains("deleted"));
}

// ----------------------------------------------------------------
// Issue #653 — REPL `update` parity with `--profile full`
// `memory_update`. The CLI subcommand always existed; the REPL
// didn't, forcing operators into raw MCP JSON-RPC. These tests
// pin the parsing surface + the dispatch path against db::update.
// ----------------------------------------------------------------

#[test]
fn shell_update_changes_namespace() {
    let _guard = crate::identity::agent_id_env_test_lock();
    // Headline use case from the issue: "switch a memory's
    // namespace … via the REPL or the CLI".
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let id = lookup_seeded_id(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let action = handle_command(&["update", &id, "namespace=migrated"], &conn, &mut out);
    assert_eq!(action, ShellAction::Continue);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("updated:"), "stdout: {stdout_str}");
    let mem = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(mem.namespace, "migrated");
}

#[test]
fn shell_update_multiple_fields_one_call() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let id = lookup_seeded_id(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let action = handle_command(
        &[
            "update",
            &id,
            "title=renamed",
            "priority=9",
            "confidence=0.9",
        ],
        &conn,
        &mut out,
    );
    assert_eq!(action, ShellAction::Continue);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("updated:"), "stdout: {stdout_str}");
    let mem = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(mem.title, "renamed");
    assert_eq!(mem.priority, 9);
    assert!((mem.confidence - 0.9).abs() < f64::EPSILON);
}

#[test]
fn shell_update_short_alias_u_works() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let id = lookup_seeded_id(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["u", &id, "namespace=via-alias"], &conn, &mut out);
    let mem = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(mem.namespace, "via-alias");
}

#[test]
fn shell_update_missing_args_writes_usage() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["update"], &conn, &mut out);
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("usage: update"));
}

#[test]
fn shell_update_missing_kv_writes_usage() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let id = lookup_seeded_id(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["update", &id], &conn, &mut out);
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("usage: update"));
}

#[test]
fn shell_update_unknown_field_errors() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let id = lookup_seeded_id(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["update", &id, "frobnitz=value"], &conn, &mut out);
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("unknown field"), "stderr: {stderr_str}");
}

#[test]
fn shell_update_malformed_kv_errors() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let id = lookup_seeded_id(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["update", &id, "no-equals-sign"], &conn, &mut out);
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(
        stderr_str.contains("expected key=value"),
        "stderr: {stderr_str}"
    );
}

#[test]
fn shell_update_invalid_tier_errors() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let id = lookup_seeded_id(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["update", &id, "tier=archived"], &conn, &mut out);
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("invalid tier"), "stderr: {stderr_str}");
}

#[test]
fn shell_update_invalid_id_errors() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["update", "bad\x07id", "namespace=foo"], &conn, &mut out);
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("invalid id"), "stderr: {stderr_str}");
}

#[test]
fn shell_update_nonexistent_id_writes_not_found() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    // Plausible UUID format that won't resolve.
    let fake = "deadbeef-dead-beef-dead-beefdeadbeef";
    handle_command(&["update", fake, "namespace=foo"], &conn, &mut out);
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("not found"), "stderr: {stderr_str}");
}

#[test]
fn shell_help_lists_update_command() {
    let _guard = crate::identity::agent_id_env_test_lock();
    // Pin the help text for issue #653 so future help-text edits
    // don't silently drop the update entry.
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    handle_command(&["help"], &conn, &mut out);
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(stdout_str.contains("update <id>"), "help: {stdout_str}");
    assert!(stdout_str.contains("#653"), "help: {stdout_str}");
}

fn run_cmd(conn: &Connection, parts: &[&str]) -> (String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    assert_eq!(handle_command(parts, conn, &mut out), ShellAction::Continue);
    (
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

#[test]
fn shell_update_prefix_fields_and_validation_errors() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let id = lookup_seeded_id(&env);
    let prefix = &id[..8];

    // Prefix resolve + content, tier, tags (with empty element filtered), expires_at.
    let (so, se) = run_cmd(
        &conn,
        &[
            "update",
            prefix,
            "content=updated body",
            "tier=mid",
            "tags=alpha, ,beta",
            "expires_at=",
        ],
    );
    assert!(so.contains("updated:"), "stdout={so} stderr={se}");
    let mem = db::get(&conn, &id).unwrap().expect("updated memory exists");
    assert_eq!(mem.content, "updated body");
    assert_eq!(mem.tier, models::Tier::Mid);
    assert_eq!(mem.tags, vec!["alpha", "beta"]);
    assert!(mem.expires_at.is_none());

    // Parse errors for priority and confidence.
    assert!(
        run_cmd(&conn, &["update", &id, "priority=abc"])
            .1
            .contains("invalid priority")
    );
    assert!(
        run_cmd(&conn, &["update", &id, "confidence=abc"])
            .1
            .contains("invalid confidence")
    );

    // Validator error arms for title, content, namespace, tags, priority, confidence, expires_at.
    let cases: &[(&[&str], &str)] = &[
        (&["update", &id, "title="], "invalid title"),
        (&["update", &id, "content="], "invalid content"),
        (&["update", &id, "namespace=bad ns"], "invalid namespace"),
        (&["update", &id, "tags=a\x07b"], "invalid tags"),
        (&["update", &id, "priority=9999"], "invalid priority"),
        (&["update", &id, "confidence=2.5"], "invalid confidence"),
        (
            &["update", &id, "expires_at=not-a-date"],
            "invalid expires_at",
        ),
    ];
    for (args, expected) in cases {
        let (_, se) = run_cmd(&conn, args);
        assert!(se.contains(expected), "args={args:?} stderr={se}");
    }
}

#[test]
fn shell_delete_hard_removes_row_and_reports_hard() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let id = lookup_seeded_id(&env);
    let (so, se) = run_cmd(&conn, &["delete", "--hard", &id]);
    assert!(
        so.contains("deleted (hard, unrecoverable)"),
        "stdout={so} stderr={se}"
    );
    assert!(db::get(&conn, &id).unwrap().is_none());
}

#[test]
fn shell_db_error_paths_report_errors() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let dir = tempfile::tempdir().unwrap();
    let bare = crate::storage::open_unmigrated(&dir.path().join("bare.db")).unwrap();
    for args in [
        &["recall", "q"][..],
        &["search", "q"][..],
        &["list"][..],
        &["get", "deadbeef-dead-beef-dead-beefdeadbeef"][..],
        &["update", "deadbeef-dead-beef-dead-beefdeadbeef", "title=x"][..],
        &["stats"][..],
        &["ns"][..],
        &["delete", "deadbeef-dead-beef-dead-beefdeadbeef"][..],
    ] {
        let (_, se) = run_cmd(&bare, args);
        assert!(
            se.contains("error:") && !se.contains("not found") && !se.contains("usage:"),
            "expected error_line for {args:?}, got: {se}"
        );
    }
}

#[test]
fn shell_recall_ledger_warn_and_update_error_paths() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let env = TestEnv::fresh();
    let conn = fresh_conn(&env);
    let id = lookup_seeded_id(&env);

    // Triggering a SQLite ABORT on INSERT keeps table_exists() true while forcing the ledger append warning arm.
    conn.execute_batch(
        "CREATE TRIGGER block_obs_insert BEFORE INSERT ON recall_observations \
         BEGIN SELECT RAISE(ABORT, 'ledger blocked'); END;",
    )
    .unwrap();
    let (so, se) = run_cmd(&conn, &["recall", "seed"]);
    assert!(so.contains("result(s)"), "stdout={so}");
    assert!(se.contains("recall ledger append failed"), "stderr={se}");

    // Triggering a SQLite ABORT on UPDATE exercises update's Err(e) arm.
    conn.execute_batch(
        "CREATE TRIGGER block_mem_update BEFORE UPDATE ON memories \
         BEGIN SELECT RAISE(ABORT, 'blocked'); END;",
    )
    .unwrap();
    let (_, se) = run_cmd(&conn, &["update", &id, "title=blocked"]);
    assert!(
        se.contains("update failed with constraint violation"),
        "stderr={se}"
    );
}
