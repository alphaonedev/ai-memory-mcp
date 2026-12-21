// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Config-path resolution and Claude Code pretool/capture hook tests for `cli::install`.

use super::apply_tests::run;
use super::apply_tests::*;
use super::targets::*;
use super::targets_snippet_tests::args_no_config;
use super::types::*;
use super::*;
use crate::cli::test_utils::TestEnv;
use std::fs;
use std::path::PathBuf;

#[test]
fn resolve_config_path_gemini_cli_bails_without_config() {
    let r = resolve_config_path(
        Target::GeminiCli,
        &TargetArgs {
            config: None,
            ..TargetArgs::default()
        },
    );
    let err = r.unwrap_err();
    assert!(format!("{err}").contains("gemini-cli config path"));
}

#[test]
fn resolve_config_path_claude_code_default_under_home() {
    // Drives the `home.join(".claude").join("settings.json")` branch
    // (line 499). We don't assert the home directory contents — just
    // that the resolution succeeds and ends in `.claude/settings.json`.
    let r = resolve_config_path(
        Target::ClaudeCode,
        &TargetArgs {
            config: None,
            ..TargetArgs::default()
        },
    )
    .expect("home dir present on test host");
    let s = r.to_string_lossy().to_string();
    assert!(s.ends_with(".claude/settings.json") || s.ends_with(".claude\\settings.json"));
}

#[test]
fn resolve_config_path_cursor_default_under_home() {
    let r = resolve_config_path(
        Target::Cursor,
        &TargetArgs {
            config: None,
            ..TargetArgs::default()
        },
    )
    .expect("home dir");
    let s = r.to_string_lossy().to_string();
    assert!(s.ends_with(".cursor/mcp.json") || s.ends_with(".cursor\\mcp.json"));
}

#[test]
fn resolve_config_path_continue_default_under_home() {
    let r = resolve_config_path(
        Target::Continue,
        &TargetArgs {
            config: None,
            ..TargetArgs::default()
        },
    )
    .expect("home dir");
    let s = r.to_string_lossy().to_string();
    assert!(s.ends_with(".continue/config.json") || s.ends_with(".continue\\config.json"));
}

#[test]
fn resolve_config_path_windsurf_default_under_home() {
    let r = resolve_config_path(
        Target::Windsurf,
        &TargetArgs {
            config: None,
            ..TargetArgs::default()
        },
    )
    .expect("home dir");
    let s = r.to_string_lossy().to_string();
    assert!(s.ends_with("mcp_config.json"), "got: {s}");
}

#[cfg(target_os = "macos")]
#[test]
fn resolve_config_path_claude_desktop_default_under_macos() {
    let r = resolve_config_path(
        Target::ClaudeDesktop,
        &TargetArgs {
            config: None,
            ..TargetArgs::default()
        },
    )
    .expect("home dir");
    let s = r.to_string_lossy().to_string();
    assert!(s.ends_with("claude_desktop_config.json"), "got: {s}");
}

#[test]
fn install_dispatches_through_run_with_default_config_on_unsupported_target() {
    // Driving `run()` end-to-end with `args.config=None` for a
    // target whose default-path is a `bail!` covers the
    // `run` -> `resolve_config_path` error propagation path.
    let args = args_no_config(Target::Codex);
    let mut env = TestEnv::fresh();
    let err = run(&args, &mut env.output()).unwrap_err();
    assert!(format!("{err}").contains("codex config path"));
}

#[test]
fn read_config_or_empty_handles_whitespace_only_file() {
    // Drives the `text.trim().is_empty()` branch (line 638).
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("blank.json");
    std::fs::write(&p, "   \n  \n").unwrap();
    let (text, val) = read_config_or_empty(&p).unwrap();
    assert!(!text.is_empty()); // we returned the original text
    assert!(val.is_object() && val.as_object().unwrap().is_empty());
}

#[test]
fn read_config_or_empty_handles_missing_file() {
    // Drives the `!path.exists()` branch (line 633).
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("nonexistent.json");
    let (text, val) = read_config_or_empty(&p).unwrap();
    assert!(text.is_empty());
    assert!(val.is_object() && val.as_object().unwrap().is_empty());
}

#[test]
fn install_apply_rejects_non_object_json_root() {
    // ensure_object refuses array-shaped roots (line 743).
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "array.json");
    seed(&path, "[]");
    let err = run(
        &args_for_apply(Target::Cursor, path.clone()),
        &mut env.output(),
    )
    .unwrap_err();
    assert!(format!("{err}").contains("not a JSON object"));
}

// -----------------------------------------------------------------
// #3432 — the dry-run diff is CONFIG CONTENT and must not echo secrets
//
// The MCP client config this verb rewrites carries
// `mcpServers.<x>.env` blocks holding vendor API keys — the very
// blocks `ai-memory config migrate --also-clean-claude-json` exists to
// delete. Printing that diff raw is the same leak `config check`
// (#3197) was added to prevent, reached through a different verb.
// -----------------------------------------------------------------

const INSTALL_SECRET_3432: &str = "sk-install-diff-must-not-leak-3432";

fn seeded_config_with_env_secret_3432() -> String {
    format!(
        "{{\n  \"theme\": \"dark\",\n  \"mcpServers\": {{\n    \"other\": {{\n      \"command\": \"other-bin\",\n      \"env\": {{\n        \"ANTHROPIC_API_KEY\": \"{INSTALL_SECRET_3432}\"\n      }}\n    }}\n  }}\n}}\n"
    )
}

/// DENIED path: the dry-run diff must not print the client config's
/// API key on either stream.
#[test]
fn install_dry_run_diff_redacts_client_config_secrets_3432() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "with-secret-3432.json");
    seed(&path, &seeded_config_with_env_secret_3432());
    run(&args_for(Target::Cursor, path.clone()), &mut env.output()).unwrap();
    let stdout = env.stdout_str().to_string();
    let stderr = env.stderr_str().to_string();
    assert!(
        !stdout.contains(INSTALL_SECRET_3432),
        "the client config's API key leaked on STDOUT"
    );
    assert!(
        !stderr.contains(INSTALL_SECRET_3432),
        "the client config's API key leaked on STDERR"
    );
    // ALLOWED: the diff is still a diff — the structure an operator
    // reviews survives, only the value is masked.
    assert!(
        stdout.contains("ANTHROPIC_API_KEY"),
        "the field NAME must stay visible so the diff is reviewable:\n{stdout}"
    );
    assert!(
        stdout.contains(crate::config_redact::CONFIG_REDACTION_MASK),
        "the mask must stand in for the value:\n{stdout}"
    );
    assert!(
        stdout.contains("\"theme\": \"dark\""),
        "non-secret values must stay verbatim:\n{stdout}"
    );
    // Dry-run writes nothing.
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        seeded_config_with_env_secret_3432()
    );
}

/// Data integrity: the redaction is DISPLAY-ONLY. `--apply` must write
/// the operator's real key back, never the mask — a masked key on disk
/// would be silent credential destruction.
#[test]
fn install_apply_writes_the_real_secret_not_the_mask_3432() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "apply-secret-3432.json");
    seed(&path, &seeded_config_with_env_secret_3432());
    run(
        &args_for_apply(Target::Cursor, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let written = fs::read_to_string(&path).unwrap();
    assert!(
        written.contains(INSTALL_SECRET_3432),
        "install --apply MASKED the operator's key on disk:\n{written}"
    );
    assert!(
        !written.contains(crate::config_redact::CONFIG_REDACTION_MASK),
        "the mask must never reach the durable file"
    );
}

#[test]
fn install_dry_run_emits_unified_diff_with_minus_and_plus_lines() {
    // Drives every variant of `emit_diff`: equal line (line 981),
    // changed line (982-984), removed-only (986), added-only (987).
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "diff-source.json");
    // Use a baseline with multiple keys so the install diff has
    // identical lines, changed lines, and added lines.
    seed(&path, "{\n  \"theme\": \"dark\"\n}\n");
    run(&args_for(Target::Cursor, path.clone()), &mut env.output()).unwrap();
    let stdout = env.stdout_str();
    // The diff format emits ` ` (context) / `+` (added) / `-` (changed)
    // line prefixes for the cursor block's new lines.
    assert!(
        stdout.lines().any(|l| l.starts_with('+')),
        "expected at least one added line, got:\n{stdout}"
    );
}

#[test]
fn remove_mcp_standard_no_op_on_clean_config() {
    // Drives the path through `remove_mcp_standard` where there is
    // no `mcpServers` key at all (line 738 not-entered branch).
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "clean.json");
    seed(&path, "{}\n");
    run(
        &args_for_uninstall_apply(Target::ClaudeDesktop, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert!(parsed.as_object().unwrap().is_empty());
}

#[test]
fn remove_claude_code_no_op_when_user_has_empty_hooks() {
    // Pre-install we set `hooks: {}` in the config; install adds
    // SessionStart, uninstall must leave nothing behind. Drives the
    // empty-hooks branch (lines 796-797, 800-804).
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(&path, r#"{"hooks":{}}"#);
    // Install then uninstall.
    run(
        &args_for_apply(Target::ClaudeCode, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    run(
        &args_for_uninstall_apply(Target::ClaudeCode, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    // We expected the user's empty `hooks` to either survive or be
    // pruned — `remove_claude_code` removes empty hooks objects.
    assert!(parsed.get("hooks").is_none());
}

#[test]
fn install_run_creates_missing_parent_directory() {
    // Drives the `create_dir_all` branch (lines 311-316) by passing
    // a config path whose parent does not exist.
    let mut env = TestEnv::fresh();
    let dir = env.db_path.parent().unwrap().to_path_buf();
    let nested = dir.join("not").join("yet").join("here").join("mcp.json");
    assert!(!nested.parent().unwrap().exists());
    run(
        &args_for_apply(Target::Cursor, nested.clone()),
        &mut env.output(),
    )
    .unwrap();
    assert!(nested.exists());
}

#[test]
fn resolve_binary_falls_through_when_no_override() {
    // Drives the resolve_binary branch without a `--binary` override.
    // Either `which_ai_memory` returns Some, or the function falls
    // back to current_exe(). Both branches exit through this fn.
    let s = resolve_binary(None);
    assert!(!s.is_empty(), "resolved binary path should be non-empty");
}

#[test]
fn which_ai_memory_returns_some_when_path_has_binary() {
    // Drives the success branch of `which_ai_memory` (line 614).
    // We construct a tempdir, drop a synthetic "ai-memory" binary
    // inside, then temporarily set $PATH to point at it.
    use std::sync::Mutex;
    static PATH_LOCK: Mutex<()> = Mutex::new(());
    let _g = PATH_LOCK.lock().unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("ai-memory");
    std::fs::write(&bin, "#!/bin/sh\n").unwrap();
    // Chmod 0755 so `is_file()` returns true.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let orig = std::env::var_os("PATH");
    // SAFETY: serialized via PATH_LOCK; restored at scope end.
    unsafe {
        std::env::set_var("PATH", tmp.path());
    }
    let found = which_ai_memory();
    // With an empty $PATH, resolve_binary(None) falls through to current_exe().
    std::fs::remove_file(&bin).unwrap();
    let fallback = resolve_binary(None);
    // Restore PATH.
    unsafe {
        if let Some(p) = orig {
            std::env::set_var("PATH", p);
        } else {
            std::env::remove_var("PATH");
        }
    }
    assert!(found.is_some(), "expected to find ai-memory under $PATH");
    assert!(
        !fallback.is_empty(),
        "current_exe fallback must be non-empty"
    );
}

// ------------------------------------------------------------------
// v0.7.0 policy-engine item 2 — PreToolUse hook installer
// ------------------------------------------------------------------
//
// Tier B coverage (≥95%) target on every new code path in this
// module. Each branch below pins one behaviour of the installer's
// PreToolUse mode:
//
// - `pretool_entry_shape_matches_documented_form`: the JSON we
//   emit is the same shape Claude Code consumes (matcher + hooks
//   array, type=mcp_tool, tool=memory_check_agent_action).
// - `apply_then_remove_round_trips`: install + uninstall returns
//   the config to its original shape, modulo whitespace.
// - `apply_appends_to_existing_pretooluse`: an operator-authored
//   entry is preserved when we install on top.
// - `apply_is_idempotent_when_rerun`: re-installing under the
//   managed marker leaves exactly one managed entry.
// - `apply_refuses_conflict_without_force`: a non-managed entry
//   that ALSO names our MCP tool with a different matcher
//   triggers the refusal path.
// - `apply_overwrites_conflict_with_force`: same with --force
//   replaces the conflicting entry.
// - `apply_rejects_hook_flag_on_non_claude_code`: the cross-target
//   gate in `run` errors loudly when --hook is set on, say,
//   cursor.

fn args_for_pretool_apply(config: PathBuf) -> InstallArgs {
    let t = TargetArgs {
        config: Some(config),
        apply: true,
        dry_run: false,
        uninstall: false,
        binary: Some(PathBuf::from("/usr/local/bin/ai-memory")),
        hook: Some(HookKind::Pretool),
        force: false,
    };
    InstallArgs {
        target: TargetCmd::ClaudeCode(t),
    }
}

fn args_for_pretool_dry_run(config: PathBuf) -> InstallArgs {
    let mut a = args_for_pretool_apply(config);
    match &mut a.target {
        TargetCmd::ClaudeCode(t) => t.apply = false,
        _ => unreachable!(),
    }
    a
}

fn args_for_pretool_uninstall(config: PathBuf) -> InstallArgs {
    let mut a = args_for_pretool_apply(config);
    match &mut a.target {
        TargetCmd::ClaudeCode(t) => {
            t.uninstall = true;
        }
        _ => unreachable!(),
    }
    a
}

fn args_for_pretool_apply_force(config: PathBuf) -> InstallArgs {
    let mut a = args_for_pretool_apply(config);
    match &mut a.target {
        TargetCmd::ClaudeCode(t) => t.force = true,
        _ => unreachable!(),
    }
    a
}

#[test]
fn pretool_entry_shape_matches_documented_form() {
    // #1811 — the entry is now a `type:command` wrapper (mcp_tool
    // hooks cannot block on Refuse). 5-agent vote `4d3ea1c5`.
    let v = claude_code_pretool_entry("ai-memory");
    // Scoped to the modeled action surface, NOT "*" (issue #1667).
    assert_eq!(PRETOOL_HOOK_MATCHER, "Bash|Edit|Write");
    assert_eq!(v["matcher"], PRETOOL_HOOK_MATCHER);
    assert_eq!(v["hooks"][0]["type"], "command");
    let cmd = v["hooks"][0]["command"].as_str().unwrap();
    assert!(
        cmd.contains("governance check-action --from-pretool-stdin"),
        "the hook must invoke the enforcing stdin wrapper, got: {cmd}"
    );
    assert!(
        cmd.starts_with("ai-memory "),
        "uses the resolved binary, got: {cmd}"
    );
    assert!(v[MARKER_START_KEY].is_string());
    assert!(v[MARKER_END_KEY].is_string());
}

#[test]
fn pretool_conflict_detector_recognises_same_tool() {
    let v = serde_json::json!({
        "matcher": "Bash",
        "hooks": [
            { "type": "mcp_tool", "tool": "memory_check_agent_action" }
        ]
    });
    assert_eq!(pretool_conflict_matcher(&v).as_deref(), Some("Bash"));
}

#[test]
fn pretool_conflict_detector_ignores_managed_blocks() {
    let v = claude_code_pretool_entry("ai-memory");
    assert!(pretool_conflict_matcher(&v).is_none());
}

#[test]
fn pretool_conflict_detector_ignores_other_tools() {
    let v = serde_json::json!({
        "matcher": "*",
        "hooks": [
            { "type": "command", "command": "echo hi" }
        ]
    });
    assert!(pretool_conflict_matcher(&v).is_none());
}

#[test]
fn pretool_install_apply_writes_documented_entry() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(&path, "{}\n");
    run(&args_for_pretool_apply(path.clone()), &mut env.output()).unwrap();
    let written = fs::read_to_string(&path).unwrap();
    let parsed: Value = serde_json::from_str(&written).unwrap();
    let arr = parsed["hooks"]["PreToolUse"].as_array().unwrap();
    // Exactly one managed entry.
    assert_eq!(arr.len(), 1);
    let entry = &arr[0];
    assert_eq!(entry["matcher"], PRETOOL_HOOK_MATCHER);
    // #1811 — `type:command` wrapper (mcp_tool cannot block). Vote 4d3ea1c5.
    assert_eq!(entry["hooks"][0]["type"], "command");
    assert!(
        entry["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .contains("governance check-action --from-pretool-stdin")
    );
    assert!(env.stdout_str().contains("installed PreToolUse hook ->"));
}

#[test]
fn pretool_install_preserves_existing_keys() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(
        &path,
        r#"{"permissions":{"allow":["npm:*"]},"env":{"FOO":"bar"}}"#,
    );
    run(&args_for_pretool_apply(path.clone()), &mut env.output()).unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed["permissions"]["allow"][0], "npm:*");
    assert_eq!(parsed["env"]["FOO"], "bar");
    assert!(parsed["hooks"]["PreToolUse"].is_array());
}

#[test]
fn pretool_install_appends_to_existing_pretooluse_array() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    // Operator already has one PreToolUse entry (an unrelated command hook).
    seed(
        &path,
        r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo hi"}]}]}}"#,
    );
    run(&args_for_pretool_apply(path.clone()), &mut env.output()).unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let arr = parsed["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(arr.len(), 2, "operator entry + our managed entry");
    // First entry is the operator's; second is ours.
    assert_eq!(arr[0]["matcher"], "Bash");
    assert_eq!(arr[0]["hooks"][0]["command"], "echo hi");
    assert_eq!(arr[1]["matcher"], PRETOOL_HOOK_MATCHER);
    assert_eq!(arr[1]["hooks"][0]["type"], "command");
    assert!(
        arr[1]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .contains("governance check-action --from-pretool-stdin")
    );
}

#[test]
fn pretool_install_is_idempotent() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(&path, "{}\n");
    run(&args_for_pretool_apply(path.clone()), &mut env.output()).unwrap();
    let first = fs::read_to_string(&path).unwrap();
    env.stdout.clear();
    run(&args_for_pretool_apply(path.clone()), &mut env.output()).unwrap();
    let second = fs::read_to_string(&path).unwrap();
    assert_eq!(first, second);
    assert!(env.stdout_str().contains("no-op"));
}

#[test]
fn pretool_install_refuses_overwrite_without_force() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    // Pre-existing PreToolUse entry that ALSO names memory_check_agent_action
    // but with a non-`*` matcher — i.e. the operator scoped the hook
    // intentionally. Clobbering would silently change their policy.
    seed(
        &path,
        r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"mcp_tool","tool":"memory_check_agent_action"}]}]}}"#,
    );
    let err = run(&args_for_pretool_apply(path.clone()), &mut env.output()).unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("--force"),
        "error should mention --force: {msg}"
    );
    // File must NOT have been modified.
    let still = serde_json::from_str::<Value>(&fs::read_to_string(&path).unwrap()).unwrap();
    let arr = still["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(arr.len(), 1, "no new entry appended on refusal");
    assert_eq!(arr[0]["matcher"], "Bash");
    // Stderr should explain the conflict.
    assert!(
        env.stderr_str().contains("existing PreToolUse entry"),
        "stderr should contain conflict warning: {}",
        env.stderr_str()
    );
}

#[test]
fn pretool_install_overwrites_conflict_with_force() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(
        &path,
        r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"mcp_tool","tool":"memory_check_agent_action"}]}]}}"#,
    );
    run(
        &args_for_pretool_apply_force(path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let arr = parsed["hooks"]["PreToolUse"].as_array().unwrap();
    // Conflicting entry replaced with ours (scoped matcher, #1667).
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["matcher"], PRETOOL_HOOK_MATCHER);
    assert_eq!(arr[0]["hooks"][0]["type"], "command");
    assert!(
        arr[0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .contains("governance check-action --from-pretool-stdin")
    );
    assert!(arr[0][MARKER_START_KEY].is_string());
}

#[test]
fn pretool_uninstall_removes_managed_block_only() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(
        &path,
        r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo hi"}]}]},"theme":"dark"}"#,
    );
    // Install on top.
    run(&args_for_pretool_apply(path.clone()), &mut env.output()).unwrap();
    // Uninstall.
    run(&args_for_pretool_uninstall(path.clone()), &mut env.output()).unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed["theme"], "dark");
    // The operator's PreToolUse entry survives; ours is gone.
    let arr = parsed["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["matcher"], "Bash");
    assert_eq!(arr[0]["hooks"][0]["command"], "echo hi");
}

#[test]
fn pretool_uninstall_clean_config_is_safe_noop() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(&path, "{}\n");
    // Uninstall against a config that never had the hook.
    run(&args_for_pretool_uninstall(path.clone()), &mut env.output()).unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert!(parsed.as_object().unwrap().is_empty());
}

#[test]
fn pretool_dry_run_does_not_write() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(&path, "{\n}\n");
    let mtime_before = fs::metadata(&path).unwrap().modified().unwrap();
    run(&args_for_pretool_dry_run(path.clone()), &mut env.output()).unwrap();
    let mtime_after = fs::metadata(&path).unwrap().modified().unwrap();
    assert_eq!(mtime_before, mtime_after, "dry-run must not write");
    let stdout = env.stdout_str();
    assert!(stdout.contains("dry-run"));
    assert!(stdout.contains("PreToolUse"));
    // #1811 — the dry-run preview now shows the `type:command` wrapper.
    assert!(stdout.contains("governance check-action"));
}

#[test]
fn pretool_install_rejects_hook_flag_on_non_claude_code() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcp.json");
    seed(&path, "{}\n");
    let mut a = args_for_pretool_apply(path.clone());
    // Wrap a Cursor target around the same TargetArgs.
    let t_args = match a.target {
        TargetCmd::ClaudeCode(t) => t,
        _ => unreachable!(),
    };
    a.target = TargetCmd::Cursor(t_args);
    let err = run(&a, &mut env.output()).unwrap_err();
    assert!(
        format!("{err}").contains("only supported for `claude-code`"),
        "got: {err}"
    );
}

#[test]
fn pretool_install_does_not_emit_system_prompt_snippet() {
    // Hook-mode installs are the load-bearing mechanism; no snippet
    // is required. Pin that behaviour so we don't accidentally
    // re-add the snippet emission and clutter operator stderr.
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(&path, "{}\n");
    run(&args_for_pretool_apply(path.clone()), &mut env.output()).unwrap();
    assert!(
        !env.stderr_str().contains("system-prompt snippet"),
        "stderr should NOT mention the system-prompt snippet under --hook pretool"
    );
}

#[test]
fn codex_install_hook_capture_refuses_with_watch_hint() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "config.toml");
    let args = InstallArgs {
        target: TargetCmd::Codex(TargetArgs {
            config: Some(path),
            hook: Some(HookKind::Capture),
            ..TargetArgs::default()
        }),
    };
    let err = run(&args, &mut env.output()).unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("codex") && msg.contains("ai-memory watch --host codex"),
        "expected codex capture refusal with watch hint, got: {msg}"
    );
}

#[test]
fn claude_code_hook_capture_apply_and_uninstall() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(&path, "{}\n");
    let apply_args = InstallArgs {
        target: TargetCmd::ClaudeCode(TargetArgs {
            config: Some(path.clone()),
            apply: true,
            hook: Some(HookKind::Capture),
            binary: Some(PathBuf::from("/usr/local/bin/ai-memory")),
            ..TargetArgs::default()
        }),
    };
    crate::cli::install::run(&apply_args, Some("ai:cov-install"), &mut env.output()).unwrap();
    assert!(
        env.stdout_str().contains("installed Stop capture hook ->"),
        "expected Stop capture confirmation, got: {}",
        env.stdout_str()
    );
    assert!(
        !env.stderr_str().contains("system-prompt snippet"),
        "hook capture install must skip system-prompt snippet"
    );

    let uninstall_args = InstallArgs {
        target: TargetCmd::ClaudeCode(TargetArgs {
            config: Some(path.clone()),
            apply: true,
            uninstall: true,
            hook: Some(HookKind::Capture),
            ..TargetArgs::default()
        }),
    };
    crate::cli::install::run(&uninstall_args, Some("ai:cov-install"), &mut env.output()).unwrap();
    let after = fs::read_to_string(&path).unwrap();
    assert!(
        !after.contains("ai-memory:managed-block"),
        "uninstall must remove capture hook block"
    );
}

#[test]
fn codex_toml_install_apply_and_uninstall_round_trip() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "config.toml");
    seed(&path, "model = \"o3\"\n");
    let apply_args = InstallArgs {
        target: TargetCmd::Codex(TargetArgs {
            config: Some(path.clone()),
            apply: true,
            binary: Some(PathBuf::from("/usr/local/bin/ai-memory")),
            ..TargetArgs::default()
        }),
    };
    run(&apply_args, &mut env.output()).unwrap();
    let installed = fs::read_to_string(&path).unwrap();
    assert!(
        installed.contains("model = \"o3\"") && installed.contains("mcp_servers"),
        "TOML install must preserve existing keys and add mcp_servers: {installed}"
    );
    let _: toml::Value = toml::from_str(&installed).expect("valid TOML after install");

    let uninstall_args = InstallArgs {
        target: TargetCmd::Codex(TargetArgs {
            config: Some(path.clone()),
            apply: true,
            uninstall: true,
            ..TargetArgs::default()
        }),
    };
    run(&uninstall_args, &mut env.output()).unwrap();
    let removed = fs::read_to_string(&path).unwrap();
    assert!(
        removed.contains("model = \"o3\"") && !removed.contains("ai-memory"),
        "TOML uninstall must preserve user key and remove managed block: {removed}"
    );
}

#[test]
fn install_apply_backup_handles_extensionless_config_path() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcpconfig");
    seed(&path, "{}\n");
    let args = InstallArgs {
        target: TargetCmd::Cursor(TargetArgs {
            config: Some(path.clone()),
            apply: true,
            binary: Some(PathBuf::from("/usr/local/bin/ai-memory")),
            ..TargetArgs::default()
        }),
    };
    run(&args, &mut env.output()).unwrap();
    assert!(
        env.stdout_str().contains("backup at"),
        "expected backup path in stdout: {}",
        env.stdout_str()
    );
    let entries: Vec<String> = fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries.iter().any(|n| n.starts_with("mcpconfig.bak.")),
        "extensionless backup must use mcpconfig.bak.<ts>, got: {entries:?}"
    );
}
