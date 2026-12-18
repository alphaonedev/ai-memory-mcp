// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core apply/uninstall/idempotency tests for `cli::install`.

use super::types::*;
use super::*;
use crate::cli::test_utils::TestEnv;
use std::fs;
use std::path::PathBuf;

/// #3587 U4 — the shipped `run` gained a `cli_agent_id` argument (the
/// capture hook embeds `--agent-id`). The in-file tests exercise
/// non-agent surfaces, so they call through this 2-arg shim; a LOCAL
/// `run` shadows the `use super::*` glob, leaving every existing call
/// site unchanged (and `run`'s shipped 3-arg arity intact).
pub(super) fn run(args: &InstallArgs, out: &mut CliOutput<'_>) -> Result<()> {
    super::run(args, None, out)
}

pub(super) fn args_for(target: Target, config: PathBuf) -> InstallArgs {
    let t = TargetArgs {
        config: Some(config),
        apply: false,
        dry_run: false,
        uninstall: false,
        binary: Some(PathBuf::from("/usr/local/bin/ai-memory")),
        hook: None,
        force: false,
    };
    let target_cmd = match target {
        Target::ClaudeCode => TargetCmd::ClaudeCode(t),
        Target::Openclaw => TargetCmd::Openclaw(t),
        Target::Cursor => TargetCmd::Cursor(t),
        Target::Cline => TargetCmd::Cline(t),
        Target::Continue => TargetCmd::Continue(t),
        Target::Windsurf => TargetCmd::Windsurf(t),
        Target::ClaudeDesktop => TargetCmd::ClaudeDesktop(t),
        Target::Codex => TargetCmd::Codex(t),
        Target::GrokCli => TargetCmd::GrokCli(t),
        Target::GeminiCli => TargetCmd::GeminiCli(t),
    };
    InstallArgs { target: target_cmd }
}

pub(super) fn args_for_apply(target: Target, config: PathBuf) -> InstallArgs {
    let mut a = args_for(target, config);
    match &mut a.target {
        TargetCmd::ClaudeCode(t)
        | TargetCmd::Openclaw(t)
        | TargetCmd::Cursor(t)
        | TargetCmd::Cline(t)
        | TargetCmd::Continue(t)
        | TargetCmd::Windsurf(t)
        | TargetCmd::ClaudeDesktop(t)
        | TargetCmd::Codex(t)
        | TargetCmd::GrokCli(t)
        | TargetCmd::GeminiCli(t) => {
            t.apply = true;
        }
    }
    a
}

pub(super) fn args_for_uninstall_apply(target: Target, config: PathBuf) -> InstallArgs {
    let mut a = args_for(target, config);
    match &mut a.target {
        TargetCmd::ClaudeCode(t)
        | TargetCmd::Openclaw(t)
        | TargetCmd::Cursor(t)
        | TargetCmd::Cline(t)
        | TargetCmd::Continue(t)
        | TargetCmd::Windsurf(t)
        | TargetCmd::ClaudeDesktop(t)
        | TargetCmd::Codex(t)
        | TargetCmd::GrokCli(t)
        | TargetCmd::GeminiCli(t) => {
            t.uninstall = true;
            t.apply = true;
        }
    }
    a
}

pub(super) fn config_path(env: &TestEnv, name: &str) -> PathBuf {
    env.db_path.parent().unwrap().join(name)
}

pub(super) fn seed(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

// --------------------------------------------------------------
// claude-code
// --------------------------------------------------------------

#[test]
fn claude_code_install_dry_run_emits_diff_no_writes() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(&path, "{\n}\n");
    let mtime_before = fs::metadata(&path).unwrap().modified().unwrap();
    let args = args_for(Target::ClaudeCode, path.clone());
    let mut out = env.output();
    run(&args, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(stdout.contains("dry-run"));
    assert!(stdout.contains("SessionStart"));
    assert!(stdout.contains("ai-memory"));
    assert!(stdout.contains(MARKER_START_KEY));
    let mtime_after = fs::metadata(&path).unwrap().modified().unwrap();
    assert_eq!(mtime_before, mtime_after, "dry-run must not write");
}

#[test]
fn claude_code_install_apply_writes_marker_block() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(&path, "{}\n");
    let args = args_for_apply(Target::ClaudeCode, path.clone());
    let mut out = env.output();
    run(&args, &mut out).unwrap();
    let written = fs::read_to_string(&path).unwrap();
    assert!(written.contains(MARKER_START_KEY));
    assert!(written.contains(MARKER_END_KEY));
    assert!(written.contains("SessionStart"));
    assert!(written.contains("ai-memory"));
    // Must remain valid JSON.
    let _: Value = serde_json::from_str(&written).unwrap();
}

#[test]
fn claude_code_install_apply_preserves_user_keys() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(
        &path,
        r#"{"theme":"dark","permissions":{"allow":["npm:*"]}}"#,
    );
    let args = args_for_apply(Target::ClaudeCode, path.clone());
    let mut out = env.output();
    run(&args, &mut out).unwrap();
    let written = fs::read_to_string(&path).unwrap();
    let parsed: Value = serde_json::from_str(&written).unwrap();
    assert_eq!(parsed["theme"], "dark");
    assert_eq!(parsed["permissions"]["allow"][0], "npm:*");
    assert!(parsed["hooks"]["SessionStart"].is_array());
}

#[test]
fn claude_code_install_apply_is_idempotent() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(&path, "{}\n");
    let args = args_for_apply(Target::ClaudeCode, path.clone());
    let mut out = env.output();
    run(&args, &mut out).unwrap();
    let after_first = fs::read_to_string(&path).unwrap();
    // Second run should produce a no-op message and no change.
    env.stdout.clear();
    let mut out2 = env.output();
    run(&args, &mut out2).unwrap();
    let after_second = fs::read_to_string(&path).unwrap();
    assert_eq!(after_first, after_second);
    let stdout2 = std::str::from_utf8(&env.stdout).unwrap();
    assert!(
        stdout2.contains("no-op"),
        "second install should be no-op: {stdout2}"
    );
}

#[test]
fn claude_code_uninstall_removes_marker_block_only() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    let original = "{\n  \"theme\": \"dark\"\n}\n";
    seed(&path, original);
    // Install, then uninstall.
    run(
        &args_for_apply(Target::ClaudeCode, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let after_install = fs::read_to_string(&path).unwrap();
    assert!(after_install.contains(MARKER_START_KEY));
    run(
        &args_for_uninstall_apply(Target::ClaudeCode, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let after_uninstall = fs::read_to_string(&path).unwrap();
    let parsed: Value = serde_json::from_str(&after_uninstall).unwrap();
    assert_eq!(parsed["theme"], "dark");
    assert!(
        parsed.get("hooks").is_none(),
        "hooks should be gone after uninstall"
    );
    assert!(!after_uninstall.contains(MARKER_START_KEY));
}

#[test]
fn claude_code_install_refuses_malformed_config() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(&path, "{not valid json");
    let args = args_for_apply(Target::ClaudeCode, path.clone());
    let mut out = env.output();
    let err = run(&args, &mut out).unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("not valid JSON"),
        "error should explain malformed json: {msg}"
    );
    // File must NOT have been overwritten.
    let still = fs::read_to_string(&path).unwrap();
    assert_eq!(still, "{not valid json");
}

#[test]
fn claude_code_install_writes_backup_file() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(&path, "{}\n");
    let args = args_for_apply(Target::ClaudeCode, path.clone());
    let mut out = env.output();
    run(&args, &mut out).unwrap();
    // Find a sibling whose name starts with `settings.json.bak.`.
    let parent = path.parent().unwrap();
    let backups: Vec<_> = fs::read_dir(parent)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("settings.json.bak.")
                || e.file_name().to_string_lossy().starts_with("settings.bak.")
        })
        .collect();
    assert!(
        !backups.is_empty(),
        "expected a settings.bak.<ts> backup beside the config; saw: {:?}",
        fs::read_dir(parent)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .collect::<Vec<_>>()
    );
}

/// The `settings.json.bak.*` siblings of `path`.
pub(super) fn install_backups_10317(path: &Path) -> Vec<PathBuf> {
    let parent = path.parent().expect("config parent");
    let mut found: Vec<PathBuf> = fs::read_dir(parent)
        .expect("read config dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("settings.json.bak."))
        })
        .collect();
    found.sort();
    found
}

/// #10317 — a backup written but not confirmed durable (its directory
/// fsync fails with a real `EIO` from the seam) refuses the install with
/// the exact report: the original is NOT rewritten over that backup, and
/// the backup holds the original bytes. A clean run rewrites.
#[test]
fn install_refuses_over_a_not_durable_backup_10317() {
    use crate::storage::snapshot_file::{NotDurable, seam};
    const ORIGINAL: &str = "{\"keep\": true}\n";
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            seam::reset();
        }
    }
    let _reset = Reset;

    let mut env = TestEnv::fresh();
    let path = config_path(&env, "settings.json");
    seed(&path, ORIGINAL);
    let args = args_for_apply(Target::ClaudeCode, path.clone());
    let mut out = env.output();
    seam::reset();
    seam::inject_step_errno_at(seam::Step::DirSync, libc::EIO, 1);
    let got = run(&args, &mut out);
    seam::reset();
    let err = got.expect_err("a backup not confirmed durable refuses the rewrite");
    let backups = install_backups_10317(&path);
    assert_eq!(backups.len(), 1, "one backup: {backups:?}");
    let backup = &backups[0];
    let expected = format!(
        "{}; refusing to write {} until its backup is durable (it is untouched)",
        NotDurable::new(
            "install backup",
            backup,
            path.parent().expect("config parent"),
            std::io::Error::from_raw_os_error(libc::EIO),
        ),
        path.display()
    );
    assert_eq!(format!("{err:#}"), expected);
    assert_eq!(
        fs::read_to_string(&path).expect("original"),
        ORIGINAL,
        "the original is not rewritten"
    );
    assert_eq!(
        fs::read_to_string(backup).expect("backup"),
        ORIGINAL,
        "the backup holds the original bytes"
    );

    // A clean run over the same config rewrites it.
    let mut out = env.output();
    run(&args, &mut out).expect("a clean install");
    assert_ne!(
        fs::read_to_string(&path).expect("rewritten"),
        ORIGINAL,
        "a durable backup lets the rewrite proceed"
    );
}

// --------------------------------------------------------------
// cursor
// --------------------------------------------------------------

#[test]
fn cursor_install_dry_run_emits_diff_no_writes() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcp.json");
    seed(&path, "{}\n");
    let mtime_before = fs::metadata(&path).unwrap().modified().unwrap();
    let args = args_for(Target::Cursor, path.clone());
    let mut out = env.output();
    run(&args, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(stdout.contains("dry-run"));
    assert!(stdout.contains("mcpServers"));
    let mtime_after = fs::metadata(&path).unwrap().modified().unwrap();
    assert_eq!(mtime_before, mtime_after);
}

#[test]
fn cursor_install_apply_writes_marker_block() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcp.json");
    seed(&path, "{}\n");
    let args = args_for_apply(Target::Cursor, path.clone());
    run(&args, &mut env.output()).unwrap();
    let written = fs::read_to_string(&path).unwrap();
    let parsed: Value = serde_json::from_str(&written).unwrap();
    assert!(parsed["mcpServers"]["ai-memory"][MARKER_START_KEY].is_string());
    assert_eq!(
        parsed["mcpServers"]["ai-memory"]["command"],
        "/usr/local/bin/ai-memory"
    );
}

#[test]
fn cursor_install_apply_preserves_user_keys() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcp.json");
    seed(
        &path,
        r#"{"mcpServers":{"my-other":{"command":"x"}},"telemetry":false}"#,
    );
    run(
        &args_for_apply(Target::Cursor, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed["telemetry"], false);
    assert_eq!(parsed["mcpServers"]["my-other"]["command"], "x");
    assert!(parsed["mcpServers"]["ai-memory"][MARKER_START_KEY].is_string());
}

#[test]
fn cursor_install_apply_is_idempotent() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcp.json");
    seed(&path, "{}\n");
    let args = args_for_apply(Target::Cursor, path.clone());
    run(&args, &mut env.output()).unwrap();
    let first = fs::read_to_string(&path).unwrap();
    run(&args, &mut env.output()).unwrap();
    let second = fs::read_to_string(&path).unwrap();
    assert_eq!(first, second);
}

#[test]
fn cursor_uninstall_removes_marker_block_only() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcp.json");
    let original = r#"{"mcpServers":{"my-other":{"command":"x"}}}"#;
    seed(&path, original);
    run(
        &args_for_apply(Target::Cursor, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    run(
        &args_for_uninstall_apply(Target::Cursor, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed["mcpServers"]["my-other"]["command"], "x");
    assert!(
        parsed["mcpServers"]
            .as_object()
            .unwrap()
            .get("ai-memory")
            .is_none()
    );
}

#[test]
fn cursor_install_refuses_malformed_config() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcp.json");
    seed(&path, "not json");
    let args = args_for_apply(Target::Cursor, path.clone());
    let err = run(&args, &mut env.output()).unwrap_err();
    assert!(format!("{err}").contains("not valid JSON"));
}

#[test]
fn cursor_install_writes_backup_file() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcp.json");
    seed(&path, "{}\n");
    run(
        &args_for_apply(Target::Cursor, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parent = path.parent().unwrap();
    let any_backup = fs::read_dir(parent)
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| e.file_name().to_string_lossy().contains("bak."));
    assert!(any_backup);
}

// --------------------------------------------------------------
// openclaw
// --------------------------------------------------------------

#[test]
fn openclaw_install_dry_run_emits_diff_no_writes() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "openclaw.json");
    seed(&path, "{}\n");
    let mtime_before = fs::metadata(&path).unwrap().modified().unwrap();
    run(&args_for(Target::Openclaw, path.clone()), &mut env.output()).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(stdout.contains("dry-run"));
    assert!(stdout.contains("mcp"));
    assert_eq!(
        mtime_before,
        fs::metadata(&path).unwrap().modified().unwrap()
    );
}

#[test]
fn openclaw_install_apply_writes_marker_block() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "openclaw.json");
    seed(&path, "{}\n");
    run(
        &args_for_apply(Target::Openclaw, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert!(parsed["mcp"]["servers"]["ai-memory"][MARKER_START_KEY].is_string());
}

#[test]
fn openclaw_install_apply_preserves_user_keys() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "openclaw.json");
    seed(
        &path,
        r#"{"mcp":{"servers":{"other":{"command":"y"}}},"editor":"vim"}"#,
    );
    run(
        &args_for_apply(Target::Openclaw, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed["editor"], "vim");
    assert_eq!(parsed["mcp"]["servers"]["other"]["command"], "y");
    assert!(parsed["mcp"]["servers"]["ai-memory"][MARKER_START_KEY].is_string());
}

#[test]
fn openclaw_install_apply_is_idempotent() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "openclaw.json");
    seed(&path, "{}\n");
    let args = args_for_apply(Target::Openclaw, path.clone());
    run(&args, &mut env.output()).unwrap();
    let first = fs::read_to_string(&path).unwrap();
    run(&args, &mut env.output()).unwrap();
    let second = fs::read_to_string(&path).unwrap();
    assert_eq!(first, second);
}

#[test]
fn openclaw_uninstall_removes_marker_block_only() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "openclaw.json");
    seed(&path, r#"{"mcp":{"servers":{"other":{"command":"y"}}}}"#);
    run(
        &args_for_apply(Target::Openclaw, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    run(
        &args_for_uninstall_apply(Target::Openclaw, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed["mcp"]["servers"]["other"]["command"], "y");
    assert!(
        parsed["mcp"]["servers"]
            .as_object()
            .unwrap()
            .get("ai-memory")
            .is_none()
    );
}

#[test]
fn openclaw_install_refuses_malformed_config() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "openclaw.json");
    seed(&path, "garbage");
    let err = run(
        &args_for_apply(Target::Openclaw, path.clone()),
        &mut env.output(),
    )
    .unwrap_err();
    assert!(format!("{err}").contains("not valid JSON"));
}

#[test]
fn openclaw_install_writes_backup_file() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "openclaw.json");
    seed(&path, "{}\n");
    run(
        &args_for_apply(Target::Openclaw, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parent = path.parent().unwrap();
    assert!(
        fs::read_dir(parent)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains("bak."))
    );
}

// --------------------------------------------------------------
// cline (shape ≈ cursor)
// --------------------------------------------------------------

#[test]
fn cline_install_dry_run_emits_diff_no_writes() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "cline.json");
    seed(&path, "{}\n");
    let mtime_before = fs::metadata(&path).unwrap().modified().unwrap();
    run(&args_for(Target::Cline, path.clone()), &mut env.output()).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(stdout.contains("dry-run"));
    assert!(stdout.contains("mcpServers"));
    assert_eq!(
        mtime_before,
        fs::metadata(&path).unwrap().modified().unwrap()
    );
}

#[test]
fn cline_install_apply_writes_marker_block() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "cline.json");
    seed(&path, "{}\n");
    run(
        &args_for_apply(Target::Cline, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert!(parsed["mcpServers"]["ai-memory"][MARKER_START_KEY].is_string());
}

#[test]
fn cline_install_apply_preserves_user_keys() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "cline.json");
    seed(&path, r#"{"mcpServers":{"x":{"command":"q"}},"foo":1}"#);
    run(
        &args_for_apply(Target::Cline, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed["foo"], 1);
    assert_eq!(parsed["mcpServers"]["x"]["command"], "q");
}

#[test]
fn cline_install_apply_is_idempotent() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "cline.json");
    seed(&path, "{}\n");
    let args = args_for_apply(Target::Cline, path.clone());
    run(&args, &mut env.output()).unwrap();
    let first = fs::read_to_string(&path).unwrap();
    run(&args, &mut env.output()).unwrap();
    let second = fs::read_to_string(&path).unwrap();
    assert_eq!(first, second);
}

#[test]
fn cline_uninstall_removes_marker_block_only() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "cline.json");
    seed(&path, r#"{"mcpServers":{"x":{"command":"q"}}}"#);
    run(
        &args_for_apply(Target::Cline, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    run(
        &args_for_uninstall_apply(Target::Cline, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed["mcpServers"]["x"]["command"], "q");
    assert!(
        parsed["mcpServers"]
            .as_object()
            .unwrap()
            .get("ai-memory")
            .is_none()
    );
}
