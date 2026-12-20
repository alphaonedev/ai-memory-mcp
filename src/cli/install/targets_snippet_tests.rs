// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Secondary targets and system-prompt snippet tests for `cli::install`.

use super::apply_tests::run;
use super::apply_tests::*;
use super::snippets::*;
use super::types::*;
use super::*;
use crate::cli::test_utils::TestEnv;
use std::fs;
use std::path::PathBuf;

#[test]
fn cline_install_refuses_malformed_config() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "cline.json");
    seed(&path, "totally not json");
    let err = run(
        &args_for_apply(Target::Cline, path.clone()),
        &mut env.output(),
    )
    .unwrap_err();
    assert!(format!("{err}").contains("not valid JSON"));
}

#[test]
fn cline_install_writes_backup_file() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "cline.json");
    seed(&path, "{}\n");
    run(
        &args_for_apply(Target::Cline, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    assert!(
        fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains("bak."))
    );
}

// --------------------------------------------------------------
// continue
// --------------------------------------------------------------

#[test]
fn continue_install_dry_run_emits_diff_no_writes() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "continue.json");
    seed(&path, "{}\n");
    let mtime_before = fs::metadata(&path).unwrap().modified().unwrap();
    run(&args_for(Target::Continue, path.clone()), &mut env.output()).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(stdout.contains("dry-run"));
    assert!(stdout.contains("modelContextProtocolServers"));
    assert_eq!(
        mtime_before,
        fs::metadata(&path).unwrap().modified().unwrap()
    );
}

#[test]
fn continue_install_apply_writes_marker_block() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "continue.json");
    seed(&path, "{}\n");
    run(
        &args_for_apply(Target::Continue, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let arr = parsed["experimental"]["modelContextProtocolServers"]
        .as_array()
        .unwrap();
    assert!(arr.iter().any(is_managed_value));
}

#[test]
fn continue_install_apply_preserves_user_keys() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "continue.json");
    seed(
        &path,
        r#"{"models":[{"name":"x"}],"experimental":{"foo":true}}"#,
    );
    run(
        &args_for_apply(Target::Continue, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed["models"][0]["name"], "x");
    assert_eq!(parsed["experimental"]["foo"], true);
}

#[test]
fn continue_install_apply_is_idempotent() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "continue.json");
    seed(&path, "{}\n");
    let args = args_for_apply(Target::Continue, path.clone());
    run(&args, &mut env.output()).unwrap();
    let first = fs::read_to_string(&path).unwrap();
    run(&args, &mut env.output()).unwrap();
    let second = fs::read_to_string(&path).unwrap();
    assert_eq!(first, second);
}

#[test]
fn continue_uninstall_removes_marker_block_only() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "continue.json");
    seed(&path, r#"{"models":[{"name":"x"}]}"#);
    run(
        &args_for_apply(Target::Continue, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    run(
        &args_for_uninstall_apply(Target::Continue, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed["models"][0]["name"], "x");
    assert!(parsed.get("experimental").is_none());
}

#[test]
fn continue_install_refuses_malformed_config() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "continue.json");
    seed(&path, "[1,2,");
    let err = run(
        &args_for_apply(Target::Continue, path.clone()),
        &mut env.output(),
    )
    .unwrap_err();
    assert!(format!("{err}").contains("not valid JSON"));
}

#[test]
fn continue_install_writes_backup_file() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "continue.json");
    seed(&path, "{}\n");
    run(
        &args_for_apply(Target::Continue, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    assert!(
        fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains("bak."))
    );
}

// --------------------------------------------------------------
// windsurf (shape ≈ cursor)
// --------------------------------------------------------------

#[test]
fn windsurf_install_dry_run_emits_diff_no_writes() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcp_config.json");
    seed(&path, "{}\n");
    let mtime_before = fs::metadata(&path).unwrap().modified().unwrap();
    run(&args_for(Target::Windsurf, path.clone()), &mut env.output()).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(stdout.contains("dry-run"));
    assert!(stdout.contains("mcpServers"));
    assert_eq!(
        mtime_before,
        fs::metadata(&path).unwrap().modified().unwrap()
    );
}

#[test]
fn windsurf_install_apply_writes_marker_block() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcp_config.json");
    seed(&path, "{}\n");
    run(
        &args_for_apply(Target::Windsurf, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert!(parsed["mcpServers"]["ai-memory"][MARKER_START_KEY].is_string());
}

#[test]
fn windsurf_install_apply_preserves_user_keys() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcp_config.json");
    seed(&path, r#"{"mcpServers":{"k":{"command":"l"}},"a":42}"#);
    run(
        &args_for_apply(Target::Windsurf, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed["a"], 42);
    assert_eq!(parsed["mcpServers"]["k"]["command"], "l");
}

#[test]
fn windsurf_install_apply_is_idempotent() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcp_config.json");
    seed(&path, "{}\n");
    let args = args_for_apply(Target::Windsurf, path.clone());
    run(&args, &mut env.output()).unwrap();
    let first = fs::read_to_string(&path).unwrap();
    run(&args, &mut env.output()).unwrap();
    let second = fs::read_to_string(&path).unwrap();
    assert_eq!(first, second);
}

#[test]
fn windsurf_uninstall_removes_marker_block_only() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcp_config.json");
    seed(&path, r#"{"mcpServers":{"k":{"command":"l"}}}"#);
    run(
        &args_for_apply(Target::Windsurf, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    run(
        &args_for_uninstall_apply(Target::Windsurf, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed["mcpServers"]["k"]["command"], "l");
    assert!(
        parsed["mcpServers"]
            .as_object()
            .unwrap()
            .get("ai-memory")
            .is_none()
    );
}

#[test]
fn windsurf_install_refuses_malformed_config() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcp_config.json");
    seed(&path, "::");
    let err = run(
        &args_for_apply(Target::Windsurf, path.clone()),
        &mut env.output(),
    )
    .unwrap_err();
    assert!(format!("{err}").contains("not valid JSON"));
}

#[test]
fn windsurf_install_writes_backup_file() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "mcp_config.json");
    seed(&path, "{}\n");
    run(
        &args_for_apply(Target::Windsurf, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    assert!(
        fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains("bak."))
    );
}

// --------------------------------------------------------------
// generic / cross-cutting
// --------------------------------------------------------------

#[test]
fn install_creates_missing_config_file_under_apply() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "fresh-config.json");
    assert!(!path.exists());
    run(
        &args_for_apply(Target::Cursor, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    assert!(path.exists());
    let _: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
}

#[test]
fn install_round_trip_install_then_uninstall_restores_original_for_empty_seed() {
    // For a config that started as `{}\n`, install + uninstall should
    // produce a configuration that re-parses to `{}` (key set is empty).
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "rt.json");
    seed(&path, "{}\n");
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
    assert_eq!(parsed, serde_json::json!({}));
}

#[test]
fn resolve_binary_uses_override_when_provided() {
    let p = std::path::PathBuf::from("/custom/path/ai-memory");
    let resolved = resolve_binary(Some(&p));
    assert_eq!(resolved, "/custom/path/ai-memory");
}

// ---- v0.6.4-010 — per-harness install profiles ----
//
// The four MCP-standard harnesses (claude-desktop, codex, grok-cli,
// gemini-cli) use the same `mcpServers.ai-memory.{command,args,env}`
// shape. We test all four with a single shared assertion fixture
// since the writer is shared.

pub(super) fn assert_mcp_standard_apply(target: Target, fname: &str) {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, fname);
    seed(&path, "{}\n");
    run(&args_for_apply(target, path.clone()), &mut env.output()).unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    // Standard MCP shape.
    assert!(
        parsed["mcpServers"]["ai-memory"][MARKER_START_KEY].is_string(),
        "{} missing managed-block marker",
        target.name()
    );
    // v0.6.4 default profile baked into args.
    let args = parsed["mcpServers"]["ai-memory"]["args"]
        .as_array()
        .unwrap();
    let strs: Vec<&str> = args.iter().filter_map(Value::as_str).collect();
    assert_eq!(
        strs,
        vec!["mcp", "--profile", "core"],
        "{} should write `mcp --profile core` args",
        target.name()
    );
    let cmd = parsed["mcpServers"]["ai-memory"]["command"]
        .as_str()
        .unwrap();
    assert_eq!(cmd, "/usr/local/bin/ai-memory");
}

#[test]
fn claude_desktop_apply_writes_mcp_standard_with_profile_core() {
    assert_mcp_standard_apply(Target::ClaudeDesktop, "claude_desktop_config.json");
}

#[test]
fn codex_apply_writes_mcp_standard_with_profile_core() {
    assert_mcp_standard_apply(Target::Codex, "codex_config.json");
}

#[test]
fn grok_cli_apply_writes_mcp_standard_with_profile_core() {
    assert_mcp_standard_apply(Target::GrokCli, "grok_mcp.json");
}

#[test]
fn gemini_cli_apply_writes_mcp_standard_with_profile_core() {
    assert_mcp_standard_apply(Target::GeminiCli, "gemini_mcp.json");
}

#[test]
fn mcp_standard_uninstall_round_trip_restores_empty() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "claude_desktop_config.json");
    seed(&path, "{}\n");
    run(
        &args_for_apply(Target::ClaudeDesktop, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    run(
        &args_for_uninstall_apply(Target::ClaudeDesktop, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    // Empty mcpServers should be removed entirely.
    assert!(
        !parsed.as_object().unwrap().contains_key("mcpServers"),
        "uninstall should remove the empty mcpServers wrapper"
    );
}

#[test]
fn mcp_standard_apply_preserves_user_keys() {
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "codex_config.json");
    seed(
        &path,
        r#"{"mcpServers":{"other-mcp":{"command":"x","args":[]}},"unrelated":42}"#,
    );
    run(
        &args_for_apply(Target::Codex, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    // Sibling server preserved.
    assert_eq!(parsed["mcpServers"]["other-mcp"]["command"], "x");
    // Sibling top-level key preserved.
    assert_eq!(parsed["unrelated"], 42);
    // ai-memory entry written.
    assert!(parsed["mcpServers"]["ai-memory"].is_object());
}

// v0.7.0 #1378 — Codex TOML config coverage.

#[test]
fn config_format_detect_distinguishes_toml_and_json() {
    assert_eq!(
        ConfigFormat::detect(Path::new("/x/config.toml")),
        ConfigFormat::Toml
    );
    assert_eq!(
        ConfigFormat::detect(Path::new("/x/config.TOML")),
        ConfigFormat::Toml
    );
    assert_eq!(
        ConfigFormat::detect(Path::new("/x/config.json")),
        ConfigFormat::Json
    );
    assert_eq!(
        ConfigFormat::detect(Path::new("/x/noext")),
        ConfigFormat::Json
    );
}

#[test]
fn codex_apply_toml_roundtrips_and_preserves_user_keys() {
    // End-to-end TOML path: read TOML → mutate → serialise TOML →
    // round-trip-verify. Exercises the serialize_config + round-trip
    // TOML arms and read_config_or_empty's TOML success branch.
    let mut env = TestEnv::fresh();
    let path = config_path(&env, "config.toml");
    seed(
        &path,
        "unrelated = 42\n\n[mcp_servers.other-mcp]\ncommand = \"x\"\nargs = []\n",
    );
    run(
        &args_for_apply(Target::Codex, path.clone()),
        &mut env.output(),
    )
    .unwrap();
    let txt = fs::read_to_string(&path).unwrap();
    let tv: toml::Value = toml::from_str(&txt).expect("output must be valid TOML");
    let jv: Value = serde_json::to_value(&tv).unwrap();
    // Codex TOML uses the snake_case `mcp_servers` key.
    assert!(jv["mcp_servers"]["ai-memory"].is_object());
    assert_eq!(
        jv["mcp_servers"]["ai-memory"]["command"],
        "/usr/local/bin/ai-memory"
    );
    // Sibling server + top-level key preserved across the round-trip.
    assert_eq!(jv["mcp_servers"]["other-mcp"]["command"], "x");
    assert_eq!(jv["unrelated"], 42);
}

#[test]
fn read_config_or_empty_rejects_invalid_toml() {
    let env = TestEnv::fresh();
    let path = config_path(&env, "broken.toml");
    seed(&path, "this is = = not valid toml\n");
    let err = read_config_or_empty(&path).unwrap_err();
    assert!(err.to_string().contains("is not valid TOML"), "got: {err}");
}

// --------------------------------------------------------------
// v0.7-D3 — install-time system-prompt snippet
//
// These tests serialize on a module-local Mutex so they can each
// point `AI_MEMORY_SYSTEM_PROMPT_DIR` at their own tempdir without
// racing other concurrent tests. Other apply-tests in this module
// rely on the `cfg(test)` default (a per-process tempdir) so they
// never touch the operator's real `~/.config/ai-memory/`.
// --------------------------------------------------------------

/// Serialise env-var mutation across snippet tests.
pub(super) fn snippet_env_lock() -> &'static std::sync::Mutex<()> {
    use std::sync::{Mutex, OnceLock};
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Run the snippet emit path for `target` against an isolated
/// tempdir and return `(snippet_path, snippet_body)`. The tempdir
/// is leaked so the snippet file remains on disk for the caller
/// to inspect after the helper returns; the OS sweeps `/tmp` on
/// reboot.
pub(super) fn emit_snippet_isolated(target: Target) -> (PathBuf, String) {
    // Uses the dir-parameterised helper so the test does NOT touch
    // the process-global `AI_MEMORY_SYSTEM_PROMPT_DIR` env var.
    // Eliminates the `snippet_env_lock` cross-test race that flaked
    // `snippet_every_target_emits_under_budget` under
    // `--test-threads > 1` (§16 12-gate sweep observation,
    // 2026-05-13, v0.7.1-fold).
    let tmp = tempfile::tempdir().expect("tempdir");
    let tmp_path = tmp.path().to_path_buf();
    let snippet_path = write_system_prompt_snippet_to(target, &tmp_path).expect("snippet write");
    let body = fs::read_to_string(&snippet_path).expect("read snippet");
    crate::test_tmp_retain::retain(tmp); // path must outlive caller
    (snippet_path, body)
}

/// Every snippet must mention all four anchor strings the v0.7
/// surface depends on, plus the harness name verbatim.
pub(super) fn assert_snippet_anchors(target: Target, body: &str) {
    let harness = target.name();
    assert!(
        body.contains(harness),
        "snippet for {harness} missing harness literal; body was:\n{body}",
    );
    for anchor in [
        "memory_capabilities",
        "memory_load_family",
        "attest_level",
        // R5 transcript hook — wording is "R5 hook" in the body.
        "R5 hook",
    ] {
        assert!(
            body.contains(anchor),
            "snippet for {harness} missing anchor `{anchor}`; body was:\n{body}",
        );
    }
}

/// ≤200 token budget per spec. We use a coarse char-count proxy
/// (4 chars/token is the standard rule of thumb for English BPE),
/// so 200 tokens ≈ 800 chars. The actual cl100k-base count for
/// English prose with code-fence backticks runs ~10–15% lower than
/// chars/4, so a 800-char ceiling under-estimates the budget
/// conservatively.
pub(super) fn assert_snippet_token_budget(body: &str) {
    let approx_tokens = body.chars().count() / 4;
    assert!(
        approx_tokens <= 200,
        "snippet exceeds 200-token budget (≈{approx_tokens} tokens, {} chars)",
        body.chars().count(),
    );
}

#[test]
fn snippet_claude_code_has_anchors_and_under_budget() {
    let (path, body) = emit_snippet_isolated(Target::ClaudeCode);
    assert!(path.ends_with("system-prompt-claude-code.md"));
    assert_snippet_anchors(Target::ClaudeCode, &body);
    assert_snippet_token_budget(&body);
    // Claude Code's harness-specific bullet calls out ToolSearch.
    assert!(
        body.contains("ToolSearch"),
        "claude-code snippet should mention ToolSearch (deferred-tool registration)",
    );
}

#[test]
fn snippet_cursor_has_anchors_and_under_budget() {
    let (path, body) = emit_snippet_isolated(Target::Cursor);
    assert!(path.ends_with("system-prompt-cursor.md"));
    assert_snippet_anchors(Target::Cursor, &body);
    assert_snippet_token_budget(&body);
}

#[test]
fn snippet_codex_has_anchors_and_under_budget() {
    let (path, body) = emit_snippet_isolated(Target::Codex);
    assert!(path.ends_with("system-prompt-codex.md"));
    assert_snippet_anchors(Target::Codex, &body);
    assert_snippet_token_budget(&body);
}

#[test]
fn snippet_continue_has_anchors_and_under_budget() {
    let (path, body) = emit_snippet_isolated(Target::Continue);
    assert!(path.ends_with("system-prompt-continue.md"));
    assert_snippet_anchors(Target::Continue, &body);
    assert_snippet_token_budget(&body);
}

#[test]
fn snippet_every_target_emits_under_budget() {
    // The full per-target sweep — every harness gets its own
    // snippet file, each within budget and carrying every anchor.
    //
    // Hold `snippet_env_lock` across the entire iteration. Without
    // it, the per-target tests below (snippet_claude_code_*,
    // snippet_cursor_*, etc.) can grab the lock between iterations
    // and clobber `AI_MEMORY_SYSTEM_PROMPT_DIR`, racing with the
    // emit + readback this loop performs. Observed as flaky
    // assertion at `assert!(body.contains(harness))` under
    // `cargo test` default `--test-threads=N` on Linux + macOS CI.
    //
    // v0.7.0 pre-cert audit: confirmed each rendered snippet fits
    // ~173–183 chars/4 tokens against the 200-token ceiling
    // enforced by `assert_snippet_token_budget`. Headroom is
    // intentionally tight — when adding a new shared anchor or a
    // longer per-harness hint, recompute the worst-case render
    // length first (the longest body is currently `claude-code`
    // because of the ToolSearch hint). A budget overshoot here is
    // load-bearing: the snippet ships verbatim into every
    // downstream harness's system prompt, so a regression
    // silently eats their context window. If you trip this
    // assertion, trim the offending bullet — do NOT bump the
    // budget without a spec change.
    // Uses the dir-parameterised helper so each target gets its own
    // tempdir without touching the process-global
    // `AI_MEMORY_SYSTEM_PROMPT_DIR` env var. Eliminates the
    // `snippet_env_lock` cross-test race that flaked this assertion
    // under `--test-threads > 1` (§16 12-gate sweep observation,
    // 2026-05-13, v0.7.1-fold).
    for target in [
        Target::ClaudeCode,
        Target::Openclaw,
        Target::Cursor,
        Target::Cline,
        Target::Continue,
        Target::Windsurf,
        Target::ClaudeDesktop,
        Target::Codex,
        Target::GrokCli,
        Target::GeminiCli,
    ] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let tmp_path = tmp.path().to_path_buf();
        let snippet_path =
            write_system_prompt_snippet_to(target, &tmp_path).expect("snippet write");
        let body = fs::read_to_string(&snippet_path).expect("read snippet");
        crate::test_tmp_retain::retain(tmp);
        assert!(
            snippet_path.exists(),
            "snippet file for {} not created",
            target.name(),
        );
        assert_snippet_anchors(target, &body);
        assert_snippet_token_budget(&body);
    }
}

#[test]
fn snippet_emitted_during_install_apply_via_env_override() {
    // End-to-end: invoking `run()` in apply mode for a target
    // produces the snippet file at the env-overridden path and
    // logs the "wrote system-prompt snippet" line to stderr.
    let _g = snippet_env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let snippet_dir = tempfile::tempdir().expect("snippet tempdir");
    // SAFETY: mutation serialised by snippet_env_lock for this
    // test's duration.
    unsafe {
        std::env::set_var("AI_MEMORY_SYSTEM_PROMPT_DIR", snippet_dir.path());
    }

    let mut env = TestEnv::fresh();
    let cfg = config_path(&env, "settings.json");
    seed(&cfg, "{}\n");
    run(
        &args_for_apply(Target::ClaudeCode, cfg.clone()),
        &mut env.output(),
    )
    .unwrap();

    let stderr = env.stderr_str();
    assert!(
        stderr.contains("system-prompt snippet"),
        "stderr should announce snippet write; got:\n{stderr}",
    );
    assert!(
        stderr.contains("claude-code"),
        "stderr should mention the harness name; got:\n{stderr}",
    );

    let snippet = snippet_dir.path().join("system-prompt-claude-code.md");
    assert!(
        snippet.exists(),
        "snippet should exist at {}",
        snippet.display(),
    );
    let body = fs::read_to_string(&snippet).unwrap();
    assert_snippet_anchors(Target::ClaudeCode, &body);

    unsafe {
        std::env::remove_var("AI_MEMORY_SYSTEM_PROMPT_DIR");
    }
    drop(snippet_dir);
}

#[test]
fn snippet_not_emitted_on_uninstall() {
    // Uninstall path skips the snippet write — there's nothing
    // to teach the agent once the server is gone.
    let _g = snippet_env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let snippet_dir = tempfile::tempdir().expect("snippet tempdir");
    unsafe {
        std::env::set_var("AI_MEMORY_SYSTEM_PROMPT_DIR", snippet_dir.path());
    }

    let mut env = TestEnv::fresh();
    let cfg = config_path(&env, "settings.json");
    // Seed an existing managed block so uninstall has work to do.
    seed(&cfg, "{}\n");
    // Exercise snippet-write warning stderr `?` when snippet path is a directory.
    let snippet_blocker = snippet_dir.path().join("system-prompt-claude-code.md");
    fs::create_dir(&snippet_blocker).unwrap();
    struct FailStderr;
    impl std::io::Write for FailStderr {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }
    let mut ok_out = Vec::new();
    let mut fail_err = FailStderr;
    assert!(
        run(
            &args_for_apply(Target::ClaudeCode, cfg.clone()),
            &mut CliOutput {
                stdout: &mut ok_out,
                stderr: &mut fail_err,
            },
        )
        .is_err()
    );
    fs::remove_dir(&snippet_blocker).unwrap();
    run(
        &args_for_apply(Target::ClaudeCode, cfg.clone()),
        &mut env.output(),
    )
    .unwrap();
    // Reset stderr capture so we only see the uninstall-phase output.
    env.stderr.clear();

    // Now uninstall.
    run(
        &args_for_uninstall_apply(Target::ClaudeCode, cfg.clone()),
        &mut env.output(),
    )
    .unwrap();
    let stderr = env.stderr_str();
    assert!(
        !stderr.contains("system-prompt snippet"),
        "uninstall must not announce a snippet write",
    );

    unsafe {
        std::env::remove_var("AI_MEMORY_SYSTEM_PROMPT_DIR");
    }
    drop(snippet_dir);
}

// ------------------------------------------------------------------
// L0.7-3 chunk-e2 — coverage uplift to ≥95%.
// ------------------------------------------------------------------

pub(super) fn args_no_config(target: Target) -> InstallArgs {
    // TargetArgs with config=None forces the default-path discovery
    // branch in resolve_config_path.
    let t = TargetArgs {
        config: None,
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

#[test]
fn resolve_config_path_openclaw_bails_without_config() {
    let r = resolve_config_path(
        Target::Openclaw,
        &TargetArgs {
            config: None,
            ..TargetArgs::default()
        },
    );
    let err = r.unwrap_err();
    assert!(format!("{err}").contains("openclaw config path"));
}

#[test]
fn resolve_config_path_cline_bails_without_config() {
    let r = resolve_config_path(
        Target::Cline,
        &TargetArgs {
            config: None,
            ..TargetArgs::default()
        },
    );
    let err = r.unwrap_err();
    assert!(format!("{err}").contains("cline config path"));
}

#[test]
fn resolve_config_path_codex_bails_without_config() {
    let r = resolve_config_path(
        Target::Codex,
        &TargetArgs {
            config: None,
            ..TargetArgs::default()
        },
    );
    let err = r.unwrap_err();
    assert!(format!("{err}").contains("codex config path"));
}

#[test]
fn resolve_config_path_grok_cli_bails_without_config() {
    let r = resolve_config_path(
        Target::GrokCli,
        &TargetArgs {
            config: None,
            ..TargetArgs::default()
        },
    );
    let err = r.unwrap_err();
    assert!(format!("{err}").contains("grok-cli config path"));
}

#[test]
fn resolve_config_path_gemini_and_claude_desktop_and_snippet_edge_cases() {
    let gem = resolve_config_path(
        Target::GeminiCli,
        &TargetArgs {
            config: None,
            ..TargetArgs::default()
        },
    )
    .unwrap_err();
    assert!(gem.to_string().contains("gemini-cli config path"), "{gem}");

    #[cfg(not(target_os = "macos"))]
    {
        let cd = resolve_config_path(
            Target::ClaudeDesktop,
            &TargetArgs {
                config: None,
                ..TargetArgs::default()
            },
        )
        .unwrap_err();
        assert!(
            cd.to_string().contains("claude-desktop config path"),
            "{cd}"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    // Whitespace-only file treated as empty JSON object.
    let ws_json = dir.path().join("ws.json");
    std::fs::write(&ws_json, "   \n\t  ").unwrap();
    let (raw, val) = read_config_or_empty(&ws_json).unwrap();
    assert_eq!(raw, "   \n\t  ");
    assert_eq!(val, serde_json::json!({}));

    // Malformed JSON refused without overwriting.
    let bad_json = dir.path().join("bad.json");
    std::fs::write(&bad_json, "{ not json").unwrap();
    let err = read_config_or_empty(&bad_json).unwrap_err().to_string();
    assert!(err.contains("not valid JSON"), "{err}");

    // is_managed_value true vs false.
    assert!(is_managed_value(&serde_json::json!({
        MARKER_START_KEY: "managed"
    })));
    assert!(!is_managed_value(&serde_json::json!({})));
    assert!(!is_managed_value(&serde_json::json!("not-an-object")));

    // emit_diff exercises equal, changed, removed, and added line arms.
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput {
        stdout: &mut out_buf,
        stderr: &mut err_buf,
    };
    emit_diff(&mut out, "same\nold\nremoved\n", "same\nnew\n").unwrap();
    let diff = String::from_utf8(out_buf).unwrap();
    assert!(diff.contains(" same"), "{diff}");
    assert!(diff.contains("-old"), "{diff}");
    assert!(diff.contains("+new"), "{diff}");
    assert!(diff.contains("-removed"), "{diff}");

    let mut out_buf2 = Vec::new();
    let mut err_buf2 = Vec::new();
    let mut out2 = CliOutput {
        stdout: &mut out_buf2,
        stderr: &mut err_buf2,
    };
    emit_diff(&mut out2, "same\n", "same\nadded\n").unwrap();
    let diff2 = String::from_utf8(out_buf2).unwrap();
    assert!(diff2.contains("+added"), "{diff2}");
}

#[cfg(unix)]
#[test]
fn install_apply_refuses_symlink_and_reports_noop() {
    let dir = tempfile::tempdir().unwrap();
    let target_file = dir.path().join("real.json");
    std::fs::write(&target_file, "{}\n").unwrap();
    let link_path = dir.path().join("settings.json");
    std::os::unix::fs::symlink(&target_file, &link_path).unwrap();

    let args = InstallArgs {
        target: TargetCmd::ClaudeCode(TargetArgs {
            config: Some(link_path),
            apply: true,
            ..TargetArgs::default()
        }),
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    assert!(run(&args, &mut out).is_err());

    // Applying twice reports explicit no-op on the second call.
    let real_cfg = dir.path().join("claude.json");
    std::fs::write(&real_cfg, "{}\n").unwrap();
    let apply_args = InstallArgs {
        target: TargetCmd::ClaudeCode(TargetArgs {
            config: Some(real_cfg),
            apply: true,
            binary: Some(PathBuf::from("/usr/local/bin/ai-memory")),
            ..TargetArgs::default()
        }),
    };
    let (mut s1, mut e1) = (Vec::new(), Vec::new());
    run(
        &apply_args,
        &mut CliOutput {
            stdout: &mut s1,
            stderr: &mut e1,
        },
    )
    .unwrap();
    let (mut s2, mut e2) = (Vec::new(), Vec::new());
    run(
        &apply_args,
        &mut CliOutput {
            stdout: &mut s2,
            stderr: &mut e2,
        },
    )
    .unwrap();
    assert!(
        String::from_utf8(s2).unwrap().contains("no-op"),
        "expected idempotent no-op message"
    );
}
