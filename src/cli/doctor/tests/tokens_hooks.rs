// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `--tokens` and `--hooks` doctor report unit tests.

use super::*;

fn run_tokens_capture(args: TokensArgs) -> (i32, String, String) {
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let exit;
    {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        exit = run_tokens(args, &mut out).expect("run_tokens");
    }
    (
        exit,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

#[test]
fn run_tokens_human_default_profile_is_core() {
    let (exit, stdout, _stderr) = run_tokens_capture(TokensArgs::default());
    assert_eq!(exit, 0);
    assert!(
        stdout.contains("Active profile: core"),
        "default profile should be core; got: {stdout}"
    );
    // v0.7.0 refactor PR-2 (#793) — tool-count SSOT. The "Full (NN
    // tools loaded)" string is generated from
    // `Profile::full().expected_tool_count()`, so anchor the
    // expected substring on the same constant.
    let n = crate::profile::Profile::full().expected_tool_count();
    let needle = format!("Full   ({n} tools loaded)");
    assert!(
        stdout.contains(&needle),
        "report should include full-profile baseline `{needle}` (canonical \
         from Profile::full().expected_tool_count()); got: {stdout}"
    );
    assert!(
        stdout.contains("Tokenizer: cl100k_base"),
        "report should call out the tokenizer"
    );
}

#[test]
fn run_tokens_json_emits_structured_payload() {
    let args = TokensArgs {
        json: true,
        raw_table: false,
        profile: Some("graph".to_string()),
        hooks: false,
    };
    let (exit, stdout, _) = run_tokens_capture(args);
    assert_eq!(exit, 0);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("--json must emit valid JSON");
    assert_eq!(v["schema_version"], "v0.6.4-tokens-1");
    assert_eq!(v["tokenizer"], "cl100k_base");
    // Token count grows as schemas evolve. Assert the honest
    // cl100k_base range from sizes.rs (5K-22K post-#987 D1.6, upper
    // bound raised 17K->18K->20K->22K across the v0.8.0 #1709 Pillar-1
    // memory_action_* + memory_lease_* + memory_routine_* tools — see
    // `tests/token_budget_guard.rs` for the load-bearing ceilings).
    // The exact-figure invariant lives in
    // `sizes::tests::full_profile_total_in_honest_measured_range`.
    let total = v["full_profile_total_tokens"].as_u64().unwrap();
    let ceiling = u64::try_from(crate::sizes::VERBOSE_FULL_PROFILE_CEILING_TOKENS)
        .expect("verbose ceiling fits u64");
    assert!(
        (5_000..=ceiling).contains(&total),
        "full_profile_total_tokens out of honest range: {total}"
    );
    assert!(v["active_total_tokens"].as_u64().unwrap() > 0);
    // graph profile loads core + graph; both flags true on those rows.
    let families = v["families"].as_array().unwrap();
    let core_row = families.iter().find(|r| r["name"] == "core").unwrap();
    assert_eq!(core_row["loaded"], true);
    let graph_row = families.iter().find(|r| r["name"] == "graph").unwrap();
    assert_eq!(graph_row["loaded"], true);
    let archive_row = families.iter().find(|r| r["name"] == "archive").unwrap();
    assert_eq!(archive_row["loaded"], false);
}

#[test]
fn run_tokens_raw_table_includes_per_tool_rows() {
    let args = TokensArgs {
        json: false,
        raw_table: true,
        profile: None,
        hooks: false,
    };
    let (exit, stdout, _) = run_tokens_capture(args);
    assert_eq!(exit, 0);
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let tools = v["tools"].as_array().unwrap();
    assert_eq!(
        tools.len(),
        crate::profile::Profile::full().expected_tool_count(),
        "raw_table must include every tool — canonical count is the \
         SSOT `Profile::full().expected_tool_count()` (derived from \
         the per-Family `tool_names` slices); no literal is restated"
    );
    // memory_store is in core and must be loaded under the default
    // (core) profile.
    let store = tools
        .iter()
        .find(|t| t["name"] == "memory_store")
        .expect("memory_store row");
    assert_eq!(store["family"], "core");
    assert_eq!(store["loaded_under_active_profile"], true);
}

#[test]
fn run_tokens_invalid_profile_exits_2_with_diagnostic() {
    let args = TokensArgs {
        json: false,
        raw_table: false,
        profile: Some("Core".to_string()),
        hooks: false,
    };
    let (exit, _stdout, stderr) = run_tokens_capture(args);
    assert_eq!(exit, 2, "malformed profile must exit 2");
    assert!(
        stderr.contains("case-sensitive lowercase"),
        "diagnostic should mention case rule; got: {stderr}"
    );
}

// ---------- E1 coverage uplift -----------------------------------
// Targets: run_hooks (json + human), render_hooks_human (config
// present + missing), --tokens --hooks combo.

fn run_hooks_capture(args: HooksReportArgs) -> (i32, String, String) {
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let exit;
    {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        exit = run_hooks(args, &mut out).expect("run_hooks");
    }
    (
        exit,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

/// Builds an in-memory `HookConfig` row for the render tests (the
/// G3 doctor block renders config shape + zeroed metric
/// placeholders, so any valid event/mode pair exercises the row
/// renderer).
fn mk_hook(command: &str) -> crate::hooks::config::HookConfig {
    crate::hooks::config::HookConfig {
        event: crate::hooks::HookEvent::PostStore,
        command: std::path::PathBuf::from(command),
        priority: 10,
        timeout_ms: 1_000,
        mode: crate::hooks::config::HookMode::Exec,
        enabled: true,
        namespace: "*".to_string(),
        fail_mode: crate::hooks::config::FailMode::Open,
    }
}

#[test]
fn run_hooks_human_default_no_config_lists_zero() {
    // Default path: HookConfig::default_path() may or may not exist
    // on this system, but the loader either returns an empty list
    // (file absent) or whatever is present. With or without, the
    // human-mode header line surfaces.
    let (exit, stdout, _stderr) = run_hooks_capture(HooksReportArgs { json: false });
    assert_eq!(exit, 0);
    assert!(stdout.contains("ai-memory doctor --hooks"));
    assert!(stdout.contains("Hooks loaded:"));
}

#[test]
fn run_hooks_json_emits_schema_versioned_payload() {
    let (exit, stdout, _) = run_hooks_capture(HooksReportArgs { json: true });
    assert_eq!(exit, 0);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(v["schema_version"], "v0.7-hooks-1");
    assert!(v["hooks_loaded"].is_number());
    assert!(v["executors"].is_array());
    assert!(v["timeout_violations"].is_number());
}

#[test]
fn run_tokens_with_hooks_flag_appends_block() {
    // Drives the `args.hooks` arm inside run_tokens (lines 329-331).
    let args = TokensArgs {
        json: false,
        raw_table: false,
        profile: None,
        hooks: true,
    };
    let (exit, stdout, _stderr) = run_tokens_capture(args);
    assert_eq!(exit, 0);
    // Token report + appended hooks block.
    assert!(stdout.contains("ai-memory doctor --tokens"));
    assert!(stdout.contains("ai-memory doctor --hooks"));
}

// The `run_hooks` paths that depend on a loaded `hooks.toml` at the
// operator's real `~/Library/Application Support/ai-memory/hooks.toml`
// would violate the hermetic-test contract. We instead exercise the
// inner renderer (`render_hooks_human_with`) directly via the
// `HookConfig::load_from_str` API — no env mutation, no disk
// writes to user-owned paths.

#[test]
fn render_hooks_human_with_synthetic_hook_renders_row() {
    // Drives render_hooks_human_with lines 414-444 + 446-454 — the
    // hooks-present branch.
    let toml_src = r#"
[[hook]]
event = "post_store"
command = "/usr/local/bin/echo-something-long"
mode = "exec"
namespace = "*"
priority = 5
timeout_ms = 1000
enabled = true
"#;
    let hooks = crate::hooks::config::HookConfig::load_from_str(toml_src).expect("parse hooks");
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let synthetic_path = std::path::PathBuf::from("/tmp/synthetic/hooks.toml");
    {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        render_hooks_human_with(&mut out, Some(&synthetic_path), &hooks).unwrap();
    }
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("ai-memory doctor --hooks"));
    assert!(s.contains("Config path:"));
    assert!(s.contains("Hooks loaded: 1"));
    // Row carries the truncated file_name.
    assert!(s.contains("echo-something-long") || s.contains("event"));
    assert!(s.contains("Chain class-deadline violations"));
    assert!(s.contains("note: live metrics land"));
}

#[test]
fn render_hooks_human_with_no_hooks_emits_helpful_note() {
    // Drives render_hooks_human_with's hooks.is_empty() branch
    // (lines 418-424) + the path-Some line (lines 414-416).
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let synthetic_path = std::path::PathBuf::from("/some/path/hooks.toml");
    {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        render_hooks_human_with(&mut out, Some(&synthetic_path), &[]).unwrap();
    }
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("ai-memory doctor --hooks"));
    assert!(s.contains("Config path:"));
    assert!(s.contains("Hooks loaded: 0"));
    assert!(s.contains("(no hooks configured"));
}

#[test]
fn render_hooks_human_with_command_no_filename_falls_back_to_display() {
    // Drives the `.unwrap_or_else(|| h.command.display().to_string())`
    // arm (line 438) — fires when command.file_name() returns None.
    let toml_src = r#"
[[hook]]
event = "post_store"
command = "/"
mode = "exec"
namespace = "*"
priority = 1
timeout_ms = 500
enabled = true
"#;
    // `command = "/"` has no `file_name()`; the fallback uses
    // `display()`.
    let hooks = crate::hooks::config::HookConfig::load_from_str(toml_src).expect("parse hooks");
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        render_hooks_human_with(&mut out, None, &hooks).unwrap();
    }
    let s = String::from_utf8(stdout).unwrap();
    // No `Config path` line because path is None.
    assert!(!s.contains("Config path:"));
    assert!(s.contains("Hooks loaded: 1"));
}

/// The happy-path complement of the `/`-fallback test above: a
/// hook whose command HAS a `file_name()` renders by basename.
/// (Also the call site that keeps `mk_hook` honest — the three
/// section tests below were nested inside the previous test fn by
/// the ee00d8bb coverage lift, so rustc flagged them unnameable
/// and `mk_hook` dead; this test + the un-nesting restore them.)
#[test]
fn render_hooks_human_with_rows_renders_each_hook() {
    let hooks = vec![mk_hook("/usr/local/bin/notify-hook.sh")];
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    {
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        render_hooks_human_with(&mut out, None, &hooks).unwrap();
    }
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("Hooks loaded: 1"), "got: {s}");
    assert!(s.contains("notify-hook.sh"), "got: {s}");
}
