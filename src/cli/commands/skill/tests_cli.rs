// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure unit tests for `ai-memory skill` CLI dispatch, error mapping, and
//! pre-DB `AI_MEMORY_AGENT_ID` refusal.
//!
//! Tests that trigger the `#3517` `agent_id` reader ratchet or the `#8950`
//! raw-write census remain directly in `src/cli/commands/skill.rs`.

#![allow(clippy::drop_non_drop)]
use std::path::PathBuf;

use tempfile::TempDir;

use super::render::{SKILL_ID_FLAG_REQUIRED, SKILL_SELECTOR_REQUIRED, map_skill_mcp_err};
use super::{
    ComposeArgs, ExportArgs, GetArgs, ListArgs, PromoteArgs, RegisterArgs, ResourceArgs,
    RetireArgs, SkillAction, SkillArgs, run,
};
use crate::cli::CliOutput;
use crate::db;

fn fresh_db() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ai-memory.db");
    let _conn = db::open(&path).unwrap();
    (dir, path)
}

fn minimal_skill_md(name: &str) -> String {
    format!("---\nnamespace: testns\nname: {name}\ndescription: A demo skill.\n---\n\nBody.\n")
}

#[test]
fn cli_skill_register_inline_smoke() {
    let (_dir, db_path) = fresh_db();
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::Register(RegisterArgs {
            manifest: None,
            inline: Some(minimal_skill_md("cli-register")),
            parameters_schema: None,
            json: true,
        }),
    };
    let code = run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 0);
    drop(out);
    let text = String::from_utf8(stdout).unwrap();
    assert!(text.contains("\"registered\""));
    assert!(text.contains("cli-register"));
}

#[test]
fn cli_skill_get_missing_id_exits_nonzero() {
    let (_dir, db_path) = fresh_db();
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::Get(GetArgs {
            id: "no-such-skill".to_string(),
            json: true,
        }),
    };
    let code = run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 2);
    drop(out);
    let err = String::from_utf8(stderr).unwrap();
    assert!(err.contains(crate::errors::msg::SKILL_NOT_FOUND));
}

#[test]
fn cli_skill_register_human_render_emits_summary_line() {
    let (_dir, db_path) = fresh_db();
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::Register(RegisterArgs {
            manifest: None,
            inline: Some(minimal_skill_md("cli-register-human")),
            parameters_schema: None,
            json: false,
        }),
    };
    let code = run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 0);
    drop(out);
    let text = String::from_utf8(stdout).unwrap();
    // The human-render path emits "registered skill {ns}/{name} ..."
    assert!(
        text.starts_with("registered skill "),
        "expected human-render summary line, got: {text}"
    );
    assert!(text.contains("cli-register-human"));
    assert!(text.contains("digest="));
    assert!(text.contains("signed="));
}

#[test]
fn cli_skill_register_handler_error_writes_to_stderr_and_returns_2() {
    let (_dir, db_path) = fresh_db();
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    // Pass neither --manifest nor --inline — substrate returns the
    // "either/or" error string. Exits 2 with stderr text.
    let args = SkillArgs {
        action: SkillAction::Register(RegisterArgs {
            manifest: None,
            inline: None,
            parameters_schema: None,
            json: true,
        }),
    };
    let code = run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 2);
    drop(out);
    let err = String::from_utf8(stderr).unwrap();
    assert!(
        err.starts_with("ai-memory skill register:"),
        "expected stderr prefix, got: {err}"
    );
}

#[test]
fn cli_skill_resource_returns_2_on_missing_skill() {
    let (_dir, db_path) = fresh_db();
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::Resource(ResourceArgs {
            id: "no-such-skill-id".to_string(),
            path: "doesnt-matter.txt".to_string(),
            json: false,
        }),
    };
    let code = run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 2);
    drop(out);
    let err = String::from_utf8(stderr).unwrap();
    assert!(err.starts_with("ai-memory skill resource:"));
}

#[test]
fn cli_skill_promote_returns_2_on_missing_reflection() {
    let (_dir, db_path) = fresh_db();
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::Promote(PromoteArgs {
            id: "no-such-reflection".to_string(),
            name: "demo-skill".to_string(),
            description: "Promoted from missing reflection.".to_string(),
            parameters_schema: None,
            json: true,
        }),
    };
    let code = run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 2);
    drop(out);
    let err = String::from_utf8(stderr).unwrap();
    assert!(err.starts_with("ai-memory skill promote:"));
}

#[test]
fn cli_skill_compose_returns_2_on_missing_skill() {
    let (_dir, db_path) = fresh_db();
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::Compose(ComposeArgs {
            id: "no-such-skill".to_string(),
            budget_tokens: None,
            json: true,
        }),
    };
    let code = run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 2);
    drop(out);
    let err = String::from_utf8(stderr).unwrap();
    assert!(err.starts_with("ai-memory skill compose:"));
}

#[test]
fn map_skill_mcp_err_retire_selector_uses_cli_flags_3414() {
    let mapped = map_skill_mcp_err(
        "retire",
        "memory_skill_retire requires either 'skill_id' or both 'namespace' and 'name'",
    );
    assert_eq!(mapped, SKILL_SELECTOR_REQUIRED);
    assert!(!mapped.contains("memory_skill_retire"));
    assert!(!mapped.contains("skill_id"));
}

#[test]
fn map_skill_mcp_err_delete_selector_uses_cli_flags_3414() {
    let mapped = map_skill_mcp_err(
        "delete",
        "memory_skill_delete requires either 'skill_id' or both 'namespace' and 'name'",
    );
    assert_eq!(mapped, SKILL_SELECTOR_REQUIRED);
    assert!(!mapped.contains("memory_skill_delete"));
}

#[test]
fn map_skill_mcp_err_resource_requires_id_flag_3414() {
    let mapped = map_skill_mcp_err("resource", "memory_skill_resource requires 'skill_id'");
    assert_eq!(mapped, SKILL_ID_FLAG_REQUIRED);
    assert!(!mapped.contains("skill_id"));
}

#[test]
fn cli_skill_retire_missing_selector_maps_cli_flags_3414() {
    let (_dir, db_path) = fresh_db();
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::Retire(RetireArgs {
            id: None,
            name: None,
            namespace: None,
            unretire: false,
            reason: None,
            json: false,
        }),
    };
    let code = run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 2);
    drop(out);
    let err = String::from_utf8(stderr).unwrap();
    assert!(err.contains("ai-memory skill retire:"), "got: {err}");
    assert!(err.contains(SKILL_SELECTOR_REQUIRED), "got: {err}");
    assert!(!err.contains("memory_skill_retire"), "MCP tool");
    assert!(!err.contains("skill_id"), "MCP param");
    assert!(stdout.is_empty());
}

/// #10122 — all five skill read verbs (`list`, `get`, `resource`, `export`,
/// `compose`) MUST refuse a shape-invalid `AI_MEMORY_AGENT_ID` BEFORE
/// opening the database (`db::open` runs migrations and
/// `scan_head_anchor_log`). Using a path whose parent is a regular file
/// proves `db::open` is never reached on a refused agent id.
#[test]
fn skill_read_verbs_refuse_invalid_agent_id_before_db_open_10122() {
    const BAD: &str = "not a valid id";
    let _guard = crate::identity::test_agent_id::AgentIdOverride::set(BAD);
    let dir = TempDir::new().unwrap();
    let blocker = dir.path().join("not-a-directory");
    let durability =
        crate::storage::snapshot_file::write_replacing(&blocker, "skill read blocker", b"blocker")
            .unwrap();
    crate::storage::snapshot_file::require_durable(durability).unwrap();
    let unopenable_db = blocker.join("ai-memory.db");
    let want_reason = format!(
        "AI_MEMORY_AGENT_ID is invalid: {}",
        crate::validate::validate_agent_id_shape(BAD).expect_err("BAD must be shape-invalid")
    );
    let verbs = [
        (
            "list",
            SkillAction::List(ListArgs {
                namespace: None,
                filter: None,
                include_retired: false,
                json: true,
            }),
        ),
        (
            "get",
            SkillAction::Get(GetArgs {
                id: "sk-any".to_string(),
                json: true,
            }),
        ),
        (
            "resource",
            SkillAction::Resource(ResourceArgs {
                id: "sk-any".to_string(),
                path: "scripts/run.py".to_string(),
                json: true,
            }),
        ),
        (
            "export",
            SkillAction::Export(ExportArgs {
                id: "sk-any".to_string(),
                output: dir.path().join("export-out"),
                json: true,
            }),
        ),
        (
            "compose",
            SkillAction::Compose(ComposeArgs {
                id: "sk-any".to_string(),
                budget_tokens: None,
                json: true,
            }),
        ),
    ];
    for (verb, action) in verbs {
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let code = run(&unopenable_db, &SkillArgs { action }, None, &mut out)
            .unwrap_or_else(|e| panic!("verb={verb} opened db before refusing bad id: {e:#}"));
        drop(out);
        assert_eq!(code, 2, "verb={verb}");
        assert!(stdout.is_empty(), "verb={verb} must not write stdout");
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!("ai-memory skill {verb}: {want_reason}\n"),
            "verb={verb}"
        );
    }
}
