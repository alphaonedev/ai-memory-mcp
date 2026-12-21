// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Extracted unit tests for `ai-memory skill` CLI dispatch (split from
//! `src/cli/commands/skill.rs` to keep the parent file below 800 LOC).
//!
//! Tests that trigger the `#3517` `agent_id` reader ratchet remain directly in
//! `src/cli/commands/skill.rs` so `test-agent-id-reader-baseline.txt` stays
//! exact; pure CLI unit tests live in `tests_cli.rs`.

#![allow(clippy::drop_non_drop)] // explicit borrow-release of CliOutput.

use std::path::PathBuf;

use tempfile::TempDir;

use super::{GetArgs, ListArgs, RegisterArgs, SkillAction, SkillArgs, run};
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
fn cli_skill_register_manifest_file_path_normalised_to_parent_dir() {
    // The run_register branch: if --manifest points to a FILE (not a
    // directory), the parent dir is handed to the substrate. Build a real
    // folder with SKILL.md and pass the file path to exercise the
    // is_file() → parent-dir branch.
    let (dir, db_path) = fresh_db();
    let folder = dir.path().join("skill-folder");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(
        folder.join("SKILL.md"),
        minimal_skill_md("cli-manifest-file"),
    )
    .unwrap();

    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SkillArgs {
        action: SkillAction::Register(RegisterArgs {
            manifest: Some(folder.join("SKILL.md")),
            inline: None,
            parameters_schema: None,
            json: true,
        }),
    };
    let code = run(&db_path, &args, None, &mut out).unwrap();
    assert_eq!(code, 0);
    drop(out);
    let text = String::from_utf8(stdout).unwrap();
    assert!(text.contains("cli-manifest-file"));
}

/// #8832 (security L3) — a configured but shape-invalid
/// `AI_MEMORY_AGENT_ID` is refused by every skill read verb (exit 2 with
/// the resolver's exact text), never widened to the trust-all posture.
///
/// The body runs in a clean-environment child of this test binary that
/// receives `AI_MEMORY_AGENT_ID` on its `Command` (the #3152 / #3523
/// shape): writing this process's environment would race every
/// concurrently running lib test that reads it (test-env-lock arm (d)).
/// The child writes a done-marker only after the body returns, because a
/// filter that matched nothing exits 0 too. No re-exec helper exists off
/// unix, and no CI runner either.
#[cfg(unix)]
#[test]
fn skill_read_verbs_refuse_a_shape_invalid_agent_id_8832() {
    use crate::recover::in_tx_fault::{CHILD_MARKER_ENV, CHILD_ROLE_ENV, child_role_is, child_var};
    const TEST: &str = "skill_read_verbs_refuse_a_shape_invalid_agent_id_8832";
    const BAD: &str = "not a valid id";
    if child_role_is(TEST) {
        assert_read_verbs_refuse_bad_agent_id(BAD);
        std::fs::write(child_var(CHILD_MARKER_ENV), TEST).expect("write the #8832 done marker");
        return;
    }
    let sandbox = crate::test_support::TestSandbox::new();
    let marker = sandbox.work().join("done-8832");
    let out = crate::test_support::spawn_test_child(
        &sandbox,
        &format!("cli::commands::skill::skill_tests::{TEST}"),
        &[
            ("AI_MEMORY_AGENT_ID", BAD),
            (CHILD_ROLE_ENV, TEST),
            (CHILD_MARKER_ENV, &marker.to_string_lossy()),
        ],
    );
    let detail = format!(
        "status={:?}\nstdout={}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "the {TEST} child failed: {detail}");
    assert_eq!(
        std::fs::read_to_string(&marker).ok().as_deref(),
        Some(TEST),
        "the child must have run {TEST}: {detail}"
    );
}

/// The #8832 child body: `AI_MEMORY_AGENT_ID` is `bad` in this process.
#[cfg(unix)]
fn assert_read_verbs_refuse_bad_agent_id(bad: &str) {
    let (_dir, db_path) = fresh_db();
    let want_reason = format!(
        "AI_MEMORY_AGENT_ID is invalid: {}",
        crate::validate::validate_agent_id_shape(bad).expect_err("BAD must be shape-invalid")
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
    ];
    let mut results = Vec::new();
    for (verb, action) in verbs {
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let code = run(&db_path, &SkillArgs { action }, None, &mut out).unwrap();
        drop(out);
        results.push((verb, code, stdout, String::from_utf8(stderr).unwrap()));
    }
    for (verb, code, stdout, stderr) in results {
        assert_eq!(code, 2, "verb={verb}");
        assert!(stdout.is_empty(), "verb={verb} served output");
        assert_eq!(
            stderr,
            format!("ai-memory skill {verb}: {want_reason}\n"),
            "verb={verb}"
        );
    }
}
