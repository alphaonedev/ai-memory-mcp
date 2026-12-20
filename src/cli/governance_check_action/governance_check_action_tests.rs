// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::tests::{open_seeded_conn, seed_rules_db};
use super::*;

#[test]
fn refuses_filesystem_write_to_tmp() {
    // v0.7.0 #1043 (Agent-6 #6) — acquire the forensic-sink
    // lock alongside the pubkey guard. `run()` → `run_check`
    // → `check_agent_action` → `emit_forensic_decision` →
    // `record_decision` writes to the process-wide
    // `governance::audit::SINK`. Without the lock, a sibling
    // test in the same lib-test binary that called
    // `audit::init` with its own tempdir could bleed decisions
    // into our tempdir (or vice-versa). Today's lib-test
    // scheduler keeps this benign on macOS/Linux, but the
    // explicit lock makes the isolation invariant load-bearing.
    let _audit_lock = crate::governance::audit::forensic_sink_test_lock().lock();
    let _no_pubkey = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    let tmp = seed_rules_db();
    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    let args = CheckActionArgs {
        kind: Some("filesystem_write".into()),
        command: None,
        path: Some("/tmp/foo.txt".into()),
        host: None,
        binary: None,
        custom_kind: None,
        agent_id: None,
        from_pretool_stdin: false,
        json: true,
    };
    run(tmp.path(), &args, &mut out).unwrap();
    let stdout = String::from_utf8(so).unwrap();
    let v: Value = serde_json::from_str(stdout.trim()).unwrap();
    // v0.7.0 #1103 — structured Deny envelope. Pre-#1103 the JSON
    // shape was the raw `run_check` envelope (`decision.decision`,
    // `decision.rule_id`). Post-#1103 a refuse verdict is lifted
    // to the top-level `GOVERNANCE_REFUSED` envelope so MCP / HTTP /
    // CLI agree on the uppercase tag + flat-fielded shape.
    assert_eq!(
        v["error"], "GOVERNANCE_REFUSED",
        "#1103: refuse verdict must surface `error=GOVERNANCE_REFUSED`"
    );
    assert_eq!(
        v["decision"], "deny",
        "#1103: refuse verdict must surface `decision=deny` (CLI/HTTP parity tag)"
    );
    assert_eq!(
        v["rule_id"], "R001",
        "#1103: refuse verdict must surface flat `rule_id` at the top level"
    );
    assert_eq!(
        v["kind"], "filesystem_write",
        "#1103: refuse envelope echoes the action kind"
    );
    assert!(
        v["reason"].as_str().unwrap_or("").contains("/tmp"),
        "#1103: refuse envelope carries the substrate `reason` string"
    );
}

/// v0.7.0 #1103 — Allow / warn verdicts keep the legacy envelope
/// shape so existing callers that parse `decision.decision` aren't
/// broken. Only the refuse path lifts to the `GOVERNANCE_REFUSED`
/// tag. Pins the back-compat half of the #1103 fix.
#[test]
fn allow_verdict_keeps_legacy_envelope_1103() {
    let _audit_lock = crate::governance::audit::forensic_sink_test_lock().lock();
    let _no_pubkey = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    let tmp = seed_rules_db();
    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    let args = CheckActionArgs {
        kind: Some("filesystem_write".into()),
        command: None,
        // Path outside /tmp — substrate rule allows.
        path: Some("/home/user/ok.txt".into()),
        host: None,
        binary: None,
        custom_kind: None,
        agent_id: None,
        from_pretool_stdin: false,
        json: true,
    };
    run(tmp.path(), &args, &mut out).unwrap();
    let stdout = String::from_utf8(so).unwrap();
    let v: Value = serde_json::from_str(stdout.trim()).unwrap();
    // Allow path keeps the raw envelope shape.
    assert_eq!(v["decision"]["decision"], "allow");
    assert!(
        v.get("error").is_none(),
        "#1103: allow verdicts must NOT carry the GOVERNANCE_REFUSED tag"
    );
}

#[test]
fn allows_filesystem_write_outside_tmp() {
    // v0.7.0 #1043 — see comment on
    // `refuses_filesystem_write_to_tmp` for the lock rationale.
    let _audit_lock = crate::governance::audit::forensic_sink_test_lock().lock();
    let _no_pubkey = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    let tmp = seed_rules_db();
    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    let args = CheckActionArgs {
        kind: Some("filesystem_write".into()),
        command: None,
        path: Some("/home/user/ok.txt".into()),
        host: None,
        binary: None,
        custom_kind: None,
        agent_id: None,
        from_pretool_stdin: false,
        json: false,
    };
    run(tmp.path(), &args, &mut out).unwrap();
    let stdout = String::from_utf8(so).unwrap();
    assert!(stdout.trim() == "Allow", "got: {stdout}");
}

#[test]
fn missing_required_field_errors() {
    // v0.7.0 #1043 — even error-path tests acquire the lock so
    // a future change that starts emitting forensic rows on the
    // missing-field error path inherits the isolation.
    let _audit_lock = crate::governance::audit::forensic_sink_test_lock().lock();
    let tmp = seed_rules_db();
    let mut so = Vec::<u8>::new();
    let mut se = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut so, &mut se);
    let args = CheckActionArgs {
        kind: Some("filesystem_write".into()),
        command: None,
        path: None,
        host: None,
        binary: None,
        custom_kind: None,
        agent_id: None,
        from_pretool_stdin: false,
        json: false,
    };
    let err = run(tmp.path(), &args, &mut out).unwrap_err();
    assert!(err.to_string().contains("path"), "got: {err}");
}

// --- #1811 PreToolUse `--from-pretool-stdin` wrapper regression tests ---
//
// These pin the exact bug class #1811 reported: the hook → tool-args
// contract. The OLD installer wrote a `type:mcp_tool` entry with no
// `input`, so the tool errored "kind is required" and the gate never
// evaluated a rule (and even a Refuse would not block). The wrapper now
// owns the mapping; a re-introduction of a missing-field / wrong-kind
// mapping, or a Refuse that fails to translate into a `deny`, trips here.

#[test]
fn pretool_filesystem_write_to_tmp_denies() {
    let _audit_lock = crate::governance::audit::forensic_sink_test_lock().lock();
    let _no_pubkey = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    let tmp = seed_rules_db();
    let conn = open_seeded_conn(&tmp);
    // Synthetic Claude Code PreToolUse event for an Edit into /tmp.
    let event = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Edit",
        "tool_input": { "file_path": "/tmp/foo.txt", "old_string": "a", "new_string": "b" },
    });
    let decision = decide_pretool_event(&conn, "anonymous:mcp", &event)
        .expect("rule check ok")
        .expect("a refuse rule must yield a decision");
    assert_eq!(
        decision.permission, "deny",
        "#1811: a substrate Refuse must translate to a Claude Code `deny` so the tool BLOCKS"
    );
    assert!(
        decision.reason.contains("/tmp"),
        "deny reason must carry the substrate rule reason, got: {}",
        decision.reason
    );
    // And the emitted wire JSON is the documented CC contract shape.
    let cc = decision.to_cc_json();
    assert_eq!(cc["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert_eq!(cc["hookSpecificOutput"]["permissionDecision"], "deny");
}

#[test]
fn pretool_filesystem_write_outside_tmp_allows() {
    let _audit_lock = crate::governance::audit::forensic_sink_test_lock().lock();
    let _no_pubkey = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    let tmp = seed_rules_db();
    let conn = open_seeded_conn(&tmp);
    let event = serde_json::json!({
        "tool_name": "Write",
        "tool_input": { "file_path": "/home/user/ok.txt", "content": "hi" },
    });
    let decision = decide_pretool_event(&conn, "anonymous:mcp", &event).expect("rule check ok");
    assert!(
        decision.is_none(),
        "a non-matching path must allow (no output)"
    );
}

#[test]
fn pretool_bash_no_rule_allows() {
    let _audit_lock = crate::governance::audit::forensic_sink_test_lock().lock();
    let _no_pubkey = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    let tmp = seed_rules_db();
    let conn = open_seeded_conn(&tmp);
    // Bash maps to kind=bash; seeded DB only has a filesystem_write rule,
    // so this must allow — proving the kind mapping is wired (no "kind is
    // required" error, the #1811 symptom).
    let event = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": { "command": "ls -la", "description": "list" },
    });
    let decision = decide_pretool_event(&conn, "anonymous:mcp", &event).expect("rule check ok");
    assert!(decision.is_none(), "bash with no matching rule allows");
}

#[test]
fn pretool_unmapped_tool_allows() {
    let tmp = seed_rules_db();
    let conn = open_seeded_conn(&tmp);
    // A read-only tool the matcher should never route here; if it does,
    // it is ungoverned → allow without ever touching the rules engine.
    let event = serde_json::json!({
        "tool_name": "Read",
        "tool_input": { "file_path": "/tmp/whatever" },
    });
    let decision = decide_pretool_event(&conn, "anonymous:mcp", &event).expect("ok");
    assert!(decision.is_none(), "ungoverned tool allows");
}

#[test]
fn pretool_degenerate_event_missing_field_allows() {
    let tmp = seed_rules_db();
    let conn = open_seeded_conn(&tmp);
    // Governed tool but no `command` → degenerate event → allow, never
    // brick the tool (and never error "command is required").
    let event = serde_json::json!({ "tool_name": "Bash", "tool_input": {} });
    let decision = decide_pretool_event(&conn, "anonymous:mcp", &event).expect("ok");
    assert!(decision.is_none(), "missing required field allows");
}

#[test]
fn map_notebook_edit_uses_notebook_path() {
    let (kind, bag) = map_tool_to_action(
        "NotebookEdit",
        &serde_json::json!({ "notebook_path": "/nb/x.ipynb", "new_source": "1" }),
    )
    .expect("NotebookEdit is governed");
    assert_eq!(kind, "filesystem_write");
    assert_eq!(bag["path"], "/nb/x.ipynb");
}
