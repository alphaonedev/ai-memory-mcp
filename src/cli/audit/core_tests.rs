// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core audit CLI tests (`verify`, `tail`, `path`, `show`, `bootstrap-node`).

use super::types::*;
use super::*;
use crate::audit::AuditEvent;
use crate::audit::{
    AuditAction as AAct, AuditOutcome, CHAIN_HEAD_PREV_HASH, EventBuilder, actor, target_memory,
};
use crate::cli::CliOutput;
use crate::config::AppConfig;
use crate::config::AuditConfig;
use crate::models::Tier;
use std::fs;
use std::path::Path;

fn write_chained_log(dir: &Path) -> std::path::PathBuf {
    // Build a 3-line chain by hand using the public API; we use
    // the audit module's `init` so emit() produces the lines.
    let path = dir.join("audit.log");
    // Reset the global sink across test runs by spinning a fresh
    // process is impossible; fall back to writing the lines
    // directly.
    let mut prev_hash = CHAIN_HEAD_PREV_HASH.to_string();
    let mut buf = String::new();
    for seq in 1..=3 {
        let ev = make_event(seq, &prev_hash);
        prev_hash = ev.self_hash.clone();
        buf.push_str(&serde_json::to_string(&ev).unwrap());
        buf.push('\n');
    }
    fs::write(&path, buf).unwrap();
    path
}

fn make_event(seq: u64, prev: &str) -> AuditEvent {
    let mut ev = AuditEvent {
        schema_version: crate::audit::SCHEMA_VERSION,
        timestamp: format!("2026-04-30T00:00:0{seq}+00:00"),
        sequence: seq,
        actor: actor("ai:test@host:pid-1", "host_fallback", None),
        action: AAct::Store,
        target: target_memory(
            format!("mem-{seq}"),
            "ns-x",
            Some("title".to_string()),
            Some(Tier::Mid.as_str().to_string()),
            None,
        ),
        outcome: AuditOutcome::Allow,
        auth: None,
        session_id: None,
        request_id: None,
        error: None,
        prev_hash: prev.to_string(),
        self_hash: String::new(),
    };
    // Recompute self_hash via the builder helper exposed
    // through serde round-trip in tests.
    let canonical = {
        let mut clone = ev.clone();
        clone.self_hash.clear();
        serde_json::to_string(&clone).unwrap()
    };
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(canonical.as_bytes());
    let bytes = h.finalize();
    let mut s = String::with_capacity(64);
    for b in bytes.iter() {
        s.push_str(&format!("{b:02x}"));
    }
    ev.self_hash = s;
    ev
}

#[test]
fn audit_verify_subcmd_reports_ok_for_valid_chain() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_chained_log(tmp.path());
    let cfg = AppConfig {
        audit: Some(AuditConfig {
            enabled: Some(true),
            path: Some(p.to_string_lossy().into_owned()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_verify(
        &VerifyArgs {
            path: Some(p.to_string_lossy().into_owned()),
            json: true,
            since: None,
            forensic_agent_id: None,
            acknowledge_gaps: Vec::new(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 0);
    let s = std::str::from_utf8(&stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(s.trim()).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["total_lines"], 3);
}

/// #4021: run `audit verify` over the real-mechanism gapped trail (one
/// event lost to a failed write) with the given acknowledgements.
fn verify_gapped(json: bool, ack: &[&str]) -> (i32, String, String) {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("audit.log");
    fs::write(&p, crate::audit::gapped_trail_for_test()).unwrap();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_verify(
        &VerifyArgs {
            path: Some(p.to_string_lossy().into_owned()),
            json,
            since: None,
            forensic_agent_id: None,
            acknowledge_gaps: ack.iter().map(|a| a.parse().unwrap()).collect(),
        },
        None,
        &AppConfig::default(),
        &mut out,
    )
    .unwrap();
    (
        exit,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

/// #4021: pre-fix this trail printed `status: ok`. A gap is a lost event:
/// exit 2, its own `SequenceGap` kind, additive `gaps` / `gap_count`.
#[test]
fn audit_verify_fails_on_an_unacknowledged_gap_4021() {
    let (exit, stdout, _) = verify_gapped(true, &[]);
    assert_eq!(exit, 2);
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(v["status"], "fail");
    assert_eq!(v["failure"]["kind"], "SequenceGap");
    assert_eq!(v["gap_count"], 1);
    assert_eq!(v["gaps"][0]["from"], 3);
    assert_eq!(v["gaps"][0]["to"], 3);
    assert_eq!(v["unacknowledged_gaps"][0]["from"], 3);
    let detail = v["failure"]["detail"].as_str().unwrap();
    assert!(detail.contains("--acknowledge-gaps 3-3"), "{detail}");
}

/// #4021: the exact acknowledgement passes, and the pass never reads as a
/// plain `ok` (a parser keyed on `"ok"` fails closed).
#[test]
fn audit_verify_passes_an_exactly_acknowledged_gap_4021() {
    let (exit, stdout, stderr) = verify_gapped(true, &["3-3"]);
    assert_eq!(exit, 0, "stderr: {stderr}");
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(v["status"], "ok_acknowledged_gaps");
    assert_eq!(v["gap_count"], 1);
    let (exit, text, _) = verify_gapped(false, &["3-3"]);
    assert_eq!(exit, 0);
    assert!(text.contains("OK WITH ACKNOWLEDGED GAPS"), "{text}");
}

/// #4021: a broad range is not a blanket pass, and a stale range is shown.
#[test]
fn audit_verify_refuses_a_broad_acknowledgement_4021() {
    let (exit, stdout, _) = verify_gapped(true, &["1-100"]);
    assert_eq!(
        exit, 2,
        "a range that merely CONTAINS the gap must not pass"
    );
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(v["failure"]["kind"], "SequenceGap");
    let (exit, _, stderr) = verify_gapped(false, &["3-3", "8-9"]);
    assert_eq!(exit, 0);
    assert!(
        stderr.contains("8-9") && stderr.contains("match no gap"),
        "{stderr}"
    );
}

#[test]
fn audit_verify_subcmd_detects_tampering() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_chained_log(tmp.path());
    // Corrupt the second line.
    let mut body = fs::read_to_string(&p).unwrap();
    body = body.replacen("\"sequence\":2", "\"sequence\":99", 1);
    fs::write(&p, body).unwrap();
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_verify(
        &VerifyArgs {
            path: Some(p.to_string_lossy().into_owned()),
            json: true,
            since: None,
            forensic_agent_id: None,
            acknowledge_gaps: Vec::new(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 2, "tampering must produce non-zero exit");
    let s = std::str::from_utf8(&stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(s.trim()).unwrap();
    assert_eq!(v["status"], "fail");
}

#[test]
fn audit_verify_subcmd_missing_log_is_ok() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_verify(
        &VerifyArgs {
            path: Some(tmp.path().join("nope.log").to_string_lossy().into_owned()),
            json: false,
            since: None,
            forensic_agent_id: None,
            acknowledge_gaps: Vec::new(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 0);
    let s = std::str::from_utf8(&stdout).unwrap();
    assert!(s.contains("nothing to check"));
}

#[test]
fn audit_path_subcmd_prints_resolved_path() {
    let cfg = AppConfig {
        audit: Some(AuditConfig {
            path: Some("/var/log/ai-memory/custom.log".to_string()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    run_path(None, &cfg, &mut out).unwrap();
    let s = std::str::from_utf8(&stdout).unwrap();
    assert!(s.contains("/var/log/ai-memory/custom.log"));
}

#[test]
fn audit_path_subcmd_honours_audit_dir_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    run_path(Some(tmp.path()), &cfg, &mut out).unwrap();
    let s = std::str::from_utf8(&stdout).unwrap();
    assert!(
        s.contains(tmp.path().to_string_lossy().as_ref()),
        "expected audit-dir override to surface in `audit path` output: {s}"
    );
    assert!(s.contains("audit.log"));
}

// Compile-time guardrail — make sure EventBuilder is visible from
// this module (it's the public emit-API).
#[allow(dead_code)]
fn _builder_is_visible() {
    let _ = EventBuilder::new(
        AAct::Store,
        actor("a", "explicit", None),
        target_memory("m", "ns", None, None, None),
    );
}

// ------------------------------------------------------------------
// PR-9e coverage uplift (issue #487): exercise the top-level `run`
// dispatcher and the `run_tail` body. Pre-existing tests jumped
// straight to `run_verify` / `run_path`; the audit dispatcher arm
// for `audit tail` had no coverage at all.
// ------------------------------------------------------------------

#[test]
fn audit_run_dispatches_to_verify_arm() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_chained_log(tmp.path());
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = AuditArgs {
        action: AuditAction::Verify(VerifyArgs {
            path: Some(p.to_string_lossy().into_owned()),
            json: true,
            since: None,
            forensic_agent_id: None,
            acknowledge_gaps: Vec::new(),
        }),
        audit_dir: None,
    };
    // #3429 — the log-only verbs must not open ANY store: point the
    // threaded db path at a file that does not exist and assert it is
    // still absent afterwards.
    let never = tmp.path().join("must-not-open.db");
    let exit = run(&never, args, &cfg, &mut out).unwrap();
    assert_eq!(exit, 0);
    assert!(!never.exists(), "verify must not open a store");
    let s = std::str::from_utf8(&stdout).unwrap();
    assert!(s.contains("\"status\":\"ok\""), "got: {s}");
}

#[test]
fn audit_run_dispatches_to_tail_arm() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_chained_log(tmp.path());
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = AuditArgs {
        action: AuditAction::Tail(TailArgs {
            path: Some(p.to_string_lossy().into_owned()),
            lines: 10,
            actor: None,
            namespace: None,
            action: None,
            format: "json".to_string(),
        }),
        audit_dir: None,
    };
    let never = tmp.path().join("must-not-open.db");
    let exit = run(&never, args, &cfg, &mut out).unwrap();
    assert_eq!(exit, 0);
    assert!(!never.exists(), "tail must not open a store");
    let s = std::str::from_utf8(&stdout).unwrap();
    let count = s.lines().filter(|l| !l.is_empty()).count();
    assert_eq!(count, 3, "expected 3 events from chain, got {count}: {s}");
}

#[test]
fn audit_run_dispatches_to_path_arm() {
    let cfg = AppConfig {
        audit: Some(AuditConfig {
            path: Some("/var/log/ai-memory/from-run.log".to_string()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = AuditArgs {
        action: AuditAction::Path,
        audit_dir: None,
    };
    let tmp = tempfile::tempdir().unwrap();
    let never = tmp.path().join("must-not-open.db");
    let exit = run(&never, args, &cfg, &mut out).unwrap();
    assert_eq!(exit, 0);
    assert!(!never.exists(), "path must not open a store");
    let s = std::str::from_utf8(&stdout).unwrap();
    assert!(s.contains("from-run.log"), "got: {s}");
}

#[test]
fn audit_tail_subcmd_returns_last_n_events_in_text_format() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_chained_log(tmp.path());
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_tail(
        &TailArgs {
            path: Some(p.to_string_lossy().into_owned()),
            lines: 2,
            actor: None,
            namespace: None,
            action: None,
            format: "text".to_string(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 0);
    let s = std::str::from_utf8(&stdout).unwrap();
    // Text format includes "seq=" prefix per line.
    assert!(s.contains("seq="), "expected text format: {s}");
    let count = s.lines().filter(|l| !l.is_empty()).count();
    assert_eq!(count, 2, "lines arg must cap output at 2: {s}");
}

#[test]
fn audit_tail_subcmd_emits_json_by_default() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_chained_log(tmp.path());
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_tail(
        &TailArgs {
            path: Some(p.to_string_lossy().into_owned()),
            lines: 50,
            actor: None,
            namespace: None,
            action: None,
            format: "json".to_string(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 0);
    let s = std::str::from_utf8(&stdout).unwrap();
    // First line must parse as JSON.
    let first = s.lines().next().expect("at least one line");
    let v: serde_json::Value = serde_json::from_str(first).expect("json");
    assert_eq!(v["schema_version"], 1);
    assert!(v.get("self_hash").is_some());
}

#[test]
fn audit_tail_subcmd_filters_by_actor() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_chained_log(tmp.path());
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_tail(
        &TailArgs {
            path: Some(p.to_string_lossy().into_owned()),
            lines: 50,
            // Filter that does not match (write_chained_log uses
            // "ai:test@host:pid-1") — every event must be dropped.
            actor: Some("nope-not-in-log".to_string()),
            namespace: None,
            action: None,
            format: "json".to_string(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 0);
    let s = std::str::from_utf8(&stdout).unwrap();
    assert!(s.is_empty(), "actor filter must drop all events: {s}");
}

#[test]
fn audit_tail_subcmd_filters_by_namespace() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_chained_log(tmp.path());
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_tail(
        &TailArgs {
            path: Some(p.to_string_lossy().into_owned()),
            lines: 50,
            actor: None,
            // Mismatched namespace — events use "ns-x" exactly.
            namespace: Some("not-ns-x".to_string()),
            action: None,
            format: "json".to_string(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 0);
    assert!(stdout.is_empty(), "namespace filter must drop everything");
}

#[test]
fn audit_tail_subcmd_filters_by_action_string() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_chained_log(tmp.path());
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    // The chained log uses Store actions. Filter on "delete" — drop them.
    let exit = run_tail(
        &TailArgs {
            path: Some(p.to_string_lossy().into_owned()),
            lines: 50,
            actor: None,
            namespace: None,
            action: Some("delete".to_string()),
            format: "json".to_string(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 0);
    assert!(
        stdout.is_empty(),
        "action=delete must drop all store events"
    );
}

#[test]
fn audit_tail_subcmd_returns_zero_when_log_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_tail(
        &TailArgs {
            path: Some(
                tmp.path()
                    .join("does-not-exist.log")
                    .to_string_lossy()
                    .into_owned(),
            ),
            lines: 50,
            actor: None,
            namespace: None,
            action: None,
            format: "json".to_string(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 0);
    assert!(stdout.is_empty());
}

#[test]
fn audit_tail_subcmd_skips_malformed_lines() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_chained_log(tmp.path());
    // Append a malformed line; tail must skip it (continue) and
    // still emit the valid 3 events.
    let mut body = fs::read_to_string(&p).unwrap();
    body.push_str("not-valid-json\n\n");
    fs::write(&p, body).unwrap();
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_tail(
        &TailArgs {
            path: Some(p.to_string_lossy().into_owned()),
            lines: 50,
            actor: None,
            namespace: None,
            action: None,
            format: "json".to_string(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 0);
    let s = std::str::from_utf8(&stdout).unwrap();
    let count = s.lines().filter(|l| !l.is_empty()).count();
    assert_eq!(
        count, 3,
        "must skip malformed line and keep the 3 good events"
    );
}

#[test]
fn audit_verify_subcmd_missing_log_emits_json_when_flag_set() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_verify(
        &VerifyArgs {
            path: Some(tmp.path().join("nope.log").to_string_lossy().into_owned()),
            // JSON-format the missing-log response: exercises the
            // `args.json` branch of the missing-log early return.
            json: true,
            since: None,
            forensic_agent_id: None,
            acknowledge_gaps: Vec::new(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 0);
    let s = std::str::from_utf8(&stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(s.trim()).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["total_lines"], 0);
    assert!(v["note"].as_str().unwrap().contains("does not exist"));
}

#[test]
fn audit_verify_subcmd_text_failure_writes_to_stderr() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_chained_log(tmp.path());
    // Tamper to force a verify failure.
    let mut body = fs::read_to_string(&p).unwrap();
    body = body.replacen("\"sequence\":2", "\"sequence\":99", 1);
    fs::write(&p, body).unwrap();
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_verify(
        &VerifyArgs {
            path: Some(p.to_string_lossy().into_owned()),
            // text path: writes failure to stderr instead of stdout
            json: false,
            since: None,
            forensic_agent_id: None,
            acknowledge_gaps: Vec::new(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 2);
    let serr = std::str::from_utf8(&stderr).unwrap();
    assert!(
        serr.contains("audit verify FAIL"),
        "expected text-format failure on stderr: {serr}"
    );
}

#[test]
fn audit_verify_subcmd_text_success_writes_to_stdout() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_chained_log(tmp.path());
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_verify(
        &VerifyArgs {
            path: Some(p.to_string_lossy().into_owned()),
            // text-format success path
            json: false,
            since: None,
            forensic_agent_id: None,
            acknowledge_gaps: Vec::new(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 0);
    let s = std::str::from_utf8(&stdout).unwrap();
    assert!(s.contains("audit verify OK"), "got: {s}");
    assert!(s.contains("3 line(s) verified"));
}

// ---- v0.6.4-009 — `audit show` SQLite audit_log subcommand ----

fn show_args(json: bool, agent_id: Option<&str>) -> ShowArgs {
    ShowArgs {
        capability_expansions: false,
        principal: agent_id.map(str::to_string),
        limit: 50,
        json,
    }
}

fn cfg_for_db(p: &std::path::Path) -> AppConfig {
    AppConfig {
        db: Some(p.to_string_lossy().into_owned()),
        ..AppConfig::default()
    }
}

#[test]
fn audit_show_emits_no_rows_message_on_empty_table() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_show(&show_args(false, None), tmp.path(), &mut out).unwrap();
    assert_eq!(exit, 0);
    let s = std::str::from_utf8(&stdout).unwrap();
    assert!(s.contains("audit_log: no rows"), "got: {s}");
}

#[test]
fn audit_show_renders_grant_and_deny_rows_in_text_format() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = crate::db::open(tmp.path()).unwrap();
    crate::db::record_capability_expansion(&conn, Some("alice"), "graph", true, None);
    crate::db::record_capability_expansion(&conn, Some("bob"), "power", false, None);
    drop(conn);

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_show(&show_args(false, None), tmp.path(), &mut out).unwrap();
    assert_eq!(exit, 0);
    let s = std::str::from_utf8(&stdout).unwrap();
    assert!(s.contains("ALLOW"), "missing ALLOW header in: {s}");
    assert!(s.contains("DENY"), "missing DENY header in: {s}");
    assert!(s.contains("alice"));
    assert!(s.contains("bob"));
    assert!(s.contains("graph"));
    assert!(s.contains("power"));
}

#[test]
fn audit_show_emits_valid_json_when_flag_set() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = crate::db::open(tmp.path()).unwrap();
    crate::db::record_capability_expansion(&conn, Some("alice"), "graph", true, None);
    drop(conn);

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_show(&show_args(true, None), tmp.path(), &mut out).unwrap();
    assert_eq!(exit, 0);
    let s = std::str::from_utf8(&stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(s).expect("--json must emit valid JSON");
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["agent_id"], "alice");
    assert_eq!(arr[0]["requested_family"], "graph");
    assert_eq!(arr[0]["granted"], true);
    assert_eq!(arr[0]["event_type"], "capability_expansion");
}

#[test]
fn audit_show_filters_by_agent_id() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = crate::db::open(tmp.path()).unwrap();
    crate::db::record_capability_expansion(&conn, Some("alice"), "graph", true, None);
    crate::db::record_capability_expansion(&conn, Some("bob"), "power", false, None);
    drop(conn);

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_show(&show_args(true, Some("alice")), tmp.path(), &mut out).unwrap();
    assert_eq!(exit, 0);
    let s = std::str::from_utf8(&stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(s).unwrap();
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 1, "filter should leave only alice rows");
    assert_eq!(arr[0]["agent_id"], "alice");
}

/// #3429 — the ALLOWED path: `run` dispatches `show` against the store
/// path threaded in from the top-level parser, EVEN WHEN the `AppConfig`
/// in scope names a different one. Pre-fix `run_show` recomputed
/// `effective_db(DEFAULT_DB)` and read `cfg`'s store instead.
#[test]
fn audit_run_dispatches_to_show_arm() {
    let dir = tempfile::tempdir().unwrap();
    let resolved = dir.path().join("resolved.db");
    let from_config = dir.path().join("from-config.db");
    // Seed a row ONLY in the config-named store: if `show` read that one
    // it would render `alice`, and the resolved store would stay absent.
    {
        let conn = crate::db::open(&from_config).unwrap();
        crate::db::record_capability_expansion(&conn, Some("alice"), "graph", true, None);
    }
    let cfg = cfg_for_db(&from_config);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = AuditArgs {
        action: AuditAction::Show(show_args(false, None)),
        audit_dir: None,
    };
    let exit = run(&resolved, args, &cfg, &mut out).unwrap();
    assert_eq!(exit, 0);
    let s = std::str::from_utf8(&stdout).unwrap();
    assert!(s.contains("audit_log"), "got: {s}");
    assert!(
        !s.contains("alice"),
        "#3429: show must read the RESOLVED --db, not the config store"
    );
    assert!(
        resolved.exists(),
        "#3429: show must have opened the resolved --db"
    );
}

// ------------------------------------------------------------------
// Coverage-uplift block (2026-05-19): exercise `run_forensic_verify`
// dispatch (lines 215-216, 295-410) by hand-writing an empty
// forensic directory + invoking `audit verify --since`. The substrate
// helper `crate::governance::audit::verify_since` is already covered
// by `governance::audit::tests`; the CLI wrapper's distinct paths
// are dispatch + envelope/render arms.
// ------------------------------------------------------------------

#[test]
fn audit_verify_with_since_dispatches_to_forensic_verify_json() {
    let tmp = tempfile::tempdir().unwrap();
    // Audit dir with NO forensic files — verify_since walks an
    // empty dir and returns Ok(report with total_lines=0, no
    // failures). The dispatch arm covers lines 215-216, 295-309,
    // 321-323, 380-391.
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    // Pass `path` pointed at a (non-existent) audit.log file
    // INSIDE the tempdir. resolve_path strips to the parent (the
    // tempdir) as the forensic-files directory.
    let exit = run_verify(
        &VerifyArgs {
            path: Some(tmp.path().join("audit.log").to_string_lossy().into_owned()),
            json: true,
            since: Some("2026-01-01".into()),
            forensic_agent_id: Some("ai:nobody-test".into()),
            acknowledge_gaps: Vec::new(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 0);
    let s = std::str::from_utf8(&stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(s.trim()).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["total_lines"], 0);
    assert_eq!(v["since"], "2026-01-01");
}

#[test]
fn audit_verify_with_since_human_render_emits_summary_line() {
    // Non-JSON path through run_forensic_verify when the report
    // is OK and contains zero rows (no files exist). Covers
    // lines 392-401.
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_verify(
        &VerifyArgs {
            path: Some(tmp.path().join("audit.log").to_string_lossy().into_owned()),
            json: false,
            since: Some("2026-01-01".into()),
            forensic_agent_id: None,
            acknowledge_gaps: Vec::new(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 0);
    let s = std::str::from_utf8(&stdout).unwrap();
    // Human render starts with "forensic verify OK:".
    assert!(s.starts_with("forensic verify OK:"), "got: {s}");
    assert!(s.contains("0 line(s)"));
    assert!(s.contains("since 2026-01-01"));
}

#[test]
fn audit_verify_with_since_returns_error_on_unparseable_date() {
    // Drives lines 323-345 — verify_since errors out on bad
    // date, the dispatch wraps the error into exit=2 + the
    // appropriate envelope.
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AppConfig::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_verify(
        &VerifyArgs {
            path: Some(tmp.path().join("audit.log").to_string_lossy().into_owned()),
            json: true,
            since: Some("not-a-date".into()),
            forensic_agent_id: None,
            acknowledge_gaps: Vec::new(),
        },
        None,
        &cfg,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 2);
    let s = std::str::from_utf8(&stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(s.trim()).unwrap();
    assert_eq!(v["status"], "error");
    assert!(v["error"].as_str().unwrap().contains("parsing --since"));
}
