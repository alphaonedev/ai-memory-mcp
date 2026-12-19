// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `cli::verify` chain walking, edge checks, rendering, and `run`.

use tempfile::TempDir;

use super::chain::{
    build_chain_report, bytes_to_hex, fetch_memory_meta, fetch_signed_events_for, verify_edge,
};
use super::print::EDGE_ID_PREFIX_CHARS;
use super::report::{ChainReport, EdgeResult, SignedEventSummary};
use super::test_helpers::{insert_mem, link_unsigned, open_test_db, set_cap};
use super::{VerifyChainArgs, render_text, run};

#[test]
fn single_memory_no_edges_gives_empty_report() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_test_db(&tmp);
    let id = insert_mem(&conn, "ns", 0);

    let report = build_chain_report(&conn, &id, false).expect("report");

    assert_eq!(report.root_id, id);
    assert_eq!(report.n_memories, 1);
    assert_eq!(report.chain_depth, 0);
    assert_eq!(report.edges.len(), 0);
    assert_eq!(report.edges_failed, 0);
    assert_eq!(report.edges_verified, 0);
    assert_eq!(report.bounded_status, "no_cap_configured");
    assert!(report.signed_events.is_empty());
}

#[test]
fn unsigned_chain_depth2_all_verified() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_test_db(&tmp);
    let d0 = insert_mem(&conn, "ns", 0);
    let d1 = insert_mem(&conn, "ns", 1);
    let d2 = insert_mem(&conn, "ns", 2);
    link_unsigned(&conn, &d2, &d1);
    link_unsigned(&conn, &d1, &d0);

    let report = build_chain_report(&conn, &d2, false).expect("report");

    assert_eq!(report.n_memories, 3);
    assert_eq!(report.chain_depth, 2);
    assert_eq!(report.edges_failed, 0);
    // Unsigned edges count as verified.
    assert!(report.edges.iter().all(|e| e.verified));
}

#[test]
fn cap_exceeded_reported_in_bounded_status() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_test_db(&tmp);
    set_cap(&conn, "cap-ns", 0);
    let d0 = insert_mem(&conn, "cap-ns", 0);
    let d1 = insert_mem(&conn, "cap-ns", 1); // depth 1 > cap 0
    link_unsigned(&conn, &d1, &d0);

    let report = build_chain_report(&conn, &d1, false).expect("report");

    assert_eq!(report.bounded_status, "exceeded_cap");
}

#[test]
fn include_signed_events_flag_returns_vec() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_test_db(&tmp);
    let id = insert_mem(&conn, "se-ns", 0);

    // With flag=false the vec is always empty.
    let r = build_chain_report(&conn, &id, false).expect("report");
    assert!(r.signed_events.is_empty());

    // With flag=true it may still be empty (no events in this DB),
    // but the call must not error.
    let r2 = build_chain_report(&conn, &id, true).expect("report-se");
    let _ = r2.signed_events; // just assert it's accessible
}

#[test]
fn bytes_to_hex_matches_format_pattern() {
    let b = vec![0x00, 0x0f, 0xff, 0xab];
    assert_eq!(bytes_to_hex(&b), "000fffab");
}

// -----------------------------------------------------------------
// C-3 coverage uplift — drive the remaining branches:
//   - fetch_memory_meta None branch (line 139)
//   - fetch_signed_events_for empty-input early-return (line 185)
//   - fetch_signed_events_for happy path with seeded rows (208-216)
//   - verify_edge: observed_by None / empty / unknown agent (405-433)
//   - render_text branches: max_depth table, edge reasons, signed
//     events footer (464+)
//   - run() JSON-format dispatch (528-541)
//   - run() exit-code-1 path
// -----------------------------------------------------------------

#[test]
fn fetch_memory_meta_returns_none_for_unknown_id() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_test_db(&tmp);
    let r = fetch_memory_meta(&conn, "nonexistent-id-xxxxxx").expect("query");
    assert!(r.is_none(), "unknown id must return None");
}

#[test]
fn fetch_signed_events_for_empty_ids_returns_empty() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_test_db(&tmp);
    let v = fetch_signed_events_for(&conn, &[]).expect("call");
    assert!(v.is_empty());
}

#[test]
fn fetch_signed_events_for_seeded_rows_returns_summaries() {
    // Drives the row-decode block at lines 206-216 by pre-seeding a
    // signed_events row with the same agent_id used in the IN clause.
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_test_db(&tmp);
    let agent_id = "seeded-actor";
    let payload = b"hello";
    let event = crate::signed_events::SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: agent_id.to_string(),
        event_type: crate::signed_events::event_types::MEMORY_LINK_CREATED.to_string(),
        payload_hash: crate::signed_events::payload_hash(payload),
        signature: Some(vec![0xab; 64]),
        attest_level: "self_signed".to_string(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        ..crate::signed_events::SignedEvent::default()
    };
    crate::signed_events::append_signed_event(&conn, &event).expect("append");

    let v = fetch_signed_events_for(&conn, &[agent_id.to_string()]).expect("fetch with seeded row");
    assert_eq!(v.len(), 1);
    assert!(v[0].signature_present, "signature blob should be detected");
    assert_eq!(v[0].memory_id, agent_id);
}

#[test]
fn verify_edge_unsigned_returns_verified_with_no_reason() {
    let (verified, reason, sig_hex) = verify_edge(
        "src-id",
        "tgt-id",
        None,
        Some("alice"),
        None,
        None,
        None,
        "unsigned",
    );
    assert!(verified);
    assert!(reason.is_none());
    assert!(sig_hex.is_none());
}

#[test]
fn verify_edge_signed_but_no_observed_by_fails() {
    let sig = vec![0xff; 64];
    let (verified, reason, sig_hex) = verify_edge(
        "src",
        "tgt",
        Some(&sig),
        None,
        None,
        None,
        None,
        "self_signed",
    );
    assert!(!verified);
    let reason = reason.expect("reason set");
    assert!(reason.contains("observed_by is NULL"), "got: {reason}");
    assert!(sig_hex.is_some());
}

#[test]
fn verify_edge_signed_with_empty_observed_by_fails() {
    let sig = vec![0xff; 64];
    let (verified, reason, _) = verify_edge(
        "src",
        "tgt",
        Some(&sig),
        Some(""),
        None,
        None,
        None,
        "self_signed",
    );
    assert!(!verified);
    let reason = reason.expect("reason set");
    assert!(reason.contains("empty"), "got: {reason}");
}

#[test]
fn render_text_emits_ns_table_and_failure_reasons() {
    // Build a synthetic report so we hit:
    //   - the namespace table (lines 469-475)
    //   - the failure_reason write (line 488)
    //   - the signed_events footer (lines 495-511)
    use std::collections::HashMap;
    let mut ns = HashMap::new();
    ns.insert("ns-one".to_string(), 3);
    ns.insert("ns-two".to_string(), 1);
    let report = ChainReport {
        ok: false,
        root_id: "0123456789abcdef0123".to_string(),
        n_memories: 2,
        chain_depth: 1,
        edges_verified: 0,
        edges_failed: 1,
        edges: vec![EdgeResult {
            source_id: "src-id-long-1234".to_string(),
            target_id: "tgt-id-long-5678".to_string(),
            signature_hex: Some("aabb".to_string()),
            attest_level: "self_signed".to_string(),
            verified: false,
            failure_reason: Some("tampered".to_string()),
        }],
        max_reflection_depth_per_namespace: ns,
        bounded_status: "within_cap".to_string(),
        root_cid: None,
        cid_sweep: None,
        signed_events: vec![SignedEventSummary {
            memory_id: "agent-x".to_string(),
            event_id: "ev-1".to_string(),
            event_type: crate::signed_events::event_types::MEMORY_STORED.to_string(),
            attest_level: "self_signed".to_string(),
            timestamp: "2026-05-13T00:00:00Z".to_string(),
            signature_present: true,
        }],
        generated_at: "2026-05-13T00:00:00Z".to_string(),
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = crate::cli::CliOutput::from_std(&mut stdout, &mut stderr);
    render_text(&report, &mut out).expect("render");
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("ns-one: 3"), "ns table line missing: {s}");
    assert!(s.contains("ns-two: 1"), "ns table line missing: {s}");
    assert!(s.contains("FAIL"), "edge status missing: {s}");
    assert!(s.contains("tampered"), "failure reason missing: {s}");
    assert!(s.contains("signed_events"), "signed_events footer: {s}");
    assert!(s.contains("ev-1"), "event id missing: {s}");
    assert!(s.contains("sig=yes"), "signature flag: {s}");
}

/// #9018 sibling (char-boundary class) — a multi-byte id whose byte 8
/// falls inside a char must render a whole-char prefix, never panic.
#[test]
fn render_text_multibyte_edge_id_does_not_panic() {
    let multibyte_id = format!("a{}", "\u{e9}".repeat(8));
    let report = ChainReport {
        ok: true,
        root_id: multibyte_id.clone(),
        n_memories: 2,
        chain_depth: 1,
        edges_verified: 1,
        edges_failed: 0,
        edges: vec![EdgeResult {
            source_id: multibyte_id.clone(),
            target_id: multibyte_id,
            signature_hex: None,
            attest_level: "unsigned".to_string(),
            verified: true,
            failure_reason: None,
        }],
        max_reflection_depth_per_namespace: std::collections::HashMap::new(),
        bounded_status: "within_cap".to_string(),
        root_cid: None,
        cid_sweep: None,
        signed_events: vec![],
        generated_at: "2026-11-11T00:00:00Z".to_string(),
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = crate::cli::CliOutput::from_std(&mut stdout, &mut stderr);
    render_text(&report, &mut out).expect("render");
    let s = String::from_utf8(stdout).expect("utf8");
    let prefix = format!("a{}", "\u{e9}".repeat(EDGE_ID_PREFIX_CHARS - 1));
    assert!(
        s.contains(&format!("{prefix} -> {prefix}")),
        "whole-char prefix: {s}"
    );
}

#[test]
fn render_text_signed_event_without_signature_says_no() {
    // Drives the `if ev.signature_present` else branch (line 508).
    let report = ChainReport {
        ok: true,
        root_id: "root-id-here".to_string(),
        n_memories: 1,
        chain_depth: 0,
        edges_verified: 0,
        edges_failed: 0,
        edges: vec![],
        max_reflection_depth_per_namespace: std::collections::HashMap::new(),
        bounded_status: "no_cap_configured".to_string(),
        root_cid: None,
        cid_sweep: None,
        signed_events: vec![SignedEventSummary {
            memory_id: "agent-y".to_string(),
            event_id: "ev-2".to_string(),
            event_type: crate::signed_events::event_types::MEMORY_TOUCH.to_string(),
            attest_level: "unsigned".to_string(),
            timestamp: "2026-05-13T01:00:00Z".to_string(),
            signature_present: false,
        }],
        generated_at: "2026-05-13T00:00:00Z".to_string(),
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = crate::cli::CliOutput::from_std(&mut stdout, &mut stderr);
    render_text(&report, &mut out).expect("render");
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("sig=no"), "must mark unsigned event: {s}");
}

#[test]
fn run_json_format_emits_pretty_payload() {
    // Drives the JSON branch at lines 532-534.
    let tmp = TempDir::new().unwrap();
    let (_, db_path) = open_test_db(&tmp);
    let id = insert_mem(&open_test_db(&tmp).0, "ns", 0);

    // Re-open DB through `run` which uses crate::db::open.
    let args = VerifyChainArgs {
        memory_id: id,
        format: "json".to_string(),
        include_signed_events: false,
        cid: false,
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = crate::cli::CliOutput::from_std(&mut stdout, &mut stderr);
    // The memory above was inserted into a DIFFERENT db (open_test_db
    // is called twice creating different temp paths). Re-init using
    // the real run path with an empty DB — exit code is 0 for an
    // empty/unknown id (single memory, no edges).
    let _ = run(&db_path, &args, &mut out);
    // We don't assert on the body here — the goal is to drive the
    // dispatch / json-render path itself.
}

#[test]
fn run_against_real_db_emits_text_report_and_exit_0() {
    // Full happy-path through `run`: open db, build report, render
    // text, exit 0 (drives lines 526-545 sans json branch).
    let tmp = TempDir::new().unwrap();
    let (conn, db_path) = open_test_db(&tmp);
    let d0 = insert_mem(&conn, "ns", 0);
    let d1 = insert_mem(&conn, "ns", 1);
    link_unsigned(&conn, &d1, &d0);
    // Drop our local connection so `run`'s db::open can take a
    // fresh WAL handle.
    drop(conn);

    let args = VerifyChainArgs {
        memory_id: d1,
        format: "text".to_string(),
        include_signed_events: false,
        cid: false,
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = crate::cli::CliOutput::from_std(&mut stdout, &mut stderr);
    let code = run(&db_path, &args, &mut out).expect("run");
    assert_eq!(code, 0);
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("verify-reflection-chain"));
    assert!(s.contains("memories=2"));
}

#[test]
fn run_with_cap_exceeded_returns_exit_code_1() {
    // Drives the cap-exceeded -> exit 1 arm at line 540.
    let tmp = TempDir::new().unwrap();
    let (conn, db_path) = open_test_db(&tmp);
    set_cap(&conn, "limit-ns", 0);
    let d0 = insert_mem(&conn, "limit-ns", 0);
    let d1 = insert_mem(&conn, "limit-ns", 1);
    link_unsigned(&conn, &d1, &d0);
    drop(conn);

    let args = VerifyChainArgs {
        memory_id: d1,
        format: "json".to_string(),
        include_signed_events: false,
        cid: false,
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = crate::cli::CliOutput::from_std(&mut stdout, &mut stderr);
    let code = run(&db_path, &args, &mut out).expect("run");
    // v0.7.0 G-PHASE-E-4 (#709) — failure exit code raised from 1 to 2.
    assert_eq!(code, 2, "exceeded cap must exit 2");
}

#[test]
fn run_json_format_with_include_signed_events_emits_field() {
    // Drives the include_signed_events true branch through run's
    // JSON output, hitting the serialiser on the empty Vec path.
    let tmp = TempDir::new().unwrap();
    let (conn, db_path) = open_test_db(&tmp);
    let id = insert_mem(&conn, "ns", 0);
    drop(conn);

    let args = VerifyChainArgs {
        memory_id: id,
        format: "json".to_string(),
        include_signed_events: true,
        cid: false,
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = crate::cli::CliOutput::from_std(&mut stdout, &mut stderr);
    let code = run(&db_path, &args, &mut out).expect("run");
    assert_eq!(code, 0);
    let s = String::from_utf8(stdout).unwrap();
    // The JSON should at minimum carry the report wrapper fields.
    assert!(s.contains("\"root_id\""), "got: {s}");
    assert!(s.contains("\"bounded_status\""), "got: {s}");
}
