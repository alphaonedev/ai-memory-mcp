// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::tests::{add_rule, forensic_lock, fresh_conn, no_operator_pubkey};
use super::*;

#[test]
fn check_emits_signed_event() {
    let _forensic = forensic_lock();
    let conn = fresh_conn();
    let action = AgentAction::Bash {
        command: "ls".into(),
        cwd: None,
    };
    let _ = check_agent_action(&conn, "agent:test", &action).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            rusqlite::params![GOVERNANCE_CHECK_EVENT_TYPE, "agent:test"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn deferred_check_allow_signs_nothing_on_request_thread() {
    // Grounds the EXPLAIN-audit slate "Fix #5" premise (move
    // audit-chain Ed25519 per-row signing off the request thread):
    // the `memory_store` write path's governance gate
    // (`storage::GOVERNANCE_PRE_WRITE` -> this fn) performs ZERO
    // synchronous signing on an ALLOW verdict. Contrast
    // `check_emits_signed_event`, which proves the SYNCHRONOUS
    // `check_agent_action` signs + appends a `signed_events` row on
    // EVERY check (Allow included) — that path is reached only by the
    // CLI `rules check` one-shot and the explicit
    // `memory_check_agent_action` tool, never by a memory write.
    let _forensic = forensic_lock();
    let conn = fresh_conn();
    let (queue, _rx) = crate::governance::deferred_audit::DeferredAuditQueue::new();
    let action = AgentAction::Custom {
        custom_kind: "memory_write".into(),
        payload: serde_json::json!({"namespace": "anything", "tier": "short"}),
    };
    let decision =
        check_agent_action_deferred_cached(&conn, None, "agent:hotpath", &action, &queue).unwrap();
    assert_eq!(decision, Decision::Allow);
    // No rule matched -> ALLOW -> NOT a refusal -> nothing enqueued
    // to the off-thread drainer either.
    assert!(!decision.is_refusal());
    // The load-bearing assertion: the request thread wrote ZERO
    // signed_events rows. A regression that re-routed the write-path
    // gate through the synchronous `emit_check_event` (per-row
    // Ed25519 sign + chain INSERT) would make this count == 1.
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM signed_events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        count, 0,
        "write-path governance gate must not synchronously sign on ALLOW; \
             per-row Ed25519 signing belongs off the request thread"
    );
}

#[test]
fn deferred_blocking_verdict_preserves_typed_audit_admission_failure() {
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R-audit",
        "bash",
        r#"{"command_substring":"blocked"}"#,
        "refuse",
        true,
    );
    let (queue, receiver) = crate::governance::deferred_audit::DeferredAuditQueue::new();
    drop(receiver);
    let action = AgentAction::Bash {
        command: "blocked".into(),
        cwd: None,
    };
    let error = check_agent_action_deferred_cached(&conn, None, "agent:typed", &action, &queue)
        .unwrap_err();
    assert!(error.downcast_ref::<AuditAdmissionError>().is_some());
}

#[test]
fn deferred_escalation_is_admitted_to_audit_queue() {
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "E-audit",
        "bash",
        r#"{"command_substring":"review"}"#,
        "escalate",
        true,
    );
    let (queue, mut receiver) = crate::governance::deferred_audit::DeferredAuditQueue::new();
    let action = AgentAction::Bash {
        command: "review this".into(),
        cwd: None,
    };

    let decision = check_agent_action_deferred(&conn, "agent:escalated", &action, &queue).unwrap();
    assert!(matches!(
        decision,
        Decision::Escalate { ref rule_id, .. } if rule_id == "E-audit"
    ));
    let event = receiver
        .try_recv()
        .expect("blocking escalation must enter the deferred audit queue");
    assert_eq!(event.agent_id, "agent:escalated");
    assert_eq!(event.rule_id(), Some("E-audit"));
}

#[test]
fn refuse_short_circuit_still_emits_event() {
    let _forensic = forensic_lock();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R001",
        "filesystem_write",
        r#"{"glob":"/tmp/**"}"#,
        "refuse",
        true,
    );
    let action = AgentAction::FilesystemWrite {
        path: "/tmp/x".into(),
        byte_estimate: None,
    };
    let _ = check_agent_action(&conn, "agent:t", &action).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            rusqlite::params![GOVERNANCE_CHECK_EVENT_TYPE],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn count_matching_rules_skips_audit() {
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R1",
        "bash",
        r#"{"command_regex":"foo"}"#,
        "refuse",
        true,
    );
    let action = AgentAction::Bash {
        command: "foo bar".into(),
        cwd: None,
    };
    assert_eq!(count_matching_rules(&conn, &action).unwrap(), 1);
    // No audit row written by count.
    let audit_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM signed_events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(audit_count, 0);
}

#[test]
fn malformed_matcher_does_not_panic() {
    let _forensic = forensic_lock();
    let conn = fresh_conn();
    add_rule(&conn, "R-bad", "bash", "not json", "refuse", true);
    let action = AgentAction::Bash {
        command: "anything".into(),
        cwd: None,
    };
    // Must not panic. #3031 inverted the pre-fix Allow: an ENABLED
    // refuse rule whose matcher cannot be evaluated fail-closes.
    let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
    match decision {
        Decision::Refuse { rule_id, reason } => {
            assert_eq!(rule_id, "R-bad");
            assert!(
                reason.contains("#3031"),
                "malformed matcher must cite #3031 fail-closed, got: {reason}"
            );
        }
        other => panic!("expected Refuse, got {other:?}"),
    }
}

#[test]
fn matcher_applies_kind_mismatch_returns_false() {
    let rule = Rule {
        id: "R".to_string(),
        kind: "bash".to_string(),
        matcher: r#"{"command_regex":"x"}"#.to_string(),
        severity: "refuse".to_string(),
        reason: "r".to_string(),
        namespace: "_global".to_string(),
        created_by: "test".to_string(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
        pinned: false,
    };
    let action = AgentAction::FilesystemWrite {
        path: "/x".into(),
        byte_estimate: None,
    };
    assert!(!matcher_applies(&rule, &action));
}

#[test]
fn canonical_bytes_includes_kind() {
    let a = AgentAction::Bash {
        command: "ls".into(),
        cwd: None,
    };
    let bytes = a.canonical_bytes().unwrap();
    let s = std::str::from_utf8(&bytes).unwrap();
    assert!(s.contains("\"kind\""), "got {s}");
    assert!(s.contains("\"bash\""), "got {s}");
}

#[test]
fn most_recent_check_empty_returns_none() {
    let conn = fresh_conn();
    assert_eq!(most_recent_check(&conn, None).unwrap(), None);
    assert_eq!(most_recent_check(&conn, Some("agent:x")).unwrap(), None);
}

#[test]
fn most_recent_check_returns_latest() {
    let _forensic = forensic_lock();
    let conn = fresh_conn();
    let action = AgentAction::Bash {
        command: "x".into(),
        cwd: None,
    };
    check_agent_action(&conn, "agent:a", &action).unwrap();
    assert!(most_recent_check(&conn, Some("agent:a")).unwrap().is_some());
    assert!(most_recent_check(&conn, Some("agent:b")).unwrap().is_none());
    assert!(most_recent_check(&conn, None).unwrap().is_some());
}

// -----------------------------------------------------------------
// L1-6 Deliverable E — check_agent_action_no_audit coverage
// (substrate pre-write hook consults this variant; identical
// matching semantics, zero side effects on `signed_events`)
// -----------------------------------------------------------------

#[test]
fn no_audit_allow_when_no_rule_matches() {
    let _forensic = forensic_lock();
    let conn = fresh_conn();
    let action = AgentAction::Bash {
        command: "ls".into(),
        cwd: None,
    };
    let decision = check_agent_action_no_audit(&conn, &action).unwrap();
    assert_eq!(decision, Decision::Allow);
    let audit_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM signed_events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(audit_count, 0, "no_audit variant must not write audit rows");
}

#[test]
fn no_audit_refuses_with_same_shape_as_audited_path() {
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R-test",
        "custom",
        r#"{"kind":"memory_write"}"#,
        "refuse",
        true,
    );
    let action = AgentAction::Custom {
        custom_kind: "memory_write".into(),
        payload: serde_json::json!({"namespace": "secrets/api"}),
    };
    let decision = check_agent_action_no_audit(&conn, &action).unwrap();
    match decision {
        Decision::Refuse { rule_id, reason } => {
            assert_eq!(rule_id, "R-test");
            assert!(reason.contains("R-test"), "reason: {reason}");
        }
        other => panic!("expected Refuse, got {other:?}"),
    }
    let audit_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM signed_events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(audit_count, 0, "refusal in no_audit variant must not write");
}

#[test]
fn no_audit_disabled_rule_yields_allow() {
    let _forensic = forensic_lock();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R-disabled",
        "custom",
        r#"{"kind":"memory_write"}"#,
        "refuse",
        false,
    );
    let action = AgentAction::Custom {
        custom_kind: "memory_write".into(),
        payload: serde_json::json!({}),
    };
    let decision = check_agent_action_no_audit(&conn, &action).unwrap();
    assert_eq!(decision, Decision::Allow);
}

#[test]
fn no_audit_warn_returned_when_no_refuse_matches() {
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "W-test",
        "custom",
        r#"{"kind":"memory_write"}"#,
        "warn",
        true,
    );
    let action = AgentAction::Custom {
        custom_kind: "memory_write".into(),
        payload: serde_json::json!({}),
    };
    let decision = check_agent_action_no_audit(&conn, &action).unwrap();
    match decision {
        Decision::Warn { rule_id, .. } => assert_eq!(rule_id, "W-test"),
        other => panic!("expected Warn, got {other:?}"),
    }
}

#[test]
fn decision_serializes_as_tagged_enum() {
    let d = Decision::Refuse {
        rule_id: "R1".to_string(),
        reason: "no".to_string(),
    };
    let v = serde_json::to_value(&d).unwrap();
    assert_eq!(v["decision"], "refuse");
    assert_eq!(v["rule_id"], "R1");
    let allow = Decision::Allow;
    let av = serde_json::to_value(&allow).unwrap();
    assert_eq!(av["decision"], "allow");
}

#[test]
fn matcher_applies_returns_false_on_kind_mismatch() {
    let rule = Rule {
        id: "R".into(),
        kind: "bash".into(),
        matcher: r#"{"command_regex":"rm"}"#.into(),
        severity: "refuse".into(),
        reason: "r".into(),
        namespace: "_global".into(),
        created_by: "test".into(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: "unsigned".into(),
        pinned: false,
    };
    let action = AgentAction::FilesystemWrite {
        path: "/x".into(),
        byte_estimate: None,
    };
    assert!(!matcher_applies(&rule, &action));
}

#[test]
fn matcher_applies_returns_false_on_malformed_matcher_json() {
    let rule = Rule {
        id: "R".into(),
        kind: "bash".into(),
        matcher: "{not valid json".into(),
        severity: "refuse".into(),
        reason: "r".into(),
        namespace: "_global".into(),
        created_by: "test".into(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: "unsigned".into(),
        pinned: false,
    };
    let action = AgentAction::Bash {
        command: "ls".into(),
        cwd: None,
    };
    assert!(!matcher_applies(&rule, &action));
}

#[test]
fn matcher_applies_bash_with_missing_field_returns_false() {
    let rule = Rule {
        id: "R".into(),
        kind: "bash".into(),
        matcher: r#"{"other_field":"x"}"#.into(),
        severity: "refuse".into(),
        reason: "r".into(),
        namespace: "_global".into(),
        created_by: "test".into(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: "unsigned".into(),
        pinned: false,
    };
    let action = AgentAction::Bash {
        command: "ls".into(),
        cwd: None,
    };
    assert!(!matcher_applies(&rule, &action));
}

#[test]
fn matcher_applies_network_request_exact_host() {
    let rule = Rule {
        id: "R".into(),
        kind: "network_request".into(),
        matcher: r#"{"host":"evil.example.com"}"#.into(),
        severity: "refuse".into(),
        reason: "r".into(),
        namespace: "_global".into(),
        created_by: "test".into(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: "unsigned".into(),
        pinned: false,
    };
    let evil = AgentAction::NetworkRequest {
        host: "evil.example.com".into(),
        scheme: "https".into(),
    };
    let good = AgentAction::NetworkRequest {
        host: "good.example.com".into(),
        scheme: "https".into(),
    };
    assert!(matcher_applies(&rule, &evil));
    assert!(!matcher_applies(&rule, &good));
}

#[test]
fn matcher_applies_process_spawn_with_binary_only() {
    let rule = Rule {
        id: "R".into(),
        kind: "process_spawn".into(),
        matcher: r#"{"binary":"cargo"}"#.into(),
        severity: "refuse".into(),
        reason: "r".into(),
        namespace: "_global".into(),
        created_by: "test".into(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: "unsigned".into(),
        pinned: false,
    };
    let cargo = AgentAction::ProcessSpawn {
        binary: "cargo".into(),
        args: vec!["build".into()],
    };
    let other = AgentAction::ProcessSpawn {
        binary: "ls".into(),
        args: vec![],
    };
    assert!(matcher_applies(&rule, &cargo));
    assert!(!matcher_applies(&rule, &other));
}

#[test]
fn matcher_applies_process_spawn_with_missing_binary_field() {
    let rule = Rule {
        id: "R".into(),
        kind: "process_spawn".into(),
        matcher: r#"{}"#.into(),
        severity: "refuse".into(),
        reason: "r".into(),
        namespace: "_global".into(),
        created_by: "test".into(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: "unsigned".into(),
        pinned: false,
    };
    let action = AgentAction::ProcessSpawn {
        binary: "cargo".into(),
        args: vec![],
    };
    assert!(!matcher_applies(&rule, &action));
}

#[test]
fn matcher_applies_filesystem_write_missing_glob_field() {
    let rule = Rule {
        id: "R".into(),
        kind: "filesystem_write".into(),
        matcher: r#"{"other":"x"}"#.into(),
        severity: "refuse".into(),
        reason: "r".into(),
        namespace: "_global".into(),
        created_by: "test".into(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: "unsigned".into(),
        pinned: false,
    };
    let action = AgentAction::FilesystemWrite {
        path: "/x".into(),
        byte_estimate: None,
    };
    assert!(!matcher_applies(&rule, &action));
}

#[test]
fn matcher_applies_custom_missing_kind_field() {
    let rule = Rule {
        id: "R".into(),
        kind: "custom".into(),
        matcher: r#"{}"#.into(),
        severity: "refuse".into(),
        reason: "r".into(),
        namespace: "_global".into(),
        created_by: "test".into(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: "unsigned".into(),
        pinned: false,
    };
    let action = AgentAction::Custom {
        custom_kind: "memory_write".into(),
        payload: serde_json::json!({}),
    };
    assert!(!matcher_applies(&rule, &action));
}

#[test]
fn count_matching_rules_returns_count() {
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R1",
        "bash",
        r#"{"command_regex":"rm"}"#,
        "refuse",
        true,
    );
    add_rule(
        &conn,
        "R2",
        "bash",
        r#"{"command_regex":"rm"}"#,
        "warn",
        true,
    );
    add_rule(
        &conn,
        "R3",
        "bash",
        r#"{"command_regex":"ls"}"#,
        "refuse",
        true,
    );
    let action = AgentAction::Bash {
        command: "rm -rf".into(),
        cwd: None,
    };
    let count = count_matching_rules(&conn, &action).unwrap();
    assert_eq!(count, 2, "two rules match 'rm', one matches 'ls'");
}

#[test]
fn count_matching_rules_zero_when_no_rules() {
    let conn = fresh_conn();
    let action = AgentAction::Bash {
        command: "ls".into(),
        cwd: None,
    };
    let count = count_matching_rules(&conn, &action).unwrap();
    assert_eq!(count, 0);
}
