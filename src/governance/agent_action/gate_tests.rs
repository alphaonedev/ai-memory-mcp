// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::tests::{add_rule, forensic_lock, fresh_conn, no_operator_pubkey};
use super::*;

#[test]
fn decision_matches_for_each_variant() {
    let w = Decision::Warn {
        rule_id: "W".into(),
        reason: "warn".into(),
    };
    assert!(matches!(w, Decision::Warn { .. }));
    let allow = Decision::Allow;
    assert!(matches!(allow, Decision::Allow));
    assert!(allow.is_allowed());
    let refuse = Decision::Refuse {
        rule_id: "R".into(),
        reason: "no".into(),
    };
    assert!(refuse.is_refusal());
}

#[test]
fn severity_as_str_round_trip() {
    for s in [Severity::Refuse, Severity::Warn, Severity::Log] {
        let back = Severity::from_str(s.as_str()).unwrap();
        assert_eq!(s, back);
    }
}

#[test]
fn agent_action_serialize_round_trip_for_each_variant() {
    let actions = [
        AgentAction::Bash {
            command: "ls".into(),
            cwd: None,
        },
        AgentAction::FilesystemWrite {
            path: "/tmp/x".into(),
            byte_estimate: Some(1024),
        },
        AgentAction::NetworkRequest {
            host: "h.example.com".into(),
            scheme: "https".into(),
        },
        AgentAction::ProcessSpawn {
            binary: "cargo".into(),
            args: vec!["build".into()],
        },
        AgentAction::Custom {
            custom_kind: "memory_write".into(),
            payload: serde_json::json!({"ns": "a"}),
        },
    ];
    for a in &actions {
        let json = serde_json::to_value(a).unwrap();
        assert!(json.is_object(), "action should serialize as object");
        // Has discriminator field.
        assert!(json["type"].is_string() || json["kind"].is_string() || json.get("type").is_some());
    }
}

// -----------------------------------------------------------------
// Refactor Wave-2 Tier-A2 (issue #850) — RuleEngine unit coverage.
// The three entry-point wrappers (check_agent_action,
// check_agent_action_no_audit, check_agent_action_deferred) all
// route through RuleEngine now; the tests above already exercise
// them at the wrapper boundary. The cases below pin the engine's
// direct semantics so a future regression in the wrapper layer
// shows up at the engine level too.
// -----------------------------------------------------------------

#[test]
fn rule_engine_from_rules_evaluate_allow_when_no_match() {
    let engine = RuleEngine::from_rules(vec![]);
    let decision = engine.evaluate(
        "agent:t",
        &AgentAction::Bash {
            command: "ls".into(),
            cwd: None,
        },
    );
    assert_eq!(decision, Decision::Allow);
    assert!(engine.rules().is_empty());
}

#[test]
fn rule_engine_first_refusal_wins_over_warn() {
    let warn_rule = Rule {
        id: "W1".into(),
        kind: "bash".into(),
        matcher: r#"{"command_substring":"rm"}"#.into(),
        severity: "warn".into(),
        reason: "warn-rm".into(),
        namespace: "_global".into(),
        created_by: "test".into(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: "unsigned".into(),
    };
    let refuse_rule = Rule {
        id: "R1".into(),
        kind: "bash".into(),
        matcher: r#"{"command_substring":"rm -rf"}"#.into(),
        severity: "refuse".into(),
        reason: "refuse-rm-rf".into(),
        namespace: "_global".into(),
        created_by: "test".into(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: "unsigned".into(),
    };
    // Order rules so warn comes first — first-refusal-wins must
    // still return refuse regardless of slice order.
    let engine = RuleEngine::from_rules(vec![warn_rule, refuse_rule]);
    let decision = engine.evaluate(
        "agent:t",
        &AgentAction::Bash {
            command: "rm -rf /tmp/x".into(),
            cwd: None,
        },
    );
    match decision {
        Decision::Refuse { rule_id, .. } => assert_eq!(rule_id, "R1"),
        other => panic!("expected Refuse, got {other:?}"),
    }
}

#[test]
fn rule_engine_warn_when_only_warn_matches() {
    let rule = Rule {
        id: "W1".into(),
        kind: "bash".into(),
        matcher: r#"{"command_substring":"rm"}"#.into(),
        severity: "warn".into(),
        reason: "warn-rm".into(),
        namespace: "_global".into(),
        created_by: "test".into(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: "unsigned".into(),
    };
    let engine = RuleEngine::from_rules(vec![rule]);
    let decision = engine.evaluate(
        "agent:t",
        &AgentAction::Bash {
            command: "rm /tmp/x".into(),
            cwd: None,
        },
    );
    match decision {
        Decision::Warn { rule_id, reason } => {
            assert_eq!(rule_id, "W1");
            assert_eq!(reason, "warn-rm");
        }
        other => panic!("expected Warn, got {other:?}"),
    }
}

#[test]
fn rule_engine_log_severity_is_silent() {
    let rule = Rule {
        id: "L1".into(),
        kind: "bash".into(),
        matcher: r#"{"command_substring":"ls"}"#.into(),
        severity: "log".into(),
        reason: "log-ls".into(),
        namespace: "_global".into(),
        created_by: "test".into(),
        created_at: 0,
        enabled: true,
        signature: None,
        attest_level: "unsigned".into(),
    };
    let engine = RuleEngine::from_rules(vec![rule]);
    let decision = engine.evaluate(
        "agent:t",
        &AgentAction::Bash {
            command: "ls -la".into(),
            cwd: None,
        },
    );
    // Log-only rules do not produce Warn or Refuse — engine
    // collapses to Allow.
    assert_eq!(decision, Decision::Allow);
}

#[test]
fn rule_engine_load_for_action_round_trips_through_sqlite() {
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R-engine",
        "filesystem_write",
        r#"{"glob":"/tmp/**"}"#,
        "refuse",
        true,
    );
    let action = AgentAction::FilesystemWrite {
        path: "/tmp/engine.txt".into(),
        byte_estimate: None,
    };
    let engine = RuleEngine::load_for_action(&conn, &action).unwrap();
    // Engine carries exactly the kind-scoped rule we inserted.
    assert_eq!(engine.rules().len(), 1);
    assert_eq!(engine.rules()[0].id, "R-engine");
    let decision = engine.evaluate("agent:t", &action);
    match decision {
        Decision::Refuse { rule_id, .. } => assert_eq!(rule_id, "R-engine"),
        other => panic!("expected Refuse, got {other:?}"),
    }
}

// ── PE-2 (§5.5 / #1730) read-action gating ───────────────────────────

/// Full-schema conn so `gate_read`'s best-effort `signed_events` append
/// has a table to land in (the bare `fresh_conn` only builds
/// `governance_rules`).
fn full_conn() -> Connection {
    crate::storage::open(std::path::Path::new(":memory:")).expect("open full schema")
}

fn read_act(surface: &str, ns: Option<&str>, query: Option<&str>) -> AgentAction {
    AgentAction::Read {
        surface: surface.to_string(),
        namespace: ns.map(str::to_string),
        query: query.map(str::to_string),
    }
}

#[test]
fn gate_read_allows_when_no_read_rules_1730() {
    // Zero-config fast-path: no read_action rules → allow, no audit.
    let conn = full_conn();
    gate_read(&conn, "ai:t", &read_act("recall", Some("ns"), Some("q")))
        .expect("fast-path must allow when no read rules are configured");
}

#[test]
fn gate_read_refuses_on_blanket_refuse_rule_1730() {
    let _g = forensic_lock();
    let _np = no_operator_pubkey();
    let conn = full_conn();
    add_rule(
        &conn,
        "R-read",
        action_kinds::READ_ACTION,
        r#"{"all":true}"#,
        "refuse",
        true,
    );
    let err = gate_read(&conn, "ai:t", &read_act("recall", Some("ns"), None))
        .expect_err("a matching refuse rule must deny the read");
    assert!(err.reason.contains("R-read"), "got: {}", err.reason);
}

#[test]
fn gate_read_blocks_on_escalate_rule_1730() {
    let _g = forensic_lock();
    let _np = no_operator_pubkey();
    let conn = full_conn();
    add_rule(
        &conn,
        "R-esc",
        action_kinds::READ_ACTION,
        r#"{"all":true}"#,
        "escalate",
        true,
    );
    assert!(
        gate_read(&conn, "ai:t", &read_act("search", None, None)).is_err(),
        "an escalate verdict must fail CLOSED for a read"
    );
}

#[test]
fn gate_read_allows_on_warn_rule_1730() {
    let _g = forensic_lock();
    let _np = no_operator_pubkey();
    let conn = full_conn();
    add_rule(
        &conn,
        "R-warn",
        action_kinds::READ_ACTION,
        r#"{"all":true}"#,
        "warn",
        true,
    );
    gate_read(&conn, "ai:t", &read_act("list", None, None))
        .expect("a warn rule must NOT block the read");
}

#[test]
fn gate_read_narrows_by_surface_1730() {
    let _g = forensic_lock();
    let _np = no_operator_pubkey();
    let conn = full_conn();
    add_rule(
        &conn,
        "R-surf",
        action_kinds::READ_ACTION,
        r#"{"surface":"search"}"#,
        "refuse",
        true,
    );
    assert!(
        gate_read(&conn, "ai:t", &read_act("search", None, None)).is_err(),
        "the matching surface must be denied"
    );
    gate_read(&conn, "ai:t", &read_act("recall", None, None))
        .expect("a non-matching surface must be allowed");
}

#[test]
fn gate_read_narrows_by_namespace_1730() {
    let _g = forensic_lock();
    let _np = no_operator_pubkey();
    let conn = full_conn();
    add_rule(
        &conn,
        "R-ns",
        action_kinds::READ_ACTION,
        r#"{"namespace":"secret"}"#,
        "refuse",
        true,
    );
    assert!(
        gate_read(&conn, "ai:t", &read_act("recall", Some("secret"), None)).is_err(),
        "a read in the matched namespace must be denied"
    );
    gate_read(&conn, "ai:t", &read_act("recall", Some("public"), None))
        .expect("a read in a different namespace must be allowed");
    gate_read(&conn, "ai:t", &read_act("get", None, None))
        .expect("a read with no namespace cannot match a namespace-narrowed rule");
}

#[test]
fn gate_read_empty_matcher_does_not_blanket_deny_1730() {
    // #1730: empty `{}` must not be a silent blanket. #3031 keeps that
    // for NON-blocking severities and INVERTS it for blocking ones: an
    // enabled refuse rule that cannot be evaluated REFUSES rather than
    // silently allowing (North Star: degrade-loudly).
    let _g = forensic_lock();
    let _np = no_operator_pubkey();
    let conn = full_conn();
    add_rule(
        &conn,
        "R-empty",
        action_kinds::READ_ACTION,
        "{}",
        "refuse",
        true,
    );
    let err = gate_read(&conn, "ai:t", &read_act("recall", Some("ns"), None))
        .expect_err("enabled refuse + unevaluable `{}` matcher fail-closes (#3031)");
    assert!(err.reason.contains("#3031"), "got: {err:?}");
}

#[test]
fn gate_read_audits_engaged_decision_1730() {
    let _g = forensic_lock();
    let _np = no_operator_pubkey();
    let conn = full_conn();
    add_rule(
        &conn,
        "R-aud",
        action_kinds::READ_ACTION,
        r#"{"all":true}"#,
        "refuse",
        true,
    );
    let _ = gate_read(&conn, "ai:auditor", &read_act("recall", None, None));
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            rusqlite::params![GOVERNANCE_CHECK_EVENT_TYPE, "ai:auditor"],
            |r| r.get(0),
        )
        .expect("count audit rows");
    assert!(
        n >= 1,
        "an engaged read gate must append a governance.check audit row"
    );
}
