// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::tests::{add_rule, fresh_conn, no_operator_pubkey};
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
        pinned: false,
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
        pinned: false,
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
        pinned: false,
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
        pinned: false,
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
