// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::tests::{add_rule, forensic_lock, fresh_conn, no_operator_pubkey};
use super::*;

#[test]
fn agent_action_kind_strings_are_stable() {
    assert_eq!(
        AgentAction::Bash {
            command: "ls".into(),
            cwd: None
        }
        .kind(),
        "bash"
    );
    assert_eq!(
        AgentAction::FilesystemWrite {
            path: "/x".into(),
            byte_estimate: None
        }
        .kind(),
        "filesystem_write"
    );
    assert_eq!(
        AgentAction::NetworkRequest {
            host: "h".into(),
            scheme: "https".into()
        }
        .kind(),
        "network_request"
    );
    assert_eq!(
        AgentAction::ProcessSpawn {
            binary: "b".into(),
            args: vec![]
        }
        .kind(),
        "process_spawn"
    );
    assert_eq!(
        AgentAction::Custom {
            custom_kind: "k".into(),
            payload: serde_json::json!({})
        }
        .kind(),
        "custom"
    );
}

#[test]
fn severity_roundtrip() {
    for s in &[
        Severity::Refuse,
        Severity::Warn,
        Severity::Log,
        Severity::Escalate,
    ] {
        assert_eq!(Severity::from_str(s.as_str()), Some(*s));
    }
    assert_eq!(Severity::from_str("nope"), None);
}

#[test]
fn severity_escalate_wire_string() {
    // §22 PE-5 — the wire string must be the stable `escalate`
    // literal (it is the governance_rules.severity column value
    // and the Decision::Escalate serde tag).
    assert_eq!(Severity::Escalate.as_str(), "escalate");
    assert_eq!(Severity::from_str("escalate"), Some(Severity::Escalate));
}

#[test]
fn decision_escalate_serde_roundtrip() {
    // §22 PE-5 — {"decision":"escalate", rule_id, reason}.
    let d = Decision::Escalate {
        rule_id: "E001".into(),
        reason: "human review required".into(),
    };
    let json = serde_json::to_value(&d).unwrap();
    assert_eq!(json["decision"], "escalate");
    assert_eq!(json["rule_id"], "E001");
    assert_eq!(json["reason"], "human review required");
    let back: Decision = serde_json::from_value(json).unwrap();
    assert_eq!(back, d);
}

#[test]
fn escalate_fails_closed_is_allowed_false() {
    // THE load-bearing safety assertion: an unresolved Escalate
    // must NOT permit the action. is_allowed() is FALSE for
    // Escalate (defined as an explicit Allow|Warn allow-list, not
    // !is_refusal()), so an Escalate that fell through to
    // "proceed" cannot happen.
    let escalate = Decision::Escalate {
        rule_id: "E001".into(),
        reason: "pause".into(),
    };
    assert!(
        !escalate.is_allowed(),
        "Escalate must FAIL CLOSED — is_allowed() must be false"
    );
    assert!(!escalate.is_refusal(), "Escalate is not a refusal");
    assert!(escalate.is_escalation());
    assert!(escalate.is_blocking(), "Escalate blocks the action");
}

#[test]
fn is_allowed_is_blocking_is_escalation_partition() {
    let allow = Decision::Allow;
    let warn = Decision::Warn {
        rule_id: "W".into(),
        reason: "r".into(),
    };
    let refuse = Decision::Refuse {
        rule_id: "R".into(),
        reason: "r".into(),
    };
    let escalate = Decision::Escalate {
        rule_id: "E".into(),
        reason: "r".into(),
    };

    // is_allowed: Allow + Warn only.
    assert!(allow.is_allowed());
    assert!(warn.is_allowed());
    assert!(!refuse.is_allowed());
    assert!(!escalate.is_allowed());

    // is_blocking: Refuse + Escalate.
    assert!(!allow.is_blocking());
    assert!(!warn.is_blocking());
    assert!(refuse.is_blocking());
    assert!(escalate.is_blocking());

    // is_refusal: Refuse only.
    assert!(refuse.is_refusal());
    assert!(!escalate.is_refusal());

    // is_escalation: Escalate only.
    assert!(escalate.is_escalation());
    assert!(!refuse.is_escalation());

    // is_allowed and is_blocking are exact complements across all
    // four verdicts (no verdict is both proceed AND block, none is
    // neither).
    for d in [&allow, &warn, &refuse, &escalate] {
        assert_ne!(d.is_allowed(), d.is_blocking());
    }
}

#[test]
fn escalate_rule_returns_escalate_verdict() {
    // §22 PE-5 — a matched `escalate`-severity rule yields
    // Decision::Escalate{rule_id, reason}, and emit_forensic
    // records "escalate".
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "E001",
        "bash",
        r#"{"command_substring":"sudo"}"#,
        "escalate",
        true,
    );
    let action = AgentAction::Bash {
        command: "sudo rm -rf /".into(),
        cwd: None,
    };
    let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
    match &decision {
        Decision::Escalate { rule_id, reason } => {
            assert_eq!(rule_id, "E001");
            assert_eq!(reason, "E001: test");
        }
        other => panic!("expected Escalate, got {other:?}"),
    }
    // Fails closed at the verdict level.
    assert!(!decision.is_allowed());
    assert!(decision.is_blocking());
}

#[test]
fn first_blocking_rule_by_id_order_wins_refuse_then_escalate() {
    // The engine scans rules in `id ASC` order
    // (`list_enabled_by_kind` ORDER BY id) and BOTH Refuse and
    // Escalate are terminal (short-circuit) arms — so the
    // lexicographically-first blocking rule wins. With a Refuse at
    // 'A001' and an Escalate at 'Z001', the Refuse (scanned first)
    // wins; either way the action is BLOCKED.
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "A001",
        "bash",
        r#"{"command_substring":"rm"}"#,
        "refuse",
        true,
    );
    add_rule(
        &conn,
        "Z001",
        "bash",
        r#"{"command_substring":"rm"}"#,
        "escalate",
        true,
    );
    let action = AgentAction::Bash {
        command: "rm x".into(),
        cwd: None,
    };
    let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
    // The Refuse (id 'A001') is scanned before the Escalate (id
    // 'Z001'), so Refuse wins; regardless, the verdict is blocking.
    assert!(decision.is_refusal(), "lower-id Refuse wins the scan");
    assert!(decision.is_blocking());
}

#[test]
fn lower_id_escalate_wins_over_higher_id_refuse_both_block() {
    // Symmetric to the above: an Escalate at the lower id ('A001')
    // is scanned before a Refuse at the higher id ('Z001'), so the
    // Escalate wins the short-circuit. Both are blocking, so the
    // action is paused/blocked either way — the load-bearing
    // property is that NEITHER lets the action proceed.
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "A001",
        "bash",
        r#"{"command_substring":"rm"}"#,
        "escalate",
        true,
    );
    add_rule(
        &conn,
        "Z001",
        "bash",
        r#"{"command_substring":"rm"}"#,
        "refuse",
        true,
    );
    let action = AgentAction::Bash {
        command: "rm x".into(),
        cwd: None,
    };
    let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
    assert!(decision.is_escalation(), "lower-id Escalate wins the scan");
    assert!(decision.is_blocking());
    assert!(!decision.is_allowed());
}

#[test]
fn allow_when_no_rule_matches() {
    let _forensic = forensic_lock();
    let conn = fresh_conn();
    let action = AgentAction::Bash {
        command: "ls -la".into(),
        cwd: None,
    };
    let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
    assert_eq!(decision, Decision::Allow);
    assert!(decision.is_allowed());
}

#[test]
fn refuse_filesystem_write_glob_match() {
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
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
        path: "/tmp/foo.txt".into(),
        byte_estimate: None,
    };
    let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
    assert!(decision.is_refusal());
    match decision {
        Decision::Refuse { rule_id, .. } => assert_eq!(rule_id, "R001"),
        _ => panic!("expected refuse"),
    }
}

#[test]
fn allow_filesystem_write_outside_glob() {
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
        path: "/Users/foo/safe.txt".into(),
        byte_estimate: None,
    };
    let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
    assert_eq!(decision, Decision::Allow);
}

#[test]
fn disabled_rule_does_not_match() {
    let _forensic = forensic_lock();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R001",
        "filesystem_write",
        r#"{"glob":"/tmp/**"}"#,
        "refuse",
        false, // disabled
    );
    let action = AgentAction::FilesystemWrite {
        path: "/tmp/foo".into(),
        byte_estimate: None,
    };
    let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
    assert_eq!(decision, Decision::Allow);
}

#[test]
fn warn_rule_returns_warn_not_refuse() {
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "W001",
        "bash",
        r#"{"command_regex":"rm -rf"}"#,
        "warn",
        true,
    );
    let action = AgentAction::Bash {
        command: "rm -rf /opt/scratch".into(),
        cwd: None,
    };
    let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
    match decision {
        Decision::Warn { rule_id, .. } => assert_eq!(rule_id, "W001"),
        _ => panic!("expected warn"),
    }
}

#[test]
fn refuse_wins_over_warn_when_both_match() {
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "W001",
        "bash",
        r#"{"command_regex":"rm"}"#,
        "warn",
        true,
    );
    add_rule(
        &conn,
        "R900",
        "bash",
        r#"{"command_regex":"rm -rf /"}"#,
        "refuse",
        true,
    );
    let action = AgentAction::Bash {
        command: "rm -rf /".into(),
        cwd: None,
    };
    let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
    assert!(decision.is_refusal());
}

#[test]
fn process_spawn_binary_match() {
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R-cargo",
        "process_spawn",
        r#"{"binary":"cargo"}"#,
        "refuse",
        true,
    );
    let action = AgentAction::ProcessSpawn {
        binary: "cargo".into(),
        args: vec!["build".into()],
    };
    let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
    assert!(decision.is_refusal());
}

#[test]
fn process_spawn_binary_mismatch_allows() {
    let _forensic = forensic_lock();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R-cargo",
        "process_spawn",
        r#"{"binary":"cargo"}"#,
        "refuse",
        true,
    );
    let action = AgentAction::ProcessSpawn {
        binary: "npm".into(),
        args: vec!["install".into()],
    };
    let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
    assert_eq!(decision, Decision::Allow);
}

#[test]
fn network_request_exact_host_match() {
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R-evil",
        "network_request",
        r#"{"host":"evil.example.com"}"#,
        "refuse",
        true,
    );
    let action = AgentAction::NetworkRequest {
        host: "evil.example.com".into(),
        scheme: "https".into(),
    };
    let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
    assert!(decision.is_refusal());

    let allow_action = AgentAction::NetworkRequest {
        host: "good.example.com".into(),
        scheme: "https".into(),
    };
    let allow_decision = check_agent_action(&conn, "agent:t", &allow_action).unwrap();
    assert_eq!(allow_decision, Decision::Allow);
}

// SR — network host matcher glob support. Pre-fix the matcher did a
// literal `==`, so a DENY rule written with a `*.example.com` wildcard
// silently never matched (fail-OPEN): every subdomain sailed past the
// gate. The fix routes the host through `glob_matches`, so the wildcard
// DENY rule now fires on every subdomain while an exact host outside the
// pattern is still allowed.
#[test]
fn network_request_glob_host_match_closes_fail_open() {
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R-evil-glob",
        "network_request",
        r#"{"host":"*.evil.example.com"}"#,
        "refuse",
        true,
    );

    // A subdomain under the wildcard must be refused (pre-fix: allowed).
    for sub in ["api.evil.example.com", "c2.evil.example.com"] {
        let action = AgentAction::NetworkRequest {
            host: sub.into(),
            scheme: "https".into(),
        };
        let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
        assert!(
            decision.is_refusal(),
            "wildcard DENY rule must refuse subdomain {sub}"
        );
    }

    // A host outside the wildcard is still allowed.
    let allow_action = AgentAction::NetworkRequest {
        host: "good.example.org".into(),
        scheme: "https".into(),
    };
    assert_eq!(
        check_agent_action(&conn, "agent:t", &allow_action).unwrap(),
        Decision::Allow
    );
}

#[test]
fn custom_action_matches_on_kind() {
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R-custom",
        "custom",
        r#"{"kind":"approve_deploy"}"#,
        "refuse",
        true,
    );
    let action = AgentAction::Custom {
        custom_kind: "approve_deploy".into(),
        payload: serde_json::json!({"env": "prod"}),
    };
    let decision = check_agent_action(&conn, "agent:t", &action).unwrap();
    assert!(decision.is_refusal());
}

// ---- #1457 (SEC, MED-HIGH): custom payload predicates ------------------

/// A `namespace_glob` predicate refuses a matching memory_write and
/// leaves non-matching namespaces alone.
#[test]
fn custom_namespace_glob_predicate_scopes_refusal() {
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R-ns",
        "custom",
        r#"{"kind":"memory_write","namespace_glob":"secure/**"}"#,
        "refuse",
        true,
    );
    let inside = AgentAction::Custom {
        custom_kind: "memory_write".into(),
        payload: serde_json::json!({"namespace": "secure/keys", "tier": "long"}),
    };
    assert!(
        check_agent_action(&conn, "agent:t", &inside)
            .unwrap()
            .is_refusal()
    );
    let outside = AgentAction::Custom {
        custom_kind: "memory_write".into(),
        payload: serde_json::json!({"namespace": "public/notes", "tier": "long"}),
    };
    assert_eq!(
        check_agent_action(&conn, "agent:t", &outside).unwrap(),
        Decision::Allow
    );
}

/// `tier` and `title_contains` predicates AND together: the rule
/// fires only when BOTH match.
#[test]
fn custom_tier_and_title_predicates_and_together() {
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R-tt",
        "custom",
        r#"{"kind":"memory_write","tier":"long","title_contains":"SECRET"}"#,
        "refuse",
        true,
    );
    let both = AgentAction::Custom {
        custom_kind: "memory_write".into(),
        payload: serde_json::json!({"tier": "long", "title": "the SECRET plan"}),
    };
    assert!(
        check_agent_action(&conn, "agent:t", &both)
            .unwrap()
            .is_refusal()
    );
    // Right title, wrong tier ⇒ no match.
    let wrong_tier = AgentAction::Custom {
        custom_kind: "memory_write".into(),
        payload: serde_json::json!({"tier": "mid", "title": "the SECRET plan"}),
    };
    assert_eq!(
        check_agent_action(&conn, "agent:t", &wrong_tier).unwrap(),
        Decision::Allow
    );
    // Right tier, title lacks needle ⇒ no match.
    let wrong_title = AgentAction::Custom {
        custom_kind: "memory_write".into(),
        payload: serde_json::json!({"tier": "long", "title": "harmless note"}),
    };
    assert_eq!(
        check_agent_action(&conn, "agent:t", &wrong_title).unwrap(),
        Decision::Allow
    );
}

/// A predicate referencing a payload field that is absent makes the
/// rule NOT match (fail-safe — a refusal must positively identify
/// its target).
#[test]
fn custom_predicate_missing_payload_field_does_not_match() {
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R-miss",
        "custom",
        r#"{"kind":"memory_write","namespace_glob":"secure/**"}"#,
        "refuse",
        true,
    );
    let no_ns = AgentAction::Custom {
        custom_kind: "memory_write".into(),
        payload: serde_json::json!({"tier": "long"}),
    };
    assert_eq!(
        check_agent_action(&conn, "agent:t", &no_ns).unwrap(),
        Decision::Allow
    );
}

/// Backwards-compat: a kind-only `custom` rule still fires
/// regardless of payload contents.
#[test]
fn custom_kind_only_rule_ignores_payload() {
    let _forensic = forensic_lock();
    let _no_pubkey = no_operator_pubkey();
    let conn = fresh_conn();
    add_rule(
        &conn,
        "R-kindonly",
        "custom",
        r#"{"kind":"memory_write"}"#,
        "refuse",
        true,
    );
    let action = AgentAction::Custom {
        custom_kind: "memory_write".into(),
        payload: serde_json::json!({"namespace": "anything", "tier": "short"}),
    };
    assert!(
        check_agent_action(&conn, "agent:t", &action)
            .unwrap()
            .is_refusal()
    );
}
