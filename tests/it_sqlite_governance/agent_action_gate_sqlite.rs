// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::governance::agent_action::gate_tests`
//! (#10749 Phase 3c): SQLite-backed #1730 `gate_read` tests.

use rusqlite::Connection;

use ai_memory::governance::agent_action::{
    AgentAction, GOVERNANCE_CHECK_EVENT_TYPE, action_kinds, gate_read,
};
use ai_memory::governance::audit::forensic_sink_test_lock;
use ai_memory::governance::rules_store::{self, ForceNoOperatorPubkeyGuard, Rule};

fn full_conn() -> Connection {
    ai_memory::storage::open(std::path::Path::new(":memory:")).expect("open full schema")
}

fn read_act(surface: &str, ns: Option<&str>, query: Option<&str>) -> AgentAction {
    AgentAction::Read {
        surface: surface.to_string(),
        namespace: ns.map(str::to_string),
        query: query.map(str::to_string),
    }
}

fn forensic_lock() -> std::sync::MutexGuard<'static, ()> {
    forensic_sink_test_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn no_operator_pubkey() -> ForceNoOperatorPubkeyGuard {
    rules_store::force_no_operator_pubkey_for_test()
}

fn add_rule(conn: &Connection, id: &str, kind: &str, matcher: &str, severity: &str, enabled: bool) {
    rules_store::insert(
        conn,
        &Rule {
            id: id.to_string(),
            kind: kind.to_string(),
            matcher: matcher.to_string(),
            severity: severity.to_string(),
            reason: format!("{id}: test"),
            namespace: "_global".to_string(),
            created_by: "test".to_string(),
            created_at: 0,
            enabled,
            signature: None,
            attest_level: "unsigned".to_string(),
            pinned: false,
        },
    )
    .expect("insert rule");
}

#[test]
fn gate_read_allows_when_no_read_rules_1730() {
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
