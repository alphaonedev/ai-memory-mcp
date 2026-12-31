// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! K9 permission rules, governance policy, and `required_scope` tests for `handle_store`.

#![cfg(test)]
#![allow(clippy::too_many_lines)]

use super::*;

// C. K9 Deny / Ask paths share the process-wide rules registry. The
// shared mutex below serialises across ALL mcp::tools::* inline test
// modules, not just this one — see `crate::SHARED_PERMISSION_RULES_GUARD`.
fn lock_rules() -> std::sync::MutexGuard<'static, ()> {
    crate::SHARED_PERMISSION_RULES_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// RAII guard holding BOTH the rules and the permissions-mode locks,
/// resetting both on drop (panic-safe). See delete.rs companion.
struct RulesGuard {
    _rules: std::sync::MutexGuard<'static, ()>,
    _mode: std::sync::MutexGuard<'static, ()>,
}
impl Drop for RulesGuard {
    fn drop(&mut self) {
        crate::permissions::clear_active_permission_rules_for_test();
        crate::config::clear_permissions_mode_override_for_test();
    }
}
fn rules_scope() -> RulesGuard {
    let mode = crate::config::lock_permissions_mode_for_test();
    let rules = lock_rules();
    crate::permissions::clear_active_permission_rules_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Advisory,
    );
    RulesGuard {
        _rules: rules,
        _mode: mode,
    }
}

#[test]
fn k9_deny_rule_short_circuits_store() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    use crate::permissions::{PermissionRule, RuleDecision, set_active_permission_rules};
    let _g = rules_scope();
    // Use a unique namespace so other tests aren't accidentally caught
    // even if rule cleanup somehow lagged.
    set_active_permission_rules(vec![PermissionRule {
        namespace_pattern: "k9-deny-store".to_string(),
        op: "memory_store".to_string(),
        agent_pattern: "*".to_string(),
        decision: RuleDecision::Deny,
        reason: Some("blocked".to_string()),
    }]);
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("denied");
    params["namespace"] = json!("k9-deny-store");
    let err = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .unwrap_err();
    assert!(err.contains("denied"), "got: {err}");
}

/// #4042 red-first: a Deny rule whose namespace pattern mixes `**` and
/// `*` must refuse an MCP store into a namespace it covers, and no row
/// may be inserted. Control: a sibling namespace the pattern does NOT
/// cover still stores.
#[test]
fn k9_4042_mixed_wildcard_deny_rule_refuses_store_and_inserts_nothing() {
    let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
    use crate::permissions::{PermissionRule, RuleDecision, set_active_permission_rules};
    let _g = rules_scope();
    set_active_permission_rules(vec![PermissionRule {
        namespace_pattern: "k9mix/**/secret/*".to_string(),
        op: "memory_store".to_string(),
        agent_pattern: "*".to_string(),
        decision: RuleDecision::Deny,
        reason: Some("blocked".to_string()),
    }]);
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("mixed-deny");
    params["namespace"] = json!("k9mix/a/secret/b/secret/c");
    let err = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .expect_err("a covered namespace must be denied");
    assert!(err.contains("denied"), "got: {err}");
    let rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = 'k9mix/a/secret/b/secret/c'",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(rows, 0, "a denied store must insert no row");

    let mut control = base_params("mixed-allow");
    control["namespace"] = json!("k9mix/a/public/b");
    handle_store(
        &conn, &db_path, &control, None, None, None, &ttl, false, None, None, None,
    )
    .expect("a namespace the pattern does not cover must store");
}

#[test]
fn k9_ask_rule_returns_ask_envelope_for_store() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    use crate::permissions::{PermissionRule, RuleDecision, set_active_permission_rules};
    let _g = rules_scope();
    set_active_permission_rules(vec![PermissionRule {
        namespace_pattern: "k9-ask-store".to_string(),
        op: "memory_store".to_string(),
        agent_pattern: "*".to_string(),
        decision: RuleDecision::Ask,
        reason: Some("operator approval".to_string()),
    }]);
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("ask");
    params["namespace"] = json!("k9-ask-store");
    let out = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .expect("ask returns Ok");
    assert_eq!(out["status"].as_str(), Some("ask"));
    assert_eq!(out["action"].as_str(), Some("store"));
}

// Helper: install a governance policy on `ns` gating writes at
// the given level. Owner is the standard's `metadata.agent_id`.
fn install_store_policy(
    conn: &rusqlite::Connection,
    ns: &str,
    write_level: crate::models::GovernanceLevel,
    approver: crate::models::ApproverType,
    owner: &str,
) {
    use crate::models::{CorePolicy, GovernanceLevel, GovernancePolicy, default_metadata};
    let policy = GovernancePolicy {
        core: CorePolicy {
            write: write_level,
            promote: GovernanceLevel::Any,
            delete: GovernanceLevel::Any,
            approver,
            inherit: true,
            ..CorePolicy::default()
        },
        ..Default::default()
    };
    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String(owner.to_string()),
        );
        obj.insert(
            "governance".to_string(),
            serde_json::to_value(&policy).unwrap(),
        );
    }
    let standard = crate::models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: crate::models::Tier::Long,
        namespace: format!("_standards-{ns}"),
        title: format!("std-{ns}"),
        content: "policy".to_string(),
        tags: vec![],
        priority: 9,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let sid = db::insert(conn, &standard).expect("insert standard");
    db::set_namespace_standard(conn, ns, &sid, None).expect("set standard");
}

// Governance Deny path (lines 335-336): Owner-level write by a
// non-owner. Requires Enforce mode (Advisory just logs allow).
#[test]
fn governance_deny_blocks_store() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let _gate = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    let conn = fresh_conn();
    let ns = "gov-deny-store";
    install_store_policy(
        &conn,
        ns,
        crate::models::GovernanceLevel::Owner,
        crate::models::ApproverType::Human,
        "ai:alice",
    );
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("denied");
    params["namespace"] = json!(ns);
    params["agent_id"] = json!("ai:eve");
    let err = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .unwrap_err();
    assert!(
        err.contains("governance") || err.contains("denied") || err.contains("owner"),
        "got: {err}"
    );
    crate::config::clear_permissions_mode_override_for_test();
}

// Governance Pending path (lines 338-352): Approve policy returns
// a pending envelope. Requires Enforce mode.
#[test]
fn governance_pending_returns_pending_envelope_for_store() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let _gate = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    let conn = fresh_conn();
    let ns = "gov-pending-store";
    install_store_policy(
        &conn,
        ns,
        crate::models::GovernanceLevel::Approve,
        crate::models::ApproverType::Human,
        "ai:alice",
    );
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("needs-approval");
    params["namespace"] = json!(ns);
    params["agent_id"] = json!("ai:bob");
    let out = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .expect("pending returns Ok");
    assert_eq!(out["status"].as_str(), Some("pending"));
    assert_eq!(out["action"].as_str(), Some("store"));
    assert!(out["pending_id"].as_str().is_some());
    crate::config::clear_permissions_mode_override_for_test();
}

/// #3292 M6 — sqlite Approve arm auto-allows the namespace-standard owner
/// (postgres already did). Same call as the pending test above, owner
/// principal, must land not queue.
#[test]
fn governance_approve_owner_allows_store_3292() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let _gate = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    let conn = fresh_conn();
    let ns = "gov-approve-owner-3292";
    install_store_policy(
        &conn,
        ns,
        crate::models::GovernanceLevel::Approve,
        crate::models::ApproverType::Human,
        "ai:alice",
    );
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("owner-write");
    params["namespace"] = json!(ns);
    params["agent_id"] = json!("ai:alice");
    let out = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .expect("owner store under Approve must Allow");
    assert_ne!(
        out.get("status").and_then(|v| v.as_str()),
        Some("pending"),
        "owner must not be queued on Approve (sqlite↔pg parity); got {out}"
    );
    crate::config::clear_permissions_mode_override_for_test();
}

// ---- #1720 C: required_scope (refuse-only) at the sqlite gate -----------

/// Install a namespace standard whose governance pins `required_scope`
/// while leaving the write level at `Any` — so the write-level decision
/// is `Allow` and the scope mismatch is the sole refusal trigger.
fn install_required_scope_policy(
    conn: &rusqlite::Connection,
    ns: &str,
    required_scope: crate::models::MemoryScope,
) {
    use crate::models::{
        ApproverType, CorePolicy, GovernanceLevel, GovernancePolicy, default_metadata,
    };
    let policy = GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Any,
            promote: GovernanceLevel::Any,
            delete: GovernanceLevel::Any,
            approver: ApproverType::Human,
            inherit: true,
            required_scope: Some(required_scope),
            ..CorePolicy::default()
        },
        ..Default::default()
    };
    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String("ai:alice".to_string()),
        );
        obj.insert(
            "governance".to_string(),
            serde_json::to_value(&policy).unwrap(),
        );
    }
    let standard = crate::models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: format!("_standards-{ns}"),
        title: format!("scope-std-{ns}"),
        content: "policy".to_string(),
        tags: vec![],
        priority: 9,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let sid = db::insert(conn, &standard).expect("insert standard");
    db::set_namespace_standard(conn, ns, &sid, None).expect("set standard");
}

/// Drive the sqlite governance gate directly for a `Store` with the given
/// `metadata.scope` (or none). Returns the gate decision under enforce mode.
fn enforce_store_with_scope(
    conn: &rusqlite::Connection,
    ns: &str,
    scope: Option<&str>,
) -> crate::models::GovernanceDecision {
    let metadata = match scope {
        Some(s) => json!({ "scope": s }),
        None => json!({}),
    };
    let payload = json!({ "metadata": metadata });
    db::enforce_governance(
        conn,
        crate::models::GovernedAction::Store,
        ns,
        "ai:bob",
        None,
        None,
        &payload,
        None,
    )
    .expect("gate runs")
}

#[test]
fn required_scope_refuses_mismatched_store() {
    let _gate = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    let conn = fresh_conn();
    let ns = "req-scope-mismatch";
    install_required_scope_policy(&conn, ns, crate::models::MemoryScope::Private);

    // Write declares scope=collective into a private-required namespace.
    let decision = enforce_store_with_scope(&conn, ns, Some("collective"));
    match decision {
        crate::models::GovernanceDecision::Deny(refusal) => {
            assert!(
                refusal.reason.contains("requires scope 'private'")
                    && refusal.reason.contains("collective"),
                "unexpected refusal reason: {}",
                refusal.reason
            );
        }
        other => panic!("expected Deny for scope mismatch, got {other:?}"),
    }
    crate::config::clear_permissions_mode_override_for_test();
}

#[test]
fn required_scope_allows_matching_store() {
    let _gate = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    let conn = fresh_conn();
    let ns = "req-scope-match";
    install_required_scope_policy(&conn, ns, crate::models::MemoryScope::Private);

    let decision = enforce_store_with_scope(&conn, ns, Some("private"));
    assert!(
        matches!(decision, crate::models::GovernanceDecision::Allow),
        "matching scope must be allowed, got {decision:?}"
    );
    crate::config::clear_permissions_mode_override_for_test();
}

#[test]
fn required_scope_treats_absent_scope_as_private() {
    let _gate = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    let conn = fresh_conn();
    let ns = "req-scope-absent";
    install_required_scope_policy(&conn, ns, crate::models::MemoryScope::Private);

    // No scope key in metadata ⇒ defaults to private ⇒ matches the requirement.
    let decision = enforce_store_with_scope(&conn, ns, None);
    assert!(
        matches!(decision, crate::models::GovernanceDecision::Allow),
        "absent scope must default to private and be allowed, got {decision:?}"
    );
    crate::config::clear_permissions_mode_override_for_test();
}
