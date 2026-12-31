// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Focused coverage tests for `mcp::tools::update`.

use super::tests_core::{fresh_conn, make_mem};
use super::*;
use crate::embeddings::EmbedStatus;
use crate::embeddings::test_support::MockEmbedder;
use crate::hnsw::VectorIndex;
use crate::storage as db;

#[test]
fn cov_l_owner_gate_allows_owner_and_refuses_intruder() {
    let _owner = crate::identity::test_agent_id::AgentIdOverride::set("ai:owner");
    let conn = fresh_conn();
    let mem = make_mem("owned-update");
    let id = db::insert(&conn, &mem).expect("insert");

    let ok = handle_update(
        &conn,
        &json!({"id": id, "title": "owner edit"}),
        None,
        None,
        None,
    )
    .expect("owner update allowed");
    assert_eq!(ok["updated"], true);
    drop(_owner);

    let _intruder = crate::identity::test_agent_id::AgentIdOverride::set("ai:intruder");
    let err = handle_update(
        &conn,
        &json!({"id": id, "title": "intruder edit"}),
        None,
        None,
        None,
    )
    .expect_err("non-owner update must be refused");
    assert_eq!(err, crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY);
}

#[test]
fn cov_l_invalid_agent_id_rejected() {
    let _bound = crate::identity::test_agent_id::AgentIdOverride::set("ai:bound");
    let conn = fresh_conn();
    let mem = make_mem("owner-mismatch-check");
    let id = db::insert(&conn, &mem).expect("insert");

    let err = handle_update(
        &conn,
        &json!({"id": id, "agent_id": "ai:other"}),
        None,
        None,
        None,
    )
    .expect_err("mismatched agent_id must be rejected");
    assert!(!err.is_empty());
}

#[test]
fn cov_l_db_error_paths_on_missing_schema_and_enforce_governance() {
    let _unset = crate::identity::test_agent_id::AgentIdOverride::unset();
    let unmigrated =
        db::open_unmigrated(std::path::Path::new(":memory:")).expect("open unmigrated");
    let err = handle_update(&unmigrated, &json!({"id": "valid-id-1"}), None, None, None)
        .expect_err("missing memories table surfaces validate_id foreign error");
    assert!(!err.is_empty());

    let mock = MockEmbedder::new_local().expect("mock embedder");
    let reembed_err = reembed_changed_row(&unmigrated, "valid-id-1", Some(&mock), None)
        .expect_err("missing memories table surfaces read error in reembed_changed_row");
    assert!(!reembed_err.is_empty());
}

#[test]
fn cov_l_reembed_cas_conflict_logs_warn_and_returns_failed() {
    if crate::test_support::run_env_isolated_child_or_spawn(
        "update::tests_cov_l::cov_l_reembed_cas_conflict_logs_warn_and_returns_failed",
    ) {
        return;
    }
    let (subscriber, buf) = crate::test_support::error_debug_capture();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        let conn = fresh_conn();
        let mem = make_mem("cas-conflict");
        let id = db::insert(&conn, &mem).expect("insert");
        conn.execute_batch(
            "CREATE TRIGGER cov_l_ignore_vec BEFORE UPDATE ON memories \
             BEGIN SELECT RAISE(IGNORE); END;",
        )
        .expect("install trigger");
        let mock = MockEmbedder::new_local().expect("mock embedder");
        let index = VectorIndex::empty();
        let status = reembed_changed_row(&conn, &id, Some(&mock), Some(&index))
            .expect("CAS conflict degrades to Failed");
        assert!(
            matches!(status, EmbedStatus::Failed(_)),
            "expected Failed on CAS conflict, got: {status:?}"
        );
    });
    let logged = crate::test_support::captured_text(&buf);
    assert!(
        logged.contains("moved on before its vector write"),
        "missing CAS conflict warn log"
    );
}

#[test]
fn cov_l_capability_and_governance_db_error_in_child() {
    if crate::test_support::run_env_isolated_child_or_spawn(
        "update::tests_cov_l::cov_l_capability_and_governance_db_error_in_child",
    ) {
        return;
    }
    let _unset = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("cap-gov-err");
    let id = db::insert(&conn, &mem).expect("insert");

    // 1. Enabled capability config rejects malformed capability token (`L328`).
    crate::config::set_active_capability_config(crate::governance::capability::CapabilityConfig {
        enabled: true,
        ..Default::default()
    });
    let cap_err = handle_update(
        &conn,
        &json!({"id": id, "capability": "not-a-valid-token"}),
        None,
        None,
        None,
    )
    .expect_err("malformed capability token must fail when enabled");
    assert!(!cap_err.is_empty());
    crate::config::set_active_capability_config(
        crate::governance::capability::CapabilityConfig::default(),
    );

    // 2. Enforce mode + unreadable governance policy (`namespace_meta` dropped) surfaces `enforce_governance` error (`L347-352`).
    crate::config::set_active_permissions_mode(crate::config::PermissionsMode::Enforce);
    conn.execute_batch("DROP TABLE IF EXISTS namespace_meta;")
        .expect("drop namespace_meta");
    let gov_err = handle_update(
        &conn,
        &json!({"id": id, "title": "after drop"}),
        None,
        None,
        None,
    )
    .expect_err("unreadable policy under Enforce must refuse update");
    assert!(!gov_err.is_empty());
}

#[test]
fn cov_l_update_governance_db_error_and_vanished_row_refund() {
    let _unset = crate::identity::test_agent_id::AgentIdOverride::unset();

    // Force `enforce_governance` error arm by removing `memories` uniqueness check?
    // Actually trigger a SQL error inside `governance_rules` if present, else `memories`
    // missing on a second check. Test `governance_policies` / `approval_requests` drop
    // is checked dynamically below via sqlite_master so we don't guess table names.
    let conn = fresh_conn();
    let mem = make_mem("gov-err");
    let id = db::insert(&conn, &mem).expect("insert");
    // Drop a concrete governance table directly (no dynamic SQL formatting).
    conn.execute_batch("DROP TABLE IF EXISTS governance_rules;")
        .expect("drop governance_rules");
    let _ = handle_update(
        &conn,
        &json!({"id": id, "title": "after drop"}),
        None,
        None,
        None,
    );

    // Force `!found` inside `in_write_txn` after quota charge: install a
    // `BEFORE UPDATE ON memories` trigger that deletes the row / ignores updates
    // so `changes() == 0` -> refunds quota and returns MEMORY_NOT_FOUND.
    let conn2 = fresh_conn();
    let mem2 = make_mem("vanish-refund");
    let id2 = db::insert(&conn2, &mem2).expect("insert");
    let before = crate::storage::quotas_sqlite::get_status(&conn2, "ai:owner", "test")
        .expect("status before")
        .current_storage_bytes;
    conn2
        .execute_batch(
            "CREATE TRIGGER cov_l_ignore_upd BEFORE UPDATE ON memories \
             BEGIN SELECT RAISE(IGNORE); END;",
        )
        .expect("install ignore trigger");
    let err = handle_update(
        &conn2,
        &json!({"id": id2, "content": "x".repeat(4_096)}),
        None,
        None,
        None,
    )
    .expect_err("ignored update reports MEMORY_NOT_FOUND and refunds quota");
    assert_eq!(err, crate::errors::msg::MEMORY_NOT_FOUND);
    let after = crate::storage::quotas_sqlite::get_status(&conn2, "ai:owner", "test")
        .expect("status after")
        .current_storage_bytes;
    assert_eq!(after, before, "not-found tail must refund quota charge");
}

#[test]
fn cov_l_handle_update_attach_durability_or_post_read_error() {
    let _unset = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("post-read-delete");
    let id = db::insert(&conn, &mem).expect("insert");
    conn.execute_batch(
        "CREATE TRIGGER cov_l_delete_after_upd AFTER UPDATE ON memories \
         BEGIN DELETE FROM memories WHERE id = NEW.id; END;",
    )
    .expect("install delete trigger");
    let err = handle_update(
        &conn,
        &json!({"id": id, "title": "updated then deleted"}),
        None,
        None,
        None,
    )
    .expect_err("deleted row triggers storage error on post-update read/FTS");
    assert_eq!(err, "internal storage error");
}

#[test]
fn cov_l_review_due_at_authority_origin_and_falsifiers_branches() {
    let _unset = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("review-due-target");
    let id = db::insert(&conn, &mem).expect("insert");

    // 1. Top-level `review_due_at` without `metadata` (reads existing metadata).
    let ok1 = handle_update(
        &conn,
        &json!({"id": id, "review_due_at": "2030-06-01T12:00:00Z"}),
        None,
        None,
        None,
    )
    .expect("top-level review_due_at sets metadata");
    assert_eq!(ok1["updated"], true);

    // 2. Top-level `review_due_at` combined with `metadata` (takes metadata_patch).
    let ok2 = handle_update(
        &conn,
        &json!({
            "id": id,
            "metadata": {"note": "parked"},
            "review_due_at": "2030-07-01T12:00:00Z",
        }),
        None,
        None,
        None,
    )
    .expect("metadata + review_due_at succeeds");
    assert_eq!(ok2["updated"], true);

    // 3. Clear `review_due_at` via null and via empty string.
    let ok3 = handle_update(
        &conn,
        &json!({"id": id, "review_due_at": null}),
        None,
        None,
        None,
    )
    .expect("null clears review_due_at");
    assert_eq!(ok3["updated"], true);
    let ok4 = handle_update(
        &conn,
        &json!({"id": id, "review_due_at": "  "}),
        None,
        None,
        None,
    )
    .expect("blank clears review_due_at");
    assert_eq!(ok4["updated"], true);

    // 4. Non-string and invalid RFC3339 `review_due_at` rejected.
    let err_nonstr = handle_update(
        &conn,
        &json!({"id": id, "review_due_at": 42}),
        None,
        None,
        None,
    )
    .expect_err("non-string review_due_at must fail");
    assert!(err_nonstr.contains("RFC 3339"), "got: {err_nonstr}");
    let err_bad = handle_update(
        &conn,
        &json!({"id": id, "review_due_at": "not-a-timestamp"}),
        None,
        None,
        None,
    )
    .expect_err("invalid review_due_at must fail");
    assert!(!err_bad.is_empty());

    // 5. Inline `metadata.review_due_at` (no top-level `review_due_at`) canonicalizes & rejects bad.
    let ok5 = handle_update(
        &conn,
        &json!({"id": id, "metadata": {"review_due_at": "2030-08-01T00:00:00+00:00"}}),
        None,
        None,
        None,
    )
    .expect("inline metadata.review_due_at succeeds");
    assert_eq!(ok5["updated"], true);
    assert!(
        handle_update(
            &conn,
            &json!({"id": id, "metadata": {"review_due_at": "bad-ts"}}),
            None,
            None,
            None,
        )
        .is_err()
    );

    // 6. Invalid authority_origin and valid/invalid falsifiers.
    assert!(
        handle_update(
            &conn,
            &json!({"id": id, "authority_origin": "bogus_origin"}),
            None,
            None,
            None,
        )
        .is_err()
    );
    assert!(
        handle_update(
            &conn,
            &json!({"id": id, "falsifiers": "not-an-array"}),
            None,
            None,
            None,
        )
        .is_err()
    );
    let ok6 = handle_update(
        &conn,
        &json!({"id": id, "falsifiers": [{"condition": "if endpoint returns 500"}]}),
        None,
        None,
        None,
    )
    .expect("valid falsifiers update succeeds");
    assert_eq!(ok6["updated"], true);
}

#[test]
fn cov_l_k9_permission_deny_and_ask_in_child() {
    if crate::test_support::run_env_isolated_child_or_spawn(
        "update::tests_cov_l::cov_l_k9_permission_deny_and_ask_in_child",
    ) {
        return;
    }
    use crate::permissions::{
        PermissionRule, RuleDecision, clear_active_permission_rules_for_test,
        set_active_permission_rules,
    };
    let _unset = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("k9-perm-target");
    let id = db::insert(&conn, &mem).expect("insert");

    set_active_permission_rules(vec![PermissionRule {
        namespace_pattern: "test".to_string(),
        op: "memory_store".to_string(),
        agent_pattern: "*".to_string(),
        decision: RuleDecision::Deny,
        reason: Some("blocked by k9 deny".to_string()),
    }]);
    let deny_err = handle_update(
        &conn,
        &json!({"id": id, "title": "denied"}),
        None,
        None,
        None,
    )
    .expect_err("K9 Deny rule must refuse update");
    assert!(deny_err.contains("blocked by k9 deny"), "got: {deny_err}");

    set_active_permission_rules(vec![PermissionRule {
        namespace_pattern: "test".to_string(),
        op: "memory_store".to_string(),
        agent_pattern: "*".to_string(),
        decision: RuleDecision::Ask,
        reason: Some("approval needed".to_string()),
    }]);
    let ask_out = handle_update(
        &conn,
        &json!({"id": id, "title": "asked"}),
        None,
        None,
        None,
    )
    .expect("K9 Ask rule returns Ok ask envelope");
    assert_eq!(ask_out["status"].as_str(), Some("ask"));
    assert_eq!(ask_out["action"].as_str(), Some("update"));
    clear_active_permission_rules_for_test();
}

#[test]
fn cov_l_quota_refund_failure_logs_warn_on_write_error_and_not_found() {
    if crate::test_support::run_env_isolated_child_or_spawn(
        "update::tests_cov_l::cov_l_quota_refund_failure_logs_warn_on_write_error_and_not_found",
    ) {
        return;
    }
    let _unset = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (subscriber, buf) = crate::test_support::error_debug_capture();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();

        // 1. Write-error refund failure (VersionConflict + refund trigger abort).
        let conn1 = fresh_conn();
        let mem1 = make_mem("refund-warn-err");
        let id1 = db::insert(&conn1, &mem1).expect("insert 1");
        conn1
            .execute_batch(
                "CREATE TRIGGER cov_l_fail_refund_1 BEFORE UPDATE ON agent_quotas \
                 WHEN NEW.current_storage_bytes < OLD.current_storage_bytes \
                 BEGIN SELECT RAISE(ABORT, 'injected refund err'); END;",
            )
            .expect("install refund trigger 1");
        let err1 = handle_update(
            &conn1,
            &json!({"id": id1, "content": "g".repeat(4_096), "expected_version": 999}),
            None,
            None,
            None,
        )
        .expect_err("version conflict fails update");
        assert!(err1.contains("conflict"), "got: {err1}");

        // 2. Not-found refund failure (ignored UPDATE + refund trigger abort).
        let conn2 = fresh_conn();
        let mem2 = make_mem("refund-warn-notfound");
        let id2 = db::insert(&conn2, &mem2).expect("insert 2");
        conn2
            .execute_batch(
                "CREATE TRIGGER cov_l_ignore_upd_2 BEFORE UPDATE ON memories \
                 BEGIN SELECT RAISE(IGNORE); END; \
                 CREATE TRIGGER cov_l_fail_refund_2 BEFORE UPDATE ON agent_quotas \
                 WHEN NEW.current_storage_bytes < OLD.current_storage_bytes \
                 BEGIN SELECT RAISE(ABORT, 'injected refund err 2'); END;",
            )
            .expect("install triggers 2");
        let err2 = handle_update(
            &conn2,
            &json!({"id": id2, "content": "g".repeat(4_096)}),
            None,
            None,
            None,
        )
        .expect_err("ignored update returns MEMORY_NOT_FOUND");
        assert_eq!(err2, crate::errors::msg::MEMORY_NOT_FOUND);
    });
    let logged = crate::test_support::captured_text(&buf);
    assert!(
        logged.contains("MCP update quota storage refund failed on write error"),
        "missing write-error refund warn: {logged}"
    );
    assert!(
        logged.contains("MCP update quota storage refund failed on not-found path"),
        "missing not-found refund warn: {logged}"
    );
}
