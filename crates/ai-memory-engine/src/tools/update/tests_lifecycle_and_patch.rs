// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Lifecycle transition and `#1974` content-patch tests for `handle_update`.

use super::tests_core::{fresh_conn, make_mem};
use super::*;
use crate::storage as db;

// v0.8.0 Pillar 2 (#1709) — lifecycle transition enforcement on the
// `memory_update` path. A legal advance persists; an illegal one is
// rejected with a typed error; a no-op (same state) succeeds silently.

#[test]
fn lifecycle_legal_open_to_active_to_done_persists() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("lc-legal");
    let id = db::insert(&conn, &mem).expect("insert");
    // Fresh row is `open`.
    let stored = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(stored.lifecycle_state, LifecycleState::Open);
    // open -> active (legal).
    let out = handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "active"}),
        None,
        None,
        None,
    )
    .expect("open->active is legal");
    assert_eq!(out["updated"].as_bool(), Some(true));
    assert_eq!(
        db::get(&conn, &id).unwrap().unwrap().lifecycle_state,
        LifecycleState::Active
    );
    // active -> done (legal).
    handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "done"}),
        None,
        None,
        None,
    )
    .expect("active->done is legal");
    assert_eq!(
        db::get(&conn, &id).unwrap().unwrap().lifecycle_state,
        LifecycleState::Done
    );
}

#[test]
fn lifecycle_illegal_open_to_done_is_rejected() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("lc-skip");
    let id = db::insert(&conn, &mem).expect("insert");
    let err = handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "done"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(
        err.contains("illegal lifecycle transition")
            && err.contains("open")
            && err.contains("done"),
        "open->done must be rejected; got: {err}"
    );
    // Stored state is unchanged.
    assert_eq!(
        db::get(&conn, &id).unwrap().unwrap().lifecycle_state,
        LifecycleState::Open
    );
}

#[test]
fn lifecycle_illegal_terminal_done_to_active_is_rejected() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("lc-terminal");
    let id = db::insert(&conn, &mem).expect("insert");
    // Drive to terminal `done` via the legal path.
    handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "active"}),
        None,
        None,
        None,
    )
    .expect("open->active");
    handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "done"}),
        None,
        None,
        None,
    )
    .expect("active->done");
    // done -> active (illegal: terminals go nowhere).
    let err = handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "active"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(
        err.contains("illegal lifecycle transition"),
        "done->active must be rejected; got: {err}"
    );
}

#[test]
fn lifecycle_unknown_value_is_rejected() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("lc-bogus");
    let id = db::insert(&conn, &mem).expect("insert");
    let err = handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "frobnicated"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(
        err.contains("invalid lifecycle_state"),
        "unknown lifecycle_state must be rejected; got: {err}"
    );
}

#[test]
fn lifecycle_same_state_is_noop_not_error() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("lc-noop");
    let id = db::insert(&conn, &mem).expect("insert");
    // open -> open is a no-op (no self-loop, but also no error).
    let out = handle_update(
        &conn,
        &json!({"id": &id, "lifecycle_state": "open"}),
        None,
        None,
        None,
    )
    .expect("open->open must be a silent no-op");
    assert_eq!(out["updated"].as_bool(), Some(true));
    assert_eq!(
        db::get(&conn, &id).unwrap().unwrap().lifecycle_state,
        LifecycleState::Open
    );
}

// ---- #1974 content patch primitive (append / unique-match replace) ----

fn patch_conn_with(content: &str) -> (rusqlite::Connection, String) {
    let conn = fresh_conn();
    let mut mem = make_mem("patch");
    mem.content = content.to_string();
    let id = db::insert(&conn, &mem).expect("ins");
    (conn, id)
}

#[test]
fn content_append_concatenates_onto_current() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("base");
    let out = handle_update(
        &conn,
        &json!({"id": id, "content_append": " tail"}),
        None,
        None,
        None,
    )
    .expect("append ok");
    assert_eq!(out["memory"]["content"].as_str(), Some("base tail"));
    // Auto-captured version threaded → CAS bumped 1 → 2.
    assert_eq!(out["memory"]["version"].as_i64(), Some(2));
}

#[test]
fn content_append_empty_rejected() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("base");
    let err = handle_update(
        &conn,
        &json!({"id": id, "content_append": ""}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(
        err.contains("content_append must not be empty"),
        "got: {err}"
    );
}

#[test]
fn content_replace_unique_ok() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("alpha beta gamma");
    let out = handle_update(
        &conn,
        &json!({"id": id, "content_replace_from": "beta", "content_replace_to": "BETA"}),
        None,
        None,
        None,
    )
    .expect("replace ok");
    assert_eq!(out["memory"]["content"].as_str(), Some("alpha BETA gamma"));
}

#[test]
fn content_replace_not_found_errors() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("alpha beta");
    let err = handle_update(
        &conn,
        &json!({"id": id, "content_replace_from": "zzz", "content_replace_to": "x"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("not found in current content"), "got: {err}");
    // Fail-closed: no bytes changed.
    let after = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(after.content, "alpha beta");
    assert_eq!(after.version, 1);
}

#[test]
fn content_replace_multiple_errors_no_write() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("x x x");
    let err = handle_update(
        &conn,
        &json!({"id": id, "content_replace_from": "x", "content_replace_to": "y"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("matched 3 times"), "got: {err}");
    // No partial write: the row is unchanged (fail-closed on non-unique).
    let after = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(after.content, "x x x");
    assert_eq!(after.version, 1);
}

#[test]
fn content_and_patch_mutually_exclusive() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("base");
    let err = handle_update(
        &conn,
        &json!({"id": id, "content": "full", "content_append": " tail"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("mutually exclusive"), "got: {err}");
}

#[test]
fn append_plus_replace_is_rejected() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("a b");
    let err = handle_update(
        &conn,
        &json!({
            "id": id,
            "content_append": " tail",
            "content_replace_from": "a",
            "content_replace_to": "z",
        }),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("mutually exclusive"), "got: {err}");
}

#[test]
fn empty_patched_result_rejected() {
    // Replacing the entire content with "" assembles an empty result,
    // which validate_content refuses (proves the RESULT is re-validated,
    // not the fragment).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("solo");
    let err = handle_update(
        &conn,
        &json!({"id": id, "content_replace_from": "solo", "content_replace_to": ""}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("content cannot be empty"), "got: {err}");
    // Fail-closed: the original bytes survive the refused delete-to-empty.
    assert_eq!(db::get(&conn, &id).unwrap().unwrap().content, "solo");
}

#[test]
fn patch_version_fail_close_on_stale_expected() {
    // A caller-supplied expected_version that disagrees with the observed
    // version is refused BEFORE any write (TOCTOU fail-close).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("base"); // version == 1
    let err = handle_update(
        &conn,
        &json!({"id": id, "content_append": " tail", "expected_version": 999}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("conflict"), "got: {err}");
    let after = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(after.content, "base", "no write on version conflict");
}

#[test]
fn patch_matching_expected_version_succeeds() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("base"); // version == 1
    let out = handle_update(
        &conn,
        &json!({"id": id, "content_append": " tail", "expected_version": 1}),
        None,
        None,
        None,
    )
    .expect("matching version ok");
    assert_eq!(out["memory"]["content"].as_str(), Some("base tail"));
}

#[test]
fn patch_preserves_all_non_content_fields() {
    // Data-integrity: a content patch mutates ONLY the durable TEXT; every
    // other field (tags, priority, namespace, confidence, provenance
    // agent_id) is preserved byte-for-byte — identical to what a full
    // `content` replacement does.
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("keep-fields");
    let before = db::get(&conn, &id).unwrap().unwrap();
    let out = handle_update(
        &conn,
        &json!({"id": id, "content_append": " +"}),
        None,
        None,
        None,
    )
    .expect("append ok");
    assert_eq!(out["memory"]["content"].as_str(), Some("keep-fields +"));
    let after = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(after.tags, before.tags);
    assert_eq!(after.priority, before.priority);
    assert_eq!(after.namespace, before.namespace);
    assert!((after.confidence - before.confidence).abs() < f64::EPSILON);
    assert_eq!(after.tier, before.tier);
    assert_eq!(
        after.metadata.get("agent_id"),
        before.metadata.get("agent_id"),
        "immutable provenance agent_id preserved across patch"
    );
}

#[test]
fn patch_leaves_genesis_cid_consistent() {
    // #1825 — the content-id is a GENESIS/immutable content-address that
    // sits ALONGSIDE the UUID; the in-place update path (which the patch
    // threads through) does NOT re-stamp it, so the stored cid stays a
    // stable reference and its cid_genesis pre-image stays consistent (no
    // corruption). This asserts the patch inherits that behaviour exactly.
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("genesis body");
    let cid_before = db::get(&conn, &id).unwrap().unwrap().cid;
    assert!(cid_before.is_some(), "insert stamps a genesis cid");
    handle_update(
        &conn,
        &json!({"id": id, "content_append": " edit"}),
        None,
        None,
        None,
    )
    .expect("append ok");
    let after = db::get(&conn, &id).unwrap().unwrap();
    assert_eq!(after.content, "genesis body edit");
    assert_eq!(
        after.cid, cid_before,
        "genesis cid is stable across an in-place content patch"
    );
}

#[test]
fn patch_snapshots_prior_content_for_undo() {
    // #1727 composition: a content-changing patch archives the prior
    // content under archive_reason='in_place_edit' (because it threads
    // through the SAME update_with_expected_version path), so undo-edit
    // can recover the pre-patch text — the durable prior TEXT is never
    // lost. Verified via the archive snapshot slot (encryption off in
    // tests → content column holds plaintext).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("original");
    handle_update(
        &conn,
        &json!({"id": id, "content_replace_from": "original", "content_replace_to": "revised"}),
        None,
        None,
        None,
    )
    .expect("replace ok");
    assert_eq!(db::get(&conn, &id).unwrap().unwrap().content, "revised");
    // The pre-patch content is retrievable from the in_place_edit snapshot.
    let snapshot_content: Option<String> = conn
        .query_row(
            "SELECT content FROM archived_memories \
             WHERE id = ?1 AND archive_reason = ?2",
            rusqlite::params![id, crate::models::field_names::ARCHIVE_REASON_IN_PLACE_EDIT],
            |r| r.get(0),
        )
        .ok();
    assert_eq!(
        snapshot_content.as_deref(),
        Some("original"),
        "prior TEXT preserved in in_place_edit snapshot for undo"
    );
}

struct FailingEmbedder;

impl crate::embeddings::Embed for FailingEmbedder {
    fn embed(&self, _text: &str) -> anyhow::Result<Vec<f32>> {
        Err(anyhow::anyhow!("synthetic embedder outage"))
    }
}

struct WrongDimEmbedder;

impl crate::embeddings::Embed for WrongDimEmbedder {
    fn embed(&self, _text: &str) -> anyhow::Result<Vec<f32>> {
        Ok(vec![0.1_f32; 3])
    }
}

fn install_write_approve_policy(conn: &rusqlite::Connection, ns: &str, owner: &str) {
    use crate::models::{
        ApproverType, CorePolicy, GovernanceLevel, GovernancePolicy, default_metadata,
    };
    let policy = GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Approve,
            approver: ApproverType::Human,
            ..CorePolicy::default()
        },
        ..Default::default()
    };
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
    let mut standard = make_mem("approve-std");
    standard.namespace = format!("_standards-{ns}");
    standard.title = format!("std-{ns}");
    standard.metadata = metadata;
    let sid = db::insert(conn, &standard).expect("insert standard");
    db::set_namespace_standard(conn, ns, &sid, None).expect("set standard");
}

#[test]
fn content_append_with_stale_expected_version_returns_conflict_json() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, id) = patch_conn_with("v1 body");
    let err = handle_update(
        &conn,
        &json!({
            "id": id,
            "content_append": " +more",
            "expected_version": 999,
        }),
        None,
        None,
        None,
    )
    .expect_err("stale expected_version on content_append must conflict");
    let parsed: serde_json::Value = serde_json::from_str(&err).expect("conflict envelope JSON");
    assert_eq!(parsed["status"], json!("conflict"));
    assert_eq!(parsed["id"], json!(id));
    assert_eq!(parsed["expected_version"], json!(999));
    assert_eq!(parsed["current_version"], json!(1));
}

#[test]
fn conflict_or_string_handles_version_conflict_and_generic_error() {
    let conflict = conflict_or_string(anyhow::Error::new(VersionConflict {
        id: "mem-42".to_string(),
        expected: 2,
        current: 5,
    }));
    let parsed: serde_json::Value = serde_json::from_str(&conflict).expect("valid JSON");
    assert_eq!(parsed["status"], json!("conflict"));
    assert_eq!(parsed["id"], json!("mem-42"));
    assert_eq!(parsed["expected_version"], json!(2));
    assert_eq!(parsed["current_version"], json!(5));

    let generic = conflict_or_string(anyhow::anyhow!("boom"));
    assert!(!generic.is_empty());
    assert!(!generic.contains("\"status\":\"conflict\""));
}

#[test]
fn governance_pending_returns_pending_envelope_on_approve_policy() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let _gate = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    let conn = fresh_conn();
    let ns = "gov-pending-upd";
    install_write_approve_policy(&conn, ns, "ai:alice");
    let mut mem = make_mem("target-pending");
    mem.namespace = ns.to_string();
    mem.metadata = json!({"agent_id": "ai:alice"});
    let id = db::insert(&conn, &mem).expect("insert");
    let out = handle_update(
        &conn,
        &json!({"id": id, "title": "awaiting approval", "agent_id": "ai:bob"}),
        None,
        None,
        None,
    )
    .expect("approve policy should return pending envelope");
    crate::config::clear_permissions_mode_override_for_test();
    assert_eq!(out["status"], json!("pending"));
    assert_eq!(out["action"], json!("update"));
    assert_eq!(out["memory_id"], json!(id));
    assert!(out["pending_id"].as_str().is_some_and(|s| !s.is_empty()));
}

#[test]
fn quota_refusal_and_sql_error_on_content_growth() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("quota-refuse");
    let id = db::insert(&conn, &mem).expect("insert");
    let status =
        crate::storage::quotas_sqlite::get_status(&conn, "ai:owner", "test").expect("quota status");
    conn.execute(
        "UPDATE agent_quotas SET max_storage_bytes = ?1 WHERE agent_id = 'ai:owner'",
        rusqlite::params![status.current_storage_bytes + 16],
    )
    .expect("tighten storage cap");
    let err = handle_update(
        &conn,
        &json!({ "id": id, "content": "x".repeat(4_096) }),
        None,
        None,
        None,
    )
    .expect_err("growth exceeding max_storage_bytes must fail");
    assert!(
        err.to_lowercase().contains("quota") || err.to_lowercase().contains("storage"),
        "expected quota refusal, got: {err}"
    );

    let conn2 = fresh_conn();
    let mem2 = make_mem("quota-sql-err");
    let id2 = db::insert(&conn2, &mem2).expect("insert2");
    conn2
        .execute_batch("DROP TABLE agent_quotas;")
        .expect("drop agent_quotas");
    let err2 = handle_update(
        &conn2,
        &json!({ "id": id2, "content": "y".repeat(4_096) }),
        None,
        None,
        None,
    )
    .expect_err("missing agent_quotas table must fail quota check");
    // #9633 — raw SQL / storage failures are redacted to the fixed client-safe message.
    assert_eq!(
        err2, "internal storage error",
        "expected redacted sql quota failure (#9633), got: {err2}"
    );
}

#[test]
fn content_growth_with_illegal_lifecycle_refunds_quota_charge() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("quota-refund");
    let id = db::insert(&conn, &mem).expect("insert");
    let before = crate::storage::quotas_sqlite::get_status(&conn, "ai:owner", "test")
        .expect("status before")
        .current_storage_bytes;
    let err = handle_update(
        &conn,
        &json!({
            "id": id,
            "content": "z".repeat(4_096),
            "lifecycle_state": "done",
        }),
        None,
        None,
        None,
    )
    .expect_err("open->done must fail and refund growth charge");
    assert!(err.contains("illegal lifecycle transition"), "got: {err}");
    let after = crate::storage::quotas_sqlite::get_status(&conn, "ai:owner", "test")
        .expect("status after")
        .current_storage_bytes;
    assert_eq!(after, before, "failed write must refund quota delta");
}

#[test]
fn reembed_changed_row_covers_missing_failing_write_error_and_success() {
    use crate::embeddings::EmbedStatus;
    use crate::embeddings::test_support::MockEmbedder;
    use crate::hnsw::VectorIndex;

    let conn = fresh_conn();
    let mock = MockEmbedder::new_local().expect("mock embedder");
    let index = VectorIndex::empty();

    let missing_err = reembed_changed_row(&conn, "does-not-exist", Some(&mock), Some(&index))
        .expect_err("missing row must return MEMORY_NOT_FOUND");
    assert_eq!(missing_err, crate::errors::msg::MEMORY_NOT_FOUND);

    let mem = make_mem("reembed-cases");
    let id = db::insert(&conn, &mem).expect("insert");

    let failing = FailingEmbedder;
    let failed_status = reembed_changed_row(&conn, &id, Some(&failing), Some(&index))
        .expect("failing embedder degrades to Failed");
    assert!(
        matches!(failed_status, EmbedStatus::Failed(_)),
        "expected Failed status, got: {failed_status:?}"
    );

    let ok_status =
        reembed_changed_row(&conn, &id, Some(&mock), Some(&index)).expect("mock embedder succeeds");
    assert!(
        matches!(ok_status, EmbedStatus::Indexed),
        "expected Indexed status, got: {ok_status:?}"
    );

    let wrong_dim = WrongDimEmbedder;
    let write_err_status = reembed_changed_row(&conn, &id, Some(&wrong_dim), Some(&index))
        .expect("vector dim mismatch write error degrades to Failed");
    assert!(
        matches!(write_err_status, EmbedStatus::Failed(_)),
        "expected Failed on write error, got: {write_err_status:?}"
    );
}

#[test]
fn update_covers_validation_rejections_metadata_merge_and_unowned_growth() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mut mem = make_mem("validation-target");
    mem.metadata = json!({"agent_id": "ai:orig-owner", "model_attest": "loader_observed"});
    let id = db::insert(&conn, &mem).expect("insert");

    // Invalid tier fails closed.
    let bad_tier = handle_update(
        &conn,
        &json!({"id": id, "tier": "mythic"}),
        None,
        None,
        None,
    )
    .expect_err("invalid tier must fail");
    assert!(!bad_tier.is_empty());

    // Invalid valid_until format fails closed.
    let bad_vu = handle_update(
        &conn,
        &json!({"id": id, "valid_until": "not-a-timestamp"}),
        None,
        None,
        None,
    )
    .expect_err("invalid valid_until must fail");
    assert!(!bad_vu.is_empty());

    // Non-integer expected_version refused before any write (#4061).
    for bad_ev in [json!("1"), json!(true), json!(1.5)] {
        let err = handle_update(
            &conn,
            &json!({"id": id, "content": "x", "expected_version": bad_ev}),
            None,
            None,
            None,
        )
        .expect_err("non-integer expected_version must fail");
        assert!(!err.is_empty());
    }

    // Invalid tags rejected.
    let bad_tags = handle_update(&conn, &json!({"id": id, "tags": [""]}), None, None, None)
        .expect_err("empty tag must fail");
    assert!(!bad_tags.is_empty());

    // Invalid metadata.scope rejected (#2633).
    let bad_scope = handle_update(
        &conn,
        &json!({"id": id, "metadata": {"scope": "bogus-wide"}}),
        None,
        None,
        None,
    )
    .expect_err("invalid scope must fail");
    assert!(!bad_scope.is_empty());

    // Valid metadata update preserves immutable agent_id and downgrades forged loader_observed.
    let ok = handle_update(
        &conn,
        &json!({
            "id": id,
            "metadata": {
                "agent_id": "ai:attacker",
                "model_attest": "loader_observed",
                "note": "updated",
            }
        }),
        None,
        None,
        None,
    )
    .expect("valid metadata update");
    assert_eq!(ok["updated"], true);
    let stored = db::get(&conn, &id).expect("get").expect("row");
    assert_eq!(
        stored.metadata.get("agent_id").and_then(Value::as_str),
        Some("ai:orig-owner")
    );
    assert_eq!(
        stored.metadata.get("note").and_then(Value::as_str),
        Some("updated")
    );

    // Incomplete replace patch (replace_from without replace_to) refused.
    let bad_patch = handle_update(
        &conn,
        &json!({"id": id, "content_replace_from": "foo"}),
        None,
        None,
        None,
    )
    .expect_err("incomplete replace patch must fail");
    assert!(!bad_patch.is_empty());

    // Unowned legacy row skips quota charge cleanly even on content growth.
    let mut unowned = make_mem("legacy-unowned");
    unowned.metadata = json!({});
    let unowned_id = db::insert(&conn, &unowned).expect("insert unowned");
    let grown = handle_update(
        &conn,
        &json!({"id": unowned_id, "content": "much longer unowned content payload"}),
        None,
        None,
        None,
    )
    .expect("unowned growth succeeds");
    assert_eq!(grown["updated"], true);

    // Append-and-archive (`edit_source: "llm"`) with stale expected_version returns conflict JSON.
    let conflict = handle_update(
        &conn,
        &json!({
            "id": id,
            "content": "stale llm rewrite",
            "edit_source": "llm",
            "expected_version": 999,
        }),
        None,
        None,
        None,
    )
    .expect_err("stale llm expected_version must conflict");
    assert!(conflict.contains("\"conflict\""), "{conflict}");

    // Valid tags + valid_until round-trip succeeds.
    let valid_patch = handle_update(
        &conn,
        &json!({
            "id": id,
            "tags": ["alpha", "beta"],
            "valid_until": "2030-01-01T00:00:00Z",
        }),
        None,
        None,
        None,
    )
    .expect("valid tags and valid_until");
    assert_eq!(valid_patch["updated"], true);
}
