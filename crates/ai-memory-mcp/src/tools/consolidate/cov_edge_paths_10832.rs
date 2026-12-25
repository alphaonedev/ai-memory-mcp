// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Targeted coverage for uncovered error, warning, and session-signer paths in
//! `tools/consolidate.rs`.

use super::fixtures_tests::{fresh_db, seed_observation};
use super::handle_consolidate;
use crate::embeddings::Embed;
use crate::embeddings::test_support::MockEmbedder;
use crate::identity::{keypair, session_signer};
use crate::storage as db;
use serde_json::json;

const TEST_SUMMARY: &str = "merged summary text";
const SEAL_TEST_AGENT: &str = "ai:cons-seal-10832";
const SEAL_TEST_NS: &str = "cn-seal-10832";

struct FailingEmbedder;

impl Embed for FailingEmbedder {
    fn embed(&self, _text: &str) -> anyhow::Result<Vec<f32>> {
        Err(anyhow::anyhow!("injected embedder failure"))
    }
}

fn with_sink_tracing<T>(f: impl FnOnce() -> T) -> T {
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::sink)
        .finish();
    tracing::subscriber::with_default(subscriber, f)
}

#[test]
fn resolve_sources_surfaces_db_get_error_10832() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    conn.execute_batch("DROP TABLE memories;")
        .expect("drop memories to force db::get error");
    let err = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({
            "ids": [
                "11111111-2222-3333-4444-555555555555",
                "66666666-7777-8888-9999-aaaaaaaaaaaa"
            ],
            "title": "broken-db",
            "summary": TEST_SUMMARY,
            "namespace": "cn-err-get",
        }),
        None,
        None,
        None,
        None,
        None,
    )
    .expect_err("missing memories table must error in resolve_consolidate_sources");
    assert!(!err.is_empty());
}

#[test]
fn empty_summary_rejected_by_validate_consolidate_10832() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let ns = "cn-empty-sum";
    let a = seed_observation(&conn, ns, "src-a");
    let b = seed_observation(&conn, ns, "src-b");
    let err = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({
            "ids": [a, b],
            "title": "empty-summary",
            "summary": "",
            "namespace": ns,
        }),
        None,
        None,
        None,
        None,
        None,
    )
    .expect_err("empty summary must fail validate_consolidate");
    assert!(
        err.to_lowercase().contains("summary") || !err.is_empty(),
        "unexpected error: {err}"
    );
}

#[test]
fn invalid_agent_id_rejected_at_governance_subject_10832() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let ns = "cn-bad-agent";
    let a = seed_observation(&conn, ns, "src-a");
    let b = seed_observation(&conn, ns, "src-b");
    let err = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({
            "ids": [a, b],
            "title": "bad-agent",
            "summary": TEST_SUMMARY,
            "namespace": ns,
            "agent_id": "invalid\nagent\tid",
        }),
        None,
        None,
        None,
        None,
        None,
    )
    .expect_err("control characters in agent_id must be refused");
    assert!(!err.is_empty());
}

#[test]
fn storage_failure_with_quota_refund_failure_logs_and_errors_10832() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let ns = "cn-refund-fail";
    let a = seed_observation(&conn, ns, "src-a");
    let b = seed_observation(&conn, ns, "src-b");
    conn.execute_batch(
        "CREATE TEMP TRIGGER fail_consolidate_ins_10832 \
         BEFORE INSERT ON memories \
         WHEN NEW.title = 'refund-fail-title' \
         BEGIN SELECT RAISE(ABORT, 'injected consolidate insert failure'); END; \
         CREATE TEMP TRIGGER fail_quota_refund_10832 \
         BEFORE UPDATE ON agent_quotas \
         WHEN NEW.memories_count < OLD.memories_count \
         BEGIN SELECT RAISE(ABORT, 'injected quota refund failure'); END;",
    )
    .expect("install triggers");

    let err = with_sink_tracing(|| {
        handle_consolidate(
            &conn,
            tmp.path(),
            &json!({
                "ids": [a, b],
                "title": "refund-fail-title",
                "summary": TEST_SUMMARY,
                "namespace": ns,
                "agent_id": "ai:refund-fail-agent",
            }),
            None,
            None,
            None,
            None,
            None,
        )
    })
    .expect_err("injected consolidate failure must return Err even if refund also fails");
    assert!(!err.is_empty());
}

#[test]
fn embedding_store_and_generate_failures_warn_and_succeed_10832() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();

    // Case 1: embed() succeeds, db::set_embedding() fails -> warning logged, Ok returned.
    let ns_store = "cn-emb-store-fail";
    let a1 = seed_observation(&conn, ns_store, "a1");
    let b1 = seed_observation(&conn, ns_store, "b1");
    conn.execute_batch(
        "CREATE TEMP TRIGGER fail_emb_update_10832 \
         BEFORE UPDATE OF embedding ON memories \
         BEGIN SELECT RAISE(ABORT, 'injected embedding write failure'); END;",
    )
    .expect("install embedding trigger");
    let mock_emb = MockEmbedder::new_local().expect("mock embedder");
    let resp1 = with_sink_tracing(|| {
        handle_consolidate(
            &conn,
            tmp.path(),
            &json!({
                "ids": [a1, b1],
                "title": "emb-store-fail",
                "summary": TEST_SUMMARY,
                "namespace": ns_store,
            }),
            None,
            Some(&mock_emb as &dyn Embed),
            None,
            None,
            None,
        )
    })
    .expect("embedding storage failure must not fail consolidation");
    assert!(resp1["id"].is_string());

    // Case 2: embed() fails -> warning logged, Ok returned.
    let ns_gen = "cn-emb-gen-fail";
    let a2 = seed_observation(&conn, ns_gen, "a2");
    let b2 = seed_observation(&conn, ns_gen, "b2");
    let failing = FailingEmbedder;
    let resp2 = with_sink_tracing(|| {
        handle_consolidate(
            &conn,
            tmp.path(),
            &json!({
                "ids": [a2, b2],
                "title": "emb-gen-fail",
                "summary": TEST_SUMMARY,
                "namespace": ns_gen,
            }),
            None,
            Some(&failing as &dyn Embed),
            None,
            None,
            None,
        )
    })
    .expect("embedding generation failure must not fail consolidation");
    assert!(resp2["id"].is_string());
}

#[test]
fn consolidating_namespace_standard_emits_warning_10832() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let dag = crate::test_support::LineageDagIsolation::new();
    dag.set_lineage_dag(true);
    dag.set_consolidate_tombstone_sources(true);

    let (conn, tmp) = fresh_db();
    let ns = "cn-std-warn";
    let a = seed_observation(&conn, ns, "std-source-a");
    let b = seed_observation(&conn, ns, "std-source-b");
    db::set_namespace_standard(&conn, ns, &a, None).expect("set namespace standard");

    let resp = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({
            "ids": [a.clone(), b],
            "title": "merged-with-standard",
            "summary": TEST_SUMMARY,
            "namespace": ns,
        }),
        None,
        None,
        None,
        None,
        None,
    )
    .expect("consolidation including a namespace standard must succeed with warning");
    let warning = resp["warning"]
        .as_str()
        .expect("warning must be populated when a source was a namespace standard");
    assert!(warning.contains(&a), "warning must name source id");
    let new_id = resp["id"].as_str().expect("new id");
    assert!(warning.contains(new_id), "warning must name new id");
}

#[test]
fn revoked_bound_session_key_returns_seal_refusal_prefix_10832() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    if crate::config::run_env_isolated_child_or_spawn(
        "consolidate::cov_edge_paths_10832::revoked_bound_session_key_returns_seal_refusal_prefix_10832",
    ) {
        return;
    }

    let kp = keypair::generate(SEAL_TEST_AGENT).expect("generate keypair");
    let anchor_dir = keypair::resolved_default_key_dir_path().expect("child key dir");
    keypair::save(&kp, &anchor_dir).expect("save anchor keypair");

    let (boot_conn, tmp) = fresh_db();
    db::register_agent(&boot_conn, SEAL_TEST_AGENT, "nhi", &[]).expect("register agent");
    db::bind_agent_pubkey_with_keypair(&boot_conn, SEAL_TEST_AGENT, &kp).expect("bind pubkey");
    drop(boot_conn);

    assert_eq!(
        session_signer::install_for_lib_test(SEAL_TEST_AGENT, kp),
        SEAL_TEST_AGENT
    );
    let conn = db::open(tmp.path()).expect("open armed db");
    let a = seed_observation(&conn, SEAL_TEST_NS, "sealed-a");
    let b = seed_observation(&conn, SEAL_TEST_NS, "sealed-b");

    // Revoke the agent's bound pubkey out-of-band so the quota commit hook
    // fails closed with REFUSE_KEY_MISMATCH.
    let admin = crate::storage::connection::open_unarmed_for_test(tmp.path());
    db::revoke_agent_pubkey(&admin, SEAL_TEST_AGENT).expect("revoke bound key out-of-band");
    drop(admin);

    let err = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({
            "ids": [a, b],
            "title": "revoked-consolidate",
            "summary": TEST_SUMMARY,
            "namespace": SEAL_TEST_NS,
            "agent_id": SEAL_TEST_AGENT,
        }),
        None,
        None,
        None,
        None,
        None,
    )
    .expect_err("revoked bound session key must refuse consolidation");
    assert!(
        err.starts_with(session_signer::SEAL_REFUSAL_PREFIX),
        "expected SEAL_REFUSAL_PREFIX, got: {err}"
    );
}
