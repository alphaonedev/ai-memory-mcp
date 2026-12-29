// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::db;
use crate::models::{Memory, Tier};
use serde_json::json;

mod capabilities_tests;
mod core_ops_tests;
mod namespace_and_family_tests;

/// Insert a memory at the given namespace/title/tier — returns the id.
pub(super) fn chunkc_seed_memory(
    conn: &rusqlite::Connection,
    namespace: &str,
    title: &str,
    tier: Tier,
) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier,
        namespace: namespace.to_string(),
        title: title.to_string(),
        content: format!("body for {title}"),
        tags: vec!["chunkc".to_string()],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        // v0.7.0 #1075 — world-readable scope so chunkc fixtures survive
        // the visibility gate added on memory_replay regardless of
        // which agent_id the caller resolves to in tests.
        // #2633 — was the literal `"public"`, which is NOT a `MemoryScope`
        // and only passed because the pre-#2633 read path treated every
        // unrecognised token as world-readable. `collective` is the real
        // world-readable scope this fixture always meant.
        metadata: json!({"agent_id": "test-agent-chunkc", "scope": "collective"}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    db::insert(conn, &mem).unwrap()
}

pub(super) fn chunkc_seed_family_memory(
    conn: &rusqlite::Connection,
    namespace: &str,
    family: &str,
) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: namespace.to_string(),
        title: format!("{family}-mem"),
        content: format!("seeded for {family}"),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({"family": family, "agent_id": "test-agent-chunkc"}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    db::insert(conn, &mem).unwrap()
}

/// Acquire the gate-mode mutex (and clear any override). All tests in
/// chunk-C that flip the rule set hold this guard for their duration
/// so parallel runs cannot race the atomic.
pub(super) fn chunkc_lock_perms() -> std::sync::MutexGuard<'static, ()> {
    let g = crate::config::lock_permissions_mode_for_test();
    crate::config::clear_permissions_mode_override_for_test();
    crate::permissions::clear_active_permission_rules_for_test();
    g
}

// ─── consolidate.rs — arm (h) baseline reader tests (pinned in root) ──

/// Direct call — `handle_consolidate` with `Some(&MockEmbedder ...)`
/// exercises the embedder-bound branch (lines 121-148 of
/// consolidate.rs) that writes the post-merge embedding. Bypasses
/// the dispatch layer (which would pass `None`).
#[test]
fn chunkc_consolidate_handler_embedder_branch_writes_embedding() {
    use crate::embeddings::Embed;
    use crate::embeddings::test_support::MockEmbedder;
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let id_a = chunkc_seed_memory(&conn, "chunkc-cons-emb", "a", Tier::Mid);
    let id_b = chunkc_seed_memory(&conn, "chunkc-cons-emb", "b", Tier::Mid);
    let embedder = MockEmbedder::new_local().unwrap();
    let res = super::consolidate::handle_consolidate(
        &conn,
        std::path::Path::new(":memory:"),
        &json!({
            "ids": [id_a, id_b],
            "title": "merged-embed",
            "summary": "merged summary text",
            "namespace": "chunkc-cons-emb",
        }),
        None,                          // llm
        Some(&embedder as &dyn Embed), // embedder DI
        None,                          // vector_index
        Some("test-mcp-client"),       // mcp_client
        None,                          // caller (single-operator posture)
    )
    .expect("consolidate handler must succeed");
    let new_id = res["id"].as_str().unwrap();
    // Embedding must have been persisted for the consolidated row.
    let emb = db::get_embedding(&conn, new_id).unwrap();
    assert!(emb.is_some(), "embedder branch must store embedding");
}

/// State — consolidate must reject a missing memory id in the LLM-
/// summarise path. We force the LLM path by omitting `summary` and
/// providing an `OllamaClient` (wiremock-backed). The handler then
/// fetches sources via `db::get`, which returns None for the bogus
/// id, and surfaces "memory not found: <id>".
#[tokio::test(flavor = "multi_thread")]
async fn chunkc_consolidate_llm_path_missing_source_id() {
    use wiremock::matchers::{method, path as wpath};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    // /api/tags responds with a model so OllamaClient::new_with_url
    // passes the is_available probe.
    Mock::given(method("GET"))
        .and(wpath("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [{"name": "test-model"}]
        })))
        .mount(&server)
        .await;
    let uri = server.uri();
    let _outcome: () = tokio::task::spawn_blocking(move || {
        let llm = crate::llm::OllamaClient::new_with_url(&uri, "test-model").unwrap();
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        // Missing source id — handler errors before the LLM call.
        // #3380 — two ids (the shape validator now runs first), one real
        // and one absent, so the miss is still what refuses.
        let id_a = chunkc_seed_memory(&conn, "chunkc-cons-miss", "a", Tier::Mid);
        let res = super::consolidate::handle_consolidate(
            &conn,
            std::path::Path::new(":memory:"),
            &json!({
                "ids": [id_a, "00000000-0000-0000-0000-000000000000"],
                "title": "t",
                "namespace": "chunkc-cons-miss",
            }),
            Some(&llm),
            None,
            None,
            None,
            None,
        );
        let err = res.unwrap_err();
        assert!(err.contains("memory not found"), "got: {err}");
    })
    .await
    .unwrap();
}

/// Happy via the LLM stub — `summary` omitted, `OllamaClient` wired
/// to a wiremock /api/generate that returns a synthetic summary.
/// Exercises lines 41-58 of consolidate.rs (the LLM-summarize path).
#[tokio::test(flavor = "multi_thread")]
async fn chunkc_consolidate_llm_path_synthesises_summary() {
    use wiremock::matchers::{method, path as wpath};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(wpath("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [{"name": "test-model"}]
        })))
        .mount(&server)
        .await;
    // /api/chat returns the synthesised summary in the
    // `message.content` field — Ollama's chat surface that
    // OllamaClient::generate reads.
    Mock::given(method("POST"))
        .and(wpath("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"role": "assistant", "content": "synthesised consolidated summary"}, "done_reason": "stop"
        })))
        .mount(&server)
        .await;
    let uri = server.uri();
    let _outcome: () = tokio::task::spawn_blocking(move || {
        let llm = crate::llm::OllamaClient::new_with_url(&uri, "test-model").unwrap();
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        let id_a = chunkc_seed_memory(&conn, "chunkc-cons-llm", "a", Tier::Mid);
        let id_b = chunkc_seed_memory(&conn, "chunkc-cons-llm", "b", Tier::Mid);
        let res = super::consolidate::handle_consolidate(
            &conn,
            std::path::Path::new(":memory:"),
            &json!({
                "ids": [id_a, id_b],
                "title": "merged-llm",
                // summary intentionally absent → LLM path
                "namespace": "chunkc-cons-llm",
            }),
            Some(&llm),
            None,
            None,
            None,
            None,
        )
        .expect("LLM consolidate must succeed");
        assert!(res["auto_summary"] == json!(true));
        assert!(
            res["summary_preview"]
                .as_str()
                .unwrap()
                .contains("synthesised")
        );
    })
    .await
    .unwrap();
}

// ─── promote — governance Deny / Pending branches ─────────────────────
