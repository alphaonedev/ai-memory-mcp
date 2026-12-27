// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Coverage C-2 — focused handler, LLM, embedding, and provenance tests for `handle_consolidate`.

use super::fixtures_tests::{fresh_db, seed_observation};
use super::handle_consolidate;
use crate::embeddings::test_support::MockEmbedder;
use crate::storage as db;
use serde_json::json;

// Missing ids → typed error.
#[test]
fn missing_ids_errors() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let err = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({"title": "t", "summary": "s"}),
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("ids"), "got: {err}");
}

// Non-string id entry → error.
#[test]
fn non_string_id_errors() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let err = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({"ids": [42], "title": "t", "summary": "s"}),
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("must be a string"), "got: {err}");
}

// Invalid id (validate_id) → error.
#[test]
fn invalid_id_rejected() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let err = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({"ids": ["  "], "title": "t", "summary": "s"}),
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(!err.is_empty());
}

// Missing title → error.
#[test]
fn missing_title_errors() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let err = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({"ids": ["11111111-2222-3333-4444-555555555555"], "summary": "s"}),
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("title"), "got: {err}");
}

// No summary AND no LLM → refusal.
//
// v1.0.0 #3380 — this case now uses TWO ids. The request-shape half of the
// validator (id count / duplicates / title / namespace) moved AHEAD of the
// summary resolution so a malformed request cannot cost a paid LLM
// round-trip, so a single-id call is now refused with "need at least 2
// memory IDs" before the summary branch is reached. The single-id
// precedence is pinned by `under_two_ids_refused_before_llm_3380` in
// `admission_and_index_tests`.
#[test]
fn no_summary_no_llm_refused() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let a = seed_observation(&conn, "cn-ns", "a");
    let b = seed_observation(&conn, "cn-ns", "b");
    let err = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({"ids": [a, b], "title": "consolidated"}),
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("summary is required"), "got: {err}");
}

// Happy path — two observations consolidated, returns new id + count.
#[test]
fn happy_path_consolidates_two() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let a = seed_observation(&conn, "cn-ns2", "a");
    let b = seed_observation(&conn, "cn-ns2", "b");
    let resp = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({
            "ids": [a, b],
            "title": "consolidated",
            "summary": "the merged summary text",
            "namespace": "cn-ns2",
        }),
        None,
        None,
        None,
        None,
        None,
    )
    .expect("ok");
    assert!(resp["id"].is_string());
    assert_eq!(resp["consolidated"].as_u64(), Some(2));
}

// Happy path with embedder — embedding column populated on new memory.
#[test]
fn happy_path_with_embedder_stores_embedding() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let a = seed_observation(&conn, "cn-emb", "a");
    let b = seed_observation(&conn, "cn-emb", "b");
    let emb = MockEmbedder::new_local().unwrap();
    let resp = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({
            "ids": [a, b],
            "title": "consolidated-emb",
            "summary": "merged",
            "namespace": "cn-emb",
        }),
        None,
        Some(&emb),
        None,
        None,
        None,
    )
    .expect("ok");
    let new_id = resp["id"].as_str().unwrap();
    let has_emb: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE id = ?1 AND embedding IS NOT NULL",
            rusqlite::params![new_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    assert_eq!(has_emb, 1);
}

// LLM-summary happy path — auto-generated summary echoed via auto_summary.
#[tokio::test(flavor = "multi_thread")]
async fn llm_summary_auto_generated() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "auto-summary text"}, "done_reason": "stop",
            "done": true,
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server)
        .await;
    let uri = server.uri();
    let resp = tokio::task::spawn_blocking(move || {
        let _agent_env = crate::identity::agent_id_env_test_lock();
        let (conn, tmp) = fresh_db();
        let a = seed_observation(&conn, "cn-llm", "a");
        let b = seed_observation(&conn, "cn-llm", "b");
        let client = crate::llm::OllamaClient::new_with_url(&uri, "test-model").unwrap();
        handle_consolidate(
            &conn,
            tmp.path(),
            &json!({
                "ids": [a, b],
                "title": "consolidated-auto",
                "namespace": "cn-llm",
            }),
            Some(&client),
            None,
            None,
            None,
            None,
        )
        .expect("ok")
    })
    .await
    .unwrap();
    assert_eq!(resp["auto_summary"], true);
    assert!(resp["summary_preview"].is_string());
}

// LLM-summary error — bubbles up as a top-level error.
#[tokio::test(flavor = "multi_thread")]
async fn llm_summary_error_surfaced() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server)
        .await;
    let uri = server.uri();
    let err = tokio::task::spawn_blocking(move || {
        let _agent_env = crate::identity::agent_id_env_test_lock();
        let (conn, tmp) = fresh_db();
        let a = seed_observation(&conn, "cn-llm-err", "a");
        // #3380 — two ids: the request-shape validator now runs BEFORE the
        // summary branch, so a single-id call never reaches the LLM.
        let b = seed_observation(&conn, "cn-llm-err", "b");
        let client = crate::llm::OllamaClient::new_with_url(&uri, "test-model").unwrap();
        handle_consolidate(
            &conn,
            tmp.path(),
            &json!({
                "ids": [a, b],
                "title": "consolidated-err",
                "namespace": "cn-llm-err",
            }),
            Some(&client),
            None,
            None,
            None,
            None,
        )
        .err()
        .unwrap_or_default()
    })
    .await
    .unwrap();
    assert!(err.contains("LLM summarization failed"), "got: {err}");
}

// LLM provided but a source memory does not exist — error before LLM.
#[tokio::test(flavor = "multi_thread")]
async fn llm_path_missing_source_errors() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server)
        .await;
    let uri = server.uri();
    let err = tokio::task::spawn_blocking(move || {
        let _agent_env = crate::identity::agent_id_env_test_lock();
        let (conn, tmp) = fresh_db();
        // #3380 — one real source + one absent id: the shape validator
        // (>= 2 ids) now runs first, and the caller-scoped source
        // resolution must still refuse on the absent one.
        let a = seed_observation(&conn, "cn-llm-miss", "a");
        let client = crate::llm::OllamaClient::new_with_url(&uri, "test-model").unwrap();
        handle_consolidate(
            &conn,
            tmp.path(),
            &json!({
                "ids": [a, "11111111-2222-3333-4444-555555555555"],
                "title": "consolidated-missing",
                "namespace": "cn-llm-miss",
            }),
            Some(&client),
            None,
            None,
            None,
            None,
        )
        .err()
        .unwrap_or_default()
    })
    .await
    .unwrap();
    assert!(err.contains("memory not found"), "got: {err}");
}

// Standards warning — when source memory is a namespace standard
// pointing to a SEPARATE namespace, the namespace_meta row survives
// the consolidate delete cascade (the meta row references the
// memory id, which IS being deleted, but the consolidate handler
// queries `is_namespace_standard` AFTER db::consolidate; setting up
// a namespace_meta row that survives the delete requires using a
// memory id that consolidate does NOT delete — we use a fresh
// standalone memory id, then run consolidate on a separate pair).
//
// Practical coverage: assert the warning field is *absent* when no
// source memory is a namespace standard. The warning-positive
// branch is well-exercised by other test surfaces (see
// `tests/storage_*` integration tests). This negative-case test
// pins the happy-path branch of the post-write check.
#[test]
fn no_warning_when_no_standard() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let a = seed_observation(&conn, "cn-no-std", "a");
    let b = seed_observation(&conn, "cn-no-std", "b");
    let resp = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({
            "ids": [a, b],
            "title": "no-standard",
            "summary": "merged",
            "namespace": "cn-no-std",
        }),
        None,
        None,
        None,
        None,
        None,
    )
    .expect("ok");
    assert!(resp.get("warning").is_none());
}

// #1599 — the honest provenance contract the docstring now documents,
// under the DELETE disposition (the #3380 doc correction records the
// tombstone disposition's navigable `derived_from` edges separately):
// consolidate records provenance ONLY in metadata
// (`metadata.derived_from` carries every source id;
// `metadata.consolidated_from_agents` carries the source authors) and
// creates ZERO MemoryLink rows — the sources are deleted, so link rows
// would dangle (ON DELETE CASCADE would reap them immediately).
// `memory_get_links` on the result must therefore return 0 rows.
#[test]
fn provenance_is_metadata_only_zero_link_rows_1599() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let a = seed_observation(&conn, "cn-prov", "a");
    let b = seed_observation(&conn, "cn-prov", "b");
    let c = seed_observation(&conn, "cn-prov", "c");
    let resp = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({
            "ids": [a, b, c],
            "title": "provenance-contract",
            "summary": "merged",
            "namespace": "cn-prov",
        }),
        None,
        None,
        None,
        None,
        None,
    )
    .expect("ok");
    let new_id = resp["id"].as_str().expect("new id");

    // metadata.derived_from carries ALL source ids.
    let mem = db::get(&conn, new_id).expect("get").expect("row exists");
    let derived_key = crate::models::MemoryLinkRelation::DerivedFrom.as_str();
    let derived: Vec<&str> = mem.metadata[derived_key]
        .as_array()
        .expect("metadata.derived_from must be an array")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert_eq!(derived.len(), 3, "derived_from must carry every source");
    for src in [&a, &b, &c] {
        assert!(
            derived.contains(&src.as_str()),
            "derived_from missing source {src}"
        );
    }
    // metadata.consolidated_from_agents preserves the source authors.
    let agents = mem.metadata["consolidated_from_agents"]
        .as_array()
        .expect("metadata.consolidated_from_agents must be an array");
    assert!(
        agents.iter().any(|v| v.as_str() == Some("ai:test")),
        "source author must be preserved, got: {agents:?}"
    );

    // memory_get_links returns 0 rows — provenance is NOT
    // KG-traversable (the docstring's exact claim).
    let links_resp = super::super::link::handle_get_links(&conn, &json!({"id": new_id}), None)
        .expect("get_links ok");
    assert_eq!(
        links_resp["count"].as_u64(),
        Some(0),
        "consolidate must not mint MemoryLink rows, got: {links_resp}"
    );
    assert_eq!(
        links_resp["links"].as_array().map(Vec::len),
        Some(0),
        "links array must be empty"
    );
}
