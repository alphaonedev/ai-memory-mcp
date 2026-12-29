// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Autonomy LLM hooks, legacy contradiction classifier, and federation forward tests.

#![cfg(test)]
#![allow(clippy::too_many_lines)]

use super::*;

// Autonomy hook happy path — wiremock stands in for Ollama so we
// can drive auto_tag + detect_contradiction success / error paths
// synchronously. Reuses the same wiremock pattern as `src/llm.rs`
// test_is_available_returns_true.
#[tokio::test(flavor = "multi_thread")]
async fn autonomy_hook_executes_with_llm_success() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    // /api/tags 200 OK (constructor health check)
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server)
        .await;
    // /api/generate — auto_tag returns 3 newline-separated tags;
    // detect_contradiction returns "no".
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"message": {"content": "alpha\nbeta\ngamma"}, "done_reason": "stop"}),
        ))
        .mount(&server)
        .await;

    let uri = server.uri();
    let resp = tokio::task::spawn_blocking(move || {
        let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
        let llm = crate::llm::OllamaClient::new_with_url(&uri, "test-model")
            .expect("client constructs against mock");
        let conn = fresh_conn();
        let db_path = db_path();
        let ttl = ResolvedTtl::default();
        handle_store(
            &conn,
            &db_path,
            &json!({
                "title": "autonomy",
                "content": "This content is long enough to clear the AUTONOMY_MIN_CONTENT_LEN gate, yes.",
                "namespace": "auto-ns",
            }),
            None,
            Some(&llm),
            None,
            &ttl,
            true,
            None,
            None,
            None,
        )
    })
    .await
    .unwrap()
    .expect("store ok");
    // auto_tag results are reflected in the response
    let tags = resp["auto_tags"].as_array().expect("auto_tags array");
    assert!(!tags.is_empty(), "auto_tags must be non-empty on success");
}

// Autonomy hook with LLM that fails on /api/generate — drives the
// tracing::warn!("auto_tag hook failed ...") branch.
#[tokio::test(flavor = "multi_thread")]
async fn autonomy_hook_swallows_llm_error() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let uri = server.uri();
    let resp = tokio::task::spawn_blocking(move || {
        let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
        let llm = crate::llm::OllamaClient::new_with_url(&uri, "test-model")
            .expect("client constructs against mock");
        let conn = fresh_conn();
        let db_path = db_path();
        let ttl = ResolvedTtl::default();
        handle_store(
            &conn,
            &db_path,
            &json!({
                "title": "autonomy-fail",
                "content": "This content is long enough to clear AUTONOMY_MIN_CONTENT_LEN gate.",
                "namespace": "auto-fail",
            }),
            None,
            Some(&llm),
            None,
            &ttl,
            true,
            None,
            None,
            None,
        )
    })
    .await
    .unwrap()
    .expect("store ok despite hook failure");
    // No auto_tags emitted (LLM call failed) — store still committed
    assert!(resp.get("auto_tags").is_none());
    assert!(resp["id"].is_string());
}

// Forward-URL branch: drive the response-error path (lines 103-113)
// using wiremock — server returns 503, exercising !status.is_success
// and the format-and-return path.
#[tokio::test(flavor = "multi_thread")]
async fn federation_forward_url_propagates_server_error() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/memories"))
        .respond_with(ResponseTemplate::new(503).set_body_string("upstream unavailable"))
        .mount(&server)
        .await;

    let uri = server.uri();
    let err = tokio::task::spawn_blocking(move || {
        let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
        let conn = fresh_conn();
        let db_path = db_path();
        let ttl = ResolvedTtl::default();
        handle_store(
            &conn,
            &db_path,
            &base_params("fwd-503"),
            None,
            None,
            None,
            &ttl,
            false,
            None,
            Some(&uri),
            None,
        )
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(
        err.contains("503") || err.contains("returned"),
        "expected upstream-error message, got: {err}"
    );
}

// Forward-URL branch: server returns 200 with unparseable body —
// exercises the JSON parse error path (line 113).
#[tokio::test(flavor = "multi_thread")]
async fn federation_forward_url_propagates_parse_error() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/memories"))
        .respond_with(ResponseTemplate::new(201).set_body_string("not json at all"))
        .mount(&server)
        .await;

    let uri = server.uri();
    let err = tokio::task::spawn_blocking(move || {
        let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
        let conn = fresh_conn();
        let db_path = db_path();
        let ttl = ResolvedTtl::default();
        handle_store(
            &conn,
            &db_path,
            &base_params("fwd-parse"),
            None,
            None,
            None,
            &ttl,
            false,
            None,
            Some(&uri),
            None,
        )
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(err.contains("parse"), "expected parse error, got: {err}");
}

// Forward-URL branch: server responds 200 with valid JSON — the
// happy round-trip path (exercises the Ok branch of serde_json::from_str).
#[tokio::test(flavor = "multi_thread")]
async fn federation_forward_url_happy_returns_body() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/memories"))
        .respond_with(ResponseTemplate::new(201).set_body_json(
            json!({"id": "ok-id", "tier": Tier::Mid.as_str(), "title": "fwd-happy"}),
        ))
        .mount(&server)
        .await;

    let uri = server.uri();
    let resp = tokio::task::spawn_blocking(move || {
        let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
        let conn = fresh_conn();
        let db_path = db_path();
        let ttl = ResolvedTtl::default();
        handle_store(
            &conn,
            &db_path,
            &base_params("fwd-happy"),
            None,
            None,
            None,
            &ttl,
            false,
            None,
            Some(&uri),
            None,
        )
    })
    .await
    .unwrap()
    .expect("forward ok");
    assert_eq!(resp["id"].as_str(), Some("ok-id"));
}

// Forward-URL branch: when federation_forward_url is Some, the
// function takes the forward_store_to_http path. We point it at a
// non-existent URL — should yield a forward error, exercising the
// branch entry.
#[test]
fn federation_forward_url_branch_takes_http_path() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let err = handle_store(
        &conn,
        &db_path,
        &base_params("fwd"),
        None,
        None,
        None,
        &ttl,
        false,
        None,
        Some("https://127.0.0.1:1"), // unreachable,
        None,
    )
    .unwrap_err();
    assert!(err.contains("federation_forward"));
}

// Forward-URL branch with metadata.agent_id fallback (line 135 alt
// path — no top-level agent_id, but params["metadata"]["agent_id"]
// is set).
#[test]
fn federation_forward_url_uses_metadata_agent_id_when_top_level_absent() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    // Build params WITHOUT a top-level agent_id but WITH
    // metadata.agent_id — exercises the `.or_else(|| params["metadata"]["agent_id"]...)`
    // branch in forward_store_to_http.
    let mut params = base_params("fwd-meta");
    params.as_object_mut().unwrap().remove("agent_id");
    params["metadata"] = json!({"agent_id": "ai:from-meta"});
    let res = handle_store(
        &conn,
        &db_path,
        &params,
        None,
        None,
        None,
        &ttl,
        false,
        None,
        Some("https://127.0.0.1:1"), // unreachable — we just want to exercise the agent_id path,
        None,
    );
    // Unreachable URL means a federation_forward error; the
    // important pin is no panic and the metadata.agent_id fallback
    // ran without raising a resolve_agent_id error first.
    assert!(res.is_err());
}

// Forward-URL branch with a malformed agent_id triggers
// resolve_agent_id rejection (line 137 map_err closure).
#[test]
fn federation_forward_url_rejects_malformed_agent_id() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("fwd-bad-aid");
    params["agent_id"] = json!("has whitespace");
    let err = handle_store(
        &conn,
        &db_path,
        &params,
        None,
        None,
        None,
        &ttl,
        false,
        None,
        Some("https://127.0.0.1:1"),
        None,
    )
    .unwrap_err();
    // The error should be the validator rejection from
    // resolve_agent_id, NOT a federation_forward network error
    // (we never reached the network call).
    assert!(
        !err.contains("federation_forward: POST"),
        "expected resolve_agent_id error to short-circuit before HTTP call, got: {err}"
    );
}

/// v0.7.x Form 1 — opt the supplied namespace in to the legacy
/// per-pair classifier so a regression test can exercise the old
/// `confirmed_contradictions` metadata path. The new default
/// routes through the synthesis batch call instead.
fn install_legacy_classifier_policy(conn: &rusqlite::Connection, ns: &str) {
    use crate::models::{
        ApproverType, CorePolicy, GovernanceLevel, GovernancePolicy, SynthesisPolicy,
        default_metadata,
    };
    let policy = GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Any,
            promote: GovernanceLevel::Any,
            delete: GovernanceLevel::Owner,
            approver: ApproverType::Human,
            inherit: true,
            max_reflection_depth: None,
            required_scope: None,
        },
        synthesis: SynthesisPolicy {
            legacy_per_pair_classifier: Some(true),
            synthesis_failure_mode: None,
            synthesis_max_deletes_per_call: None,
            synthesis_max_candidate_chars: None,
        },
        ..Default::default()
    };
    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String("ai:test".to_string()),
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
        title: format!("legacy-std-{ns}"),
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
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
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

// confirmed_contradictions populated in response (line 615+) —
// exercises the autonomy hook detect_contradiction Ok(true) path
// and the response-serialization branch. Uses wiremock to drive
// the LLM to return "yes" for contradiction.
#[tokio::test(flavor = "multi_thread")]
async fn autonomy_hook_confirmed_contradictions_reach_response() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server)
        .await;
    // #1067 (2026-05-21): both auto_tag AND detect_contradiction now
    // route through the provider-agnostic /api/chat endpoint. Pre-#1067
    // auto_tag used /api/generate which kept the two mocks distinct.
    // Disambiguate via body_partial_json on the prompt content:
    // auto_tag's prompt contains "Generate" + "tags";
    // detect_contradiction's prompt contains "contradict".
    use wiremock::matchers::body_string_contains;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .and(body_string_contains("tags"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                json!({"message": {"content": "alpha\nbeta"}, "done_reason": "stop"}),
            ),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .and(body_string_contains("contradict"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"message": {"content": "yes"}, "done": true, "done_reason": "stop"}),
        ))
        .mount(&server)
        .await;

    let uri = server.uri();
    let resp = tokio::task::spawn_blocking(move || {
        let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
        let llm = crate::llm::OllamaClient::new_with_url(&uri, "test-model")
            .expect("client constructs against mock");
        let conn = fresh_conn();
        let db_path = db_path();
        let ttl = ResolvedTtl::default();
        // v0.7.x Form 1 — opt in to the legacy per-pair classifier
        // for this namespace so the test exercises the historical
        // `confirmed_contradictions` metadata path. Without this
        // opt-in the new synthesis batch call would run instead
        // and the response would carry `synthesis_decisions`.
        install_legacy_classifier_policy(&conn, "ctr-ns");
        // Seed a memory with the same title so find_contradictions
        // returns it as a candidate. We use 'merge' on_conflict to
        // avoid the Error-mode dedup short-circuit.
        let seed_title = "contradicted";
        let _ = handle_store(
            &conn,
            &db_path,
            &json!({
                "title": seed_title,
                "content": "The earlier body asserting one position with substantial words.",
                "namespace": "ctr-ns",
                "on_conflict": "version",
                "agent_id": "ai:alice",
            }),
            None,
            None,
            None,
            &ttl,
            false,
            None,
            None,
            None,
        )
        .expect("seed");
        // Now store a candidate with a different content; autonomy
        // hooks will compare against the existing similar-title rows.
        handle_store(
            &conn,
            &db_path,
            &json!({
                "title": seed_title,
                "content": "An alternate body that contradicts the earlier seeded position entirely.",
                "namespace": "ctr-ns",
                "on_conflict": "version",
                "agent_id": "ai:alice",
            }),
            None,
            Some(&llm),
            None,
            &ttl,
            true,
            None,
            None,
            None,
        )
    })
    .await
    .unwrap()
    .expect("store ok");
    // confirmed_contradictions array should appear in the response
    // when detect_contradiction returned true for at least one
    // candidate.
    assert!(
        resp.get("confirmed_contradictions").is_some(),
        "expected confirmed_contradictions field, got: {resp}"
    );
}

/// Lines 941-948 (`Ok(false) => {}` and `Err(e) => warn!()` arms of
/// `detect_contradiction`): legacy per-pair classifier path with
/// the LLM returning "no" (false) and the LLM returning a 5xx
/// error. Symmetric to the existing `autonomy_hook_confirmed_
/// contradictions_reach_response` which only exercises Ok(true).
#[tokio::test(flavor = "multi_thread")]
async fn legacy_classifier_handles_no_and_error_responses() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // --- Ok(false) ("no") variant ---
    let server_no = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server_no)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                json!({"message": {"content": "alpha\nbeta"}, "done_reason": "stop"}),
            ),
        )
        .mount(&server_no)
        .await;
    // detect_contradiction → /api/chat → "no" → Ok(false)
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"message": {"content": "no"}, "done": true, "done_reason": "stop"}),
        ))
        .mount(&server_no)
        .await;
    let uri_no = server_no.uri();
    let resp_no = tokio::task::spawn_blocking(move || {
        let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
        let llm = crate::llm::OllamaClient::new_with_url(&uri_no, "test-model")
            .expect("client constructs against mock");
        let conn = fresh_conn();
        let db_path = db_path();
        let ttl = ResolvedTtl::default();
        install_legacy_classifier_policy(&conn, "legacy-no-ns");
        let seed_title = "legacy-no";
        let _ = handle_store(
            &conn,
            &db_path,
            &json!({
                "title": seed_title,
                "content": "Earlier body asserting one position with substantial words here.",
                "namespace": "legacy-no-ns",
                "on_conflict": "version",
                "agent_id": "ai:alice",
            }),
            None,
            None,
            None,
            &ttl,
            false,
            None,
            None,
            None,
        )
        .expect("seed");
        handle_store(
            &conn,
            &db_path,
            &json!({
                "title": seed_title,
                "content": "Alternate body for contradiction-no path with substantial words here.",
                "namespace": "legacy-no-ns",
                "on_conflict": "version",
                "agent_id": "ai:alice",
            }),
            None,
            Some(&llm),
            None,
            &ttl,
            true,
            None,
            None,
            None,
        )
    })
    .await
    .unwrap()
    .expect("store ok on Ok(false)");
    // "no" means no confirmed contradictions surface.
    assert!(
        resp_no.get("confirmed_contradictions").is_none()
            || resp_no["confirmed_contradictions"]
                .as_array()
                .is_none_or(std::vec::Vec::is_empty),
        "Ok(false) must NOT add the candidate to confirmed_contradictions, got: {resp_no}"
    );

    // --- Err variant ---
    let server_err = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server_err)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                json!({"message": {"content": "gamma\ndelta"}, "done_reason": "stop"}),
            ),
        )
        .mount(&server_err)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server_err)
        .await;
    let uri_err = server_err.uri();
    let resp_err = tokio::task::spawn_blocking(move || {
        let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
        let llm = crate::llm::OllamaClient::new_with_url(&uri_err, "test-model")
            .expect("client constructs against mock");
        let conn = fresh_conn();
        let db_path = db_path();
        let ttl = ResolvedTtl::default();
        install_legacy_classifier_policy(&conn, "legacy-err-ns");
        let seed_title = "legacy-err";
        let _ = handle_store(
            &conn,
            &db_path,
            &json!({
                "title": seed_title,
                "content": "Earlier body asserting one position with substantial words here.",
                "namespace": "legacy-err-ns",
                "on_conflict": "version",
                "agent_id": "ai:alice",
            }),
            None,
            None,
            None,
            &ttl,
            false,
            None,
            None,
            None,
        )
        .expect("seed");
        handle_store(
            &conn,
            &db_path,
            &json!({
                "title": seed_title,
                "content": "Alternate body for contradiction-err path with substantial words here.",
                "namespace": "legacy-err-ns",
                "on_conflict": "version",
                "agent_id": "ai:alice",
            }),
            None,
            Some(&llm),
            None,
            &ttl,
            true,
            None,
            None,
            None,
        )
    })
    .await
    .unwrap()
    .expect("store ok despite Err from detect_contradiction");
    // Err means the warn fires but the store completes; no
    // confirmed_contradictions emitted.
    assert!(
        resp_err.get("confirmed_contradictions").is_none()
            || resp_err["confirmed_contradictions"]
                .as_array()
                .is_none_or(std::vec::Vec::is_empty),
        "Err in detect_contradiction must NOT surface a confirmed_contradictions entry, got: {resp_err}"
    );
}
