// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(unused_imports, clippy::too_many_lines)]

use super::harness::*;
use crate::config::ResolvedTtl;
use crate::db;
use crate::handlers::*;
use crate::models::{Memory, Tier};
use crate::profile::Family;
use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get as axum_get, post as axum_post};
use chrono::{Duration, Utc};
use serde_json::json;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt;
use uuid::Uuid;

#[tokio::test]
async fn http_expand_query_route_returns_503_when_no_llm_l6() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/expand_query", axum_post(expand_query_handler))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"query": "team velocity"});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/expand_query")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"], "LLM not configured");
}

// ------------------------------------------------------------------
// v0.7.0 L7 — consolidate no longer 422's on absent `summary`
// ------------------------------------------------------------------
//
// Before L7, `ConsolidateBody.summary` was `String` (required), so
// axum's `Json<T>` extractor rejected S51's `{use_llm: true}` body
// with 422 UNPROCESSABLE ENTITY. L7 made `summary` optional. #9018:
// with no LLM wired and no caller summary the handler no longer
// synthesises a placeholder (that path stored a fake summary and then
// removed the sources); it refuses with 400 and the exact
// `CONSOLIDATE_SUMMARY_REQUIRED` text, still never 422.

#[tokio::test]
async fn http_consolidate_accepts_use_llm_without_summary_l7() {
    let state = test_state();
    let now = Utc::now().to_rfc3339();
    let (id_a, id_b) = {
        let lock = state.lock().await;
        let mk = |title: &str, content: &str| Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: "l7-no-summary".into(),
            title: title.into(),
            content: content.into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now.clone(),
            last_accessed_at: None,
            expires_at: None,
            // #3380: the successful consolidator must own each source.
            metadata: serde_json::json!({"agent_id": "ai:alice"}),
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
        let a = db::insert(&lock.0, &mk("aom101-0", "first")).unwrap();
        let b = db::insert(&lock.0, &mk("aom101-1", "second")).unwrap();
        (a, b)
    };
    let app = Router::new()
        .route("/api/v1/consolidate", axum_post(consolidate_memories))
        .with_state(test_app_state(state.clone()));

    // S51's exact shape: ids + title + namespace + use_llm, no summary.
    let body = serde_json::json!({
        "ids": [id_a, id_b],
        "title": "AOM-101 lifecycle",
        "namespace": "l7-no-summary",
        "use_llm": true,
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/consolidate")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "ai:alice")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    // The L7 regression manifests as 422; #9018 refuses with 400.
    assert_ne!(
        resp.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "L7 regression: consolidate 422'd on absent summary"
    );
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        v["error"].as_str(),
        Some(crate::errors::msg::CONSOLIDATE_SUMMARY_REQUIRED)
    );
    // #9018: the refused consolidate removed neither source.
    let lock = state.lock().await;
    for id in [&id_a, &id_b] {
        assert!(
            db::get(&lock.0, id).unwrap().is_some(),
            "#9018: refused consolidate removed source {id}"
        );
    }
}

// ------------------------------------------------------------------
// v0.7.0 L7-followup — consolidate response carries the materialised
// summary on every key S51 reads
// ------------------------------------------------------------------
//
// R2 cert showed `summary_len=0` on S51 even after L7 made `summary`
// optional and synthesised a deterministic fallback. Root cause: the
// S51 reader at `scenarios/51_autonomous_tier_suite.py:140-145` is
//
//     summary = (
//         cbody.get("summary") or cbody.get("content") or
//         (cbody.get("memory") or {}).get("content")
//         if isinstance(cbody.get("memory"), dict) else ""
//     ) or ""
//
// Python's `if/else` ternary binds tighter than `or`, so the whole
// expression collapses to `""` when `cbody.get("memory")` is not a
// dict — which it wasn't, because the HTTP handler emitted just
// `{id, consolidated, summary}`. The L7-followup fix mirrors `summary`
// into `content` and into a nested `memory.content` so every branch
// of the reader's expression resolves to the same non-empty string.
//
// This test asserts the wire shape S51 needs, by reproducing the
// exact reader logic against the response body.

#[tokio::test]
async fn http_consolidate_response_carries_summary_on_every_key_s51_reads() {
    let state = test_state();
    let now = Utc::now().to_rfc3339();
    let (id_a, id_b) = {
        let lock = state.lock().await;
        let mk = |title: &str, content: &str| Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: "l7-followup".into(),
            title: title.into(),
            content: content.into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now.clone(),
            last_accessed_at: None,
            expires_at: None,
            // #3380: the successful consolidator must own each source.
            metadata: serde_json::json!({"agent_id": "ai:alice"}),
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
        let a = db::insert(
            &lock.0,
            &mk(
                "aom101-0",
                "Engineering filed JIRA AOM-101 to harden the sync_push retry path.",
            ),
        )
        .unwrap();
        let b = db::insert(
            &lock.0,
            &mk(
                "aom101-1",
                "AOM-101 follow-up: added exponential backoff + jitter in retry loop.",
            ),
        )
        .unwrap();
        (a, b)
    };

    let app = Router::new()
        .route("/api/v1/consolidate", axum_post(consolidate_memories))
        .with_state(test_app_state(state.clone()));

    // S51's request shape plus a caller summary. test_state() wires no
    // LLM, and #9018 refuses a summary-less consolidate there instead of
    // storing a placeholder, so the mirror contract is pinned on the
    // caller-summary path.
    let body = serde_json::json!({
        "ids": [id_a, id_b],
        "title": "AOM-101 lifecycle",
        "namespace": "l7-followup",
        "use_llm": true,
        "summary": "AOM-101 hardened the sync_push retry path with backoff and jitter.",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/consolidate")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "ai:alice")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    // 1) Top-level `summary` — the obvious key.
    let summary_field = v["summary"].as_str().expect("summary in response");
    assert!(
        summary_field.len() >= 20,
        "L7-followup: summary field too short: {summary_field:?}"
    );

    // 2) Top-level `content` — mirrors `summary` for clients that
    //    treat the consolidated row as a memory.
    let content_field = v["content"].as_str().expect("content in response");
    assert_eq!(content_field, summary_field);

    // 3) Nested `memory.content` — the field S51's ternary
    //    branches into when `memory` is a dict.
    let memory_obj = v["memory"]
        .as_object()
        .expect("response must include a memory object so S51's ternary takes the truthy branch");
    let memory_content = memory_obj["content"]
        .as_str()
        .expect("memory.content must be a string");
    assert_eq!(memory_content, summary_field);
    assert!(memory_obj.contains_key("id"));
    assert!(memory_obj.contains_key("title"));

    // 4) Reproduce S51's exact reader to lock the contract.
    //    Python: `(A or B or C) if D else ""`
    //    Rust   : if D then A.or(B).or(C) else ""
    let cbody = &v;
    let memory_is_dict = cbody
        .get("memory")
        .is_some_and(serde_json::Value::is_object);
    let s51_summary: String = if memory_is_dict {
        let a = cbody
            .get("summary")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let b = cbody
            .get("content")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let c = cbody
            .get("memory")
            .and_then(|m| m.get("content"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        // Python `A or B or C` — pick the first non-empty.
        if !a.is_empty() {
            a.to_string()
        } else if !b.is_empty() {
            b.to_string()
        } else {
            c.to_string()
        }
    } else {
        String::new()
    };
    assert!(
        s51_summary.len() >= 20,
        "S51 reader sees summary_len={} on the daemon wire shape; \
         expected >= 20 chars",
        s51_summary.len(),
    );
}

// ------------------------------------------------------------------
// v0.7.0 L9 — `GET /api/v1/tools/list` wired
// ------------------------------------------------------------------
//
// The endpoint must return 200 with a `tools[]` array of objects
// that each carry a `name`. Pure config enumeration — works on
// both backends without DB access.

#[tokio::test]
async fn http_tools_list_returns_200_with_tools_array_l9() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/tools/list", axum_get(tools_list))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/tools/list")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let tools = v["tools"].as_array().expect("tools array");
    assert!(
        !tools.is_empty(),
        "tools/list must enumerate at least one tool"
    );
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(
        names.contains(&"memory_capabilities"),
        "always-on `memory_capabilities` must appear in tools/list"
    );
}

// ------------------------------------------------------------------
// v0.7.0 L10 — `POST /api/v1/memory_load_family`
// ------------------------------------------------------------------
//
// Returns a 200 with `{family, memories:[...]}` on a valid family
// even on a freshly-empty DB (zero memories tagged — `count: 0`).
// Rejects unknown families with 400.

#[tokio::test]
async fn http_load_family_returns_200_on_known_family_l10() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memory_load_family", axum_post(load_family_handler))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"family": "core", "k": 5});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memory_load_family")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["family"], "core");
    assert!(v["memories"].is_array(), "memories must be an array");
    assert_eq!(v["k"], 5);
}

#[tokio::test]
async fn http_load_family_rejects_unknown_family_l10() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memory_load_family", axum_post(load_family_handler))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"family": "totally-bogus"});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memory_load_family")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---------------- v0.7.0 H5 — verify_link replay protection ----------

/// H5 (v0.7.0 round-2): the verify body must accept the new
/// `verification_nonce` field while preserving back-compat with
/// clients that don't send it. Tests the wire shape only — the
/// full handler dispatch needs SAL fixtures and is covered by
/// the integration suite.
#[test]
fn h5_verify_link_body_deserialises_verification_nonce() {
    let body: VerifyLinkBody = serde_json::from_value(serde_json::json!({
        "source_id": "src",
        "target_id": "tgt",
        "verification_nonce": "f47ac10b-58cc-4372-a567-0e02b2c3d479"
    }))
    .unwrap();
    assert_eq!(
        body.verification_nonce.as_deref(),
        Some("f47ac10b-58cc-4372-a567-0e02b2c3d479"),
        "H5 wire shape: nonce must round-trip from JSON to struct"
    );

    // Back-compat: bodies that omit the field must still parse,
    // with verification_nonce == None.
    let body: VerifyLinkBody = serde_json::from_value(serde_json::json!({
        "source_id": "src",
        "target_id": "tgt"
    }))
    .unwrap();
    assert!(
        body.verification_nonce.is_none(),
        "H5 back-compat: missing nonce must deserialise to None"
    );
}

/// H5: strict mode + missing nonce → 400 Bad Request. Drives the
/// handler through a real Router so the axum extractor chain +
/// the strict-mode short-circuit are both exercised.
#[tokio::test]
async fn h5_verify_link_strict_mode_rejects_missing_nonce_with_400() {
    let state = test_state();
    let mut app_state = test_app_state(state);
    app_state.verify_require_nonce = true;
    let app = Router::new()
        .route("/api/v1/links/verify", axum_post(verify_link_handler))
        .with_state(app_state);
    let body = serde_json::json!({
        "source_id": "src-id",
        "target_id": "tgt-id"
        // verification_nonce omitted on purpose
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/links/verify")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "strict-mode missing nonce must produce 400"
    );
    let bytes = http_body_util::BodyExt::collect(resp.into_body())
        .await
        .unwrap()
        .to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let err = v["error"].as_str().unwrap_or("");
    assert!(
        err.contains("verification_nonce is required"),
        "H5 strict-mode 400 must name the missing field; got: {err}"
    );
}

/// H5: same-nonce replay must produce 409 Conflict on the second
/// request when the verify itself would otherwise succeed. We
/// exercise this via the in-process replay cache rather than the
/// full handler so the test doesn't need a populated link row.
#[test]
fn h5_replay_cache_dedups_identical_tuple() {
    use crate::identity::replay::{ReplayCache, ReplayDecision};
    let cache = ReplayCache::new();
    let caller = "host:test-caller";
    let link_id = "src|tgt|related_to";
    let nonce = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
    assert_eq!(
        cache.record_and_check(caller, link_id, b"", nonce),
        ReplayDecision::Fresh,
        "first verify must be fresh"
    );
    assert_eq!(
        cache.record_and_check(caller, link_id, b"", nonce),
        ReplayDecision::Replay,
        "repeat verify with same nonce must trigger replay"
    );
}

// ---------------------------------------------------------------------------
// #869 (2026-05-18) — `to_value_or_500` regression tests. Pins the
// behaviour of the helper that replaced the pre-fix
// `serde_json::to_value(&payload).unwrap_or_default()` pattern across
// the create_memory call sites.
// ---------------------------------------------------------------------------

/// Happy path: serialisable struct → `Ok(serde_json::Value)` carrying
/// the expected JSON object. Pins that the helper is a thin wrapper
/// for the success case (no extra wrapping / mutation).
#[test]
fn to_value_or_500_serialises_typed_struct() {
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: "m1".into(),
        tier: Tier::Long,
        namespace: "ns".into(),
        title: "t".into(),
        content: "c".into(),
        tags: Vec::new(),
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::Map::new().into(),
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
    let value = crate::handlers::to_value_or_500("test.happy", &mem)
        .expect("Memory must serialise to JSON");
    assert_eq!(value["id"], "m1");
    assert_eq!(value["title"], "t");
}

/// Bad-encode path: a synthetic `Serialize` impl that always errors
/// drives the `Err(response)` branch. We use a custom type rather than
/// a stdlib oddity (`HashMap<f32, _>` etc.) so the test pins the
/// helper's behaviour without depending on stdlib-specific failure
/// modes that can shift between serde_json versions.
///
/// Pre-#869 the call site held `unwrap_or_default()` here and would
/// return `201 Created {}` to the caller — the load-bearing assertion
/// here is `expect_err`, which would have failed under the old code
/// because `serde_json::Value::default()` is `Value::Null`.
#[tokio::test]
async fn to_value_or_500_returns_500_on_encode_failure() {
    struct AlwaysErrors;
    impl serde::Serialize for AlwaysErrors {
        fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom(
                "synthetic encode failure for #869 regression",
            ))
        }
    }
    let err_resp = crate::handlers::to_value_or_500("test.bad", &AlwaysErrors)
        .expect_err("synthetic Serialize impl must fail serde_json encode");
    assert_eq!(err_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let bytes = axum::body::to_bytes(err_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let err = v["error"].as_str().unwrap_or_default();
    assert!(
        err.contains("internal server error"),
        "500 body must carry the sanitised error envelope, got: {err}"
    );
}

// ---------------------------------------------------------------------------
// #869 (2026-05-18) — `under_replicated_response` regression tests. Pins
// the helper that collapsed the ~30 inline 503 + `Retry-After: 2` +
// `Json(serde_json::to_value(&payload).unwrap_or_default())` sites
// across the per-domain handler modules into a single typed call.
// ---------------------------------------------------------------------------

/// W3/G12 — pins the under-replicated wire shape: a durable-but-under-
/// replicated write is `202 Accepted` (NOT the pre-v0.8.1 `503` +
/// `Retry-After: 2`) with the replication state in the body
/// (`quorum_met:false`, `acks`, `needed`, `reason`, `durability:"local"`).
#[tokio::test]
async fn under_replicated_response_wire_compat() {
    use crate::federation::QuorumNotMetPayload;
    use crate::replication::{QuorumError, QuorumFailureReason};

    let err = QuorumError::QuorumNotMet {
        got: 1,
        needed: 2,
        reason: QuorumFailureReason::Unreachable,
    };
    let payload = QuorumNotMetPayload::from_err(&err);
    let resp = crate::handlers::under_replicated_response(&payload);

    assert_eq!(
        resp.status(),
        StatusCode::ACCEPTED,
        "W3: durable-but-under-replicated write is 202, never 5xx"
    );
    assert!(
        resp.headers().get("Retry-After").is_none(),
        "W3: the legacy Retry-After header is removed (convergence is server-driven)"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["quorum_met"], false);
    assert_eq!(v["acks"], 1);
    assert_eq!(v["needed"], 2);
    assert_eq!(v["reason"], "unreachable");
    assert_eq!(v["durability"], "local");
}

/// Pins the timeout-reason branch — the `InFlight` enum variant maps
/// to `"timeout"` per the `from_err` docstring so the wire never leaks
/// a fourth internal state to operators.
#[tokio::test]
async fn under_replicated_response_timeout_branch() {
    use crate::federation::QuorumNotMetPayload;
    use crate::replication::{QuorumError, QuorumFailureReason};

    let err = QuorumError::QuorumNotMet {
        got: 0,
        needed: 3,
        reason: QuorumFailureReason::Timeout,
    };
    let payload = QuorumNotMetPayload::from_err(&err);
    let resp = crate::handlers::under_replicated_response(&payload);
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["reason"], "timeout");
    assert_eq!(v["acks"], 0);
    assert_eq!(v["needed"], 3);
    // The body must be a real typed object, never `Value::Null`.
    assert!(
        v.is_object(),
        "response body must be a typed object, got {v}"
    );
}

#[tokio::test]
async fn http_capture_turn_creates_then_dedups_1416() {
    let state = test_state();
    let app = capture_turn_test_router(state);
    let body = json!({
        "host_session_id": "http-sess-1416",
        "host_turn_index": 0,
        "role": "user",
        "content": "operator directive captured via HTTP L4"
    });

    // First call writes the row → 201 CREATED, dedup_hit:false,
    // attest_level:self_signed (no host signature supplied).
    let (status, payload) = post_capture_turn(&app, "alice", &body).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "fresh capture must be 201, got {payload}"
    );
    assert_eq!(payload["dedup_hit"].as_bool(), Some(false));
    assert_eq!(payload["layer"].as_str(), Some("L4"));
    assert_eq!(payload["attest_level"].as_str(), Some("self_signed"));
    let first_id = payload["memory_id"]
        .as_str()
        .expect("memory_id present")
        .to_string();
    assert!(!first_id.is_empty(), "memory_id must be non-empty");

    // Second identical call is an idempotent replay → 200 OK,
    // dedup_hit:true, same memory_id, and NO attest_level (no fresh
    // write happened) per the shared envelope contract.
    let (status2, payload2) = post_capture_turn(&app, "alice", &body).await;
    assert_eq!(
        status2,
        StatusCode::OK,
        "idempotent replay must be 200, got {payload2}"
    );
    assert_eq!(payload2["dedup_hit"].as_bool(), Some(true));
    assert_eq!(payload2["memory_id"].as_str(), Some(first_id.as_str()));
    assert!(
        payload2.get("attest_level").is_none(),
        "replay envelope omits attest_level, got {payload2}"
    );
}

#[tokio::test]
async fn http_capture_turn_rejects_missing_required_field_1416() {
    // `content` is a required, no-`#[serde(default)]` field. A body
    // that omits it must be refused by the `JsonOrBadRequest`
    // extractor with 400 rather than storing an empty turn.
    let state = test_state();
    let app = capture_turn_test_router(state);
    let (status, _payload) = post_capture_turn(
        &app,
        "alice",
        &json!({ "host_session_id": "x", "host_turn_index": 0, "role": "user" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_capture_turn_rejects_agent_id_mismatch_1413() {
    // #1413 — a body `metadata.agent_id` that disagrees with the
    // authenticated `X-Agent-Id` header must be refused (400) so a
    // caller cannot forge memories attributed to another identity.
    let state = test_state();
    let app = capture_turn_test_router(state);
    let (status, _payload) = post_capture_turn(
        &app,
        "alice",
        &json!({
            "host_session_id": "sess-mismatch",
            "host_turn_index": 0,
            "role": "user",
            "content": "forged",
            "metadata": { "agent_id": "mallory" }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// #3225 — HTTP `POST /capture_turn` must honour a K9 namespace Deny the
/// same way MCP `memory_capture_turn` does. Pre-fix the HTTP route skipped
/// `Permissions::evaluate`, so a rule that MCP would refuse was an ungated
/// write. Deny → 403; the turn is not stored.
#[tokio::test]
async fn http_capture_turn_respects_namespace_deny() {
    use crate::governance::{
        PermissionRule, RuleDecision, clear_active_permission_rules_for_test,
        set_active_permission_rules,
    };
    // Hold the process-wide gate-mode lock (which serializes the shared
    // ACTIVE_PERMISSIONS_MODE atomic AND the active permission-rules slot
    // by convention — see `chunkc_lock_perms`) rather than a fn-local
    // mutex, so a sibling gate test cannot reset the mode/rules mid-request
    // and drop this Deny to an ungated 201 (cross-test isolation flake,
    // same class as the capabilities-v2 mode leak).
    let _mode = crate::config::lock_permissions_mode_for_test();
    clear_active_permission_rules_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    set_active_permission_rules(vec![PermissionRule {
        namespace_pattern: "secrets/*".to_string(),
        op: crate::governance::Op::MemoryStore.as_str().to_string(),
        agent_pattern: "*".to_string(),
        decision: RuleDecision::Deny,
        reason: Some("no HTTP capture into secrets".to_string()),
    }]);

    let state = test_state();
    let app = capture_turn_test_router(state);
    let (status, payload) = post_capture_turn(
        &app,
        "alice",
        &json!({
            "host_session_id": "sess-3225",
            "host_turn_index": 0,
            "role": "user",
            "content": "secret operator directive",
            "namespace": "secrets/ops"
        }),
    )
    .await;
    clear_active_permission_rules_for_test();
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "#3225: K9 Deny on capture_turn namespace must be 403, got {status} {payload}"
    );
    let err = payload["error"].as_str().unwrap_or("");
    assert!(
        err.contains("denied") || err.contains("no HTTP capture into secrets"),
        "#3225: denial must surface the rule reason, got {payload}"
    );
}
