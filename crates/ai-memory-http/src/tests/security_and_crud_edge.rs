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
async fn http_set_qs_fanout_202_when_peer_returns_503() {
    // A peer that itself replies 503 (overloaded) is still a
    // failed ack. The leader's 503 response carries the federation
    // payload, not the peer's. (Smoke-tests that 5xx-class peers
    // beyond just 500 also count as failures.)
    let state = test_state();
    let (peer_url, _) = h8d_spawn_mock_peer(H8dPeerBehaviour::Fail503).await;
    let app_state = h8d_app_state_with_fed(state, vec![peer_url], 2, 1500);
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(app_state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-peer-503"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["quorum_met"], false);
}

#[tokio::test]
async fn http_set_qs_fanout_202_when_peer_returns_4xx() {
    // 4xx from a peer also counts as a failed ack — the federation
    // ack tracker requires a 200 to count toward quorum. (Closes the
    // "200 + 4xx from peers" matrix row.)
    let state = test_state();
    let (peer_url, _) = h8d_spawn_mock_peer(H8dPeerBehaviour::Fail400).await;
    let app_state = h8d_app_state_with_fed(state, vec![peer_url], 2, 1500);
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(app_state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-peer-400"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
}

#[tokio::test]
async fn http_set_qs_fanout_202_partition_minority_fails() {
    // N=4 (local + 3 peers), W=3 (majority). Two peers down, one
    // up → can't meet quorum (got = 2, needed = 3) → 503.
    let state = test_state();
    let (up, _) = h8d_spawn_mock_peer(H8dPeerBehaviour::Ack).await;
    let (down1, _) = h8d_spawn_mock_peer(H8dPeerBehaviour::Fail500).await;
    let (down2, _) = h8d_spawn_mock_peer(H8dPeerBehaviour::Fail500).await;
    let app_state = h8d_app_state_with_fed(state, vec![up, down1, down2], 3, 1500);
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(app_state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-minority"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["needed"].as_u64().unwrap(), 3);
    assert!(v["acks"].as_u64().unwrap() < 3);
}

#[tokio::test]
async fn http_set_qs_fanout_majority_tolerates_minority_partition() {
    // N=4, W=3 (majority). Two peers up, one down → quorum met
    // (got = 3 ≥ needed = 3) → 201 CREATED. Mirror of the previous
    // test but with the failure flipped into a success.
    let state = test_state();
    let (up1, _) = h8d_spawn_mock_peer(H8dPeerBehaviour::Ack).await;
    let (up2, _) = h8d_spawn_mock_peer(H8dPeerBehaviour::Ack).await;
    let (down, _) = h8d_spawn_mock_peer(H8dPeerBehaviour::Fail500).await;
    let app_state = h8d_app_state_with_fed(state, vec![up1, up2, down], 3, 1500);
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(app_state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-majority"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn http_clear_qs_fanout_202_when_peer_down() {
    // The CLEAR path uses `broadcast_namespace_meta_clear_quorum`,
    // a different fanout function from `fanout_or_pending`. Both share
    // the QuorumNotMetPayload contract and the 202 `quorum_met:false` answer.
    // This test exercises the clear-side 202 lane.
    let state = test_state();
    // Pre-seed a namespace standard so the clear has something to do.
    // We do this with no federation by using a separate AppState.
    let local_app_state = test_app_state(state.clone());
    let set_router = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(local_app_state);
    let _ = set_router
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                // #2719 (CB-6) — owner-gated clear needs an owned standard; see
                // http_clear_namespace_standard_qs_happy_path_after_set.
                .header(crate::HEADER_AGENT_ID, "ai:qs-clear-owner")
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-clear-fed"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let (peer_url, _) = h8d_spawn_mock_peer(H8dPeerBehaviour::Fail500).await;
    let app_state = h8d_app_state_with_fed(state, vec![peer_url], 2, 1500);
    let app = Router::new()
        .route(
            "/api/v1/namespaces",
            axum::routing::delete(clear_namespace_standard_qs),
        )
        .with_state(app_state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces?namespace=qs-clear-fed")
                .method("DELETE")
                // #2719 (CB-6) — same owner as the set above → owner gate passes.
                .header(crate::HEADER_AGENT_ID, "ai:qs-clear-owner")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // W3/G12: the local clear is durable → 202 + replication body, never 503.
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    assert!(
        resp.headers().get("retry-after").is_none(),
        "W3: durable 202 carries no Retry-After header"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["quorum_met"], false);
}

#[tokio::test]
async fn http_set_qs_fanout_no_federation_returns_201_without_peers() {
    // No `--quorum-peers` configured → `app.federation` is None →
    // `fanout_or_pending` short-circuits to None and the handler returns
    // 201 without any peer involvement. Pins the no-fed branch.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-no-fed"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn http_set_qs_fanout_peer_called_at_least_once_on_quorum_failure() {
    // Even when quorum fails, the leader must have *attempted* to
    // POST to the peer at least once. This guards against the
    // pre-flight short-circuit that would skip the fanout entirely.
    use std::sync::atomic::Ordering;

    let state = test_state();
    let (peer_url, count) = h8d_spawn_mock_peer(H8dPeerBehaviour::Fail500).await;
    let app_state = h8d_app_state_with_fed(state, vec![peer_url], 2, 1500);
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(app_state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-fanout-attempt"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    // Wait briefly for any retry to settle so the count is stable.
    for _ in 0..50 {
        if count.load(Ordering::Relaxed) >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        count.load(Ordering::Relaxed) >= 1,
        "leader must have attempted the fanout POST at least once"
    );
}

#[tokio::test]
async fn http_set_qs_fanout_peer_receives_post_on_happy_path() {
    // Counterpart to the failure-attempt test: on a happy path,
    // exactly one peer-side POST per fanout completes within a
    // short settle window.
    use std::sync::atomic::Ordering;

    let state = test_state();
    let (peer_url, count) = h8d_spawn_mock_peer(H8dPeerBehaviour::Ack).await;
    let app_state = h8d_app_state_with_fed(state, vec![peer_url], 2, 1500);
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(app_state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-fanout-happy"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    // The set path triggers TWO fanout POSTs to each peer: one for
    // the standard memory (`fanout_or_pending`) and one for the
    // namespace_meta row (`broadcast_namespace_meta_quorum`). Wait
    // for at least one to land — the second may be background-detached.
    for _ in 0..50 {
        if count.load(Ordering::Relaxed) >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(count.load(Ordering::Relaxed) >= 1);
}

// -------------------------------------------------------------------
// W12-B closer — handlers.rs long-tail sweep
//
// After W8 + W11, handlers.rs sits ~88-90%. The runs below target
// small uncovered chunks scattered across the surface — internal
// helpers (constant_time_eq), additional middleware arms, and HTTP
// error/happy paths the existing fixture doesn't reach.
// -------------------------------------------------------------------

// ---- constant_time_eq unit tests ----

#[test]
fn constant_time_eq_returns_true_for_equal_bytes() {
    assert!(constant_time_eq(b"hello", b"hello"));
    assert!(constant_time_eq(b"", b""));
}

#[test]
fn constant_time_eq_returns_false_for_different_bytes() {
    assert!(!constant_time_eq(b"hello", b"world"));
}

#[test]
fn constant_time_eq_returns_false_for_different_lengths() {
    assert!(!constant_time_eq(b"a", b"ab"));
    assert!(!constant_time_eq(b"abc", b""));
}

#[test]
fn constant_time_eq_compares_high_bytes_correctly() {
    // 0x80..0xFF range — make sure XOR-or behavior matches.
    let a = [0x80u8, 0x81, 0x82, 0xFF];
    let b = [0x80u8, 0x81, 0x82, 0xFF];
    assert!(constant_time_eq(&a, &b));
    let c = [0x80u8, 0x81, 0x82, 0xFE];
    assert!(!constant_time_eq(&a, &c));
}

// ---- api_key_auth: #2032 L1 query-param credential is header-only now ----

#[tokio::test]
async fn api_key_query_param_percent_encoded_rejected_2032_l1() {
    // #2032 L1 (v1.0.0) — the query-string credential is removed. Even a
    // (previously percent-decoded) matching value in `?api_key=` must be
    // rejected with 401; only the `x-api-key` header is honored.
    let app = auth_app(Some("a+b"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories?api_key=a%2Bb")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_key_query_param_wrong_value_rejected() {
    let app = auth_app(Some("secret"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories?api_key=wrong")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_key_query_param_with_other_pairs_rejected_2032_l1() {
    // #2032 L1 — a matching `api_key=` value co-resident with other query
    // pairs is still rejected; the query form is no longer consulted.
    let app = auth_app(Some("secret"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories?other=val&api_key=secret&trailing=x")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_key_header_valid_allows_after_l1() {
    // #2032 L1 — with the query form removed, the `x-api-key` HEADER
    // remains the sole accepted channel and still admits a valid key.
    let app = auth_app(Some("secret"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .header("x-api-key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn api_key_header_with_invalid_utf8_falls_through() {
    // Header bytes that aren't valid UTF-8 fail `to_str()`; without a
    // valid header the result is 401.
    let app = auth_app(Some("secret"));
    // HeaderValue::from_bytes accepts all bytes, but to_str rejects non-UTF8.
    let bytes = [0x80u8, 0x81u8];
    let req = axum::http::Request::builder()
        .uri("/api/v1/memories")
        .header(
            "x-api-key",
            axum::http::HeaderValue::from_bytes(&bytes).unwrap(),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// ---- /api/v1/health route via Router ----

#[tokio::test]
async fn http_health_route_returns_200_with_status_ok() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/health", axum_get(health))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["service"], "ai-memory");
    // The handler reports embedder_ready and federation_enabled
    // straight from the AppState wiring — both false in this test.
    assert_eq!(v["embedder_ready"], false);
    assert_eq!(v["federation_enabled"], false);
    // #3659 — webhook delivery-audit persistence rides /health as a signal
    // object, never a bare number.
    let wa = &v[crate::handlers::transport::HEALTH_KEY_WEBHOOK_AUDIT_DELIVERY];
    assert_eq!(wa["state"], "available", "signal object expected: {v}");
    assert!(wa["value"]["failed_total"].is_u64());
    assert!(wa["value"]["failed_by_stage"]["status_no_row"].is_u64());
    assert!(wa["value"]["actionable"].is_boolean());
}

// ---- prometheus_metrics happy path ----

#[tokio::test]
async fn http_prometheus_metrics_returns_text_body() {
    // ISOLATION FIX — `/metrics` renders the PROCESS-GLOBAL prometheus registry
    // (`crate::metrics::render`), which every prior federation/subscription test
    // in this lib binary has populated. Reading the live body here asserted on
    // test ORDERING, not the endpoint, and in a full-binary run the accumulated
    // per-peer #3654 series pushed the body past the `64 * 1024` `to_bytes` cap
    // (LengthLimitError). The cap is DELIBERATELY NOT RAISED: a larger number
    // would still be a property of whatever ran before this test. Instead:
    // (1) assert the ROUTE answers 200 with the exposition content-type WITHOUT
    //     reading the shared body (no ordering / size coupling); and
    // (2) assert the exposition SHAPE by calling `crate::metrics::render()`
    //     DIRECTLY — the same function the endpoint serves as its body — so the
    //     assertion lands on OUR renderer, not on a fresh test-owned Registry
    //     (which would only exercise the prometheus crate).
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/metrics", axum_get(prometheus_metrics))
        // v1.0.0 #2621 — prometheus_metrics takes `State<AppState>` so the cold
        // prime can dispatch on the active backend.
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/plain; version=0.0.4; charset=utf-8"),
    );

    // Assert the exposition SHAPE on OUR OWN render path. `crate::metrics::render`
    // is exactly what `prometheus_metrics` serves as the body
    // (src/handlers/transport.rs). Calling it directly has no HTTP body and no
    // `to_bytes` cap, so the size / test-ordering coupling that broke the old
    // assertion is structurally gone — and, unlike a fresh test-owned Registry
    // (which can only fail if the prometheus crate itself breaks and so pins
    // nothing of ours), this pins the renderer THIS endpoint uses: it fails for
    // any defect that empties or malforms our process-global exposition.
    let rendered = crate::metrics::render();
    assert!(
        !rendered.is_empty(),
        "render() must produce a non-empty exposition body"
    );
    assert!(
        rendered.contains("# TYPE "),
        "render() output must carry at least one Prometheus TYPE line"
    );
}

// ---- list_namespaces with seeded data ----

#[tokio::test]
async fn http_list_namespaces_returns_seeded_namespaces() {
    let state = test_state();
    let _ = insert_test_memory(&state, "ns-foo", "t1").await;
    let _ = insert_test_memory(&state, "ns-bar", "t2").await;
    let app = Router::new()
        .route("/api/v1/namespaces", axum_get(list_namespaces))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let ns = v["namespaces"].as_array().expect("namespaces array");
    assert!(!ns.is_empty());
}

#[tokio::test]
async fn http_list_namespaces_paginates_limit_offset_and_prefix() {
    let state = test_state();
    let _ = insert_test_memory(&state, "proj", "t1").await;
    let _ = insert_test_memory(&state, "proj/sub", "t2").await;
    let _ = insert_test_memory(&state, "project-x", "t3").await;
    let _ = insert_test_memory(&state, "other", "t4").await;
    let app = Router::new()
        .route("/api/v1/namespaces", axum_get(list_namespaces))
        .with_state(test_app_state(state.clone()));

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces?prefix=proj&limit=1&offset=0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["total"], 2, "hierarchical prefix, not string prefix: {v}");
    assert_eq!(v["limit"], 1);
    assert_eq!(v["offset"], 0);
    assert_eq!(v["truncated"], true);
    let arr = v["namespaces"].as_array().expect("namespaces array");
    assert_eq!(arr.len(), 1);
    assert!(arr[0].get("namespace").is_some());
    assert!(arr[0].get("count").is_some());
}

#[tokio::test]
async fn http_list_namespaces_invalid_prefix_is_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/namespaces", axum_get(list_namespaces))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces?prefix=bad%20ns")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- get_taxonomy variants ----

#[tokio::test]
async fn http_get_taxonomy_no_prefix_returns_tree() {
    let state = test_state();
    let _ = insert_test_memory(&state, "tax/a", "t1").await;
    let _ = insert_test_memory(&state, "tax/b", "t2").await;
    let app = Router::new()
        .route("/api/v1/taxonomy", axum_get(get_taxonomy))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/taxonomy")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["tree"].is_array() || v["tree"].is_object());
}

#[tokio::test]
async fn http_get_taxonomy_invalid_prefix_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/taxonomy", axum_get(get_taxonomy))
        .with_state(test_app_state(state.clone()));
    // A namespace prefix that ends with `/` after trimming the
    // trailing `/` and segments (e.g. `foo//bar`) fails
    // validate_namespace on the empty-segment check. The handler
    // first trims the trailing `/`, so to actually fail we need
    // an empty interior segment.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/taxonomy?prefix=foo%2F%2Fbar")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_get_taxonomy_with_depth_and_limit() {
    let state = test_state();
    let _ = insert_test_memory(&state, "tax2/a/b", "t").await;
    let app = Router::new()
        .route("/api/v1/taxonomy", axum_get(get_taxonomy))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/taxonomy?prefix=tax2&depth=4&limit=100")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// ---- get_memory edge cases ----

#[tokio::test]
async fn http_get_memory_invalid_id_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/{id}", axum_get(get_memory))
        .with_state(test_app_state(state));
    // Oversized id (>MAX_ID_LEN=128 bytes) fails validate_id.
    let big = "a".repeat(200);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{big}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_get_memory_unknown_id_returns_404() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/{id}", axum_get(get_memory))
        .with_state(test_app_state(state));
    // 32-char hex never inserted.
    let id = "deadbeefdeadbeefdeadbeefdeadbeef";
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_get_memory_after_insert_returns_payload() {
    let state = test_state();
    let id = insert_test_memory(&state, "ns-get", "t-get").await;
    let app = Router::new()
        .route("/api/v1/memories/{id}", axum_get(get_memory))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["memory"]["id"], id);
    assert!(v["links"].is_array());
}

// ---- delete_memory edge cases (no governance, no federation) ----

#[tokio::test]
async fn http_delete_memory_invalid_id_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route(
            "/api/v1/memories/{id}",
            axum::routing::delete(delete_memory),
        )
        .with_state(test_app_state(state));
    let big = "b".repeat(200);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{big}"))
                .method("DELETE")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

/// #3730 — the inbox's delete RETENTION POLICY on the sqlite HTTP arm: a
/// message in the recipient's inbox is ARCHIVED (restorable) and the response
/// says so; an ordinary row deleted the same way is ERASED and the response
/// says that too. A caller never has to consult documentation to know
/// whether its data still exists.
#[tokio::test]
async fn http_delete_reports_archived_for_inbox_rows_and_erased_otherwise_3730() {
    let state = test_state();
    let inbox_ns = crate::inbox_namespace("alice");
    {
        let lock = state.lock().await;
        for (id, ns, meta) in [
            (
                "aaaa3730aaaa3730aaaa3730aaaa3730",
                inbox_ns.as_str(),
                json!({"agent_id": "bob", "target_agent_id": "alice", "notify": true}),
            ),
            (
                "bbbb3730bbbb3730bbbb3730bbbb3730",
                "notes-3730",
                json!({"agent_id": "alice"}),
            ),
        ] {
            let mem = Memory {
                id: id.to_string(),
                namespace: ns.to_string(),
                title: "row".into(),
                content: "content".into(),
                metadata: meta,
                created_at: chrono::Utc::now().to_rfc3339(),
                updated_at: chrono::Utc::now().to_rfc3339(),
                ..Memory::default()
            };
            db::insert(&lock.0, &mem).unwrap();
        }
    }
    let app = Router::new()
        .route(
            "/api/v1/memories/{id}",
            axum::routing::delete(delete_memory),
        )
        .with_state(test_app_state(state.clone()));
    let delete = |id: &'static str| {
        let app = app.clone();
        async move {
            let resp = app
                .oneshot(
                    axum::http::Request::builder()
                        .uri(format!("/api/v1/memories/{id}"))
                        .method("DELETE")
                        .header("x-agent-id", "alice")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
                .await
                .unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        }
    };
    let inbox = delete("aaaa3730aaaa3730aaaa3730aaaa3730").await;
    assert_eq!(inbox["deleted"], true, "{inbox}");
    assert_eq!(
        inbox["archived"], true,
        "inbox message is archived: {inbox}"
    );
    let note = delete("bbbb3730bbbb3730bbbb3730bbbb3730").await;
    assert_eq!(note["deleted"], true, "{note}");
    assert_eq!(note["archived"], false, "ordinary row is erased: {note}");

    let lock = state.lock().await;
    let archived: Vec<String> = lock
        .0
        .prepare("SELECT id FROM archived_memories WHERE id LIKE '%3730%'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        archived,
        vec!["aaaa3730aaaa3730aaaa3730aaaa3730".to_string()],
        "exactly the inbox row is archived"
    );
    let live: i64 = lock
        .0
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE id LIKE '%3730%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(live, 0, "both rows left the live set");
}

#[tokio::test]
async fn http_delete_memory_unknown_id_returns_404() {
    let state = test_state();
    let app = Router::new()
        .route(
            "/api/v1/memories/{id}",
            axum::routing::delete(delete_memory),
        )
        .with_state(test_app_state(state));
    let id = "cafebabecafebabecafebabecafebabe";
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}"))
                .method("DELETE")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_delete_memory_happy_path_returns_deleted_true() {
    let state = test_state();
    let id = insert_test_memory(&state, "ns-del", "t-del").await;
    let app = Router::new()
        .route(
            "/api/v1/memories/{id}",
            axum::routing::delete(delete_memory),
        )
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}"))
                .method("DELETE")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["deleted"], true);
}

#[tokio::test]
async fn http_delete_memory_invalid_x_agent_id_returns_400() {
    let state = test_state();
    let id = insert_test_memory(&state, "ns-del-bad", "t").await;
    let app = Router::new()
        .route(
            "/api/v1/memories/{id}",
            axum::routing::delete(delete_memory),
        )
        .with_state(test_app_state(state));
    // Header value with a literal space fails validate_agent_id.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}"))
                .method("DELETE")
                .header("x-agent-id", "bad agent id")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- promote_memory edge cases ----

#[tokio::test]
async fn http_promote_memory_invalid_id_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/{id}/promote", axum_post(promote_memory))
        .with_state(test_app_state(state));
    let big = "p".repeat(200);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{big}/promote"))
                .method("POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_promote_memory_unknown_id_returns_404() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/{id}/promote", axum_post(promote_memory))
        .with_state(test_app_state(state));
    let id = "facefacefacefacefacefacefaceface";
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}/promote"))
                .method("POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_promote_target_tier_mid_stops_at_mid_keeps_expiry_1623() {
    // #1623 — HTTP parity with the MCP target_tier param (#831): a
    // JSON body {"target_tier":"mid"} stops the bump at mid and
    // PRESERVES the live TTL; pre-fix the route read no body and
    // silently jumped to long.
    let state = test_state();
    let id = {
        let lock = state.lock().await;
        let now = Utc::now();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Short,
            namespace: "ns-promote-1623".into(),
            title: "to-promote-1623".into(),
            content: "content".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.to_rfc3339(),
            updated_at: now.to_rfc3339(),
            last_accessed_at: None,
            expires_at: Some((now + Duration::seconds(crate::SECS_PER_HOUR)).to_rfc3339()),
            // #910 / PR 9390 M1 — stamp `scope=collective` so the visibility
            // filter admits this anonymous-caller fixture.
            metadata: serde_json::json!({"scope": "collective"}),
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
        db::insert(&lock.0, &mem).unwrap()
    };
    let app = Router::new()
        .route("/api/v1/memories/{id}/promote", axum_post(promote_memory))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}/promote"))
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"target_tier":"mid"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    {
        let lock = state.lock().await;
        let got = db::get(&lock.0, &id).unwrap().unwrap();
        assert_eq!(got.tier, Tier::Mid, "#1623: must stop at mid");
        assert!(
            got.expires_at.is_some(),
            "#1623: mid landing must keep the live TTL"
        );
    }
    // And the downgrade refusal arm:
    let resp2 = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}/promote"))
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"target_tier":"short"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_promote_memory_happy_path_clears_expires_at() {
    let state = test_state();
    // Insert a short-tier memory with expires_at set.
    let id = {
        let lock = state.lock().await;
        let now = Utc::now();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Short,
            namespace: "ns-promote".into(),
            title: "to-promote".into(),
            content: "content".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.to_rfc3339(),
            updated_at: now.to_rfc3339(),
            last_accessed_at: None,
            expires_at: Some((now + Duration::seconds(crate::SECS_PER_HOUR)).to_rfc3339()),
            // #910 / PR 9390 M1 — stamp `scope=collective` so the visibility
            // filter admits this anonymous-caller fixture.
            metadata: serde_json::json!({"scope": "collective"}),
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
        db::insert(&lock.0, &mem).unwrap()
    };
    let app = Router::new()
        .route("/api/v1/memories/{id}/promote", axum_post(promote_memory))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}/promote"))
                .method("POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // Confirm tier=long and expires_at cleared in the DB.
    let lock = state.lock().await;
    let m = db::get(&lock.0, &id).unwrap().unwrap();
    assert_eq!(m.tier, Tier::Long);
    assert!(m.expires_at.is_none());
}

// ---- update_memory edge cases ----

#[tokio::test]
async fn http_update_memory_unknown_id_returns_404() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/{id}", axum::routing::put(update_memory))
        .with_state(test_app_state(state));
    let id = "1234567812345678123456781234567a";
    let body = serde_json::json!({"title": "new title"});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}"))
                .method("PUT")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_update_memory_happy_path_returns_updated_payload() {
    let state = test_state();
    let id = insert_test_memory(&state, "ns-upd", "old title").await;
    let app = Router::new()
        .route("/api/v1/memories/{id}", axum::routing::put(update_memory))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({"title": "new title", "content": "new content"});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}"))
                .method("PUT")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let lock = state.lock().await;
    let m = db::get(&lock.0, &id).unwrap().unwrap();
    assert_eq!(m.title, "new title");
    assert_eq!(m.content, "new content");
}

// ---- create_link / delete_link / get_links happy paths ----

#[tokio::test]
async fn http_create_link_happy_path_returns_201() {
    let state = test_state();
    let src = insert_test_memory(&state, "ns-link", "src").await;
    let tgt = insert_test_memory(&state, "ns-link", "tgt").await;
    let app = Router::new()
        .route("/api/v1/links", axum_post(create_link))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "source_id": src,
        "target_id": tgt,
        "relation": "related_to",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/links")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["linked"], true);
}

// v0.7.0 fix-campaign A3 (LINK-PARITY, #690) — HTTP create_link
// must refuse a cycle-closing `reflects_on` edge with 409
// CONFLICT. Closes S5-H2: before A3, the cycle gate lived only
// in `mcp/tools/link.rs::handle_link` and the HTTP path could
// land cycles the MCP path would have refused.
#[tokio::test]
async fn http_create_link_refuses_cycle() {
    use crate::config::{
        PermissionsMode, lock_permissions_mode_for_test, override_active_permissions_mode_for_test,
    };
    let _gate = lock_permissions_mode_for_test();
    override_active_permissions_mode_for_test(PermissionsMode::Off);

    let state = test_state();
    // #3577 — pin created_at so the pre-seed is strictly newer→older
    // (Pass 0 admits it whether LINEAGE_DAG is on or off). CONCURRENCY-20:
    // take the tokio DB lock first, then the lineage std mutex, and do
    // not .await while the std guard is live.
    // The HTTP write is then b --reflects_on--> a: Pass 0 refuses when
    // the flag is on (older→newer); Pass 1 refuses when it is off
    // (cycle). Both envelopes are `LINK_CYCLE_ERR_PREFIX`.
    let (a, b) = {
        let lock = state.lock().await;
        let _lineage = crate::test_support::no_lineage_dag_guard();
        let mk = |title: &str, at: &str| Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "a3-http-cycle".into(),
            title: title.into(),
            content: format!("content for {title}"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: at.into(),
            updated_at: at.into(),
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({"scope": "collective"}),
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
        let b = db::insert(
            &lock.0,
            &mk("b", crate::test_support::LINEAGE_FIXTURE_OLDER_AT),
        )
        .unwrap();
        let a = db::insert(
            &lock.0,
            &mk("a", crate::test_support::LINEAGE_FIXTURE_NEWER_AT),
        )
        .unwrap();
        db::create_link(&lock.0, &a, &b, "reflects_on")
            .expect("pre-seed newer→older reflects_on must be admitted");
        (a, b)
    };
    let app = Router::new()
        .route("/api/v1/links", axum_post(create_link))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "source_id": b,
        "target_id": a,
        "relation": "reflects_on",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/links")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let err = v["error"].as_str().unwrap_or_default();
    assert!(
        err.starts_with(db::LINK_CYCLE_ERR_PREFIX)
            || err.starts_with(db::LINK_FORWARD_TIMESTAMP_ERR_PREFIX),
        "expected cycle or forward-timestamp prefix, got: {err}"
    );
}
