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
async fn http_bulk_create_uses_appstate_and_persists() {
    // S40 prep — bulk_create previously took `State<Db>` with no path
    // to `app.federation`, so every bulk row stayed on the originator.
    // Signature is now `State<AppState>` and each row is persisted.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/bulk", axum_post(bulk_create))
        .with_state(test_app_state(state.clone()));

    let bodies: Vec<serde_json::Value> = (0..5)
        .map(|i| {
            serde_json::json!({
                "tier": Tier::Long.as_str(),
                "namespace": "bulk-appstate",
                "title": format!("bulk-{i}"),
                "content": format!("body-{i}"),
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "api",
                "metadata": {}
            })
        })
        .collect();
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/bulk")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&bodies).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["created"], 5);
    assert!(v["errors"].as_array().unwrap().is_empty());

    // Every row is visible in the DB (was the S40 gap — rows never
    // made it past the local insert loop, leaving peers empty).
    let lock = state.lock().await;
    let rows = db::list(
        &lock.0,
        Some("bulk-appstate"),
        None,
        100,
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
    )
    .unwrap();
    assert_eq!(rows.len(), 5, "bulk rows must persist via AppState");
}

#[tokio::test]
async fn http_bulk_create_fans_out_with_federation() {
    // #7259 — the governance pre-action hook is a process-wide one-shot; a fresh process
    // (nextest) has none and the fan-out fails closed. Install the test hook (#3515).
    crate::governance::wire_check::ensure_installed_for_test();
    // S40 — with federation configured, each successfully-inserted row
    // in a bulk call must fan out to every peer. We spin up an axum
    // mock peer that records sync_push POSTs and bulk-create N rows;
    // the mock must see N POSTs (background-detached + foreground).
    use std::sync::atomic::{AtomicUsize, Ordering};

    let state = test_state();

    // Mock peer that counts sync_push POSTs and always acks.
    let count = Arc::new(AtomicUsize::new(0));
    let count_for_peer = count.clone();
    #[derive(Clone)]
    struct MockState {
        count: Arc<AtomicUsize>,
    }
    async fn mock_sync_push(
        axum::extract::State(s): axum::extract::State<MockState>,
        Json(_body): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        s.count.fetch_add(1, Ordering::Relaxed);
        (
            StatusCode::OK,
            Json(json!({"applied":1,"noop":0,"skipped":0})),
        )
    }
    let peer_app = Router::new()
        .route("/api/v1/sync/push", axum_post(mock_sync_push))
        .with_state(MockState {
            count: count_for_peer,
        });
    // #3705 — the mock speaks TLS (test PKI); a plaintext peer is refused by
    // `FederationConfig::build`, so the config trusts the test CA instead.
    let peer_url = crate::test_support::spawn_tls_mock(peer_app).await;
    let mut fed = crate::federation::FederationConfig::build(
        2, // W=2 — local + 1 peer
        &[peer_url],
        std::time::Duration::from_secs(2),
        None,
        None,
        Some(crate::test_support::tls_test_pki().ca_pem.as_path()),
        "ai:bulk-test".to_string(),
        None,
    )
    .unwrap()
    .expect("federation must be built");
    // #9996 — FederationConfig::build defaults peers to fail-closed Deny;
    // opt this fanout fixture in to explicit all-namespace outbound scope.
    for peer in &mut fed.peers {
        peer.outbound_scope = crate::federation::outbound_scope::PeerOutboundScope::all_explicit();
    }

    // #7259 — `test_app_state` carries the lib-test attestation opt-out (#1751) and the shared
    // fixture fields; only the federation handle and the closed admin allowlist differ here.
    let app_state = AppState {
        federation: Arc::new(Some(fed)),
        admin_agent_ids: Arc::new(Vec::new()),
        ..test_app_state(state.clone())
    };
    let router = Router::new()
        .route("/api/v1/memories/bulk", axum_post(bulk_create))
        .with_state(app_state);

    // 4 rows — keeps the test fast while proving fanout ran per-row.
    let n = 4;
    let bodies: Vec<serde_json::Value> = (0..n)
        .map(|i| {
            serde_json::json!({
                "tier": Tier::Long.as_str(),
                "namespace": "bulk-fanout",
                "title": format!("bulk-fanout-{i}"),
                "content": "c",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "api",
                "metadata": {}
            })
        })
        .collect();
    let resp = router
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/bulk")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&bodies).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["created"], n);

    // Foreground fanout already waits for W-1 acks per row, so the
    // per-row POST has landed by the time the request returns. v0.6.2
    // Patch 2 (S40) adds a terminal catchup batch — one extra POST
    // per peer with the full row set — so the expected total is
    // `n + 1` per peer. Give detached stragglers a quick window.
    let expected = n + 1;
    for _ in 0..20 {
        if count.load(Ordering::Relaxed) >= expected {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        count.load(Ordering::Relaxed),
        expected,
        "mock peer must receive one sync_push POST per bulk row plus one terminal catchup batch"
    );
}

#[test]
fn http_sync_push_rejects_oversized_batch_redteam_242() {
    with_legacy_push_env(
        "http_sync_push_rejects_oversized_batch_redteam_242",
        async {
            // #1789 — downstream-intent test; opt back to permissive enrollment.
            let _fed = PermissiveFedEnv::new();
            // Red-team #242 — sync_push must cap memories per request, matching
            // bulk-create's MAX_BULK_SIZE. Without this a malicious peer can
            // flood the receiver and bottleneck the SQLite Mutex.
            let state = test_state();
            let app = Router::new()
                .route("/api/v1/sync/push", axum_post(sync_push))
                .with_state(test_app_state(state));
            let now = Utc::now().to_rfc3339();
            // Build MAX_BULK_SIZE + 1 entries (1001).
            let mems: Vec<serde_json::Value> = (0..=MAX_BULK_SIZE)
                .map(|i| {
                    serde_json::json!({
                        "id": Uuid::new_v4().to_string(),
                        "tier": Tier::Long.as_str(),
                        "namespace": "oversize",
                        "title": format!("m{i}"),
                        "content": "x",
                        "tags": [],
                        "priority": 5,
                        "confidence": 1.0,
                        "source": "api",
                        "access_count": 0,
                        "created_at": now,
                        "updated_at": now,
                        "last_accessed_at": null,
                        "expires_at": null,
                        "metadata": {}
                    })
                })
                .collect();
            let body = serde_json::json!({
                "sender_agent_id": "peer-flood",
                "sender_clock": {"entries": {}},
                "memories": mems,
                "dry_run": false,
            });
            let resp = app
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/api/v1/sync/push")
                        .method("POST")
                        .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                        .body(Body::from(serde_json::to_vec(&body).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        },
    );
}

#[tokio::test]
async fn http_bulk_create_honors_operator_resolved_max_page_size() {
    // [limits].max_page_size — the per-request bulk cap is now driven by
    // the operator-resolved `app.max_page_size`, NOT the compiled
    // `MAX_BULK_SIZE` constant. Pin that a daemon configured with a
    // SMALL cap rejects a batch the default 1000-cap would have accepted,
    // proving the wiring reads the field rather than the constant.
    const SMALL_CAP: usize = 3;
    let mut state = test_app_state(test_state());
    state.max_page_size = SMALL_CAP;
    let app = Router::new()
        .route("/api/v1/memories/bulk", axum_post(bulk_create))
        .with_state(state);

    // SMALL_CAP + 1 bodies — over the configured cap, under the compiled
    // default. A daemon still keyed on MAX_BULK_SIZE would 200 this.
    let bodies: Vec<serde_json::Value> = (0..=SMALL_CAP)
        .map(|i| {
            serde_json::json!({
                "title": format!("m{i}"),
                "content": "x",
                "namespace": "cap-test",
            })
        })
        .collect();
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/bulk")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&bodies).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "bulk_create must reject a batch above the operator-resolved max_page_size"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        v["error"]
            .as_str()
            .unwrap_or_default()
            .contains(&SMALL_CAP.to_string()),
        "error message must echo the configured cap, got {v:?}"
    );
}

#[test]
fn http_sync_push_dry_run_applies_nothing() {
    with_legacy_push_env("http_sync_push_dry_run_applies_nothing", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        // Phase 3 — dry_run=true must not write.
        let state = test_state();
        let app = Router::new()
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(test_app_state(state.clone()));

        let now = Utc::now().to_rfc3339();
        let body = serde_json::json!({
            "sender_agent_id": "peer-bob",
            "sender_clock": {"entries": {}},
            "memories": [{
                "id": Uuid::new_v4().to_string(),
                "tier": Tier::Long.as_str(),
                "namespace": "sync-dryrun",
                "title": "Must not land",
                "content": "Preview only.",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "api",
                "access_count": 0,
                "created_at": now,
                "updated_at": now,
                "last_accessed_at": null,
                "expires_at": null,
                "metadata": {}
            }],
            "dry_run": true
        });
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/sync/push")
                    .method("POST")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let lock = state.lock().await;
        let rows = db::list(
            &lock.0,
            Some("sync-dryrun"),
            None,
            10,
            0,
            None,
            None,
            None,
            None,
            None,
            None, // #1834 valid_at (no as-of)
        )
        .unwrap();
        assert!(rows.is_empty(), "dry_run must not write rows");
    });
}

#[tokio::test]
async fn http_contradictions_surfaces_same_topic_candidates_and_synth_link() {
    // v0.6.0.1 (#321) — GET /api/v1/contradictions?topic=X&namespace=Y
    // returns the candidate memories sharing the topic and a synthesized
    // contradicts link between any pair with differing content.
    let state = test_state();
    let now = Utc::now().to_rfc3339();

    // Seed two memories with metadata.topic=T and DIFFERENT content. We
    // use distinct titles so UPSERT-on-(title,namespace) doesn't dedup —
    // that's the scenario-6 fix in ai2ai-gate.
    {
        let lock = state.lock().await;
        let topic = "sky-color-test";
        for (title, agent, content) in [
            ("sky-color-test-alice", "ai:alice", "sky-color-test is blue"),
            ("sky-color-test-bob", "ai:bob", "sky-color-test is red"),
        ] {
            let mem = Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: Uuid::new_v4().to_string(),
                tier: Tier::Mid,
                namespace: "contradictions-test".into(),
                title: title.into(),
                content: content.into(),
                tags: vec![],
                priority: 5,
                confidence: 1.0,
                source: "api".into(),
                access_count: 0,
                created_at: now.clone(),
                updated_at: now.clone(),
                last_accessed_at: None,
                expires_at: None,
                metadata: serde_json::json!({
                    "agent_id": agent,
                    "topic": topic,
                }),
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
            db::insert(&lock.0, &mem).unwrap();
        }
    }

    let app = Router::new()
        .route("/api/v1/contradictions", axum_get(detect_contradictions))
        .with_state(test_app_state(state));

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/contradictions?topic=sky-color-test&namespace=contradictions-test")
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

    let memories = v["memories"].as_array().unwrap();
    assert_eq!(memories.len(), 2, "both candidates should be returned");

    let links = v["links"].as_array().unwrap();
    let synth_contradict = links.iter().find(|l| {
        l["relation"].as_str() == Some("contradicts") && l["synthesized"].as_bool() == Some(true)
    });
    assert!(
        synth_contradict.is_some(),
        "expected a synthesized contradicts link between alice and bob"
    );
}

#[tokio::test]
async fn http_contradictions_requires_topic_or_namespace() {
    // Guard: calling the endpoint with neither topic nor namespace is a
    // 400 — we refuse to scan the whole DB by accident.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/contradictions", axum_get(detect_contradictions))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/contradictions")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[test]
fn http_sync_push_applies_deletions() {
    with_legacy_push_env("http_sync_push_applies_deletions", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        // v0.6.0.1 — sync_push's `deletions` field removes the listed ids
        // from the receiver so peer-side tombstone fanout works for
        // scenario-10. (a2a-hermes r14.)
        let state = test_state();
        let now = Utc::now().to_rfc3339();

        let seeded_id = {
            let lock = state.lock().await;
            let mem = Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: Uuid::new_v4().to_string(),
                tier: Tier::Mid,
                namespace: "delete-fanout".into(),
                title: "to-be-deleted".into(),
                content: "body".into(),
                tags: vec![],
                priority: 5,
                confidence: 1.0,
                source: "api".into(),
                access_count: 0,
                created_at: now.clone(),
                updated_at: now.clone(),
                last_accessed_at: None,
                expires_at: None,
                metadata: serde_json::json!({"agent_id": "ai:seeder"}),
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
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(test_app_state(state.clone()));

        let body = serde_json::json!({
            "sender_agent_id": "peer-alice",
            "sender_clock": {"entries": {}},
            "memories": [],
            "deletions": [seeded_id.clone()],
            "dry_run": false
        });
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/sync/push")
                    .method("POST")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .header("x-agent-id", "local-receiver")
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
        assert_eq!(v["deleted"], 1);

        let lock = state.lock().await;
        let gone = db::get(&lock.0, &seeded_id).unwrap();
        assert!(
            gone.is_none(),
            "row should have been tombstoned by sync_push"
        );
    });
}

#[test]
fn http_sync_push_applies_incoming_links() {
    with_legacy_push_env("http_sync_push_applies_incoming_links", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        // v0.6.2 (#325) — sync_push's `links` field applies the listed
        // (source, target, relation) triples via db::create_link on the
        // receiver so peer-side link fanout works for scenario-11.
        // (a2a-hermes-v0.6.1-r15.)
        let state = test_state();
        let now = Utc::now().to_rfc3339();

        // Seed two memories on the receiver so the link has valid endpoints.
        let (m1, m2) = {
            let lock = state.lock().await;
            let m1 = Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: Uuid::new_v4().to_string(),
                tier: Tier::Mid,
                namespace: "link-fanout".into(),
                title: "source".into(),
                content: "a".into(),
                tags: vec![],
                priority: 5,
                confidence: 1.0,
                source: "api".into(),
                access_count: 0,
                created_at: now.clone(),
                updated_at: now.clone(),
                last_accessed_at: None,
                expires_at: None,
                metadata: serde_json::json!({"agent_id": "ai:seeder"}),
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
            let m1_id = db::insert(&lock.0, &m1).unwrap();
            let m2 = Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: Uuid::new_v4().to_string(),
                tier: Tier::Mid,
                namespace: "link-fanout".into(),
                title: "target".into(),
                content: "b".into(),
                tags: vec![],
                priority: 5,
                confidence: 1.0,
                source: "api".into(),
                access_count: 0,
                created_at: now.clone(),
                updated_at: now.clone(),
                last_accessed_at: None,
                expires_at: None,
                metadata: serde_json::json!({"agent_id": "ai:seeder"}),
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
            let m2_id = db::insert(&lock.0, &m2).unwrap();
            (m1_id, m2_id)
        };

        let app = Router::new()
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(test_app_state(state.clone()));

        let body = serde_json::json!({
            "sender_agent_id": "peer-alice",
            "sender_clock": {"entries": {}},
            "memories": [],
            "links": [{
                "source_id": m1,
                "target_id": m2,
                "relation": "related_to",
                "created_at": now,
            }],
            "dry_run": false
        });
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/sync/push")
                    .method("POST")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .header("x-agent-id", "local-receiver")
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
        assert_eq!(v["links_applied"], 1);

        let lock = state.lock().await;
        let links = db::get_links(&lock.0, &m1).unwrap();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].target_id, m2);
        assert_eq!(
            links[0].relation,
            crate::models::MemoryLinkRelation::RelatedTo
        );
    });
}

// v0.7.0 fix-campaign A3 (LINK-PARITY, #690) — the federation
// receive path must refuse a cycle-closing `reflects_on` edge even
// when the inbound link comes from a peer. mTLS + Ed25519 doesn't
// grant peers the right to corrupt the local reflection DAG.
#[test]
fn http_sync_push_refuses_reflection_cycle_from_peer() {
    with_legacy_push_env("http_sync_push_refuses_reflection_cycle_from_peer", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        use crate::config::{
            PermissionsMode, lock_permissions_mode_for_test,
            override_active_permissions_mode_for_test,
        };
        let _gate = lock_permissions_mode_for_test();
        override_active_permissions_mode_for_test(PermissionsMode::Off);

        let state = test_state();
        // Seed two memories on the receiver and a pre-existing
        // a --reflects_on--> b chain so a fresh b --reflects_on--> a
        // would close the cycle. #3577 — pin created_at (newer→older pre-seed)
        // and take the lineage std mutex only after the tokio DB lock
        // (CONCURRENCY-20).
        let (a_id, b_id) = {
            let lock = state.lock().await;
            let _lineage = crate::test_support::no_lineage_dag_guard();
            let a = Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: Uuid::new_v4().to_string(),
                tier: Tier::Long,
                namespace: "a3-fed-cycle".into(),
                title: "a".into(),
                content: "a".into(),
                tags: vec![],
                priority: 5,
                confidence: 1.0,
                source: "api".into(),
                access_count: 0,
                created_at: crate::test_support::LINEAGE_FIXTURE_NEWER_AT.into(),
                updated_at: crate::test_support::LINEAGE_FIXTURE_NEWER_AT.into(),
                last_accessed_at: None,
                expires_at: None,
                metadata: serde_json::json!({}),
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
            let a_id = db::insert(&lock.0, &a).unwrap();
            let b = Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: Uuid::new_v4().to_string(),
                tier: Tier::Long,
                namespace: "a3-fed-cycle".into(),
                title: "b".into(),
                content: "b".into(),
                tags: vec![],
                priority: 5,
                confidence: 1.0,
                source: "api".into(),
                access_count: 0,
                created_at: crate::test_support::LINEAGE_FIXTURE_OLDER_AT.into(),
                updated_at: crate::test_support::LINEAGE_FIXTURE_OLDER_AT.into(),
                last_accessed_at: None,
                expires_at: None,
                metadata: serde_json::json!({}),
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
            let b_id = db::insert(&lock.0, &b).unwrap();
            db::create_link(&lock.0, &a_id, &b_id, "reflects_on").unwrap();
            (a_id, b_id)
        };

        let app = Router::new()
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(test_app_state(state.clone()));
        // Link-row stamp only (Pass 0 compares memory `created_at`, pinned above).
        let now = chrono::Utc::now().to_rfc3339();
        let body = serde_json::json!({
            "sender_agent_id": "peer-alice",
            "sender_clock": {"entries": {}},
            "memories": [],
            "links": [{
                "source_id": b_id,
                "target_id": a_id,
                "relation": "reflects_on",
                "created_at": now,
            }],
            "dry_run": false
        });
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/sync/push")
                    .method("POST")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .header("x-agent-id", "local-receiver")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        // sync_push always responds 200; the cycle refusal manifests
        // as `links_applied=0` and a warn log on the receiver. The
        // load-bearing assertion is that the cycle edge did NOT land
        // in the local graph.
        assert_eq!(resp.status(), StatusCode::OK);
        let lock = state.lock().await;
        let links_from_b = db::get_links(&lock.0, &b_id).unwrap();
        let landed = links_from_b.iter().any(|l| {
            l.source_id == b_id
                && l.target_id == a_id
                && l.relation == crate::models::MemoryLinkRelation::ReflectsOn
        });
        assert!(
            !landed,
            "cycle-closing reflects_on must NOT land via sync_push"
        );
    });
}

// v0.7.0 fix-campaign A3 (LINK-PARITY, #690) — federation receive
// path: a `peer_attested` link bypasses the local K9 governance
// gate (the peer's signature is the attestation; the receiver's
// namespace policy is the peer's local concern). Unsigned inbound
// links remain gated. Documents the security model in code.
//
// Pre-A3, ALL inbound links bypassed K9 because the gate was
// MCP-only — A3 closes that with the bypass keyed on attest_level.
#[test]
fn http_sync_push_governance_bypass_on_peer_attested() {
    with_legacy_push_env("http_sync_push_governance_bypass_on_peer_attested", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        use crate::config::{
            PermissionsMode, lock_permissions_mode_for_test,
            override_active_permissions_mode_for_test,
        };
        let _gate = lock_permissions_mode_for_test();
        // K9 in Off mode — exercising the cycle-only fast path. (A
        // full peer_attested verify needs an enrolled pubkey and a
        // signed CBOR payload; that's covered by the inbound storage
        // tests in storage/mod.rs::a3_create_link_inbound_*. Here we
        // assert the wire-level happy path: a federation push lands a
        // legitimate link even when K9 governance is configured.)
        override_active_permissions_mode_for_test(PermissionsMode::Off);

        let state = test_state();
        let now = Utc::now().to_rfc3339();
        let (s_id, t_id) = {
            let lock = state.lock().await;
            let s = Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: Uuid::new_v4().to_string(),
                tier: Tier::Long,
                namespace: "a3-fed-bypass".into(),
                title: "src".into(),
                content: "src".into(),
                tags: vec![],
                priority: 5,
                confidence: 1.0,
                source: "api".into(),
                access_count: 0,
                created_at: now.clone(),
                updated_at: now.clone(),
                last_accessed_at: None,
                expires_at: None,
                metadata: serde_json::json!({}),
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
            let s_id = db::insert(&lock.0, &s).unwrap();
            let t = Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: Uuid::new_v4().to_string(),
                tier: Tier::Long,
                namespace: "a3-fed-bypass".into(),
                title: "tgt".into(),
                content: "tgt".into(),
                tags: vec![],
                priority: 5,
                confidence: 1.0,
                source: "api".into(),
                access_count: 0,
                created_at: now.clone(),
                updated_at: now.clone(),
                last_accessed_at: None,
                expires_at: None,
                metadata: serde_json::json!({}),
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
            let t_id = db::insert(&lock.0, &t).unwrap();
            (s_id, t_id)
        };

        let app = Router::new()
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(test_app_state(state.clone()));
        let body = serde_json::json!({
            "sender_agent_id": "peer-alice",
            "sender_clock": {"entries": {}},
            "memories": [],
            "links": [{
                "source_id": s_id,
                "target_id": t_id,
                "relation": "related_to",
                "created_at": now,
            }],
            "dry_run": false
        });
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/sync/push")
                    .method("POST")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .header("x-agent-id", "local-receiver")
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
        assert_eq!(v["links_applied"], 1);
    });
}

// Note: `http_sync_since_streams_new_memories_only` and
// `http_sync_since_includes_s39_diagnostic_fields` moved to
// `tests/federation_outbound_scope_serve_9996.rs` so lib tests do not mutate
// process env for signed scoped pulls (#10026 M2 / `check-test-env-lock.sh` arm d).

#[tokio::test]
async fn sync_since_rejects_garbage_timestamp_with_400() {
    // Red-team #247 — `since=garbage` previously returned 200 with all
    // memories. Now must return 400 with a clear error.
    // #1789 — this asserts downstream timestamp validation, not enrollment;
    // opt back to permissive so the flipped secure default doesn't 401 first.
    let _fed = PermissiveFedEnv::new();
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/sync/since", axum_get(sync_since))
        .with_state(test_app_state(state));

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/sync/since?since=not-a-date")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["error"].as_str().unwrap().contains("RFC 3339"));
}

#[tokio::test]
async fn sync_state_observe_is_monotonic() {
    // Phase 3 — clock advancement must never go backwards.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let older = "2020-01-01T00:00:00+00:00";
    let newer = "2026-04-17T00:00:00+00:00";

    db::sync_state_observe(&conn, "local", "peer-a", newer).unwrap();
    // A subsequent older observation must NOT overwrite.
    db::sync_state_observe(&conn, "local", "peer-a", older).unwrap();
    let clock = db::sync_state_load(&conn, "local").unwrap();
    assert_eq!(clock.latest_from("peer-a"), Some(newer));
}

#[tokio::test]
async fn api_key_no_key_configured_allows_all() {
    let app = auth_app(None);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn api_key_valid_header_allows() {
    let app = auth_app(Some("secret123"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .header("x-api-key", "secret123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}
