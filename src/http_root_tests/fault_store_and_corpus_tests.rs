// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(unused_imports, clippy::too_many_lines)]
#![allow(clippy::await_holding_lock)]
use crate::config::ResolvedTtl;
use crate::db;
use crate::handlers::test_harness::*;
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

/// B17-B2 review (3712a9bc): mock SAL adapter that injects get/probe
/// faults and counts mutating calls so 503 cannot still delete.
#[cfg(feature = "sal")]
struct B17B2FaultStore {
    get_fault: bool,
    probe_fault: bool,
    delete_calls: std::sync::atomic::AtomicUsize,
    forget_calls: std::sync::atomic::AtomicUsize,
    update_calls: std::sync::atomic::AtomicUsize,
}

#[cfg(feature = "sal")]
impl B17B2FaultStore {
    fn get_fault() -> Self {
        Self {
            get_fault: true,
            probe_fault: false,
            delete_calls: std::sync::atomic::AtomicUsize::new(0),
            forget_calls: std::sync::atomic::AtomicUsize::new(0),
            update_calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }
    fn probe_fault() -> Self {
        Self {
            get_fault: false,
            probe_fault: true,
            delete_calls: std::sync::atomic::AtomicUsize::new(0),
            forget_calls: std::sync::atomic::AtomicUsize::new(0),
            update_calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

#[cfg(feature = "sal")]
#[async_trait::async_trait]
impl crate::store::MemoryStoreCore for B17B2FaultStore {
    fn capabilities(&self) -> crate::store::Capabilities {
        crate::store::Capabilities::empty()
    }

    async fn store(
        &self,
        _ctx: &crate::store::CallerContext,
        mem: &crate::models::Memory,
    ) -> crate::store::StoreResult<String> {
        Ok(mem.id.clone())
    }

    async fn get(
        &self,
        _ctx: &crate::store::CallerContext,
        id: &str,
    ) -> crate::store::StoreResult<crate::models::Memory> {
        if self.get_fault {
            return Err(crate::store::StoreError::BackendUnavailable {
                backend: "mock".into(),
                sqlstate: None,
                detail: "injected fault".into(),
            });
        }
        Err(crate::store::StoreError::NotFound { id: id.to_string() })
    }

    async fn update(
        &self,
        _ctx: &crate::store::CallerContext,
        _id: &str,
        _patch: crate::store::UpdatePatch,
    ) -> crate::store::StoreResult<()> {
        self.update_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    async fn delete(
        &self,
        _ctx: &crate::store::CallerContext,
        _id: &str,
    ) -> crate::store::StoreResult<()> {
        self.delete_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    async fn list(
        &self,
        _ctx: &crate::store::CallerContext,
        _filter: &crate::store::Filter,
    ) -> crate::store::StoreResult<Vec<crate::models::Memory>> {
        Ok(vec![])
    }

    async fn search(
        &self,
        _ctx: &crate::store::CallerContext,
        _query: &str,
        _filter: &crate::store::Filter,
    ) -> crate::store::StoreResult<Vec<crate::models::Memory>> {
        Ok(vec![])
    }

    async fn verify(
        &self,
        _ctx: &crate::store::CallerContext,
        id: &str,
    ) -> crate::store::StoreResult<crate::store::VerifyReport> {
        Ok(crate::store::VerifyReport {
            memory_id: id.to_string(),
            integrity_ok: true,
            findings: vec![],
            signature_verified: false,
            cid_ok: None,
            cid_mismatch: None,
        })
    }

    async fn link(
        &self,
        _ctx: &crate::store::CallerContext,
        _link: &crate::models::MemoryLink,
    ) -> crate::store::StoreResult<()> {
        Ok(())
    }

    async fn list_links(
        &self,
        _namespace: Option<&str>,
    ) -> crate::store::StoreResult<Vec<crate::models::MemoryLink>> {
        Ok(vec![])
    }
}

#[cfg(feature = "sal")]
impl crate::store::MemoryStoreBatchEmbed for B17B2FaultStore {}

#[cfg(feature = "sal")]
impl crate::store::MemoryStoreSafety for B17B2FaultStore {}

#[cfg(feature = "sal")]
#[async_trait::async_trait]
impl crate::store::MemoryStoreIdentity for B17B2FaultStore {
    async fn register_agent(
        &self,
        _ctx: &crate::store::CallerContext,
        _agent: &crate::models::AgentRegistration,
    ) -> crate::store::StoreResult<()> {
        Ok(())
    }
}

#[cfg(feature = "sal")]
impl crate::store::MemoryStoreCoordination for B17B2FaultStore {}

#[cfg(feature = "sal")]
#[async_trait::async_trait]
impl crate::store::MemoryStoreGovernance for B17B2FaultStore {
    async fn resolve_governance_policy(
        &self,
        _namespace: &str,
    ) -> crate::store::StoreResult<Option<crate::models::GovernancePolicy>> {
        if self.probe_fault {
            Err(crate::store::StoreError::BackendUnavailable {
                backend: "mock".into(),
                sqlstate: None,
                detail: "injected fault".into(),
            })
        } else {
            Ok(None)
        }
    }
}

#[cfg(feature = "sal")]
#[async_trait::async_trait]
impl crate::store::MemoryStoreArchivePortability for B17B2FaultStore {
    async fn read_atom_columns(
        &self,
        _ctx: &crate::store::CallerContext,
        _ids: &[String],
    ) -> crate::store::StoreResult<Vec<crate::portability::dto::AtomColumnsDto>> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "READ_ATOM_COLUMNS".to_string(),
        })
    }

    async fn apply_atom_columns(
        &self,
        _ctx: &crate::store::CallerContext,
        _entries: &[crate::portability::dto::AtomColumnsDto],
    ) -> crate::store::StoreResult<crate::portability::atom_columns::AtomColumnsApplied> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "APPLY_ATOM_COLUMNS".to_string(),
        })
    }

    async fn import_rows(
        &self,
        _ctx: &crate::store::CallerContext,
        _req: crate::store::AdminImportRequest,
    ) -> crate::store::StoreResult<crate::store::AdminImportOutcome> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "IMPORT_ROWS".to_string(),
        })
    }
}

#[cfg(feature = "sal")]
impl crate::store::MemoryStoreIntrospectionKg for B17B2FaultStore {}

#[cfg(feature = "sal")]
#[async_trait::async_trait]
impl crate::store::MemoryStoreCognition for B17B2FaultStore {
    async fn forget(
        &self,
        _ctx: &crate::store::CallerContext,
        _namespace: Option<&str>,
        _pattern: Option<&str>,
        _tier: Option<&crate::models::Tier>,
        _archive: bool,
    ) -> crate::store::StoreResult<usize> {
        self.forget_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(0)
    }

    async fn forget_distinct_namespaces(
        &self,
        _pattern: Option<&str>,
        _tier: Option<&crate::models::Tier>,
    ) -> crate::store::StoreResult<Vec<String>> {
        if self.probe_fault {
            Ok(vec!["fault-ns".to_string()])
        } else {
            Ok(vec![])
        }
    }
}

#[cfg(feature = "sal")]
impl crate::store::MemoryStoreFederation for B17B2FaultStore {}

#[cfg(feature = "sal")]
impl crate::store::MemoryStoreOffload for B17B2FaultStore {}

#[cfg(feature = "sal")]
impl crate::store::MemoryStore for B17B2FaultStore {}

#[cfg(feature = "sal")]
fn b17_b2_state_with_store(
    store: Arc<dyn crate::store::MemoryStore>,
    backend: StorageBackend,
    admins: Vec<String>,
) -> AppState {
    let mut state = test_app_state(test_state());
    state.store = store;
    state.storage_backend = backend;
    state.admin_agent_ids = Arc::new(admins);
    state
}

/// #3227 — policy-probe Err is 503 and forget does not run.
#[cfg(feature = "sal")]
#[tokio::test]
async fn forget_policy_probe_fault_is_503_and_does_not_delete_3227() {
    use std::sync::atomic::Ordering;
    let store = Arc::new(B17B2FaultStore::probe_fault());
    let app = Router::new()
        .route("/api/v1/forget", axum_post(forget_memories))
        .with_state(b17_b2_state_with_store(
            store.clone(),
            StorageBackend::Sqlite,
            vec!["alice".to_string()],
        ));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/forget")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "alice")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "pattern": "alpha" })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "#3227: probe fault must 503"
    );
    assert_eq!(
        store.forget_calls.load(Ordering::SeqCst),
        0,
        "#3227: forget must not run after a probe fault"
    );
}

/// #3228 — postgres DELETE pre-get non-NotFound Err is 503 and delete
/// does not run.
#[cfg(feature = "sal")]
#[tokio::test]
async fn postgres_delete_pre_get_fault_is_503_and_does_not_delete_3228() {
    use std::sync::atomic::Ordering;
    let store = Arc::new(B17B2FaultStore::get_fault());
    let app = Router::new()
        .route(
            "/api/v1/memories/{id}",
            axum::routing::delete(delete_memory),
        )
        .with_state(b17_b2_state_with_store(
            store.clone(),
            StorageBackend::Postgres,
            vec!["alice".to_string()],
        ));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/mem-3228")
                .method("DELETE")
                .header("x-agent-id", "alice")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "#3228: pre-get fault must 503"
    );
    assert_eq!(
        store.delete_calls.load(Ordering::SeqCst),
        0,
        "#3228: delete must not run after a pre-get fault"
    );
}

/// PR 9390 L2 — a store error on the PUT pre-get is the error, never "not
/// visible": the route answers the backend's 503 and the update never runs.
#[cfg(feature = "sal")]
#[tokio::test]
async fn postgres_update_pre_get_fault_is_503_and_does_not_update_9390() {
    use std::sync::atomic::Ordering;
    let store = Arc::new(B17B2FaultStore::get_fault());
    let app = Router::new()
        .route("/api/v1/memories/{id}", axum::routing::put(update_memory))
        .with_state(b17_b2_state_with_store(
            store.clone(),
            StorageBackend::Postgres,
            vec!["alice".to_string()],
        ));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/mem-9390")
                .method("PUT")
                .header("x-agent-id", "alice")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"content":"overwrite-9390"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "PR 9390 L2: a pre-get fault answers its own status"
    );
    assert_eq!(
        store.update_calls.load(Ordering::SeqCst),
        0,
        "PR 9390 L2: update must not run after a pre-get fault"
    );
}

/// #3225 — namespace-governance Pending (not K9) returns 202.
#[cfg(feature = "sal")]
#[tokio::test]
async fn http_capture_turn_namespace_governance_pending_returns_202() {
    let _gate = pin_governance_enforce_for_test();
    crate::governance::clear_active_permission_rules_for_test();
    let f = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let path = f.path().to_path_buf();
    let conn = crate::db::open(&path).unwrap();
    let ns = "gov-capture-3225";
    // seed_governance_policy talks to a Db mutex; seed the same file
    // the SAL store will open.
    drop(conn);
    {
        let db: Db = Arc::new(Mutex::new((
            crate::db::open(&path).unwrap(),
            path.clone(),
            ResolvedTtl::default(),
            true,
        )));
        seed_governance_policy(
            &db,
            ns,
            serde_json::json!({
                "write": "approve",
                "delete": "owner",
                "promote": "any",
                "approver": "human",
            }),
        )
        .await;
    }
    let store: Arc<dyn crate::store::MemoryStore> =
        Arc::new(crate::store::sqlite::SqliteStore::open(&path).unwrap());
    let db: Db = Arc::new(Mutex::new((
        crate::db::open(&path).unwrap(),
        path,
        ResolvedTtl::default(),
        true,
    )));
    let mut state = b17_b2_state_with_store(store, StorageBackend::Sqlite, vec!["alice".into()]);
    state.db = db;
    let app = Router::new()
        .route("/api/v1/capture_turn", axum_post(capture_turn))
        .with_state(state);
    let (status, payload) = post_capture_turn(
        &app,
        "alice",
        &json!({
            "host_session_id": "sess-3225-pending",
            "host_turn_index": 0,
            "role": "user",
            "content": "queued capture, not stored",
            "namespace": ns
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "#3225: namespace-gov Pending must be 202, got {status} {payload}"
    );
    assert_eq!(payload["status"].as_str(), Some("pending"));
    assert_eq!(payload["action"].as_str(), Some("capture_turn"));
    assert!(payload["pending_id"].is_string(), "pending_id: {payload}");
}

// ---------------------------------------------------------------------------
// #1579 B4 — gzip response compression + TOON format negotiation
// ---------------------------------------------------------------------------

/// Seed `n` memories whose content matches the `b4 corpus` recall /
/// search queries below.
async fn seed_b4_corpus(state: &Db, n: usize) {
    let lock = state.lock().await;
    let now = Utc::now();
    for i in 0..n {
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "b4-test".into(),
            title: format!("b4 corpus row {i}"),
            content: format!(
                "gzip toon corpus row {i} with enough repeated filler text to make \
                 compression worthwhile — filler filler filler filler filler filler"
            ),
            tags: vec!["b4".into()],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.to_rfc3339(),
            updated_at: now.to_rfc3339(),
            last_accessed_at: None,
            expires_at: None,
            // #910 — collective scope so the anonymous HTTP caller in
            // these fixtures passes the visibility filter (same
            // convention as `insert_test_memory`).
            metadata: serde_json::json!({"scope": "collective", "agent_id": "b4-tester"}),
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

/// Full production router (every middleware layer, incl. the #1579 B4
/// `CompressionLayer`) over the shared test fixtures.
fn full_router(state: Db) -> axum::Router {
    crate::build_router(
        ApiKeyState {
            key: None,
            mtls_enforced: false,
            ..Default::default()
        },
        test_app_state(state),
    )
}

/// #1579 B4 — a recall response is gzip-coded when (and only when)
/// the caller advertises `Accept-Encoding: gzip`, and the compressed
/// body is materially smaller than the identity body.
#[tokio::test]
async fn issue_1579_b4_gzip_round_trip_honors_accept_encoding() {
    let state = test_state();
    seed_b4_corpus(&state, 20).await;
    let app = full_router(state);

    // Identity request — no Accept-Encoding → no content-encoding.
    let resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/recall?context=gzip%20toon%20corpus&namespace=b4-test&limit=20")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()
            .get(axum::http::header::CONTENT_ENCODING)
            .is_none(),
        "no Accept-Encoding → identity response"
    );
    let identity_body = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&identity_body).unwrap();
    assert!(v["count"].as_u64().unwrap() > 0, "fixture must recall rows");

    // Gzip request — Accept-Encoding: gzip → content-encoding: gzip +
    // gzip magic bytes + a materially smaller body.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/recall?context=gzip%20toon%20corpus&namespace=b4-test&limit=20")
                .method("GET")
                .header(axum::http::header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(axum::http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip"),
        "Accept-Encoding: gzip must produce a gzip-coded response"
    );
    let gzip_body = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    assert!(
        gzip_body.len() >= 2 && gzip_body[0] == 0x1f && gzip_body[1] == 0x8b,
        "gzip body must start with the gzip magic bytes"
    );
    assert!(
        gzip_body.len() < identity_body.len(),
        "gzip body ({}) must be smaller than identity body ({})",
        gzip_body.len(),
        identity_body.len()
    );
    eprintln!(
        "issue_1579_b4 measured recall response: identity={}B gzip={}B ({:.1}x)",
        identity_body.len(),
        gzip_body.len(),
        identity_body.len() as f64 / gzip_body.len() as f64
    );
}

/// #1579 B4 — the SSE `/api/v1/approvals/stream` surface must NOT be
/// gzip-coded even when the caller advertises gzip: the
/// CompressionLayer's default `NotForContentType` predicate exempts
/// `text/event-stream` so events flush immediately instead of
/// buffering inside a gzip stream.
#[tokio::test]
async fn issue_1579_b4_sse_stream_is_not_gzip_compressed() {
    let state = test_state();
    let app = full_router(state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/approvals/stream")
                .method("GET")
                .header(axum::http::header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.split(';').next().unwrap_or(s).trim().to_string()),
        Some("text/event-stream".to_string()),
        "fixture must actually hit the SSE surface"
    );
    assert!(
        resp.headers()
            .get(axum::http::header::CONTENT_ENCODING)
            .is_none(),
        "SSE stream must never be gzip-coded"
    );
}

/// #1579 B4 — `format=toon_compact` on HTTP recall returns the TOON
/// envelope as `text/plain`, materially smaller than the JSON default.
#[tokio::test]
async fn issue_1579_b4_recall_format_toon_compact() {
    let state = test_state();
    seed_b4_corpus(&state, 10).await;
    let app = Router::new()
        .route("/api/v1/recall", axum_get(recall_memories_get))
        .with_state(test_app_state(state));

    let json_resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/recall?context=gzip%20toon%20corpus&namespace=b4-test&limit=10")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(json_resp.status(), StatusCode::OK);
    let json_body = axum::body::to_bytes(json_resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/recall?context=gzip%20toon%20corpus&namespace=b4-test&limit=10&format=toon_compact")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .starts_with("text/plain"),
        "TOON responses are text/plain"
    );
    let toon_body = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let toon = String::from_utf8(toon_body.to_vec()).unwrap();
    assert!(
        toon.contains("memories["),
        "TOON header line expected: {toon}"
    );
    assert!(toon.contains("b4 corpus row"), "TOON rows expected: {toon}");
    assert!(
        toon_body.len() < json_body.len(),
        "toon_compact ({}) must be smaller than the JSON envelope ({})",
        toon_body.len(),
        json_body.len()
    );
    eprintln!(
        "issue_1579_b4 measured recall response: json={}B toon_compact={}B ({:.0}% smaller)",
        json_body.len(),
        toon_body.len(),
        (1.0 - toon_body.len() as f64 / json_body.len() as f64) * 100.0
    );
}

/// #1579 B4 — `format=toon` (non-compact) works on recall, and an
/// invalid `format` value is a 400 carrying the SSOT message.
#[tokio::test]
async fn issue_1579_b4_recall_format_toon_and_invalid() {
    let state = test_state();
    seed_b4_corpus(&state, 3).await;
    let app = Router::new()
        .route("/api/v1/recall", axum_get(recall_memories_get))
        .with_state(test_app_state(state));

    let resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/recall?context=gzip%20toon%20corpus&namespace=b4-test&format=toon")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let toon = String::from_utf8(body.to_vec()).unwrap();
    // Non-compact column set includes created_at.
    assert!(
        toon.contains("created_at"),
        "non-compact TOON expected: {toon}"
    );

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/recall?context=gzip%20toon%20corpus&namespace=b4-test&format=yaml")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        v["error"].as_str().unwrap(),
        crate::toon::invalid_format_msg("yaml"),
        "400 must carry the SSOT invalid-format message"
    );
}

/// #1579 B4 — `format` negotiation on HTTP search: toon_compact +
/// invalid value, plus json-by-default.
#[tokio::test]
async fn issue_1579_b4_search_format_negotiation() {
    let state = test_state();
    seed_b4_corpus(&state, 5).await;
    let app = Router::new()
        .route("/api/v1/search", axum_get(search_memories))
        .with_state(test_app_state(state));

    // Default stays JSON.
    let resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/search?q=gzip&namespace=b4-test")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(v["count"].as_u64().unwrap() > 0, "fixture must match rows");

    // toon_compact returns the TOON text envelope.
    let resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/search?q=gzip&namespace=b4-test&format=toon_compact")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let toon = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        toon.contains("memories["),
        "search TOON normalizes results: {toon}"
    );
    assert!(toon.contains("b4 corpus row"));

    // Invalid format → 400 + SSOT message.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/search?q=gzip&namespace=b4-test&format=xml")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        v["error"].as_str().unwrap(),
        crate::toon::invalid_format_msg("xml")
    );
}

// #3379 — direct HTTP handler tests run even without SAL features.
#[tokio::test]
async fn http_share_masks_hidden_and_missing_sources_3379() {
    let app = test_app_state(test_state());
    let source = Memory {
        id: Uuid::new_v4().to_string(),
        namespace: "notes".to_string(),
        title: "private share source".to_string(),
        content: "private content".to_string(),
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        metadata: json!({"agent_id": "ai:alice", "scope": "private"}),
        ..Memory::default()
    };
    db::insert(&app.db.lock().await.0, &source).expect("seed source");
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(crate::HEADER_AGENT_ID, "ai:bob".parse().expect("header"));
    for id in [&source.id, &Uuid::new_v4().to_string()] {
        let response = crate::handlers::share::share_memory(
            axum::extract::State(app.clone()),
            headers.clone().into(),
            Json(crate::handlers::share::ShareBody {
                source_memory_id: id.clone(),
                target_agent_id: "ai:carol".to_string(),
                why_trace: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).expect("JSON"),
            json!({"error": "not found"})
        );
    }
    let count: i64 = app
        .db
        .lock()
        .await
        .0
        .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
        .expect("count");
    assert_eq!(count, 1, "refused shares cannot write");
}

#[tokio::test]
async fn http_share_owner_allowed_collective_reader_refused_3379() {
    let app = test_app_state(test_state());
    let source = Memory {
        id: Uuid::new_v4().to_string(),
        namespace: "notes".to_string(),
        title: "collective share source".to_string(),
        content: "shared content".to_string(),
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        metadata: json!({"agent_id": "ai:alice", "scope": "collective"}),
        ..Memory::default()
    };
    db::insert(&app.db.lock().await.0, &source).expect("seed source");
    for (caller, status) in [
        ("ai:bob", StatusCode::FORBIDDEN),
        ("ai:alice", StatusCode::OK),
    ] {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(crate::HEADER_AGENT_ID, caller.parse().expect("header"));
        let response = crate::handlers::share::share_memory(
            axum::extract::State(app.clone()),
            headers.into(),
            Json(crate::handlers::share::ShareBody {
                source_memory_id: source.id.clone(),
                target_agent_id: "ai:carol".to_string(),
                why_trace: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(response.status(), status, "caller {caller}");
    }
}

/// #4400 (s4400 F1) — a latched audit trail refuses a federation push with the
/// same retryable `503 AUDIT_TRAIL_UNAVAILABLE` on BOTH receive paths: the
/// sqlite chokepoint (`refuse_if_record_stopped`) and the postgres chokepoint
/// (`sync_push_via_store`). Red before the F1 fold: the postgres branch
/// answered 200 with every item skipped.
#[test]
fn a_latched_audit_trail_refuses_sync_push_on_both_backends_4400() {
    with_legacy_push_env(
        "a_latched_audit_trail_refuses_sync_push_on_both_backends_4400",
        async {
            let _fed = PermissiveFedEnv::new();
            let _sink = crate::audit::sink_test_lock();
            #[cfg(feature = "sal")]
            let backends = [StorageBackend::Sqlite, StorageBackend::Postgres];
            #[cfg(not(feature = "sal"))]
            let backends = [StorageBackend::Sqlite];
            for backend in backends {
                let _latch = crate::audit::fail_closed_latch_for_test();
                let mut app_state = test_app_state(test_state());
                app_state.storage_backend = backend;
                let app = Router::new()
                    .route("/api/v1/sync/push", axum_post(sync_push))
                    .with_state(app_state);
                let now = Utc::now().to_rfc3339();
                let body = serde_json::json!({
                    "sender_agent_id": "peer-alice",
                    "sender_clock": {"entries": {}},
                    "memories": [{
                        "id": Uuid::new_v4().to_string(),
                        "tier": Tier::Long.as_str(),
                        "namespace": "t4400",
                        "title": "pushed while latched",
                        "content": "c",
                        "tags": [],
                        "priority": 5,
                        "confidence": 1.0,
                        "source": "api",
                        "access_count": 0,
                        "created_at": now,
                        "updated_at": now,
                        "last_accessed_at": null,
                        "expires_at": null,
                        "metadata": {"agent_id": "peer-alice"}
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
                let status = resp.status();
                let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .unwrap();
                let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
                assert_eq!(
                    status,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{backend:?}: a latched receiver refuses the push: {v}"
                );
                assert_eq!(
                    v["code"],
                    crate::errors::error_codes::AUDIT_TRAIL_UNAVAILABLE,
                    "{backend:?}: {v}"
                );
            }
        },
    );
}
