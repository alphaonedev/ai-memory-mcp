// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use crate::embeddings::Embed;

use super::app_state::{AppState, StorageBackend, family_descriptors};
use super::auth_helpers::constant_time_eq;
use super::db_op::{DbOpError, flatten_db_op, panic_payload_detail};
use super::json_extractor::extract_missing_fields;

#[test]
fn constant_time_eq_handles_equal_and_diff_inputs() {
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(!constant_time_eq(b"abc", b"abcd"));
    assert!(constant_time_eq(b"", b""));
}

#[test]
fn constant_time_eq_no_length_short_circuit_1060() {
    // v0.7.0 #1060 (Agent-2 #7) — pin the post-fix invariant:
    // length-mismatch comparison must NOT short-circuit on len
    // alone. Pre-#1060 the function returned `false` immediately
    // when `a.len() != b.len()`, leaking the configured key's
    // exact byte length via timing. Post-#1060 the compare runs
    // over `max(a.len(), b.len())` bytes regardless, and the
    // length mismatch is OR'd into the diff accumulator.
    //
    // We pin the algorithmic shape by asserting the structural
    // properties:
    //
    // - `("abc", "abcd")` and `("abcd", "abc")` both return false
    //   (length mismatch detected).
    // - `("abc", "abc")` returns true (no diff).
    // - Empty vs empty returns true.
    // - Empty vs non-empty returns false (len mismatch).
    // - Differing length AND differing bytes returns false.
    assert!(!constant_time_eq(b"abc", b"abcd"));
    assert!(!constant_time_eq(b"abcd", b"abc"));
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(constant_time_eq(b"", b""));
    assert!(!constant_time_eq(b"", b"x"));
    assert!(!constant_time_eq(b"xxxx", b"yy"));
    // Edge case: same byte sequence ends in same byte but
    // shorter slice — must still detect the mismatch via the
    // zero-fill XOR.
    assert!(!constant_time_eq(b"aa", b"aaaa"));
}

#[test]
fn storage_backend_as_str_round_trip() {
    assert_eq!(StorageBackend::Sqlite.as_str(), "sqlite");
    assert_eq!(StorageBackend::Postgres.as_str(), "postgres");
}

#[test]
fn family_descriptors_returns_eight_entries() {
    // Order must match Family::all() declaration order — see the
    // upstream `family_descriptors` doc comment.
    let d = family_descriptors();
    assert_eq!(d.len(), 8, "expected 8 family descriptors, got {}", d.len());
    // Every descriptor is a non-empty English sentence.
    for (family, text) in d {
        assert!(!text.is_empty(), "descriptor for {family:?} is empty");
        assert!(
            text.len() > 20,
            "descriptor for {family:?} too short: {text}"
        );
    }
}

#[test]
fn precompute_family_embeddings_no_embedder_returns_empty() {
    // The fast path of `precompute_family_embeddings`: when the
    // embedder is `None` (keyword tier or load failure) the
    // function returns an empty vector and never touches the
    // descriptor list. Pin the contract here so a future refactor
    // that swaps the early return for a panic catches the test.
    let out = AppState::precompute_family_embeddings(None);
    assert!(out.is_empty());
}

#[test]
fn extract_missing_fields_finds_single_field() {
    let msg = "Failed to deserialize the JSON body: missing field `content` at line 1 column 14";
    let fields = extract_missing_fields(msg);
    assert_eq!(fields, vec!["content".to_string()]);
}

#[test]
fn extract_missing_fields_finds_multiple_fields() {
    let msg = "missing field `title` and missing field `content`";
    let fields = extract_missing_fields(msg);
    assert_eq!(fields, vec!["title".to_string(), "content".to_string()]);
}

#[test]
fn extract_missing_fields_dedups_repeats() {
    let msg = "missing field `name` ... missing field `name` again";
    let fields = extract_missing_fields(msg);
    assert_eq!(fields, vec!["name".to_string()]);
}

#[test]
fn extract_missing_fields_returns_empty_for_clean_message() {
    assert!(extract_missing_fields("no missing fields here").is_empty());
}

#[test]
fn extract_missing_fields_rejects_non_identifier_content() {
    // The function light-validates so a hostile body cannot smuggle
    // arbitrary content into the response envelope.
    let msg = "missing field `<script>` injection attempt";
    let fields = extract_missing_fields(msg);
    // The `<script>` payload contains `<` and `>` which are not
    // ascii_alphanumeric / _ / - so the field is dropped.
    assert!(fields.is_empty(), "non-ident content must be rejected");
}

#[test]
fn extract_missing_fields_accepts_underscores_and_dashes() {
    let msg = "missing field `agent_id-x` here";
    let fields = extract_missing_fields(msg);
    assert_eq!(fields, vec!["agent_id-x".to_string()]);
}

#[test]
fn extract_missing_fields_handles_unterminated_backtick() {
    // No trailing backtick → break the loop without panicking.
    let msg = "missing field `unterminated";
    let fields = extract_missing_fields(msg);
    assert!(fields.is_empty());
}

#[test]
fn panic_payload_detail_handles_owned_string_and_non_string() {
    let owned = String::from("owned worker panic");
    assert_eq!(panic_payload_detail(&owned), "owned worker panic");
    assert_eq!(panic_payload_detail(&42_u32), "non-string panic payload");
}

#[test]
fn db_op_error_display_and_flatten_dispatch_failure() {
    let panicked = DbOpError::ClosurePanicked("boom".to_string()).to_string();
    assert!(panicked.contains("database worker panicked: boom"));
    let join = DbOpError::WorkerJoin("cancelled".to_string()).to_string();
    assert!(join.contains("database worker did not complete: cancelled"));
    let orphaned = DbOpError::OrphanedTransaction.to_string();
    assert!(orphaned.contains("open write transaction"));
    let unclearable = DbOpError::WriterTransactionUnclearable("locked".to_string()).to_string();
    assert!(unclearable.contains("could not be rolled back: locked"));

    let flattened: Result<(), anyhow::Error> = flatten_db_op(Err(DbOpError::OrphanedTransaction));
    let err = flattened.expect_err("dispatch error must propagate");
    assert!(err.to_string().contains("open write transaction"));
}

#[test]
fn precompute_family_embeddings_embed_error_returns_empty() {
    struct FailingEmbed;
    impl Embed for FailingEmbed {
        fn embed(&self, _text: &str) -> anyhow::Result<Vec<f32>> {
            anyhow::bail!("simulated embed failure")
        }
    }
    let out = AppState::precompute_family_embeddings(Some(&FailingEmbed));
    assert!(out.is_empty());
}

#[tokio::test]
async fn api_key_auth_rejects_removed_query_string_key_2032() {
    use crate::handlers::{ApiKeyState, api_key_auth};
    use axum::http::StatusCode;
    use tower::ServiceExt;

    let configured = String::from("k-2032-header-only");
    let auth = ApiKeyState {
        key: Some(configured.clone()),
        ..Default::default()
    };
    let app = axum::Router::new()
        .route("/protected", axum::routing::get(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(auth, api_key_auth));
    let req = axum::http::Request::builder()
        .uri(format!("/protected?api_key={configured}"))
        .body(axum::body::Body::empty())
        .expect("build request");
    let resp = app.oneshot(req).await.expect("dispatch request");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_key_auth_covers_keyless_health_mtls_and_per_agent_modes() {
    use crate::config::HttpIdentityMode;
    use crate::handlers::identity_binding::{EnrolledAgentKeys, api_key_sha256_hex};
    use crate::handlers::{ApiKeyState, api_key_auth};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use std::collections::HashMap;
    use std::sync::Arc;
    use tower::ServiceExt;

    let router_with = |auth: ApiKeyState| {
        axum::Router::new()
            .route(
                "/echo",
                axum::routing::get(|req: Request<Body>| async move {
                    req.headers()
                        .get(crate::HEADER_AGENT_ID)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string()
                }),
            )
            .route("/api/v1/health", axum::routing::get(|| async { "ok" }))
            .route("/api/v1/sync/push", axum::routing::post(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(auth, api_key_auth))
    };

    // 1. Keyless mode allows requests through.
    let resp = router_with(ApiKeyState::default())
        .oneshot(Request::builder().uri("/echo").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Health endpoint exempt when key configured.
    let global_auth = ApiKeyState {
        key: Some("g-secret".to_string()),
        ..Default::default()
    };
    let resp = router_with(global_auth.clone())
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. mTLS bypass applies to /api/v1/sync/*.
    let mtls_auth = ApiKeyState {
        key: Some("g-secret".to_string()),
        mtls_enforced: true,
        ..Default::default()
    };
    let resp = router_with(mtls_auth)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/sync/push")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 4. Matching global header passes; missing/wrong return 401.
    let resp_ok = router_with(global_auth.clone())
        .oneshot(
            Request::builder()
                .uri("/echo")
                .header(crate::HEADER_API_KEY, "g-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);

    let resp_miss = router_with(global_auth.clone())
        .oneshot(Request::builder().uri("/echo").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp_miss.status(), StatusCode::UNAUTHORIZED);

    let resp_bad = router_with(global_auth)
        .oneshot(
            Request::builder()
                .uri("/echo")
                .header(crate::HEADER_API_KEY, "wrong")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_bad.status(), StatusCode::UNAUTHORIZED);

    // 5. Per-agent key binding under Enforce (403), Advisory (rewrites header), and Off.
    let agent_token = "tok-agent-alice";
    let mut enrolled = HashMap::new();
    enrolled.insert(api_key_sha256_hex(agent_token), "alice".to_string());
    let enrolled = Arc::new(EnrolledAgentKeys::from_map(enrolled));

    let enforce_auth = ApiKeyState {
        key: Some("g-secret".to_string()),
        enrolled_agent_keys: Arc::clone(&enrolled),
        identity_mode: HttpIdentityMode::Enforce,
        ..Default::default()
    };
    let resp_403 = router_with(enforce_auth)
        .oneshot(
            Request::builder()
                .uri("/echo")
                .header(crate::HEADER_API_KEY, agent_token)
                .header(crate::HEADER_AGENT_ID, "bob")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_403.status(), StatusCode::FORBIDDEN);

    let advisory_auth = ApiKeyState {
        key: Some("g-secret".to_string()),
        enrolled_agent_keys: Arc::clone(&enrolled),
        identity_mode: HttpIdentityMode::Advisory,
        ..Default::default()
    };
    let resp_adv = router_with(advisory_auth)
        .oneshot(
            Request::builder()
                .uri("/echo")
                .header(crate::HEADER_API_KEY, agent_token)
                .header(crate::HEADER_AGENT_ID, "bob")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_adv.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp_adv.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(body.as_ref(), b"alice");

    let off_auth = ApiKeyState {
        key: Some("g-secret".to_string()),
        enrolled_agent_keys: enrolled,
        identity_mode: HttpIdentityMode::Off,
        ..Default::default()
    };
    let resp_off = router_with(off_auth)
        .oneshot(
            Request::builder()
                .uri("/echo")
                .header(crate::HEADER_API_KEY, agent_token)
                .header(crate::HEADER_AGENT_ID, "bob")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_off.status(), StatusCode::OK);
    let body_off = axum::body::to_bytes(resp_off.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(body_off.as_ref(), b"bob");
}

#[tokio::test]
async fn health_metrics_sqlite_liveness_and_db_op_error_paths() {
    use super::health_status_code;
    use crate::background::fts_integrity::Verdict;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    // All 4 status-code combinations.
    assert_eq!(health_status_code(true, Verdict::Ok), StatusCode::OK);
    assert_eq!(health_status_code(true, Verdict::Pending), StatusCode::OK);
    assert_eq!(
        health_status_code(true, Verdict::Failed),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        health_status_code(false, Verdict::Ok),
        StatusCode::SERVICE_UNAVAILABLE
    );

    // flatten_db_op Ok(Ok) and Ok(Err) arms + Error::source().
    let ok_val: Result<u32, anyhow::Error> = flatten_db_op(Ok(Ok(7)));
    assert_eq!(ok_val.unwrap(), 7);
    let inner_err: Result<u32, anyhow::Error> = flatten_db_op(Ok(Err(anyhow::anyhow!("boom"))));
    assert!(inner_err.unwrap_err().to_string().contains("boom"));
    assert!(std::error::Error::source(&DbOpError::OrphanedTransaction).is_none());

    // Empty in-memory DB without schema exercises ping Ok + fts_probe Err branch.
    let raw_conn = crate::storage::open_unmigrated(std::path::Path::new(":memory:")).unwrap();
    let raw_db = Arc::new(Mutex::new((
        raw_conn,
        std::path::PathBuf::new(),
        crate::config::ResolvedTtl::default(),
        false,
    )));
    let raw_state = crate::handlers::tests::test_app_state(raw_db);
    let (conn_ok, fts_state) = super::sqlite_liveness(&raw_state).await;
    assert!(conn_ok);
    assert_eq!(fts_state, super::PROBE_ERROR);

    // Health endpoint returns 503 when fts_probe errors, and 200 on full schema.
    let resp_err = super::health(State(raw_state)).await.into_response();
    assert_eq!(resp_err.status(), StatusCode::SERVICE_UNAVAILABLE);

    let full_conn = crate::db::open(std::path::Path::new(":memory:")).unwrap();
    let full_db = Arc::new(Mutex::new((
        full_conn,
        std::path::PathBuf::new(),
        crate::config::ResolvedTtl::default(),
        false,
    )));
    let full_state = crate::handlers::tests::test_app_state(full_db);
    let (conn_ok2, fts_state2) = super::sqlite_liveness(&full_state).await;
    assert!(conn_ok2);
    assert_eq!(fts_state2, super::PROBE_REACHABLE);
    let resp_ok = super::health(State(full_state.clone()))
        .await
        .into_response();
    assert_eq!(resp_ok.status(), StatusCode::OK);

    // prometheus_metrics returns 200 with text/plain content type.
    let metrics_resp = super::prometheus_metrics(State(full_state))
        .await
        .into_response();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let ct = metrics_resp
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.starts_with("text/plain"), "{ct}");
}
