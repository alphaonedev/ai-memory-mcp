// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Focused coverage tests for `crates/ai-memory-http/src/links/{helpers,verify,mutate,resolve}.rs`.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use serde_json::json;

use super::helpers::{
    authorize_sqlite_auto_close_target, endpoint_metadata_as_stored, parse_link_body,
};
use super::mutate::{RaiseLinkAttestHttpRequest, delete_link, raise_link_attest_handler};
use super::resolve::resolve_memory;
use super::verify::{VerifyLinkBody, verify_link_handler};
use crate::db;
use crate::handlers::identity_binding::{EnrolledAgentKeys, api_key_sha256_hex};
use crate::models::Memory;

fn make_owned_mem(id: &str, title: &str, owner: &str, scope: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        namespace: "default".to_string(),
        title: title.to_string(),
        content: format!("content-{id}"),
        priority: 5,
        confidence: 0.9,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({"agent_id": owner, "scope": scope}),
        ..Memory::default()
    }
}

fn enrolled_app(
    db: crate::handlers::Db,
    tokens: &[(&str, &str)],
    admins: &[&str],
) -> crate::handlers::AppState {
    let mut map = HashMap::new();
    for (tok, agent) in tokens {
        map.insert(api_key_sha256_hex(tok), (*agent).to_string());
    }
    let mut app = crate::handlers::tests::test_app_state(db);
    app.enrolled_agent_keys = Arc::new(EnrolledAgentKeys::from_map(map));
    app.admin_agent_ids = Arc::new(admins.iter().map(|s| (*s).to_string()).collect());
    app
}

#[test]
fn links_helpers_parse_and_sqlite_auto_close_branches_cov() {
    // 1. parse_link_body rejects non-object and invalid field types.
    assert!(parse_link_body(&json!("not-an-object")).is_err());
    assert!(parse_link_body(&json!({"source_id": 123})).is_err());
    assert!(parse_link_body(&json!({"auto_close_superseded": "yes"})).is_err());

    // 2. endpoint_metadata_as_stored returns None for missing row.
    let conn = db::open(std::path::Path::new(":memory:")).expect("open");
    assert!(
        endpoint_metadata_as_stored(&conn, "missing-id")
            .expect("query")
            .is_none()
    );

    // 3. authorize_sqlite_auto_close_target: missing -> 404, non-owner -> 403, owner -> Ok.
    let mem = make_owned_mem("tgt-1", "t1", "alice", "shared");
    db::insert(&conn, &mem).expect("insert");

    let missing_resp = authorize_sqlite_auto_close_target(&conn, "alice", "no-such-id")
        .expect_err("missing target returns 404");
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);

    let forbidden_resp = authorize_sqlite_auto_close_target(&conn, "bob", "tgt-1")
        .expect_err("non-owner returns 403");
    assert_eq!(forbidden_resp.status(), StatusCode::FORBIDDEN);

    let ok_mem =
        authorize_sqlite_auto_close_target(&conn, "alice", "tgt-1").expect("owner authorized");
    assert_eq!(ok_mem.id, "tgt-1");

    // 4. Dropped memories table exercises the SQL error -> 500 branch.
    conn.execute_batch("DROP TABLE memories;").expect("drop");
    let err_resp = authorize_sqlite_auto_close_target(&conn, "alice", "tgt-1")
        .expect_err("dropped table returns 500");
    assert_eq!(err_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[cfg(feature = "sal")]
#[tokio::test]
async fn links_helpers_pg_auto_close_fetch_and_readable_cov() {
    use super::helpers::{
        authorize_pg_auto_close_target, fetch_pg_create_link_source, pg_endpoint_readable_for_ctx,
    };

    let db = crate::test_harness::test_state();
    let app = enrolled_app(db, &[("tok-alice", "alice")], &[]);
    let admin_ctx = crate::store::CallerContext::for_admin("alice");
    let mem = make_owned_mem("pg-tgt-1", "pg-t1", "alice", "shared");
    app.store.store(&admin_ctx, &mem).await.expect("store");

    // 1. authorize_pg_auto_close_target: owner Ok, non-owner 403, missing 404.
    let ok = authorize_pg_auto_close_target(&app, &admin_ctx, "alice", "pg-tgt-1")
        .await
        .expect("owner authorized");
    assert_eq!(ok.id, "pg-tgt-1");

    let forbidden = authorize_pg_auto_close_target(&app, &admin_ctx, "bob", "pg-tgt-1")
        .await
        .expect_err("non-owner refused");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let not_found = authorize_pg_auto_close_target(&app, &admin_ctx, "alice", "pg-missing")
        .await
        .expect_err("missing target refused");
    assert_eq!(not_found.status(), StatusCode::NOT_FOUND);

    // 2. fetch_pg_create_link_source: daemon principal short-circuits to Ok(None).
    let headers = HeaderMap::new();
    let daemon_res = fetch_pg_create_link_source(
        &app,
        &headers,
        crate::identity::sentinels::DAEMON_PRINCIPAL,
        "pg-tgt-1",
    )
    .await
    .expect("daemon short-circuits");
    assert!(daemon_res.is_none());

    // 3. pg_endpoint_readable_for_ctx: admin/bypass and regular caller.
    assert!(pg_endpoint_readable_for_ctx(&mem, &admin_ctx));
    let bob_ctx = crate::store::CallerContext::for_agent("bob");
    assert!(pg_endpoint_readable_for_ctx(&mem, &bob_ctx));
}

#[tokio::test]
async fn verify_link_without_nonce_logs_deprecation_warn_cov() {
    let db = crate::test_harness::test_state();
    let mut app = enrolled_app(db, &[], &[]);
    app.verify_require_nonce = false;

    let body = VerifyLinkBody {
        source_id: Some("missing-src".to_string()),
        target_id: Some("missing-dst".to_string()),
        link_id: None,
        verification_nonce: None,
    };
    let resp = verify_link_handler(State(app), HeaderMap::new(), Json(body))
        .await
        .into_response();
    // Link does not exist, so after logging the missing-nonce WARN we get 404 (or 501 without sal).
    assert!(matches!(
        resp.status(),
        StatusCode::NOT_FOUND | StatusCode::NOT_IMPLEMENTED
    ));
}

#[tokio::test]
async fn mutate_raise_link_attest_and_delete_link_error_branches_cov() {
    let db = crate::test_harness::test_state();
    let app = enrolled_app(
        db.clone(),
        &[("tok-admin", "ai:admin"), ("tok-user", "ai:user")],
        &["ai:admin"],
    );
    let user_hdrs = crate::handlers::tests::test_enrolled_identity_headers("tok-user", "ai:user");
    let admin_hdrs =
        crate::handlers::tests::test_enrolled_identity_headers("tok-admin", "ai:admin");

    // 1. Non-admin refused by require_admin (403).
    let req_base = || RaiseLinkAttestHttpRequest {
        source_id: "s-1".to_string(),
        target_id: "t-1".to_string(),
        relation: "related_to".to_string(),
        archived: false,
        expected_observed_by: None,
        expected_signature_hex: None,
    };
    let r_non_admin =
        raise_link_attest_handler(State(app.clone()), user_hdrs.clone(), Json(req_base())).await;
    assert_eq!(r_non_admin.status(), StatusCode::FORBIDDEN);

    // 2. Admin with invalid hex signature -> 400.
    let mut bad_hex = req_base();
    bad_hex.expected_signature_hex = Some("zzzz-not-hex".to_string());
    let r_bad_hex =
        raise_link_attest_handler(State(app.clone()), admin_hdrs.clone(), Json(bad_hex)).await;
    assert_eq!(r_bad_hex.status(), StatusCode::BAD_REQUEST);

    // 3. Admin with valid hex on missing link -> 404.
    let mut missing_req = req_base();
    missing_req.expected_signature_hex = Some("deadbeef".to_string());
    let r_not_found =
        raise_link_attest_handler(State(app.clone()), admin_hdrs.clone(), Json(missing_req)).await;
    assert_eq!(r_not_found.status(), StatusCode::NOT_FOUND);

    // 4. delete_link on SQLite with dropped memories table -> 500 internal error.
    let broken_db = crate::test_harness::test_state();
    {
        let lock = broken_db.lock().await;
        lock.0
            .execute_batch("DROP TABLE memories;")
            .expect("drop memories");
    }
    let broken_app = enrolled_app(broken_db, &[("tok-user", "ai:user")], &[]);
    let r_broken = delete_link(
        State(broken_app),
        user_hdrs,
        Json(json!({
            "source_id": "s-1",
            "target_id": "t-1",
            "relation": "related_to",
        })),
    )
    .await
    .into_response();
    assert_eq!(r_broken.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[cfg(feature = "sal")]
#[tokio::test]
async fn mutate_delete_link_postgres_backend_arm_cov() {
    let db = crate::test_harness::test_state();
    let mut app = enrolled_app(db, &[("tok-alice", "alice"), ("tok-bob", "bob")], &[]);
    app.storage_backend = crate::handlers::StorageBackend::Postgres;
    let admin_ctx = crate::store::CallerContext::for_admin("alice");
    let s_pub = make_owned_mem("pg-del-s1", "s1", "alice", "shared");
    let t_pub = make_owned_mem("pg-del-t1", "t1", "alice", "shared");
    let s_priv = make_owned_mem("pg-del-sp", "sp", "alice", "private");
    let t_bob = make_owned_mem("pg-del-tb", "tb", "bob", "shared");
    for m in [&s_pub, &t_pub, &s_priv, &t_bob] {
        app.store.store(&admin_ctx, m).await.expect("store");
    }

    let bob_hdrs = crate::handlers::tests::test_enrolled_identity_headers("tok-bob", "bob");

    // 1. Neither endpoint exists -> 200 {"deleted": false}.
    let r_none = delete_link(
        State(app.clone()),
        bob_hdrs.clone(),
        Json(json!({"source_id": "absent-a", "target_id": "absent-b", "relation": "related_to"})),
    )
    .await
    .into_response();
    assert_eq!(r_none.status(), StatusCode::OK);

    // 2. Hidden private source owned by alice, target owned by bob -> decoy 200 {"deleted": false}.
    let r_hidden = delete_link(
        State(app.clone()),
        bob_hdrs.clone(),
        Json(json!({"source_id": "pg-del-sp", "target_id": "pg-del-tb", "relation": "related_to"})),
    )
    .await
    .into_response();
    assert_eq!(r_hidden.status(), StatusCode::OK);

    // 3. Both endpoints visible and owned by alice, caller is bob -> 403 owner gate refusal.
    let r_forbid = delete_link(
        State(app),
        bob_hdrs,
        Json(json!({"source_id": "pg-del-s1", "target_id": "pg-del-t1", "relation": "related_to"})),
    )
    .await
    .into_response();
    assert_eq!(r_forbid.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn resolve_memory_sqlite_validation_idor_owner_and_db_error_branches_cov() {
    let db = crate::test_harness::test_state();
    {
        let lock = db.lock().await;
        for m in [
            make_owned_mem("res-alice-w", "w", "alice", "shared"),
            make_owned_mem("res-alice-l", "l", "alice", "shared"),
            make_owned_mem("res-bob-l", "bl", "bob", "shared"),
        ] {
            db::insert(&lock.0, &m).expect("insert");
        }
    }
    let mut app = enrolled_app(
        db.clone(),
        &[("tok-alice", "alice"), ("tok-bob", "bob")],
        &[],
    );
    let alice_hdrs = crate::handlers::tests::test_enrolled_identity_headers("tok-alice", "alice");
    let bob_hdrs = crate::handlers::tests::test_enrolled_identity_headers("tok-bob", "bob");

    // 1. Bad JSON body (non-object) -> 400.
    let r_bad_body = resolve_memory(
        State(app.clone()),
        alice_hdrs.clone(),
        Json(json!("not-an-object")),
    )
    .await
    .into_response();
    assert_eq!(r_bad_body.status(), StatusCode::BAD_REQUEST);

    // 2. Self-link fails validate_link_triple -> 400.
    let r_self = resolve_memory(
        State(app.clone()),
        alice_hdrs.clone(),
        Json(json!({"winner_id": "res-alice-w", "loser_id": "res-alice-w"})),
    )
    .await
    .into_response();
    assert_eq!(r_self.status(), StatusCode::BAD_REQUEST);

    // 3. Caller does not own winner -> 403.
    let r_no_win = resolve_memory(
        State(app.clone()),
        bob_hdrs,
        Json(json!({"winner_id": "res-alice-w", "loser_id": "res-bob-l"})),
    )
    .await
    .into_response();
    assert_eq!(r_no_win.status(), StatusCode::FORBIDDEN);

    // 4. Caller owns winner but not loser -> 403.
    let r_no_lose = resolve_memory(
        State(app.clone()),
        alice_hdrs.clone(),
        Json(json!({"winner_id": "res-alice-w", "loser_id": "res-bob-l"})),
    )
    .await
    .into_response();
    assert_eq!(r_no_lose.status(), StatusCode::FORBIDDEN);

    // 5. Missing winner -> 404.
    let r_missing = resolve_memory(
        State(app.clone()),
        alice_hdrs.clone(),
        Json(json!({"winner_id": "no-such-win", "loser_id": "res-alice-l"})),
    )
    .await
    .into_response();
    assert_eq!(r_missing.status(), StatusCode::NOT_FOUND);

    // 6. IDOR enforce mode with unenrolled caller -> 403.
    app.http_identity_mode = crate::config::HttpIdentityMode::Enforce;
    let bogus_hdrs = crate::handlers::tests::test_enrolled_identity_headers("wrong-tok", "alice");
    let r_idor = resolve_memory(
        State(app),
        bogus_hdrs,
        Json(json!({"winner_id": "res-alice-w", "loser_id": "res-alice-l"})),
    )
    .await
    .into_response();
    assert!(matches!(
        r_idor.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ));

    // 7. Dropped memories table exercises load_visible_sqlite Err -> 500.
    let broken_db = crate::test_harness::test_state();
    {
        let lock = broken_db.lock().await;
        lock.0
            .execute_batch("DROP TABLE memories;")
            .expect("drop memories");
    }
    let broken_app = enrolled_app(broken_db, &[("tok-alice", "alice")], &[]);
    let r_db_err = resolve_memory(
        State(broken_app),
        alice_hdrs,
        Json(json!({"winner_id": "res-alice-w", "loser_id": "res-alice-l"})),
    )
    .await
    .into_response();
    assert_eq!(r_db_err.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[cfg(feature = "sal")]
#[tokio::test]
async fn resolve_memory_postgres_backend_arm_demote_archive_and_not_found_cov() {
    let db = crate::test_harness::test_state();
    let mut app = enrolled_app(db, &[("tok-alice", "alice")], &[]);
    app.storage_backend = crate::handlers::StorageBackend::Postgres;
    let admin_ctx = crate::store::CallerContext::for_admin("alice");
    for m in [
        make_owned_mem("pg-res-w", "pg-w", "alice", "shared"),
        make_owned_mem("pg-res-l1", "pg-l1", "alice", "shared"),
        make_owned_mem("pg-res-l2", "pg-l2", "alice", "shared"),
    ] {
        app.store.store(&admin_ctx, &m).await.expect("store");
    }
    let hdrs = crate::handlers::tests::test_enrolled_identity_headers("tok-alice", "alice");

    // 1. Missing winner -> 404.
    let r_mw = resolve_memory(
        State(app.clone()),
        hdrs.clone(),
        Json(json!({"winner_id": "missing-w", "loser_id": "pg-res-l1"})),
    )
    .await
    .into_response();
    assert_eq!(r_mw.status(), StatusCode::NOT_FOUND);

    // 2. Missing loser -> 404.
    let r_ml = resolve_memory(
        State(app.clone()),
        hdrs.clone(),
        Json(json!({"winner_id": "pg-res-w", "loser_id": "missing-l"})),
    )
    .await
    .into_response();
    assert_eq!(r_ml.status(), StatusCode::NOT_FOUND);

    // 3. Demote mode succeeds (200).
    let r_demote = resolve_memory(
        State(app.clone()),
        hdrs.clone(),
        Json(json!({"winner_id": "pg-res-w", "loser_id": "pg-res-l1", "mode": "demote"})),
    )
    .await
    .into_response();
    assert_eq!(r_demote.status(), StatusCode::OK);

    // 4. Archive mode succeeds (200).
    let r_archive = resolve_memory(
        State(app),
        hdrs,
        Json(json!({"winner_id": "pg-res-w", "loser_id": "pg-res-l2", "mode": "archive"})),
    )
    .await
    .into_response();
    assert_eq!(r_archive.status(), StatusCode::OK);
}
