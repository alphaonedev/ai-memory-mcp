// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Wave 4 Lane B Residual + Lane C + Lane D/E SQLite, HTTP, MCP, and CLI
//! integration tests (`#8811`, `#10638`, `#10639`, `#3029`, `#3035`, `#3032`,
//! `#8871`, `#8874`, `#8962`, `#9029`, `#3030`, `#3395`, `#3042`).

use std::sync::Arc;

use ai_memory::db;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::migrate;
use ai_memory::models::{Memory, MemoryKind, MemoryLink, MemoryLinkRelation, Tier};
use ai_memory::quotas::{QuotaError, QuotaLimit};
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{
    CallerContext, MemoryStore, MemoryStoreCore, MemoryStoreFederation, StoreError,
};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::common::tmp_retain;

const ADMIN_AGENT: &str = "ai:admin-w4";
const ADMIN_TOKEN: &str = "w4-bc-admin-secret-token";
const TS_FIXED: &str = "2026-06-01T00:00:00.000000Z";

fn enrolled_admin_keys() -> Arc<ai_memory::handlers::identity_binding::EnrolledAgentKeys> {
    let hash = ai_memory::handlers::identity_binding::api_key_sha256_hex(ADMIN_TOKEN);
    Arc::new(
        ai_memory::handlers::identity_binding::EnrolledAgentKeys::from_map(
            std::collections::HashMap::from([(hash, ADMIN_AGENT.to_string())]),
        ),
    )
}

fn build_sqlite_fixture() -> (axum::Router, std::path::PathBuf) {
    let f = tmp_retain::SidecarTempFile::new().expect("tempfile");
    let db_path = f.path().to_path_buf();
    let _ = db::open(&db_path).expect("db::open");
    tmp_retain::retain(f);
    let conn = db::open(&db_path).expect("reopen");
    let db_handle: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.clone(),
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    let store: Arc<dyn MemoryStore> =
        Arc::new(SqliteStore::open(&db_path).expect("open SqliteStore"));
    let enrolled = enrolled_admin_keys();
    let app_state = AppState {
        db: db_handle,
        resolved_ttl: Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(ai_memory::config::FeatureTier::Keyword.config()),
        scoring: Arc::new(ai_memory::config::ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Sqlite,
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
        replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        federation_nonce_cache: Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(vec![ADMIN_AGENT.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::clone(&enrolled),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: Some(ADMIN_TOKEN.to_string()),
        mtls_enforced: false,
        enrolled_agent_keys: enrolled,
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    (ai_memory::build_router(api_key_state, app_state), db_path)
}

async fn send_req(
    router: &axum::Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Vec<u8>>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-api-key", ADMIN_TOKEN);
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("x-api-key") {
            builder = builder.header(*k, *v);
        }
    }
    let req = builder
        .body(match body {
            Some(bytes) => Body::from(bytes),
            None => Body::empty(),
        })
        .expect("build request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 << 20)
        .await
        .expect("read body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[test]
fn fresh_sqlite_has_no_stale_memory_links_relation_triggers_8811() {
    let f = tmp_retain::SidecarTempFile::new().expect("tempfile");
    let conn = db::open(f.path()).expect("db::open");

    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'trigger'
               AND name IN ('memory_links_ck_relation_ins', 'memory_links_ck_relation_upd')",
            [],
            |r| r.get(0),
        )
        .expect("query triggers");
    assert_eq!(
        count, 0,
        "#8811: fresh install must not carry stale memory_links_ck_relation_{{ins,upd}} triggers"
    );

    // Invalid relation must still be rejected by the table CHECK constraint.
    let err = conn
        .execute(
            "INSERT INTO memory_links (source_id, target_id, relation, created_at)
             VALUES ('a', 'b', 'bogus_relation_8811', '2026-06-01T00:00:00.000000Z')",
            [],
        )
        .expect_err("column CHECK must still reject bogus relation");
    assert!(
        err.to_string().to_lowercase().contains("check"),
        "expected CHECK constraint error; got: {err}"
    );
}

#[tokio::test]
async fn sqlite_link_write_clock_error_maps_to_integrity_failed_10638() {
    let f = tmp_retain::SidecarTempFile::new().expect("tempfile");
    let db_path = f.path().to_path_buf();
    let _ = db::open(&db_path).expect("db::open");
    let store = SqliteStore::open(&db_path).expect("SqliteStore");

    let m1 = Memory {
        id: "src-10638".to_string(),
        title: "src-10638".to_string(),
        content: "source body".to_string(),
        namespace: "ns-10638".to_string(),
        created_at: TS_FIXED.to_string(),
        updated_at: TS_FIXED.to_string(),
        ..Memory::default()
    };
    let m2 = Memory {
        id: "dst-10638".to_string(),
        title: "dst-10638".to_string(),
        content: "target body".to_string(),
        namespace: "ns-10638".to_string(),
        created_at: TS_FIXED.to_string(),
        updated_at: TS_FIXED.to_string(),
        ..Memory::default()
    };

    let ctx = CallerContext::for_agent("ai:test-10638");
    store.store(&ctx, &m1).await.expect("store m1");
    store.store(&ctx, &m2).await.expect("store m2");

    // apply_remote_link with a malformed valid_from hits WriteClockError and
    // must surface StoreError::IntegrityFailed (matching Postgres SAL parity).
    let remote = MemoryLink {
        source_id: "src-10638".to_string(),
        target_id: "dst-10638".to_string(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: "not-a-timestamp".to_string(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    let err = store
        .apply_remote_link(&ctx, &remote, "unsigned")
        .await
        .expect_err("malformed remote link timestamp must fail");
    assert!(
        matches!(err, StoreError::IntegrityFailed { .. }),
        "#10638: expected StoreError::IntegrityFailed, got: {err:?}"
    );
}

#[tokio::test]
async fn sqlite_migrate_copies_archived_memory_links_idempotently_10639() {
    let src_file = tmp_retain::SidecarTempFile::new().expect("src tempfile");
    let dst_file = tmp_retain::SidecarTempFile::new().expect("dst tempfile");
    let src_conn = db::open(src_file.path()).expect("open src");
    let _ = db::open(dst_file.path()).expect("open dst");

    // Seed one archived_memory_links row directly on source.
    src_conn
        .execute(
            "INSERT INTO archived_memory_links
             (source_id, target_id, relation, created_at, valid_from, valid_until,
              observed_by, signature, attest_level, archived_at, source_cid, target_cid)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            rusqlite::params![
                "arch-src-10639",
                "arch-dst-10639",
                "related_to",
                "2026-06-01T00:00:00.000000Z",
                "2026-06-01T00:00:00.000000Z",
                Option::<String>::None,
                Some("ai:observer-10639"),
                Some(b"sig-10639".to_vec()),
                Some("agent_attested"),
                "2026-06-02T00:00:00.000000Z",
                Some("cid-src-10639"),
                Some("cid-dst-10639"),
            ],
        )
        .expect("insert archived_memory_links fixture");
    drop(src_conn);

    let src = SqliteStore::open(src_file.path()).expect("open src store");
    let dst = SqliteStore::open(dst_file.path()).expect("open dst store");

    let report1 = migrate::migrate(&src, &dst, 100, None, false).await;
    assert!(
        report1.errors.is_empty(),
        "#10639: migrate errors: {:?}",
        report1.errors
    );
    assert_eq!(report1.archived_links_read, 1);
    assert_eq!(report1.archived_links_written, 1);
    assert_eq!(report1.archived_links_skipped, 0);

    // Verify destination fields preserved verbatim.
    let dst_conn = db::open(dst_file.path()).expect("reopen dst");
    let (sig, attest, scid, tcid): (
        Option<Vec<u8>>,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = dst_conn
        .query_row(
            "SELECT signature, attest_level, source_cid, target_cid
             FROM archived_memory_links
             WHERE source_id = 'arch-src-10639' AND target_id = 'arch-dst-10639' AND relation = 'related_to'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .expect("archived link copied to dst");
    assert_eq!(sig.as_deref(), Some(b"sig-10639".as_slice()));
    assert_eq!(attest.as_deref(), Some("agent_attested"));
    assert_eq!(scid.as_deref(), Some("cid-src-10639"));
    assert_eq!(tcid.as_deref(), Some("cid-dst-10639"));

    // Idempotent second pass skips the existing link.
    let report2 = migrate::migrate(&src, &dst, 100, None, false).await;
    assert!(
        report2.errors.is_empty(),
        "idempotent second migrate pass errors: {:?}",
        report2.errors
    );
    assert_eq!(report2.archived_links_read, 1);
    assert_eq!(report2.archived_links_written, 0);
    assert_eq!(report2.archived_links_skipped, 1);
}

#[tokio::test]
async fn http_recall_verbose_provenance_query_and_body_override_header_3029() {
    let (router, db_path) = build_sqlite_fixture();
    let conn = db::open(&db_path).expect("reopen");
    let now = ai_memory::models::write_clock::WriteClock::now()
        .expect("write clock")
        .canonical();
    let mem = Memory {
        id: "mem-3029-1".to_string(),
        title: "provenance-target-3029".to_string(),
        content: "quantum widgets calibration fact".to_string(),
        namespace: "ns-3029".to_string(),
        tier: Tier::Mid,
        memory_kind: MemoryKind::Observation,
        priority: 5,
        confidence: 0.85,
        source_uri: Some("doc:calibration-spec-3029".to_string()),
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({"agent_id": ADMIN_AGENT, "scope": "private"}),
        ..Memory::default()
    };
    let _ = db::insert(&conn, &mem).expect("seed memory");

    // GET ?verbose_provenance=true overrides default minimal header.
    let (status, body) = send_req(
        &router,
        "GET",
        "/api/v1/recall?context=quantum&namespace=ns-3029&verbose_provenance=true",
        &[("x-agent-id", ADMIN_AGENT)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    let row = &body["memories"][0];
    assert!(
        row.get("provenance").is_some()
            || row.get("confidence_source").is_some()
            || row.get("source_uri").is_some(),
        "#3029: GET ?verbose_provenance=true must include verbose provenance fields; got: {body}"
    );
    let verbose_keys: std::collections::BTreeSet<&str> = row
        .as_object()
        .expect("memory object")
        .keys()
        .map(String::as_str)
        .collect();

    // GET ?verbose_provenance=false overrides Accept-Provenance: verbose.
    let (status, body) = send_req(
        &router,
        "GET",
        "/api/v1/recall?context=quantum&namespace=ns-3029&verbose_provenance=false",
        &[
            ("x-agent-id", ADMIN_AGENT),
            ("accept-provenance", "verbose"),
        ],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    let row_min = &body["memories"][0];
    let minimal_keys: std::collections::BTreeSet<&str> = row_min
        .as_object()
        .expect("minimal memory object")
        .keys()
        .map(String::as_str)
        .collect();
    assert!(
        verbose_keys.len() > minimal_keys.len(),
        "#3029: verbose_provenance=true ({verbose_keys:?}) must surface strictly more provenance keys than verbose_provenance=false ({minimal_keys:?})"
    );

    // POST body verbose_provenance: true overrides Accept-Provenance: minimal.
    let (status, body) = send_req(
        &router,
        "POST",
        "/api/v1/recall",
        &[
            ("content-type", "application/json"),
            ("x-agent-id", ADMIN_AGENT),
            ("accept-provenance", "minimal"),
        ],
        Some(
            serde_json::to_vec(&json!({
                "context": "quantum",
                "namespace": "ns-3029",
                "verbose_provenance": true,
            }))
            .expect("json"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    let post_keys: std::collections::BTreeSet<&str> = body["memories"][0]
        .as_object()
        .expect("post memory object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        post_keys, verbose_keys,
        "#3029: POST verbose_provenance=true must match GET verbose_provenance=true"
    );
}

#[tokio::test]
async fn http_capabilities_reports_live_governance_rule_counts_3032() {
    let (router, db_path) = build_sqlite_fixture();
    let conn = db::open(&db_path).expect("reopen");
    // Seed one enabled governance rule directly.
    conn.execute(
        "INSERT INTO governance_rules
         (id, kind, matcher, severity, reason, namespace, created_by, created_at,
          enabled, signature, attest_level)
         VALUES ('rule-3032-1', 'forbid_content_pattern', 'secret', 'warn',
                 'audit rule 3032', 'ns-3032/*', 'ai:admin-w4', 1780000000,
                 1, NULL, 'unsigned')",
        [],
    )
    .expect("seed governance_rules");

    let (status, body) = send_req(
        &router,
        "GET",
        "/api/v1/capabilities",
        &[("accept-capabilities", "v3")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    // 4 seeded default rules (R001..R004, disabled) + 1 enabled-but-unsigned
    // rule seeded above => total=5, enabled=1, enforced=0, enabled_but_inert=1.
    assert_eq!(
        body["governance"]["rules_total"].as_u64(),
        Some(5),
        "#3032: capabilities.governance.rules_total must reflect live DB; got: {}",
        body["governance"]
    );
    assert_eq!(body["governance"]["rules_enabled"].as_u64(), Some(1));
    assert_eq!(body["governance"]["rules_enforced"].as_u64(), Some(0));
    assert_eq!(
        body["governance"]["rules_enabled_but_inert"].as_u64(),
        Some(1)
    );
    assert!(
        body["permissions"]
            .get("governed_namespace_standards")
            .is_some(),
        "#3032: permissions.governed_namespace_standards alias must be present; got: {}",
        body["permissions"]
    );
}

#[tokio::test]
async fn http_offset_above_i64_max_returns_400_across_all_four_endpoints_8871() {
    let (router, _) = build_sqlite_fixture();
    let huge = (i64::MAX as u64) + 1;

    let cases = [
        format!("/api/v1/memories?offset={huge}"),
        format!("/api/v1/archive?offset={huge}"),
        format!("/api/v1/namespaces?offset={huge}"),
        format!("/api/v1/namespaces?namespace=ns-8871&offset={huge}"),
    ];
    for uri in cases {
        let (status, body) = send_req(
            &router,
            "GET",
            &uri,
            &[("x-agent-id", ADMIN_AGENT), ("x-api-key", ADMIN_TOKEN)],
            None,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "#8871: {uri} with offset={huge} must return 400; got {status} body={body}"
        );
    }
}

#[tokio::test]
async fn http_oversized_json_body_returns_413_payload_too_large_8874() {
    let (router, _) = build_sqlite_fixture();
    // DefaultBodyLimit is HTTP_BODY_LIMIT_BYTES (2 MiB).
    let huge_content = "a".repeat((2 * 1024 * 1024) + 4096);
    let payload = format!(
        "{{\"title\":\"big-8874\",\"content\":\"{huge_content}\",\"namespace\":\"ns-8874\"}}"
    );
    let (status, body) = send_req(
        &router,
        "POST",
        "/api/v1/memories",
        &[
            ("content-type", "application/json"),
            ("x-agent-id", "ai:author-8874"),
        ],
        Some(payload.into_bytes()),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "#8874: body over HTTP_BODY_LIMIT_BYTES must return 413; got {status} body={body}"
    );
}

#[test]
fn store_error_quota_exceeded_display_matches_sqlite_quota_error_8962() {
    let sqlite_err = QuotaError {
        agent_id: "ai:bob".to_string(),
        namespace: "team/ops".to_string(),
        limit: QuotaLimit::MemoriesPerDay,
        current: 500,
        max: 500,
    };
    let sal_err = StoreError::QuotaExceeded {
        agent_id: "ai:bob".to_string(),
        namespace: "team/ops".to_string(),
        limit: QuotaLimit::MemoriesPerDay.as_str().to_string(),
        current: 500,
        max: 500,
    };
    assert_eq!(
        sal_err.to_string(),
        sqlite_err.to_string(),
        "#8962: StoreError::QuotaExceeded Display must match SQLite QuotaError byte-for-byte"
    );
}

#[tokio::test]
async fn kg_temporal_errors_name_actual_field_and_reject_non_string_9029() {
    let (router, db_path) = build_sqlite_fixture();
    // HTTP POST /api/v1/kg/query with invalid valid_at
    let (status, body) = send_req(
        &router,
        "POST",
        "/api/v1/kg/query",
        &[
            ("content-type", "application/json"),
            ("x-agent-id", "ai:kg-9029"),
        ],
        Some(
            serde_json::to_vec(&json!({
                "source_id": "e1",
                "valid_at": "not-a-date",
            }))
            .expect("json"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body={body}");
    let err_str = body["error"].as_str().unwrap_or("");
    assert!(
        err_str.contains("valid_at") && !err_str.contains("expires_at"),
        "#9029: HTTP kg/query error must name valid_at, never expires_at; got: {err_str}"
    );

    // HTTP GET /api/v1/kg/timeline?source_id=e1&since=bad-since
    let (status, body) = send_req(
        &router,
        "GET",
        "/api/v1/kg/timeline?source_id=e1&since=bad-since",
        &[("x-agent-id", "ai:kg-9029")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body={body}");
    let err_str = body["error"].as_str().unwrap_or("");
    assert!(
        err_str.contains("since") && !err_str.contains("expires_at"),
        "#9029: HTTP kg/timeline error must name since, never expires_at; got: {err_str}"
    );

    // MCP kg_query rejects non-string and empty valid_at cleanly.
    let conn = db::open(&db_path).expect("reopen");
    let err =
        ai_memory::mcp::handle_kg_query(&conn, &json!({"source_id": "e1", "valid_at": 12345}))
            .expect_err("non-string valid_at must fail");
    assert!(
        err.contains("valid_at") && !err.contains("expires_at"),
        "#9029: MCP kg_query non-string error: {err}"
    );

    let err =
        ai_memory::mcp::handle_kg_timeline(&conn, &json!({"source_id": "e1", "until": ""}), None)
            .expect_err("empty until must fail");
    assert!(
        err.contains("until") && !err.contains("expires_at"),
        "#9029: MCP kg_timeline empty error: {err}"
    );
}

#[test]
fn namespace_get_standard_surfaces_severed_state_and_null_nogovernance_3030_3395() {
    let f = tmp_retain::SidecarTempFile::new().expect("tempfile");
    let conn = db::open(f.path()).expect("db::open");

    // Seed a plain standard memory with NO metadata.governance (#3395).
    let std_mem = Memory {
        id: "std-mem-3030".to_string(),
        title: "standard-3030".to_string(),
        content: "standard content".to_string(),
        namespace: "ns-3030".to_string(),
        created_at: TS_FIXED.to_string(),
        updated_at: TS_FIXED.to_string(),
        metadata: json!({"agent_id": "ai:owner-3030"}),
        ..Memory::default()
    };
    let std_id = db::insert(&conn, &std_mem).expect("insert std");
    db::set_namespace_standard(&conn, "ns-3030", &std_id, None).expect("set standard");

    // #3395: non-boolean inherit must be rejected.
    let err = ai_memory::mcp::handle_namespace_get_standard(
        &conn,
        &json!({"namespace": "ns-3030", "inherit": "true"}),
        Some("ai:owner-3030"),
    )
    .expect_err("string inherit must fail");
    assert!(err.contains("boolean"), "#3395: got {err}");

    // #3395: bound standard with NoGovernance returns governance: null.
    let bound = ai_memory::mcp::handle_namespace_get_standard(
        &conn,
        &json!({"namespace": "ns-3030"}),
        Some("ai:owner-3030"),
    )
    .expect("get bound standard");
    assert!(
        bound["governance"].is_null(),
        "#3395: NoGovernance must serialize as null; got: {bound}"
    );

    // #3030: deleting the standard memory via db::delete severs namespace_meta
    // (standard_id = NULL). get-standard must report severed: true +
    // Owner-floored governance + warning.
    assert!(
        db::delete(&conn, &std_id).expect("delete standard memory"),
        "expected standard memory delete to return true"
    );
    let severed = ai_memory::mcp::handle_namespace_get_standard(
        &conn,
        &json!({"namespace": "ns-3030"}),
        Some("ai:owner-3030"),
    )
    .expect("get severed standard");
    assert_eq!(
        severed["severed"],
        json!(true),
        "#3030: severed standard must report severed: true; got: {severed}"
    );
    assert!(severed["governance"].is_object(), "got: {severed}");
    assert!(
        severed["warning"]
            .as_str()
            .is_some_and(|w| w.contains("severed")),
        "#3030: severed standard must emit warning; got: {severed}"
    );
}
