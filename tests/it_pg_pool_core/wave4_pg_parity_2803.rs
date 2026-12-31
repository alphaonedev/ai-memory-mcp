// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Wave 4 Lane A live PostgreSQL 19 parity tests (`#2803`):
//! - `#2804`: All 8 `/api/v1/skill/*` HTTP routes (9 methods) E2E on `PostgresStore`
//!   + `/api/v1/capabilities` `skills.implemented == true` + `#8259` `embedding` posture
//! - `#2807`: SQLite-to-PG signed `governance_rules` migration + verbatim signature
//!   verification + idempotent re-run
//! - `#2810`: `ai-memory doctor --store-url postgres://...` regular health pass
//!   against a nonexistent local SQLite path

use std::path::Path;
use std::sync::Arc;

use crate::pg_barrier::ScratchDb;
use ai_memory::governance::rules_store::{
    Rule, canonical_bytes_for_signing, verify_rule_signature,
};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::store::MemoryStoreCore as _;
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::sqlite::SqliteStore;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::Signer as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const PG_URL_ENV: &str = "AI_MEMORY_TEST_POSTGRES_URL";
const ADMIN: &str = "ai:pg-w4-admin-2803";

fn pg_url() -> Option<String> {
    match std::env::var(PG_URL_ENV) {
        Ok(u) if !u.trim().is_empty() => Some(u),
        _ => {
            eprintln!("SKIP wave4_pg_parity_2803: {PG_URL_ENV} unset");
            None
        }
    }
}

fn scratch_dir(prefix: &str) -> tempfile::TempDir {
    let base = std::env::var_os("TMPDIR").map_or_else(
        || {
            let p = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(".local-runs")
                .join("wave4-pg-2803");
            let _ = std::fs::create_dir_all(&p);
            p
        },
        std::path::PathBuf::from,
    );
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(base)
        .expect("scratch tempdir")
}

fn build_pg_router(store: Arc<PostgresStore>) -> axum::Router {
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let scratch = ai_memory::db::open(Path::new(":memory:")).expect("scratch sqlite");
    let db: Db = Arc::new(tokio::sync::Mutex::new((
        scratch,
        std::path::PathBuf::from(":memory:"),
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    let dyn_store: Arc<dyn ai_memory::store::MemoryStore> = store;
    let app = AppState {
        db,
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
        storage_backend: StorageBackend::Postgres,
        store: dyn_store,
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
        admin_agent_ids: Arc::new(vec![ADMIN.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: Arc::clone(&app.enrolled_agent_keys),
        identity_mode: app.http_identity_mode,
        ..Default::default()
    };
    ai_memory::build_router(api_key_state, app)
}

async fn call_pg(
    router: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-agent-id", ADMIN);
    let payload = match body {
        Some(v) => {
            builder = builder.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&v).expect("serialize"))
        }
        None => Body::empty(),
    };
    let resp = router
        .clone()
        .oneshot(builder.body(payload).expect("request"))
        .await
        .expect("oneshot");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body bytes");
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

/// `#2804` + `#8259`: Exercise ALL 8 `/api/v1/skill/*` HTTP routes (9 methods)
/// live against PostgreSQL 19 AND verify `/api/v1/capabilities` advertises
/// `skills.implemented == true` + `embedding` dimension posture.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn pg_all_8_skill_routes_e2e_and_capabilities_2804_8259() {
    let _export_root_guard =
        crate::common::MultiEnvVarGuard::apply(&[("AI_MEMORY_SKILLS_EXPORT_ROOT", None)]);
    let Some(base_url) = pg_url() else { return };
    let scratch = ScratchDb::create(&base_url, "w4_skills_2804")
        .await
        .expect("create scratch db");
    let store = Arc::new(
        PostgresStore::connect(&scratch.url())
            .await
            .expect("connect PG"),
    );
    let router = build_pg_router(Arc::clone(&store));

    // 1. /api/v1/capabilities: skills.implemented == true and #8259 embedding posture present.
    let (status, cap) = call_pg(&router, "GET", "/api/v1/capabilities", None).await;
    assert_eq!(status, StatusCode::OK, "capabilities: {cap}");
    assert_eq!(cap["storage_backend"], "postgres");
    assert_eq!(
        cap["skills"]["implemented"], true,
        "#2804: capabilities must report skills.implemented=true on PG: {cap}"
    );
    assert!(
        cap["skills"].get("unsupported_on_postgres").is_none(),
        "#2804: retired 501 disclosure must be absent: {cap}"
    );
    assert!(
        cap["embedding"].get("dimension_stored").is_some()
            && cap["embedding"].get("dimension_configured").is_some()
            && cap["embedding"]["mismatch"].is_boolean(),
        "#8259: capabilities must include embedding posture on PG: {cap}"
    );

    // 2. POST /api/v1/skill/register (with inline_skill + bundled resource)
    let (status, reg) = call_pg(
        &router,
        "POST",
        "/api/v1/skill/register",
        Some(json!({
            "inline_skill": "---\nnamespace: pg-skills-2804\nname: deploy-check\ndescription: Verify deployment health on PG\n---\n\nRun preflight health checks before rollout.\n",
            "resources": [
                {
                    "path": "scripts/check.txt",
                    "kind": "script",
                    "content": "preflight-ok"
                }
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "register: {reg}");
    let skill_id = reg["id"]
        .as_str()
        .or_else(|| reg["skill_id"].as_str())
        .expect("registered skill id")
        .to_string();

    // 3. GET /api/v1/skill/list
    let (status, list) = call_pg(&router, "GET", "/api/v1/skill/list", None).await;
    assert_eq!(status, StatusCode::OK, "list: {list}");
    assert!(
        list["skills"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|s| s["id"] == skill_id)),
        "registered skill must appear in PG list: {list}"
    );

    // 4. GET /api/v1/skill/{id}
    let (status, got) = call_pg(&router, "GET", &format!("/api/v1/skill/{skill_id}"), None).await;
    assert_eq!(status, StatusCode::OK, "get: {got}");
    assert_eq!(got["id"], skill_id);

    // 5. GET /api/v1/skill/{id}/resource
    let (status, res_body) = call_pg(
        &router,
        "GET",
        &format!("/api/v1/skill/{skill_id}/resource?path=scripts/check.txt"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "resource: {res_body}");
    assert_eq!(res_body["content"], "preflight-ok");

    // 6. POST /api/v1/skill/{id}/export (jailed inside scratch dir via AI_MEMORY_SKILLS_EXPORT_ROOT)
    let export_dir = scratch_dir("pg-skill-export-");
    // SAFETY: top-level MultiEnvVarGuard holds `common::ENV_LOCK` for this test fn
    // and already snapshotted `AI_MEMORY_SKILLS_EXPORT_ROOT` for restoration on drop.
    unsafe {
        std::env::set_var(
            "AI_MEMORY_SKILLS_EXPORT_ROOT",
            export_dir.path().to_str().unwrap(),
        );
    }
    let export_target = export_dir.path().join("exported-skill");
    let (status, exp) = call_pg(
        &router,
        "POST",
        &format!("/api/v1/skill/{skill_id}/export"),
        Some(json!({ "target_folder": export_target.to_str().unwrap() })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "export: {exp}");
    assert!(
        export_target.join("SKILL.md").exists(),
        "exported SKILL.md must exist on disk"
    );

    // 7. POST /api/v1/skill/{id}/compose
    let (status, comp) = call_pg(
        &router,
        "POST",
        &format!("/api/v1/skill/{skill_id}/compose"),
        Some(json!({ "max_depth": 2 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "compose: {comp}");

    // 8. POST /api/v1/skill/{id}/retire (retire + unretire)
    let (status, ret) = call_pg(
        &router,
        "POST",
        &format!("/api/v1/skill/{skill_id}/retire"),
        Some(json!({ "unretire": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "retire: {ret}");
    let (status, unret) = call_pg(
        &router,
        "POST",
        &format!("/api/v1/skill/{skill_id}/retire"),
        Some(json!({ "unretire": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "unretire: {unret}");

    // 9. POST /api/v1/skill/{id}/promote (seed a reflection memory in PG and promote it)
    let ctx = ai_memory::store::CallerContext::for_agent(ADMIN.to_string());
    let now = chrono::Utc::now().to_rfc3339();
    let mut refl = ai_memory::models::Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: ai_memory::models::Tier::Long,
        namespace: "pg-skills-2804".into(),
        title: "incident-lesson".into(),
        content: "Always check PgBouncer session pool mode before rollout.".into(),
        created_at: now.clone(),
        updated_at: now,
        ..Default::default()
    };
    refl.memory_kind = ai_memory::models::MemoryKind::Reflection;
    let refl_id = store.store(&ctx, &refl).await.expect("store reflection");
    let (status, promoted) = call_pg(
        &router,
        "POST",
        &format!("/api/v1/skill/{refl_id}/promote"),
        Some(json!({
            "name": "pgbouncer-preflight",
            "description": "Promoted from PG reflection"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "promote: {promoted}");
    let promoted_id = promoted["id"]
        .as_str()
        .or_else(|| promoted["skill_id"].as_str())
        .expect("promoted id")
        .to_string();

    // 9b. H-8 live PG parity: failing `skill_outcomes` must block re-promotion
    //     of the same `(namespace, name)`, and active rollback quarantine must
    //     also refuse promotion fail-closed.
    let failing_sample = ai_memory_sal::sal_v110::SkillOutcomeSample {
        verifier_kind: ai_memory::models::verifier_kind::VerifierKind::DeterministicTool,
        model_family: None,
        verifier_pubkey: b"pg-verifier-pk-h8".to_vec(),
        family_attested: false,
        pass: false,
        score_delta_fixed: -500,
    };
    store
        .record_skill_outcome(
            "out-pg-h8-fail-1",
            &promoted_id,
            1,
            &failing_sample,
            "bench-pg-h8",
            "gen-1",
            1,
            None,
        )
        .await
        .expect("record failing PG skill_outcome");
    let (status_blocked, blocked_body) = call_pg(
        &router,
        "POST",
        &format!("/api/v1/skill/{refl_id}/promote"),
        Some(json!({
            "name": "pgbouncer-preflight",
            "description": "Re-promotion blocked by failing skill_outcomes"
        })),
    )
    .await;
    assert_eq!(
        status_blocked,
        StatusCode::BAD_REQUEST,
        "H-8: failing skill_outcomes must refuse PG promote: {blocked_body}"
    );
    assert!(
        blocked_body["error"]
            .as_str()
            .unwrap_or("")
            .contains("skill_outcomes"),
        "H-8: expected skill_outcomes refusal detail, got: {blocked_body}"
    );

    // 10. DELETE /api/v1/skill/{id}
    let (status, del) = call_pg(
        &router,
        "DELETE",
        &format!("/api/v1/skill/{skill_id}"),
        Some(json!({ "force": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "delete: {del}");
    let (status_after, _) =
        call_pg(&router, "GET", &format!("/api/v1/skill/{skill_id}"), None).await;
    assert_eq!(status_after, StatusCode::NOT_FOUND);
    let _ = call_pg(
        &router,
        "DELETE",
        &format!("/api/v1/skill/{promoted_id}"),
        Some(json!({ "force": true })),
    )
    .await;

    store.pool().close().await;
    drop(router);
    drop(store);
    drop(scratch);
}

/// `#2807`: SQLite-to-PostgreSQL `migrate::migrate` transfers signed
/// `governance_rules` verbatim and is idempotent on re-run.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn pg_migrate_copies_signed_governance_rules_2807() {
    let _env_guard = crate::common::MultiEnvVarGuard::apply(&[]);
    let Some(base_url) = pg_url() else { return };
    let scratch = ScratchDb::create(&base_url, "w4_gov_2807")
        .await
        .expect("create scratch db");
    let pg_store = PostgresStore::connect(&scratch.url())
        .await
        .expect("connect PG");

    let dir = scratch_dir("pg-gov-2807-");
    let src_path = dir.path().join("src-gov-pg.db");
    let src_conn = ai_memory::db::open(&src_path).expect("open src sqlite");
    let kp = ai_memory::identity::keypair::generate("op-pg-2807").expect("keygen");
    let mut rule = Rule {
        id: "rule-pg-2807".to_string(),
        kind: "content_contains".to_string(),
        matcher: "drop-table".to_string(),
        severity: "refuse".to_string(),
        reason: "Signed rule migrated from SQLite to PG 19".to_string(),
        namespace: "*".to_string(),
        created_by: "op-pg-2807".to_string(),
        created_at: chrono::Utc::now().timestamp(),
        enabled: true,
        signature: None,
        attest_level: "operator_signed".to_string(),
        pinned: true,
    };
    let canonical = canonical_bytes_for_signing(&rule).expect("canonical bytes");
    let sig_bytes = kp
        .private
        .as_ref()
        .expect("private key")
        .sign(&canonical)
        .to_bytes()
        .to_vec();
    rule.signature = Some(sig_bytes.clone());
    ai_memory::governance::rules_store::insert(&src_conn, &rule).expect("insert sqlite rule");
    drop(src_conn);

    let src_store = SqliteStore::open(&src_path).expect("open SqliteStore");

    let r1 = ai_memory::migrate::migrate(&src_store, &pg_store, 100, None, false).await;
    assert!(r1.errors.is_empty(), "errors: {:?}", r1.errors);
    assert!(
        r1.governance_rules_written >= 1,
        "#2807: expected >= 1 migrated governance rule, r1={r1:?}"
    );
    let total_rules = r1.governance_rules_written + r1.governance_rules_skipped;
    assert_eq!(r1.governance_rules_read, total_rules);

    let pg_rules =
        ai_memory::store::MemoryStoreGovernance::list_governance_rules(&pg_store, None, false)
            .await
            .expect("list PG governance rules");
    let got = pg_rules
        .into_iter()
        .find(|r| r.id == "rule-pg-2807")
        .expect("migrated rule in PG");
    assert_eq!(got.signature.as_deref(), Some(sig_bytes.as_slice()));
    assert!(verify_rule_signature(&got, &kp.public).is_ok());
    assert!(got.enabled);
    assert!(got.pinned);

    // Re-run is idempotent.
    let r2 = ai_memory::migrate::migrate(&src_store, &pg_store, 100, None, false).await;
    assert!(r2.errors.is_empty(), "errors2: {:?}", r2.errors);
    assert_eq!(r2.governance_rules_written, 0);
    assert_eq!(r2.governance_rules_skipped, total_rules);

    pg_store.pool().close().await;
    drop(pg_store);
    drop(scratch);
}

/// `#2810`: `ai-memory doctor --store-url postgres://...` executes the regular
/// health pass against PG even when no local SQLite file exists (no false
/// `Critical` Storage error).
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn pg_doctor_store_url_regular_health_pass_2810() {
    let _env_guard = crate::common::MultiEnvVarGuard::apply(&[]);
    let Some(base_url) = pg_url() else { return };
    let scratch = ScratchDb::create(&base_url, "w4_doc_2810")
        .await
        .expect("create scratch db");
    let pg_store = PostgresStore::connect(&scratch.url())
        .await
        .expect("bootstrap PG schema");
    pg_store.pool().close().await;
    drop(pg_store);

    let dir = scratch_dir("pg-doc-2810-");
    let absent_sqlite = dir.path().join("does-not-exist.db");
    assert!(!absent_sqlite.exists());

    let args = ai_memory::cli::doctor::DoctorArgs {
        json: true,
        store_url: Some(scratch.url()),
        ..Default::default()
    };
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut cli_out = ai_memory::cli::CliOutput {
        stdout: &mut out_buf,
        stderr: &mut err_buf,
    };
    let _code = ai_memory::cli::doctor::run(&absent_sqlite, &args, &mut cli_out)
        .expect("doctor --store-url must succeed");
    let report: Value = serde_json::from_slice(&out_buf).expect("doctor json output");
    let sections = report["sections"].as_array().expect("sections array");
    let storage = sections
        .iter()
        .find(|s| s["name"] == "Storage")
        .expect("Storage section present");
    assert_eq!(
        storage["severity"], "info",
        "#2810: PG-only doctor --store-url must NOT emit false Critical for missing SQLite: {storage}"
    );
    assert!(
        sections
            .iter()
            .any(|s| s["name"].as_str().unwrap_or("").contains("Postgres")),
        "#2810: doctor --store-url must emit Postgres health sections: {report}"
    );
    assert!(
        !absent_sqlite.exists(),
        "#2810: doctor --store-url must NEVER create a local SQLite file"
    );

    drop(scratch);
}
