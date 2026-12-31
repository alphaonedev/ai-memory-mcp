// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Wave 4 Lane A red-first security + SQLite parity integration tests:
//! - `#7068` FIFO O_NONBLOCK guard in `db::open_existing_read_only`
//! - `#8932` / `#8968` cross-owner `(title, namespace)` `owner_guard` in HTTP import,
//!   v2 portability `apply_live`, and `migrate`
//! - `#8259` `/api/v1/capabilities` additive `embedding` dimension posture on SQLite
//! - `#2807` SQLite-to-SQLite signed `governance_rules` migration + idempotency
//! - `#9336` sealed `refresh_agent_keys_from_sqlite`
//! - `#9633` MCP raw SQL error sanitization in `update` / `namespace` / `skill_retire`

use std::path::Path;
use std::sync::Arc;

use ai_memory::governance::rules_store::{
    Rule, canonical_bytes_for_signing, verify_rule_signature,
};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::models::{Memory, Tier};
use ai_memory::store::MemoryStoreCore as _;
use ai_memory::store::sqlite::SqliteStore;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::Signer as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;

fn scratch_dir(prefix: &str) -> tempfile::TempDir {
    let base = std::env::var_os("TMPDIR").map_or_else(
        || {
            let p = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(".local-runs")
                .join("wave4-sec-parity");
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

/// `#7068` — Passing a Unix FIFO (named pipe) to `open_existing_read_only`
/// must fail immediately with a non-regular-file error rather than blocking
/// forever waiting for a writer.
#[cfg(unix)]
#[test]
fn fifo_path_rejected_without_blocking_7068() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    use std::sync::mpsc;
    use std::time::Duration;

    let dir = scratch_dir("fifo-7068-");
    let fifo_path = dir.path().join("malicious.fifo");
    let c_path = CString::new(fifo_path.as_os_str().as_bytes()).expect("cstr");
    // SAFETY: valid nul-terminated path created inside our private tempdir.
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

    let (tx, rx) = mpsc::channel();
    let probe_path = fifo_path.clone();
    std::thread::spawn(move || {
        let res = ai_memory::db::open_existing_read_only(&probe_path)
            .map(|_| ())
            .map_err(|e| format!("{e:#}"));
        let _ = tx.send(res);
    });

    let res = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("#7068: open_existing_read_only MUST NOT block on a FIFO");
    let err = res.expect_err("#7068: FIFO path must be rejected");
    assert!(
        err.to_lowercase().contains("regular file") || err.to_lowercase().contains("refusing"),
        "unexpected error for FIFO path: {err}"
    );
}

fn build_sqlite_app(db_path: &Path, admin: &str) -> (AppState, axum::Router) {
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let conn = ai_memory::db::open(db_path).expect("open sqlite db");
    let db: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.to_path_buf(),
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(SqliteStore::open(db_path).expect("open SqliteStore"));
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
        admin_agent_ids: Arc::new(vec![admin.to_string()]),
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
    let router = ai_memory::build_router(api_key_state, app.clone());
    (app, router)
}

/// `#8259` — `/api/v1/capabilities` reports additive `embedding.dimension_stored`,
/// `embedding.dimension_configured`, and `embedding.mismatch` on SQLite.
#[tokio::test]
async fn capabilities_reports_sqlite_embedding_dimension_8259() {
    let dir = scratch_dir("cap-8259-");
    let db_path = dir.path().join("cap8259.db");
    let (app, router) = build_sqlite_app(&db_path, "ai:cap-8259");

    // Seed a memory with an explicit 384-dim stored embedding.
    {
        let guard = app.db.lock().await;
        let now = chrono::Utc::now().to_rfc3339();
        let mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: "ns-cap-8259".into(),
            title: "emb-row".into(),
            content: "embedding dimension probe".into(),
            created_at: now.clone(),
            updated_at: now,
            ..Default::default()
        };
        let id = ai_memory::db::insert(&guard.0, &mem).expect("insert");
        let blob: Vec<u8> = vec![0.25_f32; 384]
            .into_iter()
            .flat_map(f32::to_le_bytes)
            .collect();
        guard
            .0
            .execute(
                "UPDATE memories SET embedding = ?1, embedding_dim = 384 WHERE id = ?2",
                rusqlite::params![blob, id],
            )
            .expect("stamp 384-dim embedding");
    }

    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/capabilities")
                .header("x-agent-id", "ai:cap-8259")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("bytes");
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(
        body["embedding"]["dimension_stored"], 384,
        "#8259: capabilities must surface stored embedding dimension: {body}"
    );
    assert!(
        body["embedding"].get("dimension_configured").is_some(),
        "#8259: capabilities must include embedding.dimension_configured: {body}"
    );
    assert!(
        body["embedding"]["mismatch"].is_boolean(),
        "#8259: capabilities must include boolean embedding.mismatch: {body}"
    );
}

/// `#8932` / `#8968` — Cross-owner `(title, namespace)` `owner_guard` refuses
/// silent takeover on both HTTP `POST /api/v1/import` and `migrate::migrate`,
/// while allowing same-owner updates.
#[tokio::test]
async fn cross_owner_title_namespace_import_and_migrate_refused_8932_8968() {
    let dir = scratch_dir("owner-guard-8932-");
    let dst_path = dir.path().join("dst.db");
    let src_path = dir.path().join("src.db");

    // 1. Seed dst owned by `ai:alice`.
    let dst_store = SqliteStore::open(&dst_path).expect("open dst");
    let now = chrono::Utc::now().to_rfc3339();
    let mut alice_mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "shared/ns".into(),
        title: "collision-title".into(),
        content: "alice original secret".into(),
        created_at: now.clone(),
        updated_at: now.clone(),
        ..Default::default()
    };
    alice_mem.metadata = json!({"agent_id": "ai:alice"});
    let alice_ctx = ai_memory::store::CallerContext::for_agent("ai:alice".to_string());
    let alice_id = dst_store
        .store(&alice_ctx, &alice_mem)
        .await
        .expect("seed alice");

    // 2. Seed src with DIFFERENT id, SAME (title, namespace), owned by `ai:mallory`.
    let src_store = SqliteStore::open(&src_path).expect("open src");
    let mut mallory_mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "shared/ns".into(),
        title: "collision-title".into(),
        content: "mallory hijack attempt".into(),
        created_at: now.clone(),
        updated_at: now.clone(),
        ..Default::default()
    };
    mallory_mem.metadata = json!({"agent_id": "ai:mallory"});
    let mallory_ctx = ai_memory::store::CallerContext::for_agent("ai:mallory".to_string());
    let _mallory_id = src_store
        .store(&mallory_ctx, &mallory_mem)
        .await
        .expect("seed mallory");

    // 3. `migrate::migrate` MUST refuse cross-owner collision and preserve Alice's row.
    let report = ai_memory::migrate::migrate(&src_store, &dst_store, 100, None, false).await;
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("owner_guard") || e.contains("cross-owner")),
        "#8932/#8968: migrate must report owner_guard refusal; got errors={:?}",
        report.errors
    );
    let intact = dst_store
        .get(&alice_ctx, &alice_id)
        .await
        .expect("get alice");
    assert_eq!(
        intact.content, "alice original secret",
        "#8932/#8968: Alice's row must NOT be overwritten by Mallory"
    );

    // 4. HTTP `POST /api/v1/import` MUST also refuse cross-owner collision and preserve Alice's row.
    // (`import_memories` restamps `metadata.agent_id` to the admin caller `ai:admin-8932`,
    // which differs from Alice's owner `ai:alice`, tripping `#8932`/`#8968` `owner_guard`.)
    let (_app, router) = build_sqlite_app(&dst_path, "ai:admin-8932");
    let mallory_http = Memory {
        id: "mem-mallory-http-8932".to_string(),
        tier: Tier::Long,
        namespace: "shared/ns".into(),
        title: "collision-title".into(),
        content: "mallory http hijack".into(),
        metadata: json!({"agent_id": "ai:mallory"}),
        created_at: now.clone(),
        updated_at: now,
        ..Default::default()
    };
    let import_payload = json!({
        "memories": [mallory_http]
    });
    let resp = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/import")
                .header("content-type", "application/json")
                .header("x-agent-id", "ai:admin-8932")
                .body(Body::from(serde_json::to_vec(&import_payload).unwrap()))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("bytes");
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(
        body["imported"], 0,
        "#8932/#8968: cross-owner HTTP import must not import hijacked row: {body}"
    );
    assert!(
        body["errors"]
            .as_array()
            .is_some_and(|errs| !errs.is_empty()),
        "#8932/#8968: HTTP import must report a refusal error: {body}"
    );
    let still_intact = dst_store
        .get(&alice_ctx, &alice_id)
        .await
        .expect("get alice after http");
    assert_eq!(still_intact.content, "alice original secret");
}

/// `#2807` — `migrate::migrate` copies signed `governance_rules` verbatim and
/// is idempotent on re-run (`governance_rules_skipped == 1`).
#[tokio::test]
async fn migrate_copies_signed_governance_rules_idempotently_2807() {
    let dir = scratch_dir("migrate-gov-2807-");
    let src_path = dir.path().join("src-gov.db");
    let dst_path = dir.path().join("dst-gov.db");

    let src_conn = ai_memory::db::open(&src_path).expect("open src");
    let kp = ai_memory::identity::keypair::generate("operator-2807").expect("keygen");
    let mut rule = Rule {
        id: "rule-2807-signed".to_string(),
        kind: "content_contains".to_string(),
        matcher: "force-push".to_string(),
        severity: "refuse".to_string(),
        reason: "Signed rule migrated verbatim".to_string(),
        namespace: "*".to_string(),
        created_by: "operator-2807".to_string(),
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
    ai_memory::governance::rules_store::insert(&src_conn, &rule).expect("insert rule");
    drop(src_conn);

    let src_store = SqliteStore::open(&src_path).expect("open src store");
    let dst_store = SqliteStore::open(&dst_path).expect("open dst store");

    let report1 = ai_memory::migrate::migrate(&src_store, &dst_store, 100, None, false).await;
    assert!(report1.errors.is_empty(), "errors: {:?}", report1.errors);
    assert_eq!(
        report1.governance_rules_written, 1,
        "#2807: expected 1 newly migrated governance rule (plus built-in seeds skipped): {report1:?}"
    );
    let total_rules = report1.governance_rules_written + report1.governance_rules_skipped;
    assert_eq!(report1.governance_rules_read, total_rules);

    // Verify signature + flags survived verbatim and cryptographically verify on dst.
    let dst_conn = ai_memory::db::open(&dst_path).expect("open dst conn");
    let migrated = ai_memory::governance::rules_store::list(&dst_conn)
        .expect("list dst rules")
        .into_iter()
        .find(|r| r.id == "rule-2807-signed")
        .expect("migrated rule present");
    assert_eq!(migrated.signature.as_deref(), Some(sig_bytes.as_slice()));
    assert!(verify_rule_signature(&migrated, &kp.public).is_ok());
    assert!(migrated.enabled);
    assert!(migrated.pinned);
    drop(dst_conn);

    // Second run is idempotent: every rule (including our migrated rule) is skipped.
    let report2 = ai_memory::migrate::migrate(&src_store, &dst_store, 100, None, false).await;
    assert!(report2.errors.is_empty(), "errors2: {:?}", report2.errors);
    assert_eq!(report2.governance_rules_written, 0);
    assert_eq!(report2.governance_rules_skipped, total_rules);
}

/// `#9336` — Sealed `refresh_agent_keys_from_sqlite` reads directly from the
/// live SQLite handle and updates `EnrolledAgentKeys` without allowing callers
/// to inject stale pre-read rows.
#[tokio::test]
async fn sealed_refresh_agent_keys_from_sqlite_9336() {
    let conn = ai_memory::db::open(Path::new(":memory:")).expect("open memory db");
    let db: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        std::path::PathBuf::from(":memory:"),
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    let registry = ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty();
    let res =
        ai_memory::handlers::identity_binding::refresh_agent_keys_from_sqlite(&registry, &db).await;
    assert!(
        matches!(
            res,
            ai_memory::handlers::identity_binding::AgentKeyRefresh::Unchanged(0)
        ),
        "empty refresh expected Unchanged(0), got {res:?}"
    );

    {
        let guard = db.lock().await;
        let key_hash = "a".repeat(64);
        let _ = ai_memory::db::bind_agent_api_key(&guard.0, "ai:agent-9336", &key_hash)
            .expect("bind agent api key");
    }
    let res_after =
        ai_memory::handlers::identity_binding::refresh_agent_keys_from_sqlite(&registry, &db).await;
    assert!(
        matches!(
            res_after,
            ai_memory::handlers::identity_binding::AgentKeyRefresh::Installed(1)
        ),
        "refresh after bind expected Installed(1), got {res_after:?}"
    );
    assert_eq!(registry.len(), 1);
}

/// `#9633` — MCP tool error classification never exposes raw SQLite syntax /
/// table names in tool errors (`update`, `namespace`, `skill_retire`).
#[test]
fn mcp_error_classification_redacts_raw_sql_errors_9633() {
    let conn =
        ai_memory::storage::open_unmigrated(std::path::Path::new(":memory:")).expect("bare sqlite");
    // Drop-free empty sqlite has no tables -> triggers raw SQLite "no such table" error
    // which MUST be classified/redacted before surfacing to MCP clients.
    let err = ai_memory::mcp::handle_namespace_set_standard(
        &conn,
        &json!({ "namespace": "team/ops", "standard": "strict" }),
    )
    .expect_err("bare sqlite must fail");
    let msg = format!("{err:#}");
    assert!(
        !msg.contains("no such table") && !msg.contains("SQLITE_"),
        "#9633: raw SQLite internals must not leak into MCP error: {msg}"
    );
}
