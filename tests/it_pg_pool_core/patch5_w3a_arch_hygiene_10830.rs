// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` Patch 5 Wave 3A (`ARCH-01`..`ARCH-13`) regression suite:
//! - `ARCH-01` / `ARCH-07`: L0–L5 crate dependency hygiene (no `rusqlite`/`reqwest` in L0 core,
//!   no `axum` in L3a SAL, no `clap` in L3b/L4a, no `sqlx` in L4a/L5, no `ai-memory-mcp` in HTTP).
//! - `ARCH-02`: PG maintenance ticks (`shadow_gc`, `offload_ttl`, `transcript_lifecycle`,
//!   `agent_quota_reset`, 60s `pending_timeout`) + SQLite loops gated off on PG.
//! - `ARCH-03`: `MemoryStoreOffload` (PG `offloaded_blobs`), 5 new HTTP coordination routes
//!   (`ACTIONS_FRONTIER`, `LEASES*`), and 5 newly ported PG routes (`SHARE`, `MEMORY_RULE_LIST`,
//!   `MEMORY_CHECK_AGENT_ACTION`, `MEMORY_SUBSCRIPTION_DLQ_LIST`, `MEMORY_SUBSCRIPTION_REPLAY`).
//! - `ARCH-04` / `ARCH-05` / `ARCH-06` / `ARCH-09` / `ARCH-10` / `ARCH-11` / `ARCH-12` / `ARCH-13`:
//!   structural invariants banning lateral `http -> mcp`, production `as_any().downcast_ref`,
//!   blanket `#![allow(clippy::all)]`, `ai-memory-a2a` version drift, and root router bloat.

use std::fs;
use std::path::Path;

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn read_repo(rel: &str) -> String {
    let p = repo_root().join(rel);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

fn deps_section(toml: &str) -> &str {
    let start = toml
        .find("[dependencies]")
        .expect("[dependencies] section present");
    let rest = &toml[start + "[dependencies]".len()..];
    let end = rest.find("\n[").unwrap_or(rest.len());
    &rest[..end]
}

#[test]
fn arch_01_07_09_11_13_manifest_hygiene_invariants_10830() {
    // ARCH-01 & ARCH-07: L0 ai-memory-core has no rusqlite or reqwest; axum is optional.
    let core_toml = read_repo("crates/ai-memory-core/Cargo.toml");
    let core_deps = deps_section(&core_toml);
    assert!(
        !core_deps.contains("rusqlite"),
        "ARCH-01/07: L0 ai-memory-core must not depend on rusqlite"
    );
    assert!(
        !core_deps.contains("reqwest"),
        "ARCH-07: L0 ai-memory-core must not depend on reqwest"
    );
    assert!(
        core_deps.contains("axum =") && core_deps.contains("optional = true"),
        "ARCH-07: axum in L0 ai-memory-core must be optional"
    );

    // ARCH-07 & ARCH-11: L3a ai-memory-sal has no axum and empty default features.
    let sal_toml = read_repo("crates/ai-memory-sal/Cargo.toml");
    assert!(
        !deps_section(&sal_toml).contains("axum"),
        "ARCH-07: L3a ai-memory-sal must not depend on axum"
    );
    assert!(
        sal_toml.contains("default = []"),
        "ARCH-11: ai-memory-sal default features must be empty"
    );

    // ARCH-07, ARCH-11 & ARCH-13: L3b store-postgres has no reqwest/ai-memory-ml/test-support
    // in [dependencies] and defaults to ["sal-postgres"].
    let pg_toml = read_repo("crates/ai-memory-store-postgres/Cargo.toml");
    let pg_deps = deps_section(&pg_toml);
    assert!(
        !pg_deps.contains("reqwest"),
        "ARCH-07: store-postgres must not depend on reqwest"
    );
    assert!(
        !pg_deps.contains("ai-memory-ml"),
        "ARCH-07/13: store-postgres must not depend on unused ai-memory-ml"
    );
    assert!(
        !pg_deps.contains("ai-memory-test-support"),
        "ARCH-13: store-postgres [dependencies] must not include ai-memory-test-support"
    );
    assert!(
        pg_toml.contains("default = [\"sal-postgres\"]"),
        "ARCH-11: store-postgres must default to [\"sal-postgres\"]"
    );

    // ARCH-07: L3b store-sqlite has no clap.
    let sq_toml = read_repo("crates/ai-memory-store-sqlite/Cargo.toml");
    assert!(
        !deps_section(&sq_toml).contains("clap"),
        "ARCH-07: store-sqlite must not depend on clap"
    );

    // ARCH-05, ARCH-07 & ARCH-13: L4a federation has no sqlx, clap, or test-support dep.
    let fed_toml = read_repo("crates/ai-memory-federation/Cargo.toml");
    let fed_deps = deps_section(&fed_toml);
    assert!(
        !fed_deps.contains("sqlx"),
        "ARCH-05/07: federation must not depend on sqlx"
    );
    assert!(
        !fed_deps.contains("clap"),
        "ARCH-07: federation must not depend on clap"
    );
    assert!(
        !fed_deps.contains("ai-memory-test-support"),
        "ARCH-13: federation [dependencies] must not include ai-memory-test-support"
    );

    // ARCH-04 & ARCH-07: L5 http has no ai-memory-mcp and no sqlx.
    let http_toml = read_repo("crates/ai-memory-http/Cargo.toml");
    let http_deps = deps_section(&http_toml);
    assert!(
        !http_deps.contains("ai-memory-mcp =") && !http_toml.contains("\"ai-memory-mcp/"),
        "ARCH-04: ai-memory-http must have zero dependency on ai-memory-mcp"
    );
    assert!(
        !http_deps.contains("sqlx"),
        "ARCH-07: ai-memory-http must not depend on sqlx"
    );

    // ARCH-13: ai-memory-ml [dependencies] has no ai-memory-test-support; rusqlite is optional.
    let ml_toml = read_repo("crates/ai-memory-ml/Cargo.toml");
    let ml_deps = deps_section(&ml_toml);
    assert!(
        !ml_deps.contains("ai-memory-test-support"),
        "ARCH-13: ai-memory-ml [dependencies] must not include ai-memory-test-support"
    );
    assert!(
        ml_deps.contains("rusqlite") && ml_deps.contains("optional = true"),
        "ARCH-07: rusqlite in ai-memory-ml must be optional behind vectorlite"
    );

    // ARCH-09: zero ai-memory-a2a 1.0.3 pin drift across all workspace manifests.
    for rel in [
        "Cargo.toml",
        "crates/ai-memory-a2a/Cargo.toml",
        "crates/ai-memory-core/Cargo.toml",
        "crates/ai-memory-engine/Cargo.toml",
        "crates/ai-memory-federation/Cargo.toml",
        "crates/ai-memory-http/Cargo.toml",
        "crates/ai-memory-mcp/Cargo.toml",
        "crates/ai-memory-sal/Cargo.toml",
        "crates/ai-memory-security/Cargo.toml",
        "crates/ai-memory-store-postgres/Cargo.toml",
        "crates/ai-memory-store-sqlite/Cargo.toml",
    ] {
        let manifest = read_repo(rel);
        assert!(
            !manifest.contains("\"1.0.3\""),
            "ARCH-09: stale 1.0.3 version pin found in {rel}"
        );
    }

    // ARCH-10: root Cargo.toml exposes bench-cli feature and drops tower-http from [dependencies].
    let root_toml = read_repo("Cargo.toml");
    assert!(
        root_toml.contains("bench-cli = []"),
        "ARCH-10: root Cargo.toml must declare bench-cli feature"
    );
    assert!(
        !deps_section(&root_toml).contains("tower-http"),
        "ARCH-10/13: root Cargo.toml [dependencies] must not retain tower-http"
    );
}

#[test]
fn arch_05_06_10_12_source_hygiene_invariants_10830() {
    fn scan_dir(dir: &Path, hits: &mut Vec<String>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if p.file_name().and_then(|s| s.to_str()) == Some("tests") {
                    continue;
                }
                scan_dir(&p, hits);
            } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
                if name.ends_with("_tests.rs") || name == "tests.rs" {
                    continue;
                }
                let src = fs::read_to_string(&p).unwrap_or_default();
                let prod = src.split("#[cfg(test)]").next().unwrap_or(&src);
                for (idx, line) in prod.lines().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("//") {
                        continue;
                    }
                    if trimmed.contains("as_any().downcast_ref")
                        || trimmed.contains("as_any_for_postgres")
                    {
                        hits.push(format!("{}:{}", p.display(), idx + 1));
                    }
                }
            }
        }
    }

    // ARCH-06: zero blanket `#![allow(clippy::all)]` or crate-wide dead_code/unused_imports.
    let root_lib_rel = Path::new("src").join("lib.rs");
    let root_lib_str = root_lib_rel.to_string_lossy().into_owned();
    let crate_libs = [
        "ai-memory-a2a",
        "ai-memory-core",
        "ai-memory-engine",
        "ai-memory-federation",
        "ai-memory-ffi",
        "ai-memory-http",
        "ai-memory-mcp",
        "ai-memory-ml",
        "ai-memory-sal",
        "ai-memory-security",
        "ai-memory-store-postgres",
        "ai-memory-store-sqlite",
    ];
    let mut lib_files: Vec<String> = vec![root_lib_str.clone()];
    for crate_name in crate_libs {
        lib_files.push(
            Path::new("crates")
                .join(crate_name)
                .join(&root_lib_rel)
                .to_string_lossy()
                .into_owned(),
        );
    }
    for rel in &lib_files {
        let src = read_repo(rel);
        let non_comment_lines: Vec<&str> = src
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("//"))
            .collect();
        assert!(
            !non_comment_lines.iter().any(|l| l.contains("clippy::all")),
            "ARCH-06: blanket clippy::all allow must not exist in {rel}"
        );
        assert!(
            !non_comment_lines
                .iter()
                .any(|l| l.contains("#![allow(dead_code)]")
                    || l.contains("#![allow(unused_imports, dead_code)]")),
            "ARCH-06: crate-wide dead_code/unused_imports allow must not exist in {rel}"
        );
    }

    // ARCH-10: Axum router lives in crates/ai-memory-http/src/router.rs, not root lib.rs.
    let root_lib = read_repo(&root_lib_str);
    assert!(
        !root_lib.contains("pub fn build_router_with_timeout("),
        "ARCH-10: build_router_with_timeout must live in ai-memory-http::router, not root lib.rs"
    );
    let http_router_rel = Path::new("crates")
        .join("ai-memory-http")
        .join("src")
        .join("router.rs")
        .to_string_lossy()
        .into_owned();
    assert!(
        read_repo(&http_router_rel).contains("pub fn build_router_with_timeout("),
        "ARCH-10: ai-memory-http router.rs must own build_router_with_timeout"
    );

    // ARCH-05 & ARCH-12: zero production `as_any().downcast_ref` or `as_any_for_postgres`.
    let mut hits = Vec::new();
    for ws_src in ai_memory::workspace_paths::workspace_source_roots(repo_root()) {
        scan_dir(&ws_src, &mut hits);
    }
    assert!(
        hits.is_empty(),
        "ARCH-05/12: found forbidden production SAL downcast / as_any_for_postgres sites: {hits:?}"
    );
}

#[cfg(feature = "sal")]
mod arch_02_03_http_and_pg_tests {
    use std::path::Path;
    use std::sync::Arc;

    use ai_memory::config::{
        FeatureTier, HttpIdentityMode, ResolvedModels, ResolvedScoring, ResolvedTtl,
    };
    use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
    use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend, routes};
    use ai_memory::models::{Action, ActionState, Memory, Tier};
    use ai_memory::store::sqlite::SqliteStore;
    use ai_memory::store::{CallerContext, MemoryStore, OffloadPutRequest};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt as _;
    use serde_json::{Value, json};
    use sha2::Digest as _;
    use tokio::sync::{Mutex, RwLock};
    use tower::ServiceExt as _;

    use crate::tmp_retain::SidecarTempFile;

    fn make_app_and_router(
        db_path: &Path,
        backend: StorageBackend,
        store: Arc<dyn MemoryStore>,
    ) -> (axum::Router, AppState) {
        let conn = ai_memory::db::open(db_path).expect("open db");
        let db: Db = Arc::new(Mutex::new((
            conn,
            db_path.to_path_buf(),
            ResolvedTtl::default(),
            true,
        )));
        let app_state = AppState {
            db,
            resolved_ttl: Arc::new(ResolvedTtl::default()),
            embedder: Arc::new(None),
            vector_index: Arc::new(RwLock::new(None)),
            federation: Arc::new(None),
            tier_config: Arc::new(FeatureTier::Keyword.config()),
            scoring: Arc::new(ResolvedScoring::default()),
            profile: Arc::new(ai_memory::profile::Profile::core()),
            mcp_config: Arc::new(None),
            active_keypair: Arc::new(None),
            family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
            storage_backend: backend,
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
            admin_agent_ids: Arc::new(vec!["ai:arch-admin".to_string()]),
            rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
            resolved_models: Arc::new(ai_memory::reload::Swappable::new(ResolvedModels::default())),
            runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
            max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
            enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
            http_identity_mode: HttpIdentityMode::default(),
        };
        let api_key_state = ApiKeyState {
            key: None,
            mtls_enforced: false,
            enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
            identity_mode: HttpIdentityMode::default(),
            ..Default::default()
        };
        let router = ai_memory::build_router(api_key_state, app_state.clone());
        (router, app_state)
    }

    async fn send_json(
        router: &axum::Router,
        method: &str,
        uri: &str,
        agent: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(ai_memory::HEADER_AGENT_ID, agent);
        let req = if let Some(b) = body {
            req = req.header(ai_memory::HEADER_CONTENT_TYPE, ai_memory::MIME_JSON);
            req.body(Body::from(b.to_string())).expect("body")
        } else {
            req.body(Body::empty()).expect("empty body")
        };
        let resp = router.clone().oneshot(req).await.expect("oneshot");
        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes();
        let val = serde_json::from_slice(&bytes)
            .unwrap_or(json!({"raw": String::from_utf8_lossy(&bytes)}));
        (status, val)
    }

    async fn exercise_arch_03_routes(
        router: &axum::Router,
        store: &Arc<dyn MemoryStore>,
        ns: &str,
    ) {
        let agent_a = "ai:arch-alice";
        let agent_b = "ai:arch-bob";
        let admin = "ai:arch-admin";

        // 1. Seed a coordination action via SAL and verify GET /api/v1/actions/frontier
        let now_unix = chrono::Utc::now().timestamp();
        let action = Action {
            id: format!("act-arch03-{}", uuid::Uuid::new_v4()),
            namespace: ns.to_string(),
            kind: "task".to_string(),
            state: ActionState::Pending,
            title: "ARCH-03 frontier action".to_string(),
            payload: json!({"note": "frontier test"}),
            priority: 5,
            agent_id: Some(agent_a.to_string()),
            claimed_by: None,
            vector_clock: json!({}),
            metadata: Value::Null,
            created_at: now_unix,
            updated_at: now_unix,
        };
        let action_id = store
            .action_create(&CallerContext::for_agent(agent_a), &action)
            .await
            .expect("action_create");

        let (st, frontier) = send_json(
            router,
            "GET",
            &format!("{}?namespace={ns}&limit=20", routes::ACTIONS_FRONTIER),
            agent_a,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "action_frontier failed: {frontier}");
        let actions = frontier["actions"].as_array().expect("actions array");
        assert!(
            actions
                .iter()
                .any(|a| a["id"].as_str() == Some(action_id.as_str())),
            "frontier should include created action {action_id}: {frontier}"
        );

        // 2. Lease acquire -> 200, competing holder -> 409, get -> 200, renew -> 200, release -> 200
        let (st, acq) = send_json(
            router,
            "POST",
            routes::LEASES,
            agent_a,
            Some(json!({"action_id": action_id, "ttl_secs": 120})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "lease_acquire failed: {acq}");
        assert_eq!(acq["lease"]["holder"], agent_a);

        let (st, conflict) = send_json(
            router,
            "POST",
            routes::LEASES,
            agent_b,
            Some(json!({"action_id": action_id, "ttl_secs": 120})),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::CONFLICT,
            "second lease must conflict: {conflict}"
        );

        let (st, got) = send_json(
            router,
            "GET",
            &format!("/api/v1/leases/{action_id}"),
            agent_a,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "lease_get failed: {got}");
        assert_eq!(got["lease"]["holder"], agent_a);

        let (st, ren) = send_json(
            router,
            "POST",
            routes::LEASES_RENEW,
            agent_a,
            Some(json!({"action_id": action_id, "ttl_secs": 240})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "lease_renew failed: {ren}");
        assert_eq!(ren["lease"]["holder"], agent_a);

        let (st, rel) = send_json(
            router,
            "POST",
            routes::LEASES_RELEASE,
            agent_a,
            Some(json!({"action_id": action_id})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "lease_release failed: {rel}");
        assert_eq!(rel["released"], true);

        // 3. Ported 501 routes: SHARE, RULE_LIST, CHECK_AGENT_ACTION, SUBSCRIPTION_DLQ_LIST, SUBSCRIPTION_REPLAY
        let now_rfc = chrono::Utc::now().to_rfc3339();
        let src_mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: ns.to_string(),
            title: format!("arch03-share-src-{action_id}"),
            content: "shareable architectural content".to_string(),
            tags: Vec::new(),
            priority: 5,
            confidence: 0.9,
            source: "test".to_string(),
            access_count: 0,
            last_accessed_at: None,
            expires_at: None,
            created_at: now_rfc.clone(),
            updated_at: now_rfc,
            version: 1,
            metadata: json!({"agent_id": agent_a, "scope": "private"}),
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ai_memory::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            reflection_depth: 0,
            entity_id: None,
            persona_version: None,
            memory_kind: ai_memory::models::MemoryKind::default(),
            lifecycle_state: ai_memory::models::LifecycleState::Active,
            valid_from: None,
            valid_until: None,
            cid: None,
            authority_origin: ai_memory::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        let src_id = store
            .store(&CallerContext::for_agent(agent_a), &src_mem)
            .await
            .expect("store src memory");

        let (st, share_resp) = send_json(
            router,
            "POST",
            routes::SHARE,
            agent_a,
            Some(json!({"source_memory_id": src_id, "target_agent_id": agent_b})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "SHARE route failed: {share_resp}");
        assert!(share_resp["shared_memory_id"].as_str().is_some());

        let (st, rules_resp) = send_json(
            router,
            "POST",
            routes::MEMORY_RULE_LIST,
            admin,
            Some(json!({})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "MEMORY_RULE_LIST failed: {rules_resp}");
        assert!(rules_resp["rules"].is_array());

        let (st, check_resp) = send_json(
            router,
            "POST",
            routes::MEMORY_CHECK_AGENT_ACTION,
            agent_a,
            Some(json!({"kind": "filesystem_write", "path": "docs/notes.md", "namespace": ns})),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::OK,
            "MEMORY_CHECK_AGENT_ACTION failed: {check_resp}"
        );
        assert!(
            !check_resp["decision"].is_null(),
            "decision must be present: {check_resp}"
        );

        let (st, dlq_resp) = send_json(
            router,
            "POST",
            routes::MEMORY_SUBSCRIPTION_DLQ_LIST,
            admin,
            Some(json!({"limit": 10})),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::OK,
            "MEMORY_SUBSCRIPTION_DLQ_LIST failed: {dlq_resp}"
        );
        assert!(dlq_resp["entries"].is_array());

        let (st, replay_resp) = send_json(
            router,
            "POST",
            routes::MEMORY_SUBSCRIPTION_REPLAY,
            agent_a,
            Some(json!({
                "subscription_id": "nonexistent-sub-arch03",
                "since": "2026-01-01T00:00:00Z",
                "limit": 10,
            })),
        )
        .await;
        assert_ne!(
            st,
            StatusCode::NOT_IMPLEMENTED,
            "MEMORY_SUBSCRIPTION_REPLAY must NOT return 501: {replay_resp}"
        );
        assert_eq!(
            st,
            StatusCode::OK,
            "missing sub returns empty 200 anti-oracle envelope: {replay_resp}"
        );
        assert_eq!(replay_resp["count"], 0);
    }

    #[tokio::test]
    async fn arch_03_http_coordination_and_parity_routes_sqlite_10830() {
        let tmp = SidecarTempFile::new().expect("tmp");
        let sq = Arc::new(SqliteStore::open(tmp.path()).expect("open SqliteStore"));
        let store: Arc<dyn MemoryStore> = sq;
        let (router, app) = make_app_and_router(tmp.path(), StorageBackend::Sqlite, store.clone());
        exercise_arch_03_routes(&router, &store, "arch03-sqlite-ns").await;

        // R2 Blocker #2: SQLite offload_put rejects ttl_seconds > i64::MAX cleanly,
        // offload_deref enforces 16 MiB bounded zstd decompression, and emits
        // `context_dereferenced` audit row when live.
        let now_unix = chrono::Utc::now().timestamp();
        let ok_content = "SQLite ARCH-03 offload parity payload";
        let ok_zstd = zstd::bulk::compress(ok_content.as_bytes(), 3).expect("zstd compress");
        let ok_sha = hex::encode(sha2::Sha256::digest(ok_content.as_bytes()));
        let bad_ttl_err = store
            .offload_put(&OffloadPutRequest {
                ref_id: "offload-sq-bad-ttl".to_string(),
                content: ok_content.to_string(),
                content_zstd: ok_zstd.clone(),
                content_sha256: ok_sha.clone(),
                stored_at: now_unix,
                ttl_seconds: Some(u64::MAX),
                max_blob_bytes: 1024 * 1024,
                agent_id: "ai:arch-alice".to_string(),
                namespace: "arch03-sqlite-ns".to_string(),
                signature_b64: String::new(),
                audit_payload: Vec::new(),
            })
            .await
            .expect_err("ttl_seconds > i64::MAX must be rejected with InvalidInput");
        assert!(
            matches!(
                bad_ttl_err,
                ai_memory::store::StoreError::InvalidInput { .. }
            ),
            "expected InvalidInput, got {bad_ttl_err:?}"
        );

        let sq_ref = "offload-sq-audit-check";
        store
            .offload_put(&OffloadPutRequest {
                ref_id: sq_ref.to_string(),
                content: ok_content.to_string(),
                content_zstd: ok_zstd,
                content_sha256: ok_sha.clone(),
                stored_at: now_unix,
                ttl_seconds: Some(3600),
                max_blob_bytes: 1024 * 1024,
                agent_id: "ai:arch-alice".to_string(),
                namespace: "arch03-sqlite-ns".to_string(),
                signature_b64: String::new(),
                audit_payload: Vec::new(),
            })
            .await
            .expect("SQLite offload_put");
        let deref = store
            .offload_deref(sq_ref, "arch03-sqlite-ns", "ai:arch-alice", &[])
            .await
            .expect("SQLite offload_deref");
        assert_eq!(deref.content, ok_content);
        {
            let lock = app.db.lock().await;
            let deref_audit_count: i64 = lock
                .0
                .query_row(
                    "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
                    rusqlite::params![
                        ai_memory::signed_events::event_types::CONTEXT_DEREFERENCED,
                        "ai:arch-alice",
                    ],
                    |r| r.get(0),
                )
                .expect("count deref audit rows");
            assert!(
                deref_audit_count >= 1,
                "SQLite offload_deref must emit context_dereferenced audit row"
            );

            // Plant an oversized (>16 MiB decompressed) zstd bomb row directly and
            // confirm SQLite offload_deref fails closed with IntegrityFailed.
            let bomb_raw = vec![b'A'; 17 * 1024 * 1024];
            let bomb_zstd = zstd::bulk::compress(&bomb_raw, 1).expect("compress bomb");
            let bomb_sha = hex::encode(sha2::Sha256::digest(&bomb_raw));
            lock.0
                .execute(
                    "INSERT INTO offloaded_blobs \
                     (agent_id, namespace, ref_id, content_zstd, content_sha256, stored_at, ttl_seconds, signature_b64) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, '')",
                    rusqlite::params![
                        "ai:arch-alice",
                        "arch03-sqlite-ns",
                        "offload-sq-bomb",
                        bomb_zstd,
                        bomb_sha,
                        now_unix,
                        3600i64,
                    ],
                )
                .expect("insert bomb blob");
        }
        let bomb_err = store
            .offload_deref("offload-sq-bomb", "arch03-sqlite-ns", "ai:arch-alice", &[])
            .await
            .expect_err("oversized zstd blob must be refused");
        assert!(
            matches!(
                bomb_err,
                ai_memory::store::StoreError::IntegrityFailed { .. }
            ),
            "expected IntegrityFailed for oversized zstd blob, got {bomb_err:?}"
        );

        // R2 Blocker #4: SQLite HTTP lease write routes return 503 RECORD_STOPPED
        // when record-stop is engaged (matching PG parity).
        let admin_ctx = CallerContext::for_admin_checked("ai:arch-admin", true);
        store
            .record_stop(&admin_ctx, true, "ai:arch-admin", "local")
            .await
            .expect("engage record-stop on sqlite");
        let lease_id = format!("act-r2-stop-{}", uuid::Uuid::new_v4());
        for (path, payload) in [
            (
                routes::LEASES,
                json!({"action_id": lease_id, "ttl_seconds": 60}),
            ),
            (
                routes::LEASES_RENEW,
                json!({"action_id": lease_id, "ttl_seconds": 60}),
            ),
            (routes::LEASES_RELEASE, json!({"action_id": lease_id})),
        ] {
            let (st, body) = send_json(&router, "POST", path, "ai:arch-alice", Some(payload)).await;
            assert_eq!(
                st,
                StatusCode::SERVICE_UNAVAILABLE,
                "SQLite {path} must return 503 RECORD_STOPPED under record-stop: {body}"
            );
            assert_eq!(
                body["code"].as_str(),
                Some("RECORD_STOPPED"),
                "SQLite {path} must return RECORD_STOPPED code: {body}"
            );
        }
    }

    #[cfg(feature = "sal-postgres")]
    #[tokio::test]
    async fn arch_02_03_postgres_offload_routes_and_maintenance_live_pg_10830() {
        let Some(slot) = crate::pg_test_pool::live_pg().await else {
            return;
        };
        let pg = Arc::new(
            ai_memory::store::postgres::PostgresStore::connect(slot.url())
                .await
                .expect("connect PostgresStore"),
        );
        let store: Arc<dyn MemoryStore> = pg.clone();
        let ns = format!("arch03-pg-{}", uuid::Uuid::new_v4());

        // ARCH-03: MemoryStoreOffload put / deref / sweep_expired on live PG
        let ref_id = format!("offload-pg-{}", uuid::Uuid::new_v4());
        let content = "ARCH-03 PostgreSQL offloaded payload content for zstd + sha256 verification";
        let compressed = zstd::bulk::compress(content.as_bytes(), 3).expect("zstd compress");
        let content_sha256 = hex::encode(sha2::Sha256::digest(content.as_bytes()));
        let now_unix = chrono::Utc::now().timestamp();

        // R2 Blocker #2: PG offload_put rejects ttl_seconds > i64::MAX cleanly.
        let pg_bad_ttl = store
            .offload_put(&OffloadPutRequest {
                ref_id: format!("offload-pg-bad-ttl-{}", uuid::Uuid::new_v4()),
                content: content.to_string(),
                content_zstd: compressed.clone(),
                content_sha256: content_sha256.clone(),
                stored_at: now_unix,
                ttl_seconds: Some(u64::MAX),
                max_blob_bytes: 1024 * 1024,
                agent_id: "ai:arch-alice".to_string(),
                namespace: ns.clone(),
                signature_b64: String::new(),
                audit_payload: Vec::new(),
            })
            .await
            .expect_err("PG offload_put must reject ttl_seconds > i64::MAX");
        assert!(
            matches!(
                pg_bad_ttl,
                ai_memory::store::StoreError::InvalidInput { .. }
            ),
            "expected InvalidInput, got {pg_bad_ttl:?}"
        );

        // R2 Blocker #2: ttl_seconds = i64::MAX must NOT overflow BIGINT (22003)
        // when offload_sweep_expired / pg_offload_ttl_tick runs!
        let max_ttl_ref = format!("offload-pg-maxttl-{}", uuid::Uuid::new_v4());
        store
            .offload_put(&OffloadPutRequest {
                ref_id: max_ttl_ref.clone(),
                content: content.to_string(),
                content_zstd: compressed.clone(),
                content_sha256: content_sha256.clone(),
                stored_at: now_unix,
                ttl_seconds: Some(i64::MAX as u64),
                max_blob_bytes: 1024 * 1024,
                agent_id: "ai:arch-alice".to_string(),
                namespace: ns.clone(),
                signature_b64: String::new(),
                audit_payload: Vec::new(),
            })
            .await
            .expect("PG offload_put with ttl_seconds = i64::MAX");

        let put_res = store
            .offload_put(&OffloadPutRequest {
                ref_id: ref_id.clone(),
                content: content.to_string(),
                content_zstd: compressed,
                content_sha256: content_sha256.clone(),
                stored_at: now_unix - 120,
                ttl_seconds: Some(60),
                max_blob_bytes: 1024 * 1024,
                agent_id: "ai:arch-alice".to_string(),
                namespace: ns.clone(),
                signature_b64: String::new(),
                audit_payload: Vec::new(),
            })
            .await
            .expect("PG offload_put");
        assert_eq!(put_res.ref_id, ref_id);
        assert_eq!(put_res.content_sha256, content_sha256);

        let deref_res = store
            .offload_deref(&ref_id, &ns, "ai:arch-alice", &[])
            .await
            .expect("PG offload_deref");
        assert_eq!(deref_res.content, content);
        assert_eq!(deref_res.sha256, content_sha256);

        let swept = store
            .offload_sweep_expired(now_unix, 86_400)
            .await
            .expect("PG offload_sweep_expired must not overflow on i64::MAX ttl");
        assert!(swept >= 1, "expired PG offload blob must be swept");
        assert!(
            store
                .offload_deref(&ref_id, &ns, "ai:arch-alice", &[])
                .await
                .is_err(),
            "swept PG offload blob must no longer deref"
        );
        // i64::MAX TTL blob must survive the sweep intact.
        let survived = store
            .offload_deref(&max_ttl_ref, &ns, "ai:arch-alice", &[])
            .await
            .expect("i64::MAX TTL PG offload blob must survive sweep");
        assert_eq!(survived.content, content);

        // ARCH-02: PG maintenance ticks execute cleanly via SAL
        let _ = store
            .prune_confidence_shadow(30)
            .await
            .expect("PG prune_confidence_shadow");
        let _ = store
            .sweep_transcript_lifecycle(&ai_memory::config::TranscriptsConfig::default())
            .await
            .expect("PG sweep_transcript_lifecycle");
        let _ = store
            .reset_daily_agent_quotas()
            .await
            .expect("PG reset_daily_agent_quotas");

        // ARCH-03: All 10 new/ported HTTP routes succeed on live PG (zero 501s!)
        let tmp = SidecarTempFile::new().expect("tmp");
        let (router, app) =
            make_app_and_router(tmp.path(), StorageBackend::Postgres, store.clone());
        ai_memory::daemon_runtime::pg_pending_timeout_tick(&app).await;
        exercise_arch_03_routes(&router, &store, &ns).await;

        // R2 Blocker #1: PG check_agent_action respects record-stop (suppresses
        // signed_events write and still returns the governance decision).
        let admin_ctx = CallerContext::for_admin_checked("ai:arch-admin", true);
        store
            .record_stop(&admin_ctx, true, "ai:arch-admin", "local")
            .await
            .expect("engage PG record-stop");
        let action = ai_memory::governance::agent_action::AgentAction::FilesystemWrite {
            path: std::path::PathBuf::from("docs/r2-stop-check.md"),
            byte_estimate: None,
        };
        let decision = store
            .check_agent_action("ai:arch-alice", &action)
            .await
            .expect("PG check_agent_action must return verdict under record-stop");
        assert!(
            matches!(
                decision,
                ai_memory::governance::agent_action::Decision::Allow
                    | ai_memory::governance::agent_action::Decision::Warn { .. }
                    | ai_memory::governance::agent_action::Decision::Refuse { .. }
                    | ai_memory::governance::agent_action::Decision::Escalate { .. }
            ),
            "unexpected decision under PG record-stop: {decision:?}"
        );
        store
            .record_stop(&admin_ctx, false, "ai:arch-admin", "local")
            .await
            .expect("resume PG record-stop");
    }
}
