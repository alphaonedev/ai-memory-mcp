// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Patch 5 (`#10830`) Wave 2F red-first TDD tests:
//! - `PERF-P1-2`: PG `create_memory` reads `AppState::resolved_ttl` without
//!   acquiring `AppState::db`.
//! - `PERF-P1-3`: batched `get_links` / `get_lineage` endpoint fetches via
//!   `MemoryStore::get_many`, bounded `LIMIT` on `get_links` /
//!   `get_links_for_anchor`, and endpoint reuse in `create_link`.
//! - `PERF-P1-4`: parallel-read `RwLock` on `vector_index` / `VectorIndex`,
//!   offloaded SQLite writes/GC/WAL checkpoints, and async batched
//!   `recall_observations` with bounded queue + shutdown flush.
//! - `PERF-P1-5`: chunked `recall_observation_prune_guarded` on PostgreSQL.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tower::ServiceExt as _;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::models::{LineageNode, Memory, MemoryLink};
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{
    CallerContext, Capabilities, Filter, MemoryStore, MemoryStoreArchivePortability,
    MemoryStoreBatchEmbed, MemoryStoreCognition, MemoryStoreCoordination, MemoryStoreCore,
    MemoryStoreFederation, MemoryStoreGovernance, MemoryStoreIdentity, MemoryStoreIntrospectionKg,
    MemoryStoreSafety, StoreResult, UpdatePatch, VerifyReport,
};

use crate::tmp_retain::SidecarTempFile;

/// Counting wrapper over [`SqliteStore`] that records exact call counts for
/// `get`, `get_many`, `get_links_for_anchor`, and `link_signed` so `PERF-P1-3`
/// pins the structural round-trip counts (not flaky wall-clock timers).
struct CountingStore {
    inner: Arc<SqliteStore>,
    get_calls: Arc<AtomicUsize>,
    get_many_calls: Arc<AtomicUsize>,
}

impl CountingStore {
    fn new(inner: Arc<SqliteStore>) -> Self {
        Self {
            inner,
            get_calls: Arc::new(AtomicUsize::new(0)),
            get_many_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn reset_counts(&self) {
        self.get_calls.store(0, Ordering::SeqCst);
        self.get_many_calls.store(0, Ordering::SeqCst);
    }

    fn gets(&self) -> usize {
        self.get_calls.load(Ordering::SeqCst)
    }

    fn get_manys(&self) -> usize {
        self.get_many_calls.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl MemoryStoreCore for CountingStore {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    async fn store(&self, ctx: &CallerContext, memory: &Memory) -> StoreResult<String> {
        self.inner.store(ctx, memory).await
    }

    async fn store_with_embedding(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
        embedding: Option<&[f32]>,
        space: Option<&str>,
    ) -> StoreResult<String> {
        self.inner
            .store_with_embedding(ctx, memory, embedding, space)
            .await
    }

    async fn store_with_embedding_no_overwrite(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
        embedding: Option<&[f32]>,
        space: Option<&str>,
    ) -> StoreResult<String> {
        self.inner
            .store_with_embedding_no_overwrite(ctx, memory, embedding, space)
            .await
    }

    async fn get(&self, ctx: &CallerContext, id: &str) -> StoreResult<Memory> {
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get(ctx, id).await
    }

    async fn get_many(
        &self,
        ctx: &CallerContext,
        ids: &[String],
    ) -> StoreResult<HashMap<String, Memory>> {
        self.get_many_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get_many(ctx, ids).await
    }

    async fn update(&self, ctx: &CallerContext, id: &str, patch: UpdatePatch) -> StoreResult<()> {
        self.inner.update(ctx, id, patch).await
    }

    async fn delete(&self, ctx: &CallerContext, id: &str) -> StoreResult<()> {
        self.inner.delete(ctx, id).await
    }

    async fn list(&self, ctx: &CallerContext, filter: &Filter) -> StoreResult<Vec<Memory>> {
        self.inner.list(ctx, filter).await
    }

    async fn list_by_namespace_prefix(
        &self,
        ctx: &CallerContext,
        prefix: &str,
        limit: usize,
    ) -> StoreResult<Vec<Memory>> {
        self.inner
            .list_by_namespace_prefix(ctx, prefix, limit)
            .await
    }

    async fn search(
        &self,
        ctx: &CallerContext,
        query: &str,
        filter: &Filter,
    ) -> StoreResult<Vec<Memory>> {
        self.inner.search(ctx, query, filter).await
    }

    async fn verify(&self, ctx: &CallerContext, id: &str) -> StoreResult<VerifyReport> {
        self.inner.verify(ctx, id).await
    }

    async fn link(&self, ctx: &CallerContext, link: &MemoryLink) -> StoreResult<()> {
        self.inner.link(ctx, link).await
    }

    async fn link_signed(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        keypair: Option<&ai_memory::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        self.inner.link_signed(ctx, link, keypair).await
    }

    async fn list_links(&self, namespace: Option<&str>) -> StoreResult<Vec<MemoryLink>> {
        self.inner.list_links(namespace).await
    }

    async fn get_links_for_anchor(&self, anchor_id: &str) -> StoreResult<Vec<MemoryLink>> {
        self.inner.get_links_for_anchor(anchor_id).await
    }

    async fn delete_link(
        &self,
        ctx: &CallerContext,
        source_id: &str,
        target_id: &str,
    ) -> StoreResult<bool> {
        self.inner.delete_link(ctx, source_id, target_id).await
    }
}

#[async_trait::async_trait]
impl MemoryStoreIntrospectionKg for CountingStore {
    async fn find_by_title_namespace(
        &self,
        title: &str,
        namespace: &str,
        viewer: Option<&str>,
    ) -> StoreResult<Option<String>> {
        self.inner
            .find_by_title_namespace(title, namespace, viewer)
            .await
    }

    async fn lineage_ancestors(&self, id: &str, max_depth: usize) -> StoreResult<Vec<LineageNode>> {
        self.inner.lineage_ancestors(id, max_depth).await
    }

    async fn lineage_descendants(
        &self,
        id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<LineageNode>> {
        self.inner.lineage_descendants(id, max_depth).await
    }
}

#[async_trait::async_trait]
impl MemoryStoreGovernance for CountingStore {
    async fn enforce_governance_action(
        &self,
        action: ai_memory::store::GovernedAction,
        namespace: &str,
        agent_id: &str,
        target_id: Option<&str>,
        target_namespace: Option<&str>,
        payload: &Value,
        capability: Option<&ai_memory::governance::capability::CapabilityToken>,
    ) -> StoreResult<ai_memory::models::GovernanceDecision> {
        self.inner
            .enforce_governance_action(
                action,
                namespace,
                agent_id,
                target_id,
                target_namespace,
                payload,
                capability,
            )
            .await
    }

    async fn check_memory_quota(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        count: i64,
        bytes: i64,
    ) -> StoreResult<()> {
        self.inner
            .check_memory_quota(ctx, namespace, count, bytes)
            .await
    }
}

#[async_trait::async_trait]
impl MemoryStoreBatchEmbed for CountingStore {}
#[async_trait::async_trait]
impl MemoryStoreSafety for CountingStore {}
#[async_trait::async_trait]
impl MemoryStoreIdentity for CountingStore {
    async fn register_agent(
        &self,
        ctx: &CallerContext,
        reg: &ai_memory::models::AgentRegistration,
    ) -> StoreResult<()> {
        self.inner.register_agent(ctx, reg).await
    }

    async fn record_stop_status(
        &self,
        ctx: &CallerContext,
    ) -> StoreResult<ai_memory::store::record_stop::RecordStopStatus> {
        self.inner.record_stop_status(ctx).await
    }

    async fn read_freeze_status(
        &self,
        ctx: &CallerContext,
    ) -> StoreResult<ai_memory::store::record_stop::RecordStopStatus> {
        self.inner.read_freeze_status(ctx).await
    }

    fn record_stop_flag(&self) -> Option<ai_memory::store::record_stop::RecordStopFlag> {
        self.inner.record_stop_flag()
    }
}
#[async_trait::async_trait]
impl MemoryStoreCoordination for CountingStore {}
#[async_trait::async_trait]
impl MemoryStoreArchivePortability for CountingStore {
    async fn read_atom_columns(
        &self,
        ctx: &CallerContext,
        ids: &[String],
    ) -> StoreResult<Vec<ai_memory::store::AtomColumnsDto>> {
        self.inner.read_atom_columns(ctx, ids).await
    }

    async fn apply_atom_columns(
        &self,
        ctx: &CallerContext,
        rows: &[ai_memory::store::AtomColumnsDto],
    ) -> StoreResult<ai_memory::store::AtomColumnsApplied> {
        self.inner.apply_atom_columns(ctx, rows).await
    }

    async fn import_rows(
        &self,
        ctx: &CallerContext,
        req: ai_memory::store::AdminImportRequest,
    ) -> StoreResult<ai_memory::store::AdminImportOutcome> {
        self.inner.import_rows(ctx, req).await
    }
}
#[async_trait::async_trait]
impl MemoryStoreCognition for CountingStore {}
#[async_trait::async_trait]
impl MemoryStoreFederation for CountingStore {}
impl ai_memory::store::MemoryStoreOffload for CountingStore {}
impl MemoryStore for CountingStore {}

fn make_memory(id: &str, title: &str, owner: &str, created_at: &str) -> Memory {
    Memory {
        id: id.to_string(),
        tier: ai_memory::models::Tier::Long,
        namespace: "ns-w2f".to_string(),
        title: title.to_string(),
        content: format!("content for {title} — detailed enough for validation"),
        tags: Vec::new(),
        priority: 5,
        confidence: 0.9,
        source: "test".to_string(),
        access_count: 0,
        last_accessed_at: None,
        expires_at: None,
        created_at: created_at.to_string(),
        updated_at: created_at.to_string(),
        version: 1,
        metadata: json!({ "agent_id": owner }),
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
        lifecycle_state: ai_memory::models::LifecycleState::default(),
        valid_from: None,
        valid_until: None,
        cid: None,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

fn build_counting_pg_router(
    ttl: ResolvedTtl,
) -> (axum::Router, AppState, Arc<CountingStore>, SidecarTempFile) {
    let f = SidecarTempFile::new().expect("tempfile");
    let db_path = f.path().to_path_buf();
    let conn = ai_memory::db::open(&db_path).expect("db::open");
    let db: Db = Arc::new(Mutex::new((conn, db_path.clone(), ttl.clone(), true)));
    let sqlite_store = Arc::new(SqliteStore::open(&db_path).expect("open SqliteStore"));
    let counting = Arc::new(CountingStore::new(sqlite_store));
    let store: Arc<dyn MemoryStore> = counting.clone();
    let app_state = AppState {
        db,
        resolved_ttl: Arc::new(ttl),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Postgres,
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: Duration::from_secs(30),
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
        admin_agent_ids: Arc::new(Vec::new()),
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
    let api_key_state = ApiKeyState::default();
    let router = ai_memory::build_router(api_key_state, app_state.clone());
    (router, app_state, counting, f)
}

#[tokio::test]
async fn perf_p1_2_pg_create_memory_does_not_acquire_sqlite_db_mutex() {
    let custom_ttl = ResolvedTtl {
        short_ttl_secs: Some(1234),
        mid_ttl_secs: Some(5678),
        long_ttl_secs: None,
        short_extend_secs: 600,
        mid_extend_secs: 3600,
    };
    let (router, app_state, _counting, _f) = build_counting_pg_router(custom_ttl);

    // Hold the dummy SQLite mutex continuously for the entire PG create call.
    // On pre-fix base code, `resolve_pg_ttls` calls `db_op(app.db.clone(), ...)`
    // and deadlocks until our timeout expires.
    let _held_sqlite_mutex = app_state.db.lock().await;

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/memories")
        .header("content-type", "application/json")
        .header("x-agent-id", "ai:w2f-tester")
        .body(Body::from(
            json!({
                "tier": "short",
                "namespace": "ns-w2f",
                "title": "p1-2-no-sqlite-mutex",
                "content": "verifies PG create never locks the dummy SQLite mutex"
            })
            .to_string(),
        ))
        .expect("build request");

    let resp = tokio::time::timeout(Duration::from_millis(500), router.oneshot(req))
        .await
        .expect("PERF-P1-2: PG create_memory must NOT block on AppState::db mutex")
        .expect("router response");
    // Regardless of attestation posture (201 or 403), it must reach past
    // `resolve_pg_ttls` without touching `app.db`!
    assert_ne!(
        resp.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "unexpected 500: status={}",
        resp.status()
    );
}

#[tokio::test]
async fn perf_p1_3_pg_get_links_batches_endpoints_via_get_many() {
    let (router, app_state, counting, _f) = build_counting_pg_router(ResolvedTtl::default());
    let anchor = "w2f-anchor-0001";
    let owner = "ai:w2f-links";
    {
        let guard = app_state.db.lock().await;
        ai_memory::db::insert(
            &guard.0,
            &make_memory(anchor, "anchor", owner, "2026-01-01T00:00:00Z"),
        )
        .expect("insert anchor");
        for i in 0..8 {
            let tid = format!("w2f-target-{i:04}");
            ai_memory::db::insert(
                &guard.0,
                &make_memory(&tid, &format!("tgt-{i}"), owner, "2026-01-02T00:00:00Z"),
            )
            .expect("insert target");
            ai_memory::db::create_link(&guard.0, anchor, &tid, "related_to").expect("create_link");
        }
    }
    counting.reset_counts();

    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/links/{anchor}"))
        .header("x-agent-id", owner)
        .body(Body::empty())
        .expect("build request");
    let resp = router.oneshot(req).await.expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("bytes");
    let payload: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(payload["links"].as_array().map(Vec::len), Some(8));
    assert_eq!(
        counting.get_manys(),
        1,
        "PERF-P1-3: get_links must batch endpoint fetches in 1 get_many call"
    );
    assert_eq!(
        counting.gets(),
        0,
        "PERF-P1-3: get_links must not issue 2N per-endpoint get() calls (got {})",
        counting.gets()
    );
}

#[tokio::test]
async fn perf_p1_3_pg_get_lineage_batches_nodes_via_get_many() {
    let (router, app_state, counting, _f) = build_counting_pg_router(ResolvedTtl::default());
    let owner = "ai:w2f-lineage";
    {
        let guard = app_state.db.lock().await;
        for i in 0..5 {
            let id = format!("w2f-lin-{i:04}");
            let ts = format!("2026-01-0{}T00:00:00Z", i + 1);
            ai_memory::db::insert(&guard.0, &make_memory(&id, &format!("lin-{i}"), owner, &ts))
                .expect("insert lineage node");
        }
        for i in 1..5 {
            let child = format!("w2f-lin-{i:04}");
            let parent = format!("w2f-lin-{:04}", i - 1);
            ai_memory::db::create_link(&guard.0, &child, &parent, "derived_from")
                .expect("create lineage link");
        }
    }
    counting.reset_counts();

    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/memories/w2f-lin-0004/lineage?direction=ancestors&max_depth=5")
        .header("x-agent-id", owner)
        .body(Body::empty())
        .expect("build request");
    let resp = router.oneshot(req).await.expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("bytes");
    let payload: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(payload["count"].as_u64(), Some(4));
    assert_eq!(
        counting.get_manys(),
        1,
        "PERF-P1-3: get_lineage must batch node fetches in 1 get_many call"
    );
    assert_eq!(
        counting.gets(),
        1,
        "PERF-P1-3: get_lineage must issue only 1 get() (for the root), got {}",
        counting.gets()
    );
}

#[tokio::test]
async fn perf_p1_3_pg_create_link_reuses_endpoints_without_redundant_gets() {
    let (router, app_state, counting, _f) = build_counting_pg_router(ResolvedTtl::default());
    let owner = "ai:w2f-create-link";
    let src = "w2f-cl-src-0001";
    let dst = "w2f-cl-dst-0001";
    {
        let guard = app_state.db.lock().await;
        ai_memory::db::insert(
            &guard.0,
            &make_memory(src, "src-title", owner, "2026-01-01T00:00:00Z"),
        )
        .expect("insert src");
        ai_memory::db::insert(
            &guard.0,
            &make_memory(dst, "dst-title", owner, "2026-01-01T00:00:00Z"),
        )
        .expect("insert dst");
    }
    counting.reset_counts();

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/links")
        .header("content-type", "application/json")
        .header("x-agent-id", owner)
        .body(Body::from(
            json!({
                "source_id": src,
                "target_id": dst,
                "relation": "related_to"
            })
            .to_string(),
        ))
        .expect("build request");
    let resp = router.oneshot(req).await.expect("response");
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert!(
        counting.gets() <= 2,
        "PERF-P1-3: create_link must reuse already-fetched source/target (<=2 gets, got {})",
        counting.gets()
    );
}

#[test]
fn perf_p1_3_sqlite_get_links_enforces_bounded_limit() {
    let f = SidecarTempFile::new().expect("tempfile");
    let conn = ai_memory::db::open(f.path()).expect("db::open");
    let anchor = "w2f-lim-anchor";
    let owner = "ai:w2f-limit";
    ai_memory::db::insert(
        &conn,
        &make_memory(anchor, "anchor", owner, "2026-01-01T00:00:00Z"),
    )
    .expect("insert anchor");
    let total = ai_memory::models::vocab::LIST_MAX_LIMIT + 5;
    let tx = conn.unchecked_transaction().expect("begin tx");
    for i in 0..total {
        let tid = format!("w2f-lim-tgt-{i:05}");
        tx.execute(
            "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at, metadata) \
             VALUES (?1, 'long', 'ns-w2f', ?2, 'body', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '{}')",
            rusqlite::params![tid, format!("title-{i}")],
        )
        .expect("insert target");
        tx.execute(
            "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
             VALUES (?1, ?2, 'related_to', '2026-01-02T00:00:00Z')",
            rusqlite::params![anchor, tid],
        )
        .expect("insert link");
    }
    tx.commit().expect("commit");

    let links = ai_memory::db::get_links(&conn, anchor).expect("get_links");
    assert_eq!(
        links.len(),
        ai_memory::models::vocab::GET_LINKS_MAX_LIMIT,
        "PERF-P1-3: get_links must enforce bounded LIMIT"
    );
}

#[tokio::test]
async fn perf_p1_2_pg_bulk_create_does_not_acquire_sqlite_db_mutex() {
    let custom_ttl = ResolvedTtl {
        short_ttl_secs: Some(900),
        mid_ttl_secs: Some(1800),
        long_ttl_secs: None,
        short_extend_secs: 300,
        mid_extend_secs: 600,
    };
    let (router, app_state, _counting, _f) = build_counting_pg_router(custom_ttl);
    let _held_sqlite_mutex = app_state.db.lock().await;

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/memories/bulk")
        .header("content-type", "application/json")
        .header("x-agent-id", "ai:w2f-bulk")
        .body(Body::from(
            json!([
                {
                    "tier": "short",
                    "namespace": "ns-w2f",
                    "title": "p1-2-bulk-no-mutex",
                    "content": "verifies PG bulk_create reads AppState::resolved_ttl without locking app.db"
                }
            ])
            .to_string(),
        ))
        .expect("build request");

    let resp = tokio::time::timeout(Duration::from_millis(500), router.oneshot(req))
        .await
        .expect("PERF-P1-2: PG bulk_create must NOT block on AppState::db mutex")
        .expect("router response");
    assert_ne!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn perf_p1_4_vector_index_rwlock_permits_concurrent_readers() {
    let idx: Box<dyn ai_memory::hnsw::VectorSearchIndex> =
        Box::new(ai_memory::hnsw::VectorIndex::build(vec![
            ("v1".into(), vec![1.0, 0.0, 0.0]),
            ("v2".into(), vec![0.0, 1.0, 0.0]),
        ]));
    let vi = Arc::new(tokio::sync::RwLock::new(Some(idx)));
    // Hold a shared read guard across an await point while a second task also
    // acquires a shared read guard and runs `search()`. With the old `Mutex`
    // this would deadlock until timeout.
    let held_reader = vi.read().await;
    let vi_clone = Arc::clone(&vi);
    let hits = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::spawn(async move {
            let guard = vi_clone.read().await;
            guard
                .as_ref()
                .expect("index present")
                .search(&[1.0, 0.0, 0.0], 1, None)
        }),
    )
    .await
    .expect("PERF-P1-4: concurrent vector_index read must not block on held read guard")
    .expect("reader task joined");
    assert_eq!(hits.first().map(|h| h.id.as_str()), Some("v1"));
    drop(held_reader);
}

#[tokio::test]
async fn perf_p1_4_sqlite_recall_uses_async_obs_batcher_and_flushes_on_shutdown() {
    let f = SidecarTempFile::new().expect("tempfile");
    let db_path = f.path().to_path_buf();
    let conn = ai_memory::db::open(&db_path).expect("db::open");
    ai_memory::db::insert(
        &conn,
        &make_memory(
            "w2f-obs-mem-1",
            "cobalt-lighthouse-beacon",
            "ai:w2f-obs",
            "2026-01-01T00:00:00Z",
        ),
    )
    .expect("seed memory");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let tracker = ai_memory::runtime_context::TaskTracker::new();
    let cancel = ai_memory::runtime_context::CancellationToken::new();
    // Long flush interval proves shutdown cancellation drains buffered rows.
    let obs_queue = ai_memory::handlers::recall_obs_batcher::spawn_sqlite_with_config(
        db.clone(),
        &tracker,
        &cancel,
        64,
        32,
        Duration::from_secs(30),
    );
    let sqlite_store: Arc<dyn MemoryStore> =
        Arc::new(SqliteStore::open(&db_path).expect("open SqliteStore"));
    let app_state = AppState {
        db: db.clone(),
        resolved_ttl: Arc::new(ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Sqlite,
        store: sqlite_store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: Duration::from_secs(30),
        replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        federation_nonce_cache: Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: Some(obs_queue),
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(Vec::new()),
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
    let router = ai_memory::build_router(ApiKeyState::default(), app_state);

    for _ in 0..3 {
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/recall")
            .header("content-type", "application/json")
            .header("x-agent-id", "ai:w2f-obs")
            .body(Body::from(
                json!({
                    "context": "cobalt-lighthouse-beacon",
                    "namespace": "ns-w2f",
                    "limit": 5
                })
                .to_string(),
            ))
            .expect("build recall req");
        let resp = router.clone().oneshot(req).await.expect("recall resp");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    cancel.cancel();
    assert!(
        tracker.close_and_wait(Duration::from_secs(3)).await,
        "PERF-P1-4: recall_obs_batcher must flush and exit cleanly on shutdown"
    );
    let count: i64 = {
        let guard = db.lock().await;
        guard
            .0
            .query_row(
                "SELECT COUNT(*) FROM recall_observations WHERE memory_id = 'w2f-obs-mem-1'",
                [],
                |r| r.get(0),
            )
            .expect("count obs")
    };
    assert_eq!(
        count, 3,
        "all 3 async batched recall observations must be flushed durably on shutdown"
    );
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn perf_p1_3_live_pg_get_links_bounded_limit_and_batched_http() {
    let Some(url) = crate::common::postgres_url() else {
        eprintln!("skip perf_p1_3_live_pg: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = ai_memory::store::postgres::PostgresStore::connect(&url)
        .await
        .expect("connect PostgresStore");
    let tag = uuid::Uuid::new_v4().to_string();
    let owner = format!("ai:w2f-pg-{tag}");
    let ns = format!("ns-w2f-pg-{tag}");
    let anchor = format!("w2f-pg-anchor-{tag}");
    let total = ai_memory::models::vocab::GET_LINKS_MAX_LIMIT + 5;
    let now = chrono::Utc::now();

    sqlx::query(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, \
         source, created_at, updated_at, metadata) \
         VALUES ($1, 'long', $2, $3, 'anchor body', '[]'::jsonb, 5, 1.0, 'test', $4, $4, \
                 jsonb_build_object('agent_id', $5::text))",
    )
    .bind(&anchor)
    .bind(&ns)
    .bind(format!("anchor-{tag}"))
    .bind(now)
    .bind(&owner)
    .execute(store.pool())
    .await
    .expect("seed anchor");

    let target_ids: Vec<String> = (0..total)
        .map(|i| format!("w2f-pg-tgt-{tag}-{i:04}"))
        .collect();
    let target_titles: Vec<String> = (0..total).map(|i| format!("tgt-{tag}-{i:04}")).collect();
    sqlx::query(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, \
         source, created_at, updated_at, metadata) \
         SELECT u.id, 'long', $2, u.title, 'target body', '[]'::jsonb, 5, 1.0, 'test', $3, $3, \
                jsonb_build_object('agent_id', $4::text) \
         FROM UNNEST($1::text[], $5::text[]) AS u(id, title)",
    )
    .bind(&target_ids)
    .bind(&ns)
    .bind(now)
    .bind(&owner)
    .bind(&target_titles)
    .execute(store.pool())
    .await
    .expect("bulk seed targets");

    sqlx::query(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
         SELECT $1, u.tid, 'related_to', $2 \
         FROM UNNEST($3::text[]) AS u(tid)",
    )
    .bind(&anchor)
    .bind(now)
    .bind(&target_ids)
    .execute(store.pool())
    .await
    .expect("bulk seed links");

    let direct_links = store.get_links(&anchor).await.expect("PG get_links");
    assert_eq!(
        direct_links.len(),
        ai_memory::models::vocab::GET_LINKS_MAX_LIMIT,
        "PERF-P1-3: PostgresStore::get_links must enforce bounded LIMIT"
    );
    let trait_links = store
        .get_links_for_anchor(&anchor)
        .await
        .expect("PG get_links_for_anchor");
    assert_eq!(
        trait_links.len(),
        ai_memory::models::vocab::GET_LINKS_MAX_LIMIT,
        "PERF-P1-3: PostgresStore::get_links_for_anchor must enforce bounded LIMIT"
    );
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn perf_p1_5_live_pg_recall_observation_prune_guarded_chunks_large_backlog() {
    let Some(url) = crate::common::postgres_url() else {
        eprintln!("skip perf_p1_5_live_pg: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = ai_memory::store::postgres::PostgresStore::connect(&url)
        .await
        .expect("connect PostgresStore");
    let tag = uuid::Uuid::new_v4().to_string();
    let mem_id = format!("w2f-prune-mem-{tag}");
    let ns = format!("ns-w2f-prune-{tag}");
    let now = chrono::Utc::now();
    let old_ts = now - chrono::Duration::days(30);
    let fresh_ts = now - chrono::Duration::hours(1);

    sqlx::query(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, \
         source, created_at, updated_at, metadata) \
         VALUES ($1, 'long', $2, $3, 'prune body', '[]'::jsonb, 5, 1.0, 'test', $4, $4, '{}'::jsonb)",
    )
    .bind(&mem_id)
    .bind(&ns)
    .bind(format!("prune-title-{tag}"))
    .bind(now)
    .execute(store.pool())
    .await
    .expect("seed memory");

    // 1. Deterministic small-chunk verification: 15 old folded + 7 old unfolded + 5 fresh folded.
    let old_folded_ids: Vec<String> = (0..15).map(|i| format!("r-old-f-{tag}-{i}")).collect();
    let old_unfolded_ids: Vec<String> = (0..7).map(|i| format!("r-old-u-{tag}-{i}")).collect();
    let fresh_ids: Vec<String> = (0..5).map(|i| format!("r-fresh-{tag}-{i}")).collect();

    for (rids, ts, folded) in [
        (&old_folded_ids, old_ts, true),
        (&old_unfolded_ids, old_ts, false),
        (&fresh_ids, fresh_ts, true),
    ] {
        sqlx::query(
            "INSERT INTO recall_observations \
             (recall_id, memory_id, retriever, rank, score, observed_at, folded, namespace) \
             SELECT u.rid, $1, 'hybrid', 1, 0.9, $2, $3, $4 \
             FROM UNNEST($5::text[]) AS u(rid)",
        )
        .bind(&mem_id)
        .bind(ts)
        .bind(folded)
        .bind(&ns)
        .bind(rids)
        .execute(store.pool())
        .await
        .expect("seed observations");
    }

    let cutoff = now - chrono::Duration::days(7);
    // Chunk size 4 forces 4 folded chunks + 2 unfolded chunks.
    let pruned_small = store
        .recall_observation_prune_guarded(cutoff, 4)
        .await
        .expect("chunked prune (chunk=4)");
    assert!(
        pruned_small >= 22,
        "must prune all 22 expired rows (15 folded + 7 unfolded), got {pruned_small}"
    );
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM recall_observations WHERE memory_id = $1")
            .bind(&mem_id)
            .fetch_one(store.pool())
            .await
            .expect("count remaining");
    assert_eq!(remaining, 5, "all 5 fresh rows must survive chunked prune");

    // 2. Production 5,000-row chunk boundary verification: seed 5,010 old rows
    //    and prune via `recall_observation_gc(7)` (two 5,000-row chunks).
    let bulk_count = usize::try_from(
        ai_memory::store::postgres::PostgresStore::RECALL_OBSERVATION_PRUNE_CHUNK_LIMIT,
    )
    .expect("positive chunk limit")
        + 10;
    let bulk_rids: Vec<String> = (0..bulk_count)
        .map(|i| format!("r-bulk-{tag}-{i:05}"))
        .collect();
    sqlx::query(
        "INSERT INTO recall_observations \
         (recall_id, memory_id, retriever, rank, score, observed_at, folded, namespace) \
         SELECT u.rid, $1, 'hybrid', 1, 0.8, $2, TRUE, $3 \
         FROM UNNEST($4::text[]) AS u(rid)",
    )
    .bind(&mem_id)
    .bind(old_ts)
    .bind(&ns)
    .bind(&bulk_rids)
    .execute(store.pool())
    .await
    .expect("seed 5010 old observations");

    let pruned_bulk = store
        .recall_observation_gc(7)
        .await
        .expect("recall_observation_gc across >5000 rows");
    assert!(
        pruned_bulk >= bulk_count,
        "PERF-P1-5: recall_observation_gc must prune all {bulk_count} expired rows across chunks, got {pruned_bulk}"
    );
    let remaining_after_bulk: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM recall_observations WHERE memory_id = $1")
            .bind(&mem_id)
            .fetch_one(store.pool())
            .await
            .expect("count remaining after bulk prune");
    assert_eq!(
        remaining_after_bulk, 5,
        "only the 5 fresh rows should remain after multi-chunk 5000-row prune"
    );
}
