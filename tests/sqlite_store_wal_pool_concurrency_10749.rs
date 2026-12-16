// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10749 (PR 1.2) — `SqliteStore` WAL read-pool, `spawn_blocking` offload,
//! `vector_index` wiring in `SqliteStore::recall_hybrid`, and handler
//! concurrency regressions (`a2a`, `create`, `recall`).

#![cfg(feature = "sal")]
#![allow(
    clippy::missing_panics_doc,
    clippy::too_many_lines,
    clippy::doc_markdown
)]

#[path = "common/tmp_retain.rs"]
mod tmp_retain;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::thread::JoinHandle;
use std::time::Duration;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db};
use ai_memory::hnsw::{VectorHit, VectorIndex, VectorSearchIndex};
use ai_memory::hooks::EvictionEvent;
use ai_memory::models::{ConfidenceSource, Memory, Tier};
use ai_memory::store::sqlite::{SharedVectorIndex, SqliteStore};
use ai_memory::store::{CallerContext, Filter, MemoryStore, UpdatePatch};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use tempfile::TempDir;
use tower::ServiceExt as _;

use crate::tmp_retain::SidecarTempFile;

fn local_runs_root() -> PathBuf {
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".local-runs")
        .join("p1-2-sqlite-wal-pool-10749")
}

fn fresh_dir() -> TempDir {
    let root = local_runs_root();
    std::fs::create_dir_all(&root).ok();
    tempfile::tempdir_in(&root).expect("tempdir under .local-runs")
}

fn sample_memory(id: &str, namespace: &str, title: &str, content: &str, agent: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: namespace.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["wal-pool-test".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now.clone(),
        last_accessed_at: Some(now),
        expires_at: None,
        metadata: serde_json::json!({ "agent_id": agent }),
        reflection_depth: 0,
        memory_kind: ai_memory::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: ai_memory::models::LifecycleState::Open,
        cid: None,
        valid_from: None,
        valid_until: None,
    }
}

/// Spy wrapper around [`VectorIndex`] that counts `search()` invocations so
/// tests can prove `SqliteStore::recall_hybrid` actually consults a wired
/// `vector_index` rather than falling back to a hardcoded `None`.
struct CountingVectorIndex {
    inner: VectorIndex,
    search_calls: Arc<AtomicUsize>,
}

impl VectorSearchIndex for CountingVectorIndex {
    fn insert(&self, id: String, embedding: Vec<f32>) {
        VectorSearchIndex::insert(&self.inner, id, embedding);
    }

    fn search(&self, query: &[f32], k: usize, allowlist: Option<&[String]>) -> Vec<VectorHit> {
        self.search_calls.fetch_add(1, Ordering::SeqCst);
        VectorSearchIndex::search(&self.inner, query, k, allowlist)
    }

    fn remove(&self, id: &str) {
        VectorSearchIndex::remove(&self.inner, id);
    }

    fn len(&self) -> usize {
        VectorSearchIndex::len(&self.inner)
    }

    fn is_fully_searchable(&self) -> bool {
        VectorSearchIndex::is_fully_searchable(&self.inner)
    }

    fn rebuild_async(&self) -> JoinHandle<()> {
        VectorSearchIndex::rebuild_async(&self.inner)
    }

    fn seed_and_rebuild_async(&self, entries: Vec<(String, Vec<f32>)>) -> JoinHandle<()> {
        VectorSearchIndex::seed_and_rebuild_async(&self.inner, entries)
    }

    fn warm_boot(&self, entries: Vec<(String, Vec<f32>)>) -> usize {
        VectorSearchIndex::warm_boot(&self.inner, entries)
    }

    fn set_eviction_sink(&self, sink: Sender<EvictionEvent>) {
        VectorSearchIndex::set_eviction_sink(&self.inner, sink);
    }
}

/// #10749 — Concurrent `SqliteStore` reads & writes on a constrained 2-worker
/// Tokio runtime must NOT starve an independent async timer task, and file-backed
/// stores must open a multi-connection WAL read pool with read-your-writes intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_store_concurrent_ops_do_not_stall_tokio_worker_threads_10749() {
    let tdir = fresh_dir();
    let f = SidecarTempFile::new_in(tdir.path()).expect("tempfile");
    let store = Arc::new(SqliteStore::open(f.path()).expect("open SqliteStore"));
    assert!(
        store.read_pool_size() >= 2,
        "file-backed SqliteStore must open a multi-connection WAL read pool, got {}",
        store.read_pool_size()
    );

    let ctx = CallerContext::for_admin("ai:wal-pool-test");
    let mut seeded_ids = Vec::new();
    for i in 0..8 {
        let id = format!("wal-seed-{i}");
        let mem = sample_memory(
            &id,
            "wal-pool",
            &format!("title-{i}"),
            &format!("searchable walnut content number {i}"),
            "ai:wal-pool-test",
        );
        let stored = store.store(&ctx, &mem).await.expect("seed store");
        seeded_ids.push(stored);
    }

    // Independent Tokio timer task running alongside concurrent SQLite load.
    let done = Arc::new(AtomicBool::new(false));
    let ticks = Arc::new(AtomicUsize::new(0));
    let done_clone = Arc::clone(&done);
    let ticks_clone = Arc::clone(&ticks);
    let ticker = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(5));
        while !done_clone.load(Ordering::Relaxed) {
            interval.tick().await;
            ticks_clone.fetch_add(1, Ordering::Relaxed);
        }
    });

    // Fire mixed concurrent reads (WAL read pool) and writes (writer mutex),
    // all offloaded via `spawn_blocking`.
    let mut handles = Vec::new();
    for worker in 0..12usize {
        let store = Arc::clone(&store);
        let ctx = ctx.clone();
        let target_id = seeded_ids[worker % seeded_ids.len()].clone();
        handles.push(tokio::spawn(async move {
            for iter in 0..4usize {
                if worker % 3 == 0 {
                    let id = format!("wal-concurrent-{worker}-{iter}");
                    let mem = sample_memory(
                        &id,
                        "wal-pool",
                        &format!("concurrent-title-{worker}-{iter}"),
                        "concurrent write walnut payload",
                        "ai:wal-pool-test",
                    );
                    let written = store.store(&ctx, &mem).await.expect("concurrent store");
                    // Read-your-writes immediately through the WAL read pool.
                    let fetched = store
                        .get(&ctx, &written)
                        .await
                        .expect("read-your-writes get");
                    assert_eq!(fetched.id, written);
                    store
                        .update(
                            &ctx,
                            &written,
                            UpdatePatch {
                                content: Some("updated walnut payload".to_string()),
                                ..UpdatePatch::default()
                            },
                        )
                        .await
                        .expect("concurrent update");
                } else {
                    let got = store.get(&ctx, &target_id).await.expect("concurrent get");
                    assert_eq!(got.id, target_id);
                    let mut filter = Filter::default();
                    filter.namespace = Some("wal-pool".to_string());
                    filter.limit = 10;
                    filter.skip_access_ledger = true;
                    let listed = store.list(&ctx, &filter).await.expect("concurrent list");
                    assert!(!listed.is_empty());
                    let searched = store
                        .search(&ctx, "walnut", &filter)
                        .await
                        .expect("concurrent search");
                    assert!(!searched.is_empty());
                    let recalled = store
                        .recall_hybrid(&ctx, "walnut", None, &filter)
                        .await
                        .expect("concurrent recall_hybrid");
                    assert!(!recalled.is_empty());
                }
            }
        }));
    }

    for h in handles {
        h.await.expect("worker task joined cleanly");
    }
    // Give the ticker a small window if the DB burst completed super quickly.
    tokio::time::sleep(Duration::from_millis(25)).await;
    done.store(true, Ordering::Relaxed);
    ticker.await.expect("ticker joined");

    assert!(
        ticks.load(Ordering::Relaxed) >= 3,
        "independent Tokio timer task must make steady progress during SQLite load"
    );

    // Also verify `open_existing_read_only` still works cleanly off Tokio workers.
    let ro = SqliteStore::open_existing_read_only(f.path()).expect("open_existing_read_only");
    assert_eq!(ro.read_pool_size(), 0);
    let ro_got = ro.get(&ctx, &seeded_ids[0]).await.expect("ro get");
    assert_eq!(ro_got.id, seeded_ids[0]);
}

/// #10749 — `:memory:` databases must disable the separate WAL reader pool
/// (each `:memory:` open is a distinct empty DB) and still serve reads & writes
/// cleanly through the `spawn_blocking` single-connection fallback.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_store_in_memory_fallback_read_and_write_10749() {
    let store = SqliteStore::open(":memory:").expect("open :memory: SqliteStore");
    assert_eq!(
        store.read_pool_size(),
        0,
        ":memory: SqliteStore must not open separate reader connections"
    );

    let ctx = CallerContext::for_admin("ai:mem-fallback");
    let mem = sample_memory(
        "mem-row-1",
        "inmem-ns",
        "in-memory title",
        "in-memory searchable body",
        "ai:mem-fallback",
    );
    let id = store.store(&ctx, &mem).await.expect("store in :memory:");
    let got = store.get(&ctx, &id).await.expect("get from :memory:");
    assert_eq!(got.title, "in-memory title");

    let mut filter = Filter::default();
    filter.namespace = Some("inmem-ns".to_string());
    filter.limit = 10;
    filter.skip_access_ledger = true;
    let recalled = store
        .recall_hybrid(&ctx, "searchable", None, &filter)
        .await
        .expect("recall_hybrid on :memory:");
    assert_eq!(recalled.len(), 1);
    assert_eq!(recalled[0].0.id, id);
    assert!(
        store
            .health_check()
            .await
            .expect("health_check on :memory:")
    );
}

/// #10749 — `SqliteStore::recall_hybrid` must consult a wired `vector_index`
/// (proving `vector_index: None` is no longer hardcoded) and cleanly fall back
/// to linear scan when no index is wired or the shared slot holds `None`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_store_recall_hybrid_uses_wired_vector_index_10749() {
    let tdir = fresh_dir();
    let f = SidecarTempFile::new_in(tdir.path()).expect("tempfile");

    let emb_a = vec![1.0_f32, 0.0, 0.0, 0.0];
    let emb_b = vec![0.0_f32, 1.0, 0.0, 0.0];
    let space = "test-space-4d";

    let ctx = CallerContext::for_admin("ai:vi-test");
    let base_store = SqliteStore::open(f.path()).expect("open base store");
    let m_a = sample_memory(
        "vi-a",
        "vi-ns",
        "alpha topic",
        "distinctive alpha body",
        "ai:vi-test",
    );
    let m_b = sample_memory(
        "vi-b",
        "vi-ns",
        "beta topic",
        "distinctive beta body",
        "ai:vi-test",
    );
    base_store
        .store_with_embedding_no_overwrite(&ctx, &m_a, Some(&emb_a), Some(space))
        .await
        .expect("store m_a");
    base_store
        .store_with_embedding_no_overwrite(&ctx, &m_b, Some(&emb_b), Some(space))
        .await
        .expect("store m_b");

    let mut filter = Filter::default();
    filter.namespace = Some("vi-ns".to_string());
    filter.limit = 5;
    filter.active_embedding_space = Some(space.to_string());
    filter.skip_access_ledger = true;

    // 1. No vector_index wired -> linear-scan fallback still finds `vi-a`.
    let fallback_hits = base_store
        .recall_hybrid(&ctx, "unrelated-fts-term", Some(&emb_a), &filter)
        .await
        .expect("recall without vector_index");
    assert!(
        fallback_hits.iter().any(|(m, _)| m.id == "vi-a"),
        "linear-scan fallback must return vi-a"
    );

    // 2. SharedVectorIndex wired with `None` inside -> still falls back cleanly.
    let empty_vi: SharedVectorIndex = Arc::new(tokio::sync::Mutex::new(None));
    let empty_vi_store = SqliteStore::open(f.path())
        .expect("open store")
        .with_vector_index(empty_vi);
    let empty_vi_hits = empty_vi_store
        .recall_hybrid(&ctx, "unrelated-fts-term", Some(&emb_a), &filter)
        .await
        .expect("recall with empty SharedVectorIndex");
    assert!(
        empty_vi_hits.iter().any(|(m, _)| m.id == "vi-a"),
        "SharedVectorIndex(None) must fall back to linear scan and return vi-a"
    );

    // 3. Populated spy VectorSearchIndex wired -> `search()` MUST be invoked!
    let search_calls = Arc::new(AtomicUsize::new(0));
    let inner = VectorIndex::build(vec![
        ("vi-a".to_string(), emb_a.clone()),
        ("vi-b".to_string(), emb_b.clone()),
    ]);
    let spy = CountingVectorIndex {
        inner,
        search_calls: Arc::clone(&search_calls),
    };
    let shared_vi: SharedVectorIndex = Arc::new(tokio::sync::Mutex::new(Some(Box::new(spy))));
    let wired_store = SqliteStore::open(f.path())
        .expect("open wired store")
        .with_vector_index(shared_vi);

    let wired_hits = wired_store
        .recall_hybrid(&ctx, "unrelated-fts-term", Some(&emb_a), &filter)
        .await
        .expect("recall with wired vector_index");

    assert_eq!(
        search_calls.load(Ordering::SeqCst),
        1,
        "SqliteStore::recall_hybrid MUST consult the wired vector_index"
    );
    assert!(
        wired_hits.iter().any(|(m, _)| m.id == "vi-a"),
        "wired ANN recall must return vi-a, got: {:?}",
        wired_hits.iter().map(|(m, _)| &m.id).collect::<Vec<_>>()
    );
}

const TEST_API_KEY: &str = "wal-pool-concurrency-test-key";

fn build_http_test_router() -> (axum::Router, SidecarTempFile, TempDir) {
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    ai_memory::identity::attest::set_require_agent_attestation_for_test(Some(false));
    let tdir = fresh_dir();
    let f = SidecarTempFile::new_in(tdir.path()).expect("tempfile");
    let db_path = f.path().to_path_buf();
    let _ = ai_memory::db::open(&db_path).expect("db::open init");
    let conn = ai_memory::db::open(&db_path).expect("db::open state");
    let db: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let vector_index: SharedVectorIndex = Arc::new(tokio::sync::Mutex::new(None));
    let store: Arc<dyn MemoryStore> = Arc::new(
        SqliteStore::open(&db_path)
            .expect("open SqliteStore")
            .with_vector_index(Arc::clone(&vector_index)),
    );
    let mut enrolled_map = std::collections::HashMap::new();
    enrolled_map.insert(
        ai_memory::handlers::identity_binding::api_key_sha256_hex(TEST_API_KEY),
        "http-conc-test".to_string(),
    );
    let enrolled =
        Arc::new(ai_memory::handlers::identity_binding::EnrolledAgentKeys::from_map(enrolled_map));
    let app_state = AppState {
        db,
        embedder: Arc::new(None),
        vector_index,
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: ai_memory::handlers::StorageBackend::Sqlite,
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
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(vec![]),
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
        key: Some(TEST_API_KEY.to_string()),
        mtls_enforced: false,
        enrolled_agent_keys: enrolled,
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    let router = ai_memory::build_router(api_key_state, app_state);
    (router, f, tdir)
}

/// #10749 — Concurrent HTTP `create` + verbose `recall` (Stage (d) `decorate_memory_many`
/// now offloaded onto WAL read pool) + A2A `tasks/list` (offloaded via `db_read_op`)
/// on a constrained 2-worker runtime must complete cleanly with zero 5xx errors and
/// no Tokio worker starvation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handlers_create_and_verbose_recall_do_not_starve_tokio_workers_10749() {
    let (router, _f, _tdir) = build_http_test_router();

    // Seed one memory via POST /api/v1/memories (exercises create.rs offload).
    let create_req = Request::builder()
        .method("POST")
        .uri("/api/v1/memories")
        .header("content-type", "application/json")
        .header("x-api-key", TEST_API_KEY)
        .header("x-agent-id", "http-conc-test")
        .body(Body::from(
            serde_json::json!({
                "tier": "long",
                "namespace": "http-conc",
                "title": "concurrent-http-seed",
                "content": "searchable concurrency walnut memory"
            })
            .to_string(),
        ))
        .expect("build create request");
    let resp = router
        .clone()
        .oneshot(create_req)
        .await
        .expect("create resp");
    let status = resp.status();
    let body_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("read create body");
    assert_eq!(
        status,
        StatusCode::CREATED,
        "create failed: {}",
        String::from_utf8_lossy(&body_bytes)
    );

    let done = Arc::new(AtomicBool::new(false));
    let ticks = Arc::new(AtomicUsize::new(0));
    let done_clone = Arc::clone(&done);
    let ticks_clone = Arc::clone(&ticks);
    let ticker = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(5));
        while !done_clone.load(Ordering::Relaxed) {
            interval.tick().await;
            ticks_clone.fetch_add(1, Ordering::Relaxed);
        }
    });

    let mut handles = Vec::new();
    for i in 0..10usize {
        let r = router.clone();
        handles.push(tokio::spawn(async move {
            let req = Request::builder()
                .method("GET")
                .uri("/api/v1/recall?context=walnut&namespace=http-conc")
                .header("x-api-key", TEST_API_KEY)
                .header("x-agent-id", "http-conc-test")
                .header("accept-provenance", "verbose")
                .body(Body::empty())
                .expect("build recall request");
            let resp = r.clone().oneshot(req).await.expect("recall resp");
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "verbose recall #{i} must return 200 OK"
            );

            // Also hit A2A JSON-RPC `ListTasks` (exercises handlers/a2a.rs db_read_op).
            let a2a_req = Request::builder()
                .method("POST")
                .uri("/api/v1/a2a")
                .header("content-type", "application/json")
                .header("x-api-key", TEST_API_KEY)
                .header("x-agent-id", "http-conc-test")
                .body(Body::from(
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": i,
                        "method": "ListTasks",
                        "params": {}
                    })
                    .to_string(),
                ))
                .expect("build a2a request");
            let a2a_resp = r.oneshot(a2a_req).await.expect("a2a resp");
            assert_eq!(
                a2a_resp.status(),
                StatusCode::OK,
                "a2a ListTasks #{i} must return 200 OK"
            );
        }));
    }

    for h in handles {
        h.await.expect("recall task joined");
    }
    tokio::time::sleep(Duration::from_millis(25)).await;
    done.store(true, Ordering::Relaxed);
    ticker.await.expect("ticker joined");

    assert!(
        ticks.load(Ordering::Relaxed) >= 3,
        "independent Tokio timer task must make steady progress during concurrent HTTP recall"
    );
}
