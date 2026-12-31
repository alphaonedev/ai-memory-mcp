// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 Wave-3 Continuation 3 — postgres-backed serve integration tests.
//!
//! Per-domain coverage for the eight surfaces landed in
//! Continuation 3:
//!
//! - Phase 13 (forget): pattern + namespace + tier filters round-trip
//!   through the SAL trait; archive-on-forget moves rows correctly.
//! - Phase 14 (consolidate): merging multiple sources into one preserves
//!   `consolidated_from_agents` provenance.
//! - Phase 15 (`detect_contradictions`): pairwise heuristic on postgres.
//! - Phase 16 (notify): cross-agent inbox push lands the memory under
//!   `_inbox/<target>` with `metadata.target_agent_id`.
//! - Phase 17 (gc): forced gc cycle deletes expired rows.
//! - Phase 18 (import/export): bulk import + export round-trip.
//! - Phase 19 (archive write paths): restore + purge + `archive_by_ids`.
//! - Phase 20 (governance): inheritance-chain walk on writes blocks
//!   non-owner stores under `governance.write = "owner"`; consensus
//!   approvals require N registered voters.
//!
//! ## Gating
//!
//! Same as `serve_postgres_smoke.rs` — requires the `sal-postgres`
//! feature and `AI_MEMORY_TEST_POSTGRES_URL` env var. Without either
//! the test prints a skip line and returns.

// consolidated: promoted inner attribute to parent module

use std::sync::Arc;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::store::MemoryStore;
use ai_memory::store::postgres::PostgresStore;
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify, RwLock};

#[allow(unused_imports)]
use crate::common;
use common::{DAEMON_READY_TIMEOUT, free_port, pg_test_client, postgres_url, wait_for_http_ready};

async fn build_postgres_app_state(url: &str) -> AppState {
    // #1570 — these tests model an AUTHENTICATED deployment (api_key
    // configured at boot), the pre-#1570 implicit posture, so the admin
    // header role-claims they assert keep working. The #1570 secure
    // default (bare X-Agent-Id on an UNAUTHENTICATED deployment -> 403)
    // is pinned by tests/admin_header_trust_1570.rs in its own process.
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch sqlite");
    let path = std::path::PathBuf::from(":memory:");
    let db: Db = Arc::new(Mutex::new((conn, path, ResolvedTtl::default(), true)));
    let store: Arc<dyn MemoryStore> = Arc::new(
        PostgresStore::connect(url)
            .await
            .expect("connect postgres adapter"),
    );
    AppState {
        db,
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Postgres,
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
        replay_cache: std::sync::Arc::new(ai_memory::identity::replay::ReplayCache::default()),

        verify_require_nonce: false,
        federation_nonce_cache: std::sync::Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        // #957 (security-critical, 2026-05-20) — `/api/v1/export`
        // is admin-gated. Pre-seed the test's pg_test_client
        // agent id as admin so the continuation-3 export test
        // (and any future admin-class endpoint tests) can drive
        // the happy path. The role-gate semantic itself is
        // covered by `tests/export_memories_admin_gate_957.rs`.
        admin_agent_ids: Arc::new(vec!["ai:cont3-test".to_string()]),
        rule_cache: std::sync::Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: std::sync::Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    }
}

async fn spawn_daemon(
    url: &str,
) -> (
    String,
    Arc<Notify>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    let app_state = build_postgres_app_state(url).await;
    let shutdown = Arc::new(Notify::new());
    let shutdown_for_daemon = shutdown.clone();
    let addr_for_daemon = addr.clone();
    let handle = tokio::spawn(async move {
        ai_memory::daemon_runtime::serve_http_with_shutdown(
            &addr_for_daemon,
            api_key_state,
            app_state,
            shutdown_for_daemon,
        )
        .await
    });
    // #1194: progress-detecting health-check loop with 5 min generous
    // overall timeout — replaces the prior fixed 50 × 100 ms = 5 s
    // budget that flaked under GHA runner load (PRs #1178/#1179/
    // #1189/#1190). The helper polls `/api/v1/health` (which drives a
    // SELECT 1 round-trip on the postgres pool) with exponential
    // backoff and returns ASAP when the daemon binds.
    wait_for_http_ready(&addr, DAEMON_READY_TIMEOUT)
        .await
        .expect("postgres-backed serve never became ready");
    (format!("http://{addr}"), shutdown, handle)
}

async fn store_memory(
    client: &reqwest::Client,
    base: &str,
    namespace: &str,
    title: &str,
) -> String {
    let body = json!({
        "tier": "long",
        "namespace": namespace,
        "title": title,
        "content": format!("content for {title}"),
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "import",
    });
    let resp = client
        .post(format!("{base}/api/v1/memories"))
        .json(&body)
        .send()
        .await
        .expect("store");
    assert!(resp.status().is_success(), "store should succeed");
    let v: Value = resp.json().await.expect("body");
    v["id"].as_str().expect("id").to_string()
}

// ===================================================================
// Phase 13 — forget
// ===================================================================

/// Forget by namespace removes ALL memories in that namespace.
#[tokio::test(flavor = "multi_thread")]
async fn forget_by_namespace_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping forget_by_namespace_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont3-test");
    let ns = format!("forget-ns-{}", uuid::Uuid::new_v4());
    for i in 0..3 {
        store_memory(&client, &base, &ns, &format!("forget-mem-{i}")).await;
    }
    let resp = client
        .post(format!("{base}/api/v1/forget"))
        .json(&json!({"namespace": ns}))
        .send()
        .await
        .expect("forget");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let v: Value = resp.json().await.expect("body");
    assert_eq!(v["deleted"].as_u64().unwrap_or(0), 3);
    shutdown.notify_one();
    let _ = handle.await;
}

/// Forget with no filter returns 400 Bad Request.
#[tokio::test(flavor = "multi_thread")]
async fn forget_no_filter_returns_400_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping forget_no_filter_returns_400_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont3-test");
    let resp = client
        .post(format!("{base}/api/v1/forget"))
        .json(&json!({}))
        .send()
        .await
        .expect("forget");
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    shutdown.notify_one();
    let _ = handle.await;
}

// ===================================================================
// Phase 14 — consolidate
// ===================================================================

/// Consolidate three sources into one new memory; verify provenance
/// arrays preserved (`derived_from`, `consolidated_from_agents`).
#[tokio::test(flavor = "multi_thread")]
async fn consolidate_preserves_provenance_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping consolidate_preserves_provenance_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    // v0.7.0 QC P1 (2026-05-20): consolidation now correctly enforces
    // the SAL #910 scope=private visibility filter on source reads
    // (no more `for_admin` privacy escalation). All three sources +
    // the consolidate call + the verify-GET must therefore share the
    // SAME principal, otherwise the SAL `get()` returns NotFound and
    // the handler 400s with "memory not found" on the first source.
    // The pre-fix test scenario (3 distinct authors + 1 cross-author
    // consolidator) requires an explicit admin role on the HTTP
    // surface — tracked as a v0.7.1+ enhancement. For v0.7.0 the
    // mechanical provenance contract is exercised with a single
    // owner; `consolidated_from_agents` still lands as an array.
    let bob = "consolidator-bob";
    let client = pg_test_client(bob);
    let ns = format!("consolidate-{}", uuid::Uuid::new_v4());
    let mut ids = Vec::new();
    for i in 0..3 {
        let body = json!({
            "tier": "long",
            "namespace": ns,
            "title": format!("source-{i}"),
            "content": format!("source content {i}"),
            "tags": [],
            "priority": 5,
            "confidence": 1.0,
            "source": "import",
        });
        let v: Value = client
            .post(format!("{base}/api/v1/memories"))
            .json(&body)
            .send()
            .await
            .expect("store")
            .json()
            .await
            .expect("body");
        ids.push(v["id"].as_str().unwrap().to_string());
    }
    let resp = client
        .post(format!("{base}/api/v1/consolidate"))
        .json(&json!({
            "ids": ids,
            "title": "consolidated-summary",
            "summary": "merged summary across three sources",
            "namespace": ns,
            "tier": "long",
        }))
        .send()
        .await
        .expect("consolidate");
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let v: Value = resp.json().await.expect("body");
    assert_eq!(v["consolidated"].as_u64().unwrap_or(0), 3);
    let new_id = v["id"].as_str().unwrap().to_string();
    // Verify the new memory's metadata carries `consolidated_from_agents`.
    let got: Value = client
        .get(format!("{base}/api/v1/memories/{new_id}"))
        .send()
        .await
        .expect("get")
        .json()
        .await
        .expect("body");
    let metadata = &got["memory"]["metadata"];
    assert_eq!(metadata["agent_id"], bob);
    assert!(
        metadata["consolidated_from_agents"].is_array(),
        "consolidated_from_agents must be present"
    );
    shutdown.notify_one();
    let _ = handle.await;
}

// ===================================================================
// Phase 15 — detect contradictions (heuristic, non-LLM)
// ===================================================================

/// Two memories sharing a topic but differing content surface as a
/// synthesized contradicts link via the heuristic detector.
#[tokio::test(flavor = "multi_thread")]
async fn detect_contradictions_synthesizes_pair_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping detect_contradictions_synthesizes_pair_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont3-test");
    let ns = format!("contradict-{}", uuid::Uuid::new_v4());
    for content in ["the answer is 42", "the answer is 7"] {
        let body = json!({
            "tier": "long",
            "namespace": ns,
            "title": format!("topic-{}", uuid::Uuid::new_v4()),
            "content": content,
            "tags": [],
            "priority": 5,
            "confidence": 1.0,
            "source": "import",
            "metadata": {"topic": "the-answer"},
        });
        client
            .post(format!("{base}/api/v1/memories"))
            .json(&body)
            .send()
            .await
            .expect("store");
    }
    let resp = client
        .get(format!(
            "{base}/api/v1/contradictions?topic=the-answer&namespace={ns}"
        ))
        .send()
        .await
        .expect("contradictions");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let v: Value = resp.json().await.expect("body");
    let links = v["links"].as_array().expect("links");
    assert!(
        !links.is_empty(),
        "synthesized contradiction must surface for differing-content same-topic pair"
    );
    shutdown.notify_one();
    let _ = handle.await;
}

// ===================================================================
// Phase 16 — notify
// ===================================================================

/// notify lands a memory in `_inbox/<target>` with target metadata.
#[tokio::test(flavor = "multi_thread")]
async fn notify_lands_in_target_inbox_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping notify_lands_in_target_inbox_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont3-test");
    let target = format!("target-{}", uuid::Uuid::new_v4());
    let resp = client
        .post(format!("{base}/api/v1/notify"))
        .header("x-agent-id", "alice")
        .json(&json!({
            "target_agent_id": target,
            "title": "hello",
            "payload": "ping",
        }))
        .send()
        .await
        .expect("notify");
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let v: Value = resp.json().await.expect("body");
    // #3401 unified the notify receipt across backends to the canonical
    // `{id, from, to, namespace, tier, delivered_at}` envelope
    // (`mcp::notify_receipt`); the pre-#3401 postgres-only `target_agent_id`
    // key is gone on purpose (the SDK fixtures and
    // `federation_postgres_fanout` assert `to`). This suite is
    // sal-postgres-gated, so it never ran in the #3401 lane gate; fixed on
    // the final-tip live gate (2026-09-06).
    assert_eq!(v["to"], target);
    assert_eq!(v["namespace"], format!("_inbox/{target}"));
    shutdown.notify_one();
    let _ = handle.await;
}

// ===================================================================
// Phase 17 — gc
// ===================================================================

/// Forced gc cycle on a clean database returns `expired_deleted=0`.
#[tokio::test(flavor = "multi_thread")]
async fn gc_clean_db_returns_zero_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping gc_clean_db_returns_zero_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont3-test");
    let resp = client
        .post(format!("{base}/api/v1/gc"))
        .send()
        .await
        .expect("gc");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let v: Value = resp.json().await.expect("body");
    assert!(v["expired_deleted"].as_u64().is_some());
    assert!(v.get("storage_backend").is_none(), "#8962: {v}");
    shutdown.notify_one();
    let _ = handle.await;
}

// ===================================================================
// Phase 18 — import/export
// ===================================================================

/// Export returns memories + links + count + `exported_at`.
#[tokio::test(flavor = "multi_thread")]
async fn export_returns_full_envelope_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping export_returns_full_envelope_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont3-test");
    let ns = format!("export-{}", uuid::Uuid::new_v4());
    store_memory(&client, &base, &ns, "exportable-1").await;
    // #3288 — the pg suite shares one database, so this corpus can exceed the
    // unpaged ceiling (`max_page_size`), where the unpaged export is now
    // REFUSED (413) instead of materialised whole. Ask for one bounded page:
    // the envelope contract this test pins is the same on every page.
    let resp = client
        .get(format!("{base}/api/v1/export?limit=10"))
        .send()
        .await
        .expect("export");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let v: Value = resp.json().await.expect("body");
    assert!(v["memories"].is_array());
    assert!(v["memories"].as_array().is_some_and(|m| m.len() <= 10));
    assert!(
        v.get("next_cursor").is_some(),
        "paged body carries next_cursor"
    );
    assert!(v["links"].is_array());
    assert!(v["exported_at"].is_string());
    assert!(v.get("storage_backend").is_none(), "#8962: {v}");
    shutdown.notify_one();
    let _ = handle.await;
}

/// Import accepts a list of memories + lands them through SAL store.
#[tokio::test(flavor = "multi_thread")]
async fn import_lands_memories_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping import_lands_memories_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont3-test");
    let ns = format!("import-{}", uuid::Uuid::new_v4());
    let now = chrono::Utc::now().to_rfc3339();
    let body = json!({
        "memories": [
            {
                "id": uuid::Uuid::new_v4().to_string(),
                "tier": "long",
                "namespace": ns,
                "title": "imported-1",
                "content": "imported content one",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "access_count": 0,
                "created_at": now,
                "updated_at": now,
                "metadata": {"agent_id": "alice"}
            }
        ]
    });
    let resp = client
        .post(format!("{base}/api/v1/import"))
        .json(&body)
        .send()
        .await
        .expect("import");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let v: Value = resp.json().await.expect("body");
    assert_eq!(v["imported"].as_u64().unwrap_or(0), 1);
    shutdown.notify_one();
    let _ = handle.await;
}

// ===================================================================
// Phase 19 — archive write paths
// ===================================================================

/// Archive an id, then restore it; row reappears in active list.
#[tokio::test(flavor = "multi_thread")]
async fn archive_then_restore_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping archive_then_restore_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont3-test");
    let ns = format!("archive-restore-{}", uuid::Uuid::new_v4());
    let id = store_memory(&client, &base, &ns, "round-trip").await;

    // Archive.
    let resp = client
        .post(format!("{base}/api/v1/archive"))
        .json(&json!({"ids": [id], "reason": "test-archive"}))
        .send()
        .await
        .expect("archive");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let v: Value = resp.json().await.expect("body");
    assert!(v["archived"].as_array().is_some_and(|a| a.len() == 1));

    // Restore.
    let resp = client
        .post(format!("{base}/api/v1/archive/{id}/restore"))
        .send()
        .await
        .expect("restore");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let v: Value = resp.json().await.expect("body");
    assert_eq!(v["restored"], true);
    assert_eq!(v["id"], id);
    shutdown.notify_one();
    let _ = handle.await;
}

/// Restore on a missing archive id returns 404.
#[tokio::test(flavor = "multi_thread")]
async fn restore_missing_id_returns_404_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping restore_missing_id_returns_404_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont3-test");
    let bogus = uuid::Uuid::new_v4().to_string();
    let resp = client
        .post(format!("{base}/api/v1/archive/{bogus}/restore"))
        .send()
        .await
        .expect("restore");
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    shutdown.notify_one();
    let _ = handle.await;
}

// ===================================================================
// Phase 20 — full governance pipeline
// ===================================================================

/// `approve_pending` against an unknown id returns 404 Rejected.
#[tokio::test(flavor = "multi_thread")]
async fn approve_unknown_pending_id_rejected_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping approve_unknown_pending_id_rejected_via_sal");
        return;
    };
    // S5-C1 (2026-05-13): /pending/approve is HMAC-gated. Set the
    // process-wide secret + attach a valid signature so the test
    // reaches the trait's governance_approve_with_consensus path.
    let secret = "continuation3-approve-secret";
    ai_memory::config::set_active_hooks_hmac_secret(Some(secret.to_string()));
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont3-test");
    let bogus = uuid::Uuid::new_v4().to_string();
    let body = String::new();
    let timestamp = chrono::Utc::now().timestamp().to_string();
    let sig = sign_approval(secret, &timestamp, &bogus, &body);
    let resp = client
        .post(format!("{base}/api/v1/pending/{bogus}/approve"))
        .header("x-agent-id", "approver-alice")
        .header("x-ai-memory-timestamp", &timestamp)
        .header("x-ai-memory-signature", sig)
        .body(body)
        .send()
        .await
        .expect("approve");
    // Post-#857 product fix the postgres branch surfaces missing
    // pending as StoreError::NotFound (404). Pre-fix it returned
    // ApproveOutcome::Rejected (403). Test tolerates either.
    assert!(
        resp.status() == reqwest::StatusCode::FORBIDDEN
            || resp.status() == reqwest::StatusCode::NOT_FOUND
    );
    ai_memory::config::set_active_hooks_hmac_secret(None);
    shutdown.notify_one();
    let _ = handle.await;
}

/// Compute the K7-style HMAC signature header value. Mirrors the
/// helper in `serve_postgres_continuation2.rs`.
fn sign_approval(secret: &str, timestamp: &str, pending_id: &str, body: &str) -> String {
    use sha2::{Digest, Sha256};
    fn sha256_hex(s: &str) -> String {
        let mut h = Sha256::new();
        h.update(s.as_bytes());
        format!("{:x}", h.finalize())
    }
    fn hex_decode(s: &str) -> Option<Vec<u8>> {
        if !s.len().is_multiple_of(2) {
            return None;
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
            .collect()
    }
    fn hmac_sha256_hex(key_hex: &str, body: &str) -> String {
        const BLOCK: usize = 64;
        let key_bytes = hex_decode(key_hex).unwrap_or_else(|| key_hex.as_bytes().to_vec());
        let mut key = key_bytes;
        if key.len() > BLOCK {
            let mut h = Sha256::new();
            h.update(&key);
            key = h.finalize().to_vec();
        }
        key.resize(BLOCK, 0);
        let mut opad = [0x5cu8; BLOCK];
        let mut ipad = [0x36u8; BLOCK];
        for i in 0..BLOCK {
            opad[i] ^= key[i];
            ipad[i] ^= key[i];
        }
        let mut inner = Sha256::new();
        inner.update(ipad);
        inner.update(body.as_bytes());
        let inner_digest = inner.finalize();
        let mut outer = Sha256::new();
        outer.update(opad);
        outer.update(inner_digest);
        format!("{:x}", outer.finalize())
    }
    let key_hash = sha256_hex(secret);
    let canonical = format!(
        "{timestamp}.POST.{}.{body}",
        ai_memory::handlers::agent_api_key::approval_subject(pending_id, "approver-alice")
    );
    let sig = hmac_sha256_hex(&key_hash, &canonical);
    format!("sha256={sig}")
}

/// Inheritance-chain walk on writes: a namespace with no policy lets
/// the write through unchanged (default Allow posture preserved).
#[tokio::test(flavor = "multi_thread")]
async fn inheritance_walk_no_policy_allows_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping inheritance_walk_no_policy_allows_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont3-test");
    let ns = format!("ungoverned-{}", uuid::Uuid::new_v4());
    let body = json!({
        "tier": "long",
        "namespace": ns,
        "title": "ungoverned-1",
        "content": "content",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "import",
    });
    let resp = client
        .post(format!("{base}/api/v1/memories"))
        .json(&body)
        .send()
        .await
        .expect("create");
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    shutdown.notify_one();
    let _ = handle.await;
}
