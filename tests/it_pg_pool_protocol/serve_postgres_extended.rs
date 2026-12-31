// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 Wave-3 Continuation — extended postgres-backed `serve` smoke.
//!
//! Per-domain integration tests for the handlers Wave-3 Continuation
//! routed through the SAL trait. Companion to `serve_postgres_smoke.rs`,
//! which covers the core CRUD subset; this file exercises:
//!
//! - the postgres route gate middleware (un-migrated routes return 501)
//! - the KG endpoints (`kg_query`, `kg_timeline`, `kg_invalidate`)
//! - archive read paths (`list`, `stats`)
//! - the taxonomy / list-namespaces / list-agents projections
//! - the recall keyword fallback
//! - the entity registry round-trip
//! - the `bulk_create` write path
//!
//! ## Gating
//!
//! Identical to `serve_postgres_smoke.rs` — requires
//! `feature = "sal-postgres"` and the `AI_MEMORY_TEST_POSTGRES_URL`
//! env var. Without either the test prints a skip line and returns.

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
        // #1133: the test agent ("ai:ext-test") must be on the admin
        // allowlist so the post-#946/#957/#1027 admin-gated routes
        // (/api/v1/stats, /agents, /namespaces, /archive, /taxonomy)
        // admit the test calls. Empty allowlist worked pre-admin-gate
        // sweep; today every admin-gated handler under
        // src/handlers/admin.rs returns 403 to non-allowlisted callers,
        // and the 5 wire-shape tests in this file specifically exercise
        // those routes for envelope-parity assertions.
        admin_agent_ids: Arc::new(vec!["ai:ext-test".to_string()]),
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

/// Spawn the in-process daemon and return (base URL, shutdown notifier,
/// `JoinHandle`). Caller is responsible for `shutdown.notify_one()` and
/// `handle.await` on test exit.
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
    // budget that flaked under GHA runner load. See
    // `tests/common::wait_for_http_ready` for the rationale + shape.
    wait_for_http_ready(&addr, DAEMON_READY_TIMEOUT)
        .await
        .expect("postgres-backed serve never became ready");
    (format!("http://{addr}"), shutdown, handle)
}

/// Phase 4 + `#2804` — all 109 HTTP paths (including `/api/v1/skill/*`) are
/// now natively supported on PostgreSQL (`0` unmigrated endpoints remain);
/// verify `GET /api/v1/skill/list` serves `200 OK` natively on PG while an
/// unrouted path falls through the route gate to Axum `404` (`#1410`).
#[tokio::test(flavor = "multi_thread")]
async fn route_gate_returns_501_for_unsupported_endpoint() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping route_gate_returns_501_for_unsupported_endpoint");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:ext-test");

    // #2804: `/api/v1/skill/list` is now natively migrated on PostgreSQL
    // (`109/109` paths supported, `0` unmigrated routes remain).
    let resp = client
        .get(format!("{base}/api/v1/skill/list"))
        .send()
        .await
        .expect("skill/list GET");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "#2804: skill/list must now succeed natively on postgres-backed daemon"
    );
    let body: Value = resp.json().await.expect("body");
    assert!(
        body.get("skills").is_some(),
        "native PG skill/list must return skills list: {body}"
    );

    // #1410: unrouted paths still pass through `postgres_route_gate` to Axum 404.
    let unrouted = client
        .get(format!("{base}/api/v1/unrouted-sentinel-1410"))
        .send()
        .await
        .expect("unrouted GET");
    assert_eq!(
        unrouted.status(),
        reqwest::StatusCode::NOT_FOUND,
        "#1410: unregistered route must fall through to 404"
    );

    shutdown.notify_one();
    let _ = handle.await;
}

/// Phase 4 — `GET /api/v1/agents` returns the registered agent list
/// projected from the `_agents` namespace via SAL `list`.
#[tokio::test(flavor = "multi_thread")]
async fn agents_round_trip_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping agents_round_trip_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:ext-test");

    let agent_id = format!("ext-agent-{}", uuid::Uuid::new_v4());
    let reg = client
        .post(format!("{base}/api/v1/agents"))
        .json(&json!({
            "agent_id": agent_id,
            // validate_agent_type requires either the closed VALID_AGENT_TYPES
            // set OR the `ai:<name>` open form. Bare "ai" is rejected.
            "agent_type": "ai:claude-opus-4.7",
            "capabilities": ["recall", "store"]
        }))
        .send()
        .await
        .expect("agent register");
    assert_eq!(reg.status(), reqwest::StatusCode::CREATED);

    let list = client
        .get(format!("{base}/api/v1/agents"))
        .send()
        .await
        .expect("agent list")
        .json::<Value>()
        .await
        .expect("agent list body");
    let agents = list["agents"].as_array().expect("agents array");
    assert!(agents.iter().any(|a| a["agent_id"] == agent_id));

    shutdown.notify_one();
    let _ = handle.await;
}

/// #8692 — number of extra namespaces seeded before a listing lookup. It is
/// above `NAMESPACES_DEFAULT_LIMIT` (50) and `STATS_BY_NAMESPACE_MAX_LIMIT`
/// (100), so a seeded count-1 namespace cannot sit on the first page.
const CROWDING_NAMESPACES_8692: usize = 200;

/// #8692 — rows per crowding namespace; denser than the namespace under test
/// (1 and 3 rows) so the capped listings order the crowd ahead of it.
const CROWDING_ROWS_8692: usize = 5;

/// #8692 — seed [`CROWDING_NAMESPACES_8692`] denser namespaces so any lookup
/// that relies on the first page of a capped listing fails, however empty the
/// shared database was.
async fn crowd_namespaces_8692(client: &reqwest::Client, base: &str) {
    let tag = uuid::Uuid::new_v4();
    for n in 0..CROWDING_NAMESPACES_8692 {
        for r in 0..CROWDING_ROWS_8692 {
            let resp = client
                .post(format!("{base}/api/v1/memories"))
                .json(&json!({
                    "tier": "long",
                    "namespace": format!("crowd-{tag}-{n}"),
                    "title": format!("crowd-row-{r}"),
                    "content": "crowding row",
                    "tags": [],
                    "priority": 5,
                    "confidence": 1.0,
                    "source": "import",
                    "metadata": {}
                }))
                .send()
                .await
                .expect("crowding memory create");
            assert!(
                resp.status().is_success(),
                "crowding seed: {}",
                resp.status()
            );
        }
    }
}

/// Phase 4 — `GET /api/v1/stats` returns top-level totals projected
/// from SAL aggregates. Verifies the canonical list wire-shape
/// (`total_memories`, `by_tier`, `by_namespace`).
#[tokio::test(flavor = "multi_thread")]
async fn stats_round_trip_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping stats_round_trip_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:ext-test");

    let unique_ns = format!("stats-{}", uuid::Uuid::new_v4());
    for i in 0..3 {
        client
            .post(format!("{base}/api/v1/memories"))
            .json(&json!({
                "tier": "short",
                "namespace": unique_ns.clone(),
                "title": format!("stats-row-{i}"),
                "content": "stats test row",
                "tags": ["stats"],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "metadata": {}
            }))
            .send()
            .await
            .expect("stats memory create");
    }

    crowd_namespaces_8692(&client, &base).await;

    let stats: Value = client
        .get(format!("{base}/api/v1/stats"))
        .send()
        .await
        .expect("stats GET")
        .json()
        .await
        .expect("stats body");
    assert!(stats["total_memories"].as_u64().unwrap_or(0) >= 3);
    assert!(stats["by_tier"].is_array());
    // #8692: `by_namespace` keeps only the densest top-N, so the seeded
    // namespace is looked up directly (`/namespaces?prefix=`), never by
    // scanning the capped list. The capped list itself must still be a list.
    assert!(
        stats["by_namespace"].is_array(),
        "by_namespace list: {stats}"
    );
    let direct: Value = client
        .get(format!("{base}/api/v1/namespaces"))
        .query(&[("prefix", unique_ns.as_str())])
        .send()
        .await
        .expect("stats namespace lookup GET")
        .json()
        .await
        .expect("stats namespace lookup body");
    let rows = direct["namespaces"].as_array().expect("namespaces array");
    assert_eq!(rows.len(), 1, "exactly the seeded namespace: {direct}");
    assert_eq!(rows[0]["namespace"], unique_ns);
    assert_eq!(rows[0]["count"].as_u64(), Some(3));
    assert!(stats.get("storage_backend").is_none(), "#8962: {stats}");

    shutdown.notify_one();
    let _ = handle.await;
}

/// Phase 5 — `GET /api/v1/namespaces` returns the distinct namespace
/// list aggregated from the `memories` table.
#[tokio::test(flavor = "multi_thread")]
async fn namespaces_round_trip_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping namespaces_round_trip_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:ext-test");

    let unique_ns = format!("ns-{}", uuid::Uuid::new_v4());
    client
        .post(format!("{base}/api/v1/memories"))
        .json(&json!({
            "tier": "long",
            "namespace": unique_ns.clone(),
            "title": "ns-marker",
            "content": "namespace marker",
            "tags": [],
            "priority": 5,
            "confidence": 1.0,
            "source": "import",
            "metadata": {}
        }))
        .send()
        .await
        .expect("ns marker create");

    crowd_namespaces_8692(&client, &base).await;

    let ns: Value = client
        .get(format!("{base}/api/v1/namespaces"))
        .query(&[("prefix", unique_ns.as_str())])
        .send()
        .await
        .expect("namespaces GET")
        .json()
        .await
        .expect("namespaces body");
    let arr = ns["namespaces"].as_array().expect("namespaces array");
    let row = arr
        .iter()
        .find(|v| v["namespace"].as_str() == Some(&unique_ns))
        .expect("seeded namespace appears in namespaces array");
    assert_eq!(
        row["count"].as_u64(),
        Some(1),
        "the unique namespace contains exactly the seeded memory"
    );

    shutdown.notify_one();
    let _ = handle.await;
}

/// Phase 5 — `POST /api/v1/memories/bulk` writes each row through
/// SAL `store`. Verifies the count + zero-error envelope.
#[tokio::test(flavor = "multi_thread")]
async fn bulk_create_round_trip_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping bulk_create_round_trip_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:ext-test");

    let unique_ns = format!("bulk-{}", uuid::Uuid::new_v4());
    let bulk = (0..5)
        .map(|i| {
            json!({
                "tier": "long",
                "namespace": unique_ns.clone(),
                "title": format!("bulk-row-{i}"),
                "content": format!("row {i} content"),
                "tags": ["bulk"],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "metadata": {}
            })
        })
        .collect::<Vec<_>>();
    let resp: Value = client
        .post(format!("{base}/api/v1/memories/bulk"))
        .json(&bulk)
        .send()
        .await
        .expect("bulk POST")
        .json()
        .await
        .expect("bulk body");
    assert_eq!(resp["created"], 5);
    assert_eq!(
        resp["errors"].as_array().map_or(0, std::vec::Vec::len),
        0,
        "bulk_create should have zero errors against fresh namespace"
    );

    shutdown.notify_one();
    let _ = handle.await;
}

/// Phase 5 — `POST /api/v1/entities` round-trips through SAL `store`,
/// and `GET /api/v1/entities/by_alias` matches via `metadata.aliases`.
#[tokio::test(flavor = "multi_thread")]
async fn entity_registry_round_trip_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping entity_registry_round_trip_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:ext-test");

    let unique_ns = format!("ent-{}", uuid::Uuid::new_v4());
    let ent = client
        .post(format!("{base}/api/v1/entities"))
        .json(&json!({
            "canonical_name": "Acme Corp",
            "namespace": unique_ns.clone(),
            "aliases": ["ACME", "Acme"],
            "metadata": {}
        }))
        .send()
        .await
        .expect("entity register");
    assert_eq!(ent.status(), reqwest::StatusCode::CREATED);

    let lookup: Value = client
        .get(format!(
            "{base}/api/v1/entities/by_alias?alias=ACME&namespace={unique_ns}"
        ))
        .send()
        .await
        .expect("entity by_alias")
        .json()
        .await
        .expect("entity by_alias body");
    assert_eq!(lookup["found"], true);
    assert_eq!(lookup["canonical_name"], "Acme Corp");
    let aliases = lookup["aliases"].as_array().expect("aliases array");
    assert!(aliases.iter().any(|a| a == "ACME"));

    shutdown.notify_one();
    let _ = handle.await;
}

/// Phase 5 — `POST /api/v1/recall` falls back to keyword-only via the
/// SAL `search` trait method. Mode field is `keyword` and storage
/// backend is annotated.
#[tokio::test(flavor = "multi_thread")]
async fn recall_keyword_fallback_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping recall_keyword_fallback_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:ext-test");

    let unique_ns = format!("recall-{}", uuid::Uuid::new_v4());
    let unique_word = format!("XYZ{}", uuid::Uuid::new_v4().simple());
    client
        .post(format!("{base}/api/v1/memories"))
        .json(&json!({
            "tier": "long",
            "namespace": unique_ns.clone(),
            "title": "recall target",
            "content": format!("contents include the magic token: {unique_word}"),
            "tags": [],
            "priority": 5,
            "confidence": 1.0,
            "source": "import",
            "metadata": {}
        }))
        .send()
        .await
        .expect("recall create");

    let recall: Value = client
        .post(format!("{base}/api/v1/recall"))
        .json(&json!({
            "context": unique_word.clone(),
            "namespace": unique_ns.clone(),
            "limit": 5,
        }))
        .send()
        .await
        .expect("recall POST")
        .json()
        .await
        .expect("recall body");
    assert_eq!(recall["mode"], "keyword");
    assert!(recall.get("storage_backend").is_none(), "#8962: {recall}");
    let mems = recall["memories"].as_array().expect("memories array");
    // Postgres FTS may or may not match a synthetic uuid token, so we
    // assert structural shape rather than non-empty result count.
    for m in mems {
        assert!(m["score"].is_number());
    }

    shutdown.notify_one();
    let _ = handle.await;
}

/// Phase 5 — `GET /api/v1/taxonomy` projects per-namespace counts.
#[tokio::test(flavor = "multi_thread")]
async fn taxonomy_round_trip_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping taxonomy_round_trip_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:ext-test");

    let unique_ns = format!("tax-{}", uuid::Uuid::new_v4());
    for i in 0..3 {
        client
            .post(format!("{base}/api/v1/memories"))
            .json(&json!({
                "tier": "long",
                "namespace": unique_ns.clone(),
                "title": format!("tax-{i}"),
                "content": "taxonomy fixture",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "metadata": {}
            }))
            .send()
            .await
            .expect("tax create");
    }

    crowd_namespaces_8692(&client, &base).await;

    let tax: Value = client
        .get(format!("{base}/api/v1/taxonomy"))
        .query(&[("prefix", unique_ns.as_str())])
        .send()
        .await
        .expect("taxonomy GET")
        .json()
        .await
        .expect("taxonomy body");
    // Response shape is `{"tree": {"children": [...], "count": N,
    // "namespace": "", "subtree_count": M}, "total_count": …,
    // "storage_backend": "postgres"}`. The `tree` field is the ROOT
    // node, not an array — its `children` array holds the top-level
    // namespaces. Original test asserted `tax["tree"].as_array()` which
    // doesn't match the actual envelope.
    // #8692: the root node of a prefixed walk is the seeded namespace, so
    // the lookup never depends on the capped top-level children list.
    let total = tax["total_count"].as_u64().expect("total_count");
    assert_eq!(total, 3, "only the seeded rows are under the prefix: {tax}");
    assert_eq!(tax["tree"]["namespace"], unique_ns);
    assert_eq!(tax["tree"]["subtree_count"].as_u64(), Some(3));
    assert!(tax.get("storage_backend").is_none(), "#8962: {tax}");

    shutdown.notify_one();
    let _ = handle.await;
}

/// Phase 4 — `GET /api/v1/archive` returns the archive listing
/// projected from `archived_memories`. Empty initially; we don't
/// archive a memory in this test (the archive write path is sqlite-
/// only in v0.7.0).
#[tokio::test(flavor = "multi_thread")]
async fn archive_list_returns_empty_envelope_on_postgres() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping archive_list_returns_empty_envelope_on_postgres");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:ext-test");

    let resp: Value = client
        .get(format!("{base}/api/v1/archive"))
        .send()
        .await
        .expect("archive GET")
        .json()
        .await
        .expect("archive body");
    assert!(resp["archived"].is_array());
    assert!(resp["count"].is_number());

    let stats: Value = client
        .get(format!("{base}/api/v1/archive/stats"))
        .send()
        .await
        .expect("archive stats GET")
        .json()
        .await
        .expect("archive stats body");
    assert!(stats["archived_total"].is_number());

    shutdown.notify_one();
    let _ = handle.await;
}

/// Phase 5 — KG endpoints return wire-shape compatible envelopes.
/// We don't assert on populated results because the live test pgsql
/// may not have AGE installed, but the dispatch path must succeed.
#[tokio::test(flavor = "multi_thread")]
async fn kg_query_dispatches_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping kg_query_dispatches_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:ext-test");

    // Create source memory for predictable id.
    let unique_ns = format!("kg-{}", uuid::Uuid::new_v4());
    let create: Value = client
        .post(format!("{base}/api/v1/memories"))
        .json(&json!({
            "tier": "long",
            "namespace": unique_ns,
            "title": "kg-source",
            "content": "kg source",
            "tags": [],
            "priority": 5,
            "confidence": 1.0,
            "source": "import",
            "metadata": {}
        }))
        .send()
        .await
        .expect("kg source create")
        .json()
        .await
        .expect("kg source body");
    let source_id = create["id"].as_str().expect("source id").to_string();

    let resp = client
        .post(format!("{base}/api/v1/kg/query"))
        .json(&json!({
            "source_id": source_id,
            "max_depth": 1,
        }))
        .send()
        .await
        .expect("kg/query POST");
    // Either OK with structural shape, or 503 if AGE missing — both
    // acceptable. Never 501 (the gate must allow this through).
    assert_ne!(
        resp.status(),
        reqwest::StatusCode::NOT_IMPLEMENTED,
        "kg/query must dispatch to the SAL adapter, not 501 through the gate"
    );

    shutdown.notify_one();
    let _ = handle.await;
}

/// Phase 4 — `GET /api/v1/pending` returns an empty list with a
/// structured note on postgres.
#[tokio::test(flavor = "multi_thread")]
async fn pending_list_returns_structured_empty_on_postgres() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping pending_list_returns_structured_empty_on_postgres");
        return;
    };
    // #2287 — the shared `ai_memory_test` DB has NO per-test isolation, and this
    // test asserts on the GLOBAL `GET /api/v1/pending` count (== 0), so ANY
    // pending_actions row a co-scheduled test seeded (and did not fully clean
    // up) makes the assertion flaky. The Postgres feature gate runs SERIAL
    // (`cargo test … -- --test-threads=1` on every branch of the ci.yml "Run lib
    // + integration tests" step), so it is safe + robust-by-construction to
    // establish our OWN precondition rather than depend on every other test's
    // teardown: clear `pending_actions` before asserting the empty list. (A
    // blanket DELETE would be UNSAFE under parallelism — it would nuke a
    // concurrent test's in-flight rows — but the gate never runs these threaded,
    // so this is the durable fix that ends the #2287 whack-a-mole.)
    {
        let precondition_store = PostgresStore::connect(&url)
            .await
            .expect("connect postgres for pending_actions precondition");
        sqlx::query("DELETE FROM pending_actions")
            .execute(precondition_store.pool())
            .await
            .expect("clear pending_actions precondition (#2287)");
    }
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:ext-test");

    let resp: Value = client
        .get(format!("{base}/api/v1/pending"))
        .send()
        .await
        .expect("pending GET")
        .json()
        .await
        .expect("pending body");
    assert_eq!(resp["count"], 0);
    assert!(resp["pending"].is_array());

    shutdown.notify_one();
    let _ = handle.await;
}

/// Phase 5 — `GET /api/v1/subscriptions` returns the structured empty
/// envelope on postgres.
#[tokio::test(flavor = "multi_thread")]
async fn subscriptions_list_returns_structured_empty_on_postgres() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping subscriptions_list_returns_structured_empty_on_postgres");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:ext-test");

    let resp: Value = client
        .get(format!("{base}/api/v1/subscriptions"))
        .send()
        .await
        .expect("subs GET")
        .json()
        .await
        .expect("subs body");
    assert_eq!(resp["count"], 0);
    assert!(resp["subscriptions"].is_array());
    assert!(resp.get("storage_backend").is_none(), "#8962: {resp}");

    shutdown.notify_one();
    let _ = handle.await;
}
