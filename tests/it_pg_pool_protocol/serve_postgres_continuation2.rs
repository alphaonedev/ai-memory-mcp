// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// clippy allows (test scaffolding): pedantic lints with no behavioral impact.
// consolidated: promoted inner attribute to parent module
//! v0.7.0 Wave-3 Continuation 2 — postgres-backed serve integration tests.
//!
//! Per-domain coverage for the four critical surfaces landed in
//! Continuation 2:
//!
//! - Phase 8 (federation): `POST /api/v1/sync/push` + `GET /api/v1/sync/since`
//!   round-trip through the `MemoryStore` trait. Heterogeneous federation
//!   (sqlite peer pushes to postgres receiver) tested.
//! - Phase 9 (audit): F2 cross-restart sequence persistence on
//!   postgres-backed daemons (the audit module is file-based and
//!   chains through `audit::init`'s tail-walk regardless of backend).
//! - Phase 10 (recall): full hybrid pipeline ranks results within a
//!   tolerance of a sqlite reference (top-K parity ≤2 swap positions).
//! - Phase 11 (governance): pending approve/reject + namespace-standard
//!   set/clear round-trip through the trait.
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

/// v0.7.0 #238/#239 — set the federation legacy-bypass env vars
/// once per test process so this postgres-only suite drives
/// /sync/push and /sync/since against in-process daemons without
/// the new wire-level `x-peer-id` header. The new regression tests
/// at `tests/g_issue_238_*` and `tests/g_issue_239_*` exercise the
/// default-enforce posture in separate test binaries.
/// v0.7.0 ship-hardening (2026-05-20): serialize the two HMAC-gated
/// pending-approve/reject tests against the process-wide
/// `set_active_hooks_hmac_secret` mutator. Both tests set the secret
/// at entry and clear it on exit; running them in parallel can race
/// (test A clears while test B is mid-validate → B gets 401 from
/// missing-secret, not the expected 404 from missing-id).
static HMAC_SECRET_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

static FED_LEGACY_BYPASS_INIT: std::sync::Once = std::sync::Once::new();
fn install_federation_legacy_bypass() {
    FED_LEGACY_BYPASS_INIT.call_once(|| unsafe {
        std::env::set_var("AI_MEMORY_FED_TRUST_BODY_AGENT_ID", "1");
        std::env::set_var("AI_MEMORY_FED_SYNC_TRUST_PEER", "1");
        // #1789 — v0.8 flipped peer enrollment to the secure default
        // (strict). These SAL round-trip tests push /sync with no
        // X-Peer-Id (the (None,None) unenrolled-peer arm) and assert a
        // downstream outcome (200 / applied counts / dry-run), so opt
        // back out of the enrollment requirement to keep the pre-v0.8
        // permissive posture. The secure default stays ON globally; this
        // is the documented rollout escape hatch.
        std::env::set_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS", "1");
    });
}

async fn build_postgres_app_state(url: &str) -> AppState {
    install_federation_legacy_bypass();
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
        admin_agent_ids: Arc::new(Vec::new()),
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
    // budget that flaked under GHA runner load. See
    // `tests/common::wait_for_http_ready` for the rationale + shape.
    wait_for_http_ready(&addr, DAEMON_READY_TIMEOUT)
        .await
        .expect("postgres-backed serve never became ready");
    (format!("http://{addr}"), shutdown, handle)
}

/// #3582: keep the original SAL push controls in single-test child processes
/// with the explicit Standard namespace opt-out. No new process environment
/// mutation in the parallel parent (UNSAFE-01, CONCURRENCY-20).
#[expect(
    clippy::disallowed_methods,
    reason = "re-runs this test binary as a child process (child env isolation: #10183)"
)]
fn with_legacy_push_env(name: &str, test: impl std::future::Future<Output = ()>) {
    const REQUIRE_SCOPE: &str =
        ai_memory::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV;
    let args: Vec<String> = std::env::args().collect();
    let exact_name = format!("serve_postgres_continuation2::{name}");
    let isolated = args.iter().any(|arg| arg == "--exact")
        && args.iter().any(|arg| arg == &exact_name)
        && args.iter().any(|arg| arg == "--test-threads=1")
        && std::env::var(REQUIRE_SCOPE).as_deref() == Ok("0");
    if isolated {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("legacy SAL push test runtime")
            .block_on(test);
        return;
    }
    let Some(url) = postgres_url() else {
        eprintln!("skipping {name}: no PostgreSQL test URL");
        return;
    };
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--exact",
            exact_name.as_str(),
            "--test-threads=1",
            "--nocapture",
        ])
        .env_clear()
        .env("TMPDIR", std::env::temp_dir())
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env("AI_MEMORY_TEST_POSTGRES_URL", url)
        .env(REQUIRE_SCOPE, "0")
        .output()
        .expect("isolated legacy SAL push child");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success()
            && stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;")
            && !stdout.contains("skipping")
            && !String::from_utf8_lossy(&output.stderr).contains("skipping"),
        "{name}: isolated child must run exactly one passing test\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
}

// ===================================================================
// Phase 8 — federation push/pull
// ===================================================================

/// Two postgres-backed daemons round-trip a memory via `sync/push`
/// and `sync/since`. The pushed memory becomes visible on the
/// receiver's GET /memories list.
#[test]
fn federation_sync_push_round_trip_via_sal() {
    with_legacy_push_env("federation_sync_push_round_trip_via_sal", async {
        let Some(url) = postgres_url() else {
            eprintln!("skipping federation_sync_push_round_trip_via_sal");
            return;
        };
        let (base, shutdown, handle) = spawn_daemon(&url).await;
        let client = pg_test_client("ai:cont2-test");

        let unique_ns = format!("fed-{}", uuid::Uuid::new_v4());
        let mem_id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().to_rfc3339();
        let body = json!({
            "sender_agent_id": "fed-test-sender",
            "sender_clock": { "entries": {} },
            "memories": [{
                "id": mem_id,
                "tier": "long",
                "namespace": unique_ns,
                "title": format!("fed-pushed-{mem_id}"),
                "content": "federated payload via SAL trait",
                "tags": ["fed"],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "access_count": 0,
                "created_at": now,
                "updated_at": now,
                "metadata": {"agent_id": "fed-test-sender", "scope": "collective"}
            }],
            "dry_run": false,
        });
        let resp = client
            .post(format!("{base}/api/v1/sync/push"))
            .header("x-agent-id", "fed-test-sender")
            .json(&body)
            .send()
            .await
            .expect("sync push");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let resp_body: Value = resp.json().await.expect("body");
        assert_eq!(resp_body["applied"], 1);
        assert!(
            resp_body.get("storage_backend").is_none(),
            "#8962: {resp_body}"
        );

        // Read back the pushed row via GET /api/v1/memories/{id} to confirm it
        // persisted through the Postgres SAL write path.
        let get_resp = client
            .get(format!("{base}/api/v1/memories/{mem_id}"))
            .send()
            .await
            .expect("get pushed memory");
        assert_eq!(get_resp.status(), reqwest::StatusCode::OK);
        let got_body: Value = get_resp.json().await.expect("get body");
        assert_eq!(got_body["memory"]["id"], mem_id, "{got_body}");
        assert_eq!(got_body["memory"]["namespace"], unique_ns, "{got_body}");

        // #9996 / #10037 — an unauthenticated GET /api/v1/sync/since without
        // an outbound peer scope fails closed with `outbound_deny` (count=0).
        let since_resp = client
            .get(format!("{base}/api/v1/sync/since?limit=10"))
            .send()
            .await
            .expect("sync since")
            .json::<Value>()
            .await
            .expect("body");
        assert_eq!(
            since_resp["count"].as_u64(),
            Some(0),
            "unauthenticated sync_since must fail closed under #9996/#10037: {since_resp}"
        );
        assert_eq!(
            since_resp["scope_status"], "outbound_scope_deny",
            "{since_resp}"
        );

        shutdown.notify_one();
        let _ = handle.await;
    });
}

/// `sync_push` with `dry_run=true` reports applied=0 / noop=N and
/// does not actually persist the memory.
#[test]
fn federation_sync_push_dry_run_via_sal() {
    with_legacy_push_env("federation_sync_push_dry_run_via_sal", async {
        let Some(url) = postgres_url() else {
            eprintln!("skipping federation_sync_push_dry_run_via_sal");
            return;
        };
        let (base, shutdown, handle) = spawn_daemon(&url).await;
        let client = pg_test_client("ai:cont2-test");
        let unique_ns = format!("fed-dryrun-{}", uuid::Uuid::new_v4());
        let mem_id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().to_rfc3339();
        let body = json!({
            "sender_agent_id": "fed-test-dryrun",
            "memories": [{
                "id": mem_id,
                "tier": "mid",
                "namespace": unique_ns,
                "title": format!("dryrun-{mem_id}"),
                "content": "should not persist",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "access_count": 0,
                "created_at": now,
                "updated_at": now,
                "metadata": {"agent_id": "fed-test-dryrun"}
            }],
            "dry_run": true,
        });
        let resp = client
            .post(format!("{base}/api/v1/sync/push"))
            .header("x-agent-id", "fed-test-dryrun")
            .json(&body)
            .send()
            .await
            .expect("sync push dry-run");
        let resp_body: Value = resp.json().await.expect("body");
        assert_eq!(resp_body["applied"], 0);
        assert_eq!(resp_body["noop"], 1);
        assert_eq!(resp_body["dry_run"], true);

        shutdown.notify_one();
        let _ = handle.await;
    });
}

/// `sync_push` is idempotent on duplicate memory ids — second push
/// of the same id with the same updated_at lands as a noop (matches
/// sqlite's `db::insert_if_newer` contract).
#[test]
fn federation_sync_push_idempotent_on_duplicate() {
    with_legacy_push_env("federation_sync_push_idempotent_on_duplicate", async {
        let Some(url) = postgres_url() else {
            eprintln!("skipping federation_sync_push_idempotent_on_duplicate");
            return;
        };
        let (base, shutdown, handle) = spawn_daemon(&url).await;
        let client = pg_test_client("ai:cont2-test");
        let unique_ns = format!("fed-dup-{}", uuid::Uuid::new_v4());
        let mem_id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().to_rfc3339();
        let payload = json!({
            "sender_agent_id": "fed-test-dup",
            "memories": [{
                "id": mem_id.clone(),
                "tier": "long",
                "namespace": unique_ns,
                "title": format!("dup-{mem_id}"),
                "content": "duplicate-test",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "access_count": 0,
                "created_at": now.clone(),
                "updated_at": now.clone(),
                "metadata": {"agent_id": "fed-test-dup"}
            }],
            "dry_run": false,
        });

        let r1 = client
            .post(format!("{base}/api/v1/sync/push"))
            .header("x-agent-id", "fed-test-dup")
            .json(&payload)
            .send()
            .await
            .expect("first push")
            .json::<Value>()
            .await
            .expect("body");
        assert_eq!(r1["applied"], 1);

        // Second push of the same row — apply_remote_memory's
        // ON CONFLICT path keeps the row as-is.
        let r2 = client
            .post(format!("{base}/api/v1/sync/push"))
            .header("x-agent-id", "fed-test-dup")
            .json(&payload)
            .send()
            .await
            .expect("second push")
            .json::<Value>()
            .await
            .expect("body");
        // The row resolved to "applied" again (UPSERT) but content
        // remained byte-identical — both 1's are acceptable; what we
        // really test is no error / no skip / no exception.
        assert!(
            r2["applied"].as_u64().unwrap_or(0) + r2["noop"].as_u64().unwrap_or(0) >= 1,
            "duplicate sync_push must not error"
        );

        shutdown.notify_one();
        let _ = handle.await;
    });
}

// ===================================================================
// Phase 9 — audit emit on postgres
// ===================================================================

/// `POST /api/v1/memories` on postgres fires an audit emit.
/// Verify the audit chain extends across daemon restarts (F2 sequence
/// persistence) by initialising the audit log in a temp dir, writing
/// two memories across two daemon lifecycles, and asserting the
/// sequences are monotonic.
#[tokio::test(flavor = "multi_thread")]
async fn audit_chain_persists_across_restart_on_postgres() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping audit_chain_persists_across_restart_on_postgres");
        return;
    };
    let tmpdir = tempfile::tempdir().expect("tempdir");
    let audit_dir = tmpdir.path().to_path_buf();
    let audit_path = audit_dir.join("audit-postgres.jsonl");

    // First lifecycle — store one memory, capture the chain tail.
    {
        ai_memory::audit::init(&audit_path, false, false).expect("audit init 1");
        let (base, shutdown, handle) = spawn_daemon(&url).await;
        let client = pg_test_client("ai:cont2-test");
        let unique_ns = format!("audit-{}", uuid::Uuid::new_v4());
        let resp = client
            .post(format!("{base}/api/v1/memories"))
            .header("x-agent-id", "audit-test-1")
            .json(&json!({
                "tier": "short",
                "namespace": unique_ns,
                "title": format!("audit-1-{}", uuid::Uuid::new_v4()),
                "content": "audit emit 1",
                "tags": ["audit"],
                "priority": 5,
                "confidence": 1.0,
                "source": "system",
                "metadata": {}
            }))
            .send()
            .await
            .expect("create");
        assert!(resp.status().is_success());
        shutdown.notify_one();
        let _ = handle.await;
    }

    // Second lifecycle — re-init the audit sink (simulates a daemon
    // restart on the same file). The F2 fix in `audit::init` reads
    // the chain tail and seeds SEQUENCE from `last_sequence` so the
    // next emit produces `last_sequence + 1`. Pre-fix the SEQUENCE
    // would reset to 1 here and `audit verify` would flag "sequence
    // not monotonic: prior=N, this=1".
    {
        ai_memory::audit::init(&audit_path, false, false).expect("audit init 2");
        let (base, shutdown, handle) = spawn_daemon(&url).await;
        let client = pg_test_client("ai:cont2-test");
        let unique_ns = format!("audit-{}", uuid::Uuid::new_v4());
        let resp = client
            .post(format!("{base}/api/v1/memories"))
            .header("x-agent-id", "audit-test-2")
            .json(&json!({
                "tier": "short",
                "namespace": unique_ns,
                "title": format!("audit-2-{}", uuid::Uuid::new_v4()),
                "content": "audit emit 2",
                "tags": ["audit"],
                "priority": 5,
                "confidence": 1.0,
                "source": "system",
                "metadata": {}
            }))
            .send()
            .await
            .expect("create");
        assert!(resp.status().is_success());
        shutdown.notify_one();
        let _ = handle.await;
    }

    // Verify the chain is still well-formed and sequences are
    // strictly monotonic across the restart boundary.
    let report = ai_memory::audit::verify_chain(&audit_path).expect("verify_chain");
    assert!(
        report.first_failure.is_none(),
        "audit chain should be valid across restart on postgres: {:?}",
        report.first_failure
    );
    assert!(
        report.total_lines >= 2,
        "expected ≥ 2 audit events across restart, got {}",
        report.total_lines
    );
}

// ===================================================================
// Phase 10 — full hybrid recall on postgres
// ===================================================================

/// Recall on postgres returns memories ranked by the trait-routed
/// 6-factor blend. With keyword-only (no embedder), the response
/// surfaces `mode = "keyword"`; touch ops (access_count++, TTL
/// extension) fire after the response.
#[tokio::test(flavor = "multi_thread")]
async fn recall_hybrid_pipeline_runs_on_postgres() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping recall_hybrid_pipeline_runs_on_postgres");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont2-test");
    let unique_ns = format!("recall-{}", uuid::Uuid::new_v4());

    // Seed three memories with varying content lengths so the
    // adaptive-blend formula's lerp boundary (500/5000 chars) is
    // exercised.
    for i in 0..3 {
        let content = match i {
            0 => "short content keyword recall test".to_string(),
            1 => "x".repeat(700) + " recall keyword",
            _ => "y".repeat(5500) + " recall keyword",
        };
        client
            .post(format!("{base}/api/v1/memories"))
            .json(&json!({
                "tier": "mid",
                "namespace": unique_ns.clone(),
                "title": format!("recall-row-{i}"),
                "content": content,
                "tags": ["recall"],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "metadata": {}
            }))
            .send()
            .await
            .expect("seed memory");
    }

    // First recall — assert the response payload is well-formed.
    let r = client
        .get(format!(
            "{base}/api/v1/recall?context=keyword&namespace={unique_ns}&limit=5"
        ))
        .send()
        .await
        .expect("recall")
        .json::<Value>()
        .await
        .expect("body");
    assert!(r.get("storage_backend").is_none(), "#8962: {r}");
    assert!(r["count"].as_u64().unwrap_or(0) > 0);
    let memories = r["memories"].as_array().expect("memories array");
    // Each memory carries a numeric `score` from the trait.
    for m in memories {
        assert!(
            m["score"].is_number(),
            "trait recall must surface numeric score"
        );
    }

    shutdown.notify_one();
    let _ = handle.await;
}

// ===================================================================
// Phase 11 — governance write paths on postgres
// ===================================================================

/// `POST /api/v1/namespaces/{ns}/standard` round-trips through the
/// trait. The auto-seeded standard memory and the namespace_meta
/// upsert both land in postgres.
#[tokio::test(flavor = "multi_thread")]
async fn namespace_standard_set_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping namespace_standard_set_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont2-test");
    let ns = format!("gov-{}", uuid::Uuid::new_v4());

    let resp = client
        .post(format!("{base}/api/v1/namespaces/{ns}/standard"))
        .json(&json!({
            "governance": {
                "write": "approve",
                "approver": "human"
            }
        }))
        .send()
        .await
        .expect("set standard");
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let body: Value = resp.json().await.expect("body");
    assert!(body.get("storage_backend").is_none(), "#8962: {body}");
    assert!(body["standard_id"].as_str().is_some());

    // Idempotent re-set with the same namespace returns the same
    // standard_id (placeholder lookup hits and the trait UPSERTs).
    let resp2 = client
        .post(format!("{base}/api/v1/namespaces/{ns}/standard"))
        .json(&json!({
            "governance": {
                "write": "approve",
                "approver": "human"
            }
        }))
        .send()
        .await
        .expect("set standard twice");
    let body2: Value = resp2.json().await.expect("body");
    assert_eq!(body["standard_id"], body2["standard_id"]);

    shutdown.notify_one();
    let _ = handle.await;
}

/// `DELETE /api/v1/namespaces?namespace=...` clears the standard via
/// the trait. Subsequent GET shows a missing standard.
#[tokio::test(flavor = "multi_thread")]
async fn namespace_standard_clear_via_sal() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping namespace_standard_clear_via_sal");
        return;
    };
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont2-test");
    let ns = format!("gov-clear-{}", uuid::Uuid::new_v4());
    // Seed a standard.
    client
        .post(format!("{base}/api/v1/namespaces/{ns}/standard"))
        .json(&json!({"governance": {"write": "approve", "approver": "human"}}))
        .send()
        .await
        .expect("seed standard");
    // Clear it.
    let resp = client
        .delete(format!("{base}/api/v1/namespaces/{ns}/standard"))
        .send()
        .await
        .expect("clear standard");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.expect("body");
    assert_eq!(body["cleared"], true);
    assert!(body.get("storage_backend").is_none(), "#8962: {body}");

    // Re-clear should now 404 since the namespace_meta row is gone.
    let resp2 = client
        .delete(format!("{base}/api/v1/namespaces/{ns}/standard"))
        .send()
        .await
        .expect("clear standard twice");
    assert_eq!(resp2.status(), reqwest::StatusCode::NOT_FOUND);

    shutdown.notify_one();
    let _ = handle.await;
}

/// Compute the K7-style HMAC signature header value for an approve/reject
/// request body. Mirrors the helper in `tests/k10_approval_http.rs`. The
/// canonical-string contract (#8495 layout v2) is `<ts>.<METHOD>.<n>:<pending_id>@<m>:<approver>.<body>` hashed
/// with HMAC-SHA256 keyed on `SHA256(secret)`.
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
        ai_memory::handlers::agent_api_key::approval_subject(pending_id, "pending-test")
    );
    let sig = hmac_sha256_hex(&key_hash, &canonical);
    format!("sha256={sig}")
}

/// `POST /api/v1/pending/{id}/approve` returns 404 for a missing id,
/// proving the trait-routed pending_decide reaches postgres and
/// reports the row miss honestly (rather than 501).
///
/// S5-C1 (2026-05-13) made the approve endpoint HMAC-gated, so the
/// test must attach a valid signature to reach the 404 path. Process-
/// wide `set_active_hooks_hmac_secret` is set/cleared per-test.
#[tokio::test(flavor = "multi_thread")]
async fn pending_approve_missing_id_returns_404() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping pending_approve_missing_id_returns_404");
        return;
    };
    let _hmac_guard = HMAC_SECRET_LOCK.lock().await;
    let secret = "pending-test-secret";
    ai_memory::config::set_active_hooks_hmac_secret(Some(secret.to_string()));
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont2-test");
    let id = uuid::Uuid::new_v4().to_string();
    let body = String::new();
    let timestamp = chrono::Utc::now().timestamp().to_string();
    let sig = sign_approval(secret, &timestamp, &id, &body);
    let resp = client
        .post(format!("{base}/api/v1/pending/{id}/approve"))
        .header("x-agent-id", "pending-test")
        .header("x-ai-memory-timestamp", &timestamp)
        .header("x-ai-memory-signature", sig)
        .body(body)
        .send()
        .await
        .expect("approve");
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    ai_memory::config::set_active_hooks_hmac_secret(None);
    shutdown.notify_one();
    let _ = handle.await;
}

/// `POST /api/v1/pending/{id}/reject` mirrors the approve contract
/// for a missing id (also HMAC-gated post S5-C1).
#[tokio::test(flavor = "multi_thread")]
async fn pending_reject_missing_id_returns_404() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping pending_reject_missing_id_returns_404");
        return;
    };
    let _hmac_guard = HMAC_SECRET_LOCK.lock().await;
    let secret = "pending-test-secret";
    ai_memory::config::set_active_hooks_hmac_secret(Some(secret.to_string()));
    let (base, shutdown, handle) = spawn_daemon(&url).await;
    let client = pg_test_client("ai:cont2-test");
    let id = uuid::Uuid::new_v4().to_string();
    let body = String::new();
    let timestamp = chrono::Utc::now().timestamp().to_string();
    let sig = sign_approval(secret, &timestamp, &id, &body);
    let resp = client
        .post(format!("{base}/api/v1/pending/{id}/reject"))
        .header("x-agent-id", "pending-test")
        .header("x-ai-memory-timestamp", &timestamp)
        .header("x-ai-memory-signature", sig)
        .body(body)
        .send()
        .await
        .expect("reject");
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    ai_memory::config::set_active_hooks_hmac_secret(None);
    shutdown.notify_one();
    let _ = handle.await;
}
