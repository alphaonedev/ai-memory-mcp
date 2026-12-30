// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `cov_ga2_pg` — GA-gate coverage backfill for the DEEP postgres federation
//! receive body under the operator's uniform-90-per-module directive.
//!
//! The prior wave (`tests/cov_ga2_federation.rs`) and
//! `tests/cov3_handlers_postgres.rs` exercised the postgres `/sync/push`
//! ENTRY and REFUSAL arms (invalid-sender 400, empty-batch ack) but always
//! posted EMPTY `memories[]` arrays, so the deep
//! [`sync_push_via_store`](handlers/federation_signing_check.rs) body — the
//! per-memory apply loop, the deferred-embedding fallback, per-agent quota
//! attribution, deletions, and the H3 link-verify arms — stayed dark. This
//! file drives a REAL [`PostgresStore`]-backed `build_router` through
//! `tower::oneshot` with NON-EMPTY signed / enrolled batches so the
//! `StorageBackend::Postgres` deep body executes end-to-end:
//!
//! - `sync_push_via_store` — the memory apply loop
//!   (`validate_memory` → `attribute_agent_for_quota` →
//!   `quotas::check_and_record` Ok arm → `stamp_reflection_origin` →
//!   `MemoryStore::apply_remote_memory` Ok → `applied++`), the
//!   `clean_shipped`=None deferred-embed fallback push, the audit emit,
//!   `apply_remote_deletion`, the three H3 link-verify arms
//!   (`Unsigned` legacy / `PeerAttested` verified / tampered-`skip`),
//!   the `unsupported_on_postgres` archive/restore tally, the
//!   `spawn_deferred_embedding_refresh_via_store` no-op guard, and the
//!   OK response envelope with `storage_backend == "postgres"`.
//! - `verify_signature_or_reject` / `resolve_peer_verifying_key` — the
//!   enrolled-peer valid-signature + nonce-fresh arm that runs in
//!   `federation_receive::sync_push` BEFORE it dispatches into the
//!   postgres `sync_push_via_store`.
//!
//! Gated on `feature = "sal-postgres"` + `AI_MEMORY_TEST_POSTGRES_URL`.
//! Without the env var every test prints a skip line and returns. Every
//! namespace / memory-id / peer-id is uuid-randomized so concurrent runs
//! against the shared scratch DB never collide, and NO test asserts
//! global-table emptiness.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

use ai_memory::store::{
    MemoryStoreCognition, MemoryStoreCoordination, MemoryStoreCore, MemoryStoreGovernance,
    MemoryStoreIdentity, MemoryStoreSafety,
};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt as _;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::embeddings::Embedder;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::llm::OllamaClient;
use ai_memory::store::MemoryStore;
use ai_memory::store::postgres::PostgresStore;

/// Serializes every test that mutates the process-global federation env
/// vars (`AI_MEMORY_FED_REQUIRE_SIG`, `AI_MEMORY_FED_REQUIRE_NONCE`,
/// `AI_MEMORY_FED_TRUST_BODY_AGENT_ID`, `AI_MEMORY_KEY_DIR`). cargo runs
/// the `#[tokio::test]`s in this binary concurrently, so without this guard
/// one test's `remove_var` clobbers another's `set_var` mid-request and the
/// signature / attestation gate flips, yielding spurious 401/403s. Same
/// serial-guard pattern as `tests/cov3_handlers_postgres`.
static FED_ENV_LOCK: Mutex<()> = Mutex::const_new(());

/// #3582: authorize only this fixture's peer and namespace. The caller holds
/// FED_ENV_LOCK until after this guard drops, including during panic unwinding.
struct NamespaceScopeGuard([(&'static str, Option<std::ffi::OsString>); 2]);

impl NamespaceScopeGuard {
    fn new(peer: &str, namespace: &str) -> Self {
        use ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV;
        use ai_memory::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV;
        let guard = Self([
            (PEER_ATTESTATION_ENV, std::env::var_os(PEER_ATTESTATION_ENV)),
            (
                REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
                std::env::var_os(REQUIRE_PUSH_NAMESPACE_SCOPE_ENV),
            ),
        ]);
        let allowlist = json!({peer: {
            "allowed_sender_agent_ids": [peer],
            "allowed_namespaces": [namespace],
        }});
        // SAFETY: every caller holds FED_ENV_LOCK; Drop restores both variables
        // before that async mutex guard is released.
        unsafe {
            std::env::set_var(PEER_ATTESTATION_ENV, allowlist.to_string());
            std::env::remove_var(REQUIRE_PUSH_NAMESPACE_SCOPE_ENV);
        }
        guard
    }
}

impl Drop for NamespaceScopeGuard {
    fn drop(&mut self) {
        // SAFETY: the enclosing test still holds FED_ENV_LOCK.
        for (key, previous) in &self.0 {
            unsafe {
                if let Some(value) = previous {
                    std::env::set_var(key, value);
                } else {
                    std::env::remove_var(key);
                }
            }
        }
    }
}

const SIG_HEADER: &str = "x-memory-sig";
const NONCE_HEADER: &str = "x-memory-nonce";
const PEER_HEADER: &str = "x-peer-id";

fn pg_url() -> Option<String> {
    std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.is_empty())
}

/// A unique suffix per call so concurrent runs against the shared scratch
/// DB never collide on namespace / id / peer-id.
fn uniq(prefix: &str) -> String {
    format!("{prefix}-{}", &uuid::Uuid::new_v4().to_string()[..8])
}

/// #2531 — poll for the stamped `embedding_space` column instead of a single
/// synchronous read immediately after the HTTP response returns.
///
/// `sync_push_via_store`'s shipped-vector arm (`federation_signing_check.rs`)
/// has TWO legitimate completion paths, by design (Degrade, never corrupt):
/// the common-case DIRECT stamp, awaited synchronously inside the request
/// handler (`update_embedding` on the same connection before the response is
/// built), and a DEFERRED fallback — `spawn_deferred_embedding_refresh_via_store`
/// fires a detached `tokio::spawn` task whenever the direct write can't run
/// (a transient `update_embedding` error, or a same-instant race on the
/// SHARED, globally-typed `memories.embedding` column against whatever else
/// is concurrently exercising the same `AI_MEMORY_TEST_POSTGRES_URL`
/// database this suite explicitly has "no per-test schema isolation" against
/// — see CLAUDE.md "Local coverage" and the sibling sqlite precedent
/// `tests/federation_1566_embed_ship.rs::wait_for_embedding` /
/// `tests/federation_2168_embed_fingerprint.rs::wait_for_embedding`, which
/// poll the analogous sqlite deferred-embed column for the same reason). In
/// THIS test the shipped model equals the receiver's own configured model,
/// so both arms converge on the identical claimed/active fingerprint — a
/// single unconditional synchronous read (the pre-#2531 shape) had zero
/// tolerance for the deferred arm and could observe a transient `NULL`
/// between the response returning and the background task landing. Bounded
/// to 3s (comfortably above the sub-second background-task turnaround
/// measured locally); a genuine regression in EITHER arm still fails loud
/// once the budget elapses.
async fn wait_for_pg_embedding_space(
    inspect: &PostgresStore,
    id: &str,
    budget: Duration,
) -> Option<String> {
    let deadline = std::time::Instant::now() + budget;
    loop {
        let got: Option<String> =
            sqlx::query_scalar("SELECT embedding_space FROM memories WHERE id = $1")
                .bind(id)
                .fetch_one(inspect.pool())
                .await
                .expect("read stamped embedding_space");
        if got.is_some() || std::time::Instant::now() >= deadline {
            return got;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Build a production router backed by a live `PostgresStore`. The embedder
/// is `None` (keyword-only) — that is the load-bearing condition for the
/// deferred-embed fallback: with no local embedder `receiver_dim` resolves
/// to `None`, so every applied row's shipped vector (if any) falls through
/// to `deferred_embed`, and `spawn_deferred_embedding_refresh_via_store`
/// hits its no-op early-return guard.
async fn pg_router(url: &str) -> axum::Router {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch sqlite");
    let db: Db = Arc::new(Mutex::new((
        conn,
        std::path::PathBuf::from(":memory:"),
        ResolvedTtl::default(),
        true,
    )));
    let store: Arc<dyn MemoryStore> =
        Arc::new(PostgresStore::connect(url).await.expect("connect postgres"));
    let app_state = AppState {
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
        admin_agent_ids: Arc::new(vec!["ai:cov-ga2-pg".to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    ai_memory::build_router(api_key_state, app_state)
}

/// v1.0.0 #2167/#2168 — a production router backed by a live `PostgresStore`
/// WITH a configured (remote) embedder whose `space_fingerprint()` we control.
/// This is the load-bearing condition for the SHIPPED-vector accept arm of
/// `sync_push_via_store`: `receiver_dim`/`receiver_fp` resolve from THIS
/// embedder, so a shipped vector whose dim AND model-fingerprint match is
/// stored directly and STAMPED with the sender's claimed space (#2167 §2-EXC,
/// federation_signing_check.rs). The `OllamaClient` is built no-health-check so
/// construction never touches the network; `space_fingerprint()` /`dim()` are
/// pure. Returns `(router, active_fingerprint, dim)`.
async fn pg_router_with_embedder_url(
    url: &str,
    model: &str,
    ollama_url: &str,
) -> (axum::Router, String, usize) {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch sqlite");
    let db: Db = Arc::new(Mutex::new((
        conn,
        std::path::PathBuf::from(":memory:"),
        ResolvedTtl::default(),
        true,
    )));
    let pg = PostgresStore::connect(url).await.expect("connect postgres");
    // Match the embedder dim to the live pgvector column dim so the stamped
    // `update_embedding` bind succeeds (the shared scratch DB's column dim is
    // whatever a prior test left it at; read it live rather than assume).
    let dim = pg
        .current_embedding_dim()
        .await
        .ok()
        .flatten()
        .and_then(|d| usize::try_from(d).ok())
        .unwrap_or(768);
    let store: Arc<dyn MemoryStore> = Arc::new(pg);
    let client = OllamaClient::new_with_url_no_health_check(ollama_url, model)
        .expect("build no-health-check embed client");
    let embedder = Embedder::new_remote(Arc::new(client), model.to_string(), dim);
    let active_fp = embedder.space_fingerprint();
    let app_state = AppState {
        db,
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(Some(embedder)),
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
        admin_agent_ids: Arc::new(vec!["ai:cov-ga2-pg".to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    (
        ai_memory::build_router(api_key_state, app_state),
        active_fp,
        dim,
    )
}

async fn pg_router_with_embedder(url: &str, model: &str) -> (axum::Router, String, usize) {
    pg_router_with_embedder_url(url, model, "http://127.0.0.1:1").await
}

async fn decode(router: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, v)
}

/// Build a `/sync/push` POST with the given raw body + optional federation
/// headers. `headers` is a slice of `(name, value)`.
fn push_req(body: &[u8], headers: &[(&str, &str)]) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri("/api/v1/sync/push")
        .header("content-type", "application/json");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(Body::from(body.to_vec())).unwrap()
}

/// Generate a fresh peer keypair, persist its public key under a fresh temp
/// `AI_MEMORY_KEY_DIR`, point the env there, and return the dir guard + the
/// signing key so the test can sign bodies that `resolve_peer_verifying_key`
/// then verifies against the enrolled key. Caller MUST hold `FED_ENV_LOCK`.
fn enroll_peer(peer_id: &str) -> (tempfile::TempDir, SigningKey) {
    let dir = private_tempdir();
    let kp = ai_memory::identity::keypair::generate(peer_id).expect("gen keypair");
    ai_memory::identity::keypair::save(&kp, dir.path()).expect("save keypair");
    // SAFETY: caller holds FED_ENV_LOCK for the duration.
    unsafe {
        std::env::set_var(ai_memory::identity::keypair::KEY_DIR_ENV, dir.path());
    }
    let signing = kp.private.expect("private key present");
    (dir, signing)
}

fn clear_fed_env() {
    // SAFETY: caller holds FED_ENV_LOCK.
    unsafe {
        std::env::remove_var(ai_memory::federation::signing::REQUIRE_SIG_ENV);
        std::env::remove_var(ai_memory::federation::signing::REQUIRE_NONCE_ENV);
        std::env::remove_var(ai_memory::federation::receive_auth::REQUIRE_SIGNAL_SIG_ENV);
        std::env::remove_var(ai_memory::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV);
        std::env::remove_var(ai_memory::identity::keypair::KEY_DIR_ENV);
    }
}

/// A full v0.7.0 Memory JSON shape that passes `validate_memory`. `ns` and
/// `id` are randomized per call so the row is unique on the shared scratch
/// DB and `apply_remote_memory` lands a fresh insert rather than colliding.
fn memory_json(id: &str, ns: &str, peer: &str) -> Value {
    let now = chrono::Utc::now().to_rfc3339();
    json!({
        "id": id,
        "tier": "mid",
        "namespace": ns,
        // Unique title per id: insert_if_newer upserts on (title, namespace),
        // so a shared title would collapse sibling rows in one batch into a
        // single upsert and a link's target FK could dangle.
        "title": format!("ga2 pg deep-body row {id}"),
        "content": "non-empty federation batch drives the postgres apply loop",
        "tags": ["cov-ga2-pg"],
        "priority": 5,
        "confidence": 1.0,
        "source": "nhi",
        "access_count": 0,
        "created_at": now,
        "updated_at": now,
        "metadata": {"agent_id": peer}
    })
}

// ---------------------------------------------------------------------------
// sync_push_via_store — non-empty memory batch drives the deep apply loop.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pg_sync_push_via_store_applies_nonempty_memory_batch() {
    let _g = FED_ENV_LOCK.lock().await;
    let Some(url) = pg_url() else {
        eprintln!("SKIP pg_sync_push_via_store_applies_nonempty_memory_batch: env unset");
        return;
    };
    clear_fed_env();
    // REQUIRE_SIG=0 skips the sig gate; TRUST_BODY trusts the body sender so
    // we reach sync_push_via_store with a non-empty memories[] that drives
    // the apply loop: validate_memory → check_and_record(Ok) →
    // stamp_reflection_origin → apply_remote_memory(Ok) → applied++, the
    // clean_shipped=None deferred-embed push, and the OK envelope.
    // SAFETY: this test holds FED_ENV_LOCK for the duration.
    unsafe {
        std::env::set_var(ai_memory::federation::signing::REQUIRE_SIG_ENV, "0");
        std::env::set_var(
            ai_memory::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
            "1",
        );
    }
    let r = pg_router(&url).await;
    let peer = uniq("ai:cov-ga2-pg-peer");
    let ns = uniq("cov-ga2-pg");
    let _scope = NamespaceScopeGuard::new(&peer, &ns);
    let body = serde_json::to_vec(&json!({
        "sender_agent_id": peer,
        "sender_clock": {"entries": {}},
        "sender_wall_clock": chrono::Utc::now().to_rfc3339(),
        "memories": [
            memory_json(&uniq("ga2pg-m"), &ns, &peer),
            memory_json(&uniq("ga2pg-m"), &ns, &peer),
        ]
    }))
    .unwrap();
    let (status, b) = decode(&r, push_req(&body, &[(PEER_HEADER, peer.as_str())])).await;
    clear_fed_env();
    assert!(
        status.is_success(),
        "non-empty pg batch must ack; status={status} body={b}"
    );
    assert!(b.get("storage_backend").is_none(), "#8962: body={b}");
    // Both rows hit the apply loop; each is either applied or skipped, never
    // dropped silently. NEVER assert a global count — only this batch.
    let applied = b["applied"].as_i64().unwrap_or(0);
    let skipped = b["skipped"].as_i64().unwrap_or(0);
    assert_eq!(
        applied + skipped,
        2,
        "both batch rows reached the apply loop; body={b}"
    );
    assert_eq!(applied, 2, "fresh-id rows apply cleanly; body={b}");
}

// ---------------------------------------------------------------------------
// #1718 — sync_push_via_store signals loop: signed applies, unsigned applies
// (accept-and-flag), forged is refused. Drives the postgres signal-receive
// arm (apply_remote_signal dispatch + #1544 storage-quota charge + counting).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pg_sync_push_via_store_applies_signal() {
    let _g = FED_ENV_LOCK.lock().await;
    let Some(url) = pg_url() else {
        eprintln!("SKIP pg_sync_push_via_store_applies_signal: env unset");
        return;
    };
    clear_fed_env();
    // SAFETY: this test holds FED_ENV_LOCK for the duration.
    unsafe {
        std::env::set_var(ai_memory::federation::signing::REQUIRE_SIG_ENV, "0");
        std::env::set_var(
            ai_memory::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
            "1",
        );
        // #1801→#1954 item 5 — the signal-sig default flipped ON at v1.0.0;
        // this test asserts accept-and-flag (unsigned applies) for an UNENROLLED
        // signer, which is now the explicit `=0` opt-out.
        std::env::set_var(
            ai_memory::federation::receive_auth::REQUIRE_SIGNAL_SIG_ENV,
            "0",
        );
    }
    let r = pg_router(&url).await;
    let peer = uniq("ai:cov-ga2-pg-sigpeer");
    let ns = uniq("cov-ga2-pg-sig");
    let _scope = NamespaceScopeGuard::new(&peer, &ns);
    let kp = ai_memory::identity::keypair::generate(&peer).expect("keypair");

    let mk = |id: String| ai_memory::models::Signal {
        id,
        namespace: ns.clone(),
        from_agent: peer.clone(),
        to_agent: None,
        subject: "cov-ga2-pg signal".to_string(),
        body: json!({"k": "v"}),
        signal_type: ai_memory::models::SignalType::Notify,
        in_reply_to: None,
        correlation_id: None,
        reference_ids: json!([]),
        created_at: 1_700_006_000,
        expires_at: None,
        delivered_at: None,
        read_at: None,
        acknowledged_at: None,
        signature: vec![],
        sender_pubkey: vec![],
    };
    // Signed → applies (verifies against embedded key).
    let mut signed = mk(uniq("ga2pg-sig"));
    ai_memory::signals::sign_into(&mut signed, &kp).expect("sign");
    // Unsigned → applies verbatim (accept-and-flag).
    let unsigned = mk(uniq("ga2pg-sig"));
    // Forged → refused (signature present, does not verify).
    let mut forged = mk(uniq("ga2pg-sig"));
    forged.signature = vec![0u8; 64];
    forged.sender_pubkey = kp.public.to_bytes().to_vec();

    let body = serde_json::to_vec(&json!({
        "sender_agent_id": peer,
        "sender_clock": {"entries": {}},
        "sender_wall_clock": chrono::Utc::now().to_rfc3339(),
        "memories": [],
        "signals": [
            serde_json::to_value(&signed).unwrap(),
            serde_json::to_value(&unsigned).unwrap(),
            serde_json::to_value(&forged).unwrap(),
        ]
    }))
    .unwrap();
    let (status, b) = decode(&r, push_req(&body, &[(PEER_HEADER, peer.as_str())])).await;
    clear_fed_env();
    assert!(
        status.is_success(),
        "signal push must ack; status={status} body={b}"
    );
    assert!(b.get("storage_backend").is_none(), "#8962: body={b}");
    assert_eq!(
        b["signals_applied"].as_i64().unwrap_or(-1),
        2,
        "signed + unsigned apply, forged is refused; body={b}"
    );
    assert!(
        b["skipped"].as_i64().unwrap_or(0) >= 1,
        "the forged signal is counted as skipped; body={b}"
    );
}

// ---------------------------------------------------------------------------
// #1718 — sync_push_via_store action_transitions loop (FAIL-CLOSED): a signed
// transition attested to the actor's enrolled key applies via the CAS; an
// unsigned one is refused under the default-secure posture.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pg_sync_push_via_store_applies_action_transition() {
    let _g = FED_ENV_LOCK.lock().await;
    let Some(url) = pg_url() else {
        eprintln!("SKIP pg_sync_push_via_store_applies_action_transition: env unset");
        return;
    };
    clear_fed_env();
    let keydir = private_tempdir();
    let actor = uniq("ai:cov-ga2-pg-txactor");
    let kp = ai_memory::identity::keypair::generate(&actor).expect("kp");
    ai_memory::identity::keypair::save(&kp, keydir.path()).expect("save");
    // SAFETY: holds FED_ENV_LOCK for the duration.
    unsafe {
        std::env::set_var(ai_memory::federation::signing::REQUIRE_SIG_ENV, "0");
        std::env::set_var(
            ai_memory::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
            "1",
        );
        std::env::set_var(ai_memory::identity::keypair::KEY_DIR_ENV, keydir.path());
    }
    let ns = uniq("covga2pgtx");
    let _scope = NamespaceScopeGuard::new(&actor, &ns);
    let aid_signed = uniq("ga2pg-act-signed");
    let aid_unsigned = uniq("ga2pg-act-unsigned");
    // Seed two Pending actions on the same postgres DB the router uses.
    let ctx = ai_memory::store::CallerContext::for_agent(actor.clone());
    let seeder = PostgresStore::connect(&url).await.expect("seed connect");
    let mk_action = |id: &str| ai_memory::models::Action {
        id: id.to_string(),
        namespace: ns.clone(),
        kind: "test".to_string(),
        state: ai_memory::models::ActionState::Pending,
        title: "tx".to_string(),
        payload: json!({}),
        priority: 5,
        agent_id: Some(actor.clone()),
        claimed_by: None,
        vector_clock: json!({}),
        metadata: json!({}),
        created_at: 1_700_009_000,
        updated_at: 1_700_009_000,
    };
    seeder
        .action_create(&ctx, &mk_action(&aid_signed))
        .await
        .expect("seed signed action");
    seeder
        .action_create(&ctx, &mk_action(&aid_unsigned))
        .await
        .expect("seed unsigned action");

    let r = pg_router(&url).await;
    let nonce = b"cov-ga2-pg-nonce".to_vec();
    let signable = ai_memory::identity::sign::SignableTransition {
        action_id: &aid_signed,
        namespace: &ns,
        from_state: "pending",
        to_state: "claimed",
        claimed_by: Some(&actor),
        nonce: &nonce,
        created_at: 1_700_009_100,
    };
    let sig = ai_memory::identity::sign::sign_transition(&kp, &signable).expect("sign tx");
    let signed_op = ai_memory::federation::sync::ActionTransitionOp {
        action_id: aid_signed.clone(),
        from_state: ai_memory::models::ActionState::Pending,
        to_state: ai_memory::models::ActionState::Claimed,
        claimed_by: Some(actor.clone()),
        vector_clock: json!({}),
        updated_at: 1_700_009_100,
        signature: sig,
        signer_pubkey: kp.public.to_bytes().to_vec(),
        nonce,
    };
    let unsigned_op = ai_memory::federation::sync::ActionTransitionOp {
        action_id: aid_unsigned.clone(),
        from_state: ai_memory::models::ActionState::Pending,
        to_state: ai_memory::models::ActionState::Claimed,
        claimed_by: Some(actor.clone()),
        vector_clock: json!({}),
        updated_at: 1_700_009_200,
        signature: vec![],
        signer_pubkey: vec![],
        nonce: vec![],
    };
    let body = serde_json::to_vec(&json!({
        "sender_agent_id": actor,
        "sender_clock": {"entries": {}},
        "sender_wall_clock": chrono::Utc::now().to_rfc3339(),
        "memories": [],
        "action_transitions": [
            serde_json::to_value(&signed_op).unwrap(),
            serde_json::to_value(&unsigned_op).unwrap(),
        ]
    }))
    .unwrap();
    let (status, b) = decode(&r, push_req(&body, &[(PEER_HEADER, actor.as_str())])).await;
    clear_fed_env();
    assert!(
        status.is_success(),
        "tx push acks; status={status} body={b}"
    );
    assert!(b.get("storage_backend").is_none(), "#8962: body={b}");
    assert_eq!(
        b["action_transitions_applied"].as_i64().unwrap_or(-1),
        1,
        "signed enrolled tx applies; unsigned refused fail-closed; body={b}"
    );
    let signed_got = seeder
        .action_get(&ctx, &aid_signed)
        .await
        .expect("get")
        .expect("present");
    assert_eq!(signed_got.state, ai_memory::models::ActionState::Claimed);
    let unsigned_got = seeder
        .action_get(&ctx, &aid_unsigned)
        .await
        .expect("get")
        .expect("present");
    assert_eq!(unsigned_got.state, ai_memory::models::ActionState::Pending);
}

#[tokio::test]
async fn pg_sync_push_via_store_shipped_embedding_defers_no_embedder() {
    let _g = FED_ENV_LOCK.lock().await;
    let Some(url) = pg_url() else {
        eprintln!("SKIP pg_sync_push_via_store_shipped_embedding_defers_no_embedder: env unset");
        return;
    };
    clear_fed_env();
    // A shipped embedding rides alongside the memory. The keyword-only
    // router has no embedder, so receiver_dim==None → the dim-gate filter
    // rejects the shipped vector → the row falls to deferred_embed, and
    // spawn_deferred_embedding_refresh_via_store hits its no-op guard
    // (rows non-empty but embedder None → early return). Exercises the
    // `clean_shipped` filter + the deferred push + the spawn guard.
    // SAFETY: this test holds FED_ENV_LOCK for the duration.
    unsafe {
        std::env::set_var(ai_memory::federation::signing::REQUIRE_SIG_ENV, "0");
        std::env::set_var(
            ai_memory::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
            "1",
        );
    }
    let r = pg_router(&url).await;
    let peer = uniq("ai:cov-ga2-pg-emb");
    let ns = uniq("cov-ga2-pg-emb");
    let _scope = NamespaceScopeGuard::new(&peer, &ns);
    let mid = uniq("ga2pg-emb-m");
    let body = serde_json::to_vec(&json!({
        "sender_agent_id": peer,
        "sender_clock": {"entries": {}},
        "memories": [memory_json(&mid, &ns, &peer)],
        "embeddings": [{
            "memory_id": mid,
            "model": "nomic-embed-text-v1.5",
            "dim": 768,
            "vector": vec![0.1_f32; 768]
        }]
    }))
    .unwrap();
    let (status, b) = decode(&r, push_req(&body, &[(PEER_HEADER, peer.as_str())])).await;
    clear_fed_env();
    assert!(
        status.is_success(),
        "shipped-embedding pg push acks; status={status} body={b}"
    );
    assert_eq!(
        b["applied"].as_i64().unwrap_or(0),
        1,
        "row applied; body={b}"
    );
}

/// v1.0.0 #2167 §2-EXC / #2168 — the SHIPPED-vector ACCEPT-AND-STAMP arm of
/// `sync_push_via_store` (`clean_shipped = Some((vector, model))`,
/// federation_signing_check.rs:413-421). With a receiver embedder configured,
/// a shipped vector whose dim AND model-fingerprint match the receiver's active
/// space is stored DIRECTLY (one `update_embedding`) and STAMPED with the
/// sender's CLAIMED space fingerprint (`embedding_space_fingerprint(model)`), so
/// the S4 recall predicate `AND embedding_space = $fp` can gate it. The
/// no-embedder companion (`..._defers_no_embedder`) exercises the OPPOSITE
/// (deferred) arm; this test drives the accept-and-stamp line the coverage job
/// otherwise never reaches (its receiver had no embedder).
#[tokio::test]
async fn pg_sync_push_via_store_shipped_embedding_stamps_space_2167() {
    let _g = FED_ENV_LOCK.lock().await;
    let Some(url) = pg_url() else {
        eprintln!("SKIP pg_sync_push_via_store_shipped_embedding_stamps_space_2167: env unset");
        return;
    };
    clear_fed_env();
    // SAFETY: this test holds FED_ENV_LOCK for the duration.
    unsafe {
        std::env::set_var(ai_memory::federation::signing::REQUIRE_SIG_ENV, "0");
        std::env::set_var(
            ai_memory::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
            "1",
        );
    }
    // An unknown model id → fingerprint `"<lowercased>#none"`, and the receiver
    // embedder mints the SAME fingerprint from its `model_description()` (the
    // ` (…dim, remote)` prose suffix is stripped by `embedding_space_fingerprint`),
    // so the #2168 space gate passes and the vector is accepted+stamped.
    let model = "test-embed-space-2167";
    let (r, active_fp, dim) = pg_router_with_embedder(&url, model).await;
    let peer = uniq("ai:cov-ga2-pg-stamp");
    let ns = uniq("cov-ga2-pg-stamp");
    let _scope = NamespaceScopeGuard::new(&peer, &ns);
    let mid = uniq("ga2pg-stamp-m");
    // Unit vector (L2-norm 1) so `sanitize_shipped_vector` accepts it.
    let mut vector = vec![0.0_f32; dim];
    vector[0] = 1.0;
    let body = serde_json::to_vec(&json!({
        "sender_agent_id": peer,
        "sender_clock": {"entries": {}},
        "memories": [memory_json(&mid, &ns, &peer)],
        "embeddings": [{
            "memory_id": mid,
            "model": model,
            "dim": dim,
            "vector": vector
        }]
    }))
    .unwrap();
    let (status, b) = decode(&r, push_req(&body, &[(PEER_HEADER, peer.as_str())])).await;
    clear_fed_env();
    assert!(
        status.is_success(),
        "shipped-embedding stamp pg push acks; status={status} body={b}"
    );
    assert_eq!(
        b["applied"].as_i64().unwrap_or(0),
        1,
        "row applied; body={b}"
    );

    // Verify the pgvector row was stamped with the sender's claimed space.
    // #2531 — poll (bounded 3s) rather than a single synchronous read: the
    // shipped model equals the receiver's own configured model, so BOTH the
    // direct accept-and-stamp arm and the deferred fallback converge on the
    // identical `active_fp`; polling tolerates the by-design deferred path
    // without masking a genuine stamping regression (see
    // `wait_for_pg_embedding_space` doc comment for the full rationale).
    let inspect = PostgresStore::connect(&url)
        .await
        .expect("connect inspect store");
    let got = wait_for_pg_embedding_space(&inspect, &mid, Duration::from_secs(3)).await;
    assert_eq!(
        got.as_deref(),
        Some(active_fp.as_str()),
        "shipped matching-space vector must be stamped with the claimed space \
         (#2167 §2-EXC, direct-stamp OR its by-design deferred fallback); got {got:?}"
    );

    // Cleanup.
    let ctx = ai_memory::store::CallerContext::for_agent(&peer);
    let _ = inspect.forget(&ctx, Some(&ns), None, None, true).await;
}

#[tokio::test]
async fn pg_sync_push_via_store_dry_run_noops_batch() {
    let _g = FED_ENV_LOCK.lock().await;
    let Some(url) = pg_url() else {
        eprintln!("SKIP pg_sync_push_via_store_dry_run_noops_batch: env unset");
        return;
    };
    clear_fed_env();
    // dry_run=true: each valid memory takes the `noop += 1; continue` arm
    // BEFORE the quota/apply path, and the deletions/links loops noop too.
    // SAFETY: this test holds FED_ENV_LOCK for the duration.
    unsafe {
        std::env::set_var(ai_memory::federation::signing::REQUIRE_SIG_ENV, "0");
        std::env::set_var(
            ai_memory::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
            "1",
        );
    }
    let r = pg_router(&url).await;
    let peer = uniq("ai:cov-ga2-pg-dry");
    let ns = uniq("cov-ga2-pg-dry");
    let body = serde_json::to_vec(&json!({
        "sender_agent_id": peer,
        "sender_clock": {"entries": {}},
        "dry_run": true,
        "memories": [memory_json(&uniq("ga2pg-dry-m"), &ns, &peer)],
        "deletions": [uniq("ga2pg-dry-del")]
    }))
    .unwrap();
    let (status, b) = decode(&r, push_req(&body, &[])).await;
    clear_fed_env();
    assert!(
        status.is_success(),
        "dry-run pg push acks; status={status} body={b}"
    );
    assert_eq!(
        b["applied"].as_i64().unwrap_or(-1),
        0,
        "dry-run applies nothing; body={b}"
    );
    assert!(
        b["noop"].as_i64().unwrap_or(0) >= 2,
        "dry-run noops memory+deletion; body={b}"
    );
}

#[tokio::test]
async fn pg_sync_push_via_store_invalid_memory_is_skipped() {
    let _g = FED_ENV_LOCK.lock().await;
    let Some(url) = pg_url() else {
        eprintln!("SKIP pg_sync_push_via_store_invalid_memory_is_skipped: env unset");
        return;
    };
    clear_fed_env();
    // A structurally-invalid memory (empty title) trips
    // RequestValidator::validate_memory → the `skipped += 1; continue` arm,
    // while a sibling valid row applies — both arms of the loop in one push.
    // SAFETY: this test holds FED_ENV_LOCK for the duration.
    unsafe {
        std::env::set_var(ai_memory::federation::signing::REQUIRE_SIG_ENV, "0");
        std::env::set_var(
            ai_memory::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
            "1",
        );
    }
    let r = pg_router(&url).await;
    let peer = uniq("ai:cov-ga2-pg-skip");
    let ns = uniq("cov-ga2-pg-skip");
    let _scope = NamespaceScopeGuard::new(&peer, &ns);
    let mut bad = memory_json(&uniq("ga2pg-bad-m"), &ns, &peer);
    bad["title"] = json!("");
    bad["content"] = json!("");
    let body = serde_json::to_vec(&json!({
        "sender_agent_id": peer,
        "sender_clock": {"entries": {}},
        "memories": [bad, memory_json(&uniq("ga2pg-ok-m"), &ns, &peer)]
    }))
    .unwrap();
    let (status, b) = decode(&r, push_req(&body, &[(PEER_HEADER, peer.as_str())])).await;
    clear_fed_env();
    assert!(
        status.is_success(),
        "mixed batch acks; status={status} body={b}"
    );
    assert!(
        b["skipped"].as_i64().unwrap_or(0) >= 1,
        "invalid row skipped; body={b}"
    );
    assert_eq!(
        b["applied"].as_i64().unwrap_or(0),
        1,
        "valid sibling applied; body={b}"
    );
}

// ---------------------------------------------------------------------------
// sync_push_via_store — deletions + the H3 link-verify arms.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pg_sync_push_via_store_deletions_and_links() {
    let _g = FED_ENV_LOCK.lock().await;
    let Some(url) = pg_url() else {
        eprintln!("SKIP pg_sync_push_via_store_deletions_and_links: env unset");
        return;
    };
    clear_fed_env();
    // First push: seed two anchor memories so the link triple has real
    // source/target rows. Second push: a deletion (apply_remote_deletion
    // Ok(false)/Ok(true) arm) + an UNSIGNED link (the `_ => Unsigned` arm of
    // the H3 match → apply_remote_link). Drives the deletions loop and the
    // legacy-unsigned link arm of sync_push_via_store.
    // SAFETY: this test holds FED_ENV_LOCK for the duration.
    unsafe {
        std::env::set_var(ai_memory::federation::signing::REQUIRE_SIG_ENV, "0");
        std::env::set_var(
            ai_memory::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
            "1",
        );
    }
    let r = pg_router(&url).await;
    let peer = uniq("ai:cov-ga2-pg-link");
    let ns = uniq("cov-ga2-pg-link");
    let _scope = NamespaceScopeGuard::new(&peer, &ns);
    let src = uniq("ga2pg-src");
    let tgt = uniq("ga2pg-tgt");
    let seed = serde_json::to_vec(&json!({
        "sender_agent_id": peer,
        "sender_clock": {"entries": {}},
        "memories": [memory_json(&src, &ns, &peer), memory_json(&tgt, &ns, &peer)]
    }))
    .unwrap();
    let (s_seed, b_seed) = decode(&r, push_req(&seed, &[(PEER_HEADER, peer.as_str())])).await;
    assert!(
        s_seed.is_success(),
        "seed acks; status={s_seed} body={b_seed}"
    );
    assert_eq!(
        b_seed["applied"].as_i64().unwrap_or(0),
        2,
        "seeded 2 anchors; body={b_seed}"
    );

    let now = chrono::Utc::now().to_rfc3339();
    let body = serde_json::to_vec(&json!({
        "sender_agent_id": peer,
        "sender_clock": {"entries": {}},
        "deletions": [uniq("ga2pg-ghost-del")],
        "links": [{
            "source_id": src,
            "target_id": tgt,
            "relation": "related_to",
            "created_at": now,
            "signature": null,
            "observed_by": null,
            "valid_from": null,
            "valid_until": null,
            "attest_level": null
        }],
        "memories": []
    }))
    .unwrap();
    let (status, b) = decode(&r, push_req(&body, &[(PEER_HEADER, peer.as_str())])).await;
    clear_fed_env();
    assert!(
        status.is_success(),
        "del+link push acks; status={status} body={b}"
    );
    // The ghost deletion is a no-op (missing row); the unsigned link lands.
    assert!(
        b["links_applied"].as_i64().unwrap_or(0) >= 1,
        "unsigned link applied; body={b}"
    );
}

#[tokio::test]
async fn pg_sync_push_via_store_tampered_link_signature_skipped() {
    let _g = FED_ENV_LOCK.lock().await;
    let Some(url) = pg_url() else {
        eprintln!("SKIP pg_sync_push_via_store_tampered_link_signature_skipped: env unset");
        return;
    };
    clear_fed_env();
    // An enrolled observed_by key + a signature over WRONG bytes → the H3
    // (Some, Some) arm: lookup_peer_public_key(Some) → verify(Err) → the
    // tampered `skipped += 1; continue` branch. The peer is enrolled under a
    // fresh KEY_DIR so lookup_peer_public_key returns Some.
    let observer = uniq("ai:cov-ga2-pg-obs");
    let (_dir, signing) = enroll_peer(&observer);
    // REQUIRE_SIG=0 so the BODY sig gate is skipped (we only test the LINK
    // signature arm); TRUST_BODY so we reach the postgres deep body.
    // SAFETY: this test holds FED_ENV_LOCK for the duration.
    unsafe {
        std::env::set_var(ai_memory::federation::signing::REQUIRE_SIG_ENV, "0");
        std::env::set_var(
            ai_memory::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
            "1",
        );
    }
    let r = pg_router(&url).await;
    let peer = uniq("ai:cov-ga2-pg-tl");
    let now = chrono::Utc::now().to_rfc3339();
    // Sign a DIFFERENT link triple than the one we send → verify fails.
    let wrong = ai_memory::identity::sign::SignableLink {
        src_id: "wrong-src",
        dst_id: "wrong-tgt",
        relation: "related_to",
        observed_by: Some(observer.as_str()),
        created_at: None,
        valid_from: None,
        valid_until: None,
    };
    let bad_sig = ai_memory::identity::sign::sign(
        &ai_memory::identity::keypair::AgentKeypair {
            agent_id: observer.clone(),
            public: signing.verifying_key(),
            private: Some(signing),
        },
        &wrong,
    )
    .expect("sign");
    // MemoryLink.signature is `Option<Vec<u8>>` → serialize as a JSON byte
    // array (NOT a hex string). The bytes verify against `wrong`, not the
    // real-src/real-tgt triple we send → verify(Err) → tampered-skip arm.
    let body = serde_json::to_vec(&json!({
        "sender_agent_id": peer,
        "sender_clock": {"entries": {}},
        "links": [{
            "source_id": "real-src",
            "target_id": "real-tgt",
            "relation": "related_to",
            "created_at": now,
            "signature": bad_sig,
            "observed_by": observer,
            "valid_from": null,
            "valid_until": null,
            "attest_level": null
        }],
        "memories": []
    }))
    .unwrap();
    let (status, b) = decode(&r, push_req(&body, &[])).await;
    clear_fed_env();
    assert!(
        status.is_success(),
        "tampered-link push still acks; status={status} body={b}"
    );
    assert_eq!(
        b["links_applied"].as_i64().unwrap_or(-1),
        0,
        "tampered link not applied; body={b}"
    );
    assert!(
        b["skipped"].as_i64().unwrap_or(0) >= 1,
        "tampered link skipped; body={b}"
    );
}

// ---------------------------------------------------------------------------
// sync_push_via_store — archives/restores missing-row NO-OP tally (#3075).
// ---------------------------------------------------------------------------

/// #3075 — these two lanes USED to land in `unsupported_on_postgres`; they now
/// APPLY through the SAL trait. This cell pins the MISSING-ROW disposition,
/// which is the one an operator most needs to be stable: an id with no live
/// row (archive) or no archived row (restore) is the lane's documented `noop`,
/// NOT a `skipped` and NOT an inflated non-ack. A peer that already archived a
/// row, or that never sent the original write, must not make a heterogeneous
/// federation look like it is refusing traffic.
#[tokio::test]
async fn pg_sync_push_via_store_archives_restores_missing_rows_noop_3075() {
    let _g = FED_ENV_LOCK.lock().await;
    let Some(url) = pg_url() else {
        eprintln!(
            "SKIP pg_sync_push_via_store_archives_restores_missing_rows_noop_3075: env unset"
        );
        return;
    };
    clear_fed_env();
    // Zero-config posture: no peer allowlist, so the #2447 by-id scope gate
    // short-circuits and the ids simply resolve to no local row.
    // SAFETY: this test holds FED_ENV_LOCK for the duration.
    unsafe {
        std::env::set_var(ai_memory::federation::signing::REQUIRE_SIG_ENV, "0");
        std::env::set_var(
            ai_memory::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
            "1",
        );
    }
    let r = pg_router(&url).await;
    let peer = uniq("ai:cov-ga2-pg-uns");
    let body = serde_json::to_vec(&json!({
        "sender_agent_id": peer,
        "sender_clock": {"entries": {}},
        "memories": [],
        "archives": [uniq("ga2pg-arch"), uniq("ga2pg-arch")],
        "restores": [uniq("ga2pg-res")]
    }))
    .unwrap();
    let (status, b) = decode(&r, push_req(&body, &[])).await;
    clear_fed_env();
    assert!(
        status.is_success(),
        "archives/restores push acks; status={status} body={b}"
    );
    assert_eq!(
        b["unsupported_on_postgres"].as_i64().unwrap_or(0),
        0,
        "#3075: archives/restores no longer bucket as unsupported; body={b}"
    );
    assert_eq!(
        b["noop"].as_i64().unwrap_or(-1),
        3,
        "2 absent archives + 1 absent restore are the lane's no-op; body={b}"
    );
    assert_eq!(b["archived"].as_i64().unwrap_or(-1), 0, "body={b}");
    assert_eq!(b["restored"].as_i64().unwrap_or(-1), 0, "body={b}");
    // The crate const is `pub(crate)`, so the wire name is spelled once here.
    assert_eq!(
        b["skipped"].as_i64().unwrap_or(-1),
        0,
        "a missing row is a no-op, never a skip; body={b}"
    );
}

// ---------------------------------------------------------------------------
// verify_signature_or_reject (enrolled + nonce-fresh) -> postgres deep body.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pg_sync_push_enrolled_signed_nonce_drives_deep_body() {
    let _g = FED_ENV_LOCK.lock().await;
    let Some(url) = pg_url() else {
        eprintln!("SKIP pg_sync_push_enrolled_signed_nonce_drives_deep_body: env unset");
        return;
    };
    clear_fed_env();
    // Full secure posture into the postgres deep body: an enrolled peer key
    // + a nonce-bound valid signature passes verify_signature_or_reject's
    // (Some, Some) enrolled-key arm + resolve_peer_verifying_key, then the
    // attested non-empty batch applies through sync_push_via_store. The peer
    // id == sender_agent_id so the #238 attestation passes WITHOUT the
    // trust-body bypass (tests the real attest_sender path into pg).
    let peer = uniq("ai:cov-ga2-pg-signed");
    let (_dir, signing) = enroll_peer(&peer);
    let ns = uniq("cov-ga2-pg-signed");
    let _scope = NamespaceScopeGuard::new(&peer, &ns);
    let body = serde_json::to_vec(&json!({
        "sender_agent_id": peer,
        "sender_clock": {"entries": {}},
        "memories": [memory_json(&uniq("ga2pg-signed-m"), &ns, &peer)]
    }))
    .unwrap();
    let nonce = uuid::Uuid::new_v4().to_string();
    let sig = ai_memory::federation::signing::sign_body_with_nonce_header(&signing, &body, &nonce);
    let r = pg_router(&url).await;
    let (status, b) = decode(
        &r,
        push_req(
            &body,
            &[
                (PEER_HEADER, peer.as_str()),
                (SIG_HEADER, sig.as_str()),
                (NONCE_HEADER, nonce.as_str()),
            ],
        ),
    )
    .await;
    clear_fed_env();
    assert!(
        status.is_success(),
        "enrolled signed+nonce pg push must pass verify + apply; status={status} body={b}"
    );
    assert!(b.get("storage_backend").is_none(), "#8962: body={b}");
    assert_eq!(
        b["applied"].as_i64().unwrap_or(0),
        1,
        "signed row applied; body={b}"
    );
}

/// #7178 - a key directory must satisfy the #3198 gate whatever the process
/// umask, so the mode is set on the builder and the directory never exists in a
/// umask-derived (group-writable) mode.
fn private_tempdir() -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    builder.prefix("keydir-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir().expect("private tempdir")
}

/// #10764 pure-`tests/` coverage backfill for `handlers/federation_signing_check.rs`
/// and `store/postgres.rs`: drives mixed invalid-memory, tampered-link,
/// missing-archive/restore, and valid enrolled-signed+nonce pushes under a
/// thread-local `INFO` tracing subscriber (`WithSubscriber`, never global),
/// lighting up multi-line `tracing::{info,warn,error}!` argument lines counted
/// by `rustc 1.100.1` LLVM coverage mapping.
#[tokio::test]
async fn pg_sync_push_via_store_tracing_and_link_arms_cov1100() {
    use tracing::instrument::WithSubscriber as _;

    let _g = FED_ENV_LOCK.lock().await;
    let Some(url) = pg_url() else {
        eprintln!("SKIP pg_sync_push_via_store_tracing_and_link_arms_cov1100: env unset");
        return;
    };
    let sub = || {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_writer(std::io::sink)
            .finish()
    };
    clear_fed_env();

    let observer = uniq("ai:cov1100-pg-obs");
    let (_obs_dir, obs_sk) = enroll_peer(&observer);
    let env_guard = crate::common::MultiEnvVarGuard::apply(&[
        (ai_memory::federation::signing::REQUIRE_SIG_ENV, Some("0")),
        (
            ai_memory::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
            Some("1"),
        ),
    ]);
    let r = pg_router(&url).await;
    let peer = uniq("ai:cov1100-pg-mix");
    let ns = uniq("cov1100-pg-mix");
    let _scope = NamespaceScopeGuard::new(&peer, &ns);
    let now = chrono::Utc::now().to_rfc3339();

    let mut bad_mem = memory_json(&uniq("cov1100-bad-m"), &ns, &peer);
    bad_mem["title"] = json!("");
    bad_mem["content"] = json!("");
    let ok_id = uniq("cov1100-ok-m");
    let wrong_link = ai_memory::identity::sign::SignableLink {
        src_id: "wrong-src-cov1100",
        dst_id: "wrong-tgt-cov1100",
        relation: "related_to",
        observed_by: Some(observer.as_str()),
        created_at: None,
        valid_from: None,
        valid_until: None,
    };
    let bad_sig = ai_memory::identity::sign::sign(
        &ai_memory::identity::keypair::AgentKeypair {
            agent_id: observer.clone(),
            public: obs_sk.verifying_key(),
            private: Some(obs_sk),
        },
        &wrong_link,
    )
    .expect("sign");
    let body = serde_json::to_vec(&json!({
        "sender_agent_id": peer,
        "sender_clock": {"entries": {}},
        "memories": [bad_mem, memory_json(&ok_id, &ns, &peer)],
        "links": [
            {
                "source_id": "real-src-cov1100",
                "target_id": "real-tgt-cov1100",
                "relation": "related_to",
                "created_at": now,
                "signature": bad_sig,
                "observed_by": observer,
                "valid_from": null,
                "valid_until": null,
                "attest_level": null
            },
            {
                "source_id": ok_id,
                "target_id": uniq("cov1100-missing-tgt"),
                "relation": "related_to",
                "created_at": now,
                "signature": null,
                "observed_by": null,
                "valid_from": null,
                "valid_until": null,
                "attest_level": null
            }
        ],
        "archives": [uniq("cov1100-arch")],
        "restores": [uniq("cov1100-res")]
    }))
    .unwrap();
    let (status, b) = decode(&r, push_req(&body, &[(PEER_HEADER, peer.as_str())]))
        .with_subscriber(sub())
        .await;
    drop(env_guard);
    clear_fed_env();
    assert!(status.is_success(), "mixed tracing push acks: {status} {b}");
    assert_eq!(b["applied"].as_i64().unwrap_or(0), 1, "body={b}");
    assert!(b["skipped"].as_i64().unwrap_or(0) >= 2, "body={b}");
}

/// #10764 pure-`tests/` coverage backfill for `store/postgres.rs`
/// (`drain_kg_projection_outbox` unprojection-marker live-row drop arm,
/// `L14804-14819`) under a thread-local INFO tracing subscriber.
#[tokio::test]
async fn pg_drain_kg_outbox_drops_unproject_marker_for_live_row_cov1100() {
    use tracing::instrument::WithSubscriber as _;

    let _g = FED_ENV_LOCK.lock().await;
    let Some(url) = pg_url() else {
        eprintln!("SKIP pg_drain_kg_outbox_drops_unproject_marker_for_live_row_cov1100: env unset");
        return;
    };
    let pg = PostgresStore::connect(&url).await.expect("connect pg");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("connect sqlx pool");

    let ns = uniq("cov1100-outbox");
    let mem_id = uniq("cov1100-live");
    let mem = ai_memory::models::Memory {
        id: mem_id.clone(),
        tier: ai_memory::models::Tier::Long,
        namespace: ns.clone(),
        title: "live unproject guard".to_string(),
        content: "must survive stale unprojection marker".to_string(),
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        ..Default::default()
    };
    let ctx = ai_memory::store::CallerContext::for_agent("ai:cov1100-outbox");
    pg.store(&ctx, &mem).await.expect("store live memory");

    let (marker_id,): (i64,) = sqlx::query_as(
        "INSERT INTO kg_projection_outbox (source_id, target_id, relation) \
         VALUES ($1, $1, '__ai_memory_unproject__') RETURNING id",
    )
    .bind(&mem_id)
    .fetch_one(&pool)
    .await
    .expect("insert unproject marker");

    let sub = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::sink)
        .finish();
    let _drained = pg
        .drain_kg_projection_outbox(100)
        .with_subscriber(sub)
        .await
        .expect("drain outbox");

    let (projected_at_set,): (bool,) =
        sqlx::query_as("SELECT projected_at IS NOT NULL FROM kg_projection_outbox WHERE id = $1")
            .bind(marker_id)
            .fetch_one(&pool)
            .await
            .expect("check marker");
    assert!(
        projected_at_set,
        "stale unprojection marker for a live memory must be dropped (marked projected)"
    );
    let _ = sqlx::query("DELETE FROM kg_projection_outbox WHERE id = $1")
        .bind(marker_id)
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM memories WHERE id = $1")
        .bind(&mem_id)
        .execute(&pool)
        .await;
}

/// #10764 pure-`tests/` coverage backfill for `handlers/federation_signing_check.rs`:
/// drives `audit::emit` (`L1145-1165`), `spawn_deferred_embedding_refresh_via_store`
/// (`L2685-2719`), enrolled peer signed-link verification (`L1452-1464`),
/// third-party attestation author lookup (`L747-761`), and invalid rewind
/// intent rejection (`L430-431`).
#[tokio::test]
async fn pg_sync_push_deferred_embed_and_signed_link_cov1100() {
    use ai_memory::identity::keypair::AgentKeypair;
    use ai_memory::identity::sign::{SignableLink, sign as sign_link};
    use tracing::instrument::WithSubscriber as _;

    let _g = FED_ENV_LOCK.lock().await;
    let Some(url) = pg_url() else {
        eprintln!("SKIP pg_sync_push_deferred_embed_and_signed_link_cov1100: env unset");
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let audit_path = tmp.path().join("audit.jsonl");
    let _ = ai_memory::audit::init(&audit_path, false, false);

    let inspect = PostgresStore::connect(&url)
        .await
        .expect("connect inspect store");
    let dim = inspect
        .current_embedding_dim()
        .await
        .ok()
        .flatten()
        .and_then(|d| usize::try_from(d).ok())
        .unwrap_or(768);
    let mut unit = vec![0.0_f32; dim];
    unit[0] = 1.0;

    let embed_app = axum::Router::new().route(
        "/api/embed",
        axum::routing::post({
            let unit = unit.clone();
            move || {
                let unit = unit.clone();
                async move { axum::Json(json!({ "embeddings": [unit] })) }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock embedder");
    let embed_addr = listener.local_addr().expect("embed addr");
    let embed_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, embed_app).await;
    });

    clear_fed_env();
    let peer = uniq("ai:cov1100-link-peer");
    let author = uniq("ai:cov1100-third-author");
    let ns = uniq("cov1100-def-ns");
    let (_peer_dir, peer_sk) = enroll_peer(&peer);
    let peer_kp = AgentKeypair {
        agent_id: peer.clone(),
        public: peer_sk.verifying_key(),
        private: Some(peer_sk),
    };
    let env_guard = crate::common::MultiEnvVarGuard::apply(&[
        (ai_memory::federation::signing::REQUIRE_SIG_ENV, Some("0")),
        (
            ai_memory::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
            Some("1"),
        ),
    ]);
    let model = "test-deferred-embed-1100";
    let ollama_url = format!("http://{embed_addr}");
    let (r, active_fp, _dim) = pg_router_with_embedder_url(&url, model, &ollama_url).await;

    let _scope = NamespaceScopeGuard::new(&peer, &ns);

    let m1 = uniq("cov1100-def-m1");
    let m2 = uniq("cov1100-def-m2");
    let m_third = uniq("cov1100-third-m");
    let now = chrono::Utc::now().to_rfc3339();
    let sig_bytes = sign_link(
        &peer_kp,
        &SignableLink {
            src_id: &m1,
            dst_id: &m2,
            relation: "related_to",
            observed_by: Some(peer.as_str()),
            created_at: Some(now.as_str()),
            valid_from: None,
            valid_until: None,
        },
    )
    .expect("sign link");
    let sig_json: Vec<Value> = sig_bytes.iter().map(|b| json!(*b)).collect();

    let mut third_mem = memory_json(&m_third, &ns, &author);
    third_mem["metadata"] = json!({
        "agent_id": author,
        "write_signature": "00".repeat(64)
    });

    let body = serde_json::to_vec(&json!({
        "sender_agent_id": peer,
        "sender_clock": {"entries": {}},
        "memories": [
            memory_json(&m1, &ns, &peer),
            memory_json(&m2, &ns, &peer),
            third_mem
        ],
        "links": [
            {
                "source_id": m1,
                "target_id": m2,
                "relation": "related_to",
                "created_at": now,
                "signature": sig_json,
                "observed_by": peer,
                "valid_from": null,
                "valid_until": null,
                "attest_level": null
            }
        ],
        "rewind_intents": [
            {
                "intent_id": uniq("cov1100-rw"),
                "origin_node_id": "node-bad",
                "root_id": m1,
                "max_depth": 1,
                "include_recall_consumers": false,
                "reason": "cov1100 invalid signature",
                "issued_at": now,
                "signer_key_id": peer,
                "ed25519_sig": "ed25519=AAAA"
            }
        ]
    }))
    .unwrap();
    let sub = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::sink)
        .finish();
    let (status, b) = decode(&r, push_req(&body, &[(PEER_HEADER, peer.as_str())]))
        .with_subscriber(sub)
        .await;
    assert!(
        status.is_success(),
        "deferred-embed push acks: {status} {b}"
    );
    assert!(b["applied"].as_i64().unwrap_or(0) >= 2, "body={b}");

    // Wait for `spawn_deferred_embedding_refresh_via_store` to embed & persist `m1`.
    let got = wait_for_pg_embedding_space(&inspect, &m1, Duration::from_secs(5)).await;
    assert_eq!(
        got.as_deref(),
        Some(active_fp.as_str()),
        "deferred embedder must persist active fingerprint; got {got:?}"
    );
    // Also drive dry_run link + invalid link (L1352-1357) and invalid fleet_record_stop (L372).
    let dry_body = serde_json::to_vec(&json!({
        "sender_agent_id": peer,
        "sender_clock": {"entries": {}},
        "dry_run": true,
        "memories": [],
        "links": [
            {
                "source_id": m1,
                "target_id": m2,
                "relation": "related_to",
                "created_at": now,
                "signature": null,
                "observed_by": null,
                "valid_from": null,
                "valid_until": null,
                "attest_level": null
            },
            {
                "source_id": "",
                "target_id": m2,
                "relation": "related_to",
                "created_at": now,
                "signature": null,
                "observed_by": null,
                "valid_from": null,
                "valid_until": null,
                "attest_level": null
            }
        ],
        "fleet_record_stops": [
            {
                "stop_id": uniq("cov1100-stop"),
                "origin_node_id": "node-bad",
                "action": "engage",
                "freeze_reads": false,
                "reason": "cov1100 invalid stop",
                "issued_at": now,
                "signer_key_id": peer,
                "ed25519_sig": "ed25519=AAAA"
            }
        ]
    }))
    .unwrap();
    let (dry_status, _) = decode(&r, push_req(&dry_body, &[(PEER_HEADER, peer.as_str())])).await;
    assert!(
        dry_status.is_success(),
        "dry_run link push acks: {dry_status}"
    );

    // Drive deferred embedder HTTP error arm (L2697-2699).
    let err_app = axum::Router::new().route(
        "/api/embed",
        axum::routing::post(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
    );
    let err_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind err embedder");
    let err_addr = err_listener.local_addr().expect("err addr");
    let err_srv = tokio::spawn(async move {
        let _ = axum::serve(err_listener, err_app).await;
    });
    let (r_err, _, _) =
        pg_router_with_embedder_url(&url, model, &format!("http://{err_addr}")).await;
    let m_err = uniq("cov1100-def-err");
    let err_body = serde_json::to_vec(&json!({
        "sender_agent_id": peer,
        "sender_clock": {"entries": {}},
        "memories": [memory_json(&m_err, &ns, &peer)]
    }))
    .unwrap();
    let (e_status, _) = decode(&r_err, push_req(&err_body, &[(PEER_HEADER, peer.as_str())])).await;
    assert!(e_status.is_success(), "err-embed push acks: {e_status}");
    tokio::time::sleep(Duration::from_millis(250)).await;
    err_srv.abort();

    embed_srv.abort();
    drop(env_guard);
    clear_fed_env();

    let ctx = ai_memory::store::CallerContext::for_agent(&peer);
    let _ = inspect.forget(&ctx, Some(&ns), None, None, true).await;
}

/// #10764 pure-`tests/` coverage backfill for `store/postgres.rs` non-tracing arms:
/// - `update_with_expected_version` missing-row & version-conflict arms (`L9357-9370`)
/// - `verify_audit_trail(Some(since), None)` with `floor > 0` (`L17207-17234`)
/// - `touch_after_recall` per-namespace half-life `QueryBuilder` CASE (`L10683-10705`)
#[tokio::test]
async fn pg_store_cov1100_non_tracing_arms() {
    use ai_memory::confidence::decay::{ENV_DECAY, set_namespace_half_life_overrides};
    use ai_memory::store::UpdatePatch;

    let _g = FED_ENV_LOCK.lock().await;
    let Some(url) = pg_url() else {
        eprintln!("SKIP pg_store_cov1100_non_tracing_arms: env unset");
        return;
    };
    let pg = PostgresStore::connect(&url).await.expect("connect pg");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("connect sqlx pool");

    let ns = uniq("cov1100-store-ns");
    let mem_id = uniq("cov1100-store-m");
    let ctx = ai_memory::store::CallerContext::for_agent("ai:cov1100-store");
    let mem = ai_memory::models::Memory {
        id: mem_id.clone(),
        tier: ai_memory::models::Tier::Long,
        namespace: ns.clone(),
        title: "cov1100 store".to_string(),
        content: "cov1100 body".to_string(),
        metadata: serde_json::json!({ "agent_id": "ai:cov1100-store" }),
        created_at: (chrono::Utc::now() - chrono::Duration::days(10)).to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        ..Default::default()
    };
    pg.store(&ctx, &mem).await.expect("store memory");

    // 1. update_with_expected_version: missing row -> NotFound; wrong version -> IntegrityFailed.
    let patch = UpdatePatch {
        title: Some("updated".to_string()),
        ..Default::default()
    };
    let missing_err = pg
        .update_with_expected_version(&ctx, &uniq("cov1100-no-such"), patch.clone(), Some(1))
        .await
        .expect_err("missing row must error");
    assert!(
        matches!(missing_err, ai_memory::store::StoreError::NotFound { .. }),
        "expected NotFound, got {missing_err:?}"
    );
    let conflict_err = pg
        .update_with_expected_version(&ctx, &mem_id, patch, Some(999))
        .await
        .expect_err("stale expected_version must error");
    assert!(
        matches!(
            conflict_err,
            ai_memory::store::StoreError::IntegrityFailed { .. }
        ),
        "expected IntegrityFailed, got {conflict_err:?}"
    );

    // 2. touch_after_recall with per-namespace half-life overrides (L10683-10705).
    // `NAMESPACE_HALF_LIFE` is a write-once `OnceLock` with no reset API, so the
    // override key is scoped solely to this test's UUID-unique namespace and
    // `ENV_DECAY` is restored on drop by `MultiEnvVarGuard`.
    let _decay_guard = crate::common::MultiEnvVarGuard::apply(&[(ENV_DECAY, Some("1"))]);
    let mut overrides = std::collections::HashMap::new();
    overrides.insert(ns.clone(), 7.0);
    set_namespace_half_life_overrides(overrides);
    pg.touch_after_recall(std::slice::from_ref(&mem_id))
        .await
        .expect("touch_after_recall with overrides");

    // 3. verify_audit_trail(Some(since), None) with floor > 0 (L17207-17234).
    //    Ensure a sequenced `signed_events` row exists strictly before `since`.
    let existing_first: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT timestamp FROM signed_events WHERE sequence = 1 LIMIT 1")
            .fetch_optional(&pool)
            .await
            .expect("read genesis signed_event timestamp");
    let mut inserted_ev_id: Option<String> = None;
    let first_ts = if let Some(ts) = existing_first {
        ts
    } else {
        let ev_id = uniq("cov1100-se");
        let ts = chrono::Utc::now() - chrono::Duration::hours(1);
        sqlx::query(
            "INSERT INTO signed_events \
             (id, agent_id, event_type, payload_hash, signature, attest_level, \
              timestamp, prev_hash, sequence) \
             VALUES ($1, $2, $3, $4, NULL, 'unsigned', $5, $6, 1)",
        )
        .bind(&ev_id)
        .bind("ai:cov1100-store")
        .bind("memory.created")
        .bind(vec![0u8; 32])
        .bind(ts)
        .bind(vec![0u8; 32])
        .execute(&pool)
        .await
        .expect("seed signed_events seq 1");
        inserted_ev_id = Some(ev_id);
        ts
    };
    let since = (first_ts + chrono::Duration::milliseconds(1)).to_rfc3339();
    let _report = pg
        .verify_audit_trail(Some(&since), None)
        .await
        .expect("verify_audit_trail with floor > 0");
    if let Some(ev_id) = inserted_ev_id {
        let _ = sqlx::query("DELETE FROM signed_events WHERE id = $1")
            .bind(&ev_id)
            .execute(&pool)
            .await;
    }

    let _ = sqlx::query("DELETE FROM memories WHERE id = $1")
        .bind(&mem_id)
        .execute(&pool)
        .await;
}

/// #10764 pure-`tests/` coverage backfill for `store/postgres.rs`
/// `pg_refuse_unapproved_destination_store` (`L22194-22208`, `L22214-22225`,
/// `L22264-22305`): exercises `Registered`, `Owner`, and `Approve` refusal
/// arms during approved cross-namespace `promote` replay.
#[tokio::test]
async fn pg_promote_destination_refused_cov1100() {
    use ai_memory::config::{
        PermissionsMode, active_permissions_mode, set_active_permissions_mode,
    };
    use ai_memory::models::{GovernedAction, Memory, Tier};
    use ai_memory::store::CallerContext;

    struct PermGuard(PermissionsMode);
    impl Drop for PermGuard {
        fn drop(&mut self) {
            set_active_permissions_mode(self.0);
        }
    }

    let _g = FED_ENV_LOCK.lock().await;
    let _env_lock = crate::common::MultiEnvVarGuard::apply(&[]);
    let _perm_guard = PermGuard(active_permissions_mode());
    set_active_permissions_mode(PermissionsMode::Enforce);
    let Some(url) = pg_url() else {
        eprintln!("SKIP pg_promote_destination_refused_cov1100: env unset");
        return;
    };
    let pg = PostgresStore::connect(&url).await.expect("connect pg");
    let owner = uniq("ai:cov1100-owner");
    let requester = uniq("ai:cov1100-unreg");
    let approver = uniq("human:cov1100-approver");
    let admin = CallerContext::for_admin(&owner);
    let approver_ctx = CallerContext::for_admin(&approver);
    let src_ns = uniq("cov1100-dst") + "/child";
    let base_ns = src_ns.split('/').next().unwrap().to_string();

    let now = chrono::Utc::now().to_rfc3339();
    for (agent_id, agent_type) in [
        (owner.as_str(), "ai:generic"),
        (approver.as_str(), "human:operator"),
    ] {
        pg.register_agent(
            &admin,
            &ai_memory::models::AgentRegistration {
                agent_id: agent_id.to_string(),
                agent_type: agent_type.to_string(),
                capabilities: Vec::new(),
                registered_at: now.clone(),
                last_seen_at: now.clone(),
            },
        )
        .await
        .expect("register principal");
    }
    let src = Memory {
        id: uniq("cov1100-src-prom"),
        tier: Tier::Long,
        namespace: src_ns.clone(),
        title: "promote source".to_string(),
        content: "content".to_string(),
        created_at: now.clone(),
        updated_at: now.clone(),
        metadata: json!({ "agent_id": requester }),
        ..Memory::default()
    };
    let src_id = pg.store(&admin, &src).await.expect("store src");

    for write_level in ["registered", "owner", "approve"] {
        let std_mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            namespace: format!("_standards/{base_ns}"),
            title: format!("std-{write_level}-{}", uuid::Uuid::new_v4().simple()),
            content: "governance standard".to_string(),
            tier: Tier::Long,
            created_at: now.clone(),
            updated_at: now.clone(),
            metadata: json!({
                "agent_id": owner,
                "governance": { "write": write_level, "promote": "any", "delete": "any" }
            }),
            ..Memory::default()
        };
        let std_id = pg.store(&admin, &std_mem).await.expect("store std");
        pg.set_namespace_standard(&admin, &base_ns, &std_id, None)
            .await
            .expect("bind std");

        let payload = json!({ "to_namespace": base_ns });
        let pid = pg
            .queue_pending_action(
                &admin,
                GovernedAction::Promote.into(),
                &src_ns,
                Some(&src_id),
                &requester,
                &payload,
            )
            .await
            .expect("queue promote");
        let out = pg
            .approve_with_approver_type(&approver_ctx, &pid, &approver)
            .await
            .expect("approve promote");
        assert!(
            matches!(out, ai_memory::store::ApproveOutcome::Approved),
            "write_level={write_level}: expected Approved, got {out:?}"
        );
        let err = pg
            .execute_pending_action(&approver_ctx, &pid)
            .await
            .expect_err("destination write must refuse");
        let msg = err.to_string();
        assert!(
            matches!(err, ai_memory::store::StoreError::InvalidInput { .. })
                && (msg.contains("destination write") || msg.contains("requires approval")),
            "write_level={write_level}: expected destination refusal, got {err:?}"
        );
    }
}
