// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10037 / #10039 / #10026 — standalone integration test binary for the pull
//! path (`GET /api/v1/sync/since`), fresh-process posture check #23, and
//! capabilities M1 privacy gate.
//!
//! Lives in its own integration test binary (not mounted inside
//! `tests/federation_outbound_scope_9996.rs` or `--lib`) so every test in this
//! process serialises env mutations through [`SERVE_ENV_LOCK`] with an RAII
//! [`ServeEnvGuard`] that restores all prior env values on drop (never leaking
//! env across panics or resetting `AI_MEMORY_KEY_DIR` to host `$HOME`), and
//! every Postgres cell runs against its own per-cell [`pg_barrier::ScratchDb`]
//! (#10026 M2 / M3).

// consolidated: promoted inner attribute to parent module

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tokio::sync::{Mutex, MutexGuard, RwLock};
use tower::ServiceExt as _;

use ai_memory::config::{AppConfig, FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::federation::FederationConfig;
use ai_memory::federation::outbound_scope::{OUTBOUND_SCOPE_ENV, boot_scope_rows, filtered_series};
use ai_memory::federation::outbound_scope_serve::SCOPE_STATUS_OUTBOUND_DENY;
use ai_memory::federation::peer_attestation::{
    PEER_ATTESTATION_ENV, PEER_ID_HEADER, SYNC_TRUST_PEER_ENV,
};
use ai_memory::federation::signing::{
    NONCE_HEADER, REQUIRE_NONCE_ENV, REQUIRE_SIG_ENV, SIGNATURE_HEADER,
    sign_body_with_nonce_header, sign_get_request,
};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::identity::keypair as kp_mod;
use ai_memory::models::{Memory, Tier};
use ai_memory::store::{CallerContext, MemoryStore};

//
#[allow(unused_imports)]
use crate::key_dir_sandbox;
#[cfg(feature = "sal-postgres")]
//
#[allow(unused_imports)]
use crate::pg_barrier;

static SERVE_ENV_LOCK: Mutex<()> = Mutex::const_new(());

const KEY_DIR_ENV: &str = "AI_MEMORY_KEY_DIR";
const REQUIRE_ENROLLMENT_ENV: &str = "AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT";
const ALLOW_UNENROLLED_ENV: &str = "AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS";
const SYNC_SINCE_PATH: &str = "/api/v1/sync/since";
/// The pulling peer's push-lane URL (the outbound scope key).
const PEER_URL: &str = "https://peer-b.serve-10037.invalid:9077";
/// The pulling peer's agent id (its enrolled key and `peer_ids` entry).
const PEER_AGENT: &str = "ai:peer-b-serve-10037";
const OTHER_AGENT: &str = "ai:peer-c-serve-10037";
const SEED_AGENT: &str = "ai:seed-serve-10037";
const SCOPE_STATUS_SCOPED: &str = "scoped";
const SCOPE_STATUS_LEGACY: &str = "legacy_bypass";
const UNVERIFIABLE_PREFIX: &str =
    "the daemon outbound scope is not provable from a fresh process (live check #10059)";
#[cfg(feature = "sal-postgres")]
const PG_SCRATCH_PREFIX: &str = "ai_memory_9996srv";

/// Off-`$HOME` temporary directory root for this test binary (#3355 / #3859):
/// honours `$TMPDIR` when outside `$HOME`, otherwise falls back to an off-`$HOME`
/// temp root so `AI_MEMORY_KEY_DIR` never resolves under `$HOME` on hosted runners
/// where `CARGO_MANIFEST_DIR` lives under `/home/runner/work/...`.
fn scratch_base() -> PathBuf {
    ai_memory::identity::test_key_dir::isolated_temp_root()
}

fn scratch_tempdir() -> tempfile::TempDir {
    tempfile::tempdir_in(scratch_base()).expect("tempdir in scratch base")
}

/// RAII env guard holding [`SERVE_ENV_LOCK`]. Saves every env variable touched
/// during a test and restores its previous value on drop (even on panic). If
/// `AI_MEMORY_KEY_DIR` was unset before the test, restores the pinned
/// `key_dir_sandbox::pin()` path so subsequent lookups never fall back to host
/// `$HOME` (#10026 M2).
struct ServeEnvGuard {
    _lock: MutexGuard<'static, ()>,
    prev: Vec<(&'static str, Option<OsString>)>,
}

impl ServeEnvGuard {
    async fn acquire() -> Self {
        let lock = SERVE_ENV_LOCK.lock().await;
        let _ = key_dir_sandbox::pin();
        Self {
            _lock: lock,
            prev: Vec::new(),
        }
    }

    fn save(&mut self, key: &'static str) {
        if !self.prev.iter().any(|(k, _)| *k == key) {
            self.prev.push((key, std::env::var_os(key)));
        }
    }

    fn set(&mut self, key: &'static str, value: impl AsRef<std::ffi::OsStr>) {
        self.save(key);
        // SAFETY: every test in this standalone binary acquires `SERVE_ENV_LOCK`
        // before mutating or reading process env.
        unsafe { std::env::set_var(key, value) };
    }

    fn remove(&mut self, key: &'static str) {
        self.save(key);
        // SAFETY: every test in this standalone binary acquires `SERVE_ENV_LOCK`
        // before mutating or reading process env.
        unsafe { std::env::remove_var(key) };
    }
}

impl Drop for ServeEnvGuard {
    fn drop(&mut self) {
        let pinned_key_dir = key_dir_sandbox::pin();
        for (key, prev) in self.prev.drain(..).rev() {
            // SAFETY: `self._lock` is still held until after `Drop::drop` finishes.
            unsafe {
                match prev {
                    Some(v) => std::env::set_var(key, v),
                    None if key == KEY_DIR_ENV => std::env::set_var(key, pinned_key_dir),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}

/// One storage backend under test.
enum Backend {
    Sqlite,
    #[cfg(feature = "sal-postgres")]
    Postgres(String),
}

struct Host {
    router: axum::Router,
    db: Db,
    store: Arc<dyn MemoryStore>,
    peer: kp_mod::AgentKeypair,
    _db_tmp: Option<tempfile::TempDir>,
    _key_tmp: tempfile::TempDir,
    #[cfg(feature = "sal-postgres")]
    _pg_scratch: Option<pg_barrier::ScratchDb>,
}

fn app_state(db: Db, store: Arc<dyn MemoryStore>, backend: StorageBackend) -> AppState {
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
        storage_backend: backend,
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
    }
}

#[cfg_attr(
    not(feature = "sal-postgres"),
    allow(
        clippy::unused_async,
        reason = "only the sal-postgres arm awaits (ScratchDb::create + PostgresStore::connect)"
    )
)]
async fn host(backend: &Backend, env: &mut ServeEnvGuard, peer_agent: &str) -> Host {
    let key_tmp = scratch_tempdir();
    let key_dir = key_tmp.path().join("keys");
    key_dir_sandbox::mkdir_0700(&key_dir);
    env.set(KEY_DIR_ENV, &key_dir);
    let peer = kp_mod::generate(peer_agent).expect("generate peer keypair");
    let public_only = kp_mod::AgentKeypair {
        agent_id: peer.agent_id.clone(),
        public: peer.public,
        private: None,
    };
    kp_mod::save_public_only(&public_only, &key_dir).expect("enrol the peer key");

    #[cfg(feature = "sal-postgres")]
    let mut pg_scratch: Option<pg_barrier::ScratchDb> = None;

    let (db, store, kind, db_tmp): (Db, Arc<dyn MemoryStore>, StorageBackend, _) = match backend {
        Backend::Sqlite => {
            let db_tmp = scratch_tempdir();
            let path = db_tmp.path().join("serve.db");
            let conn = ai_memory::db::open(&path).expect("db::open");
            let store: Arc<dyn MemoryStore> = Arc::new(
                ai_memory::store::sqlite::SqliteStore::open(&path).expect("open SqliteStore"),
            );
            let db: Db = Arc::new(Mutex::new((conn, path, ResolvedTtl::default(), true)));
            (db, store, StorageBackend::Sqlite, Some(db_tmp))
        }
        #[cfg(feature = "sal-postgres")]
        Backend::Postgres(url) => {
            let scratch = pg_barrier::ScratchDb::create(url, PG_SCRATCH_PREFIX)
                .await
                .expect("AI_MEMORY_TEST_POSTGRES_URL is set, so ScratchDb must be created");
            let conn =
                ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch sqlite");
            let db: Db = Arc::new(Mutex::new((
                conn,
                PathBuf::from(":memory:"),
                ResolvedTtl::default(),
                true,
            )));
            let store: Arc<dyn MemoryStore> = Arc::new(
                ai_memory::store::postgres::PostgresStore::connect(&scratch.url())
                    .await
                    .expect("ScratchDb must connect"),
            );
            pg_scratch = Some(scratch);
            (db, store, StorageBackend::Postgres, None)
        }
    };
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    let router = ai_memory::build_router(api_key_state, app_state(db.clone(), store.clone(), kind));
    Host {
        router,
        db,
        store,
        peer,
        _db_tmp: db_tmp,
        _key_tmp: key_tmp,
        #[cfg(feature = "sal-postgres")]
        _pg_scratch: pg_scratch,
    }
}

/// The posture of one row of the table.
#[derive(Clone, Copy, Debug)]
enum Posture {
    /// Attested for `public/*`; outbound scope names only the alpha
    /// namespace and maps the signing peer (the reviewer's probe).
    WideAttestationNarrowOutbound,
    /// The mirror row: the outbound scope names `public/*`, the attestation
    /// only the alpha namespace. The attestation half still filters.
    WideOutboundNarrowAttestation,
    /// No attestation, `AI_MEMORY_FED_SYNC_TRUST_PEER=1`; the same narrow
    /// outbound scope.
    TrustBypassNarrowOutbound,
    /// Attested for `public/*`; the outbound entry maps another peer id.
    UnmappedIdentity,
    /// Attested for `public/*`; no outbound scope configured at all.
    OutboundUnset,
    /// Signatures off: the `X-Peer-Id` header names the mapped peer, but
    /// nothing proves it.
    UnsignedHeaderSpoof,
}

struct Window {
    since: String,
    alpha_ns: String,
    beta_ns: String,
    alpha_id: String,
    beta_id: String,
}

fn row(id: &str, ns: &str, at: &str) -> Memory {
    Memory {
        id: id.to_string(),
        namespace: ns.to_string(),
        title: format!("serve-10037 {id}"),
        content: "pull-path outbound scope row".to_string(),
        created_at: at.to_string(),
        updated_at: at.to_string(),
        // #8261 — private-row visibility is non-bypassable; outbound-scope
        // fixture rows use explicit `scope=shared` so the outbound namespace
        // gate is what decides projection.
        metadata: json!({"scope": "shared", "federation_share": true, "agent_id": SEED_AGENT}),
        ..Default::default()
    }
}

async fn seed_window(store: &Arc<dyn MemoryStore>) -> Window {
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let now = chrono::Utc::now();
    let since =
        (now - chrono::Duration::seconds(5)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let at = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let w = Window {
        since,
        alpha_ns: format!("public/alpha-{tag}"),
        beta_ns: format!("public/beta-{tag}"),
        alpha_id: format!("alpha-{tag}"),
        beta_id: format!("beta-{tag}"),
    };
    let mut ctx = CallerContext::for_agent(SEED_AGENT);
    ctx.bypass_visibility = true;
    for m in [
        row(&w.alpha_id, &w.alpha_ns, &at),
        row(&w.beta_id, &w.beta_ns, &at),
    ] {
        store.store(&ctx, &m).await.expect("seed a window row");
    }
    w
}

fn outbound_config(alpha_ns: &str, peer_id: &str) -> String {
    format!(r#"{{"{PEER_URL}":{{"allowed_namespaces":["{alpha_ns}"],"peer_ids":["{peer_id}"]}}}}"#)
}

fn apply(env: &mut ServeEnvGuard, posture: Posture, w: &Window) {
    let attested = format!(r#"{{"{PEER_AGENT}":{{"allowed_namespaces":["public/*"]}}}}"#);
    env.set(REQUIRE_ENROLLMENT_ENV, "1");
    env.set(REQUIRE_SIG_ENV, "1");
    env.set(REQUIRE_NONCE_ENV, "1");
    env.remove(SYNC_TRUST_PEER_ENV);
    env.set(PEER_ATTESTATION_ENV, &attested);
    env.set(OUTBOUND_SCOPE_ENV, outbound_config(&w.alpha_ns, PEER_AGENT));
    match posture {
        Posture::WideAttestationNarrowOutbound => {}
        Posture::WideOutboundNarrowAttestation => {
            env.set(
                PEER_ATTESTATION_ENV,
                format!(
                    r#"{{"{PEER_AGENT}":{{"allowed_namespaces":["{}"]}}}}"#,
                    w.alpha_ns
                ),
            );
            env.set(OUTBOUND_SCOPE_ENV, outbound_config("public/*", PEER_AGENT));
        }
        Posture::TrustBypassNarrowOutbound => {
            env.remove(PEER_ATTESTATION_ENV);
            env.set(SYNC_TRUST_PEER_ENV, "1");
        }
        Posture::UnmappedIdentity => {
            env.set(
                OUTBOUND_SCOPE_ENV,
                outbound_config(&w.alpha_ns, OTHER_AGENT),
            );
        }
        Posture::OutboundUnset => env.remove(OUTBOUND_SCOPE_ENV),
        Posture::UnsignedHeaderSpoof => {
            env.set(REQUIRE_SIG_ENV, "0");
            env.set(REQUIRE_ENROLLMENT_ENV, "0");
        }
    }
}

/// One pull as the peer: signed unless the posture is the spoof row.
async fn pull(h: &Host, posture: Posture, since: &str) -> (StatusCode, Value) {
    let query = format!("limit=50&since={since}");
    let mut req = Request::builder()
        .method("GET")
        .uri(format!("{SYNC_SINCE_PATH}?{query}"))
        .header(PEER_ID_HEADER, PEER_AGENT);
    if !matches!(posture, Posture::UnsignedHeaderSpoof) {
        let mut canonical = Vec::new();
        canonical.extend_from_slice(b"GET\n");
        canonical.extend_from_slice(SYNC_SINCE_PATH.as_bytes());
        canonical.push(b'\n');
        canonical.extend_from_slice(query.as_bytes());
        let nonce = uuid::Uuid::new_v4().to_string();
        let key = h
            .peer
            .private
            .as_ref()
            .expect("the peer has its private key");
        req = req
            .header(
                SIGNATURE_HEADER,
                sign_body_with_nonce_header(key, &canonical, &nonce),
            )
            .header(NONCE_HEADER, nonce);
    }
    let resp = h
        .router
        .clone()
        .oneshot(req.body(Body::empty()).expect("request"))
        .await
        .expect("router");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn ids(body: &Value) -> Vec<String> {
    body["memories"].as_array().map_or_default(|a| {
        a.iter()
            .filter_map(|m| m["id"].as_str().map(str::to_string))
            .collect()
    })
}

/// What one posture must serve: the alpha row only, or nothing.
async fn cell(backend: Backend, posture: Posture) {
    let mut env = ServeEnvGuard::acquire().await;
    let h = host(&backend, &mut env, PEER_AGENT).await;
    let w = seed_window(&h.store).await;
    apply(&mut env, posture, &w);
    let (status, body) = pull(&h, posture, &w.since).await;
    drop(env);
    assert_eq!(status, StatusCode::OK, "{posture:?}: body={body}");
    let served = ids(&body);
    assert!(
        !served.contains(&w.beta_id),
        "{posture:?}: zero out-of-scope rows; served {served:?}"
    );
    match posture {
        Posture::WideAttestationNarrowOutbound
        | Posture::WideOutboundNarrowAttestation
        | Posture::TrustBypassNarrowOutbound => {
            assert_eq!(
                served,
                vec![w.alpha_id.clone()],
                "{posture:?}: the in-scope rows exactly"
            );
            assert_eq!(body["count"], 1, "{posture:?}");
            let status_word = if matches!(posture, Posture::TrustBypassNarrowOutbound) {
                SCOPE_STATUS_LEGACY
            } else {
                SCOPE_STATUS_SCOPED
            };
            assert_eq!(body["scope_status"], status_word, "{posture:?}");
        }
        Posture::UnmappedIdentity | Posture::OutboundUnset | Posture::UnsignedHeaderSpoof => {
            assert_eq!(
                served,
                Vec::<String>::new(),
                "{posture:?}: nothing is served"
            );
            assert_eq!(body["count"], 0, "{posture:?}");
            assert_eq!(
                body["scope_status"], SCOPE_STATUS_OUTBOUND_DENY,
                "{posture:?}"
            );
            assert_eq!(
                body["next_since"],
                Value::Null,
                "{posture:?}: no cursor leaks"
            );
        }
    }
}

/// #10039: the pull path counts each row it leaves out under the SAME
/// stable peer id the push lanes use for that peer.
async fn metric_cell(backend: Backend) {
    let mut env = ServeEnvGuard::acquire().await;
    let h = host(&backend, &mut env, PEER_AGENT).await;
    let w = seed_window(&h.store).await;
    let push_lane_id = FederationConfig::build(
        1,
        &[PEER_URL.to_string()],
        Duration::from_secs(1),
        None,
        None,
        None,
        SEED_AGENT.to_string(),
        None,
    )
    .expect("build the push-lane config")
    .expect("one peer configured")
    .peers[0]
        .id
        .clone();
    apply(&mut env, Posture::WideAttestationNarrowOutbound, &w);
    let (status, body) = pull(&h, Posture::WideAttestationNarrowOutbound, &w.since).await;
    drop(env);
    assert_eq!(status, StatusCode::OK, "body={body}");
    let series: Vec<_> = filtered_series()
        .into_iter()
        .filter(|s| s.namespace == w.beta_ns)
        .collect();
    assert_eq!(
        series.len(),
        1,
        "one series for the left-out namespace: {series:?}"
    );
    assert_eq!(
        series[0].peer_id, push_lane_id,
        "the push lane's peer id labels the pull series"
    );
    assert_eq!(series[0].count, 1);
}

#[tokio::test]
async fn sync_since_narrow_outbound_wide_attestation_serves_only_in_scope_sqlite_10037() {
    cell(Backend::Sqlite, Posture::WideAttestationNarrowOutbound).await;
}

#[tokio::test]
async fn sync_since_wide_outbound_narrow_attestation_serves_only_attested_sqlite_10037() {
    cell(Backend::Sqlite, Posture::WideOutboundNarrowAttestation).await;
}

#[tokio::test]
async fn sync_since_trust_bypass_never_widens_the_outbound_scope_sqlite_10037() {
    cell(Backend::Sqlite, Posture::TrustBypassNarrowOutbound).await;
}

#[tokio::test]
async fn sync_since_unmapped_identity_is_denied_sqlite_10037() {
    cell(Backend::Sqlite, Posture::UnmappedIdentity).await;
}

#[tokio::test]
async fn sync_since_unset_outbound_scope_is_denied_sqlite_10037() {
    cell(Backend::Sqlite, Posture::OutboundUnset).await;
}

#[tokio::test]
async fn sync_since_unsigned_peer_header_selects_no_scope_sqlite_10037() {
    cell(Backend::Sqlite, Posture::UnsignedHeaderSpoof).await;
}

#[tokio::test]
async fn sync_since_filtered_series_uses_the_push_lane_peer_id_sqlite_10039() {
    metric_cell(Backend::Sqlite).await;
}

#[cfg(feature = "sal-postgres")]
fn pg_backend() -> Option<Backend> {
    match std::env::var("AI_MEMORY_TEST_POSTGRES_URL") {
        Ok(url) if !url.is_empty() => Some(Backend::Postgres(url)),
        _ => {
            eprintln!("test skipped: AI_MEMORY_TEST_POSTGRES_URL not set");
            None
        }
    }
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn sync_since_narrow_outbound_wide_attestation_serves_only_in_scope_postgres_9996() {
    let Some(b) = pg_backend() else { return };
    cell(b, Posture::WideAttestationNarrowOutbound).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn sync_since_wide_outbound_narrow_attestation_serves_only_attested_postgres_9996() {
    let Some(b) = pg_backend() else { return };
    cell(b, Posture::WideOutboundNarrowAttestation).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn sync_since_trust_bypass_never_widens_the_outbound_scope_postgres_9996() {
    let Some(b) = pg_backend() else { return };
    cell(b, Posture::TrustBypassNarrowOutbound).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn sync_since_unmapped_identity_is_denied_postgres_9996() {
    let Some(b) = pg_backend() else { return };
    cell(b, Posture::UnmappedIdentity).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn sync_since_unset_outbound_scope_is_denied_postgres_9996() {
    let Some(b) = pg_backend() else { return };
    cell(b, Posture::OutboundUnset).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn sync_since_unsigned_peer_header_selects_no_scope_postgres_9996() {
    let Some(b) = pg_backend() else { return };
    cell(b, Posture::UnsignedHeaderSpoof).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn sync_since_filtered_series_uses_the_push_lane_peer_id_postgres_9996() {
    let Some(b) = pg_backend() else { return };
    metric_cell(b).await;
}

// ---------------------------------------------------------------------------
// #10026 M2 — moved out of `src/handlers/tests.rs` so `--lib` never mutates
// process env for signed scoped pulls (`check-test-env-lock.sh` arm d).
// ---------------------------------------------------------------------------

fn signed_all_scope_get(h: &Host, path_and_query: &str) -> axum::http::request::Builder {
    let (path, query) = path_and_query
        .split_once('?')
        .unwrap_or((path_and_query, ""));
    let signing_key = h
        .peer
        .private
        .as_ref()
        .expect("the puller holds its private key");
    let (sig, nonce) = sign_get_request(signing_key, "GET", path, query);
    Request::builder()
        .uri(path_and_query)
        .header(PEER_ID_HEADER, &h.peer.agent_id)
        .header(SIGNATURE_HEADER, sig)
        .header(NONCE_HEADER, nonce)
}

async fn scoped_all_host(peer_id: &str) -> (ServeEnvGuard, Host) {
    let mut env = ServeEnvGuard::acquire().await;
    let h = host(&Backend::Sqlite, &mut env, peer_id).await;
    env.set(ALLOW_UNENROLLED_ENV, "1");
    env.set(REQUIRE_SIG_ENV, "1");
    env.set(REQUIRE_NONCE_ENV, "1");
    env.set(SYNC_TRUST_PEER_ENV, "1");
    env.remove(PEER_ATTESTATION_ENV);
    let scope = json!({
        PEER_URL: { "allowed_namespaces": ["**"], "peer_ids": [peer_id] }
    })
    .to_string();
    env.set(OUTBOUND_SCOPE_ENV, scope);
    (env, h)
}

#[tokio::test]
async fn http_sync_since_streams_new_memories_only() {
    let (_env, h) = scoped_all_host("lib-puller-streams").await;
    let old_ts = "2020-01-01T00:00:00+00:00";
    let new_ts = chrono::Utc::now().to_rfc3339();
    {
        let lock = h.db.lock().await;
        for (title, ts) in [("old-mem", old_ts), ("new-mem", new_ts.as_str())] {
            let mem = Memory {
                id: uuid::Uuid::new_v4().to_string(),
                tier: Tier::Long,
                namespace: "since-test".into(),
                title: title.into(),
                content: "body".into(),
                priority: 5,
                confidence: 1.0,
                source: "api".into(),
                created_at: ts.to_string(),
                updated_at: ts.to_string(),
                metadata: json!({"scope": "shared"}),
                ..Memory::default()
            };
            ai_memory::db::insert(&lock.0, &mem).expect("insert");
        }
    }
    let resp = h
        .router
        .clone()
        .oneshot(
            signed_all_scope_get(&h, "/api/v1/sync/since?since=2020-06-01T00:00:00%2B00:00")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .expect("body");
    let v: Value = serde_json::from_slice(&bytes).expect("json");
    let titles: Vec<String> = v["memories"]
        .as_array()
        .expect("memories array")
        .iter()
        .filter_map(|m| m["title"].as_str().map(str::to_string))
        .collect();
    assert_eq!(titles, vec!["new-mem".to_string()]);
}

#[tokio::test]
async fn http_sync_since_includes_s39_diagnostic_fields() {
    let (_env, h) = scoped_all_host("lib-puller-s39").await;
    let mid_ts = "2024-06-01T00:00:00+00:00";
    let newer_ts = "2025-06-01T00:00:00+00:00";
    let newest_ts = "2026-01-01T00:00:00+00:00";
    {
        let lock = h.db.lock().await;
        for (title, ts) in [("mid", mid_ts), ("newer", newer_ts), ("newest", newest_ts)] {
            let mem = Memory {
                id: uuid::Uuid::new_v4().to_string(),
                tier: Tier::Long,
                namespace: "s39-diag".into(),
                title: title.into(),
                content: "c".into(),
                priority: 5,
                confidence: 1.0,
                source: "api".into(),
                created_at: ts.to_string(),
                updated_at: ts.to_string(),
                metadata: json!({"scope": "shared"}),
                ..Memory::default()
            };
            ai_memory::db::insert(&lock.0, &mem).expect("insert");
        }
    }
    let since = "2024-01-01T00:00:00%2B00:00";
    let resp = h
        .router
        .clone()
        .oneshot(
            signed_all_scope_get(&h, &format!("/api/v1/sync/since?since={since}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .expect("body");
    let v: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(v["count"], 3);
    assert_eq!(v["updated_since"], "2024-01-01T00:00:00+00:00");
    assert_eq!(v["earliest_updated_at"], mid_ts);
    assert_eq!(v["latest_updated_at"], newest_ts);

    let resp = h
        .router
        .clone()
        .oneshot(
            signed_all_scope_get(&h, "/api/v1/sync/since?since=2099-01-01T00:00:00%2B00:00")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router");
    let bytes = axum::body::to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .expect("body");
    let v: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(v["count"], 0);
    assert!(v["earliest_updated_at"].is_null());
    assert!(v["latest_updated_at"].is_null());
    assert_eq!(v["updated_since"], "2099-01-01T00:00:00+00:00");
}

#[tokio::test]
async fn http_sync_since_empty_db_returns_zero_count() {
    let (_env, h) = scoped_all_host("lib-puller-empty-db").await;
    let resp = h
        .router
        .clone()
        .oneshot(
            signed_all_scope_get(&h, "/api/v1/sync/since?since=2000-01-01T00:00:00Z&limit=10")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .expect("body");
    let v: Value = serde_json::from_slice(&bytes).expect("json");
    assert_ne!(
        v["scope_status"], SCOPE_STATUS_OUTBOUND_DENY,
        "a signed, scoped puller reaches the store read: {v}"
    );
    assert_eq!(v["count"], 0);
    assert!(v["earliest_updated_at"].is_null());
    assert!(v["latest_updated_at"].is_null());
}

#[tokio::test]
async fn http_sync_since_clamps_oversized_limit() {
    let (_env, h) = scoped_all_host("lib-puller-clamp").await;
    let resp = h
        .router
        .clone()
        .oneshot(
            signed_all_scope_get(&h, "/api/v1/sync/since?limit=999999")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .expect("body");
    let v: Value = serde_json::from_slice(&bytes).expect("json");
    assert_ne!(
        v["scope_status"], SCOPE_STATUS_OUTBOUND_DENY,
        "a signed, scoped puller reaches the served page: {v}"
    );
    assert!(v["limit"].as_u64().expect("limit u64") <= 10_000);
}

#[tokio::test]
async fn http_sync_since_empty_since_string_treated_as_full_snapshot() {
    let (_env, h) = scoped_all_host("lib-puller-snapshot").await;
    {
        let lock = h.db.lock().await;
        let now = chrono::Utc::now().to_rfc3339();
        let mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            title: "sync-empty".into(),
            content: "row".into(),
            created_at: now.clone(),
            updated_at: now,
            metadata: json!({"scope": "shared"}),
            ..Memory::default()
        };
        ai_memory::db::insert(&lock.0, &mem).expect("insert");
    }
    let resp = h
        .router
        .clone()
        .oneshot(
            signed_all_scope_get(&h, "/api/v1/sync/since?since=")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .expect("body");
    let v: Value = serde_json::from_slice(&bytes).expect("json");
    assert_ne!(
        v["scope_status"], SCOPE_STATUS_OUTBOUND_DENY,
        "a signed, scoped puller reaches the snapshot path: {v}"
    );
}

#[tokio::test]
async fn http_sync_since_records_peer_via_observe() {
    let (_env, h) = scoped_all_host("peer-x").await;
    {
        let lock = h.db.lock().await;
        let now = chrono::Utc::now().to_rfc3339();
        let mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            title: "sync-peer".into(),
            content: "row".into(),
            created_at: now.clone(),
            updated_at: now,
            metadata: json!({"scope": "shared"}),
            ..Memory::default()
        };
        ai_memory::db::insert(&lock.0, &mem).expect("insert");
    }
    let resp = h
        .router
        .clone()
        .oneshot(
            signed_all_scope_get(&h, "/api/v1/sync/since?peer=peer-x")
                .header("x-agent-id", "peer-x")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router");
    assert_eq!(resp.status(), StatusCode::OK);
    let lock = h.db.lock().await;
    let clock = ai_memory::storage::sync_state_load(&lock.0, "peer-x").expect("load clock");
    assert!(
        clock.entries.contains_key("peer-x"),
        "the pull recorded the peer: {clock:?}"
    );
}

/// #10026 M2 — moved out of `src/enterprise_federation_posture/outbound_scope.rs`
/// so `--lib` never mutates `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE` (`check-test-env-lock.sh`
/// arm d): a process that recorded no boot rows fails check #23 with UNVERIFIABLE
/// even when the env var carries a narrowed scope.
#[tokio::test]
async fn fresh_process_with_narrowed_env_fails_unverifiable_9996() {
    let mut env = ServeEnvGuard::acquire().await;
    env.set(
        OUTBOUND_SCOPE_ENV,
        format!(r#"{{"{PEER_URL}":{{"allowed_namespaces":["ops"]}}}}"#),
    );
    assert!(
        boot_scope_rows().is_none(),
        "test process has no recorded daemon boot rows"
    );
    let checks = ai_memory::daemon_runtime::enterprise_posture::evaluate(&AppConfig::default());
    let row = checks
        .iter()
        .find(|c| c.control == "federation outbound scope")
        .expect("check #23 present");
    assert!(!row.pass, "{row:?}");
    assert!(row.actual.starts_with(UNVERIFIABLE_PREFIX), "{row:?}");
}

/// #10026 M1 — unprivileged `GET /api/v1/capabilities` MUST NOT emit
/// `outbound_scope_filtered` or any raw tenant namespace string even after a
/// real `/api/v1/sync/since` pull filtered an out-of-scope namespace and
/// `enforce_at_boot` populated `peer_posture::boot_report()`.
#[tokio::test]
async fn capabilities_omits_outbound_scope_filtered_namespaces_10026() {
    let mut env = ServeEnvGuard::acquire().await;
    let h = host(&Backend::Sqlite, &mut env, PEER_AGENT).await;
    let w = seed_window(&h.store).await;
    let _ = ai_memory::federation::peer_posture::enforce_at_boot(false, None);

    apply(&mut env, Posture::WideAttestationNarrowOutbound, &w);
    let (pull_status, pull_body) = pull(&h, Posture::WideAttestationNarrowOutbound, &w.since).await;
    assert_eq!(pull_status, StatusCode::OK, "pull body={pull_body}");
    assert!(
        filtered_series().iter().any(|s| s.namespace == w.beta_ns),
        "filtered_series still tracks the dropped namespace for local doctor"
    );

    let resp = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/capabilities")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router");
    drop(env);
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .expect("body");
    let text = String::from_utf8(bytes.to_vec()).expect("utf-8 json");
    let v: Value = serde_json::from_str(&text).expect("json");
    assert!(
        v["federation_security"].is_object(),
        "federation_security present on capabilities: {v}"
    );
    assert!(
        v["federation_security"]
            .get("outbound_scope_filtered")
            .is_none(),
        "unprivileged /api/v1/capabilities must omit outbound_scope_filtered: {v}"
    );
    assert!(
        !text.contains(&w.beta_ns),
        "unprivileged /api/v1/capabilities must not leak tenant namespace `{}`: {text}",
        w.beta_ns
    );
}
