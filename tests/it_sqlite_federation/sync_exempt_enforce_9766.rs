// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9766 (refs #9367, #9341) - behavioural cells for the `/api/v1/sync/*`
//! exemption from the authority chokepoint, against a receiver in Enforce
//! mode with per-agent keys enrolled and no shared key.
//!
//! ## What the exemption is
//! `authority_layer` (`src/handlers/authority.rs`) resolves the caller
//! identity of every non-exempt route. A present `X-Agent-Id` that fails
//! `validate::validate_agent_id` (a reserved internal name such as `system`
//! is one) is refused 400 `VALIDATION_FAILED`. `AUTHORITY_EXEMPT_PREFIXES`
//! holds `/api/v1/sync/`: peer sync authenticates through the cert-peer
//! binding and the `X-Memory-Sig` body signature instead, so the layer must
//! not run on those routes. The gate in `identity_binding` that answers 403
//! `attested_identity_required` is never reached by a sync handler.
//!
//! ## Why a rewriting recorder
//! The real outbound clients always send a valid `X-Agent-Id` (their own
//! id), so a receiver without the exemption would still answer them. To make
//! the exemption observable, the receiver router is wrapped in one outermost
//! test middleware that (a) replaces `X-Agent-Id` with the reserved value
//! [`RESERVED_AGENT_ID`] on `/api/v1/sync/*` requests only and (b) records
//! the exact status and body the production router answered. The production
//! router (`build_router`) and the production clients are otherwise
//! untouched. With the exemption removed the layer refuses the rewritten
//! header 400 with the layer's body and every sync cell goes red (`/sync/since`
//! answers 200 only when exempt; `/sync/push` validates the header itself, so
//! its handler-shaped 400 body, without `code`, is what proves the layer was
//! skipped); the control cell proves the same header IS refused by the layer
//! on a non-exempt route, so the sync cells cannot pass vacuously.
//!
//! ## Backend
//! The authority layer runs before any handler and never touches the store,
//! so the property under test is the same on sqlite and postgres; the cells
//! use the sqlite default. A postgres cell would exercise the sync handlers,
//! not the exemption.

use std::collections::HashMap;
use std::ffi::OsString;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use ai_memory::config::{FeatureTier, HttpIdentityMode, ResolvedScoring, ResolvedTtl};
use ai_memory::federation::signing::{REQUIRE_NONCE_ENV, REQUIRE_SIG_ENV};
use ai_memory::federation::{FederationConfig, PeerEndpoint, sync};
use ai_memory::handlers::identity_binding::{EnrolledAgentKeys, api_key_sha256_hex};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::identity::keypair as kp_mod;
use ai_memory::models::{Memory, Tier};
use ai_memory::replication::QuorumPolicy;

/// The receiver's key directory env var (read by the signature gate).
const KEY_DIR_ENV: &str = "AI_MEMORY_KEY_DIR";
/// A name `validate_agent_id` refuses as reserved for internal use.
const RESERVED_AGENT_ID: &str = "system";
/// Exact refusal text `validate_agent_id` produces for [`RESERVED_AGENT_ID`].
const RESERVED_REFUSAL: &str =
    "agent_id 'system' is reserved for internal use and cannot be supplied by wire callers";
/// Prefix the authority layer (and handler-level `validate_agent_id`) puts on its refusal.
const LAYER_REFUSAL_PREFIX: &str = "invalid agent_id: ";
/// Exempt route family under test.
const SYNC_PATH_PREFIX: &str = "/api/v1/sync/";
/// Non-exempt control route.
const CONTROL_PATH: &str = "/api/v1/memories";
/// The sender (and enrolled peer) id of the cells.
const PEER_ID: &str = "ai:node-9766";
/// Body cap for the recorder.
const BODY_CAP: usize = 4 * 1024 * 1024;
/// The enrolled per-agent api key (never sent by the sync clients).
const ENROLLED_TOKEN: &str = "enrolled-9766-token";
const ENROLLED_AGENT: &str = "enrolled-agent-9766";
/// Shared transport key presented only by the non-exempt control request so
/// `api_key_auth` (#10830 SEC-P1-2) passes it through to `authority_layer`.
const CONTROL_SHARED_KEY: &str = "control-shared-9766-token";

async fn env_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(())).lock().await
}

/// RAII env guard that saves prior values of the mutated federation env vars
/// and restores them on drop (both normal exit and unwind), so a panic never
/// leaks a deleted `TempDir` in `AI_MEMORY_KEY_DIR` or strips an outer sandbox.
struct EnvGuard {
    saved: Vec<(&'static str, Option<OsString>)>,
}

impl EnvGuard {
    fn set(pairs: &[(&'static str, OsString)]) -> Self {
        let mut saved = Vec::with_capacity(pairs.len());
        for (key, value) in pairs {
            saved.push((*key, std::env::var_os(key)));
            // SAFETY: serialized by the async `env_lock()` held for the test's
            // lifetime; `Drop` restores every prior value before releasing.
            unsafe {
                std::env::set_var(key, value);
            }
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, prev) in self.saved.iter().rev() {
            // SAFETY: serialized by the async `env_lock()` held by the caller.
            unsafe {
                match prev {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}

/// One request the receiver answered: path, exact status, parsed body.
#[derive(Clone, Debug)]
struct Row {
    path: String,
    status: StatusCode,
    body: Value,
}

type Rows = Arc<StdMutex<Vec<Row>>>;

#[derive(Clone)]
struct RecorderState {
    rows: Rows,
    rewrite_sync_agent_id: bool,
}

fn rows_for(rows: &Rows, path: &str) -> Vec<Row> {
    rows.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|r| r.path == path)
        .cloned()
        .collect()
}

async fn record_middleware(
    State(state): State<RecorderState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    if state.rewrite_sync_agent_id && path.starts_with(SYNC_PATH_PREFIX) {
        req.headers_mut().insert(
            ai_memory::HEADER_AGENT_ID,
            HeaderValue::from_static(RESERVED_AGENT_ID),
        );
    }
    let resp = next.run(req).await;
    let (parts, body) = resp.into_parts();
    let bytes = axum::body::to_bytes(body, BODY_CAP)
        .await
        .unwrap_or_default();
    state
        .rows
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(Row {
            path,
            status: parts.status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        });
    Response::from_parts(parts, Body::from(bytes))
}

fn enrolled_keys() -> Arc<EnrolledAgentKeys> {
    let mut m = HashMap::new();
    m.insert(
        api_key_sha256_hex(ENROLLED_TOKEN),
        ENROLLED_AGENT.to_string(),
    );
    Arc::new(EnrolledAgentKeys::from_map(m))
}

struct Receiver {
    url: String,
    rows: Rows,
    // Drop `_env` BEFORE `keys` so `AI_MEMORY_KEY_DIR` is restored before the
    // temporary key directory is removed (even on unwind).
    _env: EnvGuard,
    _db: tempfile::NamedTempFile,
    keys: TempDir,
}

impl Receiver {
    fn key_dir(&self) -> &std::path::Path {
        self.keys.path()
    }
}

/// Scratch root under the repository's gitignored run directory (no tmpfs).
fn scratch_root() -> std::path::PathBuf {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join(".local-runs")
        .join("issue-9766-sync-exempt");
    std::fs::create_dir_all(&root).expect("create scratch root");
    root
}

/// Key directory owner-only (0700) outside `$HOME` (#3198, #3355, #3859):
/// the key loader refuses a group- or world-writable directory and rejects
/// key directories under `$HOME` when the `#3355` guard is armed.
fn private_key_dir() -> TempDir {
    use std::os::unix::fs::PermissionsExt;
    let base = ai_memory::identity::test_key_dir::isolated_temp_root();
    let dir = tempfile::tempdir_in(base).expect("receiver key dir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700 key dir");
    dir
}

fn scratch_db() -> tempfile::NamedTempFile {
    tempfile::NamedTempFile::new_in(scratch_root()).expect("scratch db file")
}

fn build_app_state(db_path: &std::path::Path) -> AppState {
    let conn = ai_memory::db::open(db_path).expect("db::open");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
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
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store: Arc::new(
            ai_memory::store::sqlite::SqliteStore::open(db_path).expect("open SqliteStore"),
        ),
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
        enrolled_agent_keys: enrolled_keys(),
        http_identity_mode: HttpIdentityMode::Enforce,
    }
}

/// Production router in Enforce mode: per-agent keys enrolled, NO shared key,
/// the sender's public key enrolled on disk, wrapped in the recorder.
async fn spawn_receiver(
    sender_pub: &kp_mod::AgentKeypair,
    rewrite_sync_agent_id: bool,
) -> Receiver {
    let db_tmp = scratch_db();
    let app_state = build_app_state(db_tmp.path());

    let key_dir = private_key_dir();
    let env_guard = EnvGuard::set(&[
        (KEY_DIR_ENV, key_dir.path().as_os_str().to_os_string()),
        (REQUIRE_SIG_ENV, OsString::from("1")),
        (REQUIRE_NONCE_ENV, OsString::from("0")),
    ]);
    let pub_only = kp_mod::AgentKeypair {
        agent_id: sender_pub.agent_id.clone(),
        public: sender_pub.public,
        private: None,
    };
    kp_mod::save_public_only(&pub_only, key_dir.path()).expect("enrol sender pubkey on receiver");

    let api_key_state = ApiKeyState {
        key: Some(CONTROL_SHARED_KEY.to_string()),
        // #10830 (`SEC-P1-2`): when per-agent keys are enrolled, `api_key_auth`
        // no longer bypasses keyless requests unless mTLS peer auth covers
        // `/api/v1/sync/*`. Mark mTLS enforced so this test exercises the
        // `authority_layer` `/api/v1/sync/*` exemption without weakening SEC-P1-2.
        mtls_enforced: true,
        enrolled_agent_keys: enrolled_keys(),
        identity_mode: HttpIdentityMode::Enforce,
        ..Default::default()
    };
    let rows: Rows = Arc::new(StdMutex::new(Vec::new()));
    let recorder = RecorderState {
        rows: rows.clone(),
        rewrite_sync_agent_id,
    };
    let router: Router = ai_memory::build_router(api_key_state, app_state).layer(
        axum::middleware::from_fn_with_state(recorder, record_middleware),
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind receiver");
    let addr = listener.local_addr().expect("receiver addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.ok();
    });
    Receiver {
        url: format!("http://{addr}"),
        rows,
        _env: env_guard,
        _db: db_tmp,
        keys: key_dir,
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("build reqwest client")
}

fn memory(id: &str, ns: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        title: format!("title-{id}"),
        content: format!("content-{id}"),
        namespace: ns.to_string(),
        tier: Tier::Mid,
        created_at: now.clone(),
        updated_at: now,
        ..Default::default()
    }
}

/// Control: the reserved `X-Agent-Id` IS refused on a non-exempt route of the
/// very same receiver (exact status, code and message), so the sync cells
/// below cannot pass because the header is harmless.
#[tokio::test(flavor = "current_thread")]
async fn control_reserved_agent_id_is_refused_on_non_exempt_route_9766() {
    let _g = env_lock().await;
    let sender = kp_mod::generate(PEER_ID).expect("generate sender keypair");
    let rx = spawn_receiver(&sender, true).await;

    let resp = client()
        .get(format!("{}{CONTROL_PATH}", rx.url))
        .header(ai_memory::HEADER_API_KEY, CONTROL_SHARED_KEY)
        .header(ai_memory::HEADER_AGENT_ID, RESERVED_AGENT_ID)
        .send()
        .await
        .expect("control request");
    let status = resp.status();
    let body: Value = resp.json().await.expect("control body json");
    drop(rx);

    assert_eq!(
        status,
        reqwest::StatusCode::BAD_REQUEST,
        "control body={body}"
    );
    assert_eq!(
        body["code"].as_str(),
        Some(ai_memory::errors::error_codes::VALIDATION_FAILED),
        "control body={body}"
    );
    let want = format!("{LAYER_REFUSAL_PREFIX}{RESERVED_REFUSAL}");
    assert_eq!(
        body["error"].as_str(),
        Some(want.as_str()),
        "control body={body}"
    );
}

/// `/sync/push` validates `X-Agent-Id` itself, so with the rewritten reserved
/// value it answers 400 from the HANDLER. The layer's refusal differs in
/// shape (it carries `code: VALIDATION_FAILED` and the `invalid agent_id:`
/// prefix), so the handler's exact body proves the request got past the
/// chokepoint. Every recorded push must be that answer.
fn assert_push_reached_handler(push: &[Row]) {
    assert!(
        !push.is_empty(),
        "no /sync/push request reached the receiver"
    );
    let want = format!("{LAYER_REFUSAL_PREFIX}{RESERVED_REFUSAL}");
    for row in push {
        assert_eq!(
            row.status,
            StatusCode::BAD_REQUEST,
            "push body={}",
            row.body
        );
        assert_eq!(
            row.body["error"].as_str(),
            Some(want.as_str()),
            "push body={}",
            row.body
        );
        assert!(
            row.body.get("code").is_none(),
            "a layer refusal carries `code`, the handler's does not; push body={}",
            row.body
        );
    }
}

/// Record-only Enforce assertion: without header rewriting, `/sync/push` must
/// succeed with 200 OK and the exact sync-push response body shape (never 403
/// `attested_identity_required` downstream of header validation).
fn assert_push_succeeded(push: &[Row]) {
    assert!(
        !push.is_empty(),
        "no /sync/push request reached the receiver in record-only mode"
    );
    for row in push {
        assert_eq!(row.status, StatusCode::OK, "push body={}", row.body);
        assert_eq!(row.body["dry_run"], false, "push body={}", row.body);
        let applied = row.body["applied"].as_u64().unwrap_or(0);
        let skipped = row.body["skipped"].as_u64().unwrap_or(0);
        assert_eq!(
            applied + skipped,
            1,
            "expected 1 memory processed (applied+skipped); push body={}",
            row.body
        );
        assert_eq!(
            row.body["attestation_rejections"],
            Value::Array(Vec::new()),
            "push body={}",
            row.body
        );
        assert!(
            row.body["receiver_clock"].is_object(),
            "missing receiver_clock in 200 push; body={}",
            row.body
        );
        assert!(
            row.body.get("error").is_none() && row.body.get("code").is_none(),
            "unexpected error fields on 200 push; body={}",
            row.body
        );
    }
}

fn build_federation_config(rx_url: &str, sender: &kp_mod::AgentKeypair) -> FederationConfig {
    FederationConfig {
        policy: QuorumPolicy::new(2, 1, Duration::from_secs(2), Duration::from_secs(30))
            .expect("quorum policy"),
        peers: vec![PeerEndpoint {
            id: "peer-9766".to_string(),
            sync_push_url: format!("{rx_url}{}", ai_memory::handlers::routes::SYNC_PUSH),
            outbound_scope: ai_memory::federation::outbound_scope::PeerOutboundScope::all_explicit(
            ),
        }],
        client: client(),
        sender_agent_id: PEER_ID.to_string(),
        api_key: None,
        signing_key: Some(Arc::new(
            sender.private.clone().expect("sender private key"),
        )),
        dlq_sink: None,
    }
}

/// Cell 1 - federation receive family: the catch-up puller
/// (`catchup_once_for_tests`, `/sync/since`) and the store fan-out pusher
/// (`broadcast_store_quorum`, `/sync/push`) reach the Enforce receiver and
/// get the exact success status and body shape; no 400 `VALIDATION_FAILED`,
/// no 403 `attested_identity_required`.
#[tokio::test(flavor = "current_thread")]
async fn federation_receive_family_sync_routes_are_exempt_9766() {
    let _g = env_lock().await;
    let _ = ai_memory::governance::wire_check::GOVERNANCE_PRE_ACTION.set(Box::new(|_a| Ok(())));
    let sender = kp_mod::generate(PEER_ID).expect("generate sender keypair");

    // Pass 1 (rewritten header): proves authority_layer was skipped.
    let rx = spawn_receiver(&sender, true).await;
    let cfg = build_federation_config(&rx.url, &sender);
    ai_memory::federation::receive::catchup_once_for_tests(&cfg).await;
    let tracker = sync::broadcast_store_quorum(&cfg, &memory("fed-9766-a", "ns-9766-fed"))
        .await
        .expect("store quorum tracker");
    let _ = tracker.finalise(std::time::Instant::now());
    let since = rows_for(&rx.rows, ai_memory::handlers::routes::SYNC_SINCE);
    let push = rows_for(&rx.rows, ai_memory::handlers::routes::SYNC_PUSH);
    drop(rx);

    assert_eq!(
        since.len(),
        1,
        "exactly one /sync/since request; rows={since:?}"
    );
    // #9616 validates any present X-Agent-Id inside the sync_since handler
    // itself (400 reserved refusal, never 403 attested_identity_required).
    assert_eq!(
        since[0].status,
        StatusCode::BAD_REQUEST,
        "since body={}",
        since[0].body
    );
    assert!(
        since[0].body["error"]
            .as_str()
            .is_some_and(|e| e.contains(RESERVED_REFUSAL)),
        "since body={}",
        since[0].body
    );
    assert_push_reached_handler(&push);

    // Pass 2 (record-only Enforce): proves /sync/since and /sync/push return
    // 200 OK (no downstream 403 attested_identity_required).
    let rx_ok = spawn_receiver(&sender, false).await;
    let cfg_ok = build_federation_config(&rx_ok.url, &sender);
    ai_memory::federation::receive::catchup_once_for_tests(&cfg_ok).await;
    let tracker_ok = sync::broadcast_store_quorum(&cfg_ok, &memory("fed-9766-b", "ns-9766-fed"))
        .await
        .expect("store quorum tracker (record-only)");
    let _ = tracker_ok.finalise(std::time::Instant::now());
    let since_ok = rows_for(&rx_ok.rows, ai_memory::handlers::routes::SYNC_SINCE);
    let push_ok = rows_for(&rx_ok.rows, ai_memory::handlers::routes::SYNC_PUSH);
    drop(rx_ok);
    assert_eq!(since_ok.len(), 1, "Pass 2 /sync/since; rows={since_ok:?}");
    assert_eq!(
        since_ok[0].status,
        StatusCode::OK,
        "Pass 2 since body={}",
        since_ok[0].body
    );
    assert_eq!(
        since_ok[0].body["count"], 0,
        "since body={}",
        since_ok[0].body
    );
    assert_eq!(
        since_ok[0].body["memories"],
        Value::Array(Vec::new()),
        "since body={}",
        since_ok[0].body
    );
    assert_push_succeeded(&push_ok);
}

/// Cell 2 - daemon runtime family: `sync_cycle_once` (pull `/sync/since`
/// then push `/sync/push`, both signed with the daemon key) against the same
/// Enforce receiver; exact status and body per route.
#[tokio::test(flavor = "current_thread")]
async fn daemon_runtime_family_sync_routes_are_exempt_9766() {
    let _g = env_lock().await;
    let sender = kp_mod::generate(PEER_ID).expect("generate sender keypair");

    // Pass 1 (rewritten header): proves authority_layer was skipped.
    let rx = spawn_receiver(&sender, true).await;
    kp_mod::save(&sender, rx.key_dir()).expect("enrol daemon signing key");
    let src_tmp = scratch_db();
    let conn = ai_memory::db::open(src_tmp.path()).expect("sender db::open");
    ai_memory::db::insert(&conn, &memory("dr-9766-a", "ns-9766-dr")).expect("seed outgoing row");
    drop(conn);
    let _ = ai_memory::daemon_runtime::sync_cycle_once(
        &client(),
        src_tmp.path(),
        PEER_ID,
        &rx.url,
        None,
        100,
        &ai_memory::federation::outbound_scope::PeerOutboundScope::all_explicit(),
    )
    .await;
    let since = rows_for(&rx.rows, ai_memory::handlers::routes::SYNC_SINCE);
    drop(rx);

    assert_eq!(
        since.len(),
        1,
        "exactly one /sync/since request; rows={since:?}"
    );
    // #9616 validates any present X-Agent-Id inside the sync_since handler
    // itself (400 reserved refusal without `code`, never 403
    // attested_identity_required). Because /sync/since returns 400,
    // sync_cycle_once aborts the pull step before pushing; Pass 2 below proves
    // both /sync/since and /sync/push succeed under Enforce mode.
    assert_eq!(
        since[0].status,
        StatusCode::BAD_REQUEST,
        "since body={}",
        since[0].body
    );
    assert!(
        since[0].body["error"]
            .as_str()
            .is_some_and(|e| e.contains(RESERVED_REFUSAL)),
        "since body={}",
        since[0].body
    );
    assert!(
        since[0].body.get("code").is_none(),
        "a layer refusal carries `code`, the handler's does not; since body={}",
        since[0].body
    );

    // Pass 2 (record-only Enforce): proves /sync/since and /sync/push return
    // 200 OK with applied=1 (no downstream 403 attested_identity_required).
    let rx_ok = spawn_receiver(&sender, false).await;
    kp_mod::save(&sender, rx_ok.key_dir()).expect("enrol daemon signing key (record-only)");
    let src_ok = scratch_db();
    let conn_ok = ai_memory::db::open(src_ok.path()).expect("sender db::open (record-only)");
    ai_memory::db::insert(&conn_ok, &memory("dr-9766-b", "ns-9766-dr"))
        .expect("seed outgoing row (record-only)");
    drop(conn_ok);
    let res = ai_memory::daemon_runtime::sync_cycle_once(
        &client(),
        src_ok.path(),
        PEER_ID,
        &rx_ok.url,
        None,
        100,
        &ai_memory::federation::outbound_scope::PeerOutboundScope::all_explicit(),
    )
    .await;
    let since_ok = rows_for(&rx_ok.rows, ai_memory::handlers::routes::SYNC_SINCE);
    let push_ok = rows_for(&rx_ok.rows, ai_memory::handlers::routes::SYNC_PUSH);
    drop(rx_ok);
    assert!(res.is_ok(), "record-only sync_cycle_once failed: {res:?}");
    assert_eq!(since_ok.len(), 1, "Pass 2 /sync/since; rows={since_ok:?}");
    assert_eq!(
        since_ok[0].status,
        StatusCode::OK,
        "Pass 2 since body={}",
        since_ok[0].body
    );
    assert_push_succeeded(&push_ok);
}
