// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #4024 — a federated action transition's operation identity (its signed
//! `nonce`) is recorded ATOMICALLY with the transition it authorizes, on both
//! receive backends (`handlers::federation_receive` for sqlite,
//! `handlers::federation_signing_check::sync_push_via_store` for postgres).
//!
//! Pre-fix both receivers recorded the nonce in the in-memory replay cache
//! BEFORE the compare-and-swap and counted a CAS miss as `noop`:
//!
//! - a transition delivered before its causal predecessor (`StateMismatch`)
//!   was acknowledged as a successful no-op AND burned its nonce, so the
//!   sender's retry was refused as a replay — the op was never applied and
//!   nothing would ever apply it;
//! - a transient CAS error burned the nonce the same way.
//!
//! The replay protection those nonces exist for (#1805, the cyclic-edge
//! replay of an APPLIED transition) must survive the fix: every cell below
//! that retries a never-applied op is paired with one that replays an applied
//! op and requires the idempotent noop (never re-applied, #4204), including across a cyclic edge and across a
//! receiver restart (a fresh in-memory cache).
//!
//! Driven through the production `/api/v1/sync/push` route (`build_router`).
//! The postgres cells need `AI_MEMORY_TEST_POSTGRES_URL` and self-skip
//! without it.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tower::ServiceExt as _;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::federation::sync::ActionTransitionOp;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::identity::keypair::AgentKeypair;
use ai_memory::models::{Action, ActionState};

#[cfg(feature = "sal-postgres")]
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

/// Serializes every test that mutates the process-global federation env.
static FED_ENV_LOCK: Mutex<()> = Mutex::const_new(());

const PEER_HEADER: &str = "x-peer-id";

/// Sets (and on drop restores) the federation env a signed-transition push
/// needs: permissive OUTER envelope signing (the op itself stays signed and
/// verified against the actor's enrolled key), body-agent trust, the key dir
/// holding the actor's key, and a namespace-scope allowlist for the actor.
/// Every holder keeps `FED_ENV_LOCK` for the guard's whole lifetime.
struct FedEnv {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

impl FedEnv {
    fn new(actors: &[&str], namespace: &str, key_dir: &std::path::Path) -> Self {
        use ai_memory::federation::peer_attestation::{
            PEER_ATTESTATION_ENV, TRUST_BODY_AGENT_ID_ENV,
        };
        use ai_memory::federation::receive_auth::{
            REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, REQUIRE_TRANSITION_SIG_ENV,
        };
        use ai_memory::federation::signing::REQUIRE_SIG_ENV;
        use ai_memory::identity::keypair::KEY_DIR_ENV;
        #[cfg(feature = "sal-postgres")]
        key_dir_sandbox::pin();
        let keys = [
            REQUIRE_SIG_ENV,
            TRUST_BODY_AGENT_ID_ENV,
            KEY_DIR_ENV,
            PEER_ATTESTATION_ENV,
            REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
            REQUIRE_TRANSITION_SIG_ENV,
        ];
        let saved = keys.iter().map(|k| (*k, std::env::var_os(k))).collect();
        let mut allowlist = serde_json::Map::new();
        for actor in actors {
            allowlist.insert(
                (*actor).to_string(),
                json!({
                    "allowed_sender_agent_ids": [actor],
                    "allowed_namespaces": [namespace],
                }),
            );
        }
        let allowlist = Value::Object(allowlist);
        // SAFETY: every caller holds FED_ENV_LOCK; Drop restores the variables
        // before that guard is released.
        unsafe {
            std::env::set_var(REQUIRE_SIG_ENV, "0");
            std::env::set_var(TRUST_BODY_AGENT_ID_ENV, "1");
            std::env::set_var(KEY_DIR_ENV, key_dir);
            std::env::set_var(PEER_ATTESTATION_ENV, allowlist.to_string());
            std::env::remove_var(REQUIRE_PUSH_NAMESPACE_SCOPE_ENV);
            std::env::remove_var(REQUIRE_TRANSITION_SIG_ENV);
        }
        Self { saved }
    }
}

impl Drop for FedEnv {
    fn drop(&mut self) {
        for (key, previous) in &self.saved {
            // SAFETY: the enclosing test still holds FED_ENV_LOCK.
            unsafe {
                match previous {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}

/// One enrolled actor: its keypair (public half saved into `key_dir`, which
/// the receiver resolves the enrolled key from) plus the env guard.
struct Actor {
    id: String,
    kp: AgentKeypair,
    _key_dir: tempfile::TempDir,
    _env: FedEnv,
}

fn enroll(id: &str, namespace: &str) -> Actor {
    let key_dir = tempfile::tempdir().expect("keydir");
    // The #3198 key-dir guard refuses a group/world-writable directory, and a
    // TempDir's mode follows the process umask (0o775 at umask 0002). Pin it
    // to 0700 so the fixture never depends on the caller's umask (#3733).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(key_dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 keydir");
    }
    let kp = ai_memory::identity::keypair::generate(id).expect("keypair");
    ai_memory::identity::keypair::save(&kp, key_dir.path()).expect("save keypair");
    let env = FedEnv::new(&[id], namespace, key_dir.path());
    Actor {
        id: id.to_string(),
        kp,
        _key_dir: key_dir,
        _env: env,
    }
}

/// Two enrolled actors sharing ONE key dir and ONE allowlist (the #4024 F1
/// attack needs two nodes that are each authorized on the namespace). The first
/// actor owns the env guard and key dir; bind as `let (a, b) = ...` so `b`
/// drops first.
fn enroll_pair(a: &str, b: &str, namespace: &str) -> (Actor, Actor) {
    let key_dir = tempfile::tempdir().expect("keydir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(key_dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 keydir");
    }
    let kp_a = ai_memory::identity::keypair::generate(a).expect("keypair a");
    let kp_b = ai_memory::identity::keypair::generate(b).expect("keypair b");
    ai_memory::identity::keypair::save(&kp_a, key_dir.path()).expect("save a");
    ai_memory::identity::keypair::save(&kp_b, key_dir.path()).expect("save b");
    let env = FedEnv::new(&[a, b], namespace, key_dir.path());
    let actor_a = Actor {
        id: a.to_string(),
        kp: kp_a,
        _key_dir: key_dir,
        _env: env,
    };
    let actor_b = Actor {
        id: b.to_string(),
        kp: kp_b,
        _key_dir: tempfile::tempdir().expect("unused dir"),
        _env: FedEnv { saved: Vec::new() },
    };
    (actor_a, actor_b)
}

/// Open the rollout hatch for the calling test (restored by `FedEnv::drop`).
fn open_transition_sig_hatch() {
    // SAFETY: every caller holds FED_ENV_LOCK; FedEnv::drop restores the var.
    unsafe {
        std::env::set_var(
            ai_memory::federation::receive_auth::REQUIRE_TRANSITION_SIG_ENV,
            "0",
        );
    }
}

/// Fresh 16-byte nonce with no hard-coded literal bytes.
fn fresh_nonce_16() -> [u8; 16] {
    *uuid::Uuid::new_v4().as_bytes()
}

/// Fresh arbitrary-length nonce built from UUIDv4 bytes (for F3 wrong-length
/// tests, with no hard-coded byte literal).
fn fresh_nonce_len(len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < len {
        out.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    }
    out.truncate(len);
    out
}

/// A 16-byte nonce literal helper is not needed; this one is for F3: a signed
/// op whose nonce has the wrong length.
fn op_with_nonce_len(actor: &Actor, action_id: &str, ns: &str, len: usize) -> ActionTransitionOp {
    signed_op(
        actor,
        action_id,
        ns,
        ActionState::Pending,
        ActionState::Claimed,
        &fresh_nonce_len(len),
        1_700_009_100,
    )
}

/// Strip the signature: an UNSIGNED op (no keypair) as the rollout hatch admits.
fn unsigned(mut op: ActionTransitionOp) -> ActionTransitionOp {
    op.signature = Vec::new();
    op.signer_pubkey = Vec::new();
    op
}

fn uniq(prefix: &str) -> String {
    format!(
        "{prefix}-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..10]
    )
}

fn pending_action(id: &str, namespace: &str, actor: &str) -> Action {
    Action {
        id: id.to_string(),
        namespace: namespace.to_string(),
        kind: "test".to_string(),
        state: ActionState::Pending,
        title: "tx".to_string(),
        payload: json!({}),
        priority: 5,
        agent_id: Some(actor.to_string()),
        claimed_by: None,
        vector_clock: json!({}),
        metadata: json!({}),
        created_at: 1_700_009_000,
        updated_at: 1_700_009_000,
    }
}

/// A production-shaped signed transition: `claimed_by` is the attesting
/// node (as `coordination::build_signed_transition_op` builds it) and the
/// signature binds action, namespace, edge, nonce and timestamp.
fn signed_op(
    actor: &Actor,
    action_id: &str,
    namespace: &str,
    from: ActionState,
    to: ActionState,
    nonce: &[u8],
    at: i64,
) -> ActionTransitionOp {
    let signable = ai_memory::identity::sign::SignableTransition {
        action_id,
        namespace,
        from_state: from.as_str(),
        to_state: to.as_str(),
        claimed_by: Some(&actor.id),
        nonce,
        created_at: at,
    };
    let signature =
        ai_memory::identity::sign::sign_transition(&actor.kp, &signable).expect("sign transition");
    ActionTransitionOp {
        action_id: action_id.to_string(),
        from_state: from,
        to_state: to,
        claimed_by: Some(actor.id.clone()),
        vector_clock: json!({}),
        updated_at: at,
        signature,
        signer_pubkey: actor.kp.public.to_bytes().to_vec(),
        nonce: nonce.to_vec(),
    }
}

/// POST one op in a FRESH outer envelope (a sender retry / a re-wrapped
/// capture) and return the receiver's report.
async fn push(router: &axum::Router, actor: &str, op: &ActionTransitionOp) -> Value {
    let body = serde_json::to_vec(&json!({
        "sender_agent_id": actor,
        "sender_clock": {"entries": {}},
        "sender_wall_clock": chrono::Utc::now().to_rfc3339(),
        "memories": [],
        "action_transitions": [serde_json::to_value(op).expect("op json")],
    }))
    .expect("body");
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/sync/push")
        .header("content-type", "application/json")
        .header(PEER_HEADER, actor)
        .body(Body::from(body))
        .expect("request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 8 * 1024 * 1024)
        .await
        .expect("body bytes");
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    assert_eq!(status, StatusCode::OK, "push must answer 200; body={v}");
    v
}

fn count(v: &Value, key: &str) -> i64 {
    v[key].as_i64().unwrap_or(-1)
}

/// The report the SENDER reads as "applied": applied=1, nothing skipped.
fn assert_applied(v: &Value, why: &str) {
    assert_eq!(count(v, "action_transitions_applied"), 1, "{why}; body={v}");
    assert_eq!(count(v, "skipped"), 0, "{why}; body={v}");
}

/// The report the sender must NOT read as an ack: nothing applied, and the
/// non-apply is a `skipped` — the `skipped > 0` non-ack trigger of
/// `federation::sync::success_report_non_ack_reason` (#2341), which parks the
/// op for retry — never a `noop`, which the sender reads as a clean ack.
fn assert_not_acked(v: &Value, why: &str) {
    assert_eq!(count(v, "action_transitions_applied"), 0, "{why}; body={v}");
    assert!(count(v, "skipped") >= 1, "{why}: must be skipped; body={v}");
    assert_eq!(count(v, "noop"), 0, "{why}: must not be a noop; body={v}");
}

/// A `MakeWriter` target collecting WARN output for one push.
#[derive(Clone, Default)]
struct CapturedLog(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log lock").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `push`, capturing the receiver's WARN-level tracing output for the call.
async fn push_logged(
    router: &axum::Router,
    actor: &str,
    op: &ActionTransitionOp,
) -> (Value, String) {
    use tracing::instrument::WithSubscriber as _;
    let logs = CapturedLog::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    let v = push(router, actor, op).with_subscriber(subscriber).await;
    let text = String::from_utf8_lossy(&logs.0.lock().expect("log lock")).to_string();
    (v, text)
}

fn app_state(
    db: Db,
    store: Arc<dyn ai_memory::store::MemoryStore>,
    backend: StorageBackend,
) -> AppState {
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
        storage_backend: backend,
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: Duration::from_secs(30),
        replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        // A FRESH in-memory cache per router: a second router over the same
        // database is a receiver restart.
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
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    }
}

fn router_for(state: AppState) -> axum::Router {
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    ai_memory::build_router(api_key_state, state)
}

/// #4204 — deliver `op` through the REAL sender
/// (`federation::broadcast_action_transition_quorum`) to `router` served over
/// TCP, with a fresh sqlite push-DLQ sink, and return how many DLQ rows the
/// delivery landed. A receiver report the sender reads as a non-ack
/// (`skipped > 0`, #2341) lands a row; the replay worker then retries it until
/// `MAX_REPLAY_ATTEMPTS` quarantines it. Zero rows means the sender acked.
async fn dlq_rows_after_sender_delivery(
    router: axum::Router,
    actor: &str,
    op: &ActionTransitionOp,
) -> usize {
    use ai_memory::federation::push_dlq::{FederationDlqSink, SqliteDlqSink};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind receiver");
    let addr = listener.local_addr().expect("receiver addr");
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.ok();
    });
    let dlq_dir = tempfile::tempdir().expect("dlq dir");
    let dlq_path = dlq_dir.path().join("dlq.db");
    let conn = ai_memory::storage::open(&dlq_path).expect("open dlq sqlite");
    let db: Db = Arc::new(Mutex::new((conn, dlq_path, ResolvedTtl::default(), true)));
    let sink: Arc<dyn FederationDlqSink> =
        Arc::new(SqliteDlqSink::new(db).await.expect("dlq sink"));
    let _ = ai_memory::governance::wire_check::GOVERNANCE_PRE_ACTION.set(Box::new(|_| Ok(())));
    let cfg = ai_memory::federation::FederationConfig {
        // W = N = 2 (local + the one peer): the peer's verdict decides.
        policy: ai_memory::replication::QuorumPolicy::new(
            2,
            2,
            Duration::from_secs(5),
            Duration::from_secs(30),
        )
        .expect("quorum policy"),
        peers: vec![ai_memory::federation::PeerEndpoint {
            id: "peer-4204".to_string(),
            sync_push_url: format!("http://{addr}/api/v1/sync/push"),
            outbound_scope: ai_memory::federation::outbound_scope::PeerOutboundScope::all_explicit(
            ),
        }],
        client: reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("client"),
        sender_agent_id: actor.to_string(),
        api_key: None,
        signing_key: None,
        dlq_sink: Some(sink.clone()),
    };
    let _ = ai_memory::federation::broadcast_action_transition_quorum(
        &cfg,
        op,
        &ai_memory::federation::outbound_scope::ItemNamespaces::new(),
    )
    .await;
    let rows = sink.take_pending_dlq_rows(64).await.expect("take dlq rows");
    server.abort();
    rows.len()
}

/// The report of an idempotent re-delivery of an APPLIED op (#4204): acked
/// as `noop`, nothing applied, nothing skipped.
fn assert_idempotent_noop(v: &Value, why: &str) {
    assert_eq!(count(v, "action_transitions_applied"), 0, "{why}; body={v}");
    assert_eq!(
        count(v, "skipped"),
        0,
        "{why}: must not be skipped; body={v}"
    );
    assert!(count(v, "noop") >= 1, "{why}: must be a noop; body={v}");
}

// ---------------------------------------------------------------------------
// sqlite receiver (`handlers::federation_receive::sync_push`)
// ---------------------------------------------------------------------------

/// A production router over the sqlite file at `path`. Each call is a fresh
/// receiver process as far as the replay state is concerned.
fn sqlite_router(path: &std::path::Path) -> axum::Router {
    let conn = ai_memory::db::open(path).expect("open sqlite");
    let db: Db = Arc::new(Mutex::new((
        conn,
        path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    let store = Arc::new(ai_memory::store::sqlite::SqliteStore::open(path).expect("SqliteStore"));
    router_for(app_state(db, store, StorageBackend::Sqlite))
}

fn sqlite_state(path: &std::path::Path, id: &str) -> ActionState {
    let conn = ai_memory::db::open(path).expect("verify conn");
    ai_memory::actions::get(&conn, id)
        .expect("get")
        .expect("action present")
        .state
}

struct SqliteFixture {
    _db: tempfile::NamedTempFile,
    path: std::path::PathBuf,
    router: axum::Router,
    ns: String,
    action_id: String,
}

fn sqlite_fixture(actor: &str, ns: &str) -> SqliteFixture {
    let db = tempfile::NamedTempFile::new().expect("db tempfile");
    let path = db.path().to_path_buf();
    let action_id = uniq("act-4024");
    {
        let conn = ai_memory::db::open(&path).expect("seed conn");
        ai_memory::actions::create(&conn, &pending_action(&action_id, ns, actor))
            .expect("seed action");
    }
    let router = sqlite_router(&path);
    SqliteFixture {
        _db: db,
        path,
        router,
        ns: ns.to_string(),
        action_id,
    }
}

/// (a)+(b) — a transition that arrives BEFORE its causal predecessor is not
/// acknowledged, does not burn its nonce, and applies when the sender retries
/// it after the predecessor lands.
#[tokio::test]
async fn sqlite_premature_transition_is_not_acked_and_retry_applies_4024() {
    let _g = FED_ENV_LOCK.lock().await;
    let ns = uniq("ns4024a");
    let actor = enroll("ai:fed4024-sqlite-a", &ns);
    let f = sqlite_fixture(&actor.id, &ns);
    let t1 = signed_op(
        &actor,
        &f.action_id,
        &f.ns,
        ActionState::Pending,
        ActionState::Claimed,
        &fresh_nonce_16(),
        1_700_009_100,
    );
    let t2 = signed_op(
        &actor,
        &f.action_id,
        &f.ns,
        ActionState::Claimed,
        ActionState::InProgress,
        &fresh_nonce_16(),
        1_700_009_200,
    );

    // T2 first: the action is still `pending`, so the CAS cannot apply.
    let r = push(&f.router, &actor.id, &t2).await;
    assert_not_acked(
        &r,
        "#4024: a causally premature transition must not be acked as a noop",
    );
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::Pending);

    // T1 lands.
    assert_applied(&push(&f.router, &actor.id, &t1).await, "T1 applies");
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::Claimed);

    // The sender's retry of T2 (fresh envelope, same signed op) applies: the
    // premature delivery did NOT consume its operation identity.
    let r = push(&f.router, &actor.id, &t2).await;
    assert_applied(
        &r,
        "#4024: the retry of a never-applied transition must apply",
    );
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::InProgress);

    // (c) — and now that T2 IS applied, a replay of it is refused (#1805).
    let r = push(&f.router, &actor.id, &t2).await;
    assert_idempotent_noop(
        &r,
        "#1805/#4204: a replay of an applied transition is an idempotent noop, never re-applied",
    );
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::InProgress);
}

/// #4204 — a LOST ACK: the op applied (identity recorded), the response never
/// reached the sender, and the sender re-delivers the SAME signed op. The
/// re-delivery is acknowledged as a `noop` (the #1805 property is "never
/// RE-APPLY", and the identity probe runs before the CAS, so nothing is
/// re-applied), and it lands NO push-DLQ row — so it can never be retried to
/// quarantine. Driven through the real sender over TCP.
#[tokio::test]
async fn sqlite_lost_ack_redelivery_is_acked_noop_not_quarantined_4204() {
    let _g = FED_ENV_LOCK.lock().await;
    let ns = uniq("ns4204a");
    let actor = enroll("ai:fed4204-sqlite-a", &ns);
    let f = sqlite_fixture(&actor.id, &ns);
    let t1 = signed_op(
        &actor,
        &f.action_id,
        &f.ns,
        ActionState::Pending,
        ActionState::Claimed,
        &fresh_nonce_16(),
        1_700_009_100,
    );

    // First delivery applies (its ack is the one that got lost).
    assert_applied(
        &push(&f.router, &actor.id, &t1).await,
        "first delivery applies",
    );
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::Claimed);

    // The sender re-delivers the same signed op: acked, no DLQ row.
    let rows = dlq_rows_after_sender_delivery(sqlite_router(&f.path), &actor.id, &t1).await;
    assert_eq!(
        rows, 0,
        "#4204: a re-delivery of an APPLIED op must be acked, never parked in the DLQ \
         (where it would be retried to quarantine)"
    );
    // The receiver's own report for the re-delivery.
    let r = push(&f.router, &actor.id, &t1).await;
    assert_idempotent_noop(&r, "#4204: re-delivery of an applied op");
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::Claimed);
    let conn = ai_memory::db::open(&f.path).expect("verify conn");
    let recorded: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM action_transition_nonces WHERE action_id = ?1",
            [&f.action_id],
            |r| r.get(0),
        )
        .expect("count identity rows");
    assert_eq!(recorded, 1, "the re-delivery records nothing new");
}

fn sqlite_identity_rows(path: &std::path::Path, action_id: &str) -> i64 {
    let conn = ai_memory::db::open(path).expect("rows conn");
    conn.query_row(
        "SELECT COUNT(*) FROM action_transition_nonces WHERE action_id = ?1",
        [action_id],
        |r| r.get(0),
    )
    .expect("count identity rows")
}

/// #4024 v3d (sqlite): nonces are PER-SIGNER. Enrolled node B applies its OWN
/// signed transition under A\'s nonce FIRST (a normal B op); A\'s real op under
/// that nonce must then APPLY - not skipped (no front-run DoS), not noop - and
/// both identity rows exist under their own signer.
#[tokio::test]
async fn sqlite_other_signers_nonce_use_does_not_block_the_real_op_4024_v3d() {
    let _g = FED_ENV_LOCK.lock().await;
    let ns = uniq("ns4024v3da");
    let (a, b) = enroll_pair("ai:fed4024v3d-sq-a", "ai:fed4024v3d-sq-b", &ns);
    let f = sqlite_fixture(&a.id, &ns);
    let nonce = fresh_nonce_16();
    let op_b = signed_op(
        &b,
        &f.action_id,
        &f.ns,
        ActionState::Pending,
        ActionState::Claimed,
        &nonce,
        1_700_009_100,
    );
    let release = signed_op(
        &b,
        &f.action_id,
        &f.ns,
        ActionState::Claimed,
        ActionState::Pending,
        &fresh_nonce_16(),
        1_700_009_150,
    );
    let op_a = signed_op(
        &a,
        &f.action_id,
        &f.ns,
        ActionState::Pending,
        ActionState::Claimed,
        &nonce,
        1_700_009_200,
    );
    assert_applied(
        &push(&f.router, &b.id, &op_b).await,
        "B applies its own op under A\'s nonce",
    );
    assert_applied(&push(&f.router, &b.id, &release).await, "B releases");
    let (r, logs) = push_logged(&f.router, &a.id, &op_a).await;
    assert_applied(
        &r,
        "v3d: A\'s real op applies (per-signer nonce), never skipped or noop\'d",
    );
    assert!(
        !logs.contains("identity collision"),
        "no collision for another signer; logs={logs}"
    );
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::Claimed);
    assert_eq!(
        sqlite_identity_rows(&f.path, &f.action_id),
        3,
        "B(nonce), B(release), A(nonce)"
    );
    let conn = ai_memory::db::open(&f.path).expect("conn");
    for (who, want) in [(&a.id, 1i64), (&b.id, 2)] {
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM action_transition_nonces WHERE action_id = ?1 AND claimed_by = ?2",
                [&f.action_id, who],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(n, want, "rows under {who}");
    }
}

/// #4024 F1 (sqlite) honest-reuse variant: one signer reuses a nonce for a
/// DIFFERENT edge. Skipped, never an acked noop of a never-applied op.
#[tokio::test]
async fn sqlite_identity_reuse_same_signer_different_content_is_skipped_4024_f1() {
    let _g = FED_ENV_LOCK.lock().await;
    let ns = uniq("ns4024f1b");
    let actor = enroll("ai:fed4024f1-sq-c", &ns);
    let f = sqlite_fixture(&actor.id, &ns);
    let nonce = fresh_nonce_16();
    let t1 = signed_op(
        &actor,
        &f.action_id,
        &f.ns,
        ActionState::Pending,
        ActionState::Claimed,
        &nonce,
        1_700_009_100,
    );
    let t2 = signed_op(
        &actor,
        &f.action_id,
        &f.ns,
        ActionState::Claimed,
        ActionState::InProgress,
        &nonce,
        1_700_009_200,
    );
    assert_applied(&push(&f.router, &actor.id, &t1).await, "T1 applies");
    let (r, logs) = push_logged(&f.router, &actor.id, &t2).await;
    assert_not_acked(
        &r,
        "F1: same signer, nonce reused for different content: skipped",
    );
    assert!(logs.contains("identity collision"), "logs={logs}");
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::Claimed);
    // The honest re-delivery of T1 is still an idempotent noop.
    assert_idempotent_noop(&push(&f.router, &actor.id, &t1).await, "T1 re-delivery");
}

/// #4024 F2 (sqlite): an op admitted WITHOUT a verified signature (rollout
/// hatch) records NO identity, so the real actor's later SIGNED op under the
/// same nonce is applied, not acked as a noop.
#[tokio::test]
async fn sqlite_unverified_op_records_no_identity_and_real_signed_op_applies_4024_f2() {
    let _g = FED_ENV_LOCK.lock().await;
    let ns = uniq("ns4024f2");
    let actor = enroll("ai:fed4024f2-sq", &ns);
    open_transition_sig_hatch();
    let f = sqlite_fixture(&actor.id, &ns);
    let nonce = fresh_nonce_16();
    let t_signed = signed_op(
        &actor,
        &f.action_id,
        &f.ns,
        ActionState::Pending,
        ActionState::Claimed,
        &nonce,
        1_700_009_100,
    );
    let release = signed_op(
        &actor,
        &f.action_id,
        &f.ns,
        ActionState::Claimed,
        ActionState::Pending,
        &fresh_nonce_16(),
        1_700_009_200,
    );
    // An UNSIGNED op under the real actor's future nonce is admitted (hatch).
    assert_applied(
        &push(&f.router, &actor.id, &unsigned(t_signed.clone())).await,
        "the hatch admits an unsigned op",
    );
    assert_eq!(
        sqlite_identity_rows(&f.path, &f.action_id),
        0,
        "F2: an unverified op records NO identity"
    );
    assert_applied(
        &push(&f.router, &actor.id, &release).await,
        "release applies",
    );
    assert_applied(
        &push(&f.router, &actor.id, &t_signed).await,
        "F2: the real actor\'s signed op is applied, never noop\'d by a pre-seeded identity",
    );
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::Claimed);
    assert_eq!(sqlite_identity_rows(&f.path, &f.action_id), 2);
}

/// #4024 F3 (sqlite): a signed op whose nonce is not exactly 16 bytes is refused
/// (`skipped`) before the CAS - nothing applied, nothing recorded.
#[tokio::test]
async fn sqlite_nonce_not_16_bytes_is_refused_4024_f3() {
    let _g = FED_ENV_LOCK.lock().await;
    let ns = uniq("ns4024f3");
    let actor = enroll("ai:fed4024f3-sq", &ns);
    let f = sqlite_fixture(&actor.id, &ns);
    for len in [0usize, 8, 17, 1024] {
        let op = op_with_nonce_len(&actor, &f.action_id, &f.ns, len);
        assert_not_acked(
            &push(&f.router, &actor.id, &op).await,
            &format!("F3: a {len}-byte nonce is refused"),
        );
    }
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::Pending);
    assert_eq!(sqlite_identity_rows(&f.path, &f.action_id), 0);
}

/// 5-agent vote (4d3ea1c5) items 2+3 (sqlite): the identity FK is `ON DELETE
/// RESTRICT` — deleting an action that has recorded identities is REFUSED (so a
/// future delete/purge path must handle them instead of silently reopening
/// #1805 replay) — and the row count is reported in `stats`.
#[tokio::test]
async fn sqlite_identity_fk_restricts_action_delete_and_stats_counts_rows_4024() {
    let _g = FED_ENV_LOCK.lock().await;
    let ns = uniq("ns4024r");
    let actor = enroll("ai:fed4024-sqlite-r", &ns);
    let f = sqlite_fixture(&actor.id, &ns);
    {
        let conn = ai_memory::db::open(&f.path).expect("stats conn");
        let s = ai_memory::db::stats(&conn, &f.path).expect("stats");
        assert_eq!(s.action_transition_nonces, 0, "no identity recorded yet");
    }
    let t1 = signed_op(
        &actor,
        &f.action_id,
        &f.ns,
        ActionState::Pending,
        ActionState::Claimed,
        &fresh_nonce_16(),
        1_700_009_100,
    );
    assert_applied(&push(&f.router, &actor.id, &t1).await, "T1 applies");
    // A replay records nothing new.
    let _ = push(&f.router, &actor.id, &t1).await;

    let conn = ai_memory::db::open(&f.path).expect("verify conn");
    let s = ai_memory::db::stats(&conn, &f.path).expect("stats");
    assert_eq!(
        s.action_transition_nonces, 1,
        "stats reports the identity row count"
    );
    assert_eq!(
        serde_json::to_value(&s).expect("json")["action_transition_nonces"],
        1,
        "and it is on the wire"
    );
    let err = conn
        .execute("DELETE FROM actions WHERE id = ?1", [&f.action_id])
        .expect_err("ON DELETE RESTRICT: an action with recorded identities cannot be deleted");
    assert!(
        err.to_string().to_lowercase().contains("foreign key"),
        "refusal must be the FK constraint, got: {err}"
    );
    assert!(
        ai_memory::actions::get(&conn, &f.action_id)
            .expect("get")
            .is_some(),
        "the action survives the refused delete"
    );
}

/// (a) — a transient CAS failure does not burn the nonce: the retry applies.
#[tokio::test]
async fn sqlite_transient_cas_error_does_not_burn_nonce_4024() {
    let _g = FED_ENV_LOCK.lock().await;
    let ns = uniq("ns4024b");
    let actor = enroll("ai:fed4024-sqlite-b", &ns);
    let f = sqlite_fixture(&actor.id, &ns);
    let t1 = signed_op(
        &actor,
        &f.action_id,
        &f.ns,
        ActionState::Pending,
        ActionState::Claimed,
        &fresh_nonce_16(),
        1_700_009_100,
    );

    // Inject ONE substrate failure into the CAS write for this action only.
    let admin = ai_memory::db::open(&f.path).expect("admin conn");
    admin
        .execute_batch(&format!(
            "CREATE TRIGGER t4024_cas_fail BEFORE UPDATE ON actions \
             WHEN NEW.id = '{}' BEGIN SELECT RAISE(ABORT, 'injected transient CAS failure (#4024)'); END;",
            f.action_id
        ))
        .expect("install failing trigger");
    let r = push(&f.router, &actor.id, &t1).await;
    assert_not_acked(&r, "a CAS error is a refusal, not an ack");
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::Pending);

    admin
        .execute_batch("DROP TRIGGER t4024_cas_fail;")
        .expect("drop failing trigger");
    let r = push(&f.router, &actor.id, &t1).await;
    assert_applied(
        &r,
        "#4024: the retry after a transient CAS error must apply",
    );
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::Claimed);
}

/// (c) — #1805 holds across a cyclic edge AND a receiver restart: once T1
/// (`pending → claimed`) applied, a release returns the action to `pending`,
/// and the captured T1 re-wrapped in a fresh envelope is refused — by the
/// same receiver and by a restarted one with an empty in-memory cache.
#[tokio::test]
async fn sqlite_replay_across_cyclic_edge_and_restart_is_refused_4024() {
    let _g = FED_ENV_LOCK.lock().await;
    let ns = uniq("ns4024c");
    let actor = enroll("ai:fed4024-sqlite-c", &ns);
    let f = sqlite_fixture(&actor.id, &ns);
    let t1 = signed_op(
        &actor,
        &f.action_id,
        &f.ns,
        ActionState::Pending,
        ActionState::Claimed,
        &fresh_nonce_16(),
        1_700_009_100,
    );
    let release = signed_op(
        &actor,
        &f.action_id,
        &f.ns,
        ActionState::Claimed,
        ActionState::Pending,
        &fresh_nonce_16(),
        1_700_009_200,
    );

    assert_applied(&push(&f.router, &actor.id, &t1).await, "T1 applies");
    assert_applied(
        &push(&f.router, &actor.id, &release).await,
        "release applies",
    );
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::Pending);

    let r = push(&f.router, &actor.id, &t1).await;
    assert_idempotent_noop(
        &r,
        "#1805/#4204: cyclic-edge replay of an applied transition is a noop, never re-applied",
    );
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::Pending);

    // Receiver restart: a fresh router (fresh in-memory nonce cache) over the
    // same database still refuses — the operation identity is durable.
    let restarted = sqlite_router(&f.path);
    let r = push(&restarted, &actor.id, &t1).await;
    assert_idempotent_noop(
        &r,
        "#4024/#4204: replay protection must survive a receiver restart (noop, not re-applied)",
    );
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::Pending);
}

/// Atomicity, the other direction: if recording the operation identity fails,
/// the transition must NOT be applied either (no applied-but-unrecorded op,
/// which would reopen #1805). Only meaningful once the identity is durable.
#[tokio::test]
async fn sqlite_identity_record_failure_rolls_back_the_transition_4024() {
    let _g = FED_ENV_LOCK.lock().await;
    let ns = uniq("ns4024d");
    let actor = enroll("ai:fed4024-sqlite-d", &ns);
    let f = sqlite_fixture(&actor.id, &ns);
    let t1 = signed_op(
        &actor,
        &f.action_id,
        &f.ns,
        ActionState::Pending,
        ActionState::Claimed,
        &fresh_nonce_16(),
        1_700_009_100,
    );

    let admin = ai_memory::db::open(&f.path).expect("admin conn");
    admin
        .execute_batch(&format!(
            "CREATE TRIGGER t4024_nonce_fail BEFORE INSERT ON action_transition_nonces \
             WHEN NEW.action_id = '{}' BEGIN SELECT RAISE(ABORT, 'injected nonce-record failure (#4024)'); END;",
            f.action_id
        ))
        .expect("install failing nonce trigger");
    let r = push(&f.router, &actor.id, &t1).await;
    assert_not_acked(&r, "a failed identity record is a refusal");
    assert_eq!(
        sqlite_state(&f.path, &f.action_id),
        ActionState::Pending,
        "#4024: the CAS must roll back with the failed identity record"
    );

    admin
        .execute_batch("DROP TRIGGER t4024_nonce_fail;")
        .expect("drop failing nonce trigger");
    assert_applied(&push(&f.router, &actor.id, &t1).await, "the retry applies");
    assert_eq!(sqlite_state(&f.path, &f.action_id), ActionState::Claimed);
    let recorded: i64 = admin
        .query_row(
            "SELECT COUNT(*) FROM action_transition_nonces WHERE action_id = ?1",
            [&f.action_id],
            |r| r.get(0),
        )
        .expect("count identity rows");
    assert_eq!(
        recorded, 1,
        "exactly one durable identity row for one applied op"
    );
}

// ---------------------------------------------------------------------------
// postgres receiver (`handlers::federation_signing_check::sync_push_via_store`)
// ---------------------------------------------------------------------------

#[cfg(feature = "sal-postgres")]
mod pg {
    use super::*;
    use ai_memory::store::postgres::PostgresStore;
    use ai_memory::store::{MemoryStoreCoordination, MemoryStoreIntrospectionKg};

    fn pg_url() -> Option<String> {
        let url = std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
            .ok()
            .filter(|s| !s.is_empty());
        if url.is_none() {
            assert!(
                std::env::var_os("CI").is_none(),
                "AI_MEMORY_TEST_POSTGRES_URL must be set when running sal-postgres tests under CI"
            );
        }
        url
    }

    async fn pg_router(url: &str) -> axum::Router {
        let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch sqlite");
        let db: Db = Arc::new(Mutex::new((
            conn,
            std::path::PathBuf::from(":memory:"),
            ResolvedTtl::default(),
            true,
        )));
        let store: Arc<dyn ai_memory::store::MemoryStore> =
            Arc::new(PostgresStore::connect(url).await.expect("connect postgres"));
        router_for(app_state(db, store, StorageBackend::Postgres))
    }

    struct PgFixture {
        store: PostgresStore,
        ctx: ai_memory::store::CallerContext,
        router: axum::Router,
        url: String,
        ns: String,
        action_id: String,
    }

    async fn pg_fixture(url: &str, actor: &str, ns: &str) -> PgFixture {
        let store = PostgresStore::connect(url).await.expect("seed connect");
        let ctx = ai_memory::store::CallerContext::for_agent(actor.to_string());
        let action_id = uniq("pgact-4024");
        store
            .action_create(&ctx, &pending_action(&action_id, ns, actor))
            .await
            .expect("seed action");
        let router = pg_router(url).await;
        PgFixture {
            store,
            ctx,
            router,
            url: url.to_string(),
            ns: ns.to_string(),
            action_id,
        }
    }

    impl PgFixture {
        async fn state(&self) -> ActionState {
            self.store
                .action_get(&self.ctx, &self.action_id)
                .await
                .expect("get")
                .expect("present")
                .state
        }
    }

    #[tokio::test]
    async fn pg_premature_transition_is_not_acked_and_retry_applies_4024() {
        let _g = FED_ENV_LOCK.lock().await;
        let Some(url) = pg_url() else {
            eprintln!(
                "SKIP pg_premature_transition_is_not_acked_and_retry_applies_4024: env unset"
            );
            return;
        };
        let ns = uniq("pgns4024a");
        let actor = enroll(&uniq("ai:fed4024-pg-a"), &ns);
        let f = pg_fixture(&url, &actor.id, &ns).await;
        let t1 = signed_op(
            &actor,
            &f.action_id,
            &f.ns,
            ActionState::Pending,
            ActionState::Claimed,
            &fresh_nonce_16(),
            1_700_009_100,
        );
        let t2 = signed_op(
            &actor,
            &f.action_id,
            &f.ns,
            ActionState::Claimed,
            ActionState::InProgress,
            &fresh_nonce_16(),
            1_700_009_200,
        );

        let r = push(&f.router, &actor.id, &t2).await;
        assert!(r.get("storage_backend").is_none(), "#8962: body={r}");
        assert_not_acked(
            &r,
            "#4024 (pg): a causally premature transition must not be acked as a noop",
        );
        assert_eq!(f.state().await, ActionState::Pending);

        assert_applied(&push(&f.router, &actor.id, &t1).await, "T1 applies (pg)");
        assert_eq!(f.state().await, ActionState::Claimed);

        let r = push(&f.router, &actor.id, &t2).await;
        assert_applied(
            &r,
            "#4024 (pg): the retry of a never-applied transition must apply",
        );
        assert_eq!(f.state().await, ActionState::InProgress);

        let r = push(&f.router, &actor.id, &t2).await;
        assert_idempotent_noop(
            &r,
            "#1805/#4204 (pg): a replay of an applied transition is a noop, never re-applied",
        );
        assert_eq!(f.state().await, ActionState::InProgress);
    }

    /// #4204 (pg) — lost-ack re-delivery of an applied op: acked `noop`, no
    /// DLQ row, nothing re-applied.
    #[tokio::test]
    async fn pg_lost_ack_redelivery_is_acked_noop_not_quarantined_4204() {
        let _g = FED_ENV_LOCK.lock().await;
        let Some(url) = pg_url() else {
            eprintln!("SKIP pg_lost_ack_redelivery_is_acked_noop_not_quarantined_4204: env unset");
            return;
        };
        let ns = uniq("pgns4204a");
        let actor = enroll(&uniq("ai:fed4204-pg-a"), &ns);
        let f = pg_fixture(&url, &actor.id, &ns).await;
        let t1 = signed_op(
            &actor,
            &f.action_id,
            &f.ns,
            ActionState::Pending,
            ActionState::Claimed,
            &fresh_nonce_16(),
            1_700_009_100,
        );

        assert_applied(
            &push(&f.router, &actor.id, &t1).await,
            "first delivery applies (pg)",
        );
        assert_eq!(f.state().await, ActionState::Claimed);

        let rows = dlq_rows_after_sender_delivery(pg_router(&f.url).await, &actor.id, &t1).await;
        assert_eq!(
            rows, 0,
            "#4204 (pg): a re-delivery of an APPLIED op must be acked, never parked in the DLQ"
        );
        let r = push(&f.router, &actor.id, &t1).await;
        assert_idempotent_noop(&r, "#4204 (pg): re-delivery of an applied op");
        assert_eq!(f.state().await, ActionState::Claimed);
        let recorded: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM action_transition_nonces WHERE action_id = $1",
        )
        .bind(&f.action_id)
        .fetch_one(f.store.pool())
        .await
        .expect("count identity rows");
        assert_eq!(recorded, 1, "the re-delivery records nothing new (pg)");
    }

    async fn pg_identity_rows(f: &PgFixture) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM action_transition_nonces WHERE action_id = $1")
            .bind(&f.action_id)
            .fetch_one(f.store.pool())
            .await
            .expect("count identity rows")
    }

    /// #4024 v3d (pg): per-signer nonces, see the sqlite twin.
    #[tokio::test]
    async fn pg_other_signers_nonce_use_does_not_block_the_real_op_4024_v3d() {
        let _g = FED_ENV_LOCK.lock().await;
        let Some(url) = pg_url() else {
            eprintln!(
                "SKIP pg_other_signers_nonce_use_does_not_block_the_real_op_4024_v3d: env unset"
            );
            return;
        };
        let ns = uniq("pgns4024v3da");
        let (a, b) = enroll_pair(
            &uniq("ai:fed4024v3d-pg-a"),
            &uniq("ai:fed4024v3d-pg-b"),
            &ns,
        );
        let f = pg_fixture(&url, &a.id, &ns).await;
        let nonce = fresh_nonce_16();
        let op_b = signed_op(
            &b,
            &f.action_id,
            &f.ns,
            ActionState::Pending,
            ActionState::Claimed,
            &nonce,
            1_700_009_100,
        );
        let release = signed_op(
            &b,
            &f.action_id,
            &f.ns,
            ActionState::Claimed,
            ActionState::Pending,
            &fresh_nonce_16(),
            1_700_009_150,
        );
        let op_a = signed_op(
            &a,
            &f.action_id,
            &f.ns,
            ActionState::Pending,
            ActionState::Claimed,
            &nonce,
            1_700_009_200,
        );
        assert_applied(
            &push(&f.router, &b.id, &op_b).await,
            "B applies its own op (pg)",
        );
        assert_applied(&push(&f.router, &b.id, &release).await, "B releases (pg)");
        let (r, logs) = push_logged(&f.router, &a.id, &op_a).await;
        assert_applied(
            &r,
            "v3d (pg): A\'s real op applies, never skipped or noop\'d",
        );
        assert!(!logs.contains("identity collision"), "logs={logs}");
        assert_eq!(f.state().await, ActionState::Claimed);
        assert_eq!(pg_identity_rows(&f).await, 3);
        for (who, want) in [(&a.id, 1i64), (&b.id, 2)] {
            let n: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM action_transition_nonces WHERE action_id = $1 AND claimed_by = $2",
            )
            .bind(&f.action_id)
            .bind(who)
            .fetch_one(f.store.pool())
            .await
            .expect("count");
            assert_eq!(n, want, "rows under {who} (pg)");
        }
    }

    /// #4024 F1 (pg) honest-reuse variant.
    #[tokio::test]
    async fn pg_identity_reuse_same_signer_different_content_is_skipped_4024_f1() {
        let _g = FED_ENV_LOCK.lock().await;
        let Some(url) = pg_url() else {
            eprintln!(
                "SKIP pg_identity_reuse_same_signer_different_content_is_skipped_4024_f1: env unset"
            );
            return;
        };
        let ns = uniq("pgns4024f1b");
        let actor = enroll(&uniq("ai:fed4024f1-pg-c"), &ns);
        let f = pg_fixture(&url, &actor.id, &ns).await;
        let nonce = fresh_nonce_16();
        let t1 = signed_op(
            &actor,
            &f.action_id,
            &f.ns,
            ActionState::Pending,
            ActionState::Claimed,
            &nonce,
            1_700_009_100,
        );
        let t2 = signed_op(
            &actor,
            &f.action_id,
            &f.ns,
            ActionState::Claimed,
            ActionState::InProgress,
            &nonce,
            1_700_009_200,
        );
        assert_applied(&push(&f.router, &actor.id, &t1).await, "T1 applies (pg)");
        let (r, logs) = push_logged(&f.router, &actor.id, &t2).await;
        assert_not_acked(&r, "F1 (pg): nonce reused for different content: skipped");
        assert!(logs.contains("identity collision"), "logs={logs}");
        assert_eq!(f.state().await, ActionState::Claimed);
        assert_idempotent_noop(
            &push(&f.router, &actor.id, &t1).await,
            "T1 re-delivery (pg)",
        );
    }

    /// #4024 F2 (pg): unverified ops record no identity.
    #[tokio::test]
    async fn pg_unverified_op_records_no_identity_and_real_signed_op_applies_4024_f2() {
        let _g = FED_ENV_LOCK.lock().await;
        let Some(url) = pg_url() else {
            eprintln!(
                "SKIP pg_unverified_op_records_no_identity_and_real_signed_op_applies_4024_f2: env unset"
            );
            return;
        };
        let ns = uniq("pgns4024f2");
        let actor = enroll(&uniq("ai:fed4024f2-pg"), &ns);
        open_transition_sig_hatch();
        let f = pg_fixture(&url, &actor.id, &ns).await;
        let nonce = fresh_nonce_16();
        let t_signed = signed_op(
            &actor,
            &f.action_id,
            &f.ns,
            ActionState::Pending,
            ActionState::Claimed,
            &nonce,
            1_700_009_100,
        );
        let release = signed_op(
            &actor,
            &f.action_id,
            &f.ns,
            ActionState::Claimed,
            ActionState::Pending,
            &fresh_nonce_16(),
            1_700_009_200,
        );
        assert_applied(
            &push(&f.router, &actor.id, &unsigned(t_signed.clone())).await,
            "the hatch admits an unsigned op (pg)",
        );
        assert_eq!(
            pg_identity_rows(&f).await,
            0,
            "F2 (pg): unverified op records NO identity"
        );
        assert_applied(
            &push(&f.router, &actor.id, &release).await,
            "release applies (pg)",
        );
        assert_applied(
            &push(&f.router, &actor.id, &t_signed).await,
            "F2 (pg): the real actor\'s signed op is applied, never noop\'d",
        );
        assert_eq!(f.state().await, ActionState::Claimed);
        assert_eq!(pg_identity_rows(&f).await, 2);
    }

    /// #4024 F3 (pg): wrong-length nonce refused before the CAS.
    #[tokio::test]
    async fn pg_nonce_not_16_bytes_is_refused_4024_f3() {
        let _g = FED_ENV_LOCK.lock().await;
        let Some(url) = pg_url() else {
            eprintln!("SKIP pg_nonce_not_16_bytes_is_refused_4024_f3: env unset");
            return;
        };
        let ns = uniq("pgns4024f3");
        let actor = enroll(&uniq("ai:fed4024f3-pg"), &ns);
        let f = pg_fixture(&url, &actor.id, &ns).await;
        for len in [0usize, 8, 17, 1024] {
            let op = op_with_nonce_len(&actor, &f.action_id, &f.ns, len);
            assert_not_acked(
                &push(&f.router, &actor.id, &op).await,
                &format!("F3 (pg): a {len}-byte nonce is refused"),
            );
        }
        assert_eq!(f.state().await, ActionState::Pending);
        assert_eq!(pg_identity_rows(&f).await, 0);
    }

    /// 5-agent vote (4d3ea1c5) items 2+3 (pg): ON DELETE RESTRICT + the row
    /// count reported by `stats`.
    #[tokio::test]
    async fn pg_identity_fk_restricts_action_delete_and_stats_counts_rows_4024() {
        let _g = FED_ENV_LOCK.lock().await;
        let Some(url) = pg_url() else {
            eprintln!(
                "SKIP pg_identity_fk_restricts_action_delete_and_stats_counts_rows_4024: env unset"
            );
            return;
        };
        let ns = uniq("pgns4024r");
        let actor = enroll(&uniq("ai:fed4024-pg-r"), &ns);
        let f = pg_fixture(&url, &actor.id, &ns).await;
        let before = f
            .store
            .stats()
            .await
            .expect("stats")
            .action_transition_nonces;
        let t1 = signed_op(
            &actor,
            &f.action_id,
            &f.ns,
            ActionState::Pending,
            ActionState::Claimed,
            &fresh_nonce_16(),
            1_700_009_100,
        );
        assert_applied(&push(&f.router, &actor.id, &t1).await, "T1 applies (pg)");
        let _ = push(&f.router, &actor.id, &t1).await;
        let after = f
            .store
            .stats()
            .await
            .expect("stats")
            .action_transition_nonces;
        assert_eq!(
            after,
            before + 1,
            "stats reports one more identity row (pg)"
        );
        let err = sqlx::query("DELETE FROM actions WHERE id = $1")
            .bind(&f.action_id)
            .execute(f.store.pool())
            .await
            .expect_err("ON DELETE RESTRICT (pg): cannot delete an action with identities");
        assert!(
            err.to_string().to_lowercase().contains("foreign key")
                || err.to_string().contains("violates"),
            "refusal must be the FK constraint, got: {err}"
        );
        assert_eq!(f.state().await, ActionState::Claimed);
    }

    #[tokio::test]
    async fn pg_transient_cas_error_does_not_burn_nonce_4024() {
        let _g = FED_ENV_LOCK.lock().await;
        let Some(url) = pg_url() else {
            eprintln!("SKIP pg_transient_cas_error_does_not_burn_nonce_4024: env unset");
            return;
        };
        let ns = uniq("pgns4024b");
        let actor = enroll(&uniq("ai:fed4024-pg-b"), &ns);
        let f = pg_fixture(&url, &actor.id, &ns).await;
        let t1 = signed_op(
            &actor,
            &f.action_id,
            &f.ns,
            ActionState::Pending,
            ActionState::Claimed,
            &fresh_nonce_16(),
            1_700_009_100,
        );

        // One injected substrate failure on the CAS write, scoped to THIS
        // action so concurrent suites on the shared database are unaffected.
        let tag = f.action_id.replace('-', "_");
        let func = format!("t4024_cas_fail_{tag}");
        sqlx::raw_sql(&format!(
            "CREATE FUNCTION {func}() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN IF NEW.id = '{id}' THEN RAISE EXCEPTION 'injected transient CAS failure (#4024)'; END IF; RETURN NEW; END $$; \
             CREATE TRIGGER {func} BEFORE UPDATE ON actions FOR EACH ROW EXECUTE FUNCTION {func}();",
            id = f.action_id
        ))
        .execute(f.store.pool())
        .await
        .expect("install failing trigger");
        let r = push(&f.router, &actor.id, &t1).await;
        sqlx::raw_sql(&format!(
            "DROP TRIGGER {func} ON actions; DROP FUNCTION {func}();"
        ))
        .execute(f.store.pool())
        .await
        .expect("drop failing trigger");
        assert_not_acked(&r, "a CAS error is a refusal, not an ack (pg)");
        assert_eq!(f.state().await, ActionState::Pending);

        let r = push(&f.router, &actor.id, &t1).await;
        assert_applied(
            &r,
            "#4024 (pg): the retry after a transient CAS error must apply",
        );
        assert_eq!(f.state().await, ActionState::Claimed);
    }

    #[tokio::test]
    async fn pg_replay_across_cyclic_edge_and_restart_is_refused_4024() {
        let _g = FED_ENV_LOCK.lock().await;
        let Some(url) = pg_url() else {
            eprintln!("SKIP pg_replay_across_cyclic_edge_and_restart_is_refused_4024: env unset");
            return;
        };
        let ns = uniq("pgns4024c");
        let actor = enroll(&uniq("ai:fed4024-pg-c"), &ns);
        let f = pg_fixture(&url, &actor.id, &ns).await;
        let t1 = signed_op(
            &actor,
            &f.action_id,
            &f.ns,
            ActionState::Pending,
            ActionState::Claimed,
            &fresh_nonce_16(),
            1_700_009_100,
        );
        let release = signed_op(
            &actor,
            &f.action_id,
            &f.ns,
            ActionState::Claimed,
            ActionState::Pending,
            &fresh_nonce_16(),
            1_700_009_200,
        );

        assert_applied(&push(&f.router, &actor.id, &t1).await, "T1 applies (pg)");
        assert_applied(
            &push(&f.router, &actor.id, &release).await,
            "release applies (pg)",
        );
        assert_eq!(f.state().await, ActionState::Pending);

        let r = push(&f.router, &actor.id, &t1).await;
        assert_idempotent_noop(
            &r,
            "#1805/#4204 (pg): cyclic-edge replay is a noop, never re-applied",
        );
        assert_eq!(f.state().await, ActionState::Pending);

        let restarted = pg_router(&f.url).await;
        let r = push(&restarted, &actor.id, &t1).await;
        assert_idempotent_noop(
            &r,
            "#4024/#4204 (pg): replay protection must survive a receiver restart",
        );
        assert_eq!(f.state().await, ActionState::Pending);
    }

    /// Concurrency: N concurrent deliveries of the SAME signed op (each in a
    /// fresh envelope, through independent routers = independent receivers
    /// sharing one database) apply it exactly once; every other delivery is
    /// an idempotent noop, never double-applied and never skipped (#4204).
    #[tokio::test]
    async fn pg_concurrent_duplicate_deliveries_apply_exactly_once_4024() {
        let _g = FED_ENV_LOCK.lock().await;
        let Some(url) = pg_url() else {
            eprintln!("SKIP pg_concurrent_duplicate_deliveries_apply_exactly_once_4024: env unset");
            return;
        };
        let ns = uniq("pgns4024e");
        let actor = enroll(&uniq("ai:fed4024-pg-e"), &ns);
        let f = pg_fixture(&url, &actor.id, &ns).await;
        let t1 = signed_op(
            &actor,
            &f.action_id,
            &f.ns,
            ActionState::Pending,
            ActionState::Claimed,
            &fresh_nonce_16(),
            1_700_009_100,
        );
        let release = signed_op(
            &actor,
            &f.action_id,
            &f.ns,
            ActionState::Claimed,
            ActionState::Pending,
            &fresh_nonce_16(),
            1_700_009_200,
        );
        assert_applied(&push(&f.router, &actor.id, &t1).await, "T1 applies (pg)");

        // The action is `claimed`; the release is legal. Race 8 deliveries
        // of the release, then 8 replays of T1 (which the release re-enables
        // on the cyclic edge).
        let mut routers = Vec::new();
        for _ in 0..8 {
            routers.push(pg_router(&f.url).await);
        }
        for (op, label) in [(&release, "release"), (&t1, "T1 replay")] {
            let mut tasks = Vec::new();
            for r in &routers {
                let r = r.clone();
                let op = op.clone();
                let id = actor.id.clone();
                tasks.push(tokio::spawn(async move { push(&r, &id, &op).await }));
            }
            let mut applied = 0;
            for t in tasks {
                let v = t.await.expect("join");
                // Every loser sees the winner's committed identity (the probe
                // runs under the row lock, before the CAS): an idempotent
                // noop, never a skip (#4204) and never a second apply.
                assert_eq!(count(&v, "skipped"), 0, "{label}: never skipped; body={v}");
                applied += count(&v, "action_transitions_applied");
            }
            let want = i64::from(label == "release");
            assert_eq!(applied, want, "{label}: applied exactly {want} time(s)");
        }
        assert_eq!(
            f.state().await,
            ActionState::Pending,
            "release applied once; the T1 replays never re-claimed"
        );
    }

    #[tokio::test]
    async fn pg_identity_record_failure_rolls_back_the_transition_4024() {
        let _g = FED_ENV_LOCK.lock().await;
        let Some(url) = pg_url() else {
            eprintln!("SKIP pg_identity_record_failure_rolls_back_the_transition_4024: env unset");
            return;
        };
        let ns = uniq("pgns4024d");
        let actor = enroll(&uniq("ai:fed4024-pg-d"), &ns);
        let f = pg_fixture(&url, &actor.id, &ns).await;
        let t1 = signed_op(
            &actor,
            &f.action_id,
            &f.ns,
            ActionState::Pending,
            ActionState::Claimed,
            &fresh_nonce_16(),
            1_700_009_100,
        );

        let tag = f.action_id.replace('-', "_");
        let func = format!("t4024_nonce_fail_{tag}");
        sqlx::raw_sql(&format!(
            "CREATE FUNCTION {func}() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN IF NEW.action_id = '{id}' THEN RAISE EXCEPTION 'injected nonce-record failure (#4024)'; END IF; RETURN NEW; END $$; \
             CREATE TRIGGER {func} BEFORE INSERT ON action_transition_nonces FOR EACH ROW EXECUTE FUNCTION {func}();",
            id = f.action_id
        ))
        .execute(f.store.pool())
        .await
        .expect("install failing nonce trigger");
        let r = push(&f.router, &actor.id, &t1).await;
        sqlx::raw_sql(&format!(
            "DROP TRIGGER {func} ON action_transition_nonces; DROP FUNCTION {func}();"
        ))
        .execute(f.store.pool())
        .await
        .expect("drop failing nonce trigger");
        assert_not_acked(&r, "a failed identity record is a refusal (pg)");
        assert_eq!(
            f.state().await,
            ActionState::Pending,
            "#4024 (pg): the CAS must roll back with the failed identity record"
        );

        assert_applied(
            &push(&f.router, &actor.id, &t1).await,
            "the retry applies (pg)",
        );
        assert_eq!(f.state().await, ActionState::Claimed);
        let recorded: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM action_transition_nonces WHERE action_id = $1",
        )
        .bind(&f.action_id)
        .fetch_one(f.store.pool())
        .await
        .expect("count identity rows");
        assert_eq!(
            recorded, 1,
            "exactly one durable identity row for one applied op"
        );
    }
}
