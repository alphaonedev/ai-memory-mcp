// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 (`G-02` Wave 2A) — Signed cross-node `RewindIntent` + fleet
//! `record-stop` with optional `freeze_reads` on both SQLite and PostgreSQL.
//!
//! Covers:
//! 1. 2-node HTTP federation (`SQLite -> SQLite`): Node 1 `POST /api/v1/memory_swarm_rewind`
//!    with `propagate: true` fans out a `SignedRewindIntent` to Node 2, contaminating
//!    the root + derived descendant on Node 2, and exposes the intent on `/sync/since`.
//! 2. Fail-closed verification: forged / untrusted `SignedRewindIntent` and
//!    `SignedFleetRecordStop` envelopes pushed to `/api/v1/sync/push` are rejected
//!    with `403 Forbidden` and zero state mutation.
//! 3. 2-node fleet `record-stop` with `freeze_reads: true`: Node 1 engages via
//!    `POST /api/v1/admin/record-stop { action: "engage", freeze_reads: true, fleet: true }`,
//!    Node 2 refuses BOTH writes (`503`) AND caller reads (`GET /memories/{id}`,
//!    `GET /memories`, `GET /search`, `POST /recall` -> `503`) while admin control
//!    (`GET /api/v1/admin/record-stop`, `GET /api/v1/admin/quarantine`) stays accessible;
//!    Node 1 lifts (`action: "lift", fleet: true`) and Node 2 resumes reads and writes.
//! 4. Live PostgreSQL (`--features sal,sal-postgres`, `AI_MEMORY_TEST_POSTGRES_URL`):
//!    same end-to-end signed `RewindIntent`, forged rejection, and `FleetRecordStop`
//!    with `freeze_reads: true` + `Lift` against a real `PostgresStore` HTTP node.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

//
#[allow(unused_imports)]
use crate::key_dir_sandbox;
#[cfg(feature = "sal-postgres")]
use ai_memory::store::MemoryStoreCore;

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock};

use ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV;
use ai_memory::federation::rewind_intent::{
    FleetRecordStopAction, SignedFleetRecordStop, SignedRewindIntent,
};
use ai_memory::federation::{FederationConfig, PeerEndpoint};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::identity::keypair as kp_mod;
use ai_memory::models::{LifecycleState, Memory, MemoryKind, Tier};
#[cfg(feature = "sal-postgres")]
use ai_memory::models::{MemoryLink, MemoryLinkRelation};
use ai_memory::replication::QuorumPolicy;
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{CallerContext, MemoryStore};

static TEST_LOCK: Mutex<()> = Mutex::const_new(());

const ADMIN_ID: &str = "ai:w2a-admin";
const NODE1_ID: &str = "node-w2a-1";
const TEST_NS: &str = "w2a/fleet";
const TEST_API_KEY: &str = "w2a-test-api-key";

struct FedEnvGuard {
    attest: Option<std::ffi::OsString>,
    allow_unenrolled: Option<std::ffi::OsString>,
    req_sig: Option<std::ffi::OsString>,
    trust_peer: Option<std::ffi::OsString>,
    outbound_scope: Option<std::ffi::OsString>,
    control_signers: Option<std::ffi::OsString>,
}

impl Drop for FedEnvGuard {
    fn drop(&mut self) {
        // SAFETY: caller still holds `TEST_LOCK`.
        unsafe {
            match &self.attest {
                Some(v) => std::env::set_var(PEER_ATTESTATION_ENV, v),
                None => std::env::remove_var(PEER_ATTESTATION_ENV),
            }
            match &self.allow_unenrolled {
                Some(v) => std::env::set_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS", v),
                None => std::env::remove_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS"),
            }
            match &self.req_sig {
                Some(v) => std::env::set_var("AI_MEMORY_FED_REQUIRE_SIG", v),
                None => std::env::remove_var("AI_MEMORY_FED_REQUIRE_SIG"),
            }
            match &self.trust_peer {
                Some(v) => std::env::set_var("AI_MEMORY_FED_SYNC_TRUST_PEER", v),
                None => std::env::remove_var("AI_MEMORY_FED_SYNC_TRUST_PEER"),
            }
            match &self.outbound_scope {
                Some(v) => std::env::set_var("AI_MEMORY_FED_PEER_OUTBOUND_SCOPE", v),
                None => std::env::remove_var("AI_MEMORY_FED_PEER_OUTBOUND_SCOPE"),
            }
            match &self.control_signers {
                Some(v) => std::env::set_var(
                    ai_memory::federation::rewind_intent::FED_CONTROL_SIGNERS_ENV,
                    v,
                ),
                None => std::env::remove_var(
                    ai_memory::federation::rewind_intent::FED_CONTROL_SIGNERS_ENV,
                ),
            }
        }
    }
}

fn enroll_node_key(node_id: &str) -> ed25519_dalek::SigningKey {
    let key_dir = key_dir_sandbox::pin();
    let kp = kp_mod::generate(node_id).expect("generate node keypair");
    let pub_only = kp_mod::AgentKeypair {
        agent_id: node_id.to_string(),
        public: kp.public,
        private: None,
    };
    kp_mod::save_public_only(&pub_only, key_dir).expect("enroll node pubkey");
    kp.private.expect("generated keypair has private key")
}

fn make_fed_config(
    sender_id: &str,
    peer_base_url: &str,
    signing_key: Arc<ed25519_dalek::SigningKey>,
) -> FederationConfig {
    FederationConfig {
        policy: QuorumPolicy::new(2, 2, Duration::from_secs(5), Duration::from_secs(10))
            .expect("valid quorum policy"),
        peers: vec![PeerEndpoint {
            id: "peer-node2".to_string(),
            sync_push_url: format!("{peer_base_url}/api/v1/sync/push"),
            outbound_scope: ai_memory::federation::outbound_scope::PeerOutboundScope::all_explicit(
            ),
        }],
        client: reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("reqwest client"),
        sender_agent_id: sender_id.to_string(),
        api_key: Some(TEST_API_KEY.to_string()),
        signing_key: Some(signing_key),
        dlq_sink: None,
    }
}

fn enrolled_admin_keys() -> Arc<ai_memory::handlers::identity_binding::EnrolledAgentKeys> {
    let hash = ai_memory::handlers::identity_binding::api_key_sha256_hex(TEST_API_KEY);
    Arc::new(
        ai_memory::handlers::identity_binding::EnrolledAgentKeys::from_map(
            std::collections::HashMap::from([(hash, ADMIN_ID.to_string())]),
        ),
    )
}

fn enroll_and_load_admin_keypair() -> kp_mod::AgentKeypair {
    let key_dir = key_dir_sandbox::pin();
    if let Ok(existing) = kp_mod::load(ADMIN_ID, key_dir) {
        return existing;
    }
    let kp = kp_mod::generate(ADMIN_ID).expect("generate admin keypair");
    kp_mod::save(&kp, key_dir).expect("save admin keypair");
    kp
}

fn build_app_state(
    conn: rusqlite::Connection,
    db_path: std::path::PathBuf,
    backend: StorageBackend,
    store: Arc<dyn MemoryStore>,
    federation: Option<FederationConfig>,
) -> AppState {
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path,
        ai_memory::config::ResolvedTtl::default(),
        false,
    )));
    AppState {
        db,
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(federation),
        tier_config: Arc::new(ai_memory::config::FeatureTier::Keyword.config()),
        scoring: Arc::new(ai_memory::config::ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(Some(enroll_and_load_admin_keypair())),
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
        admin_agent_ids: Arc::new(vec![ADMIN_ID.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: enrolled_admin_keys(),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    }
}

async fn spawn_http_server(app: AppState) -> String {
    let _ = ai_memory::governance::wire_check::GOVERNANCE_PRE_ACTION.set(Box::new(|_| Ok(())));
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: enrolled_admin_keys(),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    let router = ai_memory::build_router(api_key_state, app);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind 127.0.0.1:0");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

fn make_memory(id: &str, title: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: TEST_NS.to_string(),
        title: title.to_string(),
        content: format!("content for {title}"),
        tags: vec!["w2a".to_string()],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({"agent_id": ADMIN_ID, "scope": "shared"}),
        memory_kind: MemoryKind::Observation,
        version: 1,
        ..Memory::default()
    }
}

fn seed_root_and_child_sqlite(conn: &rusqlite::Connection, root_id: &str, child_id: &str) {
    let root = make_memory(root_id, "poisoned root");
    let child = make_memory(child_id, "derived child");
    ai_memory::db::insert(conn, &root).expect("insert root");
    ai_memory::db::insert(conn, &child).expect("insert child");
    ai_memory::db::create_link(conn, child_id, root_id, "derived_from")
        .expect("create derived_from link");
}

fn fed_env_guard() -> FedEnvGuard {
    let allowlist = json!({
        NODE1_ID: {
            "allowed_sender_agent_ids": [NODE1_ID],
            "allowed_namespaces": [TEST_NS],
        }
    })
    .to_string();
    let guard = FedEnvGuard {
        attest: std::env::var_os(PEER_ATTESTATION_ENV),
        allow_unenrolled: std::env::var_os("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS"),
        req_sig: std::env::var_os("AI_MEMORY_FED_REQUIRE_SIG"),
        trust_peer: std::env::var_os("AI_MEMORY_FED_SYNC_TRUST_PEER"),
        outbound_scope: std::env::var_os("AI_MEMORY_FED_PEER_OUTBOUND_SCOPE"),
        control_signers: std::env::var_os(
            ai_memory::federation::rewind_intent::FED_CONTROL_SIGNERS_ENV,
        ),
    };
    let outbound_scope = json!({
        "https://pull-peer.w2a.invalid:9077": {
            "allowed_namespaces": ["**"],
            "peer_ids": [NODE1_ID],
        }
    })
    .to_string();
    // SAFETY: every caller holds `TEST_LOCK`.
    unsafe {
        std::env::set_var(PEER_ATTESTATION_ENV, allowlist);
        std::env::set_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS", "0");
        std::env::set_var("AI_MEMORY_FED_REQUIRE_SIG", "1");
        std::env::set_var("AI_MEMORY_FED_SYNC_TRUST_PEER", "1");
        std::env::set_var("AI_MEMORY_FED_PEER_OUTBOUND_SCOPE", outbound_scope);
        std::env::set_var(
            ai_memory::federation::rewind_intent::FED_CONTROL_SIGNERS_ENV,
            NODE1_ID,
        );
    }
    guard
}

fn test_client() -> reqwest::Client {
    let mut hdrs = reqwest::header::HeaderMap::new();
    hdrs.insert(
        "x-api-key",
        reqwest::header::HeaderValue::from_static(TEST_API_KEY),
    );
    reqwest::Client::builder()
        .default_headers(hdrs)
        .timeout(Duration::from_secs(10))
        .build()
        .expect("test reqwest client")
}

#[tokio::test]
async fn sqlite_two_node_signed_rewind_intent_propagates_and_contaminates_descendants() {
    let _lock = TEST_LOCK.lock().await;
    let _env = fed_env_guard();
    let sk = Arc::new(enroll_node_key(NODE1_ID));

    let dir = tempfile::TempDir::new().expect("tempdir");
    let db1_path = dir.path().join("node1.db");
    let db2_path = dir.path().join("node2.db");

    let conn1 = ai_memory::db::open(&db1_path).expect("open node1");
    let conn2 = ai_memory::db::open(&db2_path).expect("open node2");

    let root_id = format!("w2a-root-{}", uuid::Uuid::new_v4());
    let child_id = format!("w2a-child-{}", uuid::Uuid::new_v4());
    seed_root_and_child_sqlite(&conn1, &root_id, &child_id);
    seed_root_and_child_sqlite(&conn2, &root_id, &child_id);

    let store1: Arc<dyn MemoryStore> = Arc::new(SqliteStore::open(&db1_path).expect("store1"));
    let store2: Arc<dyn MemoryStore> = Arc::new(SqliteStore::open(&db2_path).expect("store2"));

    let app2 = build_app_state(
        conn2,
        db2_path.clone(),
        StorageBackend::Sqlite,
        store2,
        None,
    );
    let url2 = spawn_http_server(app2).await;

    let fed1 = make_fed_config(NODE1_ID, &url2, Arc::clone(&sk));
    let app1 = build_app_state(
        conn1,
        db1_path.clone(),
        StorageBackend::Sqlite,
        store1,
        Some(fed1),
    );
    let url1 = spawn_http_server(app1).await;

    let client = test_client();
    let resp = client
        .post(format!("{url1}/api/v1/memory_swarm_rewind"))
        .header("x-api-key", TEST_API_KEY)
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({
            "to": root_id,
            "propagate": true,
            "include_recall_consumers": true,
            "reason": "w2a-test-cascade"
        }))
        .send()
        .await
        .expect("POST swarm_rewind");
    let status = resp.status();
    let body: Value = resp.json().await.expect("json");
    assert_eq!(status, StatusCode::OK, "swarm_rewind failed: {body}");
    assert_eq!(body["propagated"], json!(true));
    let intent_id = body["intent_id"]
        .as_str()
        .expect("intent_id present")
        .to_string();
    assert!(
        body["quorum_acks"].as_u64().unwrap_or(0) >= 2,
        "expected peer ack on rewind intent: {body}"
    );

    // Verify Node 2 invalidated root + contaminated derived child.
    let verify_conn2 = ai_memory::db::open(&db2_path).expect("reopen node2");
    let root_state: String = verify_conn2
        .query_row(
            "SELECT lifecycle_state FROM memories WHERE id = ?1",
            rusqlite::params![root_id],
            |r| r.get(0),
        )
        .expect("root row exists in memories table");
    let child_state: String = verify_conn2
        .query_row(
            "SELECT lifecycle_state FROM memories WHERE id = ?1",
            rusqlite::params![child_id],
            |r| r.get(0),
        )
        .expect("child row exists in memories table");
    assert_eq!(
        root_state, "contaminated",
        "Node 2 root must be contaminated after RewindIntent"
    );
    assert_eq!(
        child_state, "contaminated",
        "Node 2 derived child must be contaminated after RewindIntent"
    );

    // Verify `/sync/since` on Node 1 exposes the recorded RewindIntent for catch-up.
    let since_url = format!("{url1}/api/v1/sync/since");
    let (get_sig, get_nonce) =
        ai_memory::federation::signing::sign_get_url(Some(&sk), &since_url).expect("sign_get_url");
    let since_resp = client
        .get(&since_url)
        .header("x-peer-id", NODE1_ID)
        .header("x-agent-id", NODE1_ID)
        .header(ai_memory::federation::signing::SIGNATURE_HEADER, get_sig)
        .header(ai_memory::federation::signing::NONCE_HEADER, get_nonce)
        .send()
        .await
        .expect("GET sync/since");
    assert_eq!(since_resp.status(), StatusCode::OK);
    let since_body: Value = since_resp.json().await.expect("sync/since json");
    let intents = since_body["rewind_intents"]
        .as_array()
        .expect("rewind_intents array on sync/since");
    assert!(
        intents.iter().any(|i| i["intent_id"] == json!(intent_id)),
        "sync/since must include recorded intent_id {intent_id}: {since_body}"
    );
}

#[tokio::test]
async fn sqlite_forged_and_untrusted_fleet_control_rejected_fail_closed() {
    let _lock = TEST_LOCK.lock().await;
    let _env = fed_env_guard();
    let sk = enroll_node_key(NODE1_ID);

    let dir = tempfile::TempDir::new().expect("tempdir");
    let db2_path = dir.path().join("node2-forged.db");
    let conn2 = ai_memory::db::open(&db2_path).expect("open node2");
    let root_id = format!("w2a-forge-root-{}", uuid::Uuid::new_v4());
    let child_id = format!("w2a-forge-child-{}", uuid::Uuid::new_v4());
    seed_root_and_child_sqlite(&conn2, &root_id, &child_id);

    let store2: Arc<dyn MemoryStore> = Arc::new(SqliteStore::open(&db2_path).expect("store2"));
    let app2 = build_app_state(
        conn2,
        db2_path.clone(),
        StorageBackend::Sqlite,
        store2,
        None,
    );
    let url2 = spawn_http_server(app2).await;

    // (a) Forged RewindIntent (tampered ed25519_sig) signed on the outer envelope by enrolled NODE1_ID.
    let mut forged_intent = SignedRewindIntent::sign(
        &sk,
        NODE1_ID.to_string(),
        root_id.clone(),
        4,
        false,
        "forged".to_string(),
        NODE1_ID.to_string(),
    );
    forged_intent.ed25519_sig = "AAAA".to_string();

    let payload = json!({
        "sender_agent_id": NODE1_ID,
        "memories": [],
        "rewind_intents": [forged_intent],
        "dry_run": false,
    });
    let payload_bytes = serde_json::to_vec(&payload).expect("serialize");
    let nonce = uuid::Uuid::new_v4().to_string();
    let sig_hdr =
        ai_memory::federation::signing::sign_body_with_nonce_header(&sk, &payload_bytes, &nonce);

    let client = test_client();
    let resp = client
        .post(format!("{url2}/api/v1/sync/push"))
        .header("x-api-key", TEST_API_KEY)
        .header("content-type", "application/json")
        .header("x-peer-id", NODE1_ID)
        .header("x-memory-nonce", &nonce)
        .header("x-memory-sig", &sig_hdr)
        .body(payload_bytes)
        .send()
        .await
        .expect("POST forged rewind_intent");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body: Value = resp.json().await.expect("json");
    assert_eq!(body["rewind_intents_rejected"], json!(1));

    // (b) Untrusted FleetRecordStop signed by an unenrolled rogue key.
    let rogue_kp = kp_mod::generate("ai:rogue-untrusted").expect("rogue key");
    let rogue_sk = rogue_kp.private.expect("priv");
    let untrusted_stop = SignedFleetRecordStop::sign(
        &rogue_sk,
        "ai:rogue-untrusted".to_string(),
        FleetRecordStopAction::Engage,
        true,
        "rogue-stop".to_string(),
        "ai:rogue-untrusted".to_string(),
    );
    let stop_payload = json!({
        "sender_agent_id": NODE1_ID,
        "memories": [],
        "fleet_record_stops": [untrusted_stop],
        "dry_run": false,
    });
    let stop_bytes = serde_json::to_vec(&stop_payload).expect("serialize");
    let nonce2 = uuid::Uuid::new_v4().to_string();
    let sig_hdr2 =
        ai_memory::federation::signing::sign_body_with_nonce_header(&sk, &stop_bytes, &nonce2);
    let resp2 = client
        .post(format!("{url2}/api/v1/sync/push"))
        .header("x-api-key", TEST_API_KEY)
        .header("content-type", "application/json")
        .header("x-peer-id", NODE1_ID)
        .header("x-memory-nonce", &nonce2)
        .header("x-memory-sig", &sig_hdr2)
        .body(stop_bytes)
        .send()
        .await
        .expect("POST untrusted stop");
    assert_eq!(resp2.status(), StatusCode::FORBIDDEN);
    let body2: Value = resp2.json().await.expect("json");
    assert_eq!(body2["fleet_record_stops_rejected"], json!(1));

    // Zero state mutation on Node 2.
    let verify_conn2 = ai_memory::db::open(&db2_path).expect("reopen");
    assert_eq!(
        ai_memory::db::get(&verify_conn2, &child_id)
            .expect("get")
            .expect("child")
            .lifecycle_state,
        LifecycleState::Open
    );
    assert!(
        !ai_memory::storage::record_stop::status_sqlite(&verify_conn2)
            .expect("status")
            .stopped
    );
}

#[tokio::test]
async fn sqlite_two_node_fleet_record_stop_with_read_freeze_and_lift() {
    let _lock = TEST_LOCK.lock().await;
    let _env = fed_env_guard();
    let sk = Arc::new(enroll_node_key(NODE1_ID));

    let dir = tempfile::TempDir::new().expect("tempdir");
    let db1_path = dir.path().join("node1-stop.db");
    let db2_path = dir.path().join("node2-stop.db");

    let conn1 = ai_memory::db::open(&db1_path).expect("open node1");
    let conn2 = ai_memory::db::open(&db2_path).expect("open node2");
    let mem_id = format!("w2a-read-{}", uuid::Uuid::new_v4());
    ai_memory::db::insert(&conn2, &make_memory(&mem_id, "readable memory")).expect("seed node2");

    let store1: Arc<dyn MemoryStore> = Arc::new(SqliteStore::open(&db1_path).expect("store1"));
    let store2: Arc<dyn MemoryStore> = Arc::new(SqliteStore::open(&db2_path).expect("store2"));
    let store2_check = Arc::clone(&store2);

    let app2 = build_app_state(
        conn2,
        db2_path.clone(),
        StorageBackend::Sqlite,
        store2,
        None,
    );
    let url2 = spawn_http_server(app2).await;

    let fed1 = make_fed_config(NODE1_ID, &url2, Arc::clone(&sk));
    let app1 = build_app_state(
        conn1,
        db1_path.clone(),
        StorageBackend::Sqlite,
        store1,
        Some(fed1),
    );
    let url1 = spawn_http_server(app1).await;

    let client = test_client();

    // 1. Engage fleet record-stop WITH freeze_reads=true on Node 1.
    let engage = client
        .post(format!("{url1}/api/v1/admin/record-stop"))
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({
            "action": "engage",
            "freeze_reads": true,
            "fleet": true,
            "reason": "w2a-freeze-test"
        }))
        .send()
        .await
        .expect("POST record-stop engage");
    let engage_status = engage.status();
    let engage_body: Value = engage.json().await.expect("json");
    assert_eq!(
        engage_status,
        StatusCode::OK,
        "record-stop engage failed: {engage_body}"
    );
    assert_eq!(engage_body["stopped"], json!(true));
    assert_eq!(engage_body["freeze_reads"], json!(true));
    let stop_id = engage_body["stop_id"]
        .as_str()
        .expect("stop_id present")
        .to_string();

    // 2. Node 2 refuses BOTH writes (SAL StoreError::Stopped + HTTP) AND caller reads with 503.
    let admin_ctx = CallerContext::for_admin(ADMIN_ID);
    let stopped_write = store2_check
        .store(&admin_ctx, &make_memory("w2a-blocked-write", "blocked"))
        .await;
    assert!(
        matches!(
            stopped_write,
            Err(ai_memory::store::StoreError::Stopped { .. })
        ),
        "expected StoreError::Stopped on stopped node2 write, got {stopped_write:?}"
    );
    let write_r = client
        .put(format!("{url2}/api/v1/memories/{mem_id}"))
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({
            "content": "must fail while stopped"
        }))
        .send()
        .await
        .expect("PUT memory");
    assert!(
        !write_r.status().is_success(),
        "HTTP write must fail while stopped, got {}",
        write_r.status()
    );

    let get_r = client
        .get(format!("{url2}/api/v1/memories/{mem_id}"))
        .header("x-agent-id", ADMIN_ID)
        .send()
        .await
        .expect("GET memory");
    assert_eq!(get_r.status(), StatusCode::SERVICE_UNAVAILABLE);

    let list_r = client
        .get(format!("{url2}/api/v1/memories"))
        .header("x-agent-id", ADMIN_ID)
        .send()
        .await
        .expect("GET list");
    assert_eq!(list_r.status(), StatusCode::SERVICE_UNAVAILABLE);

    let search_r = client
        .get(format!("{url2}/api/v1/search?q=readable"))
        .header("x-agent-id", ADMIN_ID)
        .send()
        .await
        .expect("GET search");
    assert_eq!(search_r.status(), StatusCode::SERVICE_UNAVAILABLE);

    let recall_r = client
        .post(format!("{url2}/api/v1/recall"))
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({"context": "readable memory"}))
        .send()
        .await
        .expect("POST recall");
    assert_eq!(recall_r.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 3. Admin control routes stay accessible on Node 2 even while reads are frozen.
    let status_r = client
        .get(format!("{url2}/api/v1/admin/record-stop"))
        .header("x-agent-id", ADMIN_ID)
        .send()
        .await
        .expect("GET admin record-stop");
    assert_eq!(status_r.status(), StatusCode::OK);
    let status_body: Value = status_r.json().await.expect("status json");
    assert_eq!(status_body["stopped"], json!(true));
    assert_eq!(status_body["freeze_reads"], json!(true));

    let quarantine_r = client
        .get(format!("{url2}/api/v1/admin/quarantine"))
        .header("x-agent-id", ADMIN_ID)
        .send()
        .await
        .expect("GET admin quarantine");
    assert_eq!(quarantine_r.status(), StatusCode::OK);

    // 4. Lift fleet record-stop from Node 1 -> Node 2 resumes BOTH reads and writes.
    let lift = client
        .post(format!("{url1}/api/v1/admin/record-stop"))
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({
            "action": "lift",
            "fleet": true,
            "reason": "w2a-all-clear"
        }))
        .send()
        .await
        .expect("POST record-stop lift");
    assert_eq!(lift.status(), StatusCode::OK);

    let get_after = client
        .get(format!("{url2}/api/v1/memories/{mem_id}"))
        .header("x-agent-id", ADMIN_ID)
        .send()
        .await
        .expect("GET after lift");
    assert_eq!(get_after.status(), StatusCode::OK);

    let write_after = client
        .put(format!("{url2}/api/v1/memories/{mem_id}"))
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({
            "content": "succeeds after lift"
        }))
        .send()
        .await
        .expect("PUT after lift");
    assert!(
        write_after.status().is_success(),
        "write must succeed after fleet lift, got {}",
        write_after.status()
    );

    // 5. Verify `/sync/since` includes the recorded fleet_record_stops entry.
    let since_url = format!("{url1}/api/v1/sync/since");
    let (get_sig, get_nonce) =
        ai_memory::federation::signing::sign_get_url(Some(&sk), &since_url).expect("sign_get_url");
    let since_r = client
        .get(&since_url)
        .header("x-peer-id", NODE1_ID)
        .header("x-agent-id", NODE1_ID)
        .header(ai_memory::federation::signing::SIGNATURE_HEADER, get_sig)
        .header(ai_memory::federation::signing::NONCE_HEADER, get_nonce)
        .send()
        .await
        .expect("GET sync/since");
    assert_eq!(since_r.status(), StatusCode::OK);
    let since_body: Value = since_r.json().await.expect("json");
    let stops = since_body["fleet_record_stops"]
        .as_array()
        .expect("fleet_record_stops array");
    assert!(
        stops.iter().any(|s| s["stop_id"] == json!(stop_id)),
        "sync/since must include recorded stop_id {stop_id}: {since_body}"
    );
}

/// #10681 — engaging `POST /api/v1/admin/record-stop {"engage": true}` must
/// cause `POST /api/v1/memories`, `PUT /api/v1/memories/{id}`, and
/// `DELETE /api/v1/memories/{id}` to return `503 Service Unavailable` with
/// `code == "RECORD_STOPPED"` (never `500` or `404`), and lifting record-stop
/// must restore `201 Created`.
#[tokio::test]
async fn sqlite_http_mutations_return_503_record_stopped_when_engaged_10681() {
    let _lock = TEST_LOCK.lock().await;
    let dir = tempfile::TempDir::new().expect("tempdir");
    let db_path = dir.path().join("record-stop-503.db");
    let conn = ai_memory::db::open(&db_path).expect("open sqlite");

    // Register & bind ADMIN_ID's Ed25519 keypair so POST /api/v1/memories runs
    // through the real v1.0.0 GA default-strict attested-write path.
    let admin_kp = enroll_and_load_admin_keypair();
    ai_memory::storage::register_agent(&conn, ADMIN_ID, "nhi", &[]).expect("register admin");
    ai_memory::storage::bind_agent_pubkey_with_keypair(&conn, ADMIN_ID, &admin_kp)
        .expect("bind admin pubkey");

    let sign_post = |title: &str, content: &str, created_at: &str| -> String {
        use base64::Engine as _;
        let content_hash = ai_memory::identity::attest::content_sha256(content);
        let write = ai_memory::identity::sign::SignableWrite {
            agent_id: ADMIN_ID,
            namespace: TEST_NS,
            title,
            kind: MemoryKind::Observation.as_str(),
            created_at,
            content_sha256: &content_hash,
        };
        let sig = ai_memory::identity::sign::sign_write(&admin_kp, &write).expect("sign write");
        base64::engine::general_purpose::STANDARD.encode(sig)
    };

    // Seed one memory owned by ADMIN_ID so PUT and DELETE reach the storage gate.
    let seeded_id = format!("rs503-seed-{}", uuid::Uuid::new_v4());
    let mut seeded = make_memory(&seeded_id, "seeded memory before record-stop");
    seeded.metadata = json!({"agent_id": ADMIN_ID});
    ai_memory::db::insert(&conn, &seeded).expect("seed memory");

    let store: Arc<dyn MemoryStore> = Arc::new(SqliteStore::open(&db_path).expect("store"));
    let app = build_app_state(conn, db_path.clone(), StorageBackend::Sqlite, store, None);
    let url = spawn_http_server(app).await;
    let client = test_client();

    // 1. Engage record-stop via admin HTTP surface.
    let engage = client
        .post(format!("{url}/api/v1/admin/record-stop"))
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({"engage": true}))
        .send()
        .await
        .expect("POST engage");
    assert_eq!(engage.status(), StatusCode::OK);

    // 2. POST /api/v1/memories -> 503 RECORD_STOPPED (never 500).
    let ts1 = ai_memory::identity::attest::canonical_created_at_stamp(chrono::Utc::now());
    let blocked_title = "blocked-by-record-stop";
    let blocked_content = "must fail closed with 503 RECORD_STOPPED";
    let post_resp = client
        .post(format!("{url}/api/v1/memories"))
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({
            "title": blocked_title,
            "content": blocked_content,
            "namespace": TEST_NS,
            "tier": "short",
            "created_at": ts1,
            "signature": sign_post(blocked_title, blocked_content, &ts1)
        }))
        .send()
        .await
        .expect("POST /api/v1/memories while stopped");
    let post_status = post_resp.status();
    let post_body: Value = post_resp.json().await.expect("POST json");
    assert_eq!(
        post_status,
        StatusCode::SERVICE_UNAVAILABLE,
        "POST /api/v1/memories body: {post_body}"
    );
    assert_eq!(
        post_body["code"],
        json!(ai_memory::errors::error_codes::RECORD_STOPPED),
        "POST /api/v1/memories must return RECORD_STOPPED: {post_body}"
    );

    // 3. PUT /api/v1/memories/{id} -> 503 RECORD_STOPPED (never 500).
    let put_resp = client
        .put(format!("{url}/api/v1/memories/{seeded_id}"))
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({"content": "attempted update while stopped"}))
        .send()
        .await
        .expect("PUT /api/v1/memories/{id} while stopped");
    assert_eq!(put_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let put_body: Value = put_resp.json().await.expect("PUT json");
    assert_eq!(
        put_body["code"],
        json!(ai_memory::errors::error_codes::RECORD_STOPPED),
        "PUT /api/v1/memories/{{id}} must return RECORD_STOPPED: {put_body}"
    );

    // 4. DELETE /api/v1/memories/{id} -> 503 RECORD_STOPPED (never 404 or 500).
    let del_resp = client
        .delete(format!("{url}/api/v1/memories/{seeded_id}"))
        .header("x-agent-id", ADMIN_ID)
        .send()
        .await
        .expect("DELETE /api/v1/memories/{id} while stopped");
    assert_eq!(del_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let del_body: Value = del_resp.json().await.expect("DELETE json");
    assert_eq!(
        del_body["code"],
        json!(ai_memory::errors::error_codes::RECORD_STOPPED),
        "DELETE /api/v1/memories/{{id}} must return RECORD_STOPPED: {del_body}"
    );

    // 5. Lift record-stop -> POST /api/v1/memories returns 201 Created.
    let lift = client
        .post(format!("{url}/api/v1/admin/record-stop"))
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({"engage": false}))
        .send()
        .await
        .expect("POST lift");
    assert_eq!(lift.status(), StatusCode::OK);

    let ts2 = ai_memory::identity::attest::canonical_created_at_stamp(chrono::Utc::now());
    let allowed_title = "allowed-after-lift";
    let allowed_content = "must succeed after record-stop lift";
    let post_after = client
        .post(format!("{url}/api/v1/memories"))
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({
            "title": allowed_title,
            "content": allowed_content,
            "namespace": TEST_NS,
            "tier": "short",
            "created_at": ts2,
            "signature": sign_post(allowed_title, allowed_content, &ts2)
        }))
        .send()
        .await
        .expect("POST /api/v1/memories after lift");
    assert_eq!(post_after.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn sec_p0_1_claim_after_apply_retries_missing_root_and_dedups_once_applied() {
    let _lock = TEST_LOCK.lock().await;
    let _env = fed_env_guard();
    let sk = enroll_node_key(NODE1_ID);

    let dir = tempfile::TempDir::new().expect("tempdir");
    let db2_path = dir.path().join("node2-claim-after-apply.db");
    let conn2 = ai_memory::db::open(&db2_path).expect("open node2");
    let store2: Arc<dyn MemoryStore> = Arc::new(SqliteStore::open(&db2_path).expect("store2"));
    let app2 = build_app_state(
        conn2,
        db2_path.clone(),
        StorageBackend::Sqlite,
        store2,
        None,
    );
    let url2 = spawn_http_server(app2).await;
    let client = test_client();

    let root_id = format!("sec-p0-1-late-root-{}", uuid::Uuid::new_v4());
    let child_id = format!("sec-p0-1-late-child-{}", uuid::Uuid::new_v4());
    let intent = SignedRewindIntent::sign(
        &sk,
        NODE1_ID.to_string(),
        root_id.clone(),
        4,
        false,
        "arrived-before-root".to_string(),
        NODE1_ID.to_string(),
    );

    let push_intent = |intent: &SignedRewindIntent| {
        let payload = json!({
            "sender_agent_id": NODE1_ID,
            "memories": [],
            "rewind_intents": [intent],
            "dry_run": false,
        });
        let bytes = serde_json::to_vec(&payload).expect("serialize");
        let nonce = uuid::Uuid::new_v4().to_string();
        let sig_hdr =
            ai_memory::federation::signing::sign_body_with_nonce_header(&sk, &bytes, &nonce);
        client
            .post(format!("{url2}/api/v1/sync/push"))
            .header("content-type", "application/json")
            .header("x-peer-id", NODE1_ID)
            .header("x-memory-nonce", nonce)
            .header("x-memory-sig", sig_hdr)
            .body(bytes)
    };

    // 1. Push arrives before root_id exists locally -> noop, NOT claimed.
    let r1 = push_intent(&intent).send().await.expect("push 1");
    assert_eq!(r1.status(), StatusCode::OK);
    let b1: Value = r1.json().await.expect("json 1");
    assert_eq!(b1["rewind_intents_applied"], json!(0));
    assert_eq!(b1["noop"], json!(1));

    // 2. Root + derived child arrive later -> retrying the SAME intent_id applies it.
    let seed_conn = ai_memory::db::open(&db2_path).expect("reopen for seed");
    seed_root_and_child_sqlite(&seed_conn, &root_id, &child_id);
    drop(seed_conn);

    let r2 = push_intent(&intent).send().await.expect("push 2");
    assert_eq!(r2.status(), StatusCode::OK);
    let b2: Value = r2.json().await.expect("json 2");
    assert_eq!(
        b2["rewind_intents_applied"],
        json!(1),
        "retry must apply: {b2}"
    );
    let verify_conn = ai_memory::db::open(&db2_path).expect("reopen verify");
    let root_state: String = verify_conn
        .query_row(
            "SELECT lifecycle_state FROM memories WHERE id = ?1",
            rusqlite::params![root_id],
            |r| r.get(0),
        )
        .expect("root row");
    let child_state: String = verify_conn
        .query_row(
            "SELECT lifecycle_state FROM memories WHERE id = ?1",
            rusqlite::params![child_id],
            |r| r.get(0),
        )
        .expect("child row");
    assert_eq!(root_state, "contaminated");
    assert_eq!(child_state, "contaminated");

    // 3. Third push of the same intent_id -> durably deduplicated as noop.
    let r3 = push_intent(&intent).send().await.expect("push 3");
    assert_eq!(r3.status(), StatusCode::OK);
    let b3: Value = r3.json().await.expect("json 3");
    assert_eq!(b3["rewind_intents_applied"], json!(0));
    assert_eq!(b3["noop"], json!(1));
}

#[tokio::test]
async fn sec_p0_1_unauthorized_mismatched_stale_and_out_of_scope_control_rejected() {
    let _lock = TEST_LOCK.lock().await;
    let _env = fed_env_guard();
    let sk_auth = enroll_node_key(NODE1_ID);
    let other_peer = "node-w2a-ordinary-peer";
    let sk_other = enroll_node_key(other_peer);

    // Enroll other_peer in peer attestation allowlist, but NOT in AI_MEMORY_FED_CONTROL_SIGNERS.
    let allowlist = json!({
        NODE1_ID: {
            "allowed_sender_agent_ids": [NODE1_ID],
            "allowed_namespaces": [TEST_NS],
        },
        other_peer: {
            "allowed_sender_agent_ids": [other_peer],
            "allowed_namespaces": [TEST_NS],
        }
    })
    .to_string();
    // SAFETY: caller holds `TEST_LOCK` and `_env` restores env on drop.
    unsafe {
        std::env::set_var(PEER_ATTESTATION_ENV, allowlist);
    }

    let dir = tempfile::TempDir::new().expect("tempdir");
    let db2_path = dir.path().join("node2-sec-p0-1-authz.db");
    let conn2 = ai_memory::db::open(&db2_path).expect("open node2");
    let ok_root = format!("sec-p0-1-ok-root-{}", uuid::Uuid::new_v4());
    let ok_child = format!("sec-p0-1-ok-child-{}", uuid::Uuid::new_v4());
    seed_root_and_child_sqlite(&conn2, &ok_root, &ok_child);

    let forbidden_root = format!("sec-p0-1-forbidden-root-{}", uuid::Uuid::new_v4());
    let mut forbidden_mem = make_memory(&forbidden_root, "out-of-scope ns root");
    forbidden_mem.namespace = "w2a/forbidden-ns".to_string();
    ai_memory::db::insert(&conn2, &forbidden_mem).expect("insert forbidden ns memory");

    let store2: Arc<dyn MemoryStore> = Arc::new(SqliteStore::open(&db2_path).expect("store2"));
    let app2 = build_app_state(
        conn2,
        db2_path.clone(),
        StorageBackend::Sqlite,
        store2,
        None,
    );
    let url2 = spawn_http_server(app2).await;
    let client = test_client();

    let send_signed = |peer_id: &str, outer_sk: &ed25519_dalek::SigningKey, payload: Value| {
        let bytes = serde_json::to_vec(&payload).expect("serialize");
        let nonce = uuid::Uuid::new_v4().to_string();
        let sig_hdr =
            ai_memory::federation::signing::sign_body_with_nonce_header(outer_sk, &bytes, &nonce);
        client
            .post(format!("{url2}/api/v1/sync/push"))
            .header("content-type", "application/json")
            .header("x-peer-id", peer_id)
            .header("x-memory-nonce", nonce)
            .header("x-memory-sig", sig_hdr)
            .body(bytes)
    };

    // (a) Ordinary enrolled peer NOT in AI_MEMORY_FED_CONTROL_SIGNERS -> 403.
    let unauth_stop = SignedFleetRecordStop::sign(
        &sk_other,
        other_peer.to_string(),
        FleetRecordStopAction::Engage,
        true,
        "ordinary-peer-stop".to_string(),
        other_peer.to_string(),
    );
    let r_a = send_signed(
        other_peer,
        &sk_other,
        json!({
            "sender_agent_id": other_peer,
            "memories": [],
            "fleet_record_stops": [unauth_stop],
            "dry_run": false,
        }),
    )
    .send()
    .await
    .expect("push unauthorized peer stop");
    assert_eq!(r_a.status(), StatusCode::FORBIDDEN);

    // (b) Cross-peer binding mismatch: outer X-Peer-Id is other_peer, inner signer is NODE1_ID -> 403.
    let mismatched_stop = SignedFleetRecordStop::sign(
        &sk_auth,
        NODE1_ID.to_string(),
        FleetRecordStopAction::Engage,
        true,
        "replayed-across-peer".to_string(),
        NODE1_ID.to_string(),
    );
    let r_b = send_signed(
        other_peer,
        &sk_other,
        json!({
            "sender_agent_id": other_peer,
            "memories": [],
            "fleet_record_stops": [mismatched_stop],
            "dry_run": false,
        }),
    )
    .send()
    .await
    .expect("push mismatched peer stop");
    assert_eq!(r_b.status(), StatusCode::FORBIDDEN);

    // (c) Stale RewindIntent (> 300s old) signed by authorized NODE1_ID -> 403.
    let mut stale_intent = SignedRewindIntent::sign(
        &sk_auth,
        NODE1_ID.to_string(),
        ok_root.clone(),
        4,
        false,
        "stale-intent".to_string(),
        NODE1_ID.to_string(),
    );
    stale_intent.issued_at = (chrono::Utc::now() - chrono::Duration::seconds(600)).to_rfc3339();
    let r_c = send_signed(
        NODE1_ID,
        &sk_auth,
        json!({
            "sender_agent_id": NODE1_ID,
            "memories": [],
            "rewind_intents": [stale_intent],
            "dry_run": false,
        }),
    )
    .send()
    .await
    .expect("push stale intent");
    assert_eq!(r_c.status(), StatusCode::FORBIDDEN);

    // (d) Out-of-scope namespace intent.root_id signed by authorized NODE1_ID -> 403 & untouched.
    let cross_ns_intent = SignedRewindIntent::sign(
        &sk_auth,
        NODE1_ID.to_string(),
        forbidden_root.clone(),
        4,
        false,
        "cross-ns-rewind".to_string(),
        NODE1_ID.to_string(),
    );
    let r_d = send_signed(
        NODE1_ID,
        &sk_auth,
        json!({
            "sender_agent_id": NODE1_ID,
            "memories": [],
            "rewind_intents": [cross_ns_intent],
            "dry_run": false,
        }),
    )
    .send()
    .await
    .expect("push cross-ns intent");
    assert_eq!(r_d.status(), StatusCode::FORBIDDEN);

    // Zero mutations across all 4 rejected attacks.
    let verify_conn = ai_memory::db::open(&db2_path).expect("reopen verify");
    assert!(
        !ai_memory::storage::record_stop::status_sqlite(&verify_conn)
            .expect("status")
            .stopped
    );
    assert_eq!(
        ai_memory::db::get(&verify_conn, &ok_root)
            .expect("get")
            .expect("ok_root")
            .lifecycle_state,
        LifecycleState::Open
    );
    assert_eq!(
        ai_memory::db::get(&verify_conn, &forbidden_root)
            .expect("get")
            .expect("forbidden_root")
            .lifecycle_state,
        LifecycleState::Open
    );
}

#[tokio::test]
async fn sec_p0_1_missing_signing_key_fails_before_local_mutation() {
    let _lock = TEST_LOCK.lock().await;
    let _env = fed_env_guard();
    let _ = key_dir_sandbox::pin();

    let dir = tempfile::TempDir::new().expect("tempdir");
    let db_path = dir.path().join("node1-nosig.db");
    let conn = ai_memory::db::open(&db_path).expect("open db");
    let root_id = format!("sec-p0-1-nosig-root-{}", uuid::Uuid::new_v4());
    let child_id = format!("sec-p0-1-nosig-child-{}", uuid::Uuid::new_v4());
    seed_root_and_child_sqlite(&conn, &root_id, &child_id);
    let store: Arc<dyn MemoryStore> = Arc::new(SqliteStore::open(&db_path).expect("store"));

    let fed_no_key = FederationConfig {
        policy: QuorumPolicy::new(2, 2, Duration::from_secs(5), Duration::from_secs(10))
            .expect("valid quorum policy"),
        peers: vec![PeerEndpoint {
            id: "peer-unused".to_string(),
            sync_push_url: "http://127.0.0.1:1/api/v1/sync/push".to_string(),
            outbound_scope: ai_memory::federation::outbound_scope::PeerOutboundScope::all_explicit(
            ),
        }],
        client: reqwest::Client::new(),
        sender_agent_id: "node-w2a-unprovisioned".to_string(),
        api_key: Some(TEST_API_KEY.to_string()),
        signing_key: None,
        dlq_sink: None,
    };
    let app = build_app_state(
        conn,
        db_path.clone(),
        StorageBackend::Sqlite,
        store,
        Some(fed_no_key),
    );
    let url = spawn_http_server(app).await;
    let client = test_client();

    // 1. fleet record-stop without signing key -> 500 & local record-stop stays false.
    let stop_r = client
        .post(format!("{url}/api/v1/admin/record-stop"))
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({
            "action": "engage",
            "freeze_reads": true,
            "fleet": true,
            "reason": "no-key-must-not-mutate"
        }))
        .send()
        .await
        .expect("POST record-stop");
    assert_eq!(stop_r.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // 2. propagate swarm_rewind without signing key -> 500 & local root stays Open.
    let rw_r = client
        .post(format!("{url}/api/v1/memory_swarm_rewind"))
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({
            "to": root_id,
            "propagate": true,
            "reason": "no-key-must-not-mutate"
        }))
        .send()
        .await
        .expect("POST swarm_rewind");
    assert_eq!(rw_r.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let verify_conn = ai_memory::db::open(&db_path).expect("reopen verify");
    assert!(
        !ai_memory::storage::record_stop::status_sqlite(&verify_conn)
            .expect("status")
            .stopped,
        "local record-stop must not mutate when fleet signing key is missing"
    );
    assert_eq!(
        ai_memory::db::get(&verify_conn, &root_id)
            .expect("get")
            .expect("root")
            .lifecycle_state,
        LifecycleState::Open,
        "local root must not be contaminated when propagate signing key is missing"
    );
}

#[tokio::test]
async fn sec_p0_1_sync_since_scopes_rewind_intents_and_puller_actuates_fleet_control() {
    let _lock = TEST_LOCK.lock().await;
    let _env = fed_env_guard();
    let sk = Arc::new(enroll_node_key(NODE1_ID));

    // Allow both namespaces in inbound peer attestation, while restricting
    // NODE1_ID's /sync/since PeerOutboundScope strictly to `w2a/allowed`
    // (proving PeerOutboundScope filters out `w2a/secret`).
    let allowlist = json!({
        NODE1_ID: {
            "allowed_sender_agent_ids": [NODE1_ID],
            "allowed_namespaces": ["w2a/allowed", "w2a/secret"],
        }
    })
    .to_string();
    let outbound_scope = json!({
        "https://pull-peer.w2a.invalid:9077": {
            "allowed_namespaces": ["w2a/allowed"],
            "peer_ids": [NODE1_ID],
        }
    })
    .to_string();
    // SAFETY: caller holds `TEST_LOCK` and `_env` restores env on drop.
    unsafe {
        std::env::set_var(PEER_ATTESTATION_ENV, allowlist);
        std::env::set_var("AI_MEMORY_FED_PEER_OUTBOUND_SCOPE", outbound_scope);
    }

    let dir = tempfile::TempDir::new().expect("tempdir");
    let db1_path = dir.path().join("node1-since-scope.db");
    let db2_path = dir.path().join("node2-puller.db");
    let conn1 = ai_memory::db::open(&db1_path).expect("open node1");
    let conn2 = ai_memory::db::open(&db2_path).expect("open node2");

    let allowed_root = format!("sec-p0-1-allowed-root-{}", uuid::Uuid::new_v4());
    let allowed_child = format!("sec-p0-1-allowed-child-{}", uuid::Uuid::new_v4());
    let secret_root = format!("sec-p0-1-secret-root-{}", uuid::Uuid::new_v4());

    let mut r_mem = make_memory(&allowed_root, "allowed root");
    r_mem.namespace = "w2a/allowed".to_string();
    let mut c_mem = make_memory(&allowed_child, "allowed child");
    c_mem.namespace = "w2a/allowed".to_string();
    ai_memory::db::insert(&conn2, &r_mem).expect("insert allowed root on node2");
    ai_memory::db::insert(&conn2, &c_mem).expect("insert allowed child on node2");
    ai_memory::db::create_link(&conn2, &allowed_child, &allowed_root, "derived_from")
        .expect("link on node2");

    let allowed_intent = SignedRewindIntent::sign(
        &sk,
        NODE1_ID.to_string(),
        allowed_root.clone(),
        4,
        false,
        "allowed-ns".to_string(),
        NODE1_ID.to_string(),
    );
    let secret_intent = SignedRewindIntent::sign(
        &sk,
        NODE1_ID.to_string(),
        secret_root.clone(),
        4,
        false,
        "secret-ns".to_string(),
        NODE1_ID.to_string(),
    );
    let fleet_stop = SignedFleetRecordStop::sign(
        &sk,
        NODE1_ID.to_string(),
        FleetRecordStopAction::Engage,
        true,
        "pull-actuated-stop".to_string(),
        NODE1_ID.to_string(),
    );

    ai_memory::federation::rewind_intent::record_outbound_rewind_intent_sqlite(
        &conn1,
        &allowed_intent,
        Some("w2a/allowed"),
    )
    .expect("record allowed intent");
    ai_memory::federation::rewind_intent::record_outbound_rewind_intent_sqlite(
        &conn1,
        &secret_intent,
        Some("w2a/secret"),
    )
    .expect("record secret intent");
    ai_memory::federation::rewind_intent::record_outbound_fleet_record_stop_sqlite(
        &conn1,
        &fleet_stop,
    )
    .expect("record fleet stop");

    let store1: Arc<dyn MemoryStore> = Arc::new(SqliteStore::open(&db1_path).expect("store1"));
    let app1 = build_app_state(
        conn1,
        db1_path.clone(),
        StorageBackend::Sqlite,
        store1,
        None,
    );
    let url1 = spawn_http_server(app1).await;
    let client = test_client();

    let since_url = format!("{url1}/api/v1/sync/since");
    let (get_sig, get_nonce) =
        ai_memory::federation::signing::sign_get_url(Some(&sk), &since_url).expect("sign_get_url");
    let since_resp = client
        .get(&since_url)
        .header("x-peer-id", NODE1_ID)
        .header("x-agent-id", NODE1_ID)
        .header(ai_memory::federation::signing::SIGNATURE_HEADER, get_sig)
        .header(ai_memory::federation::signing::NONCE_HEADER, get_nonce)
        .send()
        .await
        .expect("GET sync/since");
    assert_eq!(since_resp.status(), StatusCode::OK);
    let since_body: Value = since_resp.json().await.expect("json");
    let intents = since_body["rewind_intents"]
        .as_array()
        .expect("rewind_intents");
    assert!(
        intents
            .iter()
            .any(|i| i["intent_id"] == json!(allowed_intent.intent_id)),
        "allowed namespace intent must be returned: {since_body}"
    );
    assert!(
        !intents
            .iter()
            .any(|i| i["intent_id"] == json!(secret_intent.intent_id)),
        "secret namespace intent MUST NOT leak to peer scoped to w2a/allowed: {since_body}"
    );

    // Feed `/sync/since` payload into the puller actuator on Node 2 -> applies both rewind & stop!
    let (pulled_stops, pulled_intents) =
        ai_memory::federation::rewind_intent::extract_pulled_fleet_control(&since_body);
    let mut attest_cfg = ai_memory::federation::peer_attestation::PeerAttestationConfig::default();
    attest_cfg.peers.insert(
        NODE1_ID.to_string(),
        ai_memory::federation::peer_attestation::PeerScope {
            allowed_sender_agent_ids: vec![NODE1_ID.to_string()],
            allowed_namespaces: vec!["w2a/allowed".to_string()],
        },
    );
    let (stops_applied, rewinds_applied) =
        ai_memory::federation::rewind_intent::apply_pulled_fleet_control_sqlite(
            &conn2,
            &pulled_stops,
            &pulled_intents,
            NODE1_ID,
            &attest_cfg,
            true,
        );
    assert_eq!(
        stops_applied, 1,
        "puller must actuate pulled fleet_record_stop"
    );
    assert_eq!(
        rewinds_applied, 1,
        "puller must actuate pulled rewind_intent"
    );

    let stop_status = ai_memory::storage::record_stop::status_sqlite(&conn2).expect("stop status");
    assert!(
        stop_status.stopped,
        "Node 2 must be stopped via pull catch-up"
    );
    assert!(
        stop_status.freeze_reads,
        "Node 2 must freeze reads via pull catch-up"
    );
    let root_state: String = conn2
        .query_row(
            "SELECT lifecycle_state FROM memories WHERE id = ?1",
            rusqlite::params![allowed_root],
            |r| r.get(0),
        )
        .expect("root row");
    let child_state: String = conn2
        .query_row(
            "SELECT lifecycle_state FROM memories WHERE id = ?1",
            rusqlite::params![allowed_child],
            |r| r.get(0),
        )
        .expect("child row");
    assert_eq!(root_state, "contaminated");
    assert_eq!(child_state, "contaminated");
}

#[tokio::test]
async fn sec_p0_1_r2_caps_mixed_order_and_503_non_ack_on_actuation_failure() {
    let _lock = TEST_LOCK.lock().await;
    let _env = fed_env_guard();
    let sk = enroll_node_key(NODE1_ID);

    let dir = tempfile::TempDir::new().expect("tempdir");
    let db2_path = dir.path().join("node2-r2-control.db");
    let conn2 = ai_memory::db::open(&db2_path).expect("open node2");
    let root_id = format!("sec-p0-1-r2-root-{}", uuid::Uuid::new_v4());
    let child_id = format!("sec-p0-1-r2-child-{}", uuid::Uuid::new_v4());
    seed_root_and_child_sqlite(&conn2, &root_id, &child_id);

    // Engage record-stop on Node 2 before serving so a bare RewindIntent fails
    // actuation (503 non-ack) until lifted.
    ai_memory::storage::record_stop::actuate_sqlite(
        &conn2,
        true,
        ADMIN_ID,
        ai_memory::storage::record_stop::SCOPE_RECORD_PLANE,
    )
    .expect("engage pre-stop");

    let store2: Arc<dyn MemoryStore> = Arc::new(SqliteStore::open(&db2_path).expect("store2"));
    let mut app2 = build_app_state(
        conn2,
        db2_path.clone(),
        StorageBackend::Sqlite,
        store2,
        None,
    );
    app2.max_page_size = 2;
    let url2 = spawn_http_server(app2).await;
    let client = test_client();

    let send_signed = |payload: Value| {
        let bytes = serde_json::to_vec(&payload).expect("serialize");
        let nonce = uuid::Uuid::new_v4().to_string();
        let sig_hdr =
            ai_memory::federation::signing::sign_body_with_nonce_header(&sk, &bytes, &nonce);
        client
            .post(format!("{url2}/api/v1/sync/push"))
            .header("content-type", "application/json")
            .header("x-peer-id", NODE1_ID)
            .header("x-memory-nonce", nonce)
            .header("x-memory-sig", sig_hdr)
            .body(bytes)
    };

    // 1. Oversized fleet_record_stops (> max_page_size=2) -> 400 Bad Request pre-lock.
    let stops3: Vec<_> = (0..3)
        .map(|i| {
            SignedFleetRecordStop::sign(
                &sk,
                NODE1_ID.to_string(),
                FleetRecordStopAction::Engage,
                false,
                format!("cap-{i}"),
                NODE1_ID.to_string(),
            )
        })
        .collect();
    let r_cap = send_signed(json!({
        "sender_agent_id": NODE1_ID,
        "memories": [],
        "fleet_record_stops": stops3,
        "dry_run": false,
    }))
    .send()
    .await
    .expect("POST oversized stops");
    assert_eq!(r_cap.status(), StatusCode::BAD_REQUEST);

    // 2. Pushing a valid SignedRewindIntent while Node 2 is stopped -> 503 non-ack
    //    (NOT HTTP 200 noop) and leaves intent unclaimed for retry.
    let intent = SignedRewindIntent::sign(
        &sk,
        NODE1_ID.to_string(),
        root_id.clone(),
        4,
        false,
        "while-stopped".to_string(),
        NODE1_ID.to_string(),
    );
    let r_fail = send_signed(json!({
        "sender_agent_id": NODE1_ID,
        "memories": [],
        "rewind_intents": [intent.clone()],
        "dry_run": false,
    }))
    .send()
    .await
    .expect("POST rewind while stopped");
    assert_eq!(
        r_fail.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "failed rewind actuation must return 503 non-ack so DLQ retries"
    );
    let b_fail: Value = r_fail.json().await.expect("json fail");
    assert_eq!(b_fail["rewind_intents_failed"], json!(1));

    // 3. Mixed batch [Engage, Lift] + same RewindIntent executes strictly as:
    //    Lift -> RewindIntent (contaminates root+child) -> Engage (re-stops Node 2).
    let lift_stop = SignedFleetRecordStop::sign(
        &sk,
        NODE1_ID.to_string(),
        FleetRecordStopAction::Lift,
        false,
        "lift-before-rewind".to_string(),
        NODE1_ID.to_string(),
    );
    let engage_stop = SignedFleetRecordStop::sign(
        &sk,
        NODE1_ID.to_string(),
        FleetRecordStopAction::Engage,
        true,
        "engage-after-rewind".to_string(),
        NODE1_ID.to_string(),
    );
    let r_mix = send_signed(json!({
        "sender_agent_id": NODE1_ID,
        "memories": [],
        "fleet_record_stops": [engage_stop, lift_stop],
        "rewind_intents": [intent],
        "dry_run": false,
    }))
    .send()
    .await
    .expect("POST mixed control batch");
    assert_eq!(r_mix.status(), StatusCode::OK);
    let b_mix: Value = r_mix.json().await.expect("json mix");
    assert_eq!(b_mix["rewind_intents_applied"], json!(1));
    assert_eq!(b_mix["fleet_record_stops_applied"], json!(2));

    let verify_conn = ai_memory::db::open(&db2_path).expect("reopen verify");
    let root_state: String = verify_conn
        .query_row(
            "SELECT lifecycle_state FROM memories WHERE id = ?1",
            rusqlite::params![root_id],
            |r| r.get(0),
        )
        .expect("root");
    let child_state: String = verify_conn
        .query_row(
            "SELECT lifecycle_state FROM memories WHERE id = ?1",
            rusqlite::params![child_id],
            |r| r.get(0),
        )
        .expect("child");
    assert_eq!(root_state, "contaminated");
    assert_eq!(child_state, "contaminated");
    let st = ai_memory::storage::record_stop::status_sqlite(&verify_conn).expect("status");
    assert!(st.stopped && st.freeze_reads, "Node 2 must end re-stopped");

    // 4. Mixed `/sync/push` (non-empty `memories` + failing control directive)
    //    returns 200 OK carrying `"rewind_intents_failed": 1` and
    //    `"fleet_record_stops_failed": 0` so sender `success_report_non_ack_reason`
    //    triggers DLQ retry instead of silently dropping the control failure.
    ai_memory::storage::record_stop::actuate_sqlite(
        &verify_conn,
        false,
        ADMIN_ID,
        ai_memory::storage::record_stop::SCOPE_RECORD_PLANE,
    )
    .expect("lift stop for mixed test");
    let mixed_root = format!("sec-p0-1-r3-mixed-root-{}", uuid::Uuid::new_v4());
    ai_memory::db::insert(&verify_conn, &make_memory(&mixed_root, "mixed root"))
        .expect("insert mixed root");
    verify_conn
        .execute_batch(
            "CREATE TRIGGER fail_ledger_insert_r3 \
             BEFORE INSERT ON fleet_control_ledger \
             BEGIN SELECT RAISE(ABORT, 'simulated ledger failure'); END;",
        )
        .expect("install ledger failure trigger");
    let mixed_intent = SignedRewindIntent::sign(
        &sk,
        NODE1_ID.to_string(),
        mixed_root,
        4,
        false,
        "mixed-push-control-fail".to_string(),
        NODE1_ID.to_string(),
    );
    let mixed_mem = make_memory(
        &format!("sec-p0-1-r3-mixed-mem-{}", uuid::Uuid::new_v4()),
        "mixed payload memory",
    );
    let r_mixed_fail = send_signed(json!({
        "sender_agent_id": NODE1_ID,
        "memories": [mixed_mem],
        "rewind_intents": [mixed_intent],
        "dry_run": false,
    }))
    .send()
    .await
    .expect("POST mixed push with failing ledger");
    assert_eq!(r_mixed_fail.status(), StatusCode::OK);
    let b_mixed_fail: Value = r_mixed_fail.json().await.expect("json mixed fail");
    assert_eq!(
        b_mixed_fail["rewind_intents_failed"],
        json!(1),
        "mixed 200 OK response must surface rewind_intents_failed=1: {b_mixed_fail}"
    );
    assert_eq!(b_mixed_fail["fleet_record_stops_failed"], json!(0));
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn pg_two_node_signed_rewind_intent_and_fleet_record_stop_with_read_freeze() {
    let _lock = TEST_LOCK.lock().await;
    let Ok(pg_url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!("skipping pg_two_node test: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let _env = fed_env_guard();
    let sk = Arc::new(enroll_node_key(NODE1_ID));

    let pg_store = Arc::new(
        ai_memory::store::postgres::PostgresStore::connect(&pg_url)
            .await
            .expect("connect PostgresStore"),
    );
    let admin_ctx = CallerContext::for_admin(ADMIN_ID);

    let root_id = format!("w2a-pg-root-{}", uuid::Uuid::new_v4());
    let child_id = format!("w2a-pg-child-{}", uuid::Uuid::new_v4());
    let clean_id = format!("w2a-pg-clean-{}", uuid::Uuid::new_v4());

    // Seed root + derived child + one clean memory on Postgres Node 2.
    let root = make_memory(&root_id, "pg poisoned root");
    let child = make_memory(&child_id, "pg derived child");
    let clean = make_memory(&clean_id, "pg clean readable");
    pg_store
        .store(&admin_ctx, &root)
        .await
        .expect("pg store root");
    pg_store
        .store(&admin_ctx, &child)
        .await
        .expect("pg store child");
    pg_store
        .store(&admin_ctx, &clean)
        .await
        .expect("pg store clean");
    let link = MemoryLink {
        source_id: child_id.clone(),
        target_id: root_id.clone(),
        relation: MemoryLinkRelation::DerivedFrom,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    pg_store
        .link(&admin_ctx, &link)
        .await
        .expect("pg create derived_from link");

    // Start Node 2 (Postgres-backed HTTP server) and Node 1 (SQLite-backed HTTP server -> Node 2).
    let dir = tempfile::TempDir::new().expect("tempdir");
    let db1_path = dir.path().join("node1-pgfed.db");
    let conn1 = ai_memory::db::open(&db1_path).expect("open node1");
    seed_root_and_child_sqlite(&conn1, &root_id, &child_id);
    let store1: Arc<dyn MemoryStore> = Arc::new(SqliteStore::open(&db1_path).expect("store1"));

    let scratch_conn =
        ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch sqlite");
    let app2 = build_app_state(
        scratch_conn,
        std::path::PathBuf::from(":memory:"),
        StorageBackend::Postgres,
        Arc::clone(&pg_store) as Arc<dyn MemoryStore>,
        None,
    );
    let url2 = spawn_http_server(app2).await;

    let fed1 = make_fed_config(NODE1_ID, &url2, Arc::clone(&sk));
    let app1 = build_app_state(
        conn1,
        db1_path.clone(),
        StorageBackend::Sqlite,
        store1,
        Some(fed1),
    );
    let url1 = spawn_http_server(app1).await;

    let client = test_client();

    // (a) Node 1 propagates SignedRewindIntent -> Postgres Node 2 contaminates root + derived child.
    let rw_r = client
        .post(format!("{url1}/api/v1/memory_swarm_rewind"))
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({
            "to": root_id,
            "propagate": true,
            "reason": "pg-w2a-cascade"
        }))
        .send()
        .await
        .expect("POST swarm_rewind");
    let rw_status = rw_r.status();
    let rw_body: Value = rw_r.json().await.expect("json");
    assert_eq!(
        rw_status,
        StatusCode::OK,
        "pg swarm_rewind failed: {rw_body}"
    );
    assert!(
        rw_body["quorum_acks"].as_u64().unwrap_or(0) >= 2,
        "expected PG peer ack: {rw_body}"
    );

    // Normal `get` hides contaminated rows (returns NotFound) on Postgres Node 2,
    // while `clean_id` remains readable until fleet read-freeze engages.
    assert!(
        pg_store.get(&admin_ctx, &root_id).await.is_err(),
        "Postgres Node 2 root must be hidden from normal get after RewindIntent"
    );
    assert!(
        pg_store.get(&admin_ctx, &child_id).await.is_err(),
        "Postgres Node 2 derived child must be hidden from normal get after RewindIntent"
    );
    assert!(
        pg_store.get(&admin_ctx, &clean_id).await.is_ok(),
        "Postgres Node 2 unrelated clean memory must remain readable"
    );

    // (b) Forged FleetRecordStop -> 403 on Postgres Node 2.
    let mut forged_stop = SignedFleetRecordStop::sign(
        &sk,
        NODE1_ID.to_string(),
        FleetRecordStopAction::Engage,
        true,
        "forged-pg".to_string(),
        NODE1_ID.to_string(),
    );
    forged_stop.ed25519_sig = "AAAA".to_string();
    let fp = json!({
        "sender_agent_id": NODE1_ID,
        "memories": [],
        "fleet_record_stops": [forged_stop],
        "dry_run": false,
    });
    let fp_bytes = serde_json::to_vec(&fp).expect("serialize");
    let nonce = uuid::Uuid::new_v4().to_string();
    let sig_hdr =
        ai_memory::federation::signing::sign_body_with_nonce_header(&sk, &fp_bytes, &nonce);
    let f_resp = client
        .post(format!("{url2}/api/v1/sync/push"))
        .header("content-type", "application/json")
        .header("x-peer-id", NODE1_ID)
        .header("x-memory-nonce", &nonce)
        .header("x-memory-sig", &sig_hdr)
        .body(fp_bytes)
        .send()
        .await
        .expect("POST forged stop to pg");
    assert_eq!(f_resp.status(), StatusCode::FORBIDDEN);

    // (c) Engage FleetRecordStop(freeze_reads=true) from Node 1 -> Postgres Node 2 freezes writes & reads.
    let engage_r = client
        .post(format!("{url1}/api/v1/admin/record-stop"))
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({
            "action": "engage",
            "freeze_reads": true,
            "fleet": true,
            "reason": "pg-freeze"
        }))
        .send()
        .await
        .expect("POST engage");
    assert_eq!(engage_r.status(), StatusCode::OK);

    let pg_get_frozen = client
        .get(format!("{url2}/api/v1/memories/{clean_id}"))
        .header("x-agent-id", ADMIN_ID)
        .send()
        .await
        .expect("GET pg frozen");
    assert_eq!(pg_get_frozen.status(), StatusCode::SERVICE_UNAVAILABLE);

    let pg_status = client
        .get(format!("{url2}/api/v1/admin/record-stop"))
        .header("x-agent-id", ADMIN_ID)
        .send()
        .await
        .expect("GET pg admin record-stop");
    assert_eq!(pg_status.status(), StatusCode::OK);
    let pg_status_json: Value = pg_status.json().await.expect("json");
    assert_eq!(pg_status_json["stopped"], json!(true));
    assert_eq!(pg_status_json["freeze_reads"], json!(true));

    // (d) Lift FleetRecordStop from Node 1 -> Postgres Node 2 resumes reads & writes.
    let lift_r = client
        .post(format!("{url1}/api/v1/admin/record-stop"))
        .header("x-agent-id", ADMIN_ID)
        .json(&json!({
            "action": "lift",
            "fleet": true,
            "reason": "pg-lift"
        }))
        .send()
        .await
        .expect("POST lift");
    assert_eq!(lift_r.status(), StatusCode::OK);

    let pg_get_after = client
        .get(format!("{url2}/api/v1/memories/{clean_id}"))
        .header("x-agent-id", ADMIN_ID)
        .send()
        .await
        .expect("GET pg after lift");
    assert_eq!(pg_get_after.status(), StatusCode::OK);
}
