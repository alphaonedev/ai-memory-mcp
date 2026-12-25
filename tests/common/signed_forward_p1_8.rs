// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared test fixture for PR-P1-8 (`#9554` & `#9555`) signed-store suites.
//!
//! Loaded via `#[path = "common/signed_forward_p1_8.rs"]` so each daemon
//! `SecretScreenMode` (`Off` / `Redact` / `Refuse`) runs in its own integration
//! test binary with its own pristine `OnceLock<SecretScreenMode>`, with zero
//! `std::env::set_var` and zero child-process spawning.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use tokio::net::TcpListener;

use ai_memory::config::ResolvedTtl;
use ai_memory::db;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::identity::attest::{canonicalize_attested_created_at, sign_memory_write};
use ai_memory::identity::keypair::{AgentKeypair, generate};
use ai_memory::models::{Memory, MemoryKind, Tier};

pub const AGENT_ID: &str = "ai:p1-8-signer";
pub const HEADER_SECRET_SCREEN_MODE: &str =
    ai_memory::identity::signed_store_policy::HEADER_SECRET_SCREEN_MODE;

pub fn ensure_local_runs_dir() -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    std::fs::create_dir_all(&dir).expect("create .local-runs");
    dir
}

pub fn fresh_db(tag: &str) -> (tempfile::TempDir, PathBuf) {
    super::key_dir_sandbox::ensure_witness_key_dir_isolated();
    let tmp = tempfile::Builder::new()
        .prefix(&format!("p1-8-{tag}-"))
        .tempdir_in(ensure_local_runs_dir())
        .expect("create .local-runs tempdir");
    let db_path = tmp.path().join("signed.db");
    let _conn = db::open(&db_path).expect("open sqlite");
    (tmp, db_path)
}

/// High-entropy synthetic token assembled dynamically so static secret/vendor
/// scanners never flag the test source while `secret_screen` detects it.
pub fn canary_secret() -> String {
    let mut s = String::from("ghp");
    s.push('_');
    s.push_str("A9xK2mQ7pL4vR8wN3zB6tY1cJ5fH0dS2uE4g");
    s
}

pub fn stable_ts(offset_secs: i64) -> String {
    let raw = (chrono::Utc::now() + chrono::Duration::seconds(offset_secs)).to_rfc3339();
    canonicalize_attested_created_at(&raw).expect("canonical created_at")
}

pub fn register_and_bind(db_path: &Path, agent_id: &str) -> AgentKeypair {
    super::key_dir_sandbox::ensure_witness_key_dir_isolated();
    let kp = generate(agent_id).expect("generate keypair");
    let conn = db::open(db_path).expect("open");
    db::register_agent(&conn, agent_id, "p1-8 test signer", &[]).expect("register agent");
    db::bind_agent_pubkey_with_keypair(&conn, agent_id, &kp).expect("bind pubkey");
    kp
}

pub fn sign_payload(
    kp: &AgentKeypair,
    agent_id: &str,
    namespace: &str,
    title: &str,
    content_to_sign: &str,
    created_at: &str,
) -> String {
    let mem = Memory {
        id: "sig-probe".to_string(),
        tier: Tier::Mid,
        namespace: namespace.to_string(),
        title: title.to_string(),
        content: content_to_sign.to_string(),
        created_at: created_at.to_string(),
        updated_at: created_at.to_string(),
        memory_kind: MemoryKind::Observation,
        ..Memory::default()
    };
    let sig = sign_memory_write(kp, &mem, agent_id).expect("sign write");
    base64::engine::general_purpose::STANDARD.encode(sig)
}

pub fn build_sqlite_state(db_path: PathBuf) -> AppState {
    super::key_dir_sandbox::ensure_witness_key_dir_isolated();
    let conn = db::open(&db_path).expect("open sqlite");
    #[cfg(feature = "sal")]
    let store: Arc<dyn ai_memory::store::MemoryStore> = Arc::new(
        ai_memory::store::sqlite::SqliteStore::open(db_path.clone()).expect("open SqliteStore"),
    );
    let db: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path,
        ResolvedTtl::default(),
        true,
    )));
    AppState {
        db,
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(ai_memory::config::FeatureTier::Keyword.config()),
        scoring: Arc::new(ai_memory::config::ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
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

pub async fn spawn_sqlite_router(db_path: PathBuf) -> String {
    let app = build_sqlite_state(db_path);
    let router = ai_memory::build_router(ApiKeyState::default(), app);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}
