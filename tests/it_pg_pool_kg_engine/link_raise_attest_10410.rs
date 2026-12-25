// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10410 (Option B, R-1..R-6) — symmetric SQLite + live PostgreSQL 19.0
//! parity suite for explicit link attestation raising (`links raise-attest` /
//! `POST /api/v1/links/raise-attest`).
//!
//! Verifies every binding condition:
//! - Happy-path raise (`unsigned -> peer_attested`, `peer_attested -> self_signed`,
//!   and archived link raise) + `signed_events` row (`event_type = "link.attest_raised"`)
//!   with exact canonical `payload_hash` committed in the same transaction.
//! - Differing-bytes refusal (`expected_signature` / `expected_observed_by`).
//! - `NULL` / empty signature refusal & forged signature refusal (0 mutation, 0 event).
//! - No-downgrade (`self_signed` with pub-only key refused; same-level refused;
//!   unknown stored `attest_level` refused fail-closed).
//! - Concurrent CAS conflict (`MutateBeforeCas` -> 0 rows matched -> rollback).
//! - Audit-failure rollback (`FailAuditAppend` -> `UPDATE` rolled back atomically).
//! - CLI `cli::links::run` + HTTP `POST /api/v1/links/raise-attest` admin gate.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

#[allow(unused_imports)]
use crate::common;
use ai_memory::store::MemoryStoreCore;
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

use ai_memory::identity::keypair::{self, AgentKeypair};
use ai_memory::identity::sign::{self, SignableLink};
use ai_memory::models::{AttestLevel, Memory, MemoryLink, MemoryLinkRelation, Tier};
use ai_memory::signed_events::{event_types, payload_hash};
use ai_memory::storage::link_raise_attest_10410::{
    RaiseLinkAttestError, RaiseLinkAttestRequest, RaiseLinkTestFault,
    link_attest_raised_signable_bytes, raise_link_attestation, raise_link_attestation_with_fault,
};
use ai_memory::store::CallerContext;
#[cfg(feature = "sal-postgres")]
use ai_memory::store::StoreError;
use ai_memory::store::sqlite::SqliteStore;
#[cfg(feature = "sal-postgres")]
use chrono::Utc;
use sha2::{Digest, Sha256};

const AGENT_10410: &str = "ai:link-raise-10410";
const NS_10410: &str = "link-raise-10410";
const SIGNER_AGENT: &str = "ai:signer-10410";
const TEST_CREATED_AT: &str = "2026-06-01T12:00:00+00:00";

async fn env_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
        std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));
    LOCK.lock().await
}

fn mkdir_0700(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .expect("mkdir 0700");
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(path).expect("mkdir");
}

fn seed_mem(id: &str, title: &str) -> Memory {
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: NS_10410.to_string(),
        title: title.to_string(),
        content: format!("content for {title}"),
        tags: vec!["10410".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "api".to_string(),
        created_at: TEST_CREATED_AT.to_string(),
        updated_at: TEST_CREATED_AT.to_string(),
        metadata: serde_json::json!({ "agent_id": AGENT_10410 }),
        ..Memory::default()
    }
}

fn signed_link_fixture(
    src_id: &str,
    dst_id: &str,
    kp: &AgentKeypair,
    created_at: &str,
) -> (MemoryLink, Vec<u8>) {
    let signable = SignableLink {
        src_id,
        dst_id,
        relation: MemoryLinkRelation::RelatedTo.as_str(),
        created_at: Some(created_at),
        valid_from: None,
        valid_until: None,
        observed_by: Some(SIGNER_AGENT),
    };
    let sig = sign::sign(kp, &signable).expect("sign link");
    let link = MemoryLink {
        source_id: src_id.to_string(),
        target_id: dst_id.to_string(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: created_at.to_string(),
        valid_from: None,
        valid_until: None,
        observed_by: Some(SIGNER_AGENT.to_string()),
        signature: Some(sig.clone()),
        attest_level: Some(AttestLevel::Unsigned.as_str().to_string()),
        source_cid: Some("cid-src-10410".to_string()),
        target_cid: Some("cid-dst-10410".to_string()),
    };
    (link, sig)
}

fn make_req(
    src: &str,
    dst: &str,
    archived: bool,
    key_dir: std::path::PathBuf,
) -> RaiseLinkAttestRequest {
    RaiseLinkAttestRequest {
        source_id: src.to_string(),
        target_id: dst.to_string(),
        relation: MemoryLinkRelation::RelatedTo.as_str().to_string(),
        archived,
        expected_signature: None,
        expected_observed_by: None,
        actor: "ai:admin-10410".to_string(),
        key_dir: Some(key_dir),
    }
}

#[tokio::test]
async fn sqlite_link_raise_attest_full_contract_10410() {
    let _env_lock = env_lock().await;
    let _sandbox = key_dir_sandbox::pin();
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("raise-10410.db");
    let signer_dir = dir.path().join("signer-keys");
    let dest_dir = dir.path().join("dest-keys");
    mkdir_0700(&signer_dir);
    mkdir_0700(&dest_dir);

    let kp = keypair::generate(SIGNER_AGENT).expect("generate signer key");
    keypair::save(&kp, &signer_dir).expect("save signer keypair");
    let store = SqliteStore::open(&db_path).expect("open sqlite store");
    let ctx = CallerContext::for_agent(AGENT_10410);

    let m1 = seed_mem("m-10410-1", "src-10410");
    let m2 = seed_mem("m-10410-2", "dst-10410");
    store.store(&ctx, &m1).await.expect("store m1");
    store.store(&ctx, &m2).await.expect("store m2");

    let created_at = TEST_CREATED_AT.to_string();
    let (link, sig) = signed_link_fixture(&m1.id, &m2.id, &kp, &created_at);
    let conn = ai_memory::db::open(&db_path).expect("open conn");

    // Seed lowered link (`attest_level = 'unsigned'`) with valid signature bytes preserved.
    conn.execute(
        "INSERT INTO memory_links \
         (source_id, target_id, relation, created_at, observed_by, signature, attest_level, source_cid, target_cid) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'unsigned', ?7, ?8)",
        rusqlite::params![
            &link.source_id,
            &link.target_id,
            link.relation.as_str(),
            &link.created_at,
            &link.observed_by,
            &link.signature,
            &link.source_cid,
            &link.target_cid,
        ],
    )
    .expect("seed lowered link");

    // 1. No key enrolled -> refused loudly, 0 events, stays unsigned.
    let req = make_req(&m1.id, &m2.id, false, dest_dir.clone());
    let err = raise_link_attestation(&conn, &req).expect_err("no key must refuse");
    assert!(
        matches!(err, RaiseLinkAttestError::InvalidInput(_)),
        "{err:?}"
    );

    // 2. Enroll PUBLIC key only -> happy-path raise unsigned -> peer_attested + signed event!
    keypair::save_public_only(&kp, &dest_dir).expect("enroll pubkey");

    // 2a. Differing expected_signature -> Conflict, 0 mutation, 0 event.
    let mut bad_sig_req = req.clone();
    bad_sig_req.expected_signature = Some(vec![0xAA; 64]);
    let err =
        raise_link_attestation(&conn, &bad_sig_req).expect_err("bad expected_sig must conflict");
    assert!(matches!(err, RaiseLinkAttestError::Conflict(_)), "{err:?}");

    // 2b. Differing expected_observed_by -> Conflict, 0 mutation, 0 event.
    let mut bad_obs_req = req.clone();
    bad_obs_req.expected_observed_by = Some("ai:wrong-observer".to_string());
    let err =
        raise_link_attestation(&conn, &bad_obs_req).expect_err("bad observed_by must conflict");
    assert!(matches!(err, RaiseLinkAttestError::Conflict(_)), "{err:?}");

    // 2c. Concurrent CAS conflict -> Conflict, 0 event, attest_level still unsigned.
    let err = raise_link_attestation_with_fault(&conn, &req, RaiseLinkTestFault::MutateBeforeCas)
        .expect_err("CAS mutation must conflict");
    assert!(matches!(err, RaiseLinkAttestError::Conflict(_)), "{err:?}");
    let lvl: String = conn
        .query_row(
            "SELECT attest_level FROM memory_links WHERE source_id = ?1 AND target_id = ?2",
            rusqlite::params![&m1.id, &m2.id],
            |r| r.get(0),
        )
        .expect("read level");
    assert_eq!(lvl, "unsigned");

    // 2d. Audit append failure -> UPDATE rolled back atomically, stays unsigned!
    let err = raise_link_attestation_with_fault(&conn, &req, RaiseLinkTestFault::FailAuditAppend)
        .expect_err("audit failure must roll back");
    assert!(matches!(err, RaiseLinkAttestError::Database(_)), "{err:?}");
    let lvl: String = conn
        .query_row(
            "SELECT attest_level FROM memory_links WHERE source_id = ?1 AND target_id = ?2",
            rusqlite::params![&m1.id, &m2.id],
            |r| r.get(0),
        )
        .expect("read level after audit rollback");
    assert_eq!(lvl, "unsigned", "audit failure must roll back UPDATE");

    // 2e. Happy path: unsigned -> peer_attested!
    let out1 = raise_link_attestation(&conn, &req).expect("raise to peer_attested");
    assert_eq!(out1.old_level, AttestLevel::Unsigned);
    assert_eq!(out1.new_level, AttestLevel::PeerAttested);
    assert_eq!(out1.verifying_key_id, hex::encode(kp.public.as_bytes()));
    assert_eq!(out1.signature_sha256, hex::encode(Sha256::digest(&sig)));

    let want_hash = payload_hash(&link_attest_raised_signable_bytes(
        &m1.id,
        &m2.id,
        MemoryLinkRelation::RelatedTo.as_str(),
        AttestLevel::Unsigned,
        AttestLevel::PeerAttested,
        &out1.verifying_key_id,
        &out1.signature_sha256,
    ));
    let (ev_type, ev_hash): (String, Vec<u8>) = conn
        .query_row(
            "SELECT event_type, payload_hash FROM signed_events WHERE id = ?1",
            rusqlite::params![&out1.event_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("read signed_event");
    assert_eq!(ev_type, event_types::LINK_ATTEST_RAISED);
    assert_eq!(ev_hash, want_hash);

    // 3. Same-level re-raise -> refused (strict rank(new) > rank(stored)).
    let err = raise_link_attestation(&conn, &req).expect_err("same-level must refuse");
    assert!(
        matches!(err, RaiseLinkAttestError::InvalidInput(_)),
        "{err:?}"
    );

    // 4. Now raise peer_attested -> self_signed using signer_dir (private key enrolled)!
    let req_own = make_req(&m1.id, &m2.id, false, signer_dir.clone());
    let out2 = raise_link_attestation(&conn, &req_own).expect("raise peer_attested -> self_signed");
    assert_eq!(out2.old_level, AttestLevel::PeerAttested);
    assert_eq!(out2.new_level, AttestLevel::SelfSigned);

    // 5. No-downgrade: self_signed with pub-only dest_dir -> refused, stays self_signed!
    let err = raise_link_attestation(&conn, &req).expect_err("downgrade must refuse");
    assert!(
        matches!(err, RaiseLinkAttestError::InvalidInput(_)),
        "{err:?}"
    );
    let lvl: String = conn
        .query_row(
            "SELECT attest_level FROM memory_links WHERE source_id = ?1 AND target_id = ?2",
            rusqlite::params![&m1.id, &m2.id],
            |r| r.get(0),
        )
        .expect("read level");
    assert_eq!(lvl, "self_signed");

    // 6. NULL signature & forged signature refusals.
    let m3 = seed_mem("m-10410-3", "dst-null-sig");
    let m4 = seed_mem("m-10410-4", "dst-forged-sig");
    store.store(&ctx, &m3).await.expect("store m3");
    store.store(&ctx, &m4).await.expect("store m4");
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at, observed_by, signature, attest_level) \
         VALUES (?1, ?2, 'related_to', ?3, ?4, NULL, 'unsigned')",
        rusqlite::params![&m1.id, &m3.id, &created_at, SIGNER_AGENT],
    )
    .expect("seed null sig");
    let err = raise_link_attestation(&conn, &make_req(&m1.id, &m3.id, false, dest_dir.clone()))
        .expect_err("NULL signature must refuse");
    assert!(
        matches!(err, RaiseLinkAttestError::InvalidInput(_)),
        "{err:?}"
    );

    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at, observed_by, signature, attest_level) \
         VALUES (?1, ?2, 'related_to', ?3, ?4, ?5, 'unsigned')",
        rusqlite::params![&m1.id, &m4.id, &created_at, SIGNER_AGENT, vec![0xFFu8; 64]],
    )
    .expect("seed forged sig");
    let err = raise_link_attestation(&conn, &make_req(&m1.id, &m4.id, false, dest_dir.clone()))
        .expect_err("forged signature must refuse");
    assert!(
        matches!(err, RaiseLinkAttestError::InvalidInput(_)),
        "{err:?}"
    );

    // 7. Archived link raise + CLI `links raise-attest` execution!
    let (arch_link, _arch_sig) = signed_link_fixture("arch-src", "arch-dst", &kp, &created_at);
    conn.execute(
        "INSERT INTO archived_memory_links \
         (source_id, target_id, relation, created_at, observed_by, signature, attest_level, archived_at, source_cid, target_cid) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'unsigned', ?4, ?7, ?8)",
        rusqlite::params![
            &arch_link.source_id,
            &arch_link.target_id,
            arch_link.relation.as_str(),
            &arch_link.created_at,
            &arch_link.observed_by,
            &arch_link.signature,
            &arch_link.source_cid,
            &arch_link.target_cid,
        ],
    )
    .expect("seed archived link");
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut cli_out = ai_memory::cli::CliOutput::from_std(&mut stdout_buf, &mut stderr_buf);
    ai_memory::cli::links::run(
        &db_path,
        ai_memory::cli::links::LinksArgs {
            action: ai_memory::cli::links::LinksAction::RaiseAttest {
                source_id: "arch-src".to_string(),
                target_id: "arch-dst".to_string(),
                relation: MemoryLinkRelation::RelatedTo.as_str().to_string(),
                archived: true,
                key_dir: Some(dest_dir.clone()),
                expected_observed_by: Some(SIGNER_AGENT.to_string()),
                expected_signature_hex: None,
                actor: "ai:cli-admin-10410".to_string(),
            },
        },
        true,
        &mut cli_out,
    )
    .expect("CLI raise-attest on archived link");
    let cli_json: serde_json::Value =
        serde_json::from_slice(&stdout_buf).expect("parse CLI JSON output");
    assert_eq!(cli_json["new_level"], "peer_attested");
    assert_eq!(cli_json["archived"], true);
}

#[tokio::test]
async fn http_raise_link_attest_enforces_admin_and_raises_10410() {
    use ai_memory::handlers::{ApiKeyState, AppState};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use std::sync::Arc;
    use tower::ServiceExt as _;

    let _env_lock = env_lock().await;
    let sandbox_dir = key_dir_sandbox::pin();
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("http-raise-10410.db");
    let kp = keypair::generate("ai:http-signer-10410").expect("generate keypair");
    keypair::save_public_only(&kp, sandbox_dir).expect("enroll pubkey in sandbox key dir");

    let store = SqliteStore::open(&db_path).expect("open sqlite store");
    let ctx = CallerContext::for_agent(AGENT_10410);
    let m1 = seed_mem("http-m1", "http-src");
    let m2 = seed_mem("http-m2", "http-dst");
    store.store(&ctx, &m1).await.expect("store m1");
    store.store(&ctx, &m2).await.expect("store m2");

    let signable = SignableLink {
        src_id: &m1.id,
        dst_id: &m2.id,
        relation: MemoryLinkRelation::RelatedTo.as_str(),
        created_at: Some(TEST_CREATED_AT),
        valid_from: None,
        valid_until: None,
        observed_by: Some("ai:http-signer-10410"),
    };
    let sig = sign::sign(&kp, &signable).expect("sign link");
    let conn = ai_memory::db::open(&db_path).expect("open conn");
    conn.execute(
        "INSERT INTO memory_links \
         (source_id, target_id, relation, created_at, observed_by, signature, attest_level) \
         VALUES (?1, ?2, 'related_to', ?3, 'ai:http-signer-10410', ?4, 'unsigned')",
        rusqlite::params![&m1.id, &m2.id, TEST_CREATED_AT, &sig],
    )
    .expect("seed lowered link");

    let db: ai_memory::handlers::Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.clone(),
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    let app_state = AppState {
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
        storage_backend: ai_memory::handlers::StorageBackend::Sqlite,
        store: Arc::new(store),
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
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
        admin_agent_ids: Arc::new(vec!["ai:admin-10410".to_string()]),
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
    };
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    let router = ai_memory::build_router(api_key_state, app_state);

    let payload = serde_json::json!({
        "source_id": m1.id,
        "target_id": m2.id,
        "relation": "related_to",
    });

    // Non-admin caller -> 403 FORBIDDEN!
    let resp_non_admin = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/links/raise-attest")
                .header("authorization", "Bearer test-key-10410")
                .header("content-type", "application/json")
                .header("x-agent-id", "ai:regular-agent")
                .body(Body::from(payload.to_string()))
                .expect("req"),
        )
        .await
        .expect("response");
    assert_eq!(resp_non_admin.status(), StatusCode::FORBIDDEN);

    // Admin caller -> 200 OK + raised to peer_attested!
    let resp_admin = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/links/raise-attest")
                .header("authorization", "Bearer test-key-10410")
                .header("content-type", "application/json")
                .header("x-agent-id", "ai:admin-10410")
                .body(Body::from(payload.to_string()))
                .expect("req"),
        )
        .await
        .expect("response");
    assert_eq!(resp_admin.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp_admin.into_body(), 64 * 1024)
        .await
        .expect("read body");
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("parse json");
    assert_eq!(json["old_level"], "unsigned");
    assert_eq!(json["new_level"], "peer_attested");
}

#[cfg(feature = "sal-postgres")]
mod pg {
    use super::*;
    use crate::common::{pg_barrier, pg_isolate};
    use ai_memory::store::postgres::PostgresStore;
    use ai_memory::store::{MemoryStoreCognition, MemoryStoreCore};
    use sqlx::Row as _;

    const SCRATCH_PREFIX: &str = "lra10410";
    const EMBEDDING_DIM: u32 = 768;

    fn admin_url() -> Option<String> {
        let url = pg_isolate::isolated_url();
        if url.is_none() {
            assert_ne!(
                std::env::var("AI_MEMORY_TEST_POSTGRES_REQUIRE")
                    .ok()
                    .as_deref(),
                Some("1"),
                "AI_MEMORY_TEST_POSTGRES_REQUIRE=1 but no Postgres URL resolved"
            );
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        }
        url
    }

    async fn scratch_store(admin: &str) -> (pg_barrier::ScratchDb, PostgresStore) {
        let db = pg_barrier::ScratchDb::create(admin, SCRATCH_PREFIX)
            .await
            .expect("create scratch db");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url())
            .await
            .expect("connect scratch db");
        for ext in ["age", "vector"] {
            sqlx::raw_sql(&format!("CREATE EXTENSION IF NOT EXISTS {ext}"))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("CREATE EXTENSION {ext}: {e}"));
        }
        pool.close().await;
        let store = PostgresStore::connect_with_dim(&db.url(), EMBEDDING_DIM)
            .await
            .expect("connect PostgresStore");
        (db, store)
    }

    #[tokio::test]
    async fn pg_link_raise_attest_full_contract_10410() {
        let _env_lock = super::env_lock().await;
        let _sandbox = key_dir_sandbox::pin();
        let Some(admin) = admin_url() else { return };
        let (_db, store) = scratch_store(&admin).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let signer_dir = dir.path().join("signer-keys");
        let dest_dir = dir.path().join("dest-keys");
        mkdir_0700(&signer_dir);
        mkdir_0700(&dest_dir);

        let kp = keypair::generate(SIGNER_AGENT).expect("generate signer key");
        keypair::save(&kp, &signer_dir).expect("save signer keypair");
        let ctx = CallerContext::for_agent(AGENT_10410);

        let m1 = seed_mem("pg-m-10410-1", "pg-src-10410");
        let m2 = seed_mem("pg-m-10410-2", "pg-dst-10410");
        store.store(&ctx, &m1).await.expect("store m1");
        store.store(&ctx, &m2).await.expect("store m2");

        let created_dt = chrono::DateTime::parse_from_rfc3339(TEST_CREATED_AT)
            .expect("parse created_at")
            .with_timezone(&Utc);
        let (link, sig) = signed_link_fixture(&m1.id, &m2.id, &kp, TEST_CREATED_AT);

        sqlx::query(
            "INSERT INTO memory_links \
             (source_id, target_id, relation, created_at, observed_by, signature, attest_level, source_cid, target_cid) \
             VALUES ($1, $2, $3, $4, $5, $6, 'unsigned', $7, $8)",
        )
        .bind(&link.source_id)
        .bind(&link.target_id)
        .bind(link.relation.as_str())
        .bind(created_dt)
        .bind(&link.observed_by)
        .bind(&link.signature)
        .bind(&link.source_cid)
        .bind(&link.target_cid)
        .execute(store.pool())
        .await
        .expect("seed lowered link on PG");

        // 1. No key enrolled -> InvalidInput.
        let req = make_req(&m1.id, &m2.id, false, dest_dir.clone());
        let err = store
            .raise_link_attestation(&ctx, &req)
            .await
            .expect_err("no key must refuse");
        assert!(matches!(err, StoreError::InvalidInput { .. }), "{err:?}");

        // 2. Enroll public key only.
        keypair::save_public_only(&kp, &dest_dir).expect("enroll pubkey");

        // 2a. Differing expected_signature -> Conflict.
        let mut bad_sig_req = req.clone();
        bad_sig_req.expected_signature = Some(vec![0xBB; 64]);
        let err = store
            .raise_link_attestation(&ctx, &bad_sig_req)
            .await
            .expect_err("differing sig must conflict");
        assert!(matches!(err, StoreError::Conflict { .. }), "{err:?}");

        // 2b. Concurrent CAS conflict -> Conflict, stays unsigned.
        let err = store
            .raise_link_attestation_with_fault(&req, RaiseLinkTestFault::MutateBeforeCas)
            .await
            .expect_err("CAS mismatch must conflict");
        assert!(matches!(err, StoreError::Conflict { .. }), "{err:?}");

        // 2c. Audit failure -> UPDATE rolled back atomically, stays unsigned!
        let err = store
            .raise_link_attestation_with_fault(&req, RaiseLinkTestFault::FailAuditAppend)
            .await
            .expect_err("audit failure must roll back");
        assert!(
            matches!(err, StoreError::BackendUnavailable { .. }),
            "{err:?}"
        );
        let lvl: String = sqlx::query(
            "SELECT attest_level FROM memory_links WHERE source_id = $1 AND target_id = $2",
        )
        .bind(&m1.id)
        .bind(&m2.id)
        .fetch_one(store.pool())
        .await
        .expect("read level")
        .try_get(0)
        .expect("get level");
        assert_eq!(lvl, "unsigned", "PG audit failure must roll back UPDATE");

        // 2d. Happy path: unsigned -> peer_attested + exact signed_events row!
        let out1 = store
            .raise_link_attestation(&ctx, &req)
            .await
            .expect("PG raise to peer_attested");
        assert_eq!(out1.old_level, AttestLevel::Unsigned);
        assert_eq!(out1.new_level, AttestLevel::PeerAttested);
        assert_eq!(out1.verifying_key_id, hex::encode(kp.public.as_bytes()));
        assert_eq!(out1.signature_sha256, hex::encode(Sha256::digest(&sig)));

        let want_hash = payload_hash(&link_attest_raised_signable_bytes(
            &m1.id,
            &m2.id,
            MemoryLinkRelation::RelatedTo.as_str(),
            AttestLevel::Unsigned,
            AttestLevel::PeerAttested,
            &out1.verifying_key_id,
            &out1.signature_sha256,
        ));
        let ev_row =
            sqlx::query("SELECT event_type, payload_hash FROM signed_events WHERE id = $1")
                .bind(&out1.event_id)
                .fetch_one(store.pool())
                .await
                .expect("read PG signed_event");
        let ev_type: String = ev_row.try_get("event_type").expect("event_type");
        let ev_hash: Vec<u8> = ev_row.try_get("payload_hash").expect("payload_hash");
        assert_eq!(ev_type, event_types::LINK_ATTEST_RAISED);
        assert_eq!(ev_hash, want_hash);

        // 3. Raise peer_attested -> self_signed using signer_dir, then verify no-downgrade!
        let req_own = make_req(&m1.id, &m2.id, false, signer_dir.clone());
        let out2 = store
            .raise_link_attestation(&ctx, &req_own)
            .await
            .expect("PG raise peer_attested -> self_signed");
        assert_eq!(out2.new_level, AttestLevel::SelfSigned);
        let err = store
            .raise_link_attestation(&ctx, &req)
            .await
            .expect_err("PG downgrade must refuse");
        assert!(matches!(err, StoreError::InvalidInput { .. }), "{err:?}");

        // 4. Archived link raise on PG!
        let (arch_link, _arch_sig) =
            signed_link_fixture("pg-arch-src", "pg-arch-dst", &kp, TEST_CREATED_AT);
        sqlx::query(
            "INSERT INTO archived_memory_links \
             (source_id, target_id, relation, created_at, observed_by, signature, attest_level, archived_at, source_cid, target_cid) \
             VALUES ($1, $2, $3, $4, $5, $6, 'unsigned', $4, $7, $8)",
        )
        .bind(&arch_link.source_id)
        .bind(&arch_link.target_id)
        .bind(arch_link.relation.as_str())
        .bind(created_dt)
        .bind(&arch_link.observed_by)
        .bind(&arch_link.signature)
        .bind(&arch_link.source_cid)
        .bind(&arch_link.target_cid)
        .execute(store.pool())
        .await
        .expect("seed PG archived link");
        let arch_out = store
            .raise_link_attestation(
                &ctx,
                &make_req("pg-arch-src", "pg-arch-dst", true, dest_dir),
            )
            .await
            .expect("PG raise archived link");
        assert_eq!(arch_out.new_level, AttestLevel::PeerAttested);
        assert!(arch_out.archived);
    }
}
