// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Patch 5 (`v1.0.5`, `#10830`) Wave 3C integration & regression test suite.
//!
//! Covers all 16 Wave 3C P2/P3 items (`SEC-P2-1..6`, `SEC-P3-1..2`,
//! `STD2-P2-1..2`, `S3-P2-1..4`, `STD5-P2-9..12`) across security primitives,
//! SQLite storage, HTTP handlers, MCP tools, CLI read-only audit verification,
//! and `asi-hard`/`enterprise-federation` posture controls.
//! Live PostgreSQL 19 coverage lives in `tests/p5_w3c_pg_live_10830.rs`.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use ai_memory::approvals::signed::parse_approval_threshold;
use ai_memory::checkpoints::{resolution_signable_v2, sign_resolution_into, verify as verify_cp};
use ai_memory::config::{AppConfig, FeatureTier, ResolvedScoring, ResolvedTtl, VerifyConfig};
use ai_memory::daemon_runtime::enterprise_posture::evaluate_with_policy;
use ai_memory::effective_policy::{EffectivePolicy, EnvSnapshot};
use ai_memory::federation::receive_auth::{
    CheckpointResolutionAuthz, authorize_remote_checkpoint_resolution_v2_any,
};
use ai_memory::governance::audit::{
    RESTORE_SANCTION_LOG_MAX_BYTES, ReAnchorCheckpointError, VerifyFailureKind,
    build_signed_reanchor_checkpoint_with_signer, build_signed_reanchor_checkpoint_with_suite,
    verify_reanchor_checkpoint_with_detached_verifier, verify_reanchor_checkpoint_with_suite,
    verify_since,
};
use ai_memory::governance::capability::{
    CapReject, CapRequest, CapabilityConfig, Caveat, IssuerConfig, OpLevel, capability_from_file,
    mint_with_secret, read_root_secret, verify as verify_cap, write_root_secret,
};
use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
use ai_memory::handlers::record_stop_http::init_app_record_stop_flag;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::identity::attest::set_require_agent_attestation_for_test;
use ai_memory::identity::keypair::generate as generate_keypair;
use ai_memory::identity::object_owner::MutationPrincipal;
use ai_memory::identity::sign::{
    SignableCheckpointResolution, SignableEpochManifest, SignableLink, SignableLinkV2,
    SignableSignal, SignableSignalV2, canonical_cbor, checkpoint_condition_sha256, sign,
    sign_checkpoint_resolution, sign_checkpoint_resolution_v2, sign_epoch, sign_link_v2,
    sign_signal, sign_signal_v2, signal_reference_ids_sha256, verify_epoch,
};
use ai_memory::identity::suite::{SuiteError, SuiteId};
use ai_memory::identity::verify::{
    verify_checkpoint_resolution_v2_or_v1, verify_link_v2_or_v1, verify_signal_v2_or_v1,
};
use ai_memory::models::{Checkpoint, CheckpointState, ConditionType, Memory, MemoryKind};
use ai_memory::security_profile::{PINNED_KNOB_COUNT, SecurityPosture, pinned_knobs};
use ai_memory::tls::{
    FingerprintAllowlistVerifier, FingerprintPinServerVerifier, PinnedFingerprints,
    UnpinnedHostPolicy,
};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use ed25519_dalek::Signer as _;
use rustls::client::danger::ServerCertVerifier as _;
use rustls::server::danger::ClientCertVerifier as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt;

const HEADER_AGENT_ID: &str = "x-agent-id";

fn make_memory(id: &str, ns: &str, title: &str, content: &str, agent_id: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        namespace: ns.to_string(),
        memory_kind: MemoryKind::Observation,
        title: title.to_string(),
        content: content.to_string(),
        metadata: json!({ "agent_id": agent_id }),
        created_at: now.clone(),
        updated_at: now,
        ..Memory::default()
    }
}

fn build_test_app_state(db_path: &std::path::Path) -> (AppState, Db) {
    let conn = ai_memory::db::open(db_path).expect("open sqlite");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(db_path).expect("open SqliteStore"));
    let app_state = AppState {
        db: db.clone(),
        resolved_ttl: Arc::new(ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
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
        admin_agent_ids: Arc::new(vec!["admin-w3c".to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(EnrolledAgentKeys::default()),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    init_app_record_stop_flag(&app_state);
    (app_state, db)
}

/// SEC-P2-1 & SEC-P2-6: `.caproot` dir guard, `IssuerConfig` drop/zeroize,
/// and bounded file reads on `.caproot` and capability token files.
#[test]
fn sec_p2_1_and_6_caproot_guards_and_file_size_caps() {
    let dir = tempfile::Builder::new()
        .prefix("w3c-caproot-")
        .tempdir()
        .expect("tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }

    let path = write_root_secret(dir.path(), "ai:w3c").expect("write caproot");
    let secret = read_root_secret(dir.path(), "ai:w3c").expect("read caproot");
    assert_eq!(secret.len(), 32);

    // Construct and drop IssuerConfig (verifies Drop zeroize impl runs cleanly).
    let signing = ed25519_dalek::SigningKey::from_bytes(&[0x31u8; 32]);
    let cfg = IssuerConfig {
        pubkey: signing.verifying_key(),
        root_secret: secret,
        max_op: OpLevel::Admin,
        namespace_prefix: None,
    };
    drop(cfg);

    // Oversized caproot (> 8 KiB) must fail closed without OOM.
    let big_caproot = dir.path().join("ai:oversized.caproot");
    std::fs::write(&big_caproot, vec![0x42u8; 16 * 1024]).expect("write big caproot");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&big_caproot, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
    }
    assert!(
        read_root_secret(dir.path(), "ai:oversized").is_err(),
        "oversized .caproot must fail closed"
    );

    // Oversized capability token file (> 8 KiB) must fail closed.
    let big_token = dir.path().join("big.cap");
    std::fs::write(&big_token, vec![b'A'; 16 * 1024]).expect("write big token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&big_token, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
    }
    assert!(
        capability_from_file(&big_token).is_err(),
        "oversized capability file must fail closed"
    );
    assert!(path.exists());
}

/// SEC-P2-2: keyed-HMAC constant-time secret equality.
#[test]
fn sec_p2_2_constant_time_secret_eq() {
    use ai_memory_security::constant_time_secret_eq;

    assert!(constant_time_secret_eq(
        b"secret-token-123",
        b"secret-token-123"
    ));
    assert!(constant_time_secret_eq(b"", b""));
    assert!(!constant_time_secret_eq(
        b"secret-token-123",
        b"secret-token-124"
    ));
    assert!(!constant_time_secret_eq(b"short", b"much-longer-secret"));
    assert!(!constant_time_secret_eq(b"", b"non-empty"));
}

/// SEC-P2-3: Macaroon `mint_with_secret` and `verify` BOTH require `Caveat::ExpiresAt`.
#[test]
fn sec_p2_3_macaroon_requires_expires_at_in_mint_and_verify() {
    let signing = ed25519_dalek::SigningKey::from_bytes(&[0x31u8; 32]);
    let root_secret = [0x44u8; 32];

    // Mint WITHOUT Caveat::ExpiresAt MUST fail.
    let err = mint_with_secret(
        &signing,
        &root_secret,
        "ai:issuer",
        "root-no-exp",
        vec![Caveat::NamespacePrefix("team/a".to_string())],
    )
    .expect_err("mint_with_secret without ExpiresAt must be refused");
    assert!(
        err.to_string().to_ascii_lowercase().contains("expires"),
        "unexpected error: {err}"
    );

    // Mint WITH Caveat::ExpiresAt succeeds and verifies before expiry, rejects after expiry.
    let token = mint_with_secret(
        &signing,
        &root_secret,
        "ai:issuer",
        "root-with-exp",
        vec![
            Caveat::NamespacePrefix("team/a".to_string()),
            Caveat::ExpiresAt(2_000_000_000),
        ],
    )
    .expect("mint with ExpiresAt must succeed");

    let mut issuers = BTreeMap::new();
    issuers.insert(
        "ai:issuer".to_string(),
        IssuerConfig {
            pubkey: signing.verifying_key(),
            root_secret: root_secret.to_vec(),
            max_op: OpLevel::Admin,
            namespace_prefix: None,
        },
    );
    let cfg = CapabilityConfig {
        enabled: true,
        issuers,
    };
    let req = CapRequest {
        namespace: "team/a".to_string(),
        action: "Reflect".to_string(),
        agent_id: "alice".to_string(),
        now: 1_900_000_000,
    };
    verify_cap(&token, &cfg, &req).expect("valid token before expiry must verify");

    let expired_req = CapRequest {
        now: 2_000_000_001,
        ..req
    };
    assert_eq!(
        verify_cap(&token, &cfg, &expired_req).unwrap_err(),
        CapReject::Expired
    );
}

/// SEC-P2-4: SQLite private-ID existence oracle closure and HTTP update body-agent-id
/// 403 mismatch.
#[tokio::test]
async fn sec_p2_4_sqlite_private_id_oracle_and_update_mismatch_403() {
    let dir = tempfile::Builder::new()
        .prefix("w3c-sec-p2-4-")
        .tempdir()
        .expect("tempdir");
    let db_path = dir.path().join("test.db");
    let (app_state, db) = build_test_app_state(&db_path);

    let mut private_mem = make_memory(
        "priv-0001-aaaa-bbbb",
        "ns/sec",
        "alice private secret",
        "private content",
        "alice",
    );
    private_mem.metadata["scope"] = json!("private");

    {
        let guard = db.lock().await;
        ai_memory::db::insert(&guard.0, &private_mem).expect("insert private memory");

        // Direct storage helper: unauthorized caller gets None on BOTH exact ID and prefix!
        assert!(
            ai_memory::db::resolve_id_for_caller(&guard.0, "priv-0001-aaaa-bbbb", "bob")
                .expect("resolve exact")
                .is_none(),
            "unauthorized exact ID must return None (no existence oracle)"
        );
        assert!(
            ai_memory::db::resolve_id_for_caller(&guard.0, "priv-0001", "bob")
                .expect("resolve prefix")
                .is_none(),
            "unauthorized prefix must return None (no existence oracle)"
        );
        // Owner gets exact match.
        let found = ai_memory::db::resolve_id_for_caller(&guard.0, "priv-0001", "alice")
            .expect("resolve owner prefix")
            .expect("owner must see own private memory");
        assert_eq!(found.id, "priv-0001-aaaa-bbbb");
    }

    let router = ai_memory::build_router(ApiKeyState::default(), app_state);

    // Unauthorized GET on private memory returns 404 (indistinguishable from missing).
    let get_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/memories/priv-0001-aaaa-bbbb")
                .header(HEADER_AGENT_ID, "bob")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::NOT_FOUND);

    // Unauthorized DELETE on private memory returns 404.
    let del_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/memories/priv-0001-aaaa-bbbb")
                .header(HEADER_AGENT_ID, "bob")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::NOT_FOUND);

    // PUT with mismatched body agent_id vs X-Agent-Id returns 403!
    let mismatch_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/memories/priv-0001-aaaa-bbbb")
                .header(HEADER_AGENT_ID, "alice")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "title": "updated", "agent_id": "imposter" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        mismatch_resp.status(),
        StatusCode::FORBIDDEN,
        "mismatched body agent_id vs header must return 403"
    );
}

/// SEC-P2-5: `verify_since` rejects unsigned lines when a verifying key is supplied.
#[test]
fn sec_p2_5_verify_since_rejects_unsigned_lines_when_key_supplied() {
    let dir = tempfile::Builder::new()
        .prefix("w3c-forensic-verify-")
        .tempdir()
        .expect("tempdir");
    let sk = ed25519_dalek::SigningKey::from_bytes(&[0x55u8; 32]);
    let vk = sk.verifying_key();

    let unsigned_row = ai_memory::governance::audit::ForensicDecision {
        ts: "2026-07-01T00:00:00Z".to_string(),
        actor: "alice".to_string(),
        decision: "allow".to_string(),
        kind: "memory_store".to_string(),
        rule_id: "r1".to_string(),
        payload: json!({}),
        prev_hash: "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        sig: String::new(),
    };
    std::fs::write(
        dir.path().join("forensic-2026-07-01.jsonl"),
        format!("{}\n", serde_json::to_string(&unsigned_row).unwrap()),
    )
    .expect("write unsigned forensic line");

    let report = verify_since(dir.path(), "2026-07-01", Some(&vk)).expect("verify_since");
    let failure = report
        .first_failure
        .expect("unsigned line must fail verification when public_key is supplied");
    assert_eq!(failure.kind, VerifyFailureKind::Signature);
    assert_eq!(RESTORE_SANCTION_LOG_MAX_BYTES, 1024 * 1024);
}

/// SEC-P3-2: Suite-parameterized & generic detached signer/verifier re-anchor checkpoints.
#[test]
fn sec_p3_2_reanchor_suite_and_generic_pqc_hooks() {
    let kp = generate_keypair("witness-w3c").expect("keypair");
    let head_hash = [0xABu8; 32];

    let cp = build_signed_reanchor_checkpoint_with_suite(
        &head_hash,
        42,
        "2026-07-01T00:00:00Z",
        1_750_000_000,
        &kp,
        SuiteId::Ed25519Sha256,
    )
    .expect("build suite reanchor checkpoint");

    let rec = verify_reanchor_checkpoint_with_suite(&cp, &kp.public, SuiteId::Ed25519Sha256)
        .expect("verify with matching suite");
    assert_eq!(rec.prior_head_sequence, 42);
    assert_eq!(rec.new_suite_tag, SuiteId::Ed25519Sha256.tag());

    // Generic PQC hook (simulated future suite tag 0x0201) round-trips and enforces suite tag match.
    let simulated_pqc_tag: u64 = 0x0201;
    let pqc_cp = build_signed_reanchor_checkpoint_with_signer(
        &head_hash,
        99,
        simulated_pqc_tag,
        "2026-07-01T00:01:00Z",
        1_750_000_060,
        &kp,
        |cbor| Ok(Sha256::digest(cbor).to_vec()),
    )
    .expect("build generic PQC reanchor checkpoint");

    let pqc_rec = verify_reanchor_checkpoint_with_detached_verifier(
        &pqc_cp,
        &kp.public,
        simulated_pqc_tag,
        |_rec, cbor, sig| {
            if sig == Sha256::digest(cbor).as_slice() {
                Ok(())
            } else {
                Err(ai_memory::identity::re_anchor::ReAnchorError::SignatureInvalid)
            }
        },
    )
    .expect("verify generic PQC reanchor checkpoint");
    assert_eq!(pqc_rec.new_suite_tag, simulated_pqc_tag);

    // Mismatched expected suite tag fails closed with TagMismatch.
    let err = verify_reanchor_checkpoint_with_detached_verifier(
        &pqc_cp,
        &kp.public,
        SuiteId::Ed25519Sha256.tag(),
        |_, _, _| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ReAnchorCheckpointError::CountersignatureInvalid(
            ai_memory::identity::re_anchor::ReAnchorError::Suite(SuiteError::TagMismatch { .. })
        )
    ));
}

/// STD2-P2-1: SQLite `detect-contradiction` resolves `http_caller` unconditionally,
/// masking other agents' private memories and blocking cross-owner `conserve`.
#[tokio::test]
async fn std2_p2_1_sqlite_detect_contradiction_blocks_cross_owner_conserve() {
    let dir = tempfile::Builder::new()
        .prefix("w3c-std2-p2-1-")
        .tempdir()
        .expect("tempdir");
    let db_path = dir.path().join("test.db");
    let (app_state, db) = build_test_app_state(&db_path);

    let mut m_a = make_memory(
        "contra-a",
        "ns/contra",
        "deploy setting",
        "The production database port is enabled and set to 5432",
        "alice",
    );
    let mut m_b = make_memory(
        "contra-b",
        "ns/contra",
        "deploy setting alt",
        "The production database port is disabled and never set to 5432",
        "alice",
    );
    m_a.metadata["scope"] = json!("shared");
    m_b.metadata["scope"] = json!("shared");
    let mut m_priv = make_memory(
        "contra-priv",
        "ns/contra",
        "alice private",
        "top secret",
        "alice",
    );
    m_priv.metadata["scope"] = json!("private");
    {
        let guard = db.lock().await;
        ai_memory::db::insert(&guard.0, &m_a).expect("insert a");
        ai_memory::db::insert(&guard.0, &m_b).expect("insert b");
        ai_memory::db::insert(&guard.0, &m_priv).expect("insert priv");
    }

    let router = ai_memory::build_router(ApiKeyState::default(), app_state);
    // 1. Bob cannot see alice's private memory via detect-contradiction (masked to 404).
    let priv_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/memories/detect-contradiction")
                .header(HEADER_AGENT_ID, "bob")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "id_a": "contra-priv",
                        "id_b": "contra-b",
                        "conserve": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(priv_resp.status(), StatusCode::NOT_FOUND);

    // 2. Bob (not owner of alice's shared memories) requests conserve=true -> must NOT demote alice's rows!
    let resp = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/memories/detect-contradiction")
                .header(HEADER_AGENT_ID, "bob")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "id_a": "contra-a",
                        "id_b": "contra-b",
                        "conserve": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    if resp.status() == StatusCode::OK {
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_ne!(
            v.get("conserved").and_then(Value::as_bool),
            Some(true),
            "non-owner bob must never conserve alice's memory: {v}"
        );
    } else {
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
}

/// STD2-P2-2: NFKC math-alphanumeric + HTML entity folding in `screen/views.rs`
/// and cycle/hop cap in `compute_skill_version`.
#[test]
fn std2_p2_2_screen_nfkc_html_folding_and_skill_version_cycle_cap() {
    use ai_memory::secret_screen::{ScreenOutcome, screen};

    // Mathematical monospace obfuscated AWS access key: AKIAIOSFODNN7EXAMPLE
    let math_aws = "token = 𝙰𝙺𝙸𝙰𝙸𝙾𝚂𝙵𝙾𝙳𝙽𝙽𝟽𝙴𝚇𝙰𝙼𝙿𝙻𝙴";
    assert!(
        matches!(screen(math_aws), ScreenOutcome::Hit { .. }),
        "NFKC math-alphanumeric obfuscated AWS key must be detected"
    );

    // HTML hex + decimal entity obfuscated AWS access key: AKIAIOSFODNN7EXAMPLE
    let html_aws = "token = &#x41;&#x4b;&#x49;&#x41;IOSFODNN7EXAMPLE";
    assert!(
        matches!(screen(html_aws), ScreenOutcome::Hit { .. }),
        "HTML entity obfuscated AWS key must be detected"
    );

    // Cycle in `supersedes` links must terminate cleanly in `compute_skill_version`.
    let dir = tempfile::Builder::new()
        .prefix("w3c-skill-cycle-")
        .tempdir()
        .expect("tempdir");
    let conn = ai_memory::db::open(&dir.path().join("skills.db")).expect("open");
    let s1 = make_memory("skill-1", "skills", "s1", "body", "alice");
    let s2 = make_memory("skill-2", "skills", "s2", "body", "alice");
    ai_memory::db::insert(&conn, &s1).unwrap();
    ai_memory::db::insert(&conn, &s2).unwrap();
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at) VALUES (?1, ?2, 'supersedes', '2026-07-01T00:00:00Z')",
        rusqlite::params!["skill-1", "skill-2"],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at) VALUES (?1, ?2, 'supersedes', '2026-07-01T00:00:00Z')",
        rusqlite::params!["skill-2", "skill-1"],
    )
    .unwrap();
    let inline_md = "---\nname: cycle-safe-skill\nnamespace: skills\ndescription: tests cycle termination\n---\n\nStep 1: do safe work.\n";
    let res = ai_memory::mcp::tools::skill_register::handle_skill_register(
        &conn,
        &json!({
            "namespace": "skills",
            "inline_skill": inline_md,
            "supersedes": "skill-1"
        }),
        None,
        &MutationPrincipal::Granted,
    );
    assert!(
        res.is_ok(),
        "skill_register over cyclic supersedes chain must terminate cleanly: {res:?}"
    );
}

/// S3-P2-1: `SignableEpochManifest::verify_epoch` requires `_dst` v2 + `verify_strict`.
#[test]
fn s3_p2_1_epoch_manifest_v2_dst_and_strict_verify() {
    let kp = generate_keypair("op-epoch").expect("keypair");
    let digest = [0x77u8; 32];
    let manifest = SignableEpochManifest {
        epoch_seq: 7,
        prior_epoch_id: "ep-6",
        policy_seq: 12,
        policy_digest_hex: "deadbeef",
        content_sha256: &digest,
        created_at: "2026-07-01T00:00:00Z",
    };
    let sig = sign_epoch(&kp, &manifest).expect("sign_epoch");
    verify_epoch(&kp.public, &manifest, &sig).expect("v2 epoch signature must verify");

    // Signing an untagged legacy CBOR map (without `_dst`) MUST fail verify_epoch!
    let legacy_map = ciborium::Value::Map(vec![
        (
            ciborium::Value::Text("epoch_seq".into()),
            ciborium::Value::Integer(7.into()),
        ),
        (
            ciborium::Value::Text("created_at".into()),
            ciborium::Value::Text("2026-07-01T00:00:00Z".into()),
        ),
        (
            ciborium::Value::Text("policy_seq".into()),
            ciborium::Value::Integer(12.into()),
        ),
        (
            ciborium::Value::Text("content_sha256".into()),
            ciborium::Value::Bytes(digest.to_vec()),
        ),
        (
            ciborium::Value::Text("prior_epoch_id".into()),
            ciborium::Value::Text("ep-6".into()),
        ),
        (
            ciborium::Value::Text("policy_digest_hex".into()),
            ciborium::Value::Text("deadbeef".into()),
        ),
    ]);
    let mut legacy_bytes = Vec::new();
    ciborium::ser::into_writer(&legacy_map, &mut legacy_bytes).unwrap();
    let legacy_sig = kp
        .private
        .as_ref()
        .unwrap()
        .sign(&legacy_bytes)
        .to_bytes()
        .to_vec();
    assert!(
        verify_epoch(&kp.public, &manifest, &legacy_sig).is_err(),
        "untagged legacy epoch manifest signature must be rejected"
    );
}

/// S3-P2-2: `SignableSignalV2` binds `reference_ids` & `expires_at`;
/// `SignableCheckpointResolutionV2` binds `condition` & `resolution_note`.
#[test]
fn s3_p2_2_signal_v2_and_checkpoint_v2_commit_new_fields() {
    let kp = generate_keypair("agent-v2").expect("keypair");
    let pk = kp.public.to_bytes();
    let body_hash = [0x11u8; 32];
    let refs_a = json!(["mem-1", "mem-2"]);
    let refs_tampered = json!(["mem-1", "mem-evil"]);
    let refs_hash_a = signal_reference_ids_sha256(&refs_a);
    let refs_hash_tampered = signal_reference_ids_sha256(&refs_tampered);

    let sig_v1 = SignableSignal {
        id: "sig-1",
        namespace: "ns/a",
        from_agent: "agent-v2",
        to_agent: Some("bob"),
        subject: "hello",
        body_sha256: &body_hash,
        signal_type: "notify",
        in_reply_to: None,
        correlation_id: None,
        created_at: 1_750_000_000,
    };
    let sig_v2 = SignableSignalV2 {
        v1: sig_v1.clone(),
        reference_ids_sha256: &refs_hash_a,
        expires_at: Some(1_750_003_600),
    };
    let signature_v2 = sign_signal_v2(&kp, &sig_v2).expect("sign signal v2");
    assert!(verify_signal_v2_or_v1(&sig_v2, &signature_v2, &pk));
    let tampered_refs = SignableSignalV2 {
        reference_ids_sha256: &refs_hash_tampered,
        ..sig_v2.clone()
    };
    assert!(!verify_signal_v2_or_v1(&tampered_refs, &signature_v2, &pk));
    let tampered_exp = SignableSignalV2 {
        expires_at: Some(1_999_999_999),
        ..sig_v2.clone()
    };
    assert!(!verify_signal_v2_or_v1(&tampered_exp, &signature_v2, &pk));
    let signature_v1 = sign_signal(&kp, &sig_v1).expect("sign signal v1");
    assert!(verify_signal_v2_or_v1(&sig_v2, &signature_v1, &pk));

    // Checkpoint resolution v2
    let mut cp = Checkpoint {
        id: "cp-v2-1".to_string(),
        namespace: "ns/a".to_string(),
        title: "release gate".to_string(),
        condition_type: ConditionType::Approval,
        condition: json!({"quorum": 2, "scope": "prod"}),
        state: CheckpointState::Resolved,
        created_by: "alice".to_string(),
        resolved_by: Some("agent-v2".to_string()),
        resolution: Some("approved".to_string()),
        resolution_note: Some("verified sha256".to_string()),
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: 1_750_000_000,
        deadline_at: None,
        resolved_at: Some(1_750_000_010),
        metadata: Value::Null,
    };
    sign_resolution_into(&mut cp, &kp).expect("sign_resolution_into v2");
    assert!(verify_cp(&cp), "untampered v2 checkpoint must verify");

    let cond_hash = checkpoint_condition_sha256(&cp.condition);
    let signable_v2 = resolution_signable_v2(&cp, &cond_hash);
    assert!(matches!(
        authorize_remote_checkpoint_resolution_v2_any(
            &signable_v2,
            &cp.signature,
            &[kp.public],
            true
        ),
        CheckpointResolutionAuthz::Accept(_)
    ));

    let mut bad_cond = cp.clone();
    bad_cond.condition = json!({"quorum": 1, "scope": "evil"});
    assert!(!verify_cp(&bad_cond), "tampered condition must fail verify");

    let mut bad_note = cp.clone();
    bad_note.resolution_note = Some("forged note".to_string());
    assert!(
        !verify_cp(&bad_note),
        "tampered resolution_note must fail verify"
    );

    let cp_v1 = SignableCheckpointResolution {
        checkpoint_id: &cp.id,
        namespace: &cp.namespace,
        state: cp.state.as_str(),
        resolved_by: "agent-v2",
        resolution: cp.resolution.as_deref(),
        resolved_at: 1_750_000_010,
    };
    let legacy_cp_sig = sign_checkpoint_resolution(&kp, &cp_v1).expect("sign cp v1");
    assert!(verify_checkpoint_resolution_v2_or_v1(
        &signable_v2,
        &legacy_cp_sig,
        &pk
    ));
    let _ = sign_checkpoint_resolution_v2(&kp, &signable_v2).expect("sign cp v2");
}

/// S3-P2-3: `open_existing_read_only` refuses missing DBs without creating files
/// on disk and opens 0444 DBs cleanly.
#[test]
fn s3_p2_3_read_only_audit_open_never_creates_or_mutates_db() {
    let dir = tempfile::Builder::new()
        .prefix("w3c-s3-p2-3-")
        .tempdir()
        .expect("tempdir");
    let missing = dir.path().join("does-not-exist.db");
    assert!(
        ai_memory::db::open_existing_read_only(&missing).is_err(),
        "missing DB must fail read-only open"
    );
    assert!(
        !missing.exists(),
        "read-only open must NEVER create a missing DB file on disk"
    );

    let ro_db = dir.path().join("readonly.db");
    let conn = ai_memory::db::open(&ro_db).expect("create db");
    drop(conn);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ro_db, std::fs::Permissions::from_mode(0o444))
            .expect("chmod 0444");
    }
    let ro_conn = ai_memory::db::open_existing_read_only(&ro_db)
        .expect("read-only open of 0444 DB must succeed");
    let count: i64 = ro_conn
        .query_row("SELECT COUNT(*) FROM signed_events", [], |r| r.get(0))
        .expect("query signed_events read-only");
    assert!(count >= 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ro_db, std::fs::Permissions::from_mode(0o644)).ok();
    }
}

/// S3-P2-4: `SignableLinkV2` binds `source_cid` & `target_cid` AND strict
/// attestation fails closed on unsigned `reflects_on` edges.
#[test]
fn s3_p2_4_signable_link_v2_and_strict_reflects_on_fail_closed() {
    let kp = generate_keypair("link-v2-agent").expect("keypair");
    let v1 = SignableLink {
        src_id: "src-1",
        dst_id: "dst-1",
        relation: "derived_from",
        observed_by: Some("link-v2-agent"),
        created_at: Some("2026-07-01T00:00:00+00:00"),
        valid_from: Some("2026-07-01T00:00:00+00:00"),
        valid_until: None,
    };
    let v2 = SignableLinkV2 {
        v1: v1.clone(),
        source_cid: Some("cid-src-aaa"),
        target_cid: Some("cid-dst-bbb"),
    };
    let sig_v2 = sign_link_v2(&kp, &v2).expect("sign link v2");
    verify_link_v2_or_v1(&kp.public, &v2, &sig_v2).expect("untampered v2 link must verify");

    let tampered_src = SignableLinkV2 {
        source_cid: Some("cid-src-evil"),
        ..v2.clone()
    };
    assert!(verify_link_v2_or_v1(&kp.public, &tampered_src, &sig_v2).is_err());
    let tampered_tgt = SignableLinkV2 {
        target_cid: None,
        ..v2.clone()
    };
    assert!(verify_link_v2_or_v1(&kp.public, &tampered_tgt, &sig_v2).is_err());

    let sig_v1 = sign(&kp, &v1).expect("sign link v1");
    assert_ne!(canonical_cbor(&v1).unwrap(), [] as [u8; 0]);
    verify_link_v2_or_v1(&kp.public, &v2, &sig_v1).expect("legacy v1 link must verify");

    // SQLite reflect_with_hooks MUST fail closed under strict attestation when keypair is None.
    let dir = tempfile::Builder::new()
        .prefix("w3c-reflect-strict-")
        .tempdir()
        .expect("tempdir");
    let conn = ai_memory::db::open(&dir.path().join("reflect.db")).expect("open");
    let src = make_memory("rsrc-1", "ns/r", "source fact", "observed fact", "alice");
    ai_memory::db::insert(&conn, &src).unwrap();

    let input = ai_memory::db::ReflectInput {
        source_ids: vec!["rsrc-1".to_string()],
        title: "reflection title".to_string(),
        content: "reflection body".to_string(),
        namespace: Some("ns/r".to_string()),
        tier: ai_memory::models::Tier::Mid,
        agent_id: "alice".to_string(),
        tags: Vec::new(),
        priority: 5,
        confidence: 0.9,
        source: "test".to_string(),
        metadata: json!({}),
    };
    set_require_agent_attestation_for_test(Some(true));
    let strict_err =
        ai_memory::db::reflect_with_hooks(&conn, &input, &ai_memory::db::ReflectHooks::default());
    set_require_agent_attestation_for_test(None);
    assert!(
        strict_err.is_err(),
        "unsigned reflects_on edge MUST fail closed when global strict attestation is enabled"
    );
}

/// STD5-P2-9, STD5-P2-10, STD5-P2-11, STD5-P2-12: posture checks #2, #5, #16, #19, #20,
/// `asi-hard` 41-knob pins (`AI_MEMORY_REQUIRE_API_KEY`, `AI_MEMORY_INFERENCE_EGRESS`),
/// `[verify].require_nonce`, `max_inflight_requests > 0`, and X.509 validity checks.
#[test]
fn std5_p2_9_to_12_posture_and_asi_hard_bridges() {
    let knobs = pinned_knobs();
    assert_eq!(knobs.len(), PINNED_KNOB_COUNT);
    assert!(
        knobs
            .iter()
            .any(|(k, v)| *k == "AI_MEMORY_REQUIRE_API_KEY" && *v == "1")
    );
    assert!(
        knobs
            .iter()
            .any(|(k, v)| *k == "AI_MEMORY_INFERENCE_EGRESS" && *v == "loopback-only")
    );

    let app_cfg = AppConfig::default();
    let bad_api_key = EnvSnapshot::from_pairs([
        ("AI_MEMORY_SECURITY_PROFILE", "asi-hard"),
        ("AI_MEMORY_REQUIRE_API_KEY", "0"),
    ]);
    assert!(
        EffectivePolicy::resolve(&app_cfg, &bad_api_key).is_err(),
        "asi-hard must refuse AI_MEMORY_REQUIRE_API_KEY=0"
    );
    let bad_egress = EnvSnapshot::from_pairs([
        ("AI_MEMORY_SECURITY_PROFILE", "asi-hard"),
        ("AI_MEMORY_INFERENCE_EGRESS", "allow"),
    ]);
    assert!(
        EffectivePolicy::resolve(&app_cfg, &bad_egress).is_err(),
        "asi-hard must refuse AI_MEMORY_INFERENCE_EGRESS=allow"
    );

    let hard_clean = EnvSnapshot::from_pairs([("AI_MEMORY_SECURITY_PROFILE", "asi-hard")]);
    let hard_policy = EffectivePolicy::resolve(&app_cfg, &hard_clean).expect("clean asi-hard");
    assert_eq!(hard_policy.posture, SecurityPosture::AsiHard);
    assert_eq!(
        hard_policy.effective_env("AI_MEMORY_REQUIRE_API_KEY"),
        Some("1")
    );
    assert_eq!(
        hard_policy.effective_env("AI_MEMORY_INFERENCE_EGRESS"),
        Some("loopback-only")
    );

    // STD5-P2-9: Check #16 FAILS when AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS=1.
    let pt_snap = EnvSnapshot::from_pairs([("AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS", "1")]);
    let pt_policy = EffectivePolicy::resolve(&app_cfg, &pt_snap).expect("standard policy");
    let pt_checks = evaluate_with_policy(&app_cfg, &pt_policy);
    let check16 = pt_checks
        .iter()
        .find(|c| c.control.contains("AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS"))
        .expect("check 16");
    assert!(
        !check16.pass,
        "STD5-P2-9: Check #16 MUST fail when AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS=1"
    );

    // STD5-P2-10: parse_approval_threshold + Check #20 threshold enforcement.
    assert_eq!(parse_approval_threshold(None), Ok(1));
    assert_eq!(parse_approval_threshold(Some("")), Ok(1));
    assert_eq!(parse_approval_threshold(Some("3")), Ok(3));
    assert!(parse_approval_threshold(Some("0")).is_err());
    assert!(parse_approval_threshold(Some("bogus")).is_err());

    let high_thr_snap = EnvSnapshot::from_pairs([
        ("AI_MEMORY_SECURITY_PROFILE", "asi-hard"),
        ("AI_MEMORY_APPROVAL_THRESHOLD", "99"),
    ]);
    let high_thr_policy =
        EffectivePolicy::resolve(&app_cfg, &high_thr_snap).expect("resolve policy");
    let thr_checks = evaluate_with_policy(&app_cfg, &high_thr_policy);
    let check20 = thr_checks
        .iter()
        .find(|c| c.control == "R40 escalate producer")
        .expect("check 20");
    assert!(
        !check20.pass,
        "STD5-P2-10: Check #20 MUST fail when enrolled keys < AI_MEMORY_APPROVAL_THRESHOLD"
    );

    // STD5-P2-12: Check #2 fails when max_inflight_requests = 0; Check #5 fails when [verify].require_nonce = false.
    let zero_inflight_snap = EnvSnapshot::from_pairs([
        ("AI_MEMORY_SECURITY_PROFILE", "asi-hard"),
        ("AI_MEMORY_MAX_INFLIGHT_REQUESTS", "0"),
    ]);
    let zero_inflight_policy =
        EffectivePolicy::resolve(&app_cfg, &zero_inflight_snap).expect("resolve policy");
    let inflight_checks = evaluate_with_policy(&app_cfg, &zero_inflight_policy);
    let check2 = inflight_checks
        .iter()
        .find(|c| c.control == "asi-hard pinned knobs")
        .expect("check 2");
    assert!(
        !check2.pass,
        "STD5-P2-12: Check #2 MUST fail when max_inflight_requests == 0"
    );

    let cfg_no_nonce = AppConfig {
        verify: Some(VerifyConfig {
            require_nonce: false,
        }),
        ..AppConfig::default()
    };
    let nonce_checks = evaluate_with_policy(&cfg_no_nonce, &hard_policy);
    let check5 = nonce_checks
        .iter()
        .find(|c| c.control == "AI_MEMORY_FED_REQUIRE_NONCE")
        .expect("check 5");
    assert!(
        !check5.pass,
        "STD5-P2-12: Check #5 MUST fail when [verify].require_nonce = false"
    );

    // STD5-P2-11: Malformed DER rejected by both TLS fingerprint verifiers.
    let bogus = b"not-x509-der";
    let fp: [u8; 32] = Sha256::digest(bogus).into();
    let mut set = std::collections::HashSet::new();
    set.insert(fp);
    let client_v = FingerprintAllowlistVerifier {
        allowlist: set.clone(),
    };
    assert!(
        client_v
            .verify_client_cert(
                &rustls::pki_types::CertificateDer::from(bogus.to_vec()),
                &[],
                rustls::pki_types::UnixTime::now(),
            )
            .is_err(),
        "non-X.509 DER must fail FingerprintAllowlistVerifier"
    );
    let mut map = HashMap::new();
    map.insert("peer.example".to_string(), set);
    let server_v = FingerprintPinServerVerifier::new(
        PinnedFingerprints::try_from_map(map).unwrap(),
        UnpinnedHostPolicy::Reject,
    );
    assert!(
        server_v
            .verify_server_cert(
                &rustls::pki_types::CertificateDer::from(bogus.to_vec()),
                &[],
                &rustls::pki_types::ServerName::try_from("peer.example").unwrap(),
                &[],
                rustls::pki_types::UnixTime::now(),
            )
            .is_err(),
        "non-X.509 DER must fail FingerprintPinServerVerifier"
    );
}

/// R2 regression proofs for Blockers 2, 3, 4, 5, 8 and cleanups:
/// - `SEC-P2-1`/`SEC-P2-6`: FIFO non-blocking refusal + slashed `.caproot` ancestor chain guard
/// - `SEC-P2-4`: exact-ID shadow fallthrough in `resolve_id_for_caller`
/// - `STD2-P2-2`: leading-zero HTML5 numeric entity decoding + `+` rejection + real `skills.superseded_by` cycle fail-closed
/// - `S3-P2-4`: SQLite inbound link persists `source_cid`/`target_cid` + rejects CID mismatch;
///   `invalidate_link_resigned` verifies and re-seals v2-signed links under a session signer
/// - `S3-P2-2`: SQLite `apply_inbound_resolution` refuses swapped `condition` on pending row CAS
#[cfg(unix)]
fn private_0700_tempdir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt as _;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .expect("allocate private temp dir")
}

#[test]
fn r2_blockers_fifo_caproot_chain_inbound_link_cid_invalidation_and_cp_condition_guard() {
    use ai_memory::checkpoints::{
        InboundResolutionOutcome, apply_inbound_resolution, insert as insert_cp,
        sign_resolution_into,
    };
    use ai_memory::db::{
        create_link_inbound_authorized, create_link_signed, get_link_for_verify,
        invalidate_link_resigned, resolve_id_for_caller,
    };
    use ai_memory::governance::capability::{
        capability_from_file, read_root_secret, write_root_secret,
    };
    use ai_memory::identity::keypair::read_raw_key_file;
    use ai_memory::identity::sign::{SignableLink, SignableLinkV2, sign_link_v2};
    use ai_memory::identity::verify::verify_link_v2_or_v1;
    use ai_memory::models::{
        Checkpoint, CheckpointState, ConditionType, MemoryLink, MemoryLinkRelation,
    };
    use ai_memory::secret_screen::{ScreenOutcome, screen};

    // 1. Blocker 3: FIFO refusal without blocking + slashed `.caproot` ancestor chain check (Unix).
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::PermissionsExt as _;
        let dir = private_0700_tempdir();
        let fifo_path = dir.path().join("key.fifo");
        let c_path = std::ffi::CString::new(fifo_path.as_os_str().as_bytes()).expect("cstr");
        // SAFETY: `c_path` is a valid NUL-terminated path for the duration of `mkfifo(3)`.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo: {}", std::io::Error::last_os_error());
        assert!(
            capability_from_file(&fifo_path).is_err(),
            "capability_from_file must reject FIFO without blocking"
        );
        assert!(
            read_raw_key_file(&fifo_path).is_err(),
            "read_raw_key_file must reject FIFO without blocking"
        );

        // Slashed SPIFFE issuer under dir/org/team/issuer.caproot:
        let issuer = "org/team/issuer";
        let caproot = write_root_secret(dir.path(), issuer).expect("write slashed caproot");
        assert!(caproot.exists());
        assert_eq!(read_root_secret(dir.path(), issuer).unwrap().len(), 32);
        // Make intermediate ancestor `dir/org` group-writable -> read MUST fail closed.
        let mid_dir = dir.path().join("org");
        std::fs::set_permissions(&mid_dir, std::fs::Permissions::from_mode(0o770))
            .expect("chmod 0770");
        assert!(
            read_root_secret(dir.path(), issuer).is_err(),
            "read_root_secret must check full ancestor chain up to base dir"
        );
        std::fs::set_permissions(&mid_dir, std::fs::Permissions::from_mode(0o700))
            .expect("restore 0700");
    }

    // 2. Cleanup STD2-P2-2: leading-zero HTML5 numeric entities decode; leading `+` rejected.
    let zero_padded = "token = &#00000000065;&#x000000004b;IAIOSFODNN7EXAMPLE";
    assert!(
        matches!(screen(zero_padded), ScreenOutcome::Hit { .. }),
        "leading-zero HTML5 numeric entities must decode for secret screening"
    );
    let plus_entity = "token = &#+65;KIAIOSFODNN7EXAMPLE";
    assert!(
        !matches!(screen(plus_entity), ScreenOutcome::Hit { .. }),
        "malformed &#+65; numeric entity must not decode to 'A'"
    );

    // 3. Cleanup SEC-P2-4: exact-ID shadow fallthrough in `resolve_id_for_caller`.
    let db_dir = tempfile::Builder::new()
        .prefix("w3c-r2-sqlite-")
        .tempdir()
        .expect("tempdir");
    let conn = ai_memory::db::open(&db_dir.path().join("r2.db")).expect("open");
    let mut priv_exact = make_memory("shadow-id", "ns/priv", "secret", "alice only", "alice");
    priv_exact.metadata["scope"] = json!("private");
    let bob_prefixed = make_memory("shadow-id-bob", "ns/priv", "public", "bob row", "bob");
    ai_memory::db::insert(&conn, &priv_exact).unwrap();
    ai_memory::db::insert(&conn, &bob_prefixed).unwrap();
    let resolved = resolve_id_for_caller(&conn, "shadow-id", "bob")
        .expect("resolve_id_for_caller")
        .expect("bob must fall through invisible exact match to own prefix match");
    assert_eq!(resolved.id, "shadow-id-bob");

    // 4. Cleanup STD2-P2-2: real `skills.superseded_by` cycle fails closed in `handle_skill_get`.
    let inline_a = "---\nname: cycle-a\nnamespace: skills\ndescription: cycle a\n---\n\nbody a\n";
    let reg_a = ai_memory::mcp::tools::skill_register::handle_skill_register(
        &conn,
        &json!({ "namespace": "skills", "inline_skill": inline_a }),
        None,
        &MutationPrincipal::Granted,
    )
    .expect("register skill a");
    let reg_b = ai_memory::mcp::tools::skill_register::handle_skill_register(
        &conn,
        &json!({ "namespace": "skills", "inline_skill": inline_a }),
        None,
        &MutationPrincipal::Granted,
    )
    .expect("register skill b");
    let id_a = reg_a["id"].as_str().unwrap().to_string();
    let id_b = reg_b["id"].as_str().unwrap().to_string();
    // Corrupt the DB to form a 2-node cycle in `skills.superseded_by` (a -> b -> a).
    conn.execute(
        "UPDATE skills SET superseded_by = ?1 WHERE id = ?2",
        rusqlite::params![id_a, id_b],
    )
    .expect("inject cycle");
    let cycle_err =
        ai_memory::mcp::handle_skill_get(&conn, &json!({ "skill_id": id_b }), Some("alice"))
            .expect_err("skills.superseded_by cycle must fail closed");
    assert!(
        cycle_err.contains("cycle"),
        "expected cycle error, got: {cycle_err}"
    );

    // 5. Blocker 4 & 5: SQLite inbound v2 link persists source_cid/target_cid,
    // rejects CID mismatch, and `invalidate_link_resigned` works on v2-signed links.
    let kp = generate_keypair("alice-r2").expect("keypair");
    let m1 = make_memory("r2-m1", "ns/r2", "m1", "body 1", "alice-r2");
    let m2 = make_memory("r2-m2", "ns/r2", "m2", "body 2", "alice-r2");
    ai_memory::db::insert(&conn, &m1).unwrap();
    ai_memory::db::insert(&conn, &m2).unwrap();
    conn.execute(
        "UPDATE memories SET cid = 'cid-r2-1' WHERE id = 'r2-m1'",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE memories SET cid = 'cid-r2-2' WHERE id = 'r2-m2'",
        [],
    )
    .unwrap();

    // Blocker 4: inbound v2-signed link with valid CIDs persists and verifies.
    let ts = "2026-07-01T00:00:00Z";
    let v2_signable = SignableLinkV2 {
        v1: SignableLink {
            src_id: "r2-m1",
            dst_id: "r2-m2",
            relation: MemoryLinkRelation::RelatedTo.as_str(),
            observed_by: Some("alice-r2"),
            created_at: Some(ts),
            valid_from: Some(ts),
            valid_until: None,
        },
        source_cid: Some("cid-r2-1"),
        target_cid: Some("cid-r2-2"),
    };
    let inbound_sig = sign_link_v2(&kp, &v2_signable).expect("sign v2");
    let inbound_link = MemoryLink {
        source_id: "r2-m1".to_string(),
        target_id: "r2-m2".to_string(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: ts.to_string(),
        valid_from: Some(ts.to_string()),
        valid_until: None,
        observed_by: Some("alice-r2".to_string()),
        signature: Some(inbound_sig),
        attest_level: Some("peer_attested".to_string()),
        source_cid: Some("cid-r2-1".to_string()),
        target_cid: Some("cid-r2-2".to_string()),
    };
    let allow_all = |_id: &str, _ns: &str| true;
    create_link_inbound_authorized(&conn, &inbound_link, "peer_attested", &allow_all)
        .expect("inbound v2 link with matching CIDs must succeed");
    let stored_link = get_link_for_verify(&conn, "r2-m1", "r2-m2", "related_to")
        .expect("get_link_for_verify")
        .expect("stored link");
    assert_eq!(stored_link.source_cid.as_deref(), Some("cid-r2-1"));
    assert_eq!(stored_link.target_cid.as_deref(), Some("cid-r2-2"));
    let verify_v2 = SignableLinkV2 {
        v1: SignableLink {
            src_id: &stored_link.source_id,
            dst_id: &stored_link.target_id,
            relation: &stored_link.relation,
            observed_by: stored_link.observed_by.as_deref(),
            created_at: stored_link.created_at.as_deref(),
            valid_from: stored_link.valid_from.as_deref(),
            valid_until: stored_link.valid_until.as_deref(),
        },
        source_cid: stored_link.source_cid.as_deref(),
        target_cid: stored_link.target_cid.as_deref(),
    };
    verify_link_v2_or_v1(
        &kp.public,
        &verify_v2,
        stored_link.signature.as_deref().unwrap(),
    )
    .expect("inbound v2 link must verify after sync");

    // Blocker 4 negative: inbound link with mismatched target_cid MUST fail closed.
    let mut bad_cid_link = inbound_link.clone();
    bad_cid_link.relation = MemoryLinkRelation::DependsOn;
    bad_cid_link.target_cid = Some("cid-wrong".to_string());
    assert!(
        create_link_inbound_authorized(&conn, &bad_cid_link, "peer_attested", &allow_all).is_err(),
        "inbound link with mismatched target_cid must be refused"
    );

    // Blocker 5: `invalidate_link_resigned` on a v2-signed link must verify and re-seal v2!
    create_link_signed(&conn, "r2-m1", "r2-m2", "derived_from", Some(&kp))
        .expect("create v2-signed link");
    let inv = invalidate_link_resigned(
        &conn,
        "r2-m1",
        "r2-m2",
        "derived_from",
        Some("2026-08-01T00:00:00Z"),
        Some("alice-r2"),
        Some(&kp),
    )
    .expect("invalidate_link_resigned must accept and re-seal v2-signed link")
    .expect("link existed");
    assert_eq!(inv.valid_until, "2026-08-01T00:00:00Z");
    let inv_rec = get_link_for_verify(&conn, "r2-m1", "r2-m2", "derived_from")
        .unwrap()
        .unwrap();
    let inv_v2 = SignableLinkV2 {
        v1: SignableLink {
            src_id: &inv_rec.source_id,
            dst_id: &inv_rec.target_id,
            relation: &inv_rec.relation,
            observed_by: inv_rec.observed_by.as_deref(),
            created_at: inv_rec.created_at.as_deref(),
            valid_from: inv_rec.valid_from.as_deref(),
            valid_until: inv_rec.valid_until.as_deref(),
        },
        source_cid: inv_rec.source_cid.as_deref(),
        target_cid: inv_rec.target_cid.as_deref(),
    };
    verify_link_v2_or_v1(&kp.public, &inv_v2, inv_rec.signature.as_deref().unwrap())
        .expect("re-sealed invalidated v2 link must verify");

    // 6. Blocker 8: SQLite `apply_inbound_resolution` refuses swapped `condition` on pending CAS!
    let now = chrono::Utc::now().timestamp();
    let pending_cp = Checkpoint {
        id: "r2-cp-cond-1".to_string(),
        namespace: "ns/r2".to_string(),
        title: "gate".to_string(),
        condition_type: ConditionType::Approval,
        condition: json!({"action": "read_only"}),
        state: CheckpointState::Pending,
        created_by: "alice-r2".to_string(),
        resolved_by: None,
        resolution: None,
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: now,
        deadline_at: None,
        resolved_at: None,
        metadata: serde_json::Value::Null,
    };
    insert_cp(&conn, &pending_cp).expect("insert pending cp");
    let mut swapped_incoming = pending_cp.clone();
    swapped_incoming.condition = json!({"action": "drop_all"});
    swapped_incoming.state = CheckpointState::Resolved;
    swapped_incoming.resolved_by = Some("alice-r2".to_string());
    swapped_incoming.resolution = Some("approved".to_string());
    swapped_incoming.resolved_at = Some(now + 10);
    sign_resolution_into(&mut swapped_incoming, &kp).expect("valid v2 sig over swapped condition");
    let outcome = apply_inbound_resolution(&conn, &swapped_incoming)
        .expect("apply_inbound_resolution returns Conflict");
    assert_eq!(
        outcome,
        InboundResolutionOutcome::Conflict,
        "valid v2 sig over swapped condition must NOT resolve pending checkpoint"
    );
    let still_pending = ai_memory::checkpoints::get(&conn, "r2-cp-cond-1")
        .unwrap()
        .unwrap();
    assert_eq!(still_pending.state, CheckpointState::Pending);
}
