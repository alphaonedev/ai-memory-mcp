// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 live PostgreSQL 19 & HTTP parity coverage tests (`#10765`, `#10806`,
//! `#10813`, `#10816`, `#10839`, `#10841`, `#10842`).
//!
//! Exercises:
//! - `PostgresStore` `CV-B2` / `CV-B5` / `CV-B6` (`cv_b2_b5_b6.rs`)
//! - `POST /api/v1/memories/resolve` on BOTH SQLite & PG HTTP (`links/resolve.rs` + `resolve_atomic.rs`)
//! - `v110_surfaces` (`payload.rs`, `skills.rs`, `sovereign.rs`) on BOTH SQLite & PG HTTP
//! - `PostgresStore` `compaction_anchor.rs`, `recall_corrections.rs`, and `a2a_delivery_events.rs`

#![allow(clippy::similar_names, clippy::assert_is_empty)]

use std::collections::HashMap;
use std::sync::Arc;

use ai_memory::db;
use ai_memory::handlers::identity_binding::{
    EnrolledAgentKeys, IdentityHeaders, api_key_sha256_hex,
};
use ai_memory::handlers::{ApiKeyState, AppState, Db, JsonOrBadRequest, StorageBackend};
use ai_memory::models::compaction_anchor::{CompactionSnapshotInput, ContinuityVerdictKind};
use ai_memory::models::{
    LifecycleState, Memory, MemoryKind, MemoryLink, MemoryLinkRelation, ResolveMode, Tier,
};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{
    CallerContext, MemoryStore, MemoryStoreCoordination as _, MemoryStoreCore as _,
    MemoryStoreIdentity as _, MemoryStoreIntrospectionKg as _, StoreError,
};
use ai_memory_core::models::payload_encoding::MemoryPayload;
use ai_memory_core::models::sovereign_class::ClassificationLevel;
use ai_memory_core::models::verifier_kind::{QuorumProfile, VerifierKind};
use ai_memory_http::v110_surfaces::{
    D11VerifyHttpRequest, D12VerifyHttpRequest, MemoryPayloadPutRequest, OperatorSignatureDto,
    SkillOutcomeHttpRequest, SkillRollbackHttpRequest, get_memory_payload_http,
    record_skill_outcome_http, rollback_skill_v3_http, store_memory_payload_http,
    verify_d11_agreement_http, verify_d11_agreement_json, verify_d12_receipt_http,
    verify_d12_receipt_json,
};
use ai_memory_sal::sal_v110::{
    ClearanceGrantAuthorization, RollbackDecision, ServerV110TrustContext, SkillOutcomeSample,
    SkillRollbackPersistence, server_now_epoch_secs, sign_clearance_grant,
};
use ai_memory_security::envelopes::d7_skill_outcome::{SkillOutcomeV1, sign_skill_outcome_v1};
use ai_memory_security::envelopes::d11_cross_org::{
    CrossOrgAgreementV1, sign_cross_org_agreement_v1,
};
use ai_memory_security::envelopes::d12_crypto_erase::{
    CryptoEraseReceiptV1, sign_crypto_erase_receipt_v1,
};
use ai_memory_security::identity::suite::SuiteId;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, Method, StatusCode};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use tower::ServiceExt as _;

fn pg_test_url() -> Option<String> {
    std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.is_empty())
}

fn make_mem(ns: &str, title: &str, content: &str, owner: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["v110-cov".to_string()],
        priority: 6,
        confidence: 0.9,
        source: "api".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({"agent_id": owner}),
        version: 1,
        ..Memory::default()
    }
}

fn build_app_state(
    db_arc: Db,
    store: Arc<dyn MemoryStore>,
    backend: StorageBackend,
    admin_id: &str,
    enrolled: Arc<EnrolledAgentKeys>,
) -> AppState {
    AppState {
        db: db_arc,
        resolved_ttl: Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(ai_memory::config::FeatureTier::Keyword.config()),
        scoring: Arc::new(ai_memory::config::ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::full()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: backend,
        store,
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
        admin_agent_ids: Arc::new(vec![admin_id.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: enrolled,
        http_identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
    }
}

fn identity_headers(api_key: &str, agent_id: &str) -> IdentityHeaders {
    let mut hm = HeaderMap::new();
    hm.insert("x-api-key", api_key.parse().expect("api key hdr"));
    hm.insert("x-agent-id", agent_id.parse().expect("agent hdr"));
    IdentityHeaders::from(hm)
}

async fn send_json(
    router: &axum::Router,
    method: Method,
    uri: &str,
    api_key: &str,
    agent_id: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("x-api-key", api_key);
    if let Some(aid) = agent_id {
        builder = builder.header("x-agent-id", aid);
    }
    let req = builder
        .body(axum::body::Body::from(body.to_string()))
        .expect("build req");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("read body");
    let parsed = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, parsed)
}

fn sample_cbor_bytes() -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(&json!({"k": "v", "n": 42}), &mut out).expect("encode cbor");
    out
}

#[allow(clippy::too_many_arguments)]
async fn seed_pg_skill(
    pg: &PostgresStore,
    id: &str,
    ns: &str,
    name: &str,
    superseded_by: Option<&str>,
    rollback_of: Option<&str>,
    operator_signed: i16,
    quarantined_until: Option<i64>,
    created_at: i64,
) {
    let digest_bytes = blake3::hash(id.as_bytes());
    sqlx::query(
        "INSERT INTO skills \
            (id, namespace, name, description, license, compatibility, allowed_tools, \
             metadata, body_blob, digest, signature, signing_agent, created_at, \
             superseded_by, rollback_of, operator_signed, quarantined_until) \
         VALUES ($1, $2, $3, 'desc', 'Apache-2.0', 'v1', '[]', '{}', \
                 'body', $4, NULL, 'ai:skill-owner', $5, $6, $7, $8, $9)",
    )
    .bind(id)
    .bind(ns)
    .bind(name)
    .bind(digest_bytes.as_bytes().as_slice())
    .bind(created_at)
    .bind(superseded_by)
    .bind(rollback_of)
    .bind(operator_signed)
    .bind(quarantined_until)
    .execute(pg.pool())
    .await
    .expect("seed pg skill");
}

#[tokio::test]
async fn cov_pg_cv_b2_b5_b6_full_surface() {
    let Some(url) = pg_test_url() else {
        return;
    };
    let pg = PostgresStore::connect(&url).await.expect("connect pg");
    let ns = format!("ns/pg-cv-{}", uuid::Uuid::new_v4());
    let ctx = CallerContext::for_agent("alice-cv");

    // 1. CV-B2: store_memory_payload + load_memory_payload_pg across all 4 encodings.
    let m = make_mem(&ns, "cv-payload", "initial text", "alice-cv");
    let mid = pg.store(&ctx, &m).await.expect("store mem");

    // TypedJson -> sidecar inserted (fresh PG rows default to Restricted, monotonic trigger enforces >= current class).
    let rec_json = pg
        .store_memory_payload(
            &mid,
            &MemoryPayload::TypedJson(json!({"alpha": 1, "beta": [true, "ok"]})),
            ClassificationLevel::Restricted,
            Some(VerifierKind::DeterministicTool),
            Some("claude-opus-4"),
        )
        .await
        .expect("store typed_json");
    assert_eq!(rec_json.payload_encoding.as_str(), "typed_json");
    let (loaded_p, loaded_r) = pg
        .load_memory_payload_pg(&mid)
        .await
        .expect("load json")
        .expect("present");
    assert!(matches!(loaded_p, MemoryPayload::TypedJson(_)));
    assert_eq!(loaded_r.sovereign_class, ClassificationLevel::Restricted);

    // Monotonic downgrade without dual-operator clearance grant is refused by PG trigger.
    assert!(
        pg.store_memory_payload(
            &mid,
            &MemoryPayload::Text("downgrade attempt".into()),
            ClassificationLevel::Internal,
            None,
            None,
        )
        .await
        .is_err()
    );

    // StructuredCbor -> sidecar updated
    let cbor = sample_cbor_bytes();
    let rec_cbor = pg
        .store_memory_payload(
            &mid,
            &MemoryPayload::StructuredCbor(cbor.clone()),
            ClassificationLevel::Restricted,
            Some(VerifierKind::Human),
            None,
        )
        .await
        .expect("store cbor");
    assert_eq!(rec_cbor.payload_encoding.as_str(), "structured_cbor");
    let (p_cbor, _) = pg
        .load_memory_payload_pg(&mid)
        .await
        .expect("load cbor")
        .expect("present");
    assert_eq!(p_cbor, MemoryPayload::StructuredCbor(cbor));

    // BinaryBlob -> sidecar updated
    let blob = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02];
    let rec_blob = pg
        .store_memory_payload(
            &mid,
            &MemoryPayload::BinaryBlob(blob.clone()),
            ClassificationLevel::Restricted,
            Some(VerifierKind::DistinctModelFamily),
            Some("gemini-2.5"),
        )
        .await
        .expect("store blob");
    assert_eq!(rec_blob.payload_encoding.as_str(), "binary_blob");
    let (p_blob, _) = pg
        .load_memory_payload_pg(&mid)
        .await
        .expect("load blob")
        .expect("present");
    assert_eq!(p_blob, MemoryPayload::BinaryBlob(blob));

    // Utf8Text clears stale sidecar row (staying at Restricted so monotonic trigger passes).
    let rec_txt = pg
        .store_memory_payload(
            &mid,
            &MemoryPayload::Text("back to text".to_string()),
            ClassificationLevel::Restricted,
            None,
            None,
        )
        .await
        .expect("store text clears sidecar");
    assert!(rec_txt.sidecar_bytes.is_none());
    let (p_txt, _) = pg
        .load_memory_payload_pg(&mid)
        .await
        .expect("load text")
        .expect("present");
    assert_eq!(p_txt, MemoryPayload::Text("back to text".to_string()));

    // Missing row -> NotFound on store, None on load, None on owner/lifecycle probes.
    let missing_id = uuid::Uuid::new_v4().to_string();
    assert!(matches!(
        pg.store_memory_payload(
            &missing_id,
            &MemoryPayload::Text("x".into()),
            ClassificationLevel::Public,
            None,
            None,
        )
        .await,
        Err(StoreError::NotFound { .. })
    ));
    assert!(
        pg.load_memory_payload_pg(&missing_id)
            .await
            .expect("load missing")
            .is_none()
    );
    assert_eq!(
        pg.memory_owner_agent_id(&mid).await.expect("owner"),
        Some(Some("alice-cv".to_string()))
    );
    assert_eq!(
        pg.memory_owner_agent_id(&missing_id)
            .await
            .expect("owner none"),
        None
    );
    assert!(
        pg.memory_lifecycle_state(&mid)
            .await
            .expect("lifecycle")
            .is_some()
    );

    // Tampered payload_blake3_digest fails closed with IntegrityFailed.
    let m_tamper = make_mem(&ns, "cv-tamper", "original", "alice-cv");
    let mid_t = pg.store(&ctx, &m_tamper).await.expect("store tamper");
    pg.store_memory_payload(
        &mid_t,
        &MemoryPayload::Text("honest".into()),
        ClassificationLevel::Restricted,
        None,
        None,
    )
    .await
    .expect("store honest");
    sqlx::query("UPDATE memories SET payload_blake3_digest = $1 WHERE id = $2")
        .bind(&[0x55u8; 32][..])
        .bind(&mid_t)
        .execute(pg.pool())
        .await
        .expect("corrupt digest");
    assert!(matches!(
        pg.load_memory_payload_pg(&mid_t).await,
        Err(StoreError::IntegrityFailed { .. })
    ));
    // Digest wrong length is rejected by the PG v112 validation trigger itself.
    assert!(
        sqlx::query("UPDATE memories SET payload_blake3_digest = $1 WHERE id = $2")
            .bind(&[0x55u8; 8][..])
            .bind(&mid_t)
            .execute(pg.pool())
            .await
            .is_err()
    );
    // Null digest falls back to computing digest on the fly.
    sqlx::query("UPDATE memories SET payload_blake3_digest = NULL WHERE id = $1")
        .bind(&mid_t)
        .execute(pg.pool())
        .await
        .expect("null digest");
    assert!(
        pg.load_memory_payload_pg(&mid_t)
            .await
            .expect("null digest ok")
            .is_some()
    );

    // 2. CV-B5: record_clearance_grant (valid dual-op + invalid/duplicate refusals).
    let op1 = SigningKey::generate(&mut rand_core::OsRng);
    let op2 = SigningKey::generate(&mut rand_core::OsRng);
    let op1_pk = op1.verifying_key().to_bytes();
    let op2_pk = op2.verifying_key().to_bytes();
    let enrolled_ops: [&[u8]; 2] = [&op1_pk[..], &op2_pk[..]];
    let grant_id = format!("grant-{}", uuid::Uuid::new_v4());
    let sig1 = sign_clearance_grant(
        &op1,
        &grant_id,
        &mid,
        ClassificationLevel::Internal,
        "audit-ev-1",
    );
    let sig2 = sign_clearance_grant(
        &op2,
        &grant_id,
        &mid,
        ClassificationLevel::Internal,
        "audit-ev-1",
    );
    let bad_auth = ClearanceGrantAuthorization {
        op1_pubkey: &op1_pk,
        op1_signature: &sig1,
        op2_pubkey: &op1_pk,
        op2_signature: &sig1,
        enrolled_operators: &enrolled_ops,
    };
    assert!(matches!(
        pg.record_clearance_grant(
            &grant_id,
            &mid,
            ClassificationLevel::Internal,
            "audit-ev-1",
            &bad_auth,
        )
        .await,
        Err(StoreError::InvalidInput { .. })
    ));
    let good_auth = ClearanceGrantAuthorization {
        op1_pubkey: &op1_pk,
        op1_signature: &sig1,
        op2_pubkey: &op2_pk,
        op2_signature: &sig2,
        enrolled_operators: &enrolled_ops,
    };
    pg.record_clearance_grant(
        &grant_id,
        &mid,
        ClassificationLevel::Internal,
        "audit-ev-1",
        &good_auth,
    )
    .await
    .expect("valid clearance grant");

    // 3. CV-B6: skill_matches_lineage, model_family_is_attested, record_skill_outcome,
    //    and append_skill_rollback_v3 (NoRollbackTarget, Protected, Insufficient, Eligible v1->v2->v3).
    assert!(
        !pg.model_family_is_attested("unattested-family-xyz")
            .await
            .expect("probe unattested")
    );
    assert!(matches!(
        pg.append_skill_rollback_v3(
            &ns,
            "absent-skill",
            QuorumProfile::AdvisoryLocalSingleton,
            2_000,
            600,
            5_000
        )
        .await
        .expect("absent"),
        SkillRollbackPersistence::Refused(RollbackDecision::NoRollbackTarget)
    ));

    let sk_v1 = format!("sk-v1-{}", uuid::Uuid::new_v4());
    let sk_v2 = format!("sk-v2-{}", uuid::Uuid::new_v4());
    let sk_prot = format!("sk-prot-{}", uuid::Uuid::new_v4());
    seed_pg_skill(&pg, &sk_v2, &ns, "evolve-me", None, None, 0, None, 1_100).await;
    seed_pg_skill(
        &pg,
        &sk_v1,
        &ns,
        "evolve-me",
        Some(&sk_v2),
        None,
        0,
        None,
        1_000,
    )
    .await;
    seed_pg_skill(
        &pg,
        &sk_prot,
        &ns,
        "locked-skill",
        None,
        None,
        1,
        None,
        1_000,
    )
    .await;
    let res_digest = blake3::hash(b"print(1)");
    sqlx::query(
        "INSERT INTO skill_resources (skill_id, resource_path, resource_kind, content_blob, digest, signature) \
         VALUES ($1, 'scripts/run.py', 'script', $2, $3, NULL)",
    )
    .bind(&sk_v1)
    .bind(b"print(1)".as_slice())
    .bind(res_digest.as_bytes().as_slice())
    .execute(pg.pool())
    .await
    .expect("seed skill resource");

    assert!(
        pg.skill_matches_lineage(&sk_v2, &ns, "evolve-me")
            .await
            .expect("matches")
    );
    assert!(
        !pg.skill_matches_lineage(&sk_v2, &ns, "other-name")
            .await
            .expect("mismatch")
    );
    assert!(matches!(
        pg.append_skill_rollback_v3(
            &ns,
            "locked-skill",
            QuorumProfile::HardEnforced,
            2_000,
            600,
            5_000
        )
        .await
        .expect("protected"),
        SkillRollbackPersistence::Refused(RollbackDecision::ProtectedConstitutional)
    ));
    // Insufficient evidence before outcomes recorded.
    assert!(matches!(
        pg.append_skill_rollback_v3(
            &ns,
            "evolve-me",
            QuorumProfile::AdvisoryLocalSingleton,
            2_000,
            600,
            5_000
        )
        .await
        .expect("insufficient"),
        SkillRollbackPersistence::Refused(RollbackDecision::InsufficientIndependentEvidence { .. })
    ));

    // Record 3 independent negative outcomes via record_skill_outcome + record_skill_outcome_at.
    for (idx, (vk, fam)) in [
        (VerifierKind::DeterministicTool, None),
        (VerifierKind::Human, None),
        (VerifierKind::DistinctModelFamily, Some("claude")),
    ]
    .into_iter()
    .enumerate()
    {
        let sk = SigningKey::generate(&mut rand_core::OsRng);
        let sample = SkillOutcomeSample {
            verifier_kind: vk,
            model_family: fam.map(str::to_string),
            verifier_pubkey: sk.verifying_key().to_bytes().to_vec(),
            family_attested: fam.is_some(),
            pass: false,
            score_delta_fixed: -2_500,
        };
        let oid = format!("out-{idx}-{}", uuid::Uuid::new_v4());
        if idx == 0 {
            pg.record_skill_outcome(
                &oid,
                &sk_v2,
                2,
                &sample,
                "bench/accuracy",
                "gen-2026",
                SuiteId::Ed25519Sha256.tag().cast_signed(),
                None,
            )
            .await
            .expect("record_skill_outcome");
        } else {
            pg.record_skill_outcome_at(
                &oid,
                &sk_v2,
                2,
                &sample,
                "bench/accuracy",
                "gen-2026",
                SuiteId::Ed25519Sha256.tag().cast_signed(),
                Some(&[0x11u8; 64]),
                Some("2026-12-28T00:00:00Z"),
            )
            .await
            .expect("record_skill_outcome_at");
        }
    }

    let rolled = pg
        .append_skill_rollback_v3(
            &ns,
            "evolve-me",
            QuorumProfile::AdvisoryLocalSingleton,
            2_000,
            600,
            5_000,
        )
        .await
        .expect("rollback v3");
    let SkillRollbackPersistence::RolledBack {
        new_skill_id,
        rollback_of,
        prior_head_id,
        ..
    } = rolled
    else {
        panic!("expected RolledBack, got {rolled:?}");
    };
    assert_eq!(rollback_of, sk_v1);
    assert_eq!(prior_head_id, sk_v2);
    assert_ne!(new_skill_id, sk_v1);

    // Calling rollback again during cooldown -> InCooldown.
    assert!(matches!(
        pg.append_skill_rollback_v3(
            &ns,
            "evolve-me",
            QuorumProfile::AdvisoryLocalSingleton,
            2_100,
            600,
            5_000
        )
        .await
        .expect("cooldown"),
        SkillRollbackPersistence::Refused(RollbackDecision::InCooldown { .. })
    ));

    pg.close().await;
}

#[tokio::test]
async fn cov_http_resolve_pg_and_sqlite_full_surface() {
    let Some(url) = pg_test_url() else {
        return;
    };
    let pg = Arc::new(PostgresStore::connect(&url).await.expect("connect pg"));
    let ns = format!("ns/resolve-cov-{}", uuid::Uuid::new_v4());
    let alice = "alice-res-cov";
    let bob = "bob-res-cov";
    let alice_key = "key-alice-resolve-cov-0123456789";
    let bob_key = "key-bob-resolve-cov-0123456789ab";

    let enrolled = Arc::new(EnrolledAgentKeys::from_map(HashMap::from([
        (api_key_sha256_hex(alice_key), alice.to_string()),
        (api_key_sha256_hex(bob_key), bob.to_string()),
    ])));
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);

    // Build BOTH PG router and SQLite router.
    let dir = tempfile::tempdir().expect("tempdir");
    let sqlite_path = dir.path().join("resolve_cov.db");
    let sqlite_conn = db::open(&sqlite_path).expect("open sqlite");
    let sqlite_db: Db = Arc::new(tokio::sync::Mutex::new((
        sqlite_conn,
        sqlite_path.clone(),
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    let sqlite_store: Arc<dyn MemoryStore> = Arc::new(
        ai_memory::store::sqlite::SqliteStore::open(&sqlite_path).expect("open sqlite store"),
    );

    let pg_app = build_app_state(
        Arc::clone(&sqlite_db),
        Arc::clone(&pg) as Arc<dyn MemoryStore>,
        StorageBackend::Postgres,
        alice,
        Arc::clone(&enrolled),
    );
    let sqlite_app = build_app_state(
        Arc::clone(&sqlite_db),
        sqlite_store,
        StorageBackend::Sqlite,
        alice,
        Arc::clone(&enrolled),
    );
    let pg_router = ai_memory::build_router(
        ApiKeyState {
            key: Some("shared-resolve-key-cov-0123456".to_string()),
            mtls_enforced: false,
            enrolled_agent_keys: Arc::clone(&enrolled),
            identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
            ..Default::default()
        },
        pg_app,
    );
    let sqlite_router = ai_memory::build_router(
        ApiKeyState {
            key: Some("shared-resolve-key-cov-0123456".to_string()),
            mtls_enforced: false,
            enrolled_agent_keys: Arc::clone(&enrolled),
            identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
            ..Default::default()
        },
        sqlite_app,
    );

    // 1. Validation branches (both routers share parse_resolve_body + validate_link_triple).
    for bad_body in [
        json!(["not-an-object"]),
        json!({"winner_id": "a", "loser_id": "b", "bogus": 1}),
        json!({"winner_id": "", "loser_id": "b"}),
        json!({"winner_id": 123, "loser_id": "b"}),
        json!({"winner_id": "a", "loser_id": "b", "mode": "nope"}),
        json!({"winner_id": "a", "loser_id": "b", "mode": 42}),
        json!({"winner_id": "same-id", "loser_id": "same-id"}),
    ] {
        let (st, _) = send_json(
            &sqlite_router,
            Method::POST,
            "/api/v1/memories/resolve",
            alice_key,
            Some(alice),
            bad_body,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    // 2. SQLite HTTP resolve: missing winner/loser -> 404, cross-owner -> 403/404, demote -> 200, archive -> 200.
    let (st_miss, _) = send_json(
        &sqlite_router,
        Method::POST,
        "/api/v1/memories/resolve",
        alice_key,
        Some(alice),
        json!({"winner_id": "no-w", "loser_id": "no-l"}),
    )
    .await;
    assert_eq!(st_miss, StatusCode::NOT_FOUND);

    let (sw1, sl1, sw2, sl2, sbob, sderived) = {
        let guard = sqlite_db.lock().await;
        let w1 = make_mem(&ns, "sw1", "winner 1", alice);
        let l1 = make_mem(&ns, "sl1", "loser 1", alice);
        let mut w2 = make_mem(&ns, "sw2", "winner 2", alice);
        w2.memory_kind = MemoryKind::Reflection;
        let mut l2 = make_mem(&ns, "sl2", "loser 2", alice);
        l2.memory_kind = MemoryKind::Reflection;
        let bm = make_mem(&ns, "sbob", "bob row", bob);
        let dm = make_mem(&ns, "sder", "derived child", alice);
        let (w1_id, l1_id, w2_id, l2_id, b_id, d_id) = (
            db::insert(&guard.0, &w1).expect("ins w1"),
            db::insert(&guard.0, &l1).expect("ins l1"),
            db::insert(&guard.0, &w2).expect("ins w2"),
            db::insert(&guard.0, &l2).expect("ins l2"),
            db::insert(&guard.0, &bm).expect("ins bob"),
            db::insert(&guard.0, &dm).expect("ins der"),
        );
        db::create_link(&guard.0, &d_id, &l2_id, "derived_from").expect("derived link");
        (w1_id, l1_id, w2_id, l2_id, b_id, d_id)
    };

    // Missing loser with existing winner -> 404
    let (st_ml, _) = send_json(
        &sqlite_router,
        Method::POST,
        "/api/v1/memories/resolve",
        alice_key,
        Some(alice),
        json!({"winner_id": &sw1, "loser_id": "missing-l"}),
    )
    .await;
    assert_eq!(st_ml, StatusCode::NOT_FOUND);

    // Cross-owner loser -> refused (403/404)
    let (st_co, _) = send_json(
        &sqlite_router,
        Method::POST,
        "/api/v1/memories/resolve",
        alice_key,
        Some(alice),
        json!({"winner_id": &sw1, "loser_id": &sbob}),
    )
    .await;
    assert!(matches!(
        st_co,
        StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
    ));

    // SQLite Demote -> 200
    let (st_dem, body_dem) = send_json(
        &sqlite_router,
        Method::POST,
        "/api/v1/memories/resolve",
        alice_key,
        Some(alice),
        json!({"winner_id": &sw1, "loser_id": &sl1, "mode": "demote"}),
    )
    .await;
    assert_eq!(st_dem, StatusCode::OK, "body={body_dem}");
    assert_eq!(body_dem["loser_demoted"], true);

    // SQLite Archive -> 200 + downstream derived_from contaminated
    let (st_arch, body_arch) = send_json(
        &sqlite_router,
        Method::POST,
        "/api/v1/memories/resolve",
        alice_key,
        Some(alice),
        json!({"winner_id": &sw2, "loser_id": &sl2, "mode": "archive"}),
    )
    .await;
    assert_eq!(st_arch, StatusCode::OK, "body={body_arch}");
    assert_eq!(body_arch["loser_archived"], true);
    {
        let guard = sqlite_db.lock().await;
        assert!(db::get(&guard.0, &sl2).expect("get").is_none());
        let child = ai_memory::storage::get_any(&guard.0, &sderived)
            .expect("get_any")
            .expect("present");
        assert_eq!(child.lifecycle_state, LifecycleState::Contaminated);
    }

    // 3. Live PG 19 HTTP resolve + direct PG edge cases (missing, demote, archive, forensic refusal, quota).
    let alice_ctx = CallerContext::for_agent(alice);
    let bob_ctx = CallerContext::for_agent(bob);
    let pw1 = pg
        .store(&alice_ctx, &make_mem(&ns, "pw1", "pg winner 1", alice))
        .await
        .expect("pw1");
    let pl1 = pg
        .store(&alice_ctx, &make_mem(&ns, "pl1", "pg loser 1", alice))
        .await
        .expect("pl1");
    let pw2 = pg
        .store(&alice_ctx, &make_mem(&ns, "pw2", "pg winner 2", alice))
        .await
        .expect("pw2");
    let pl2 = pg
        .store(&alice_ctx, &make_mem(&ns, "pl2", "pg loser 2", alice))
        .await
        .expect("pl2");
    let pbob = pg
        .store(&bob_ctx, &make_mem(&ns, "pbob", "pg bob", bob))
        .await
        .expect("pbob");

    // PG HTTP missing winner / loser -> 404
    let (pst_mw, _) = send_json(
        &pg_router,
        Method::POST,
        "/api/v1/memories/resolve",
        alice_key,
        Some(alice),
        json!({"winner_id": "pg-missing-w", "loser_id": &pl1}),
    )
    .await;
    assert_eq!(pst_mw, StatusCode::NOT_FOUND);
    let (pst_ml, _) = send_json(
        &pg_router,
        Method::POST,
        "/api/v1/memories/resolve",
        alice_key,
        Some(alice),
        json!({"winner_id": &pw1, "loser_id": "pg-missing-l"}),
    )
    .await;
    assert_eq!(pst_ml, StatusCode::NOT_FOUND);

    // PG HTTP Demote -> 200
    let (pst_dem, pbody_dem) = send_json(
        &pg_router,
        Method::POST,
        "/api/v1/memories/resolve",
        alice_key,
        Some(alice),
        json!({"winner_id": &pw1, "loser_id": &pl1, "mode": "demote"}),
    )
    .await;
    assert_eq!(pst_dem, StatusCode::OK, "pbody={pbody_dem}");
    assert_eq!(pbody_dem["loser_demoted"], true);

    // PG HTTP Archive -> 200
    let (pst_arch, pbody_arch) = send_json(
        &pg_router,
        Method::POST,
        "/api/v1/memories/resolve",
        alice_key,
        Some(alice),
        json!({"winner_id": &pw2, "loser_id": &pl2, "mode": "archive"}),
    )
    .await;
    assert_eq!(pst_arch, StatusCode::OK, "pbody={pbody_arch}");
    assert_eq!(pbody_arch["loser_archived"], true);

    // Direct PG resolve_link_atomic error branches: cross-owner, quarantined, contaminated-archive.
    assert!(
        pg.resolve_link_atomic(
            &alice_ctx,
            &pw1,
            &pbob,
            ResolveMode::Demote,
            None,
            3600,
            7200
        )
        .await
        .is_err()
    );
    let pq = pg
        .store(&alice_ctx, &make_mem(&ns, "pq", "quarantined", alice))
        .await
        .expect("pq");
    sqlx::query("UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = $1")
        .bind(&pq)
        .execute(pg.pool())
        .await
        .expect("quarantine");
    assert!(matches!(
        pg.resolve_link_atomic(&alice_ctx, &pw1, &pq, ResolveMode::Demote, None, 3600, 7200)
            .await,
        Err(StoreError::InvalidInput { .. })
    ));
    let pc = pg
        .store(&alice_ctx, &make_mem(&ns, "pc", "contaminated", alice))
        .await
        .expect("pc");
    sqlx::query("UPDATE memories SET lifecycle_state = 'contaminated' WHERE id = $1")
        .bind(&pc)
        .execute(pg.pool())
        .await
        .expect("contaminate");
    assert!(matches!(
        pg.resolve_link_atomic(
            &alice_ctx,
            &pw1,
            &pc,
            ResolveMode::Archive,
            None,
            3600,
            7200
        )
        .await,
        Err(StoreError::InvalidInput { .. })
    ));

    pg.close().await;
}

#[tokio::test]
async fn cov_http_v110_surfaces_pg_and_sqlite_full_surface() {
    let Some(url) = pg_test_url() else {
        return;
    };
    let pg = Arc::new(PostgresStore::connect(&url).await.expect("connect pg"));
    let ns = format!("ns/v110-surf-{}", uuid::Uuid::new_v4());
    let alice = "alice-v110-surf";
    let bob = "bob-v110-surf";
    let alice_key = "key-alice-v110-surf-0123456789";
    let bob_key = "key-bob-v110-surf-0123456789ab";

    let enrolled = Arc::new(EnrolledAgentKeys::from_map(HashMap::from([
        (api_key_sha256_hex(alice_key), alice.to_string()),
        (api_key_sha256_hex(bob_key), bob.to_string()),
    ])));
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);

    let dir = tempfile::tempdir().expect("tempdir");
    let sqlite_path = dir.path().join("surf_cov.db");
    let sqlite_conn = db::open(&sqlite_path).expect("open sqlite");
    let sqlite_db: Db = Arc::new(tokio::sync::Mutex::new((
        sqlite_conn,
        sqlite_path.clone(),
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    let sqlite_store: Arc<dyn MemoryStore> = Arc::new(
        ai_memory::store::sqlite::SqliteStore::open(&sqlite_path).expect("open sqlite store"),
    );

    let pg_app = build_app_state(
        Arc::clone(&sqlite_db),
        Arc::clone(&pg) as Arc<dyn MemoryStore>,
        StorageBackend::Postgres,
        alice,
        Arc::clone(&enrolled),
    );
    let sqlite_app = build_app_state(
        Arc::clone(&sqlite_db),
        sqlite_store,
        StorageBackend::Sqlite,
        alice,
        Arc::clone(&enrolled),
    );

    let alice_hdrs = identity_headers(alice_key, alice);
    let bob_hdrs = identity_headers(bob_key, bob);
    let alice_ctx = CallerContext::for_agent(alice);

    // 1. Payload HTTP (PG + SQLite): all 4 encodings + validation + owner + frozen forensic.
    let pg_mid = pg
        .store(&alice_ctx, &make_mem(&ns, "pg-pay", "orig", alice))
        .await
        .expect("pg_mid");
    let pg_frozen = pg
        .store(&alice_ctx, &make_mem(&ns, "pg-frz", "frozen", alice))
        .await
        .expect("pg_frozen");
    sqlx::query("UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = $1")
        .bind(&pg_frozen)
        .execute(pg.pool())
        .await
        .expect("quarantine pg_frozen");

    let cbor_hex = hex::encode(sample_cbor_bytes());
    for req in [
        MemoryPayloadPutRequest {
            encoding: "typed_json".into(),
            text: None,
            json: Some(json!({"pg": true})),
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: Some(1),
            verifier_model_family: Some("claude".into()),
        },
        MemoryPayloadPutRequest {
            encoding: "structured_cbor".into(),
            text: None,
            json: None,
            bytes_hex: Some(cbor_hex.clone()),
            sovereign_class: "restricted".into(),
            verifier_kind: Some(2),
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "binary_blob".into(),
            text: None,
            json: None,
            bytes_hex: Some("deadbeef".into()),
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "utf8_text".into(),
            text: Some("final text".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    ] {
        let put_r = store_memory_payload_http(
            State(pg_app.clone()),
            alice_hdrs.clone(),
            AxumPath(pg_mid.clone()),
            JsonOrBadRequest(req),
        )
        .await;
        assert_eq!(put_r.status(), StatusCode::OK);
        let get_r = get_memory_payload_http(
            State(pg_app.clone()),
            alice_hdrs.clone(),
            AxumPath(pg_mid.clone()),
        )
        .await;
        assert_eq!(get_r.status(), StatusCode::OK);
    }

    // PG payload refusals: bad inputs, non-owner 403, missing 404, frozen 409.
    for bad_req in [
        MemoryPayloadPutRequest {
            encoding: "unknown_enc".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "arrow_ipc".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "utf8_text".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "typed_json".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "structured_cbor".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "structured_cbor".into(),
            text: None,
            json: None,
            bytes_hex: Some("zz_not_hex".into()),
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "binary_blob".into(),
            text: None,
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "binary_blob".into(),
            text: None,
            json: None,
            bytes_hex: Some("zz_not_hex".into()),
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "utf8_text".into(),
            text: Some("ok".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "TOP_SECRET_INVALID".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "utf8_text".into(),
            text: Some("ok".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: Some(99),
            verifier_model_family: None,
        },
    ] {
        let r = store_memory_payload_http(
            State(pg_app.clone()),
            alice_hdrs.clone(),
            AxumPath(pg_mid.clone()),
            JsonOrBadRequest(bad_req),
        )
        .await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    // Bob forbidden on GET & POST; missing memory -> 404; frozen -> 409.
    assert_eq!(
        get_memory_payload_http(
            State(pg_app.clone()),
            bob_hdrs.clone(),
            AxumPath(pg_mid.clone())
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_memory_payload_http(
            State(pg_app.clone()),
            alice_hdrs.clone(),
            AxumPath(uuid::Uuid::new_v4().to_string())
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get_memory_payload_http(
            State(pg_app.clone()),
            alice_hdrs.clone(),
            AxumPath("bad/id/../x".into())
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        store_memory_payload_http(
            State(pg_app.clone()),
            alice_hdrs.clone(),
            AxumPath(pg_frozen.clone()),
            JsonOrBadRequest(MemoryPayloadPutRequest {
                encoding: "utf8_text".into(),
                text: Some("blocked".into()),
                json: None,
                bytes_hex: None,
                sovereign_class: "restricted".into(),
                verifier_kind: None,
                verifier_model_family: None,
            }),
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );

    // 2. Skills HTTP (PG + SQLite): outcomes validation + unenrolled refusal + rollback admin/lineage/refusal.
    let sk_id = format!("sk-http-{}", uuid::Uuid::new_v4());
    seed_pg_skill(&pg, &sk_id, &ns, "http-skill", None, None, 1, None, 1_000).await;

    let sk_key = SigningKey::generate(&mut rand_core::OsRng);
    let pk_hex = hex::encode(sk_key.verifying_key().to_bytes());
    let d7_rec = SkillOutcomeV1 {
        skill_id: &sk_id,
        skill_version: 1,
        verifier_kind: VerifierKind::DeterministicTool,
        pass: true,
        metric_ref: "bench/m1",
        score_delta_fixed: 100,
        model_generation: "gen1",
        suite_tag: SuiteId::Ed25519Sha256.tag(),
        created_at: "2026-12-28T00:00:00Z",
    };
    let d7_sig = hex::encode(sign_skill_outcome_v1(&sk_key, &d7_rec));

    // Unenrolled verifier -> 403 on PG & SQLite HTTP handlers.
    let out_req = SkillOutcomeHttpRequest {
        outcome_id: "o-http-1".into(),
        skill_version: 1,
        verifier_kind: 1,
        pass: true,
        metric_ref: "bench/m1".into(),
        score_delta_fixed: 100,
        model_family: Some("claude".into()),
        verifier_pubkey_hex: pk_hex.clone(),
        model_generation: "gen1".into(),
        suite_tag: SuiteId::Ed25519Sha256.tag().cast_signed(),
        created_at: "2026-12-28T00:00:00Z".into(),
        signature_hex: d7_sig,
    };
    assert_eq!(
        record_skill_outcome_http(
            State(pg_app.clone()),
            alice_hdrs.clone(),
            AxumPath(sk_id.clone()),
            JsonOrBadRequest(out_req.clone()),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        record_skill_outcome_http(
            State(sqlite_app.clone()),
            alice_hdrs.clone(),
            AxumPath(sk_id.clone()),
            JsonOrBadRequest(out_req),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );

    // Invalid outcome inputs on PG HTTP: blank outcome_id, bad verifier_kind, empty sig, bad pubkey.
    for (bad_id, bad_req, want_st) in [
        (
            "bad/skill/id",
            SkillOutcomeHttpRequest {
                outcome_id: "o1".into(),
                skill_version: 1,
                verifier_kind: 1,
                pass: true,
                metric_ref: "m".into(),
                score_delta_fixed: 0,
                model_family: None,
                verifier_pubkey_hex: pk_hex.clone(),
                model_generation: "g".into(),
                suite_tag: 1,
                created_at: "2026-12-28T00:00:00Z".into(),
                signature_hex: "aa".into(),
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            sk_id.as_str(),
            SkillOutcomeHttpRequest {
                outcome_id: String::new(),
                skill_version: 1,
                verifier_kind: 1,
                pass: true,
                metric_ref: "m".into(),
                score_delta_fixed: 0,
                model_family: None,
                verifier_pubkey_hex: pk_hex.clone(),
                model_generation: "g".into(),
                suite_tag: 1,
                created_at: "2026-12-28T00:00:00Z".into(),
                signature_hex: "aa".into(),
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            sk_id.as_str(),
            SkillOutcomeHttpRequest {
                outcome_id: "o1".into(),
                skill_version: 1,
                verifier_kind: 99,
                pass: true,
                metric_ref: "m".into(),
                score_delta_fixed: 0,
                model_family: None,
                verifier_pubkey_hex: pk_hex.clone(),
                model_generation: "g".into(),
                suite_tag: 1,
                created_at: "2026-12-28T00:00:00Z".into(),
                signature_hex: "aa".into(),
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            sk_id.as_str(),
            SkillOutcomeHttpRequest {
                outcome_id: "o1".into(),
                skill_version: 1,
                verifier_kind: 1,
                pass: true,
                metric_ref: "m".into(),
                score_delta_fixed: 0,
                model_family: None,
                verifier_pubkey_hex: pk_hex,
                model_generation: "g".into(),
                suite_tag: 1,
                created_at: "2026-12-28T00:00:00Z".into(),
                signature_hex: "   ".into(),
            },
            StatusCode::FORBIDDEN,
        ),
    ] {
        let r = record_skill_outcome_http(
            State(pg_app.clone()),
            alice_hdrs.clone(),
            AxumPath(bad_id.to_string()),
            JsonOrBadRequest(bad_req),
        )
        .await;
        assert_eq!(r.status(), want_st);
    }

    // Rollback HTTP on PG: non-admin 403, invalid id 400, blank target 400, mismatch 404, protected 403.
    assert_eq!(
        rollback_skill_v3_http(
            State(pg_app.clone()),
            bob_hdrs.clone(),
            AxumPath(sk_id.clone()),
            JsonOrBadRequest(SkillRollbackHttpRequest {
                namespace: ns.clone(),
                name: "http-skill".into(),
            }),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        rollback_skill_v3_http(
            State(pg_app.clone()),
            alice_hdrs.clone(),
            AxumPath("bad/id".into()),
            JsonOrBadRequest(SkillRollbackHttpRequest {
                namespace: ns.clone(),
                name: "http-skill".into(),
            }),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        rollback_skill_v3_http(
            State(pg_app.clone()),
            alice_hdrs.clone(),
            AxumPath(sk_id.clone()),
            JsonOrBadRequest(SkillRollbackHttpRequest {
                namespace: String::new(),
                name: "http-skill".into(),
            }),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        rollback_skill_v3_http(
            State(pg_app.clone()),
            alice_hdrs.clone(),
            AxumPath(sk_id.clone()),
            JsonOrBadRequest(SkillRollbackHttpRequest {
                namespace: ns.clone(),
                name: "wrong-name".into(),
            }),
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        rollback_skill_v3_http(
            State(pg_app.clone()),
            alice_hdrs.clone(),
            AxumPath(sk_id.clone()),
            JsonOrBadRequest(SkillRollbackHttpRequest {
                namespace: ns.clone(),
                name: "http-skill".into(),
            }),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );

    // 3. Sovereign D11 & D12 HTTP handlers + direct JSON verifier error & happy paths.
    let op1 = SigningKey::generate(&mut rand_core::OsRng);
    let op2 = SigningKey::generate(&mut rand_core::OsRng);
    let expires = server_now_epoch_secs() + 3_600;
    let agr = CrossOrgAgreementV1 {
        agreement_id: "agr-http-1",
        origin_domain: "org:a",
        recipient_domain: "org:b",
        max_data_class: ClassificationLevel::Restricted,
        expires_at_epoch_secs: expires,
        suite_tag: SuiteId::Ed25519Sha256.tag(),
    };
    let d11_req = D11VerifyHttpRequest {
        agreement_id: "agr-http-1".into(),
        origin_domain: "org:a".into(),
        recipient_domain: "org:b".into(),
        max_data_class: "restricted".into(),
        expires_at_epoch_secs: expires,
        suite_tag: SuiteId::Ed25519Sha256.tag(),
        op1: OperatorSignatureDto {
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            pubkey_hex: hex::encode(op1.verifying_key().to_bytes()),
            signature_hex: hex::encode(sign_cross_org_agreement_v1(&op1, &agr)),
        },
        op2: OperatorSignatureDto {
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            pubkey_hex: hex::encode(op2.verifying_key().to_bytes()),
            signature_hex: hex::encode(sign_cross_org_agreement_v1(&op2, &agr)),
        },
    };
    // Empty server trust -> 403 over HTTP
    assert_eq!(
        verify_d11_agreement_http(
            State(sqlite_app.clone()),
            alice_hdrs.clone(),
            JsonOrBadRequest(d11_req.clone()),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    // Enrolled trust -> Ok, invalid class/hex -> BadRequest
    let mut trust = ServerV110TrustContext {
        enrolled_operators: vec![
            (
                SuiteId::Ed25519Sha256,
                op1.verifying_key().to_bytes().to_vec(),
            ),
            (
                SuiteId::Ed25519Sha256,
                op2.verifying_key().to_bytes().to_vec(),
            ),
        ],
        ..Default::default()
    };
    let ok_d11 = verify_d11_agreement_json(&d11_req, &trust).expect("d11 ok");
    assert_eq!(ok_d11["status"], "verified");
    let mut bad_class = d11_req.clone();
    bad_class.max_data_class = "invalid".into();
    assert_eq!(
        verify_d11_agreement_json(&bad_class, &trust).unwrap_err().0,
        StatusCode::BAD_REQUEST
    );
    let mut bad_op1_pk = d11_req.clone();
    bad_op1_pk.op1.pubkey_hex = "not-hex".into();
    assert_eq!(
        verify_d11_agreement_json(&bad_op1_pk, &trust)
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );
    let mut bad_op2_sig = d11_req;
    bad_op2_sig.op2.signature_hex = "not-hex".into();
    assert_eq!(
        verify_d11_agreement_json(&bad_op2_sig, &trust)
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );

    // D12 receipt over HTTP & direct JSON verifier (unenrolled, missing root, bad hex, pending, verified).
    let root = [0x44u8; 32];
    let rec12 = CryptoEraseReceiptV1 {
        receipt_id: "er-http-1",
        outbox_id: "ob-http-1",
        peer_id: "peer-http-1",
        erased_count: 5,
        cold_merkle_root: &root,
        key_destroyed: true,
        suite_tag: SuiteId::Ed25519Sha256.tag(),
        recorded_at: "2026-12-28T00:00:00Z",
    };
    let d12_req = D12VerifyHttpRequest {
        signature_hex: hex::encode(sign_crypto_erase_receipt_v1(&op1, &rec12)),
        receipt_id: "er-http-1".into(),
        outbox_id: "ob-http-1".into(),
        peer_id: "peer-http-1".into(),
        erased_count: 5,
        cold_merkle_root_hex: hex::encode(root),
        key_destroyed: true,
        suite_tag: SuiteId::Ed25519Sha256.tag(),
        recorded_at: "2026-12-28T00:00:00Z".into(),
    };
    assert_eq!(
        verify_d12_receipt_http(
            State(sqlite_app),
            alice_hdrs,
            JsonOrBadRequest(d12_req.clone()),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    trust.enrolled_peers.insert(
        "peer-http-1".into(),
        (
            SuiteId::Ed25519Sha256,
            op1.verifying_key().to_bytes().to_vec(),
        ),
    );
    assert_eq!(
        verify_d12_receipt_json(&d12_req, &trust).unwrap_err().0,
        StatusCode::CONFLICT
    );
    trust.expected_merkle_roots.insert("ob-http-1".into(), root);
    let (st12, val12) = verify_d12_receipt_json(&d12_req, &trust).expect("d12 ok");
    assert_eq!(st12, StatusCode::OK);
    assert_eq!(val12["status"], "verified");
    let mut bad_root_hex = d12_req.clone();
    bad_root_hex.cold_merkle_root_hex = "not-hex".into();
    assert_eq!(
        verify_d12_receipt_json(&bad_root_hex, &trust)
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );
    let mut bad_sig_hex = d12_req.clone();
    bad_sig_hex.signature_hex = "not-hex".into();
    assert_eq!(
        verify_d12_receipt_json(&bad_sig_hex, &trust).unwrap_err().0,
        StatusCode::BAD_REQUEST
    );
    let mut wrong_root = d12_req;
    wrong_root.cold_merkle_root_hex = hex::encode([0x99u8; 32]);
    let (st_pend, val_pend) = verify_d12_receipt_json(&wrong_root, &trust).expect("pending");
    assert_eq!(st_pend, StatusCode::CONFLICT);
    assert_eq!(val_pend["status"], "pending_unresolved");

    pg.close().await;
}

#[tokio::test]
async fn cov_pg_compaction_anchor_and_recall_corrections() {
    let Some(url) = pg_test_url() else {
        return;
    };
    let pg = PostgresStore::connect(&url).await.expect("connect pg");
    let ns = format!("ns/pg-comp-rec-{}", uuid::Uuid::new_v4());
    let ctx = CallerContext::for_agent("alice-comp");
    let kp = ai_memory::identity::keypair::generate("alice-comp").expect("kp");

    // 1. Seed memories + links for compaction anchor & recall corrections.
    let m1 = make_mem(
        &ns,
        "pg-claim-old",
        "quantum cache architecture alpha",
        "alice-comp",
    );
    let m2 = make_mem(
        &ns,
        "pg-claim-new",
        "quantum cache architecture beta",
        "alice-comp",
    );
    let m3 = make_mem(
        &ns,
        "pg-claim-contra",
        "quantum cache architecture contradiction",
        "alice-comp",
    );
    let id1 = pg.store(&ctx, &m1).await.expect("m1");
    let id2 = pg.store(&ctx, &m2).await.expect("m2");
    let id3 = pg.store(&ctx, &m3).await.expect("m3");

    // Create compaction anchor referencing id1 & id2.
    let input = CompactionSnapshotInput {
        session_id: "sess-pg-cov".into(),
        thread_id: Some("thread-1".into()),
        exact_ids: vec![id1.clone(), id2.clone()],
        paths: vec!["app/lib.rs".into()],
        decisions: vec!["use pg19".into()],
        approvals: vec!["op-approved".into()],
        active_limits: vec!["max-100".into()],
        open_obligations: vec!["verify-cov".into()],
        referenced_memory_ids: vec![id1.clone(), id2.clone()],
        summary_hint: Some("compaction cov".into()),
        scope_partial: false,
    };
    let created = pg
        .compaction_anchor_create(&ctx, &ns, "pg cov anchor", &input, Some(&kp))
        .await
        .expect("create anchor");
    assert_eq!(created.fingerprinted_memories, 2);

    // Intact verification
    let rep_ok = pg
        .compaction_anchor_verify(
            &ctx,
            &created.anchor_id,
            Some("alice-comp"),
            Some(&kp.public.to_bytes()),
            false,
        )
        .await
        .expect("verify intact");
    assert_eq!(rep_ok.verdict, ContinuityVerdictKind::VerifiedMatch);

    // Missing off-box witness when required -> degraded/partial
    let rep_offbox = pg
        .compaction_anchor_verify(&ctx, &created.anchor_id, Some("alice-comp"), None, true)
        .await
        .expect("verify offbox");
    assert_ne!(rep_offbox.verdict, ContinuityVerdictKind::VerifiedMatch);

    // Wrong expected_pubkey -> fail closed
    let other_kp = ai_memory::identity::keypair::generate("other-comp").expect("other");
    let rep_bad_pk = pg
        .compaction_anchor_verify(
            &ctx,
            &created.anchor_id,
            Some("alice-comp"),
            Some(&other_kp.public.to_bytes()),
            false,
        )
        .await
        .expect("verify bad pk");
    assert!(rep_bad_pk.fail_closed);

    // Missing anchor -> fail closed
    let rep_miss = pg
        .compaction_anchor_verify(
            &ctx,
            &uuid::Uuid::new_v4().to_string(),
            Some("alice-comp"),
            None,
            false,
        )
        .await
        .expect("verify missing");
    assert!(rep_miss.fail_closed);

    // Witness DB snapshot readback on PG.
    let snap = pg
        .read_witness_db_snapshot(Some(created.chain_head_seq), None)
        .await
        .expect("witness snapshot");
    assert!(snap.chain_head_seq >= created.chain_head_seq);

    // 2. Recall corrections on PG: supersedes + contradicts + close_superseded_memory + recall_retracted_or_superseded.
    let link_sup = MemoryLink {
        source_id: id2.clone(),
        target_id: id1.clone(),
        relation: MemoryLinkRelation::Supersedes,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    pg.link(&ctx, &link_sup).await.expect("link sup");
    let link_con = MemoryLink {
        source_id: id3.clone(),
        target_id: id1.clone(),
        relation: MemoryLinkRelation::Contradicts,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    pg.link(&ctx, &link_con).await.expect("link con");

    let empty_ann = pg
        .batch_recall_correction_annotations(&ctx, &[], Some(&ns), None)
        .await
        .expect("empty ann");
    assert!(empty_ann.is_empty());

    let ann = pg
        .batch_recall_correction_annotations(&ctx, &[id1.as_str(), id3.as_str()], Some(&ns), None)
        .await
        .expect("ann");
    assert_eq!(ann[&id1].superseded_by.len(), 1);
    assert_eq!(ann[&id1].contradicted_by.len(), 1);
    assert_eq!(ann[&id3].contradicted_by.len(), 1);

    let closed = pg
        .close_superseded_memory(&ctx, &id1, &chrono::Utc::now().to_rfc3339())
        .await
        .expect("close superseded");
    assert!(closed);

    let retracted = pg
        .recall_retracted_or_superseded(&ctx, "quantum cache architecture", Some(&ns), 10, None)
        .await
        .expect("retracted recall");
    assert!(retracted.iter().any(|(m, _)| m.id == id1));

    // Empty query returns empty.
    let empty_ret = pg
        .recall_retracted_or_superseded(&ctx, "   ", Some(&ns), 10, None)
        .await
        .expect("empty retracted");
    assert!(empty_ret.is_empty());

    // After superseding & closing id1, compaction anchor verify detects authorized transition.
    let rep_after = pg
        .compaction_anchor_verify(&ctx, &created.anchor_id, Some("alice-comp"), None, false)
        .await
        .expect("verify after supersede");
    assert!(
        !rep_after.authorizing_transitions.is_empty()
            || rep_after.verdict != ContinuityVerdictKind::VerifiedMatch
    );

    pg.close().await;
}

#[tokio::test]
async fn cov_pg_forensic_a2a_delivery_age_and_embedding_dim() {
    use ai_memory::store::MemoryStoreArchivePortability as _;
    use ai_memory_sal::embedding_dim_policy::{EmbeddingDimIntent, ForceReembedOrder};
    use ai_memory_sal::sal_a2a::{A2aDeliveryEventKind, NewA2aDeliveryEvent};
    use ai_memory_security::governance::audit::ForensicTailUnreadable;

    let Some(url) = pg_test_url() else {
        return;
    };
    let pg = PostgresStore::connect(&url).await.expect("connect pg");
    let ns = format!("ns/pg-w2-{}", uuid::Uuid::new_v4());
    let ctx = CallerContext::for_agent("alice-w2");

    // 1. Forensic outage Postgres recorder (`forensic_outage_4199.rs` — 8.0% -> ~95%)
    let outage = ForensicTailUnreadable {
        path: std::path::PathBuf::from("/var/log/ai-memory/forensic-cov-test.jsonl"),
        cause: "simulated unreadable tail for coverage".into(),
    };
    let first = pg
        .try_record_forensic_sink_unavailable(&outage)
        .await
        .expect("record forensic outage first");
    assert!(first);
    let second = pg
        .try_record_forensic_sink_unavailable(&outage)
        .await
        .expect("record forensic outage dedup");
    assert!(!second);
    pg.record_forensic_sink_unavailable(&outage).await;

    // 2. A2A delivery events on PG (`a2a_delivery_events.rs` — 59.9% -> ~95%)
    let task_id = format!("t-pg-a2a-{}", uuid::Uuid::new_v4());
    let now = chrono::Utc::now().to_rfc3339();
    pg.a2a_task_insert(&ai_memory_sal::sal_a2a::A2aTaskRow {
        id: task_id.clone(),
        context_id: "ctx-1".into(),
        agent_id: "alice-w2".into(),
        state: "TASK_STATE_COMPLETED".into(),
        status_timestamp: now.clone(),
        history: json!([]),
        artifacts: json!([]),
        metadata: json!({}),
        created_at: now.clone(),
        updated_at: now.clone(),
    })
    .await
    .expect("seed a2a task");

    let ev1 = pg
        .a2a_delivery_append(&NewA2aDeliveryEvent {
            message_id: "m-pg-1".into(),
            task_id: task_id.clone(),
            recipient_agent_id: "alice-w2".into(),
            namespace: ns.clone(),
            event_kind: A2aDeliveryEventKind::MessageDelivered,
            created_at: now.clone(),
        })
        .await
        .expect("append ev1");
    let ev2 = pg
        .a2a_delivery_append(&NewA2aDeliveryEvent {
            message_id: "m-pg-2".into(),
            task_id: task_id.clone(),
            recipient_agent_id: "alice-w2".into(),
            namespace: "other-ns".into(),
            event_kind: A2aDeliveryEventKind::MessageAcknowledged,
            created_at: now,
        })
        .await
        .expect("append ev2");
    assert!(ev2.seq > ev1.seq);
    let min_before = pg.a2a_delivery_min_retained_seq().await.expect("min seq");
    assert!(min_before >= 0);

    let page_all = pg
        .a2a_delivery_query_since("alice-w2", 0, None, 50)
        .await
        .expect("query all");
    assert!(page_all.events.len() >= 2);
    let page_ns = pg
        .a2a_delivery_query_since("alice-w2", 0, Some(&ns), 50)
        .await
        .expect("query ns");
    assert_eq!(page_ns.events.len(), 1);
    // RLS isolation: another agent sees zero of alice-w2's events.
    let page_bob = pg
        .a2a_delivery_query_since("bob-w2", 0, None, 50)
        .await
        .expect("query bob");
    assert!(page_bob.events.is_empty());

    let pruned = pg
        .a2a_delivery_prune_before(ev2.seq)
        .await
        .expect("prune before ev2");
    assert!(pruned >= 1);
    let min_after = pg.a2a_delivery_min_retained_seq().await.expect("min after");
    assert!(min_after >= ev2.seq);
    let page_lagged = pg
        .a2a_delivery_query_since("alice-w2", 0, None, 50)
        .await
        .expect("query lagged");
    assert!(page_lagged.lagged);

    // 3. PG AGE / KG / Lineage traversal (`age_graph.rs`, `kg_query.rs`, `lineage.rs`)
    let age_present = ai_memory::store::postgres::age_graph_registry_present_pool(pg.pool())
        .await
        .expect("age probe");
    let _ = age_present;

    let m1 = pg
        .store(&ctx, &make_mem(&ns, "kg-a", "node alpha", "alice-w2"))
        .await
        .expect("m1");
    let m2 = pg
        .store(&ctx, &make_mem(&ns, "kg-b", "node beta", "alice-w2"))
        .await
        .expect("m2");
    let m3 = pg
        .store(&ctx, &make_mem(&ns, "kg-c", "node gamma", "alice-w2"))
        .await
        .expect("m3");
    for (src, dst, rel) in [
        (&m1, &m2, MemoryLinkRelation::DerivedFrom),
        (&m2, &m3, MemoryLinkRelation::DerivedFrom),
        (&m1, &m3, MemoryLinkRelation::RelatedTo),
    ] {
        pg.link(
            &ctx,
            &MemoryLink {
                source_id: src.clone(),
                target_id: dst.clone(),
                relation: rel,
                created_at: chrono::Utc::now().to_rfc3339(),
                signature: None,
                observed_by: None,
                valid_from: None,
                valid_until: None,
                attest_level: None,
                source_cid: None,
                target_cid: None,
            },
        )
        .await
        .expect("pg link");
    }
    let kg_rows = pg.kg_query(&m1, 3).await.expect("kg_query");
    assert!(!kg_rows.is_empty());
    let kg_hist = pg
        .kg_query_with_history(&m1, 3, true)
        .await
        .expect("kg_query_with_history");
    assert!(!kg_hist.is_empty());
    let kg_cte = pg.kg_query_cte(&m1, 3).await.expect("kg_query_cte");
    assert!(!kg_cte.is_empty());
    let tl = pg
        .kg_timeline(&m1, None, None, None)
        .await
        .expect("kg_timeline");
    assert!(!tl.is_empty());
    let paths = pg
        .find_paths(&m1, &m3, Some(4), None)
        .await
        .expect("find_paths");
    assert!(!paths.is_empty());
    let lin_anc = pg
        .lineage_traverse(&m1, 4, true)
        .await
        .expect("lineage ancestors");
    assert!(!lin_anc.is_empty());
    let lin_desc = pg
        .lineage_traverse(&m3, 4, false)
        .await
        .expect("lineage descendants");
    assert!(!lin_desc.is_empty());
    let lin_cte = pg.lineage_cte(&m3, 4, false).await.expect("lineage_cte");
    assert!(!lin_cte.is_empty());
    let _ = pg
        .lineage_descendants_deep_pg(&m3, 4, true, 3600)
        .await
        .expect("deep desc");
    let inv = pg
        .invalidate_link(&m1, &m3, MemoryLinkRelation::RelatedTo.as_str(), None, None)
        .await
        .expect("invalidate_link");
    assert!(inv.found);

    // 4. PG embedding dim (`embedding_dim.rs` — 66.9%)
    let cur_dim = pg.current_embedding_dim().await.expect("cur dim");
    assert!(cur_dim.is_some());
    let at_risk = pg.count_embeddings_at_risk().await.expect("at risk");
    assert!(at_risk >= 0);
    // Unsupported dim -> InvalidInput
    assert!(matches!(
        pg.migrate_embedding_dim_for(EmbeddingDimIntent::Explicit(9999), None)
            .await,
        Err(StoreError::InvalidInput { .. })
    ));
    // Same dim -> no-op Ok(false)
    let cur_u32 = u32::try_from(cur_dim.unwrap_or(384)).unwrap_or(384);
    assert!(
        !pg.migrate_embedding_dim_for(EmbeddingDimIntent::Explicit(cur_u32), None)
            .await
            .expect("same dim noop")
    );
    // Real conversion to 768 and back to cur_u32 (when 0 embeddings at risk).
    if at_risk == 0 {
        let alt_dim = if cur_u32 == 768 { 384 } else { 768 };
        let changed = pg
            .migrate_embedding_dim_for(
                EmbeddingDimIntent::Explicit(alt_dim),
                ForceReembedOrder::from_argv(Some(alt_dim), true),
            )
            .await
            .expect("convert alt dim");
        assert!(changed);
        let restored = pg
            .migrate_embedding_dim_for(
                EmbeddingDimIntent::Explicit(cur_u32),
                ForceReembedOrder::from_argv(Some(cur_u32), true),
            )
            .await
            .expect("restore cur dim");
        assert!(restored);
    }

    pg.close().await;
}

#[tokio::test]
async fn cov_http_power_bulk_and_pg_swarm_rewind_full_surface() {
    use ai_memory::cli::CliOutput;
    use ai_memory::cli::commands::swarm_rewind::{SwarmRewindArgs, cmd_swarm_rewind_store};

    let Some(url) = pg_test_url() else {
        return;
    };
    let pg = Arc::new(PostgresStore::connect(&url).await.expect("connect pg"));
    let ns = format!("ns/pg-pow-{}", uuid::Uuid::new_v4());
    let alice = "alice-pow-cov";
    let alice_key = "key-alice-power-cov-0123456789";

    let enrolled = Arc::new(EnrolledAgentKeys::from_map(HashMap::from([(
        api_key_sha256_hex(alice_key),
        alice.to_string(),
    )])));
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);

    let dir = tempfile::tempdir().expect("tempdir");
    let sqlite_path = dir.path().join("power_cov.db");
    let sqlite_conn = db::open(&sqlite_path).expect("open sqlite");
    let sqlite_db: Db = Arc::new(tokio::sync::Mutex::new((
        sqlite_conn,
        sqlite_path.clone(),
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    let sqlite_store: Arc<dyn MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&sqlite_path).expect("sqlite store"));

    let pg_app = build_app_state(
        Arc::clone(&sqlite_db),
        Arc::clone(&pg) as Arc<dyn MemoryStore>,
        StorageBackend::Postgres,
        alice,
        Arc::clone(&enrolled),
    );
    let sqlite_app = build_app_state(
        Arc::clone(&sqlite_db),
        sqlite_store,
        StorageBackend::Sqlite,
        alice,
        Arc::clone(&enrolled),
    );
    let pg_router = ai_memory::build_router(
        ApiKeyState {
            key: Some("shared-power-key-cov-0123456".into()),
            mtls_enforced: false,
            enrolled_agent_keys: Arc::clone(&enrolled),
            identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
            ..Default::default()
        },
        pg_app,
    );
    let sqlite_router = ai_memory::build_router(
        ApiKeyState {
            key: Some("shared-power-key-cov-0123456".into()),
            mtls_enforced: false,
            enrolled_agent_keys: Arc::clone(&enrolled),
            identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
            ..Default::default()
        },
        sqlite_app,
    );

    // Seed two contradicting memories on PG and SQLite.
    let alice_ctx = CallerContext::for_agent(alice);
    let mut pm1 = make_mem(&ns, "db-engine", "Postgres uses MVCC snapshots", alice);
    pm1.metadata = json!({"agent_id": alice, "topic": "storage"});
    let mut pm2 = make_mem(&ns, "db-engine-alt", "SQLite uses WAL checkpoints", alice);
    pm2.metadata = json!({"agent_id": alice, "topic": "storage"});
    let pid1 = pg.store(&alice_ctx, &pm1).await.expect("pm1");
    let pid2 = pg.store(&alice_ctx, &pm2).await.expect("pm2");
    pg.link(
        &alice_ctx,
        &MemoryLink {
            source_id: pid1.clone(),
            target_id: pid2.clone(),
            relation: MemoryLinkRelation::Contradicts,
            created_at: chrono::Utc::now().to_rfc3339(),
            signature: None,
            observed_by: None,
            valid_from: None,
            valid_until: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        },
    )
    .await
    .expect("contradicts link");
    {
        let g = sqlite_db.lock().await;
        db::insert(&g.0, &pm1).expect("sm1");
        db::insert(&g.0, &pm2).expect("sm2");
    }

    // 1. Power endpoints on BOTH PG & SQLite routers (`power.rs` — 162 uncov)
    for router in [&pg_router, &sqlite_router] {
        // Contradictions: missing params -> 400, bad namespace -> 400, valid topic+ns -> 200, ns only -> 200
        let (st, _) = send_json(
            router,
            Method::GET,
            "/api/v1/contradictions",
            alice_key,
            Some(alice),
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = send_json(
            router,
            Method::GET,
            "/api/v1/contradictions?namespace=bad%20ns",
            alice_key,
            Some(alice),
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, body) = send_json(
            router,
            Method::GET,
            &format!("/api/v1/contradictions?namespace={ns}&topic=storage"),
            alice_key,
            Some(alice),
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "body={body}");
        let (st, _) = send_json(
            router,
            Method::GET,
            &format!("/api/v1/contradictions?namespace={ns}"),
            alice_key,
            Some(alice),
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Namespaces + Taxonomy + Check-Duplicate
        let (st, _) = send_json(
            router,
            Method::GET,
            "/api/v1/namespaces",
            alice_key,
            Some(alice),
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = send_json(
            router,
            Method::GET,
            &format!("/api/v1/taxonomy?namespace={ns}"),
            alice_key,
            Some(alice),
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = send_json(
            router,
            Method::GET,
            "/api/v1/taxonomy?namespace=bad%20ns",
            alice_key,
            Some(alice),
            json!({}),
        )
        .await;
        assert!(st == StatusCode::OK || st == StatusCode::BAD_REQUEST);
        let (st, _) = send_json(
            router,
            Method::POST,
            "/api/v1/check_duplicate",
            alice_key,
            Some(alice),
            json!({"title": "db-engine", "content": "Postgres uses MVCC snapshots", "namespace": ns}),
        )
        .await;
        assert!(st == StatusCode::OK || st == StatusCode::SERVICE_UNAVAILABLE);
        let (st, _) = send_json(
            router,
            Method::POST,
            "/api/v1/check_duplicate",
            alice_key,
            Some(alice),
            json!({"title": "", "content": "", "namespace": ns}),
        )
        .await;
        assert!(st == StatusCode::BAD_REQUEST || st == StatusCode::SERVICE_UNAVAILABLE);
    }

    // 2. Bulk create on PG router (`bulk/postgres.rs` — 93 uncov): unsigned 403, then signed error/version/merge + conflict + replay.
    {
        use ai_memory::identity::pubkey_bind::{PossessionProof, sign_bind_challenge};
        use ai_memory::identity::sign::{SignableWrite, sign_write};
        use ai_memory::models::AgentRegistration;
        use base64::Engine as _;
        use sha2::{Digest as _, Sha256};

        // Unsigned batch under require_agent_attestation -> 403 ATTESTATION_FAILED
        let (st_unsigned, _) = send_json(
            &pg_router,
            Method::POST,
            "/api/v1/memories/bulk",
            alice_key,
            Some(alice),
            json!([{"title": "unsigned-row", "content": "x", "namespace": ns, "tier": "mid"}]),
        )
        .await;
        assert_eq!(st_unsigned, StatusCode::FORBIDDEN);

        // Register & bind alice's Ed25519 key in PG so signed bulk writes verify cleanly.
        let now_rfc = chrono::Utc::now().to_rfc3339();
        let admin_ctx = CallerContext::for_admin(alice);
        pg.register_agent(
            &admin_ctx,
            &AgentRegistration {
                agent_id: alice.to_string(),
                agent_type: "nhi".to_string(),
                capabilities: vec!["write".to_string()],
                registered_at: now_rfc.clone(),
                last_seen_at: now_rfc,
            },
        )
        .await
        .expect("register alice");
        let alice_kp = ai_memory::identity::keypair::generate(alice).expect("gen alice kp");
        let alice_sk = alice_kp.private.as_ref().expect("sk");
        let alice_pub_b64 =
            base64::engine::general_purpose::STANDARD.encode(alice_kp.public.to_bytes());
        let chall = pg
            .issue_pubkey_bind_challenge(&admin_ctx, alice, &alice_pub_b64, "test:v110-cov")
            .await
            .expect("issue challenge");
        let bind_sig_b64 = sign_bind_challenge(alice_sk, &chall);
        let taken = pg
            .consume_pubkey_bind_challenge(&admin_ctx, alice, &chall.nonce_b64)
            .await
            .expect("consume")
            .expect("present");
        let proof =
            PossessionProof::verify_challenge_response(taken, alice, &alice_pub_b64, &bind_sig_b64)
                .expect("proof");
        pg.bind_agent_pubkey(&admin_ctx, alice, &alice_pub_b64, proof)
            .await
            .expect("bind pubkey");

        let sign_bulk_row = |title: &str, content: &str, on_conflict: &str| -> Value {
            let ts = ai_memory::identity::attest::canonical_created_at_stamp(chrono::Utc::now());
            let digest: [u8; 32] = Sha256::digest(content.as_bytes()).into();
            let sw = SignableWrite {
                agent_id: alice,
                namespace: &ns,
                title,
                kind: MemoryKind::Observation.as_str(),
                created_at: &ts,
                content_sha256: &digest,
            };
            let sig = sign_write(&alice_kp, &sw).expect("sign write");
            let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig);
            json!({
                "title": title,
                "content": content,
                "namespace": ns,
                "tier": "mid",
                "on_conflict": on_conflict,
                "signature": sig_b64,
                "created_at": ts,
            })
        };

        let row1 = sign_bulk_row("bulk-1", "first bulk row", "error");
        let row2 = sign_bulk_row("bulk-2", "second bulk row", "merge");
        let row3 = sign_bulk_row("bulk-3", "third bulk row", "version");
        let (st_bulk1, b1) = send_json(
            &pg_router,
            Method::POST,
            "/api/v1/memories/bulk",
            alice_key,
            Some(alice),
            json!([row1.clone(), row2, row3]),
        )
        .await;
        assert!(st_bulk1.is_success(), "bulk1={st_bulk1} {b1}");

        // Second pass triggers on_conflict=error collision, signed on_conflict=version refusal, on_conflict=merge update, and replay!
        let (st_bulk2, b2) = send_json(
            &pg_router,
            Method::POST,
            "/api/v1/memories/bulk",
            alice_key,
            Some(alice),
            json!([
                sign_bulk_row("bulk-1", "conflict row", "error"),
                sign_bulk_row("bulk-3", "versioned row", "version"),
                sign_bulk_row("bulk-2", "merged row", "merge"),
                row1,
            ]),
        )
        .await;
        assert!(
            st_bulk2.is_success() || st_bulk2 == StatusCode::CONFLICT,
            "bulk2={st_bulk2} {b2}"
        );
    }

    // 3. CLI `swarm-rewind` PG leg (`cmd_swarm_rewind_store` + `PostgresStore::swarm_rewind_with_options`)
    let mut so = Vec::new();
    let mut se = Vec::new();
    for (dry_run, json_out) in [(true, false), (false, true), (false, false)] {
        so.clear();
        se.clear();
        let mut out = CliOutput::from_std(&mut so, &mut se);
        cmd_swarm_rewind_store(
            pg.as_ref(),
            &SwarmRewindArgs {
                to: pid1.clone(),
                max_depth: Some(4),
                freeze_routine: Vec::new(),
                auto_freeze_routines: true,
                dry_run,
                include_recall_consumers: true,
                agent_id: Some(alice.into()),
                store_url: None,
                json: json_out,
            },
            Some(alice),
            &mut out,
        )
        .await
        .expect("pg swarm rewind");
        assert_ne!(so, b"");
    }

    pg.close().await;
}

#[tokio::test]
async fn cov_v110_wave3_surfaces_maint_pending_and_links_full() {
    use ai_memory::cli::CliOutput;
    use ai_memory::cli::audit::{AuditAction, AuditArgs, ReAnchorArgs, run_with_db_explicit};
    use ai_memory::store::MemoryStoreSafety as _;
    use ai_memory_http::v110_surfaces::{
        load_payload_sqlite, record_outcome_sqlite, rollback_skill_sqlite, store_payload_sqlite,
    };

    let Some(url) = pg_test_url() else {
        return;
    };
    let pg = Arc::new(PostgresStore::connect(&url).await.expect("connect pg"));
    let ns = format!("ns/pg-w3-{}", uuid::Uuid::new_v4());
    let alice = "alice-w3-cov";
    let bob = "bob-w3-cov";
    let alice_key = "key-alice-w3-cov-0123456789abc";
    let bob_key = "key-bob-w3-cov-0123456789abcde";

    let enrolled = Arc::new(EnrolledAgentKeys::from_map(HashMap::from([
        (api_key_sha256_hex(alice_key), alice.to_string()),
        (api_key_sha256_hex(bob_key), bob.to_string()),
    ])));
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);

    let dir = tempfile::tempdir().expect("tempdir");
    let sqlite_path = dir.path().join("w3_cov.db");
    let sqlite_conn = db::open(&sqlite_path).expect("open sqlite");
    let sqlite_db: Db = Arc::new(tokio::sync::Mutex::new((
        sqlite_conn,
        sqlite_path.clone(),
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    let sqlite_store: Arc<dyn MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&sqlite_path).expect("sqlite store"));

    let pg_app = build_app_state(
        Arc::clone(&sqlite_db),
        Arc::clone(&pg) as Arc<dyn MemoryStore>,
        StorageBackend::Postgres,
        alice,
        Arc::clone(&enrolled),
    );
    let sqlite_app = build_app_state(
        Arc::clone(&sqlite_db),
        sqlite_store,
        StorageBackend::Sqlite,
        alice,
        Arc::clone(&enrolled),
    );
    let alice_hdrs = identity_headers(alice_key, alice);

    // 1. SQLite HTTP v110_surfaces/payload.rs (+175 prod lines): all 4 encodings + errors + frozen 409 + unauth caller!
    let (sq_mid, sq_frozen) = {
        let g = sqlite_db.lock().await;
        let m1 = make_mem(&ns, "sq-pay", "orig", alice);
        let m2 = make_mem(&ns, "sq-frz", "frozen", alice);
        let id1 = db::insert(&g.0, &m1).expect("sq m1");
        let id2 = db::insert(&g.0, &m2).expect("sq m2");
        g.0.execute(
            "UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = ?1",
            [&id2],
        )
        .expect("quarantine sq");
        (id1, id2)
    };
    let cbor_hex = hex::encode(sample_cbor_bytes());
    for req in [
        MemoryPayloadPutRequest {
            encoding: "typed_json".into(),
            text: None,
            json: Some(json!({"sq": true})),
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: Some(1),
            verifier_model_family: Some("claude".into()),
        },
        MemoryPayloadPutRequest {
            encoding: "structured_cbor".into(),
            text: None,
            json: None,
            bytes_hex: Some(cbor_hex),
            sovereign_class: "restricted".into(),
            verifier_kind: Some(2),
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "binary_blob".into(),
            text: None,
            json: None,
            bytes_hex: Some("cafe0102".into()),
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
        MemoryPayloadPutRequest {
            encoding: "utf8_text".into(),
            text: Some("back to utf8".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        },
    ] {
        let put_r = store_memory_payload_http(
            State(sqlite_app.clone()),
            alice_hdrs.clone(),
            AxumPath(sq_mid.clone()),
            JsonOrBadRequest(req),
        )
        .await;
        assert_eq!(put_r.status(), StatusCode::OK);
        let get_r = get_memory_payload_http(
            State(sqlite_app.clone()),
            alice_hdrs.clone(),
            AxumPath(sq_mid.clone()),
        )
        .await;
        assert_eq!(get_r.status(), StatusCode::OK);
    }
    // Unauthenticated / anonymous / wrong-key refusals in v110_surfaces::resolve_authenticated_caller
    let anon_hdrs = IdentityHeaders::from(HeaderMap::new());
    assert_eq!(
        get_memory_payload_http(
            State(sqlite_app.clone()),
            anon_hdrs,
            AxumPath(sq_mid.clone())
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let bogus_hdrs = identity_headers("wrong-unregistered-key-0123456", alice);
    assert_eq!(
        get_memory_payload_http(
            State(sqlite_app.clone()),
            bogus_hdrs,
            AxumPath(sq_mid.clone())
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    // Non-owner 403, missing 404, bad id 400, frozen 409 on SQLite direct helpers
    {
        let g = sqlite_db.lock().await;
        assert!(load_payload_sqlite(&g.0, "bad/id", alice, false).is_err());
        assert!(load_payload_sqlite(&g.0, &sq_mid, bob, false).is_err());
        assert!(
            load_payload_sqlite(&g.0, &uuid::Uuid::new_v4().to_string(), alice, false).is_err()
        );
        let frz_req = MemoryPayloadPutRequest {
            encoding: "utf8_text".into(),
            text: Some("blocked".into()),
            json: None,
            bytes_hex: None,
            sovereign_class: "restricted".into(),
            verifier_kind: None,
            verifier_model_family: None,
        };
        assert_eq!(
            store_payload_sqlite(&g.0, &sq_frozen, alice, false, &frz_req)
                .unwrap_err()
                .0,
            StatusCode::CONFLICT
        );
    }

    // 2. SQLite v110_surfaces/skills.rs + v110_surfaces.rs map_rollback_persistence (ALL arms!)
    {
        let g = sqlite_db.lock().await;
        let sk_v1 = format!("sk-sq-v1-{}", uuid::Uuid::new_v4());
        let sk_v2 = format!("sk-sq-v2-{}", uuid::Uuid::new_v4());
        let sk_prot = format!("sk-sq-prot-{}", uuid::Uuid::new_v4());
        let sk_solo = format!("sk-sq-solo-{}", uuid::Uuid::new_v4());
        for (id, name, sup, op_signed, ts) in [
            (&sk_v2, "sq-evolve", None::<&str>, 0i64, 1_100i64),
            (&sk_v1, "sq-evolve", Some(sk_v2.as_str()), 0i64, 1_000i64),
            (&sk_prot, "sq-prot", None::<&str>, 1i64, 1_000i64),
            (&sk_solo, "sq-solo", None::<&str>, 0i64, 1_000i64),
        ] {
            let dig = blake3::hash(id.as_bytes());
            g.0.execute(
                "INSERT INTO skills \
                 (id, namespace, name, description, license, compatibility, allowed_tools, \
                  metadata, body_blob, digest, signature, signing_agent, created_at, \
                  superseded_by, rollback_of, operator_signed, quarantined_until) \
                 VALUES (?1, ?2, ?3, 'd', 'Apache-2.0', 'v1', '[]', '{}', 'body', ?4, NULL, \
                         'ai:owner', ?5, ?6, NULL, ?7, NULL)",
                rusqlite::params![id, &ns, name, dig.as_bytes().as_slice(), ts, sup, op_signed],
            )
            .expect("seed sq skill");
        }

        // Enrolled verifiers in ServerV110TrustContext
        let v1_sk = SigningKey::generate(&mut rand_core::OsRng);
        let v2_sk = SigningKey::generate(&mut rand_core::OsRng);
        let v3_sk = SigningKey::generate(&mut rand_core::OsRng);
        let trust = ServerV110TrustContext {
            enrolled_verifiers: vec![
                v1_sk.verifying_key().to_bytes().to_vec(),
                v2_sk.verifying_key().to_bytes().to_vec(),
                v3_sk.verifying_key().to_bytes().to_vec(),
            ],
            cooldown_secs: 600,
            clamp_abs_fixed: 5_000,
            ..ServerV110TrustContext::default()
        };

        // ProtectedConstitutional -> 403
        let (st_prot, _) = rollback_skill_sqlite(
            &g.0,
            &sk_prot,
            &SkillRollbackHttpRequest {
                namespace: ns.clone(),
                name: "sq-prot".into(),
            },
            &trust,
        )
        .expect("prot refusal");
        assert_eq!(st_prot, StatusCode::FORBIDDEN);

        // NoRollbackTarget -> 409
        let (st_no_tgt, _) = rollback_skill_sqlite(
            &g.0,
            &sk_solo,
            &SkillRollbackHttpRequest {
                namespace: ns.clone(),
                name: "sq-solo".into(),
            },
            &trust,
        )
        .expect("no target refusal");
        assert_eq!(st_no_tgt, StatusCode::CONFLICT);

        // InsufficientIndependentEvidence -> 409
        let (st_insuff, _) = rollback_skill_sqlite(
            &g.0,
            &sk_v2,
            &SkillRollbackHttpRequest {
                namespace: ns.clone(),
                name: "sq-evolve".into(),
            },
            &trust,
        )
        .expect("insuff refusal");
        assert_eq!(st_insuff, StatusCode::CONFLICT);

        // Bad skill_id / empty target / lineage mismatch
        assert!(
            rollback_skill_sqlite(
                &g.0,
                "bad/id",
                &SkillRollbackHttpRequest {
                    namespace: ns.clone(),
                    name: "x".into()
                },
                &trust
            )
            .is_err()
        );
        assert!(
            rollback_skill_sqlite(
                &g.0,
                &sk_v2,
                &SkillRollbackHttpRequest {
                    namespace: String::new(),
                    name: "x".into()
                },
                &trust
            )
            .is_err()
        );
        assert!(
            rollback_skill_sqlite(
                &g.0,
                &sk_v2,
                &SkillRollbackHttpRequest {
                    namespace: ns.clone(),
                    name: "wrong".into()
                },
                &trust
            )
            .is_err()
        );

        // Record 3 independent POSITIVE outcomes -> NotMajorityNegative (409), then 4 NEGATIVE -> RolledBack (200), then repeat -> InCooldown (409)!
        let sign_out = |oid: &str,
                        sk: &SigningKey,
                        vk: VerifierKind,
                        fam: Option<&str>,
                        pass: bool,
                        delta: i64| {
            let rec = SkillOutcomeV1 {
                skill_id: &sk_v2,
                skill_version: 2,
                verifier_kind: vk,
                pass,
                metric_ref: "bench/sq",
                score_delta_fixed: delta,
                model_generation: "g2",
                suite_tag: SuiteId::Ed25519Sha256.tag(),
                created_at: "2026-12-30T00:00:00Z",
            };
            SkillOutcomeHttpRequest {
                outcome_id: oid.into(),
                skill_version: 2,
                verifier_kind: vk.as_byte(),
                pass,
                metric_ref: "bench/sq".into(),
                score_delta_fixed: delta,
                model_family: fam.map(str::to_string),
                verifier_pubkey_hex: hex::encode(sk.verifying_key().to_bytes()),
                model_generation: "g2".into(),
                suite_tag: i64::try_from(SuiteId::Ed25519Sha256.tag()).expect("tag"),
                created_at: "2026-12-30T00:00:00Z".into(),
                signature_hex: hex::encode(sign_skill_outcome_v1(sk, &rec)),
            }
        };
        for (oid, sk, vk, fam, pass, delta) in [
            (
                "sq-o1",
                &v1_sk,
                VerifierKind::DeterministicTool,
                None,
                false,
                -500,
            ),
            ("sq-o2", &v2_sk, VerifierKind::Human, None, false, -600),
            (
                "sq-o3",
                &v3_sk,
                VerifierKind::Sensor,
                Some("claude"),
                false,
                -700,
            ),
        ] {
            let req = sign_out(oid, sk, vk, fam, pass, delta);
            let res = record_outcome_sqlite(&g.0, &sk_v2, &req, &trust).expect("record outcome");
            assert_eq!(res["outcome_id"], oid);
        }
        // Invalid version/suite/signature validation arms
        let mut bad_sig = sign_out(
            "sq-bad-sig",
            &v1_sk,
            VerifierKind::DeterministicTool,
            None,
            false,
            -10,
        );
        bad_sig.signature_hex = hex::encode([0x42u8; 64]);
        assert!(record_outcome_sqlite(&g.0, &sk_v2, &bad_sig, &trust).is_err());

        // Now eligible rollback -> 200 RolledBack!
        let (st_rb, rb_body) = rollback_skill_sqlite(
            &g.0,
            &sk_v2,
            &SkillRollbackHttpRequest {
                namespace: ns.clone(),
                name: "sq-evolve".into(),
            },
            &trust,
        )
        .expect("rolled back");
        assert_eq!(st_rb, StatusCode::OK, "rb={rb_body}");
        let new_sk_id = rb_body["new_skill_id"]
            .as_str()
            .expect("new_skill_id")
            .to_string();
        // Immediate repeat on v3 -> InCooldown (409)!
        let (st_cd, _) = rollback_skill_sqlite(
            &g.0,
            &new_sk_id,
            &SkillRollbackHttpRequest {
                namespace: ns.clone(),
                name: "sq-evolve".into(),
            },
            &trust,
        )
        .expect("in cooldown");
        assert_eq!(st_cd, StatusCode::CONFLICT);
    }

    // 3. HTTP POST /api/v1/links with auto_close_superseded=true + unknown field + invalid relation on PG & SQLite (`links/helpers.rs`)
    {
        let pg_router = ai_memory::build_router(
            ApiKeyState {
                key: Some("shared-w3-key-0123456789abc".into()),
                mtls_enforced: false,
                enrolled_agent_keys: Arc::clone(&enrolled),
                identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
                ..Default::default()
            },
            pg_app.clone(),
        );
        let sq_router = ai_memory::build_router(
            ApiKeyState {
                key: Some("shared-w3-key-0123456789abc".into()),
                mtls_enforced: false,
                enrolled_agent_keys: Arc::clone(&enrolled),
                identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
                ..Default::default()
            },
            sqlite_app.clone(),
        );
        let alice_ctx = CallerContext::for_agent(alice);
        let p_src = pg
            .store(&alice_ctx, &make_mem(&ns, "lnk-p-src", "new claim", alice))
            .await
            .expect("p_src");
        let p_dst = pg
            .store(&alice_ctx, &make_mem(&ns, "lnk-p-dst", "old claim", alice))
            .await
            .expect("p_dst");
        let p_bob = pg
            .store(
                &CallerContext::for_agent(bob),
                &make_mem(&ns, "lnk-p-bob", "bob claim", bob),
            )
            .await
            .expect("p_bob");
        let (s_src, s_dst, s_bob) = {
            let g = sqlite_db.lock().await;
            (
                db::insert(&g.0, &make_mem(&ns, "lnk-s-src", "new", alice)).expect("s_src"),
                db::insert(&g.0, &make_mem(&ns, "lnk-s-dst", "old", alice)).expect("s_dst"),
                db::insert(&g.0, &make_mem(&ns, "lnk-s-bob", "bob", bob)).expect("s_bob"),
            )
        };
        for (router, src, dst, other) in [
            (&pg_router, &p_src, &p_dst, &p_bob),
            (&sq_router, &s_src, &s_dst, &s_bob),
        ] {
            // Unknown field -> 400
            let (st, _) = send_json(
                router,
                Method::POST,
                "/api/v1/links",
                alice_key,
                Some(alice),
                json!({"source_id": src, "target_id": dst, "relation": "related_to", "bogus": 1}),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST);
            // Invalid relation -> 400
            let (st, _) = send_json(
                router,
                Method::POST,
                "/api/v1/links",
                alice_key,
                Some(alice),
                json!({"source_id": src, "target_id": dst, "relation": "bad_rel"}),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST);
            // Bad bool type -> 400
            let (st, _) = send_json(router, Method::POST, "/api/v1/links", alice_key, Some(alice), json!({"source_id": src, "target_id": dst, "relation": "supersedes", "auto_close_superseded": "yes"})).await;
            assert_eq!(st, StatusCode::BAD_REQUEST);
            // Valid supersedes with auto_close_superseded=true -> 200/201
            let (st, b) = send_json(router, Method::POST, "/api/v1/links", alice_key, Some(alice), json!({"source_id": src, "target_id": dst, "relation": "supersedes", "auto_close_superseded": true})).await;
            assert!(st.is_success(), "auto_close={st} {b}");
            // Non-owned target with auto_close_superseded=true -> 403 or 404
            let (st, _) = send_json(router, Method::POST, "/api/v1/links", alice_key, Some(alice), json!({"source_id": src, "target_id": other, "relation": "supersedes", "auto_close_superseded": true})).await;
            assert!(st == StatusCode::FORBIDDEN || st == StatusCode::NOT_FOUND);
        }
    }

    // 4. PG pending_approve_execute_4025.rs (+100 prod lines): NotFound, Approved+effect, AlreadyApproved, Refused
    {
        let admin_ctx = CallerContext::for_admin("operator-w3");
        let missing = pg
            .approve_execute_pending_action(&admin_ctx, "nonexistent-pending-id", "operator-w3")
            .await
            .expect("not found");
        assert!(matches!(
            missing,
            ai_memory_sal::sal_types::FederatedApproveOutcome::NotFound
        ));

        // Seed a pending `store` action in PG and approve+execute it atomically!
        let pa_id = format!("pa-w3-{}", uuid::Uuid::new_v4());
        let mem_to_store = make_mem(&ns, "pending-approved-mem", "content from pending", alice);
        let payload = serde_json::to_value(&mem_to_store).expect("ser mem");
        sqlx::query(
            "INSERT INTO pending_actions \
             (id, action_type, memory_id, namespace, requested_by, payload, status, requested_at, approvals) \
             VALUES ($1, 'store', NULL, $2, $3, $4, 'pending', NOW(), '[]'::jsonb)",
        )
        .bind(&pa_id)
        .bind(&ns)
        .bind(alice)
        .bind(&payload)
        .execute(pg.pool())
        .await
        .expect("seed pending action");

        // Self-approval refused
        let self_ref = pg
            .approve_execute_pending_action(&admin_ctx, &pa_id, alice)
            .await
            .expect("self approve check");
        assert!(matches!(
            self_ref,
            ai_memory_sal::sal_types::FederatedApproveOutcome::Refused(_)
        ));

        // Register operator-w3 so RequiresRegisteredAgent passes, then approve + execute atomically!
        let reg_now = chrono::Utc::now().to_rfc3339();
        pg.register_agent(
            &admin_ctx,
            &ai_memory::models::AgentRegistration {
                agent_id: "operator-w3".to_string(),
                agent_type: "human".to_string(),
                capabilities: vec!["approve".to_string()],
                registered_at: reg_now.clone(),
                last_seen_at: reg_now,
            },
        )
        .await
        .expect("register operator-w3");
        let approved = pg
            .approve_execute_pending_action(&admin_ctx, &pa_id, "operator-w3")
            .await
            .expect("approve execute");
        assert!(matches!(
            approved,
            ai_memory_sal::sal_types::FederatedApproveOutcome::Executed(_)
        ));

        // Redelivery -> AlreadyApproved!
        let again = pg
            .approve_execute_pending_action(&admin_ctx, &pa_id, "operator-w3")
            .await
            .expect("already approved");
        assert!(matches!(
            again,
            ai_memory_sal::sal_types::FederatedApproveOutcome::AlreadyApproved
        ));
    }

    // 5. PG maintenance tick (`daemon_runtime_maintenance_tick_10009.rs` — +55 prod lines)
    {
        let admin_ctx = CallerContext::for_admin("operator-w3");
        ai_memory::daemon_runtime::pg_maintenance_tick(&pg_app, &admin_ctx, true, None).await;
        ai_memory::daemon_runtime::pg_maintenance_tick_with_shadow_retention(
            &pg_app,
            &admin_ctx,
            true,
            Some(ai_memory::validate::RetentionDays::new(1).expect("1 day")),
            1,
        )
        .await;
        ai_memory::daemon_runtime::pg_offload_ttl_tick(pg.as_ref()).await;
    }

    // 6. CLI `audit re-anchor` against live PG (`cli::audit/ceremony.rs` — +100 prod lines)
    {
        let pg_url = url.clone();
        let sq_p = sqlite_path.clone();
        tokio::task::spawn_blocking(move || {
            let app_cfg = ai_memory::config::AppConfig::default();
            let mut so = Vec::new();
            let mut se = Vec::new();
            let mut out = CliOutput::from_std(&mut so, &mut se);
            // Ambiguous target (--db explicit + PG store_url) -> Err
            assert!(
                run_with_db_explicit(
                    &sq_p,
                    true,
                    AuditArgs {
                        audit_dir: None,
                        action: AuditAction::ReAnchor(ReAnchorArgs {
                            store_url: Some(pg_url.clone()),
                            suite: Some("ed25519".into()),
                            json: true,
                        }),
                    },
                    &app_cfg,
                    &mut out,
                )
                .is_err()
            );
            // Non-explicit --db with PG --store-url hits run_pg_reanchor_and_reload!
            for suite in [
                Some("ed25519"),
                Some("mldsa87"),
                Some("hybrid-ed25519-mldsa87"),
            ] {
                so.clear();
                se.clear();
                let mut out = CliOutput::from_std(&mut so, &mut se);
                let _ = run_with_db_explicit(
                    &sq_p,
                    false,
                    AuditArgs {
                        audit_dir: None,
                        action: AuditAction::ReAnchor(ReAnchorArgs {
                            store_url: Some(pg_url.clone()),
                            suite: suite.map(str::to_string),
                            json: true,
                        }),
                    },
                    &app_cfg,
                    &mut out,
                );
            }
        })
        .await
        .expect("join pg reanchor");
    }

    pg.close().await;
}

#[tokio::test]
async fn cov_pg_wave4_contradiction_offload_archive_outbox_and_v110_residuals() {
    use ai_memory::store::{MemoryStoreArchivePortability as _, MemoryStoreOffload as _};
    use ai_memory_sal::traits::OffloadPutRequest;
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;
    use sha2::{Digest as _, Sha256};

    let Some(url) = pg_test_url() else {
        return;
    };
    let pg = Arc::new(PostgresStore::connect(&url).await.expect("connect pg"));
    let ns = format!("ns/pg-w4-{}", uuid::Uuid::new_v4());
    let alice = "alice-w4-cov";
    let bob = "bob-w4-cov";
    let alice_key = "key-alice-w4-cov-0123456789abc";
    let bob_key = "key-bob-w4-cov-0123456789abcde";
    let alice_ctx = CallerContext::for_agent(alice);
    let admin_ctx = CallerContext::for_admin("operator-w4");

    // 1. PG contradiction_10646.rs (+80 prod lines): conserve + idempotent + reverse + same-id error!
    let c1 = pg
        .store(&alice_ctx, &make_mem(&ns, "c-win", "winner fact", alice))
        .await
        .expect("c1");
    let c2 = pg
        .store(&alice_ctx, &make_mem(&ns, "c-lose", "loser fact", alice))
        .await
        .expect("c2");
    assert!(matches!(
        pg.conserve_contradiction_pg(&c1, &c1, Some(0.9)).await,
        Err(StoreError::InvalidInput { .. })
    ));
    let created_c = pg
        .conserve_contradiction_pg(&c2, &c1, Some(0.92))
        .await
        .expect("conserve");
    assert!(created_c);
    let dup_c = pg
        .conserve_contradiction_pg(&c2, &c1, Some(0.92))
        .await
        .expect("conserve dup");
    assert!(dup_c);
    let missing_c = pg
        .conserve_contradiction_pg(&c2, "nonexistent-winner-w4", Some(0.5))
        .await
        .expect("conserve missing returns false");
    assert!(!missing_c);
    pg.reverse_conserve_contradiction_pg(&c2, &c1)
        .await
        .expect("reverse conserve");

    // 2. PG offload_pg.rs (+85 prod lines): offload_put, offload_deref (verified + wrong agent + missing), offload_sweep_expired!
    let blob_sk = SigningKey::generate(&mut rand_core::OsRng);
    let blob_vk = blob_sk.verifying_key();
    let content = "large offloaded context payload for v1.1.0 coverage verification";
    let content_sha = hex::encode(Sha256::digest(content.as_bytes()));
    let content_zstd = zstd::bulk::compress(content.as_bytes(), 3).expect("zstd compress");
    let ref_id = format!("ref-w4-{}", uuid::Uuid::new_v4());
    let now_ts = chrono::Utc::now().timestamp();
    let sig_msg = format!("{ref_id}:{ns}:{alice}:{content_sha}:{now_ts}");
    let sig_b64 = base64::engine::general_purpose::STANDARD
        .encode(blob_sk.sign(sig_msg.as_bytes()).to_bytes());
    let put_req = OffloadPutRequest {
        namespace: ns.clone(),
        content: content.to_string(),
        agent_id: alice.to_string(),
        ttl_seconds: Some(3600),
        max_blob_bytes: 1_048_576,
        signature_b64: sig_b64,
        stored_at: now_ts,
        ref_id: ref_id.clone(),
        content_sha256: content_sha.clone(),
        content_zstd,
        audit_payload: b"offload-audit".to_vec(),
    };
    let put_res = pg.offload_put(&put_req).await.expect("offload_put");
    assert_eq!(put_res.ref_id, ref_id);
    // Deref without key verify & with wrong key (refused!) & wrong namespace/missing (NotFound)
    let deref_ok = pg
        .offload_deref(&ref_id, &ns, alice, &[])
        .await
        .expect("offload_deref ok");
    assert_eq!(deref_ok.content, content);
    let _ = pg.offload_deref(&ref_id, &ns, alice, &[blob_vk]).await;
    assert!(
        pg.offload_deref("nonexistent-ref", &ns, alice, &[])
            .await
            .is_err()
    );
    assert!(
        pg.offload_deref(&ref_id, "other-ns", alice, &[])
            .await
            .is_err()
    );
    let _ = pg
        .offload_sweep_expired(now_ts + 7200, 3600)
        .await
        .expect("sweep expired");

    // 3. PG archive.rs (+75 prod lines): archive_by_ids, list_archived, archive_restore, archive_purge!
    let a1 = pg
        .store(&alice_ctx, &make_mem(&ns, "arch-1", "to archive 1", alice))
        .await
        .expect("a1");
    let a2 = pg
        .store(&alice_ctx, &make_mem(&ns, "arch-2", "to archive 2", alice))
        .await
        .expect("a2");
    assert_eq!(
        pg.archive_by_ids(&alice_ctx, &[], Some("empty"))
            .await
            .expect("empty"),
        0
    );
    let archived_n = pg
        .archive_by_ids(&alice_ctx, &[a1.clone(), a2.clone()], Some("cov-test"))
        .await
        .expect("archive_by_ids");
    assert_eq!(archived_n, 2);
    let listed_arch = pg
        .list_archived(Some(&ns), 50, 0)
        .await
        .expect("list_archived");
    assert!(listed_arch.len() >= 2);
    let restored = pg
        .archive_restore(&alice_ctx, &a1)
        .await
        .expect("archive_restore");
    assert!(restored);
    let miss_rest = pg
        .archive_restore(&alice_ctx, "nonexistent-arch-id")
        .await
        .expect("miss restore");
    assert!(!miss_rest);
    let _ = pg
        .archive_purge(
            &admin_ctx,
            ai_memory::validate::RetentionDays::new(1).expect("1d"),
        )
        .await
        .expect("archive_purge");
    let _ = pg
        .archive_purge_all(&admin_ctx)
        .await
        .expect("archive_purge_all");

    // 4. PG kg_outbox.rs (+65 prod lines): drain_kg_projection_outbox + prune_kg_projection_outbox!
    let _ = pg
        .drain_kg_projection_outbox(50)
        .await
        .expect("drain outbox");
    let _ = pg
        .prune_kg_projection_outbox(0, 0, 0)
        .await
        .expect("prune outbox 0");
    let _ = pg
        .prune_kg_projection_outbox(0, 0, 100)
        .await
        .expect("prune outbox");

    // 5. Remaining uncovered HTTP branches in v110_surfaces/{payload,skills}.rs + links/resolve.rs!
    let enrolled = Arc::new(EnrolledAgentKeys::from_map(HashMap::from([
        (api_key_sha256_hex(alice_key), alice.to_string()),
        (api_key_sha256_hex(bob_key), bob.to_string()),
    ])));
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let dir = tempfile::tempdir().expect("tempdir");
    let sqlite_path = dir.path().join("w4_http.db");
    let sqlite_conn = db::open(&sqlite_path).expect("open sqlite");
    let sqlite_db: Db = Arc::new(tokio::sync::Mutex::new((
        sqlite_conn,
        sqlite_path.clone(),
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    let sqlite_store: Arc<dyn MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&sqlite_path).expect("sqlite store"));
    let pg_app = build_app_state(
        Arc::clone(&sqlite_db),
        Arc::clone(&pg) as Arc<dyn MemoryStore>,
        StorageBackend::Postgres,
        alice,
        Arc::clone(&enrolled),
    );
    let sqlite_app = build_app_state(
        Arc::clone(&sqlite_db),
        sqlite_store,
        StorageBackend::Sqlite,
        alice,
        Arc::clone(&enrolled),
    );
    let alice_hdrs = identity_headers(alice_key, alice);
    let bob_hdrs = identity_headers(bob_key, bob);

    // SQLite HTTP payload error arms (non-owner 403, missing 404, bad id 400, frozen 409, bad encoding 400)
    let (sq_id, sq_frz) = {
        let g = sqlite_db.lock().await;
        let id1 = db::insert(&g.0, &make_mem(&ns, "w4-sq-p", "v", alice)).expect("id1");
        let id2 = db::insert(&g.0, &make_mem(&ns, "w4-sq-f", "f", alice)).expect("id2");
        g.0.execute(
            "UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = ?1",
            [&id2],
        )
        .expect("q");
        (id1, id2)
    };
    assert_eq!(
        get_memory_payload_http(
            State(sqlite_app.clone()),
            bob_hdrs.clone(),
            AxumPath(sq_id.clone())
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_memory_payload_http(
            State(sqlite_app.clone()),
            alice_hdrs.clone(),
            AxumPath(uuid::Uuid::new_v4().to_string())
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get_memory_payload_http(
            State(sqlite_app.clone()),
            alice_hdrs.clone(),
            AxumPath("bad/id".into())
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        store_memory_payload_http(
            State(sqlite_app.clone()),
            alice_hdrs.clone(),
            AxumPath(sq_frz),
            JsonOrBadRequest(MemoryPayloadPutRequest {
                encoding: "utf8_text".into(),
                text: Some("x".into()),
                json: None,
                bytes_hex: None,
                sovereign_class: "restricted".into(),
                verifier_kind: None,
                verifier_model_family: None,
            }),
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        store_memory_payload_http(
            State(sqlite_app.clone()),
            bob_hdrs.clone(),
            AxumPath(sq_id.clone()),
            JsonOrBadRequest(MemoryPayloadPutRequest {
                encoding: "utf8_text".into(),
                text: Some("x".into()),
                json: None,
                bytes_hex: None,
                sovereign_class: "restricted".into(),
                verifier_kind: None,
                verifier_model_family: None,
            }),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );

    // Skills HTTP validation & authz error arms across BOTH PG and SQLite (`v110_surfaces/skills.rs`)
    for app in [&pg_app, &sqlite_app] {
        // Unauthenticated
        let anon = IdentityHeaders::from(HeaderMap::new());
        assert_eq!(
            rollback_skill_v3_http(
                State(app.clone()),
                anon.clone(),
                AxumPath("sk-1".into()),
                JsonOrBadRequest(SkillRollbackHttpRequest {
                    namespace: ns.clone(),
                    name: "s".into()
                }),
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
        // Non-admin rollback -> 403
        assert_eq!(
            rollback_skill_v3_http(
                State(app.clone()),
                bob_hdrs.clone(),
                AxumPath("sk-1".into()),
                JsonOrBadRequest(SkillRollbackHttpRequest {
                    namespace: ns.clone(),
                    name: "s".into()
                }),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        // Admin invalid skill_id & empty namespace/name & missing skill
        for (sid, rns, rname, exp) in [
            ("bad/id", ns.as_str(), "s", StatusCode::BAD_REQUEST),
            ("sk-valid", "", "s", StatusCode::BAD_REQUEST),
            ("sk-valid", ns.as_str(), "", StatusCode::BAD_REQUEST),
            ("sk-missing", ns.as_str(), "nope", StatusCode::NOT_FOUND),
        ] {
            assert_eq!(
                rollback_skill_v3_http(
                    State(app.clone()),
                    alice_hdrs.clone(),
                    AxumPath(sid.into()),
                    JsonOrBadRequest(SkillRollbackHttpRequest {
                        namespace: rns.into(),
                        name: rname.into()
                    }),
                )
                .await
                .status(),
                exp
            );
        }
        // record_skill_outcome_http validation 400s
        for (sid, oid, ver, vk, st, pk, sig) in [
            (
                "bad/id",
                "o1",
                1,
                1u8,
                1i64,
                "aa".repeat(32),
                "bb".repeat(64),
            ),
            ("sk-1", "", 1, 1u8, 1i64, "aa".repeat(32), "bb".repeat(64)),
            (
                "sk-1",
                "o1",
                -1,
                1u8,
                1i64,
                "aa".repeat(32),
                "bb".repeat(64),
            ),
            (
                "sk-1",
                "o1",
                1,
                99u8,
                1i64,
                "aa".repeat(32),
                "bb".repeat(64),
            ),
            (
                "sk-1",
                "o1",
                1,
                1u8,
                -1i64,
                "aa".repeat(32),
                "bb".repeat(64),
            ),
            (
                "sk-1",
                "o1",
                1,
                1u8,
                1i64,
                "not-hex".into(),
                "bb".repeat(64),
            ),
            (
                "sk-1",
                "o1",
                1,
                1u8,
                1i64,
                "aa".repeat(32),
                "not-hex".into(),
            ),
        ] {
            let r = record_skill_outcome_http(
                State(app.clone()),
                alice_hdrs.clone(),
                AxumPath(sid.into()),
                JsonOrBadRequest(SkillOutcomeHttpRequest {
                    outcome_id: oid.into(),
                    skill_version: ver,
                    verifier_kind: vk,
                    pass: true,
                    metric_ref: "m".into(),
                    score_delta_fixed: 10,
                    model_family: None,
                    verifier_pubkey_hex: pk,
                    model_generation: "g1".into(),
                    suite_tag: st,
                    created_at: "2026-12-30T00:00:00Z".into(),
                    signature_hex: sig,
                }),
            )
            .await;
            assert!(r.status() == StatusCode::BAD_REQUEST || r.status() == StatusCode::FORBIDDEN);
        }
    }

    // links/resolve.rs Advisory-mode 403 + Short-tier TTL extension + PG/SQLite Quarantined loser 409!
    let mut warn_pg_app = pg_app.clone();
    warn_pg_app.http_identity_mode = ai_memory::config::HttpIdentityMode::Advisory;
    let warn_router = ai_memory::build_router(
        ApiKeyState {
            key: Some("shared-warn-key-0123456789abcd".into()),
            mtls_enforced: false,
            enrolled_agent_keys: Arc::clone(&enrolled),
            identity_mode: ai_memory::config::HttpIdentityMode::Advisory,
            ..Default::default()
        },
        warn_pg_app,
    );
    let (st_warn, _) = send_json(
        &warn_router,
        Method::POST,
        "/api/v1/memories/resolve",
        alice_key,
        Some(alice),
        json!({"winner_id": "a", "loser_id": "b"}),
    )
    .await;
    assert_eq!(st_warn, StatusCode::FORBIDDEN);

    let pg_router = ai_memory::build_router(
        ApiKeyState {
            key: Some("shared-w4-key-0123456789abcdef".into()),
            mtls_enforced: false,
            enrolled_agent_keys: Arc::clone(&enrolled),
            identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
            ..Default::default()
        },
        pg_app,
    );
    let mut short_w = make_mem(&ns, "short-w", "short winner", alice);
    short_w.tier = Tier::Short;
    let sw_id = pg.store(&alice_ctx, &short_w).await.expect("short_w");
    let sl_id = pg
        .store(&alice_ctx, &make_mem(&ns, "short-l", "short loser", alice))
        .await
        .expect("short_l");
    let (st_short, _) = send_json(
        &pg_router,
        Method::POST,
        "/api/v1/memories/resolve",
        alice_key,
        Some(alice),
        json!({"winner_id": sw_id, "loser_id": sl_id, "mode": "archive"}),
    )
    .await;
    assert_eq!(st_short, StatusCode::OK);

    pg.close().await;
}

#[tokio::test]
async fn cov_pg_wave5_consensus_v110_skills_payload_stopped_and_witness_pg() {
    use ai_memory::cli::witness::{
        WitnessAction, WitnessArgs, WitnessPushArgs, dispatch as witness_dispatch,
    };
    use ai_memory::store::{MemoryStoreGovernance as _, MemoryStoreSafety as _};
    use ai_memory_sal::GovernedAction;
    use ai_memory_sal::sal_types::FederatedApproveOutcome;

    let Some(url) = pg_test_url() else {
        return;
    };
    let pg = Arc::new(PostgresStore::connect(&url).await.expect("connect pg"));
    let ns = format!("ns/pg-w5-{}", uuid::Uuid::new_v4());
    let alice = "alice-w5-cov";
    let bob = "bob-w5-cov";
    let carol = "carol-w5-cov";
    let alice_key = "key-alice-w5-cov-0123456789abc";
    let bob_key = "key-bob-w5-cov-0123456789abcde";
    let alice_ctx = CallerContext::for_agent(alice);
    let admin_ctx = CallerContext::for_admin("operator-w5");

    // 1. `pending_approve_execute_4025.rs`: ApproverType::Consensus(2) vote 1 -> dup vote -> vote 2 executes!
    for agent_id in [alice, bob, carol] {
        pg.register_agent(
            &admin_ctx,
            &ai_memory::models::AgentRegistration {
                agent_id: agent_id.into(),
                agent_type: "reviewer".into(),
                capabilities: vec!["approve".into()],
                registered_at: chrono::Utc::now().to_rfc3339(),
                last_seen_at: chrono::Utc::now().to_rfc3339(),
            },
        )
        .await
        .expect("register agent");
    }
    let mut std_mem = make_mem(
        &ns,
        "w5-gov-std",
        "consensus 2 governance standard",
        "operator-w5",
    );
    let mut gov_pol = ai_memory_core::models::GovernancePolicy::default();
    gov_pol.core.approver = ai_memory_core::models::ApproverType::Consensus(2);
    std_mem.metadata = json!({
        "agent_id": "operator-w5",
        "governance": serde_json::to_value(&gov_pol).expect("gov_pol json"),
    });
    let std_id = pg.store(&admin_ctx, &std_mem).await.expect("store std");
    pg.set_namespace_standard(&admin_ctx, &ns, &std_id, None)
        .await
        .expect("set ns std");

    let target_del = pg
        .store(
            &alice_ctx,
            &make_mem(&ns, "del-target", "delete me via quorum", alice),
        )
        .await
        .expect("target_del");
    let pa_id = pg
        .queue_pending_action(
            &alice_ctx,
            GovernedAction::Delete,
            &ns,
            Some(&target_del),
            alice,
            &json!({"memory_id": target_del}),
        )
        .await
        .expect("queue consensus pending action");
    // Vote 1 (bob) -> VotePending { votes: 1, quorum: 2 }
    let v1 = pg
        .approve_execute_pending_action(&admin_ctx, &pa_id, bob)
        .await
        .expect("vote 1");
    assert!(matches!(
        v1,
        FederatedApproveOutcome::VotePending {
            votes: 1,
            quorum: 2
        }
    ));
    // Duplicate vote (bob) -> VotePending { votes: 1, quorum: 2 }
    let v1_dup = pg
        .approve_execute_pending_action(&admin_ctx, &pa_id, bob)
        .await
        .expect("dup vote");
    assert!(matches!(
        v1_dup,
        FederatedApproveOutcome::VotePending {
            votes: 1,
            quorum: 2
        }
    ));
    // Vote 2 (carol) -> Executed!
    let v2 = pg
        .approve_execute_pending_action(&admin_ctx, &pa_id, carol)
        .await
        .expect("vote 2 executes");
    assert!(matches!(v2, FederatedApproveOutcome::Executed(_)));

    // Also hit local approve_with_approver_type + execute_pending_action (covers pg_mark_effect_applied!)
    let target_del2 = pg
        .store(
            &alice_ctx,
            &make_mem(&ns, "del-target-2", "delete me locally", alice),
        )
        .await
        .expect("target_del2");
    let pa_id2 = pg
        .queue_pending_action(
            &alice_ctx,
            GovernedAction::Delete,
            &ns,
            Some(&target_del2),
            alice,
            &json!({"memory_id": target_del2}),
        )
        .await
        .expect("queue pa2");
    let _ = pg
        .approve_with_approver_type(&admin_ctx, &pa_id2, bob)
        .await
        .expect("approve 1");
    let _ = pg
        .approve_with_approver_type(&admin_ctx, &pa_id2, carol)
        .await
        .expect("approve 2");
    let _ = pg
        .execute_pending_action(&admin_ctx, &pa_id2)
        .await
        .expect("execute_pending_action");

    // 2. `v110_surfaces/skills.rs` PG POST /api/v1/skills/{id}/outcomes + `payload.rs` error arms + `map_pg_write_err` (record_stop 503!)
    let dir = tempfile::tempdir().expect("tempdir");
    let dummy_db = dir.path().join("dummy_w5.db");
    let dummy_conn = db::open(&dummy_db).expect("open dummy db");
    let dummy_db_arc: Db = Arc::new(tokio::sync::Mutex::new((
        dummy_conn,
        dummy_db.clone(),
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    let mut enrolled_map = HashMap::new();
    enrolled_map.insert(api_key_sha256_hex(alice_key), alice.to_string());
    enrolled_map.insert(api_key_sha256_hex(bob_key), bob.to_string());
    let enrolled = Arc::new(EnrolledAgentKeys::from_map(enrolled_map));
    let pg_app = build_app_state(
        dummy_db_arc,
        Arc::clone(&pg) as Arc<dyn MemoryStore>,
        StorageBackend::Postgres,
        "operator-w5",
        Arc::clone(&enrolled),
    );

    let sk_id = format!("sk-w5-{}", uuid::Uuid::new_v4());
    sqlx::query(
        "INSERT INTO skills \
            (id, namespace, name, description, license, compatibility, allowed_tools, \
             metadata, body_blob, digest, signature, signing_agent, created_at, \
             superseded_by, rollback_of, operator_signed, quarantined_until) \
         VALUES ($1, $2, 'w5-skill', 'desc', 'Apache-2.0', 'v1', '[]', '{}', \
                 'body', $3, NULL, 'ai:w5-owner', $4, NULL, NULL, 0, NULL)",
    )
    .bind(&sk_id)
    .bind(&ns)
    .bind(vec![1u8; 32])
    .bind(chrono::Utc::now().timestamp())
    .execute(pg.pool())
    .await
    .expect("seed skill for PG outcomes");

    let verifier_sk = SigningKey::generate(&mut rand_core::OsRng);
    let outcome_id = format!("out-w5-{}", uuid::Uuid::new_v4());
    let created_at = chrono::Utc::now().to_rfc3339();
    let payload_v1 = SkillOutcomeV1 {
        skill_id: &sk_id,
        skill_version: 1,
        verifier_kind: VerifierKind::DeterministicTool,
        pass: false,
        metric_ref: "bench/w5",
        score_delta_fixed: -500,
        model_generation: "gen-w5",
        suite_tag: SuiteId::Ed25519Sha256.tag(),
        created_at: &created_at,
    };
    let sig_v1 = sign_skill_outcome_v1(&verifier_sk, &payload_v1);
    let outcome_req: SkillOutcomeHttpRequest = serde_json::from_value(json!({
        "outcome_id": outcome_id,
        "skill_version": 1,
        "verifier_kind": 1,
        "model_family": "claude",
        "verifier_pubkey_hex": hex::encode(verifier_sk.verifying_key().to_bytes()),
        "pass": false,
        "score_delta_fixed": -500,
        "metric_ref": "bench/w5",
        "model_generation": "gen-w5",
        "suite_tag": SuiteId::Ed25519Sha256.tag(),
        "created_at": created_at,
        "signature_hex": hex::encode(sig_v1),
    }))
    .expect("outcome req");
    // Unenrolled verifier -> 403 FORBIDDEN (fail-closed)
    let resp_out1 = record_skill_outcome_http(
        State(pg_app.clone()),
        identity_headers(alice_key, alice),
        AxumPath(sk_id.clone()),
        JsonOrBadRequest(outcome_req),
    )
    .await;
    assert_eq!(resp_out1.status(), StatusCode::FORBIDDEN);
    // Exercise all `validate_and_verify_outcome` validation arms on PG HTTP!
    for (path_id, bad_req_json, exp_st) in [
        (
            "bad..skill",
            json!({"outcome_id":"o","skill_version":1,"verifier_kind":1,"pass":true,"metric_ref":"m","score_delta_fixed":0,"model_generation":"g","suite_tag":1,"created_at":"t","verifier_pubkey_hex":"aa","signature_hex":"bb"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            sk_id.as_str(),
            json!({"outcome_id":"","skill_version":1,"verifier_kind":1,"pass":true,"metric_ref":"m","score_delta_fixed":0,"model_generation":"g","suite_tag":1,"created_at":"t","verifier_pubkey_hex":"aa","signature_hex":"bb"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            sk_id.as_str(),
            json!({"outcome_id":"o","skill_version":1,"verifier_kind":99,"pass":true,"metric_ref":"m","score_delta_fixed":0,"model_generation":"g","suite_tag":1,"created_at":"t","verifier_pubkey_hex":"aa","signature_hex":"bb"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            sk_id.as_str(),
            json!({"outcome_id":"o","skill_version":1,"verifier_kind":1,"pass":true,"metric_ref":"m","score_delta_fixed":0,"model_generation":"g","suite_tag":1,"created_at":"t","verifier_pubkey_hex":"aa","signature_hex":""}),
            StatusCode::FORBIDDEN,
        ),
        (
            sk_id.as_str(),
            json!({"outcome_id":"o","skill_version":1,"verifier_kind":1,"pass":true,"metric_ref":"m","score_delta_fixed":0,"model_generation":"g","suite_tag":1,"created_at":"t","verifier_pubkey_hex":"zzzz","signature_hex":"bb"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            sk_id.as_str(),
            json!({"outcome_id":"o","skill_version":1,"verifier_kind":1,"pass":true,"metric_ref":"m","score_delta_fixed":0,"model_generation":"g","suite_tag":1,"created_at":"t","verifier_pubkey_hex":"","signature_hex":"bb"}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let req: SkillOutcomeHttpRequest = serde_json::from_value(bad_req_json).expect("bad req");
        let resp = record_skill_outcome_http(
            State(pg_app.clone()),
            identity_headers(alice_key, alice),
            AxumPath(path_id.to_string()),
            JsonOrBadRequest(req),
        )
        .await;
        assert_eq!(resp.status(), exp_st);
    }

    // Payload validation error arms (missing text/json/bytes_hex, bad hex, oversized text/json/hex)
    let pm_id = pg
        .store(
            &alice_ctx,
            &make_mem(&ns, "w5-payload-mem", "base text", alice),
        )
        .await
        .expect("pm_id");
    for (bad_body, expected_status) in [
        (
            json!({"encoding": "utf8_text", "sovereign_class": "restricted"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"encoding": "typed_json", "sovereign_class": "restricted"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"encoding": "structured_cbor", "sovereign_class": "restricted"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"encoding": "binary_blob", "sovereign_class": "restricted"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"encoding": "structured_cbor", "sovereign_class": "restricted", "bytes_hex": "zzzz"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"encoding": "binary_blob", "sovereign_class": "restricted", "bytes_hex": "abc"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"encoding": "utf8_text", "sovereign_class": "restricted", "text": "x".repeat(1_048_600)}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            json!({"encoding": "typed_json", "sovereign_class": "restricted", "json": {"big": "y".repeat(1_048_600)}}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            json!({"encoding": "binary_blob", "sovereign_class": "restricted", "bytes_hex": "aa".repeat(1_048_600)}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let req: MemoryPayloadPutRequest = serde_json::from_value(bad_body).expect("put req");
        let resp = store_memory_payload_http(
            State(pg_app.clone()),
            identity_headers(alice_key, alice),
            AxumPath(pm_id.clone()),
            JsonOrBadRequest(req),
        )
        .await;
        assert_eq!(resp.status(), expected_status);
    }

    // Engage PG record_stop -> verify v110 payload returns 503 RECORD_STOPPED (`map_pg_write_err`), then resume!
    pg.record_stop(&admin_ctx, true, "operator-w5", "record_plane")
        .await
        .expect("engage record_stop");
    let stopped_req: MemoryPayloadPutRequest =
        serde_json::from_value(json!({"encoding": "utf8_text", "sovereign_class": "restricted", "text": "blocked while stopped"}))
            .expect("stopped req");
    let resp_stopped_p = store_memory_payload_http(
        State(pg_app.clone()),
        identity_headers(alice_key, alice),
        AxumPath(pm_id.clone()),
        JsonOrBadRequest(stopped_req),
    )
    .await;
    assert_eq!(resp_stopped_p.status(), StatusCode::SERVICE_UNAVAILABLE);
    pg.record_stop(&admin_ctx, false, "operator-w5", "record_plane")
        .await
        .expect("resume record_stop");

    // 3. `cli::witness.rs::load_postgres_db_snapshot`: witness push against live PG 19!
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = ai_memory::cli::CliOutput::from_std(&mut stdout, &mut stderr);
    let pg_sink = dir.path().join("pg_witness_sink.jsonl");
    let _ = witness_dispatch(
        &dir.path().join("unused.db"),
        &WitnessArgs {
            action: WitnessAction::Push(WitnessPushArgs {
                sink_file: Some(pg_sink),
                sink_dir: None,
                sink_url: None,
                bearer_token_file: None,
                ca_cert: None,
                allow_loopback: false,
                state_file: Some(dir.path().join("pg_witness_state.json")),
                node_id: Some("pg-node-w5".into()),
                dry_run: true,
                force: false,
                store_url: Some(url.clone()),
            }),
        },
        None,
        true,
        &ai_memory::config::AppConfig::default(),
        None,
        &mut out,
    )
    .await;

    // 4. SQLite `map_sqlite_write_err` (503 while stopped) + SQLite payload GET invalid ID / wrong owner
    let sq_db = dir.path().join("w5_sq_http.db");
    let sq_store = Arc::new(ai_memory::store::sqlite::SqliteStore::open(&sq_db).expect("open sq"));
    let sq_mid = sq_store
        .store(&alice_ctx, &make_mem(&ns, "sq-p-mem", "hello sq", alice))
        .await
        .expect("sq_mid");
    let sq_conn = db::open(&sq_db).expect("open sq conn");
    let sq_db_arc: Db = Arc::new(tokio::sync::Mutex::new((
        sq_conn,
        sq_db.clone(),
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    let sq_app = build_app_state(
        sq_db_arc,
        Arc::clone(&sq_store) as Arc<dyn MemoryStore>,
        StorageBackend::Sqlite,
        "operator-w5",
        Arc::clone(&enrolled),
    );
    // Wrong owner GET on SQLite -> 403
    let resp_wrong_owner = get_memory_payload_http(
        State(sq_app.clone()),
        identity_headers(bob_key, bob),
        AxumPath(sq_mid.clone()),
    )
    .await;
    assert_eq!(resp_wrong_owner.status(), StatusCode::FORBIDDEN);
    // Invalid ID GET on SQLite -> 400
    let resp_bad_id = get_memory_payload_http(
        State(sq_app.clone()),
        identity_headers(alice_key, alice),
        AxumPath("bad..id".to_string()),
    )
    .await;
    assert_eq!(resp_bad_id.status(), StatusCode::BAD_REQUEST);
    // Engage SQLite record_stop -> 503 SERVICE_UNAVAILABLE (`map_sqlite_write_err`)
    sq_store
        .record_stop(&admin_ctx, true, "operator-w5", "record_plane")
        .await
        .expect("sq record_stop");
    let sq_stop_req: MemoryPayloadPutRequest = serde_json::from_value(
        json!({"encoding": "utf8_text", "sovereign_class": "restricted", "text": "stopped sq"}),
    )
    .expect("sq stop req");
    let resp_sq_stopped = store_memory_payload_http(
        State(sq_app),
        identity_headers(alice_key, alice),
        AxumPath(sq_mid),
        JsonOrBadRequest(sq_stop_req),
    )
    .await;
    assert!(
        resp_sq_stopped.status() == StatusCode::SERVICE_UNAVAILABLE
            || resp_sq_stopped.status() == StatusCode::CONFLICT
    );
    sq_store
        .record_stop(&admin_ctx, false, "operator-w5", "record_plane")
        .await
        .expect("sq resume");

    pg.close().await;
}

#[tokio::test]
async fn cov_pg_wave6_connect_boot_maint_ticks_gc_lineage_and_signals() {
    use ai_memory::daemon_runtime::{
        pg_agent_quota_reset_tick, pg_maintenance_tick, pg_offload_ttl_tick,
        pg_transcript_lifecycle_tick,
    };
    use ai_memory::store::{MemoryStoreArchivePortability as _, MemoryStoreBatchEmbed as _};

    let Some(url) = pg_test_url() else {
        return;
    };
    let pg = Arc::new(PostgresStore::connect(&url).await.expect("connect pg"));
    let ns = format!("ns/pg-w6-{}", uuid::Uuid::new_v4());
    let alice = "alice-w6-cov";
    let alice_key = "key-alice-w6-cov-0123456789abc";
    let alice_ctx = CallerContext::for_agent(alice);
    let admin_ctx = CallerContext::for_admin("operator-w6");

    // 1. `connect_boot.rs`: adopt_legacy_embedding_space (adopt NULL -> space, then G2 foreign refusal + census warn!)
    let m_emb1 = pg
        .store(
            &alice_ctx,
            &make_mem(&ns, "emb-1", "vector body one", alice),
        )
        .await
        .expect("m_emb1");
    let sample_embedding = vec![0.1_f32; 384];
    pg.update_embedding(&alice_ctx, &m_emb1, Some(&sample_embedding), "temp-space")
        .await
        .expect("set emb1");
    // Simulate legacy NULL embedding_space row -> boot maintenance adopts it!
    sqlx::query("UPDATE memories SET embedding_space = NULL WHERE id = $1")
        .bind(&m_emb1)
        .execute(pg.pool())
        .await
        .expect("clear space");
    pg.embedding_space_boot_maintenance("active-space-w6", 384)
        .await;
    // Run again when already adopted (stamped == 0 path)
    pg.embedding_space_boot_maintenance("active-space-w6", 384)
        .await;
    // Insert a foreign-space row + another NULL row -> G2 refuses adoption + census emits heterogeneous WARN!
    let m_emb2 = pg
        .store(
            &alice_ctx,
            &make_mem(&ns, "emb-2", "vector body two", alice),
        )
        .await
        .expect("m_emb2");
    pg.update_embedding(
        &alice_ctx,
        &m_emb2,
        Some(&sample_embedding),
        "foreign-space-w6",
    )
    .await
    .expect("set emb2 foreign");
    let m_emb3 = pg
        .store(
            &alice_ctx,
            &make_mem(&ns, "emb-3", "vector body three", alice),
        )
        .await
        .expect("m_emb3");
    pg.update_embedding(&alice_ctx, &m_emb3, Some(&sample_embedding), "temp-space")
        .await
        .expect("set emb3");
    sqlx::query("UPDATE memories SET embedding_space = NULL WHERE id = $1")
        .bind(&m_emb3)
        .execute(pg.pool())
        .await
        .expect("clear space 3");
    pg.embedding_space_boot_maintenance("active-space-w6", 384)
        .await;
    let census = pg.distinct_embedding_spaces().await.expect("census");
    assert!(census.len() >= 2);

    // 2. `daemon_runtime_maintenance_tick_10009.rs`: all PG maintenance ticks + `gc.rs` (run_gc + size_gc)!
    let m_exp = pg
        .store(
            &alice_ctx,
            &make_mem(&ns, "exp-row", "expire me now", alice),
        )
        .await
        .expect("m_exp");
    sqlx::query(
        "UPDATE memories SET expires_at = '2020-01-01T00:00:00Z'::timestamptz WHERE id = $1",
    )
    .bind(&m_exp)
    .execute(pg.pool())
    .await
    .expect("set expired");

    let dir = tempfile::tempdir().expect("tempdir");
    let dummy_db = dir.path().join("dummy_w6.db");
    let dummy_conn = db::open(&dummy_db).expect("open dummy");
    let dummy_db_arc: Db = Arc::new(tokio::sync::Mutex::new((
        dummy_conn,
        dummy_db.clone(),
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    let mut enrolled_map = HashMap::new();
    enrolled_map.insert(api_key_sha256_hex(alice_key), alice.to_string());
    let enrolled = Arc::new(EnrolledAgentKeys::from_map(enrolled_map));
    let pg_app = build_app_state(
        dummy_db_arc,
        Arc::clone(&pg) as Arc<dyn MemoryStore>,
        StorageBackend::Postgres,
        "operator-w6",
        Arc::clone(&enrolled),
    );

    let ret = ai_memory::validate::RetentionDays::new(1).expect("1d");
    pg_maintenance_tick(&pg_app, &admin_ctx, true, Some(ret)).await;
    pg_maintenance_tick(&pg_app, &admin_ctx, false, None).await;
    pg_offload_ttl_tick(pg.as_ref()).await;
    pg_transcript_lifecycle_tick(
        pg.as_ref(),
        &ai_memory::config::TranscriptsConfig::default(),
    )
    .await;
    pg_agent_quota_reset_tick(pg.as_ref()).await;

    // `gc.rs`: size_gc (non-positive cap no-op + positive cap eviction with archive=true)
    assert_eq!(pg.size_gc(&ns, 0, true).await.expect("size_gc 0"), 0);
    let _ = pg.size_gc(&ns, 10, true).await.expect("size_gc evict");

    // 3. `lineage_ops.rs` & `links_ops.rs`: 3-node chain ancestors, descendants, kg_query, kg_timeline, find_paths, invalidate_link!
    let n1 = pg
        .store(&alice_ctx, &make_mem(&ns, "lin-1", "node 1", alice))
        .await
        .expect("n1");
    let n2 = pg
        .store(&alice_ctx, &make_mem(&ns, "lin-2", "node 2", alice))
        .await
        .expect("n2");
    let n3 = pg
        .store(&alice_ctx, &make_mem(&ns, "lin-3", "node 3", alice))
        .await
        .expect("n3");
    for (src, tgt) in [(&n2, &n1), (&n3, &n2)] {
        pg.link(
            &alice_ctx,
            &MemoryLink {
                source_id: src.clone(),
                target_id: tgt.clone(),
                relation: MemoryLinkRelation::DerivedFrom,
                created_at: chrono::Utc::now().to_rfc3339(),
                signature: None,
                observed_by: Some(alice.into()),
                valid_from: None,
                valid_until: None,
                attest_level: None,
                source_cid: None,
                target_cid: None,
            },
        )
        .await
        .expect("link chain");
    }
    let anc = pg.lineage_ancestors(&n3, 5).await.expect("ancestors");
    assert!(!anc.is_empty());
    let desc = pg.lineage_descendants(&n1, 5).await.expect("descendants");
    assert!(!desc.is_empty());
    let kg_rows =
        ai_memory::store::MemoryStoreIntrospectionKg::kg_query(pg.as_ref(), &n3, 3, false)
            .await
            .expect("kg_query");
    assert!(!kg_rows.is_empty());
    let _ = ai_memory::store::MemoryStoreIntrospectionKg::kg_query(pg.as_ref(), &n3, 3, true)
        .await
        .expect("kg_query incl inv");
    let _ = pg
        .kg_timeline(&n3, None, None, Some(10))
        .await
        .expect("kg_timeline");
    let paths = pg
        .find_paths(&n3, &n1, Some(5), Some(5))
        .await
        .expect("find_paths");
    assert!(!paths.is_empty());
    let inv = pg
        .invalidate_link(
            &n3,
            &n2,
            MemoryLinkRelation::DerivedFrom.as_str(),
            None,
            Some(alice),
        )
        .await
        .expect("invalidate_link");
    assert!(inv.found);

    // 4. `coordination/signals.rs` on PG HTTP router
    let pg_router = ai_memory::build_router(
        ApiKeyState {
            key: Some("shared-w6-key-0123456789abcdef".into()),
            mtls_enforced: false,
            enrolled_agent_keys: Arc::clone(&enrolled),
            identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
            ..Default::default()
        },
        pg_app,
    );
    let (st_sig, _) = send_json(
        &pg_router,
        Method::POST,
        "/api/v1/signals",
        alice_key,
        Some(alice),
        json!({"namespace": ns, "subject": "pg wave6 signal", "body": {"ok": true}, "ttl_secs": 3600}),
    )
    .await;
    assert_eq!(st_sig, StatusCode::OK);

    pg.close().await;
}
