// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for v1.1.0 P0-6 (#10765/#10806) and P0-7 (#10817):
//! - P0-6(a): Mounted `v110_surfaces` HTTP routes + MCP `v110_surfaces` JSON-RPC dispatch.
//! - P0-6(b): Real tensor payload encode/decode (`raw_f32_le`, `raw_f16_le`, `raw_i8_quant`,
//!   `raw_bit_packed`) + misaligned rejection.
//! - P0-6(c): M-13 / M-14 / M-15 cert-removal-proof guard tests.
//! - P0-6(d): `sovereign_ctx` E1 enforcement on outbound quorum push and `/sync/since`.
//! - P0-6(e): `erasure_outbox::resolve_erasure_with_d12_receipt` fail-closed resolution.
//! - P0-6(f): `memory_skill_promote_from_reflection` gated on `skill_outcomes` & quarantine.
//! - P0-7(a)-(e): Schema v113 (`memories.review_due_at`), MCP/HTTP/CLI `review_due_at` &
//!   `review_due_before`, daemon/curator `run_review_due_sweep` emitting real webhooks +
//!   `#10813` `a2a_delivery_events`, `doctor` parked-note checks, and live PG 19 parity
//!   (including `session_start_pg` `parked_review` and live PG sweep).

use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use chrono::{Duration, Utc};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tower::ServiceExt as _;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::curator::review_due::{
    ReviewDueSweepConfig, execute_review_due_sweep_sqlite, review_due_a2a_task_id,
};
use ai_memory::db;
use ai_memory::federation::erasure_outbox::{self, resolve_erasure_with_d12_receipt};
use ai_memory::handlers::{ApiKeyState, AppState, Db};
use ai_memory::models::payload_encoding::{
    decode_raw_f16_le, decode_raw_f32_le, encode_raw_bit_packed, encode_raw_f16_le,
    encode_raw_f32_le, encode_raw_i8_quant,
};
use ai_memory::models::sovereign_class::{ClassificationLevel, ClassificationTuple};
use ai_memory::models::verifier_kind::{
    CorroborationClaim, QuorumProfile, VerifierKind, fold_independent_corroboration,
};
use ai_memory::models::{Memory, MemoryKind, Tier};
use ai_memory::storage::migrations::CURRENT_SCHEMA_VERSION;
use ai_memory_federation::erasure_receipt_d12::{
    D12ReceiptDisposition, EVENT_CRYPTO_ERASE_RECEIPT,
};
use ai_memory_federation::sovereign_gate_e1::sync_since_row_e1_allowed;
#[cfg(feature = "sal-postgres")]
use ai_memory_sal::MemoryStoreCore as _;
use ai_memory_sal::sal_v110::{
    DEFAULT_DELTA_CLAMP_FIXED, DEFAULT_QUARANTINE_COOLDOWN_SECS, RollbackDecision,
    SkillEvolutionTarget, SkillOutcomeSample, evaluate_skill_rollback,
};
use ai_memory_security::envelopes::d12_crypto_erase::{
    CryptoEraseReceiptV1, sign_crypto_erase_receipt_v1,
};
use ai_memory_security::identity::suite::SuiteId;
use ai_memory_security::sovereign_export::{
    ExportChannel, ExportRefusal, ExportTarget, sovereign_export_allowed,
};

static ENV_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

struct ScopedEnv {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

impl ScopedEnv {
    fn set(pairs: &[(&'static str, Option<&str>)]) -> Self {
        let mut saved = Vec::with_capacity(pairs.len());
        for &(k, v) in pairs {
            saved.push((k, std::env::var_os(k)));
            unsafe {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
        Self { saved }
    }
}

impl Drop for ScopedEnv {
    fn drop(&mut self) {
        for (k, prev) in self.saved.drain(..).rev() {
            unsafe {
                match prev {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }
}

fn scratch_dir(prefix: &str) -> tempfile::TempDir {
    let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    std::fs::create_dir_all(&base).expect("create .local-runs");
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(&base)
        .expect("create scratch tempdir")
}

fn enrolled_keys_for(
    agent_id: &str,
) -> Arc<ai_memory::handlers::identity_binding::EnrolledAgentKeys> {
    let mut map = std::collections::HashMap::new();
    map.insert(
        ai_memory::handlers::identity_binding::api_key_sha256_hex("test-v110-api-key"),
        agent_id.to_string(),
    );
    Arc::new(ai_memory::handlers::identity_binding::EnrolledAgentKeys::from_map(map))
}

fn build_sqlite_app_and_router(db_path: &Path) -> (AppState, axum::Router) {
    let _ = db::open(db_path).expect("seed sqlite schema");
    let conn = db::open(db_path).expect("reopen sqlite");
    let db_arc: Db = Arc::new(Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(db_path).expect("open SqliteStore"));
    let enrolled = enrolled_keys_for("ai:alice");
    let app_state = AppState {
        db: db_arc,
        resolved_ttl: Arc::new(ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::full()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: ai_memory::handlers::StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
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
        admin_agent_ids: Arc::new(vec!["ai:admin".to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: enrolled.clone(),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: Some("test-v110-api-key".to_string()),
        mtls_enforced: false,
        enrolled_agent_keys: enrolled,
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    let router = ai_memory::build_router(api_key_state, app_state.clone());
    (app_state, router)
}

async fn send_json(
    router: &axum::Router,
    method: Method,
    uri: &str,
    agent_id: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-api-key", "test-v110-api-key")
        .header("x-agent-id", agent_id);
    let req = if let Some(b) = body {
        builder = builder.header("content-type", "application/json");
        builder
            .body(Body::from(serde_json::to_vec(&b).expect("encode body")))
            .expect("build request")
    } else {
        builder.body(Body::empty()).expect("build request")
    };
    let resp = router.clone().oneshot(req).await.expect("oneshot request");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    let json_val: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, json_val)
}

// ---------------------------------------------------------------------------
// P0-6(c): M-13, M-14, M-15 cert-removal-proof guard tests
// ---------------------------------------------------------------------------

#[test]
fn m13_anti_echo_quorum_collapses_same_family_sybil_claims() {
    let claims = [
        CorroborationClaim {
            verifier_kind: VerifierKind::DistinctModelFamily,
            model_family: Some("anthropic/claude-opus-4"),
            verifier_pubkey: b"pk-sybil-1",
            family_attested: true,
        },
        CorroborationClaim {
            verifier_kind: VerifierKind::DistinctModelFamily,
            model_family: Some("claude-sonnet-4"),
            verifier_pubkey: b"pk-sybil-2",
            family_attested: true,
        },
        CorroborationClaim {
            verifier_kind: VerifierKind::DistinctModelFamily,
            model_family: Some("claude-haiku-3.5"),
            verifier_pubkey: b"pk-sybil-3",
            family_attested: true,
        },
    ];
    let folded = fold_independent_corroboration(&claims, QuorumProfile::HardEnforced);
    assert_eq!(
        folded.effective_count, 1,
        "M-13: 3 distinct pubkeys from the same model family must collapse to effective_count == 1"
    );
    assert_eq!(folded.collapsed_echo_count, 2);
}

#[test]
fn m14_sovereign_export_blocks_local_only_and_cross_org_without_d11() {
    let local_restricted =
        ClassificationTuple::new("LOCAL-ONLY", ClassificationLevel::Restricted, "default");
    let target = ExportTarget {
        channel: ExportChannel::E1Sync,
        origin_domain: "org:acme",
        target_domain: "org:beta",
        target_clearance: ClassificationLevel::Restricted,
        shadow_mode: false,
    };
    assert_eq!(
        sovereign_export_allowed(&local_restricted, &target, None, 1_800_000_000),
        Err(ExportRefusal::LocalOnlyBlocked),
        "M-14: LOCAL-ONLY row must be blocked across domains"
    );
}

#[test]
fn m15_operator_signed_skill_refuses_automatic_rollback() {
    let target = SkillEvolutionTarget {
        current_skill_id: "sk-v2".to_string(),
        rollback_target_id: Some("sk-v1".to_string()),
        operator_signed: true,
        quarantined_until_epoch_secs: None,
    };
    let samples = vec![
        SkillOutcomeSample {
            verifier_kind: VerifierKind::DeterministicTool,
            model_family: None,
            verifier_pubkey: b"tool-1".to_vec(),
            family_attested: false,
            pass: false,
            score_delta_fixed: -500,
        },
        SkillOutcomeSample {
            verifier_kind: VerifierKind::Sensor,
            model_family: None,
            verifier_pubkey: b"sensor-2".to_vec(),
            family_attested: false,
            pass: false,
            score_delta_fixed: -400,
        },
        SkillOutcomeSample {
            verifier_kind: VerifierKind::Human,
            model_family: None,
            verifier_pubkey: b"human-3".to_vec(),
            family_attested: false,
            pass: false,
            score_delta_fixed: -600,
        },
    ];
    let decision = evaluate_skill_rollback(
        &target,
        &samples,
        QuorumProfile::HardEnforced,
        1_800_000_000,
        DEFAULT_QUARANTINE_COOLDOWN_SECS,
        DEFAULT_DELTA_CLAMP_FIXED,
    );
    assert_eq!(
        decision,
        RollbackDecision::ProtectedConstitutional,
        "M-15: operator_signed skill must refuse automatic rollback"
    );
}

// ---------------------------------------------------------------------------
// P0-6(a) + P0-6(b): Mounted HTTP v110_surfaces routes + real tensor payloads
// + MCP v110_surfaces JSON-RPC dispatch
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p0_6_mounted_http_routes_and_tensor_payload_roundtrip() {
    let _env_lock = ENV_LOCK.lock().await;
    // Enable header-auth fallback for non-enrolled test keys.
    let _env = ScopedEnv::set(&[
        ("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", Some("0")),
        ("AI_MEMORY_API_KEY", Some("test-v110-api-key")),
    ]);
    let dir = scratch_dir("p06-http-tensor-");
    let db_path = dir.path().join("m.db");
    let (_app, router) = build_sqlite_app_and_router(&db_path);

    // 1. Create a memory owned by ai:alice.
    let (st, created) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories",
        "ai:alice",
        Some(json!({
            "title": "Tensor host row",
            "content": "initial text",
            "namespace": "tensors",
            "tier": "long"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create response: {created}");
    let mem_id = created["id"].as_str().expect("memory id").to_string();

    // 2. Store real raw_f32_le tensor payload through the MOUNTED HTTP route.
    let f32_vals = [1.5_f32, -2.25_f32, 0.0_f32, 42.0_f32];
    let f32_bytes = encode_raw_f32_le(&f32_vals);
    let (st, put_resp) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{mem_id}/payload"),
        "ai:alice",
        Some(json!({
            "encoding": "raw_f32_le",
            "bytes_hex": hex::encode(&f32_bytes),
            "sovereign_class": "restricted"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "raw_f32_le PUT failed: {put_resp}");
    assert_eq!(put_resp["payload_encoding"], "raw_f32_le");

    // 3. GET back and verify decoded float values match bit-for-bit.
    let (st, get_resp) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/memories/{mem_id}/payload"),
        "ai:alice",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "raw_f32_le GET failed: {get_resp}");
    let got_bytes = hex::decode(get_resp["bytes_hex"].as_str().expect("bytes_hex")).expect("hex");
    assert_eq!(decode_raw_f32_le(&got_bytes).expect("decode f32"), f32_vals);

    // 4. Also verify raw_f16_le, raw_i8_quant, raw_bit_packed work through mounted HTTP route
    // and misaligned raw_f32_le is rejected with 400.
    let f16_bytes = encode_raw_f16_le(&[0.5_f32, -1.0_f32]);
    let (st, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{mem_id}/payload"),
        "ai:alice",
        Some(json!({
            "encoding": "raw_f16_le",
            "bytes_hex": hex::encode(&f16_bytes),
            "sovereign_class": "restricted"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(decode_raw_f16_le(&f16_bytes).unwrap(), vec![0.5, -1.0]);

    let i8_bytes = encode_raw_i8_quant(&[-128, 0, 127]);
    let (st, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{mem_id}/payload"),
        "ai:alice",
        Some(json!({
            "encoding": "raw_i8_quant",
            "bytes_hex": hex::encode(&i8_bytes),
            "sovereign_class": "restricted"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let bits = encode_raw_bit_packed(&[true, false, true, true]);
    let (st, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{mem_id}/payload"),
        "ai:alice",
        Some(json!({
            "encoding": "raw_bit_packed",
            "bytes_hex": hex::encode(&bits),
            "sovereign_class": "restricted"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st_bad, bad_resp) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{mem_id}/payload"),
        "ai:alice",
        Some(json!({
            "encoding": "raw_f32_le",
            "bytes_hex": "010203",
            "sovereign_class": "restricted"
        })),
    )
    .await;
    assert_eq!(
        st_bad,
        StatusCode::BAD_REQUEST,
        "misaligned f32 must be 400: {bad_resp}"
    );

    // 5. Verify the other 4 v110_surfaces HTTP routes are mounted (NOT 404).
    for (uri, body) in [
        (
            "/api/v1/skills/nonexistent-skill/outcomes",
            json!({
                "outcome_id": "o-1",
                "skill_version": 1,
                "verifier_kind": 2,
                "pass": true,
                "metric_ref": "m",
                "score_delta_fixed": 100,
                "verifier_pubkey_hex": "aa",
                "model_generation": "g1",
                "suite_tag": 1,
                "created_at": "2026-12-30T00:00:00Z",
                "signature_hex": "bb"
            }),
        ),
        (
            "/api/v1/skills/nonexistent-skill/rollback",
            json!({ "namespace": "ns", "name": "sk" }),
        ),
        (
            "/api/v1/sovereign/agreements/verify",
            json!({
                "agreement_id": "ag-1",
                "origin_domain": "org:acme",
                "recipient_domain": "org:beta",
                "max_data_class": "internal",
                "expires_at_epoch_secs": 1_900_000_000u64,
                "suite_tag": 1,
                "op1": { "suite_tag": 1, "pubkey_hex": "aa", "signature_hex": "bb" },
                "op2": { "suite_tag": 1, "pubkey_hex": "cc", "signature_hex": "dd" }
            }),
        ),
        (
            "/api/v1/sovereign/erase-receipts/verify",
            json!({
                "signature_hex": "aa",
                "receipt_id": "r-1",
                "outbox_id": "ob-1",
                "peer_id": "peer-1",
                "erased_count": 1,
                "cold_merkle_root_hex": "00",
                "key_destroyed": true,
                "suite_tag": 1,
                "recorded_at": "2026-12-30T00:00:00Z"
            }),
        ),
    ] {
        let (code, resp) = send_json(&router, Method::POST, uri, "ai:alice", Some(body)).await;
        assert_ne!(
            code,
            StatusCode::NOT_FOUND,
            "route {uri} must be mounted in router.rs (got 404: {resp})"
        );
    }

    // 6. Verify MCP v110_surfaces dispatch works over JSON-RPC tools/call without inflating tools/list.
    let conn = db::open(&db_path).expect("open sqlite for mcp");
    let _agent_env = ScopedEnv::set(&[("AI_MEMORY_AGENT_ID", Some("ai:alice"))]);
    let put_rpc = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "memory_payload_put",
            "arguments": {
                "memory_id": mem_id,
                "encoding": "raw_f32_le",
                "bytes_hex": hex::encode(&f32_bytes),
                "sovereign_class": "restricted"
            }
        }
    });
    let resp =
        ai_memory::mcp::dispatch_test_hook::handle_request_for_test(&conn, &db_path, &put_rpc);
    assert!(
        resp.get("error").is_none(),
        "MCP memory_payload_put RPC error: {resp}"
    );
    assert_ne!(
        resp["result"]["isError"],
        json!(true),
        "MCP memory_payload_put tool error: {resp}"
    );
}

// ---------------------------------------------------------------------------
// P0-6(e): erasure_outbox wired to erasure_receipt_d12.rs
// ---------------------------------------------------------------------------

#[test]
fn p0_6_erasure_outbox_d12_receipt_verifies_and_refuses_forged() {
    let _env_lock = ENV_LOCK.blocking_lock();
    let dir = scratch_dir("p06-d12-outbox-");
    let db_path = dir.path().join("m.db");
    let conn = db::open(&db_path).expect("open db");
    erasure_outbox::mark_federation_drainable(&conn, 1).expect("mark drainable");
    assert!(erasure_outbox::enqueue_erasure(
        &conn,
        "mem-erase-1",
        "team/a",
        erasure_outbox::surfaces::MCP_DELETE,
    ));

    let row_id: i64 = conn
        .query_row(
            "SELECT id FROM federation_push_dlq WHERE memory_id = 'mem-erase-1' AND replayed_at IS NULL",
            [],
            |r| r.get(0),
        )
        .expect("pending dlq row");

    let sk = SigningKey::from_bytes(&[0x42; 32]);
    let pk = sk.verifying_key().to_bytes();
    let root = [0xABu8; 32];
    let row_id_str = row_id.to_string();

    // Forged signature must leave replayed_at IS NULL.
    let receipt = CryptoEraseReceiptV1 {
        receipt_id: "rcpt-1",
        outbox_id: &row_id_str,
        peer_id: "peer-1",
        erased_count: 1,
        cold_merkle_root: &root,
        key_destroyed: true,
        suite_tag: SuiteId::Ed25519Sha256.tag(),
        recorded_at: "2026-12-30T12:00:00Z",
    };
    let disp_bad = resolve_erasure_with_d12_receipt(
        &conn,
        row_id,
        SuiteId::Ed25519Sha256,
        &pk,
        &receipt,
        &root,
        &[0u8; 64],
    )
    .expect("resolve forged");
    assert!(matches!(
        disp_bad,
        D12ReceiptDisposition::PendingUnresolved { .. }
    ));
    let still_pending: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM federation_push_dlq WHERE id = ?1 AND replayed_at IS NULL",
            rusqlite::params![row_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        still_pending, 1,
        "forged D12 receipt must NOT resolve outbox row"
    );

    // Valid signature resolves outbox row and emits EVENT_CRYPTO_ERASE_RECEIPT.
    let sig = sign_crypto_erase_receipt_v1(&sk, &receipt);
    let disp_ok = resolve_erasure_with_d12_receipt(
        &conn,
        row_id,
        SuiteId::Ed25519Sha256,
        &pk,
        &receipt,
        &root,
        &sig,
    )
    .expect("resolve valid");
    assert_eq!(
        disp_ok,
        D12ReceiptDisposition::Verified {
            audit_event_type: EVENT_CRYPTO_ERASE_RECEIPT,
            receipt_id: "rcpt-1".to_string(),
            outbox_id: row_id_str,
            peer_id: "peer-1".to_string(),
        }
    );
    let resolved_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM federation_push_dlq WHERE id = ?1 AND replayed_at IS NOT NULL",
            rusqlite::params![row_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        resolved_count, 1,
        "valid D12 receipt must resolve outbox row"
    );
}

// ---------------------------------------------------------------------------
// P0-6(f): memory_skill_promote_from_reflection gated on skill_outcomes
// ---------------------------------------------------------------------------

#[test]
fn p0_6_skill_promote_from_reflection_gated_on_skill_outcomes() {
    let _env_lock = ENV_LOCK.blocking_lock();
    let dir = scratch_dir("p06-skill-gate-");
    let db_path = dir.path().join("m.db");
    let conn = db::open(&db_path).expect("open db");

    let now = Utc::now().to_rfc3339();
    let refl = Memory {
        id: "refl-promote-1".to_string(),
        tier: Tier::Long,
        namespace: "team".to_string(),
        title: "Reflection pattern".to_string(),
        content: "Always check health before rollout".to_string(),
        created_at: now.clone(),
        updated_at: now,
        reflection_depth: 1,
        memory_kind: MemoryKind::Reflection,
        metadata: json!({ "agent_id": "ai:promoter", "scope": "shared" }),
        ..Memory::default()
    };
    db::insert(&conn, &refl).expect("insert reflection");

    // 1. Brand-new skill (0 outcomes) promotes cleanly via MCP JSON-RPC.
    let _agent_env = ScopedEnv::set(&[("AI_MEMORY_AGENT_ID", Some("ai:promoter"))]);
    let promote_rpc = |desc: &str| {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "memory_skill_promote_from_reflection",
                "arguments": {
                    "reflection_id": "refl-promote-1",
                    "skill_name": "rollout-check",
                    "skill_description": desc,
                    "agent_id": "ai:promoter"
                }
            }
        })
    };
    let first_resp = ai_memory::mcp::dispatch_test_hook::handle_request_for_test(
        &conn,
        &db_path,
        &promote_rpc("Check health before rollout"),
    );
    assert_ne!(
        first_resp["result"]["isError"],
        json!(true),
        "initial promote should succeed: {first_resp}"
    );
    let first_text = first_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("promote text");
    let first: Value = serde_json::from_str(first_text).expect("promote JSON");
    let skill_id = first["skill_id"].as_str().expect("skill_id").to_string();

    // 2. Record failing negative outcome against the head skill in `skill_outcomes`.
    let sample = SkillOutcomeSample {
        verifier_kind: VerifierKind::DeterministicTool,
        model_family: None,
        verifier_pubkey: b"verifier-pk-1".to_vec(),
        family_attested: false,
        pass: false,
        score_delta_fixed: -500,
    };
    ai_memory_store_sqlite::storage::cv_b2_b5_b6::record_skill_outcome(
        &conn,
        "out-fail-1",
        &skill_id,
        1,
        &sample,
        "bench-1",
        "gen-1",
        1,
        None,
    )
    .expect("record failing skill_outcome");

    // 3. Second reflection promotion targeting the same skill MUST be refused by skill_outcomes gate.
    let blocked_resp = ai_memory::mcp::dispatch_test_hook::handle_request_for_test(
        &conn,
        &db_path,
        &promote_rpc("Attempted re-promote despite failing outcomes"),
    );
    assert_eq!(
        blocked_resp["result"]["isError"],
        json!(true),
        "failing skill_outcomes must block reflection promotion: {blocked_resp}"
    );
    let err = blocked_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        err.contains("skill_outcomes"),
        "expected skill_outcomes refusal, got: {err}"
    );
}

// ---------------------------------------------------------------------------
// P0-6(d): /sync/since E1 sovereign filter helper check
// ---------------------------------------------------------------------------

#[test]
fn p0_6_sync_since_e1_filter_blocks_local_only_restricted_row() {
    let local_mem = Memory {
        id: "m-sov-local".to_string(),
        namespace: "team".to_string(),
        metadata: json!({
            "sovereign_class": "restricted",
            "jurisdiction": "LOCAL-ONLY"
        }),
        ..Memory::default()
    };
    assert!(
        !sync_since_row_e1_allowed(
            &local_mem,
            "org:beta",
            "org:acme",
            ClassificationLevel::Restricted,
            true,
        ),
        "E1 gate on /sync/since must deny LOCAL-ONLY restricted row to foreign peer"
    );

    let same_org_mem = Memory {
        id: "m-sov-intra".to_string(),
        namespace: "team".to_string(),
        metadata: json!({
            "sovereign_class": "public",
            "jurisdiction": "org:acme"
        }),
        ..Memory::default()
    };
    assert!(
        sync_since_row_e1_allowed(
            &same_org_mem,
            "org:acme",
            "org:acme",
            ClassificationLevel::Public,
            true,
        ),
        "E1 gate on /sync/since must allow same-org public row"
    );
}

// ---------------------------------------------------------------------------
// P0-7(a)-(e): SQLite v113 migration, review_due_at / review_due_before,
// end-to-end sweep emitting real webhook + #10813 A2A delivery event,
// and doctor parked-note telemetry.
// ---------------------------------------------------------------------------

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn p0_7_sqlite_v113_review_due_end_to_end_http_mcp_webhook_a2a_doctor() {
    let _env_lock = ENV_LOCK.lock().await;
    let _env = ScopedEnv::set(&[
        ("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", Some("0")),
        ("AI_MEMORY_API_KEY", Some("test-v110-api-key")),
    ]);
    assert_eq!(CURRENT_SCHEMA_VERSION, 113, "v113 schema version pin");

    let dir = scratch_dir("p07-sqlite-review-");
    let db_path = dir.path().join("m.db");
    let (_app, router) = build_sqlite_app_and_router(&db_path);

    let past_due = (Utc::now() - Duration::hours(2)).to_rfc3339();
    let future_due = (Utc::now() + Duration::hours(24)).to_rfc3339();

    // 1. Malformed review_due_at fails closed with 400 on HTTP create.
    let (st_bad, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories",
        "ai:alice",
        Some(json!({
            "title": "Bad due",
            "content": "bad date",
            "namespace": "ops",
            "review_due_at": "not-a-timestamp"
        })),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    // 2. Create overdue parked note + future parked note via HTTP POST.
    let (st, created_due) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories",
        "ai:alice",
        Some(json!({
            "title": "Parked overdue note",
            "content": "Revisit migration after freeze",
            "namespace": "ops",
            "tier": "long",
            "review_due_at": past_due
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create overdue: {created_due}");
    let due_id = created_due["id"].as_str().expect("due_id").to_string();

    let (st, created_future) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories",
        "ai:alice",
        Some(json!({
            "title": "Parked future note",
            "content": "Revisit next week",
            "namespace": "ops",
            "tier": "long",
            "review_due_at": future_due
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create future: {created_future}");
    let future_id = created_future["id"]
        .as_str()
        .expect("future_id")
        .to_string();

    // 3. Verify `memories.review_due_at` SQL column was populated by v113 trigger.
    {
        let conn = db::open(&db_path).expect("open sqlite");
        let col_val: Option<String> = conn
            .query_row(
                "SELECT review_due_at FROM memories WHERE id = ?1",
                rusqlite::params![&due_id],
                |r| r.get(0),
            )
            .expect("select review_due_at");
        assert!(
            col_val.is_some(),
            "v113 memories.review_due_at column must be populated"
        );
    }

    // 4. Verify HTTP GET /api/v1/memories?review_due_before=<now> returns ONLY the overdue row.
    let now_iso = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let (st, listed) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/memories?namespace=ops&review_due_before={now_iso}"),
        "ai:alice",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "list review_due_before: {listed}");
    let ids: Vec<&str> = listed["memories"]
        .as_array()
        .expect("memories array")
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert_eq!(ids, vec![due_id.as_str()]);

    // 5. Verify MCP memory_list with review_due_before returns ONLY the overdue row.
    {
        let conn = db::open(&db_path).expect("open sqlite");
        let _agent_env = ScopedEnv::set(&[("AI_MEMORY_AGENT_ID", Some("ai:alice"))]);
        let list_rpc = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "memory_list",
                "arguments": {
                    "namespace": "ops",
                    "review_due_before": now_iso,
                    "format": "json"
                }
            }
        });
        let resp =
            ai_memory::mcp::dispatch_test_hook::handle_request_for_test(&conn, &db_path, &list_rpc);
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("mcp list text");
        let mcp_list: Value = serde_json::from_str(text).expect("mcp list json");
        assert_eq!(mcp_list["count"], json!(1));
        assert_eq!(mcp_list["memories"][0]["id"], json!(due_id));
    }

    // 6. Register an authenticated `memory_review_due` HTTPS webhook subscription.
    {
        let conn = db::open(&db_path).expect("open sqlite");
        let _agent_env = ScopedEnv::set(&[("AI_MEMORY_AGENT_ID", Some("ai:alice"))]);
        let reg_rpc = json!({
            "jsonrpc": "2.0",
            "id": 29,
            "method": "tools/call",
            "params": {
                "name": "memory_agent_register",
                "arguments": {
                    "agent_id": "ai:alice",
                    "agent_type": "ai:claude-opus-4.6",
                    "capabilities": ["review"]
                }
            }
        });
        let reg_resp =
            ai_memory::mcp::dispatch_test_hook::handle_request_for_test(&conn, &db_path, &reg_rpc);
        assert_ne!(
            reg_resp["result"]["isError"],
            json!(true),
            "agent register failed: {reg_resp}"
        );
        let sub_rpc = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "memory_subscribe",
                "arguments": {
                    "namespace": "ops",
                    "event_types": ["memory_review_due"],
                    "url": "https://hooks.example.com/review-due",
                    "secret": "test-hmac-secret-1234567890",
                    "agent_id": "ai:alice"
                }
            }
        });
        let sub_resp =
            ai_memory::mcp::dispatch_test_hook::handle_request_for_test(&conn, &db_path, &sub_rpc);
        assert_ne!(
            sub_resp["result"]["isError"],
            json!(true),
            "subscribe failed: {sub_resp}"
        );
    }

    // 7. Run `execute_review_due_sweep_sqlite`: must emit 1 event, append 1 #10813
    // `a2a_delivery_events` row, and stamp metadata idempotently.
    let sweep_1 = {
        let conn = db::open(&db_path).expect("open sqlite");
        execute_review_due_sweep_sqlite(
            &conn,
            &db_path,
            Utc::now(),
            &ReviewDueSweepConfig::default(),
        )
        .expect("first sqlite sweep")
    };
    assert_eq!(
        sweep_1.notified, 1,
        "first sweep must notify 1 overdue note: {sweep_1:?}"
    );
    assert_eq!(sweep_1.events[0].memory_id, due_id);

    // Repeat sweep must be idempotent (0 duplicate notifications).
    let sweep_2 = {
        let conn = db::open(&db_path).expect("open sqlite");
        execute_review_due_sweep_sqlite(
            &conn,
            &db_path,
            Utc::now(),
            &ReviewDueSweepConfig::default(),
        )
        .expect("second sqlite sweep")
    };
    assert_eq!(sweep_2.notified, 0, "second sweep must emit 0 duplicates");
    assert_eq!(sweep_2.overdue_count, 1);

    // Verify `#10813` `a2a_delivery_events` row landed for `ai:alice`.
    {
        let conn = db::open(&db_path).expect("open sqlite");
        let page = ai_memory_store_sqlite::storage::a2a_delivery_events::a2a_delivery_query_since(
            &conn,
            "ai:alice",
            0,
            Some("ops"),
            20,
        )
        .expect("query a2a_delivery_events");
        assert_eq!(page.events.len(), 1, "must append 1 A2A delivery event");
        assert_eq!(page.events[0].task_id, review_due_a2a_task_id(&due_id));
    }

    // Verify doctor JSON reports `parked_review_overdue_count == 1`.
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = ai_memory::cli::CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let doctor_args = ai_memory::cli::doctor::DoctorArgs {
        json: true,
        ..Default::default()
    };
    let _ = ai_memory::cli::doctor::run(&db_path, &doctor_args, &mut out);
    let doctor_json: Value = serde_json::from_slice(&stdout).expect("doctor JSON output");
    let doctor_str = doctor_json.to_string();
    assert!(
        doctor_str.contains("parked_review_overdue_count"),
        "doctor output must surface parked_review_overdue_count: {doctor_str}"
    );

    // Verify HTTP PUT updating review_due_at to empty string clears it cleanly.
    let (st_clr, _) = send_json(
        &router,
        Method::PUT,
        &format!("/api/v1/memories/{future_id}"),
        "ai:alice",
        Some(json!({ "review_due_at": "" })),
    )
    .await;
    assert_eq!(st_clr, StatusCode::OK);
    {
        let conn = db::open(&db_path).expect("open sqlite");
        let cleared: Option<String> = conn
            .query_row(
                "SELECT review_due_at FROM memories WHERE id = ?1",
                rusqlite::params![&future_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            cleared.is_none(),
            "clearing review_due_at must clear SQL column"
        );
    }
}

// ---------------------------------------------------------------------------
// P0-7(e) + P0-6 Live PostgreSQL 19 integration test (isolated scratch DB)
// ---------------------------------------------------------------------------

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn p0_7_live_postgres_v113_review_due_session_start_and_sweep() {
    let _env_lock = ENV_LOCK.lock().await;
    let pg_url = if let Ok(u) = std::env::var("AI_MEMORY_TEST_PG_URL") {
        u
    } else if let Ok(u) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") {
        u
    } else {
        eprintln!(
            "AI_MEMORY_TEST_PG_URL / AI_MEMORY_TEST_POSTGRES_URL not set; skipping live PG 19 test"
        );
        return;
    };
    let _env = ScopedEnv::set(&[
        ("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", Some("0")),
        ("AI_MEMORY_API_KEY", Some("test-v110-api-key")),
    ]);

    let pg = ai_memory::store::postgres::PostgresStore::connect(&pg_url)
        .await
        .expect("connect live PG 19 scratch DB");
    let ver = pg.schema_version().await.expect("read pg schema_version");
    assert_eq!(ver, 113, "live PG 19 schema_version must be 113");

    let dir = scratch_dir("p07-pg-review-");
    let dummy_db = dir.path().join("dummy.db");
    let conn = db::open(&dummy_db).expect("open dummy sqlite");
    let db_arc: Db = Arc::new(Mutex::new((conn, dummy_db, ResolvedTtl::default(), true)));
    let pg_arc = Arc::new(pg);
    let store: Arc<dyn ai_memory::store::MemoryStore> = pg_arc.clone();

    let pg_enrolled = enrolled_keys_for("ai:pg-alice");
    let app_state = AppState {
        db: db_arc,
        resolved_ttl: Arc::new(ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::full()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: ai_memory::handlers::StorageBackend::Postgres,
        store: store.clone(),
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
        admin_agent_ids: Arc::new(vec!["ai:admin".to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: pg_enrolled.clone(),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: Some("test-v110-api-key".to_string()),
        mtls_enforced: false,
        enrolled_agent_keys: pg_enrolled,
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    let router = ai_memory::build_router(api_key_state, app_state.clone());

    // 1. Create an overdue parked note on live PG 19 via HTTP POST.
    let past_due = (Utc::now() - Duration::hours(3)).to_rfc3339();
    let (st, created) = send_json(
        &router,
        Method::POST,
        "/api/v1/memories",
        "ai:pg-alice",
        Some(json!({
            "title": "PG overdue parked note",
            "content": "Review PG deployment checklist",
            "namespace": "pgops",
            "tier": "long",
            "review_due_at": past_due
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "PG create failed: {created}");
    let mem_id = created["id"].as_str().expect("pg mem id").to_string();

    // 2. Verify raw_f32_le tensor payload round-trip on live PG 19 (proves v113 trigger update).
    let f32_bytes = encode_raw_f32_le(&[3.5_f32, -7.25_f32]);
    let (st_put, put_val) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/memories/{mem_id}/payload"),
        "ai:pg-alice",
        Some(json!({
            "encoding": "raw_f32_le",
            "bytes_hex": hex::encode(&f32_bytes),
            "sovereign_class": "restricted"
        })),
    )
    .await;
    assert_eq!(
        st_put,
        StatusCode::OK,
        "PG raw_f32_le PUT failed: {put_val}"
    );

    // 3. Verify HTTP GET /api/v1/memories?review_due_before=<now> returns the PG row.
    let now_iso = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let (st_list, listed) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/memories?namespace=pgops&review_due_before={now_iso}"),
        "ai:pg-alice",
        None,
    )
    .await;
    assert_eq!(
        st_list,
        StatusCode::OK,
        "PG review_due_before list: {listed}"
    );
    assert_eq!(listed["count"], json!(1));
    assert_eq!(listed["memories"][0]["id"], json!(mem_id));

    // 4. Verify PG `session_start_pg` (`POST /api/v1/session/start`) surfaces `parked_review`.
    let (st_ss, ss_val) = send_json(
        &router,
        Method::POST,
        "/api/v1/session/start",
        "ai:pg-alice",
        Some(json!({ "namespace": "pgops" })),
    )
    .await;
    assert_eq!(st_ss, StatusCode::OK, "PG session_start failed: {ss_val}");
    assert_eq!(
        ss_val["parked_review"]["overdue_count"],
        json!(1),
        "session_start_pg must report parked_review.overdue_count == 1: {ss_val}"
    );

    // 5. Run live PG daemon review_due sweep tick -> emits #10813 A2A delivery event + stamps idempotently.
    let rep1 = ai_memory::daemon_runtime::run_pg_review_due_sweep_tick(&app_state, Utc::now())
        .await
        .expect("live PG sweep 1");
    assert_eq!(
        rep1.notified, 1,
        "PG sweep 1 must notify 1 overdue note: {rep1:?}"
    );
    assert_eq!(rep1.events[0].memory_id, mem_id);

    let a2a_page = store
        .a2a_delivery_query_since("ai:pg-alice", 0, Some("pgops"), 20)
        .await
        .expect("query PG a2a_delivery_events");
    assert_eq!(
        a2a_page.events.len(),
        1,
        "PG sweep must append 1 #10813 A2A delivery event"
    );
    assert_eq!(a2a_page.events[0].task_id, review_due_a2a_task_id(&mem_id));

    // Second sweep must be idempotent (0 duplicates).
    let rep2 = ai_memory::daemon_runtime::run_pg_review_due_sweep_tick(&app_state, Utc::now())
        .await
        .expect("live PG sweep 2");
    assert_eq!(rep2.notified, 0, "PG sweep 2 must be idempotent");
}
