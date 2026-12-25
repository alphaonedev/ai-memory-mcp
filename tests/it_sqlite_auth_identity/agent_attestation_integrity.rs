// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// consolidated: promoted inner attribute to parent module

//! #626 Layer-3 (C6) — end-to-end agent-attestation integrity over the
//! HTTP `POST /api/v1/memories` create path.
//!
//! Exercises the C7 signature/created_at wire fields threaded through the
//! sqlite-backed daemon: a remote caller signs the `SignableWrite`
//! envelope (agent_id+namespace+title+kind+created_at+sha256(content)),
//! presents the standard-base64 detached Ed25519 signature plus the
//! `created_at` it signed, and the daemon:
//!
//!   * stamps `metadata.attest_level = "agent_attested"` when the
//!     signature verifies against the agent's bound public key (and adopts
//!     the signed `created_at` verbatim), and
//!   * rejects a forged signature with `403 ATTESTATION_FAILED`, and
//!   * rejects an unsigned write with `403` when the operator set
//!     `AI_MEMORY_REQUIRE_AGENT_ATTESTATION`.
//!
//! Env-mutating cases serialise on [`ENV_LOCK`]; edition-2024 requires the
//! `unsafe` env mutators.

//
#[allow(unused_imports)]
use crate::common::tmp_retain;
use std::sync::Arc;

use crate::tmp_retain::SidecarTempFile;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tower::ServiceExt as _;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db};

/// Serialises the env-mutating require-attestation case against any other
/// test in this binary that reads `AI_MEMORY_REQUIRE_AGENT_ATTESTATION`.
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn build_test_router() -> (axum::Router, SidecarTempFile, std::path::PathBuf) {
    let f = SidecarTempFile::new().expect("tempfile");
    let db_path = f.path().to_path_buf();
    let _ = ai_memory::db::open(&db_path).expect("db::open");
    let conn = ai_memory::db::open(&db_path).expect("reopen for AppState");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("open SqliteStore"));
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
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: ai_memory::handlers::StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
        replay_cache: std::sync::Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        federation_nonce_cache: std::sync::Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(Vec::new()),
        rule_cache: std::sync::Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: std::sync::Arc::new(ai_memory::reload::Swappable::new(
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
    let router = ai_memory::build_router(api_key_state, app_state);
    (router, f, db_path)
}

/// Register `agent_id` and bind `kp`'s public key through a fresh
/// connection on the daemon's db file so the gate's `db::agent_pubkey`
/// lookup resolves it.
fn provision_agent(
    db_path: &std::path::Path,
    agent_id: &str,
    kp: &ai_memory::identity::keypair::AgentKeypair,
) {
    let conn = ai_memory::db::open(db_path).expect("reopen for provision");
    ai_memory::storage::register_agent(&conn, agent_id, "nhi", &[]).expect("register");
    // #3464 — the bind funnel demands proof of possession; the helper holds the
    // private half, so it runs the real challenge-response handshake.
    ai_memory::storage::bind_agent_pubkey_with_keypair(&conn, agent_id, kp).expect("bind");
}

/// Standard-base64 Ed25519 signature over the canonical store envelope.
fn sign_envelope(
    kp: &ai_memory::identity::keypair::AgentKeypair,
    agent_id: &str,
    namespace: &str,
    title: &str,
    content: &str,
    created_at: &str,
) -> String {
    let content_hash = ai_memory::identity::attest::content_sha256(content);
    let write = ai_memory::identity::sign::SignableWrite {
        agent_id,
        namespace,
        title,
        kind: ai_memory::models::MemoryKind::Observation.as_str(),
        created_at,
        content_sha256: &content_hash,
    };
    let sig = ai_memory::identity::sign::sign_write(kp, &write).expect("sign");
    base64::engine::general_purpose::STANDARD.encode(sig)
}

async fn post_memory(router: &axum::Router, agent_id: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/memories")
        .header("content-type", "application/json")
        .header("x-agent-id", agent_id)
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

async fn put_update(
    router: &axum::Router,
    agent_id: &str,
    id: &str,
    body: Value,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/memories/{id}"))
        .header("content-type", "application/json")
        .header("x-agent-id", agent_id)
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

/// #3015/#3018 (5) — a signed write lands `agent_attested`, and a SUBSEQUENT
/// `memory_update` (whole-object metadata REPLACE that does not re-supply
/// `attest_level`) MUST NOT silently DOWNGRADE it to `claimed`. The guard is
/// `identity::preserve_update_provenance_keys` (#3015 `UPDATE_PRESERVED_ATTESTATION_KEYS`),
/// wired into the HTTP `PUT /memories/{id}` funnel — the minimal correct fix
/// is the update-funnel GUARD, NOT adding `attest_level` to
/// `IMMUTABLE_PROVENANCE_KEYS` (that would break the store/dedup path's
/// intended signed re-store upgrade `claimed`→`agent_attested`).
#[tokio::test]
async fn http_metadata_update_does_not_downgrade_agent_attested_3015() {
    let (router, _f, db_path) = build_test_router();
    let kp = ai_memory::identity::keypair::generate("ai:carol").expect("keypair");
    provision_agent(&db_path, "ai:carol", &kp);

    let title = "downgrade-guard";
    let content = "Body prose for the attestation-downgrade regression, sufficiently long.";
    // #3422 — the attestation funnel accepts ONLY the canonical
    // storage-stable rendering (UTC, `+00:00`, microsecond-truncated):
    // it is the one form both backends return byte-for-byte, so the
    // signature stays re-derivable from the persisted row.
    let created_at = ai_memory::identity::attest::now_attestable_rfc3339();
    let sig_b64 = sign_envelope(&kp, "ai:carol", "attest-it", title, content, &created_at);

    let (status, resp) = post_memory(
        &router,
        "ai:carol",
        json!({
            "title": title,
            "content": content,
            "namespace": "attest-it",
            "tier": "mid",
            "signature": sig_b64,
            "created_at": created_at,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "signed store must 201; got {resp}"
    );
    let id = resp["id"].as_str().expect("id in response").to_string();

    // 1. #3015 guard: a no-op PUT that does NOT re-supply attest_level /
    //    write_signature and does not alter any S3-P0-3 covered field must
    //    preserve `agent_attested`.
    let (nstatus, nresp) = put_update(&router, "ai:carol", &id, json!({ "metadata": {} })).await;
    assert_eq!(
        nstatus,
        StatusCode::OK,
        "no-op metadata update must 200; got {nresp}"
    );
    let conn = ai_memory::db::open(&db_path).expect("reopen for read");
    let stored = ai_memory::db::get(&conn, &id).expect("get").expect("row");
    assert_eq!(
        stored.metadata["attest_level"].as_str(),
        Some("agent_attested"),
        "a no-op update omitting attest_level must preserve agent_attested (#3015); full metadata = {}",
        stored.metadata
    );

    // 2. S3-P0-3 (#10830): an unsigned mutation to user metadata changes
    //    `canonical_user_metadata_sha256`, which IS covered by SignableWrite v2,
    //    so it MUST downgrade `agent_attested` -> `claimed` and strip the stale
    //    `write_signature` while still landing the new metadata key.
    let (ustatus, uresp) = put_update(
        &router,
        "ai:carol",
        &id,
        json!({ "metadata": { "note": "operator annotation" } }),
    )
    .await;
    assert_eq!(
        ustatus,
        StatusCode::OK,
        "metadata update must 200; got {uresp}"
    );

    let stored = ai_memory::db::get(&conn, &id).expect("get").expect("row");
    assert_eq!(
        stored.metadata["attest_level"].as_str(),
        Some("claimed"),
        "S3-P0-3: an unsigned mutation to user metadata MUST downgrade agent_attested->claimed; \
         full metadata = {}",
        stored.metadata
    );
    assert!(
        stored.metadata.get("write_signature").is_none(),
        "S3-P0-3: stale write_signature must be stripped when user metadata is mutated"
    );
    assert_eq!(
        stored.metadata.get("note").and_then(Value::as_str),
        Some("operator annotation"),
        "the caller's new metadata key must still land"
    );
}

#[tokio::test]
async fn http_signed_store_stamps_agent_attested_and_adopts_created_at() {
    let (router, _f, db_path) = build_test_router();
    let kp = ai_memory::identity::keypair::generate("ai:alice").expect("keypair");
    provision_agent(&db_path, "ai:alice", &kp);

    let title = "http-signed";
    let content = "This is the body of http-signed, long enough to be meaningful prose.";
    // #3422 — the attestation funnel accepts ONLY the canonical
    // storage-stable rendering (UTC, `+00:00`, microsecond-truncated):
    // it is the one form both backends return byte-for-byte, so the
    // signature stays re-derivable from the persisted row.
    let created_at = ai_memory::identity::attest::now_attestable_rfc3339();
    let sig_b64 = sign_envelope(&kp, "ai:alice", "attest-it", title, content, &created_at);

    let (status, resp) = post_memory(
        &router,
        "ai:alice",
        json!({
            "title": title,
            "content": content,
            "namespace": "attest-it",
            "tier": "mid",
            "signature": sig_b64,
            "created_at": created_at,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "signed store must 201; got {resp}"
    );
    let id = resp["id"].as_str().expect("id in response");

    let conn = ai_memory::db::open(&db_path).expect("reopen for read");
    let stored = ai_memory::db::get(&conn, id).expect("get").expect("row");
    assert_eq!(
        stored.metadata["attest_level"].as_str(),
        Some("agent_attested"),
        "a valid signature against the bound key must stamp agent_attested"
    );
    assert_eq!(
        stored.created_at, created_at,
        "the daemon must adopt the caller-signed created_at verbatim"
    );
}

#[tokio::test]
async fn http_forged_signature_is_rejected_403() {
    let (router, _f, db_path) = build_test_router();
    let bound = ai_memory::identity::keypair::generate("ai:alice").expect("kp1");
    let attacker = ai_memory::identity::keypair::generate("ai:alice").expect("kp2");
    provision_agent(&db_path, "ai:alice", &bound);

    let title = "http-forged";
    let content = "This is the body of http-forged, long enough to be meaningful prose.";
    // #3422 — the attestation funnel accepts ONLY the canonical
    // storage-stable rendering (UTC, `+00:00`, microsecond-truncated):
    // it is the one form both backends return byte-for-byte, so the
    // signature stays re-derivable from the persisted row.
    let created_at = ai_memory::identity::attest::now_attestable_rfc3339();
    // Sign with the attacker key — does NOT match the bound key.
    let sig_b64 = sign_envelope(
        &attacker,
        "ai:alice",
        "attest-it",
        title,
        content,
        &created_at,
    );

    let (status, resp) = post_memory(
        &router,
        "ai:alice",
        json!({
            "title": title,
            "content": content,
            "namespace": "attest-it",
            "tier": "mid",
            "signature": sig_b64,
            "created_at": created_at,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "forged signature must 403; got {resp}"
    );
    assert_eq!(
        resp["code"].as_str(),
        Some("ATTESTATION_FAILED"),
        "403 envelope must carry the ATTESTATION_FAILED code; got {resp}"
    );
}

#[tokio::test]
async fn http_signature_without_created_at_is_400() {
    let (router, _f, _db_path) = build_test_router();
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
    let (status, resp) = post_memory(
        &router,
        "ai:alice",
        json!({
            "title": "http-no-ts",
            "content": "This is the body of http-no-ts, long enough to be meaningful prose.",
            "namespace": "attest-it",
            "tier": "mid",
            "signature": sig_b64,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "missing created_at must 400; got {resp}"
    );
    assert!(
        resp["error"]
            .as_str()
            .unwrap_or_default()
            .contains("created_at"),
        "400 must name created_at; got {resp}"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // intentional: serialise the env mutation across the request
async fn http_require_attestation_rejects_unsigned_403() {
    let _lock = ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: edition-2024 env mutation; serialised by ENV_LOCK above.
    unsafe { std::env::set_var("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "1") };

    let (router, _f, _db_path) = build_test_router();
    let (status, resp) = post_memory(
        &router,
        "ai:alice",
        json!({
            "title": "http-unsigned",
            "content": "This is the body of http-unsigned, long enough to be meaningful prose.",
            "namespace": "attest-it",
            "tier": "mid",
        }),
    )
    .await;

    // Restore BEFORE asserting so a panic can't leak the var into siblings.
    unsafe { std::env::remove_var("AI_MEMORY_REQUIRE_AGENT_ATTESTATION") };

    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "required attestation must reject an unsigned write; got {resp}"
    );
    assert_eq!(
        resp["code"].as_str(),
        Some("ATTESTATION_FAILED"),
        "403 envelope must carry the ATTESTATION_FAILED code; got {resp}"
    );
}

/// #626 Layer-3 — the synchronous MCP `handle_store` gate, distinct from the
/// async HTTP handler exercised above. With `AI_MEMORY_REQUIRE_AGENT_ATTESTATION`
/// set and no `signature` in the params, the require-branch
/// (`src/mcp/tools/store/mod.rs` `else if require_agent_attestation_for(Mcp)`)
/// calls `stamp_attestation_sync(.., None)`, which rejects the unsigned write.
/// The HTTP test cannot reach this branch — it drives `post_memory`, not the
/// in-process `handle_store` entry point — so this pins the MCP path directly.
#[test]
fn mcp_require_attestation_rejects_unsigned_store() {
    let _lock = ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: edition-2024 env mutation; serialised by ENV_LOCK above.
    unsafe { std::env::set_var("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "1") };

    let f = SidecarTempFile::new().expect("tempfile");
    let db_path = f.path().to_path_buf();
    let conn = ai_memory::db::open(&db_path).expect("db::open");
    let ttl = ResolvedTtl::default();
    let params = json!({
        "title": "mcp-unsigned",
        "content": "Body of the unsigned MCP write, long enough to read as real prose.",
        "namespace": "attest-mcp",
        "tier": "mid",
        "agent_id": "ai:alice",
    });

    let result = ai_memory::mcp::tools::handle_store_for_tests(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None,
    );

    // Restore BEFORE asserting so a panic can't leak the var into siblings.
    unsafe { std::env::remove_var("AI_MEMORY_REQUIRE_AGENT_ATTESTATION") };

    let err = result.expect_err("required attestation must reject an unsigned MCP write");
    assert!(
        err.contains("attestation"),
        "rejection must name the attestation gate; got: {err}"
    );

    // Defence-in-depth: the rejected write must not have landed.
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = 'attest-mcp'",
            [],
            |r| r.get(0),
        )
        .expect("count query");
    assert_eq!(count, 0, "rejected unsigned write must not persist a row");
}

/// #626 Layer-3 / #1609 — the CLI strict-require gate
/// (`src/cli/store.rs` `run()` → `attest_write` under
/// `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`). Moved here from the
/// `cli::store` in-lib test module: the lib-test binary runs its
/// modules in parallel, and a process-global require flag set there
/// (even lock-guarded) races every sibling that READS the flag without
/// the lock — the #1609 narrow-filter flake. Driving the compiled
/// binary gives the strict posture a process of its own: the env is
/// scoped to the child, so no in-process reader anywhere can observe
/// it. No `ENV_LOCK` needed for the same reason.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn cli_require_attestation_rejects_unsigned_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli-attest.db");
    let mut cmd = assert_cmd::Command::cargo_bin("ai-memory").expect("cargo_bin");
    let assert = cmd
        .env_clear()
        .env("HOME", dir.path())
        .env(
            "AI_MEMORY_KEY_DIR",
            ai_memory::identity::test_key_dir::install(),
        )
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "1")
        .env("AI_MEMORY_AGENT_ID", "ai:attest-cli-1609")
        .args([
            "--db",
            db.to_str().expect("utf8 path"),
            "store",
            "--title",
            "cli-unsigned",
            "--content",
            "Body of the unsigned CLI write, long enough to read as real prose.",
            "--namespace",
            "attest-cli",
        ])
        .assert()
        .failure();
    let out = assert.get_output();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("attestation"),
        "rejection must name the attestation gate; got stderr: {stderr}"
    );
}

/// #1985 (v1.0) — the CLI surface is operator-as-actor, so the COMPILED
/// DEFAULT (with `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` entirely ABSENT from
/// the child env) is PERMISSIVE: an unsigned `ai-memory store` SUCCEEDS and
/// lands as a `claimed`-level write (#3018 — now an EXPLICIT
/// `attest_level="claimed"` stamp so an attestation census is truthful; the
/// same claimed path as the explicit `=0` opt-out). This corrects the
/// v0.9.0 #1751 require-everywhere default (the #1981 break). A regression
/// that reinstated require-by-default on the CLI surface surfaces here,
/// independent of the parse-ladder pins in `tests/config_precedence.rs`.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn cli_default_permissive_lands_unsigned_store_claimed_1985() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli-attest-default.db");
    let mut cmd = assert_cmd::Command::cargo_bin("ai-memory").expect("cargo_bin");
    cmd.env_clear()
        .env("HOME", dir.path())
        .env(
            "AI_MEMORY_KEY_DIR",
            ai_memory::identity::test_key_dir::install(),
        )
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env("AI_MEMORY_AGENT_ID", "ai:attest-cli-1985")
        .args([
            "--db",
            db.to_str().expect("utf8 path"),
            "store",
            "--title",
            "cli-unsigned-default",
            "--content",
            "Body of the unsigned CLI write under the v1.0 surface-scoped default, prose.",
            "--namespace",
            "attest-cli-default",
        ])
        .assert()
        .success();
    // The row landed and is claimed (no stamp), not rejected.
    let conn = ai_memory::db::open(&db).expect("db::open");
    let (count, level): (i64, Option<String>) = conn
        .query_row(
            "SELECT COUNT(*), MAX(json_extract(metadata, '$.attest_level')) \
             FROM memories WHERE namespace = 'attest-cli-default'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("count query");
    assert_eq!(
        count, 1,
        "the CLI permissive default must persist the unsigned write"
    );
    assert_eq!(
        level.as_deref(),
        Some("claimed"),
        "#3018 — an unsigned CLI write under the permissive default now lands an \
         EXPLICIT attest_level=\"claimed\" so an attestation census is truthful"
    );
}

/// #1985 (v1.0) — the MCP surface is operator-as-actor: with
/// `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` ABSENT (the compiled default), an
/// unsigned `memory_store` is ACCEPTED and lands as a `claimed`-level write
/// (#3018 — now an EXPLICIT `attest_level="claimed"` stamp), like the `=0` opt-out
/// path. Guards on [`ENV_LOCK`] and defensively clears the var so a sibling
/// env-mutating test cannot flip the gate closed mid-run.
#[test]
#[allow(clippy::await_holding_lock)] // sync test; lock only serialises env access
fn mcp_default_permissive_lands_unsigned_store_claimed_1985() {
    let _lock = ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: edition-2024 env mutation; serialised by ENV_LOCK. The
    // surface-scoped default lives in the ABSENCE of the var.
    unsafe { std::env::remove_var("AI_MEMORY_REQUIRE_AGENT_ATTESTATION") };

    let f = SidecarTempFile::new().expect("tempfile");
    let db_path = f.path().to_path_buf();
    let conn = ai_memory::db::open(&db_path).expect("db::open");
    let ttl = ResolvedTtl::default();
    let namespace = "attest-mcp-default";
    let params = json!({
        "title": "mcp-unsigned-default",
        "content": "Body of the unsigned MCP write under the v1.0 permissive default, prose.",
        "namespace": namespace,
        "tier": "mid",
        "agent_id": "ai:alice",
    });

    let result = ai_memory::mcp::tools::handle_store_for_tests(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None,
    );

    assert!(
        result.is_ok(),
        "the MCP permissive default must accept an unsigned write; got {result:?}"
    );
    let (count, level): (i64, Option<String>) = conn
        .query_row(
            "SELECT COUNT(*), MAX(json_extract(metadata, '$.attest_level')) \
             FROM memories WHERE namespace = ?1",
            rusqlite::params![namespace],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("count query");
    assert_eq!(
        count, 1,
        "unsigned MCP write must persist under the default"
    );
    assert_eq!(
        level.as_deref(),
        Some("claimed"),
        "#3018 — an unsigned MCP write under the permissive default now lands an \
         EXPLICIT attest_level=\"claimed\" so an attestation census is truthful"
    );
}

/// #1985 (v1.0) — the HTTP direct-write surface stays fail-CLOSED under the
/// compiled default: with `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` ABSENT, an
/// unsigned `POST /api/v1/memories` is still `403 ATTESTATION_FAILED`. This
/// is the surface that DID keep the v0.9.0 strict posture; the MCP/CLI
/// relaxation must not leak to the network surface.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // intentional: serialise the env access across the request
async fn http_default_unsigned_store_rejected_403_1985() {
    let _lock = ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: edition-2024 env mutation; serialised by ENV_LOCK. Assert the
    // compiled default by explicitly clearing the var.
    unsafe { std::env::remove_var("AI_MEMORY_REQUIRE_AGENT_ATTESTATION") };

    let (router, _f, _db_path) = build_test_router();
    let (status, resp) = post_memory(
        &router,
        "ai:alice",
        json!({
            "title": "http-unsigned-default",
            "content": "Body of the unsigned HTTP write under the v1.0 default, real prose.",
            "namespace": "attest-it",
            "tier": "mid",
        }),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the HTTP-direct compiled default must reject an unsigned write; got {resp}"
    );
    assert_eq!(
        resp["code"].as_str(),
        Some("ATTESTATION_FAILED"),
        "403 envelope must carry the ATTESTATION_FAILED code; got {resp}"
    );
}

/// #1985 (v1.0) — a presented-but-FORGED signature is rejected on the MCP
/// surface EVEN THOUGH that surface's compiled default is permissive. The
/// permissive default only governs the *absence* of a signature; a bad
/// signature is never silently downgraded to a claim (the load-bearing
/// `attest_write` invariant). Guards on [`ENV_LOCK`] and clears the var.
#[test]
#[allow(clippy::await_holding_lock)] // sync test; lock only serialises env access
fn mcp_forged_signature_rejected_under_permissive_default_1985() {
    let _lock = ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: edition-2024 env mutation; serialised by ENV_LOCK.
    unsafe { std::env::remove_var("AI_MEMORY_REQUIRE_AGENT_ATTESTATION") };

    let f = SidecarTempFile::new().expect("tempfile");
    let db_path = f.path().to_path_buf();
    let conn = ai_memory::db::open(&db_path).expect("db::open");

    let bound = ai_memory::identity::keypair::generate("ai:alice").expect("kp1");
    let attacker = ai_memory::identity::keypair::generate("ai:alice").expect("kp2");
    provision_agent(&db_path, "ai:alice", &bound);

    let title = "mcp-forged";
    let content = "Body of the forged MCP write, long enough to read as real prose.";
    let namespace = "attest-mcp-forged";
    // #3422 — the attestation funnel accepts ONLY the canonical
    // storage-stable rendering (UTC, `+00:00`, microsecond-truncated):
    // it is the one form both backends return byte-for-byte, so the
    // signature stays re-derivable from the persisted row.
    let created_at = ai_memory::identity::attest::now_attestable_rfc3339();
    // Sign with the attacker key — does NOT match the bound key.
    let sig_b64 = sign_envelope(
        &attacker,
        "ai:alice",
        namespace,
        title,
        content,
        &created_at,
    );

    let ttl = ResolvedTtl::default();
    let params = json!({
        "title": title,
        "content": content,
        "namespace": namespace,
        "tier": "mid",
        "agent_id": "ai:alice",
        "signature": sig_b64,
        "created_at": created_at,
    });

    let err = ai_memory::mcp::tools::handle_store_for_tests(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None,
    )
    .expect_err("a forged signature must be rejected even on the permissive MCP surface");
    assert!(
        err.contains("attestation"),
        "rejection must name the attestation gate; got: {err}"
    );

    // Defence-in-depth: the forged write must not have landed.
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = ?1",
            rusqlite::params![namespace],
            |r| r.get(0),
        )
        .expect("count query");
    assert_eq!(count, 0, "rejected forged write must not persist a row");
}

/// #1751 (v0.9) — the explicit `=0` opt-out is honoured: same unsigned
/// CLI store as above, but with `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0`
/// in the child env, the write lands `attest_level = "claimed"` (the
/// documented pre-v0.9 permissive posture).
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn cli_opt_out_zero_lands_unsigned_store_claimed_1751() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli-attest-optout.db");
    let mut cmd = assert_cmd::Command::cargo_bin("ai-memory").expect("cargo_bin");
    cmd.env_clear()
        .env("HOME", dir.path())
        .env(
            "AI_MEMORY_KEY_DIR",
            ai_memory::identity::test_key_dir::install(),
        )
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "0")
        .env("AI_MEMORY_AGENT_ID", "ai:attest-cli-1751")
        .args([
            "--db",
            db.to_str().expect("utf8 path"),
            "store",
            "--title",
            "cli-unsigned-optout",
            "--content",
            "Body of the unsigned CLI write under the explicit opt-out, real prose.",
            "--namespace",
            "attest-cli-optout",
        ])
        .assert()
        .success();
    // The row landed and is claimed, not attested.
    let conn = ai_memory::db::open(&db).expect("db::open");
    let (count, level): (i64, Option<String>) = conn
        .query_row(
            "SELECT COUNT(*), MAX(json_extract(metadata, '$.attest_level')) \
             FROM memories WHERE namespace = 'attest-cli-optout'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("count query");
    assert_eq!(count, 1, "opt-out write must persist exactly one row");
    assert_eq!(
        level.as_deref(),
        Some("claimed"),
        "#3018 — an opt-out (=0) unsigned write now lands an EXPLICIT \
         attest_level=\"claimed\" so an attestation census is truthful"
    );
}

/// #626 Layer-3 — the *signed* arm of the same MCP `handle_store` gate. A
/// caller presents a valid detached signature over the canonical envelope
/// plus the matching `created_at`; the gate adopts the timestamp, re-derives
/// the envelope, verifies against the agent's bound key, and upgrades the
/// write to `agent_attested`. Exercises the `if let Some(sig_b64)` branch
/// (`prepare_signed_store` + `stamp_attestation_sync(.., Some(sig))`) that the
/// unsigned/require tests never reach. No env mutation, so no `ENV_LOCK`.
#[test]
fn mcp_signed_store_upgrades_to_agent_attested() {
    let f = SidecarTempFile::new().expect("tempfile");
    let db_path = f.path().to_path_buf();
    let conn = ai_memory::db::open(&db_path).expect("db::open");

    let kp = ai_memory::identity::keypair::generate("ai:alice").expect("keypair");
    provision_agent(&db_path, "ai:alice", &kp);

    let title = "mcp-signed";
    let content = "Body of the signed MCP write, long enough to read as real prose.";
    let namespace = "attest-mcp-signed";
    // #3422 — the attestation funnel accepts ONLY the canonical
    // storage-stable rendering (UTC, `+00:00`, microsecond-truncated):
    // it is the one form both backends return byte-for-byte, so the
    // signature stays re-derivable from the persisted row.
    let created_at = ai_memory::identity::attest::now_attestable_rfc3339();
    let sig_b64 = sign_envelope(&kp, "ai:alice", namespace, title, content, &created_at);

    let ttl = ResolvedTtl::default();
    let params = json!({
        "title": title,
        "content": content,
        "namespace": namespace,
        "tier": "mid",
        "agent_id": "ai:alice",
        "signature": sig_b64,
        "created_at": created_at,
    });

    let resp = ai_memory::mcp::tools::handle_store_for_tests(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None,
    )
    .expect("valid signed write must be accepted");

    let attest: Option<String> = conn
        .query_row(
            "SELECT json_extract(metadata, '$.attest_level') FROM memories \
             WHERE namespace = ?1 AND title = ?2",
            rusqlite::params![namespace, title],
            |r| r.get(0),
        )
        .expect("read persisted attest_level");
    assert_eq!(
        attest.as_deref(),
        Some("agent_attested"),
        "valid signature must upgrade the persisted row to agent_attested; resp={resp}"
    );
}
