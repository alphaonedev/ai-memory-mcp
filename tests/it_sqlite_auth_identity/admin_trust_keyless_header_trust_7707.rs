// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #7707 r3 (L5) - the keyless-daemon shape of the generic admin refusal.
//!
//! A daemon started with no `api_key` marks request authn as NOT configured
//! (`mark_request_authn_configured(false)`, `daemon_runtime.rs` bootstrap), so
//! the `AI_MEMORY_ADMIN_HEADER_TRUST` disjunct of the admin predicate is the
//! one that can decide. With per-agent keys enrolled and no credential on the
//! wire, an unknown id and the allowlisted-but-unattested admin id must get the
//! SAME generic 403 (status, full header map, 31 B body) whether header trust
//! is on (`1`) or off (`0`), in every identity mode.
//!
//! Each `AI_MEMORY_ADMIN_HEADER_TRUST` value (`"1"`, `"0"`) runs in its own
//! child process spawned via `std::process::Command` with `.env(...)`, so the
//! process environment is NEVER mutated in-process (zero `unsafe set_var` /
//! `remove_var` inside Tokio, Rust 2024 sound).

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ai_memory::config::{FeatureTier, HttpIdentityMode, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::admin_role::{ENV_ADMIN_HEADER_TRUST, mark_request_authn_configured};
use ai_memory::handlers::identity_binding::api_key_sha256_hex;
use ai_memory::handlers::{ApiKeyState, AppState, Db};
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use serde::{Deserialize, Serialize};
use tempfile::{NamedTempFile, TempDir};
use tower::ServiceExt as _;

const ADMIN_KEY: &str = "admin-per-agent-key";
const BOB_KEY: &str = "bob-per-agent-key";
const ADMIN_ID: &str = "root-admin";
const BOB_ID: &str = "bob";
const UNKNOWN_ADMIN_CLAIM: &str = "mallory";
/// The ONE generic wire body for every `require_admin` refusal (31 bytes).
const GENERIC_ADMIN_REFUSAL: &str = r#"{"error":"admin role required"}"#;
const CHILD_ROLE_ENV: &str = "AI_MEMORY_TEST_7707_KEYLESS_CHILD";
const WIRE_LINE_PREFIX: &str = "WIRE_7707_JSON=";

type Wire = (StatusCode, HeaderMap, Vec<u8>);

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WireSnapshot {
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl WireSnapshot {
    fn from_wire(w: &Wire) -> Self {
        let mut headers: Vec<(String, Vec<u8>)> =
            w.1.iter()
                .map(|(k, v)| (k.as_str().to_string(), v.as_bytes().to_vec()))
                .collect();
        headers.sort();
        Self {
            status: w.0.as_u16(),
            headers,
            body: w.2.clone(),
        }
    }
}

fn fresh_dir() -> TempDir {
    let root = PathBuf::from(".local-runs").join("issue-7707-keyless-header-trust");
    std::fs::create_dir_all(&root).ok();
    tempfile::tempdir_in(&root).expect("tempdir under .local-runs")
}

/// Keyless-daemon router: per-agent keys enrolled, NO shared transport key,
/// request authn marked NOT configured (the daemon bootstrap shape).
fn build_keyless(dir: &Path, mode: HttpIdentityMode) -> (axum::Router, NamedTempFile) {
    mark_request_authn_configured(false);
    let f = NamedTempFile::new_in(dir).expect("tempfile in .local-runs");
    let db_path = f.path().to_path_buf();
    let _ = ai_memory::db::open(&db_path).expect("db::open");
    let conn = ai_memory::db::open(&db_path).expect("reopen for AppState");
    let db: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("open SqliteStore"));

    let mut map = HashMap::new();
    map.insert(api_key_sha256_hex(ADMIN_KEY), ADMIN_ID.to_string());
    map.insert(api_key_sha256_hex(BOB_KEY), BOB_ID.to_string());
    let enrolled =
        Arc::new(ai_memory::handlers::identity_binding::EnrolledAgentKeys::from_map(map));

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
        admin_agent_ids: Arc::new(vec![ADMIN_ID.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: enrolled.clone(),
        http_identity_mode: mode,
    };
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: enrolled,
        identity_mode: mode,
        ..Default::default()
    };
    let router = ai_memory::build_router(api_key_state, app_state);
    (router, f)
}

/// Credential-less `POST /api/v1/gc` claiming `agent_id`: status, EVERY header,
/// body bytes.
async fn post_gc_claim(router: axum::Router, agent_id: &str) -> Wire {
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/gc")
        .header("x-agent-id", agent_id)
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, headers, bytes.to_vec())
}

fn assert_generic(label: &str, w: &Wire) {
    assert_eq!(w.0, StatusCode::FORBIDDEN, "{label}: status");
    assert_eq!(w.2.len(), 31, "{label}: body length");
    assert_eq!(
        String::from_utf8_lossy(&w.2),
        GENERIC_ADMIN_REFUSAL,
        "{label}: body is not the generic refusal"
    );
}

async fn run_keyless_child_assertions() {
    let trust = std::env::var(ENV_ADMIN_HEADER_TRUST).unwrap_or_default();
    let dir = fresh_dir();
    let mut reference: Option<Wire> = None;
    for mode in [
        HttpIdentityMode::Off,
        HttpIdentityMode::Advisory,
        HttpIdentityMode::Enforce,
    ] {
        let label = format!("keyless daemon, header-trust {trust}, {mode:?}");
        let (r1, _f1) = build_keyless(dir.path(), mode);
        let unknown = post_gc_claim(r1, UNKNOWN_ADMIN_CLAIM).await;
        let (r2, _f2) = build_keyless(dir.path(), mode);
        let admin = post_gc_claim(r2, ADMIN_ID).await;
        if mode == HttpIdentityMode::Enforce {
            // #9341 B-1 — under Enforce the authority chokepoint refuses every
            // unproven named principal before `require_admin`, identically for
            // unknown and allowlisted admin ids regardless of header-trust.
            assert_eq!(
                unknown.0,
                StatusCode::FORBIDDEN,
                "{label}, unknown id: status"
            );
            assert!(
                String::from_utf8_lossy(&unknown.2)
                    .contains(ai_memory::handlers::authority::ATTESTED_IDENTITY_REQUIRED),
                "{label}, unknown id: expected attested_identity_required"
            );
            assert_eq!(admin.0, unknown.0, "{label}: status differs");
            assert_eq!(admin.1, unknown.1, "{label}: header map differs");
            assert_eq!(admin.2, unknown.2, "{label}: body bytes differ");
        } else {
            assert_generic(&format!("{label}, unknown id"), &unknown);
            assert_generic(&format!("{label}, allowlisted admin"), &admin);
            assert_eq!(admin.0, unknown.0, "{label}: status differs");
            assert_eq!(admin.1, unknown.1, "{label}: header map differs");
            assert_eq!(admin.2, unknown.2, "{label}: body bytes differ");
            match &reference {
                None => reference = Some(unknown),
                Some(r) => {
                    assert_eq!(r.0, unknown.0, "{label}: status differs across modes");
                    assert_eq!(r.1, unknown.1, "{label}: headers differ across modes");
                    assert_eq!(r.2, unknown.2, "{label}: body differs across modes");
                }
            }
        }
    }
    let snap = WireSnapshot::from_wire(reference.as_ref().expect("reference wire"));
    let encoded = serde_json::to_string(&snap).expect("serialize wire snapshot");
    println!("\n{WIRE_LINE_PREFIX}{encoded}");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "re-runs this test binary as a child process (child env isolation: #10183)"
)]
fn keyless_daemon_header_trust_on_and_off_refuse_identically_7707() {
    if std::env::var(CHILD_ROLE_ENV).as_deref() == Ok("1") {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current-thread tokio runtime");
        rt.block_on(run_keyless_child_assertions());
        return;
    }

    let exe = std::env::current_exe().expect("current_exe");
    let mut snapshots: Vec<WireSnapshot> = Vec::new();
    for trust in ["1", "0"] {
        let out = std::process::Command::new(&exe)
            .args([
                "--exact",
                "admin_trust_keyless_header_trust_7707::keyless_daemon_header_trust_on_and_off_refuse_identically_7707",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ROLE_ENV, "1")
            .env(ENV_ADMIN_HEADER_TRUST, trust)
            .output()
            .expect("spawn isolated child for ENV_ADMIN_HEADER_TRUST");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() && stdout.contains("1 passed") && !stdout.contains("0 passed"),
            "child failed for {ENV_ADMIN_HEADER_TRUST}={trust}:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let line = stdout
            .lines()
            .find_map(|l| l.split_once(WIRE_LINE_PREFIX).map(|(_, rest)| rest))
            .unwrap_or_else(|| {
                panic!("missing {WIRE_LINE_PREFIX} line for trust={trust}:\nstdout:\n{stdout}")
            });
        let snap: WireSnapshot = serde_json::from_str(line).expect("parse wire snapshot");
        snapshots.push(snap);
    }
    let [on_snap, off_snap] = snapshots.as_slice() else {
        panic!("expected two wire snapshots (trust=1 and trust=0)");
    };
    assert_eq!(
        on_snap, off_snap,
        "wire refusal (status, headers, body) must be byte-identical across header-trust 1 and 0"
    );
}
