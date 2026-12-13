// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8588 — A failed `agent_api_keys` boot load must NEVER fall open to
//! `AI_MEMORY_ADMIN_HEADER_TRUST=1` bootstrap on the four credential routes
//! (pubkey bind, bind challenge, api-key mint, api-key revoke). Once a
//! subsequent `refresh_agent_keys` succeeds, the registry transitions cleanly
//! to `Loaded`.

#![allow(
    clippy::missing_panics_doc,
    clippy::too_many_lines,
    clippy::doc_markdown
)]

use std::path::PathBuf;
use std::sync::Arc;

use ai_memory::config::{AdminConfig, AppConfig, HttpIdentityMode};
use ai_memory::daemon_runtime::{ServeArgs, bootstrap_serve};
use ai_memory::handlers::ApiKeyState;
use ai_memory::handlers::identity_binding::refresh_agent_keys;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt as _;

const SHARED_KEY: &str = "8588-shared-transport-key";
const ADMIN: &str = "ai:ops-admin-8588";
const TARGET: &str = "ai:victim-8588";
const UNREADABLE_REASON: &str = "header_trust_refused_registry_unreadable";

async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
        std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));
    LOCK.lock().await
}

struct EnvReset {
    entries: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

impl EnvReset {
    fn apply(pairs: &[(&'static str, Option<&str>)]) -> Self {
        let mut entries = Vec::with_capacity(pairs.len());
        for &(k, v) in pairs {
            entries.push((k, std::env::var_os(k)));
            // SAFETY: caller holds `serial()` for the entire test body.
            unsafe {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
        Self { entries }
    }
}

impl Drop for EnvReset {
    fn drop(&mut self) {
        // SAFETY: dropped while caller still holds `serial()`.
        unsafe {
            for (k, prev) in self.entries.drain(..).rev() {
                match prev {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }
}

fn scratch(tag: &str) -> TempDir {
    let root = PathBuf::from(".local-runs").join("boot-load-failed-8588");
    std::fs::create_dir_all(&root).ok();
    tempfile::Builder::new()
        .prefix(tag)
        .tempdir_in(&root)
        .expect("tempdir under .local-runs")
}

fn req(method: &str, uri: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header(ai_memory::HEADER_API_KEY, SHARED_KEY)
        .header(ai_memory::HEADER_AGENT_ID, ADMIN)
        .body(Body::from(serde_json::to_vec(body).expect("serialise")))
        .expect("request")
}

async fn call(router: &axum::Router, request: Request<Body>) -> (StatusCode, Value) {
    let resp = router.clone().oneshot(request).await.expect("route");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn forensic_text(dir: &TempDir) -> String {
    ai_memory::governance::audit::shutdown();
    let mut text = String::new();
    for entry in std::fs::read_dir(dir.path()).expect("read audit dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some("jsonl") {
            text.push_str(&std::fs::read_to_string(&path).expect("read forensic file"));
        }
    }
    text
}

async fn assert_all_four_routes_forbidden(router: &axum::Router) {
    let pk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let (s, b) = call(
        router,
        req(
            "POST",
            &format!("/api/v1/agents/{TARGET}/api-key"),
            &json!({}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "mint must refuse: {b}");

    let (s, b) = call(
        router,
        req(
            "POST",
            &format!("/api/v1/agents/{ADMIN}/api-key/revoke"),
            &json!({}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "revoke must refuse: {b}");

    let (s, b) = call(
        router,
        req(
            "POST",
            &format!("/api/v1/agents/{TARGET}/pubkey/challenge"),
            &json!({ "pubkey_b64": pk }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "challenge must refuse: {b}");

    let (s, b) = call(
        router,
        req(
            "PUT",
            &format!("/api/v1/agents/{TARGET}/pubkey"),
            &json!({ "pubkey_b64": pk, "nonce": "AAAAAAAAAAAAAAAAAAAAAA", "proof_b64": "AAAA" }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "bind must refuse: {b}");
}

/// #8588 RED-FIRST: When `list_agent_api_keys` fails during `bootstrap_serve`
/// (simulated by dropping `agent_api_keys` before boot, then restoring the
/// empty table to represent a transient boot-load outage with
/// `AI_MEMORY_AGENT_KEY_REFRESH_SECS=0`), `AI_MEMORY_ADMIN_HEADER_TRUST=1`
/// MUST STILL REFUSE all four credential routes fail-closed until an
/// authoritative refresh succeeds. After a successful refresh against an empty
/// store, genuine empty bootstrap semantics resume.
#[tokio::test]
async fn failed_boot_load_refuses_header_trust_until_refresh_succeeds_8588() {
    let _g = serial().await;
    let dir = scratch("boot-fail");
    let db_path = dir.path().join("m.db");
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).expect("mkdir keys");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 keys");
    }

    // Create DB, register agents, and plant a BLOB in `agent_api_keys.token_sha256`
    // so `db::open` succeeds while `list_agent_api_keys` fails decoding the row
    // at boot (simulating a transient boot-load error).
    {
        let conn = ai_memory::db::open(&db_path).expect("open fresh db");
        ai_memory::db::register_agent(&conn, ADMIN, "human", &[]).expect("register admin");
        ai_memory::db::register_agent(&conn, TARGET, "ai:test", &[]).expect("register target");
        conn.execute(
            "INSERT INTO agent_api_keys (token_sha256, agent_id, bound_at) \
             VALUES (X'00', ?1, '2026-01-01T00:00:00Z')",
            rusqlite::params![ADMIN],
        )
        .expect("insert corrupt row to fault boot list_agent_api_keys");
        assert!(
            ai_memory::db::list_agent_api_keys(&conn).is_err(),
            "precondition: list_agent_api_keys must fail on BLOB token_sha256"
        );
    }

    let _env = EnvReset::apply(&[
        ("AI_MEMORY_KEY_DIR", Some(key_dir.to_str().expect("utf8"))),
        (
            ai_memory::handlers::admin_role::ENV_ADMIN_HEADER_TRUST,
            Some("1"),
        ),
        (
            ai_memory::handlers::identity_binding::ENV_AGENT_KEY_REFRESH_SECS,
            Some("0"),
        ),
        ("AI_MEMORY_EMBED_OFFLINE", Some("1")),
        ("AI_MEMORY_INFERENCE_EGRESS", Some("deny")),
    ]);

    let cfg = AppConfig {
        tier: Some("keyword".to_string()),
        api_key: Some(SHARED_KEY.to_string()),
        admin: Some(AdminConfig {
            agent_ids: vec![ADMIN.to_string()],
        }),
        ..AppConfig::default()
    };

    let args = ServeArgs {
        host: "127.0.0.1".to_string(),
        port: 0,
        tls_cert: None,
        tls_key: None,
        mtls_allowlist: None,
        shutdown_grace_secs: 1,
        quorum_writes: 0,
        quorum_peers: Vec::new(),
        quorum_timeout_ms: 2000,
        quorum_client_cert: None,
        quorum_client_key: None,
        quorum_ca_cert: None,
        catchup_interval_secs: 0,
        federation_identity: None,
        #[cfg(feature = "sal")]
        store_url: None,
        check: false,
    };

    let bs = bootstrap_serve(&db_path, &args, &cfg).await.expect(
        "bootstrap_serve degrades rather than crashing on transient agent_api_keys read error",
    );

    // Clear the corrupt row so `agent_api_keys` is readable and empty now:
    // simulates a transient boot error clearing BEFORE any refresh has run.
    // Pre-fix, `EnrolledAgentKeys` looked identical to `Loaded(empty)`, so
    // `require_key_bound_admin` fell open to header-trust bootstrap!
    {
        let lock = bs.app_state.db.lock().await;
        lock.0
            .execute_batch("DELETE FROM agent_api_keys;")
            .expect("clear corrupt row after failed boot load");
    }

    let audit_dir = scratch("audit-8588");
    ai_memory::governance::audit::init(audit_dir.path(), None).expect("forensic init");

    let api_key_state = ApiKeyState {
        key: Some(SHARED_KEY.to_string()),
        mtls_enforced: false,
        enrolled_agent_keys: Arc::clone(&bs.app_state.enrolled_agent_keys),
        identity_mode: HttpIdentityMode::Advisory,
        ..Default::default()
    };
    let router = ai_memory::build_router(api_key_state, bs.app_state.clone());

    // While in `LoadFailed`, all 4 credential routes MUST refuse fail-closed.
    assert_all_four_routes_forbidden(&router).await;
    let audit = forensic_text(&audit_dir);
    assert!(
        audit.contains(UNREADABLE_REASON),
        "expected {UNREADABLE_REASON} in audit log, got:\n{audit}"
    );

    // Once a subsequent refresh succeeds against the empty store, the registry
    // transitions cleanly to `Loaded`, and genuine empty bootstrap semantics work.
    let refresh_outcome = refresh_agent_keys(&bs.app_state.enrolled_agent_keys, || async {
        Ok::<Vec<(String, String)>, &'static str>(Vec::new())
    })
    .await;
    assert!(
        matches!(
            refresh_outcome,
            ai_memory::handlers::identity_binding::AgentKeyRefresh::Installed(0)
        ),
        "transition from LoadFailed -> Loaded(empty) must install; got {refresh_outcome:?}"
    );

    let (status, body) = call(
        &router,
        req(
            "POST",
            &format!("/api/v1/agents/{ADMIN}/api-key"),
            &json!({}),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "after refresh transitions to Loaded(empty), bootstrap mint must succeed: {body}"
    );

    for handle in bs.task_handles {
        handle.abort();
    }
}
