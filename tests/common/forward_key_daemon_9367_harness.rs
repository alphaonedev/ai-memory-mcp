// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9367 V-4 shared backend-agnostic daemon harness for the relocated
//! `forward_key_daemon_9367` SQLite and PostgreSQL integration suites (#10749).
//!
//! Deliberately backend-agnostic and free of PostgreSQL symbols so SQLite
//! binaries (`it_sqlite_mcp`) can include this module without tripping
//! `partition_test_binaries.py`.

#![allow(dead_code)]

use ai_memory::identity::test_agent_id::AgentIdOverride;
use ai_memory::mcp::test_forward_9367::{
    forward_action_transition_to_http, forward_signal_send_to_http, forward_store_to_http,
};
use serde_json::{Value, json};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

/// The env var the forwarder reads.
pub const KEY_FILE_ENV: &str = "AI_MEMORY_AGENT_API_KEY_FILE";
/// The explicit process identity every cell runs as.
pub const AGENT: &str = "ai:alice";
/// The agent id the mismatching key is bound to.
pub const OTHER_AGENT: &str = "ai:bob";
/// How long a cell waits for its daemon to bind.
pub const DAEMON_BIND_WAIT: Duration = Duration::from_secs(60);
/// Marks the clean child a cell spawns for itself; never set in a parent.
pub const CHILD_ROLE_ENV: &str = "AI_MEMORY_TEST_FORWARD_KEY_DAEMON_CHILD_9367";
/// The key file name inside a cell's scratch dir.
pub const TOKEN_NAME: &str = "agent.token";
/// The permissive attestation posture the daemon cell starts its children in.
pub const ATTESTATION_OFF: &str = "0";

#[cfg(feature = "sal")]
pub type SalStore = Arc<dyn ai_memory::store::MemoryStore>;
#[cfg(not(feature = "sal"))]
pub type SalStore = ();

/// A synthetic key: random hex, never a literal in the source.
pub fn synthetic_key() -> String {
    format!(
        "amk_{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Scratch dir under the clone (never /tmp).
pub fn scratch(cell: &str) -> std::path::PathBuf {
    let dir = ai_memory::workspace_paths::workspace_local_runs()
        .join("9367")
        .join(format!("{cell}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// In a keyed child: write `<key>\n` mode 0600 at the path its start
/// environment names in [`KEY_FILE_ENV`]; return that path.
pub fn child_key_file(key: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = std::path::PathBuf::from(
        std::env::var_os(KEY_FILE_ENV).expect("the parent names the key file"),
    );
    std::fs::write(&path, format!("{key}\n")).expect("write token file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    path
}

/// `true` in the child a cell spawned for itself.
pub fn is_child() -> bool {
    std::env::var_os(CHILD_ROLE_ENV).is_some()
}

pub fn run_in_sandboxed_child(
    sandbox: &crate::sandboxed_child::TestSandbox,
    exact_test: &str,
    env: &[(&str, &str)],
    extra_passthrough: &[&str],
) {
    let mut vars = vec![(CHILD_ROLE_ENV, "1")];
    vars.extend_from_slice(env);
    let out = crate::sandboxed_child::spawn_test_child_with_passthrough(
        sandbox,
        exact_test,
        &vars,
        extra_passthrough,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "{exact_test} child failed:\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
    assert!(
        stdout.contains("1 passed") && !stdout.contains("0 passed"),
        "{exact_test} child ran no test:\n{stdout}"
    );
}

pub fn run_in_child(exact_test: &str, env: &[(&str, &str)], extra_passthrough: &[&str]) {
    run_in_sandboxed_child(
        &crate::sandboxed_child::TestSandbox::new(),
        exact_test,
        env,
        extra_passthrough,
    );
}

pub fn run_keyed_child(
    exact_test: &str,
    cell: &str,
    extra: &[(&str, &str)],
    extra_passthrough: &[&str],
) {
    let sandbox = crate::sandboxed_child::TestSandbox::new();
    let dir = sandbox.work().join(cell);
    std::fs::create_dir_all(&dir).expect("sandbox cell dir");
    let path = dir.join(TOKEN_NAME);
    let path = path.to_str().expect("utf-8 scratch path");
    let mut env = vec![(KEY_FILE_ENV, path)];
    env.extend_from_slice(extra);
    run_in_sandboxed_child(&sandbox, exact_test, &env, extra_passthrough);
}

pub fn daemon_children(exact_test: &str, extra: &[(&str, &str)], extra_passthrough: &[&str]) {
    let mut env = vec![(
        ai_memory::identity::attest::ENV_REQUIRE_AGENT_ATTESTATION,
        ATTESTATION_OFF,
    )];
    env.extend_from_slice(extra);
    run_in_child(exact_test, &env, extra_passthrough);
    run_keyed_child(exact_test, "daemon", &env, extra_passthrough);
}

/// The daemon's auth layer: no key at all, or a shared transport key plus
/// one per-agent key bound to `bound_to` in `enforce` mode.
pub fn auth(binding: Option<(&str, &str)>) -> ai_memory::handlers::ApiKeyState {
    let Some((key, bound_to)) = binding else {
        return ai_memory::handlers::ApiKeyState::default();
    };
    let map = std::collections::HashMap::from([(
        ai_memory::handlers::identity_binding::api_key_sha256_hex(key),
        bound_to.to_string(),
    )]);
    ai_memory::handlers::ApiKeyState {
        key: Some(synthetic_key()),
        mtls_enforced: false,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::from_map(map),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
        ..Default::default()
    }
}

pub fn app_state(
    db: ai_memory::handlers::Db,
    backend: ai_memory::handlers::StorageBackend,
    store: SalStore,
) -> ai_memory::handlers::AppState {
    #[cfg(not(feature = "sal"))]
    let () = store;
    ai_memory::handlers::AppState {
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
        storage_backend: backend,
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

/// Serve the production router over loopback on its own runtime thread and
/// return its base URL. The thread lives until the child process exits.
pub fn spawn_daemon<F, Fut>(build_state: F, auth_state: ai_memory::handlers::ApiKeyState) -> String
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ai_memory::handlers::AppState>,
{
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("daemon runtime");
        rt.block_on(async move {
            let app = build_state().await;
            ai_memory::handlers::admin_role::mark_request_authn_configured(true);
            let router = ai_memory::build_router(auth_state, app);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let port = listener.local_addr().expect("addr").port();
            tx.send(format!("http://127.0.0.1:{port}"))
                .expect("send url");
            let _ = axum::serve(listener, router).await;
        });
    });
    rx.recv_timeout(DAEMON_BIND_WAIT).expect("daemon bound")
}

pub fn store_params(tag: &str) -> Value {
    json!({
        "title": format!("forward-key-9367-{tag}-{}", uuid::Uuid::new_v4().simple()),
        "content": "c",
        "namespace": "forward-key-9367",
    })
}

/// One keyed `POST` over a raw loopback socket: the status line and the body.
pub fn raw_post(base: &str, path: &str, key: &str, body: &Value) -> (String, String) {
    use std::io::{Read as _, Write as _};
    let addr = base.trim_start_matches("http://");
    let payload = body.to_string();
    let mut sock = std::net::TcpStream::connect(addr).expect("connect daemon");
    write!(
        sock,
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\n{}: {key}\r\n{}: {AGENT}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        ai_memory::HEADER_API_KEY,
        ai_memory::HEADER_AGENT_ID,
        payload.len()
    )
    .expect("write request");
    let mut reply = String::new();
    sock.read_to_string(&mut reply).expect("read reply");
    let (head, rest) = reply.split_once("\r\n\r\n").expect("header end");
    let status = head.lines().next().unwrap_or_default().to_string();
    (status, rest.to_string())
}

/// The V-4 cell body, shared by both backends.
pub fn daemon_cell<B: Clone>(
    fresh: &dyn Fn(&str) -> B,
    spawn_for: &dyn Fn(B, ai_memory::handlers::ApiKeyState) -> String,
    count_rows: &dyn Fn(&B) -> usize,
) {
    let _id = AgentIdOverride::set(AGENT);
    assert_eq!(
        std::env::var(ai_memory::identity::attest::ENV_REQUIRE_AGENT_ATTESTATION).as_deref(),
        Ok(ATTESTATION_OFF),
        "the child starts in the permissive posture"
    );

    if std::env::var_os(KEY_FILE_ENV).is_none() {
        // 1. Variable UNSET, daemon without an api key: today's forward.
        let backend = fresh("unset");
        let url = spawn_for(backend.clone(), auth(None));
        let before = count_rows(&backend);
        forward_store_to_http(&url, &store_params("unset"), Some("ai:test"))
            .unwrap_or_else(|e| panic!("unset variable must forward as today: {e}"));
        assert_eq!(
            count_rows(&backend),
            before + 1,
            "unset: the row is written"
        );
        return;
    }

    // 2. Key bound to the explicit agent id: accepted, row written.
    let key = synthetic_key();
    child_key_file(&key);
    let backend = fresh("bound");
    let url = spawn_for(backend.clone(), auth(Some((&key, AGENT))));
    let before = count_rows(&backend);
    forward_store_to_http(&url, &store_params("bound"), Some("ai:test"))
        .unwrap_or_else(|e| panic!("a key bound to {AGENT} must be accepted: {e}"));
    assert_eq!(
        count_rows(&backend),
        before + 1,
        "bound: the row is written"
    );

    // 3. Key bound to ANOTHER agent id: named error per site, zero rows.
    let backend = fresh("other");
    let url = spawn_for(backend.clone(), auth(Some((&key, OTHER_AGENT))));
    let before = count_rows(&backend);
    let sites = vec![
        (
            "store",
            forward_store_to_http(&url, &store_params("other"), Some("ai:test")),
        ),
        (
            "transition",
            forward_action_transition_to_http(
                &url,
                &json!({"id": "act-9367", "to": "claimed"}),
                Some("ai:test"),
            ),
        ),
        (
            "signal",
            forward_signal_send_to_http(
                &url,
                &json!({"namespace": "forward-key-9367", "subject": "s"}),
                Some("ai:test"),
            ),
        ),
    ];
    for (site, result) in sites {
        let err = result.expect_err(&format!("{site}: a key bound to another agent must error"));
        assert!(
            err.ends_with(&format!(
                "returned 403 Forbidden; the daemon refused the key in {KEY_FILE_ENV} for agent '{AGENT}'"
            )),
            "{site}: {err}"
        );
        assert!(!err.contains(&key), "{site}: key bytes in the error");
    }
    assert_eq!(
        count_rows(&backend),
        before,
        "a refused key writes zero rows"
    );
}
