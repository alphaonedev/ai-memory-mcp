// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Catch-up poller (`catchup_once`, `spawn_catchup_loop`, SAL path) tests.
//! Relocated from `ai_memory::federation::tests::catchup` (#10749 Phase 3C A13).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::Json as AxumJson;
use axum::http::StatusCode;
use tokio::sync::Mutex;

use ai_memory::federation::receive::{catchup_pass_for_tests as catchup_once, spawn_catchup_loop};
use ai_memory::federation::{FederationConfig, PeerEndpoint};
use ai_memory::models::Memory;
use ai_memory::replication::QuorumPolicy;

// -----------------------------------------------------------------
// W9 (v0.6.3) — catchup_once + spawn_catchup_loop coverage.
//
// Lines 1406-1525 of `federation.rs` were uncovered through W3 because
// they require a mock peer that serves `/api/v1/sync/since`, plus a
// real `Db` to track the sync_state vector clock between ticks. We
// reuse the existing in-process axum mock-peer pattern (see
// `spawn_mock_peer` above) and a `:memory:` rusqlite handle.
// -----------------------------------------------------------------

/// Behaviours the `/api/v1/sync/since` mock peer can take. Each variant
/// is a single canned response shape — we don't need long-running
/// stateful peers for catchup coverage because `catchup_once` is a
/// one-shot function.
#[derive(Clone)]
enum SinceMockBehaviour {
    /// Return a 200 with `{ "memories": <list> }` on every call.
    ReturnMemories(Vec<Memory>),
    /// Return a 500 server error.
    Error500,
    /// Sleep `delay` then return memories (used for client-timeout test).
    Hang(Duration),
    /// Return 200 but with a non-JSON body so `resp.json()` fails.
    MalformedBody,
}

#[derive(Clone)]
struct SinceMockState {
    behaviour: SinceMockBehaviour,
    hits: Arc<AtomicUsize>,
    last_since: Arc<Mutex<Option<String>>>,
    last_peer: Arc<Mutex<Option<String>>>,
}

async fn since_handler(
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
    axum::extract::State(state): axum::extract::State<SinceMockState>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    state.hits.fetch_add(1, Ordering::Relaxed);
    {
        let mut s = state.last_since.lock().await;
        *s = q.get("since").cloned();
    }
    {
        let mut p = state.last_peer.lock().await;
        *p = q.get("peer").cloned();
    }
    match &state.behaviour {
        SinceMockBehaviour::ReturnMemories(mems) => {
            let body = serde_json::json!({"memories": mems});
            (StatusCode::OK, AxumJson(body)).into_response()
        }
        SinceMockBehaviour::Error500 => (
            StatusCode::INTERNAL_SERVER_ERROR,
            AxumJson(serde_json::json!({"error":"oops"})),
        )
            .into_response(),
        SinceMockBehaviour::Hang(d) => {
            tokio::time::sleep(*d).await;
            (
                StatusCode::OK,
                AxumJson(serde_json::json!({"memories": []})),
            )
                .into_response()
        }
        SinceMockBehaviour::MalformedBody => {
            // 200 OK but the body is not JSON — `resp.json::<Value>()`
            // will return an Err on the parse step.
            (
                [(axum::http::header::CONTENT_TYPE, ai_memory::MIME_JSON)],
                "this is not json {{{",
            )
                .into_response()
        }
    }
}

/// Spawn a `/api/v1/sync/since` mock and return its base URL plus the
/// hit-counter and last-query-param tracker.
async fn spawn_since_peer(
    behaviour: SinceMockBehaviour,
) -> (
    String,
    Arc<AtomicUsize>,
    Arc<Mutex<Option<String>>>,
    Arc<Mutex<Option<String>>>,
) {
    let hits = Arc::new(AtomicUsize::new(0));
    let last_since = Arc::new(Mutex::new(None));
    let last_peer = Arc::new(Mutex::new(None));
    let state = SinceMockState {
        behaviour,
        hits: hits.clone(),
        last_since: last_since.clone(),
        last_peer: last_peer.clone(),
    };
    let app = Router::new()
        .route("/api/v1/sync/since", axum::routing::get(since_handler))
        .with_state(state);
    // #3705 — the mock speaks TLS (test PKI); plaintext peers are refused.
    let base = spawn_tls_mock(app).await;
    (base, hits, last_since, last_peer)
}

fn tls_test_pki_pem() -> &'static (String, String, String) {
    static PKI_PEM: std::sync::OnceLock<(String, String, String)> = std::sync::OnceLock::new();
    PKI_PEM.get_or_init(|| {
        let ca_key = rcgen::KeyPair::generate().expect("test CA key");
        let mut ca_params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("test CA params");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(
            rcgen::DnType::CommonName,
            "ai-memory in-process test CA (federation_catchup_tests)",
        );
        let ca_cert = ca_params.self_signed(&ca_key).expect("test CA certificate");
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = rcgen::KeyPair::generate().expect("test leaf key");
        let leaf_params = rcgen::CertificateParams::new(vec![
            "127.0.0.1".to_string(),
            "::1".to_string(),
            "localhost".to_string(),
        ])
        .expect("test leaf params");
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("test leaf certificate");
        (ca_cert.pem(), leaf_cert.pem(), leaf_key.serialize_pem())
    })
}

async fn spawn_tls_mock(app: Router) -> String {
    use std::io::Write as _;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (_ca_pem, leaf_pem, leaf_key_pem) = tls_test_pki_pem();
    #[cfg(unix)]
    let dir = {
        use std::os::unix::fs::PermissionsExt as _;
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
    };
    #[cfg(not(unix))]
    let dir = tempfile::tempdir();
    let dir = dir.expect("TMPDIR tempdir for test PKI");
    let leaf_path = dir.path().join("test-leaf.pem");
    let key_path = dir.path().join("test-leaf-key.pem");
    std::fs::write(&leaf_path, leaf_pem).expect("write test leaf");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut key_file = opts.open(&key_path).expect("create test leaf key");
    key_file
        .write_all(leaf_key_pem.as_bytes())
        .expect("write test leaf key");
    let config = ai_memory::tls::load_rustls_config(&leaf_path, &key_path)
        .await
        .expect("test leaf TLS config");
    drop(dir);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    listener.set_nonblocking(true).expect("non-blocking");
    let addr = listener.local_addr().expect("local addr");
    let acceptor = ai_memory::tls::serve_rustls_acceptor(&config);
    tokio::spawn(async move {
        let _ = axum_server::from_tcp(listener)
            .expect("axum_server from_tcp")
            .acceptor(acceptor)
            .serve(app.into_make_service())
            .await;
    });
    format!("https://{addr}")
}

fn tls_test_client(timeout: Duration) -> reqwest::Client {
    let (ca_pem, _, _) = tls_test_pki_pem();
    let ca = reqwest::Certificate::from_pem(ca_pem.as_bytes()).expect("parse test CA");
    reqwest::Client::builder()
        .use_rustls_tls()
        .add_root_certificate(ca)
        .timeout(timeout)
        .build()
        .expect("TLS test client")
}

/// Build an in-memory `Db` matching `handlers::Db` shape. Catchup only
/// uses `lock().await.0` (the `Connection`), so the path / TTL / pragma
/// fields can be defaults.
fn build_test_db() -> ai_memory::handlers::Db {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).unwrap();
    let path = std::path::PathBuf::from(":memory:");
    Arc::new(Mutex::new((
        conn,
        path,
        ai_memory::config::ResolvedTtl::default(),
        true,
    )))
}

/// #3582: authorize the fixture namespace in an isolated child test process.
/// Command env applies only at child launch; no lib-test process env mutation
/// or blocking lock crosses an await (UNSAFE-01, CONCURRENCY-20).
fn with_scoped_catchup_env(
    name: &str,
    start_paused: bool,
    test: impl std::future::Future<Output = ()>,
) {
    const SCOPE: &str = r#"{"peer-0":{"allowed_namespaces":["catchup"],"allowed_sender_agent_ids":["peer-0","ai:peer-0","ai:alice@plan-c"]}}"#;
    let full_name = format!("federation_catchup_tests::{name}");
    let args: Vec<String> = std::env::args().collect();
    let isolated = args.iter().any(|arg| arg == "--exact")
        && args.iter().any(|arg| arg == &full_name)
        && args.iter().any(|arg| arg == "--test-threads=1")
        && std::env::var(ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV).as_deref()
            == Ok(SCOPE);
    if isolated {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(start_paused)
            .build()
            .expect("catchup test runtime")
            .block_on(test);
        return;
    }
    // Avoid inheriting another parallel test's temporary security posture.
    // Only the short scratch root and explicit fixture authorization cross
    // into the child; no operator config, keys or database are needed.
    let sandbox = crate::sandboxed_child::TestSandbox::new();
    let output = crate::sandboxed_child::spawn_test_child(
        &sandbox,
        &full_name,
        &[
            (
                ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV,
                SCOPE,
            ),
            (
                ai_memory::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
                "1",
            ),
            (
                ai_memory::federation::receive_auth::REQUIRE_WRITE_SIG_ENV,
                "0",
            ),
        ],
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success()
            && stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
        "{full_name}: isolated child must run exactly one passing test\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
}

/// Build a `FederationConfig` whose peer's `id` matches the segment we
/// pull from `sync_state` — `peer-0`. This mirrors the production
/// invariant: the catchup loop keys vector-clock entries by peer.id.
/// We intentionally use the W9-shape (id = "peer-0") here rather than
/// the W3-shape ("peer-0:<url>") because `catchup_once`'s url-trim path
/// depends on the trailing `/api/v1/sync/push` and the id stays opaque
/// either way — but the simpler shape is also closer to production.
fn build_catchup_cfg(peer_url: &str, timeout_ms: u64) -> FederationConfig {
    let client = tls_test_client(Duration::from_millis(timeout_ms));
    FederationConfig {
        policy: QuorumPolicy::new(
            2,
            1,
            Duration::from_millis(timeout_ms),
            Duration::from_secs(30),
        )
        .unwrap(),
        peers: vec![PeerEndpoint {
            id: "peer-0".to_string(),
            sync_push_url: format!("{peer_url}/api/v1/sync/push"),
            outbound_scope: ai_memory::federation::outbound_scope::PeerOutboundScope::all_explicit(
            ),
        }],
        client,
        sender_agent_id: "ai:catchup-test".to_string(),
        api_key: None,
        signing_key: None,
        dlq_sink: None,
    }
}

/// Memory factory dedicated to catchup tests — every memory gets a
/// unique title so `insert_if_newer`'s ON CONFLICT(title, namespace)
/// path doesn't collapse them into one row. Timestamp is a fixed
/// progression so the test asserts deterministic ordering.
fn catchup_memory(title: &str, updated_at: &str) -> Memory {
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: format!("cat-{title}"),
        tier: ai_memory::models::Tier::Mid,
        namespace: "catchup".to_string(),
        title: title.to_string(),
        content: format!("content for {title}"),
        tags: vec!["catchup".to_string()],
        priority: 5,
        confidence: 1.0,
        // `validate_memory` enforces a source-allowlist (user, claude,
        // hook, api, cli, import, consolidation, system, chaos, notify).
        // Use "system" so catchup_once's `validate_memory(&mem).is_err()`
        // skip-branch isn't tripped — that's what we're trying NOT to
        // exercise in the happy-path tests below.
        source: "system".to_string(),
        access_count: 0,
        created_at: updated_at.to_string(),
        updated_at: updated_at.to_string(),
        last_accessed_at: None,
        expires_at: None,
        // #910 — mark scope=collective so the test's post-catchup
        // `store.get(&CallerContext::for_agent("test"), ...)` round-
        // trip doesn't trip the SAL-level scope=private filter.
        // Real-world catchup uses `for_admin` and bypasses the
        // filter; the test fixtures need `scope=collective` to
        // round-trip via tenant-scoped reads.
        metadata: serde_json::json!({
            "agent_id": "ai:peer-0",
            "scope": "collective",
        }),
        reflection_depth: 0,
        memory_kind: ai_memory::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ai_memory::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: ai_memory::models::LifecycleState::Open,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

// ---- catchup_once: pulls `since`, advances state ----

#[test]
fn test_catchup_once_pulls_since_cursor_advances_state() {
    with_scoped_catchup_env(
        "test_catchup_once_pulls_since_cursor_advances_state",
        false,
        async {
            // First-time catchup with empty sync_state: we expect the request
            // to land WITHOUT a `since` query param, and after the call
            // sync_state should be advanced to the latest memory's timestamp.
            let mems = vec![
                catchup_memory("a", "2026-04-26T10:00:00Z"),
                catchup_memory("b", "2026-04-26T10:00:01Z"),
                catchup_memory("c", "2026-04-26T10:00:02Z"),
                catchup_memory("d", "2026-04-26T10:00:03Z"),
                catchup_memory("e", "2026-04-26T10:00:04Z"),
            ];
            let latest_ts = mems.last().unwrap().updated_at.clone();
            let (url, hits, last_since, last_peer) =
                spawn_since_peer(SinceMockBehaviour::ReturnMemories(mems.clone())).await;
            let cfg = build_catchup_cfg(&url, 2000);
            let db = build_test_db();

            catchup_once(&cfg, &db).await;

            assert_eq!(hits.load(Ordering::Relaxed), 1, "peer hit exactly once");
            // First-time call → no `since` query param.
            assert!(
                last_since.lock().await.is_none(),
                "first catchup must omit since"
            );
            // Local agent id is forwarded.
            assert_eq!(last_peer.lock().await.as_deref(), Some("ai:catchup-test"));
            // sync_state advanced to the latest memory's timestamp.
            let lock = db.lock().await;
            let clock = ai_memory::db::sync_state_load(&lock.0, "ai:catchup-test")
                .expect("load sync state");
            assert_eq!(
                clock.entries.get("peer-0").map(String::as_str),
                Some(latest_ts.as_str()),
                "sync state advanced to latest pulled memory's updated_at"
            );
            // All 5 memories landed.
            let count: i64 = lock
                .0
                .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 5, "all five memories inserted");
        },
    );
}

// ---- catchup_once: empty array no-op ----

#[test]
fn test_catchup_once_no_new_memories_no_op() {
    with_scoped_catchup_env("test_catchup_once_no_new_memories_no_op", false, async {
        let (url, hits, _, _) = spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![])).await;
        let cfg = build_catchup_cfg(&url, 2000);
        let db = build_test_db();

        catchup_once(&cfg, &db).await;

        assert_eq!(hits.load(Ordering::Relaxed), 1);
        let lock = db.lock().await;
        let clock = ai_memory::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
        assert!(
            !clock.entries.contains_key("peer-0"),
            "empty response must not advance sync_state"
        );
        let count: i64 = lock
            .0
            .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    });
}

// ---- catchup_once: 5xx error swallowed, state untouched ----

#[test]
fn test_catchup_once_peer_500_error_logged_no_panic() {
    with_scoped_catchup_env(
        "test_catchup_once_peer_500_error_logged_no_panic",
        false,
        async {
            let (url, hits, _, _) = spawn_since_peer(SinceMockBehaviour::Error500).await;
            let cfg = build_catchup_cfg(&url, 2000);
            let db = build_test_db();

            // Must NOT panic. The function logs at debug! and continues.
            catchup_once(&cfg, &db).await;

            assert_eq!(hits.load(Ordering::Relaxed), 1);
            let lock = db.lock().await;
            let clock = ai_memory::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
            assert!(
                !clock.entries.contains_key("peer-0"),
                "500 must not advance sync state"
            );
        },
    );
}

// ---- catchup_once: timeout swallowed ----

#[test]
fn test_catchup_once_peer_timeout_handled() {
    with_scoped_catchup_env("test_catchup_once_peer_timeout_handled", false, async {
        // Mock hangs for 2s, client timeout is 200ms → reqwest returns Err,
        // catchup logs at debug! and skips this peer.
        let (url, hits, _, _) =
            spawn_since_peer(SinceMockBehaviour::Hang(Duration::from_secs(2))).await;
        let cfg = build_catchup_cfg(&url, 200);
        let db = build_test_db();

        let start = Instant::now();
        catchup_once(&cfg, &db).await;
        let elapsed = start.elapsed();

        // Must return promptly after the client-timeout fires, not after
        // the full 2s mock-side hang.
        assert!(
            elapsed < Duration::from_millis(1500),
            "catchup_once should honour the client timeout, took {elapsed:?}"
        );
        assert_eq!(hits.load(Ordering::Relaxed), 1, "request was sent");
        let lock = db.lock().await;
        let clock = ai_memory::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
        assert!(!clock.entries.contains_key("peer-0"));
    });
}

// ---- catchup_once: malformed JSON body ----

#[test]
fn test_catchup_once_malformed_response_handled() {
    with_scoped_catchup_env(
        "test_catchup_once_malformed_response_handled",
        false,
        async {
            let (url, hits, _, _) = spawn_since_peer(SinceMockBehaviour::MalformedBody).await;
            let cfg = build_catchup_cfg(&url, 2000);
            let db = build_test_db();

            // No panic — the function `tracing::warn!`s and skips the peer.
            catchup_once(&cfg, &db).await;

            assert_eq!(hits.load(Ordering::Relaxed), 1);
            let lock = db.lock().await;
            let clock = ai_memory::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
            assert!(
                !clock.entries.contains_key("peer-0"),
                "malformed body must not advance sync state"
            );
        },
    );
}

// ---- catchup_once: only newer memories overwrite local ----

#[test]
fn test_catchup_once_inserts_only_newer_memories() {
    with_scoped_catchup_env(
        "test_catchup_once_inserts_only_newer_memories",
        false,
        async {
            // Pre-seed local DB with a memory titled "shared" at t=10:00:01.
            // Mock peer returns:
            //   - "shared" at t=10:00:00  (older — must NOT clobber local)
            //   - "fresh"  at t=10:00:02  (new title — must insert)
            let db = build_test_db();
            {
                let lock = db.lock().await;
                let local = catchup_memory("shared", "2026-04-26T10:00:01Z");
                // Insert via the test path — this is the "we already have it
                // locally at a newer timestamp" precondition.
                ai_memory::db::insert_if_newer(&lock.0, &local).unwrap();
                // Confirm pre-state.
                let cnt: i64 = lock
                    .0
                    .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(cnt, 1, "pre-seeded shared row");
            }

            let mut stale_shared = catchup_memory("shared", "2026-04-26T10:00:00Z");
            // Distinct content so the "did the older catchup body win?" assertion
            // is meaningful — base catchup_memory derives content from title.
            stale_shared.content = "stale-from-catchup-peer".to_string();
            stale_shared.id = "cat-shared-OLD".to_string();
            let stale_shared_content = stale_shared.content.clone();
            let new_fresh = catchup_memory("fresh", "2026-04-26T10:00:02Z");
            let (url, _, _, _) = spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![
                stale_shared,
                new_fresh,
            ]))
            .await;
            let cfg = build_catchup_cfg(&url, 2000);

            catchup_once(&cfg, &db).await;

            let lock = db.lock().await;
            // Both rows now exist.
            let cnt: i64 = lock
                .0
                .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                .unwrap();
            assert_eq!(cnt, 2, "fresh row inserted, shared kept");
            // The "shared" row's content must still be the locally-seeded
            // version (older catchup body did NOT win).
            let shared_content: String = lock
                .0
                .query_row(
                    "SELECT content FROM memories WHERE title = 'shared' AND namespace = 'catchup'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_ne!(
                shared_content, stale_shared_content,
                "older catchup memory must NOT overwrite newer local row"
            );
            // sync_state advanced to the LATEST timestamp seen, not to the
            // one we actually applied — function tracks `latest_ts` over the
            // whole batch.
            let clock = ai_memory::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
            assert_eq!(
                clock.entries.get("peer-0").map(String::as_str),
                Some("2026-04-26T10:00:02Z"),
            );
        },
    );
}

// ---- spawn_catchup_loop: runs at interval (paused-time) ----

#[test]
fn test_spawn_catchup_loop_runs_at_interval() {
    with_scoped_catchup_env("test_spawn_catchup_loop_runs_at_interval", true, async {
        // The loop sleeps 5s up-front then ticks every `interval`. With
        // paused time, advance past the initial sleep and one full tick
        // and assert the mock saw at least one hit.
        let (url, hits, _, _) = spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![])).await;
        let cfg = build_catchup_cfg(&url, 5000);
        let db = build_test_db();

        let handle = spawn_catchup_loop(cfg, db, Duration::from_secs(60));

        // Advance past the 5s startup delay + give the first catchup_once
        // a slice of real wall-clock to actually execute the network call.
        // Paused time still yields() between awaits; the network IO is
        // not virtualized — so we step in chunks separated by yields.
        for _ in 0..6 {
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
        }
        // Allow the spawned reqwest::send to actually complete on the
        // real runtime — a small real-time wait covers in-process axum
        // round-trip latency without paused-time interference.
        for _ in 0..50 {
            if hits.load(Ordering::Relaxed) >= 1 {
                break;
            }
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_millis(10)).await;
        }

        assert!(
            hits.load(Ordering::Relaxed) >= 1,
            "first catchup tick must hit the mock peer (got {})",
            hits.load(Ordering::Relaxed),
        );

        handle.abort();
    });
}

// ---- spawn_catchup_loop: aborts cleanly on handle drop ----

#[test]
fn test_spawn_catchup_loop_aborts_cleanly_on_handle_drop() {
    with_scoped_catchup_env(
        "test_spawn_catchup_loop_aborts_cleanly_on_handle_drop",
        false,
        async {
            // Drop the JoinHandle (via abort) and confirm the task ends quickly
            // — no lingering tasks, no panics from being killed mid-tick.
            let (url, _, _, _) = spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![])).await;
            let cfg = build_catchup_cfg(&url, 2000);
            let db = build_test_db();

            let handle = spawn_catchup_loop(
                cfg,
                db,
                Duration::from_secs(ai_memory::SECS_PER_HOUR as u64),
            );
            // Don't let it run a full 5s startup-sleep. Abort and confirm
            // the join future resolves promptly with a Cancelled error.
            handle.abort();
            let result = tokio::time::timeout(Duration::from_millis(500), handle).await;
            let join = result.expect("aborted handle must resolve within 500ms");
            assert!(
                join.is_err() && join.unwrap_err().is_cancelled(),
                "handle.abort() must surface as is_cancelled() == true"
            );
        },
    );
}

/// W12-G #12: `catchup_once` against a peer with an unusual base URL
/// (no `/api/v1/sync/push` suffix) — `trim_end_matches` no-ops, so
/// the constructed `since` URL appends `/api/v1/sync/since` to the
/// raw base. Exercises the trim-noop branch at the start of
/// `catchup_once`.
#[test]
fn catchup_once_peer_url_without_push_suffix_still_builds_since() {
    with_scoped_catchup_env(
        "catchup_once_peer_url_without_push_suffix_still_builds_since",
        false,
        async {
            let (url, hits, _, last_peer) =
                spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![])).await;
            // Build a config whose peer.sync_push_url does NOT end in
            // `/api/v1/sync/push`. The trim_end_matches in catchup_once is
            // a no-op for this shape, so the base URL is the raw `url`.
            let client = tls_test_client(Duration::from_millis(2000));
            let cfg = FederationConfig {
                policy: QuorumPolicy::new(
                    2,
                    1,
                    Duration::from_millis(2000),
                    Duration::from_secs(30),
                )
                .unwrap(),
                peers: vec![PeerEndpoint {
                    id: "peer-0".to_string(),
                    // No /api/v1/sync/push suffix — verifies the trim is
                    // tolerant of unexpected shapes.
                    sync_push_url: url.clone(),
                    outbound_scope:
                        ai_memory::federation::outbound_scope::PeerOutboundScope::all_explicit(),
                }],
                client,
                sender_agent_id: "ai:no-suffix".to_string(),
                api_key: None,
                signing_key: None,
                dlq_sink: None,
            };
            let db = build_test_db();
            catchup_once(&cfg, &db).await;
            // The mock saw a hit at /api/v1/sync/since with the local agent id.
            assert_eq!(hits.load(Ordering::Relaxed), 1);
            assert_eq!(
                last_peer.lock().await.as_deref(),
                Some("ai:no-suffix"),
                "local agent id should be forwarded as ?peer="
            );
        },
    );
}

/// W12-G #13: `catchup_once` skips memories that fail
/// `validate_memory` (e.g. invalid `source` enum). The valid memory
/// IS applied; the invalid one is refused and recorded (#8789) and
/// `sync_state` passes it. Exercises the validate-fail refusal branch
/// which the F9 happy-path tests don't trigger.
#[test]
fn catchup_once_skips_invalid_memory_but_applies_valid_neighbour() {
    with_scoped_catchup_env(
        "catchup_once_skips_invalid_memory_but_applies_valid_neighbour",
        false,
        async {
            // valid memory uses source="system" (whitelisted by validate_memory).
            let valid = catchup_memory("ok-mem", "2026-04-26T10:00:00Z");
            // invalid memory has source not in the allowlist (validate fails).
            let mut bad = catchup_memory("bad-source", "2026-04-26T10:00:01Z");
            bad.source = "made-up-source-not-in-allowlist".to_string();
            let mems = vec![valid.clone(), bad];

            let (url, hits, _, _) =
                spawn_since_peer(SinceMockBehaviour::ReturnMemories(mems)).await;
            let cfg = build_catchup_cfg(&url, 2000);
            let db = build_test_db();
            catchup_once(&cfg, &db).await;

            assert_eq!(hits.load(Ordering::Relaxed), 1);
            let lock = db.lock().await;
            // Only the valid memory was inserted.
            let count: i64 = lock
                .0
                .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 1, "only the valid memory should land");
            let title: String = lock
                .0
                .query_row(
                    "SELECT title FROM memories WHERE namespace='catchup' LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(title, "ok-mem");
            // #8789: the invalid 10:00:01 row is refused AND recorded
            // (WARN + `federation_pull_rows_refused_total{reason=
            // "invalid_memory"}`), so the cursor may pass it: a page
            // that is not full settles at its newest settled row.
            let clock = ai_memory::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
            assert_eq!(
                clock.entries.get("peer-0").map(String::as_str),
                Some("2026-04-26T10:00:01Z"),
                "sync_state passes a refused-and-recorded row (#8789)"
            );
        },
    );
}

/// L11 (v0.7.0.1) — federation-replicate-then-read `agent_id` preservation.
///
/// Scenario (NHI-D-fed-agentid-mutation):
///   1. openclaw-1 writes memory M with `metadata.agent_id="ai:alice@plan-c"`.
///   2. openclaw-2's catchup loop fetches M via `GET /api/v1/sync/since`.
///   3. openclaw-2 inserts M locally via `db::insert_if_newer`.
///   4. Read-back on openclaw-2 must surface the SAME `agent_id` —
///      "ai:alice@plan-c" — not openclaw-2's daemon identity, not the
///      receiver-side anonymous fallback.
///
/// The contract is documented in `docs/reference/ARCHITECTURE_REFERENCE.md` §Agent Identity (NHI):
/// > Once a memory is stored, `metadata.agent_id` is preserved across
/// > update, dedup (UPSERT), MCP `memory_update`, HTTP `PUT /memories/{id}`,
/// > import, sync, and consolidate.
///
/// Pre-fix, the regression manifested when the same memory was also
/// pushed through `POST /api/v1/memories` (the `create_memory` handler)
/// — the HTTP resolver ignored `metadata.agent_id` and clobbered it with
/// the per-request anonymous fallback. This test pins the catchup path
/// directly so future refactors of `insert_if_newer` can't silently
/// regress the federation contract.
#[test]
fn l11_catchup_preserves_original_agent_id_through_replication() {
    with_scoped_catchup_env(
        "l11_catchup_preserves_original_agent_id_through_replication",
        false,
        async {
            // Build a peer-side memory carrying alice's claim.
            let mut alice_mem = catchup_memory("alice-note", "2026-05-10T10:00:00Z");
            alice_mem.metadata = serde_json::json!({
                "agent_id": "ai:alice@plan-c",
                "shared": "alice wrote this"
            });

            let (url, hits, _, _) =
                spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![alice_mem.clone()])).await;
            let cfg = build_catchup_cfg(&url, 2000);
            let db = build_test_db();

            catchup_once(&cfg, &db).await;

            assert_eq!(hits.load(Ordering::Relaxed), 1, "catchup should hit once");

            // Read back the replicated row and assert agent_id is intact.
            let lock = db.lock().await;
            let count: i64 = lock
                .0
                .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 1, "alice's row must land on the receiver");

            let (raw_metadata,): (String,) = lock
                .0
                .query_row(
                    "SELECT metadata FROM memories WHERE title='alice-note'",
                    [],
                    |r| Ok((r.get(0)?,)),
                )
                .unwrap();
            let stored: serde_json::Value = serde_json::from_str(&raw_metadata).unwrap();
            assert_eq!(
                stored.get("agent_id").and_then(serde_json::Value::as_str),
                Some("ai:alice@plan-c"),
                "agent_id must survive federation replication verbatim — \
             observed rewrite to receiver identity is the L11 NHI-D \
             regression"
            );
            // Non-agent_id metadata fields must also round-trip.
            assert_eq!(
                stored.get("shared").and_then(serde_json::Value::as_str),
                Some("alice wrote this"),
                "sibling metadata fields must round-trip alongside agent_id"
            );
        },
    );
}

/// W12-G #15a: `catchup_once` against a peer whose 200 body lacks
/// a `memories` key — `body.get("memories")` returns None and the
/// loop `continue`s without applying anything or advancing
/// `sync_state`. Hits the `None => continue` arm at line ~1478
/// (the existing F9 tests always include the `memories` array).
#[test]
fn catchup_once_body_without_memories_key_is_skipped() {
    with_scoped_catchup_env(
        "catchup_once_body_without_memories_key_is_skipped",
        false,
        async {
            // Hand-rolled handler returning `{"applied": 0}` (no memories key).
            let app = Router::new().route(
                "/api/v1/sync/since",
                axum::routing::get(|| async {
                    (
                        StatusCode::OK,
                        AxumJson(serde_json::json!({"applied":0,"note":"empty cluster"})),
                    )
                }),
            );
            // #3705 — the mock speaks TLS (test PKI); plaintext peers are refused.
            let base = spawn_tls_mock(app).await;
            let url = base;
            let cfg = build_catchup_cfg(&url, 2000);
            let db = build_test_db();
            catchup_once(&cfg, &db).await;
            let lock = db.lock().await;
            let count: i64 = lock
                .0
                .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 0, "no memories key → no inserts");
            let clock = ai_memory::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
            assert!(
                !clock.entries.contains_key("peer-0"),
                "no memories key → sync_state untouched"
            );
        },
    );
}

/// W12-G #15b: `catchup_once` against a peer that returns a 200 with
/// a `memories` array containing an unparseable element. The
/// individual element is skipped (`serde_json::from_value` Err) and
/// the rest of the batch is applied. Hits lines 1492-1494.
#[test]
fn catchup_once_unparseable_individual_memory_is_skipped() {
    with_scoped_catchup_env(
        "catchup_once_unparseable_individual_memory_is_skipped",
        false,
        async {
            // `memories[0]` is a valid Memory, `memories[1]` is a JSON object
            // with the wrong shape (missing required fields).
            let valid_mem =
                serde_json::to_value(catchup_memory("ok", "2026-04-26T10:00:00Z")).unwrap();
            let bad_mem = serde_json::json!({"id":"oops","not_a_memory_field": true});
            let app = Router::new().route(
                "/api/v1/sync/since",
                axum::routing::get(move || {
                    let valid = valid_mem.clone();
                    let bad = bad_mem.clone();
                    async move {
                        (
                            StatusCode::OK,
                            AxumJson(serde_json::json!({"memories": [valid, bad]})),
                        )
                    }
                }),
            );
            // #3705 — the mock speaks TLS (test PKI); plaintext peers are refused.
            let base = spawn_tls_mock(app).await;
            let url = base;
            let cfg = build_catchup_cfg(&url, 2000);
            let db = build_test_db();
            catchup_once(&cfg, &db).await;
            let lock = db.lock().await;
            // Only the parseable memory landed.
            let count: i64 = lock
                .0
                .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 1, "only parseable memory inserted");
        },
    );
}

// ---------------------------------------------------------------------
// L0.7-4 Tier C — catchup_once_with_store SAL path coverage
// ---------------------------------------------------------------------
//
// The non-SAL path through catchup_once is covered extensively above;
// the SAL store branch (lines 184-218 of receive.rs) is uncovered.
// These tests exercise the `Some(store)` path through a SqliteStore
// handle so the store.apply_remote_memory() dispatch + sync_state
// observe at end of batch are both hit.

#[cfg(feature = "sal")]
#[test]
fn catchup_once_with_store_applies_via_sal_handle() {
    with_scoped_catchup_env(
        "catchup_once_with_store_applies_via_sal_handle",
        false,
        async {
            use ai_memory::store::MemoryStore;

            let mem = catchup_memory("sal-applied", "2026-04-26T10:00:00Z");
            let (url, hits, _, _) =
                spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![mem.clone()])).await;
            let cfg = build_catchup_cfg(&url, 2000);
            let db = build_test_db();
            // Build a SqliteStore on the same DB path the federation Db
            // owns. Since build_test_db returns an in-memory db that is
            // distinct from any SqliteStore-opened DB, we use a tempdir
            // for the SAL store and a separate in-memory db for the
            // Federation Db. The catchup path writes via the store; the
            // vector-clock advancement happens on the Federation Db.
            let dir = tempfile::tempdir().expect("tempdir");
            let store_path = dir.path().join("store.db");
            let store: Arc<dyn MemoryStore> = Arc::new(
                ai_memory::store::sqlite::SqliteStore::open(&store_path).expect("open SqliteStore"),
            );
            ai_memory::federation::receive::catchup_pass_with_store_for_tests(&cfg, &db, &store)
                .await;

            assert_eq!(hits.load(Ordering::Relaxed), 1, "peer must be hit once");
            // The mem must have been applied via the SAL store handle —
            // read it back through the store's get() method.
            let ctx = ai_memory::store::CallerContext::for_agent("test");
            let got = store
                .get(&ctx, &mem.id)
                .await
                .expect("SAL store should have the catchup memory");
            assert_eq!(got.title, "sal-applied");

            // sync_state should have advanced to the memory's timestamp on
            // the Federation Db (sync_state is always tracked via the
            // local rusqlite handle even on SAL builds).
            let lock = db.lock().await;
            let clock = ai_memory::db::sync_state_load(&lock.0, "ai:catchup-test").unwrap();
            assert_eq!(
                clock.entries.get("peer-0").map(String::as_str),
                Some("2026-04-26T10:00:00Z"),
            );
        },
    );
}

/// `catchup_once_with_store` with `None` store falls back to the
/// legacy rusqlite `insert_if_newer` path. Pin parity so the
/// `else` branch (line 219-247 of receive.rs) is exercised by
/// the SAL build.
#[cfg(feature = "sal")]
#[test]
fn catchup_once_with_store_none_uses_legacy_rusqlite() {
    with_scoped_catchup_env(
        "catchup_once_with_store_none_uses_legacy_rusqlite",
        false,
        async {
            let mem = catchup_memory("legacy-applied", "2026-04-26T10:00:00Z");
            let (url, hits, _, _) =
                spawn_since_peer(SinceMockBehaviour::ReturnMemories(vec![mem])).await;
            let cfg = build_catchup_cfg(&url, 2000);
            let db = build_test_db();
            catchup_once(&cfg, &db).await;
            assert_eq!(hits.load(Ordering::Relaxed), 1);
            let lock = db.lock().await;
            let count: i64 = lock
                .0
                .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 1, "legacy path must insert the row locally");
        },
    );
}

/// SAL store path with an invalid memory in the batch — the
/// `validate_memory` skip-branch must trigger and the valid
/// neighbour must still apply via the store handle.
#[cfg(feature = "sal")]
#[test]
fn catchup_once_with_store_skips_invalid_memory_via_sal_path() {
    with_scoped_catchup_env(
        "catchup_once_with_store_skips_invalid_memory_via_sal_path",
        false,
        async {
            let valid = catchup_memory("sal-valid", "2026-04-26T10:00:00Z");
            let mut bad = catchup_memory("sal-bad", "2026-04-26T10:00:01Z");
            bad.source = "not-in-allowlist".to_string();
            let mems = vec![valid.clone(), bad];

            let (url, _, _, _) = spawn_since_peer(SinceMockBehaviour::ReturnMemories(mems)).await;
            let cfg = build_catchup_cfg(&url, 2000);
            let db = build_test_db();
            let dir = tempfile::tempdir().expect("tempdir");
            let store: Arc<dyn ai_memory::store::MemoryStore> = Arc::new(
                ai_memory::store::sqlite::SqliteStore::open(dir.path().join("store.db"))
                    .expect("open SqliteStore"),
            );
            ai_memory::federation::receive::catchup_pass_with_store_for_tests(&cfg, &db, &store)
                .await;
            // Only the valid memory should be in the SAL store.
            let ctx = ai_memory::store::CallerContext::for_agent("test");
            assert!(
                store.get(&ctx, &valid.id).await.is_ok(),
                "valid memory must land via SAL store"
            );
        },
    );
}
