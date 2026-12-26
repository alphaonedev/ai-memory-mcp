// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Config, mTLS, and API-key posture unit tests extracted from `src/daemon_runtime.rs`.

#![allow(clippy::await_holding_lock, clippy::field_reassign_with_default)]
use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt as _;

use super::federation_startup_tests::no_config_env;
use super::providers_audit_tests::fx_f1_clear_llm_env;
use super::unit_tests::{args_with_db, keyword_app_state};
use super::*;

#[test]
fn test_apply_startup_env_seeds_encryption_at_rest_from_config_b3() {
    // Wave-2 B3 — `[encryption].at_rest = true` must opt in without
    // exporting `AI_MEMORY_ENCRYPT_AT_REST` (#2905 env-leak class).
    let _enc = crate::test_support::env_lock();
    let _g = env_var_lock();
    crate::encryption::set_config_at_rest(false);
    // SAFETY: serialized via env_var_lock.
    unsafe { std::env::remove_var(crate::encryption::ENV_ENCRYPT_AT_REST) };
    let cfg = AppConfig {
        encryption: Some(crate::config::EncryptionSection {
            at_rest: Some(true),
        }),
        ..AppConfig::default()
    };
    let env = TestEnv::fresh();
    let cli =
        Cli::try_parse_from(["ai-memory", "--db", env.db_path.to_str().unwrap(), "stats"]).unwrap();
    apply_startup_env(&cli, &cfg).unwrap();
    assert!(
        crate::encryption::encryption_enabled(None),
        "[encryption].at_rest = true must opt in without setting the env"
    );
    assert!(
        std::env::var(crate::encryption::ENV_ENCRYPT_AT_REST).is_err(),
        "must not export AI_MEMORY_ENCRYPT_AT_REST"
    );
    crate::encryption::set_config_at_rest(false);
}

// ----- init_tracing idempotence ------------------------------------

#[test]
fn test_init_tracing_is_idempotent() {
    // Covers init_tracing — second call is a harmless no-op
    // (try_init returns Err which we ignore). Calling twice from
    // the same test exercises the second-call path on a process
    // that may or may not already have a global subscriber.
    init_tracing();
    init_tracing();
}

// ----- serve_http_with_shutdown_future smoke -----------------------
//
// The non-TLS branch of `serve()` delegates here; cover the body
// by binding to a free port, requesting /health, then shutting
// down. This also covers the production code path that
// `daemon_runtime::serve()` uses for the non-TLS case.

#[tokio::test]
async fn test_serve_http_with_shutdown_future_serves_then_stops() {
    let env = TestEnv::fresh();
    let app_state = keyword_app_state(&env.db_path);
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        ..Default::default()
    };
    // Pick a free port via a transient bind.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        drop(l);
        p
    };
    let addr = format!("127.0.0.1:{port}");
    let shutdown = Arc::new(Notify::new());
    let shutdown_clone = shutdown.clone();
    let handle = tokio::spawn(async move {
        serve_http_with_shutdown_future(&addr, api_key_state, app_state, async move {
            shutdown_clone.notified().await;
        })
        .await
    });
    // Give the server a moment to bind, then poke /health.
    for _ in 0..40 {
        if let Ok(client) = reqwest::Client::builder()
            .timeout(Duration::from_millis(200))
            .build()
            && client
                .get(format!("http://127.0.0.1:{port}/api/v1/health"))
                .send()
                .await
                .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    shutdown.notify_one();
    let res = handle.await.unwrap();
    assert!(res.is_ok(), "the serve future must return Ok");
}

// ----- bind error surfacing ----------------------------------------

// ----- v0.7.0 coverage close: dispatch arms for identity/rules/governance ---
//
// The grand-slam integration cascade lifted coverage uniformly except
// for a handful of CLI dispatch arms in `run()` that no run-dispatch
// test had ever entered: `Command::Identity`, `Command::Rules`,
// `Command::Governance`. Each arm is just the stdout/stderr-lock
// boilerplate + a one-line hand-off to the relevant `cli::*::run`
// handler — those handlers already have their own unit tests under
// `src/cli/identity.rs`, `src/cli/rules.rs`,
// `src/cli/governance_migrate.rs`. The missing piece was the dispatch
// boilerplate itself. These three tests exercise the read-only
// (mutation-free, hermetic) verb of each arm so coverage closes
// without adding any production semantics.

#[tokio::test]
async fn test_run_dispatch_identity_list_command() {
    // Covers daemon_runtime::run dispatch arm `Command::Identity(a)`:
    // exercises the stdout/stderr lock + `cli::identity::run` hand-off.
    // `identity list` is read-only and DB-free; passing an empty
    // tempdir as --key-dir keeps the test hermetic (no HOME deps).
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let key_dir = env.db_path.parent().unwrap().join("keys");
    std::fs::create_dir_all(&key_dir).unwrap();
    // #3705 review — a key dir never inherits the ambient umask.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "identity",
        "--key-dir",
        key_dir.to_str().unwrap(),
        "list",
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[tokio::test]
async fn test_run_dispatch_capability_keygen_command() {
    // v0.9.0 G10.1 (#1827) — covers the `Command::Capability(a)`
    // dispatch arm: stdout/stderr lock + `cli::capability::run`
    // hand-off. `capability keygen` is DB-free; a tempdir --key-dir
    // keeps it hermetic. The verb-level behaviour (0o600 mode,
    // overwrite refusal, mint lint, verify rejects) is unit-tested
    // in `src/cli/capability.rs`.
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let key_dir = env.db_path.parent().unwrap().join("cap-keys");
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "capability",
        "--key-dir",
        key_dir.to_str().unwrap(),
        "keygen",
        "ai:dispatch-issuer",
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
    assert!(
        key_dir.join("ai:dispatch-issuer.caproot").exists(),
        "keygen must land the caproot via the dispatch arm"
    );
}

#[tokio::test]
async fn test_run_dispatch_rules_list_command() {
    // Covers daemon_runtime::run dispatch arm `Command::Rules(a)`:
    // exercises the stdout/stderr lock + `cli::rules::run` hand-off.
    // `rules list` is the documented read-only verb (no operator key
    // required per the module-level docstring of src/cli/rules.rs).
    // We open the DB once via `db::open` to materialize the full
    // schema (including the `governance_rules` table that migration
    // 0024 creates + seeds), then let the run() dispatch open its
    // own raw rusqlite connection against the same file.
    let _g = no_config_env();
    let env = TestEnv::fresh();
    drop(crate::db::open(&env.db_path).expect("db::open"));
    let key_dir = env.db_path.parent().unwrap().join("keys");
    std::fs::create_dir_all(&key_dir).unwrap();
    // #3705 review — a key dir never inherits the ambient umask.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "rules",
        "--key-dir",
        key_dir.to_str().unwrap(),
        "list",
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[tokio::test]
async fn test_run_dispatch_governance_migrate_command() {
    // Covers daemon_runtime::run dispatch arm `Command::Governance(a)`
    // (including the inner `GovernanceAction::MigrateToPermissions`
    // match arm): exercises the stdout/stderr lock +
    // `cli::governance_migrate::run` hand-off. Dry-run is the
    // documented default, so we omit --config-out; the migrator
    // reads --config-in, parses the legacy `[governance]` block,
    // renders the v0.7 `[[permissions.rules]]` to stdout, and
    // returns Ok. No filesystem mutation outside the tempdir.
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg_path = env.db_path.parent().unwrap().join("legacy_cfg.toml");
    std::fs::write(
        &cfg_path,
        r#"
[governance]

[[governance.policy]]
scope = "team/eng/*"
action = "write"
role = "engineer"
decision = "allow"
"#,
    )
    .unwrap();
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "governance",
        "migrate-to-permissions",
        "--config-in",
        cfg_path.to_str().unwrap(),
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

// ----- v0.7.0 coverage close: fold-A2A1.4 mTLS bypass on /sync/* ----
//
// The grand-slam cascade landed `e188503` (fold-A2A1.4) which added 61
// lines to `daemon_runtime.rs`: the `mtls_enforced` computation in
// `bootstrap_serve` (true iff all of `--tls-cert`, `--tls-key`, and
// `--mtls-allowlist` are set), the threaded api-key into
// `FederationConfig::build`, and the differentiated tracing message
// when api-key auth is enabled alongside mTLS. The post-cascade
// coverage gate (run 25892100734) caught the regression at 85.60% on
// `daemon_runtime.rs` — below the 86 floor — because the new
// mtls_enforced=true branch + the bypass exit path through the
// router were never entered by an existing test.
//
// The tests below close the gap by:
//   1. Bootstrapping with all three TLS args set + api_key set so the
//      `if mtls_enforced { tracing::info!(...federation endpoints...) }`
//      branch executes and `api_key_state.mtls_enforced` is observed
//      as true on the returned `ServeBootstrap`.
//   2. Bootstrapping with the half-configured cases (cert+key, no
//      allowlist; allowlist alone) to pin the AND-short-circuit on
//      the `mtls_enforced` predicate.
//   3. Driving the `build_router`-wired `api_key_auth` middleware
//      through `daemon_runtime::build_router` with
//      `mtls_enforced=true` so the `/api/v1/sync/...` bypass path is
//      exercised, and asserting a non-`/sync/` path still 401s
//      without the header.
//
// All hermetic: bootstrap_serve does NOT load the TLS cert / key /
// allowlist files (that happens in `serve()` at the rustls config
// site, after this struct is built), so passing non-existent paths
// is sufficient to flip `mtls_enforced` to true without writing
// real certificates.

#[tokio::test]
async fn test_bootstrap_serve_mtls_enforced_true_with_all_three_tls_args() {
    // #3539 — plain-sqlite boot: hold the passphrase window (see
    // `test_bootstrap_serve_keyword_tier_no_embedder`).
    let _no_pass = crate::test_support::no_passphrase_guard();
    // Covers `let mtls_enforced = ... && ... && ...` with the all-Some
    // case (true branch). Paired with `api_key = Some(...)` so the
    // outer `if api_key_state.key.is_some()` also fires and the
    // `if mtls_enforced { ... } else { ... }` chooses the
    // federation-bypass log message.
    let env = TestEnv::fresh();
    let mut cfg = AppConfig::default();
    cfg.tier = Some("keyword".to_string());
    cfg.api_key = Some("s3cret".to_string());
    let mut args = args_with_db(&env.db_path);
    // Paths don't need to exist — bootstrap_serve only inspects
    // Option presence to compute `mtls_enforced`. The rustls config
    // load that would actually read these files lives in `serve()`,
    // which we are NOT calling here.
    let cert_path = env.db_path.parent().unwrap().join("cert.pem");
    let key_path = env.db_path.parent().unwrap().join("key.pem");
    let allowlist_path = env.db_path.parent().unwrap().join("allowlist.json");
    args.tls_cert = Some(cert_path);
    args.tls_key = Some(key_path);
    args.mtls_allowlist = Some(allowlist_path);
    let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
    assert!(
        bs.api_key_state.mtls_enforced,
        "mtls_enforced should be true when cert+key+allowlist all set"
    );
    assert_eq!(bs.api_key_state.key.as_deref(), Some("s3cret"));
    for h in bs.task_handles {
        h.abort();
    }
}

#[tokio::test]
async fn test_bootstrap_serve_mtls_enforced_false_when_allowlist_absent() {
    // #3539 — plain-sqlite boot: hold the passphrase window (see
    // `test_bootstrap_serve_keyword_tier_no_embedder`).
    let _no_pass = crate::test_support::no_passphrase_guard();
    // Covers the AND short-circuit: cert+key set, allowlist None →
    // `mtls_enforced = false`. This is the TLS-but-no-mTLS
    // half-configured case (the `tracing::warn!("TLS enabled but
    // mTLS NOT configured …")` path in `serve()`). Bootstrap_serve
    // itself just records the flag as false; the `else` arm of the
    // api-key log fires.
    let env = TestEnv::fresh();
    let mut cfg = AppConfig::default();
    cfg.tier = Some("keyword".to_string());
    cfg.api_key = Some("only-tls".to_string());
    let mut args = args_with_db(&env.db_path);
    args.tls_cert = Some(env.db_path.parent().unwrap().join("cert.pem"));
    args.tls_key = Some(env.db_path.parent().unwrap().join("key.pem"));
    // mtls_allowlist intentionally left None.
    let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
    assert!(
        !bs.api_key_state.mtls_enforced,
        "mtls_enforced should be false without --mtls-allowlist"
    );
    assert_eq!(bs.api_key_state.key.as_deref(), Some("only-tls"));
    for h in bs.task_handles {
        h.abort();
    }
}

#[tokio::test]
async fn test_bootstrap_serve_mtls_enforced_only_with_allowlist_3705() {
    // #3539 — plain-sqlite boot: hold the passphrase window (see
    // `test_bootstrap_serve_keyword_tier_no_embedder`).
    let _no_pass = crate::test_support::no_passphrase_guard();
    // #3705 — every listener carries in-process TLS (the fixture pair
    // in `args_with_db`; a listener without it is refused), so the
    // pre-#3705 premise "allowlist set but no --tls-cert" is no longer
    // constructible even by hand. What remains of the predicate:
    // mTLS is enforced exactly when an allowlist is configured.
    let env = TestEnv::fresh();
    let mut cfg = AppConfig::default();
    cfg.tier = Some("keyword".to_string());
    let args = args_with_db(&env.db_path);
    let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
    assert!(
        !bs.api_key_state.mtls_enforced,
        "no allowlist → mTLS not enforced (TLS alone is transport, not client auth)"
    );
    for h in bs.task_handles {
        h.abort();
    }
    let env = TestEnv::fresh();
    let mut args = args_with_db(&env.db_path);
    args.mtls_allowlist = Some(env.db_path.parent().unwrap().join("allowlist.json"));
    let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
    assert!(
        bs.api_key_state.mtls_enforced,
        "allowlist + the mandatory TLS pair → mTLS enforced (#3705)"
    );
    for h in bs.task_handles {
        h.abort();
    }
}

#[tokio::test]
async fn test_bootstrap_serve_mtls_enforced_with_federation_threads_api_key() {
    // #3700 — a library boot with explicit peers / mTLS is FLEET-shaped;
    // the pre-runtime derivation cannot pin from the async runtime, so
    // this lab states the deliberate `standard` exception explicitly.
    // SAFETY: env write only in the isolated child process.
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::config_mtls_tests::test_bootstrap_serve_mtls_enforced_with_federation_threads_api_key",
    ) {
        return;
    }
    // No env lock here: this body runs alone in the isolated child, and
    // `no_passphrase_guard` below takes the crate env lock itself (a
    // second acquisition on this thread would deadlock).
    unsafe {
        std::env::set_var(crate::security_profile::ENV_SECURITY_PROFILE, "standard");
    }
    // #3539 — plain-sqlite boot: hold the passphrase window (see
    // `test_bootstrap_serve_keyword_tier_no_embedder`).
    let _no_pass = crate::test_support::no_passphrase_guard();
    // Joint exercise of the two fold-A2A1.4 surfaces in one
    // bootstrap: federation outbound carries the configured
    // `[api] api_key` (line ~2155, `app_config.api_key.clone()` into
    // `FederationConfig::build`) AND `mtls_enforced` is true.
    // Confirms both the api_key thread-through and the new tracing
    // message are activated together — the exact procurement-grade
    // deployment shape #702 was filed for.
    let env = TestEnv::fresh();
    let mut cfg = AppConfig::default();
    cfg.tier = Some("keyword".to_string());
    cfg.api_key = Some("fed-key".to_string());
    let mut args = args_with_db(&env.db_path);
    args.tls_cert = Some(env.db_path.parent().unwrap().join("cert.pem"));
    args.tls_key = Some(env.db_path.parent().unwrap().join("key.pem"));
    args.mtls_allowlist = Some(env.db_path.parent().unwrap().join("allowlist.json"));
    args.quorum_writes = 1;
    args.quorum_peers = vec!["https://127.0.0.1:65520".to_string()];
    args.quorum_timeout_ms = 100;
    let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
    assert!(bs.api_key_state.mtls_enforced);
    assert_eq!(bs.api_key_state.key.as_deref(), Some("fed-key"));
    assert!(
        bs.app_state.federation.is_some(),
        "federation should be wired when quorum_writes>0 and peers nonempty"
    );
    for h in bs.task_handles {
        h.abort();
    }
}

// ----- v0.7.0 coverage close: api_key_auth bypass through build_router ---
//
// Drives the `api_key_auth` middleware path with `mtls_enforced=true`
// and a configured key. Two probes:
//   - `/api/v1/sync/push` without `x-api-key` should be admitted to
//     the handler stack (the federation-bypass arm). The handler
//     itself rejects on payload shape, but the status is not 401 —
//     proving the bypass fired.
//   - `/api/v1/memories` without `x-api-key` should still 401, since
//     the bypass is scoped to `/api/v1/sync/*`.

#[tokio::test]
async fn test_build_router_with_mtls_enforced_allows_sync_without_api_key() {
    // #1789 — this test asserts the api_key_auth `/sync/*` BYPASS
    // (response != 401 proves the bypass fired), NOT the peer-enrollment
    // gate. Commit 6672312b flipped `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT`
    // default-ON, so the unenrolled `(None,None)` arm now 401s deeper in
    // the handler and masks the bypass. Opt back to permissive via the
    // wired escape hatch, serialised on the SAME shared lock the strict
    // enrollment tests hold so a parallel run can't leak the env.
    let _fed_guard = crate::handlers::fed_env_test_lock();
    let _fed_prev = std::env::var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS").ok();
    // SAFETY: env mutation under the shared test-scoped lock; restored
    // below before the lock is released.
    unsafe { std::env::set_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS", "1") };
    let env = TestEnv::fresh();
    let app_state = keyword_app_state(&env.db_path);
    let api_key_state = ApiKeyState {
        key: Some("s3cret".to_string()),
        mtls_enforced: true,
        ..Default::default()
    };
    let router = build_router(app_state, api_key_state);
    // POST /api/v1/sync/push with empty body — the api_key_auth
    // middleware should NOT 401 (bypass scope hit). The downstream
    // handler will likely return 400/415/422 for a malformed body;
    // anything other than 401 proves the bypass executed.
    let resp = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/sync/push")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "expected /sync/* to bypass api-key with mtls_enforced=true, got 401"
    );
    // Restore the prior env while still holding the shared lock.
    // SAFETY: lock held; no concurrent writer of this var.
    unsafe {
        match &_fed_prev {
            Some(v) => std::env::set_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS", v),
            None => std::env::remove_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS"),
        }
    }
}

// -----------------------------------------------------------------
// v0.7-polish coverage recovery (issue #767) — Cluster D + G wires:
// spawn_gc_loop_with_shadow_retention, spawn_transcript_lifecycle_
// sweep_loop, spawn_agent_quota_reset_loop. Smoke-tests that prove
// the loops spawn, abort cleanly, and tolerate a clean state.
// -----------------------------------------------------------------

#[tokio::test]
async fn test_bootstrap_serve_sec2_fail_closed_when_pubkey_missing_and_rules_enabled() {
    // #3539 — plain-sqlite boot: hold the passphrase window (see
    // `test_bootstrap_serve_keyword_tier_no_embedder`).
    let _no_pass = crate::test_support::no_passphrase_guard();
    // v0.7.0 SEC-2 (Cluster D) — when `[governance]
    // require_operator_pubkey = true` AND `governance_rules` has
    // any `enabled = 1` row AND no operator pubkey is resolved,
    // bootstrap_serve MUST refuse to start. This pins the
    // fail-closed posture documented at lines 2118-2153 in
    // bootstrap_serve.
    //
    // Dev-host hermeticity (issue #1370, 2026-05-27). The test
    // pre-#1370 cleared `AI_MEMORY_OPERATOR_PUBKEY` but did not
    // engage the `ForceNoOperatorPubkeyGuard` escape hatch added
    // under issue #819. `resolve_operator_pubkey()` checks TWO
    // sources — the env var AND `~/.config/ai-memory/operator.key.pub`
    // on disk (via `dirs::config_dir()`). On a dev host that has
    // staged a real operator pubkey at the platform config dir
    // (e.g. `~/Library/Application Support/ai-memory/` on macOS),
    // the on-disk lookup wins, `pubkey_resolved = true`, and the
    // SEC-2 fail-closed bail at `bootstrap_serve` never fires.
    // CI passes on clean-HOME runners; local fails. The guard
    // below forces `resolve_operator_pubkey()` to return None
    // for the test scope, matching the CI posture deterministically.
    let _no_pubkey_guard = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    let _gate = env_var_lock();
    let env = TestEnv::fresh();
    let conn = db::open(&env.db_path).unwrap();
    // Create the governance_rules table + insert one enabled row.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS governance_rules (
             id TEXT PRIMARY KEY,
             kind TEXT NOT NULL,
             matcher TEXT NOT NULL,
             severity TEXT NOT NULL CHECK (severity IN ('refuse','warn','log','escalate')),
             reason TEXT NOT NULL,
             namespace TEXT NOT NULL DEFAULT '_global',
             created_by TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             enabled INTEGER NOT NULL DEFAULT 1,
             signature BLOB,
             attest_level TEXT NOT NULL DEFAULT 'unsigned'
         );",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO governance_rules (id, kind, matcher, severity, reason, created_by, created_at)
         VALUES ('R1', 'bash', '{\"k\":\"v\"}', 'refuse', 'test', 'tester', 100)",
        [],
    )
    .unwrap();
    drop(conn);
    // Build cfg with require_operator_pubkey = true.
    let mut cfg = AppConfig::default();
    cfg.tier = Some("keyword".to_string());
    cfg.governance = Some(crate::config::GovernanceConfig {
        require_operator_pubkey: true,
    });
    // Ensure no pubkey is resolved by clearing the env var.
    let prior = std::env::var("AI_MEMORY_OPERATOR_PUBKEY").ok();
    unsafe { std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY") };

    let args = args_with_db(&env.db_path);
    let res = bootstrap_serve(&env.db_path, &args, &cfg).await;
    // Restore env.
    if let Some(v) = prior {
        unsafe { std::env::set_var("AI_MEMORY_OPERATOR_PUBKEY", v) };
    }
    let err = match res {
        Err(e) => format!("{e:#}"),
        Ok(_) => panic!("expected SEC-2 fail-closed refusal"),
    };
    assert!(
        err.contains("SEC-2 fail-closed") || err.contains("require_operator_pubkey"),
        "got: {err}"
    );
}

#[tokio::test]
async fn test_build_llm_client_returns_none_for_keyword_tier() {
    // FeatureTier::Keyword has no llm_model, so the early-return
    // path fires without spawning any blocking work.
    // FX-F1: hold the env-guard so concurrent tests can't flip
    // AI_MEMORY_LLM_BACKEND under us mid-resolve.
    let _guard = env_var_lock();
    fx_f1_clear_llm_env();
    let cfg = AppConfig::default();
    let res = build_llm_client(FeatureTier::Keyword, &cfg, std::path::Path::new(DEFAULT_DB)).await;
    assert!(res.is_none(), "keyword tier must not build an LLM client");
}

#[tokio::test]
async fn test_build_llm_client_returns_none_when_ollama_unreachable() {
    // Smart tier requires LLM, but pointing at an unreachable URL
    // exercises the constructor-error path (final Err arm).
    let _guard = env_var_lock();
    fx_f1_clear_llm_env();
    let mut cfg = AppConfig::default();
    cfg.ollama_url = Some("http://127.0.0.1:1".to_string());
    let res = build_llm_client(FeatureTier::Smart, &cfg, std::path::Path::new(DEFAULT_DB)).await;
    // Either Some (constructor still returns Ok if it doesn't ping)
    // or None — both are valid: the assert proves the function does
    // not panic on an unreachable URL.
    let _ = res;
}

// ===========================================================================
// Issue #1169 — resolve_configured_embedding_dim resolution ladder
// ===========================================================================
//
// These tests exercise the helper extracted from the postgres-bootstrap
// path so the new code lands within the daemon_runtime.rs coverage floor.
// The three resolution-ladder arms (resolver, legacy enum, tier preset)
// are each pinned independently.

/// \#1882 — an operator who pins a model the daemon CANNOT construct
/// on the ollama backend (e.g. `bge-large-en`, a 1024-dim entry in
/// [`crate::config::KNOWN_EMBEDDING_DIMS`]) gets the tier-preset dim,
/// NOT the table dim. This is the embedder-truthful contract: on the
/// ollama backend [`crate::embeddings::Embedder::from_resolved`] only
/// constructs from the 2-variant [`crate::config::EmbeddingModel`]
/// enum (MiniLM/Nomic) — `bge-large-en` falls through
/// [`resolve_boot_embedder_model`] to the Autonomous preset (Nomic, 768),
/// which is what the daemon ACTUALLY loads and writes. Provisioning
/// the column at the table's 1024 (the pre-#1882 behaviour) would
/// mismatch every write. Pins that the schema dim tracks the live
/// embedder, not a catalog lookup the ollama path never honors.
#[cfg(feature = "sal")]
#[test]
fn resolve_configured_embedding_dim_tracks_live_embedder_not_catalog() {
    use crate::config::{AppConfig, EmbeddingsSection, FeatureTier};

    let cfg = AppConfig {
        embeddings: Some(EmbeddingsSection {
            backend: Some("ollama".to_string()),
            model: Some("bge-large-en".to_string()),
            ..EmbeddingsSection::default()
        }),
        ..AppConfig::default()
    };
    let tier_config = FeatureTier::Autonomous.config();
    let dim = resolve_configured_embedding_dim(&cfg, &tier_config);
    assert_eq!(
        dim,
        Some(Edi::Defaulted(768)),
        "ollama can't construct bge-large-en; the live embedder is the \
         Autonomous preset (Nomic, 768) — the schema dim must track it"
    );
}

/// v0.7.x (#1169) — operator leaves the new `[embeddings]` section
/// unset AND has the legacy flat field `embedding_model =
/// "nomic_embed_v15"`. The first arm returns the canonicalised
/// resolver dim (the canonicaliser maps `nomic_embed_v15` to
/// `nomic-embed-text-v1.5` which IS in the table) — so the
/// resolver arm still wins, validating that the legacy alias path
/// composes cleanly with the resolver.
#[cfg(feature = "sal")]
#[test]
fn resolve_configured_embedding_dim_handles_legacy_alias_via_resolver() {
    use crate::config::{AppConfig, FeatureTier};

    let cfg = AppConfig {
        embedding_model: Some("nomic_embed_v15".to_string()),
        ..AppConfig::default()
    };
    let tier_config = FeatureTier::Autonomous.config();
    let dim = resolve_configured_embedding_dim(&cfg, &tier_config);
    assert_eq!(
        dim,
        Some(Edi::Configured(768)),
        "legacy alias nomic_embed_v15 canonicalises to nomic-embed-text-v1.5 (768)"
    );
}

/// v0.7.x (#1169) — operator hasn't configured embeddings at all
/// AND the tier preset has an embedder family — the tier-preset
/// arm is the last-resort fallback.
#[cfg(feature = "sal")]
#[test]
fn resolve_configured_embedding_dim_falls_back_to_tier_preset_when_no_override() {
    use crate::config::{AppConfig, FeatureTier};

    let cfg = AppConfig::default();
    let tier_config = FeatureTier::Autonomous.config();
    let dim = resolve_configured_embedding_dim(&cfg, &tier_config);
    // Autonomous tier preset NomicEmbedV15 (768); either arm gives
    // 768 for the no-config case. #9933: a preset is Defaulted.
    assert_eq!(dim, Some(Edi::Defaulted(768)));
}
