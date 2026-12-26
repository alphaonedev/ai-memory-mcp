// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Per-agent HTTP API-key binding and revocation tests for `cli::agents`.

#![allow(clippy::await_holding_lock)]
use super::*;
use crate::cli::test_utils::TestEnv;
#[cfg(feature = "sal")]
use crate::config::AppConfig;
#[cfg(feature = "sal")]
use crate::daemon_runtime::{Cli, run};
#[cfg(feature = "sal")]
use clap::Parser;

// #2095 — the api-key enrollment/revocation SAL helpers (extracted from the
// daemon_runtime dispatch). Exercises every branch: bind happy + json,
// revoke happy + json, empty-token error, invalid-agent-id error, and the
// round-trip that a bind is visible via the store lookup + revoke removes it.
#[cfg(feature = "sal")]
fn sal_store(db_path: &std::path::Path) -> std::sync::Arc<dyn crate::store::MemoryStore> {
    std::sync::Arc::new(crate::store::sqlite::SqliteStore::open(db_path).expect("open SqliteStore"))
}

#[cfg(feature = "sal")]
fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
}

#[cfg(feature = "sal")]
#[test]
fn run_bind_api_key_binds_and_is_looked_up_2095() {
    let env = TestEnv::fresh();
    let store = sal_store(&env.db_path);
    let rt = rt();
    rt.block_on(run_bind_api_key(&store, "alice", "alice-token", false))
        .expect("bind ok");
    // The digest is resolvable, and the raw token was never stored.
    let hash = crate::handlers::identity_binding::api_key_sha256_hex("alice-token");
    let resolved = rt
        .block_on(store.agent_id_for_api_key(&hash))
        .expect("resolve ok");
    assert_eq!(resolved.as_deref(), Some("alice"));
    // json branch.
    rt.block_on(run_bind_api_key(&store, "bob", "bob-token", true))
        .expect("bind json ok");
}

/// v1.0.0 #3535 — CLI parity with the HTTP route on the SAL
/// (`--store-url`) path: a digest already enrolled to a DIFFERENT agent is
/// REFUSED and nothing moves, while re-asserting the SAME pair stays an
/// idempotent success. Before #3535 the second bind silently re-pointed a
/// live bearer credential from `alice` to `bob`.
#[cfg(feature = "sal")]
#[test]
fn run_bind_api_key_refuses_a_digest_bound_to_another_agent_3535() {
    let env = TestEnv::fresh();
    let store = sal_store(&env.db_path);
    let rt = rt();
    let token = "shared-token-3535";
    let hash = crate::handlers::identity_binding::api_key_sha256_hex(token);

    rt.block_on(run_bind_api_key(&store, "alice", token, false))
        .expect("first bind ok");
    let err = rt
        .block_on(run_bind_api_key(&store, "bob", token, false))
        .expect_err("re-pointing a bound digest must refuse");
    assert!(
        err.to_string()
            .contains("already enrolled to a different agent"),
        "unexpected refusal text: {err}"
    );
    assert!(
        !err.to_string().contains("alice"),
        "the refusal must not name the incumbent"
    );
    assert_eq!(
        rt.block_on(store.agent_id_for_api_key(&hash))
            .expect("resolve"),
        Some("alice".to_string()),
        "a refused re-bind must leave the incumbent binding as it was"
    );
    // The same pair is still an idempotent success.
    rt.block_on(run_bind_api_key(&store, "alice", token, false))
        .expect("re-asserting the same pair must succeed");
}

/// The sqlite dispatch arm of the same verb — the path an operator takes
/// with a plain `--db`, which must refuse identically.
#[test]
fn bind_api_key_cli_sqlite_arm_refuses_a_repoint_3535() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let token = "shared-token-3535-sqlite-arm";
    // #3781 — a token on argv is refused; enroll via a 0600 --token-file.
    let token_file = env.db_path.parent().unwrap().join("apikey-3535.tok");
    std::fs::write(&token_file, token).expect("write token file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600))
            .expect("0600 token file");
    }
    let bind = |agent: &str| AgentsArgs {
        action: Some(AgentsAction::BindApiKey {
            agent_id: agent.to_string(),
            token: None,
            token_file: Some(token_file.clone()),
            store_url: None,
        }),
    };
    {
        let mut out = env.output();
        run_agents(&db, bind("alice"), false, &mut out).expect("first bind ok");
    }
    let err = {
        let mut out = env.output();
        run_agents(&db, bind("bob"), false, &mut out).expect_err("re-point must refuse")
    };
    assert!(
        err.to_string()
            .contains("already enrolled to a different agent"),
        "unexpected refusal text: {err}"
    );
    let conn = crate::db::open(&db).expect("open");
    let hash = crate::handlers::identity_binding::api_key_sha256_hex(token);
    assert_eq!(
        crate::db::agent_id_for_api_key(&conn, &hash).expect("resolve"),
        Some("alice".to_string()),
        "a refused re-bind must leave the incumbent binding as it was"
    );
}

#[cfg(feature = "sal")]
#[test]
fn run_bind_api_key_empty_token_errors_2095() {
    let env = TestEnv::fresh();
    let store = sal_store(&env.db_path);
    let err = rt()
        .block_on(run_bind_api_key(&store, "alice", "   ", false))
        .expect_err("empty token must error");
    assert!(err.to_string().contains("token must not be empty"));
}

#[cfg(feature = "sal")]
#[test]
fn run_bind_api_key_invalid_agent_id_errors_2095() {
    let env = TestEnv::fresh();
    let store = sal_store(&env.db_path);
    // A whitespace-bearing agent id fails validate_agent_id.
    let err = rt()
        .block_on(run_bind_api_key(&store, "bad id", "tok", false))
        .expect_err("invalid agent id must error");
    assert!(!err.to_string().is_empty());
}

#[cfg(feature = "sal")]
#[test]
fn run_revoke_api_key_removes_binding_2095() {
    let env = TestEnv::fresh();
    let store = sal_store(&env.db_path);
    let rt = rt();
    rt.block_on(run_bind_api_key(&store, "carol", "carol-token", false))
        .expect("bind ok");
    rt.block_on(run_revoke_api_key(&store, "carol", false))
        .expect("revoke ok");
    let hash = crate::handlers::identity_binding::api_key_sha256_hex("carol-token");
    assert_eq!(
        rt.block_on(store.agent_id_for_api_key(&hash)).unwrap(),
        None,
        "revoked key no longer resolves"
    );
    // json branch (idempotent no-op revoke).
    rt.block_on(run_revoke_api_key(&store, "carol", true))
        .expect("revoke json ok");
}

#[cfg(feature = "sal")]
#[test]
fn run_revoke_api_key_invalid_agent_id_errors_2095() {
    let env = TestEnv::fresh();
    let store = sal_store(&env.db_path);
    let err = rt()
        .block_on(run_revoke_api_key(&store, "bad id", false))
        .expect_err("invalid agent id must error");
    assert!(!err.to_string().is_empty());
}

// #3781 ceiling move: the two `test_run_dispatch_agents_*` tests below were
// relocated verbatim from `src/daemon_runtime.rs` (which sat at its 15000-line
// qual_10 ceiling). They test the agents bind/revoke commands, so they live
// with the agents commands. Only this glue is new — `TestEnv` is imported
// above, and `run`/`Cli`/`AppConfig` + the crate-wide caller-id test lock are
// pulled in (gated on `sal`, matching the tests). The two bodies below are
// byte-identical to their daemon_runtime.rs originals.
#[cfg(feature = "sal")]
fn no_config_env() -> std::sync::MutexGuard<'static, ()> {
    crate::identity::agent_id_env_test_lock()
}

// #2044/#2095 — cover the `Command::Agents` api-key-verb dispatch arms in
// `run()` (the SAL-store-routed bind/revoke that make postgres enrollment
// work). Under the coverage build (`--features sal`) these drive the
// `#[cfg(feature = "sal")]` bind/revoke branches through `build_store_handle`
// → SqliteStore (no `--store-url` resolves to the sqlite path over `--db`).
#[cfg(feature = "sal")]
#[tokio::test]
async fn test_run_dispatch_agents_bind_api_key_command_2044() {
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    // #3781 refusal pin (rule p3): an argv `--token` is REFUSED — the cut's
    // whole product. Do NOT relax it; this test now proves the refusal fires
    // through the dispatch arm, then proves the ALLOWED channel binds.
    let argv = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "agents",
        "bind-api-key",
        "--agent-id",
        "alice",
        "--token",
        "s3cret-token",
    ])
    .unwrap();
    let err = run(argv, &cfg, None).await.unwrap_err();
    assert!(
        err.to_string().contains("`--token` (argv) is REFUSED"),
        "argv --token must be refused at the dispatch arm (#3781); got: {err}"
    );
    // Allowed-path control (rule p3): the same bind via a 0600 --token-file succeeds.
    let token_path = env.db_path.parent().unwrap().join("alice.token");
    std::fs::write(&token_path, "s3cret-token").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let ok = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "agents",
        "bind-api-key",
        "--agent-id",
        "alice",
        "--token-file",
        token_path.to_str().unwrap(),
    ])
    .unwrap();
    run(ok, &cfg, None).await.unwrap();
}

#[cfg(feature = "sal")]
#[tokio::test]
async fn test_run_dispatch_agents_revoke_api_key_command_2095() {
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    // Bind first (covers the bind arm too), then revoke (covers the revoke
    // arm + the `bindings_removed` path). #3781: bind via the ALLOWED 0600
    // --token-file channel, since an argv `--token` is refused.
    let token_path = env.db_path.parent().unwrap().join("bob.token");
    std::fs::write(&token_path, "bob-token").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let bind = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "agents",
        "bind-api-key",
        "--agent-id",
        "bob",
        "--token-file",
        token_path.to_str().unwrap(),
    ])
    .unwrap();
    run(bind, &cfg, None).await.unwrap();
    let revoke = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "agents",
        "revoke-api-key",
        "--agent-id",
        "bob",
    ])
    .unwrap();
    run(revoke, &cfg, None).await.unwrap();
}
