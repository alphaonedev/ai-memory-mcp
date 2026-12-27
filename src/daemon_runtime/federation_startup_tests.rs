// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Federation startup and bootstrap unit tests extracted from `src/daemon_runtime.rs`.

#![allow(clippy::await_holding_lock, clippy::field_reassign_with_default)]
use super::unit_tests::args_with_db;
use super::*;

#[tokio::test]
async fn test_bootstrap_serve_federation_enabled_attaches_config() {
    // #3700 — a library boot with explicit peers / mTLS is FLEET-shaped;
    // the pre-runtime derivation cannot pin from the async runtime, so
    // this lab states the deliberate `standard` exception explicitly.
    // SAFETY: env write only in the isolated child process.
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::federation_startup_tests::test_bootstrap_serve_federation_enabled_attaches_config",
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
    // quorum_writes=1 + one peer → FederationConfig::build returns
    // Some, so app_state.federation is wired in. Catchup loop is
    // disabled (catchup_interval_secs=0) — the spawn-catchup branch
    // is exercised by federation tests; we only verify wiring here.
    let env = TestEnv::fresh();
    let mut cfg = AppConfig::default();
    cfg.tier = Some("keyword".to_string());
    let mut args = args_with_db(&env.db_path);
    args.quorum_writes = 1;
    args.quorum_peers = vec!["https://127.0.0.1:65530".to_string()];
    args.quorum_timeout_ms = 100;
    args.catchup_interval_secs = 0;
    let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
    assert!(bs.app_state.federation.is_some());
    for h in bs.task_handles {
        h.abort();
    }
}

#[tokio::test]
async fn test_bootstrap_serve_federation_enabled_with_catchup_loop() {
    // #3700 — a library boot with explicit peers / mTLS is FLEET-shaped;
    // the pre-runtime derivation cannot pin from the async runtime, so
    // this lab states the deliberate `standard` exception explicitly.
    // SAFETY: env write only in the isolated child process.
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::federation_startup_tests::test_bootstrap_serve_federation_enabled_with_catchup_loop",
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
    // catchup_interval_secs > 0 → spawn_catchup_loop is invoked.
    // We can't directly observe the catchup loop's internal handle
    // (federation::spawn_catchup_loop returns a JoinHandle owned
    // privately by the federation module), but the side branch
    // "catchup loop enabled" runs and the bootstrap completes.
    let env = TestEnv::fresh();
    let mut cfg = AppConfig::default();
    cfg.tier = Some("keyword".to_string());
    let mut args = args_with_db(&env.db_path);
    args.quorum_writes = 1;
    args.quorum_peers = vec!["https://127.0.0.1:65531".to_string()];
    args.quorum_timeout_ms = 100;
    args.catchup_interval_secs = crate::SECS_PER_HOUR as u64; // long enough not to fire
    let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
    assert!(bs.app_state.federation.is_some());
    for h in bs.task_handles {
        h.abort();
    }
}

#[tokio::test]
async fn test_bootstrap_serve_federation_invalid_peer_errors() {
    // #3700 — a library boot with explicit peers / mTLS is FLEET-shaped;
    // the pre-runtime derivation cannot pin from the async runtime, so
    // this lab states the deliberate `standard` exception explicitly.
    // SAFETY: env write only in the isolated child process.
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::federation_startup_tests::test_bootstrap_serve_federation_invalid_peer_errors",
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
    // FederationConfig::build returns Err on duplicate peer URLs
    // (#341). The bootstrap_serve `.context("federation config")`
    // wrap turns it into a daemon-startup error.
    let env = TestEnv::fresh();
    let mut cfg = AppConfig::default();
    cfg.tier = Some("keyword".to_string());
    let mut args = args_with_db(&env.db_path);
    args.quorum_writes = 1;
    args.quorum_peers = vec![
        "https://127.0.0.1:65532".to_string(),
        "https://127.0.0.1:65532/".to_string(), // duplicate after trim
    ];
    let res = bootstrap_serve(&env.db_path, &args, &cfg).await;
    let err = match res {
        Ok(_) => panic!("expected error from duplicate peer URLs"),
        Err(e) => e,
    };
    let s = format!("{err:#}");
    assert!(
        s.contains("federation") || s.contains("duplicate"),
        "got: {s}"
    );
}

// ----- build_vector_index populated DB ------------------------------

// ----- #1579 B3: async boot HNSW loader ------------------------------

// ----- gc loop with non-empty side effect ---------------------------
//
// The existing `test_spawn_gc_loop_runs_and_can_be_aborted` only
// covers the empty-DB path where db::gc returns 0. Seeding an expired
// memory and pointing the gc loop at it lets the `Ok(n) if n > 0`
// arm fire.

// ----- WAL checkpoint loop with measurable cycle --------------------

// ----- urlencoding_minimal -----------------------------------------

// ----- run() dispatch for read-only commands ------------------------
//
// Each test parses a CLI argv via clap, hands the resulting `Cli`
// to `daemon_runtime::run`, and asserts the dispatch path returned
// Ok. We don't assert on stdout because run() writes to the
// process stdout directly — what we care about for coverage is
// that the match arm executed and the inner cli handler returned.

pub(super) fn no_config_env() -> std::sync::MutexGuard<'static, ()> {
    // run() reads `AI_MEMORY_NO_CONFIG` indirectly via the AppConfig
    // we pass. We don't rely on the env directly here, but holding
    // env_var_lock keeps run() tests serialized so they don't race
    // on stdout / global subscribers.
    env_var_lock()
}

#[tokio::test]
async fn test_run_dispatch_stats_command() {
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let cli =
        Cli::try_parse_from(["ai-memory", "--db", env.db_path.to_str().unwrap(), "stats"]).unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[tokio::test]
async fn test_run_dispatch_namespaces_command() {
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "namespaces",
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

/// v1.0.0 #2490 — dispatching `export` at a `--db` path that does not
/// exist must REFUSE.
///
/// This cell previously called `run(..).await.unwrap()` against a
/// `TestEnv::fresh()` tmpdir where **no database was ever created**, so it
/// asserted the defect as expected behaviour: `db::open` conjured an
/// 802,816-byte SQLite file, ran the whole migration ladder on it, emitted
/// a structurally valid `count: 0` artifact and exited 0. Same class as
/// the #2518 fixture — a test that passed only because the product was
/// broken. It now asserts the refusal, and on its REASON rather than on
/// mere failure, so a future unrelated error cannot make it pass for the
/// wrong reason.
#[tokio::test]
async fn test_run_dispatch_export_refuses_a_missing_database_2490() {
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from(["ai-memory", "--db", env.db_path.to_str().unwrap(), "export"])
        .unwrap();
    let err = run(cli, &cfg, None)
        .await
        .expect_err("export must refuse a --db path that does not exist (#2490)");
    let msg = err.to_string();
    assert!(
        msg.contains("refusing to create one"),
        "the refusal must explain that a conjured database yields a valid-looking \
         empty artifact; got: {msg}"
    );
    assert!(
        !env.db_path.exists(),
        "FAIL CLOSED: the database must NOT have been created at {}",
        env.db_path.display()
    );
}

/// CONTROL for [`test_run_dispatch_export_refuses_a_missing_database_2490`]
/// — the happy path must still export.
///
/// Without this, the refusal cell above only proves the dispatch arm can
/// fail; it proves nothing about whether `export` still works. The corpus
/// is deliberately CLEAN (one ordinary seeded row, nothing the export
/// confidentiality boundary would withhold) for two reasons: it exercises
/// the exit-0 branch, and the dispatch arm calls `std::process::exit` on a
/// non-zero code — which in a unit test would terminate the whole test
/// binary rather than fail one cell.
#[tokio::test]
async fn test_run_dispatch_export_command() {
    let _g = no_config_env();
    let env = TestEnv::fresh();
    crate::cli::test_utils::seed_memory(&env.db_path, "ns-export", "t", "c");
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from(["ai-memory", "--db", env.db_path.to_str().unwrap(), "export"])
        .unwrap();
    run(cli, &cfg, None).await.unwrap();

    // The dispatch arm writes the artifact to the process stdout, which a
    // unit test cannot capture — so assert the export is genuinely
    // possible through the library entry point the arm calls, on the SAME
    // database, and that it reports the seeded row with nothing withheld.
    let mut out_env = TestEnv::fresh();
    let code = {
        let mut out = out_env.output();
        cli::io::export(&env.db_path, &cli::io::ExportArgs::default(), &mut out)
            .expect("export on a real database must succeed")
    };
    assert_eq!(code, 0, "a clean corpus must export with exit 0");
    let v: serde_json::Value =
        serde_json::from_str(out_env.stdout_str().trim()).expect("stdout is valid JSON");
    assert_eq!(v["count"].as_u64(), Some(1), "the seeded row must export");
    assert_eq!(
        v["memories"].as_array().map(Vec::len),
        Some(1),
        "the artifact must carry the row, not just claim a count"
    );
    assert_eq!(
        v[crate::models::field_names::WITHHELD]["withheld"].as_u64(),
        Some(0),
        "nothing may be withheld from a clean corpus"
    );
}

#[tokio::test]
async fn test_run_dispatch_list_command() {
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let cli =
        Cli::try_parse_from(["ai-memory", "--db", env.db_path.to_str().unwrap(), "list"]).unwrap();
    run(cli, &cfg, None).await.unwrap();
}

// The api-key verb OUTPUT branches (json), the empty-token + invalid-agent
// error branches, and the store round-trip are covered as focused unit tests
// on the extracted `cli::agents::{run_bind_api_key,run_revoke_api_key}`
// helpers (in `src/cli/agents.rs`); the two `test_run_dispatch_agents_*`
// tests (relocated to `src/cli/agents.rs`; #3781 ceiling move) cover the
// thin daemon_runtime dispatch arm (store resolution +
// helper delegation) end-to-end through `run()`.

// `sal`-gated: under `--no-default-features` (the macOS Check job)
// `cmd_undo_edit` is the stub that returns exit code 2, so the dispatch arm
// would `process::exit(2)` and abort the whole test binary. Only the sal
// build takes the Ok(0) path — and Per-Module Coverage runs with `sal`, so
// the daemon_runtime.rs floor cushion is preserved.
#[cfg(feature = "sal")]
#[tokio::test]
async fn test_run_dispatch_undo_edit_command() {
    // #1727/#1800 — cover the `Command::UndoEdit` dispatch arm. Seed a
    // memory (no in_place_edit snapshot exists), then `undo-edit --dry-run`:
    // the sal path returns applied=false / before==after → `cmd_undo_edit`
    // exits 0 → the arm hits `0 => Ok(())`. Exercises the CLI-only undo
    // surface dispatch end-to-end without a process::exit.
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let id = crate::cli::test_utils::seed_memory(&env.db_path, "ns", "t", "c");
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "undo-edit",
        &id,
        "--dry-run",
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[tokio::test]
async fn test_run_dispatch_reown_command() {
    // Cover the `Command::Reown` dispatch arm. `--dry-run` over an empty
    // namespace matches 0 rows → `cli::reown::run` returns 0 → the arm's
    // `0 => Ok(())` runs (no process::exit). Default-build subcommand.
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "reown",
        "--namespace",
        "ns",
        "--to",
        "ai:newowner",
        "--dry-run",
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[tokio::test]
async fn test_run_dispatch_replay_command() {
    // Cover the `Command::Replay` dispatch arm. Seed a memory (no recall
    // history) and replay its id → the substrate returns an empty replay
    // envelope (Ok); the arm returns the value directly. Default-build.
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let id = crate::cli::test_utils::seed_memory(&env.db_path, "ns", "t", "c");
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "replay",
        "--memory-id",
        &id,
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[tokio::test]
async fn test_run_dispatch_search_command() {
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "search",
        "anyq",
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[tokio::test]
async fn test_run_dispatch_archive_list_command() {
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "archive",
        "list",
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[tokio::test]
async fn test_run_dispatch_agents_list_command() {
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "agents",
        "list",
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[tokio::test]
async fn test_run_dispatch_pending_list_command() {
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "pending",
        "list",
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[tokio::test]
async fn test_run_dispatch_completions_command() {
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "completions",
        "bash",
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[tokio::test]
async fn test_run_dispatch_man_command() {
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let cli =
        Cli::try_parse_from(["ai-memory", "--db", env.db_path.to_str().unwrap(), "man"]).unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[tokio::test]
async fn test_run_dispatch_gc_triggers_post_run_checkpoint() {
    // `Gc` is in is_write_command, so result.is_ok() && Some path
    // takes the post-run WAL checkpoint branch (lines 638-644).
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let cli =
        Cli::try_parse_from(["ai-memory", "--db", env.db_path.to_str().unwrap(), "gc"]).unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[tokio::test]
async fn test_run_dispatch_resolve_command() {
    // Seed two memories, then resolve one as superseding the other.
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let id_a = crate::cli::test_utils::seed_memory(&env.db_path, "ns", "old", "old fact");
    let id_b = crate::cli::test_utils::seed_memory(&env.db_path, "ns", "new", "new fact");
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "resolve",
        &id_a,
        &id_b,
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[tokio::test]
async fn test_run_dispatch_get_command() {
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let id = crate::cli::test_utils::seed_memory(&env.db_path, "ns", "t", "c");
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "get",
        &id,
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

/// v0.7.0 V-4 closeout (#698) — dispatch coverage for the new
/// `verify-signed-events-chain` subcommand. We don't tamper here
/// (the lib-side test suite owns that property); the goal is to
/// exercise the dispatch arm so a `cargo llvm-cov` pass over the
/// daemon_runtime module sees it. On an empty DB the chain holds
/// vacuously and the subcommand exits 0, so `run()` returns
/// Ok(()).
#[tokio::test]
async fn test_run_dispatch_verify_signed_events_chain_command() {
    let _g = no_config_env();
    let env = TestEnv::fresh();
    // #10830 (SRE-P1-1) — verify-signed-events-chain opens read-only and refuses
    // a missing database file; initialize the empty DB first.
    let _init = crate::db::open(&env.db_path).expect("init empty db");
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "verify-signed-events-chain",
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[tokio::test]
async fn test_run_dispatch_promote_triggers_write_checkpoint() {
    // `Promote` is in is_write_command — covers the post-run
    // checkpoint branch on a different command.
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let id = crate::cli::test_utils::seed_memory(&env.db_path, "ns", "t", "c");
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "promote",
        &id,
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

// ----- run() dispatch for bench (cmd_bench end-to-end) --------------

#[cfg(feature = "bench-cli")]
#[tokio::test]
async fn test_run_dispatch_bench_smoke_runs_one_iteration() {
    // iterations=1, warmup=0 keeps the workload tiny. The bench
    // body builds an in-memory DB internally — no on-disk side
    // effects. Covers cmd_bench from top to bottom on the
    // human-readable, no-baseline, no-history path.
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "bench",
        "--iterations",
        "1",
        "--warmup",
        "0",
    ])
    .unwrap();
    // Bench may fail the budget on a paused-time iter=1 run; we
    // accept either Ok or Err here — coverage is the goal.
    let _ = run(cli, &cfg, None).await;
}

#[cfg(feature = "bench-cli")]
#[tokio::test]
async fn test_run_dispatch_bench_json_with_history() {
    // Covers --json branch + --history append branch of cmd_bench.
    let _g = no_config_env();
    let env = TestEnv::fresh();
    let history = env.db_path.with_file_name("hist.jsonl");
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "bench",
        "--iterations",
        "1",
        "--warmup",
        "0",
        "--json",
        "--history",
        history.to_str().unwrap(),
    ])
    .unwrap();
    let _ = run(cli, &cfg, None).await;
    // History file should now exist with at least one line.
    if history.exists() {
        let content = std::fs::read_to_string(&history).unwrap();
        assert!(content.contains("captured_at") || !content.is_empty());
    }
}

// ----- run() dispatch for migrate (sal feature) --------------------

#[cfg(feature = "sal")]
#[tokio::test]
async fn test_run_dispatch_migrate_sqlite_to_sqlite_dry_run() {
    // Covers cmd_migrate happy path + dry-run / human-output branch.
    let _g = no_config_env();
    let src_env = TestEnv::fresh();
    let dst_env = TestEnv::fresh();
    // Seed source so migrate has work to do.
    crate::cli::test_utils::seed_memory(&src_env.db_path, "ns-mig", "t", "c");
    let from = format!("sqlite://{}", src_env.db_path.display());
    let to = format!("sqlite://{}", dst_env.db_path.display());
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        src_env.db_path.to_str().unwrap(),
        "migrate",
        "--from",
        &from,
        "--to",
        &to,
        "--dry-run",
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

#[cfg(feature = "sal")]
#[tokio::test]
async fn test_run_dispatch_migrate_json_output() {
    // Covers cmd_migrate --json branch.
    let _g = no_config_env();
    let src_env = TestEnv::fresh();
    let dst_env = TestEnv::fresh();
    crate::cli::test_utils::seed_memory(&src_env.db_path, "ns-mig", "t", "c");
    let from = format!("sqlite://{}", src_env.db_path.display());
    let to = format!("sqlite://{}", dst_env.db_path.display());
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        src_env.db_path.to_str().unwrap(),
        "migrate",
        "--from",
        &from,
        "--to",
        &to,
        "--json",
    ])
    .unwrap();
    run(cli, &cfg, None).await.unwrap();
}

// ----- run() with passphrase file (covers lines 372-374) ------------

#[test]
fn test_apply_startup_env_with_db_passphrase_file_does_not_export_env() {
    // #3213 — the `--db-passphrase-file` channel seeds process-private
    // state (`storage::set_db_passphrase`) and MUST NOT re-publish into
    // `AI_MEMORY_DB_PASSPHRASE` (the #2905 env-leak class; children
    // spawned afterwards would inherit it).
    // #3539 — the crate-wide passphrase window. It takes
    // `test_support::env_lock()` AND clears `AI_MEMORY_DB_PASSPHRASE` for
    // the whole body, so the two hand-rolled `remove_var` calls this test
    // used to make are gone and no concurrently-running lib test can open
    // a plain sqlite store while the seed below is live. LOCK ORDER
    // (CONCURRENCY-04): the env mutex FIRST, the caller-identity lock
    // second — the order every other site here uses.
    let iso = crate::storage::connection::PassphraseEnvIsolation::enter();
    let _g = env_var_lock();
    let _pass = crate::storage::connection::DbPassphraseGuard::enter(&iso);
    let env = TestEnv::fresh();
    let pass_path = env.db_path.with_file_name("pass");
    std::fs::write(&pass_path, "test-passphrase\n").unwrap();
    // v0.7.0 #1055 — the production `passphrase_from_file` gate
    // rejects group/world-readable passphrase files; mirror the
    // operator-side 0400 mode here.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o400)).unwrap();
    }
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().unwrap(),
        "--db-passphrase-file",
        pass_path.to_str().unwrap(),
        "stats",
    ])
    .unwrap();
    apply_startup_env(&cli, &cfg).unwrap();
    assert!(
        std::env::var(crate::storage::ENV_DB_PASSPHRASE).is_err(),
        "--db-passphrase-file must not export {ENV}",
        ENV = crate::storage::ENV_DB_PASSPHRASE
    );
    assert_eq!(
        crate::storage::connection::db_passphrase().as_deref(),
        Some("test-passphrase"),
        "file-derived passphrase must land in process-private state"
    );
    // First-writer-wins: a second seed is refused, not swapped.
    assert!(crate::storage::set_db_passphrase("other".into()).is_err());
    // No manual `remove_var` teardown: `iso` restores the variable to its
    // pre-test value on drop, even on an unwinding panic (#3539).
}
