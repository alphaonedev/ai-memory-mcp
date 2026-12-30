// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Daemon runtime — orchestration shell for the `ai-memory` binary.
//!
//! W6 lifted `serve()` and the top-level dispatch out of `main.rs` so the
//! production HTTP daemon, the integration test harness, and the
//! coverage-instrumented tests in this module all share one source of
//! truth. `main.rs` keeps its `#[tokio::main]` entry point but immediately
//! delegates here for every subcommand.
//!
//! ## Public surface (post-W6)
//!
//! - [`run`] — top-level CLI dispatch (called from `main()`).
//! - [`serve`] — full HTTPS daemon body (in-process TLS only; #3705, #4006).
//! - [`bootstrap_serve`] — testable struct-returning state builder.
//! - [`build_router`] — composition wrapper around `lib::build_router`.
//! - [`build_embedder`], [`build_vector_index`] — single canonical builders
//!   used by both `serve()` and `cli::recall::run`.
//! - [`spawn_gc_loop`], [`spawn_wal_checkpoint_loop`] — daemon background
//!   tasks, returning a [`tokio::task::JoinHandle`] so callers can abort on shutdown.
//! - [`is_write_command`] — write-command predicate driving the post-write
//!   WAL checkpoint.
//! - [`passphrase_from_file`], [`apply_anonymize_default`] — startup helpers.
//!
//! ## Pre-W6 helpers retained
//!
//! - `serve_http_with_shutdown`, `serve_http_with_shutdown_future` —
//!   the in-process PLAINTEXT harness the test suite drives; since #3705
//!   compiled only under `cfg(test)` / the `test-support` feature — the
//!   product has no plaintext listener API.
//! - [`run_sync_daemon_with_shutdown`],
//!   [`run_sync_daemon_with_shutdown_using_client`],
//!   [`sync_cycle_once`] — the sync-daemon body.
//! - [`run_curator_daemon_with_shutdown`],
//!   [`run_curator_daemon_with_primitives`] — the curator-daemon body.
//!
//! The L3 substrate poll-watcher daemon body (issue #1978) lives in
//! [`crate::cli::watch`] — the `Command::Watch` arm below is a thin
//! delegate to [`crate::cli::watch::dispatch`], which owns the
//! output-routing + `Notify`→`AtomicBool` shutdown bridge (extracted
//! from this module so the coverable watch logic sits in `cli::watch`,
//! mirroring #2088's api-key-dispatch move).

use std::time::{Duration, Instant};

use anyhow::Result;

use crate::cli;
use crate::config::AppConfig;
use crate::db;

mod bench_cmd;
mod boot_env;
mod bootstrap;
mod builders;
mod cli_command;
mod cli_subargs;
mod constants;
mod dispatch;
mod dispatch_core;
mod dispatch_ops;
pub mod enterprise_posture;
mod governance_hooks;
#[path = "daemon_runtime_maintenance_tick_10009.rs"]
mod maintenance_tick_10009;
#[cfg(feature = "sal")]
pub use maintenance_tick_10009::run_pg_review_due_sweep_tick;
mod security_gates;
mod serve;
#[cfg(feature = "a2a-grpc")]
pub use serve::spawn_a2a_grpc_listener;
pub use serve::{TlsReloadTarget, reload_tls_config_target};
mod serve_entry;
mod store_binding;
mod store_factory;
mod supervisors;
mod sync_daemon;
mod sync_entry;
mod tls_posture;

pub use boot_env::{apply_anonymize_default, apply_startup_env, is_write_command};
use boot_env::{init_tracing, install_boot_console_subscriber};
pub use bootstrap::ServeBootstrap;
#[allow(unused_imports)] // Preserve pre-split pub(crate) visibility on daemon_runtime root
pub(crate) use builders::load_boot_index_entries;
#[allow(unused_imports)] // Preserve pre-split pub(crate) visibility on daemon_runtime root
pub(crate) use builders::resolve_embedder_model_reported;
pub(crate) use builders::{BootEmbedderModel, resolve_boot_embedder_model};
pub use builders::{
    build_embedder, build_llm_client, build_vector_index, spawn_vector_index_boot_load,
};
pub use cli_command::{Cli, Command};
#[cfg(feature = "bench-cli")]
pub use cli_subargs::BenchArgs;
#[cfg(feature = "sal")]
pub use cli_subargs::MigrateArgs;
pub use cli_subargs::{
    CompletionsArgs, DoctorCliArgs, GovernanceAction, GovernanceCliArgs, ServeArgs,
};
#[cfg(test)]
pub(crate) use constants::DEFAULT_DB;
pub use constants::FatalShutdownError;
use dispatch_core::dispatch_core_command;
use dispatch_ops::dispatch_ops_command;
pub(crate) use governance_hooks::ENV_GOVERNANCE_FAIL_OPEN;
pub use governance_hooks::governance_fail_open_on_error;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const ENV_GOVERNANCE_FAIL_OPEN_FOR_TEST: &str = ENV_GOVERNANCE_FAIL_OPEN;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn governance_fail_open_value_enabled_for_test(v: &str) -> bool {
    crate::models::security_floor_flags::governance_fail_open_value_enabled(v)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn resolve_admin_agent_ids_from_raw_for_test(
    raw_env: Option<&str>,
    admin_cfg: Option<&crate::config::AdminConfig>,
) -> Vec<String> {
    tls_posture::resolve_admin_agent_ids_from_raw(raw_env, admin_cfg)
}
#[allow(unused_imports)] // Preserve pre-split pub(crate) visibility on daemon_runtime root
pub(crate) use governance_hooks::{
    install_governance_pre_action_hook, install_governance_pre_write_hook,
};
pub use maintenance_tick_10009::sqlite_gc_tick;
#[cfg(feature = "sal")]
pub use maintenance_tick_10009::{
    pg_agent_quota_reset_tick, pg_maintenance_tick, pg_maintenance_tick_with_shadow_retention,
    pg_offload_ttl_tick, pg_pending_timeout_tick, pg_transcript_lifecycle_tick,
};
pub use security_gates::{
    ENV_REQUIRE_TLS, allow_plaintext_nonloopback_enabled, require_tls_enabled,
};
#[cfg(any(test, feature = "test-support"))]
pub use serve::{
    serve_http_with_shutdown, serve_http_with_shutdown_future,
    serve_http_with_shutdown_future_and_timeout,
};
pub use serve_entry::{bootstrap_serve, serve, shutdown_witness_flush_and_checkpoint};
use store_binding::{reject_url_shaped_db_path, resolve_store_binding};
#[cfg(feature = "sal")]
pub(crate) use store_factory::build_curator_store;
pub use supervisors::{
    build_router, spawn_agent_quota_reset_loop, spawn_gc_loop, spawn_gc_loop_with_shadow_retention,
    spawn_pending_timeout_sweep_loop, spawn_transcript_lifecycle_sweep_loop,
    spawn_wal_checkpoint_loop,
};
pub use sync_entry::{
    run_curator_daemon_with_primitives, run_curator_daemon_with_shutdown,
    run_sync_daemon_with_shutdown, run_sync_daemon_with_shutdown_using_client, sync_cycle_once,
    sync_cycle_once_reporting,
};
pub use tls_posture::{
    ENV_ALLOW_PLAINTEXT_NONLOOPBACK, TlsMaterial, cert_peer_binding_boot_refusal,
    passphrase_from_file, resolve_admin_agent_ids, resolve_tls_material,
};
#[allow(unused_imports)] // Preserve pre-split pub(crate) visibility on daemon_runtime root
pub(crate) use tls_posture::{
    enforce_admin_header_trust_boot_gate, enforce_unattested_admin_boot_gate,
    resolve_admin_agent_ids_from_raw,
};

/// Store-URL helpers live in [`crate::store_url`] (QUAL-10 extraction, #2679).
/// Re-exported here so historical `daemon_runtime::…` and `migrate::…` paths
/// stay stable for callers and for the #2444 hoist contract.
pub use crate::store_url::{
    POSTGRES_URL_SCHEMES, SQLITE_URL_SCHEME, STORE_URL_ENV, STORE_URL_FILE_ENV, is_postgres_url,
    refuse_postgres_store_url_without_feature, resolve_store_url, store_url_from_file,
};

/// v1.0.0 #2718 / CB-14 — the pull-cursor skew bound and validator. #8743
/// moved both into [`crate::federation::pull_cursor`], which bounds the
/// cursor by this node's own clock; re-exported here for existing callers.
pub(crate) use crate::federation::pull_cursor::PULL_CURSOR_FUTURE_SKEW_SECS;

/// Top-level CLI dispatch. Called from `main()` after `Cli::parse()`.
///
/// Handles:
/// - `is_write_command` → conditional post-run WAL checkpoint.
/// - The match arm for every `Command` variant.
///
/// #1889 / #3213: the `--db-passphrase-file` seed and the
/// `anonymize_default` seeding NO LONGER happen here (this body runs on the
/// multi-threaded tokio runtime, where `std::env::set_var` is a data race).
/// They now run synchronously in [`apply_startup_env`], called from the binary
/// entry point BEFORE the runtime is built. The passphrase is process-private
/// ([`crate::storage::set_db_passphrase`]); it is never re-published to env.
#[allow(clippy::too_many_lines)]
pub async fn run(
    cli: Cli,
    app_config: &AppConfig,
    audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
) -> Result<()> {
    // v1.0.0 #2908 — install the console tracing subscriber BEFORE the boot
    // posture reports below.
    //
    // On a stock deployment `[logging].enabled` is OFF, so `main`'s
    // `init_file_logging` installs NOTHING, and the console subscriber was
    // installed only inside `serve()` — which runs AFTER this function's
    // common boot-report block. The asi-hard #1961 pin report and the §5.3
    // `security.posture.enterprise_federation` banner (#2905) were therefore
    // emitted into a VOID on a stock `ai-memory serve` console: 0 banner lines
    // with `RUST_LOG=info` and no config. The §5.3 cutline ruling mandates "a
    // boot banner echoing the effective posture" and its cited precedent is
    // "verify the banner, never infer from env" — a banner nobody can see
    // cannot be cert evidence.
    //
    // Scoped to the commands that install this SAME subscriber later anyway
    // (see `command_installs_console_subscriber`), so every other subcommand's
    // stdout/stderr stays byte-identical — `init_tracing` is `try_init`, so
    // the later call is a no-op, and a `[logging].enabled` deployment keeps
    // its file/syslog subscriber because that one was installed first, in
    // `main`.
    install_boot_console_subscriber(&cli.command);
    // #3142 — refuse a URL-shaped `--db` / `AI_MEMORY_DB` value fail-closed,
    // before `effective_db` resolves it or any store is opened, so a
    // `--db postgres://…` never silently creates a SQLite file named after
    // the URL. See [`reject_url_shaped_db_path`].
    // #3431 — explicit operator intent is now STRUCTURAL: `cli.db` is `Some`
    // if and only if the value came from argv or `AI_MEMORY_DB`. Captured
    // BEFORE the dispatch match so the `--db` / `--store-url` mutual-exclusion
    // guard can no longer mistake a config-resolved path for a typed flag.
    let db_was_explicit = cli.db.is_some();
    if let Some(db) = cli.db.as_deref() {
        reject_url_shaped_db_path(db)?;
    }
    let db_path = app_config.effective_db_explicit(cli.db.as_deref());
    // #3431 — bind the ONE store this process runs on, before anything opens
    // or creates a file. On a `--store-url` command this both enforces the
    // #3142 mutual exclusion (with the corrected explicitness signal) and
    // points the local sqlite path AT the store URL when that URL is
    // `sqlite://…`, so the daemon can never run half on the named store and
    // half on a second, silently-created `./ai-memory.db`.
    let db_path = resolve_store_binding(db_was_explicit, &cli.command, db_path)?;
    // #1937 V08-PE-3 — seed the process-wide audit DB path for the best-effort
    // spawn-audit chokepoint (`crate::spawn_audit`). Every serve / mcp / CLI
    // subcommand dispatches through this fn, so every production `Command`
    // spawn downstream (git namespace probe, nvidia-smi GPU probe, `wrap`
    // agent launch, hook exec) has a live audit target. Idempotent; a spawn
    // that fires before any seed (none do on this path) skips gracefully.
    crate::storage::spawn_audit::seed_spawn_audit_db_path(&db_path);
    // v1.0.0 #1961 (R23/R7) + #2386 — the posture ENFORCEMENT (which pins
    // every unset fail-closed knob via `std::env::set_var`) runs in the
    // SYNCHRONOUS pre-runtime phase of the binary's `fn main()`
    // (`security_profile::enforce_at_boot_pre_runtime`, the #1889
    // contract), NEVER here: this body executes on the multi-threaded
    // tokio runtime, where `set_var` is a data race (the closed-#1889
    // class the pre-fix call site re-introduced). Here we only fetch the
    // stashed report to LOG it — and for a direct library caller of `run`
    // (no pre-runtime phase) the read-only re-derivation still fails
    // closed on any asi-hard violation, including an un-pinned (unset)
    // knob, so the fail-closed "no-disable" contract holds on every path.
    {
        let (posture, pins) = crate::security_profile::runtime_boot_report()?;
        if posture == crate::security_profile::SecurityPosture::AsiHard {
            for pin in &pins {
                tracing::info!(
                    target: "security.posture",
                    knob = pin.env,
                    effective = pin.effective,
                    action = ?pin.action,
                    "asi-hard: pinned security knob"
                );
            }
            tracing::warn!(
                target: "security.posture",
                pinned = pins.len(),
                "asi-hard security posture ENGAGED — fail-closed knobs pinned, loosening refused"
            );
        }
    }
    // v1.0.0 §5.3 cutline ruling B2 fix (Fable review, 2026-08-11) — the
    // boot banner echoing the EFFECTIVE enterprise-federation posture,
    // required by the ruling's own opening sentence ("with a boot banner
    // echoing the effective posture") and its cited precedent ("verify
    // the banner, never infer from env"). Pre-fix this posture shipped
    // profile+validation+refusal but NO banner: the asi-hard block above
    // covers only the 17 generic asi-hard knobs, none of the
    // federation-specific additions (the four FED_REQUIRE_*, trust
    // domain, fingerprints, attestation, permissions mode, fail-open,
    // encrypt-at-rest). `evaluate` is pure/read-only (see its own doc
    // comment), so calling it here in the async runtime — alongside the
    // asi-hard report above, NOT in the synchronous pre-runtime phase —
    // is safe; the pre-runtime `enforce_at_boot_pre_runtime` call in
    // `main.rs` already ran the REFUSAL half of this same evaluation.
    // Gated on the opt-in require-flag so a deployment that never opted
    // into §5.3 certification gets a byte-identical boot log.
    let ef_posture_armed = if cli.command.is_posture_doctor() {
        matches!(
            crate::enterprise_federation_posture::resolve_enterprise_federation_posture_required(),
            Ok(true)
        )
    } else {
        crate::enterprise_federation_posture::resolve_enterprise_federation_posture_required()?
    };
    if ef_posture_armed {
        dispatch::log_enterprise_federation_banner(app_config);
    }
    let resolved_storage = app_config.resolve_storage();
    dispatch::seed_runtime_limits_and_storage(app_config, &resolved_storage);
    // v0.9.0 G6 (#1823; production boot seed WIRED by PR-2 hardening) — seed
    // the process-wide append-only revision-spine flag from the resolved
    // `[storage]` config (env `AI_MEMORY_APPEND_ONLY` > `[storage].append_only`
    // > compiled default `false`). Pre-PR-2 `crate::config::set_append_only`
    // had ZERO non-test callers, so `AI_MEMORY_APPEND_ONLY=1` /
    // `[storage].append_only=true` were BOTH inert in every shipped binary and
    // every `append_only_enabled()` branch site (storage / revisions /
    // store::postgres) never ran in production. Once seeded, supersede/erase
    // emit signed identity-only `memory_revisions` leaves (capture-then-compact
    // / COW). Mirrors the `set_db_mmap_size` / `set_age_projection_mode` /
    // lineage-DAG seeds. The RESOLVED default is `false` AND the unseeded atomic
    // default is ALSO `false`, so a default deployment is byte-identical (unlike
    // the lineage master flag, whose resolved `true` inverts the unseeded
    // `false`). `#[cfg(not(test))]`-gated for TEST ISOLATION ONLY, exactly like
    // the lineage-DAG seed below — the lib's own `cargo test --lib` build skips
    // it so a `run()` dispatch test cannot flip the behavior-changing atomic
    // under a concurrent storage/revisions unit test; the production binary AND
    // every `tests/` integration test link WITHOUT `cfg(test)` and exercise the
    // real seed. The `main.rs` #1889 pre-runtime seed additionally arms a CLI
    // process BEFORE dispatch (the offline-write surface). Pinned by
    // `tests/append_only_boot_seed.rs`.
    #[cfg(not(test))]
    crate::config::set_append_only(resolved_storage.append_only);
    #[cfg(test)]
    let _ = resolved_storage.append_only;
    // v0.9.0 G13-mem (#1859; production boot seed WIRED by #2233) — seed the
    // process-wide lineage-DAG flags from the resolved `[storage]` config
    // (env `AI_MEMORY_LINEAGE_DAG` / `AI_MEMORY_CONSOLIDATE_TOMBSTONE_SOURCES`
    // > `[storage]` section > compiled default: master ON, sub-flag tracks the
    // master). Once seeded, the edge-write `source_cid`/`target_cid` mirror,
    // the P-wide acyclicity guard, the lineage query surface, and
    // `db::consolidate`'s tombstone path go live on every production subcommand
    // path (serve / mcp / CLI, both backends) — closing the #2233 defaults-lie
    // where `lineage_dag_enabled()` read FALSE in production despite the
    // documented `true` default (and, via #2215/#2229, where the import
    // repopulation stayed inert because it correctly copied the native gate).
    // Mirrors the `set_db_mmap_size` / `set_age_projection_mode` /
    // `set_screen_mode` seeds above.
    //
    // The seed is `#[cfg(not(test))]`-gated purely for TEST ISOLATION, NOT to
    // opt out of production: the lineage flags are BEHAVIOR-CHANGING
    // process-wide `AtomicBool`s and `daemon_runtime::run` is ALSO exercised by
    // the lib unit-test binary (the Identity/Rules/Governance dispatch tests),
    // so seeding unconditionally would flip the flag ON for every
    // concurrently-running storage / cycle / consolidate unit test in the same
    // process and make the suite order-dependent (the blocker the pre-#2233
    // discard named). `cfg(test)` is true ONLY for the lib's own
    // `cargo test --lib` build; the production `ai-memory` binary AND every
    // integration test under `tests/` link the lib WITHOUT `cfg(test)`, so both
    // exercise the real seed (pinned end-to-end by
    // `tests/lineage_boot_seed_2233.rs`). Raw-library callers that never run
    // this boot path keep the unseeded `false` default — `lineage_dag_enabled()`
    // reads OFF until seeded — preserving embedder / unit-test isolation
    // exactly as before.
    #[cfg(not(test))]
    {
        crate::config::set_lineage_dag(resolved_storage.lineage_dag);
        crate::config::set_consolidate_tombstone_sources(
            resolved_storage.consolidate_tombstone_sources,
        );
    }
    #[cfg(test)]
    {
        // Lib-unit-test build (`cargo test --lib`): SKIP the process-wide seed
        // for test isolation (see the block above) but still READ the resolved
        // fields so the `dead_code` lint stays green under `-D warnings` — the
        // resolver's work is deliberately observed here, not applied.
        let _ = (
            resolved_storage.lineage_dag,
            resolved_storage.consolidate_tombstone_sources,
        );
    }
    dispatch::seed_runtime_security_and_compliance(app_config, &resolved_storage)?;
    let j = cli.json;

    // v1.0.0 #3436 — the `--json` CONTRACT gate, BEFORE any work.
    //
    // `--json` is `global = true`, so clap accepts it on all 94
    // subcommands while only some do anything with it. `install --json`,
    // `wrap --json`, `man --json`, `config check --json` and
    // `export-forensic-bundle --json` parsed fine, exited 0, and printed
    // their ordinary human output — a flag accepted, reported successful,
    // and silently dropped. Refuse instead, and refuse EARLY: nothing has
    // touched the database at this point, so the message's "NOTHING WAS
    // EXECUTED" is literally true.
    //
    // The classification is exhaustive over `Command` (see
    // `cli::json_contract`), so a new subcommand cannot inherit the flag
    // by accident — it will not compile until someone decides.
    if j && cli::json_contract::json_support(&cli.command)
        == cli::json_contract::JsonSupport::Unsupported
    {
        anyhow::bail!(cli::json_contract::refusal_message());
    }

    let cli_agent_id: Option<String> = cli.agent_id.clone();

    // Track whether command writes to DB (for WAL checkpoint)
    let needs_checkpoint = is_write_command(&cli.command);
    // S3-P0-4 (#10830) — arm SQLite row_attestations for every SQLite-mutating
    // CLI verb (exhaustive match, zero wildcard) when
    // AI_MEMORY_MCP_SIGNING_KEY_FILE is configured and the resolved store is
    // not PostgreSQL (fail-closed on resolve_store_url errors).
    if needs_cli_sqlite_row_attest_arm(&cli.command)
        && !command_explicit_pg_store_url(&cli.command)
        && std::env::var_os(crate::identity::session_signer::MCP_SIGNING_KEY_FILE_ENV).is_some()
    {
        let env_is_pg = crate::store_url::resolve_store_url(None)?
            .as_deref()
            .is_some_and(crate::store_url::is_postgres_url);
        if !env_is_pg {
            let cli_session_agent = match cli_agent_id.as_deref() {
                Some(a) if !a.trim().is_empty() => Some(a.trim().to_string()),
                _ => crate::identity::resolve_mcp_read_visibility_caller()?,
            };
            let arm_conn = db::open(&db_path)?;
            crate::storage::session_signer::install_from_env(
                &arm_conn,
                cli_session_agent.as_deref(),
                false,
            )?;
        }
    }
    let db_path_for_checkpoint = if needs_checkpoint {
        Some(db_path.clone())
    } else {
        None
    };

    let result = match cli.command {
        Command::WakeHub(a) => {
            // Thin delegate. Deliberately does NOT touch `db_path`: the wake
            // hub is content-free and store-free, so it opens no database on
            // either backend.
            // #3471 — the two REPORTING modes stay quiet: their whole output is
            // the report on stdout, and a tracing preamble on stderr would be
            // noise in a supervisor's health check.
            if cli::wake_hub::WakeHubMode::of(&a) == cli::wake_hub::WakeHubMode::Serve {
                init_tracing();
            }
            match cli::wake_hub::dispatch(&a, app_config).await? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        cmd => {
            match dispatch_core_command(cmd, db_path.clone(), app_config, j, cli_agent_id.clone())
                .await
            {
                Ok(res) => res,
                Err(cmd) => {
                    dispatch_ops_command(
                        cmd,
                        db_path,
                        db_was_explicit,
                        app_config,
                        audit_pubkey,
                        j,
                        cli_agent_id,
                    )
                    .await
                }
            }
        }
    };

    // WAL checkpoint after write commands to prevent unbounded WAL growth
    if result.is_ok()
        && let Some(cp_path) = db_path_for_checkpoint
        && let Ok(conn) = db::open(&cp_path)
    {
        let _ = db::checkpoint(&conn);
    }

    // v1.0.0 #3403 — ONE-SHOT DISPATCH DRAIN.
    //
    // Webhook delivery is fire-and-forget: `dispatch_event*` admits each
    // matching subscriber onto a bounded worker pool and returns. A daemon
    // drains that pool at shutdown; a one-shot `ai-memory <verb>` exits
    // milliseconds after the write, so without this the events #3403 added
    // to the CLI write verbs would be dispatched and then reliably die with
    // the process — dispatching-into-the-void, not a fix.
    //
    // ONE site for every subcommand rather than a drain per verb: nothing
    // is in flight for a read verb, so `drain_dispatches` returns
    // immediately and this costs a single atomic load. It also runs on the
    // error path deliberately — a verb that dispatched and then failed
    // later still has admitted deliveries to finish. (The verbs that
    // `std::process::exit` — not-found, governance Deny — do so BEFORE any
    // dispatch, so no admitted delivery can be stranded by that route.)
    //
    // Severity is a WARN, never an error: the durable write already happened,
    // and a non-zero exit would misreport a committed write as a failure. On
    // a miss, deliveries already started have their audit row (replay from
    // the cursor); ones not yet started were DLQ-recorded by the drain and the
    // WARN counts both (#3979). A crash never reaches this line, and loses
    // every not-yet-started delivery: only its in-memory registration exists.
    crate::subscriptions::drain_dispatches_with_report(
        crate::subscriptions::shutdown_drain_timeout(),
    )
    .await
    .log_miss("one-shot CLI");

    result
}

/// Automatic GC cadence (seconds), anchored in `daemon_runtime.rs` for
/// doc-symbol stability and delegated from `constants::GC_INTERVAL_SECS`.
#[allow(dead_code)] // Retained in root facade for doc-symbol stability (docs/ADMIN_GUIDE.md)
const GC_INTERVAL_SECS: u64 = constants::GC_INTERVAL_SECS;

/// Re-export the `Instant`/`Duration` types so test crate use sites stay
/// terse.  Kept private — internal to this module.
/// S3-P0-4 (#10830) — exhaustive classification of every `Command` variant
/// that can mutate a local SQLite database through the CLI (no wildcard).
/// `Serve` and `Mcp` arm inside their own boot paths; `Identity` and `Restore`
/// manage their own transactional arming (`#10141`).
const fn needs_cli_sqlite_row_attest_arm(cmd: &Command) -> bool {
    match cmd {
        // SQLite-mutating CLI verbs that should arm the session funnel when
        // AI_MEMORY_MCP_SIGNING_KEY_FILE is configured:
        Command::Store(_)
        | Command::Update(_)
        | Command::Delete(_)
        | Command::Promote(_)
        | Command::Forget(_)
        | Command::Link(_)
        | Command::Links(_)
        | Command::Consolidate(_)
        | Command::Gc
        | Command::Namespace(_)
        | Command::Import(_)
        | Command::Resolve(_)
        | Command::Shell
        | Command::Sync(_)
        | Command::SyncDaemon(_)
        | Command::AutoConsolidate(_)
        | Command::Mine(_)
        | Command::Archive(_)
        | Command::Agents(_)
        | Command::Offload(_)
        | Command::Rules(_)
        | Command::ModelAttest(_)
        | Command::Quarantine(_)
        | Command::EpochApply(_)
        | Command::Pending(_)
        | Command::Curator(_)
        | Command::RecoverPreviousSession(_)
        | Command::Watch(_)
        | Command::Atomise(_)
        | Command::Persona(_)
        | Command::Skill(_)
        | Command::Share(_)
        | Command::Reembed(_)
        | Command::UndoEdit(_)
        | Command::Reown(_)
        | Command::Stop(_)
        | Command::Reflect(_)
        | Command::Subscribe(_)
        | Command::Unsubscribe(_)
        | Command::Notify(_)
        | Command::CaptureTurn(_)
        | Command::IngestMultistep(_)
        | Command::KgInvalidate(_)
        | Command::EntityRegister(_)
        | Command::SwarmRewind(_) => true,

        // Commands that arm in their own boot/txn path or do not mutate SQLite:
        Command::Serve(_)
        | Command::Mcp { .. }
        | Command::Identity(_)
        | Command::Restore(_)
        | Command::Recall(_)
        | Command::Search(_)
        | Command::Get(_)
        | Command::List(_)
        | Command::Stats
        | Command::Namespaces
        | Command::Config(_)
        | Command::Export(_)
        | Command::Completions(_)
        | Command::Man
        | Command::Keys(_)
        | Command::Init(_)
        | Command::Tls(_)
        | Command::Capability(_)
        | Command::Deref(_)
        | Command::Backup(_)
        | Command::Doctor(_)
        | Command::Boot(_)
        | Command::Install(_)
        | Command::Wrap(_)
        | Command::Logs(_)
        | Command::Audit(_)
        | Command::Governance(_)
        | Command::VerifyReflectionChain(_)
        | Command::VerifySignedEventsChain(_)
        | Command::VerifyAuditTrail(_)
        | Command::ExportForensicBundle(_)
        | Command::VerifyForensicBundle(_)
        | Command::ExportReflections(_)
        | Command::WakeHub(_)
        | Command::WakeListen(_)
        | Command::Calibrate(_)
        | Command::KgQuery(_)
        | Command::FindPaths(_)
        | Command::Lineage(_)
        | Command::RecallObservations(_)
        | Command::Expand(_)
        | Command::CheckDuplicate(_)
        | Command::Replay(_)
        | Command::ListSubscriptions(_)
        | Command::SubscriptionReplay(_)
        | Command::SubscriptionDlqList(_)
        | Command::Inbox(_)
        | Command::KgTimeline(_)
        | Command::EntityGetByAlias(_)
        | Command::DependentsOfInvalidated(_)
        | Command::ReflectionOrigin(_)
        | Command::QuotaStatus(_)
        | Command::Cost(_)
        | Command::Witness(_)
        | Command::A2a(_)
        | Command::Features => false,
        // H-7: mutating `ai-memory re-seal` updates `memories`/`archived_memories`
        // and MUST arm SQLite row_attestations when `!dry_run`.
        Command::ReSeal(a) => !a.dry_run,
        #[cfg(feature = "sal")]
        Command::Migrate(_) | Command::SchemaInit(_) => false,
        #[cfg(feature = "bench-cli")]
        Command::Bench(_) => false,
    }
}

/// Returns `true` when `cmd` carries an explicit PostgreSQL `--store-url`
/// argument so SQLite pre-arming is skipped for that invocation (`S3-P0-4`).
/// Exhaustive over `Command` (no wildcard) so future subcommands carrying
/// `--store-url` cannot silently bypass PostgreSQL detection.
fn command_explicit_pg_store_url(cmd: &Command) -> bool {
    let url: Option<&str> = match cmd {
        #[cfg(feature = "sal")]
        Command::Serve(a) => a.store_url.as_deref(),
        #[cfg(not(feature = "sal"))]
        Command::Serve(_) => None,
        #[cfg(feature = "sal")]
        Command::Curator(a) => a.store_url.as_deref(),
        #[cfg(not(feature = "sal"))]
        Command::Curator(_) => None,
        #[cfg(feature = "sal")]
        Command::UndoEdit(a) => a.store_url.as_deref(),
        #[cfg(not(feature = "sal"))]
        Command::UndoEdit(_) => None,
        #[cfg(feature = "sal")]
        Command::SchemaInit(a) => a.store_url.as_deref(),
        #[cfg(feature = "sal")]
        Command::Migrate(_) => None,

        Command::Quarantine(a) => a.store_url.as_deref(),
        Command::Reown(a) => a.store_url.as_deref(),
        #[cfg(feature = "sal")]
        Command::Stop(a) => a.store_url.as_deref(),
        #[cfg(not(feature = "sal"))]
        Command::Stop(_) => None,
        Command::Import(a) => a.store_url.as_deref(),
        Command::Export(a) => a.store_url.as_deref(),
        Command::RecoverPreviousSession(a) => a.store_url.as_deref(),
        Command::SwarmRewind(a) => a.store_url.as_deref(),
        Command::Backup(a) => a.store_url.as_deref(),
        Command::Restore(a) => a.store_url.as_deref(),
        Command::Keys(a) => a.store_url.as_deref(),
        Command::Cost(a) => a.store_url.as_deref(),
        Command::ReSeal(a) => a.store_url.as_deref(),
        Command::VerifyAuditTrail(a) => a.store_url.as_deref(),
        Command::VerifySignedEventsChain(a) => a.store_url.as_deref(),
        Command::Witness(a) => match &a.action {
            crate::cli::witness::WitnessAction::Push(p) => p.store_url.as_deref(),
            crate::cli::witness::WitnessAction::Verify(v) => v.store_url.as_deref(),
        },
        Command::Audit(a) => match &a.action {
            crate::cli::audit::AuditAction::VerifyRows(v) => v.store_url.as_deref(),
            crate::cli::audit::AuditAction::BootstrapNode(b) => b.store_url.as_deref(),
            crate::cli::audit::AuditAction::Verify(_)
            | crate::cli::audit::AuditAction::Tail(_)
            | crate::cli::audit::AuditAction::Path
            | crate::cli::audit::AuditAction::Show(_)
            | crate::cli::audit::AuditAction::RestoreAttest(_)
            | crate::cli::audit::AuditAction::ReAnchor(_) => None,
        },
        Command::Identity(a) => match &a.action {
            crate::cli::identity::IdentityAction::HubCache(h) => h.store_url.as_deref(),
            crate::cli::identity::IdentityAction::Delegate { store_url, .. } => {
                store_url.as_deref()
            }
            crate::cli::identity::IdentityAction::Generate { .. }
            | crate::cli::identity::IdentityAction::Import { .. }
            | crate::cli::identity::IdentityAction::List
            | crate::cli::identity::IdentityAction::ExportPub { .. }
            | crate::cli::identity::IdentityAction::EnrollLineage { .. }
            | crate::cli::identity::IdentityAction::Succeed { .. }
            | crate::cli::identity::IdentityAction::RegisterRecoveryKey { .. }
            | crate::cli::identity::IdentityAction::RecoverPrepare { .. }
            | crate::cli::identity::IdentityAction::SignRecovery { .. }
            | crate::cli::identity::IdentityAction::Recover { .. } => None,
        },
        Command::Agents(a) => match a.action.as_ref() {
            Some(
                crate::cli::agents::AgentsAction::BindApiKey { store_url, .. }
                | crate::cli::agents::AgentsAction::RevokeApiKey { store_url, .. },
            ) => store_url.as_deref(),
            Some(
                crate::cli::agents::AgentsAction::List
                | crate::cli::agents::AgentsAction::Register { .. }
                | crate::cli::agents::AgentsAction::BindKey { .. }
                | crate::cli::agents::AgentsAction::BindChallenge { .. }
                | crate::cli::agents::AgentsAction::RevokeSubkeyCert { .. }
                | crate::cli::agents::AgentsAction::RevokeKey { .. }
                | crate::cli::agents::AgentsAction::EnrollSubkeyCert { .. }
                | crate::cli::agents::AgentsAction::SubkeyCerts { .. },
            )
            | None => None,
        },

        // Subcommands without a `--store-url` argument:
        Command::Mcp { .. }
        | Command::Store(_)
        | Command::Update(_)
        | Command::Recall(_)
        | Command::Search(_)
        | Command::Get(_)
        | Command::List(_)
        | Command::Delete(_)
        | Command::Promote(_)
        | Command::Forget(_)
        | Command::Link(_)
        | Command::Consolidate(_)
        | Command::Gc
        | Command::Stats
        | Command::Namespaces
        | Command::Namespace(_)
        | Command::Config(_)
        | Command::Resolve(_)
        | Command::Shell
        | Command::Sync(_)
        | Command::SyncDaemon(_)
        | Command::AutoConsolidate(_)
        | Command::Completions(_)
        | Command::Man
        | Command::Mine(_)
        | Command::Archive(_)
        | Command::Links(_)
        | Command::Tls(_)
        | Command::Capability(_)
        | Command::Offload(_)
        | Command::Deref(_)
        | Command::Rules(_)
        | Command::ModelAttest(_)
        | Command::EpochApply(_)
        | Command::Pending(_)
        | Command::Doctor(_)
        | Command::Boot(_)
        | Command::Install(_)
        | Command::Wrap(_)
        | Command::Logs(_)
        | Command::Governance(_)
        | Command::VerifyReflectionChain(_)
        | Command::ExportForensicBundle(_)
        | Command::VerifyForensicBundle(_)
        | Command::ExportReflections(_)
        | Command::Watch(_)
        | Command::WakeHub(_)
        | Command::WakeListen(_)
        | Command::Atomise(_)
        | Command::Persona(_)
        | Command::Calibrate(_)
        | Command::Skill(_)
        | Command::Share(_)
        | Command::KgQuery(_)
        | Command::FindPaths(_)
        | Command::Lineage(_)
        | Command::RecallObservations(_)
        | Command::Expand(_)
        | Command::CheckDuplicate(_)
        | Command::Reembed(_)
        | Command::Replay(_)
        | Command::Reflect(_)
        | Command::Subscribe(_)
        | Command::Unsubscribe(_)
        | Command::ListSubscriptions(_)
        | Command::SubscriptionReplay(_)
        | Command::SubscriptionDlqList(_)
        | Command::Notify(_)
        | Command::A2a(_)
        | Command::CaptureTurn(_)
        | Command::Inbox(_)
        | Command::IngestMultistep(_)
        | Command::KgInvalidate(_)
        | Command::KgTimeline(_)
        | Command::EntityRegister(_)
        | Command::EntityGetByAlias(_)
        | Command::DependentsOfInvalidated(_)
        | Command::ReflectionOrigin(_)
        | Command::QuotaStatus(_)
        | Command::Init(_)
        | Command::Features => None,
        #[cfg(feature = "bench-cli")]
        Command::Bench(_) => None,
    };
    url.is_some_and(crate::store_url::is_postgres_url)
}

#[allow(dead_code)]
fn _imports_in_use(_: Instant, _: Duration) {}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
use crate::cli::test_utils::TestEnv;
#[cfg(test)]
use crate::config::FeatureTier;
#[cfg(test)]
use crate::embeddings::Embedder;
#[cfg(test)]
pub(crate) use crate::federation::pull_cursor::validate_pull_cursor;
#[cfg(test)]
use crate::handlers::{ApiKeyState, AppState, Db};
#[cfg(test)]
use crate::hnsw;
#[cfg(test)]
use crate::tls;
#[cfg(all(test, feature = "bench-cli"))]
use bench_cmd::cmd_bench;
#[cfg(test)]
use bench_cmd::dispatch_recover_previous_session;
#[cfg(all(test, feature = "sal-postgres"))]
use builders::verify_audit_trail_postgres;
#[cfg(test)]
use builders::{run_verify_audit_trail, sqlite_store_url_to_path};
#[cfg(test)]
use clap::Parser as _;
#[cfg(test)]
use constants::{
    FINAL_CERTIFICATION_TIMEOUT, FamilyEmbeddingsCache, classify_server_failure, fatal_shutdown,
};
#[cfg(test)]
pub(crate) use governance_hooks::route_or_block_escalated_write;
#[cfg(test)]
use governance_hooks::{
    governance_consultation_refusal_reason, governance_consultation_unavailable,
    governance_consultation_unavailable_inner,
};
#[cfg(test)]
use security_gates::tls_bind_guard;
#[cfg(test)]
use std::path::Path;
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(feature = "sal-postgres")]
pub(crate) use store_factory::resolve_configured_embedding_dim_value;
#[cfg(all(test, feature = "sal"))]
use store_factory::{Edi, build_store_handle, resolve_configured_embedding_dim};
#[cfg(test)]
use supervisors::{
    BlockingTaskGuard, run_sqlite_embedding_space_boot_maintenance,
    spawn_family_embedding_precompute_if_enabled, spawn_sqlite_fold_loop_if_enabled,
    spawn_tracked_blocking,
};
#[cfg(all(test, feature = "sal"))]
use supervisors::{spawn_postgres_fold_loop_if_enabled, spawn_postgres_maintenance_loop_with_ctx};
#[cfg(test)]
use sync_daemon::urlencoding_minimal;
#[cfg(test)]
use tls_posture::{
    api_key_bind_guard, boot_security_posture_warnings, cert_peer_binding_boot_warnings,
    require_api_key_strict_value, resolve_local_material,
};
#[cfg(test)]
use tokio::sync::{Mutex, Notify};
#[cfg(test)]
use tokio::task::JoinHandle;

#[cfg(test)]
fn env_var_lock() -> std::sync::MutexGuard<'static, ()> {
    crate::identity::agent_id_env_test_lock()
}

/// FBL-22 (v1.0.0) — postgres-backed `serve` had NO periodic maintenance: the
/// gc / archive-purge / lease-sweep loops spawned by `bootstrap_serve` all bind
/// the local sqlite `Db` mutex and call rusqlite free-functions, so on a
/// `--store-url postgres://…` daemon they ticked against the placeholder sqlite
/// DB while the pg corpus's expired rows / stale archives / expired leases
/// accumulated unbounded (the `docs/reference/ARCHITECTURE_REFERENCE.md` "GC runs every 30 minutes; expired
/// memories are archived before deletion" contract was silently false on pg).
/// Only `spawn_postgres_fold_loop_if_enabled` had a pg twin.
///
/// This spawns the pg maintenance loop (mirroring the sqlite serve bootstrap)
/// so the SAL trait methods that already exist —
/// [`crate::store::MemoryStore::run_gc`],
/// [`crate::store::MemoryStore::retention_purge`] (an unset bound deletes no
/// archived row, #9945), and
/// [`crate::store::MemoryStore::lease_sweep_expired`] — are driven on the
/// `GC_INTERVAL_SECS` cadence, one [`pg_maintenance_tick`] per interval
/// (#10009). Paced + resumable (one chunked pass per tick per
/// the fleet-manageability doctrine); a failure of any leg is WARNed and never
/// aborts the loop (degrade, never corrupt). Fold-before-gc parity with the
/// sqlite loop + the admin HTTP path (`handlers::admin`): the recall-access
/// fold runs first so an unfolded TTL extension is applied before eviction is
/// evaluated. Spawns onto `task_handles` only for the postgres backend; the
/// backend/gate decision is split out of `bootstrap_serve` (mirroring
/// `spawn_postgres_fold_loop_if_enabled`) so it is unit-testable with any
/// `MemoryStore` without a live-PG boot.
#[cfg(all(test, feature = "sal"))]
fn spawn_postgres_maintenance_loop_if_enabled(
    task_handles: &mut Vec<JoinHandle<()>>,
    backend: crate::handlers::StorageBackend,
    app: &AppState,
    archive_on_gc: bool,
    archive_max_days: Option<crate::validate::RetentionDays>,
) {
    let admin =
        crate::store::CallerContext::for_admin(crate::identity::sentinels::DAEMON_PRINCIPAL);
    spawn_postgres_maintenance_loop_with_ctx(
        task_handles,
        backend,
        app,
        admin,
        archive_on_gc,
        archive_max_days,
    );
}

/// Resolve a federation per-item signature flag (`AI_MEMORY_FED_REQUIRE_WRITE_SIG`
/// / `AI_MEMORY_FED_REQUIRE_SIGNAL_SIG`) via `federation::receive_auth`.
#[must_use]
pub fn resolve_federation_sig_flag(raw: Option<&str>, default_on: bool) -> bool {
    crate::federation::receive_auth::resolve_fed_sig_flag_value(raw, default_on)
}

#[cfg(test)]
#[path = "daemon_runtime_shutdown_tests.rs"]
mod daemon_runtime_shutdown_tests;

#[cfg(all(test, feature = "sal-postgres"))]
#[path = "daemon_runtime_1579_tests.rs"]
mod daemon_runtime_1579_tests;

#[cfg(test)]
#[path = "daemon_runtime_10292_tests.rs"]
mod daemon_runtime_10292_tests;
#[cfg(test)]
#[allow(deprecated)] // DOC-6: tests intentionally exercise legacy AppConfig flat fields
mod unit_tests;

#[cfg(test)]
#[allow(deprecated)] // DOC-6: tests intentionally exercise legacy AppConfig flat fields
mod security_posture_tests;

#[cfg(test)]
#[allow(deprecated)] // DOC-6: tests intentionally exercise legacy AppConfig flat fields
mod federation_startup_tests;

#[cfg(test)]
#[allow(deprecated)] // DOC-6: tests intentionally exercise legacy AppConfig flat fields
mod config_mtls_tests;

#[cfg(test)]
#[allow(deprecated)] // DOC-6: tests intentionally exercise legacy AppConfig flat fields
mod providers_audit_tests;

#[cfg(test)]
mod escalate_producer_2991_tests;

/// #3521 — boot-path DEGRADE arms (per-module coverage floor).
///
/// Every arm pinned here is a "the derived artifact is unavailable, keep
/// the durable corpus serving" decision. The ANN seed set is exactly the
/// place where a boot that hard-failed (or, worse, seeded a partial graph)
/// would cost an operator their corpus availability.
///
/// The sibling at-rest passphrase-posture pin lives in
/// `tests/cov_daemon_passphrase_posture_3521.rs`: it mutates the
/// process-global environment, which `scripts/check-test-env-lock.sh` arm
/// (d) (issue #3475) requires to happen in its OWN test binary rather than
/// in the shared lib test binary whose cases run on parallel threads.
#[cfg(test)]
mod cov_boot_degrade_arms_3521 {
    #[cfg(feature = "sal")]
    use super::build_curator_store;
    use super::{load_boot_index_entries, reject_url_shaped_db_path};
    #[cfg(feature = "sal")]
    use crate::config::AppConfig;
    use std::path::Path;

    /// `--db` is a SQLite FILE PATH. A URL-shaped value is refused before
    /// anything is opened or created — and the refusal REDACTS the
    /// userinfo password (#1579 A3 / CWE-532), because the most likely
    /// way this fires is an operator pasting a live postgres DSN.
    #[test]
    fn url_shaped_db_path_is_refused_with_the_password_redacted() {
        let err = reject_url_shaped_db_path(Path::new(
            "postgres://ai_memory:sup3r-s3cret@db.internal:5432/corpus",
        ))
        .expect_err("a URL-shaped --db must be refused")
        .to_string();
        assert!(
            !err.contains("sup3r-s3cret"),
            "the refusal must never echo the password back to the terminal"
        );
        assert!(
            err.contains("--store-url"),
            "the refusal must name the flag that DOES take a URL; got: {err}"
        );
        reject_url_shaped_db_path(Path::new("/var/lib/ai-memory/memory.db"))
            .expect("an ordinary filesystem path passes through");
    }

    /// A database the daemon cannot open leaves the semantic index COLD
    /// (`None`) rather than aborting boot or seeding a partial graph.
    /// Recall degrades to keyword; nothing is lost, because every vector
    /// is regenerable from the durable text.
    #[test]
    fn unopenable_db_leaves_the_boot_index_cold() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // A path whose PARENT does not exist: `db::open` cannot create it.
        let missing = tmp.path().join("no-such-dir").join("cold-3521.db");
        assert!(
            load_boot_index_entries(&missing, "sp-3521", 384).is_none(),
            "an unopenable DB must leave the index cold, never panic or seed"
        );
    }

    /// The happy path over an empty corpus yields an EMPTY seed set, not
    /// `None` — "no rows" and "could not read" are different answers and
    /// the caller distinguishes them.
    #[test]
    fn empty_corpus_yields_an_empty_seed_set_not_a_failure() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db = tmp.path().join("warm-3521.db");
        let _conn = crate::db::open(&db).expect("db::open");
        let entries =
            load_boot_index_entries(&db, "sp-3521", 384).expect("an openable DB must answer");
        assert!(
            entries.is_empty(),
            "an empty corpus seeds nothing; got {} entries",
            entries.len()
        );
    }

    /// The curator's SAL store handle is built with NO embedder, so the
    /// postgres adapter must take the non-auto-migrate connect path
    /// (#2567): a curator that auto-migrated the embedding dimension
    /// would NULL every stored vector with nothing able to regenerate
    /// them. Skipped when no live Postgres is configured.
    #[cfg(all(feature = "sal", feature = "sal-postgres"))]
    #[tokio::test]
    async fn curator_store_handle_connects_postgres_without_an_embedder() {
        let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
            eprintln!("AI_MEMORY_TEST_POSTGRES_URL unset — skipping live-pg curator store build");
            return;
        };
        let tmp = tempfile::tempdir().expect("tempdir");
        let db = tmp.path().join("curator-handle-3521.db");
        let cfg = AppConfig::default();
        let store = build_curator_store(Some(&url), &db, &cfg)
            .await
            .expect("curator store handle builds against the configured postgres store");
        assert!(
            store
                .capabilities()
                .contains(crate::store::Capabilities::DURABLE),
            "a postgres-backed curator handle must be durable"
        );
    }

    /// With no store URL on any channel the curator handle falls back to
    /// the local SQLite `--db` file — the pre-#1548 behaviour.
    #[cfg(feature = "sal")]
    #[tokio::test]
    async fn curator_store_handle_falls_back_to_the_local_sqlite_db() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db = tmp.path().join("curator-sqlite-3521.db");
        let cfg = AppConfig::default();
        let store = build_curator_store(None, &db, &cfg)
            .await
            .expect("curator store handle builds over the local sqlite file");
        assert!(
            store
                .capabilities()
                .contains(crate::store::Capabilities::DURABLE),
            "the sqlite-backed curator handle must be durable"
        );
    }
}

#[cfg(test)]
mod cov_cli_dispatch_arms_3521_tests;

#[cfg(test)]
mod command_explicit_pg_store_url_10830_tests {
    use super::*;

    #[test]
    fn command_explicit_pg_store_url_detects_nested_subcommands_10830() {
        const PG_URL: &str = "postgres://db.invalid/aimem";
        const TEST_AGENT: &str = "ai:test-10830";

        let bind_cmd = Command::Agents(crate::cli::agents::AgentsArgs {
            action: Some(crate::cli::agents::AgentsAction::BindApiKey {
                agent_id: TEST_AGENT.to_string(),
                token: None,
                token_file: None,
                store_url: Some(PG_URL.to_string()),
            }),
        });
        assert!(command_explicit_pg_store_url(&bind_cmd));

        let revoke_cmd = Command::Agents(crate::cli::agents::AgentsArgs {
            action: Some(crate::cli::agents::AgentsAction::RevokeApiKey {
                agent_id: TEST_AGENT.to_string(),
                store_url: Some(PG_URL.to_string()),
            }),
        });
        assert!(command_explicit_pg_store_url(&revoke_cmd));

        let delegate_cmd = Command::Identity(crate::cli::identity::IdentityArgs {
            key_dir: None,
            action: crate::cli::identity::IdentityAction::Delegate {
                store_url: Some(PG_URL.to_string()),
                agent_id: Some(TEST_AGENT.to_string()),
                scope: crate::identity::hub_delegation::A2A_HUB_SCOPE.to_string(),
                hub_id: crate::wake_hub::DEFAULT_HUB_ID.to_string(),
                ttl_secs: crate::cli::identity_delegate::DEFAULT_DELEGATION_TTL_SECS,
                out: None,
            },
        });
        assert!(command_explicit_pg_store_url(&delegate_cmd));

        let sqlite_bind = Command::Agents(crate::cli::agents::AgentsArgs {
            action: Some(crate::cli::agents::AgentsAction::BindApiKey {
                agent_id: TEST_AGENT.to_string(),
                token: None,
                token_file: None,
                store_url: Some("sqlite:///var/lib/ai-memory/local.db".to_string()),
            }),
        });
        assert!(!command_explicit_pg_store_url(&sqlite_bind));

        let list_agents = Command::Agents(crate::cli::agents::AgentsArgs {
            action: Some(crate::cli::agents::AgentsAction::List),
        });
        assert!(!command_explicit_pg_store_url(&list_agents));
    }

    #[test]
    fn reseal_arms_cli_sqlite_row_attest_when_not_dry_run_h7() {
        let mutating = Command::ReSeal(crate::cli::reseal::ReSealArgs {
            target_version: "v3".to_string(),
            agent_id: None,
            key_dir: None,
            store_url: None,
            dry_run: false,
            json: false,
        });
        assert!(
            needs_cli_sqlite_row_attest_arm(&mutating),
            "H-7: mutating re-seal must arm SQLite row_attestations"
        );
        let dry = Command::ReSeal(crate::cli::reseal::ReSealArgs {
            target_version: "v3".to_string(),
            agent_id: None,
            key_dir: None,
            store_url: None,
            dry_run: true,
            json: false,
        });
        assert!(
            !needs_cli_sqlite_row_attest_arm(&dry),
            "H-7: dry-run re-seal must remain read-only without arming"
        );
    }
}
