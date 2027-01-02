// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Operational/diagnostic CLI subcommand dispatch (`Bench`..`Cost`) extracted from `src/daemon_runtime.rs`.

use std::path::PathBuf;

use anyhow::Result;

use crate::cli;
use crate::config::AppConfig;

#[cfg(feature = "bench-cli")]
use super::bench_cmd::cmd_bench;
use super::bench_cmd::dispatch_recover_previous_session;
use super::boot_env::init_tracing;
use super::builders::run_verify_audit_trail;
use super::cli_command::Command;
use super::cli_subargs::GovernanceAction;
use super::dispatch;
#[cfg(feature = "sal")]
use super::serve::cmd_migrate;
#[cfg(feature = "sal")]
use super::store_factory::resolve_configured_embedding_dim;

/// Dispatch operational and diagnostic CLI subcommands (`Bench`..`Cost`,
/// excluding `Command::WakeHub`, which stays in `daemon_runtime::run`).
#[allow(clippy::too_many_lines)]
pub(super) async fn dispatch_ops_command(
    cmd: Command,
    db_path: PathBuf,
    db_was_explicit: bool,
    app_config: &AppConfig,
    audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
    j: bool,
    cli_agent_id: Option<String>,
) -> Result<()> {
    match cmd {
        #[cfg(feature = "bench-cli")]
        Command::Bench(a) => cmd_bench(&a),
        #[cfg(feature = "sal")]
        Command::Migrate(a) => cmd_migrate(&a).await,
        #[cfg(feature = "sal")]
        Command::SchemaInit(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #1882 — resolve the default embedding dim from the SAME
            // config-driven source `serve` uses (`resolve_configured_embedding_dim`
            // against the effective tier). When the operator omits
            // `--embedding-dim`, `schema-init` provisions exactly the dim
            // the daemon will produce, so a fresh default deploy triggers
            // no boot-time column ALTER (and thus no cross-process
            // cached-plan invalidation). `None` = keyword / no embedder →
            // `run` falls back to `DEFAULT_EMBEDDING_DIM`, matching the
            // daemon's `connect_with_dim` (non-auto-migrate) keyword arm.
            let tier_config = app_config.effective_tier(None).config();
            let config_default_dim = resolve_configured_embedding_dim(app_config, &tier_config);
            cli::schema_init::run(&a, config_default_dim, &mut out).await
        }
        Command::Doctor(a) => {
            // P7 / R7. The doctor never migrates (its one health-pass write
            // is the #4121 refused-probe audit row); it never sets
            // `needs_checkpoint`. We compute the exit code from the
            // overall severity and propagate it via the process-exit
            // path below so callers (CI, ops scripts) can branch on it.
            //
            // The remote mode uses `reqwest::blocking::Client` which
            // panics when dropped on a tokio runtime thread, so the
            // entire doctor pass runs inside `spawn_blocking`.
            let db_path_doctor = db_path.clone();
            // v1.0.0 #2555 — `--repair-schema-version <N>` bypasses the health
            // pass entirely (same short-circuit shape as `--posture` /
            // `--tokens` below) and is the ONE doctor path that WRITES the
            // database. Snapshot-first + postgres-refused; see
            // `cli::doctor::run_repair_schema_version`.
            if let Some(target) = a.repair_schema_version {
                let stdout = std::io::stdout();
                let stderr = std::io::stderr();
                let mut so = stdout;
                let mut se = stderr;
                let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                let exit =
                    cli::doctor::run_repair_schema_version(&db_path_doctor, target, &mut out)?;
                std::process::exit(exit);
            }
            // v1.0.0 §5.3 (3x7 cutline ruling) — `--posture <name>` bypasses
            // the regular health pass entirely (same short-circuit shape as
            // `--tokens` / `--hooks` below). Machine-checks the RESOLVED
            // process configuration (env + build features + parsed peer
            // config) against a named certified posture. #3553: the ONE
            // thing it reads from the store is the live `PRAGMA synchronous`
            // on its own read-only connection (best-effort; absent store →
            // the row says "not observed"). Exits non-zero on any deviation.
            if let Some(posture) = a.posture.clone() {
                let stdout = std::io::stdout();
                let stderr = std::io::stderr();
                let mut so = stdout;
                let mut se = stderr;
                let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                #[cfg(feature = "sal")]
                let cli_store_url = a.store_url.as_deref();
                #[cfg(not(feature = "sal"))]
                let cli_store_url: Option<&str> = None;
                let exit = cli::doctor::run_posture_with_store_url(
                    &posture,
                    a.json,
                    Some(db_path_doctor.as_path()),
                    cli_store_url,
                    &mut out,
                )?;
                std::process::exit(exit);
            }
            // v0.6.4-004 — `--tokens` (and its alias `--raw-table`) bypass
            // the regular health pass. Routes to a dedicated tokens
            // reporter that consumes `crate::sizes::tool_sizes()` and
            // `crate::profile::Family::for_tool` to roll up cost.
            if a.tokens || a.raw_table {
                let stdout = std::io::stdout();
                let stderr = std::io::stderr();
                let mut so = stdout;
                let mut se = stderr;
                let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                let exit = cli::doctor::run_tokens(
                    cli::doctor::TokensArgs {
                        json: a.json,
                        raw_table: a.raw_table,
                        profile: a.profile,
                        hooks: a.hooks,
                    },
                    &mut out,
                )?;
                std::process::exit(exit);
            }
            // v0.7-G3 — `--hooks` standalone routes to the hook
            // executor metrics reporter. Same dispatch shape as
            // `--tokens` so both share the "tokens reporter
            // bucket" the G3 prompt called out.
            if a.hooks {
                let stdout = std::io::stdout();
                let stderr = std::io::stderr();
                let mut so = stdout;
                let mut se = stderr;
                let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                let exit = cli::doctor::run_hooks(
                    cli::doctor::HooksReportArgs { json: a.json },
                    &mut out,
                )?;
                std::process::exit(exit);
            }
            let args = cli::doctor::DoctorArgs {
                remote: a.remote,
                json: a.json || j,
                fail_on_warn: a.fail_on_warn,
                agent_id: cli_agent_id.clone(),
                #[cfg(feature = "sal")]
                store_url: a.store_url,
                #[cfg(not(feature = "sal"))]
                store_url: None,
                // #2815 — transport-auth knobs for the `--remote` fleet path.
                // Inert (and byte-identical to the pre-#2815 client) when the
                // operator passes none of them.
                ca_cert: a.ca_cert,
                client_cert: a.client_cert,
                client_key: a.client_key,
                api_key: a.api_key,
                api_key_file: a.api_key_file,
            };
            let join = dispatch::run_doctor_health_pass(db_path_doctor, args).await;
            match join {
                Ok(Ok(0)) => Ok(()),
                Ok(Ok(code)) => std::process::exit(code),
                Ok(Err(e)) => Err(e),
                Err(e) => Err(anyhow::anyhow!("doctor task join failed: {e}")),
            }
        }
        Command::Boot(mut a) => {
            dispatch::run_boot(&db_path, &mut a, j, cli_agent_id.as_deref(), app_config)
        }
        Command::Install(a) => {
            dispatch::with_cli_output(|out| cli::install::run(&a, cli_agent_id.as_deref(), out))
        }
        Command::Wrap(a) => {
            // Issue #487 PR-6. Pure-Rust cross-platform replacement for
            // the bash / PowerShell wrappers PR-1 shipped in the
            // integration recipes. Runs boot in-process, builds the
            // system message, spawns the wrapped agent, and propagates
            // the agent's exit code via std::process::exit.
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            let code = cli::wrap::run(&db_path, &a, app_config, &mut out)?;
            if code == 0 {
                Ok(())
            } else {
                std::process::exit(code);
            }
        }
        Command::Logs(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| cli::logs::run(a, app_config, out))
        }
        Command::Audit(mut a) => {
            if let cli::audit::AuditAction::VerifyRows(ref mut vr) = a.action {
                vr.json |= j;
            }
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #3429 / #10830 — hand the audit verbs the ONE resolved store path
            // plus `db_was_explicit` so `restore-attest` (`DR-P0-1`) and
            // `audit verify-rows` (`S3-P0-4`) can refuse `--db` + `--store-url`
            // / `AI_MEMORY_STORE_URL` conflicts.
            match cli::audit::run_with_db_explicit(
                &db_path,
                db_was_explicit,
                a,
                app_config,
                &mut out,
            )? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Governance(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match a.action {
                GovernanceAction::MigrateToPermissions(args) => {
                    cli::governance_migrate::run(args, &mut out)
                }
                GovernanceAction::InstallDefaults(args) => {
                    cli::governance_install_defaults::run(&db_path, args, &mut out)
                }
                GovernanceAction::CheckAction(args) => {
                    cli::governance_check_action::run(&db_path, &args, &mut out)
                }
            }
        }
        Command::VerifyReflectionChain(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match cli::verify::run(&db_path, &a, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::VerifySignedEventsChain(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #10074 (S-8) — the pin verifies; `--mint-legacy-cutoff` mints.
            let r = cli::verify_signed_events::dispatch(
                &db_path,
                &a,
                app_config,
                audit_pubkey,
                &mut out,
            );
            match r.await? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Witness(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            let r = cli::witness::dispatch(
                &db_path,
                &a,
                cli_agent_id.as_deref(),
                j,
                app_config,
                audit_pubkey,
                &mut out,
            );
            match r.await? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::VerifyAuditTrail(a) => {
            // v1.0.0 pg-parity PR-B — routes to the postgres twin when
            // `--store-url` (or the #1927 non-argv channel) resolves to a
            // `postgres://` DSN, else the sqlite path. Exit-code contract
            // is identical on both backends.
            match run_verify_audit_trail(&db_path, &a, app_config, audit_pubkey).await? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::ExportForensicBundle(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match cli::export::export(&db_path, &a, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::VerifyForensicBundle(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match cli::export::verify(&a, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::ExportReflections(mut a) => {
            // #3411 — honour global `--json` as `--format json`.
            crate::cli::json_contract::apply_global_json_to_format(&mut a.format, j, "md", "json");
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match cli::commands::export_reflections::run(&db_path, &a, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::RecoverPreviousSession(a) => {
            let code = dispatch_recover_previous_session(&a, &db_path, app_config).await?;
            match code {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Watch(a) => {
            // Thin delegate — output-routing (sink-vs-stdout) + the
            // `Notify`→`AtomicBool` shutdown bridge live in
            // `cli::watch::dispatch` (extracted from this module, #1978
            // coverage / #2088 precedent).
            init_tracing();
            cli::watch::dispatch(&db_path, &a, cli_agent_id.as_deref()).await
        }
        Command::WakeListen(a) => {
            // A long-lived console command: its `tracing` output IS the
            // operator's channel for reconnects and hook failures.
            init_tracing();
            cli::wake_listen::dispatch(&db_path, &a, app_config, cli_agent_id.as_deref()).await
        }
        Command::Atomise(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match cli::commands::atomise::run(
                &db_path,
                &a,
                app_config,
                cli_agent_id.as_deref(),
                &mut out,
            )? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Persona(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // v0.7.0 QW-2 — the CLI deliberately runs WITHOUT a live
            // LLM client. `--regenerate` requires one; we surface the
            // documented "install Ollama" hint via exit code 2 rather
            // than spinning up a transient OllamaClient here. Operators
            // who want the regenerate path call `memory_persona_generate`
            // through MCP (where the daemon already owns the LLM).
            match cli::commands::persona::run(&db_path, &a, None, None, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Calibrate(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // v0.7.0 Form 5 (issue #758) — calibration driver.
            // Currently dispatches `calibrate confidence`; future
            // subcommands (e.g. `calibrate recall`) layer on alongside.
            match a.subcommand {
                cli::commands::calibrate_confidence::CalibrateSubcommand::Confidence(ref conf) => {
                    match cli::commands::calibrate_confidence::run(
                        &db_path,
                        conf,
                        cli_agent_id.as_deref(),
                        &mut out,
                    )? {
                        0 => Ok(()),
                        code => std::process::exit(code),
                    }
                }
            }
        }
        Command::Skill(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // v0.7.0 Cluster E API-2 (issue #767) — `ai-memory skill
            // <subcommand>`. The CLI dispatches with `active_keypair =
            // None` to match the existing CLI convention (Persona /
            // Calibrate also run without daemon-side ambient state).
            // Operators who want signed skill registers/exports/promotes
            // hit the MCP / HTTP surface where the daemon owns the
            // keypair; the CLI surface stays unsigned by design so
            // shell scripts can drive skills without re-implementing
            // the keypair-load ceremony.
            match cli::commands::skill::run(&db_path, &a, None, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Share(a) => {
            dispatch::with_cli_output(|out| cli::share::cmd_share(&db_path, &a, out))
        }
        // v0.7.0 ARCH-3 / FX-12 — MCP/CLI parity build-out. Each
        // dispatch arm wraps the same substrate primitive the MCP tool
        // consumes; wire envelope is byte-equal across MCP / HTTP /
        // CLI. See `docs/v0.7.0/arch-3-mcp-cli-parity-audit.md`.
        Command::KgQuery(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::kg_query::cmd_kg_query(&db_path, &a, out)
            })
        }
        Command::FindPaths(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::find_paths::cmd_find_paths(&db_path, &a, out)
            })
        }
        Command::Lineage(a) => {
            dispatch::with_cli_output(|out| cli::commands::lineage::cmd_lineage(&db_path, &a, out))
        }
        Command::RecallObservations(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::recall_observations::cmd_recall_observations(&db_path, &a, out)
            })
        }
        Command::CheckDuplicate(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::commands::check_duplicate::cmd_check_duplicate(&db_path, &a, app_config, &mut out)
                .await
        }
        Command::Expand(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match cli::commands::expand::cmd_expand(&a, app_config, &db_path, &mut out).await? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Reembed(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // v0.7.0 #1598 — full-corpus vector-space migration.
            // Non-zero exit codes map configuration outcomes
            // (no-embedder / init-failed) like `ai-memory expand`.
            match cli::commands::reembed::cmd_reembed(&db_path, &a, app_config, &mut out).await? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::UndoEdit(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #1727 — NON-DESTRUCTIVE undo of an in-place edit. Builds the
            // SAL store like the curator (--store-url postgres/sqlite, else
            // the --db sqlite path) and routes through the backend-blind
            // `MemoryStore::undo_in_place_edit` trait method. CLI-ONLY by
            // deliberate security design (no MCP tool / HTTP route).
            match cli::commands::undo_edit::cmd_undo_edit(&db_path, &a, app_config, &mut out)
                .await?
            {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Reown(a) => {
            // v0.8.0 #1709/#1720 WS-B B2 + v1.0.0 #3124 R4 — backend routing
            // lives in `cli::reown::dispatch` (qual_10 budget).
            match cli::reown::dispatch(&a, &db_path, app_config, cli_agent_id.as_deref()).await? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Stop(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #1955 R45 — substrate record-stop actuator. Builds the SAL
            // store (--store-url postgres/sqlite, else the --db sqlite
            // path) and routes through the backend-blind
            // `MemoryStore::record_stop` / `record_stop_status`.
            match cli::stop::cmd_stop(&db_path, &a, app_config, &mut out).await? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Replay(a) => {
            dispatch::with_cli_output(|out| cli::commands::replay::cmd_replay(&db_path, &a, out))
        }
        // v0.7.0 ARCH-3 / FX-C3 (batch2) — 16 additional CLI parity
        // dispatch arms. Each wraps the same substrate primitive the
        // MCP tool consumes; wire envelope is byte-equal across MCP /
        // HTTP / CLI. See
        // `docs/v0.7.0/arch-3-mcp-cli-parity-audit.md` §"Added in
        // fix/arch3-mcp-cli-parity-batch2".
        Command::Reflect(a) => {
            dispatch::with_cli_output(|out| cli::commands::reflect::cmd_reflect(&db_path, &a, out))
        }
        Command::A2a(a) => {
            // #10881: `cmd_a2a` uses `reqwest::blocking::Client` for network
            // subcommands (`send`, `watch`, `card`), which panics on drop when
            // executed directly inside an async Tokio runtime context.
            let db_path_owned = db_path.clone();
            let agent_owned = cli_agent_id.clone();
            tokio::task::spawn_blocking(move || {
                dispatch::with_cli_output(|out| {
                    let rc = cli::commands::a2a::cmd_a2a(
                        &db_path_owned,
                        &a,
                        agent_owned.as_deref(),
                        out,
                    )?;
                    if rc != 0 {
                        anyhow::bail!("ai-memory a2a exited with status {rc}");
                    }
                    Ok(())
                })
            })
            .await
            .map_err(|e| anyhow::anyhow!("ai-memory a2a worker task failed: {e}"))?
        }
        Command::Subscribe(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::subscribe::cmd_subscribe(&db_path, &a, cli_agent_id.as_deref(), out)
            })
        }
        Command::Unsubscribe(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::commands::unsubscribe::cmd_unsubscribe(
                &db_path,
                &a,
                cli_agent_id.as_deref(),
                &mut out,
            )
        }
        Command::ListSubscriptions(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::commands::list_subscriptions::cmd_list_subscriptions(
                &db_path,
                &a,
                cli_agent_id.as_deref(),
                &mut out,
            )
        }
        Command::SubscriptionReplay(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::subscription_replay::cmd_subscription_replay(&db_path, &a, out)
            })
        }
        Command::SubscriptionDlqList(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::subscription_dlq_list::cmd_subscription_dlq_list(&db_path, &a, out)
            })
        }
        Command::Notify(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::commands::notify::cmd_notify(
                &db_path,
                &a,
                app_config,
                cli_agent_id.as_deref(),
                &mut out,
            )
        }
        Command::CaptureTurn(a) => {
            // v1.0.0 #3587 U4 — the Stop-hook sink + parity twin. `j` is
            // the global `--json` (json_contract Global).
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::commands::capture_turn::cmd_capture_turn(
                &db_path,
                &a,
                j,
                cli_agent_id.as_deref(),
                &mut out,
            )
        }
        Command::Inbox(a) => {
            // v1.0.0 #3470 — `--wait` blocks on the wake plane (the hub when
            // one is configured, else the bounded backstop poll) and THEN
            // renders exactly what `inbox` renders today. The read itself is
            // unchanged: one funnel, one shape, whether or not you waited.
            cli::commands::inbox::cmd_inbox_waiting(
                &db_path,
                &a,
                app_config,
                cli_agent_id.as_deref(),
            )
            .await
        }
        Command::IngestMultistep(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            let agent = cli_agent_id.as_deref();
            cli::commands::ingest_multistep::cmd_ingest_multistep(&a, app_config, agent, &mut out)
        }
        Command::KgInvalidate(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::kg_invalidate::cmd_kg_invalidate(&db_path, &a, out)
            })
        }
        Command::KgTimeline(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::kg_timeline::cmd_kg_timeline(&db_path, &a, out)
            })
        }
        Command::EntityRegister(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::entity_register::cmd_entity_register(&db_path, &a, out)
            })
        }
        Command::EntityGetByAlias(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::entity_get_by_alias::cmd_entity_get_by_alias(&db_path, &a, out)
            })
        }
        Command::DependentsOfInvalidated(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::commands::dependents_of_invalidated::cmd_dependents_of_invalidated(
                &db_path, &a, &mut out,
            )
        }
        Command::SwarmRewind(a) => {
            cli::commands::swarm_rewind::dispatch(&a, &db_path, app_config, cli_agent_id.as_deref())
                .await
        }
        Command::ReflectionOrigin(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::reflection_origin::cmd_reflection_origin(&db_path, &a, out)
            })
        }
        Command::QuotaStatus(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::quota_status::cmd_quota_status(&db_path, &a, out)
            })
        }
        Command::Cost(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::commands::cost::cmd_cost(&db_path, &a, j, &mut out).await
        }
        Command::ReSeal(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            let code = cli::reseal::run(&db_path, &a, j, &mut out).await?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Command::Serve(_)
        | Command::Mcp { .. }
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
        | Command::Resolve(_)
        | Command::Shell
        | Command::Sync(_)
        | Command::SyncDaemon(_)
        | Command::AutoConsolidate(_)
        | Command::Gc
        | Command::Stats
        | Command::Features
        | Command::Namespaces
        | Command::Namespace(_)
        | Command::Config(_)
        | Command::Export(_)
        | Command::Import(_)
        | Command::Completions(_)
        | Command::Man
        | Command::Mine(_)
        | Command::Archive(_)
        | Command::Links(_)
        | Command::Agents(_)
        | Command::Keys(_)
        | Command::Init(_)
        | Command::Identity(_)
        | Command::Tls(_)
        | Command::Capability(_)
        | Command::Offload(_)
        | Command::Deref(_)
        | Command::Rules(_)
        | Command::Quarantine(_)
        | Command::ModelAttest(_)
        | Command::EpochApply(_)
        | Command::Pending(_)
        | Command::Backup(_)
        | Command::Restore(_)
        | Command::Curator(_)
        | Command::WakeHub(_) => {
            anyhow::bail!("internal dispatch error: command routed to dispatch_ops_command")
        }
    }
}
