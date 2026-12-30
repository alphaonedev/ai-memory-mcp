// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core CLI subcommand dispatch (`Serve`..`Curator`) extracted from `src/daemon_runtime.rs`.

use std::path::PathBuf;

use anyhow::Result;
use clap::CommandFactory;
use clap_complete::generate;

use crate::cli;
use crate::config::AppConfig;

use super::boot_env::init_tracing;
use super::cli_command::{Cli, Command};
use super::dispatch;
use super::serve_entry::serve;
#[cfg(feature = "sal")]
use super::store_factory::{build_curator_store, build_store_handle};

/// Dispatch core CLI subcommands (`Serve`..`Curator`). Returns `Err(cmd)`
/// untouched when `cmd` belongs to `dispatch_ops_command`.
pub(super) async fn dispatch_core_command(
    cmd: Command,
    db_path: PathBuf,
    app_config: &AppConfig,
    j: bool,
    cli_agent_id: Option<String>,
) -> std::result::Result<Result<()>, Command> {
    let is_core = matches!(
        cmd,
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
    );
    if !is_core {
        return Err(cmd);
    }
    Ok(dispatch_core_inner(cmd, db_path, app_config, j, cli_agent_id).await)
}

async fn dispatch_core_inner(
    cmd: Command,
    db_path: PathBuf,
    app_config: &AppConfig,
    j: bool,
    cli_agent_id: Option<String>,
) -> Result<()> {
    match cmd {
        Command::Serve(a) => {
            // #3142's `--db` / `--store-url` mutual exclusion, and the
            // sqlite store-URL binding, are enforced once for every
            // store-URL command in `resolve_store_binding` above.
            serve(db_path, a, app_config).await
        }
        Command::Mcp { tier, profile } => {
            let feature_tier = app_config.effective_tier(tier.as_deref());
            // v0.6.4-001 — resolve profile (CLI/env > config > default core).
            // Surface parse errors to stderr with the diagnostic that
            // ProfileParseError already produces (lists valid profiles +
            // valid families) before exiting.
            let resolved_profile = match app_config.effective_profile(profile.as_deref()) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("ai-memory mcp: invalid profile: {e}");
                    std::process::exit(2);
                }
            };
            dispatch::run_mcp_server_supervised(
                &db_path,
                feature_tier,
                app_config,
                resolved_profile,
            )
            .await
        }
        Command::Store(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::store::run(
                &db_path,
                a,
                j,
                app_config,
                cli_agent_id.as_deref(),
                &mut out,
            )
        }
        Command::Update(a) => {
            dispatch::with_cli_output(|out| cli::update::run(&db_path, &a, j, out))
        }
        Command::Recall(a) => {
            dispatch::with_cli_output(|out| cli::recall::run(&db_path, &a, j, app_config, out))
        }
        Command::Search(a) => {
            dispatch::with_cli_output(|out| cli::search::run(&db_path, &a, j, out))
        }
        Command::Get(a) => {
            dispatch::with_cli_output(|out| cli::crud::cmd_get(&db_path, &a, j, out))
        }
        Command::List(a) => {
            dispatch::with_cli_output(|out| cli::crud::cmd_list(&db_path, &a, j, app_config, out))
        }
        Command::Delete(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::crud::cmd_delete(&db_path, &a, j, cli_agent_id.as_deref(), out)
            })
        }
        Command::Promote(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::promote::cmd_promote(&db_path, &a, j, cli_agent_id.as_deref(), out)
            })
        }
        Command::Forget(a) => {
            dispatch::with_cli_output(|out| cli::forget::cmd_forget(&db_path, &a, j, out))
        }
        Command::Link(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::link::cmd_link(&db_path, &a, j, cli_agent_id.as_deref(), out)
            })
        }
        Command::Consolidate(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::consolidate::run(&db_path, a, j, cli_agent_id.as_deref(), out)
            })
        }
        Command::Resolve(a) => dispatch::with_cli_output(|out| {
            cli::link::cmd_resolve(&db_path, &a, j, cli_agent_id.as_deref(), out)
        }),
        Command::Shell => cli::shell::run(&db_path),
        Command::Sync(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #8912 — non-zero when the destination refused a row.
            match cli::sync::run(&db_path, &a, j, cli_agent_id.as_deref(), &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::SyncDaemon(a) => cli::sync::run_daemon(&db_path, a, cli_agent_id.as_deref()).await,
        Command::AutoConsolidate(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::consolidate::run_auto(&db_path, &a, j, cli_agent_id.as_deref(), out)
            })
        }
        Command::Gc => {
            dispatch::with_cli_output(|out| cli::gc::run_gc(&db_path, j, app_config, out))
        }
        Command::Stats => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| cli::gc::run_stats(&db_path, j, out))
        }
        Command::Features => {
            // #2676 — no DB, no network: pure compile-time report.
            let report = crate::build_features::features_report(j);
            print!("{report}");
            Ok(())
        }
        Command::Namespaces => {
            dispatch::with_cli_output(|out| cli::gc::run_namespaces(&db_path, j, out))
        }
        Command::Namespace(a) => {
            dispatch::with_cli_output(|out| cli::namespace::run(&db_path, a, j, out))
        }
        Command::Config(a) => {
            // v0.7.x (#1146) — enterprise configuration tooling.
            // `ai-memory config migrate` rewrites a legacy v1
            // (flat-field) `config.toml` to the v2 sectioned shape.
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match cli::commands::config::run(&db_path, a, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Export(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #2490 — `export` returns a code so a PARTIAL export exits
            // non-zero (distinctly from a crash) while still emitting the
            // artifact. Mirrors the `Command::Config` precedent above.
            match cli::io::export(&db_path, &a, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Import(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #2490 — non-zero when the bundle could not be faithfully
            // reconstructed at the destination.
            match cli::io::import(&db_path, &a, j, cli_agent_id.as_deref(), &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Completions(a) => {
            generate(
                a.shell,
                &mut Cli::command(),
                "ai-memory",
                &mut std::io::stdout(),
            );
            Ok(())
        }
        Command::Man => {
            let cmd = Cli::command();
            let man = clap_mangen::Man::new(cmd);
            man.render(&mut std::io::stdout())?;
            Ok(())
        }
        Command::Mine(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::io::mine(
                &db_path,
                a,
                j,
                app_config,
                cli_agent_id.as_deref(),
                &mut out,
            )
        }
        Command::Archive(a) => {
            dispatch::with_cli_output(|out| cli::archive::run(&db_path, a, j, out))
        }
        Command::Links(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| cli::links::run(&db_path, a, j, out))
        }
        Command::Agents(a) => {
            // #2095 MAJOR 1 — the HTTP per-agent api-key enrollment/revocation
            // verbs must write to the CONFIGURED backend so a postgres-backed
            // daemon (whose `serve` boot-seeds the enrolled map from postgres,
            // not sqlite) actually observes them. Route BindApiKey/RevokeApiKey
            // through the SAL store (`build_store_handle` selects sqlite vs
            // postgres from `--store-url` / the #1927 non-argv channel); every
            // other `agents` verb stays on the local sqlite path unchanged.
            #[cfg(feature = "sal")]
            {
                use crate::cli::agents::AgentsAction;
                // The two api-key verbs resolve the CONFIGURED backend and
                // delegate to the fully-unit-tested `cli::agents` helpers; every
                // other `agents` verb stays on the local sqlite path below.
                if matches!(
                    &a.action,
                    Some(AgentsAction::BindApiKey { .. } | AgentsAction::RevokeApiKey { .. })
                ) {
                    // #1927 non-argv store-url channel (env/file); resolved
                    // inside `build_store_handle` (None cli-arg).
                    // #3418 — honour the verb's own `--store-url` as well as
                    // the #1927 non-argv channel. The env/file channel remains
                    // the hygienic path (a URL on argv is world-readable via
                    // `/proc/<pid>/cmdline`), but a flag that does not exist is
                    // one an operator cannot discover from `--help`, which is
                    // why the certified postgres tier looked unenrollable.
                    let store_url_arg = match &a.action {
                        Some(
                            AgentsAction::BindApiKey { store_url, .. }
                            | AgentsAction::RevokeApiKey { store_url, .. },
                        ) => store_url.as_deref(),
                        _ => unreachable!("guarded by the matches! above"),
                    };
                    let (_backend, store) = build_store_handle(
                        store_url_arg,
                        &db_path,
                        None,
                        None,
                        // #2567 — one-shot api-key CLI verb builds no
                        // embedder and passes `None` dim (no auto-migrate);
                        // `false` fail-closed for the embedder-availability
                        // gate.
                        false,
                        crate::store::PoolConfig::default(),
                    )
                    .await?;
                    return match &a.action {
                        Some(AgentsAction::BindApiKey {
                            agent_id,
                            token,
                            token_file,
                            ..
                        }) => {
                            // #3781 — refuse an argv `--token`; resolve from the
                            // non-argv file channel before the store-backed bind.
                            let resolved = cli::agents::resolve_bind_api_key_token(
                                token.as_deref(),
                                token_file.as_deref(),
                            )?;
                            cli::agents::run_bind_api_key(&store, agent_id, &resolved, j).await
                        }
                        Some(AgentsAction::RevokeApiKey { agent_id, .. }) => {
                            cli::agents::run_revoke_api_key(&store, agent_id, j).await
                        }
                        _ => unreachable!("guarded by the matches! above"),
                    };
                }
            }
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::agents::run_agents(&db_path, a, j, &mut out)
        }
        Command::Keys(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::keys::run(
                &db_path,
                a,
                j,
                cli_agent_id.as_deref(),
                app_config,
                &mut out,
            )
        }
        Command::Init(a) => dispatch::with_cli_output(|out| cli::init::run(a, j, out)),
        Command::Identity(a) => {
            dispatch::with_cli_output(|out| cli::identity::run(&db_path, a, j, out))
        }
        Command::Tls(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| cli::tls::run(a, j, app_config, out))
        }
        Command::Capability(a) => {
            dispatch::with_cli_output(|out| cli::capability::run(a, j, app_config, out))
        }
        Command::Offload(a) => {
            dispatch::with_cli_output(|out| cli::offload::run_offload(&db_path, &a, out))
        }
        Command::Deref(a) => {
            dispatch::with_cli_output(|out| cli::offload::run_deref(&db_path, &a, out))
        }
        Command::Rules(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| cli::rules::run(&db_path, a, j, out))
        }
        Command::Quarantine(a) => {
            // v1.0.0 #2402 — the operator route OUT of quarantine. Mirrors
            // `dispatch_recover_previous_session`: a `postgres://` store-url
            // routes through the SAL so the enterprise tier gets the SAME
            // verb, and the async store build happens BEFORE the stdout lock
            // is taken so no `!Send` guard is held across an `.await`.
            // #4600 — any two set channels (FILE, ENV, flag) that differ are refused
            // here, before any store is built or connection opened (vote 71472661).
            let resolved = crate::store_url_writer::resolve(a.store_url.as_deref())?;
            match resolved.as_deref().filter(|u| u.starts_with("postgres")) {
                Some(url) => {
                    #[cfg(feature = "sal")]
                    {
                        let store = build_curator_store(Some(url), &db_path, app_config).await?;
                        let stdout = std::io::stdout();
                        let stderr = std::io::stderr();
                        let mut so = stdout;
                        let mut se = stderr;
                        let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                        cli::quarantine::run_store(
                            store.as_ref(),
                            &a,
                            cli_agent_id.as_deref(),
                            j,
                            &mut out,
                        )
                        .await
                    }
                    #[cfg(not(feature = "sal"))]
                    {
                        // Fail CLOSED rather than silently operating a
                        // DIFFERENT database than the operator named: a
                        // release against the wrong store is an unaudited
                        // no-op on the store they meant.
                        anyhow::bail!(
                            "quarantine --store-url {} requires the 'sal' build feature; \
                             this binary was built without it",
                            crate::url_display::store_url_display(url)
                        )
                    }
                }
                None => {
                    let stdout = std::io::stdout();
                    let stderr = std::io::stderr();
                    let mut so = stdout;
                    let mut se = stderr;
                    let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                    cli::quarantine::run(&db_path, &a, cli_agent_id.as_deref(), j, &mut out)
                }
            }
        }
        Command::ModelAttest(a) => {
            dispatch::with_cli_output(|out| cli::model_attest::run(&db_path, a, j, out))
        }
        Command::EpochApply(a) => {
            dispatch::with_cli_output(|out| cli::epoch_apply::run(&db_path, a, j, out))
        }
        Command::Pending(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::agents::run_pending(&db_path, a, j, cli_agent_id.as_deref(), out)
            })
        }
        Command::Backup(a) => {
            dispatch::with_cli_output(|out| cli::backup::run_backup(&db_path, &a, j, out))
        }
        Command::Restore(a) => {
            dispatch::with_cli_output(|out| cli::backup::run_restore(&db_path, &a, j, out))
        }
        Command::Curator(a) => {
            // v0.7.0 #1548 — the `--db` / `--store-url` mutual exclusion
            // (and the sqlite store-URL binding) is enforced once for every
            // store-URL command in `resolve_store_binding` above.
            // Initialize the tracing subscriber so the daemon-start
            // banner and per-cycle `tracing::info!` lines in
            // `curator::run_daemon` actually emit. Previously only the
            // HTTP `serve` path called `init_tracing()`, leaving the
            // curator path silent regardless of `RUST_LOG`. `try_init`
            // inside `init_tracing` makes this safe to call even when
            // another subscriber is already installed.
            init_tracing();

            dispatch::run_curator(&db_path, &a, app_config).await
        }
        _ => {
            anyhow::bail!("internal dispatch error: non-core command routed to dispatch_core_inner")
        }
    }
}
