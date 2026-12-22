// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `cmd_curator` migration. The daemon-mode body delegates to
//! `daemon_runtime::run_curator_daemon_with_primitives` (W3 work);
//! this module owns only the outer wrapper and the report printer.

// The SAL store-build helpers (`curator_store_url`, the `--store-url`
// path) and their `anyhow::Result` import are only live under the
// sal-gated curator path; relax dead-code / unused-import in a non-sal
// build only (sal builds enforce both fully).
#![cfg_attr(not(feature = "sal"), allow(dead_code, unused_imports))]

mod reports;
mod sweep;
mod types;

pub use types::CuratorArgs;

use crate::cli::CliOutput;
#[cfg(feature = "sal")]
use crate::store::{CallerContext, Filter};
use crate::{autonomy, config, curator, db};
use anyhow::{Context, Result};
use reports::{print_curator_report, print_prune_report};
use std::path::Path;
use sweep::curator_signing_keypair;
#[cfg(feature = "sal")]
use sweep::run_store_backed_sweep;
use types::{
    build_curator_llm, capture_loader_attestation, curator_compaction_config, curator_store_url,
};

/// #3585 test-only handshake: published after unix SIGTERM + SIGINT
/// handlers are installed in [`install_shutdown_listener`], so a self-signal
/// kicker never races the default disposition (which would SIGTERM the
/// whole `--lib` binary under load).
#[cfg(all(test, unix))]
mod shutdown_handlers_ready {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    static READY: AtomicBool = AtomicBool::new(false);

    pub fn reset() {
        READY.store(false, Ordering::Release);
    }

    pub fn mark() {
        READY.store(true, Ordering::Release);
    }

    #[must_use]
    pub fn is_ready() -> bool {
        READY.load(Ordering::Acquire)
    }

    /// Poll until [`mark`] has run, or `timeout`. CONCURRENCY-08: the
    /// `Acquire` load pairs with `mark`'s `Release` store.
    #[must_use]
    pub async fn wait(timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if is_ready() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        is_ready()
    }
}

/// Install the SIGINT / SIGTERM listeners (unix) or the Ctrl-C listener
/// (elsewhere) eagerly, on the calling task, so a signal that arrives before
/// the spawned waiter is first polled is remembered instead of hitting the
/// default disposition (#8193, the sync.rs install-before-spawn precedent).
/// The registration and park-on-failure logic lives in the shared
/// [`crate::stop_signal`] primitive.
fn install_shutdown_listener() -> crate::stop_signal::StopListener {
    let stop = crate::stop_signal::StopListener::install();
    // Publish ready only when every handler actually installed, so a
    // #3585 kicker never signals into the default disposition.
    #[cfg(all(test, unix))]
    if stop.fully_installed() {
        shutdown_handlers_ready::mark();
    }
    stop
}

/// Resolve when the already-installed listener sees SIGINT or SIGTERM
/// (unix) or Ctrl-C (elsewhere), so `systemctl stop` / `docker stop` /
/// `kill` trigger the clean between-cycles shutdown the `curator --daemon`
/// doc promises (issue #2119).
async fn await_shutdown_signal(mut stop: crate::stop_signal::StopListener) {
    stop.wait().await;
}

/// `curator` handler. Daemon-mode delegates to `daemon_runtime`.
pub async fn run(
    db_path: &Path,
    args: &CuratorArgs,
    app_config: &config::AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if args.rollback.is_some() || args.rollback_last.is_some() {
        // #1748 (slice-3c2) — when `--store-url` selects a (postgres) SAL
        // store, reverse the rollback rows the store-backed curator wrote
        // (slice-3c1) through the `MemoryStore` trait; the rusqlite path
        // below only ever sees the local SQLite file.
        #[cfg(feature = "sal")]
        if curator_store_url(args).is_some() {
            return run_store_backed_rollback(db_path, args, app_config, out).await;
        }
        return run_rollback(db_path, args, out);
    }

    if args.reflect {
        return run_reflect(db_path, args, app_config, out).await;
    }

    if args.prune_reports {
        // #3345 — the store-backed (postgres) arm goes through the SAL trait;
        // the sqlite arm drives the same primitives directly.
        #[cfg(feature = "sal")]
        if curator_store_url(args).is_some() {
            return run_store_backed_prune_reports(db_path, args, app_config, out).await;
        }
        return run_prune_reports(db_path, args, out);
    }

    if !args.once && !args.daemon {
        anyhow::bail!(
            "curator requires --once, --daemon, --reflect, --prune-reports, \
             --rollback <id>, or --rollback-last N"
        );
    }

    // v0.7.0 #1548 — when `--store-url` selects a Postgres adapter, the
    // `--once` / `--daemon` upkeep sweep runs against the federated
    // store through the SAL `MemoryStore` trait (reflection-pass
    // upkeep). The SQLite path keeps the full pre-#1548 conn-bound
    // daemon (auto_tag + contradiction + autonomy + persona) for exact
    // behaviour parity, since that subsystem is not yet trait-ported.
    #[cfg(feature = "sal")]
    if curator_store_url(args).is_some() {
        return run_store_backed_sweep(db_path, args, app_config, out, install_shutdown_listener)
            .await;
    }

    let cfg = curator::CuratorConfig {
        interval_secs: args.interval_secs,
        max_ops_per_cycle: args.max_ops,
        dry_run: args.dry_run,
        include_namespaces: args.include_namespaces.clone(),
        exclude_namespaces: args.exclude_namespaces.clone(),
        compaction: curator_compaction_config(app_config),
    };

    let feature_tier = app_config.effective_tier(None);
    let llm = build_curator_llm(feature_tier, db_path);

    if args.once {
        // CONCURRENCY-22 / ERRORS-08 — `curator::run_once` is a BLOCKING
        // sweep, and its SAL consolidation pass drives its own
        // current-thread runtime via `block_on`. Calling it directly from
        // this `async fn` put it on a tokio worker, where that `block_on`
        // panics ("Cannot start a runtime from within a runtime") and
        // stalls the worker even when it does not. Run it on a blocking
        // thread, which is also what the daemon path does.
        //
        // #816 / v1.0.0 — pass the curator's signing identity through:
        // the autonomy conserve path used to load a key ambiently (the
        // lexicographically-first key on the host), which could attest an
        // edge to an identity that is not the one this process runs as.
        let db_path_owned = db_path.to_path_buf();
        let cfg_owned = cfg.clone();
        let keypair = curator_signing_keypair()?;
        let report = tokio::task::spawn_blocking(move || -> Result<curator::CuratorReport> {
            let conn = db::open(&db_path_owned)?;
            // v0.9.0 §25.3 S1 (D3-012, #1870) — TOFU-capture the substrate's
            // resolved model family at the LLM boundary. Best-effort: a
            // capture failure never blocks the curator cycle. Only
            // substrate-invoked generation is attestable, so loader coverage
            // hard-caps ~40% (ROADMAP.md:1229).
            capture_loader_attestation(&conn, llm.as_ref());
            #[cfg(feature = "sal")]
            {
                curator::run_once_with_gate(
                    &conn,
                    llm.as_ref(),
                    &cfg_owned,
                    keypair.as_ref(),
                    Some(crate::mcp::governance_gates::pre_compaction_gate()),
                )
            }
            #[cfg(not(feature = "sal"))]
            {
                curator::run_once(&conn, llm.as_ref(), &cfg_owned, keypair.as_ref())
            }
        })
        .await??;
        if args.json {
            writeln!(out.stdout, "{}", serde_json::to_string_pretty(&report)?)?;
        } else {
            print_curator_report(&report, out)?;
        }
        return Ok(());
    }

    // Daemon mode — delegate to daemon_runtime.
    let shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
    let shutdown_for_signal = shutdown.clone();
    // #8193: install before spawning so an early signal is not lost.
    let stop = install_shutdown_listener();
    tokio::spawn(async move {
        // #2119 — honour BOTH SIGINT and (unix) SIGTERM so a process
        // manager's default stop signal triggers the clean shutdown.
        await_shutdown_signal(stop).await;
        shutdown_for_signal.notify_one();
    });

    // #1440 — hand the daemon the SAME resolver-built client the
    // `--once` path uses (built at the top of `run` via
    // `build_curator_llm`). The pre-#1440 code re-derived a model
    // string from the tier default (`gemma4:e4b`) and injected it as a
    // CLI-arm model override, clobbering the operator's configured
    // `[llm].model` and 400-ing every call on non-Ollama backends.
    crate::daemon_runtime::run_curator_daemon_with_primitives(
        db_path.to_path_buf(),
        args.interval_secs,
        args.max_ops,
        args.dry_run,
        args.include_namespaces.clone(),
        args.exclude_namespaces.clone(),
        // #1749 — resolve compaction.enabled here (the daemon body has no
        // AppConfig in scope) and thread it as a primitive.
        app_config.resolve_compaction_enabled(),
        // #3345 — the curator daemon is the reaper on a curator-only host;
        // hand it the operator's resolved erasure/archive posture.
        app_config.effective_archive_on_gc(),
        llm.map(std::sync::Arc::new),
        shutdown,
    )
    .await
}

#[cfg(feature = "sal")]
async fn run_reflect(
    db_path: &Path,
    args: &CuratorArgs,
    app_config: &config::AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    sweep::run_reflect_sal(db_path, args, app_config, out).await
}

/// `not(sal)` companion of [`run_reflect`]. The reflection pass requires
/// the SAL `MemoryStore` trait, which is `sal`-gated; a binary built
/// without `--features sal` cannot run `--reflect`, so surface a clear
/// capability error rather than silently dropping the mode.
#[cfg(not(feature = "sal"))]
#[allow(clippy::unused_async)]
async fn run_reflect(
    _db_path: &Path,
    _args: &CuratorArgs,
    _app_config: &config::AppConfig,
    _out: &mut CliOutput<'_>,
) -> Result<()> {
    anyhow::bail!(
        "curator --reflect requires a binary built with --features sal \
         (the reflection pass operates over the SAL MemoryStore trait)"
    )
}

fn run_rollback(db_path: &Path, args: &CuratorArgs, out: &mut CliOutput<'_>) -> Result<()> {
    let conn = db::open(db_path)?;

    if let Some(id) = &args.rollback {
        let Some(mem) = db::get(&conn, id)? else {
            anyhow::bail!("rollback entry {id} not found");
        };
        let entry: autonomy::RollbackEntry = serde_json::from_str(&mem.content)
            .context("rollback entry content is not a valid RollbackEntry JSON")?;
        // #3526 — a refused reversal prints a `not applied` receipt and exits
        // non-zero; it NEVER prints `applied`, and the log row is left UNTAGGED
        // so the entry stays reversible once the operator resolves the cause.
        let applied = match autonomy::reverse_rollback_entry(&conn, &entry) {
            Ok(applied) => applied,
            Err(e) => {
                writeln!(out.stdout, "rollback {id}: not applied ({e})")?;
                return Err(e);
            }
        };
        let mut tags = mem.tags.clone();
        if !tags.iter().any(|t| t == "_reversed") {
            tags.push("_reversed".to_string());
            db::update(
                &conn,
                &mem.id,
                None,
                None,
                None,
                None,
                Some(&tags),
                None,
                None,
                None,
                None,
            )?;
        }
        writeln!(
            out.stdout,
            "rollback {id}: {}",
            if applied { "applied" } else { "no-op" }
        )?;
        return Ok(());
    }

    if let Some(n) = args.rollback_last {
        let log = db::list(
            &conn,
            Some("_curator/rollback"),
            None,
            n.max(1),
            0,
            None,
            None,
            None,
            None,
            None,
            None, // #1834 valid_at (no as-of)
        )?;
        let mut reversed = 0usize;
        // #3526 — fail CLOSED on a refused reversal: name the entry that was
        // not applied, still report the count that WAS reversed before it, then
        // propagate (non-zero exit). The refused entry stays UNTAGGED, so it
        // remains reversible once the operator resolves the cause.
        let mut refusal: Option<anyhow::Error> = None;
        for mem in &log {
            if mem.tags.iter().any(|t| t == "_reversed") {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<autonomy::RollbackEntry>(&mem.content) else {
                continue;
            };
            let applied = match autonomy::reverse_rollback_entry(&conn, &entry) {
                Ok(applied) => applied,
                Err(e) => {
                    writeln!(out.stdout, "rollback {}: not applied ({e})", mem.id)?;
                    refusal = Some(e);
                    break;
                }
            };
            if applied {
                reversed += 1;
                let mut tags = mem.tags.clone();
                tags.push("_reversed".to_string());
                db::update(
                    &conn,
                    &mem.id,
                    None,
                    None,
                    None,
                    None,
                    Some(&tags),
                    None,
                    None,
                    None,
                    None,
                )?;
            }
        }
        writeln!(out.stdout, "reversed {reversed} rollback entries")?;
        return refusal.map_or(Ok(()), Err);
    }

    // QUAL-2 (med/low review batch) — typed error instead of `unreachable!()`.
    // The caller-side guard at `cmd_curator` (line ~147) already short-circuits
    // when neither `--rollback` nor `--rollback-last` is set; this branch is
    // reachable only if that guard ever regresses. Returning an `anyhow::Error`
    // preserves the audit message but keeps the failure recoverable (typed
    // CLI exit code) instead of crashing the process with a panic.
    anyhow::bail!("run_rollback entered without --rollback or --rollback-last");
}

/// v1.0.0 #3345 — `ai-memory curator --prune-reports [--apply]` against the
/// local SQLite file. Dry run unless `--apply` is given.
fn run_prune_reports(db_path: &Path, args: &CuratorArgs, out: &mut CliOutput<'_>) -> Result<()> {
    let conn = db::open(db_path)?;
    let report = curator::reports::prune_reports(&conn, args.apply)?;
    print_prune_report(&report, args.json, out)
}

/// v1.0.0 #3345 — store-backed twin of [`run_prune_reports`], dispatched when
/// `--store-url` selects a (postgres) SAL adapter. Routes through the
/// [`crate::store::MemoryStore::prune_curator_reports`] trait method so the
/// postgres arm collapses its own backlog rather than silently doing nothing.
#[cfg(feature = "sal")]
async fn run_store_backed_prune_reports(
    db_path: &Path,
    args: &CuratorArgs,
    app_config: &config::AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let store =
        crate::daemon_runtime::build_curator_store(curator_store_url(args), db_path, app_config)
            .await?;
    let ctx = CallerContext::for_admin(crate::identity::sentinels::AI_CURATOR);
    let report = store
        .prune_curator_reports(&ctx, args.apply)
        .await
        .map_err(|e| anyhow::anyhow!("curator --prune-reports: {e}"))?;
    print_prune_report(&report, args.json, out)
}

/// v0.8.0 Pillar-2.5 slice-3c2 (#1748) — store-backed twin of
/// [`run_rollback`]. Dispatched from [`run`] when `--store-url` selects a
/// (postgres) SAL store, so `curator --rollback[-last] --store-url
/// postgres://…` reverses the consolidations the store-backed curator
/// wrote (slice-3c1, #1747) through
/// [`autonomy::reverse_rollback_entry_store`] over the
/// [`crate::store::MemoryStore`] trait — rather than the rusqlite-bound
/// [`autonomy::reverse_rollback_entry`], which only ever sees the local
/// SQLite file. Closes the slice-3c1 rollback-trap (the WARN in
/// [`store_backed_consolidation_sweep`] is removed accordingly).
///
/// Decision provenance: 5-agent vote `4d3ea1c5` → Option B (memory `ed85b972`).
#[cfg(feature = "sal")]
async fn run_store_backed_rollback(
    db_path: &Path,
    args: &CuratorArgs,
    app_config: &config::AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let store =
        crate::daemon_runtime::build_curator_store(curator_store_url(args), db_path, app_config)
            .await?;
    let ctx = CallerContext::for_admin(crate::identity::sentinels::AI_CURATOR);

    if let Some(id) = &args.rollback {
        let mem = match store.get(&ctx, id).await {
            Ok(m) => m,
            Err(crate::store::StoreError::NotFound { .. }) => {
                anyhow::bail!("rollback entry {id} not found");
            }
            Err(e) => return Err(e.into()),
        };
        let entry: autonomy::RollbackEntry = serde_json::from_str(&mem.content)
            .context("rollback entry content is not a valid RollbackEntry JSON")?;
        // #3526 — a refused reversal prints a `not applied` receipt and exits
        // non-zero; it NEVER prints `applied`, and the log row is left UNTAGGED
        // so the entry stays reversible once the operator resolves the cause.
        let applied =
            match autonomy::reverse_rollback_entry_store(store.as_ref(), &ctx, &entry).await {
                Ok(applied) => applied,
                Err(e) => {
                    writeln!(out.stdout, "rollback {id}: not applied ({e})")?;
                    return Err(e);
                }
            };
        if !mem.tags.iter().any(|t| t == "_reversed") {
            let mut tagged = mem.clone();
            tagged.tags.push("_reversed".to_string());
            store.store(&ctx, &tagged).await?;
        }
        writeln!(
            out.stdout,
            "rollback {id}: {}",
            if applied { "applied" } else { "no-op" }
        )?;
        return Ok(());
    }

    if let Some(n) = args.rollback_last {
        let filter = {
            let mut __f = Filter::default();
            __f.namespace = Some("_curator/rollback".to_string());
            __f.limit = n.max(1);
            __f
        };
        let log = store.list(&ctx, &filter).await?;
        let mut reversed = 0usize;
        // #3526 — fail CLOSED on a refused reversal: name the entry that was
        // not applied, still report the count that WAS reversed before it, then
        // propagate (non-zero exit). The refused entry stays UNTAGGED, so it
        // remains reversible once the operator resolves the cause.
        let mut refusal: Option<anyhow::Error> = None;
        for mem in &log {
            if mem.tags.iter().any(|t| t == "_reversed") {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<autonomy::RollbackEntry>(&mem.content) else {
                continue;
            };
            let applied =
                match autonomy::reverse_rollback_entry_store(store.as_ref(), &ctx, &entry).await {
                    Ok(applied) => applied,
                    Err(e) => {
                        writeln!(out.stdout, "rollback {}: not applied ({e})", mem.id)?;
                        refusal = Some(e);
                        break;
                    }
                };
            if applied {
                reversed += 1;
                let mut tagged = mem.clone();
                tagged.tags.push("_reversed".to_string());
                store.store(&ctx, &tagged).await?;
            }
        }
        writeln!(out.stdout, "reversed {reversed} rollback entries")?;
        return refusal.map_or(Ok(()), Err);
    }

    anyhow::bail!("run_store_backed_rollback entered without --rollback or --rollback-last");
}

#[cfg(test)]
#[path = "curator/consolidation_tests.rs"]
mod consolidation_tests;
#[cfg(test)]
#[path = "curator/daemon_tests.rs"]
mod daemon_tests;
#[cfg(test)]
#[path = "curator/sweep_tests.rs"]
mod sweep_tests;
