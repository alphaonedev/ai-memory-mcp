// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3322 (#3266 MVG) + Epic #10646 (`G-13a`, `G-17`) —
//! `ai-memory swarm-rewind` CLI subcommand.
//!
//! Operator terminal surface for `memory_swarm_rewind`: one atomic, resumable
//! command that intercepts and unwinds a memory cascade rooted at
//! `--to <checkpoint|claim-id>` without data loss, auto-discovers and freezes
//! referencing routines when requested (`--auto-freeze-routines` /
//! `--freeze-routine`), and reports the lineage token/cost on BOTH SQLite and
//! PostgreSQL 19.0 (`--store-url <PG_URL>` when built with `--features sal,sal-postgres`).

use std::path::Path;

use anyhow::Result;
use clap::Args;
use serde_json::{Value, json};

use crate::cli::CliOutput;
use crate::mcp::param_names;
use crate::storage as db;

/// CLI args for `ai-memory swarm-rewind`.
#[derive(Args, Debug, Clone)]
pub struct SwarmRewindArgs {
    /// Rewind target: a claim-id / memory id (the cascade root), or a
    /// checkpoint id that references one.
    #[arg(long = "to", value_name = "CHECKPOINT_OR_CLAIM_ID")]
    pub to: String,

    /// Max provenance-DAG depth swept downstream of the root (default and
    /// clamped to the server lineage ceiling).
    #[arg(long = "max-depth", value_name = "N")]
    pub max_depth: Option<usize>,

    /// A routine id to FREEZE as part of the rewind. Repeatable.
    #[arg(
        long = "freeze-routine",
        alias = "freeze-routines",
        value_name = "ROUTINE_ID"
    )]
    pub freeze_routine: Vec<String>,

    /// Automatically discover and freeze `Draft`/`Active` routines whose
    /// definition, parameters, trigger, or metadata references any contaminated
    /// memory id in the rewind set (#10646 G-17).
    #[arg(long = "auto-freeze-routines")]
    pub auto_freeze_routines: bool,

    /// Preview the rewind (contaminated count + frozen routines + lineage cost)
    /// with ZERO writes and no audit row.
    #[arg(long = "dry-run")]
    pub dry_run: bool,

    /// Also trace and contaminate indirect recall-mediated consumers via
    /// `recall_observations` (#10646 G-08).
    #[arg(long = "include-recall-consumers")]
    pub include_recall_consumers: bool,

    /// Caller agent_id override (the recorded rewind issuer; rare).
    #[arg(long = "agent-id", value_name = "AGENT_ID")]
    pub agent_id: Option<String>,

    /// Operate against a `postgres://…` SAL store instead of the local SQLite
    /// `--db` path (#10646 G-13a). Requires a binary built with
    /// `--features sal,sal-postgres`.
    #[arg(long = "store-url", value_name = "URL")]
    pub store_url: Option<String>,

    /// Emit the raw JSON envelope.
    #[arg(long)]
    pub json: bool,
}

/// Prefix a rewind failure with the subcommand name (single SSOT formatter).
fn rewind_err(e: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!("swarm-rewind: {e}")
}

/// Render a rewind JSON envelope identically on both SQLite and Postgres.
fn render_output(args: &SwarmRewindArgs, envelope: &Value, out: &mut CliOutput<'_>) -> Result<()> {
    if args.json {
        writeln!(out.stdout, "{}", serde_json::to_string(envelope)?)?;
        return Ok(());
    }

    let root = envelope
        .get("root_id")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let dry = envelope
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let already = envelope
        .get("already_rewound")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let stamped = envelope
        .get("descendants_stamped")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let frozen = envelope
        .get(crate::storage::SWARM_REWIND_ROUTINES_FROZEN_KEY)
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let usd = envelope
        .get("cost")
        .and_then(|c| c.get("usd"))
        .and_then(Value::as_str)
        .unwrap_or("$0.00");

    if dry {
        writeln!(
            out.stdout,
            "swarm-rewind: [dry-run] root={root} would-contaminate={stamped} \
             would-freeze={frozen} lineage-cost={usd}"
        )?;
    } else if already {
        writeln!(
            out.stdout,
            "swarm-rewind: root={root} already rewound (no-op) lineage-cost={usd}"
        )?;
    } else {
        writeln!(
            out.stdout,
            "swarm-rewind: root={root} rewound  contaminated={stamped} frozen={frozen} \
             lineage-cost={usd}"
        )?;
    }
    Ok(())
}

/// Epic #10646 (`G-13a`) — route `ai-memory swarm-rewind` to PostgreSQL (when
/// `--store-url` / `AI_MEMORY_STORE_URL*` names a `postgres://` store and the
/// binary was built with `--features sal,sal-postgres`) or to the local SQLite
/// funnel [`cmd_swarm_rewind`].
///
/// On a build without `sal-postgres`, a `postgres://` URL fails closed with an
/// actionable error naming `--features sal,sal-postgres` and the `#2572` HTTP
/// daemon remedy, without touching disk or echoing credentials.
///
/// # Errors
///
/// - Conflicting store-URL channels (`#4600`), unsupported non-postgres
///   `--store-url`, missing `sal-postgres` feature for a PG store, or any
///   store/rewind refusal.
pub async fn dispatch(
    args: &SwarmRewindArgs,
    db_path: &Path,
    app_config: &crate::config::AppConfig,
    cli_agent_id: Option<&str>,
) -> Result<()> {
    let resolved = crate::store_url_writer::resolve(args.store_url.as_deref())?;
    if let Some(url) = resolved
        .as_deref()
        .filter(|u| crate::store_url::is_postgres_url(u))
    {
        #[cfg(feature = "sal-postgres")]
        {
            let store =
                crate::daemon_runtime::build_curator_store(Some(url), db_path, app_config).await?;
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = CliOutput::from_std(&mut so, &mut se);
            return cmd_swarm_rewind_store(store.as_ref(), args, cli_agent_id, &mut out).await;
        }
        #[cfg(not(feature = "sal-postgres"))]
        {
            let _ = (app_config, cli_agent_id);
            anyhow::bail!(
                "swarm-rewind on {} requires a binary built with `--features sal,sal-postgres` \
                 (this SQLite-only build cannot target Postgres; #2572 — rebuild with \
                 `sal,sal-postgres` or call POST /api/v1/memory_swarm_rewind on the HTTP daemon)",
                crate::url_display::store_url_display(url)
            );
        }
    }
    if let Some(flag) = args.store_url.as_deref()
        && !crate::store_url::is_postgres_url(flag)
    {
        anyhow::bail!(
            "swarm-rewind --store-url accepts a postgres:// store only; use --db for a \
             SQLite file (got {})",
            crate::url_display::store_url_display(flag)
        );
    }
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut so = stdout;
    let mut se = stderr;
    let mut out = CliOutput::from_std(&mut so, &mut se);
    cmd_swarm_rewind(db_path, args, &mut out)
}

/// Run `ai-memory swarm-rewind` against a SAL store (the PostgreSQL 19.0 leg,
/// `#10646` G-13a + G-17). Produces the exact same wire JSON envelope and human
/// summary as the SQLite leg.
///
/// # Errors
///
/// - Invalid `--to`, unresolvable target, record-stop refusal, or store error.
#[cfg(feature = "sal-postgres")]
pub async fn cmd_swarm_rewind_store(
    store: &dyn crate::store::MemoryStore,
    args: &SwarmRewindArgs,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let to = args.to.trim();
    if to.is_empty() {
        anyhow::bail!("swarm-rewind: to is required");
    }
    let max_depth = args
        .max_depth
        .filter(|&d| d >= 1)
        .unwrap_or(db::LINEAGE_MAX_DEPTH)
        .min(db::LINEAGE_MAX_SUPPORTED_DEPTH);
    let actor = crate::identity::resolve_agent_id(args.agent_id.as_deref().or(cli_agent_id), None)
        .map_err(|e| anyhow::anyhow!("swarm-rewind: resolve caller agent id: {e}"))?;
    let ctx = crate::store::CallerContext::for_admin(actor);

    let (root_id, target_kind) = resolve_target_store(store, &ctx, to).await?;
    crate::validate::RequestValidator::validate_id(&root_id).map_err(rewind_err)?;

    let options = db::SwarmRewindOptions {
        include_recall_consumers: args.include_recall_consumers,
        auto_freeze_routines: args.auto_freeze_routines || !args.freeze_routine.is_empty(),
        ..db::SwarmRewindOptions::default()
    };
    let report = store
        .swarm_rewind_with_options(
            &ctx,
            &root_id,
            max_depth,
            target_kind,
            &args.freeze_routine,
            args.dry_run,
            &options,
        )
        .await
        .map_err(rewind_err)?;
    let envelope = crate::mcp::render_swarm_rewind_report(&report);
    render_output(args, &envelope, out)
}

/// Resolve `--to <checkpoint|claim-id>` against a SAL store (matching
/// `src/handlers/swarm_rewind_http.rs::resolve_target_store` verbatim).
#[cfg(feature = "sal-postgres")]
async fn resolve_target_store(
    store: &dyn crate::store::MemoryStore,
    ctx: &crate::store::CallerContext,
    to: &str,
) -> Result<(String, &'static str)> {
    if raw_exists_store(store, ctx, to).await? {
        return Ok((to.to_string(), crate::mcp::REWIND_TARGET_KIND_MEMORY));
    }
    if let Some(cp) = store
        .checkpoint_get(ctx, to)
        .await
        .map_err(|e| anyhow::anyhow!("swarm-rewind: checkpoint probe: {e}"))?
    {
        let root = crate::mcp::checkpoint_rewind_root(&cp)
            .ok_or_else(|| anyhow::anyhow!("{}", crate::mcp::rewind_checkpoint_has_no_root(to)))?;
        if !raw_exists_store(store, ctx, &root).await? {
            anyhow::bail!("{}", crate::mcp::rewind_checkpoint_root_not_found(to));
        }
        return Ok((root, crate::mcp::REWIND_TARGET_KIND_CHECKPOINT));
    }
    anyhow::bail!("{}", crate::mcp::rewind_target_not_found(to))
}

#[cfg(feature = "sal-postgres")]
async fn raw_exists_store(
    store: &dyn crate::store::MemoryStore,
    ctx: &crate::store::CallerContext,
    id: &str,
) -> Result<bool> {
    if let Some(pg) = store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
    {
        return pg
            .get_any(id)
            .await
            .map(|row| row.is_some())
            .map_err(|e| anyhow::anyhow!("swarm-rewind: target probe: {e}"));
    }
    store
        .namespace_by_id(ctx, id)
        .await
        .map(|ns| ns.is_some())
        .map_err(|e| anyhow::anyhow!("swarm-rewind: target probe: {e}"))
}

/// `ai-memory swarm-rewind` local SQLite dispatch entry.
///
/// # Errors
///
/// - The DB at `db_path` cannot be opened.
/// - The substrate refuses the call (unresolvable target, governance deny,
///   root already contained, record plane stopped, ...).
/// - `serde_json::to_string` cannot serialise the envelope.
pub fn cmd_swarm_rewind(
    db_path: &Path,
    args: &SwarmRewindArgs,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    // v1.0.0 #3924 — REFUSE on a Postgres store BEFORE the local open (the
    // SQLite-only leg keeps this shared funnel; `--features sal,sal-postgres`
    // routes Postgres stores through `dispatch` -> `cmd_swarm_rewind_store`).
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "swarm-rewind", out)?;
    let conn = db::open(&db_path)?;

    let mut params = json!({
        param_names::TO: args.to,
        param_names::DRY_RUN: args.dry_run,
        param_names::INCLUDE_RECALL_CONSUMERS: args.include_recall_consumers,
    });
    if let Some(d) = args.max_depth {
        params[param_names::MAX_DEPTH] = json!(d);
    }
    if !args.freeze_routine.is_empty() {
        params[param_names::FREEZE_ROUTINES] = json!(args.freeze_routine);
    }
    if let Some(a) = &args.agent_id {
        params[param_names::AGENT_ID] = json!(a);
    }

    let envelope =
        crate::mcp::handle_swarm_rewind_with_auto_freeze(&conn, &params, args.auto_freeze_routines)
            .map_err(|e| rewind_err(e.0))?;

    render_output(args, &envelope, out)
}
