// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `cmd_get`, `cmd_list`, `cmd_delete` migrations. See `cli::store` for
//! the design pattern.
//!
//! ## Public surface
//!
//! ```ignore
//! pub fn cmd_get(db_path: &Path, args: &GetArgs, json_out: bool, out: &mut CliOutput<'_>) -> Result<()>;
//! pub fn cmd_list(db_path: &Path, args: &ListArgs, json_out: bool, app_config: &config::AppConfig, out: &mut CliOutput<'_>) -> Result<()>;
//! pub fn cmd_delete(db_path: &Path, args: &DeleteArgs, json_out: bool, cli_agent_id: Option<&str>, out: &mut CliOutput<'_>) -> Result<()>;
//! ```

use crate::cli::CliOutput;
use crate::cli::governance::{GovernanceOutcome, enforce as enforce_governance};
use crate::cli::helpers::{human_age, id_short};
use crate::{config, db, identity, models, validate};
use anyhow::Result;
use clap::Args;
use models::Tier;
use std::path::Path;

#[derive(Args)]
pub struct GetArgs {
    pub id: String,
}

#[derive(Args)]
pub struct ListArgs {
    #[arg(long, short)]
    pub namespace: Option<String>,
    #[arg(long, short)]
    pub tier: Option<String>,
    #[arg(long, default_value_t = 20)]
    pub limit: usize,
    #[arg(long)]
    pub since: Option<String>,
    #[arg(long)]
    pub until: Option<String>,
    /// #1834 claim-bitemporal as-of: RFC3339 point in valid-time. Returns only
    /// claims asserted to hold at this instant (valid_from/valid_until window).
    #[arg(long)]
    pub valid_at: Option<String>,
    #[arg(long)]
    pub tags: Option<String>,
    #[arg(long, default_value_t = 0)]
    pub offset: usize,
    /// Filter by `metadata.agent_id` (exact match)
    #[arg(long)]
    pub agent_id: Option<String>,
    /// v1.1.0 #10817 — filter live memories with `review_due_at <= RFC3339`.
    #[arg(long)]
    pub review_due_before: Option<String>,
}

#[derive(Args)]
pub struct DeleteArgs {
    pub id: String,
    /// v0.9.0 G10.1 (#1827) — optional macaroon capability token
    /// (`cap1:...`) that may flip a governance Deny/Pending to Allow
    /// within its caveats. Inert unless `[capabilities].enabled`.
    ///
    /// SECURITY: a token passed here lands in world-readable
    /// `/proc/<pid>/cmdline`, `ps auxww` and shell history, where any local
    /// UID can lift and replay it within its caveats. Prefer
    /// `--capability-file` (or `AI_MEMORY_CAPABILITY_FILE`); this flag warns
    /// when used.
    #[arg(long)]
    pub capability: Option<String>,
    /// Path to a `0600` file whose sole contents are the `cap1:` token — the
    /// non-argv channel (never in `/proc/<pid>/cmdline`, never in shell
    /// history), mirroring `--store-url`'s `AI_MEMORY_STORE_URL_FILE` (#1927).
    /// Conflicts with `--capability`.
    #[arg(long, conflicts_with = "capability")]
    pub capability_file: Option<std::path::PathBuf>,
    /// v1.0.0 #3012 — IRREVERSIBLY destroy the row instead of archiving it.
    ///
    /// The default `delete <id>` is ARCHIVE-FIRST: the memory (and its
    /// `memory_links` edges) is copied into `archived_memories` under
    /// `archive_reason = "delete"` and can be brought back with
    /// `ai-memory archive restore <id>`. `--hard` skips the archive copy and
    /// destroys the last copy of the memory's CURRENT text — there is NO
    /// recovery afterwards short of a `backup`. (It removes the live row only;
    /// an older `in_place_edit` snapshot in `archived_memories` survives, so a
    /// later `archive restore <id>` may resurrect STALE pre-edit content.)
    /// Pre-#3012 this was the ONLY behaviour and it was the unflagged default,
    /// which meant the targeted verb was unrecoverable while the BULK `forget`
    /// was restorable.
    #[arg(long, default_value_t = false)]
    pub hard: bool,
}

/// `get` handler. Looks up by full id then prefix; prints memory + links.
pub fn cmd_get(
    db_path: &Path,
    args: &GetArgs,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    validate::validate_id(&args.id)?;
    // v1.0.0 #2572 — REFUSE on a Postgres store (a phantom SQLite read returns
    // an empty conjured database; see `refuse_pg_store`).
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "get", out)?;
    let db_path = db_path.as_path();
    let conn = db::open(db_path)?;
    if let Some(mem) = db::resolve_id(&conn, &args.id)? {
        let links = db::get_links(&conn, &mem.id).unwrap_or_default();
        if json_out {
            writeln!(
                out.stdout,
                "{}",
                serde_json::to_string(&serde_json::json!({"memory": mem, "links": links}))?
            )?;
        } else {
            writeln!(out.stdout, "{}", serde_json::to_string_pretty(&mem)?)?;
            if !links.is_empty() {
                writeln!(out.stdout, "\nlinks:")?;
                for l in &links {
                    writeln!(
                        out.stdout,
                        "  {} --[{}]--> {}",
                        l.source_id, l.relation, l.target_id
                    )?;
                }
            }
        }
    } else {
        writeln!(out.stderr, "{}", crate::errors::msg::not_found(&args.id))?;
        std::process::exit(1);
    }
    Ok(())
}

/// `list` handler.
#[allow(clippy::too_many_lines)]
pub fn cmd_list(
    db_path: &Path,
    args: &ListArgs,
    json_out: bool,
    app_config: &config::AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if let Some(ref aid) = args.agent_id {
        validate::validate_agent_id(aid)?;
    }
    // v1.0.0 #1834 — RFC3339-validate --valid-at at the CLI entry.
    if let Some(ref v) = args.valid_at {
        validate::validate_valid_at(v)?;
    }
    let review_due_before_canon = match args.review_due_before.as_deref() {
        None => None,
        Some(raw) => Some(
            crate::models::review_due::validate_review_due_at(raw)
                .map_err(|e| anyhow::anyhow!("invalid --review-due-before: {e}"))?,
        ),
    };
    // #3413 — same #3366 parse-or-refuse for `--since`/`--until` that
    // `search` already applies. Without this, a malformed bound is bound
    // as TEXT (`canonical_valid_time_opt` keeps raw bytes) and SQLite
    // `strftime` matches nothing → empty list, exit 0.
    for (field, value) in [
        ("since", args.since.as_deref()),
        ("until", args.until.as_deref()),
    ] {
        if let Some(value) = value {
            validate::validate_rfc3339_timestamp(field, value)?;
        }
    }
    let since = args.since.as_deref().map(validate::canonical_rfc3339);
    let until = args.until.as_deref().map(validate::canonical_rfc3339);
    // v1.0.0 #3130 — FAIL CLOSED on an unrecognised `--tier` (was
    // `.and_then(Tier::from_str)`, which dropped the filter and listed
    // EVERY tier as if the operator had asked for it).
    let tier = Tier::parse_optional(args.tier.as_deref()).map_err(|e| anyhow::anyhow!(e))?;
    // v1.0.0 #2572 — REFUSE on a Postgres store (a phantom SQLite read returns
    // an empty conjured database; see `refuse_pg_store`).
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "list", out)?;
    let db_path = db_path.as_path();
    let conn = db::open(db_path)?;
    crate::cli::helpers::opportunistic_gc(&conn, app_config.effective_archive_on_gc());
    let results = db::list_with_review_due_before(
        &conn,
        args.namespace.as_deref(),
        tier.as_ref(),
        args.limit,
        args.offset,
        None,
        since.as_deref(),
        until.as_deref(),
        args.tags.as_deref(),
        args.agent_id.as_deref(),
        // v1.0.0 #1834 — claim-bitemporal AS-OF.
        args.valid_at.as_deref(),
        None,
        review_due_before_canon.as_deref(),
    )?;
    if json_out {
        writeln!(
            out.stdout,
            "{}",
            serde_json::to_string(
                &serde_json::json!({"memories": results, "count": results.len()})
            )?
        )?;
        return Ok(());
    }
    if results.is_empty() {
        writeln!(out.stderr, "no memories stored")?;
        return Ok(());
    }
    for mem in &results {
        let age = human_age(&mem.updated_at);
        writeln!(
            out.stdout,
            "[{}/{}] {} (p={}, ns={}, {})",
            mem.tier,
            id_short(&mem.id),
            mem.title,
            mem.priority,
            mem.namespace,
            age
        )?;
    }
    writeln!(out.stdout, "\n{} memory(ies)", results.len())?;
    Ok(())
}

/// `delete` handler.
pub fn cmd_delete(
    db_path: &Path,
    args: &DeleteArgs,
    json_out: bool,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    validate::validate_id(&args.id)?;
    // v1.0.0 #2572 — REFUSE this delete on a Postgres store (see `refuse_pg_store`).
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "delete", out)?;
    let db_path = db_path.as_path();
    let conn = db::open(db_path)?;
    let target = db::resolve_id(&conn, &args.id)?;
    let Some(target) = target else {
        writeln!(out.stderr, "{}", crate::errors::msg::not_found(&args.id))?;
        std::process::exit(1);
    };

    {
        use models::GovernedAction;
        let caller_agent_id = identity::resolve_agent_id(cli_agent_id, None)?;
        let mem_owner = target
            .metadata
            .get("agent_id")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let payload = serde_json::json!({"id": target.id, "title": target.title});
        // v0.9.0 G10.1 (#1827) — edge-parse the optional capability token
        // ONCE; inert unless `[capabilities].enabled`. Resolved through the
        // NON-argv channels first (`--capability-file` /
        // `AI_MEMORY_CAPABILITY_FILE`, a 0600 file) so the macaroon need
        // never sit in `/proc/<pid>/cmdline`; `--capability` still works and
        // warns. A named-but-unreadable/lax-mode file is a hard error, never
        // a silent downgrade to "no token".
        let presented_capability = crate::governance::capability::resolve_capability(
            args.capability.as_deref(),
            args.capability_file.as_deref(),
        )?;
        let capability = crate::governance::capability::parse_presented_token(
            presented_capability.as_deref(),
            &caller_agent_id,
        )
        .map_err(|rej| anyhow::anyhow!(crate::governance::capability::edge_reject_message(&rej)))?;
        match enforce_governance(
            &conn,
            GovernedAction::Delete,
            &target.namespace,
            &caller_agent_id,
            Some(&target.id),
            mem_owner.as_deref(),
            &payload,
            capability.as_ref(),
            json_out,
            out,
        )? {
            GovernanceOutcome::Allow => {}
            GovernanceOutcome::Deny => {
                std::process::exit(1);
            }
            GovernanceOutcome::Pending => {
                return Ok(());
            }
        }
    }

    // v1.0.0 #3012 — ARCHIVE-FIRST by default. `db::delete_archive_first`
    // snapshots the row + its edges into `archived_memories`
    // (`archive_reason = "delete"`) and removes it from the live set in ONE
    // transaction, so the durable TEXT survives an operator mistake and
    // `archive restore <id>` brings it back — the same recoverability the
    // bulk `forget` has always had. `--hard` is the explicit, documented
    // opt-in to the pre-#3012 destroy-in-place behaviour. Both paths carry
    // the #1955 R45 record-stop fence.
    // #3730 — `--hard` on an inbox message is legitimate (an operator erasing
    // a payload that should not exist) but never silent: name what is being
    // destroyed, then proceed. Plain `delete` archives it (the drain idiom).
    if args.hard && crate::visibility::inbox_delete_retains(&target.namespace) {
        writeln!(
            out.stderr,
            "warning: --hard on inbox message {} destroys the record of what {} was told \
             (no archive copy, unrecoverable); plain `delete` would archive it",
            target.id,
            target
                .namespace
                .trim_start_matches(crate::INBOX_NAMESPACE_PREFIX)
        )?;
    }
    let removed = if args.hard {
        db::delete(&conn, &target.id)?
    } else {
        db::delete_archive_first(&conn, &target.id)?
    };
    if removed {
        // v1.0.0 #2446 — queue the erasure for federated fan-out. The CLI
        // never constructs a `FederationConfig` (HTTP `serve` only), so a
        // local delete used to leave every replica holding the row.
        // Best-effort + infallible; writes nothing when undrainable.
        crate::federation::erasure_outbox::enqueue_erasure(
            &conn,
            &target.id,
            &target.namespace,
            crate::federation::erasure_outbox::surfaces::CLI_DELETE,
        );
        // PR-5 (issue #487): security audit trail.
        crate::audit::emit(crate::audit::EventBuilder::new(
            crate::audit::AuditAction::Delete,
            crate::audit::actor(
                identity::resolve_agent_id(cli_agent_id, None).unwrap_or_default(),
                cli_agent_id.map_or(crate::audit::synthesis_sources::DEFAULT_FALLBACK, |_| {
                    crate::audit::synthesis_sources::EXPLICIT
                }),
                None,
            ),
            crate::audit::target_memory(
                target.id.clone(),
                target.namespace.clone(),
                Some(target.title.clone()),
                Some(target.tier.to_string()),
                None,
            ),
        ));
        // v1.0.0 #3403 — subscription/webhook fan-out for a CLI-originated
        // delete, through the shared funnel the MCP twin calls
        // (`crate::write_events`). Fired AFTER the row is gone, carrying the
        // PRE-delete snapshot: there is no row left to read `title`/`tier`
        // from, which is why the details block is built from `target`.
        crate::write_events::delete(
            &conn,
            db_path,
            &target.id,
            &target.namespace,
            crate::write_events::owner_of(&target).as_deref(),
            &crate::subscriptions::DeleteEventDetails {
                title: target.title.clone(),
                tier: target.tier.to_string(),
            },
        );
        if json_out {
            writeln!(
                out.stdout,
                "{}",
                // #3012 — `archived` tells a scripting caller whether the row
                // is still recoverable via `archive restore <id>`.
                serde_json::json!({
                    "deleted": true,
                    "id": target.id,
                    "archived": !args.hard,
                })
            )?;
        } else if args.hard {
            writeln!(out.stdout, "deleted (hard, unrecoverable): {}", target.id)?;
        } else {
            writeln!(
                out.stdout,
                "deleted: {} (archived — restore with `ai-memory archive restore {}`)",
                target.id, target.id
            )?;
        }
    } else {
        writeln!(out.stderr, "{}", crate::errors::msg::not_found(&args.id))?;
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod crud_tests;
