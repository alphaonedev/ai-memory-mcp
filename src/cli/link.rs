// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `cmd_link` and `cmd_resolve` migrations. See `cli::store` for the
//! design pattern.

use crate::cli::CliOutput;
use crate::{color, db, models, validate};
use anyhow::Result;
use clap::Args;
use std::path::Path;

#[derive(Args)]
pub struct LinkArgs {
    pub source_id: String,
    pub target_id: String,
    #[arg(long, short, default_value = "related_to")]
    pub relation: String,
}

#[derive(Args)]
pub struct ResolveArgs {
    /// ID of the memory that wins (supersedes)
    pub winner_id: String,
    /// ID of the memory that loses (superseded)
    pub loser_id: String,
    /// Archive the superseded loser (preserving links in archived_memory_links) instead of demoting in place
    #[arg(long)]
    pub archive: bool,
}

/// #3036 — resolve the active edge-signing keypair for the CLI `link`
/// surface, mirroring `mcp::mod::load_active_keypair_for_mcp_in` so a
/// CLI-created edge is signed identically to an MCP `memory_link` edge under
/// the certified all-sig-lanes posture (before #3036 every CLI edge landed
/// `attest_level=unsigned`, permanently unattestable). Resolution ladder:
/// the caller's `<agent_id>.priv` when it can sign, else the substrate
/// daemon keypair, else `None` (the key dir holds no signing key — the edge
/// is written UNSIGNED, byte-identical to the pre-#3036 behaviour). Read
/// errors degrade to the next rung rather than failing the link.
///
/// v1.0.0 #3051 (R-405) — a load error that is NOT "no such key" (mode-refused
/// `.priv`, truncated/corrupt key file, unreadable dir) is WARNED to stderr
/// before we degrade, matching the MCP twin `load_active_keypair_for_mcp_in`
/// (`src/mcp/mod.rs`). Swallowing it silently downgraded the edge to
/// `unsigned` with no operator-visible signal — indistinguishable from the
/// legitimate "no key configured" path, which is exactly the case an operator
/// running under the all-sig-lanes posture needs to be able to tell apart.
fn resolve_active_link_keypair(
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Option<crate::identity::keypair::AgentKeypair> {
    let dir = crate::identity::keypair::default_key_dir().ok()?;
    if !dir.exists() {
        return None;
    }
    if let Ok(agent_id) = crate::identity::resolve_agent_id(cli_agent_id, None) {
        match crate::identity::keypair::load(&agent_id, &dir) {
            Ok(kp) if kp.can_sign() => return Some(kp),
            Ok(_) => {}
            Err(e) => {
                warn_unless_not_found(out, &format!("keypair load failed for {agent_id}"), &e)
            }
        }
    }
    // Fallback: substrate-managed daemon keypair (created by the serve/mcp
    // boot path). Matches the MCP `active_keypair` fallback exactly.
    match crate::identity::keypair::load(crate::identity::keypair::DAEMON_KEYPAIR_LABEL, &dir) {
        Ok(kp) if kp.can_sign() => Some(kp),
        Ok(_) => None,
        Err(e) => {
            warn_unless_not_found(out, "daemon keypair load failed", &e);
            None
        }
    }
}

/// #3051 — emit `context: <error>` on stderr unless the error is an
/// ordinary "this key does not exist" (the expected, silent rung-miss).
/// The not-found discrimination is the SHARED
/// [`crate::identity::keypair::is_key_absent_error`] predicate the MCP twin
/// uses, so the two surfaces cannot drift apart.
fn warn_unless_not_found(out: &mut CliOutput<'_>, context: &str, err: &anyhow::Error) {
    if crate::identity::keypair::is_key_absent_error(err) {
        return;
    }
    let msg = format!("{err:#}");
    // Best-effort diagnostic: a broken stderr pipe must not fail the link
    // write itself, so the write result is deliberately discarded here.
    let _ = writeln!(out.stderr, "ai-memory: {context}: {msg}");
}

/// `link` handler.
pub fn cmd_link(
    db_path: &Path,
    args: &LinkArgs,
    json_out: bool,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    validate::validate_link(&args.source_id, &args.target_id, &args.relation)?;
    // v1.0.0 #2572 — REFUSE this write on a Postgres store (see `refuse_pg_store`).
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "link", out)?;
    let db_path = db_path.as_path();
    let conn = db::open(db_path)?;
    // #3036 — sign the edge with the resolved keypair (MCP `memory_link`
    // precedent, `db::create_link_signed`) instead of the unsigned
    // `db::create_link`, so CLI edges carry the same `self_signed`
    // attestation MCP edges do. `None` keypair falls through to
    // `attest_level=unsigned` (byte-identical to the prior CLI behaviour).
    let keypair = resolve_active_link_keypair(cli_agent_id, out);
    let attest_level = db::create_link_signed(
        &conn,
        &args.source_id,
        &args.target_id,
        &args.relation,
        keypair.as_ref(),
    )?;
    // v1.0.0 #3403 — subscription/webhook fan-out for a CLI-originated
    // edge, through the shared funnel the MCP twin calls
    // (`crate::write_events`), with the same source-origin resolution.
    {
        let (event_namespace, event_agent_id) =
            crate::write_events::link_event_origin(&conn, &args.source_id);
        crate::write_events::link_created(
            &conn,
            db_path,
            &args.source_id,
            &event_namespace,
            event_agent_id.as_deref(),
            &crate::subscriptions::LinkCreatedEventDetails {
                target_id: args.target_id.clone(),
                relation: args.relation.clone(),
            },
        );
    }
    // #10646 (G-09a) / #3324 — parity with MCP `memory_link` and PG HTTP
    // `link_signed`: auto-stamp descendants `contaminated` on reflection
    // supersedes under caller authority (trust-all Admin when no agent id is
    // bound, else Caller-scoped per f1-review F1).
    {
        let stamp_caller = cli_agent_id
            .map(str::to_string)
            .or_else(crate::identity::resolve_read_visibility_caller);
        let authority = stamp_caller.as_deref().map_or(
            crate::storage::StampAuthority::Admin,
            crate::storage::StampAuthority::Caller,
        );
        let _ = crate::storage::contamination_marker::stamp_on_reflection_supersedes_sqlite(
            &conn,
            &args.source_id,
            &args.target_id,
            &args.relation,
            authority,
        );
    }
    let mut receipt = serde_json::json!({
        "linked": true,
        (crate::models::field_names::ATTEST_LEVEL): attest_level,
    });
    let warning_caller = cli_agent_id
        .map(str::to_string)
        .or_else(crate::identity::resolve_read_visibility_caller);
    if args.relation == crate::models::MemoryLinkRelation::Supersedes.as_str()
        && let Ok(Some(target)) = db::get(&conn, &args.target_id)
        && warning_caller.as_deref().is_none_or(|c| {
            c == models::sentinels::DAEMON_PRINCIPAL
                || crate::visibility::is_readable_on_query(
                    &target,
                    Some(c),
                    Some(&target.namespace),
                )
        })
    {
        crate::models::MemoryLinkRelation::insert_target_active_warning(
            &mut receipt,
            target.priority,
            target.confidence,
            target.expires_at.as_deref(),
            chrono::Utc::now(),
        );
    }
    if json_out {
        writeln!(out.stdout, "{receipt}")?;
    } else {
        writeln!(
            out.stdout,
            "linked: {} --[{}]--> {} ({})",
            args.source_id, args.relation, args.target_id, attest_level
        )?;
        if receipt.get("warning").is_some() {
            let _ = writeln!(
                out.stderr,
                "warning: target {} is still active (priority={}, confidence={}); consider `ai-memory resolve {} {}`",
                args.target_id,
                receipt["target_priority"],
                receipt["target_confidence"],
                args.source_id,
                args.target_id,
            );
        }
    }
    Ok(())
}

/// `resolve` handler — record `winner supersedes loser`, demote loser
/// priority/confidence, and refresh winner's TTL atomically (#10816 / #8913).
pub fn cmd_resolve(
    db_path: &Path,
    args: &ResolveArgs,
    json_out: bool,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    // v1.0.0 #2572 — REFUSE this write on a Postgres store (see `refuse_pg_store`).
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "resolve", out)?;
    let db_path = db_path.as_path();
    let conn = db::open(db_path)?;
    validate::validate_link(
        &args.winner_id,
        &args.loser_id,
        crate::models::MemoryLinkRelation::Supersedes.as_str(),
    )?;
    let mode = if args.archive {
        models::ResolveMode::Archive
    } else {
        models::ResolveMode::Demote
    };
    let winner_row = db::get(&conn, &args.winner_id).ok().flatten();
    let loser_row = db::get(&conn, &args.loser_id).ok().flatten();
    // #10816 (TB-R2-S1) — capture downstream lineage IDs BEFORE `--archive`
    // deletes `loser_id` and cascades live `memory_links`.
    let pre_descendants = if mode == models::ResolveMode::Archive {
        crate::storage::lineage_descendants(&conn, &args.loser_id, db::LINEAGE_MAX_DEPTH)
            .ok()
            .map(|nodes| nodes.into_iter().map(|n| n.id).collect::<Vec<_>>())
    } else {
        None
    };
    let keypair = resolve_active_link_keypair(cli_agent_id, out);
    // #10816 / #8913 — run supersedes link + loser demote/archive + winner TTL touch
    // inside one BEGIN IMMEDIATE transaction BEFORE post-commit hooks fire.
    let outcome = db::resolve_link_atomic_signed(
        &conn,
        &args.winner_id,
        &args.loser_id,
        mode,
        keypair.as_ref(),
        models::SHORT_TTL_EXTEND_SECS,
        models::MID_TTL_EXTEND_SECS,
    )?;
    // v1.0.0 #3403 — `resolve` is a link write like `link` is, so it fires
    // the same `memory_link_created` event through the same shared funnel.
    // The funnel belongs at the WRITE, not at the verb name: a subscriber
    // watching edges must not miss one because the operator reached for a
    // differently-named CLI verb.
    {
        let (event_namespace, event_agent_id) =
            crate::write_events::link_event_origin(&conn, &args.winner_id);
        crate::write_events::link_created(
            &conn,
            db_path,
            &args.winner_id,
            &event_namespace,
            event_agent_id.as_deref(),
            &crate::subscriptions::LinkCreatedEventDetails {
                target_id: args.loser_id.clone(),
                relation: crate::models::MemoryLinkRelation::Supersedes
                    .as_str()
                    .to_string(),
            },
        );
    }
    // #10646 (G-09a) / #3324 — `resolve` writes a `supersedes` edge; apply the
    // same reflection-supersedes auto-contamination parity as `cmd_link` / MCP,
    // using pre-captured endpoint rows and descendant IDs so `--archive` still
    // triggers the stamp.
    {
        let stamp_caller = cli_agent_id
            .map(str::to_string)
            .or_else(crate::identity::resolve_read_visibility_caller);
        let authority = stamp_caller.as_deref().map_or(
            crate::storage::StampAuthority::Admin,
            crate::storage::StampAuthority::Caller,
        );
        let _ = crate::storage::contamination_marker::stamp_on_reflection_supersedes_with_descendants_sqlite(
            &conn,
            &args.winner_id,
            &args.loser_id,
            crate::models::MemoryLinkRelation::Supersedes.as_str(),
            authority,
            winner_row.as_ref(),
            loser_row.as_ref(),
            pre_descendants.as_deref(),
        );
    }
    if json_out {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "resolved": true,
                "winner": args.winner_id,
                "loser": args.loser_id,
                "mode": outcome.mode.as_str(),
                (models::field_names::LOSER_DEMOTED): outcome.loser_demoted,
                (models::field_names::LOSER_ARCHIVED): outcome.loser_archived,
                (models::field_names::ATTEST_LEVEL): outcome.attest_level,
            })
        )?;
    } else {
        writeln!(
            out.stdout,
            "resolved ({}): {} supersedes {}",
            outcome.mode.as_str(),
            color::long(&args.winner_id),
            color::dim(&args.loser_id)
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "link_tests.rs"]
mod tests;
