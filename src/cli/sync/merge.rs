// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite pull/push/merge and dry-run execution for `ai-memory sync`.

use super::attest::{
    original_agent_claim, reconcile_inbound_attestation, resolve_sync_attestation_key,
    restamp_agent_id, strip_sync_pubkey_binding, write_attestation_tally,
};
use super::types::{
    InboundAttestTally, MergeOutcome, SYNC_REMOTE_MISSING_REFUSAL, SyncArgs, SyncDisposition,
    SyncPreview, SyncWrite, SyncWriteTally,
};
use crate::cli::CliOutput;
use crate::portability::link_restore::{LinkReceipt, export_links_with_attestation};
use crate::{db, identity, models, validate};
use anyhow::Result;
use std::path::Path;

impl SyncPreview {
    /// #8912 — the preview reports what the live run WOULD do: the same
    /// [`sync_disposition`] verdict the write path takes, split by whether the
    /// destination already holds the id.
    pub(super) fn classify(
        dest: &rusqlite::Connection,
        dest_row: Option<&models::Memory>,
        incoming: &models::Memory,
    ) -> Result<MergeOutcome> {
        Ok(match sync_disposition(dest, incoming)? {
            SyncDisposition::Write if dest_row.is_none() => MergeOutcome::New,
            SyncDisposition::Write => MergeOutcome::Update,
            SyncDisposition::KeptDestination | SyncDisposition::Covenant => MergeOutcome::Noop,
        })
    }
}

pub(super) fn sync_disposition(
    dest: &rusqlite::Connection,
    incoming: &models::Memory,
) -> Result<SyncDisposition> {
    if db::memory_is_tombstoned(dest, &incoming.id)?
        || db::memory_is_genuinely_archived(dest, &incoming.id)?
    {
        return Ok(SyncDisposition::Covenant);
    }
    let incoming_micros = crate::models::write_clock::WriteClock::from_caller(
        models::field_names::UPDATED_AT,
        &incoming.updated_at,
    )?
    .instant()
    .timestamp_micros();
    let dest_newer: bool = crate::storage::cli_queries::sync_destination_is_newer(
        dest,
        &incoming.id,
        &incoming.title,
        &incoming.namespace,
        incoming_micros,
    )?;
    Ok(if dest_newer {
        SyncDisposition::KeptDestination
    } else {
        SyncDisposition::Write
    })
}

/// #8912 + #10830 (`STD1-P2-1`) — route every admitted `ai-memory sync` write
/// through `merge_inbound_authorized` inside ONE atomic `in_write_txn` covering
/// both `sync_disposition` and the merge (preventing TOCTOU archive
/// resurrection) while passing `receiver_verified` for reconciled pull/merge
/// legs so verified `agent_attested` updates preserve `agent_attested`.
pub(super) fn sync_write(
    dest: &rusqlite::Connection,
    mem: &models::Memory,
    _mode: SyncWrite,
    receiver_verified: bool,
    tally: &mut SyncWriteTally,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let verdict: Result<(SyncDisposition, bool)> = db::in_write_txn(dest, || {
        let disposition = sync_disposition(dest, mem)?;
        if disposition == SyncDisposition::Write {
            // #8912 — an existing row with the SAME id in a DIFFERENT
            // `(title, namespace)` slot is an id collision that the upsert
            // key does not cover; refuse it so `sync` counts it under
            // `refused` and exits incomplete instead of overwriting the slot.
            if let Some(existing) = db::get_any(dest, &mem.id)?
                && (existing.title != mem.title || existing.namespace != mem.namespace)
            {
                anyhow::bail!(
                    "id collision for {} (destination slot ({:?}, {:?}) differs from incoming ({:?}, {:?}))",
                    mem.id,
                    existing.namespace,
                    existing.title,
                    mem.namespace,
                    mem.title,
                );
            }
            let applied = matches!(
                db::merge_inbound_authorized(dest, mem, receiver_verified, Some(&|_| true))?,
                crate::storage::InboundMergeOutcome::Applied(_)
            );
            return Ok((disposition, applied));
        }
        Ok((disposition, false))
    });
    match verdict {
        Ok((SyncDisposition::Write, true)) => tally.written += 1,
        Ok((SyncDisposition::Write, false)) => {}
        Ok((SyncDisposition::KeptDestination, _)) => tally.kept_destination += 1,
        Ok((SyncDisposition::Covenant, _)) => tally.skipped_by_covenant += 1,
        Err(e) => {
            tally.refused += 1;
            tracing::warn!(memory_id = %mem.id, "sync: destination refused the row: {e:#}");
            writeln!(out.stderr, "sync: refused memory {}: {e:#}", mem.id)?;
        }
    }
    Ok(())
}

/// #8912 — text lines for the non-zero sync outcomes, then the exit code
/// (precedent `cli/io.rs` `import_exit_code`): a refused row means the
/// destination is NOT a faithful copy, so the run exits non-zero.
pub(super) fn sync_outcome(
    tally: &SyncWriteTally,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    tracing::debug!(
        kept_destination = tally.kept_destination,
        "sync: older incoming rows kept the newer destination row"
    );
    if !json_out && tally.skipped_by_covenant > 0 {
        writeln!(
            out.stdout,
            "  {} row(s) skipped: the destination forgot or archived them",
            tally.skipped_by_covenant
        )?;
    }
    if tally.refused == 0 {
        return Ok(0);
    }
    let code = crate::export_scope::EXIT_EXPORT_INCOMPLETE;
    writeln!(
        out.stderr,
        "ERROR: this sync was INCOMPLETE — {} row(s) were refused by the destination \
         (named above). Exiting {code}.",
        tally.refused
    )?;
    Ok(code)
}

/// Execute the validated SQLite sync after the Postgres-store refusal guard.
#[allow(clippy::too_many_lines)]
pub(super) fn run_sqlite_sync(
    db_path: &Path,
    args: &SyncArgs,
    json_out: bool,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    // v1.0.0 #3435 — validate the direction BEFORE either database is
    // opened, so a typo cannot leave a freshly-created store behind.
    if !matches!(args.direction.as_str(), "pull" | "push" | "merge") {
        anyhow::bail!(
            "invalid direction: {} (use pull, push, merge)",
            args.direction
        );
    }
    // v1.0.0 #3435 — the remote is a store the OPERATOR NAMED and must
    // already exist. `db::open` `Connection::open`s (CREATES) a missing
    // path and replays the schema ladder over it, so a mistyped remote used
    // to be silently minted empty and the sync "succeeded" against it.
    ensure_remote_exists(&args.remote_db)?;
    if args.dry_run {
        // A dry run READS both stores and must not create, migrate or
        // otherwise touch either: the read-only funnel refuses a missing
        // local path too, instead of creating it.
        let local_conn = db::open_existing_read_only(db_path)?;
        let remote_conn = db::open_existing_read_only(&args.remote_db)?;
        cmd_sync_dry_run(&local_conn, &remote_conn, &args.direction, json_out, out)?;
        return Ok(0);
    }
    let local_conn = db::open(db_path)?;
    let remote_conn = db::open(&args.remote_db)?;
    let caller_id = identity::resolve_agent_id(cli_agent_id, None)?;
    // #8912 — every row any leg offers ends in exactly one named counter.
    let mut writes = SyncWriteTally::default();

    match args.direction.as_str() {
        "pull" => {
            let mems = db::export_all(&remote_conn)?;
            let links = export_links_with_attestation(&remote_conn)?;
            validate_final_lineage_graph(&local_conn, &links)?;
            let mut tally = InboundAttestTally::default();
            for mem in &mems {
                let mut owned = mem.clone();
                let original_claim = original_agent_claim(&owned);
                if !args.trust_source {
                    restamp_agent_id(&mut owned, &caller_id);
                }
                strip_sync_pubkey_binding(&mut owned, &mut tally.pubkey_bindings_stripped);
                let bound_pubkey = match resolve_sync_attestation_key(
                    &local_conn,
                    &owned,
                    original_claim.as_deref(),
                ) {
                    Ok(bound) => bound,
                    Err(e) => {
                        tally.key_history_refused += 1;
                        tracing::warn!(
                            memory_id = %owned.id,
                            "sync: signed row skipped because destination key-history resolution failed: {e}"
                        );
                        continue;
                    }
                };
                // #3457 — re-derive the attestation from what THIS node can
                // verify, before the row is validated or stored.
                if !reconcile_inbound_attestation(
                    &mut owned,
                    original_claim.as_deref(),
                    args.trust_source,
                    bound_pubkey.as_ref(),
                    &mut tally,
                ) {
                    continue;
                }
                if let Err(e) = validate::validate_memory(&owned) {
                    tracing::warn!("sync: skipping invalid memory {}: {}", owned.id, e);
                    continue;
                }
                let verified = crate::federation::inbound_attest::row_is_agent_attested(&owned);
                sync_write(
                    &local_conn,
                    &owned,
                    SyncWrite::Insert,
                    verified,
                    &mut writes,
                    out,
                )?;
            }
            let link_receipt = import_sync_links(&local_conn, &links, &caller_id)?;
            let n = writes.written;
            if json_out {
                let mut value = serde_json::json!({
                    "direction": "pull",
                    "imported": n,
                    // #3457 — additive: what the inbound attestation
                    // reconcile decided. Zero on the ordinary path.
                    (models::field_names::ATTESTATION_DOWNGRADED): tally.downgraded,
                    (models::field_names::FORGED_SIGNATURE_SKIPPED): tally.forged_skipped,
                    (models::field_names::PUBKEY_BINDINGS_STRIPPED): tally.pubkey_bindings_stripped,
                    "key_history_refused": tally.key_history_refused,
                    (models::field_names::SKIPPED_BY_COVENANT): writes.skipped_by_covenant,
                    "refused": writes.refused,
                });
                // #10422 — additive: the link receipt keys of the import.
                link_receipt.insert_into(&mut value);
                writeln!(out.stdout, "{value}")?;
            } else {
                writeln!(out.stdout, "pulled {n} memories from remote")?;
                write_attestation_tally(out, &tally)?;
                write_link_tally(out, "pulled", &link_receipt)?;
            }
        }
        "push" => {
            let mems = db::export_all(&local_conn)?;
            let links = export_links_with_attestation(&local_conn)?;
            validate_final_lineage_graph(&remote_conn, &links)?;
            let mut pubkey_bindings_stripped = 0usize;
            for mem in &mems {
                let mut owned = mem.clone();
                strip_sync_pubkey_binding(&mut owned, &mut pubkey_bindings_stripped);
                if let Err(e) = validate::validate_memory(&owned) {
                    tracing::warn!("sync: skipping invalid memory {}: {}", owned.id, e);
                    continue;
                }
                sync_write(
                    &remote_conn,
                    &owned,
                    SyncWrite::Insert,
                    false,
                    &mut writes,
                    out,
                )?;
            }
            let link_receipt = import_sync_links(&remote_conn, &links, &caller_id)?;
            let n = writes.written;
            if json_out {
                let mut value = serde_json::json!({
                    "direction": "push",
                    "exported": n,
                    (models::field_names::PUBKEY_BINDINGS_STRIPPED): pubkey_bindings_stripped,
                    (models::field_names::SKIPPED_BY_COVENANT): writes.skipped_by_covenant,
                    "refused": writes.refused,
                });
                // #10422 — additive: the link receipt keys of the remote leg.
                link_receipt.insert_into(&mut value);
                writeln!(out.stdout, "{value}")?;
            } else {
                writeln!(out.stdout, "pushed {n} memories to remote")?;
                write_link_tally(out, "pushed", &link_receipt)?;
                if pubkey_bindings_stripped > 0 {
                    writeln!(
                        out.stdout,
                        "  {pubkey_bindings_stripped} transported agent public-key binding(s) stripped; use the persisted PoP or lineage bind flow"
                    )?;
                }
            }
        }
        "merge" => {
            let r_mems = db::export_all(&remote_conn)?;
            let r_links = export_links_with_attestation(&remote_conn)?;
            let l_mems = db::export_all(&local_conn)?;
            let l_links = export_links_with_attestation(&local_conn)?;
            // Both legs leave the SAME final graph (the union), so one
            // verdict covers both directions.
            validate_final_lineage_graph(&local_conn, &r_links)?;
            let mut tally = InboundAttestTally::default();
            for mem in &r_mems {
                let mut owned = mem.clone();
                let original_claim = original_agent_claim(&owned);
                if !args.trust_source {
                    restamp_agent_id(&mut owned, &caller_id);
                }
                strip_sync_pubkey_binding(&mut owned, &mut tally.pubkey_bindings_stripped);
                let bound_pubkey = match resolve_sync_attestation_key(
                    &local_conn,
                    &owned,
                    original_claim.as_deref(),
                ) {
                    Ok(bound) => bound,
                    Err(e) => {
                        tally.key_history_refused += 1;
                        tracing::warn!(
                            memory_id = %owned.id,
                            "sync: signed row skipped because destination key-history resolution failed: {e}"
                        );
                        continue;
                    }
                };
                if !reconcile_inbound_attestation(
                    &mut owned,
                    original_claim.as_deref(),
                    args.trust_source,
                    bound_pubkey.as_ref(),
                    &mut tally,
                ) {
                    continue;
                }
                if validate::validate_memory(&owned).is_err() {
                    continue;
                }
                let verified = crate::federation::inbound_attest::row_is_agent_attested(&owned);
                sync_write(
                    &local_conn,
                    &owned,
                    SyncWrite::InsertIfNewer,
                    verified,
                    &mut writes,
                    out,
                )?;
            }
            let pulled = writes.written;
            for mem in &l_mems {
                let mut owned = mem.clone();
                strip_sync_pubkey_binding(&mut owned, &mut tally.pubkey_bindings_stripped);
                if validate::validate_memory(&owned).is_err() {
                    continue;
                }
                sync_write(
                    &remote_conn,
                    &owned,
                    SyncWrite::InsertIfNewer,
                    false,
                    &mut writes,
                    out,
                )?;
            }
            let pushed = writes.written.saturating_sub(pulled);
            // Every node of BOTH legs exists on both sides before either edge
            // set is imported (v1.0.0 #3435 — edges after nodes).
            let pulled_links = import_sync_links(&local_conn, &r_links, &caller_id)?;
            let pushed_links = import_sync_links(&remote_conn, &l_links, &caller_id)?;
            if json_out {
                let mut value = serde_json::json!({
                    "direction": "merge",
                    "pulled": pulled,
                    "pushed": pushed,
                    // #3457 — additive; describes the INBOUND leg only.
                    (models::field_names::ATTESTATION_DOWNGRADED): tally.downgraded,
                    (models::field_names::FORGED_SIGNATURE_SKIPPED): tally.forged_skipped,
                    (models::field_names::PUBKEY_BINDINGS_STRIPPED): tally.pubkey_bindings_stripped,
                    "key_history_refused": tally.key_history_refused,
                    // #8912 — summed over BOTH legs.
                    (models::field_names::SKIPPED_BY_COVENANT): writes.skipped_by_covenant,
                    "refused": writes.refused,
                    // #10422 — additive: the remote leg's link receipt.
                    "push_links": link_receipt_json(&pushed_links),
                });
                // #10422 — additive: the INBOUND leg's link receipt keys,
                // top level like the #3457 keys above.
                pulled_links.insert_into(&mut value);
                writeln!(out.stdout, "{value}")?;
            } else {
                writeln!(out.stdout, "merged: pulled {pulled}, pushed {pushed}")?;
                write_attestation_tally(out, &tally)?;
                write_link_tally(out, "pulled", &pulled_links)?;
                write_link_tally(out, "pushed", &pushed_links)?;
            }
        }
        _ => unreachable!("direction validated before either database was opened"),
    }
    sync_outcome(&writes, json_out, out)
}

pub(super) fn ensure_remote_exists(remote: &Path) -> Result<()> {
    match remote.try_exists() {
        Ok(true) => Ok(()),
        Ok(false) => anyhow::bail!("{SYNC_REMOTE_MISSING_REFUSAL}: {}", remote.display()),
        Err(e) => anyhow::bail!("cannot stat sync remote {}: {e}", remote.display()),
    }
}

/// v1.0.0 #3435 — assert ONCE, before any write, that the lineage graph a
/// leg leaves on `destination` (its existing edges plus `incoming`) is a
/// DAG. See [`crate::storage::lineage_import`]: the per-write wall-clock
/// guard is bypassed by the inbound funnel [`import_sync_links`] uses, and
/// this structural verdict is what makes that bypass safe and the import
/// independent of edge order. A genuine cycle fails the WHOLE sync.
pub(super) fn validate_final_lineage_graph(
    destination: &rusqlite::Connection,
    incoming: &[models::MemoryLink],
) -> Result<()> {
    let existing = db::export_links(destination)?;
    crate::storage::lineage_import::validate_complete_lineage_dag(
        existing.iter().chain(incoming.iter()),
    )
    .map_err(|cycle| anyhow::anyhow!("sync refused: {cycle}"))
}

/// v1.0.0 #3435 — replay `links` onto `conn` AFTER every node landed.
///
/// #10422 — every link goes through the ONE link restore rule and the ONE
/// write every other lane uses
/// ([`crate::portability::link_restore::restore_sync_links`]): the
/// signature is verified against THIS node's keys, a forged link writes
/// nothing and is counted, the stored `attest_level` is the level this node
/// proves, a differing stored row is kept and counted, and a link without
/// `created_at` is refused with its reason. The gate set is the
/// federation-inbound one: the per-write Pass-0 wall-clock lineage
/// heuristic is bypassed (already covered by
/// [`validate_final_lineage_graph`]) and the `reflects_on` structural cycle
/// check stays. A gate refusal or a write failure is an error naming the
/// edge (#3435); an invalid triple is counted as refused, with a WARN.
pub(super) fn import_sync_links(
    conn: &rusqlite::Connection,
    links: &[models::MemoryLink],
    caller_id: &str,
) -> Result<LinkReceipt> {
    let receipt = crate::portability::link_restore::restore_sync_links(conn, links, caller_id)?;
    for warning in receipt.capped_warnings() {
        tracing::warn!("sync: {warning}");
    }
    Ok(receipt)
}

/// #10422 — the link receipt keys of one sync leg as a JSON object.
pub(super) fn link_receipt_json(receipt: &LinkReceipt) -> serde_json::Value {
    let mut value = serde_json::json!({});
    receipt.insert_into(&mut value);
    value
}

/// #10422 — one text line for a leg whose links did not all land as sent.
pub(super) fn write_link_tally(
    out: &mut CliOutput<'_>,
    leg: &str,
    receipt: &LinkReceipt,
) -> Result<()> {
    let a = &receipt.admission;
    if receipt.accounted() > a.applied {
        writeln!(
            out.stdout,
            "  {leg} links: {} applied, {} forged skipped, {} conflict kept, {} lowered, {} relabeled, {} refused",
            a.applied, a.forged_skipped, a.conflict_kept, a.lowered, a.relabeled, receipt.refused
        )?;
    }
    Ok(())
}

pub(super) fn cmd_sync_dry_run(
    local_conn: &rusqlite::Connection,
    remote_conn: &rusqlite::Connection,
    direction: &str,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let l_mems = db::export_all(local_conn)?;
    let r_mems = db::export_all(remote_conn)?;
    let l_links = db::export_links(local_conn)?;
    let r_links = db::export_links(remote_conn)?;
    // v1.0.0 #3435 — the preview reports the same verdict the live run
    // would refuse on, so an operator sizing a sync learns about a cycle
    // BEFORE committing to it.
    crate::storage::lineage_import::validate_complete_lineage_dag(
        l_links.iter().chain(r_links.iter()),
    )
    .map_err(|cycle| anyhow::anyhow!("sync refused: {cycle}"))?;

    let local_by_id: std::collections::HashMap<&str, &models::Memory> =
        l_mems.iter().map(|m| (m.id.as_str(), m)).collect();
    let remote_by_id: std::collections::HashMap<&str, &models::Memory> =
        r_mems.iter().map(|m| (m.id.as_str(), m)).collect();

    let mut preview = SyncPreview::default();

    let classify_pull = direction != "push";
    let classify_push = direction != "pull";

    if classify_pull {
        for mem in &r_mems {
            match SyncPreview::classify(local_conn, local_by_id.get(mem.id.as_str()).copied(), mem)?
            {
                MergeOutcome::New => preview.would_pull_new += 1,
                MergeOutcome::Update => preview.would_pull_update += 1,
                MergeOutcome::Noop => preview.would_pull_noop += 1,
            }
        }
        preview.would_pull_links = r_links.len();
    }

    if classify_push {
        for mem in &l_mems {
            match SyncPreview::classify(
                remote_conn,
                remote_by_id.get(mem.id.as_str()).copied(),
                mem,
            )? {
                MergeOutcome::New => preview.would_push_new += 1,
                MergeOutcome::Update => preview.would_push_update += 1,
                MergeOutcome::Noop => preview.would_push_noop += 1,
            }
        }
        preview.would_push_links = l_links.len();
    }

    if json_out {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "dry_run": true,
                "direction": direction,
                "pull": {
                    "new": preview.would_pull_new,
                    "update": preview.would_pull_update,
                    "noop": preview.would_pull_noop,
                    "links": preview.would_pull_links,
                },
                "push": {
                    "new": preview.would_push_new,
                    "update": preview.would_push_update,
                    "noop": preview.would_push_noop,
                    "links": preview.would_push_links,
                }
            })
        )?;
    } else {
        writeln!(
            out.stdout,
            "DRY RUN — no changes written. Direction: {direction}"
        )?;
        if classify_pull {
            writeln!(
                out.stdout,
                "  pull: {} new, {} update, {} noop, {} links",
                preview.would_pull_new,
                preview.would_pull_update,
                preview.would_pull_noop,
                preview.would_pull_links
            )?;
        }
        if classify_push {
            writeln!(
                out.stdout,
                "  push: {} new, {} update, {} noop, {} links",
                preview.would_push_new,
                preview.would_push_update,
                preview.would_push_noop,
                preview.would_push_links
            )?;
        }
    }
    Ok(())
}
