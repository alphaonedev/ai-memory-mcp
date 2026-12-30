// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Live data-class staging stages: tombstones, memories, and links.

use anyhow::{Context, Result};
use rusqlite::{Connection, params};

use super::attestation::apply_import_attestation;
use super::types::{
    IMPORT_TRACE_TARGET, ImportOptions, ImportReport, memory_row_exists, normalise_import_overlay,
    quarantine_if_unverified_import, restamp_inbound_identity,
};
use crate::portability::emit::ExportEnvelope;
use crate::storage::ConflictMode;

pub(super) fn apply_forget_tombstones(
    conn: &Connection,
    env: &ExportEnvelope,
    report: &mut ImportReport,
) -> Result<()> {
    // (1) forget_tombstones FIRST — tombstone-before-admit. The bundle's
    // tombstones are staged into the SAME `forget_tombstones` table the
    // step-(2) destination probe reads, so one probe covers both the
    // bundle's tombstones and the destination's pre-existing ones (#2208).
    for t in &env.forget_tombstones {
        // #2208 re-audit N2 — a bundle tombstone is UNAUTHENTICATED input,
        // and the substrate's resurrection guard is EXISTENCE-based. If the
        // id is currently LIVE at the destination, staging the tombstone
        // would plant the contradictory live-row+tombstone state AND
        // permanently suppress the id's future federation/import admission
        // — an erasure the destination operator never ordered. Refuse to
        // plant it: skip + WARN, keep the destination's live truth (the
        // dest's own `memory_forget` funnel is the only sanctioned eraser
        // of a live dest row). A tombstone for a NOT-live id still stages
        // (the legitimate erasure-receipt transfer).
        if crate::storage::get(conn, &t.memory_id)
            .with_context(|| format!("import: live probe for tombstone {}", t.memory_id))?
            .is_some()
        {
            report.tombstones_skipped_live += 1;
            report.warnings.push(format!(
                "forget_tombstone for {} skipped: the id is LIVE at the destination — a \
                 bundle tombstone cannot suppress a live destination row (erase it via \
                 memory_forget at the destination if intended)",
                t.memory_id
            ));
            tracing::warn!(
                target: IMPORT_TRACE_TARGET,
                memory_id = %t.memory_id,
                "bundle forget_tombstone skipped: id is live at the destination"
            );
            continue;
        }
        let signature_bytes = t.signature.as_ref().map(|h| h.0.as_slice());
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO forget_tombstones \
                (memory_id, namespace, forgotten_at, agent_id, signature) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    t.memory_id,
                    t.namespace,
                    t.forgotten_at,
                    t.agent_id,
                    signature_bytes
                ],
            )
            .with_context(|| format!("import forget_tombstone for memory {}", t.memory_id))?;
        // #3149 — the affected-row count was DISCARDED here (`+= 1`
        // unconditionally), so an `OR IGNORE` suppressed by a DIFFERENT
        // surviving row at this `memory_id` PK (two nodes forgot the same id
        // with a different `forgotten_at` / erasure signature) was reported as
        // STAGED while the destination kept its own bytes — a report that
        // asserts rows which never landed. Apply the same identical-or-refuse
        // discipline the signed lanes use: byte-identical ⇒ an honest
        // idempotent re-import; divergent ⇒ REFUSE (a forget receipt is a
        // signed erasure attestation, so silently keeping one and claiming the
        // other landed would falsify proof-of-erasure).
        if n == 0 {
            let identical: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM forget_tombstones \
                     WHERE memory_id = ?1 AND namespace = ?2 AND forgotten_at = ?3 \
                       AND agent_id IS ?4 AND signature IS ?5)",
                    params![
                        t.memory_id,
                        t.namespace,
                        t.forgotten_at,
                        t.agent_id,
                        signature_bytes
                    ],
                    |r| r.get(0),
                )
                .with_context(|| {
                    format!(
                        "import: identity probe for forget_tombstone {}",
                        t.memory_id
                    )
                })?;
            if !identical {
                anyhow::bail!(
                    "import forget_tombstone for memory {}: the INSERT was suppressed and the \
                     destination does NOT hold a byte-identical receipt — a DIFFERENT erasure \
                     receipt occupies this memory_id (different forgotten_at / agent_id / \
                     signature), or a table constraint rejected the row. Refusing rather than \
                     silently dropping the bundle's receipt while reporting it as staged",
                    t.memory_id
                );
            }
            report.idempotent_rows_already_present += 1;
        }
        report.forget_tombstones += n;
    }
    Ok(())
}

pub(super) fn apply_memories(
    conn: &Connection,
    env: &ExportEnvelope,
    opts: &ImportOptions,
    report: &mut ImportReport,
) -> Result<()> {
    // (2) memories (tombstoned/archived skipped; id-keyed idempotent) + links.
    for mem in &env.memories {
        // #2208 — the forget covenant: a signed forget receipt is a promise.
        // The DESTINATION's `forget_tombstones` (now also holding the
        // bundle's own tombstones from step 1) is authoritative — a
        // dest-forgotten row probes `None` on `storage::get` (it was
        // erased), so without this gate a re-import RESURRECTED it and left
        // a live row alongside its own FORGET tombstone. Same structural
        // prevention `insert_if_newer` applies on the federation funnel.
        if crate::storage::memory_is_tombstoned(conn, &mem.id)
            .with_context(|| format!("import: tombstone probe for memory {}", mem.id))?
        {
            report.tombstoned_skipped += 1;
            continue;
        }
        // #2208 adjacent — a row the destination ARCHIVED also probes `None`
        // on `storage::get`; re-admitting it live would leave the id in
        // BOTH `memories` and `archived_memories` (dual residency). The
        // sanctioned way back to live is `memory_archive_restore`.
        //
        // v1.0.0 #2570 — DISCRIMINATE the archive_reason via the shared
        // `memory_is_genuinely_archived` predicate (identical to the v1
        // `cli::io` funnel): skip ONLY a GENUINE archival. #1725 snapshots the
        // prior content of a STILL-LIVE row into `archived_memories` under
        // `archive_reason='in_place_edit'` on every in-place edit, so keying on
        // mere presence made an edited-but-live row fail the re-import of its
        // OWN backup. This admits the in_place_edit snapshot and blocks only a
        // real archival.
        if crate::storage::memory_is_genuinely_archived(conn, &mem.id)
            .with_context(|| format!("import: archive probe for memory {}", mem.id))?
        {
            report.archived_skipped += 1;
            continue;
        }
        // v1.0.0 #2569 — IDEMPOTENT same-id re-import: a row already LIVE at
        // the destination is a NO-OP (counted `idempotent_skipped`, NOT
        // `memories` — no write happened), never a refusal. The durable row is
        // the source of truth and is NEVER overwritten (#2878 never-clobber).
        // A WARNING is surfaced when the incoming DURABLE content (title /
        // content, never restamped metadata) diverges from the stored row, so
        // a divergent backup is not silently swallowed (5-agent vote
        // 4d3ea1c5). Runs AFTER the forget/archive covenant gates, so it never
        // resurrects a forgotten/archived id.
        if let Some(existing) = crate::storage::get(conn, &mem.id)
            .with_context(|| format!("import: probing existing memory {}", mem.id))?
        {
            if crate::storage::imported_row_diverges(&existing, mem) {
                report.warnings.push(format!(
                    "memory {} already present — durable row kept; incoming content differs",
                    mem.id
                ));
            }
            report.idempotent_skipped += 1;
            continue;
        }
        let mut staged = mem.clone();
        // #2211 — the L1 restamp-by-default provenance hygiene (shared with
        // the `archived_memories[]` lane since #3150).
        let original_claim = restamp_inbound_identity(&mut staged, opts, report);
        if crate::storage::strip_unproven_agent_pubkey_binding(&mut staged) {
            report.pubkey_bindings_stripped += 1;
            report.warnings.push(format!(
                "memory {}: imported agent_pubkey binding stripped; bind with a persisted \
                 proof-of-possession challenge or verified lineage succession",
                staged.id
            ));
            tracing::warn!(
                target: IMPORT_TRACE_TARGET,
                memory_id = %staged.id,
                "imported _agents public-key binding stripped: wire trust is not key possession (#3464)"
            );
        }
        // #2353 (sibling of #2340) — redact to the TO-BE-PERSISTED form
        // BEFORE the attestation re-derivation below, so the stamp covers
        // exactly the bytes `storage::insert_imported`'s origin-blind screen
        // will persist. Under `redact` mode a bundle row whose signature
        // covers RAW secret-bearing bytes would otherwise land
        // `agent_attested` with mutated stored bytes (the #2340
        // stamp-then-redact class); the helper drops the now-uncoverable
        // signature so the row lands honestly `claimed`. This runs under
        // EVERY non-`off` screen mode (`redact_memory_for_storage` keys off
        // `mode != Off`), so it — not the `validate_memory` caller screen
        // below — is what neutralises credential material on this funnel: by
        // the time validation runs the bytes are already masked. Masking
        // rather than refusing is deliberate here (capture-first: an import
        // must not destroy the operator's own archive because a historical
        // row happens to carry a credential).
        if let Err(refusal) = crate::secret_screen::redact_inbound_before_attestation(&mut staged) {
            report.invalid_skipped += 1;
            report.warnings.push(format!(
                "memory {} skipped: secret screen residual refusal: {refusal}",
                staged.id
            ));
            const M_IMP_SCREEN: &str =
                "bundle memory skipped: secret screen residual refusal (#10830 SEC-P1-1)";
            tracing::warn!(target: IMPORT_TRACE_TARGET, memory_id = %staged.id, refusal = %refusal, "{M_IMP_SCREEN}");
            continue;
        }
        // ── Pre-ship 3x7 HIGH-1 — NEVER trust wire attestation. ──
        // Bundles are UNAUTHENTICATED input (this module's own threat
        // model), yet pre-fix the wire-supplied `metadata.attest_level` /
        // `write_signature` / `agent_pubkey` persisted VERBATIM — a crafted
        // bundle minted `attest_level=agent_attested` rows this node's
        // trust surfaces (`row_is_agent_attested`, quarantine routing,
        // forensics) then believed. Re-derive the attestation from what the
        // DESTINATION can verify, mirroring the federation
        // `apply_inbound_write_attestation` discipline (reused via the same
        // `stamp_attestation` gate). A presented-but-FORGED signature skips
        // the row (per-row skip + WARN, the federation caller's
        // disposition); everything else lands `claimed` at worst.
        if !apply_import_attestation(
            conn,
            &mut staged,
            original_claim.as_deref(),
            opts.trust_source,
            report,
        )? {
            continue;
        }
        // #10646 (G-16) — strip untrusted inbound contaminated/quarantined
        // overlay unless the operator explicitly opted into `--trust-source`.
        normalise_import_overlay(&mut staged, opts.trust_source);
        // ── Pre-ship 3x7 HIGH-2 — L1-parity input validation. ──
        // The `cli::io` L1 wire-form has validated every imported row since
        // #1780 (`validate::validate_memory` at src/cli/io.rs); the v2
        // route ran ZERO validation, landing rows that violate every write
        // invariant (MAX_CONTENT_SIZE, priority/confidence ranges, RFC3339
        // timestamps incl. #1834 valid_from/valid_until). Its caller-origin
        // credential screen is already satisfied — the redact step above
        // masked any credential material — so what this gate actually
        // enforces here is the shape/range/format class. Per-row skip + WARN
        // — the bundle continues, matching the
        // tombstone/conflict disposition posture; never a silent accept.
        if let Err(e) = crate::validate::validate_memory(&staged) {
            report.invalid_skipped += 1;
            report.warnings.push(format!(
                "memory {} skipped: failed input validation: {e}",
                staged.id
            ));
            tracing::warn!(
                target: IMPORT_TRACE_TARGET,
                memory_id = %staged.id,
                error = %e,
                "bundle memory skipped: failed L1-parity input validation (pre-ship 3x7)"
            );
            continue;
        }
        // #10646 (G-16) — quarantine unverified rows when `--quarantine-unverified`
        // is enabled (after validation so invalid rows stay skipped, not counted).
        if quarantine_if_unverified_import(&mut staged, opts.quarantine_unverified) {
            report.quarantined_unverified += 1;
        }
        // #2211 — honour the operator's `(title, namespace)` collision
        // disposition (the L1 `--on-conflict` semantics). Pre-#2211 the v2
        // path always took `storage::insert`'s silent upsert-merge, which
        // CLOBBERED an existing destination row's content whenever an
        // imported memory (different id) collided on `(title, namespace)`.
        let collision =
            crate::storage::find_by_title_namespace(conn, &staged.title, &staged.namespace, None)
                .with_context(|| format!("import: collision probe for memory {}", staged.id))?;
        // #2878 — whether the write below must be ATOMICALLY fail-closed
        // (`insert_imported_no_overwrite`, `INSERT … ON CONFLICT DO NOTHING`).
        // Every non-`Merge` disposition promises "never clobber the
        // destination's durable text", so a concurrent writer that raced into
        // `(title, namespace)` BETWEEN the probe above and the write must be
        // REFUSED, not upsert-merged — the North-Star lost-update #2771 closed
        // on the create funnel, here on the Portability-v2 importer. Only
        // `Merge` (the operator's opt-in silent upsert-merge) keeps the upsert;
        // the non-race path is byte-identical under both writes (`DO NOTHING`
        // and `DO UPDATE` behave the same when there is no conflict), so
        // `Version`'s suffix semantics and `Merge`'s upsert semantics are
        // unchanged — only the raced-collision outcome flips from a silent
        // clobber to a skip.
        let fail_closed = opts.on_conflict != ConflictMode::Merge;
        if let Some(existing_id) = collision {
            match opts.on_conflict {
                // Legacy silent upsert-merge — the operator opted in, EXCEPT
                // #8932/#8968 cross-owner (title, namespace) overwrite is
                // refused fail-closed by owner_guard.
                ConflictMode::Merge => {
                    if existing_id != staged.id
                        && let Ok(Some(existing)) = crate::storage::get(conn, &existing_id)
                    {
                        let existing_owner = existing
                            .metadata
                            .get(crate::META_KEY_AGENT_ID)
                            .and_then(serde_json::Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        let incoming_owner = staged
                            .metadata
                            .get(crate::META_KEY_AGENT_ID)
                            .and_then(serde_json::Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        if let (Some(eo), Some(io)) = (existing_owner, incoming_owner)
                            && eo != io
                        {
                            report.conflicts_skipped += 1;
                            report.warnings.push(format!(
                                "memory {} skipped by owner_guard: cross-owner (title, namespace) collision with existing {existing_id} (#8932/#8968)",
                                staged.id
                            ));
                            continue;
                        }
                    }
                }
                // Default: auto-suffix the INCOMING title so both rows
                // persist — never clobber the destination's durable text.
                ConflictMode::Version => {
                    staged.title = crate::storage::next_versioned_title(
                        conn,
                        &staged.title,
                        &staged.namespace,
                    )?;
                }
                // Refuse + skip the colliding row, continue the bundle
                // (the documented L1 `--on-conflict error` semantics).
                ConflictMode::Error => {
                    report.conflicts_skipped += 1;
                    report.warnings.push(format!(
                        "memory {} skipped: (title, namespace) collision with existing {existing_id}",
                        staged.id
                    ));
                    continue;
                }
            }
        }
        // Fresh rows go through `storage::insert_imported` (same screening +
        // FTS trigger + deterministic cid re-derivation funnel as
        // `storage::insert`, but WITHOUT advancing this node's vector-clock
        // component — remote-admission semantics mirroring `insert_if_newer`,
        // #2211: the destination did not author these rows). It opens no
        // inner transaction. #2878 — under the non-`Merge` dispositions the
        // write is the fail-closed `insert_imported_no_overwrite`, so a racer
        // that took the key AFTER the probe cannot be silently clobbered.
        let write_result = if fail_closed {
            crate::storage::insert_imported_no_overwrite(conn, &staged)
        } else {
            crate::storage::insert_imported(conn, &staged)
        };
        match write_result {
            Ok(_) => {
                report.memories += 1;
            }
            // #2878 — the fail-closed write refused a `(title, namespace)`
            // collision that raced past the probe above. Skip the row with the
            // SAME disposition as the probe-hit `Error` arm (count + WARN +
            // continue), never a silent overwrite and never a bundle abort — a
            // conflict has always been a per-row skip on this funnel, not an
            // all-or-nothing failure.
            Err(e) if e.downcast_ref::<crate::storage::ConflictError>().is_some() => {
                let existing_id = e
                    .downcast_ref::<crate::storage::ConflictError>()
                    .map_or_else(String::new, |c| c.existing_id.clone());
                report.conflicts_skipped += 1;
                report.warnings.push(format!(
                    "memory {} skipped: (title, namespace) collision with existing {existing_id} \
                     (raced past the collision probe)",
                    staged.id
                ));
                continue;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("import memory {}", staged.id));
            }
        }
    }
    Ok(())
}

pub(super) fn apply_links(
    conn: &Connection,
    env: &ExportEnvelope,
    report: &mut ImportReport,
) -> Result<()> {
    let mut link_tally = crate::portability::link_restore::LinkAdmission::default();
    for link in &env.links {
        // Pre-ship 3x7 HIGH-2 (link lane) — L1 parity with the `cli::io`
        // per-link `validate::validate_link` gate: id shape, closed
        // relation vocabulary, and the self-link refusal. Per-row skip +
        // WARN; the bundle continues.
        if let Err(e) =
            crate::validate::validate_link(&link.source_id, &link.target_id, link.relation.as_str())
        {
            report.invalid_links_skipped += 1;
            report.warnings.push(format!(
                "link {}->{} skipped: failed input validation: {e}",
                link.source_id, link.target_id
            ));
            tracing::warn!(
                target: IMPORT_TRACE_TARGET,
                source_id = %link.source_id,
                target_id = %link.target_id,
                error = %e,
                "bundle link skipped: failed L1-parity input validation (pre-ship 3x7)"
            );
            continue;
        }
        // ── Pre-ship 3x7 F1 — endpoint-presence gate (FK-abort trap). ──
        // `memory_links.source_id`/`target_id` carry `REFERENCES
        // memories(id)` FKs and `db::open` sets `PRAGMA foreign_keys=ON`.
        // SQLite's ON-CONFLICT resolution does NOT apply to FOREIGN KEY
        // constraints, so `INSERT OR IGNORE` does NOT skip a dangling edge
        // — it raises an FK error that `?`-aborts the whole all-or-nothing
        // transaction (zero rows land, the report/WARNs never surface),
        // directly contradicting the per-row skip disposition. Probe both
        // endpoints against the STAGED state (the memories loop above ran
        // in this same transaction) and skip + WARN + count any edge whose
        // endpoint is absent: skipped earlier in this import (tombstoned /
        // archived / invalid / forged / conflict-refused) or simply never
        // present at the destination.
        if !memory_row_exists(conn, &link.source_id)? || !memory_row_exists(conn, &link.target_id)?
        {
            report.links_skipped_missing_endpoint += 1;
            report.warnings.push(format!(
                "link {}->{} skipped: an endpoint memory is absent at the destination \
                 (skipped earlier in this import, or never present)",
                link.source_id, link.target_id
            ));
            tracing::warn!(
                target: IMPORT_TRACE_TARGET,
                source_id = %link.source_id,
                target_id = %link.target_id,
                "bundle link skipped: endpoint memory absent — inserting it would FK-abort \
                 the whole import transaction (pre-ship 3x7 F1)"
            );
            continue;
        }
        // #9948 / #10386 / #10388 / #9487 — the ONE link admission and the ONE
        // link write (`portability::link_restore`). Byte-preserving: valid_from,
        // valid_until, observed_by, signature and verified cids land verbatim
        // (a carried cid matching a present endpoint's stored cid is kept
        // whatever `lineage_dag_enabled()` says; a mismatched carried cid for a
        // present endpoint fails closed; an uncarried one backfills from the
        // staged endpoint while the DAG is on, #2215). The level is the one
        // this destination proves by verifying the signature again, never the
        // bundle's claim. `OR IGNORE` is idempotent on the natural key ONLY —
        // it does NOT cover FK violations, which is why the endpoint probe
        // above runs first.
        // #10414: an ignored insert whose stored row differs is kept and
        // counted in `links_conflict_kept` (V-1); a link the write refuses
        // (no `created_at`) or a constraint suppressed fails the import
        // closed, before its transaction commits.
        let outcome = crate::portability::link_restore::restore_live_link(
            conn,
            link,
            &mut link_tally,
            &mut report.warnings,
        )?;
        match outcome {
            crate::portability::link_restore::LinkRestoreOutcome::Refused(reason) => {
                anyhow::bail!(
                    "link {}->{} ({}) refused: {reason}",
                    link.source_id,
                    link.target_id,
                    link.relation
                );
            }
            crate::portability::link_restore::LinkRestoreOutcome::Suppressed => {
                anyhow::bail!(
                    "link {}->{} ({}) refused: {}",
                    link.source_id,
                    link.target_id,
                    link.relation,
                    crate::portability::link_restore::LINK_SUPPRESSED
                );
            }
            crate::portability::link_restore::LinkRestoreOutcome::Written
            | crate::portability::link_restore::LinkRestoreOutcome::AlreadyPresent
            | crate::portability::link_restore::LinkRestoreOutcome::ConflictKept
            | crate::portability::link_restore::LinkRestoreOutcome::ForgedSkipped => {}
        }
        report.links += outcome.rows();
    }
    report.links_attest_lowered += link_tally.lowered;
    report.links_attest_forged_skipped += link_tally.forged_skipped;
    report.links_attest_relabeled += link_tally.relabeled;
    report.links_conflict_kept += link_tally.conflict_kept;
    Ok(())
}
