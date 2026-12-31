// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Archived data-class staging stages: archived memories, namespace metadata, and archived links.

use anyhow::{Context, Result};
use rusqlite::{Connection, params};

use super::attestation::apply_import_attestation;
use super::types::{IMPORT_TRACE_TARGET, ImportOptions, ImportReport, restamp_inbound_identity};
use crate::portability::emit::ExportEnvelope;

pub(super) fn apply_archived_memories(
    conn: &Connection,
    env: &ExportEnvelope,
    opts: &ImportOptions,
    report: &mut ImportReport,
) -> Result<()> {
    // (2b) archived_memories — v1.0.0 #2571. Byte-preserved for every
    // column EXCEPT content/encrypted_envelope, which are RE-SEALED against
    // the DESTINATION's at-rest encryption policy (Fable review F2,
    // 2026-08-11): the export DTO carries `content` DECRYPTED (exactly like
    // `memories[]` — the export boundary always emits plaintext, never
    // ciphertext, so the JSON bundle itself is the portable artifact), so
    // an unconditional raw insert of that plaintext would land PLAINTEXT
    // at rest on an encryption-enabled destination even though every other
    // write path (`archive_memory_no_tx`'s native archive, and the live
    // `memories[]` import lane via `insert_imported`/`insert_inner`) seals
    // it. Mirrors the live-import reseal: `crate::encryption::seal_content`
    // is generic over an arbitrary (content, agent_id) pair (fresh
    // per-record DEK + nonce, no dependency on which table the ciphertext
    // lands in) — a no-op `Ok(None)` when encryption is disabled or content
    // is empty. No re-validation otherwise (an archived row was already
    // vetted when originally stored, and its content already crossed the
    // export confidentiality screen). Guard against illegal dual
    // residency: a GENUINE archival must never coexist with a LIVE row at
    // the same id — the same invariant `memory_is_genuinely_archived`
    // enforces the other direction on the memories loop above; #2570's
    // `in_place_edit` live-snapshot is the deliberate exception and is
    // always admitted.
    for dto in &env.archived_memories {
        let mut row: crate::portability::read::ArchivedMemoryRow = dto.clone().into();
        let is_live = crate::storage::get(conn, &row.memory.id)
            .with_context(|| {
                format!(
                    "import: liveness probe for archived memory {}",
                    row.memory.id
                )
            })?
            .is_some();
        if is_live && row.archive_reason != crate::models::field_names::ARCHIVE_REASON_IN_PLACE_EDIT
        {
            report.archived_memories_skipped_dual_residency += 1;
            report.warnings.push(format!(
                "archived memory {} skipped: the id is LIVE at the destination and the \
                 archive reason ({}) is not in_place_edit — admitting it would create \
                 illegal dual residency (live + archived under the same id)",
                row.memory.id, row.archive_reason
            ));
            continue;
        }
        // ── #3150 — the archived lane runs the SAME three admission gates as
        // the live `memories[]` lane. ──
        //
        // Pre-fix this lane went DTO → liveness probe → seal_content → raw
        // INSERT, justified only by "an archived row was already vetted when
        // originally stored" — which trusts the PRODUCER, while this module's
        // own threat model declares bundles "UNAUTHENTICATED input … earns no
        // implicit trust (fail-closed, #2211)". A crafted bundle could
        // therefore land a forged `attest_level=agent_attested` +
        // `write_signature` and oversized / secret-bearing content through
        // `archived_memories[]` that the SAME row was refused / downgraded for
        // through `memories[]` — a gate is not a gate if one lane skips it.
        //
        // The three gates, in the live lane's order (`:551` / `:564` / `:581`
        // pre-fix line numbers):
        //   1. restamp the identity claim (see `restamp_inbound_identity` — an
        //      archived row's `metadata.agent_id` is the ownership predicate
        //      `restore_archived_for_caller` gates on);
        //   2. redact-before-attestation (#2353) then re-derive the
        //      attestation from what the DESTINATION can verify (HIGH-1
        //      "NEVER trust wire attestation"); a presented-but-FORGED
        //      signature SKIPS the row, exactly like the live lane;
        //   3. L1-parity `validate_memory` (HIGH-2) — size / range / RFC3339
        //      shape enforcement. Per-row skip + WARN + counted; the bundle
        //      continues, matching every other per-row disposition on this
        //      funnel. (Credential material is already MASKED by step 2's
        //      redact, exactly as on the live lane — the archive can no
        //      longer take a raw credential verbatim.)
        let original_claim = restamp_inbound_identity(&mut row.memory, opts, report);
        if crate::storage::strip_unproven_agent_pubkey_binding(&mut row.memory) {
            report.pubkey_bindings_stripped += 1;
            report.warnings.push(format!(
                "archived memory {}: imported agent_pubkey binding stripped; restore cannot \
                 bootstrap trust without proof of possession or verified lineage",
                row.memory.id
            ));
            tracing::warn!(
                target: IMPORT_TRACE_TARGET,
                memory_id = %row.memory.id,
                "archived _agents public-key binding stripped: archive restore is not key possession (#3464)"
            );
        }
        if let Err(refusal) =
            crate::secret_screen::redact_inbound_before_attestation(&mut row.memory)
        {
            report.invalid_skipped += 1;
            report.warnings.push(format!(
                "archived memory {} skipped: secret screen residual refusal: {refusal}",
                row.memory.id
            ));
            const M_ARC_SCREEN: &str =
                "bundle archived memory skipped: secret screen residual refusal (#10830 SEC-P1-1)";
            tracing::warn!(target: IMPORT_TRACE_TARGET, memory_id = %row.memory.id, refusal = %refusal, "{M_ARC_SCREEN}");
            continue;
        }
        if !apply_import_attestation(
            conn,
            &mut row.memory,
            original_claim.as_deref(),
            opts.trust_source,
            report,
        )? {
            continue;
        }
        // #10830 (`STD2-NHI-P0-1`) — strip wire `metadata.corroboration` and
        // `model_family_attest` (plus node-local overlays when not trusted) on
        // archived imports identically to `apply_live.rs`.
        super::types::normalise_import_overlay(&mut row.memory, opts.trust_source);
        if let Err(e) = crate::validate::validate_memory(&row.memory) {
            report.invalid_skipped += 1;
            report.warnings.push(format!(
                "archived memory {} skipped: failed input validation: {e}",
                row.memory.id
            ));
            tracing::warn!(
                target: IMPORT_TRACE_TARGET,
                memory_id = %row.memory.id,
                error = %e,
                "bundle archived memory skipped: failed L1-parity input validation (#3150)"
            );
            continue;
        }
        let clock_check = (|| -> Result<(), crate::models::write_clock::WriteClockError> {
            use crate::models::field_names::{
                ARCHIVED_AT, CONFIDENCE_DECAYED_AT, CREATED_AT, EXPIRES_AT, LAST_ACCESSED_AT,
                UPDATED_AT, VALID_FROM, VALID_UNTIL,
            };
            use crate::models::write_clock::WriteClock;
            WriteClock::from_caller(CREATED_AT, &row.memory.created_at)?;
            WriteClock::from_caller(UPDATED_AT, &row.memory.updated_at)?;
            WriteClock::from_caller(ARCHIVED_AT, &row.archived_at)?;
            for (field, opt_ts) in [
                (LAST_ACCESSED_AT, row.memory.last_accessed_at.as_deref()),
                ("original_expires_at", row.original_expires_at.as_deref()),
                (
                    CONFIDENCE_DECAYED_AT,
                    row.memory.confidence_decayed_at.as_deref(),
                ),
                (EXPIRES_AT, row.memory.expires_at.as_deref()),
                (VALID_FROM, row.memory.valid_from.as_deref()),
                (VALID_UNTIL, row.memory.valid_until.as_deref()),
            ] {
                if let Some(ts) = opt_ts {
                    WriteClock::from_caller(field, ts)?;
                }
            }
            Ok(())
        })();
        if let Err(e) = clock_check {
            report.invalid_skipped += 1;
            report.warnings.push(format!(
                "archived memory {} skipped: failed write-clock validation: {e}",
                row.memory.id
            ));
            tracing::warn!(
                target: IMPORT_TRACE_TARGET,
                memory_id = %row.memory.id,
                error = %e,
                "bundle archived memory skipped: failed WriteClock validation (#10417)"
            );
            continue;
        }
        let row = row;
        let mem = &row.memory;
        let agent_id = crate::storage::memory_agent_id(mem);
        let sealed = crate::storage::seal_content_guarded(conn, &mem.content, agent_id)?;
        let content_to_store: &str = sealed.as_ref().map_or(mem.content.as_str(), |(_, ph)| ph);
        let encrypted_envelope: Option<&[u8]> = sealed.as_ref().map(|(env, _)| env.as_slice());
        // v1.0.0 #2385 — the v90 `archived_memories.cid` / `cid_genesis`
        // columns are DELIBERATELY not bound on this lane. An imported
        // bundle's content address is REMOTE-ASSERTED, and the live-import
        // funnel (`storage::insert_imported` -> `insert_inner`) already
        // RECOMPUTES the address locally rather than trusting the bundle's.
        // Admitting a caller-supplied cid on an archived row would launder it
        // onto a LIVE row via archive->restore. The columns stay NULL here, so
        // restore takes the legacy re-mint — byte-identical to the pre-#2385
        // behaviour for this lane.
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO archived_memories \
                    (id, tier, namespace, title, content, tags, priority, confidence, \
                     source, access_count, created_at, updated_at, last_accessed_at, \
                     expires_at, archived_at, archive_reason, metadata, \
                     embedding, embedding_dim, embedding_space, original_tier, \
                     original_expires_at, reflection_depth, atomised_into, atom_of, \
                     memory_kind, entity_id, persona_version, citations, source_uri, \
                     source_span, confidence_source, confidence_signals, \
                     confidence_decayed_at, mentioned_entity_id, version, \
                     lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, \
                     authority_origin, falsifiers, review_due_at) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19, \
                         ?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,?33,?34,?35,?36, \
                         ?37,?38,?39,?40,?41,?42,?43,?44)",
                params![
                    mem.id,
                    mem.tier.as_str(),
                    mem.namespace,
                    mem.title,
                    content_to_store,
                    serde_json::to_string(&mem.tags)?,
                    mem.priority,
                    mem.confidence,
                    mem.source,
                    mem.access_count,
                    mem.created_at,
                    mem.updated_at,
                    mem.last_accessed_at,
                    mem.expires_at,
                    row.archived_at,
                    row.archive_reason,
                    serde_json::to_string(&mem.metadata)?,
                    row.embedding,
                    row.embedding_dim,
                    row.embedding_space,
                    row.original_tier.as_ref().map(crate::models::Tier::as_str),
                    row.original_expires_at,
                    mem.reflection_depth,
                    row.atomised_into,
                    row.atom_of,
                    mem.memory_kind.as_str(),
                    mem.entity_id,
                    mem.persona_version,
                    serde_json::to_string(&mem.citations)?,
                    mem.source_uri,
                    mem.source_span
                        .as_ref()
                        .map(serde_json::to_string)
                        .transpose()?,
                    mem.confidence_source.as_str(),
                    mem.confidence_signals
                        .as_ref()
                        .map(serde_json::to_string)
                        .transpose()?,
                    mem.confidence_decayed_at,
                    row.mentioned_entity_id,
                    // #4390 — a bundle's `version` is remote-asserted: clamp it
                    // exactly as the federation merge funnels do, so a restored
                    // row's next honest edit still passes every peer's receive
                    // validation (the #4373 divergence through this lane).
                    crate::models::replicated_version::bounded_inbound_version(mem.version, None),
                    mem.lifecycle_state.as_str(),
                    encrypted_envelope,
                    row.kind_provenance,
                    mem.valid_from,
                    mem.valid_until,
                    mem.authority_origin.as_str(),
                    serde_json::to_string(&mem.falsifiers)?,
                    crate::models::review_due::read_review_due_at(&mem.metadata),
                ],
            )
            .with_context(|| format!("import archived_memory {}", mem.id))?;
        // #3151 — an `OR IGNORE` that IGNORED means a row already occupies
        // this id. Pre-fix that was DROPPED SILENTLY: a restore/merge onto a
        // destination holding a DIFFERENT snapshot kept its bytes and
        // discarded the bundle's with zero signal — no probe, no warning, no
        // counter. Probe it and SAY so.
        //
        // Disposition = the LIVE `memories[]` lane's, deliberately: keep the
        // destination's durable row, do not report the bundle's as staged,
        // WARN. NOT a refusal — two independently-running nodes hold
        // different `in_place_edit` snapshots under the same id as a matter
        // of course (#1725 writes one on every edit), so refusing would pin a
        // repeat restore permanently red on a steady-state merge condition
        // (objection O9) and train operators to `|| true` the import. The
        // bundle is not corrupt here; the two nodes simply disagree, and the
        // report now says which rows.
        //
        // Divergence is measured on the DURABLE truth via the same
        // `imported_row_diverges` SSOT the live lane uses (title + content,
        // NEVER the restamped metadata — a metadata compare would report
        // divergence on every faithful cross-caller re-import), plus the two
        // archive-truth columns. Content is compared DECRYPTED
        // (`read_archived_memory`), because the insert above re-seals with a
        // fresh per-record DEK — a raw ciphertext compare would flag every
        // byte-identical re-import as divergent.
        //
        // The probe itself must never be able to FAIL the import. Two of its
        // three outcomes are NOT "a divergent twin":
        //   * the destination row is UNREADABLE — `row_to_memory` is
        //     fail-closed on an at-rest envelope it cannot open, and a
        //     crypto-ERASED row (#1956: a forget destroys the wrapped DEK) is
        //     undecryptable BY DESIGN. Propagating that would let one
        //     forgotten id abort an otherwise valid restore. It cannot be
        //     PROVEN identical, so it is treated as divergent — which is also
        //     the covenant-correct outcome: the erased row stays, and the
        //     bundle's pre-erasure copy is NOT resurrected;
        //   * NO row is there at all — `INSERT OR IGNORE` also swallows CHECK
        //     / NOT NULL / FK failures, so `n == 0` does not always mean
        //     "already present". That was silent too; it is now named.
        if n == 0 {
            let probe = crate::portability::read::read_archived_memory(conn, &mem.id);
            let (identical, why) = match &probe {
                Ok(Some(existing)) => (
                    !crate::storage::imported_row_diverges(&existing.memory, mem)
                        && existing.archived_at == row.archived_at
                        && existing.archive_reason == row.archive_reason,
                    "a DIFFERENT archived snapshot already occupies this id at the \
                     destination (durable title/content or archived_at / archive_reason \
                     differ); the destination's snapshot is KEPT"
                        .to_string(),
                ),
                Ok(None) => (
                    false,
                    "the INSERT was suppressed by a table constraint and NO row occupies \
                     this id at the destination"
                        .to_string(),
                ),
                Err(e) => (
                    false,
                    format!(
                        "a row already occupies this id at the destination but could not be \
                         read for comparison ({e:#}) — it is KEPT and the bundle's copy is \
                         NOT applied"
                    ),
                ),
            };
            if identical {
                report.idempotent_rows_already_present += 1;
            } else {
                report.archived_memories_skipped_divergent += 1;
                report
                    .warnings
                    .push(format!("archived memory {} NOT applied: {why}", mem.id));
                tracing::warn!(
                    target: IMPORT_TRACE_TARGET,
                    memory_id = %mem.id,
                    reason = %why,
                    "bundle archived snapshot NOT applied; destination row is kept"
                );
            }
        }
        report.archived_memories += n;
    }
    Ok(())
}

pub(super) fn apply_namespace_meta(
    conn: &Connection,
    env: &ExportEnvelope,
    report: &mut ImportReport,
) -> Result<()> {
    // (2c) namespace_meta — v1.0.0 #2571. NEVER clobber an existing
    // destination governance binding (`ON CONFLICT DO NOTHING`) — an import
    // must not silently override policy the destination operator already
    // established for a namespace it independently governs.
    // Table name derived from the SAME class-name SSOT the export
    // conformance marker + read-all use (`export_scope::OMITTED_CLASS_NAMESPACE_META`)
    // rather than a fresh `"namespace_meta"` literal (pm-v3.1 hardcoded-
    // literal gate; Fable review F1, 2026-08-11).
    let namespace_meta_insert_sql = format!(
        "INSERT INTO {} (namespace, standard_id, parent_namespace, updated_at) \
         VALUES (?1, ?2, ?3, ?4) \
         ON CONFLICT(namespace) DO NOTHING",
        crate::export_scope::OMITTED_CLASS_NAMESPACE_META
    );
    let namespace_meta_identity_sql = format!(
        "SELECT EXISTS(SELECT 1 FROM {} \
         WHERE namespace = ?1 AND standard_id IS ?2 AND parent_namespace IS ?3 \
           AND updated_at = ?4)",
        crate::export_scope::OMITTED_CLASS_NAMESPACE_META
    );
    for dto in &env.namespace_meta {
        let row: crate::portability::read::NamespaceMetaRow = dto.clone().into();
        crate::models::write_clock::WriteClock::from_caller(
            crate::models::field_names::UPDATED_AT,
            &row.updated_at,
        )
        .map_err(|e| anyhow::anyhow!("import namespace_meta {} refused: {e}", row.namespace))?;
        let n = conn
            .execute(
                &namespace_meta_insert_sql,
                params![
                    row.namespace,
                    row.standard_id,
                    row.parent_namespace,
                    row.updated_at
                ],
            )
            .with_context(|| format!("import namespace_meta {}", row.namespace))?;
        // #3151 — the `DO NOTHING` policy is deliberate (never override the
        // destination operator's own governance binding), but the DROP was
        // unaccounted: no counter, no warning. Signal it. A byte-identical
        // surviving binding is an idempotent no-op; a DIFFERENT one is a real
        // merge outcome the operator must be able to see.
        if n == 0 {
            let identical: bool = conn
                .query_row(
                    &namespace_meta_identity_sql,
                    params![
                        row.namespace,
                        row.standard_id,
                        row.parent_namespace,
                        row.updated_at
                    ],
                    |r| r.get(0),
                )
                .with_context(|| {
                    format!(
                        "import: identity probe for namespace_meta {}",
                        row.namespace
                    )
                })?;
            if identical {
                report.idempotent_rows_already_present += 1;
            } else {
                report.namespace_meta_skipped_divergent += 1;
                report.warnings.push(format!(
                    "namespace_meta binding for {} NOT applied: the destination already \
                     governs this namespace with a DIFFERENT binding, which is KEPT (an \
                     import never overrides destination policy)",
                    row.namespace
                ));
                tracing::warn!(
                    target: IMPORT_TRACE_TARGET,
                    namespace = %row.namespace,
                    "bundle namespace_meta binding dropped: destination binding differs and is kept"
                );
            }
        }
        report.namespace_meta += n;
    }
    Ok(())
}

pub(super) fn apply_archived_memory_links(
    conn: &Connection,
    env: &ExportEnvelope,
    report: &mut ImportReport,
) -> Result<()> {
    // (2d) archived_memory_links — v1.0.0 #2571, the v70 (#1771) archive-link
    // snapshot. RAW `INSERT OR IGNORE` (natural PK `(source_id, target_id,
    // relation)`); deliberately NO endpoint-presence gate — the table
    // itself carries no FK by design (`src/storage/migrations.rs` v70
    // arm), so a snapshot referencing an id absent at this destination is a
    // harmless inert row, never an FK-abort risk (unlike the live
    // `memory_links` loop above, pre-ship 3x7 F1).
    let mut archived_tally = crate::portability::link_restore::LinkAdmission::default();
    for link in &env.archived_memory_links {
        // #10387 / #10388 — the ONE admission and the ONE write. The level
        // bound is the one this destination proves, never the bundle claim;
        // a forged archived link is skipped and counted, never stored.
        let row = crate::portability::link_restore::restored_link_of_archived(link);
        let table = crate::portability::link_restore::LinkTable::Archived {
            archived_at: &link.archived_at,
        };
        // #10414 (3-agent vote (71472661) V-1, V-3): the ONE rule, the ONE
        // write and the ONE tally, the same call every other lane makes. An
        // ignored insert is compared column by column with the stored row
        // (`LinkRowColumns::compare`, `archived_at` included): an identical
        // row is an idempotent re-import, a differing one is KEPT unchanged
        // and counted in both `links_conflict_kept` and the #3151
        // `archived_memory_links_skipped_divergent`, with one warning.
        let outcome = crate::portability::link_restore::restore_link_row(
            conn,
            table,
            &row,
            &mut archived_tally,
            &mut report.warnings,
        )?;
        match outcome {
            crate::portability::link_restore::LinkRestoreOutcome::Written
            | crate::portability::link_restore::LinkRestoreOutcome::ForgedSkipped => {}
            crate::portability::link_restore::LinkRestoreOutcome::AlreadyPresent => {
                report.idempotent_rows_already_present += 1;
            }
            crate::portability::link_restore::LinkRestoreOutcome::ConflictKept => {
                report.archived_memory_links_skipped_divergent += 1;
            }
            crate::portability::link_restore::LinkRestoreOutcome::Suppressed => {
                // #3151 — `INSERT OR IGNORE` also swallows non-PK constraint
                // failures; nothing landed and nothing holds the key.
                report.archived_memory_links_skipped_divergent += 1;
                let why = crate::portability::link_restore::LINK_SUPPRESSED;
                report.warnings.push(format!(
                    "archived memory link {}->{} ({}) NOT applied: {why}",
                    link.source_id, link.target_id, link.relation
                ));
                tracing::warn!(
                    target: IMPORT_TRACE_TARGET,
                    source_id = %link.source_id,
                    target_id = %link.target_id,
                    relation = %link.relation,
                    reason = %why,
                    "bundle archived link NOT applied"
                );
            }
            crate::portability::link_restore::LinkRestoreOutcome::Refused(reason) => {
                anyhow::bail!(
                    "archived memory link {}->{} ({}) refused: {reason}",
                    link.source_id,
                    link.target_id,
                    link.relation
                );
            }
        }
        report.archived_memory_links += outcome.rows();
    }
    report.links_attest_lowered += archived_tally.lowered;
    report.links_attest_forged_skipped += archived_tally.forged_skipped;
    report.links_attest_relabeled += archived_tally.relabeled;
    report.links_conflict_kept += archived_tally.conflict_kept;
    Ok(())
}
