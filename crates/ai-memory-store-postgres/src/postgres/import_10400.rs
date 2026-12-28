// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10400 — Single-transaction PostgreSQL admin import (`POST /api/v1/import`).
//!
//! Runs every per-row gate (restamp, unproven pubkey strip, destination
//! attestation reconcile, validation, pre-governance & namespace governance),
//! inserts each admitted memory under a per-row `SAVEPOINT`, restores all
//! links under per-link `SAVEPOINT`s, and applies any `memory_atom_columns[]`
//! sidecar inside ONE `sqlx::Transaction`.
//!
//! A sidecar refusal (merged row, needed row refused by per-row rules, missing
//! row, or out-of-range `atomised_into`) or commit failure drops the outer
//! transaction so zero rows and zero links are persisted — matching the SQLite
//! `WriteTxn` restore contract byte-for-byte.

use std::collections::{HashMap, HashSet};

use serde_json::json;
use sqlx::Acquire as _;

use super::{
    PgLinkWrite, PostgresStore, SQL_SELECT_MEMORY_ROW_BY_ID, pg_store_prepare, to_store_err,
};
use ai_memory_core::models::{GovernanceDecision, Memory, field_names};
use ai_memory_sal::sal_portability::atom_columns_pure as atom_columns;
use ai_memory_sal::sal_portability::link_restore_pure::{
    LinkReceipt, LinkRestoreGates, LinkRestoreOutcome, LinkTable, RestoredLink,
};
use ai_memory_sal::sal_portability_dto::AtomColumnsDto;
use ai_memory_sal::{
    AdminImportOutcome, AdminImportRequest, CallerContext, GovernedAction, StoreError, StoreResult,
    restamp_imported_agent_id,
};

async fn pg_get_visible_in_tx<'e, E>(executor: E, id: &str) -> StoreResult<Option<Memory>>
where
    E: sqlx::PgExecutor<'e>,
{
    let row = sqlx::query(&SQL_SELECT_MEMORY_ROW_BY_ID)
        .bind(id)
        .fetch_optional(executor)
        .await
        .map_err(|e| to_store_err("import_rows select by id", e))?;
    match row {
        Some(r) => {
            let mem = PostgresStore::row_to_memory(&r)?;
            if mem.lifecycle_state.is_recall_visible() {
                Ok(Some(mem))
            } else {
                Ok(None)
            }
        }
        None => Ok(None),
    }
}

impl PostgresStore {
    /// #10400 — Atomic PostgreSQL implementation of [`MemoryStore::import_rows`].
    #[allow(clippy::too_many_lines)]
    pub(super) async fn import_rows_pg(
        &self,
        ctx: &CallerContext,
        req: AdminImportRequest,
    ) -> StoreResult<AdminImportOutcome> {
        let AdminImportRequest {
            caller,
            memories,
            links,
            atom_entries,
            agent_lineage,
            signed_events,
            quarantine_unverified,
        } = req;

        // Pre-check sidecar bundle membership, self/cycle links, and INTEGER
        // range BEFORE opening a transaction so invalid sidecars refuse with
        // zero database writes.
        let atom_bundle_ids: HashSet<String> = if atom_entries.is_empty() {
            HashSet::new()
        } else {
            memories.iter().map(|m| m.id.clone()).collect()
        };
        if !atom_entries.is_empty() {
            let view: HashSet<&str> = atom_bundle_ids.iter().map(String::as_str).collect();
            if let Err(refused) = atom_columns::check_bundle(&atom_entries, &view) {
                return Err(StoreError::InvalidInput {
                    detail: refused.reason,
                });
            }
            for e in &atom_entries {
                if let Some(v) = e.atomised_into
                    && i32::try_from(v).is_err()
                {
                    return Err(StoreError::InvalidInput {
                        detail: atom_columns::reason_atomised_into_range(&e.id, v),
                    });
                }
            }
        }

        self.gate_record_stop().await?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("import_rows begin tx", e))?;

        // #10402 (L-3) — read & lock prior identity state BEFORE staging any
        // memory row when the request carries `agent_lineage`.
        let prior_lineage = if agent_lineage.is_empty() {
            Vec::new()
        } else {
            self.prior_lineage_state_in_tx(&mut tx, &agent_lineage)
                .await?
        };
        let claimed_agent_memories: Vec<Memory> = if agent_lineage.is_empty() {
            Vec::new()
        } else {
            memories
                .iter()
                .filter(|m| m.namespace == ai_memory_core::models::AGENTS_NAMESPACE)
                .cloned()
                .collect()
        };

        let atom_entry_ids: HashSet<String> = atom_entries.iter().map(|e| e.id.clone()).collect();
        let mut imported = 0usize;
        let mut stored_ids: Vec<String> = Vec::new();
        let mut atom_present: HashSet<String> = HashSet::new();
        let mut atom_merged: HashMap<String, String> = HashMap::new();
        let mut pubkey_bindings_stripped = 0usize;
        let mut quarantined_unverified = 0usize;
        let mut errors: Vec<String> = Vec::new();
        let mut pending: Vec<serde_json::Value> = Vec::new();
        let mut metered_writes: Vec<(String, Memory)> = Vec::new();

        for mut mem in memories {
            // #956 / #8443 — restamp before validate / governance / store.
            let original_claim = restamp_imported_agent_id(&mut mem, &caller);
            if ai_memory_sal::sal_types::pubkey_helpers::strip_unproven_agent_pubkey_binding(
                &mut mem,
            ) {
                pubkey_bindings_stripped += 1;
                errors.push(
                    ai_memory_core::errors::import_messages::import_pubkey_stripped_warning(
                        &mem.id,
                    ),
                );
                tracing::warn!(
                    memory_id = %mem.id,
                    "import_memories(postgres): _agents public-key binding stripped (#3464)"
                );
            }

            // #10400 / #10830 (`DATA-P1-3`) — open the per-row SAVEPOINT BEFORE
            // any per-row DB query (attestation key-history lookup, governance
            // check, and row insert) so a SQL error rolls back ONLY this row's
            // savepoint instead of leaving the outer `tx` aborted (`25P02`) for
            // subsequent rows in the batch.
            let mut sp = tx
                .begin()
                .await
                .map_err(|e| to_store_err("import_rows row savepoint", e))?;

            let resolved_pubkeys = if let Some(author) =
                ai_memory_security::identity::attest::presented_attestation_author_needing_bound_key(
                    &mem,
                    original_claim.as_deref(),
                ) {
                match Self::agent_pubkey_for_attestation_at_in_tx(&mut sp, author, &mem.created_at)
                    .await
                {
                    Ok(bound) => Some(bound),
                    Err(e) => {
                        sp.rollback().await.map_err(|re| {
                            to_store_err("import_rows rollback row savepoint (key history)", re)
                        })?;
                        tracing::error!(
                            memory_id = %mem.id,
                            "import_memories(postgres): signed row refused because destination key-history resolution failed: {e}"
                        );
                        errors.push(
                            ai_memory_core::errors::import_messages::import_key_history_unavailable_msg(),
                        );
                        continue;
                    }
                }
            } else {
                None
            };

            let attest = ai_memory_security::identity::attest::reconcile_imported_attestation(
                &mut mem,
                original_claim.as_deref(),
                true,
                resolved_pubkeys.as_ref(),
            );
            if let Some(cause) = attest.skipped() {
                sp.rollback().await.map_err(|re| {
                    to_store_err("import_rows rollback row savepoint (attest skipped)", re)
                })?;
                tracing::warn!(
                    memory_id = %mem.id,
                    "import_memories(postgres): row skipped — {cause} (#3421)"
                );
                errors.push(
                    ai_memory_core::errors::import_messages::import_attest_refused_msg(&cause),
                );
                continue;
            }
            if let Some(cause) = attest.downgraded() {
                tracing::warn!(
                    memory_id = %mem.id,
                    "import_memories(postgres): row asserted attest_level=agent_attested but \
                     landed claimed — {cause} (#3421)"
                );
            }
            ai_memory_sal::sal_portability::dto_pure::normalise_import_overlay(&mut mem, false);

            if let Err(e) = ai_memory_core::validate::RequestValidator::validate_memory(&mem) {
                sp.rollback().await.map_err(|re| {
                    to_store_err("import_rows rollback row savepoint (validate)", re)
                })?;
                tracing::warn!(
                    "import_memories(postgres): validate_memory failed for {}: {e}",
                    mem.id
                );
                errors.push(
                    ai_memory_sal::sal_bulk_row_error::sanitize_bulk_row_error(&e.to_string())
                        .to_string(),
                );
                continue;
            }
            if ai_memory_sal::sal_portability::dto_pure::quarantine_if_unverified_import(
                &mut mem,
                quarantine_unverified,
            ) {
                quarantined_unverified += 1;
            }

            let agent_id = mem
                .metadata
                .get("agent_id")
                .and_then(|v| v.as_str())
                .unwrap_or(caller.as_str());
            let payload_for_pending = serde_json::to_value(&mem).unwrap_or_else(|_| json!({}));
            if let Err(reason) = ai_memory_sal::sal_hooks::consult_pre_governance_decision_gate(
                &mem.namespace,
                "store",
                agent_id,
                None,
            ) {
                sp.rollback().await.map_err(|re| {
                    to_store_err("import_rows rollback row savepoint (pre-gov)", re)
                })?;
                errors.push(
                    ai_memory_core::errors::import_messages::import_pre_governance_refusal_msg(
                        &mem.id, &reason,
                    ),
                );
                continue;
            }
            match self
                .enforce_governance_action_inner(
                    &mut sp,
                    GovernedAction::Store,
                    &mem.namespace,
                    agent_id,
                    None,
                    None,
                    &payload_for_pending,
                    ctx.capability.as_ref(),
                )
                .await
            {
                Ok(GovernanceDecision::Allow) => {}
                Ok(GovernanceDecision::Deny(refusal)) => {
                    sp.rollback().await.map_err(|re| {
                        to_store_err("import_rows rollback row savepoint (gov deny)", re)
                    })?;
                    let mut msg =
                        String::with_capacity(mem.id.len() + 2 + 50 + refusal.reason.len());
                    msg.push_str(&mem.id);
                    msg.push_str(": ");
                    msg.push_str(&ai_memory_security::governance::deny_message(
                        "import",
                        ai_memory_security::governance::DenyGate::Governance,
                        &refusal.reason,
                    ));
                    errors.push(msg);
                    continue;
                }
                Ok(GovernanceDecision::Pending(pending_id)) => {
                    // Release savepoint into the outer `tx` so the queued
                    // `pending_actions` row stays bound to outer commit/rollback.
                    sp.commit().await.map_err(|e| {
                        to_store_err("import_rows release row savepoint (pending)", e)
                    })?;
                    pending.push(json!({
                        "id": mem.id,
                        "namespace": mem.namespace,
                        (field_names::PENDING_ID): pending_id,
                    }));
                    continue;
                }
                Err(e) => {
                    sp.rollback().await.map_err(|re| {
                        to_store_err("import_rows rollback row savepoint (gov err)", re)
                    })?;
                    errors.push(
                        ai_memory_core::errors::import_messages::import_governance_error_msg(
                            &mem.id, &e,
                        ),
                    );
                    continue;
                }
            }

            let row_res: StoreResult<(bool, String, Memory)> = async {
                let before = if atom_entry_ids.contains(mem.id.as_str()) {
                    match pg_get_visible_in_tx(&mut *sp, &mem.id).await? {
                        Some(existing) => {
                            let all_null =
                                crate::postgres_atom_columns::read_all_null_on(&mut *sp, &mem.id)
                                    .await?;
                            Some((
                                !ai_memory_core::models::sal_pure::imported_row_diverges(
                                    &existing, &mem,
                                ),
                                all_null,
                            ))
                        }
                        None => None,
                    }
                } else {
                    None
                };
                let (prepared, binds) = pg_store_prepare(ctx, &mem)?;
                let stored_id = self
                    .pg_store_in_tx(
                        &mut sp,
                        ctx,
                        &prepared,
                        binds,
                        super::PgVersionVectorMode::PreserveSource,
                    )
                    .await?;
                let takes = if stored_id != mem.id {
                    false
                } else if let Some((before_same, before_all_null)) = before {
                    let after_same =
                        pg_get_visible_in_tx(&mut *sp, &mem.id)
                            .await?
                            .is_some_and(|after| {
                                !ai_memory_core::models::sal_pure::imported_row_diverges(
                                    &after, &mem,
                                )
                            });
                    atom_columns::written_row_takes_entry(before_same, before_all_null, after_same)
                } else {
                    true
                };
                Ok((takes, stored_id, prepared.into_owned()))
            }
            .await;

            match row_res {
                Ok((takes, stored_id, prepared)) => {
                    sp.commit()
                        .await
                        .map_err(|e| to_store_err("import_rows release row savepoint", e))?;
                    imported += 1;
                    if stored_id != mem.id {
                        atom_merged.insert(mem.id.clone(), stored_id.clone());
                    } else if !takes {
                        atom_present.insert(stored_id.clone());
                    }
                    stored_ids.push(stored_id.clone());
                    metered_writes.push((stored_id, prepared));
                }
                Err(e) => {
                    sp.rollback()
                        .await
                        .map_err(|re| to_store_err("import_rows rollback row savepoint", re))?;
                    tracing::warn!(
                        "import_memories(postgres): store in tx failed for {}: {e}",
                        mem.id
                    );
                    errors.push(
                        ai_memory_sal::sal_bulk_row_error::sanitize_bulk_row_error(&e.to_string())
                            .to_string(),
                    );
                }
            }
        }

        // #10400 / #10393 — restore links inside the SAME outer transaction
        // (per-link savepoint so a refused link rolls back only its own write).
        let mut link_receipt = LinkReceipt::default();
        let mut landed_links = Vec::with_capacity(links.len());
        let mut link_audit_anchors = Vec::new();
        for link in links {
            if !link_receipt.admit_triple(&link) {
                continue;
            }
            let row = RestoredLink::of_link(&link);
            let Some(admitted) =
                link_receipt
                    .admission
                    .admit(&row, LinkTable::Live, &mut link_receipt.warnings)
            else {
                let _ = link_receipt.settle(&link, Ok(LinkRestoreOutcome::ForgedSkipped));
                continue;
            };
            let mut sp = tx
                .begin()
                .await
                .map_err(|e| to_store_err("import_rows link savepoint", e))?;
            match self
                .link_internal_in_tx(
                    &mut sp,
                    ctx,
                    &link,
                    PgLinkWrite::Restore(admitted.level, LinkRestoreGates::Import),
                )
                .await
            {
                Ok((_, write, anchor)) => {
                    sp.commit()
                        .await
                        .map_err(|e| to_store_err("import_rows release link savepoint", e))?;
                    let outcome = link_receipt.admission.record(
                        admitted,
                        write,
                        &row,
                        LinkTable::Live,
                        &mut link_receipt.warnings,
                    );
                    if link_receipt.settle(&link, Ok(outcome)) {
                        landed_links.push(link);
                    }
                    link_audit_anchors.push(anchor);
                }
                Err(e) => {
                    sp.rollback()
                        .await
                        .map_err(|re| to_store_err("import_rows rollback link savepoint", re))?;
                    tracing::warn!(
                        target: "ai_memory::import",
                        "link restore refused in tx: {e}"
                    );
                    let sanitized =
                        ai_memory_sal::sal_bulk_row_error::sanitize_bulk_row_error(&e.to_string());
                    let _ = link_receipt.settle(&link, Err(sanitized));
                }
            }
        }

        // #10400 / #10034 / #10411 — apply `memory_atom_columns[]` inside the
        // SAME outer transaction. Any refusal (merged row, needed row refused
        // by per-row rules, missing row, or DB error) returns Err and drops
        // `tx`, rolling back ALL memories and ALL links so zero rows land.
        let mut atoms_absent: Option<atom_columns::AtomParentsAbsent> = None;
        if !atom_entries.is_empty() {
            let written: HashSet<&str> = stored_ids.iter().map(String::as_str).collect();
            let bundle: HashSet<&str> = atom_bundle_ids.iter().map(String::as_str).collect();
            let to_apply: Vec<AtomColumnsDto> = atom_entries
                .iter()
                .filter(|e| !atom_present.contains(&e.id))
                .cloned()
                .collect();
            if let Err(m) = atom_columns::check_merged(&to_apply, &atom_merged) {
                return Err(StoreError::InvalidInput { detail: m.reason });
            }
            let refused = atom_columns::unwritten_needed(&to_apply, &bundle, &written);
            if let Some(first_missing) = refused.first() {
                return Err(StoreError::InvalidInput {
                    detail: atom_columns::reason_row_absent(first_missing),
                });
            }
            if to_apply.is_empty() {
                atoms_absent = Some(atom_columns::AtomParentsAbsent::default());
            } else {
                let pg_ra_rt = self.row_attest_runtime();
                let atom_ids: Vec<String> = to_apply.iter().map(|e| e.id.clone()).collect();
                let ra_before = if pg_ra_rt.is_some() {
                    Self::mark_tx_row_attest_armed(&mut tx).await?;
                    super::row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORIES,
                        "id",
                        &atom_ids,
                    )
                    .await?
                } else {
                    Vec::new()
                };
                let applied = crate::postgres_atom_columns::apply_in_tx(&mut tx, &to_apply).await?;
                if let Some(ref rt) = pg_ra_rt {
                    let ra_after = super::row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORIES,
                        "id",
                        &atom_ids,
                    )
                    .await?;
                    super::row_attest_pg_helpers::attest_pg_diff_in_tx(
                        rt,
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORIES,
                        ra_before,
                        ra_after,
                    )
                    .await?;
                }
                atoms_absent = Some(applied.parents_absent);
            }
        }

        // #10402 (L-1/L-2/L-4) — stage `signed_events` + `agent_lineage`,
        // replay verified bindings, and enforce the post-stage `LineageCheck`
        // verdict inside the SAME outer transaction.
        let lineage_outcome = if agent_lineage.is_empty() {
            ai_memory_sal::LineageImportOutcome::default()
        } else {
            self.stage_and_rebind_lineage_in_tx(
                &mut tx,
                &prior_lineage,
                &claimed_agent_memories,
                &agent_lineage,
                &signed_events,
            )
            .await?
        };

        tx.commit()
            .await
            .map_err(|e| to_store_err("import_rows commit tx", e))?;

        // Post-commit advisory side-effects (audit anchors + cost metering).
        for anchor in link_audit_anchors {
            anchor.emit_after_commit();
        }
        for (id, mem) in &metered_writes {
            ai_memory_security::cost::postgres::record_write_pg(&self.pool, mem, id).await;
        }

        Ok(AdminImportOutcome {
            imported,
            stored_ids,
            landed_links,
            link_receipt,
            errors,
            pending,
            pubkey_bindings_stripped,
            atoms_absent,
            agent_lineage_staged: lineage_outcome.agent_lineage_staged,
            lineage_rebound: lineage_outcome.rebound,
            lineage_warnings: lineage_outcome.warnings,
            quarantined_unverified,
        })
    }
}
