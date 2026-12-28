// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10402 — Single-transaction PostgreSQL identity-lineage restore lane
//! (GA Standard 4, 3-agent vote `#2194` Option A, L-1..L-6).
//!
//! Runs inside ONE `sqlx::Transaction`:
//! 1. Fail-closed prior-state read (`SELECT ... FOR UPDATE` on `memories`,
//!    `archived_memories`, `agent_pubkey_history`, `agent_lineage`, and
//!    `signed_events` witnesses) validated by the ONE pure backend-agnostic
//!    [`crate::store::sal_portability::lineage_rebind_pure::validate_prior_state_for_agent`].
//! 2. Byte-preserved staging of `signed_events` witnesses and `agent_lineage`
//!    records (identical-or-refuse on PK / composite PK; `created_at` anchored
//!    to `not_before`).
//! 3. Verified-head rebind planning via the ONE pure
//!    [`crate::store::sal_portability::lineage_rebind_pure::plan_verified_lineage_rebind`]
//!    (destination `RecoveryPolicy` bar, `#10027` V-1..V-6, L-4), replayed
//!    through `append_pubkey_version_tx` and projected onto `_agents` from the
//!    open `agent_pubkey_history` row.
//! 4. Post-stage [`crate::identity::lineage::LineageCheck`] verdict inside the
//!    SAME transaction (`Forged`, or `rebound > 0 && !rebind_kept` => full
//!    rollback with zero partial state).

use std::collections::{BTreeSet, HashMap};

use super::{PostgresStore, pg_store_prepare, to_store_err};
use ai_memory_core::models::{AGENTS_NAMESPACE, Memory, agent_registration_title, field_names};
use ai_memory_sal::sal_portability::dto_pure::{LineageDto, SignedEventDto};
use ai_memory_sal::sal_portability::lineage_rebind_pure::{
    DestinationAgentState, PriorLineage, evaluate_staged_lineage_verdict,
    plan_verified_lineage_rebind, rebind_kept, validate_prior_state_for_agent,
};
use ai_memory_sal::{
    CallerContext, LineageImportOutcome, LineageImportRequest, StoreError, StoreResult,
    restamp_imported_agent_id,
};
use ai_memory_security::identity::lineage::{LineageCheck, RecoveryPolicy};

fn lineage_integrity_err(detail: impl Into<String>) -> StoreError {
    StoreError::IntegrityFailed {
        detail: detail.into(),
    }
}

fn verdict_label(verdict: &LineageCheck) -> &'static str {
    match verdict {
        LineageCheck::NotDetected => "not_detected",
        LineageCheck::Revoked { .. } => "revoked",
        LineageCheck::Forged { .. } => "forged",
        LineageCheck::Missing => "missing",
        LineageCheck::Unknown => "unknown",
    }
}

impl PostgresStore {
    /// #10402 (L-3) — Fail-closed prior-state read with `SELECT ... FOR UPDATE`
    /// inside `tx`, BEFORE any bundle row is staged.
    pub(super) async fn prior_lineage_state_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        agent_lineage: &[LineageDto],
    ) -> StoreResult<Vec<PriorLineage>> {
        let ids: BTreeSet<&str> = agent_lineage.iter().map(|r| r.agent_id.as_str()).collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut bundle_by_agent: HashMap<&str, Vec<&LineageDto>> =
            HashMap::with_capacity(ids.len());
        for dto in agent_lineage {
            bundle_by_agent
                .entry(dto.agent_id.as_str())
                .or_default()
                .push(dto);
        }

        let [t_genesis, t_succession, t_recovery, t_revocation] =
            ai_memory_security::signed_events::IDENTITY_LINEAGE_EVENT_TYPES;
        let mut prior = Vec::with_capacity(ids.len());
        for id in ids {
            let title = agent_registration_title(id);
            let live_rows: Vec<(Option<String>,)> = sqlx::query_as(
                "SELECT metadata->>'agent_pubkey' FROM memories \
                 WHERE namespace = $1 AND title = $2 FOR UPDATE",
            )
            .bind(AGENTS_NAMESPACE)
            .bind(&title)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| to_store_err("import_lineage lock live _agents", e))?;
            let registered = i64::try_from(live_rows.len()).unwrap_or(i64::MAX);
            let flat_pubkey = live_rows.into_iter().find_map(|(k,)| k);

            let archived_rows: Vec<(String,)> = sqlx::query_as(
                "SELECT id FROM archived_memories \
                 WHERE namespace = $1 AND title = $2 FOR UPDATE",
            )
            .bind(AGENTS_NAMESPACE)
            .bind(&title)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| to_store_err("import_lineage lock archived _agents", e))?;
            let archived = i64::try_from(archived_rows.len()).unwrap_or(i64::MAX);

            let ledger: Vec<(String, Option<String>)> = sqlx::query_as(
                "SELECT pubkey_b64, superseded_at FROM agent_pubkey_history \
                 WHERE agent_id = $1 ORDER BY version ASC FOR UPDATE",
            )
            .bind(id)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| to_store_err("import_lineage lock pubkey_history", e))?;

            // Lock existing `agent_lineage` and `signed_events` witness rows
            // before reading them so no concurrent writer can mutate them.
            let _locked_lineage: Vec<(i64,)> = sqlx::query_as(
                "SELECT epoch FROM agent_lineage WHERE agent_id = $1 ORDER BY epoch ASC FOR UPDATE",
            )
            .bind(id)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| to_store_err("import_lineage lock agent_lineage", e))?;
            let records = Self::read_lineage_on(&mut **tx, id).await?;

            let witnesses: Vec<(Vec<u8>,)> = sqlx::query_as(
                "SELECT payload_hash FROM signed_events \
                 WHERE agent_id = $1 AND event_type IN ($2, $3, $4, $5) \
                 ORDER BY COALESCE(sequence, 0) ASC FOR UPDATE",
            )
            .bind(id)
            .bind(t_genesis)
            .bind(t_succession)
            .bind(t_recovery)
            .bind(t_revocation)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| to_store_err("import_lineage lock witnesses", e))?;
            let witnesses: Vec<Vec<u8>> = witnesses.into_iter().map(|(h,)| h).collect();

            let state = DestinationAgentState {
                registered,
                archived,
                ledger,
                records,
                witnesses,
                flat_pubkey,
            };
            let dtos = bundle_by_agent.get(id).map_or(&[][..], Vec::as_slice);
            let validated = validate_prior_state_for_agent(id, &state, dtos)
                .map_err(|e| lineage_integrity_err(e.to_string()))?;
            prior.push(validated);
        }
        Ok(prior)
    }

    /// #10402 (L-1/L-2/L-4) — Stage `signed_events` witnesses and
    /// `agent_lineage` rows, replay verified lineage bindings through
    /// `agent_pubkey_history` + `_agents`, and enforce the post-stage
    /// `LineageCheck` verdict inside `tx`.
    #[allow(clippy::too_many_lines)]
    pub(super) async fn stage_and_rebind_lineage_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        prior: &[PriorLineage],
        claimed_memories: &[Memory],
        agent_lineage: &[LineageDto],
        signed_events: &[SignedEventDto],
    ) -> StoreResult<LineageImportOutcome> {
        // (1) Stage `signed_events` witnesses byte-preserved (identical-or-refuse).
        let mut signed_events_staged = 0usize;
        for dto in signed_events {
            let ev: ai_memory_security::signed_events::SignedEvent = dto.clone().into();
            let ts = chrono::DateTime::parse_from_rfc3339(&ev.timestamp)
                .map(|dt| dt.with_timezone(&chrono::Utc))
                .map_err(|e| {
                    lineage_integrity_err(format!(
                        "import signed_event {}: invalid RFC 3339 timestamp: {e}",
                        ev.id
                    ))
                })?;
            let seq_i64 = ev.sequence;
            let res = sqlx::query(
                "INSERT INTO signed_events \
                    (id, agent_id, event_type, payload_hash, signature, attest_level, \
                     timestamp, prev_hash, sequence, cause_hash) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(&ev.id)
            .bind(&ev.agent_id)
            .bind(&ev.event_type)
            .bind(&ev.payload_hash)
            .bind(&ev.signature)
            .bind(ev.attest_level.as_str())
            .bind(ts)
            .bind(&ev.prev_hash)
            .bind(seq_i64)
            .bind(&ev.cause_hash)
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err("import_lineage insert signed_event", e))?;
            if res.rows_affected() == 0 {
                let identical: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM signed_events \
                     WHERE id = $1 AND agent_id = $2 AND event_type = $3 \
                       AND payload_hash = $4 AND signature IS NOT DISTINCT FROM $5 \
                       AND attest_level = $6 AND prev_hash IS NOT DISTINCT FROM $7 \
                       AND sequence IS NOT DISTINCT FROM $8 \
                       AND cause_hash IS NOT DISTINCT FROM $9)",
                )
                .bind(&ev.id)
                .bind(&ev.agent_id)
                .bind(&ev.event_type)
                .bind(&ev.payload_hash)
                .bind(&ev.signature)
                .bind(ev.attest_level.as_str())
                .bind(&ev.prev_hash)
                .bind(seq_i64)
                .bind(&ev.cause_hash)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| to_store_err("import_lineage verify existing signed_event", e))?;
                if !identical {
                    return Err(lineage_integrity_err(format!(
                        "import signed_event {}: destination holds a non-identical row for this id",
                        ev.id
                    )));
                }
            }
            signed_events_staged += 1;
        }

        // (2) Stage `agent_lineage` rows byte-preserved (identical-or-refuse on
        // `(agent_id, epoch)` composite PK; `created_at` anchored to `not_before`).
        let mut agent_lineage_staged = 0usize;
        for dto in agent_lineage {
            let export = dto
                .clone()
                .try_into_domain()
                .map_err(|e| lineage_integrity_err(format!("import agent_lineage: {e}")))?;
            let record = &export.record;
            let record_bytes = record
                .canonical_bytes()
                .map_err(|e| lineage_integrity_err(format!("canonicalise agent_lineage: {e}")))?;
            let epoch_i64 = i64::try_from(record.epoch)
                .map_err(|_| lineage_integrity_err("agent_lineage epoch exceeds i64"))?;
            let from_seq_i64 = record
                .suspected_compromise_from_seq
                .map(|s| i64::try_from(s).unwrap_or(i64::MAX));
            let threshold_i64 = record
                .recovery_threshold
                .map(|m| i64::try_from(m).unwrap_or(i64::MAX));

            let suite_i32 = i32::try_from(record.suite_id)
                .map_err(|_| lineage_integrity_err("agent_lineage suite_id exceeds i32"))?;
            let res = sqlx::query(
                "INSERT INTO agent_lineage \
                    (agent_id, epoch, reason, predecessor_pubkey, successor_pubkey, \
                     recovery_pubkey, not_before, prev_record_hash, signature, \
                     record_bytes, created_at, custody_class, suspected_compromise_from_seq, \
                     guardian_set_id, recovery_threshold, suite_id) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) \
                 ON CONFLICT (agent_id, epoch) DO NOTHING",
            )
            .bind(&record.agent_id)
            .bind(epoch_i64)
            .bind(record.reason.as_str())
            .bind(&record.predecessor_pubkey_b64)
            .bind(&record.successor_pubkey_b64)
            .bind(&record.recovery_pubkey_b64)
            .bind(&record.not_before)
            .bind(&record.prev_record_hash)
            .bind(&export.signature)
            .bind(&record_bytes)
            .bind(&record.not_before)
            .bind(record.custody_class.as_str())
            .bind(from_seq_i64)
            .bind(record.guardian_set_id.as_deref())
            .bind(threshold_i64)
            .bind(suite_i32)
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err("import_lineage insert agent_lineage", e))?;
            if res.rows_affected() == 0 {
                let identical: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM agent_lineage \
                     WHERE agent_id = $1 AND epoch = $2 \
                       AND record_bytes = $3 AND signature = $4)",
                )
                .bind(&record.agent_id)
                .bind(epoch_i64)
                .bind(&record_bytes)
                .bind(&export.signature)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| to_store_err("import_lineage verify existing agent_lineage", e))?;
                if !identical {
                    return Err(lineage_integrity_err(format!(
                        "import agent_lineage {} epoch {}: destination holds a different record \
                         for this epoch (equivocation)",
                        record.agent_id, record.epoch
                    )));
                }
            }
            agent_lineage_staged += 1;
        }

        // (3) Rebind `_agents` ONLY from the verified staged chain via the ONE
        // shared `plan_verified_lineage_rebind` rule (L-2 / L-4).
        let policy = RecoveryPolicy::from_env();
        let mut rebound = 0usize;
        let mut warnings = Vec::new();
        for PriorLineage {
            agent_id: id,
            prior_records,
        } in prior
        {
            let records = Self::read_lineage_on(&mut **tx, id).await?;
            let witnesses = Self::lineage_witness_hashes_on(&mut **tx, id).await?;
            let title = agent_registration_title(id);
            let claimed = claimed_memories
                .iter()
                .find(|m| m.namespace == AGENTS_NAMESPACE && m.title == title);
            let Some(plan) = plan_verified_lineage_rebind(
                id,
                *prior_records,
                &records,
                &witnesses,
                claimed,
                policy.as_ref(),
            )
            .map_err(|e| lineage_integrity_err(e.to_string()))?
            else {
                continue;
            };
            self.restore_lineage_bindings_pg_in_tx(tx, id, &plan.steps)
                .await?;
            warnings.push(plan.warning);
            rebound += 1;
        }

        // (4) Post-stage `LineageCheck` verdict inside the SAME transaction.
        let mut staged_data = Vec::with_capacity(prior.len());
        for PriorLineage { agent_id: id, .. } in prior {
            let records = Self::read_lineage_on(&mut **tx, id).await?;
            let witnesses = Self::lineage_witness_hashes_on(&mut **tx, id).await?;
            let title = agent_registration_title(id);
            let flat_pubkey: Option<String> = sqlx::query_scalar(
                "SELECT metadata->>'agent_pubkey' FROM memories \
                 WHERE namespace = $1 AND title = $2 LIMIT 1",
            )
            .bind(AGENTS_NAMESPACE)
            .bind(&title)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| to_store_err("import_lineage read staged flat pubkey", e))?
            .flatten();
            staged_data.push((id.as_str(), records, witnesses, flat_pubkey));
        }
        let staged_refs: Vec<_> = staged_data
            .iter()
            .map(|(id, r, w, f)| (*id, r.as_slice(), w.as_slice(), f.as_deref()))
            .collect();
        let verdict = evaluate_staged_lineage_verdict(&staged_refs, policy.as_ref());
        if matches!(verdict, LineageCheck::Forged { .. }) {
            return Err(lineage_integrity_err(format!(
                "portability import REJECTED (fail-closed): the staged agent_lineage succession \
                 chain did not verify ({verdict:?}) — NO rows were applied"
            )));
        }
        if rebound > 0 && !rebind_kept(&verdict) {
            return Err(lineage_integrity_err(format!(
                "portability import REJECTED (fail-closed): an agent_pubkey binding was rebound \
                 from agent_lineage but the staged lineage verdict is {verdict:?}, not verified — \
                 NO rows were applied"
            )));
        }

        Ok(LineageImportOutcome {
            agent_lineage_staged,
            signed_events_staged,
            rebound,
            lineage_verdict: verdict_label(&verdict).to_string(),
            warnings,
        })
    }

    /// Replay verified lineage transitions into `agent_pubkey_history` and
    /// project the OPEN ledger row onto `_agents` (`metadata` + `content`)
    /// inside `tx` — PostgreSQL twin of `storage::restore_lineage_bindings_no_tx`.
    async fn restore_lineage_bindings_pg_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        agent_id: &str,
        steps: &[ai_memory_sal::sal_types::LineageRebindStep],
    ) -> StoreResult<()> {
        self.gate_record_stop_in_transaction()?;
        let title = agent_registration_title(agent_id);
        let row: Option<(serde_json::Value, String, chrono::DateTime<chrono::Utc>)> =
            sqlx::query_as(
                "SELECT metadata, content, created_at FROM memories \
                 WHERE namespace = $1 AND title = $2 FOR UPDATE",
            )
            .bind(AGENTS_NAMESPACE)
            .bind(&title)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| to_store_err("restore_lineage_bindings lock _agents", e))?;
        let Some((mut meta, content_str, created_at)) = row else {
            return Err(StoreError::NotFound {
                id: ai_memory_core::errors::msg::pubkey_bind_agent_not_registered(agent_id),
            });
        };
        if steps.is_empty() {
            return Ok(());
        }
        let created_at_rfc = created_at.to_rfc3339();
        let mut flat_pubkey = meta
            .get(field_names::AGENT_PUBKEY)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let mut flat_bound_at = meta.get(field_names::PUBKEY_BOUND_AT).cloned();
        for step in steps {
            let _ = self
                .append_pubkey_version_tx(
                    tx,
                    agent_id,
                    &step.pubkey_b64,
                    flat_pubkey.as_deref(),
                    flat_bound_at.as_ref(),
                    Some(created_at_rfc.as_str()),
                    &step.proof,
                    &step.bound_at,
                )
                .await?;
            flat_pubkey = Some(step.pubkey_b64.clone());
            flat_bound_at = Some(serde_json::Value::String(step.bound_at.clone()));
        }

        // Projection is written from the OPEN ledger row, never from a step.
        let (open_key, bound_at): (String, String) = sqlx::query_as(
            "SELECT pubkey_b64, bound_at FROM agent_pubkey_history \
             WHERE agent_id = $1 AND superseded_at IS NULL",
        )
        .bind(agent_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| to_store_err("restore_lineage_bindings read open ledger", e))?;

        let update_json_obj = |val: &mut serde_json::Value| {
            if let Some(obj) = val.as_object_mut() {
                obj.remove(field_names::WRITE_SIGNATURE);
                obj.remove(field_names::ATTEST_LEVEL);
                obj.insert(
                    field_names::AGENT_PUBKEY.to_string(),
                    serde_json::Value::String(open_key.clone()),
                );
                obj.insert(
                    field_names::PUBKEY_BOUND_AT.to_string(),
                    serde_json::Value::String(bound_at.clone()),
                );
                obj.insert(
                    field_names::ATTEST_LEVEL.to_string(),
                    serde_json::Value::String("claimed".to_string()),
                );
            }
        };
        update_json_obj(&mut meta);
        let updated_content = match serde_json::from_str::<serde_json::Value>(&content_str) {
            Ok(mut cval) if cval.is_object() => {
                update_json_obj(&mut cval);
                serde_json::to_string(&cval)
                    .map_err(|e| lineage_integrity_err(format!("serialize _agents content: {e}")))?
            }
            _ => serde_json::to_string(&meta)
                .map_err(|e| lineage_integrity_err(format!("serialize _agents metadata: {e}")))?,
        };

        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_mem = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(tx).await?;
            super::row_attest_pg_helpers::read_pg_memory_by_ns_title_in_tx(
                tx,
                AGENTS_NAMESPACE,
                &title,
            )
            .await?
        } else {
            None
        };
        // APPEND-ONLY-SANCTIONED (#1823 G6) — RESTORE PROJECTION: the restored
        // registration row's binding is written from the open ledger row inside
        // the import transaction, matching SQLite `restore_lineage_bindings_no_tx`.
        let affected = sqlx::query(
            "UPDATE memories SET metadata = $3, content = $4 \
             WHERE namespace = $1 AND title = $2",
        )
        .bind(AGENTS_NAMESPACE)
        .bind(&title)
        .bind(&meta)
        .bind(&updated_content)
        .execute(&mut **tx)
        .await
        .map_err(|e| to_store_err("restore_lineage_bindings update _agents", e))?
        .rows_affected();
        if affected == 0 {
            return Err(StoreError::NotFound {
                id: ai_memory_core::errors::msg::pubkey_bind_agent_not_registered(agent_id),
            });
        }
        if let Some(ref rt) = pg_ra_rt {
            let new_mem = super::row_attest_pg_helpers::read_pg_memory_by_ns_title_in_tx(
                tx,
                AGENTS_NAMESPACE,
                &title,
            )
            .await?;
            super::row_attest_pg_helpers::attest_pg_diff_in_tx(
                rt,
                tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_mem.into_iter().collect(),
                new_mem.into_iter().collect(),
            )
            .await?;
        }
        Ok(())
    }

    /// #10402 — Atomic PostgreSQL implementation of [`MemoryStore::import_lineage`].
    pub(super) async fn import_lineage_pg(
        &self,
        ctx: &CallerContext,
        req: LineageImportRequest,
    ) -> StoreResult<LineageImportOutcome> {
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("import_lineage begin tx", e))?;

        let prior = self
            .prior_lineage_state_in_tx(&mut tx, &req.agent_lineage)
            .await?;

        let claimed_memories = req.memories.clone();
        for mut mem in req.memories {
            let _ = restamp_imported_agent_id(&mut mem, &req.caller);
            let _ = ai_memory_sal::sal_types::strip_unproven_agent_pubkey_binding(&mut mem);
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM memories WHERE namespace = $1 AND title = $2)",
            )
            .bind(&mem.namespace)
            .bind(&mem.title)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| to_store_err("import_lineage probe existing memory", e))?;
            if !exists {
                let (prepared, binds) = pg_store_prepare(ctx, &mem)?;
                let _ = self
                    .pg_store_in_tx(
                        &mut tx,
                        ctx,
                        &prepared,
                        binds,
                        super::PgVersionVectorMode::PreserveSource,
                    )
                    .await?;
            }
        }

        let outcome = self
            .stage_and_rebind_lineage_in_tx(
                &mut tx,
                &prior,
                &claimed_memories,
                &req.agent_lineage,
                &req.signed_events,
            )
            .await?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("import_lineage commit tx", e))?;
        Ok(outcome)
    }
}
