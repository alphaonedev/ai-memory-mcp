// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 Boids predator plan item 3 (#3266 / #3922, 5-agent vote `4d3ea1c5`) —
//! the postgres twin of [`crate::storage::swarm_rewind`]: contaminate a
//! cascade root and its bounded `derives_from` descendants, freeze the
//! operator-named routines, and append ONE signed `swarm.rewind` event, all in
//! a single transaction.
//!
//! # Why it is its own module
//!
//! `src/store/postgres.rs` sits near its `qual_10_module_size_ceiling` budget
//! (ruling R6); the `postgres/reown_3124.rs` precedent. The trait arm in
//! `postgres.rs` forwards here.
//!
//! # Parity contract with the sqlite funnel
//!
//! Same control flow, same report, same metadata marker bytes: idempotent via
//! the root's `contamination.rewind` marker (no second audit event), fail-closed
//! on a root already in a stronger system-only state, zero-write dry-run
//! preview, per-row compare-and-set so a row that moved between read and write
//! is left alone (`Vanished`), never downgrade `Tombstoned` / `Quarantined`,
//! the durable memory TEXT is never touched. Cost comes from
//! [`crate::cost::postgres::lineage_nodes_rollup_pg`] — the first production reader
//! of the #3323 postgres counters.

use std::collections::{BTreeSet, HashSet};

use super::{
    CallerContext, PgSignedEventInsert, PostgresStore, StoreError, StoreResult,
    pg_append_signed_event_with_chain_in_tx, to_store_err,
};
use ai_memory_core::models::sal_pure::clamp_subtree_depth;
use ai_memory_core::models::vocab::{
    AUTO_FREEZE_ELIGIBLE_STATES, CONTAMINATION_METADATA_KEY, SWARM_REWIND_MARKER_KEY,
};
use ai_memory_core::models::{LifecycleState, RoutineState};
use ai_memory_sal::sal_quarantine::{
    OperatorDecontaminateKey, ReleasePlan, SubtreeDecontaminateReport,
    build_decontaminate_signed_event, decontaminate_audit_payload_with_signer,
    decontaminate_subtree_audit_payload, plan_release, release_now, routine_references_any_memory,
    warn_released, warn_subtree_released,
};
use ai_memory_sal::sal_types::{StampAuthority, SwarmRewindCost, SwarmRewindReport};

/// The locked `(lifecycle_state, metadata)` read shared by the stamp, the
/// rewind root-marker upgrade (f1-review F2) and the R2.5 release: the row
/// lock is held to commit, so every later write decides on this read.
pub(super) const SELECT_STATE_METADATA_FOR_UPDATE: &str =
    "SELECT lifecycle_state, metadata FROM memories WHERE id = $1 FOR UPDATE";

/// Per-row outcome of the contaminating compare-and-set (sqlite
/// `ContaminateOutcome` twin).
enum Stamp {
    Stamped,
    AlreadyContaminated,
    SkippedSystemOnly,
    /// Outside a non-admin caller's authority — left untouched (f1 F1).
    Unauthorized,
    Vanished,
}

/// The ownership site every PG contamination-stamp authority check is
/// labelled with (the stamp is an effect of the link write).
const STAMP_SITE: ai_memory_security::identity::owner_stamp::MutationSite =
    ai_memory_security::identity::owner_stamp::MutationSite::postgres(
        ai_memory_security::identity::owner_stamp::funnel::LINK,
    );

/// `true` when a root in `state` already carries the `rewind: true` marker.
fn is_rewound(state: LifecycleState, meta: &serde_json::Value) -> bool {
    state == LifecycleState::Contaminated
        && meta[CONTAMINATION_METADATA_KEY][SWARM_REWIND_MARKER_KEY].as_bool() == Some(true)
}

/// A malformed / absent metadata blob is treated as an empty object (the
/// marker is additive, never destructive) — sqlite parity.
fn object_or_empty(v: Option<serde_json::Value>) -> serde_json::Value {
    v.filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({}))
}

const DECONTAMINATE_PG_UPDATE_SQL: &str = "UPDATE memories SET \
    metadata = CASE WHEN jsonb_typeof(metadata) = 'object' THEN metadata - $2::text ELSE '{}'::jsonb END, \
    lifecycle_state = $1, updated_at = $3, version = version + 1 \
    WHERE id = $4 AND lifecycle_state = $5";

impl PostgresStore {
    /// Operator release of one quarantined or contaminated row on Postgres,
    /// with optional Ed25519 operator key attestation for `swarm.decontaminate`
    /// (`#2402` + `#3266` + `#10646` G-13c). Lives here to keep
    /// `src/store/postgres.rs` within its `qual_10` ceiling.
    pub(super) async fn operator_dequarantine_pg(
        &self,
        ctx: &CallerContext,
        id: &str,
        operator_key: Option<&OperatorDecontaminateKey>,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("operator_dequarantine begin", e))?;
        let observed: Option<(String, Option<serde_json::Value>)> =
            sqlx::query_as(SELECT_STATE_METADATA_FOR_UPDATE)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| to_store_err("operator_dequarantine read", e))?;
        let has_contamination = match observed {
            Some((st, meta)) if st == LifecycleState::Quarantined.as_str() => meta
                .as_ref()
                .and_then(|m| m.get(CONTAMINATION_METADATA_KEY))
                .is_some_and(|v| !v.is_null()),
            Some((st, meta)) if st == LifecycleState::Contaminated.as_str() => {
                return self
                    .release_contaminated_pg(tx, ctx, id, meta, operator_key)
                    .await;
            }
            _ => return Ok(false),
        };
        let target_state = if has_contamination {
            LifecycleState::Contaminated
        } else {
            LifecycleState::Open
        };
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_mem = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[id],
            )
            .await?
        } else {
            None
        };
        let changed = sqlx::query(
            "UPDATE memories SET lifecycle_state = $1, updated_at = NOW(), \
             version = version + 1 WHERE id = $2 AND lifecycle_state = $3",
        )
        .bind(target_state.as_str())
        .bind(id)
        .bind(LifecycleState::Quarantined.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("operator_dequarantine update", e))?
        .rows_affected();
        if changed == 0 {
            return Ok(false);
        }
        if let Some(ref rt) = pg_ra_rt {
            super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_mem,
                &[id],
            )
            .await?;
        }
        let now = chrono::Utc::now();
        let action_kind = ai_memory_security::signed_events::event_types::MEMORY_DEQUARANTINED;
        let ph = ai_memory_security::signed_events::payload_hash(
            format!("{action_kind}|{id}|{}", ctx.agent_id).as_bytes(),
        );
        let cause = ai_memory_security::signed_events::compute_cause_hash(
            &ctx.agent_id,
            action_kind,
            id,
            id,
        );
        let event = ai_memory_security::signed_events::with_daemon_signature(
            ph,
            ctx.agent_id.clone(),
            action_kind.to_string(),
            now.to_rfc3339(),
            Some(&cause),
        );
        let anchor = pg_append_signed_event_with_chain_in_tx(
            &mut tx,
            PgSignedEventInsert {
                id: &event.id,
                agent_id: &event.agent_id,
                event_type: &event.event_type,
                payload_hash: &event.payload_hash,
                signature: event.signature.as_deref(),
                attest_level: &event.attest_level,
                timestamp: now,
                cause_hash: event.cause_hash.as_deref(),
            },
        )
        .await
        .map_err(|e| to_store_err("operator_dequarantine append signed_event", e))?;
        crate::postgres::pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("operator_dequarantine commit", e))?;
        tracing::warn!(
            target: ai_memory_core::models::vocab::QUARANTINE_TRACE_TARGET,
            memory_id = %id,
            operator = %ctx.agent_id,
            target_state = target_state.as_str(),
            "quarantine.operator_release: an operator RELEASED a quarantined memory to \
             lifecycle_state={}, overriding the #1948 federation containment decision; a \
             memory.dequarantined signed-chain row was appended in the same transaction (#2402)",
            target_state.as_str()
        );
        ai_memory_security::metrics::inc_operator_dequarantined();
        Ok(true)
    }

    /// Boids item 3 R2.5 (#3266) + #10646 (`G-13c`) — the postgres twin of
    /// `storage::decontaminate::observe_and_release_sqlite`.
    pub(super) async fn release_contaminated_pg(
        &self,
        mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
        ctx: &CallerContext,
        id: &str,
        metadata: Option<serde_json::Value>,
        operator_key: Option<&OperatorDecontaminateKey>,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        let plan = plan_release(metadata.as_ref());
        let now_dt = release_now();
        let now = now_dt.to_rfc3339();
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_mem = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[id],
            )
            .await?
        } else {
            None
        };
        let n = sqlx::query(DECONTAMINATE_PG_UPDATE_SQL)
            .bind(plan.target.as_str())
            .bind(CONTAMINATION_METADATA_KEY)
            .bind(now_dt)
            .bind(id)
            .bind(LifecycleState::Contaminated.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("decontaminate update", e))?
            .rows_affected();
        if n == 0 {
            return Ok(false);
        }
        if let Some(ref rt) = pg_ra_rt {
            super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_mem,
                &[id],
            )
            .await?;
        }
        let kind = ai_memory_security::signed_events::event_types::SWARM_DECONTAMINATE;
        let payload =
            decontaminate_audit_payload_with_signer(id, &plan, &ctx.agent_id, operator_key, &now)
                .map_err(|e| StoreError::BackendUnavailable {
                backend: "postgres".to_string(),
                detail: format!("decontaminate audit payload: {e}"),
                sqlstate: None,
            })?;
        let cause =
            ai_memory_security::signed_events::compute_cause_hash(&ctx.agent_id, kind, id, id);
        let (event, _signer_key_id, _verified) = build_decontaminate_signed_event(
            ai_memory_security::signed_events::payload_hash(&payload),
            ctx.agent_id.clone(),
            now,
            &cause,
            operator_key,
        )
        .map_err(|e| StoreError::BackendUnavailable {
            backend: "postgres".to_string(),
            detail: format!("decontaminate sign event: {e}"),
            sqlstate: None,
        })?;
        let anchor = pg_append_signed_event_with_chain_in_tx(
            &mut tx,
            PgSignedEventInsert {
                id: &event.id,
                agent_id: &event.agent_id,
                event_type: &event.event_type,
                payload_hash: &event.payload_hash,
                signature: event.signature.as_deref(),
                attest_level: &event.attest_level,
                timestamp: now_dt,
                cause_hash: event.cause_hash.as_deref(),
            },
        )
        .await
        .map_err(|e| to_store_err("decontaminate append signed_event", e))?;
        crate::postgres::pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("decontaminate commit", e))?;
        warn_released(id, &ctx.agent_id, plan.target);
        Ok(true)
    }

    /// Collect candidate memory ids for atomic subtree decontamination on
    /// Postgres (`G-13b`): `{root_id}` ∪ `derives_from` lineage descendants ∪
    /// rows whose `metadata.contamination.contaminated_from == root_id`.
    async fn collect_subtree_candidates_pg(
        &self,
        root_id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<String>> {
        let mut ids = BTreeSet::new();
        ids.insert(root_id.to_string());
        let descendants = self.lineage_cte(root_id, max_depth, false).await?;
        for node in descendants {
            ids.insert(node.id);
        }
        let stamped_rows: Vec<(String,)> = sqlx::query_as(
            "SELECT id FROM memories \
             WHERE lifecycle_state = $1 \
               AND jsonb_typeof(metadata) = 'object' \
               AND metadata->$2->>$3 = $4",
        )
        .bind(LifecycleState::Contaminated.as_str())
        .bind(CONTAMINATION_METADATA_KEY)
        .bind(ai_memory_core::models::vocab::CONTAMINATED_FROM_KEY)
        .bind(root_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("decontaminate subtree marker scan", e))?;
        for (id,) in stamped_rows {
            ids.insert(id);
        }
        Ok(ids.into_iter().collect())
    }

    /// Read-only preview of atomic subtree decontamination on Postgres (`G-13b`).
    async fn decontaminate_subtree_preview_pg(
        &self,
        root_id: &str,
        max_depth: usize,
    ) -> StoreResult<SubtreeDecontaminateReport> {
        let candidates = self
            .collect_subtree_candidates_pg(root_id, max_depth)
            .await?;
        let mut report = SubtreeDecontaminateReport {
            root_id: root_id.to_string(),
            dry_run: true,
            ..SubtreeDecontaminateReport::default()
        };
        let rows: Vec<(String, String, Option<serde_json::Value>)> = sqlx::query_as(
            "SELECT id, lifecycle_state, metadata FROM memories \
             WHERE id = ANY($1) ORDER BY id COLLATE \"C\"",
        )
        .bind(&candidates)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("decontaminate subtree preview", e))?;
        for (id, state_str, meta) in rows {
            report.candidates_inspected += 1;
            match LifecycleState::from_str(&state_str) {
                Some(LifecycleState::Contaminated) => {
                    let plan = plan_release(meta.as_ref());
                    report.released_count += 1;
                    report.released_ids.push(id.clone());
                    report
                        .restored_states
                        .insert(id, plan.target.as_str().to_string());
                }
                Some(s) if s.is_system_only() => {
                    report.skipped_system_only += 1;
                }
                Some(_) => {
                    report.already_open += 1;
                }
                None => {}
            }
        }
        Ok(report)
    }

    /// Mutating half of atomic subtree decontamination on Postgres (`G-13b` + `G-13c`).
    /// Runs in ONE transaction, acquires all row locks in global `id COLLATE "C"`
    /// order (`CONCURRENCY-04`), restores each contaminated row's prior state,
    /// strips `metadata.contamination` via `jsonb -`, leaves `quarantined` /
    /// `tombstoned` rows untouched, and appends ONE signed `swarm.decontaminate`
    /// audit event binding all released ids.
    async fn decontaminate_subtree_write_pg(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        operator_key: Option<&OperatorDecontaminateKey>,
    ) -> StoreResult<SubtreeDecontaminateReport> {
        // Unconditional record-stop gate at line 1 (B7 dominance).
        self.gate_record_stop().await?;
        let mut candidates_set: BTreeSet<String> = self
            .collect_subtree_candidates_pg(root_id, max_depth)
            .await?
            .into_iter()
            .collect();

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("decontaminate subtree begin", e))?;

        // Re-scan contaminated_from inside tx so concurrently committed stamps are seen.
        let in_tx_stamped: Vec<(String,)> = sqlx::query_as(
            "SELECT id FROM memories \
             WHERE lifecycle_state = $1 \
               AND jsonb_typeof(metadata) = 'object' \
               AND metadata->$2->>$3 = $4",
        )
        .bind(LifecycleState::Contaminated.as_str())
        .bind(CONTAMINATION_METADATA_KEY)
        .bind(ai_memory_core::models::vocab::CONTAMINATED_FROM_KEY)
        .bind(root_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| to_store_err("decontaminate subtree tx marker scan", e))?;
        for (id,) in in_tx_stamped {
            candidates_set.insert(id);
        }
        let candidates: Vec<String> = candidates_set.into_iter().collect();

        // CONCURRENCY-04: acquire every candidate row lock in global C-collation id order.
        let locked_rows: Vec<(String, String, Option<serde_json::Value>)> = sqlx::query_as(
            "SELECT id, lifecycle_state, metadata FROM memories \
             WHERE id = ANY($1) ORDER BY id COLLATE \"C\" FOR UPDATE",
        )
        .bind(&candidates)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| to_store_err("decontaminate subtree lock rows", e))?;

        let now_dt = release_now();
        let now = now_dt.to_rfc3339();
        let mut report = SubtreeDecontaminateReport {
            root_id: root_id.to_string(),
            dry_run: false,
            ..SubtreeDecontaminateReport::default()
        };
        let pg_ra_rt = self.row_attest_runtime();
        if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
        }
        let mut released_entries: Vec<(String, ReleasePlan)> = Vec::new();
        for (id, state_str, meta) in locked_rows {
            report.candidates_inspected += 1;
            match LifecycleState::from_str(&state_str) {
                Some(LifecycleState::Contaminated) => {
                    let plan = plan_release(meta.as_ref());
                    let ra_old_mem = if pg_ra_rt.is_some() {
                        super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                            &mut tx,
                            ai_memory_sal::row_attest::TABLE_MEMORIES,
                            &[&id],
                        )
                        .await?
                    } else {
                        None
                    };
                    let n = sqlx::query(DECONTAMINATE_PG_UPDATE_SQL)
                        .bind(plan.target.as_str())
                        .bind(CONTAMINATION_METADATA_KEY)
                        .bind(now_dt)
                        .bind(&id)
                        .bind(LifecycleState::Contaminated.as_str())
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| to_store_err("decontaminate subtree update", e))?
                        .rows_affected();
                    if n == 1 {
                        if let Some(ref rt) = pg_ra_rt {
                            super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                                rt,
                                &mut tx,
                                ai_memory_sal::row_attest::TABLE_MEMORIES,
                                ra_old_mem,
                                &[&id],
                            )
                            .await?;
                        }
                        report.released_count += 1;
                        report.released_ids.push(id.clone());
                        report
                            .restored_states
                            .insert(id.clone(), plan.target.as_str().to_string());
                        released_entries.push((id, plan));
                    }
                }
                Some(s) if s.is_system_only() => {
                    report.skipped_system_only += 1;
                }
                Some(_) => {
                    report.already_open += 1;
                }
                None => {}
            }
        }
        if released_entries.is_empty() {
            // Idempotent no-op: no writes, no audit event.
            return Ok(report);
        }
        let kind = ai_memory_security::signed_events::event_types::SWARM_DECONTAMINATE;
        let payload = decontaminate_subtree_audit_payload(
            root_id,
            &released_entries,
            &ctx.agent_id,
            operator_key,
            &now,
        )
        .map_err(|e| StoreError::BackendUnavailable {
            backend: "postgres".to_string(),
            detail: format!("decontaminate subtree audit payload: {e}"),
            sqlstate: None,
        })?;
        let cause = ai_memory_security::signed_events::compute_cause_hash(
            &ctx.agent_id,
            kind,
            root_id,
            root_id,
        );
        let (event, signer_key_id, verified) = build_decontaminate_signed_event(
            ai_memory_security::signed_events::payload_hash(&payload),
            ctx.agent_id.clone(),
            now,
            &cause,
            operator_key,
        )
        .map_err(|e| StoreError::BackendUnavailable {
            backend: "postgres".to_string(),
            detail: format!("decontaminate subtree sign event: {e}"),
            sqlstate: None,
        })?;
        let anchor = pg_append_signed_event_with_chain_in_tx(
            &mut tx,
            PgSignedEventInsert {
                id: &event.id,
                agent_id: &event.agent_id,
                event_type: &event.event_type,
                payload_hash: &event.payload_hash,
                signature: event.signature.as_deref(),
                attest_level: &event.attest_level,
                timestamp: now_dt,
                cause_hash: event.cause_hash.as_deref(),
            },
        )
        .await
        .map_err(|e| to_store_err("decontaminate subtree append signed_event", e))?;
        crate::postgres::pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("decontaminate subtree commit", e))?;
        warn_subtree_released(
            root_id,
            &ctx.agent_id,
            report.released_count,
            &signer_key_id,
            &event.attest_level,
        );
        report.signed_event_id = Some(event.id);
        report.attest_level = Some(event.attest_level);
        report.signer_key_id = Some(signer_key_id);
        report.signature_verified = verified;
        Ok(report)
    }

    /// Epic #10646 (`G-13b` + `G-13c`) — Postgres atomic subtree decontamination.
    pub(super) async fn decontaminate_subtree_pg(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        dry_run: bool,
        operator_key: Option<&OperatorDecontaminateKey>,
    ) -> StoreResult<SubtreeDecontaminateReport> {
        let depth = clamp_subtree_depth(Some(max_depth));
        if dry_run {
            return self.decontaminate_subtree_preview_pg(root_id, depth).await;
        }
        self.decontaminate_subtree_write_pg(ctx, root_id, depth, operator_key)
            .await
    }

    /// Read-only preview of routines that would be frozen on Postgres (`G-17`).
    async fn preview_routines_to_freeze_pg(
        &self,
        rewind_ids: &HashSet<&str>,
        explicit_ids: &[String],
        auto_freeze: bool,
    ) -> StoreResult<(Vec<String>, Vec<String>)> {
        let should_discover = auto_freeze || !explicit_ids.is_empty();
        let mut discovered = Vec::new();
        if should_discover && !rewind_ids.is_empty() {
            let rows: Vec<(String, String, String, String)> = sqlx::query_as(
                "SELECT id, template, parameters, metadata FROM routines ORDER BY id COLLATE \"C\"",
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("swarm_rewind preview discover routines", e))?;
            for (id, template, parameters, metadata) in rows {
                if routine_references_any_memory(&template, &parameters, &metadata, rewind_ids) {
                    discovered.push(id);
                }
            }
        }
        let discovered_set: HashSet<&str> = discovered.iter().map(String::as_str).collect();
        let mut all_ids: BTreeSet<String> = explicit_ids.iter().cloned().collect();
        for id in &discovered {
            all_ids.insert(id.clone());
        }
        let mut frozen_ids = Vec::new();
        let mut auto_frozen_ids = Vec::new();
        let frozen_state = RoutineState::Frozen.as_str();
        for rid in all_ids {
            let st: Option<(String,)> = sqlx::query_as("SELECT state FROM routines WHERE id = $1")
                .bind(&rid)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err("swarm_rewind preview routine state", e))?;
            if let Some((state,)) = st
                && (state == frozen_state || AUTO_FREEZE_ELIGIBLE_STATES.contains(&state.as_str()))
            {
                if discovered_set.contains(rid.as_str()) {
                    auto_frozen_ids.push(rid.clone());
                }
                frozen_ids.push(rid);
            }
        }
        Ok((frozen_ids, auto_frozen_ids))
    }

    /// Atomically discover and freeze routines inside the open `swarm_rewind`
    /// Postgres transaction (`G-17`). Transitions `draft` / `active` routines
    /// to `frozen`, preserving already-`frozen` routines idempotently.
    async fn freeze_routines_in_tx_pg(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        rewind_ids: &HashSet<&str>,
        explicit_ids: &[String],
        auto_freeze: bool,
        frozen_at: i64,
    ) -> StoreResult<(Vec<String>, Vec<String>)> {
        self.gate_record_stop().await?;
        let should_discover = auto_freeze || !explicit_ids.is_empty();
        let mut discovered = Vec::new();
        if should_discover && !rewind_ids.is_empty() {
            let rows: Vec<(String, String, String, String)> = sqlx::query_as(
                "SELECT id, template, parameters, metadata FROM routines ORDER BY id COLLATE \"C\"",
            )
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| to_store_err("swarm_rewind discover routines", e))?;
            for (id, template, parameters, metadata) in rows {
                if routine_references_any_memory(&template, &parameters, &metadata, rewind_ids) {
                    discovered.push(id);
                }
            }
        }
        let discovered_set: HashSet<&str> = discovered.iter().map(String::as_str).collect();
        let mut all_ids: BTreeSet<String> = explicit_ids.iter().cloned().collect();
        for id in &discovered {
            all_ids.insert(id.clone());
        }
        let frozen_state = RoutineState::Frozen.as_str();
        let mut frozen_ids = Vec::new();
        let mut auto_frozen_ids = Vec::new();
        for rid in all_ids {
            sqlx::query(
                "UPDATE routines SET state = $1, frozen_at = $2 \
                 WHERE id = $3 AND state IN ($4, $5)",
            )
            .bind(frozen_state)
            .bind(frozen_at)
            .bind(&rid)
            .bind(AUTO_FREEZE_ELIGIBLE_STATES[0])
            .bind(AUTO_FREEZE_ELIGIBLE_STATES[1])
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err("swarm_rewind freeze routine", e))?;
            let st: Option<(String,)> = sqlx::query_as("SELECT state FROM routines WHERE id = $1")
                .bind(&rid)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| to_store_err("swarm_rewind read routine", e))?;
            if st.is_some_and(|(s,)| s == frozen_state) {
                if discovered_set.contains(rid.as_str()) {
                    auto_frozen_ids.push(rid.clone());
                }
                frozen_ids.push(rid);
            }
        }
        Ok((frozen_ids, auto_frozen_ids))
    }

    /// Contaminate one row inside `tx` (sqlite `contaminate_row` twin).
    ///
    /// Gated in its OWN body, not only by its caller: `gate_record_stop` is an
    /// idempotent read-probe (a TTL-cached flag load), so the repeat call is
    /// cheap and this write site is self-evidently fenced for the B7 scan.
    ///
    /// f1-review F2 (lost update): the row is read `FOR UPDATE`, so the
    /// authority / state decision is taken on the latest committed version and
    /// held until commit, and the write is an atomic jsonb MERGE of the one
    /// `contamination` key — it never replaces the object with a copy read
    /// earlier, so a concurrently committed metadata key survives.
    async fn contaminate_row_pg(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: &str,
        contaminated_from: &str,
        now: &str,
        extra: &[(&str, serde_json::Value)],
        authority: StampAuthority<'_>,
    ) -> StoreResult<Stamp> {
        self.gate_record_stop().await?;
        let row: Option<(String, Option<serde_json::Value>)> =
            sqlx::query_as(SELECT_STATE_METADATA_FOR_UPDATE)
                .bind(id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| to_store_err("swarm_rewind read row", e))?;
        let Some((cur_str, meta)) = row else {
            return Ok(Stamp::Vanished);
        };
        if !authority.admits(&object_or_empty(meta), id, STAMP_SITE) {
            return Ok(Stamp::Unauthorized);
        }
        let cur = LifecycleState::from_str(&cur_str).unwrap_or_default();
        if cur == LifecycleState::Contaminated {
            return Ok(Stamp::AlreadyContaminated);
        }
        if cur.is_system_only() {
            return Ok(Stamp::SkippedSystemOnly);
        }
        let marker = ai_memory_sal::sal_quarantine::build_contamination_marker(
            cur,
            contaminated_from,
            now,
            extra,
        );
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_mem = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(tx).await?;
            super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[id],
            )
            .await?
        } else {
            None
        };
        let n = sqlx::query(
            "UPDATE memories SET lifecycle_state = $1, metadata = (CASE WHEN \
             jsonb_typeof(metadata) = 'object' THEN metadata ELSE '{}'::jsonb END) \
             || jsonb_build_object($2::text, $3::jsonb), updated_at = NOW(), \
             version = version + 1 WHERE id = $4 AND lifecycle_state = $5",
        )
        .bind(LifecycleState::Contaminated.as_str())
        .bind(CONTAMINATION_METADATA_KEY)
        .bind(&marker)
        .bind(id)
        .bind(&cur_str)
        .execute(&mut **tx)
        .await
        .map_err(|e| to_store_err("swarm_rewind stamp row", e))?
        .rows_affected();
        if n == 1
            && let Some(ref rt) = pg_ra_rt
        {
            super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_mem,
                &[id],
            )
            .await?;
        }
        Ok(if n == 1 {
            Stamp::Stamped
        } else {
            Stamp::Vanished
        })
    }

    /// Item 3 part 3 (R3) — the postgres twin of
    /// [`crate::storage::stamp_contaminated_descendants`]: taint the bounded
    /// `derives_from` DESCENDANTS of a superseded root (the root itself is not
    /// stamped), in ONE transaction, with the empty extra marker the sqlite
    /// auto-stamp writes, so a row reads byte-identically whichever backend
    /// stamped it. Idempotent (already-contaminated rows are counted, not
    /// rewritten), never downgrades `Tombstoned` / `Quarantined`, and the
    /// durable memory TEXT is never touched.
    ///
    /// Runs with ADMIN authority (the whole closure); the `link_signed`
    /// trigger uses [`Self::stamp_contaminated_descendants_pg_as`].
    ///
    /// # Errors
    ///
    /// The record-stop refusal, the lineage walk, or any transaction / query
    /// failure — each rolls the whole sweep back.
    pub async fn stamp_contaminated_descendants_pg(
        &self,
        root_id: &str,
        max_depth: usize,
    ) -> StoreResult<ai_memory_sal::sal_types::ContaminationStampReport> {
        self.stamp_contaminated_descendants_pg_as(root_id, max_depth, StampAuthority::Admin)
            .await
    }

    /// [`Self::stamp_contaminated_descendants_pg`] under an explicit caller
    /// `authority` (f1-review F1): a non-admin stamps only the descendants it
    /// owns; the rest are counted in `skipped_unauthorized` (one WARN, no ids).
    async fn stamp_contaminated_descendants_pg_as(
        &self,
        root_id: &str,
        max_depth: usize,
        authority: StampAuthority<'_>,
    ) -> StoreResult<ai_memory_sal::sal_types::ContaminationStampReport> {
        self.gate_record_stop().await?;
        // #3946: a safety decision reads the relational source of truth;
        // healthy AGE may still be missing edges queued for projection.
        let ids: Vec<String> = self
            .lineage_cte(root_id, max_depth, false)
            .await?
            .into_iter()
            .map(|n| n.id)
            .collect();
        self.stamp_contaminated_ids_pg_as(root_id, ids, authority)
            .await
    }

    async fn stamp_contaminated_ids_pg_as(
        &self,
        root_id: &str,
        mut ids: Vec<String>,
        authority: StampAuthority<'_>,
    ) -> StoreResult<ai_memory_sal::sal_types::ContaminationStampReport> {
        self.gate_record_stop().await?;
        // CONCURRENCY-04: one global row-lock order (by id) across sweeps.
        ids.sort();
        let now = chrono::Utc::now().to_rfc3339();
        let mut report = ai_memory_sal::sal_types::ContaminationStampReport {
            root_id: root_id.to_string(),
            ..ai_memory_sal::sal_types::ContaminationStampReport::default()
        };
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("contaminated stamp begin", e))?;
        for id in &ids {
            match self
                .contaminate_row_pg(&mut tx, id, root_id, &now, &[], authority)
                .await?
            {
                Stamp::Stamped => report.stamped += 1,
                Stamp::AlreadyContaminated => report.already_contaminated += 1,
                Stamp::SkippedSystemOnly => report.skipped_system_only += 1,
                Stamp::Unauthorized => report.skipped_unauthorized += 1,
                Stamp::Vanished => {}
            }
        }
        tx.commit()
            .await
            .map_err(|e| to_store_err("contaminated stamp commit", e))?;
        ai_memory_sal::sal_quarantine::warn_skipped_unauthorized(
            root_id,
            report.skipped_unauthorized,
        );
        Ok(report)
    }

    /// G-09b (#10646) — caller-scoped `stamp_contaminated_descendants` for
    /// SAL callers (such as `POST /api/v1/kg/invalidate` with `cascade: true`).
    /// A non-admin caller stamps only descendants it owns and only when it
    /// also owns `root_id` (otherwise returns an empty report with
    /// `skipped_unauthorized` logged).
    pub(super) async fn stamp_contaminated_descendants_for_ctx_pg(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
    ) -> StoreResult<ai_memory_sal::sal_types::ContaminationStampReport> {
        let authority = if ctx.bypass_visibility
            || ctx.effective_principal()
                == ai_memory_security::identity::sentinels::DAEMON_PRINCIPAL
        {
            StampAuthority::Admin
        } else {
            StampAuthority::Caller(ctx.effective_principal())
        };
        if authority != StampAuthority::Admin
            && let Some(root) = self.get_any(root_id).await?
            && !authority.admits(&root.metadata, &root.id, STAMP_SITE)
        {
            let skipped = self
                .lineage_cte(root_id, max_depth, false)
                .await
                .map_or(0, |d| d.len());
            ai_memory_sal::sal_quarantine::warn_skipped_unauthorized(root_id, skipped);
            return Ok(ai_memory_sal::sal_types::ContaminationStampReport {
                root_id: root_id.to_string(),
                skipped_unauthorized: skipped,
                ..ai_memory_sal::sal_types::ContaminationStampReport::default()
            });
        }
        self.stamp_contaminated_descendants_pg_as(root_id, max_depth, authority)
            .await
    }

    /// Item 3 part 3 (R3, amendment A13) — the postgres twin of the sqlite
    /// #3324 auto-stamp TRIGGER (`mcp/tools/link.rs`), and exactly as narrow:
    /// fires only for a `supersedes` edge whose source AND target are both
    /// `memory_kind = reflection`, and stamps the DESCENDANTS of the superseded
    /// target to [`crate::storage::LINEAGE_MAX_DEPTH`]. Called from
    /// `link_signed` (the HTTP `POST /links` path, Postgres's only link
    /// surface) AFTER the edge committed. Best-effort like sqlite: a failure
    /// logs and does NOT roll the committed edge back (the stamp is internally
    /// atomic and idempotent, so it self-heals on the next supersede).
    ///
    /// f1-review F1: the stamp is an effect of the CALLER's authority, never
    /// of source ownership alone. It runs only when `ctx` is admin
    /// (`bypass_visibility`) or owns the superseded TARGET, and a non-admin
    /// then stamps only the descendants it owns.
    pub(super) async fn stamp_on_reflection_supersedes_pg(
        &self,
        ctx: &CallerContext,
        link: &ai_memory_core::models::MemoryLink,
    ) {
        if !matches!(
            link.relation,
            ai_memory_core::models::MemoryLinkRelation::Supersedes
                | ai_memory_core::models::MemoryLinkRelation::Contradicts
        ) {
            return;
        }
        let policy = ai_memory_sal::sal_quarantine::AutoContaminatePolicy::from_env();
        if policy == ai_memory_sal::sal_quarantine::AutoContaminatePolicy::Off {
            return;
        }
        let (src, tgt) = match (
            self.get_any(&link.source_id).await,
            self.get_any(&link.target_id).await,
        ) {
            (Ok(s), Ok(t)) => (s, t),
            (Err(e), _) | (_, Err(e)) => {
                tracing::warn!(
                    target: ai_memory_core::models::layer_consts::INVALIDATION_TRACE_TARGET,
                    invalidated_id = %link.target_id,
                    invalidating_id = %link.source_id,
                    "contaminated auto-stamp skipped: kind probe failed: {e}"
                );
                return;
            }
        };
        self.stamp_on_reflection_supersedes_with_rows_pg(ctx, link, src.as_ref(), tgt.as_ref())
            .await;
    }

    /// `#10816` — variant accepting pre-captured endpoint rows so
    /// `ResolveMode::Archive` still evaluates reflection kind & ownership
    /// after deleting the live loser row.
    pub(super) async fn stamp_on_reflection_supersedes_with_rows_pg(
        &self,
        ctx: &CallerContext,
        link: &ai_memory_core::models::MemoryLink,
        src: Option<&ai_memory_core::models::Memory>,
        tgt: Option<&ai_memory_core::models::Memory>,
    ) {
        self.stamp_on_reflection_supersedes_with_descendants_pg(ctx, link, src, tgt, None)
            .await;
    }

    /// `#10816` (`TB-R2-S1`) — variant accepting pre-captured descendant IDs so
    /// `ResolveMode::Archive` still stamps downstream rows after deleting
    /// `target_id` and cascading live `memory_links`.
    pub(super) async fn stamp_on_reflection_supersedes_with_descendants_pg(
        &self,
        ctx: &CallerContext,
        link: &ai_memory_core::models::MemoryLink,
        src: Option<&ai_memory_core::models::Memory>,
        tgt: Option<&ai_memory_core::models::Memory>,
        pre_descendants: Option<&[String]>,
    ) {
        if !matches!(
            link.relation,
            ai_memory_core::models::MemoryLinkRelation::Supersedes
                | ai_memory_core::models::MemoryLinkRelation::Contradicts
        ) {
            return;
        }
        let policy = ai_memory_sal::sal_quarantine::AutoContaminatePolicy::from_env();
        if policy == ai_memory_sal::sal_quarantine::AutoContaminatePolicy::Off {
            return;
        }
        let is_reflection = |m: Option<&ai_memory_core::models::Memory>| {
            m.is_some_and(|m| m.memory_kind == ai_memory_core::models::MemoryKind::Reflection)
        };
        if !policy.should_stamp(
            link.relation.as_str(),
            is_reflection(src),
            is_reflection(tgt),
        ) {
            return;
        }
        let authority = if ctx.bypass_visibility {
            StampAuthority::Admin
        } else {
            StampAuthority::Caller(ctx.effective_principal())
        };
        let max_depth = ai_memory_core::models::vocab::LINEAGE_MAX_DEPTH;
        if tgt.is_some_and(|t| !authority.admits(&t.metadata, &t.id, STAMP_SITE)) {
            let skipped = match pre_descendants {
                Some(ids) => ids.len(),
                None => self
                    .lineage_cte(&link.target_id, max_depth, false)
                    .await
                    .map_or(0, |d| d.len()),
            };
            ai_memory_sal::sal_quarantine::warn_skipped_unauthorized(&link.target_id, skipped);
            return;
        }
        let res = match pre_descendants {
            Some(ids) => {
                self.stamp_contaminated_ids_pg_as(&link.target_id, ids.to_vec(), authority)
                    .await
            }
            None => {
                self.stamp_contaminated_descendants_pg_as(&link.target_id, max_depth, authority)
                    .await
            }
        };
        if let Err(e) = res {
            tracing::warn!(
                target: ai_memory_core::models::layer_consts::INVALIDATION_TRACE_TARGET,
                invalidated_id = %link.target_id,
                invalidating_id = %link.source_id,
                "contaminated auto-stamp failed: {e}"
            );
        }
    }

    /// Item 3 — the postgres `swarm_rewind`. `ctx.agent_id` is the issuer
    /// recorded in the signed event; the HTTP route passes the server-resolved
    /// admin principal (ruling Q1), never a wire header.
    ///
    /// # Errors
    ///
    /// Root not found, root already in a stronger system-only state, a root
    /// that changed during the rewind, the record-stop refusal, or any
    /// transaction / query / chain-append failure — each rolls the whole
    /// rewind back.
    pub(super) async fn swarm_rewind_pg(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        dry_run: bool,
    ) -> StoreResult<SwarmRewindReport> {
        self.swarm_rewind_pg_with_auto_freeze(
            ctx,
            root_id,
            max_depth,
            target_kind,
            freeze_routine_ids,
            !freeze_routine_ids.is_empty(),
            dry_run,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn swarm_rewind_pg_with_auto_freeze(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        auto_freeze_routines: bool,
        dry_run: bool,
    ) -> StoreResult<SwarmRewindReport> {
        self.swarm_rewind_pg_with_options(
            ctx,
            root_id,
            max_depth,
            target_kind,
            freeze_routine_ids,
            dry_run,
            &ai_memory_sal::sal_types::SwarmRewindOptions {
                auto_freeze_routines,
                ..ai_memory_sal::sal_types::SwarmRewindOptions::default()
            },
        )
        .await
    }

    /// #10646 (G-08 + G-17) — Postgres `swarm_rewind` with explicit
    /// [`crate::storage::SwarmRewindOptions`] (deep lineage up to 256 hops +
    /// optional `include_recall_consumers` + optional `auto_freeze_routines`).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) async fn swarm_rewind_pg_with_options(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        dry_run: bool,
        options: &ai_memory_sal::sal_types::SwarmRewindOptions,
    ) -> StoreResult<SwarmRewindReport> {
        let root: Option<(String, Option<serde_json::Value>)> =
            sqlx::query_as("SELECT lifecycle_state, metadata FROM memories WHERE id = $1")
                .bind(root_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err("swarm_rewind read root", e))?;
        let Some((root_state_str, root_meta)) = root else {
            return Err(StoreError::InvalidInput {
                detail: ai_memory_core::models::sal_pure::rewind_root_not_found(root_id),
            });
        };
        let root_state = LifecycleState::from_str(&root_state_str).unwrap_or_default();
        let already_rewound = is_rewound(root_state, &object_or_empty(root_meta));

        // #3946 / #10646 (G-08): read relational source of truth directly via
        // deep BFS (up to 256 hops) + optional recall-mediated consumers.
        let walk = self
            .lineage_descendants_deep_pg(
                root_id,
                max_depth,
                options.include_recall_consumers,
                options.recall_window_secs,
            )
            .await?;
        let recall_consumers_found = walk
            .nodes
            .iter()
            .filter(|n| {
                n.provenance_kind == ai_memory_core::models::vocab::PROVENANCE_RECALL_CONSUMER
            })
            .count();
        let mut descendants = walk.nodes;
        // CONCURRENCY-04: one global row-lock order (by id) across sweeps.
        descendants.sort_by(|a, b| a.id.cmp(&b.id));
        // Meter precisely the same closure (plus its root), including the
        // walk's quarantine filtering, without a second graph traversal.
        let node_ids: Vec<&str> = std::iter::once(root_id)
            .chain(descendants.iter().map(|node| node.id.as_str()))
            .collect();
        let rollup = ai_memory_security::cost::postgres::lineage_nodes_rollup_pg(
            &self.pool, root_id, &node_ids,
        )
        .await
        .map_err(|e| to_store_err("swarm_rewind lineage cost", e))?;
        let mut report = SwarmRewindReport {
            root_id: root_id.to_string(),
            target_kind: target_kind.to_string(),
            dry_run,
            descendants_total: descendants.len(),
            routines_requested: freeze_routine_ids.len(),
            cost: SwarmRewindCost::from_rollup(&rollup),
            truncated: walk.truncated,
            max_depth_reached: walk.max_depth_reached,
            include_recall_consumers: options.include_recall_consumers,
            recall_consumers_found,
            ..SwarmRewindReport::default()
        };
        if already_rewound {
            report.already_rewound = true;
            return Ok(report);
        }
        if root_state.is_system_only() && root_state != LifecycleState::Contaminated {
            return Err(StoreError::InvalidInput {
                detail: format!(
                    "swarm_rewind: root memory {root_id} is in a system-only terminal state \
                     ({}); already contained, nothing to rewind",
                    root_state.as_str()
                ),
            });
        }

        if dry_run {
            report.root_contaminated = root_state != LifecycleState::Contaminated;
            for node in &descendants {
                let st: Option<(String,)> =
                    sqlx::query_as("SELECT lifecycle_state FROM memories WHERE id = $1")
                        .bind(&node.id)
                        .fetch_optional(&self.pool)
                        .await
                        .map_err(|e| to_store_err("swarm_rewind preview", e))?;
                match st.and_then(|(s,)| LifecycleState::from_str(&s)) {
                    Some(LifecycleState::Contaminated) => {
                        report.descendants_already_contaminated += 1;
                    }
                    Some(s) if s.is_system_only() => report.descendants_skipped_system_only += 1,
                    Some(_) => report.descendants_stamped += 1,
                    None => {}
                }
            }
            let rewind_ids: HashSet<&str> = node_ids.iter().copied().collect();
            let (frozen_ids, auto_ids) = self
                .preview_routines_to_freeze_pg(
                    &rewind_ids,
                    freeze_routine_ids,
                    options.auto_freeze_routines,
                )
                .await?;
            report.routines_frozen = frozen_ids.len();
            report.frozen_routine_ids = frozen_ids;
            report.auto_discovered_routine_ids = auto_ids;
            return Ok(report);
        }

        // Real run: fail-closed record-plane fence, then ONE transaction.
        self.gate_record_stop().await?;
        let now_dt = chrono::Utc::now();
        let now = now_dt.to_rfc3339();
        let via = serde_json::json!(ai_memory_security::governance::action_labels::SWARM_REWIND);

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("swarm_rewind begin", e))?;

        // #4010 / CONCURRENCY-04: acquire the entire memory lock set, INCLUDING
        // the root, before the root decision or any write. Locking the root
        // first inverts auto-stamping's order when a descendant sorts before
        // it. C collation matches the Rust str::cmp order used by auto-stamp,
        // independently of the database's locale. ANY also deduplicates ids.
        sqlx::query(
            "SELECT id FROM memories WHERE id = ANY($1) \
             ORDER BY id COLLATE \"C\" FOR UPDATE",
        )
        .bind(&node_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| to_store_err("swarm_rewind lock closure", e))?;

        // f1-review F3: re-decide under the held root lock, so a second
        // concurrent rewind sees the committed `rewind` marker (no duplicate
        // signed event). An early return drops `tx`, rolling it back.
        let locked: Option<(String, Option<serde_json::Value>)> =
            sqlx::query_as(SELECT_STATE_METADATA_FOR_UPDATE)
                .bind(root_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| to_store_err("swarm_rewind lock root", e))?;
        let Some((locked_state_str, locked_meta)) = locked else {
            return Err(StoreError::InvalidInput {
                detail: ai_memory_core::models::sal_pure::rewind_root_not_found(root_id),
            });
        };
        let root_state = LifecycleState::from_str(&locked_state_str).unwrap_or_default();
        if is_rewound(root_state, &object_or_empty(locked_meta)) {
            report.already_rewound = true;
            return Ok(report);
        }
        if root_state.is_system_only() && root_state != LifecycleState::Contaminated {
            return Err(StoreError::InvalidInput {
                detail: format!(
                    "swarm_rewind: root memory {root_id} is in a system-only terminal state \
                     ({}); already contained, nothing to rewind",
                    root_state.as_str()
                ),
            });
        }

        // 1a. The downstream cascade.
        for node in &descendants {
            let desc_extra = [
                ("via", via.clone()),
                (
                    ai_memory_core::models::vocab::PROVENANCE_KIND_KEY,
                    serde_json::json!(node.provenance_kind),
                ),
            ];
            match self
                .contaminate_row_pg(
                    &mut tx,
                    &node.id,
                    root_id,
                    &now,
                    &desc_extra,
                    StampAuthority::Admin,
                )
                .await?
            {
                Stamp::Stamped => report.descendants_stamped += 1,
                Stamp::AlreadyContaminated => report.descendants_already_contaminated += 1,
                Stamp::SkippedSystemOnly => report.descendants_skipped_system_only += 1,
                Stamp::Unauthorized | Stamp::Vanished => {}
            }
        }

        // 1b. The root, carrying the `rewind: true` idempotency marker.
        if root_state == LifecycleState::Contaminated {
            // Already tainted (a prior stamp as another root's descendant):
            // upgrade its marker in place, keeping the prior-state anchor. CAS
            // on the observed state AND the absent `rewind` marker; 0 rows
            // means the root moved — roll back (the sqlite #3327 Sec-F4
            // fail-closed rule). f1-review F2: an atomic jsonb merge of the
            // marker keys, never a whole-object replace from an earlier read.
            let patch = serde_json::json!({
                SWARM_REWIND_MARKER_KEY: true,
                "via": via.clone(),
                (ai_memory_core::models::vocab::REWOUND_AT_KEY): now,
            });
            let pg_ra_rt = self.row_attest_runtime();
            let ra_old_root = if pg_ra_rt.is_some() {
                Self::mark_tx_row_attest_armed(&mut tx).await?;
                super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_MEMORIES,
                    &[root_id],
                )
                .await?
            } else {
                None
            };
            let n = sqlx::query(
                "UPDATE memories SET metadata = (CASE WHEN jsonb_typeof(metadata) = 'object' \
                 THEN metadata ELSE '{}'::jsonb END) || jsonb_build_object($1::text, \
                 (CASE WHEN jsonb_typeof(metadata->$1) = 'object' THEN metadata->$1 \
                 ELSE '{}'::jsonb END) || $2::jsonb), updated_at = NOW(), \
                 version = version + 1 WHERE id = $3 AND lifecycle_state = $4 \
                 AND (metadata->$1->$5) IS DISTINCT FROM 'true'::jsonb",
            )
            .bind(CONTAMINATION_METADATA_KEY)
            .bind(&patch)
            .bind(root_id)
            .bind(LifecycleState::Contaminated.as_str())
            .bind(SWARM_REWIND_MARKER_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("swarm_rewind root marker", e))?
            .rows_affected();
            if n != 1 {
                return Err(StoreError::InvalidInput {
                    detail: format!(
                        "swarm_rewind: root {root_id} changed during rewind (contaminated \
                         marker CAS matched no row); transaction rolled back"
                    ),
                });
            }
            if let Some(ref rt) = pg_ra_rt {
                super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_MEMORIES,
                    ra_old_root,
                    &[root_id],
                )
                .await?;
            }
            report.root_contaminated = false;
        } else {
            let root_extra = [
                (SWARM_REWIND_MARKER_KEY, serde_json::json!(true)),
                ("via", via.clone()),
            ];
            match self
                .contaminate_row_pg(
                    &mut tx,
                    root_id,
                    root_id,
                    &now,
                    &root_extra,
                    StampAuthority::Admin,
                )
                .await?
            {
                Stamp::Stamped => report.root_contaminated = true,
                _ => {
                    return Err(StoreError::InvalidInput {
                        detail: format!(
                            "swarm_rewind: root {root_id} changed during rewind; transaction \
                             rolled back"
                        ),
                    });
                }
            }
        }

        // 2. Freeze operator-supplied + auto-discovered routines inside the SAME
        //    transaction (#10646 G-17).
        let rewind_ids: HashSet<&str> = node_ids.iter().copied().collect();
        let (frozen_ids, auto_ids) = self
            .freeze_routines_in_tx_pg(
                &mut tx,
                &rewind_ids,
                freeze_routine_ids,
                options.auto_freeze_routines,
                now_dt.timestamp(),
            )
            .await?;
        report.routines_frozen = frozen_ids.len();
        report.frozen_routine_ids = frozen_ids;
        report.auto_discovered_routine_ids = auto_ids;

        // 3. The signed `swarm.rewind` event, same canonical payload as sqlite.
        let payload = ai_memory_sal::sal_types::swarm_rewind_audit_payload(
            root_id,
            target_kind,
            report.descendants_stamped,
            report.routines_frozen,
            &ctx.agent_id,
            &now,
        )
        .map_err(|e| StoreError::BackendUnavailable {
            backend: "postgres".to_string(),
            detail: format!("swarm_rewind audit payload: {e}"),
            sqlstate: None,
        })?;
        let event = ai_memory_security::signed_events::with_daemon_signature(
            ai_memory_security::signed_events::payload_hash(&payload),
            ctx.agent_id.clone(),
            ai_memory_security::signed_events::event_types::SWARM_REWIND.to_string(),
            now.clone(),
            None,
        );
        let anchor = pg_append_signed_event_with_chain_in_tx(
            &mut tx,
            PgSignedEventInsert {
                id: &event.id,
                agent_id: &event.agent_id,
                event_type: &event.event_type,
                payload_hash: &event.payload_hash,
                signature: event.signature.as_deref(),
                attest_level: &event.attest_level,
                timestamp: now_dt,
                cause_hash: event.cause_hash.as_deref(),
            },
        )
        .await
        .map_err(|e| to_store_err("swarm_rewind append signed_event", e))?;
        crate::postgres::pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("swarm_rewind commit", e))?;
        report.signed_event_id = Some(event.id);
        Ok(report)
    }

    async fn is_contaminated_pg(&self, id: &str) -> StoreResult<bool> {
        let state: Option<String> =
            sqlx::query_scalar("SELECT lifecycle_state FROM memories WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err("inbound_taint check contaminated", e))?;
        Ok(state.as_deref() == Some(LifecycleState::Contaminated.as_str()))
    }

    async fn find_contaminated_ancestor_pg(
        &self,
        memory_id: &str,
        extra_parents: &[String],
    ) -> StoreResult<Option<String>> {
        let mut visited = std::collections::HashSet::<String>::new();
        for parent_id in extra_parents {
            if visited.insert(parent_id.clone()) && self.is_contaminated_pg(parent_id).await? {
                return Ok(Some(parent_id.clone()));
            }
            if let Ok(ancestors) = self
                .lineage_cte(
                    parent_id,
                    ai_memory_core::models::vocab::LINEAGE_MAX_DEPTH,
                    true,
                )
                .await
            {
                for node in ancestors {
                    if visited.insert(node.id.clone()) && self.is_contaminated_pg(&node.id).await? {
                        return Ok(Some(node.id));
                    }
                }
            }
        }
        if let Ok(ancestors) = self
            .lineage_cte(
                memory_id,
                ai_memory_core::models::vocab::LINEAGE_MAX_DEPTH,
                true,
            )
            .await
        {
            for node in ancestors {
                if visited.insert(node.id.clone()) && self.is_contaminated_pg(&node.id).await? {
                    return Ok(Some(node.id));
                }
            }
        }
        Ok(None)
    }

    async fn stamp_inbound_contaminated_pg(
        &self,
        memory_id: &str,
        contaminated_from: &str,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        let now = chrono::Utc::now().to_rfc3339();
        let extra = [(
            ai_memory_core::models::federation_store_dto::REASON_KEY,
            serde_json::Value::String(
                ai_memory_core::models::federation_store_dto::REASON_INBOUND_ANCESTOR.to_string(),
            ),
        )];
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("inbound_taint stamp begin", e))?;
        let outcome = self
            .contaminate_row_pg(
                &mut tx,
                memory_id,
                contaminated_from,
                &now,
                &extra,
                StampAuthority::Admin,
            )
            .await?;
        let stamped = if matches!(outcome, Stamp::Stamped) {
            true
        } else if matches!(outcome, Stamp::SkippedSystemOnly) {
            // `#10830` (`SEC-P1-7`) — preserve `Quarantined` while stamping
            // `metadata.contamination` so dequarantine lands in `Contaminated`.
            let marker = ai_memory_sal::sal_quarantine::build_contamination_marker(
                LifecycleState::Open,
                contaminated_from,
                &now,
                &extra,
            );
            let pg_ra_rt = self.row_attest_runtime();
            let ra_old_mem = if pg_ra_rt.is_some() {
                Self::mark_tx_row_attest_armed(&mut tx).await?;
                super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_MEMORIES,
                    &[memory_id],
                )
                .await?
            } else {
                None
            };
            let n = sqlx::query(
                "UPDATE memories SET metadata = (CASE WHEN jsonb_typeof(metadata) = 'object' \
                 THEN metadata ELSE '{}'::jsonb END) || jsonb_build_object($1::text, $2::jsonb), \
                 updated_at = NOW(), version = version + 1 \
                 WHERE id = $3 AND lifecycle_state = $4 \
                   AND NOT (jsonb_typeof(metadata) = 'object' AND metadata ? $1 \
                            AND metadata->$1 IS DISTINCT FROM 'null'::jsonb)",
            )
            .bind(CONTAMINATION_METADATA_KEY)
            .bind(&marker)
            .bind(memory_id)
            .bind(LifecycleState::Quarantined.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("inbound_taint stamp quarantined row", e))?
            .rows_affected();
            if n == 1
                && let Some(ref rt) = pg_ra_rt
            {
                super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_MEMORIES,
                    ra_old_mem,
                    &[memory_id],
                )
                .await?;
            }
            n == 1
        } else {
            false
        };
        tx.commit()
            .await
            .map_err(|e| to_store_err("inbound_taint stamp commit", e))?;
        if stamped {
            tracing::warn!(
                target: ai_memory_core::models::federation_store_dto::TRACE_TARGET,
                memory_id = %memory_id,
                contaminated_from = %contaminated_from,
                "federation receive (postgres): stamped local row contaminated from \
                 inbound contaminated ancestor (#10646 G-05)"
            );
        }
        let _ = self
            .stamp_contaminated_descendants_pg(
                memory_id,
                ai_memory_core::models::vocab::LINEAGE_MAX_DEPTH,
            )
            .await?;
        Ok(stamped)
    }

    /// #10646 G-05 — Postgres implementation of `MemoryStore::inbound_taint_op`.
    pub(crate) async fn inbound_taint_op_pg(
        &self,
        op: ai_memory_core::models::federation_store_dto::InboundTaintOp<'_>,
    ) -> StoreResult<Option<String>> {
        use ai_memory_core::models::federation_store_dto::{InboundTaintOp, is_lineage_relation};
        match op {
            InboundTaintOp::FindContaminatedAncestor {
                memory_id,
                extra_parents,
            } => {
                self.find_contaminated_ancestor_pg(memory_id, extra_parents)
                    .await
            }
            InboundTaintOp::StampContaminated {
                memory_id,
                contaminated_from,
            } => {
                if self
                    .stamp_inbound_contaminated_pg(memory_id, contaminated_from)
                    .await?
                {
                    Ok(Some(memory_id.to_string()))
                } else {
                    Ok(None)
                }
            }
            InboundTaintOp::PropagateLink {
                source_id,
                target_id,
                relation,
            } => {
                if !is_lineage_relation(relation) || !self.is_contaminated_pg(target_id).await? {
                    return Ok(None);
                }
                if self
                    .stamp_inbound_contaminated_pg(source_id, target_id)
                    .await?
                {
                    Ok(Some(source_id.to_string()))
                } else {
                    Ok(None)
                }
            }
        }
    }
}
