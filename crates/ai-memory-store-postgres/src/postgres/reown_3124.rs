// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3124 R4 — the postgres twin of [`crate::storage::reown`]: re-stamp
//! `metadata.agent_id` over a namespace (or every namespace), bump `version` /
//! `updated_at`, and append ONE `memory.reowned` signed-chain row in the same
//! transaction.
//!
//! # Why it is its own module
//!
//! `src/store/postgres.rs` sits at its `qual_10_module_size_ceiling` budget,
//! and the lane brief mandates a submodule over a private ceiling bump — the
//! `postgres/api_key_revoke_3529.rs` precedent. The trait arm in
//! `postgres.rs` takes the record-stop gate and forwards here.

use super::{
    CallerContext, PgSignedEventInsert, PostgresStore, StoreError, StoreResult,
    pg_append_signed_event_with_chain_in_tx, to_store_err,
};

impl PostgresStore {
    /// #3124 R4 — the reown sweep. Same contract as the sqlite funnel:
    /// `select` / `--all-namespaces` / `version` + `updated_at` bump / one
    /// `memory.reowned` chain row in the same transaction / record-stop
    /// refusal.
    ///
    /// # Errors
    ///
    /// An invalid `to_id`, the record-stop refusal, or any transaction /
    /// query / chain-append failure.
    pub(super) async fn reown_pg(
        &self,
        ctx: &CallerContext,
        namespace: Option<&str>,
        to_id: &str,
        select: ai_memory_sal::sal_types::ReownSelect,
        dry_run: bool,
    ) -> StoreResult<ai_memory_sal::sal_types::ReownReport> {
        // v0.8.0 #1709/#1720 WS-B B2 — postgres twin of
        // `crate::storage::reown`. `metadata` is JSONB; `jsonb_set` on
        // the single `{agent_id}` path preserves every other key, and
        // the `agent_id_idx` STORED generated column re-projects the new
        // owner automatically. `to_id` is validated identically so a
        // malformed owner can never be written on either backend.
        // #3124 R4 — `select` / `--all-namespaces` / version + updated_at
        // bump / one `memory.reowned` chain row in the same transaction /
        // record-stop refusal: identical contract to the sqlite funnel.
        ai_memory_core::validate::validate_agent_id(to_id).map_err(|e| {
            StoreError::InvalidInput {
                detail: format!("reown: invalid --to agent_id: {e}"),
            }
        })?;
        if !dry_run {
            self.gate_record_stop().await?;
        }

        let owner_filter = match select {
            ai_memory_sal::sal_types::ReownSelect::All => String::new(),
            ai_memory_sal::sal_types::ReownSelect::Owned => {
                " AND metadata ? 'agent_id' AND COALESCE(metadata ->> 'agent_id', '') != ''"
                    .to_string()
            }
            ai_memory_sal::sal_types::ReownSelect::OnlyUnowned => format!(
                " AND {}",
                ai_memory_security::identity::owner_stamp::PG_UNSTAMPED_PREDICATE
            ),
        };
        // $1 = namespace (when scoped) in the plan; the UPDATE binds ids + to_id.
        let ns_clause = if namespace.is_some() {
            "namespace = $1"
        } else {
            "TRUE"
        };

        // #3694 — plan the SET (id + prior owner), not only the count, so the
        // report names what moved and from whom on this backend exactly as
        // the sqlite funnel does; ids are kept only up to the report cap.
        //
        // #4209 / CONCURRENCY-04 — on a real run the plan IS the lock: it runs
        // inside the write transaction, `FOR UPDATE`, in ascending
        // `id COLLATE "C"` order (the #4010 containment-writer order), and the
        // UPDATE then rewrites exactly the locked ids. A bare predicate UPDATE
        // locked rows in heap order and deadlocked (40P01) against an
        // ascending writer; it also let the report name rows other than the
        // ones rewritten. A dry run takes no locks.
        let lock = if dry_run { "" } else { " FOR UPDATE" };
        let plan_sql = format!(
            "SELECT id, metadata ->> 'agent_id' FROM memories \
             WHERE {ns_clause}{owner_filter} ORDER BY id COLLATE \"C\"{lock}"
        );
        let mut plan_q = sqlx::query_as::<_, (String, Option<String>)>(&plan_sql);
        if let Some(ns) = namespace {
            plan_q = plan_q.bind(ns);
        }
        let mut report = ai_memory_sal::sal_types::ReownReport {
            matched: 0,
            rewritten: 0,
            dry_run,
            select,
            ..ai_memory_sal::sal_types::ReownReport::default()
        };
        if dry_run {
            let planned = plan_q
                .fetch_all(&self.pool)
                .await
                .map_err(|e| to_store_err("reown plan", e))?;
            for (id, from) in planned {
                ai_memory_sal::sal_types::reown_plan_push(&mut report, id, from);
            }
            return Ok(report);
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("reown begin", e))?;
        if self.pg_row_attestations_armed_on(&mut *tx).await? {
            return Err(StoreError::UnsupportedCapability {
                capability: ai_memory_sal::sal_attest::REFUSE_PG_REOWN_ARMED_UNSUPPORTED
                    .to_string(),
            });
        }
        let planned = plan_q
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| to_store_err("reown lock plan", e))?;
        let locked_ids: Vec<String> = planned.iter().map(|(id, _)| id.clone()).collect();
        for (id, from) in planned {
            ai_memory_sal::sal_types::reown_plan_push(&mut report, id, from);
        }
        let rewritten = sqlx::query(
            "UPDATE memories \
             SET metadata = jsonb_set(metadata, '{agent_id}', to_jsonb($2::text)), \
                 version = version + 1, updated_at = NOW() \
             WHERE id = ANY($1)",
        )
        .bind(&locked_ids)
        .bind(to_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("reown update", e))?
        .rows_affected();
        let rewritten = usize::try_from(rewritten).unwrap_or(usize::MAX);

        let now = chrono::Utc::now();
        let action_kind = ai_memory_security::signed_events::event_types::MEMORY_REOWNED;
        let payload =
            ai_memory_sal::sal_types::reown_audit_payload(namespace, to_id, select, rewritten);
        let ph = ai_memory_security::signed_events::payload_hash(payload.as_bytes());
        let cause = ai_memory_security::signed_events::compute_cause_hash(
            &ctx.agent_id,
            action_kind,
            namespace.unwrap_or(ai_memory_core::models::vocab::REOWN_ALL_NAMESPACES_TOKEN),
            &payload,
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
        .map_err(|e| to_store_err("reown append signed_event", e))?;
        crate::postgres::pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("reown commit", e))?;
        tracing::warn!(
            target: "ai_memory::reown",
            namespace = namespace.unwrap_or(ai_memory_core::models::vocab::REOWN_ALL_NAMESPACES_TOKEN),
            to = %to_id,
            select = select.as_str(),
            rewritten,
            actor = %ctx.agent_id,
            "reown: an operator re-stamped metadata.agent_id; a memory.reowned signed-chain \
             row was appended in the same transaction (#3124)"
        );

        report.rewritten = rewritten;
        Ok(report)
    }
}
