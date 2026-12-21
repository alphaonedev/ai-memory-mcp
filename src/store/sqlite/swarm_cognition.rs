// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `SqliteStore` swarm cognition domain implementation.

use crate::db;
use crate::models::Tier;
use crate::store::{CallerContext, MemoryStoreCognition, StoreError, StoreResult};

use super::SqliteStore;
use super::errors::{box_err, slot_conflict_or_backend};

impl SqliteStore {
    /// #2121 — the covenant clause-1 substrate why_trace stamp on the
    /// consolidated summary is keyed on `ctx.bypass_visibility`
    /// (authenticated internal origin — the curator `ConsolidationPass`
    /// runs `for_admin`), exactly like [`Self::store`] / [`Self::reflect`].
    /// A tenant consolidate whose merged metadata carries no why_trace is
    /// REFUSED under `AI_MEMORY_REQUIRE_WHY_TRACE=1`.
    pub(super) async fn consolidate_impl(
        &self,
        ctx: &CallerContext,
        ids: &[String],
        title: &str,
        summary: &str,
        namespace: &str,
        tier: &Tier,
        source: &str,
        consolidator_agent_id: &str,
    ) -> StoreResult<String> {
        self.consolidate_with_expected_versions(
            ctx,
            ids,
            title,
            summary,
            namespace,
            tier,
            source,
            consolidator_agent_id,
            None,
        )
        .await
    }

    pub(super) async fn consolidate_with_expected_versions_impl(
        &self,
        ctx: &CallerContext,
        ids: &[String],
        title: &str,
        summary: &str,
        namespace: &str,
        tier: &Tier,
        source: &str,
        consolidator_agent_id: &str,
        expected_versions: Option<&[i64]>,
    ) -> StoreResult<String> {
        crate::store::validate_consolidation_input(ids, summary, expected_versions)?;
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let ids = ids.to_vec();
        let title = title.to_string();
        let summary = summary.to_string();
        let namespace = namespace.to_string();
        let tier = tier.clone();
        let source = source.to_string();
        let consolidator_agent_id = consolidator_agent_id.to_string();
        let expected_versions = expected_versions.map(<[_]>::to_vec);
        self.with_write(move |conn| {
            let ctx = &ctx;
            let ids = ids.as_slice();
            let title = title.as_str();
            let summary = summary.as_str();
            let namespace = namespace.as_str();
            let tier = &tier;
            let source = source.as_str();
            let consolidator_agent_id = consolidator_agent_id.as_str();
            let expected_versions = expected_versions.as_deref();
            db::consolidate_with_expected_versions(
                conn,
                ids,
                title,
                summary,
                namespace,
                tier,
                source,
                consolidator_agent_id,
                ctx.bypass_visibility,
                expected_versions,
            )
            .map_err(|e| {
                // #7091 — typed refusals, mirroring the postgres twin (ERRORS-15):
                // a version mismatch, a hidden source (`InvalidTransition`) and a
                // missing source (`NotFound`) keep their variant instead of
                // flattening to `Backend`.
                if let Some(vc) = e.downcast_ref::<crate::storage::VersionConflict>() {
                    return crate::store::consolidation_version_conflict(
                        &vc.id,
                        vc.expected,
                        vc.current,
                    );
                }
                if let Some(it) = e.downcast_ref::<crate::storage::InvalidTransition>() {
                    return StoreError::InvalidTransition {
                        detail: it.to_string(),
                    };
                }
                if let Some(crate::storage::StorageError::MemoryNotFound { id, .. }) =
                    e.downcast_ref::<crate::storage::StorageError>()
                {
                    return StoreError::NotFound { id: id.clone() };
                }
                // #7111 — a hidden holder of the summary's title slot is the
                // typed, unnamed conflict (postgres parity), not `Backend`.
                slot_conflict_or_backend(e)
            })
        })
        .await
    }

    pub(super) async fn reflect_impl(
        &self,
        ctx: &CallerContext,
        input: &crate::storage::reflect::ReflectInput,
        signing_key: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> Result<crate::storage::reflect::ReflectOutcome, crate::storage::reflect::ReflectError>
    {
        let bypass_visibility = ctx.bypass_visibility;
        let as_agent = ctx.as_agent.clone();
        let principal = ctx.effective_principal().to_string();
        let input_owned = input.clone();
        let signing_key_owned = signing_key.cloned();
        self.with_write(move |conn| {
            let mut hooks = db::ReflectHooks::empty();
            hooks.active_keypair = signing_key_owned.as_ref();
            let res = if bypass_visibility {
                let mut stamped = input_owned;
                crate::storage::stamp_substrate_why_trace(&mut stamped.metadata);
                match as_agent.as_deref() {
                    // #9185 (L-F, I-3) + #9953 F2 — derived curator reflection pass.
                    Some(p) => db::reflect_with_hooks_derived_internal(conn, &stamped, &hooks, p),
                    // Admin/substrate context: unscoped source read + internal bypass.
                    None => db::reflect_with_hooks_internal(conn, &stamped, &hooks),
                }
            } else {
                // #3014 + #3176 — TENANT reflect: gate attestation & scope source read.
                let mut stamped = input_owned;
                if let Err(e) = crate::identity::attest::gate_unsigned_surface_attestation(
                    &mut stamped.metadata,
                ) {
                    return Ok(Err(crate::storage::reflect::ReflectError::Validation(
                        e.to_string(),
                    )));
                }
                db::reflect_with_hooks_for_caller(conn, &stamped, &hooks, Some(&principal))
            };
            Ok(res)
        })
        .await
        .map_err(|e| crate::storage::reflect::ReflectError::Database(e.to_string()))?
    }

    pub(super) async fn get_reflection_origin_impl(
        &self,
        id: &str,
    ) -> StoreResult<Option<crate::store::ReflectionOrigin>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            crate::storage::sqlite_federation_helpers::reflection_origin(conn, id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn list_recall_observations_impl(
        &self,
        scope: crate::observations::ObservationScope<'_>,
        recall_id: Option<&str>,
        consumed: Option<bool>,
        since: Option<&str>,
        until: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<crate::observations::Observation>> {
        let scope_agent = match scope {
            crate::observations::ObservationScope::All => None,
            crate::observations::ObservationScope::Agent(a) => Some(a.to_string()),
        };
        let recall_id = recall_id.map(str::to_string);
        let since = since.map(str::to_string);
        let until = until.map(str::to_string);
        self.with_read(move |conn| {
            let scope = match scope_agent.as_deref() {
                None => crate::observations::ObservationScope::All,
                Some(a) => crate::observations::ObservationScope::Agent(a),
            };
            crate::observations::list_observations(
                conn,
                scope,
                recall_id.as_deref(),
                consumed,
                since.as_deref(),
                until.as_deref(),
                limit,
            )
            .map_err(box_err)
        })
        .await
    }

    pub(super) async fn record_recall_observation_impl(
        &self,
        recall_id: &str,
        candidates: &[(String, String, i64, f64)],
        agent_id: Option<&str>,
        namespace: Option<&str>,
    ) -> StoreResult<usize> {
        let recall_id = recall_id.to_string();
        let candidates = candidates.to_vec();
        let agent_id = agent_id.map(str::to_string);
        let namespace = namespace.map(str::to_string);
        self.with_write(move |conn| {
            let recall_id = recall_id.as_str();
            let candidates = candidates.as_slice();
            let agent_id = agent_id.as_deref();
            let namespace = namespace.as_deref();
            let cands: Vec<crate::observations::Candidate<'_>> = candidates
                .iter()
                .map(
                    |(memory_id, retriever, rank, score)| crate::observations::Candidate {
                        memory_id,
                        retriever,
                        rank: *rank,
                        score: *score,
                    },
                )
                .collect();
            crate::observations::record_recall_with_identity(
                conn, recall_id, &cands, agent_id, namespace,
            )
            .map_err(box_err)
        })
        .await
    }

    pub(super) async fn mark_recall_consumed_impl(
        &self,
        recall_id: &str,
        cited_memory_ids: &[String],
        consumed_by: &str,
        consuming_agent: Option<&str>,
    ) -> StoreResult<usize> {
        let recall_id = recall_id.to_string();
        let cited_memory_ids = cited_memory_ids.to_vec();
        let consumed_by = consumed_by.to_string();
        let consuming_agent = consuming_agent.map(str::to_string);
        self.with_write(move |conn| {
            let recall_id = recall_id.as_str();
            let cited_memory_ids = cited_memory_ids.as_slice();
            let consumed_by = consumed_by.as_str();
            let consuming_agent = consuming_agent.as_deref();
            let refs: Vec<&str> = cited_memory_ids.iter().map(String::as_str).collect();
            crate::observations::mark_consumed_guarded(
                conn,
                recall_id,
                &refs,
                consumed_by,
                consuming_agent,
            )
            .map_err(box_err)
        })
        .await
    }

    pub(super) async fn recall_observation_gc_impl(&self, ttl_days: i64) -> StoreResult<usize> {
        self.with_write(move |conn| {
            let cutoff =
                (chrono::Utc::now() - chrono::Duration::days(ttl_days.max(1))).to_rfc3339();
            crate::observations::gc::prune_before(conn, &cutoff).map_err(box_err)
        })
        .await
    }

    pub(super) async fn swarm_rewind_impl(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        dry_run: bool,
    ) -> StoreResult<crate::storage::SwarmRewindReport> {
        // Boids item 3 (#3266) — delegates to the existing funnel, which gates
        // record-stop itself on a real run.
        if !dry_run {
            self.gate_record_stop()?;
        }
        let ctx = ctx.clone();
        let root_id = root_id.to_string();
        let target_kind = target_kind.to_string();
        let freeze_routine_ids = freeze_routine_ids.to_vec();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let root_id = root_id.as_str();
            let target_kind = target_kind.as_str();
            let freeze_routine_ids = freeze_routine_ids.as_slice();
            crate::storage::swarm_rewind(
                conn,
                root_id,
                max_depth,
                &ctx.agent_id,
                target_kind,
                freeze_routine_ids,
                dry_run,
            )
            .map_err(box_err)
        })
        .await
    }

    pub(super) async fn swarm_rewind_with_auto_freeze_impl(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        auto_freeze_routines: bool,
        dry_run: bool,
    ) -> StoreResult<crate::storage::SwarmRewindReport> {
        if !dry_run {
            self.gate_record_stop()?;
        }
        let ctx = ctx.clone();
        let root_id = root_id.to_string();
        let target_kind = target_kind.to_string();
        let freeze_routine_ids = freeze_routine_ids.to_vec();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let root_id = root_id.as_str();
            let target_kind = target_kind.as_str();
            let freeze_routine_ids = freeze_routine_ids.as_slice();
            crate::storage::swarm_rewind_with_auto_freeze(
                conn,
                root_id,
                max_depth,
                &ctx.agent_id,
                target_kind,
                freeze_routine_ids,
                auto_freeze_routines,
                dry_run,
            )
            .map_err(box_err)
        })
        .await
    }

    pub(super) async fn corroborate_memory_impl(
        &self,
        _ctx: &CallerContext,
        input: &crate::corroboration::CorroborateInput,
        policy: crate::corroboration::ResolvedCorroborationConfig,
    ) -> Result<crate::corroboration::CorroborationOutcome, crate::corroboration::CorroborationError>
    {
        let input = input.clone();
        self.with_write(move |conn| {
            Ok(crate::corroboration::corroborate_sqlite(
                conn, &input, policy,
            ))
        })
        .await
        .map_err(|e| crate::corroboration::CorroborationError::Storage(e.to_string()))?
    }

    pub(super) async fn inbound_taint_op_impl(
        &self,
        op: crate::store::InboundTaintOp<'_>,
    ) -> StoreResult<Option<String>> {
        use crate::models::federation_store_dto::InboundTaintOp;
        use crate::storage::sqlite_federation_helpers::inbound_taint_op_sqlite;

        match op {
            InboundTaintOp::FindContaminatedAncestor {
                memory_id,
                extra_parents,
            } => {
                let memory_id = memory_id.to_string();
                let extra_parents = extra_parents.to_vec();
                self.with_read(move |conn| {
                    let op = InboundTaintOp::FindContaminatedAncestor {
                        memory_id: &memory_id,
                        extra_parents: &extra_parents,
                    };
                    inbound_taint_op_sqlite(conn, op).map_err(box_err)
                })
                .await
            }
            InboundTaintOp::StampContaminated {
                memory_id,
                contaminated_from,
            } => {
                self.gate_record_stop()?;
                let memory_id = memory_id.to_string();
                let contaminated_from = contaminated_from.to_string();
                self.with_write(move |conn| {
                    let op = InboundTaintOp::StampContaminated {
                        memory_id: &memory_id,
                        contaminated_from: &contaminated_from,
                    };
                    inbound_taint_op_sqlite(conn, op).map_err(box_err)
                })
                .await
            }
            InboundTaintOp::PropagateLink {
                source_id,
                target_id,
                relation,
            } => {
                self.gate_record_stop()?;
                let source_id = source_id.to_string();
                let target_id = target_id.to_string();
                let relation = relation.to_string();
                self.with_write(move |conn| {
                    let op = InboundTaintOp::PropagateLink {
                        source_id: &source_id,
                        target_id: &target_id,
                        relation: &relation,
                    };
                    inbound_taint_op_sqlite(conn, op).map_err(box_err)
                })
                .await
            }
        }
    }

    pub(super) async fn stamp_contaminated_descendants_impl(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
    ) -> StoreResult<crate::storage::ContaminationStampReport> {
        let ctx = ctx.clone();
        let root_id = root_id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let root_id = root_id.as_str();
            let authority = if ctx.bypass_visibility
                || ctx.effective_principal() == crate::identity::sentinels::DAEMON_PRINCIPAL
            {
                crate::storage::StampAuthority::Admin
            } else {
                crate::storage::StampAuthority::Caller(ctx.effective_principal())
            };
            crate::storage::stamp_contaminated_descendants_as(conn, root_id, max_depth, authority)
                .map_err(box_err)
        })
        .await
    }

    pub(super) async fn swarm_rewind_with_options_impl(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        dry_run: bool,
        options: &crate::storage::SwarmRewindOptions,
    ) -> StoreResult<crate::storage::SwarmRewindReport> {
        if !dry_run {
            self.gate_record_stop()?;
        }
        let ctx = ctx.clone();
        let root_id = root_id.to_string();
        let target_kind = target_kind.to_string();
        let freeze_routine_ids = freeze_routine_ids.to_vec();
        let options = options.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let root_id = root_id.as_str();
            let target_kind = target_kind.as_str();
            let freeze_routine_ids = freeze_routine_ids.as_slice();
            let options = &options;
            crate::storage::swarm_rewind_with_options(
                conn,
                root_id,
                max_depth,
                &ctx.agent_id,
                target_kind,
                freeze_routine_ids,
                dry_run,
                options,
            )
            .map_err(box_err)
        })
        .await
    }
}
