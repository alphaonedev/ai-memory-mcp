// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `SqliteStore` recall notify domain implementation.

use std::sync::Arc;

use crate::db;
use crate::models::{ConfidenceSource, Memory, Tier, field_names};
use crate::quotas;
use crate::store::{
    BoxBackendError, CallerContext, Filter, MemoryStoreArchivePortability, StoreError, StoreResult,
};

use super::SqliteStore;
use super::errors::box_err;

impl SqliteStore {
    #[allow(clippy::too_many_arguments)]
    async fn notify_inner(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
        system_metadata: Option<&serde_json::Map<String, serde_json::Value>>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<crate::store::NotifyOutcome> {
        // #4338 — refuse an invalid recipient before any quota charge, write
        // or wake; the shared validator never echoes the value.
        crate::validate::validate_notify_target(target_agent).map_err(|e| {
            StoreError::InvalidInput {
                detail: e.to_string(),
            }
        })?;
        // #8487 — a bad idempotency key is refused before any quota charge or
        // write; the error never echoes the key.
        let key = idempotency_key
            .map(crate::notify_dedup::validate_idempotency_key)
            .transpose()
            .map_err(|e| StoreError::InvalidInput {
                detail: e.to_string(),
            })?;
        // Compose the notify memory using the same shape as
        // `mcp::handle_notify`: a memory in `_inbox/<target_agent>` with
        // `metadata.target_agent_id` set so subsequent inbox pulls find it.
        let now = chrono::Utc::now().to_rfc3339();
        let resolved_tier = tier.cloned().unwrap_or(Tier::Short);
        let priority = priority.unwrap_or(5);
        // #3639 — unique stored title + verbatim subject (see
        // `crate::inbox_stored_title`); inserted refuse-on-conflict below.
        let row_id = uuid::Uuid::new_v4().to_string();
        let stored_title = crate::inbox_stored_title(title, &row_id);
        let mut metadata = serde_json::json!({
            "agent_id": &ctx.agent_id,
            (field_names::TARGET_AGENT_ID): target_agent,
            "notify": true,
            (crate::INBOX_SUBJECT_META_KEY): title,
        });
        // #2122 — caller-supplied covenant clause-1 rationale (the payload
        // is verbatim caller content, so the substrate never stamps its own
        // rationale here; see the trait docs).
        if let Some(wt) = why_trace.filter(|s| !s.trim().is_empty()) {
            metadata[crate::storage::META_KEY_WHY_TRACE] = serde_json::json!(wt);
        }
        // #8443: the payload is the sender's content, not the recipient's
        // (parity with the MCP notify funnel). A note to self is owner content.
        if ctx.agent_id != target_agent {
            crate::role_grounding::stamp_content_principal(
                &mut metadata,
                &crate::role_grounding::ContentPrincipal::from_agent_id_or_unknown(&ctx.agent_id),
            );
        }
        // #8444/#8682 - system-stamped provenance lands at memory formation,
        // never via a post-hoc patch. Applied after the #8443 sender stamp so
        // system stamps always win over any same-named key.
        if let Some(stamp) = system_metadata {
            for (k, v) in stamp {
                metadata[k.as_str()] = v.clone();
            }
        }
        // #10830 (`S3-P1-1`) + `#10881` — enforce `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`
        // / `asi-hard` on unsigned SQLite SAL `notify` (allowing server-verified
        // `X-A2A-Attestation` writes stamped `agent_attested` in `system_metadata`)
        // and ALWAYS stamp `metadata.attest_level` on inbox / A2A rows.
        let a2a_verified_attested = system_metadata.is_some_and(|stamp| {
            stamp
                .get(crate::models::field_names::A2A_ATTESTATION)
                .and_then(|v| v.as_str())
                == Some("attested")
                && stamp
                    .get(crate::models::field_names::ATTEST_LEVEL)
                    .and_then(|v| v.as_str())
                    == Some(crate::identity::verify::AttestLevel::AgentAttested.as_str())
        });
        if a2a_verified_attested {
            // Server-verified A2A cryptographic attestation already stamped `agent_attested`.
        } else if !ctx.bypass_visibility && !crate::identity::session_signer::covers(&ctx.agent_id)
        {
            crate::identity::attest::gate_unsigned_surface_attestation(&mut metadata).map_err(
                |e| StoreError::PermissionDenied {
                    action: "notify".to_string(),
                    target: target_agent.to_string(),
                    reason: e.to_string(),
                },
            )?;
        } else {
            crate::identity::attest::stamp_claimed_if_absent(&mut metadata);
        }
        let mem = Memory {
            id: row_id,
            tier: resolved_tier,
            namespace: crate::inbox_namespace(target_agent),
            title: stored_title,
            content: payload.to_string(),
            tags: vec!["notify".to_string()],
            priority,
            confidence: 1.0,
            source: "notify".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata,
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            cid: None,
            valid_from: None,
            valid_until: None,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        let target_agent = target_agent.to_string();
        let title = title.to_string();
        let payload = payload.to_string();
        let sender_agent_id = ctx.agent_id.clone();
        let path = self.path.clone();
        self.with_write(move |conn| {
            // #3358 — trait-routed SQLite notify must enforce the same sender
            // quota as MCP/HTTP SQLite and PostgreSQL. The recipient owns the
            // inbox namespace, but the authenticated sender pays for the write.
            let payload_bytes =
                quotas::coordination_payload_bytes(&[&mem.title, &mem.content], &[&mem.metadata]);
            if let Some(key) = key.as_deref() {
                // #8487 — keyed delivery: probe, charge, insert and dedup row in
                // one funnel (`storage::notify_dedup::persist_keyed`).
                let digest = crate::notify_dedup::content_digest(
                    &target_agent,
                    &title,
                    &payload,
                    crate::models::normalize_priority(i64::from(priority)),
                    &mem.tier,
                );
                let delivery = crate::storage::notify_dedup::KeyedDelivery {
                    sender: &sender_agent_id,
                    target: &target_agent,
                    key,
                    digest: &digest,
                };
                return match crate::storage::notify_dedup::persist_keyed(
                    conn,
                    &mem,
                    &delivery,
                    payload_bytes,
                ) {
                    Ok(crate::storage::notify_dedup::KeyedOutcome::Inserted(new_id)) => {
                        crate::store::sal_notify_hooks::emit_agent_notified_sqlite(
                            conn,
                            &path,
                            &crate::models::agent_notified::AgentNotified {
                                recipient_agent_id: &target_agent,
                                sender_agent_id: &sender_agent_id,
                                inbox_row_id: &new_id,
                                namespace: &mem.namespace,
                                content: &payload,
                            },
                        );
                        Ok(crate::store::NotifyOutcome {
                            id: new_id,
                            dedup_hit: false,
                        })
                    }
                    Ok(crate::storage::notify_dedup::KeyedOutcome::Hit(id)) => {
                        Ok(crate::store::NotifyOutcome {
                            id,
                            dedup_hit: true,
                        })
                    }
                    Err(crate::storage::notify_dedup::KeyedError::Conflict { original_id }) => {
                        Err(StoreError::Conflict { id: original_id })
                    }
                    Err(crate::storage::notify_dedup::KeyedError::Quota(
                        quotas::QuotaCheckError::Quota(q),
                    )) => Err(StoreError::QuotaExceeded {
                        agent_id: q.agent_id,
                        namespace: q.namespace,
                        limit: q.limit.as_str().to_string(),
                        current: q.current,
                        max: q.max,
                    }),
                    Err(crate::storage::notify_dedup::KeyedError::Quota(
                        quotas::QuotaCheckError::Sql(e),
                    )) => Err(box_err(e)),
                    Err(crate::storage::notify_dedup::KeyedError::Db(e)) => Err(box_err(e)),
                };
            }
            // #4359 — also charges the per-sender aggregate row.
            match crate::storage::quotas_sqlite::check_and_record_notify(
                conn,
                &sender_agent_id,
                &mem.namespace,
                payload_bytes,
            ) {
                Ok(()) => {}
                Err(quotas::QuotaCheckError::Quota(q)) => {
                    return Err(StoreError::QuotaExceeded {
                        agent_id: q.agent_id,
                        namespace: q.namespace,
                        limit: q.limit.as_str().to_string(),
                        current: q.current,
                        max: q.max,
                    });
                }
                Err(quotas::QuotaCheckError::Sql(e)) => return Err(box_err(e)),
            }
            match db::insert_no_overwrite(conn, &mem) {
                Ok(new_id) => {
                    // #3465 — the row is durable: wake the recipient on the
                    // in-process bus AND fan the `agent_notified` event to
                    // opted-in webhook subscribers.
                    crate::store::sal_notify_hooks::emit_agent_notified_sqlite(
                        conn,
                        &path,
                        &crate::models::agent_notified::AgentNotified {
                            recipient_agent_id: &target_agent,
                            sender_agent_id: &sender_agent_id,
                            inbox_row_id: &new_id,
                            namespace: &mem.namespace,
                            content: &payload,
                        },
                    );
                    Ok(crate::store::NotifyOutcome {
                        id: new_id,
                        dedup_hit: false,
                    })
                }
                Err(e) => {
                    if let Err(refund_err) =
                        quotas::refund_notify(conn, &sender_agent_id, &mem.namespace, payload_bytes)
                    {
                        quotas::log_refund_op_failed(&sender_agent_id, &refund_err);
                    }
                    Err(box_err(e))
                }
            }
        })
        .await
    }
}

impl SqliteStore {
    pub(super) async fn recall_hybrid_impl(
        &self,
        ctx: &CallerContext,
        query: &str,
        query_embedding: Option<&[f32]>,
        filter: &Filter,
    ) -> StoreResult<Vec<(Memory, f64)>> {
        let limit = if filter.limit == 0 { 10 } else { filter.limit };
        let namespace = filter.namespace.clone();
        // #10749 — when a shared vector index is wired onto `SqliteStore` and
        // the caller supplied a query embedding, run the ANN walk OFF Tokio
        // worker threads and OUTSIDE any SQLite connection lock (no lock
        // nesting), then pass the precomputed hits into the WAL read phase.
        let precomputed_hits: Option<Vec<crate::hnsw::VectorHit>> =
            if let (Some(qe), Some(vi_arc)) = (query_embedding, self.vector_index.as_ref()) {
                let ann_limit = limit.saturating_mul(5).max(50);
                let allowlist_ids: Option<Vec<String>> = match namespace.as_deref() {
                    Some(ns) if crate::hnsw::vector_ns_allowlist_enabled() => {
                        let ns_owned = ns.to_string();
                        match self
                            .with_read(move |conn| {
                                db::vector_recall_allowlist_ids(conn, &ns_owned).map_err(box_err)
                            })
                            .await
                        {
                            Ok(ids) => Some(ids),
                            Err(e) => {
                                tracing::warn!(
                                    "recall_hybrid (SAL-sqlite): allowlist fetch failed; \
                                     falling back to unfiltered ANN search: {e}"
                                );
                                None
                            }
                        }
                    }
                    _ => None,
                };
                let guard = Arc::clone(vi_arc).read_owned().await;
                let qe_owned = qe.to_vec();
                tokio::task::spawn_blocking(move || {
                    guard
                        .as_ref()
                        .map(|idx| idx.search(&qe_owned, ann_limit, allowlist_ids.as_deref()))
                })
                .await
                .map_err(|e| {
                    StoreError::Backend(BoxBackendError::new(format!(
                        "sqlite recall_hybrid vector_index worker join error: {e}"
                    )))
                })?
            } else {
                None
            };

        let query_owned = query.to_string();
        let qe_owned = query_embedding.map(<[f32]>::to_vec);
        let tags_first = filter.tags_any.first().cloned();
        let since = filter.since.map(|d| d.to_rfc3339());
        let until = filter.until.map(|d| d.to_rfc3339());
        // v1.0.0 #1834 — claim-bitemporal AS-OF from the SAL Filter.
        let valid_at = filter.valid_at.clone();
        let active_embedding_space = filter.active_embedding_space.clone();
        let bypass_visibility = ctx.bypass_visibility;
        let effective_principal = ctx.effective_principal().to_string();
        let as_agent = ctx.as_agent.clone();
        let ns_for_read = namespace.clone();

        // Phase 1 (WAL read pool): pure-read FTS5 + HNSW/semantic + visibility gate.
        let results = self
            .with_read(move |conn| {
                let scoring = crate::config::ResolvedScoring::default();
                // v0.8.0 #1720 A3/A7 — owner-keyed scope=private visibility caller
                // for the SQL `visibility_clause` private arm. On a BYPASS read drop
                // `as_agent` so the `?private_ph IS NULL` sentinel fires.
                let (vis_caller, vis_as_agent) = if bypass_visibility {
                    (None, None)
                } else {
                    (Some(effective_principal.as_str()), as_agent.as_deref())
                };
                let rows = if let Some(qe) = qe_owned.as_deref() {
                    if let Some(hits) = precomputed_hits.as_deref() {
                        db::recall_hybrid_precomputed_hnsw(
                            conn,
                            &query_owned,
                            qe,
                            ns_for_read.as_deref(),
                            limit,
                            tags_first.as_deref(),
                            since.as_deref(),
                            until.as_deref(),
                            hits,
                            crate::SECS_PER_HOUR,
                            crate::SECS_PER_DAY,
                            vis_as_agent,
                            None,
                            &scoring,
                            false,
                            None,
                            vis_caller,
                            active_embedding_space.as_deref(),
                            valid_at.as_deref(),
                        )
                        .map_err(box_err)?
                        .0
                    } else {
                        db::recall_hybrid(
                            conn,
                            &query_owned,
                            qe,
                            ns_for_read.as_deref(),
                            limit,
                            tags_first.as_deref(),
                            since.as_deref(),
                            until.as_deref(),
                            None,
                            crate::SECS_PER_HOUR,
                            crate::SECS_PER_DAY,
                            vis_as_agent,
                            None,
                            &scoring,
                            false,
                            // v0.7.0 Cluster-A PERF-3 — Filter has no source-URI
                            // axis on the SAL surface today; pass `None` so the
                            // SQL push-down is inactive.
                            None,
                            vis_caller,
                            // v1.0.0 #2167 §3 — the active embedder fingerprint from
                            // the recall Filter gates every stored vector.
                            active_embedding_space.as_deref(),
                            // v1.0.0 #1834 — SAL semantic recall filters by valid-time.
                            valid_at.as_deref(),
                        )
                        .map_err(box_err)?
                        .0
                    }
                } else {
                    db::recall(
                        conn,
                        &query_owned,
                        ns_for_read.as_deref(),
                        limit,
                        tags_first.as_deref(),
                        since.as_deref(),
                        until.as_deref(),
                        crate::SECS_PER_HOUR,
                        crate::SECS_PER_DAY,
                        vis_as_agent,
                        None,
                        false,
                        None,
                        vis_caller,
                        // v1.0.0 #1834 — SAL keyword recall filters by valid-time.
                        valid_at.as_deref(),
                    )
                    .map_err(box_err)?
                    .0
                };
                // #910 SAL-level scope=private gate — belt-and-suspenders mirror of
                // the SQL visibility predicate.
                if bypass_visibility {
                    Ok(rows)
                } else {
                    Ok(rows
                        .into_iter()
                        .filter(|(m, _)| {
                            crate::visibility::is_readable_on_query(
                                m,
                                Some(effective_principal.as_str()),
                                Some(m.namespace.as_str()),
                            )
                        })
                        .collect())
                }
            })
            .await?;

        // Phase 2 (writer, best-effort): v0.9.0 P0-1 (#1869) append-only
        // `recall_observations` ledger write. Never fails the recall.
        if !filter.skip_access_ledger {
            let mode = if query_embedding.is_some() {
                "hybrid"
            } else {
                "keyword"
            };
            let ledger_rows: Vec<(String, f64)> =
                results.iter().map(|(m, s)| (m.id.clone(), *s)).collect();
            let principal = ctx.effective_principal().to_string();
            let ns_for_ledger = namespace;
            if let Err(e) = self
                .with_write(move |conn| {
                    if crate::observations::table_exists(conn) {
                        let recall_id = uuid::Uuid::new_v4().to_string();
                        #[allow(clippy::cast_possible_wrap)]
                        let candidates: Vec<
                            crate::observations::Candidate<'_>,
                        > = ledger_rows
                            .iter()
                            .enumerate()
                            .map(|(i, (id, s))| crate::observations::Candidate {
                                memory_id: id.as_str(),
                                retriever: mode,
                                rank: (i + 1) as i64,
                                score: *s,
                            })
                            .collect();
                        if let Err(err) = crate::observations::record_recall_with_identity(
                            conn,
                            &recall_id,
                            &candidates,
                            Some(principal.as_str()),
                            ns_for_ledger.as_deref(),
                        ) {
                            tracing::warn!(
                                "recall (SAL-sqlite): ledger append failed (non-fatal): {err}"
                            );
                        }
                    }
                    Ok(())
                })
                .await
            {
                tracing::warn!("recall (SAL-sqlite): ledger dispatch failed (non-fatal): {e}");
            }
        }
        // #3323 + #1953 recall-purity — recall appends only to the append-only
        // `recall_observations` ledger above, never mutating `token_cost_counters`.
        Ok(results)
    }

    pub(super) async fn touch_after_recall_impl(&self, ids: &[String]) -> StoreResult<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let ids = ids.to_vec();
        self.with_write(move |conn| {
            let ids = ids.as_slice();
            // v0.7.0 #1079 — collapse the per-id `db::touch` loop
            // (BEGIN+3UPDATE+COMMIT per id) into a single
            // `db::touch_many` call. Pre-#1079 a 10-result recall paid
            // 40 SQLite write-lock acquisitions; batched form pays 1
            // outer transaction with 3N cached UPDATE statements.
            let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
            if let Err(e) =
                db::touch_many(conn, &id_refs, crate::SECS_PER_HOUR, crate::SECS_PER_DAY)
            {
                tracing::warn!("touch_many failed for {} memories: {e}", ids.len());
            }
            // v0.7.0 Form 5 / Cluster G — opportunistic freshness-decay
            // update on touch. Gated on `AI_MEMORY_CONFIDENCE_DECAY=1`
            // (default-off; audit-honest contract). When enabled, the
            // recall path stamps `confidence_decayed_at`, overwrites
            // `confidence` with the decayed value, and flips
            // `confidence_source` to `'decayed'` so the forensic bundle
            // reflects the provenance change.
            //
            // v0.7.0 #1079 — wrap the per-id decay-touch loop in a single
            // BEGIN/COMMIT pair so each id pays only the UPDATE cost.
            if crate::confidence::decay::decay_enabled() {
                // #3163 — the RAII guard ends this transaction on EVERY exit,
                // including a panic unwind out of `apply_decay_touch`. Pre-fix an
                // unwind here stranded an open write transaction on the SAL
                // store's own long-lived shared writer connection
                // (`SqliteStore::state`), which is a second non-poisoning
                // `tokio::sync::Mutex` with exactly the `Db` hazard.
                match crate::storage::connection::WriteTxn::begin(conn) {
                    Err(e) => tracing::warn!("decay-touch BEGIN failed: {e}"),
                    Ok(write_txn) => {
                        for id in ids {
                            if let Err(e) = crate::confidence::decay::apply_decay_touch(conn, id) {
                                tracing::warn!(
                                    "confidence decay touch failed for memory {id}: {e}"
                                );
                            }
                        }
                        // A failed COMMIT leaves the guard armed, so the drop that
                        // follows rolls the partial decay-touch back rather than
                        // handing the next SAL caller a mid-transaction connection.
                        if let Err(e) = write_txn.commit() {
                            tracing::warn!("decay-touch COMMIT failed: {e}");
                        }
                    }
                }
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn fold_recall_accesses_impl(&self) -> StoreResult<usize> {
        // Wave-2 B10 — SAL twin of the gated SSOT fold (mid→long promote).
        // v0.9.0 P0-1 (#1869) — delegate to the substrate fold
        // (`db::fold_recall_accesses`) with the same compiled default
        // extend windows the SAL touch verb uses (1h short / 1d mid),
        // which equal the daemon's resolved-TTL defaults.
        self.with_write(move |conn| {
            db::fold_recall_accesses(conn, crate::SECS_PER_HOUR, crate::SECS_PER_DAY)
                .map_err(box_err)
        })
        .await
    }

    pub(super) async fn notify_impl(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
    ) -> StoreResult<String> {
        self.notify_outcome(
            ctx,
            target_agent,
            title,
            payload,
            priority,
            tier,
            why_trace,
            None,
        )
        .await
        .map(|o| o.id)
    }

    pub(super) async fn a2a_task_insert_impl(
        &self,
        task: &crate::storage::a2a_tasks::A2aTaskRow,
    ) -> StoreResult<()> {
        let task = task.clone();
        self.with_write(move |conn| {
            let task = &task;
            crate::storage::a2a_tasks::a2a_task_insert(conn, task).map_err(box_err)
        })
        .await
    }

    pub(super) async fn a2a_task_get_impl(
        &self,
        agent_id: &str,
        id: &str,
    ) -> StoreResult<Option<crate::storage::a2a_tasks::A2aTaskRow>> {
        let agent_id = agent_id.to_string();
        let id = id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            let id = id.as_str();
            crate::storage::a2a_tasks::a2a_task_get(conn, agent_id, id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn a2a_task_list_impl(
        &self,
        agent_id: &str,
        filter: &crate::storage::a2a_tasks::A2aTaskFilter,
    ) -> StoreResult<crate::storage::a2a_tasks::A2aTaskPage> {
        let agent_id = agent_id.to_string();
        let filter = filter.clone();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            let filter = &filter;
            crate::storage::a2a_tasks::a2a_task_list(conn, agent_id, filter).map_err(box_err)
        })
        .await
    }

    pub(super) async fn a2a_task_transition_impl(
        &self,
        agent_id: &str,
        id: &str,
        from_states: &[&str],
        to_state: &str,
        update: &crate::storage::a2a_tasks::A2aTaskUpdate,
    ) -> StoreResult<bool> {
        let agent_id = agent_id.to_string();
        let id = id.to_string();
        let from_states: Vec<String> = from_states.iter().map(|s| (*s).to_string()).collect();
        let to_state = to_state.to_string();
        let update = update.clone();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let id = id.as_str();
            let from_states_refs: Vec<&str> = from_states.iter().map(String::as_str).collect();
            let from_states = from_states_refs.as_slice();
            let to_state = to_state.as_str();
            let update = &update;
            crate::storage::a2a_tasks::a2a_task_transition(
                conn,
                agent_id,
                id,
                from_states,
                to_state,
                update,
            )
            .map_err(box_err)
        })
        .await
    }

    pub(super) async fn a2a_task_export_impl(
        &self,
    ) -> StoreResult<Vec<crate::storage::a2a_tasks::A2aTaskRow>> {
        self.with_read(move |conn| {
            crate::storage::a2a_tasks::a2a_task_export(conn).map_err(box_err)
        })
        .await
    }

    pub(super) async fn a2a_delivery_append_impl(
        &self,
        event: &ai_memory_sal::sal_a2a::NewA2aDeliveryEvent,
    ) -> StoreResult<ai_memory_sal::sal_a2a::A2aDeliveryEvent> {
        let event = event.clone();
        self.with_write(move |conn| {
            crate::storage::a2a_delivery_events::a2a_delivery_append(conn, &event).map_err(box_err)
        })
        .await
    }

    pub(super) async fn a2a_delivery_query_since_impl(
        &self,
        recipient_agent_id: &str,
        since_seq: i64,
        namespace: Option<&str>,
        limit: usize,
    ) -> StoreResult<ai_memory_sal::sal_a2a::A2aDeliveryPage> {
        let recipient_agent_id = recipient_agent_id.to_string();
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            crate::storage::a2a_delivery_events::a2a_delivery_query_since(
                conn,
                recipient_agent_id.as_str(),
                since_seq,
                namespace.as_deref(),
                limit,
            )
            .map_err(box_err)
        })
        .await
    }

    pub(super) async fn a2a_delivery_min_retained_seq_impl(&self) -> StoreResult<i64> {
        self.with_read(move |conn| {
            crate::storage::a2a_delivery_events::a2a_delivery_min_retained_seq(conn)
                .map_err(box_err)
        })
        .await
    }

    pub(super) async fn a2a_delivery_prune_before_impl(
        &self,
        cutoff_seq: i64,
    ) -> StoreResult<usize> {
        self.with_write(move |conn| {
            crate::storage::a2a_delivery_events::a2a_delivery_prune_before(conn, cutoff_seq)
                .map_err(box_err)
        })
        .await
    }

    pub(super) async fn notify_stamped_impl(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
        system_metadata: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> StoreResult<String> {
        self.notify_inner(
            ctx,
            target_agent,
            title,
            payload,
            priority,
            tier,
            why_trace,
            system_metadata,
            None,
        )
        .await
        .map(|o| o.id)
    }

    pub(super) async fn notify_outcome_impl(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<crate::store::NotifyOutcome> {
        self.notify_inner(
            ctx,
            target_agent,
            title,
            payload,
            priority,
            tier,
            why_trace,
            None,
            idempotency_key,
        )
        .await
    }

    // ------------------------------------------------------------------
    // v0.7.0 ARCH-2 FX-C2-batch5 — final 6 trait additions
    // ------------------------------------------------------------------
}
