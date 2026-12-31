// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite execution branch for HTTP recall (WAL read-pool + HNSW outside the
//! DB lock + writer-pool observation-ledger append).

use serde_json::json;

use super::common::{
    RecallExecParams, maybe_apply_rerank_on_blocking_pool, merge_semantic_withheld_meta,
};
use crate::db;
use crate::handlers::{AppState, db_op, read_pool, transport};
use crate::models::field_names;

/// Execute HTTP recall against the SQLite backend. The caller
/// (`recall_response`) already embedded the query through the bounded
/// `#2577` funnel.
#[allow(clippy::too_many_lines)]
pub(super) async fn execute_sqlite_recall(
    app: &AppState,
    params: RecallExecParams<'_>,
) -> axum::response::Response {
    let req = params.req;
    let context = req.context.as_str();
    let namespace = req.namespace.as_deref();
    let limit = params.limit;
    let tags = req.tags.as_deref();
    let since = req.since.as_deref();
    let until = req.until.as_deref();
    let valid_at = req.valid_at.as_deref();
    let as_agent = params.scope_agent;
    let budget_tokens = req.resolved_budget_tokens();
    let has_citations = req.has_citations.unwrap_or(false);
    let source_uri_prefix = req.source_uri_prefix.as_deref();
    let session_id = req.session_id.as_deref();
    let min_score = req.min_score;
    let retracted_only = req.retracted_only.unwrap_or(false);
    let confidence_tier_filter = params.confidence_tier_filter;
    let caller_principal = params.caller_principal;
    let ledger_reader = params.ledger_reader;
    let kinds_filter = params.kinds_filter;
    let provenance_shape = params.provenance_shape;
    let format = params.format;
    let query_emb = params.query_emb;
    let session_tracker = params.session_tracker;
    let recall_started = params.recall_started;

    // FX-4 / PERF-2 (2026-05-26) — release the DB mutex across the
    // HNSW search + post-recall decoration. Pre-fix the handler held
    // `db.lock().await` across:
    //   1. the HNSW `idx.search()` (CPU-bound vector walk)
    //   2. `db::recall_hybrid` itself (FTS5 + get_many + touch)
    //   3. the per-row `decorate_memory` loop (N extra round-trips
    //      for `latest_link_attest_level` under verbose provenance)
    // serialising every concurrent recall behind one another at the
    // single-connection mutex. Lock-release boundary (this commit):
    //
    //   a) Take VI lock briefly → run `idx.search()` → drop VI lock.
    //      HNSW search runs OUTSIDE the DB lock so concurrent recalls
    //      overlap their CPU-bound ANN walks.
    //   b) Acquire DB lock briefly → call recall (FTS5 + the batched
    //      `get_many` round-trip for the HNSW hits + touch ops) →
    //      drop DB lock.
    //   c) Post-filters (form4 / kinds / session-recency) run on
    //      owned `Memory` rows OUTSIDE the lock — they're pure CPU.
    //   d) Re-acquire DB lock briefly for `decorate_memory_many`
    //      (one IN(...) SQL emit covers the verbose-provenance
    //      attestation lookup for the full batch) → drop DB lock.
    //
    // Net effect: the DB-mutex hold window covers only the FTS5
    // query and the batched get_many fetch + touch (and a brief
    // re-acquire for verbose decoration), not the HNSW search and
    // not N per-row attestation queries. Regression pin lives at
    // `tests/recall_no_lock_across_hnsw.rs`.

    // v0.9 #1005 (§5.2) — opt-in namespace allowlist for the ANN
    // phase. When AI_MEMORY_VECTOR_NAMESPACE_ALLOWLIST is truthy AND
    // this recall is namespace-filtered, fetch the in-scope embedded
    // id set on the read pool (one indexed SELECT, outside both the
    // vector-index and writer locks) so the search below can walk the
    // nearest-first iterator lazily to k IN-NAMESPACE hits instead of
    // letting the global cutoff starve a small namespace. Flag unset
    // (the default) or no namespace filter: `None` — the search is
    // byte-identical legacy. A fetch error degrades to the legacy
    // unfiltered search (WARN), never blocks the recall.
    let ns_allowlist: Option<Vec<String>> = match namespace {
        Some(ns)
            if !retracted_only
                && query_emb.is_some()
                && crate::hnsw::vector_ns_allowlist_enabled() =>
        {
            let ns_owned = ns.to_string();
            match transport::flatten_db_op(
                read_pool::db_read_op(app.db.clone(), move |conn| {
                    db::vector_recall_allowlist_ids(conn, &ns_owned)
                })
                .await,
            ) {
                Ok(ids) => Some(ids),
                Err(e) => {
                    tracing::warn!(
                        "recall: §5.2 allowlist fetch failed; falling back to legacy \
                         unfiltered ANN search: {e}"
                    );
                    None
                }
            }
        }
        _ => None,
    };

    // Stage (a) — HNSW search OUTSIDE the DB lock using a parallel-read
    // `RwLock` guard (`#10830` `PERF-P1-4`) on the blocking pool so concurrent
    // recalls overlap their CPU-bound ANN walks without blocking Tokio workers.
    let precomputed_hits: Option<Vec<crate::hnsw::VectorHit>> = if retracted_only {
        None
    } else if let Some(ref qe) = query_emb {
        let vi_guard = std::sync::Arc::clone(&app.vector_index).read_owned().await;
        let qe_owned = qe.clone();
        let ann_limit = (limit * 5).max(50);
        let hits = match tokio::task::spawn_blocking(move || {
            vi_guard.as_ref().map_or_else(Vec::new, |idx| {
                idx.search(&qe_owned, ann_limit, ns_allowlist.as_deref())
            })
        })
        .await
        {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(
                    "recall (sqlite): HNSW search worker failed (falling back to linear scan): {e}"
                );
                Vec::new()
            }
        };
        Some(hits)
    } else {
        None
    };

    // #1710 — populate the recall_observations ledger on the sqlite
    // HTTP recall branch too (the postgres branch records in the
    // handler after skip_access_ledger, #1705/#3180; the MCP path
    // does via the free-fn). Closes the §2.5 audit-parity gap: a
    // sqlite-backed daemon answering recall over HTTP never logged
    // the recall. The recall_id is echoed in the response so a
    // caller can cite it on a later memory_store / link.
    //
    // DEADLOCK GUARD: routing this through `app.store.record_recall_observation`
    // would re-acquire `self.state.lock()` WHILE the recall DB lock below
    // is held → deadlock. We instead call the FREE-FN
    // `crate::observations::record_recall_with_identity(&lock.0, ...)`
    // directly on the ALREADY-HELD connection (mirroring the MCP path),
    // so no second lock is ever taken. Recorded INSIDE the lock block,
    // before the guard drops at the end of the block.
    let recall_id = uuid::Uuid::new_v4().to_string();
    // #1580 / v1.0.0 (#1953) — recall is split across the WAL read-pool
    // and the writer, and is now UNCONDITIONALLY pure:
    //
    //   PHASE 1 (read-pool, `db_read_op`): the FTS5 query + `get_many`
    //   for the pre-computed HNSW hits + scoring run on a read-only pool
    //   connection so concurrent recalls overlap instead of serializing
    //   on the single writer mutex. The internal touch inside
    //   `recall_hybrid_precomputed_hnsw` / `recall` is unreachable on
    //   this path (the sync-touch opt-back-in was removed) AND would
    //   no-op on a read-only connection (`PRAGMA query_only = ON`)
    //   regardless — the read phase performs ZERO writes (the
    //   `short_extend`/`mid_extend` arguments are inert here). The
    //   returned `Memory` rows carry pre-touch `access_count`.
    //
    //   PHASE 2 (writer, `db_op`): ONLY the #1710 recall_observations
    //   ledger append runs — the append-only audit ledger is the single
    //   sanctioned recall-time write, and the periodic FOLD job
    //   (`db::fold_recall_accesses`) later applies the access ladders
    //   (access bump / TTL floor-extend / promotion / priority) from the
    //   unfolded rows. The write is best-effort: a failure logs at warn
    //   and never reshapes the response.
    let ctx_owned = context.to_string();
    let ns_owned = namespace.map(str::to_string);
    let tags_owned = tags.map(str::to_string);
    let since_owned = since.map(str::to_string);
    let until_owned = until.map(str::to_string);
    let valid_at_owned = valid_at.map(str::to_string);
    let source_uri_owned = source_uri_prefix.map(str::to_string);
    let agent_owned = as_agent.or(caller_principal).map(str::to_string);
    let caller_owned = caller_principal.map(str::to_string);
    let scoring = app.scoring.clone();
    let qe_owned = query_emb.clone();
    let hits_owned = precomputed_hits.clone();
    // v1.0.0 #2167 §3 — the active embedder fingerprint, owned so it
    // moves into the read-pool closure; gates the sqlite recall so a
    // foreign / unverified vector is never scored.
    let active_space_owned: Option<String> = qe_owned.as_ref().and_then(|_| {
        app.embedder
            .as_ref()
            .as_ref()
            .map(|e| e.space_fingerprint())
    });
    // #3164 — a dispatch failure (a panicking read closure, or a shutting-down
    // runtime) surfaces as an `Err` recall result on the SAME path the
    // substrate's own errors take, so the handler renders one 500 rather than
    // re-panicking the connection task.
    let (result, mode) = match read_pool::db_read_op(app.db.clone(), move |conn| {
        if retracted_only {
            let r = db::recall_retracted_or_superseded(
                conn,
                &ctx_owned,
                ns_owned.as_deref(),
                limit.min(50),
                tags_owned.as_deref(),
                since_owned.as_deref(),
                until_owned.as_deref(),
                agent_owned.as_deref(),
                caller_owned.as_deref(),
            )
            .map(|rows| {
                (
                    rows,
                    db::BudgetOutcome {
                        tokens_used: 0,
                        tokens_remaining: None,
                        memories_dropped: 0,
                        budget_overflow: false,
                    },
                    crate::models::RecallTelemetry::default(),
                )
            });
            (r, crate::models::RECALL_MODE_RETRACTED_ONLY)
        } else if let Some(qe) = qe_owned.as_deref() {
            // SAFETY: `precomputed_hits` is Some when `query_emb` is
            // Some, by construction of the if-let above. The empty
            // slice case (no HNSW index) still threads through the
            // precomputed-hits path; `semantic_phase` short-circuits
            // on `hits.is_empty()` and the linear-scan fallback runs.
            let hits = hits_owned
                .as_deref()
                .expect("precomputed_hits set when query_emb is Some");
            // F-L8a — telemetry-bearing variant so the recall response can
            // surface the space/unverified/dim rows withheld from semantic
            // scoring (the base `recall_hybrid_precomputed_hnsw` wrapper
            // drops the telemetry). MEASURED sqlite funnel.
            let r = db::recall_hybrid_with_telemetry_precomputed_hnsw(
                conn,
                &ctx_owned,
                qe,
                ns_owned.as_deref(),
                limit,
                tags_owned.as_deref(),
                since_owned.as_deref(),
                until_owned.as_deref(),
                hits,
                // #1580 — extends inert on the read-only pool conn; the
                // internal touch no-ops and phase 2 does the real touch.
                0,
                0,
                // #928 SECURITY-medium — visibility-filter principal.
                agent_owned.as_deref(),
                budget_tokens,
                scoring.as_ref(),
                false,
                // v0.7.0 Cluster-A PERF-3 — source_uri prefix pushed to SQL.
                source_uri_owned.as_deref(),
                // v0.8.0 #1720 A3 — owner-keyed visibility caller.
                caller_owned.as_deref(),
                // v1.0.0 #2167 §3 — active embedder fingerprint gate.
                active_space_owned.as_deref(),
                // v1.0.0 #1834 — claim-bitemporal AS-OF instant.
                valid_at_owned.as_deref(),
            );
            (r, crate::models::RECALL_MODE_HYBRID)
        } else {
            // Keyword-only: no semantic scoring ran, so nothing was
            // withheld from it — a zeroed telemetry is the truthful
            // MEASURED value (F-L8a). Append it so both branches share the
            // (rows, outcome, telemetry) shape.
            let r = db::recall(
                conn,
                &ctx_owned,
                ns_owned.as_deref(),
                limit,
                tags_owned.as_deref(),
                since_owned.as_deref(),
                until_owned.as_deref(),
                0,
                0,
                agent_owned.as_deref(),
                budget_tokens,
                false,
                source_uri_owned.as_deref(),
                caller_owned.as_deref(),
                valid_at_owned.as_deref(),
            )
            .map(|(rows, outcome)| (rows, outcome, crate::models::RecallTelemetry::default()));
            (r, crate::models::RECALL_MODE_KEYWORD)
        }
    })
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            return crate::handlers::errors::handler_error_500(&e);
        }
    };

    // #3348 — apply the HTTP ambient-substrate rule before phase 2 records
    // recall observations. A withheld row must neither reach the response nor
    // leave a caller-visible access-ledger trace. Owner/inbox confinement stays
    // delegated to the same canonical predicate.
    let result = result.map(|(rows, outcome, telemetry)| {
        let rows: Vec<_> = rows
            .into_iter()
            .filter(|(m, _)| {
                crate::visibility::is_readable_on_query_with_scope(
                    m,
                    caller_principal,
                    namespace,
                    as_agent,
                )
            })
            .collect();
        (rows, outcome, telemetry)
    });

    match result {
        Ok((r, outcome, telemetry)) => {
            let fetched_visible = r.len();
            let budget_dropped = outcome.memories_dropped;
            let total_candidates = fetched_visible.saturating_add(budget_dropped);
            // v0.7.0 Form 4 (issue #757) — fact-provenance post-filter.
            // Stage (c) — these post-filters run on OWNED Memory rows;
            // no DB connection needed. The lock is already dropped.
            let r = crate::models::recall_filters::apply_form4_recall_filters(
                r,
                has_citations,
                source_uri_prefix,
            );
            // #1691 — cross-encoder rerank on the hybrid path (sqlite),
            // mirroring the MCP recall pipeline (crate::mcp::tools::recall).
            // See [`maybe_apply_rerank_on_blocking_pool`]; closes the prior n23
            // "HTTP does NOT run the reranker" gap.
            // #4089 (rust-1.98 CONCURRENCY-22) — the rerank is
            // CPU-bound, so it runs on the blocking pool.
            let (r, mode) = maybe_apply_rerank_on_blocking_pool(
                crate::reranker::runtime_reranker(&app.runtime).cloned(),
                mode,
                context.to_string(),
                r,
            )
            .await;
            // v0.7.x Form 6 — apply post-fetch kinds filter on the
            // sqlite branch. Cheap because recall already capped
            // r.len() at limit.min(50).
            let r: Vec<_> = match kinds_filter {
                None => r,
                Some(allowed) => r
                    .into_iter()
                    .filter(|(m, _)| allowed.contains(&m.memory_kind))
                    .collect(),
            };
            // #10646 G-03a — apply honest derived `confidence_tier` filter
            // on the sqlite HTTP recall path (parity with MCP recall).
            let r: Vec<_> = match confidence_tier_filter {
                None => r,
                Some(target) => r
                    .into_iter()
                    .filter(|(m, _)| m.confidence_tier() == target)
                    .collect(),
            };
            // v0.7.0 (#518) + v1.0.1 (#10741) — boost, apply min_score, and
            // record only surviving rows into the session ring.
            let r = crate::reranker::apply_session_recency_boost_with_min_score(
                r,
                session_id,
                session_tracker,
                min_score,
            );
            let post_filter_dropped = fetched_visible.saturating_sub(r.len());
            // PHASE 2 (writer) — record ONLY the post-filter surviving set
            // into `recall_observations` and `swarm_guard` (parity with
            // Postgres HTTP, MCP, and CLI so filtered-out rows never inflate
            // access ladders or trip swarm circuit breakers).
            // `#10830` (`PERF-P1-4`): when the bounded async batcher queue is
            // wired (live daemon), enqueue `recall_observations` non-blockingly
            // and only touch SQLite if `swarm_guard` trips. Bare test scaffolds
            // with `recall_obs_queue: None` fall back to synchronous `db_op`.
            if !retracted_only {
                let sg = crate::swarm_guard::global_guard();
                let ns_fallback = namespace.unwrap_or("default");
                let batch_items: Vec<(&str, &str, Option<&str>, u64)> = r
                    .iter()
                    .map(|(m, _)| (ns_fallback, m.id.as_str(), ledger_reader, 1))
                    .collect();
                let trips = sg.record_recall_batch(&batch_items);
                if let Some(ref queue) = app.recall_obs_queue {
                    #[allow(clippy::cast_possible_wrap)]
                    let candidates: Vec<(String, String, i64, f64)> = r
                        .iter()
                        .enumerate()
                        .map(|(i, (m, s))| (m.id.clone(), mode.to_string(), (i + 1) as i64, *s))
                        .collect();
                    let _ = queue.try_enqueue(crate::recall_obs_batcher::RecallObsRecord {
                        recall_id: recall_id.clone(),
                        candidates,
                        agent_id: ledger_reader.map(str::to_string),
                        namespace: namespace.map(str::to_string),
                    });
                    if !trips.is_empty()
                        && let Err(e) = db_op(app.db.clone(), move |guard| {
                            for snap in &trips {
                                crate::storage::swarm_guard_stop::emit_trip_audit_sqlite(
                                    &guard.0, snap,
                                );
                            }
                        })
                        .await
                    {
                        tracing::warn!(
                            target: crate::handlers::transport::DB_OP_TRACE_TARGET,
                            error = %e,
                            "recall (sqlite-http): swarm_guard trip audit could not be dispatched"
                        );
                    }
                } else {
                    #[allow(clippy::cast_possible_wrap)]
                    let recorded: Vec<(String, i64, f64)> = r
                        .iter()
                        .enumerate()
                        .map(|(i, (m, s))| (m.id.clone(), (i + 1) as i64, *s))
                        .collect();
                    let recall_id_w = recall_id.clone();
                    let agent_for_ledger = ledger_reader.map(str::to_string);
                    let ns_for_ledger = namespace.map(str::to_string);
                    if let Err(e) = db_op(app.db.clone(), move |guard| {
                        if crate::observations::table_exists(&guard.0) {
                            let candidates: Vec<crate::observations::Candidate<'_>> = recorded
                                .iter()
                                .map(|(id, rank, score)| crate::observations::Candidate {
                                    memory_id: id.as_str(),
                                    retriever: mode,
                                    rank: *rank,
                                    score: *score,
                                })
                                .collect();
                            if let Err(e) = crate::observations::record_recall_with_identity(
                                &guard.0,
                                &recall_id_w,
                                &candidates,
                                agent_for_ledger.as_deref(),
                                ns_for_ledger.as_deref(),
                            ) {
                                tracing::warn!(
                                    "recall (sqlite-http): record_recall failed (non-fatal): {e}"
                                );
                            }
                            for snap in &trips {
                                crate::storage::swarm_guard_stop::emit_trip_audit_sqlite(
                                    &guard.0, snap,
                                );
                            }
                        }
                    })
                    .await
                    {
                        tracing::warn!(
                            target: crate::handlers::transport::DB_OP_TRACE_TARGET,
                            error = %e,
                            "recall (sqlite-http): observation-ledger write could not be dispatched"
                        );
                    }
                }
            }
            // Stage (d) — verbose-provenance decoration. The
            // per-row `latest_link_attest_level` lookup used to fire
            // N round-trips under the DB lock; FX-4 / PERF-2 routes
            // through `decorate_memory_many` which issues ONE
            // IN(...) SQL emit for the whole batch under a briefly
            // re-acquired lock. The verbose-OFF path stays pure-CPU
            // and runs without the lock.
            //
            // #869 — `Value::Null` masking discipline kept: the
            // serialise step inside `decorate_memory_many` mirrors
            // the per-row `serde_json::to_value(mem).unwrap_or_default()`
            // shape, so a Memory-serialise failure surfaces as the
            // `Value::Null` row that the postgres branch also
            // produces; the sqlite parity here matches the upstream
            // contract (#869) and the pre-#1155 verbose shape.
            //
            // v0.7.x #1155 — Accept-Provenance: verbose shape
            // remains the gate (confidence_tier, freshness_state,
            // latest_link_attest_level). Default HTTP shape stays
            // bare for v0.6.x backwards compat per the existing
            // contract on this surface.
            let caller_ann = caller_principal.map(str::to_string);
            let ns_ann = namespace.map(str::to_string);
            let agent_ann = as_agent.map(str::to_string);
            let (mut scored, annotations): (
                Vec<serde_json::Value>,
                std::collections::HashMap<String, crate::models::RecallAnnotations>,
            ) = if provenance_shape.is_verbose() {
                // Run BOTH batched attestation lookup AND #10839 batched
                // correction/contradiction lookup in ONE WAL read-pool op.
                let r_for_decorate = r;
                match read_pool::db_read_op(app.db.clone(), move |conn| {
                    let out = crate::mcp::decorate_memory_many(&r_for_decorate, true, conn);
                    let id_refs: Vec<&str> =
                        r_for_decorate.iter().map(|(m, _)| m.id.as_str()).collect();
                    let anns = db::batch_recall_correction_annotations(
                        conn,
                        &id_refs,
                        caller_ann.as_deref(),
                        ns_ann.as_deref(),
                        agent_ann.as_deref(),
                    )
                    .unwrap_or_default();
                    (out, anns)
                })
                .await
                {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::error!(
                            target: crate::handlers::transport::DB_OP_TRACE_TARGET,
                            error = %e,
                            "recall (sqlite): decorate_memory_many dispatch failed"
                        );
                        return crate::handlers::errors::handler_error_500(&e);
                    }
                }
            } else {
                let ids_owned: Vec<String> = r.iter().map(|(m, _)| m.id.clone()).collect();
                let live_refs = if r.iter().any(|(m, _)| !m.falsifiers.is_empty()) {
                    let all_falsifiers: Vec<crate::models::Falsifier> = r
                        .iter()
                        .flat_map(|(m, _)| m.falsifiers.iter().cloned())
                        .collect();
                    tokio::task::spawn_blocking(move || {
                        crate::models::resolve_live_source_refs_batch(all_falsifiers.iter())
                    })
                    .await
                    .unwrap_or_default()
                } else {
                    std::collections::BTreeMap::new()
                };
                let out: Vec<serde_json::Value> = r
                    .iter()
                    .filter_map(|(m, s)| match serde_json::to_value(m) {
                        Ok(mut v) => {
                            if let Some(obj) = v.as_object_mut() {
                                obj.insert(
                                    "score".to_string(),
                                    json!(
                                        (*s * crate::SCORE_DISPLAY_ROUND_FACTOR).round()
                                            / crate::SCORE_DISPLAY_ROUND_FACTOR
                                    ),
                                );
                                if !m.falsifiers.is_empty() {
                                    crate::models::attach_falsifier_signals(
                                        obj,
                                        &m.falsifiers,
                                        &live_refs,
                                    );
                                }
                            }
                            Some(v)
                        }
                        Err(e) => {
                            tracing::error!(
                                memory_id = %m.id,
                                "recall (sqlite): serialise Memory failed, skipping row: {e}"
                            );
                            None
                        }
                    })
                    .collect();
                let anns = if ids_owned.is_empty() {
                    std::collections::HashMap::new()
                } else {
                    match read_pool::db_read_op(app.db.clone(), move |conn| {
                        let id_refs: Vec<&str> = ids_owned.iter().map(String::as_str).collect();
                        db::batch_recall_correction_annotations(
                            conn,
                            &id_refs,
                            caller_ann.as_deref(),
                            ns_ann.as_deref(),
                            agent_ann.as_deref(),
                        )
                        .unwrap_or_default()
                    })
                    .await
                    {
                        Ok(map) => map,
                        Err(e) => {
                            tracing::warn!(
                                "recall (sqlite): batch_recall_correction_annotations failed (non-fatal): {e}"
                            );
                            std::collections::HashMap::new()
                        }
                    }
                };
                (out, anns)
            };
            let (contradictions_attached, superseded_annotated) =
                crate::models::attach_correction_annotations(&mut scored, &annotations);
            let coverage =
                crate::models::RecallCoverage::build(crate::models::RecallCoverageInputs {
                    total_candidates,
                    returned: scored.len(),
                    effective_limit: limit.min(50),
                    fetched_pre_filter: fetched_visible,
                    budget_dropped,
                    post_filter_dropped,
                    budget_tokens,
                    contradictions_attached,
                    superseded_annotated,
                    hit_candidate_cap: false,
                    hit_time_budget: false,
                });
            let mut resp = json!({
                "memories": scored,
                "count": scored.len(),
                // #1710 — echo the recall_id for postgres-parity (line
                // ~553) so a caller can cite it on a later store / link.
                "recall_id": recall_id,
                (field_names::TOKENS_USED): outcome.tokens_used,
                "mode": mode,
                (field_names::RECALL_COVERAGE): coverage,
            });
            if let Some(b) = budget_tokens {
                resp[field_names::BUDGET_TOKENS] = json!(b);
                // Phase P6 (R1) meta block — same shape as the MCP path.
                resp["meta"] = json!({
                    (field_names::BUDGET_TOKENS_USED): outcome.tokens_used,
                    (field_names::BUDGET_TOKENS_REMAINING): outcome.tokens_remaining.unwrap_or(0),
                    (field_names::MEMORIES_DROPPED): outcome.memories_dropped,
                    (field_names::BUDGET_OVERFLOW): outcome.budget_overflow,
                });
            }
            // F-L8a — always surface the MEASURED semantic-withheld block
            // (folded into `meta`, alongside any budget sub-block above) so
            // a JSON-only NHI hitting the sqlite HTTP recall sees in-band
            // when `mode:"hybrid"` scored fewer rows than the corpus holds.
            merge_semantic_withheld_meta(
                &mut resp,
                &crate::models::SemanticWithheld::measured(&telemetry),
            );
            // #1839 G31 — observe recall latency (sqlite path), labeled by the
            // final post-rerank `mode`.
            crate::metrics::record_recall(mode, recall_started.elapsed().as_secs_f64());
            // #1579 B4 — serialize per the negotiated format.
            crate::handlers::wire_format::memories_response(format, resp, caller_principal)
        }
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}
