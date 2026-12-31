// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Postgres SAL execution branch for HTTP recall (`#[cfg(feature = "sal")]`).

use serde_json::json;

use super::common::{
    RecallExecParams, maybe_apply_rerank_on_blocking_pool, merge_semantic_withheld_meta,
};
use crate::handlers::{AppState, store_err_to_response};
use crate::models::field_names;

/// v0.7.0 Wave-3 Continuation 2 (Phase 10) — postgres-backed hybrid recall
/// via the SAL trait. The caller (`recall_response`) already embedded the
/// query through the bounded `#2577` funnel.
#[allow(clippy::too_many_lines)]
pub(super) async fn execute_postgres_recall(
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
    let recall_scope_tier = params.recall_scope_tier;
    let kinds_filter = params.kinds_filter;
    let provenance_shape = params.provenance_shape;
    let format = params.format;
    let query_emb = params.query_emb;
    let session_tracker = params.session_tracker;
    let recall_started = params.recall_started;

    let mode = if retracted_only {
        crate::models::RECALL_MODE_RETRACTED_ONLY
    } else if query_emb.is_some() {
        crate::models::RECALL_MODE_HYBRID
    } else {
        crate::models::RECALL_MODE_KEYWORD
    };

    // #3499: the header-resolved caller is the store/ledger identity.
    // A requested scope position only narrows the admitted rows below.
    let ctx_caller = crate::store::CallerContext::for_agent(
        caller_principal
            .unwrap_or(crate::identity::sentinels::DAEMON_PRINCIPAL)
            .to_string(),
    );
    let mut filter = {
        let mut __f = crate::store::Filter::default();
        __f.namespace = namespace.map(str::to_string);
        __f.limit = limit;
        __f.// v1.0.0 #2167 §3 — stamp the active embedder fingerprint so
        // the SAL recall gate (sqlite comparator / postgres `AND
        // embedding_space = $fp` predicate) never scores a foreign or
        // unverified vector. Only meaningful when we embedded a query.
        active_embedding_space = query_emb.as_ref().and_then(|_| {
            app.embedder
                .as_ref()
                .as_ref()
                .map(|e| e.space_fingerprint())
        });
        __f
    };
    // v0.7.0 (issue #518) — splice `recall_scope.tier` when the
    // caller passed `session_default=true` and omitted an
    // explicit tier filter on the request. The HTTP recall
    // surface today carries no `tier` query parameter, so an
    // explicit-vs-default conflict cannot arise yet — the splice
    // is unconditional when present.
    if let Some(t) = recall_scope_tier
        && let Some(parsed) = crate::models::Tier::from_str(t)
    {
        filter.tier = Some(parsed);
    }
    if let Some(t) = tags {
        filter.tags_any = t
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
    }
    if let Some(s) = since
        && let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s)
    {
        filter.since = Some(dt.into());
    }
    if let Some(u) = until
        && let Ok(dt) = chrono::DateTime::parse_from_rfc3339(u)
    {
        filter.until = Some(dt.into());
    }
    // v1.0.0 #1834 — carry the claim-bitemporal AS-OF onto the SAL Filter
    // (RFC3339 shape validated at the entry handlers). Stored as the raw
    // RFC3339 string; the SAL recall/list SQL binds it directly.
    filter.valid_at = valid_at.map(str::to_string);
    // This handler records the POST-form4 / kinds / rerank set under
    // the `recall_id` echoed in the response (touch ops fire on the
    // FILTERED set — comment at apply_form4 below). Without the skip,
    // `PostgresStore::recall_hybrid` (#3180) also appended the
    // PRE-filter set under a different recall_id, so every HTTP pg
    // recall folded 2× — the #3266 access-fold echo amplifier.
    filter.skip_access_ledger = true;
    let pg_result = if retracted_only {
        app.store
            .recall_retracted_or_superseded(&ctx_caller, context, namespace, limit, as_agent)
            .await
    } else {
        app.store
            .recall_hybrid(&ctx_caller, context, query_emb.as_deref(), &filter)
            .await
    };
    match pg_result {
        Ok(scored_pairs) => {
            // #3348 — SAL adapters enforce tenant visibility, but the HTTP
            // funnel owns the additional ambient-substrate rule because it
            // depends on whether this exact request named a namespace.
            let scored_pairs: Vec<_> = scored_pairs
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
            let fetched_visible = scored_pairs.len();
            // v0.7.0 Form 4 (issue #757) — fact-provenance post-filter
            // applies on the postgres SAL path too. Touch ops fire on
            // the FILTERED set so a memory the caller filtered out by
            // provenance does not leak through to the access_count
            // ladder.
            let scored_pairs = crate::models::recall_filters::apply_form4_recall_filters(
                scored_pairs,
                has_citations,
                source_uri_prefix,
            );
            // #1691 — cross-encoder rerank on the hybrid path
            // (postgres SAL), mirroring the MCP recall pipeline
            // (crate::mcp::tools::recall). See [`maybe_apply_rerank_on_blocking_pool`].
            // #4089 (rust-1.98 CONCURRENCY-22) — the rerank is
            // CPU-bound, so it runs on the blocking pool.
            let (scored_pairs, mode) = maybe_apply_rerank_on_blocking_pool(
                crate::reranker::runtime_reranker(&app.runtime).cloned(),
                mode,
                context.to_string(),
                scored_pairs,
            )
            .await;
            // v0.7.x Form 6 — apply post-fetch kinds filter on the
            // postgres SAL branch. OR-of-kinds within the param.
            let scored_pairs: Vec<_> = match kinds_filter {
                None => scored_pairs,
                Some(allowed) => scored_pairs
                    .into_iter()
                    .filter(|(m, _)| allowed.contains(&m.memory_kind))
                    .collect(),
            };
            // #10646 G-03a — apply honest derived `confidence_tier` filter
            // on the postgres HTTP recall path (parity with MCP recall).
            let scored_pairs: Vec<_> = match confidence_tier_filter {
                None => scored_pairs,
                Some(target) => scored_pairs
                    .into_iter()
                    .filter(|(m, _)| m.confidence_tier() == target)
                    .collect(),
            };
            // v0.7.0 (#518) + v1.0.1 (#10741) — boost, apply min_score,
            // and record only surviving rows into the session ring before
            // attestation lookup, serialization, and observation ledger writes.
            let scored_pairs = crate::reranker::apply_session_recency_boost_with_min_score(
                scored_pairs,
                session_id,
                session_tracker,
                min_score,
            );
            let post_filter_dropped = fetched_visible.saturating_sub(scored_pairs.len());
            // #10839 / P0-5 — apply `budget_tokens` on the PostgreSQL HTTP
            // recall path using the shared token-budget funnel so `budget_dropped`,
            // `tokens_used`, and `meta` match SQLite/MCP parity instead of
            // hardcoding `0`.
            let (scored_pairs, budget_outcome) =
                crate::db::apply_token_budget(scored_pairs, budget_tokens);
            let budget_dropped = budget_outcome.memories_dropped;
            // #869 — `serde_json::to_value(m).unwrap_or_default()`
            // would have surfaced a `Value::Null` row in the recall
            // payload on a Memory-serialise failure, which the
            // client would parse as a real memory with every field
            // null. `filter_map` + log preserves the rest of the
            // batch and lets operators investigate the bad row.
            //
            // v0.7.x #1155 — `Accept-Provenance: verbose` is
            // honoured on the sqlite branch (decorate_memory adds
            // the Gap 7 derived fields). The postgres branch
            // currently ships the bare serde-roundtripped Memory
            // shape regardless of the header — Form 4/5/6 columns
            // (citations, source_uri, source_span, confidence_source,
            // memory_kind) are still present via serde derives, but
            // the latest_link_attest_level derivation requires a
            // rusqlite::Connection which the postgres SAL branch
            // does not hold. Postgres-side verbose decoration is a
            // tracked follow-up; the substrate's structural NSA
            // CSI MCP coverage at v0.7.x stands at 10/10 with
            // sqlite as the canonical default backend.
            // PR-C pg-parity (5-agent vote 4d3ea1c5) — restore the
            // `Accept-Provenance: verbose` `latest_link_attest_level`
            // decoration on the postgres recall path. The sqlite branch
            // adds it via `decorate_memory_many`; the pg branch used to
            // drop it (the sqlite decorator needs a rusqlite::Connection
            // the pg adapter does not hold) and only logged a
            // not-yet-implemented notice. The SAL `latest_link_attest_levels`
            // method closes that backend gap with one batched
            // `memory_links` scan + the shared best-of ranking, so the pg
            // verbose envelope now matches sqlite field-for-field.
            // Best-effort: a lookup error degrades to no decoration
            // (fewer fields, never wrong fields) and never blocks recall.
            let ids_for_batch: Vec<&str> =
                scored_pairs.iter().map(|(m, _)| m.id.as_str()).collect();
            let attest_map: std::collections::HashMap<String, String> =
                if provenance_shape.is_verbose() {
                    match app.store.latest_link_attest_levels(&ids_for_batch).await {
                        Ok(map) => map,
                        Err(e) => {
                            tracing::warn!(
                                "recall (postgres): latest_link_attest_levels failed \
                                 (verbose decoration skipped, non-fatal): {e}"
                            );
                            std::collections::HashMap::new()
                        }
                    }
                } else {
                    std::collections::HashMap::new()
                };
            let correction_annotations = match app
                .store
                .batch_recall_correction_annotations(
                    &ctx_caller,
                    &ids_for_batch,
                    namespace,
                    as_agent,
                )
                .await
            {
                Ok(map) => map,
                Err(e) => {
                    tracing::warn!(
                        "recall (postgres): batch_recall_correction_annotations failed (non-fatal): {e}"
                    );
                    std::collections::HashMap::new()
                }
            };
            let live_refs = if scored_pairs.iter().any(|(m, _)| !m.falsifiers.is_empty()) {
                let all_falsifiers: Vec<crate::models::Falsifier> = scored_pairs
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
            let mut scored: Vec<serde_json::Value> = scored_pairs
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
                            if provenance_shape.is_verbose() {
                                // #10646 G-03a — verbose provenance parity on
                                // Postgres HTTP recall: surface the honest
                                // `confidence_tier` and raw `confidence_value`.
                                obj.insert(
                                    "confidence_tier".to_string(),
                                    json!(m.confidence_tier().as_str()),
                                );
                                obj.insert("confidence_value".to_string(), json!(m.confidence));
                            }
                            // PR-C — verbose provenance parity: attach the
                            // strongest incident-edge attestation, matching
                            // the sqlite `decorate_memory_many` wire field.
                            if let Some(level) = attest_map.get(&m.id) {
                                obj.insert("latest_link_attest_level".to_string(), json!(level));
                            }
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
                            "recall (postgres): serialise Memory failed, skipping row: {e}"
                        );
                        None
                    }
                })
                .collect();
            let (contradictions_attached, superseded_annotated) =
                crate::models::attach_correction_annotations(&mut scored, &correction_annotations);
            let coverage =
                crate::models::RecallCoverage::build(crate::models::RecallCoverageInputs {
                    total_candidates: fetched_visible,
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
            // v1.0.0 (#1953) — recall is now UNCONDITIONALLY pure: the
            // deprecated `AI_MEMORY_RECALL_TOUCH_SYNC` synchronous-touch
            // opt-back-in was removed (deprecated at birth by the #1869
            // pure-recall vote; one-cycle v0.10.0 deprecation WARN
            // shipped per CHANGELOG.md). The access ladders are applied
            // by the periodic FOLD job (`MemoryStore::fold_recall_accesses`)
            // from the unfolded `recall_observations` ledger rows written
            // just below.
            // #1705 — populate the recall_observations ledger via the
            // SAL trait so postgres-backed daemons record recalls (the
            // write side was sqlite/MCP-only pre-#1705, so a postgres
            // daemon never logged a recall). Best-effort: a ledger error
            // never blocks the recall response. The recall_id is echoed
            // so a caller can cite it on a later memory_store / link.
            let recall_id = uuid::Uuid::new_v4().to_string();
            if !retracted_only {
                #[allow(clippy::cast_possible_wrap)]
                let candidates: Vec<(String, String, i64, f64)> = scored_pairs
                    .iter()
                    .enumerate()
                    .map(|(i, (m, s))| (m.id.clone(), mode.to_string(), (i + 1) as i64, *s))
                    .collect();
                if let Some(ref queue) = app.recall_obs_queue {
                    let _ = queue.try_enqueue(crate::recall_obs_batcher::RecallObsRecord {
                        recall_id: recall_id.clone(),
                        candidates,
                        agent_id: ledger_reader.map(str::to_string),
                        namespace: namespace.map(str::to_string),
                    });
                } else if let Err(e) = app
                    .store
                    .record_recall_observation(&recall_id, &candidates, ledger_reader, namespace)
                    .await
                {
                    tracing::warn!(
                        "recall (postgres): record_recall_observation failed (non-fatal): {e}"
                    );
                }
                // #10646 G-01 + #10830 (`PERF-P2-1`) — batched recall-fanout /
                // monoculture / token-burn sensor update under a single lock.
                let sg = crate::swarm_guard::global_guard();
                let batch_items: Vec<(&str, &str, Option<&str>, u64)> = scored_pairs
                    .iter()
                    .map(|(m, _)| {
                        let tok =
                            crate::swarm_guard::estimate_tokens(m.title.len() + m.content.len());
                        (m.namespace.as_str(), m.id.as_str(), caller_principal, tok)
                    })
                    .collect();
                for snap in sg.record_recall_batch(&batch_items) {
                    crate::handlers::create::sqlite_stages::emit_swarm_guard_trip_audit(app, snap)
                        .await;
                }
            }
            let mut resp = json!({
                "memories": scored,
                "count": scored.len(),
                "recall_id": recall_id,
                (field_names::TOKENS_USED): budget_outcome.tokens_used,
                "mode": mode,
                (field_names::RECALL_COVERAGE): coverage,
            });
            if let Some(b) = budget_tokens {
                resp[field_names::BUDGET_TOKENS] = json!(b);
                resp["meta"] = json!({
                    (field_names::BUDGET_TOKENS_USED): budget_outcome.tokens_used,
                    (field_names::BUDGET_TOKENS_REMAINING): budget_outcome.tokens_remaining.unwrap_or(0),
                    (field_names::MEMORIES_DROPPED): budget_outcome.memories_dropped,
                    (field_names::BUDGET_OVERFLOW): budget_outcome.budget_overflow,
                });
            }
            // F-L8a — the postgres SAL `recall_hybrid` excludes foreign
            // / unverified-space rows in SQL (`AND embedding_space=$fp`)
            // but does NOT count them, so no per-query withheld counter
            // exists on this path today. Emit the block honestly as
            // UNMEASURED (numeric fields omitted) rather than fabricate a
            // `0` that could read as "nothing withheld" — the North-Star
            // "never a WRONG result". Real pg counting is a follow-up.
            merge_semantic_withheld_meta(&mut resp, &crate::models::SemanticWithheld::unmeasured());
            // #1839 G31 — observe recall latency (postgres path), labeled
            // by the final post-rerank `mode`.
            crate::metrics::record_recall(mode, recall_started.elapsed().as_secs_f64());
            // #1579 B4 — serialize per the negotiated format.
            crate::handlers::wire_format::memories_response(format, resp, caller_principal)
        }
        Err(e) => store_err_to_response(e),
    }
}
