// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use std::sync::Arc;

use crate::embeddings::EmbedStatus;
use crate::models::Memory;

use crate::handlers::AppState;
use crate::handlers::BULK_FANOUT_CONCURRENCY;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;

use super::ledger::{BULK_EMBED_CHUNK, BULK_TRACE_TARGET, BulkLedger, PreparedRow};

/// #2594 — compute one vector per prepared row BEFORE any DB lock is taken.
///
/// Pre-#2594 `bulk_create` contained zero references to `app.embedder` on
/// either backend, so a caller who ingested 100k rows in bulk got a success
/// envelope and a corpus that returned nothing from semantic recall until the
/// paced backfill sweep caught up — and in an MCP-stdio or CLI-only topology
/// (no `serve` daemon) that sweep never runs at all. Single-create has always
/// embedded inline; this closes the asymmetry.
///
/// Uses `Embedder::embed_batch` so a 1000-row ingest costs `ceil(N/100)` vendor
/// round trips rather than N. A failure DEGRADES (rows are still written — the
/// durable memory TEXT is the source of truth and vectors are regenerable
/// derived data) and is reported truthfully via `embed_status`.
pub(super) async fn embed_bulk_rows(
    app: &AppState,
    rows: &mut [PreparedRow],
    ledger: &mut BulkLedger,
) -> Option<String> {
    let Some(emb) = app.embedder.as_ref().as_ref() else {
        return None;
    };
    if rows.is_empty() {
        return None;
    }
    let space = emb.space_fingerprint();
    // #4089 (rust-1.98 CONCURRENCY-22) — `embed_batch` is a CPU-bound model
    // forward pass over up to 1000 rows. Each chunk runs on the blocking
    // pool (`embed_offload`), never inline on this worker; a clone of the
    // all-`Arc` `Embedder` shares the model.
    let mut degraded: Option<String> = None;
    for chunk_start in (0..rows.len()).step_by(BULK_EMBED_CHUNK) {
        let chunk_end = (chunk_start + BULK_EMBED_CHUNK).min(rows.len());
        let docs: Vec<String> = rows[chunk_start..chunk_end]
            .iter()
            .map(|r| crate::embeddings::embedding_document(&r.mem.title, &r.mem.content))
            .collect();
        let input_len = docs.len();
        let chunk_emb = emb.clone();
        let embedded = crate::handlers::embed_offload::on_blocking_pool(
            crate::metrics::EMBED_SURFACE_BULK,
            move || {
                let refs: Vec<&str> = docs.iter().map(String::as_str).collect();
                chunk_emb.embed_batch(&refs)
            },
        )
        .await;
        match embedded {
            Some(Ok(vectors)) if vectors.len() == input_len => {
                for (row, vector) in rows[chunk_start..chunk_end].iter_mut().zip(vectors) {
                    row.embedding = Some(vector);
                }
            }
            Some(Ok(vectors)) => {
                // Arity mismatch: refuse to guess which row each vector
                // belongs to. Mis-attributing a vector would make recall
                // return WRONG results, which the North Star ranks strictly
                // worse than returning fewer.
                let reason = format!(
                    "embedder returned {} vectors for {input_len} inputs",
                    vectors.len(),
                );
                tracing::warn!(target: BULK_TRACE_TARGET, "bulk_create: {reason}");
                degraded = Some(reason);
            }
            Some(Err(e)) => {
                let reason = e.to_string();
                tracing::warn!(target: BULK_TRACE_TARGET, "bulk_create: embed_batch failed: {reason}");
                degraded = Some(reason);
            }
            // A panicked or cancelled embed produced nothing: degrade like an
            // embed failure (rows are still written vectorless and stay
            // keyword-recallable); `embed_offload` already warned + counted.
            None => {
                degraded = Some(crate::embeddings::EMBED_TASK_INCOMPLETE_REASON.to_string());
            }
        }
    }
    if let Some(reason) = degraded {
        ledger.embed_status = EmbedStatus::Failed(reason);
    }
    Some(space)
}

// ---------------------------------------------------------------------------
// #2724 (CB-22) — post-commit stages: audit, subscription dispatch, fanout.
// ---------------------------------------------------------------------------

/// Collapse committed rows to ONE entry per persisted id (last-wins),
/// mirroring the upsert's surviving-content rule.
///
/// Several input rows can share a persisted id after an in-batch
/// `(title, namespace)` collapse (sqlite sequential upsert / postgres
/// pre-INSERT dedup). The post-commit stages must fire ONCE per distinct
/// durable row — `created + updated` of them — not once per input index, so a
/// collapsed pair draws one audit line, one dispatch, and one broadcast. The
/// LAST occurrence wins so the surviving CONTENT (the same row the upsert kept)
/// is the one that is audited / dispatched / fanned out.
pub(super) fn distinct_committed_rows(mems: Vec<Memory>) -> Vec<Memory> {
    let mut order: Vec<String> = Vec::new();
    let mut by_id: std::collections::HashMap<String, Memory> = std::collections::HashMap::new();
    for mem in mems {
        if !by_id.contains_key(&mem.id) {
            order.push(mem.id.clone());
        }
        by_id.insert(mem.id.clone(), mem);
    }
    order
        .into_iter()
        .filter_map(|id| by_id.remove(&id))
        .collect()
}

/// #2724 (F1) — one `AuditAction::Store` audit row per persisted memory,
/// matching single-create (`create::fanout_and_assemble_create_response` on
/// sqlite, `create_memory_postgres` on postgres). Pre-#2724 a bulk load left
/// ZERO Store rows in the tamper-evident chain on both backends. Gated ONCE on
/// [`crate::audit::is_enabled`] so a disabled subsystem costs nothing.
pub(super) fn emit_bulk_store_audit(committed: &[Memory]) {
    if !crate::audit::is_enabled() {
        return;
    }
    for mem in committed {
        let scope = mem
            .metadata
            .get("scope")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        // #869 — an absent agent_id records the documented `""` anonymous-actor
        // sentinel, matching both single-create paths.
        let agent = mem
            .metadata
            .get("agent_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        crate::audit::emit(crate::audit::EventBuilder::new(
            crate::audit::AuditAction::Store,
            crate::audit::actor(agent, "http_body", scope.clone()),
            crate::audit::target_memory(
                mem.id.clone(),
                mem.namespace.clone(),
                Some(mem.title.clone()),
                Some(mem.tier.to_string()),
                scope,
            ),
        ));
    }
}

/// #2724 (F2) — fire the `memory_store` subscription lifecycle event for every
/// persisted row, matching single-create. Fire-and-forget (worker threads
/// handle delivery); never rolls back the local commit. Respects the same
/// backend split single-create uses: the sqlite path reads the `subscriptions`
/// table under the shared writer lock, the postgres path walks the
/// `_subscriptions/<*>` mirror rows via the SAL. Pre-#2724 a `memory_store`
/// subscriber received NOTHING from a bulk write on either backend.
pub(super) async fn dispatch_bulk_store_events(app: &AppState, committed: &[Memory]) {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        for mem in committed {
            let agent = mem.metadata.get("agent_id").and_then(|v| v.as_str());
            crate::handlers::dispatch_event_postgres(
                app,
                crate::mcp::registry::tool_names::MEMORY_STORE,
                &mem.id,
                &mem.namespace,
                agent,
                None,
            )
            .await;
        }
        return;
    }

    // Sqlite: one lock for the whole batch (each dispatch is a fast table read
    // + fire-and-forget spawn), mirroring single-create's single-lock dispatch.
    let lock = app.db.lock().await;
    for mem in committed {
        let agent = mem.metadata.get("agent_id").and_then(|v| v.as_str());
        crate::subscriptions::dispatch_event(
            &lock.0,
            crate::mcp::registry::tool_names::MEMORY_STORE,
            &mem.id,
            &mem.namespace,
            agent,
            &lock.1,
        );
    }
}

/// #2724 (F3) — federation fanout for a committed bulk batch. Shared by BOTH
/// backends so the postgres branch (which had NONE) replicates bulk rows
/// exactly as the sqlite branch always has.
///
/// One `broadcast_store_quorum` per persisted row, bounded by
/// [`BULK_FANOUT_CONCURRENCY`] so 500 rows × 3 peers cannot exhaust the reqwest
/// pool; then one batched `bulk_catchup_push` per peer to close the
/// eventual-consistency gap the per-row retry can leave. A quorum miss does NOT
/// abort the other rows (bulk semantics, deliberately weaker than
/// `create_memory`'s `202 Accepted` short-circuit) and lands in `warnings[]`, never
/// `errors[]` — the local commit is durable (ADR-0001).
pub(super) async fn bulk_federation_fanout(
    app: &AppState,
    committed_mems: &[Memory],
    ledger: &mut BulkLedger,
) {
    let Some(fed) = app.federation.as_ref() else {
        return;
    };
    if committed_mems.is_empty() {
        return;
    }
    let sem = Arc::new(tokio::sync::Semaphore::new(BULK_FANOUT_CONCURRENCY));
    let mut joins: tokio::task::JoinSet<(String, Result<(), String>)> = tokio::task::JoinSet::new();
    for mem in committed_mems {
        let fed = fed.clone();
        let mem = mem.clone();
        let sem = sem.clone();
        joins.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return (mem.id.clone(), Err("fanout semaphore closed".to_string()));
            };
            let id = mem.id.clone();
            let outcome = match crate::federation::broadcast_store_quorum(&fed, &mem).await {
                Ok(tracker) => match crate::federation::finalise_quorum(&tracker) {
                    Ok(_) => Ok(()),
                    Err(err) => Err(err.to_string()),
                },
                Err(e) => {
                    tracing::warn!("bulk_create: fanout for {id} failed (local committed): {e:?}");
                    Ok(())
                }
            };
            (id, outcome)
        });
    }
    while let Some(res) = joins.join_next().await {
        match res {
            Ok((id, Err(err))) => ledger.warn(&format!("fanout for {id}: {err}")),
            Ok((_, Ok(()))) => {}
            Err(e) => tracing::warn!("bulk_create: fanout task join error: {e:?}"),
        }
    }

    // v0.6.2 Patch 2 (S40): terminal catchup batch — one batched `sync_push`
    // per peer with every committed row closes the eventual-consistency gap the
    // per-row retry can leave.
    let catchup_errors = crate::federation::bulk_catchup_push(fed, committed_mems).await;
    for (peer_id, err) in catchup_errors {
        ledger.warn(&format!("catchup to peer {peer_id}: {err}"));
    }
}

/// #2724 (CB-22) — run every post-commit stage single-create runs, once per
/// DISTINCT persisted row, for rows that actually committed. Audit → dispatch →
/// fanout, the same order single-create uses.
pub(super) async fn run_bulk_post_commit(
    app: &AppState,
    committed_mems: &[Memory],
    ledger: &mut BulkLedger,
) {
    if committed_mems.is_empty() {
        return;
    }
    emit_bulk_store_audit(committed_mems);
    dispatch_bulk_store_events(app, committed_mems).await;
    bulk_federation_fanout(app, committed_mems, ledger).await;
}

// ---------------------------------------------------------------------------
// The handler.
// ---------------------------------------------------------------------------
