// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared execution parameters and helpers for the HTTP recall backend
//! branches (`postgres` and `sqlite`).

use serde_json::json;

use crate::handlers::identity_binding::IdentityHeaders;
use crate::handlers::{AppState, embed_offload};
use crate::models::RecallRequest;

/// Resolved inputs shared by the Postgres SAL and SQLite HTTP recall
/// execution branches.
pub(super) struct RecallExecParams<'a> {
    pub(super) req: &'a RecallRequest,
    pub(super) limit: usize,
    pub(super) scope_agent: Option<&'a str>,
    pub(super) confidence_tier_filter: Option<crate::models::ConfidenceTier>,
    pub(super) caller_principal: Option<&'a str>,
    pub(super) ledger_reader: Option<&'a str>,
    #[cfg(feature = "sal")]
    pub(super) recall_scope_tier: Option<&'a str>,
    pub(super) kinds_filter: Option<&'a [crate::models::MemoryKind]>,
    pub(super) provenance_shape: crate::handlers::accept_provenance::ProvenanceShape,
    pub(super) format: crate::toon::WireFormat,
    pub(super) query_emb: Option<std::sync::Arc<[f32]>>,
    pub(super) session_tracker: &'static crate::reranker::SessionRecallTracker,
    pub(super) recall_started: std::time::Instant,
}

/// #1691 — apply the autonomous-tier cross-encoder rerank stage on the
/// hybrid recall path, unifying the sqlite and postgres-SAL HTTP recall
/// branches with the MCP/CLI recall pipeline.
///
/// No-op (returns `pairs` and `mode` unchanged) on keyword-only recall
/// (`mode != "hybrid"`, i.e. the embedder produced no semantic component)
/// or when no reranker was installed at `serve` boot (`reranker` is
/// `None` — every non-autonomous tier, and all unit-test `AppState`
/// scaffolds). On the hybrid path with a reranker present it re-scores
/// the `(query, content)` pairs via the batched cross-encoder and returns
/// the [`RECALL_MODE_HYBRID_RERANK`] label so the response envelope
/// advertises the stage exactly as the MCP recall path does.
///
/// [`RECALL_MODE_HYBRID_RERANK`]: crate::models::RECALL_MODE_HYBRID_RERANK
///
/// #4089 — the rerank runs on the blocking pool (rust-1.98 CONCURRENCY-22).
/// The neural forward (`rerank` → `score_pairs`) is CPU-bound candle work;
/// the coalesced path additionally block-waits on the worker-thread reply
/// channel. Either way, calling it inline would hold this worker for the
/// whole rerank, so the call moves onto the blocking pool via a shared
/// `Arc<BatchedReranker>` (cheap clone; the model weights are already
/// shared). A panicked or cancelled rerank degrades to the pre-rerank
/// hybrid ordering with the mode UNCHANGED (never wrong, never a 500) —
/// the same degrade posture as an embed failure. No `unwrap()` on the join
/// handle (ERRORS-06).
pub(super) async fn maybe_apply_rerank_on_blocking_pool<'m>(
    reranker: Option<std::sync::Arc<crate::reranker::BatchedReranker>>,
    mode: &'m str,
    context: String,
    pairs: Vec<(crate::models::Memory, f64)>,
) -> (Vec<(crate::models::Memory, f64)>, &'m str) {
    let Some(rr) = reranker else {
        return (pairs, mode);
    };
    if mode != "hybrid" {
        return (pairs, mode);
    }
    // Bounded fallback copy: recall caps the candidate set at
    // `limit.min(50)` rows, so this is small next to the BERT forward it
    // insures. Returned only when the blocking task never completes.
    let fallback = pairs.clone();
    match embed_offload::on_blocking_pool(crate::metrics::EMBED_SURFACE_RERANK, move || {
        rr.rerank(&context, pairs)
    })
    .await
    {
        Some(scored) => (scored, crate::models::RECALL_MODE_HYBRID_RERANK),
        // `embed_offload` already emitted the `embed.task.failed` WARN
        // (surface `rerank`) and counted it.
        None => (fallback, mode),
    }
}

/// F-L8a — fold the `semantic_withheld` block into the recall response's
/// `meta` object (creating it if absent), preserving any budget sub-block
/// already merged. Shared by the sqlite (MEASURED) and postgres
/// (UNMEASURED) HTTP recall branches so the wire key is present on both
/// backends. See [`crate::models::SemanticWithheld`].
pub(super) fn merge_semantic_withheld_meta(
    resp: &mut serde_json::Value,
    sw: &crate::models::SemanticWithheld,
) {
    let value = serde_json::to_value(sw).unwrap_or(serde_json::Value::Null);
    let meta = resp
        .as_object_mut()
        .expect("recall response is always a JSON object")
        .entry("meta".to_string())
        .or_insert_with(|| json!({}));
    if let Some(obj) = meta.as_object_mut() {
        obj.insert("semantic_withheld".to_string(), value);
    }
}

/// #10646 G-06 (#3930) — bind `recall_observations.agent_id` to an
/// authenticated principal on HTTP recall so unverified `X-Agent-Id` headers
/// or anonymous/shared-key requests NEVER inflate per-distinct-reader trust.
pub(super) fn bound_ledger_reader<'a>(
    app: &AppState,
    headers: &IdentityHeaders,
    caller_principal: &'a str,
) -> &'a str {
    bound_ledger_reader_with_keys(&app.enrolled_agent_keys, headers, caller_principal)
}

pub(super) fn bound_ledger_reader_with_keys<'a>(
    enrolled: &crate::handlers::identity_binding::EnrolledAgentKeys,
    headers: &IdentityHeaders,
    caller_principal: &'a str,
) -> &'a str {
    let auth_level =
        crate::handlers::identity_binding::resolve_auth_level(enrolled, headers, caller_principal);
    if auth_level.is_key_bound() {
        caller_principal
    } else {
        "anonymous"
    }
}
