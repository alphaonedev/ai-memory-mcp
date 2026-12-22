// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pre-lock embedding computation and federation vector-shipping helpers
//! shared by the SQLite and PostgreSQL create paths.

use crate::embeddings::EmbedStatus;
use crate::handlers::AppState;

/// #866 stage 3 — embed-before-lock. Issue #219: the embedder runs
/// 10-200 ms of ONNX / Ollama work that must not hold the single
/// shared `Mutex<Connection>` on a multi-agent daemon.
///
/// v0.7.0 Round-2 F10 — calls α's `Embedder::embed_with_status` so the
/// success/skip/fail outcome is captured alongside the vector. The
/// success-path response stays silent on `Indexed`; non-`Indexed`
/// outcomes are surfaced as `embed_status` on the response body so the
/// caller can tell semantic recall will miss this row until a re-index.
/// Keyword-only deployments (embedder=None) report `Indexed` so the
/// response shape is unchanged on nodes where the semantic layer is
/// intentionally absent.
pub(super) async fn embed_create_before_lock(
    app: &AppState,
    title: &str,
    content: &str,
) -> (Option<Vec<f32>>, EmbedStatus) {
    let embedding_text = crate::embeddings::embedding_document(title, content);
    let Some(emb) = app.embedder.as_ref().as_ref() else {
        return (None, EmbedStatus::Indexed);
    };
    // #4089 (rust-1.98 CONCURRENCY-22) — `embed_with_status` is a CPU-bound
    // model forward pass (or a blocking remote call): run it on the blocking
    // pool, never inline on this worker. A task that did not complete
    // degrades like an embed failure (no vector, `Failed` status);
    // `embed_offload` warns + counts it.
    let emb = emb.clone();
    crate::handlers::embed_offload::on_blocking_pool(
        crate::metrics::EMBED_SURFACE_CREATE,
        move || emb.embed_with_status(&embedding_text),
    )
    .await
    .unwrap_or_else(|| {
        (
            None,
            EmbedStatus::Failed(crate::embeddings::EMBED_TASK_INCOMPLETE_REASON.to_string()),
        )
    })
}

/// #1566 / #1579 B1 — build the federation-shipped embedding envelope when
/// both a computed vector and an embedder are present.
pub(super) fn shipped_embedding(
    app: &AppState,
    memory_id: &str,
    embedding: Option<&[f32]>,
) -> Option<crate::federation::ShippedEmbedding> {
    match (embedding, app.embedder.as_ref().as_ref()) {
        (Some(vec), Some(emb)) => Some(crate::federation::ShippedEmbedding::new(
            memory_id.to_string(),
            emb.model_description(),
            vec.to_vec(),
        )),
        _ => None,
    }
}
