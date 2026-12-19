// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Hook assembly and best-effort post-write side effects for `memory_reflect`.

use crate::db;
use crate::embeddings::Embed;
use crate::hnsw::VectorSearchIndex;
use std::path::Path;

/// #4089 — store an already-computed reflection embedding (vector +
/// its space fingerprint) on the committed reflection row and in the
/// vector index. Shared by the precomputed (HTTP) and inline (MCP) arms
/// so the write shape cannot drift between them.
fn persist_reflection_embedding(
    conn: &rusqlite::Connection,
    vector_index: Option<&dyn VectorSearchIndex>,
    outcome_id: &str,
    embedding: Vec<f32>,
    space: &str,
) {
    if let Err(e) = db::set_embedding(conn, outcome_id, &embedding, space) {
        tracing::warn!(
            "failed to store embedding for reflection {}: {}",
            outcome_id,
            e
        );
    }
    if let Some(idx) = vector_index {
        idx.insert(outcome_id.to_string(), embedding);
    }
}

/// Build the reflect hook bundle, installing the auto-export post-reflect
/// hook when the target namespace policy enables it and attaching the
/// dispatcher-supplied signing keypair (#815).
pub(super) fn build_reflect_hooks<'a>(
    conn: &rusqlite::Connection,
    db_path: &Path,
    input: &db::ReflectInput,
    active_keypair: Option<&'a crate::identity::keypair::AgentKeypair>,
) -> db::ReflectHooks<'a> {
    let target_ns = input.namespace.clone().or_else(|| {
        input
            .source_ids
            .first()
            .and_then(|id| db::get(conn, id).ok().flatten())
            .map(|m| m.namespace)
    });
    let auto_export = target_ns
        .as_deref()
        // #4043 — optional feature knob: an unreadable policy leaves it OFF.
        .map(|ns| db::resolve_governance_policy_for_optional_feature(conn, ns))
        .map(|p| p.effective_auto_export_reflections_to_filesystem())
        .unwrap_or(false);
    let mut h = if auto_export {
        crate::hooks::post_reflect::build_post_reflect_hook(
            db_path.to_path_buf(),
            crate::hooks::post_reflect::AutoExportConfig::default_for_home(),
        )
    } else {
        db::ReflectHooks::empty()
    };
    // Issue #815 — `build_post_reflect_hook` leaves `active_keypair`
    // None because signing is the handler's concern, not the
    // auto-export hook's. Plug the dispatcher-supplied keypair in
    // so the `create_link_signed` call inside
    // `storage::reflect_with_hooks` reaches the signed path.
    h.active_keypair = active_keypair;
    h
}

/// Best-effort post-write embedding storage and `memory_store` webhook
/// dispatch after a reflection has committed.
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_post_write_side_effects(
    conn: &rusqlite::Connection,
    db_path: &Path,
    input: &db::ReflectInput,
    outcome: &db::ReflectOutcome,
    embedder: Option<&dyn Embed>,
    vector_index: Option<&dyn VectorSearchIndex>,
    precomputed_embedding: Option<(Vec<f32>, String)>,
) {
    // ─── Best-effort post-write side effects ────────────────────────
    // Generate + persist an embedding for the new reflection memory so
    // semantic recall can find it. Failure is logged, not fatal — the
    // memory is already committed.
    //
    // #4089 (rust-1.98 CONCURRENCY-22) — when the HTTP surface precomputed
    // the embedding on the blocking pool before any lock was taken, store
    // it directly (no worker, no lock held across a forward pass). The MCP
    // dispatch keeps the inline path: it already runs inside
    // `spawn_blocking`.
    if let Some((embedding, space)) = precomputed_embedding {
        persist_reflection_embedding(conn, vector_index, &outcome.id, embedding, &space);
    } else if let Some(emb) = embedder {
        let text = crate::embeddings::embedding_document(&input.title, &input.content);
        match emb.embed(&text) {
            Ok(embedding) => {
                let space = emb.space_fingerprint();
                persist_reflection_embedding(conn, vector_index, &outcome.id, embedding, &space);
            }
            Err(e) => {
                tracing::warn!(
                    "failed to generate embedding for reflection {}: {}",
                    &outcome.id,
                    e
                );
            }
        }
    }

    // Fire the standard `memory_store` webhook event so downstream
    // subscribers see the new memory the same way they would a direct
    // store. Task 6/8 will layer `pre_reflect` / `post_reflect` hook
    // events on top of this baseline.
    crate::subscriptions::dispatch_event(
        conn,
        crate::mcp::tool_schema::tool_names::MEMORY_STORE,
        &outcome.id,
        &outcome.namespace,
        Some(&input.agent_id),
        db_path,
    );
}
