// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use axum::http::HeaderMap;

#[cfg(feature = "sal")]
use crate::handlers::AppState;

/// #3204 item 1 — the endpoint of `link` that is NOT the GET anchor. A
/// self-edge resolves to the anchor itself, which already passed the
/// anchor's own visibility gate.
pub(super) fn far_endpoint<'a>(link: &'a crate::models::MemoryLink, anchor_id: &str) -> &'a str {
    if link.source_id == anchor_id {
        &link.target_id
    } else {
        &link.source_id
    }
}

/// #3204 item 1 — whether a far endpoint may ride the anchor's `links` array.
/// The canonical read predicate, with the requested-namespace hint carried
/// ONLY for the anchor itself (mirrors `GET /links/{id}`): a far endpoint in
/// another tenant's private scope, or in a substrate namespace the request
/// did not name, is dropped.
pub(super) fn far_endpoint_readable(
    mem: &crate::models::Memory,
    caller: &str,
    anchor: &crate::models::Memory,
) -> bool {
    crate::visibility::is_readable_on_query(
        mem,
        Some(caller),
        (mem.id == anchor.id).then_some(anchor.namespace.as_str()),
    )
}

/// #1628 — extract the stored `version` from the postgres
/// `update_with_expected_version` conflict detail (shape:
/// `"VersionConflict: memory <id> expected_version=<e> but stored version=<c>"`,
/// minted in `src/store/postgres.rs`). Returns `None` for any other
/// `IntegrityFailed` detail so non-conflict failures keep their
/// generic `store_err_to_response` mapping.
#[cfg(feature = "sal")]
pub(super) fn parse_pg_conflict_stored_version(detail: &str) -> Option<i64> {
    detail
        .strip_prefix("VersionConflict: memory ")?
        .rsplit("stored version=")
        .next()?
        .trim()
        .parse()
        .ok()
}

/// #4061 — parse the `If-Match` optimistic-concurrency header STRICTLY.
///
/// Accepted grammar (the whole received field, every field line):
/// * absent → `Ok(None)` (no precondition, last-write-wins);
/// * exactly one field line holding exactly `*` → `Ok(None)` (RFC 9110
///   §13.1.1 "any current representation");
/// * exactly one field line holding ONE version: a bare ASCII-digit integer
///   (`42`) or the same wrapped in exactly one pair of double quotes
///   (`"42"`, a strong entity-tag) → `Ok(Some(v))`.
///
/// Everything else is `Err` and refused before any write (fail closed): a
/// repeated `If-Match` field line (RFC 9110 §5.2 combines them into a list,
/// and `*` mixed with a tag is invalid), a comma list, a weak tag (`W/"1"`;
/// If-Match uses strong comparison), unbalanced or stray quotes (`"1`,
/// `1"`, `""1""`), signs, whitespace inside the tag, an empty value,
/// non-ASCII, or an integer outside `i64`. Reading a malformed or combined
/// field as "no precondition" would silently drop the caller's
/// compare-and-swap fence.
pub(super) fn parse_if_match_version(headers: &HeaderMap) -> Result<Option<i64>, String> {
    const MSG: &str = "If-Match must be a single integer memory version (42 or \"42\") or *";
    let mut lines = headers.get_all("if-match").iter();
    let Some(raw) = lines.next() else {
        return Ok(None);
    };
    if lines.next().is_some() {
        return Err(format!(
            "{MSG}; multiple If-Match header fields are not supported"
        ));
    }
    let text = raw.to_str().map_err(|_| MSG.to_string())?.trim();
    let malformed = || format!("{MSG}, got {text:?}");
    if text == "*" {
        return Ok(None);
    }
    let digits = match text.strip_prefix('"') {
        Some(rest) => rest.strip_suffix('"').ok_or_else(malformed)?,
        None => text,
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(malformed());
    }
    digits.parse::<i64>().map(Some).map_err(|_| malformed())
}

/// #8948 / #8907 — the store-trait twin of [`regenerate_embedding`] for the
/// postgres branch. It reads the row's stored document bytes FIRST, then
/// the text to embed (from those bytes, or the decrypted row for an
/// encrypted one), embeds, and writes the vector with ONE conditional
/// statement that lands only while the row still holds those bytes
/// ([`crate::store::embed_cas`]). Zero rows means a concurrent writer moved
/// the document on: nothing is written (its vector is never erased) and the
/// receipt is `Failed`. A text newer than the snapshot can only cost a
/// false `Failed`, never a foreign vector (I-1 of NOTICE-FIX-9284-r1).
#[cfg(feature = "sal")]
pub(super) async fn pg_reembed_after_update(
    app: &AppState,
    ctx: &crate::store::CallerContext,
    mem: &crate::models::Memory,
) -> crate::embeddings::EmbedStatus {
    use crate::embeddings::{EMBED_FAILED_REASON, EmbedStatus};
    let failed = || EmbedStatus::Failed(EMBED_FAILED_REASON.to_string());
    let snapshot = match crate::store::embed_cas::read_document_snapshot(&*app.store, &mem.id).await
    {
        Ok(Some(snapshot)) => snapshot,
        Ok(None) => return failed(),
        Err(e) => {
            tracing::warn!(
                "update (postgres): document read failed for {}: {e}",
                mem.id
            );
            return failed();
        }
    };
    let text = if snapshot.envelope.is_none() {
        crate::embeddings::embedding_document(&snapshot.title, &snapshot.content)
    } else {
        match app.store.get(ctx, &mem.id).await {
            Ok(now) => crate::embeddings::embedding_document(&now.title, &now.content),
            Err(e) => {
                tracing::warn!(
                    "update (postgres): document read failed for {}: {e}",
                    mem.id
                );
                return failed();
            }
        }
    };
    let emb = app.embedder.as_ref().as_ref();
    let (vector, status) = crate::handlers::embed_offload::reembed_changed_document(
        crate::metrics::EMBED_SURFACE_UPDATE,
        emb,
        text,
    )
    .await;
    let (Some(vector), Some(emb)) = (vector, emb) else {
        return status;
    };
    match crate::store::embed_cas::update_embedding_if_document(
        &*app.store,
        &mem.id,
        &vector,
        &emb.space_fingerprint(),
        &snapshot,
    )
    .await
    {
        Ok(1) => status,
        Ok(rows) => {
            tracing::warn!(
                "update (postgres): document of {} moved on before its vector write ({rows} rows)",
                mem.id
            );
            failed()
        }
        Err(e) => {
            tracing::warn!("update (postgres): vector write failed for {}: {e}", mem.id);
            failed()
        }
    }
}

/// Issue #219 + #4089 — regenerate the embedding of a row whose searchable
/// text (title/content) an update just changed, OFF the runtime worker and
/// CANCELLATION-SAFE.
///
/// The embed is a CPU-bound forward pass (rust-1.98 CONCURRENCY-22), so it
/// runs on the blocking pool. The whole unit (read the document, embed,
/// write the vector, release the DB guard, vector index refresh) runs inside
/// ONE blocking task, which tokio runs to completion even when the awaiting
/// handler is dropped (CONCURRENCY-23). The DB guard moves in with it; it
/// serialises the writers of THIS process only.
///
/// #8907 — the document is read under the guard and the vector is written
/// with ONE conditional statement that lands only while the row still holds
/// those exact bytes, so a writer in ANOTHER process that commits between
/// the read and the write costs this update its vector (`Failed`, nothing
/// written) and never leaves a foreign vector or erases the other writer's.
/// An embed failure leaves the row with no vector (the store layer cleared
/// it with the text change), drops the id from the vector index, and returns
/// the degraded [`EmbedStatus`]. A task that did not complete is WARNed +
/// counted by `embed_offload` (surface `update`) and reported as
/// [`EMBED_TASK_INCOMPLETE_REASON`].
///
/// [`EmbedStatus`]: crate::embeddings::EmbedStatus
/// [`EMBED_TASK_INCOMPLETE_REASON`]: crate::embeddings::EMBED_TASK_INCOMPLETE_REASON
pub(super) async fn regenerate_embedding(
    guard: tokio::sync::OwnedMutexGuard<(
        rusqlite::Connection,
        std::path::PathBuf,
        crate::config::ResolvedTtl,
        bool,
    )>,
    emb: crate::embeddings::Embedder,
    id: String,
    vector_index: std::sync::Arc<
        tokio::sync::RwLock<Option<Box<dyn crate::hnsw::VectorSearchIndex>>>,
    >,
) -> crate::embeddings::EmbedStatus {
    use crate::embeddings::{EMBED_FAILED_REASON, EMBED_TASK_INCOMPLETE_REASON, EmbedStatus};
    crate::handlers::embed_offload::on_blocking_pool(
        crate::metrics::EMBED_SURFACE_UPDATE,
        move || {
            let failed = || EmbedStatus::Failed(EMBED_FAILED_REASON.to_string());
            let (vector, status) = match crate::storage::embed_cas::read_document(&guard.0, &id) {
                Ok(Some((m, snapshot))) => {
                    let text = crate::embeddings::embedding_document(&m.title, &m.content);
                    let (vector, status) =
                        crate::embeddings::embed_document_with_status(&emb, &text);
                    match vector.map(|v| {
                        let written = crate::storage::embed_cas::write_embedding(
                            &guard.0,
                            &id,
                            &v,
                            &emb.space_fingerprint(),
                            Some(&snapshot),
                        );
                        (v, written)
                    }) {
                        None => (None, status),
                        Some((v, Ok(1))) => (Some(v), status),
                        Some((_, Ok(rows))) => {
                            tracing::warn!(
                                "document of {id} moved on before its vector write ({rows} rows)"
                            );
                            (None, failed())
                        }
                        Some((_, Err(e))) => {
                            tracing::warn!("failed to refresh embedding for {id}: {e}");
                            (None, failed())
                        }
                    }
                }
                Ok(None) => (None, failed()),
                Err(e) => {
                    tracing::warn!("failed to read the document of {id}: {e}");
                    (None, failed())
                }
            };
            // Drop the DB guard before touching the vector index (lock order:
            // never hold both).
            drop(guard);
            // A blocking-pool thread is not an async context, so the
            // synchronous acquire is the correct form here.
            let mut idx_lock = vector_index.blocking_write();
            if let Some(idx) = idx_lock.as_mut() {
                idx.remove(&id);
                if let Some(v) = vector {
                    idx.insert(id, v);
                }
            }
            status
        },
    )
    .await
    .unwrap_or_else(|| EmbedStatus::Failed(EMBED_TASK_INCOMPLETE_REASON.to_string()))
}

/// `#10830` (`SEC-P1-4`) — SwarmGuard probe set covering BOTH the existing
/// row's namespace and any target namespace in a move patch so moving a row
/// out of or into a tripped namespace cannot bypass the breaker, and acquiring
/// before `charge_update_growth` prevents quota-charge leaks on 429 refusals.
pub(super) struct UpdateSwarmGuardProbes {
    namespaces: Vec<String>,
    probes: Vec<crate::swarm_guard::ProbeGuard<'static>>,
    tokens: u64,
}

impl UpdateSwarmGuardProbes {
    /// Acquire half-open probe leases for every deduplicated namespace touched
    /// by an update (existing + optional move target, falling back to
    /// `"default"` when both are absent).
    pub(super) fn acquire(
        existing_ns: Option<&str>,
        target_ns: Option<&str>,
        title: Option<&str>,
        content: Option<&str>,
    ) -> Result<Self, axum::response::Response> {
        use axum::response::IntoResponse as _;

        let mut namespaces = Vec::with_capacity(2);
        if let Some(ns) = existing_ns.filter(|s| !s.is_empty()) {
            namespaces.push(ns.to_string());
        }
        if let Some(ns) = target_ns.filter(|s| !s.is_empty())
            && !namespaces.iter().any(|existing| existing == ns)
        {
            namespaces.push(ns.to_string());
        }
        if namespaces.is_empty() {
            const FALLBACK_GUARD_NAMESPACE: &str = "default";
            namespaces.push(FALLBACK_GUARD_NAMESPACE.to_string());
        }
        let tokens = crate::swarm_guard::estimate_tokens(
            title.map_or(0, str::len) + content.map_or(0, str::len),
        );
        let mut probes = Vec::with_capacity(namespaces.len());
        for ns in &namespaces {
            match crate::swarm_guard::global_guard().acquire_write_probe(ns) {
                Ok(probe) => probes.push(probe),
                Err(snap) => {
                    return Err((
                        axum::http::StatusCode::TOO_MANY_REQUESTS,
                        axum::Json(crate::swarm_guard::tripped_http_error_body(&snap)),
                    )
                        .into_response());
                }
            }
        }
        Ok(Self {
            namespaces,
            probes,
            tokens,
        })
    }

    /// Disarm all acquired probes after a committed update and record writes
    /// across every touched namespace (emitting deduplicated trip audits).
    pub(super) async fn commit(mut self, app: &crate::handlers::AppState) {
        for probe in &mut self.probes {
            probe.disarm();
        }
        let mut audited_trips = std::collections::HashSet::new();
        for ns in &self.namespaces {
            if let Some(snap) = crate::swarm_guard::global_guard().record_write(ns, self.tokens)
                && audited_trips.insert(snap.namespace.clone())
            {
                crate::handlers::create::sqlite_stages::emit_swarm_guard_trip_audit(app, snap)
                    .await;
            }
        }
    }
}
