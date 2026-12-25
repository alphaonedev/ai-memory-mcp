// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Bulk forget HTTP handler (`POST /api/v1/forget`).
//!
//! Extracted from [`crate::handlers::memories_query`] to keep each module
//! under the 800-LOC size ceiling with zero behavioral or wire-shape changes.

use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use serde_json::json;

use crate::db;
use crate::handlers::AppState;
use crate::handlers::fed_fanout;
use crate::handlers::identity_binding::IdentityHeaders;
#[cfg(feature = "sal")]
use crate::handlers::{StorageBackend, store_err_to_response};
use crate::models::ForgetQuery;

/// #9023 — detail on the `quorum_not_met` 202 when the forget committed but
/// the exact erased id set could not be established, so no tombstone was
/// sent (a guessed set could delete rows the origin kept).
const FORGET_IDS_UNAVAILABLE: &str = "FORGET_IDS_UNAVAILABLE";

/// #9023 — run the SAL forget and return `(count, erased ids)`. The
/// PostgreSQL store returns its exact `DELETE .. RETURNING id` set through
/// the concrete-type hatch (#2587 precedent); any other store returns the
/// count with `None` (ids unknown), which the caller reports as the exact
/// 202 when federation is on.
#[cfg(feature = "sal")]
async fn store_forget_ids(
    app: &AppState,
    ctx: &crate::store::CallerContext,
    body: &ForgetQuery,
    archive: bool,
) -> crate::store::StoreResult<(usize, Option<Vec<(String, String)>>)> {
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = app
        .store
        .as_any()
        .downcast_ref::<crate::store::postgres::PostgresStore>()
    {
        let ids = pg
            .forget_returning_ids(
                ctx,
                body.namespace.as_deref(),
                body.pattern.as_deref(),
                body.tier.as_ref(),
                archive,
            )
            .await?;
        return Ok((ids.len(), Some(ids)));
    }
    let n = app
        .store
        .forget(
            ctx,
            body.namespace.as_deref(),
            body.pattern.as_deref(),
            body.tier.as_ref(),
            archive,
        )
        .await?;
    Ok((n, None))
}

#[allow(clippy::too_many_lines)]
pub async fn forget_memories(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<ForgetQuery>,
) -> impl IntoResponse {
    // #942 SECURITY-high (Track A QC sweep, 2026-05-20) — admin-only
    // gate on bulk-forget. `db::forget` is a destructive operation
    // that deletes by namespace + pattern + tier filter; it has no
    // per-row caller filter and adding one without a substrate
    // refactor (touching the SQL CTEs that drive the FTS join) is
    // bigger than the QC sweep budget. Restrict to operators in the
    // admin allowlist (introduced by the #957 fix in commit
    // df7f72545) — same posture as `export_memories`.
    if let Err(resp) = crate::handlers::admin_role::require_admin(&app, &headers, "forget_memories")
    {
        return resp;
    }
    // #3171 — REFUSE a destructive pattern the sanitiser would silently WIDEN,
    // at the request boundary so BOTH backends get the identical contract. The
    // sqlite lane reaches the same check through `forget_fts_query`; postgres
    // builds a `plainto_tsquery` and would otherwise accept an over-cap /
    // operator-bearing / empty-after-sanitisation pattern that drops narrowing
    // AND-conjuncts. A bulk DELETE that is wider than the pattern the caller
    // wrote is unrecoverable data loss, and a refusal that depends on which
    // backend is configured is the #2312 cross-backend-divergence class.
    if let Some(pattern) = body.pattern.as_deref()
        && let Err(reason) = crate::storage::strict_forget_tokens(pattern)
    {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": reason }))).into_response();
    }
    // #1849 (CWE-862) — admin bulk forget with the namespace OMITTED spans
    // EVERY namespace, so the per-namespace delete-governance gate (the
    // per-memory `DELETE` gate + the #1772 MCP forget gate) would be silently
    // bypassed: a `delete:Approve` legal-hold on `compliance/*` is no defence
    // if the operator can erase the gated rows with a single namespace-less
    // forget. Resolve the matched namespaces UNCAPPED (backend-blind via the
    // SAL trait — never the #1602 preview, which would miss a governed
    // namespace whose rows sort past the cap) and REFUSE the whole forget if
    // ANY of them carries a non-`Any` `delete` level, directing the operator to
    // a per-namespace / per-memory delete that the governance pipeline gates.
    // `namespace = Some` is unchanged (the policy applies to that one named
    // namespace through the normal delete path). Skipped when neither pattern
    // nor tier is set (no forget scope — the FORGET_FILTER_REQUIRED error must
    // surface). 5-agent vote 4d3ea1c5.
    //
    // Gated on `sal`: the resolution + policy lookup go through the `app.store`
    // SAL trait (present for every production HTTP daemon — sqlite-SAL and
    // postgres). The non-`sal` build has no `app.store` (mobile/minimal lib
    // target), mirroring the `#[cfg(feature = "sal")]` SAL forget path below.
    #[cfg(feature = "sal")]
    if body.namespace.is_none() && (body.pattern.is_some() || body.tier.is_some()) {
        let matched = match app
            .store
            .forget_distinct_namespaces(body.pattern.as_deref(), body.tier.as_ref())
            .await
        {
            Ok(ns) => ns,
            Err(e) => {
                // #3707 — a `StoreError` Display carries sqlx server text.
                tracing::error!(error = %e, "forget_distinct_namespaces failed");
                return crate::handlers::postgres_gate::store_err_to_response(e);
            }
        };
        for ns in &matched {
            // #3227 — a policy-probe Err is 503, never "ungoverned". `.ok()`
            // mapped a DB fault onto the ungoverned arm and the forget
            // proceeded (ERRORS-19 fail-open delete).
            let governed = match app.store.resolve_governance_policy(ns).await {
                Ok(policy) => policy
                    .is_some_and(|p| !matches!(p.core.delete, crate::models::GovernanceLevel::Any)),
                Err(e) => {
                    // #3227 — 503, not "ungoverned". A probe that could not
                    // run is not evidence the namespace is ungoverned.
                    // Route through `store_err_to_response` (same as #3225
                    // capture_turn) so the literal is not triplicated and
                    // the status mapping stays typed (ERRORS-02).
                    tracing::error!(
                        error = %e,
                        namespace = %ns,
                        "forget governance policy probe failed; refusing (#3227)"
                    );
                    return store_err_to_response(e);
                }
            };
            if governed {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": crate::errors::msg::FORGET_GOVERNED_NAMESPACE_REQUIRES_SCOPED_DELETE,
                        "code": crate::errors::error_codes::GOVERNANCE_REFUSED,
                        "namespace": ns,
                    })),
                )
                    .into_response();
            }
        }
    }
    // v0.7.0 Wave-3 Continuation 3 (Phase 13) — route through SAL trait
    // on postgres-backed daemons. Sqlite-backed daemons keep the legacy
    // `db::forget` free-function path verbatim.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let archive_flag = {
            let lock = app.db.lock().await;
            lock.3
        };
        // QC P1 fix (2026-05-20): header-resolved caller so forget()
        // only deletes memories the caller owns. Pre-fix the
        // hardcoded `for_agent("http")` would have let any caller
        // delete memories that matched the namespace/pattern filter
        // regardless of ownership — a destructive privacy bug.
        let ctx = match crate::handlers::parity::http_caller_ctx_checked(&headers, None) {
            Ok(ctx) => ctx,
            Err(refusal) => return refusal,
        };
        return match store_forget_ids(&app, &ctx, &body, archive_flag).await {
            Ok((n, erased)) => {
                // #9996 — split the erased (id, namespace) pairs: the ids
                // travel, the namespaces admit each peer's outbound scope.
                let erased = erased.map(|pairs| {
                    let mut ns = crate::federation::outbound_scope::ItemNamespaces::new();
                    for (id, namespace) in &pairs {
                        ns.insert(id, namespace);
                    }
                    (
                        pairs.into_iter().map(|(id, _)| id).collect::<Vec<String>>(),
                        ns,
                    )
                });
                // #9023 (p2-siblings-06) — the erasure travels to the peers
                // as chunked tombstones through the bulk funnel before the
                // response (pre-fix the PG forget never fanned out).
                let mut receipt = json!({"deleted": n});
                let fanned = match erased {
                    Some((ids, ns)) => {
                        fed_fanout::fanout_bulk_into(
                            &app,
                            fed_fanout::BulkEffect::Delete,
                            &ids,
                            &ns,
                            &mut receipt,
                        )
                        .await
                    }
                    None => fed_fanout::readback_failed(&app, FORGET_IDS_UNAVAILABLE),
                };
                if let Err(resp) = fanned {
                    return resp;
                }
                Json(receipt).into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    // v0.8.1 W2.2 (#1821 / gap G30) — collect the victim ids BEFORE the
    // forget so the in-memory HNSW vector can be evicted afterwards. The
    // bulk `db::forget` purges the embedding COLUMN, but the HNSW graph keeps
    // a copy of the vector in RAM and keeps answering nearest-neighbour recall
    // for the forgotten id until the next rebuild (gap G30 channel c). The
    // match set is stable: the same `app.db` mutex is held across the collect
    // and the forget, so no concurrent writer can diverge it. (postgres uses
    // pgvector / DB-side ANN, so its recall drops the row on DELETE — no
    // in-memory eviction needed there.)
    // #9023 — a failed match collect is kept (not flattened to empty) so the
    // federation fan-out below can refuse a silent success.
    let victims = db::forget_matches(
        &lock.0,
        body.namespace.as_deref(),
        body.pattern.as_deref(),
        body.tier.as_ref(),
        usize::MAX,
    )
    .map(|rows| {
        // #9996 — each victim's namespace, so the erasure is admitted
        // against each peer's outbound scope.
        let mut ns = crate::federation::outbound_scope::ItemNamespaces::new();
        for m in &rows {
            ns.insert(&m.id, &m.namespace);
        }
        (rows.into_iter().map(|m| m.id).collect::<Vec<String>>(), ns)
    });
    let victim_ids: Vec<String> = victims
        .as_ref()
        .map_or_else(|_| Vec::new(), |(ids, _)| ids.clone());
    let forget_result = db::forget(
        &lock.0,
        body.namespace.as_deref(),
        body.pattern.as_deref(),
        body.tier.as_ref(),
        lock.3, // archive_on_gc
    );
    // #9023 — peers apply exactly what the origin applied: under the same
    // lock, keep only the victims the forget actually removed (an
    // unfiltered by-id read that still finds a row means it was not
    // erased). Any read fault makes the erased set unknown.
    // #8741 round 1 (sec-F1) — one chunked id-only `IN` probe per
    // FORGET_SURVIVOR_PROBE_CHUNK victims instead of a full-row read per id.
    let erased: Option<Vec<String>> = match (&forget_result, &victims) {
        (Ok(_), Ok((ids, _))) => erased_ids(&lock.0, ids)
            .inspect_err(|e| tracing::warn!("forget: survivor probe failed: {e}"))
            .ok(),
        _ => None,
    };
    // Drop the DB lock BEFORE taking the vector-index lock (the locking
    // discipline pinned at handlers/memories.rs — never hold both).
    drop(lock);
    match forget_result {
        Ok(n) => {
            if !victim_ids.is_empty() {
                let mut idx_lock = app.vector_index.write().await;
                if let Some(idx) = idx_lock.as_mut() {
                    for id in &victim_ids {
                        idx.remove(id);
                    }
                }
            }
            // #9023 (p2-siblings-06) — the erasure travels to the peers as
            // chunked tombstones through the bulk funnel (pre-fix the HTTP
            // forget never fanned out on either backend).
            let mut receipt = json!({"deleted": n});
            let victim_ns = victims.map(|(_, ns)| ns).unwrap_or_default();
            let fanned = match erased {
                Some(ids) => {
                    fed_fanout::fanout_bulk_into(
                        &app,
                        fed_fanout::BulkEffect::Delete,
                        &ids,
                        &victim_ns,
                        &mut receipt,
                    )
                    .await
                }
                None => fed_fanout::readback_failed(&app, FORGET_IDS_UNAVAILABLE),
            };
            if let Err(resp) = fanned {
                return resp;
            }
            Json(receipt).into_response()
        }
        // #3707 — `db::forget` mixes TWO error populations on one arm, and my
        // first cut flattened both. `StorageError::InvalidArgument` is OUR OWN
        // typed 400 envelope (#962, `FORGET_FILTER_REQUIRED`) and must keep its
        // status AND its message; anything else is rusqlite/anyhow text naming
        // tables and columns, which is logged and returned opaque.
        Err(e) => match e.downcast_ref::<crate::storage::StorageError>() {
            Some(crate::storage::StorageError::InvalidArgument { reason }) => {
                (StatusCode::BAD_REQUEST, Json(json!({ "error": reason }))).into_response()
            }
            _ => {
                tracing::error!(error = %e, "forget failed");
                crate::handlers::errors::handler_error_500(&e)
            }
        },
    }
}

/// #8741 round 1 (sec-F1) — victims per survivor probe statement (well under
/// SQLite's bound-parameter limit).
const FORGET_SURVIVOR_PROBE_CHUNK: usize = 500;

/// #9023 / #8741 round 1 — the victims the forget actually removed: every
/// id of `victims` that no longer has a `memories` row (an unfiltered
/// id-only probe, so a row the forget kept for any reason is not reported
/// as erased). One `SELECT id ... WHERE id IN (..)` per
/// [`FORGET_SURVIVOR_PROBE_CHUNK`] ids. Any probe error is an error: the
/// erased set is then unknown and the caller refuses a silent success.
fn erased_ids(conn: &rusqlite::Connection, victims: &[String]) -> rusqlite::Result<Vec<String>> {
    let mut survivors = std::collections::HashSet::new();
    for chunk in victims.chunks(FORGET_SURVIVOR_PROBE_CHUNK) {
        let marks = vec!["?"; chunk.len()].join(",");
        let mut stmt = conn.prepare(&format!("SELECT id FROM memories WHERE id IN ({marks})"))?;
        let rows = stmt.query_map(rusqlite::params_from_iter(chunk.iter()), |r| {
            r.get::<_, String>(0)
        })?;
        for row in rows {
            survivors.insert(row?);
        }
    }
    Ok(victims
        .iter()
        .filter(|id| !survivors.contains(id.as_str()))
        .cloned()
        .collect())
}
