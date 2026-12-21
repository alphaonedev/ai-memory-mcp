// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Private helpers for [`super::consolidate_memories`]: LLM summary
//! resolution, caller-scoped source gating, and federation fan-out.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;

use crate::db;
use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::{StorageBackend, store_err_to_response};
use crate::models::Memory;

/// v0.7.0 L7 — resolve the consolidation `summary` field when the
/// caller omits it. Mirrors the MCP `handle_consolidate` auto-summary
/// path at `crate::mcp::handle_consolidate`: when an LLM is wired, run
/// `summarize_memories` on the gated `(title, content)` pairs.
///
/// #9018 — every path that cannot produce a complete LLM summary REFUSES,
/// before any write: no LLM wired (400, the MCP refusal text), the LLM
/// call timing out (504), or the call failing, including a truncated,
/// empty or malformed reply (502). Pre-fix each of these answered `Ok`
/// with a titles-only placeholder that was then stored as the
/// consolidated memory while the sources were tombstoned or deleted.
pub(super) async fn resolve_consolidate_summary(
    app: &AppState,
    owner: Option<String>,
    pairs: Vec<(String, String)>,
) -> Result<String, Response> {
    // v1.0.0 #3380 — the `(title, content)` pairs are supplied by the CALLER of
    // this helper, which obtained them from [`gate_consolidate_sources`], so
    // "gated" and "summarised" are the same set by construction.
    let refuse = |status: StatusCode, error: String| {
        Err((status, Json(json!({ "error": error }))).into_response())
    };
    let llm_arc = app.llm.current();
    if llm_arc.is_none() || pairs.is_empty() {
        return refuse(
            StatusCode::BAD_REQUEST,
            crate::errors::msg::CONSOLIDATE_SUMMARY_REQUIRED.to_string(),
        );
    }

    // H8 (v0.7.0 round-2) — bound the summarize call by the configured
    // per-LLM-call timeout (default 30s).
    let llm_timeout = app.llm_call_timeout;
    let join = tokio::time::timeout(llm_timeout, async move {
        match llm_arc.as_ref() {
            Some(llm) => {
                llm.summarize_memories_grounded_async(owner.as_deref(), &pairs)
                    .await
            }
            None => Err(anyhow::anyhow!(
                crate::errors::msg::CONSOLIDATE_SUMMARY_REQUIRED
            )),
        }
    })
    .await;

    match join {
        Ok(Ok(s)) if !s.trim().is_empty() => Ok(s),
        Ok(Ok(_)) => refuse(
            StatusCode::BAD_GATEWAY,
            format!(
                "{}: {}",
                crate::errors::msg::CONSOLIDATE_LLM_SUMMARY_FAILED,
                crate::llm::ERR_REPLY_EMPTY
            ),
        ),
        Ok(Err(e)) => {
            tracing::warn!(
                target: crate::mcp::error_text::TRACE_TARGET,
                error = %format_args!("{e:#}"),
                "#9018: consolidate summarize_memories failed; refusing"
            );
            refuse(
                StatusCode::BAD_GATEWAY,
                // Top-level cause only on the wire: the full chain (logged
                // above) can name the provider endpoint.
                format!(
                    "{}: {e}",
                    crate::errors::msg::CONSOLIDATE_LLM_SUMMARY_FAILED
                ),
            )
        }
        Err(_) => {
            tracing::warn!(
                "H8: LLM call (summarize_memories) exceeded {}s timeout; refusing consolidate",
                llm_timeout.as_secs()
            );
            refuse(
                StatusCode::GATEWAY_TIMEOUT,
                format!(
                    "{}: timed out after {}s",
                    crate::errors::msg::CONSOLIDATE_LLM_SUMMARY_FAILED,
                    llm_timeout.as_secs()
                ),
            )
        }
    }
}

/// v0.7.0 L7 / v1.0.0 #3380 — resolve every source memory of a consolidation
/// request through the CALLER-SCOPED read, and refuse any the caller does not
/// own, picking the storage backend off `AppState`.
///
/// #3380 (CWE-863) — a consolidation is not a read: it feeds the sources'
/// content to the LLM (returned to the caller as the summary) and then
/// hard-DELETE-merges the source rows. Pre-fix the sqlite branch called the
/// unfiltered `db::get` and DISCARDED the resolved caller entirely, and
/// neither branch applied an OWNERSHIP gate, so a non-owner consumed a
/// victim's rows and read their content back through the summary.
///
/// Apply request-scoped readability before mutation ownership on both backends.
/// Hidden and absent sources share a 404 not-found envelope, as on HTTP reads;
/// readable foreign-owned rows return 403, matching the HTTP mutation contract.
pub(super) async fn gate_consolidate_sources(
    app: &AppState,
    ids: &[String],
    caller_principal: &str,
    requested_namespace: Option<&str>,
) -> Result<Vec<Memory>, Response> {
    let not_found = |id: &str| -> Response {
        (
            StatusCode::NOT_FOUND,
            Json(json!({"error": crate::errors::msg::memory_not_found(id)})),
        )
            .into_response()
    };
    let check = |mem: &Memory| -> Result<(), Response> {
        if !crate::visibility::is_readable_on_query(
            mem,
            Some(caller_principal),
            requested_namespace,
        ) {
            return Err(not_found(&mem.id));
        }
        if !crate::identity::owner_stamp::caller_owns_for_mutation(
            mem,
            caller_principal,
            false,
            crate::identity::owner_stamp::MutationSite::new(
                app.storage_backend.as_str(),
                crate::identity::owner_stamp::funnel::CONSOLIDATE,
            ),
        ) {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({"error": crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY})),
            )
                .into_response());
        }
        Ok(())
    };
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        // v0.7.0 ship-hardening (QC P1, 2026-05-20): use the resolved
        // caller principal from the request headers so the SAL #910
        // scope=private visibility filter naturally rejects source
        // IDs the caller doesn't own. The earlier `for_admin` shape
        // was a privacy escalation — any authenticated caller could
        // submit IDs they didn't own and the SAL bypass would read
        // them. Cross-author consolidation requires an explicit
        // admin role (a v0.7.1+ feature); for now the consolidation
        // surface is single-owner.
        let caller = crate::store::CallerContext::for_agent(caller_principal.to_string());
        // #10732 — single batched `WHERE id = ANY($1)` fetch instead of N+1
        // serial `app.store.get` round-trips, validating in exact caller order.
        let fetched = app
            .store
            .get_many(&caller, ids)
            .await
            .map_err(store_err_to_response)?;
        let mut out: Vec<Memory> = Vec::with_capacity(ids.len());
        for id in ids {
            let Some(mem) = fetched.get(id.as_str()) else {
                return Err(not_found(id));
            };
            check(mem)?;
            out.push(mem.clone());
        }
        return Ok(out);
    }

    // ARCH-2 keeper: the sqlite path reads through `db::get` on the
    // `app.db` connection that the test harness shares with handler
    // writes. `app.store` (SqliteStore) opens its own connection on
    // a separate temp file in test mode (see
    // `test_sqlite_store_handle` in `src/handlers/tests.rs`); routing
    // this read through `app.store.get` reads from the wrong file in
    // tests. Production behavior is identical to SAL routing because
    // the test-disjoint `app.store` is a unit-test artifact, but the
    // refactor needs a test-fixture change tracked under the
    // ARCH-2-followup audit before the sqlite path can converge.
    let lock = app.db.lock().await;
    let mut out: Vec<Memory> = Vec::with_capacity(ids.len());
    for id in ids {
        match db::get(&lock.0, id) {
            // #3380 — caller-scoped read on the sqlite branch (the postgres
            // branch above rides the SAL #910 filter). A row that exists but
            // is not visible masks to the SAME 404 an absent id produces.
            Ok(Some(mem)) => {
                check(&mem)?;
                out.push(mem);
            }
            Ok(None) => return Err(not_found(id)),
            Err(e) => {
                tracing::error!("consolidate source lookup failed: {e}");
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                )
                    .into_response());
            }
        }
    }
    Ok(out)
}

/// #1552 / #326 / #2860 — shared federation fanout for the consolidate write
/// path, called by both the postgres SAL branch and the sqlite branch of
/// [`super::consolidate_memories`]. Broadcasts the substrate-authored merged memory to
/// the W-quorum plus its source disposition — either the legacy `deletions`
/// (hard-DELETE) list OR the RETAINED `tombstoned_sources` rows + navigable
/// `derived_edges` (`derived_from`) under the v1.0.0-default tombstone
/// disposition (#2860) — so peers converge the consolidation, the source state,
/// AND the lineage DAG synchronously instead of waiting on async catch-up.
///
/// #9057 / #8741 — the consolidate arm of the fan-out funnel
/// (`super::fed_fanout`). No federation: `Ok(())`, the receipt untouched.
/// Quorum met: the receipt is stamped with the real `quorum_acks` /
/// `quorum_n` / `quorum_required`. Quorum missed OR the broadcast itself
/// errored: `Err` carrying the id-bearing consolidate 202 (pre-fix a
/// broadcast `Err` only logged and the caller returned a bare 201).
pub(super) async fn consolidate_fanout(
    fed: Option<&crate::federation::FederationConfig>,
    mem: &crate::models::Memory,
    disp: &crate::handlers::consolidate_federation::FanoutDisposition,
    receipt: &mut serde_json::Value,
) -> Result<(), axum::response::Response> {
    let Some(fed) = fed else {
        return Ok(());
    };
    let outcome = crate::federation::broadcast_consolidate_quorum(
        fed,
        mem,
        &disp.deletions,
        &disp.tombstoned_sources,
        &disp.derived_edges,
    )
    .await
    .and_then(|tracker| crate::federation::finalise_quorum(&tracker));
    match outcome {
        Ok(acks) => {
            crate::handlers::fed_fanout::stamp_quorum(receipt, fed, acks);
            Ok(())
        }
        Err(err) => {
            // #2856/#2861 — keep the id-bearing under-replication 202 so the
            // caller can discover + reconcile the local-only row.
            tracing::warn!("consolidate fanout under-replicated (local committed): {err}");
            Err(consolidate_not_delivered(receipt.clone(), &err))
        }
    }
}

/// #9057 — the consolidate committed locally but nothing (or not enough)
/// reached the peers: the 201 receipt becomes the id-bearing `202` with the
/// exact `quorum_not_met` payload merged into the full 201 receipt (so the
/// caller can discover the local-only row; it replaces the narrower
/// `under_replicated_consolidate_response` helper). A finalize or read-back
/// failure arrives as `QuorumError::LocalWriteFailed` naming the exact code
/// (`CONSOLIDATE_TOMBSTONE_MISSING`, `FANOUT_READBACK_FAILED`) and fans
/// out NOTHING — never the pre-fix hard-delete fallback.
pub(super) fn consolidate_not_delivered(
    mut receipt: serde_json::Value,
    err: &crate::replication::QuorumError,
) -> axum::response::Response {
    let payload = crate::federation::QuorumNotMetPayload::from_err(err);
    if let Some(obj) = receipt.as_object_mut() {
        obj.insert("quorum_met".to_string(), json!(false));
        obj.insert("acks".to_string(), json!(payload.got));
        obj.insert("needed".to_string(), json!(payload.needed));
        obj.insert("reason".to_string(), json!(payload.reason));
        obj.insert("durability".to_string(), json!("local"));
    }
    (StatusCode::ACCEPTED, Json(receipt)).into_response()
}

pub(super) fn local_write_failed(detail: String) -> crate::replication::QuorumError {
    crate::replication::QuorumError::LocalWriteFailed { detail }
}
