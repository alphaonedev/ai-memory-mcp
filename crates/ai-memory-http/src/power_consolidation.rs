// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Consolidation + LLM-tool HTTP handlers — `consolidate_memories`,
//! `auto_tag_handler`, `expand_query_handler`, and `load_family_handler`,
//! plus their LLM-backed source-summary helpers.
//!
//! Extracted from [`super::power`] under issue #650 (handler cap ≤1200 LOC).
//! Handler bodies are unchanged; only the module surface moved. Wire
//! compatibility preserved via `pub use power_consolidation::*` in
//! [`super`].

#![allow(clippy::too_many_lines)]

mod consolidate_helpers;
mod llm_tools;
mod load_family;

pub use llm_tools::{AutoTagBody, ExpandQueryBody, auto_tag_handler, expand_query_handler};
#[cfg(feature = "sal")]
pub(crate) use load_family::load_family_rows_via_store;
pub use load_family::{LoadFamilyBody, load_family_handler};

use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use serde_json::json;

use crate::db;
use crate::handlers::identity_binding::IdentityHeaders;
use crate::models::{Tier, field_names};
use crate::validate;

use super::AppState;
#[cfg(feature = "sal")]
use super::{StorageBackend, store_err_to_response};
use consolidate_helpers::{
    consolidate_fanout, consolidate_not_delivered, gate_consolidate_sources, local_write_failed,
    resolve_consolidate_summary,
};

#[derive(serde::Deserialize)]
pub struct ConsolidateBody {
    pub ids: Vec<String>,
    pub title: String,
    /// v0.7.0 L7 — was required (`summary: String`), which caused the
    /// axum `Json<T>` extractor to return 422 UNPROCESSABLE ENTITY for
    /// MCP-parity payloads that ship `{use_llm: true}` and rely on the
    /// daemon to materialize the summary via the LLM (matching
    /// `handle_consolidate` at `crate::mcp::handle_consolidate` (LLM-wired branch)). Now optional;
    /// when absent the handler asks `app.llm.summarize_memories` to
    /// produce a real summary. #9018 — with no LLM wired, or an LLM reply
    /// that is not a complete summary, the request is REFUSED before any
    /// write (see [`resolve_consolidate_summary`]); no placeholder lands.
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default = "default_ns")]
    pub namespace: String,
    #[serde(default)]
    pub tier: Option<Tier>,
    /// Optional `agent_id` for the consolidator (attributable on the result).
    /// If unset, resolved from `X-Agent-Id` header or per-request anonymous id.
    #[serde(default)]
    pub agent_id: Option<String>,
    /// v0.7.0 L7 — explicit opt-in from S51-style MCP-parity callers
    /// that the daemon should compute the summary via the LLM rather
    /// than echoing a caller-supplied one. Today the gate is permissive:
    /// when `summary` is absent, the LLM path runs whether or not
    /// `use_llm` is set; the field is preserved for forward-compat with
    /// future "force LLM even when summary supplied" semantics.
    #[serde(default)]
    pub use_llm: bool,
}

fn default_ns() -> String {
    crate::DEFAULT_NAMESPACE.to_string()
}

pub async fn consolidate_memories(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<ConsolidateBody>,
) -> impl IntoResponse {
    // #1924 (CWE-288) — consult the PRE-CONSOLIDATE enforcement gate before the
    // consolidation write (HTTP parity with the MCP gate).
    // #2390 (N9) — the summary lands in `body.namespace` (serde-defaulted) and
    // the N source rows it consumes may live elsewhere; every touched namespace
    // contributes so a hook scoped to any of them fires. Pre-fix the payload was
    // `{"ids": [...]}` with no namespace, so scoped hooks never fired.
    let mut consolidate_namespaces = vec![body.namespace.clone()];
    for ns in crate::handlers::create::resolve_pre_event_namespaces(&app, &headers, &body.ids).await
    {
        if !consolidate_namespaces.contains(&ns) {
            consolidate_namespaces.push(ns);
        }
    }
    if let Some(resp) = crate::handlers::create::http_pre_event_gate(
        crate::hooks::HookEvent::PreConsolidate,
        consolidate_namespaces,
        serde_json::json!({ "ids": body.ids, "namespace": body.namespace }),
    ) {
        return resp;
    }
    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the caller-scoped source reads/consumption below. Consolidation reads
    // the source rows through the #910 caller-keyed visibility filter and
    // hard-DELETE-merges them, so under `enforce` a shared-key `Claimed`
    // caller forging `X-Agent-Id: <victim>` could otherwise read + consume the
    // victim's private rows; refuse it here. Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "consolidate_memories",
    ) {
        return resp;
    }
    // v0.7.0 L7 — materialize the summary up front so the downstream
    // validation + storage paths see a concrete `&str`. When the caller
    // supplied one, use it verbatim; when absent, ask the LLM (matching
    // the MCP `handle_consolidate` auto-summary contract); when neither
    // is available, synthesise a deterministic concat of the source
    // titles so the row still lands rather than 422'ing on a wire-shape
    // mismatch S51 has tripped on.
    // QC P1 fix (2026-05-20): resolve the caller principal from
    // headers so the SAL #910 scope=private visibility filter
    // applies to the source-id reads (consolidation can only access
    // memories the caller owns or that are scope=shared/public).
    // The helper takes `&str` (agent id) rather than the typed
    // `CallerContext` so non-sal builds compile without conditional
    // gating.
    // #9616 — an unusable header is the named 400, never the
    // `anonymous:invalid` sentinel principal.
    let consolidate_caller_principal = match crate::handlers::caller_identity::http_caller(&headers)
    {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    // v1.0.0 #3380 — the #905 body-vs-header `agent_id` spoof guard is hoisted
    // to HERE, ahead of the request-shape validation and the source gate below.
    // It is an AUTHENTICATION check: a caller presenting a body principal that
    // disagrees with its authenticated header must be refused 403 before the
    // handler reads any data, and before any refusal that depends on what the
    // store contains. Pre-#3380 it sat after the summary was materialised, so
    // once the source gate landed in front of it a spoofed request whose source
    // ids do not resolve answered 400 (sources) instead of 403 (spoof) — the
    // wrong reason, and a weaker one. Hoisting it also means a spoofed request
    // never reaches the substrate at all.
    // #905 (security-high, 2026-05-19) — sibling of #874/#901. The
    // pre-#905 path passed `body.agent_id` as the first arg to
    // `resolve_http_agent_id` which gives caller-controlled body the
    // PRECEDENCE over the authenticated `X-Agent-Id` header. An
    // attacker authenticated as `bob` could call
    // `POST /api/v1/consolidate` with `body.agent_id="alice"` and
    // the new consolidated row would be stamped with
    // `consolidator_agent_id="alice"` — a provenance lie that also
    // breaks the cross-tenant tracking the K9 governance walk leans
    // on. Header-only authentication now; body.agent_id (if present)
    // must match the authenticated caller else 403.
    let consolidator_agent_id = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    if let Some(claimed) = body.agent_id.as_deref()
        && claimed != consolidator_agent_id
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": crate::errors::msg::AGENT_ID_BODY_MISMATCH})),
        )
            .into_response();
    }

    // v1.0.0 #3380 — refuse a malformed REQUEST before any paid model call
    // (MCP parity: the summary-independent half of the validator).
    if let Err(e) = validate::RequestValidator::validate_consolidate_request(
        &body.ids,
        &body.title,
        &body.namespace,
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    // #3380 — gate EVERY source through the caller-scoped read + ownership
    // predicate, UNCONDITIONALLY. Pre-fix the sources were only ever fetched
    // when the caller omitted `summary`, so a caller who SUPPLIED one consumed
    // the victim's rows having performed no source read at all. Resolved once
    // here and reused for the model pairs below, so the rows the gate admitted
    // are exactly the rows the model sees and the merge consumes.
    let consolidate_sources = match gate_consolidate_sources(
        &app,
        &body.ids,
        &consolidate_caller_principal,
        Some(&body.namespace),
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let summary = match body.summary.clone() {
        Some(s) if !s.is_empty() => s,
        _ => {
            // #8443 - owner is the authenticated caller; foreign rows labelled.
            let (_, pairs) = crate::role_grounding::summary_inputs_for(
                &consolidate_sources,
                Some(consolidate_caller_principal.as_str()),
            );
            let owner = Some(consolidate_caller_principal.clone());
            match resolve_consolidate_summary(&app, owner, pairs).await {
                Ok(s) => s,
                Err(resp) => return resp,
            }
        }
    };

    if let Err(e) = validate::RequestValidator::validate_consolidate(
        &body.ids,
        &body.title,
        &summary,
        &body.namespace,
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let tier = body.tier.unwrap_or(Tier::Long);
    let source_ids = body.ids.clone();

    // v0.7.0 Wave-3 Continuation 3 (Phase 14) — postgres-backed daemons
    // route through the SAL trait. Returns a structured 201/error envelope
    // that mirrors the sqlite path; the cross-namespace
    // `memory_consolidated` event + federation fanout are both
    // sqlite-only features (the sqlite branch below preserves them).
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(&consolidator_agent_id);
        // #1795 (5-agent vote 4d3ea1c5) — enforce the per-agent daily write
        // quota for the one net-new consolidated memory on the postgres tenant
        // path (the SAL `consolidate` only RECORDS). Mirrors the sqlite branch's
        // `check_and_record` charge; the curator ConsolidationPass (for_admin)
        // never reaches this handler.
        let consolidate_quota_bytes =
            i64::try_from(body.title.len() + summary.len()).unwrap_or(i64::MAX);
        if let Err(e) = app
            .store
            .check_memory_quota(&ctx, &body.namespace, 1, consolidate_quota_bytes)
            .await
        {
            return store_err_to_response(e);
        }
        // #2860 (5-agent vote `4d3ea1c5`) — federated path: author the
        // substrate-DERIVED row as the daemon's federation identity so it
        // self-relays past strict write-sig (postgres twin of the sqlite
        // branch's `author_id`). The `for_agent` ctx (source-read visibility /
        // IDOR) is UNCHANGED — only the recorded author moves.
        let pg_author_id = match app.federation.as_ref().as_ref() {
            Some(f) => f.sender_agent_id.clone(),
            None => consolidator_agent_id.clone(),
        };
        let new_id = match app
            .store
            .consolidate(
                &ctx,
                &body.ids,
                &body.title,
                &summary,
                &body.namespace,
                &tier,
                crate::db::CONSOLIDATION_SOURCE,
                &pg_author_id,
            )
            .await
        {
            Ok(new_id) => new_id,
            // #3014 — 403 ATTESTATION_FAILED under global-strict (parity with
            // the store path); otherwise the typed StoreError mapping.
            Err(e) => {
                return crate::handlers::errors::attestation_refused_response(&e.to_string())
                    .unwrap_or_else(|| store_err_to_response(e));
            }
        };
        // #1552 / #2860 — federation fanout parity (shared `consolidate_fanout`
        // helper). The SAL-ported postgres branch previously returned here
        // WITHOUT broadcasting; now it reads the substrate-authored row back
        // through the trait, FINALIZES it (best-effort daemon `write_signature`
        // + tenant/summary provenance, persisted via `set_row_metadata` so the
        // stored row byte-matches the broadcast copy), and broadcasts it + its
        // source disposition + `derived_from` lineage — the postgres twin of the
        // sqlite branch below. A read-back failure logs + falls through to the
        // success envelope (catch-up reconciles peers).
        let mut receipt = json!({
            "id": new_id,
            (field_names::CONSOLIDATED): body.ids.len(),
            "summary": summary,
            // v0.7.0 L7-followup — also emit the materialised summary
            // as `content` and inside a nested `memory` object so the
            // S51 scenario reader (which falls through
            // `cbody.get("summary") or cbody.get("content") or
            // (cbody.get("memory") or {}).get("content")` under a
            // ternary that requires `memory` to be a dict) sees a
            // non-empty string regardless of which branch its
            // operator precedence resolves to. Without the `memory`
            // dict the whole expression collapses to `""` even
            // though `summary` is set — see
            // `scenarios/51_autonomous_tier_suite.py:140-145`.
            "content": summary,
            "memory": {
                "id": new_id,
                "title": body.title,
                "content": summary,
                "namespace": body.namespace,
            },
            (field_names::STORAGE_BACKEND): "postgres",
        });
        if app.federation.is_some() {
            // #2860 — the consolidated row is now owned by `pg_author_id` (the
            // substrate sender), so read it back AS the author: the `for_agent`
            // tenant `ctx` would visibility-filter the sender-owned row to
            // NotFound. The source reads stay on the tenant `ctx`.
            let author_ctx = crate::store::CallerContext::for_agent(&pg_author_id);
            // #9057 — a read-back failure is the exact 202 naming
            // FANOUT_READBACK_FAILED (pre-fix it fell through to a bare 201).
            let mut mem = match app.store.get(&author_ctx, &new_id).await {
                Ok(mem) => mem,
                Err(e) => {
                    // #8741 round 1 (sec-F4) — stable code only on the wire.
                    tracing::error!("consolidate(pg): read-back of {new_id} failed: {e}");
                    let detail = format!("{}: {new_id}", super::fed_fanout::FANOUT_READBACK_FAILED);
                    return consolidate_not_delivered(receipt, &local_write_failed(detail));
                }
            };
            // Shared, unit-tested finalize+disposition (SAL twin of the sqlite
            // branch's `sqlite_finalize_and_disposition`).
            let disp =
                match crate::handlers::consolidate_federation::store_finalize_and_disposition(
                    app.store.as_ref(),
                    &ctx,
                    &mut mem,
                    &source_ids,
                    &pg_author_id,
                    &consolidator_agent_id,
                    body.summary.as_deref(),
                )
                .await
                {
                    Ok(d) => d,
                    Err(e) => {
                        // #3238 / #9057 — fail-closed: no peer effect, and the
                        // exact code (e.g. CONSOLIDATE_TOMBSTONE_MISSING) on a 202
                        // instead of a success-shaped 201.
                        tracing::error!("consolidate(pg): finalize failed (no fanout): {e}");
                        let detail =
                            crate::handlers::consolidate_federation::finalize_detail(&e, &mem.id);
                        return consolidate_not_delivered(receipt, &local_write_failed(detail));
                    }
                };
            if let Err(resp) =
                consolidate_fanout(app.federation.as_ref().as_ref(), &mem, &disp, &mut receipt)
                    .await
            {
                return resp;
            }
        }
        return (StatusCode::CREATED, Json(receipt)).into_response();
    }

    let lock = app.db.lock().await;
    // #1788 (5-agent vote 4d3ea1c5) — charge the per-agent daily write quota
    // for the one net-new consolidated memory. consolidate is a tenant-facing
    // authoring write (mints a fresh attributable row), gated like the
    // single-write create handler; the curator/autonomy ConsolidationPass
    // (SAL + for_admin ai:curator) is intentionally exempt. Refund on failure.
    let consolidate_quota_op = crate::quotas::QuotaOp::Memory {
        bytes: i64::try_from(body.title.len() + summary.len()).unwrap_or(i64::MAX),
    };
    if !consolidator_agent_id.is_empty() {
        if let Err(e) = crate::storage::quotas_sqlite::check_and_record(
            &lock.0,
            &consolidator_agent_id,
            &body.namespace,
            consolidate_quota_op,
        ) {
            return match e {
                crate::quotas::QuotaCheckError::Quota(qe) => {
                    crate::handlers::errors::quota_exceeded_response(&qe)
                }
                crate::quotas::QuotaCheckError::Sql(se) => {
                    tracing::error!("consolidate quota substrate error: {se}");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": crate::errors::msg::QUOTA_CHECK_FAILED})),
                    )
                        .into_response()
                }
            };
        }
    }
    // #2121 / #2860 — a NON-federated tenant HTTP consolidate stays tenant-
    // authored + never substrate-authored (byte-identical single-node
    // behaviour). On the FEDERATED path (#2860, 5-agent vote `4d3ea1c5`,
    // decision memory `8b428944`) the substrate-DERIVED row is authored as the
    // daemon's federation identity (`fed.sender_agent_id`) — the substrate that
    // ran the derivation and HOLDS the signing key — so it SELF-RELAYS past the
    // strict per-write attestation gate (`require = strict && attribute !=
    // sender` is false) and can land `agent_attested` where the daemon key is
    // enrolled. Quota is still charged to the INVOKING tenant above; the tenant
    // is retained as provenance by the federated finalize below. This mirrors
    // the already-converging curator `ConsolidationPass` (author = `AI_CURATOR`
    // substrate sentinel). `substrate_authored` stays `false` for cross-backend
    // parity: the postgres SAL `consolidate` derives it from
    // `ctx.bypass_visibility` (`false` for the `for_agent` tenant ctx we must
    // NOT relax — it gates the source-read visibility / IDOR), so the sqlite
    // path mirrors that, and the `AI_MEMORY_REQUIRE_WHY_TRACE=1` gate applies
    // IDENTICALLY on both backends (a why_trace-less federated consolidation is
    // refused on both, never stamped-and-passed on one).
    let fed_enabled = app.federation.is_some();
    let author_id = match app.federation.as_ref().as_ref() {
        Some(f) => f.sender_agent_id.clone(),
        None => consolidator_agent_id.clone(),
    };
    let consolidate_result = db::consolidate(
        &lock.0,
        &body.ids,
        &body.title,
        &summary,
        &body.namespace,
        &tier,
        crate::db::CONSOLIDATION_SOURCE,
        &author_id,
        false,
    );
    // #1788 — refund the quota charge if the consolidate write failed (mirrors
    // the single-write refund_op path). Best-effort; done inside the lock.
    if consolidate_result.is_err() && !consolidator_agent_id.is_empty() {
        if let Err(re) = crate::quotas::refund_op(
            &lock.0,
            &consolidator_agent_id,
            &body.namespace,
            consolidate_quota_op,
        ) {
            crate::quotas::log_refund_op_failed(&consolidator_agent_id, &re);
        }
    }
    // Read the newly consolidated memory back so we can fanout — must do
    // this inside the same lock window because db::consolidate deletes (or,
    // under the tombstone disposition, retains) the source rows as part of
    // its transaction.
    let mut new_mem = match &consolidate_result {
        Ok(new_id) => db::get(&lock.0, new_id).ok().flatten(),
        Err(_) => None,
    };
    // v0.6.4-017 — G9 HTTP webhook parity. Fire `memory_consolidated`
    // after db::consolidate commits (mirrors mcp.rs:2723). The new
    // memory's id goes in the outer envelope; source ids in details.
    if let Ok(new_id) = &consolidate_result {
        let details = serde_json::to_value(crate::subscriptions::ConsolidatedEventDetails {
            source_ids: source_ids.clone(),
            source_count: source_ids.len(),
        })
        .ok();
        crate::subscriptions::dispatch_event_with_details(
            &lock.0,
            crate::subscriptions::webhook_events::MEMORY_CONSOLIDATED,
            new_id,
            &body.namespace,
            Some(&consolidator_agent_id),
            &lock.1,
            details,
        );
    }
    // #2860 — on the FEDERATED path, finalize the substrate-authored row
    // (best-effort daemon `write_signature` + tenant/summary provenance) and
    // prepare the lineage disposition to broadcast, all while the lock is held
    // so the tombstoned source rows + `derived_from` edges are read consistently.
    // The finalize+disposition logic is the shared, unit-tested helper (its
    // postgres twin `store_finalize_and_disposition` runs the identical body
    // through the SAL trait, so the two backends cannot drift).
    // #9057 — `Err(detail)` carries the exact code of a federated finalize
    // or read-back failure; it fans out NOTHING (the pre-fix fallback fanned
    // out hard deletions of the sources the origin had only tombstoned).
    let disposition: Result<
        Option<crate::handlers::consolidate_federation::FanoutDisposition>,
        String,
    > = match (fed_enabled, &consolidate_result, new_mem.as_mut()) {
        (false, _, _) | (true, Err(_), _) => Ok(None),
        (true, Ok(_), Some(mem)) => {
            crate::handlers::consolidate_federation::sqlite_finalize_and_disposition(
                &lock.0,
                mem,
                &source_ids,
                &author_id,
                &consolidator_agent_id,
                body.summary.as_deref(),
            )
            .map(Some)
            .inspect_err(|e| {
                // #3238 — fail-closed: do NOT fanout a row whose origin
                // persist / tombstone read failed.
                tracing::error!("consolidate: finalize failed (no fanout): {e}");
            })
        }
        (true, Ok(new_id), None) => Err(format!(
            "{}: {new_id}",
            super::fed_fanout::FANOUT_READBACK_FAILED
        )),
    };
    // Drop DB lock before fanning out — peers POST back to our sync_push
    // and we'd deadlock on the shared Mutex if we held it.
    drop(lock);
    match consolidate_result {
        Ok(new_id) => {
            // v0.6.2 (#326) / #1552 / #2860: propagate the consolidation + its
            // source disposition + `derived_from` lineage to peers so the mesh
            // reaches the same terminal state (shared `consolidate_fanout`).
            let mut receipt = json!({
                "id": new_id,
                (field_names::CONSOLIDATED): body.ids.len(),
                "summary": summary,
                // v0.7.0 L7-followup — see postgres branch above for
                // the rationale. Mirroring `content` and a nested
                // `memory` dict here keeps both backends emitting the
                // same wire shape so S51 passes regardless of whether
                // the daemon is sqlite- or postgres-backed.
                "content": summary,
                "memory": {
                    "id": new_id,
                    "title": body.title,
                    "content": summary,
                    "namespace": body.namespace,
                },
            });
            match (disposition, new_mem) {
                (Ok(Some(disp)), Some(mem)) => {
                    if let Err(resp) = consolidate_fanout(
                        app.federation.as_ref().as_ref(),
                        &mem,
                        &disp,
                        &mut receipt,
                    )
                    .await
                    {
                        return resp;
                    }
                }
                (Err(detail), _) => {
                    return consolidate_not_delivered(receipt, &local_write_failed(detail));
                }
                // Federation off (or Ok(Some) with no row, unreachable by
                // the match above): the local 201.
                _ => {}
            }
            (StatusCode::CREATED, Json(receipt)).into_response()
        }
        // #3014 — 403 ATTESTATION_FAILED under global-strict (parity with the
        // store path); otherwise the sanitized 500.
        Err(e) => crate::handlers::errors::attestation_refused_response(&e.to_string())
            .unwrap_or_else(|| crate::handlers::errors::handler_error_500(&e)),
    }
}
