// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Recall HTTP handlers — `/api/v1/recall` GET + POST + the inner
//! response-builder + the request-scope-defaulter helper.
//!
//! Extracted from [`super::http`] under issue #650 follow-up 2. The
//! handler bodies are unchanged; only the module-routing import surface
//! moved. Wire compatibility preserved via `pub use recall::*` in
//! [`super`].
//!
//! Decomposed into cohesive private submodules under #10749 Phase 3B:
//! - `common` — shared execution parameters, rerank wrapper, metadata fold,
//!   and ledger-reader binding helpers.
//! - `postgres` — Postgres SAL recall execution branch (`#[cfg(feature = "sal")]`).
//! - `sqlite` — SQLite WAL read-pool + HNSW + writer-ledger execution branch.
//! - `issue_1691_rerank_tests` — unit tests for rerank gating and ledger binding.

#![allow(clippy::too_many_lines)]

mod common;
#[cfg(test)]
mod issue_1691_rerank_tests;
#[cfg(feature = "sal")]
mod postgres;
mod sqlite;

use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde_json::json;

use crate::handlers::identity_binding::IdentityHeaders;
use crate::models::{RecallBody, RecallQuery, RecallRequest};
use crate::validate;

use super::AppState;
#[cfg(feature = "sal")]
use super::StorageBackend;

/// v1.0.0 #3366 — refuse a non-RFC3339 `since`/`until` at both HTTP
/// recall entries so a malformed bound is a 400, not a silent TEXT
/// mis-filter. Shared by GET and POST.
fn reject_malformed_created_at_bounds(req: &RecallRequest) -> Option<axum::response::Response> {
    for (field, value) in [
        ("since", req.since.as_deref()),
        ("until", req.until.as_deref()),
    ] {
        if let Some(v) = value
            && let Err(e) = validate::validate_rfc3339_timestamp(field, v)
        {
            return Some(
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": crate::errors::msg::invalid(field, e)})),
                )
                    .into_response(),
            );
        }
    }
    None
}

/// v1.0.0 #3366 — bind the fixed-width UTC form (micros + `Z`) so an
/// RFC3339 offset is compared as an instant, not as TEXT bytes.
fn canonicalize_created_at_bounds_in_place(req: &mut RecallRequest) {
    if let Some(s) = req.since.take() {
        req.since = Some(validate::canonical_rfc3339(&s));
    }
    if let Some(u) = req.until.take() {
        req.until = Some(validate::canonical_rfc3339(&u));
    }
}

/// v0.7.0 (issue #518) — when `session_default == true` AND the
/// caller omitted a given filter axis, splice in the configured
/// `[agents.defaults.recall_scope]` value IN-PLACE on the canonical
/// [`RecallRequest`] DTO. Returns the spliced `recall_scope_tier`
/// (which has no field on the DTO — it's a postgres-SAL-only filter
/// applied via `Filter.tier`) so the postgres branch in
/// [`recall_response`] can consume it without re-reading the
/// `app.recall_scope` state.
///
/// Resolution: explicit args > recall_scope defaults > compiled
/// defaults.
///
/// #967 — replaces the legacy `apply_recall_scope_defaults` that
/// returned a `(namespace, since, tier, limit)` tuple. Mutating
/// the DTO in place keeps the (already-marshalled) request shape
/// authoritative through the rest of the handler.
fn splice_recall_scope_into(req: &mut RecallRequest, app: &AppState) -> Option<String> {
    let want_splice = req.session_default.unwrap_or(false);
    let scope_opt: Option<&crate::config::RecallScope> = if want_splice {
        app.recall_scope.as_ref().as_ref()
    } else {
        None
    };

    if req.namespace.is_none() {
        req.namespace = scope_opt
            .and_then(|s| s.namespaces.as_ref())
            .and_then(|v| v.first())
            .cloned();
    }

    if req.since.is_none() {
        req.since = scope_opt.and_then(|s| {
            s.since.as_deref().and_then(|d| {
                crate::config::parse_duration_string(d).map(|dur| {
                    let cutoff = chrono::Utc::now() - dur;
                    cutoff.to_rfc3339()
                })
            })
        });
    }

    let tier = scope_opt.and_then(|s| s.tier.clone());

    if req.limit.is_none()
        && let Some(v) = scope_opt.and_then(|s| s.limit)
    {
        req.limit = Some(i64::from(v));
    }

    tier
}

pub async fn recall_memories_get(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Query(p): Query<RecallQuery>,
) -> impl IntoResponse {
    // #967 — marshal once into the canonical `RecallRequest`. The
    // entry handler still gates on `context` (or its aliases) being
    // non-empty BEFORE constructing the DTO so the typed
    // `400 BAD_REQUEST` envelope stays byte-stable with the v0.7.0
    // wire contract.
    //
    // Accept `context` (canonical), `query` (cert harness alias —
    // S79 uses `?query=…`), or `q` (search-style alias — the parity
    // suite uses `?q=…`). Cert oracles continue to work.
    //
    // #869 audit (Category B — safe default): empty `String` collapses
    // straight into the `is_empty()` guard below, which returns a typed
    // 400 with "context (or query) is required".
    let mut req = RecallRequest::from_http_query(&p);
    if req.context.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "context (or query) is required"})),
        )
            .into_response();
    }
    // Phase P6 (R1): `budget_tokens=0` is now a valid request meaning
    // "return zero memories" — see `db::apply_token_budget`. The
    // earlier Ultrareview #348 hard-reject is replaced by always
    // round-tripping the requested budget in the response so a
    // genuinely buggy uninitialised counter is still observable.
    if let Some(ref a) = req.as_agent
        && let Err(e) = validate::validate_namespace(a)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("as_agent", e)})),
        )
            .into_response();
    }
    // v1.0.0 #1834 — RFC3339-validate the claim-bitemporal AS-OF at the entry
    // handler (recall_response returns a tuple and cannot surface a 400, so the
    // guard belongs here). A malformed value would otherwise mis-filter via the
    // lexicographic SQL compare.
    if let Some(ref v) = req.valid_at
        && let Err(e) = validate::validate_valid_at(v)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("valid_at", e)})),
        )
            .into_response();
    }
    // v1.0.0 #3366 — since/until TEXT bounds (same silent-mis-filter class).
    if let Some(resp) = reject_malformed_created_at_bounds(&req) {
        return resp;
    }
    // v1.0.1 #10741 — reject non-finite or negative `min_score` up front.
    if let Some(v) = req.min_score
        && let Err(e) = validate::validate_min_score(v)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("min_score", e)})),
        )
            .into_response();
    }
    // #1579 B4 — negotiate the response format BEFORE doing any work.
    // `json` (default) keeps the legacy envelope; `toon` /
    // `toon_compact` reuse the MCP TOON encoder; anything else is a
    // 400 with the SSOT message.
    let format = match crate::toon::WireFormat::parse_http(req.format.as_deref()) {
        Ok(f) => f,
        Err(e) => return crate::handlers::wire_format::invalid_format_response(&e),
    };
    // v0.7.0 (issue #518) — splice `[agents.defaults.recall_scope]`
    // when `session_default=true` AND the caller omitted the
    // matching filter axis. Resolution: explicit args win.
    let scope_tier = splice_recall_scope_into(&mut req, &app);
    canonicalize_created_at_bounds_in_place(&mut req);
    let kinds = p.resolved_kinds();
    // v0.7.0 ship-hardening (2026-05-19): resolve the caller principal
    // from the X-Agent-Id header (synthesizes anonymous on miss) so
    // the SAL visibility filter has the actual request principal.
    // Pre-fix the recall path hardcoded `"daemon"` as the caller,
    // which mismatched the per-request id stamped on every memory
    // and caused the #910 scope=private visibility filter to drop
    // every row the caller actually owned.
    let caller_principal = match crate::handlers::parity::resolve_caller_agent_id(
        None,
        &headers,
        req.as_agent.as_deref(),
    ) {
        Ok(p) => p,
        Err(e) => {
            return (axum::http::StatusCode::FORBIDDEN, Json(json!({"error": e}))).into_response();
        }
    };
    // #2044 (#2032-A / H1 IDOR) — per-agent-key identity gate on the RECALL
    // surface: under `enforce` a shared-key `Claimed` caller acting as a named
    // principal cannot recall the victim's scope=private rows.
    if let Some(resp) = crate::handlers::identity_binding::enforce_for_request(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        &caller_principal,
        "recall_memories_get",
    ) {
        return resp;
    }
    // #10646 (G-02) — fail-closed read-freeze gate when record-stop engaged with freeze_reads=true.
    if let Some(resp) = crate::handlers::record_stop_http::refuse_if_reads_frozen(&app).await {
        return resp;
    }
    // v0.7.x #1155 — Accept-Provenance header gates Gap 7 derived
    // decoration on the HTTP recall envelope. Default HTTP shape is
    // bare (v0.6.x backwards compat); the header opts callers into
    // the verbose decoration that already ships by default on MCP.
    let provenance_shape =
        crate::handlers::accept_provenance::resolve_for_request(req.verbose_provenance, &headers);
    let ledger_reader = common::bound_ledger_reader(&app, &headers, &caller_principal);
    recall_response(
        &app,
        &req,
        Some(caller_principal.as_str()),
        Some(ledger_reader),
        scope_tier.as_deref(),
        kinds.as_deref(),
        provenance_shape,
        format,
    )
    .await
}

pub async fn recall_memories_post(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<RecallBody>,
) -> impl IntoResponse {
    // #967 — same DTO marshal-once shape as the GET path; the body
    // `resolved_query` precedence (`context > query > q`) is
    // applied inside the constructor.
    let mut req = RecallRequest::from_http_body(&body);
    if req.context.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "context (or query) is required"})),
        )
            .into_response();
    }
    // Phase P6 (R1): `budget_tokens=0` is now a valid request — see
    // the matching note on the GET handler above.
    if let Some(ref a) = req.as_agent
        && let Err(e) = validate::validate_namespace(a)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("as_agent", e)})),
        )
            .into_response();
    }
    // v1.0.0 #1834 — RFC3339-validate the claim-bitemporal AS-OF (see GET path).
    if let Some(ref v) = req.valid_at
        && let Err(e) = validate::validate_valid_at(v)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("valid_at", e)})),
        )
            .into_response();
    }
    // v1.0.0 #3366 — since/until TEXT bounds (same silent-mis-filter class).
    if let Some(resp) = reject_malformed_created_at_bounds(&req) {
        return resp;
    }
    // v1.0.1 #10741 — reject non-finite or negative `min_score` up front.
    if let Some(v) = req.min_score
        && let Err(e) = validate::validate_min_score(v)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("min_score", e)})),
        )
            .into_response();
    }
    // #1579 B4 — same format negotiation as the GET path.
    let format = match crate::toon::WireFormat::parse_http(req.format.as_deref()) {
        Ok(f) => f,
        Err(e) => return crate::handlers::wire_format::invalid_format_response(&e),
    };
    // v0.7.0 (issue #518) — see GET handler for the resolution rule.
    let scope_tier = splice_recall_scope_into(&mut req, &app);
    canonicalize_created_at_bounds_in_place(&mut req);
    let kinds = body.resolved_kinds();
    // See GET handler for the caller-resolution rationale.
    let caller_principal = match crate::handlers::parity::resolve_caller_agent_id(
        None,
        &headers,
        req.as_agent.as_deref(),
    ) {
        Ok(p) => p,
        Err(e) => {
            return (axum::http::StatusCode::FORBIDDEN, Json(json!({"error": e}))).into_response();
        }
    };
    // #2044 (#2032-A / H1 IDOR) — per-agent-key identity gate (POST recall
    // parity with the GET surface).
    if let Some(resp) = crate::handlers::identity_binding::enforce_for_request(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        &caller_principal,
        "recall_memories_post",
    ) {
        return resp;
    }
    // #10646 (G-02) — fail-closed read-freeze gate when record-stop engaged with freeze_reads=true.
    if let Some(resp) = crate::handlers::record_stop_http::refuse_if_reads_frozen(&app).await {
        return resp;
    }
    // v0.7.x #1155 + #3029 — body `verbose_provenance` overrides Accept-Provenance header.
    let provenance_shape =
        crate::handlers::accept_provenance::resolve_for_request(req.verbose_provenance, &headers);
    let ledger_reader = common::bound_ledger_reader(&app, &headers, &caller_principal);
    recall_response(
        &app,
        &req,
        Some(caller_principal.as_str()),
        Some(ledger_reader),
        scope_tier.as_deref(),
        kinds.as_deref(),
        provenance_shape,
        format,
    )
    .await
}

/// v0.6.2 (S18): shared HTTP recall implementation. Uses `db::recall_hybrid`
/// (semantic + FTS adaptive blend) when the embedder is loaded — matching
/// how the MCP `memory_recall` handler wires recall at crate::mcp::handle_recall.
/// Gracefully falls back to `db::recall` (keyword-only) when the embedder
/// is not present or embedding the query fails. Closes the gap where the
/// HTTP surface was keyword-only regardless of server tier — scenario-18
/// surfaced the black-hole on peers that fanned out memories but never
/// exercised the semantic recall path.
///
/// v0.7.0 Wave-3 Continuation — when `app.storage_backend` is
/// `Postgres`, dispatch through `app.store.search` for keyword recall.
/// The full hybrid (FTS + semantic + adaptive blend + session-recency boost
/// + touch ops) pipeline remains sqlite-only in v0.7.0. #1691: the HTTP
/// surface now runs the autonomous-tier cross-encoder reranker on the
/// hybrid path (sqlite AND postgres SAL) when the resolved tier enables
/// the cross-encoder — the reranker is built at `serve` boot and read via
/// `app.runtime.reranker()`, so the envelope reports `hybrid+rerank`
/// exactly as the MCP/CLI recall paths do (closing the prior n23 gap).
/// Postgres deployments
/// fall back to keyword-only recall through the postgres `to_tsvector`
/// FTS surface, which is functionally equivalent for the keyword half
/// and surfaces a `mode=keyword` envelope so clients can detect the
/// degraded mode without an out-of-band feature probe.
/// #967 canonical-DTO entry. Pre-#967 this took 15 positional
/// args (one per wire field) — now takes a `&RecallRequest` plus
/// the three values the entry handler resolves OUTSIDE the wire
/// shape:
///
///  1. `caller_principal` — derived from the `X-Agent-Id` header
///     (v0.7.0 ship-hardening 2026-05-19, see comment below).
///  2. `recall_scope_tier` — spliced from `app.recall_scope.tier`
///     by the entry handler; has no DTO field because the wire
///     surface does not expose a `tier` filter directly (postgres
///     SAL path applies it via `Filter.tier`).
///  3. `kinds_filter` — the parsed `Vec<MemoryKind>` from the DTO's
///     `kinds: Option<KindsFilter>` field. Pre-parsing here keeps
///     the recall path free of `KindsFilter::parse()` churn on
///     every result-set iteration; the entry handler runs it once.
///
/// All other knobs (namespace, limit, tags, since/until, budget,
/// has_citations, source_uri_prefix, session_id, as_agent) come
/// off the DTO directly.
#[allow(clippy::too_many_arguments)]
async fn recall_response(
    app: &AppState,
    req: &RecallRequest,
    caller_principal: Option<&str>,
    ledger_reader: Option<&str>,
    recall_scope_tier: Option<&str>,
    kinds_filter: Option<&[crate::models::MemoryKind]>,
    // v0.7.x #1155 — operator opt-in gate for the Gap 7 derived
    // decoration on the HTTP envelope. Defaults to `Minimal`
    // (bare serde shape, v0.6.x backwards-compat default) when the
    // caller omits the `Accept-Provenance` header; flips to
    // `Verbose` (adds `confidence_tier`, `freshness_state`,
    // `latest_link_attest_level` per row) when the header is sent.
    // Asymmetry with MCP (which defaults to verbose=true) is
    // intentional and documented at
    // `src/handlers/accept_provenance.rs`.
    provenance_shape: crate::handlers::accept_provenance::ProvenanceShape,
    // #1579 B4 — negotiated response format (json default | toon |
    // toon_compact), parsed + validated by the entry handlers.
    format: crate::toon::WireFormat,
) -> axum::response::Response {
    let context = req.context.as_str();
    let limit = req.resolved_limit().min(50);
    let scope_agent = req.as_agent.as_deref();
    let confidence_tier_filter: Option<crate::models::ConfidenceTier> = req
        .confidence_tier
        .as_deref()
        .and_then(crate::models::ConfidenceTier::parse);
    let session_tracker = crate::reranker::global_session_recall_tracker();
    // `recall_scope_tier` is consumed only on the postgres SAL branch.
    // Suppress the unused-variable lint when the sal feature is off —
    // same idiom as `url_was_synthesized` in hook_subscribers.rs.
    #[cfg(not(feature = "sal"))]
    let _ = recall_scope_tier;
    // #1839 (TRACT-gap G31) — time the recall so the already-registered
    // `ai_memory_recall_latency_seconds` histogram (labeled by `mode`) is
    // actually observed instead of reporting permanent zeros. Observability
    // ONLY — no latency governor acts on it (that is the deferred G31 gap).
    let recall_started = std::time::Instant::now();
    // Embed the query BEFORE grabbing any DB lock — embed() is CPU-heavy
    // and holding the SQLite mutex across it serialises unrelated writes.
    // v1.0.0 #2577 — route through the ONE bounded funnel
    // (`recall_query_embedding`): process-local cache, then a
    // wall-clock budget, then degrade to keyword. The funnel owns the
    // WARN + the `ai_memory_recall_embed_degraded_total` counter, so a
    // slow provider bounds the read instead of hanging it (and, on the
    // HTTP daemon, instead of holding an admission permit for 30 s).
    // #4089 (rust-1.98 CONCURRENCY-22) — the funnel is synchronous
    // (CPU-bound forward / blocking HTTP), so run it on the blocking
    // pool, never inline on this worker.
    let query_emb: Option<std::sync::Arc<[f32]>> =
        super::embed_offload::recall_query_embedding_shared(
            app.embedder.as_ref().as_ref(),
            context,
        )
        .await;

    let params = common::RecallExecParams {
        req,
        limit,
        scope_agent,
        confidence_tier_filter,
        caller_principal,
        ledger_reader,
        #[cfg(feature = "sal")]
        recall_scope_tier,
        kinds_filter,
        provenance_shape,
        format,
        query_emb,
        session_tracker,
        recall_started,
    };

    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return postgres::execute_postgres_recall(app, params).await;
    }

    sqlite::execute_sqlite_recall(app, params).await
}
