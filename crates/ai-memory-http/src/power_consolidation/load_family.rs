// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Family-tagged memory listing HTTP handler (`load_family_handler`)
//! and its shared SAL store helper (`load_family_rows_via_store`).

#![allow(clippy::too_many_lines)]

use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use serde_json::json;

use crate::handlers::AppState;
use crate::handlers::identity_binding::IdentityHeaders;
#[cfg(feature = "sal")]
use crate::handlers::{MAX_BULK_SIZE, StorageBackend, store_err_to_response};
#[cfg(feature = "sal")]
use crate::models::Memory;
use crate::profile::Family;
use crate::validate;

/// Request body for `POST /api/v1/memory_load_family`.
#[derive(serde::Deserialize)]
pub struct LoadFamilyBody {
    /// One of: core, lifecycle, graph, governance, power, meta,
    /// archive, other. Validated against [`Family::all`].
    pub family: String,
    /// Optional namespace narrowing. When omitted the scan spans every
    /// namespace, matching the MCP tool's "no namespace = all" rule.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Top-K cap. Default 20, clamped to `[1, 100]` for response-budget
    /// reasons (mirroring `handle_load_family`).
    #[serde(default)]
    pub k: Option<u64>,
}

/// `POST /api/v1/memory_load_family` — return the top-K recent +
/// high-priority memories tagged with the requested family.
///
/// Wire shape:
/// - request: `{family, namespace?, k?}`
/// - response 200: `{family, namespace, k, count, memories: [..]}`
/// - response 400: unknown family / bad namespace
pub async fn load_family_handler(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<LoadFamilyBody>,
) -> impl IntoResponse {
    use std::str::FromStr;

    let family = match Family::from_str(&body.family) {
        Ok(f) => f,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": e.to_string()})),
            )
                .into_response();
        }
    };
    if let Some(ref ns) = body.namespace
        && let Err(e) = validate::validate_namespace(ns)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }

    // #2137 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the caller is resolved from `X-Agent-Id` for the `scope=private`
    // family-tagged read below. Pre-fix, a shared-transport-key caller forging
    // `X-Agent-Id: <victim>` resolved `caller=victim` and read the victim's
    // private family-tagged content (memory_smart_load wraps this handler, so
    // both routes are closed here). Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "load_family",
    ) {
        return resp;
    }

    let k_raw = body.k.unwrap_or(20);
    let k = usize::try_from(k_raw).unwrap_or(usize::MAX).clamp(1, 100);
    let family_name = family.name();

    // v0.7.0 Wave-3 / v1.0.0 #2580 — postgres path.
    //
    // Pre-#2580 this pulled `MAX_BULK_SIZE` (=1000) FULL rows regardless of
    // `k` and filtered them on `metadata.family` in Rust, because the SAL
    // `Filter` had no metadata axis. Measured on the 8k-row Atlas corpus:
    // ~982 kB of content+metadata moved per call to return ZERO rows,
    // 54.3 ms p50 — the slowest surface on the postgres backend, on an
    // ALWAYS-ON core-profile tool.
    //
    // The predicate now rides the SAL `Filter::metadata_eq` axis into the
    // SAME hardened `list` query (see `crate::store::MetadataEq`), served
    // by the pre-existing `memories_metadata_gin` index. Two properties are
    // load-bearing and deliberately NOT traded away for the speed:
    //
    //  1. FAIL-CLOSED RE-CHECK. The in-process `metadata.family` predicate
    //     is RETAINED (`MetadataEq::matches`), mirroring the belt-and-
    //     suspenders `is_visible_to_caller` re-apply inside
    //     `PostgresStore::list`. The pushdown can therefore only ever
    //     NARROW: an adapter that ignored the axis would degrade to fewer
    //     results, never widen the set with rows the caller did not ask
    //     for.
    //  2. NEVER FEWER RESULTS THAN PRE-#2580. The fast path asks for
    //     exactly `k` rows, but the SAL `list` applies the strictly-NARROWER
    //     Rust `is_visible_to_caller` (the #1921 team/unit/org subtree gate
    //     has no SQL twin in the `$6` clause) AFTER the SQL `LIMIT`, so a
    //     bare `LIMIT k` could under-return where the old 1000-row window
    //     did not. When the narrowed set is short of `k` we therefore
    //     re-ask at the historical `MAX_BULK_SIZE` window. That escalated
    //     answer is a strict SUPERSET of the pre-#2580 answer: restricting
    //     the ordering to family-tagged rows can only move a family row UP
    //     in rank, so every family row inside the old top-1000 is inside
    //     the new top-1000 — and family rows the old code silently dropped
    //     past rank 1000 (a real pre-existing under-return on namespaces
    //     larger than 1000 rows, which sqlite never had) are now returned.
    //
    // Cost of the escalation is bounded by TWO round trips, and the second
    // one transfers only family-tagged rows — in the measured zero-match
    // case both queries move zero rows.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let filtered = match load_family_rows_via_store(
            &app,
            &headers,
            family_name,
            body.namespace.as_deref(),
            k,
        )
        .await
        {
            Ok(rows) => rows,
            Err(resp) => return resp,
        };
        let count = filtered.len();
        return Json(json!({
            "family": family_name,
            "namespace": body.namespace,
            "k": k,
            "count": count,
            "memories": filtered,
        }))
        .into_response();
    }

    // Sqlite path — reuse the MCP `handle_load_family` SQL verbatim by
    // calling it through with the same parameter shape (a `Value`).
    //
    // #1555 — resolve the caller from headers and pass it so the SAME
    // scope=private visibility filter the postgres branch gets via the SAL
    // `list` applies on the sqlite (default) backend too. Without this the
    // multi-tenant HTTP daemon leaked other tenants' private family-tagged
    // rows in a shared namespace. Reuses the shared `resolve_caller_agent_id`
    // helper (non-sal-safe; the postgres branch's `http_caller_ctx` is sal-gated
    // and unavailable on this default-backend path) — the anonymous-fallback
    // handling lives inside it, not duplicated here. #9616 — a resolution
    // error is the named 400, never the empty principal.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    let lock = app.db.lock().await;
    let params = json!({
        "family": family_name,
        "namespace": body.namespace,
        "k": k,
    });
    match crate::mcp::handle_load_family(&lock.0, &params, Some(caller.as_str())) {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e}))).into_response(),
    }
}

/// #3064 lane L-PGP family F2 — the POSTGRES family-tagged read, extracted
/// from [`load_family_handler`] so `memory_smart_load`'s postgres branch
/// (`crate::handlers::route_1111::handle_smart_load_http`) reuses the SAME
/// SAL dispatch instead of a second copy that could drift on the visibility
/// filter, the fail-closed re-check, or the escalation window.
///
/// Pre-#2580 the caller pulled `MAX_BULK_SIZE` (=1000) FULL rows regardless of
/// `k` and filtered them on `metadata.family` in Rust, because the SAL
/// `Filter` had no metadata axis. Measured on the 8k-row Atlas corpus:
/// ~982 kB of content+metadata moved per call to return ZERO rows,
/// 54.3 ms p50 — the slowest surface on the postgres backend, on an
/// ALWAYS-ON core-profile tool.
///
/// The predicate rides the SAL `Filter::metadata_eq` axis into the
/// SAME hardened `list` query (see `crate::store::MetadataEq`), served
/// by the pre-existing `memories_metadata_gin` index. Two properties are
/// load-bearing and deliberately NOT traded away for the speed:
///
///  1. FAIL-CLOSED RE-CHECK. The in-process `metadata.family` predicate
///     is RETAINED (`MetadataEq::matches`), mirroring the belt-and-
///     suspenders `is_visible_to_caller` re-apply inside
///     `PostgresStore::list`. The pushdown can therefore only ever
///     NARROW: an adapter that ignored the axis would degrade to fewer
///     results, never widen the set with rows the caller did not ask for.
///  2. NEVER FEWER RESULTS THAN PRE-#2580. The fast path asks for
///     exactly `k` rows, but the SAL `list` applies the strictly-NARROWER
///     Rust `is_visible_to_caller` (the #1921 team/unit/org subtree gate
///     has no SQL twin in the `$6` clause) AFTER the SQL `LIMIT`, so a
///     bare `LIMIT k` could under-return where the old 1000-row window
///     did not. When the narrowed set is short of `k` we therefore
///     re-ask at the historical `MAX_BULK_SIZE` window.
///
/// QC P1 fix (2026-05-20): load_family lists every memory in the namespace
/// tagged with a `family` metadata field. With `for_admin` this leaked
/// scope=private memories of other tenants in the same namespace. The caller
/// is resolved from headers so the SAL visibility filter naturally limits the
/// result set to the caller's own memories (+ scope=shared/public, which the
/// filter passes through).
///
/// Returns the visibility-filtered, family-tagged rows truncated to `k`, or
/// the typed store-error response the caller must return verbatim.
#[cfg(feature = "sal")]
pub(crate) async fn load_family_rows_via_store(
    app: &AppState,
    headers: &axum::http::HeaderMap,
    family_name: &str,
    namespace: Option<&str>,
    k: usize,
) -> Result<Vec<Memory>, axum::response::Response> {
    let family_eq = crate::store::MetadataEq::new(crate::META_KEY_FAMILY, family_name);
    let build_filter = |limit: usize| {
        let mut __f = crate::store::Filter::default();
        __f.namespace = namespace.map(str::to_string);
        __f.tier = None;
        __f.tags_any = Vec::new();
        __f.agent_id = None;
        __f.since = None;
        __f.until = None;
        __f.valid_at = None;
        __f.limit = limit;
        __f.// #1876 — load_family listing serves the first window.
        offset = 0;
        __f.// #2167 — load_family listing never runs the recall space gate.
        active_embedding_space = None;
        __f.// #2580 — GIN-served pushdown of the family predicate.
        metadata_eq = Some(family_eq.clone());
        __f.// #3185/#3127 — keyword-search-only axis; list ignores it.
        source_uri = None;
        __f.// Recall-hybrid only; list ignores it (default false).
        skip_access_ledger = false;
        __f
    };
    let ctx = crate::handlers::parity::http_caller_ctx_checked(headers, None)?;
    let narrow = |rows: Vec<Memory>| -> Vec<Memory> {
        let mut kept: Vec<Memory> = rows
            .into_iter()
            .filter(|m| {
                family_eq.matches(m)
                    && crate::visibility::is_readable_on_query(
                        m,
                        Some(ctx.effective_principal()),
                        namespace,
                    )
            })
            .collect();
        // priority DESC, updated_at DESC, id ASC (mirrors handle_load_family
        // + the #2602/#2615 `store::list` tiebreak). `sort_by` is stable, so
        // this in-process sort inherits determinism only IMPLICITLY from the
        // already-ordered `store.list` result; an explicit `id` tiebreak
        // makes this call site a self-contained total order rather than one
        // that silently depends on an upstream invariant holding.
        kept.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| b.updated_at.cmp(&a.updated_at))
                .then_with(|| a.id.cmp(&b.id))
        });
        kept
    };
    let mut filtered = match app.store.list(&ctx, &build_filter(k)).await {
        Ok(rows) => narrow(rows),
        Err(e) => return Err(store_err_to_response(e)),
    };
    if filtered.len() < k {
        filtered = match app.store.list(&ctx, &build_filter(MAX_BULK_SIZE)).await {
            Ok(rows) => narrow(rows),
            Err(e) => return Err(store_err_to_response(e)),
        };
    }
    filtered.truncate(k);
    Ok(filtered)
}
