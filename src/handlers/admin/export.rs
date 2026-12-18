// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;

use crate::models::field_names;
use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;

use crate::db;
use crate::models::Memory;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
#[cfg(feature = "sal")]
use crate::handlers::store_err_to_response;

/// v1.0.0 #3288 — query parameters of `GET /api/v1/export`. Both absent is
/// the legacy one-shot body (bounded by the page ceiling); either present is
/// paged mode. See [`crate::export_paging`].
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportQuery {
    /// Rows per page, `1..=max_page_size`.
    pub limit: Option<usize>,
    /// Opaque resume token from a previous page's `next_cursor`.
    pub cursor: Option<String>,
    /// #3427 — restrict the export to ONE namespace. Honoured on both
    /// backends, on the legacy body and on every page (pinned in the cursor);
    /// echoed back as `namespace` so the operator holding the file can see
    /// the scope that was applied. Unknown query parameters are refused
    /// (`deny_unknown_fields`): a parameter that claims to bound an egress
    /// and does not is worse than no parameter, so silence is never an
    /// option here.
    pub namespace: Option<String>,
}

/// v1.0.0 #3288 — a 400 for paging parameters the export cannot serve.
fn export_mode_error_response(
    e: &crate::export_paging::ExportModeError,
) -> axum::response::Response {
    use crate::errors::error_codes;
    use crate::export_paging::ExportModeError;
    let body = match e {
        ExportModeError::LimitOutOfRange { max } => json!({
            "error": format!("export limit must be between 1 and {max}"),
            "code": error_codes::EXPORT_LIMIT_OUT_OF_RANGE,
            "max": max,
        }),
        ExportModeError::Cursor(c) => json!({
            "error": c.to_string(),
            "code": error_codes::EXPORT_CURSOR_INVALID,
        }),
    };
    (StatusCode::BAD_REQUEST, Json(body)).into_response()
}

/// v1.0.0 #3288 — the legacy (unpaged) request over a corpus larger than the
/// page ceiling. Refused, never truncated: a client that predates paging
/// would keep a partial body as a complete backup.
fn export_paging_required_response(ceiling: usize) -> axum::response::Response {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        Json(json!({
            "error": format!(
                "the corpus exceeds {ceiling} rows; request it in pages with ?limit=N and follow next_cursor"
            ),
            "code": crate::errors::error_codes::EXPORT_PAGING_REQUIRED,
            "max_rows": ceiling,
        })),
    )
        .into_response()
}

/// v1.0.0 #3288 — one export body (a page, or the whole bounded legacy
/// corpus). `memories` are the screened survivors of `page`; `ledger` is the
/// screen's accounting. Carries the pre-existing
/// `{memories, links, count, exported_at, export_scope, portability_complete,
/// excludes}` shape plus the #2490 `withheld` ledger (with the page's
/// `undecryptable` count), `partial`, and `next_cursor`.
fn export_body(
    memories: &[Memory],
    links: &crate::export_paging::ExportLinksPage,
    mut ledger: crate::export_scope::ExportWithholdLedger,
    page: &crate::export_paging::ExportMemoriesPage,
    storage_backend: Option<&str>,
    a2a_tasks: &[crate::storage::a2a_tasks::A2aTaskRow],
    atom_columns: &[crate::portability::dto::AtomColumnsDto],
) -> axum::response::Response {
    ledger.quarantined = page.excluded.quarantined;
    ledger.tombstoned = page.excluded.tombstoned;
    ledger.expired = page.excluded.expired;
    let next_cursor = match page.next_cursor.as_ref().map(|c| c.encode()).transpose() {
        Ok(c) => c,
        Err(e) => return crate::handlers::errors::handler_error_500(&e),
    };
    if links.dangling > 0 {
        tracing::warn!(
            withheld_edges = links.dangling,
            "export_memories: withheld {} graph edge(s) whose endpoint memory is not carried by \
             this export (#3405)",
            links.dangling
        );
    }
    let mut withheld = ledger.in_band_marker();
    if let Some(obj) = withheld.as_object_mut() {
        obj.insert(
            field_names::DANGLING_LINKS_WITHHELD.to_string(),
            json!(links.dangling),
        );
        obj.insert(
            field_names::UNDECRYPTABLE.to_string(),
            json!(page.undecryptable),
        );
    }
    let partial = ledger.is_partial() || page.undecryptable > 0;
    let mut body = json!({
        "memories": memories,
        "links": links.links,
        "count": memories.len(),
        (field_names::EXPORTED_AT): Utc::now().to_rfc3339(),
        // #1944 (B_WARN de-silencing) — additive scope markers; the
        // pre-existing `{memories, links, count, exported_at}` shape is
        // unchanged so downstream consumers keep parsing.
        (field_names::EXPORT_SCOPE): crate::export_scope::SCOPE_MEMORIES_LINKS,
        (field_names::PORTABILITY_COMPLETE): crate::export_scope::PORTABILITY_COMPLETE,
        (field_names::EXCLUDES): crate::export_scope::OMITTED_SIGNED_CLASSES,
        // #3288 — the rows this body does not carry, as COUNTS (never ids,
        // #2490 objection O3), and whether the body is a faithful copy.
        (field_names::WITHHELD): withheld,
        (field_names::PARTIAL): partial,
        (field_names::NEXT_CURSOR): next_cursor,
        // #3427 — the scope that was APPLIED (null = whole corpus), so the
        // operator holding the file can see it without trusting the request.
        (field_names::NAMESPACE): page.scope.namespace,
        // #3288 (amended acceptance 1/3) — a multi-page walk is a LIVE keyset
        // scan, not a snapshot: declared in-band. See API_REFERENCE for what
        // a live walk can miss (a row inserted with a backdated `created_at`
        // that sorts before the cursor).
        (field_names::SNAPSHOT): false,
    });
    if let (Some(backend), Some(obj)) = (storage_backend, body.as_object_mut()) {
        obj.insert(field_names::STORAGE_BACKEND.to_string(), json!(backend));
    }
    // #8444 r2 sec LOW-2: the A2A task rows (content-free: ids, states and
    // history entries that name inbox memories) ride the final page only, so a
    // multi-page walk carries them exactly once.
    if page.next_cursor.is_none()
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("a2a_tasks".to_string(), json!(a2a_tasks));
    }
    // #10031 — this page's rows' atomisation columns (vote A-2: the key is
    // present only when at least one carried row has a non-NULL column, so
    // an export with none is byte-identical to the pre-#10031 body).
    if !atom_columns.is_empty()
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert(
            crate::portability::atom_columns::SIDECAR_KEY.to_string(),
            json!(atom_columns),
        );
    }
    // #10411 F1 (3-agent vote (71472661) A-6) — the export-time count of this
    // page's atoms whose parent the page does not carry, as additive keys
    // present only with the sidecar. Scoped to the page: a parent carried by
    // another page of the walk is counted here and is present at import time
    // when that page was imported first.
    if !atom_columns.is_empty() {
        let carried: Vec<String> = memories.iter().map(|m| m.id.clone()).collect();
        crate::portability::atom_columns::parents_left_out(atom_columns, &carried)
            .insert_into(&mut body);
    }
    Json(body).into_response()
}

/// The screened survivors' ids, for the page's edge survival check.
fn survivor_ids(memories: &[Memory]) -> std::collections::HashSet<String> {
    memories.iter().map(|m| m.id.clone()).collect()
}

pub async fn export_memories(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Query(q): Query<ExportQuery>,
) -> impl IntoResponse {
    // #957 (security-critical, 2026-05-20) — admin-role gate.
    // Pre-#957 the handler took NO headers, accepted no caller, and
    // dispatched directly to the export path which intentionally
    // bypasses every visibility filter. The legacy `api_key_auth`
    // middleware passes through when `api_key` is unset (the default —
    // see #946 RCA), so the endpoint was open by default and any
    // authenticated caller could dump every memory across every owner,
    // every namespace, every scope (including `scope=private`) plus every
    // link in the graph.
    //
    // Fix: require the caller's resolved `agent_id` to appear in the
    // operator-configured `[admin].agent_ids` allowlist before the corpus
    // dump fires. Non-admin callers get `403 Forbidden` with the sanitised
    // `{"error":"admin role required"}` body. The role decision is
    // forensic-chain audited via `governance::audit::record_decision`
    // whether admitted or rejected. #3288: every PAGE re-runs this gate,
    // so a cursor carries no authority of its own.
    let caller = match crate::handlers::admin_role::require_admin(&app, &headers, "export_memories")
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let _ = &caller; // resolved + audited above; the export is owner-blind
    // under the operator export contract.

    // v1.0.0 #3288 — the export is BOUNDED. A request reads at most one
    // page (`limit <= max_page_size`) and the page's edges; the legacy
    // unpaged request is served only while the corpus fits the page
    // ceiling, else refused with 413 rather than truncated. Pre-#3288 both
    // backends materialised the whole corpus and the whole link table into
    // one body, which OOM-kills the daemon on a large tenant.
    // #3427 — the namespace scope is validated and threaded to the store on
    // BOTH backends; the handler never post-filters (a post-filter would
    // still read the whole corpus and break the page bound).
    let namespace = match q.namespace.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(ns) => match crate::validate::validate_namespace(ns) {
            Ok(()) => Some(ns.to_owned()),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": format!("export namespace: {e}"),
                        "code": crate::errors::error_codes::VALIDATION_FAILED,
                    })),
                )
                    .into_response();
            }
        },
    };
    let mode = match crate::export_paging::resolve_mode(
        q.limit,
        q.cursor.as_deref(),
        app.max_page_size,
        Utc::now(),
        namespace.as_deref(),
    ) {
        Ok(m) => m,
        Err(e) => return export_mode_error_response(&e),
    };
    let (cursor, fetch_limit, as_of, legacy_ceiling) = match mode {
        // Read one row past the ceiling: its presence is the refusal signal,
        // so the legacy path never reads more than ceiling + 1 rows.
        crate::export_paging::ExportMode::Legacy { ceiling, as_of } => {
            (None, ceiling.saturating_add(1), as_of, Some(ceiling))
        }
        crate::export_paging::ExportMode::Paged {
            cursor,
            limit,
            as_of,
        } => (cursor, limit, as_of, None),
    };

    // v0.7.0 Wave-3 Continuation 3 (Phase 18) — postgres-backed daemons
    // route through the SAL trait. The admin gate above is the load-bearing
    // authorisation check; the SAL reads are owner-blind under the operator
    // export contract (admin export round-trips every row regardless of
    // `metadata.scope`).
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let mut page = match app
            .store
            .export_memories_page(cursor.as_ref(), fetch_limit, as_of, namespace.as_deref())
            .await
        {
            Ok(p) => p,
            Err(e) => return store_err_to_response(e),
        };
        if let Some(ceiling) = legacy_ceiling
            && page.raw_rows() > ceiling
        {
            return export_paging_required_response(ceiling);
        }
        // v1.0.0 G28 (#1838) / #1844 — the shared export confidentiality
        // screen. The postgres export has no rusqlite audit handle, so the
        // signed refusal is skipped with a WARN (documented honest
        // boundary); the fail-closed DROP still holds and is COUNTED.
        let (memories, ledger) = crate::export_taxonomy::screen_memories_for_export_audited(
            std::mem::take(&mut page.memories),
            None,
        );
        // v1.0.0 #3405 / #3288 — only the edges this page owns and whose
        // endpoints are both carried by the export.
        let links = match app
            .store
            .export_links_page(&page.scope, &survivor_ids(&memories))
            .await
        {
            Ok(l) => l,
            Err(e) => return store_err_to_response(e),
        };
        let tasks = match app.store.a2a_task_export().await {
            Ok(t) => t,
            Err(e) => return store_err_to_response(e),
        };
        // #10031 — the survivors' atomisation columns, read through the
        // admin-gated SAL method (the role gate above already admitted the
        // caller; the daemon principal is the allowlisted admin context).
        let carried: Vec<String> = memories.iter().map(|m| m.id.clone()).collect();
        let atom_columns = match app
            .store
            .read_atom_columns(
                &crate::store::CallerContext::for_admin(
                    crate::identity::sentinels::DAEMON_PRINCIPAL,
                ),
                &carried,
            )
            .await
        {
            Ok(a) => a,
            Err(e) => return store_err_to_response(e),
        };
        return export_body(
            &memories,
            &links,
            ledger,
            &page,
            Some("postgres"),
            &tasks,
            &atom_columns,
        );
    }

    let lock = app.db.lock().await;
    let read = db::export_page::memories_page(
        &lock.0,
        cursor.as_ref(),
        fetch_limit,
        as_of,
        namespace.as_deref(),
    )
    .and_then(|mut page| {
        if let Some(ceiling) = legacy_ceiling
            && page.raw_rows() > ceiling
        {
            return Ok(Err(ceiling));
        }
        // v1.0.0 G28 (#1838) — forbidden-export-class gate (fail-closed);
        // the sqlite path holds the audit connection so a drop emits a
        // signed `export.forbidden_class_refused` row.
        let (memories, ledger) = crate::export_taxonomy::screen_memories_for_export_audited(
            std::mem::take(&mut page.memories),
            Some(&lock.0),
        );
        let links = db::export_page::links_page(&lock.0, &page.scope, &survivor_ids(&memories))?;
        let tasks = crate::storage::a2a_tasks::a2a_task_export(&lock.0)?;
        // #10031 — the survivors' atomisation columns (vote A-2).
        let carried: Vec<String> = memories.iter().map(|m| m.id.clone()).collect();
        let atoms = crate::portability::atom_columns::read(&lock.0, &carried)?;
        Ok(Ok((memories, ledger, links, page, tasks, atoms)))
    });
    match read {
        Ok(Ok((memories, ledger, links, page, tasks, atoms))) => {
            export_body(&memories, &links, ledger, &page, None, &tasks, &atoms)
        }
        Ok(Err(ceiling)) => export_paging_required_response(ceiling),
        // #10028 — a sealed row refuses the export: 409, byte-parity with
        // the postgres arm's `store_err_to_response`.
        Err(e) => match e.downcast_ref::<crate::export_sealed::SealedExportRefused>() {
            Some(refused) => crate::export_sealed::refusal_response(refused),
            None => crate::handlers::errors::handler_error_500(&e),
        },
    }
}
