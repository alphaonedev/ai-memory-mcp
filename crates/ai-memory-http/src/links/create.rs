// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! ≤600-LOC target.
//!
//! Functions in this module:
//!   - `verify_link_handler`    (POST   /api/v1/links/verify)
//!   - `create_link`            (POST   /api/v1/links)
//!   - `delete_link`            (DELETE /api/v1/links)
//!   - `get_links`              (GET    /api/v1/links/{id})

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;

use crate::models::field_names;
use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use chrono::Utc;
use serde_json::json;

use crate::db;
use crate::identity::sentinels;
use crate::models::LinkBody;
#[cfg(feature = "sal")]
use crate::models::MemoryLink;
use crate::validate;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
#[cfg(feature = "sal")]
use crate::handlers::store_err_to_response;

use super::helpers::{ALLOWED_LINK_RELATIONS, parse_link_body, unknown_link_body_fields};

/// #8994 — `Some(404)` when the caller cannot READ the `create_link`
/// source (absent or not visible), answered in the ONE source not-found
/// shape on both backends; `None` lets the handler continue. The daemon
/// principal reads every row. A lookup fault is a 500/sanitised store
/// error, never an admission.
async fn create_link_source_not_visible(
    app: &AppState,
    headers: &axum::http::HeaderMap,
    source_id: &str,
) -> Option<axum::response::Response> {
    use crate::handlers::parity::{RefusedResource, RowVisibility, not_visible_refusal};
    let caller = match crate::handlers::parity::resolve_caller_agent_id(None, headers, None) {
        Ok(caller) => caller,
        Err(error) => {
            return Some((StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response());
        }
    };
    if caller == sentinels::DAEMON_PRINCIPAL {
        return None;
    }
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = match crate::handlers::parity::http_caller_ctx_checked(headers, None) {
            Ok(ctx) => ctx,
            Err(refusal) => return Some(refusal),
        };
        return match app.store.get(&ctx, source_id).await {
            Ok(_) => None,
            Err(crate::store::StoreError::NotFound { .. }) => Some(not_visible_refusal(
                RefusedResource::SourceMemory(source_id),
            )),
            Err(e) => Some(store_err_to_response(e)),
        };
    }
    let lock = app.db.lock().await;
    let visibility = match db::get(&lock.0, source_id) {
        // PR 9390 M1 — an UNSTAMPED row is decided by visibility first like
        // any other row: a hidden unstamped source answers like an absent
        // one. A VISIBLE unstamped source then meets the #3124 owner gate
        // below (`AI_MEMORY_UNSTAMPED_MUTATION`) exactly as before #8994.
        Ok(Some(mem)) => RowVisibility::of(&mem, &caller),
        Ok(None) => RowVisibility::NotVisible,
        Err(e) => {
            tracing::error!("create_link: source visibility lookup failed: {e}");
            return Some(
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                )
                    .into_response(),
            );
        }
    };
    drop(lock);
    (visibility == RowVisibility::NotVisible)
        .then(|| not_visible_refusal(RefusedResource::SourceMemory(source_id)))
}

pub async fn create_link(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(raw): Json<serde_json::Value>,
) -> impl IntoResponse {
    // #1924 (CWE-288) — consult the PRE-LINK enforcement gate before the link
    // write (HTTP parity with the MCP gate). INERT for default deployments.
    //
    // #2390 (N9) — `MemoryLink` has no namespace column, so a link's namespace
    // is derived from its ENDPOINTS. BOTH contribute (fire-if-ANY): anchoring on
    // the source alone would let a caller choose which namespace-scoped guard
    // hook fires by swapping `source_id`/`target_id`. Pre-fix the raw caller body
    // was the payload, so (a) no namespace was present and every scoped PreLink
    // hook was skipped, and (b) a caller-supplied `"namespace"` key would have
    // been TRUSTED as the scope. Both are closed here: the substrate resolves the
    // set and `dispatch_pre_event_enforced` overwrites the payload key.
    let link_endpoint_ids: Vec<String> = [
        raw.get(crate::mcp::param_names::SOURCE_ID),
        raw.get("from"),
        raw.get(crate::mcp::param_names::TARGET_ID),
        raw.get("to"),
    ]
    .into_iter()
    .flatten()
    .filter_map(serde_json::Value::as_str)
    .map(str::to_owned)
    .collect();
    let link_namespaces =
        crate::handlers::create::resolve_pre_event_namespaces(&app, &headers, &link_endpoint_ids)
            .await;
    let guard_namespaces = link_namespaces.clone();
    if let Some(resp) = crate::handlers::create::http_pre_event_gate(
        crate::hooks::HookEvent::PreLink,
        link_namespaces,
        raw.clone(),
    ) {
        return resp;
    }
    // v0.7.0 G-PHASE-E-1 (#706) — reject unknown fields with a
    // structured 400 instead of silently defaulting `relation` to
    // `related_to`. The canonical shape is `{source_id|from,
    // target_id|to, relation|rel_type}`; anything else (e.g. the
    // common-typo `link_type`) is a caller bug that previously
    // surfaced as a silently-defaulted insert.
    if let Some(unknown) = unknown_link_body_fields(&raw) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "unknown_field", "fields": unknown})),
        )
            .into_response();
    }
    let body: LinkBody = match parse_link_body(&raw) {
        Ok(b) => b,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
        }
    };
    // S82's wire shape uses `{from, to, rel_type}`; resolve canonical
    // (source_id, target_id, relation) from either field set.
    let (source_id, target_id, relation) = body.resolved();
    // v0.7.0 G-PHASE-E-1 (#706) — the `memory_links.relation` CHECK admits
    // only the closed canonical taxonomy. Pre-flight the relation against the
    // closed set FIRST so HTTP callers get the structured, machine-parseable
    // `{error:"invalid_relation", got, allowed}` 400 (richer than the shared
    // validator's plain message). #1812 — `validate_relation` is now ALSO
    // closed-set (it previously accepted any `[a-z0-9_]+`, which then silently
    // dropped at the CHECK), so this check must run BEFORE `validate_link_triple`
    // or that shared validator would shadow this structured response.
    if crate::models::MemoryLinkRelation::from_str(&relation).is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_relation",
                "got": relation,
                "allowed": ALLOWED_LINK_RELATIONS,
            })),
        )
            .into_response();
    }
    if let Err(e) =
        validate::RequestValidator::validate_link_triple(&source_id, &target_id, &relation)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }

    // #2125 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the caller-vs-source-owner write check below. Under `enforce`, a
    // shared-transport-key `Claimed` caller forging `X-Agent-Id: <victim>`
    // (so caller == source_owner == victim) is refused 403 before it can
    // create a cross-tenant `:supersedes`/`:contradicts` edge on the
    // victim's memory. Inert for zero-config deployments (no enrolled keys).
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "create_link",
    ) {
        return resp;
    }

    // #8994 — source VISIBILITY before anything that could answer
    // differently for a private source and an absent one (the target
    // probe below, the owner gate, the adapter's link gate). A source the
    // caller cannot read gets the SAME not-found answer as an id that
    // names no row, on both backends; nothing is written.
    if let Some(refusal) = create_link_source_not_visible(&app, &headers, &source_id).await {
        return refusal;
    }

    // #3498 amendment: HTTP checks target visibility only for substrate rows.
    // Ordinary targets retain the #939/#941 source-ownership write authority.
    if relation != crate::models::MemoryLinkRelation::Supersedes.as_str() {
        let caller = match crate::handlers::parity::resolve_caller_agent_id(None, &headers, None) {
            Ok(caller) => caller,
            Err(error) => {
                return (StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response();
            }
        };
        #[cfg(feature = "sal")]
        let target = if matches!(app.storage_backend, StorageBackend::Postgres) {
            // #939/#941: inspect all targets before substrate admission below.
            // Confine the visibility bypass to this read, never the link write.
            let ctx = crate::store::CallerContext::for_admin(&caller);
            match app.store.get(&ctx, &target_id).await {
                Ok(mem) => Some(mem),
                Err(error) => return store_err_to_response(error),
            }
        } else {
            let lock = app.db.lock().await;
            match db::get_any(&lock.0, &target_id) {
                Ok(mem) => mem,
                Err(error) => return crate::handlers::errors::handler_error_500(&error),
            }
        };
        #[cfg(not(feature = "sal"))]
        let target = {
            let lock = app.db.lock().await;
            match db::get_any(&lock.0, &target_id) {
                Ok(mem) => mem,
                Err(error) => return crate::handlers::errors::handler_error_500(&error),
            }
        };
        // #8994 — a substrate target the caller cannot read answers EXACTLY
        // like a target id that names no row: the one not-found refusal, on
        // both backends, before the quota charge and the link write. The
        // postgres read above already answers an absent id with that 404;
        // the sqlite arm now does too (it used to fall through to the
        // writer and surface the foreign-key failure as a 500).
        let hidden_or_absent = target.as_ref().is_none_or(|mem| {
            crate::visibility::is_substrate_namespace(&mem.namespace)
                && !crate::visibility::is_readable_on_query(
                    mem,
                    Some(&caller),
                    Some(&mem.namespace),
                )
        });
        if hidden_or_absent {
            return crate::handlers::parity::not_visible_refusal(
                crate::handlers::parity::RefusedResource::Memory(&target_id),
            );
        }
    }

    // `#10830` (`SEC-P1-4`) — SwarmGuard write admission gate on `create_link`
    // (both Postgres and SQLite) across all endpoint namespaces. Resolve
    // endpoint namespaces unconditionally whenever SwarmGuard is enabled even
    // if no PreLink hook was installed (`resolve_pre_event_namespaces` returns
    // empty when pre-event hooks are off).
    let link_guard_ns_list: Vec<String> = if crate::swarm_guard::global_guard().config().enabled {
        let resolved = if guard_namespaces.is_empty() {
            crate::handlers::create::resolve_memory_namespaces_for_ids(
                &app,
                &headers,
                &[source_id.clone(), target_id.clone()],
            )
            .await
        } else {
            guard_namespaces
        };
        if resolved.is_empty() {
            vec!["default".to_string()]
        } else {
            resolved
        }
    } else {
        Vec::new()
    };
    let mut link_probe_guards = Vec::with_capacity(link_guard_ns_list.len());
    for ns in &link_guard_ns_list {
        match crate::swarm_guard::global_guard().acquire_write_probe(ns) {
            Ok(probe) => link_probe_guards.push(probe),
            Err(snap) => {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(crate::swarm_guard::tripped_http_error_body(&snap)),
                )
                    .into_response();
            }
        }
    }

    // v0.7.0 Wave-3 — Postgres-backed daemons take the SAL trait
    // dispatch path. The trait's `link_signed` returns the resolved
    // `attest_level` so the wire response carries the same byte shape
    // as the legacy `db::create_link_signed` path. Federation fanout
    // runs through the shared funnel on this branch too (#9087).
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let now = Utc::now().to_rfc3339();
        // v0.7.0 fix campaign R1-M4 — wrap the wire String relation
        // into the typed `MemoryLinkRelation`. `validate_link` (above)
        // already vetted the relation against the closed set, so a
        // parse failure here would be a bug; fall back to the default
        // rather than 500 the request.
        // #869 audit (Category B — safe default): `validate_link` (line
        // 317 above) already returned 400 if the relation wasn't in the
        // closed `MemoryLinkRelation::from_str` set; reaching this site
        // with a parse failure would be a typed-set drift bug. The
        // `related_to` default preserves the link instead of dropping
        // the write.
        let relation_typed =
            crate::models::MemoryLinkRelation::from_str(&relation).unwrap_or_default();
        let link = MemoryLink {
            source_id: source_id.clone(),
            target_id: target_id.clone(),
            relation: relation_typed,
            created_at: now,
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            // #2215 — the DB write (`link_signed` → `create_link_signed`)
            // stamps the lineage-DAG cid mirror from the endpoints; the
            // request-side struct carries no cids of its own.
            source_cid: None,
            target_cid: None,
        };
        // v0.7.0 ship-hardening (2026-05-19): resolve caller from
        // X-Agent-Id header so the link write's audit + ownership
        // attribution matches the request principal. Pre-fix this
        // hardcoded "ai:http" — every link appeared to come from the
        // legacy daemon principal regardless of caller.
        let ctx = match crate::handlers::parity::http_caller_ctx_checked(&headers, None) {
            Ok(ctx) => ctx,
            Err(refusal) => return refusal,
        };
        return match app
            .store
            .link_signed(&ctx, &link, app.active_keypair.as_ref().as_ref())
            .await
        {
            Ok(attest_level) => {
                if crate::audit::is_enabled() {
                    crate::audit::emit(crate::audit::EventBuilder::new(
                        crate::audit::AuditAction::Link,
                        crate::audit::actor(sentinels::AI_HTTP, "http_body", None),
                        crate::audit::target_memory(
                            source_id.clone(),
                            String::new(),
                            Some(format!("{target_id} -> {relation}")),
                            None,
                            None,
                        ),
                    ));
                }
                // #950 SECURITY-medium (Track A QC sweep, 2026-05-20) —
                // fire `memory_link_created` on the postgres path.
                // Look up the source memory to anchor the event on the
                // source's namespace (matches the sqlite path's
                // dispatch_event_with_details posture at line ~508).
                let (link_namespace, link_owner) = match app.store.get(&ctx, &source_id).await {
                    Ok(m) => {
                        let owner = m
                            .metadata
                            .get("agent_id")
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                        (Some(m.namespace), owner)
                    }
                    // v1.0.0 #2596 — the link COMMITTED; only the anchor
                    // lookup failed, so the `memory_link_created` webhook is
                    // silently skipped below (`link_namespace` is None).
                    // Under `AI_MEMORY_ENCRYPT_AT_REST` a source row whose
                    // envelope will not open fails this FailClosed full-row
                    // read on every attempt, so a subscriber can lose the
                    // event permanently with no signal anywhere. Name the
                    // error so the drop is observable rather than inferred
                    // from a missing webhook.
                    Err(e) => {
                        tracing::warn!(
                            source_id = %source_id,
                            target_id = %target_id,
                            relation = %relation,
                            error = %e,
                            "link committed but the source-memory anchor lookup failed — \
                             memory_link_created will NOT be dispatched for this link (#2596)"
                        );
                        (None, None)
                    }
                };
                if let Some(ns) = link_namespace {
                    let details =
                        serde_json::to_value(crate::subscriptions::LinkCreatedEventDetails {
                            target_id: target_id.clone(),
                            relation: relation.clone(),
                        })
                        .ok();
                    crate::handlers::dispatch_event_postgres(
                        &app,
                        crate::subscriptions::webhook_events::MEMORY_LINK_CREATED,
                        &source_id,
                        &ns,
                        link_owner.as_deref(),
                        details,
                    )
                    .await;
                }
                // #9087 — the PG link create fans out through the funnel
                // before it returns (pre-fix it returned here with no
                // fan-out at all).
                let mut receipt = json!({
                    "linked": true,
                    "source_id": source_id,
                    "target_id": target_id,
                    "relation": relation,
                    (field_names::ATTEST_LEVEL): attest_level,
                });
                if link.relation == crate::models::MemoryLinkRelation::Supersedes
                    && let Ok(target) = app.store.get(&ctx, &target_id).await
                    && (ctx.agent_id == crate::models::sentinels::DAEMON_PRINCIPAL
                        || crate::visibility::is_readable_on_query(
                            &target,
                            Some(&ctx.agent_id),
                            Some(&target.namespace),
                        ))
                {
                    crate::models::MemoryLinkRelation::insert_target_active_warning(
                        &mut receipt,
                        target.priority,
                        target.confidence,
                        target.expires_at.as_deref(),
                        Utc::now(),
                    );
                }
                // #9996 — both endpoint namespaces admit the link.
                let link_ns = crate::handlers::fed_fanout::link_namespaces_store(
                    &app, &ctx, &source_id, &target_id,
                )
                .await;
                if let Err(resp) = crate::handlers::fed_fanout::fanout_into(
                    &app,
                    crate::handlers::fed_fanout::FanoutEffect::Link(&link, &link_ns),
                    &mut receipt,
                )
                .await
                {
                    return resp;
                }
                for probe in &mut link_probe_guards {
                    probe.disarm();
                }
                let mut audited_trips = std::collections::HashSet::new();
                for ns in &link_guard_ns_list {
                    if let Some(snap) = crate::swarm_guard::global_guard().record_write(ns, 1)
                        && audited_trips.insert(snap.namespace.clone())
                    {
                        crate::handlers::create::sqlite_stages::emit_swarm_guard_trip_audit(
                            &app, snap,
                        )
                        .await;
                    }
                }
                if link.relation == crate::models::MemoryLinkRelation::Contradicts {
                    let ns = link_ns.get(&link.source_id).unwrap_or("default");
                    if let Some(snap) = crate::swarm_guard::global_guard()
                        .record_contradiction(ns, Some(&link.source_id))
                    {
                        crate::handlers::create::sqlite_stages::emit_swarm_guard_trip_audit(
                            &app, snap,
                        )
                        .await;
                    }
                }
                (StatusCode::CREATED, Json(receipt)).into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    // #941 SECURITY-high (Track A QC sweep, 2026-05-20) — caller-vs-
    // source-memory-owner gate on the sqlite create_link path. Pre-fix
    // any caller could create a link rooted at any source_id
    // regardless of ownership — a forge primitive against the v0.7
    // typed link graph (`:supersedes` / `:contradicts` / `:reflects_on`
    // pollution). The postgres SAL branch above used to CLAIM it was
    // already gated because `app.store.link_signed` took a ctx — that
    // was FALSE: `PostgresStore::link_signed` discarded `_ctx` until
    // #3194, which now runs this same four-way predicate (owner /
    // inbox-target / empty-legacy / daemon sentinel) inside
    // `validate_link_pre_create_pg`. The sqlite path still needs the
    // explicit handler gate because `db::create_link_signed` has no
    // caller ctx.
    let caller = match crate::handlers::parity::resolve_caller_agent_id(None, &headers, None) {
        Ok(c) => c,
        Err(err) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": err}))).into_response();
        }
    };

    let lock = app.db.lock().await;

    // Fetch the source memory + compare ownership. Permits source-
    // owner, inbox-target (`metadata.target_agent_id == caller`), the
    // legacy "daemon" sentinel, and legacy unowned (empty
    // `metadata.agent_id`) rows. Mirrors the gate shape in #938
    // kg_invalidate (commit 54706eeed) and #930 update_memory.
    let source_mem = match db::get(&lock.0, &source_id) {
        Ok(Some(m)) => m,
        Ok(None) => {
            return crate::handlers::parity::not_visible_refusal(
                crate::handlers::parity::RefusedResource::SourceMemory(&source_id),
            );
        }
        Err(e) => {
            tracing::error!("create_link: source lookup failed: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
            )
                .into_response();
        }
    };
    // #3124 — the ONE cross-backend mutation predicate (inbox recipient of a
    // stamped row admitted; an unstamped row decided by
    // `AI_MEMORY_UNSTAMPED_MUTATION`; a malformed owner never matched).
    let source_owner =
        crate::identity::owner_stamp::OwnerStamp::of(&source_mem.metadata).owner_for_display();
    if caller != sentinels::DAEMON_PRINCIPAL
        && !crate::identity::owner_stamp::metadata_admits_mutation(
            &source_mem.metadata,
            &source_id,
            &caller,
            true,
            crate::identity::owner_stamp::MutationSite::sqlite(
                crate::identity::owner_stamp::funnel::LINK,
            ),
        )
    {
        tracing::warn!(
            target: crate::handlers::AUTHZ_TRACE_TARGET,
            "POST /api/v1/links 403: caller {caller} != source owner {source_owner} (source_id={source_id})"
        );
        // #3426 — leak-resistant refusal: the source row's owning agent id
        // stays in the AUTHZ trace line above and never reaches the refused
        // caller. Converges the sqlite branch onto the postgres SAL link
        // gate, which already refused with the bare SSOT message.
        return crate::handlers::parity::owner_gate_refusal(
            crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER,
            Some(caller.as_str()),
            crate::handlers::parity::RefusedResource::SourceMemory(&source_id),
        );
    }

    // #1621 — K8 link-quota parity with the MCP path
    // (src/mcp/tools/link.rs): charge `QuotaOp::Link` atomically
    // (check + record in one tx) BEFORE the write. Anonymous callers
    // (empty id) are uncharged, mirroring the memory-quota posture in
    // handlers/create.rs; the 429 envelope is byte-equal to that
    // path's QUOTA_EXCEEDED shape. Charged against the source
    // memory's namespace (the per-namespace v50 accounting row), same
    // anchor the MCP path uses.
    if !caller.is_empty() {
        if let Err(e) = crate::storage::quotas_sqlite::check_and_record(
            &lock.0,
            &caller,
            &source_mem.namespace,
            crate::quotas::QuotaOp::Link,
        ) {
            return match e {
                crate::quotas::QuotaCheckError::Quota(qe) => {
                    crate::handlers::errors::quota_exceeded_response(&qe)
                }
                crate::quotas::QuotaCheckError::Sql(se) => {
                    tracing::error!("create_link: quota substrate error: {se}");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": crate::errors::msg::QUOTA_CHECK_FAILED})),
                    )
                        .into_response()
                }
            };
        }
    }

    // v0.7 H2 — sign with the active keypair when one was loaded at
    // startup. Falls back to unsigned (signature NULL, attest_level
    // "unsigned") when no keypair is configured. Either way the chosen
    // attest level is surfaced on the wire response so callers can
    // observe whether their link was signed without re-querying.
    let create_result = db::create_link_signed(
        &lock.0,
        &source_id,
        &target_id,
        &relation,
        app.active_keypair.as_ref().as_ref(),
    );
    // v0.6.4-017 — G9 HTTP webhook parity. Fire `memory_link_created`
    // after db::create_link commits (mirrors mcp.rs:2569). The link
    // itself does not carry a namespace; we look up the source memory
    // for the namespace + owner agent_id so the event payload matches
    // the MCP contract.
    if create_result.is_ok() {
        // #2596 sqlite twin of the postgres WARN-on-anchor-failure arm:
        // do NOT invent `DEFAULT_NAMESPACE` when the source row cannot
        // be read — that dispatched a webhook into the wrong (or
        // empty) tenant. Skip dispatch and name the cause, matching
        // `dispatch_event_postgres`'s `(None, None)` skip.
        let (link_namespace, link_owner) = match db::get(&lock.0, &source_id) {
            Ok(Some(m)) => {
                let owner = m
                    .metadata
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                (Some(m.namespace), owner)
            }
            Ok(None) => {
                tracing::warn!(
                    source_id = %source_id,
                    target_id = %target_id,
                    relation = %relation,
                    "link committed but the source-memory anchor lookup returned None — \
                     memory_link_created will NOT be dispatched for this link (#2596)"
                );
                (None, None)
            }
            Err(e) => {
                tracing::warn!(
                    source_id = %source_id,
                    target_id = %target_id,
                    relation = %relation,
                    error = %e,
                    "link committed but the source-memory anchor lookup failed — \
                     memory_link_created will NOT be dispatched for this link (#2596)"
                );
                (None, None)
            }
        };
        if let Some(link_namespace) = link_namespace {
            let details = serde_json::to_value(crate::subscriptions::LinkCreatedEventDetails {
                target_id: target_id.clone(),
                relation: relation.clone(),
            })
            .ok();
            crate::subscriptions::dispatch_event_with_details(
                &lock.0,
                crate::subscriptions::webhook_events::MEMORY_LINK_CREATED,
                &source_id,
                &link_namespace,
                link_owner.as_deref(),
                &lock.1,
                details,
            );
        }
        // #10646 (G-09a) / #3324 — parity with MCP `memory_link` and PG HTTP
        // `link_signed`: auto-stamp descendants `contaminated` when a
        // reflection supersedes another reflection, bounded by caller
        // authority (f1-review F1). Best-effort after the link has committed.
        let _ = crate::storage::contamination_marker::stamp_on_reflection_supersedes_sqlite(
            &lock.0,
            &source_id,
            &target_id,
            &relation,
            crate::storage::StampAuthority::Caller(&caller),
        );
    }
    // #9996 — both endpoint namespaces, read under the lock, admit the
    // link against each peer's outbound scope.
    let link_ns = if create_result.is_ok() && app.federation.as_ref().is_some() {
        crate::handlers::fed_fanout::link_namespaces_sqlite(&lock.0, &source_id, &target_id)
    } else {
        crate::federation::outbound_scope::ItemNamespaces::new()
    };
    // #10816 — capture target (priority, confidence, expires_at) under the held
    // lock for the non-breaking bare-`supersedes` advisory warning, gated by
    // caller visibility so private cross-owner targets never leak metadata.
    let supersedes_target = if create_result.is_ok()
        && relation == crate::models::MemoryLinkRelation::Supersedes.as_str()
    {
        db::get(&lock.0, &target_id)
            .ok()
            .flatten()
            .filter(|m| {
                caller == crate::models::sentinels::DAEMON_PRINCIPAL
                    || crate::visibility::is_readable_on_query(m, Some(&caller), Some(&m.namespace))
            })
            .map(|m| (m.priority, m.confidence, m.expires_at))
    } else {
        None
    };
    // Drop DB lock before fanning out — peers POST back to our sync_push
    // and we'd deadlock on the shared Mutex if we held it.
    drop(lock);
    match create_result {
        Ok(attest_level) => {
            let mut receipt = json!({"linked": true, (field_names::ATTEST_LEVEL): attest_level});
            if let Some((priority, confidence, expires_at)) = supersedes_target {
                crate::models::MemoryLinkRelation::insert_target_active_warning(
                    &mut receipt,
                    priority,
                    confidence,
                    expires_at.as_deref(),
                    Utc::now(),
                );
            }
            // v0.6.2 (#325): propagate link to peers.
            if app.federation.as_ref().is_some() {
                // v0.7.0 fix campaign R1-M4 — `validate_link` already
                // gated `relation` against the closed set; the parse
                // here cannot fail in practice.
                // #869 audit (Category B — safe default): same posture
                // as the postgres branch above; `validate_link` returned
                // 400 on an unknown relation upstream of this branch.
                let relation_typed =
                    crate::models::MemoryLinkRelation::from_str(&relation).unwrap_or_default();
                let link = crate::models::MemoryLink {
                    source_id: source_id.clone(),
                    target_id: target_id.clone(),
                    relation: relation_typed,
                    created_at: chrono::Utc::now().to_rfc3339(),
                    // H3 wire fields are populated by `export_links`
                    // on the next bulk re-sync; the immediate fanout
                    // path stays unsigned to avoid a redundant DB
                    // round-trip just to fish out the freshly-written
                    // signature row. Receivers will land this as
                    // `unsigned` until a periodic reconciliation pulls
                    // the signed row via `export_links`.
                    signature: None,
                    observed_by: None,
                    valid_from: None,
                    valid_until: None,
                    attest_level: None,
                    // #2215 — the receiver re-stamps the cid mirror from its
                    // own endpoints; the fanout struct carries none.
                    source_cid: None,
                    target_cid: None,
                };
                // #8741 — the one funnel (pre-fix a broadcast `Err` was
                // warned and answered 201).
                if let Err(resp) = crate::handlers::fed_fanout::fanout_into(
                    &app,
                    crate::handlers::fed_fanout::FanoutEffect::Link(&link, &link_ns),
                    &mut receipt,
                )
                .await
                {
                    return resp;
                }
            }
            for probe in &mut link_probe_guards {
                probe.disarm();
            }
            let mut audited_trips = std::collections::HashSet::new();
            for ns in &link_guard_ns_list {
                if let Some(snap) = crate::swarm_guard::global_guard().record_write(ns, 1)
                    && audited_trips.insert(snap.namespace.clone())
                {
                    crate::handlers::create::sqlite_stages::emit_swarm_guard_trip_audit(&app, snap)
                        .await;
                }
            }
            if relation == crate::models::MemoryLinkRelation::Contradicts.as_str() {
                let guard = app.db.lock().await;
                let ns = link_ns
                    .get(&source_id)
                    .map(str::to_string)
                    .or_else(|| {
                        db::get(&guard.0, &source_id)
                            .ok()
                            .flatten()
                            .map(|m| m.namespace)
                    })
                    .unwrap_or_else(|| "default".to_string());
                if let Some(snap) =
                    crate::swarm_guard::global_guard().record_contradiction(&ns, Some(&source_id))
                {
                    crate::storage::swarm_guard_stop::emit_trip_audit_sqlite(&guard.0, &snap);
                }
            }
            // v0.7 H2 — surface attest_level on the wire so callers
            // can tell signed vs unsigned without re-querying.
            (StatusCode::CREATED, Json(receipt)).into_response()
        }
        Err(e) => {
            // v0.7.0 fix-campaign A3 (LINK-PARITY, #690) — map the
            // two storage-layer refusals to their canonical HTTP
            // status codes. Cycle refusals are 409 CONFLICT (the
            // graph state conflicts with the new edge); K9 deny is
            // 403 FORBIDDEN. Anything else stays 500 — those are
            // server faults the caller cannot fix by retrying with
            // different inputs.
            //
            // #962 — typed downcast (was: msg.starts_with(PREFIX)).
            // Display still starts with the canonical prefixes so the
            // response body shape is byte-identical to v0.7.0 GA.
            if let Some(se) = e.downcast_ref::<db::StorageError>() {
                match se {
                    db::StorageError::LinkReflectionCycle { .. } => {
                        return (StatusCode::CONFLICT, Json(json!({"error": se.to_string()})))
                            .into_response();
                    }
                    db::StorageError::LinkPermissionDenied { .. } => {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({"error": se.to_string()})),
                        )
                            .into_response();
                    }
                    _ => {}
                }
            }
            crate::handlers::errors::handler_error_500(&e)
        }
    }
}
