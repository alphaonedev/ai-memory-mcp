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
#[cfg(feature = "sal")]
use super::helpers::{fetch_pg_create_link_source, pg_endpoint_readable_for_ctx};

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
            Json(json!({"error": super::helpers::ERR_UNKNOWN_FIELD, "fields": unknown})),
        )
            .into_response();
    }
    let body: LinkBody = match parse_link_body(&raw) {
        Ok(b) => b,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
        }
    };
    let auto_close_superseded = body.auto_close_superseded.unwrap_or(false);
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
    // #10830 (`S3-P1-1`) — enforce `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1` /
    // `asi-hard` on HTTP `POST /api/v1/links` when no signing keypair bound to
    // the caller is active.
    if crate::identity::attest::global_strict_attestation_enabled() {
        let link_caller = match crate::handlers::caller_identity::http_caller(&headers) {
            Ok(c) => c,
            Err(refusal) => return refusal,
        };
        if app
            .active_keypair
            .as_ref()
            .as_ref()
            .is_none_or(|kp| !kp.can_sign() || kp.agent_id != link_caller)
        {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "code": crate::errors::error_codes::ATTESTATION_FAILED,
                    "error": crate::identity::attest::ATTESTATION_REFUSED_UNSIGNED_SURFACE,
                })),
            )
                .into_response();
        }
    }

    let caller = match crate::handlers::parity::resolve_caller_agent_id(None, &headers, None) {
        Ok(c) => c,
        Err(err) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": err}))).into_response();
        }
    };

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

    // v0.7.0 Wave-3 + `#10830` (`PERF-P1-3`) — Postgres-backed daemons take
    // the SAL trait dispatch path, fetching `source_mem` / `target_mem` at
    // most once each and reusing them for webhook anchor, `Supersedes`
    // warning, federation `ItemNamespaces`, and `Contradicts` swarm-guard.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let mut source_mem =
            match fetch_pg_create_link_source(&app, &headers, &caller, &source_id).await {
                Ok(m) => m,
                Err(refusal) => return refusal,
            };
        let mut target_mem: Option<crate::models::Memory> = None;
        if relation != crate::models::MemoryLinkRelation::Supersedes.as_str() {
            // #939/#941: inspect all targets before substrate admission below.
            // Confine the visibility bypass to this read, never the link write.
            let admin_ctx = crate::store::CallerContext::for_admin(&caller);
            let target = match app.store.get(&admin_ctx, &target_id).await {
                Ok(mem) => mem,
                Err(error) => return store_err_to_response(error),
            };
            let hidden = crate::visibility::is_substrate_namespace(&target.namespace)
                && !crate::visibility::is_readable_on_query(
                    &target,
                    Some(&caller),
                    Some(&target.namespace),
                );
            if hidden {
                return crate::handlers::parity::not_visible_refusal(
                    crate::handlers::parity::RefusedResource::Memory(&target_id),
                );
            }
            target_mem = Some(target);
        }

        let now = Utc::now().to_rfc3339();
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
            source_cid: None,
            target_cid: None,
        };
        let ctx = match crate::handlers::parity::http_caller_ctx_checked(&headers, None) {
            Ok(ctx) => ctx,
            Err(refusal) => return refusal,
        };
        if auto_close_superseded
            && relation_typed == crate::models::MemoryLinkRelation::Supersedes
            && caller != sentinels::DAEMON_PRINCIPAL
        {
            match super::helpers::authorize_pg_auto_close_target(&app, &ctx, &caller, &target_id)
                .await
            {
                Ok(tgt) => target_mem = Some(tgt),
                Err(refusal) => return refusal,
            }
        }
        return match app
            .store
            .link_signed(&ctx, &link, app.active_keypair.as_ref().as_ref())
            .await
        {
            Ok(attest_level) => {
                if crate::audit::is_enabled() {
                    // #10830 (`SEC-P2-4`) — attribute link audit event to the
                    // authenticated HTTP caller, never the hardcoded `ai:http` sentinel.
                    crate::audit::emit(crate::audit::EventBuilder::new(
                        crate::audit::AuditAction::Link,
                        crate::audit::actor(
                            &caller,
                            crate::audit::synthesis_sources::HTTP_HEADER,
                            None,
                        ),
                        crate::audit::target_memory(
                            source_id.clone(),
                            String::new(),
                            Some(format!("{target_id} -> {relation}")),
                            None,
                            None,
                        ),
                    ));
                }
                // #950 / `#10830` (`PERF-P1-3`): reuse the already-fetched
                // `source_mem` for webhook anchor, federation scope, and
                // swarm-guard; only fall back to `app.store.get` when the
                // daemon principal skipped the up-front visibility fetch.
                if source_mem.is_none() {
                    match app.store.get(&ctx, &source_id).await {
                        Ok(m) => source_mem = Some(m),
                        Err(e) => {
                            tracing::warn!(
                                source_id = %source_id,
                                target_id = %target_id,
                                relation = %relation,
                                error = %e,
                                "link committed but the source-memory anchor lookup failed — \
                                 memory_link_created will NOT be dispatched for this link (#2596)"
                            );
                        }
                    }
                }
                if let Some(ref src) = source_mem {
                    let link_owner = src
                        .metadata
                        .get("agent_id")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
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
                        &src.namespace,
                        link_owner.as_deref(),
                        details,
                    )
                    .await;
                }
                let mut receipt = json!({
                    "linked": true,
                    "source_id": source_id,
                    "target_id": target_id,
                    "relation": relation,
                    (field_names::ATTEST_LEVEL): attest_level,
                });
                let need_target_for_supersedes =
                    link.relation == crate::models::MemoryLinkRelation::Supersedes;
                let need_federation = app.federation.as_ref().is_some();
                if target_mem.is_none()
                    && (need_target_for_supersedes || need_federation)
                    && let Ok(t) = app.store.get(&ctx, &target_id).await
                {
                    target_mem = Some(t);
                }
                if need_target_for_supersedes && auto_close_superseded {
                    let closed_at = Utc::now().to_rfc3339();
                    match app
                        .store
                        .close_superseded_memory(&ctx, &target_id, &closed_at)
                        .await
                    {
                        Ok(true) => {
                            receipt[field_names::SUPERSEDED_CLOSED] = json!(true);
                            receipt[field_names::SUPERSEDED_VALID_UNTIL] = json!(closed_at);
                        }
                        Ok(false) => {}
                        Err(e) => return store_err_to_response(e),
                    }
                } else if need_target_for_supersedes
                    && let Some(ref target) = target_mem
                    && pg_endpoint_readable_for_ctx(target, &ctx)
                {
                    crate::models::MemoryLinkRelation::insert_target_active_warning(
                        &mut receipt,
                        target.priority,
                        target.confidence,
                        target.expires_at.as_deref(),
                        Utc::now(),
                    );
                }
                // #9996 — assemble both endpoint namespaces from the
                // already-fetched rows (zero redundant `app.store.get` RTTs).
                let mut link_ns = crate::federation::outbound_scope::ItemNamespaces::new();
                if let Some(ref src) = source_mem {
                    link_ns.insert(&source_id, &src.namespace);
                }
                if let Some(ref tgt) = target_mem
                    && pg_endpoint_readable_for_ctx(tgt, &ctx)
                {
                    link_ns.insert(&target_id, &tgt.namespace);
                }
                if need_federation
                    && let Err(resp) = crate::handlers::fed_fanout::fanout_into(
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

    // `#10830` (`PERF-P1-3` + `PERF-P1-4`) — execute the entire SQLite
    // `create_link` validation, quota, write, webhook, contamination stamp,
    // and endpoint metadata capture in ONE `db_op` call on the blocking pool,
    // reusing `source_mem` and `target_mem` without redundant `db::get` reads.
    enum SqliteLinkDbOutcome {
        Created {
            attest_level: &'static str,
            link_ns: crate::federation::outbound_scope::ItemNamespaces,
            source_namespace: String,
            supersedes_target: Option<(i32, f64, Option<String>)>,
            superseded_closed_at: Option<String>,
        },
        CreateError(anyhow::Error),
        ShortCircuit(axum::response::Response),
    }

    let source_id_db = source_id.clone();
    let target_id_db = target_id.clone();
    let relation_db = relation.clone();
    let caller_db = caller.clone();
    let keypair_db = std::sync::Arc::clone(&app.active_keypair);
    let fed_enabled = app.federation.as_ref().is_some();

    let db_outcome = match crate::handlers::transport::db_op(app.db.clone(), move |lock| {
        use crate::handlers::parity::{RefusedResource, RowVisibility, not_visible_refusal};

        // #8994 — source visibility check FIRST for non-daemon callers.
        let mut source_mem: Option<crate::models::Memory> = None;
        if caller_db != sentinels::DAEMON_PRINCIPAL {
            match db::get(&lock.0, &source_id_db) {
                Ok(Some(mem)) => {
                    if RowVisibility::of(&mem, &caller_db) == RowVisibility::NotVisible {
                        return SqliteLinkDbOutcome::ShortCircuit(not_visible_refusal(
                            RefusedResource::SourceMemory(&source_id_db),
                        ));
                    }
                    source_mem = Some(mem);
                }
                Ok(None) => {
                    return SqliteLinkDbOutcome::ShortCircuit(not_visible_refusal(
                        RefusedResource::SourceMemory(&source_id_db),
                    ));
                }
                Err(e) => {
                    tracing::error!("create_link: source visibility lookup failed: {e}");
                    return SqliteLinkDbOutcome::ShortCircuit(
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                        )
                            .into_response(),
                    );
                }
            }
        }

        // #3498 amendment + #8994 — target substrate visibility check for
        // non-`supersedes` links.
        let mut target_mem: Option<crate::models::Memory> = None;
        let is_supersedes = relation_db == crate::models::MemoryLinkRelation::Supersedes.as_str();
        if !is_supersedes {
            let target = match db::get_any(&lock.0, &target_id_db) {
                Ok(mem) => mem,
                Err(error) => {
                    return SqliteLinkDbOutcome::ShortCircuit(
                        crate::handlers::errors::handler_error_500(&error),
                    );
                }
            };
            let hidden_or_absent = target.as_ref().is_none_or(|mem| {
                crate::visibility::is_substrate_namespace(&mem.namespace)
                    && !crate::visibility::is_readable_on_query(
                        mem,
                        Some(&caller_db),
                        Some(&mem.namespace),
                    )
            });
            if hidden_or_absent {
                return SqliteLinkDbOutcome::ShortCircuit(not_visible_refusal(
                    RefusedResource::Memory(&target_id_db),
                ));
            }
            target_mem = target;
        }

        // Fetch source if daemon principal skipped the up-front check.
        let source_mem = match source_mem {
            Some(m) => m,
            None => match db::get(&lock.0, &source_id_db) {
                Ok(Some(m)) => m,
                Ok(None) => {
                    return SqliteLinkDbOutcome::ShortCircuit(not_visible_refusal(
                        RefusedResource::SourceMemory(&source_id_db),
                    ));
                }
                Err(e) => {
                    tracing::error!("create_link: source lookup failed: {e}");
                    return SqliteLinkDbOutcome::ShortCircuit(
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                        )
                            .into_response(),
                    );
                }
            },
        };

        // #941 / #3124 — owner gate.
        let source_owner =
            crate::identity::owner_stamp::OwnerStamp::of(&source_mem.metadata).owner_for_display();
        if caller_db != sentinels::DAEMON_PRINCIPAL
            && !crate::identity::owner_stamp::metadata_admits_mutation(
                &source_mem.metadata,
                &source_id_db,
                &caller_db,
                true,
                crate::identity::owner_stamp::MutationSite::sqlite(
                    crate::identity::owner_stamp::funnel::LINK,
                ),
            )
        {
            tracing::warn!(
                target: crate::handlers::AUTHZ_TRACE_TARGET,
                "POST /api/v1/links 403: caller {caller_db} != source owner {source_owner} (source_id={source_id_db})"
            );
            return SqliteLinkDbOutcome::ShortCircuit(crate::handlers::parity::owner_gate_refusal(
                crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER,
                Some(caller_db.as_str()),
                RefusedResource::SourceMemory(&source_id_db),
            ));
        }

        if is_supersedes && auto_close_superseded {
            match super::helpers::authorize_sqlite_auto_close_target(
                &lock.0,
                &caller_db,
                &target_id_db,
            ) {
                Ok(target) => target_mem = Some(target),
                Err(refusal) => return SqliteLinkDbOutcome::ShortCircuit(refusal),
            }
        }

        // #1621 — K8 link quota.
        if !caller_db.is_empty()
            && let Err(e) = crate::storage::quotas_sqlite::check_and_record(
                &lock.0,
                &caller_db,
                &source_mem.namespace,
                crate::quotas::QuotaOp::Link,
            )
        {
            return SqliteLinkDbOutcome::ShortCircuit(match e {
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
            });
        }

        // v0.7 H2 — create & sign link.
        let attest_level = match db::create_link_signed(
            &lock.0,
            &source_id_db,
            &target_id_db,
            &relation_db,
            keypair_db.as_ref().as_ref(),
        ) {
            Ok(level) => level,
            Err(e) => return SqliteLinkDbOutcome::CreateError(e),
        };

        // v0.6.4-017 / `#10830` (`PERF-P1-3`) — reuse `source_mem` directly
        // for `memory_link_created` webhook dispatch instead of re-reading.
        let link_owner = source_mem
            .metadata
            .get("agent_id")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let details = serde_json::to_value(crate::subscriptions::LinkCreatedEventDetails {
            target_id: target_id_db.clone(),
            relation: relation_db.clone(),
        })
        .ok();
        crate::subscriptions::dispatch_event_with_details(
            &lock.0,
            crate::subscriptions::webhook_events::MEMORY_LINK_CREATED,
            &source_id_db,
            &source_mem.namespace,
            link_owner.as_deref(),
            &lock.1,
            details,
        );

        // #10646 (G-09a) / #3324 — best-effort contamination marker.
        let _ = crate::storage::contamination_marker::stamp_on_reflection_supersedes_sqlite(
            &lock.0,
            &source_id_db,
            &target_id_db,
            &relation_db,
            crate::storage::StampAuthority::Caller(&caller_db),
        );

        // Fetch target once if `supersedes` skipped the up-front check and we
        // need it for either the advisory warning or federation outbound scope.
        if target_mem.is_none() && (is_supersedes || fed_enabled) {
            target_mem = db::get(&lock.0, &target_id_db).ok().flatten();
        }
        let mut link_ns = crate::federation::outbound_scope::ItemNamespaces::new();
        if fed_enabled {
            link_ns.insert(&source_id_db, &source_mem.namespace);
            if let Some(ref tgt) = target_mem
                && tgt.lifecycle_state.is_recall_visible()
            {
                link_ns.insert(&target_id_db, &tgt.namespace);
            }
        }
        let mut superseded_closed_at: Option<String> = None;
        if is_supersedes && auto_close_superseded {
            let closed_at = Utc::now().to_rfc3339();
            match db::close_superseded_memory(&lock.0, &target_id_db, &closed_at) {
                Ok(true) => superseded_closed_at = Some(closed_at),
                Ok(false) => {}
                Err(e) => return SqliteLinkDbOutcome::CreateError(e),
            }
        }
        let supersedes_target = if is_supersedes && superseded_closed_at.is_none() {
            target_mem
                .as_ref()
                .filter(|m| {
                    m.lifecycle_state.is_recall_visible()
                        && (caller_db == sentinels::DAEMON_PRINCIPAL
                            || crate::visibility::is_readable_on_query(
                                m,
                                Some(&caller_db),
                                Some(&m.namespace),
                            ))
                })
                .map(|m| (m.priority, m.confidence, m.expires_at.clone()))
        } else {
            None
        };
        SqliteLinkDbOutcome::Created {
            attest_level,
            link_ns,
            source_namespace: source_mem.namespace,
            supersedes_target,
            superseded_closed_at,
        }
    })
    .await
    {
        Ok(o) => o,
        Err(e) => {
            tracing::error!(
                target: crate::handlers::transport::DB_OP_TRACE_TARGET,
                error = %e,
                "create_link (sqlite): db_op dispatch failed"
            );
            return crate::handlers::errors::handler_error_500(&e);
        }
    };

    match db_outcome {
        SqliteLinkDbOutcome::ShortCircuit(resp) => resp,
        SqliteLinkDbOutcome::Created {
            attest_level,
            link_ns,
            source_namespace,
            supersedes_target,
            superseded_closed_at,
        } => {
            let mut receipt = json!({"linked": true, (field_names::ATTEST_LEVEL): attest_level});
            if let Some(closed_at) = superseded_closed_at {
                receipt[field_names::SUPERSEDED_CLOSED] = json!(true);
                receipt[field_names::SUPERSEDED_VALID_UNTIL] = json!(closed_at);
            } else if let Some((priority, confidence, expires_at)) = supersedes_target {
                crate::models::MemoryLinkRelation::insert_target_active_warning(
                    &mut receipt,
                    priority,
                    confidence,
                    expires_at.as_deref(),
                    Utc::now(),
                );
            }
            if app.federation.as_ref().is_some() {
                let relation_typed =
                    crate::models::MemoryLinkRelation::from_str(&relation).unwrap_or_default();
                let link = crate::models::MemoryLink {
                    source_id: source_id.clone(),
                    target_id: target_id.clone(),
                    relation: relation_typed,
                    created_at: chrono::Utc::now().to_rfc3339(),
                    signature: None,
                    observed_by: None,
                    valid_from: None,
                    valid_until: None,
                    attest_level: None,
                    source_cid: None,
                    target_cid: None,
                };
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
                let ns = link_ns
                    .get(&source_id)
                    .map(str::to_string)
                    .unwrap_or(source_namespace);
                if let Some(snap) =
                    crate::swarm_guard::global_guard().record_contradiction(&ns, Some(&source_id))
                    && let Err(e) =
                        crate::handlers::transport::db_op(app.db.clone(), move |guard| {
                            crate::storage::swarm_guard_stop::emit_trip_audit_sqlite(
                                &guard.0, &snap,
                            );
                        })
                        .await
                {
                    tracing::warn!(
                        target: crate::handlers::transport::DB_OP_TRACE_TARGET,
                        error = %e,
                        "create_link: swarm_guard trip audit could not be dispatched"
                    );
                }
            }
            (StatusCode::CREATED, Json(receipt)).into_response()
        }
        SqliteLinkDbOutcome::CreateError(e) => {
            if let Some(se) = e.downcast_ref::<db::StorageError>() {
                match se {
                    db::StorageError::LinkReflectionCycle { .. }
                    | db::StorageError::LinkForwardTimestamp { .. } => {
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
