// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10816` — `POST /api/v1/memories/resolve` HTTP handler (SQLite + PG parity).
//!
//! Atomically inserts `winner_id supersedes loser_id`, either demotes
//! (`priority = 1, confidence = 0.1`) or archives (`archive_reason =
//! "superseded"`, preserving edges in `archived_memory_links`) the loser, and
//! refreshes the winner's TTL in a single database transaction.

use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use serde_json::json;

use crate::db;
use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
use crate::handlers::identity_binding::IdentityHeaders;
#[cfg(feature = "sal")]
use crate::handlers::store_err_to_response;
use crate::identity::sentinels;
use crate::models::{
    MID_TTL_EXTEND_SECS, MemoryLinkRelation, ResolveMode, SHORT_TTL_EXTEND_SECS, field_names,
};
use crate::validate;

const ALLOWED_RESOLVE_FIELDS: &[&str] = &["winner_id", "loser_id", "mode"];
const SUPERSEDES_REL: &str = MemoryLinkRelation::Supersedes.as_str();

fn parse_resolve_body(
    raw: &serde_json::Value,
) -> Result<(String, String, ResolveMode), ResponseError> {
    let obj = raw
        .as_object()
        .ok_or_else(|| ResponseError::BadRequest(json!({"error": "expected JSON object body"})))?;

    let mut unknown: Vec<String> = obj
        .keys()
        .filter(|k| !ALLOWED_RESOLVE_FIELDS.contains(&k.as_str()))
        .cloned()
        .collect();
    if !unknown.is_empty() {
        unknown.sort();
        return Err(ResponseError::BadRequest(
            json!({"error": super::helpers::ERR_UNKNOWN_FIELD, "fields": unknown}),
        ));
    }

    let req_str = |key: &str| -> Result<String, ResponseError> {
        match obj.get(key) {
            Some(serde_json::Value::String(s)) if !s.is_empty() => Ok(s.clone()),
            Some(serde_json::Value::String(_)) | None => Err(ResponseError::BadRequest(
                json!({"error": format!("missing or empty field `{key}`")}),
            )),
            Some(_) => Err(ResponseError::BadRequest(
                json!({"error": format!("invalid type for field `{key}`: expected string")}),
            )),
        }
    };
    let winner_id = req_str("winner_id")?;
    let loser_id = req_str("loser_id")?;
    let mode = match obj.get("mode") {
        None | Some(serde_json::Value::Null) => ResolveMode::Demote,
        Some(serde_json::Value::String(s)) if s == ResolveMode::Demote.as_str() => {
            ResolveMode::Demote
        }
        Some(serde_json::Value::String(s)) if s == ResolveMode::Archive.as_str() => {
            ResolveMode::Archive
        }
        Some(serde_json::Value::String(s)) => {
            return Err(ResponseError::BadRequest(json!({
                "error": "invalid_mode",
                "got": s,
                "allowed": [ResolveMode::Demote.as_str(), ResolveMode::Archive.as_str()],
            })));
        }
        Some(_) => {
            return Err(ResponseError::BadRequest(
                json!({"error": "invalid type for field `mode`: expected string"}),
            ));
        }
    };
    Ok((winner_id, loser_id, mode))
}

#[derive(Debug)]
enum ResponseError {
    BadRequest(serde_json::Value),
}

fn owner_from_metadata(metadata: &serde_json::Value) -> Option<String> {
    match crate::identity::owner_stamp::OwnerStamp::of(metadata) {
        crate::identity::owner_stamp::OwnerStamp::Stamped(s) => Some(s.to_string()),
        crate::identity::owner_stamp::OwnerStamp::Unstamped
        | crate::identity::owner_stamp::OwnerStamp::Malformed => None,
    }
}

fn build_fanout_link(winner_id: &str, loser_id: &str) -> crate::models::MemoryLink {
    crate::models::MemoryLink {
        source_id: winner_id.to_string(),
        target_id: loser_id.to_string(),
        relation: MemoryLinkRelation::Supersedes,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    }
}

fn build_endpoint_namespaces(
    winner_id: &str,
    winner_ns: &str,
    loser_id: &str,
    loser_ns: &str,
) -> crate::federation::outbound_scope::ItemNamespaces {
    let mut ns = crate::federation::outbound_scope::ItemNamespaces::new();
    ns.insert(winner_id, winner_ns);
    ns.insert(loser_id, loser_ns);
    ns
}

/// `POST /api/v1/memories/resolve` — atomically record `winner supersedes loser`,
/// demote or archive the loser, and extend the winner's TTL.
#[allow(clippy::too_many_lines)]
pub async fn resolve_memory(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(raw): Json<serde_json::Value>,
) -> impl IntoResponse {
    // #2125 / #10040 — enforce bound per-agent identity BEFORE any DB probe
    // (including `resolve_pre_event_namespaces` for the PreLink gate).
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "resolve_memory",
    ) {
        return resp;
    }
    if crate::identity::attest::require_agent_attestation_for(
        crate::identity::attest::WriteSurface::HttpDirect,
    ) && !matches!(
        app.http_identity_mode,
        crate::config::HttpIdentityMode::Enforce
    ) && !headers.has_cert_agent()
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "code": crate::errors::error_codes::ATTESTATION_FAILED,
                "error": crate::handlers::errors::ATTESTATION_FAILED_MSG,
            })),
        )
            .into_response();
    }

    let (winner_id, loser_id, mode) = match parse_resolve_body(&raw) {
        Ok(parsed) => parsed,
        Err(ResponseError::BadRequest(body)) => {
            return (StatusCode::BAD_REQUEST, Json(body)).into_response();
        }
    };

    if let Err(e) =
        validate::RequestValidator::validate_link_triple(&winner_id, &loser_id, SUPERSEDES_REL)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }

    // Consult the PreLink enforcement gate across BOTH endpoint namespaces.
    let endpoint_ids = vec![winner_id.clone(), loser_id.clone()];
    let link_namespaces =
        crate::handlers::create::resolve_pre_event_namespaces(&app, &headers, &endpoint_ids).await;
    if let Some(resp) = crate::handlers::create::http_pre_event_gate(
        crate::hooks::HookEvent::PreLink,
        link_namespaces,
        raw.clone(),
    ) {
        return resp;
    }

    let caller = match crate::handlers::parity::resolve_caller_agent_id(None, &headers, None) {
        Ok(c) => c,
        Err(err) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": err}))).into_response();
        }
    };

    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = match crate::handlers::parity::http_caller_ctx_checked(&headers, None) {
            Ok(ctx) => ctx,
            Err(refusal) => return refusal,
        };
        // Pre-check BOTH endpoints before the atomic write so hidden rows
        // return 404 identically to absent rows (no 403/404 oracle) and we
        // retain namespace/owner metadata even if `Archive` deletes the loser.
        let winner_mem = match app.store.get(&ctx, &winner_id).await {
            Ok(m) => m,
            Err(crate::store::StoreError::NotFound { .. }) => {
                return crate::handlers::parity::not_visible_refusal(
                    crate::handlers::parity::RefusedResource::SourceMemory(&winner_id),
                );
            }
            Err(other) => return store_err_to_response(other),
        };
        let loser_mem = match app.store.get(&ctx, &loser_id).await {
            Ok(m) => m,
            Err(crate::store::StoreError::NotFound { .. }) => {
                return crate::handlers::parity::not_visible_refusal(
                    crate::handlers::parity::RefusedResource::Memory(&loser_id),
                );
            }
            Err(other) => return store_err_to_response(other),
        };
        return match app
            .store
            .resolve_link_atomic(
                &ctx,
                &winner_id,
                &loser_id,
                mode,
                app.active_keypair.as_ref().as_ref(),
                SHORT_TTL_EXTEND_SECS,
                MID_TTL_EXTEND_SECS,
            )
            .await
        {
            Ok(outcome) => {
                if outcome.loser_archived {
                    let mut idx_lock = app.vector_index.write().await;
                    if let Some(idx) = idx_lock.as_mut() {
                        idx.remove(&loser_id);
                    }
                }
                if crate::audit::is_enabled() {
                    crate::audit::emit(crate::audit::EventBuilder::new(
                        crate::audit::AuditAction::Link,
                        crate::audit::actor(sentinels::AI_HTTP, "http_body", None),
                        crate::audit::target_memory(
                            winner_id.clone(),
                            winner_mem.namespace.clone(),
                            Some(format!(
                                "{loser_id} -> {SUPERSEDES_REL} ({})",
                                mode.as_str()
                            )),
                            None,
                            None,
                        ),
                    ));
                }
                let owner = owner_from_metadata(&winner_mem.metadata);
                let details = serde_json::to_value(crate::subscriptions::LinkCreatedEventDetails {
                    target_id: loser_id.clone(),
                    relation: SUPERSEDES_REL.to_string(),
                })
                .ok();
                crate::handlers::dispatch_event_postgres(
                    &app,
                    crate::subscriptions::webhook_events::MEMORY_LINK_CREATED,
                    &winner_id,
                    &winner_mem.namespace,
                    owner.as_deref(),
                    details,
                )
                .await;
                let mut receipt = json!({
                    "resolved": true,
                    "winner_id": winner_id,
                    "loser_id": loser_id,
                    "relation": SUPERSEDES_REL,
                    "mode": outcome.mode.as_str(),
                    (field_names::LOSER_DEMOTED): outcome.loser_demoted,
                    (field_names::LOSER_ARCHIVED): outcome.loser_archived,
                    (field_names::ATTEST_LEVEL): outcome.attest_level,
                });
                if app.federation.as_ref().is_some() {
                    let link_ns = build_endpoint_namespaces(
                        &winner_id,
                        &winner_mem.namespace,
                        &loser_id,
                        &loser_mem.namespace,
                    );
                    let link = build_fanout_link(&winner_id, &loser_id);
                    if let Err(resp) = crate::handlers::fed_fanout::fanout_into(
                        &app,
                        crate::handlers::fed_fanout::FanoutEffect::Link(&link, &link_ns),
                        &mut receipt,
                    )
                    .await
                    {
                        return resp;
                    }
                    if outcome.loser_archived {
                        let mut loser_ns = crate::federation::outbound_scope::ItemNamespaces::new();
                        loser_ns.insert(&loser_id, &loser_mem.namespace);
                        if let Err(resp) = crate::handlers::fed_fanout::fanout_into(
                            &app,
                            crate::handlers::fed_fanout::FanoutEffect::Archive(
                                &loser_id, &loser_ns,
                            ),
                            &mut receipt,
                        )
                        .await
                        {
                            return resp;
                        }
                    } else if outcome.loser_demoted {
                        match app.store.get(&ctx, &loser_id).await {
                            Ok(demoted) => {
                                if let Err(resp) = crate::handlers::fed_fanout::fanout_into(
                                    &app,
                                    crate::handlers::fed_fanout::FanoutEffect::Store(&demoted),
                                    &mut receipt,
                                )
                                .await
                                {
                                    return resp;
                                }
                            }
                            Err(_) => {
                                if let Err(resp) =
                                    crate::handlers::fed_fanout::readback_failed(&app, &loser_id)
                                {
                                    return resp;
                                }
                            }
                        }
                    }
                }
                (StatusCode::OK, Json(receipt)).into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    fn load_visible_sqlite(
        conn: &rusqlite::Connection,
        caller: &str,
        id: &str,
        resource: crate::handlers::parity::RefusedResource<'_>,
    ) -> Result<crate::models::Memory, axum::response::Response> {
        match db::get(conn, id) {
            Ok(Some(m))
                if caller == sentinels::DAEMON_PRINCIPAL
                    || crate::visibility::is_readable_on_query(
                        &m,
                        Some(caller),
                        Some(&m.namespace),
                    ) =>
            {
                Ok(m)
            }
            Ok(_) => Err(crate::handlers::parity::not_visible_refusal(resource)),
            Err(e) => {
                tracing::error!("resolve_memory: lookup failed: {e}");
                Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                )
                    .into_response())
            }
        }
    }

    let caller_for_op = caller.clone();
    let winner_id_for_op = winner_id.clone();
    let loser_id_for_op = loser_id.clone();
    let active_keypair = app.active_keypair.clone();
    let has_federation = app.federation.as_ref().is_some();

    let (outcome, winner_mem, loser_mem, demoted_loser) = match crate::handlers::transport::db_op(
        app.db.clone(),
        move |lock| -> Result<_, axum::response::Response> {
            let winner_mem = load_visible_sqlite(
                &lock.0,
                &caller_for_op,
                &winner_id_for_op,
                crate::handlers::parity::RefusedResource::SourceMemory(&winner_id_for_op),
            )?;
            let loser_mem = load_visible_sqlite(
                &lock.0,
                &caller_for_op,
                &loser_id_for_op,
                crate::handlers::parity::RefusedResource::Memory(&loser_id_for_op),
            )?;

            // #1786 / #1929 — caller must own BOTH winner and loser (daemon principal exempt).
            if caller_for_op != sentinels::DAEMON_PRINCIPAL {
                if !crate::identity::owner_stamp::metadata_admits_mutation(
                    &winner_mem.metadata,
                    &winner_id_for_op,
                    &caller_for_op,
                    true,
                    crate::identity::owner_stamp::MutationSite::sqlite(
                        crate::identity::owner_stamp::funnel::LINK,
                    ),
                ) {
                    return Err(crate::handlers::parity::owner_gate_refusal(
                        crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER,
                        Some(caller_for_op.as_str()),
                        crate::handlers::parity::RefusedResource::SourceMemory(&winner_id_for_op),
                    ));
                }
                if !crate::identity::owner_stamp::metadata_admits_mutation(
                    &loser_mem.metadata,
                    &loser_id_for_op,
                    &caller_for_op,
                    false,
                    crate::identity::owner_stamp::MutationSite::sqlite(
                        crate::identity::owner_stamp::funnel::LINK,
                    ),
                ) {
                    return Err(crate::handlers::parity::owner_gate_refusal(
                        crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY,
                        Some(caller_for_op.as_str()),
                        crate::handlers::parity::RefusedResource::Memory(&loser_id_for_op),
                    ));
                }
            }

            if !caller_for_op.is_empty()
                && let Err(e) = crate::storage::quotas_sqlite::check_and_record(
                    &lock.0,
                    &caller_for_op,
                    &winner_mem.namespace,
                    crate::quotas::QuotaOp::Link,
                )
            {
                return Err(match e {
                    crate::quotas::QuotaCheckError::Quota(qe) => {
                        crate::handlers::errors::quota_exceeded_response(&qe)
                    }
                    crate::quotas::QuotaCheckError::Sql(se) => {
                        tracing::error!("resolve_memory: quota substrate error: {se}");
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"error": crate::errors::msg::QUOTA_CHECK_FAILED})),
                        )
                            .into_response()
                    }
                });
            }

            // #10816 (TB-R2-S1) — capture downstream lineage IDs BEFORE Archive
            // deletes `loser_id` and cascades live `memory_links`.
            let pre_descendants = if mode == ResolveMode::Archive {
                crate::storage::lineage_descendants(&lock.0, &loser_id_for_op, db::LINEAGE_MAX_DEPTH)
                    .ok()
                    .map(|nodes| nodes.into_iter().map(|n| n.id).collect::<Vec<_>>())
            } else {
                None
            };

            let outcome = match db::resolve_link_atomic_signed(
                &lock.0,
                &winner_id_for_op,
                &loser_id_for_op,
                mode,
                active_keypair.as_ref().as_ref(),
                SHORT_TTL_EXTEND_SECS,
                MID_TTL_EXTEND_SECS,
            ) {
                Ok(outcome) => outcome,
                Err(e) => {
                    if !caller_for_op.is_empty()
                        && let Err(re) = crate::quotas::refund_op(
                            &lock.0,
                            &caller_for_op,
                            &winner_mem.namespace,
                            crate::quotas::QuotaOp::Link,
                        )
                    {
                        tracing::warn!(
                            agent_id = %caller_for_op,
                            namespace = %winner_mem.namespace,
                            delta = 0_i64,
                            error = %re,
                            "#9617: quota link refund failed on resolve error path"
                        );
                    }
                    return Err(crate::handlers::errors::anyhow_error_response(&e));
                }
            };

            // Post-commit webhook fanout + #3324 contamination hook (using pre-captured
            // endpoint rows AND descendant IDs so Archive mode still stamps lineage).
            let owner = owner_from_metadata(&winner_mem.metadata);
            let details = serde_json::to_value(crate::subscriptions::LinkCreatedEventDetails {
                target_id: loser_id_for_op.clone(),
                relation: SUPERSEDES_REL.to_string(),
            })
            .ok();
            crate::subscriptions::dispatch_event_with_details(
                &lock.0,
                crate::subscriptions::webhook_events::MEMORY_LINK_CREATED,
                &winner_id_for_op,
                &winner_mem.namespace,
                owner.as_deref(),
                &lock.1,
                details,
            );
            let _ = crate::storage::contamination_marker::stamp_on_reflection_supersedes_with_descendants_sqlite(
                &lock.0,
                &winner_id_for_op,
                &loser_id_for_op,
                SUPERSEDES_REL,
                crate::storage::StampAuthority::Caller(&caller_for_op),
                Some(&winner_mem),
                Some(&loser_mem),
                pre_descendants.as_deref(),
            );
            let demoted_loser = if outcome.loser_demoted && has_federation {
                db::get(&lock.0, &loser_id_for_op).ok().flatten()
            } else {
                None
            };
            Ok((outcome, winner_mem, loser_mem, demoted_loser))
        },
    )
    .await
    {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(resp)) => return resp,
        Err(e) => {
            tracing::error!(
                target: crate::handlers::transport::DB_OP_TRACE_TARGET,
                error = %e,
                "resolve_memory (sqlite): db_op dispatch failed"
            );
            return crate::handlers::errors::handler_error_500(&e);
        }
    };

    if outcome.loser_archived {
        let mut idx_lock = app.vector_index.write().await;
        if let Some(idx) = idx_lock.as_mut() {
            idx.remove(&loser_id);
        }
    }
    if crate::audit::is_enabled() {
        crate::audit::emit(crate::audit::EventBuilder::new(
            crate::audit::AuditAction::Link,
            crate::audit::actor(sentinels::AI_HTTP, "http_body", None),
            crate::audit::target_memory(
                winner_id.clone(),
                winner_mem.namespace.clone(),
                Some(format!(
                    "{loser_id} -> {SUPERSEDES_REL} ({})",
                    mode.as_str()
                )),
                None,
                None,
            ),
        ));
    }

    let mut receipt = json!({
        "resolved": true,
        "winner_id": winner_id,
        "loser_id": loser_id,
        "relation": SUPERSEDES_REL,
        "mode": outcome.mode.as_str(),
        (field_names::LOSER_DEMOTED): outcome.loser_demoted,
        (field_names::LOSER_ARCHIVED): outcome.loser_archived,
        (field_names::ATTEST_LEVEL): outcome.attest_level,
    });
    if app.federation.as_ref().is_some() {
        let link_ns = build_endpoint_namespaces(
            &winner_id,
            &winner_mem.namespace,
            &loser_id,
            &loser_mem.namespace,
        );
        let link = build_fanout_link(&winner_id, &loser_id);
        if let Err(resp) = crate::handlers::fed_fanout::fanout_into(
            &app,
            crate::handlers::fed_fanout::FanoutEffect::Link(&link, &link_ns),
            &mut receipt,
        )
        .await
        {
            return resp;
        }
        if outcome.loser_archived {
            let mut loser_ns = crate::federation::outbound_scope::ItemNamespaces::new();
            loser_ns.insert(&loser_id, &loser_mem.namespace);
            if let Err(resp) = crate::handlers::fed_fanout::fanout_into(
                &app,
                crate::handlers::fed_fanout::FanoutEffect::Archive(&loser_id, &loser_ns),
                &mut receipt,
            )
            .await
            {
                return resp;
            }
        } else if outcome.loser_demoted {
            match demoted_loser {
                Some(ref demoted) => {
                    if let Err(resp) = crate::handlers::fed_fanout::fanout_into(
                        &app,
                        crate::handlers::fed_fanout::FanoutEffect::Store(demoted),
                        &mut receipt,
                    )
                    .await
                    {
                        return resp;
                    }
                }
                None => {
                    if let Err(resp) = crate::handlers::fed_fanout::readback_failed(&app, &loser_id)
                    {
                        return resp;
                    }
                }
            }
        }
    }
    (StatusCode::OK, Json(receipt)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_resolve_body_rejects_unknown_and_bad_mode_10816() {
        assert!(
            parse_resolve_body(&json!({"winner_id": "a", "loser_id": "b", "extra": 1})).is_err()
        );
        assert!(
            parse_resolve_body(&json!({"winner_id": "a", "loser_id": "b", "mode": "drop"}))
                .is_err()
        );
        let (w, l, m) = parse_resolve_body(&json!({"winner_id": "a", "loser_id": "b"})).unwrap();
        assert_eq!((w.as_str(), l.as_str(), m), ("a", "b", ResolveMode::Demote));
        let (_, _, m2) =
            parse_resolve_body(&json!({"winner_id": "a", "loser_id": "b", "mode": "archive"}))
                .unwrap();
        assert_eq!(m2, ResolveMode::Archive);
    }

    #[tokio::test]
    async fn resolve_memory_sqlite_runs_via_db_op_for_demote_and_archive() {
        use std::collections::HashMap;
        use std::sync::Arc;

        let db = crate::test_harness::test_state();
        {
            let lock = db.lock().await;
            for (id, title) in [
                ("mem-win-1", "winner-1"),
                ("mem-lose-1", "loser-1"),
                ("mem-lose-2", "loser-2"),
            ] {
                let now = chrono::Utc::now().to_rfc3339();
                let mut m = crate::models::Memory {
                    id: id.to_string(),
                    namespace: "default".to_string(),
                    title: title.to_string(),
                    content: format!("content-{id}"),
                    priority: 5,
                    confidence: 0.9,
                    created_at: now.clone(),
                    updated_at: now,
                    ..crate::models::Memory::default()
                };
                m.metadata = json!({"agent_id": "alice", "scope": "shared"});
                db::insert(&lock.0, &m).expect("insert test memory");
            }
        }

        let mut key_map = HashMap::new();
        key_map.insert(
            crate::handlers::identity_binding::api_key_sha256_hex("tok-alice-resolve"),
            "alice".to_string(),
        );
        let mut app = crate::handlers::tests::test_app_state(db.clone());
        app.enrolled_agent_keys =
            Arc::new(crate::handlers::identity_binding::EnrolledAgentKeys::from_map(key_map));

        let headers =
            crate::handlers::tests::test_enrolled_identity_headers("tok-alice-resolve", "alice");

        // 1. Demote mode executes asynchronously via db_op and returns 200.
        let resp = resolve_memory(
            State(app.clone()),
            headers.clone(),
            Json(json!({
                "winner_id": "mem-win-1",
                "loser_id": "mem-lose-1",
                "mode": "demote",
            })),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("read body");
        let val: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(val["resolved"], json!(true));
        assert_eq!(val[field_names::LOSER_DEMOTED], json!(true));
        assert_eq!(val[field_names::LOSER_ARCHIVED], json!(false));

        // 2. Archive mode executes via db_op and archives loser.
        let resp2 = resolve_memory(
            State(app),
            headers,
            Json(json!({
                "winner_id": "mem-win-1",
                "loser_id": "mem-lose-2",
                "mode": "archive",
            })),
        )
        .await
        .into_response();
        assert_eq!(resp2.status(), StatusCode::OK);
        let body2 = axum::body::to_bytes(resp2.into_body(), 64 * 1024)
            .await
            .expect("read body2");
        let val2: serde_json::Value = serde_json::from_slice(&body2).expect("json2");
        assert_eq!(val2["resolved"], json!(true));
        assert_eq!(val2[field_names::LOSER_ARCHIVED], json!(true));

        let lock = db.lock().await;
        assert!(db::get(&lock.0, "mem-lose-2").expect("get").is_none());
    }

    #[test]
    fn resolve_pure_helpers_fanout_namespaces_and_owner_cov() {
        assert_eq!(owner_from_metadata(&json!({})), None);
        assert_eq!(
            owner_from_metadata(&json!({"agent_id": "ai:alice"})).as_deref(),
            Some("ai:alice")
        );
        let link = build_fanout_link("win-1", "lose-1");
        assert_eq!(link.source_id, "win-1");
        assert_eq!(link.target_id, "lose-1");
        assert_eq!(link.relation, MemoryLinkRelation::Supersedes);
        let ns = build_endpoint_namespaces("win-1", "ns-a", "lose-1", "ns-b");
        assert_eq!(ns.get("win-1"), Some("ns-a"));
        assert_eq!(ns.get("lose-1"), Some("ns-b"));
    }
}
