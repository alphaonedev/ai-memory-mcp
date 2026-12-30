// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde_json::json;

use crate::db;
use crate::models::UpdateMemory;
use crate::validate;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;

use super::helpers::{UpdateSwarmGuardProbes, parse_if_match_version, regenerate_embedding};
#[cfg(feature = "sal")]
use super::helpers::{parse_pg_conflict_stored_version, pg_reembed_after_update};

#[allow(clippy::too_many_lines)]
pub async fn update_memory(
    State(app): State<AppState>,
    Path(id): Path<String>,
    headers: IdentityHeaders,
    Json(body): Json<UpdateMemory>,
) -> impl IntoResponse {
    let response = update_memory_write(State(app.clone()), Path(id), headers, Json(body))
        .await
        .into_response();
    crate::handlers::write_receipt::complete(
        &app,
        response,
        crate::handlers::write_receipt::WriterConnection::Legacy,
    )
    .await
}

#[allow(clippy::too_many_lines)]
async fn update_memory_write(
    State(app): State<AppState>,
    Path(id): Path<String>,
    headers: IdentityHeaders,
    Json(body): Json<UpdateMemory>,
) -> impl IntoResponse {
    let state = app.db.clone();
    if let Err(e) = validate::validate_id(&id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    // #2044 (#2032-A / H1 IDOR) — per-agent-key identity gate.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "update_memory",
    ) {
        return resp;
    }
    // #10830 (`S3-P1-1`) — `PUT /memories/{id}` carries no caller Ed25519
    // signature; refuse under `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1` / `asi-hard`.
    if crate::identity::attest::global_strict_attestation_enabled() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "code": crate::errors::error_codes::ATTESTATION_FAILED,
                "error": crate::identity::attest::ATTESTATION_REFUSED_UNSIGNED_SURFACE,
            })),
        )
            .into_response();
    }
    if let Err(e) = validate::RequestValidator::validate_update(&body) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    // #10817 — validate optional `review_due_at` (or inline `metadata.review_due_at`)
    // via WriteClock before backend dispatch so both PG and SQLite reject invalid timestamps with 400.
    let validated_review_due_at: Option<Option<String>> = match body.review_due_at.as_deref() {
        None => None,
        Some(raw) if raw.trim().is_empty() => Some(None),
        Some(raw) => match crate::models::review_due::validate_review_due_at(raw) {
            Ok(canon) => Some(Some(canon)),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response();
            }
        },
    };
    if validated_review_due_at.is_none()
        && let Some(ref meta) = body.metadata
    {
        match crate::models::review_due::read_review_due_at_strict(meta) {
            Ok(Some(inline_due)) => {
                if let Err(e) = crate::models::review_due::validate_review_due_at(inline_due) {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": e.to_string()})),
                    )
                        .into_response();
                }
            }
            Ok(None) => {}
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response();
            }
        }
    }
    // v0.7.0 Provenance Gap 1 (#884) — `If-Match: <version>` opt-in
    // optimistic-concurrency gate. When the header is supplied with
    // a parseable integer, the storage::update_with_expected_version
    // path refuses the mutation with a 409 CONFLICT envelope carrying
    // both expected + current versions when the stored row has
    // drifted. When the header is absent (or the RFC 9110 wildcard `*`,
    // "any current representation"), the legacy last-write-wins
    // behaviour is preserved.
    //
    // #4061 (sibling of the MCP `expected_version` defect) — a PRESENT
    // header that is not a version (`If-Match: not-an-integer`, a weak
    // `W/"3"` tag, a non-ASCII value) used to be read as "no precondition",
    // silently dropping the caller's compare-and-swap fence so a stale write
    // overwrote newer content. It is now REFUSED with 400 before any write.
    let if_match_version: Option<i64> = match parse_if_match_version(&headers) {
        Ok(v) => v,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
        }
    };

    // #930 + #10830 (`SEC-P2-4`) — resolve caller and enforce body.agent_id vs
    // X-Agent-Id header match BEFORE backend dispatch so both PostgreSQL and
    // SQLite refuse a mismatched body.agent_id with HTTP 403.
    let caller = match crate::handlers::parity::resolve_caller_agent_id(
        body.agent_id.as_deref(),
        &headers,
        None,
    ) {
        Ok(c) => c,
        Err(err) if err.contains("agent_id_body_header_mismatch") => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": err,
                    "message": "body.agent_id must match the X-Agent-Id header"
                })),
            )
                .into_response();
        }
        Err(err) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": err}))).into_response();
        }
    };

    // v0.7.0 Wave-3 — Postgres-backed daemons take the SAL trait
    // dispatch path. The trait's `update` accepts an `UpdatePatch`
    // shape; map the `UpdateMemory` body into the trait shape and
    // delegate. The legacy SQLite path below threads federation,
    // embedder regen, audit, and governance hooks; Postgres takes
    // the simpler shape until those layers are also trait-routed.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let mut patch = crate::store::UpdatePatch {
            title: body.title.clone(),
            content: body.content.clone(),
            tier: body.tier.clone(),
            namespace: body.namespace.clone(),
            tags: body.tags.clone(),
            priority: body.priority,
            confidence: body.confidence,
            metadata: body.metadata.clone(),
            // v0.7.0 Provenance Gap 2 (#906) — thread source_uri patch.
            source_uri: body.source_uri.clone(),
            // v1.0.0 #1834 — thread valid_until patch (valid_from immutable).
            valid_until: body.valid_until.clone(),
            // v0.7.0 #1423 — thread expires_at patch. Pre-#1423 the
            // postgres branch built UpdatePatch without expires_at so
            // PUT /memories/{id} silently dropped body.expires_at on
            // a postgres-backed daemon. The sqlite branch never went
            // through UpdatePatch (it builds its own arg list against
            // db::update_with_expected_version) so this was a
            // postgres-only data drop.
            expires_at: body.expires_at.clone(),
            // v0.8.0 Pillar 2 (#1726) — thread the lifecycle transition
            // target so the postgres trait `update` enforces
            // `can_transition_to` (illegal edge → 409 via
            // `StoreError::InvalidTransition`). Already validated above.
            lifecycle_state: body
                .lifecycle_state
                .as_deref()
                .and_then(crate::models::LifecycleState::from_str),
            authority_origin: body.authority_origin,
            authority_origin_operator_verified: None,
            falsifiers: body.falsifiers.clone(),
        };
        // #930 + #10830 (`SEC-P2-4`): reuse the already-validated,
        // body-matched caller resolved above.
        let ctx = crate::store::CallerContext::for_agent(caller.clone());
        // FBL-12 residual (#2378) — charge the storage-byte GROWTH of this
        // in-place update against the row OWNER's per-namespace storage cap
        // BEFORE the trait write lands, mirroring the sqlite branch below.
        // The pre-#2378 postgres branch skipped the quota entirely, so an
        // agent on a postgres daemon could grow each stored row toward
        // MAX_CONTENT_SIZE while `current_storage_bytes` reflected only the
        // store-time bytes — the per-agent storage-cap bypass FBL-12
        // documented, un-fixed on the pg network surface. Keyed on the
        // immutable row owner (`metadata.agent_id`) + effective namespace;
        // a legacy-unowned row (empty owner) is uncharged, mirroring the
        // create path. SAL new-operation recipe (prescribed precedent).
        // PR 9390 L2 (ERRORS-19) — only NotFound means "not visible"; any
        // other store error (I/O, lock, decode) is the error, answered with
        // its own status before anything is written.
        let existing_for_quota = match app.store.get(&ctx, &id).await {
            Ok(existing) => Some(existing),
            Err(crate::store::StoreError::NotFound { .. }) => None,
            Err(e) => {
                return crate::handlers::store_err_to_response_for(
                    e,
                    crate::handlers::parity::RowVisibility::from_scoped_lookup(false),
                );
            }
        };
        // #10817 — apply validated `review_due_at` patch onto PG `patch.metadata`
        // (preserving existing metadata when caller omitted `body.metadata`).
        if let Some(ref due_action) = validated_review_due_at {
            let mut target_meta = patch.metadata.take().unwrap_or_else(|| {
                existing_for_quota
                    .as_ref()
                    .map_or_else(|| json!({}), |m| m.metadata.clone())
            });
            match due_action {
                Some(canon) => {
                    if let Some(obj) = target_meta.as_object_mut() {
                        obj.insert(
                            crate::models::review_due::META_REVIEW_DUE_AT.to_string(),
                            serde_json::Value::String(canon.clone()),
                        );
                    }
                }
                None => {
                    if let Some(obj) = target_meta.as_object_mut() {
                        obj.remove(crate::models::review_due::META_REVIEW_DUE_AT);
                    }
                    crate::models::review_due::clear_review_notified(&mut target_meta);
                }
            }
            patch.metadata = Some(target_meta);
        } else if let Some(ref mut meta) = patch.metadata
            && let Ok(Some(inline_due)) = crate::models::review_due::read_review_due_at_strict(meta)
            && let Ok(canon) = crate::models::review_due::validate_review_due_at(inline_due)
            && let Some(obj) = meta.as_object_mut()
        {
            obj.insert(
                crate::models::review_due::META_REVIEW_DUE_AT.to_string(),
                serde_json::Value::String(canon),
            );
        }
        // #10646 G-03b + #10830 (`STD2-NHI-P0-1`) — enforce non-operator update
        // caps, preserve corroboration on metadata-only patches, and reset
        // corroboration to `Asserted` on any title/content/valid_until mutation.
        let is_operator =
            crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &ctx.agent_id);
        // #10838 — bind storage FOR UPDATE to is_admin_caller_trusted; fail closed
        // on None (Quarantined/Contaminated) as worst-case ExternalUntrusted.
        patch.authority_origin_operator_verified = Some(is_operator);
        if let Some(req_origin) = patch.authority_origin {
            let existing_origin = existing_for_quota
                .as_ref()
                .map_or(crate::models::AuthorityOrigin::ExternalUntrusted, |e| {
                    e.authority_origin
                });
            if let Err(reason) = crate::models::validate_authority_origin_update(
                existing_origin,
                req_origin,
                is_operator,
            ) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "code": crate::errors::error_codes::GOVERNANCE_REFUSED,
                        "error": reason,
                    })),
                )
                    .into_response();
            }
        }
        let (substantive_change, eff_sha, next_ver) = match existing_for_quota.as_ref() {
            Some(existing) => {
                let eff_title = patch.title.as_deref().unwrap_or(existing.title.as_str());
                let eff_content = patch
                    .content
                    .as_deref()
                    .unwrap_or(existing.content.as_str());
                let cur_vu_canon =
                    crate::validate::canonical_valid_time_opt(existing.valid_until.as_deref());
                let patch_vu_canon =
                    crate::validate::canonical_valid_time_opt(patch.valid_until.as_deref());
                let eff_valid_until = patch_vu_canon.as_deref().or(cur_vu_canon.as_deref());
                let changed = eff_title != existing.title
                    || eff_content != existing.content
                    || (patch_vu_canon.is_some() && patch_vu_canon != cur_vu_canon);
                let sha = crate::corroboration::corroboration_content_sha256(
                    eff_title,
                    eff_content,
                    existing.valid_from.as_deref(),
                    eff_valid_until,
                );
                (changed, Some(sha), Some(existing.version.saturating_add(1)))
            }
            None => (false, None, None),
        };
        let _ = crate::corroboration::apply_update_corroboration_policy_with_mutation(
            existing_for_quota.as_ref().map(|m| &m.metadata),
            &mut patch.tier,
            &mut patch.priority,
            &mut patch.confidence,
            &mut patch.metadata,
            is_operator,
            crate::corroboration::active_corroboration_config(),
            substantive_change,
            eff_sha,
            next_ver,
        );
        // `#10830` (`SEC-P1-4`) — SwarmGuard gate before `charge_update_growth`
        // covering both existing and target namespaces.
        let pg_guard = match UpdateSwarmGuardProbes::acquire(
            existing_for_quota.as_ref().map(|m| m.namespace.as_str()),
            patch.namespace.as_deref(),
            patch.title.as_deref(),
            patch.content.as_deref(),
        ) {
            Ok(guard) => guard,
            Err(resp) => return resp,
        };
        let quota_charge: Option<(String, String, i64)> = match existing_for_quota.as_ref() {
            Some(existing) => {
                let owner = existing
                    .metadata
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                if owner.is_empty() {
                    None
                } else {
                    let eff_ns = patch
                        .namespace
                        .as_deref()
                        .unwrap_or(existing.namespace.as_str())
                        .to_string();
                    let new_meta = patch.metadata.as_ref().map_or_else(
                        || existing.metadata.clone(),
                        |m| crate::identity::preserve_update_provenance_keys(&existing.metadata, m),
                    );
                    let new_title = patch.title.as_deref().unwrap_or(existing.title.as_str());
                    let new_content = patch
                        .content
                        .as_deref()
                        .unwrap_or(existing.content.as_str());
                    let new_bytes = crate::quotas::coordination_payload_bytes(
                        &[new_title, new_content],
                        &[&new_meta],
                    );
                    let old_bytes = crate::quotas::coordination_payload_bytes(
                        &[&existing.title, &existing.content],
                        &[&existing.metadata],
                    );
                    match app
                        .store
                        .charge_update_growth(&ctx, &owner, &eff_ns, old_bytes, new_bytes)
                        .await
                    {
                        Ok(0) => None,
                        Ok(delta) => Some((owner, eff_ns, delta)),
                        // QuotaExceeded → 429 (full envelope) and every
                        // other charge error → its typed status, both via
                        // the shared `store_err_to_response` mapper.
                        Err(e) => {
                            return crate::handlers::store_err_to_response_for(
                                e,
                                crate::handlers::parity::RowVisibility::Visible,
                            );
                        }
                    }
                }
            }
            None => None,
        };
        // #1628 — honor `If-Match` on the postgres branch. Pre-fix the
        // parsed `if_match_version` was silently dropped here (the
        // trait `update` is last-write-wins), so stale writers clobbered
        // newer rows on postgres while sqlite refused them with 409.
        // Route through the version-gated inherent
        // `PostgresStore::update_with_expected_version` when a parseable
        // If-Match is present; absent/unparseable headers preserve the
        // legacy last-write-wins trait path, mirroring sqlite.
        // #8948 — a title/content patch re-embeds after the commit.
        let content_patched = patch.title.is_some() || patch.content.is_some();
        let update_result: Result<(), crate::store::StoreError> = match if_match_version {
            Some(expected) => match app
                .store
                .update_with_expected_version(&ctx, &id, patch.clone(), Some(expected))
                .await
            {
                Ok(_new_version) => Ok(()),
                Err(crate::store::StoreError::UnsupportedCapability { .. }) => {
                    app.store.update(&ctx, &id, patch).await
                }
                Err(e) => Err(e),
            },
            None => app.store.update(&ctx, &id, patch).await,
        };
        return match update_result {
            Ok(()) => {
                pg_guard.commit(&app).await;
                // Re-fetch through the trait so the response payload
                // mirrors the legacy SQLite path's "return the updated
                // row" wire shape.
                match app.store.get(&ctx, &id).await {
                    Ok(mem) => {
                        let embed_status = if content_patched {
                            pg_reembed_after_update(&app, &ctx, &mem).await
                        } else {
                            crate::embeddings::EmbedStatus::Indexed
                        };
                        // #950 SECURITY-medium (Track A QC sweep,
                        // 2026-05-20) — fire subscription dispatch on
                        // the postgres update path. Pre-#950 only the
                        // `create_memory` postgres branch dispatched;
                        // every other memory-state-changing operation
                        // (update / delete / promote / link create /
                        // link delete / archive / restore / forget)
                        // silently skipped dispatch on postgres-backed
                        // daemons, breaking K7-style cross-namespace
                        // event-type registration end-to-end.
                        let agent_for_dispatch = mem
                            .metadata
                            .get("agent_id")
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                        let ns_for_dispatch = mem.namespace.clone();
                        crate::handlers::dispatch_event_postgres(
                            &app,
                            crate::mcp::registry::tool_names::MEMORY_UPDATE,
                            &id,
                            &ns_for_dispatch,
                            agent_for_dispatch.as_deref(),
                            None,
                        )
                        .await;
                        // #9087 — PG update fans out through the funnel
                        // before it returns (pre-fix it never did).
                        let mut receipt = json!(mem);
                        crate::embeddings::attach_embed_status(&mut receipt, &embed_status);
                        if let Err(resp) = crate::handlers::fed_fanout::fanout_into(
                            &app,
                            crate::handlers::fed_fanout::FanoutEffect::Store(&mem),
                            &mut receipt,
                        )
                        .await
                        {
                            return resp;
                        }
                        Json(receipt).into_response()
                    }
                    Err(_) => {
                        // Fallback wire shape — no `Memory` available to
                        // pull namespace/agent_id from. Dispatch is
                        // best-effort; without the namespace the event
                        // would have nowhere to anchor, so skip in this
                        // tail. With federation the peers cannot be sent
                        // a row the origin cannot read: exact 202 (#9087).
                        if let Err(resp) = crate::handlers::fed_fanout::readback_failed(&app, &id) {
                            return resp;
                        }
                        Json(json!({"updated": true, "id": id})).into_response()
                    }
                }
            }
            Err(e) => {
                // FBL-12 residual (#2378) — refund the growth charge when
                // the write itself fails (e.g. a VersionConflict) so a
                // retry storm on a conflicting update cannot slowly inflate
                // the counter. Best-effort compensating decrement via the
                // inherent pg helper (downcast, mirroring the If-Match
                // path); the sqlite branch refunds via `refund_storage_only`.
                if let Some((ref owner, ref ns, delta)) = quota_charge {
                    app.store.refund_update_growth(owner, ns, delta).await;
                }
                // #1628 — map the version-gated conflict to the SAME
                // 409 CONFLICT envelope the sqlite branch returns (see
                // the `VersionConflict` downcast arm below): byte-equal
                // wire shape so callers retry identically on either
                // backend. The inherent pg helper surfaces the conflict
                // as `IntegrityFailed` whose detail carries the typed
                // message; reconstruct the typed `VersionConflict` so
                // the `error` string is produced by the same `Display`
                // impl the sqlite arm serialises.
                if let Some(expected) = if_match_version
                    && let crate::store::StoreError::IntegrityFailed { ref detail } = e
                    && let Some(current) = parse_pg_conflict_stored_version(detail)
                {
                    let vc = crate::storage::VersionConflict {
                        id: id.clone(),
                        expected,
                        current,
                    };
                    let error_text = vc.to_string();
                    return (
                        StatusCode::CONFLICT,
                        Json(json!({
                            "status": "conflict",
                            "id": vc.id,
                            "expected_version": vc.expected,
                            "current_version": vc.current,
                            "error": error_text,
                        })),
                    )
                        .into_response();
                }
                if let crate::store::StoreError::PermissionDenied {
                    ref action,
                    ref reason,
                    ..
                } = e
                    && action == crate::models::ACTION_UPDATE_AUTHORITY_ORIGIN
                {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "code": crate::errors::error_codes::GOVERNANCE_REFUSED,
                            "error": reason,
                        })),
                    )
                        .into_response();
                }
                // #8994 — the scoped pre-get above decides visibility: a row
                // the caller cannot read answers like an absent id.
                crate::handlers::store_err_to_response_for(
                    e,
                    crate::handlers::parity::RowVisibility::from_scoped_lookup(
                        existing_for_quota.is_some(),
                    ),
                )
            }
        };
    }

    // #4089 — an OWNED guard, so the post-write embedding regeneration below
    // can move it into its blocking-pool task (see `regenerate_embedding`).
    let lock = state.lock_owned().await;
    // Resolve prefix if exact ID not found — scoped to rows visible to `caller`
    // (`#10830` `SEC-P2-4`) so probing another agent's private IDs never leaks
    // `AmbiguousIdPrefix` or existence.
    let resolved_id = match db::resolve_id_for_caller(&lock.0, &id, &caller) {
        Ok(Some(mem)) => mem.id,
        Ok(None) => {
            return (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response();
        }
        Err(e) => {
            // #962 — typed downcast (was: msg.contains("ambiguous ID
            // prefix")). The substrate emits `StorageError::AmbiguousIdPrefix`
            // wrapped in anyhow; surface 400 with the typed Display body
            // (byte-identical to the legacy bail!() string).
            //
            // SAL-bypass intentional (#961): see `get_memory` above for
            // the rationale — `AmbiguousIdPrefix` is sqlite-legacy.
            if matches!(
                e.downcast_ref::<crate::storage::StorageError>(),
                Some(crate::storage::StorageError::AmbiguousIdPrefix { .. })
            ) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response();
            }
            return crate::handlers::errors::handler_error_500(&e);
        }
    };
    // #930 — owner gate. Fetch the row's recorded `metadata.agent_id`
    // and refuse the update when the caller is neither the owner nor
    // the legacy "daemon" sentinel. 403 (not 404) here because the
    // caller has been authenticated by X-Agent-Id and has presented a
    // known id — the rejection IS the authorization signal, not an
    // existence-mask. The legacy "daemon" sentinel preserves backward
    // compatibility for boot-time / hook-driven updates that don't
    // route through X-Agent-Id (the audit chain captures the daemon-
    // origin path via signed_events).
    // PR 9390 L2 (ERRORS-19) — a lookup error is a 500, never "no row".
    let existing_for_authz = match db::get(&lock.0, &resolved_id) {
        Ok(existing) => existing,
        Err(e) => {
            tracing::error!("update_memory: owner lookup failed: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
            )
                .into_response();
        }
    };
    if let Some(ref existing) = existing_for_authz {
        // #954 (Track A QC sweep, 2026-05-20) — delegated to the
        // canonical DRY helper. The previous inline check has been
        // replaced verbatim; the helper preserves the
        // legacy-unowned + daemon-exempt carve-outs and emits the
        // same 403 wire shape. Inbox carve-out disabled here: the
        // inbox target should NOT be able to mutate an out-of-band
        // sender's row via PUT.
        if let Some(resp) = crate::handlers::parity::require_caller_owns_memory(
            existing,
            &caller,
            false,
            crate::identity::owner_stamp::MutationSite::sqlite(
                crate::identity::owner_stamp::funnel::UPDATE,
            ),
        ) {
            return resp;
        }
    }
    // Preserve existing agent_id when caller provides new metadata — provenance
    // is immutable after first write (see NHI design in crate::identity).
    let mut preserved_metadata = body.metadata.as_ref().map(|new_meta| {
        let existing_meta = existing_for_authz.as_ref().map_or_else(
            || serde_json::Value::Object(serde_json::Map::new()),
            |m| m.metadata.clone(),
        );
        crate::identity::preserve_update_provenance_keys(&existing_meta, new_meta)
    });
    // #10817 — apply validated `review_due_at` patch onto SQLite `preserved_metadata`.
    if let Some(ref due_action) = validated_review_due_at {
        let mut target_meta = preserved_metadata.take().unwrap_or_else(|| {
            existing_for_authz
                .as_ref()
                .map_or_else(|| json!({}), |m| m.metadata.clone())
        });
        match due_action {
            Some(canon) => {
                if let Some(obj) = target_meta.as_object_mut() {
                    obj.insert(
                        crate::models::review_due::META_REVIEW_DUE_AT.to_string(),
                        serde_json::Value::String(canon.clone()),
                    );
                }
            }
            None => {
                if let Some(obj) = target_meta.as_object_mut() {
                    obj.remove(crate::models::review_due::META_REVIEW_DUE_AT);
                }
                crate::models::review_due::clear_review_notified(&mut target_meta);
            }
        }
        preserved_metadata = Some(target_meta);
    } else if let Some(ref mut meta) = preserved_metadata
        && let Ok(Some(inline_due)) = crate::models::review_due::read_review_due_at_strict(meta)
        && let Ok(canon) = crate::models::review_due::validate_review_due_at(inline_due)
        && let Some(obj) = meta.as_object_mut()
    {
        obj.insert(
            crate::models::review_due::META_REVIEW_DUE_AT.to_string(),
            serde_json::Value::String(canon),
        );
    }
    // #10646 G-03b + #10830 (`STD2-NHI-P0-1`) — enforce non-operator update
    // caps, preserve corroboration on metadata-only patches, and reset
    // corroboration to `Asserted` on any title/content/valid_until mutation.
    let mut effective_tier = body.tier.clone();
    let mut effective_priority = body.priority;
    let mut effective_confidence = body.confidence;
    let is_operator = crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &caller);
    let (substantive_change, eff_sha, next_ver) = match existing_for_authz.as_ref() {
        Some(existing) => {
            let eff_title = body.title.as_deref().unwrap_or(existing.title.as_str());
            let eff_content = body.content.as_deref().unwrap_or(existing.content.as_str());
            let cur_vu_canon =
                crate::validate::canonical_valid_time_opt(existing.valid_until.as_deref());
            let body_vu_canon =
                crate::validate::canonical_valid_time_opt(body.valid_until.as_deref());
            let eff_valid_until = body_vu_canon.as_deref().or(cur_vu_canon.as_deref());
            let changed = eff_title != existing.title
                || eff_content != existing.content
                || (body_vu_canon.is_some() && body_vu_canon != cur_vu_canon);
            let sha = crate::corroboration::corroboration_content_sha256(
                eff_title,
                eff_content,
                existing.valid_from.as_deref(),
                eff_valid_until,
            );
            (changed, Some(sha), Some(existing.version.saturating_add(1)))
        }
        None => (false, None, None),
    };
    let _ = crate::corroboration::apply_update_corroboration_policy_with_mutation(
        existing_for_authz.as_ref().map(|m| &m.metadata),
        &mut effective_tier,
        &mut effective_priority,
        &mut effective_confidence,
        &mut preserved_metadata,
        is_operator,
        crate::corroboration::active_corroboration_config(),
        substantive_change,
        eff_sha,
        next_ver,
    );
    // `#10830` (`SEC-P1-4`) — SwarmGuard gate before `charge_update_growth`
    // covering both existing and target namespaces.
    let sq_guard = match UpdateSwarmGuardProbes::acquire(
        existing_for_authz.as_ref().map(|m| m.namespace.as_str()),
        body.namespace.as_deref(),
        body.title.as_deref(),
        body.content.as_deref(),
    ) {
        Ok(guard) => guard,
        Err(resp) => return resp,
    };
    // FBL-12 (v1.0.0 pre-ship 3x7) — charge the storage-byte GROWTH of
    // this in-place update against the row OWNER's per-namespace storage
    // cap BEFORE the write lands. Pre-fix the update funnels (this HTTP
    // PUT path + the MCP `memory_update` twin) skipped the quota entirely
    // — only `insert` charged it — so an agent could grow each stored row
    // to MAX_CONTENT_SIZE while its `current_storage_bytes` counter
    // reflected only the store-time bytes (an unbounded-growth bypass of
    // the per-agent storage cap). Keyed on the immutable row owner
    // (`metadata.agent_id`) + effective namespace; a legacy-unowned row
    // (empty owner) is uncharged, mirroring the create path.
    let quota_charge: Option<(String, String, i64)> = match existing_for_authz.as_ref() {
        Some(existing) => {
            let owner = existing
                .metadata
                .get("agent_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if owner.is_empty() {
                None
            } else {
                let eff_ns = body
                    .namespace
                    .as_deref()
                    .unwrap_or(existing.namespace.as_str())
                    .to_string();
                let new_meta = preserved_metadata
                    .clone()
                    .unwrap_or_else(|| existing.metadata.clone());
                let new_title = body.title.as_deref().unwrap_or(existing.title.as_str());
                let new_content = body.content.as_deref().unwrap_or(existing.content.as_str());
                let new_bytes = crate::quotas::coordination_payload_bytes(
                    &[new_title, new_content],
                    &[&new_meta],
                );
                let old_bytes = crate::quotas::coordination_payload_bytes(
                    &[&existing.title, &existing.content],
                    &[&existing.metadata],
                );
                match crate::storage::quotas_sqlite::charge_update_growth(
                    &lock.0, &owner, &eff_ns, old_bytes, new_bytes,
                ) {
                    Ok(0) => None,
                    Ok(delta) => Some((owner, eff_ns, delta)),
                    Err(crate::quotas::QuotaCheckError::Quota(qe)) => {
                        return crate::handlers::errors::quota_exceeded_response(&qe);
                    }
                    Err(crate::quotas::QuotaCheckError::Sql(se)) => {
                        tracing::error!("update_memory: quota substrate error: {se}");
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"error": crate::errors::msg::QUOTA_CHECK_FAILED})),
                        )
                            .into_response();
                    }
                }
            }
        }
        None => None,
    };
    // #3152 — the patch and the optional lifecycle transition are ONE write
    // transaction (both storage primitives join it), so an illegal edge or a
    // crash between them leaves the row exactly as it was.
    let unit = db::in_write_txn(&lock.0, || {
        let res = db::update_with_continuity_fields(
            &lock.0,
            &resolved_id,
            body.title.as_deref(),
            body.content.as_deref(),
            effective_tier.as_ref(),
            body.namespace.as_deref(),
            body.tags.as_ref(),
            effective_priority,
            effective_confidence,
            body.expires_at.as_deref(),
            preserved_metadata.as_ref(),
            body.source_uri.as_deref(),
            if_match_version,
            // v1.0.0 #1834 — opt-in valid_until patch (valid_from immutable).
            body.valid_until.as_deref(),
            body.authority_origin,
            body.falsifiers.as_deref(),
            is_operator,
        )?;
        // v0.8.0 Pillar 2 (#1726) — apply an optional lifecycle transition
        // through the self-validating storage primitive. An illegal edge
        // surfaces as a typed `InvalidTransition` (→ 409 below); a request
        // equal to the stored state is an idempotent no-op.
        // `body.lifecycle_state` was already shape-validated by
        // `validate_update` above.
        if res.0
            && let Some(target) = body
                .lifecycle_state
                .as_deref()
                .and_then(crate::models::LifecycleState::from_str)
        {
            db::set_lifecycle_state(&lock.0, &resolved_id, target)?;
        }
        Ok(res)
    });
    match unit {
        Ok((true, _)) => {
            let mem = db::get(&lock.0, &resolved_id).ok().flatten();
            // Issue #219: regenerate the embedding when the searchable text
            // (title/content) changed. Without this, the semantic index keeps
            // pointing at the old vector and stale semantic recall results
            // linger even after the row is updated.
            // #8907 — the store layer already cleared the stale vector of a
            // changed document; this re-embed either replaces it or the
            // response reports the row as degraded.
            let content_changed = body.title.is_some() || body.content.is_some();
            let mut lock_opt = Some(lock);
            let mut embed_status = crate::embeddings::EmbedStatus::Indexed;
            if content_changed && mem.is_some() {
                if let Some(emb) = app.embedder.as_ref().as_ref() {
                    if let Some(guard) = lock_opt.take() {
                        embed_status = regenerate_embedding(
                            guard,
                            emb.clone(),
                            resolved_id.clone(),
                            std::sync::Arc::clone(&app.vector_index),
                        )
                        .await;
                    }
                } else {
                    embed_status = crate::embeddings::no_embedder_status();
                }
            }
            // Drop the DB lock before fanning out — peers POST back to
            // our sync_push so we'd deadlock if we held it.
            drop(lock_opt);
            sq_guard.commit(&app).await;
            // v0.6.0.1: fan out the mutation to peers so remote readers
            // see the update, not the pre-update row. insert_if_newer on
            // peers sees a newer updated_at and applies.
            // #8741 / #9087 — the one fan-out funnel. Pre-fix a broadcast
            // `Err` and a failed read-back were both a silent 200.
            let mut receipt = json!(mem);
            let fanned = match mem.as_ref() {
                Some(m) => {
                    crate::handlers::fed_fanout::fanout_into(
                        &app,
                        crate::handlers::fed_fanout::FanoutEffect::Store(m),
                        &mut receipt,
                    )
                    .await
                }
                None => crate::handlers::fed_fanout::readback_failed(&app, &resolved_id),
            };
            if let Err(resp) = fanned {
                return resp;
            }
            crate::embeddings::attach_embed_status(&mut receipt, &embed_status);
            Json(receipt).into_response()
        }
        Ok((false, _)) => {
            // FBL-12 — refund the growth charge when the row vanished
            // between the charge and the write (the growth never landed).
            if let Some((ref owner, ref ns, delta)) = quota_charge
                && let Err(re) = crate::quotas::refund_storage_only(&lock.0, owner, ns, delta)
            {
                tracing::warn!(
                    agent_id = %owner,
                    namespace = %ns,
                    delta,
                    error = %re,
                    "#9617: quota storage refund failed on update not-found path"
                );
            }
            (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response()
        }
        Err(e) => {
            // FBL-12 — refund the growth charge when the write itself
            // fails (e.g. a VersionConflict) so a retry storm on a
            // conflicting update cannot slowly inflate the counter.
            if let Some((ref owner, ref ns, delta)) = quota_charge
                && let Err(re) = crate::quotas::refund_storage_only(&lock.0, owner, ns, delta)
            {
                tracing::warn!(
                    agent_id = %owner,
                    namespace = %ns,
                    delta,
                    error = %re,
                    "#9617: quota storage refund failed on update error path"
                );
            }
            // #1726 — an illegal lifecycle edge is a 409 CONFLICT (byte-parity
            // error detail with the postgres branch's
            // `StoreError::InvalidTransition`). #3152 — the patch rolled back
            // with it, so the refund above is for bytes that never landed.
            if let Some(it) = e.downcast_ref::<crate::storage::InvalidTransition>() {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "status": "conflict",
                        "id": resolved_id,
                        "error": it.to_string(),
                    })),
                )
                    .into_response();
            }
            // v0.7.0 Provenance Gap 1 (#884) — typed VersionConflict
            // surfaces as 409 with a structured envelope naming both
            // expected + current versions so callers can re-read and
            // retry with the fresh version.
            //
            // SAL-bypass intentional (#961): the SAL `StoreError`
            // enum has a `Conflict { id }` variant but does not carry
            // the typed (expected, current) version pair the
            // `If-Match` retry-shape needs. The legacy
            // `db::update_with_expected_version` is the canonical
            // origin of the typed `VersionConflict`; downcasting here
            // preserves the structured retry envelope. The postgres
            // branch above routes through `app.store.update` which
            // surfaces `StoreError::Conflict` via `store_err_to_response`.
            if let Some(vc) = e.downcast_ref::<crate::storage::VersionConflict>() {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "status": "conflict",
                        "id": vc.id,
                        "expected_version": vc.expected,
                        "current_version": vc.current,
                        "error": e.to_string(),
                    })),
                )
                    .into_response();
            }
            let msg = e.to_string();
            if msg.contains("already exists in namespace") {
                return (StatusCode::CONFLICT, Json(json!({"error": msg}))).into_response();
            }
            crate::handlers::errors::anyhow_error_response(&e)
        }
    }
}
