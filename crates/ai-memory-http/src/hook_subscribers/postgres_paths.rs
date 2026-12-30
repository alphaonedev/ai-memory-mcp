// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL/SAL execution paths extracted from `handlers::hook_subscribers`.
//!
//! Callers in the parent module perform IDOR/identity gates, audit emission,
//! and construct any admin bypass probe `CallerContext` before invoking these
//! helpers.

use axum::{Json, http::StatusCode, response::IntoResponse};
use serde_json::json;
use uuid::Uuid;

use crate::handlers::{AUTHZ_TRACE_TARGET, AppState, fed_fanout, store_err_to_response};
use crate::models::{Memory, field_names};
use crate::validate;

use super::standard_payload::{NamespaceStandardBody, build_placeholder_memory};

/// Inputs for the PostgreSQL/SAL arm of `set_namespace_standard_inner`.
pub(super) struct SetStandardPgArgs<'a> {
    pub(super) app: &'a AppState,
    pub(super) ns: &'a str,
    pub(super) body: NamespaceStandardBody,
    pub(super) ctx: &'a crate::store::CallerContext,
    pub(super) ownership_probe_ctx: &'a crate::store::CallerContext,
    pub(super) namespace_standard_tag: &'a str,
    pub(super) placeholder_agent_id: &'a str,
}

/// v0.7.0 G-PHASE-E-2 (#707) — merge an incoming governance JSON blob
/// onto an existing one, key-by-key. Mirrors the helper in
/// `mcp::tools::namespace`. Incoming keys override existing ones; keys
/// present only on the existing blob (e.g. an operator-set
/// `require_approval_above_depth`) survive untouched.
fn merge_governance_fields_http(
    existing: Option<&serde_json::Value>,
    incoming: &serde_json::Value,
) -> serde_json::Value {
    let mut merged = serde_json::Map::new();
    if let Some(existing_obj) = existing.and_then(serde_json::Value::as_object) {
        for (k, v) in existing_obj {
            merged.insert(k.clone(), v.clone());
        }
    }
    if let Some(incoming_obj) = incoming.as_object() {
        for (k, v) in incoming_obj {
            merged.insert(k.clone(), v.clone());
        }
    } else {
        return incoming.clone();
    }
    serde_json::Value::Object(merged)
}

pub(super) async fn set_namespace_standard_pg(
    args: SetStandardPgArgs<'_>,
) -> axum::response::Response {
    let SetStandardPgArgs {
        app,
        ns,
        body,
        ctx,
        ownership_probe_ctx,
        namespace_standard_tag,
        placeholder_agent_id,
    } = args;
    let caller_principal = ctx.effective_principal();

    // #3758 — the REBIND gate, BEFORE any write this arm performs (the
    // placeholder store and the governance merge below would otherwise
    // land in the victim's namespace for a caller the bind then refuses;
    // #4356 moved this block above the placeholder seed so that claim
    // holds and the refusal shape cannot depend on the target's write
    // policy).
    // The standard CURRENTLY bound decides, through the same predicate
    // CLEAR uses; the adapter re-runs it inside the upsert transaction as
    // the fail-closed floor. A severed / dangling pointer is the SET repair
    // path and passes; a read fault refuses.
    let current_binding = match app
        .store
        .get_namespace_standard(ownership_probe_ctx, ns)
        .await
    {
        Ok(None) => crate::store::NamespaceStandardBinding::NoMetaRow,
        Ok(Some((current_sid, _))) => {
            match app.store.get(ownership_probe_ctx, &current_sid).await {
                Ok(current) => crate::store::NamespaceStandardBinding::Resolved(
                    current
                        .metadata
                        .get(crate::mcp::param_names::AGENT_ID)
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                ),
                Err(crate::store::StoreError::NotFound { .. }) => {
                    crate::store::NamespaceStandardBinding::Unresolvable
                }
                Err(e) => return store_err_to_response(e),
            }
        }
        Err(e) => return store_err_to_response(e),
    };
    if let Err(crate::store::StoreError::PermissionDenied { reason, .. }) =
        crate::store::authorize_namespace_standard_mutation(
            ctx,
            ns,
            &current_binding,
            crate::store::NamespaceStandardOp::Set,
        )
    {
        return crate::handlers::parity::owner_gate_refusal(
            &reason,
            Some(caller_principal),
            crate::handlers::parity::RefusedResource::Namespace(ns),
        );
    }

    // #4356 — the ancestor-owner gate on a FIRST bind, BEFORE any write this
    // arm performs (the placeholder store would otherwise land first). Same
    // shared verdict as every other funnel; the adapter re-runs it in-tx as
    // the fail-closed floor. A read fault refuses.
    if !ctx.bypass_visibility {
        let ancestor = if crate::ns_standard_ancestor::needs_ancestor(&current_binding) {
            match app.store.namespace_governing_ancestor(ns).await {
                Ok(a) => a,
                // Same status and text as the sqlite arm's read fault.
                Err(e) => {
                    tracing::error!(target: AUTHZ_TRACE_TARGET, error = %e,
                        "namespace_set_standard: cannot resolve the governing ancestor; refusing");
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": crate::ns_standard_ancestor::REASON_STANDARD_UNVERIFIABLE})),
                    )
                        .into_response();
                }
            }
        } else {
            crate::ns_standard_ancestor::GoverningAncestor::None
        };
        if let Err(refusal) = crate::ns_standard_ancestor::set_admission(
            caller_principal,
            false,
            ns,
            &current_binding,
            &ancestor,
        ) {
            return crate::handlers::parity::owner_gate_refusal(
                crate::ns_standard_ancestor::refusal_reason(refusal),
                Some(caller_principal),
                crate::handlers::parity::RefusedResource::Namespace(ns),
            );
        }
    }

    // Resolve standard_id: caller-supplied or auto-seed a placeholder.
    let standard_id = if let Some(id) = body.id.clone() {
        id
    } else {
        // Try to find an existing placeholder via list().
        let filter = {
            let mut __f = crate::store::Filter::default();
            __f.namespace = Some(ns.to_string());
            __f.limit = 50;
            __f
        };
        let existing = match app.store.list(ctx, &filter).await {
            Ok(rows) => rows
                .into_iter()
                .find(|m| m.tags.iter().any(|t| t == namespace_standard_tag))
                .map(|m| m.id),
            Err(_) => None,
        };
        if let Some(id) = existing {
            id
        } else {
            // #929 SECURITY-high (Track A P6, 2026-05-20) — anchor
            // ownership to the caller on first-write. Pre-fix
            // stamped "system" and any subsequent caller could
            // overwrite. The uniform ownership-gate below catches
            // mutation by non-owners.
            // scope=shared preserves multi-reader visibility under
            // the SAL #910 filter so consumers across the
            // namespace can read the governance policy.
            let mut metadata = serde_json::json!({
                "agent_id": placeholder_agent_id,
                "scope": "shared",
            });
            if let Some(g) = body.governance.clone()
                && let Some(obj) = metadata.as_object_mut()
            {
                obj.insert(crate::META_KEY_GOVERNANCE.to_string(), g);
            }
            let placeholder = build_placeholder_memory(ns, namespace_standard_tag, metadata);
            match app.store.store(ctx, &placeholder).await {
                Ok(id) => id,
                Err(e) => return store_err_to_response(e),
            }
        }
    };

    // #2542 — resolve the DECLARED parent's currently-bound standard memory
    // so the bind gate can refuse a graft onto a parent chain the caller
    // does not own (a tenant-isolation + approval-bypass hazard). Fetch it
    // under the SAME bypass-visibility probe ctx as the bound-memory gate,
    // so a foreign `scope=private` parent standard is RESOLVED for the
    // ownership check rather than folded into NotFound → skip-authz (the
    // #2709 hole). `None` = no parent declared / parent has no standard /
    // severed pointer → UNOWNED → allowed. This gate authorizes only an
    // EXPLICITLY declared graft (`body.parent`). #3188 — `set_namespace_standard`
    // now `-`-auto-detects an inferred parent when `body.parent` is None on
    // BOTH backends (postgres reached sqlite parity), and — as has always
    // been the case for sqlite's native auto-detect — that INFERRED parent is
    // not bind-gated here; the federation edge and Route 2 governance filter
    // are the backstops for an inferred parent (whether locally auto-detected
    // or replicated in). The bind gate's scope is unchanged by #3188.
    let parent_standard: Option<Memory> = if let Some(p) = body.parent.as_deref() {
        match app
            .store
            .get_namespace_standard(ownership_probe_ctx, p)
            .await
        {
            Ok(Some((parent_sid, _))) => {
                match app.store.get(ownership_probe_ctx, &parent_sid).await {
                    Ok(m) => Some(m),
                    Err(crate::store::StoreError::NotFound { .. }) => None,
                    Err(e) => return store_err_to_response(e),
                }
            }
            Ok(None) => None,
            Err(e) => return store_err_to_response(e),
        }
    } else {
        None
    };

    match app.store.get(ownership_probe_ctx, &standard_id).await {
        Ok(resolved_mem) => {
            if let Err(msg) = crate::mcp::authorize_namespace_standard_bind(
                caller_principal,
                &resolved_mem,
                parent_standard.as_ref(),
            ) {
                tracing::warn!(
                    target: AUTHZ_TRACE_TARGET,
                    "POST /namespaces/{{ns}}/standard 403 (postgres path): {msg} (ns={ns}, id={standard_id})"
                );
                // #3407 — the ONE closed refusal shape (403 `NOT_OWNER`);
                // `msg` is the bare SSOT const, never the owner.
                return crate::handlers::parity::owner_gate_refusal(
                    &msg,
                    Some(caller_principal),
                    crate::handlers::parity::RefusedResource::Namespace(ns),
                );
            }
        }
        // Genuinely-absent id — parity with the sqlite `Ok(None)` arm (the
        // #929 bound-owner gate is a no-op for a first-write / non-existent
        // id). #2542 — the declared parent must STILL be entitled on this
        // arm, else a graft slips through when the bound memory is absent.
        Err(crate::store::StoreError::NotFound { .. }) => {
            if let Err(msg) = crate::mcp::authorize_namespace_standard_parent(
                caller_principal,
                parent_standard.as_ref(),
            ) {
                tracing::warn!(
                    target: AUTHZ_TRACE_TARGET,
                    "POST /namespaces/{{ns}}/standard 403 (postgres path, parent graft): {msg} (ns={ns})"
                );
                // #3407 — the ONE closed refusal shape (403 `NOT_OWNER`);
                // `msg` is the bare SSOT const, never the owner.
                return crate::handlers::parity::owner_gate_refusal(
                    &msg,
                    Some(caller_principal),
                    crate::handlers::parity::RefusedResource::Namespace(ns),
                );
            }
        }
        Err(e) => return store_err_to_response(e),
    }

    // v0.7.0 Wave-3 Continuation 5 (Bucket C / S35+S53+S60+S80) —
    // when the caller supplied a `governance` policy AND a pre-
    // existing standard_id, merge the policy into the standard
    // memory's `metadata.governance` so `resolve_governance_policy`
    // (which reads exactly this field via `from_metadata`) finds
    // the policy on the next write. Without this merge step the
    // postgres adapter's chain walk lands on a memory whose
    // metadata has no `governance` key, returns `None`, and the
    // intruder's write is allowed through.
    if let Some(g) = body.governance.clone() {
        // Load the standard memory FIRST so we can merge the
        // incoming `g` onto the existing `metadata.governance`
        // blob — this preserves extra fields like
        // `require_approval_above_depth` that live outside the
        // typed `GovernancePolicy` struct (v0.7.0 G-PHASE-E-2,
        // #707). Mirrors the SQLite handler's merge in
        // `mcp::tools::namespace::handle_namespace_set_standard`.
        let standard_mem = match app.store.get(ctx, &standard_id).await {
            Ok(m) => m,
            Err(e) => return store_err_to_response(e),
        };
        let merged =
            merge_governance_fields_http(standard_mem.metadata.get(crate::META_KEY_GOVERNANCE), &g);
        // Validate the merged blob's typed shape. Deserialising
        // drops unknown fields but the typed sub-set must still
        // parse + pass policy validation. Mirrors the SQLite path
        // at `mcp::tools::namespace`.
        let merged_bytes = match serde_json::to_vec(&merged) {
            Ok(b) => b,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": crate::errors::msg::invalid(crate::META_KEY_GOVERNANCE, e)})),
                )
                    .into_response();
            }
        };
        let policy: crate::models::GovernancePolicy =
            match Json::<crate::models::GovernancePolicy>::from_bytes(&merged_bytes) {
                Ok(Json(p)) => p,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": crate::errors::msg::invalid(crate::META_KEY_GOVERNANCE, e.body_text())})),
                    )
                        .into_response();
                }
            };
        if let Err(e) = validate::validate_governance_policy(&policy) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": crate::errors::msg::invalid(crate::META_KEY_GOVERNANCE, e)})),
            )
                .into_response();
        }
        let mut metadata = if standard_mem.metadata.is_object() {
            standard_mem.metadata.clone()
        } else {
            json!({})
        };
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert(crate::META_KEY_GOVERNANCE.to_string(), merged);
        }
        let patch = crate::store::UpdatePatch {
            metadata: Some(metadata),
            ..Default::default()
        };
        if let Err(e) = app.store.update(ctx, &standard_id, patch).await {
            return store_err_to_response(e);
        }
    }
    match app
        .store
        .set_namespace_standard(ctx, ns, &standard_id, body.parent.as_deref())
        .await
    {
        Ok(()) => {
            // #8741 (#9152) — deliver exactly what the SQLite arm
            // delivers: the standard memory (read back as committed)
            // and the explicit (namespace, standard_id, parent) binding.
            let mut receipt = json!({
                "namespace": ns,
                (field_names::STANDARD_ID): standard_id,
                "parent": body.parent,
            });
            // #8741 round 1 (F8 / sec-F3) — both effects are read back
            // from the store; a failed or empty read-back is the exact
            // FANOUT_READBACK_FAILED 202, and nothing is pushed that was
            // not read back (no entry built from request values).
            match app.store.get(ctx, &standard_id).await {
                Ok(mem) => {
                    if let Err(resp) = fed_fanout::fanout_into(
                        app,
                        fed_fanout::FanoutEffect::Store(&mem),
                        &mut receipt,
                    )
                    .await
                    {
                        return resp;
                    }
                }
                Err(e) => {
                    tracing::warn!("set_namespace_standard(pg): read-back failed: {e}");
                    return fed_fanout::readback_failed(app, &standard_id).map_or_else(
                        |resp| resp,
                        |()| (StatusCode::CREATED, Json(receipt)).into_response(),
                    );
                }
            }
            let Some(entry) = pg_namespace_meta_entry(app, ns).await else {
                return fed_fanout::readback_failed(app, ns).map_or_else(
                    |resp| resp,
                    |()| (StatusCode::CREATED, Json(receipt)).into_response(),
                );
            };
            match fed_fanout::fanout_into(
                app,
                fed_fanout::FanoutEffect::NamespaceMeta(&entry),
                &mut receipt,
            )
            .await
            {
                Ok(()) => (StatusCode::CREATED, Json(receipt)).into_response(),
                Err(resp) => resp,
            }
        }
        // #3758 / #4356 — the adapter's own in-transaction refusal (a bind
        // that raced the pre-check above), in the same closed shape and
        // status the pre-check and the sqlite arm return.
        Err(crate::store::StoreError::PermissionDenied { reason, .. })
            if reason == crate::errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD
                || reason == crate::ns_standard_ancestor::REASON_ANCESTOR_STANDARD_UNRESOLVABLE =>
        {
            crate::handlers::parity::owner_gate_refusal(
                &reason,
                Some(caller_principal),
                crate::handlers::parity::RefusedResource::Namespace(ns),
            )
        }
        Err(crate::store::StoreError::PermissionDenied { reason, .. })
            if reason == crate::ns_standard_ancestor::REASON_STANDARD_UNVERIFIABLE =>
        {
            (StatusCode::BAD_REQUEST, Json(json!({"error": reason}))).into_response()
        }
        // #4492 — the bind-time chain-depth refusal: the sqlite arm's
        // shape (400 with the fixed text), not the generic adapter text.
        Err(crate::store::StoreError::InvalidInput { detail })
            if detail == crate::governance::bind_chain_depth::BIND_CHAIN_OVER_DEPTH =>
        {
            (StatusCode::BAD_REQUEST, Json(json!({"error": detail}))).into_response()
        }
        Err(e) => store_err_to_response(e),
    }
}

pub(super) async fn get_namespace_standard_pg(
    app: &AppState,
    ns: &str,
    inherit: bool,
    visibility_caller: &str,
    bind_ctx: &crate::store::CallerContext,
) -> axum::response::Response {
    // Build chain leaf → root (most-specific first) by trimming
    // `/segment` until empty. The chain matches the SQLite
    // semantics in `db::resolve_namespace_standard` for the
    // simple namespace-hierarchy case.
    let mut chain: Vec<String> = vec![ns.to_string()];
    if inherit {
        let mut cur = ns.to_string();
        while let Some(pos) = cur.rfind('/') {
            cur.truncate(pos);
            if cur.is_empty() {
                break;
            }
            chain.push(cur.clone());
        }
    }

    if inherit {
        use crate::store::traits::NamespaceStandardState;
        let mut standards: Vec<serde_json::Value> = Vec::new();
        let mut withheld: usize = 0;
        for candidate in &chain {
            match app
                .store
                .get_namespace_standard_state(bind_ctx, candidate)
                .await
            {
                Ok(NamespaceStandardState::Unbound) => {}
                Ok(NamespaceStandardState::Severed { parent_namespace }) => {
                    standards.push(json!({
                        "namespace": candidate,
                        (field_names::STANDARD_ID): serde_json::Value::Null,
                        "id": serde_json::Value::Null,
                        (field_names::PARENT_NAMESPACE): parent_namespace,
                        "severed": true,
                        (field_names::GOVERNANCE):
                            crate::mcp::severed_governance_response(),
                        "warning": "namespace standard was severed (standard memory deleted); writes are owner-floored until re-bound or cleared",
                    }));
                }
                Ok(NamespaceStandardState::Bound {
                    standard_id,
                    parent_namespace: parent,
                }) => match app.store.get(bind_ctx, &standard_id).await {
                    Ok(m)
                        if crate::visibility::is_readable_on_query(
                            &m,
                            Some(visibility_caller),
                            Some(m.namespace.as_str()),
                        ) =>
                    {
                        standards.push(json!({
                            "namespace": candidate,
                            (field_names::STANDARD_ID): standard_id,
                            "id": standard_id,
                            "title": m.title,
                            "content": m.content,
                            "priority": m.priority,
                            (field_names::PARENT_NAMESPACE): parent,
                            (field_names::GOVERNANCE):
                                crate::mcp::merge_governance_for_response(&m.metadata),
                        }));
                    }
                    Ok(_) => {
                        withheld += 1;
                    }
                    Err(_) => {
                        standards.push(json!({
                            "namespace": candidate,
                            (field_names::STANDARD_ID): standard_id,
                            "id": standard_id,
                            (field_names::PARENT_NAMESPACE): parent,
                        }));
                    }
                },
                Err(e) => return store_err_to_response(e),
            }
        }
        let closest = standards.first().cloned().unwrap_or(json!({}));
        let mut body = json!({
            "namespace": ns,
            "chain": chain,
            "standards": standards,
            "count": standards.len(),
            "resolved_namespace": closest.get("namespace").cloned()
                .unwrap_or(serde_json::Value::Null),
            (field_names::STANDARD_ID): closest.get(field_names::STANDARD_ID).cloned()
                .unwrap_or(serde_json::Value::Null),
            "id": closest.get("id").cloned()
                .unwrap_or(serde_json::Value::Null),
            (field_names::PARENT_NAMESPACE): closest.get(field_names::PARENT_NAMESPACE).cloned()
                .unwrap_or(serde_json::Value::Null),
        });
        if withheld > 0 {
            body[field_names::STANDARDS_WITHHELD] = json!(withheld);
        }
        return (StatusCode::OK, Json(body)).into_response();
    }
    // Non-inherit form — single exact-match 3-state lookup (#3030).
    use crate::store::traits::NamespaceStandardState;
    match app.store.get_namespace_standard_state(bind_ctx, ns).await {
        Ok(NamespaceStandardState::Bound { standard_id, .. }) => match app
            .store
            .get(bind_ctx, &standard_id)
            .await
        {
            Ok(m) => {
                if !crate::visibility::is_readable_on_query(
                    &m,
                    Some(visibility_caller),
                    Some(m.namespace.as_str()),
                ) {
                    return (
                        StatusCode::OK,
                        Json(json!({
                            "namespace": ns,
                            (field_names::STANDARD_ID): serde_json::Value::Null,
                            (field_names::STANDARDS_WITHHELD): 1,
                        })),
                    )
                        .into_response();
                }
                return (
                    StatusCode::OK,
                    Json(json!({
                        "namespace": ns,
                        (field_names::STANDARD_ID): standard_id,
                        "title": m.title,
                        "content": m.content,
                        "priority": m.priority,
                        (field_names::GOVERNANCE):
                            crate::mcp::merge_governance_for_response(&m.metadata),
                    })),
                )
                    .into_response();
            }
            Err(crate::store::StoreError::NotFound { .. }) => {
                return (
                    StatusCode::OK,
                    Json(json!({
                        "namespace": ns,
                        (field_names::STANDARD_ID): standard_id,
                        "warning": "standard memory not found — may have been deleted",
                    })),
                )
                    .into_response();
            }
            Err(e) => return store_err_to_response(e),
        },
        Ok(NamespaceStandardState::Severed { .. }) => (
            StatusCode::OK,
            Json(json!({
                "namespace": ns,
                (field_names::STANDARD_ID): serde_json::Value::Null,
                "severed": true,
                (field_names::GOVERNANCE):
                    crate::mcp::severed_governance_response(),
                "warning": "namespace standard was severed (standard memory deleted); writes are owner-floored until re-bound or cleared",
            })),
        )
            .into_response(),
        Ok(NamespaceStandardState::Unbound) => (
            StatusCode::OK,
            Json(json!({
                "namespace": ns,
                (field_names::STANDARD_ID): serde_json::Value::Null,
            })),
        )
            .into_response(),
        Err(e) => store_err_to_response(e),
    }
}

pub(super) async fn clear_namespace_standard_pg(
    app: &AppState,
    ns: &str,
    caller: &str,
) -> axum::response::Response {
    // v0.7.0 ship-hardening (2026-05-19): use the resolved caller
    // from the X-Agent-Id header. Pre-fix this hardcoded "ai:http"
    // which made the standard-clear lookup miss its target memory
    // when caller != "ai:http". `caller` here is the
    // header-resolved id used for the audit-record above.
    let ctx = crate::store::CallerContext::for_agent(caller.to_string());
    match app.store.clear_namespace_standard(&ctx, ns).await {
        Ok(true) => {
            // #8741 (#9152) — the clear travels as the same
            // `namespace_meta_clears` entry the SQLite arm sends.
            let mut body = json!({
                "cleared": true,
                "namespace": ns,
            });
            let namespaces = [ns.to_string()];
            match fed_fanout::fanout_into(
                app,
                fed_fanout::FanoutEffect::NamespaceMetaClear(&namespaces),
                &mut body,
            )
            .await
            {
                Ok(()) => (StatusCode::OK, Json(body)).into_response(),
                Err(resp) => resp,
            }
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "no namespace_meta row matched"})),
        )
            .into_response(),
        // #3407 — the owner-gate refusal is rendered HERE, where the
        // caller principal is in scope, so the body is byte-identical to
        // the sqlite arm below (`store_err_to_response` maps the same
        // reason to the same shape but cannot name the caller).
        Err(crate::store::StoreError::PermissionDenied { reason, .. })
            if reason == crate::errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD =>
        {
            crate::handlers::parity::owner_gate_refusal(
                crate::errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD,
                Some(caller),
                crate::handlers::parity::RefusedResource::Namespace(ns),
            )
        }
        Err(e) => store_err_to_response(e),
    }
}

pub(super) async fn session_start_pg(
    app: &AppState,
    namespace: Option<&str>,
    limit: Option<u64>,
    body_agent_id: Option<&str>,
    restore_anchor_id: Option<&str>,
    caller: &str,
    bind_ctx: &crate::store::CallerContext,
) -> axum::response::Response {
    if let Some(ns) = namespace
        && let Err(e) = validate::validate_namespace(ns)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("namespace", e)})),
        )
            .into_response();
    }
    let limit = usize::try_from(limit.unwrap_or(10))
        .unwrap_or(usize::MAX)
        .min(crate::boot_cluster::BOOT_PAYLOAD_LIST_CAP);
    let filter = {
        let mut __f = crate::store::Filter::default();
        __f.namespace = namespace.map(str::to_owned);
        __f.tier = None;
        __f.tags_any = Vec::new();
        __f.agent_id = None;
        __f.since = None;
        __f.until = None;
        __f.valid_at = None;
        __f.limit = crate::boot_cluster::overfetch_limit(limit);
        __f.// #1876 — subscription-mirror listing serves the first window.
        offset = 0;
        __f.active_embedding_space = None;
        __f.// #2580 — metadata-equality pushdown axis unused on this path.
        metadata_eq = None;
        __f.// #3185/#3127 — keyword-search-only axis; list ignores it.
        source_uri = None;
        __f.// Recall-hybrid only; list ignores it (default false).
        skip_access_ledger = false;
        __f
    };
    let ctx = crate::store::CallerContext::for_agent(caller);
    let mut long_filter = filter.clone();
    long_filter.tier = Some(crate::models::Tier::Long);
    let long_mems = match app.store.list(&ctx, &long_filter).await {
        Ok(mems) => mems,
        Err(e) => return store_err_to_response(e),
    };
    match app.store.list(&ctx, &filter).await {
        Ok(mems) => {
            // v1.0.0 #3348 + #10830 (`NHI-P1-1`) — visibility filter + stratified
            // boot slots (`Tier::Long` attested anchors + recent working window),
            // bringing PostgreSQL `session_start_pg` to full parity with SQLite.
            let visible_long: Vec<Memory> = long_mems
                .into_iter()
                .filter(|m| crate::visibility::is_readable_on_query(m, Some(caller), namespace))
                .collect();
            let visible: Vec<Memory> = mems
                .into_iter()
                .filter(|m| crate::visibility::is_readable_on_query(m, Some(caller), namespace))
                .collect();
            let clustered =
                crate::boot_cluster::stratify_boot_memories(visible_long, visible, limit, None);
            let memories: Vec<serde_json::Value> = clustered
                .iter()
                .map(|c| crate::boot_cluster::memory_json_with_similar(&c.memory, c.similar_count))
                .collect();
            let mut v = json!({
                "memories": memories,
                "count": clustered.len(),
                "mode": crate::mcp::SESSION_START_MODE,
                "session_id": Uuid::new_v4().to_string(),
            });
            if let Some(a) = body_agent_id
                && let Some(obj) = v.as_object_mut()
            {
                obj.insert("agent_id".into(), json!(a));
            }
            // #10830 (`NHI-P1-1`) — full parity with SQLite `handle_session_start`:
            // `"*"` -> ancestor -> `ns` namespace-standard chain (filtering
            // expired and non-recall-visible standards and surfacing count-only
            // `standards_withheld` for unreadable bindings), active Persona,
            // open `action_frontier`, and `open_checkpoints`.
            let effective_ns = namespace.unwrap_or(crate::DEFAULT_NAMESPACE);
            let now_iso = chrono::Utc::now().to_rfc3339();
            let chain: Vec<String> = match namespace {
                Some(ns) => app
                    .store
                    .build_namespace_chain(ns)
                    .await
                    .unwrap_or_else(|_| vec!["*".to_string(), ns.to_string()]),
                None => vec!["*".to_string()],
            };
            // v1.1.0 (#10837) — PostgreSQL parity for unconditional operator-signed
            // `pinned_rules` in `memory_session_start` (zero ranking, zero top-K cutoff).
            {
                let pinned_raw = app
                    .store
                    .list_pinned_governance_rules(&chain)
                    .await
                    .unwrap_or_default();
                let operator_pubkey = crate::governance::rules_store::resolve_operator_pubkey();
                let (pinned_rendered, truncated, warning) =
                    crate::governance::rules_store::format_pinned_rules_for_session_start(
                        &pinned_raw,
                        operator_pubkey.as_ref(),
                    );
                if let Some(obj) = v.as_object_mut() {
                    obj.insert(
                        crate::models::field_names::PINNED_RULES.to_string(),
                        json!(pinned_rendered),
                    );
                    if truncated {
                        obj.insert(
                            crate::models::field_names::PINNED_RULES_TRUNCATED.to_string(),
                            json!(true),
                        );
                        if let Some(msg) = warning {
                            obj.insert(
                                crate::models::field_names::PINNED_RULES_WARNING.to_string(),
                                json!(msg),
                            );
                        }
                    }
                }
            }
            let mut standards: Vec<serde_json::Value> = Vec::new();
            let mut seen_std_ids: Vec<String> = Vec::new();
            let mut withheld: usize = 0;
            for link in &chain {
                let Ok(Some((std_id, _))) = app.store.get_namespace_standard(bind_ctx, link).await
                else {
                    continue;
                };
                let Ok(std_mem) = app.store.get(bind_ctx, &std_id).await else {
                    continue;
                };
                if !std_mem.lifecycle_state.is_recall_visible()
                    || crate::storage::lifecycle::is_expired(
                        std_mem.expires_at.as_deref(),
                        &now_iso,
                    )
                {
                    continue;
                }
                if !crate::visibility::is_readable_on_query(
                    &std_mem,
                    Some(caller),
                    Some(std_mem.namespace.as_str()),
                ) {
                    withheld += 1;
                    continue;
                }
                if !seen_std_ids.contains(&std_mem.id) {
                    seen_std_ids.push(std_mem.id.clone());
                    standards.push(json!({
                        "id": std_mem.id,
                        "title": std_mem.title,
                        "content": std_mem.content,
                        "namespace": std_mem.namespace,
                    }));
                }
            }
            if withheld > 0 {
                v[field_names::STANDARDS_WITHHELD] = json!(withheld);
            }
            if standards.len() == 1 {
                v["standard"] = standards
                    .into_iter()
                    .next()
                    .unwrap_or(serde_json::Value::Null);
            } else if standards.len() > 1 {
                v["standards"] = json!(standards);
            }
            if let Ok(Some(persona_mem)) = app
                .store
                .get_latest_persona_memory(&ctx, caller, effective_ns)
                .await
            {
                let persona = ai_memory_engine::persona::persona_from_memory(&persona_mem);
                v["persona"] = json!(persona);
            }
            if let Ok(frontier) = app
                .store
                .action_frontier(&ctx, effective_ns, crate::boot_cluster::BOOT_COORD_SLOT_CAP)
                .await
                && !frontier.is_empty()
            {
                v[crate::boot_cluster::BOOT_SLOT_ACTION_FRONTIER] = json!(frontier);
            }
            if let Ok(checkpoints) = app
                .store
                .checkpoint_query(
                    &ctx,
                    effective_ns,
                    None,
                    Some(crate::models::CheckpointState::Pending),
                    crate::boot_cluster::BOOT_COORD_SLOT_CAP,
                )
                .await
                && !checkpoints.is_empty()
            {
                v["open_checkpoints"] = json!(checkpoints);
            }
            if let Some(raw_anchor_id) = restore_anchor_id {
                let anchor_id = raw_anchor_id.trim();
                if anchor_id.is_empty() {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": "restore_anchor_id must not be empty"})),
                    )
                        .into_response();
                }
                match app
                    .store
                    .compaction_anchor_verify(&ctx, anchor_id, Some(caller), None, false)
                    .await
                {
                    Ok(report) => {
                        v["compaction_restore"] = json!(report);
                    }
                    Err(e) => return store_err_to_response(e),
                }
            }
            // v1.1.0 (#10817) — surface parked-note overdue / stalled-blocked
            // counts on PostgreSQL `session_start_pg` for parity with SQLite.
            {
                let mut parked_filter = crate::store::Filter::default();
                parked_filter.namespace = Some(effective_ns.to_string());
                parked_filter.limit = 200;
                if let Ok(ns_rows) = app.store.list(&ctx, &parked_filter).await {
                    let parked = ai_memory_engine::curator::review_due::summarize_parked_notes(
                        &ns_rows,
                        chrono::Utc::now(),
                        ai_memory_core::models::review_due::DEFAULT_STALLED_BLOCKED_AFTER_SECS,
                    );
                    if parked.overdue_count > 0
                        || parked.stalled_blocked_count > 0
                        || parked.invalid_due_at > 0
                    {
                        v["parked_review"] = json!(parked);
                    }
                }
            }
            (StatusCode::OK, Json(v)).into_response()
        }
        Err(e) => store_err_to_response(e),
    }
}

/// #8741 round 1 (F8 / sec-F3) — the committed `namespace_meta` row of `ns`
/// on PostgreSQL, read through the concrete adapter (the trait has no
/// `updated_at` reader). `None` on a read error (logged), an absent or
/// severed row, or a non-Postgres adapter: the caller then reports the
/// exact `FANOUT_READBACK_FAILED` 202.
async fn pg_namespace_meta_entry(
    app: &AppState,
    ns: &str,
) -> Option<crate::models::NamespaceMetaEntry> {
    #[cfg(feature = "sal")]
    match app.store.get_namespace_meta_entry(ns).await {
        Ok(entry) => entry,
        Err(crate::store::StoreError::UnsupportedCapability { .. }) => None,
        Err(e) => {
            tracing::warn!("set_namespace_standard(pg): namespace_meta read-back failed: {e}");
            None
        }
    }
    #[cfg(not(feature = "sal"))]
    {
        let _ = (app, ns);
        None
    }
}
