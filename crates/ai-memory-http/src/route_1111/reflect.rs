// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;
use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use serde_json::{Value, json};

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
#[cfg(feature = "sal")]
use crate::models::field_names;

use super::helpers::err_response;

/// #3638 — the postgres write-admission gate for a tenant reflect (see the
/// call site in [`handle_reflect_http`]). Returns `Some(response)` when the
/// reflect must NOT proceed: the governance refusal (403) or the queued
/// approval (202). `None` means admitted — or that a source is not visible to
/// the caller, in which case the substrate refuses at its source load before
/// it resolves any policy, so no gate is owed here.
#[cfg(feature = "sal")]
async fn reflect_write_admission_pg(
    app: &AppState,
    caller: &crate::store::CallerContext,
    input: &crate::storage::reflect::ReflectInput,
) -> Option<axum::response::Response> {
    use crate::models::GovernanceDecision;
    let mut sources = Vec::with_capacity(input.source_ids.len());
    for sid in &input.source_ids {
        sources.push(app.store.get(caller, sid).await.ok()?);
    }
    let target_namespace = input
        .namespace
        .clone()
        .or_else(|| sources.first().map(|m| m.namespace.clone()))?;
    let max_src_depth = sources
        .iter()
        .map(|m| m.reflection_depth)
        .max()
        .unwrap_or(0);
    #[allow(clippy::cast_sign_loss)]
    let proposed_depth: u32 = max_src_depth.max(0).saturating_add(1) as u32;
    // The L1-8 payload shape — what `execute_reflect_from_payload` replays.
    let payload = json!({
        (crate::mcp::param_names::SOURCE_IDS): input.source_ids,
        "title": input.title,
        "content": input.content,
        "namespace": target_namespace,
        "tier": input.tier.as_str(),
        "tags": input.tags,
        "priority": input.priority,
        (field_names::CONFIDENCE): input.confidence,
        "agent_id": input.agent_id,
        "metadata": input.metadata,
        (field_names::PROPOSED_DEPTH): proposed_depth,
    });
    let action = crate::models::GovernedAction::Reflect.as_str();
    match app
        .store
        .enforce_governance_action(
            crate::store::GovernedAction::Reflect,
            &target_namespace,
            &input.agent_id,
            None,
            None,
            &payload,
            None,
        )
        .await
    {
        Ok(GovernanceDecision::Allow) => {
            reflect_depth_approval_gate_pg(
                app,
                caller,
                input,
                &target_namespace,
                proposed_depth,
                &payload,
            )
            .await
        }
        Ok(GovernanceDecision::Deny(refusal)) => {
            tracing::warn!(
                target: crate::storage::reflect::REFLECT_TRACE_TARGET,
                namespace = %target_namespace,
                agent_id = %input.agent_id,
                "reflection refused: caller not admitted to write into the target namespace: {}",
                refusal.reason
            );
            Some(
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error": crate::governance::deny_message(
                        action,
                        crate::governance::DenyGate::Governance,
                        &refusal.reason,
                    )})),
                )
                    .into_response(),
            )
        }
        Ok(GovernanceDecision::Pending(pending_id)) => Some(
            (
                StatusCode::ACCEPTED,
                Json(json!({
                    "status": "pending",
                    (field_names::PENDING_ID): pending_id,
                    "reason": crate::errors::msg::GOVERNANCE_REQUIRES_APPROVAL,
                    "action": action,
                    "namespace": target_namespace,
                    (field_names::STORAGE_BACKEND): "postgres",
                })),
            )
                .into_response(),
        ),
        Err(e) => Some(crate::handlers::postgres_gate::store_err_to_response(e)),
    }
}

/// #4357 — the L1-8 `require_approval_above_depth` gate on the postgres
/// reflect path (CWE-862). The sqlite twin lives in
/// `mcp::tools::reflect::handle_reflect_caller`; pre-#4357 this backend never
/// consulted the threshold, so a reflection above an operator-configured
/// depth was WRITTEN instead of parked for approval. Runs AFTER the #3638
/// write admission (a caller the standard does not admit never reaches the
/// threshold read) and BEFORE the substrate write.
///
/// Returns `Some(response)` — the queued approval (202, same body fields as
/// the sqlite wire shape; the threshold itself is never echoed, #3638) or a
/// store-error response — when the reflect must NOT proceed, `None` when it is
/// at or below the threshold / no threshold is configured. A resolver or
/// queue failure REFUSES the reflect (fail closed), never skips the gate.
#[cfg(feature = "sal")]
async fn reflect_depth_approval_gate_pg(
    app: &AppState,
    caller: &crate::store::CallerContext,
    input: &crate::storage::reflect::ReflectInput,
    target_namespace: &str,
    proposed_depth: u32,
    payload: &Value,
) -> Option<axum::response::Response> {
    let threshold = match app
        .store
        .resolve_require_approval_above_depth(target_namespace)
        .await
    {
        Ok(Some(t)) => t,
        Ok(None) => return None,
        Err(e) => return Some(crate::handlers::postgres_gate::store_err_to_response(e)),
    };
    if proposed_depth <= threshold {
        return None;
    }
    let pending_id = match app
        .store
        .queue_pending_action(
            caller,
            crate::store::GovernedAction::Reflect,
            target_namespace,
            None,
            &input.agent_id,
            payload,
        )
        .await
    {
        Ok(id) => id,
        Err(e) => return Some(crate::handlers::postgres_gate::store_err_to_response(e)),
    };
    tracing::info!(
        target: crate::storage::reflect::REFLECT_TRACE_TARGET,
        namespace = %target_namespace,
        proposed_depth,
        require_approval_above_depth = threshold,
        "reflection requires approval"
    );
    Some(
        (
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "pending",
                (field_names::PENDING_ID): pending_id,
                "reason": "governance requires approval for reflections above depth threshold",
                "action": crate::models::GovernedAction::Reflect.as_str(),
                "namespace": target_namespace,
                (field_names::PROPOSED_DEPTH): proposed_depth,
                (field_names::STORAGE_BACKEND): "postgres",
            })),
        )
            .into_response(),
    )
}

/// #1552 — shared federation fanout for the reflect write path, called by both
/// the postgres SAL branch and the sqlite branch of [`handle_reflect_http`].
///
/// The reflect path previously returned WITHOUT broadcasting, so on a federated
/// hive a reflection (and its `reflects_on` edges) reached cross-region peers
/// only via async catch-up (`/sync/since`) instead of the synchronous W-quorum
/// every regular `POST /memories` write gets. This helper broadcasts the new
/// reflection memory to the quorum (gating the response exactly like a normal
/// write) and then best-effort broadcasts each outbound `reflects_on` edge —
/// peers reconcile a missed edge from the local row via catch-up, and the edge
/// wire row is unsigned here (matching the `links.rs` create-path precedent
/// where receivers land it unsigned until `export_links` reconciliation pulls
/// the signed row).
///
/// Returns `Some(response)` when the memory quorum is NOT met (a `202 Accepted` +
/// `quorum_met:false` the caller must return verbatim), or `None` on success / when federation is
/// disabled (the single-node no-op path) so the caller proceeds to its 200
/// envelope.
async fn reflect_fanout(
    fed: Option<&crate::federation::FederationConfig>,
    mem: &crate::models::Memory,
    links: &[crate::models::MemoryLink],
    link_namespaces: &crate::federation::outbound_scope::ItemNamespaces,
) -> Option<axum::response::Response> {
    let fed = fed?;
    match crate::federation::broadcast_store_quorum(fed, mem).await {
        Ok(tracker) => {
            if let Err(err) = crate::federation::finalise_quorum(&tracker) {
                let payload = crate::federation::QuorumNotMetPayload::from_err(&err);
                return Some(crate::handlers::under_replicated_response(&payload));
            }
        }
        Err(e) => {
            tracing::warn!("reflect memory fanout error (local committed): {e:?}");
        }
    }
    for link in links.iter().filter(|l| {
        l.relation == crate::models::MemoryLinkRelation::ReflectsOn && l.source_id == mem.id
    }) {
        // #9996 — the edge is admitted against both endpoint namespaces.
        let mut ns = link_namespaces.subset([link.source_id.as_str(), link.target_id.as_str()]);
        ns.insert(&mem.id, &mem.namespace);
        if let Err(e) = crate::federation::broadcast_link_quorum(fed, link, &ns).await {
            tracing::warn!("reflect edge fanout error (local committed): {e:?}");
        }
    }
    None
}

/// `POST /api/v1/memory_reflect` — substrate reflection over a
/// memory set. Wraps [`crate::mcp::handle_reflect`]. The embedder,
/// vector index, and daemon active keypair flow in from `AppState` so
/// every `reflects_on` edge written here is signed when the operator
/// has a daemon keypair on disk (matching the MCP behaviour).
pub async fn handle_reflect_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    authority: Option<axum::Extension<crate::identity::authority::Authority>>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    // #2140 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate. Under
    // `enforce`, a shared-transport-key caller forging `X-Agent-Id: <victim>`
    // is refused before the reflection is written or the victim's private
    // source memories are read. Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "reflect",
    ) {
        return resp;
    }
    // #2140 — reflect trusted the BODY `agent_id` with the request headers
    // IGNORED (both the postgres `parse_reflect_input` branch and the sqlite
    // `handle_reflect` branch read `body.agent_id`), so a caller could read a
    // victim's private sources AND forge a reflection AUTHORED as the victim
    // via the body alone — a vector the header-keyed gate above does not close
    // (its anonymous carve-out admits the no-header caller). Bind the
    // effective principal HEADER-AUTHORITATIVELY (the body `agent_id` is only
    // a refinement that MUST match), then OVERRIDE the body `agent_id` with
    // the bound caller so no downstream branch can honor a divergent body id.
    //
    // #2156 — the binding is gated on the SAME enrollment condition the
    // `enforce_idor_identity` gate above short-circuits on
    // (`enforce_for_request`'s `enrolled.is_empty()` check): with ZERO
    // per-agent keys enrolled the binding is INERT and the body passes
    // through unchanged, preserving the shipped #1317 header-optional
    // contract (body-only `agent_id`, no `X-Agent-Id` header, zero-config
    // deployment) and the PR's inert-out-of-the-box guarantee. Under an
    // enrolled posture the binding stays ACTIVE and still refuses the #2140
    // no-header + body-`agent_id:<victim>` forge vector.
    //
    // #9341 B-1 (3-agent vote (71472661)), moved onto the shared helper by
    // PR 9390 H1: under Enforce (any key count) a body name is the same claim
    // as a header name. It must name the PROVEN principal, else the funnel's
    // 403; the reflection is then authored as `authority.principal()`.
    let mut body = body;
    let bound = match crate::handlers::authority::bind_request_named_principal(
        app.http_identity_mode,
        authority.as_ref().map(|e| &e.0),
        headers
            .get(crate::HEADER_API_KEY)
            .and_then(|v| v.to_str().ok()),
        body.get("agent_id").and_then(Value::as_str),
        crate::handlers::routes::MEMORY_REFLECT,
    ) {
        crate::handlers::authority::RequestPrincipal::Funnel(p) => Some(p),
        crate::handlers::authority::RequestPrincipal::Refused(resp) => return resp,
        // #2156 — Off / Advisory with keys enrolled keep the header-
        // authoritative resolver binding; zero keys keep the body as is.
        crate::handlers::authority::RequestPrincipal::Unchanged
            if !app.enrolled_agent_keys.is_empty() =>
        {
            let body_agent = body.get("agent_id").and_then(Value::as_str);
            match crate::handlers::parity::resolve_caller_agent_id(body_agent, &headers, None) {
                Ok(id) => Some(id),
                Err(e) => return err_response(e),
            }
        }
        crate::handlers::authority::RequestPrincipal::Unchanged => None,
    };
    if let Some(caller) = bound
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("agent_id".to_string(), Value::String(caller));
    }
    // #3423 — resolve the AUTHENTICATED caller ONCE, here, for BOTH backends.
    //
    // Pre-#3423 this resolution lived only inside the postgres branch (#2857),
    // so the SQLITE branch handed the raw body to `crate::mcp::handle_reflect`,
    // whose owner resolution falls through `identity::resolve_agent_id` to
    // `host:<hostname>` when the body carries no `agent_id`. The reflection was
    // therefore attributed to the DAEMON HOST principal rather than the caller:
    // `POST /api/v1/memory_reflect` returned 200 with an id, and the very next
    // `GET /api/v1/memories/{id}` — which resolves the caller from the header —
    // 404'd on the owner gate, and the row never listed. Same request, same
    // build, different owner depending on the backend.
    //
    // Header-authoritative, matching how `GET /memories/{id}`, recall and store
    // resolve identity, and matching the create funnel's #907 rule that the
    // body is only a REFINEMENT that must agree. When NO `X-Agent-Id` header is
    // present the shipped #1317 body-only zero-config contract stands: `None`
    // here leaves both branches on their pre-#3423 body-derived path, so a
    // legitimate body-only caller is not 403'd.
    // #9616 — presence is read through the one header funnel, so a repeated
    // or non-UTF-8 header is its named 400 here too, never a presence bit.
    let authenticated_caller: Option<String> =
        match crate::handlers::caller_identity::header_agent_id(&headers) {
            Err(refusal) => return refusal.into_response(),
            Ok(None) => None,
            Ok(Some(_)) => {
                let body_agent = body.get("agent_id").and_then(Value::as_str);
                match crate::handlers::parity::resolve_caller_agent_id(body_agent, &headers, None) {
                    Ok(id) => Some(id),
                    Err(e) => return err_response(e),
                }
            }
        };
    // #1924 (CWE-288) — consult the PRE-REFLECT enforcement gate before the
    // reflection write (HTTP parity with the MCP gate). INERT by default.
    // #2390 (N9) — a reflection lands in `namespace` when supplied, else in the
    // namespace of the FIRST source memory (`storage::reflect` step 4); source
    // namespaces fold in too because the write emits `reflects_on` edges onto
    // those rows. Pre-fix the raw caller body was the payload, so a caller-
    // supplied `"namespace"` decided the scope and an omitted one skipped every
    // scoped `pre_reflect` hook.
    let reflect_source_ids: Vec<String> = body
        .get(crate::mcp::param_names::SOURCE_IDS)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut reflect_namespaces: Vec<String> = body
        .get(crate::mcp::param_names::NAMESPACE)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(|s| vec![s.to_owned()])
        .unwrap_or_default();
    for ns in
        crate::handlers::create::resolve_pre_event_namespaces(&app, &headers, &reflect_source_ids)
            .await
    {
        if !reflect_namespaces.contains(&ns) {
            reflect_namespaces.push(ns);
        }
    }
    if let Some(resp) = crate::handlers::create::http_pre_event_gate(
        crate::hooks::HookEvent::PreReflect,
        reflect_namespaces,
        body.clone(),
    ) {
        return resp;
    }
    // Postgres SAL path (#1549): route the recursive-learning reflect
    // through `MemoryStore::reflect` (the inherent native-sqlx port —
    // governance cap, depth-exceeded signed_events audit, atomic memory
    // + signed reflects_on links). Mirrors the sqlite MCP path's
    // argument contract + `REFLECTION_DEPTH_EXCEEDED` / `CALLER_DEPTH_MISMATCH`
    // wire slugs + `{id, reflection_depth, reflects_on, namespace}` shape.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        // #3423 — the hoisted `authenticated_caller` replaces the #2857 inline
        // re-resolution that used to live here; the owner rule now lives at ONE
        // site (`mcp::tools::reflect::resolve_reflect_owner`) that both backends
        // reach, instead of postgres overriding the parsed id after the fact.
        let (mut input, caller_depth) =
            match crate::mcp::parse_reflect_input(&body, None, authenticated_caller.as_deref()) {
                Ok(parsed) => parsed,
                Err(e) => return err_response(e),
            };
        // #4357 — the attestation posture crosses BEFORE the approval queue,
        // exactly as the sqlite MCP handler does (#3014): under global-strict
        // attestation an unsigned tenant reflect is refused here and never
        // queued. `attest_level` is a substrate-stamped system key, so any
        // caller-supplied value is scrubbed first (it must never ride the
        // queued payload onto the durable row); the permissive-path `claimed`
        // stamp goes onto a throwaway object so the queued payload stays what
        // the caller supplied (#1176).
        if let Some(obj) = input.metadata.as_object_mut() {
            obj.remove(field_names::ATTEST_LEVEL);
        }
        let mut attest_sink = Value::Object(serde_json::Map::new());
        if let Err(e) = crate::identity::attest::gate_unsigned_surface_attestation(&mut attest_sink)
        {
            return err_response(e.to_string());
        }
        let caller = crate::store::CallerContext::for_agent(&input.agent_id);
        // #1325 caller-asserted depth pre-check (parity with the sqlite
        // MCP path): compare the asserted `depth` to the substrate-
        // computed `max(source depths) + 1` before the write.
        if let Some(caller_d) = caller_depth {
            let mut max_src_depth: i32 = 0;
            for sid in &input.source_ids {
                if let Ok(m) = app.store.get(&caller, sid).await {
                    max_src_depth = max_src_depth.max(m.reflection_depth);
                }
            }
            let computed = i64::from(max_src_depth.max(0).saturating_add(1));
            if caller_d != computed {
                return err_response(format!(
                    "CALLER_DEPTH_MISMATCH: caller asserted depth={caller_d} but \
                     substrate computed reflection_depth={computed} from sources \
                     (max(source_depths)+1). Omit the `depth` field to defer to the \
                     substrate, or pass the matching value."
                ));
            }
        }
        // #3638 — write admission BEFORE the substrate resolves the target
        // namespace's standard (an admin-context read of a possibly PRIVATE
        // standard) to derive the depth cap: the same `policy.core.write`
        // gate `POST /memories` crosses on this backend
        // (`enforce_governance_action`, `GovernedAction::Reflect`), the
        // postgres twin of the MCP handler's gate. A tenant the standard does
        // not admit is refused here with the governance refusal every write
        // surface renders (403), and never reaches the cap; `Pending` queues
        // the L1-8 payload shape and answers 202 like the store path. The
        // sources are read under the CALLER — when one is not visible the
        // gate is skipped and the substrate refuses at its source load,
        // BEFORE it resolves any policy.
        if let Some(resp) = reflect_write_admission_pg(&app, &caller, &input).await {
            return resp;
        }
        let active_keypair = app.active_keypair.as_ref().as_ref();
        let outcome = match app.store.reflect(&caller, &input, active_keypair).await {
            Ok(outcome) => outcome,
            Err(e) => return err_response(crate::mcp::map_reflect_error_to_wire_string(e)),
        };
        // #1552 — federation fanout parity (shared `reflect_fanout` helper,
        // covered by the sqlite-branch fanout test). Read the reflection memory
        // + its edges back through the trait, then broadcast.
        if app.federation.is_some() {
            if let Ok(mem) = app.store.get(&caller, &outcome.id).await {
                let links = app
                    .store
                    .get_links_for_anchor(&outcome.id)
                    .await
                    .unwrap_or_default();
                let mut link_ns = crate::federation::outbound_scope::ItemNamespaces::new();
                for l in &links {
                    let ends = crate::handlers::fed_fanout::link_namespaces_store(
                        &app,
                        &caller,
                        &l.source_id,
                        &l.target_id,
                    )
                    .await;
                    for id in [l.source_id.as_str(), l.target_id.as_str()] {
                        if let Some(ns) = ends.get(id) {
                            link_ns.insert(id, ns);
                        }
                    }
                }
                if let Some(resp) =
                    reflect_fanout(app.federation.as_ref().as_ref(), &mem, &links, &link_ns).await
                {
                    return resp;
                }
            }
        }
        return (
            StatusCode::OK,
            Json(json!({
                "id": outcome.id,
                (field_names::REFLECTION_DEPTH): outcome.reflection_depth,
                (crate::models::link::REL_REFLECTS_ON): outcome.reflects_on,
                "namespace": outcome.namespace,
            })),
        )
            .into_response();
    }
    // #4089 (rust-1.98 CONCURRENCY-22) — precompute the reflection embedding
    // BEFORE taking the DB + vector-index locks: title and content are both
    // required params so the document text is known pre-write, and the
    // forward pass must not hold either lock (or this worker). When the
    // precompute is attempted the callee gets `embedder: None`, so a failed
    // precompute commits vectorless instead of being retried inline under
    // the locks; when there is nothing to precompute (missing text or no
    // embedder) the arguments pass through exactly as before.
    let reflect_text: Option<String> = match (
        body.get("title").and_then(Value::as_str),
        body.get("content").and_then(Value::as_str),
    ) {
        (Some(title), Some(content)) => Some(crate::embeddings::embedding_document(title, content)),
        _ => None,
    };
    let (embedder, precomputed_embedding): (
        Option<&dyn crate::embeddings::Embed>,
        Option<(Vec<f32>, String)>,
    ) = match (reflect_text, app.embedder.as_ref().as_ref()) {
        (Some(text), Some(emb)) => {
            let space = emb.space_fingerprint();
            match crate::handlers::embed_offload::embed_document(
                crate::metrics::EMBED_SURFACE_REFLECT,
                emb,
                text,
            )
            .await
            {
                Some(Ok(vector)) => (None, Some((vector, space))),
                Some(Err(e)) => {
                    tracing::warn!("failed to generate embedding for reflection: {e} (#4089)");
                    (None, None)
                }
                // `embed_offload` already warned + counted (surface `reflect`).
                None => (None, None),
            }
        }
        _ => (
            app.embedder
                .as_ref()
                .as_ref()
                .map(|e| e as &dyn crate::embeddings::Embed),
            None,
        ),
    };
    let lock = app.db.lock().await;
    let db_path = lock.1.clone();
    let vec_lock = app.vector_index.write().await;
    // v0.9 #1005 — deref through the boxed seam to the trait object.
    let vector_index = vec_lock.as_deref();
    let active_keypair = app.active_keypair.as_ref().as_ref();
    let result = crate::mcp::handle_reflect_caller(
        &lock.0,
        &db_path,
        &body,
        embedder,
        vector_index,
        // HTTP callers have no MCP-stdio clientInfo; the substrate
        // primitive falls back to the `body.agent_id` / synthesised id.
        None,
        active_keypair,
        // #3423 — the authenticated principal owns the reflection, exactly as
        // on the postgres branch above.
        authenticated_caller.as_deref(),
        precomputed_embedding,
    );
    drop(vec_lock);
    // #3638 — the sqlite path runs the write-admission gate inside the shared
    // MCP handler; its refusal is the governance deny string, which on HTTP is
    // 403 GOVERNANCE_REFUSED (the postgres branch above and every store
    // surface), never the 400 the generic mapper renders.
    if let Err(e) = &result
        && e.starts_with(&crate::governance::deny_message(
            crate::models::GovernedAction::Reflect.as_str(),
            crate::governance::DenyGate::Governance,
            "",
        ))
    {
        return (StatusCode::FORBIDDEN, Json(json!({"error": e}))).into_response();
    }
    // #1552 — federation fanout parity for the sqlite reflect path. Capture
    // the reflection memory + its `reflects_on` edges WHILE the db lock is
    // held; the fanout itself must run AFTER the lock drops because peers POST
    // back to our `/sync/push` and we would deadlock on the shared `Db` Mutex
    // otherwise (same ordering the consolidate sqlite branch documents).
    let fanout = match &result {
        Ok(v) => v.get("id").and_then(|x| x.as_str()).and_then(|id| {
            let mem = crate::db::get(&lock.0, id).ok().flatten();
            let links = crate::db::get_links(&lock.0, id).unwrap_or_default();
            // #9996 — the edges' endpoint namespaces, read under the lock.
            let mut link_ns = crate::federation::outbound_scope::ItemNamespaces::new();
            for l in &links {
                let ends = crate::handlers::fed_fanout::link_namespaces_sqlite(
                    &lock.0,
                    &l.source_id,
                    &l.target_id,
                );
                for end in [l.source_id.as_str(), l.target_id.as_str()] {
                    if let Some(ns) = ends.get(end) {
                        link_ns.insert(end, ns);
                    }
                }
            }
            mem.map(|m| (m, links, link_ns))
        }),
        Err(_) => None,
    };
    drop(lock);
    if let Some((mem, links, link_ns)) = fanout.as_ref() {
        if let Some(resp) =
            reflect_fanout(app.federation.as_ref().as_ref(), mem, links, link_ns).await
        {
            return resp;
        }
    }
    match result {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => err_response(e),
    }
}
