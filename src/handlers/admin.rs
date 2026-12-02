// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Admin HTTP handlers — agent registration, quota, stats, gc, export,
//! import, and the parity `tools/list` mirror.
//!
//! Extracted from [`super::http`] under issue #650 follow-up 2. The
//! handler bodies are unchanged; only the module-routing import surface
//! moved. Wire compatibility preserved via `pub use admin::*` in
//! [`super`].

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;

use crate::models::field_names;
use crate::portability::link_restore::restore_links_on_conn;
#[cfg(feature = "sal")]
use crate::portability::link_restore::restore_links_via_store;
use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
#[cfg(feature = "sal")]
use uuid::Uuid;

use crate::db;
#[cfg(feature = "sal")]
use crate::models::{ConfidenceSource, Tier};
use crate::models::{Memory, MemoryLink, RegisterAgentBody};
use crate::validate;

use super::AppState;
use super::MAX_BULK_SIZE;
#[cfg(feature = "sal")]
use super::StorageBackend;
use super::admin_role::require_admin;
#[cfg(feature = "sal")]
use super::store_err_to_response;

/// #3398 — THE one response projection for `POST /api/v1/agents`, shared by the
/// SQLite and PostgreSQL arms of [`register_agent`].
///
/// Pre-#3398 each arm hand-rolled its own object and they had DRIFTED: SQLite
/// emitted `registered: true` and PostgreSQL did not, so a client that keyed off
/// that field silently saw every postgres-backed registration as un-acknowledged.
/// The two arms now derive from this single function rather than one being
/// patched to resemble the other, so the next field lands on both by
/// construction.
///
/// `postgres` carries the house `storage_backend` marker that the postgres arms
/// of `run_gc` / `export` / `import` / `archive` also emit (it says which arm
/// served the request); encoding it here keeps the one convention in one place
/// instead of a literal per branch, sourced from the existing
/// [`crate::storage::schema_guard::BACKEND_POSTGRES`] SSOT rather than a sixth
/// bare `"postgres"` string.
fn register_agent_body(
    id: &str,
    agent_id: &str,
    agent_type: &str,
    capabilities: &[String],
    postgres: bool,
) -> serde_json::Value {
    let mut body = json!({
        (field_names::REGISTERED): true,
        "id": id,
        "agent_id": agent_id,
        (field_names::AGENT_TYPE): agent_type,
        (field_names::CAPABILITIES): capabilities,
    });
    if postgres && let Some(obj) = body.as_object_mut() {
        obj.insert(
            field_names::STORAGE_BACKEND.to_string(),
            json!(crate::storage::schema_guard::BACKEND_POSTGRES),
        );
    }
    body
}

/// #8741 (#9152) — the registration receipt after the `_agents` row went
/// through the ONE fan-out funnel: `201` with the real quorum fields, or
/// the exact `202 quorum_met false` when the peers did not get it. Both
/// backends call this, so the PostgreSQL arm can no longer return before
/// its fan-out.
async fn register_agent_fanout(
    app: &AppState,
    id: &str,
    registered: Option<&Memory>,
    mut body: serde_json::Value,
) -> axum::response::Response {
    let delivered = match registered {
        Some(mem) => {
            super::fed_fanout::fanout_into(
                app,
                super::fed_fanout::FanoutEffect::Store(mem),
                &mut body,
            )
            .await
        }
        // #8741 round 1 (F9) — name the registered row that was not read back.
        None => super::fed_fanout::readback_failed(app, id),
    };
    match delivered {
        Ok(()) => (StatusCode::CREATED, Json(body)).into_response(),
        Err(resp) => resp,
    }
}

pub async fn register_agent(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<RegisterAgentBody>,
) -> impl IntoResponse {
    if let Err(e) = validate::validate_agent_id(&body.agent_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    if let Err(e) = validate::validate_agent_type(&body.agent_type) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    // #869 audit (Category B — safe default): `capabilities` is
    // `Option<Vec<String>>`; an absent field is semantically equivalent
    // to "agent advertises no capabilities yet" which is exactly the
    // empty-vec default. No serialisation involved.
    let capabilities = body.capabilities.unwrap_or_default();
    if let Err(e) = validate::validate_capabilities(&capabilities) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }

    // #911 (security-medium / SOC2, 2026-05-19) — admin action audit.
    // `register_agent` and `archive_purge` are admin-class state-changing
    // surfaces whose forensic-chain entry was previously silent. The
    // caller agent_id is resolved via the X-Agent-Id header (the same
    // primitive `resolve_http_agent_id` other handlers use); when no
    // header is provided we record the synthesized `anonymous:req-…`
    // actor so the chain entry pins the unattested call. Emitted
    // BEFORE any storage write to preserve the audit trail even if
    // the storage layer fails downstream.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };

    // #3398 (security, 2026-09-03) — BIND the registered principal to the
    // authenticated caller. Pre-#3398 this route had NEITHER `require_admin`
    // (unlike its own admin-gated `GET` twin, #946) NOR any caller-vs-`agent_id`
    // check, and `db::register_agent` / the postgres `_agents` write are
    // UPSERTS on the roster row. So any authenticated caller could POST
    // `{agent_id: "<victim>", agent_type: "human", capabilities: ["TAMPERED"]}`
    // and overwrite another agent's entry — including an admin's own
    // `agent_type` / `capabilities` — after which the admin-gated `GET` served
    // the forgery as authoritative roster truth. Same class as MCP #3372
    // (re-register overwrite) and #3362 (`_agents` writable).
    //
    // The rule: a caller may register or refresh ONLY its own resolved
    // identity; touching ANOTHER principal's entry (which is what mutates a
    // foreign `agent_type` / `capabilities`) is an admin action and goes
    // through the canonical `require_admin` gate rather than a second copy of
    // its allowlist + #1570 authn-trust + #2044 key-attestation logic.
    //
    // `require_admin` is consulted ONLY on the cross-register path, so a
    // legitimate self-register does not emit a spurious `admin_role` deny row
    // into the forensic chain.
    if body.agent_id != caller {
        if let Err(resp) = require_admin(
            &app,
            &headers,
            crate::governance::action_labels::REGISTER_AGENT,
        ) {
            crate::governance::audit::record_decision(
                &caller,
                "deny",
                crate::governance::action_labels::REGISTER_AGENT,
                "",
                crate::governance::audit::ForensicPayload::new()
                    .ident("target_agent_id", &body.agent_id)
                    .label("outcome", "cross_register_requires_admin"),
            );
            return resp;
        }
    } else if let Some(resp) = super::identity_binding::enforce_for_request(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        &caller,
        crate::governance::action_labels::REGISTER_AGENT,
    ) {
        // A shared transport key must not bypass the configured identity
        // posture by claiming the target's name in both header and body.
        crate::governance::audit::record_decision(
            &caller,
            "deny",
            crate::governance::action_labels::REGISTER_AGENT,
            "",
            crate::governance::audit::ForensicPayload::new()
                .label("outcome", "self_register_requires_attested_identity"),
        );
        return resp;
    }

    // #911 audit — emitted BEFORE any storage write so the chain records intent
    // regardless of the downstream outcome.
    crate::governance::audit::record_decision(
        &caller,
        "allow",
        crate::governance::action_labels::REGISTER_AGENT,
        "",
        crate::governance::audit::ForensicPayload::new()
            .ident("new_agent_id", &body.agent_id)
            .ident(field_names::AGENT_TYPE, &body.agent_type)
            .idents(field_names::CAPABILITIES, &capabilities)
            .flag("self_register", body.agent_id == caller),
    );

    // v0.7.0 Wave-3 Continuation 3 — postgres-backed daemons route the
    // agent-registration write through `app.store` so the row lands in
    // the same postgres `_agents` namespace that `list_agents` projects
    // from. Pre-fix this handler wrote through `db::register_agent`
    // against the sqlite scratch `app.db`, leaving postgres-backed
    // daemons with POST→sqlite and GET→postgres asymmetry — registered
    // agents never appeared in the list. Mirrors the import_memories +
    // bulk_create dual-backend dispatch pattern. #8741 (#9152): both arms
    // fan out through `register_agent_fanout`.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        // #910 — admin surface (registration / list_agents / stats);
        // bypass the SAL visibility filter so admin endpoints see the
        // full row set regardless of metadata.scope.
        let ctx =
            crate::store::CallerContext::for_admin(crate::identity::sentinels::DAEMON_PRINCIPAL);
        let now = Utc::now().to_rfc3339();
        let mut metadata = json!({
            "agent_id": &body.agent_id,
            (field_names::AGENT_TYPE): &body.agent_type,
        });
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert(
                field_names::CAPABILITIES.to_string(),
                serde_json::to_value(&capabilities).unwrap_or_else(|_| json!([])),
            );
        }
        let agent_mem = Memory {
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: crate::models::AGENTS_NAMESPACE.to_string(),
            title: crate::models::agent_registration_title(&body.agent_id),
            content: format!("agent registration for {}", &body.agent_id),
            tags: vec!["_agent_registration".to_string()],
            priority: 5,
            confidence: 1.0,
            source: "api".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata,
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            cid: None,
            valid_from: None,
            valid_until: None,
        };
        let id = match app.store.store(&ctx, &agent_mem).await {
            Ok(id) => id,
            Err(e) => return store_err_to_response(e),
        };
        // The store is an upsert on the roster row: read the committed row
        // back so peers receive exactly what the origin holds.
        let registered = app.store.get(&ctx, &id).await.ok();
        let receipt =
            register_agent_body(&id, &body.agent_id, &body.agent_type, &capabilities, true);
        return register_agent_fanout(&app, &id, registered.as_ref(), receipt).await;
    }

    let lock = app.db.lock().await;
    let register_result =
        db::register_agent(&lock.0, &body.agent_id, &body.agent_type, &capabilities);
    // Read the persisted `_agents` row back so we can fan it out to peers.
    // The cluster-wide S12 invariant is that an agent registered on node-1
    // is visible on node-4 — which only holds when the `_agents` namespace
    // replicates via `broadcast_store_quorum`.
    let registered_mem = match &register_result {
        Ok(id) => db::get(&lock.0, id).ok().flatten(),
        Err(_) => None,
    };
    drop(lock);

    match register_result {
        Ok(id) => {
            let receipt =
                register_agent_body(&id, &body.agent_id, &body.agent_type, &capabilities, false);
            register_agent_fanout(&app, &id, registered_mem.as_ref(), receipt).await
        }
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// #1539 — `PUT /api/v1/agents/{id}/pubkey`. Binds an Ed25519
/// attestation public key to a registered agent so attesting HTTP
/// clients no longer need an out-of-band DB write (the do-1461
/// provisioning previously bound via ssh+psql on the region pg node
/// under `REQUIRE_AGENT_ATTESTATION=1`). Admin-gated via
/// [`require_admin`] (the #1582 authn-trusted predicate); the bind
/// routes through the SAL `MemoryStore::bind_agent_pubkey`, which both
/// adapters implement, so sqlite- and postgres-backed daemons get the
/// same callable surface. The pubkey is validated as a real 32-byte
/// Ed25519 curve point BEFORE any store call
/// ([`validate::validate_agent_pubkey_b64`]).
/// #1539 — canonical action/endpoint label for the pubkey-bind
/// surface: the `require_admin` endpoint tag, the #911 audit action,
/// and the postgres adapter's error label all share this spelling.
pub const BIND_AGENT_PUBKEY_ACTION: &str = "bind_agent_pubkey";

fn record_pubkey_bind_decision(
    caller: &str,
    decision: &str,
    agent_id: &str,
    pubkey_b64: &str,
    reason: &'static str,
) {
    crate::governance::audit::record_decision(
        caller,
        decision,
        BIND_AGENT_PUBKEY_ACTION,
        "#3464",
        crate::governance::audit::ForensicPayload::new()
            .ident("agent_id", agent_id)
            .ident("pubkey_b64", pubkey_b64)
            .label("reason", reason),
    );
}

fn bind_refused_response() -> axum::response::Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": crate::errors::msg::BIND_PROOF_REFUSED})),
    )
        .into_response()
}

/// #10109 (r1 item 5) / #10227 — operator log + forensic audit + opaque #3464
/// wire refusal when an HTTP bind is refused by storage authorization. Matches
/// the typed [`crate::identity::pubkey_bind::StorageAuthRefusal`] exhaustively
/// (zero wildcard string match) and emits an `ERROR`-level log + distinct
/// `unclassified_refusal` audit slug when a backend refusal carries no
/// recognized cause. Logs `agent_id` and `cause` only (never key bytes, nonce,
/// or proof), while keeping the HTTP 403 wire response identically opaque
/// (`BIND_PROOF_REFUSED`).
fn refuse_existing_identity_rebind(
    caller: &str,
    agent_id: &str,
    pubkey: &str,
    cause: Option<crate::identity::pubkey_bind::StorageAuthRefusal>,
) -> axum::response::Response {
    use crate::identity::pubkey_bind::StorageAuthRefusal;

    let (audit_reason, log_msg): (&'static str, &'static str) = match cause {
        Some(StorageAuthRefusal::ExistingIdentityRequiresLineage) => (
            StorageAuthRefusal::AUDIT_EXISTING_IDENTITY_REQUIRES_LINEAGE,
            StorageAuthRefusal::LOG_EXISTING_IDENTITY_REQUIRES_LINEAGE,
        ),
        Some(StorageAuthRefusal::ClosedIdentityRequiresRecovery) => (
            StorageAuthRefusal::AUDIT_CLOSED_IDENTITY_REQUIRES_RECOVERY,
            StorageAuthRefusal::LOG_CLOSED_IDENTITY_REQUIRES_RECOVERY,
        ),
        Some(StorageAuthRefusal::NonCanonicalStoredKey) => (
            StorageAuthRefusal::AUDIT_NON_CANONICAL_STORED_KEY,
            StorageAuthRefusal::LOG_NON_CANONICAL_STORED_KEY,
        ),
        Some(StorageAuthRefusal::BindingNotAuthorized) => (
            StorageAuthRefusal::AUDIT_BINDING_NOT_AUTHORIZED,
            StorageAuthRefusal::LOG_BINDING_NOT_AUTHORIZED,
        ),
        None => (
            StorageAuthRefusal::AUDIT_UNCLASSIFIED_REFUSAL,
            StorageAuthRefusal::LOG_UNCLASSIFIED_REFUSAL,
        ),
    };
    if cause.is_some() {
        tracing::warn!(
            target: "identity.bind.requires_succession",
            agent_id = %agent_id,
            cause = audit_reason,
            "{log_msg}",
        );
    } else {
        tracing::error!(
            target: "identity.bind.requires_succession",
            agent_id = %agent_id,
            cause = audit_reason,
            "{log_msg}",
        );
    }
    record_pubkey_bind_decision(caller, "refuse", agent_id, pubkey, audit_reason);
    bind_refused_response()
}

/// #8494 — the bind routes' refusal vocabulary for the shared
/// [`crate::handlers::admin_role::require_key_bound_admin`] gate.
const BIND_PRINCIPAL_GATE: crate::handlers::admin_role::PrincipalGate =
    crate::handlers::admin_role::PrincipalGate {
        action: BIND_AGENT_PUBKEY_ACTION,
        issue_label: "#8494",
        required_msg: "public-key bind requires a key-authenticated admin (enrolled per-agent api key)",
    };

/// #8494 / #8536 — admit a bootstrap pubkey bind only for a verified principal.
///
/// Order: the canonical [`require_admin`] gate (allowlist + request authn),
/// then the path id is validated (400, nothing audited: #8536), then the
/// shared key-bound principal gate, which writes the deny row for a claimed
/// admin. Nothing is bound on a refusal.
async fn require_bind_principal(
    app: &AppState,
    headers: &IdentityHeaders,
    agent_id: &str,
) -> Result<String, axum::response::Response> {
    let caller = require_admin(app, headers, BIND_AGENT_PUBKEY_ACTION)?;
    if let Err(e) = validate::validate_agent_id(agent_id) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response());
    }
    crate::handlers::admin_role::require_key_bound_admin(
        app,
        headers,
        &caller,
        agent_id,
        &BIND_PRINCIPAL_GATE,
    )
    .await?;
    Ok(caller)
}

pub async fn bind_agent_pubkey(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    axum::extract::Path(agent_id): axum::extract::Path<String>,
    Json(body): Json<crate::models::BindAgentPubkeyBody>,
) -> impl IntoResponse {
    let caller = match require_bind_principal(&app, &headers, &agent_id).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(e) = validate::validate_agent_pubkey_b64(&body.pubkey_b64) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let pubkey = match crate::identity::keypair::canonical_public_base64(&body.pubkey_b64) {
        Ok(pubkey) => pubkey,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": e.to_string()})),
            )
                .into_response();
        }
    };
    // v1.0.0 #3464 (security-high) — PROOF OF POSSESSION. Consume the
    // single-use challenge this bind answers, then verify that the CANDIDATE
    // key signed it. Admin authority says the caller may enroll a key; it has
    // never said WHICH key, and pre-#3464 that gap let anyone holding the admin
    // role bind a key they controlled to another agent's id and mint
    // `agent_attested` writes as that agent.
    //
    // Consume-then-verify is deliberate: a wrong answer burns the nonce rather
    // than granting unlimited attempts against it. The refusal is a single
    // opaque 403 on every failure mode (unknown/expired/consumed nonce, wrong
    // agent, wrong key, bad signature) — the `SubkeyCertError` precedent: the
    // wire must not report WHICH check failed.
    // v1.0.0 #3464 — consume the DURABLE challenge. A backend fault here is NOT
    // "no such challenge": flattening it would turn a transient error into a
    // silent enrolment refusal, so it surfaces as a store error instead.
    let consumed = match consume_bind_challenge(&app, &agent_id, &body.nonce).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Some(challenge) = consumed else {
        // The wire stays opaque across every failure mode, but the OPERATOR
        // gets the distinction in the log (the #2966 observable-black-hole
        // discipline). No nonce is logged.
        tracing::warn!(
            target: "identity.bind.challenge_miss",
            agent_id = %agent_id,
            "pubkey bind refused: no live challenge for this agent — the nonce is \
             unknown, already consumed, expired, or was issued for a different \
             agent (#3464)."
        );
        record_pubkey_bind_decision(
            &caller,
            "refuse",
            &agent_id,
            &pubkey,
            "challenge_missing_or_stale",
        );
        return bind_refused_response();
    };
    let Ok(proof) = crate::identity::pubkey_bind::PossessionProof::verify_challenge_response(
        challenge,
        &agent_id,
        &pubkey,
        &body.proof_b64,
    ) else {
        // The challenge existed and was consumed, but the answer did not verify
        // under the CANDIDATE key. That is the #3464 attack shape, so it is
        // worth an audit-grade WARN even though the wire response is the same
        // opaque refusal.
        tracing::warn!(
            target: "identity.bind.proof_invalid",
            agent_id = %agent_id,
            "pubkey bind refused: the presented proof did not verify under the \
             candidate key (#3464)"
        );
        record_pubkey_bind_decision(
            &caller,
            "refuse",
            &agent_id,
            &pubkey,
            "candidate_proof_invalid",
        );
        return bind_refused_response();
    };
    #[cfg(feature = "sal")]
    {
        let ctx =
            crate::store::CallerContext::for_admin(crate::identity::sentinels::DAEMON_PRINCIPAL);
        match app
            .store
            .bind_agent_pubkey(&ctx, &agent_id, &pubkey, proof)
            .await
        {
            Ok(()) => {
                record_pubkey_bind_decision(
                    &caller,
                    "allow",
                    &agent_id,
                    &pubkey,
                    "bootstrap_or_idempotent_reassertion",
                );
                (
                    StatusCode::OK,
                    Json(json!({
                        "bound": true,
                        "agent_id": agent_id,
                    })),
                )
                    .into_response()
            }
            Err(crate::store::StoreError::PermissionDenied { action, reason, .. })
                if action == BIND_AGENT_PUBKEY_ACTION =>
            {
                refuse_existing_identity_rebind(
                    &caller,
                    &agent_id,
                    &pubkey,
                    crate::identity::pubkey_bind::StorageAuthRefusal::from_audit_reason(&reason),
                )
            }
            Err(e) => {
                record_pubkey_bind_decision(&caller, "warn", &agent_id, &pubkey, "backend_error");
                store_err_to_response(e)
            }
        }
    }
    #[cfg(not(feature = "sal"))]
    {
        let lock = app.db.lock().await;
        match db::bind_agent_pubkey(&lock.0, &agent_id, &pubkey, proof) {
            Ok(()) => {
                record_pubkey_bind_decision(
                    &caller,
                    "allow",
                    &agent_id,
                    &pubkey,
                    "bootstrap_or_idempotent_reassertion",
                );
                (
                    StatusCode::OK,
                    Json(json!({
                        "bound": true,
                        "agent_id": agent_id,
                    })),
                )
                    .into_response()
            }
            Err(e)
                if e.downcast_ref::<crate::identity::pubkey_bind::BindProofError>()
                    .is_some() =>
            {
                let cause = e
                    .downcast_ref::<crate::identity::pubkey_bind::StorageAuthRefusal>()
                    .copied();
                refuse_existing_identity_rebind(&caller, &agent_id, &pubkey, cause)
            }
            Err(e) => {
                record_pubkey_bind_decision(&caller, "warn", &agent_id, &pubkey, "backend_error");
                crate::handlers::errors::handler_error_500(&e)
            }
        }
    }
}

/// v1.0.0 #3464 — issue a bind challenge through whichever backend this daemon
/// serves, so the row lands in the SAME store the bind will consume it from.
///
/// The challenge is durable precisely because the postgres tier supports
/// several daemons on one shared store: an in-process cache would make
/// issue-on-replica-A / bind-on-replica-B fail closed with no in-product
/// remedy, and would void every outstanding enrolment on a rolling deploy.
async fn issue_bind_challenge(
    app: &AppState,
    agent_id: &str,
    pubkey_b64: &str,
) -> Result<crate::identity::pubkey_bind::BindChallenge, axum::response::Response> {
    let issuer = crate::identity::sentinels::DAEMON_PRINCIPAL;
    #[cfg(feature = "sal")]
    {
        let ctx = crate::store::CallerContext::for_admin(issuer);
        app.store
            .issue_pubkey_bind_challenge(&ctx, agent_id, pubkey_b64, issuer)
            .await
            .map_err(store_err_to_response)
    }
    #[cfg(not(feature = "sal"))]
    {
        let lock = app.db.lock().await;
        db::issue_pubkey_bind_challenge(&lock.0, agent_id, pubkey_b64, issuer)
            .map_err(|e| crate::handlers::errors::handler_error_500(&e))
    }
}

/// v1.0.0 #3464 — atomically consume a bind challenge through this daemon's
/// backend.
///
/// `Ok(None)` is the refusable case (unknown / already consumed / expired /
/// issued for a different agent), and the caller must treat all four alike.
/// An `Err` is a genuine backend fault and must NOT be collapsed into it — a
/// transient error is not a failed proof.
async fn consume_bind_challenge(
    app: &AppState,
    agent_id: &str,
    nonce_b64: &str,
) -> Result<Option<crate::identity::pubkey_bind::ConsumedBindChallenge>, axum::response::Response> {
    #[cfg(feature = "sal")]
    {
        let ctx =
            crate::store::CallerContext::for_admin(crate::identity::sentinels::DAEMON_PRINCIPAL);
        app.store
            .consume_pubkey_bind_challenge(&ctx, agent_id, nonce_b64)
            .await
            .map_err(store_err_to_response)
    }
    #[cfg(not(feature = "sal"))]
    {
        let lock = app.db.lock().await;
        db::consume_pubkey_bind_challenge(&lock.0, agent_id, nonce_b64)
            .map_err(|e| crate::handlers::errors::handler_error_500(&e))
    }
}

/// v1.0.0 #3464 (security-high) — issue a single-use bind challenge.
///
/// `POST /api/v1/agents/{id}/pubkey/challenge`. Admin-gated exactly like the
/// bind it precedes: the challenge names the agent and the candidate key, both
/// of which ride inside the transcript the key must sign, so a challenge minted
/// for one `(agent, key)` pair can never admit the bind of another.
///
/// The response carries the `nonce`, its `expires_at`, and the exact
/// base64-encoded `transcript` bytes — so an offline signer never has to
/// re-derive the encoding, and a mismatch between what the client signs and
/// what the server verifies is impossible.
// The awaited store call durably records the nonce so issue-on-replica-A and
// consume-on-replica-B work on the shared PostgreSQL tier.
pub async fn bind_agent_pubkey_challenge(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    axum::extract::Path(agent_id): axum::extract::Path<String>,
    Json(body): Json<crate::models::BindAgentPubkeyChallengeBody>,
) -> impl IntoResponse {
    if let Err(resp) = require_bind_principal(&app, &headers, &agent_id).await {
        return resp;
    }
    if let Err(e) = validate::validate_agent_pubkey_b64(&body.pubkey_b64) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let pubkey = match crate::identity::keypair::canonical_public_base64(&body.pubkey_b64) {
        Ok(pubkey) => pubkey,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": e.to_string()})),
            )
                .into_response();
        }
    };
    let challenge = match issue_bind_challenge(&app, &agent_id, &pubkey).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let transcript = crate::identity::pubkey_bind::bind_challenge_transcript(
        &agent_id,
        &challenge.pubkey_b64,
        &challenge.nonce_b64,
        &challenge.expires_at,
    );
    use base64::Engine as _;
    (
        StatusCode::OK,
        Json(json!({
            "agent_id": agent_id,
            "pubkey_b64": challenge.pubkey_b64,
            "nonce": challenge.nonce_b64,
            (field_names::EXPIRES_AT): challenge.expires_at,
            "transcript_b64": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&transcript),
        })),
    )
        .into_response()
}

pub async fn list_agents(
    State(app): State<AppState>,
    headers: IdentityHeaders,
) -> impl IntoResponse {
    // #946 SECURITY-medium (Track A QC sweep, 2026-05-20) — admin-
    // only gate. Pre-fix any caller could enumerate the full NHI
    // population + agent capabilities + registration timestamps.
    // The handler uses `CallerContext::for_admin` below to bypass
    // the SAL visibility filter; that's correct for operators but
    // was unauthenticated. Mirror the #957 admin pattern.
    if let Err(resp) = crate::handlers::admin_role::require_admin(
        &app,
        &headers,
        crate::mcp::error_text::site::LIST_AGENTS,
    ) {
        return resp;
    }
    // v0.7.0 ARCH-2 followup (FX-C2-batch3) — postgres-backed daemons
    // route through `MemoryStore::list_agents`, which parses the
    // `_agents`-namespace metadata blob into the canonical
    // `AgentRegistration` shape exactly like SQLite's `db::list_agents`.
    // Replaces the previous `list()` + client-side metadata-walk
    // fold, which was a Drift cleanup target (audit doc, FX-C2 sub-
    // batch dispatch plan §FX-C2-b).
    #[cfg(feature = "sal-postgres")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return match app.store.list_agents().await {
            Ok(agents) => (
                StatusCode::OK,
                Json(json!({"count": agents.len(), "agents": agents})),
            )
                .into_response(),
            Err(e) => store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    match db::list_agents(&lock.0) {
        Ok(agents) => (
            StatusCode::OK,
            Json(json!({"count": agents.len(), "agents": agents})),
        )
            .into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// JSON body for `POST /api/v1/quota/status`.
///
/// `agent_id` is required when the caller wants a single-agent
/// snapshot; omitting it returns the full table (operator surface).
///
/// `namespace` (v0.7.0 #1156 — per-namespace K8 dimension):
/// - Supplied with `agent_id`: returns the single
///   `(agent_id, namespace)` row.
/// - Supplied without `agent_id`: returns every agent's row in that
///   namespace (operator-scoped, admin-gated).
/// - Omitted with `agent_id` supplied: returns the **aggregate**
///   view, summing counters across every namespace the agent has
///   written into (preserves pre-#1156 single-row response shape).
/// - Omitted with `agent_id` also omitted: full-substrate listing.
#[derive(Debug, Deserialize)]
pub struct QuotaStatusBody {
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
}

/// `POST /api/v1/quota/status` — read the agent's quota row, or the
/// full table when `agent_id` is omitted. Returns the canonical
/// `QuotaStatus` JSON projection.
///
/// Dispatches via `app.store.quota_status(agent_id)` so postgres-backed
/// daemons read from the postgres `agent_quotas` table rather than the
/// scratch sqlite connection.
pub async fn quota_status_handler(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<QuotaStatusBody>,
) -> impl IntoResponse {
    // #2138 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the per-agent quota read. The pre-#2138 `agent_id == caller` check below
    // compared TWO self-asserted values (`body.agent_id` vs the `X-Agent-Id`
    // header), so a shared-transport-key caller forging `X-Agent-Id: <victim>`
    // AND `body.agent_id: <victim>` satisfied the equality and read the
    // victim's quota row. Binding the caller to a server-held per-agent key
    // refuses the forged `Claimed` named principal under `enforce`; the
    // key-attested owner still reads their own row. Inert for zero-config
    // deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "quota_status",
    ) {
        return resp;
    }
    // #909 (security-medium, 2026-05-19) — sibling of #874/#901/#905/#907.
    // The pre-#909 path accepted `body.agent_id` with no authn binding —
    // any caller could probe `POST /api/v1/quota/status {agent_id:"alice"}`
    // and read alice's quota row (cross-tenant disclosure: count of
    // memories stored, last-reset timestamp, namespace usage stats).
    // Authenticate via `X-Agent-Id` header; when `body.agent_id` is
    // supplied it must MATCH the authenticated caller else 403. The
    // operator-facing list path (body.agent_id absent) is preserved.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    if let Some(agent_id) = body.agent_id.as_deref() {
        if let Err(e) = validate::validate_agent_id(agent_id) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": crate::errors::msg::invalid("agent_id", e)})),
            )
                .into_response();
        }
        if agent_id != caller {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": crate::errors::msg::AGENT_ID_BODY_MISMATCH})),
            )
                .into_response();
        }

        // Postgres-backed daemons MUST take the SAL trait dispatch — the
        // scratch sqlite connection at `app.db` has no `agent_quotas`
        // rows.
        #[cfg(feature = "sal")]
        if matches!(app.storage_backend, StorageBackend::Postgres) {
            return match app.store.quota_status(agent_id).await {
                Ok(status) => Json(json!(status)).into_response(),
                Err(e) => store_err_to_response(e),
            };
        }

        // v0.7.0 #1156 — per-namespace K8 dimension. When the caller
        // supplies an explicit `namespace`, return the single
        // `(agent_id, namespace)` row; otherwise roll up the aggregate
        // view across every namespace the agent has written into so
        // the pre-#1156 single-row response shape is preserved.
        let lock = app.db.lock().await;
        let result = match body.namespace.as_deref() {
            Some(ns) => crate::quotas::get_status(&lock.0, agent_id, ns),
            None => crate::quotas::get_aggregate_status(&lock.0, agent_id),
        };
        return match result {
            Ok(status) => Json(json!(status)).into_response(),
            Err(e) => {
                tracing::error!("quota_status handler error: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                )
                    .into_response()
            }
        };
    }

    // No agent_id supplied — operator-facing list path.
    //
    // #960 SECURITY-medium (Track A QC sweep, 2026-05-20) — admin-
    // only gate on the list path. Pre-fix any HTTP caller posting
    // `{}` could enumerate the full per-agent quota table. Sibling
    // of #909 (per-agent path) — same disclosure shape.
    if let Err(resp) =
        crate::handlers::admin_role::require_admin(&app, &headers, "quota_status_list")
    {
        return resp;
    }
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return match app.store.quota_status_list().await {
            Ok(rows) => Json(json!({"quotas": rows, "count": rows.len()})).into_response(),
            Err(e) => store_err_to_response(e),
        };
    }

    // v0.7.0 #1156 — optional `?namespace=` filter on the operator
    // listing path. When supplied, restricts the response to rows
    // in that namespace; otherwise returns the full table.
    let lock = app.db.lock().await;
    match crate::quotas::list_status(&lock.0, body.namespace.as_deref()) {
        Ok(rows) => {
            let count = rows.len();
            Json(json!({"quotas": rows, "count": count})).into_response()
        }
        Err(e) => {
            tracing::error!("quota_status list handler error: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
            )
                .into_response()
        }
    }
}

pub async fn get_stats(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Query(q): Query<crate::handlers::inventory::StatsQuery>,
) -> impl IntoResponse {
    // #946 SECURITY-medium (Track A QC sweep, 2026-05-20) — admin-only
    // gate. Pre-fix any caller could enumerate full per-tier counts +
    // per-namespace stats + WAL counters; admin-class endpoint.
    if let Err(resp) = crate::handlers::admin_role::require_admin(&app, &headers, "get_stats") {
        return resp;
    }
    let summary = match crate::handlers::inventory::parse_summary_flag(q.summary.as_deref()) {
        Ok(v) => v,
        Err(e) => return crate::handlers::inventory::invalid_summary_response(e),
    };
    let ns_limit = q.resolved_by_namespace_limit();

    // v0.7.0 ARCH-2 followup (FX-C2-batch3) — postgres-backed daemons
    // now route stats through `MemoryStore::stats`, which projects the
    // full `Stats` shape via SQL aggregates (total + per-tier + per-
    // namespace + expiring_soon + links_count + table-size). This
    // replaces the previous client-side fold over a 1M-limit
    // `list()` scan which was a Drift cleanup target and would not
    // scale to large deployments.
    // #3343: cap `by_namespace` to top-N + `others`; `summary=1` omits
    // the map entirely. Memory totals are unchanged.
    #[cfg(feature = "sal-postgres")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return match app.store.stats().await {
            Ok(mut s) => {
                let original_ns = std::mem::take(&mut s.by_namespace);
                let (by_ns, others, ns_total) =
                    crate::handlers::inventory::cap_namespace_counts(original_ns, ns_limit);
                let mut envelope = super::parity::postgres_stats_envelope(&s);
                crate::handlers::inventory::overlay_stats_inventory(
                    &mut envelope,
                    by_ns,
                    others,
                    ns_total,
                    summary,
                );
                Json(envelope).into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    // CONCURRENCY-03/20: drop the sqlite lock before capping/serializing.
    let s = {
        let lock = app.db.lock().await;
        match db::stats(&lock.0, &lock.1) {
            Ok(s) => s,
            Err(e) => return crate::handlers::errors::handler_error_500(&e),
        }
    };
    let mut s = s;
    let original_ns = std::mem::take(&mut s.by_namespace);
    let (by_ns, others, ns_total) =
        crate::handlers::inventory::cap_namespace_counts(original_ns, ns_limit);
    let mut envelope = json!(s);
    crate::handlers::inventory::overlay_stats_inventory(
        &mut envelope,
        by_ns,
        others,
        ns_total,
        summary,
    );
    Json(envelope).into_response()
}

pub async fn run_gc(State(app): State<AppState>, headers: IdentityHeaders) -> impl IntoResponse {
    // #1027 (security-critical, 2026-05-21) — admin-role gate. GC
    // permanently sweeps expired rows; pre-#1027 the handler logged
    // the caller to the forensic chain but accepted ANY API-key
    // holder (no admin allowlist membership required). An attacker
    // with the shared API key could force-purge mid-tier-expired
    // rows across tenants in advance of any restore window. The
    // require_admin gate now matches the shape of export_memories
    // (#957) / forget_memories (#956): non-admin callers get a 403
    // FORBIDDEN before any state change.
    let caller = match require_admin(&app, &headers, "run_gc") {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    // #913 (security-medium / SOC2, 2026-05-19) — admin/destructive
    // state-change audit. GC permanently sweeps expired rows; the
    // forensic-chain entry MUST land before the storage write so the
    // audit trail captures the operator who triggered the sweep even
    // when the downstream collector errors.
    crate::governance::audit::record_decision(
        &caller,
        "allow",
        "run_gc",
        "",
        crate::governance::audit::ForensicPayload::new(),
    );

    // v0.7.0 Wave-3 Continuation 3 (Phase 17) — postgres-backed daemons
    // route through the SAL trait. Returns the same `{expired_deleted}`
    // envelope so wire shape is backend-blind.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        // v0.9.0 P0-1 (#1869) — fold-before-gc: this admin endpoint is
        // one of the two postgres eviction paths (the other is
        // spawn_postgres_maintenance_loop_if_enabled, FBL-22; #2362);
        // BOTH must fold first, so the recall-access fold MUST run
        // first here too or an unfolded TTL extension could be evicted
        // out from under a hot memory. Best-effort: a fold failure is
        // WARNed, never blocks the sweep.
        if let Err(e) = app.store.fold_recall_accesses().await {
            tracing::warn!("run_gc (postgres): recall-access fold failed (pre-gc): {e}");
        }
        let archive_flag = {
            let lock = app.db.lock().await;
            lock.3
        };
        return match app.store.run_gc(archive_flag).await {
            Ok(n) => {
                Json(json!({(field_names::EXPIRED_DELETED): n, (field_names::STORAGE_BACKEND): "postgres"}))
                    .into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    // v0.9.0 P0-1 (#1869) — fold-before-gc (sqlite branch): apply
    // pending recall-access TTL extensions before evaluating eviction.
    if let Err(e) =
        db::fold_recall_accesses(&lock.0, lock.2.short_extend_secs, lock.2.mid_extend_secs)
    {
        tracing::warn!("run_gc (sqlite): recall-access fold failed (pre-gc): {e}");
    }
    match db::gc(&lock.0, lock.3) {
        Ok(n) => Json(json!({(field_names::EXPIRED_DELETED): n})).into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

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

pub async fn import_memories(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<ImportBody>,
) -> impl IntoResponse {
    if body.memories.len() > MAX_BULK_SIZE {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("import limited to {} memories", MAX_BULK_SIZE)})),
        )
            .into_response();
    }
    // #8741 round 1 (sec-F1) — the links list is bounded exactly as the
    // memories list is: every created link is one fan-out effect.
    if body.links.as_ref().is_some_and(|l| l.len() > MAX_BULK_SIZE) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("import limited to {} links", MAX_BULK_SIZE)})),
        )
            .into_response();
    }

    // #956 (security-medium, 2026-05-20) — admin-role gate + provenance
    // restamp on `/api/v1/import`. Pre-#956 the handler resolved the
    // caller from `X-Agent-Id` but then took `mem.metadata.agent_id`
    // verbatim from the request body. Any authenticated caller could
    // submit `{"memories":[{"metadata":{"agent_id":"alice", ...}}]}`
    // and stamp alice's name on the imported row — same forge primitive
    // #874/#901/#905/#907/#909 closed across other surfaces. Mirrors
    // #957 (export) and the CLI `--trust-source`-off branch at
    // `src/cli/io.rs:97-118`.
    //
    // 1. Gate via `handlers::admin_role::require_admin` — sanitised
    //    `403 {"error":"admin role required"}` on non-admin callers,
    //    audited via `governance::audit::record_decision` whether
    //    admitted or rejected. Empty allowlist (v0.7.0 default) closes
    //    the endpoint to every caller (safe-by-default).
    //
    // 2. For each admitted row, restamp `metadata.agent_id` to the
    //    admin caller and preserve the body's original claim under
    //    `metadata.imported_from_agent_id` (only when the original
    //    differs from the caller — no provenance noise on identical
    //    writes). Mirrors the CLI restamp contract exactly.
    let caller = match crate::handlers::admin_role::require_admin(&app, &headers, "import_memories")
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    // #913 (security-medium / SOC2, 2026-05-19) — admin/bulk-write audit.
    // Import landings can move thousands of memories in one call; emit a
    // single forensic-chain entry BEFORE the storage writes so the audit
    // trail captures the batch size + caller identity even on partial
    // success.
    crate::governance::audit::record_decision(
        &caller,
        "allow",
        "import_memories",
        "",
        crate::governance::audit::ForensicPayload::new()
            .number("memory_count", body.memories.len())
            .number("link_count", body.links.as_ref().map_or(0, Vec::len)),
    );

    // v0.9.0 G10.1 (#1827) — edge-parse the optional
    // `X-AI-Memory-Capability` header ONCE into the caller context; inert
    // unless `[capabilities].enabled`. The same token gates every row in the
    // batch.
    //
    // #3456 — hoisted out of the postgres branch so BOTH backends parse the
    // capability the same way and feed the SAME token to the governance
    // decision. Pre-#3456 only the postgres branch parsed it, because only the
    // postgres branch had a governance decision to feed.
    let capability = match crate::handlers::capability_from_headers(&headers, &caller) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // #10031 / #10034 (vote A-3) — every `memory_atom_columns[]` entry must
    // name a row of this body's `memories[]`, once, BEFORE any write; a miss
    // refuses the whole request with zero rows written.
    let atom_entries = body.memory_atom_columns;
    let atom_bundle_ids: std::collections::HashSet<String> = if atom_entries.is_empty() {
        std::collections::HashSet::new()
    } else {
        body.memories.iter().map(|m| m.id.clone()).collect()
    };
    if !atom_entries.is_empty() {
        let view: std::collections::HashSet<&str> =
            atom_bundle_ids.iter().map(String::as_str).collect();
        if let Err(refused) = crate::portability::atom_columns::check_bundle(&atom_entries, &view) {
            return atom_columns_refused(refused.reason);
        }
    }
    // #956 provenance restamp closure. Applied per-row on both
    // backends BEFORE validate / governance / store so all downstream
    // consumers (governance enforce, store.store / db::insert) see
    // the admin caller as the row's principal.
    //
    // #3421 — returns the row's ORIGINAL `metadata.agent_id` claim (pre-restamp)
    // so the attestation reconcile below can apply the re-attribution rule: a
    // row this import RE-OWNED can never verify the original author's
    // `write_signature` against the new attribution, because the signed
    // `SignableWrite` envelope commits to `agent_id`.
    let restamp_agent_id = |mem: &mut Memory| -> Option<String> {
        if !mem.metadata.is_object() {
            mem.metadata = json!({});
        }
        let mut original: Option<String> = None;
        if let Some(obj) = mem.metadata.as_object_mut() {
            original = obj
                .get("agent_id")
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string);
            obj.insert(
                "agent_id".to_string(),
                serde_json::Value::String(caller.clone()),
            );
            if let Some(orig) = original.as_ref()
                && orig != &caller
            {
                obj.insert(
                    field_names::IMPORTED_FROM_AGENT_ID.to_string(),
                    serde_json::Value::String(orig.clone()),
                );
            }
            // #8443 (arXiv 2610.38209) - never keep a claimed content_principal.
            crate::role_grounding::restamp_untrusted_import(obj, original.as_deref(), &caller);
        }
        original
    };
    // #3421 (security-high) — NEVER trust wire attestation on the import
    // surface. Pre-fix this handler re-owned every row to the importing admin
    // (`restamp_agent_id`) but carried the body's `metadata.attest_level` and
    // `metadata.write_signature` through VERBATIM, so an unauthenticated body
    // minted a durable `agent_attested` row whose retained signature was
    // computed over a DIFFERENT agent_id / namespace / title — an attestation
    // no principal ever signed, which every downstream trust surface
    // (`row_is_agent_attested`, federation relay, the attestation census) then
    // believed. The CLI L1 route (`cli::io`, #2264) and the portability v2
    // route (`portability::import`) both already re-derive the attestation
    // from what the DESTINATION can verify; HTTP was the one surface that did
    // neither, so an attacker simply picked it.
    //
    // Resolve destination key HISTORY per row, after stripping any transported
    // binding and immediately before verification. The v97 storage trigger
    // prevents an earlier `_agents` row in this batch (row by row on postgres;
    // one transaction of per-row savepoints on sqlite, #10029) from
    // self-authorizing a later row. A lookup failure is fatal (500), never
    // silently "unenrolled".
    // v0.7.0 Wave-3 Continuation 3 (Phase 18) — postgres-backed daemons
    // route through the SAL trait. We re-use `app.store.store(...)` per
    // memory (the upsert path that preserves agent_id immutability) and
    // `app.store.link(...)` for each link; partial-success surfaces the
    // same `{imported, errors}` envelope as the sqlite path.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        // QC P1 fix (2026-05-20): import_memories now stamps the
        // imported rows under the authenticated `caller` (resolved
        // from X-Agent-Id, line 564) instead of a synthetic
        // "http-import" principal. The SAL store path still applies
        // its `metadata.agent_id` preservation contract — body-
        // supplied agent_id wins when valid (e.g., legitimate
        // re-import of memories already authored by another agent),
        // but the ctx is the auth principal so visibility filters
        // applied INSIDE store_inner (e.g., upsert dedup lookup)
        // see the actual caller.
        // #8443: the principal on each row was re-derived by
        // `restamp_untrusted_import` above; the SAL strip must keep it.
        let ctx = crate::store::CallerContext::for_agent(caller.clone())
            .with_capability(capability.clone())
            .with_server_stamped_principal();
        // #10034 ruling points 1-2 — this backend writes each row in its own
        // transaction, so the sidecar cannot share one with the rows. Every
        // check that can be made before a write is made here: an
        // `atomised_into` the destination `INTEGER` cannot hold refuses the
        // whole request with zero rows written.
        //
        // #10411 F1 (3-agent vote (71472661) B) — an `atom_of` parent that is
        // absent, quarantined or tombstoned at the destination no longer
        // refuses: `apply_atom_columns` decides it inside its own transaction
        // (the F3b lifecycle-visible rule), writes `atom_of` NULL and counts
        // the atom in the receipt's `atom_parents_absent`.
        let atom_ctx =
            crate::store::CallerContext::for_admin(crate::identity::sentinels::DAEMON_PRINCIPAL);
        for e in &atom_entries {
            if let Some(v) = e.atomised_into
                && i32::try_from(v).is_err()
            {
                return atom_columns_refused(
                    crate::portability::atom_columns::reason_atomised_into_range(&e.id, v),
                );
            }
        }
        let mut imported = 0usize;
        let mut stored_ids: Vec<String> = Vec::new();
        // #10411 F2/F3a — rows already present under their own id, and the
        // bundle ids a merge landed on another row.
        let atom_entry_ids: std::collections::HashSet<String> =
            atom_entries.iter().map(|e| e.id.clone()).collect();
        let mut atom_present: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut atom_merged: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let mut linked: Vec<MemoryLink> = Vec::new();
        let mut pubkey_bindings_stripped = 0usize;
        let mut errors: Vec<String> = Vec::new();
        let mut pending: Vec<serde_json::Value> = Vec::new();
        for mut mem in body.memories {
            // #956 — restamp before validate / governance / store.
            let original_claim = restamp_agent_id(&mut mem);
            if crate::storage::strip_unproven_agent_pubkey_binding(&mut mem) {
                pubkey_bindings_stripped += 1;
                errors.push(format!(
                    "{}: warning — imported agent_pubkey binding stripped; admin role is not target-agent key possession",
                    mem.id
                ));
                tracing::warn!(
                    memory_id = %mem.id,
                    "import_memories(postgres): _agents public-key binding stripped (#3464)"
                );
            }
            let resolved_pubkeys = if let Some(author) =
                crate::identity::attest::presented_attestation_author_needing_bound_key(
                    &mem,
                    original_claim.as_deref(),
                ) {
                match app
                    .store
                    .agent_pubkey_for_attestation_at(author, &mem.created_at)
                    .await
                {
                    Ok(bound) => Some(bound),
                    Err(e) => {
                        tracing::error!(
                            memory_id = %mem.id,
                            "import_memories(postgres): signed row refused because destination key-history resolution failed: {e}"
                        );
                        errors.push(
                            "import refused: destination key history unavailable".to_string(),
                        );
                        continue;
                    }
                }
            } else {
                None
            };
            // #3421 — re-derive the attestation from what THIS node can
            // verify. A presented-but-forged signature skips the row (never
            // downgraded, the #1464 invariant); a re-owned or unverifiable
            // row lands `claimed` with the stale signature dropped.
            let attest = crate::identity::attest::reconcile_imported_attestation(
                &mut mem,
                original_claim.as_deref(),
                true,
                resolved_pubkeys.as_ref(),
            );
            if let Some(cause) = attest.skipped() {
                tracing::warn!(
                    memory_id = %mem.id,
                    "import_memories(postgres): row skipped — {cause} (#3421)"
                );
                errors.push(format!("import refused: {cause}"));
                continue;
            }
            if let Some(cause) = attest.downgraded() {
                tracing::warn!(
                    memory_id = %mem.id,
                    "import_memories(postgres): row asserted attest_level=agent_attested but \
                     landed claimed — {cause} (#3421)"
                );
            }
            if let Err(e) = validate::RequestValidator::validate_memory(&mem) {
                // Issue #851: never echo the raw `e` to the wire paired
                // with the user-supplied id (the combo reflects the
                // caller's request). Sanitize + log instead.
                tracing::warn!(
                    "import_memories(postgres): validate_memory failed for {}: {e}",
                    mem.id
                );
                errors.push(super::sanitize_bulk_row_error(&e.to_string()).to_string());
                continue;
            }

            // F-A2A1.5 (#705) — governance enforcement on the postgres
            // import path. Mirrors the F-A2A1.2 delete/promote gates and
            // the Wave-3 Continuation 3 create_memory gate: each imported
            // row is a Store action and must be gated by the destination
            // namespace's standard. Deny rows accumulate into `errors`
            // alongside other per-row failures; Pending rows accumulate
            // into `pending` with their pending_id so the caller can
            // drive consensus. Without this gate, postgres-backed
            // daemons silently bypassed namespace governance on the
            // bulk-import surface (same A2A bypass cluster fold-A2A1.2
            // closed on delete/promote/create paths).
            use crate::models::GovernanceDecision;
            // Post-#956 restamp, agent_id is always the admin caller.
            let agent_id = mem
                .metadata
                .get("agent_id")
                .and_then(|v| v.as_str())
                .unwrap_or(caller.as_str());
            let payload_for_pending = serde_json::to_value(&mem).unwrap_or_else(|_| json!({}));
            // #2356 (W1A6-03) — `pre_governance_decision` presence consult
            // BEFORE the per-row governance decision dispatches. A refusal
            // accumulates as a row error (mirroring the Deny arm) so the
            // import envelope stays shape-stable.
            if let Err(reason) = crate::mcp::consult_pre_governance_decision_gate(
                &mem.namespace,
                "store",
                agent_id,
                None,
            ) {
                errors.push(format!("{}: {reason}", mem.id));
                continue;
            }
            match app
                .store
                .enforce_governance_action(
                    crate::store::GovernedAction::Store,
                    &mem.namespace,
                    agent_id,
                    None,
                    None,
                    &payload_for_pending,
                    ctx.capability.as_ref(),
                )
                .await
            {
                Ok(GovernanceDecision::Allow) => {}
                Ok(GovernanceDecision::Deny(refusal)) => {
                    let mut msg =
                        String::with_capacity(mem.id.len() + 2 + 50 + refusal.reason.len());
                    msg.push_str(&mem.id);
                    msg.push_str(": ");
                    msg.push_str(&crate::governance::deny_message(
                        "import",
                        crate::governance::DenyGate::Governance,
                        &refusal.reason,
                    ));
                    errors.push(msg);
                    continue;
                }
                Ok(GovernanceDecision::Pending(pending_id)) => {
                    pending.push(json!({
                        "id": mem.id,
                        "namespace": mem.namespace,
                        (field_names::PENDING_ID): pending_id,
                    }));
                    continue;
                }
                Err(e) => {
                    errors.push(format!("{}: governance error: {e}", mem.id));
                    continue;
                }
            }

            // #10411 F3a — a row that carries a sidecar entry is probed before
            // the write and re-read after it, under the shared
            // `written_row_takes_entry` rule.
            // decision: probe through `get` over a raw id lookup, because the
            // trait has no existence method and the pre-check above reads the
            // same lane; a row `get` cannot see is one no reader can see, the
            // same read the sqlite branch uses.
            let before = if atom_entry_ids.contains(mem.id.as_str()) {
                match app.store.get(&atom_ctx, &mem.id).await {
                    Ok(existing) => {
                        let all_null = match app
                            .store
                            .read_atom_columns(&atom_ctx, std::slice::from_ref(&mem.id))
                            .await
                        {
                            Ok(cols) => cols.is_empty(),
                            Err(err) => return store_err_to_response(err),
                        };
                        Some((
                            !crate::storage::imported_row_diverges(&existing, &mem),
                            all_null,
                        ))
                    }
                    Err(crate::store::StoreError::NotFound { .. }) => None,
                    Err(err) => return store_err_to_response(err),
                }
            } else {
                None
            };
            match app.store.store(&ctx, &mem).await {
                Ok(stored_id) => {
                    imported += 1;
                    if stored_id != mem.id {
                        atom_merged.insert(mem.id.clone(), stored_id.clone());
                    } else if let Some((before_same, before_all_null)) = before {
                        // The upsert may have replaced a diverged row with
                        // the bundle's copy: decide on the row after it.
                        let after_same = match app.store.get(&atom_ctx, &mem.id).await {
                            Ok(after) => !crate::storage::imported_row_diverges(&after, &mem),
                            Err(crate::store::StoreError::NotFound { .. }) => false,
                            Err(err) => return store_err_to_response(err),
                        };
                        if !crate::portability::atom_columns::written_row_takes_entry(
                            before_same,
                            before_all_null,
                            after_same,
                        ) {
                            atom_present.insert(stored_id.clone());
                        }
                    }
                    stored_ids.push(stored_id);
                }
                Err(e) => {
                    // Issue #851: SAL `store.store` errors can carry raw
                    // sqlx/sqlite text — sanitize before echoing.
                    tracing::warn!(
                        "import_memories(postgres): store.store failed for {}: {e}",
                        mem.id
                    );
                    errors.push(super::sanitize_bulk_row_error(&e.to_string()).to_string());
                }
            }
        }
        // #869 audit (Category B — safe default): `body.links` is
        // `Option<Vec<MemoryLink>>`; an absent field means the bulk
        // import payload carried no links. Empty-vec default produces
        // a zero-iteration loop, which is the documented behaviour.
        // #10393 — the ONE attestation rule and the ONE PG link write: the
        // restored bytes land verbatim at the level this destination proves;
        // a forged link is skipped, and every link is counted (T-5, T-6).
        let (link_receipt, landed) = restore_links_via_store(
            app.store.as_ref(),
            &ctx,
            body.links.unwrap_or_default(),
            super::sanitize_bulk_row_error,
        )
        .await;
        linked.extend(landed.into_iter().map(federation_link));
        // #8741 (#9153) — deliver every imported row (read back as
        // committed) and every created link through the ONE bulk funnel.
        // #8741 round 1 (F7) — an unread row no longer stops the batch:
        // every readable effect is delivered, then the 202 names the unread.
        let mut effects = Vec::with_capacity(stored_ids.len() + linked.len());
        let mut unread: Vec<String> = Vec::new();
        for stored_id in &stored_ids {
            match app.store.get(&ctx, stored_id).await {
                Ok(mem) => effects.push(super::fed_fanout::OwnedEffect::Store(mem)),
                Err(e) => {
                    tracing::warn!("import_memories(postgres): read-back of {stored_id}: {e}");
                    unread.push(stored_id.clone());
                }
            }
        }
        // #9996 — each imported link carries both endpoint namespaces.
        for link in linked {
            let ns = super::fed_fanout::link_namespaces_store(
                &app,
                &ctx,
                &link.source_id,
                &link.target_id,
            )
            .await;
            effects.push(super::fed_fanout::OwnedEffect::Link(link, ns));
        }
        let mut receipt = json!({
            "imported": imported,
            "errors": errors,
            "pending": pending,
            (field_names::PUBKEY_BINDINGS_STRIPPED): pubkey_bindings_stripped,
            (field_names::STORAGE_BACKEND): "postgres",
        });
        link_receipt.insert_into(&mut receipt);
        // #10034 ruling points 2-3 — after the row loop the whole sidecar is
        // applied in ONE transaction or not at all. When a row it needs was
        // refused by the per-row rules, no entry is applied and the answer
        // is 409 naming the refused ids and the rows written.
        if !atom_entries.is_empty() {
            let written: std::collections::HashSet<&str> =
                stored_ids.iter().map(String::as_str).collect();
            let bundle: std::collections::HashSet<&str> =
                atom_bundle_ids.iter().map(String::as_str).collect();
            // #10411 F3a — an entry for a row that was already present is
            // skipped, the module rule both backends share.
            let to_apply: Vec<crate::portability::dto::AtomColumnsDto> = atom_entries
                .iter()
                .filter(|e| !atom_present.contains(&e.id))
                .cloned()
                .collect();
            let refused =
                crate::portability::atom_columns::unwritten_needed(&to_apply, &bundle, &written);
            let merged = crate::portability::atom_columns::check_merged(&to_apply, &atom_merged);
            let outcome = if let Err(m) = merged {
                Err(crate::portability::atom_columns::reason_apply_refused(
                    &m.reason, imported,
                ))
            } else if to_apply.is_empty() {
                // Same keys as the sqlite receipt for a sidecar with nothing
                // left to apply (backend parity): zero atoms lost.
                crate::portability::atom_columns::AtomParentsAbsent::default()
                    .insert_into(&mut receipt);
                Ok(())
            } else if refused.is_empty() {
                match app.store.apply_atom_columns(&atom_ctx, &to_apply).await {
                    // #10411 F1 (vote A-2) — the exact count and the capped,
                    // named list of atoms written with `atom_of` NULL.
                    Ok(applied) => {
                        applied.parents_absent.insert_into(&mut receipt);
                        Ok(())
                    }
                    Err(crate::store::StoreError::InvalidInput { detail }) => Err(
                        crate::portability::atom_columns::reason_apply_refused(&detail, imported),
                    ),
                    Err(err) => {
                        tracing::warn!(
                            "import_memories(postgres): apply_atom_columns failed: {err}"
                        );
                        Err(crate::portability::atom_columns::reason_apply_refused(
                            "the backend refused the write",
                            imported,
                        ))
                    }
                }
            } else {
                Err(crate::portability::atom_columns::reason_rows_refused(
                    &refused, imported,
                ))
            };
            if let Err(reason) = outcome {
                return import_atoms_not_applied(&app, effects, receipt, reason).await;
            }
        }
        return import_delivered(&app, effects, &unread, receipt).await;
    }

    let lock = app.db.lock().await;
    // #10029 / #10031 (vote A-3) — the sqlite import is one transaction: each
    // row under its own savepoint (a refused row leaves nothing behind and the
    // batch goes on), then the sidecar, then one commit. A sidecar refusal
    // rolls every row back.
    let import_txn = match crate::storage::connection::WriteTxn::begin(&lock.0) {
        Ok(t) => t,
        Err(e) => {
            tracing::error!("import_memories: import transaction did not open: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "import transaction did not open"})),
            )
                .into_response();
        }
    };
    let mut imported = 0usize;
    let mut stored_ids: Vec<String> = Vec::new();
    // #10411 F2/F3a — the rows this import wrote under their own id (not
    // already present), and the bundle ids a merge landed on another row.
    let mut atom_written: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut atom_merged: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut linked: Vec<MemoryLink> = Vec::new();
    let mut pubkey_bindings_stripped = 0usize;
    let mut errors = Vec::new();
    let mut pending: Vec<serde_json::Value> = Vec::new();
    for mut mem in body.memories {
        // #956 — restamp before validate / insert.
        let original_claim = restamp_agent_id(&mut mem);
        if crate::storage::strip_unproven_agent_pubkey_binding(&mut mem) {
            pubkey_bindings_stripped += 1;
            errors.push(format!(
                "{}: warning — imported agent_pubkey binding stripped; admin role is not target-agent key possession",
                mem.id
            ));
            tracing::warn!(
                memory_id = %mem.id,
                "import_memories(sqlite): _agents public-key binding stripped (#3464)"
            );
        }
        let resolved_pubkeys = if let Some(author) =
            crate::identity::attest::presented_attestation_author_needing_bound_key(
                &mem,
                original_claim.as_deref(),
            ) {
            match db::agent_pubkey_for_attestation_at(&lock.0, author, &mem.created_at) {
                Ok(bound) => Some(bound),
                Err(e) => {
                    tracing::error!(
                        memory_id = %mem.id,
                        "import_memories: signed row refused because destination key-history resolution failed: {e}"
                    );
                    errors.push("import refused: destination key history unavailable".to_string());
                    continue;
                }
            }
        } else {
            None
        };
        // #3421 — sqlite twin of the postgres reconcile above (one shared
        // funnel, `identity::attest::reconcile_imported_attestation`).
        let attest = crate::identity::attest::reconcile_imported_attestation(
            &mut mem,
            original_claim.as_deref(),
            true,
            resolved_pubkeys.as_ref(),
        );
        if let Some(cause) = attest.skipped() {
            tracing::warn!(
                memory_id = %mem.id,
                "import_memories: row skipped — {cause} (#3421)"
            );
            errors.push(format!("import refused: {cause}"));
            continue;
        }
        if let Some(cause) = attest.downgraded() {
            tracing::warn!(
                memory_id = %mem.id,
                "import_memories: row asserted attest_level=agent_attested but landed \
                 claimed — {cause} (#3421)"
            );
        }
        if let Err(e) = validate::RequestValidator::validate_memory(&mem) {
            // Issue #851: never echo `<id>: <validate error>` paired —
            // the combo reflects the caller's request and the inner
            // string can carry validate template detail. Sanitize + log.
            tracing::warn!(
                "import_memories: validate_memory failed for {}: {e}",
                mem.id
            );
            errors.push(super::sanitize_bulk_row_error(&e.to_string()).to_string());
            continue;
        }

        // #3456 (security-high) — namespace-governance enforcement on the
        // SQLITE import lane. F-A2A1.5 (#705) gated the postgres branch
        // because an imported row is a Store action and must be gated by the
        // destination namespace's standard; the sqlite branch was never
        // followed up, so the SAME admin request against a sqlite-backed
        // daemon bypassed a `write: Deny` / `write: Approve` standard entirely
        // while the postgres-backed daemon refused it or parked it pending —
        // a backend-dependent authorization outcome for one wire call.
        //
        // This is import-specific, not a sqlite-wide gap: every sibling sqlite
        // write funnel already gates (`handlers::create` GovernedAction::Store,
        // `handlers::bulk`, MCP `memory_store`). `db::insert` does consult the
        // substrate `GOVERNANCE_PRE_WRITE` hook + the why_trace gate, but that
        // is the operator-signed SUBSTRATE layer — a different control from the
        // namespace STANDARD decision restored here.
        //
        // Byte-parity with the postgres branch above: the same
        // `consult_pre_governance_decision_gate` presence consult, the same
        // `GovernedAction::Store` decision through the sqlite-native
        // `db::enforce_governance` twin, the same per-row dispositions and the
        // same refusal strings, so a caller cannot tell the two lanes apart.
        use crate::models::GovernanceDecision;
        // Post-#956 restamp, agent_id is always the admin caller.
        let agent_id = mem
            .metadata
            .get("agent_id")
            .and_then(|v| v.as_str())
            .unwrap_or(caller.as_str());
        let payload_for_pending = serde_json::to_value(&mem).unwrap_or_else(|_| json!({}));
        // #2356 (W1A6-03) — `pre_governance_decision` presence consult BEFORE
        // the per-row governance decision dispatches. A refusal accumulates as
        // a row error (mirroring the Deny arm) so the import envelope stays
        // shape-stable.
        if let Err(reason) = crate::mcp::consult_pre_governance_decision_gate(
            &mem.namespace,
            "store",
            agent_id,
            None,
        ) {
            errors.push(format!("{}: {reason}", mem.id));
            continue;
        }
        match db::enforce_governance(
            &lock.0,
            crate::models::GovernedAction::Store,
            &mem.namespace,
            agent_id,
            None,
            None,
            &payload_for_pending,
            capability.as_ref(),
        ) {
            Ok(GovernanceDecision::Allow) => {}
            Ok(GovernanceDecision::Deny(refusal)) => {
                let mut msg = String::with_capacity(mem.id.len() + 2 + 50 + refusal.reason.len());
                msg.push_str(&mem.id);
                msg.push_str(": ");
                msg.push_str(&crate::governance::deny_message(
                    "import",
                    crate::governance::DenyGate::Governance,
                    &refusal.reason,
                ));
                errors.push(msg);
                continue;
            }
            Ok(GovernanceDecision::Pending(pending_id)) => {
                pending.push(json!({
                    "id": mem.id,
                    "namespace": mem.namespace,
                    (field_names::PENDING_ID): pending_id,
                }));
                continue;
            }
            Err(e) => {
                errors.push(format!("{}: governance error: {e}", mem.id));
                continue;
            }
        }

        // #10411 F3a — whether the row takes its sidecar entry, read inside
        // the same savepoint as the write so the two act on one state: a row
        // no reader can see is one this import writes; a visible row takes
        // the entry only under the shared `written_row_takes_entry` rule,
        // from the rows before and after the write (the postgres branch
        // decides from the same two `get` reads).
        match crate::portability::atom_columns::in_row_savepoint(&lock.0, || {
            let before = match db::get(&lock.0, &mem.id)? {
                None => None,
                Some(existing) => Some((
                    !db::imported_row_diverges(&existing, &mem),
                    crate::portability::atom_columns::columns_all_null(&lock.0, &mem.id)?,
                )),
            };
            let stored = db::insert(&lock.0, &mem)?;
            let takes = match before {
                None => true,
                Some((before_same, before_all_null)) => {
                    let after_same = db::get(&lock.0, &mem.id)?
                        .is_some_and(|after| !db::imported_row_diverges(&after, &mem));
                    crate::portability::atom_columns::written_row_takes_entry(
                        before_same,
                        before_all_null,
                        after_same,
                    )
                }
            };
            Ok((takes, stored))
        }) {
            Ok((takes, stored_id)) => {
                imported += 1;
                if stored_id != mem.id {
                    atom_merged.insert(mem.id.clone(), stored_id.clone());
                } else if takes {
                    atom_written.insert(stored_id.clone());
                }
                stored_ids.push(stored_id);
            }
            Err(e) => {
                // Issue #851: db::insert errors include raw rusqlite
                // text (SQL fragments, constraint names). Sanitize.
                tracing::warn!("import_memories: db::insert failed for {}: {e}", mem.id);
                errors.push(super::sanitize_bulk_row_error(&e.to_string()).to_string());
            }
        }
    }
    // #869 audit (Category B — safe default): sqlite branch mirror of
    // the postgres-branch links loop above; same empty-vec semantics.
    // #10393 — sqlite twin of the postgres loop: the same rule, the ONE
    // SQLite link write, behind the gates `create_link` ran. #10414 N-2: the
    // link gates check the authenticated admin principal `require_admin`
    // resolved above, the same principal the PostgreSQL branch's ctx holds.
    let (link_receipt, landed) = restore_links_on_conn(
        &lock.0,
        body.links.unwrap_or_default(),
        &caller,
        super::sanitize_bulk_row_error,
    );
    linked.extend(landed.into_iter().map(federation_link));
    // #10031 — the sidecar, after every live row and link, inside the import
    // transaction: only rows this import wrote take an entry; an absent
    // parent or row rolls the whole import back.
    // #10411 F1 (vote A-2) — the atoms restored with `atom_of` NULL; the
    // receipt keys are present only with a sidecar, as on postgres.
    let mut atoms_absent: Option<crate::portability::atom_columns::AtomParentsAbsent> = None;
    if !atom_entries.is_empty() {
        if let Err(refused) =
            crate::portability::atom_columns::check_merged(&atom_entries, &atom_merged)
        {
            drop(import_txn);
            return atom_columns_refused(refused.reason);
        }
        match crate::portability::atom_columns::apply(&lock.0, &atom_entries, &|id| {
            atom_written.contains(id)
        }) {
            Ok(applied) => atoms_absent = Some(applied.parents_absent),
            Err(e) => {
                drop(import_txn);
                return match e.downcast::<crate::portability::atom_columns::AtomColumnsRefused>() {
                    Ok(refused) => atom_columns_refused(refused.reason),
                    Err(other) => {
                        tracing::error!("import_memories: atom columns apply failed: {other}");
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"error": "import rolled back: atom columns apply failed"})),
                        )
                            .into_response()
                    }
                };
            }
        }
    }
    if let Err(e) = import_txn.commit() {
        tracing::error!("import_memories: import commit failed: {e}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "import rolled back: commit failed"})),
        )
            .into_response();
    }
    let mut effects = Vec::with_capacity(stored_ids.len() + linked.len());
    let mut unread: Vec<String> = Vec::new();
    for stored_id in &stored_ids {
        match db::get(&lock.0, stored_id).ok().flatten() {
            Some(mem) => effects.push(super::fed_fanout::OwnedEffect::Store(mem)),
            None => unread.push(stored_id.clone()),
        }
    }
    // #9996 — each imported link carries both endpoint namespaces, read
    // under the lock.
    for link in linked {
        let ns =
            super::fed_fanout::link_namespaces_sqlite(&lock.0, &link.source_id, &link.target_id);
        effects.push(super::fed_fanout::OwnedEffect::Link(link, ns));
    }
    drop(lock);
    // #3456 — the sqlite envelope now carries `pending`, so an `Approve`
    // namespace standard is EXPRESSIBLE on this backend: pre-fix a caller had
    // no way to learn a row was parked awaiting consensus, because the sqlite
    // lane never produced one. Additive — `imported` / `errors` are unchanged,
    // and an empty `pending` is the ordinary case.
    let mut receipt = json!({
        "imported": imported,
        "errors": errors,
        "pending": pending,
        (field_names::PUBKEY_BINDINGS_STRIPPED): pubkey_bindings_stripped,
    });
    link_receipt.insert_into(&mut receipt);
    if let Some(absent) = atoms_absent {
        absent.insert_into(&mut receipt);
    }
    import_delivered(&app, effects, &unread, receipt).await
}

/// 3-agent vote (71472661) L-8 — the federation wire never carries a link's
/// `attest_level`: every receiver derives it by verifying the signature.
fn federation_link(mut link: MemoryLink) -> MemoryLink {
    link.attest_level = None;
    link
}

/// #8741 (#9153) — the import receipt after every imported row and link
/// went through the ONE bulk funnel (both backends): `200` with the batch
/// quorum fields, or the exact `202 quorum_met false`. #8741 round 1
/// (F7): every readable effect is delivered first; rows that committed but
/// could not be read back then make the response the exact
/// `FANOUT_READBACK_FAILED` 202 naming the first unread id and the count.
async fn import_delivered(
    app: &AppState,
    effects: Vec<super::fed_fanout::OwnedEffect>,
    unread: &[String],
    mut receipt: serde_json::Value,
) -> axum::response::Response {
    if let Err(resp) = super::fed_fanout::fanout_effects_into(app, effects, &mut receipt).await {
        return resp;
    }
    let delivered = super::fed_fanout::unread_detail(unread).map_or(Ok(()), |detail| {
        super::fed_fanout::readback_failed(app, &detail)
    });
    match delivered {
        Ok(()) => Json(receipt).into_response(),
        Err(resp) => resp,
    }
}

#[derive(serde::Deserialize)]
pub struct ImportBody {
    pub memories: Vec<Memory>,
    #[serde(default)]
    pub links: Option<Vec<MemoryLink>>,
    /// #10031 / #10034 — the restore-only atomisation columns of the rows in
    /// `memories` (the admin export's sidecar). Absent means none.
    #[serde(default)]
    pub memory_atom_columns: Vec<crate::portability::dto::AtomColumnsDto>,
}

/// #10031 / #10034 — the exact sidecar refusal, before any write: `400` with
/// the [`crate::portability::atom_columns::AtomColumnsRefused`] text.
fn atom_columns_refused(reason: String) -> axum::response::Response {
    let refused = crate::portability::atom_columns::AtomColumnsRefused { reason };
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": refused.to_string(),
            "code": crate::errors::error_codes::VALIDATION_FAILED,
        })),
    )
        .into_response()
}

/// #10034 ruling point 3 — the postgres admin import wrote rows but could not
/// apply the sidecar. The written rows are still delivered through the bulk
/// funnel, then the answer is `409` (never a success status) carrying the
/// receipt and the exact reason.
#[cfg(feature = "sal")]
async fn import_atoms_not_applied(
    app: &AppState,
    effects: Vec<super::fed_fanout::OwnedEffect>,
    mut receipt: serde_json::Value,
    reason: String,
) -> axum::response::Response {
    if super::fed_fanout::fanout_effects_into(app, effects, &mut receipt)
        .await
        .is_err()
    {
        tracing::warn!(
            "import_memories(postgres): fan-out of rows written without atom columns under-replicated"
        );
    }
    if let Some(obj) = receipt.as_object_mut() {
        obj.insert("error".to_string(), json!(reason));
        obj.insert(
            "code".to_string(),
            json!(crate::errors::error_codes::CONFLICT),
        );
    }
    (StatusCode::CONFLICT, Json(receipt)).into_response()
}

/// `GET /api/v1/tools/list` — enumerate the MCP tools currently
/// advertised under the daemon's resolved [`Profile`]. The response
/// shape mirrors MCP `tools/list`: `{tools: [{name, description, ...}],
/// schema_version: <tag>}`. Backend-agnostic — works on both sqlite
/// and postgres daemons because the data is configuration, not user
/// content.
pub async fn tools_list(State(app): State<AppState>) -> impl IntoResponse {
    // `tool_definitions_for_profile` already applies the C2 / C4
    // trims that match the MCP `tools/list` shape. No further shaping
    // is needed for the HTTP wire — the field names line up with the
    // MCP JSON-RPC payload exactly.
    let defs = crate::mcp::tool_definitions_for_profile(app.profile.as_ref());
    (StatusCode::OK, Json(defs)).into_response()
}

// v1.0.0 G28 (#1838) — direct unit coverage for the fail-closed
// corpus-export screen (`export_taxonomy::screen_memories_for_export`, the
// SSOT the handler uses since #3288). These exercise the
// helper's branches that the HTTP export path cannot reach without a live
// backend — in particular the `audit_conn = None` arm the postgres SAL
// export path takes (WARN-only, no rusqlite handle). test-cfg-test-module
// (co-located `#[cfg(test)] mod`), test-descriptive-names,
// test-arrange-act-assert.
#[cfg(test)]
mod g28_export_screen_tests {
    use crate::models::Memory;
    use crate::signed_events::event_types::EXPORT_FORBIDDEN_CLASS_REFUSED;

    /// A benign row that classifies clean under the export taxonomy.
    fn clean_memory(id: &str) -> Memory {
        Memory {
            id: id.to_string(),
            content: "an ordinary memory about a standup".to_string(),
            ..Memory::default()
        }
    }

    /// A row that classifies `PrivateKeyMaterial` (PEM armor mis-stored in
    /// content — the belt-and-suspenders case the gate exists for).
    fn pem_key_memory(id: &str) -> Memory {
        Memory {
            id: id.to_string(),
            content: "leaked:\n-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END".to_string(),
            ..Memory::default()
        }
    }

    /// A row tagged `BiometricBehavioralEmbedding` by the producer-side
    /// metadata tag.
    fn biometric_memory(id: &str) -> Memory {
        Memory {
            id: id.to_string(),
            metadata: serde_json::json!({"scope": "collective", "embedding_class": "biometric"}),
            ..Memory::default()
        }
    }

    fn refusal_count(conn: &rusqlite::Connection) -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            rusqlite::params![EXPORT_FORBIDDEN_CLASS_REFUSED],
            |r| r.get(0),
        )
        .expect("count refusal rows")
    }

    #[test]
    fn clean_corpus_is_a_no_op_and_emits_no_refusal() {
        // Arrange: all-clean corpus + an audit connection.
        let conn = crate::storage::open(std::path::Path::new(":memory:")).expect("open");
        let corpus = vec![clean_memory("a"), clean_memory("b")];

        // Act.
        let kept = crate::export_taxonomy::screen_memories_for_export(corpus, Some(&conn));

        // Assert: every row survives; no refusal row appended.
        assert_eq!(kept.len(), 2, "clean rows must all pass the screen");
        assert_eq!(refusal_count(&conn), 0, "no refusal row for a clean corpus");
    }

    #[test]
    fn sqlite_branch_screens_forbidden_row_and_emits_signed_refusal() {
        // Arrange: two clean rows + one PEM-key row; audit conn present
        // (the sqlite export path).
        let conn = crate::storage::open(std::path::Path::new(":memory:")).expect("open");
        let corpus = vec![
            clean_memory("keep-1"),
            pem_key_memory("forbidden"),
            clean_memory("keep-2"),
        ];

        // Act.
        let kept = crate::export_taxonomy::screen_memories_for_export(corpus, Some(&conn));

        // Assert: the forbidden row is dropped, the clean rows remain, and
        // exactly one signed refusal row witnesses the redaction.
        assert_eq!(kept.len(), 2, "forbidden row must be screened out");
        assert!(
            kept.iter().all(|m| m.id != "forbidden"),
            "the PEM-key row must be absent from the export set"
        );
        assert_eq!(refusal_count(&conn), 1, "one signed refusal emitted");
    }

    #[test]
    fn postgres_branch_none_audit_conn_still_screens_without_a_refusal_row() {
        // Arrange: the postgres SAL export path calls the helper with
        // `audit_conn = None` (no rusqlite handle). A biometric-tagged row
        // must STILL be screened out; the signed refusal is WARN-only
        // skipped (honest-boundary note). A separate conn only lets us
        // prove no row leaked onto a chain.
        let conn = crate::storage::open(std::path::Path::new(":memory:")).expect("open");
        let corpus = vec![clean_memory("ok"), biometric_memory("bio")];

        // Act: None audit conn — the postgres arm.
        let kept = crate::export_taxonomy::screen_memories_for_export(corpus, None);

        // Assert: fail-closed drop still holds with no audit connection.
        assert_eq!(kept.len(), 1, "biometric row screened out even on pg path");
        assert_eq!(kept[0].id, "ok");
        assert_eq!(
            refusal_count(&conn),
            0,
            "None audit conn writes no refusal row anywhere"
        );
    }

    #[test]
    fn most_severe_forbidden_class_is_dropped_when_row_matches_several() {
        // A row carrying BOTH a biometric tag and PEM key material is still
        // a single drop (defense-in-depth): the row never exports.
        let conn = crate::storage::open(std::path::Path::new(":memory:")).expect("open");
        let mut both = pem_key_memory("both");
        both.metadata = serde_json::json!({"embedding_class": "biometric"});
        let kept = crate::export_taxonomy::screen_memories_for_export(
            vec![clean_memory("x"), both],
            Some(&conn),
        );
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].id, "x");
        assert_eq!(refusal_count(&conn), 1);
    }
}

#[cfg(test)]
mod pubkey_bind_audit_tests {
    use super::*;

    #[test]
    fn refused_hijack_and_successful_bind_emit_distinct_forensic_decisions() {
        let _guard = crate::governance::audit::forensic_sink_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::TempDir::new().expect("audit tempdir");
        crate::governance::audit::shutdown();
        crate::governance::audit::init(dir.path(), None).expect("init audit");

        let actor = "ai:bind-audit-3464";
        record_pubkey_bind_decision(
            actor,
            "refuse",
            "ai:victim-3464",
            "attacker-public-key",
            "existing_identity_requires_lineage",
        );
        record_pubkey_bind_decision(
            actor,
            "allow",
            "ai:bootstrap-3464",
            "bootstrap-public-key",
            "bootstrap_or_idempotent_reassertion",
        );
        crate::governance::audit::shutdown();

        let entries = std::fs::read_dir(dir.path()).expect("read audit dir");
        let body = entries
            .filter_map(Result::ok)
            .map(|entry| std::fs::read_to_string(entry.path()).expect("read audit file"))
            .collect::<String>();
        let rows = body
            .lines()
            .filter_map(|line| {
                serde_json::from_str::<crate::governance::audit::ForensicDecision>(line).ok()
            })
            .filter(|row| row.actor == actor)
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 2, "both security decisions must be auditable");
        assert_eq!(rows[0].decision, "refuse");
        assert_eq!(
            rows[0].payload["reason"],
            "existing_identity_requires_lineage"
        );
        assert_eq!(rows[1].decision, "allow");
        assert_eq!(
            rows[1].payload["reason"],
            "bootstrap_or_idempotent_reassertion"
        );
    }

    #[tokio::test]
    async fn refuse_existing_identity_rebind_exact_log_and_audit_per_variant_10229() {
        #[derive(Clone, Default)]
        struct SharedBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        struct GuardWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for GuardWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuf {
            type Writer = GuardWriter;
            fn make_writer(&'a self) -> Self::Writer {
                GuardWriter(std::sync::Arc::clone(&self.0))
            }
        }

        let _guard = crate::governance::audit::forensic_sink_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(".local-runs")
            .join("admin-bind-audit-10229");
        std::fs::create_dir_all(&root).expect("audit scratch dir");
        let dir = tempfile::tempdir_in(&root).expect("audit tempdir");
        crate::governance::audit::shutdown();
        crate::governance::audit::init(dir.path(), None).expect("init audit");

        let buf = SharedBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_target(true)
            .with_writer(buf.clone())
            .finish();
        let _trace_guard = tracing::subscriber::set_default(subscriber);

        use crate::identity::pubkey_bind::StorageAuthRefusal;

        let all_slugs = [
            StorageAuthRefusal::AUDIT_EXISTING_IDENTITY_REQUIRES_LINEAGE,
            StorageAuthRefusal::AUDIT_CLOSED_IDENTITY_REQUIRES_RECOVERY,
            StorageAuthRefusal::AUDIT_NON_CANONICAL_STORED_KEY,
            StorageAuthRefusal::AUDIT_BINDING_NOT_AUTHORIZED,
            StorageAuthRefusal::AUDIT_UNCLASSIFIED_REFUSAL,
        ];
        let mut cases: Vec<(Option<StorageAuthRefusal>, &str, &str, &str)> =
            StorageAuthRefusal::ALL_REFUSALS
                .into_iter()
                .map(|variant| {
                    (
                        Some(variant),
                        "WARN",
                        variant.audit_reason(),
                        variant.log_message(),
                    )
                })
                .collect();
        // Verify unknown / wire-message strings parse to None (unclassified_refusal, ERROR).
        assert_eq!(
            StorageAuthRefusal::from_audit_reason("unknown_future_cause_10227"),
            None
        );
        assert_eq!(
            StorageAuthRefusal::from_audit_reason(crate::errors::msg::BIND_PROOF_REFUSED),
            None
        );
        cases.push((
            None,
            "ERROR",
            StorageAuthRefusal::AUDIT_UNCLASSIFIED_REFUSAL,
            StorageAuthRefusal::LOG_UNCLASSIFIED_REFUSAL,
        ));

        let actor = "ai:bind-audit-10229";
        for (input, expected_level, expected_slug, expected_msg) in &cases {
            buf.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
            let resp =
                refuse_existing_identity_rebind(actor, "ai:target-10229", "pk-10229", *input);
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
                .await
                .expect("wire body");
            let wire: serde_json::Value = serde_json::from_slice(&bytes).expect("wire json");
            assert_eq!(
                wire,
                serde_json::json!({ "error": crate::errors::msg::BIND_PROOF_REFUSED }),
                "wire refusal must remain opaque for {input:?}"
            );

            let captured = String::from_utf8(
                buf.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone(),
            )
            .expect("utf8");
            let lines: Vec<&str> = captured
                .lines()
                .filter(|l| l.contains("identity.bind.requires_succession"))
                .collect();
            let [line] = lines.as_slice() else {
                panic!("expected exactly one tracing line for {input:?}, got: {captured}");
            };
            assert!(
                line.contains(expected_level),
                "expected log level {expected_level} for {input:?}, got: {line}"
            );
            let expected_cause = format!("cause=\"{expected_slug}\"");
            assert!(
                line.contains(&expected_cause),
                "expected exact {expected_cause} for {input:?}, got: {line}"
            );
            assert!(
                line.contains(expected_msg),
                "expected exact message '{expected_msg}' for {input:?}, got: {line}"
            );
            for other in all_slugs.iter().filter(|s| **s != *expected_slug) {
                assert!(
                    !line.contains(&format!("cause=\"{other}\"")),
                    "log line for {input:?} must not emit foreign cause {other}: {line}"
                );
            }
        }
        crate::governance::audit::shutdown();

        let body = std::fs::read_dir(dir.path())
            .expect("read audit dir")
            .filter_map(Result::ok)
            .map(|entry| std::fs::read_to_string(entry.path()).expect("read audit file"))
            .collect::<String>();
        let reasons: Vec<String> = body
            .lines()
            .filter_map(|line| {
                serde_json::from_str::<crate::governance::audit::ForensicDecision>(line).ok()
            })
            .filter(|row| {
                row.actor == actor
                    && row.decision == "refuse"
                    && row.kind == BIND_AGENT_PUBKEY_ACTION
            })
            .filter_map(|row| row.payload["reason"].as_str().map(str::to_string))
            .collect();
        let expected_reasons: Vec<String> = cases.iter().map(|c| c.2.to_string()).collect();
        assert_eq!(
            reasons, expected_reasons,
            "#10227/#10229: forensic audit reasons must match exact per-variant slugs including unclassified_refusal"
        );
    }
}
