// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;

use crate::models::field_names;
use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
#[cfg(feature = "sal")]
use chrono::Utc;
use serde_json::json;
#[cfg(feature = "sal")]
use uuid::Uuid;

use crate::db;
#[cfg(feature = "sal")]
use crate::models::{ConfidenceSource, Tier};
use crate::models::{Memory, RegisterAgentBody};
use crate::validate;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
use crate::handlers::admin_role::require_admin;
#[cfg(feature = "sal")]
use crate::handlers::store_err_to_response;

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
            crate::handlers::fed_fanout::fanout_into(
                app,
                crate::handlers::fed_fanout::FanoutEffect::Store(mem),
                &mut body,
            )
            .await
        }
        // #8741 round 1 (F9) — name the registered row that was not read back.
        None => crate::handlers::fed_fanout::readback_failed(app, id),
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
    } else if let Some(resp) = crate::handlers::identity_binding::enforce_for_request(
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
            content: format!("agent registration for {}", body.agent_id),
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
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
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
pub use crate::models::layer_consts::BIND_AGENT_PUBKEY_ACTION;

pub(super) fn record_pubkey_bind_decision(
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
pub(super) fn refuse_existing_identity_rebind(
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
