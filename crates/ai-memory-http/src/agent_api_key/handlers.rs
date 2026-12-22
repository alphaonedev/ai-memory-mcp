// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

//! [#1985]: https://github.com/alphaonedev/ai-memory-mcp/issues/1985
//! [#2032]: https://github.com/alphaonedev/ai-memory-mcp/issues/2032
//! [#2044]: https://github.com/alphaonedev/ai-memory-mcp/issues/2044
//! [#3418]: https://github.com/alphaonedev/ai-memory-mcp/issues/3418
//! [#3474]: https://github.com/alphaonedev/ai-memory-mcp/issues/3474
//! [#3529]: https://github.com/alphaonedev/ai-memory-mcp/issues/3529
//! [#3530]: https://github.com/alphaonedev/ai-memory-mcp/issues/3530
//! [#3535]: https://github.com/alphaonedev/ai-memory-mcp/issues/3535

use crate::handlers::identity_binding::IdentityHeaders;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::handlers::AppState;
use crate::models::PendingAction;

use super::store::*;
use super::types::*;

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `POST /api/v1/agents/{id}/api-key` — mint or bind a per-agent api-key.
///
/// Admin-gated, rate-limited, governance-consulted, audited. The minted token
/// is returned exactly once, `Cache-Control: no-store`.
pub async fn mint_agent_api_key(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(agent_id): Path<String>,
    body: Bytes,
) -> Response {
    // The gate's RETURN VALUE is the principal this handler acts and audits
    // as — never a request field. A non-admin gets the same generic 403
    // whether or not `agent_id` names a real agent.
    let caller = match crate::handlers::admin_role::require_admin(&app, &headers, MINT_ENDPOINT) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // v1.0.0 #3529/#3530 (#3474 advisory A2) — VALIDATE the path segment
    // BEFORE the transport check, so no audit row can carry a raw,
    // never-validated `{id}`. The audit chain is signed and append-only:
    // unbounded caller-controlled bytes do not belong on it, and the only
    // reason they reached it was the order of two independent refusals. The
    // 400 discloses nothing this route did not already disclose — it depends
    // on the SHAPE of the id alone, never on whether the target exists and
    // never on the transport posture, so reordering cannot turn it into an
    // enumeration oracle. (`require_admin` still runs first, so an
    // unauthenticated caller learns nothing at all.)
    if let Err(e) = crate::validate::validate_agent_id(&agent_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("agent_id", e)})),
        )
            .into_response();
    }
    // #8535 — a header-claimed admin is not a verified principal. Runs AFTER
    // the id validation above (validate before audit, #3529 / #8536).
    if let Err(resp) = crate::handlers::admin_role::require_key_bound_admin(
        &app,
        &headers,
        &caller,
        &agent_id,
        &MINT_PRINCIPAL_GATE,
    )
    .await
    {
        return resp;
    }
    if !credential_transport_confidential() {
        audit(
            &caller,
            "refuse",
            MINT_ENDPOINT,
            &agent_id,
            "transport_not_confidential",
            None,
        );
        return forbidden(
            TRANSPORT_REFUSAL,
            "this daemon's listener is neither loopback nor TLS-terminated in-process, so a \
             minted bearer token would cross the wire in cleartext. Bind to loopback, configure \
             --tls-cert/--tls-key, or enrol from the CLI on the data tier.",
        );
    }
    let parsed: MintApiKeyBody = match parse_body(&body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    // Keyed by the ADMITTED principal, so the budget cannot be reset by
    // rotating a header the admin gate ignores.
    if !MINT_LIMITER.admit(&caller) {
        audit(
            &caller,
            "refuse",
            MINT_ENDPOINT,
            &agent_id,
            "rate_limited",
            None,
        );
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "60")],
            Json(json!({
                "error": RATE_LIMITED,
                "limit": MINT_RATE_LIMIT_PER_WINDOW,
                "window_secs": MINT_RATE_LIMIT_WINDOW_SECS,
            })),
        )
            .into_response();
    }

    // v1.0.0 #3535 (#3474 advisory 1) — the TARGET must be a REGISTERED agent.
    //
    // Placed HERE, ahead of the approve dispatch, so ONE check covers all
    // three moments a credential could otherwise be created for a principal
    // the roster does not know: the direct bind, the row this route QUEUES for
    // an approver, and the APPLY of an approved row (which re-enters through
    // this same handler and so is re-checked against the roster as it stands
    // at apply time — the #3529 discipline, for the same reason: the state can
    // move between the approval and its application).
    //
    // It sits AFTER the rate limiter deliberately. The refusal is an existence
    // signal, and although it is reachable only by a caller `require_admin`
    // has already admitted — who can read the whole roster with
    // `GET /api/v1/agents` — bounding the probe at the same 10/60 s budget as
    // the mint costs nothing and removes the question entirely.
    //
    // REVOKE is deliberately NOT gated this way: refusing a revocation is
    // strictly worse than performing one, and revoking a key bound to an
    // unregistered id is exactly the cleanup an operator needs after a typo
    // enrolled one before this rule existed.
    match store_target_registered(&app, &agent_id).await {
        Ok(true) => {}
        Ok(false) => {
            audit(
                &caller,
                "refuse",
                MINT_ENDPOINT,
                &agent_id,
                OUTCOME_TARGET_NOT_REGISTERED,
                None,
            );
            return no_store(
                StatusCode::NOT_FOUND,
                json!({
                    "error": TARGET_NOT_REGISTERED,
                    "agent_id": agent_id,
                    "message": "no such registered agent. A key bound to an id the roster does \
                                not know is a credential for a principal that does not exist: \
                                every other identity control — the governance `registered` \
                                level, the approver-eligibility gate, `agents bind-key` — \
                                consults that roster, and a typo'd id would mint a live \
                                bearer secret none of them can see. Register the agent first \
                                (POST /api/v1/agents), then enrol its key.",
                }),
            );
        }
        Err(resp) => return resp,
    }

    if let Some(pending_id) = parsed.approve_pending_id.as_deref() {
        return apply_approved(&app, &headers, &body, &caller, &agent_id, pending_id, false).await;
    }

    // Operator-supplied token, or a fresh server-minted one. A supplied token
    // must meet the same strength bar the minted one clears; the refusal
    // carries the minimum and NOTHING of the token, and is audited without a
    // digest (there is no binding to correlate, and hashing a rejected
    // candidate would put a guess in the audit chain).
    let (raw_token, minted) = match parsed.token.as_deref().map(str::trim) {
        Some(t) if !supplied_token_meets_minimum(t) => {
            audit(
                &caller,
                "refuse",
                MINT_ENDPOINT,
                &agent_id,
                OUTCOME_TOKEN_TOO_SHORT,
                None,
            );
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": TOKEN_TOO_SHORT,
                    (FIELD_MIN_TOKEN_BYTES): MIN_SUPPLIED_TOKEN_BYTES,
                })),
            )
                .into_response();
        }
        Some(t) => (t.to_string(), false),
        None => (mint_token(), true),
    };
    let digest = crate::handlers::identity_binding::api_key_sha256_hex(&raw_token);

    // Governance consult (read-only): an `Approve` write level queues instead
    // of acting. A minted token cannot be produced at queue time and returned
    // later without persisting it raw, so the MINT form defers the mint itself
    // to the apply step and the token is returned in the APPROVE response.
    let level = match resolve_level(&app, false).await {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    if level_requires_approval(&level) {
        let (op, payload_digest) = if minted {
            (OP_MINT, None)
        } else {
            (OP_BIND, Some(digest.as_str()))
        };
        let payload = json!({
            "kind": PENDING_PAYLOAD_KIND,
            "op": op,
            (crate::models::field_names::TARGET_AGENT_ID): agent_id,
            // A DIGEST, never the token. On the mint form there is no digest
            // at all — the token is minted at apply time.
            (FIELD_TOKEN_SHA256): payload_digest,
            (FIELD_KEY_FINGERPRINT): payload_digest.map(key_fingerprint),
        });
        return match store_queue(
            &app,
            crate::models::GovernedAction::Store,
            &caller,
            &payload,
        )
        .await
        {
            Ok(pending_id) => {
                audit(
                    &caller,
                    "allow",
                    MINT_ENDPOINT,
                    &agent_id,
                    "queued_pending_approval",
                    payload_digest,
                );
                // A MINT never empties the enrolled registry.
                queued_response(&pending_id, &agent_id, REASON_NAMESPACE_POLICY, false)
            }
            Err(resp) => resp,
        };
    }

    // #4066 — the ticket precedes the durable write; see `RegistryChange::Bind`.
    let bind_ticket = app.enrolled_agent_keys.begin_load();
    match store_bind(&app, &caller, &agent_id, &digest).await {
        // v1.0.0 #3535 — a fresh bind and an idempotent re-assertion of the
        // SAME (agent, digest) pair are one answer on the wire; the second is
        // a retried enrolment, not an error.
        Ok(
            crate::storage::BindApiKeyOutcome::Bound
            | crate::storage::BindApiKeyOutcome::AlreadyBoundToSameAgent,
        ) => {}
        Ok(crate::storage::BindApiKeyOutcome::DigestBoundToAnotherAgent) => {
            return digest_already_bound_response(&caller, MINT_ENDPOINT, &agent_id, &digest);
        }
        Err(resp) => {
            audit(
                &caller,
                "deny",
                MINT_ENDPOINT,
                &agent_id,
                OUTCOME_STORE_ERROR,
                Some(&digest),
            );
            return resp;
        }
    }
    refresh_registry(
        &app,
        RegistryChange::Bind {
            ticket: bind_ticket,
            digest: &digest,
            agent: &agent_id,
        },
    )
    .await;
    audit(
        &caller,
        "allow",
        MINT_ENDPOINT,
        &agent_id,
        if minted { "minted" } else { "bound" },
        Some(&digest),
    );
    mint_response(&agent_id, &digest, minted.then_some(raw_token.as_str()))
}

/// `POST /api/v1/agents/{id}/api-key/revoke` — revoke every key bound to the
/// agent, immediately or through the approval gate.
pub async fn revoke_agent_api_key(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(agent_id): Path<String>,
    body: Bytes,
) -> Response {
    let caller = match crate::handlers::admin_role::require_admin(&app, &headers, REVOKE_ENDPOINT) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(e) = crate::validate::validate_agent_id(&agent_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("agent_id", e)})),
        )
            .into_response();
    }
    // #8535 — a header-claimed admin is not a verified principal. Runs AFTER
    // the id validation above (validate before audit, #3529 / #8536).
    if let Err(resp) = crate::handlers::admin_role::require_key_bound_admin(
        &app,
        &headers,
        &caller,
        &agent_id,
        &REVOKE_PRINCIPAL_GATE,
    )
    .await
    {
        return resp;
    }
    let parsed: RevokeApiKeyBody = match parse_body(&body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    if let Some(pending_id) = parsed.approve_pending_id.as_deref() {
        return apply_approved(&app, &headers, &body, &caller, &agent_id, pending_id, true).await;
    }

    let enrolled = match load_enrolled(&app).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(
                target: crate::handlers::HTTP_AUTH_TRACE_TARGET,
                "#3474: revoke refused — could not read the enrolled key set ({e}); \
                 refusing rather than guessing whether this is the last key"
            );
            audit(
                &caller,
                "deny",
                REVOKE_ENDPOINT,
                &agent_id,
                "enrolled_read_failed",
                None,
            );
            return crate::handlers::errors::handler_error_500(&anyhow::anyhow!(
                "enrolled key set unavailable"
            ));
        }
    };
    let target_key_count = enrolled.iter().filter(|(_, a)| a == &agent_id).count();
    let level = match resolve_level(&app, true).await {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    // Recorded on the queued row whichever reason wins, so the applier can
    // tell an approval that KNOWINGLY empties the registry from one that only
    // has that effect because the state moved underneath it (#3529).
    let empties_registry = revoke_would_empty_registry(enrolled.len(), target_key_count);
    if let Some(reason) = revoke_requires_approval(
        &agent_id,
        &caller,
        enrolled.len(),
        target_key_count,
        level_requires_approval(&level),
    ) {
        return queue_revoke(&app, &caller, &agent_id, reason, empties_registry).await;
    }

    match store_revoke_unless_last(&app, &caller, &agent_id).await {
        Ok(crate::storage::RevokeUnlessLastOutcome::Revoked { bindings_removed }) => {
            refresh_registry(&app, RegistryChange::RevokeAgent(&agent_id)).await;
            audit(
                &caller,
                "allow",
                REVOKE_ENDPOINT,
                &agent_id,
                "revoked_self",
                None,
            );
            no_store(
                StatusCode::OK,
                json!({
                    "agent_id": agent_id,
                    "revoked": true,
                    (FIELD_BINDINGS_REMOVED): bindings_removed,
                    (FIELD_EFFECTIVE): EFFECTIVE_IMMEDIATELY,
                }),
            )
        }
        // #3529 — the snapshot the pre-check read still had another
        // key-holder in it; the ATOMIC store re-check did not. Nothing was
        // removed. Park the revoke exactly as if the pre-check had seen this
        // state: the operator's intent survives as a `pending_actions` row, a
        // second principal can still apply it, and the answer is the SAME 202
        // envelope the non-racing caller gets, so a client has one shape to
        // handle rather than two.
        Ok(crate::storage::RevokeUnlessLastOutcome::WouldEmptyRegistry) => {
            audit(
                &caller,
                "refuse",
                REVOKE_ENDPOINT,
                &agent_id,
                OUTCOME_REVOKE_REQUEUED_LAST_KEY,
                None,
            );
            queue_revoke(&app, &caller, &agent_id, REASON_LAST_ENROLLED_KEY, true).await
        }
        Err(resp) => {
            audit(
                &caller,
                "deny",
                REVOKE_ENDPOINT,
                &agent_id,
                OUTCOME_STORE_ERROR,
                None,
            );
            resp
        }
    }
}

/// Park a revoke for a second registered approver.
///
/// ONE queueing site for both callers — the pre-check's decision and the
/// atomic store re-check's refusal — so the payload the applier reads and the
/// 202 the caller sees cannot drift apart depending on which of the two
/// parked it.
async fn queue_revoke(
    app: &AppState,
    caller: &str,
    agent_id: &str,
    reason: &str,
    empties_registry: bool,
) -> Response {
    let payload = json!({
        "kind": PENDING_PAYLOAD_KIND,
        "op": OP_REVOKE,
        (crate::models::field_names::TARGET_AGENT_ID): agent_id,
        (FIELD_REASON): reason,
        (FIELD_EMPTIES_REGISTRY): empties_registry,
    });
    match store_queue(app, crate::models::GovernedAction::Delete, caller, &payload).await {
        Ok(pending_id) => {
            audit(
                caller,
                "allow",
                REVOKE_ENDPOINT,
                agent_id,
                "queued_pending_approval",
                None,
            );
            queued_response(&pending_id, agent_id, reason, empties_registry)
        }
        Err(resp) => resp,
    }
}

/// The 202 envelope for an action parked awaiting a second principal.
///
/// `empties_registry` is disclosed to the CALLER as well as recorded on the
/// row (#3529): "approve this and the deployment has no enrolled keys left"
/// is a materially different ask from "approve revoking one agent's key", and
/// an approver who is not told cannot consent to it.
fn queued_response(
    pending_id: &str,
    agent_id: &str,
    reason: &str,
    empties_registry: bool,
) -> Response {
    no_store(
        StatusCode::ACCEPTED,
        json!({
            "agent_id": agent_id,
            "status": "pending_approval",
            (crate::models::field_names::PENDING_ID): pending_id,
            (FIELD_REASON): reason,
            (FIELD_EMPTIES_REGISTRY): empties_registry,
            "message": "a DIFFERENT registered approver must approve this action; re-POST to \
                        this route with {\"approve_pending_id\": \"<id>\"} plus the K10 \
                        X-AI-Memory-Signature over the body. Self-approval is refused.",
        }),
    )
}

/// The mint/bind success envelope. `raw_token` is `Some` only for a
/// server-side mint, and this is the ONLY place it ever reaches a caller.
fn mint_response(agent_id: &str, digest: &str, raw_token: Option<&str>) -> Response {
    let mut body = json!({
        "agent_id": agent_id,
        "bound": true,
        (FIELD_KEY_FINGERPRINT): key_fingerprint(digest),
        (FIELD_EFFECTIVE): EFFECTIVE_IMMEDIATELY,
    });
    if let Some(token) = raw_token
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("token".to_string(), json!(token));
        obj.insert("note".to_string(), json!(TOKEN_SHOWN_ONCE_NOTE));
    }
    no_store(StatusCode::OK, body)
}

/// Approve a queued row and apply it, in that order, in ONE call.
///
/// The K10 HMAC gate runs FIRST and over the WHOLE body — this route must not
/// become a second, weaker approval funnel — and binds the APPROVER into the
/// signed subject on top of what `POST /api/v1/pending/{id}/approve` binds.
///
/// **One approval applies EXACTLY ONCE.** The action is applied only in the
/// call that itself transitions the row `pending -> approved`; a row already
/// decided is a `409`, never a re-application. That is the whole reason the
/// approve and the apply are one call rather than two: a standing `approved`
/// row that any admin could re-post would turn ONE authorisation into an
/// unbounded credential mint (and, on the revoke side, into a replayable
/// revocation). The cost is that an operator who approved through the generic
/// `POST /api/v1/pending/{id}/approve` surface must re-issue here — a
/// fail-closed wart, and the safe direction: nothing durable is lost, because
/// the pending row records the intent and the request can simply be made
/// again.
async fn apply_approved(
    app: &AppState,
    headers: &HeaderMap,
    body: &Bytes,
    caller: &str,
    agent_id: &str,
    pending_id: &str,
    revoke: bool,
) -> Response {
    let endpoint = if revoke {
        REVOKE_ENDPOINT
    } else {
        MINT_ENDPOINT
    };
    if let Err(e) = crate::validate::validate_id(pending_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("pending_id", e)})),
        )
            .into_response();
    }
    // The K10 HMAC gate, with the APPROVER folded into the bound subject.
    //
    // `verify_approval_hmac` commits the signature to
    // `<ts>.<METHOD>.<subject>.<body>` and single-uses it in a process-local
    // replay cache keyed on the signature itself. On the generic approve route
    // the subject is the bare pending id, so the signed bytes say WHICH row is
    // being approved and never WHO is approving it. Two consequences follow,
    // and this route refuses both: a captured signature could be presented by
    // a DIFFERENT principal (the `X-Agent-Id` beside it is self-asserted, and
    // the replay cache is per-process, so it does not survive a restart or a
    // second replica), and two legitimate approvers of the same row in the
    // same second would produce byte-identical signatures — the second read as
    // a replay and refused. Binding the approver into the subject closes the
    // first and dissolves the second.
    let subject = approval_subject(pending_id, caller);
    if let Err(status) = crate::handlers::verify_approval_hmac(headers, body, "POST", &subject) {
        // #8547: a refused approval signature is recorded, never silent.
        crate::handlers::approvals::audit_signature_refusal(
            headers,
            pending_id,
            API_KEY_APPROVAL_ENDPOINT,
            crate::handlers::approvals::SIGNATURE_REFUSAL_INVALID,
        );
        return (
            status,
            Json(json!({
                "error": crate::errors::msg::INVALID_OR_MISSING_SIGNATURE,
                "hint": APPROVAL_SIGNATURE_HINT,
            })),
        )
            .into_response();
    }
    let Some(pending) = (match store_get_pending(app, caller, pending_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    }) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": crate::errors::msg::pending_action_not_found(pending_id)})),
        )
            .into_response();
    };
    // The row must be OURS, for THIS agent, and for THIS verb. Without all
    // three a row queued elsewhere could be replayed through the credential
    // applier.
    let kind = pending.payload.get("kind").and_then(|v| v.as_str());
    let op = pending.payload.get("op").and_then(|v| v.as_str());
    let target = pending
        .payload
        .get(crate::models::field_names::TARGET_AGENT_ID)
        .and_then(|v| v.as_str());
    let op_matches = match op {
        Some(OP_REVOKE) => revoke,
        Some(OP_MINT | OP_BIND) => !revoke,
        _ => false,
    };
    if kind != Some(PENDING_PAYLOAD_KIND) || target != Some(agent_id) || !op_matches {
        audit(
            caller,
            "deny",
            endpoint,
            agent_id,
            "pending_payload_mismatch",
            None,
        );
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "pending action does not match this route"})),
        )
            .into_response();
    }

    match pending.status.as_str() {
        "pending" => match store_approve(app, pending_id, caller).await {
            Ok(Approval::Approved) => {}
            Ok(Approval::AwaitingQuorum { votes, quorum }) => {
                audit(
                    caller,
                    "allow",
                    endpoint,
                    agent_id,
                    "approval_vote_recorded",
                    None,
                );
                return no_store(
                    StatusCode::ACCEPTED,
                    json!({
                        "agent_id": agent_id,
                        "status": "pending_approval",
                        (crate::models::field_names::PENDING_ID): pending_id,
                        "votes": votes,
                        "quorum": quorum,
                        (FIELD_REASON): crate::errors::msg::CONSENSUS_NOT_REACHED,
                    }),
                );
            }
            Ok(Approval::Refused(reason)) => {
                audit(
                    caller,
                    "refuse",
                    endpoint,
                    agent_id,
                    "approval_refused",
                    None,
                );
                return forbidden("approval_refused", &reason);
            }
            Err(resp) => return resp,
        },
        other => {
            // Already decided (approved, rejected or expired). NOT applied:
            // see the fn doc — one approval, one application, one call.
            audit(
                caller,
                "deny",
                endpoint,
                agent_id,
                "pending_already_decided",
                None,
            );
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "pending_action_already_decided",
                    "status": other,
                    "message": "an approval applies exactly once, in the call that decides it; \
                                re-issue the request to queue a fresh approval",
                })),
            )
                .into_response();
        }
    }

    if revoke {
        return apply_approved_revoke(app, caller, agent_id, pending_id, endpoint, &pending).await;
    }

    // Mint/bind apply. A queued MINT carries no digest — the token is minted
    // HERE and returned to the approver, because a token produced at queue
    // time could only be delivered later by persisting it raw.
    let (raw_token, digest) = match pending
        .payload
        .get(FIELD_TOKEN_SHA256)
        .and_then(|v| v.as_str())
    {
        Some(d) => (None, d.to_string()),
        None => {
            let token = mint_token();
            let digest = crate::handlers::identity_binding::api_key_sha256_hex(&token);
            (Some(token), digest)
        }
    };
    // #4066 — the ticket precedes the durable write; see `RegistryChange::Bind`.
    let bind_ticket = app.enrolled_agent_keys.begin_load();
    match store_bind(app, caller, agent_id, &digest).await {
        Ok(
            crate::storage::BindApiKeyOutcome::Bound
            | crate::storage::BindApiKeyOutcome::AlreadyBoundToSameAgent,
        ) => {}
        // v1.0.0 #3535 — the queued BIND carried a digest captured at queue
        // time; another agent may have enrolled it since. Refuse rather than
        // re-point, exactly as the direct path does. The approval is spent —
        // the same safe direction `apply_approved_revoke` takes on its own
        // apply-time refusal: nothing durable is lost, the refusal is on the
        // signed chain, and re-issuing queues a fresh approval.
        Ok(crate::storage::BindApiKeyOutcome::DigestBoundToAnotherAgent) => {
            return digest_already_bound_response(caller, endpoint, agent_id, &digest);
        }
        Err(resp) => {
            audit(
                caller,
                "deny",
                endpoint,
                agent_id,
                OUTCOME_STORE_ERROR,
                Some(&digest),
            );
            return resp;
        }
    }
    refresh_registry(
        app,
        RegistryChange::Bind {
            ticket: bind_ticket,
            digest: &digest,
            agent: agent_id,
        },
    )
    .await;
    audit(
        caller,
        "allow",
        endpoint,
        agent_id,
        "bound_after_approval",
        Some(&digest),
    );
    mint_response(agent_id, &digest, raw_token.as_deref())
}

/// Apply the REVOKE half of an approved row, re-checking at APPLY time that
/// the revoke is still the one the approver consented to.
///
/// v1.0.0 [#3529] ([#3474] advisory A1). The approval gate parks a revoke for
/// one of three reasons, and only ONE of them tells the approver that
/// applying it leaves the deployment with no enrolled keys at all — which
/// makes the identity gate inert in every mode ([#1985]). An approval granted
/// while another key-holder existed must not become the thing that disarms the
/// fleet after that holder goes away, so:
///
/// * when the queued row DISCLOSED [`FIELD_EMPTIES_REGISTRY`], the approver
///   consented to exactly that and the revoke applies unconditionally;
/// * otherwise it goes through the atomic
///   [`store_revoke_unless_last`], and a target that has BECOME the last key
///   is refused with a `409`, audited, and nothing is removed.
///
/// The refusal spends the approval — the row is already `approved` by the time
/// the store is touched, because "one approval applies exactly once, in the
/// call that decides it" is what stops a standing approved row from becoming
/// an unbounded revoke. That is the safe direction and nothing durable is
/// lost: the registry is untouched, the refusal is on the signed chain, and
/// re-issuing the revoke queues a fresh approval that DISCLOSES the emptying.
/// The alternative — re-checking before the approve transition — would put a
/// second, non-authoritative "is this the last key" decision back into the
/// flow, which is the drift this issue exists to remove.
async fn apply_approved_revoke(
    app: &AppState,
    caller: &str,
    agent_id: &str,
    pending_id: &str,
    endpoint: &'static str,
    pending: &PendingAction,
) -> Response {
    let authorised_to_empty = pending
        .payload
        .get(FIELD_EMPTIES_REGISTRY)
        .and_then(serde_json::Value::as_bool)
        // Rows queued before #3529 carry no such field. Their `reason` is the
        // only disclosure their approver ever saw, so read it rather than
        // refusing every approval that was already in flight at upgrade.
        .unwrap_or_else(|| {
            pending
                .payload
                .get(FIELD_REASON)
                .and_then(serde_json::Value::as_str)
                == Some(REASON_LAST_ENROLLED_KEY)
        });
    let bindings_removed = if authorised_to_empty {
        match store_revoke(app, caller, agent_id).await {
            Ok(removed) => removed,
            Err(resp) => return resp,
        }
    } else {
        match store_revoke_unless_last(app, caller, agent_id).await {
            Ok(crate::storage::RevokeUnlessLastOutcome::Revoked { bindings_removed }) => {
                bindings_removed
            }
            Ok(crate::storage::RevokeUnlessLastOutcome::WouldEmptyRegistry) => {
                audit(
                    caller,
                    "deny",
                    endpoint,
                    agent_id,
                    OUTCOME_APPLY_REFUSED_LAST_KEY,
                    None,
                );
                return no_store(
                    StatusCode::CONFLICT,
                    json!({
                        "error": REVOKE_WOULD_EMPTY_REGISTRY,
                        (crate::models::field_names::PENDING_ID): pending_id,
                        "message": "this approval was granted while another principal still \
                                    held an enrolled key; applying it now would leave the \
                                    deployment with NO enrolled keys, which makes the identity \
                                    gate inert in every mode. Nothing was revoked. Re-issue the \
                                    revoke to queue a fresh approval that discloses this.",
                    }),
                );
            }
            Err(resp) => return resp,
        }
    };
    refresh_registry(app, RegistryChange::RevokeAgent(agent_id)).await;
    audit(
        caller,
        "allow",
        endpoint,
        agent_id,
        "revoked_after_approval",
        None,
    );
    no_store(
        StatusCode::OK,
        json!({
            "agent_id": agent_id,
            "revoked": true,
            (FIELD_BINDINGS_REMOVED): bindings_removed,
            (crate::models::field_names::PENDING_ID): pending_id,
            (FIELD_EFFECTIVE): EFFECTIVE_IMMEDIATELY,
        }),
    )
}
