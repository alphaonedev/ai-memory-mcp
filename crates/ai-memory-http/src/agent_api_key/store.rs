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

use axum::http::StatusCode;
use axum::response::Response;
use serde_json::json;

use crate::db;
use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
use crate::models::{GovernanceLevel, PendingAction};

use super::types::*;

// ---------------------------------------------------------------------------
// Backend-neutral store helpers
//
// Each helper takes the sqlite lock, performs the synchronous call and drops
// the guard before returning, so no `tokio::Mutex` guard is ever held across
// an unrelated `.await` (CONCURRENCY-20).
// ---------------------------------------------------------------------------

/// Enumerate every enrolled `(token_sha256, agent_id)` pair.
pub(crate) async fn load_enrolled(app: &AppState) -> Result<Vec<(String, String)>, String> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return app
            .store
            .list_agent_api_keys()
            .await
            .map_err(|e| e.to_string());
    }
    let lock = app.db.lock().await;
    db::list_agent_api_keys(&lock.0).map_err(|e| e.to_string())
}

/// Whether the TARGET is on the `_agents` roster ([#3535] advisory 1).
///
/// A membership probe with no caller context, matching the seam it calls:
/// `is_registered_agent` is the SAME predicate the governance `Registered`
/// level and every pending-action approver gate consult, and it reads a row
/// that carries no per-row visibility scope — so there is nothing here for an
/// elevated context to buy, and no `for_admin` site is added.
///
/// A read FAILURE is an error, never `false`: this predicate gates a
/// credential mint, and a transient store fault must not be answerable as
/// "the agent does not exist" — nor, by the same token, as "it does".
pub(super) async fn store_target_registered(
    app: &AppState,
    agent_id: &str,
) -> Result<bool, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return app
            .store
            .is_registered_agent(agent_id)
            .await
            .map_err(crate::handlers::store_err_to_response);
    }
    let lock = app.db.lock().await;
    db::is_registered_agent(&lock.0, agent_id)
        .map_err(|e| crate::handlers::errors::handler_error_500(&e))
}

/// Bind `token_sha256` to `agent_id` durably.
///
/// v1.0.0 [#3535] — the outcome is TYPED, because the store no longer
/// re-points a digest that belongs to another agent and the handler has to
/// answer differently for each case (see [`crate::storage::BindApiKeyOutcome`]).
pub(super) async fn store_bind(
    app: &AppState,
    caller: &str,
    agent_id: &str,
    token_sha256: &str,
) -> Result<crate::storage::BindApiKeyOutcome, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(caller.to_string());
        return app
            .store
            .bind_agent_api_key(&ctx, agent_id, token_sha256)
            .await
            .map_err(crate::handlers::store_err_to_response);
    }
    let _ = caller;
    let lock = app.db.lock().await;
    db::bind_agent_api_key(&lock.0, agent_id, token_sha256)
        .map_err(|e| crate::handlers::errors::handler_error_500(&e))
}

/// The ONE answer to "this digest already belongs to someone else".
///
/// Shared by the direct bind and the post-approval apply so the audited
/// outcome and the wire envelope cannot drift apart depending on which path
/// hit the conflict. Nothing was written on either path.
///
/// The FINGERPRINT is audited, unlike the too-short refusal which audits no
/// digest: a rejected too-short candidate is a guess that must not reach the
/// signed chain, whereas a conflicting digest is by definition an ENROLLED
/// key whose fingerprint is already on that chain from its own bind — so
/// recording it correlates the refusal to the binding it protected and
/// discloses nothing new.
pub(super) fn digest_already_bound_response(
    caller: &str,
    endpoint: &'static str,
    agent_id: &str,
    digest: &str,
) -> Response {
    audit(
        caller,
        "refuse",
        endpoint,
        agent_id,
        OUTCOME_TOKEN_ALREADY_BOUND,
        Some(digest),
    );
    no_store(
        StatusCode::CONFLICT,
        json!({
            "error": TOKEN_ALREADY_BOUND,
            (FIELD_KEY_FINGERPRINT): key_fingerprint(digest),
            "message": "this token is already enrolled to a different agent. Nothing was \
                        changed: re-pointing a live bearer credential at another principal \
                        is never an enrolment. Mint a fresh token for this agent, or revoke \
                        the existing binding first.",
        }),
    )
}

/// Revoke every key bound to `agent_id` durably; returns the row count.
pub(super) async fn store_revoke(
    app: &AppState,
    caller: &str,
    agent_id: &str,
) -> Result<usize, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(caller.to_string());
        return app
            .store
            .revoke_agent_api_key(&ctx, agent_id)
            .await
            .map_err(crate::handlers::store_err_to_response);
    }
    let _ = caller;
    let lock = app.db.lock().await;
    db::revoke_agent_api_key(&lock.0, agent_id)
        .map_err(|e| crate::handlers::errors::handler_error_500(&e))
}

/// v1.0.0 [#3529] — revoke every key bound to `agent_id`, but ONLY if that
/// leaves at least one key enrolled somewhere on the deployment.
///
/// This is the ENFORCEMENT point for the "last enrolled key" rule.
/// [`revoke_requires_approval`] runs on a snapshot read in an earlier step, so
/// two concurrent self-revokes by the last two key-holders could each observe
/// the other's key, each decide they were not the last, and both apply —
/// emptying the registry with no second approver ([#1985], [#3474] advisory
/// A1). The store counts and deletes inside ONE transaction, so at most one of
/// them can win and the loser is told to queue instead.
pub(super) async fn store_revoke_unless_last(
    app: &AppState,
    caller: &str,
    agent_id: &str,
) -> Result<crate::storage::RevokeUnlessLastOutcome, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(caller.to_string());
        return app
            .store
            .revoke_agent_api_key_unless_last(&ctx, agent_id)
            .await
            .map_err(crate::handlers::store_err_to_response);
    }
    let _ = caller;
    let lock = app.db.lock().await;
    db::revoke_agent_api_key_unless_last(&lock.0, agent_id)
        .map_err(|e| crate::handlers::errors::handler_error_500(&e))
}

/// Resolve the identity namespace's governance level for this action class.
/// A namespace with no policy resolves to [`GovernanceLevel::Any`] — the
/// pre-existing "no governance configured" posture; the admin gate above is
/// what actually authorizes the call.
pub(super) async fn resolve_level(
    app: &AppState,
    delete_class: bool,
) -> Result<GovernanceLevel, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let policy = app
            .store
            .resolve_governance_policy(IDENTITY_NAMESPACE)
            .await
            .map_err(crate::handlers::store_err_to_response)?;
        return Ok(level_of(policy.as_ref(), delete_class));
    }
    let lock = app.db.lock().await;
    // #4043 — a read fault refuses (postgres parity above); never "no policy".
    let policy = db::resolve_governance_policy(&lock.0, IDENTITY_NAMESPACE).map_err(|e| {
        tracing::error!(error = %e, "identity-namespace governance policy unreadable; refusing (#4043)");
        no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "error": crate::errors::error_codes::STORE_BACKEND_UNAVAILABLE,
                "message": "identity-namespace governance policy could not be read; refusing",
            }),
        )
    })?;
    Ok(level_of(policy.as_ref(), delete_class))
}

/// The action-class level of a resolved policy. `None` (no governance
/// configured for the identity namespace) is [`GovernanceLevel::Any`] — the
/// pre-existing posture; the admin gate is what authorizes the call.
pub(super) fn level_of(
    policy: Option<&crate::models::GovernancePolicy>,
    delete_class: bool,
) -> GovernanceLevel {
    policy.map_or(GovernanceLevel::Any, |p| {
        if delete_class {
            p.core.delete.clone()
        } else {
            p.core.write.clone()
        }
    })
}

/// Queue a `pending_actions` row this module will later apply.
pub(super) async fn store_queue(
    app: &AppState,
    action: crate::models::GovernedAction,
    requested_by: &str,
    payload: &serde_json::Value,
) -> Result<String, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(requested_by.to_string());
        return app
            .store
            .queue_pending_action(
                &ctx,
                action.into(),
                IDENTITY_NAMESPACE,
                None,
                requested_by,
                payload,
            )
            .await
            .map_err(crate::handlers::store_err_to_response);
    }
    let lock = app.db.lock().await;
    db::queue_pending_action(
        &lock.0,
        action,
        IDENTITY_NAMESPACE,
        None,
        requested_by,
        payload,
    )
    .map_err(|e| crate::handlers::errors::handler_error_500(&e))
}

/// Read one pending row.
///
/// Runs as the ADMITTED caller, never as the daemon principal and never with
/// a visibility bypass: `pending_actions` carries no per-row scope, so the
/// elevated context would buy nothing and would add a `for_admin` site a
/// reviewer then has to reason about.
pub(super) async fn store_get_pending(
    app: &AppState,
    caller: &str,
    id: &str,
) -> Result<Option<PendingAction>, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(caller.to_string());
        return app
            .store
            .get_pending(&ctx, id)
            .await
            .map_err(crate::handlers::store_err_to_response);
    }
    let _ = caller;
    let lock = app.db.lock().await;
    db::get_pending_action(&lock.0, id).map_err(|e| crate::handlers::errors::handler_error_500(&e))
}

/// Backend-neutral approval outcome.
pub(super) enum Approval {
    /// The row transitioned to `approved` on this call.
    Approved,
    /// The vote was recorded; a consensus quorum is not yet met.
    AwaitingQuorum { votes: usize, quorum: u32 },
    /// The approver is not eligible (self-approval, unregistered, wrong id).
    Refused(String),
}

/// Apply one approval vote through the SAME approver-eligibility gate every
/// other approval funnel uses — `ApproveSurface::Http`, so the self-approval
/// refusal and the registered-approver requirement are UNCONDITIONAL here
/// (the multi-tenant posture; see `storage::approve_with_approver_type`).
pub(super) async fn store_approve(
    app: &AppState,
    id: &str,
    approver: &str,
) -> Result<Approval, Response> {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(approver.to_string());
        return match app
            .store
            .governance_approve_with_consensus(&ctx, id, approver)
            .await
        {
            Ok(crate::store::ApproveOutcome::Approved) => Ok(Approval::Approved),
            Ok(crate::store::ApproveOutcome::Pending { votes, quorum }) => {
                Ok(Approval::AwaitingQuorum { votes, quorum })
            }
            Ok(crate::store::ApproveOutcome::Rejected(reason)) => Ok(Approval::Refused(reason)),
            Err(e) => Err(crate::handlers::store_err_to_response(e)),
        };
    }
    let lock = app.db.lock().await;
    match db::approve_with_approver_type(&lock.0, id, approver, db::ApproveSurface::Http) {
        Ok(db::ApproveOutcome::Approved) => Ok(Approval::Approved),
        Ok(db::ApproveOutcome::Pending { votes, quorum }) => {
            Ok(Approval::AwaitingQuorum { votes, quorum })
        }
        Ok(db::ApproveOutcome::Rejected(reason)) => Ok(Approval::Refused(reason)),
        Ok(db::ApproveOutcome::NotFound) => Ok(Approval::Refused(
            crate::errors::msg::pending_action_not_found(id),
        )),
        Err(e) => Err(crate::handlers::errors::handler_error_500(&e)),
    }
}

// ---------------------------------------------------------------------------
// Live-registry maintenance
// ---------------------------------------------------------------------------

/// How the LIVE registry moves after a durable credential write.
///
/// Not `Copy`/`Clone`: a `Bind` owns its one-shot ticket (#9302 r1).
#[derive(Debug)]
pub(super) enum RegistryChange<'a> {
    /// A bind of `digest` to `agent`. `ticket` MUST have been taken BEFORE the
    /// durable bind was written (#4066): the optimistic insert is only safe if
    /// no revoke was published in between.
    Bind {
        ticket: crate::handlers::identity_binding::LoadTicket,
        digest: &'a str,
        agent: &'a str,
    },
    /// Every key bound to this agent was durably revoked.
    RevokeAgent(&'a str),
}

/// Bounded re-reads when an authoritative load keeps being overtaken by other
/// credential writes. Past it the background refresh converges; the map the
/// mutations published is already correct for every write they reflect.
pub(super) const REFRESH_ATTEMPTS: usize = 3;

/// Move the LIVE registry after a durable write, then re-read authoritatively.
///
/// The steps are ordered so the SAFE direction lands first and cannot be lost
/// to a read failure or a concurrent refresh:
///
/// * a revoke NARROWS the published map with an atomic transform
///   ([`crate::handlers::identity_binding::EnrolledAgentKeys::mutate`]) before
///   anything else runs, so the revoked credential stops authenticating on
///   the very next request even if the store is then unreachable. The
///   transform bumps the registry's mutation epoch, so any refresh whose read
///   began before it — the background loop's or another handler's — is
///   discarded instead of re-publishing the revoked key (#4066);
/// * a bind WIDENS it only after the durable row exists, and only if no other
///   mutation was published since the bind's pre-write ticket — otherwise
///   the insert could re-arm a key a racing revoke already removed, so it is
///   skipped and the authoritative re-read below decides.
///
/// The authoritative re-read goes through
/// [`crate::handlers::identity_binding::refresh_agent_keys`], which keeps the
/// last known snapshot on a failed read rather than installing an empty map —
/// installing empty would silently disarm the identity gate ([#3418]).
pub(super) async fn refresh_registry(app: &AppState, change: RegistryChange<'_>) {
    let registry = &app.enrolled_agent_keys;
    match change {
        RegistryChange::RevokeAgent(agent) => {
            registry.mutate_internal(|map| map.retain(|_, bound| bound != agent));
        }
        RegistryChange::Bind {
            ticket,
            digest,
            agent,
        } => {
            // `None` means a mutation landed since the pre-write ticket; the
            // authoritative re-read below then decides (#4066).
            let _ = registry.mutate_if_current(ticket, |map| {
                map.insert(digest.to_string(), agent.to_string());
            });
        }
    }
    for _ in 0..REFRESH_ATTEMPTS {
        let outcome =
            crate::handlers::identity_binding::refresh_agent_keys_internal(registry, || {
                load_enrolled(app)
            })
            .await;
        if !matches!(
            outcome,
            crate::handlers::identity_binding::AgentKeyRefresh::Superseded(_)
        ) {
            break;
        }
    }
}
