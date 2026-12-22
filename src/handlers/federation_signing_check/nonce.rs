// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Durable federation nonce authority and freshness gate (#9192).

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use ed25519_dalek::VerifyingKey;
use serde_json::json;

use crate::federation::signing as fed_signing;

/// #9192 (C2 + C3) — the durable store that decides a verified federation
/// nonce, with the bounded cache in front of it. PostgreSQL daemons claim
/// through `app.store` (the table every sibling daemon shares); sqlite
/// daemons claim through `app.db` (the file every handle on it shares).
/// There is no constructor without a store, so nothing can admit a nonce
/// from memory alone.
pub(crate) struct NonceAuthority<'a> {
    cache: &'a crate::identity::replay::FederationNonceCache,
    backend: NonceBackend<'a>,
}

enum NonceBackend<'a> {
    Sqlite(&'a super::super::Db),
    #[cfg(feature = "sal")]
    Store(&'a dyn crate::store::MemoryStore),
}

impl<'a> NonceAuthority<'a> {
    /// The authority of a running daemon: its own cache over its own store.
    #[must_use]
    pub(crate) fn for_app(app: &'a super::super::AppState) -> Self {
        #[cfg(feature = "sal")]
        if matches!(app.storage_backend, super::super::StorageBackend::Postgres) {
            return Self {
                cache: &app.federation_nonce_cache,
                backend: NonceBackend::Store(app.store.as_ref()),
            };
        }
        Self {
            cache: &app.federation_nonce_cache,
            backend: NonceBackend::Sqlite(&app.db),
        }
    }

    /// A sqlite authority over an explicit handle (unit tests).
    #[cfg(test)]
    pub(crate) fn sqlite(
        cache: &'a crate::identity::replay::FederationNonceCache,
        db: &'a super::super::Db,
    ) -> Self {
        Self {
            cache,
            backend: NonceBackend::Sqlite(db),
        }
    }

    /// Claim `key`: `Fresh` exactly once per key lifetime, `Replay` after,
    /// `Unavailable` when the store cannot decide. Cancel-safe: the sqlite
    /// arm runs synchronously once the handle is held, and the store arm
    /// fills the cache only after the store answered.
    pub(crate) async fn claim(
        &self,
        key: &crate::identity::replay::NonceClaimKey,
    ) -> crate::identity::replay::ReplayDecision {
        match self.backend {
            NonceBackend::Sqlite(db) => {
                let lock = db.lock().await;
                self.cache.check_with_conn(&lock.0, key)
            }
            #[cfg(feature = "sal")]
            NonceBackend::Store(store) => {
                crate::store::identity_sal::federation_nonce_check_store(&self.cache, store, key)
                    .await
            }
        }
    }
}

/// #9192 — refuse an `X-Memory-Nonce` longer than
/// [`crate::identity::replay::FEDERATION_NONCE_MAX_BYTES`] before any
/// signature work, so an oversize header costs no verify and no row.
pub(super) fn nonce_oversize_refusal(
    route: &str,
    nonce_header: Option<&str>,
    peer_id: Option<&str>,
) -> Option<Response> {
    let nonce = nonce_header?;
    crate::identity::replay::check_nonce_len(nonce)
        .ok()
        .map_or_else(
            || {
                tracing::warn!(
                    target: crate::federation::SIGNING_TRACE_TARGET,
                    tag = fed_signing::VerifyError::NonceOversize.tag(),
                    peer_id = %peer_id.unwrap_or(""),
                    nonce_len = nonce.len(),
                    "{route}: X-Memory-Nonce over the receiver bound refused"
                );
                Some(
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({
                            "error": fed_signing::VerifyError::NonceOversize.tag(),
                            "note": crate::handlers::federation_wire_notes::wire::NONCE_OVERSIZE,
                        })),
                    )
                        .into_response(),
                )
            },
            |()| None,
        )
}

/// #9192 — the response for a nonce the store could not decide (C3): 503,
/// never a replay 401 and never an admission.
fn nonce_store_unavailable_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({
            "error": crate::handlers::federation_wire_notes::wire::NONCE_STORE_UNAVAILABLE_ERROR,
            "note": crate::handlers::federation_wire_notes::wire::NONCE_STORE_UNAVAILABLE,
        })),
    )
        .into_response()
}

/// #9192 — the nonce-freshness gate shared by `/sync/push` and the signed
/// `GET /sync/since`, run only AFTER the signature verified against `pk`.
/// One namespace per verifying key (Ruling R): both routes claim in it.
pub(super) async fn nonce_freshness_gate(
    route: &str,
    nonce_header: Option<&str>,
    pk: &VerifyingKey,
    peer_id: Option<&str>,
    authority: &NonceAuthority<'_>,
) -> Option<Response> {
    use crate::identity::replay::{NonceClaimKey, ReplayDecision};
    let pid = peer_id.unwrap_or("");
    let Some(nonce) = nonce_header.filter(|n| !n.is_empty()) else {
        if fed_signing::require_nonce() {
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                tag = fed_signing::VerifyError::NonceMissing.tag(),
                peer_id = %pid,
                remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_NONCE,
                "{route}: X-Memory-Nonce header absent — strict refusal"
            );
            return Some(
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": fed_signing::VerifyError::NonceMissing.tag(),
                        "note": crate::handlers::federation_wire_notes::wire::NONCE_MISSING,
                    })),
                )
                    .into_response(),
            );
        }
        tracing::warn!(
            target: crate::federation::SIGNING_TRACE_TARGET,
            peer_id = %pid,
            "{route}: X-Memory-Nonce absent — permissive, accepting"
        );
        return None;
    };
    let Ok(key) = NonceClaimKey::for_verifying_key(pk.as_bytes(), pid, nonce) else {
        // Unreachable after `nonce_oversize_refusal` and the empty filter;
        // refuse rather than admit if the bounds ever drift apart.
        return nonce_oversize_refusal(route, Some(nonce), peer_id)
            .or_else(|| Some(nonce_store_unavailable_response()));
    };
    match authority.claim(&key).await {
        ReplayDecision::Fresh => None,
        ReplayDecision::Replay => {
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                tag = fed_signing::VerifyError::ReplayedNonce.tag(),
                peer_id = %pid,
                remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_NONCE,
                "{route}: X-Memory-Nonce replay detected"
            );
            Some(
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": fed_signing::VerifyError::ReplayedNonce.tag(),
                        "note": crate::handlers::federation_wire_notes::wire::NONCE_REPLAY,
                    })),
                )
                    .into_response(),
            )
        }
        ReplayDecision::Unavailable => Some(nonce_store_unavailable_response()),
    }
}
