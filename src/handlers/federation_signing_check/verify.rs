// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Federation enrollment-policy predicates, canonical GET bytes, and
//! post-key-resolution signature verification matrices.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use ed25519_dalek::VerifyingKey;
use serde_json::json;

use crate::federation::signing as fed_signing;

use super::nonce::{self, NonceAuthority};

/// v0.7.0 #791 — verify the `X-Memory-Sig` header against the raw
/// body bytes the receiver observed. Returns `Some(Response)` to
/// short-circuit with a 401 when verification is required and fails;
/// `None` when verification passed OR the receiver is opted out via
/// `AI_MEMORY_FED_REQUIRE_SIG=0`.
///
/// **Enforcement matrix** (with `AI_MEMORY_FED_REQUIRE_SIG=1`, the
/// v0.7.0 default):
///
/// | sig header | key enrolled | outcome                              |
/// |------------|--------------|--------------------------------------|
/// | present    | yes          | verify; refuse on bad sig            |
/// | present    | no           | refuse (cannot verify untrusted sig) |
/// | absent     | yes          | refuse (enrolled peer must sign)     |
/// | absent     | no           | allow + WARN (degraded permissive)   |
///
/// The "neither side enrolled" allow-with-warn arm keeps an
/// unenrolled federation pair operational while the strict-deny
/// arms fire once an operator enrols a peer key.
/// `AI_MEMORY_FED_REQUIRE_SIG=0` bypasses every branch.
pub(super) async fn verify_push_signature_with_key(
    route: &str,
    sig_header: Option<&str>,
    nonce_header: Option<&str>,
    body_bytes: &[u8],
    peer_id: Option<&str>,
    pubkey: Option<&VerifyingKey>,
    nonce_authority: &NonceAuthority<'_>,
) -> Option<Response> {
    match (sig_header, pubkey) {
        (Some(sig), Some(pk)) => {
            // v0.7.0 #922 — nonce-bound signature verify when nonce
            // header is present; legacy body-only verify otherwise.
            let verify_result = if let Some(nonce) = nonce_header {
                fed_signing::verify_header_with_nonce(Some(sig), body_bytes, nonce, pk)
            } else {
                fed_signing::verify_header(Some(sig), body_bytes, pk)
            };
            if let Err(e) = verify_result {
                tracing::warn!(
                    target: crate::federation::SIGNING_TRACE_TARGET,
                    tag = e.tag(),
                    peer_id = %peer_id.unwrap_or(""),
                    remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_SIG,
                    "sync_push: X-Memory-Sig verification failed"
                );
                return Some(
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({
                            "error": e.tag(),
                            "note": crate::handlers::federation_wire_notes::wire::SIG_INVALID,
                        })),
                    )
                        .into_response(),
                );
            }
            nonce::nonce_freshness_gate(route, nonce_header, pk, peer_id, nonce_authority).await
        }
        (Some(_), None) => {
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                peer_id = %peer_id.unwrap_or(""),
                remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_SIG,
                "sync_push: X-Memory-Sig present but no enrolled public key for peer-id"
            );
            Some(
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": "x_memory_sig_no_enrolled_key",
                        "note": crate::handlers::federation_wire_notes::wire::SIG_NO_ENROLLED_KEY,
                    })),
                )
                    .into_response(),
            )
        }
        (None, Some(_)) => {
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                peer_id = %peer_id.unwrap_or(""),
                remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_SIG,
                "sync_push: enrolled peer omitted X-Memory-Sig header"
            );
            Some(
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": fed_signing::VerifyError::Missing.tag(),
                        "note": crate::handlers::federation_wire_notes::wire::SIG_MISSING,
                    })),
                )
                    .into_response(),
            )
        }
        (None, None) => {
            // v0.7.0 #1088 (SR-1 #3, MEDIUM) — fail-CLOSED on
            // unenrolled-peer attribution spoofing. v0.8.0 #1789 flipped
            // the secure default ON: enrollment is REQUIRED by default,
            // and the companion escape hatch
            // `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS=1` opens a rollout
            // window that accepts unenrolled peers on this SAME arm.
            // 5-agent vote (memory `4d3ea1c5`) fixed the flip.
            if require_peer_enrollment_enabled() && !allow_unenrolled_peers_enabled() {
                tracing::warn!(
                    target: crate::federation::SIGNING_TRACE_TARGET,
                    peer_id = %peer_id.unwrap_or(""),
                    remediation = crate::handlers::federation_wire_notes::remediation::PEER_ENROLLMENT,
                    "sync_push: refusing unenrolled peer-id (peer enrollment required, v0.8 secure default #1789)"
                );
                return Some(
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({
                            "error": "peer_not_enrolled",
                            "note": crate::handlers::federation_wire_notes::wire::PEER_NOT_ENROLLED,
                        })),
                    )
                        .into_response(),
                );
            }
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                peer_id = %peer_id.unwrap_or(""),
                "sync_push: unsigned (no enrolled key for peer-id) — strict enforcement skipped"
            );
            None
        }
    }
}

pub(crate) use crate::federation::peer_enrollment_policy::{
    ALLOW_UNENROLLED_PEERS_ENV, REQUIRE_PEER_ENROLLMENT_ENV, allow_unenrolled_peers_enabled,
    allow_unenrolled_peers_value_enabled, peer_enrollment_value_enabled,
    require_peer_enrollment_enabled,
};

// ---------------------------------------------------------------------------
// #1031 (Agent-5 #2) — verify per-message signature on GET /sync/since
// ---------------------------------------------------------------------------
//
// Pre-#1031 `/sync/since` accepted `X-Peer-Id` without ever verifying a
// signature, so an attacker who cleared api-key middleware or rode the
// mTLS bypass at `transport.rs:644` could spoof `X-Peer-Id` and project
// every `federation_share=true` row PLUS every `scope=private` row
// owned by the spoofed peer — the visibility gate (`is_visible_to_caller`)
// trusted the spoofed header as the caller identity.
//
// The fix mirrors `/sync/push`: require an `X-Memory-Sig` over canonical
// GET-request bytes binding `method + path + canonical-query`, and
// chain through the same `FederationNonceCache` for replay protection.
// Canonical bytes:
//
//   "GET" || 0x0A || super::routes::SYNC_SINCE || 0x0A || canonical_query
//
// where `canonical_query` is the request's raw query string verbatim
// (the caller fixes the param ordering before signing — a future
// hardening can normalise + sort, but stability of the
// signer-vs-verifier byte stream is the load-bearing property right
// now). The same enforcement matrix that gates `/sync/push` applies:
// `AI_MEMORY_FED_REQUIRE_SIG=1` (v0.7.0 default) enforces; `=0` reverts
// to v0.6.x permissive for peer-rollout windows.

/// v0.7.0 #1031 — build canonical bytes for a federation GET request.
///
/// `method` is uppercased (`"GET"`); `path` is the request URI's path
/// component verbatim; `query` is the request's raw query string
/// (without the leading `?`). The three components are joined by
/// `0x0A` (newline) so a downstream verifier reproduces the same
/// byte stream from the routing layer's `Method` + `Uri` extractors
/// without re-parsing.
#[must_use]
pub(in crate::handlers) fn canonical_get_bytes(method: &str, path: &str, query: &str) -> Vec<u8> {
    // #2290 — delegate to the federation-signing SSOT so the receiver
    // verifier and every outbound catch-up client sign/verify byte-identical
    // canonical bytes (they cannot drift).
    fed_signing::canonical_get_bytes(method, path, query)
}

/// What [`super::verify_get_signature_or_reject`] established about a request it
/// let through (#9596).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::handlers) enum GetSignatureOutcome {
    /// `X-Memory-Sig` verified against the enrolled key of the asserted
    /// `X-Peer-Id`: the request is authenticated as that peer.
    Verified,
    /// The gate allowed the request without verifying a signature
    /// (`AI_MEMORY_FED_REQUIRE_SIG=0`, or the unenrolled-peer rollout arm):
    /// the asserted `X-Peer-Id` is NOT authenticated by this gate.
    Unverified,
}

/// v0.7.0 #1031 — verify an `X-Memory-Sig` header against the
/// canonical GET-request bytes and apply the nonce-freshness gate.
///
/// Returns `Err(Response)` to short-circuit the handler with a 401
/// when verification is required and fails; `Ok(..)` when verification
/// passed OR the receiver opted out via `AI_MEMORY_FED_REQUIRE_SIG=0`.
///
/// Wire shape mirrors `/sync/push`:
///   - `X-Memory-Sig: ed25519=<b64>` — signature over
///     `canonical_get_bytes(method, path, query) || 0x00 || X-Memory-Nonce`
///   - `X-Memory-Nonce: <opaque>` — per-message freshness token
///   - `X-Peer-Id: <peer>` — identifies which enrolled key to verify against
///
/// Enforcement matrix matches `verify_signature_or_reject`:
///
/// | sig header | nonce | key enrolled | outcome                              |
/// |------------|-------|--------------|--------------------------------------|
/// | present    | any   | yes          | verify; refuse on bad sig            |
/// | present    | any   | no           | refuse (cannot verify untrusted sig) |
/// | absent     | any   | yes          | refuse (enrolled peer must sign)     |
/// | absent     | any   | no           | allow + WARN (degraded permissive)   |
///
/// The "neither side enrolled" allow-with-warn arm keeps an
/// unenrolled federation pair operational while the strict-deny
/// arms fire once an operator enrols a peer key.
/// `AI_MEMORY_FED_REQUIRE_SIG=0` bypasses every branch (mirrors the
/// `/sync/push` env-var posture).
///
/// #9596 — `Ok` says WHAT the gate established, so a caller that keys
/// durable state on the peer can tell a verified peer from a request the
/// gate merely let through: [`GetSignatureOutcome::Verified`] only on the
/// arms where `X-Memory-Sig` verified against the enrolled key of
/// `peer_id`, [`GetSignatureOutcome::Unverified`] on the bypass and the
/// degraded-permissive arms. `Err` carries the refusal to return as is.
pub(super) async fn verify_get_signature_with_key(
    route: &str,
    method: &str,
    path: &str,
    query: &str,
    sig_header: Option<&str>,
    nonce_header: Option<&str>,
    peer_id: Option<&str>,
    pubkey: Option<&VerifyingKey>,
    nonce_authority: &NonceAuthority<'_>,
) -> Result<GetSignatureOutcome, Response> {
    let canonical = canonical_get_bytes(method, path, query);

    match (sig_header, pubkey) {
        (Some(sig), Some(pk)) => {
            let verify_result = if let Some(nonce) = nonce_header {
                fed_signing::verify_header_with_nonce(Some(sig), &canonical, nonce, pk)
            } else {
                fed_signing::verify_header(Some(sig), &canonical, pk)
            };
            if let Err(e) = verify_result {
                tracing::warn!(
                    target: crate::federation::SIGNING_TRACE_TARGET,
                    tag = e.tag(),
                    peer_id = %peer_id.unwrap_or(""),
                    remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_SIG,
                    "sync_since: X-Memory-Sig verification failed"
                );
                return Err((
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": e.tag(),
                        "note": crate::handlers::federation_wire_notes::wire::SIG_INVALID,
                    })),
                )
                    .into_response());
            }
            match nonce::nonce_freshness_gate(route, nonce_header, pk, peer_id, nonce_authority)
                .await
            {
                Some(refusal) => Err(refusal),
                None => Ok(GetSignatureOutcome::Verified),
            }
        }
        (Some(_), None) => {
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                peer_id = %peer_id.unwrap_or(""),
                remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_SIG,
                "sync_since: X-Memory-Sig present but no enrolled public key for peer-id (#1031)"
            );
            Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "x_memory_sig_no_enrolled_key",
                    "note": crate::handlers::federation_wire_notes::wire::SIG_NO_ENROLLED_KEY,
                })),
            )
                .into_response())
        }
        (None, Some(_)) => {
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                peer_id = %peer_id.unwrap_or(""),
                remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_SIG,
                "sync_since: enrolled peer omitted X-Memory-Sig header (#1031)"
            );
            Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": fed_signing::VerifyError::Missing.tag(),
                    "note": crate::handlers::federation_wire_notes::wire::SIG_MISSING,
                })),
            )
                .into_response())
        }
        (None, None) => {
            // v0.7.0 #1088 — same fail-CLOSED arm as
            // `verify_signature_or_reject`. v0.8.0 #1789 flipped the
            // secure default ON: enrollment is REQUIRED by default, and
            // the companion escape hatch
            // `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS=1` opens a rollout
            // window that accepts unenrolled peers on this SAME arm.
            // 5-agent vote (memory `4d3ea1c5`) fixed the flip.
            if require_peer_enrollment_enabled() && !allow_unenrolled_peers_enabled() {
                tracing::warn!(
                    target: crate::federation::SIGNING_TRACE_TARGET,
                    peer_id = %peer_id.unwrap_or(""),
                    remediation = crate::handlers::federation_wire_notes::remediation::PEER_ENROLLMENT,
                    "sync_since: refusing unenrolled peer-id (peer enrollment required, v0.8 secure default #1789)"
                );
                return Err((
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": "peer_not_enrolled",
                        "note": crate::handlers::federation_wire_notes::wire::PEER_NOT_ENROLLED,
                    })),
                )
                    .into_response());
            }
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                peer_id = %peer_id.unwrap_or(""),
                "sync_since: unsigned (no enrolled key for peer-id) — strict enforcement skipped"
            );
            Ok(GetSignatureOutcome::Unverified)
        }
    }
}
