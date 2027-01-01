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
use sha2::{Digest as _, Sha256};

use crate::federation::signing as fed_signing;

use super::nonce::{self, NonceAuthority};

/// `#10521` Phase 3 — resolved enrolled verifying key material for an inbound
/// federation peer (`Ed25519`, `MlDsa87`, or `Hybrid`), sourced from a
/// verified `v2=` `SuiteTaggedCredential`, a `v1` `SignedCredential`, or
/// per-peer `.pub` / `.mldsa87.pub` files on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedPeerKey {
    /// Classical Ed25519 verifying key.
    Ed25519(VerifyingKey),
    /// Post-quantum FIPS 204 ML-DSA-87 raw public key (2,592 bytes).
    MlDsa87(Vec<u8>),
    /// Hybrid strict-AND Ed25519 + ML-DSA-87 verifying keys.
    Hybrid {
        /// Classical Ed25519 verifying key.
        ed25519: VerifyingKey,
        /// Post-quantum ML-DSA-87 raw public key (2,592 bytes).
        mldsa87: Vec<u8>,
    },
}

impl ResolvedPeerKey {
    /// Borrow as [`fed_signing::PeerVerifyingKey`] for enrolled-suite
    /// `X-Memory-Sig` verification (with anti-downgrade enforcement).
    #[must_use]
    pub fn as_peer_verifying_key(&self) -> fed_signing::PeerVerifyingKey<'_> {
        match self {
            Self::Ed25519(vk) => fed_signing::PeerVerifyingKey::Ed25519(vk),
            Self::MlDsa87(pq) => fed_signing::PeerVerifyingKey::MlDsa87(pq.as_slice()),
            Self::Hybrid { ed25519, mldsa87 } => fed_signing::PeerVerifyingKey::Hybrid {
                ed25519,
                mldsa87: mldsa87.as_slice(),
            },
        }
    }

    /// 32-byte verifying-key binding for `NonceClaimKey::for_verifying_key`:
    /// preserves the exact 32-byte Ed25519 public key for classical & hybrid
    /// peers, and derives a deterministic SHA-256 fingerprint for pure ML-DSA-87.
    #[must_use]
    pub fn nonce_key_bytes(&self) -> [u8; 32] {
        match self {
            Self::Ed25519(vk) | Self::Hybrid { ed25519: vk, .. } => vk.to_bytes(),
            Self::MlDsa87(pq) => {
                let mut h = Sha256::new();
                h.update(b"ai-memory/fed-nonce-key/mldsa87/v1\0");
                h.update(pq);
                h.finalize().into()
            }
        }
    }

    /// Return the classical Ed25519 key when present (legacy helper compatibility).
    #[must_use]
    pub fn ed25519_key(&self) -> Option<VerifyingKey> {
        match self {
            Self::Ed25519(vk) | Self::Hybrid { ed25519: vk, .. } => Some(*vk),
            Self::MlDsa87(_) => None,
        }
    }
}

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
fn default_replay_response() -> Response {
    const ERR_NONCE_REPLAY: &str = "x_memory_nonce_replay";
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": ERR_NONCE_REPLAY,
            "note": crate::handlers::federation_wire_notes::wire::SIG_INVALID,
        })),
    )
        .into_response()
}

pub(super) async fn verify_push_signature_with_key(
    route: &str,
    sig_header: Option<&str>,
    nonce_header: Option<&str>,
    body_bytes: &[u8],
    peer_id: Option<&str>,
    pubkey: Option<&ResolvedPeerKey>,
    nonce_authority: &NonceAuthority<'_>,
) -> Result<GetSignatureOutcome, Response> {
    use ai_memory_core::trust_kernel::federation_authz::{
        PushSigOutcome, evaluate_push_sig_matrix,
    };
    let (sig_valid, sig_err_tag, nonce_rejection) = match (sig_header, pubkey) {
        (Some(sig), Some(pk)) => {
            // v0.7.0 #922 + #10521 Phase 3 — nonce-bound signature verify
            // enforcing enrolled-suite authority (`Ed25519` / `MlDsa87` / `Hybrid`).
            let enrolled = pk.as_peer_verifying_key();
            let verify_result = if let Some(nonce) = nonce_header {
                fed_signing::verify_header_with_nonce_for_enrolled(
                    Some(sig),
                    body_bytes,
                    nonce,
                    enrolled,
                )
            } else {
                fed_signing::verify_header_for_enrolled(Some(sig), body_bytes, enrolled)
            };
            match verify_result {
                Ok(()) => {
                    let nonce_key = pk.nonce_key_bytes();
                    let rej = nonce::nonce_freshness_gate(
                        route,
                        nonce_header,
                        &nonce_key,
                        peer_id,
                        nonce_authority,
                    )
                    .await;
                    (true, None, rej)
                }
                Err(e) => (false, Some(e.tag()), None),
            }
        }
        _ => (false, None, None),
    };

    match evaluate_push_sig_matrix(
        sig_header.is_some(),
        pubkey.is_some(),
        sig_valid,
        nonce_rejection.is_none(),
    ) {
        PushSigOutcome::Verified => Ok(GetSignatureOutcome::Verified),
        PushSigOutcome::RefuseInvalidSig => {
            let tag = sig_err_tag.unwrap_or(fed_signing::VerifyError::BadSignature.tag());
            const M_VER_01: &str = "sync_push: X-Memory-Sig verification failed";
            tracing::warn!(target: crate::federation::SIGNING_TRACE_TARGET, tag = tag, peer_id = %peer_id.unwrap_or(""), remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_SIG, "{M_VER_01}");
            Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": tag,
                    "note": crate::handlers::federation_wire_notes::wire::SIG_INVALID,
                })),
            )
                .into_response())
        }
        PushSigOutcome::RefuseReplay => {
            Err(nonce_rejection.unwrap_or_else(default_replay_response))
        }
        PushSigOutcome::RefuseNoEnrolledKey => {
            const M_VER_02: &str =
                "sync_push: X-Memory-Sig present but no enrolled public key for peer-id";
            tracing::warn!(target: crate::federation::SIGNING_TRACE_TARGET, peer_id = %peer_id.unwrap_or(""), remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_SIG, "{M_VER_02}");
            Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "x_memory_sig_no_enrolled_key",
                    "note": crate::handlers::federation_wire_notes::wire::SIG_NO_ENROLLED_KEY,
                })),
            )
                .into_response())
        }
        PushSigOutcome::RefuseMissingSig => {
            const M_VER_03: &str = "sync_push: enrolled peer omitted X-Memory-Sig header";
            tracing::warn!(target: crate::federation::SIGNING_TRACE_TARGET, peer_id = %peer_id.unwrap_or(""), remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_SIG, "{M_VER_03}");
            Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": fed_signing::VerifyError::Missing.tag(),
                    "note": crate::handlers::federation_wire_notes::wire::SIG_MISSING,
                })),
            )
                .into_response())
        }
        PushSigOutcome::DegradedAllowUnenrolled => {
            if require_peer_enrollment_enabled() && !allow_unenrolled_peers_enabled() {
                const M_VER_04: &str = "sync_push: refusing unenrolled peer-id (peer enrollment required, v0.8 secure default #1789)";
                tracing::warn!(target: crate::federation::SIGNING_TRACE_TARGET, peer_id = %peer_id.unwrap_or(""), remediation = crate::handlers::federation_wire_notes::remediation::PEER_ENROLLMENT, "{M_VER_04}");
                return Err((
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": "peer_not_enrolled",
                        "note": crate::handlers::federation_wire_notes::wire::PEER_NOT_ENROLLED,
                    })),
                )
                    .into_response());
            }
            const M_VER_05: &str =
                "sync_push: unsigned (no enrolled key for peer-id) — strict enforcement skipped";
            tracing::warn!(target: crate::federation::SIGNING_TRACE_TARGET, peer_id = %peer_id.unwrap_or(""), "{M_VER_05}");
            Ok(GetSignatureOutcome::Unverified)
        }
    }
}

pub use crate::federation::peer_enrollment_policy::{
    ALLOW_UNENROLLED_PEERS_ENV, REQUIRE_PEER_ENROLLMENT_ENV, allow_unenrolled_peers_enabled,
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
pub(crate) fn canonical_get_bytes(method: &str, path: &str, query: &str) -> Vec<u8> {
    // #2290 — delegate to the federation-signing SSOT so the receiver
    // verifier and every outbound catch-up client sign/verify byte-identical
    // canonical bytes (they cannot drift).
    fed_signing::canonical_get_bytes(method, path, query)
}

/// What [`super::verify_get_signature_or_reject`] established about a request it
/// let through (#9596).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GetSignatureOutcome {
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
    pubkey: Option<&ResolvedPeerKey>,
    nonce_authority: &NonceAuthority<'_>,
) -> Result<GetSignatureOutcome, Response> {
    use ai_memory_core::trust_kernel::federation_authz::{
        PushSigOutcome, evaluate_push_sig_matrix,
    };
    let canonical = canonical_get_bytes(method, path, query);

    let (sig_valid, sig_err_tag, nonce_rejection) = match (sig_header, pubkey) {
        (Some(sig), Some(pk)) => {
            let enrolled = pk.as_peer_verifying_key();
            let verify_result = if let Some(nonce) = nonce_header {
                fed_signing::verify_header_with_nonce_for_enrolled(
                    Some(sig),
                    &canonical,
                    nonce,
                    enrolled,
                )
            } else {
                fed_signing::verify_header_for_enrolled(Some(sig), &canonical, enrolled)
            };
            match verify_result {
                Ok(()) => {
                    let nonce_key = pk.nonce_key_bytes();
                    let rej = nonce::nonce_freshness_gate(
                        route,
                        nonce_header,
                        &nonce_key,
                        peer_id,
                        nonce_authority,
                    )
                    .await;
                    (true, None, rej)
                }
                Err(e) => (false, Some(e.tag()), None),
            }
        }
        _ => (false, None, None),
    };

    match evaluate_push_sig_matrix(
        sig_header.is_some(),
        pubkey.is_some(),
        sig_valid,
        nonce_rejection.is_none(),
    ) {
        PushSigOutcome::Verified => Ok(GetSignatureOutcome::Verified),
        PushSigOutcome::RefuseInvalidSig => {
            let tag = sig_err_tag.unwrap_or(fed_signing::VerifyError::BadSignature.tag());
            const M_VER_06: &str = "sync_since: X-Memory-Sig verification failed";
            tracing::warn!(target: crate::federation::SIGNING_TRACE_TARGET, tag = tag, peer_id = %peer_id.unwrap_or(""), remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_SIG, "{M_VER_06}");
            Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": tag,
                    "note": crate::handlers::federation_wire_notes::wire::SIG_INVALID,
                })),
            )
                .into_response())
        }
        PushSigOutcome::RefuseReplay => {
            Err(nonce_rejection.unwrap_or_else(default_replay_response))
        }
        PushSigOutcome::RefuseNoEnrolledKey => {
            const M_VER_07: &str =
                "sync_since: X-Memory-Sig present but no enrolled public key for peer-id (#1031)";
            tracing::warn!(target: crate::federation::SIGNING_TRACE_TARGET, peer_id = %peer_id.unwrap_or(""), remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_SIG, "{M_VER_07}");
            Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "x_memory_sig_no_enrolled_key",
                    "note": crate::handlers::federation_wire_notes::wire::SIG_NO_ENROLLED_KEY,
                })),
            )
                .into_response())
        }
        PushSigOutcome::RefuseMissingSig => {
            const M_VER_08: &str = "sync_since: enrolled peer omitted X-Memory-Sig header (#1031)";
            tracing::warn!(target: crate::federation::SIGNING_TRACE_TARGET, peer_id = %peer_id.unwrap_or(""), remediation = crate::handlers::federation_wire_notes::remediation::REQUIRE_SIG, "{M_VER_08}");
            Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": fed_signing::VerifyError::Missing.tag(),
                    "note": crate::handlers::federation_wire_notes::wire::SIG_MISSING,
                })),
            )
                .into_response())
        }
        PushSigOutcome::DegradedAllowUnenrolled => {
            if require_peer_enrollment_enabled() && !allow_unenrolled_peers_enabled() {
                const M_VER_09: &str = "sync_since: refusing unenrolled peer-id (peer enrollment required, v0.8 secure default #1789)";
                tracing::warn!(target: crate::federation::SIGNING_TRACE_TARGET, peer_id = %peer_id.unwrap_or(""), remediation = crate::handlers::federation_wire_notes::remediation::PEER_ENROLLMENT, "{M_VER_09}");
                return Err((
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": "peer_not_enrolled",
                        "note": crate::handlers::federation_wire_notes::wire::PEER_NOT_ENROLLED,
                    })),
                )
                    .into_response());
            }
            const M_VER_10: &str =
                "sync_since: unsigned (no enrolled key for peer-id) — strict enforcement skipped";
            tracing::warn!(target: crate::federation::SIGNING_TRACE_TARGET, peer_id = %peer_id.unwrap_or(""), "{M_VER_10}");
            Ok(GetSignatureOutcome::Unverified)
        }
    }
}
