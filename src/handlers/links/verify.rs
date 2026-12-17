// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

//! ≤600-LOC target.
//!
//! Functions in this module:
//!   - `verify_link_handler`    (POST   /api/v1/links/verify)
//!   - `create_link`            (POST   /api/v1/links)
//!   - `delete_link`            (DELETE /api/v1/links)
//!   - `get_links`              (GET    /api/v1/links/{id})

#![allow(clippy::too_many_lines)]

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use serde::Deserialize;
use serde_json::json;

#[cfg(feature = "sal")]
use crate::identity::sentinels;
use crate::validate;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::store_err_to_response;

/// JSON body for `POST /api/v1/links/verify`.
///
/// Either `source_id` (with optional `target_id`) OR `link_id` MUST be
/// supplied. `link_id` on every adapter is the canonical
/// `source_id|target_id|relation` triple — the trait does not expose a
/// rowid surface for links.
#[derive(Debug, Deserialize)]
pub struct VerifyLinkBody {
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub link_id: Option<String>,
    /// v0.7.0 H5 (round-2) — caller-supplied anti-replay nonce.
    /// Expected to be a fresh UUID v4 per verify call. The handler
    /// hashes `(canonical_link_id, verification_nonce)` into a 32-byte
    /// SHA-256 fingerprint and rejects exact-repeat tuples with 409
    /// Conflict. When `[verify] require_nonce = true` is set, missing
    /// nonces produce 400 Bad Request; otherwise a deprecation WARN
    /// is logged and the verify proceeds. See
    /// [`crate::identity::replay`] for the LRU memory bound.
    #[serde(default)]
    pub verification_nonce: Option<String>,
}

/// #2032 LM3 (v1.0.0, 5-agent vote `4d3ea1c5`) — WARN-carrier for the
/// `[verify] require_nonce` secure-default flip. The link-verify replay
/// guard (the [`crate::identity::replay::ReplayCache`], per-caller
/// partitioned at tranche 2) only fires when the caller PRESENTS a
/// `verification_nonce`; with `require_nonce = false` (today's default) a
/// caller may simply OMIT the nonce and skip replay protection entirely.
/// A future release (v1.1.0) flips the default to `true` (fail-closed).
///
/// This once-per-process boot WARN gives operators the heads-up so a
/// rollout can enroll nonces on every verify caller BEFORE the flip. It
/// fires only when the knob is still at the permissive default — a
/// deployment that already set `require_nonce = true` is silent (it is
/// already on the future default). Nothing is flipped this release.
///
/// The pure [`verify_require_nonce_flip_notice`] carries the decision (so
/// it is unit-testable); this wrapper adds the `Once` de-dup + emit
/// (mirrors `federation::receive_auth::warn_fed_sig_default_flip_once`).
pub fn warn_verify_require_nonce_default_once(require_nonce: bool) {
    let Some(notice) = verify_require_nonce_flip_notice(require_nonce) else {
        return;
    };
    static WARN_ONCE: std::sync::Once = std::sync::Once::new();
    WARN_ONCE.call_once(|| {
        tracing::warn!(target: "ai_memory::verify", "{notice}");
    });
}

/// #2032 LM3 — pure decision half of [`warn_verify_require_nonce_default_once`].
/// Returns `Some(notice)` when the `[verify] require_nonce` knob is still at
/// its permissive default (`false`) and the operator should be warned about
/// the v1.1.0 fail-closed flip; `None` when the knob is already `true` (the
/// deployment is on the future default, so nothing to say).
#[must_use]
pub fn verify_require_nonce_flip_notice(require_nonce: bool) -> Option<&'static str> {
    if require_nonce {
        return None;
    }
    Some(
        "[verify] require_nonce is at its permissive default (false): \
         POST /api/v1/links/verify accepts requests that OMIT \
         verification_nonce, skipping H5 anti-replay protection. A future \
         release (v1.1.0) will FLIP this default to `true` (fail-closed, \
         #2032 LM3). Set [verify] require_nonce = true now to enforce, and \
         ensure every verify caller sends a fresh UUID-v4 \
         verification_nonce before the flip.",
    )
}

/// `POST /api/v1/links/verify` — re-verify a stored link's signature
/// (when present) and project the resolved attest level. Wire shape:
/// `{verified, attest_level, signature_present, observed_by, source_id,
/// target_id, relation, findings}`.
///
/// **v0.7.0 H5 (round-2)** — anti-replay surface. Every successful
/// verify gets a `(canonical_link_id, verification_nonce)` fingerprint
/// recorded in a bounded in-memory LRU (10 000 entries, ~512 KB
/// resident). Repeats produce 409 Conflict so a captured `verify_link`
/// request cannot be replayed indefinitely against the same daemon.
/// The LRU is per-process and per-replica — see
/// [`crate::identity::replay`] for the threat model.
pub async fn verify_link_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<VerifyLinkBody>,
) -> impl IntoResponse {
    if body.source_id.is_none() && body.link_id.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": crate::errors::msg::VERIFY_LINK_ARGS_REQUIRED,
                "fields": ["source_id", "link_id"],
            })),
        )
            .into_response();
    }
    if let Some(s) = body.source_id.as_deref()
        && let Err(e) = validate::validate_id(s)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": crate::errors::msg::invalid("source_id", e)})),
        )
            .into_response();
    }
    if let Some(t) = body.target_id.as_deref()
        && let Err(e) = validate::validate_id(t)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("invalid target_id: {e}")})),
        )
            .into_response();
    }

    // v0.7.0 H5 (round-2) — anti-replay gate. We treat an empty
    // string the same as missing — a `""` nonce trivially collides
    // with itself and would silently neuter the cache.
    let nonce_opt: Option<&str> = body.verification_nonce.as_deref().filter(|s| !s.is_empty());
    match (nonce_opt, app.verify_require_nonce) {
        (None, true) => {
            // Strict mode + missing nonce → 400. The wire shape includes
            // the offending field name so the client can fix the call.
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "verification_nonce is required when [verify] require_nonce = true",
                    "fields": ["verification_nonce"],
                })),
            )
                .into_response();
        }
        (None, false) => {
            // Back-compat mode: log a deprecation WARN and let the
            // verify proceed. Operators see this in journalctl and
            // can decide when to flip require_nonce on.
            tracing::warn!(
                target: "ai_memory::verify",
                "POST /api/v1/links/verify called without verification_nonce — \
                 replay protection is disabled for this request. Add a fresh \
                 UUID-v4 nonce to opt into H5 dedup; flip [verify] require_nonce = true \
                 to enforce."
            );
        }
        (Some(_), _) => {
            // Will be checked below after we know the canonical
            // link triple (so the fingerprint is stable regardless
            // of whether the request used `(source_id, target_id)`
            // or `link_id` to identify the row).
        }
    }

    #[cfg(feature = "sal")]
    {
        // #9616 — resolve the caller BEFORE the store is consulted, so an
        // unusable `X-Agent-Id` is its named 400 on every path (no nonce, an
        // unknown link, a store error), never a 404, a 200 or a store answer.
        // #2032 LM3 — the replay cache below is partitioned by this caller;
        // an ABSENT header is a fresh per-request `anonymous:req-<uuid8>`, so
        // an anonymous partition can only ever evict itself.
        let caller = match crate::handlers::caller_identity::http_caller(&headers) {
            Ok(caller) => caller,
            Err(refusal) => return refusal,
        };
        let filter = crate::store::VerifyFilter {
            source_id: body.source_id.clone(),
            target_id: body.target_id.clone(),
            link_id: body.link_id.clone(),
        };
        return match app.store.verify_link(filter).await {
            Ok(report) => {
                // H5: derive the canonical link_id from the resolved
                // triple. We use this rather than the request's
                // `link_id` (which may be unset) so the fingerprint
                // is stable across the two filter shapes a caller
                // might use. The signature bytes are not exposed via
                // VerifyLinkReport, so the fingerprint covers
                // `(canonical_id, nonce)` — sufficient to dedup an
                // exact replay of the same request without depending
                // on the trait surface exposing the raw signature.
                if let Some(nonce) = nonce_opt {
                    let canonical_id = format!(
                        "{}|{}|{}",
                        report.source_id, report.target_id, report.relation
                    );
                    // #2032 LM3 (class-a, 5-agent vote `4d3ea1c5`) —
                    // partition the replay cache by CALLER so one caller
                    // flooding fresh fingerprints can only evict its OWN
                    // slot, never a victim's. Pre-#2032 the single global
                    // 100k FIFO let any caller's 10k+ unique nonces flush
                    // another caller's fingerprints (the module doc's
                    // "eviction-flush attack"), re-opening the replay window
                    // for the victim. The caller was resolved from
                    // `X-Agent-Id` at the top of this arm (#9616).
                    // Empty bytes as the "signature" component —
                    // the resolved link's identity already binds the
                    // signature material via canonical_id.
                    let decision =
                        app.replay_cache
                            .record_and_check(&caller, &canonical_id, b"", nonce);
                    if matches!(decision, crate::identity::replay::ReplayDecision::Replay) {
                        return (
                            StatusCode::CONFLICT,
                            Json(json!({"error": "verification replay detected"})),
                        )
                            .into_response();
                    }
                }
                if crate::audit::is_enabled() {
                    crate::audit::emit(crate::audit::EventBuilder::new(
                        crate::audit::AuditAction::Link,
                        crate::audit::actor(sentinels::AI_HTTP, "http_body", None),
                        crate::audit::target_memory(
                            report.source_id.clone(),
                            String::new(),
                            Some(format!(
                                "verify -> {} {}",
                                report.target_id, report.relation
                            )),
                            None,
                            None,
                        ),
                    ));
                }
                Json(json!(report)).into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    #[cfg(not(feature = "sal"))]
    {
        let _ = app;
        let _ = body;
        let _ = &headers; // #2032 LM3: consumed only by the sal branch's caller-partition resolve
        (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({"error": "verify_link requires --features sal"})),
        )
            .into_response()
    }
}
