// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP handlers for the v0.7.0 link surface (#650 follow-up
//! per-domain split). Each handler is a thin Axum-layer wrapper that
//! validates the request shape, dispatches through the SAL trait
//! (postgres path) or the legacy `db::*` API (sqlite path), and
//! shapes the result into the canonical wire envelope.
//!
//! All handlers were extracted verbatim from `src/handlers/http.rs`
//! (commit `12e1253`, lines 4260-4824); wire compatibility is
//! preserved via the `pub use links::*` re-export from
//! `src/handlers/mod.rs`. The split keeps the link-CRUD +
//! `links/verify` domain in a single ~570-line module while
//! shrinking the legacy `handlers/http.rs` toward the long-term
//! ≤600-LOC target.
//!
//! Functions in this module:
//!   - `verify_link_handler`    (POST   /api/v1/links/verify)
//!   - `create_link`            (POST   /api/v1/links)
//!   - `delete_link`            (DELETE /api/v1/links)
//!   - `get_links`              (GET    /api/v1/links/{id})

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;

use crate::models::field_names;
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
#[cfg(feature = "sal")]
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;

use crate::db;
use crate::identity::owner_stamp::{LinkEndpoint, UnlinkVerdict};
use crate::identity::sentinels;
use crate::models::LinkBody;
#[cfg(feature = "sal")]
use crate::models::MemoryLink;
use crate::validate;

use super::AppState;
#[cfg(feature = "sal")]
use super::StorageBackend;
#[cfg(feature = "sal")]
use super::store_err_to_response;

/// Explicitly parse a JSON object into [`LinkBody`] without
/// `serde_json::from_value`, avoiding CodeQL `rust/unsafe-deserialization`
/// findings on untrusted HTTP JSON bodies.
fn parse_link_body(raw: &serde_json::Value) -> Result<LinkBody, String> {
    let obj = raw
        .as_object()
        .ok_or_else(|| "expected JSON object body".to_string())?;
    let opt_str = |key: &str| -> Result<Option<String>, String> {
        match obj.get(key) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(format!("invalid type for field `{key}`: expected string")),
        }
    };
    Ok(LinkBody {
        source_id: opt_str(crate::mcp::param_names::SOURCE_ID)?,
        from: opt_str("from")?,
        target_id: opt_str(crate::mcp::param_names::TARGET_ID)?,
        to: opt_str("to")?,
        relation: opt_str(crate::mcp::param_names::RELATION)?,
        rel_type: opt_str("rel_type")?,
    })
}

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

/// v0.7.0 G-PHASE-E-1 (#706) — canonical field whitelist for the
/// `/api/v1/links` create + delete bodies. Includes the canonical names
/// and the S82 aliases (`from` / `to` / `rel_type`). Any field outside
/// this set surfaces as a structured `unknown_field` 400 rather than
/// being silently defaulted (the pre-#706 behaviour, where a typoed
/// `link_type` would land a link with `relation = "related_to"`).
const ALLOWED_LINK_BODY_FIELDS: &[&str] = &[
    "source_id",
    "from",
    "target_id",
    "to",
    "relation",
    "rel_type",
];

/// v0.7.0 G-PHASE-E-1 (#706) — closed set of relation values accepted
/// by the SQL CHECK constraint on `memory_links.relation` (migration
/// 0027). Used to surface a structured `invalid_relation` 400 from the
/// HTTP handler before the INSERT crashes with a generic CHECK error.
const ALLOWED_LINK_RELATIONS: &[&str] = &[
    crate::models::MemoryLinkRelation::RelatedTo.as_str(),
    crate::models::MemoryLinkRelation::Supersedes.as_str(),
    crate::models::MemoryLinkRelation::Contradicts.as_str(),
    crate::models::MemoryLinkRelation::DerivedFrom.as_str(),
    crate::models::MemoryLinkRelation::ReflectsOn.as_str(),
];

/// Return the list of unknown fields in `raw` against
/// [`ALLOWED_LINK_BODY_FIELDS`]. Returns `None` when every key is
/// recognised (including the empty-body case) so callers can use
/// `if let Some(unknown) = …` to branch cleanly into the 400 path.
fn unknown_link_body_fields(raw: &serde_json::Value) -> Option<Vec<String>> {
    let obj = raw.as_object()?;
    let mut unknown: Vec<String> = obj
        .keys()
        .filter(|k| !ALLOWED_LINK_BODY_FIELDS.contains(&k.as_str()))
        .cloned()
        .collect();
    if unknown.is_empty() {
        None
    } else {
        unknown.sort();
        Some(unknown)
    }
}

/// #8994 — `Some(404)` when the caller cannot READ the `create_link`
/// source (absent or not visible), answered in the ONE source not-found
/// shape on both backends; `None` lets the handler continue. The daemon
/// principal reads every row. A lookup fault is a 500/sanitised store
/// error, never an admission.
async fn create_link_source_not_visible(
    app: &AppState,
    headers: &axum::http::HeaderMap,
    source_id: &str,
) -> Option<axum::response::Response> {
    use crate::handlers::parity::{RefusedResource, RowVisibility, not_visible_refusal};
    let caller = match crate::handlers::parity::resolve_caller_agent_id(None, headers, None) {
        Ok(caller) => caller,
        Err(error) => {
            return Some((StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response());
        }
    };
    if caller == sentinels::DAEMON_PRINCIPAL {
        return None;
    }
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = match crate::handlers::parity::http_caller_ctx_checked(headers, None) {
            Ok(ctx) => ctx,
            Err(refusal) => return Some(refusal),
        };
        return match app.store.get(&ctx, source_id).await {
            Ok(_) => None,
            Err(crate::store::StoreError::NotFound { .. }) => Some(not_visible_refusal(
                RefusedResource::SourceMemory(source_id),
            )),
            Err(e) => Some(store_err_to_response(e)),
        };
    }
    let lock = app.db.lock().await;
    let visibility = match db::get(&lock.0, source_id) {
        // PR 9390 M1 — an UNSTAMPED row is decided by visibility first like
        // any other row: a hidden unstamped source answers like an absent
        // one. A VISIBLE unstamped source then meets the #3124 owner gate
        // below (`AI_MEMORY_UNSTAMPED_MUTATION`) exactly as before #8994.
        Ok(Some(mem)) => RowVisibility::of(&mem, &caller),
        Ok(None) => RowVisibility::NotVisible,
        Err(e) => {
            tracing::error!("create_link: source visibility lookup failed: {e}");
            return Some(
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                )
                    .into_response(),
            );
        }
    };
    drop(lock);
    (visibility == RowVisibility::NotVisible)
        .then(|| not_visible_refusal(RefusedResource::SourceMemory(source_id)))
}

pub async fn create_link(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(raw): Json<serde_json::Value>,
) -> impl IntoResponse {
    // #1924 (CWE-288) — consult the PRE-LINK enforcement gate before the link
    // write (HTTP parity with the MCP gate). INERT for default deployments.
    //
    // #2390 (N9) — `MemoryLink` has no namespace column, so a link's namespace
    // is derived from its ENDPOINTS. BOTH contribute (fire-if-ANY): anchoring on
    // the source alone would let a caller choose which namespace-scoped guard
    // hook fires by swapping `source_id`/`target_id`. Pre-fix the raw caller body
    // was the payload, so (a) no namespace was present and every scoped PreLink
    // hook was skipped, and (b) a caller-supplied `"namespace"` key would have
    // been TRUSTED as the scope. Both are closed here: the substrate resolves the
    // set and `dispatch_pre_event_enforced` overwrites the payload key.
    let link_endpoint_ids: Vec<String> = [
        raw.get(crate::mcp::param_names::SOURCE_ID),
        raw.get("from"),
        raw.get(crate::mcp::param_names::TARGET_ID),
        raw.get("to"),
    ]
    .into_iter()
    .flatten()
    .filter_map(serde_json::Value::as_str)
    .map(str::to_owned)
    .collect();
    let link_namespaces =
        crate::handlers::create::resolve_pre_event_namespaces(&app, &headers, &link_endpoint_ids)
            .await;
    if let Some(resp) = crate::handlers::create::http_pre_event_gate(
        crate::hooks::HookEvent::PreLink,
        link_namespaces,
        raw.clone(),
    ) {
        return resp;
    }
    // v0.7.0 G-PHASE-E-1 (#706) — reject unknown fields with a
    // structured 400 instead of silently defaulting `relation` to
    // `related_to`. The canonical shape is `{source_id|from,
    // target_id|to, relation|rel_type}`; anything else (e.g. the
    // common-typo `link_type`) is a caller bug that previously
    // surfaced as a silently-defaulted insert.
    if let Some(unknown) = unknown_link_body_fields(&raw) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "unknown_field", "fields": unknown})),
        )
            .into_response();
    }
    let body: LinkBody = match parse_link_body(&raw) {
        Ok(b) => b,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
        }
    };
    // S82's wire shape uses `{from, to, rel_type}`; resolve canonical
    // (source_id, target_id, relation) from either field set.
    let (source_id, target_id, relation) = body.resolved();
    // v0.7.0 G-PHASE-E-1 (#706) — the `memory_links.relation` CHECK admits
    // only the closed canonical taxonomy. Pre-flight the relation against the
    // closed set FIRST so HTTP callers get the structured, machine-parseable
    // `{error:"invalid_relation", got, allowed}` 400 (richer than the shared
    // validator's plain message). #1812 — `validate_relation` is now ALSO
    // closed-set (it previously accepted any `[a-z0-9_]+`, which then silently
    // dropped at the CHECK), so this check must run BEFORE `validate_link_triple`
    // or that shared validator would shadow this structured response.
    if crate::models::MemoryLinkRelation::from_str(&relation).is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_relation",
                "got": relation,
                "allowed": ALLOWED_LINK_RELATIONS,
            })),
        )
            .into_response();
    }
    if let Err(e) =
        validate::RequestValidator::validate_link_triple(&source_id, &target_id, &relation)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }

    // #2125 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the caller-vs-source-owner write check below. Under `enforce`, a
    // shared-transport-key `Claimed` caller forging `X-Agent-Id: <victim>`
    // (so caller == source_owner == victim) is refused 403 before it can
    // create a cross-tenant `:supersedes`/`:contradicts` edge on the
    // victim's memory. Inert for zero-config deployments (no enrolled keys).
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "create_link",
    ) {
        return resp;
    }

    // #8994 — source VISIBILITY before anything that could answer
    // differently for a private source and an absent one (the target
    // probe below, the owner gate, the adapter's link gate). A source the
    // caller cannot read gets the SAME not-found answer as an id that
    // names no row, on both backends; nothing is written.
    if let Some(refusal) = create_link_source_not_visible(&app, &headers, &source_id).await {
        return refusal;
    }

    // #3498 amendment: HTTP checks target visibility only for substrate rows.
    // Ordinary targets retain the #939/#941 source-ownership write authority.
    if relation != crate::models::MemoryLinkRelation::Supersedes.as_str() {
        let caller = match crate::handlers::parity::resolve_caller_agent_id(None, &headers, None) {
            Ok(caller) => caller,
            Err(error) => {
                return (StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response();
            }
        };
        #[cfg(feature = "sal")]
        let target = if matches!(app.storage_backend, StorageBackend::Postgres) {
            // #939/#941: inspect all targets before substrate admission below.
            // Confine the visibility bypass to this read, never the link write.
            let ctx = crate::store::CallerContext::for_admin(&caller);
            match app.store.get(&ctx, &target_id).await {
                Ok(mem) => Some(mem),
                Err(error) => return store_err_to_response(error),
            }
        } else {
            let lock = app.db.lock().await;
            match db::get_any(&lock.0, &target_id) {
                Ok(mem) => mem,
                Err(error) => return crate::handlers::errors::handler_error_500(&error),
            }
        };
        #[cfg(not(feature = "sal"))]
        let target = {
            let lock = app.db.lock().await;
            match db::get_any(&lock.0, &target_id) {
                Ok(mem) => mem,
                Err(error) => return crate::handlers::errors::handler_error_500(&error),
            }
        };
        // #8994 — a substrate target the caller cannot read answers EXACTLY
        // like a target id that names no row: the one not-found refusal, on
        // both backends, before the quota charge and the link write. The
        // postgres read above already answers an absent id with that 404;
        // the sqlite arm now does too (it used to fall through to the
        // writer and surface the foreign-key failure as a 500).
        let hidden_or_absent = target.as_ref().is_none_or(|mem| {
            crate::visibility::is_substrate_namespace(&mem.namespace)
                && !crate::visibility::is_readable_on_query(
                    mem,
                    Some(&caller),
                    Some(&mem.namespace),
                )
        });
        if hidden_or_absent {
            return crate::handlers::parity::not_visible_refusal(
                crate::handlers::parity::RefusedResource::Memory(&target_id),
            );
        }
    }

    // v0.7.0 Wave-3 — Postgres-backed daemons take the SAL trait
    // dispatch path. The trait's `link_signed` returns the resolved
    // `attest_level` so the wire response carries the same byte shape
    // as the legacy `db::create_link_signed` path. Federation fanout
    // runs through the shared funnel on this branch too (#9087).
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let now = Utc::now().to_rfc3339();
        // v0.7.0 fix campaign R1-M4 — wrap the wire String relation
        // into the typed `MemoryLinkRelation`. `validate_link` (above)
        // already vetted the relation against the closed set, so a
        // parse failure here would be a bug; fall back to the default
        // rather than 500 the request.
        // #869 audit (Category B — safe default): `validate_link` (line
        // 317 above) already returned 400 if the relation wasn't in the
        // closed `MemoryLinkRelation::from_str` set; reaching this site
        // with a parse failure would be a typed-set drift bug. The
        // `related_to` default preserves the link instead of dropping
        // the write.
        let relation_typed =
            crate::models::MemoryLinkRelation::from_str(&relation).unwrap_or_default();
        let link = MemoryLink {
            source_id: source_id.clone(),
            target_id: target_id.clone(),
            relation: relation_typed,
            created_at: now,
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            // #2215 — the DB write (`link_signed` → `create_link_signed`)
            // stamps the lineage-DAG cid mirror from the endpoints; the
            // request-side struct carries no cids of its own.
            source_cid: None,
            target_cid: None,
        };
        // v0.7.0 ship-hardening (2026-05-19): resolve caller from
        // X-Agent-Id header so the link write's audit + ownership
        // attribution matches the request principal. Pre-fix this
        // hardcoded "ai:http" — every link appeared to come from the
        // legacy daemon principal regardless of caller.
        let ctx = match crate::handlers::parity::http_caller_ctx_checked(&headers, None) {
            Ok(ctx) => ctx,
            Err(refusal) => return refusal,
        };
        return match app
            .store
            .link_signed(&ctx, &link, app.active_keypair.as_ref().as_ref())
            .await
        {
            Ok(attest_level) => {
                if crate::audit::is_enabled() {
                    crate::audit::emit(crate::audit::EventBuilder::new(
                        crate::audit::AuditAction::Link,
                        crate::audit::actor(sentinels::AI_HTTP, "http_body", None),
                        crate::audit::target_memory(
                            source_id.clone(),
                            String::new(),
                            Some(format!("{target_id} -> {relation}")),
                            None,
                            None,
                        ),
                    ));
                }
                // #950 SECURITY-medium (Track A QC sweep, 2026-05-20) —
                // fire `memory_link_created` on the postgres path.
                // Look up the source memory to anchor the event on the
                // source's namespace (matches the sqlite path's
                // dispatch_event_with_details posture at line ~508).
                let (link_namespace, link_owner) = match app.store.get(&ctx, &source_id).await {
                    Ok(m) => {
                        let owner = m
                            .metadata
                            .get("agent_id")
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                        (Some(m.namespace), owner)
                    }
                    // v1.0.0 #2596 — the link COMMITTED; only the anchor
                    // lookup failed, so the `memory_link_created` webhook is
                    // silently skipped below (`link_namespace` is None).
                    // Under `AI_MEMORY_ENCRYPT_AT_REST` a source row whose
                    // envelope will not open fails this FailClosed full-row
                    // read on every attempt, so a subscriber can lose the
                    // event permanently with no signal anywhere. Name the
                    // error so the drop is observable rather than inferred
                    // from a missing webhook.
                    Err(e) => {
                        tracing::warn!(
                            source_id = %source_id,
                            target_id = %target_id,
                            relation = %relation,
                            error = %e,
                            "link committed but the source-memory anchor lookup failed — \
                             memory_link_created will NOT be dispatched for this link (#2596)"
                        );
                        (None, None)
                    }
                };
                if let Some(ns) = link_namespace {
                    let details =
                        serde_json::to_value(crate::subscriptions::LinkCreatedEventDetails {
                            target_id: target_id.clone(),
                            relation: relation.clone(),
                        })
                        .ok();
                    super::dispatch_event_postgres(
                        &app,
                        crate::subscriptions::webhook_events::MEMORY_LINK_CREATED,
                        &source_id,
                        &ns,
                        link_owner.as_deref(),
                        details,
                    )
                    .await;
                }
                // #9087 — the PG link create fans out through the funnel
                // before it returns (pre-fix it returned here with no
                // fan-out at all).
                let mut receipt = json!({
                    "linked": true,
                    "source_id": source_id,
                    "target_id": target_id,
                    "relation": relation,
                    (field_names::ATTEST_LEVEL): attest_level,
                });
                // #9996 — both endpoint namespaces admit the link.
                let link_ns =
                    super::fed_fanout::link_namespaces_store(&app, &ctx, &source_id, &target_id)
                        .await;
                if let Err(resp) = super::fed_fanout::fanout_into(
                    &app,
                    super::fed_fanout::FanoutEffect::Link(&link, &link_ns),
                    &mut receipt,
                )
                .await
                {
                    return resp;
                }
                if link.relation == crate::models::MemoryLinkRelation::Contradicts {
                    let ns = link_ns.get(&link.source_id).unwrap_or("default");
                    if let Some(snap) = crate::swarm_guard::global_guard()
                        .record_contradiction(ns, Some(&link.source_id))
                    {
                        crate::swarm_guard::emit_trip_audit_pg(&snap);
                    }
                }
                (StatusCode::CREATED, Json(receipt)).into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    // #941 SECURITY-high (Track A QC sweep, 2026-05-20) — caller-vs-
    // source-memory-owner gate on the sqlite create_link path. Pre-fix
    // any caller could create a link rooted at any source_id
    // regardless of ownership — a forge primitive against the v0.7
    // typed link graph (`:supersedes` / `:contradicts` / `:reflects_on`
    // pollution). The postgres SAL branch above used to CLAIM it was
    // already gated because `app.store.link_signed` took a ctx — that
    // was FALSE: `PostgresStore::link_signed` discarded `_ctx` until
    // #3194, which now runs this same four-way predicate (owner /
    // inbox-target / empty-legacy / daemon sentinel) inside
    // `validate_link_pre_create_pg`. The sqlite path still needs the
    // explicit handler gate because `db::create_link_signed` has no
    // caller ctx.
    let caller = match crate::handlers::parity::resolve_caller_agent_id(None, &headers, None) {
        Ok(c) => c,
        Err(err) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": err}))).into_response();
        }
    };

    let lock = app.db.lock().await;

    // Fetch the source memory + compare ownership. Permits source-
    // owner, inbox-target (`metadata.target_agent_id == caller`), the
    // legacy "daemon" sentinel, and legacy unowned (empty
    // `metadata.agent_id`) rows. Mirrors the gate shape in #938
    // kg_invalidate (commit 54706eeed) and #930 update_memory.
    let source_mem = match db::get(&lock.0, &source_id) {
        Ok(Some(m)) => m,
        Ok(None) => {
            return crate::handlers::parity::not_visible_refusal(
                crate::handlers::parity::RefusedResource::SourceMemory(&source_id),
            );
        }
        Err(e) => {
            tracing::error!("create_link: source lookup failed: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
            )
                .into_response();
        }
    };
    // #3124 — the ONE cross-backend mutation predicate (inbox recipient of a
    // stamped row admitted; an unstamped row decided by
    // `AI_MEMORY_UNSTAMPED_MUTATION`; a malformed owner never matched).
    let source_owner =
        crate::identity::owner_stamp::OwnerStamp::of(&source_mem.metadata).owner_for_display();
    if caller != sentinels::DAEMON_PRINCIPAL
        && !crate::identity::owner_stamp::metadata_admits_mutation(
            &source_mem.metadata,
            &source_id,
            &caller,
            true,
            crate::identity::owner_stamp::MutationSite::sqlite(
                crate::identity::owner_stamp::funnel::LINK,
            ),
        )
    {
        tracing::warn!(
            target: super::AUTHZ_TRACE_TARGET,
            "POST /api/v1/links 403: caller {caller} != source owner {source_owner} (source_id={source_id})"
        );
        // #3426 — leak-resistant refusal: the source row's owning agent id
        // stays in the AUTHZ trace line above and never reaches the refused
        // caller. Converges the sqlite branch onto the postgres SAL link
        // gate, which already refused with the bare SSOT message.
        return crate::handlers::parity::owner_gate_refusal(
            crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER,
            Some(caller.as_str()),
            crate::handlers::parity::RefusedResource::SourceMemory(&source_id),
        );
    }

    // #1621 — K8 link-quota parity with the MCP path
    // (src/mcp/tools/link.rs): charge `QuotaOp::Link` atomically
    // (check + record in one tx) BEFORE the write. Anonymous callers
    // (empty id) are uncharged, mirroring the memory-quota posture in
    // handlers/create.rs; the 429 envelope is byte-equal to that
    // path's QUOTA_EXCEEDED shape. Charged against the source
    // memory's namespace (the per-namespace v50 accounting row), same
    // anchor the MCP path uses.
    if !caller.is_empty() {
        if let Err(e) = crate::quotas::check_and_record(
            &lock.0,
            &caller,
            &source_mem.namespace,
            crate::quotas::QuotaOp::Link,
        ) {
            return match e {
                crate::quotas::QuotaCheckError::Quota(qe) => {
                    crate::handlers::errors::quota_exceeded_response(&qe)
                }
                crate::quotas::QuotaCheckError::Sql(se) => {
                    tracing::error!("create_link: quota substrate error: {se}");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": crate::errors::msg::QUOTA_CHECK_FAILED})),
                    )
                        .into_response()
                }
            };
        }
    }

    // v0.7 H2 — sign with the active keypair when one was loaded at
    // startup. Falls back to unsigned (signature NULL, attest_level
    // "unsigned") when no keypair is configured. Either way the chosen
    // attest level is surfaced on the wire response so callers can
    // observe whether their link was signed without re-querying.
    let create_result = db::create_link_signed(
        &lock.0,
        &source_id,
        &target_id,
        &relation,
        app.active_keypair.as_ref().as_ref(),
    );
    // v0.6.4-017 — G9 HTTP webhook parity. Fire `memory_link_created`
    // after db::create_link commits (mirrors mcp.rs:2569). The link
    // itself does not carry a namespace; we look up the source memory
    // for the namespace + owner agent_id so the event payload matches
    // the MCP contract.
    if create_result.is_ok() {
        // #2596 sqlite twin of the postgres WARN-on-anchor-failure arm:
        // do NOT invent `DEFAULT_NAMESPACE` when the source row cannot
        // be read — that dispatched a webhook into the wrong (or
        // empty) tenant. Skip dispatch and name the cause, matching
        // `dispatch_event_postgres`'s `(None, None)` skip.
        let (link_namespace, link_owner) = match db::get(&lock.0, &source_id) {
            Ok(Some(m)) => {
                let owner = m
                    .metadata
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                (Some(m.namespace), owner)
            }
            Ok(None) => {
                tracing::warn!(
                    source_id = %source_id,
                    target_id = %target_id,
                    relation = %relation,
                    "link committed but the source-memory anchor lookup returned None — \
                     memory_link_created will NOT be dispatched for this link (#2596)"
                );
                (None, None)
            }
            Err(e) => {
                tracing::warn!(
                    source_id = %source_id,
                    target_id = %target_id,
                    relation = %relation,
                    error = %e,
                    "link committed but the source-memory anchor lookup failed — \
                     memory_link_created will NOT be dispatched for this link (#2596)"
                );
                (None, None)
            }
        };
        if let Some(link_namespace) = link_namespace {
            let details = serde_json::to_value(crate::subscriptions::LinkCreatedEventDetails {
                target_id: target_id.clone(),
                relation: relation.clone(),
            })
            .ok();
            crate::subscriptions::dispatch_event_with_details(
                &lock.0,
                crate::subscriptions::webhook_events::MEMORY_LINK_CREATED,
                &source_id,
                &link_namespace,
                link_owner.as_deref(),
                &lock.1,
                details,
            );
        }
        // #10646 (G-09a) / #3324 — parity with MCP `memory_link` and PG HTTP
        // `link_signed`: auto-stamp descendants `contaminated` when a
        // reflection supersedes another reflection, bounded by caller
        // authority (f1-review F1). Best-effort after the link has committed.
        let _ = crate::storage::contamination_marker::stamp_on_reflection_supersedes_sqlite(
            &lock.0,
            &source_id,
            &target_id,
            &relation,
            crate::storage::StampAuthority::Caller(&caller),
        );
    }
    // #9996 — both endpoint namespaces, read under the lock, admit the
    // link against each peer's outbound scope.
    let link_ns = if create_result.is_ok() && app.federation.as_ref().is_some() {
        super::fed_fanout::link_namespaces_sqlite(&lock.0, &source_id, &target_id)
    } else {
        crate::federation::outbound_scope::ItemNamespaces::new()
    };
    // Drop DB lock before fanning out — peers POST back to our sync_push
    // and we'd deadlock on the shared Mutex if we held it.
    drop(lock);
    match create_result {
        Ok(attest_level) => {
            let mut receipt = json!({"linked": true, (field_names::ATTEST_LEVEL): attest_level});
            // v0.6.2 (#325): propagate link to peers.
            if app.federation.as_ref().is_some() {
                // v0.7.0 fix campaign R1-M4 — `validate_link` already
                // gated `relation` against the closed set; the parse
                // here cannot fail in practice.
                // #869 audit (Category B — safe default): same posture
                // as the postgres branch above; `validate_link` returned
                // 400 on an unknown relation upstream of this branch.
                let relation_typed =
                    crate::models::MemoryLinkRelation::from_str(&relation).unwrap_or_default();
                let link = crate::models::MemoryLink {
                    source_id: source_id.clone(),
                    target_id: target_id.clone(),
                    relation: relation_typed,
                    created_at: chrono::Utc::now().to_rfc3339(),
                    // H3 wire fields are populated by `export_links`
                    // on the next bulk re-sync; the immediate fanout
                    // path stays unsigned to avoid a redundant DB
                    // round-trip just to fish out the freshly-written
                    // signature row. Receivers will land this as
                    // `unsigned` until a periodic reconciliation pulls
                    // the signed row via `export_links`.
                    signature: None,
                    observed_by: None,
                    valid_from: None,
                    valid_until: None,
                    attest_level: None,
                    // #2215 — the receiver re-stamps the cid mirror from its
                    // own endpoints; the fanout struct carries none.
                    source_cid: None,
                    target_cid: None,
                };
                // #8741 — the one funnel (pre-fix a broadcast `Err` was
                // warned and answered 201).
                if let Err(resp) = super::fed_fanout::fanout_into(
                    &app,
                    super::fed_fanout::FanoutEffect::Link(&link, &link_ns),
                    &mut receipt,
                )
                .await
                {
                    return resp;
                }
            }
            if relation == crate::models::MemoryLinkRelation::Contradicts.as_str() {
                let guard = app.db.lock().await;
                let ns = link_ns
                    .get(&source_id)
                    .map(str::to_string)
                    .or_else(|| {
                        db::get(&guard.0, &source_id)
                            .ok()
                            .flatten()
                            .map(|m| m.namespace)
                    })
                    .unwrap_or_else(|| "default".to_string());
                if let Some(snap) =
                    crate::swarm_guard::global_guard().record_contradiction(&ns, Some(&source_id))
                {
                    crate::swarm_guard::emit_trip_audit_sqlite(&guard.0, &snap);
                }
            }
            // v0.7 H2 — surface attest_level on the wire so callers
            // can tell signed vs unsigned without re-querying.
            (StatusCode::CREATED, Json(receipt)).into_response()
        }
        Err(e) => {
            // v0.7.0 fix-campaign A3 (LINK-PARITY, #690) — map the
            // two storage-layer refusals to their canonical HTTP
            // status codes. Cycle refusals are 409 CONFLICT (the
            // graph state conflicts with the new edge); K9 deny is
            // 403 FORBIDDEN. Anything else stays 500 — those are
            // server faults the caller cannot fix by retrying with
            // different inputs.
            //
            // #962 — typed downcast (was: msg.starts_with(PREFIX)).
            // Display still starts with the canonical prefixes so the
            // response body shape is byte-identical to v0.7.0 GA.
            if let Some(se) = e.downcast_ref::<db::StorageError>() {
                match se {
                    db::StorageError::LinkReflectionCycle { .. } => {
                        return (StatusCode::CONFLICT, Json(json!({"error": se.to_string()})))
                            .into_response();
                    }
                    db::StorageError::LinkPermissionDenied { .. } => {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({"error": se.to_string()})),
                        )
                            .into_response();
                    }
                    _ => {}
                }
            }
            crate::handlers::errors::handler_error_500(&e)
        }
    }
}

/// v0.6.2 (#325) — DELETE /api/v1/links. Removes the directional link
/// `source_id → target_id` locally. Deletion is NOT fanned out in v0.6.2:
/// the receiving-side API is `db::delete_link`, and `sync_push` does not
/// yet carry a link-tombstone list. Full link tombstones ship with v0.7
/// CRDT-lite. For current scenario coverage (scenario-11 tests create),
/// create-link fanout is sufficient.
pub async fn delete_link(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(raw): Json<serde_json::Value>,
) -> impl IntoResponse {
    // v0.7.0 G-PHASE-E-1 (#706) — mirror create_link: reject unknown
    // fields with a structured 400 so caller bugs surface loudly
    // instead of silently defaulting.
    if let Some(unknown) = unknown_link_body_fields(&raw) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "unknown_field", "fields": unknown})),
        )
            .into_response();
    }
    let body: LinkBody = match parse_link_body(&raw) {
        Ok(b) => b,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
        }
    };
    let (source_id, target_id, relation) = body.resolved();
    if let Err(e) =
        validate::RequestValidator::validate_link_triple(&source_id, &target_id, &relation)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }

    // #2125 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the caller-vs-endpoint-owner destructive delete below. Under `enforce`,
    // a shared-key `Claimed` caller forging `X-Agent-Id: <victim>` cannot
    // sever the victim's typed-graph edges. Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "delete_link",
    ) {
        return resp;
    }

    // #913 (security-medium / SOC2, 2026-05-19) — admin/destructive
    // action audit. Link delete mutates the graph topology; emit the
    // forensic-chain entry BEFORE the storage write so the audit trail
    // captures intent regardless of downstream success.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    crate::governance::audit::record_decision(
        &caller,
        "allow",
        "link_delete",
        "",
        crate::governance::audit::ForensicPayload::new()
            .ident("source_id", &source_id)
            .ident("target_id", &target_id)
            .ident("relation", &relation),
    );

    // FBL-08 (v1.0.0 pre-ship 3x7) — route the destructive link delete
    // through the SAL trait on a postgres-backed daemon so it hits the
    // CONFIGURED store. Pre-fix this handler ran `db::delete_link` against
    // the LOCAL sqlite `app.db` regardless of backend, silently mutating
    // an unrelated scratch DB while the postgres `memory_links` row + AGE
    // edge survived and the caller got a false `{"deleted": false}`.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = match crate::handlers::parity::http_caller_ctx_checked(&headers, None) {
            Ok(ctx) => ctx,
            Err(refusal) => return refusal,
        };
        // #9466 + #8994/#9043 — owner-gate parity with the sqlite #939 gate
        // below: the ONE shared predicate (`owner_stamp::unlink_verdict`) over
        // the visibility-scoped endpoint rows as read. A FAILED read of either
        // endpoint is the store error (never folded into "no row"); when
        // neither endpoint is visible, return `deleted: false` without calling
        // `delete_link`; a 403 is given when both rows are visible and the
        // caller is refused.
        let read = |res: Result<crate::models::Memory, crate::store::StoreError>| match res {
            Ok(m) => Ok(Some(m)),
            Err(crate::store::StoreError::NotFound { .. }) => Ok(None),
            Err(e) => Err(e),
        };
        let source_mem = match read(app.store.get(&ctx, &source_id).await) {
            Ok(m) => m,
            Err(e) => return store_err_to_response(e),
        };
        let target_mem = match read(app.store.get(&ctx, &target_id).await) {
            Ok(m) => m,
            Err(e) => return store_err_to_response(e),
        };
        if source_mem.is_none() && target_mem.is_none() {
            return Json(json!({"deleted": false})).into_response();
        }
        // #9390 L3 / #9466 E-1 — mirror the sqlite hidden-source decoy guard:
        // when `source_mem` is `None` under the caller's visibility-scoped
        // read, distinguish a genuinely absent orphan edge from an existing
        // owned row hidden from `caller` (`scope=private`). Confine the
        // visibility bypass to this read only, never the link delete.
        if source_mem.is_none() {
            let admin_ctx = crate::store::CallerContext::for_admin(&caller);
            let raw_source = match read(app.store.get(&admin_ctx, &source_id).await) {
                Ok(m) => m,
                Err(e) => return store_err_to_response(e),
            };
            if raw_source.as_ref().is_some_and(|m| {
                matches!(
                    LinkEndpoint::of(&m.metadata),
                    LinkEndpoint::Present {
                        owner: crate::identity::owner_stamp::OwnerStamp::Stamped(_),
                        ..
                    }
                ) && super::RowVisibility::of(m, &caller) == super::RowVisibility::NotVisible
            }) {
                return Json(json!({"deleted": false})).into_response();
            }
        }
        if let Some(source_mem) = source_mem.as_ref() {
            let source = LinkEndpoint::of(&source_mem.metadata);
            let target = target_mem
                .as_ref()
                .map_or(LinkEndpoint::Absent, |m| LinkEndpoint::of(&m.metadata));
            let verdict = crate::identity::owner_stamp::unlink_verdict(
                source,
                target,
                &source_id,
                &caller,
                crate::identity::owner_stamp::MutationSite::postgres(
                    crate::identity::owner_stamp::funnel::UNLINK,
                ),
            );
            if verdict != UnlinkVerdict::Admit && target != LinkEndpoint::Absent {
                tracing::warn!(
                    target: super::AUTHZ_TRACE_TARGET,
                    "DELETE /api/v1/links 403 (postgres): caller {caller} refused ({verdict:?}); source owner {} target owner {} (source_id={source_id})",
                    source.owner_for_display(),
                    target.owner_for_display()
                );
                // #3426 — leak-resistant refusal: both endpoint owners stay
                // in the AUTHZ trace line above, never on the wire.
                return crate::handlers::parity::owner_gate_refusal(
                    crate::errors::msg::CALLER_NOT_LINK_ENDPOINT_OWNER,
                    Some(caller.as_str()),
                    crate::handlers::parity::RefusedResource::Link {
                        source_id: &source_id,
                        target_id: &target_id,
                    },
                );
            }
        }
        return match app.store.delete_link(&ctx, &source_id, &target_id).await {
            Ok(removed) => Json(json!({"deleted": removed})).into_response(),
            Err(e) => store_err_to_response(e),
        };
    }

    // #939 SECURITY-high (Track A QC sweep, 2026-05-20) — caller-vs-
    // source-or-target-memory-owner gate. Pre-fix any caller could
    // remove any directional link in the graph regardless of who
    // authored either endpoint. The audit row above logs intent;
    // this gate enforces the actual write authorization.
    //
    // #9466 — the decision is the ONE shared predicate
    // (`owner_stamp::unlink_verdict`, the SAL gate's too) over each
    // endpoint row AS READ:
    //   * an absent row (either endpoint, #9483 the source) is a refusal,
    //     `{"deleted": false}` with no DELETE — never an unstamped row and
    //     never an ungated fall-through. The owner of the OTHER endpoint and
    //     the daemon still sever the orphan edge (D-3, E-7);
    //   * a FAILED read of either endpoint is a 500 and no DELETE runs;
    //   * the both-unstamped legacy admission needs an EMPTY source
    //     addressee and goes through `admit_unstamped` (E-3, E-4).
    // The reads and the DELETE run in ONE `BEGIN IMMEDIATE` transaction
    // (D-6), so no writer can change an endpoint between them.
    let lock = app.db.lock().await;
    let internal_error = || {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
        )
            .into_response()
    };
    let txn = match crate::storage::connection::WriteTxn::begin(&lock.0) {
        Ok(txn) => txn,
        Err(e) => {
            tracing::error!("delete_link: begin transaction failed: {e}");
            return internal_error();
        }
    };
    let (source_mem, target_mem) =
        match (db::get(&lock.0, &source_id), db::get(&lock.0, &target_id)) {
            (Ok(source), Ok(target)) => (source, target),
            (Err(e), _) | (_, Err(e)) => {
                drop(txn);
                drop(lock);
                tracing::error!("delete_link: endpoint lookup failed: {e}");
                return internal_error();
            }
        };
    // `db::get` folds an undecodable `metadata` column to `{}` (an unstamped
    // row); the owner decision reads the column AS STORED instead, so a
    // corrupt owner is `Malformed` (refused), as on the SAL path.
    let (source_meta, target_meta) = match (
        endpoint_metadata_as_stored(&lock.0, &source_id),
        endpoint_metadata_as_stored(&lock.0, &target_id),
    ) {
        (Ok(source), Ok(target)) => (source, target),
        (Err(e), _) | (_, Err(e)) => {
            drop(txn);
            drop(lock);
            tracing::error!("delete_link: endpoint metadata lookup failed: {e}");
            return internal_error();
        }
    };
    let (source, target) = (
        stored_endpoint(source_mem.as_ref(), source_meta.as_ref()),
        stored_endpoint(target_mem.as_ref(), target_meta.as_ref()),
    );
    // #9390 L3 / #9466 E-1 — if an owned source row EXISTS but is hidden from
    // `caller` (another agent's `scope=private` row), refuse with the exact
    // decoy answer (`{"deleted": false}`, no DELETE) even when `caller` owns
    // `target`. Orphan edges (`source_mem.is_none()`) and unstamped rows still
    // flow to `unlink_verdict` below.
    if source_mem.as_ref().is_some_and(|m| {
        matches!(
            source,
            LinkEndpoint::Present {
                owner: crate::identity::owner_stamp::OwnerStamp::Stamped(_),
                ..
            }
        ) && super::RowVisibility::of(m, &caller) == super::RowVisibility::NotVisible
    }) {
        drop(txn);
        drop(lock);
        return Json(json!({"deleted": false})).into_response();
    }
    let verdict = crate::identity::owner_stamp::unlink_verdict(
        source,
        target,
        &source_id,
        &caller,
        crate::identity::owner_stamp::MutationSite::sqlite(
            crate::identity::owner_stamp::funnel::UNLINK,
        ),
    );
    if verdict != UnlinkVerdict::Admit {
        drop(txn);
        drop(lock);
        tracing::warn!(
            target: super::AUTHZ_TRACE_TARGET,
            "DELETE /api/v1/links refused: caller {caller} ({verdict:?}); source owner {} target owner {} (source_id={source_id})",
            source.owner_for_display(),
            target.owner_for_display()
        );
        if source == LinkEndpoint::Absent || target == LinkEndpoint::Absent {
            // E-1: the same "no edge removed" a missing edge gives; no
            // existence oracle, no DELETE.
            return Json(json!({"deleted": false})).into_response();
        }
        // #3426 — leak-resistant refusal: both endpoint owners stay in the
        // AUTHZ trace line above, never on the wire.
        return crate::handlers::parity::owner_gate_refusal(
            crate::errors::msg::CALLER_NOT_LINK_ENDPOINT_OWNER,
            Some(caller.as_str()),
            crate::handlers::parity::RefusedResource::Link {
                source_id: &source_id,
                target_id: &target_id,
            },
        );
    }

    let delete_result = db::delete_link(&lock.0, &source_id, &target_id)
        .and_then(|removed| txn.commit().map(|()| removed).map_err(Into::into));
    drop(lock);
    match delete_result {
        Ok(removed) => Json(json!({"deleted": removed})).into_response(),
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// #9466 — one endpoint of the sqlite `DELETE /api/v1/links` decision: an
/// absent row is `Absent`, a present row is classified from its `metadata`
/// AS STORED, and a present row whose stored column did not decode is
/// `LinkEndpoint::UNDECODABLE` (never `{}`).
fn stored_endpoint<'a>(
    row: Option<&crate::models::Memory>,
    stored: Option<&'a serde_json::Value>,
) -> LinkEndpoint<'a> {
    LinkEndpoint::of_stored(row.map(|_| stored))
}

/// #9466 — the `metadata` column of one endpoint row AS STORED, for the
/// sqlite `DELETE /api/v1/links` owner decision: `Some(value)` when it is
/// JSON text, `None` when it is anything else (the decision reads that as an
/// undecodable owner, never as `{}`), and `None` for an absent row too (the
/// caller already knows absence from `db::get`).
fn endpoint_metadata_as_stored(
    conn: &rusqlite::Connection,
    id: &str,
) -> rusqlite::Result<Option<serde_json::Value>> {
    use rusqlite::OptionalExtension as _;
    let raw: Option<rusqlite::types::Value> = conn
        .query_row(
            crate::storage::MEMORY_METADATA_BY_ID_SQL,
            rusqlite::params![id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(match raw {
        Some(rusqlite::types::Value::Text(text)) => serde_json::from_str(&text).ok(),
        _ => None,
    })
}

pub async fn get_links(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = validate::validate_id(&id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }

    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the #959 visibility post-filter below. Under `enforce`, a shared-key
    // `Claimed` caller forging `X-Agent-Id: <victim>` cannot enumerate the
    // victim's private link topology. Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "get_links",
    ) {
        return resp;
    }

    // #959 SECURITY-medium (Track A QC sweep, 2026-05-20) — resolve
    // caller for the visibility post-filter on the edge set. Pre-fix
    // an attacker who knew / guessed a victim's memory id could
    // enumerate that memory's outgoing link topology regardless of
    // whether either endpoint memory was scope=private owned by a
    // different agent. Admin callers still apply the substrate gate.
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    let caller_is_admin =
        crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &caller);
    // v0.7.0 Wave-3 + FX-C2 (ARCH-2 followup) — Postgres-backed daemons
    // ride the SAL `get_links_for_anchor` trait method. Pre-FX-C2 this
    // branch walked the full `list_links(None)` set and narrowed
    // client-side; the per-anchor SAL surface lands the filter on the
    // server, mirroring the SQLite `db::get_links` shape and dropping
    // the over-fetch + linear-scan cost for daemons with non-trivial
    // edge counts.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return match app.store.get_links_for_anchor(&id).await {
            Ok(edges) => {
                let visible: Vec<_> = {
                    let ctx = crate::store::CallerContext::for_admin_checked(
                        caller.clone(),
                        caller_is_admin,
                    );
                    let mut keep: Vec<_> = Vec::with_capacity(edges.len());
                    for link in edges {
                        // The SAL `get` already applies its own #910
                        // visibility filter, so a private-blocked
                        // endpoint surfaces as Err(StoreError::NotFound)
                        // or Err(StoreError::Forbidden). Either way the
                        // edge gets dropped from the visible set.
                        let src_ok = app
                            .store
                            .get(&ctx, &link.source_id)
                            .await
                            .map(|m| {
                                crate::visibility::is_readable_on_query(
                                    &m,
                                    (!caller_is_admin).then_some(caller.as_str()),
                                    (m.id == id).then_some(m.namespace.as_str()),
                                )
                            })
                            .unwrap_or(false);
                        let tgt_ok = app
                            .store
                            .get(&ctx, &link.target_id)
                            .await
                            .map(|m| {
                                crate::visibility::is_readable_on_query(
                                    &m,
                                    (!caller_is_admin).then_some(caller.as_str()),
                                    (m.id == id).then_some(m.namespace.as_str()),
                                )
                            })
                            .unwrap_or(false);
                        if src_ok && tgt_ok {
                            keep.push(link);
                        }
                    }
                    keep
                };
                Json(json!({"links": visible})).into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    // ARCH-2 FX-C2 status: the SAL `get_links_for_anchor` trait method
    // now exists (closes the missing-trait gap the audit cited at
    // docs/v0.7.0/arch-2-sal-boundary-audit.md:48); the Postgres branch
    // above already rides through it. The SQLite branch stays on
    // `db::get_links` because the unit-test harness at
    // `src/handlers/tests.rs::test_app_state` pins `app.store` to a
    // disjoint tempfile from `app.db` (`:memory:` SQLite cannot share
    // a backing connection across the trait + free-function paths).
    // Routing here would break the ~30+ unit tests that seed via
    // `db::create_link(&lock.0, …)`; classified as test-blocked drift,
    // tracked for the FX-C2-a follow-up (test-fixture convergence).
    let links_for_anchor = db::get_links(&lock.0, &id);
    drop(lock);
    match links_for_anchor {
        Ok(links) => {
            let visible: Vec<_> = {
                // Read endpoints from the same SQLite connection as the edges.
                {
                    let lock = app.db.lock().await;
                    links
                        .into_iter()
                        .filter(|link| {
                            let src_ok = db::get(&lock.0, &link.source_id)
                                .ok()
                                .flatten()
                                .as_ref()
                                .is_some_and(|m| {
                                    crate::visibility::is_readable_on_query(
                                        m,
                                        (!caller_is_admin).then_some(caller.as_str()),
                                        (m.id == id).then_some(m.namespace.as_str()),
                                    )
                                });
                            let tgt_ok = db::get(&lock.0, &link.target_id)
                                .ok()
                                .flatten()
                                .as_ref()
                                .is_some_and(|m| {
                                    crate::visibility::is_readable_on_query(
                                        m,
                                        (!caller_is_admin).then_some(caller.as_str()),
                                        (m.id == id).then_some(m.namespace.as_str()),
                                    )
                                });
                            src_ok && tgt_ok
                        })
                        .collect()
                }
            };
            Json(json!({"links": visible})).into_response()
        }
        Err(e) => crate::handlers::errors::handler_error_500(&e),
    }
}

/// v0.9.0 G13-mem (#1859) — query parameters for
/// `GET /api/v1/memories/{id}/lineage`.
#[derive(Debug, Default, Deserialize)]
pub struct LineageQuery {
    /// "ancestors" (default) or "descendants".
    pub direction: Option<String>,
    /// Max hops (default = the shared lineage depth budget, 5).
    pub max_depth: Option<usize>,
}

/// v0.9.0 G13-mem (#1859) — `GET /api/v1/memories/{id}/lineage`: walk the
/// memory-derivation lineage-DAG (the provenance subset P = `derived_from`
/// / `reflects_on` / `derives_from` of `memory_links`) from `id`, returning
/// ancestors (default) or descendants as `{id, cid, relation, depth}`
/// nodes. Tombstoned ancestors are included (a consolidated-away source is
/// still an ancestor). Both backends return the identical wire shape: the
/// postgres branch rides the SAL `lineage_ancestors`/`lineage_descendants`
/// trait methods (AGE Cypher with CTE fallback + the deferred-projection
/// reroute); the sqlite branch rides `db::lineage_*` (recursive CTE).
///
/// Visibility mirrors the MCP `memory_lineage` tool (#1800 discipline):
/// non-admin callers are refused when the ROOT memory exists but is not
/// visible to them, so a provenance neighborhood cannot be enumerated
/// through a foreign private root.
pub async fn get_lineage(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<LineageQuery>,
) -> impl IntoResponse {
    if let Err(e) = validate::validate_id(&id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let direction = q
        .direction
        .as_deref()
        .unwrap_or(crate::mcp::LINEAGE_DIRECTION_ANCESTORS);
    if direction != crate::mcp::LINEAGE_DIRECTION_ANCESTORS
        && direction != crate::mcp::LINEAGE_DIRECTION_DESCENDANTS
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "invalid direction '{direction}' (expected '{}' or '{}')",
                    crate::mcp::LINEAGE_DIRECTION_ANCESTORS,
                    crate::mcp::LINEAGE_DIRECTION_DESCENDANTS
                )
            })),
        )
            .into_response();
    }
    let max_depth = q.max_depth.unwrap_or(db::LINEAGE_MAX_DEPTH);

    // #2096 (v1.0.0, #2032-A / H1 IDOR) — per-agent-key identity gate BEFORE
    // the root-visibility gate below. Under `enforce`, a shared-key `Claimed`
    // caller forging `X-Agent-Id: <victim>` cannot walk the victim's private
    // derivation lineage. Inert for zero-config deployments.
    if let Some(resp) = crate::handlers::identity_binding::enforce_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "get_lineage",
    ) {
        return resp;
    }

    // Caller resolution + root-visibility gate (the #959/#910 post-filter
    // family `get_links` rides, applied to the walk ROOT).
    let caller = match crate::handlers::caller_identity::http_caller(&headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    let caller_is_admin =
        crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &caller);

    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        {
            let ctx =
                crate::store::CallerContext::for_admin_checked(caller.clone(), caller_is_admin);
            // v1.0.0 #3270 — TOTAL over the `get` Result. `PostgresStore::get`
            // folds a non-recall-visible (tombstoned / quarantined) row AND a
            // scope-denied row AND a genuinely-absent row all into
            // `Err(NotFound)`; the old `if let Ok(mem)` chain skipped the gate
            // on that `Err`, so a non-owner walked a hidden root's lineage. An
            // `Ok` row already passed `get`'s own visibility filter, so the
            // recheck is defense-in-depth; every `NotFound` disposition refuses
            // the walk with a 404 (fail closed, and indistinguishable to the
            // caller from a truly-absent id — no existence oracle). A real
            // backend error surfaces as itself, never as ALLOW (ERRORS-19).
            match app.store.get(&ctx, &id).await {
                Ok(mem) => {
                    if !crate::visibility::is_readable_on_query(
                        &mem,
                        (!caller_is_admin).then_some(caller.as_str()),
                        Some(&mem.namespace),
                    ) {
                        // #8994 — an unreadable root answers exactly like an
                        // absent one (pre-fix: 403, an existence oracle).
                        return crate::handlers::parity::not_visible_refusal(
                            crate::handlers::parity::RefusedResource::LineageRoot(&id),
                        );
                    }
                }
                Err(crate::store::StoreError::NotFound { .. }) => {
                    return crate::handlers::parity::not_visible_refusal(
                        crate::handlers::parity::RefusedResource::LineageRoot(&id),
                    );
                }
                Err(e) => return store_err_to_response(e),
            }
        }
        let walk = if direction == crate::mcp::LINEAGE_DIRECTION_DESCENDANTS {
            app.store.lineage_descendants(&id, max_depth).await
        } else {
            app.store.lineage_ancestors(&id, max_depth).await
        };
        return match walk {
            Ok(nodes) => {
                let ctx =
                    crate::store::CallerContext::for_admin_checked(caller.clone(), caller_is_admin);
                let mut kept = Vec::with_capacity(nodes.len());
                for node in nodes {
                    if let Ok(mem) = app.store.get(&ctx, &node.id).await {
                        if crate::visibility::is_readable_on_query(
                            &mem,
                            (!caller_is_admin).then_some(caller.as_str()),
                            None,
                        ) {
                            kept.push(node);
                        }
                    }
                }
                let nodes = kept;
                Json(json!({
                    "id": id,
                    "direction": direction,
                    "nodes": nodes,
                    "count": nodes.len(),
                }))
                .into_response()
            }
            Err(e) => store_err_to_response(e),
        };
    }

    let lock = app.db.lock().await;
    // v1.0.0 #3270 — TOTAL over the UNFILTERED `db::get_any`. #3235 made
    // `db::get` return `Ok(None)` for hidden (tombstoned / quarantined) rows,
    // so the old `if let Ok(Some(mem))` chain skipped the gate for a hidden
    // root and a non-owner walked it. Reading unfiltered keeps a hidden row
    // owner-checked (the owner keeps access to their own tombstoned root's
    // conserved lineage); a lookup error fails closed.
    // #8994 — a root the caller cannot read AND an absent root both answer
    // the postgres branch's ONE not-found shape (pre-fix: 403 for the
    // former and an empty 200 walk for the latter, an existence oracle).
    {
        let root_visible = match db::get_any(&lock.0, &id) {
            Ok(Some(mem)) => crate::visibility::is_readable_on_query(
                &mem,
                (!caller_is_admin).then_some(caller.as_str()),
                Some(&mem.namespace),
            ),
            Ok(None) => false,
            Err(e) => {
                drop(lock);
                tracing::error!("get_lineage: root ownership lookup failed: {e}");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": crate::errors::msg::INTERNAL_SERVER_ERROR})),
                )
                    .into_response();
            }
        };
        if !root_visible {
            drop(lock);
            return crate::handlers::parity::not_visible_refusal(
                crate::handlers::parity::RefusedResource::LineageRoot(&id),
            );
        }
    }
    let walk = if direction == crate::mcp::LINEAGE_DIRECTION_DESCENDANTS {
        db::lineage_descendants(&lock.0, &id, max_depth)
    } else {
        db::lineage_ancestors(&lock.0, &id, max_depth)
    };
    let walk = walk.map(|nodes| {
        nodes
            .into_iter()
            .filter(|node| {
                matches!(db::get_any(&lock.0, &node.id), Ok(Some(mem))
            if crate::visibility::is_readable_on_query(&mem, (!caller_is_admin).then_some(caller.as_str()), None))
            })
            .collect::<Vec<_>>()
    });
    drop(lock);
    match walk {
        Ok(nodes) => Json(json!({
            "id": id,
            "direction": direction,
            "nodes": nodes,
            "count": nodes.len(),
        }))
        .into_response(),
        Err(e) => {
            // Depth-budget violations are caller errors (400), mirroring
            // the kg_query HTTP convention; everything else is a 500.
            let msg = e.to_string();
            if msg.contains("max_depth") {
                (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response()
            } else {
                crate::handlers::errors::handler_error_500(&e)
            }
        }
    }
}

/// JSON body for `POST /api/v1/links/raise-attest` (#10410 Option B).
#[derive(Debug, Deserialize)]
pub struct RaiseLinkAttestHttpRequest {
    pub source_id: String,
    pub target_id: String,
    pub relation: String,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub expected_observed_by: Option<String>,
    #[serde(default)]
    pub expected_signature_hex: Option<String>,
}

/// `POST /api/v1/links/raise-attest` (#10410 Option B, R-1..R-5) —
/// admin-authenticated explicit operator verb to raise a lowered link's
/// `attest_level` after enrolling its signer's key on this node.
pub async fn raise_link_attest_handler(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<RaiseLinkAttestHttpRequest>,
) -> axum::response::Response {
    let (caller, is_admin) = match crate::handlers::admin_role::require_admin(
        &app,
        &headers,
        crate::handlers::routes::LINKS_RAISE_ATTEST,
    ) {
        Ok(c) => (c, true),
        Err(resp) => return resp,
    };
    #[cfg(not(feature = "sal"))]
    let _ = is_admin;

    let expected_signature = match body.expected_signature_hex.as_deref() {
        Some(h) => match hex::decode(h.trim()) {
            Ok(bytes) => Some(bytes),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("invalid expected_signature_hex: {e}") })),
                )
                    .into_response();
            }
        },
        None => None,
    };

    let req = crate::storage::RaiseLinkAttestRequest {
        source_id: body.source_id,
        target_id: body.target_id,
        relation: body.relation,
        archived: body.archived,
        expected_signature,
        expected_observed_by: body.expected_observed_by,
        actor: caller.clone(),
        key_dir: None,
    };

    #[cfg(feature = "sal")]
    {
        let ctx = crate::store::CallerContext::for_admin_checked(caller, is_admin);
        return match app.store.raise_link_attestation(&ctx, &req).await {
            Ok(outcome) => (StatusCode::OK, Json(outcome)).into_response(),
            Err(crate::store::StoreError::NotFound { .. }) => (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": crate::storage::RaiseLinkAttestError::NOT_FOUND_MESSAGE })),
            )
                .into_response(),
            Err(crate::store::StoreError::Conflict { id }) => {
                (StatusCode::CONFLICT, Json(json!({ "error": id }))).into_response()
            }
            Err(crate::store::StoreError::InvalidInput { detail }) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": detail })),
            )
                .into_response(),
            Err(e) => store_err_to_response(e),
        };
    }

    #[cfg(not(feature = "sal"))]
    {
        let conn = app.db.lock().await;
        match crate::db::raise_link_attestation(&conn.0, &req) {
            Ok(outcome) => (StatusCode::OK, Json(outcome)).into_response(),
            Err(crate::storage::RaiseLinkAttestError::NotFound) => (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": crate::storage::RaiseLinkAttestError::NOT_FOUND_MESSAGE })),
            )
                .into_response(),
            Err(crate::storage::RaiseLinkAttestError::Conflict(detail)) => {
                (StatusCode::CONFLICT, Json(json!({ "error": detail }))).into_response()
            }
            Err(crate::storage::RaiseLinkAttestError::InvalidInput(detail)) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": detail })),
            )
                .into_response(),
            Err(crate::storage::RaiseLinkAttestError::Database(detail)) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": detail })),
            )
                .into_response(),
        }
    }
}

#[cfg(test)]
mod lm3_require_nonce_carrier_tests {
    use super::{verify_require_nonce_flip_notice, warn_verify_require_nonce_default_once};

    /// #2032 LM3 — the permissive default (`require_nonce = false`) arms the
    /// flip notice, naming the v1.1.0 fail-closed flip + the enabling knob.
    #[test]
    fn permissive_default_arms_flip_notice() {
        let notice = verify_require_nonce_flip_notice(false)
            .expect("require_nonce=false must arm the LM3 flip notice");
        assert!(
            notice.contains("require_nonce") && notice.contains("v1.1.0"),
            "notice must name the knob + the flip release: {notice}"
        );
    }

    /// A deployment already on the future default is silent (nothing to warn).
    #[test]
    fn strict_deployment_is_silent() {
        assert!(
            verify_require_nonce_flip_notice(true).is_none(),
            "require_nonce=true is already on the future default → no notice"
        );
    }

    /// The Once-guarded emitter is callable + idempotent in both postures.
    #[test]
    fn emitter_is_idempotent() {
        warn_verify_require_nonce_default_once(false);
        warn_verify_require_nonce_default_once(false);
        warn_verify_require_nonce_default_once(true);
    }
}
