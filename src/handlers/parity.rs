// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP parity helpers shared across handler modules.
//!
//! `fanout_or_pending` — fan out a locally-committed memory to peers via
//! quorum store. Used by `create_memory`, `update_memory`, and the bulk
//! endpoints in `handlers::http`.
//!
//! `resolve_caller_agent_id` — the HTTP precedence chain for caller
//! `agent_id` resolution (body → query → header → anonymous fallback).
//! Used by every HTTP handler that needs an identified caller.
//!
//! `under_replicated_response` — v0.8.1 W3 / gap G12: the durable-but-
//! under-replicated write response. On a W-of-N quorum miss the local
//! row is already durably committed (ADR-0001, never rolled back), so
//! this returns **`202 Accepted`** carrying the replication state in the
//! body (`{quorum_met:false, acks, needed, reason, durability:"local"}`)
//! rather than the pre-v0.8.1 `503 Service Unavailable` that misreported
//! a locally-durable write as a service failure (issue #869 introduced
//! the shared 503 helper; W3 corrects its status semantics). Collapses
//! the ~30 inline payload sites into one typed helper.
//!
//! All three helpers were extracted from `src/handlers/mod.rs` as part
//! of the issue #650 file-architecture cleanup.

use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use serde_json::json;

use super::transport::AppState;
use crate::federation::QuorumNotMetPayload;
use crate::models::{Memory, Tier};
use crate::validate;

/// Build the canonical under-replication response for a write whose
/// LOCAL commit already succeeded but did not reach W-of-N quorum.
///
/// # v0.8.1 W3 / gap G12 — durability is NOT a 503 (5-agent vote 4d3ea1c5)
///
/// Pre-v0.8.1 this returned `503 Service Unavailable` + `Retry-After: 2`.
/// That was an API-semantics bug: per ADR-0001 the local row is durably
/// committed and never rolled back before the quorum fanout runs (every
/// call site of this helper is post-local-commit — verified by the W3
/// per-site audit), so a 503 misreported a **locally-durable write** as a
/// service failure. The fix decouples the HTTP status from the
/// replication outcome:
///
/// * the local write committed → **never 5xx**; this helper now returns
///   **`202 Accepted`** carrying the replication state in the body
///   (`quorum_met:false`, `acks`, `needed`, `reason`, `durability:"local"`).
/// * a genuine LOCAL write failure is reported by the caller BEFORE this
///   helper is reached (the local-commit error path), so it still surfaces
///   as the appropriate error status — this helper is only the
///   durable-but-under-replicated case.
///
/// The under-replicated write is enqueued to the federation push-DLQ and
/// driven to convergence by the sync daemon; the named operator alarm is
/// the `ai_memory_federation_push_dlq_depth` gauge + the #1544 edge WARN.
/// The explicit unreached-peer identity list is a tracked follow-up (the
/// `AckTracker` carries acks, not the full configured peer set); `acks` +
/// `needed` convey the replication gap honestly today.
///
/// The `quorum_met:false` marker is REQUIRED (never a bare success body):
/// for an authority-granting coordination write (an action claim) a caller
/// must never infer cluster-confirmed exclusivity from a 2xx alone
/// (split-brain guard — W3 coordination-semantics finding).
pub(crate) fn under_replicated_response(payload: &QuorumNotMetPayload) -> axum::response::Response {
    let body = json!({
        "quorum_met": false,
        "acks": payload.got,
        "needed": payload.needed,
        "reason": payload.reason,
        "durability": "local",
    });
    (StatusCode::ACCEPTED, Json(body)).into_response()
}

/// Fan out a locally-committed memory to peers via quorum store. On full
/// quorum, returns `None` (caller returns its normal 2xx success). On a
/// quorum MISS, returns `Some(202_response)` carrying the replication
/// state — the local commit already landed (W3/G12: a durable write is
/// never reported as a 5xx). A broadcast error is the same `Some(202)`:
/// the peers received nothing, so the reply must not be a bare success
/// (#8741 invariant 4).
pub(crate) async fn fanout_or_pending(
    app: &AppState,
    mem: &Memory,
) -> Option<axum::response::Response> {
    let fed = app.federation.as_ref().as_ref()?;
    match crate::federation::broadcast_store_quorum(fed, mem).await {
        Ok(tracker) => match crate::federation::finalise_quorum(&tracker) {
            Ok(_) => None,
            Err(err) => {
                // W3/G12 — the local row is durable; surface replication
                // state as 202 + body, never a 5xx.
                let payload = QuorumNotMetPayload::from_err(&err);
                Some(under_replicated_response(&payload))
            }
        },
        // #8741 (#9152) — a broadcast that errored delivered nothing, so it
        // is the same exact 202 as a quorum miss, never a silent success
        // (ERRORS-19; the pre-fix arm logged and returned `None`).
        Err(err) => {
            tracing::warn!("fanout error (local committed): {err:?}");
            let payload = QuorumNotMetPayload::from_err(&err);
            Some(under_replicated_response(&payload))
        }
    }
}

/// Helper — resolve the caller's `agent_id` using the HTTP precedence chain.
///
/// # SECURITY (v0.7.0 — header-first; body and query must match)
///
/// The `X-Agent-Id` request header is the AUTHORITATIVE identity slot.
/// The optional `body` and `query` slots are caller-controlled and so
/// cannot be trusted as precedence inputs; they are accepted as
/// REFINEMENTS that MUST agree with the header-resolved id. A mismatch
/// returns a `agent_id_body_header_mismatch` / `agent_id_query_header_mismatch`
/// error so handlers can map it to `403 Forbidden`.
///
/// Pre-v0.7.0 precedence was `body → query → header` (body wins),
/// which was the #874-class spoof vector that the v0.7.0 fix series
/// closed at every CALLER. The structural fix lives in
/// [`crate::identity::resolve_http_agent_id`]; this wrapper mirrors
/// the same posture for the additional `query` slot some handlers
/// accept (e.g. `GET /inbox?agent_id=...`).
///
/// Returns a 400-mapped string error on invalid input; a 403-mapped
/// string error tagged `agent_id_*_header_mismatch` on body/query
/// disagreement; synthesizes an anonymous `anonymous:req-…` id on
/// total miss (no body, no query, no header) so the upstream handler
/// can decide whether anonymous writes are allowed.
pub(crate) fn resolve_caller_agent_id(
    body: Option<&str>,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Result<String, String> {
    // 1. Header (or anonymous fallback) is authoritative. Delegate to
    //    the identity primitive so the body-match check there runs once.
    let header_val = headers
        .get(crate::HEADER_AGENT_ID)
        .and_then(|v| v.to_str().ok());
    let resolved = crate::identity::resolve_http_agent_id(body, header_val)
        .map_err(|e| crate::errors::msg::invalid("agent_id", e))?;

    // 2. Query refinement — same posture as body: when non-empty it
    //    MUST match the authoritative resolved id. Validate first so a
    //    malformed query surfaces as the more informative validation
    //    error rather than as a mismatch.
    if let Some(claim) = query
        && !claim.is_empty()
    {
        validate::validate_agent_id(claim)
            .map_err(|e| crate::errors::msg::invalid("agent_id", e))?;
        if claim != resolved {
            return Err(format!(
                "agent_id_query_header_mismatch: query-supplied agent_id {claim:?} disagrees \
                 with authenticated header-resolved id {resolved:?}"
            ));
        }
    }

    Ok(resolved)
}

/// Build a [`crate::store::CallerContext`] from the request headers
/// (and optional body-supplied agent id) for handlers that dispatch
/// through the SAL trait.
///
/// v0.7.0 ship-hardening (2026-05-19): the SAL recall/get/list/search
/// surfaces apply the #910 scope=private visibility filter using the
/// `CallerContext`'s `effective_principal()`. Multiple handlers
/// (`recall`, `set_namespace_standard`, `power_consolidation`,
/// `links`, etc.) historically hardcoded the principal to `"ai:http"`
/// or `"daemon"` — guaranteeing a mismatch with every memory's
/// `metadata.agent_id` and causing the filter to drop the caller's
/// own data. This helper consolidates the canonical resolution path
/// so handlers can switch from the legacy hardcode with a one-line
/// change.
///
/// On a missing / invalid `X-Agent-Id` header the function synthesizes
/// `anonymous:req-<uuid8>` (mirrors the same fallback path as
/// `crate::identity::resolve_http_agent_id`), keeping anonymous writes
/// possible while still binding the write + the subsequent read to
/// the SAME synthesized principal within a request scope (NOT across
/// requests — clients that need cross-request visibility on
/// scope=private memories MUST set `X-Agent-Id` explicitly).
///
/// #9342: every other handler moved to [`http_caller_ctx_checked`];
/// the one remaining caller is the `sal-postgres` KG branch, so the
/// legacy helper is gated on that feature.
#[cfg(feature = "sal-postgres")]
pub(crate) fn http_caller_ctx(
    headers: &axum::http::HeaderMap,
    body_agent_id: Option<&str>,
) -> crate::store::CallerContext {
    let resolved = resolve_caller_agent_id(body_agent_id, headers, None).unwrap_or_else(|e| {
        // QC Obs #2 (2026-05-20): the prior shape silently fell back
        // to `"anonymous:invalid"` on resolve error, polluting audit
        // trails with a bogus principal. Log the failure as a WARN so
        // operators see the anomaly; the full Result-propagation
        // refactor (return `Result<CallerContext, Response>` so the
        // handler can map to a 4xx) is tracked as a v0.7.1 follow-up
        // since it requires touching every call site.
        tracing::warn!(
            target: "handlers::parity",
            error = %e,
            "http_caller_ctx: invalid X-Agent-Id / body.agent_id, falling back to anonymous:invalid"
        );
        crate::identity::sentinels::ANONYMOUS_INVALID.to_string()
    });
    crate::store::CallerContext::for_agent(resolved)
}

/// #9342 — the checked twin of [`http_caller_ctx`]: an invalid
/// `X-Agent-Id` / body `agent_id` is a typed `400 VALIDATION_FAILED`
/// returned to the client, never the silent `anonymous:invalid` principal.
/// Every HTTP handler uses this one; the authority chokepoint already refuses
/// a malformed header, so this is the defence-in-depth leg for a router built
/// without the layer and for a malformed body id.
///
/// # Errors
///
/// The `400` response when the caller's agent id does not resolve.
#[cfg(feature = "sal")]
pub(crate) fn http_caller_ctx_checked(
    headers: &axum::http::HeaderMap,
    body_agent_id: Option<&str>,
) -> Result<crate::store::CallerContext, axum::response::Response> {
    use axum::response::IntoResponse as _;
    resolve_caller_agent_id(body_agent_id, headers, None)
        .map(crate::store::CallerContext::for_agent)
        .map_err(|e| {
            tracing::warn!(
                target: "handlers::parity",
                error = %e,
                "#9342 http_caller_ctx_checked: refused an invalid X-Agent-Id / body.agent_id"
            );
            (
                axum::http::StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({
                    "code": crate::errors::error_codes::VALIDATION_FAILED,
                    "error": e.to_string(),
                })),
            )
                .into_response()
        })
}

/// #1886 / #1911 — single SSOT for the create / bulk-create `expires_at`
/// resolution so every backend (SQLite + Postgres, single + bulk) derives
/// the row's expiry identically. Precedence mirrors the original sqlite
/// `create_memory` body:
///
/// 1. an explicit caller `expires_at` (RFC3339) wins verbatim;
/// 2. else a caller-supplied `ttl_secs` → `now + ttl_secs`;
/// 3. else the operator-configured tier default (`ResolvedTtl::ttl_for_tier`).
///
/// Returns `None` (an immortal row) when all three are absent — and,
/// v1.0.0 #2399, whenever `tier` is [`Tier::Long`], which SHORT-CIRCUITS the
/// whole ladder above.
///
/// # v1.0.0 #2399 — the long-tier gate
///
/// Pre-#2399 this helper was TIER-BLIND, so a fresh `POST /api/v1/memories`
/// (or a bulk row) carrying `tier=long` + an explicit `expires_at` / `ttl_secs`
/// produced a `long` row with a live expiry. EVERY other lane forces NULL for
/// long — the insert `ON CONFLICT` arms, both update funnels (#2331 FBL-01)
/// and the supersede funnel — and the GC reap predicate is TIER-BLIND
/// (`expires_at IS NOT NULL AND expires_at < now`), so the "permanent" row was
/// archived (or hard-deleted + crypto-erased under `archive_on_gc=false`) at
/// the caller's deadline while the same logical write via upsert survived
/// forever. The gate lives HERE as well as at the shared store funnel
/// ([`crate::models::Memory::effective_expires_at`]) so the projected
/// `Memory` — and therefore the create response echoed to the caller — never
/// carries a value the durable row will not have.
///
/// Pre-#1886 the Postgres single-create path bound `expires_at` from the
/// explicit field ONLY, silently dropping a validated `ttl_secs` — an
/// ephemeral `{"ttl_secs":3600}` write landed as an immortal row on a
/// postgres-backed daemon, a data-retention divergence versus sqlite.
/// Pre-#1911 the Postgres bulk path honoured `ttl_secs` but omitted the
/// tier-default fallback. Routing all four call sites through this helper
/// makes the divergence impossible by construction.
#[must_use]
pub fn resolve_create_expires_at(
    now: chrono::DateTime<chrono::Utc>,
    tier: &Tier,
    explicit: Option<String>,
    ttl_secs: Option<i64>,
    tier_default_secs: Option<i64>,
) -> Option<String> {
    // v1.0.0 #2399 — long is permanent on EVERY lane; see the doc comment.
    if matches!(tier, Tier::Long) {
        return None;
    }
    explicit.or_else(|| {
        ttl_secs
            .or(tier_default_secs)
            .map(|s| (now + chrono::Duration::seconds(s)).to_rfc3339())
    })
}

/// #3332 — project PostgreSQL SAL statistics into the documented HTTP
/// envelope. The count collections stay as the shared list structs, matching
/// SQLite's direct `Stats` serialization and the SDK/API contract.
#[cfg(feature = "sal-postgres")]
pub(super) fn postgres_stats_envelope(stats: &crate::models::Stats) -> serde_json::Value {
    use crate::models::field_names;

    json!({
        (field_names::TOTAL_MEMORIES): stats.total,
        // v1.0.0 #2334 (FBL-15) — additive expiry-axis fields
        // (live = the boot/export definition;
        // expired_pending_gc = the awaiting-GC remainder).
        "live": stats.live,
        "expired_pending_gc": stats.expired_pending_gc,
        // v1.0.0 #3345 — additive substrate-bookkeeping share of `total`, so
        // the postgres envelope keeps SHAPE PARITY with the sqlite handler
        // (which serializes `Stats` directly). A field present on one backend
        // and absent on the other is exactly the drift this envelope exists
        // to prevent.
        "substrate": stats.substrate,
        "by_tier": stats.by_tier,
        (field_names::BY_NAMESPACE): stats.by_namespace,
        "expiring_soon": stats.expiring_soon,
        "links_count": stats.links_count,
        "db_size_bytes": stats.db_size_bytes,
        // v1.0.0 #4024 — durable transition-identity row count, SHAPE PARITY
        // with the sqlite handler (which serializes `Stats` directly).
        "action_transition_nonces": stats.action_transition_nonces,
        (field_names::STORAGE_BACKEND): "postgres",
    })
}

#[cfg(all(test, feature = "sal-postgres"))]
mod stats_envelope_parity_tests {
    use super::postgres_stats_envelope;
    use crate::models::{NamespaceCount, Stats, TierCount};

    #[test]
    fn postgres_count_collections_match_sqlite_list_shape_3332() {
        let stats = Stats {
            total: 7,
            live: 6,
            expired_pending_gc: 1,
            substrate: 0,
            by_tier: vec![TierCount {
                tier: "mid".to_string(),
                count: 7,
            }],
            by_namespace: vec![NamespaceCount {
                namespace: "global".to_string(),
                count: 7,
            }],
            expiring_soon: 1,
            links_count: 2,
            db_size_bytes: 4096,
            dim_violations: 0,
            index_evictions_total: 0,
            action_transition_nonces: 3,
        };

        // The SQLite handler serializes this shared `Stats` value directly.
        let sqlite = serde_json::to_value(&stats).expect("serialize SQLite stats envelope");
        let postgres = postgres_stats_envelope(&stats);

        for field in ["by_tier", "by_namespace"] {
            assert!(
                postgres[field].is_array(),
                "PostgreSQL {field} must use the documented list shape: {postgres}"
            );
            assert_eq!(
                postgres[field], sqlite[field],
                "PostgreSQL and SQLite {field} values must serialize identically"
            );
        }
        assert_eq!(postgres["live"], 6);
        assert_eq!(postgres["expired_pending_gc"], 1);
        assert_eq!(postgres["storage_backend"], "postgres");
    }
}

#[cfg(test)]
mod resolve_create_expires_at_tests {
    use super::resolve_create_expires_at;
    use crate::models::Tier;
    use chrono::{Duration, TimeZone, Utc};

    fn fixed_now() -> chrono::DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 7, 1, 0, 0, 0).unwrap()
    }

    #[test]
    fn explicit_expires_at_wins_verbatim() {
        let out = resolve_create_expires_at(
            fixed_now(),
            &Tier::Short,
            Some("2030-01-01T00:00:00+00:00".to_string()),
            Some(3600),
            Some(60),
        );
        assert_eq!(out.as_deref(), Some("2030-01-01T00:00:00+00:00"));
    }

    #[test]
    fn ttl_secs_is_honoured_when_no_explicit_expiry_1886() {
        // #1886 regression: a caller-supplied `ttl_secs` MUST become an
        // expiry. Pre-fix the postgres single-create path returned `None`
        // here (immortal row).
        let out = resolve_create_expires_at(fixed_now(), &Tier::Short, None, Some(3600), None);
        let expected = (fixed_now() + Duration::seconds(3600)).to_rfc3339();
        assert_eq!(out.as_deref(), Some(expected.as_str()));
    }

    #[test]
    fn ttl_secs_takes_precedence_over_tier_default() {
        let out = resolve_create_expires_at(fixed_now(), &Tier::Short, None, Some(3600), Some(60));
        let expected = (fixed_now() + Duration::seconds(3600)).to_rfc3339();
        assert_eq!(out.as_deref(), Some(expected.as_str()));
    }

    #[test]
    fn tier_default_applies_when_no_explicit_or_ttl_1911() {
        // #1911 regression: with neither explicit expiry nor `ttl_secs`,
        // the configured tier default must still expire the row. Pre-fix
        // the postgres bulk path returned `None` (immortal row).
        let out = resolve_create_expires_at(fixed_now(), &Tier::Short, None, None, Some(21600));
        let expected = (fixed_now() + Duration::seconds(21600)).to_rfc3339();
        assert_eq!(out.as_deref(), Some(expected.as_str()));
    }

    /// v1.0.0 #2399 — the long-tier gate short-circuits EVERY rung of the
    /// precedence ladder: an explicit caller `expires_at`, a caller
    /// `ttl_secs`, and the operator-configured tier default all yield `None`
    /// so the fresh row is immortal, matching the upsert / update / supersede
    /// lanes. Without this a `tier=long` create was reaped by the tier-blind
    /// GC predicate at the caller's deadline.
    #[test]
    fn long_tier_forces_immortal_over_every_precedence_rung_2399() {
        assert_eq!(
            resolve_create_expires_at(
                fixed_now(),
                &Tier::Long,
                Some("2030-01-01T00:00:00+00:00".to_string()),
                Some(3600),
                Some(60),
            ),
            None,
            "explicit caller expires_at must not survive on a long row"
        );
        assert_eq!(
            resolve_create_expires_at(fixed_now(), &Tier::Long, None, Some(3600), None),
            None,
            "caller ttl_secs must not survive on a long row"
        );
        assert_eq!(
            resolve_create_expires_at(fixed_now(), &Tier::Long, None, None, Some(21600)),
            None,
            "an operator tier default must not survive on a long row"
        );
        // Non-long tiers keep the pre-#2399 ladder byte-for-byte.
        for tier in [Tier::Short, Tier::Mid] {
            assert_eq!(
                resolve_create_expires_at(
                    fixed_now(),
                    &tier,
                    Some("2030-01-01T00:00:00+00:00".to_string()),
                    None,
                    None,
                )
                .as_deref(),
                Some("2030-01-01T00:00:00+00:00"),
            );
        }
    }

    #[test]
    fn none_when_all_absent_stays_immortal() {
        assert_eq!(
            resolve_create_expires_at(fixed_now(), &Tier::Short, None, None, None),
            None
        );
    }
}

#[cfg(all(test, feature = "sal"))]
mod http_caller_ctx_checked_tests_9342 {
    use super::http_caller_ctx_checked;
    use axum::http::{HeaderMap, HeaderValue, StatusCode};

    fn headers(agent: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            crate::HEADER_AGENT_ID,
            HeaderValue::from_str(agent).expect("header"),
        );
        h
    }

    #[test]
    fn invalid_header_is_a_400_not_anonymous_invalid_9342() {
        let refusal = http_caller_ctx_checked(&headers("bad id with spaces"), None)
            .expect_err("an invalid X-Agent-Id must be refused");
        assert_eq!(refusal.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn valid_header_resolves_to_that_principal_9342() {
        let ctx = http_caller_ctx_checked(&headers("alice"), None).expect("valid");
        assert_eq!(ctx.effective_principal(), "alice");
    }

    #[test]
    fn absent_header_is_the_per_request_anonymous_principal_9342() {
        let ctx = http_caller_ctx_checked(&HeaderMap::new(), None).expect("anonymous");
        assert!(crate::identity::is_anonymous_request_id(
            ctx.effective_principal()
        ));
        assert_ne!(
            ctx.effective_principal(),
            crate::identity::sentinels::ANONYMOUS_INVALID
        );
    }
}

#[cfg(test)]
mod require_caller_owns_memory_tests {
    use super::*;
    use crate::models::{ConfidenceSource, Memory, MemoryKind, Tier};
    use serde_json::json;

    const SITE: crate::identity::owner_stamp::MutationSite =
        crate::identity::owner_stamp::MutationSite::sqlite(
            crate::identity::owner_stamp::funnel::UPDATE,
        );

    pub(super) fn mem_with(metadata: serde_json::Value) -> Memory {
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: "test-id".to_string(),
            tier: Tier::Long,
            namespace: "test-ns".to_string(),
            title: "test".to_string(),
            content: "test".to_string(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: "2026-05-20T00:00:00Z".to_string(),
            updated_at: "2026-05-20T00:00:00Z".to_string(),
            last_accessed_at: None,
            expires_at: None,
            metadata,
            reflection_depth: 0,
            memory_kind: MemoryKind::Observation,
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
        }
    }

    #[test]
    fn owner_passes() {
        let mem = mem_with(json!({"agent_id": "alice"}));
        assert!(require_caller_owns_memory(&mem, "alice", false, SITE).is_none());
    }

    #[test]
    fn non_owner_blocked() {
        let mem = mem_with(json!({"agent_id": "alice"}));
        assert!(require_caller_owns_memory(&mem, "bob", false, SITE).is_some());
    }

    /// #3426 / #3339 — a row the caller cannot READ (another agent's
    /// `private` row, the absent-scope default) is refused with the read
    /// path's own `404`, never a `403` that confirms the id exists.
    #[test]
    fn invisible_cross_owner_row_masks_as_not_found_3426() {
        let mem = mem_with(json!({"agent_id": "alice"}));
        let resp = require_caller_owns_memory(&mem, "bob", false, SITE).expect("refused");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// #3426 — a row the caller CAN read (`collective`) but does not own is
    /// refused `403`: masking a readable row as missing would be a lie.
    #[test]
    fn visible_cross_owner_row_refuses_forbidden_3426() {
        let mem = mem_with(json!({"agent_id": "alice", "scope": "collective"}));
        let resp = require_caller_owns_memory(&mem, "bob", false, SITE).expect("refused");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    /// #3426 — the shared constructor cannot name an owner: it has no owner
    /// parameter, and the body it builds carries exactly the closed set of
    /// keys `{error, code, caller, <ids>}`.
    #[test]
    fn owner_gate_refusal_body_is_closed_vocabulary_3426() {
        let body = owner_gate_refusal_body(
            crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY,
            Some("bob"),
            RefusedResource::Memory("m-1"),
        );
        let mut keys: Vec<&str> = body.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["caller", "code", "error", "id"]);
        assert_eq!(body["code"], crate::errors::error_codes::NOT_OWNER);

        let body = owner_gate_refusal_body(
            crate::errors::msg::CALLER_NOT_LINK_ENDPOINT_OWNER,
            None,
            RefusedResource::Link {
                source_id: "s",
                target_id: "t",
            },
        );
        let mut keys: Vec<&str> = body.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["code", "error", "source_id", "target_id"]);
        assert!(body.get("owner").is_none());
    }

    /// #3124 rule (e) census — the pre-#3124 pin: an unstamped row the
    /// caller can READ passes the HTTP gate. It is the `warn` (default)
    /// posture; the `refuse` twin below is the single cross-backend
    /// policy's other half. PR 9390: the row is `collective` because an
    /// unstamped `private` row is hidden from bob (cell below).
    #[test]
    fn legacy_unowned_passes() {
        use crate::identity::owner_stamp::UnstampedMutationMode::Warn;
        let mem = mem_with(json!({"scope": "collective"}));
        assert!(require_caller_owns_memory_with_mode(&mem, "bob", false, SITE, Warn).is_none());
        let mem = mem_with(json!({"agent_id": "", "scope": "collective"}));
        assert!(require_caller_owns_memory_with_mode(&mem, "bob", false, SITE, Warn).is_none());
    }

    /// PR 9390 (security M1) — an UNSTAMPED row gets the same visibility
    /// verdict as a stamped one, BEFORE the #3124 posture: a private
    /// unstamped row (missing scope is private) answers bob the read
    /// path's 404 in both postures, byte-equal to a hidden stamped row,
    /// never an admission and never the 403 that confirms the id.
    #[tokio::test]
    async fn unstamped_private_row_is_hidden_before_the_posture_9390() {
        use crate::identity::owner_stamp::UnstampedMutationMode::{Refuse, Warn};
        let hidden_body = axum::body::to_bytes(hidden_row_refusal().into_body(), 4096)
            .await
            .map(|b| b.to_vec())
            .unwrap_or_default();
        for meta in [
            json!({}),
            json!({"scope": "private"}),
            json!({"agent_id": "", "scope": "private"}),
            json!({"agent_id": null}),
        ] {
            for mode in [Warn, Refuse] {
                let mem = mem_with(meta.clone());
                let resp = require_caller_owns_memory_with_mode(&mem, "bob", false, SITE, mode)
                    .unwrap_or_else(|| panic!("{meta} {mode:?}: hidden row admitted"));
                assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{meta} {mode:?}");
                let body = axum::body::to_bytes(resp.into_body(), 4096)
                    .await
                    .map(|b| b.to_vec())
                    .unwrap_or_default();
                assert_eq!(body, hidden_body, "{meta} {mode:?}: one hidden-row body");
            }
        }
        // The daemon reads every row and stays admitted.
        let mem = mem_with(json!({"scope": "private"}));
        assert!(require_caller_owns_memory_with_mode(&mem, "daemon", false, SITE, Warn).is_none());
    }

    #[test]
    fn legacy_unowned_refused_under_refuse_3124() {
        use crate::identity::owner_stamp::UnstampedMutationMode::Refuse;
        for meta in [
            json!({}),
            json!({"agent_id": ""}),
            json!({"agent_id": null}),
        ] {
            let mem = mem_with(meta);
            assert!(
                require_caller_owns_memory_with_mode(&mem, "bob", false, SITE, Refuse).is_some()
            );
        }
        // The daemon pass-through is pre-existing and posture-independent.
        let mem = mem_with(json!({}));
        assert!(
            require_caller_owns_memory_with_mode(&mem, "daemon", false, SITE, Refuse).is_none()
        );
    }

    #[test]
    fn malformed_owner_refused_in_both_postures_3124() {
        use crate::identity::owner_stamp::UnstampedMutationMode::{Refuse, Warn};
        let mem = mem_with(json!({"agent_id": 42}));
        for mode in [Warn, Refuse] {
            assert!(require_caller_owns_memory_with_mode(&mem, "42", false, SITE, mode).is_some());
        }
    }

    #[test]
    fn daemon_passes() {
        let mem = mem_with(json!({"agent_id": "alice"}));
        assert!(require_caller_owns_memory(&mem, "daemon", false, SITE).is_none());
    }

    #[test]
    fn inbox_target_passes_when_allowed() {
        let mem = mem_with(json!({
            "agent_id": "alice",
            "target_agent_id": "bob",
        }));
        // allow_inbox = true (DELETE case): bob is the inbox target,
        // permitted to consume the message.
        assert!(require_caller_owns_memory(&mem, "bob", true, SITE).is_none());
    }

    #[test]
    fn inbox_target_blocked_when_disallowed() {
        let mem = mem_with(json!({
            "agent_id": "alice",
            "target_agent_id": "bob",
        }));
        // allow_inbox = false (UPDATE/PROMOTE case): bob may NOT
        // mutate alice's row even though he's the inbox target.
        assert!(require_caller_owns_memory(&mem, "bob", false, SITE).is_some());
    }

    #[test]
    fn inbox_target_mismatch_blocked() {
        let mem = mem_with(json!({
            "agent_id": "alice",
            "target_agent_id": "carol",
        }));
        // bob is neither owner nor inbox target.
        assert!(require_caller_owns_memory(&mem, "bob", true, SITE).is_some());
    }
}

/// #954 — DRY helper for the caller-vs-row-owner ownership gate that
/// guards mutating handlers (update, promote, delete, archive, restore,
/// link create / delete).
///
/// Returns `None` when the caller is permitted to mutate the row;
/// returns `Some(403 Forbidden response)` when ownership fails —
/// caller short-circuits with `return` on the `Some` branch.
///
/// The decision is the ONE mutation predicate
/// ([`crate::identity::owner_stamp::metadata_admits_mutation`], #3124) plus
/// the pre-existing sqlite `daemon` pass-through:
/// - an UNSTAMPED row (missing / null / `""` `agent_id`) is admitted with a
///   WARN + counter under `AI_MEMORY_UNSTAMPED_MUTATION=warn` (the default —
///   the pre-#3124 legacy-unowned carve-out) and refused under `refuse`;
/// - a MALFORMED (non-string) `agent_id` is never matched or admitted;
/// - `caller == "daemon"` → daemon-origin path exempt; the audit
///   chain captures the daemon-origin write via signed_events.
/// - `allow_inbox && metadata.target_agent_id == caller` on a row that is
///   not unstamped → the sender-stamped inbox carve-out from the DELETE
///   handler. Only the recipient of an inbox message may delete it; passing
///   `allow_inbox = false` disables this carve-out for handlers
///   (update / promote) where the inbox target should NOT be able
///   to mutate someone else's row.
///
/// **Wire shape on rejection (#3426, folding #3339).** Two leak-resistant
/// refusals, chosen by whether the caller may READ the row at all — the
/// same two answers the postgres branch already gave, because its
/// handlers fetch through a visibility-scoped SAL `get`:
/// - not readable by the caller (another agent's `private` row — the
///   default, since a row with no `metadata.scope` key is private) →
///   [`hidden_row_refusal`]: `404 {"error": "not found"}`, byte-identical
///   to the read path's answer, so the write path is no longer an
///   existence oracle;
/// - readable but not owned (a `collective` row, a subtree-scoped row in
///   the caller's subtree, or an unstamped row under
///   `AI_MEMORY_UNSTAMPED_MUTATION=refuse`) → [`owner_gate_refusal`]:
///   `403 {"error": "caller does not own this memory", "code": "NOT_OWNER",
///   "caller": "<caller>", "id": "<id>"}`. An unstamped refusal additionally
///   carries `"reason"` naming the `reown` remedy (additive, #3124).
///
/// Neither body names the owning agent id. Pre-#3426 the refusal carried
/// an `"owner"` field, disclosing WHO holds a row to a caller that is not
/// entitled to it; the owner is now emitted only to the server-side
/// [`super::AUTHZ_TRACE_TARGET`] warn line.
#[must_use]
pub fn require_caller_owns_memory(
    mem: &Memory,
    caller: &str,
    allow_inbox: bool,
    site: crate::identity::owner_stamp::MutationSite,
) -> Option<axum::response::Response> {
    require_caller_owns_memory_with_mode(
        mem,
        caller,
        allow_inbox,
        site,
        crate::identity::owner_stamp::mode(),
    )
}

/// [`require_caller_owns_memory`] under an explicit unstamped-row posture —
/// the seam unit tests use to pin both postures without touching the
/// process environment.
#[must_use]
pub(crate) fn require_caller_owns_memory_with_mode(
    mem: &Memory,
    caller: &str,
    allow_inbox: bool,
    site: crate::identity::owner_stamp::MutationSite,
    mode: crate::identity::owner_stamp::UnstampedMutationMode,
) -> Option<axum::response::Response> {
    use crate::identity::owner_stamp::{OwnerStamp, REASON_UNSTAMPED_REFUSED};
    if caller == crate::identity::sentinels::DAEMON_PRINCIPAL {
        return None;
    }
    // PR 9390 M1 — the visibility verdict comes FIRST for an unstamped row:
    // the #3124 `warn` posture admits an unstamped row for any caller, so
    // pre-fix a row the caller cannot read was written (PUT / DELETE /
    // promote) and answered 2xx where an absent id answered 404. A hidden
    // row now answers exactly like an absent one and nothing is written; a
    // VISIBLE unstamped row still meets the #3124 gate below unchanged.
    if OwnerStamp::of(&mem.metadata).is_unstamped()
        && !crate::visibility::is_readable_on_query(mem, Some(caller), Some(&mem.namespace))
    {
        return Some(hidden_row_refusal());
    }
    if crate::identity::owner_stamp::metadata_admits_mutation_with_mode(
        &mem.metadata,
        &mem.id,
        caller,
        allow_inbox,
        site,
        mode,
    ) {
        return None;
    }
    let stamp = OwnerStamp::of(&mem.metadata);
    let owner = stamp.owner_for_display();
    // #3426 — the owner id stays SERVER-SIDE. Operators keep the full
    // `caller != owner` attribution in this structured AUTHZ trace line;
    // the refused caller gets a body that names neither.
    tracing::warn!(
        target: super::AUTHZ_TRACE_TARGET,
        "ownership-gate refusal: caller {caller} != owner {owner} (id={})",
        mem.id
    );
    // #3426 / #3339 — hide-on-write for a row the caller cannot READ.
    // Pre-fix the sqlite branch answered `403 + owner` for a private row
    // owned by someone else while `GET` answered `404`, so the write path
    // was an existence AND identity oracle for rows the caller may not
    // see. The postgres branch already masked these (its handlers fetch
    // through a visibility-scoped `store.get`, which yields `NotFound` →
    // 404), so this converges sqlite ONTO the standing postgres contract
    // rather than inventing a third behaviour. Denial-preserving: a row
    // refused before is still refused, only less informatively. The
    // predicate is the canonical read funnel (#3348/#3549) with the row's
    // own namespace named, exactly as the kg handlers consult it.
    if !crate::visibility::is_readable_on_query(mem, Some(caller), Some(&mem.namespace)) {
        return Some(hidden_row_refusal());
    }
    let resource = RefusedResource::Memory(&mem.id);
    if stamp.is_unstamped() {
        // #3124 — the unstamped-row refusal keeps its additive `reason`
        // naming the `reown` remedy. There is no owner to leak here.
        return Some(owner_gate_refusal_with_reason(
            crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY,
            Some(caller),
            resource,
            REASON_UNSTAMPED_REFUSED,
        ));
    }
    Some(owner_gate_refusal(
        crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY,
        Some(caller),
        resource,
    ))
}

/// #3426 — which id(s) an [`owner_gate_refusal`] echoes back, as a closed
/// set rather than caller-supplied key strings (rust-1.98 API-09 /
/// ERRORS-09).
///
/// The gate sites differ only in what the refused row is CALLED on the
/// wire — `id` for a memory the caller addressed directly, `source_id` for
/// the source row of a graph edge, `source_id` + `target_id` for a link
/// the caller asked to sever — and a closed enum keeps a future site from
/// inventing a key (`"owner"` included) by passing a literal. Every value
/// here was SUPPLIED by the refused caller, so echoing it discloses nothing
/// it did not already know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusedResource<'a> {
    /// The memory the caller addressed directly, echoed as `id`.
    Memory(&'a str),
    /// The source row of a link / graph traversal, echoed as `source_id`.
    SourceMemory(&'a str),
    /// Both endpoints of a link the caller asked to sever, echoed as
    /// `source_id` + `target_id`.
    Link {
        /// The edge's source memory id.
        source_id: &'a str,
        /// The edge's target memory id.
        target_id: &'a str,
    },
    /// #3407 — the namespace whose governance standard the caller asked to
    /// bind or clear, echoed as `namespace`.
    Namespace(&'a str),
    /// #3407 — the webhook subscription the caller asked to remove, echoed
    /// as `id` (the same key the success envelope uses).
    Subscription(&'a str),
    /// #8994 — the root row of a lineage walk, echoed as `id` (the key the
    /// lineage success envelope uses).
    LineageRoot(&'a str),
}

impl RefusedResource<'_> {
    /// Insert this resource's id field(s) into a refusal body.
    fn write_into(self, body: &mut serde_json::Map<String, serde_json::Value>) {
        match self {
            Self::Memory(id) => {
                body.insert("id".to_string(), json!(id));
            }
            Self::SourceMemory(source_id) => {
                body.insert("source_id".to_string(), json!(source_id));
            }
            Self::Link {
                source_id,
                target_id,
            } => {
                body.insert("source_id".to_string(), json!(source_id));
                body.insert("target_id".to_string(), json!(target_id));
            }
            Self::Namespace(namespace) => {
                body.insert("namespace".to_string(), json!(namespace));
            }
            Self::Subscription(id) | Self::LineageRoot(id) => {
                body.insert("id".to_string(), json!(id));
            }
        }
    }
}

/// #3426 — the single leak-resistant wire shape for EVERY cross-owner
/// authorization refusal on the HTTP surface.
///
/// The owning agent id is deliberately **not a parameter**: a refusal
/// built through this constructor is structurally incapable of naming the
/// owner, so a future gate cannot reintroduce the disclosure by copying a
/// neighbouring `json!` literal. The owner belongs in the server-side
/// [`super::AUTHZ_TRACE_TARGET`] warn line at the call site, never on the
/// wire.
///
/// `caller` is `Option` because the postgres branch reaches this refusal
/// through `postgres_gate::store_err_to_response`, which maps a bare
/// [`crate::store::StoreError`] and has no caller principal in scope;
/// omitting the field is strictly less disclosure, never more.
///
/// **Wire shape.** `403 Forbidden` with body
/// `{"error": "<error>", "code": "NOT_OWNER", "caller": "<caller>", ...ids}`,
/// where the id key(s) come from [`RefusedResource`] and `"caller"` is
/// present only when known. `code` is the closed-vocabulary
/// [`crate::errors::error_codes::NOT_OWNER`] slug on every site; `error`
/// is the per-gate SSOT message (`errors::msg::CALLER_DOES_NOT_OWN_MEMORY`
/// / `CALLER_NOT_SOURCE_MEMORY_OWNER` / `CALLER_NOT_LINK_ENDPOINT_OWNER`),
/// byte-identical on both backends because it is the same const the SAL
/// adapters put in `StoreError::PermissionDenied.reason`.
#[must_use]
pub fn owner_gate_refusal(
    error: &str,
    caller: Option<&str>,
    resource: RefusedResource<'_>,
) -> axum::response::Response {
    let body = owner_gate_refusal_body(error, caller, resource);
    (StatusCode::FORBIDDEN, Json(serde_json::Value::Object(body))).into_response()
}

/// [`owner_gate_refusal`] with an additive `"reason"` field — the #3124
/// unstamped-row remedy. Still takes no owner parameter.
#[must_use]
pub fn owner_gate_refusal_with_reason(
    error: &str,
    caller: Option<&str>,
    resource: RefusedResource<'_>,
    reason: &str,
) -> axum::response::Response {
    let mut body = owner_gate_refusal_body(error, caller, resource);
    body.insert("reason".to_string(), json!(reason));
    (StatusCode::FORBIDDEN, Json(serde_json::Value::Object(body))).into_response()
}

fn owner_gate_refusal_body(
    error: &str,
    caller: Option<&str>,
    resource: RefusedResource<'_>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut body = serde_json::Map::new();
    body.insert("error".to_string(), json!(error));
    body.insert(
        "code".to_string(),
        json!(crate::errors::error_codes::NOT_OWNER),
    );
    if let Some(caller) = caller {
        body.insert("caller".to_string(), json!(caller));
    }
    resource.write_into(&mut body);
    body
}

/// #3426 / #3339 — the hide-on-write refusal for a row the caller is not
/// entitled to READ, byte-identical to the `404` body the read path and
/// the postgres branch already return, so a non-owner cannot tell
/// "exists but not yours" from "does not exist".
#[must_use]
pub fn hidden_row_refusal() -> axum::response::Response {
    (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response()
}

/// #8994 — whether the caller may READ a row an id-addressed route found.
///
/// A route that finds a row the caller cannot read must answer exactly as
/// it answers for an id that names no row at all; otherwise the answer is
/// an existence oracle for private rows. The verdict is the canonical read
/// funnel (#3348/#3549) with the row's own namespace named, the same
/// predicate [`require_caller_owns_memory_with_mode`] consults. The daemon
/// principal reads everything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowVisibility {
    /// The caller may read the row; an ownership refusal stays `403`.
    Visible,
    /// The caller may not read the row (or no row exists): the route
    /// answers its own not-found shape via [`not_visible_refusal`].
    NotVisible,
}

impl RowVisibility {
    /// The read-funnel verdict for `mem` as seen by `caller`.
    #[must_use]
    pub fn of(mem: &Memory, caller: &str) -> Self {
        if caller == crate::identity::sentinels::DAEMON_PRINCIPAL
            || crate::visibility::is_readable_on_query(mem, Some(caller), Some(&mem.namespace))
        {
            Self::Visible
        } else {
            Self::NotVisible
        }
    }

    /// The verdict from a visibility-scoped lookup (the postgres
    /// `store.get` with the caller's context): a row it returned is
    /// visible, a row it did not return is not.
    #[must_use]
    pub fn from_scoped_lookup(found: bool) -> Self {
        if found {
            Self::Visible
        } else {
            Self::NotVisible
        }
    }
}

/// #8994 — the ONE not-found answer per refused resource, used for a row
/// that does not exist AND for a row the caller cannot read, on both
/// backends, so the two cases are byte-identical on the wire.
///
/// - [`RefusedResource::SourceMemory`]: `404 {"error": SOURCE_MEMORY_NOT_FOUND, "source_id"}`
/// - [`RefusedResource::LineageRoot`]: `404 {"error": SOURCE_MEMORY_NOT_FOUND, "id"}`
/// - every other resource: [`hidden_row_refusal`] (`404 {"error": "not found"}`)
///
/// Every echoed id was supplied by the caller, so it discloses nothing.
#[must_use]
pub fn not_visible_refusal(resource: RefusedResource<'_>) -> axum::response::Response {
    match resource {
        RefusedResource::SourceMemory(_) | RefusedResource::LineageRoot(_) => {
            let mut body = serde_json::Map::new();
            body.insert(
                "error".to_string(),
                json!(crate::errors::msg::SOURCE_MEMORY_NOT_FOUND),
            );
            resource.write_into(&mut body);
            (StatusCode::NOT_FOUND, Json(serde_json::Value::Object(body))).into_response()
        }
        RefusedResource::Memory(_)
        | RefusedResource::Link { .. }
        | RefusedResource::Namespace(_)
        | RefusedResource::Subscription(_) => hidden_row_refusal(),
    }
}

/// #8994 / #9043 — the one unlink gate both backends of `DELETE
/// /api/v1/links` consult.
///
/// `source` is the source row **only when the caller can read it** (`None`
/// for a source that is absent OR not visible). `target` is the target row
/// when one was found, with its [`RowVisibility`]; a visibility-scoped
/// lookup (postgres) only ever hands in visible targets. The ownership
/// predicate sees the target row whatever its visibility, so hiding a row
/// never widens an admission.
///
/// - daemon: admitted (`None`);
/// - neither endpoint visible: [`not_visible_refusal`] for the link, so a
///   private pair answers like a decoy pair and nothing is written;
/// - the source visible: the canonical `unlink_admitted` predicate;
/// - the source absent or not visible: the same [`not_visible_refusal`]
///   whatever the target (PR 9390 L3: pre-fix the owner of the target was
///   admitted, so it could remove a link from another agent's hidden source
///   and learn the source exists);
/// - otherwise `403 NOT_OWNER` with [`crate::errors::msg::CALLER_NOT_LINK_ENDPOINT_OWNER`].
#[must_use]
pub fn unlink_gate(
    source: Option<&Memory>,
    target: Option<(&Memory, RowVisibility)>,
    source_id: &str,
    target_id: &str,
    caller: &str,
    site: crate::identity::owner_stamp::MutationSite,
) -> Option<axum::response::Response> {
    use crate::identity::owner_stamp::unlink_admitted;
    if caller == crate::identity::sentinels::DAEMON_PRINCIPAL {
        return None;
    }
    let resource = RefusedResource::Link {
        source_id,
        target_id,
    };
    let Some(src) = source else {
        return Some(not_visible_refusal(resource));
    };
    let admitted = unlink_admitted(
        &src.metadata,
        target.map(|(t, _)| &t.metadata),
        source_id,
        caller,
        site,
    );
    if admitted {
        return None;
    }
    tracing::warn!(
        target: super::AUTHZ_TRACE_TARGET,
        "DELETE /api/v1/links 403: caller {caller} owns neither endpoint \
         (source_id={source_id}, target_id={target_id})"
    );
    Some(owner_gate_refusal(
        crate::errors::msg::CALLER_NOT_LINK_ENDPOINT_OWNER,
        Some(caller),
        resource,
    ))
}

#[cfg(test)]
mod not_visible_refusal_tests_8994 {
    use super::*;
    use serde_json::json;

    const SITE: crate::identity::owner_stamp::MutationSite =
        crate::identity::owner_stamp::MutationSite::sqlite(
            crate::identity::owner_stamp::funnel::UNLINK,
        );
    const OWNER: &str = "ai:alice";
    const STRANGER: &str = "ai:mallory";

    fn mem(id: &str, owner: &str, scope: &str) -> Memory {
        let mut m = super::require_caller_owns_memory_tests::mem_with(json!({
            "agent_id": owner,
            "scope": scope,
        }));
        m.id = id.to_string();
        m
    }

    async fn body_of(resp: axum::response::Response) -> (StatusCode, Vec<u8>) {
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .map(|b| b.to_vec())
            .unwrap_or_default();
        (status, bytes)
    }

    #[test]
    fn visibility_follows_the_canonical_read_predicate() {
        let private = mem("p", OWNER, "private");
        let collective = mem("c", OWNER, "collective");
        assert_eq!(RowVisibility::of(&private, OWNER), RowVisibility::Visible);
        assert_eq!(
            RowVisibility::of(&private, STRANGER),
            RowVisibility::NotVisible
        );
        assert_eq!(
            RowVisibility::of(&collective, STRANGER),
            RowVisibility::Visible
        );
        assert_eq!(
            RowVisibility::of(&private, crate::identity::sentinels::DAEMON_PRINCIPAL),
            RowVisibility::Visible
        );
        assert_eq!(
            RowVisibility::from_scoped_lookup(true),
            RowVisibility::Visible
        );
        assert_eq!(
            RowVisibility::from_scoped_lookup(false),
            RowVisibility::NotVisible
        );
    }

    #[tokio::test]
    async fn not_visible_refusal_bodies_are_exact() {
        let (s, b) = body_of(not_visible_refusal(RefusedResource::SourceMemory("x1"))).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();
        assert_eq!(
            v,
            json!({"error": crate::errors::msg::SOURCE_MEMORY_NOT_FOUND, "source_id": "x1"})
        );
        let (s, b) = body_of(not_visible_refusal(RefusedResource::LineageRoot("r1"))).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();
        assert_eq!(
            v,
            json!({"error": crate::errors::msg::SOURCE_MEMORY_NOT_FOUND, "id": "r1"})
        );
        for resource in [
            RefusedResource::Memory("m1"),
            RefusedResource::Link {
                source_id: "a",
                target_id: "b",
            },
        ] {
            let (s, b) = body_of(not_visible_refusal(resource)).await;
            assert_eq!(s, StatusCode::NOT_FOUND);
            let (hs, hb) = body_of(hidden_row_refusal()).await;
            assert_eq!((s, b), (hs, hb), "one hidden-row shape for {resource:?}");
        }
    }

    /// The private pair and the decoy pair are byte-identical for a
    /// stranger; a visible pair the stranger does not own keeps 403.
    #[tokio::test]
    async fn unlink_gate_private_pair_equals_decoy_pair() {
        let src = mem("s", OWNER, "private");
        let tgt = mem("t", OWNER, "private");
        let private = unlink_gate(
            None,
            Some((&tgt, RowVisibility::of(&tgt, STRANGER))),
            "s",
            "t",
            STRANGER,
            SITE,
        );
        let decoy = unlink_gate(None, None, "s", "t", STRANGER, SITE);
        let (ps, pb) =
            body_of(private.unwrap_or_else(|| (StatusCode::OK, "").into_response())).await;
        let (ds, db) = body_of(decoy.unwrap_or_else(|| (StatusCode::OK, "").into_response())).await;
        assert_eq!(ps, StatusCode::NOT_FOUND);
        assert_eq!((ps, pb), (ds, db));

        let csrc = mem("s", OWNER, "collective");
        let refused = unlink_gate(Some(&csrc), None, "s", "t", STRANGER, SITE);
        let (rs, _) =
            body_of(refused.unwrap_or_else(|| (StatusCode::OK, "").into_response())).await;
        assert_eq!(rs, StatusCode::FORBIDDEN, "visible but not owned keeps 403");

        assert!(
            unlink_gate(
                Some(&src),
                Some((&tgt, RowVisibility::Visible)),
                "s",
                "t",
                OWNER,
                SITE
            )
            .is_none()
        );
        assert!(
            unlink_gate(
                None,
                None,
                "s",
                "t",
                crate::identity::sentinels::DAEMON_PRINCIPAL,
                SITE
            )
            .is_none()
        );
    }

    /// PR 9390 (code L3) — a source the caller cannot see answers like
    /// `(None, None)` even when the caller owns (and sees) the target:
    /// the target owner deleting the edge would be a 200-versus-404
    /// existence oracle on the hidden source.
    #[tokio::test]
    async fn unlink_gate_hidden_source_owned_target_equals_decoy_9390() {
        let decoy = unlink_gate(None, None, "s", "t", STRANGER, SITE);
        let (ds, db) = body_of(decoy.unwrap_or_else(|| (StatusCode::OK, "").into_response())).await;
        assert_eq!(ds, StatusCode::NOT_FOUND);
        for scope in ["private", "collective"] {
            let tgt = mem("t", STRANGER, scope);
            let hidden_source = unlink_gate(
                None,
                Some((&tgt, RowVisibility::of(&tgt, STRANGER))),
                "s",
                "t",
                STRANGER,
                SITE,
            );
            let (hs, hb) =
                body_of(hidden_source.unwrap_or_else(|| (StatusCode::OK, "").into_response()))
                    .await;
            assert_eq!(
                (hs, hb),
                (ds, db.clone()),
                "{scope} owned target, hidden source answers like the decoy pair"
            );
        }
    }

    /// PR 9390 M1 — a refusal on a row the caller cannot read renders as
    /// not-found for EVERY reason (the PostgreSQL #1628 unstamped reasons
    /// included), byte-equal to the owner-reason refusal.
    #[cfg(feature = "sal")]
    #[tokio::test]
    async fn not_visible_refusal_hides_every_reason_9390() {
        use crate::store::StoreError;
        let deny = |reason: &str| StoreError::PermissionDenied {
            action: "update".into(),
            target: "row-9390".into(),
            reason: reason.into(),
        };
        let (ws, wb) = body_of(super::super::store_err_to_response_for(
            deny(crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY),
            RowVisibility::NotVisible,
        ))
        .await;
        assert_eq!(ws, StatusCode::NOT_FOUND);
        for reason in [
            "memory has no agent_id stamp; tenant writes refused (use admin path)",
            "memory has no agent_id stamp; tenant deletes refused (use admin path)",
            "memory has no agent_id stamp; tenant archives refused (use admin path)",
            "any other refusal reason",
        ] {
            let (s, b) = body_of(super::super::store_err_to_response_for(
                deny(reason),
                RowVisibility::NotVisible,
            ))
            .await;
            assert_eq!((s, b), (ws, wb.clone()), "{reason}");
            // A visible row keeps its 403: the refusal is about ownership.
            let (vs, _) = body_of(super::super::store_err_to_response_for(
                deny(reason),
                RowVisibility::Visible,
            ))
            .await;
            assert_eq!(vs, StatusCode::FORBIDDEN, "{reason}");
        }
    }
}
