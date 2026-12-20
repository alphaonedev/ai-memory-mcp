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
    //    #9616 — through the one header reader, so a non-UTF-8 or
    //    repeated header is the same named refusal as a malformed one.
    let resolved = crate::handlers::caller_identity::resolve_caller(headers, body)
        .map_err(|refusal| refusal.message().to_string())?;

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
/// On a MISSING `X-Agent-Id` header the function synthesizes
/// `anonymous:req-<uuid8>` (the documented anonymous default of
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
) -> Result<crate::store::CallerContext, axum::response::Response> {
    crate::handlers::caller_identity::resolve_caller(headers, body_agent_id)
        .map(crate::store::CallerContext::for_agent)
        .map_err(axum::response::IntoResponse::into_response)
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
    crate::handlers::caller_identity::resolve_caller(headers, body_agent_id)
        .map(crate::store::CallerContext::for_agent)
        .map_err(axum::response::IntoResponse::into_response)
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

mod ownership;
pub use ownership::{
    RefusedResource, RowVisibility, hidden_row_refusal, not_visible_refusal, owner_gate_refusal,
    owner_gate_refusal_with_reason, require_caller_owns_memory, unlink_gate,
};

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
pub(crate) use ownership::require_caller_owns_memory_with_mode;
#[cfg(test)]
mod ownership_tests;
