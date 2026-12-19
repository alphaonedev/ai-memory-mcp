// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Lease MCP handlers and expired-lease sweep helper split from
//! `src/mcp/tools/action.rs`.

use crate::mcp::param_names;
use serde_json::{Value, json};

/// #2997 — piggyback the lease-expiry sweep on the MCP coordination read /
/// lease surfaces so an MCP-stdio-only deployment (the default topology — no
/// `bootstrap_serve` background `lease_sweep`, and no HTTP route to create an
/// action or acquire a lease) still reclaims a dead worker's expired lease AND
/// requeues its stranded `claimed` action back to `pending`. Without this, an
/// action a dead worker claimed is stranded forever (`action_frontier` returns
/// `[]` while `action_get` shows `state:claimed, claimed_by:ai:dead-worker`),
/// reconciled by no surface.
///
/// Best-effort: a sweep failure is logged, never surfaced to the caller — the
/// caller's own op (frontier / next / lease acquire / lease get) still runs.
pub(super) fn sweep_expired_leases_best_effort(conn: &rusqlite::Connection) {
    let now = chrono::Utc::now().timestamp();
    if let Err(e) = crate::actions::sweep_expired_leases_audited(conn, now) {
        tracing::warn!(
            target: "coordination.lease_sweep",
            "mcp piggybacked lease sweep failed (best-effort): {e}"
        );
    }
}

/// Typed error carrier for split action/lease helpers; unwrapped to `String`
/// at the thin `pub fn handle_*` MCP dispatch wrappers in `action.rs` so
/// `QUAL_6_CEILING` stays unchanged.
#[derive(Debug)]
pub(super) struct HandlerError(pub(super) String);

impl HandlerError {
    pub(super) fn into_string(self) -> String {
        self.0
    }
}

impl std::fmt::Display for HandlerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HandlerError {}

impl From<String> for HandlerError {
    fn from(value: String) -> Self {
        Self(value)
    }
}

// #3361 (SECURITY) — resolve the lease `holder` to the AUTHENTICATED caller
// principal instead of trusting the wire string.
//
// A lease is the ownership primitive of the coordination substrate, yet
// `holder` was a bare, unauthenticated, caller-asserted string read with
// `require_str` alone. `memory_lease_get` publishes the current holder, so
// any co-located agent could read `ai:alice`, replay it into
// `memory_lease_release` / `memory_lease_renew` / `memory_lease_acquire` and
// release, extend or steal a lease it never held — and the string was never
// run through `validate_agent_id`, so control characters, spaces and
// [`crate::validate::RESERVED_AGENT_IDS`] sentinels landed in the
// `coordination_audit` identity fields (log injection) and wedged
// `claimed_by`-bound transitions.
//
// This routes the wire value through
// [`crate::identity::resolve_governance_subject`] — the same control #3171
// and #3363 applied to every other caller-asserted principal:
// - the value is ALWAYS wire-strict-validated (`validate_agent_id`), in both
//   postures, so control chars / reserved sentinels are refused outright;
// - under the MULTI-TENANT posture (`AI_MEMORY_AGENT_ID` set) the holder is
//   BOUND to the resolved caller: a `holder` naming anyone else is REFUSED,
//   so a non-holder can no longer release, renew or steal another agent's
//   lease;
// - under the SINGLE-OPERATOR default (env unset) resolution is unchanged —
//   the validated wire value is returned, so zero-config coordination (a
//   worker label such as `w1`) is byte-identical to pre-#3361.
//
// `mcp_client` is deliberately `None`, matching every #3363 call site:
// `resolve_agent_id` consults the clientInfo-synthesized id only at step 3,
// which is reachable ONLY when the explicit value is absent — and `holder`
// is schema-REQUIRED, so [`crate::mcp::param_guard::require_str`] has
// already guaranteed a non-empty explicit value here.
//
// # Errors
// `"holder is required"` when the field is missing/blank/non-string, the
// `validate_agent_id` refusal, or the caller-mismatch refusal.

/// MCP handler for `memory_lease_acquire`. Acquires a single-holder lease
/// on an action via [`crate::actions::lease_acquire`]. The `expires_at`
/// timestamp is computed internally from `ttl_secs` (default 60) so callers
/// never marshal wall-clock time.
///
/// This is the SQLITE-LOCAL MCP-stdio lease surface: it holds a bare
/// `rusqlite::Connection` and calls the `crate::actions::*` free-function
/// directly (MCP stdio is structurally sqlite-only, #1675). It is the ONLY
/// production caller of the lease acquire operation at v1.0.0 — a
/// postgres-backed daemon has no lease-acquire surface (leases are node-local
/// and do not federate). See the #2513 reachability note on
/// [`crate::store::MemoryStore::lease_acquire`]: a future pg-reachable lease
/// wire surface MUST dispatch through the SAL trait (`app.store.lease_acquire`),
/// not this handler.
///
/// # Errors
/// - `lease conflict: <id> held by another holder` when a non-expired lease
///   is held by a different holder.
/// - The stringified `rusqlite` error on query/insert failure.
pub(super) fn lease_acquire(
    conn: &rusqlite::Connection,
    params: &Value,
    action_id: &str,
    holder: &str,
) -> Result<Value, HandlerError> {
    // #3374 — `ttl_secs` is an `i64`-declared OPTIONAL. Pre-fix a
    // present-but-non-integer value (`"60"`, `60.5`, `true`) read as ABSENT via
    // `as_i64()` and silently took the 60s server default, so a caller that
    // asked for a long lease got a short one and its work was reclaimed under
    // it by the expiry sweep. Refuse the wrong TYPE here; `validate_ttl_secs`
    // below still owns the RANGE (<=0 / >1yr).
    let ttl_secs =
        crate::mcp::param_guard::optional_i64(params, param_names::TTL_SECS)?.unwrap_or(60);

    // #1806 — clamp the caller-supplied TTL (reject <=0 / >1yr) + checked add,
    // mirroring the memory-write path (validate::validate_ttl_secs). Without it
    // an unbounded ttl_secs mints a never-reclaimed lease (coordination
    // starvation) and `now + ttl_secs` overflow-panics on i64::MAX.
    crate::validate::validate_ttl_secs(Some(ttl_secs)).map_err(|e| e.to_string())?;
    // Minor (A6-13) — acquiring a lease on a MISSING action would surface the
    // raw `leases.action_id` FK-constraint violation; return the typed
    // not-found instead (mirrors `handle_action_transition`'s not-found shape).
    if crate::actions::get(conn, action_id)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("get", e))?
        .is_none()
    {
        return Err(HandlerError(format!("action not found: {action_id}")));
    }
    let now = chrono::Utc::now().timestamp();
    let expires_at = now
        .checked_add(ttl_secs)
        .ok_or_else(|| crate::coordination_guard::TTL_SECS_OVERFLOW.to_string())?;
    match crate::actions::lease_acquire(conn, action_id, holder, now, expires_at)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("lease_acquire", e))?
    {
        crate::actions::LeaseAcquire::Conflict => Err(HandlerError(format!(
            "lease conflict: {action_id} held by another holder"
        ))),
        crate::actions::LeaseAcquire::Acquired(l) => {
            // #7098 - the acquire audit row is appended by
            // `crate::actions::lease_acquire` inside its own transaction.
            Ok(json!({
                "lease": serde_json::to_value(&l).map_err(|e| e.to_string())?,
            }))
        }
    }
}

/// MCP handler for `memory_lease_renew`. Heartbeat-renews an owned lease via
/// [`crate::actions::lease_renew`]. `expires_at` is computed internally from
/// `ttl_secs` (default 60).
///
/// # Errors
/// - `no lease held by <holder> on <action_id>` when no lease matches.
/// - The stringified `rusqlite` error on query/update failure.
pub(super) fn lease_renew(
    conn: &rusqlite::Connection,
    params: &Value,
    action_id: &str,
    holder: &str,
) -> Result<Value, HandlerError> {
    // #3374 — `ttl_secs` is an `i64`-declared OPTIONAL; see
    // `handle_lease_acquire`. Refuse the wrong TYPE; the RANGE stays owned by
    // `validate_ttl_secs` below.
    let ttl_secs =
        crate::mcp::param_guard::optional_i64(params, param_names::TTL_SECS)?.unwrap_or(60);

    // #1806 — clamp + checked add (see lease_acquire).
    crate::validate::validate_ttl_secs(Some(ttl_secs)).map_err(|e| e.to_string())?;
    let now = chrono::Utc::now().timestamp();
    let expires_at = now
        .checked_add(ttl_secs)
        .ok_or_else(|| crate::coordination_guard::TTL_SECS_OVERFLOW.to_string())?;
    match crate::actions::lease_renew(conn, action_id, holder, now, expires_at)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("lease_renew", e))?
    {
        None => Err(HandlerError(format!(
            "no lease held by {holder} on {action_id}"
        ))),
        Some(l) => {
            // #7098 - the renew audit row is appended by
            // `crate::actions::lease_renew` inside its own transaction.
            Ok(json!({
                "lease": serde_json::to_value(&l).map_err(|e| e.to_string())?,
            }))
        }
    }
}

/// MCP handler for `memory_lease_release`. Releases an owned lease via
/// [`crate::actions::lease_release`]. Returns `released: <bool>` — `false`
/// when no matching lease existed.
///
/// # Errors
/// Returns the stringified `rusqlite` error on delete failure.
pub(super) fn lease_release(
    conn: &rusqlite::Connection,
    action_id: &str,
    holder: &str,
) -> Result<Value, HandlerError> {
    let released = crate::actions::lease_release(conn, action_id, holder)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("lease_release", e))?;

    // #7098 - the release audit row (written only when a row was removed) is
    // appended by `crate::actions::lease_release` inside its own transaction.
    Ok(json!({ "released": released }))
}

/// MCP handler for `memory_lease_get`. Reads the lease on an action via
/// [`crate::actions::lease_get`]. The `lease` field is `null` when no lease
/// row exists, mirroring how `memory_action_get` reports an absent row.
///
/// # Errors
/// Returns the stringified `rusqlite` error on query failure.
pub(super) fn lease_get(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, HandlerError> {
    // #3171 — schema-REQUIRED: `lease: null` for a blank id reads as "there is
    // no lease on that action", which is a different claim from "you did not
    // name an action".
    let action_id = crate::mcp::param_guard::require_str(params, param_names::ACTION_ID)?;
    let found = crate::actions::lease_get(conn, action_id)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("lease_get", e))?;
    // #3367 — an EXPIRED lease must not read as LIVE. `lease_get` returns the row
    // regardless of expiry; a lapsed lease (`expires_at <= now`) is reported as
    // absent (`null`) — the same view the next frontier/next/acquire sweep produces
    // once it reclaims the row. Pure read: no state change on a GET (the reclaim
    // still happens on the allocating paths that piggyback the sweep).
    let now = chrono::Utc::now().timestamp();
    let lease = match found {
        Some(l) if l.expires_at > now => serde_json::to_value(&l).map_err(|e| e.to_string())?,
        _ => Value::Null,
    };
    Ok(json!({ "lease": lease }))
}
