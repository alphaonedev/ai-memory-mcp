// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #2044 (v1.0.0, #2032-A) — HTTP-surface per-agent-key principal binding.
//!
//! Closes the two highest findings of the #2032 adversarial assessment, which
//! share ONE root cause: on the HTTP surface the `X-Agent-Id` header is a
//! SELF-ASSERTED principal while the `api_key` is only a SHARED transport
//! credential. So any api-key-bearing caller could
//!
//!   * **H1 (IDOR/BOLA)** set `X-Agent-Id: <victim>` and read/mutate another
//!     agent's `scope=private` rows on `GET/PUT/DELETE/promote /memories/{id}`;
//!   * **M1 (admin spoof)** set `X-Agent-Id: <admin>` and pass the
//!     [`crate::handlers::admin_role::require_admin`] allowlist gate.
//!
//! The fix is **per-agent-key principal binding**: a request asserting
//! `X-Agent-Id: X` must prove control of agent `X`'s enrolled per-agent api-key
//! (a server-held secret in the `agent_api_keys` table, `sha256(token) →
//! agent_id`) before the header identity is honored on the IDOR-sensitive
//! read/mutate and admin paths. The principal is keyed to a server-held secret,
//! NEVER a header (the #1570/#1582 lesson). Per the #1950 read-path freeze this
//! introduces NO new signed request envelope — it reuses the presented
//! per-agent key.
//!
//! #8590 also admits an active verified client-certificate mapping to the
//! effective caller. [`IdentityHeaders`] carries that typed request context;
//! copying wire headers alone never grants certificate authority.
//!
//! The [`crate::handlers::api_key_auth`] middleware BINDS the presented per-agent
//! key's `agent_id` onto the `X-Agent-Id` header; the IDOR/admin gates re-derive
//! the caller's [`AuthLevel`] self-containedly from the enrolled map + presented
//! `X-API-Key` ([`resolve_auth_level`]) and consume it. Posture is the tri-state
//! [`crate::config::HttpIdentityMode`] (`off`/`advisory`/`enforce`, default
//! `advisory`).

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;

use crate::config::HttpIdentityMode;

mod registry;
mod types;

#[cfg(any(test, feature = "test-support"))]
pub use registry::refresh_agent_keys;
#[cfg(feature = "sal")]
pub use registry::refresh_agent_keys_from_store;
pub use registry::{
    AgentKeyRefresh, DEFAULT_AGENT_KEY_REFRESH_SECS, ENV_AGENT_KEY_REFRESH_SECS, EnrolledAgentKeys,
    RegistryLoadState, refresh_agent_keys_from_sqlite, refresh_posture_note,
    resolve_agent_key_refresh_interval,
};
pub(crate) use registry::{LoadTicket, refresh_agent_keys_internal};
pub use types::{AuthLevel, IdentityHeaders, api_key_sha256_hex};

/// Re-derive the caller's [`AuthLevel`] from trusted certificate context or
/// the presented `X-API-Key` and live enrolled per-agent-key map.
///
/// Returns [`AuthLevel::KeyAuthenticated`] when an active certificate binding
/// from the typed request extension matches `caller`, or the presented api-key is an
/// enrolled per-agent key whose bound `agent_id` EQUALS `caller` (the header the
/// [`crate::handlers::api_key_auth`] middleware already bound to the key-derived
/// principal). Otherwise [`AuthLevel::Claimed`] — a shared-transport-key or
/// keyless caller whose `X-Agent-Id` is self-asserted. This is the level the
/// IDOR/admin gates consume; deriving it here (rather than trusting a header or
/// a caller-controlled field) keeps the principal keyed to a server-held secret.
#[must_use]
pub fn resolve_auth_level(
    enrolled: &EnrolledAgentKeys,
    headers: &IdentityHeaders,
    caller: &str,
) -> AuthLevel {
    // #8590 / ERRORS-09: equality is required even after middleware binding.
    // No wire header, inactive mapping or absent extension can establish proof.
    if headers.cert_agent.as_deref() == Some(caller) {
        return AuthLevel::KeyAuthenticated;
    }
    // #3418 — ONE snapshot for this decision. Taking it once (rather than
    // consulting the registry twice) means a concurrent refresh cannot make
    // the emptiness check and the lookup disagree.
    resolve_auth_level_in(&enrolled.snapshot(), headers, caller)
}

/// [`resolve_auth_level`] over an already-taken registry snapshot, so a caller
/// that also needs the registry's emptiness (the #7707 admin-elevation gate and
/// the #8574 credential-route gate) decides from the SAME view (#3418
/// single-snapshot rule). An empty map resolves to [`AuthLevel::Claimed`]
/// (nothing is enrolled, so nothing can be key-attested); callers that need to
/// distinguish "inert" from "claimed" use [`attested_level_snapshot`].
#[must_use]
pub fn resolve_auth_level_in(
    enrolled: &std::collections::HashMap<String, String>,
    headers: &axum::http::HeaderMap,
    caller: &str,
) -> AuthLevel {
    // #8590 / #10830 SEC-P1-2 — a mapped mTLS certificate proved THIS principal
    // at the authority chokepoint; it is a server-verified secret like the key.
    // Check it BEFORE `enrolled.is_empty()` so mTLS-only deployments (no
    // per-agent API keys enrolled) still resolve to `KeyAuthenticated`.
    if cert_proven_principal_is(caller) {
        return AuthLevel::KeyAuthenticated;
    }
    if enrolled.is_empty() {
        return AuthLevel::Claimed;
    }
    let token = headers
        .get(crate::HEADER_API_KEY)
        .and_then(|v| v.to_str().ok());
    let Some(token) = token else {
        return AuthLevel::Claimed;
    };
    let hash = api_key_sha256_hex(token);
    match enrolled.get(&hash) {
        Some(agent_id) if agent_id == caller => AuthLevel::KeyAuthenticated,
        _ => AuthLevel::Claimed,
    }
}

/// #7707 — emptiness AND level from ONE snapshot of the enrolled map.
///
/// Returns `None` when no per-agent key is enrolled (the inert, keyless
/// single-operator posture) and `Some(level)` otherwise. Because both facts
/// come from the same `Arc` snapshot, a live refresh that enrols the first keys
/// mid-request cannot make the emptiness check see an empty map while the level
/// lookup sees an armed one (or the reverse): the request is decided against
/// exactly one registry state (#3418).
#[must_use]
pub fn attested_level_snapshot(
    enrolled: &EnrolledAgentKeys,
    headers: &axum::http::HeaderMap,
    caller: &str,
) -> Option<AuthLevel> {
    let map = enrolled.snapshot();
    if map.is_empty() {
        return None;
    }
    Some(resolve_auth_level_in(&map, headers, caller))
}

/// #7707 (HIGH, authorization) — the ONE decision both admin-admission paths
/// ([`crate::handlers::admin_role::is_admin_caller_trusted`] and
/// [`crate::handlers::admin_role::require_admin`]) share.
///
/// `true` when admin elevation may be granted on this identity:
///
///   * no per-agent key is enrolled (inert, keyless daemon: unchanged), or
///   * the caller is key-attested ([`AuthLevel::is_key_bound`]).
///
/// `false` when keys are enrolled and the caller is only `Claimed`. This is
/// independent of [`HttpIdentityMode`]: `advisory` keeps its WARN-only
/// behaviour for ordinary identity decisions, but admin elevation is never
/// granted on a self-asserted identity once the operator enrolled keys.
#[must_use]
pub fn admin_identity_attested(
    enrolled: &EnrolledAgentKeys,
    headers: &axum::http::HeaderMap,
    caller: &str,
) -> bool {
    attested_level_snapshot(enrolled, headers, caller).is_none_or(AuthLevel::is_key_bound)
}

/// #2044 / #7707 — the closed-vocabulary 403 for an unattested named principal
/// on non-admin IDOR-sensitive surfaces (consumed by
/// [`enforce_sensitive_identity`] under `enforce`). Admin admission in
/// [`crate::handlers::admin_role::require_admin`] uses
/// [`admin_identity_attested`] and returns the generic
/// `403 {"error":"admin role required"}` instead so callers cannot enumerate
/// the admin allowlist (#7707 r2 S1).
#[must_use]
pub fn attested_identity_required_response(endpoint: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": "attested_identity_required",
            "message": "X-Agent-Id is self-asserted; present the agent's \
                        enrolled per-agent api-key (X-API-Key) to act as \
                        this principal",
            "endpoint": endpoint,
        })),
    )
        .into_response()
}

tokio::task_local! {
    /// #8590 — the principal a mapped mTLS client certificate proved for the
    /// request now running. Set ONLY by
    /// [`crate::handlers::authority::authority_layer`] (via
    /// [`with_cert_proven_principal`]) from the verified certificate binding;
    /// no request header or body can reach it.
    static CERT_PROVEN_PRINCIPAL: String;
}

/// Run `fut` (the rest of the request) with `principal` recorded as proven
/// by a mapped client certificate.
pub(crate) async fn with_cert_proven_principal<F: std::future::Future>(
    principal: String,
    fut: F,
) -> F::Output {
    CERT_PROVEN_PRINCIPAL.scope(principal, fut).await
}

/// `true` iff a mapped client certificate proved exactly `caller` for the
/// running request. Outside a scoped request (MCP, CLI, tests) it is `false`.
fn cert_proven_principal_is(caller: &str) -> bool {
    CERT_PROVEN_PRINCIPAL
        .try_with(|p| p == caller)
        .unwrap_or(false)
}

/// #2044 — convenience wrapper: re-derive the caller's [`AuthLevel`] from the
/// request + enrolled map ([`resolve_auth_level`]) and apply the posture gate
/// ([`enforce_sensitive_identity`]) in one call. Returns `Some(403)` to refuse.
/// This is the single line every non-admin IDOR-sensitive read/mutate handler
/// invokes (`require_admin` and `is_admin_caller_trusted` consume
/// [`admin_identity_attested`] instead per #7707).
///
/// **Fully inert when no per-agent keys are enrolled** (in EVERY mode): the
/// feature is off until an operator opts in by enrolling keys. This is what
/// keeps `advisory` (the v1.0.0 default) zero-WARN for a single-operator
/// deployment AND stops `enforce` from bricking every named caller when nobody
/// could possibly be key-attested (the #1985 unsatisfiable-default trap).
/// This per-handler gate (advisory WARN / enforce 403) only engages once at
/// least one per-agent key exists. Since #9341 B-1 (3-agent vote (71472661))
/// the authority-layer funnel refuses an unproven named caller under
/// `enforce` with zero keys enrolled, before any handler runs.
#[must_use]
pub fn enforce_for_request(
    enrolled: &EnrolledAgentKeys,
    mode: HttpIdentityMode,
    headers: &IdentityHeaders,
    caller: &str,
    endpoint: &str,
) -> Option<Response> {
    // #7707 — emptiness and level from ONE snapshot.
    let level = attested_level_snapshot(enrolled, headers, caller)?;
    enforce_sensitive_identity(mode, level, caller, endpoint)
}

/// #3155 (v1.0.0, security) — boot-time verdict on whether an `enforce`
/// identity gate is actually ARMED.
///
/// [`enforce_for_request`] (the per-handler gate) returns `None` on an EMPTY
/// enrolled map in every mode. Since #9341 (3-agent vote (71472661) B-1) the
/// authority-layer funnel refuses an unproven named caller under `enforce`
/// with zero keys enrolled too, so this posture serves only the anonymous
/// principal and certificate-mapped callers. #3155 made the posture visible
/// at boot; the verdict now says what the posture does.
///
/// Returns `Some(reason)` only for the `enforce` + zero enrolled per-agent
/// keys combination. The caller decides severity by
/// posture: WARN under the default (this changes NO request-path behaviour and
/// must not silently tighten a documented contract), REFUSE under `asi-hard`,
/// whose contract is that no security control may be disabled. Pure, so the
/// wiring and its tests share one decision.
#[must_use]
pub fn inert_enforce_boot_reason(mode: HttpIdentityMode, enrolled_count: usize) -> Option<String> {
    if mode != HttpIdentityMode::Enforce || enrolled_count > 0 {
        return None;
    }
    Some(format!(
        "{}=enforce is set but ZERO per-agent api-keys are enrolled, so no caller can prove \
         a named identity with a key: every request that names a principal (X-Agent-Id) \
         without a mapped client certificate is refused 403 attested_identity_required, and \
         only the anonymous principal (which owns nothing) is served (#9341). Enrol keys \
         with `ai-memory agents bind-api-key --agent-id <agent-id> --token-file <0600 path>`, \
         map client certificates, or set {}=advisory to serve and report named callers \
         instead (#3155).",
        crate::config::ENV_HTTP_ATTESTED_IDENTITY,
        crate::config::ENV_HTTP_ATTESTED_IDENTITY,
    ))
}

/// #2044 (v1.0.0, #2032-A / H1 IDOR) — the one-line IDOR gate for the
/// object-level read/mutate handlers (`GET/PUT/DELETE/promote /memories/{id}`).
/// Resolves the caller from the (middleware-bound) `X-Agent-Id` header and
/// applies [`enforce_for_request`]. Under `enforce`, a `Claimed` (shared-key)
/// caller acting as a NAMED principal is refused BEFORE the ownership /
/// visibility check — closing the cross-tenant IDOR where a shared-key holder
/// sets `X-Agent-Id: <victim>` to read/edit the victim's `scope=private` rows.
#[must_use]
pub fn enforce_idor_identity(
    enrolled: &EnrolledAgentKeys,
    mode: HttpIdentityMode,
    headers: &IdentityHeaders,
    endpoint: &str,
) -> Option<Response> {
    admit_idor_identity(enrolled, mode, headers, endpoint).err()
}

/// #8947 (v1.0.0, security) — [`enforce_idor_identity`] that also hands back
/// the principal it judged.
///
/// A handler that gates on the header and then re-reads the raw header string
/// for its visibility caller acts as a DIFFERENT principal than the one the
/// gate admitted: an empty `X-Agent-Id` is resolved to the anonymous request id
/// for the gate, but the raw read yields `""`. One resolution point cannot
/// disagree with itself, so the caller a handler acts as comes from here.
///
/// # Errors
///
/// The refusal [`Response`] of [`enforce_for_request`] (403 under `enforce`
/// for a shared-key caller acting as a named principal).
#[must_use = "the Ok principal is the only caller the gate judged; an Err is a refusal to return"]
pub fn admit_idor_identity(
    enrolled: &EnrolledAgentKeys,
    mode: HttpIdentityMode,
    headers: &IdentityHeaders,
    endpoint: &str,
) -> Result<String, Response> {
    let caller = crate::handlers::caller_identity::http_caller(headers)?;
    match enforce_for_request(enrolled, mode, headers, &caller, endpoint) {
        Some(refusal) => Err(refusal),
        None => Ok(caller),
    }
}

/// #2044 — the shared IDOR identity gate.
///
/// Consumed at the top of every non-admin IDOR-sensitive read/mutate handler
/// (admin admission in [`crate::handlers::admin_role::require_admin`] and
/// [`crate::handlers::admin_role::is_admin_caller_trusted`] uses
/// [`admin_identity_attested`] directly per #7707). Given the resolved posture,
/// the caller's re-derived [`AuthLevel`] (see [`resolve_auth_level`]), and the
/// `caller` id the handler is about to act as, returns:
///
///   * `None` — proceed (identity is acceptable for this posture);
///   * `Some(403)` — refuse (`enforce` posture, the caller is only `Claimed`
///     for an identity that is not the trivially-safe anonymous request id).
///
/// Under `advisory` (the v1.0.0 default) a `Claimed` sensitive caller is
/// ALLOWED but WARNed — inert + silent for a single-operator deployment because
/// `resolve_auth_level` returns `Claimed` and the anonymous/`==caller`
/// short-circuits fire. Under `off` the gate is a no-op.
#[must_use]
pub fn enforce_sensitive_identity(
    mode: HttpIdentityMode,
    level: AuthLevel,
    caller: &str,
    endpoint: &str,
) -> Option<Response> {
    if mode == HttpIdentityMode::Off {
        return None;
    }
    // A credential-bound caller (per-agent API key or active verified client
    // certificate mapping to this caller) has proved control of the principal.
    if level.is_key_bound() {
        return None;
    }
    // An anonymous caller is not an assertion of another agent's identity — it
    // only ever sees non-private rows and owns nothing durable, so it is never an
    // IDOR/admin lever. Carve out EVERY HTTP anonymous form so the gate is
    // consistent regardless of which resolver produced the caller string
    // (`enforce_idor_identity` → `anonymous:req-…` on absent/invalid header;
    // `http_caller_ctx` → `anonymous:invalid` on a resolve error) — #2095 MINOR
    // sentinel-divergence alignment. Mirrors the create-path anonymous carve-out.
    if caller.starts_with(crate::identity::sentinels::ANONYMOUS_REQ_PREFIX)
        || caller == crate::identity::sentinels::ANONYMOUS_INVALID
    {
        return None;
    }
    match mode {
        HttpIdentityMode::Off => None,
        HttpIdentityMode::Advisory => {
            tracing::warn!(
                target: crate::handlers::AUTHZ_TRACE_TARGET,
                endpoint,
                caller,
                "#2044 advisory: request acts as named principal {caller:?} on \
                 {endpoint} without a per-agent-key attestation (X-Agent-Id is \
                 self-asserted). Enroll a per-agent api-key + set \
                 AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY=enforce to refuse this."
            );
            None
        }
        HttpIdentityMode::Enforce => {
            tracing::warn!(
                target: crate::handlers::AUTHZ_TRACE_TARGET,
                endpoint,
                caller,
                "#2044 enforce: refused unattested named principal {caller:?} on {endpoint}"
            );
            Some(attested_identity_required_response(endpoint))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn attested_identity_required_response_message_is_single_spaced() {
        // #7707 r2 (L1): the wire text must stay the single-spaced base string.
        let resp = attested_identity_required_response("run_gc");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            v["message"],
            "X-Agent-Id is self-asserted; present the agent's enrolled per-agent api-key \
             (X-API-Key) to act as this principal"
        );
        assert!(!v["message"].as_str().unwrap().contains("  "));
        assert_eq!(v["error"], "attested_identity_required");
        assert_eq!(v["endpoint"], "run_gc");
        assert_eq!(bytes.len(), 183, "body length is the base 183 B");
    }

    fn headers_with(api_key: &str) -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        h.insert(crate::HEADER_API_KEY, api_key.parse().unwrap());
        h
    }

    #[test]
    fn attested_level_snapshot_reads_emptiness_and_level_from_one_map() {
        // #7707 (f): empty map is inert (None), never `Some(Claimed)`.
        let empty = EnrolledAgentKeys::empty();
        assert_eq!(
            attested_level_snapshot(&empty, &headers_with("k"), "root"),
            None
        );
        assert!(admin_identity_attested(&empty, &headers_with("k"), "root"));

        let mut map = std::collections::HashMap::new();
        map.insert(api_key_sha256_hex("root-key"), "root".to_string());
        let armed = EnrolledAgentKeys::from_map(map);
        // Bound key for this caller -> key-authenticated.
        assert_eq!(
            attested_level_snapshot(&armed, &headers_with("root-key"), "root"),
            Some(AuthLevel::KeyAuthenticated)
        );
        // Shared / unknown key, or another principal's key -> claimed, not attested.
        assert_eq!(
            attested_level_snapshot(&armed, &headers_with("shared"), "root"),
            Some(AuthLevel::Claimed)
        );
        assert_eq!(
            attested_level_snapshot(&armed, &headers_with("root-key"), "other"),
            Some(AuthLevel::Claimed)
        );
        assert_eq!(
            attested_level_snapshot(&armed, &axum::http::HeaderMap::new(), "root"),
            Some(AuthLevel::Claimed)
        );
        assert!(admin_identity_attested(
            &armed,
            &headers_with("root-key"),
            "root"
        ));
        assert!(!admin_identity_attested(
            &armed,
            &headers_with("shared"),
            "root"
        ));
    }

    #[test]
    fn enforce_for_request_follows_the_single_snapshot_decision() {
        // #7707: empty -> inert in every mode; armed + claimed -> mode decides.
        let empty = EnrolledAgentKeys::empty();
        let h: IdentityHeaders = headers_with("shared").into();
        for mode in [
            HttpIdentityMode::Off,
            HttpIdentityMode::Advisory,
            HttpIdentityMode::Enforce,
        ] {
            assert!(enforce_for_request(&empty, mode, &h, "root", "ep").is_none());
        }
        let mut map = std::collections::HashMap::new();
        map.insert(api_key_sha256_hex("root-key"), "root".to_string());
        let armed = EnrolledAgentKeys::from_map(map);
        assert!(
            enforce_for_request(&armed, HttpIdentityMode::Advisory, &h, "root", "ep").is_none()
        );
        assert!(enforce_for_request(&armed, HttpIdentityMode::Enforce, &h, "root", "ep").is_some());
    }

    #[test]
    fn off_mode_is_noop() {
        assert!(
            enforce_sensitive_identity(HttpIdentityMode::Off, AuthLevel::Claimed, "alice", "ep")
                .is_none()
        );
    }

    #[test]
    fn advisory_allows_claimed_named_principal() {
        // H1/M1 advisory posture: WARN but allow (default; inert for single-op).
        assert!(
            enforce_sensitive_identity(
                HttpIdentityMode::Advisory,
                AuthLevel::Claimed,
                "alice",
                "ep"
            )
            .is_none()
        );
    }

    #[test]
    fn enforce_refuses_claimed_named_principal() {
        // M1 regression: an unattested named principal is refused under enforce.
        assert!(
            enforce_sensitive_identity(
                HttpIdentityMode::Enforce,
                AuthLevel::Claimed,
                "alice",
                "ep"
            )
            .is_some()
        );
    }

    #[test]
    fn enforce_allows_key_bound_caller() {
        assert!(
            enforce_sensitive_identity(
                HttpIdentityMode::Enforce,
                AuthLevel::KeyAuthenticated,
                "alice",
                "ep"
            )
            .is_none()
        );
    }

    #[test]
    fn enforce_allows_anonymous_request_id() {
        let anon = format!(
            "{}deadbeef",
            crate::identity::sentinels::ANONYMOUS_REQ_PREFIX
        );
        assert!(
            enforce_sensitive_identity(HttpIdentityMode::Enforce, AuthLevel::Claimed, &anon, "ep")
                .is_none()
        );
    }

    #[test]
    fn resolve_auth_level_empty_map_is_claimed() {
        // #3418 — the registry, not a bare map; empty is still the inert posture.
        let map = EnrolledAgentKeys::empty();
        let headers = axum::http::HeaderMap::new();
        assert_eq!(
            resolve_auth_level(&map, &headers.clone().into(), "alice"),
            AuthLevel::Claimed
        );
    }

    #[test]
    fn resolve_auth_level_matches_enrolled_key() {
        let mut seed = std::collections::HashMap::new();
        seed.insert(api_key_sha256_hex("alice-token"), "alice".to_string());
        let map = EnrolledAgentKeys::from_map(seed);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            crate::HEADER_API_KEY,
            axum::http::HeaderValue::from_static("alice-token"),
        );
        // Key bound to alice, acting as alice → KeyAuthenticated.
        assert_eq!(
            resolve_auth_level(&map, &headers.clone().into(), "alice"),
            AuthLevel::KeyAuthenticated
        );
        // Same key, acting as bob → Claimed (cannot borrow alice's attestation).
        assert_eq!(
            resolve_auth_level(&map, &headers.clone().into(), "bob"),
            AuthLevel::Claimed
        );
    }

    #[test]
    fn resolve_auth_level_shared_key_is_claimed() {
        let mut seed = std::collections::HashMap::new();
        seed.insert(api_key_sha256_hex("alice-token"), "alice".to_string());
        let map = EnrolledAgentKeys::from_map(seed);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            crate::HEADER_API_KEY,
            axum::http::HeaderValue::from_static("shared-global-key"),
        );
        assert_eq!(
            resolve_auth_level(&map, &headers.clone().into(), "alice"),
            AuthLevel::Claimed
        );
    }
}
