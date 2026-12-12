// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared admin-role gate for HTTP handlers (v0.7.0 SHIP cluster
//! #946 / #957 / #960 / #961, 2026-05-20).
//!
//! Several v0.7.0 HTTP endpoints unavoidably return corpus-scale
//! metadata that crosses tenant boundaries — operator-facing exports,
//! agent enumeration, aggregate per-namespace stats, full-quota
//! tables. Pre-cluster, those endpoints landed open by default
//! because:
//!
//! 1. The legacy `api_key_auth` middleware passes through when the
//!    operator hasn't configured an `api_key` (the default).
//! 2. No further role-check distinguished "an authenticated caller"
//!    from "an authenticated *admin* caller".
//!
//! Either gap on its own is enough to leak the deployment: an HTTP
//! caller on the default install can dump every memory across every
//! owner (`GET /api/v1/export`), enumerate every registered agent
//! (`GET /api/v1/agents`), or read corpus-scale stats
//! (`GET /api/v1/stats`).
//!
//! This module exposes the canonical role-gate helpers every admin
//! handler in the cluster shares:
//!
//! - [`is_admin_caller`] — pure predicate. Reads the
//!   `AppState.admin_agent_ids` allowlist and returns `true` iff the
//!   resolved caller matches an entry.
//! - [`require_admin`] — guard that resolves the caller from the
//!   request headers, audits the decision via the existing
//!   forensic-chain sink, and returns either the validated caller
//!   string or a sanitised `403 Forbidden` response ready to be
//!   short-circuited from the handler.
//!
//! ## Safe-by-default posture
//!
//! When `[admin].agent_ids` is unset or empty (the v0.7.0 default),
//! the allowlist is empty and every admin-class endpoint returns
//! 403 to every caller. Operators MUST opt callers in via
//! `[admin] agent_ids = [...]` in `config.toml`. This is the same
//! `pm-v3` safe-by-default posture the SAL `bypass_visibility` flag
//! uses (see `src/store/mod.rs` `CallerContext::for_admin`).
//!
//! ## Audit chain
//!
//! Every role-gate decision (allow or deny) emits a
//! `governance::audit::record_decision` entry under the
//! `admin_role` action namespace so the forensic chain captures
//! who attempted what, when, and whether they were authorised.
//! The audit fire happens BEFORE the handler observes the body so
//! the chain entry lands even if the handler errors downstream.

use crate::handlers::identity_binding::IdentityHeaders;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::AppState;

/// #1570 (H6) — operator escape hatch: when truthy (`1` / `true`), the
/// admin-role gate reverts to the legacy posture where a bare
/// `X-Agent-Id` header naming an allowlisted admin id mints the admin
/// role even on a deployment with NO request authentication (no
/// `api_key` configured). Default OFF = secure: on an unauthenticated
/// deployment the self-asserted header alone can never grant admin.
/// Mirrors the #1455 `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR`
/// fail-closed-with-explicit-opt-out convention.
pub const ENV_ADMIN_HEADER_TRUST: &str = "AI_MEMORY_ADMIN_HEADER_TRUST";

/// #1570 — `true` when the operator explicitly opted into the legacy
/// trust-the-header posture via [`ENV_ADMIN_HEADER_TRUST`].
#[must_use]
pub fn admin_header_trust_enabled() -> bool {
    std::env::var(ENV_ADMIN_HEADER_TRUST)
        .map(|v| crate::security_profile::is_truthy(&v))
        .unwrap_or(false)
}

/// #8494 — the pure admission arm for the public-key bind surface
/// (`POST/PUT /api/v1/agents/{id}/pubkey[/challenge]`).
///
/// Binding a key is the root of every later signature check, so an allowlisted
/// admin NAME presented as a bare header claim is not enough. The caller must
/// either be key-bound (`KeyAuthenticated` / `SignatureAttested`: the presented
/// `X-API-Key` is the enrolled per-agent key of this very admin id) or the
/// operator must have explicitly opted into header trust
/// ([`ENV_ADMIN_HEADER_TRUST`]).
#[must_use]
pub fn pubkey_bind_principal_admitted(
    level: crate::handlers::identity_binding::AuthLevel,
    header_trust_opt_in: bool,
) -> bool {
    level.is_key_bound() || header_trust_opt_in
}

/// #8494 / #8535 — stable audit reason for a credential mutation refused
/// because the admin was only a header claim, not a key-authenticated
/// principal.
pub const CLAIMED_ADMIN_REASON: &str = "claimed_admin_not_key_authenticated";

/// #8574 - stable audit reason for a credential mutation refused because the
/// operator's [`ENV_ADMIN_HEADER_TRUST`] opt-in was IGNORED: at least one
/// per-agent api key is enrolled, so the enrolled registry is the backstop and
/// a header claim must never extend it.
pub const HEADER_TRUST_REFUSED_REASON: &str = "header_trust_refused_registry_enrolled";

/// #8574 - stable audit reason for a credential mutation refused because the
/// authoritative registry read failed under the [`ENV_ADMIN_HEADER_TRUST`]
/// opt-in: the registry state is unknown, so the gate refuses (fail closed)
/// without claiming that a key is enrolled.
pub const HEADER_TRUST_UNREADABLE_REASON: &str = "header_trust_refused_registry_unreadable";

/// #8494 / #8535 — one credential-mutating route's refusal vocabulary.
///
/// `action` is the audit action, `issue_label` the audit issue tag and
/// `required_msg` the wire message of the typed 403. All three are `'static`
/// so no caller-controlled byte can reach the signed chain through them.
#[derive(Debug, Clone, Copy)]
pub struct PrincipalGate {
    pub action: &'static str,
    pub issue_label: &'static str,
    pub required_msg: &'static str,
}

/// #8494 / #8535 / #8574 / #7707 — require a VERIFIED principal for a
/// credential mutation (public-key bind, api-key mint, api-key revoke).
///
/// `caller` is the id [`require_admin`] already admitted and `agent_id` the
/// path id, which the caller MUST have validated first: the deny row below
/// carries it, and the audit chain is signed and append-only (#3529 / #8536,
/// validate before audit).
///
/// **Two-layer interaction with #7707:** when the daemon's in-memory
/// `enrolled_agent_keys` snapshot is non-empty, [`require_admin`] already
/// refuses any merely claimed admin in every identity mode with the generic
/// `403 {"error":"admin role required"}` and audit outcome
/// `rejected_unattested_admin_identity` (preserving the #7707 S1
/// anti-enumeration wire contract). This gate remains load-bearing for all
/// empty-snapshot postures:
/// - keyless bootstrap without [`ENV_ADMIN_HEADER_TRUST`] -> refused with
///   [`CLAIMED_ADMIN_REASON`];
/// - stale empty in-memory snapshot with [`ENV_ADMIN_HEADER_TRUST`] set when
///   the authoritative store holds at least one key -> refused with
///   [`HEADER_TRUST_REFUSED_REASON`];
/// - authoritative store read failure under [`ENV_ADMIN_HEADER_TRUST`] ->
///   refused (fail closed) with [`HEADER_TRUST_UNREADABLE_REASON`].
///
/// The gate reads the registry through the backend-neutral `load_enrolled`
/// (the SAL on Postgres, `db::` on SQLite) and a store error refuses, so both
/// backends decide alike.
///
/// # Errors
///
/// Returns the typed 403 response for a claimed (unverified) admin.
pub async fn require_key_bound_admin(
    app: &AppState,
    headers: &IdentityHeaders,
    caller: &str,
    agent_id: &str,
    gate: &PrincipalGate,
) -> Result<(), Response> {
    // #3418 / #8588 single-snapshot rule: ONE atomic registry view feeds the
    // auth level, the load-state check, and the emptiness check below.
    let (snapshot, load_state) = app.enrolled_agent_keys.snapshot_with_state();
    let level =
        crate::handlers::identity_binding::resolve_auth_level_in(&snapshot, headers, caller);
    let mut header_trust_admits = false;
    let mut reason = CLAIMED_ADMIN_REASON;
    if !level.is_key_bound() && admin_header_trust_enabled() {
        // #8588 (CBC-04 exhaustive match): a failed boot load is UNKNOWN, never
        // "known empty", so it MUST refuse fail-closed until an authoritative
        // refresh transitions the registry to `Loaded`.
        match load_state {
            crate::handlers::identity_binding::RegistryLoadState::LoadFailed => {
                reason = HEADER_TRUST_UNREADABLE_REASON;
                tracing::warn!(
                    target: crate::handlers::HTTP_AUTH_TRACE_TARGET,
                    "{ENV_ADMIN_HEADER_TRUST}: enrolled-key registry boot load failed and has \
                     not yet refreshed; credential route refused (#8588)"
                );
            }
            crate::handlers::identity_binding::RegistryLoadState::Loaded => {
                // #8574: the opt-in admits ONLY the arm where the registry is
                // known empty, confirmed by an authoritative store read, never
                // by the in-memory snapshot alone (a CLI or peer-daemon
                // enrollment is not in it until a refresh). A store error is an
                // unknown state and refuses (fail closed).
                reason = HEADER_TRUST_REFUSED_REASON;
                if snapshot.is_empty() {
                    match crate::handlers::agent_api_key::load_enrolled(app).await {
                        Ok(rows) if rows.is_empty() => header_trust_admits = true,
                        // The store holds a key the snapshot has not seen: refuse.
                        Ok(_) => {}
                        Err(e) => {
                            // Unknown registry state: refuse, and record the true
                            // reason (not "enrolled") on the signed deny row.
                            reason = HEADER_TRUST_UNREADABLE_REASON;
                            tracing::warn!(
                                target: crate::handlers::HTTP_AUTH_TRACE_TARGET,
                                error = %e,
                                "{ENV_ADMIN_HEADER_TRUST}: enrolled-key registry read failed; credential route refused (#8574)"
                            );
                        }
                    }
                }
            }
        }
    }
    if pubkey_bind_principal_admitted(level, header_trust_admits) {
        return Ok(());
    }
    crate::governance::audit::record_decision(
        caller,
        "deny",
        gate.action,
        gate.issue_label,
        crate::governance::audit::ForensicPayload::new()
            .ident("agent_id", agent_id)
            .label("reason", reason),
    );
    Err((
        StatusCode::FORBIDDEN,
        Json(json!({"error": gate.required_msg})),
    )
        .into_response())
}

/// #3065 (Wave-2 Cluster B, cert-core) — resolved inputs to the certified-
/// posture `ADMIN_HEADER_TRUST` identity boot-gate.
///
/// Header-asserted identity (`AI_MEMORY_ADMIN_HEADER_TRUST=1` + `X-Agent-Id`)
/// is sound ONLY behind a SINGLE-fingerprint mTLS proxy: one client cert ⇒ one
/// asserted identity, custody of that proxy cert held by the operator. When the
/// inbound mTLS allowlist admits MORE THAN ONE fingerprint and there is no
/// per-agent binding to fall back on, ANY of those client certs can assert ANY
/// agent id — header-trust becomes a fleet-wide impersonation lever.
#[derive(Debug, Clone, Copy)]
pub struct AdminHeaderTrustBootInputs {
    /// The certified / asi-hard posture is engaged (the gate only bites there;
    /// standard single-node dev is unaffected).
    pub posture_engaged: bool,
    /// `AI_MEMORY_ADMIN_HEADER_TRUST` is truthy (the `X-Agent-Id` header is
    /// trusted to assert identity).
    pub header_trust_enabled: bool,
    /// Number of distinct client-cert fingerprints in the inbound mTLS
    /// allowlist (`--mtls-allowlist`). `0` when no allowlist is configured.
    pub mtls_allowlist_len: usize,
    /// `AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY == enforce` — per-agent key
    /// binding is HARD-required, so a client cert cannot free-assert identity.
    pub attested_identity_enforced: bool,
    /// Number of enrolled per-agent api-keys (`agent_api_keys` rows).
    ///
    /// #9947: intentionally INERT for [`admin_header_trust_boot_refusal`].
    /// Under `advisory` / `off` mode, `Authority::resolve_http_with_cert` still
    /// admits any unkeyed `X-Agent-Id` as `Binding::Claimed`, so enrolling a
    /// subset of agent keys never backstops header-asserted identity. Kept on
    /// the struct so callers and exhaustive matrix tests can prove key-count
    /// invariance explicitly.
    pub agent_api_key_count: usize,
}

/// #7707 — the boot-time verdict on allowlisted admin ids that have NO enrolled
/// per-agent key while per-agent keys ARE enrolled.
///
/// Admin elevation is key-attested once the enrolled map is non-empty
/// ([`is_admin_caller_trusted`], [`require_admin`]). Under `advisory` and `off`
/// that is a behaviour change relative to earlier builds, so an admin who has
/// been using the shared transport key would lose admin access with no signal.
/// This names every such admin id and the migration step. `enforce` already
/// refused those admins, so it carries no new signal. An empty map (keyless
/// single-operator daemon) is inert. Pure, so the boot wiring and its tests
/// share one decision; the caller decides severity by posture (WARN by default,
/// REFUSE under the certified / asi-hard posture, as for #3065).
#[must_use]
pub fn unattested_admin_boot_reason(
    mode: crate::config::HttpIdentityMode,
    enrolled: &std::collections::HashMap<String, String>,
    admin_ids: &[String],
) -> Option<String> {
    if enrolled.is_empty() || mode == crate::config::HttpIdentityMode::Enforce {
        return None;
    }
    let keyed: std::collections::HashSet<&str> = enrolled.values().map(String::as_str).collect();
    let mut missing: Vec<&str> = admin_ids
        .iter()
        .map(String::as_str)
        .filter(|id| !keyed.contains(id))
        .collect();
    if missing.is_empty() {
        return None;
    }
    missing.sort_unstable();
    missing.dedup();
    Some(format!(
        "per-agent api-keys are enrolled but allowlisted admin id(s) [{}] have no enrolled \
         per-agent key, so admin elevation is refused for them in every identity mode (#7707): \
         a shared transport key plus a self-asserted X-Agent-Id no longer grants admin once \
         keys are enrolled. Run `ai-memory agents bind-api-key --agent-id <admin-id> \
         --token-file <0600 path>` for each listed id; the live refresh picks it up with no \
         restart.",
        missing.join(", ")
    ))
}

/// #7707 r2 (L2) - the pure boot verdict for an unkeyed admin id. Under the
/// certified / asi-hard posture (`posture_engaged`) the reason REFUSES boot;
/// otherwise it is an operator WARN and boot proceeds. `None` always permits.
///
/// # Errors
/// Returns the reason as an error when `posture_engaged` and a reason exists.
pub(crate) fn unattested_admin_boot_decision(
    reason: Option<String>,
    posture_engaged: bool,
) -> anyhow::Result<()> {
    let Some(reason) = reason else {
        return Ok(());
    };
    if posture_engaged {
        anyhow::bail!(reason);
    }
    tracing::warn!(target: super::HTTP_AUTH_TRACE_TARGET, "{reason}");
    Ok(())
}

/// #3065 (Wave-2 Cluster B) — the LOAD-BEARING boot-refusal decision for the
/// `ADMIN_HEADER_TRUST` identity gate. Pure (no I/O): the boot caller resolves
/// the live [`AdminHeaderTrustBootInputs`] and this renders the verdict, so the
/// decision is made ONCE at process start — never a per-request cardinality
/// flip (which would split-brain a rollout).
///
/// Returns `Some(reason)` to REFUSE boot, `None` to permit. Refuses IFF ALL of:
/// the certified/asi-hard posture is engaged, header-trust is on, attested
/// identity is NOT enforced (`AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY !=
/// enforce`), AND the inbound mTLS allowlist does NOT admit EXACTLY ONE
/// fingerprint — i.e. `len > 1` (multiple certs each free to assert any
/// identity) OR `len == 0` (no `--mtls-allowlist` at all: header-trust with no
/// client-cert layer, strictly MORE exposed than the multi-cert case).
///
/// #9947: enrolled `agent_api_keys` (`agent_api_key_count > 0`) are NOT a
/// backstop under `advisory` / `off` mode because unkeyed `X-Agent-Id` headers
/// remain `Binding::Claimed`. Under an engaged posture with header trust on,
/// ONLY `attested_identity_enforced` OR `mtls_allowlist_len == 1` permits boot.
///
/// The by-the-book single-proxy-cert runbook (`mtls_allowlist_len == 1`) is
/// BYTE-FOR-BYTE unaffected — it is the sole permitted topology under
/// header-trust without `enforce`. Mirrors the `security_profile` /
/// `enterprise_federation_posture` boot-refusal shape.
///
/// Removal-proof: `scripts/check-cert-removal-proof.sh` neutralizes this fn's
/// body to `None` and `tests/admin_header_trust_boot_gate_3065.rs` proves the
/// refusal turns RED — the control is load-bearing.
#[must_use]
pub fn admin_header_trust_boot_refusal(i: AdminHeaderTrustBootInputs) -> Option<String> {
    // Advisory outside the certified/asi-hard posture (single-node dev is
    // never bricked by this gate).
    if !i.posture_engaged {
        return None;
    }
    // Header-asserted identity is only in play when the operator turned it on.
    if !i.header_trust_enabled {
        return None;
    }
    // #9947: ONLY `HttpIdentityMode::Enforce` prevents unkeyed `X-Agent-Id`
    // claims (`Binding::Claimed`). Enrolled `agent_api_keys` under advisory/off
    // mode do NOT protect unkeyed principals and therefore NEVER backstop this
    // gate, regardless of `i.agent_api_key_count`.
    let _ = i.agent_api_key_count;
    if i.attested_identity_enforced {
        return None;
    }
    // Certified topology: header-trust is sound ONLY behind EXACTLY ONE
    // client-cert fingerprint (the single mTLS proxy). Permit len == 1 only.
    // REFUSE both len > 1 (two distinct certs each assert any identity) AND
    // len == 0 (NO inbound mTLS allowlist at all — zero fingerprints = no
    // proxy = header-trust with no client-cert layer, strictly MORE exposed
    // than the multi-cert case). The cert doc says "certified ONLY behind a
    // SINGLE-fingerprint mTLS proxy"; anything but exactly one fails closed.
    if i.mtls_allowlist_len == 1 {
        return None;
    }
    let allowlist_desc = if i.mtls_allowlist_len == 0 {
        "the inbound mTLS allowlist is UNSET (0 fingerprints — no client-cert layer at all)"
            .to_string()
    } else {
        format!(
            "the inbound mTLS allowlist admits {} fingerprints",
            i.mtls_allowlist_len
        )
    };
    Some(format!(
        "{ENV_ADMIN_HEADER_TRUST}=1 (header-asserted X-Agent-Id) is certified ONLY behind a \
         SINGLE-fingerprint mTLS proxy or with {}=enforce, but {allowlist_desc} AND \
         {}!=enforce — a caller could assert ANY unkeyed agent identity. \
         Fix ONE of: set --mtls-allowlist to EXACTLY the single proxy fingerprint; \
         set {}=enforce; or unset {ENV_ADMIN_HEADER_TRUST}.",
        crate::config::ENV_HTTP_ATTESTED_IDENTITY,
        crate::config::ENV_HTTP_ATTESTED_IDENTITY,
        crate::config::ENV_HTTP_ATTESTED_IDENTITY,
    ))
}

/// #1570 — process-wide marker: `true` when the running daemon has
/// request authentication configured (an `api_key`, enforced by the
/// `api_key_auth` middleware on every non-exempt route). Set once by
/// `bootstrap_serve`; defaults to `false` so embeddings that never ran
/// the daemon bootstrap (and the unauthenticated default install) stay
/// on the secure-deny side. A request that reached an admin handler on
/// a `true` deployment has, by middleware construction, presented the
/// key — so the `X-Agent-Id` role claim is at least bound to a caller
/// holding the transport credential. (#626 request-level attested
/// identity does not exist on the HTTP read surface at v0.7.0; when it
/// lands it becomes an additional accepted authn source here.)
static REQUEST_AUTHN_CONFIGURED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// #1570 — record at boot whether request authentication (`api_key`)
/// is configured. Called by `bootstrap_serve`; test fixtures that
/// model an authenticated deployment call it with `true`.
pub fn mark_request_authn_configured(configured: bool) {
    REQUEST_AUTHN_CONFIGURED.store(configured, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn request_authn_configured() -> bool {
    REQUEST_AUTHN_CONFIGURED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Pure predicate — `true` iff `caller` appears in `state`'s
/// admin-agent allowlist.
///
/// The allowlist is loaded once at daemon boot from
/// `[admin] agent_ids = [...]` in `config.toml`; entries are
/// validated against [`crate::validate::validate_agent_id`] and any
/// that fail are dropped with a `warn` log so a single typo cannot
/// lock the operator out. See [`crate::config::AdminConfig`].
///
/// Returns `false` when:
/// - the allowlist is empty (the v0.7.0 default — no admin caller
///   is configured),
/// - `caller` is an empty string,
/// - `caller` does not match any entry verbatim (no glob/prefix
///   support today — planned under #961).
#[must_use]
pub fn is_admin_caller(state: &AppState, caller: &str) -> bool {
    if caller.is_empty() {
        return false;
    }
    // v0.7.0 #980 (2026-05-20) — the `"*"` wildcard sentinel is now
    // strictly `#[cfg(test)]`-gated. Production builds NEVER admit
    // `"*"` regardless of how the allowlist got populated; even a
    // future config-loader regression that smuggles `"*"` past
    // [`crate::validate::validate_agent_id`] (which rejects it for
    // shape) cannot open every admin endpoint. The lib unit-test
    // fixture `test_app_state` at `src/handlers/tests.rs:312` seeds
    // `vec!["*"]` so legacy lib tests that issue `Body::empty()` +
    // no `X-Agent-Id` (synthetic `anonymous:req-<uuid>` principal)
    // still exercise the admin-gated happy paths after the v0.7.0
    // SHIP-cluster gates landed (#936/#940/#942/#946/#957/#960);
    // those tests run under the `cfg(test)` build and see the
    // wildcard arm below. Integration tests in `tests/*.rs` use the
    // closed allowlist (`Vec::new()`) or an explicit principal — the
    // security-gate regression coverage exercises the production
    // path. Pre-#980 the wildcard arm was always-on at runtime; an
    // `AI_MEMORY_ADMIN_AGENT_IDS=*` env var (or any
    // path that landed `"*"` in `admin_agent_ids`) admitted every
    // caller. The accompanying change in
    // `daemon_runtime::resolve_admin_agent_ids` drops the env-var
    // wildcard carve-out so the production allowlist cannot contain
    // `"*"` at all.
    #[cfg(test)]
    if state.admin_agent_ids.iter().any(|id| id == "*") {
        return true;
    }
    state.admin_agent_ids.iter().any(|id| id == caller)
}

/// #1582 (SEC, HIGH) — authn-gated companion to [`is_admin_caller`].
///
/// `is_admin_caller` is a PURE allowlist match: it answers "is this
/// name configured as an admin?" and nothing more. On its own it is
/// unsafe to use as a privilege grant on a deployment with NO request
/// authentication, because the `X-Agent-Id` header that produced
/// `caller` is self-asserted (no cryptographic binding exists for it
/// in v0.7.0) — any wire caller could type a configured admin id into
/// the header and mint admin.
///
/// This predicate adds the SAME #1570 (H6) gate [`require_admin`]
/// applies (`admin_role.rs` line ~246): the allowlisted name is
/// honored only when (a) the daemon has an `api_key` configured — the
/// middleware then guarantees every request reaching the handler
/// presented the transport credential — or (b) the operator explicitly
/// opted into the legacy header-trust posture via
/// [`ENV_ADMIN_HEADER_TRUST`]. Default = deny (fail closed).
///
/// Read handlers that OR an admin flag past the per-row
/// `crate::visibility::is_visible_to_caller` scope=private filter
/// MUST use this predicate, not the bare [`is_admin_caller`] — else a
/// self-asserted `X-Agent-Id` on a keyless deployment bypasses
/// cross-tenant private-row visibility (the #1582 finding).
#[must_use]
pub fn is_admin_caller_trusted(state: &AppState, headers: &IdentityHeaders, caller: &str) -> bool {
    // Base #1570 (H6) gate: allowlisted name + request-authn (or the legacy
    // header-trust escape hatch).
    if !(is_admin_caller(state, caller)
        && (request_authn_configured() || admin_header_trust_enabled()))
    {
        return false;
    }
    // #2093 (#2044 / #2032-A / M1) — this predicate is the SECOND admin-admission
    // path (alongside `require_admin`), guarding read+destructive admin surfaces
    // (`purge_archive`, `forget`, kg/power/governance/links admin branches). It
    // must consume the SAME per-agent-key attestation decision as `require_admin`.
    //
    // #7707 — once ANY per-agent key is enrolled, an allowlisted admin NAME must
    // ALSO be KEY-ATTESTED (a per-agent api-key bound to that id) in EVERY
    // identity mode, not only `enforce`. Under the default `advisory` mode (and
    // under `off`) the previous decision WARNed and then admitted a merely
    // `Claimed` shared-transport-key caller. `advisory` keeps that WARN-only
    // behaviour for ordinary identity decisions; admin elevation is never granted
    // on a self-asserted identity. Fully inert (no demotion) when no per-agent
    // keys are enrolled — the single-operator case.
    admin_elevation_attested(state, headers, caller, "is_admin_caller_trusted")
}

/// #7707 — the shared admin-elevation attestation decision for
/// [`is_admin_caller_trusted`] and [`require_admin`]. `true` = elevation may be
/// granted (no keys enrolled, or the caller is key-attested); `false` = refuse.
/// Emits an operator-side WARN (never caller-facing) when it demotes.
fn admin_elevation_attested(
    state: &AppState,
    headers: &IdentityHeaders,
    caller: &str,
    endpoint: &str,
) -> bool {
    let attested = crate::handlers::identity_binding::admin_identity_attested(
        &state.enrolled_agent_keys,
        headers,
        caller,
    );
    if !attested {
        tracing::warn!(
            target: crate::handlers::AUTHZ_TRACE_TARGET,
            endpoint,
            caller,
            mode = ?state.http_identity_mode,
            "#7707: allowlisted admin {caller:?} on {endpoint} is only claimed \
             (X-Agent-Id is self-asserted) while per-agent keys are enrolled; admin \
             elevation refused. Run `ai-memory agents bind-api-key \
             --agent-id <admin-id> --token-file <0600 path>`."
        );
    }
    attested
}

/// Resolve the caller from `headers`, check it against the admin
/// allowlist, and either return the validated caller string OR a
/// pre-built `403 Forbidden` response the handler should
/// short-circuit on.
///
/// **Wire shape on rejection.** `403 Forbidden` with body
/// `{"error": "admin role required"}`. Intentionally generic — the
/// rejection does NOT leak whether the allowlist is empty vs. the
/// caller is just not in it, so a non-admin caller cannot probe the
/// `[admin].agent_ids` configuration. Matches the posture
/// `api_key_auth` uses on its own rejection.
///
/// **Audit.** Both the allow and the deny path emit a
/// [`crate::governance::audit::record_decision`] entry under
/// `action = "admin_role"` so the forensic chain captures every
/// attempt regardless of outcome. The audit fire happens BEFORE
/// any handler-specific work so the chain entry lands even if the
/// handler later errors. Action body carries `endpoint` so
/// operators can correlate which admin surface was probed.
///
/// # Errors
///
/// Returns `Err(Response)` when the caller fails the admin check;
/// the response is a ready-to-return 403 the handler can propagate
/// directly via `?` or `return`. Returns `Ok(caller)` when the
/// caller is admitted; the returned string is the resolved caller
/// id the handler can use for downstream calls + auditing.
pub fn require_admin(
    state: &AppState,
    headers: &IdentityHeaders,
    endpoint: &'static str,
) -> Result<String, Response> {
    // v0.7.0 #984 — surface `resolve_http_agent_id` errors as 400
    // BAD_REQUEST instead of papering them with the
    // `"anonymous:invalid"` sentinel. Pre-#984 a wire caller who
    // supplied an `X-Agent-Id` header that failed
    // [`crate::validate::validate_agent_id`] (invalid char class,
    // oversized, RESERVED_AGENT_IDS post-#977) reached
    // [`is_admin_caller`] with the sentinel principal. The sentinel
    // fails the admin allowlist check anyway (it's not in any
    // operator's `AdminConfig`), so the wire caller still got 403
    // — but the audit chain captured `"anonymous:invalid"` instead
    // of the actionable validation diagnostic. Worse, post-#977 a
    // wire spoof of `X-Agent-Id: daemon` would land in the audit
    // chain as `"anonymous:invalid"` rather than logging the
    // attempted spoof of a reserved name. Surfacing 400 with the
    // validator's error message gives operators the diagnostic
    // they need + closes the audit-pollution path.
    // #9616 — a header that is not UTF-8 or appears twice is refused
    // here too, with the same deny audit and the same named 400.
    let caller = match crate::handlers::caller_identity::resolve_caller(headers, None) {
        Ok(c) => c,
        Err(refusal) => {
            // Record a `deny` audit decision with the actual error
            // so the forensic chain captures the rejected probe
            // BEFORE the wire 400.
            crate::governance::audit::record_decision(
                crate::identity::sentinels::ANONYMOUS_RESOLVE_FAILED,
                "deny",
                "admin_role",
                "",
                crate::governance::audit::ForensicPayload::new()
                    .label("endpoint", endpoint)
                    .label("outcome", "agent_id_resolve_failed")
                    // The error text can echo the hostile header value.
                    .commit("reason", refusal.message()),
            );
            return Err(refusal.into_response());
        }
    };

    let allowlisted = is_admin_caller(state, &caller);

    // #1570 (H6) — an allowlisted NAME is not enough by itself. The
    // `X-Agent-Id` header is self-asserted (no cryptographic binding
    // exists for it in v0.7.0), so on a deployment with NO request
    // authentication any wire caller could mint admin by typing a
    // configured id into the header. The header role-claim is honored
    // only when (a) the daemon has an `api_key` configured — the
    // middleware then guarantees every request reaching this gate
    // presented the transport credential — or (b) the operator
    // explicitly opted into the legacy posture via
    // [`ENV_ADMIN_HEADER_TRUST`]. Default = deny (fail closed, #1455
    // convention). The wire response stays the same generic 403 so a
    // probe cannot distinguish "not allowlisted" from "allowlisted but
    // unauthenticated"; the audit row carries the distinct outcome for
    // operators.
    let header_trusted = request_authn_configured() || admin_header_trust_enabled();
    let name_admitted = allowlisted && header_trusted;
    // #7707 (and #2044 / M1) — an allowlisted admin NAME is admitted above only
    // when the deployment has request authn (or the legacy header-trust escape
    // hatch). But a SHARED api_key proves possession of the transport secret,
    // NOT of the claimed admin principal. Once ANY per-agent key is enrolled the
    // admin identity must additionally be KEY-ATTESTED (a per-agent api-key
    // bound to this admin id, schema v83) in EVERY identity mode: `advisory`
    // (the default) used to WARN and admit, `off` skipped the check. Inert when
    // no per-agent keys are enrolled (the single-operator case). The decision
    // is taken BEFORE the audit row so an "allow" row is only ever written for
    // an actual allow; the refusal is audited as a refusal.
    let attested = !name_admitted || admin_elevation_attested(state, headers, &caller, endpoint);
    let admitted = name_admitted && attested;
    let outcome = if admitted {
        "admitted"
    } else if name_admitted {
        "rejected_unattested_admin_identity"
    } else if allowlisted {
        // Allowlisted name, but no authn on the deployment and the
        // trust flag is off — the #1570 secure-default refusal.
        "rejected_unauthenticated_header_identity"
    } else {
        "rejected"
    };
    crate::governance::audit::record_decision(
        &caller,
        if admitted { "allow" } else { "deny" },
        "admin_role",
        "",
        crate::governance::audit::ForensicPayload::new()
            .label("endpoint", endpoint)
            .label("outcome", outcome),
    );

    if admitted {
        Ok(caller)
    } else {
        // #7707 r2 (S1) - ONE generic 403 for EVERY refusal (unknown id, allowlisted
        // but unattested, unauthenticated header identity): a distinct wire body
        // would let a caller without an attested credential enumerate the admin
        // allowlist. The specific reason lives only in the audit outcome above and
        // the operator WARN.
        Err((
            StatusCode::FORBIDDEN,
            Json(json!({"error": "admin role required"})),
        )
            .into_response())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unattested_admin_boot_decision_refuses_under_posture_and_names_admin() {
        let enrolled = std::collections::HashMap::from([("h".to_string(), "bob".to_string())]);
        let admins = vec!["root-admin".to_string()];
        let reason = unattested_admin_boot_reason(
            crate::config::HttpIdentityMode::Advisory,
            &enrolled,
            &admins,
        );
        let err = unattested_admin_boot_decision(reason.clone(), true)
            .expect_err("posture engaged + unkeyed admin must refuse boot");
        assert!(err.to_string().contains("root-admin"), "{err}");
        assert!(unattested_admin_boot_decision(reason, false).is_ok());
        assert!(unattested_admin_boot_decision(None, true).is_ok());
    }
}
