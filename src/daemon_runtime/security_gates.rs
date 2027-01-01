// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! TLS and API-key boot posture guards extracted from `src/daemon_runtime.rs`.

use crate::handlers::{ApiKeyState, AppState};

use super::tls_posture::require_api_key_strict_value;

/// #2032 M2 (class-a, 5-agent vote `4d3ea1c5`) — env name for the
/// fail-closed-now TLS opt-in. When truthy the operator demands in-process
/// TLS on every bind; a plaintext bind is refused.
///
/// Since #3705 the floor is always in force ([`require_tls_enabled`]); a
/// falsy or unrecognised value refuses boot rather than making TLS optional
/// (#4006).
pub const ENV_REQUIRE_TLS: &str = "AI_MEMORY_REQUIRE_TLS";

/// #2032 M2 → #3705 — the `AI_MEMORY_ALLOW_PLAINTEXT_NONLOOPBACK` hatch is a
/// REMOVED downgrade path: it can never open a plaintext bind again. A
/// truthy value refuses boot
/// ([`crate::transit_encryption::enforce_no_downgrade_paths`]); this
/// resolver therefore always answers `false`.
#[must_use]
pub fn allow_plaintext_nonloopback_enabled() -> bool {
    false
}

/// #2032 M2 → #3705 — in-process TLS is a FLOOR on every bind, so the
/// requirement is always in force. The `AI_MEMORY_REQUIRE_TLS` token is
/// validated through the ONE truthy grammar by
/// [`crate::transit_encryption::enforce_require_tls_token`]: unset and every
/// canonical truthy token affirm the floor; a falsy or unrecognised token
/// refuses boot instead of silently leaving TLS optional.
#[must_use]
pub fn require_tls_enabled() -> bool {
    true
}

/// #1458 (SEC, MED) — operator opt-in: when `AI_MEMORY_REQUIRE_API_KEY`
/// is truthy, the daemon hard-refuses to start without an `api_key` on
/// ANY bind host (including loopback). This is the hardened posture for
/// deployments that front the daemon with a reverse proxy /
/// `--network=host` container / `socat` forward — the loopback host
/// string the daemon sees does not reflect off-host reachability, so the
/// string-match loopback guard alone cannot protect them.
/// `#10830` (`STD5-P2-12`) — resolve `[verify].require_nonce` with `asi-hard`
/// bridging: under `asi-hard`, an omitted `[verify]` section defaults to
/// `true`, and an explicit `[verify].require_nonce = false` refuses boot.
/// Under `standard`, preserves the legacy `false` default.
///
/// # Errors
/// Returns an error naming `ASI_HARD_REFUSAL_PREFIX` when `asi_hard` is `true`
/// and `[verify].require_nonce = false` is explicitly configured.
pub fn resolve_verify_require_nonce(
    app_config: &crate::config::AppConfig,
    asi_hard: bool,
) -> anyhow::Result<bool> {
    if asi_hard {
        if app_config.verify.as_ref().is_some_and(|v| !v.require_nonce) {
            anyhow::bail!(
                "{}: [verify].require_nonce = false is refused under asi-hard; \
                 set [verify].require_nonce = true or omit [verify]",
                crate::security_profile::ASI_HARD_REFUSAL_PREFIX,
            );
        }
        Ok(true)
    } else {
        Ok(app_config.verify.as_ref().is_some_and(|v| v.require_nonce))
    }
}

pub(super) fn require_api_key_strict() -> bool {
    if let Some(strict) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        require_api_key_strict_value(p.effective_env(crate::config::ENV_REQUIRE_API_KEY))
    }) {
        return strict;
    }
    if crate::security_profile::is_asi_hard() {
        return true;
    }
    require_api_key_strict_value(
        std::env::var(crate::config::ENV_REQUIRE_API_KEY)
            .ok()
            .as_deref(),
    )
}

/// #1458 / #2046 — `true` ONLY when `AI_MEMORY_REQUIRE_API_KEY` is EXPLICITLY
/// set to a truthy value (or `asi-hard` profile is active), demanding an
/// operator-configured `api_key` and refusing auto-adopted loopback bootstrap
/// keys. When unset (`None`), v1.1.0 `#2046` default-on auth adopts
/// `<key_dir>/loopback-api-key` on loopback.
pub(super) fn require_api_key_explicit_strict() -> bool {
    if let Some(explicit) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        p.effective_env(crate::config::ENV_REQUIRE_API_KEY)
            .is_some_and(crate::security_profile::is_truthy)
    }) {
        return explicit;
    }
    if crate::security_profile::is_asi_hard() {
        return true;
    }
    std::env::var(crate::config::ENV_REQUIRE_API_KEY)
        .ok()
        .as_deref()
        .is_some_and(crate::security_profile::is_truthy)
}

/// #2032 M2 → #3705 — decide whether a bind may proceed. Since the
/// "only encrypted data in transit" mandate the decision has ONE input:
/// in-process TLS (`--tls-cert` + `--tls-key` both set) is present, or the
/// bind is refused. There is no loopback exemption (loopback is shared by
/// every local process on a multi-agent host — *peer is loopback* is not
/// *peer is trusted*, the #2502 ruling), no upstream-termination
/// acknowledgement, and no opt-in: the pre-#3705 `AI_MEMORY_REQUIRE_TLS`
/// opt-in that defaulted OFF was fail-OPEN with respect to the mandate.
///
/// Pulled out of `bootstrap_serve` (`api_key_bind_guard` precedent) so
/// the outcome is unit-testable without standing up a daemon. The refusal
/// names the plaintext path being refused.
///
/// # Errors
///
/// No in-process TLS material for the bind (the QUAL-7 shape: a typed
/// `anyhow` refusal the caller propagates, not a stringly-typed unit result).
pub(super) fn tls_bind_guard(tls_present: bool, host: &str, port: u16) -> anyhow::Result<()> {
    if tls_present {
        return Ok(());
    }
    anyhow::bail!(crate::transit_encryption::plaintext_listener_refusal(
        host, port,
    ))
}

pub(super) fn log_api_key_posture_and_admin_header(
    api_key_state: &ApiKeyState,
    mtls_enforced: bool,
    app_state: &AppState,
) {
    if api_key_state.key.is_some() {
        if mtls_enforced {
            tracing::info!(
                "API key authentication enabled — federation endpoints (/api/v1/sync/*) \
                 bypass api-key check because mTLS allowlist is configured"
            );
        } else {
            tracing::info!("API key authentication enabled");
        }
    }

    // #1570 (H6) — record whether request authentication is configured
    // so the shared admin-role gate can refuse to mint admin from a
    // bare self-asserted `X-Agent-Id` header on unauthenticated
    // deployments. Boot-time WARN when the operator configured admin
    // ids but the gate will refuse them all (no api_key, trust flag
    // off) — names the escape hatch so the remediation is one search
    // away. Mirrors the #1455 fail-closed convention.
    crate::handlers::admin_role::mark_request_authn_configured(api_key_state.key.is_some());
    if !app_state.admin_agent_ids.is_empty()
        && api_key_state.key.is_none()
        && !crate::handlers::admin_role::admin_header_trust_enabled()
    {
        tracing::warn!(
            "[admin].agent_ids is configured but no api_key is set: the X-Agent-Id header is \
             self-asserted, so admin-role requests will be REFUSED (403) until you either \
             configure an api_key or explicitly opt into the legacy header-trust posture with \
             {}=1 (#1570 secure default)",
            crate::handlers::admin_role::ENV_ADMIN_HEADER_TRUST,
        );
    }

    // #8494 — the header-trust opt-in also re-admits a claimed admin to the
    // bootstrap pubkey-bind routes (a claimed header can then bind a key to
    // any agent). Classified operator-advisory in ARCHITECTURE_REFERENCE; the
    // boot banner names it so it cannot be enabled silently.
    if !app_state.admin_agent_ids.is_empty()
        && crate::handlers::admin_role::admin_header_trust_enabled()
    {
        tracing::warn!(
            "{}=1 with [admin].agent_ids configured: a CLAIMED admin X-Agent-Id is trusted, \
             including on PUT /api/v1/agents/{{id}}/pubkey and POST /api/v1/agents/{{id}}/api-key[/revoke] (bootstrap key bind #8494, api-key mint/revoke #8535). Without \
             this opt-in the bind requires the admin's enrolled per-agent api key. The opt-in is the \
             bootstrap path only, while this daemon's enrolled registry is empty (at bootstrap, or after every key is revoked): once ANY per-agent api key is enrolled it is IGNORED on those \
             credential routes in every identity mode (#8574), so only a key-bound admin can change \
             credentials",
            crate::handlers::admin_role::ENV_ADMIN_HEADER_TRUST,
        );
    }

    // Pillar 8 (#10874) — evaluate the live daemon's resolved security posture
    // through the Kani/Lean-proved `evaluate_global_deployment` Trust Kernel
    // and emit a structured boot telemetry summary (non-breaking advisory on
    // non-enterprise profiles; flags non-CNSA2/classical posture under asi-hard).
    let is_asi_hard = crate::security_profile::is_asi_hard();
    let cfg = if is_asi_hard {
        let pqc_suite = match crate::identity::suite::active_signature_suite() {
            crate::identity::suite::SuiteId::MlDsa87 => {
                ai_memory_core::trust_kernel::pqc_suite::GlobalSuiteKind::MlDsa87
            }
            crate::identity::suite::SuiteId::HybridEd25519MlDsa87 => {
                ai_memory_core::trust_kernel::pqc_suite::GlobalSuiteKind::HybridEd25519MlDsa87
            }
            _ => ai_memory_core::trust_kernel::pqc_suite::GlobalSuiteKind::Ed25519Sha256,
        };
        let tls_profile = match crate::tls::active_tls_profile() {
            crate::tls::TlsProfile::Cnsa2 => {
                ai_memory_core::trust_kernel::pqc_suite::TlsProfileKind::Cnsa2
            }
            crate::tls::TlsProfile::Classical => {
                ai_memory_core::trust_kernel::pqc_suite::TlsProfileKind::Classical
            }
            _ => ai_memory_core::trust_kernel::pqc_suite::TlsProfileKind::Interop,
        };
        ai_memory_core::trust_kernel::global_posture_and_tools::GlobalDeploymentConfig::EnterprisePgAgePgvectorBatman {
            pqc_suite,
            tls_profile,
            batman_mode: true,
            attempted_escape_hatch: false,
        }
    } else {
        ai_memory_core::trust_kernel::global_posture_and_tools::GlobalDeploymentConfig::LocalMcpSqlite {
            profile_mask: crate::profile::Profile::full().family_bitmask(),
            batman_mode: false,
        }
    };
    match ai_memory_core::trust_kernel::global_posture_and_tools::evaluate_global_deployment(cfg) {
        Ok(posture) => {
            tracing::info!(
                effective_tool_mask = posture.effective_tool_mask,
                asi_hard = posture.asi_hard_enforced,
                cnsa2 = posture.cnsa2_transport_enforced,
                pqc_attest = posture.pqc_attestation_enforced,
                audit_v2 = posture.audit_chain_v2_enforced,
                "trust-kernel global posture verified at boot (#10874)"
            );
        }
        Err(reason) => {
            tracing::warn!(
                ?reason,
                "trust-kernel enterprise CNSA-2/PQC posture advisory: asi-hard node booted without full CNSA-2 TLS + PQ signature suite (#10874)"
            );
        }
    }
}
