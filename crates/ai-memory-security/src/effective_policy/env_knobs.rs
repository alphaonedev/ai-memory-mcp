// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L1 policy environment-variable constants and value-level string parsers
//! consumed by [`crate::effective_policy::EffectivePolicy::resolve`] (#10749).
//!
//! Kept in L1 so `effective_policy` carries zero upward dependencies into
//! `daemon_runtime` (L5), `handlers` (L5), or `federation` (L4), while leaving
//! `#6124`-watched federation wire files untouched. The integration parity
//! suite (`tests/it_sqlite_governance/effective_policy_env_knobs_parity.rs`)
//! pins exact equality against every L4/L5 definition.

// ---------------------------------------------------------------------------
// Governance fail-open knob (canonical L0 SSOT in `models::security_floor_flags`)
// ---------------------------------------------------------------------------

pub(crate) use ai_memory_core::models::security_floor_flags::{
    ENV_GOVERNANCE_FAIL_OPEN, governance_fail_open_value_enabled,
};

// ---------------------------------------------------------------------------
// Admin agent-id allowlist parser (pure L1 helper)
// ---------------------------------------------------------------------------

/// Pure resolver for `AI_MEMORY_ADMIN_AGENT_IDS` > `[admin].agent_ids`.
#[must_use]
pub(crate) fn resolve_admin_agent_ids_from_raw(
    raw_env: Option<&str>,
    admin_cfg: Option<&crate::config::AdminConfig>,
) -> Vec<String> {
    if let Some(raw) = raw_env
        && !raw.trim().is_empty()
    {
        let mut out = Vec::new();
        for entry in raw.split(',') {
            let id = entry.trim();
            if id.is_empty() {
                continue;
            }
            match crate::validate::validate_agent_id(id) {
                Ok(()) => out.push(id.to_string()),
                Err(e) => {
                    tracing::warn!(
                        "AI_MEMORY_ADMIN_AGENT_IDS entry '{id}' rejected: {e}; dropping"
                    );
                }
            }
        }
        return out;
    }
    admin_cfg
        .map(crate::config::AdminConfig::validated_agent_ids)
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Federation & peer-enrollment policy env names and pure value parsers
// (pinned to `federation::*` and `handlers::federation_signing_check::*` in
// `mod parity_tests` below; wire files remain untouched per #6124).
// ---------------------------------------------------------------------------

pub(crate) const TRUST_DOMAIN_ENV: &str = "AI_MEMORY_FED_TRUST_DOMAIN";
pub(crate) const PEER_ATTESTATION_ENV: &str = "AI_MEMORY_FED_PEER_ATTESTATION";
pub(crate) const TRUST_BODY_AGENT_ID_ENV: &str = "AI_MEMORY_FED_TRUST_BODY_AGENT_ID";
pub(crate) const SYNC_TRUST_PEER_ENV: &str = "AI_MEMORY_FED_SYNC_TRUST_PEER";

pub(crate) const REQUIRE_SIG_ENV: &str = "AI_MEMORY_FED_REQUIRE_SIG";
pub(crate) const REQUIRE_NONCE_ENV: &str = "AI_MEMORY_FED_REQUIRE_NONCE";
pub(crate) const REQUIRE_WRITE_SIG_ENV: &str = "AI_MEMORY_FED_REQUIRE_WRITE_SIG";
pub(crate) const REQUIRE_SIGNAL_SIG_ENV: &str = "AI_MEMORY_FED_REQUIRE_SIGNAL_SIG";
pub(crate) const REQUIRE_TRANSITION_SIG_ENV: &str = "AI_MEMORY_FED_REQUIRE_TRANSITION_SIG";
pub(crate) const REQUIRE_CHECKPOINT_SIG_ENV: &str = "AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG";
pub(crate) const REQUIRE_POLICY_CURRENT_ENV: &str = "AI_MEMORY_FED_REQUIRE_POLICY_CURRENT";
pub(crate) const REQUIRE_PUSH_NAMESPACE_SCOPE_ENV: &str =
    "AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE";
pub(crate) const FED_QUARANTINE_UNATTRIBUTED_ENV: &str = "AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED";
pub(crate) const REQUIRE_PEER_ENROLLMENT_ENV: &str = "AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT";
pub(crate) const ALLOW_UNENROLLED_PEERS_ENV: &str = "AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS";

pub(crate) const FED_REQUIRE_WRITE_SIG_DEFAULT: bool = true;
pub(crate) const FED_REQUIRE_SIGNAL_SIG_DEFAULT: bool = true;

/// Case-sensitive default-on federation flag grammar (`receive_auth::flags`).
#[must_use]
pub(crate) fn flag_value_default_on(v: &str) -> bool {
    !matches!(v.trim(), "0" | "false" | "no" | "off")
}

/// Explicit-override federation signature flag grammar (`receive_auth::flags`).
#[must_use]
pub(crate) fn resolve_fed_sig_flag_value(raw: Option<&str>, default_on: bool) -> bool {
    match raw {
        Some(v) => match v.trim() {
            "0" | "false" | "no" | "off" => false,
            "1" | "true" | "yes" | "on" => true,
            _ => default_on,
        },
        None => default_on,
    }
}

/// Case-insensitive default-on peer-enrollment grammar (`peer_enrollment_policy`).
#[must_use]
pub(crate) fn peer_enrollment_value_enabled(v: &str) -> bool {
    let t = v.trim();
    !(t.eq_ignore_ascii_case("0")
        || t.eq_ignore_ascii_case("false")
        || t.eq_ignore_ascii_case("no")
        || t.eq_ignore_ascii_case("off"))
}

/// Case-insensitive opt-in unenrolled-peers grammar (`peer_enrollment_policy`).
#[must_use]
pub(crate) fn allow_unenrolled_peers_value_enabled(v: &str) -> bool {
    let t = v.trim();
    t == "1"
        || t.eq_ignore_ascii_case("true")
        || t.eq_ignore_ascii_case("yes")
        || t.eq_ignore_ascii_case("on")
}
