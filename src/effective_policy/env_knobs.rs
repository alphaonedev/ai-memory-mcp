// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L1 policy environment-variable constants and value-level string parsers
//! consumed by [`crate::effective_policy::EffectivePolicy::resolve`] (#10749).
//!
//! Kept in L1 so `effective_policy` carries zero upward dependencies into
//! `daemon_runtime` (L5), `handlers` (L5), or `federation` (L4), while leaving
//! `#6124`-watched federation wire files untouched. The `#[cfg(test)]` parity
//! suite below pins exact equality against every L4/L5 definition.

// ---------------------------------------------------------------------------
// Governance fail-open knob (re-exported by `daemon_runtime::governance_hooks`)
// ---------------------------------------------------------------------------

/// #1455 legacy fail-open opt-out env var.
pub(crate) const ENV_GOVERNANCE_FAIL_OPEN: &str = "AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR";

/// Value-level half of `governance_fail_open_on_error`: exact `"1"` or
/// case-insensitive `"true"` (untrimmed).
#[must_use]
pub(crate) fn governance_fail_open_value_enabled(v: &str) -> bool {
    v == "1" || v.eq_ignore_ascii_case("true")
}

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

#[cfg(test)]
mod parity_tests {
    use super::*;

    #[test]
    fn env_names_and_defaults_match_federation_and_handler_originals() {
        assert_eq!(
            TRUST_DOMAIN_ENV,
            crate::federation::identity::trust_bundle::TRUST_DOMAIN_ENV
        );
        assert_eq!(
            PEER_ATTESTATION_ENV,
            crate::federation::peer_attestation::PEER_ATTESTATION_ENV
        );
        assert_eq!(
            SYNC_TRUST_PEER_ENV,
            crate::federation::peer_attestation::SYNC_TRUST_PEER_ENV
        );
        assert_eq!(
            TRUST_BODY_AGENT_ID_ENV,
            crate::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV
        );
        assert_eq!(REQUIRE_SIG_ENV, crate::federation::signing::REQUIRE_SIG_ENV);
        assert_eq!(
            REQUIRE_NONCE_ENV,
            crate::federation::signing::REQUIRE_NONCE_ENV
        );
        assert_eq!(
            REQUIRE_WRITE_SIG_ENV,
            crate::federation::receive_auth::REQUIRE_WRITE_SIG_ENV
        );
        assert_eq!(
            REQUIRE_SIGNAL_SIG_ENV,
            crate::federation::receive_auth::REQUIRE_SIGNAL_SIG_ENV
        );
        assert_eq!(
            REQUIRE_TRANSITION_SIG_ENV,
            crate::federation::receive_auth::REQUIRE_TRANSITION_SIG_ENV
        );
        assert_eq!(
            REQUIRE_CHECKPOINT_SIG_ENV,
            crate::federation::receive_auth::REQUIRE_CHECKPOINT_SIG_ENV
        );
        assert_eq!(
            REQUIRE_POLICY_CURRENT_ENV,
            crate::federation::receive_auth::REQUIRE_POLICY_CURRENT_ENV
        );
        assert_eq!(
            REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
            crate::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV
        );
        assert_eq!(
            FED_QUARANTINE_UNATTRIBUTED_ENV,
            crate::federation::receive_auth::FED_QUARANTINE_UNATTRIBUTED_ENV
        );
        assert_eq!(
            FED_REQUIRE_WRITE_SIG_DEFAULT,
            crate::federation::receive_auth::FED_REQUIRE_WRITE_SIG_DEFAULT
        );
        assert_eq!(
            FED_REQUIRE_SIGNAL_SIG_DEFAULT,
            crate::federation::receive_auth::FED_REQUIRE_SIGNAL_SIG_DEFAULT
        );
        assert_eq!(
            REQUIRE_PEER_ENROLLMENT_ENV,
            crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV
        );
        assert_eq!(
            ALLOW_UNENROLLED_PEERS_ENV,
            crate::handlers::federation_signing_check::ALLOW_UNENROLLED_PEERS_ENV
        );
        assert_eq!(
            ENV_GOVERNANCE_FAIL_OPEN,
            crate::daemon_runtime::ENV_GOVERNANCE_FAIL_OPEN
        );
    }

    #[test]
    fn value_parsers_match_originals_across_exhaustive_token_table() {
        const TOKENS: &[&str] = &[
            "", " ", "0", " 0 ", "1", " 1 ", "true", "TRUE", " true ", "false", "FALSE", "yes",
            "YES", "no", "NO", "on", "ON", "off", "OFF", "maybe", "2",
        ];
        for &tok in TOKENS {
            assert_eq!(
                flag_value_default_on(tok),
                crate::federation::receive_auth::flag_value_default_on(tok),
                "flag_value_default_on mismatch on {tok:?}"
            );
            assert_eq!(
                peer_enrollment_value_enabled(tok),
                crate::handlers::federation_signing_check::peer_enrollment_value_enabled(tok),
                "peer_enrollment_value_enabled mismatch on {tok:?}"
            );
            assert_eq!(
                allow_unenrolled_peers_value_enabled(tok),
                crate::handlers::federation_signing_check::allow_unenrolled_peers_value_enabled(
                    tok
                ),
                "allow_unenrolled_peers_value_enabled mismatch on {tok:?}"
            );
            assert_eq!(
                governance_fail_open_value_enabled(tok),
                crate::daemon_runtime::governance_fail_open_value_enabled(tok),
                "governance_fail_open_value_enabled mismatch on {tok:?}"
            );
            for default_on in [false, true] {
                assert_eq!(
                    resolve_fed_sig_flag_value(Some(tok), default_on),
                    crate::daemon_runtime::resolve_federation_sig_flag(Some(tok), default_on),
                    "resolve_fed_sig_flag_value mismatch on ({tok:?}, {default_on})"
                );
            }
        }
        for default_on in [false, true] {
            assert_eq!(
                resolve_fed_sig_flag_value(None, default_on),
                crate::daemon_runtime::resolve_federation_sig_flag(None, default_on),
            );
        }
        for raw in [None, Some(""), Some("  "), Some("ai:a, ai:b, *, invalid!")] {
            assert_eq!(
                resolve_admin_agent_ids_from_raw(raw, None),
                crate::daemon_runtime::resolve_admin_agent_ids_from_raw(raw, None),
                "resolve_admin_agent_ids_from_raw mismatch on {raw:?}"
            );
        }
    }
}
