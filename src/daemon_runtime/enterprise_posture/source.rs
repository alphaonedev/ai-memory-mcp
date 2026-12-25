// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10749 — Read-only source selector shared by `evaluate_with_live_observations`
//! (unseeded process fallback) and `evaluate_with_policy_live_observations`
//! (`EffectivePolicy`), split out under QUAL-10 submodule-over-bump so
//! `src/enterprise_federation_posture.rs` stays below its LOC ceiling.

use crate::config::{AppConfig, PermissionsMode};

use super::{
    ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE, PostureCheck,
    parse_enterprise_federation_posture_required, resolve_enterprise_federation_posture_required,
    resolved_security_profile_label, synchronous,
};

#[derive(Clone, Copy)]
pub(super) enum PostureSource<'a> {
    Process,
    Policy(&'a crate::effective_policy::EffectivePolicy),
}

impl PostureSource<'_> {
    pub(super) fn is_asi_hard(self) -> bool {
        match self {
            Self::Process => crate::security_profile::is_asi_hard(),
            Self::Policy(p) => p.posture == crate::security_profile::SecurityPosture::AsiHard,
        }
    }

    pub(super) fn resolved_security_profile_label(self) -> &'static str {
        match self {
            Self::Process => resolved_security_profile_label(),
            Self::Policy(p) if p.profile_parse_invalid => "unrecognised",
            Self::Policy(p) => p.posture.as_str(),
        }
    }

    pub(super) fn asi_hard_below_floor(self) -> Vec<(&'static str, String, &'static str)> {
        match self {
            Self::Process => crate::security_profile::asi_hard_below_floor(),
            Self::Policy(p) => crate::security_profile::asi_hard_below_floor_with(|k| {
                p.effective_env(k).map(str::to_owned)
            }),
        }
    }

    pub(super) fn env_var(self, key: &str) -> Option<String> {
        match self {
            Self::Process => std::env::var(key).ok(),
            Self::Policy(p) => p.effective_env(key).map(str::to_owned),
        }
    }

    pub(super) fn require_peer_enrollment(self) -> bool {
        match self {
            Self::Process => {
                crate::handlers::federation_signing_check::require_peer_enrollment_enabled()
            }
            Self::Policy(p) => p.fed_require_peer_enrollment,
        }
    }

    pub(super) fn allow_unenrolled_peers(self) -> bool {
        match self {
            Self::Process => {
                crate::handlers::federation_signing_check::allow_unenrolled_peers_enabled()
            }
            Self::Policy(p) => p.fed_allow_unenrolled_peers,
        }
    }

    pub(super) fn require_sig(self) -> bool {
        match self {
            Self::Process => crate::federation::signing::require_sig(),
            Self::Policy(p) => p.fed_require_sig,
        }
    }

    pub(super) fn require_nonce(self) -> bool {
        match self {
            Self::Process => crate::federation::signing::require_nonce(),
            Self::Policy(p) => p.fed_require_nonce,
        }
    }

    pub(super) fn require_push_namespace_scope(self) -> bool {
        match self {
            Self::Process => {
                crate::federation::receive_auth::require_push_namespace_scope_enabled()
            }
            Self::Policy(p) => p.fed_require_push_namespace_scope,
        }
    }

    pub(super) fn permissions_mode(self, app_config: &AppConfig) -> PermissionsMode {
        match self {
            Self::Process => app_config.effective_permissions_mode(),
            Self::Policy(p) => p.permissions_mode,
        }
    }

    pub(super) fn governance_fail_open(self) -> bool {
        match self {
            Self::Process => crate::daemon_runtime::governance_fail_open_on_error(),
            Self::Policy(p) => p.governance_fail_open_on_error,
        }
    }

    pub(super) fn sync_trust_peer_bypass(self) -> bool {
        match self {
            Self::Process => crate::federation::peer_attestation::sync_trust_peer_bypass(),
            Self::Policy(p) => p.fed_sync_trust_peer_bypass,
        }
    }

    pub(super) fn trust_body_agent_id_bypass(self) -> bool {
        match self {
            Self::Process => crate::federation::peer_attestation::trust_body_agent_id_bypass(),
            Self::Policy(p) => p.fed_trust_body_agent_id_bypass,
        }
    }

    pub(super) fn encryption_enabled(self) -> bool {
        match self {
            Self::Process => crate::encryption::encryption_enabled(None),
            Self::Policy(p) => p.encryption_at_rest,
        }
    }

    pub(super) fn plaintext_peers_allowed(self) -> bool {
        match self {
            Self::Process => crate::tls::plaintext_peers_allowed(),
            Self::Policy(p) => p.fed_allow_plaintext_peers,
        }
    }

    pub(super) fn resolve_posture_required(self) -> anyhow::Result<bool> {
        match self {
            Self::Process => resolve_enterprise_federation_posture_required(),
            Self::Policy(p) => {
                if p.is_env_non_utf8(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE) {
                    anyhow::bail!(
                        "{ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE} is not valid UTF-8 \
                         (expected a truthy token: \"1\", \"true\", \"yes\", \"on\" to arm the \
                         enterprise-federation boot gate, or a falsy token: \"0\", \"false\", \"no\", \
                         \"off\" / unset to disarm it)"
                    );
                }
                parse_enterprise_federation_posture_required(
                    p.effective_env(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE),
                )
            }
        }
    }

    pub(super) fn require_policy_current(self) -> bool {
        match self {
            Self::Process => crate::federation::receive_auth::require_policy_current_enabled(),
            Self::Policy(p) => p.fed_require_policy_current,
        }
    }

    pub(super) fn append_only(self, app_config: &AppConfig) -> bool {
        match self {
            Self::Process => app_config.resolve_storage().append_only,
            Self::Policy(p) => p.append_only,
        }
    }

    pub(super) fn check_synchronous(
        self,
        live_synchronous: Option<crate::storage::SynchronousLevel>,
    ) -> PostureCheck {
        match self {
            Self::Process => synchronous::check_synchronous(live_synchronous),
            Self::Policy(p) => {
                synchronous::check_synchronous_resolved(p.db_synchronous, live_synchronous)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        ENTERPRISE_FEDERATION_CHECK_COUNT, evaluate, evaluate_with_policy,
        hardened_env_fixture_tests,
    };
    use crate::config::AppConfig;

    #[test]
    fn golden_parity_evaluate_vs_evaluate_with_policy_all_25_checks_10749() {
        if crate::config::run_env_isolated_child_or_spawn(
            "daemon_runtime::enterprise_posture::source::tests::golden_parity_evaluate_vs_evaluate_with_policy_all_25_checks_10749",
        ) {
            return;
        }
        let lock = hardened_env_fixture_tests::EnvLockGuard::acquire();
        let app_config = AppConfig::default();

        // Bare / standard environment parity across all 25 checks.
        {
            let _bare = hardened_env_fixture_tests::PostureEnv::bare(&lock);
            let snap = crate::effective_policy::EnvSnapshot::from_process();
            let policy =
                crate::effective_policy::EffectivePolicy::resolve(&app_config, &snap).unwrap();
            let legacy = evaluate(&app_config);
            let via_policy = evaluate_with_policy(&app_config, &policy);
            assert_eq!(legacy.len(), ENTERPRISE_FEDERATION_CHECK_COUNT);
            assert_eq!(legacy, via_policy, "bare posture parity drifted");
        }

        // Fully hardened enterprise-federation environment parity across all 25 checks.
        {
            let _hard = hardened_env_fixture_tests::PostureEnv::fully_hardened(&lock);
            let snap = crate::effective_policy::EnvSnapshot::from_process();
            let policy =
                crate::effective_policy::EffectivePolicy::resolve(&app_config, &snap).unwrap();
            let legacy = evaluate(&app_config);
            let via_policy = evaluate_with_policy(&app_config, &policy);
            assert_eq!(legacy.len(), ENTERPRISE_FEDERATION_CHECK_COUNT);
            assert_eq!(legacy, via_policy, "hardened posture parity drifted");
        }
    }
}
