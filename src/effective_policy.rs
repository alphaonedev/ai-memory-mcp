// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Re-export shim for `ai_memory_security::effective_policy` (#10749 Wave 2).

pub use ai_memory_security::effective_policy::*;

#[cfg(test)]
mod root_posture_tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::security_profile::ENV_SECURITY_PROFILE;

    #[test]
    fn enterprise_federation_posture_evaluate_with_policy_returns_all_25_checks_pure() {
        let app_config = AppConfig::default();
        let std_policy = EffectivePolicy::resolve(&app_config, &EnvSnapshot::default()).unwrap();
        let checks = crate::daemon_runtime::enterprise_posture::evaluate_with_policy(
            &app_config,
            &std_policy,
        );
        assert_eq!(
            checks.len(),
            crate::enterprise_federation_posture::ENTERPRISE_FEDERATION_CHECK_COUNT
        );
        assert!(!checks[0].pass, "standard posture must fail check #1");

        let hard_policy = EffectivePolicy::resolve(
            &app_config,
            &EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard")]),
        )
        .unwrap();
        let hard_checks = crate::daemon_runtime::enterprise_posture::evaluate_with_policy(
            &app_config,
            &hard_policy,
        );
        assert_eq!(
            hard_checks.len(),
            crate::enterprise_federation_posture::ENTERPRISE_FEDERATION_CHECK_COUNT
        );
        assert!(hard_checks[0].pass, "asi-hard must pass check #1");
        assert!(hard_checks[1].pass, "asi-hard pins must pass check #2");
    }
}
