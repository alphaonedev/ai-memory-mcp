// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Re-export shim for `ai_memory_security::enterprise_federation_posture` (#10749 Wave 2).

pub use ai_memory_security::enterprise_federation_posture::*;

/// #10121 — the one hardened-posture test fixture (kept in root shim; refs L4/L5 and #8168 pin).
#[cfg(test)]
pub(crate) mod hardened_env_fixture_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::daemon_runtime::enterprise_posture::evaluate;
    use crate::federation::identity::trust_bundle::TRUST_DOMAIN_ENV as TRUST_DOMAIN_ENV_FOR_TEST;

    fn env_lock() -> hardened_env_fixture_tests::EnvLockGuard<'static> {
        hardened_env_fixture_tests::EnvLockGuard::acquire()
    }

    fn clear_all(lock: &hardened_env_fixture_tests::EnvLockGuard<'_>) {
        hardened_env_fixture_tests::clear_posture_env(lock);
    }

    struct EnvGuard<'a>(&'a hardened_env_fixture_tests::EnvLockGuard<'static>);
    impl Drop for EnvGuard<'_> {
        fn drop(&mut self) {
            clear_all(self.0);
        }
    }

    fn find<'a>(checks: &'a [PostureCheck], control_prefix: &str) -> &'a PostureCheck {
        checks
            .iter()
            .find(|c| c.control.starts_with(control_prefix))
            .unwrap_or_else(|| panic!("no check with control prefix {control_prefix:?}"))
    }

    fn set_fully_hardened_env<'lock>(
        lock: &'lock hardened_env_fixture_tests::EnvLockGuard<'static>,
    ) -> hardened_env_fixture_tests::PostureEnv<'lock> {
        hardened_env_fixture_tests::PostureEnv::fully_hardened(lock)
    }

    #[test]
    fn trust_domain_unset_fails() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::trust_domain_unset_fails",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::remove_var(TRUST_DOMAIN_ENV_FOR_TEST);
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, TRUST_DOMAIN_ENV_FOR_TEST);
        assert!(!c.pass);
    }

    #[test]
    fn audit_signing_disarmed_fails_check_19() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::audit_signing_disarmed_fails_check_19",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let empty_key_dir = tempfile::tempdir().expect("empty key dir");
        unsafe {
            std::env::set_var(crate::config::ENV_APPEND_ONLY, "1");
            std::env::set_var(crate::identity::keypair::KEY_DIR_ENV, empty_key_dir.path());
        }
        assert!(
            !crate::governance::audit::audit_key_is_installed(),
            "precondition: no process audit key installed in this child"
        );

        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, "append-only audit spine");
        assert!(
            !c.pass,
            "check #19 must FAIL when the audit signing key is disarmed: {c:?}"
        );
        assert!(
            c.actual.contains("append_only=true") && c.actual.contains("audit_signing_key=absent"),
            "actual must show the spine armed but the signer absent: {:?}",
            c.actual
        );
        assert!(!all_pass(&checks));

        unsafe {
            std::env::remove_var(crate::identity::keypair::KEY_DIR_ENV);
        }
    }
}
