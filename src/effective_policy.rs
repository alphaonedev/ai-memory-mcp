// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.2 (#10749) — Immutable boot-resolved [`EffectivePolicy`].
//!
//! Resolves the process security and runtime policy ONCE at boot from an
//! immutable [`EnvSnapshot`] plus [`crate::config::AppConfig`], using an
//! in-memory virtual overlay instead of mutating the process environment via
//! `unsafe { std::env::set_var }`.
//!
//! ## Resolution order
//!
//! 1. **Stage 1 (`DeploymentShape`)**: evaluates shape floors
//!    (`AI_MEMORY_SECURITY_PROFILE`, `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED`,
//!    `[encryption].at_rest`) into the virtual overlay.
//! 2. **Stage 2 (`SecurityPosture`)**: resolves `standard` vs `asi-hard` against
//!    the snapshot + Stage-1 overlay; under `asi-hard`, validates all
//!    [`crate::security_profile::KNOBS`] (refusing any below-floor knob with
//!    [`crate::security_profile::loosening_refusal`]) and pins unset knobs into
//!    the virtual overlay.
//! 3. **Stage 3 (`anonymize_default`)**: resolves `AI_MEMORY_ANONYMIZE` >
//!    `[identity].anonymize_default` > `false` directly into
//!    [`EffectivePolicy::anonymize_default`] and the virtual overlay.
//! 4. **Stage 4 (typed hot-path fields)**: resolves every security/runtime
//!    policy knob once using the existing value-level parsers against
//!    `effective_env(k) = env.get(k).or_else(|| overlay.get(k))` + `app_config`.
//!
//! ## Unseeded fallback invariant
//!
//! When [`EffectivePolicy::current`] is `None` (a direct library or legacy test
//! caller that never booted through `fn main()`), every migrated reader falls
//! back to its pre-existing static / `std::env::var` behavior so legacy
//! integration tests remain 100% compatible without rewrites.

use std::sync::Arc;

use crate::runtime_context::RuntimeContext;

pub(crate) mod env_knobs;
mod env_snapshot;
mod policy;
pub(crate) mod synchronous_level;

pub use self::env_snapshot::EnvSnapshot;
pub(crate) use self::policy::RetainedEnv;
pub use self::policy::{EffectivePolicy, governance_fail_open_on_error};

#[cfg(any(test, feature = "test-support"))]
std::thread_local! {
    static THREAD_POLICY_OVERRIDE: std::cell::RefCell<Option<Arc<EffectivePolicy>>> =
        const { std::cell::RefCell::new(None) };
}

impl EffectivePolicy {
    /// Return the active policy for this execution context: thread-local test
    /// override (when compiled under `test` / `test-support`) > process-global
    /// [`RuntimeContext::policy`] > `None` (unseeded fallback).
    #[must_use]
    pub fn current() -> Option<Arc<Self>> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(p) = THREAD_POLICY_OVERRIDE.with(|slot| slot.borrow().clone()) {
            return Some(p);
        }
        Self::installed()
    }

    /// Zero-clone hot-path accessor: invokes `f` on the active [`EffectivePolicy`]
    /// without incrementing or decrementing the `Arc` reference count.
    #[inline]
    pub(crate) fn with_current<R>(f: impl FnOnce(&Self) -> R) -> Option<R> {
        #[cfg(any(test, feature = "test-support"))]
        {
            let mut f = Some(f);
            if let Some(res) = THREAD_POLICY_OVERRIDE.with(|slot| {
                slot.borrow()
                    .as_deref()
                    .and_then(|policy| f.take().map(|func| func(policy)))
            }) {
                return Some(res);
            }
            RuntimeContext::global()
                .policy
                .get()
                .and_then(|arc| f.take().map(|func| func(arc.as_ref())))
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            RuntimeContext::global()
                .policy
                .get()
                .map(|arc| f(arc.as_ref()))
        }
    }
}

/// Execute `f` with `policy` installed as the thread-local active
/// [`EffectivePolicy`] override. Restores the previous override on return or
/// panic unwind. Enables parallel, zero-`set_var` policy tests.
#[cfg(any(test, feature = "test-support"))]
pub fn with_effective_policy<R>(policy: Arc<EffectivePolicy>, f: impl FnOnce() -> R) -> R {
    struct ResetGuard(
        Option<Arc<EffectivePolicy>>,
        Option<crate::secret_screen::SecretScreenMode>,
    );
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            let prev = self.0.take();
            let prev_screen = self.1.take();
            let _ = crate::validate::screen::swap_thread_screen_mode_override(prev_screen);
            THREAD_POLICY_OVERRIDE.with(|slot| {
                *slot.borrow_mut() = prev;
            });
        }
    }
    let screen_mode = policy.secret_screen_mode;
    let prev = THREAD_POLICY_OVERRIDE.with(|slot| slot.borrow_mut().replace(policy));
    let prev_screen = crate::validate::screen::swap_thread_screen_mode_override(Some(screen_mode));
    let _guard = ResetGuard(prev, prev_screen);
    f()
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support {
    #[must_use]
    pub fn agent_api_key_file_allow_lax_perms_env() -> &'static str {
        crate::agent_key_file::AGENT_API_KEY_FILE_ALLOW_LAX_PERMS_ENV
    }
    #[must_use]
    pub fn allow_unenrolled_peers_env() -> &'static str {
        super::env_knobs::ALLOW_UNENROLLED_PEERS_ENV
    }
    #[must_use]
    pub fn env_admin_agent_ids() -> &'static str {
        super::policy::ENV_ADMIN_AGENT_IDS
    }
    #[must_use]
    pub fn env_allow_loopback_webhooks() -> &'static str {
        super::policy::ENV_ALLOW_LOOPBACK_WEBHOOKS
    }
    #[must_use]
    pub fn env_governance_fail_open() -> &'static str {
        super::env_knobs::ENV_GOVERNANCE_FAIL_OPEN
    }
    #[must_use]
    pub fn fed_quarantine_unattributed_env() -> &'static str {
        super::env_knobs::FED_QUARANTINE_UNATTRIBUTED_ENV
    }
    pub const FED_REQUIRE_SIGNAL_SIG_DEFAULT: bool =
        super::env_knobs::FED_REQUIRE_SIGNAL_SIG_DEFAULT;
    pub const FED_REQUIRE_WRITE_SIG_DEFAULT: bool = super::env_knobs::FED_REQUIRE_WRITE_SIG_DEFAULT;
    #[must_use]
    pub fn peer_attestation_env() -> &'static str {
        super::env_knobs::PEER_ATTESTATION_ENV
    }
    #[must_use]
    pub fn require_checkpoint_sig_env() -> &'static str {
        super::env_knobs::REQUIRE_CHECKPOINT_SIG_ENV
    }
    #[must_use]
    pub fn require_nonce_env() -> &'static str {
        super::env_knobs::REQUIRE_NONCE_ENV
    }
    #[must_use]
    pub fn require_peer_enrollment_env() -> &'static str {
        super::env_knobs::REQUIRE_PEER_ENROLLMENT_ENV
    }
    #[must_use]
    pub fn require_policy_current_env() -> &'static str {
        super::env_knobs::REQUIRE_POLICY_CURRENT_ENV
    }
    #[must_use]
    pub fn require_push_namespace_scope_env() -> &'static str {
        super::env_knobs::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV
    }
    #[must_use]
    pub fn require_sig_env() -> &'static str {
        super::env_knobs::REQUIRE_SIG_ENV
    }
    #[must_use]
    pub fn require_signal_sig_env() -> &'static str {
        super::env_knobs::REQUIRE_SIGNAL_SIG_ENV
    }
    #[must_use]
    pub fn require_transition_sig_env() -> &'static str {
        super::env_knobs::REQUIRE_TRANSITION_SIG_ENV
    }
    #[must_use]
    pub fn require_write_sig_env() -> &'static str {
        super::env_knobs::REQUIRE_WRITE_SIG_ENV
    }
    #[must_use]
    pub fn sync_trust_peer_env() -> &'static str {
        super::env_knobs::SYNC_TRUST_PEER_ENV
    }
    #[must_use]
    pub fn trust_body_agent_id_env() -> &'static str {
        super::env_knobs::TRUST_BODY_AGENT_ID_ENV
    }
    #[must_use]
    pub fn trust_domain_env() -> &'static str {
        super::env_knobs::TRUST_DOMAIN_ENV
    }

    #[must_use]
    pub fn allow_unenrolled_peers_value_enabled(v: &str) -> bool {
        super::env_knobs::allow_unenrolled_peers_value_enabled(v)
    }

    #[must_use]
    pub fn flag_value_default_on(v: &str) -> bool {
        super::env_knobs::flag_value_default_on(v)
    }

    #[must_use]
    pub fn governance_fail_open_value_enabled(v: &str) -> bool {
        super::env_knobs::governance_fail_open_value_enabled(v)
    }

    #[must_use]
    pub fn peer_enrollment_value_enabled(v: &str) -> bool {
        super::env_knobs::peer_enrollment_value_enabled(v)
    }

    #[must_use]
    pub fn resolve_admin_agent_ids_from_raw(
        raw_env: Option<&str>,
        admin_cfg: Option<&crate::config::AdminConfig>,
    ) -> Vec<String> {
        super::env_knobs::resolve_admin_agent_ids_from_raw(raw_env, admin_cfg)
    }

    #[must_use]
    pub fn resolve_fed_sig_flag_value(raw: Option<&str>, default_on: bool) -> bool {
        super::env_knobs::resolve_fed_sig_flag_value(raw, default_on)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RetainedEnvView<'a> {
        Present(&'a str),
        Unset,
        NotRetained,
    }

    #[must_use]
    pub fn lookup_retained_env<'a>(
        policy: &'a super::EffectivePolicy,
        key: &str,
    ) -> RetainedEnvView<'a> {
        match policy.lookup_retained_env(key) {
            super::RetainedEnv::Present(v) => RetainedEnvView::Present(v),
            super::RetainedEnv::Unset => RetainedEnvView::Unset,
            super::RetainedEnv::NotRetained => RetainedEnvView::NotRetained,
        }
    }

    #[must_use]
    pub fn thread_policy_override_is_none() -> bool {
        super::THREAD_POLICY_OVERRIDE.with(|slot| slot.borrow().is_none())
    }

    #[must_use]
    pub fn audit_env_flag_enabled(key: &str) -> bool {
        crate::governance::audit::env_flag_enabled(key)
    }
}

#[cfg(test)]
mod tests {
    use super::env_knobs::FED_QUARANTINE_UNATTRIBUTED_ENV;
    use super::*;
    use crate::config::shape::{DeploymentSection, DeploymentShape};
    use crate::config::{AppConfig, ENV_SECRET_SCREEN_MODE, IdentityConfig, PermissionsMode};
    use crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE;
    use crate::identity::ENV_ANONYMIZE;
    use crate::identity::attest::WriteSurface;
    use crate::identity::owner_stamp::{ENV_UNSTAMPED_MUTATION, UnstampedMutationMode};
    use crate::models::security_floor_flags::SynchronousLevel;
    use crate::secret_screen::SecretScreenMode;
    use crate::security_profile::{ENV_SECURITY_PROFILE, PINNED_KNOB_COUNT, SecurityPosture};
    use crate::tls::CertPeerBindingMode;

    fn cfg_with_shape(shape: DeploymentShape) -> AppConfig {
        AppConfig {
            deployment: Some(DeploymentSection { shape: Some(shape) }),
            ..AppConfig::default()
        }
    }

    #[test]
    fn env_snapshot_debug_redacts_keys_and_values() {
        let snap = EnvSnapshot::from_pairs([("AI_MEMORY_SECRET_SENTINEL", "super-secret-value")]);
        let rendered = format!("{snap:?}");
        assert!(!rendered.contains("super-secret-value"), "{rendered}");
        assert!(
            !rendered.contains("AI_MEMORY_SECRET_SENTINEL"),
            "{rendered}"
        );
        assert!(rendered.contains("var_count: 1"), "{rendered}");
    }

    #[test]
    fn standard_vs_asi_hard_resolution_all_knobs_pure_zero_env_mutation() {
        let std_policy =
            EffectivePolicy::resolve(&AppConfig::default(), &EnvSnapshot::default()).unwrap();
        assert_eq!(std_policy.posture, SecurityPosture::Standard);
        assert!(std_policy.pin_reports.is_empty());
        assert!(std_policy.overlay.is_empty());
        assert!(!std_policy.cid_enforce);
        assert!(!std_policy.fed_quarantine_unattributed);
        assert_eq!(
            std_policy.unstamped_mutation_mode,
            UnstampedMutationMode::Warn
        );
        assert_eq!(
            std_policy.fed_cert_peer_binding_mode,
            CertPeerBindingMode::Warn
        );
        assert_eq!(std_policy.db_synchronous.level, SynchronousLevel::Normal);

        let hard_env = EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard")]);
        let hard_policy = EffectivePolicy::resolve(&AppConfig::default(), &hard_env).unwrap();
        assert_eq!(hard_policy.posture, SecurityPosture::AsiHard);
        assert_eq!(hard_policy.pin_reports.len(), PINNED_KNOB_COUNT);
        for (env, hard) in crate::security_profile::pinned_knobs() {
            assert_eq!(
                hard_policy.effective_env(env),
                Some(hard),
                "asi-hard virtual overlay must pin {env}={hard:?}"
            );
        }
        assert_eq!(hard_policy.secret_screen_mode, SecretScreenMode::Refuse);
        assert!(hard_policy.global_strict_attestation);
        assert!(hard_policy.require_agent_attestation_for(WriteSurface::Mcp));
        assert!(hard_policy.require_agent_attestation_for(WriteSurface::Cli));
        assert!(hard_policy.require_agent_attestation_for(WriteSurface::HttpDirect));
        assert!(hard_policy.cid_enforce);
        assert!(hard_policy.fed_quarantine_unattributed);
        assert!(hard_policy.fed_require_write_sig);
        assert!(hard_policy.fed_require_signal_sig);
        assert!(hard_policy.fed_require_transition_sig);
        assert!(hard_policy.fed_require_checkpoint_sig);
        assert!(hard_policy.fed_require_sig);
        assert!(hard_policy.fed_require_nonce);
        assert!(hard_policy.fed_require_peer_enrollment);
        assert!(!hard_policy.fed_allow_unenrolled_peers);
        assert!(hard_policy.fed_require_push_namespace_scope);
        assert!(hard_policy.fed_require_policy_current);
        assert!(hard_policy.fed_require_server_verify);
        assert!(!hard_policy.fed_allow_plaintext_peers);
        assert_eq!(
            hard_policy.fed_cert_peer_binding_mode,
            CertPeerBindingMode::Enforce
        );
        assert_eq!(
            hard_policy.unstamped_mutation_mode,
            UnstampedMutationMode::Refuse
        );
        assert_eq!(hard_policy.permissions_mode, PermissionsMode::Enforce);
        assert!(!hard_policy.governance_fail_open_on_error);
        assert_eq!(hard_policy.db_synchronous.level, SynchronousLevel::Full);
        assert!(hard_policy.migration_require_core_tables);
        assert!(hard_policy.require_rollback_check);
        assert!(hard_policy.require_witness);
        assert!(hard_policy.require_cause_binding);
        assert!(hard_policy.require_role_separation);
        assert!(hard_policy.require_identity_lineage);
        assert!(hard_policy.require_forensic_sink);
        assert!(!hard_policy.store_url_file_allow_lax_perms);
        assert!(!hard_policy.agent_api_key_file_allow_lax_perms);
        assert_eq!(
            hard_policy.mtls_agent_binding_raw.as_deref(),
            Some("enforce")
        );
    }

    #[test]
    fn deployment_shape_cascades_into_asi_hard_and_quarantine_overlay() {
        // Hardened shapes pin asi-hard + quarantine without mutating process env.
        for shape in [
            DeploymentShape::Production,
            DeploymentShape::Federated,
            DeploymentShape::Hive,
        ] {
            let cfg = cfg_with_shape(shape);
            let policy = EffectivePolicy::resolve(&cfg, &EnvSnapshot::default()).unwrap();
            assert_eq!(policy.shape(), shape);
            assert!(policy.shape_report.posture_pinned);
            assert_eq!(policy.posture, SecurityPosture::AsiHard);
            assert!(policy.fed_quarantine_unattributed);
            assert_eq!(policy.effective_env(ENV_SECURITY_PROFILE), Some("asi-hard"));
            assert_eq!(
                policy.effective_env(FED_QUARANTINE_UNATTRIBUTED_ENV),
                Some("1")
            );

            // Explicit standard override refuses boot naming the floor + posture.
            let bad = EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "standard")]);
            let std_err = EffectivePolicy::resolve(&cfg, &bad)
                .expect_err(&format!("{shape} must refuse standard override"))
                .to_string();
            assert!(
                std_err.contains("FLOOR") && std_err.contains("asi-hard"),
                "{shape} refusal must name FLOOR and asi-hard: {std_err}"
            );
            // Explicit quarantine=0 refuses boot naming the quarantine knob.
            let no_q = EnvSnapshot::from_pairs([(FED_QUARANTINE_UNATTRIBUTED_ENV, "0")]);
            let q_err = EffectivePolicy::resolve(&cfg, &no_q)
                .expect_err(&format!(
                    "{shape} must refuse FED_QUARANTINE_UNATTRIBUTED=0"
                ))
                .to_string();
            assert!(
                q_err.contains(FED_QUARANTINE_UNATTRIBUTED_ENV)
                    && (q_err.contains("FLOOR") || q_err.contains("asi-hard")),
                "{shape} quarantine refusal must name knob and floor/posture: {q_err}"
            );
        }

        // Singleton & Team keep standard posture and quarantine off by default.
        for shape in [DeploymentShape::Singleton, DeploymentShape::Team] {
            let cfg = cfg_with_shape(shape);
            let policy = EffectivePolicy::resolve(&cfg, &EnvSnapshot::default()).unwrap();
            assert_eq!(policy.shape(), shape);
            assert!(!policy.shape_report.posture_pinned);
            assert_eq!(policy.posture, SecurityPosture::Standard);
            assert!(!policy.fed_quarantine_unattributed);
        }
    }

    #[test]
    fn anonymize_default_precedence_env_wins_over_config() {
        let cfg_on = AppConfig {
            identity: Some(IdentityConfig {
                anonymize_default: true,
            }),
            ..AppConfig::default()
        };
        let p_cfg = EffectivePolicy::resolve(&cfg_on, &EnvSnapshot::default()).unwrap();
        assert!(p_cfg.anonymize_default);
        assert_eq!(p_cfg.effective_env(ENV_ANONYMIZE), Some("1"));

        let p_env_off =
            EffectivePolicy::resolve(&cfg_on, &EnvSnapshot::from_pairs([(ENV_ANONYMIZE, "0")]))
                .unwrap();
        assert!(!p_env_off.anonymize_default);

        let p_env_on = EffectivePolicy::resolve(
            &AppConfig::default(),
            &EnvSnapshot::from_pairs([(ENV_ANONYMIZE, "true")]),
        )
        .unwrap();
        assert!(p_env_on.anonymize_default);
    }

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

    #[test]
    fn resolve_for_doctor_stays_runnable_on_shape_and_quarantine_refusals() {
        // Case 1: shape=production + explicit AI_MEMORY_SECURITY_PROFILE=standard
        let prod_cfg = cfg_with_shape(DeploymentShape::Production);
        let std_env = EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "standard")]);
        let doc_prod = EffectivePolicy::resolve_for_doctor(&prod_cfg, &std_env)
            .expect("resolve_for_doctor must succeed on production+standard so doctor can report");
        assert_eq!(doc_prod.shape(), DeploymentShape::Production);
        assert_eq!(doc_prod.posture, SecurityPosture::Standard);
        assert!(!doc_prod.shape_report.posture_pinned);

        // Case 2: shape=federated / hive + AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED=0
        // Stage 1 must be atomic and MUST NOT pin asi-hard before rejecting quarantine=0,
        // otherwise Stage 2 would abort `ai-memory doctor` with a loosening refusal.
        for shape in [DeploymentShape::Federated, DeploymentShape::Hive] {
            let cfg = cfg_with_shape(shape);
            let bad_q = EnvSnapshot::from_pairs([(FED_QUARANTINE_UNATTRIBUTED_ENV, "0")]);
            let doc_policy = EffectivePolicy::resolve_for_doctor(&cfg, &bad_q).expect(
                "resolve_for_doctor must remain runnable under hardened shape + quarantine=0",
            );
            assert_eq!(doc_policy.shape(), shape);
            assert_eq!(doc_policy.posture, SecurityPosture::Standard);
            assert!(!doc_policy.shape_report.posture_pinned);
            assert!(!doc_policy.fed_quarantine_unattributed);
        }
    }

    #[test]
    fn non_utf8_security_profile_and_policy_gates_fail_closed() {
        // Non-UTF-8 AI_MEMORY_SECURITY_PROFILE refuses resolution fail-closed.
        let bad_profile = EnvSnapshot::default().with_non_utf8(ENV_SECURITY_PROFILE);
        let err = EffectivePolicy::resolve(&AppConfig::default(), &bad_profile)
            .expect_err("non-UTF-8 AI_MEMORY_SECURITY_PROFILE must fail closed")
            .to_string();
        assert!(
            err.contains(ENV_SECURITY_PROFILE) && err.contains("UTF-8"),
            "unexpected non-UTF-8 posture refusal: {err}"
        );

        // Non-UTF-8 ENV_UNSTAMPED_MUTATION & ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE
        // fail closed through EffectivePolicy.
        let bad_gates = EnvSnapshot::default()
            .with_non_utf8(ENV_UNSTAMPED_MUTATION)
            .with_non_utf8(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE);
        let policy = EffectivePolicy::resolve(&AppConfig::default(), &bad_gates).unwrap();
        assert!(policy.is_env_non_utf8(ENV_UNSTAMPED_MUTATION));
        assert!(policy.is_env_non_utf8(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE));
        with_effective_policy(policy, || {
            let stamp_err = crate::identity::owner_stamp::validate_boot_token()
                .expect_err("non-UTF-8 ENV_UNSTAMPED_MUTATION must fail closed")
                .to_string();
            assert!(
                stamp_err.contains(ENV_UNSTAMPED_MUTATION) && stamp_err.contains("UTF-8"),
                "{stamp_err}"
            );
            let ef_err =
                crate::enterprise_federation_posture::resolve_enterprise_federation_posture_required()
                    .expect_err("non-UTF-8 ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE must fail closed")
                    .to_string();
            assert!(
                ef_err.contains(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE)
                    && ef_err.contains("UTF-8"),
                "{ef_err}"
            );
        });
    }

    #[test]
    fn install_global_is_first_writer_wins_in_isolated_process() {
        if crate::config::run_env_isolated_child_or_spawn(
            "effective_policy::tests::install_global_is_first_writer_wins_in_isolated_process",
        ) {
            return;
        }
        assert!(EffectivePolicy::installed().is_none());
        assert_eq!(
            crate::validate::screen::screen_mode(),
            SecretScreenMode::Off
        );
        let first = EffectivePolicy::resolve(
            &AppConfig::default(),
            &EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard")]),
        )
        .unwrap();
        let second = EffectivePolicy::resolve(
            &AppConfig::default(),
            &EnvSnapshot::from_pairs([(ENV_SECRET_SCREEN_MODE, "redact")]),
        )
        .unwrap();
        assert!(EffectivePolicy::install_global(Arc::clone(&first)).is_ok());
        assert!(EffectivePolicy::install_global(second).is_err());
        let installed = EffectivePolicy::installed().expect("installed policy");
        assert_eq!(installed.posture, SecurityPosture::AsiHard);
        assert!(crate::security_profile::is_asi_hard());
        assert_eq!(
            crate::secret_screen::screen_mode(),
            SecretScreenMode::Refuse
        );
        assert_eq!(
            crate::validate::screen::screen_mode(),
            SecretScreenMode::Refuse
        );
    }
}
