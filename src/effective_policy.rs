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

#[cfg(test)]
mod tests {
    use super::policy::{ENV_ADMIN_AGENT_IDS, ENV_ALLOW_LOOPBACK_WEBHOOKS};
    use super::*;
    use crate::cli::agents::AGENT_API_KEY_FILE_ALLOW_LAX_PERMS_ENV;
    use crate::config::shape::{DeploymentSection, DeploymentShape};
    use crate::config::{
        AgeProjectionMode, AppConfig, ENV_AGE_PROJECTION_MODE, ENV_APPEND_ONLY, ENV_CID_ENFORCE,
        ENV_COMPACTION_ENABLED, ENV_CONSOLIDATE_TOMBSTONE_SOURCES, ENV_HTTP_ATTESTED_IDENTITY,
        ENV_LINEAGE_DAG, ENV_MIGRATION_REQUIRE_CORE_TABLES, ENV_SECRET_SCREEN_MODE,
        EncryptionSection, HttpIdentityMode, IdentityConfig, PermissionsConfig, PermissionsMode,
        SecurityConfig,
    };
    use crate::daemon_runtime::ENV_GOVERNANCE_FAIL_OPEN;
    use crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE;
    use crate::federation::peer_attestation::{SYNC_TRUST_PEER_ENV, TRUST_BODY_AGENT_ID_ENV};
    use crate::federation::receive_auth::{
        FED_QUARANTINE_UNATTRIBUTED_ENV, REQUIRE_CHECKPOINT_SIG_ENV, REQUIRE_POLICY_CURRENT_ENV,
        REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, REQUIRE_SIGNAL_SIG_ENV, REQUIRE_TRANSITION_SIG_ENV,
        REQUIRE_WRITE_SIG_ENV,
    };
    use crate::federation::signing::{REQUIRE_NONCE_ENV, REQUIRE_SIG_ENV};
    use crate::governance::audit::{
        REQUIRE_CAUSE_BINDING_ENV, REQUIRE_FORENSIC_SINK_ENV, REQUIRE_ROLE_SEPARATION_ENV,
        REQUIRE_ROLLBACK_CHECK_ENV, REQUIRE_WITNESS_ENV,
    };
    use crate::handlers::federation_signing_check::{
        ALLOW_UNENROLLED_PEERS_ENV, REQUIRE_PEER_ENROLLMENT_ENV,
    };
    use crate::identity::attest::{ENV_REQUIRE_AGENT_ATTESTATION, WriteSurface};
    use crate::identity::lineage::REQUIRE_IDENTITY_LINEAGE_ENV;
    use crate::identity::owner_stamp::{ENV_UNSTAMPED_MUTATION, UnstampedMutationMode};
    use crate::identity::{ENV_ANONYMIZE, ENV_REQUIRE_OWNED_ROWS};
    use crate::mtls_agent_binding::MTLS_AGENT_BINDING_ENV;
    use crate::secret_screen::SecretScreenMode;
    use crate::security_profile::{
        ENV_SECURITY_PROFILE, KNOBS, PINNED_KNOB_COUNT, SecurityPosture, loosening_refusal,
    };
    use crate::storage::ENV_STRICT_DECRYPT_READS;
    use crate::storage::connection::ENV_DB_SYNCHRONOUS;
    use crate::storage::schema_guard::ENV_ALLOW_SCHEMA_AHEAD;
    use crate::store_url::STORE_URL_FILE_ALLOW_LAX_PERMS_ENV;
    use crate::tls::{
        CertPeerBindingMode, FED_ALLOW_PLAINTEXT_PEERS_ENV, FED_CERT_PEER_BINDING_ENV,
        FED_REQUIRE_SERVER_VERIFY_ENV,
    };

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
        assert_eq!(
            std_policy.db_synchronous.level,
            crate::storage::SynchronousLevel::Normal
        );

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
        assert_eq!(
            hard_policy.db_synchronous.level,
            crate::storage::SynchronousLevel::Full
        );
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
    fn asi_hard_refuses_every_pinned_knob_below_floor_with_exact_loosening_refusal() {
        let loosening_samples: &[(&str, &str)] = &[
            (ENV_SECRET_SCREEN_MODE, "off"),
            (ENV_ALLOW_SCHEMA_AHEAD, "99"),
            (ENV_REQUIRE_AGENT_ATTESTATION, "0"),
            (REQUIRE_WRITE_SIG_ENV, "0"),
            (REQUIRE_SIGNAL_SIG_ENV, "0"),
            (REQUIRE_TRANSITION_SIG_ENV, "0"),
            (REQUIRE_CHECKPOINT_SIG_ENV, "0"),
            (REQUIRE_SIG_ENV, "0"),
            (REQUIRE_NONCE_ENV, "0"),
            (REQUIRE_PEER_ENROLLMENT_ENV, "0"),
            (REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, "0"),
            (FED_QUARANTINE_UNATTRIBUTED_ENV, "0"),
            (ENV_CID_ENFORCE, "0"),
            (REQUIRE_ROLLBACK_CHECK_ENV, "0"),
            (REQUIRE_WITNESS_ENV, "0"),
            (REQUIRE_CAUSE_BINDING_ENV, "0"),
            (REQUIRE_ROLE_SEPARATION_ENV, "0"),
            (REQUIRE_IDENTITY_LINEAGE_ENV, "0"),
            (FED_REQUIRE_SERVER_VERIFY_ENV, "0"),
            (FED_ALLOW_PLAINTEXT_PEERS_ENV, "1"),
            (ENV_DB_SYNCHRONOUS, "NORMAL"),
            (ENV_MIGRATION_REQUIRE_CORE_TABLES, "0"),
            (AppConfig::ENV_PERMISSIONS_MODE, "advisory"),
            (ENV_GOVERNANCE_FAIL_OPEN, "1"),
            (REQUIRE_POLICY_CURRENT_ENV, "0"),
            (ALLOW_UNENROLLED_PEERS_ENV, "1"),
            (FED_CERT_PEER_BINDING_ENV, "warn"),
            (ENV_UNSTAMPED_MUTATION, "warn"),
            (STORE_URL_FILE_ALLOW_LAX_PERMS_ENV, "1"),
            (AGENT_API_KEY_FILE_ALLOW_LAX_PERMS_ENV, "1"),
            (REQUIRE_FORENSIC_SINK_ENV, "0"),
            (MTLS_AGENT_BINDING_ENV, "warn"),
        ];
        assert_eq!(
            loosening_samples.len(),
            PINNED_KNOB_COUNT,
            "test must cover every single entry in security_profile::KNOBS"
        );
        for &(env_key, bad_val) in loosening_samples {
            let knob = KNOBS
                .iter()
                .find(|k| k.env == env_key)
                .unwrap_or_else(|| panic!("knob {env_key} missing from KNOBS"));
            let expected = loosening_refusal(knob, bad_val).to_string();
            let snap =
                EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard"), (env_key, bad_val)]);
            let actual = EffectivePolicy::resolve(&AppConfig::default(), &snap)
                .expect_err(&format!("{env_key}={bad_val:?} must refuse under asi-hard"))
                .to_string();
            assert_eq!(actual, expected, "refusal text drifted for {env_key}");
        }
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
    fn with_effective_policy_overrides_all_migrated_hot_path_readers_and_restores_on_exit() {
        let mut custom_cfg = AppConfig::default();
        custom_cfg.encryption = Some(EncryptionSection {
            at_rest: Some(true),
        });
        custom_cfg.security = Some(SecurityConfig {
            secret_screen_mode: Some(SecretScreenMode::Redact),
            ..SecurityConfig::default()
        });
        custom_cfg.permissions = Some(PermissionsConfig {
            mode: Some(PermissionsMode::Advisory),
            rules: Vec::new(),
        });
        custom_cfg.identity = Some(IdentityConfig {
            anonymize_default: true,
        });

        let custom_env = EnvSnapshot::from_pairs([
            (ENV_CID_ENFORCE, "1"),
            (ENV_HTTP_ATTESTED_IDENTITY, "enforce"),
            (ENV_REQUIRE_OWNED_ROWS, "1"),
            (ENV_STRICT_DECRYPT_READS, "1"),
            (ENV_UNSTAMPED_MUTATION, "refuse"),
            (ENV_REQUIRE_AGENT_ATTESTATION, "1"),
            (REQUIRE_WRITE_SIG_ENV, "0"),
            (REQUIRE_SIGNAL_SIG_ENV, "0"),
            (REQUIRE_TRANSITION_SIG_ENV, "0"),
            (REQUIRE_CHECKPOINT_SIG_ENV, "0"),
            (REQUIRE_SIG_ENV, "0"),
            (REQUIRE_NONCE_ENV, "0"),
            (REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, "0"),
            (FED_QUARANTINE_UNATTRIBUTED_ENV, "1"),
            (REQUIRE_POLICY_CURRENT_ENV, "0"),
            (REQUIRE_PEER_ENROLLMENT_ENV, "0"),
            (ALLOW_UNENROLLED_PEERS_ENV, "1"),
            (TRUST_BODY_AGENT_ID_ENV, "1"),
            (SYNC_TRUST_PEER_ENV, "1"),
            (FED_CERT_PEER_BINDING_ENV, "enforce"),
            (FED_REQUIRE_SERVER_VERIFY_ENV, "0"),
            (ENV_GOVERNANCE_FAIL_OPEN, "1"),
            (ENV_ALLOW_SCHEMA_AHEAD, "99"),
            (ENV_DB_SYNCHRONOUS, "EXTRA"),
            (ENV_MIGRATION_REQUIRE_CORE_TABLES, "1"),
            (REQUIRE_WITNESS_ENV, "1"),
            (REQUIRE_CAUSE_BINDING_ENV, "1"),
            (REQUIRE_ROLE_SEPARATION_ENV, "1"),
            (REQUIRE_ROLLBACK_CHECK_ENV, "1"),
            (REQUIRE_IDENTITY_LINEAGE_ENV, "1"),
            (REQUIRE_FORENSIC_SINK_ENV, "1"),
            (ENV_APPEND_ONLY, "1"),
            (ENV_AGE_PROJECTION_MODE, "deferred"),
            (ENV_LINEAGE_DAG, "1"),
            (ENV_CONSOLIDATE_TOMBSTONE_SOURCES, "1"),
            (ENV_COMPACTION_ENABLED, "1"),
            (ENV_ALLOW_LOOPBACK_WEBHOOKS, "1"),
            (ENV_ADMIN_AGENT_IDS, "alice,bob"),
        ]);
        let policy = EffectivePolicy::resolve(&custom_cfg, &custom_env).unwrap();

        with_effective_policy(Arc::clone(&policy), || {
            assert_eq!(
                crate::secret_screen::screen_mode(),
                SecretScreenMode::Redact
            );
            assert!(crate::encryption::encryption_enabled(None));
            assert_eq!(
                crate::identity::owner_stamp::mode(),
                UnstampedMutationMode::Refuse
            );
            assert!(crate::identity::attest::require_agent_attestation_for(
                WriteSurface::Mcp
            ));
            assert!(crate::identity::attest::global_strict_attestation_enabled());
            assert!(crate::config::cid_enforce_enabled());
            assert_eq!(
                crate::config::http_attested_identity_mode(),
                HttpIdentityMode::Enforce
            );
            assert_eq!(
                crate::config::active_permissions_mode(),
                PermissionsMode::Advisory
            );
            assert!(crate::identity::anonymize_default_enabled());
            assert!(crate::identity::require_owned_rows_enabled());
            assert!(crate::storage::strict_decrypt_reads_enabled());
            assert!(
                crate::storage::schema_guard::evaluate(99, 50, "sqlite", "mem").is_ok(),
                "schema_guard::evaluate must honour EffectivePolicy allow_schema_ahead"
            );
            assert!(
                crate::storage::schema_guard::live_write_verdict(99, 50, "sqlite").is_ok(),
                "schema_guard::live_write_verdict must honour EffectivePolicy allow_schema_ahead"
            );
            assert!(!crate::federation::signing::require_sig());
            assert!(!crate::federation::signing::require_nonce());
            assert!(!crate::federation::receive_auth::require_write_sig_enabled());
            assert!(!crate::federation::receive_auth::require_signal_sig_enabled());
            assert!(!crate::federation::receive_auth::require_transition_sig_enabled());
            assert!(!crate::federation::receive_auth::require_checkpoint_sig_enabled());
            assert!(!crate::federation::receive_auth::require_push_namespace_scope_enabled());
            assert!(crate::federation::receive_auth::quarantine_unattributed_enabled());
            assert!(!crate::federation::receive_auth::require_policy_current_enabled());
            assert!(!crate::handlers::federation_signing_check::require_peer_enrollment_enabled());
            assert!(crate::handlers::federation_signing_check::allow_unenrolled_peers_enabled());
            assert!(crate::federation::peer_attestation::trust_body_agent_id_bypass());
            assert!(crate::federation::peer_attestation::sync_trust_peer_bypass());
            assert_eq!(
                crate::tls::cert_peer_binding_mode(),
                CertPeerBindingMode::Enforce
            );
            assert!(!crate::tls::server_verify_required());
            assert!(!crate::tls::plaintext_peers_allowed());
            assert!(crate::daemon_runtime::governance_fail_open_on_error());
            assert_eq!(crate::storage::db_synchronous(), "EXTRA");
            assert!(crate::config::migration_require_core_tables());
            assert!(crate::governance::audit::require_witness_enabled());
            assert!(crate::governance::audit::require_cause_binding_enabled());
            assert!(crate::governance::audit::require_role_separation_enabled());
            assert!(crate::governance::audit::require_rollback_check_enabled());
            assert!(crate::identity::lineage::require_identity_lineage_enabled());
            assert!(crate::governance::audit::require_forensic_sink_enabled());
            assert!(crate::config::append_only_enabled());
            assert_eq!(
                crate::config::age_projection_mode(),
                AgeProjectionMode::Deferred
            );
            assert!(crate::config::lineage_dag_enabled());
            assert!(crate::config::consolidate_tombstone_sources_enabled());
            assert!(crate::config::compaction_enabled());
            assert!(crate::config::allow_loopback_webhooks());
            assert_eq!(
                crate::identity::admin_agent_ids(),
                vec!["alice".to_string(), "bob".to_string()]
            );
            assert_eq!(
                crate::daemon_runtime::resolve_admin_agent_ids(None),
                vec!["alice".to_string(), "bob".to_string()]
            );
        });

        // Nested override + panic unwind restores cleanly (including `validate::screen::screen_mode`).
        let inner = EffectivePolicy::resolve(
            &AppConfig::default(),
            &EnvSnapshot::from_pairs([(ENV_SECRET_SCREEN_MODE, "redact")]),
        )
        .unwrap();
        let before_screen = crate::validate::screen::screen_mode();
        let panic_res = std::panic::catch_unwind(|| {
            with_effective_policy(policy, || {
                assert!(crate::config::cid_enforce_enabled());
                assert_eq!(
                    crate::validate::screen::screen_mode(),
                    SecretScreenMode::Refuse
                );
                let _ = std::panic::catch_unwind(|| {
                    with_effective_policy(inner, || {
                        assert!(!crate::config::cid_enforce_enabled());
                        assert_eq!(
                            crate::validate::screen::screen_mode(),
                            SecretScreenMode::Redact
                        );
                        panic!("intentional unwind test");
                    });
                });
                // Outer override restored after inner panic!
                assert!(crate::config::cid_enforce_enabled());
                assert_eq!(
                    crate::validate::screen::screen_mode(),
                    SecretScreenMode::Refuse
                );
                panic!("outer unwind test");
            });
        });
        assert!(panic_res.is_err());
        // Thread-local slots are completely clean after outer panic!
        assert!(THREAD_POLICY_OVERRIDE.with(|slot| slot.borrow().is_none()));
        assert_eq!(crate::validate::screen::screen_mode(), before_screen);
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
    fn retained_env_distinguishes_unset_retained_keys_from_unretained_keys() {
        let policy =
            EffectivePolicy::resolve(&AppConfig::default(), &EnvSnapshot::default()).unwrap();
        assert_eq!(
            policy.lookup_retained_env(REQUIRE_SIG_ENV),
            RetainedEnv::Unset
        );
        assert_eq!(
            policy.lookup_retained_env(REQUIRE_WITNESS_ENV),
            RetainedEnv::Unset
        );
        assert_eq!(
            policy.lookup_retained_env("AI_MEMORY_UNRETAINED_TEST_KEY_10749"),
            RetainedEnv::NotRetained
        );

        let present_policy = EffectivePolicy::resolve(
            &AppConfig::default(),
            &EnvSnapshot::from_pairs([(REQUIRE_SIG_ENV, "0"), (REQUIRE_WITNESS_ENV, "1")]),
        )
        .unwrap();
        assert_eq!(
            present_policy.lookup_retained_env(REQUIRE_SIG_ENV),
            RetainedEnv::Present("0")
        );
        assert_eq!(
            present_policy.lookup_retained_env(REQUIRE_WITNESS_ENV),
            RetainedEnv::Present("1")
        );

        // Under scoped standard policy, retained-and-unset keys honour the policy's
        // unset state (default-ON true for env_flag_default_on, false for env_flag_enabled),
        // while unretained keys fall through cleanly.
        with_effective_policy(Arc::clone(&policy), || {
            assert!(crate::federation::receive_auth::env_flag_default_on(
                REQUIRE_SIG_ENV
            ));
            assert!(!crate::governance::audit::env_flag_enabled(
                REQUIRE_WITNESS_ENV
            ));
            // Unretained key unset in process env uses each helper's normal default.
            assert!(crate::federation::receive_auth::env_flag_default_on(
                "AI_MEMORY_UNRETAINED_TEST_KEY_10749"
            ));
            assert!(!crate::governance::audit::env_flag_enabled(
                "AI_MEMORY_UNRETAINED_TEST_KEY_10749"
            ));
        });
        with_effective_policy(present_policy, || {
            assert!(!crate::federation::receive_auth::env_flag_default_on(
                REQUIRE_SIG_ENV
            ));
            assert!(crate::governance::audit::env_flag_enabled(
                REQUIRE_WITNESS_ENV
            ));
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
