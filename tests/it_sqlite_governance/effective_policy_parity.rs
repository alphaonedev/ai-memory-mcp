// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::effective_policy` (#10749 Phase 3c security test-ref
//! reduction): cross-crate parity tests verifying `EffectivePolicy` refusals,
//! `with_effective_policy` overrides across all migrated hot-path readers, and
//! retained-env semantics.

use std::sync::Arc;

use ai_memory::config::{
    AgeProjectionMode, AppConfig, ENV_AGE_PROJECTION_MODE, ENV_APPEND_ONLY, ENV_CID_ENFORCE,
    ENV_COMPACTION_ENABLED, ENV_CONSOLIDATE_TOMBSTONE_SOURCES, ENV_HTTP_ATTESTED_IDENTITY,
    ENV_LINEAGE_DAG, ENV_MIGRATION_REQUIRE_CORE_TABLES, ENV_SECRET_SCREEN_MODE, EncryptionSection,
    HttpIdentityMode, IdentityConfig, PermissionsConfig, PermissionsMode, SecurityConfig,
};
use ai_memory::effective_policy::test_support::{
    RetainedEnvView, agent_api_key_file_allow_lax_perms_env, allow_unenrolled_peers_env,
    audit_env_flag_enabled, env_admin_agent_ids, env_allow_loopback_webhooks,
    env_governance_fail_open, fed_quarantine_unattributed_env, lookup_retained_env,
    require_checkpoint_sig_env, require_nonce_env, require_peer_enrollment_env,
    require_policy_current_env, require_push_namespace_scope_env, require_sig_env,
    require_signal_sig_env, require_transition_sig_env, require_write_sig_env, sync_trust_peer_env,
    thread_policy_override_is_none, trust_body_agent_id_env,
};
use ai_memory::effective_policy::{EffectivePolicy, EnvSnapshot, with_effective_policy};
use ai_memory::governance::audit::{
    REQUIRE_CAUSE_BINDING_ENV, REQUIRE_FORENSIC_SINK_ENV, REQUIRE_ROLE_SEPARATION_ENV,
    REQUIRE_ROLLBACK_CHECK_ENV, REQUIRE_WITNESS_ENV,
};
use ai_memory::handlers::federation_signing_check::{
    allow_unenrolled_peers_enabled_for_test, require_peer_enrollment_enabled_for_test,
};
use ai_memory::identity::ENV_REQUIRE_OWNED_ROWS;
use ai_memory::identity::attest::{ENV_REQUIRE_AGENT_ATTESTATION, WriteSurface};
use ai_memory::identity::lineage::REQUIRE_IDENTITY_LINEAGE_ENV;
use ai_memory::identity::owner_stamp::{ENV_UNSTAMPED_MUTATION, UnstampedMutationMode};
use ai_memory::mtls_agent_binding::MTLS_AGENT_BINDING_ENV;
use ai_memory::secret_screen::SecretScreenMode;
use ai_memory::security_profile::{
    ENV_SECURITY_PROFILE, PINNED_KNOB_COUNT, expected_loosening_refusal_for_test,
};
use ai_memory::storage::ENV_DB_SYNCHRONOUS;
use ai_memory::storage::ENV_STRICT_DECRYPT_READS;
use ai_memory::storage::schema_guard::ENV_ALLOW_SCHEMA_AHEAD;
use ai_memory::store_url::STORE_URL_FILE_ALLOW_LAX_PERMS_ENV;
use ai_memory::tls::{
    CertPeerBindingMode, FED_ALLOW_PLAINTEXT_PEERS_ENV, FED_CERT_PEER_BINDING_ENV,
    FED_REQUIRE_SERVER_VERIFY_ENV,
};

#[test]
fn asi_hard_refuses_every_pinned_knob_below_floor_with_exact_loosening_refusal() {
    let loosening_samples: &[(&str, &str)] = &[
        (ENV_SECRET_SCREEN_MODE, "off"),
        (ENV_ALLOW_SCHEMA_AHEAD, "99"),
        (ENV_REQUIRE_AGENT_ATTESTATION, "0"),
        (require_write_sig_env(), "0"),
        (require_signal_sig_env(), "0"),
        (require_transition_sig_env(), "0"),
        (require_checkpoint_sig_env(), "0"),
        (require_sig_env(), "0"),
        (require_nonce_env(), "0"),
        (require_peer_enrollment_env(), "0"),
        (require_push_namespace_scope_env(), "0"),
        (fed_quarantine_unattributed_env(), "0"),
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
        (env_governance_fail_open(), "1"),
        (require_policy_current_env(), "0"),
        (allow_unenrolled_peers_env(), "1"),
        (FED_CERT_PEER_BINDING_ENV, "warn"),
        (ENV_UNSTAMPED_MUTATION, "warn"),
        (STORE_URL_FILE_ALLOW_LAX_PERMS_ENV, "1"),
        (agent_api_key_file_allow_lax_perms_env(), "1"),
        (REQUIRE_FORENSIC_SINK_ENV, "0"),
        (MTLS_AGENT_BINDING_ENV, "warn"),
        ("AI_MEMORY_FED_TRUST_BODY_AGENT_ID", "1"),
        ("AI_MEMORY_FED_SYNC_TRUST_PEER", "1"),
        (ai_memory::config::ENV_PASSPHRASE_FILE_ALLOW_LAX_PERMS, "1"),
        (
            ai_memory::governance::capability::CAPABILITY_FILE_ALLOW_LAX_PERMS_ENV,
            "1",
        ),
        (ai_memory::config::ENV_ALLOW_LINEAGE_REGRESSION, "1"),
        (ai_memory::config::ENV_SSRF_GUARD_ALLOW_DNS_FAIL, "1"),
        ("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS", "1"),
        (ai_memory::config::ENV_REQUIRE_API_KEY, "0"),
        (ai_memory::egress::ENV_INFERENCE_EGRESS, "allow"),
    ];
    assert_eq!(
        loosening_samples.len(),
        PINNED_KNOB_COUNT,
        "test must cover every single entry in security_profile::KNOBS"
    );
    for &(env_key, bad_val) in loosening_samples {
        let expected = expected_loosening_refusal_for_test(env_key, bad_val);
        let snap =
            EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard"), (env_key, bad_val)]);
        let actual = EffectivePolicy::resolve(&AppConfig::default(), &snap)
            .expect_err(&format!("{env_key}={bad_val:?} must refuse under asi-hard"))
            .to_string();
        assert_eq!(actual, expected, "refusal text drifted for {env_key}");
    }
}

#[test]
fn with_effective_policy_overrides_all_migrated_hot_path_readers_and_restores_on_exit() {
    let custom_cfg = AppConfig {
        encryption: Some(EncryptionSection {
            at_rest: Some(true),
        }),
        security: Some(SecurityConfig {
            secret_screen_mode: Some(SecretScreenMode::Redact),
            ..SecurityConfig::default()
        }),
        permissions: Some(PermissionsConfig {
            mode: Some(PermissionsMode::Advisory),
            rules: Vec::new(),
        }),
        identity: Some(IdentityConfig {
            anonymize_default: true,
        }),
        ..AppConfig::default()
    };

    let custom_env = EnvSnapshot::from_pairs([
        (ENV_CID_ENFORCE, "1"),
        (ENV_HTTP_ATTESTED_IDENTITY, "enforce"),
        (ENV_REQUIRE_OWNED_ROWS, "1"),
        (ENV_STRICT_DECRYPT_READS, "1"),
        (ENV_UNSTAMPED_MUTATION, "refuse"),
        (ENV_REQUIRE_AGENT_ATTESTATION, "1"),
        (require_write_sig_env(), "0"),
        (require_signal_sig_env(), "0"),
        (require_transition_sig_env(), "0"),
        (require_checkpoint_sig_env(), "0"),
        (require_sig_env(), "0"),
        (require_nonce_env(), "0"),
        (require_push_namespace_scope_env(), "0"),
        (fed_quarantine_unattributed_env(), "1"),
        (require_policy_current_env(), "0"),
        (require_peer_enrollment_env(), "0"),
        (allow_unenrolled_peers_env(), "1"),
        (trust_body_agent_id_env(), "1"),
        (sync_trust_peer_env(), "1"),
        (FED_CERT_PEER_BINDING_ENV, "enforce"),
        (FED_REQUIRE_SERVER_VERIFY_ENV, "0"),
        (env_governance_fail_open(), "1"),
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
        (env_allow_loopback_webhooks(), "1"),
        (env_admin_agent_ids(), "alice,bob"),
    ]);
    let policy = EffectivePolicy::resolve(&custom_cfg, &custom_env).unwrap();

    with_effective_policy(Arc::clone(&policy), || {
        assert_eq!(
            ai_memory::secret_screen::screen_mode(),
            SecretScreenMode::Redact
        );
        assert!(ai_memory::encryption::encryption_enabled(None));
        assert_eq!(
            ai_memory::identity::owner_stamp::mode(),
            UnstampedMutationMode::Refuse
        );
        assert!(ai_memory::identity::attest::require_agent_attestation_for(
            WriteSurface::Mcp
        ));
        assert!(ai_memory::identity::attest::global_strict_attestation_enabled());
        assert!(ai_memory::config::cid_enforce_enabled());
        assert_eq!(
            ai_memory::config::http_attested_identity_mode(),
            HttpIdentityMode::Enforce
        );
        assert_eq!(
            ai_memory::config::active_permissions_mode(),
            PermissionsMode::Advisory
        );
        assert!(ai_memory::identity::anonymize_default_enabled());
        assert!(ai_memory::identity::require_owned_rows_enabled());
        assert!(ai_memory::storage::strict_decrypt_reads_enabled());
        assert!(
            ai_memory::storage::schema_guard::evaluate(99, 50, "sqlite", "mem").is_ok(),
            "schema_guard::evaluate must honour EffectivePolicy allow_schema_ahead"
        );
        assert!(
            ai_memory::storage::schema_guard::live_write_verdict(99, 50, "sqlite").is_ok(),
            "schema_guard::live_write_verdict must honour EffectivePolicy allow_schema_ahead"
        );
        assert!(!ai_memory::federation::signing::require_sig());
        assert!(!ai_memory::federation::signing::require_nonce());
        assert!(!ai_memory::federation::receive_auth::require_write_sig_enabled());
        assert!(!ai_memory::federation::receive_auth::require_signal_sig_enabled());
        assert!(!ai_memory::federation::receive_auth::require_transition_sig_enabled());
        assert!(!ai_memory::federation::receive_auth::require_checkpoint_sig_enabled());
        assert!(!ai_memory::federation::receive_auth::require_push_namespace_scope_enabled());
        assert!(ai_memory::federation::receive_auth::quarantine_unattributed_enabled());
        assert!(!ai_memory::federation::receive_auth::require_policy_current_enabled());
        assert!(!require_peer_enrollment_enabled_for_test());
        assert!(allow_unenrolled_peers_enabled_for_test());
        assert!(ai_memory::federation::peer_attestation::trust_body_agent_id_bypass());
        assert!(ai_memory::federation::peer_attestation::sync_trust_peer_bypass());
        assert_eq!(
            ai_memory::tls::cert_peer_binding_mode(),
            CertPeerBindingMode::Enforce
        );
        assert!(!ai_memory::tls::server_verify_required());
        assert!(!ai_memory::tls::plaintext_peers_allowed());
        assert!(ai_memory::daemon_runtime::governance_fail_open_on_error());
        assert_eq!(ai_memory::storage::db_synchronous(), "EXTRA");
        assert!(ai_memory::config::migration_require_core_tables());
        assert!(ai_memory::governance::audit::require_witness_enabled());
        assert!(ai_memory::governance::audit::require_cause_binding_enabled());
        assert!(ai_memory::governance::audit::require_role_separation_enabled());
        assert!(ai_memory::governance::audit::require_rollback_check_enabled());
        assert!(ai_memory::identity::lineage::require_identity_lineage_enabled());
        assert!(ai_memory::governance::audit::require_forensic_sink_enabled());
        assert!(ai_memory::config::append_only_enabled());
        assert_eq!(
            ai_memory::config::age_projection_mode(),
            AgeProjectionMode::Deferred
        );
        assert!(ai_memory::config::lineage_dag_enabled());
        assert!(ai_memory::config::consolidate_tombstone_sources_enabled());
        assert!(ai_memory::config::compaction_enabled());
        assert!(ai_memory::config::allow_loopback_webhooks());
        assert_eq!(
            ai_memory::identity::admin_agent_ids(),
            vec!["alice".to_string(), "bob".to_string()]
        );
        assert_eq!(
            ai_memory::daemon_runtime::resolve_admin_agent_ids(None),
            vec!["alice".to_string(), "bob".to_string()]
        );
    });

    // Nested override + panic unwind restores cleanly (including `validate::screen::screen_mode`).
    let inner = EffectivePolicy::resolve(
        &AppConfig::default(),
        &EnvSnapshot::from_pairs([(ENV_SECRET_SCREEN_MODE, "redact")]),
    )
    .unwrap();
    let before_screen = ai_memory::validate::screen_mode_for_test();
    let panic_res = std::panic::catch_unwind(|| {
        with_effective_policy(policy, || {
            assert!(ai_memory::config::cid_enforce_enabled());
            assert_eq!(
                ai_memory::validate::screen_mode_for_test(),
                SecretScreenMode::Refuse
            );
            let _ = std::panic::catch_unwind(|| {
                with_effective_policy(inner, || {
                    assert!(!ai_memory::config::cid_enforce_enabled());
                    assert_eq!(
                        ai_memory::validate::screen_mode_for_test(),
                        SecretScreenMode::Redact
                    );
                    panic!("intentional unwind test");
                });
            });
            // Outer override restored after inner panic!
            assert!(ai_memory::config::cid_enforce_enabled());
            assert_eq!(
                ai_memory::validate::screen_mode_for_test(),
                SecretScreenMode::Refuse
            );
            panic!("outer unwind test");
        });
    });
    assert!(panic_res.is_err());
    // Thread-local slots are completely clean after outer panic!
    assert!(thread_policy_override_is_none());
    assert_eq!(ai_memory::validate::screen_mode_for_test(), before_screen);
}

#[test]
fn retained_env_distinguishes_unset_retained_keys_from_unretained_keys() {
    let policy = EffectivePolicy::resolve(&AppConfig::default(), &EnvSnapshot::default()).unwrap();
    assert_eq!(
        lookup_retained_env(&policy, require_sig_env()),
        RetainedEnvView::Unset
    );
    assert_eq!(
        lookup_retained_env(&policy, REQUIRE_WITNESS_ENV),
        RetainedEnvView::Unset
    );
    assert_eq!(
        lookup_retained_env(&policy, "AI_MEMORY_UNRETAINED_TEST_KEY_10749"),
        RetainedEnvView::NotRetained
    );

    let present_policy = EffectivePolicy::resolve(
        &AppConfig::default(),
        &EnvSnapshot::from_pairs([(require_sig_env(), "0"), (REQUIRE_WITNESS_ENV, "1")]),
    )
    .unwrap();
    assert_eq!(
        lookup_retained_env(&present_policy, require_sig_env()),
        RetainedEnvView::Present("0")
    );
    assert_eq!(
        lookup_retained_env(&present_policy, REQUIRE_WITNESS_ENV),
        RetainedEnvView::Present("1")
    );

    // Under scoped standard policy, retained-and-unset keys honour the policy's
    // unset state (default-ON true for env_flag_default_on, false for env_flag_enabled),
    // while unretained keys fall through cleanly.
    with_effective_policy(Arc::clone(&policy), || {
        assert!(ai_memory::federation::receive_auth::env_flag_default_on(
            require_sig_env()
        ));
        assert!(!audit_env_flag_enabled(REQUIRE_WITNESS_ENV));
        // Unretained key unset in process env uses each helper's normal default.
        assert!(ai_memory::federation::receive_auth::env_flag_default_on(
            "AI_MEMORY_UNRETAINED_TEST_KEY_10749"
        ));
        assert!(!audit_env_flag_enabled(
            "AI_MEMORY_UNRETAINED_TEST_KEY_10749"
        ));
    });
    with_effective_policy(present_policy, || {
        assert!(!ai_memory::federation::receive_auth::env_flag_default_on(
            require_sig_env()
        ));
        assert!(audit_env_flag_enabled(REQUIRE_WITNESS_ENV));
    });
}
