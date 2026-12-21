// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::effective_policy::env_knobs` (#10749 Phase 3c security
//! test-ref reduction): parity checks pinning L1 policy env-name constants and
//! pure value parsers against the L4/L5 originals.

use ai_memory::effective_policy::test_support::{
    FED_REQUIRE_SIGNAL_SIG_DEFAULT, FED_REQUIRE_WRITE_SIG_DEFAULT, allow_unenrolled_peers_env,
    allow_unenrolled_peers_value_enabled, env_governance_fail_open,
    fed_quarantine_unattributed_env, flag_value_default_on, governance_fail_open_value_enabled,
    peer_attestation_env, peer_enrollment_value_enabled, require_checkpoint_sig_env,
    require_nonce_env, require_peer_enrollment_env, require_policy_current_env,
    require_push_namespace_scope_env, require_sig_env, require_signal_sig_env,
    require_transition_sig_env, require_write_sig_env, resolve_admin_agent_ids_from_raw,
    resolve_fed_sig_flag_value, sync_trust_peer_env, trust_body_agent_id_env, trust_domain_env,
};

#[test]
fn env_names_and_defaults_match_federation_and_handler_originals() {
    assert_eq!(
        trust_domain_env(),
        ai_memory::federation::identity::trust_bundle::TRUST_DOMAIN_ENV
    );
    assert_eq!(
        peer_attestation_env(),
        ai_memory::federation::peer_attestation::PEER_ATTESTATION_ENV
    );
    assert_eq!(
        sync_trust_peer_env(),
        ai_memory::federation::peer_attestation::SYNC_TRUST_PEER_ENV
    );
    assert_eq!(
        trust_body_agent_id_env(),
        ai_memory::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV
    );
    assert_eq!(
        require_sig_env(),
        ai_memory::federation::signing::REQUIRE_SIG_ENV
    );
    assert_eq!(
        require_nonce_env(),
        ai_memory::federation::signing::REQUIRE_NONCE_ENV
    );
    assert_eq!(
        require_write_sig_env(),
        ai_memory::federation::receive_auth::REQUIRE_WRITE_SIG_ENV
    );
    assert_eq!(
        require_signal_sig_env(),
        ai_memory::federation::receive_auth::REQUIRE_SIGNAL_SIG_ENV
    );
    assert_eq!(
        require_transition_sig_env(),
        ai_memory::federation::receive_auth::REQUIRE_TRANSITION_SIG_ENV
    );
    assert_eq!(
        require_checkpoint_sig_env(),
        ai_memory::federation::receive_auth::REQUIRE_CHECKPOINT_SIG_ENV
    );
    assert_eq!(
        require_policy_current_env(),
        ai_memory::federation::receive_auth::REQUIRE_POLICY_CURRENT_ENV
    );
    assert_eq!(
        require_push_namespace_scope_env(),
        ai_memory::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV
    );
    assert_eq!(
        fed_quarantine_unattributed_env(),
        ai_memory::federation::receive_auth::FED_QUARANTINE_UNATTRIBUTED_ENV
    );
    assert_eq!(
        FED_REQUIRE_WRITE_SIG_DEFAULT,
        ai_memory::federation::receive_auth::FED_REQUIRE_WRITE_SIG_DEFAULT
    );
    assert_eq!(
        FED_REQUIRE_SIGNAL_SIG_DEFAULT,
        ai_memory::federation::receive_auth::FED_REQUIRE_SIGNAL_SIG_DEFAULT
    );
    assert_eq!(
        require_peer_enrollment_env(),
        ai_memory::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV_FOR_TEST
    );
    assert_eq!(
        allow_unenrolled_peers_env(),
        ai_memory::handlers::federation_signing_check::ALLOW_UNENROLLED_PEERS_ENV_FOR_TEST
    );
    assert_eq!(
        env_governance_fail_open(),
        ai_memory::daemon_runtime::ENV_GOVERNANCE_FAIL_OPEN_FOR_TEST
    );
}

#[test]
fn value_parsers_match_originals_across_exhaustive_token_table() {
    const TOKENS: &[&str] = &[
        "", " ", "0", " 0 ", "1", " 1 ", "true", "TRUE", " true ", "false", "FALSE", "yes", "YES",
        "no", "NO", "on", "ON", "off", "OFF", "maybe", "2",
    ];
    for &tok in TOKENS {
        assert_eq!(
            flag_value_default_on(tok),
            ai_memory::federation::receive_auth::flag_value_default_on(tok),
            "flag_value_default_on mismatch on {tok:?}"
        );
        assert_eq!(
            peer_enrollment_value_enabled(tok),
            ai_memory::handlers::federation_signing_check::peer_enrollment_value_enabled_for_test(
                tok
            ),
            "peer_enrollment_value_enabled mismatch on {tok:?}"
        );
        assert_eq!(
            allow_unenrolled_peers_value_enabled(tok),
            ai_memory::handlers::federation_signing_check::allow_unenrolled_peers_value_enabled_for_test(
                tok
            ),
            "allow_unenrolled_peers_value_enabled mismatch on {tok:?}"
        );
        assert_eq!(
            governance_fail_open_value_enabled(tok),
            ai_memory::daemon_runtime::governance_fail_open_value_enabled_for_test(tok),
            "governance_fail_open_value_enabled mismatch on {tok:?}"
        );
        for default_on in [false, true] {
            assert_eq!(
                resolve_fed_sig_flag_value(Some(tok), default_on),
                ai_memory::daemon_runtime::resolve_federation_sig_flag(Some(tok), default_on),
                "resolve_fed_sig_flag_value mismatch on ({tok:?}, {default_on})"
            );
        }
    }
    for default_on in [false, true] {
        assert_eq!(
            resolve_fed_sig_flag_value(None, default_on),
            ai_memory::daemon_runtime::resolve_federation_sig_flag(None, default_on),
        );
    }
    for raw in [None, Some(""), Some("  "), Some("ai:a, ai:b, *, invalid!")] {
        assert_eq!(
            resolve_admin_agent_ids_from_raw(raw, None),
            ai_memory::daemon_runtime::resolve_admin_agent_ids_from_raw_for_test(raw, None),
            "resolve_admin_agent_ids_from_raw mismatch on {raw:?}"
        );
    }
}
