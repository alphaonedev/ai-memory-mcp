// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::security_profile::tests_enforcement` (#10749 Phase 3c
//! security test-ref reduction): end-to-end tests that verify `asi-hard`
//! `EffectivePolicy` pins at live cross-crate reader sites without mutating
//! process env.

use ai_memory::config::{AppConfig, PermissionsMode};
use ai_memory::daemon_runtime::governance_fail_open_on_error;
use ai_memory::effective_policy::{EffectivePolicy, EnvSnapshot, with_effective_policy};
use ai_memory::federation::receive_auth::require_policy_current_enabled;
use ai_memory::handlers::federation_signing_check::allow_unenrolled_peers_enabled_for_test;
use ai_memory::security_profile::{
    ENV_SECURITY_PROFILE, SecurityPosture, is_asi_hard, pinned_knobs,
};
use ai_memory::storage::db_synchronous;
use ai_memory::tls::{CertPeerBindingMode, cert_peer_binding_mode};

/// Spawn `exact_path` via the shared env-cleared disk-backed isolated child helper
/// so sibling `Once::call_once` mutations never pollute the process environment
/// (#10122, #10176, #3140).
fn run_isolated_child_or_spawn(exact_path: &str) -> bool {
    crate::isolated_child::run_isolated_child_or_spawn(
        exact_path,
        "sec-profile-child-",
        crate::isolated_child::DEFAULT_CHILD_TIMEOUT,
        "1 passed",
    )
}

#[test]
fn asi_hard_pins_every_unset_knob() {
    if run_isolated_child_or_spawn("security_profile_enforcement::asi_hard_pins_every_unset_knob") {
        return;
    }
    let policy = EffectivePolicy::resolve(
        &AppConfig::default(),
        &EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard")]),
    )
    .unwrap();
    assert_eq!(policy.posture, SecurityPosture::AsiHard);
    assert_eq!(policy.pin_reports.len(), pinned_knobs().len());
    for (env, hard) in pinned_knobs() {
        assert_eq!(
            policy.effective_env(env),
            Some(hard),
            "{env} must be pinned to {hard} in virtual overlay"
        );
        assert!(
            std::env::var(env).is_err(),
            "{env} must NOT mutate the process environment (#10749)"
        );
    }
    // Durability is pinned to FULL (part C tie-in).
    with_effective_policy(policy, || {
        assert_eq!(
            db_synchronous(),
            "FULL",
            "asi-hard must pin PRAGMA synchronous to FULL"
        );
        assert!(is_asi_hard());
    });
}

/// #3168 END-TO-END. Pinning the env is not the claim; the claim is
/// that after boot enforcement the LIVE readers report the hard
/// posture, so a certified (or plain-asi-hard) deployment really
/// does enforce governance, keep fail-OPEN disarmed, and refuse a
/// DETECTED-stale inbound `policy_version`.
#[test]
fn asi_hard_actually_enables_governance_floors_3168() {
    let policy = EffectivePolicy::resolve(
        &AppConfig::default(),
        &EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard")]),
    )
    .unwrap();
    assert_eq!(policy.posture, SecurityPosture::AsiHard);
    with_effective_policy(policy, || {
        assert_eq!(
            AppConfig::default().effective_permissions_mode(),
            PermissionsMode::Enforce,
            "asi-hard must leave the K3/K9 governance gate ENFORCING at its read site"
        );
        assert!(
            !governance_fail_open_on_error(),
            "asi-hard must leave the governance fail-OPEN hatch DISARMED at its read site"
        );
        assert!(
            require_policy_current_enabled(),
            "asi-hard must leave the stale-policy refusal ON at its read site"
        );
    });
}

/// #3201 END-TO-END. After pinning, the live unenrolled-peer hatch
/// is CLOSED and cert-peer-binding resolves Enforce.
#[test]
fn asi_hard_actually_closes_federation_hatches_3201() {
    let policy = EffectivePolicy::resolve(
        &AppConfig::default(),
        &EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard")]),
    )
    .unwrap();
    assert_eq!(policy.posture, SecurityPosture::AsiHard);
    with_effective_policy(policy, || {
        assert!(
            !allow_unenrolled_peers_enabled_for_test(),
            "asi-hard must leave the unenrolled-peer hatch CLOSED at its read site"
        );
        assert_eq!(
            cert_peer_binding_mode(),
            CertPeerBindingMode::Enforce,
            "asi-hard must leave cert↔peer-id binding ENFORCING at its read site"
        );
    });
}
