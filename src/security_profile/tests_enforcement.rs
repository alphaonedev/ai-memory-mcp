// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Environment-isolated enforcement tests for `asi-hard` posture pinning and
//! refusal behavior.

use super::tests::{EnvSession, assert_env_not_mutated, assert_env_unset_noop};
use super::*;

#[test]
fn standard_posture_is_a_noop() {
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_enforcement::standard_posture_is_a_noop",
    ) {
        return;
    }
    let _session = EnvSession::acquire_clean();
    let (posture, reports) = enforce_at_boot().unwrap();
    assert_eq!(posture, SecurityPosture::Standard);
    assert!(reports.is_empty(), "standard posture must pin nothing");
    // No knob was set.
    for (env, _) in pinned_knobs() {
        assert_env_unset_noop(env);
    }
}

#[test]
fn asi_hard_actually_enables_the_migration_core_relation_gate() {
    // #3113 END-TO-END. `asi_hard_pins_documented_set` proves the knob is
    // in the KNOBS table; this proves the pin has its INTENDED EFFECT —
    // that after boot enforcement the migration ladder's own reader
    // returns true, so a certified deployment really does refuse to stamp
    // a schema version whose core relations were lost. The reader is a
    // DIRECT env read (the ladder runs before the boot-seeded config
    // globals exist), so "pinned in a table" and "in force at the read
    // site" are genuinely separate claims and the second is the one the
    // cert language rests on.
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_enforcement::asi_hard_actually_enables_the_migration_core_relation_gate",
    ) {
        return;
    }
    let mut session = EnvSession::acquire_clean();

    // Baseline: with no posture the gate reports only, never refuses.
    assert!(
        !crate::config::migration_require_core_tables(),
        "the default posture must be report-only"
    );

    session.set_profile_asi_hard();
    let policy = crate::effective_policy::EffectivePolicy::resolve(
        &crate::config::AppConfig::default(),
        &crate::effective_policy::EnvSnapshot::from_process(),
    )
    .unwrap();
    assert_eq!(policy.posture, SecurityPosture::AsiHard);
    // Zero process env mutation: the pin lives in EffectivePolicy's virtual overlay.
    assert!(std::env::var(crate::config::ENV_MIGRATION_REQUIRE_CORE_TABLES).is_err());
    crate::effective_policy::with_effective_policy(policy, || {
        assert!(
            crate::config::migration_require_core_tables(),
            "asi-hard must leave the migration core-relation gate ENFORCING at its \
             read site, not merely listed in KNOBS (#3113)"
        );
    });
}

#[test]
fn asi_hard_pins_every_unset_knob() {
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_enforcement::asi_hard_pins_every_unset_knob",
    ) {
        return;
    }
    let mut session = EnvSession::acquire_clean();
    session.set_profile_asi_hard();
    let policy = crate::effective_policy::EffectivePolicy::resolve(
        &crate::config::AppConfig::default(),
        &crate::effective_policy::EnvSnapshot::from_process(),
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
        assert_env_not_mutated(env);
    }
    // Durability is pinned to FULL (part C tie-in).
    crate::effective_policy::with_effective_policy(policy, || {
        assert_eq!(
            crate::storage::db_synchronous(),
            "FULL",
            "asi-hard must pin PRAGMA synchronous to FULL"
        );
        assert!(is_asi_hard());
    });
}

#[test]
fn asi_hard_accepts_already_compliant_values() {
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_enforcement::asi_hard_accepts_already_compliant_values",
    ) {
        return;
    }
    let mut session = EnvSession::acquire_clean();
    session.set_profile_asi_hard();
    // Operator already set the hard value (and a STRONGER one for
    // synchronous) — must be accepted, not refused.
    session.set_secret_screen_mode("refuse");
    session.set_db_synchronous("EXTRA");
    let (_p, reports) = enforce_at_boot().unwrap();
    let screen = reports
        .iter()
        .find(|r| r.env == "AI_MEMORY_SECRET_SCREEN_MODE")
        .unwrap();
    assert_eq!(screen.action, PinAction::AlreadyCompliant);
    let sync = reports
        .iter()
        .find(|r| r.env == crate::storage::ENV_DB_SYNCHRONOUS)
        .unwrap();
    assert_eq!(sync.action, PinAction::AlreadyCompliant);
    // EXTRA (stronger than FULL) is preserved, not overwritten.
    assert_eq!(std::env::var("AI_MEMORY_DB_SYNCHRONOUS").unwrap(), "EXTRA");
}

#[test]
fn asi_hard_refuses_a_loosening_override() {
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_enforcement::asi_hard_refuses_a_loosening_override",
    ) {
        return;
    }
    let mut session = EnvSession::acquire_clean();
    session.set_profile_asi_hard();
    // Attempt to DISABLE the credential screen under asi-hard.
    session.set_secret_screen_mode("off");
    let err = enforce_at_boot().unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("asi-hard") && msg.contains("AI_MEMORY_SECRET_SCREEN_MODE"),
        "refusal must name the posture + knob: {msg}"
    );
}

#[test]
fn asi_hard_refuses_a_falsy_boolean_override() {
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_enforcement::asi_hard_refuses_a_falsy_boolean_override",
    ) {
        return;
    }
    let mut session = EnvSession::acquire_clean();
    session.set_profile_asi_hard();
    session.set_require_witness("0");
    let err = enforce_at_boot().unwrap_err();
    assert!(format!("{err}").contains("AI_MEMORY_REQUIRE_WITNESS"));
}

/// #3033 — `asi-hard` REFUSES to boot when an operator tries to DISABLE
/// any of the four outer federation-transport gates. Exercises the
/// default-ON grammar delegation directly: a case-sensitive falsy token
/// (`0`) loosens the `env_flag_default_on` gates, and a case-INSENSITIVE
/// falsy token (`FALSE`) loosens the peer-enrollment gate — each must be
/// caught as a below-floor override and refuse boot.
#[test]
fn asi_hard_refuses_disabling_outer_transport_gates() {
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_enforcement::asi_hard_refuses_disabling_outer_transport_gates",
    ) {
        return;
    }
    // Each case: (env var, a value that DISABLES the live gate).
    let cases = [
        (crate::federation::signing::REQUIRE_SIG_ENV, "0"),
        (crate::federation::signing::REQUIRE_NONCE_ENV, "off"),
        (
            crate::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
            "false",
        ),
        // Case-INSENSITIVE for the peer-enrollment gate: `FALSE` disables
        // the live reader, so it must refuse boot (a case-sensitive
        // `flag_value_default_on` would MISS this — the grammars differ).
        (
            crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV,
            "FALSE",
        ),
    ];
    for (env, disabling_value) in cases {
        let mut session = EnvSession::acquire_clean();
        session.set_outer_transport_gate(env, disabling_value);
        let err = enforce_at_boot().unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("asi-hard") && msg.contains(env),
            "refusal must name the posture + the loosened gate {env}: {msg}"
        );
        // And the read-only accessor reports the same violation.
        let below = asi_hard_below_floor();
        assert!(
            below.iter().any(|(e, _, _)| *e == env),
            "asi_hard_below_floor must report the loosened gate {env}"
        );
    }
}

/// #3168 — `asi-hard` REFUSES to boot when an operator tries to turn
/// governance OFF (`PERMISSIONS_MODE=off`), arm the fail-OPEN hatch,
/// or disable the stale-policy refusal. Exercises the live-reader
/// grammars: `off` is the exact live Off token (not a truthy invert);
/// `"1"` arms fail-OPEN (the live `== "1"` arm); `"0"` disables the
/// default-ON policy-current gate (the live `flag_value_default_on`
/// falsy token).
#[test]
fn asi_hard_refuses_governance_loosening_3168() {
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_enforcement::asi_hard_refuses_governance_loosening_3168",
    ) {
        return;
    }
    let cases = [
        (crate::config::AppConfig::ENV_PERMISSIONS_MODE, "off"),
        (crate::config::AppConfig::ENV_PERMISSIONS_MODE, "advisory"),
        (crate::daemon_runtime::ENV_GOVERNANCE_FAIL_OPEN, "1"),
        (crate::daemon_runtime::ENV_GOVERNANCE_FAIL_OPEN, "TRUE"),
        (
            crate::federation::receive_auth::REQUIRE_POLICY_CURRENT_ENV,
            "0",
        ),
        (
            crate::federation::receive_auth::REQUIRE_POLICY_CURRENT_ENV,
            "false",
        ),
    ];
    for (env, disabling_value) in cases {
        let mut session = EnvSession::acquire_clean();
        session.set_governance_knob(env, disabling_value);
        let err = enforce_at_boot().unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("asi-hard") && msg.contains(env),
            "refusal must name the posture + the loosened knob {env}={disabling_value:?}: {msg}"
        );
        let below = asi_hard_below_floor();
        assert!(
            below.iter().any(|(e, _, _)| *e == env),
            "asi_hard_below_floor must report the loosened knob {env}"
        );
    }
}

/// #3168 — a value the LIVE reader would NOT treat as loosening must
/// still boot. `PERMISSIONS_MODE=ENFORCE` (case-insensitive live
/// match); `GOVERNANCE_FAIL_OPEN=yes` does NOT arm the live hatch
/// (exact `"1"` / case-insensitive `"true"` only); `FED_REQUIRE_POLICY_CURRENT=FALSE`
/// stays ON under the case-sensitive default-ON grammar.
#[test]
fn asi_hard_accepts_live_compliant_governance_values_3168() {
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_enforcement::asi_hard_accepts_live_compliant_governance_values_3168",
    ) {
        return;
    }
    let mut session = EnvSession::acquire_clean();
    session.set_profile_asi_hard();
    session.set_permissions_mode("ENFORCE");
    session.set_governance_fail_open("yes");
    session.set_require_policy_current("FALSE");
    let (posture, reports) = enforce_at_boot().unwrap();
    assert_eq!(posture, SecurityPosture::AsiHard);
    assert!(
        reports.iter().any(|r| {
            r.env == crate::config::AppConfig::ENV_PERMISSIONS_MODE
                && r.action == PinAction::AlreadyCompliant
        }),
        "ENFORCE must meet the permissions-mode floor"
    );
    assert!(
        reports.iter().any(|r| {
            r.env == crate::daemon_runtime::ENV_GOVERNANCE_FAIL_OPEN
                && r.action == PinAction::AlreadyCompliant
        }),
        "yes must NOT be treated as arming the fail-OPEN hatch (live grammar)"
    );
    assert!(
        reports.iter().any(|r| {
            r.env == crate::federation::receive_auth::REQUIRE_POLICY_CURRENT_ENV
                && r.action == PinAction::AlreadyCompliant
        }),
        "FALSE must keep the default-ON policy-current gate enabled (live grammar)"
    );
}

/// #3168 END-TO-END. Pinning the env is not the claim; the claim is
/// that after boot enforcement the LIVE readers report the hard
/// posture, so a certified (or plain-asi-hard) deployment really
/// does enforce governance, keep fail-OPEN disarmed, and refuse a
/// DETECTED-stale inbound policy_version.
#[test]
fn asi_hard_actually_enables_governance_floors_3168() {
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_enforcement::asi_hard_actually_enables_governance_floors_3168",
    ) {
        return;
    }
    let mut session = EnvSession::acquire_clean();
    session.set_profile_asi_hard();
    let policy = crate::effective_policy::EffectivePolicy::resolve(
        &crate::config::AppConfig::default(),
        &crate::effective_policy::EnvSnapshot::from_process(),
    )
    .unwrap();
    assert_eq!(policy.posture, SecurityPosture::AsiHard);
    crate::effective_policy::with_effective_policy(policy, || {
        assert_eq!(
            crate::config::AppConfig::default().effective_permissions_mode(),
            crate::config::PermissionsMode::Enforce,
            "asi-hard must leave the K3/K9 governance gate ENFORCING at its read site"
        );
        assert!(
            !crate::daemon_runtime::governance_fail_open_on_error(),
            "asi-hard must leave the governance fail-OPEN hatch DISARMED at its read site"
        );
        assert!(
            crate::federation::receive_auth::require_policy_current_enabled(),
            "asi-hard must leave the stale-policy refusal ON at its read site"
        );
    });
}

/// #3201 — `asi-hard` REFUSES to boot when the unenrolled-peer hatch
/// is armed, or when cert-peer-binding is anything other than
/// `enforce` (including the typo `enforc` that previously fail-opened
/// to Warn, and the documented `standard` default `warn`).
#[test]
fn asi_hard_refuses_federation_hatches_3201() {
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_enforcement::asi_hard_refuses_federation_hatches_3201",
    ) {
        return;
    }
    let cases = [
        (
            crate::handlers::federation_signing_check::ALLOW_UNENROLLED_PEERS_ENV,
            "1",
        ),
        (
            crate::handlers::federation_signing_check::ALLOW_UNENROLLED_PEERS_ENV,
            "true",
        ),
        (crate::tls::FED_CERT_PEER_BINDING_ENV, "off"),
        (crate::tls::FED_CERT_PEER_BINDING_ENV, "warn"),
        (crate::tls::FED_CERT_PEER_BINDING_ENV, "enforc"),
    ];
    for (env, disabling_value) in cases {
        let mut session = EnvSession::acquire_clean();
        session.set_federation_hatch(env, disabling_value);
        let err = enforce_at_boot().unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("asi-hard") && msg.contains(env),
            "refusal must name the posture + the loosened knob {env}={disabling_value:?}: {msg}"
        );
        let below = asi_hard_below_floor();
        assert!(
            below.iter().any(|(e, _, _)| *e == env),
            "asi_hard_below_floor must report the loosened knob {env}"
        );
    }
}

/// #3201 END-TO-END. After pinning, the live unenrolled-peer hatch
/// is CLOSED and cert-peer-binding resolves Enforce.
#[test]
fn asi_hard_actually_closes_federation_hatches_3201() {
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_enforcement::asi_hard_actually_closes_federation_hatches_3201",
    ) {
        return;
    }
    let mut session = EnvSession::acquire_clean();
    session.set_profile_asi_hard();
    let policy = crate::effective_policy::EffectivePolicy::resolve(
        &crate::config::AppConfig::default(),
        &crate::effective_policy::EnvSnapshot::from_process(),
    )
    .unwrap();
    assert_eq!(policy.posture, SecurityPosture::AsiHard);
    crate::effective_policy::with_effective_policy(policy, || {
        assert!(
            !crate::handlers::federation_signing_check::allow_unenrolled_peers_enabled(),
            "asi-hard must leave the unenrolled-peer hatch CLOSED at its read site"
        );
        assert_eq!(
            crate::tls::cert_peer_binding_mode(),
            crate::tls::CertPeerBindingMode::Enforce,
            "asi-hard must leave cert↔peer-id binding ENFORCING at its read site"
        );
    });
}

#[test]
fn asi_hard_below_floor_is_read_only_and_reports_violations() {
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_enforcement::asi_hard_below_floor_is_read_only_and_reports_violations",
    ) {
        return;
    }
    // v1.0.0 §5.3 cutline ruling — `enterprise_federation_posture`
    // reuses this accessor as the SSOT for the 32-knob asi-hard set
    // rather than re-deriving KNOBS; pin its own read-only contract
    // directly (in addition to the exhaustive coverage the
    // `enterprise_federation_posture::tests` module gives it
    // end-to-end).
    let mut session = EnvSession::acquire_clean();
    // No posture engaged, no knobs set: nothing below floor (an
    // unset knob is compliant-by-pin-on-boot, never a violation).
    assert!(asi_hard_below_floor().is_empty());

    session.set_secret_screen_mode("off");
    let below = asi_hard_below_floor();
    assert_eq!(below.len(), 1, "exactly one knob was loosened: {below:?}");
    assert_eq!(below[0].0, "AI_MEMORY_SECRET_SCREEN_MODE");
    assert_eq!(below[0].1, "off");
    assert_eq!(below[0].2, "refuse");
    // Read-only: the call itself must never engage/pin the posture.
    assert!(std::env::var(ENV_SECURITY_PROFILE).is_err());
    assert!(!is_asi_hard());
}

#[test]
fn enforce_at_boot_pre_runtime_fails_closed_without_effective_policy_10749() {
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_enforcement::enforce_at_boot_pre_runtime_fails_closed_without_effective_policy_10749",
    ) {
        return;
    }
    let mut session = EnvSession::acquire_clean();
    session.set_profile_asi_hard();
    // Without EffectivePolicy installed, enforce_at_boot_pre_runtime() MUST refuse
    // fail-closed instead of stashing unbacked PinnedFromUnset entries into
    // BOOT_ENFORCEMENT, and runtime_boot_report() MUST also refuse fail-closed.
    let pre_err = enforce_at_boot_pre_runtime()
        .expect_err("asi-hard with unset knobs and no EffectivePolicy must refuse fail-closed")
        .to_string();
    assert!(
        pre_err.contains("asi-hard") && pre_err.contains("EffectivePolicy"),
        "{pre_err}"
    );
    let rt_err = runtime_boot_report()
        .expect_err("runtime_boot_report must stay fail-closed when unpinned")
        .to_string();
    assert!(rt_err.contains("asi-hard"), "{rt_err}");
}
