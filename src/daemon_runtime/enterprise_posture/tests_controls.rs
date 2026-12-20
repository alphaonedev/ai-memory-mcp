// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for enterprise-federation posture controls #1–#18 and #20.
//!
//! Split out of `enterprise_federation_posture.rs` to keep every file under
//! the 850-LOC ceiling while leaving `trust_domain_unset_fails` and
//! `audit_signing_disarmed_fails_check_19` (pinned by external ratchets) in
//! the parent module's `tests`. All environment mutations route through
//! [`PostureEnv`] so this submodule contains zero `unsafe` blocks and zero raw
//! `std::env::set_var`/`remove_var` calls.

use super::hardened_env_fixture_tests::PostureEnv;
use super::tests::{env_lock, find, set_fully_hardened_env};
use super::{ENTERPRISE_FEDERATION_CHECK_COUNT, all_pass, evaluate};
use crate::config::AppConfig;
use crate::federation::peer_attestation::PEER_ATTESTATION_ENV;

#[test]
fn fully_hardened_env_passes_every_check_except_possibly_sqlcipher_build() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::fully_hardened_env_passes_every_check_except_possibly_sqlcipher_build",
    ) {
        return;
    }
    let _g = env_lock();
    let _fp_file = set_fully_hardened_env(&_g);

    let app_config = AppConfig::default();
    let checks = evaluate(&app_config);
    assert_eq!(
        checks.len(),
        ENTERPRISE_FEDERATION_CHECK_COUNT,
        "evaluate() must return exactly {ENTERPRISE_FEDERATION_CHECK_COUNT} checks (#2911)"
    );

    let sqlcipher_compiled = crate::build_features::has_feature("sqlcipher");
    for c in &checks {
        let is_sqlcipher_check = c.control == crate::encryption::ENV_ENCRYPT_AT_REST;
        if is_sqlcipher_check && !sqlcipher_compiled {
            assert!(
                !c.pass,
                "encrypt-at-rest check must FAIL on a non-sqlcipher build even with the \
                 env var set — sqlcipher is not compiled in"
            );
            assert!(c.remediation.contains("sqlcipher"));
        } else {
            assert!(
                c.pass,
                "expected PASS for {:?}: required={:?} actual={:?} remediation={:?}",
                c.control, c.required, c.actual, c.remediation
            );
        }
    }
    assert_eq!(
        all_pass(&checks),
        sqlcipher_compiled,
        "overall posture PASS must track whether sqlcipher is compiled in"
    );
}

#[test]
fn asi_hard_not_engaged_fails_that_check() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::asi_hard_not_engaged_fails_that_check",
    ) {
        return;
    }
    let _g = env_lock();
    let _env = PostureEnv::bare(&_g);
    let app_config = AppConfig::default();
    let checks = evaluate(&app_config);
    let c = find(&checks, "AI_MEMORY_SECURITY_PROFILE");
    assert!(!c.pass);
    assert!(c.remediation.contains("asi-hard"));
    assert!(!all_pass(&checks));
}

/// #2923 — under a NON-`asi-hard` profile the pins row must not read
/// as a satisfied hardened-floor check. `asi_hard_below_floor()` is
/// vacuously empty there (its own docs say to pair it with
/// `is_asi_hard`), so the pre-fix row printed
/// `[PASS] … N/N at floor` while NOT ONE knob was pinned.
#[test]
fn pins_row_fails_and_states_floor_unevaluated_under_standard_profile_2923() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::pins_row_fails_and_states_floor_unevaluated_under_standard_profile_2923",
    ) {
        return;
    }
    let _g = env_lock();
    let _env = PostureEnv::bare(&_g);

    // Arrange: the bare cert-evidence leg — no profile, no knobs set.
    // Act
    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, "asi-hard pinned knobs");

    // Assert: FAILS, and says WHY without claiming a met floor.
    assert!(
        !c.pass,
        "the pins row must not PASS while the resolved profile is not asi-hard: {c:?}"
    );
    let knob_count = crate::security_profile::pinned_knobs().len();
    assert!(
        !c.actual
            .contains(&format!("{knob_count}/{knob_count} at floor")),
        "the vacuous all-at-floor rendering is the #2923 defect: {:?}",
        c.actual
    );
    assert!(
        c.actual.contains("profile=standard"),
        "actual must name the resolved profile: {:?}",
        c.actual
    );
    assert!(
        c.actual.contains("not in force") && c.actual.contains("not evaluated"),
        "actual must say the pins are not in force and the floor was not evaluated: {:?}",
        c.actual
    );
    assert!(
        c.required.contains("asi-hard engaged"),
        "required must state the engagement precondition: {:?}",
        c.required
    );
    assert!(
        c.remediation
            .contains(crate::security_profile::ENV_SECURITY_PROFILE),
        "remediation must name the profile knob, not a knob list that is empty here: {:?}",
        c.remediation
    );
    assert!(!all_pass(&checks));
}

/// #2923 companion — under an `asi-hard` hardened env the row is
/// UNCHANGED: it passes and still renders the all-at-floor verdict
/// derived from `asi_hard_below_floor()`.
#[test]
fn pins_row_passes_with_all_at_floor_under_hardened_profile_2923() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::pins_row_passes_with_all_at_floor_under_hardened_profile_2923",
    ) {
        return;
    }
    let _g = env_lock();
    let _fp_file = set_fully_hardened_env(&_g);

    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, "asi-hard pinned knobs");

    assert!(c.pass, "hardened env must PASS the pins row: {c:?}");
    let knob_count = crate::security_profile::pinned_knobs().len();
    assert_eq!(
        c.actual,
        format!("{knob_count}/{knob_count} at floor"),
        "the hardened-leg rendering must stay byte-identical to pre-#2923"
    );
    assert!(
        c.remediation.is_empty(),
        "a passing check carries no remediation"
    );
}

/// #2923 — an UNRECOGNISED profile token is a `SecurityPosture::resolve`
/// error, which `is_asi_hard()` reads as NOT hardened. The row must
/// still fail and must NOT name a posture the process does not have.
/// (A live daemon never reaches here — `enforce_at_boot_pre_runtime`
/// aborts on the typo — but `evaluate` is a public library entry
/// point, so the arm is real.)
#[test]
fn pins_row_fails_and_labels_unrecognised_profile_2923() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::pins_row_fails_and_labels_unrecognised_profile_2923",
    ) {
        return;
    }
    let _g = env_lock();
    let env = PostureEnv::bare(&_g);
    env.set(crate::security_profile::ENV_SECURITY_PROFILE, "asi-hardd");

    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, "asi-hard pinned knobs");

    assert!(!c.pass);
    assert!(
        c.actual.contains("profile=unrecognised"),
        "an unresolvable profile must not be rendered as `standard` or `asi-hard`: {:?}",
        c.actual
    );
}

#[test]
fn asi_hard_knob_below_floor_fails_that_check() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::asi_hard_knob_below_floor_fails_that_check",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    // Loosen ONE of the 27 pinned knobs after the fact.
    env.set("AI_MEMORY_SECRET_SCREEN_MODE", "off");
    let app_config = AppConfig::default();
    let checks = evaluate(&app_config);
    let c = find(&checks, "asi-hard pinned knobs");
    assert!(!c.pass);
    assert!(c.actual.contains("AI_MEMORY_SECRET_SCREEN_MODE"));
    assert!(!all_pass(&checks));
}

#[test]
fn peer_enrollment_explicitly_disabled_fails() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::peer_enrollment_explicitly_disabled_fails",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set(
        crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV,
        "0",
    );
    let checks = evaluate(&AppConfig::default());
    let c = find(
        &checks,
        crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV,
    );
    assert!(!c.pass);
    assert!(!all_pass(&checks));
}

#[test]
fn allow_unenrolled_peers_hatch_open_fails_even_with_enrollment_required() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::allow_unenrolled_peers_hatch_open_fails_even_with_enrollment_required",
    ) {
        return;
    }
    // B1 (Fable review, 2026-08-11): a fully-hardened env with
    // AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT left at its strict
    // default PLUS AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS=1 made the
    // LIVE daemon accept unenrolled-peer attribution on BOTH
    // `/sync/push` and `/sync/since` (the combined predicate in
    // `federation_signing_check.rs:1614,1935`), while the
    // pre-fix check #3 (which read only
    // `require_peer_enrollment_enabled()`) reported PASS — a
    // false-green. This is the regression test proving the fix:
    // the same env now FAILS check #3.
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    // Deliberately confirm the strict knob is untouched (unset ->
    // strict per its own default) so the FAIL is attributable
    // ONLY to the escape hatch, not to a loosened enrollment knob.
    env.unset(crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV);
    env.set(
        crate::handlers::federation_signing_check::ALLOW_UNENROLLED_PEERS_ENV,
        "1",
    );
    assert!(
        crate::handlers::federation_signing_check::require_peer_enrollment_enabled(),
        "precondition: enrollment must still read as required"
    );
    assert!(
        crate::handlers::federation_signing_check::allow_unenrolled_peers_enabled(),
        "precondition: the escape hatch must be open"
    );
    let checks = evaluate(&AppConfig::default());
    let c = find(
        &checks,
        crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV,
    );
    assert!(
        !c.pass,
        "check #3 must FAIL when the unenrolled-peers rollout hatch is open, \
         even though peer enrollment itself is still required — this is the exact \
         false-green Fable proved live on the built binary"
    );
    assert!(
        c.actual
            .contains(crate::handlers::federation_signing_check::ALLOW_UNENROLLED_PEERS_ENV)
    );
    assert!(!all_pass(&checks));
}

#[test]
fn require_sig_explicitly_disabled_fails() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::require_sig_explicitly_disabled_fails",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set(crate::federation::signing::REQUIRE_SIG_ENV, "false");
    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, crate::federation::signing::REQUIRE_SIG_ENV);
    assert!(!c.pass);
}

#[test]
fn require_nonce_explicitly_disabled_fails() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::require_nonce_explicitly_disabled_fails",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set(crate::federation::signing::REQUIRE_NONCE_ENV, "off");
    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, crate::federation::signing::REQUIRE_NONCE_ENV);
    assert!(!c.pass);
}

#[test]
fn push_namespace_scope_explicitly_disabled_fails() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::push_namespace_scope_explicitly_disabled_fails",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set(
        crate::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
        "0",
    );
    let checks = evaluate(&AppConfig::default());
    let c = find(
        &checks,
        crate::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
    );
    assert!(!c.pass);
}

#[test]
fn permissions_mode_not_enforce_fails() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::permissions_mode_not_enforce_fails",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set("AI_MEMORY_PERMISSIONS_MODE", "advisory");
    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, "AI_MEMORY_PERMISSIONS_MODE");
    assert!(!c.pass);
    assert_eq!(c.actual, "advisory");
}

#[test]
fn governance_fail_open_enabled_fails() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::governance_fail_open_enabled_fails",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set(crate::daemon_runtime::ENV_GOVERNANCE_FAIL_OPEN, "1");
    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, crate::daemon_runtime::ENV_GOVERNANCE_FAIL_OPEN);
    assert!(!c.pass);
}

#[test]
fn peer_fingerprints_unset_fails() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::peer_fingerprints_unset_fails",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.unset(crate::tls::FED_PEER_FINGERPRINTS_ENV);
    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, crate::tls::FED_PEER_FINGERPRINTS_ENV);
    assert!(!c.pass);
}

#[test]
fn peer_fingerprints_pointing_at_missing_file_fails() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::peer_fingerprints_pointing_at_missing_file_fails",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set(
        crate::tls::FED_PEER_FINGERPRINTS_ENV,
        "/nonexistent/does-not-exist.pins",
    );
    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, crate::tls::FED_PEER_FINGERPRINTS_ENV);
    assert!(!c.pass);
}

#[test]
fn peer_attestation_unset_fails() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::peer_attestation_unset_fails",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.unset(PEER_ATTESTATION_ENV);
    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, PEER_ATTESTATION_ENV);
    assert!(!c.pass);
    assert!(!all_pass(&checks));
}

#[test]
fn peer_attestation_malformed_json_fails_and_refuses_not_falls_back() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::peer_attestation_malformed_json_fails_and_refuses_not_falls_back",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set(PEER_ATTESTATION_ENV, "not json{{");
    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, PEER_ATTESTATION_ENV);
    assert!(!c.pass);
    assert!(c.actual.contains("MALFORMED"));
    // The `**` glob check must ALSO fail-safe (cannot verify), not
    // silently pass because parsing failed.
    let glob_check = find(&checks, &format!("{PEER_ATTESTATION_ENV} (no"));
    assert!(!glob_check.pass);
}

#[test]
fn peer_attestation_allow_all_glob_fails() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::peer_attestation_allow_all_glob_fails",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set(
        PEER_ATTESTATION_ENV,
        r#"{"peer-wide-open":{"allowed_namespaces":["**"]}}"#,
    );
    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, &format!("{PEER_ATTESTATION_ENV} (no"));
    assert!(!c.pass);
    assert!(c.actual.contains("peer-wide-open"));
    // The presence+valid-JSON check itself must still PASS — this is
    // specifically the glob-shape requirement, not a parse failure.
    let presence_check = find(&checks, PEER_ATTESTATION_ENV);
    assert!(presence_check.pass);
}

#[test]
fn sync_trust_peer_set_truthy_fails() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::sync_trust_peer_set_truthy_fails",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set(
        crate::federation::peer_attestation::SYNC_TRUST_PEER_ENV,
        "1",
    );
    let checks = evaluate(&AppConfig::default());
    let c = find(
        &checks,
        crate::federation::peer_attestation::SYNC_TRUST_PEER_ENV,
    );
    assert!(!c.pass);
}

#[test]
fn trust_body_agent_id_set_truthy_fails() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::trust_body_agent_id_set_truthy_fails",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set(
        crate::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
        "1",
    );
    let checks = evaluate(&AppConfig::default());
    let c = find(
        &checks,
        crate::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
    );
    assert!(!c.pass);
}

#[test]
fn encrypt_at_rest_env_falsy_fails_even_on_sqlcipher_build() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::encrypt_at_rest_env_falsy_fails_even_on_sqlcipher_build",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set(crate::encryption::ENV_ENCRYPT_AT_REST, "0");
    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, crate::encryption::ENV_ENCRYPT_AT_REST);
    assert!(!c.pass);
}

#[test]
fn plaintext_peers_hatch_open_fails() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::plaintext_peers_hatch_open_fails",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set(crate::tls::FED_ALLOW_PLAINTEXT_PEERS_ENV, "1");
    let checks = evaluate(&AppConfig::default());
    // #2477's KNOB is one of the asi-hard pins, so the aggregate knobs
    // row goes red on a truthy value.
    let knobs_row = find(&checks, "asi-hard pinned knobs");
    assert!(!knobs_row.pass);
    // #3705 — the hatch is a REMOVED downgrade path: it can no longer
    // open plaintext peers (the https-only row stays green because
    // `plaintext_peers_allowed()` is pinned to `false`), and a truthy
    // value refuses boot outright, naming the variable.
    let https_row = find(&checks, crate::tls::FED_ALLOW_PLAINTEXT_PEERS_ENV);
    assert!(https_row.control.contains("https-only peers"));
    assert!(
        https_row.pass,
        "the removed hatch cannot open plaintext peers"
    );
    let refusal = crate::transit_encryption::enforce_no_downgrade_paths()
        .expect_err("a truthy AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS must refuse boot (#3705)")
        .to_string();
    assert!(
        refusal.contains(crate::transit_encryption::ISSUE_TAG)
            && refusal.contains(crate::tls::FED_ALLOW_PLAINTEXT_PEERS_ENV),
        "{refusal}"
    );
}

// ------------------------------------------------------------------
// #2991 check #20 — the R40 escalate producer must route to a SATISFIABLE
// gate: approver keys enrolled. A keyless fleet fails (the wired producer's
// keyless fail-closed guardrail would permanently block escalated writes).
// ------------------------------------------------------------------

#[test]
fn keyless_fleet_fails_escalate_producer_check_20() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::keyless_fleet_fails_escalate_producer_check_20",
    ) {
        return;
    }
    let _g = env_lock();
    // Fully hardened (which enrolls an approver key), then strip the
    // enrollment: no approver key resolvable → check #20 FAILs. Also
    // neutralise any on-disk operator key so a dev host's staged
    // operator.key.pub cannot make the fleet look keyed.
    let env = set_fully_hardened_env(&_g);
    let _no_pk = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    env.unset(crate::approvals::signed::APPROVER_PUBKEYS_ENV);
    env.unset("AI_MEMORY_OPERATOR_PUBKEY");
    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, "R40 escalate producer");
    assert!(
        !c.pass,
        "check #20 must FAIL when no approver key is enrolled: {c:?}"
    );
    assert!(
        c.actual.contains("0 approver key"),
        "actual must name the keyless state: {:?}",
        c.actual
    );
    assert!(!all_pass(&checks));
}

#[test]
fn append_only_disarmed_fails_check_19() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_controls::append_only_disarmed_fails_check_19",
    ) {
        return;
    }
    let _g = env_lock();
    // Fully hardened (which arms BOTH halves), then strip the append-only
    // flag: the spine is off, so no leaf is written at all — check #19 FAILs
    // even though the signing key is armed.
    let env = set_fully_hardened_env(&_g);
    env.unset(crate::config::ENV_APPEND_ONLY);
    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, "append-only audit spine");
    assert!(
        !c.pass,
        "check #19 must FAIL when the append-only spine is disarmed: {c:?}"
    );
    assert!(
        c.actual.contains("append_only=false"),
        "actual must name the disarmed spine: {:?}",
        c.actual
    );
    assert!(c.remediation.contains(crate::config::ENV_APPEND_ONLY));
    assert!(!all_pass(&checks));
}
