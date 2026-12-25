// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for the enterprise-federation boot gate (#2911, #8752) and
//! PostgreSQL backend compensating at-rest control (#3061, #3866).
//!
//! Split out of `enterprise_federation_posture.rs` to keep every file under
//! the 850-LOC ceiling. All environment mutations route through [`PostureEnv`]
//! so this submodule contains zero `unsafe` blocks and zero raw
//! `std::env::set_var`/`remove_var` calls.

#[cfg(feature = "sal-postgres")]
use super::ENTERPRISE_FEDERATION_CHECK_COUNT;
use super::checks_core::dsn_pins_sslmode_verify_full;
use super::hardened_env_fixture_tests::{EnvLockGuard, PostureEnv};
use super::tests::{env_lock, find, set_fully_hardened_env};
use super::{
    ENV_PG_AT_REST_ATTESTED, ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
    POSTURE_ENTERPRISE_FEDERATION, all_pass, enforce_at_boot_pre_runtime, evaluate,
    parse_enterprise_federation_posture_required,
};
use crate::config::AppConfig;

/// #4434: a pin is provable only with `sal-postgres` (fail closed otherwise).
const PIN_PROVABLE: bool = cfg!(feature = "sal-postgres");

// ------------------------------------------------------------------
// #2911 items 1-2 — boot-gate self-attestation + policy-current
// ------------------------------------------------------------------

#[test]
fn evaluate_fails_when_require_enterprise_federation_posture_unset() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_pg_and_gate::evaluate_fails_when_require_enterprise_federation_posture_unset",
    ) {
        return;
    }
    // Arrange: fully hardened except the boot-refusal env, which
    // the helper now sets — strip it so doctor --posture sees the
    // pre-#2911 "PASS while daemon would not refuse boot" shape.
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.unset(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE);

    // Act
    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE);

    // Assert
    assert!(
        !c.pass,
        "check #17 must FAIL when the boot-refusal env is unset"
    );
    assert!(c.actual.contains("unset"));
    assert!(
        c.remediation
            .contains(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE)
    );
    assert!(!all_pass(&checks));
}

#[test]
fn evaluate_fails_when_require_enterprise_federation_posture_explicitly_off() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_pg_and_gate::evaluate_fails_when_require_enterprise_federation_posture_explicitly_off",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE, "0");

    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE);
    assert!(!c.pass);
    assert_eq!(c.actual, "0");
    assert!(!all_pass(&checks));
}

#[test]
fn evaluate_fails_when_require_policy_current_explicitly_disabled() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_pg_and_gate::evaluate_fails_when_require_policy_current_explicitly_disabled",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set(
        crate::federation::receive_auth::REQUIRE_POLICY_CURRENT_ENV,
        "0",
    );
    assert!(
        !crate::federation::receive_auth::require_policy_current_enabled(),
        "precondition: the real FED-RQ-03 reader must see the hatch open"
    );

    let checks = evaluate(&AppConfig::default());
    let c = find(
        &checks,
        crate::federation::receive_auth::REQUIRE_POLICY_CURRENT_ENV,
    );
    assert!(
        !c.pass,
        "check #18 must FAIL when AI_MEMORY_FED_REQUIRE_POLICY_CURRENT=0 — \
         this is the exact escape #2911 item 2 names"
    );
    assert_eq!(c.actual, "0");
    assert!(!all_pass(&checks));
}

// ------------------------------------------------------------------
// Boot gate
// ------------------------------------------------------------------

#[test]
fn boot_gate_is_a_noop_when_not_required() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_pg_and_gate::boot_gate_is_a_noop_when_not_required",
    ) {
        return;
    }
    let _g = env_lock();
    let _env = PostureEnv::bare(&_g);
    // Deliberately leave the posture unsatisfied AND the require
    // flag unset — must still boot (byte-identical legacy).
    let app_config = AppConfig::default();
    assert!(enforce_at_boot_pre_runtime(&app_config).is_ok());
}

#[test]
fn boot_gate_refuses_when_required_and_posture_unsatisfied() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_pg_and_gate::boot_gate_refuses_when_required_and_posture_unsatisfied",
    ) {
        return;
    }
    let _g = env_lock();
    let env = PostureEnv::bare(&_g);
    env.set(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE, "1");
    let app_config = AppConfig::default();
    let err = enforce_at_boot_pre_runtime(&app_config).unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("refuses to boot"));
    assert!(msg.contains("AI_MEMORY_SECURITY_PROFILE"));
    // #3003 — the remediation must point at the `doctor --posture`
    // diagnostic AND make clear it works while the gate is armed (it
    // bypasses the boot refusal), so it is not "re-run the command that
    // just refused" advice.
    assert!(
        msg.contains(&format!("doctor --posture {POSTURE_ENTERPRISE_FEDERATION}")),
        "remediation must name the diagnostic: {msg}"
    );
    assert!(
        msg.contains("bypasses") && msg.contains("armed"),
        "remediation must state the diagnostic works while the gate is armed: {msg}"
    );
}

// ------------------------------------------------------------------
// #3061 — backend-aware at-rest control (check #15). On a postgres://
// backend the sqlcipher predicate (a SQLite build feature) is
// UNSATISFIABLE, so #15 is a COMPENSATING control: DSN sslmode=verify-full
// (machine-checked) AND AI_MEMORY_PG_AT_REST_ATTESTED (operator-vouched).
// ------------------------------------------------------------------

#[test]
fn dsn_pins_sslmode_verify_full_parser_3061() {
    // No env — pure DSN string parsing.
    assert_eq!(
        dsn_pins_sslmode_verify_full("postgres://u@db.internal/mem?sslmode=verify-full"),
        PIN_PROVABLE
    );
    assert_eq!(
        dsn_pins_sslmode_verify_full("postgres://u@h/db?application_name=x&sslmode=verify-full"),
        PIN_PROVABLE
    );
    // Case-insensitive value; libpq accepts the mode regardless of case.
    assert_eq!(
        dsn_pins_sslmode_verify_full("postgres://u@h/db?sslmode=Verify-Full"),
        PIN_PROVABLE
    );
    // Weaker / absent modes fail CLOSED (control does not open).
    assert!(!dsn_pins_sslmode_verify_full(
        "postgres://u@h/db?sslmode=require"
    ));
    assert!(!dsn_pins_sslmode_verify_full("postgres://u@h/db"));
    assert!(!dsn_pins_sslmode_verify_full("postgres://u@h/db?sslmode="));
    // libpq LAST-wins: a trailing weaker mode masks an earlier strong one.
    assert!(!dsn_pins_sslmode_verify_full(
        "postgres://u@h/db?sslmode=verify-full&sslmode=require"
    ));
    // …and the inverse: a trailing verify-full wins.
    assert_eq!(
        dsn_pins_sslmode_verify_full("postgres://u@h/db?sslmode=require&sslmode=verify-full"),
        PIN_PROVABLE
    );
}

/// Sets the fully-hardened federation env AND points the resolved store
/// at a postgres:// DSN, so check #15 evaluates the COMPENSATING pg
/// at-rest control instead of the sqlcipher predicate. Returns the
/// posture fixture (kept alive by the caller).
fn set_postgres_backend<'lock>(lock: &'lock EnvLockGuard<'static>, dsn: &str) -> PostureEnv<'lock> {
    let env = set_fully_hardened_env(lock);
    env.set(crate::store_url::STORE_URL_ENV, dsn);
    env
}

#[cfg(feature = "sal-postgres")] // #4434: a pin is provable only with sal-postgres
#[test]
fn postgres_backend_compensating_control_passes_and_lets_gate_arm_3061() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_pg_and_gate::postgres_backend_compensating_control_passes_and_lets_gate_arm_3061",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_postgres_backend(
        &_g,
        "postgres://u@db.internal:5432/mem?sslmode=verify-full&sslrootcert=/etc/ai-memory/ca.crt",
    );
    env.set(ENV_PG_AT_REST_ATTESTED, "1");

    let checks = evaluate(&AppConfig::default());
    assert_eq!(
        checks.len(),
        ENTERPRISE_FEDERATION_CHECK_COUNT,
        "backend-aware #15 must not change the check COUNT (#3061)"
    );
    // The at-rest control is the compensating pg control, NOT sqlcipher.
    let c = find(&checks, ENV_PG_AT_REST_ATTESTED);
    assert!(
        c.pass,
        "compensating pg at-rest control must PASS with verify-full + attestation: {c:?}"
    );
    assert!(
        c.control.contains("COMPENSATING"),
        "control label must conspicuously say COMPENSATING (operator-vouched): {:?}",
        c.control
    );
    assert!(
        checks
            .iter()
            .all(|c| c.control != crate::encryption::ENV_ENCRYPT_AT_REST),
        "the sqlcipher predicate must NOT appear on a postgres backend"
    );
    // The whole point: with #15 satisfiable on pg, `all_pass` is true even
    // on a NON-sqlcipher binary, so the #17 boot gate can arm a certified
    // pg node (pre-#3061 #15 was permanently FAIL on pg).
    assert!(
        all_pass(&checks),
        "a fully-hardened pg node with the compensating control satisfied must pass overall \
         so #17 can arm (this is unsatisfiable pre-#3061)"
    );
}

#[cfg(feature = "sal-postgres")] // #4434: a pin is provable only with sal-postgres
#[test]
fn postgres_backend_fails_without_attestation_3061() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_pg_and_gate::postgres_backend_fails_without_attestation_3061",
    ) {
        return;
    }
    let _g = env_lock();
    // verify-full pinned, but the operator attestation is UNSET.
    let _fp = set_postgres_backend(&_g, "postgres://u@db.internal/mem?sslmode=verify-full");

    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, ENV_PG_AT_REST_ATTESTED);
    assert!(
        !c.pass,
        "the machine-checked TLS half alone must NOT pass the control — the operator vouch \
         is required: {c:?}"
    );
    assert!(c.actual.contains("sslmode=verify-full=true"));
    assert!(!all_pass(&checks));
}

#[test]
fn postgres_backend_fails_without_verify_full_3061() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_pg_and_gate::postgres_backend_fails_without_verify_full_3061",
    ) {
        return;
    }
    let _g = env_lock();
    // Attested, but the DSN pins a WEAKER TLS mode than verify-full.
    let env = set_postgres_backend(&_g, "postgres://u@db.internal/mem?sslmode=require");
    env.set(ENV_PG_AT_REST_ATTESTED, "1");

    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, ENV_PG_AT_REST_ATTESTED);
    assert!(
        !c.pass,
        "the operator vouch alone must NOT pass the control — sslmode=verify-full is \
         required so a MITM cannot read the at-rest ciphertext key material in flight: {c:?}"
    );
    assert!(c.actual.contains("sslmode=verify-full=false"));
    assert!(!all_pass(&checks));
}

/// #3866 — a Unix-socket DSN carrying `sslmode=verify-full` must NOT
/// render check #15 as a pinned floor: the transport cannot carry TLS,
/// the daemon cannot open it, and a PASS here was a false attestation.
#[test]
fn postgres_backend_over_unix_socket_is_not_a_pinned_floor_3866() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_pg_and_gate::postgres_backend_over_unix_socket_is_not_a_pinned_floor_3866",
    ) {
        return;
    }
    let _g = env_lock();
    // No attestation env is set here on purpose: the pin is the TLS half,
    // and the `actual` text must name the transport so the FAIL cannot be
    // read as "just the attestation is missing" (this also keeps the
    // file's env-mutation count at its #3517 baseline).
    let _fp = set_postgres_backend(
        &_g,
        "postgres:///mem?host=/var/run/postgresql&sslmode=verify-full",
    );

    let checks = evaluate(&AppConfig::default());
    let c = find(&checks, ENV_PG_AT_REST_ATTESTED);
    assert!(
        !c.pass,
        "verify-full on a Unix-socket transport encrypts nothing; the control must FAIL: {c:?}"
    );
    assert!(
        c.actual.contains("sslmode=verify-full=false"),
        "{}",
        c.actual
    );
    assert!(
        c.actual.contains("unix-socket host=/var/run/postgresql"),
        "the transport is named, not inferred from the query string: {}",
        c.actual
    );
    assert!(!all_pass(&checks));
}

#[test]
fn boot_gate_passes_when_required_and_posture_satisfied_or_only_sqlcipher_missing() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::enterprise_posture::tests_pg_and_gate::boot_gate_passes_when_required_and_posture_satisfied_or_only_sqlcipher_missing",
    ) {
        return;
    }
    let _g = env_lock();
    let env = set_fully_hardened_env(&_g);
    env.set(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE, "1");
    let app_config = AppConfig::default();
    let result = enforce_at_boot_pre_runtime(&app_config);
    if crate::build_features::has_feature("sqlcipher") {
        assert!(result.is_ok(), "expected boot to proceed");
    } else {
        let err = result.unwrap_err();
        assert!(format!("{err}").contains("sqlcipher"));
    }
}

#[test]
fn parse_posture_gate_flag_is_tristate_and_fails_closed_on_unknown_8752() {
    assert!(!parse_enterprise_federation_posture_required(None).expect("unset disarms"));
    for truthy in ["1", "true", "TRUE", " yes ", "On"] {
        assert!(
            parse_enterprise_federation_posture_required(Some(truthy)).expect("truthy arms"),
            "expected {truthy:?} to arm"
        );
    }
    for falsy in ["0", "false", "FALSE", " no ", "Off"] {
        assert!(
            !parse_enterprise_federation_posture_required(Some(falsy)).expect("falsy disarms"),
            "expected {falsy:?} to disarm"
        );
    }
    for bad in [
        "enforce", "required", "enabled", "y", "", "   ", "2", "strict",
    ] {
        let err = parse_enterprise_federation_posture_required(Some(bad))
            .expect_err(&format!("expected {bad:?} to fail closed"));
        let msg = format!("{err}");
        assert!(
            msg.contains(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE),
            "error must name the env var for {bad:?}: {msg}"
        );
        assert!(
            msg.contains("\"1\"") && msg.contains("\"0\""),
            "error must list accepted tokens for {bad:?}: {msg}"
        );
    }
}
