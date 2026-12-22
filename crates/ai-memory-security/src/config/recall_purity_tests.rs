// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #1869 P0-1 T1 — parsing/default pins for the recall-purity and
//! Gate-1' WARN-carrier flags.

#![allow(unsafe_code)]
use super::*;

#[test]
fn access_fold_interval_default_zero_and_garbage() {
    // #1998: serialise on the crate-canonical env lock so a concurrent
    // env-mutating test in another module cannot race this var.
    let _guard = super::test_env_lock();
    // SAFETY: env mutation serialised by `_guard`; restored on exit.
    unsafe { std::env::remove_var(ENV_ACCESS_FOLD_INTERVAL_SECS) };
    assert_eq!(
        access_fold_interval_secs(),
        DEFAULT_ACCESS_FOLD_INTERVAL_SECS
    );
    unsafe { std::env::set_var(ENV_ACCESS_FOLD_INTERVAL_SECS, "0") };
    assert_eq!(access_fold_interval_secs(), 0, "0 = gc-tick-only");
    unsafe { std::env::set_var(ENV_ACCESS_FOLD_INTERVAL_SECS, "5") };
    assert_eq!(access_fold_interval_secs(), 5);
    unsafe { std::env::set_var(ENV_ACCESS_FOLD_INTERVAL_SECS, "-3") };
    assert_eq!(
        access_fold_interval_secs(),
        DEFAULT_ACCESS_FOLD_INTERVAL_SECS,
        "garbage falls back to the default"
    );
    unsafe { std::env::remove_var(ENV_ACCESS_FOLD_INTERVAL_SECS) };
}

// ---- v0.10.0 Gate-1' WARN-carrier tests (#1953 / #1952 / #1972) ----

#[test]
fn one_shot_latch_take_fires_exactly_once() {
    // The one-shot mechanism proven deterministically with a FRESH
    // local latch — decoupled from the process-wide statics so other
    // tests in this binary cannot race the assertion (#1972 E).
    let latch = std::sync::atomic::AtomicBool::new(false);
    assert!(one_shot_latch_take(&latch), "first take fires");
    assert!(!one_shot_latch_take(&latch), "second take is suppressed");
    assert!(!one_shot_latch_take(&latch), "and stays suppressed");
}

#[test]
fn decorrelation_advisory_message_cites_v1_and_plan() {
    // #1952: the advisory names the v1.0.0 advisory default + the
    // enforce-as-default plan (D3-021) + the tracking issue.
    assert!(REFLECT_DECORRELATION_ADVISORY_NOTICE.contains("v1.0.0"));
    assert!(REFLECT_DECORRELATION_ADVISORY_NOTICE.contains("ADVISORY"));
    assert!(REFLECT_DECORRELATION_ADVISORY_NOTICE.contains("D3-021"));
    assert!(REFLECT_DECORRELATION_ADVISORY_NOTICE.contains("#1952"));
}

#[test]
fn decorrelation_advisory_gate_tracks_mode() {
    // Post-#1952 the compiled default is Advisory, so UNSET resolves ACTIVE
    // (the probe runs by default — "defaults stop lying"). The opt-out
    // advisory notice fires only when the mode is explicitly inactive (`off`).
    // #1998: serialise on the crate-canonical env lock.
    let _guard = super::test_env_lock();
    // SAFETY: env mutation serialised by `_guard`; restored on exit.
    unsafe { std::env::remove_var(ENV_REFLECT_DECORRELATION_MODE) };
    assert_eq!(
        reflect_decorrelation_mode(),
        ReflectDecorrelationMode::Advisory,
        "unset → Advisory (v1.0.0 default, #1952)"
    );
    assert!(
        reflect_decorrelation_mode().is_active(),
        "unset → Advisory → active by default"
    );
    unsafe { std::env::set_var(ENV_REFLECT_DECORRELATION_MODE, "off") };
    assert!(
        !reflect_decorrelation_mode().is_active(),
        "explicit off → inactive → opt-out advisory gate armed"
    );
    warn_reflect_decorrelation_default_once(); // panic-free no-op path
    unsafe { std::env::set_var(ENV_REFLECT_DECORRELATION_MODE, "advisory") };
    assert!(
        reflect_decorrelation_mode().is_active(),
        "advisory → active → gate suppressed"
    );
    unsafe { std::env::remove_var(ENV_REFLECT_DECORRELATION_MODE) };
}

#[test]
fn http_attested_identity_mode_precedence_2044() {
    // #2044 (#2032-A) — env-only tri-state. Unset / typo → `advisory` (the
    // v1.0.0 secure default: never silently `off`); explicit tokens win.
    let _guard = super::test_env_lock();
    // SAFETY: env mutation serialised by `_guard`; restored on exit.
    unsafe { std::env::remove_var(ENV_HTTP_ATTESTED_IDENTITY) };
    assert_eq!(
        http_attested_identity_mode(),
        HttpIdentityMode::Advisory,
        "unset → advisory (secure default)"
    );
    unsafe { std::env::set_var(ENV_HTTP_ATTESTED_IDENTITY, "garbage") };
    assert_eq!(
        http_attested_identity_mode(),
        HttpIdentityMode::Advisory,
        "typo → advisory (never silently off)"
    );
    unsafe { std::env::set_var(ENV_HTTP_ATTESTED_IDENTITY, "off") };
    assert_eq!(http_attested_identity_mode(), HttpIdentityMode::Off);
    unsafe { std::env::set_var(ENV_HTTP_ATTESTED_IDENTITY, "ENFORCE") };
    assert_eq!(
        http_attested_identity_mode(),
        HttpIdentityMode::Enforce,
        "case-insensitive"
    );
    assert_eq!(HttpIdentityMode::Enforce.as_str(), "enforce");
    unsafe { std::env::remove_var(ENV_HTTP_ATTESTED_IDENTITY) };
}
