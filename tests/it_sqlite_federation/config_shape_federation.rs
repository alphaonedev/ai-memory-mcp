// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::config::shape::tests` and
//! `ai_memory::config::shape::detector::tests` (#10749 Phase 3c):
//! tests referencing `federation::*`.

use ai_memory::config::AppConfig;
use ai_memory::config::shape::{
    DeploymentSection, DeploymentShape, detector, enforce_at_boot_pre_runtime,
    evaluate_quarantine_unattributed,
};

fn run_isolated_child_or_spawn(exact_path: &str) -> bool {
    crate::isolated_child::run_isolated_child_or_spawn(
        exact_path,
        "shape-fed-child-",
        crate::isolated_child::DEFAULT_CHILD_TIMEOUT,
        "1 passed; 0 failed",
    )
}

fn cfg_with(shape: Option<DeploymentShape>, at_rest: Option<bool>) -> AppConfig {
    AppConfig {
        deployment: shape.map(|s| DeploymentSection { shape: Some(s) }),
        encryption: at_rest.map(|v| ai_memory::config::EncryptionSection { at_rest: Some(v) }),
        ..AppConfig::default()
    }
}

#[test]
fn quarantine_unattributed_floor_and_receive_reader_agree_on_every_token_2967() {
    if run_isolated_child_or_spawn(
        "config_shape_federation::quarantine_unattributed_floor_and_receive_reader_agree_on_every_token_2967",
    ) {
        return;
    }
    let env = ai_memory::models::security_floor_flags::FED_QUARANTINE_UNATTRIBUTED_ENV;
    let tokens = [
        "true", "TRUE", "True", "1", "yes", "YES", " On ", "on", "off", "0", "false", "FALSE",
        "no", "", "garbage",
    ];
    for token in tokens {
        // SAFETY: env-isolated child process, single test thread.
        unsafe { std::env::set_var(env, token) };
        let reader_on = ai_memory::federation::receive_auth::quarantine_unattributed_enabled();
        for shape in [DeploymentShape::Federated, DeploymentShape::Hive] {
            let shape_accepts = match evaluate_quarantine_unattributed(shape, Some(token)) {
                Ok(pin) => {
                    assert_eq!(
                        pin, None,
                        "{shape} {token:?}: a set value is never re-pinned"
                    );
                    true
                }
                Err(_) => false,
            };
            assert_eq!(
                shape_accepts, reader_on,
                "{shape} {token:?}: shape floor and receive reader disagree"
            );
        }
        assert_eq!(
            ai_memory::security_profile::is_truthy_for_test(token),
            reader_on,
            "{token:?}: asi-hard floor and receive reader disagree"
        );
    }
    // SAFETY: env-isolated child process, single test thread.
    unsafe {
        std::env::remove_var(env);
        std::env::remove_var(ai_memory::security_profile::ENV_SECURITY_PROFILE);
    }
    let cfg = cfg_with(Some(DeploymentShape::Federated), None);
    enforce_at_boot_pre_runtime(&cfg).unwrap();
    let policy = ai_memory::effective_policy::EffectivePolicy::resolve(
        &cfg,
        &ai_memory::effective_policy::EnvSnapshot::from_process(),
    )
    .unwrap();
    assert!(std::env::var(env).is_err());
    ai_memory::effective_policy::with_effective_policy(policy, || {
        assert!(ai_memory::federation::receive_auth::quarantine_unattributed_enabled());
    });
}

#[test]
fn unobservable_is_never_absent_3700() {
    let peers = ai_memory::federation::peer_posture::observe(None);
    let r = detector::observe(None, &peers);
    for name in [
        detector::SIGNAL_OUTBOUND_PEERS,
        detector::SIGNAL_LISTENER_MTLS,
        detector::SIGNAL_MCP_FEDERATION_FORWARD,
        detector::SIGNAL_MONITORING_PEERS,
        detector::SIGNAL_WAKE_HUB,
        detector::SIGNAL_AGENT_REGISTRY,
    ] {
        let s = r.signals.iter().find(|s| s.name == name).unwrap();
        assert_eq!(s.state, detector::SignalState::Unobservable, "{name}");
    }
    assert!(r.unobservable().contains(&detector::SIGNAL_AGENT_REGISTRY));
}
