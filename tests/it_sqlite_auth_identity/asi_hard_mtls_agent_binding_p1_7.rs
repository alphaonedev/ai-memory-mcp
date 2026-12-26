// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Own-process integration test (#3475) proving `asi-hard` pins
//! `AI_MEMORY_MTLS_AGENT_BINDING=enforce` (`KNOBS` 31 -> 32) and refuses any
//! loosening or invalid token (`off`, `warn`, `""`, `enforc`).
//!
//! Kept in its own integration test binary so process-global `std::env::set_var`
//! mutations never race against lib-test readers.

// consolidated: promoted inner attribute to parent module

use ai_memory::config::AppConfig;
use ai_memory::effective_policy::{EffectivePolicy, EnvSnapshot};
use ai_memory::mtls_agent_binding::{AgentBindingMode, MTLS_AGENT_BINDING_ENV};
use ai_memory::security_profile::{
    ENV_SECURITY_PROFILE, PINNED_KNOB_COUNT, PinAction, SecurityPosture, asi_hard_below_floor,
    enforce_at_boot, pinned_knobs,
};

struct EnvCleanup;

impl Drop for EnvCleanup {
    fn drop(&mut self) {
        // SAFETY: this binary contains a single `#[test]` function (no concurrent
        // test threads share this process).
        unsafe {
            std::env::remove_var(ENV_SECURITY_PROFILE);
            std::env::remove_var(MTLS_AGENT_BINDING_ENV);
        }
    }
}

/// `asi-hard` pins `AI_MEMORY_MTLS_AGENT_BINDING=enforce` (`KNOBS` 31 -> 32)
/// and refuses any loosening or invalid token (`off`, `warn`, `""`, `enforc`).
#[test]
fn asi_hard_pins_mtls_agent_binding_enforce_and_refuses_downgrade() {
    assert_eq!(
        PINNED_KNOB_COUNT, 41,
        "KNOBS must hold 41 entries after pinning the 7 STD5-P1-5 hatches + 2 STD5-P2-12 knobs (#10830)"
    );
    assert!(
        pinned_knobs()
            .iter()
            .any(|(e, v)| *e == MTLS_AGENT_BINDING_ENV && *v == "enforce"),
        "asi-hard must pin AI_MEMORY_MTLS_AGENT_BINDING=enforce"
    );

    // Unset -> pinned to enforce.
    {
        let _cleanup = EnvCleanup;
        // SAFETY: single-test integration binary; no other test thread exists.
        unsafe {
            std::env::remove_var(MTLS_AGENT_BINDING_ENV);
            std::env::set_var(ENV_SECURITY_PROFILE, "asi-hard");
        }
        let (posture, reports) = enforce_at_boot().expect("asi-hard pins unset knob");
        assert_eq!(posture, SecurityPosture::AsiHard);
        assert!(
            reports.iter().any(|r| {
                r.env == MTLS_AGENT_BINDING_ENV
                    && r.effective == "enforce"
                    && r.action == PinAction::PinnedFromUnset
            }),
            "MTLS_AGENT_BINDING must be pinned from unset"
        );
        // #10749: pinning lives in EffectivePolicy's virtual overlay, never mutating std::env.
        assert!(
            std::env::var(MTLS_AGENT_BINDING_ENV).is_err(),
            "asi-hard must not mutate process env for MTLS_AGENT_BINDING"
        );
        let policy = EffectivePolicy::resolve(&AppConfig::default(), &EnvSnapshot::from_process())
            .expect("EffectivePolicy resolves asi-hard cleanly");
        assert_eq!(
            policy.effective_env(MTLS_AGENT_BINDING_ENV),
            Some("enforce")
        );
        assert_eq!(policy.mtls_agent_binding_raw.as_deref(), Some("enforce"));
        assert_eq!(
            AgentBindingMode::resolve(policy.mtls_agent_binding_raw.as_deref(), true)
                .expect("live parse"),
            AgentBindingMode::Enforce
        );
    }

    // Explicit downgrades & typos must refuse boot and appear in asi_hard_below_floor.
    for bad in ["off", "warn", "WARN", "", "enforc"] {
        let _cleanup = EnvCleanup;
        // SAFETY: single-test integration binary; no other test thread exists.
        unsafe {
            std::env::set_var(ENV_SECURITY_PROFILE, "asi-hard");
            std::env::set_var(MTLS_AGENT_BINDING_ENV, bad);
        }
        let err = enforce_at_boot().unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("asi-hard") && msg.contains(MTLS_AGENT_BINDING_ENV),
            "refusal for {bad:?} must name posture and knob: {msg}"
        );
        let ep_err = EffectivePolicy::resolve(&AppConfig::default(), &EnvSnapshot::from_process())
            .unwrap_err();
        assert_eq!(
            ep_err.to_string(),
            msg,
            "EffectivePolicy::resolve and enforce_at_boot refusal must match for {bad:?}"
        );
        let below = asi_hard_below_floor();
        assert!(
            below.iter().any(|(e, _, _)| *e == MTLS_AGENT_BINDING_ENV),
            "asi_hard_below_floor must report {bad:?}"
        );
    }
}
