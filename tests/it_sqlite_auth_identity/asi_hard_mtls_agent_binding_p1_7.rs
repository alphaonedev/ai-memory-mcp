// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Own-process integration test (#3475) proving `asi-hard` pins
//! `AI_MEMORY_MTLS_AGENT_BINDING=enforce` (`KNOBS` 31 -> 32) and refuses any
//! loosening or invalid token (`off`, `warn`, `""`, `enforc`).
//!
//! Kept in its own integration test binary so process-global `std::env::set_var`
//! mutations never race against lib-test readers.

// consolidated: promoted inner attribute to parent module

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
        PINNED_KNOB_COUNT, 32,
        "KNOBS must hold 32 entries after pinning AI_MEMORY_MTLS_AGENT_BINDING"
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
        let raw = std::env::var(MTLS_AGENT_BINDING_ENV).expect("pinned in env");
        assert_eq!(
            AgentBindingMode::resolve(Some(&raw), true).expect("live parse"),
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
        let below = asi_hard_below_floor();
        assert!(
            below.iter().any(|(e, _, _)| *e == MTLS_AGENT_BINDING_ENV),
            "asi_hard_below_floor must report {bad:?}"
        );
    }
}
