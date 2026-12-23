// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Root-crate `inbound_taint` test needing `crate::handlers::federation_receive`.

#[cfg(test)]
mod tests {
    use crate::models::{LifecycleState, Memory};

    fn test_mem(id: &str, ns: &str, state: LifecycleState) -> Memory {
        Memory {
            id: id.to_string(),
            namespace: ns.to_string(),
            title: id.to_string(),
            content: "content".to_string(),
            lifecycle_state: state,
            ..Default::default()
        }
    }

    #[test]
    fn g04_pull_quarantine_applies_to_authorless_under_staged_rollout() {
        let mut mem = test_mem("m-g04-pull", "ns/g04", LifecycleState::Open);
        mem.metadata = serde_json::json!({ "attest_level": "agent_attested" });
        // Strict default: refused fail-closed.
        assert!(
            !crate::handlers::federation_receive::attest_inbound_pull_memory_with_policy_for_test(
                &mut mem, None, true
            )
        );
        // Staged rollout: downgraded to claimed, then quarantined when knob is on.
        assert!(
            crate::handlers::federation_receive::attest_inbound_pull_memory_with_policy_for_test(
                &mut mem, None, false
            )
        );
        crate::handlers::federation_receive::maybe_quarantine_unattributed_for_test(&mut mem, true);
        assert_eq!(mem.lifecycle_state, LifecycleState::Quarantined);
    }
}
