// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for [`super::McpPreCompactionGate`].

use super::*;

#[test]
fn mcp_pre_compaction_gate_matches_consult_pre_event_gate() {
    // Without mutating the process-global OnceLock (which cannot be reset
    // across sibling lib tests), confirm McpPreCompactionGate produces the
    // exact same verdict as consult_pre_event_gate(HookEvent::PreCompaction, ..).
    let ns = vec!["ns".to_string()];
    let payload = serde_json::json!({ "pass": "consolidation" });
    let direct = consult_pre_event_gate(
        crate::hooks::events::HookEvent::PreCompaction,
        ns.clone(),
        payload.clone(),
    );
    let via_trait = pre_compaction_gate()
        .check(&ns, &payload)
        .map_err(|e| e.to_string());
    assert_eq!(via_trait, direct);
    if !pre_event_gate_installed() {
        assert_eq!(via_trait, Ok(()));
    }
}
