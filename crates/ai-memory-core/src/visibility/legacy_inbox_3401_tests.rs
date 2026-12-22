// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use serde_json::json;

#[test]
fn legacy_recipient_is_bound_to_namespace_and_cannot_override_target_3401() {
    let mut memory = Memory {
        namespace: "_messages/ai:recipient".into(),
        metadata: json!({"agent_id": "ai:sender", "recipient_agent_id": "ai:recipient"}),
        ..Default::default()
    };
    assert!(is_visible_to_caller(&memory, "ai:recipient"));
    assert!(!is_visible_to_caller(&memory, "ai:other"));
    assert!(!is_readable_on_query(&memory, Some("ai:recipient"), None));
    assert!(is_readable_on_query(
        &memory,
        Some("ai:recipient"),
        Some("_inbox/ai:recipient")
    ));
    memory.namespace = "ordinary".into();
    assert!(!is_visible_to_caller(&memory, "ai:recipient"));
    memory.namespace = "_messages/ai:recipient".into();
    memory.metadata[crate::META_KEY_TARGET_AGENT_ID] = json!("ai:other");
    assert!(!is_visible_to_caller(&memory, "ai:recipient"));
}
