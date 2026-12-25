// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! D1.6 (#987) parity tests for the Pillar-1 `memory_signal_*` tools.
use super::*;

#[test]
fn signal_send_tool_metadata() {
    assert_eq!(SignalSendTool::name(), "memory_signal_send");
    assert_eq!(SignalSendTool::family(), "power");
    assert!(!SignalSendTool::description().is_empty());
    assert!(!SignalSendTool::docs().is_empty());
}

#[test]
fn signal_read_tool_metadata() {
    assert_eq!(SignalReadTool::name(), "memory_signal_read");
    assert_eq!(SignalReadTool::family(), "power");
    assert!(!SignalReadTool::description().is_empty());
    assert!(!SignalReadTool::docs().is_empty());
}

#[test]
fn signal_inbox_tool_metadata() {
    assert_eq!(SignalInboxTool::name(), "memory_signal_inbox");
    assert_eq!(SignalInboxTool::family(), "power");
    assert!(!SignalInboxTool::description().is_empty());
    assert!(!SignalInboxTool::docs().is_empty());
}

#[test]
fn signal_thread_tool_metadata() {
    assert_eq!(SignalThreadTool::name(), "memory_signal_thread");
    assert_eq!(SignalThreadTool::family(), "power");
    assert!(!SignalThreadTool::description().is_empty());
    assert!(!SignalThreadTool::docs().is_empty());
}

#[test]
fn signal_ack_tool_metadata() {
    assert_eq!(SignalAckTool::name(), "memory_signal_ack");
    assert_eq!(SignalAckTool::family(), "power");
    assert!(!SignalAckTool::description().is_empty());
    assert!(!SignalAckTool::docs().is_empty());
}

#[test]
fn signal_send_schema_requires_core_fields() {
    let schema = SignalSendTool::input_schema();
    let obj = schema.as_object().expect("schema is an object");
    assert!(
        obj.contains_key("properties"),
        "schema must advertise properties"
    );
    let required = obj
        .get("required")
        .and_then(Value::as_array)
        .expect("required is an array");
    let required_names: Vec<&str> = required.iter().filter_map(Value::as_str).collect();
    for name in &["namespace", "subject"] {
        assert!(
            required_names.contains(name),
            "required must include {name}"
        );
    }
    assert!(
        !required_names.contains(&"from_agent"),
        "from_agent must be optional (#10786); sender identity is resolved server-side"
    );
    let props = obj
        .get("properties")
        .and_then(Value::as_object)
        .expect("properties is an object");
    assert!(
        props.contains_key("from_agent"),
        "from_agent stays advertised as optional for wire compatibility"
    );
}
