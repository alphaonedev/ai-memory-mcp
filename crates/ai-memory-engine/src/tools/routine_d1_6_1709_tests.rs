// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! D1.6 (#987) parity tests for the Pillar-1 `memory_routine_*` tools.
use super::*;

#[test]
fn routine_create_tool_metadata() {
    assert_eq!(RoutineCreateTool::name(), "memory_routine_create");
    assert_eq!(RoutineCreateTool::family(), "power");
    assert!(!RoutineCreateTool::description().is_empty());
    assert!(!RoutineCreateTool::docs().is_empty());
}

#[test]
fn routine_freeze_tool_metadata() {
    assert_eq!(RoutineFreezeTool::name(), "memory_routine_freeze");
    assert_eq!(RoutineFreezeTool::family(), "power");
    assert!(!RoutineFreezeTool::description().is_empty());
    assert!(!RoutineFreezeTool::docs().is_empty());
}

#[test]
fn routine_run_tool_metadata() {
    assert_eq!(RoutineRunTool::name(), "memory_routine_run");
    assert_eq!(RoutineRunTool::family(), "power");
    assert!(!RoutineRunTool::description().is_empty());
    assert!(!RoutineRunTool::docs().is_empty());
}

#[test]
fn routine_status_tool_metadata() {
    assert_eq!(RoutineStatusTool::name(), "memory_routine_status");
    assert_eq!(RoutineStatusTool::family(), "power");
    assert!(!RoutineStatusTool::description().is_empty());
    assert!(!RoutineStatusTool::docs().is_empty());
}

#[test]
fn routine_list_tool_metadata() {
    assert_eq!(RoutineListTool::name(), "memory_routine_list");
    assert_eq!(RoutineListTool::family(), "power");
    assert!(!RoutineListTool::description().is_empty());
    assert!(!RoutineListTool::docs().is_empty());
}

#[test]
fn routine_create_schema_requires_core_fields() {
    let schema = RoutineCreateTool::input_schema();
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
    for name in &["namespace", "name"] {
        assert!(
            required_names.contains(name),
            "required must include {name}"
        );
    }
}
