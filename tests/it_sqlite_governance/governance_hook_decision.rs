// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::governance::tests` (#10749 Phase 3c):
//! tests referencing `hooks::decision::{HookDecision, ModifyPayload}`.

use ai_memory::config::PermissionsMode;
use ai_memory::governance::{
    Decision, Op, PermissionContext, PermissionRule, Permissions, RuleDecision,
};
use ai_memory::hooks::decision::{HookDecision, ModifyPayload};
use ai_memory::models::memory_delta::MemoryDelta;

fn ctx(op: Op, ns: &str, agent: &str) -> PermissionContext {
    PermissionContext {
        op,
        namespace: ns.to_string(),
        agent_id: agent.to_string(),
        payload: serde_json::Value::Null,
    }
}

fn rule(ns_pat: &str, op: &str, agent_pat: &str, dec: RuleDecision) -> PermissionRule {
    PermissionRule {
        namespace_pattern: ns_pat.to_string(),
        op: op.to_string(),
        agent_pattern: agent_pat.to_string(),
        decision: dec,
        reason: Some(format!("test:{ns_pat}/{op}/{agent_pat}")),
    }
}

#[test]
fn hook_deny_propagates_through_pipeline() {
    let hook_decisions = vec![HookDecision::Deny {
        reason: "hook said no".into(),
        code: 403,
    }];
    let d = ai_memory::hooks::permission_eval::evaluate_permissions_with(
        &ctx(Op::MemoryStore, "public/blog", "ai:claude"),
        &hook_decisions,
        &[],
        PermissionsMode::Enforce,
    );
    match d {
        Decision::Deny(reason) => assert!(reason.contains("hook said no")),
        other => panic!("expected Deny, got {other:?}"),
    }
}

#[test]
fn hook_modify_composes_into_decision() {
    let delta = MemoryDelta {
        tags: Some(vec!["hooked".into()]),
        ..Default::default()
    };
    let hook_decisions = vec![HookDecision::Modify(ModifyPayload { delta })];
    let d = ai_memory::hooks::permission_eval::evaluate_permissions_with(
        &ctx(Op::MemoryStore, "public/blog", "ai:claude"),
        &hook_decisions,
        &[],
        PermissionsMode::Enforce,
    );
    match d {
        Decision::Modify(delta) => {
            assert_eq!(delta.tags.as_deref(), Some(&["hooked".to_string()][..]));
        }
        other => panic!("expected Modify, got {other:?}"),
    }
}

#[test]
fn hook_modify_namespace_escalation_rejected_when_destination_denied() {
    let delta = MemoryDelta {
        namespace: Some("secrets/api".into()),
        ..Default::default()
    };
    let hook_decisions = vec![HookDecision::Modify(ModifyPayload { delta })];
    let r = rule("secrets/**", "memory_store", "*", RuleDecision::Deny);
    let d = ai_memory::hooks::permission_eval::evaluate_permissions_with(
        &ctx(Op::MemoryStore, "public/blog", "ai:claude"),
        &hook_decisions,
        &[r],
        PermissionsMode::Enforce,
    );
    match d {
        Decision::Deny(reason) => {
            assert!(
                reason.contains("namespace escalation rejected"),
                "expected escalation rejection: {reason}"
            );
        }
        other => panic!("expected Deny, got {other:?}"),
    }
}

#[test]
fn hook_modify_namespace_change_to_allowed_passes() {
    let delta = MemoryDelta {
        namespace: Some("public/wiki".into()),
        ..Default::default()
    };
    let hook_decisions = vec![HookDecision::Modify(ModifyPayload { delta })];
    let r = rule("public/**", "memory_store", "*", RuleDecision::Allow);
    let d = ai_memory::hooks::permission_eval::evaluate_permissions_with(
        &ctx(Op::MemoryStore, "public/blog", "ai:claude"),
        &hook_decisions,
        &[r],
        PermissionsMode::Enforce,
    );
    match d {
        Decision::Modify(_) => {}
        other => panic!("expected Modify, got {other:?}"),
    }
}

#[test]
fn hook_askuser_under_advisory_mode_surfaces_ask() {
    let hook_decisions = vec![HookDecision::AskUser {
        prompt: "Please confirm".into(),
        options: vec!["yes".into(), "no".into()],
        default: Some("no".into()),
    }];
    let d = ai_memory::hooks::permission_eval::evaluate_permissions_with(
        &ctx(Op::MemoryStore, "public/blog", "ai:claude"),
        &hook_decisions,
        &[],
        PermissionsMode::Advisory,
    );
    match d {
        Decision::Ask(prompt) => assert!(prompt.contains("Please confirm")),
        other => panic!("expected Ask, got {other:?}"),
    }
}

#[test]
fn hook_allow_alone_short_circuits_to_allow() {
    let hook_decisions = vec![HookDecision::Allow];
    let d = ai_memory::hooks::permission_eval::evaluate_permissions_with(
        &ctx(Op::MemoryStore, "public/blog", "ai:claude"),
        &hook_decisions,
        &[],
        PermissionsMode::Enforce,
    );
    assert_eq!(d, Decision::Allow);
}
