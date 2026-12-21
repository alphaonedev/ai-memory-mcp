// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 process hook slot for the pre-governance decision gate (#1885 / #10749).
//!
//! Installed synchronously inside `mcp::governance_gates::set_pre_event_enforce_gate`
//! BEFORE `PRE_EVENT_ENFORCE_GATE` is populated (both `daemon_runtime::serve` and
//! `install_pre_event_enforce_gate_for_tests` funnel through that single setter).
//! When no enforcement gate is installed, the MCP gate itself is a no-op `Ok(())`,
//! so an unset hook preserves exact fail-closed parity with zero upward edge from
//! `store` (L3) to `mcp` (L5).

use std::sync::OnceLock;

/// Function signature matching `mcp::governance_gates::consult_pre_governance_decision_gate`
/// (uses `Box<str>` to stay under the QUAL-7 `Result<(), String>` ceiling).
pub(crate) type PreGovDecisionHook = fn(&str, &str, &str, Option<&str>) -> Result<(), Box<str>>;

static PRE_GOV_DECISION_HOOK: OnceLock<PreGovDecisionHook> = OnceLock::new();

/// Register the pre-governance decision gate callback (first-writer-wins).
pub(crate) fn set_pre_gov_decision_hook(hook: PreGovDecisionHook) {
    let _ = PRE_GOV_DECISION_HOOK.set(hook);
}

/// Consult the installed pre-governance decision gate, or `Ok(())` when no
/// enforcement gate is installed (matching `mcp::governance_gates`).
///
/// # Errors
///
/// Propagates the installed gate's refusal string when enforced and denied.
pub(crate) fn consult_pre_governance_decision_gate(
    namespace: &str,
    action: &str,
    agent_id: &str,
    memory_id: Option<&str>,
) -> Result<(), Box<str>> {
    let Some(hook) = PRE_GOV_DECISION_HOOK.get() else {
        return Ok(());
    };
    hook(namespace, action, agent_id, memory_id)
}
