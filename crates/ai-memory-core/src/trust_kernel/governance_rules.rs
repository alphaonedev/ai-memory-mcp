// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 14 (`#10874` / `#3031` / H8): Pure Governance Permission Combiner
//! (Deny-First + H8 Namespace-Rewrite Anti-Escalation) and Agent-Action
//! Inert-Matcher Fail-Closed Kernel.
//!
//! Called directly by `ai-memory-security::governance::mod` and
//! `ai-memory-security::governance::agent_action::engine`.

/// Outcome of combining declarative permission rules and hook decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GovCombinedOutcome {
    /// Operation permitted unmodified.
    Allow,
    /// Operation permitted with composed hook delta (survived H8 destination check).
    Modify,
    /// Operation refused (rule deny, hook deny, or H8 destination-namespace deny).
    Deny,
}

/// Pure deny-first + H8 namespace-laundering-proof governance combiner:
/// 1. `mode_off` short-circuits to `Allow`.
/// 2. `any_rule_deny || any_hook_deny` ALWAYS returns `Deny` (overrides `Modify`/`Allow`).
/// 3. If `has_modify`:
///    - If `ns_changed && dest_rule_deny` -> ALWAYS returns `Deny` (H8 anti-escalation).
///    - Otherwise returns `Modify`.
/// 4. Otherwise returns `Allow`.
#[must_use]
pub const fn combine_governance_decisions(
    mode_off: bool,
    any_rule_deny: bool,
    any_hook_deny: bool,
    has_modify: bool,
    ns_changed: bool,
    dest_rule_deny: bool,
) -> GovCombinedOutcome {
    if mode_off {
        return GovCombinedOutcome::Allow;
    }
    if any_rule_deny || any_hook_deny {
        return GovCombinedOutcome::Deny;
    }
    if has_modify {
        if ns_changed && dest_rule_deny {
            return GovCombinedOutcome::Deny;
        }
        return GovCombinedOutcome::Modify;
    }
    GovCombinedOutcome::Allow
}

/// Rule matcher evaluation status mirroring `agent_action::engine::MatcherStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleMatcherStatusKind {
    /// Rule matcher evaluated and matched the action.
    Applies,
    /// Rule matcher evaluated and did not match.
    DoesNotApply,
    /// Enabled rule matcher is malformed / has no recognized fields (`#3031`).
    Inert,
}

/// Rule severity mirroring `agent_action::Severity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSeverityKind {
    /// Hard refusal (blocking).
    Refuse,
    /// Escalate for human review (blocking).
    Escalate,
    /// Advisory warning (non-blocking).
    Warn,
    /// Audit log only (non-blocking).
    Log,
}

/// Action taken by `RuleEngine::evaluate` on one rule (`#3031`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentActionStepOutcome {
    /// Immediately refuse the action.
    Refuse,
    /// Immediately escalate the action for human approval.
    Escalate,
    /// Record warning and continue evaluating remaining rules.
    Warn,
    /// Skip / continue to next rule.
    Continue,
}

/// Pure `#3031` agent-action rule step:
/// - `DoesNotApply` -> ALWAYS `Continue`.
/// - `Inert` with blocking severity (`Refuse` / `Escalate`) -> ALWAYS fails
///   closed (`Refuse` / `Escalate`), NEVER silently allowed (`#3031`).
/// - `Inert` with non-blocking severity (`Warn` / `Log`) -> `Continue`.
/// - `Applies` -> dispatches exact severity (`Refuse`, `Escalate`, `Warn`, `Continue`).
#[must_use]
pub const fn evaluate_agent_action_step(
    status: RuleMatcherStatusKind,
    severity: RuleSeverityKind,
) -> AgentActionStepOutcome {
    match status {
        RuleMatcherStatusKind::DoesNotApply => AgentActionStepOutcome::Continue,
        RuleMatcherStatusKind::Inert => match severity {
            RuleSeverityKind::Refuse => AgentActionStepOutcome::Refuse,
            RuleSeverityKind::Escalate => AgentActionStepOutcome::Escalate,
            RuleSeverityKind::Warn | RuleSeverityKind::Log => AgentActionStepOutcome::Continue,
        },
        RuleMatcherStatusKind::Applies => match severity {
            RuleSeverityKind::Refuse => AgentActionStepOutcome::Refuse,
            RuleSeverityKind::Escalate => AgentActionStepOutcome::Escalate,
            RuleSeverityKind::Warn => AgentActionStepOutcome::Warn,
            RuleSeverityKind::Log => AgentActionStepOutcome::Continue,
        },
    }
}
