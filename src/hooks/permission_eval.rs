// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L4 adapter wiring [`HookDecision`] slices into L1
//! [`crate::governance::Permissions`] (`#10749` Wave 5-2).
//!
//! Keeps `HookDecision` (and its `#2427` contract docs + coverage) untouched in
//! `src/hooks/decision.rs` while removing the upward `governance -> hooks`
//! import from `src/governance/mod.rs`.

use crate::config::PermissionsMode;
use crate::governance::{Decision, PermissionContext, PermissionRule, Permissions};
use crate::hooks::decision::HookDecision;

fn hook_decision_to_outcome(decision: &HookDecision) -> Decision {
    match decision {
        HookDecision::Allow => Decision::Allow,
        HookDecision::Modify(payload) => Decision::Modify(payload.delta.clone()),
        HookDecision::Deny { reason, .. } => Decision::Deny(reason.clone()),
        HookDecision::AskUser { prompt, .. } => Decision::Ask(prompt.clone()),
    }
}

impl Permissions {
    /// Evaluate the full permission pipeline against active rules, active mode,
    /// and any hook chain decisions.
    #[must_use]
    pub fn evaluate(ctx: &PermissionContext, hook_decisions: &[HookDecision]) -> Decision {
        if hook_decisions.is_empty() {
            return Self::evaluate_outcomes(ctx, &[]);
        }
        let outcomes: Vec<Decision> = hook_decisions
            .iter()
            .map(hook_decision_to_outcome)
            .collect();
        Self::evaluate_outcomes(ctx, &outcomes)
    }

    /// Same as [`Permissions::evaluate`] with explicit rule list and mode.
    #[must_use]
    pub fn evaluate_with(
        ctx: &PermissionContext,
        hook_decisions: &[HookDecision],
        rules: &[PermissionRule],
        mode: PermissionsMode,
    ) -> Decision {
        if hook_decisions.is_empty() {
            return Self::evaluate_outcomes_with(ctx, &[], rules, mode);
        }
        let outcomes: Vec<Decision> = hook_decisions
            .iter()
            .map(hook_decision_to_outcome)
            .collect();
        Self::evaluate_outcomes_with(ctx, &outcomes, rules, mode)
    }
}
