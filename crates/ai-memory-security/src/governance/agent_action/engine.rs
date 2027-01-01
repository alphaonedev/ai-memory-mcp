// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unified rule-load and decision-routing engine for agent-action governance.

use std::sync::Arc;

use super::matcher::matcher_status;
use super::types::{AgentAction, Decision, MatcherStatus, Severity};
use crate::governance::rule_cache::RuleCache;
use crate::governance::rules_store::Rule;
use anyhow::{Context, Result};
use rusqlite::Connection;

// ---------------------------------------------------------------------------
// RuleEngine — unified rule-load + decision-routing core (issue #850)
// ---------------------------------------------------------------------------

/// v1.0.0 #3031 — operator-facing explanation appended to an inert blocking
/// rule's own `reason`, so the refusal names WHY it fired without a matcher.
#[must_use]
fn inert_matcher_reason(rule_reason: &str, kind: &str) -> String {
    format!(
        "{rule_reason} [#3031 fail-closed: this rule is ENABLED but its matcher could not be \
         evaluated (malformed JSON, or no field recognised for kind '{kind}'), so it can never \
         fire. A blocking rule that cannot be evaluated REFUSES rather than silently allowing. \
         Fix the matcher or disable the rule.]"
    )
}

/// Refactor Wave-2 Tier-A2 (issue #850) — unified rule engine consumed
/// by every governance entry point.
///
/// Before this refactor each of the three callsites that consult
/// `governance_rules` (the substrate `GOVERNANCE_PRE_WRITE` hook, the
/// `wire_check` agent-external hook, and the audited `check_agent_action`
/// MCP / CLI surface) duplicated the rule-load + first-refusal-wins
/// loop in its own function (`check_agent_action`,
/// `check_agent_action_no_audit`, `check_agent_action_deferred`).
/// Adding a new severity variant or matcher field meant touching three
/// near-identical loops. The `RuleEngine` collapses the load + routing
/// logic into one place; the three legacy free functions remain as
/// thin wrappers so the public API is wire-stable. (Concretely: the
/// §22 PE-5 `escalate` severity, schema v66, was a single new arm in
/// [`RuleEngine::evaluate`] + the matching [`Decision::Escalate`]
/// translation, not three.)
///
/// `rules` holds the snapshot of enabled rules of the *target kind*
/// (the engine is constructed per-action, not per-table — kind-scoped
/// loading matches the existing `list_enabled_by_kind` shape and
/// preserves the signature-verification side effects in
/// [`crate::governance::rules_store::list_enabled_by_kind`]).
///
/// The combinator is **first-refusal-wins** with `warn` falling
/// through and `log` being silent — identical semantics to the
/// pre-refactor inline loops.
pub struct RuleEngine {
    /// `Arc<Vec<Rule>>` so the per-instance [`RuleCache`] (#991) can
    /// share a snapshot across many `load_for_action_cached` calls
    /// without cloning the row data. Cache miss / un-cached path
    /// wraps a fresh `Vec` in `Arc::new`; cache hits clone the
    /// `Arc` (refcount bump, no row data copy).
    rules: Arc<Vec<Rule>>,
    /// #4044 — the governance policy version `rules` were read under, in the
    /// SAME read snapshot. `Some` for every attributed load (and every cached
    /// load); `None` for the un-cached no-audit load and [`Self::from_rules`].
    /// A signed verdict names THIS version — never one read after evaluation.
    policy: Option<crate::governance::policy_version::PolicyVersion>,
}

impl RuleEngine {
    /// Construct an engine scoped to a single `AgentAction`'s kind
    /// without consulting any cache. Equivalent to
    /// `load_for_action_cached(conn, None, action)`.
    ///
    /// Reads the enabled rule rows of matching `kind` from
    /// `governance_rules` via
    /// [`crate::governance::rules_store::list_enabled_by_kind`]; the
    /// signature-verification gate (L1-6 bypass-impossibility
    /// invariant) runs inside that helper and is preserved verbatim.
    ///
    /// # Errors
    ///
    /// Propagates any SQLite error from `list_enabled_by_kind`.
    pub fn load_for_action(conn: &Connection, action: &AgentAction) -> Result<Self> {
        Self::load_for_action_cached(conn, None, action)
    }

    /// Cached variant of [`Self::load_for_action`] (#991).
    ///
    /// When `cache` is `Some`, consults the per-instance [`RuleCache`]
    /// — cache hit returns the cached `Arc<Vec<Rule>>` without
    /// re-running the SQL + Ed25519-verify path; cache miss loads via
    /// [`crate::governance::rules_store::list_enabled_by_kind`] and
    /// inserts. When `cache` is `None`, behaves exactly like
    /// [`Self::load_for_action`] (no cache consultation, fresh load).
    ///
    /// # Errors
    ///
    /// Propagates any SQLite error from `list_enabled_by_kind`.
    pub fn load_for_action_cached(
        conn: &Connection,
        cache: Option<&RuleCache>,
        action: &AgentAction,
    ) -> Result<Self> {
        let kind = action.kind();
        if let Some(c) = cache {
            let (rules, policy) = c.get_or_load_attributed(conn, kind).with_context(|| {
                format!("RuleEngine::load_for_action_cached: get_or_load({kind})")
            })?;
            return Ok(Self {
                rules,
                policy: Some(policy),
            });
        }
        let v = crate::governance::rules_store::list_enabled_by_kind(conn, kind).with_context(
            || format!("RuleEngine::load_for_action: list_enabled_by_kind({kind})"),
        )?;
        Ok(Self {
            rules: Arc::new(v),
            policy: None,
        })
    }

    /// #4044 — load the rules for `action` TOGETHER with the governance
    /// policy version they belong to, in ONE read snapshot (a cache hit
    /// returns the pair cached together). Every path that SIGNS a policy
    /// version into a verdict loads through here.
    ///
    /// # Errors
    ///
    /// Propagates any SQLite / signature-verify / canonicalisation error.
    pub fn load_for_action_attributed(
        conn: &Connection,
        cache: Option<&RuleCache>,
        action: &AgentAction,
    ) -> Result<Self> {
        let kind = action.kind();
        let (rules, policy) = if let Some(c) = cache {
            c.get_or_load_attributed(conn, kind).with_context(|| {
                format!("RuleEngine::load_for_action_attributed: get_or_load({kind})")
            })?
        } else {
            let (v, pv) =
                crate::governance::policy_version::load_rules_with_policy_version(conn, kind)
                    .with_context(|| {
                        format!("RuleEngine::load_for_action_attributed: load({kind})")
                    })?;
            (Arc::new(v), pv)
        };
        Ok(Self {
            rules,
            policy: Some(policy),
        })
    }

    /// #4044 — the policy version the loaded rules belong to (same snapshot),
    /// or `None` when the engine was not loaded attributed.
    #[must_use]
    pub fn policy_version(&self) -> Option<crate::governance::policy_version::PolicyVersion> {
        self.policy
    }

    /// Construct an engine directly from a pre-loaded rules slice.
    /// Useful for tests that want to skip the SQLite round-trip or
    /// for future callsites that already hold a cached rule list.
    #[must_use]
    pub fn from_rules(rules: Vec<Rule>) -> Self {
        Self {
            rules: Arc::new(rules),
            policy: None,
        }
    }

    /// Evaluate `action` against the loaded rules. Returns the
    /// first-refusal-wins [`Decision`].
    ///
    /// `agent_id` is unused by the matcher today but threaded through
    /// so future agent-scoped matchers (operator allow-lists, agent
    /// quotas) can consult it without an API break.
    #[must_use]
    pub fn evaluate(&self, _agent_id: &str, action: &AgentAction) -> Decision {
        let mut first_warn: Option<(String, String)> = None;
        for rule in self.rules.iter() {
            let severity = Severity::from_str(&rule.severity).unwrap_or(Severity::Log);
            match matcher_status(rule, action) {
                MatcherStatus::Applies => {}
                MatcherStatus::DoesNotApply => continue,
                MatcherStatus::Inert => {
                    // v1.0.0 #3031 — this ENABLED rule's matcher cannot be
                    // evaluated (malformed JSON, or no field its kind
                    // recognises), so the engine has no way to know whether it
                    // would have fired. Pre-fix this silently returned
                    // `Allow` — an operator-signed `refuse` rule that
                    // enforced NOTHING with no signal anywhere.
                    //
                    // FAIL CLOSED for the BLOCKING severities: a broken
                    // `refuse` / `escalate` policy blocks (degrade) rather
                    // than permits (corrupt-by-omission). `warn` / `log` are
                    // non-blocking by definition, so an inert one is reported
                    // loudly and otherwise skipped — upgrading them to a block
                    // would invent an enforcement the operator never asked
                    // for.
                    tracing::error!(
                        target: "governance.rules",
                        rule_id = %rule.id,
                        kind = %rule.kind,
                        severity = %rule.severity,
                        attest_level = %rule.attest_level,
                        "governance rule {} is ENABLED but its matcher is INERT (malformed \
                         JSON, or no field recognised for kind '{}') — it can never fire. \
                         #3031: a blocking (refuse/escalate) inert rule now REFUSES the \
                         action instead of silently allowing it. Fix the matcher \
                         (`ai-memory rules add` validates the per-kind schema at write \
                         time) or `ai-memory rules disable {}`.",
                        rule.id,
                        rule.kind,
                        rule.id,
                    );
                    let step =
                        ai_memory_core::trust_kernel::governance_rules::evaluate_agent_action_step(
                            ai_memory_core::trust_kernel::governance_rules::RuleMatcherStatusKind::Inert,
                            match severity {
                                Severity::Refuse => ai_memory_core::trust_kernel::governance_rules::RuleSeverityKind::Refuse,
                                Severity::Escalate => ai_memory_core::trust_kernel::governance_rules::RuleSeverityKind::Escalate,
                                Severity::Warn => ai_memory_core::trust_kernel::governance_rules::RuleSeverityKind::Warn,
                                Severity::Log => ai_memory_core::trust_kernel::governance_rules::RuleSeverityKind::Log,
                            },
                        );
                    match step {
                        ai_memory_core::trust_kernel::governance_rules::AgentActionStepOutcome::Refuse => {
                            return Decision::Refuse {
                                rule_id: rule.id.clone(),
                                reason: inert_matcher_reason(&rule.reason, &rule.kind),
                            };
                        }
                        ai_memory_core::trust_kernel::governance_rules::AgentActionStepOutcome::Escalate => {
                            return Decision::Escalate {
                                rule_id: rule.id.clone(),
                                reason: inert_matcher_reason(&rule.reason, &rule.kind),
                            };
                        }
                        ai_memory_core::trust_kernel::governance_rules::AgentActionStepOutcome::Warn
                        | ai_memory_core::trust_kernel::governance_rules::AgentActionStepOutcome::Continue => {
                            continue;
                        }
                    }
                }
            }
            match severity {
                Severity::Refuse => {
                    return Decision::Refuse {
                        rule_id: rule.id.clone(),
                        reason: rule.reason.clone(),
                    };
                }
                Severity::Escalate => {
                    // §22 PE-5 — a matched `escalate` rule pauses the
                    // action for human review. Returns immediately
                    // (escalation-wins, mirroring refusal-wins); the
                    // verdict fails closed via `is_allowed() == false`.
                    return Decision::Escalate {
                        rule_id: rule.id.clone(),
                        reason: rule.reason.clone(),
                    };
                }
                Severity::Warn => {
                    if first_warn.is_none() {
                        first_warn = Some((rule.id.clone(), rule.reason.clone()));
                    }
                }
                Severity::Log => {
                    // Log-only: silent in the engine. Audited entry
                    // points still emit the final decision's signed
                    // event below; per-log emission would amplify.
                }
            }
        }
        match first_warn {
            Some((rule_id, reason)) => Decision::Warn { rule_id, reason },
            None => Decision::Allow,
        }
    }

    /// Borrow the loaded rule slice. Used by [`count_matching_rules`]
    /// and by tests that want to assert load-side behaviour without
    /// running the matcher.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }
}
