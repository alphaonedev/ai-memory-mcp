// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared K9 governance decision type and tracing-target constants.
//!
//! Leaf submodule extracted from `src/governance/mod.rs` so `capability` and
//! sibling governance modules can import [`Decision`] and the tracing targets
//! without creating an upward import cycle to `governance/mod.rs`. All items
//! are re-exported from `crate::governance`.

pub(super) use crate::models::memory_delta::MemoryDelta;

/// Tracing target for governance-gate log lines (#1558 tracing-target
/// SSOT). Distinct from the `governance` Family taxonomy name and the
/// `metadata.governance` key (`crate::META_KEY_GOVERNANCE`).
pub(crate) const GOVERNANCE_TRACE_TARGET: &str = "governance";

/// Tracing target for the substrate ADMISSION gate
/// (`crate::storage::enforce_governance` and its postgres
/// `enforce_governance_action` twin). Distinct from
/// [`GOVERNANCE_TRACE_TARGET`] (the rules-engine / wire-point target);
/// named here as ONE const so the two backends cannot drift and the
/// string is not scattered (pm-v3.1 no-scattered-literals discipline).
pub const GOVERNANCE_GATE_TRACE_TARGET: &str = "ai_memory::governance";

/// #3818 - `tracing` target for rule-engine / audit-emission events
/// (the `governance.check` suppression under record-stop, inert-matcher
/// errors). Named once here so the literal is not duplicated across call
/// sites (pm-v3.1 hardcoded-literal ratchet).
pub(crate) const GOVERNANCE_RULES_TRACE_TARGET: &str = "governance.rules";

/// The four-shape outcome of [`super::Permissions::evaluate`]. Mirrors the
/// G4 [`crate::hooks::decision::HookDecision`] vocabulary so callers wire one
/// decision type into all five op paths regardless of which source produced the
/// outcome.
///
/// `Modify` carries a [`MemoryDelta`] — the same payload type the
/// hook chain composes. Rules in K9 cannot return Modify (only
/// Allow / Deny / Ask); only hook chains can.
///
/// `Ask` carries the prompt text that should be surfaced to the
/// operator (or queued in the K10 approval pipeline). The runtime
/// promotion of Ask under [`crate::config::PermissionsMode::Enforce`] turns
/// this into Deny so callers don't accidentally approve under strict
/// mode.
///
/// # Disambiguation (issue #970)
///
/// The codebase has five enums named `Decision`. They model
/// different domain outputs and are NOT substitutable:
///
/// - [`Decision`] (this enum) — K9 four-shape pipeline output
///   (rules + hooks + mode promotion combined).
/// - [`super::RuleDecision`] — narrower three-shape TOML rule-row
///   decision (no `Modify`; rules can't rewrite a payload).
/// - [`crate::governance::agent_action::Decision`] — three-shape
///   external-action engine output (`Allow` / `Refuse{rule_id,
///   reason}` / `Warn{rule_id, reason}`); narrower again, with a
///   structured refusal payload instead of a string.
/// - [`crate::models::GovernanceDecision`] — three-shape substrate
///   governance output (`Allow` / `Deny(GovernanceRefusal)` /
///   `Pending(String)`); carries a typed refusal envelope.
/// - [`crate::approvals::Decision`] — two-shape operator submission
///   verdict (`Approve` / `Deny`) for the K10 transports.
///
/// Each enum's variant set is locked to its column / wire contract;
/// see `docs/internal/enum-proliferation-audit-970.md`.
// #969 — `PartialEq` derived. Pre-#969 hand-rolled because the
// inner `MemoryDelta` of `Modify` was thought to lack a usable
// equality; in fact `serde_json::Value` derives `Eq + PartialEq + Hash`
// and `MemoryDelta` derives `PartialEq` (its `Option<f64>` blocks
// `Eq` but not `PartialEq`).
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// Allow the operation to proceed unchanged.
    Allow,
    /// Deny the operation. `reason` surfaces in the API response and
    /// the audit log.
    Deny(String),
    /// Allow the operation but apply `delta` first. Only produced by
    /// hook chains in K9; rules cannot return Modify.
    Modify(MemoryDelta),
    /// Pause and prompt the operator. Mode default decides what to
    /// do with this if no caller is wired into the K10 approval API
    /// (Enforce → Deny, Advisory/Off → Allow).
    Ask(String),
}
