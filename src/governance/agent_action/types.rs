// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core vocabulary types and constants for agent-action governance rules.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Canonical bash-matcher field (#767 SEC-12) — shared with the CLI
/// `rules add` validation path (#1558 batch 6).
pub(crate) const MATCHER_COMMAND_SUBSTRING: &str = "command_substring";
/// Legacy matcher-field alias accepted through the rename cycle.
pub(crate) const MATCHER_COMMAND_REGEX: &str = "command_regex";

/// Wire-name for the `governance.check` event_type recorded in the
/// `signed_events` audit chain every time [`check_agent_action`]
/// runs. Audit-side dashboards filter on this string.
pub const GOVERNANCE_CHECK_EVENT_TYPE: &str = "governance.check";

/// #1558 batch 5 wave 3 — canonical [`AgentAction::kind`] wire tags.
/// One spelling per action kind; the `kind()` match arms below, the
/// CLI `rules test` payload parser, and the MCP
/// `memory_check_agent_action` argument parser all reference these
/// consts so the `governance_rules.kind` lookup vocabulary cannot
/// drift across surfaces.
pub mod action_kinds {
    /// [`AgentAction::Bash`] wire tag.
    pub const BASH: &str = "bash";
    /// [`AgentAction::FilesystemWrite`] wire tag.
    pub const FILESYSTEM_WRITE: &str = "filesystem_write";
    /// [`AgentAction::NetworkRequest`] wire tag.
    pub const NETWORK_REQUEST: &str = "network_request";
    /// [`AgentAction::ProcessSpawn`] wire tag.
    pub const PROCESS_SPAWN: &str = "process_spawn";
    /// [`AgentAction::Custom`] wire tag.
    pub const CUSTOM: &str = "custom";
    /// [`AgentAction::Read`] wire tag (PE-2 / §5.5 / #1730 — read-action
    /// gating). Distinct from the snake_case of the variant name (`read`)
    /// so the wire kind reads as an action verb consistent with the
    /// `governance_rules.kind` column the operator authors against.
    pub const READ_ACTION: &str = "read_action";
}

// ---------------------------------------------------------------------------
// AgentAction — the agent-external action vocabulary
// ---------------------------------------------------------------------------

/// One agent-external action proposed for evaluation. The harness's
/// PreToolUse hook constructs one of these from the tool input and
/// hands it to [`check_agent_action`] via MCP; the CLI's `rules
/// check` verb does the same locally.
///
/// The variant names are the canonical `kind` strings in the
/// `governance_rules.kind` column (lower_snake). Adding a new variant
/// is wire-compatible — existing rules with unknown kinds are
/// ignored by the engine, not failed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentAction {
    /// A shell command the harness is about to execute. `cwd` is the
    /// resolved working directory when the harness knows it
    /// (Bash-tool calls always carry one; one-shot dispatches may
    /// not).
    Bash {
        command: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<PathBuf>,
    },
    /// A filesystem write outside the substrate (a file create /
    /// edit / append). `byte_estimate` lets a future quota rule
    /// refuse a write that would tip a disk into ENOSPC; today it
    /// is informational.
    FilesystemWrite {
        path: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        byte_estimate: Option<u64>,
    },
    /// An outbound network request the harness is about to issue.
    /// `scheme` is the wire scheme (`https`, `http`, etc.) for
    /// future scheme-restrictive rules; the K9 pipeline never
    /// inspects this path.
    NetworkRequest {
        host: String,
        #[serde(default)]
        scheme: String,
    },
    /// A child-process spawn — `cargo build`, `npm install`,
    /// `colima delete`, etc. `binary` is the resolved program name
    /// (not the full path); `args` are the literal argv tail.
    ProcessSpawn {
        binary: String,
        #[serde(default)]
        args: Vec<String>,
    },
    /// Extension point for actions outside the four canonical kinds.
    /// `payload` is whatever shape the caller proposes; matcher
    /// rules of kind `custom` consult its `custom_kind` field plus
    /// their own JSON `matches` map. The inner field is named
    /// `custom_kind` rather than `kind` to avoid colliding with the
    /// outer `#[serde(tag = "kind")]` discriminator.
    Custom {
        custom_kind: String,
        payload: serde_json::Value,
    },
    /// v0.8.0 PE-2 (§5.5 / #697 / #1730) — a memory READ the substrate is
    /// about to serve (recall / search / list / get / session_start).
    /// Unlike the agent-EXTERNAL variants above, this is a substrate read;
    /// it is modelled here so reads route through the same rule-engine +
    /// `signed_events` audit chain as the rest of the action vocabulary.
    /// `surface` names the read entry point; `namespace` / `query` are the
    /// match dimensions a `read_action` rule can narrow on (both optional —
    /// a list/session_start read may carry neither). The `#[serde(rename)]`
    /// pins the wire tag to `read_action` (not the default snake_case
    /// `read`) to match [`action_kinds::READ_ACTION`].
    #[serde(rename = "read_action")]
    Read {
        surface: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        query: Option<String>,
    },
}

impl AgentAction {
    /// Canonical lower-snake tag used to look up rules in the
    /// `governance_rules.kind` column. Stable wire format.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            AgentAction::Bash { .. } => action_kinds::BASH,
            AgentAction::FilesystemWrite { .. } => action_kinds::FILESYSTEM_WRITE,
            AgentAction::NetworkRequest { .. } => action_kinds::NETWORK_REQUEST,
            AgentAction::ProcessSpawn { .. } => action_kinds::PROCESS_SPAWN,
            AgentAction::Custom { .. } => action_kinds::CUSTOM,
            AgentAction::Read { .. } => action_kinds::READ_ACTION,
        }
    }

    /// JSON shape suitable for `signed_events.payload_hash` input.
    /// Stable across versions: the field order is `kind` first then
    /// remaining variant fields. Used both for audit and for the
    /// canonical representation a future signature would commit to.
    ///
    /// # Errors
    ///
    /// Returns an error only if `serde_json` cannot serialize the
    /// variant — in practice never happens with the shapes here.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let val = serde_json::to_value(self)
            .context("agent_action canonical_bytes: serialize AgentAction")?;
        serde_json::to_vec(&val).context("agent_action canonical_bytes: re-serialize Value to vec")
    }
}

// ---------------------------------------------------------------------------
// Decision — the engine output
// ---------------------------------------------------------------------------

/// Outcome of [`check_agent_action`]. Mirrors the [`crate::governance::Decision`]
/// vocabulary but narrower: this engine has no `Modify` (rules can't
/// rewrite an external action) and no `Ask` (the harness path is
/// synchronous — operator-approval queueing is the K10 surface, not
/// this one).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    /// Action proceeds. No matching `refuse` rule. There may be
    /// `warn` / `log` rules that emitted to the audit chain but the
    /// caller is cleared to proceed.
    Allow,
    /// Action refused. `rule_id` names the rule whose matcher fired;
    /// `reason` is its operator-authored explanation.
    Refuse { rule_id: String, reason: String },
    /// Action proceeds with a logged warning. `rule_id` + `reason`
    /// are present for the audit row but the harness should not
    /// block.
    Warn { rule_id: String, reason: String },
    /// Action paused for severity-based human escalation (§22 PE-5).
    /// The harness routes it to a human review queue; the substrate
    /// emits + audits the verdict. `rule_id` names the firing
    /// `escalate` rule; `reason` is its operator-authored
    /// explanation. **Fails closed:** an unresolved `Escalate` does
    /// NOT permit the action ([`Decision::is_allowed`] returns
    /// `false`) — the harness MUST block until a human resolves it.
    ///
    /// `// #697 PE-5 follow-on:` queue persistence + timeout-sweep +
    /// the PE-5 profile auto-install (PE-1+PE-3+PE-4) are NOT in this
    /// verdict primitive — they are the next PE-5 unit.
    Escalate { rule_id: String, reason: String },
}

impl Decision {
    /// `true` if the decision is a refusal (`Refuse` only).
    ///
    /// Precise — does NOT cover `Escalate`. Callers that gate a
    /// proceed/block choice on "does this verdict block the action?"
    /// MUST use [`Decision::is_blocking`] (or `!is_allowed()`), not
    /// `is_refusal`, so an `Escalate` is not silently let through.
    #[must_use]
    pub fn is_refusal(&self) -> bool {
        matches!(self, Decision::Refuse { .. })
    }

    /// `true` if the decision is an escalation (`Escalate` only).
    #[must_use]
    pub fn is_escalation(&self) -> bool {
        matches!(self, Decision::Escalate { .. })
    }

    /// `true` if the decision blocks the action (`Refuse` OR
    /// `Escalate`). The load-bearing fail-closed predicate: an
    /// unresolved `Escalate` blocks exactly like a `Refuse`.
    #[must_use]
    pub fn is_blocking(&self) -> bool {
        matches!(self, Decision::Refuse { .. } | Decision::Escalate { .. })
    }

    /// `true` if the decision permits the action (Allow or Warn).
    ///
    /// Defined as an explicit allow-list (`Allow | Warn`), NOT as
    /// `!is_refusal()`, so that `Escalate` — which is neither a
    /// refusal nor permitted — fails CLOSED here. An `Escalate` that
    /// fell through to "proceed" would be a security hole (§22 PE-5).
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allow | Decision::Warn { .. })
    }
}

// ---------------------------------------------------------------------------
// Severity — the column type in `governance_rules`
// ---------------------------------------------------------------------------

/// Per-rule severity. Drives whether a matched rule blocks the
/// action (`Refuse`), emits a logged warning (`Warn`), or is silent
/// (`Log`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Refuse,
    Warn,
    Log,
    /// §22 PE-5 — a matched `escalate` rule pauses the action for
    /// severity-based human escalation. Maps to
    /// [`Decision::Escalate`], which fails closed (does NOT permit
    /// the action). Added at schema v66.
    Escalate,
}

impl Severity {
    /// Wire string for the `governance_rules.severity` column.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Refuse => "refuse",
            Severity::Warn => "warn",
            Severity::Log => "log",
            Severity::Escalate => "escalate",
        }
    }

    /// Parse from the wire string. Returns `None` on unknown values;
    /// the caller is expected to surface a clear loader error.
    #[must_use]
    pub fn from_str(s: &str) -> Option<Severity> {
        match s {
            "refuse" => Some(Severity::Refuse),
            "warn" => Some(Severity::Warn),
            "log" => Some(Severity::Log),
            "escalate" => Some(Severity::Escalate),
            _ => None,
        }
    }
}

/// v1.0.0 #3031 — the THREE distinguishable outcomes of evaluating a rule's
/// matcher against an action.
///
/// Pre-#3031 the engine collapsed all three into `false`, so an ENABLED,
/// operator-SIGNED `refuse` rule whose matcher was malformed — or carried no
/// key the rule's kind recognises (`--kind bash --matcher
/// '{"totally_bogus_key":123}'`) — silently ALLOWED every action it was
/// written to block, with nothing in `rules list` or `rules check` to show it
/// was inert. "Cannot evaluate" is not "does not match": the first is a
/// broken policy, the second is a policy that was consulted and did not fire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatcherStatus {
    /// The matcher was evaluated and POSITIVELY selected this action.
    Applies,
    /// The matcher was evaluated and did NOT select this action (including a
    /// `kind` that does not match the action — the engine pre-filters on kind,
    /// so this is defense in depth).
    DoesNotApply,
    /// The matcher could NOT be evaluated: malformed JSON, a non-object body,
    /// or no field this kind recognises. The rule is structurally INERT — it
    /// can never fire for any action of its kind.
    Inert,
}

/// Typed marker ensuring an audit-path failure cannot be mistaken for a rule
/// consultation error and passed through the operator's consultation-only
/// fail-open escape hatch.
#[derive(Debug)]
pub struct AuditAdmissionError;

impl std::fmt::Display for AuditAdmissionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(crate::governance::deferred_audit::AUDIT_ADMISSION_FAILED)
    }
}

impl std::error::Error for AuditAdmissionError {}

/// Map a [`Decision`] to its `(verdict, rule_id, reason)` wire parts for the
/// judge / stopper checkpoint resolution tuple.
#[must_use]
pub fn decision_wire_parts(decision: &Decision) -> (&'static str, &str, &str) {
    match decision {
        Decision::Allow => ("allow", "", ""),
        Decision::Refuse { rule_id, reason } => ("refuse", rule_id, reason),
        Decision::Warn { rule_id, reason } => ("warn", rule_id, reason),
        Decision::Escalate { rule_id, reason } => ("escalate", rule_id, reason),
    }
}
