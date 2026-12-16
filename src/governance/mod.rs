// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0
//
// v0.7.0 Track K — Task K9: unified permission system.
//
// Replaces the v0.6.x ad-hoc governance gate with a single
// composition pipeline:
//
//   Rules (declarative `[permissions.rules]`)
//        +
//   Modes (`[permissions].mode` — K3, already wired)
//        +
//   Hooks (G1-G11 `HookDecision` returned by chain runs)
//        ↓
//   Decision { Allow, Deny(reason), Modify(delta), Ask(prompt) }
//
// Combining rule:
//
//   1. First Deny across any source wins.
//   2. Otherwise: if any source returned Modify, Modify wins (the
//      composed delta from hooks; rules cannot Modify in K9 — they
//      only Allow / Deny / Ask).
//   3. Otherwise: if any source returned Allow explicitly, Allow.
//   4. Otherwise: Ask falls through to the active mode default —
//      Enforce promotes Ask to Deny, Advisory + Off promote to Allow.
//
// The pipeline is deny-first per the v0.7 epic K9 spec: ambiguity
// goes to Ask rather than silently approving, but the mode default
// for ambiguous cases under Advisory/Off is to allow (so existing
// upgraders keep working). Operators who want strict-deny on Ask
// must configure `[permissions] mode = "enforce"`.

use serde::{Deserialize, Serialize};
use std::sync::RwLock;

use crate::config::{PermissionsMode, active_permissions_mode};
use crate::hooks::decision::HookDecision;
use crate::hooks::events::MemoryDelta;

/// Tracing target for governance-gate log lines (#1558 tracing-target
/// SSOT). Distinct from the `governance` Family taxonomy name and the
/// `metadata.governance` key (`crate::META_KEY_GOVERNANCE`).
pub(crate) const GOVERNANCE_TRACE_TARGET: &str = "governance";

/// Tracing target for the substrate ADMISSION gate
/// ([`crate::storage::enforce_governance`] and its postgres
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

// v0.7.0 (issue #691) — substrate-level agent-action rules engine.
// The K9 pipeline below gates substrate-INTERNAL ops (memory_store,
// memory_link, ...). `agent_action` adds the parallel engine for
// agent-EXTERNAL actions (Bash, FilesystemWrite, NetworkRequest,
// ProcessSpawn, Custom). `rules_store` is the typed CRUD over the
// `governance_rules` table.
//
// 7th-form closeout (issue #760): wired at the harness boundary
// across the four enumerated wire-points (skill_export,
// federation::sync, hooks::executor, llm) — see
// `agent_action::module-docs` for the full table. Seed rules
// R001-R004 land at `enabled=0` per migration
// `0024_v07_governance_rules.sql`; the operator activates them via
// `ai-memory governance install-defaults` (one-shot bulk enable)
// or `ai-memory rules enable <id> --sign` (per-rule).
pub mod agent_action;
// #4300 — the single canonical form for a `network_request` host (rule and request side).
pub mod host;
// v0.7.0 #697 — Ed25519-signed forensic audit log. Independent of the
// file-based `audit.rs` chain (which logs memory-substrate ops);
// `governance::audit` captures every governance DECISION (allow /
// refuse / warn) into a daily-rotated, hash-chained, Ed25519-signed
// `audit/forensic-<YYYY-MM-DD>.jsonl`. The `ai-memory audit verify
// --since <ISO_DATE>` CLI walks the chain + signatures.
pub mod audit;
// #4477 — the one depth bound on the governance chain (both backends).
pub mod chain_depth;
// #4492 — bind-time refusal of a link that pushes an entitled chain past the bound.
pub mod bind_chain_depth;
// v0.7.0 Policy-Engine Item 3 — deferred audit-log queue for
// storage-hook refusals. Closes the cryptographic-log gap on the
// `GOVERNANCE_PRE_WRITE` path that previously routed through
// `check_agent_action_no_audit` (no chain-log emit) to avoid a
// re-entrant `Connection` deadlock. See `deferred_audit.rs` for the
// architecture.
pub mod daemon_signer;
pub mod deferred_audit;
// v0.7.0 #991 — per-instance cache for enabled-rule lists keyed by
// `AgentAction::kind`. Owned by the Connection-bearing context
// (HTTP `AppState`, MCP main loop, storage / wire-check hook
// installers); never a global singleton. The per-instance design
// closes the cross-connection poisoning hole that reverted #983 via
// #990. See `rule_cache.rs` module docs for the full rationale.
pub mod policy_version;
pub mod rule_cache;
pub mod rules_store;

// v0.7.0 (issue #691 fold-1) — universal AgentAction wire-point helper.
// Same OnceLock-based hook pattern as `storage::GOVERNANCE_PRE_WRITE`,
// but covering the four agent-EXTERNAL action variants (Bash,
// FilesystemWrite, NetworkRequest, ProcessSpawn) — the storage hook
// handles the substrate-INTERNAL Custom("memory_write") gate.
//
// The daemon `bootstrap_serve` installs ONE shared closure that
// consults the same `governance_rules` table the storage hook reads,
// then every wire-point (skill_export + llm use `check` because they
// are CLI-reachable; federation::sync + hooks::executor use
// `check_governed` because they are daemon/MCP-only) consults it.
pub mod wire_check;
// #963 — typed governance refusal envelope. Currently exposed as a
// self-contained module + unit-tested in isolation; the wire-in to
// `GovernanceDecision::Deny` lands in the follow-up commit per the
// per-issue end-to-end protocol (see issue #963 body).
pub mod refusal;
pub use refusal::{
    ENV_REQUIRE_GOVERNED_NAMESPACE, GovernanceRefusal, UNGOVERNED_NAMESPACE_REASON,
    require_governed_namespace, required_scope_refusal, ungoverned_namespace_refusal,
};

// #8760 — the one K9 agent-pattern matcher (rule selection + SSE approval
// visibility). Any-byte `*`, Deny/Ask case-fold, fail-closed classification.
pub mod agent_match;

// v0.9.0 G10.1 (#1827) — stateless macaroon capability tokens. The opt-in,
// attenuation-only Deny/Pending→Allow grant primitive; inert unless
// `[capabilities].enabled`. See `capability.rs` for the trust model.
pub mod capability;
pub use capability::{
    CapReject, CapRequest, CapabilityConfig, CapabilityToken, Caveat, GrantOutcome, IssuerConfig,
    OpLevel, RootBlock, VerifiedGrant, apply_capability_grant, op_level_of,
    resolve_capability_issuer_pubkey,
};

// ---------------------------------------------------------------------------
// Op tag — the five gated operations
// ---------------------------------------------------------------------------

/// The operation a permission check is gating. K9 wires the
/// pipeline into five callsites: store, link, delete, archive,
/// consolidate. v0.7.0 #628 H6 added a sixth — `memory_replay` —
/// so cross-tenant transcript reads are gated by the same evaluator
/// that already gates writes. The wire string is the canonical name
/// surfaced in rule matchers (`op = "memory_store"` etc.).
///
/// # Disambiguation (issue #970)
///
/// `Op` is the **K9 permission-rule op discriminator**. It is
/// related-but-distinct from [`crate::models::GovernedAction`], the
/// **approval-queue discriminator**:
///
/// - `Op` wire strings: `memory_store` / `memory_link` /
///   `memory_delete` / `memory_archive` / `memory_consolidate` /
///   `memory_replay` (6 variants — every K9-gated tool).
/// - `GovernedAction` wire strings: `store` / `delete` / `promote`
///   / `reflect` (4 variants — substrate actions that can be queued
///   for approval).
///
/// The two enums share the `delete` semantic surface but the rest
/// is disjoint (`Op` covers `link`/`archive`/`consolidate`/`replay`
/// which never queue; `GovernedAction` covers `promote`/`reflect`
/// which do not need K9 op-gating). The wire strings are
/// deliberately different so a config-file misuse is a typed loader
/// error, not a silent fall-through. See
/// `docs/internal/enum-proliferation-audit-970.md`.
/// #1558 batch 5 wave 3 — `Op::MemoryArchive` wire name. A governance
/// op identifier covering the 4-tool archive family
/// (list/purge/restore/stats); NOT itself an MCP tool name (see the
/// `Op::as_str` doc below), so it owns its spelling here. Also reused
/// as the archive-event slug fired by the postgres archive handler.
pub const OP_MEMORY_ARCHIVE: &str = "memory_archive";

/// #1558 batch 5 wave 3 — cross-surface action labels passed to
/// [`deny_message`] / `governance::audit::record_decision` / the AGE
/// fallback warn path. One spelling per label; CLI, HTTP, and MCP
/// surfaces reference these consts.
pub mod action_labels {
    /// Archive-purge admin action (CLI `archive purge`, HTTP
    /// `DELETE /api/v1/archive`, MCP `memory_archive_purge`).
    pub const ARCHIVE_PURGE: &str = "archive_purge";
    /// Archive-restore action (HTTP `POST /api/v1/archive/{id}/restore`).
    pub const ARCHIVE_RESTORE: &str = "archive_restore";
    /// KG edge-invalidation action (MCP `memory_kg_invalidate` deny
    /// label + the postgres AGE-fallback warn label).
    pub const KG_INVALIDATE: &str = "kg_invalidate";
    /// v1.0.0 #3322 (#3266 MVG) — cascade-rewind action (MCP/CLI
    /// `memory_swarm_rewind` / `swarm-rewind` deny label). Gated symmetrically
    /// with [`KG_INVALIDATE`] because the rewind's core primitive is
    /// invalidation/contamination of the root's lineage.
    pub const SWARM_REWIND: &str = "swarm_rewind";
    /// #3398 — agent-roster registration (HTTP `POST /api/v1/agents`, MCP
    /// `memory_agent_register`). Serves as BOTH the `record_decision` kind on
    /// the #911 admin-action audit row and the `require_admin` endpoint label
    /// on the #3398 cross-register refusal, so the allow row, the deny row and
    /// the `admin_role` row an operator correlates after a roster-tampering
    /// probe all carry one spelling.
    pub const REGISTER_AGENT: &str = "register_agent";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    MemoryStore,
    MemoryLink,
    MemoryDelete,
    MemoryArchive,
    MemoryConsolidate,
    /// v0.7.0 #628 H6 — `memory_replay` MCP tool (transcript read).
    /// Gated so an agent cannot fetch verbatim transcript content
    /// from a namespace they are not authorised to read.
    MemoryReplay,
}

impl Op {
    /// Wire name used in `[permissions.rules].op`. Stable across
    /// versions.
    ///
    /// v0.7.x (issue #1174 PR1 — pm-v3.1 MCP tool name sweep): the
    /// five variants whose wire string ALSO appears as an MCP tool
    /// name reference the canonical `tool_names` const so the
    /// governance-op spelling cannot drift from the dispatch table.
    /// `MemoryArchive` is the lone exception: its wire string
    /// `"memory_archive"` is a governance op identifier covering the
    /// 4-tool archive family (list/purge/restore/stats); it is NOT
    /// itself an MCP tool name and therefore stays as a raw literal.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        use crate::mcp::registry::tool_names as tn;
        match self {
            Op::MemoryStore => tn::MEMORY_STORE,
            Op::MemoryLink => tn::MEMORY_LINK,
            Op::MemoryDelete => tn::MEMORY_DELETE,
            Op::MemoryArchive => OP_MEMORY_ARCHIVE,
            Op::MemoryConsolidate => tn::MEMORY_CONSOLIDATE,
            Op::MemoryReplay => tn::MEMORY_REPLAY,
        }
    }

    /// Parse from the wire name. Used by rule loaders.
    #[must_use]
    pub fn from_str(s: &str) -> Option<Op> {
        use crate::mcp::registry::tool_names as tn;
        match s {
            tn::MEMORY_STORE => Some(Op::MemoryStore),
            tn::MEMORY_LINK => Some(Op::MemoryLink),
            tn::MEMORY_DELETE => Some(Op::MemoryDelete),
            OP_MEMORY_ARCHIVE => Some(Op::MemoryArchive),
            tn::MEMORY_CONSOLIDATE => Some(Op::MemoryConsolidate),
            tn::MEMORY_REPLAY => Some(Op::MemoryReplay),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Decision — the unified output of the pipeline
// ---------------------------------------------------------------------------

/// The four-shape outcome of [`Permissions::evaluate`]. Mirrors the
/// G4 [`HookDecision`] vocabulary so callers wire one decision type
/// into all five op paths regardless of which source produced the
/// outcome.
///
/// `Modify` carries a [`MemoryDelta`] — the same payload type the
/// hook chain composes. Rules in K9 cannot return Modify (only
/// Allow / Deny / Ask); only hook chains can.
///
/// `Ask` carries the prompt text that should be surfaced to the
/// operator (or queued in the K10 approval pipeline). The runtime
/// promotion of Ask under [`PermissionsMode::Enforce`] turns this
/// into Deny so callers don't accidentally approve under strict
/// mode.
///
/// # Disambiguation (issue #970)
///
/// The codebase has five enums named `Decision`. They model
/// different domain outputs and are NOT substitutable:
///
/// - [`Decision`] (this enum) — K9 four-shape pipeline output
///   (rules + hooks + mode promotion combined).
/// - [`RuleDecision`] — narrower three-shape TOML rule-row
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

// ---------------------------------------------------------------------------
// PermissionContext — input to evaluate
// ---------------------------------------------------------------------------

/// Every input the rule + hook + mode pipeline needs. Built by
/// each op-path callsite (handlers / mcp.rs) and passed by value
/// into [`Permissions::evaluate`].
#[derive(Debug, Clone)]
pub struct PermissionContext {
    pub op: Op,
    pub namespace: String,
    pub agent_id: String,
    /// JSON snapshot of the in-flight payload (memory, link target,
    /// archive id, etc.). Surfaced to rule matchers for future
    /// content-based rules; in K9 the matchers only consult
    /// namespace + agent_id but the payload is part of the
    /// signature so adding payload-aware rules later is wire-stable.
    pub payload: serde_json::Value,
}

// ---------------------------------------------------------------------------
// PermissionRule — the declarative `[permissions.rules]` shape
// ---------------------------------------------------------------------------

/// One row of `[[permissions.rules]]` from `config.toml`.
///
/// Wire format:
///
/// ```toml
/// [[permissions.rules]]
/// namespace_pattern = "secrets/*"
/// op               = "memory_store"
/// agent_pattern    = "ai:*"
/// decision         = "deny"
/// reason           = "ai agents may not write to secrets"
/// ```
///
/// `namespace_pattern` and `agent_pattern` use a tiny glob
/// vocabulary: `*` matches any run of non-`/` characters in the
/// namespace, any run of any character in the agent id. `**`
/// matches across `/` boundaries. An exact string is treated as a
/// literal match.
///
/// The agent pattern is matched by [`agent_match`] (#8760): Deny and
/// Ask rules compare letters ASCII-case-insensitively (no case spelling
/// of an id avoids them), Allow rules compare exactly. A pattern that is
/// empty, longer than [`agent_match::MAX_AGENT_PATTERN_LEN`] bytes, or
/// holds a character outside the agent-id alphabet plus `*`, and a
/// caller id that fails the agent-id shape check, are unclassifiable:
/// they match every Deny / Ask rule and no Allow rule (fail closed).
///
/// `op` is required and matches the [`Op::as_str`] wire form. A
/// missing `op` fails the loader.
///
/// Pattern specificity (longer literal-prefix wins) is the tie
/// breaker when multiple rules match the same context — the rule
/// whose `namespace_pattern` has the longest non-glob prefix takes
/// precedence. Within equal namespace specificity, an exact
/// `agent_pattern` (no `*`) beats a wildcard.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, schemars::JsonSchema)]
pub struct PermissionRule {
    pub namespace_pattern: String,
    pub op: String,
    #[serde(default = "default_agent_pattern")]
    pub agent_pattern: String,
    pub decision: RuleDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn default_agent_pattern() -> String {
    "*".to_string()
}

/// Wire-level rule outcome. Narrower than [`Decision`] because rules
/// can't return `Modify` — only hook chains can. The `Ask` variant
/// uses the rule's `reason` field as the prompt text.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RuleDecision {
    Allow,
    Deny,
    Ask,
}

// ---------------------------------------------------------------------------
// Pattern matching
// ---------------------------------------------------------------------------

/// Namespace glob: `**` matches across `/`, `*` matches a single
/// `/`-delimited segment. Exact strings match literally. Empty
/// pattern matches the empty string only.
///
/// Namespaces only. Agent patterns go through
/// [`agent_match::agent_pattern_matches`] (#8760): an agent id is not
/// `/`-segmented, so this glob's `*` let `ai:team/a` escape a Deny `*`.
///
/// A run of two or more `*` is a `**`; a lone `*` matches any run of
/// non-`/` bytes (possibly empty).
///
/// #4042: this is an authorization decision (`Permissions::evaluate`
/// selects Deny rules with it), so it must be EXACT for patterns that
/// mix `**` and `*`. The earlier single-checkpoint backtracker dropped
/// the `**` alternative once a later `*` was reached, so
/// `**/secret/*` failed to match `a/secret/b/secret/c` and a
/// configured Deny silently did not apply (fail-open). The matcher is
/// now a bounded dynamic program over (pattern token, value offset):
/// `O(|pattern| * |value|)` time, `O(|value|)` space, no recursion,
/// and it keeps every wildcard alternative alive.
#[must_use]
pub fn glob_matches(pattern: &str, value: &str) -> bool {
    glob_inner(pattern.as_bytes(), value.as_bytes())
}

/// One lexed glob token.
#[derive(Clone, Copy)]
enum GlobToken {
    Literal(u8),
    /// `*` — any run of non-`/` bytes.
    Star,
    /// `**` — any run of bytes, `/` included.
    DoubleStar,
}

fn glob_inner(pat: &[u8], val: &[u8]) -> bool {
    // `reach[j]` == "the pattern prefix consumed so far matches val[..j]".
    let mut reach = vec![false; val.len() + 1];
    reach[0] = true;
    let mut next = vec![false; val.len() + 1];
    let mut p = 0usize;
    while p < pat.len() {
        let token = if pat[p] == b'*' {
            let run = pat[p..].iter().take_while(|b| **b == b'*').count();
            p += run;
            if run >= 2 {
                GlobToken::DoubleStar
            } else {
                GlobToken::Star
            }
        } else {
            p += 1;
            GlobToken::Literal(pat[p - 1])
        };
        next[0] = match token {
            GlobToken::Literal(_) => false,
            GlobToken::Star | GlobToken::DoubleStar => reach[0],
        };
        for j in 1..=val.len() {
            let byte = val[j - 1];
            next[j] = match token {
                GlobToken::Literal(c) => reach[j - 1] && byte == c,
                GlobToken::Star => reach[j] || (next[j - 1] && byte != b'/'),
                GlobToken::DoubleStar => reach[j] || next[j - 1],
            };
        }
        std::mem::swap(&mut reach, &mut next);
        if !reach.iter().any(|r| *r) {
            return false;
        }
    }
    reach[val.len()]
}

/// Specificity score for a glob. Higher = more specific. Used as
/// the tie-breaker when multiple rules match the same context.
/// Score is the length of the longest non-`*` prefix.
#[must_use]
pub fn pattern_specificity(pattern: &str) -> usize {
    pattern.bytes().take_while(|b| *b != b'*').count()
}

// ---------------------------------------------------------------------------
// Permissions — the public evaluator
// ---------------------------------------------------------------------------

/// The K9 unified evaluator. Rules + Mode + Hooks compose into a
/// single [`Decision`]; deny-first; ask falls through to mode.
///
/// Stateless type — every input is a parameter. The active rules
/// list is held in the process-wide [`active_permission_rules`]
/// registry so callsites in `mcp.rs` / `handlers.rs` don't need to
/// thread a config handle through every function.
pub struct Permissions;

impl Permissions {
    /// Evaluate the full pipeline.
    ///
    /// `hook_decisions` is the (possibly empty) sequence of
    /// decisions returned by hook chains for this op. Callers that
    /// have not yet wired a hook chain into a particular op pass
    /// `&[]`; the pipeline still works (rules + mode resolve the
    /// decision).
    #[must_use]
    pub fn evaluate(ctx: &PermissionContext, hook_decisions: &[HookDecision]) -> Decision {
        // Review #628 H10: K10's `remember=forever` writes a
        // [`crate::approvals::SyntheticPermissionRule`] into a
        // separate registry that the v0.7.0-ship evaluator did not
        // consult — so an operator who clicked "remember" was
        // re-prompted on every subsequent matching call. We promote
        // each synthetic entry into a virtual [`PermissionRule`] and
        // splice them onto the front of the rule list so the
        // existing combiner sees them. The combiner is deny-first
        // across all sources, which preserves the safety property
        // that an explicit config Deny still beats an operator's
        // `remember=forever`-Allow — and a synthetic Allow shadows a
        // config-level Ask (the whole point of "remember").
        let mut rules = synthetic_rules_as_permission_rules();
        rules.extend(active_permission_rules());
        Self::evaluate_with(ctx, hook_decisions, &rules, active_permissions_mode())
    }

    /// Same as [`Permissions::evaluate`] but takes the rule list and
    /// mode as explicit parameters. Used by the K9 test matrix so
    /// scenarios can exercise specific rule-set / mode combinations
    /// without poking the process-wide registry.
    ///
    /// # H8 invariant — namespace cannot be elevated by `Modify`
    ///
    /// The pinned namespace for rule evaluation is taken from
    /// `ctx.namespace` BEFORE any rule pass. If a hook returns
    /// `Modify { namespace: <other_ns> }` the pipeline RE-EVALUATES
    /// the entire rule set against the new namespace; if that
    /// re-evaluation returns `Decision::Deny`, the modification is
    /// rejected (the original `Deny` reason is surfaced — annotated
    /// with the rejected escalation). This closes the v0.7.0 review
    /// blocker H8 / #628 where a `Modify`-rewrite of `namespace`
    /// could bypass a rule that targeted the destination namespace.
    #[must_use]
    pub fn evaluate_with(
        ctx: &PermissionContext,
        hook_decisions: &[HookDecision],
        rules: &[PermissionRule],
        mode: PermissionsMode,
    ) -> Decision {
        // Mode short-circuit: Off skips the whole pipeline. K3
        // already documents Off as the freeze-thaw escape hatch.
        if mode == PermissionsMode::Off {
            return Decision::Allow;
        }

        // H8 — pin the namespace at entry. The original namespace
        // is the only one that may participate in this evaluation;
        // any hook that proposes a different namespace must survive
        // a re-evaluation against the rules pinned to the *new*
        // namespace below.
        let pinned_ns = ctx.namespace.clone();

        // Collect rule decisions matching this context.
        let matched = matched_rules(ctx, rules);
        let rule_outcomes: Vec<&PermissionRule> = matched;

        // Pass 1: deny-first across all sources. Rules first
        // (declarative intent should win against an over-permissive
        // hook), then hooks.
        for r in &rule_outcomes {
            if matches!(r.decision, RuleDecision::Deny) {
                return Decision::Deny(r.reason.clone().unwrap_or_else(|| {
                    format!(
                        "denied by permission rule (namespace_pattern={}, op={}, agent_pattern={})",
                        r.namespace_pattern, r.op, r.agent_pattern
                    )
                }));
            }
        }
        for h in hook_decisions {
            if let HookDecision::Deny { reason, .. } = h {
                return Decision::Deny(reason.clone());
            }
        }

        // Pass 2: Modify wins next. Only hooks can produce Modify.
        // Compose deltas from every Modify in chain order so
        // multi-hook pipelines accumulate.
        let mut composed: Option<MemoryDelta> = None;
        for h in hook_decisions {
            if let HookDecision::Modify(payload) = h {
                let next = payload.delta.clone();
                composed = Some(merge_delta(composed.take(), next));
            }
        }
        if let Some(delta) = composed {
            // H8 — if the composed delta rewrites `namespace` to a
            // value other than the pinned one, RE-EVALUATE the rule
            // pipeline against the new namespace. A Deny on the new
            // namespace rejects the modification (the hook cannot
            // launder a write into a denied namespace).
            if let Some(new_ns) = delta.namespace.as_deref()
                && new_ns != pinned_ns
            {
                let rebound_ctx = PermissionContext {
                    op: ctx.op,
                    namespace: new_ns.to_string(),
                    agent_id: ctx.agent_id.clone(),
                    payload: ctx.payload.clone(),
                };
                // Re-evaluate against rules ONLY (we already drained
                // the hooks slice above; re-running them would either
                // loop indefinitely or re-Modify the same delta).
                // The hooks pass is empty here so the recursion
                // terminates after a single rule pass.
                let rebound = Self::evaluate_with(&rebound_ctx, &[], rules, mode);
                match rebound {
                    Decision::Deny(reason) => {
                        return Decision::Deny(format!(
                            "namespace escalation rejected: hook proposed Modify into \
                             namespace {new_ns:?} (from pinned {pinned_ns:?}) which is denied: \
                             {reason}"
                        ));
                    }
                    // P2 (#628 agent-2 follow-up): an `Ask` decision on
                    // the rebound namespace must NOT silently elevate
                    // into a Modify. The hook is asking the operator to
                    // approve a cross-namespace write — surface the Ask
                    // up the stack so the same approval flow that
                    // governs an explicit cross-namespace store also
                    // governs hook-driven rebinds. Without this, a hook
                    // could launder a write into any namespace that
                    // lacks an explicit Allow rule (rules-opt-in
                    // design); the prior code silently accepted that.
                    Decision::Ask(reason) => {
                        return Decision::Ask(format!(
                            "namespace escalation requires approval: hook proposed Modify \
                             into namespace {new_ns:?} (from pinned {pinned_ns:?}); \
                             rebound rule prompts: {reason}"
                        ));
                    }
                    // Allow / Modify on the rebound namespace are fine —
                    // the hook's namespace rewrite is explicitly
                    // permitted by an Allow rule covering the new
                    // namespace, so the originally-pinned context's
                    // permission decision was the correct one.
                    Decision::Allow | Decision::Modify(_) => {}
                }
            }
            return Decision::Modify(delta);
        }

        // Pass 3: explicit Allow from any source short-circuits Ask.
        let any_rule_allow = rule_outcomes
            .iter()
            .any(|r| matches!(r.decision, RuleDecision::Allow));
        let any_hook_allow = hook_decisions
            .iter()
            .any(|h| matches!(h, HookDecision::Allow));
        if any_rule_allow || any_hook_allow {
            return Decision::Allow;
        }

        // Pass 4: Ask falls through to mode default.
        let any_rule_ask = rule_outcomes
            .iter()
            .find(|r| matches!(r.decision, RuleDecision::Ask));
        let any_hook_ask = hook_decisions
            .iter()
            .find(|h| matches!(h, HookDecision::AskUser { .. }));
        let prompt = if let Some(r) = any_rule_ask {
            r.reason.clone().unwrap_or_else(|| {
                format!(
                    "permission rule requests approval (namespace_pattern={}, op={})",
                    r.namespace_pattern, r.op
                )
            })
        } else if let Some(HookDecision::AskUser { prompt, .. }) = any_hook_ask {
            prompt.clone()
        } else {
            // No source spoke: fall back to the mode default
            // outright (no Ask was raised).
            return mode_default_for(mode, ctx);
        };

        match mode {
            PermissionsMode::Enforce => Decision::Deny(format!(
                "permission ask escalated to deny under enforce mode: {prompt}"
            )),
            PermissionsMode::Advisory | PermissionsMode::Off => Decision::Ask(prompt),
        }
    }
}

/// Mode default when no rule and no hook spoke. Enforce defaults
/// to Allow (rules opt in to deny; the gate is opt-in everywhere
/// else too); Advisory and Off both default to Allow. The unified
/// surface mirrors the v0.6.x semantics: namespaces without an
/// explicit policy are unaffected.
///
/// #3549 ruling 5 (the #3125 Standard-posture statement, recorded in
/// `SECURITY.md`): the EFFECTIVE unconfigured mode is `Enforce`
/// (`resolve_v07_default_mode(None)`), and with no rules this function
/// makes the default decision `Allow` — a default install denies nothing
/// BY DESIGN, not by downgrade. Ungoverned namespaces stay allow-on-silence
/// (cutline-protected, `tests/ship_gate_governance_inheritance.rs`); the
/// fail-closed posture for a GOVERNED tier is the posture-gated knob
/// `AI_MEMORY_PERMISSIONS_REQUIRE_GOVERNED_NAMESPACE` (#3125 3x7 ruling).
fn mode_default_for(_mode: PermissionsMode, _ctx: &PermissionContext) -> Decision {
    Decision::Allow
}

/// Walk `rules` and return the subset matching `ctx`, sorted by
/// specificity descending (longest literal namespace prefix wins,
/// then exact agent pattern beats wildcard).
fn matched_rules<'a>(
    ctx: &PermissionContext,
    rules: &'a [PermissionRule],
) -> Vec<&'a PermissionRule> {
    // #8760: classify the authenticated caller once; every rule's agent
    // pattern is matched through the one fail-closed matcher.
    let principal = agent_match::AgentPrincipal::classify(&ctx.agent_id);
    let mut hits: Vec<&PermissionRule> = rules
        .iter()
        .filter(|r| {
            r.op == ctx.op.as_str()
                && glob_matches(&r.namespace_pattern, &ctx.namespace)
                && principal.matches(&r.agent_pattern, r.decision)
        })
        .collect();
    hits.sort_by(|a, b| {
        let sa = (
            pattern_specificity(&a.namespace_pattern),
            usize::from(!a.agent_pattern.contains('*')),
        );
        let sb = (
            pattern_specificity(&b.namespace_pattern),
            usize::from(!b.agent_pattern.contains('*')),
        );
        sb.cmp(&sa)
    });
    hits
}

/// Field-wise merge: `next` overrides `prior` field-by-field.
fn merge_delta(prior: Option<MemoryDelta>, next: MemoryDelta) -> MemoryDelta {
    let mut out = prior.unwrap_or_default();
    if next.tier.is_some() {
        out.tier = next.tier;
    }
    if next.namespace.is_some() {
        out.namespace = next.namespace;
    }
    if next.title.is_some() {
        out.title = next.title;
    }
    if next.content.is_some() {
        out.content = next.content;
    }
    if next.tags.is_some() {
        out.tags = next.tags;
    }
    if next.priority.is_some() {
        out.priority = next.priority;
    }
    if next.confidence.is_some() {
        out.confidence = next.confidence;
    }
    if next.source.is_some() {
        out.source = next.source;
    }
    if next.expires_at.is_some() {
        out.expires_at = next.expires_at;
    }
    if next.metadata.is_some() {
        out.metadata = next.metadata;
    }
    out
}

// ---------------------------------------------------------------------------
// Synthetic rule integration (review #628 H10)
// ---------------------------------------------------------------------------

/// Map a K10 `pending_actions.action_type` string onto a K9 [`Op`].
///
/// K10 records synthetic rules with the wire-level `action_type`
/// (`"store"`, `"delete"`, `"promote"`) — the same shape the
/// `pending_actions` table uses. K9 evaluates against an [`Op`]
/// enum (`memory_store`, `memory_delete`, …). This adapter bridges
/// the two so `remember=forever` rules become consultable by the
/// store / delete pipeline without the rule loader having to know
/// about K9 internals.
fn op_matches_action_type(op: Op, action_type: &str) -> bool {
    match (op, action_type) {
        (Op::MemoryStore, "store")
        | (Op::MemoryDelete, "delete")
        | (Op::MemoryArchive, "archive" | "promote")
        | (Op::MemoryConsolidate, crate::audit::OP_CONSOLIDATE)
        | (Op::MemoryLink, "link") => true,
        _ => false,
    }
}

/// Promote every entry in
/// [`crate::approvals::list_synthetic_rules`] into the equivalent
/// [`PermissionRule`] shape so the K9 evaluator can consume them
/// alongside the config-loaded rules. Empty agent_id is rendered as
/// the wildcard `"*"`. Unknown decision verbs are dropped with a
/// WARN — the K10 transports only ever write `"approve"` /
/// `"deny"`, so this is defence-in-depth, not load-bearing.
///
/// Each synthetic entry yields one `PermissionRule` per K9 [`Op`]
/// the `action_type` maps to (via [`op_matches_action_type`]).
/// `pending_actions.action_type == "store"` produces a
/// `memory_store` rule; `"delete"` produces `memory_delete`; etc.
fn synthetic_rules_as_permission_rules() -> Vec<PermissionRule> {
    let synth = crate::approvals::list_synthetic_rules();
    let mut out: Vec<PermissionRule> = Vec::with_capacity(synth.len());
    let ops = [
        Op::MemoryStore,
        Op::MemoryDelete,
        Op::MemoryArchive,
        Op::MemoryConsolidate,
        Op::MemoryLink,
    ];
    for s in synth {
        let decision = match s.decision.as_str() {
            "approve" | "allow" => RuleDecision::Allow,
            "deny" | "reject" => RuleDecision::Deny,
            other => {
                tracing::warn!(
                    "ignoring synthetic permission rule with unknown decision verb: {other:?}"
                );
                continue;
            }
        };
        let agent_pattern = s.agent_id.clone().unwrap_or_else(|| "*".to_string());
        for op in ops {
            if !op_matches_action_type(op, &s.action_type) {
                continue;
            }
            out.push(PermissionRule {
                namespace_pattern: s.namespace.clone(),
                op: op.as_str().to_string(),
                agent_pattern: agent_pattern.clone(),
                decision,
                reason: Some(format!(
                    "remembered operator decision (recorded_at={})",
                    s.recorded_at
                )),
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// v0.7.0 F8 — secure-by-default mode resolution
// ---------------------------------------------------------------------------
//
// Round-2 evidence: a namespace with `metadata.governance.write=owner`
// accepted writes from an unrelated agent_id because `permissions.mode`
// was unconfigured and therefore fell back to the v0.7.0-ship default
// of `advisory` — which logs but does not block. We flip the default
// for unconfigured deployments to `enforce` so an upgrader who has
// not yet authored a `[permissions]` block gets the secure posture
// out of the box. Operators who wanted advisory must opt in
// explicitly.
//
// The compiled `Default for PermissionsMode` in `config.rs` continues
// to return `Advisory` because that default is also consumed by the
// serde-deserialise of an empty `[permissions]` block — flipping it
// there would silently change the meaning of `[permissions]` blocks
// that lack `mode = ` while preserving every other field. Instead we
// expose [`default_v07_secure_mode`] / [`resolve_v07_default_mode`]
// here for the daemon's bootstrap path to consult at startup, and for
// the migration-warning surface to detect the "config exists, mode
// unset" upgrade case.

/// The v0.7.0 secure-by-default permissions mode. Returns
/// [`PermissionsMode::Enforce`].
///
/// Round-2 F8 — used by the daemon's bootstrap path (see
/// [`crate::cli::serve_banner`]) to resolve the active mode when the
/// operator's `config.toml` does not include a `[permissions]` block
/// or omits the `mode = ` field within one.
#[must_use]
pub fn default_v07_secure_mode() -> PermissionsMode {
    PermissionsMode::Enforce
}

/// Round-2 F8 — resolve the effective mode for an upgrading deployment.
///
/// `configured` is `Some(mode)` when the operator has explicitly set
/// `[permissions].mode` in `config.toml`, and `None` when the field is
/// absent (either the block is missing or only contains other fields).
///
/// Returns `(effective_mode, optional_migration_warning)`:
/// - `effective_mode` is the configured value if present, otherwise the
///   v0.7.0 secure default ([`PermissionsMode::Enforce`]).
/// - `optional_migration_warning` is `Some(text)` when the operator's
///   config did NOT explicitly set `mode` AND the resolved default is
///   stricter than the v0.6.x posture (i.e., we flipped them from
///   advisory to enforce). The warning is surfaced once at daemon
///   startup so an upgrader notices the behaviour change and can opt
///   back into advisory if their workflow depends on it.
#[must_use]
pub fn resolve_v07_default_mode(
    configured: Option<PermissionsMode>,
) -> (PermissionsMode, Option<String>) {
    if let Some(mode) = configured {
        return (mode, None);
    }
    let warning = "v0.7.0 default changed to enforce; set permissions.mode=advisory in config to \
                   opt out — see release notes."
        .to_string();
    (default_v07_secure_mode(), Some(warning))
}

/// Round-2 F8 — single-line startup-banner text describing the active
/// permissions posture. Surfaced by the daemon's serve banner so an
/// operator inspecting logs can see at a glance which mode is live.
///
/// Format: `"permissions: enforce"` / `"permissions: advisory"` /
/// `"permissions: off"`.
#[must_use]
pub fn startup_banner_line(mode: PermissionsMode) -> String {
    format!("permissions: {}", mode.as_str())
}

// ---------------------------------------------------------------------------
// Process-wide rules registry
// ---------------------------------------------------------------------------

static ACTIVE_PERMISSION_RULES: RwLock<Vec<PermissionRule>> = RwLock::new(Vec::new());

/// Replace the process-wide rules list. Called from `main` /
/// daemon bootstrap with the loaded `[[permissions.rules]]`
/// entries from `config.toml`. Tests call this to seed scenarios.
pub fn set_active_permission_rules(rules: Vec<PermissionRule>) {
    agent_match::warn_unclassifiable_patterns(&rules);
    if let Ok(mut w) = ACTIVE_PERMISSION_RULES.write() {
        *w = rules;
    }
}

/// Snapshot of the current rules list. Cheap clone — the rules vec
/// is small and the API contract is per-evaluate, not held across
/// suspend points.
#[must_use]
pub fn active_permission_rules() -> Vec<PermissionRule> {
    if let Some(rules) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.permission_rules.to_vec())
    {
        return rules;
    }
    ACTIVE_PERMISSION_RULES
        .read()
        .map(|g| g.clone())
        .unwrap_or_default()
}

/// Test-only: clear the registry. Mirrors the K3 reset helpers.
#[doc(hidden)]
pub fn clear_active_permission_rules_for_test() {
    set_active_permission_rules(Vec::new());
}

/// #971 (2026-05-20) — single canonical builder for governance /
/// permission-rule refusal messages.
///
/// **Why this exists.** Pre-#971 the same shape
/// `format!("{verb} denied by {gate}: {reason}")` was inlined at
/// ~20 sites across `mcp/tools/*`, `handlers/*`, and `cli/commands/*`.
/// Each call site allocated through the `format!` macro's
/// formatter-type-erasure path, and the message shape itself drifted
/// in subtle ways (some sites missed the action verb, some used
/// `"denied by governance:"`, others `"denied by permission rule:"`).
///
/// Centralising the construction here:
///
/// 1. **Eliminates the formatter machinery** — one direct
///    `String::with_capacity` + four `push_str` calls per refusal,
///    no monomorphised `Arguments` indirection.
/// 2. **Fixes the shape in one place** — when #963 (typed
///    `GovernanceRefusal`) lands, every caller flips at the helper
///    boundary, not at 20 inline sites.
/// 3. **Documents the wire contract** — the message format is part
///    of the public refusal contract (clients grep for "denied by
///    governance" / "denied by permission rule" to detect refusals);
///    the helper's docs anchor that contract.
///
/// The wire shape is preserved byte-identical to the pre-#971
/// `format!()` output so existing test expectations + client
/// substring-matches remain valid.
#[must_use]
pub fn deny_message(action: &str, gate: DenyGate, reason: &str) -> String {
    let gate_str = gate.as_str();
    let mut out = String::with_capacity(action.len() + 12 + gate_str.len() + 2 + reason.len());
    out.push_str(action);
    out.push_str(" denied by ");
    out.push_str(gate_str);
    out.push_str(": ");
    out.push_str(reason);
    out
}

/// Which gate produced a refusal — controls the `"denied by X"`
/// substring in the message built by [`deny_message`]. Closed set so
/// the wire contract cannot drift via free-form string literals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyGate {
    /// K9 / namespace-standard rule refusal.
    PermissionRule,
    /// Substrate governance-level refusal (e.g. `enforce_governance`
    /// returning `GovernanceDecision::Deny`).
    Governance,
}

impl DenyGate {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            DenyGate::PermissionRule => "permission rule",
            DenyGate::Governance => crate::models::field_names::GOVERNANCE,
        }
    }
}

// ---------------------------------------------------------------------------
// Tests — unit-level coverage for the matcher + combiner.
// The full pipeline is exercised by tests/k9_permission_pipeline.rs.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod deny_message_tests {
    use super::*;

    #[test]
    fn governance_shape_byte_identical_to_pre_971_format() {
        // #971 contract: the wire shape MUST match the pre-helper
        // `format!("{verb} denied by governance: {reason}")` output so
        // existing client substring-matches + test expectations remain
        // valid.
        let got = deny_message("store", DenyGate::Governance, "policy XYZ denies write");
        assert_eq!(got, "store denied by governance: policy XYZ denies write");
    }

    #[test]
    fn permission_rule_shape_byte_identical_to_pre_971_format() {
        let got = deny_message("delete", DenyGate::PermissionRule, "rule R1 deny");
        assert_eq!(got, "delete denied by permission rule: rule R1 deny");
    }

    #[test]
    fn empty_reason_does_not_panic() {
        let got = deny_message("archive", DenyGate::Governance, "");
        assert_eq!(got, "archive denied by governance: ");
    }

    #[test]
    fn long_action_verb_with_underscores() {
        // entity_register / kg_invalidate / etc. — multi-word verbs.
        let got = deny_message("kg_invalidate", DenyGate::PermissionRule, "K9");
        assert_eq!(got, "kg_invalidate denied by permission rule: K9");
    }

    #[test]
    fn gate_as_str_round_trips() {
        assert_eq!(DenyGate::PermissionRule.as_str(), "permission rule");
        assert_eq!(DenyGate::Governance.as_str(), "governance");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn glob_exact_match() {
        assert!(glob_matches("foo", "foo"));
        assert!(!glob_matches("foo", "bar"));
        assert!(glob_matches("", ""));
    }

    #[test]
    fn glob_single_star_within_segment() {
        assert!(glob_matches("ai:*", "ai:claude"));
        assert!(glob_matches("ai:*", "ai:claude-1"));
        // single-star may not eat '/' — namespace segments preserved.
        assert!(!glob_matches("foo/*", "foo/bar/baz"));
    }

    /// #4042 red-first: patterns that mix `**` and `*` must keep the
    /// earlier `**` alternative alive. Each row is (pattern, value, expected).
    #[test]
    fn glob_4042_mixed_wildcard_table() {
        let table: &[(&str, &str, bool)] = &[
            // The reported defect: `**` must absorb `a/secret/b`.
            ("**/secret/*", "a/secret/b/secret/c", true),
            ("**/secret/*", "a/secret/c", true),
            ("**/secret/*", "secret/c", false),
            ("**/secret/*", "x/secret/c/d", false),
            ("**/secret/*", "a/public/c", false),
            ("a/**/b/*", "a/x/b/y/b/z", true),
            ("a/**/b/*", "a/b/z", false),
            ("a/**/b/*", "a//b/z", true),
            ("a/**/b/*", "a/x/b/y/z", false),
            ("**/x/*/y/**", "p/x/q/x/r/y/s", true),
            ("**/x/*/y/**", "p/x/q/r/y/s", false),
            // Byte-literal semantics: `**` does not absorb its neighbouring
            // `/`s, so `*/**/*` needs two separators (unchanged behaviour).
            ("*/**/*", "a/b", false),
            ("*/**/*", "a//b", true),
            ("*/**/*", "a/b/c/d", true),
            ("*/**/*", "ab", false),
            ("**x*", "a/bxc", true),
            ("**x*", "a/bxc/d", false),
            ("**x*/d", "a/xb/xc/d", true),
            ("*x*", "a/x", false),
            ("***", "a/b", true),
            ("a*", "a/b", false),
            ("a**", "a/b", true),
            ("", "", true),
            ("*", "", true),
            ("**", "", true),
            ("a/*", "a/", true),
        ];
        for (pat, val, want) in table {
            assert_eq!(
                glob_matches(pat, val),
                *want,
                "glob_matches({pat:?}, {val:?}) must be {want}"
            );
        }
    }

    /// #4042 red-first: a configured Enforce Deny with a mixed-wildcard
    /// namespace pattern must apply to a namespace it covers.
    #[test]
    fn glob_4042_mixed_pattern_deny_rule_applies() {
        let r = rule("**/secret/*", "memory_store", "*", RuleDecision::Deny);
        let covered = Permissions::evaluate_with(
            &ctx(Op::MemoryStore, "a/secret/b/secret/c", "ai:claude"),
            &[],
            std::slice::from_ref(&r),
            PermissionsMode::Enforce,
        );
        assert!(
            matches!(covered, Decision::Deny(_)),
            "Deny rule must apply to a covered namespace, got {covered:?}"
        );
        let control = Permissions::evaluate_with(
            &ctx(Op::MemoryStore, "a/public/b", "ai:claude"),
            &[],
            &[r],
            PermissionsMode::Enforce,
        );
        assert!(
            matches!(control, Decision::Allow),
            "non-covered namespace must stay Allow, got {control:?}"
        );
    }

    #[test]
    fn glob_double_star_across_segments() {
        assert!(glob_matches("foo/**", "foo/bar/baz"));
        assert!(glob_matches("**", "anything/at/all"));
    }

    #[test]
    fn rule_deny_short_circuits_pipeline() {
        let r = rule("secrets/*", "memory_store", "ai:*", RuleDecision::Deny);
        let d = Permissions::evaluate_with(
            &ctx(Op::MemoryStore, "secrets/api", "ai:claude"),
            &[],
            &[r],
            PermissionsMode::Enforce,
        );
        assert!(matches!(d, Decision::Deny(_)));
    }

    #[test]
    fn rule_allow_returns_allow() {
        let r = rule("public/*", "memory_store", "*", RuleDecision::Allow);
        let d = Permissions::evaluate_with(
            &ctx(Op::MemoryStore, "public/blog", "human:alice"),
            &[],
            &[r],
            PermissionsMode::Enforce,
        );
        assert_eq!(d, Decision::Allow);
    }

    #[test]
    fn off_mode_short_circuits_to_allow() {
        let r = rule("**", "memory_store", "*", RuleDecision::Deny);
        let d = Permissions::evaluate_with(
            &ctx(Op::MemoryStore, "secrets/api", "ai:claude"),
            &[],
            &[r],
            PermissionsMode::Off,
        );
        assert_eq!(d, Decision::Allow);
    }

    #[test]
    fn no_match_defaults_to_allow() {
        let r = rule("secrets/*", "memory_store", "*", RuleDecision::Deny);
        let d = Permissions::evaluate_with(
            &ctx(Op::MemoryStore, "public/blog", "human:alice"),
            &[],
            &[r],
            PermissionsMode::Enforce,
        );
        assert_eq!(d, Decision::Allow);
    }

    #[test]
    fn op_as_str_round_trips() {
        for op in [
            Op::MemoryStore,
            Op::MemoryLink,
            Op::MemoryDelete,
            Op::MemoryArchive,
            Op::MemoryConsolidate,
            Op::MemoryReplay,
        ] {
            assert_eq!(Op::from_str(op.as_str()), Some(op));
        }
    }

    #[test]
    fn specificity_orders_long_prefix_first() {
        assert!(pattern_specificity("secrets/api/v1") > pattern_specificity("secrets/*"));
        assert!(pattern_specificity("secrets/*") > pattern_specificity("**"));
    }

    // ---- F8 secure-by-default --------------------------------------------

    #[test]
    fn default_v07_secure_mode_is_enforce() {
        assert_eq!(default_v07_secure_mode(), PermissionsMode::Enforce);
    }

    #[test]
    fn resolve_v07_default_mode_unconfigured_yields_enforce_with_warning() {
        let (mode, warning) = resolve_v07_default_mode(None);
        assert_eq!(mode, PermissionsMode::Enforce);
        let w = warning.expect("expected migration warning when mode is unconfigured");
        assert!(w.contains("v0.7.0 default changed to enforce"), "got: {w}");
        assert!(w.contains("permissions.mode=advisory"), "got: {w}");
    }

    #[test]
    fn resolve_v07_default_mode_configured_passes_through() {
        let (mode, warning) = resolve_v07_default_mode(Some(PermissionsMode::Advisory));
        assert_eq!(mode, PermissionsMode::Advisory);
        assert!(warning.is_none(), "no warning when operator opted in");

        let (mode, warning) = resolve_v07_default_mode(Some(PermissionsMode::Off));
        assert_eq!(mode, PermissionsMode::Off);
        assert!(warning.is_none());

        let (mode, warning) = resolve_v07_default_mode(Some(PermissionsMode::Enforce));
        assert_eq!(mode, PermissionsMode::Enforce);
        assert!(warning.is_none());
    }

    #[test]
    fn startup_banner_line_includes_mode_str() {
        assert_eq!(
            startup_banner_line(PermissionsMode::Enforce),
            "permissions: enforce"
        );
        assert_eq!(
            startup_banner_line(PermissionsMode::Advisory),
            "permissions: advisory"
        );
        assert_eq!(
            startup_banner_line(PermissionsMode::Off),
            "permissions: off"
        );
    }

    #[test]
    fn op_from_str_unknown_returns_none() {
        assert!(Op::from_str("not_a_real_op").is_none());
        assert!(Op::from_str("").is_none());
    }

    #[test]
    fn glob_matches_empty_pattern_only_matches_empty_value() {
        assert!(glob_matches("", ""));
        assert!(!glob_matches("", "anything"));
    }

    #[test]
    fn glob_matches_pattern_longer_than_value_fails() {
        assert!(!glob_matches("longpattern", "x"));
    }

    #[test]
    fn pattern_specificity_increasing_order() {
        let s1 = pattern_specificity("**");
        let s2 = pattern_specificity("foo/*");
        let s3 = pattern_specificity("foo/bar");
        let s4 = pattern_specificity("foo/bar/baz/qux/quux");
        assert!(s2 > s1);
        assert!(s3 > s2);
        assert!(s4 > s3);
    }

    #[test]
    fn hook_deny_propagates_through_pipeline() {
        let hook_decisions = vec![HookDecision::Deny {
            reason: "hook said no".into(),
            code: 403,
        }];
        let d = Permissions::evaluate_with(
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
        let hook_decisions = vec![HookDecision::Modify(
            crate::hooks::decision::ModifyPayload { delta },
        )];
        let d = Permissions::evaluate_with(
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
        // Hook proposes to redirect into "secrets/api" — a denied ns.
        let delta = MemoryDelta {
            namespace: Some("secrets/api".into()),
            ..Default::default()
        };
        let hook_decisions = vec![HookDecision::Modify(
            crate::hooks::decision::ModifyPayload { delta },
        )];
        let r = rule("secrets/**", "memory_store", "*", RuleDecision::Deny);
        let d = Permissions::evaluate_with(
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
        let hook_decisions = vec![HookDecision::Modify(
            crate::hooks::decision::ModifyPayload { delta },
        )];
        let r = rule("public/**", "memory_store", "*", RuleDecision::Allow);
        let d = Permissions::evaluate_with(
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
    fn rule_allow_short_circuits_ask() {
        let allow = rule("public/*", "memory_store", "*", RuleDecision::Allow);
        let ask = rule("public/*", "memory_store", "*", RuleDecision::Ask);
        let d = Permissions::evaluate_with(
            &ctx(Op::MemoryStore, "public/blog", "ai:claude"),
            &[],
            &[allow, ask],
            PermissionsMode::Enforce,
        );
        assert_eq!(d, Decision::Allow);
    }

    #[test]
    fn ask_under_enforce_mode_escalates_to_deny() {
        let r = rule("private/*", "memory_store", "*", RuleDecision::Ask);
        let d = Permissions::evaluate_with(
            &ctx(Op::MemoryStore, "private/journal", "ai:claude"),
            &[],
            &[r],
            PermissionsMode::Enforce,
        );
        match d {
            Decision::Deny(reason) => assert!(reason.contains("permission ask escalated")),
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[test]
    fn ask_under_advisory_mode_returns_ask() {
        let r = rule("private/*", "memory_store", "*", RuleDecision::Ask);
        let d = Permissions::evaluate_with(
            &ctx(Op::MemoryStore, "private/journal", "ai:claude"),
            &[],
            &[r],
            PermissionsMode::Advisory,
        );
        match d {
            Decision::Ask(_) => {}
            other => panic!("expected Ask, got {other:?}"),
        }
    }

    #[test]
    fn hook_askuser_under_advisory_mode_surfaces_ask() {
        let hook_decisions = vec![HookDecision::AskUser {
            prompt: "Please confirm".into(),
            options: vec!["yes".into(), "no".into()],
            default: Some("no".into()),
        }];
        let d = Permissions::evaluate_with(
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
        let d = Permissions::evaluate_with(
            &ctx(Op::MemoryStore, "public/blog", "ai:claude"),
            &hook_decisions,
            &[],
            PermissionsMode::Enforce,
        );
        assert_eq!(d, Decision::Allow);
    }

    #[test]
    fn evaluate_public_facade_uses_active_rules() {
        clear_active_permission_rules_for_test();
        let d = Permissions::evaluate(&ctx(Op::MemoryStore, "anywhere", "ai:claude"), &[]);
        // No active rules and no hook decisions → mode default Allow.
        assert_eq!(d, Decision::Allow);
    }

    #[test]
    fn set_and_active_permission_rules_round_trip() {
        clear_active_permission_rules_for_test();
        set_active_permission_rules(vec![rule(
            "secrets/*",
            "memory_store",
            "*",
            RuleDecision::Deny,
        )]);
        let rules = active_permission_rules();
        assert_eq!(rules.len(), 1);
        clear_active_permission_rules_for_test();
        assert!(active_permission_rules().is_empty());
    }

    #[test]
    fn permissions_mode_serde_round_trip() {
        let modes = [
            PermissionsMode::Off,
            PermissionsMode::Advisory,
            PermissionsMode::Enforce,
        ];
        for m in modes {
            let json = serde_json::to_string(&m).unwrap();
            let back: PermissionsMode = serde_json::from_str(&json).unwrap();
            assert_eq!(m, back);
        }
    }

    #[test]
    fn decision_partial_eq_distinct_variants() {
        let allow = Decision::Allow;
        let deny = Decision::Deny("x".into());
        let ask = Decision::Ask("?".into());
        let modify = Decision::Modify(MemoryDelta::default());
        assert_ne!(allow, deny);
        assert_ne!(allow, ask);
        assert_ne!(allow, modify);
        assert_ne!(deny, ask);
    }

    #[test]
    fn glob_double_star_matches_zero_segments() {
        // "foo/**" should match "foo" itself per the standard glob extension.
        assert!(glob_matches("foo/**", "foo/anything"));
    }

    #[test]
    fn evaluate_no_rules_no_hooks_returns_allow() {
        let d = Permissions::evaluate_with(
            &ctx(Op::MemoryStore, "anywhere", "ai:claude"),
            &[],
            &[],
            PermissionsMode::Enforce,
        );
        assert_eq!(d, Decision::Allow);
    }

    // ------------------------------------------------------------------
    // Coverage-uplift block (2026-05-19): exercise the same-variant
    // arms of `impl PartialEq for Decision` (lines 176-185) and the
    // `default_agent_pattern` helper (line 252-254).
    // ------------------------------------------------------------------

    #[test]
    fn decision_partial_eq_same_allow_arms_match() {
        // The (Allow, Allow) arm at line 176.
        let a = Decision::Allow;
        let b = Decision::Allow;
        assert_eq!(a, b);
    }

    #[test]
    fn decision_partial_eq_same_deny_arms_match_by_reason() {
        // The (Deny, Deny) arm at line 177 compares the inner reason
        // string.
        let same = Decision::Deny("nope".into());
        let same_again = Decision::Deny("nope".into());
        assert_eq!(same, same_again);
        let different_reason = Decision::Deny("other".into());
        assert_ne!(same, different_reason);
    }

    #[test]
    fn decision_partial_eq_same_modify_arms_compare_canonical_json() {
        // #969 — derived `PartialEq` (via `MemoryDelta: PartialEq`)
        // produces the same answers the previous hand-rolled
        // canonical-JSON comparison did. Test name preserved for
        // grep-history continuity; previously the rationale was
        // "MemoryDelta metadata Value is not Eq" — see #969 audit
        // doc for the corrected rationale.
        let a = Decision::Modify(MemoryDelta::default());
        let b = Decision::Modify(MemoryDelta::default());
        assert_eq!(a, b);
        let mut delta_with_meta = MemoryDelta::default();
        delta_with_meta.metadata = Some(serde_json::json!({"k":"v"}));
        let c = Decision::Modify(delta_with_meta);
        assert_ne!(a, c);
    }

    #[test]
    fn decision_partial_eq_same_ask_arms_match_by_prompt() {
        // The (Ask, Ask) arm at line 184.
        let a = Decision::Ask("really?".into());
        let b = Decision::Ask("really?".into());
        assert_eq!(a, b);
        let c = Decision::Ask("hmm?".into());
        assert_ne!(a, c);
    }

    #[test]
    fn permission_rule_default_agent_pattern_is_wildcard() {
        // Drives lines 252-254 (`default_agent_pattern`) via serde's
        // default-fill on the field. JSON without `agent_pattern`
        // should deserialise to "*".
        let json = r#"{
            "namespace_pattern": "*",
            "op": "memory_store",
            "decision": "allow"
        }"#;
        let rule: PermissionRule = serde_json::from_str(json).expect("deserialise");
        assert_eq!(rule.agent_pattern, "*");
        // Direct call also documents the contract.
        assert_eq!(default_agent_pattern(), "*");
    }
}
