// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::env_consts::{PlannedFeature, is_zero_u64};
use serde::{Deserialize, Serialize};

/// Compaction block (capabilities schema v2). v0.8 Pillar 2.5 work —
/// reports `{planned, version, enabled}` plus optional run stats. The
/// honesty patch (P1) replaced the bare `enabled: false` with the
/// planned-feature shape so operators can distinguish "feature exists
/// but disabled" from "feature not in this build".
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityCompaction {
    /// Planned-feature marker. `planned = true` while compaction lives
    /// only on the roadmap. When the subsystem ships the daemon will
    /// flip `planned = false` and `enabled` will reflect runtime state.
    #[serde(flatten)]
    pub status: PlannedFeature,
    /// Once shipped: scheduled compaction interval in minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_minutes: Option<u64>,
    /// Once shipped: timestamp of the most recent compaction run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<String>,
    /// Once shipped: arbitrary JSON describing the most recent run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_stats: Option<serde_json::Value>,
}

impl CapabilityCompaction {
    /// Pre-v0.8 zero-state: planned, not enabled.
    #[must_use]
    pub fn planned() -> Self {
        Self {
            status: PlannedFeature::planned("v0.8+"),
            interval_minutes: None,
            last_run_at: None,
            last_run_stats: None,
        }
    }

    /// v1.0.0 #2400 — the consolidation compaction subsystem SHIPPED at
    /// v0.8.0 (#1749: the live `crate::curator::compaction::ConsolidationPass`
    /// hard-DELETE-merge consolidator). The capabilities surface previously
    /// reported [`Self::planned`] — a defaults-lie under-claim that told
    /// operators reading `memory_capabilities` the feature was still on the
    /// roadmap. This reports `planned = false` at the shipping version with
    /// `enabled` carrying the runtime activation state (opt-in via
    /// `AI_MEMORY_COMPACTION_ENABLED` / `[curator.compaction].enabled`, env
    /// #81), mirroring the [`CapabilityTranscripts::shipped`] precedent
    /// (#1324) exactly.
    #[must_use]
    pub fn shipped(enabled: bool) -> Self {
        Self {
            status: PlannedFeature {
                planned: false,
                version: crate::PKG_VERSION.to_string(),
                enabled,
            },
            interval_minutes: None,
            last_run_at: None,
            last_run_stats: None,
        }
    }
}

impl Default for CapabilityCompaction {
    fn default() -> Self {
        Self::planned()
    }
}

/// Approval-API block (capabilities schema v2). `pending_requests`
/// counts the existing `pending_actions` table (live signal).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CapabilityApproval {
    /// Live count of `pending_actions` with status='pending'.
    pub pending_requests: usize,
    // P1 honesty patch: `subscribers` (no subscription API exists) and
    // `default_timeout_seconds` (no sweeper enforces timeouts) dropped
    // from the v2 wire schema.
    /// v0.7.0 Cluster-C SEC-3 (issue #767) — live count of rows in
    /// `signed_events_dlq` (the deferred-audit drainer's dead-letter
    /// queue). Non-zero means at least one storage-hook
    /// `governance.refusal` event failed to chain-log into
    /// `signed_events` and successfully landed in the DLQ for
    /// chain-aware operator disposition. v1.0.0 has no automatic
    /// replay sweep or replay CLI.
    /// Default-omitted from the wire when zero so existing dashboards
    /// see no churn on healthy daemons.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub deferred_audit_dlq_size: u64,
}

/// Sidechain-transcript block (capabilities schema v2). v0.7 Bucket 1.7
/// work — reports `{planned, version, enabled}` until the subsystem
/// ships. The honesty patch (P1) replaced the bare `enabled: false`
/// with the planned-feature shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityTranscripts {
    /// Planned-feature marker. `planned = true` while sidechain
    /// transcripts live only on the roadmap.
    #[serde(flatten)]
    pub status: PlannedFeature,
    /// Once shipped: number of stored transcripts.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub total_count: usize,
    /// Once shipped: total transcript storage in megabytes.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub total_size_mb: u64,
}

impl CapabilityTranscripts {
    /// Pre-v0.7 zero-state: planned, not enabled. Retained for the
    /// pre-build capability surface used by the bootstrap config; the
    /// MCP / HTTP overlay flips this to [`Self::shipped`] before the
    /// report goes on the wire at v0.7.0+.
    #[must_use]
    pub fn planned() -> Self {
        Self {
            status: PlannedFeature::planned("v0.7+"),
            total_count: 0,
            total_size_mb: 0,
        }
    }

    /// v0.7.0 #1324 — the substrate ships at v0.7.0: zstd-3 BLOB
    /// store, `memory_transcripts` table, `memory_transcript_links`
    /// join, `replay_transcript_union` walk, the `memory_replay` MCP
    /// tool, and the per-namespace lifecycle sweep are all on disk.
    /// Operators flip `enabled: true` by wiring the R5 reference
    /// `pre_store` hook (`tools/transcript-extractor/`) — the
    /// substrate cannot link transcripts without an operator-driven
    /// extraction path, so this constructor reflects "shipped but
    /// awaiting per-namespace opt-in." The live MCP / HTTP overlay
    /// can additionally flip `enabled` when it observes a non-zero
    /// transcript count (operator opt-in is observed indirectly via
    /// presence of rows).
    ///
    /// Returning `planned: false` here closes the v0.7.0 honesty drift
    /// — the pre-#1324 surface advertised `planned: true` even after
    /// the substrate landed, which confused operators reading the
    /// capabilities surface as a feature-availability oracle.
    #[must_use]
    pub fn shipped() -> Self {
        Self {
            status: PlannedFeature {
                planned: false,
                version: crate::PKG_VERSION.to_string(),
                enabled: false,
            },
            total_count: 0,
            total_size_mb: 0,
        }
    }
}

impl Default for CapabilityTranscripts {
    fn default() -> Self {
        Self::planned()
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero_usize(n: &usize) -> bool {
    *n == 0
}

/// HNSW vector-index health (capabilities schema v2, v0.6.3.1 P3).
///
/// Closes the G2 audit gap by surfacing both the cumulative oldest-eviction
/// count and a rolling-window flag so operators can distinguish "this
/// process has hit the cap once, long ago" from "we are currently
/// sustained at the cap and shedding embeddings now". Both numbers are
/// process-local — the index itself resets on restart so persistence
/// would be misleading.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CapabilityHnsw {
    /// Cumulative count of vectors evicted by the `MAX_ENTRIES`-cap path
    /// since this process started.
    pub evictions_total: u64,
    /// True when at least one eviction has occurred in the last 60 s.
    /// Lets dashboards alert on *active* pressure rather than only the
    /// historical counter.
    pub evicted_recently: bool,
}

// ---------------------------------------------------------------------------
// Capabilities v3 L3-5 — recursive-learning / skills / forensic / governance
// blocks. v3-only (additive over v2). Every field is hand-mapped to a
// concrete implementation that landed in the v0.7.0 grand-slam L1+L2 waves
// so an external auditor can trace a claim back to a source-code line.
// ---------------------------------------------------------------------------

/// v0.7.0 L3-5 — substrate-native reflection capability surface.
///
/// Every field MUST map to a real implementation. Audit anchors:
///
/// - `implemented`: [`crate::storage::reflect::reflect`] +
///   `crate::mcp::tools::memory_reflect` (issue #655 Task 4/8,
///   commit `3dc76f3`).
/// - `depth_bounded`: depth-cap check in [`crate::storage::reflect`]
///   step 5; [`crate::errors::MemoryError::ReflectionDepthExceeded`]
///   surfaces refusal with `attempted` + `cap` + `namespace`.
/// - `max_default`: compiled-in default returned by
///   [`crate::models::namespace::GovernancePolicy::effective_max_reflection_depth`]
///   (currently **3**) when the namespace's
///   `metadata.governance.max_reflection_depth` is unset.
/// - `attestation`: every reflection writes a `signed_events` row via
///   [`crate::signed_events::append_signed_event`]; the project uses
///   Ed25519 (see [`crate::identity::sign`] H2 + H4 link-signing
///   plus the operator-signed governance rules in
///   [`crate::governance::rules_store`]).
/// - `curator_mode`: implemented in
///   [`crate::curator::reflection_pass`] and the
///   `ai-memory curator --reflection-pass` CLI verb in
///   [`crate::cli::curator`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityReflection {
    /// `true` whenever the reflection primitive is wired (memory_reflect MCP
    /// tool present + `storage::reflect::reflect` callable). False is reserved
    /// for a build that compiled the field out.
    pub implemented: bool,
    /// `true` when reflections are subject to a depth cap that refuses
    /// further reflection past the configured maximum.
    pub depth_bounded: bool,
    /// Compiled-in default cap returned when no namespace policy is set.
    /// Tracks [`crate::models::namespace::GovernancePolicy::effective_max_reflection_depth`].
    pub max_default: u32,
    /// Signature algorithm used by the substrate for attested events
    /// touching reflections (link signatures + `signed_events` rows).
    pub attestation: String,
    /// `"implemented"` when the curator reflection pass is wired
    /// (`curator::reflection_pass` + `ai-memory curator` CLI). Stays a
    /// string (not a bool) so future increments can grow new values like
    /// `"scheduled"` without a wire-shape break.
    pub curator_mode: String,
}

impl CapabilityReflection {
    /// Build the L3-5 reflection capability from real values pinned at
    /// compile time so the wire shape reflects what this binary actually
    /// ships. Constants from [`crate::reranker::DEFAULT_REFLECTION_MAX_DEPTH_CAP`]
    /// and the curator module are consulted directly — no magic strings.
    #[must_use]
    pub fn current() -> Self {
        Self {
            implemented: true,
            depth_bounded: true,
            max_default: crate::DEFAULT_REFLECTION_MAX_DEPTH_CAP,
            attestation: "Ed25519".to_string(),
            // #1672 — the curator reflection pass (`curator --reflect`) is
            // `#[cfg(feature = "sal")]`-gated; on the default sqlite-bundled
            // build it hard-bails (`cli/curator.rs:548-560`), so reporting
            // `"implemented"` over-reports the surface. Gate the honest value.
            curator_mode: if cfg!(feature = "sal") {
                IMPLEMENTED.to_string()
            } else {
                CURATOR_MODE_REQUIRES_SAL.to_string()
            },
        }
    }
}

pub(super) fn default_capability_reflection() -> CapabilityReflection {
    CapabilityReflection::current()
}

/// v0.7.0 L3-5 — Agent-Skills capability surface.
///
/// Every field MUST map to a real implementation:
///
/// - `implemented`: 7 MCP tools wired in
///   `crate::mcp::registry` + handlers in
///   `crate::mcp::tools::skill_*`.
/// - `standard`: the parser in [`crate::parsing::skill_md`] validates
///   names + frontmatter against the agentskills.io §3.1/§3.2 spec.
/// - `tools`: list mirrors the registered handler names verbatim;
///   regression test [`SKILL_TOOL_NAMES`] verifies the slice matches
///   the live MCP dispatcher.
/// - `round_trip`: `memory_skill_register` → `memory_skill_export` →
///   re-register produces the IDENTICAL SHA-256 digest (see
///   `tests/skill_test.rs`, the round-trip pin).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilitySkills {
    /// `true` whenever the skill registration + lookup substrate is
    /// wired. False is reserved for a build that compiled the family out.
    pub implemented: bool,
    /// External spec the parser targets. `"agentskills.io"` is the
    /// canonical name documented in the L1-5 spec.
    pub standard: String,
    /// Canonical list of registered skill tools. Order matches the MCP
    /// dispatch order so an LLM that pins the order doesn't drift.
    pub tools: Vec<String>,
    /// `"verified"` when register → export → re-register is exercised in
    /// the test suite and the digests match.
    pub round_trip: String,
}

/// Canonical skill tool names as registered in
/// `crate::mcp::registry`. Pinned here (not derived from the registry)
/// so the capability surface remains a stable, declarative contract;
/// the regression test
/// `cap_v3_l3_5_skill_tools_match_registered_mcp_dispatch` ensures the
/// two stay in sync.
// v0.7.x (issue #1174 PR1 — pm-v3.1 MCP tool name sweep) — each
// entry routes through the canonical `tool_names` const so this
// capability surface cannot drift from the dispatch table in name
// spelling. The `cap_v3_l3_5_skill_tools_match_registered_mcp_dispatch`
// regression test continues to enforce membership equality between
// this slice and the registered set.
pub const SKILL_TOOL_NAMES: &[&str] = &[
    crate::models::tool_names::MEMORY_SKILL_REGISTER,
    crate::models::tool_names::MEMORY_SKILL_LIST,
    crate::models::tool_names::MEMORY_SKILL_GET,
    crate::models::tool_names::MEMORY_SKILL_RESOURCE,
    crate::models::tool_names::MEMORY_SKILL_EXPORT,
    crate::models::tool_names::MEMORY_SKILL_PROMOTE_FROM_REFLECTION,
    crate::models::tool_names::MEMORY_SKILL_COMPOSITIONAL_CONTEXT,
];

impl CapabilitySkills {
    /// Build the L3-5 skills capability from real, code-anchored values.
    #[must_use]
    pub fn current() -> Self {
        Self {
            implemented: true,
            standard: "agentskills.io".to_string(),
            tools: SKILL_TOOL_NAMES.iter().map(|s| (*s).to_string()).collect(),
            round_trip: "verified".to_string(),
        }
    }
}

pub(super) fn default_capability_skills() -> CapabilitySkills {
    CapabilitySkills::current()
}

/// Capability-matrix value string — a surface is reported as
/// `"implemented"` once its engine/hook/wrapper code is live. One named
/// const so the 18 matrix cells share a single spelling (pm-v3.1
/// hardcoded-literal gate, #1558 wave 4).
pub(super) const IMPLEMENTED: &str = "implemented";

/// #1672 — honest `curator_mode` value on non-`sal` builds, where the curator
/// reflection pass (`curator --reflect`) is compiled to a hard-bail companion.
pub(super) const CURATOR_MODE_REQUIRES_SAL: &str = "requires_sal_feature";

/// v0.7.0 L3-5 — forensic-evidence capability surface.
///
/// Each label names a CLI / function pair that **exists** in this binary:
///
/// - `verify_reflection_chain`: `ai-memory verify-reflection-chain` —
///   driver lives in [`crate::cli::verify`].
/// - `export_forensic_bundle`: `ai-memory export-forensic-bundle` —
///   builder lives in [`crate::forensic::bundle::build`].
/// - `verify_forensic_bundle`: `ai-memory verify-forensic-bundle` —
///   verifier lives in [`crate::forensic::bundle::verify`].
///
/// All three are `"implemented"` strings (not bools) so future
/// increments can promote a value to `"attested"` or `"scheduled"`
/// without a wire-shape break.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityForensic {
    pub verify_reflection_chain: String,
    pub export_forensic_bundle: String,
    pub verify_forensic_bundle: String,
}

impl CapabilityForensic {
    /// Build the L3-5 forensic capability — all three driver paths are
    /// wired in this build.
    #[must_use]
    pub fn current() -> Self {
        Self {
            verify_reflection_chain: IMPLEMENTED.to_string(),
            export_forensic_bundle: IMPLEMENTED.to_string(),
            verify_forensic_bundle: IMPLEMENTED.to_string(),
        }
    }
}

pub(super) fn default_capability_forensic() -> CapabilityForensic {
    CapabilityForensic::current()
}

/// v0.7.0 L3-5 — substrate-rules governance capability surface.
///
/// Surfaces the L1-6 activation posture honestly:
///
/// - `rules_engine`: `"operator_signed"` because the L1-6 loader
///   refuses to honour any `enabled = 1` rule that is not
///   `attest_level = 'operator_signed'` and whose signature does not
///   verify against the active operator pubkey
///   ([`crate::governance::rules_store`] L1-6 audit).
/// - `enforced_actions`: the actual variant set in
///   [`crate::governance::agent_action::AgentAction`] minus the
///   `Custom` extension point (extension points are not
///   substrate-enforced). v0.7.0 ships **four** action kinds at the
///   harness-mediated PreToolUse boundary.
/// - `bypass_impossibility_tests`: count of `#[test]` functions in
///   `tests/governance_l16_activation.rs` verifying the
///   bypass-impossibility properties (signature-required, tampered-sig
///   rejected, direct-enabled-flip rejected, keygen 0600, idempotent
///   sign-seed, rotated-key invalidates). The number reflects the test
///   file as of v0.7.0 — bumping it requires an audit pass and a
///   matching test addition.
/// `#3032` — Per-rule live posture entry surfaced inside
/// [`CapabilityGovernance::rules`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityGovernanceRule {
    pub id: String,
    pub enabled: bool,
    pub attest_level: String,
    pub enforced: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityGovernance {
    pub rules_engine: String,
    pub enforced_actions: Vec<String>,
    pub bypass_impossibility_tests: u32,
    /// v0.7.0 SEC-2 (Cluster D, issue #767) — `true` when an operator
    /// pubkey is resolved (env var or `~/.config/ai-memory/operator.key.pub`)
    /// AND therefore the L1-6 loader is in attest-enforcing mode (every
    /// `enabled = 1` row MUST be operator-signed to fire). `false` when
    /// the substrate is in pre-L1-6 / fail-OPEN compat mode — every
    /// enabled rule passes through without signature verification.
    ///
    /// Clients that need to display the deployment's enforcement
    /// posture (operator dashboard, MCP-inspect tool, capabilities
    /// summary) can render this flag verbatim. Defaults to `false`
    /// for envelopes serialised before SEC-2 to preserve wire
    /// compatibility.
    #[serde(default)]
    pub l1_6_attest: bool,
    /// `#3032` — Total rows present in `governance_rules`.
    #[serde(default)]
    pub rules_total: usize,
    /// `#3032` — Rows in `governance_rules` with `enabled = 1`.
    #[serde(default)]
    pub rules_enabled: usize,
    /// `#3032` — Rows that actually enforce at runtime under the live
    /// operator pubkey / L1-6 attestation posture.
    #[serde(default)]
    pub rules_enforced: usize,
    /// `#3032` — Rows with `enabled = 1` that are dropped by the L1-6 load
    /// gate (unsigned or tampered signature under active pubkey).
    #[serde(default)]
    pub rules_enabled_but_inert: usize,
    /// `#3032` — Per-rule live enforcement posture list (omitted when empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<CapabilityGovernanceRule>,
}

/// v0.7.0 L1-6 — the canonical agent-external action kinds the
/// substrate gates via the operator-signed rules engine. Matches the
/// variant set in [`crate::governance::agent_action::AgentAction`]
/// (minus the open-ended `Custom` extension point).
///
/// #1605 — the values are the snake_case **wire tags** from
/// [`crate::governance::agent_action::action_kinds`] (the #1558 SSOT
/// the `memory_check_agent_action` MCP parser, the CLI `rules test`
/// parser, and the `governance_rules.kind` column all share), NOT the
/// Rust variant names. The pre-#1605 list advertised `"Bash"` /
/// `"FilesystemWrite"` / … — tokens the kind parser refuses — so a
/// caller following capabilities verbatim got `unknown kind`.
///
/// MemoryWrite is intentionally NOT in this list — substrate-internal
/// memory writes are gated by the K9 `Op` pipeline
/// ([`crate::governance::Op`]) which is a separate, substrate-
/// authoritative surface. The two engines have different enforcement
/// semantics; honest reporting keeps them on separate fields rather
/// than conflating them under one label. The L3-5 audit comment in
/// `tests/capabilities_v3_l3_5.rs` documents the carry-forward.
pub const ENFORCED_AGENT_ACTIONS: &[&str] = &[
    crate::governance::agent_action::action_kinds::BASH,
    crate::governance::agent_action::action_kinds::FILESYSTEM_WRITE,
    crate::governance::agent_action::action_kinds::NETWORK_REQUEST,
    crate::governance::agent_action::action_kinds::PROCESS_SPAWN,
];

/// v0.7.0 L1-6 — number of bypass-impossibility tests pinning the
/// rules-engine activation posture. Tracks the `#[test]` count in
/// `tests/governance_l16_activation.rs`. Bumping this requires both an
/// audit and a matching test landing in that file.
pub const GOVERNANCE_BYPASS_IMPOSSIBILITY_TESTS: u32 = 6;

impl CapabilityGovernance {
    /// Build the L3-5 governance capability from the live constants.
    #[must_use]
    pub fn current() -> Self {
        Self {
            rules_engine: "operator_signed".to_string(),
            enforced_actions: ENFORCED_AGENT_ACTIONS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            bypass_impossibility_tests: GOVERNANCE_BYPASS_IMPOSSIBILITY_TESTS,
            // SEC-2 — reflect the live pubkey-resolution state at
            // envelope construction time. The pubkey lookup is
            // filesystem + env; cheap relative to the rest of the
            // capabilities-v3 build path.
            l1_6_attest: crate::governance::rules_store::l1_6_attest_active(),
            rules_total: 0,
            rules_enabled: 0,
            rules_enforced: 0,
            rules_enabled_but_inert: 0,
            rules: Vec::new(),
        }
    }

    /// `#3032` — Populate live `governance_rules` counts & per-rule posture
    /// from the active store rows using the exact same L1-6 load-gate verdict
    /// as `ai-memory doctor`.
    pub fn apply_live_rules(&mut self, rows: &[crate::governance::rules_store::Rule]) {
        let pubkey = crate::governance::rules_store::resolve_operator_pubkey();
        let mut enabled = 0usize;
        let mut enforced = 0usize;
        let mut inert = 0usize;
        let mut summary = Vec::with_capacity(rows.len());
        for r in rows {
            let state = crate::governance::rules_store::enforcement_state(r, pubkey.as_ref());
            let is_enforced = state.is_enforced();
            if r.enabled {
                enabled += 1;
                if is_enforced {
                    enforced += 1;
                } else {
                    inert += 1;
                }
            }
            summary.push(CapabilityGovernanceRule {
                id: r.id.clone(),
                enabled: r.enabled,
                attest_level: r.attest_level.clone(),
                enforced: is_enforced,
            });
        }
        self.rules_total = rows.len();
        self.rules_enabled = enabled;
        self.rules_enforced = enforced;
        self.rules_enabled_but_inert = inert;
        self.rules = summary;
    }
}

pub(super) fn default_capability_governance() -> CapabilityGovernance {
    CapabilityGovernance::current()
}

/// v0.7.0 WT-1-G — atomisation capability surface.
///
/// WT-1 ships substrate-native decomposition of long memories into
/// atomic propositions. The parent memory is archived (`archived_at`
/// stamped, `atomised_into = N`) and `N` first-class atomic children
/// land with `atom_of` back-pointers and a signed `derives_from`
/// `MemoryLink`. Each sub-field below names a real operator-facing
/// surface in this binary; the round-trip is honest — the values are
/// `"implemented"` only when the engine, hook, and wrapper code are
/// all wired.
///
/// Field → implementation anchor map:
///
/// - `tool`: MCP `memory_atomise` (Family::Power). Defined in
///   `crate::mcp::tools::atomise` + registered in
///   `crate::mcp::registry`. WT-1-C landed it.
/// - `cli`: `ai-memory atomise <memory_id>` subcommand. Wrapper lives
///   in [`crate::cli::commands::atomise`]. WT-1-F landed it.
/// - `auto`: namespace-policy-gated `auto_atomise` pre_store hook.
///   The hook in [`crate::hooks::pre_store::auto_atomise`] is
///   non-blocking (detached worker thread) and fires only when the
///   namespace standard's `metadata.governance.auto_atomise = true`.
///   WT-1-D landed it.
/// - `recall_preference`: recall surfaces atoms in place of an
///   archived parent via the SQL guard
///   `AND NOT (archived_at IS NOT NULL AND atomised_into > 0)`.
///   WT-1-E landed it.
/// - `forensic`: forensic bundle export includes the parent → atoms
///   chain envelope so a downstream auditor reconstructs the
///   decomposition offline. WT-1-E landed it.
/// - `curator`: production `LlmCurator` uses the Gemma 4 prompt
///   with `tiktoken-rs::cl100k_base` token-budget validation and
///   the audit-honest STOP discipline (no retry after a parse-OK
///   verdict). WT-1-B landed it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityAtomisation {
    /// MCP `memory_atomise` tool — `"implemented"` once the tool is
    /// registered and the `crate::mcp::tools::atomise` handler is
    /// wired against [`crate::atomisation::Atomiser`].
    pub tool: String,
    /// `ai-memory atomise` CLI subcommand — `"implemented"` once the
    /// wrapper in [`crate::cli::commands::atomise`] is dispatched
    /// from `daemon_runtime::Command::Atomise`.
    pub cli: String,
    /// Namespace-policy-gated auto-atomisation pre_store hook —
    /// `"implemented"` when [`crate::hooks::pre_store::auto_atomise`]
    /// is compiled and the store handlers call
    /// `maybe_enqueue_auto_atomise` after a successful insert.
    pub auto: String,
    /// Recall-time atom preference — `"implemented"` when the recall
    /// SQL carries the
    /// `AND NOT (archived_at IS NOT NULL AND atomised_into > 0)`
    /// guard so atomised parents stop surfacing in their atoms'
    /// place. WT-1-E.
    pub recall_preference: String,
    /// Forensic chain envelope — `"implemented"` when the forensic
    /// bundle exporter ([`crate::forensic::bundle::build`]) walks
    /// `atom_of` back-pointers to include the parent → atoms chain
    /// in the bundle. WT-1-E.
    pub forensic: String,
    /// LLM curator — `"implemented"` once
    /// [`crate::atomisation::curator::LlmCurator`] is the production
    /// `Curator` impl driving the atomisation engine (Gemma 4 prompt,
    /// tiktoken-rs cl100k token-budget validation, audit-honest STOP).
    /// WT-1-B.
    pub curator: String,
    /// Memory-link relation that anchors the atom → parent edge.
    /// Always `"derives_from"`, matching
    /// [`crate::models::MemoryLinkRelation::DerivesFrom`]. Distinct
    /// from `related_to` / `supersedes` / `contradicts` — the
    /// atomisation engine writes this edge specifically, and
    /// downstream consumers can filter on the relation to walk
    /// decomposition lineage without reflection-chain noise.
    pub link_relation: String,
}

impl CapabilityAtomisation {
    /// Build the WT-1-G atomisation capability surface from real,
    /// code-anchored values. Every `"implemented"` here is a claim
    /// pinned by `tests/capabilities_v3_l3_5.rs` and walked back to
    /// a registered MCP tool / CLI verb / hook module / SQL guard.
    #[must_use]
    pub fn current() -> Self {
        Self {
            tool: IMPLEMENTED.to_string(),
            cli: IMPLEMENTED.to_string(),
            auto: IMPLEMENTED.to_string(),
            recall_preference: IMPLEMENTED.to_string(),
            forensic: IMPLEMENTED.to_string(),
            curator: IMPLEMENTED.to_string(),
            link_relation: "derives_from".to_string(),
        }
    }
}

pub(super) fn default_capability_atomisation() -> CapabilityAtomisation {
    CapabilityAtomisation::current()
}
