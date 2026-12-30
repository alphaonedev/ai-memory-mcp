// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::capabilities_core::{
    Capabilities, CapabilityCryptoPosture, CapabilityFeatures, CapabilityHooks, CapabilityModels,
    CapabilityPermissions, CapabilityTlsProfile, ConfidenceTierThresholds, default_memory_kinds,
};
use super::capabilities_subsystems::{
    CapabilityApproval, CapabilityAtomisation, CapabilityCompaction, CapabilityForensic,
    CapabilityGovernance, CapabilityHnsw, CapabilityReflection, CapabilitySkills,
    CapabilityTranscripts, IMPLEMENTED, default_capability_atomisation,
    default_capability_forensic, default_capability_governance, default_capability_reflection,
    default_capability_skills,
};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// v0.7.x Form 6 — MemoryKind Batman-vocabulary capability surface (#759)
// ---------------------------------------------------------------------------

/// v0.7.x Form 6 (issue #759) — Batman-taxonomy memory-kind
/// capability surface. Names the recall-filter / auto-classify
/// surfaces shipped under Form 6.
///
/// Field → implementation anchor map:
///
/// - `vocabulary`: the complete enumerated vocabulary the substrate
///   accepts on the `memory_kind` column. The Form-6 v0.7.x set
///   `["observation", "reflection", "persona", "concept", "entity",
///   "claim", "relation", "event", "conversation", "decision"]`
///   extended at v0.8.0 (#1709) with the typed-cognition cluster
///   `"goal", "plan", "step"` and at v1.0.0 (#1945, spec §4) with the
///   epistemic cluster `"told", "instruction", "intervention"` —
///   anchored at compile time by [`crate::models::MemoryKind::all`].
/// - `recall_filter`: MCP `memory_recall` and HTTP recall accept a
///   `kinds` parameter (CSV string or JSON array). `"implemented"`
///   once the param is plumbed into `crate::mcp::tools::recall`
///   and `crate::handlers::http::recall_response`.
/// - `cli_filter`: `ai-memory recall --kind concept,entity` CLI
///   flag. `"implemented"` once the flag is wired in
///   [`crate::cli::recall::RecallArgs`].
/// - `auto_classify`: the namespace-policy-gated
///   `pre_store::auto_classify_kind` hook. `"implemented"` once
///   the hook module is compiled and `memory_store` calls
///   [`crate::hooks::pre_store::maybe_auto_classify`] after policy
///   resolution.
/// - `auto_classify_modes`: enumerated policy modes the operator
///   may set. Always `["off", "regex_only", "regex_then_llm"]` —
///   anchored against [`crate::models::MemoryKindAutoClassify`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityMemoryKindVocab {
    /// Complete enumerated vocabulary the substrate accepts on the
    /// `memory_kind` column. Compile-anchored.
    pub vocabulary: Vec<String>,
    /// MCP `memory_recall` + HTTP recall `kinds` param wiring.
    pub recall_filter: String,
    /// CLI `--kind` flag wiring.
    pub cli_filter: String,
    /// Namespace-policy-gated auto-classify pre_store hook wiring.
    pub auto_classify: String,
    /// Enumerated auto-classify policy modes (`off` / `regex_only` /
    /// `regex_then_llm`). Compile-anchored.
    pub auto_classify_modes: Vec<String>,
}

impl CapabilityMemoryKindVocab {
    /// Build the Form 6 memory-kind-vocab capability surface from
    /// real, code-anchored values. Every `"implemented"` here is a
    /// claim pinned by `tests/form_6_memorykind_vocab.rs`.
    #[must_use]
    pub fn current() -> Self {
        Self {
            vocabulary: crate::models::MemoryKind::all()
                .iter()
                .map(|k| k.as_str().to_string())
                .collect(),
            recall_filter: IMPLEMENTED.to_string(),
            cli_filter: IMPLEMENTED.to_string(),
            auto_classify: IMPLEMENTED.to_string(),
            auto_classify_modes: vec![
                "off".to_string(),
                "regex_only".to_string(),
                "regex_then_llm".to_string(),
            ],
        }
    }
}

fn default_capability_memory_kind_vocab() -> CapabilityMemoryKindVocab {
    CapabilityMemoryKindVocab::current()
}

// ---------------------------------------------------------------------------
// v0.7.0 Form 5 (issue #758) — auto-confidence + shadow-mode +
// calibration tooling capability surface.
// ---------------------------------------------------------------------------

/// v0.7.0 Form 5 — operator-facing confidence-calibration capability
/// surface. Names every Form-5 substrate the binary actually ships:
///
/// - `auto_derive`: the [`crate::confidence::derive`] engine
///   (deterministic auto-confidence formula). Opt-in via
///   `AI_MEMORY_AUTO_CONFIDENCE=1` — the field reports `"implemented"`
///   because the engine compiles in unconditionally; the env-var gate
///   is the operator control plane.
/// - `shadow_mode`: the [`crate::confidence::shadow`] pipeline backed
///   by the `confidence_shadow_observations` table (schema v39 sqlite /
///   v38 postgres). Opt-in via `AI_MEMORY_CONFIDENCE_SHADOW=1`.
/// - `freshness_decay`: the [`crate::confidence::decay::decayed`]
///   exponential decay model. Opt-in via `AI_MEMORY_CONFIDENCE_DECAY=1`
///   or per-namespace `confidence_decay_half_life_days` policy.
/// - `calibration_cli`: the `ai-memory calibrate confidence
///   --from-shadow` driver verb that scans the observation table and
///   emits per-(namespace, source) baselines.
/// - `calibration_tool`: the `memory_calibrate_confidence` MCP tool
///   (Family::Power) — operator-callable equivalent of the CLI driver.
/// - `signals_schema`: the wire-shape discriminator for the JSON
///   envelope stored on `memories.confidence_signals`. Always
///   `"v1"` in v0.7.0 — bumped when the [`crate::models::ConfidenceSignals`]
///   struct gains a new field.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CapabilityConfidenceCalibration {
    /// `"implemented"` once [`crate::confidence::derive`] is wired into
    /// the substrate (it compiles in regardless of feature flag).
    pub auto_derive: String,
    /// `"implemented"` once [`crate::confidence::shadow`] is wired
    /// (Form 5).
    pub shadow_mode: String,
    /// `"implemented"` once [`crate::confidence::decay`] is wired
    /// (Form 5).
    pub freshness_decay: String,
    /// `"implemented"` once the `ai-memory calibrate confidence` CLI
    /// driver registers under [`crate::cli`].
    pub calibration_cli: String,
    /// `"implemented"` once the `memory_calibrate_confidence` MCP
    /// tool registers under Family::Power.
    pub calibration_tool: String,
    /// Wire-shape discriminator for `memories.confidence_signals`.
    /// Always `"v1"` in v0.7.0.
    pub signals_schema: String,
    /// Default freshness-decay half-life (days). 30 in v0.7.0; tunable
    /// per namespace via the `confidence_decay_half_life_days` policy.
    pub default_half_life_days: f64,
    /// v0.7.0 Gap 4 (#887) — derived-tier thresholds. MCP callers
    /// reading this surface know how the substrate buckets the
    /// `confidence` real into `confirmed` / `likely` / `ambiguous`
    /// without re-deriving the breakpoints. Stable; bumping is a
    /// wire-level break (see [`crate::models::ConfidenceTier`]).
    /// `#[serde(default)]` keeps pre-Gap-4 capability consumers
    /// reading newer payloads from breaking.
    #[serde(default)]
    pub tier_thresholds: ConfidenceTierThresholds,
}

impl CapabilityConfidenceCalibration {
    /// Build the Form 5 capability surface from real, code-anchored
    /// values. Every `"implemented"` here is a claim pinned by
    /// `tests/form_5_confidence_calibration.rs` and walked back to a
    /// registered MCP tool / CLI verb / module file.
    #[must_use]
    pub fn current() -> Self {
        Self {
            auto_derive: IMPLEMENTED.to_string(),
            shadow_mode: IMPLEMENTED.to_string(),
            freshness_decay: IMPLEMENTED.to_string(),
            calibration_cli: IMPLEMENTED.to_string(),
            calibration_tool: IMPLEMENTED.to_string(),
            signals_schema: "v1".to_string(),
            default_half_life_days: crate::models::vocab::DEFAULT_HALF_LIFE_DAYS,
            tier_thresholds: ConfidenceTierThresholds::default(),
        }
    }
}

fn default_capability_confidence_calibration() -> CapabilityConfidenceCalibration {
    CapabilityConfidenceCalibration::current()
}

// ---------------------------------------------------------------------------
// Capabilities v1 — legacy shape retained for backward compat
// ---------------------------------------------------------------------------

/// Legacy (v1) capabilities shape — the structure shipped before the
/// v0.6.3.1 honesty patch. Returned only when a client opts in via
/// `Accept-Capabilities: v1` (HTTP) or the MCP `accept` argument set
/// to `"v1"`. Default response is v2.
///
/// The v1 schema is frozen — do not extend it. New fields go into v2
/// (see [`Capabilities`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilitiesV1 {
    pub tier: String,
    pub version: String,
    pub features: CapabilityFeaturesV1,
    pub models: CapabilityModels,
}

/// Legacy v1 feature-flag block. Notably, `memory_reflection` is a
/// `bool` here (it became a `PlannedFeature` object in v2).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityFeaturesV1 {
    pub keyword_search: bool,
    pub semantic_search: bool,
    pub hybrid_recall: bool,
    pub query_expansion: bool,
    pub auto_consolidation: bool,
    pub auto_tagging: bool,
    pub contradiction_analysis: bool,
    pub cross_encoder_reranking: bool,
    pub memory_reflection: bool,
    #[serde(default)]
    pub embedder_loaded: bool,
}

impl Capabilities {
    /// Project the v2 report down to the legacy v1 shape. Used to
    /// honour `Accept-Capabilities: v1` from older clients.
    ///
    /// `memory_reflection` collapses from `{planned, enabled}` to a
    /// single bool (`enabled` value). All v2-only fields
    /// (`recall_mode_active`, `reranker_active`, `permissions`,
    /// `hooks`, `compaction`, `approval`, `transcripts`) are dropped.
    #[must_use]
    pub fn to_v1(&self) -> CapabilitiesV1 {
        CapabilitiesV1 {
            tier: self.tier.clone(),
            version: self.version.clone(),
            features: CapabilityFeaturesV1 {
                keyword_search: self.features.keyword_search,
                semantic_search: self.features.semantic_search,
                hybrid_recall: self.features.hybrid_recall,
                query_expansion: self.features.query_expansion,
                auto_consolidation: self.features.auto_consolidation,
                auto_tagging: self.features.auto_tagging,
                contradiction_analysis: self.features.contradiction_analysis,
                cross_encoder_reranking: self.features.cross_encoder_reranking,
                memory_reflection: self.features.memory_reflection.enabled,
                embedder_loaded: self.features.embedder_loaded,
            },
            models: self.models.clone(),
        }
    }

    /// v0.7.0 (A1+A2+A3+A4): project the report into the v3 shape.
    ///
    /// v3 = v2 +
    ///   - top-level `summary` (A1) — terse description of operational
    ///     access plus the three named recovery paths.
    ///   - top-level `to_describe_to_user` (A2) — plain-English
    ///     end-user-facing sentence the LLM should repeat verbatim
    ///     when asked "what tools do you have?". No MCP jargon.
    ///   - top-level `tools` (A3) — per-tool array carrying name,
    ///     family, `loaded`, and `callable_now`. `callable_now`
    ///     combines profile-side loaded-state with the
    ///     `[mcp.allowlist]` agent-can-call decision so an LLM that
    ///     keeps a manifest cache doesn't need to ask twice to know
    ///     whether a tool will resolve.
    ///   - top-level `agent_permitted_families` (A4, optional) — when
    ///     the `[mcp.allowlist]` is enabled AND an `agent_id` is
    ///     provided, lists the family names the requesting agent is
    ///     allowed to access (collapses every callable_now=true entry's
    ///     family to a unique list). When the allowlist is disabled or
    ///     no agent_id is provided, the field is omitted from the wire
    ///     (so v2-shaped consumers see no churn from A4 alone).
    ///
    /// All four are computed by the caller from the live `Profile` +
    /// `McpConfig` + `agent_id` state because the [`Capabilities`]
    /// struct itself doesn't know which families the MCP server
    /// actually advertised or which agent is asking.
    ///
    /// A5 bumps the default wire shape to v3. v2 stays supported
    /// indefinitely.
    #[must_use]
    pub fn to_v3(
        &self,
        summary: String,
        to_describe_to_user: String,
        tools: Vec<ToolEntry>,
        agent_permitted_families: Option<Vec<String>>,
        your_harness_supports_deferred_registration: Option<bool>,
    ) -> CapabilitiesV3 {
        CapabilitiesV3 {
            schema_version: "3".to_string(),
            federation_security: self.federation_security.clone(),
            deployment_shape: self.deployment_shape.clone(),
            tls_profile: self.tls_profile.clone(),
            summary,
            to_describe_to_user,
            tools,
            agent_permitted_families,
            your_harness_supports_deferred_registration,
            tier: self.tier.clone(),
            version: self.version.clone(),
            features: self.features.clone(),
            models: self.models.clone(),
            permissions: self.permissions.clone(),
            hooks: self.hooks.clone(),
            compaction: self.compaction.clone(),
            approval: self.approval.clone(),
            transcripts: self.transcripts.clone(),
            hnsw: self.hnsw.clone(),
            // v0.7 J1 — propagate the resolved KG backend tag verbatim.
            // None when no SAL adapter is wired (every pre-J2 build);
            // `Some("age" | "cte")` once the SAL handle is threaded.
            kg_backend: self.kg_backend.clone(),
            // L1-1 — propagate the memory-kind set verbatim.
            memory_kinds: self.memory_kinds.clone(),
            // L3-5 — four new substrate-honesty blocks. Built from
            // compile-time anchors (the per-block `::current()`
            // constructor) so the wire shape reflects the actual
            // implementation surface, not a static template.
            reflection: CapabilityReflection::current(),
            skills: CapabilitySkills::current(),
            forensic: CapabilityForensic::current(),
            governance: CapabilityGovernance::current(),
            // v0.7.0 WT-1-G — operator-facing atomisation surface.
            // Anchored at compile time against the WT-1-{A..F} ships
            // (engine, curator, hook, recall guard, forensic bundle,
            // MCP tool, CLI subcommand).
            atomisation: CapabilityAtomisation::current(),
            // v0.7.x Form 6 (issue #759) — Batman-taxonomy memory-kind
            // vocabulary surface. Anchored at compile time against the
            // [`crate::models::MemoryKind`] enum + the recall-filter /
            // CLI / auto-classify wiring shipped under Form 6.
            memory_kind_vocab: CapabilityMemoryKindVocab::current(),
            // v0.7.0 Form 5 (issue #758) — confidence-calibration
            // surface. Anchored at compile time against the
            // `crate::confidence` module (derive, shadow, decay,
            // calibrate), the `ai-memory calibrate confidence` CLI
            // subcommand, and the `memory_calibrate_confidence` MCP
            // tool.
            confidence_calibration: CapabilityConfidenceCalibration::current(),
            // v0.7.0 #973 Item C — do-calculus / Ortega-de-Freitas
            // narrative surface. Helper does the source-tree honesty
            // check at the comment site; see the helper's docstring.
            provenance_substrate_layer: default_capability_provenance_substrate_layer(),
            // #10521 Phases 3 & 4 — propagate cryptographic posture telemetry.
            crypto_posture: self.crypto_posture.clone(),
        }
    }
}

/// v0.7.0 A3 — per-tool entry in the capabilities-v3 `tools` array.
///
/// `loaded` mirrors `Profile::loads(name)` — true when the active
/// profile would advertise this tool in `tools/list`.
///
/// `callable_now` is the AND of `loaded` with the
/// `[mcp.allowlist]` per-agent gate. When the allowlist is disabled
/// (no `[mcp.allowlist]` table or empty table), `callable_now ==
/// loaded`. When the allowlist is active and the requesting agent
/// has no entry granting the tool's family, `callable_now == false`
/// even though `loaded == true`.
///
/// LLMs that cache the v3 manifest can use this to skip a doomed
/// JSON-RPC call rather than discover -32601 the hard way.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolEntry {
    /// Fully-qualified MCP tool name (e.g., `memory_store`).
    pub name: String,
    /// Family the tool belongs to. Always one of the eight canonical
    /// family names (`core`, `lifecycle`, `graph`, etc.) or
    /// `"always_on"` for the `memory_capabilities` bootstrap which
    /// doesn't sit in any single family from a registration standpoint.
    pub family: String,
    /// Whether the active profile's family set includes this tool's
    /// family (i.e., it appears in `tools/list`).
    pub loaded: bool,
    /// `loaded && agent_can_call(agent_id, family)`. When the
    /// `[mcp.allowlist]` is disabled, `callable_now == loaded`.
    pub callable_now: bool,
    /// v0.7.0 issue #803 — 0-2 worked examples for the tool.
    /// `skip_serializing_if = "Vec::is_empty"` strips the field
    /// for any tool without curated examples.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<ToolExample>,
}

/// v0.7.0 issue #803 — single worked example for `tools[].examples`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolExample {
    pub call: serde_json::Value,
    pub description: String,
}

// ---------------------------------------------------------------------------
// Capabilities v3 — v0.7.0 attested-cortex schema (additive over v2)
// ---------------------------------------------------------------------------

/// v0.7.0 capabilities schema (A1 increment). Additive over [`Capabilities`]
/// (v2): the top-level `summary` field carries a pre-computed,
/// plain-language description of the LLM's operational tool surface so
/// reasoning-class LLMs converge on accurate first-answer descriptions
/// without having to traverse `families[]` and count manually.
///
/// Wire selection: clients opt in via `accept="v3"` on the MCP
/// `memory_capabilities` call, or `Accept-Capabilities: v3` over HTTP
/// (HTTP wiring lands with A5). Default response remains v2 until A5
/// flips the default. v2 stays supported indefinitely.
///
/// Increment plan: A2 adds `to_describe_to_user`, A3 adds per-tool
/// `callable_now`, A4 adds `agent_permitted_families`. A5 bumps the
/// default wire shape and seals v3 as the recommended client target.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilitiesV3 {
    /// #3582: same daemon boot snapshot as the v2 projection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federation_security: Option<crate::models::peer_posture::Report>,
    /// #3700: same deployment-shape snapshot as the v2 projection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_shape: Option<crate::config::shape::detector::ShapeAssessment>,
    /// #10521 Phase 1: active TLS cryptographic profile telemetry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_profile: Option<CapabilityTlsProfile>,
    /// Schema-version discriminator. Always `"3"` in v0.7.0.
    pub schema_version: String,

    /// Pre-computed plain-language summary of operational access.
    /// Carries the loaded vs total tool counts under the active profile
    /// plus the three named recovery paths (`--profile`,
    /// `memory_load_family`, `memory_smart_load`). Computed at response
    /// time from the live profile state — never cached at build time
    /// because the count of advertised tools depends on the running
    /// server's `--profile` flag.
    pub summary: String,

    /// v0.7.0 A2 — pre-computed end-user-facing sentence the LLM should
    /// repeat verbatim when an end-user asks "what tools do you have?".
    /// Distinct in tone from [`Self::summary`]: no MCP jargon, no
    /// `--profile` references, no JSON-RPC vocabulary. Reads as a
    /// normal sentence a human would say. See
    /// `docs/v0.7/canonical-phrasings.md` for the canonical
    /// substitution template + worked examples per profile.
    pub to_describe_to_user: String,

    /// v0.7.0 A3 — per-tool array carrying name, family, `loaded`, and
    /// `callable_now`. `callable_now` combines profile-side
    /// loaded-state with the `[mcp.allowlist]` agent-can-call decision
    /// so an LLM that caches this manifest can skip a doomed JSON-RPC
    /// call rather than discovering -32601 the hard way. Order matches
    /// `tool_definitions()`'s registration walk so a sequential reader
    /// gets a stable presentation.
    pub tools: Vec<ToolEntry>,

    /// v0.7.0 A4 — list of family names this agent is permitted to
    /// access via the `[mcp.allowlist]` gate. Present (with possibly
    /// an empty array) only when the allowlist is configured AND an
    /// `agent_id` was provided. Absent when the allowlist is disabled
    /// or no agent_id was provided — that absence is meaningful, not a
    /// drift, hence `Option<Vec<String>>` + `skip_serializing_if`.
    ///
    /// LLMs that keep a per-agent manifest cache can use this to
    /// short-circuit family-level decisions without iterating
    /// `tools[]` and counting unique families.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_permitted_families: Option<Vec<String>>,

    /// v0.7.0 B4 — whether the active MCP harness exposes tools
    /// registered *after* the initial `tools/list` to the LLM. Computed
    /// at response time from the harness detected at the
    /// `initialize.clientInfo.name` handshake (see `crate::harness`).
    ///
    /// `Some(true)` only for Claude Code today (deferred registration
    /// via `ToolSearch`). `Some(false)` for every other named harness.
    /// `None` (omitted from the wire via `skip_serializing_if`) when
    /// no `clientInfo` was captured — typically HTTP callers, or an
    /// MCP client that issued `memory_capabilities` before
    /// `initialize` (malformed but defensively handled by absence).
    ///
    /// Track B's runtime loaders (B1 `memory_load_family`, B2
    /// `memory_smart_load`) key off this bit to shape their
    /// `to_invoke` text — on `false` harnesses they advise the LLM to
    /// ask the operator for a `--profile <family>` restart rather
    /// than expect the new tools to appear mid-session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub your_harness_supports_deferred_registration: Option<bool>,

    pub tier: String,
    pub version: String,
    pub features: CapabilityFeatures,
    pub models: CapabilityModels,
    pub permissions: CapabilityPermissions,
    pub hooks: CapabilityHooks,
    pub compaction: CapabilityCompaction,
    pub approval: CapabilityApproval,
    pub transcripts: CapabilityTranscripts,

    #[serde(default)]
    pub hnsw: CapabilityHnsw,

    /// v0.7 J1 — knowledge-graph backend tag forwarded from the v2
    /// projection. `Some("age" | "cte")` once the SAL handle is
    /// threaded through `AppState`; `None` while no SAL adapter is
    /// wired. Skipped from the JSON wire when `None` so older clients
    /// that don't know the field round-trip cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kg_backend: Option<String>,

    /// L1-1 (v0.7.0) — the FROZEN LEGACY 2-element memory-kind hint,
    /// always `["observation", "reflection"]` (from
    /// `default_memory_kinds`). Forwarded verbatim from the v2
    /// projection's `memory_kinds` field and kept for back-compat with
    /// v1 / v2 capabilities consumers.
    ///
    /// This field is NOT the accepted vocabulary. The
    /// [`crate::models::memory::MemoryKind`] enum carries **16 variants
    /// at v1.0.0** ([`crate::models::MemoryKind::all`]: the 10 Form-6
    /// kinds plus Goal/Plan/Step from v0.8.0 Pillar-2 typed-cognition
    /// (#1709) plus Told/Instruction/Intervention from v1.0.0 epistemic
    /// typing (#1945)), and the substrate accepts all 16 on write. The
    /// authoritative, complete accepted vocabulary is carried on the
    /// Form-6 [`CapabilityMemoryKindVocab`] `memory_kind_vocab` block
    /// (compile-anchored to [`crate::models::MemoryKind::all`]); callers
    /// should consult that block rather than this legacy two-element
    /// list. Widening or removing this frozen field is a separate voted
    /// wire-shape change, not a doc fix.
    #[serde(default = "default_memory_kinds")]
    pub memory_kinds: Vec<String>,

    /// v0.7.0 L3-5 — recursive-learning capability surface. Every
    /// sub-field anchors a real implementation in this binary; see
    /// [`CapabilityReflection`] for the per-field audit anchors.
    #[serde(default = "default_capability_reflection")]
    pub reflection: CapabilityReflection,

    /// v0.7.0 L3-5 — Agent-Skills capability surface. Lists the seven
    /// registered `memory_skill_*` MCP tools; the round-trip guarantee
    /// is pinned by `tests/skill_test.rs`. See [`CapabilitySkills`].
    #[serde(default = "default_capability_skills")]
    pub skills: CapabilitySkills,

    /// v0.7.0 L3-5 — forensic-evidence CLI surface. Names the three
    /// driver verbs that this binary actually ships
    /// (`verify-reflection-chain`, `export-forensic-bundle`,
    /// `verify-forensic-bundle`). See [`CapabilityForensic`].
    #[serde(default = "default_capability_forensic")]
    pub forensic: CapabilityForensic,

    /// v0.7.0 L3-5 — substrate-rules governance surface. Honestly
    /// labelled `"operator_signed"` because the L1-6 loader refuses
    /// to honour unsigned rules. See [`CapabilityGovernance`].
    #[serde(default = "default_capability_governance")]
    pub governance: CapabilityGovernance,

    /// v0.7.0 WT-1-G — atomisation capability surface. Names the six
    /// operator-facing atomisation surfaces (`tool` / `cli` / `auto` /
    /// `recall_preference` / `forensic` / `curator`) plus the
    /// `derives_from` link relation that anchors atom → parent
    /// lineage. See [`CapabilityAtomisation`] for the per-field
    /// implementation anchor map.
    ///
    /// Additive over the L3-5 surface — pre-WT-1-G v3 payloads still
    /// deserialise cleanly (the `default_capability_atomisation`
    /// helper resolves to the current-implementation snapshot for any
    /// payload missing the field).
    #[serde(default = "default_capability_atomisation")]
    pub atomisation: CapabilityAtomisation,

    /// v0.7.x Form 6 (issue #759) — Batman-taxonomy memory-kind
    /// vocabulary capability surface. Names the recall-filter +
    /// auto-classify surfaces shipped under Form 6 and enumerates
    /// the substrate's full set of recognised `memory_kind` values.
    /// See [`CapabilityMemoryKindVocab`].
    ///
    /// Additive over the WT-1-G surface — pre-Form-6 v3 payloads
    /// deserialise cleanly via the
    /// `default_capability_memory_kind_vocab` helper.
    #[serde(default = "default_capability_memory_kind_vocab")]
    pub memory_kind_vocab: CapabilityMemoryKindVocab,

    /// v0.7.0 Form 5 (issue #758) — confidence-calibration capability
    /// surface. Names the five operator-facing Form-5 substrates
    /// (`auto_derive` / `shadow_mode` / `freshness_decay` /
    /// `calibration_cli` / `calibration_tool`) plus the
    /// `signals_schema` wire-shape discriminator. See
    /// [`CapabilityConfidenceCalibration`] for the per-field anchor
    /// map.
    ///
    /// Additive over the WT-1-G surface — pre-Form-5 v3 payloads still
    /// deserialise cleanly because of the
    /// `default_capability_confidence_calibration` helper.
    #[serde(default = "default_capability_confidence_calibration")]
    pub confidence_calibration: CapabilityConfidenceCalibration,

    /// v0.7.0 #973 Item C — narrative summary of the substrate's
    /// do-calculus posture.
    #[serde(default = "default_capability_provenance_substrate_layer")]
    pub provenance_substrate_layer: CapabilityProvenanceSubstrateLayer,

    /// `#10521` Phases 3 & 4 — live signature suite, hash algorithm, PQC
    /// signature availability, re-anchor backend parity, and CBOM posture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crypto_posture: Option<CapabilityCryptoPosture>,
}

/// v0.7.0 #973 Item C — substrate-layer provenance posture. Lets an
/// LLM agent self-describe ai-memory's do-calculus
/// intervention/observation distinction (Pearl 2009) per Ortega &
/// de Freitas (2026) framing. Honesty discipline: every
/// `enforcement_layers` entry must map to a shipped substrate
/// primitive in source.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityProvenanceSubstrateLayer {
    #[serde(default)]
    pub posture: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub enforcement_layers: Vec<String>,
    #[serde(default)]
    pub honest_limitations: Vec<String>,
    #[serde(default)]
    pub spec_references: SpecReferences,
}

/// v0.7.0 #973 Item C — academic citations. Vendor-neutral.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SpecReferences {
    #[serde(default)]
    pub do_calculus: String,
    #[serde(default)]
    pub interactional_agency: String,
}

#[must_use]
pub fn default_capability_provenance_substrate_layer() -> CapabilityProvenanceSubstrateLayer {
    CapabilityProvenanceSubstrateLayer {
        posture: "do_calculus_aligned".to_string(),
        summary: "ai-memory implements the do-calculus intervention/observation \
                  distinction at the substrate layer via Form 4 fact-provenance, \
                  Form 6 MemoryKind vocabulary, Form 7 agent-EXTERNAL governance, \
                  the V-4 signed-events cross-row hash chain, and the seven Gap \
                  provenance framework; stops cross-session delusion amplification \
                  but not intra-session hallucination (consumer LLM responsibility)."
            .to_string(),
        enforcement_layers: vec![
            "form_4_fact_provenance".to_string(),
            "form_6_memory_kind".to_string(),
            "form_7_agent_external_governance".to_string(),
            "signed_events_v4_chain".to_string(),
            "seven_gap_framework".to_string(),
        ],
        honest_limitations: vec![
            "intra_session_hallucination_is_consumer_responsibility".to_string(),
            "federation_reliability_via_dlq_not_silent_drop".to_string(),
        ],
        spec_references: SpecReferences {
            do_calculus: "Pearl (2009)".to_string(),
            interactional_agency: "Ortega and de Freitas (2026)".to_string(),
        },
    }
}
