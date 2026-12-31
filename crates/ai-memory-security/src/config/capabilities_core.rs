// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::capabilities_subsystems::{
    CapabilityApproval, CapabilityCompaction, CapabilityHnsw, CapabilityTranscripts,
};
use super::embedding_model::EmbeddingModel;
use super::env_consts::{
    ConfigSource, DEFAULT_EMBED_BACKFILL_BATCH, KeySource, PlannedFeature, is_zero_u64,
};
use super::permissions_state::{
    PermissionsDecisionCounts, active_capability_config, active_permissions_mode,
    permissions_decision_counts,
};
use super::resolved_inference::{
    EmbedDimSource, ResolvedEmbeddings, ResolvedLlm, ResolvedModels, ResolvedReranker,
};
use super::runtime_modes::{compaction_enabled, lineage_dag_enabled};
use super::tier_types::TierConfig;
use serde::{Deserialize, Serialize};

impl TierConfig {
    /// Produce a [`Capabilities`] (schema v2) report suitable for JSON
    /// serialisation. The MCP / HTTP `handle_capabilities_with_conn`
    /// wrapper overlays live runtime state (recall mode, reranker mode,
    /// embedder-loaded flag) and live DB counts (active rules, hook
    /// registrations, pending approvals) before the report goes on the
    /// wire.
    ///
    /// v2 honesty patch (P1, v0.6.3.1): `recall_mode_active` and
    /// `reranker_active` start at conservative defaults (`disabled` /
    /// `off`); the wrapper updates them based on the *runtime* embedder
    /// + reranker handles, not the *configured* tier values.
    ///
    /// **#1168 back-compat shim.** Delegates to
    /// [`Self::capabilities_with_resolved`] with a
    /// [`ResolvedModels::from_tier_preset`] triple so the
    /// pre-#1168 wire shape is byte-equal for callers (legacy tests,
    /// migrate-tool diagnostics) that don't load an operator
    /// [`crate::config::AppConfig`]. Production wrappers MUST call
    /// [`Self::capabilities_with_resolved`] directly with
    /// [`crate::config::AppConfig::resolve_models`] output — otherwise
    /// `memory_capabilities.models.*` drifts from the live LLM /
    /// embedder / reranker wiring.
    pub fn capabilities(&self) -> Capabilities {
        self.capabilities_with_resolved(&ResolvedModels::from_tier_preset(self))
    }

    /// v0.7.x (issue #1168) — resolver-aware capabilities builder.
    ///
    /// Identical to [`Self::capabilities`] except `models.embedding` /
    /// `models.llm` / `models.cross_encoder` come from the
    /// operator-resolved `models` triple (built via
    /// [`crate::config::AppConfig::resolve_models`]) instead of the compiled tier
    /// preset. This is the production entry point used by every
    /// `handle_capabilities_with_conn[_v3]` wrapper post-#1168.
    ///
    /// The display logic mirrors the boot banner
    /// (`src/cli/boot.rs` `BootManifest::build`): Ollama-backend LLM
    /// emits the bare model id (legacy banner shape); other backends
    /// emit `backend:model`. Embedder + reranker respect the
    /// tier-preset disable flag so the keyword tier still reports
    /// `embedding="none"` even if an operator left a stale
    /// `[embeddings]` block in their config.
    #[must_use]
    pub fn capabilities_with_resolved(&self, models: &ResolvedModels) -> Capabilities {
        let has_embeddings = self.embedding_model.is_some();
        let has_llm = self.llm_model.is_some();

        Capabilities {
            // Capabilities schema v2 — see `Capabilities` doc comment.
            schema_version: "2".to_string(),
            federation_security: None,
            deployment_shape: None,
            tls_profile: Some(CapabilityTlsProfile::current()),
            tier: self.tier.as_str().to_string(),
            version: crate::PKG_VERSION.to_string(),
            features: CapabilityFeatures {
                keyword_search: true,
                semantic_search: has_embeddings,
                hybrid_recall: has_embeddings,
                query_expansion: has_llm,
                auto_consolidation: has_llm,
                auto_tagging: has_llm,
                contradiction_analysis: has_llm,
                cross_encoder_reranking: self.cross_encoder,
                // v0.7.0 recursive-learning (issue #655): the primitive
                // shipped — Tasks 1-6 landed on
                // `feat/v0.7.0-recursive-learning`. Flag is enabled and
                // pinned to the shipping version `v0.7.0`. (Pre-ship,
                // this was `PlannedFeature::planned("v0.7+")` to keep
                // the v2 honesty contract honest while the substrate
                // primitive was on the roadmap.)
                memory_reflection: PlannedFeature {
                    planned: false,
                    version: "v0.7.0".to_string(),
                    enabled: true,
                },
                // Default false — the HTTP/MCP capabilities handler
                // overwrites this with the live runtime state when it
                // has access to the embedder handle.
                embedder_loaded: false,
                // Conservative defaults; the handler wrapper overlays the
                // live runtime state (`hybrid` when embedder is loaded,
                // `keyword_only` when it is not, `degraded` if the load
                // failed, `disabled` for the keyword tier).
                recall_mode_active: RecallMode::Disabled,
                // Conservative default; overwritten when the wrapper has
                // the actual reranker handle. `off` means no reranker is
                // configured; `lexical_fallback` means the neural model
                // failed to materialize; `neural` means the BERT
                // cross-encoder is loaded.
                reranker_active: RerankerMode::Off,
                // v0.7.0 L2-8 — default reflection boost (1.2, +0.05/depth,
                // cap=3). The MCP/HTTP wrapper overlays the live wrapper
                // config when a `BatchedReranker` handle is available.
                reflection_boost: ReflectionBoostReport::default(),
                // v0.9.0 G13-mem (#1859) — live process-wide flag; false
                // until the boot seed (or a caller) flips it on.
                lineage_dag: lineage_dag_enabled(),
            },
            models: build_capability_models(self, models),
            // v2 dynamic blocks — start at zero-state defaults. The MCP
            // and HTTP `handle_capabilities` wrappers overwrite these
            // with live counts when they have a `&Connection` handle.
            //
            // Honesty patch (P1): `permissions.mode` is `"advisory"`
            // until P4 lands the enforcement gate. Was `"ask"`, which
            // implied an active prompt loop that does not exist.
            // `rule_summary`, `hooks.by_event`, `approval.subscribers`,
            // and `approval.default_timeout_seconds` were dropped in v2
            // because they have no backing implementation.
            permissions: CapabilityPermissions {
                // v0.7.0 K3: surface the *active* mode (the one the
                // gate will actually consult), not a hard-coded string.
                // Falls through to the K3 default (`advisory`) when
                // `[permissions].mode` is unset in `config.toml`.
                mode: active_permissions_mode().as_str().to_string(),
                active_rules: 0,
                governed_namespace_standards: None,
                // v0.7.0 K5: zero-state — no policies known until the
                // overlay queries the live DB. `Vec::is_empty` means
                // the field is omitted from the wire entirely (matches
                // the v0.6.3.1 honesty disclosure that this field was
                // previously dropped because no per-rule serializer
                // existed; K5 ships the serializer).
                rule_summary: Vec::new(),
                // v0.6.3.1 (P4, G1): chain-walking enforcement landed
                // in this release. Surface "enforced" so consumers can
                // distinguish a governed deployment from the historical
                // "display_only" posture.
                inheritance: Some("enforced".to_string()),
                // v0.7.0 K3: per-mode decision counts. Snapshot at
                // capability-build time so operators can correlate
                // doctor reports with capability responses.
                decision_counts: Some(permissions_decision_counts()),
                // v0.9.0 G10.1 (#1827): capability-token posture —
                // master switch + issuer-allowlist size, mirroring the
                // `ai-memory doctor` governance section.
                capability_tokens_enabled: Some(active_capability_config().enabled),
                capability_issuers: Some(active_capability_config().issuer_count()),
            },
            hooks: CapabilityHooks::default(),
            // v1.0.0 #2400 — compaction SHIPPED at v0.8.0 (#1749 live
            // `ConsolidationPass`); report `shipped` carrying the runtime
            // enabled state (`AI_MEMORY_COMPACTION_ENABLED` #81, seeded at boot)
            // instead of the pre-#2400 `planned()` under-claim. `enabled`
            // defaults `false` in an unseeded raw-library / test process, which
            // is also the compiled config default.
            compaction: CapabilityCompaction::shipped(compaction_enabled()),
            approval: CapabilityApproval {
                pending_requests: 0,
                deferred_audit_dlq_size: 0,
            },
            // v0.7.0 #1324 — substrate ships at v0.7.0; flag reads
            // `planned: false, enabled: false` until an operator wires
            // the R5 extraction hook and rows land in `memory_transcripts`.
            // The MCP / HTTP overlay flips `enabled: true` when the live
            // count is non-zero.
            transcripts: CapabilityTranscripts::shipped(),
            hnsw: CapabilityHnsw::default(),
            // v0.7 J1 — populated by the SAL wrapper at runtime when a
            // Postgres adapter is active. None at config-construction
            // time (no SAL handle here); the MCP/HTTP wrapper overlays
            // the live tag from `PostgresStore::kg_backend()` once
            // J2 wires the SAL into AppState.
            kg_backend: None,
            // L1-1 — always static for v0.7.0; Goal/Plan/Step/Decision
            // land in L1-6/v0.8.0.
            memory_kinds: default_memory_kinds(),
            // #10521 Phases 3 & 4 — active signature suite, hash algorithm,
            // PQC signature & re-anchor posture telemetry.
            crypto_posture: Some(CapabilityCryptoPosture::current()),
        }
    }
}

// ---------------------------------------------------------------------------
// Capability reporting
// ---------------------------------------------------------------------------

/// Top-level capabilities report for a running instance.
///
/// Schema versions:
/// - **v1** (legacy, pre-v0.6.3.1): `tier`, `version`, `features`,
///   `models`. Reachable via `Accept-Capabilities: v1` (HTTP) or the MCP
///   `accept` argument set to `"v1"`. See [`crate::config::CapabilitiesV1`].
/// - **v2** (v0.6.3.1 honesty patch): `schema_version="2"` plus the
///   `permissions`, `hooks`, `compaction`, `approval`, `transcripts`
///   blocks. v1 fields preserved at the same top-level paths — old
///   clients that read v2 by name continue to work for the un-dropped
///   fields. Default response shape.
///
/// **v2 honesty patch (P1, v0.6.3.1):**
/// - `features.recall_mode_active` and `features.reranker_active` are
///   *runtime* state, not config-derived flags.
/// - `features.memory_reflection` is now a `{planned, version, enabled}`
///   object, not a `bool`.
/// - `compaction` and `transcripts` carry the same planned-feature
///   shape so operators can distinguish "disabled but built" from "not
///   in this build."
/// - `permissions.mode = "advisory"` until the enforcement gate ships
///   in P4. Was `"ask"`, which implied an active interactive loop.
/// - The following fields were **removed** because no backing
///   implementation exists: `permissions.rule_summary`,
///   `hooks.by_event`, `approval.subscribers`,
///   `approval.default_timeout_seconds`.
/// `#10521` Phase 1 — live TLS cryptographic profile telemetry advertised via
/// capabilities bootstrap (`memory_capabilities` / `/capabilities`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityTlsProfile {
    /// Active profile name (`"interop"`, `"cnsa2"`, or `"classical"`).
    pub profile: String,
    /// Underlying rustls crypto provider (`"aws-lc-rs"`).
    pub provider: String,
    /// True when post-quantum key exchange (`X25519MLKEM768` or `MLKEM1024`)
    /// is offered on TLS 1.3 connections.
    pub pq_kx_enabled: bool,
    /// First-preference key-exchange group (`"X25519MLKEM768"`, `"MLKEM1024"`,
    /// or `"X25519"`).
    pub preferred_kx_group: String,
    /// True only for `"cnsa2"` (TLS 1.3 + `MLKEM1024` + `TLS_AES_256_GCM_SHA384`
    /// transport only; X.509 certificate verification remains classical pending
    /// upstream rustls ML-DSA cert support).
    pub cnsa2_transport_only: bool,
}

impl CapabilityTlsProfile {
    /// Snapshot the currently active TLS profile from [`crate::tls::active_tls_profile`].
    #[must_use]
    pub fn current() -> Self {
        let profile = crate::tls::active_tls_profile();
        Self {
            profile: profile.as_str().to_string(),
            provider: "aws-lc-rs".to_string(),
            pq_kx_enabled: profile.pq_kx_enabled(),
            preferred_kx_group: profile.preferred_kx_group_name().to_string(),
            cnsa2_transport_only: profile.is_cnsa2(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Capabilities {
    /// #3582: daemon's own boot evaluation, shared by SQLite/PostgreSQL and
    /// MCP/HTTP. Absent when this process has not evaluated federation boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federation_security: Option<crate::models::peer_posture::Report>,
    /// #3700: the daemon's deployment-shape / posture boot snapshot (fleet
    /// vs singleton, posture, origin, whether they match). Absent when this
    /// process has not evaluated its shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_shape: Option<crate::config::shape::detector::ShapeAssessment>,
    /// #10521 Phase 1: active TLS cryptographic profile telemetry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_profile: Option<CapabilityTlsProfile>,
    /// Schema-version discriminator. Always `"2"` since v0.6.3.
    pub schema_version: String,
    pub tier: String,
    pub version: String,
    pub features: CapabilityFeatures,
    pub models: CapabilityModels,

    /// Active permission/governance rules. Pre-P4 reports the count of
    /// namespaces that have a `metadata.governance` policy attached to
    /// their standard memory; the underlying permission system itself
    /// is P4 work.
    pub permissions: CapabilityPermissions,

    /// Registered hooks. Pre-v0.7 reports webhook subscriptions as a
    /// proxy (hook system itself is v0.7 Bucket 0).
    pub hooks: CapabilityHooks,

    /// Compaction state. v0.8 work — reports `{planned, version,
    /// enabled}` until the subsystem ships.
    pub compaction: CapabilityCompaction,

    /// Approval API state. Reports the live count of pending actions
    /// from the existing `pending_actions` table.
    pub approval: CapabilityApproval,

    /// Sidechain-transcript state. v0.7 Bucket 1.7 work — reports
    /// `{planned, version, enabled}` until the subsystem ships.
    pub transcripts: CapabilityTranscripts,

    /// v0.6.3.1 (P3, G2): HNSW vector-index health. Defaults to a
    /// quiet zero-state report; the MCP/HTTP capabilities wrapper
    /// overwrites with live process counters when the index module
    /// has run an eviction.
    #[serde(default)]
    pub hnsw: CapabilityHnsw,

    /// v0.7 J1 — knowledge-graph backend tag. `"age"` when a Postgres
    /// SAL adapter probed Apache AGE successfully at connect time;
    /// `"cte"` when the deployment falls back to the recursive-CTE
    /// path (every SQLite deployment + Postgres without AGE
    /// installed). `None` when no SAL adapter is wired (the active
    /// dispatch path through the legacy `crate::db` free functions
    /// pre-J2). Operators consult this through `ai-memory doctor` and
    /// `memory_capabilities` to verify which traversal path their
    /// daemon actually runs. Skipped from the JSON wire when `None`
    /// so v1 / v2 clients that don't know the field round-trip cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kg_backend: Option<String>,

    /// L1-1 (v0.7.0) — the legacy lifecycle hint surfaced on older
    /// capabilities envelopes (`["observation", "reflection"]`). The
    /// authoritative, complete accepted vocabulary lives on the Form-6
    /// `memory_kind_vocab` block (compile-anchored to
    /// [`crate::models::MemoryKind::all`]) — including the Form-6
    /// Batman variants (#759) and the v0.8.0 Goal/Plan/Step
    /// typed-cognition kinds (#1709). Callers should consult that block
    /// rather than hardcoding the list.
    ///
    /// `#[serde(default)]` keeps older capabilities consumers that
    /// don't know the field from breaking.
    #[serde(default = "default_memory_kinds")]
    pub memory_kinds: Vec<String>,

    /// `#10521` Phases 3 & 4 — live signature suite, hash algorithm, PQC
    /// signature availability, re-anchor backend parity, and CBOM posture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crypto_posture: Option<CapabilityCryptoPosture>,
}

/// `#10521` Phases 3 & 4 — machine-checkable cryptographic posture for
/// signatures, hash versioning, re-anchor ceremonies, federation multi-sig,
/// at-rest Envelope v3, and CBOM reporting (additive alongside `tls_profile`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityCryptoPosture {
    /// Active signature suite (`"ed25519"`, `"mldsa87"`, or `"hybrid-ed25519-mldsa87"`).
    pub active_signature_suite: String,
    /// All signature suites compiled and verifiable by this binary.
    pub supported_signature_suites: Vec<String>,
    /// Active algorithm-tagged hash algorithm (`"sha256"`, `"sha384"`, `"sha512"`).
    pub active_hash_algorithm: String,
    /// All supported algorithm-tagged hash algorithms.
    pub supported_hash_algorithms: Vec<String>,
    /// True when FIPS 204 ML-DSA-87 post-quantum signatures are compiled in and
    /// verified runnable (`aws-lc-rs`).
    pub pqc_signatures_available: bool,
    /// Backends supporting the `re-anchor/v1` crypto-agility ceremony (`#2004`, `#2217`).
    pub reanchor_backends: Vec<String>,
    /// True when multi-value `X-Memory-Sig: ed25519=..., mldsa87=...` is wired
    /// into live federation send/receive verification.
    pub federation_multi_sig_supported: bool,
    /// True when the active `AI_MEMORY_SIGNATURE_SUITE` knob enables PQ or
    /// hybrid multi-value federation signatures at runtime.
    #[serde(default)]
    pub federation_multi_sig_active: bool,
    /// True when at-rest encryption AND post-quantum Envelope v3 (`0x06`,
    /// ML-KEM-1024 + AES-256-GCM) are BOTH active for new writes right now.
    #[serde(default)]
    pub envelope_v3_active: bool,
    /// True when the compiled TLS provider (`aws-lc-rs`) exposes post-quantum
    /// key exchange (`MLKEM1024` / `X25519MLKEM768`).
    #[serde(default)]
    pub pqc_tls_compiled: bool,
    /// Runtime surfaces currently enforcing `active_hash_algorithm`.
    #[serde(default)]
    pub hash_algorithm_enforced_surfaces: Vec<String>,
    /// Supported Cryptographic Bill of Materials format (`"CycloneDX-1.6"`).
    pub cbom_format: String,
}

impl CapabilityCryptoPosture {
    /// Snapshot the live cryptographic posture from compile-time capabilities
    /// and active runtime config/state (zero hardcoded claims for inactive knobs).
    #[must_use]
    pub fn current() -> Self {
        use crate::identity::hash_alg::{HashAlgorithm, active_hash_algorithm};
        use crate::identity::suite::{SuiteId, active_signature_suite};
        #[cfg(feature = "sal-postgres")]
        let reanchor_backends = vec!["sqlite".to_string(), "postgres".to_string()];
        #[cfg(not(feature = "sal-postgres"))]
        let reanchor_backends = vec!["sqlite".to_string()];
        let active_suite = active_signature_suite();
        let supported_suites: Vec<String> = SuiteId::all()
            .iter()
            .map(|s| s.as_str().to_string())
            .collect();
        let pqc_signatures_available = SuiteId::all().contains(&SuiteId::MlDsa87);
        let federation_multi_sig_supported = pqc_signatures_available;
        let federation_multi_sig_active =
            federation_multi_sig_supported && active_suite != SuiteId::Ed25519Sha256;
        let envelope_v3_active = crate::encryption::encryption_enabled(None)
            && crate::encryption::active_envelope_v3_enabled();
        let pqc_tls_compiled =
            crate::tls::tls_crypto_provider_for_profile(crate::tls::TlsProfile::Cnsa2)
                .kx_groups
                .iter()
                .any(|g| g.name() == rustls::NamedGroup::MLKEM1024);
        let hash_algorithm_enforced_surfaces = vec![
            "webhooks".to_string(),
            "approvals".to_string(),
            crate::models::field_names::CAPABILITIES.to_string(),
            "backup_manifests".to_string(),
        ];
        Self {
            active_signature_suite: active_suite.as_str().to_string(),
            supported_signature_suites: supported_suites,
            active_hash_algorithm: active_hash_algorithm().as_str().to_string(),
            supported_hash_algorithms: HashAlgorithm::ALL
                .iter()
                .map(|h| h.as_str().to_string())
                .collect(),
            pqc_signatures_available,
            reanchor_backends,
            federation_multi_sig_supported,
            federation_multi_sig_active,
            envelope_v3_active,
            pqc_tls_compiled,
            hash_algorithm_enforced_surfaces,
            cbom_format: "CycloneDX-1.6".to_string(),
        }
    }
}

/// v0.7.0 Gap 4 (#887) — the three thresholds powering the
/// `ConfidenceTier` enum. `confirmed` and `likely` are inclusive
/// lower bounds; `ambiguous` is the implicit floor (everything below
/// `likely`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct ConfidenceTierThresholds {
    pub confirmed: f64,
    pub likely: f64,
    pub ambiguous: f64,
}

impl Default for ConfidenceTierThresholds {
    fn default() -> Self {
        // Mirrors the constants on `crate::models::ConfidenceTier`.
        // Cannot reference them directly here without inducing a
        // semantic cycle through `confidence::DEFAULT_HALF_LIFE_DAYS`
        // already imported in this module; the
        // `confidence_tier_thresholds_match_model_constants` test
        // below pins the agreement at build time.
        Self {
            confirmed: 0.95,
            likely: 0.7,
            ambiguous: 0.0,
        }
    }
}

/// Live recall-mode tag (P1 honesty patch). Reflects the *runtime*
/// state of the embedder + LLM, not the configured tier.
///
/// - `Hybrid` — embedder loaded; semantic + keyword blending active.
/// - `KeywordOnly` — no embedder loaded; FTS5 only.
/// - `Degraded` — embedder configured but `Embedder::load()` failed
///   (offline runner, read-only fs, missing HF token, etc.).
/// - `Disabled` — keyword-tier daemon, semantic recall not configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecallMode {
    Hybrid,
    KeywordOnly,
    Degraded,
    Disabled,
}

/// Live reranker-mode tag (P1 honesty patch). Reflects the *runtime*
/// `CrossEncoder` enum variant, not the configured `cross_encoder` flag.
///
/// - `Neural` — `CrossEncoder::Neural` loaded successfully.
/// - `LexicalFallback` — `cross_encoder` was requested but neural model
///   download or load failed; running on the lexical scorer.
/// - `Off` — no reranker handle in the daemon (non-autonomous tier).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RerankerMode {
    Neural,
    LexicalFallback,
    Off,
}

/// Boolean feature flags exposed in the capabilities report.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityFeatures {
    pub keyword_search: bool,
    pub semantic_search: bool,
    pub hybrid_recall: bool,
    pub query_expansion: bool,
    pub auto_consolidation: bool,
    pub auto_tagging: bool,
    pub contradiction_analysis: bool,
    pub cross_encoder_reranking: bool,
    /// Memory-reflection (v0.7.0): planned-feature object. Was a
    /// `bool` before the v0.6.3.1 P1 honesty patch; an object now so
    /// operators can tell "feature exists but disabled" apart from
    /// "feature not in this build".
    ///
    /// **v0.7.0 recursive-learning ship (issue #655).** The flag is
    /// `{ planned: false, version: "v0.7.0", enabled: true }` because
    /// the underlying primitive landed across Tasks 1-6 on
    /// `feat/v0.7.0-recursive-learning`:
    ///
    /// - **Column** (Task 1/8, commit `f5d8a9e`) —
    ///   `memories.reflection_depth INTEGER NOT NULL DEFAULT 0`,
    ///   first added in the recursive-learning schema bump (column
    ///   inventory lives in `docs/MIGRATION_v0.7.md`; the v0.7.0
    ///   `CURRENT_SCHEMA_VERSION` was 57 in lockstep on both sqlite
    ///   and postgres ladders — v48 added
    ///   `federation_push_dlq` (#933), v49 added 14 nullable
    ///   `archived_memories` columns (#1025), v50 extended
    ///   `agent_quotas` PK with `namespace` (#1156), v51 added
    ///   `federation_nonce_cache` (#1255 / PR #1296), v52 added
    ///   `transcript_line_dedup` (#1389 L4 / RFC-0001), v53 scoped
    ///   the `memories_au` FTS5 sync trigger to (title, content, tags)
    ///   only (R5.F5.2 / #1418)).
    ///   `Memory::reflection_depth: i32` with `#[serde(default)]` for
    ///   wire-compat with pre-v0.7.0 federation peers.
    /// - **Governance field** (Task 2/8, commit `630a6db`) —
    ///   `GovernancePolicy.max_reflection_depth: Option<u32>` (per
    ///   namespace, JSON metadata, no schema bump). Accessor
    ///   `effective_max_reflection_depth() -> u32` returns the compiled
    ///   default `3` when unset; `Some(0)` is the documented
    ///   kill-switch.
    /// - **Relation** (Task 3/8, commit `b51a3f3`) — `reflects_on`
    ///   joins the canonical `VALID_RELATIONS` set; directionality
    ///   matches `derived_from` (reflection is `source_id`, original
    ///   is `target_id`); `db::find_paths` walks it without further
    ///   work.
    /// - **MCP tool** (Task 4/8, commit `3dc76f3`) — `memory_reflect`
    ///   (`Family::Power`, tool count 51 → 52). Atomic insert of a
    ///   reflection memory + N `reflects_on` link writes inside a
    ///   single `BEGIN IMMEDIATE` / `COMMIT` transaction. Postgres
    ///   parity via inherent `PostgresStore::reflect`.
    /// - **Error variant** (Task 4/8) — `MemoryError::ReflectionDepthExceeded
    ///   { attempted: u32, cap: u32, namespace: String }` →
    ///   HTTP `409 CONFLICT`, code `REFLECTION_DEPTH_EXCEEDED`.
    /// - **Hook events** (Task 6/8, commit `fbf093c`) —
    ///   `HookEvent::PreReflect` (decision-class, `EventClass::Write`,
    ///   5s deadline, fires before the depth-cap check, `Deny`
    ///   vetoes via `ReflectError::HookVeto`) +
    ///   `HookEvent::PostReflect` (notify-class, `EventClass::Write`,
    ///   5s deadline, fires after `COMMIT`). Pipeline event count
    ///   21 → 23.
    /// - **Audit chain** (Task 5/8, commit `c61a05b`) — every
    ///   depth-cap refusal appends a `reflection.depth_exceeded` row
    ///   to the append-only `signed_events` audit table under a
    ///   canonical-CBOR payload + SHA-256 `payload_hash` +
    ///   `attest_level = "unsigned"`. Content body is deliberately
    ///   omitted (PII guarantee); hook vetoes are NOT audited by this
    ///   row (caller-policy refusals carry their own provenance).
    ///
    /// The v1 wire-shape projection collapses this object back to a
    /// single `bool` (via `Capabilities::to_v1`), so pre-v0.6.3.1
    /// clients that pinned the v1 schema continue to see the same
    /// boolean field at the same path (and now read `true`).
    pub memory_reflection: PlannedFeature,
    /// v0.6.2 (S18): runtime-observed embedder state. `semantic_search`
    /// above reflects *configured* capability (derived from the tier's
    /// `embedding_model` setting). `embedder_loaded` reflects *actual*
    /// state after `Embedder::load()` attempted to materialize the
    /// `HuggingFace` model on startup. When an operator configures the
    /// `semantic` tier but the model download or mmap fails (offline
    /// runner, read-only fs, missing tokens), `semantic_search=true`
    /// would mislead. This flag exposes the truth so setup scripts can
    /// assert the daemon is actually ready for semantic recall before
    /// dispatching scenarios. Default false; populated by
    /// `handle_capabilities` when the HTTP/MCP wrapper hands in the
    /// live embedder handle.
    #[serde(default)]
    pub embedder_loaded: bool,
    /// v0.6.3.1 (P1 honesty patch): runtime recall-mode tag. Reflects
    /// the live embedder + LLM availability, not the configured tier.
    /// See [`RecallMode`].
    #[serde(default = "default_recall_mode")]
    pub recall_mode_active: RecallMode,
    /// v0.6.3.1 (P1 honesty patch): runtime reranker-mode tag.
    /// Reflects the live `CrossEncoder` variant. See [`RerankerMode`].
    #[serde(default = "default_reranker_mode")]
    pub reranker_active: RerankerMode,
    /// v0.7.0 L2-8 — reflection-aware reranker boost configuration.
    /// `boost = 1.0` means the boost is disabled and the reranker
    /// reproduces its pre-L2-8 behavior. Default (`1.2`) is the value
    /// the daemon ships with; operators can inspect this to verify
    /// the live boost matches their configured policy. Skipped from
    /// the wire when serialising a pre-L2-8 default so older
    /// capabilities consumers round-trip cleanly.
    #[serde(default = "default_reflection_boost")]
    pub reflection_boost: ReflectionBoostReport,
    /// v0.9.0 G13-mem (#1859) — whether the memory-derivation
    /// lineage-DAG surface is live in this daemon (edge cid mirror,
    /// P-wide acyclicity guard, `memory_lineage` / `GET
    /// /api/v1/memories/{id}/lineage` / `ai-memory lineage` query
    /// surface). Reflects the PROCESS-WIDE seeded flag
    /// ([`crate::config::lineage_dag_enabled`]), so an embedder that
    /// never boots the resolver honestly reports `false`.
    #[serde(default)]
    pub lineage_dag: bool,
}

/// v0.7.0 L2-8 — per-field report of the reflection-aware reranker
/// boost surfaced through `memory_capabilities`. Mirrors
/// [`crate::reranker::ReflectionBoostConfig`] but expressed in
/// capability-report shape (serde-friendly, schema-tagged).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ReflectionBoostReport {
    /// Multiplicative boost applied to reflection-kind memories.
    /// `1.0` disables; default `1.2`.
    pub boost: f32,
    /// Per-depth additional multiplier increment. Default `0.05`.
    pub per_depth_increment: f32,
    /// Depth cap for the per-depth multiplier. Default `3`.
    pub max_depth_cap: u32,
}

impl Default for ReflectionBoostReport {
    fn default() -> Self {
        Self {
            boost: crate::models::config_defaults::DEFAULT_REFLECTION_BOOST,
            per_depth_increment:
                crate::models::config_defaults::DEFAULT_REFLECTION_PER_DEPTH_INCREMENT,
            max_depth_cap: crate::DEFAULT_REFLECTION_MAX_DEPTH_CAP,
        }
    }
}

impl From<&crate::models::reflection_boost::ReflectionBoostConfig> for ReflectionBoostReport {
    fn from(cfg: &crate::models::reflection_boost::ReflectionBoostConfig) -> Self {
        Self {
            boost: cfg.boost,
            per_depth_increment: cfg.per_depth_increment,
            max_depth_cap: cfg.max_depth_cap,
        }
    }
}

pub(super) fn default_reflection_boost() -> ReflectionBoostReport {
    ReflectionBoostReport::default()
}

/// L1-1 default: the two typed memory kinds shipping in v0.7.0.
pub(super) fn default_memory_kinds() -> Vec<String> {
    vec!["observation".to_string(), "reflection".to_string()]
}

pub(super) fn default_recall_mode() -> RecallMode {
    RecallMode::Disabled
}

pub(super) fn default_reranker_mode() -> RerankerMode {
    RerankerMode::Off
}

/// Model identifiers exposed in the capabilities report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityModels {
    pub embedding: String,
    pub embedding_dim: usize,
    pub llm: String,
    pub cross_encoder: String,
}

/// v0.7.x (issue #1168) — build the `models.*` block of the
/// capabilities report from the resolver-aware
/// [`ResolvedModels`] triple, NOT the compiled tier preset.
///
/// Display logic mirrors `src/cli/boot.rs` `BootManifest::build`
/// (v0.7.x #1146) so the boot banner and `memory_capabilities`
/// agree byte-for-byte on what backend / model the daemon is
/// wired to:
///
/// - `llm` — `"none"` when no LLM is configured; bare `model` for
///   Ollama backends (legacy banner shape); `backend:model` for
///   every OpenAI-compatible vendor (xAI, OpenAI, Anthropic,
///   Gemini, Mistral, Groq, Together,
///   Cerebras, OpenRouter, Fireworks, LMStudio, vLLM, llama.cpp).
/// - `embedding` — `"none"` when the tier preset disables the
///   embedder (`keyword` tier); otherwise the resolver's canonical
///   model string.
/// - `embedding_dim` — v0.7.x (issue #1169): sourced from
///   [`ResolvedEmbeddings::embedding_dim`] when the resolver
///   recognised the operator-picked model id (via the
///   [`crate::config::KNOWN_EMBEDDING_DIMS`] lookup); falls back to the tier preset
///   ([`EmbeddingModel::dim`]) only when the operator's model is not
///   in the table. Pre-#1169 this field was sourced ONLY from the
///   tier preset, which silently drifted the moment an operator set
///   `[embeddings].model` to anything outside the 2-family
///   [`EmbeddingModel`] enum.
/// - `cross_encoder` — `"none"` when neither the resolver nor the
///   tier preset enables the cross-encoder; otherwise the
///   resolver's model string.
#[must_use]
pub fn build_capability_models(tier: &TierConfig, models: &ResolvedModels) -> CapabilityModels {
    let llm = if models.llm.model.is_empty() {
        "none".to_string()
    } else if models.llm.is_ollama_native() {
        models.llm.model.clone()
    } else {
        models.llm.display_label()
    };

    let embedding = if tier.embedding_model.is_none() {
        // Tier-preset disabled — keep the historical "none" sentinel
        // even if a stale `[embeddings]` block remains in config.
        "none".to_string()
    } else {
        models.embeddings.model.clone()
    };

    // v0.7.x (#1169) — resolver-side dim wins when known; tier preset
    // is the back-compat fallback for unrecognised model ids and the
    // tier-disabled-embedder posture (where the field stays 0 to match
    // pre-#1169 semantics).
    let embedding_dim = if tier.embedding_model.is_none() {
        0
    } else {
        models.embeddings.embedding_dim.map_or_else(
            || tier.embedding_model.map_or(0, EmbeddingModel::dim),
            |d| d as usize,
        )
    };

    let cross_encoder = if models.reranker.enabled || tier.cross_encoder {
        models.reranker.model.clone()
    } else {
        "none".to_string()
    };

    CapabilityModels {
        embedding,
        embedding_dim,
        llm,
        cross_encoder,
    }
}

/// Permissions block (capabilities schema v2). Pre-P4 reports a live
/// count of namespace standards carrying a `metadata.governance` policy;
/// the full enforcement gate lands in P4. The honesty patch (P1)
/// renames the mode from `"ask"` (which implied an interactive prompt
/// loop) to `"advisory"` (governance metadata is recorded but not
/// enforced).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CapabilityPermissions {
    /// Enforcement mode. `"advisory"` until P4 ships the gate.
    pub mode: String,
    /// Number of namespace standards whose `metadata.governance` is
    /// non-null. Counts namespace-standard governance policies, not
    /// `governance_rules` rows (see `governance.rules_*` for live
    /// operator-signed rules counts, `#3032`).
    pub active_rules: usize,
    /// `#3032` — Explicit alias clarifying that [`Self::active_rules`] counts
    /// governed namespace standards rather than `governance_rules` rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governed_namespace_standards: Option<usize>,
    /// v0.7.0 K5: ordered list of one-line summaries — one entry per
    /// active governance policy, sorted lexicographically by namespace.
    /// Each entry names the namespace plus the policy's `write`,
    /// `promote`, `delete`, `approver`, and `inherit` values so an
    /// operator (or LLM) can see the live ruleset at a glance without
    /// fanning out per-namespace `memory_namespace_get_standard` calls.
    ///
    /// **Wire shape.** `skip_serializing_if = "Vec::is_empty"` keeps the
    /// field absent from v2 responses (which historically had no per-rule
    /// serializer — the v0.6.3.1 honesty patch dropped the field from
    /// the v2 wire entirely) when no policies are configured. v3 callers
    /// see the field on every response with policies, matching the K5
    /// spec contract that v3 brings the field back with a backing
    /// implementation.
    ///
    /// Closes the v0.6.3.1 honest-Capabilities-v2 disclosure that this
    /// field was a placeholder — the K5 increment ships the per-rule
    /// serializer that was previously missing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_summary: Vec<String>,
    /// v0.6.3.1 (P4, audit G1): governance-inheritance posture.
    /// `"enforced"` = `resolve_governance_policy` walks the namespace
    /// chain leaf-first and returns the most-specific policy (with
    /// `inherit: false` short-circuiting). Pre-v0.6.3.1 was
    /// `"display_only"` — the UI surfaced the chain but the gate
    /// consulted only the leaf, leaving children of governed parents
    /// completely ungoverned. The field is `Option<String>` so older
    /// capabilities responses (without the field) round-trip cleanly
    /// via `#[serde(default)]`.
    #[serde(default)]
    pub inheritance: Option<String>,
    /// v0.7.0 K3: per-mode decision counts since process start. Lets
    /// operators verify the gate is actually being consulted and spot
    /// drift between advertised policy and enforced policy. `None` on
    /// older responses (`#[serde(default)]` round-trips cleanly).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_counts: Option<PermissionsDecisionCounts>,
    /// v0.9.0 G10.1 (#1827): whether the macaroon capability-token
    /// grant layer is enabled (`[capabilities].enabled` resolved with
    /// the `AI_MEMORY_CAPABILITIES` override). `None` on older
    /// responses (`#[serde(default)]` round-trips cleanly).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_tokens_enabled: Option<bool>,
    /// v0.9.0 G10.1 (#1827): size of the closed capability-issuer
    /// allowlist (`[capabilities.issuers]` entries that resolved a
    /// pubkey + root secret at boot). `None` on older responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_issuers: Option<usize>,
}

/// Hook-pipeline block (capabilities schema v2). Pre-v0.7 reports webhook
/// subscriptions as the closest analogue. The full hook pipeline lands in
/// v0.7 Bucket 0 (arch-enhancement-spec §2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityHooks {
    /// Number of registered hook subscribers (proxy: webhook subscriptions).
    pub registered_count: usize,
    // P1 honesty patch: `by_event` was always an empty map — no event
    // registry exists. Dropped from the v2 wire schema.
    /// v0.6.3.1 P5 (G9): canonical list of webhook event types the
    /// daemon emits. Integrators pin the `subscribe(event_types: …)`
    /// filter against these strings. Always populated so downstream
    /// callers do not have to handle a missing field.
    #[serde(default = "default_webhook_events")]
    pub webhook_events: Vec<String>,
    /// v0.7.0 L1-7: total number of distinct `HookEvent` variants the
    /// pipeline supports.  Populated from the compile-time constant
    /// [`HOOK_EVENTS_COUNT`] so operators and integrations can verify
    /// they are running against the expected pipeline version without
    /// enumerating the enum.
    ///
    /// History: G2 shipped 20; G10 added the 21st; Task 6/8 added
    /// the 22nd + 23rd; L1-7 added the 24th + 25th; v0.8.0 #1709 adds
    /// the 26th + 27th (`pre_signal_send`, `post_signal_ack`) →
    /// total **27**.
    #[serde(default = "default_hook_events_count")]
    pub hook_events_count: usize,
    /// v0.7-polish SEC-15 / COR-11 (issue #780): mirror of the
    /// process-wide
    /// `crate::metrics::auto_export_spawn_failed_total` counter.
    /// Non-zero means at least one `post_reflect.auto_export` detached
    /// worker panicked or returned `Err` since process start — the
    /// reflection is committed in the DB but its on-disk markdown/json
    /// artefact did NOT land. Operators alert on a non-zero value
    /// without scraping `/metrics` directly.
    ///
    /// `skip_serializing_if = is_zero_u64` keeps healthy daemons'
    /// capabilities responses byte-identical to pre-#780 — only
    /// daemons that have actually hit the failure path see the field
    /// on the wire. The MCP/HTTP capabilities builder overlays the
    /// live value at response time.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub auto_export_spawn_failed_total: u64,
}

/// Compile-time count of `HookEvent` variants.  Updated here when new
/// variants land; the corresponding enum exhaustiveness check in
/// `src/hooks/timeouts.rs` enforces the count at test time. (#2637
/// removed the never-fired `PreArchive`, 27 → 26; #2758 removed the
/// never-fired `PreRecall` + `PreSearch` (read paths) + the whole
/// transcript hook family `PreTranscriptStore` + `PostTranscriptStore`
/// (no production transcript-write path), 26 → 22.)
pub const HOOK_EVENTS_COUNT: usize = 22;

pub(super) fn default_hook_events_count() -> usize {
    HOOK_EVENTS_COUNT
}

impl Default for CapabilityHooks {
    fn default() -> Self {
        Self {
            registered_count: 0,
            webhook_events: default_webhook_events(),
            hook_events_count: HOOK_EVENTS_COUNT,
            auto_export_spawn_failed_total: 0,
        }
    }
}

/// Default webhook events list — kept in sync with
/// `crate::subscriptions::WEBHOOK_EVENT_TYPES`. The constant lives in
/// `subscriptions.rs` (the surface that uses it at runtime); this
/// helper exists so `serde(default = …)` and `CapabilityHooks::default`
/// can fill the field without a cross-module dep on `subscriptions`.
///
/// v0.7.0 K4 — `approval_requested` joined the canonical list. The
/// `webhook_events` capability surface is the integration contract
/// for K10's Approval API HTTP+SSE handler; surfacing the event type
/// here closes the v0.6.3.1 honest-disclosure that the
/// `approval.subscribers` field was advertised but unwired.
fn default_webhook_events() -> Vec<String> {
    // v0.7.x (issue #1174 PR1 — pm-v3.1 MCP tool name sweep): the
    // three entries that ARE MCP tool names route through the
    // canonical `tool_names` consts; the remaining four are
    // subscription-event types (different namespace) and stay raw.
    use crate::models::tool_names as tn;
    vec![
        tn::MEMORY_STORE.to_string(),
        tn::MEMORY_PROMOTE.to_string(),
        tn::MEMORY_DELETE.to_string(),
        crate::models::config_defaults::webhook_events::MEMORY_LINK_CREATED.to_string(),
        crate::models::config_defaults::webhook_events::MEMORY_LINK_INVALIDATED.to_string(),
        crate::models::config_defaults::webhook_events::MEMORY_CONSOLIDATED.to_string(),
        crate::models::config_defaults::webhook_events::APPROVAL_REQUESTED.to_string(),
    ]
}

impl ResolvedModels {
    /// Back-compat constructor: synthesise a `ResolvedModels` triple
    /// from the compiled [`TierConfig`] preset alone.
    ///
    /// Yields the same [`CapabilityModels`] byte-for-byte that the
    /// pre-#1168 `TierConfig::capabilities()` produced, so legacy
    /// callers + tests that scaffold a `TierConfig` in isolation (no
    /// `AppConfig` available) continue to assert their original
    /// strings. The synthesised triple carries
    /// [`ConfigSource::CompiledDefault`] on every leaf so observers can
    /// distinguish a back-compat scaffold from an operator-resolved
    /// production triple.
    ///
    /// **Production paths** that have access to the operator
    /// [`crate::config::AppConfig`] MUST use [`crate::config::AppConfig::resolve_models`] instead.
    /// Using this helper in a production wrapper re-introduces the
    /// #1168 drift (the capabilities surface would report the tier
    /// preset instead of the operator-configured backend / model).
    #[must_use]
    pub fn from_tier_preset(tier: &TierConfig) -> Self {
        Self {
            llm: ResolvedLlm {
                backend: "ollama".to_string(),
                model: tier.llm_model.clone().unwrap_or_default(),
                base_url: "http://localhost:11434".to_string(),
                api_key: None,
                api_key_source: KeySource::None,
                source: ConfigSource::CompiledDefault,
            },
            embeddings: ResolvedEmbeddings {
                backend: "ollama".to_string(),
                url: "http://localhost:11434".to_string(),
                model: tier
                    .embedding_model
                    .map(|m| m.hf_model_id().to_string())
                    .unwrap_or_default(),
                backfill_batch: DEFAULT_EMBED_BACKFILL_BATCH,
                // v0.7.x (#1169) — back-compat constructor: source the
                // dim from the tier-preset enum directly so the
                // ResolvedModels::from_tier_preset path matches the
                // pre-#1169 capabilities byte-shape (the test invariant
                // pinned by tests/issue_1168_*::from_tier_preset_*).
                embedding_dim: tier.embedding_model.map(|m| m.dim() as u32),
                requested_dim: None,
                api_key: None,
                key_source: KeySource::None,
                // #2626 — the tier preset is a compiled table, not an
                // operator pin.
                dim_source: EmbedDimSource::CompiledTable,
                source: ConfigSource::CompiledDefault,
            },
            reranker: ResolvedReranker {
                enabled: tier.cross_encoder,
                // Back-compat: the pre-#1168 capabilities surface emitted
                // the full `cross-encoder/...` HF org-prefixed string when
                // the tier-preset enabled the cross-encoder. Preserve
                // that here so legacy assertions stay byte-equal.
                model: "cross-encoder/ms-marco-MiniLM-L-6-v2".to_string(),
                max_seq_tokens: crate::models::config_defaults::RERANK_MAX_SEQ_DEFAULT,
                source: ConfigSource::CompiledDefault,
            },
        }
    }
}
