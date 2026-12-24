// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Layer-0 config section DTOs, enums, and metadata keys shared between
//! `config` and higher-layer subsystems (`hooks`, `reranker`, `store`,
//! `handlers`, `decision`, `corroboration`, `curator`).
//!
//! Lifted out of Layer >= 1 modules during Phase 3A (`3A-2c-config`) so
//! `config` depends downward on `models` only; every originating module
//! preserves its public path via a single-SSOT `pub use` re-export.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::Memory;

// ---------------------------------------------------------------------------
// Corroboration (lifted from `store::sal_signals` and `corroboration::config`)
// ---------------------------------------------------------------------------

/// Metadata key storing the serialized [`crate::corroboration::CorroborationRecord`].
pub const CORROBORATION_METADATA_KEY: &str = "corroboration";

/// `[corroboration]` TOML configuration block in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CorroborationConfig {
    /// Minimum distinct writers required for corroboration (`0` = disabled,
    /// `>= 2` = active gate). Values `1` are treated as disabled (`0`) unless
    /// corroboration is invoked explicitly.
    #[serde(default)]
    pub require_corroboration: Option<usize>,

    /// When `true`, non-operator/non-admin callers are capped on confidence,
    /// priority, and direct `tier = "long"` writes until corroborated or
    /// explicitly promoted.
    #[serde(default)]
    pub cap_non_operator_writes: Option<bool>,

    /// Weight factor in `[0.0, 1.0]` applied when a corroborating writer
    /// belongs to a model family already represented on the memory
    /// (default `0.5`).
    #[serde(default)]
    pub same_model_family_discount: Option<f64>,

    /// Maximum confidence in `[0.0, 1.0]` allowed for non-operator
    /// `CallerProvided` writes when `cap_non_operator_writes` is enabled
    /// (default `0.75`).
    #[serde(default)]
    pub non_operator_max_confidence: Option<f64>,

    /// Maximum priority in `1..=10` allowed for non-operator writes when
    /// `cap_non_operator_writes` is enabled (default `7`).
    #[serde(default)]
    pub non_operator_max_priority: Option<i32>,
}

// ---------------------------------------------------------------------------
// Decision (lifted from `decision`)
// ---------------------------------------------------------------------------

/// `[decision]` TOML configuration section (#3806).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct DecisionSection {
    /// Decision provider backend: `"heuristic"` (default, offline), `"ollama"`,
    /// or `"http"`.
    #[serde(default)]
    pub provider: Option<String>,
    /// Minimum calibrated confidence in `[0.0, 1.0]` required to emit a
    /// non-abstained verdict (default `0.65`).
    #[serde(default)]
    pub abstain_threshold: Option<f64>,
    /// Network timeout in milliseconds for `"ollama"` / `"http"` providers
    /// (default `5_000`, clamped to `[100, 120_000]`).
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Optional base URL for `"ollama"` or `"http"` decision providers.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Optional model identifier for `"ollama"` or `"http"` decision providers.
    #[serde(default)]
    pub model: Option<String>,
}

// ---------------------------------------------------------------------------
// Hooks (lifted from `hooks::enforce` and `hooks::events`)
// ---------------------------------------------------------------------------

/// Tri-state hook-enforcement posture (#1734). Mirrors
/// [`crate::config::PermissionsMode`]. Resolved via the ladder
/// `AI_MEMORY_HOOKS_ENFORCE_MODE` env > `[hooks].enforce_mode` config >
/// compiled default [`HookEnforceMode::Off`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum HookEnforceMode {
    /// No presence check — today's behaviour (byte-identical default).
    #[default]
    Off,
    /// WARN (`hooks.enforce.violation`) + Allow when a required event has no
    /// enabled hook. The safe-rollout soak rung.
    Advisory,
    /// `Deny { code: 503 }` when a required event has no enabled hook, AND
    /// force required-event hooks to effective `fail_mode = Closed`.
    Enforce,
}

impl HookEnforceMode {
    /// Lowercase wire string for config / doctor / banner surfaces.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Advisory => "advisory",
            Self::Enforce => "enforce",
        }
    }

    /// Case-insensitive parse of `off` / `advisory` / `enforce`. Returns
    /// `None` for anything else so the resolver ladder falls through to the
    /// next rung (mirrors `AgeProjectionMode::from_str_opt`).
    #[must_use]
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "advisory" => Some(Self::Advisory),
            "enforce" => Some(Self::Enforce),
            _ => None,
        }
    }
}

/// The 22 lifecycle events the hook pipeline supports.
///
/// `HookEvent` is the *tag* an operator names in `hooks.toml`
/// (`event = "post_store"`) and the discriminator the executor
/// uses when routing a payload to its subscribed hook chain.
///
/// Payload types are defined in `crate::hooks::events` — see the per-variant
/// payload table in that module's documentation and the
/// individual variant doc-comments.
///
/// Serde uses snake_case so the on-disk and on-wire spelling
/// matches the table in `docs/v0.7/V0.7-EPIC.md` § Track G2.
///
/// # NSA CSI MCP Security mapping
///
/// Primary defense against **NSA concern (c) Poor approval workflows**
/// and implementation of **NSA recommendation (d) Constrain and
/// sandbox tool execution** + **(f) Filter and monitor output
/// pipelines and chained execution** per U/OO/6030316-26 (May 2026
/// v1.0). 22 lifecycle events (15 baseline + 5 v0.7.0 additions:
/// `PreRecallExpand`, `PreReflect`, `PostReflect`, `PreCompaction`,
/// `OnCompactionRollback`; + 2 v0.8.0 #1709 signal events:
/// `PreSignalSend`, `PostSignalAck`) give operators a substrate-side hook for
/// every memory operation, with the four-way decision contract
/// (`Allow` / `Modify` / `Deny` / `AskUser`) and chain ordering
/// (priority-desc, first-Deny short-circuits). Default-off — a v0.7
/// install with no `~/.config/ai-memory/hooks.toml` behaves
/// identically to v0.6.4. Capability inventory anchor:
/// `track_g_hook_pipeline`. Mapping narrative in
/// `docs/compliance/nsa-csi-mcp.html` §3.3 (concern c), §4.4
/// (recommendation d), and §4.6 (recommendation f).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HookEvent {
    /// Fires before a memory is persisted. Payload:
    /// [`crate::hooks::events::MemoryDelta`] (writable).
    ///
    /// WIRED at v1.0.0: `crate::mcp::consult_pre_event_gate` from the MCP
    /// store tool (`src/mcp/tools/store/mod.rs`) and the HTTP create /
    /// bulk-create handlers (`src/handlers/create.rs`, `src/handlers/bulk.rs`).
    /// The old `TODO(G3-G11)` storage-layer wiring plan was superseded by
    /// dispatch-layer gating.
    PreStore,
    /// Fires after a memory has been persisted. Payload: [`Memory`] (read-only).
    ///
    /// NOT WIRED at v1.0.0 — ZERO production fire sites (claims audit,
    /// 2026-08-22). The variant parses from `hooks.toml`, classifies, and
    /// renders in `ai-memory doctor --hooks`, but nothing in production
    /// fires it, so a configured `post_store` hook never executes. This is
    /// the #2444 false-success class condemned further down this file; the
    /// disposition (wire it, or REMOVE it the way `pre_archive` /
    /// `pre_recall` / `pre_search` were removed) is OPEN.
    PostStore,
    // #2758 — `PreRecall` REMOVED (v1.0.0). It advertised a fail-closable
    // gate over recall, but never fired in production and — since #1869/#1953
    // made recall PURE (it mutates zero rows in `memories`) — a pre-READ
    // governance gate is the wrong abstraction: there is no destructive op to
    // gate. A configurable-but-inert gate is worse than none (#2444
    // false-success class), so the variant + advertisement were removed rather
    // than wired onto a read for symmetry. Same disposition as #2637's
    // `PreArchive`. The `post_recall` NOTIFY event was retained — but see that
    // variant's doc: it has no production fire site either. (Row visibility
    // + governance are already enforced on the read path — see
    // `is_visible_to_caller` / the SAL scope=private gates.)
    /// Fires after a recall query returns. Payload:
    /// [`crate::hooks::events::RecallResult`] (read-only).
    ///
    /// NOT WIRED at v1.0.0 — ZERO production fire sites (claims audit,
    /// 2026-08-22). The #2758 comment above justified RETAINING this variant
    /// on the grounds that it "fires on real production read paths"; that
    /// was factually wrong. `RecallResult` is constructed nowhere outside
    /// this module. Same OPEN disposition as [`HookEvent::PostStore`].
    PostRecall,
    // #2758 — `PreSearch` REMOVED (v1.0.0). Same disposition as `PreRecall`
    // above: full-text search is a read path with no destructive op to gate,
    // and the variant never fired in production. Removed rather than wired onto
    // a read for symmetry. The `post_search` NOTIFY event was retained — but see
    // that variant's doc: it has no production fire site either.
    /// Fires after a full-text search returns. Payload:
    /// [`crate::hooks::events::SearchResult`] (read-only).
    ///
    /// NOT WIRED at v1.0.0 — ZERO production fire sites (claims audit,
    /// 2026-08-22); `SearchResult` is constructed nowhere outside this
    /// module. Same OPEN disposition as [`HookEvent::PostStore`].
    PostSearch,
    /// Fires before a memory is deleted. Payload:
    /// [`crate::hooks::events::MemoryRef`] (writable target id).
    ///
    /// WIRED at v1.0.0: `crate::mcp::consult_pre_event_gate` (MCP dispatch).
    PreDelete,
    /// Fires after a memory has been deleted. Payload:
    /// [`crate::hooks::events::MemoryRef`] (read-only).
    ///
    /// NOT WIRED at v1.0.0 — ZERO production fire sites (claims audit,
    /// 2026-08-22). Same OPEN disposition as [`HookEvent::PostStore`].
    PostDelete,
    /// Fires before a tier promotion. Payload:
    /// [`crate::hooks::events::PromoteDelta`] (writable target tier).
    ///
    /// WIRED at v1.0.0: `crate::mcp::consult_pre_event_gate` (MCP dispatch).
    PrePromote,
    /// Fires after a tier promotion. Payload:
    /// [`crate::hooks::events::PromoteResult`] (read-only).
    ///
    /// NOT WIRED at v1.0.0 — ZERO production fire sites (claims audit,
    /// 2026-08-22). Same OPEN disposition as [`HookEvent::PostStore`].
    PostPromote,
    /// Fires before a link is created. Payload:
    /// [`crate::hooks::events::LinkDelta`] (writable).
    ///
    /// WIRED at v1.0.0: `crate::mcp::consult_pre_event_gate` (MCP dispatch)
    /// and the HTTP links handler (`src/handlers/links.rs`).
    PreLink,
    /// Fires after a link has been created. Payload:
    /// [`crate::hooks::events::Link`] (read-only).
    ///
    /// NOT WIRED at v1.0.0 — ZERO production fire sites (claims audit,
    /// 2026-08-22). Same OPEN disposition as [`HookEvent::PostStore`].
    PostLink,
    /// Fires before a consolidation pass runs. Payload:
    /// [`crate::hooks::events::ConsolidationDelta`] (writable).
    ///
    /// WIRED at v1.0.0: `crate::mcp::consult_pre_event_gate` (MCP dispatch)
    /// and `src/handlers/power_consolidation.rs`.
    PreConsolidate,
    /// Fires after a consolidation pass completes. Payload:
    /// [`crate::hooks::events::ConsolidationResult`] (read-only).
    ///
    /// NOT WIRED at v1.0.0 — ZERO production fire sites (claims audit,
    /// 2026-08-22). Same OPEN disposition as [`HookEvent::PostStore`].
    PostConsolidate,
    /// Fires before a governance gate decision. Payload:
    /// [`crate::hooks::events::GovernanceContext`] (writable).
    ///
    /// #2356 (W1A6-03) — wired at the dispatch layer via
    /// `crate::mcp::consult_pre_governance_decision_gate`, consulted
    /// immediately BEFORE every production governance-decision dispatch:
    /// the HTTP handlers' `db::enforce_governance` sqlite branches and
    /// `MemoryStore::enforce_governance_action` postgres branches
    /// (create / bulk-create / delete / promote / admin import /
    /// kg entity-register), the MCP write tools' `db::enforce_governance`
    /// consults (store / update / delete / promote / forget /
    /// capture_turn), and the explicit `memory_check_agent_action`
    /// governance surface (MCP + CLI shared funnel).
    PreGovernanceDecision,
    /// Fires after a governance gate decision. Payload:
    /// [`crate::hooks::events::GovernanceDecision`] (read-only).
    ///
    /// NOT WIRED at v1.0.0 — ZERO production fire sites (claims audit,
    /// 2026-08-22). The `Pre` sibling IS wired, so governance ENFORCEMENT is
    /// unaffected; only the post-decision notify is inert. Same OPEN
    /// disposition as [`HookEvent::PostStore`].
    PostGovernanceDecision,
    /// Fires when the ANN index evicts an entry. Payload:
    /// [`crate::hooks::events::EvictionEvent`] (read-only).
    ///
    /// NOT WIRED at v1.0.0 (claims audit, 2026-08-22) — and this is the
    /// subtlest of the group: the producer (`crate::hnsw`'s eviction send)
    /// and the consumer (`crate::hooks::chain::spawn_eviction_observer` ->
    /// `fire_on_index_eviction`) BOTH exist, but nothing calls
    /// `set_eviction_sink` outside `#[cfg(test)]`, so the channel is never
    /// connected and the sink stays `None` (a no-op short-circuit). Reading
    /// either half alone suggests the event fires; it does not. Same OPEN
    /// disposition as [`HookEvent::PostStore`].
    OnIndexEviction,
    // #2637 — `PreArchive` REMOVED (v1.0.0). It advertised a fail-closable
    // gate over archiving (a REVERSIBLE op: rows move to `archived_memories`
    // and restore via `restore_archived`), but never fired in production — its
    // only reachable "fire site" (`db::archive_memory_no_tx`) is a SYNC helper
    // inside an open rusqlite write transaction / bulk-gc sweep, where a
    // blocking async hook consult would hold the single sqlite write lock
    // per-row across an unbounded hook round-trip (self-deadlock hazard). A
    // configurable-but-inert destructive-op gate is worse than none (#2444
    // false-success class), so the variant + advertisement were removed rather
    // than left lying. 5-agent vote (4d3ea1c5). PreCompaction — the one
    // genuinely-ungated destructive path (curator autonomous hard-DELETE merge)
    // — was WIRED instead (see `src/curator/compaction.rs`).
    // #2758 — BOTH transcript events REMOVED (v1.0.0). `crate::transcripts::store`
    // has ZERO production callers (every caller is inside a `#[cfg(test)]` module;
    // the L4 `memory_capture_turn` path writes `memories` + `transcript_line_dedup`,
    // not `memory_transcripts`), so NEITHER `pre_transcript_store` (a gate with no
    // reachable write path) NOR `post_transcript_store` (a notify event that never
    // fires — the same #2444 false-success shape, inert for the identical reason)
    // ever fired in production. Advertising an enforcement/notify point that never
    // fires is a false claim (the #2637 `PreArchive` disposition), so the whole
    // transcript hook family — both variants, the `TranscriptDelta`/`Transcript`
    // payload structs, and the now-uninhabited `EventClass::Transcript` — was
    // removed. CORRECTION (claims audit, 2026-08-22): this sentence originally
    // read "Unlike recall/search (whose retained `post_*` events fire on real
    // production read paths), the transcript pair had no live path at all." The
    // contrast was false — `PostRecall`/`PostSearch` have no production fire
    // site either. The transcript REMOVAL still stands on its own reasoning
    // (`crate::transcripts::store` has no production caller at all, so even the
    // `pre_*` gate guarded nothing); only the stated reason for RETAINING the
    // recall/search `post_*` pair was wrong. See each variant's doc.
    /// G10: fires *synchronously* on the recall hot path before the
    /// embedder / DB call to allow query expansion (synonyms,
    /// spelling correction, harness-specific normalization). Payload:
    /// [`crate::hooks::events::RecallExpandQuery`] (writable). Distinct from `PreRecall`
    /// because the budget is the recall p95 (50ms) — operators MUST
    /// configure this hook in `mode = "daemon"` to amortize spawn
    /// cost. Classified as [`crate::hooks::EventClass::HotPath`].
    ///
    /// Wires here at `crate::mcp::handle_recall` (top of fn).
    PreRecallExpand,
    /// v0.7.0 recursive-learning Task 6/8 — fires BEFORE the
    /// depth-cap check inside `db::reflect`. **Decision-class** hook:
    /// handlers may VETO the reflection by returning `Deny`, which
    /// propagates an error up to the caller distinct from a cap
    /// refusal (caller-policy refusals like "this agent is
    /// rate-limited" vs the substrate cap refusal Task 5 audits).
    /// Payload: [`crate::hooks::events::ReflectDelta`] (writable — handlers may rewrite the
    /// proposed reflection's tier / tags / priority / metadata before
    /// the cap check evaluates). Classified as
    /// [`crate::hooks::EventClass::Write`].
    ///
    /// Wires here at `crate::storage::reflect` step 4 (after source-load /
    /// depth computation, BEFORE step 5 cap check).
    PreReflect,
    /// v0.7.0 recursive-learning Task 6/8 — fires AFTER the
    /// reflection transaction commits. **Notify-class** hook:
    /// handlers cannot veto; their return value is ignored beyond
    /// logging. Payload: [`crate::hooks::events::ReflectResult`] (read-only — the
    /// post-commit envelope mirrors the `memory_reflect` MCP
    /// response). Classified as [`crate::hooks::EventClass::Write`].
    ///
    /// NOT WIRED at v1.0.0 — ZERO production fire sites (claims audit,
    /// 2026-08-22). The original plan ("wires here at
    /// `crate::storage::reflect` step 7, after COMMIT succeeds") was never
    /// implemented; the `PreReflect` sibling IS wired (`src/mcp/mod.rs`,
    /// `src/handlers/route_1111.rs`), so reflect GATING works and only the
    /// post-commit notify is inert. Same OPEN disposition as
    /// [`HookEvent::PostStore`].
    PostReflect,
    /// v0.7.0 L1-7 compaction pipeline — fires BEFORE a compaction
    /// pass (consolidation, reflection, …) processes a cluster.
    /// **Decision-class** hook: handlers may Allow (default), Modify
    /// (rewrite the cluster's candidate id list), Deny (abort the
    /// cluster — no summarise, no persist, no verify), or AskUser.
    /// Payload: [`crate::hooks::events::CompactionDelta`] (writable — the candidate id list
    /// and the pass name).  Classified as
    /// [`crate::hooks::EventClass::Write`].
    ///
    /// Wires here at `src/curator/compaction.rs` (before
    /// `ConsolidationPass::summarize` is called for each cluster).
    PreCompaction,
    /// v0.7.0 L1-7 compaction pipeline — fires when the verify step
    /// of a compaction pass fails.  **Notify-class** hook: handlers
    /// cannot veto; their return value is ignored beyond logging.
    /// Payload: [`crate::hooks::events::CompactionRollbackEvent`] (read-only — names the
    /// summary id and pass that failed).
    ///
    /// NOT WIRED at v1.0.0 — ZERO production fire sites (claims audit,
    /// 2026-08-22). The rollback MECHANICS did ship (#664: the Stage-6
    /// auto-rollback in `src/curator/compaction.rs` restores the pre-merge
    /// sources and removes the unverifiable summary), and that module's
    /// docs say the rollback "fires the notify-only `OnCompactionRollback`"
    /// — but no such fire site exists; the only `HookEvent::OnCompactionRollback`
    /// reference in that file is inside its `#[cfg(test)]` module. The
    /// earlier note claiming "this hook fires NOW so integrations can detect
    /// and report verify failures" was, and remains, untrue. Operators must
    /// detect verify failures from the `COMPACTION_TRACE_TARGET` WARN line
    /// instead. Same OPEN disposition as [`HookEvent::PostStore`].
    ///
    /// Classified as [`crate::hooks::EventClass::Write`].
    OnCompactionRollback,
    /// v0.8.0 Pillar-1 #1709 — fires before a signed coordination
    /// signal is persisted. Payload: `SignalDelta` (writable — a
    /// hook may rewrite the proposed signal's fields before it is
    /// committed to the append-only signal log). Mirrors the
    /// pre-write decision contract of [`HookEvent::PreStore`] /
    /// [`HookEvent::PreLink`]: handlers may Allow (default), Modify
    /// (rewrite the delta), Deny (refuse the signal), or AskUser.
    ///
    /// Classified as [`crate::hooks::EventClass::Write`].
    PreSignalSend,
    /// v0.8.0 Pillar-1 #1709 — fires after a coordination signal has
    /// been acknowledged by its recipient. Payload: `SignalAck`
    /// (read-only). **Notify-class** hook: like
    /// [`HookEvent::PostStore`] / [`HookEvent::PostConsolidate`],
    /// handlers cannot veto and their return value is ignored beyond
    /// logging.
    ///
    /// Classified as [`crate::hooks::EventClass::Write`] — the
    /// `EventClass` enum has no dedicated notify class, so notify-only
    /// post-events share the write-class deadline budget (same as
    /// [`HookEvent::PostReflect`] / [`HookEvent::OnCompactionRollback`]).
    PostSignalAck,
}

// ---------------------------------------------------------------------------
// Handlers / monitoring (lifted from `handlers::monitoring`)
// ---------------------------------------------------------------------------

/// Operator-assigned health-only scope on existing identities. No secrets.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MonitoringConfig {
    /// Ordinary enrolled agent principals restricted to health routes.
    #[serde(default)]
    pub agent_ids: Vec<String>,
    /// Existing mTLS certificate peer bindings restricted to health routes.
    #[serde(default)]
    pub peer_ids: Vec<String>,
}

// ---------------------------------------------------------------------------
// Store pool (lifted from `store::types`)
// ---------------------------------------------------------------------------

/// Default connection pool ceiling. Tuned for a mid-range ai-memory
/// daemon — operators override via the `AI_MEMORY_PG_POOL_MAX` /
/// `AI_MEMORY_PG_POOL_MIN` / `AI_MEMORY_PG_ACQUIRE_TIMEOUT_SECS` knobs
/// (resolved by `AppConfig::resolve_pg_pool` and threaded in as a
/// [`PoolConfig`]) when wiring a larger deployment.
///
/// Re-exported from `store` (the `sal`-gated module) and the
/// `sal-postgres`-gated `store::postgres` adapter so the daemon's
/// `build_store_handle` — which is `#[cfg(feature = "sal")]` and must
/// name `PoolConfig` in its signature even in a `sal`-only build with no
/// postgres adapter compiled — can reference the type.
/// Minimum compiled connection pool ceiling (`DATA-P0-3` / `#10830`).
#[cfg(feature = "sal")]
pub const DEFAULT_MAX_CONNECTIONS: u32 = 32;

/// Minimum bound of the CPU-scaled default pool ceiling (`clamp(cores * 4, 32, 128)`).
#[cfg(feature = "sal")]
pub const DEFAULT_MAX_CONNECTIONS_MIN: u32 = 32;

/// Maximum bound of the CPU-scaled default pool ceiling (`clamp(cores * 4, 32, 128)`).
#[cfg(feature = "sal")]
pub const DEFAULT_MAX_CONNECTIONS_MAX: u32 = 128;

/// Connections per logical CPU core in [`default_max_connections_for_cores`].
#[cfg(feature = "sal")]
pub const DEFAULT_MAX_CONNECTIONS_PER_CORE: u32 = 4;

/// Computes the default PostgreSQL pool ceiling for `cores` logical CPUs:
/// `clamp(cores * 4, 32, 128)` (`DATA-P0-3` / `#10830`).
#[cfg(feature = "sal")]
#[must_use]
pub fn default_max_connections_for_cores(cores: usize) -> u32 {
    u32::try_from(cores)
        .unwrap_or(u32::MAX)
        .saturating_mul(DEFAULT_MAX_CONNECTIONS_PER_CORE)
        .clamp(DEFAULT_MAX_CONNECTIONS_MIN, DEFAULT_MAX_CONNECTIONS_MAX)
}

/// Computes the host-scaled default PostgreSQL pool ceiling
/// (`clamp(cores * 4, 32, 128)`, falling back to [`DEFAULT_MAX_CONNECTIONS`]
/// when parallelism cannot be queried).
#[cfg(feature = "sal")]
#[must_use]
pub fn default_max_connections() -> u32 {
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    default_max_connections_for_cores(cores)
}

/// Default floor of always-open connections kept warm in the pool.
/// Mirrors the long-documented `min=2` posture so a daemon that has
/// gone idle still answers the next request without paying full TCP +
/// TLS + `after_connect` setup latency on a cold pool. sqlx's own
/// default is `0`; we set `2` explicitly because the prior code never
/// wired `min_connections`, leaving the documented floor un-shipped.
#[cfg(feature = "sal")]
pub const DEFAULT_MIN_CONNECTIONS: u32 = 2;

/// Default `acquire()` wait before erroring, in whole seconds.
#[cfg(feature = "sal")]
pub const DEFAULT_ACQUIRE_TIMEOUT_SECS: u64 = 30;

/// Resolved connection-pool sizing knobs threaded from
/// `AppConfig::resolve_pg_pool` down into the sqlx `PgPoolOptions`
/// build. Mirrors the `statement_timeout_secs` threading pattern: a
/// small `Copy` bundle so the connect chain takes one parameter
/// instead of three positional `u32`/`u64`s. Construct via
/// [`PoolConfig::default`] for the compiled defaults, or build
/// explicitly from resolved config.
#[cfg(feature = "sal")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolConfig {
    /// Hard ceiling on open connections (sqlx `max_connections`).
    pub max_connections: u32,
    /// Floor of always-open warm connections (sqlx `min_connections`).
    pub min_connections: u32,
    /// How long `acquire()` waits for a free connection before erroring
    /// (sqlx `acquire_timeout`), in whole seconds.
    pub acquire_timeout_secs: u64,
}

#[cfg(feature = "sal")]
impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_connections: default_max_connections(),
            min_connections: DEFAULT_MIN_CONNECTIONS,
            acquire_timeout_secs: DEFAULT_ACQUIRE_TIMEOUT_SECS,
        }
    }
}

// ---------------------------------------------------------------------------
// Curator reflection pass (lifted from `curator::reflection_pass::config`)
// ---------------------------------------------------------------------------

/// Per-namespace configuration for the reflection pass.
///
/// Defaults to `enabled = false` per #666 acceptance: reflection is
/// opt-in because (a) it depends on the Ollama LLM being available
/// at the time the pass runs, and (b) it writes new (typed) memories
/// to the namespace, which operators may want to gate by namespace
/// rather than enable globally.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
pub struct ReflectionPassConfig {
    /// When `false` (default), the pass skips this namespace entirely.
    #[serde(default)]
    pub enabled: bool,
    /// Per-namespace override of the operator-supplied `--max-depth`
    /// flag. When `None`, the pass uses the resolved governance-policy
    /// `max_reflection_depth` (default `3`) as its ceiling. When
    /// `Some(N)`, the pass refuses to *propose* a reflection whose
    /// new depth would exceed `N` (the substrate cap still applies
    /// on top — this is a curator-side guard rail, not a substrate
    /// override).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u32>,
}

impl Default for ReflectionPassConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_depth: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Reranker (lifted from `reranker::batched`)
// ---------------------------------------------------------------------------

/// v0.7.0 #1319 — post-blend score floor applied by
/// [`crate::reranker::BatchedReranker`].
///
/// **Default is [`Self::Off`]** — every existing caller observes
/// byte-identical pre-#1319 output. Operators who hit the
/// paraphrase / disjoint-vocab noise band turn it on via
/// [`crate::reranker::BatchedReranker::with_score_floor`] (constructor knob) or
/// through the resolver-side `[reranker].score_floor*` config fields
/// once they land.
///
/// **Why two shapes.** [`Self::Absolute`] is the literal "drop
/// anything below 0.5" handle the recall caller's documentation
/// suggests. [`Self::RelativeToTop`] keeps the top-of-list always
/// available — useful when the corpus is small (a 3-row recall
/// shouldn't return zero results just because every row scored
/// `0.42`) and the operator just wants a "tail cleaner".
///
/// Both variants compare the **final blended score** (after the L2-8
/// reflection boost), not the raw cross-encoder logit, so the floor
/// is comparable to the values an operator reads off `recall.memories[].score`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RerankerScoreFloor {
    /// No floor — pre-#1319 behavior. Every blended candidate is kept,
    /// regardless of score. Default.
    Off,
    /// Drop every candidate whose final blended score falls strictly
    /// below the supplied absolute value. Clamped at runtime to
    /// `[0.0, 1.0]`.
    Absolute(f64),
    /// Drop every candidate whose final blended score falls strictly
    /// below `top_score * ratio` (where `top_score` is the first row
    /// after sorting). Clamped at runtime to `[0.0, 1.0]`. The top
    /// row itself is never dropped — operators get at least one
    /// result even when the entire ranked set is in the noise band.
    RelativeToTop(f64),
}

impl Default for RerankerScoreFloor {
    fn default() -> Self {
        Self::Off
    }
}

impl RerankerScoreFloor {
    /// #1691/n14 — parse an operator config / env string into a score
    /// floor so the (previously dead)
    /// [`crate::reranker::BatchedReranker::with_score_floor`]
    /// capability is reachable from `[reranker].score_floor` and
    /// `AI_MEMORY_RERANK_SCORE_FLOOR`.
    ///
    /// Grammar (case-insensitive, whitespace-trimmed):
    /// - `off` → [`RerankerScoreFloor::Off`]
    /// - `absolute:<f>` (alias `abs:<f>`) → [`RerankerScoreFloor::Absolute`]
    /// - `relative:<f>` (aliases `rel:<f>`, `relative_to_top:<f>`) →
    ///   [`RerankerScoreFloor::RelativeToTop`]
    ///
    /// Returns `None` on any unparseable value so resolvers fall through
    /// to the next precedence layer. The numeric is clamped to
    /// `[0.0, 1.0]` at [`apply`](Self::apply) time, so an out-of-range
    /// value still parses (and is clamped on use) rather than erroring.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("off") {
            return Some(Self::Off);
        }
        let (kind, value) = s.split_once(':')?;
        let v: f64 = value.trim().parse().ok()?;
        if !v.is_finite() {
            return None;
        }
        match kind.trim().to_ascii_lowercase().as_str() {
            "absolute" | "abs" => Some(Self::Absolute(v)),
            "relative" | "rel" | "relative_to_top" => Some(Self::RelativeToTop(v)),
            _ => None,
        }
    }

    /// Apply the floor in-place to a pre-sorted (descending) vector
    /// of `(Memory, blended_score)` candidates. The implementation is
    /// extracted as a free helper so unit tests can pin the cutoff
    /// arithmetic without spinning up a [`crate::reranker::BatchedReranker`].
    ///
    /// The top row is always preserved (so a tiny corpus never
    /// returns zero results) — see [`RerankerScoreFloor::RelativeToTop`]
    /// documentation for the rationale.
    pub fn apply(&self, scored: &mut Vec<(Memory, f64)>) {
        if scored.is_empty() {
            return;
        }
        let cutoff: f64 = match *self {
            Self::Off => return,
            Self::Absolute(v) => v.clamp(0.0, 1.0),
            Self::RelativeToTop(ratio) => {
                let top = scored.first().map(|(_, s)| *s).unwrap_or(0.0);
                top * ratio.clamp(0.0, 1.0)
            }
        };
        // Walk index-first so we can preserve the top row even when
        // its score sits below `cutoff` (small-corpus invariant: the
        // floor is a tail cleaner, not a "return nothing" knob).
        let mut keep = Vec::with_capacity(scored.len());
        for (idx, (_, score)) in scored.iter().enumerate() {
            if idx == 0 || *score >= cutoff {
                keep.push(idx);
            }
        }
        // `keep` is monotonically increasing; iterate in reverse and
        // remove dropped indices so the Vec retains the descending
        // sort order from the upstream rerank.
        let mut next_keep = keep.iter().rev().copied();
        let mut want = next_keep.next();
        let mut idx = scored.len();
        while idx > 0 {
            idx -= 1;
            match want {
                Some(k) if k == idx => {
                    want = next_keep.next();
                }
                _ => {
                    scored.remove(idx);
                }
            }
        }
    }
}
