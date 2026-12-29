// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Cross-layer pure vocabulary constants, trace targets, metadata keys, and
//! shared numeric bounds (`ai-memory-core` L0).
//!
//! Zero SQL, zero `rusqlite`/`sqlx`/`axum`/`tokio`, zero L1+ imports. Every
//! moved constant is re-exported at its original module path via `pub use` so
//! existing callers compile unchanged during Phase 3A.

// ---- A2A task constants -----------------------------------------------------

/// Most finished (terminal) tasks kept per authenticated agent. Active
/// (non-terminal) tasks younger than [`A2A_ACTIVE_TASK_MAX_AGE_SECS`] are never
/// pruned.
pub const A2A_TERMINAL_TASK_RETENTION: usize = 1000;

/// Seconds after which a `SUBMITTED` or `WORKING` A2A task without an update
/// is treated as abandoned and retired to `TASK_STATE_FAILED`.
pub const A2A_ACTIVE_TASK_MAX_AGE_SECS: i64 = crate::SECS_PER_DAY;

/// Column label used in the corrupt-column error for `history_json`.
pub const COLUMN_HISTORY_JSON: &str = "history_json";

/// Column label used in the corrupt-column error for `artifacts_json`.
pub const COLUMN_ARTIFACTS_JSON: &str = "artifacts_json";

/// Column label used in the corrupt-column error for `metadata_json`.
pub const COLUMN_METADATA_JSON: &str = "metadata_json";

// ---- Auth / succession / pending-action constants --------------------------

/// Shared refusal suffix when `k_old` is not the current lineage head (#10118).
pub const SUCCESSION_ERR_NOT_HEAD: &str =
    "only the head key can hand the identity off (key-LOSS recovery lands in v1.0)";

/// Column name for the Ed25519 decision signature on `pending_actions`.
pub const COL_DECISION_SIG: &str = "decision_sig";

/// Column name for the decision-signature format version on `pending_actions`.
pub const COL_DECISION_SIG_VERSION: &str = "decision_sig_version";

/// Audit event emitted when a pending action is refused by the owner gate.
pub const EVENT_REFUSED_OWNER_GATE: &str = "pending_action.refused_owner_gate";

/// Audit event type appended once an approved pending action's effect lands.
pub const PENDING_ACTION_APPROVED_EVENT: &str = "pending_action.approved";

/// Signed audit event emitted when an approved pending action is refused at
/// execute time because the requester's current governance admission no longer
/// allows the write (#4419).
pub const PENDING_ACTION_REFUSED_STALE_ADMISSION_EVENT: &str =
    "pending_action.refused_stale_admission";

/// Refusal reason for a `mode: "vertical"` pending-store payload missing its
/// source id or `to_namespace`.
pub const MSG_VERTICAL_STORE_PAYLOAD_INCOMPLETE: &str =
    "vertical promote pending-store payload missing id or to_namespace";

// ---- Contamination / quarantine / rewind constants -------------------------

/// Routine states eligible for transition to `frozen` during `swarm_rewind`.
pub const AUTO_FREEZE_ELIGIBLE_STATES: [&str; 2] = ["draft", "active"];

/// `tracing` target for operator route-OUT WARNs (release and decontaminate).
pub const QUARANTINE_TRACE_TARGET: &str = "ai_memory::quarantine";

/// Marker key naming the root a taint propagated from.
pub const CONTAMINATED_FROM_KEY: &str = "contaminated_from";

/// Marker key recording when a deliberate rewind upgraded an existing taint.
pub const REWOUND_AT_KEY: &str = "rewound_at";

/// Metadata object key under which taint provenance is recorded on stamped rows.
pub const CONTAMINATION_METADATA_KEY: &str = "contamination";

/// Metadata marker key for swarm rewind provenance.
pub const SWARM_REWIND_MARKER_KEY: &str = "rewind";

/// Default page size for `quarantine list` (shared between CLI and HTTP).
pub const QUARANTINE_DEFAULT_LIST_LIMIT: i64 = 100;

// ---- Crypto-erase & forget-tombstone constants -----------------------------

/// Recorded actor for substrate-initiated deletes.
pub const CRYPTO_ERASE_ACTOR_DELETE: &str = "substrate:delete";

/// Recorded actor for explicit `forget` tombstones.
pub const CRYPTO_ERASE_ACTOR_FORGET: &str = "substrate:forget";

/// Recorded actor for eviction-initiated crypto erasure.
pub const CRYPTO_ERASE_ACTOR_SUBSTRATE: &str = "substrate:eviction";

/// Log message emitted when inbound federation tries to resurrect a forgotten id.
pub const FORGET_TOMBSTONE_DROP_MSG: &str =
    "rejected inbound federation write for a forgotten id (resurrection guard)";

/// `tracing` target for forget-tombstone drops.
pub const FORGET_TOMBSTONE_TRACE_TARGET: &str = "forget.tombstone";

/// Sentinel namespace recorded on a forget-tombstone for a federated delete of
/// an id this node does not hold (#8744).
pub const UNHELD_DELETE_TOMBSTONE_NAMESPACE: &str = "/federation-unheld-delete";

// ---- Confidence / scoring / limits constants -------------------------------

/// Default half-life (days) for confidence decay.
pub const DEFAULT_HALF_LIFE_DAYS: f64 = 30.0;

/// Default batch size for the boot embedding-backfill loop (#853).
pub const DEFAULT_EMBED_BACKFILL_BATCH_SIZE: usize = 64;

/// Materialised-prefix budget ceiling for `find_paths` traversals (#3196).
pub const FIND_PATHS_MAX_PREFIXES: usize = 100_000;

/// Chunk size for recall-fold batch updates.
pub const FOLD_CHUNK_MEMORIES: usize = 1000;

/// Default cap for list queries.
pub const LIST_DEFAULT_CAP: usize = 200;

/// Hard maximum limit for list queries.
pub const LIST_MAX_LIMIT: usize = 1000;

/// Hard maximum number of edges returned by per-anchor `get_links` /
/// `get_links_for_anchor` queries (`#10830` `PERF-P1-3`), bounding query
/// materialization identically across SQLite and PostgreSQL.
pub const GET_LINKS_MAX_LIMIT: usize = LIST_MAX_LIMIT;

/// Hard maximum limit for taxonomy queries.
pub const TAXONOMY_MAX_LIMIT: usize = 10_000;

/// Multiplicative recall-score penalty for a contradiction-conserved soft loser.
pub const SOFT_LOSER_SCORE_FACTOR: f64 = 0.5;

// ---- Graph / lineage / provenance constants --------------------------------

/// Supported maximum depth for KG reachability queries.
pub const KG_QUERY_MAX_SUPPORTED_DEPTH: usize = 5;

/// Depth ceiling for a lineage-DAG walk (reuses [`KG_QUERY_MAX_SUPPORTED_DEPTH`]).
pub const LINEAGE_MAX_DEPTH: usize = KG_QUERY_MAX_SUPPORTED_DEPTH;

/// Node budget ceiling for deep lineage traversals (#10646).
pub const LINEAGE_MAX_NODES: usize = 10_000;

/// Depth ceiling for deep lineage traversals (#10646).
pub const LINEAGE_MAX_SUPPORTED_DEPTH: usize = 256;

/// Provenance kind marking an explicit link edge.
pub const PROVENANCE_EXPLICIT_LINK: &str = "explicit_link";

/// Metadata key carrying provenance kind labels.
pub const PROVENANCE_KIND_KEY: &str = "provenance_kind";

/// Provenance label marking a recall consumer edge.
pub const PROVENANCE_RECALL_CONSUMER: &str = "recall_consumer";

/// Metadata key carrying caller-supplied write rationale (`why_trace`).
pub const META_KEY_WHY_TRACE: &str = "why_trace";

// ---- Schema / migration / sync / workflow constants ------------------------

/// Upper sanity bound on persisted schema versions.
pub const MAX_SCHEMA_VERSION: i64 = 100_000;

/// Label describing the live database target in schema-guard diagnostics.
pub const LIVE_TARGET_LABEL: &str = "this database";

/// `tracing` target for schema-guard events.
pub const SCHEMA_GUARD_TRACE_TARGET: &str = "schema_guard";

/// `tracing` target for governance-binding severance events (#2503).
pub const TRACE_TARGET_STANDARD_SEVERED: &str = "ai_memory::governance::standard_severed";

/// `tracing` target for action lease sweeps.
pub const LEASE_SWEEP_TRACE_TARGET: &str = "lease.sweep";

/// Shared refusal for attempts to execute a draft routine.
pub const ROUTINE_NOT_FROZEN: &str = "routine must be frozen before it can be run";

/// Namespace token recorded for an `--all-namespaces` reown.
pub const REOWN_ALL_NAMESPACES_TOKEN: &str = "*";

/// Error text when the one-row `sync_seq_counter` is absent (both backends).
pub const SYNC_SEQ_COUNTER_MISSING: &str = "sync_seq_counter row 1 is missing (v102)";

/// Structured `tracing` target for skipped undecryptable rows (#2383).
pub const UNDECRYPTABLE_ROW_TRACE_TARGET: &str = "encryption.undecryptable_row_skipped";

/// WARN message emitted alongside [`UNDECRYPTABLE_ROW_TRACE_TARGET`].
pub const UNDECRYPTABLE_ROW_SKIPPED_MSG: &str = "at-rest envelope did not decrypt under the row's persisted agent_id; \
     SKIPPING this row from the scan result (degrade, not corrupt). The row's \
     ciphertext is untouched on disk — re-key or restore the agent keypair to \
     recover it. Set AI_MEMORY_STRICT_DECRYPT_READS=1 to fail the read instead.";

// ---- Additional lifted Phase 3A W3A-0b constants ---------------------------

/// Depth ceiling for the equal-instant lineage cycle check (#3041).
pub const LINEAGE_CYCLE_CHECK_MAX_DEPTH: usize = 256;

/// Wire/report key: resolved `--to` target kind on a `swarm_rewind` report and
/// its signed-audit payload.
pub const SWARM_REWIND_TARGET_KIND_KEY: &str = "target_kind";

/// Wire/report key: count of routines a `swarm_rewind` moved to `Frozen`.
pub const SWARM_REWIND_ROUTINES_FROZEN_KEY: &str = "routines_frozen";

/// Error prefix emitted when `validate_link_pre_create` rejects a
/// `reflects_on` edge that would close a cycle in the reflection graph.
pub const LINK_CYCLE_ERR_PREFIX: &str = "link refused: reflection cycle";

/// Error prefix emitted when Pass-0 lineage-DAG validation rejects a
/// forward-timestamp (`older -> newer`) provenance edge (#10843).
pub const LINK_FORWARD_TIMESTAMP_ERR_PREFIX: &str = "link refused: forward timestamp";

/// Error prefix emitted when the K9 permission pipeline returns `Deny` for a
/// link write.
pub const LINK_PERMISSION_DENIED_ERR_PREFIX: &str = "link denied by permission rule";

/// Hard cap on the number of terms any caller query expands into (#1846).
pub const MAX_FTS_OR_TERMS: usize = 128;

/// Refusal message prefix for write-time derived reflection rejections (#9185).
pub const DERIVED_REFUSAL_PREFIX: &str = "derived reflection refused at write time";

/// `tracing` target for governance standard policy read diagnostics (#4285).
pub const TRACE_TARGET_GOVERNANCE_POLICY_READ: &str = "ai_memory::governance::policy_read";

/// Canonical `metadata.why_trace` rationale stamped on substrate-authored writes (#2110).
pub const WHY_TRACE_SUBSTRATE_SYSTEM: &str = "substrate:system-authored";

/// Env knob gating the TRACT covenant clause-1 `why_trace` write gate (#2059).
pub const REQUIRE_WHY_TRACE_ENV: &str = "AI_MEMORY_REQUIRE_WHY_TRACE";

/// Env knob gating the TRACT covenant clause-2 authorship-immutability gate (#2060).
pub const REQUIRE_IMMUTABLE_AUTHORSHIP_ENV: &str = "AI_MEMORY_REQUIRE_IMMUTABLE_AUTHORSHIP";

/// Env knob opting into recall-time confidence decay updates.
pub const ENV_DECAY: &str = "AI_MEMORY_CONFIDENCE_DECAY";

/// Single-SSOT env-var name for the exact-version schema-ahead hatch (#2445).
pub const SCHEMA_AHEAD_OVERRIDE_ENV: &str = "AI_MEMORY_ALLOW_SCHEMA_AHEAD";

/// Env knob authorising a specific schema version ahead of the binary (#2445).
pub const ENV_ALLOW_SCHEMA_AHEAD: &str = SCHEMA_AHEAD_OVERRIDE_ENV;

/// Env knob reverting read paths to uniform fail-closed decrypt handling (#2383).
pub const ENV_STRICT_DECRYPT_READS: &str = "AI_MEMORY_STRICT_DECRYPT_READS";

/// Reserved pending-action payload key carrying the effect-applied RFC 3339 stamp (#4345).
pub const EFFECT_MARKER_KEY: &str = "__effect_applied_at";

/// Server-only pending-action payload keys stripped on inbound writes (#4416).
pub const RESERVED_PAYLOAD_KEYS: &[&str] = &[EFFECT_MARKER_KEY];

/// Marker key: lifecycle state held before a contamination taint (restore anchor).
pub const PRIOR_LIFECYCLE_STATE_KEY: &str = "prior_lifecycle_state";

/// Marker key: when a contamination taint was stamped (RFC 3339).
pub const STAMPED_AT_KEY: &str = "stamped_at";

/// `metadata.agent_id` — the NHI identity stamp written on every
/// substrate row per `docs/reference/ARCHITECTURE_REFERENCE.md` §"Agent Identity". Read by visibility
/// predicates, governance rule evaluator, federation peer attestation,
/// audit chain. Immutable post-write (preserved across update / dedup
/// / import / sync / consolidate per `identity::preserve_agent_id`).
pub const META_KEY_AGENT_ID: &str = "agent_id";
