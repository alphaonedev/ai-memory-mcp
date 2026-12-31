// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Non-`Core` per-family MCP tool-name slices for `Family::tool_names`.
//!
//! Pure leaf module: imports only [`crate::models::tool_names`] so
//! `profile -> tool_tables` is a strict one-way dependency. `Family::Core`
//! remains in `src/profile.rs` for `scripts/check-docs-vs-ssot.sh`.

use crate::models::tool_names as tn;

pub(super) const LIFECYCLE_TOOLS: &[&str] = &[
    tn::MEMORY_UPDATE,
    tn::MEMORY_DELETE,
    tn::MEMORY_FORGET,
    tn::MEMORY_GC,
    tn::MEMORY_PROMOTE,
    // v0.7.0 #1389 L4 — host-volunteered idempotent turn
    // capture (RFC-0001). One memory row + one
    // transcript_line_dedup row per host turn.
    tn::MEMORY_CAPTURE_TURN,
];

pub(super) const GRAPH_TOOLS: &[&str] = &[
    tn::MEMORY_KG_QUERY,
    tn::MEMORY_KG_TIMELINE,
    tn::MEMORY_KG_INVALIDATE,
    tn::MEMORY_LINK,
    tn::MEMORY_GET_LINKS,
    tn::MEMORY_ENTITY_REGISTER,
    tn::MEMORY_ENTITY_GET_BY_ALIAS,
    tn::MEMORY_GET_TAXONOMY,
    // v0.7.0 I4 — traverses memory_transcript_links (I2) to
    // reconstruct the source-transcript chain for a memory.
    tn::MEMORY_REPLAY,
    // #10816 — atomically link winner supersedes loser, demote or archive
    // loser, and refresh winner's TTL.
    tn::MEMORY_RESOLVE,
    // v0.7 H4 — re-verifies a stored link's Ed25519
    // signature on demand, returning attest_level.
    tn::MEMORY_VERIFY,
    // v0.7 J7 — enumerate up to N paths between two memories
    // (BFS with cycle detection over memory_links).
    tn::MEMORY_FIND_PATHS,
    // v0.9.0 G13-mem (#1859) — derivation lineage-DAG walk
    // (ancestors/descendants over the provenance relations).
    tn::MEMORY_LINEAGE,
];

pub(super) const GOVERNANCE_TOOLS: &[&str] = &[
    tn::MEMORY_PENDING_LIST,
    tn::MEMORY_PENDING_APPROVE,
    tn::MEMORY_PENDING_REJECT,
    tn::MEMORY_NAMESPACE_SET_STANDARD,
    tn::MEMORY_NAMESPACE_GET_STANDARD,
    tn::MEMORY_NAMESPACE_CLEAR_STANDARD,
    tn::MEMORY_SUBSCRIBE,
    tn::MEMORY_UNSUBSCRIBE,
];

pub(super) const POWER_TOOLS: &[&str] = &[
    tn::MEMORY_CONSOLIDATE,
    tn::MEMORY_DETECT_CONTRADICTION,
    tn::MEMORY_CHECK_DUPLICATE,
    tn::MEMORY_AUTO_TAG,
    tn::MEMORY_EXPAND_QUERY,
    tn::MEMORY_INBOX,
    // v0.7 K7 — operator/governance subscription-reliability
    // tools. Replay reads back the audit row series for one
    // subscription since an RFC3339 cursor; dlq_list inspects
    // payloads that exhausted the [200ms, 1s, 5s] retry ladder.
    tn::MEMORY_SUBSCRIPTION_REPLAY,
    tn::MEMORY_SUBSCRIPTION_DLQ_LIST,
    // v0.7 K8 — per-agent quota status (memories/day, storage
    // bytes, links/day). Operator-facing inspector for the K8
    // rate-limit substrate.
    tn::MEMORY_QUOTA_STATUS,
    // v0.7.0 Task 4/8 (recursive learning, issue #655) —
    // substrate-native reflection primitive. Inserts a
    // reflection memory plus N `reflects_on` provenance
    // links in a single atomic transaction.
    tn::MEMORY_REFLECT,
    // v0.7.0 L2-2 (S6-M1) — cross-peer reflection origin
    // inspector. Returns peer_origin / signing_agent /
    // original_depth / local_depth_at_arrival for a row.
    tn::MEMORY_REFLECTION_ORIGIN,
    // v0.7.0 L2-3 (issue #668) — invalidation propagation
    // read-side inspector. Lists dependents flagged by
    // the walker on Reflection→Reflection supersedes.
    tn::MEMORY_DEPENDENTS_OF_INVALIDATED,
    // v1.0.0 #3322 (#3266 MVG) — atomic, resumable cascade rewind:
    // invalidate root + contaminate the derived swarm + freeze
    // affected routines + signed rewind event + lineage cost.
    tn::MEMORY_SWARM_REWIND,
    // #10646 G-03b — multi-writer corroboration gate.
    tn::MEMORY_CORROBORATE,
    // v1.0.0 #3323 (G-12) — read-only live cost observability.
    tn::MEMORY_COST,
    // v0.7.0 (issue #691) — substrate-level agent-action
    // rules engine. Read-side surface; mutation tools are
    // NOT registered over MCP (operator uses CLI / HTTP).
    tn::MEMORY_CHECK_AGENT_ACTION,
    tn::MEMORY_RULE_LIST,
    // v0.7.0 QW-1 — file-backed reflection chain export
    // companion. Renders the markdown / JSON envelope;
    // does NOT write to disk (agent harness owns disk I/O).
    tn::MEMORY_EXPORT_REFLECTION,
    // v0.7.0 QW-3 follow-up — context-offload substrate
    // primitive (offload + deref). Power-family registration
    // gives semantic-tier+ exposure per the QW-3 brief; the
    // handlers themselves live at src/mcp/tools/offload.rs.
    tn::MEMORY_OFFLOAD,
    tn::MEMORY_DEREF,
    // v0.7.0 WT-1-C — curator-pass atomisation tool.
    // Decomposes a coarse memory into 2-10 atomic
    // propositions; archives the source. Lives in Power
    // alongside memory_consolidate / memory_reflect.
    tn::MEMORY_ATOMISE,
    // v0.7.0 QW-2 — Persona-as-artifact. Read-only lookup
    // + smart+ regeneration. Substrate writes the SQL row
    // (and optionally the filesystem export via namespace
    // policy); the agent never holds the keypair.
    tn::MEMORY_PERSONA,
    tn::MEMORY_PERSONA_GENERATE,
    // v0.7.0 Form 3 (issue #756) — multi-step ingest
    // orchestrator. Deterministic helpers + LLM stages
    // with explicit-trust slots and prompt-cache reuse.
    tn::MEMORY_INGEST_MULTISTEP,
    // v0.7.0 Form 5 (issue #758) — calibration sweep over
    // the shadow-mode observation table. Operator surface
    // for tuning per-(namespace, source) confidence
    // baselines.
    tn::MEMORY_CALIBRATE_CONFIDENCE,
    // v0.7.0 (issues #224 + #311) — Phase 3 Memory Sharing &
    // Sync RFC pulled forward per operator directive
    // `28860423-d12c-4959-bc8b-8fa9a94a33d9`. Substrate-
    // level point-to-point copy into `_shared/<from>→<to>/`.
    tn::MEMORY_SHARE,
    // v0.8.0 Pillar 1 (#1709) — coordination-action DAG surface
    // (create/get + transition/list/add_edge/edges) over the
    // `crate::actions` substrate.
    tn::MEMORY_ACTION_CREATE,
    tn::MEMORY_ACTION_GET,
    tn::MEMORY_ACTION_TRANSITION,
    tn::MEMORY_ACTION_LIST,
    tn::MEMORY_ACTION_ADD_EDGE,
    tn::MEMORY_ACTION_EDGES,
    // v0.8.0 Pillar 1 (#1709 §11.4) — FRONTIER surface
    // (ranked unblocked actions + the next action to do).
    tn::MEMORY_ACTION_FRONTIER,
    tn::MEMORY_ACTION_NEXT,
    // v0.8.0 Pillar 1 (#1709) — coordination LEASE surface
    // (acquire/renew/release/get) over the action DAG.
    tn::MEMORY_LEASE_ACQUIRE,
    tn::MEMORY_LEASE_RENEW,
    tn::MEMORY_LEASE_RELEASE,
    tn::MEMORY_LEASE_GET,
    // v0.8.0 Pillar 1 (#1709) — signed-signal coordination surface
    // (send/read/inbox/thread/ack) over the `crate::signals` substrate.
    tn::MEMORY_SIGNAL_SEND,
    tn::MEMORY_SIGNAL_READ,
    tn::MEMORY_SIGNAL_INBOX,
    tn::MEMORY_SIGNAL_THREAD,
    tn::MEMORY_SIGNAL_ACK,
    // v0.8.0 Pillar 1 (#1709) — attested-checkpoint coordination surface
    // (create/resolve/query/verify) over the `crate::checkpoints` substrate.
    tn::MEMORY_CHECKPOINT_CREATE,
    tn::MEMORY_CHECKPOINT_RESOLVE,
    tn::MEMORY_CHECKPOINT_QUERY,
    tn::MEMORY_CHECKPOINT_VERIFY,
    // v0.8.0 Pillar 1 (#1709) — routine coordination surface
    // (create/freeze/run/status/list) over the
    // `crate::routines` parameterised-template substrate.
    tn::MEMORY_ROUTINE_CREATE,
    tn::MEMORY_ROUTINE_FREEZE,
    tn::MEMORY_ROUTINE_RUN,
    tn::MEMORY_ROUTINE_STATUS,
    tn::MEMORY_ROUTINE_LIST,
];

pub(super) const META_TOOLS: &[&str] = &[
    tn::MEMORY_CAPABILITIES,
    tn::MEMORY_AGENT_REGISTER,
    tn::MEMORY_AGENT_LIST,
    tn::MEMORY_SESSION_START,
    tn::MEMORY_STATS,
    // v0.7.0 Gap 3 (#886) — read-side surface for the
    // `recall_observations` ledger.
    tn::MEMORY_RECALL_OBSERVATIONS,
];

pub(super) const ARCHIVE_TOOLS: &[&str] = &[
    tn::MEMORY_ARCHIVE_LIST,
    tn::MEMORY_ARCHIVE_PURGE,
    tn::MEMORY_ARCHIVE_RESTORE,
    tn::MEMORY_ARCHIVE_STATS,
];

pub(super) const OTHER_TOOLS: &[&str] = &[
    tn::MEMORY_LIST_SUBSCRIPTIONS,
    tn::MEMORY_NOTIFY,
    // v0.7.0 L1-5 — Agent Skills ingestion substrate (Pillar 1.5).
    tn::MEMORY_SKILL_REGISTER,
    tn::MEMORY_SKILL_LIST,
    tn::MEMORY_SKILL_GET,
    tn::MEMORY_SKILL_RESOURCE,
    tn::MEMORY_SKILL_EXPORT,
    // #2024 — operator-authorized skill retire/unretire lifecycle.
    tn::MEMORY_SKILL_RETIRE,
    // #2024 — hard-delete/purge (irreversible, retire-first gated).
    tn::MEMORY_SKILL_DELETE,
    // v0.7.0 L2-6 (issue #671) — closing the recursive-learning loop.
    tn::MEMORY_SKILL_PROMOTE_FROM_REFLECTION,
    // v0.7.0 L2-7 (issue #672) — reflection-skill composition.
    tn::MEMORY_SKILL_COMPOSITIONAL_CONTEXT,
];
