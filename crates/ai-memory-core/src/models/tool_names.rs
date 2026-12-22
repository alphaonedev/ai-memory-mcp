// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0
//
//! Pure L0 (`ai-memory-core`) canonical MCP tool-name constants lifted from
//! `crate::mcp::tool_schema::tool_names` (#10749 Phase 3A). Zero L1+ imports.

/// v0.8.0 Pillar 1 (#1709) — coordination-action DAG edge insert.
pub const MEMORY_ACTION_ADD_EDGE: &str = "memory_action_add_edge";
/// v0.8.0 Pillar 1 (#1709) — coordination-action create.
pub const MEMORY_ACTION_CREATE: &str = "memory_action_create";
/// v0.8.0 Pillar 1 (#1709) — coordination-action DAG edge list.
pub const MEMORY_ACTION_EDGES: &str = "memory_action_edges";
/// v0.8.0 Pillar 1 (#1709 §11.4) — ranked UNBLOCKED action frontier.
pub const MEMORY_ACTION_FRONTIER: &str = "memory_action_frontier";
/// v0.8.0 Pillar 1 (#1709) — coordination-action fetch-by-id.
pub const MEMORY_ACTION_GET: &str = "memory_action_get";
/// v0.8.0 Pillar 1 (#1709) — coordination-action query by namespace/state.
pub const MEMORY_ACTION_LIST: &str = "memory_action_list";
/// v0.8.0 Pillar 1 (#1709 §11.4) — the single top UNBLOCKED action to do next.
pub const MEMORY_ACTION_NEXT: &str = "memory_action_next";
/// v0.8.0 Pillar 1 (#1709) — coordination-action state-guarded transition.
pub const MEMORY_ACTION_TRANSITION: &str = "memory_action_transition";
pub const MEMORY_AGENT_LIST: &str = "memory_agent_list";
pub const MEMORY_AGENT_REGISTER: &str = "memory_agent_register";
pub const MEMORY_ARCHIVE_LIST: &str = "memory_archive_list";
pub const MEMORY_ARCHIVE_PURGE: &str = "memory_archive_purge";
pub const MEMORY_ARCHIVE_RESTORE: &str = "memory_archive_restore";
pub const MEMORY_ARCHIVE_STATS: &str = "memory_archive_stats";
pub const MEMORY_ATOMISE: &str = "memory_atomise";
pub const MEMORY_AUTO_TAG: &str = "memory_auto_tag";
pub const MEMORY_CALIBRATE_CONFIDENCE: &str = "memory_calibrate_confidence";
pub const MEMORY_CAPABILITIES: &str = "memory_capabilities";
/// v0.7.0 #1389 L4 — host-volunteered turn capture per
/// RFC-0001. See `src/mcp/tools/capture_turn.rs`.
pub const MEMORY_CAPTURE_TURN: &str = "memory_capture_turn";
pub const MEMORY_CHECK_AGENT_ACTION: &str = "memory_check_agent_action";
pub const MEMORY_CHECK_DUPLICATE: &str = "memory_check_duplicate";
/// v0.8.0 Pillar 1 (#1709) — create a pending attested checkpoint.
pub const MEMORY_CHECKPOINT_CREATE: &str = "memory_checkpoint_create";
/// v0.8.0 Pillar 1 (#1709) — query checkpoints by ns/condition/state.
pub const MEMORY_CHECKPOINT_QUERY: &str = "memory_checkpoint_query";
/// v0.8.0 Pillar 1 (#1709) — resolve a checkpoint (attested).
pub const MEMORY_CHECKPOINT_RESOLVE: &str = "memory_checkpoint_resolve";
/// v0.8.0 Pillar 1 (#1709) — verify a checkpoint's attested resolution.
pub const MEMORY_CHECKPOINT_VERIFY: &str = "memory_checkpoint_verify";
pub const MEMORY_CONSOLIDATE: &str = "memory_consolidate";
/// `#10646` `G-03b` — multi-writer / distinct-model corroboration gate.
pub const MEMORY_CORROBORATE: &str = "memory_corroborate";
/// v1.0.0 #3323 (G-12) — live per-namespace / per-lineage token & LLM
/// spend cost rollups (read-only).
pub const MEMORY_COST: &str = "memory_cost";
pub const MEMORY_DELETE: &str = "memory_delete";
pub const MEMORY_DEPENDENTS_OF_INVALIDATED: &str = "memory_dependents_of_invalidated";
pub const MEMORY_DEREF: &str = "memory_deref";
pub const MEMORY_DETECT_CONTRADICTION: &str = "memory_detect_contradiction";
pub const MEMORY_ENTITY_GET_BY_ALIAS: &str = "memory_entity_get_by_alias";
pub const MEMORY_ENTITY_REGISTER: &str = "memory_entity_register";
pub const MEMORY_EXPAND_QUERY: &str = "memory_expand_query";
pub const MEMORY_EXPORT_REFLECTION: &str = "memory_export_reflection";
pub const MEMORY_FIND_PATHS: &str = "memory_find_paths";
pub const MEMORY_FORGET: &str = "memory_forget";
pub const MEMORY_GC: &str = "memory_gc";
pub const MEMORY_GET: &str = "memory_get";
pub const MEMORY_GET_LINKS: &str = "memory_get_links";
pub const MEMORY_GET_TAXONOMY: &str = "memory_get_taxonomy";
pub const MEMORY_INBOX: &str = "memory_inbox";
pub const MEMORY_INGEST_MULTISTEP: &str = "memory_ingest_multistep";
pub const MEMORY_KG_INVALIDATE: &str = "memory_kg_invalidate";
pub const MEMORY_KG_QUERY: &str = "memory_kg_query";
pub const MEMORY_KG_TIMELINE: &str = "memory_kg_timeline";
/// v0.8.0 Pillar 1 (#1709) — acquire a single-holder lease on an action.
pub const MEMORY_LEASE_ACQUIRE: &str = "memory_lease_acquire";
/// v0.8.0 Pillar 1 (#1709) — read the lease on an action.
pub const MEMORY_LEASE_GET: &str = "memory_lease_get";
/// v0.8.0 Pillar 1 (#1709) — release an owned lease on an action.
pub const MEMORY_LEASE_RELEASE: &str = "memory_lease_release";
/// v0.8.0 Pillar 1 (#1709) — heartbeat-renew an owned lease on an action.
pub const MEMORY_LEASE_RENEW: &str = "memory_lease_renew";
/// v0.9.0 G13-mem (#1859) — walk a memory's derivation lineage-DAG
/// (ancestors/descendants over the provenance relation subset).
pub const MEMORY_LINEAGE: &str = "memory_lineage";
pub const MEMORY_LINK: &str = "memory_link";
pub const MEMORY_LIST: &str = "memory_list";
pub const MEMORY_LIST_SUBSCRIPTIONS: &str = "memory_list_subscriptions";
pub const MEMORY_LOAD_FAMILY: &str = "memory_load_family";
pub const MEMORY_NAMESPACE_CLEAR_STANDARD: &str = "memory_namespace_clear_standard";
pub const MEMORY_NAMESPACE_GET_STANDARD: &str = "memory_namespace_get_standard";
pub const MEMORY_NAMESPACE_SET_STANDARD: &str = "memory_namespace_set_standard";
pub const MEMORY_NOTIFY: &str = "memory_notify";
pub const MEMORY_OFFLOAD: &str = "memory_offload";
pub const MEMORY_PENDING_APPROVE: &str = "memory_pending_approve";
pub const MEMORY_PENDING_LIST: &str = "memory_pending_list";
pub const MEMORY_PENDING_REJECT: &str = "memory_pending_reject";
pub const MEMORY_PERSONA: &str = "memory_persona";
pub const MEMORY_PERSONA_GENERATE: &str = "memory_persona_generate";
pub const MEMORY_PROMOTE: &str = "memory_promote";
pub const MEMORY_QUOTA_STATUS: &str = "memory_quota_status";
pub const MEMORY_RECALL: &str = "memory_recall";
pub const MEMORY_RECALL_OBSERVATIONS: &str = "memory_recall_observations";
pub const MEMORY_REFLECT: &str = "memory_reflect";
pub const MEMORY_REFLECTION_ORIGIN: &str = "memory_reflection_origin";
pub const MEMORY_REPLAY: &str = "memory_replay";
/// #10816 — atomically resolve a superseding pair (link + demote or archive + TTL touch).
pub const MEMORY_RESOLVE: &str = "memory_resolve";
/// v0.8.0 Pillar 1 (#1709) — create a draft routine (action+edge template).
pub const MEMORY_ROUTINE_CREATE: &str = "memory_routine_create";
/// v0.8.0 Pillar 1 (#1709) — freeze a routine (Draft → Frozen, attested).
pub const MEMORY_ROUTINE_FREEZE: &str = "memory_routine_freeze";
/// v0.8.0 Pillar 1 (#1709) — list a namespace's routines by state.
pub const MEMORY_ROUTINE_LIST: &str = "memory_routine_list";
/// v0.8.0 Pillar 1 (#1709) — materialise a frozen routine under arguments.
pub const MEMORY_ROUTINE_RUN: &str = "memory_routine_run";
/// v0.8.0 Pillar 1 (#1709) — fetch a routine run by id.
pub const MEMORY_ROUTINE_STATUS: &str = "memory_routine_status";
pub const MEMORY_RULE_LIST: &str = "memory_rule_list";
pub const MEMORY_SEARCH: &str = "memory_search";
pub const MEMORY_SESSION_START: &str = "memory_session_start";
pub const MEMORY_SHARE: &str = "memory_share";
pub const MEMORY_SIGNAL_ACK: &str = "memory_signal_ack";
pub const MEMORY_SIGNAL_INBOX: &str = "memory_signal_inbox";
pub const MEMORY_SIGNAL_READ: &str = "memory_signal_read";
pub const MEMORY_SIGNAL_SEND: &str = "memory_signal_send";
pub const MEMORY_SIGNAL_THREAD: &str = "memory_signal_thread";
pub const MEMORY_SKILL_COMPOSITIONAL_CONTEXT: &str = "memory_skill_compositional_context";
pub const MEMORY_SKILL_DELETE: &str = "memory_skill_delete";
pub const MEMORY_SKILL_EXPORT: &str = "memory_skill_export";
pub const MEMORY_SKILL_GET: &str = "memory_skill_get";
pub const MEMORY_SKILL_LIST: &str = "memory_skill_list";
pub const MEMORY_SKILL_PROMOTE_FROM_REFLECTION: &str = "memory_skill_promote_from_reflection";
pub const MEMORY_SKILL_REGISTER: &str = "memory_skill_register";
pub const MEMORY_SKILL_RESOURCE: &str = "memory_skill_resource";
pub const MEMORY_SKILL_RETIRE: &str = "memory_skill_retire";
pub const MEMORY_SMART_LOAD: &str = "memory_smart_load";
pub const MEMORY_STATS: &str = "memory_stats";
pub const MEMORY_STORE: &str = "memory_store";
pub const MEMORY_SUBSCRIBE: &str = "memory_subscribe";
pub const MEMORY_SUBSCRIPTION_DLQ_LIST: &str = "memory_subscription_dlq_list";
pub const MEMORY_SUBSCRIPTION_REPLAY: &str = "memory_subscription_replay";
/// v1.0.0 #3322 (#3266 MVG) — atomic, resumable cascade-rewind
/// (invalidate root + contaminate derived swarm + freeze routines + signed
/// rewind event + lineage cost report).
pub const MEMORY_SWARM_REWIND: &str = "memory_swarm_rewind";
pub const MEMORY_UNSUBSCRIBE: &str = "memory_unsubscribe";
pub const MEMORY_UPDATE: &str = "memory_update";
pub const MEMORY_VERIFY: &str = "memory_verify";

/// The full canonical set of every MCP tool name. Useful for
/// iterating in tests + the audit-tool-call dispatcher's
/// "known names" guard. Order is alphabetical by const name so
/// adding a new entry has a stable diff position. The slice
/// length is pinned against `Profile::full().expected_tool_count()`
/// by `crate::mcp::tool_schema`'s `pin_tests::const_count_matches_full_profile`.
///
/// `dead_code` is allowed because the only consumer today is the
/// `pin_tests` module below; making it `pub` keeps the API
/// available to external test crates (e.g. integration tests
/// under `tests/`) that may want to iterate the canonical set
/// without re-typing it.
#[allow(dead_code)]
pub const ALL: &[&str] = &[
    MEMORY_ACTION_ADD_EDGE,
    MEMORY_ACTION_CREATE,
    MEMORY_ACTION_EDGES,
    MEMORY_ACTION_FRONTIER,
    MEMORY_ACTION_GET,
    MEMORY_ACTION_LIST,
    MEMORY_ACTION_NEXT,
    MEMORY_ACTION_TRANSITION,
    MEMORY_AGENT_LIST,
    MEMORY_AGENT_REGISTER,
    MEMORY_ARCHIVE_LIST,
    MEMORY_ARCHIVE_PURGE,
    MEMORY_ARCHIVE_RESTORE,
    MEMORY_ARCHIVE_STATS,
    MEMORY_ATOMISE,
    MEMORY_AUTO_TAG,
    MEMORY_CALIBRATE_CONFIDENCE,
    MEMORY_CAPABILITIES,
    MEMORY_CAPTURE_TURN,
    MEMORY_CHECK_AGENT_ACTION,
    MEMORY_CHECK_DUPLICATE,
    MEMORY_CHECKPOINT_CREATE,
    MEMORY_CHECKPOINT_QUERY,
    MEMORY_CHECKPOINT_RESOLVE,
    MEMORY_CHECKPOINT_VERIFY,
    MEMORY_CONSOLIDATE,
    MEMORY_CORROBORATE,
    MEMORY_COST,
    MEMORY_DELETE,
    MEMORY_DEPENDENTS_OF_INVALIDATED,
    MEMORY_DEREF,
    MEMORY_DETECT_CONTRADICTION,
    MEMORY_ENTITY_GET_BY_ALIAS,
    MEMORY_ENTITY_REGISTER,
    MEMORY_EXPAND_QUERY,
    MEMORY_EXPORT_REFLECTION,
    MEMORY_FIND_PATHS,
    MEMORY_FORGET,
    MEMORY_GC,
    MEMORY_GET,
    MEMORY_GET_LINKS,
    MEMORY_GET_TAXONOMY,
    MEMORY_INBOX,
    MEMORY_INGEST_MULTISTEP,
    MEMORY_KG_INVALIDATE,
    MEMORY_KG_QUERY,
    MEMORY_KG_TIMELINE,
    MEMORY_LEASE_ACQUIRE,
    MEMORY_LEASE_GET,
    MEMORY_LEASE_RELEASE,
    MEMORY_LEASE_RENEW,
    MEMORY_LINEAGE,
    MEMORY_LINK,
    MEMORY_LIST,
    MEMORY_LIST_SUBSCRIPTIONS,
    MEMORY_LOAD_FAMILY,
    MEMORY_NAMESPACE_CLEAR_STANDARD,
    MEMORY_NAMESPACE_GET_STANDARD,
    MEMORY_NAMESPACE_SET_STANDARD,
    MEMORY_NOTIFY,
    MEMORY_OFFLOAD,
    MEMORY_PENDING_APPROVE,
    MEMORY_PENDING_LIST,
    MEMORY_PENDING_REJECT,
    MEMORY_PERSONA,
    MEMORY_PERSONA_GENERATE,
    MEMORY_PROMOTE,
    MEMORY_QUOTA_STATUS,
    MEMORY_RECALL,
    MEMORY_RECALL_OBSERVATIONS,
    MEMORY_REFLECT,
    MEMORY_REFLECTION_ORIGIN,
    MEMORY_REPLAY,
    MEMORY_RESOLVE,
    MEMORY_ROUTINE_CREATE,
    MEMORY_ROUTINE_FREEZE,
    MEMORY_ROUTINE_LIST,
    MEMORY_ROUTINE_RUN,
    MEMORY_ROUTINE_STATUS,
    MEMORY_RULE_LIST,
    MEMORY_SEARCH,
    MEMORY_SESSION_START,
    MEMORY_SHARE,
    MEMORY_SIGNAL_ACK,
    MEMORY_SIGNAL_INBOX,
    MEMORY_SIGNAL_READ,
    MEMORY_SIGNAL_SEND,
    MEMORY_SIGNAL_THREAD,
    MEMORY_SKILL_COMPOSITIONAL_CONTEXT,
    MEMORY_SKILL_DELETE,
    MEMORY_SKILL_EXPORT,
    MEMORY_SKILL_GET,
    MEMORY_SKILL_LIST,
    MEMORY_SKILL_PROMOTE_FROM_REFLECTION,
    MEMORY_SKILL_REGISTER,
    MEMORY_SKILL_RESOURCE,
    MEMORY_SKILL_RETIRE,
    MEMORY_SMART_LOAD,
    MEMORY_STATS,
    MEMORY_STORE,
    MEMORY_SUBSCRIBE,
    MEMORY_SUBSCRIPTION_DLQ_LIST,
    MEMORY_SUBSCRIPTION_REPLAY,
    MEMORY_SWARM_REWIND,
    MEMORY_UNSUBSCRIBE,
    MEMORY_UPDATE,
    MEMORY_VERIFY,
];
