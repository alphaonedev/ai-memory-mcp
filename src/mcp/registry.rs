// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Tool registry: tool definitions, profile filtering, capabilities family dispatch.

use serde_json::{Value, json};

// --- v0.7.x (issue #1174 PR1 — pm-v3.1 MCP tool name sweep) — tool_names module ---

/// v0.7.x (issue #1174 PR1 — pm-v3.1 MCP tool name sweep) — canonical
/// constants for every MCP tool name. Replaces ~150 inline string
/// literals across the codebase. Adding a tool name in one place
/// instead of N places makes renaming a one-line edit and prevents
/// silent drift between dispatch-arm tables and audit/governance
/// allowlists.
///
/// **Invariants pinned by the registry-level pin tests below
/// (`tool_names::pin_tests`):**
///
/// - Every const's value is byte-equal to the historical wire string
///   it replaces; the wire layer still emits `"memory_store"` as the
///   JSON-RPC method name, exact byte-for-byte.
/// - Every tool registered in [`registered_tools`] has a matching
///   `pub const` here and the const value equals the tool's
///   `McpTool::name()` return.
/// - The count of consts equals
///   [`crate::profile::Profile::full().expected_tool_count`].
///
/// **Adding a new tool**: append the const here AND the
/// `RegisteredTool::of::<…>()` line in [`registered_tools`]. The pin
/// tests will fail if either side is missed.
///
/// Naming convention: `MEMORY_<UPPER_SNAKE>` matches the wire string
/// `memory_<lower_snake>` so the call site reads naturally
/// (`tool_names::MEMORY_STORE => …` ⇒ `"memory_store" => …`).
pub mod tool_names {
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
    /// by [`pin_tests::const_count_matches_full_profile`].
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

    #[cfg(test)]
    mod pin_tests {
        //! v0.7.x (issue #1174 PR1) — pin tests for every const VALUE
        //! is byte-equal to the historical wire string it replaces.
        //! If any of these fail, the refactor introduced wire drift —
        //! revert the offending const or the dispatch site, NOT this
        //! test.
        use super::*;

        #[test]
        fn const_count_matches_full_profile() {
            // SSOT cross-check (no literal): the canonical name slice
            // `ALL` must hold exactly as many names as the full profile
            // advertises. `Profile::full().expected_tool_count()` is the
            // single source of truth — derived from the per-family
            // `tool_names` slices in `crate::profile`. Adding a tool is
            // one append to a family slice + one const here + one slice
            // entry + one per-name byte-equal test below + one
            // `RegisteredTool::of::<…>()` line in `registered_tools()`;
            // this assertion then tracks automatically. The
            // `consts_match_registered_tools` test verifies the registry
            // side against the same set.
            assert_eq!(
                ALL.len(),
                crate::profile::Profile::full().expected_tool_count(),
                "tool_names::ALL must cover exactly the full-profile tool set"
            );
        }

        #[test]
        fn const_set_is_deduplicated() {
            // Defence-in-depth: forbids accidental copy-paste
            // duplication when adding a new const. A duplicate entry
            // in `ALL` would silently mask the missing tool.
            use std::collections::BTreeSet;
            let unique: BTreeSet<&&str> = ALL.iter().collect();
            assert_eq!(
                unique.len(),
                ALL.len(),
                "tool_names::ALL has duplicate entries"
            );
        }

        #[test]
        fn const_values_lowercase_memory_prefix() {
            // Wire-shape invariant: every tool name starts with
            // `"memory_"` and is otherwise `[a-z_]+`. Catches the
            // failure mode where someone writes
            // `pub const MEMORY_Foo: &str = "memory_Foo";` and the
            // const compiles but the wire side rejects the casing.
            for name in ALL {
                assert!(
                    name.starts_with("memory_"),
                    "tool name {name:?} does not start with 'memory_'"
                );
                assert!(
                    name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                    "tool name {name:?} contains non-[a-z_] character"
                );
            }
        }

        /// Per-name byte-equal pin tests. Each `assert_eq!(CONST, "literal")`
        /// is the load-bearing assertion: if anyone "tidies" the const
        /// value (e.g. `"memory_Store"` for camel-case "consistency"
        /// with a renamed module), the wire layer breaks and this
        /// test surfaces the regression at `cargo test` time, not at
        /// `Claude Desktop reload` time.
        #[test]
        fn const_values_byte_equal_to_historical_wire_strings() {
            assert_eq!(MEMORY_ACTION_ADD_EDGE, "memory_action_add_edge");
            assert_eq!(MEMORY_ACTION_CREATE, "memory_action_create");
            assert_eq!(MEMORY_ACTION_EDGES, "memory_action_edges");
            assert_eq!(MEMORY_ACTION_FRONTIER, "memory_action_frontier");
            assert_eq!(MEMORY_ACTION_GET, "memory_action_get");
            assert_eq!(MEMORY_ACTION_LIST, "memory_action_list");
            assert_eq!(MEMORY_ACTION_NEXT, "memory_action_next");
            assert_eq!(MEMORY_ACTION_TRANSITION, "memory_action_transition");
            assert_eq!(MEMORY_AGENT_LIST, "memory_agent_list");
            assert_eq!(MEMORY_AGENT_REGISTER, "memory_agent_register");
            assert_eq!(MEMORY_ARCHIVE_LIST, "memory_archive_list");
            assert_eq!(MEMORY_ARCHIVE_PURGE, "memory_archive_purge");
            assert_eq!(MEMORY_ARCHIVE_RESTORE, "memory_archive_restore");
            assert_eq!(MEMORY_ARCHIVE_STATS, "memory_archive_stats");
            assert_eq!(MEMORY_ATOMISE, "memory_atomise");
            assert_eq!(MEMORY_AUTO_TAG, "memory_auto_tag");
            assert_eq!(MEMORY_CALIBRATE_CONFIDENCE, "memory_calibrate_confidence");
            assert_eq!(MEMORY_CAPABILITIES, "memory_capabilities");
            assert_eq!(MEMORY_CHECK_AGENT_ACTION, "memory_check_agent_action");
            assert_eq!(MEMORY_CHECK_DUPLICATE, "memory_check_duplicate");
            assert_eq!(MEMORY_CHECKPOINT_CREATE, "memory_checkpoint_create");
            assert_eq!(MEMORY_CHECKPOINT_QUERY, "memory_checkpoint_query");
            assert_eq!(MEMORY_CHECKPOINT_RESOLVE, "memory_checkpoint_resolve");
            assert_eq!(MEMORY_CHECKPOINT_VERIFY, "memory_checkpoint_verify");
            assert_eq!(MEMORY_CONSOLIDATE, "memory_consolidate");
            assert_eq!(MEMORY_DELETE, "memory_delete");
            assert_eq!(
                MEMORY_DEPENDENTS_OF_INVALIDATED,
                "memory_dependents_of_invalidated"
            );
            assert_eq!(MEMORY_DEREF, "memory_deref");
            assert_eq!(MEMORY_DETECT_CONTRADICTION, "memory_detect_contradiction");
            assert_eq!(MEMORY_ENTITY_GET_BY_ALIAS, "memory_entity_get_by_alias");
            assert_eq!(MEMORY_ENTITY_REGISTER, "memory_entity_register");
            assert_eq!(MEMORY_EXPAND_QUERY, "memory_expand_query");
            assert_eq!(MEMORY_EXPORT_REFLECTION, "memory_export_reflection");
            assert_eq!(MEMORY_FIND_PATHS, "memory_find_paths");
            assert_eq!(MEMORY_FORGET, "memory_forget");
            assert_eq!(MEMORY_GC, "memory_gc");
            assert_eq!(MEMORY_GET, "memory_get");
            assert_eq!(MEMORY_GET_LINKS, "memory_get_links");
            assert_eq!(MEMORY_GET_TAXONOMY, "memory_get_taxonomy");
            assert_eq!(MEMORY_INBOX, "memory_inbox");
            assert_eq!(MEMORY_INGEST_MULTISTEP, "memory_ingest_multistep");
            assert_eq!(MEMORY_KG_INVALIDATE, "memory_kg_invalidate");
            assert_eq!(MEMORY_KG_QUERY, "memory_kg_query");
            assert_eq!(MEMORY_KG_TIMELINE, "memory_kg_timeline");
            assert_eq!(MEMORY_LEASE_ACQUIRE, "memory_lease_acquire");
            assert_eq!(MEMORY_LEASE_GET, "memory_lease_get");
            assert_eq!(MEMORY_LEASE_RELEASE, "memory_lease_release");
            assert_eq!(MEMORY_LEASE_RENEW, "memory_lease_renew");
            assert_eq!(MEMORY_LINEAGE, "memory_lineage");
            assert_eq!(MEMORY_LINK, "memory_link");
            assert_eq!(MEMORY_LIST, "memory_list");
            assert_eq!(MEMORY_LIST_SUBSCRIPTIONS, "memory_list_subscriptions");
            assert_eq!(MEMORY_LOAD_FAMILY, "memory_load_family");
            assert_eq!(
                MEMORY_NAMESPACE_CLEAR_STANDARD,
                "memory_namespace_clear_standard"
            );
            assert_eq!(
                MEMORY_NAMESPACE_GET_STANDARD,
                "memory_namespace_get_standard"
            );
            assert_eq!(
                MEMORY_NAMESPACE_SET_STANDARD,
                "memory_namespace_set_standard"
            );
            assert_eq!(MEMORY_NOTIFY, "memory_notify");
            assert_eq!(MEMORY_OFFLOAD, "memory_offload");
            assert_eq!(MEMORY_PENDING_APPROVE, "memory_pending_approve");
            assert_eq!(MEMORY_PENDING_LIST, "memory_pending_list");
            assert_eq!(MEMORY_PENDING_REJECT, "memory_pending_reject");
            assert_eq!(MEMORY_PERSONA, "memory_persona");
            assert_eq!(MEMORY_PERSONA_GENERATE, "memory_persona_generate");
            assert_eq!(MEMORY_PROMOTE, "memory_promote");
            assert_eq!(MEMORY_QUOTA_STATUS, "memory_quota_status");
            assert_eq!(MEMORY_RECALL, "memory_recall");
            assert_eq!(MEMORY_RECALL_OBSERVATIONS, "memory_recall_observations");
            assert_eq!(MEMORY_REFLECT, "memory_reflect");
            assert_eq!(MEMORY_REFLECTION_ORIGIN, "memory_reflection_origin");
            assert_eq!(MEMORY_REPLAY, "memory_replay");
            assert_eq!(MEMORY_ROUTINE_CREATE, "memory_routine_create");
            assert_eq!(MEMORY_ROUTINE_FREEZE, "memory_routine_freeze");
            assert_eq!(MEMORY_ROUTINE_LIST, "memory_routine_list");
            assert_eq!(MEMORY_ROUTINE_RUN, "memory_routine_run");
            assert_eq!(MEMORY_ROUTINE_STATUS, "memory_routine_status");
            assert_eq!(MEMORY_RULE_LIST, "memory_rule_list");
            assert_eq!(MEMORY_SEARCH, "memory_search");
            assert_eq!(MEMORY_SESSION_START, "memory_session_start");
            assert_eq!(MEMORY_SHARE, "memory_share");
            assert_eq!(MEMORY_SIGNAL_ACK, "memory_signal_ack");
            assert_eq!(MEMORY_SIGNAL_INBOX, "memory_signal_inbox");
            assert_eq!(MEMORY_SIGNAL_READ, "memory_signal_read");
            assert_eq!(MEMORY_SIGNAL_SEND, "memory_signal_send");
            assert_eq!(MEMORY_SIGNAL_THREAD, "memory_signal_thread");
            assert_eq!(
                MEMORY_SKILL_COMPOSITIONAL_CONTEXT,
                "memory_skill_compositional_context"
            );
            assert_eq!(MEMORY_SKILL_DELETE, "memory_skill_delete");
            assert_eq!(MEMORY_SKILL_EXPORT, "memory_skill_export");
            assert_eq!(MEMORY_SKILL_GET, "memory_skill_get");
            assert_eq!(MEMORY_SKILL_LIST, "memory_skill_list");
            assert_eq!(
                MEMORY_SKILL_PROMOTE_FROM_REFLECTION,
                "memory_skill_promote_from_reflection"
            );
            assert_eq!(MEMORY_SKILL_REGISTER, "memory_skill_register");
            assert_eq!(MEMORY_SKILL_RESOURCE, "memory_skill_resource");
            assert_eq!(MEMORY_SKILL_RETIRE, "memory_skill_retire");
            assert_eq!(MEMORY_SMART_LOAD, "memory_smart_load");
            assert_eq!(MEMORY_STATS, "memory_stats");
            assert_eq!(MEMORY_STORE, "memory_store");
            assert_eq!(MEMORY_SUBSCRIBE, "memory_subscribe");
            assert_eq!(MEMORY_SUBSCRIPTION_DLQ_LIST, "memory_subscription_dlq_list");
            assert_eq!(MEMORY_SUBSCRIPTION_REPLAY, "memory_subscription_replay");
            assert_eq!(MEMORY_SWARM_REWIND, "memory_swarm_rewind");
            assert_eq!(MEMORY_COST, "memory_cost");
            assert_eq!(MEMORY_UNSUBSCRIBE, "memory_unsubscribe");
            assert_eq!(MEMORY_UPDATE, "memory_update");
            assert_eq!(MEMORY_VERIFY, "memory_verify");
        }

        #[test]
        fn consts_match_registered_tools() {
            // The `tool_names::ALL` slice and the
            // `registered_tools()` iterator are two halves of the
            // same contract: they enumerate the same set of names.
            // This test enforces that every const value also appears
            // as some registered tool's `name()` return, and vice
            // versa. Drift in either direction is a refactor bug.
            use std::collections::BTreeSet;
            let from_consts: BTreeSet<&str> = ALL.iter().copied().collect();
            let from_registry: BTreeSet<&str> = crate::mcp::registry::registered_tools()
                .iter()
                .map(|r| r.name)
                .collect();
            let only_in_consts: Vec<&&str> = from_consts.difference(&from_registry).collect();
            let only_in_registry: Vec<&&str> = from_registry.difference(&from_consts).collect();
            assert!(
                only_in_consts.is_empty() && only_in_registry.is_empty(),
                "tool_names::ALL and registered_tools() drifted; \
                 only_in_consts = {only_in_consts:?}, \
                 only_in_registry = {only_in_registry:?}"
            );
        }
    }
}

// --- McpTool trait (v0.7.0 #972 D1.1, issue #982) ---

/// Per-tool descriptor surface introduced by v0.7.0 #972 split D1.1.
///
/// The pre-D1 registry was a single 1500-line `json!({...})` macro in
/// [`tool_definitions`] that hand-coded every tool's `inputSchema`
/// alongside its `name` / `description` / `docs`. That layout drifted
/// from handler reality (e.g. `memory_capabilities` schema still says
/// `accept: ["v1","v2"]` while the [`crate::mcp::tools::capabilities::CapabilitiesAccept`]
/// enum has been `V1`/`V2`/`V3` since A5) because nothing forced the
/// schema and the handler to be authored from the same source.
///
/// The D1 split moves each tool to its own module under
/// [`crate::mcp::tools`]. Each module exports a zero-sized type that
/// implements [`McpTool`]. The trait's [`McpTool::input_schema`]
/// returns a `serde_json::Value` derived from a per-tool
/// `#[derive(schemars::JsonSchema, serde::Deserialize)]` request
/// struct — so a new field on the request struct lands automatically
/// in the wire schema, and a typo in field name fails to deserialise
/// at the handler boundary.
///
/// D1.1 (this issue, #982) defines the trait + a PoC implementation
/// for `memory_capabilities`. D1.2 (#983) wires the schemars derive
/// pipeline. D1.3 (#984) migrates the 5 default `--profile core`
/// tools. D1.4 (#985) + D1.5 (#986) migrate the remaining ~65 tools
/// in parallel. D1.6 (#987) deletes the giant `tool_definitions()`
/// macro and replaces its body with iteration over
/// `registered_tools()`. D1.7 (#988) lands per-profile snapshot tests
/// + the compile-time schema↔handler parity invariant. D1.8 (#989)
/// updates the docs.
///
/// During D1.1-D1.5 both surfaces coexist: the legacy `tool_definitions`
/// macro still emits the full catalog on the wire, and per-tool
/// `McpTool` impls coexist as a parallel source-of-truth. Snapshot
/// tests verify the schemars-derived schema matches the legacy
/// hand-coded one modulo property ordering (schemars sorts).
///
/// The `dead_code` allow comes off in D1.6 (#987) when the giant
/// `tool_definitions` macro is replaced with iteration over
/// `McpTool` impls. During the D1.1-D1.5 window the trait is
/// authored ahead of its first consumer (the per-profile
/// `registered_tools()` iterator that D1.6 introduces).
#[allow(dead_code)]
pub trait McpTool {
    /// Wire-level tool name (e.g. `"memory_capabilities"`).
    fn name() -> &'static str;

    /// Short one-sentence description (≤ 50 cl100k tokens) shown on
    /// the bare `tools/list` payload.
    fn description() -> &'static str;

    /// Long-form prose + examples; reachable via
    /// `memory_capabilities { family=<f>, include_schema=true, verbose=true }`.
    /// May be empty for tools that don't ship long-form docs.
    fn docs() -> &'static str;

    /// JSON Schema for the tool's request body. Derived from the
    /// per-tool `<Tool>Request` struct via
    /// `schemars::schema_for!(<Tool>Request)` and converted to
    /// `serde_json::Value`.
    fn input_schema() -> Value;

    /// Family tag (one of `core` / `lifecycle` / `graph` /
    /// `governance` / `power` / `meta` / `archive` / `other`) used by
    /// [`Profile::loads`] for per-profile filtering on `tools/list`.
    /// Impls return `crate::profile::Family::<Variant>.name()` so the
    /// taxonomy has exactly one spelling site (#1558 batch 4).
    fn family() -> &'static str;
}

/// Derive a tool's `input_schema` JSON value from its request struct —
/// the one place the schemars→`Value` conversion (and its expect
/// message) lives, instead of per-impl copies at every `McpTool`
/// (#1558 batch 4; pre-sweep the expect string was duplicated at 74
/// sites).
///
/// # Panics
///
/// Panics if the derived schema fails to serialize to a
/// `serde_json::Value` — impossible for schemars-generated schemas;
/// a panic here means a schemars regression, caught at `tools/list`
/// time in every test run.
/// The one spelling of the schema-serialization expect message —
/// pre-#1558 this string was duplicated at 74 `input_schema()` sites.
const SCHEMA_TO_VALUE_EXPECT: &str = "schemars schema must serialize to Value";

#[must_use]
pub fn input_schema_for<T: schemars::JsonSchema>() -> Value {
    serde_json::to_value(schemars::schema_for!(T)).expect(SCHEMA_TO_VALUE_EXPECT)
}

// --- v0.7.0 #972 D1.6 (#987) — registered_tools() iterator ---

/// v0.7.0 #972 D1.6 (#987) — owned snapshot of one tool's catalog
/// row, derived from its per-tool [`McpTool`] impl. Together with
/// [`registered_tools`] it replaces the hand-coded `json!({...})`
/// body of [`tool_definitions`] (D1.6 collapses the macro).
///
/// The row carries the tool's `name`, `description`, `docs`, family
/// tag, and the schemars-derived `inputSchema`. [`RegisteredTool::of`]
/// constructs the row from any `T: McpTool` so the dispatch table is
/// authored in one place: `registered_tools()`.
pub struct RegisteredTool {
    pub name: &'static str,
    pub description: &'static str,
    pub docs: &'static str,
    /// Family tag retained on the struct for per-profile filtering
    /// (D1.7 (#988) will consume this in the per-profile snapshot
    /// tests). [`RegisteredTool::to_value`] does NOT emit it — the
    /// wire shape excludes the family tag to keep the post-D1.6
    /// catalog byte-identical to the pre-D1.6 shape modulo the
    /// allowed-diffs catalog. So it reads as dead code at compile
    /// time until D1.7 lands; the allow stays narrow and load-bearing.
    #[allow(dead_code)]
    pub family: &'static str,
    pub input_schema: Value,
}

impl RegisteredTool {
    /// Derive a catalog row from any type that implements [`McpTool`].
    /// All five `McpTool` methods are pure / cheap; the schemars-derived
    /// `input_schema` is recomputed each call (no caching) because the
    /// per-request budget is dominated by the JSON serialisation below,
    /// not by schemars reflection.
    #[must_use]
    pub fn of<T: McpTool>() -> Self {
        Self {
            name: T::name(),
            description: T::description(),
            docs: T::docs(),
            family: T::family(),
            input_schema: T::input_schema(),
        }
    }

    /// Render the row in the wire shape `tool_definitions` emits:
    /// `{ name, description, docs, inputSchema }`. The `family` tag is
    /// kept out of the wire form (it's a server-side filter only) so
    /// the post-D1.6 payload matches the pre-D1.6 payload byte-for-byte
    /// modulo the documented allowed-diffs (property order, schemars
    /// `default: null` on optional fields, schemars
    /// `additionalProperties: false`).
    ///
    /// Normalisation: schemars omits the `properties` map entirely
    /// when the request struct has zero fields (e.g. `StatsRequest`,
    /// `ArchiveStatsRequest`, `AgentListRequest`,
    /// `ListSubscriptionsRequest`). The pre-D1.6 hand-coded macro
    /// emitted `"properties": {}` for those tools so the wire shape
    /// stayed uniform across tools. Backfill the empty map here so
    /// the post-D1.6 wire shape preserves that uniformity.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut input_schema = self.input_schema.clone();
        if let Some(obj) = input_schema.as_object_mut()
            && !obj.contains_key("properties")
        {
            obj.insert(
                "properties".to_string(),
                Value::Object(serde_json::Map::new()),
            );
        }
        json!({
            "name": self.name,
            "description": self.description,
            "docs": self.docs,
            "inputSchema": input_schema,
        })
    }
}

/// v0.7.0 #972 D1.6 (#987) — canonical iterator over every
/// `McpTool`-impl in the codebase. Each entry pairs the tool with a
/// closure that derives its catalog row via [`RegisteredTool::of`].
///
/// **One row per tool. Adding a tool = adding ONE line here + an impl
/// in the per-tool module.** That's the post-D1.6 contract — see the
/// "New MCP tool" recipe in `CLAUDE.md`.
///
/// Order matches the pre-D1.6 `tool_definitions()` macro order so
/// callers that iterate the wire array see the same sequence they
/// saw before the migration.
///
/// DOC-8 (med/low review batch) — counting discipline. A naive
/// `grep -c 'RegisteredTool::of' src/mcp/registry.rs` over-counts
/// because some tools (`offload::DerefTool`,
/// `offload::OffloadTool`, sibling re-exports) appear in multiple
/// register-call sites. The authoritative tool-count is the count
/// of **unique `<crate::mcp::*>` paths** under the `RegisteredTool::of`
/// invocations, pinned by
/// [`crate::profile::Profile::full().expected_tool_count()`]. The raw
/// `grep -c` count is structurally cosmetic; reach for the
/// `Profile::*().expected_tool_count()` assertion when counting.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn registered_tools() -> Vec<RegisteredTool> {
    // ORDER MUST MATCH THE PRE-D1.6 `tool_definitions()` macro order
    // so callers iterating the wire array see the same sequence they
    // saw before the migration. Re-ordering is allowed at the wire
    // form (the JSON output) but pinning it here keeps the snapshot
    // regression test (Phase 4) trivial — any future reorder shows up
    // as a single diff hunk in this file, not as a full-profile
    // reshuffle in the wire snapshot.
    vec![
        RegisteredTool::of::<crate::mcp::store::StoreTool>(),
        RegisteredTool::of::<crate::mcp::recall::RecallTool>(),
        RegisteredTool::of::<crate::mcp::recall_observations::RecallObservationsTool>(),
        RegisteredTool::of::<crate::mcp::search::SearchTool>(),
        RegisteredTool::of::<crate::mcp::list::ListTool>(),
        RegisteredTool::of::<crate::mcp::load_family::LoadFamilyTool>(),
        RegisteredTool::of::<crate::mcp::load_family::SmartLoadTool>(),
        RegisteredTool::of::<crate::mcp::get_taxonomy::GetTaxonomyTool>(),
        RegisteredTool::of::<crate::mcp::check_duplicate::CheckDuplicateTool>(),
        RegisteredTool::of::<crate::mcp::entity_register::EntityRegisterTool>(),
        RegisteredTool::of::<crate::mcp::entity_get_by_alias::EntityGetByAliasTool>(),
        RegisteredTool::of::<crate::mcp::kg_timeline::KgTimelineTool>(),
        RegisteredTool::of::<crate::mcp::kg_invalidate::KgInvalidateTool>(),
        RegisteredTool::of::<crate::mcp::kg_query::KgQueryTool>(),
        RegisteredTool::of::<crate::mcp::find_paths::FindPathsTool>(),
        // v0.9.0 G13-mem (#1859) — derivation lineage-DAG walk
        // (ancestors/descendants over derived_from/reflects_on/derives_from).
        RegisteredTool::of::<crate::mcp::lineage::LineageTool>(),
        RegisteredTool::of::<crate::mcp::delete::DeleteTool>(),
        RegisteredTool::of::<crate::mcp::promote::PromoteTool>(),
        RegisteredTool::of::<crate::mcp::forget::ForgetTool>(),
        RegisteredTool::of::<crate::mcp::forget::StatsTool>(),
        RegisteredTool::of::<crate::mcp::update::UpdateTool>(),
        RegisteredTool::of::<crate::mcp::get::GetTool>(),
        RegisteredTool::of::<crate::mcp::link::LinkTool>(),
        RegisteredTool::of::<crate::mcp::link::GetLinksTool>(),
        RegisteredTool::of::<crate::mcp::verify::VerifyTool>(),
        RegisteredTool::of::<crate::mcp::replay::ReplayTool>(),
        RegisteredTool::of::<crate::mcp::reflect::ReflectTool>(),
        RegisteredTool::of::<crate::mcp::export_reflection::ExportReflectionTool>(),
        RegisteredTool::of::<crate::mcp::persona::PersonaTool>(),
        RegisteredTool::of::<crate::mcp::persona::PersonaGenerateTool>(),
        RegisteredTool::of::<crate::mcp::reflection_origin::ReflectionOriginTool>(),
        RegisteredTool::of::<crate::mcp::dependents_of_invalidated::DependentsOfInvalidatedTool>(),
        // v1.0.0 #3322 (#3266 MVG) — atomic, resumable cascade rewind.
        RegisteredTool::of::<crate::mcp::swarm_rewind::SwarmRewindTool>(),
        // #10646 G-03b — multi-writer / distinct-model corroboration gate.
        RegisteredTool::of::<crate::mcp::corroborate::CorroborateTool>(),
        // v1.0.0 #3323 (G-12) — read-only live cost observability.
        RegisteredTool::of::<crate::mcp::cost::CostTool>(),
        RegisteredTool::of::<crate::mcp::consolidate::ConsolidateTool>(),
        RegisteredTool::of::<crate::mcp::ingest_multistep::IngestMultistepTool>(),
        RegisteredTool::of::<crate::mcp::atomise::AtomiseTool>(),
        RegisteredTool::of::<crate::mcp::share::ShareTool>(),
        // v0.8.0 Pillar 1 (#1709) — coordination-action create/get +
        // transition/list/add_edge/edges (the full DAG surface).
        RegisteredTool::of::<crate::mcp::action::ActionCreateTool>(),
        RegisteredTool::of::<crate::mcp::action::ActionGetTool>(),
        RegisteredTool::of::<crate::mcp::action::ActionTransitionTool>(),
        RegisteredTool::of::<crate::mcp::action::ActionListTool>(),
        RegisteredTool::of::<crate::mcp::action::ActionAddEdgeTool>(),
        RegisteredTool::of::<crate::mcp::action::ActionEdgesTool>(),
        // v0.8.0 Pillar 1 (#1709 §11.4) — the FRONTIER surface: ranked
        // unblocked actions + the single next action to pick up.
        RegisteredTool::of::<crate::mcp::action::ActionFrontierTool>(),
        RegisteredTool::of::<crate::mcp::action::ActionNextTool>(),
        // v0.8.0 Pillar 1 (#1709) — coordination LEASE surface
        // (acquire/renew/release/get) over the `crate::actions` substrate.
        RegisteredTool::of::<crate::mcp::action::LeaseAcquireTool>(),
        RegisteredTool::of::<crate::mcp::action::LeaseRenewTool>(),
        RegisteredTool::of::<crate::mcp::action::LeaseReleaseTool>(),
        RegisteredTool::of::<crate::mcp::action::LeaseGetTool>(),
        // v0.8.0 Pillar 1 (#1709) — signed-signal coordination surface
        // (send/read/inbox/thread/ack) over the `crate::signals` substrate.
        RegisteredTool::of::<crate::mcp::signal::SignalSendTool>(),
        RegisteredTool::of::<crate::mcp::signal::SignalReadTool>(),
        RegisteredTool::of::<crate::mcp::signal::SignalInboxTool>(),
        RegisteredTool::of::<crate::mcp::signal::SignalThreadTool>(),
        RegisteredTool::of::<crate::mcp::signal::SignalAckTool>(),
        // v0.8.0 Pillar 1 (#1709) — attested-checkpoint coordination surface
        // (create/resolve/query/verify) over the `crate::checkpoints` substrate.
        RegisteredTool::of::<crate::mcp::checkpoint::CheckpointCreateTool>(),
        RegisteredTool::of::<crate::mcp::checkpoint::CheckpointResolveTool>(),
        RegisteredTool::of::<crate::mcp::checkpoint::CheckpointQueryTool>(),
        RegisteredTool::of::<crate::mcp::checkpoint::CheckpointVerifyTool>(),
        // v0.8.0 Pillar 1 (#1709) — routine coordination surface
        // (create/freeze/run/status/list) over the `crate::routines` substrate.
        RegisteredTool::of::<crate::mcp::routine::RoutineCreateTool>(),
        RegisteredTool::of::<crate::mcp::routine::RoutineFreezeTool>(),
        RegisteredTool::of::<crate::mcp::routine::RoutineRunTool>(),
        RegisteredTool::of::<crate::mcp::routine::RoutineStatusTool>(),
        RegisteredTool::of::<crate::mcp::routine::RoutineListTool>(),
        RegisteredTool::of::<crate::mcp::calibrate_confidence::CalibrateConfidenceTool>(),
        RegisteredTool::of::<crate::mcp::capabilities::CapabilitiesTool>(),
        // v0.7.0 #1389 L4 — host-volunteered turn capture per RFC-0001.
        RegisteredTool::of::<crate::mcp::capture_turn::MemoryCaptureTurnTool>(),
        RegisteredTool::of::<crate::mcp::expand_query::ExpandQueryTool>(),
        RegisteredTool::of::<crate::mcp::auto_tag::AutoTagTool>(),
        RegisteredTool::of::<crate::mcp::detect_contradiction::DetectContradictionTool>(),
        RegisteredTool::of::<crate::mcp::archive::ArchiveListTool>(),
        RegisteredTool::of::<crate::mcp::archive::ArchiveRestoreTool>(),
        RegisteredTool::of::<crate::mcp::archive::ArchivePurgeTool>(),
        RegisteredTool::of::<crate::mcp::archive::ArchiveStatsTool>(),
        RegisteredTool::of::<crate::mcp::archive::GcTool>(),
        RegisteredTool::of::<crate::mcp::session_start::SessionStartTool>(),
        RegisteredTool::of::<crate::mcp::namespace::NamespaceSetStandardTool>(),
        RegisteredTool::of::<crate::mcp::namespace::NamespaceGetStandardTool>(),
        RegisteredTool::of::<crate::mcp::namespace::NamespaceClearStandardTool>(),
        RegisteredTool::of::<crate::mcp::pending::PendingListTool>(),
        RegisteredTool::of::<crate::mcp::pending::PendingApproveTool>(),
        RegisteredTool::of::<crate::mcp::pending::PendingRejectTool>(),
        RegisteredTool::of::<crate::mcp::agent::AgentRegisterTool>(),
        RegisteredTool::of::<crate::mcp::agent::AgentListTool>(),
        RegisteredTool::of::<crate::mcp::notify::NotifyTool>(),
        RegisteredTool::of::<crate::mcp::notify::InboxTool>(),
        RegisteredTool::of::<crate::mcp::subscribe::SubscribeTool>(),
        RegisteredTool::of::<crate::mcp::subscribe::UnsubscribeTool>(),
        RegisteredTool::of::<crate::mcp::subscribe::ListSubscriptionsTool>(),
        RegisteredTool::of::<crate::mcp::subscribe::SubscriptionReplayTool>(),
        RegisteredTool::of::<crate::mcp::pending::SubscriptionDlqListTool>(),
        RegisteredTool::of::<crate::mcp::quota_status::QuotaStatusTool>(),
        RegisteredTool::of::<crate::mcp::check_agent_action::CheckAgentActionTool>(),
        RegisteredTool::of::<crate::mcp::rule_list::RuleListTool>(),
        RegisteredTool::of::<crate::mcp::skill_register::SkillRegisterTool>(),
        RegisteredTool::of::<crate::mcp::skill_list::SkillListTool>(),
        RegisteredTool::of::<crate::mcp::skill_get::SkillGetTool>(),
        RegisteredTool::of::<crate::mcp::skill_resource::SkillResourceTool>(),
        RegisteredTool::of::<crate::mcp::skill_export::SkillExportTool>(),
        RegisteredTool::of::<crate::mcp::skill_promote::SkillPromoteFromReflectionTool>(),
        RegisteredTool::of::<crate::mcp::skill_retire::SkillRetireTool>(),
        RegisteredTool::of::<crate::mcp::skill_retire::SkillDeleteTool>(),
        RegisteredTool::of::<crate::mcp::skill_compositional_context::SkillCompositionalContextTool>(
        ),
        RegisteredTool::of::<crate::mcp::offload::OffloadTool>(),
        RegisteredTool::of::<crate::mcp::offload::DerefTool>(),
    ]
}

// --- Tool definitions ---

/// Version tag for the `tools/list` response schema. Bumped whenever
/// an existing tool's shape changes in a breaking way (renamed params,
/// tightened schemas, removed options). Adding a new tool is additive
/// and does NOT require a bump. Ultrareview #351.
///
/// v0.7 C4 — bumped to `2026-05-06` because `tools/list` now ships
/// the trimmed schema by default (optional params hidden unless the
/// caller passes `verbose=true` to `memory_capabilities`). The wire
/// shape of every existing tool's `inputSchema.properties` map is
/// strictly a subset of the prior version, which is a breaking change
/// for any client that was reading the long-tail optional params off
/// `tools/list` directly. The full schema is still reachable via
/// `memory_capabilities { family=<f>, include_schema=true, verbose=true }`.
const TOOLS_VERSION: &str = "2026-05-06";

/// v0.7 C4 — tools/list optional-param trim allow-list.
///
/// **Historical (pre-#859):** optional properties (those NOT in
/// `inputSchema.required`) were dropped from the default `tools/list`
/// payload UNLESS their name appeared here. This hid the long-tail
/// optionals (`max_depth`, `relation`, `confidence`, …) from MCP
/// clients reading the wire schema directly, breaking NHI runtime
/// discovery (issue #859).
///
/// **Current (#859 / v0.7.0 fix):** every property is preserved on
/// the wire; the allow-list is retained for narrative purposes (and
/// as a marker if a future tightening reintroduces a per-name gate)
/// but is no longer consulted by [`trim_optional_params`].
#[allow(dead_code)]
const C4_KEEP_OPTIONAL_PARAMS: &[&str] = &["namespace", "format"];

/// v0.7 C4 (rev #859) — wire-schema property pruner.
///
/// **What it does on the wire-form schema:**
/// - **Preserves** every `inputSchema.properties` entry, including
///   the long-tail optionals (`max_depth`, `relation`, `valid_at`,
///   `allowed_agents`, `limit`, `include_invalidated`, …). NHI
///   agents reading `tools/list` need to DISCOVER what knobs exist
///   to set them.
/// - **Preserves** every property's structural metadata: `type`,
///   `enum`, `minimum`, `maximum`, `default`, `items`, `minItems`,
///   `maxItems`, `oneOf`. These are load-bearing for argument
///   validation on the client side.
/// - **Preserves** the `required` array — clients still need to
///   know which params are mandatory.
/// - **Strips** per-property `description` text (the prose). The
///   long-form prose is reachable via `memory_capabilities {
///   family=<f>, include_schema=true, verbose=true }`. Callers
///   that just want to know "what params does this tool accept"
///   no longer pay for the prose on every `tools/list` request.
/// - **Strips** per-property `default` values that are non-trivial
///   strings (>32 chars). Numeric / boolean / short-string defaults
///   stay (they're tiny and load-bearing for client-side argument
///   construction).
///
/// Note: per-property `description` stripping is also performed by
/// [`strip_docs_from_tools`]; running both is idempotent. This
/// function is kept as a stable entry point so call sites that
/// historically invoked it (and the budget model in
/// [`crate::sizes`]) keep their semantics aligned with the wire.
///
/// **Why this changed (#859).** Pre-#859 the function dropped entire
/// optional property keys (everything not in `required` + the small
/// allow-list `[namespace, format]`), which produced
/// `memory_kg_query.inputSchema.properties = {source_id}` on the
/// wire — agents could not see that `max_depth`, `valid_at`,
/// `allowed_agents`, `limit`, `include_invalidated` were valid
/// params at all. The fix restores discovery by keeping every
/// property entry on the wire and trimming only the prose.
///
/// Returns the count of property entries whose `description` was
/// stripped — useful for telemetry / acceptance assertions in tests.
/// (Pre-#859 this counted dropped property entries; same shape,
/// different denominator.)
pub(crate) fn trim_optional_params(defs: &mut Value) -> usize {
    let Some(tools) = defs.get_mut("tools").and_then(Value::as_array_mut) else {
        return 0;
    };
    let mut stripped = 0_usize;
    for tool in tools.iter_mut() {
        let Some(input_schema) = tool.get_mut("inputSchema") else {
            continue;
        };
        let Some(properties) = input_schema
            .get_mut("properties")
            .and_then(Value::as_object_mut)
        else {
            continue;
        };
        for (_param_name, prop_value) in properties.iter_mut() {
            // Count `description` removals before the recursive
            // walker erases them, for telemetry.
            let had_desc = prop_value
                .as_object()
                .is_some_and(|o| o.contains_key("description"));
            strip_description_recursively(prop_value);
            if had_desc {
                stripped += 1;
            }
        }
    }
    stripped
}

/// v0.6.4-006 — Build the `families` overview included in the v2
/// `memory_capabilities` response. Each entry carries:
///
/// - `name` — family identifier (`core`, `graph`, …)
/// - `tool_count` — expected tool count per the family map
/// - `loaded` — whether the family is loaded under the active profile
/// - `tools` — the canonical tool-name list for that family
///
/// This is the v0.6.4 NHI runtime-discovery surface: an agent reading
/// the response sees which families are reachable AND can decide which
/// to opt into (via `memory_capabilities --include-schema family=<f>`)
/// without restarting the MCP server.
pub(crate) fn families_overview(profile: &crate::profile::Profile) -> Value {
    use crate::profile::Family;
    let defs = tool_definitions();
    let all_tools = defs
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let entries: Vec<Value> = Family::all()
        .iter()
        .map(|fam| {
            let tools_in_family: Vec<&str> = all_tools
                .iter()
                .filter_map(|t| t.get("name").and_then(Value::as_str))
                .filter(|n| Family::for_tool(n) == Some(*fam))
                .collect();
            json!({
                "name": fam.name(),
                "tool_count": tools_in_family.len(),
                "loaded": profile.includes(*fam),
                "tools": tools_in_family,
            })
        })
        .collect();
    json!({
        "schema_version": "v0.6.4-families-1",
        "always_on": crate::profile::ALWAYS_ON_TOOLS,
        "families": entries,
    })
}

/// v0.6.4-006 — Handle `memory_capabilities` invocations that pass a
/// `family=<name>` parameter. When `include_schema=false` (default),
/// returns the canonical tool-name list. When `include_schema=true`,
/// returns the full MCP-style tool definitions for each tool — the
/// caller (an NHI agent or a host like Claude Code's deferred-tools
/// path) can register them at runtime without restarting the server.
///
/// v0.6.4-008 — when `include_schema=true` AND the daemon's
/// `[mcp.allowlist]` is configured, the requesting `agent_id` must be
/// permitted by the allowlist for the requested family. Permissive
/// (no-allowlist) default preserves Tier-1 single-process behavior —
/// operators opt into the gate by writing the table.
///
/// v0.7 C2 — `verbose` controls whether the per-tool `docs` field
/// (long-form description + examples) is preserved in the response.
/// When `verbose=false` (default), `docs` is stripped, matching the
/// always-on `tools/list` shape; when `verbose=true` AND
/// `include_schema=true`, callers receive the full documentation.
/// `verbose=true` without `include_schema=true` is a no-op (the
/// name-list response carries no `docs`).
///
/// v0.7 C4 — when `include_schema=true`, the returned tool schemas
/// are now trimmed by default (optional params hidden) to match the
/// `tools/list` shape. Pass `verbose=true` to opt into the full
/// schema — every optional param, every default, every per-property
/// description. The trim/keep allow-list lives in
/// [`C4_KEEP_OPTIONAL_PARAMS`]. C2's `docs`-field strip and C4's
/// `inputSchema.properties` trim are orthogonal and both governed by
/// the same `verbose` flag.
///
/// Errors:
/// - Unknown family → `Err` with diagnostic listing valid families.
/// - Empty family name → `Err`.
/// - Allowlist deny → `Err` with structured reason.
/// #3818 — `tracing` target for the capability-expansion audit gate.
const CAPABILITIES_TRACE_TARGET: &str = "mcp.capabilities";

/// #3818 (Conductor ruling, option (a) — the established ratio from the 5-agent
/// vote `4d3ea1c5`): the capability-expansion audit row is an ACCESS AUDIT OF A
/// READ on a read-only-listed, ALWAYS-ON tool. Under an ENGAGED record-stop it
/// is SKIPPED and the drilldown CONTINUES — the response never depended on the
/// row (`record_capability_expansion` swallows its own error), so the schema is
/// still returned and a DENIED probe is still refused; only the audit row is
/// withheld, counted + WARNed so the gap is visible. An INDETERMINATE stop state
/// (#3877) fails closed on the write the same way. Gated at the CALL SITE, so
/// `record_capability_expansion` itself stays ungated and its B7 allowlist row
/// stays accurate.
fn record_capability_expansion_unless_stopped(
    conn: &rusqlite::Connection,
    agent_id: Option<&str>,
    family: &str,
    granted: bool,
) {
    match crate::storage::record_stop::gate_storage_conn(conn) {
        Ok(()) => crate::db::record_capability_expansion(conn, agent_id, family, granted, None),
        Err(e) => {
            crate::metrics::inc_capability_expansion_audit_suppressed();
            tracing::warn!(
                target: CAPABILITIES_TRACE_TARGET,
                agent_id = ?agent_id,
                family,
                granted,
                error = %e,
                "#3818: capability-expansion audit row SUPPRESSED under record-stop \
                 (drilldown still served; resume clears)"
            );
        }
    }
}

pub fn handle_capabilities_family(
    family_name: &str,
    include_schema: bool,
    verbose: bool,
    profile: &crate::profile::Profile,
    allowlist_cfg: Option<&crate::config::McpConfig>,
    agent_id: Option<&str>,
    audit_conn: Option<&rusqlite::Connection>,
) -> Result<Value, String> {
    use crate::profile::Family;
    if family_name.is_empty() {
        return Err("memory_capabilities: 'family' must not be empty".to_string());
    }
    let family = Family::all()
        .iter()
        .find(|f| f.name() == family_name)
        .copied()
        .ok_or_else(|| {
            let valid: Vec<&str> = Family::all().iter().map(|f| f.name()).collect();
            format!(
                "unknown family '{family_name}'. Valid families: {}.",
                valid.join(", ")
            )
        })?;

    // v0.6.4-008 — allowlist gate, only on the runtime-expansion path.
    if include_schema && let Some(mcp_cfg) = allowlist_cfg {
        use crate::config::AllowlistDecision;
        match mcp_cfg.allowlist_decision(agent_id, family.name()) {
            AllowlistDecision::Disabled | AllowlistDecision::Allow => {}
            AllowlistDecision::Deny => {
                // v0.6.4-009 — record the deny so operators can see
                // attempted-but-blocked expansion patterns.
                if let Some(conn) = audit_conn {
                    record_capability_expansion_unless_stopped(
                        conn,
                        agent_id,
                        family.name(),
                        false,
                    );
                }
                return Err(format!(
                    "agent '{}' is not permitted to expand family '{}' under \
                     [mcp.allowlist]. Ask an operator to add a matching rule \
                     to config.toml or pass an allowed agent_id.",
                    agent_id.unwrap_or("<anonymous>"),
                    family.name()
                ));
            }
        }
    }

    // v0.6.4-009 — record the grant on the include_schema=true path.
    // Lightweight name-list calls are not audited (they're informational
    // only — no schema material released).
    if include_schema && let Some(conn) = audit_conn {
        record_capability_expansion_unless_stopped(conn, agent_id, family.name(), true);
    }

    let mut defs = tool_definitions();
    // v0.7 C4 — apply the optional-param trim BEFORE filtering by
    // family when the caller did not opt into verbose. Trimming is a
    // cheap pass over every tool's `inputSchema.properties` map, so
    // running it pre-filter is fine and keeps the call site simple.
    if !verbose {
        trim_optional_params(&mut defs);
    }
    let all_tools = defs
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut in_family: Vec<Value> = all_tools
        .into_iter()
        .filter(|t| {
            t.get("name")
                .and_then(Value::as_str)
                .and_then(Family::for_tool)
                == Some(family)
        })
        .collect();

    // v0.7 C2 — strip the verbose `docs` field unless the caller
    // explicitly opted into the long-form payload via `verbose=true`.
    // This keeps the family drilldown response consistent with the
    // bare `tools/list` shape by default.
    if !verbose {
        strip_docs_from_tools(&mut in_family);
    }

    if include_schema {
        Ok(json!({
            "schema_version": "v0.6.4-family-schemas-1",
            "family": family.name(),
            "loaded_under_active_profile": profile.includes(family),
            "verbose": verbose,
            "tools": in_family,
        }))
    } else {
        let names: Vec<&str> = in_family
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        Ok(json!({
            "schema_version": "v0.6.4-family-list-1",
            "family": family.name(),
            "loaded_under_active_profile": profile.includes(family),
            "tools": names,
        }))
    }
}

/// v0.6.4-002 — Filter `tool_definitions()` down to the tools loaded
/// under `profile`. Tools whose family is not in the profile's family
/// list are dropped from `tools[]`. `memory_capabilities` and any
/// other [`crate::profile::ALWAYS_ON_TOOLS`] are kept regardless of
/// profile so the runtime-discovery dance still works on
/// `--profile core`.
///
/// v0.7 C2 — the verbose `docs` field (long-form description + examples)
/// is stripped from each entry so the always-on `tools/list` payload
/// stays inside the C5 token budget. Callers that want the full docs
/// invoke `memory_capabilities { family=<f>, verbose: true }`, which
/// uses `tool_definitions()` directly without stripping.
///
/// v0.7 C4 — on top of the C2 docs strip, optional
/// `inputSchema.properties` are also stripped from each tool by
/// default (see [`trim_optional_params`]) so the `tools/list` payload
/// fits the v0.7 token budget. Callers that need the full schema
/// SHAPE (every optional property, every default) should call
/// [`tool_definitions_for_profile_verbose`] — noting it still strips
/// the C2 prose (`docs` + per-property `description`s; #1648) — or,
/// on the wire, pass `verbose=true` to `memory_capabilities`, whose
/// family drilldown skips both trims and so carries the prose too.
/// The C2 (description/docs) trim and the C4 (optional-params) trim
/// are orthogonal — both run on this default path; only the C4 trim
/// is skipped by [`tool_definitions_for_profile_verbose`] (its C2
/// strip runs via [`strip_docs_from_tools`]).
pub fn tool_definitions_for_profile(profile: &crate::profile::Profile) -> Value {
    // v0.7.0 #1077 — memoize per-Profile so repeat `tools/list` calls
    // are a single `Value::clone()` of the cached payload instead of
    // re-running the schemars + trim + strip + compact pipeline. The
    // catalog is build-time-fixed (schemars-derived), so no
    // invalidation is needed across the daemon lifetime.
    static CACHE: std::sync::OnceLock<
        std::sync::RwLock<std::collections::HashMap<crate::profile::Profile, Value>>,
    > = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()));
    if let Ok(read) = cache.read()
        && let Some(cached) = read.get(profile)
    {
        return cached.clone();
    }
    let defs = build_tool_definitions_for_profile(profile);
    if let Ok(mut write) = cache.write() {
        write.entry(profile.clone()).or_insert_with(|| defs.clone());
    }
    defs
}

/// v0.7.0 #1077 — cache-miss path. Pulled out of
/// [`tool_definitions_for_profile`] so the hot path is a pure
/// hashmap-read clone.
fn build_tool_definitions_for_profile(profile: &crate::profile::Profile) -> Value {
    let mut defs = tool_definitions_for_profile_verbose(profile);
    if !tools_verbose_env_enabled() {
        trim_optional_params(&mut defs);
        wire_compact_descriptions(&mut defs);
    }
    defs
}

/// #859 helper — wire-form description compaction. After
/// [`trim_optional_params`] preserves every property entry on the
/// wire (so MCP clients can DISCOVER what knobs exist), the wire
/// payload still has to fit the C5 token budget. Two strategies are
/// applied, in order:
///
/// 1. **Truncate** the top-level tool `description` to the first
///    sentence (anything before `.` / `;` / [`COMPACT_DESCRIPTION_MAX`]
///    bytes, whichever is shorter). A cut that would end on a dangling
///    preposition or `+` is extended up to
///    [`COMPACT_DESCRIPTION_EXTEND_MAX`] so the verb-noun gist
///    survives (#3378). The always-on `memory_capabilities` compact
///    is the one-time pointer at the verbose drilldown
///    ([`CAPABILITIES_COMPACT`]; #3378 unit 3). The verbose call
///    (`memory_capabilities { verbose=true }`) still carries the
///    full short-form description; the wire form stays inside the
///    budget gate at 11000 cl100k tokens (post-D1.6 schemars expansion, was 3500 in pre-D1.6 hand-coded macro).
/// 2. **Strip** numeric / boolean schema defaults that match the
///    JSON-Schema validation no-op (e.g. `"default": 0` on an
///    `integer` with `minimum: 0`). Currently no-op; left as a
///    future-proofing seam so a future tightening doesn't require
///    a fresh trimmer entry point.
fn wire_compact_descriptions(defs: &mut Value) {
    let Some(tools) = defs.get_mut("tools").and_then(Value::as_array_mut) else {
        return;
    };
    for tool in tools.iter_mut() {
        let Some(obj) = tool.as_object_mut() else {
            continue;
        };
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let Some(desc) = obj.get("description").and_then(Value::as_str) else {
            continue;
        };
        let compact = compact_tools_list_description(&name, desc);
        if compact != desc {
            obj.insert("description".to_string(), Value::String(compact));
        }
    }
}

/// Preferred `tools/list` description budget in bytes (#859).
const COMPACT_DESCRIPTION_MAX: usize = 32;
/// Extend budget for a dangling 32-byte cut (#3378). When the preferred
/// cut would end on a preposition or `+`, the first sentence is kept
/// if it fits; otherwise the cut walks forward a word at a time.
const COMPACT_DESCRIPTION_EXTEND_MAX: usize = 80;

/// Last tokens that mean the compact cut landed mid-phrase.
/// `#3378` named `'Report per-agent +'` / `'Skill body +'`; the rest
/// are the same class (`"Recall memories relevant to a"`).
const COMPACT_DANGLING_LAST_TOKENS: &[&str] = &[
    "+", "-", "/", "to", "for", "of", "with", "from", "a", "an", "the", "and", "or", "per", "by",
    "in", "on", "at", "as", "into", "onto", "between", "over", "under", "via",
];

/// Compact `tools/list` label for the always-on bootstrap (#3378 unit 3
/// ruling). One pointer on the wire, zero per-tool suffix cost. This
/// label **bypasses** [`compact_description`] (it contains `;`, which
/// would otherwise cut the gist at the first sentence), so the length
/// pin is [`COMPACT_DESCRIPTION_EXTEND_MAX`] rather than
/// [`COMPACT_DESCRIPTION_MAX`]. Full prose / schema lives on
/// `memory_capabilities { verbose=true }`.
const CAPABILITIES_COMPACT: &str =
    "Discover runtime capabilities; full per-tool docs: verbose=true";

const _: () = assert!(CAPABILITIES_COMPACT.len() <= COMPACT_DESCRIPTION_EXTEND_MAX);

/// Compact a `tools/list` description. The capabilities bootstrap uses
/// [`CAPABILITIES_COMPACT`] so the pointer sits once on the always-on
/// tool; every other tool is a 32/80 gist with no uniform suffix.
fn compact_tools_list_description(name: &str, desc: &str) -> String {
    if name == tool_names::MEMORY_CAPABILITIES {
        CAPABILITIES_COMPACT.to_string()
    } else {
        compact_description(desc)
    }
}

/// Truncate a tool's short-form description to the first sentence
/// (or a word-boundary cut at [`COMPACT_DESCRIPTION_MAX`]), preserving
/// the verb-noun gist so display surfaces have a label.
///
/// Strategy:
/// 1. If the full description is ≤ [`COMPACT_DESCRIPTION_MAX`] bytes,
///    keep it verbatim.
/// 2. If a sentence terminator (`.` / `;`) sits at or before that
///    mark, cut just before it.
/// 3. Otherwise cut at the last whitespace before the mark so a word
///    is never split. The prefix is always a char-boundary-safe slice
///    (OWNERSHIP-15): a UTF-8 em-dash on the 32-byte edge must not
///    panic.
/// 4. If that preferred cut ends on a dangling last token (`+`,
///    preposition, article, conjunction — #3378), take the first
///    sentence when it fits in [`COMPACT_DESCRIPTION_EXTEND_MAX`],
///    else walk forward a word at a time up to that extend cap
///    (budget-by-tool: only the dangling tools spend the extra bytes).
fn compact_description(s: &str) -> String {
    finish_compact(compact_description_inner(s))
}

/// Strip trailing `,` / `:` (and surrounding whitespace) from a compact
/// label. A word-walk can stop on a token that still carries list
/// punctuation (`memory_forget` shipped `"… a pattern,"` after unit 1).
fn finish_compact(s: String) -> String {
    s.trim_end_matches(|c: char| matches!(c, ',' | ':') || c.is_whitespace())
        .to_string()
}

fn compact_description_inner(s: &str) -> String {
    if s.len() <= COMPACT_DESCRIPTION_MAX {
        return s.to_string();
    }
    let preferred = cut_at_sentence_or_word(s, COMPACT_DESCRIPTION_MAX);
    if !compact_ends_dangling(&preferred) {
        return preferred;
    }
    if let Some(sentence) = first_sentence_if_within(s, COMPACT_DESCRIPTION_EXTEND_MAX)
        && !compact_ends_dangling(&sentence)
    {
        return sentence;
    }
    let mut cut = preferred.len();
    let mut compact = preferred;
    while compact_ends_dangling(&compact) {
        let Some(next) = next_word_end(s, cut) else {
            break;
        };
        if next > COMPACT_DESCRIPTION_EXTEND_MAX {
            break;
        }
        cut = next;
        compact = s[..cut].to_string();
        if let Some(idx) = compact.find(['.', ';']) {
            compact = compact[..idx].to_string();
            break;
        }
    }
    if compact_ends_dangling(&compact) {
        drop_trailing_dangling(&compact)
    } else {
        compact
    }
}

/// Byte prefix of `s` ending on a UTF-8 char boundary (OWNERSHIP-15).
fn byte_prefix(s: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn cut_at_sentence_or_word(s: &str, max_bytes: usize) -> String {
    let slice = byte_prefix(s, max_bytes);
    if let Some(idx) = slice.find(['.', ';']) {
        return s[..idx].to_string();
    }
    if let Some(idx) = slice.rfind(char::is_whitespace) {
        return s[..idx].to_string();
    }
    slice.to_string()
}

fn first_sentence_if_within(s: &str, max_bytes: usize) -> Option<String> {
    let slice = byte_prefix(s, max_bytes);
    slice.find(['.', ';']).map(|idx| s[..idx].to_string())
}

fn next_word_end(s: &str, cut: usize) -> Option<usize> {
    let rest = s.get(cut..)?;
    let trimmed = rest.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let skip = rest.len() - trimmed.len();
    let word_len = trimmed
        .find(|c: char| c.is_whitespace() || c == '—' || c == '.' || c == ';')
        .unwrap_or(trimmed.len());
    if word_len == 0 {
        return None;
    }
    Some(cut + skip + word_len)
}

fn compact_last_token(s: &str) -> &str {
    let s = s.trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, '.' | ';' | ',' | ':' | ')' | '(' | '—' | '-')
    });
    s.rsplit(|c: char| c.is_whitespace() || c == '—')
        .next()
        .unwrap_or("")
}

fn compact_ends_dangling(s: &str) -> bool {
    let tok = compact_last_token(s);
    COMPACT_DANGLING_LAST_TOKENS
        .iter()
        .any(|d| d.eq_ignore_ascii_case(tok))
}

fn drop_trailing_dangling(s: &str) -> String {
    let tok = compact_last_token(s);
    if tok.is_empty() {
        return s.trim().to_string();
    }
    let Some(idx) = s.rmatch_indices(tok).next() else {
        return s.trim().to_string();
    };
    s[..idx.0].trim_end().to_string()
}

#[cfg(test)]
mod compact_description_3378_tests {
    use super::{
        CAPABILITIES_COMPACT, COMPACT_DESCRIPTION_EXTEND_MAX, COMPACT_DESCRIPTION_MAX,
        compact_description, compact_ends_dangling, compact_tools_list_description, tool_names,
    };

    #[test]
    fn quota_status_gist_survives_plus_cut_3378() {
        let src = "Report per-agent + per-namespace quota usage (read-only).";
        let got = compact_description(src);
        assert!(
            !got.ends_with('+') && !got.ends_with(" +"),
            "denied: compacted quota description ended on '+': {got:?}"
        );
        assert!(
            got.contains("per-namespace"),
            "allowed: gist must keep per-namespace, got {got:?}"
        );
        assert!(
            got.len() <= COMPACT_DESCRIPTION_EXTEND_MAX,
            "extend cap is the budget-by-tool ceiling, got {} bytes",
            got.len()
        );
    }

    #[test]
    fn skill_body_gist_survives_plus_cut_3378() {
        let src = "Skill body + composes_with_reflections (bounded by max_reflection_depth).";
        let got = compact_description(src);
        assert!(
            !got.ends_with('+') && !got.ends_with(" +"),
            "denied: compacted skill description ended on '+': {got:?}"
        );
        assert!(
            got.contains("composes_with_reflections"),
            "allowed: gist must keep composes_with_reflections, got {got:?}"
        );
    }

    #[test]
    fn preferred_max_still_keeps_a_clean_first_sentence_3378() {
        let src = "Calibrate confidence baselines. output_format is ignored.";
        let got = compact_description(src);
        // First-sentence cut drops the terminator (existing #859 shape).
        assert_eq!(got, "Calibrate confidence baselines");
        assert!(got.len() <= COMPACT_DESCRIPTION_MAX);
    }

    #[test]
    fn trailing_comma_stripped_from_forget_gist_3378() {
        let src = "Bulk delete memories matching a pattern, namespace, or tier \
                   (archived first when archive-on-gc is on, else permanent).";
        let got = compact_description(src);
        assert!(
            !got.ends_with(',') && !got.ends_with(':'),
            "denied: compacted forget description kept trailing punctuation: {got:?}"
        );
        assert!(
            got.contains("pattern"),
            "allowed: gist must keep 'pattern', got {got:?}"
        );
    }

    #[test]
    fn multibyte_emdash_on_the_max_edge_does_not_panic_3378() {
        // 31 ASCII bytes + U+2014 EM DASH (3 bytes) straddles byte 32.
        let mut src = "a".repeat(31);
        src.push('—');
        src.push_str(" scheduled coordination recipe.");
        let got = compact_description(&src);
        assert!(!got.is_empty());
        assert!(
            src.get(..got.len()).is_some(),
            "cut must be a char boundary"
        );
    }

    #[test]
    fn dangling_preposition_cut_is_extended_3378() {
        let src = "Recall memories relevant to a query string.";
        let got = compact_description(src);
        assert!(
            !compact_ends_dangling(&got),
            "extended cut must not stay dangling: {got:?}"
        );
        assert!(
            got.contains("query"),
            "gist must include the object: {got:?}"
        );
    }

    #[test]
    fn capabilities_compact_is_the_verbose_pointer_3378() {
        // Exact Master 01:50Z string; length is pinned by the const assert
        // next to CAPABILITIES_COMPACT (<= EXTEND_MAX; bypasses compact_description).
        assert_eq!(
            CAPABILITIES_COMPACT,
            "Discover runtime capabilities; full per-tool docs: verbose=true"
        );
        assert_eq!(CAPABILITIES_COMPACT.len(), 63);
        assert!(CAPABILITIES_COMPACT.len() <= COMPACT_DESCRIPTION_EXTEND_MAX);
    }

    #[test]
    fn capabilities_compact_overrides_description_gist_3378() {
        let got = compact_tools_list_description(
            tool_names::MEMORY_CAPABILITIES,
            "Discover runtime capabilities; family=<name> drills in.",
        );
        assert_eq!(got, CAPABILITIES_COMPACT);
    }

    #[test]
    fn ordinary_tool_compact_has_no_uniform_suffix_3378() {
        let got = compact_tools_list_description(
            "memory_calibrate_confidence",
            "Calibrate confidence baselines. output_format is ignored.",
        );
        assert_eq!(got, "Calibrate confidence baselines");
        assert!(
            !got.contains(tool_names::MEMORY_CAPABILITIES),
            "ordinary tools must not carry a uniform capabilities suffix, got {got:?}"
        );
    }
}

/// Round-4 — process-level escape hatch from the C4 trim used by
/// [`tool_definitions_for_profile`]. Reads `AI_MEMORY_TOOLS_VERBOSE`
/// once and accepts `1` or `true` (case-insensitive) as the truthy
/// values; anything else (including absent) is false. Cached behind a
/// `OnceLock` so the hot tools/list path doesn't re-stat the env on
/// every call.
fn tools_verbose_env_enabled() -> bool {
    static CACHED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| {
        std::env::var("AI_MEMORY_TOOLS_VERBOSE")
            .ok()
            .is_some_and(|v| crate::security_profile::is_truthy(&v))
    })
}

/// v0.7 C4 — full-SCHEMA-SHAPE (verbose) variant of
/// [`tool_definitions_for_profile`]. Returns every optional param and
/// every default (`type`, `enum`, `default`, `minimum`, `maximum`,
/// `required`, `items`) — but NOT the natural-language prose: the
/// body calls [`strip_docs_from_tools`], so the top-level `docs`
/// field AND every per-property `description` string under
/// `inputSchema.properties.*` are stripped here too (#1648 doc
/// truth-fix; the pre-#1648 claim of "every per-property description"
/// was false). Used by the `memory_capabilities { verbose=true }`
/// opt-in path so power users / NHI agents can still set the
/// long-tail knobs (`confidence`, `priority`, `tier`, `metadata`,
/// `agent_id`, …) without restarting the MCP server with a different
/// profile.
///
/// v0.7 C2 — the verbose flag controls only whether
/// `inputSchema.properties` is trimmed (C4); the C2 strip
/// ([`strip_docs_from_tools`]: top-level `docs` + nested per-property
/// `description`s) runs on the verbose path as well. To recover the
/// full prose surface, call [`tool_definitions`] directly.
pub fn tool_definitions_for_profile_verbose(profile: &crate::profile::Profile) -> Value {
    let mut defs = tool_definitions();
    if let Some(arr) = defs.get_mut("tools").and_then(|t| t.as_array_mut()) {
        arr.retain(|tool| {
            tool.get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| profile.loads(name))
        });
        strip_docs_from_tools(arr);
    }
    defs
}

/// v0.7 C2 — strip every long-form natural-language string from a
/// `tools[]` array so the bare `tools/list` payload stays inside the
/// C5 token budget (≤ 11000 cl100k tokens for the full profile (post-D1.6)).
///
/// Removed:
/// - The top-level `docs` field (the long-form prose mirror of
///   `description`).
/// - Every `description` string nested under
///   `inputSchema.properties.*` — agents that need parameter prose
///   should re-fetch with `memory_capabilities { family=<f>,
///   include_schema: true, verbose: true }`, which calls
///   [`tool_definitions`] directly without stripping.
///
/// Preserved on the bare path:
/// - The top-level short `description` (≤ 50 cl100k tokens).
/// - The full `inputSchema` shape (`type`, `enum`, `default`,
///   `minimum`, `maximum`, `required`, `items`) so callers can still
///   construct valid argument objects without a verbose drilldown.
pub(crate) fn strip_docs_from_tools(tools: &mut Vec<Value>) {
    for tool in tools.iter_mut() {
        let Some(obj) = tool.as_object_mut() else {
            continue;
        };
        obj.remove("docs");
        if let Some(input_schema) = obj.get_mut("inputSchema").and_then(Value::as_object_mut) {
            // **v0.7.0 #987/#988 update.** D1.6 schemars-derived schemas
            // emit additional metadata the legacy hand-coded macro didn't:
            // - top-level `description` on the request struct itself
            // - `$schema` reference
            // - `title` field
            // - `definitions` map for `$ref`-resolved untagged enums
            //   (e.g. `RecallKindsFilter::Many(Vec<String>) | One(String)`)
            //
            // The wire form is a discovery surface for NHI agents; the
            // verbose drilldown (`memory_capabilities { verbose=true }`)
            // is the prose surface. Strip the schemars-only metadata
            // from the wire to keep the post-D1.6 trimmed-payload
            // ceiling honest.
            input_schema.remove("description");
            input_schema.remove("$schema");
            input_schema.remove("title");
            if let Some(defs) = input_schema
                .get_mut("definitions")
                .and_then(Value::as_object_mut)
            {
                for (_name, def_value) in defs.iter_mut() {
                    strip_description_recursively(def_value);
                }
            }
            if let Some(props) = input_schema
                .get_mut("properties")
                .and_then(Value::as_object_mut)
            {
                for (_param_name, prop_value) in props.iter_mut() {
                    strip_description_recursively(prop_value);
                }
            }
            // v0.10.1 — inline every `$ref: "#/definitions/<Name>"` and drop
            // the `definitions` map. Schemars emits `$ref` + `definitions` for
            // `#[serde(untagged)]` enums (e.g. `KindsFilter` on `memory_recall`),
            // but OpenAI/Anthropic-style function-calling gateways reject
            // `$ref`/`definitions` and require a fully inlined schema.
            inline_schema_definitions(input_schema);
        }
    }
}

/// Inline every `$ref: "#/definitions/<Name>"` in `input_schema` using the
/// sibling `definitions` map, then remove `definitions`. Schemars derives
/// `#[serde(untagged)]` enums (e.g. `KindsFilter` on `memory_recall`) as a
/// `definitions/<Type>` entry referenced by `$ref`, but LLM function-calling
/// gateways reject `$ref`/`definitions` and require a fully inlined schema.
fn inline_schema_definitions(input_schema: &mut serde_json::Map<String, Value>) {
    let defs = input_schema
        .remove("definitions")
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    for value in input_schema.values_mut() {
        inline_refs_recursive(value, &defs);
    }
}

/// Recursively replace `$ref` nodes pointing into `defs` with the referenced
/// definition. A definition may itself contain further `$ref`s (nested enums),
/// so a substituted node is re-walked after replacement.
fn inline_refs_recursive(node: &mut Value, defs: &serde_json::Map<String, Value>) {
    let resolved: Option<Value> = match node {
        Value::Object(map) => map
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|reference| reference.strip_prefix("#/definitions/"))
            .and_then(|name| defs.get(name))
            .cloned(),
        _ => None,
    };
    if let Some(definition) = resolved {
        *node = definition;
        inline_refs_recursive(node, defs);
        return;
    }
    match node {
        Value::Object(map) => {
            for value in map.values_mut() {
                inline_refs_recursive(value, defs);
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                inline_refs_recursive(item, defs);
            }
        }
        _ => {}
    }
}

/// #859 helper — walk a property value and drop every `description`
/// key encountered, including inside nested `properties` maps and
/// `oneOf` / `anyOf` / `allOf` branch arrays. Idempotent.
///
/// v0.7.0 #1058 (Agent-4 F4) — also drops every `default: null` key.
/// Every `Option<T>` field on a schemars-derived request struct emits
/// `default: null` on the wire (≈170 entries in `tools_list_full.json`,
/// cumulative ~700-1000 cl100k tokens of pure noise — the pre-D1.6
/// hand-coded `tool_definitions` macro never emitted these). Stripping
/// keeps wire payloads honest about which defaults are load-bearing
/// (numeric / boolean / short-enum defaults that callers need to
/// construct valid arguments) while dropping the schemars-only
/// `null` noise.
fn strip_description_recursively(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("description");
            // v0.7.0 #1058 — drop `default: null` (schemars-only noise).
            if let Some(Value::Null) = map.get("default") {
                map.remove("default");
            }
            // Drop long string defaults (>32 chars of prose) — short
            // numeric / boolean / enum defaults are load-bearing for
            // client-side argument construction so stay.
            if let Some(default) = map.get("default")
                && default.as_str().is_some_and(|s| s.len() > 32)
            {
                map.remove("default");
            }
            for (_, child) in map.iter_mut() {
                strip_description_recursively(child);
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                strip_description_recursively(item);
            }
        }
        _ => {}
    }
}

/// v0.7 C2 — canonical tool catalog. Each tool entry carries a short
/// one-sentence `description` (≤ 50 cl100k_base tokens) and a
/// long-form `docs` field with the full prose + examples. The
/// always-on `tools/list` payload strips `docs` via
/// [`tool_definitions_for_profile`]; callers wanting the verbose form
/// invoke `memory_capabilities { family=<f>, verbose: true }` which
/// preserves `docs` so an NHI can drill in without reloading the
/// full-fat catalog into context.
pub fn tool_definitions() -> Value {
    // v0.7.0 #1077 — cache the deterministic catalog Value in a
    // `OnceLock<Value>`. `registered_tools()` is build-time static,
    // so the full catalog is invariant across the daemon lifetime.
    // Pre-#1077 every MCP `tools/list` request paid the full
    // schemars expansion across every registered tool; post-#1077 every call
    // after boot is a single `Value::clone()` of the cached payload.
    static CACHE: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            let tools: Vec<Value> = registered_tools()
                .iter()
                .map(RegisteredTool::to_value)
                .collect();
            json!({
                "toolsVersion": TOOLS_VERSION,
                "tools": tools,
            })
        })
        .clone()
}

#[cfg(test)]
mod d1_6_987_tests {
    //! D1.6 (#987) — registry-level regression tests for the
    //! post-collapse [`tool_definitions`] wire shape.
    //!
    //! The snapshot at `tests/snapshots/tool_definitions_pre_d1_6.json`
    //! is the pre-D1.6 catalog (captured before the macro collapse
    //! landed). These tests pin the post-D1.6 catalog against it,
    //! tolerating only the documented allowed-diffs:
    //!
    //! - Property order (schemars sorts; legacy was insertion-ordered)
    //! - `default: null` on schemars-derived Option<T> fields vs.
    //!   typed defaults on legacy
    //! - `additionalProperties: false` added by schemars (tightening)
    //! - `minimum`/`maximum` range-constraint loss on Option<T>
    //!   fields lacking `#[schemars(range)]` attributes
    //!
    //! Disallowed (tests fail):
    //! - Tools added or removed
    //! - Property names changed or missing
    //! - Description text changed (must be byte-equal)
    //! - `required` array changed
    //! - Type widening or narrowing beyond Option<T>::None nullable
    //!
    //! # Amending the snapshot
    //!
    //! The byte-pin exists to force a REVIEWED edit, not to freeze an
    //! inaccuracy forever. When a pinned string is factually wrong about
    //! the shipped behaviour, correct BOTH the `docs()`/`description()`
    //! source and this snapshot in the same commit, and record why here.
    //!
    //! Amendments to date:
    //! - 2026-08-22 (claims audit): `memory_link.docs` advertised a
    //!   5-value relation vocabulary (`related_to | supersedes |
    //!   contradicts | derived_from | reflects_on`) while the enforced
    //!   taxonomy has been 9 since v0.8.0 — `MemoryLinkRelation::COUNT
    //!   == 9` (`src/models/link.rs`), `VALID_RELATIONS`
    //!   (`src/validate.rs`), and the SQL CHECK constraints. The four
    //!   omitted relations (`derives_from`, `decomposes_into`,
    //!   `depends_on`, `advances`) are accepted by the handler, so the
    //!   string understated the tool's real surface to every MCP client.
    //!   Corrected to list all 9 plus the `derived_from` /
    //!   `derives_from` directionality footgun.
    //! - 2026-09-14 (#3659): `memory_subscription_replay.docs` said only
    //!   "replay events ordered by delivered_at asc"; each replayed event
    //!   carries `delivery_status`, and `pending` there can mean the
    //!   delivery settled but its terminal status write FAILED (the #3659
    //!   observed gap), not only in flight. The docs now say so at the field
    //!   the caller reads; the reliable write is #3735 (v1.0.1).
    //! - 2026-09-14 (#3730): `memory_inbox.docs` advertised `access_count==0`
    //!   as "the unread marker" — a TOUCH counter that no inbox operation ever
    //!   advanced (only a namespaced recall plus the periodic fold did), so
    //!   the marker never meant handled and an inbox drained with `inbox` +
    //!   `get` re-listed forever. The docs now state the shipped contract:
    //!   the inbox is the pending set, handled = deleted by the recipient,
    //!   `unread_only` narrows nothing.
    //! - 2026-09-10 (#3394): `memory_pending_approve` / `memory_pending_reject`
    //!   advertised `remember=forever` progressive trust. Forever cannot be
    //!   honoured durably (process-local `SYNTHETIC_RULES` only; #3580).
    //!   description()/docs() now refuse forever and keep session.
    use super::*;
    use std::collections::BTreeSet;

    /// Per-tool `inputSchema.properties` ADDITIONS allowed against the
    /// immutable pre-D1.6 snapshot. The snapshot is never re-blessed; every
    /// deliberate schema extension since D1.6 is recorded here with the issue
    /// that introduced it, so the diff between "what shipped in v0.7.0" and
    /// "what ships now" is readable in one place.
    ///
    /// Adding a row here is a WIRE-CONTRACT change: it appears in
    /// `tools/list`, counts against the token budget
    /// (`tests/budget_tokens.rs`) and must be re-blessed into the five
    /// `tests/snapshots/tools_list_*.json` profiles.
    const PROPERTY_ADDITIONS: &[(&str, &[&str])] = &[
        // #2258, #3171/#9554 — bitemporal validity + v2 write attestation envelope on the write schema.
        (
            "memory_store",
            &[
                "valid_from",
                "valid_until",
                "citations",
                "source_span",
                "write_v2",
            ],
        ),
        // #3011 — optional signal TTL, wiring `signals.expires_at`.
        ("memory_signal_send", &["ttl_secs"]),
        // ------------------------------------------------------------------
        // #3171 (2026-08-22) — tool-contract audit. Every name below was
        // ALREADY HONOURED by its handler (`params["<name>"]`) but was absent
        // from the schemars-derived request struct, so no schema-conformant
        // client could discover it. Declaring them makes the advertised
        // contract match the enforced one; none of them is newly honoured.
        // ------------------------------------------------------------------
        // #3372 (2026-09-15) — `update` was honoured by the handler since the
        // identity-overwrite refusal landed and undeclared until the sweep's
        // #3171 gate named it; same disposition as the row above.
        ("memory_agent_register", &["caller_agent_id", "update"]),
        ("memory_archive_purge", &["agent_id", "as_admin"]),
        ("memory_atomise", &["agent_id"]),
        ("memory_check_agent_action", &["kind_inner"]),
        ("memory_checkpoint_resolve", &["resolved_at", "signature"]),
        ("memory_delete", &["agent_id"]),
        ("memory_deref", &["agent_id"]),
        ("memory_get", &["agent_id"]),
        ("memory_kg_invalidate", &["agent_id", "cascade"]),
        ("memory_kg_query", &["as_agent"]),
        ("memory_link", &["agent_id"]),
        ("memory_namespace_clear_standard", &["agent_id"]),
        ("memory_namespace_set_standard", &["agent_id"]),
        ("memory_offload", &["agent_id"]),
        ("memory_pending_approve", &["agent_id"]),
        ("memory_pending_reject", &["agent_id"]),
        ("memory_promote", &["agent_id"]),
        ("memory_recall", &["agent_id"]),
        ("memory_routine_run", &["id"]),
        ("memory_routine_status", &["id"]),
        ("memory_search", &["source_uri"]),
        ("memory_session_start", &["agent_id"]),
        ("memory_skill_get", &["agent_id"]),
        ("memory_skill_promote_from_reflection", &["agent_id"]),
        ("memory_skill_register", &["agent_id"]),
        ("memory_update", &["agent_id"]),
        // #8487 - optional sender idempotency key on memory_notify.
        ("memory_notify", &["idempotency_key"]),
        // #10646 (G-07 / #3806) — optional conservation flag on memory_detect_contradiction.
        ("memory_detect_contradiction", &["conserve"]),
    ];

    /// Whole TOOLS added to `tool_definitions()` since the immutable pre-D1.6
    /// snapshot was frozen. The snapshot itself is NEVER rewritten (it is the
    /// frozen v0.7.0 byte-shape baseline); a genuinely new tool is blessed here
    /// instead, mirroring how [`PROPERTY_ADDITIONS`] blesses new per-tool
    /// properties. The count/names pins allow EXACTLY this set of additions and
    /// still forbid any removal.
    ///
    /// Adding a row here is a WIRE-CONTRACT change: the tool appears in
    /// `tools/list`, counts against the token budget (`tests/budget_tokens.rs`)
    /// and must be re-blessed into the five `tests/snapshots/tools_list_*.json`
    /// profiles.
    const TOOL_ADDITIONS: &[&str] = &[
        // #3322 (2026-08-31) — memory_swarm_rewind: atomic, resumable
        // one-command cascade rewind (#3266 MVG). The first whole tool added
        // since the pre-D1.6 baseline was frozen.
        "memory_swarm_rewind",
        // #3323 (2026-12-06, G-12) — memory_cost: read-only per-namespace /
        // per-lineage token & optional LLM spend cost rollups.
        "memory_cost",
        // #10646 (2026-12-06, G-03b) — memory_corroborate: independent
        // multi-writer / cross-family corroboration gate.
        "memory_corroborate",
    ];

    /// Per-tool `inputSchema.properties` REMOVALS allowed against the
    /// immutable pre-D1.6 snapshot.
    ///
    /// #3171 established this mechanism because the pin previously forbade
    /// removals OUTRIGHT, with no escape hatch — which meant a property the
    /// audit proved to be a LIE (declared, never read) could not be retired
    /// even when leaving it advertised was itself the defect.
    ///
    /// SAFETY CONTRACT for adding a row. Removing a property from
    /// `tools/list` is a BREAKING wire change for any client that sends it, so
    /// all three must hold and be stated in the PR:
    /// 1. No handler on ANY surface (MCP, HTTP, CLI, federation) reads the
    ///    key — proven by a repo-wide search, not by inspection of one file.
    /// 2. The key is NOT in the tool's `required` set (a required property
    ///    can never be removed without a tool-version bump).
    /// 3. Senders that still pass it are UNAFFECTED: the MCP path performs no
    ///    runtime schema validation and every `*Request` struct that carries
    ///    `deny_unknown_fields` has been checked, so a stale key is ignored
    ///    rather than refused.
    ///
    /// Deliberately EMPTY at #3171: every ignored-parameter row in the audit
    /// (`memory_signal_send.from_agent`, `memory_capture_turn.tool_calls`,
    /// `memory_calibrate_confidence.output_format`) was corrected by
    /// DOCUMENTING the true behaviour rather than by breaking the wire
    /// contract — condition 3 held, but silently dropping a field a client
    /// already sends is exactly the kind of unannounced contract change this
    /// pin exists to prevent.
    const PROPERTY_REMOVALS: &[(&str, &[&str])] = &[];

    /// #3171 — tools whose long-form `docs()` text was deliberately
    /// CORRECTED against the immutable pre-D1.6 snapshot.
    ///
    /// Why an exception is safe here and not for `description`/properties:
    /// `docs` is STRIPPED from the wire `tools/list` payload (pinned by
    /// `tests/c2_tool_docs_field.rs::c2_bare_tools_list_has_no_docs_field`),
    /// so a docs correction costs ZERO wire tokens and cannot break a client
    /// — it is pinned only so the text cannot drift UNNOTICED.
    ///
    /// Every entry below is an OVERCLAIM the #3171 tool-contract audit proved
    /// against the code: text that promised behaviour the handler does not
    /// implement, or omitted a destructive/scoping effect the handler does
    /// perform. Correcting an overclaim is a data-integrity fix, not cosmetics
    /// — an agent that trusts "archives first" and gets a crypto-erase has
    /// lost data on the strength of our documentation.
    ///
    /// The pin still asserts the text ACTUALLY changed, so a stale entry here
    /// fails the build rather than silently unpinning a tool.
    const DOCS_CORRECTIONS: &[&str] = &[
        // #8487: the docs now name the optional idempotency_key.
        "memory_notify",
        "memory_archive_purge",
        // #3382: restore preserves original_expires_at; it never cleared expiry.
        "memory_archive_restore",
        "memory_calibrate_confidence",
        // 2026-09-09 (#3380): tombstoned sources retain derived_from links;
        // the former metadata-only provenance claim was false.
        "memory_consolidate",
        "memory_delete",
        "memory_entity_register",
        "memory_export_reflection",
        "memory_forget",
        "memory_gc",
        // embed_status / embed_status_reason receipt fields documented on update.
        "memory_update",
        // #3730 — advertised `access_count==0` as the unread marker, a touch
        // counter no inbox operation advanced; the inbox is now the pending
        // set and the docs say so (handled = deleted by the recipient).
        "memory_inbox",
        "memory_ingest_multistep",
        "memory_kg_invalidate",
        "memory_lease_release",
        "memory_lease_renew",
        "memory_list",
        "memory_pending_list",
        "memory_promote",
        "memory_quota_status",
        "memory_recall",
        "memory_search",
        "memory_session_start",
        "memory_signal_inbox",
        "memory_skill_delete",
        "memory_skill_get",
        // #3551: source admission replaces missing-source stubs before promotion.
        "memory_skill_promote_from_reflection",
        "memory_stats",
        // #9213 — the docs now name the response-only hook keys
        // (`autonomy_hook_skipped`, `autonomy_hook_degraded`) a caller reads.
        "memory_store",
        // #3659 — `delivery_status` on replayed events: `pending` can mean
        // the terminal status write failed, not only in flight; the docs
        // now say so at the field a caller reads.
        "memory_subscription_replay",
    ];

    /// #3171 — tools whose short `description()` was deliberately CORRECTED.
    ///
    /// Held to a stricter bar than [`DOCS_CORRECTIONS`]: `description` IS on
    /// the wire and IS counted by the `tools/list` token budget
    /// (`tests/budget_tokens.rs`), so only a description that is FALSE as
    /// written — not merely incomplete — earns an entry, and the replacement
    /// must stay within a few characters of the original.
    const DESCRIPTION_CORRECTIONS: &[&str] = &[
        // output_format is advertised on the wire but read by no handler;
        // the field description is stripped from tools/list (#3397). The
        // short description was corrected so the FIRST sentence is the
        // purpose (`compact_description` preferred MAX=32 keeps a clean
        // first sentence; #3378 only extends a dangling cut) and the second
        // sentence discloses IGNORED; full disclosure lives in docs().
        "memory_calibrate_confidence",
        // "archives first" is unconditional as written; archiving is
        // conditional on `archive_on_gc`, and with it off the sweep is a
        // permanent hard-delete + crypto-erase.
        "memory_gc",
        // "Operator-facing" claimed a restriction that is not enforced
        // anywhere on the MCP path.
        "memory_quota_status",
        // Returned UNACKED signals only; the description promised the inbox.
        "memory_signal_inbox",
    ];

    /// Look up a tool's allowed-diff row, defaulting to "no exception".
    fn lookup_exception<'a>(
        table: &'a [(&'a str, &'a [&'a str])],
        name: &str,
    ) -> BTreeSet<&'a str> {
        table
            .iter()
            .find(|(tool, _)| *tool == name)
            .map(|(_, keys)| keys.iter().copied().collect())
            .unwrap_or_default()
    }

    fn load_snapshot() -> Value {
        let path = "tests/snapshots/tool_definitions_pre_d1_6.json";
        let raw = std::fs::read_to_string(path).unwrap_or_else(|e| {
            panic!(
                "missing pre-D1.6 snapshot at {path}: {e}; \
                 regenerate via the one-shot capture documented in #987 dispatch"
            )
        });
        serde_json::from_str(&raw).expect("snapshot must be valid JSON")
    }

    /// Pre-D1.6 vs. post-D1.6: same tool COUNT.
    #[test]
    fn tool_definitions_byte_shape_v0_7_0_compat_987_count() {
        let pre = load_snapshot();
        let post = tool_definitions();
        let pre_count = pre["tools"].as_array().map_or(0, Vec::len);
        let post_count = post["tools"].as_array().map_or(0, Vec::len);
        assert_eq!(
            pre_count + TOOL_ADDITIONS.len(),
            post_count,
            "post-D1.6 tool count must equal the pre-D1.6 snapshot ({pre_count}) \
             plus the {} blessed addition(s) in TOOL_ADDITIONS; a tool was added \
             or removed without updating the pin.",
            TOOL_ADDITIONS.len()
        );
    }

    /// Pre-D1.6 vs. post-D1.6: same tool NAMES (set equality).
    #[test]
    fn tool_definitions_byte_shape_v0_7_0_compat_987_names() {
        let pre = load_snapshot();
        let post = tool_definitions();
        let names = |v: &Value| -> BTreeSet<String> {
            v["tools"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|t| t.get("name").and_then(Value::as_str).map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        };
        let pre_names = names(&pre);
        let post_names = names(&post);
        let allowed: BTreeSet<String> = TOOL_ADDITIONS.iter().map(|s| (*s).to_string()).collect();
        let added: BTreeSet<String> = post_names.difference(&pre_names).cloned().collect();
        let removed: Vec<&String> = pre_names.difference(&post_names).collect();
        assert!(
            added == allowed && removed.is_empty(),
            "post-D1.6 tool name set drifted: added = {added:?} \
             (allowed additions = {allowed:?}), removed = {removed:?}"
        );
    }

    /// Pre-D1.6 vs. post-D1.6: per-tool short DESCRIPTION strings
    /// byte-for-byte equal. The D1.2 (#983) parity contract pinned
    /// this — D1.6 must preserve it.
    #[test]
    fn tool_definitions_byte_shape_v0_7_0_compat_987_descriptions() {
        let pre = load_snapshot();
        let post = tool_definitions();
        let by_name = |v: &Value| -> std::collections::BTreeMap<String, String> {
            v["tools"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|t| {
                            let name = t.get("name").and_then(Value::as_str)?.to_string();
                            let desc = t.get("description").and_then(Value::as_str)?.to_string();
                            Some((name, desc))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let pre_map = by_name(&pre);
        let post_map = by_name(&post);
        for (name, want) in &pre_map {
            let got = post_map
                .get(name)
                .unwrap_or_else(|| panic!("post-D1.6 missing tool {name}"));
            if DESCRIPTION_CORRECTIONS.contains(&name.as_str()) {
                assert_ne!(
                    got, want,
                    "{name} is listed in DESCRIPTION_CORRECTIONS but its \
                     description is byte-identical to the snapshot; remove \
                     the stale entry"
                );
                continue;
            }
            assert_eq!(
                got, want,
                "post-D1.6 {name}.description drifted from snapshot\n  legacy: {want:?}\n  post-D1.6: {got:?}"
            );
        }
    }

    /// Pre-D1.6 vs. post-D1.6: per-tool long-form DOCS strings
    /// byte-for-byte equal. Same contract as descriptions.
    #[test]
    fn tool_definitions_byte_shape_v0_7_0_compat_987_docs() {
        let pre = load_snapshot();
        let post = tool_definitions();
        let by_name = |v: &Value| -> std::collections::BTreeMap<String, String> {
            v["tools"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|t| {
                            let name = t.get("name").and_then(Value::as_str)?.to_string();
                            let docs = t.get("docs").and_then(Value::as_str)?.to_string();
                            Some((name, docs))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let pre_map = by_name(&pre);
        let post_map = by_name(&post);
        for (name, want) in &pre_map {
            let got = post_map
                .get(name)
                .unwrap_or_else(|| panic!("post-D1.6 missing tool {name}"));
            if DOCS_CORRECTIONS.contains(&name.as_str()) {
                assert_ne!(
                    got, want,
                    "{name} is listed in DOCS_CORRECTIONS but its docs are \
                     byte-identical to the snapshot; remove the stale entry"
                );
                continue;
            }
            assert_eq!(
                got, want,
                "post-D1.6 {name}.docs drifted from snapshot\n  legacy: {want:?}\n  post-D1.6: {got:?}"
            );
        }
    }

    /// Pre-D1.6 vs. post-D1.6: per-tool `inputSchema.properties`
    /// KEY SET (property names). Order is allowed to differ
    /// (schemars sorts); membership must match exactly.
    #[test]
    fn tool_definitions_byte_shape_v0_7_0_compat_987_property_keys() {
        let pre = load_snapshot();
        let post = tool_definitions();

        let props_by_name = |v: &Value| -> std::collections::BTreeMap<String, BTreeSet<String>> {
            v["tools"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|t| {
                            let name = t.get("name").and_then(Value::as_str)?.to_string();
                            let keys: BTreeSet<String> = t
                                .pointer("/inputSchema/properties")
                                .and_then(Value::as_object)
                                .map(|m| m.keys().cloned().collect())
                                .unwrap_or_default();
                            Some((name, keys))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let pre_props = props_by_name(&pre);
        let post_props = props_by_name(&post);
        // Accumulate EVERY drifting tool and report once: a fail-fast assert
        // inside the loop reports only the alphabetically-first offender, so a
        // multi-tool schema change had to be re-run once per tool to discover
        // its own blast radius.
        let mut drift: Vec<String> = Vec::new();
        for (name, want) in &pre_props {
            let got = post_props
                .get(name)
                .unwrap_or_else(|| panic!("post-D1.6 missing tool {name}"));
            let added: BTreeSet<&str> = got.difference(want).map(String::as_str).collect();
            let removed: BTreeSet<&str> = want.difference(got).map(String::as_str).collect();
            let expected_added = lookup_exception(PROPERTY_ADDITIONS, name);
            let expected_removed = lookup_exception(PROPERTY_REMOVALS, name);
            if added != expected_added {
                drift.push(format!(
                    "  {name}: added = {added:?}, allowed additions = {expected_added:?}"
                ));
            }
            if removed != expected_removed {
                drift.push(format!(
                    "  {name}: removed = {removed:?}, allowed removals = {expected_removed:?}"
                ));
            }
        }
        assert!(
            drift.is_empty(),
            "post-D1.6 inputSchema.properties drifted from the immutable historical \n\
             snapshot on {} tool(s):\n{}\n\n\
             An ADDITION is allowed only after it is entered in \n\
             `PROPERTY_ADDITIONS` with an issue number; a REMOVAL only via \n\
             `PROPERTY_REMOVALS` (see the safety contract documented there).",
            drift.len(),
            drift.join("\n")
        );
    }

    /// Pre-D1.6 vs. post-D1.6: per-tool `required` array. Order
    /// allowed to differ; set membership must match.
    #[test]
    fn tool_definitions_byte_shape_v0_7_0_compat_987_required() {
        let pre = load_snapshot();
        let post = tool_definitions();

        let req_by_name = |v: &Value| -> std::collections::BTreeMap<String, BTreeSet<String>> {
            v["tools"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|t| {
                            let name = t.get("name").and_then(Value::as_str)?.to_string();
                            let req: BTreeSet<String> = t
                                .pointer("/inputSchema/required")
                                .and_then(Value::as_array)
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|v| v.as_str().map(String::from))
                                        .collect()
                                })
                                .unwrap_or_default();
                            Some((name, req))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let pre_req = req_by_name(&pre);
        let post_req = req_by_name(&post);
        for (name, want) in &pre_req {
            let got = post_req
                .get(name)
                .unwrap_or_else(|| panic!("post-D1.6 missing tool {name}"));
            assert_eq!(
                got, want,
                "post-D1.6 {name}.inputSchema.required drifted; \
                 the D1.6 allowed-diffs do NOT permit required-set changes"
            );
        }
    }

    /// #3397 — `output_format` is inert and its field description is
    /// stripped from `tools/list`. compact_description MAX=32 keeps only
    /// the first sentence of `description()`, so that sentence must be
    /// the tool PURPOSE (≤32 bytes). The IGNORED disclosure lives in
    /// `docs()` (verbose drilldown). Denied path: a compacted gist that
    /// is not the purpose, or docs() that omit the inert-field caveat.
    #[test]
    fn calibrate_tools_list_description_keeps_ignored_after_compact_3397() {
        let defs = super::tool_definitions_for_profile(&crate::profile::Profile::full());
        let tools = defs["tools"]
            .as_array()
            .expect("tools/list emits a tools array");
        let cal = tools
            .iter()
            .find(|t| t.get("name").and_then(Value::as_str) == Some("memory_calibrate_confidence"))
            .expect("memory_calibrate_confidence is in the full profile");
        let desc = cal
            .get("description")
            .and_then(Value::as_str)
            .expect("tools/list description present");
        let desc_lc = desc.to_ascii_lowercase();
        assert!(
            desc_lc.contains("calibrate") && desc_lc.contains("confidence"),
            "compacted tools/list description must carry the tool purpose, got: {desc:?}"
        );
        assert!(
            desc.len() <= 32,
            "tools/list description is compacted to ≤32 bytes, got len={} {desc:?}",
            desc.len()
        );
        let docs = crate::mcp::calibrate_confidence::CalibrateConfidenceTool::docs();
        assert!(
            docs.contains("IGNORED") || docs.to_ascii_lowercase().contains("ignored"),
            "docs() must keep the IGNORED disclosure, got: {docs}"
        );
    }
}
