// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L4 transport-agnostic tool services facade (`#10830` `ARCH-04`).
//!
//! Shared symmetrically by both L5 transports (`ai-memory-http` and
//! `ai-memory-mcp`) so `ai-memory-http` has zero dependency on
//! `ai-memory-mcp`.

pub use crate::error_text;
pub use crate::governance_gates;
pub use crate::governance_gates::{
    consult_pre_event_gate, consult_pre_governance_decision_gate,
    install_pre_event_enforce_gate_for_tests, pre_event_gate_installed,
    reload_pre_event_enforce_gate,
};
pub use crate::load_family;
pub use crate::namespace_standard;
pub use crate::param_guard;
pub use crate::param_names;
pub use crate::read_only_tools;
pub use crate::registry;
#[cfg(any(test, feature = "test-support"))]
pub use crate::registry::tool_names as test_tool_names;
#[cfg(test)]
pub use crate::registry_wire::{families_overview, trim_optional_params};
pub use crate::registry_wire::{
    handle_capabilities_family, overlay_tool_payloads, tool_definitions,
    tool_definitions_for_profile, tool_definitions_for_profile_verbose,
};
pub use crate::share;
pub use crate::tool_schema;
pub use crate::tool_sizes;

pub use crate::action::{
    handle_action_add_edge, handle_action_create, handle_action_edges, handle_action_frontier,
    handle_action_get, handle_action_list, handle_action_next, handle_action_transition,
    handle_lease_acquire, handle_lease_get, handle_lease_release, handle_lease_renew,
};
pub use crate::agent::{handle_agent_list, handle_agent_register};
pub use crate::archive::{
    handle_archive_list, handle_archive_purge, handle_archive_restore, handle_archive_stats,
    handle_gc,
};
pub use crate::atomise::{
    AtomiseArgs, AtomisePrecheck, AtomiseToolHandler, atomise_precheck, handle_atomise,
};
pub use crate::auto_tag::handle_auto_tag;
pub use crate::calibrate_confidence::handle_calibrate_confidence;
pub use crate::capabilities::{
    CapabilitiesAccept, build_agent_permitted_families, build_capabilities_describe_to_user,
    build_capabilities_summary, build_capabilities_tools, effective_tier_label,
    format_rule_summary, handle_capabilities_with_conn, handle_capabilities_with_conn_v3,
};
pub use crate::capture_turn::{
    CAPTURE_TURN_TTL_SECS_ENV, CAPTURE_TURN_V2_DST, DEFAULT_CAPTURE_TURN_TTL_SECS,
    MemoryCaptureTurnRequest, SignableCaptureTurnV2, ToolCallSummary, handle_capture_turn,
    handle_capture_turn_auto, prepare_capture_turn, prepare_capture_turn_for_role,
    resolve_capture_turn_ttl_secs,
};
pub use crate::check_agent_action::{
    DEFAULT_AGENT_ID, MCP_MUTATION_DISABLED_ERROR, build_action, handle_check_agent_action,
    run_check, run_check_attributed,
};
pub use crate::check_duplicate::handle_check_duplicate;
pub use crate::checkpoint::{
    CheckpointToolError, handle_checkpoint_create, handle_checkpoint_create_with_signer,
    handle_checkpoint_query, handle_checkpoint_resolve, handle_checkpoint_verify,
    handle_checkpoint_verify_for_caller,
};
pub use crate::consolidate::handle_consolidate;
pub use crate::corroborate::handle_corroborate;
pub use crate::delete::handle_delete;
pub use crate::dependents_of_invalidated::handle_dependents_of_invalidated;
pub use crate::detect_contradiction::handle_detect_contradiction;
pub use crate::entity_get_by_alias::handle_entity_get_by_alias;
pub use crate::entity_register::handle_entity_register;
pub use crate::expand_query::handle_expand_query;
pub use crate::export_reflection::{handle_export_reflection, handle_export_reflection_for_caller};
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use crate::export_reflection::{
    handle_export_reflection_with_reader,
    read_reflection_member_for_test as read_reflection_member, row_version_mismatch_msg,
};
pub use crate::find_paths::handle_find_paths;
pub use crate::forget::{handle_forget, handle_stats};
pub use crate::get::handle_get;
pub use crate::get_taxonomy::handle_get_taxonomy;
pub use crate::ingest_multistep::{IngestMultistepHandler, handle_ingest_multistep};
pub use crate::kg_invalidate::handle_kg_invalidate;
pub use crate::kg_query::handle_kg_query;
pub use crate::kg_timeline::handle_kg_timeline;
pub use crate::lineage::{
    LINEAGE_DIRECTION_ANCESTORS, LINEAGE_DIRECTION_DESCENDANTS, handle_lineage,
};
pub use crate::link::{handle_get_links, handle_link};
pub use crate::list::handle_list;
pub use crate::load_family::{
    handle_load_family, handle_smart_load, pick_family_for_intent, smart_load_envelope,
};
pub use crate::namespace::{
    AUDIT_KIND_NAMESPACE_CLEAR_STANDARD, authorize_namespace_standard_bind,
    handle_namespace_clear_standard, handle_namespace_clear_standard_trusted,
    handle_namespace_get_standard, handle_namespace_set_standard,
    handle_namespace_set_standard_trusted,
};
#[cfg(feature = "sal")]
pub use crate::namespace::{
    authorize_namespace_standard_parent, merge_governance_for_response, severed_governance_response,
};
pub use crate::notify::{
    DEDUP_HIT_FIELD, handle_inbox, handle_notify, handle_notify_as_sender,
    handle_notify_as_sender_stamped,
};
#[cfg(feature = "sal")]
pub use crate::notify::{inbox_envelope, inbox_message, notify_receipt};
pub use crate::pending::{
    DlqListError, handle_pending_approve, handle_pending_list, handle_pending_reject,
    handle_subscription_dlq_list, handle_subscription_dlq_list_for,
};
pub use crate::promote::handle_promote;
pub use crate::quota_status::handle_quota_status;
pub use crate::recall::{
    decorate_memory_many, handle_recall, handle_recall_caller, handle_recall_with_pre_recall_hook,
};
pub use crate::recall_observations::handle_recall_observations;
#[cfg(feature = "sal")]
pub use crate::recall_observations::{
    DEFAULT_LIMIT as RECALL_OBS_DEFAULT_LIMIT, MAX_LIMIT as RECALL_OBS_MAX_LIMIT,
};
pub use crate::reflect::{handle_reflect, handle_reflect_caller};
#[cfg(feature = "sal")]
pub use crate::reflect::{map_reflect_error_to_wire_string, parse_reflect_input};
pub use crate::reflection_origin::handle_reflection_origin;
pub use crate::replay::handle_replay;
pub use crate::resolve::{ResolveToolError, handle_resolve};
pub use crate::routine::{
    handle_routine_create, handle_routine_freeze, handle_routine_list, handle_routine_run,
    handle_routine_status,
};
pub use crate::rule_list::handle_rule_list;
pub use crate::search::handle_search;
#[cfg(feature = "sal")]
pub use crate::session_start::SESSION_START_MODE;
pub use crate::session_start::handle_session_start;
pub use crate::signal::{
    SignalHooks, handle_signal_ack, handle_signal_ack_with_hooks, handle_signal_inbox,
    handle_signal_read, handle_signal_send, handle_signal_send_with_hooks, handle_signal_thread,
};
pub use crate::skill_compositional_context::handle_skill_compositional_context;
pub use crate::skill_export::{
    DEFAULT_EXPORT_DIR_NAME, EXPORT_FRONTMATTER_REFUSED, EXPORT_GOVERNANCE_REFUSED,
    EXPORT_RESOURCE_PATH_REFUSED, SKILLS_EXPORT_ROOT_ENV, SkillExportClass, SkillExportFailure,
    classify_skill_export_failure, handle_skill_export, handle_skill_export_classified,
    handle_skill_export_in_root,
};
pub use crate::skill_get::handle_skill_get;
pub use crate::skill_integrity::RegisterMetadataRefusal;
#[cfg(any(test, feature = "test-support"))]
pub use crate::skill_integrity::reseal_skill_digest_for_tests;
pub use crate::skill_list::{SKILL_LIST_PAGE_LIMIT, handle_skill_list};
pub use crate::skill_promote::{
    handle_skill_promote_for_caller, handle_skill_promote_from_reflection,
};
pub use crate::skill_read_text::SkillReadClass;
pub use crate::skill_register::{handle_skill_register, handle_skill_register_as};
pub use crate::skill_resource::handle_skill_resource;
pub use crate::skill_retire::{handle_skill_delete, handle_skill_retire};
pub use crate::subscribe::{
    handle_list_subscriptions, handle_list_subscriptions_as_caller, handle_subscribe,
    handle_subscribe_as_created_by, handle_subscription_replay, handle_unsubscribe,
    handle_unsubscribe_as_caller,
};
pub use crate::swarm_rewind::{
    TARGET_KIND_CHECKPOINT as REWIND_TARGET_KIND_CHECKPOINT,
    TARGET_KIND_MEMORY as REWIND_TARGET_KIND_MEMORY,
    checkpoint_has_no_root as rewind_checkpoint_has_no_root,
    checkpoint_root_memory_id as checkpoint_rewind_root,
    checkpoint_root_not_found as rewind_checkpoint_root_not_found, handle_swarm_rewind,
    handle_swarm_rewind_with_auto_freeze, render_report as render_swarm_rewind_report,
    target_not_found as rewind_target_not_found,
};
pub use crate::tool_cost::handle_cost;
pub use crate::tool_offload::{handle_deref, handle_offload};
pub use crate::tool_persona::{
    handle_persona, handle_persona_generate, handle_persona_generate as persona_generate_call,
};
pub use crate::tool_store::{OnConflictMode, handle_store};
pub use crate::update::handle_update;
pub use crate::verify::handle_verify;

#[cfg(any(test, feature = "test-support"))]
pub mod test_forward_9367 {
    pub use crate::tool_store::transport::{
        forward_action_transition_to_http, forward_signal_send_to_http, forward_store_to_http,
    };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn handle_skill_promote_for_caller_for_test(
    conn: &rusqlite::Connection,
    params: &serde_json::Value,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
    caller: &str,
    read_caller: Option<&str>,
    principal: &crate::identity::object_owner::MutationPrincipal,
) -> anyhow::Result<serde_json::Value> {
    crate::skill_promote::handle_skill_promote_for_caller(
        conn,
        params,
        active_keypair,
        caller,
        read_caller,
        principal,
    )
}

#[doc(hidden)]
pub fn handle_archive_purge_for_test(
    conn: &rusqlite::Connection,
    params: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    crate::archive::handle_archive_purge(conn, params)
}

#[doc(hidden)]
pub fn dispatch_handle_link_for_test(
    conn: &rusqlite::Connection,
    db_path: &std::path::Path,
    params: &serde_json::Value,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
) -> Result<serde_json::Value, String> {
    crate::link::handle_link(conn, db_path, params, active_keypair)
}

#[doc(hidden)]
pub fn dispatch_handle_dependents_for_test(
    conn: &rusqlite::Connection,
    params: &serde_json::Value,
    caller: Option<&str>,
) -> Result<serde_json::Value, String> {
    crate::dependents_of_invalidated::handle_dependents_of_invalidated(conn, params, caller)
}

#[must_use]
pub fn tools_check_agent_action_mutation_disabled_error() -> &'static str {
    crate::check_agent_action::MCP_MUTATION_DISABLED_ERROR
}

#[doc(hidden)]
pub mod schema_handler_parity_test_exports {
    pub use crate::capabilities::CapabilitiesRequest;
    pub use crate::link::LinkRequest;
    pub use crate::models::recall_request::RecallRequest;
    pub use crate::pending::PendingApproveRequest;
    pub use crate::tool_store::StoreRequest;
}

#[doc(hidden)]
pub fn skill_compositional_context_for_tests(
    conn: &rusqlite::Connection,
    params: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    handle_skill_compositional_context(conn, params, None)
}

pub mod tools {
    pub use crate::atomise::{
        AtomiseArgs, AtomisePrecheck, AtomiseToolHandler, atomise_precheck, handle_atomise,
    };
    pub use crate::ingest_multistep::{IngestMultistepHandler, handle_ingest_multistep};
    pub use crate::recall;
    pub use crate::share;
    pub use crate::tool_store::OnConflictMode;

    pub mod capabilities {
        pub use crate::capabilities::tool_examples;
    }

    pub mod skill_register {
        pub use crate::skill_register::{SkillRegisterRequest, handle_skill_register};
    }

    #[cfg(any(test, feature = "test-support"))]
    pub use crate::auto_tag::handle_auto_tag_for_tests;

    #[cfg(any(test, feature = "test-support"))]
    pub use crate::archive::handle_gc_for_tests;

    #[cfg(any(test, feature = "test-support"))]
    pub use crate::detect_contradiction::handle_detect_contradiction_for_tests;

    pub mod check_agent_action {
        pub use crate::check_agent_action::{
            DEFAULT_AGENT_ID, build_action, handle_check_agent_action, run_check,
            run_check_attributed,
        };
    }

    pub mod kg_invalidate {
        pub use crate::kg_invalidate::handle_kg_invalidate;
    }

    #[doc(hidden)]
    pub fn handle_promote_for_tests(
        conn: &rusqlite::Connection,
        db_path: &std::path::Path,
        params: &serde_json::Value,
        mcp_client: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        crate::promote::handle_promote(conn, db_path, params, mcp_client)
    }

    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn handle_store_for_tests(
        conn: &rusqlite::Connection,
        db_path: &std::path::Path,
        params: &serde_json::Value,
        embedder: Option<&dyn crate::embeddings::Embed>,
        llm: Option<&crate::llm::OllamaClient>,
        vector_index: Option<&dyn crate::hnsw::VectorSearchIndex>,
        resolved_ttl: &crate::config::ResolvedTtl,
        autonomous_hooks: bool,
        mcp_client: Option<&str>,
        federation_forward_url: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        handle_store_with_atomise_for_tests(
            conn,
            db_path,
            params,
            embedder,
            llm,
            vector_index,
            resolved_ttl,
            autonomous_hooks,
            mcp_client,
            federation_forward_url,
            crate::hooks::pre_store::AtomiseWiring::default(),
        )
    }

    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn handle_store_with_atomise_for_tests(
        conn: &rusqlite::Connection,
        db_path: &std::path::Path,
        params: &serde_json::Value,
        embedder: Option<&dyn crate::embeddings::Embed>,
        llm: Option<&crate::llm::OllamaClient>,
        vector_index: Option<&dyn crate::hnsw::VectorSearchIndex>,
        resolved_ttl: &crate::config::ResolvedTtl,
        autonomous_hooks: bool,
        mcp_client: Option<&str>,
        federation_forward_url: Option<&str>,
        atomise: crate::hooks::pre_store::AtomiseWiring<'_>,
    ) -> Result<serde_json::Value, String> {
        crate::tool_store::handle_store(
            conn,
            db_path,
            params,
            embedder,
            llm,
            vector_index,
            resolved_ttl,
            autonomous_hooks,
            mcp_client,
            federation_forward_url,
            None,
            atomise,
        )
    }
}
