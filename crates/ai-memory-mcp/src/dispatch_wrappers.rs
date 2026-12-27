// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Registry-driven MCP `tools/call` dispatch table and per-tool dispatch wrappers.

mod args;
mod capabilities;
mod coordination;
mod governance;

use std::path::Path;

use serde_json::Value;

use crate::config::{ResolvedModels, TierConfig};
use crate::embeddings::Embed;
use crate::hnsw::VectorSearchIndex;
use crate::llm::OllamaClient;
use crate::reranker::BatchedReranker;

use super::governance_gates::{consolidate_pre_event_namespaces, consult_pre_event_gate};
use super::{
    action, agent, archive, atomise, check_agent_action, checkpoint, consolidate, corroborate,
    cost, entity_register, expand_query, export_reflection, find_paths, forget, get, get_taxonomy,
    ingest_multistep, kg_invalidate, kg_query, kg_timeline, lineage, link, list, load_family,
    namespace, pending, persona, quota_status, recall_observations, routine, rule_list, search,
    signal, skill_compositional_context, skill_get, skill_list, skill_promote, skill_resource,
    store, subscribe, swarm_rewind, verify,
};
use args::CallArgs;

/// Bundle of all per-request inputs every MCP tool dispatch fn might need.
/// Centralising these lets every entry in [`TOOL_DISPATCH_TABLE`] share the
/// same signature: `fn(&ToolDispatchCtx<'_>) -> Result<Value, String>`.
pub(crate) struct ToolDispatchCtx<'a> {
    pub conn: &'a rusqlite::Connection,
    pub db_path: &'a Path,
    pub arguments: &'a Value,
    pub embedder: Option<&'a dyn Embed>,
    pub llm: Option<&'a OllamaClient>,
    pub reranker: Option<&'a BatchedReranker>,
    pub tier_config: &'a TierConfig,
    /// v0.7.x (#1168) — operator-resolved LLM / embeddings / reranker triple.
    pub resolved_models: &'a ResolvedModels,
    pub vector_index: Option<&'a dyn VectorSearchIndex>,
    pub resolved_ttl: &'a crate::config::ResolvedTtl,
    pub resolved_scoring: &'a crate::config::ResolvedScoring,
    pub archive_on_gc: bool,
    pub autonomous_hooks: bool,
    pub mcp_client: Option<&'a str>,
    pub profile: &'a crate::profile::Profile,
    pub mcp_config: Option<&'a crate::config::McpConfig>,
    pub active_keypair: Option<&'a crate::identity::keypair::AgentKeypair>,
    pub harness: Option<&'a crate::harness::Harness>,
    pub federation_forward_url: Option<&'a str>,
    pub recall_scope: Option<&'a crate::config::RecallScope>,
    pub atomise_handler: Option<&'a atomise::AtomiseToolHandler>,
    /// v1.0.0 #2986 — bounded single-consumer auto-atomise worker queue.
    pub atomise_queue: Option<&'a crate::background::atomise_worker::AtomiseQueue>,
    pub ingest_multistep_handler: Option<&'a ingest_multistep::IngestMultistepHandler>,
    /// v1.0.0 #3549 — caller authority resolved once at the `tools/call` chokepoint.
    pub authority: &'a crate::identity::authority::Authority,
}

/// Uniform signature for every entry in [`TOOL_DISPATCH_TABLE`].
pub(crate) type DispatchFn = fn(&ToolDispatchCtx<'_>) -> Result<Value, String>;

fn args<'a>(ctx: &ToolDispatchCtx<'a>) -> CallArgs<'a> {
    CallArgs {
        conn: ctx.conn,
        db_path: ctx.db_path,
        arguments: ctx.arguments,
        embedder: ctx.embedder,
        llm: ctx.llm,
        reranker: ctx.reranker,
        tier_config: ctx.tier_config,
        resolved_models: ctx.resolved_models,
        vector_index: ctx.vector_index,
        resolved_ttl: ctx.resolved_ttl,
        resolved_scoring: ctx.resolved_scoring,
        archive_on_gc: ctx.archive_on_gc,
        mcp_client: ctx.mcp_client,
        profile: ctx.profile,
        mcp_config: ctx.mcp_config,
        active_keypair: ctx.active_keypair,
        harness: ctx.harness,
        federation_forward_url: ctx.federation_forward_url,
        recall_scope: ctx.recall_scope,
        authority: ctx.authority,
    }
}

/// Registry-registration macro mapping `(tool_name, fn)` for [`TOOL_DISPATCH_TABLE`].
macro_rules! register_mcp_tool {
    ($name:expr, $f:path) => {
        ($name, $f as DispatchFn)
    };
}

// --- per-tool dispatch wrappers --------------------------------------------
//
// Each wrapper stays thin and un-bundles `ToolDispatchCtx` into the positional
// arguments its handler (or extracted domain submodule) expects.

fn dispatch_memory_store(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    store::handle_store(
        ctx.conn,
        ctx.db_path,
        ctx.arguments,
        ctx.embedder,
        ctx.llm,
        ctx.vector_index,
        ctx.resolved_ttl,
        ctx.autonomous_hooks,
        ctx.mcp_client,
        ctx.federation_forward_url,
        ctx.active_keypair,
        // #2983 — forward the live atomiser handler and bounded worker queue.
        crate::hooks::pre_store::AtomiseWiring::new(
            ctx.atomise_handler.map(|h| &h.atomiser),
            ctx.atomise_queue,
        ),
    )
}
fn dispatch_memory_recall(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::recall(&args(ctx))
}
fn dispatch_memory_recall_observations(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let scope = crate::observations::ObservationScope::for_authority(ctx.authority);
    recall_observations::handle_recall_observations(ctx.conn, ctx.arguments, scope)
}
fn dispatch_memory_action_create(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    action::handle_action_create(ctx.conn, ctx.arguments)
}
fn dispatch_memory_action_get(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    action::handle_action_get(ctx.conn, ctx.arguments)
}
fn dispatch_memory_action_transition(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    coordination::action_transition(&args(ctx))
}
fn dispatch_memory_action_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    action::handle_action_list(ctx.conn, ctx.arguments)
}
fn dispatch_memory_action_add_edge(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    action::handle_action_add_edge(ctx.conn, ctx.arguments)
}
fn dispatch_memory_action_edges(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    action::handle_action_edges(ctx.conn, ctx.arguments)
}
fn dispatch_memory_action_frontier(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    action::handle_action_frontier(ctx.conn, ctx.arguments)
}
fn dispatch_memory_action_next(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    action::handle_action_next(ctx.conn, ctx.arguments)
}
fn dispatch_memory_lease_acquire(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    action::handle_lease_acquire(ctx.conn, ctx.arguments)
}
fn dispatch_memory_lease_renew(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    action::handle_lease_renew(ctx.conn, ctx.arguments)
}
fn dispatch_memory_lease_release(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    action::handle_lease_release(ctx.conn, ctx.arguments)
}
fn dispatch_memory_lease_get(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    action::handle_lease_get(ctx.conn, ctx.arguments)
}
fn dispatch_memory_signal_send(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    coordination::signal_send(&args(ctx))
}
fn dispatch_memory_signal_read(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    signal::handle_signal_read(ctx.conn, ctx.arguments)
}
fn dispatch_memory_signal_inbox(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    signal::handle_signal_inbox(ctx.conn, ctx.arguments)
}
fn dispatch_memory_signal_thread(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    signal::handle_signal_thread(ctx.conn, ctx.arguments)
}
fn dispatch_memory_signal_ack(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    coordination::signal_ack(&args(ctx))
}
fn dispatch_memory_checkpoint_create(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    checkpoint::handle_checkpoint_create(ctx.conn, ctx.arguments)
}
fn dispatch_memory_checkpoint_resolve(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    checkpoint::handle_checkpoint_resolve(ctx.conn, ctx.arguments, ctx.active_keypair)
}
fn dispatch_memory_checkpoint_query(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    checkpoint::handle_checkpoint_query(ctx.conn, ctx.arguments)
}
fn dispatch_memory_checkpoint_verify(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    checkpoint::handle_checkpoint_verify(ctx.conn, ctx.arguments)
}
fn dispatch_memory_routine_create(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    routine::handle_routine_create(ctx.conn, ctx.arguments)
}
fn dispatch_memory_routine_freeze(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    routine::handle_routine_freeze(ctx.conn, ctx.arguments, ctx.active_keypair)
}
fn dispatch_memory_routine_run(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    routine::handle_routine_run(ctx.conn, ctx.arguments)
}
fn dispatch_memory_routine_status(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    routine::handle_routine_status(ctx.conn, ctx.arguments)
}
fn dispatch_memory_routine_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    routine::handle_routine_list(ctx.conn, ctx.arguments)
}
fn dispatch_memory_search(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    search::handle_search(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    list::handle_list(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_load_family(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    load_family::handle_load_family(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_smart_load(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::smart_load(&args(ctx))
}
fn dispatch_memory_get_taxonomy(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    get_taxonomy::handle_get_taxonomy(ctx.conn, ctx.arguments)
}
fn dispatch_memory_check_duplicate(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::check_duplicate(&args(ctx))
}
fn dispatch_memory_entity_register(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    entity_register::handle_entity_register(ctx.conn, ctx.arguments, ctx.mcp_client)
}
fn dispatch_memory_entity_get_by_alias(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::entity_get_by_alias(&args(ctx))
}
fn dispatch_memory_kg_timeline(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    kg_timeline::handle_kg_timeline(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_kg_invalidate(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    kg_invalidate::handle_kg_invalidate(ctx.conn, ctx.db_path, ctx.arguments)
}
fn dispatch_memory_swarm_rewind(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    swarm_rewind::handle_swarm_rewind(ctx.conn, ctx.arguments)
}
fn dispatch_memory_corroborate(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    corroborate::handle_corroborate(ctx.conn, ctx.arguments, ctx.mcp_client)
        .map_err(corroborate::CorroborateToolError::into_wire_message)
}
fn dispatch_memory_cost(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    cost::handle_cost(ctx.conn, ctx.arguments, ctx.authority.read_caller())
        .map_err(cost::CostToolError::into_caller_message)
}
fn dispatch_memory_kg_query(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    kg_query::handle_kg_query(ctx.conn, ctx.arguments)
}
fn dispatch_memory_find_paths(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    find_paths::handle_find_paths(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_lineage(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    lineage::handle_lineage(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_delete(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::delete(&args(ctx))
}
fn dispatch_memory_promote(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::promote(&args(ctx))
}
fn dispatch_memory_pending_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    pending::handle_pending_list(ctx.conn, ctx.arguments)
}
fn dispatch_memory_pending_approve(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    pending::handle_pending_approve(ctx.conn, ctx.arguments, ctx.mcp_client)
}
fn dispatch_memory_pending_reject(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    pending::handle_pending_reject(ctx.conn, ctx.arguments, ctx.mcp_client)
}
fn dispatch_memory_forget(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    forget::handle_forget(ctx.conn, ctx.arguments, ctx.archive_on_gc, ctx.vector_index)
}
fn dispatch_memory_stats(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    forget::handle_stats(ctx.conn, ctx.db_path)
}
fn dispatch_memory_update(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::update(&args(ctx))
}
fn dispatch_memory_get(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    get::handle_get(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_link(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::link(&args(ctx))
}
fn dispatch_memory_get_links(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    link::handle_get_links(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_verify(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    verify::handle_verify(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_replay(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::replay(&args(ctx))
}
fn dispatch_memory_consolidate(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #1885 / #2390 (N9) — pre-event enforcement gate across target + sources.
    consult_pre_event_gate(
        crate::hooks::HookEvent::PreConsolidate,
        consolidate_pre_event_namespaces(ctx.conn, ctx.arguments),
        ctx.arguments.clone(),
    )?;
    // v1.0.0 #3380 — caller-owns-source gate subject (mirrors `dispatch_memory_get`).
    let caller = ctx.authority.read_caller();
    consolidate::handle_consolidate(
        ctx.conn,
        ctx.db_path,
        ctx.arguments,
        ctx.llm,
        ctx.embedder,
        ctx.vector_index,
        ctx.mcp_client,
        caller,
    )
}
fn dispatch_memory_atomise(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #8753 — the source row must pass memory_get's visibility + ownership.
    atomise::handle_atomise_for_caller(
        ctx.conn,
        ctx.arguments,
        ctx.atomise_handler,
        ctx.tier_config.tier,
        ctx.mcp_client,
        ctx.authority.read_caller(),
    )
    .map_err(|e| e.to_string())
}
fn dispatch_memory_ingest_multistep(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    ingest_multistep::handle_ingest_multistep(
        ctx.arguments,
        ctx.ingest_multistep_handler,
        ctx.tier_config.tier,
        ctx.authority.read_caller(),
    )
}
fn dispatch_memory_reflect(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::reflect(&args(ctx))
}
fn dispatch_memory_capabilities(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    capabilities::capabilities(&args(ctx))
}
fn dispatch_memory_expand_query(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    expand_query::handle_expand_query(ctx.llm, ctx.arguments)
}
fn dispatch_memory_auto_tag(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::auto_tag(&args(ctx))
}
fn dispatch_memory_detect_contradiction(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::detect_contradiction(&args(ctx))
}
fn dispatch_memory_archive_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    archive::handle_archive_list(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_archive_restore(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    archive::handle_archive_restore(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_archive_purge(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    archive::handle_archive_purge(ctx.conn, ctx.arguments)
}
fn dispatch_memory_archive_stats(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    archive::handle_archive_stats(ctx.conn, ctx.authority.read_caller())
}
fn dispatch_memory_gc(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    archive::handle_gc(ctx.conn, ctx.arguments, ctx.archive_on_gc)
}
fn dispatch_memory_session_start(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::session_start(&args(ctx))
}
fn dispatch_memory_namespace_set_standard(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    namespace::handle_namespace_set_standard(ctx.conn, ctx.arguments)
}
fn dispatch_memory_namespace_get_standard(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    namespace::handle_namespace_get_standard(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_namespace_clear_standard(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    namespace::handle_namespace_clear_standard(ctx.conn, ctx.arguments)
}
fn dispatch_memory_agent_register(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    agent::handle_agent_register(ctx.conn, ctx.arguments)
}
fn dispatch_memory_agent_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    agent::handle_agent_list(ctx.conn)
}
fn dispatch_memory_notify(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::notify(&args(ctx))
}
fn dispatch_memory_share(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::share(&args(ctx))
}
fn dispatch_memory_inbox(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::inbox(&args(ctx))
}
fn dispatch_memory_subscribe(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    subscribe::handle_subscribe(ctx.conn, ctx.arguments, ctx.mcp_client)
}
fn dispatch_memory_unsubscribe(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    subscribe::handle_unsubscribe(ctx.conn, ctx.arguments, ctx.mcp_client)
}
fn dispatch_memory_list_subscriptions(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    subscribe::handle_list_subscriptions(ctx.conn, ctx.mcp_client)
}
fn dispatch_memory_subscription_replay(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    subscribe::handle_subscription_replay(ctx.conn, ctx.arguments, ctx.mcp_client)
}
fn dispatch_memory_subscription_dlq_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    pending::handle_subscription_dlq_list(ctx.conn, ctx.arguments, ctx.mcp_client)
}
fn dispatch_memory_quota_status(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    quota_status::handle_quota_status_with_caller(
        ctx.conn,
        ctx.arguments,
        ctx.authority.read_caller(),
        ctx.authority.is_admin(),
    )
}
fn dispatch_memory_capture_turn(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::capture_turn(&args(ctx))
}
fn dispatch_memory_check_agent_action(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    check_agent_action::handle_check_agent_action(ctx.conn, ctx.arguments)
}
fn dispatch_memory_rule_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    rule_list::handle_rule_list(ctx.conn, ctx.arguments)
}
fn dispatch_memory_reflection_origin(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::reflection_origin(&args(ctx))
}
fn dispatch_memory_export_reflection(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    export_reflection::handle_export_reflection(ctx.conn, ctx.arguments)
}
fn dispatch_memory_persona(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    persona::handle_persona(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_persona_generate(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::persona_generate(&args(ctx))
}
fn dispatch_memory_calibrate_confidence(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::calibrate_confidence(&args(ctx))
}
fn dispatch_memory_dependents_of_invalidated(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::dependents_of_invalidated(&args(ctx))
}
fn dispatch_memory_skill_register(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::skill_register(&args(ctx))
}
fn dispatch_memory_skill_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    skill_list::handle_skill_list(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_skill_get(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    skill_get::handle_skill_get(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_skill_resource(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    skill_resource::handle_skill_resource(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}
fn dispatch_memory_skill_export(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::skill_export(&args(ctx))
}
fn dispatch_memory_skill_promote_from_reflection(
    ctx: &ToolDispatchCtx<'_>,
) -> Result<Value, String> {
    skill_promote::handle_skill_promote_from_reflection(ctx.conn, ctx.arguments, ctx.active_keypair)
}
fn dispatch_memory_skill_compositional_context(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v1.0.0 #4059 — every composed reflection must be readable by the caller.
    let caller = ctx.authority.read_caller();
    skill_compositional_context::handle_skill_compositional_context(ctx.conn, ctx.arguments, caller)
}
fn dispatch_memory_skill_retire(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::skill_retire(&args(ctx))
}
fn dispatch_memory_skill_delete(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::skill_delete(&args(ctx))
}
fn dispatch_memory_offload(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::offload(&args(ctx))
}
fn dispatch_memory_deref(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    governance::deref(&args(ctx))
}

/// The canonical `tools/call` dispatch table. Keyed by MCP tool name; each
/// entry's `DispatchFn` un-bundles a [`ToolDispatchCtx`] back into the
/// positional arguments its handler expects.
pub(crate) static TOOL_DISPATCH_TABLE: &[(&str, DispatchFn)] = {
    use super::tool_schema::tool_names;
    &[
        register_mcp_tool!(tool_names::MEMORY_STORE, dispatch_memory_store),
        register_mcp_tool!(tool_names::MEMORY_RECALL, dispatch_memory_recall),
        register_mcp_tool!(
            tool_names::MEMORY_RECALL_OBSERVATIONS,
            dispatch_memory_recall_observations
        ),
        register_mcp_tool!(tool_names::MEMORY_SEARCH, dispatch_memory_search),
        register_mcp_tool!(tool_names::MEMORY_LIST, dispatch_memory_list),
        register_mcp_tool!(tool_names::MEMORY_LOAD_FAMILY, dispatch_memory_load_family),
        register_mcp_tool!(tool_names::MEMORY_SMART_LOAD, dispatch_memory_smart_load),
        register_mcp_tool!(
            tool_names::MEMORY_GET_TAXONOMY,
            dispatch_memory_get_taxonomy
        ),
        register_mcp_tool!(
            tool_names::MEMORY_CHECK_DUPLICATE,
            dispatch_memory_check_duplicate
        ),
        register_mcp_tool!(
            tool_names::MEMORY_ENTITY_REGISTER,
            dispatch_memory_entity_register
        ),
        register_mcp_tool!(
            tool_names::MEMORY_ENTITY_GET_BY_ALIAS,
            dispatch_memory_entity_get_by_alias
        ),
        register_mcp_tool!(tool_names::MEMORY_KG_TIMELINE, dispatch_memory_kg_timeline),
        register_mcp_tool!(
            tool_names::MEMORY_KG_INVALIDATE,
            dispatch_memory_kg_invalidate
        ),
        register_mcp_tool!(
            tool_names::MEMORY_SWARM_REWIND,
            dispatch_memory_swarm_rewind
        ),
        register_mcp_tool!(tool_names::MEMORY_CORROBORATE, dispatch_memory_corroborate),
        register_mcp_tool!(tool_names::MEMORY_COST, dispatch_memory_cost),
        register_mcp_tool!(tool_names::MEMORY_KG_QUERY, dispatch_memory_kg_query),
        register_mcp_tool!(tool_names::MEMORY_FIND_PATHS, dispatch_memory_find_paths),
        register_mcp_tool!(tool_names::MEMORY_LINEAGE, dispatch_memory_lineage),
        register_mcp_tool!(tool_names::MEMORY_DELETE, dispatch_memory_delete),
        register_mcp_tool!(tool_names::MEMORY_PROMOTE, dispatch_memory_promote),
        register_mcp_tool!(
            tool_names::MEMORY_PENDING_LIST,
            dispatch_memory_pending_list
        ),
        register_mcp_tool!(
            tool_names::MEMORY_PENDING_APPROVE,
            dispatch_memory_pending_approve
        ),
        register_mcp_tool!(
            tool_names::MEMORY_PENDING_REJECT,
            dispatch_memory_pending_reject
        ),
        register_mcp_tool!(tool_names::MEMORY_FORGET, dispatch_memory_forget),
        register_mcp_tool!(tool_names::MEMORY_STATS, dispatch_memory_stats),
        register_mcp_tool!(tool_names::MEMORY_UPDATE, dispatch_memory_update),
        register_mcp_tool!(tool_names::MEMORY_GET, dispatch_memory_get),
        register_mcp_tool!(tool_names::MEMORY_LINK, dispatch_memory_link),
        register_mcp_tool!(tool_names::MEMORY_GET_LINKS, dispatch_memory_get_links),
        register_mcp_tool!(tool_names::MEMORY_VERIFY, dispatch_memory_verify),
        register_mcp_tool!(tool_names::MEMORY_REPLAY, dispatch_memory_replay),
        register_mcp_tool!(tool_names::MEMORY_CONSOLIDATE, dispatch_memory_consolidate),
        register_mcp_tool!(tool_names::MEMORY_ATOMISE, dispatch_memory_atomise),
        register_mcp_tool!(
            tool_names::MEMORY_INGEST_MULTISTEP,
            dispatch_memory_ingest_multistep
        ),
        register_mcp_tool!(tool_names::MEMORY_REFLECT, dispatch_memory_reflect),
        register_mcp_tool!(
            tool_names::MEMORY_CAPABILITIES,
            dispatch_memory_capabilities
        ),
        register_mcp_tool!(
            tool_names::MEMORY_EXPAND_QUERY,
            dispatch_memory_expand_query
        ),
        register_mcp_tool!(tool_names::MEMORY_AUTO_TAG, dispatch_memory_auto_tag),
        register_mcp_tool!(
            tool_names::MEMORY_DETECT_CONTRADICTION,
            dispatch_memory_detect_contradiction
        ),
        register_mcp_tool!(
            tool_names::MEMORY_ARCHIVE_LIST,
            dispatch_memory_archive_list
        ),
        register_mcp_tool!(
            tool_names::MEMORY_ARCHIVE_RESTORE,
            dispatch_memory_archive_restore
        ),
        register_mcp_tool!(
            tool_names::MEMORY_ARCHIVE_PURGE,
            dispatch_memory_archive_purge
        ),
        register_mcp_tool!(
            tool_names::MEMORY_ARCHIVE_STATS,
            dispatch_memory_archive_stats
        ),
        register_mcp_tool!(tool_names::MEMORY_GC, dispatch_memory_gc),
        register_mcp_tool!(
            tool_names::MEMORY_SESSION_START,
            dispatch_memory_session_start
        ),
        register_mcp_tool!(
            tool_names::MEMORY_NAMESPACE_SET_STANDARD,
            dispatch_memory_namespace_set_standard
        ),
        register_mcp_tool!(
            tool_names::MEMORY_NAMESPACE_GET_STANDARD,
            dispatch_memory_namespace_get_standard
        ),
        register_mcp_tool!(
            tool_names::MEMORY_NAMESPACE_CLEAR_STANDARD,
            dispatch_memory_namespace_clear_standard
        ),
        register_mcp_tool!(
            tool_names::MEMORY_AGENT_REGISTER,
            dispatch_memory_agent_register
        ),
        register_mcp_tool!(tool_names::MEMORY_AGENT_LIST, dispatch_memory_agent_list),
        register_mcp_tool!(tool_names::MEMORY_NOTIFY, dispatch_memory_notify),
        register_mcp_tool!(tool_names::MEMORY_SHARE, dispatch_memory_share),
        // v0.8.0 Pillar 1 (#1709) — coordination-action create/get.
        register_mcp_tool!(
            tool_names::MEMORY_ACTION_CREATE,
            dispatch_memory_action_create
        ),
        register_mcp_tool!(tool_names::MEMORY_ACTION_GET, dispatch_memory_action_get),
        register_mcp_tool!(
            tool_names::MEMORY_ACTION_TRANSITION,
            dispatch_memory_action_transition
        ),
        register_mcp_tool!(tool_names::MEMORY_ACTION_LIST, dispatch_memory_action_list),
        register_mcp_tool!(
            tool_names::MEMORY_ACTION_ADD_EDGE,
            dispatch_memory_action_add_edge
        ),
        register_mcp_tool!(
            tool_names::MEMORY_ACTION_EDGES,
            dispatch_memory_action_edges
        ),
        // v0.8.0 Pillar 1 (#1709 §11.4) — FRONTIER surface.
        register_mcp_tool!(
            tool_names::MEMORY_ACTION_FRONTIER,
            dispatch_memory_action_frontier
        ),
        register_mcp_tool!(tool_names::MEMORY_ACTION_NEXT, dispatch_memory_action_next),
        // v0.8.0 Pillar 1 (#1709) — coordination LEASE surface.
        register_mcp_tool!(
            tool_names::MEMORY_LEASE_ACQUIRE,
            dispatch_memory_lease_acquire
        ),
        register_mcp_tool!(tool_names::MEMORY_LEASE_RENEW, dispatch_memory_lease_renew),
        register_mcp_tool!(
            tool_names::MEMORY_LEASE_RELEASE,
            dispatch_memory_lease_release
        ),
        register_mcp_tool!(tool_names::MEMORY_LEASE_GET, dispatch_memory_lease_get),
        // v0.8.0 Pillar 1 (#1709) — signed-signal coordination surface
        // (send/read/inbox/thread/ack) over the `crate::signals` substrate.
        register_mcp_tool!(tool_names::MEMORY_SIGNAL_SEND, dispatch_memory_signal_send),
        register_mcp_tool!(tool_names::MEMORY_SIGNAL_READ, dispatch_memory_signal_read),
        register_mcp_tool!(
            tool_names::MEMORY_SIGNAL_INBOX,
            dispatch_memory_signal_inbox
        ),
        register_mcp_tool!(
            tool_names::MEMORY_SIGNAL_THREAD,
            dispatch_memory_signal_thread
        ),
        register_mcp_tool!(tool_names::MEMORY_SIGNAL_ACK, dispatch_memory_signal_ack),
        // v0.8.0 Pillar 1 (#1709) — attested-checkpoint coordination surface
        // (create/resolve/query/verify) over the `crate::checkpoints` substrate.
        register_mcp_tool!(
            tool_names::MEMORY_CHECKPOINT_CREATE,
            dispatch_memory_checkpoint_create
        ),
        register_mcp_tool!(
            tool_names::MEMORY_CHECKPOINT_RESOLVE,
            dispatch_memory_checkpoint_resolve
        ),
        register_mcp_tool!(
            tool_names::MEMORY_CHECKPOINT_QUERY,
            dispatch_memory_checkpoint_query
        ),
        register_mcp_tool!(
            tool_names::MEMORY_CHECKPOINT_VERIFY,
            dispatch_memory_checkpoint_verify
        ),
        // v0.8.0 Pillar 1 (#1709) — routine coordination surface
        // (create/freeze/run/status/list) over the `crate::routines` substrate.
        register_mcp_tool!(
            tool_names::MEMORY_ROUTINE_CREATE,
            dispatch_memory_routine_create
        ),
        register_mcp_tool!(
            tool_names::MEMORY_ROUTINE_FREEZE,
            dispatch_memory_routine_freeze
        ),
        register_mcp_tool!(tool_names::MEMORY_ROUTINE_RUN, dispatch_memory_routine_run),
        register_mcp_tool!(
            tool_names::MEMORY_ROUTINE_STATUS,
            dispatch_memory_routine_status
        ),
        register_mcp_tool!(
            tool_names::MEMORY_ROUTINE_LIST,
            dispatch_memory_routine_list
        ),
        register_mcp_tool!(tool_names::MEMORY_INBOX, dispatch_memory_inbox),
        register_mcp_tool!(tool_names::MEMORY_SUBSCRIBE, dispatch_memory_subscribe),
        register_mcp_tool!(tool_names::MEMORY_UNSUBSCRIBE, dispatch_memory_unsubscribe),
        register_mcp_tool!(
            tool_names::MEMORY_LIST_SUBSCRIPTIONS,
            dispatch_memory_list_subscriptions
        ),
        register_mcp_tool!(
            tool_names::MEMORY_SUBSCRIPTION_REPLAY,
            dispatch_memory_subscription_replay
        ),
        register_mcp_tool!(
            tool_names::MEMORY_SUBSCRIPTION_DLQ_LIST,
            dispatch_memory_subscription_dlq_list
        ),
        register_mcp_tool!(
            tool_names::MEMORY_QUOTA_STATUS,
            dispatch_memory_quota_status
        ),
        // v0.7.0 #1389 L4 — host-volunteered turn capture per RFC-0001.
        register_mcp_tool!(
            tool_names::MEMORY_CAPTURE_TURN,
            dispatch_memory_capture_turn
        ),
        register_mcp_tool!(
            tool_names::MEMORY_CHECK_AGENT_ACTION,
            dispatch_memory_check_agent_action
        ),
        register_mcp_tool!(tool_names::MEMORY_RULE_LIST, dispatch_memory_rule_list),
        register_mcp_tool!(
            tool_names::MEMORY_REFLECTION_ORIGIN,
            dispatch_memory_reflection_origin
        ),
        register_mcp_tool!(
            tool_names::MEMORY_EXPORT_REFLECTION,
            dispatch_memory_export_reflection
        ),
        register_mcp_tool!(tool_names::MEMORY_PERSONA, dispatch_memory_persona),
        register_mcp_tool!(
            tool_names::MEMORY_PERSONA_GENERATE,
            dispatch_memory_persona_generate
        ),
        register_mcp_tool!(
            tool_names::MEMORY_CALIBRATE_CONFIDENCE,
            dispatch_memory_calibrate_confidence
        ),
        register_mcp_tool!(
            tool_names::MEMORY_DEPENDENTS_OF_INVALIDATED,
            dispatch_memory_dependents_of_invalidated
        ),
        register_mcp_tool!(
            tool_names::MEMORY_SKILL_REGISTER,
            dispatch_memory_skill_register
        ),
        register_mcp_tool!(tool_names::MEMORY_SKILL_LIST, dispatch_memory_skill_list),
        register_mcp_tool!(tool_names::MEMORY_SKILL_GET, dispatch_memory_skill_get),
        register_mcp_tool!(
            tool_names::MEMORY_SKILL_RESOURCE,
            dispatch_memory_skill_resource
        ),
        register_mcp_tool!(
            tool_names::MEMORY_SKILL_EXPORT,
            dispatch_memory_skill_export
        ),
        register_mcp_tool!(
            tool_names::MEMORY_SKILL_RETIRE,
            dispatch_memory_skill_retire
        ),
        register_mcp_tool!(
            tool_names::MEMORY_SKILL_DELETE,
            dispatch_memory_skill_delete
        ),
        register_mcp_tool!(
            tool_names::MEMORY_SKILL_PROMOTE_FROM_REFLECTION,
            dispatch_memory_skill_promote_from_reflection
        ),
        register_mcp_tool!(
            tool_names::MEMORY_SKILL_COMPOSITIONAL_CONTEXT,
            dispatch_memory_skill_compositional_context
        ),
        register_mcp_tool!(tool_names::MEMORY_OFFLOAD, dispatch_memory_offload),
        register_mcp_tool!(tool_names::MEMORY_DEREF, dispatch_memory_deref),
    ]
};

/// v0.7.0 #1105 — O(1) HashMap-based lookup against [`TOOL_DISPATCH_TABLE`].
/// Returns `None` if the tool is unknown (mapped to JSON-RPC `-32601`).
pub(crate) fn lookup_dispatch(tool_name: &str) -> Option<DispatchFn> {
    static MAP: std::sync::OnceLock<std::collections::HashMap<&'static str, DispatchFn>> =
        std::sync::OnceLock::new();
    let map = MAP.get_or_init(|| {
        let mut m = std::collections::HashMap::with_capacity(TOOL_DISPATCH_TABLE.len());
        for (name, f) in TOOL_DISPATCH_TABLE {
            m.insert(*name, *f);
        }
        m
    });
    map.get(tool_name).copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_registered_dispatch_wrapper_is_reachable_via_lookup_dispatch() {
        let _envg = crate::identity::agent_id_env_test_lock();
        let conn = crate::db::open(Path::new(":memory:")).expect("open mem db");
        let tier_config = crate::config::FeatureTier::Keyword.config();
        let app_cfg = crate::config::AppConfig::default();
        let resolved_models = app_cfg.resolve_models();
        let resolved_ttl = crate::config::ResolvedTtl::default();
        let resolved_scoring = crate::config::ResolvedScoring::default();
        let profile = crate::profile::Profile::full();
        let authority = crate::identity::authority::Authority::resolve_mcp(Some("dispatch-smoke"))
            .expect("resolve mcp authority");
        let empty_args = json!({});

        assert!(lookup_dispatch("nonexistent_tool_xyz").is_none());
        assert!(!TOOL_DISPATCH_TABLE.is_empty());

        for &(tool_name, _) in TOOL_DISPATCH_TABLE {
            let dispatch_fn = lookup_dispatch(tool_name).expect("registered tool must resolve");
            let ctx = ToolDispatchCtx {
                conn: &conn,
                db_path: Path::new(":memory:"),
                arguments: &empty_args,
                embedder: None,
                llm: None,
                reranker: None,
                tier_config: &tier_config,
                resolved_models: &resolved_models,
                vector_index: None,
                resolved_ttl: &resolved_ttl,
                resolved_scoring: &resolved_scoring,
                archive_on_gc: true,
                autonomous_hooks: false,
                mcp_client: Some("test-client"),
                profile: &profile,
                mcp_config: None,
                active_keypair: None,
                harness: None,
                federation_forward_url: None,
                recall_scope: None,
                atomise_handler: None,
                atomise_queue: None,
                ingest_multistep_handler: None,
                authority: &authority,
            };
            // Every wrapper must cleanly return either Ok or a typed Err (never panic).
            let _ = dispatch_fn(&ctx);
        }
    }
}
