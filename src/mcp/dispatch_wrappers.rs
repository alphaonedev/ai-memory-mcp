// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Registry-driven MCP `tools/call` dispatch table and per-tool dispatch wrappers.

#![allow(clippy::too_many_lines)]

use std::path::Path;

use serde_json::Value;

use crate::config::{ResolvedModels, TierConfig};
use crate::embeddings::Embed;
use crate::hnsw::VectorSearchIndex;
use crate::llm::OllamaClient;
use crate::models::field_names;
use crate::reranker::BatchedReranker;

use super::action::{
    handle_action_add_edge, handle_action_create, handle_action_edges, handle_action_frontier,
    handle_action_get, handle_action_list, handle_action_next, handle_action_transition,
    handle_lease_acquire, handle_lease_get, handle_lease_release, handle_lease_renew,
};
use super::agent::{handle_agent_list, handle_agent_register};
use super::archive::{
    handle_archive_list, handle_archive_purge, handle_archive_restore, handle_archive_stats,
    handle_gc,
};
use super::atomise;
use super::auto_tag::handle_auto_tag;
use super::calibrate_confidence::handle_calibrate_confidence;
use super::capabilities::{
    CapabilitiesAccept, effective_tier_label, handle_capabilities_with_conn,
    handle_capabilities_with_conn_v3,
};
use super::capture_turn;
use super::check_agent_action::handle_check_agent_action;
use super::check_duplicate::handle_check_duplicate;
use super::checkpoint::{
    handle_checkpoint_create, handle_checkpoint_query, handle_checkpoint_resolve,
    handle_checkpoint_verify,
};
use super::consolidate::handle_consolidate;
use super::corroborate::{self, handle_corroborate};
use super::cost::{self, handle_cost};
use super::delete::handle_delete;
use super::dependents_of_invalidated::handle_dependents_of_invalidated;
use super::detect_contradiction::handle_detect_contradiction;
use super::entity_get_by_alias::handle_entity_get_by_alias;
use super::entity_register::handle_entity_register;
use super::expand_query::handle_expand_query;
use super::export_reflection::handle_export_reflection;
use super::find_paths::handle_find_paths;
use super::forget::{handle_forget, handle_stats};
use super::get::handle_get;
use super::get_taxonomy::handle_get_taxonomy;
use super::governance_gates::{
    consolidate_pre_event_namespaces, consult_pre_event_gate, pre_event_namespaces_for_arg_ids,
    reflect_pre_event_namespaces,
};
use super::ingest_multistep::{self, handle_ingest_multistep};
use super::kg_invalidate::handle_kg_invalidate;
use super::kg_query::handle_kg_query;
use super::kg_timeline::handle_kg_timeline;
use super::lineage::handle_lineage;
use super::link::{handle_get_links, handle_link};
use super::list::handle_list;
use super::load_family::{handle_load_family, handle_smart_load};
use super::namespace::{
    handle_namespace_clear_standard, handle_namespace_get_standard, handle_namespace_set_standard,
};
use super::notify::{self, handle_notify};
use super::offload;
use super::param_names;
use super::pending::{handle_pending_approve, handle_pending_list, handle_pending_reject};
use super::persona::{self, handle_persona};
use super::promote::handle_promote;
use super::quota_status::handle_quota_status;
use super::recall::handle_recall_caller;
use super::recall_observations::handle_recall_observations;
use super::reflect::handle_reflect;
use super::reflection_origin::handle_reflection_origin;
use super::registry_wire::{families_overview, handle_capabilities_family, overlay_tool_payloads};
use super::replay::handle_replay;
use super::routine::{
    handle_routine_create, handle_routine_freeze, handle_routine_list, handle_routine_run,
    handle_routine_status,
};
use super::rule_list::handle_rule_list;
use super::search::handle_search;
use super::session_start::handle_session_start;
use super::signal::{
    self, handle_signal_ack, handle_signal_ack_with_hooks, handle_signal_inbox, handle_signal_read,
    handle_signal_send, handle_signal_send_with_hooks, handle_signal_thread,
};
use super::signal_hooks::{
    POST_SIGNAL_ACK_SINK, PRE_SIGNAL_SEND_GATE, build_mcp_signal_hooks, pre_signal_send_decision,
};
use super::skill_compositional_context::handle_skill_compositional_context;
use super::skill_export::handle_skill_export;
use super::skill_get::handle_skill_get;
use super::skill_list::handle_skill_list;
use super::skill_promote::handle_skill_promote_from_reflection;
use super::skill_register::handle_skill_register;
use super::skill_resource::handle_skill_resource;
use super::skill_retire::{handle_skill_delete, handle_skill_retire};
use super::store::{self, handle_store};
use super::subscribe::{
    handle_list_subscriptions, handle_subscribe, handle_subscription_replay, handle_unsubscribe,
};
use super::swarm_rewind::handle_swarm_rewind;
use super::update::handle_update;
use super::verify::handle_verify;

// ---------------------------------------------------------------------------
// #867 — `tools/call` dispatch as a registry table.
//
// The legacy `handle_request` carried a per-tool `match tool_name { ... }`
// block that grew linearly with every new MCP tool (each new tool meant
// a central-file edit). The dispatch surface is now driven by
// [`TOOL_DISPATCH_TABLE`], a `&'static [(&str, DispatchFn)]` registry
// keyed by tool name. The legacy match is gone; new tools land by
// adding a thin `dispatch_<tool>` wrapper next to their handler module
// and registering it through [`register_mcp_tool!`].
//
// All wrappers share the same shape:
//
// ```ignore
// fn dispatch_foo(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
//     foo_module::handle_foo(ctx.conn, ctx.arguments, ...)
// }
// ```
//
// Behaviour is byte-for-byte identical to the pre-refactor code path:
// the same handler functions run in the same order with the same
// arguments. The wrappers only un-bundle the `ToolDispatchCtx` back
// into the positional arguments each handler expects.
//
// `O(N)` lookup is fine — N is ~70 and the table is iterated once per
// `tools/call` dispatch (every ~50ms recall budget); the `&str`
// comparison is a no-alloc memcmp. A `phf_map!` / `HashMap<&'static
// str, _>` would be a micro-optimisation and is the obvious next
// step if the table grows past several hundred entries.
// ---------------------------------------------------------------------------

/// Bundle of all per-request inputs every MCP tool dispatch fn might
/// need. Centralising these lets every entry in [`TOOL_DISPATCH_TABLE`]
/// share the same signature: `fn(&ToolDispatchCtx<'_>) ->
/// Result<Value, String>`.
///
/// Not all wrappers consume every field — `memory_search` only uses
/// `conn` + `arguments`; `memory_store` uses most of them. The unused
/// references are zero-cost so collapsing the signature into a single
/// `&ctx` form is the right trade-off for a registry table.
pub(crate) struct ToolDispatchCtx<'a> {
    pub conn: &'a rusqlite::Connection,
    pub db_path: &'a Path,
    pub arguments: &'a Value,
    pub embedder: Option<&'a dyn Embed>,
    pub llm: Option<&'a OllamaClient>,
    pub reranker: Option<&'a BatchedReranker>,
    pub tier_config: &'a TierConfig,
    /// v0.7.x (issue #1168) — operator-resolved LLM / embeddings /
    /// reranker triple. Threaded through `dispatch_memory_capabilities`
    /// so `memory_capabilities.models.*` reflects the live operator
    /// configuration (matching the boot banner + the actual LLM
    /// client the daemon was built from), NOT the compiled tier
    /// preset. Built once at MCP serve startup via
    /// `AppConfig::resolve_models()` and reused for every dispatch.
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
    /// v1.0.0 #2986 — producer handle for the bounded single-consumer
    /// auto-atomise worker owned by `run_mcp_server`. `None` in test
    /// scaffolds (the deferred path then degrades honestly with
    /// `skipped_queue_full`, never a blocking inline curator call).
    pub atomise_queue: Option<&'a crate::background::atomise_worker::AtomiseQueue>,
    pub ingest_multistep_handler: Option<&'a ingest_multistep::IngestMultistepHandler>,
    /// v1.0.0 #3549 — the caller authority resolved ONCE at the `tools/call`
    /// chokepoint (private constructor: no wrapper can mint a wider one).
    pub authority: &'a crate::identity::authority::Authority,
}

/// Uniform signature for every entry in [`TOOL_DISPATCH_TABLE`]. Each
/// tool gets a thin wrapper that un-bundles a [`ToolDispatchCtx`] back
/// into the positional arguments its underlying handler expects.
pub(crate) type DispatchFn = fn(&ToolDispatchCtx<'_>) -> Result<Value, String>;

/// Registry-registration macro. Today this expands to a plain
/// `(name, fn)` tuple suitable for the `TOOL_DISPATCH_TABLE` array
/// literal, but the indirection lets future refactors swap to
/// `inventory::submit!` (cross-module collect) without touching every
/// call site.
///
/// `$name` accepts any `&'static str` expression: a string literal
/// OR a `pub const NAME: &str` from
/// [`super::registry_wire::tool_names`] (issue #1174 PR1 — pm-v3.1
/// MCP tool name sweep). Per-tool registrations should reference the
/// `tool_names` const so the dispatch table stays in sync with the
/// canonical tool-name table.
///
/// ```text
/// register_mcp_tool!(tool_names::MEMORY_SEARCH, dispatch_memory_search)
/// ```
macro_rules! register_mcp_tool {
    ($name:expr, $f:path) => {
        ($name, $f as DispatchFn)
    };
}

// --- per-tool dispatch wrappers --------------------------------------------
//
// Each wrapper is named `dispatch_<tool>` and forwards to the
// underlying `handle_<tool>` (or equivalent) with the exact arguments
// the pre-refactor match arm passed. Keep the wrappers minimal — any
// logic that belongs at dispatch time (agent_id resolution for
// `memory_offload`/`memory_deref`, the capabilities `family` branch,
// etc.) lives here in this section so the underlying handler stays
// free of dispatch-shape concerns.

fn dispatch_memory_store(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_store(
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
        // Issue #1239 — thread the active daemon keypair so the
        // synthesis Update / Delete supersedes-edge emission lands as
        // `self_signed` (matching the legacy supersede path through
        // `update_with_archive_on_supersede`).
        ctx.active_keypair,
        // #2983 — the LIVE atomiser (the ctx handler is rebuilt on every
        // `[llm]` hot-reload, #2172) plus the bounded worker queue. The
        // process-global dispatch slot this replaces had ZERO production
        // callers, so every store short-circuited `skipped_dispatch_unset`.
        crate::hooks::pre_store::AtomiseWiring::new(
            ctx.atomise_handler.map(|h| &h.atomiser),
            ctx.atomise_queue,
        ),
    )
}

fn dispatch_memory_recall(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v0.7.0 #1468 — resolve the read-path visibility caller from the
    // stable `AI_MEMORY_AGENT_ID` env (or None) so cross-agent
    // `scope=private` rows are dropped before serialization.
    let caller = ctx.authority.read_caller();
    handle_recall_caller(
        ctx.conn,
        ctx.arguments,
        ctx.embedder,
        ctx.vector_index,
        ctx.reranker,
        ctx.archive_on_gc,
        ctx.resolved_ttl,
        ctx.resolved_scoring,
        ctx.recall_scope,
        caller,
    )
}

/// v0.7.0 Gap 3 (#886) — read-side dispatch for the
/// `memory_recall_observations` tool.
fn dispatch_memory_recall_observations(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #9366 — the caller's own rows unless admin / trust-all local operator.
    let scope = crate::observations::ObservationScope::for_authority(ctx.authority);
    handle_recall_observations(ctx.conn, ctx.arguments, scope)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_action_create`.
fn dispatch_memory_action_create(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_action_create(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_action_get`.
fn dispatch_memory_action_get(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_action_get(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_action_transition`.
fn dispatch_memory_action_transition(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #1718 — when a federation forward URL is configured, an MCP-stdio
    // transition forwards to the HTTP daemon so its W-of-N fanout takes over
    // (mirrors `dispatch_memory_store`; vote c2fa96aa). MCP stdio is sqlite-only
    // and cannot reach `app.federation` directly.
    if let Some(url) = ctx.federation_forward_url {
        return store::transport::forward_action_transition_to_http(
            url,
            ctx.arguments,
            ctx.mcp_client,
        );
    }
    handle_action_transition(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_action_list`.
fn dispatch_memory_action_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_action_list(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_action_add_edge`.
fn dispatch_memory_action_add_edge(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_action_add_edge(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_action_edges`.
fn dispatch_memory_action_edges(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_action_edges(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709 §11.4) — dispatch for `memory_action_frontier`.
fn dispatch_memory_action_frontier(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_action_frontier(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709 §11.4) — dispatch for `memory_action_next`.
fn dispatch_memory_action_next(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_action_next(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_lease_acquire`.
fn dispatch_memory_lease_acquire(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_lease_acquire(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_lease_renew`.
fn dispatch_memory_lease_renew(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_lease_renew(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_lease_release`.
fn dispatch_memory_lease_release(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_lease_release(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_lease_get`.
fn dispatch_memory_lease_get(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_lease_get(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_signal_send`. Threads the
/// active daemon keypair so an outbound signal is `self_signed` when a
/// signing key is available, `unsigned` otherwise.
fn dispatch_memory_signal_send(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #1718 — forward to the HTTP daemon for W-of-N federation fanout when a
    // forward URL is configured (mirrors `dispatch_memory_store`; vote c2fa96aa).
    if let Some(url) = ctx.federation_forward_url {
        return store::transport::forward_signal_send_to_http(url, ctx.arguments, ctx.mcp_client);
    }
    // #1752 — when an operator PreSignalSend hook is installed, enforce it
    // synchronously before sign+insert (Deny refuses; the in-process eval arms
    // in `handle_signal_send_with_hooks` apply the decision). Inert default:
    // no gate → the thin `handle_signal_send`, byte-identical to pre-#1752.
    match PRE_SIGNAL_SEND_GATE.get() {
        Some(gate) => {
            let hooks = signal::SignalHooks {
                pre_signal_send: Some(Box::new(
                    move |delta: &crate::hooks::events::SignalDelta| {
                        pre_signal_send_decision(gate, delta)
                    },
                )),
                post_signal_ack: None,
            };
            handle_signal_send_with_hooks(ctx.conn, ctx.arguments, ctx.active_keypair, &hooks)
        }
        None => handle_signal_send(ctx.conn, ctx.arguments, ctx.active_keypair),
    }
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_signal_read`.
fn dispatch_memory_signal_read(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_signal_read(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_signal_inbox`.
fn dispatch_memory_signal_inbox(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_signal_inbox(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_signal_thread`.
fn dispatch_memory_signal_thread(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_signal_thread(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_signal_ack`. #1714 — fires
/// `PostSignalAck` through the process hook bridge when an operator configured
/// the hook; inert (empty bundle, identical to `handle_signal_ack`) otherwise.
fn dispatch_memory_signal_ack(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // Inert path (no operator hook configured) takes the thin `handle_signal_ack`
    // — byte-identical to pre-#1714. Only when a sink is installed do we build
    // the hook bundle and route through the `_with_hooks` variant.
    match POST_SIGNAL_ACK_SINK.get().cloned() {
        Some(sink) => {
            let hooks = build_mcp_signal_hooks(Some(sink));
            handle_signal_ack_with_hooks(ctx.conn, ctx.arguments, ctx.mcp_client, &hooks)
        }
        None => handle_signal_ack(ctx.conn, ctx.arguments, ctx.mcp_client),
    }
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_checkpoint_create`.
fn dispatch_memory_checkpoint_create(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_checkpoint_create(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_checkpoint_resolve`. Threads
/// the active daemon keypair so the resolution is `self_signed` when a signing
/// key is available, `unsigned` otherwise.
fn dispatch_memory_checkpoint_resolve(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_checkpoint_resolve(ctx.conn, ctx.arguments, ctx.active_keypair)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_checkpoint_query`.
fn dispatch_memory_checkpoint_query(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_checkpoint_query(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_checkpoint_verify`.
fn dispatch_memory_checkpoint_verify(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_checkpoint_verify(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_routine_create`.
fn dispatch_memory_routine_create(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_routine_create(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_routine_freeze`. Threads the
/// active daemon keypair so the freeze is `self_signed` when a signing key is
/// available, `unsigned` otherwise.
fn dispatch_memory_routine_freeze(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_routine_freeze(ctx.conn, ctx.arguments, ctx.active_keypair)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_routine_run`.
fn dispatch_memory_routine_run(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_routine_run(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_routine_status`.
fn dispatch_memory_routine_status(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_routine_status(ctx.conn, ctx.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_routine_list`.
fn dispatch_memory_routine_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_routine_list(ctx.conn, ctx.arguments)
}

fn dispatch_memory_search(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v0.7.0 #1468 — see `dispatch_memory_recall`.
    let caller = ctx.authority.read_caller();
    handle_search(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v0.7.0 #1468 — see `dispatch_memory_recall`.
    let caller = ctx.authority.read_caller();
    handle_list(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_load_family(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v0.7.0 #1555 — scope=private visibility gate, parity with recall/list/search.
    let caller = ctx.authority.read_caller();
    handle_load_family(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_smart_load(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v0.7.0 #1555 — the always-on intent loader forwards to load_family; gate it too.
    let caller = ctx.authority.read_caller();
    handle_smart_load(ctx.conn, ctx.arguments, ctx.embedder, caller)
}

fn dispatch_memory_get_taxonomy(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_get_taxonomy(ctx.conn, ctx.arguments)
}

fn dispatch_memory_check_duplicate(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v1.0.0 #3597 — caller visibility gate on the nearest row (the #947 MCP twin).
    let caller = ctx.authority.read_caller();
    handle_check_duplicate(ctx.conn, ctx.arguments, ctx.embedder, caller)
}

fn dispatch_memory_entity_register(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_entity_register(ctx.conn, ctx.arguments, ctx.mcp_client)
}

fn dispatch_memory_entity_get_by_alias(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v1.0.0 #3598 — caller visibility gate on the backing entity memory.
    let caller = ctx.authority.read_caller();
    handle_entity_get_by_alias(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_kg_timeline(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #1800 — mirror the #944 HTTP caller-vs-source-owner gate; see
    // `dispatch_memory_search`.
    let caller = ctx.authority.read_caller();
    handle_kg_timeline(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_kg_invalidate(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_kg_invalidate(ctx.conn, ctx.db_path, ctx.arguments)
}

fn dispatch_memory_swarm_rewind(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_swarm_rewind(ctx.conn, ctx.arguments)
}

fn dispatch_memory_corroborate(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_corroborate(ctx.conn, ctx.arguments, ctx.mcp_client)
        .map_err(corroborate::CorroborateToolError::into_wire_message)
}

fn dispatch_memory_cost(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_cost(ctx.conn, ctx.arguments, ctx.authority.read_caller())
        .map_err(cost::CostToolError::into_caller_message)
}

fn dispatch_memory_kg_query(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_kg_query(ctx.conn, ctx.arguments)
}

fn dispatch_memory_find_paths(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #1800 — mirror the #944 HTTP caller-vs-source-owner gate; see
    // `dispatch_memory_search`.
    let caller = ctx.authority.read_caller();
    handle_find_paths(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_lineage(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v0.9.0 G13-mem (#1859) — same #1800 visibility gate as find_paths.
    let caller = ctx.authority.read_caller();
    handle_lineage(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_delete(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #1885 — pre-event enforcement gate (inert unless enforce active).
    // #2390 (N9) — the target row's namespace is the in-flight namespace for a
    // delete (mirrors `handle_delete`'s own `target.namespace`, tools/delete.rs).
    // Resolved only when the gate is installed, so the default path is unchanged.
    consult_pre_event_gate(
        crate::hooks::HookEvent::PreDelete,
        pre_event_namespaces_for_arg_ids(ctx.conn, ctx.arguments, &[param_names::ID]),
        ctx.arguments.clone(),
    )?;
    handle_delete(
        ctx.conn,
        ctx.db_path,
        ctx.arguments,
        ctx.vector_index,
        ctx.mcp_client,
    )
}

fn dispatch_memory_promote(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #1885 — pre-event enforcement gate (inert unless enforce active).
    // #2390 (N9) — the target row's namespace (mirrors `handle_promote`'s own
    // `snapshot_namespace = target.namespace`, tools/promote.rs).
    consult_pre_event_gate(
        crate::hooks::HookEvent::PrePromote,
        pre_event_namespaces_for_arg_ids(ctx.conn, ctx.arguments, &[param_names::ID]),
        ctx.arguments.clone(),
    )?;
    handle_promote(ctx.conn, ctx.db_path, ctx.arguments, ctx.mcp_client)
}

fn dispatch_memory_pending_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_pending_list(ctx.conn, ctx.arguments)
}

fn dispatch_memory_pending_approve(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_pending_approve(ctx.conn, ctx.arguments, ctx.mcp_client)
}

fn dispatch_memory_pending_reject(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_pending_reject(ctx.conn, ctx.arguments, ctx.mcp_client)
}

fn dispatch_memory_forget(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_forget(ctx.conn, ctx.arguments, ctx.archive_on_gc, ctx.vector_index)
}

fn dispatch_memory_stats(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_stats(ctx.conn, ctx.db_path)
}

fn dispatch_memory_update(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_update(
        ctx.conn,
        ctx.arguments,
        ctx.embedder,
        ctx.vector_index,
        ctx.mcp_client,
    )
}

fn dispatch_memory_get(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v0.7.0 #1553 — scope=private visibility gate, parity with recall/list/search.
    let caller = ctx.authority.read_caller();
    handle_get(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_link(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #1885 — pre-event enforcement gate (inert unless enforce active).
    // #2390 (N9) — BOTH endpoints contribute their namespace (fire-if-ANY): a
    // link is a graph edge reachable from each side, and anchoring on the source
    // alone would let a caller pick which namespace-scoped guard hook fires by
    // swapping `source_id`/`target_id`.
    consult_pre_event_gate(
        crate::hooks::HookEvent::PreLink,
        pre_event_namespaces_for_arg_ids(
            ctx.conn,
            ctx.arguments,
            &[param_names::SOURCE_ID, param_names::TARGET_ID],
        ),
        ctx.arguments.clone(),
    )?;
    handle_link(ctx.conn, ctx.db_path, ctx.arguments, ctx.active_keypair)
}

fn dispatch_memory_get_links(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v0.7.0 #1553 — visibility gate so neighbor-id enumeration / existence
    // oracling of another tenant's scope=private row is blocked.
    let caller = ctx.authority.read_caller();
    handle_get_links(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_verify(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v1.0.0 #3601 — both link endpoints must be readable by the caller.
    let caller = ctx.authority.read_caller();
    handle_verify(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_replay(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v0.7.0 #1571 — bind the replay visibility/permission identity to the
    // resolved caller so a spoofed `agent_id` param cannot widen visibility
    // (same class as #1553 get/get_links and #1557 inbox).
    let caller = ctx.authority.read_caller();
    handle_replay(ctx.conn, ctx.arguments, ctx.mcp_client, caller)
}

fn dispatch_memory_consolidate(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #1885 — pre-event enforcement gate (inert unless enforce active).
    // #2390 (N9) — a consolidation writes the summary into its resolved target
    // namespace (`params.namespace` > compiled default, mirroring
    // tools/consolidate.rs) and CONSUMES N source rows that may live elsewhere;
    // every touched namespace contributes so a hook scoped to any of them fires.
    consult_pre_event_gate(
        crate::hooks::HookEvent::PreConsolidate,
        consolidate_pre_event_namespaces(ctx.conn, ctx.arguments),
        ctx.arguments.clone(),
    )?;
    // v1.0.0 #3380 — resolve the read-visibility principal so the
    // caller-owns-source gate inside `handle_consolidate` has a subject.
    // Mirrors `dispatch_memory_get`; `None` (no `AI_MEMORY_AGENT_ID`) is the
    // single-operator trust-all posture.
    let caller = ctx.authority.read_caller();
    handle_consolidate(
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
    handle_ingest_multistep(
        ctx.arguments,
        ctx.ingest_multistep_handler,
        ctx.tier_config.tier,
        ctx.authority.read_caller(),
    )
}

fn dispatch_memory_reflect(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #1885 — pre-event enforcement gate (inert unless enforce active).
    // #2390 (N9) — a reflection lands in `namespace` when the caller supplies
    // one, else in the namespace of the FIRST source memory (storage/reflect.rs
    // step 4). Source namespaces are folded in too: a reflection derives from
    // (and writes `reflects_on` edges to) rows a scoped hook may govern.
    consult_pre_event_gate(
        crate::hooks::HookEvent::PreReflect,
        reflect_pre_event_namespaces(ctx.conn, ctx.arguments),
        ctx.arguments.clone(),
    )?;
    handle_reflect(
        ctx.conn,
        ctx.db_path,
        ctx.arguments,
        ctx.embedder,
        ctx.vector_index,
        ctx.mcp_client,
        ctx.active_keypair,
    )
}

/// `memory_capabilities` dispatch — branches on the optional `family`
/// argument. Pre-refactor this lived inline as ~165 LOC inside the
/// match arm; here it is unchanged behaviour, just routed through the
/// uniform `ToolDispatchCtx` shape.
fn dispatch_memory_capabilities(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let arguments = ctx.arguments;
    if let Some(fam_name) = arguments.get("family").and_then(Value::as_str) {
        let include_schema = arguments
            .get("include_schema")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let verbose = arguments
            .get("verbose")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let aid = arguments
            .get("agent_id")
            .and_then(Value::as_str)
            .or(ctx.mcp_client);
        return handle_capabilities_family(
            fam_name,
            include_schema,
            verbose,
            ctx.profile,
            ctx.mcp_config,
            aid,
            Some(ctx.conn),
        );
    }

    let accept = arguments
        .get("accept")
        .and_then(Value::as_str)
        .map_or(CapabilitiesAccept::V3, CapabilitiesAccept::parse);
    let top_verbose = arguments
        .get("verbose")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let top_include_schema = arguments
        .get("include_schema")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let v3_aid = arguments
        .get("agent_id")
        .and_then(Value::as_str)
        .or(ctx.mcp_client);
    let runtime_tier = effective_tier_label(
        ctx.llm.is_some(),
        ctx.embedder.is_some(),
        ctx.reranker.is_some(),
    );
    // #1594 / #1598 — `embedder_loaded` reports the LIVE posture: a
    // remote embedder whose most recent call failed (dead endpoint,
    // auth rejection) is degraded and must report `false` so
    // `recall_mode_active` follows truthfully.
    let embedder_live = ctx.embedder.is_some_and(|e| !e.is_degraded());
    // #3063 — report the CONSTRUCTED embedder's model + dim in
    // `models.*`, not the resolved-config default (they diverge under
    // the embedding-guard-gap: config resolves nomic-768 while boot
    // fell back to MiniLM-384). A loud one-shot WARN fires on mismatch.
    let reconciled_models =
        crate::embeddings::reconcile_capability_models(ctx.resolved_models, ctx.embedder);
    let result = match accept {
        CapabilitiesAccept::V3 => handle_capabilities_with_conn_v3(
            ctx.tier_config,
            &reconciled_models,
            ctx.reranker,
            embedder_live,
            Some(ctx.conn),
            ctx.profile,
            ctx.mcp_config,
            v3_aid,
            ctx.harness,
        ),
        _ => handle_capabilities_with_conn(
            ctx.tier_config,
            &reconciled_models,
            ctx.reranker,
            embedder_live,
            Some(ctx.conn),
            accept,
        ),
    };
    let profile = ctx.profile;
    result.map(|mut value| {
        if matches!(accept, CapabilitiesAccept::V2 | CapabilitiesAccept::V3) {
            if let Some(obj) = value.as_object_mut() {
                obj.insert("families".to_string(), families_overview(profile));
            }
        }
        if matches!(accept, CapabilitiesAccept::V1)
            && let Some(obj) = value.as_object_mut()
            && !obj.contains_key(field_names::SCHEMA_VERSION)
        {
            obj.insert(
                field_names::SCHEMA_VERSION.to_string(),
                Value::String("1".to_string()),
            );
        }
        if let Some(obj) = value.as_object_mut() {
            obj.insert("tier".to_string(), Value::String(runtime_tier.to_string()));
        }
        if (top_include_schema || top_verbose)
            && matches!(accept, CapabilitiesAccept::V2 | CapabilitiesAccept::V3)
            && let Some(obj) = value.as_object_mut()
        {
            overlay_tool_payloads(obj, profile, top_include_schema, top_verbose);
        }
        value
    })
}

fn dispatch_memory_expand_query(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_expand_query(ctx.llm, ctx.arguments)
}

fn dispatch_memory_auto_tag(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let caller = ctx.authority.read_caller();
    handle_auto_tag(ctx.conn, ctx.llm, ctx.arguments, caller, ctx.mcp_client)
}

fn dispatch_memory_detect_contradiction(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v1.0.0 #3387 — scope=private visibility gate, parity with
    // `dispatch_memory_get` / `dispatch_memory_get_links`. This tool reads TWO
    // rows by id, returns both titles and ships both bodies to an external
    // LLM, so it must resolve the same read-visibility principal those tools
    // do and refuse before the model call.
    let caller = ctx.authority.read_caller();
    handle_detect_contradiction(ctx.conn, ctx.llm, ctx.arguments, caller)
}

fn dispatch_memory_archive_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v1.0.0 #3382 — resolve the read-visibility principal so the archive
    // listing is owner-scoped, parity with the `require_admin`-gated HTTP twin.
    // Invalid identities fail closed; an absent identity keeps ordinary reads.
    let caller = ctx.authority.read_caller();
    handle_archive_list(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_archive_restore(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #3382 — route through the gated `restore_archived_for_caller` twin the
    // HTTP route has used since #940 instead of the owner-blind primitive.
    let caller = ctx.authority.read_caller();
    handle_archive_restore(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_archive_purge(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_archive_purge(ctx.conn, ctx.arguments)
}

fn dispatch_memory_archive_stats(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #3382 — owner-scoped aggregate, parity with `memory_archive_list`.
    let caller = ctx.authority.read_caller();
    handle_archive_stats(ctx.conn, caller)
}

fn dispatch_memory_gc(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_gc(ctx.conn, ctx.arguments, ctx.archive_on_gc)
}

fn dispatch_memory_session_start(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v0.7.0 #1420 — the post-list visibility filter at
    // handle_session_start drops cross-agent `scope=private` rows before
    // they reach the wire.
    //
    // #1469 — the caller MUST be the stable `AI_MEMORY_AGENT_ID` identity
    // (or None), NOT the raw handshake `clientInfo.name`. The store path
    // stamps `metadata.agent_id` from the env (or a pid-bearing
    // synthesized id); a fresh resume process can never reproduce a prior
    // process's synthesized owner, so keying the read filter on
    // `clientInfo.name` made an agent invisible to its OWN private WIP
    // rows on resume. Resolving env > None makes resume see exactly the
    // rows the same env identity wrote, and keeps single-tenant trust-all.
    let caller = ctx.authority.read_caller();
    handle_session_start(ctx.conn, ctx.arguments, ctx.llm, caller)
}

fn dispatch_memory_namespace_set_standard(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_namespace_set_standard(ctx.conn, ctx.arguments)
}

fn dispatch_memory_namespace_get_standard(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v1.0.0 #2537 — resolve the read-path visibility caller so the standard
    // BODY this tool returns is gated by the same predicate that gates the
    // body `memory_recall` / `memory_session_start` inject. Mirrors
    // `dispatch_memory_recall` (#1468); `None` (no `AI_MEMORY_AGENT_ID`)
    // keeps the single-tenant trust-all posture.
    let caller = ctx.authority.read_caller();
    handle_namespace_get_standard(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_namespace_clear_standard(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_namespace_clear_standard(ctx.conn, ctx.arguments)
}

fn dispatch_memory_agent_register(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_agent_register(ctx.conn, ctx.arguments)
}

fn dispatch_memory_agent_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_agent_list(ctx.conn)
}

fn dispatch_memory_notify(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let ttl = ctx.resolved_ttl;
    handle_notify(ctx.conn, ctx.db_path, ctx.arguments, ttl, ctx.mcp_client)
}

/// #1050 (2026-05-21) — `memory_share` was registered in
/// [`super::registry_wire::registered_tools`] post-#311 (issue #224
/// pulled the v0.8 Phase-3 Memory-Sharing-and-Sync RFC forward into
/// v0.7.0) but the dispatch wrapper + `register_mcp_tool!` arm were
/// never added. `tools/list` advertised the tool, `memory_capabilities`
/// v3 reported `callable_now: true` under any profile containing
/// `Family::Power`, but `tools/call memory_share` returned
/// `-32601 unknown tool: memory_share`. The handler at
/// `crate::mcp::share::handle_share` was complete; only the wire
/// dispatch was missing.
fn dispatch_memory_share(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #3379 — validate the configured principal before reading the source.
    // Absent identity retains the single-operator posture; malformed identity
    // must never silently downgrade to it (#3523).
    let caller = ctx.authority.read_caller();
    crate::mcp::share::handle_share(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_inbox(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v0.7.0 #1557 — bind the inbox owner to the resolved caller so a
    // multi-tenant caller cannot read another agent's private inbox.
    let caller = ctx.authority.read_caller();
    let single_tenant_trust_all = ctx
        .mcp_config
        .is_some_and(|config| config.single_tenant_trust_all);
    if caller.is_none() && single_tenant_trust_all {
        tracing::warn!(
            "memory_inbox is using [mcp] single_tenant_trust_all = true; \
             caller isolation is disabled for this request (#3356)"
        );
    }
    notify::handle_inbox_with_policy(
        ctx.conn,
        ctx.arguments,
        ctx.mcp_client,
        caller,
        single_tenant_trust_all,
    )
}

fn dispatch_memory_subscribe(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_subscribe(ctx.conn, ctx.arguments, ctx.mcp_client)
}

fn dispatch_memory_unsubscribe(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_unsubscribe(ctx.conn, ctx.arguments, ctx.mcp_client)
}

fn dispatch_memory_list_subscriptions(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_list_subscriptions(ctx.conn, ctx.mcp_client)
}

fn dispatch_memory_subscription_replay(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_subscription_replay(ctx.conn, ctx.arguments, ctx.mcp_client)
}

fn dispatch_memory_subscription_dlq_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    super::pending::handle_subscription_dlq_list(ctx.conn, ctx.arguments, ctx.mcp_client)
}

fn dispatch_memory_quota_status(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_quota_status(ctx.conn, ctx.arguments)
}

/// v0.7.0 #1389 L4 — `memory_capture_turn` dispatcher.
///
/// Threads `ctx.mcp_client` (the host identity captured at
/// `initialize.clientInfo.name` per `docs/reference/ARCHITECTURE_REFERENCE.md` §"Agent Identity")
/// into the handler so the #1413 agent_id-agreement check + the
/// #1415 signed_events row carry the authenticated-via-MCP-
/// handshake caller identity rather than a body-claimed one.
fn dispatch_memory_capture_turn(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #3393 — the RESOLVED authority principal, never the raw handshake
    // `clientInfo.name` (which the row could then never be read back by).
    // The handler is `anyhow`-typed (QUAL-6); the legacy envelope's String
    // error is rendered here, at the dispatch boundary, through the ONE
    // #3713 funnel: a typed refusal riding the chain keeps its message, a
    // driver chain is logged for the operator and rendered as its class.
    capture_turn::handle_capture_turn_mcp(ctx.conn, ctx.arguments, ctx.authority)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("capture_turn", e))
}

fn dispatch_memory_check_agent_action(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_check_agent_action(ctx.conn, ctx.arguments)
}

fn dispatch_memory_rule_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_rule_list(ctx.conn, ctx.arguments)
}

fn dispatch_memory_reflection_origin(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v1.0.0 #3600 — caller visibility gate on the reflection row.
    let caller = ctx.authority.read_caller();
    handle_reflection_origin(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_export_reflection(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_export_reflection(ctx.conn, ctx.arguments)
}

fn dispatch_memory_persona(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v1.0.0 #3596 — caller visibility gate on the backing Persona row.
    let caller = ctx.authority.read_caller();
    handle_persona(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_persona_generate(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #8754 — only reflections memory_get shows the caller are sources.
    persona::handle_persona_generate_inner(
        ctx.conn,
        ctx.arguments,
        ctx.llm.map(|c| c as &dyn crate::autonomy::AutonomyLlm),
        ctx.tier_config.tier,
        ctx.active_keypair,
        persona::ReaderSource::Bound(ctx.authority.read_caller()),
    )
    .map_err(|e| e.to_string())
}

/// v1.0.0 #3507 — resolve the calibration audience for the MCP surface.
///
/// The sweep is a caller-scoped aggregate, so the tool must name a principal.
/// The ladder is the #1557/#3356 `memory_inbox` precedent, applied verbatim:
///
/// 1. the enforced multi-tenant caller
///    ([`crate::identity::resolve_mcp_read_visibility_caller`]) when
///    `AI_MEMORY_AGENT_ID` is configured — a present-but-unusable value
///    REFUSES here rather than degrading to the unset posture (#3356);
/// 2. otherwise the SAME process-derived identity the MCP write path stamps
///    ([`crate::identity::resolve_agent_id`] with no explicit override —
///    `ai:<client>@<host>` / `host:<host>`, pid-free and durable since
///    #1720 B1). Binding to it keeps the single-operator flow working while
///    still scoping the aggregate to rows that principal can read.
///
/// There is deliberately NO admin arm and no `[mcp] single_tenant_trust_all`
/// arm on this surface: MCP stdio has no authenticated admin gate, and that
/// knob is documented as an inbox-specific legacy opt-in, so honouring it
/// here would silently restore the pre-#3507 GLOBAL aggregate — the exact
/// disclosure this gate closes.
fn calibrate_audience_for_mcp(
    ctx: &ToolDispatchCtx<'_>,
) -> Result<crate::confidence::calibrate::CalibrationAudience, String> {
    // #3549 — the dispatch-resolved principal: the configured identity when
    // set, else the durable owner stamp (the same two arms this site used to
    // re-derive inline).
    let principal = ctx.authority.principal().to_string();
    crate::confidence::calibrate::CalibrationAudience::for_caller(&principal)
}

fn dispatch_memory_calibrate_confidence(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let audience = calibrate_audience_for_mcp(ctx)?;
    handle_calibrate_confidence(ctx.conn, ctx.arguments, &audience)
}

fn dispatch_memory_dependents_of_invalidated(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v1.0.0 #3599 — every rendered dependent must be readable by the caller.
    let caller = ctx.authority.read_caller();
    handle_dependents_of_invalidated(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_skill_register(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_skill_register(
        ctx.conn,
        ctx.arguments,
        ctx.active_keypair,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
}

fn dispatch_memory_skill_list(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_skill_list(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}

fn dispatch_memory_skill_get(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_skill_get(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}

fn dispatch_memory_skill_resource(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_skill_resource(ctx.conn, ctx.arguments, ctx.authority.read_caller())
}

fn dispatch_memory_skill_export(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let caller = ctx.authority.read_caller();
    handle_skill_export(
        ctx.conn,
        ctx.db_path,
        ctx.arguments,
        ctx.active_keypair,
        caller,
    )
}

fn dispatch_memory_skill_promote_from_reflection(
    ctx: &ToolDispatchCtx<'_>,
) -> Result<Value, String> {
    handle_skill_promote_from_reflection(ctx.conn, ctx.arguments, ctx.active_keypair)
}

fn dispatch_memory_skill_compositional_context(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // v1.0.0 #4059 — the composed reflections are memory rows: every one must
    // be readable by the dispatch-resolved caller.
    let caller = ctx.authority.read_caller();
    handle_skill_compositional_context(ctx.conn, ctx.arguments, caller)
}

fn dispatch_memory_skill_retire(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_skill_retire(
        ctx.conn,
        ctx.arguments,
        ctx.active_keypair,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
}

fn dispatch_memory_skill_delete(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    handle_skill_delete(
        ctx.conn,
        ctx.arguments,
        ctx.active_keypair,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
}

/// `memory_offload` dispatch — resolves caller's agent_id through the
/// same NHI precedence chain `memory_store` uses
/// (explicit > metadata.agent_id > `mcp_client` > host fallback) so
/// the substrate row is correctly attributed.
fn dispatch_memory_offload(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #3171 — `metadata.agent_id` was a SECOND, undeclared identity channel
    // for the same value on a tool that has no `metadata` input at all, so no
    // schema-conformant caller could ever reach it. Dropped; `agent_id` is now
    // a declared field.
    let explicit_agent_id = ctx
        .arguments
        .get(param_names::AGENT_ID)
        .and_then(Value::as_str);
    // #3171 — this id is the OWNER STAMP on `offloaded_blobs.agent_id`, and its
    // read twin (`memory_deref`) gates on `caller == agent_id`. Both being
    // caller-chosen makes the SEC-4 gate inert in BOTH directions, so bind the
    // stamp to the enforced-read caller under the multi-tenant posture
    // (single-operator default unchanged).
    match crate::identity::resolve_governance_subject(explicit_agent_id, ctx.mcp_client, "offload")
    {
        Ok(agent_id) => offload::handle_offload(ctx.conn, ctx.arguments, &agent_id),
        Err(e) => Err(e.to_string()),
    }
}

/// `memory_deref` dispatch — SEC-4 (Cluster D, issue #767) resolves
/// caller's authenticated agent_id so the deref ownership gate can
/// refuse cross-agent leaks (NotFound, leak-resistant). Mirrors the
/// `memory_offload` shape.
fn dispatch_memory_deref(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    // #3171 — `metadata.agent_id` was a SECOND, undeclared identity channel
    // for the same value on a tool that has no `metadata` input at all, so no
    // schema-conformant caller could ever reach it. Dropped; `agent_id` is now
    // a declared field.
    let explicit_agent_id = ctx
        .arguments
        .get(param_names::AGENT_ID)
        .and_then(Value::as_str);
    // #3171 — `ContextOffloader::deref`'s SEC-4 IDOR gate is literally
    // `if caller_agent_id != blob.agent_id { NotFound }`, and its source note
    // asserts "the MCP `handle_deref` handler always passes an AUTHENTICATED
    // `caller_agent_id`" — which was false: the value came verbatim from the
    // request body (or `metadata.agent_id`), so the gate compared the blob's
    // owner against a string the caller supplied. Bind it to the enforced-read
    // caller under the multi-tenant posture; single-operator default unchanged.
    match crate::identity::resolve_governance_subject(explicit_agent_id, ctx.mcp_client, "deref") {
        Ok(agent_id) => offload::handle_deref(ctx.conn, ctx.arguments, &agent_id),
        Err(e) => Err(e.to_string()),
    }
}

/// The canonical `tools/call` dispatch table. Keyed by MCP tool name;
/// each entry's `DispatchFn` un-bundles a [`ToolDispatchCtx`] back
/// into the positional arguments its handler expects.
///
/// New tools land by adding a `dispatch_<tool>` wrapper above and an
/// entry here via [`register_mcp_tool!`].
///
/// v0.7.x (issue #1174 PR1 — pm-v3.1 MCP tool name sweep): every
/// dispatch arm references a const from
/// [`super::registry_wire::tool_names`]. Renaming a tool is now a
/// one-line edit (the const value) rather than a per-call-site sweep.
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

/// v0.7.0 #1105 — O(1) HashMap-based lookup against
/// [`TOOL_DISPATCH_TABLE`]. Pre-#1105 this was a linear scan over the
/// dispatch-table slice; the MCP stdio transport is single-threaded by
/// protocol design so the per-call overhead is paid serially and
/// contributes directly to dispatch latency for tools at the
/// alphabetical end of the table.
///
/// Returns the matching `DispatchFn` or `None` if the tool is
/// unknown. The caller maps `None` to the JSON-RPC `-32601` "method
/// not found" envelope.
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
