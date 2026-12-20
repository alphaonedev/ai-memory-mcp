// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Governance, pre-event gate, visibility, offload, and boundary dispatch
//! helpers extracted from `dispatch_wrappers`.

use serde_json::Value;

use crate::autonomy::AutonomyLlm;
use crate::confidence::calibrate::CalibrationAudience;
use crate::hooks::HookEvent;
use crate::identity;
use crate::identity::authority::Authority;
use crate::identity::object_owner::MutationPrincipal;

use super::super::auto_tag::handle_auto_tag;
use super::super::calibrate_confidence::handle_calibrate_confidence;
use super::super::capture_turn;
use super::super::check_duplicate::handle_check_duplicate;
use super::super::delete::handle_delete;
use super::super::dependents_of_invalidated::handle_dependents_of_invalidated;
use super::super::detect_contradiction::handle_detect_contradiction;
use super::super::entity_get_by_alias::handle_entity_get_by_alias;
use super::super::error_text;
use super::super::governance_gates::{
    consult_pre_event_gate, pre_event_namespaces_for_arg_ids, reflect_pre_event_namespaces,
};
use super::super::link::handle_link;
use super::super::load_family::handle_smart_load;
use super::super::notify;
use super::super::offload;
use super::super::param_names;
use super::super::persona;
use super::super::promote::handle_promote;
use super::super::recall::handle_recall_caller;
use super::super::reflect::handle_reflect;
use super::super::reflection_origin::handle_reflection_origin;
use super::super::replay::handle_replay;
use super::super::session_start::handle_session_start;
use super::super::share;
use super::super::skill_export::handle_skill_export;
use super::super::skill_register::handle_skill_register;
use super::super::skill_retire::{handle_skill_delete, handle_skill_retire};
use super::super::update::handle_update;
use super::args::CallArgs;

pub(super) fn recall(call: &CallArgs<'_>) -> Result<Value, String> {
    // v0.7.0 #1468 — resolve the read-path visibility caller from the
    // stable `AI_MEMORY_AGENT_ID` env (or None) so cross-agent
    // `scope=private` rows are dropped before serialization.
    let caller = call.authority.read_caller();
    handle_recall_caller(
        call.conn,
        call.arguments,
        call.embedder,
        call.vector_index,
        call.reranker,
        call.archive_on_gc,
        call.resolved_ttl,
        call.resolved_scoring,
        call.recall_scope,
        caller,
    )
}

pub(super) fn smart_load(call: &CallArgs<'_>) -> Result<Value, String> {
    // v0.7.0 #1555 — the always-on intent loader forwards to load_family; gate it too.
    let caller = call.authority.read_caller();
    handle_smart_load(call.conn, call.arguments, call.embedder, caller)
}

pub(super) fn check_duplicate(call: &CallArgs<'_>) -> Result<Value, String> {
    // v1.0.0 #3597 — caller visibility gate on the nearest row (the #947 MCP twin).
    let caller = call.authority.read_caller();
    handle_check_duplicate(call.conn, call.arguments, call.embedder, caller)
}

pub(super) fn entity_get_by_alias(call: &CallArgs<'_>) -> Result<Value, String> {
    // v1.0.0 #3598 — caller visibility gate on the backing entity memory.
    let caller = call.authority.read_caller();
    handle_entity_get_by_alias(call.conn, call.arguments, caller)
}

pub(super) fn delete(call: &CallArgs<'_>) -> Result<Value, String> {
    // #1885 — pre-event enforcement gate (inert unless enforce active).
    // #2390 (N9) — the target row's namespace is the in-flight namespace for a
    // delete (mirrors `handle_delete`'s own `target.namespace`, tools/delete.rs).
    // Resolved only when the gate is installed, so the default path is unchanged.
    consult_pre_event_gate(
        HookEvent::PreDelete,
        pre_event_namespaces_for_arg_ids(call.conn, call.arguments, &[param_names::ID]),
        call.arguments.clone(),
    )?;
    handle_delete(
        call.conn,
        call.db_path,
        call.arguments,
        call.vector_index,
        call.mcp_client,
    )
}

pub(super) fn promote(call: &CallArgs<'_>) -> Result<Value, String> {
    // #1885 — pre-event enforcement gate (inert unless enforce active).
    // #2390 (N9) — the target row's namespace (mirrors `handle_promote`'s own
    // `snapshot_namespace = target.namespace`, tools/promote.rs).
    consult_pre_event_gate(
        HookEvent::PrePromote,
        pre_event_namespaces_for_arg_ids(call.conn, call.arguments, &[param_names::ID]),
        call.arguments.clone(),
    )?;
    handle_promote(call.conn, call.db_path, call.arguments, call.mcp_client)
}

pub(super) fn update(call: &CallArgs<'_>) -> Result<Value, String> {
    handle_update(
        call.conn,
        call.arguments,
        call.embedder,
        call.vector_index,
        call.mcp_client,
    )
}

pub(super) fn link(call: &CallArgs<'_>) -> Result<Value, String> {
    // #1885 — pre-event enforcement gate (inert unless enforce active).
    // #2390 (N9) — BOTH endpoints contribute their namespace (fire-if-ANY): a
    // link is a graph edge reachable from each side, and anchoring on the source
    // alone would let a caller pick which namespace-scoped guard hook fires by
    // swapping `source_id`/`target_id`.
    consult_pre_event_gate(
        HookEvent::PreLink,
        pre_event_namespaces_for_arg_ids(
            call.conn,
            call.arguments,
            &[param_names::SOURCE_ID, param_names::TARGET_ID],
        ),
        call.arguments.clone(),
    )?;
    handle_link(call.conn, call.db_path, call.arguments, call.active_keypair)
}

pub(super) fn replay(call: &CallArgs<'_>) -> Result<Value, String> {
    // v0.7.0 #1571 — bind the replay visibility/permission identity to the
    // resolved caller so a spoofed `agent_id` param cannot widen visibility
    // (same class as #1553 get/get_links and #1557 inbox).
    let caller = call.authority.read_caller();
    handle_replay(call.conn, call.arguments, call.mcp_client, caller)
}

pub(super) fn reflect(call: &CallArgs<'_>) -> Result<Value, String> {
    // #1885 — pre-event enforcement gate (inert unless enforce active).
    // #2390 (N9) — a reflection lands in `namespace` when the caller supplies
    // one, else in the namespace of the FIRST source memory (storage/reflect.rs
    // step 4). Source namespaces are folded in too: a reflection derives from
    // (and writes `reflects_on` edges to) rows a scoped hook may govern.
    consult_pre_event_gate(
        HookEvent::PreReflect,
        reflect_pre_event_namespaces(call.conn, call.arguments),
        call.arguments.clone(),
    )?;
    handle_reflect(
        call.conn,
        call.db_path,
        call.arguments,
        call.embedder,
        call.vector_index,
        call.mcp_client,
        call.active_keypair,
    )
}

pub(super) fn auto_tag(call: &CallArgs<'_>) -> Result<Value, String> {
    let caller = call.authority.read_caller();
    handle_auto_tag(call.conn, call.llm, call.arguments, caller, call.mcp_client)
}

pub(super) fn detect_contradiction(call: &CallArgs<'_>) -> Result<Value, String> {
    // v1.0.0 #3387 — scope=private visibility gate, parity with
    // `dispatch_memory_get` / `dispatch_memory_get_links`. This tool reads TWO
    // rows by id, returns both titles and ships both bodies to an external
    // LLM, so it must resolve the same read-visibility principal those tools
    // do and refuse before the model call.
    let caller = call.authority.read_caller();
    handle_detect_contradiction(call.conn, call.llm, call.arguments, caller)
}

pub(super) fn session_start(call: &CallArgs<'_>) -> Result<Value, String> {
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
    let caller = call.authority.read_caller();
    handle_session_start(call.conn, call.arguments, call.llm, caller)
}

pub(super) fn notify(call: &CallArgs<'_>) -> Result<Value, String> {
    notify::handle_notify(
        call.conn,
        call.db_path,
        call.arguments,
        call.resolved_ttl,
        call.mcp_client,
    )
}

/// #1050 (2026-05-21) — `memory_share` was registered in
/// `registry_wire::registered_tools` post-#311 (issue #224 pulled the v0.8
/// Phase-3 Memory-Sharing-and-Sync RFC forward into v0.7.0) but the dispatch
/// wrapper + `register_mcp_tool!` arm were never added. `tools/list`
/// advertised the tool, `memory_capabilities` v3 reported `callable_now: true`
/// under any profile containing `Family::Power`, but `tools/call memory_share`
/// returned `-32601 unknown tool: memory_share`. The handler at
/// `crate::mcp::share::handle_share` was complete; only the wire dispatch was
/// missing.
pub(super) fn share(call: &CallArgs<'_>) -> Result<Value, String> {
    // #3379 — validate the configured principal before reading the source.
    // Absent identity retains the single-operator posture; malformed identity
    // must never silently downgrade to it (#3523).
    let caller = call.authority.read_caller();
    share::handle_share(call.conn, call.arguments, caller)
}

pub(super) fn inbox(call: &CallArgs<'_>) -> Result<Value, String> {
    // v0.7.0 #1557 — bind the inbox owner to the resolved caller so a
    // multi-tenant caller cannot read another agent's private inbox.
    let caller = call.authority.read_caller();
    let single_tenant_trust_all = call
        .mcp_config
        .is_some_and(|config| config.single_tenant_trust_all);
    if caller.is_none() && single_tenant_trust_all {
        tracing::warn!(
            "memory_inbox is using [mcp] single_tenant_trust_all = true; \
             caller isolation is disabled for this request (#3356)"
        );
    }
    notify::handle_inbox_with_policy(
        call.conn,
        call.arguments,
        call.mcp_client,
        caller,
        single_tenant_trust_all,
    )
}

/// v0.7.0 #1389 L4 — `memory_capture_turn` dispatcher.
///
/// Threads the resolved authority principal (`docs/reference/ARCHITECTURE_REFERENCE.md`
/// §"Agent Identity") into the handler so the #1413 agent_id-agreement check +
/// the #1415 signed_events row carry the resolved caller identity rather than a
/// body-claimed one.
pub(super) fn capture_turn(call: &CallArgs<'_>) -> Result<Value, String> {
    // #3393 — the RESOLVED authority principal, never the raw handshake
    // `clientInfo.name` (which the row could then never be read back by).
    // The handler is `anyhow`-typed (QUAL-6); the legacy envelope's String
    // error is rendered here, at the dispatch boundary, through the ONE
    // #3713 funnel: a typed refusal riding the chain keeps its message, a
    // driver chain is logged for the operator and rendered as its class.
    capture_turn::handle_capture_turn_mcp(call.conn, call.arguments, call.authority)
        .map_err(|e| error_text::mcp_foreign_err("capture_turn", e))
}

pub(super) fn reflection_origin(call: &CallArgs<'_>) -> Result<Value, String> {
    // v1.0.0 #3600 — caller visibility gate on the reflection row.
    let caller = call.authority.read_caller();
    handle_reflection_origin(call.conn, call.arguments, caller)
}

pub(super) fn persona_generate(call: &CallArgs<'_>) -> Result<Value, String> {
    // #8754 — only reflections memory_get shows the caller are sources.
    persona::handle_persona_generate_inner(
        call.conn,
        call.arguments,
        call.llm.map(|c| c as &dyn AutonomyLlm),
        call.tier_config.tier,
        call.active_keypair,
        persona::ReaderSource::Bound(call.authority.read_caller()),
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
fn calibrate_audience_for_mcp(authority: &Authority) -> Result<CalibrationAudience, String> {
    // #3549 — the dispatch-resolved principal: the configured identity when
    // set, else the durable owner stamp (the same two arms this site used to
    // re-derive inline).
    let principal = authority.principal().to_string();
    CalibrationAudience::for_caller(&principal)
}

pub(super) fn calibrate_confidence(call: &CallArgs<'_>) -> Result<Value, String> {
    let audience = calibrate_audience_for_mcp(call.authority)?;
    handle_calibrate_confidence(call.conn, call.arguments, &audience)
}

pub(super) fn dependents_of_invalidated(call: &CallArgs<'_>) -> Result<Value, String> {
    // v1.0.0 #3599 — every rendered dependent must be readable by the caller.
    let caller = call.authority.read_caller();
    handle_dependents_of_invalidated(call.conn, call.arguments, caller)
}

pub(super) fn skill_register(call: &CallArgs<'_>) -> Result<Value, String> {
    handle_skill_register(
        call.conn,
        call.arguments,
        call.active_keypair,
        &MutationPrincipal::from_process_env(),
    )
}

pub(super) fn skill_export(call: &CallArgs<'_>) -> Result<Value, String> {
    let caller = call.authority.read_caller();
    handle_skill_export(
        call.conn,
        call.db_path,
        call.arguments,
        call.active_keypair,
        caller,
    )
}

pub(super) fn skill_retire(call: &CallArgs<'_>) -> Result<Value, String> {
    handle_skill_retire(
        call.conn,
        call.arguments,
        call.active_keypair,
        &MutationPrincipal::from_process_env(),
    )
}

pub(super) fn skill_delete(call: &CallArgs<'_>) -> Result<Value, String> {
    handle_skill_delete(
        call.conn,
        call.arguments,
        call.active_keypair,
        &MutationPrincipal::from_process_env(),
    )
}

/// `memory_offload` dispatch — resolves caller's agent_id through the
/// same NHI precedence chain `memory_store` uses
/// (explicit > metadata.agent_id > `mcp_client` > host fallback) so
/// the substrate row is correctly attributed.
pub(super) fn offload(call: &CallArgs<'_>) -> Result<Value, String> {
    // #3171 — `metadata.agent_id` was a SECOND, undeclared identity channel
    // for the same value on a tool that has no `metadata` input at all, so no
    // schema-conformant caller could ever reach it. Dropped; `agent_id` is now
    // a declared field.
    let explicit_agent_id = call
        .arguments
        .get(param_names::AGENT_ID)
        .and_then(Value::as_str);
    // #3171 — this id is the OWNER STAMP on `offloaded_blobs.agent_id`, and its
    // read twin (`memory_deref`) gates on `caller == agent_id`. Both being
    // caller-chosen makes the SEC-4 gate inert in BOTH directions, so bind the
    // stamp to the enforced-read caller under the multi-tenant posture
    // (single-operator default unchanged).
    match identity::resolve_governance_subject(explicit_agent_id, call.mcp_client, "offload") {
        Ok(agent_id) => offload::handle_offload(call.conn, call.arguments, &agent_id),
        Err(e) => Err(e.to_string()),
    }
}

/// `memory_deref` dispatch — SEC-4 (Cluster D, issue #767) resolves
/// caller's authenticated agent_id so the deref ownership gate can
/// refuse cross-agent leaks (NotFound, leak-resistant). Mirrors the
/// `memory_offload` shape.
pub(super) fn deref(call: &CallArgs<'_>) -> Result<Value, String> {
    // #3171 — `metadata.agent_id` was a SECOND, undeclared identity channel
    // for the same value on a tool that has no `metadata` input at all, so no
    // schema-conformant caller could ever reach it. Dropped; `agent_id` is now
    // a declared field.
    let explicit_agent_id = call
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
    match identity::resolve_governance_subject(explicit_agent_id, call.mcp_client, "deref") {
        Ok(agent_id) => offload::handle_deref(call.conn, call.arguments, &agent_id),
        Err(e) => Err(e.to_string()),
    }
}
