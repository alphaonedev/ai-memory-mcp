// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP dispatch-level audit emission, caller agent-id resolution, and capture-nag observer.

use serde_json::Value;

use super::param_names;

/// PR-5 (issue #487): emit an audit event for an MCP `tools/call`
/// dispatch. Per-handler emissions inside `handle_store` /
/// `handle_delete` already produce their canonical events; this
/// helper covers the remaining mutation+recall tool surface so
/// `audit_emits_at_every_call_site` holds across the matrix.
pub(super) fn audit_emit_for_mcp_dispatch(
    tool_name: &str,
    arguments: &Value,
    result: &Result<Value, String>,
    mcp_client: Option<&str>,
) {
    if !crate::audit::is_enabled() {
        return;
    }
    use super::tool_schema::tool_names;
    let action = match tool_name {
        // Skipped — emitted from inside the handler with full target context.
        tool_names::MEMORY_STORE | tool_names::MEMORY_DELETE => return,
        tool_names::MEMORY_RECALL
        | tool_names::MEMORY_SEARCH
        | tool_names::MEMORY_GET
        | tool_names::MEMORY_LIST
        | tool_names::MEMORY_SESSION_START => crate::audit::AuditAction::Recall,
        tool_names::MEMORY_UPDATE => crate::audit::AuditAction::Update,
        tool_names::MEMORY_PROMOTE => crate::audit::AuditAction::Promote,
        tool_names::MEMORY_FORGET => crate::audit::AuditAction::Forget,
        tool_names::MEMORY_LINK | tool_names::MEMORY_RESOLVE => crate::audit::AuditAction::Link,
        tool_names::MEMORY_CONSOLIDATE => crate::audit::AuditAction::Consolidate,
        tool_names::MEMORY_PENDING_APPROVE => crate::audit::AuditAction::Approve,
        tool_names::MEMORY_PENDING_REJECT => crate::audit::AuditAction::Reject,
        // Read-only / metadata tools — no audit event.
        _ => return,
    };
    let agent_id = resolve_mcp_agent_id(arguments, mcp_client);
    let namespace = arguments
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or(crate::DEFAULT_NAMESPACE)
        .to_string();
    let memory_id = arguments
        .get("id")
        .or_else(|| arguments.get("memory_id"))
        .and_then(Value::as_str)
        .unwrap_or("*")
        .to_string();
    let mut builder = crate::audit::EventBuilder::new(
        action,
        crate::audit::actor(
            agent_id,
            mcp_client.map_or(crate::audit::synthesis_sources::HOST_FALLBACK, |_| {
                crate::audit::synthesis_sources::MCP_CLIENT_INFO
            }),
            None,
        ),
        crate::audit::AuditTarget {
            memory_id,
            namespace,
            title: None,
            tier: None,
            scope: None,
        },
    );
    if let Err(e) = result {
        builder = builder.error(e.clone());
    }
    crate::audit::emit(builder);
}

/// Resolve the caller's agent_id for an MCP `tools/call` from the
/// request `arguments` and the handshake-detected `mcp_client` name.
/// Resolution order: explicit `arguments.agent_id` > `ai:<mcp_client>`
/// > `"anonymous"`. Shared by the dispatch-level audit emitter and the
/// L1 capture-nag observer so both key on the same identity.
pub(super) fn resolve_mcp_agent_id(arguments: &Value, mcp_client: Option<&str>) -> String {
    arguments
        .get(param_names::AGENT_ID)
        .and_then(Value::as_str)
        // #3171 / #3204 item 4 — VALIDATE the wire value before it lands in
        // the enterprise-audit `actor` field. This is the one site where an
        // UNVALIDATED, arbitrary caller string reached the SIEM emitter, in
        // two ways: a value carrying newlines / control characters is a
        // log-injection vector into the audit record for every
        // store/update/delete/promote/forget/link/consolidate/approve/reject
        // call, and — because the shape gate alone does not reject them — a
        // RESERVED sentinel (`daemon`, `system`, …) let a wire caller stamp
        // the audit row with the internal principal that downstream gates
        // carve out as "the internal path is exempt". The full
        // `validate_agent_id` (#977) closes both: it runs the shape gate AND
        // rejects every `RESERVED_AGENT_IDS` member. An invalid value falls
        // through to the synthesized client id exactly like an absent one, so
        // the audit row names an unforgeable id rather than a forged one.
        .filter(|id| crate::validate::validate_agent_id(id).is_ok())
        .map(str::to_string)
        .unwrap_or_else(|| {
            // #3393 — the fallback is the canonical durable derivation
            // (`ai:<sanitised client>@<hostname>`, env first), never a raw
            // client-chosen string prefixed with `ai:`: the audit actor
            // must be an identity, not a label the client typed.
            crate::identity::resolve_agent_id(None, mcp_client)
                .unwrap_or_else(|_| "anonymous".into())
        })
}

/// L1 (#1389 / #1398) — observe one `tools/call` against the
/// capture-nag watcher and, on a threshold crossing, emit a single
/// stderr WARN plus a `capture_lag` signed audit event for the session.
/// Returns the [`NagAction`] so the dispatch loop (and tests) can see
/// what fired. A `None` watcher (layer disabled / not constructed) is a
/// no-op returning [`NagAction::None`]. Observation-only: it never
/// blocks or alters the dispatch path.
pub(super) fn observe_capture_nag(
    nag_watcher: Option<&crate::recover::nag::CaptureNagWatcher>,
    session_id: &str,
    tool_name: &str,
    mcp_client: Option<&str>,
) -> crate::recover::nag::NagAction {
    use crate::recover::nag::{NagAction, classify_tool};
    let Some(watcher) = nag_watcher else {
        return NagAction::None;
    };
    // #3393 — the streak is keyed on the CALLER (env identity, else the
    // canonical `ai:<client>@<host>` derivation), never on a body-claimed
    // `agent_id`: a store that claims some other id must not reset or fork
    // the caller's own capture streak. Pre-#3393 the raw `ai:<client>`
    // stamp happened to coincide with such claims, which is what hid this.
    let agent_id = resolve_mcp_agent_id(&Value::Null, mcp_client);
    let action = watcher.observe_tool_call(&agent_id, session_id, classify_tool(tool_name));
    match action {
        NagAction::None => {}
        NagAction::Warn => emit_capture_lag(
            &agent_id,
            session_id,
            watcher.streak_for(&agent_id, session_id),
            watcher.primary_threshold(),
            false,
        ),
        NagAction::WarnAndEscalate => emit_capture_lag(
            &agent_id,
            session_id,
            watcher.streak_for(&agent_id, session_id),
            watcher.escalation_threshold(),
            true,
        ),
    }
    action
}

/// Emit the L1 `capture_lag` signal: a stderr WARN (MCP convention —
/// stdout owns JSON-RPC framing, diagnostics go to stderr) plus a
/// hash-chained `capture_lag` audit event when auditing is enabled. The
/// streak + threshold ride the audit target's `title` advisory slot;
/// `memory.content` is never involved, so there is no content-leak risk.
pub(super) fn emit_capture_lag(
    agent_id: &str,
    session_id: &str,
    streak: u32,
    threshold: u32,
    escalated: bool,
) {
    let tier = if escalated { "escalation" } else { "warn" };
    eprintln!(
        "ai-memory capture_lag [{tier}]: agent={agent_id} session={session_id} — \
         {streak} consecutive non-capture tool calls (threshold {threshold}); \
         call memory_store or memory_capture_turn to record progress"
    );
    if !crate::audit::is_enabled() {
        return;
    }
    let title = format!(
        "capture_lag: {streak} non-capture tool calls (threshold {threshold}{})",
        if escalated { ", escalation" } else { "" }
    );
    let mut builder = crate::audit::EventBuilder::new(
        crate::audit::AuditAction::CaptureLag,
        crate::audit::actor(
            agent_id.to_string(),
            crate::audit::synthesis_sources::MCP_CLIENT_INFO,
            None,
        ),
        crate::audit::AuditTarget {
            memory_id: "*".to_string(),
            namespace: crate::DEFAULT_NAMESPACE.to_string(),
            title: Some(title),
            tier: None,
            scope: None,
        },
    );
    builder.session_id = Some(session_id.to_string());
    crate::audit::emit(builder);
}
