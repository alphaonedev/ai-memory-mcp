// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Coordination dispatch helpers (action transitions and signal hook bridges)
//! extracted from `dispatch_wrappers`.

use serde_json::Value;

use crate::hooks::events::SignalDelta;

use super::super::action::handle_action_transition;
use super::super::signal::{
    self, handle_signal_ack, handle_signal_ack_with_hooks, handle_signal_send,
    handle_signal_send_with_hooks,
};
use super::super::signal_hooks::{
    POST_SIGNAL_ACK_SINK, PRE_SIGNAL_SEND_GATE, build_mcp_signal_hooks, pre_signal_send_decision,
};
use super::super::store;
use super::args::CallArgs;

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_action_transition`.
pub(super) fn action_transition(call: &CallArgs<'_>) -> Result<Value, String> {
    // #1718 — when a federation forward URL is configured, an MCP-stdio
    // transition forwards to the HTTP daemon so its W-of-N fanout takes over
    // (mirrors `dispatch_memory_store`; vote c2fa96aa). MCP stdio is sqlite-only
    // and cannot reach `app.federation` directly.
    if let Some(url) = call.federation_forward_url {
        return store::transport::forward_action_transition_to_http(
            url,
            call.arguments,
            call.mcp_client,
        );
    }
    handle_action_transition(call.conn, call.arguments)
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_signal_send`. Threads the
/// active daemon keypair so an outbound signal is `self_signed` when a
/// signing key is available, `unsigned` otherwise.
pub(super) fn signal_send(call: &CallArgs<'_>) -> Result<Value, String> {
    // #1718 — forward to the HTTP daemon for W-of-N federation fanout when a
    // forward URL is configured (mirrors `dispatch_memory_store`; vote c2fa96aa).
    if let Some(url) = call.federation_forward_url {
        return store::transport::forward_signal_send_to_http(url, call.arguments, call.mcp_client);
    }
    // #1752 — when an operator PreSignalSend hook is installed, enforce it
    // synchronously before sign+insert (Deny refuses; the in-process eval arms
    // in `handle_signal_send_with_hooks` apply the decision). Inert default:
    // no gate -> the thin `handle_signal_send`, byte-identical to pre-#1752.
    match PRE_SIGNAL_SEND_GATE.get() {
        Some(gate) => {
            let hooks = signal::SignalHooks {
                pre_signal_send: Some(Box::new(move |delta: &SignalDelta| {
                    pre_signal_send_decision(gate, delta)
                })),
                post_signal_ack: None,
            };
            handle_signal_send_with_hooks(call.conn, call.arguments, call.active_keypair, &hooks)
        }
        None => handle_signal_send(call.conn, call.arguments, call.active_keypair),
    }
}

/// v0.8.0 Pillar 1 (#1709) — dispatch for `memory_signal_ack`. #1714 — fires
/// `PostSignalAck` through the process hook bridge when an operator configured
/// the hook; inert (empty bundle, identical to `handle_signal_ack`) otherwise.
pub(super) fn signal_ack(call: &CallArgs<'_>) -> Result<Value, String> {
    // Inert path (no operator hook configured) takes the thin `handle_signal_ack`
    // — byte-identical to pre-#1714. Only when a sink is installed do we build
    // the hook bundle and route through the `_with_hooks` variant.
    match POST_SIGNAL_ACK_SINK.get().cloned() {
        Some(sink) => {
            let hooks = build_mcp_signal_hooks(Some(sink));
            handle_signal_ack_with_hooks(call.conn, call.arguments, call.mcp_client, &hooks)
        }
        None => handle_signal_ack(call.conn, call.arguments, call.mcp_client),
    }
}
