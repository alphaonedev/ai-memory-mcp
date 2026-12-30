// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP signal-ack observer and PreSignalSend synchronous enforcement hook bridges.

use super::governance_gates::{HOOK_BRIDGE_BUDGET, HOOK_BRIDGE_UNAVAILABLE_CODE};
use super::signal;

// ---------------------------------------------------------------------------
// #1714 (v0.8.0, P1) — MCP signal-ack → PostSignalAck hook bridge.
//
// The synchronous MCP stdio dispatch holds no `HookChain` handle, so no
// `HookEvent` fired from MCP operations. This wires the highest-value POST
// coordination event (`PostSignalAck`) through the existing #1729 `SignalHooks`
// plumbing to the async hook chain via a best-effort observer.
//
// INERT BY DEFAULT: the sink is installed by `run_mcp_server` ONLY when the
// operator has configured a `post_signal_ack` `[[hook]]`. Unset (the default)
// → `dispatch_memory_signal_ack` fires nothing, byte-identical to pre-#1714.
// POST-only: `PostSignalAck` is notify-class (the snapshot is read-only); a
// pre-event's deny/modify cannot ride an async observer (the op already
// returned) — `pre_signal_send` enforcement over MCP needs a synchronous
// in-dispatch chain and is tracked separately. Mirrors the serve-init-set /
// dispatch-read process-global pattern of `COLOR_ENABLED` + `AGE_PROJECTION_MODE`.
// ---------------------------------------------------------------------------

/// Process-global send-half of the `PostSignalAck` observer bridge (#1714).
/// `None` until [`run_mcp_server`] installs it for an operator-configured hook.
pub(super) static POST_SIGNAL_ACK_SINK: std::sync::OnceLock<
    tokio::sync::mpsc::UnboundedSender<serde_json::Value>,
> = std::sync::OnceLock::new();

/// #1714 — install the process `PostSignalAck` hook sink (first-writer-wins).
/// Called once by [`run_mcp_server`] when a `post_signal_ack` hook is configured.
pub(crate) fn set_post_signal_ack_sink(tx: tokio::sync::mpsc::UnboundedSender<serde_json::Value>) {
    let _ = POST_SIGNAL_ACK_SINK.set(tx);
}

// ---------------------------------------------------------------------------
// #1752 (v0.8.0, P1) — MCP memory_signal_send → PreSignalSend ENFORCEMENT gate.
//
// Unlike the #1714 PostSignalAck observer (async, notify-only — a post-event
// `Deny` is unactionable because the op already returned), PreSignalSend is a
// PRE/deny-capable event: its decision MUST be honored synchronously, before
// the signal is signed + inserted. The MCP stdio dispatch is synchronous (a
// `spawn_blocking` thread), so the gate fires the async `HookChain` inline via
// `crate::llm::block_on_local_bounded` (the multi-thread arm reuses the outer runtime
// via `block_in_place`; never a panicking `Handle::current().block_on`).
//
// INERT BY DEFAULT: installed by `run_mcp_server` ONLY when an operator
// `pre_signal_send` `[[hook]]` is configured; unset → `dispatch_memory_signal_send`
// takes the thin `handle_signal_send`, byte-identical to pre-#1752 (zero added
// cost on the send hot path). Design: 5-agent vote (memory `4d3ea1c5`).
// ---------------------------------------------------------------------------

/// #1752 — the process-global PreSignalSend enforcement gate: the configured
/// chain + its executor registry. `fire` needs `&mut` the registry, so it is
/// held behind a `tokio::sync::Mutex` (#3256 / CONCURRENCY-20: a `std::sync`
/// guard must never be held across `.await`. The HTTP create path also
/// consults the sibling pre-event gate on the multi-thread runtime).
/// `None` until [`run_mcp_server`] installs it.
pub(super) struct PreSignalSendGate {
    chain: std::sync::Arc<crate::hooks::HookChain>,
    registry: tokio::sync::Mutex<crate::hooks::ExecutorRegistry>,
}

pub(super) static PRE_SIGNAL_SEND_GATE: std::sync::OnceLock<PreSignalSendGate> =
    std::sync::OnceLock::new();

/// #1752 — install the process PreSignalSend gate (first-writer-wins). Called
/// once by [`run_mcp_server`] when a `pre_signal_send` hook is configured.
pub(super) fn set_pre_signal_send_gate(
    chain: std::sync::Arc<crate::hooks::HookChain>,
    registry: crate::hooks::ExecutorRegistry,
) {
    let _ = PRE_SIGNAL_SEND_GATE.set(PreSignalSendGate {
        chain,
        registry: tokio::sync::Mutex::new(registry),
    });
}

/// #1752 — map the async chain's [`crate::hooks::chain::ChainResult`] onto the
/// synchronous [`signal::SignalHookDecision`] the in-dispatch `pre_signal_send`
/// callback returns. `Deny` is the core enforcement; `AskUser` carries the
/// first queued prompt (the existing eval arm fail-closes it to a refusal on
/// the prompt-less stdio path). `ModifiedAllow` carries a `MemoryDelta`, which
/// has NO signal-shaped mapping, so the send proceeds unmodified with a WARN —
/// signal rewriting remains available via an in-process `pre_signal_send`
/// closure (the #1729 path), not the external memory-shaped chain.
pub(super) fn map_chain_result_to_signal_decision(
    cr: crate::hooks::chain::ChainResult,
) -> signal::SignalHookDecision {
    use crate::hooks::chain::ChainResult;
    match cr {
        ChainResult::Allow => signal::SignalHookDecision::Allow,
        ChainResult::Deny { reason, code } => signal::SignalHookDecision::Deny { reason, code },
        ChainResult::AskUser { queued } => {
            let (prompt, options, default) = queued.into_iter().next().map_or_else(
                || ("operator decision required".to_string(), Vec::new(), None),
                |p| (p.prompt, p.options, p.default),
            );
            signal::SignalHookDecision::AskUser {
                prompt,
                options,
                default,
            }
        }
        ChainResult::ModifiedAllow(_delta) => {
            tracing::warn!(
                target: "hooks",
                "PreSignalSend hook returned ModifiedAllow (a MemoryDelta) which has no \
                 signal-field mapping; proceeding unmodified. Use an in-process \
                 pre_signal_send hook to rewrite a signal."
            );
            signal::SignalHookDecision::Allow
        }
    }
}

/// #1752 — evaluate the installed PreSignalSend gate for one in-flight signal.
/// Fires the configured async `HookChain` synchronously (via `block_on_local_bounded`)
/// and maps the outcome. The registry is a `tokio::sync::Mutex` (#3256 /
/// CONCURRENCY-20): the guard is acquired with `.lock().await` inside the
/// bridged future so a `std::sync` lock is never held across `.await`.
#[deny(clippy::await_holding_lock)]
pub(super) fn pre_signal_send_decision(
    gate: &'static PreSignalSendGate,
    delta: &crate::hooks::events::SignalDelta,
) -> signal::SignalHookDecision {
    let payload = serde_json::to_value(delta).unwrap_or(serde_json::Value::Null);
    let fired = crate::llm::block_on_local_bounded(HOOK_BRIDGE_BUDGET, move || async move {
        let mut reg = gate.registry.lock().await;
        gate.chain
            .fire(crate::hooks::HookEvent::PreSignalSend, payload, &mut reg)
            .await
    });
    match fired {
        Ok(cr) => map_chain_result_to_signal_decision(cr),
        // #3140 — FAIL CLOSED. This is a deny-capable PRE gate: if the bridge
        // could not evaluate it, the operator's policy is UNKNOWN, and an
        // unknown policy on an enforcement gate is a refusal, not an allow.
        // Pre-#3140 this path could not even be reached — the bridge panicked
        // (killing the stdio worker) or hung forever.
        Err(e) => {
            tracing::error!(
                target: "hooks",
                error = %e,
                "PreSignalSend gate could not be evaluated; refusing the signal (fail-closed, #3140)"
            );
            signal::SignalHookDecision::Deny {
                reason: format!("pre_signal_send gate could not be evaluated: {e}"),
                code: HOOK_BRIDGE_UNAVAILABLE_CODE,
            }
        }
    }
}

/// #1714 — build the [`signal::SignalHooks`] bundle for an MCP signal-ack
/// dispatch. Pure over `sink` so the wiring is unit-testable without the
/// process global: `Some` installs a best-effort `post_signal_ack` callback
/// that serializes the read-only `SignalAck` snapshot and forwards it to the
/// observer bridge (never blocks the stdio loop); `None` yields an empty,
/// inert bundle.
pub(super) fn build_mcp_signal_hooks(
    sink: Option<tokio::sync::mpsc::UnboundedSender<serde_json::Value>>,
) -> signal::SignalHooks<'static> {
    match sink {
        Some(tx) => signal::SignalHooks {
            pre_signal_send: None,
            post_signal_ack: Some(Box::new(move |ack: &crate::hooks::events::SignalAck| {
                let payload = serde_json::to_value(ack).unwrap_or(serde_json::Value::Null);
                // Best-effort: a closed channel (observer thread gone) drops it.
                let _ = tx.send(payload);
            })),
        },
        None => signal::SignalHooks::empty(),
    }
}

#[cfg(test)]
#[path = "signal_hooks_tests.rs"]
mod tests;
