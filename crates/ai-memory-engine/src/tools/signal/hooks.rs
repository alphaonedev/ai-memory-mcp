// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Sync hook decision and callback bundle for `memory_signal_*` handlers.

use crate::hooks::events::{SignalAck, SignalDelta};

/// v0.8.0 Pillar-1 (#1709 / #1729) — substrate-level decision returned by a
/// `pre_signal_send` hook callback. Mirrors [`crate::hooks::HookDecision`]:
/// `Allow` (proceed unchanged), `Modify` (rewrite the in-flight signal from
/// the returned [`SignalDelta`] before it is signed + persisted), `Deny`
/// (refuse the signal — no sign, no insert), or `AskUser`.
///
/// On this **synchronous** in-substrate path (the MCP stdio loop has no
/// tokio runtime — see `daemon_runtime::run`), `AskUser` is resolved
/// **fail-closed** to a refusal carrying the prompt as the reason; the
/// interactive operator-prompt resolution is the async wire-level
/// [`crate::hooks::HookChain`]'s concern (the broader MCP-dispatch hook
/// gap is tracked by #1714). This mirrors how [`ReflectHookDecision`] on
/// the same sync substrate path exposed only the control-flow-affecting
/// outcomes.
///
/// [`ReflectHookDecision`]: crate::storage::reflect::ReflectHookDecision
//
// `dead_code`-allowed like the sibling Pillar-1 surfaces (`SignalAckRequest`):
// the variants are constructed by hook-callback authors — the #1729 tests
// today and the daemon wire-chain bridge (#1714) tomorrow — not by the
// substrate handlers, which only match on them.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum SignalHookDecision {
    /// Proceed with the (possibly already-modified) signal unchanged.
    Allow,
    /// Rewrite the in-flight signal's mutable fields from this delta
    /// before signing + insert.
    Modify(Box<SignalDelta>),
    /// Refuse the signal. `reason` surfaces to the caller; `code` is an
    /// HTTP-style integer for the API surface.
    Deny { reason: String, code: i32 },
    /// Pause for operator input. Resolved fail-closed to a refusal on the
    /// sync substrate path (see the enum docs).
    AskUser {
        prompt: String,
        options: Vec<String>,
        default: Option<String>,
    },
}

/// v0.8.0 Pillar-1 (#1709 / #1729) — optional in-substrate hook callbacks
/// fired by [`handle_signal_send_with_hooks`] / [`handle_signal_ack_with_hooks`].
/// Bundled so the handler signatures stay compact and future callbacks land
/// without churning callers. Both callbacks are `Option`; when `None` the
/// handlers behave identically to the unhooked thin entry points
/// [`handle_signal_send`] / [`handle_signal_ack`].
///
/// This is the sync-callback analogue of [`crate::storage::reflect::ReflectHooks`]:
/// the signal handlers are synchronous (`rusqlite::Connection`) and run on the
/// MCP stdio loop's `spawn_blocking` thread with no tokio runtime, so the
/// async wire-level [`crate::hooks::HookChain`] cannot be `.await`-ed here. The
/// daemon layer (where an async runtime exists) is responsible for bridging a
/// configured chain into these callbacks (#1714).
///
/// [`handle_signal_send`]: crate::signal::handle_signal_send
/// [`handle_signal_send_with_hooks`]: crate::signal::handle_signal_send_with_hooks
/// [`handle_signal_ack`]: crate::signal::handle_signal_ack
/// [`handle_signal_ack_with_hooks`]: crate::signal::handle_signal_ack_with_hooks
pub struct SignalHooks<'a> {
    /// Fired BEFORE the signal is signed + inserted. Receives the
    /// rewritable in-flight [`SignalDelta`]; returns a
    /// [`SignalHookDecision`] (`Deny`/`AskUser` refuse the send,
    /// `Modify` rewrites the delta).
    #[allow(clippy::type_complexity)]
    pub pre_signal_send: Option<Box<dyn Fn(&SignalDelta) -> SignalHookDecision + Send + Sync + 'a>>,
    /// Fired AFTER the ack stamp commits. Notify-class — receives a
    /// read-only [`SignalAck`] snapshot; the return value is ignored.
    #[allow(clippy::type_complexity)]
    pub post_signal_ack: Option<Box<dyn Fn(&SignalAck) + Send + Sync + 'a>>,
}

impl<'a> SignalHooks<'a> {
    /// Empty bundle — both callbacks `None`. Used by the thin
    /// [`handle_signal_send`] / [`handle_signal_ack`] entry points so
    /// existing callers stay byte-identical.
    ///
    /// [`handle_signal_send`]: crate::signal::handle_signal_send
    /// [`handle_signal_ack`]: crate::signal::handle_signal_ack
    #[must_use]
    pub fn empty() -> Self {
        Self {
            pre_signal_send: None,
            post_signal_ack: None,
        }
    }
}

impl<'a> Default for SignalHooks<'a> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<'a> std::fmt::Debug for SignalHooks<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignalHooks")
            .field(
                "pre_signal_send",
                &self.pre_signal_send.as_ref().map(|_| "<fn>"),
            )
            .field(
                "post_signal_ack",
                &self.post_signal_ack.as_ref().map(|_| "<fn>"),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_hooks_default_and_decision_variants_cov() {
        let h = SignalHooks::default();
        assert!(h.pre_signal_send.is_none());
        assert!(h.post_signal_ack.is_none());
        assert!(format!("{h:?}").contains("SignalHooks"));
        let d_allow = SignalHookDecision::Allow;
        let d_deny = SignalHookDecision::Deny {
            reason: "no".into(),
            code: 403,
        };
        let d_ask = SignalHookDecision::AskUser {
            prompt: "ok?".into(),
            options: vec!["y".into()],
            default: Some("y".into()),
        };
        assert!(format!("{d_allow:?}").contains("Allow"));
        assert!(format!("{:?}", d_deny.clone()).contains("403"));
        assert!(format!("{:?}", d_ask.clone()).contains("ok?"));
    }
}
