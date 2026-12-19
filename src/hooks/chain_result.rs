// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Hook chain outcome types shared between [`super::chain`] and [`super::enforce`].
//!
//! Leaf submodule extracted from `src/hooks/chain.rs` so `enforce` can return
//! [`ChainResult`] while `chain` delegates pre-event enforcement to `enforce`
//! with a strictly acyclic dependency graph (`chain -> enforce -> chain_result`).
//! Both types remain re-exported at `crate::hooks::chain::*` and `crate::hooks::*`.

use super::events::MemoryDelta;

// ---------------------------------------------------------------------------
// AskUserPrompt — operator-surface queue entry
// ---------------------------------------------------------------------------

/// One queued operator prompt. The chain runner accumulates these
/// when hooks return `HookDecision::AskUser` and the chain doesn't
/// terminate in `Deny` / clear `Allow`. The G7+ wiring layer will
/// fan these out to the operator surface (CLI / MCP / HTTP) and
/// resume the chain on the human's choice.
///
/// We keep this distinct from `HookDecision::AskUser` so the queue
/// representation can grow (correlation ids, hook origin tags, …)
/// without churning the wire-format enum the executor parses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskUserPrompt {
    /// The text shown to the operator. Verbatim from the hook's
    /// `prompt` field.
    pub prompt: String,
    /// The selectable options, in the order the hook listed them.
    pub options: Vec<String>,
    /// Optional default; the runner falls back to this on operator
    /// timeout.
    pub default: Option<String>,
    /// Path of the hook that queued the prompt. Lets the operator
    /// surface display "why am I being asked this?".
    pub origin_command: String,
}

// ---------------------------------------------------------------------------
// ChainResult — the outcome of running an entire chain
// ---------------------------------------------------------------------------

/// What the chain runner reports back to the dispatcher. Mirrors
/// `HookDecision`'s shape but at chain granularity:
///
///   * [`ChainResult::Allow`] — every hook in the chain returned
///     `Allow` (or the chain was empty).
///   * [`ChainResult::ModifiedAllow`] — at least one hook returned
///     `Modify`; the final merged delta is reported.
///   * [`ChainResult::Deny`] — a hook returned `Deny` (or a hook
///     errored under `FailMode::Closed`); the chain short-circuited.
///   * [`ChainResult::AskUser`] — the chain finished with at least
///     one queued operator prompt and no clear Allow / Modify win.
///
/// `Modify` is not a chain-level outcome on its own — every chain
/// either *also* finishes Allow (`ModifiedAllow`) or short-circuits
/// on `Deny`. The dispatcher applies the cumulative delta exactly
/// once when the chain returns `ModifiedAllow`.
///
/// #969 — `PartialEq` is now `derive`-able because `MemoryDelta`
/// derives `PartialEq` (see `hooks/events.rs`). Pre-#969 we
/// hand-rolled equality routed through `serde_json::to_value(...)`
/// on the (mistaken) premise that `serde_json::Value` was not
/// `PartialEq` — it IS. `MemoryDelta`'s `Option<f64>` blocks
/// `derive(Eq)` (f64 has only `PartialEq`) but not
/// `derive(PartialEq)`. The historical wrap-and-compare is gone.
#[derive(Debug, Clone, PartialEq)]
pub enum ChainResult {
    Allow,
    ModifiedAllow(MemoryDelta),
    Deny { reason: String, code: i32 },
    AskUser { queued: Vec<AskUserPrompt> },
}
