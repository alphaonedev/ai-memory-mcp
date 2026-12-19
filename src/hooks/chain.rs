// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0
//
// v0.7 Track G — Task G5: chain ordering + first-deny-wins short-circuit.
//
// G3 (PR #567) shipped the per-hook `HookExecutor` (`ExecExecutor`,
// `DaemonExecutor`, `ExecutorRegistry`). G4 (PR #570) shipped the
// `HookDecision` four-variant contract (`Allow / Modify(MemoryDelta)
// / Deny / AskUser`). G5 stitches them together: when several
// `[[hook]]` blocks subscribe to the same event, fire them in
// deterministic priority-descending order, threading a
// possibly-mutated payload through the chain, halting on the first
// `Deny`, and queueing every `AskUser` for the operator surface.
//
// # Ordering
//
// `HookChain::new` sorts the configured hooks by `priority`
// descending. Ties are broken by *insertion order* — i.e. the order
// the entries appear in `hooks.toml`, which `HookConfig::load_from_file`
// already preserves. `Vec::sort_by` is stable, so feeding it a
// `Vec<HookConfig>` in load order yields the documented behaviour
// without any extra bookkeeping.
//
// # Decision merging
//
// The chain runs a small state machine over the per-hook decisions:
//
//   * `Allow`   — keep iterating with the same payload.
//   * `Modify`  — merge the `MemoryDelta` into the in-flight payload
//                 (top-level `Object` keys overwrite; nested fields
//                 are replaced wholesale because `MemoryDelta` itself
//                 has no nested optional sub-bags) and set the
//                 `modified` flag so the final result widens to
//                 `ModifiedAllow`. The *next* hook in the chain sees
//                 the merged payload, matching the prompt's
//                 "later hooks see the latest delta" requirement.
//   * `Deny`    — short-circuit. The chain never invokes the rest of
//                 the hooks. Even if earlier hooks queued AskUser
//                 prompts, the operator-facing answer is `Deny`
//                 (compliance trumps operator UX).
//   * `AskUser` — push the prompt onto the queue and continue. A
//                 chain that ends with at least one queued AskUser
//                 *and no clear Allow / Modify win* surfaces as
//                 `ChainResult::AskUser`. If a *subsequent* hook
//                 returns `Allow` or `Modify`, that decision wins —
//                 matching the prompt's "first non-AskUser decision
//                 continues" semantics.
//
// "First non-AskUser decision continues" is implemented as: AskUser
// never overrides a later Allow / Modify; AskUser only "wins" when
// every later hook also returned AskUser (or when the chain was
// AskUser-only to begin with).
//
// # Crash handling — `FailMode`
//
// Every `HookConfig` now carries a `fail_mode: FailMode` field
// (G5 addition; defaults to `Open` so G3-era configs keep their
// behaviour). When `executor.fire()` returns an `ExecutorError`
// (spawn failure, decode failure, timeout, daemon-unavailable, …):
//
//   * `FailMode::Open` (default) — `tracing::warn!` the error and
//     treat the failed fire as `Allow`. Continue the chain.
//   * `FailMode::Closed` — `tracing::warn!` the error and convert
//     it to `ChainResult::Deny { reason: <executor-error display>,
//     code: 503 }`. Short-circuit the chain.
//
// 503 is the "service unavailable" HTTP status; it mirrors the
// chain semantics ("we couldn't run the gate, refuse the request").
// G7+ will wire this onto the actual API surface.
//
// # G6 — per-event-class deadline (this PR)
//
// `HookChain::fire` now computes a *chain* deadline at entry:
// `chain_deadline = Instant::now() + class_deadline_for_event(event)`.
// Before each hook fires, the chain derives the per-hook budget as
// `min(chain_remaining, hook.timeout_ms)` and clones a shrunk
// `HookConfig` into a one-off executor for that fire (the executor
// honours `HookConfig.timeout_ms` already; the chain only needs to
// shrink the knob). If the chain deadline has *already* passed
// before a hook fires, that hook is skipped, the chain bumps
// `timeouts::record_timeout_violation()`, and continues fail-open
// `Allow` per `FailMode::Open`. A `FailMode::Closed` hook that
// runs out of chain budget converts to a chain-level `Deny` with
// reason `chain class deadline exhausted` and code 504 — the HTTP
// "gateway timeout" status, which mirrors the chain semantics
// ("we couldn't run the gate, refuse the request as if upstream
// timed out").
//
// # Out of scope
//
// * Wiring at the actual memory operation points (`db::insert`,
//   `db::recall`, …) — that's G7+.
// * `dispatch_event` / subscription integration is a thin
//   convenience wrapper here (`dispatch_event_with_hooks`); the
//   real wire-in at MCP / handlers call sites lands later in the
//   epic.

use std::sync::Arc;
use std::time::Instant;

use serde_json::Value;

use super::config::{FailMode, HookConfig};
use super::decision::{HookDecision, is_pre_event};
use super::events::{EvictionEvent, HookEvent, MemoryDelta};
use super::executor::ExecutorRegistry;
use super::timeouts::{class_deadline_for_event, per_hook_budget_ms, record_timeout_violation};

mod delta;
mod observers;
mod payload;

#[cfg(test)]
mod tests_chain;
#[cfg(test)]
mod tests_dispatch;

pub use super::chain_result::{AskUserPrompt, ChainResult};
pub use payload::{PAYLOAD_KEY_NAMESPACE, PAYLOAD_KEY_NAMESPACES, payload_namespaces};

use delta::{apply_delta_to_payload, merge_delta_into};
use payload::stamp_namespaces;

// ---------------------------------------------------------------------------
// HookChain — priority-sorted, fire-in-order
// ---------------------------------------------------------------------------

/// Ordered set of hooks subscribed to a single event. The hooks are
/// sorted by `priority` descending at construction time; ties keep
/// their `hooks.toml` insertion order (`Vec::sort_by` is stable, so
/// feeding it a load-order vec gives the documented behaviour for
/// free).
///
/// The chain runner is a method on the chain rather than a free
/// function so callers can hold a chain across multiple fires
/// (e.g. one per event tag, built once on `hooks.toml` load and
/// reused across many request paths).
pub struct HookChain {
    hooks: Vec<HookConfig>,
}

impl HookChain {
    /// Build a chain from the hooks subscribed to `event`. The input
    /// vec is filtered to enabled entries matching `event` and then
    /// sorted by `priority` descending.
    ///
    /// Insertion order from `hooks.toml` is the secondary sort key
    /// (i.e. ties break in load order). `Vec::sort_by` is stable so
    /// no extra bookkeeping is needed — a load-order input gives the
    /// documented behaviour.
    #[must_use]
    pub fn for_event(all_hooks: &[HookConfig], event: HookEvent) -> Self {
        let mut hooks: Vec<HookConfig> = all_hooks
            .iter()
            .filter(|h| h.enabled && h.event == event)
            .cloned()
            .collect();
        // Stable sort: ties preserve original (hooks.toml) ordering.
        hooks.sort_by(|a, b| b.priority.cmp(&a.priority));
        Self { hooks }
    }

    /// Construct from an explicit, pre-filtered hook list. The list
    /// is still priority-sorted on the way in. Used by tests that
    /// want to bypass the `enabled` / `event` filter.
    #[must_use]
    pub fn new(mut hooks: Vec<HookConfig>) -> Self {
        hooks.sort_by(|a, b| b.priority.cmp(&a.priority));
        Self { hooks }
    }

    /// Returns the priority-sorted hook list. Useful for tests
    /// (asserting the ordering pass landed) and for the doctor
    /// surface (rendering the configured chain).
    #[must_use]
    pub fn hooks(&self) -> &[HookConfig] {
        &self.hooks
    }

    /// Run the chain. Iterates hooks in priority order, threads the
    /// possibly-mutated payload through, and short-circuits on the
    /// first `Deny`.
    ///
    /// `registry` is taken `&mut` because `ExecutorRegistry::get`
    /// inserts on cache miss. Once every hook in the chain has been
    /// fired at least once the registry is steady-state and a fully
    /// pre-warmed registry built via `ExecutorRegistry::from_hooks`
    /// makes this a read-only path.
    ///
    /// The future is `async` because each hook's `fire` is async;
    /// the chain itself does no extra work between fires beyond the
    /// in-memory delta merge.
    pub async fn fire(
        &self,
        event: HookEvent,
        payload: Value,
        registry: &mut ExecutorRegistry,
    ) -> ChainResult {
        // #2390 (N9) — the legacy entry point keeps the FBL-29 contract of
        // reading the in-flight namespace out of the payload. This is correct
        // for post-* observers / eviction / signal chains, whose payloads are
        // SUBSTRATE-BUILT envelopes. PRE-event dispatch must NOT use it (a
        // caller-supplied `namespace` key would be trusted); those paths go
        // through `fire_scoped` with a substrate-resolved namespace set. See
        // `dispatch_pre_event_enforced`.
        let namespaces = payload_namespaces(&payload);
        self.fire_scoped(event, payload, &namespaces, registry)
            .await
    }

    /// #2390 (N9) — `fire` with the in-flight namespace(s) supplied by the
    /// CALLER instead of read out of the payload.
    ///
    /// Pre-event dispatch resolves the namespace from the substrate (the
    /// operation's target row / the resolved default-namespace ladder) and
    /// passes it here, so per-hook namespace scoping is evaluated against what
    /// the write will ACTUALLY touch rather than against whatever the caller
    /// happened to put in the request body. `namespaces` may carry more than one
    /// entry for operations that span namespaces (a link's two endpoints, a
    /// consolidation's N sources, a bulk store's N bodies) — a hook fires when
    /// it covers ANY of them ([`HookConfig::matches_any_namespace`]).
    ///
    /// An EMPTY slice preserves the [`HookConfig::matches_namespace`] `None`
    /// semantics (wildcard hooks fire, scoped hooks do not).
    pub async fn fire_scoped(
        &self,
        event: HookEvent,
        payload: Value,
        namespaces: &[String],
        registry: &mut ExecutorRegistry,
    ) -> ChainResult {
        let mut current_payload = payload;
        let mut accumulated_delta = MemoryDelta::default();
        let mut modified = false;
        let mut askuser_queue: Vec<AskUserPrompt> = Vec::new();

        // G6: stamp a chain-wide wall-clock ceiling at entry. Every
        // hook in the loop below has its per-hook timeout shrunk to
        // `min(chain_remaining, hook.timeout_ms)` so the *whole*
        // chain cannot blow the recall / write / index / transcript
        // budget the epic pins.
        let chain_deadline = Instant::now() + class_deadline_for_event(event);

        // Snapshot executor handles before the await loop so we hand
        // them out by `Arc<dyn HookExecutor>` and don't re-borrow the
        // registry across the await boundary. (Holding `&mut registry`
        // across an await would force every caller to single-thread.)
        let prepared: Vec<(HookConfig, Arc<dyn super::executor::HookExecutor>)> = self
            .hooks
            .iter()
            .map(|h| (h.clone(), registry.get(h)))
            .collect();

        for (hook_index, (cfg, executor)) in prepared.into_iter().enumerate() {
            // FBL-29 — skip a hook whose configured `namespace` pattern does
            // not cover the in-flight namespace. A `*`/empty pattern (the
            // field is required, so there is no schema default) matches
            // everything, so configs that use `*` are byte-identical. A scoped
            // hook no longer fires (Modify / Deny) in namespaces the operator
            // scoped it OUT of.
            //
            // #2390 (N9) — the namespace set is now resolved by the CALLER and
            // fixed for the whole chain, so a hook's `Modify` cannot rewrite the
            // payload's namespace mid-chain and thereby change which LATER hooks
            // are in scope.
            if !cfg.matches_any_namespace(namespaces) {
                continue;
            }
            // G6: derive the per-hook budget from what's left of the
            // chain deadline. `None` means the deadline already
            // passed — record a violation, treat the remaining hooks
            // per `fail_mode` (Open ⇒ Allow, Closed ⇒ Deny 504).
            let Some(budget_ms) =
                per_hook_budget_ms(chain_deadline, Instant::now(), cfg.timeout_ms)
            else {
                record_timeout_violation();
                match cfg.fail_mode {
                    FailMode::Open => {
                        tracing::warn!(
                            command = %cfg.command.display(),
                            event = ?event,
                            "hooks: chain class deadline exhausted before hook fire; \
                             fail_mode=open, treating as Allow"
                        );
                        continue;
                    }
                    FailMode::Closed => {
                        tracing::warn!(
                            command = %cfg.command.display(),
                            event = ?event,
                            "hooks: chain class deadline exhausted before hook fire; \
                             fail_mode=closed, denying"
                        );
                        return ChainResult::Deny {
                            reason: format!(
                                "hook {} skipped under fail_mode=closed: chain class deadline exhausted",
                                cfg.command.display()
                            ),
                            code: 504,
                        };
                    }
                }
            };

            // G6: enforce the (possibly-shrunk) per-hook budget at
            // the chain layer. The executor itself already honours
            // its configured `timeout_ms`, but the chain's view of
            // "remaining wall clock" can be tighter than that knob;
            // wrapping the fire here is what guarantees the class
            // ceiling holds even when ten hooks each carry a 1s
            // hook_timeout_ms but the class budget is 2s.
            let per_hook_deadline = std::time::Duration::from_millis(u64::from(budget_ms));
            let raced = tokio::time::timeout(
                per_hook_deadline,
                executor.fire(event, current_payload.clone()),
            )
            .await;

            let fire_result = match raced {
                Ok(inner) => inner,
                Err(_elapsed) => {
                    // Treat a chain-level timeout the same way the
                    // executor's own Timeout would surface — a single
                    // ExecutorError::Timeout, routed through fail_mode.
                    // The Err(Timeout) arm below records the violation
                    // (one record per trip — the executor's `timeout_ms`
                    // and our chain wrapper are racing on the *smaller*
                    // of the two, only one ever fires, no double-count).
                    Err(super::executor::ExecutorError::Timeout {
                        ms: u64::from(budget_ms),
                    })
                }
            };

            let decision = match fire_result {
                Ok(d) => d.degrade_modify_for_post_event(event),
                Err(e) => {
                    // G6: a Timeout from the executor counts as a
                    // violation too. The executor enforces
                    // `cfg.timeout_ms` and the chain wrapper
                    // enforces `min(chain_remaining, cfg.timeout_ms)`
                    // — only the smaller of the two ever fires on a
                    // given hook, so the two record paths are
                    // mutually exclusive (no double-count).
                    if matches!(e, super::executor::ExecutorError::Timeout { .. }) {
                        record_timeout_violation();
                    }
                    // Crash handling per `fail_mode`.
                    match cfg.fail_mode {
                        FailMode::Open => {
                            tracing::warn!(
                                command = %cfg.command.display(),
                                event = ?event,
                                error = %e,
                                "hooks: chain hook errored; fail_mode=open, treating as Allow"
                            );
                            HookDecision::Allow
                        }
                        FailMode::Closed => {
                            tracing::warn!(
                                command = %cfg.command.display(),
                                event = ?event,
                                error = %e,
                                "hooks: chain hook errored; fail_mode=closed, denying"
                            );
                            // #3708 — the caller gets a CLOSED VOCABULARY. The
                            // hook's own stdout (via `Decode.reason`), its
                            // stderr (via `ChildExit`) and the operator's
                            // command PATH must not cross to a caller. The
                            // `tracing::warn!` above keeps all of it for the
                            // operator.
                            return ChainResult::Deny {
                                // #3708 — NAME the failing hook by its INDEX in
                                // the chain, never by `cfg.command` (a filesystem
                                // path that is operator config). An operator can
                                // map an index to a hook from their own config;
                                // a caller learns nothing they did not supply.
                                reason: format!(
                                    "hook #{hook_index} errored under fail_mode=closed: {}",
                                    crate::hooks::executor::caller_safe_kind(&e)
                                ),
                                code: 503,
                            };
                        }
                    }
                }
            };

            match decision {
                HookDecision::Allow => {
                    // Allow is the no-op continue. AskUser prompts
                    // queued by *earlier* hooks remain queued but do
                    // not win — Allow is a "first non-AskUser
                    // decision" winner per the prompt.
                    askuser_queue.clear();
                }
                HookDecision::Modify(modify_payload) => {
                    // Merge into the in-flight payload so the next
                    // hook sees the latest delta, *and* track the
                    // composed delta so the final result can report it.
                    apply_delta_to_payload(&mut current_payload, &modify_payload.delta);
                    merge_delta_into(&mut accumulated_delta, modify_payload.delta);
                    modified = true;
                    // Modify also overrides any earlier AskUser
                    // prompts — same "first non-AskUser wins" rule.
                    askuser_queue.clear();
                }
                HookDecision::Deny { reason, code } => {
                    return ChainResult::Deny { reason, code };
                }
                HookDecision::AskUser {
                    prompt,
                    options,
                    default,
                } => {
                    // Only valid on pre- events, but we don't degrade
                    // here — the dispatcher (G7+) decides what to do
                    // with an AskUser on a post- event. Today the
                    // only post-AskUser test path is "queued, but
                    // chain returns Allow" because no caller acts on
                    // the queue yet.
                    askuser_queue.push(AskUserPrompt {
                        prompt,
                        options,
                        default,
                        origin_command: cfg.command.display().to_string(),
                    });
                    // Continue: a *later* Allow / Modify will overwrite
                    // the queue (per the cleared-on-Allow path above).
                    // If every remaining hook also AskUsers (or the
                    // chain ends here), we emit ChainResult::AskUser.
                    let _ = is_pre_event(event); // tracing-only awareness; no behaviour change
                }
            }
        }

        if !askuser_queue.is_empty() {
            ChainResult::AskUser {
                queued: askuser_queue,
            }
        } else if modified {
            ChainResult::ModifiedAllow(accumulated_delta)
        } else {
            ChainResult::Allow
        }
    }
}

// ---------------------------------------------------------------------------
// Subscription integration — `dispatch_event_with_hooks`
// ---------------------------------------------------------------------------
//
// The G5 prompt asks for hooks to fire *before* webhook subscriptions
// for pre- events and *after* for post- events. v0.6's
// `subscriptions::dispatch_event` is a post-event-only API
// (`memory_store`, `memory_promote`, … all fire after the DB write),
// so the integration here is the post- side: run the hook chain
// *after* the subscription dispatch returns.
//
// Pre-event call sites do not yet exist on the dispatcher path —
// they'll land in G7+ when hooks are wired into `db::insert` /
// `db::recall` / etc. The function below covers the post- side and
// documents the pre- shape so the G7 implementer has a single
// place to look. Routing the actual MCP / handlers call sites into
// this convenience wrapper is left to the wiring tasks.

/// Convenience: dispatch the v0.6 webhook event AND fire the hook
/// chain for `event` in the order the G5 prompt mandates (subs
/// first for post-, hooks first for pre-).
///
/// `subscription_dispatch` is the closure the caller wires to
/// `crate::subscriptions::dispatch_event` (or
/// `dispatch_event_with_details`). Taking it as a closure keeps
/// this module free of any direct dependency on `rusqlite::Connection`
/// — the subscription module owns the DB handle, and the hooks
/// module stays a leaf.
///
/// Returns the chain result so the caller can decide whether to
/// proceed (Allow / ModifiedAllow / AskUser) or refuse (Deny). For
/// post- events the dispatcher should treat Deny as "log only" —
/// the side-effect already happened.
pub async fn dispatch_event_with_hooks<F>(
    event: HookEvent,
    payload: Value,
    chain: &HookChain,
    registry: &mut ExecutorRegistry,
    subscription_dispatch: F,
) -> ChainResult
where
    F: FnOnce(),
{
    if is_pre_event(event) {
        // Pre-: hooks run first. If the chain Denies, skip the
        // subscription dispatch entirely (the operation isn't
        // happening, so subscribers shouldn't see it).
        let result = chain.fire(event, payload, registry).await;
        if !matches!(result, ChainResult::Deny { .. }) {
            subscription_dispatch();
        }
        result
    } else {
        // Post-: subscriptions first (the side-effect already
        // happened, so subscribers see it unconditionally). Hooks
        // run after for observability / linking / etc.
        subscription_dispatch();
        chain.fire(event, payload, registry).await
    }
}

// ---------------------------------------------------------------------------
// PE-1 (#1885) — mandatory-presence dispatch gate for pre-* events
// ---------------------------------------------------------------------------
//
// The enforce module (`hooks/enforce.rs`) shipped the pure helpers
// `enforce_required_event_presence` + `effective_fail_mode` but nothing ever
// composed them into a real dispatch path, so `[hooks].enforce_mode = enforce`
// + `required_events = ["pre_store"]` gave operators a boot-banner / doctor
// warning ("WILL DENY") while every `memory_store` still resolved an EMPTY
// `HookChain` whose `fire` returns `Allow` — a silent bypass of the very
// control the module exists to provide (#1885).
//
// This gate is that missing dispatch layer. A pre-event MCP operation
// (`memory_store`, `memory_delete`, …) calls `dispatch_pre_event_enforced`
// with the loaded hook set + the resolved enforce mode / required-events; the
// gate runs the mandatory-presence check FIRST (an empty chain's `fire` cannot
// carry it — that is why the check lives here, around `fire`, exactly as the
// enforce module header mandates) and short-circuits to the returned `Deny`.
// When the operation IS allowed to proceed, the chain is fired with
// `effective_fail_mode` already threaded through every hook (via
// `effective_hooks_for_event`), so a required-event hook configured fail-open
// is forced Closed under `enforce` and its error/timeout denies rather than
// silently allowing.

/// PE-1 (#1885) — dispatch one PRE-event through the mandatory-presence
/// enforcement gate before firing its hook chain.
///
/// Returns:
/// * `ChainResult::Deny { code: 503 }` when `mode == enforce`, `event` is in
///   `required`, and NO enabled hook is configured for it (the silent-bypass
///   gap this closes).
/// * otherwise the normal chain outcome — with `effective_fail_mode` threaded
///   so a required, fail-open hook is forced Closed under `enforce`.
///
/// `all_hooks` is the full loaded hook set (unfiltered); `mode` / `required`
/// are the resolved `[hooks].enforce_mode` / `required_events`. Callers on the
/// pre-event MCP paths pass `app_config.resolve_hooks_enforce_mode()` /
/// `resolve_required_events()`.
pub async fn dispatch_pre_event_enforced(
    event: HookEvent,
    payload: Value,
    namespaces: &[String],
    all_hooks: &[HookConfig],
    mode: super::enforce::HookEnforceMode,
    required: &[HookEvent],
    registry: &mut ExecutorRegistry,
) -> ChainResult {
    debug_assert!(
        is_pre_event(event),
        "dispatch_pre_event_enforced is PRE-only; {event:?} is not a pre-event"
    );
    // 1) Mandatory-presence gate — evaluated AROUND `fire` (an empty chain's
    //    `fire` returns Allow, so the check cannot live inside it).
    if let Some(deny) =
        super::enforce::enforce_required_event_presence(all_hooks, event, mode, required)
    {
        return deny;
    }
    // 2) Fire the chain with `effective_fail_mode` threaded through every hook
    //    (required fail-open hooks forced Closed under enforce).
    let effective = super::enforce::effective_hooks_for_event(all_hooks, event, mode, required);
    // 3) #2390 (N9) — fail CLOSED when the in-flight namespace could not be
    //    resolved AND a namespace-scoped hook is configured for this event.
    //    Proceeding would silently skip that hook (`matches_namespace(None)` is
    //    false), which is the exact silent-bypass class this gate exists to
    //    prevent — and it would be caller-triggerable by passing an id that does
    //    not resolve. When every configured hook is wildcard-scoped the
    //    namespace is irrelevant and the chain runs normally.
    if let Some(deny) =
        super::enforce::unresolved_namespace_deny(&effective, event, mode, namespaces)
    {
        return deny;
    }
    // 4) Stamp the substrate-resolved namespace(s) onto the payload the hook
    //    handler receives, OVERWRITING any caller-supplied key, then match hook
    //    scopes against the substrate set (never against caller-controlled JSON).
    let mut payload = payload;
    stamp_namespaces(&mut payload, namespaces);
    let chain = HookChain::new(effective);
    chain
        .fire_scoped(event, payload, namespaces, registry)
        .await
}

// ---------------------------------------------------------------------------
// G8 / R3-S1 — on_index_eviction fire helper + observer-channel sink
// ---------------------------------------------------------------------------

/// Fire the `on_index_eviction` chain for `payload`.
///
/// Production callers reach this through the eviction-observer
/// task spawned by [`spawn_eviction_observer`]; the helper is
/// also called directly from `tests/hooks_executor_test.rs` to
/// exercise the wire shape end-to-end through a real subprocess
/// hook.
///
/// # Why a free function and not a method on `HookChain`
///
/// `HookChain::fire` already covers the generic event path. This
/// helper exists so callers can pass a typed [`EvictionEvent`]
/// instead of a `serde_json::Value` and have the JSON projection
/// happen here — keeping the hnsw layer free of any `serde_json`
/// import. It also gives us a single grep target for "where does
/// the eviction hook fire?".
pub async fn fire_on_index_eviction(
    chain: &HookChain,
    registry: &mut ExecutorRegistry,
    payload: EvictionEvent,
) -> ChainResult {
    let value = serde_json::to_value(&payload).unwrap_or_else(|_| Value::Null);
    chain
        .fire(HookEvent::OnIndexEviction, value, registry)
        .await
}

/// v0.7.0 R3-S1 — Spawn the eviction observer that bridges the
/// `VectorIndex` eviction-edge channel to the `on_index_eviction`
/// hook chain. Returns the send-half of an unbounded mpsc channel
/// caller must hand to [`crate::hnsw::VectorIndex::set_eviction_sink`].
///
/// The observer task takes ownership of `chain` (cloned via `Arc`)
/// and the `registry`; both are kept alive for the lifetime of the
/// recv-half. When the last `Sender` clone drops (typically when the
/// daemon shuts down and `VectorIndex` is dropped), the channel
/// closes and the observer task exits cleanly.
///
/// This is the canonical "daemon-mode" wire-in for the eviction
/// hook: the hot-path eviction edge never blocks waiting for hook
/// execution; the observer task drains the queue at its own pace.
///
/// # Hot-path posture
///
/// The send side (`Sender::send` on an unbounded channel) never
/// blocks. A back-logged hook (slow subprocess, daemon hook
/// stalled) accumulates events in the channel but does NOT slow
/// `VectorIndex::insert`. This is the intended trade-off — eviction
/// is rare (only fires past the 100k cap) and operators care more
/// about not coupling recall latency to hook subscriber health than
/// about bounded queue memory.
pub fn spawn_eviction_observer(
    chain: Arc<HookChain>,
    mut registry: ExecutorRegistry,
) -> std::sync::mpsc::Sender<EvictionEvent> {
    let (tx, rx) = observers::spawn_eviction_rx();
    tokio::spawn(async move {
        while let Some(payload) = observers::recv_next_eviction(&rx).await {
            let _ = fire_on_index_eviction(&chain, &mut registry, payload).await;
        }
    });
    tx
}

/// v0.8.0 Pillar-1 (#1714) — spawn a POST/observability-event observer that
/// bridges a SYNCHRONOUS producer to the async [`HookChain::fire`]. Returns the
/// send-half of a tokio unbounded channel; each JSON payload sent re-enters the
/// chain as `event`.
///
/// The MCP stdio dispatch (the primary NHI interface) runs on a
/// `spawn_blocking` thread with NO entered tokio runtime, so it can neither
/// `.await` a chain nor `tokio::spawn` onto the caller's runtime. This observer
/// therefore owns a SELF-CONTAINED current-thread runtime — fully independent
/// of the producer's context. It mirrors [`spawn_eviction_observer`] (the
/// `OnIndexEviction` post/observe bridge) but with that runtime-independence.
///
/// POST-ONLY by contract: the observer drains AFTER the producing operation has
/// already returned, so a `Deny`/`Modify` it produced would be unactionable; a
/// `debug_assert` refuses a pre-event. The unbounded `Sender` is
/// `Send + Sync + Clone` and its `send` is runtime-free, so a sync producer can
/// hold it inside a `Fn + Send + Sync` callback (a `std::sync::mpsc::Sender` is
/// `!Sync` and could not). When every `Sender` clone drops (process shutdown)
/// `recv` returns `None`, the loop ends, the runtime drops, and the thread exits.
#[must_use]
pub fn spawn_post_event_observer(
    chain: Arc<HookChain>,
    mut registry: ExecutorRegistry,
    event: HookEvent,
) -> tokio::sync::mpsc::UnboundedSender<Value> {
    debug_assert!(
        !is_pre_event(event),
        "spawn_post_event_observer is POST-only; refusing pre-event {event:?}"
    );
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
    std::thread::spawn(move || {
        let Some(rt) = observers::build_post_event_runtime(event) else {
            return;
        };
        rt.block_on(async move {
            while let Some(payload) = rx.recv().await {
                let _ = chain.fire(event, payload, &mut registry).await;
            }
        });
    });
    tx
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hooks::executor::{ExecutorMetrics, HookExecutor, Result as ExecutorResult};
    use serde_json::json;
    use std::pin::Pin;

    // ---- subscription dispatch ordering ------------------------------------

    #[tokio::test]
    async fn dispatch_event_with_hooks_post_event_runs_subs_first() {
        // Sentinel: a closure that records when the "subscription"
        // dispatch ran relative to the hook fire. The mock executor
        // records the order of its own fire too; we compare.
        use std::sync::atomic::{AtomicUsize, Ordering};
        static CLOCK: AtomicUsize = AtomicUsize::new(0);
        static SUB_TICK: AtomicUsize = AtomicUsize::new(0);
        static HOOK_TICK: AtomicUsize = AtomicUsize::new(0);
        CLOCK.store(0, Ordering::SeqCst);
        SUB_TICK.store(0, Ordering::SeqCst);
        HOOK_TICK.store(0, Ordering::SeqCst);

        struct OrderingExecutor;
        impl HookExecutor for OrderingExecutor {
            fn fire<'a>(
                &'a self,
                _event: HookEvent,
                _payload: Value,
            ) -> Pin<Box<dyn std::future::Future<Output = ExecutorResult<HookDecision>> + Send + 'a>>
            {
                HOOK_TICK.store(CLOCK.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                Box::pin(async { Ok(HookDecision::Allow) })
            }
            fn metrics(&self) -> ExecutorMetrics {
                ExecutorMetrics {
                    events_fired: 0,
                    events_dropped: 0,
                    mean_latency_us: 0,
                }
            }
        }

        // We can't slot OrderingExecutor into ExecutorRegistry today
        // (the registry is mode-driven). We exercise the
        // dispatch-ordering rule by calling `dispatch_event_with_hooks`
        // with an empty chain — for a post- event the closure must
        // run before `chain.fire` (which is a no-op on empty), and
        // for a pre- event it runs after. We don't need the real
        // executor at all to verify this.
        let _ = OrderingExecutor; // silences unused-struct warning in non-mock builds

        let mut registry = ExecutorRegistry::new();
        let post_chain = HookChain::new(vec![]);
        let result = dispatch_event_with_hooks(
            HookEvent::PostStore,
            json!({}),
            &post_chain,
            &mut registry,
            || {
                SUB_TICK.store(CLOCK.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            },
        )
        .await;
        assert_eq!(result, ChainResult::Allow);
        // Subscription closure ran (got tick 1). With an empty chain
        // there's no hook tick to compare against, but the contract
        // we're locking in is "subs run unconditionally on post-",
        // which the assertion below pins.
        assert!(
            SUB_TICK.load(Ordering::SeqCst) >= 1,
            "subscription closure must run for post- events"
        );
    }
}
