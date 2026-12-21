// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP pre-event and pre-governance-decision mandatory hook enforcement gates.

use serde_json::Value;

use super::param_names;

/// v1.0.0 #3140 — wall-clock budget for driving an async hook chain from the
/// synchronous MCP stdio dispatch.
///
/// The chain enforces its own per-event class deadline (max 5 s, see
/// `crate::hooks::timeouts`), so this is a bridge-level backstop with >10x
/// headroom: it can only fire when the bridge itself failed to advance the
/// future, never when a chain is merely slow.
pub(super) const HOOK_BRIDGE_BUDGET: std::time::Duration = std::time::Duration::from_mins(1);

/// v1.0.0 #3140 — HTTP-style code reported when a deny-capable gate could not
/// be EVALUATED (bridge budget exceeded, ephemeral runtime unbuildable under
/// fd/memory exhaustion, hook task panicked).
///
/// 503 matches what `hooks::chain` already reports for an executor-level
/// failure under `fail_mode=closed`. An enforcement gate that cannot run must
/// refuse, never wave the operation through: an unevaluated gate is not an
/// allow.
pub(super) const HOOK_BRIDGE_UNAVAILABLE_CODE: i32 = 503;

// ---------------------------------------------------------------------------
// #1885 (critical) — MCP PRE-event mandatory-hook-presence ENFORCEMENT gate.
//
// `hooks/enforce.rs` shipped the pure helpers and cluster A added
// `chain::dispatch_pre_event_enforced` (presence-gate → short-circuit Deny →
// fire with `effective_fail_mode` threaded), but NO production call site
// consulted it: `[hooks].enforce_mode = enforce` + `required_events =
// ["pre_store"]` gave a boot-banner / `doctor --hooks` "WILL DENY" warning while
// every `memory_store` still resolved an EMPTY chain whose `fire` returned Allow
// — a silent bypass of the very control the module exists to provide.
//
// This gate is that missing dispatch layer for the MCP write surface. It mirrors
// the #1752 PreSignalSend install/consult pattern: `run_mcp_server` resolves the
// enforce mode + required events from config and installs the gate (ONLY when
// enforce is active AND a required event is declared — default off = never
// installed = inert), and every eligible pre-event handler consults it BEFORE
// the op commits, returning the 503 Deny on short-circuit. The async chain fires
// synchronously via `block_on_local_bounded` (the sync stdio dispatch cannot `.await`).
// ---------------------------------------------------------------------------

/// #1885 — the process-global pre-event enforcement gate: the full loaded hook
/// set + resolved `[hooks].enforce_mode` / `required_events`, plus an
/// `ExecutorRegistry` behind a `tokio::sync::Mutex` (#3256 / CONCURRENCY-20:
/// `consult_pre_event_gate` is reached from HTTP handlers on the multi-thread
/// runtime, so a `std::sync` guard held across `chain.fire(..).await` would
/// block other workers for the whole evaluation). `None` until
/// [`run_mcp_server`] installs it.
struct PreEventEnforceGate {
    all_hooks: Vec<crate::hooks::config::HookConfig>,
    mode: crate::hooks::HookEnforceMode,
    required: Vec<crate::hooks::HookEvent>,
    registry: tokio::sync::Mutex<crate::hooks::ExecutorRegistry>,
}

static PRE_EVENT_ENFORCE_GATE: std::sync::OnceLock<PreEventEnforceGate> =
    std::sync::OnceLock::new();

/// #1885 — install the process pre-event enforcement gate (first-writer-wins).
/// Called once by [`run_mcp_server`] when enforce is active with declared
/// required events.
pub(super) fn set_pre_event_enforce_gate(
    all_hooks: Vec<crate::hooks::config::HookConfig>,
    mode: crate::hooks::HookEnforceMode,
    required: Vec<crate::hooks::HookEvent>,
    registry: crate::hooks::ExecutorRegistry,
) {
    crate::store::sal_hooks::set_pre_gov_decision_hook(|ns, act, aid, mid| {
        consult_pre_governance_decision_gate(ns, act, aid, mid).map_err(String::into_boxed_str)
    });
    let _ = PRE_EVENT_ENFORCE_GATE.set(PreEventEnforceGate {
        all_hooks,
        mode,
        required,
        registry: tokio::sync::Mutex::new(registry),
    });
}

/// #1885 — consult the installed pre-event enforcement gate for `event` BEFORE
/// the MCP operation commits, via `dispatch_pre_event_enforced`.
///
/// Returns `Err(reason)` — a stringified 503 Deny that refuses the operation —
/// when `mode == enforce`, `event` is in `required`, and NO enabled hook is
/// configured for it (the silent-bypass gap #1885 closes), or when a present
/// required hook fails closed. `Ok(())` means proceed. INERT (`Ok`) when no gate
/// is installed (the default enforce-off deployment), so callers consult
/// unconditionally at zero added cost beyond one `OnceLock` load.
#[deny(clippy::await_holding_lock)]
pub(crate) fn consult_pre_event_gate(
    event: crate::hooks::HookEvent,
    namespaces: Vec<String>,
    payload: Value,
) -> Result<(), String> {
    let Some(gate) = PRE_EVENT_ENFORCE_GATE.get() else {
        return Ok(());
    };
    let fired = crate::llm::block_on_local_bounded(HOOK_BRIDGE_BUDGET, move || async move {
        let mut reg = gate.registry.lock().await;
        crate::hooks::dispatch_pre_event_enforced(
            event,
            payload,
            &namespaces,
            &gate.all_hooks,
            gate.mode,
            &gate.required,
            &mut reg,
        )
        .await
    });
    // #3140 — FAIL CLOSED: a gate that could not be EVALUATED refuses. Pre-fix
    // the bridge panicked (killing the request task mid-write) or hung.
    let cr = match fired {
        Ok(cr) => cr,
        Err(e) => {
            tracing::error!(
                target: "hooks",
                error = %e,
                "pre-event enforcement gate could not be evaluated; refusing (fail-closed, #3140)"
            );
            return Err(format!(
                "refused by hooks.enforce gate (code {HOOK_BRIDGE_UNAVAILABLE_CODE}): \
                 gate could not be evaluated: {e}"
            ));
        }
    };
    use crate::hooks::chain::ChainResult;
    match cr {
        ChainResult::Allow => Ok(()),
        // v1.0.0 #2427 — the memory-shaped `MemoryDelta` has NO store-rewrite
        // mapping on this path, so the hook's rewrite is NOT APPLIED and the
        // ORIGINAL content is what persists. That was already true before
        // this WARN existed; what was missing is any way for the operator to
        // learn it. `HookDecision::Modify` is part of the public
        // `#[serde(tag = "action")]` hook wire vocabulary
        // (`src/hooks/decision.rs`), so a redaction / normalization /
        // policy-rewrite hook written against a pre-event gate was accepted
        // and silently evaporated — a declared control surface that does
        // nothing (#1885 / #2233 class). Brings this arm to the same
        // disposition the #1752 `PreSignalSend` path already applies four
        // lines away in `map_chain_result_to_signal_decision`.
        ChainResult::ModifiedAllow(_delta) => {
            tracing::warn!(
                target: "hooks",
                event = ?event,
                "pre-event hook returned ModifiedAllow (a MemoryDelta) which has no \
                 store-rewrite mapping on this path; the delta was NOT applied and the \
                 original content proceeds unmodified. Use an in-process pre_store hook \
                 to rewrite a memory."
            );
            Ok(())
        }
        // The enforcement refusal (or a fail-closed required hook error). The
        // `reason` already names the event + mode (see
        // `enforce_required_event_presence`).
        ChainResult::Deny { reason, code } => Err(format!(
            "refused by hooks.enforce gate (code {code}): {reason}"
        )),
        // No operator-prompt channel on the sync stdio path → fail closed.
        ChainResult::AskUser { .. } => Err("pending operator decision: hooks.enforce \
             pre-event hook returned AskUser, which has no prompt channel on the MCP \
             stdio path → refused (fail-closed)"
            .to_string()),
    }
}

/// #2390 (N9) — is the pre-event enforcement gate installed in this process?
///
/// The gate installs ONLY when `[hooks].enforce_mode != off` AND
/// `required_events` is non-empty (see [`run_mcp_server`] and the `serve`
/// bootstrap), so this is `false` for the overwhelming majority of deployments.
/// Dispatch sites whose namespace resolution needs a DB read gate that read
/// behind this predicate, keeping the default (gate-not-installed) write path at
/// ZERO added cost — one `OnceLock` load.
#[must_use]
pub fn pre_event_gate_installed() -> bool {
    PRE_EVENT_ENFORCE_GATE.get().is_some()
}

/// #2390 (N9) — resolve the namespace(s) of `ids` for pre-event hook scoping on
/// the MCP surface (structurally sqlite-only, #1675/n24).
///
/// Uses the SAME prefix-capable resolution the write handlers use
/// ([`crate::db::resolve_id`]) so a caller passing a legitimate id PREFIX
/// resolves identically at the gate and at the write — otherwise the gate would
/// see "unknown namespace" for a request the handler happily commits, which is
/// precisely the skew #2390 closes.
///
/// Returns de-duplicated namespaces, empty when nothing resolves;
/// `dispatch_pre_event_enforced` turns empty into a fail-closed refusal when a
/// namespace-scoped hook is configured for the event.
pub(crate) fn namespaces_for_ids(conn: &rusqlite::Connection, ids: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for id in ids {
        if let Ok(Some(mem)) = crate::db::resolve_id(conn, id)
            && !out.contains(&mem.namespace)
        {
            out.push(mem.namespace);
        }
    }
    out
}

/// #2390 (N9) — collect the string values of `key` from an MCP argument object,
/// accepting either a scalar string or an array of strings.
///
/// `memory_delete` / `memory_promote` take a single `id`; `memory_consolidate` /
/// `memory_reflect` take `ids` / `source_ids` arrays. One helper keeps the
/// dispatch arms uniform.
pub(crate) fn arg_id_list(arguments: &Value, key: &str) -> Vec<String> {
    match arguments.get(key) {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// #2390 (N9) — resolve the pre-event scoping namespaces from one or more
/// memory-id arguments, doing the DB read ONLY when the gate is installed.
///
/// `keys` names the argument(s) carrying the ids (`id`, `ids`, `source_ids`, or
/// `source_id` + `target_id` for a link — a link's BOTH endpoints contribute, so
/// a hook scoped to either endpoint's namespace fires; anchoring on the source
/// alone would let a caller choose which guard hook runs by swapping the two).
pub(crate) fn pre_event_namespaces_for_arg_ids(
    conn: &rusqlite::Connection,
    arguments: &Value,
    keys: &[&str],
) -> Vec<String> {
    if !pre_event_gate_installed() {
        return Vec::new();
    }
    let ids: Vec<String> = keys
        .iter()
        .flat_map(|k| arg_id_list(arguments, k))
        .collect();
    namespaces_for_ids(conn, &ids)
}

/// #2390 (N9) — push `ns` onto `out` when non-blank and not already present.
fn push_ns(out: &mut Vec<String>, ns: String) {
    if !ns.trim().is_empty() && !out.contains(&ns) {
        out.push(ns);
    }
}

/// #2390 (N9) — pre-event scoping namespaces for `memory_consolidate`: the
/// resolved TARGET namespace of the summary (`params.namespace` > compiled
/// [`crate::DEFAULT_NAMESPACE`], exactly as `handle_consolidate` resolves it)
/// plus every SOURCE row's namespace (they are consumed by the merge).
pub(crate) fn consolidate_pre_event_namespaces(
    conn: &rusqlite::Connection,
    arguments: &Value,
) -> Vec<String> {
    if !pre_event_gate_installed() {
        return Vec::new();
    }
    let mut out = Vec::new();
    push_ns(
        &mut out,
        arguments[param_names::NAMESPACE]
            .as_str()
            .unwrap_or(crate::DEFAULT_NAMESPACE)
            .to_string(),
    );
    for ns in namespaces_for_ids(conn, &arg_id_list(arguments, param_names::IDS)) {
        push_ns(&mut out, ns);
    }
    out
}

/// #2390 (N9) — pre-event scoping namespaces for `memory_reflect`: the caller's
/// `namespace` when supplied, else the namespace of the FIRST source memory
/// (`storage::reflect` step 4), plus every source row's namespace.
pub(crate) fn reflect_pre_event_namespaces(
    conn: &rusqlite::Connection,
    arguments: &Value,
) -> Vec<String> {
    if !pre_event_gate_installed() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some(ns) = arguments[param_names::NAMESPACE].as_str() {
        push_ns(&mut out, ns.to_string());
    }
    for ns in namespaces_for_ids(conn, &arg_id_list(arguments, param_names::SOURCE_IDS)) {
        push_ns(&mut out, ns);
    }
    out
}

/// #2356 (W1A6-03) — consult the pre-event enforcement gate for
/// [`HookEvent::PreGovernanceDecision`](crate::hooks::HookEvent) immediately
/// BEFORE a governance gate decision is dispatched.
///
/// `PreGovernanceDecision` has been in `ELIGIBLE_REQUIRED_EVENTS` since
/// #1734 (PE-1) and `preflight_report` / the boot banner printed "REQUIRED
/// but NO enabled hook → WILL DENY (enforce)" for it, but the event had ZERO
/// production dispatch sites — `[hooks].required_events =
/// ["pre_governance_decision"]` under `enforce_mode = enforce` never fired
/// and never denied (a fail-open declared control). This helper is the real
/// dispatch site: every production governance-decision funnel (the HTTP
/// handlers' `db::enforce_governance` sqlite branches and
/// `MemoryStore::enforce_governance_action` postgres branches, the MCP
/// write tools' `db::enforce_governance` consults, and the explicit
/// `memory_check_agent_action` surface) calls it BEFORE dispatching the
/// decision, mirroring the #1885/#1924 dispatch-layer precedent (checked
/// AROUND, never inside, the governance engine).
///
/// The payload is the documented [`crate::hooks::events::GovernanceContext`]
/// wire shape. INERT (`Ok`) when no gate is installed — the default
/// enforce-off deployment — so callers consult unconditionally at ~zero cost
/// beyond one `OnceLock` load.
#[doc(hidden)]
pub fn consult_pre_governance_decision_gate(
    namespace: &str,
    action: &str,
    agent_id: &str,
    memory_id: Option<&str>,
) -> Result<(), String> {
    // Fast path: skip the payload build entirely when no gate is installed.
    if PRE_EVENT_ENFORCE_GATE.get().is_none() {
        return Ok(());
    }
    let mut payload = serde_json::json!({
        "namespace": namespace,
        "action": action,
        "agent_id": agent_id,
    });
    if let (Some(id), Some(obj)) = (memory_id, payload.as_object_mut()) {
        obj.insert("memory_id".to_string(), Value::String(id.to_string()));
    }
    // #2390 (N9) — this event was already namespace-truthful (the namespace is a
    // mandatory typed parameter, not a hand-built payload key); pass it through
    // as the scoping set so the gate matches on it explicitly. A blank namespace
    // (the `memory_check_agent_action` global-governance surface) yields an
    // empty set, which is the honest "no namespace in flight" signal.
    let namespaces = if namespace.trim().is_empty() {
        Vec::new()
    } else {
        vec![namespace.to_string()]
    };
    consult_pre_event_gate(
        crate::hooks::HookEvent::PreGovernanceDecision,
        namespaces,
        payload,
    )
}

/// #1885 — test-only installer for the pre-event enforcement gate. Builds the
/// executor registry from `all_hooks` and installs the gate so an integration
/// test can drive an ACTUAL `memory_store` (via `handle_store_for_tests`) under
/// `enforce_mode = enforce` + a required event with no configured hook and
/// observe the real Deny — not just the in-hooks unit helpers. Not part of the
/// supported public API.
#[doc(hidden)]
pub fn install_pre_event_enforce_gate_for_tests(
    all_hooks: Vec<crate::hooks::config::HookConfig>,
    mode: crate::hooks::HookEnforceMode,
    required: Vec<crate::hooks::HookEvent>,
) {
    let registry = crate::hooks::ExecutorRegistry::from_hooks(&all_hooks);
    set_pre_event_enforce_gate(all_hooks, mode, required, registry);
}

/// Production [`crate::curator::compaction::PreCompactionGate`] backed by the
/// existing process-global `PRE_EVENT_ENFORCE_GATE` (zero static moves).
#[cfg(feature = "sal")]
pub struct McpPreCompactionGate;

#[cfg(feature = "sal")]
impl crate::curator::compaction::PreCompactionGate for McpPreCompactionGate {
    fn check(&self, namespaces: &[String], payload: &serde_json::Value) -> Result<(), String> {
        consult_pre_event_gate(
            crate::hooks::events::HookEvent::PreCompaction,
            namespaces.to_vec(),
            payload.clone(),
        )
    }
}

/// Construct the production `PreCompaction` gate adapter for L5 callers
/// invoking `curator::compaction::ConsolidationPass` or `curator::run_*`.
#[cfg(feature = "sal")]
#[must_use]
pub(crate) fn pre_compaction_gate()
-> std::sync::Arc<dyn crate::curator::compaction::PreCompactionGate> {
    std::sync::Arc::new(McpPreCompactionGate)
}

#[cfg(all(test, feature = "sal"))]
mod pre_compaction_gate_tests {
    use super::*;

    #[test]
    fn mcp_pre_compaction_gate_matches_consult_pre_event_gate() {
        // Without mutating the process-global OnceLock (which cannot be reset
        // across sibling lib tests), confirm McpPreCompactionGate produces the
        // exact same verdict as consult_pre_event_gate(HookEvent::PreCompaction, ..).
        let ns = vec!["ns".to_string()];
        let payload = serde_json::json!({ "pass": "consolidation" });
        let direct = consult_pre_event_gate(
            crate::hooks::events::HookEvent::PreCompaction,
            ns.clone(),
            payload.clone(),
        );
        let via_trait = pre_compaction_gate().check(&ns, &payload);
        assert_eq!(via_trait, direct);
        if !pre_event_gate_installed() {
            assert_eq!(via_trait, Ok(()));
        }
    }
}
