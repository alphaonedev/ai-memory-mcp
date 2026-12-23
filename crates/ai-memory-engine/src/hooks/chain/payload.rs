// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0
//
// #2390 (N9) — hook-payload namespace key extraction and stamping helpers.

use serde_json::Value;

/// Top-level hook-payload key carrying the SINGLE in-flight namespace.
///
/// Read by [`crate::hooks::chain::HookChain::fire`] for substrate-built
/// (post-* / eviction / signal) envelopes, and STAMPED by
/// [`crate::hooks::chain::dispatch_pre_event_enforced`] on every pre-event
/// payload so hook handlers can see which namespace the write touches.
pub const PAYLOAD_KEY_NAMESPACE: &str = crate::models::mcp_names::NAMESPACE;

/// Top-level hook-payload key carrying the in-flight namespace SET, for
/// operations that legitimately span more than one namespace (a link's two
/// endpoints, a consolidation's N sources, a bulk store's N bodies). Stamped
/// alongside [`PAYLOAD_KEY_NAMESPACE`] whenever the set has more than one entry.
pub const PAYLOAD_KEY_NAMESPACES: &str = "namespaces";

/// #2390 (N9) — extract the in-flight namespace set from a hook payload.
///
/// Reads [`PAYLOAD_KEY_NAMESPACES`] (array of strings) first, then falls back to
/// the scalar [`PAYLOAD_KEY_NAMESPACE`]. Returns an empty `Vec` when neither is
/// present, which [`crate::hooks::config::HookConfig::matches_any_namespace`]
/// treats exactly like the legacy `matches_namespace(None)` (wildcard hooks
/// fire, scoped hooks do not).
///
/// Blank / non-string entries are dropped: a hook scope can never match them, so
/// carrying them would only dilute the set.
#[must_use]
pub fn payload_namespaces(payload: &Value) -> Vec<String> {
    if let Some(arr) = payload
        .get(PAYLOAD_KEY_NAMESPACES)
        .and_then(Value::as_array)
    {
        let out: Vec<String> = arr
            .iter()
            .filter_map(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .collect();
        if !out.is_empty() {
            return out;
        }
    }
    payload
        .get(PAYLOAD_KEY_NAMESPACE)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(|s| vec![s.to_owned()])
        .unwrap_or_default()
}

/// #2390 (N9) — stamp the substrate-resolved namespace set onto a pre-event
/// payload, OVERWRITING any caller-supplied key.
///
/// The overwrite is the security property: three pre-event dispatch sites
/// forward caller JSON verbatim as the hook payload (`memory_link` /
/// `memory_reflect` MCP arguments, the HTTP link body), and
/// [`crate::hooks::chain::HookChain::fire`] used to trust
/// `payload["namespace"]`. A caller could therefore add
/// `"namespace": "unwatched"` to a `memory_link` call and skip a namespace-
/// scoped PreLink guard hook. Pre-event scoping now matches on the substrate's
/// set (passed to [`crate::hooks::chain::HookChain::fire_scoped`]); this stamp
/// keeps the payload the hook handler SEES consistent with the set it was
/// matched against.
pub(super) fn stamp_namespaces(payload: &mut Value, namespaces: &[String]) {
    let Some(obj) = payload.as_object_mut() else {
        return;
    };
    match namespaces {
        // Nothing resolved. Drop only the key WE own; leave a caller/handler
        // supplied `namespace` byte-untouched so existing payload shapes are
        // preserved (notably `consult_pre_governance_decision_gate`, which
        // deliberately carries `"namespace": ""` on the global-governance
        // `memory_check_agent_action` surface — #2356). Fabricating or deleting
        // a namespace here would be a lie either way, and it cannot re-open the
        // scoping bypass: pre-event matching reads the substrate-resolved
        // `namespaces` slice, never the payload.
        [] => {
            obj.remove(PAYLOAD_KEY_NAMESPACES);
        }
        [one] => {
            obj.insert(
                PAYLOAD_KEY_NAMESPACE.to_string(),
                Value::String(one.clone()),
            );
            obj.remove(PAYLOAD_KEY_NAMESPACES);
        }
        many => {
            obj.insert(
                PAYLOAD_KEY_NAMESPACE.to_string(),
                Value::String(many[0].clone()),
            );
            obj.insert(
                PAYLOAD_KEY_NAMESPACES.to_string(),
                Value::Array(many.iter().cloned().map(Value::String).collect()),
            );
        }
    }
}
