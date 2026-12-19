// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0
//
// Delta merging helpers for hook-chain `Modify` decisions.

use serde_json::{Map, Value};

use crate::hooks::events::MemoryDelta;

/// Apply a [`MemoryDelta`] over `payload` so the next hook in the
/// chain sees the post-modify view.
///
/// The payload is a `serde_json::Value` (the wire shape sent to the
/// child); the delta is a typed struct with every field optional.
/// We translate the delta to a JSON object and overlay it onto the
/// payload at the top level — `Some(_)` fields overwrite, `None`
/// fields leave the payload untouched (the `serde(skip_serializing_if
/// = "Option::is_none")` bias on `MemoryDelta` makes this trivially
/// the right shape).
///
/// If `payload` is not a JSON object we replace it wholesale with
/// the delta object. That matches the "delta wins on conflict"
/// semantics callers expect; a non-object payload is a programmer
/// error in the caller, not the hook.
pub(super) fn apply_delta_to_payload(payload: &mut Value, delta: &MemoryDelta) {
    let delta_value = serde_json::to_value(delta).unwrap_or_else(|_| Value::Object(Map::new()));
    let Value::Object(delta_obj) = delta_value else {
        return;
    };
    if !payload.is_object() {
        *payload = Value::Object(delta_obj);
        return;
    }
    // Safe: just checked is_object().
    let payload_obj = payload.as_object_mut().expect("checked is_object");
    for (k, v) in delta_obj {
        payload_obj.insert(k, v);
    }
}

/// Merge `incoming` into the accumulator. `Some(_)` in `incoming`
/// overwrites the accumulator's same-name field; `None` leaves it.
///
/// We hand-roll this rather than reusing `apply_delta_to_payload` on
/// a JSON-roundtripped accumulator because the typed surface is
/// what the chain reports back via
/// [`crate::hooks::chain::ChainResult::ModifiedAllow`] — callers want
/// a `MemoryDelta`, not a `Value`.
pub(super) fn merge_delta_into(acc: &mut MemoryDelta, incoming: MemoryDelta) {
    if incoming.tier.is_some() {
        acc.tier = incoming.tier;
    }
    if incoming.namespace.is_some() {
        acc.namespace = incoming.namespace;
    }
    if incoming.title.is_some() {
        acc.title = incoming.title;
    }
    if incoming.content.is_some() {
        acc.content = incoming.content;
    }
    if incoming.tags.is_some() {
        acc.tags = incoming.tags;
    }
    if incoming.priority.is_some() {
        acc.priority = incoming.priority;
    }
    if incoming.confidence.is_some() {
        acc.confidence = incoming.confidence;
    }
    if incoming.source.is_some() {
        acc.source = incoming.source;
    }
    if incoming.expires_at.is_some() {
        acc.expires_at = incoming.expires_at;
    }
    if incoming.metadata.is_some() {
        acc.metadata = incoming.metadata;
    }
}
