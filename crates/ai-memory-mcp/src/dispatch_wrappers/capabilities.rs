// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `memory_capabilities` dispatch implementation extracted from
//! `dispatch_wrappers`.

use serde_json::Value;

use crate::embeddings;
use crate::models::field_names;

use super::super::capabilities::{
    CapabilitiesAccept, effective_tier_label, handle_capabilities_with_conn,
    handle_capabilities_with_conn_v3,
};
use super::super::registry_wire::{
    families_overview, handle_capabilities_family, overlay_tool_payloads,
};
use super::args::CallArgs;

/// `memory_capabilities` dispatch — branches on the optional `family`
/// argument. Pre-refactor this lived inline as ~165 LOC inside the
/// match arm; here it is unchanged behaviour, just routed through the
/// uniform `ToolDispatchCtx` shape.
pub(super) fn capabilities(call: &CallArgs<'_>) -> Result<Value, String> {
    let arguments = call.arguments;
    if let Some(fam_name) = arguments.get("family").and_then(Value::as_str) {
        let include_schema = arguments
            .get("include_schema")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let verbose = arguments
            .get("verbose")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let aid = arguments
            .get("agent_id")
            .and_then(Value::as_str)
            .or(call.mcp_client);
        return handle_capabilities_family(
            fam_name,
            include_schema,
            verbose,
            call.profile,
            call.mcp_config,
            aid,
            Some(call.conn),
        );
    }

    let accept = arguments
        .get("accept")
        .and_then(Value::as_str)
        .map_or(CapabilitiesAccept::V3, CapabilitiesAccept::parse);
    let top_verbose = arguments
        .get("verbose")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let top_include_schema = arguments
        .get("include_schema")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let v3_aid = arguments
        .get("agent_id")
        .and_then(Value::as_str)
        .or(call.mcp_client);
    let runtime_tier = effective_tier_label(
        call.llm.is_some(),
        call.embedder.is_some(),
        call.reranker.is_some(),
    );
    // #1594 / #1598 — `embedder_loaded` reports the LIVE posture: a
    // remote embedder whose most recent call failed (dead endpoint,
    // auth rejection) is degraded and must report `false` so
    // `recall_mode_active` follows truthfully.
    let embedder_live = call.embedder.is_some_and(|e| !e.is_degraded());
    // #3063 — report the CONSTRUCTED embedder's model + dim in
    // `models.*`, not the resolved-config default (they diverge under
    // the embedding-guard-gap: config resolves nomic-768 while boot
    // fell back to MiniLM-384). A loud one-shot WARN fires on mismatch.
    let reconciled_models =
        embeddings::reconcile_capability_models(call.resolved_models, call.embedder);
    let result = match accept {
        CapabilitiesAccept::V3 => handle_capabilities_with_conn_v3(
            call.tier_config,
            &reconciled_models,
            call.reranker,
            embedder_live,
            Some(call.conn),
            call.profile,
            call.mcp_config,
            v3_aid,
            call.harness,
        ),
        _ => handle_capabilities_with_conn(
            call.tier_config,
            &reconciled_models,
            call.reranker,
            embedder_live,
            Some(call.conn),
            accept,
        ),
    };
    let profile = call.profile;
    result.map(|mut value| {
        if matches!(accept, CapabilitiesAccept::V2 | CapabilitiesAccept::V3)
            && let Some(obj) = value.as_object_mut()
        {
            obj.insert("families".to_string(), families_overview(profile));
        }
        if matches!(accept, CapabilitiesAccept::V1)
            && let Some(obj) = value.as_object_mut()
            && !obj.contains_key(field_names::SCHEMA_VERSION)
        {
            obj.insert(
                field_names::SCHEMA_VERSION.to_string(),
                Value::String("1".to_string()),
            );
        }
        if let Some(obj) = value.as_object_mut() {
            obj.insert("tier".to_string(), Value::String(runtime_tier.to_string()));
        }
        if (top_include_schema || top_verbose)
            && matches!(accept, CapabilitiesAccept::V2 | CapabilitiesAccept::V3)
            && let Some(obj) = value.as_object_mut()
        {
            overlay_tool_payloads(obj, profile, top_include_schema, top_verbose);
        }
        value
    })
}
