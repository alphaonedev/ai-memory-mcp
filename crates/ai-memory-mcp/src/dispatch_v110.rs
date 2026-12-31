// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 (`#10765`, `#10806`) MCP tool dispatch adapters for `v110_surfaces`.
//!
//! Split out of `dispatch.rs` to keep the top-level JSON-RPC router under the
//! `QUAL-10` module-size ceiling while keeping every v1.1.0 surface behind the
//! `#3549` authority, record-stop, and panic-isolation chokepoint.

use serde_json::Value;

use super::dispatch_wrappers::{DispatchFn, ToolDispatchCtx};
use crate::v110_surfaces;

const TOOL_MEMORY_PAYLOAD_PUT: &str = "memory_payload_put";
const TOOL_MEMORY_PAYLOAD_GET: &str = "memory_payload_get";
const TOOL_SKILL_RECORD_OUTCOME: &str = "skill_record_outcome";
const TOOL_SKILL_ROLLBACK_V3: &str = "skill_rollback_v3";
const TOOL_SOVEREIGN_D11_VERIFY: &str = "sovereign_d11_verify";
const TOOL_SOVEREIGN_D12_VERIFY: &str = "sovereign_d12_verify";

/// Profile gate for `v110_surfaces` MCP tools without inflating `tools/list`
/// past the 8,450-token ceiling.
pub(super) fn v110_surface_profile_allows(
    profile: &crate::profile::Profile,
    tool_name: &str,
) -> bool {
    match tool_name {
        TOOL_MEMORY_PAYLOAD_PUT | TOOL_MEMORY_PAYLOAD_GET => profile.loads("memory_store"),
        TOOL_SKILL_RECORD_OUTCOME | TOOL_SKILL_ROLLBACK_V3 => {
            profile.loads("memory_skill_register")
        }
        TOOL_SOVEREIGN_D11_VERIFY | TOOL_SOVEREIGN_D12_VERIFY => {
            profile.loads("memory_capabilities")
        }
        _ => false,
    }
}

/// Read-only classification for `v110_surfaces` MCP tools so record-stop
/// gating keeps reads live unless `freeze_reads` is engaged.
pub(super) fn v110_surface_is_read_only(tool_name: &str) -> bool {
    matches!(
        tool_name,
        TOOL_MEMORY_PAYLOAD_GET | TOOL_SOVEREIGN_D11_VERIFY | TOOL_SOVEREIGN_D12_VERIFY
    )
}

fn mcp_v110_trust_context(
    ctx: &ToolDispatchCtx<'_>,
) -> ai_memory_sal::sal_v110::ServerV110TrustContext {
    ai_memory_sal::sal_v110::ServerV110TrustContext {
        is_asi_hard: ai_memory_security::security_profile::is_asi_hard(),
        is_federated: ctx.federation_forward_url.is_some(),
        ..ai_memory_sal::sal_v110::ServerV110TrustContext::default()
    }
}

fn dispatch_v110_memory_payload_put(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let params: v110_surfaces::MemoryPayloadPutParams =
        serde_json::from_value(ctx.arguments.clone())
            .map_err(|e| format!("invalid memory_payload_put arguments: {e}"))?;
    let caller = ctx.authority.read_caller().or(ctx.mcp_client).unwrap_or("");
    let val = v110_surfaces::handle_memory_payload_put(ctx.conn, caller, false, &params);
    if val["ok"].as_bool() == Some(true) {
        Ok(val)
    } else {
        Err(val["error"]
            .as_str()
            .unwrap_or("memory_payload_put refused")
            .to_string())
    }
}

fn dispatch_v110_memory_payload_get(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let params: v110_surfaces::MemoryPayloadGetParams =
        serde_json::from_value(ctx.arguments.clone())
            .map_err(|e| format!("invalid memory_payload_get arguments: {e}"))?;
    let caller = ctx.authority.read_caller().or(ctx.mcp_client).unwrap_or("");
    let val = v110_surfaces::handle_memory_payload_get(ctx.conn, caller, false, &params);
    if val["ok"].as_bool() == Some(true) {
        Ok(val)
    } else {
        Err(val["error"]
            .as_str()
            .unwrap_or("memory_payload_get refused")
            .to_string())
    }
}

fn dispatch_v110_skill_record_outcome(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let params: v110_surfaces::SkillRecordOutcomeParams =
        serde_json::from_value(ctx.arguments.clone())
            .map_err(|e| format!("invalid skill_record_outcome arguments: {e}"))?;
    let trust = mcp_v110_trust_context(ctx);
    let val = v110_surfaces::handle_skill_record_outcome(ctx.conn, &params, &trust);
    if val["ok"].as_bool() == Some(true) {
        Ok(val)
    } else {
        Err(val["error"]
            .as_str()
            .unwrap_or("skill_record_outcome refused")
            .to_string())
    }
}

fn dispatch_v110_skill_rollback_v3(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let params: v110_surfaces::SkillRollbackV3Params =
        serde_json::from_value(ctx.arguments.clone())
            .map_err(|e| format!("invalid skill_rollback_v3 arguments: {e}"))?;
    let trust = mcp_v110_trust_context(ctx);
    let val = v110_surfaces::handle_skill_rollback_v3(ctx.conn, &params, &trust);
    if val["ok"].as_bool() == Some(true) {
        Ok(val)
    } else {
        Err(val["error"]
            .as_str()
            .or_else(|| val["code"].as_str())
            .unwrap_or("skill_rollback_v3 refused")
            .to_string())
    }
}

fn dispatch_v110_sovereign_d11_verify(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let params: v110_surfaces::SovereignD11VerifyParams =
        serde_json::from_value(ctx.arguments.clone())
            .map_err(|e| format!("invalid sovereign_d11_verify arguments: {e}"))?;
    let trust = mcp_v110_trust_context(ctx);
    let val = v110_surfaces::handle_sovereign_d11_verify(&params, &trust);
    if val["ok"].as_bool() == Some(true) {
        Ok(val)
    } else {
        Err(val["error"]
            .as_str()
            .or_else(|| val["code"].as_str())
            .unwrap_or("sovereign_d11_verify refused")
            .to_string())
    }
}

fn dispatch_v110_sovereign_d12_verify(ctx: &ToolDispatchCtx<'_>) -> Result<Value, String> {
    let params: v110_surfaces::SovereignD12VerifyParams =
        serde_json::from_value(ctx.arguments.clone())
            .map_err(|e| format!("invalid sovereign_d12_verify arguments: {e}"))?;
    let trust = mcp_v110_trust_context(ctx);
    let val = v110_surfaces::handle_sovereign_d12_verify(&params, &trust);
    if val["ok"].as_bool() == Some(true) {
        Ok(val)
    } else {
        Err(val[ai_memory_sal::sal_v110::KEY_REASON_TAG]
            .as_str()
            .or_else(|| val["error"].as_str())
            .unwrap_or("sovereign_d12_verify refused")
            .to_string())
    }
}

pub(super) fn lookup_v110_surface_dispatch(tool_name: &str) -> Option<DispatchFn> {
    match tool_name {
        TOOL_MEMORY_PAYLOAD_PUT => Some(dispatch_v110_memory_payload_put),
        TOOL_MEMORY_PAYLOAD_GET => Some(dispatch_v110_memory_payload_get),
        TOOL_SKILL_RECORD_OUTCOME => Some(dispatch_v110_skill_record_outcome),
        TOOL_SKILL_ROLLBACK_V3 => Some(dispatch_v110_skill_rollback_v3),
        TOOL_SOVEREIGN_D11_VERIFY => Some(dispatch_v110_sovereign_d11_verify),
        TOOL_SOVEREIGN_D12_VERIFY => Some(dispatch_v110_sovereign_d12_verify),
        _ => None,
    }
}
