// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic TRACT covenant write-gate helpers lifted from
//! `crate::storage::mod.rs` and `crate::storage::visibility` (`ai-memory-sal`
//! L3 leaf). Zero `rusqlite`/`sqlx` dependencies and zero audited statics.

use crate::errors::governance_refusal::GovernanceRefusal;
use crate::models::Memory;
use crate::models::sal_pure::why_trace_present;
use crate::models::vocab::{
    META_KEY_AGENT_ID, META_KEY_WHY_TRACE, REQUIRE_IMMUTABLE_AUTHORSHIP_ENV, REQUIRE_WHY_TRACE_ENV,
};

/// `true` when `AI_MEMORY_REQUIRE_WHY_TRACE` is set truthy (#2059).
#[must_use]
pub fn require_why_trace_enabled() -> bool {
    crate::governance::audit::env_flag_enabled(REQUIRE_WHY_TRACE_ENV)
}

/// Emit the covenant clause-1 WARN (and durable forensic record on refusal).
pub(crate) fn emit_why_trace_signal(mem: &Memory, refused: bool) {
    let disposition = if refused { "refused" } else { "advisory" };
    tracing::warn!(
        target: "covenant.why_trace",
        title = %mem.title,
        namespace = %mem.namespace,
        disposition,
        "write missing metadata.{} provenance rationale ({}; set {}=1 to enforce)",
        META_KEY_WHY_TRACE,
        disposition,
        REQUIRE_WHY_TRACE_ENV,
    );
    if refused {
        let actor = mem
            .metadata
            .get(META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        crate::governance::audit::record_decision(
            actor,
            disposition,
            "covenant.why_trace",
            REQUIRE_WHY_TRACE_ENV,
            crate::governance::audit::ForensicPayload::new()
                .commit("title", &mem.title)
                .ident_or_commit("namespace", &mem.namespace),
        );
    }
}

/// TRACT covenant clause-1 write-gate consulted on caller-origin write funnels (#2059).
///
/// # Errors
///
/// [`GovernanceRefusal`] when `why_trace` is absent and require-mode is enabled.
pub fn consult_why_trace_gate(mem: &Memory) -> anyhow::Result<()> {
    if why_trace_present(&mem.metadata) {
        return Ok(());
    }
    let refused = require_why_trace_enabled();
    emit_why_trace_signal(mem, refused);
    if refused {
        return Err(anyhow::Error::new(GovernanceRefusal {
            reason: format!(
                "write refused: metadata.{META_KEY_WHY_TRACE} is required by the TRACT \
                 covenant clause-1 write-gate ({REQUIRE_WHY_TRACE_ENV}=1)"
            ),
        }));
    }
    Ok(())
}

/// Never-refuse variant of [`consult_why_trace_gate`] for inbound federation
/// and archive-restore funnels (#2059 / #2102).
pub fn consult_why_trace_gate_inbound(mem: &Memory) {
    if why_trace_present(&mem.metadata) {
        return;
    }
    emit_why_trace_signal(mem, false);
}

/// `true` when `AI_MEMORY_REQUIRE_IMMUTABLE_AUTHORSHIP` is set truthy (#2060).
#[must_use]
pub fn require_immutable_authorship_enabled() -> bool {
    crate::governance::audit::env_flag_enabled(REQUIRE_IMMUTABLE_AUTHORSHIP_ENV)
}

/// TRACT covenant clause-2 authorship-immutability gate (#2060).
///
/// # Errors
///
/// [`GovernanceRefusal`] when `metadata.agent_id` rewrite is detected and
/// require-mode is enabled.
pub fn consult_authorship_immutable_gate(
    existing_agent_id: Option<&str>,
    incoming_metadata: Option<&serde_json::Value>,
) -> anyhow::Result<()> {
    let Some(existing_id) = existing_agent_id.filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let Some(incoming_id) = incoming_metadata
        .and_then(|m| m.get(META_KEY_AGENT_ID))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Ok(());
    };
    if incoming_id == existing_id {
        return Ok(());
    }
    let refused = require_immutable_authorship_enabled();
    let disposition = if refused { "refused" } else { "advisory" };
    tracing::warn!(
        target: "covenant.authorship_immutable",
        existing_agent_id = %existing_id,
        attempted_agent_id = %incoming_id,
        disposition,
        "write attempts to rewrite memory authorship ({}; set {}=1 to refuse)",
        disposition,
        REQUIRE_IMMUTABLE_AUTHORSHIP_ENV,
    );
    if refused {
        crate::governance::audit::record_decision(
            existing_id,
            disposition,
            "covenant.authorship_immutable",
            REQUIRE_IMMUTABLE_AUTHORSHIP_ENV,
            crate::governance::audit::ForensicPayload::new()
                .ident("existing_agent_id", existing_id)
                .ident("attempted_agent_id", incoming_id),
        );
        return Err(anyhow::Error::new(GovernanceRefusal {
            reason: format!(
                "write refused: metadata.agent_id may not be rewritten from '{existing_id}' \
                 to '{incoming_id}' (TRACT covenant clause-2 authorship-immutability gate, \
                 {REQUIRE_IMMUTABLE_AUTHORSHIP_ENV}=1); use the operator `ai-memory reown` \
                 tool for a sanctioned identity migration"
            ),
        }));
    }
    Ok(())
}
