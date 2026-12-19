// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Wire-error mapping and action constants for MCP `memory_reflect`.

use crate::db;

/// The governed action name a reflect write reports on the wire (the
/// `action` field of a pending envelope, the `<action> denied by …` refusal).
pub(super) const REFLECT_ACTION: &str = "reflect";

/// v0.7.0 #1338 — map a substrate-level [`db::ReflectError`] into the
/// stable wire-shaped error string the MCP handler returns.
///
/// Extracted from the inline `match db::reflect_with_hooks(...)` arm
/// inside [`super::handle_reflect`] so each branch is independently
/// reachable from unit tests — the `HookVeto` and `Database` variants
/// in particular cannot be triggered by an end-to-end `handle_reflect`
/// call today (no MCP-side `pre_reflect` hook is installed, and
/// `Database` requires a SQL fault the test harness can't easily
/// inject) but the wire-string discipline they enforce must still
/// stay pinned by the test suite.
///
/// #3638 confidentiality contract: policy and corpus diagnostics are for
/// operator logs only. Stable refusal prefixes remain public, but values
/// read through internal governance authority must never enter the wire text.
/// Validation describes caller input; source-not-found names a requested ID.
/// Hook and database failures can wrap private governance details, so they
/// receive fixed messages too. The typed error and its Display stay intact
/// for internal diagnostics and audit consumers.
pub(crate) fn map_reflect_error_to_wire_string(err: db::ReflectError) -> String {
    tracing::warn!(target: crate::storage::reflect::REFLECT_TRACE_TARGET, error = %err, "reflection refused");
    match err {
        db::ReflectError::Validation(m) => m,
        db::ReflectError::SourceNotFound(id) => format!("source memory not found: {id}"),
        db::ReflectError::DepthExceeded { .. } => {
            "REFLECTION_DEPTH_EXCEEDED: reflection depth limit exceeded".into()
        }
        db::ReflectError::HookVeto { .. } => "REFLECTION_HOOK_VETO: reflection refused".into(),
        db::ReflectError::DecorrelationRefused { .. } => {
            "REFLECTION_DECORRELATION_REFUSED: reflection decorrelation requirement not met".into()
        }
        db::ReflectError::Database(_) => {
            "REFLECTION_FAILED: reflection could not be completed".into()
        }
    }
}
