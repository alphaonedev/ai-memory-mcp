// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared tracing targets and wire-path constants for `crate::federation`.
//!
//! Leaf module with zero imports from sibling federation modules so every
//! layer can reference these constants without introducing import cycles.

/// Tracing target for the quorum-broadcast / fan-out sync path
/// (`sync` + the postgres create-path branch in
/// `handlers::create`). #1558 tracing-target SSOT.
pub(crate) const SYNC_TRACE_TARGET: &str = "ai_memory::federation::sync";

/// Tracing target for per-message Ed25519 federation signing —
/// outbound header attachment (`sync`, `identity::outbound`),
/// credential renewal (`identity::renewal`), and the receive-side
/// verification branch (`handlers::federation_signing_check`).
/// #1558 tracing-target SSOT.
pub(crate) const SIGNING_TRACE_TARGET: &str = "federation::signing";

/// Tracing target for federation NAMESPACE-SCOPE + cursor-guard WARNs
/// (the `/sync/since` projection scope filter and the #2718 pull-cursor
/// poisoning guards). #1558 tracing-target SSOT.
pub(crate) const SCOPE_TRACE_TARGET: &str = "federation::scope";

/// Tracing target for the push-DLQ enqueue + replay surface (`push_dlq`
/// plus the enqueue branches in `sync::broadcast_store_quorum`
/// (#933) and `sync::broadcast_delete_quorum` (#2498)).
/// #1558 tracing-target SSOT.
pub(crate) const PUSH_DLQ_TRACE_TARGET: &str = "ai_memory::federation::push_dlq";

/// #3699 — `tracing` target of the per-merge WARN paired with
/// `ai_memory_fed_cross_id_title_merge_total`.
pub const CROSS_ID_TITLE_MERGE_TARGET: &str = "federation.cross_id_merge";

/// `tracing` target for federation peer-construction events. Hoisted to a
/// named const so the bare `"federation"` string lives at one site (the
/// pm-v3.1 no-hardcoded-literal discipline), referenced by name everywhere.
pub(crate) const FED_LOG_TARGET: &str = "federation";

/// The path the daemon appends to a peer URL (trailing slashes trimmed) to
/// form the push URL it dials. #10065: the shared-source binding builds its
/// comparison key from the same constant, so the key is the dialled URL.
pub(crate) const SYNC_PUSH_PATH: &str = "/api/v1/sync/push";
