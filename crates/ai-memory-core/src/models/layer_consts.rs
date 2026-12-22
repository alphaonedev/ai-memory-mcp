// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 (`ai-memory-core`) lane tokens, tracing targets, backend labels,
//! and action/namespace constants shared across L1–L5 modules without upward
//! dependencies.
//!
//! Zero imports, zero logic, zero SQL, zero `rusqlite`/`sqlx`/`axum`/`tokio`.
//! Every original owner module re-exports its constant(s) via `pub use` so
//! all existing paths and external callers remain unchanged.

// ---------------------------------------------------------------------------
// Federation `/sync/push` lane tokens (`federation::receive_auth::lanes`)
// ---------------------------------------------------------------------------

/// Lane token for the `/sync/push` `deletions[]` subcollection.
pub const LANE_DELETIONS: &str = "deletions";

/// Gate 1 / #2489 — lane token for the `/sync/push` `links[]` subcollection.
pub const LANE_LINKS: &str = "links";

/// Gate 1 / #2650 — lane token for the `/sync/push` `checkpoints[]` subcollection.
pub const LANE_CHECKPOINTS: &str = "checkpoints";

/// Gate 1 — lane token for the `/sync/push` `archives[]` subcollection.
pub const LANE_ARCHIVES: &str = "archives";

/// Gate 1 — lane token for the `/sync/push` `restores[]` subcollection.
pub const LANE_RESTORES: &str = "restores";

// ---------------------------------------------------------------------------
// Tracing targets
// ---------------------------------------------------------------------------

/// #3699 — `tracing` target of the per-merge WARN paired with
/// `ai_memory_fed_cross_id_title_merge_total`.
pub const CROSS_ID_TITLE_MERGE_TARGET: &str = "federation.cross_id_merge";

/// `tracing` target for federation peer-construction and sync-seq events.
pub const FED_LOG_TARGET: &str = "federation";

/// `tracing` target for reflection-invalidation fan-out and the #3324
/// contaminated auto-stamp.
pub const INVALIDATION_TRACE_TARGET: &str = "notification.invalidation";

/// `tracing` target every foreign MCP tool error detail is logged under.
pub const MCP_TOOL_ERROR_TRACE_TARGET: &str = "mcp.tool.error";

/// `tracing` target for HTTP-layer authorization denials (#1558 SSOT).
pub const AUTHZ_TRACE_TARGET: &str = "ai_memory::authz";

// ---------------------------------------------------------------------------
// Namespaces, actions, and backend discriminators
// ---------------------------------------------------------------------------

/// v1.0.0 #3345 — the namespace per-sweep curator self-reports land in.
pub const CURATOR_REPORTS_NAMESPACE: &str = "_curator/reports";

/// #1539 — canonical action/endpoint label for the pubkey-bind surface.
pub const BIND_AGENT_PUBKEY_ACTION: &str = "bind_agent_pubkey";

/// Backend discriminator for SQLite.
pub const BACKEND_SQLITE: &str = "sqlite";

/// Backend discriminator for PostgreSQL.
pub const BACKEND_POSTGRES: &str = "postgres";

/// The federation receive path prefix (`/api/v1/sync/push`, `/sync/since`).
/// ONE definition, shared with the `api_key_auth` mTLS bypass and
/// `mtls_agent_binding` (#10749).
pub const SYNC_PREFIX: &str = "/api/v1/sync/";
