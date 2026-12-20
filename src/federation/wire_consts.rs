// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared federation wire-path, envelope-field, and tracing-target constants
//! (`#10749` Batch `3A-3c`).
//!
//! Moved from `src/handlers/` (L5) so `federation` (L4) never imports upward
//! into `handlers`. Re-exported verbatim at every original `crate::handlers::*`
//! path.

/// HTTP route path for federation inbound push.
pub const SYNC_PUSH: &str = "/api/v1/sync/push";

/// HTTP route path for federation catch-up pull.
pub const SYNC_SINCE: &str = "/api/v1/sync/since";

/// #2341 (W1A2-01/02) — `skipped` count field on the federation `/sync/push`
/// response envelope (sqlite + postgres arms). Shared with the sender-side ack
/// classifier so the receiver report and quorum/DLQ ack decision cannot drift.
pub(crate) const SKIPPED_FIELD: &str = "skipped";

/// #2341 (W1A2-01/02) — `unsupported_on_postgres` count field on the postgres
/// federation `/sync/push` response envelope. Shared with the sender-side ack
/// classifier for the same no-drift reason as [`SKIPPED_FIELD`].
pub(crate) const UNSUPPORTED_ON_POSTGRES_FIELD: &str = "unsupported_on_postgres";

/// Tracing target for receive-side peer-attestation checks
/// (#1558 tracing-target SSOT).
pub(crate) const ATTESTATION_TRACE_TARGET: &str = "federation::attestation";
