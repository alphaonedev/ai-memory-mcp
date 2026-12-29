// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 compiled defaults shared between `config` (L1) and higher layers
//! (`reranker` L2, `confidence`/`storage` L3, `subscriptions` L4,
//! `daemon_runtime`/`handlers` L5) so config resolvers never carry upward
//! edges (`#10749` Phase 3A).
//!
//! Leaf module: zero imports, zero IO, pure constants only. Every original
//! module keeps a `pub use` / `pub(crate) use` re-export shim so all
//! existing public and crate paths remain unchanged.

/// v0.7.0 L2-8 — default multiplicative boost applied to `Reflection`-kind
/// memories after the cross-encoder blend. `1.0` disables the boost.
pub const DEFAULT_REFLECTION_BOOST: f32 = 1.2;

/// v0.7.0 L2-8 — default per-depth additional multiplier increment.
/// `per_depth_factor = 1.0 + per_depth_increment * min(reflection_depth, max_depth_cap)`.
pub const DEFAULT_REFLECTION_PER_DEPTH_INCREMENT: f32 = 0.05;

/// Model-architecture ceiling on the cross-encoder input sequence.
/// Per-consumer truncation (such as [`RERANK_MAX_SEQ_DEFAULT`]) may go
/// tighter, never looser — resolvers clamp against this value.
pub const CROSS_ENCODER_MAX_SEQ: usize = 512;

/// #1604 — compiled default tokenized length cap for batched rerank inputs.
pub const RERANK_MAX_SEQ_DEFAULT: usize = 256;

/// Compiled default relative SQLite database filename.
pub const DEFAULT_DB: &str = "ai-memory.db";

/// Compiled-default per-request page / bulk-materialization cap.
pub const MAX_BULK_SIZE: usize = 1000;

/// Maximum number of auto-generated tags merged into a memory (shared by
/// HTTP, MCP, and `background::auto_tag_worker`).
pub const AUTO_TAG_MAX_TAGS: usize = 8;

/// Default retention window (days) for confidence shadow observations.
pub const DEFAULT_SHADOW_RETENTION_DAYS: i64 = 30;

/// Default `PRAGMA mmap_size` reservation cap in bytes (256 MiB).
pub const DEFAULT_DB_MMAP_SIZE_BYTES: i64 = 256 * 1024 * 1024;

/// Underscore-delimited webhook event names (distinct from the dot-delimited
/// `crate::signed_events::event_types` namespace).
pub mod webhook_events {
    /// Fired by `memory_link.create` after a successful link write.
    pub const MEMORY_LINK_CREATED: &str = "memory_link_created";

    /// Fired by `memory_kg_invalidate` after `valid_until` is set.
    pub const MEMORY_LINK_INVALIDATED: &str = "memory_link_invalidated";

    /// Fired by `memory_consolidate` after a successful consolidation write.
    pub const MEMORY_CONSOLIDATED: &str = "memory_consolidated";

    /// Fired by the Approval API after a governance `Pending` decision queues
    /// a pending action.
    pub const APPROVAL_REQUESTED: &str = "approval_requested";

    /// `#10817` — fired by the deterministic zero-LLM `review_due_sweep` when a
    /// live parked note passes its canonical `review_due_at` instant.
    pub const MEMORY_REVIEW_DUE: &str = "memory_review_due";
}
