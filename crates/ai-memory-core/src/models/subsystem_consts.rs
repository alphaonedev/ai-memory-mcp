// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 subsystem numeric defaults lifted from higher-layer modules so
//! `config` (L1) and `storage` (L3) consume them downward without upward edges.
//!
//! Every original module retains a `pub use` / `pub(crate) use` shim so
//! external paths and doc anchors stay stable.

/// Compiled default in-memory vector-index residency cap (`hnsw::DEFAULT_MAX_ENTRIES`).
pub const DEFAULT_MAX_ENTRIES: usize = 100_000;

/// Per-call zstd decompression cap for stored transcripts (`transcripts::MAX_DECOMPRESSED_BYTES`).
pub const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Minimum Jaccard overlap to place two memories in the same consolidation cluster
/// (`curator::cluster::JACCARD_THRESHOLD`; equals `autonomy::CONSOLIDATE_JACCARD_THRESHOLD`).
pub const JACCARD_THRESHOLD: f64 = 0.55;

/// Default cosine similarity threshold for consolidation clustering and compaction
/// (`curator::cluster::DEFAULT_COSINE_THRESHOLD`; equals `autonomy::CONSOLIDATE_COSINE_THRESHOLD`).
pub const DEFAULT_COSINE_THRESHOLD: f32 = 0.75;
