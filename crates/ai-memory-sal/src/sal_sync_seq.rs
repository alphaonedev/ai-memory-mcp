// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic `sync_seq` walk DTOs (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies; re-exported from `crate::storage::sync_seq`
//! so existing callers compile unchanged during Phase 3A.

use crate::models::Memory;

/// The serving node's counter head and the opaque epoch it was taken under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeqHead {
    /// Highest sequence value this node has handed out.
    pub head: i64,
    /// Opaque per-database id, regenerated on restore.
    pub epoch: String,
}

/// One page of the sequence walk.
#[derive(Debug, Clone)]
pub struct SeqPage {
    /// The visible, decryptable rows of the page, in `sync_seq` order.
    pub memories: Vec<Memory>,
    /// Visible rows this node could not decrypt, as `(sync_seq, id)`.
    pub undecryptable: Vec<(i64, String)>,
    /// Rows the `LIMIT` returned before the visibility and decrypt filters.
    pub raw_count: usize,
    /// The highest `sync_seq` EXAMINED (visible or not); `effective_after`
    /// when the page is empty. Never the counter head.
    pub next_seq: i64,
    /// The `after_seq` the walk actually used: the requested value, or 0 when
    /// the request was above the head (a restored or re-initialised node).
    pub effective_after: i64,
    /// Counter head and epoch read with the page.
    pub head: SeqHead,
}
