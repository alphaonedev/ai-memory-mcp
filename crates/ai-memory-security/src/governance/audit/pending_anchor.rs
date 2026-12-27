// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#7241` / `#10830` (`DATA-P2-15`) — post-commit audit anchor accumulator and
//! deferred witness-throttle advancement.
//!
//! Extracted from `audit.rs` to stay cleanly under `qual_10_module_size_ceiling`.

use std::sync::atomic::Ordering;

use super::keys::LAST_WITNESSED_SEQ;
use super::{
    GENESIS_SKIP_BACKOFF_SEQ, WATERMARK_GENESIS_READ_SKIPS, append_head_anchor,
    maybe_record_audit_watermark,
};

/// `#10830` (`DATA-P2-15`) — advance the process-wide witness throttle
/// watermark ONLY after the appending transaction has committed (mirroring
/// `#7241` for watermarks). A rolled-back transaction never calls this, so a
/// failed or retried commit cannot burn the witness emission slot.
pub fn witness_record_committed_slot(head_sequence: i64, force: bool) {
    if head_sequence <= 0 {
        return;
    }
    if force {
        LAST_WITNESSED_SEQ.store(head_sequence, Ordering::Relaxed);
    } else {
        LAST_WITNESSED_SEQ.fetch_max(head_sequence, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingWatermark {
    head_sequence: i64,
    head_canonical_hash: String,
    db_id: String,
}

#[derive(Debug, Clone)]
struct PendingHeadAnchor {
    checkpoint: ai_memory_core::models::checkpoint::Checkpoint,
    slot_head_sequence: Option<i64>,
    force: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingGenesisSkip {
    count: u64,
    head_sequence: i64,
}

/// #7241 - the OFF-TABLE audit anchors a signed-events append produced, held
/// until the appending transaction COMMITS.
#[must_use = "emit the pending audit anchor after the appending transaction commits (#7241)"]
#[derive(Debug, Clone, Default)]
pub struct PendingAuditAnchor {
    watermark: Option<PendingWatermark>,
    head_anchors: Vec<PendingHeadAnchor>,
    genesis_skip: Option<PendingGenesisSkip>,
}

impl PendingAuditAnchor {
    /// No anchor is due (the common 63-of-64 append).
    pub fn none() -> Self {
        Self::default()
    }

    /// A watermark for `head_sequence` / `head_canonical_hash` of `db_id`, to
    /// be recorded after commit.
    pub fn watermark(head_sequence: i64, head_canonical_hash: &str, db_id: &str) -> Self {
        Self {
            watermark: Some(PendingWatermark {
                head_sequence,
                head_canonical_hash: head_canonical_hash.to_string(),
                db_id: db_id.to_string(),
            }),
            head_anchors: Vec::new(),
            genesis_skip: None,
        }
    }

    /// #7746 - the append at `head_sequence` skipped its watermark because the
    /// genesis db-id could not be read; applied only on commit.
    pub fn genesis_skip(head_sequence: i64) -> Self {
        Self {
            genesis_skip: Some(PendingGenesisSkip {
                count: 1,
                head_sequence,
            }),
            ..Self::default()
        }
    }

    /// Add a signed witness checkpoint whose off-table head-anchor mirror is
    /// written after commit.
    pub fn with_head_anchor(mut self, cp: crate::models::Checkpoint) -> Self {
        self.head_anchors.push(PendingHeadAnchor {
            checkpoint: cp,
            slot_head_sequence: None,
            force: false,
        });
        self
    }

    /// #10830 (`DATA-P2-15`) — add a signed witness checkpoint together with
    /// its deferred throttle-slot claim (`head_sequence`, `force`), so
    /// `LAST_WITNESSED_SEQ` advances only in [`emit_after_commit`](Self::emit_after_commit).
    pub fn with_head_anchor_for_seq(
        mut self,
        cp: crate::models::Checkpoint,
        head_sequence: i64,
        force: bool,
    ) -> Self {
        self.head_anchors.push(PendingHeadAnchor {
            checkpoint: cp,
            slot_head_sequence: Some(head_sequence),
            force,
        });
        self
    }

    /// Fold the anchor of a later append in the same transaction into this one.
    pub fn merge(mut self, later: Self) -> Self {
        self.watermark = match (self.watermark.take(), later.watermark) {
            (Some(a), Some(b)) => Some(if b.head_sequence >= a.head_sequence {
                b
            } else {
                a
            }),
            (a, b) => b.or(a),
        };
        self.head_anchors.extend(later.head_anchors);
        self.genesis_skip = match (self.genesis_skip.take(), later.genesis_skip) {
            (Some(a), Some(b)) => Some(PendingGenesisSkip {
                count: a.count.saturating_add(b.count),
                head_sequence: a.head_sequence.max(b.head_sequence),
            }),
            (a, b) => b.or(a),
        };
        self
    }

    /// `true` when nothing is pending.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.watermark.is_none() && self.head_anchors.is_empty() && self.genesis_skip.is_none()
    }

    /// Head sequence of the pending watermark, if one is pending.
    #[must_use]
    pub fn watermark_head(&self) -> Option<i64> {
        self.watermark.as_ref().map(|w| w.head_sequence)
    }

    /// Record the pending anchors ONLY after the appending transaction
    /// committed.
    pub fn emit_after_commit(self) {
        if let Some(skip) = self.genesis_skip {
            WATERMARK_GENESIS_READ_SKIPS.fetch_add(skip.count, Ordering::Relaxed);
            for _ in 0..skip.count {
                crate::metrics::inc_audit_watermark_genesis_read_skips();
            }
            GENESIS_SKIP_BACKOFF_SEQ.fetch_max(skip.head_sequence, Ordering::Relaxed);
        }
        if let Some(w) = self.watermark {
            maybe_record_audit_watermark(w.head_sequence, &w.head_canonical_hash, &w.db_id);
        }
        for entry in &self.head_anchors {
            if let Some(seq) = entry.slot_head_sequence {
                witness_record_committed_slot(seq, entry.force);
            }
            append_head_anchor(&entry.checkpoint);
        }
    }

    /// The appending transaction rolled back: drop anchors unrecorded.
    pub fn discard(self) {
        drop(self);
    }
}
