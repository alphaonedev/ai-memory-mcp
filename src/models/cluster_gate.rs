// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L0 pure per-pair merge predicate lifted from `src/curator/cluster.rs`
//! (`#10749` Wave 4C) so `storage` (L3) avoids importing upward into
//! `curator` (L4). `crate::curator::cluster::pair_merges` remains as a
//! `pub(crate) use` shim.

/// Decide whether a candidate pair should merge, given their Jaccard overlap
/// and (optionally) their cosine similarity.
///
/// Mirrors `crate::autonomy::find_consolidation_clusters`'s per-pair contract
/// exactly: the Jaccard pre-filter is mandatory (`jaccard >= jaccard_threshold`),
/// then the cosine gate must ALSO hold (`Some(c) => c >= cosine_threshold`).
/// #1774 — when no embedding is available for one or both sides (`None`) the
/// pair does NOT merge: a destructive consolidation merge requires the cosine
/// safety gate, never Jaccard lexical overlap alone.
///
/// Pure + total, so the AND-gate is unit-tested without a live `Embedder`.
pub(crate) fn pair_merges(
    jaccard: f64,
    jaccard_threshold: f64,
    cos: Option<f64>,
    cosine_threshold: f64,
) -> bool {
    if jaccard < jaccard_threshold {
        return false;
    }
    match cos {
        Some(c) => c >= cosine_threshold,
        // #1774 (5-agent vote 4d3ea1c5 → A) — REQUIRE a cosine value (both
        // sides embedded) for a destructive merge. Pre-fix `None => true`
        // merged un-embedded rows (keyword-tier / never-embedded / oversize)
        // on Jaccard lexical overlap ALONE, bypassing the cosine safety gate
        // — a false-positive merge then merge-and-deletes a distinct memory.
        // Lexical overlap is not a safe basis for a destructive op (two
        // distinct memories can share high Jaccard, e.g. templated content),
        // and there is no defensible lexical-only threshold comparable to the
        // semantic gate. This mirrors the codebase's skip-on-missing-embedding
        // posture for the other DESTRUCTIVE path (proactive_conflict_check
        // filters `embedding IS NOT NULL`). Un-embedded corpora no longer
        // auto-consolidate (documented behavior change).
        None => false,
    }
}
