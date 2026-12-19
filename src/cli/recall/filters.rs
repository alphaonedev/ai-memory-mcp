// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Post-filter and threshold helpers for CLI recall.

use super::args::RecallArgs;
use crate::{hnsw, models};

/// v0.7.0 Form 4 (issue #757) — post-filter a recall result set by
/// the Form 4 fact-provenance criteria. Composes with the existing
/// substrate-level WHERE clauses (those run inside SQL); these
/// filters run in Rust because both criteria are read-only checks
/// on already-deserialised Memory rows and the alternative would
/// be a substrate-wide signature change on `recall` / `recall_hybrid`.
#[must_use]
pub fn apply_form4_recall_filters(
    results: Vec<(crate::models::Memory, f64)>,
    has_citations: bool,
    source_uri_prefix: Option<&str>,
) -> Vec<(crate::models::Memory, f64)> {
    if !has_citations && source_uri_prefix.is_none() {
        return results;
    }
    results
        .into_iter()
        .filter(|(m, _)| {
            if has_citations && m.citations.is_empty() {
                return false;
            }
            if let Some(prefix) = source_uri_prefix {
                match m.source_uri.as_deref() {
                    Some(uri) if uri.starts_with(prefix) => {}
                    _ => return false,
                }
            }
            true
        })
        .collect()
}

/// v1.0.1 #10741 — post-filter scored recall candidates by an optional
/// minimum relevance score floor (`score >= min_score`, inclusive).
///
/// Fail-closed:
/// - `None` returns `results` unchanged (zero overhead, backwards compatible).
/// - A non-finite or negative `min_score` (if a caller bypassed
///   [`crate::validate::validate_min_score`]) returns an empty `Vec`.
/// - Any candidate carrying a non-finite (`NaN`) score is dropped.
#[must_use]
pub fn apply_min_score_filter(
    results: Vec<(crate::models::Memory, f64)>,
    min_score: Option<f64>,
) -> Vec<(crate::models::Memory, f64)> {
    let Some(threshold) = min_score else {
        return results;
    };
    if !threshold.is_finite() || threshold.is_sign_negative() {
        return Vec::new();
    }
    results
        .into_iter()
        .filter(|(_, score)| score.is_finite() && *score >= threshold)
        .collect()
}

/// #1579 B3 — should a ONE-SHOT CLI invocation pay the HNSW
/// graph-construction cost for `embedded_rows` stored embeddings?
/// `false` below [`hnsw::CLI_HNSW_BUILD_MIN_ENTRIES`] (the recall
/// pipeline's linear-scan fallback is faster end-to-end there — see
/// the const for the P1 numbers); negative/garbage counts never
/// build.
pub(crate) fn should_build_cli_hnsw(embedded_rows: i64) -> bool {
    usize::try_from(embedded_rows).is_ok_and(|n| n >= hnsw::CLI_HNSW_BUILD_MIN_ENTRIES)
}

/// Apply Form 4 provenance, Form 6 kind, visibility, and min-score post-filters.
pub(super) fn apply_recall_post_filters(
    results: Vec<(models::Memory, f64)>,
    args: &RecallArgs,
    kinds_filter: Option<&[models::MemoryKind]>,
    vis_caller: Option<&str>,
) -> Vec<(models::Memory, f64)> {
    // v0.7.0 Form 4 (issue #757) — fact-provenance post-filter.
    let results = apply_form4_recall_filters(
        results,
        args.has_citations,
        args.source_uri_prefix.as_deref(),
    );

    // v0.7.x Form 6 — apply the parsed kinds filter to the result set
    // in-place. No-op when `kinds_filter == None`. Cheap (results are
    // already capped at limit.min(50)), and avoids touching the recall
    // SQL on the existing storage path.
    let results: Vec<(crate::models::Memory, f64)> = match kinds_filter {
        None => results,
        Some(allowed) => results
            .into_iter()
            .filter(|(m, _)| allowed.contains(&m.memory_kind))
            .collect(),
    };

    // v0.7.0 #1468 / v1.0.0 #2990 — per-row ownership visibility post-filter,
    // mirroring the MCP/HTTP recall paths (`crate::mcp::tools::recall::
    // handle_recall_dto`'s `apply_visibility_filter`). The `db::recall*` SQL
    // gate applies the #151 namespace-scope (`--as-agent`) gate but NOT the
    // per-row `scope=private` ownership predicate UNLESS `--as-agent` was
    // passed: with `as_agent=None` (the common CLI case) the
    // `visibility_clause` private prefix (`?8`) binds NULL, short-circuiting
    // the whole gate to "all visible" so a cross-agent `scope=private` row
    // would otherwise reach the CLI wire. When `vis_caller` is `Some`, drop
    // every row the caller does not own via the canonical
    // `crate::visibility::is_visible_to_caller` predicate (owner OR
    // inbox-target for private; collective + subtree-matched team/unit/org
    // pass). `None` (no stable `AI_MEMORY_AGENT_ID`) keeps the single-tenant
    // trust-all read posture. Fail-closed: this can only HIDE rows, never
    // widen the returned set.
    //
    // v1.0.0 #3348 — routed through `crate::visibility::is_readable_on_query`.
    // The `None => results` arm above was the reported disclosure: on a shared
    // store an unscoped `ai-memory recall` returned `_messages/<other-agent>`
    // inbox mail and `_agents` registry rows as ordinary memories, ranked above
    // the operator's own. Substrate namespaces now require the request to NAME
    // them (`--namespace _messages/ai:me`, which is what `ai-memory inbox`
    // does); every ordinary namespace keeps the historical posture exactly.
    let results: Vec<(crate::models::Memory, f64)> = results
        .into_iter()
        .filter(|(m, _)| {
            crate::visibility::is_readable_on_query_with_scope(
                m,
                vis_caller,
                args.namespace.as_deref(),
                args.as_agent.as_deref(),
            )
        })
        .collect();

    // v1.0.1 #10741 — drop trailing low-score filler rows below `--min-score`
    // BEFORE recording recall observations or rendering output.
    let results = apply_min_score_filter(results, args.min_score);
    results
}
