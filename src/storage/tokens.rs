// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Task 1.12 — apply proximity boost to scored memories ranked against
/// an agent's hierarchical namespace. Re-sorts by boosted score.
pub(super) fn apply_proximity_boost(
    scored: Vec<(Memory, f64)>,
    agent_ns: &str,
) -> Vec<(Memory, f64)> {
    let mut boosted: Vec<(Memory, f64)> = scored
        .into_iter()
        .map(|(mem, score)| {
            let boost = proximity_boost(agent_ns, &mem.namespace);
            (mem, score * boost)
        })
        .collect();
    boosted.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    boosted
}

/// Upper bound (in UTF-8 bytes) on any single contiguous same-class run
/// passed directly to `tiktoken_rs::CoreBPE::encode_with_special_tokens`.
///
/// `tiktoken-rs`'s `byte_pair_merge` is O(L^2) in the byte length L of a
/// single regex piece. Normal prose/code splits into <=20-byte pieces, so it
/// runs in O(N); a 64 KiB unbroken run (e.g. `"x".repeat(65_530)`, valid under
/// `MAX_CONTENT_SIZE`) forms ONE 65 KiB regex piece and takes ~20 s in debug
/// builds (>60 s on macOS CI -> HTTP 504) while stalling the SQLite write lock.
/// Splitting only inside contiguous `Letter` / `Space` / `Other` runs longer
/// than 128 bytes matches every unbounded `+` quantifier in `cl100k_base`'s
/// regex, restoring linear O(N) time while keeping normal text byte-identical
/// to an unchunked `cl100k_base` call.
const MAX_UNBROKEN_BPE_RUN_BYTES: usize = 128;

#[derive(Copy, Clone, Eq, PartialEq)]
enum BpeRunClass {
    Letter,
    Space,
    Digit,
    Other,
}

#[inline]
fn bpe_run_class(c: char) -> BpeRunClass {
    if c.is_alphabetic() {
        BpeRunClass::Letter
    } else if c.is_whitespace() {
        BpeRunClass::Space
    } else if c.is_numeric() {
        BpeRunClass::Digit
    } else {
        BpeRunClass::Other
    }
}

fn count_tokens_cl100k_linear(bpe: &tiktoken_rs::CoreBPE, text: &str) -> usize {
    if text.len() <= MAX_UNBROKEN_BPE_RUN_BYTES {
        return bpe.encode_with_special_tokens(text).len();
    }
    let mut total = 0usize;
    let mut chunk_start = 0usize;
    let mut prev_class: Option<BpeRunClass> = None;
    let mut prev_ch: Option<char> = None;
    let mut run_bytes = 0usize;
    for (idx, ch) in text.char_indices() {
        let cls = bpe_run_class(ch);
        let ch_len = ch.len_utf8();
        let splitting_special_open = prev_ch == Some('<') && ch == '|';
        // `cl100k_base` caps numeric runs at 1..=3 digits (`\p{N}{1,3}`), so
        // only Letter / Space / Other runs can form oversized regex pieces.
        if cls != BpeRunClass::Digit && prev_class == Some(cls) {
            if run_bytes + ch_len > MAX_UNBROKEN_BPE_RUN_BYTES && !splitting_special_open {
                total = total.saturating_add(
                    bpe.encode_with_special_tokens(&text[chunk_start..idx])
                        .len(),
                );
                chunk_start = idx;
                run_bytes = ch_len;
                prev_ch = Some(ch);
                continue;
            }
            run_bytes += ch_len;
        } else {
            prev_class = Some(cls);
            run_bytes = ch_len;
        }
        prev_ch = Some(ch);
    }
    if chunk_start < text.len() {
        total = total.saturating_add(bpe.encode_with_special_tokens(&text[chunk_start..]).len());
    }
    total
}

/// Phase P6 (R1) — count tokens in `text` using OpenAI's `cl100k_base`
/// BPE encoding. This is the de-facto standard for Claude / GPT context
/// budgeting and is shipped with `tiktoken-rs` (the BPE table is embedded
/// in the crate, ~1.7 MB, so the count is offline-deterministic across
/// all hosts). The encoder is built lazily and cached process-wide via
/// `OnceLock` — `cl100k_base()` itself parses the embedded table on every
/// call, which adds a few ms; we pay that cost once.
///
/// Returns the token count. On the (vanishingly rare) cl100k_base init
/// failure, falls back to the prior `len/4` byte heuristic so a budget
/// request never hard-errors.
#[must_use]
pub fn count_tokens_cl100k(text: &str) -> usize {
    use std::sync::OnceLock;
    static BPE: OnceLock<Option<tiktoken_rs::CoreBPE>> = OnceLock::new();
    let bpe = BPE.get_or_init(|| tiktoken_rs::cl100k_base().ok());
    if let Some(bpe) = bpe.as_ref() {
        count_tokens_cl100k_linear(bpe, text)
    } else {
        // Defensive fallback — should never trigger in practice because
        // the BPE table is bundled in the crate, but we never want a
        // budget call to fail because of tokenizer init.
        text.len() / 4
    }
}

/// #10733 (`PERF-4B`) — pre-warm the process-wide `cl100k_base` BPE table so
/// the first `POST /api/v1/memories` or budget call does not pay the one-time
/// ~60–75 ms table-parse spike. Safe and idempotent to call multiple times.
pub fn warm_token_counter() {
    let _ = count_tokens_cl100k("");
}

/// Phase P6 — token cost of a memory's `content` only (not title), per
/// the R1 spec which budgets against the LLM context window. Title and
/// metadata are caller-side ornament; `content` is what gets stuffed
/// into the prompt.
#[must_use]
pub fn count_memory_tokens(mem: &Memory) -> usize {
    count_tokens_cl100k(&mem.content)
}

/// Phase P6 — kept for backward compatibility with the Task 1.11 byte-
/// heuristic surface. New code should use `count_memory_tokens`. The
/// returned value is now BPE-accurate (cl100k_base) rather than the
/// prior `len/4` estimate, so callers reading this through the public
/// API get the more accurate value automatically.
#[must_use]
pub fn estimate_memory_tokens(mem: &Memory) -> usize {
    count_memory_tokens(mem)
}

/// Phase P6 — outcome of applying a token budget to a ranked recall
/// list. Carries everything `mcp::handle_recall` needs to populate the
/// new RecallMeta block (`budget_tokens_used`, `budget_tokens_remaining`,
/// `memories_dropped`, `budget_overflow`).
#[derive(Debug, Clone)]
pub struct BudgetOutcome {
    /// Cumulative cl100k_base token count of the returned content.
    pub tokens_used: usize,
    /// `budget - tokens_used`, saturating at 0. `None` when no budget set.
    pub tokens_remaining: Option<usize>,
    /// How many candidates the budget cut from the ranked list.
    pub memories_dropped: usize,
    /// True iff the highest-ranked memory alone exceeded the budget and
    /// was returned anyway (R1 guarantee: at least one memory if any
    /// matched). Always false when no budget is set.
    pub budget_overflow: bool,
}

/// Phase P6 (R1) — context-budget greedy fill. Iterates over scored
/// candidates in rank order; stops at the first memory whose inclusion
/// would exceed the budget — UNLESS the output is still empty, in
/// which case the highest-ranked memory is returned anyway with
/// `budget_overflow = true`. This preserves the R1 guarantee that a
/// successful recall always returns at least one result when any
/// matched, even if the user supplied an unrealistically tight budget.
///
/// When `budget_tokens` is `None`, every candidate is returned and the
/// `tokens_used` tally falls back to the cheap byte-heuristic (`len/4`)
/// — running cl100k_base on every recall regardless of caller intent
/// would impose ~200 ms cold-start (BPE table parse) and several ms per
/// memory on the hot path. The heuristic is byte-exact-deterministic,
/// honoring the prior Task 1.11 contract for "observe the cost without
/// enforcing it". When `budget_tokens` is `Some(_)`, the BPE-accurate
/// cl100k count is used because the caller cares enough about the
/// number to enforce on it. When `budget_tokens` is `Some(0)`, **zero
/// memories are returned** with `budget_overflow = false` — the spec
/// semantics for "no budget at all, please" (R1 §6 acceptance #3).
#[must_use]
pub fn apply_token_budget(
    scored: Vec<(Memory, f64)>,
    budget_tokens: Option<usize>,
) -> (Vec<(Memory, f64)>, BudgetOutcome) {
    let total_candidates = scored.len();

    // Phase P6 — explicit `0` budget short-circuits to an empty result.
    // Per the R1 acceptance test `budget_tokens_zero_returns_zero_memories`,
    // this is a deliberate no-op fill (overflow is *false* — the user
    // said "give me nothing").
    if budget_tokens == Some(0) {
        return (
            Vec::new(),
            BudgetOutcome {
                tokens_used: 0,
                tokens_remaining: Some(0),
                memories_dropped: total_candidates,
                budget_overflow: false,
            },
        );
    }

    // No-budget fast path: skip cl100k entirely. The byte heuristic is
    // a few ns vs. the BPE encoder's couple-of-µs per memory plus the
    // one-shot ~200 ms init. Bench harness benchmarks recall with
    // `budget_tokens=None`; this keeps the hot path cl100k-free.
    if budget_tokens.is_none() {
        let mut used: usize = 0;
        let mut out: Vec<(Memory, f64)> = Vec::with_capacity(scored.len());
        for (mem, score) in scored {
            used = used.saturating_add(mem.content.len() / 4);
            out.push((mem, score));
        }
        return (
            out,
            BudgetOutcome {
                tokens_used: used,
                tokens_remaining: None,
                memories_dropped: 0,
                budget_overflow: false,
            },
        );
    }

    // Budget path — caller asked for enforcement, so spend the tokens
    // for accurate cl100k accounting.
    let mut used: usize = 0;
    let mut out: Vec<(Memory, f64)> = Vec::with_capacity(scored.len());
    let mut overflow = false;

    for (mem, score) in scored {
        let cost = count_memory_tokens(&mem);
        if let Some(budget) = budget_tokens
            && used.saturating_add(cost) > budget
        {
            // R1 always-return-at-least-one guarantee: if we've collected
            // nothing yet, take the top-ranked memory and flag overflow.
            if out.is_empty() {
                used = used.saturating_add(cost);
                out.push((mem, score));
                overflow = true;
            }
            break;
        }
        used = used.saturating_add(cost);
        out.push((mem, score));
    }

    let dropped = total_candidates.saturating_sub(out.len());
    let tokens_remaining = budget_tokens.map(|b| b.saturating_sub(used));
    (
        out,
        BudgetOutcome {
            tokens_used: used,
            tokens_remaining,
            memories_dropped: dropped,
            budget_overflow: overflow,
        },
    )
}

/// Recall — fuzzy OR search + optional semantic blend. Pure since #1953:
/// it appends `recall_observations` rows only; the periodic fold job applies
/// the access count and the per-tier TTL floor-extend, and no recall path
/// promotes a tier (removed by v1.0.0 Boids item 1, vote 4d3ea1c5).
/// Task 1.11: after ranking, applies optional `budget_tokens` cap.
/// Phase P6: returns the full `BudgetOutcome` (tokens_used,
/// tokens_remaining, memories_dropped, budget_overflow) instead of just
/// the prior bare `tokens_used`. Callers that only need `tokens_used`
/// read `outcome.tokens_used`.
#[allow(clippy::too_many_arguments)]
/// v0.6.3.1 (P3): keyword-only recall with retrieval-stage telemetry.
///
/// Identical to [`recall`] but additionally returns a [`crate::models::RecallTelemetry`]
/// describing the FTS5 candidate count (HNSW count is always 0 for this
/// path — no semantic stage runs). MCP `handle_recall` uses this to build
/// the `meta` block; [`recall`] is preserved as a thin wrapper for
/// existing callers (HTTP handlers, CLI, bench).
#[allow(clippy::too_many_arguments)]
pub fn recall_with_telemetry(
    conn: &Connection,
    context: &str,
    namespace: Option<&str>,
    limit: usize,
    tags_filter: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
    short_extend: i64,
    mid_extend: i64,
    as_agent: Option<&str>,
    budget_tokens: Option<usize>,
    // v0.7.0 WT-1-E — when false (default), recall excludes archived
    // sources whose atoms now surface in their place. When true, the
    // archive-filter WHERE clause is dropped so forensic-export and
    // explicit auditor recall returns both atoms and sources.
    include_archived: bool,
    // v0.7.0 Form 4 / Cluster-A PERF-3 — push `--source-uri-prefix`
    // into the SQL WHERE so the partial `idx_memories_source_uri`
    // index covers the lookup and excluded rows never enter the
    // top-K. See [`recall`] for the contract.
    source_uri_prefix: Option<&str>,
    // v0.8.0 #1720 A3 — read-path visibility caller. See [`recall`].
    caller: Option<&str>,
    // v1.0.0 #1834 — claim-bitemporal AS-OF, threaded to `recall`.
    valid_at: Option<&str>,
) -> Result<(
    Vec<(Memory, f64)>,
    BudgetOutcome,
    crate::models::RecallTelemetry,
)> {
    let (results, outcome) = recall(
        conn,
        context,
        namespace,
        limit,
        tags_filter,
        since,
        until,
        short_extend,
        mid_extend,
        as_agent,
        budget_tokens,
        include_archived,
        source_uri_prefix,
        caller,
        valid_at,
    )?;
    let telemetry = crate::models::RecallTelemetry {
        fts_candidates: results.len(),
        hnsw_candidates: 0,
        blend_weight_avg: 0.0,
        embedding_dim_mismatch: 0,
        // v1.0.0 #2167 — keyword-only recall never runs the space gate.
        embedding_space_mismatch: 0,
        embedding_unverified_space: 0,
    };
    Ok((results, outcome, telemetry))
}

/// v1.0.0 #2338 (FBL-33) — multiplicative recall-score penalty for a
/// contradiction-conserved SOFT LOSER (the G7 #1824 marker
/// `metadata.contradiction_soft_loser`, written by
/// [`conserve_contradiction`]). The marker's own contract ("recall
/// ranking may consult it") had ZERO ranking consumers, so an
/// LLM-confirmed-contradicted long-tier row kept outranking its fresh
/// winner at full score. Reversible + node-local exactly like the marker
/// itself: clearing the marker (the G7 rollback) restores full rank.
pub const SOFT_LOSER_SCORE_FACTOR: f64 = 0.5;

/// #3927 (Boids item 3 part 4) — the ONE hybrid-lane predicate: the fused
/// recall score multiplier for a row carrying the G7 soft-loser marker
/// (`SOFT_LOSER_SCORE_FACTOR`), else `1.0`. Applied to the FUSED score on BOTH
/// backends so the keyword AND the semantic halves are down-weighted (#2338).
#[must_use]
pub fn soft_loser_penalty(metadata: &serde_json::Value) -> f64 {
    let loser = metadata
        .get(crate::models::field_names::CONTRADICTION_SOFT_LOSER)
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    if loser { SOFT_LOSER_SCORE_FACTOR } else { 1.0 }
}
