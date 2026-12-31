// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10839` + `#10843` recall continuity helpers:
//! - opportunistic throttled stdio `fold_recall_accesses` (`#10843` Item #1)
//! - single-query batched correction/contradiction attachment + `recall_coverage` (`#10839`)
//! - `retracted_only` query over retracted/superseded claims (`#10839`)

use crate::db;
use crate::models::{
    ConfidenceTier, Memory, MemoryKind, RecallCoverage, RecallCoverageInputs,
    attach_correction_annotations,
};
use crate::observations;
use crate::param_names;
use serde_json::Value;

const OBSERVATIONS_TRACE_TARGET: &str = "observations";
pub(super) const HANDLE_RECALL_DTO_SITE: &str = "handle_recall_dto";

/// Parse a `recall_observations.observed_at` timestamp in either RFC3339 or
/// SQLite `datetime('now')` (`YYYY-MM-DD HH:MM:SS[.fff]`) UTC format.
fn parse_observation_timestamp_utc(raw: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let trimmed = raw.trim();
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&chrono::Utc));
    }
    chrono::NaiveDateTime::parse_from_str(
        trimmed,
        crate::models::field_names::SQLITE_DATETIME_FRAC_FMT,
    )
    .or_else(|_| chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S"))
    .ok()
    .map(|ndt| ndt.and_utc())
}

/// `#10843` (Item #1, refined via `#10646 G-06` / `#3930`) — opportunistic,
/// throttled, `SQLITE_BUSY`-safe `fold_recall_accesses` for stdio MCP sessions.
///
/// Respects `AI_MEMORY_ACCESS_FOLD_INTERVAL_SECS` (`0` disables automatic fold)
/// and fires once the oldest unfolded `recall_observations` row is at least
/// `interval_secs` old. Best-effort: lock contention, read-only connections, or
/// record-stop refusals never fail the recall response.
pub(super) fn maybe_fold_recall_accesses_opportunistic(
    conn: &rusqlite::Connection,
    resolved_ttl: &crate::config::ResolvedTtl,
) {
    let interval_secs = crate::config::access_fold_interval_secs();
    if interval_secs == 0 || !observations::table_exists(conn) {
        return;
    }
    let oldest_raw: Option<String> = match conn.query_row(
        "SELECT observed_at FROM recall_observations \
         WHERE folded = 0 ORDER BY rowid ASC LIMIT 1",
        [],
        |r| r.get(0),
    ) {
        Ok(v) => Some(v),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(e) => {
            tracing::debug!(target: OBSERVATIONS_TRACE_TARGET, "stdio fold probe skipped: {e}");
            return;
        }
    };
    let Some(oldest_dt) = oldest_raw
        .as_deref()
        .and_then(parse_observation_timestamp_utc)
    else {
        return;
    };
    let age_secs = (chrono::Utc::now() - oldest_dt).num_seconds();
    let threshold = i64::try_from(interval_secs).unwrap_or(i64::MAX);
    if age_secs < threshold {
        return;
    }
    match db::fold_recall_accesses(
        conn,
        resolved_ttl.short_extend_secs,
        resolved_ttl.mid_extend_secs,
    ) {
        Ok(0) => {}
        Ok(n) => {
            tracing::debug!(target: OBSERVATIONS_TRACE_TARGET, folded_memories = n, "stdio opportunistic fold applied");
        }
        Err(e) => {
            tracing::debug!(target: OBSERVATIONS_TRACE_TARGET, "stdio opportunistic fold skipped: {e}");
        }
    }
}

/// `#10839` — attach active `superseded_by` / `contradicted_by` refs in one
/// batched SQL query and assemble the additive `recall_coverage` envelope.
#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_corrections_and_coverage(
    conn: &rusqlite::Connection,
    memories: &mut [Value],
    caller: Option<&str>,
    requested_namespace: Option<&str>,
    as_agent: Option<&str>,
    effective_limit: usize,
    budget_tokens: Option<usize>,
    total_candidates: usize,
    fetched_pre_filter: usize,
    budget_dropped: usize,
    post_filter_dropped: usize,
) -> RecallCoverage {
    let ids: Vec<&str> = memories
        .iter()
        .filter_map(|m| m.get(param_names::ID).and_then(Value::as_str))
        .collect();
    let annotations = match db::batch_recall_correction_annotations(
        conn,
        &ids,
        caller,
        requested_namespace,
        as_agent,
    ) {
        Ok(map) => map,
        Err(e) => {
            tracing::warn!("batch_recall_correction_annotations failed (non-fatal): {e}");
            std::collections::HashMap::new()
        }
    };
    let (contradictions_attached, superseded_annotated) =
        attach_correction_annotations(memories, &annotations);
    RecallCoverage::build(RecallCoverageInputs {
        total_candidates,
        returned: memories.len(),
        effective_limit,
        fetched_pre_filter,
        budget_dropped,
        post_filter_dropped,
        budget_tokens,
        contradictions_attached,
        superseded_annotated,
        hit_candidate_cap: false,
        hit_time_budget: false,
    })
}

/// Filtered result of a `#10839` `retracted_only=true` query.
pub(super) struct RetractedRecallResult {
    pub memories: Vec<Value>,
    pub coverage: RecallCoverage,
    pub confidence_filtered_out: usize,
}

/// `#10839` — execute the `retracted_only=true` MCP recall path, applying all
/// caller-requested post-filters and attaching batched corrections + coverage.
#[allow(clippy::too_many_arguments)]
pub(super) fn run_retracted_only_recall(
    conn: &rusqlite::Connection,
    context: &str,
    namespace: Option<&str>,
    requested_namespace: Option<&str>,
    effective_limit: usize,
    tags: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
    as_agent: Option<&str>,
    caller: Option<&str>,
    has_citations_filter: bool,
    source_uri_prefix: Option<&str>,
    kinds_filter: Option<&[MemoryKind]>,
    confidence_tier_filter: Option<ConfidenceTier>,
    session_id: Option<&str>,
    session_tracker: &crate::reranker::SessionRecallTracker,
    min_score: Option<f64>,
    verbose_provenance: bool,
    budget_tokens: Option<usize>,
) -> Result<RetractedRecallResult, String> {
    let raw = db::recall_retracted_or_superseded(
        conn,
        context,
        namespace,
        effective_limit,
        tags,
        since,
        until,
        as_agent,
        caller,
    )
    .map_err(|e| crate::error_text::mcp_foreign_err(HANDLE_RECALL_DTO_SITE, e))?;
    let visible: Vec<(Memory, f64)> = raw
        .into_iter()
        .filter(|(m, _)| {
            crate::visibility::is_readable_on_query_with_scope(
                m,
                caller,
                requested_namespace,
                as_agent,
            )
        })
        .collect();
    let fetched_visible = visible.len();
    let filtered = crate::models::recall_filters::apply_form4_recall_filters(
        visible,
        has_citations_filter,
        source_uri_prefix,
    );
    let filtered: Vec<(Memory, f64)> = match kinds_filter {
        None => filtered,
        Some(allowed) => filtered
            .into_iter()
            .filter(|(m, _)| allowed.contains(&m.memory_kind))
            .collect(),
    };
    let confidence_before = filtered.len();
    let filtered: Vec<(Memory, f64)> = match confidence_tier_filter {
        None => filtered,
        Some(target) => filtered
            .into_iter()
            .filter(|(m, _)| m.confidence_tier() == target)
            .collect(),
    };
    let confidence_filtered_out = confidence_before - filtered.len();
    let filtered = crate::reranker::apply_session_recency_boost_with_min_score(
        filtered,
        session_id,
        session_tracker,
        min_score,
    );
    let post_filter_dropped = fetched_visible.saturating_sub(filtered.len());
    let mut memories =
        crate::recall_decorate::decorate_memory_many(&filtered, verbose_provenance, conn);
    let coverage = finalize_corrections_and_coverage(
        conn,
        &mut memories,
        caller,
        requested_namespace,
        as_agent,
        effective_limit,
        budget_tokens,
        fetched_visible,
        fetched_visible,
        0,
        post_filter_dropped,
    );
    Ok(RetractedRecallResult {
        memories,
        coverage,
        confidence_filtered_out,
    })
}

/// v0.7.0 Gap 3 (#886) — record one `recall_observations` row per returned
/// candidate under `recall_id`.
pub(super) fn record_recall_observations(
    conn: &rusqlite::Connection,
    recall_id: &str,
    memories_json: &[Value],
    retriever: &str,
    agent_id: Option<&str>,
    namespace: Option<&str>,
) {
    if !observations::table_exists(conn) {
        return;
    }
    let mut candidates: Vec<observations::Candidate<'_>> = Vec::with_capacity(memories_json.len());
    let mut id_holders: Vec<&str> = Vec::with_capacity(memories_json.len());
    for (idx, m) in memories_json.iter().enumerate() {
        if let Some(id) = m.get(param_names::ID).and_then(Value::as_str) {
            id_holders.push(id);
            let score = m.get("score").and_then(Value::as_f64).unwrap_or(0.0);
            #[allow(clippy::cast_possible_wrap)]
            let rank = (idx + 1) as i64;
            candidates.push(observations::Candidate {
                memory_id: id_holders
                    .last()
                    .copied()
                    .expect("just pushed id_holders above"),
                retriever,
                rank,
                score,
            });
        }
    }
    let attributed_agent = agent_id.filter(|id| observations::is_attributed_reader(Some(id)));
    if let Err(e) = observations::record_recall_with_identity(
        conn,
        recall_id,
        &candidates,
        attributed_agent,
        namespace,
    ) {
        tracing::warn!(target: OBSERVATIONS_TRACE_TARGET, recall_id = %recall_id, "record_recall failed (non-fatal): {e}");
    }
}

/// v0.8.0 #1709 §2.5 T3 (A2) — surface non-silent `confidence_tier` drop counts.
pub(super) fn insert_confidence_filter_meta(resp: &mut Value, filtered_out: usize) {
    let meta = resp
        .as_object_mut()
        .expect("recall response is always a JSON object")
        .entry("meta".to_string())
        .or_insert_with(|| serde_json::json!({}));
    meta["confidence_filtered_out"] = serde_json::json!(filtered_out);
    meta["had_filtered_candidates"] = serde_json::json!(filtered_out > 0);
}
