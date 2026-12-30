// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10839` — Recall correction annotations (`superseded_by` / `contradicted_by`)
//! and additive `recall_coverage` blind-spot envelope (including Model Moot
//! `scan_completeness`, `cutoff_reason`, and `cutoff_boundary` refinements).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Compact summary reference for an active `supersedes` or `contradicts`
/// memory attached to a recalled row (`#10839`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecallCorrectionRef {
    pub id: String,
    pub title: String,
    pub relation: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
}

/// Active correction/dissent annotations batched for one recalled memory row.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecallAnnotations {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub superseded_by: Vec<RecallCorrectionRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contradicted_by: Vec<RecallCorrectionRef>,
}

/// Exhaustiveness classification of a recall scan (`#10839` Model Moot
/// refinement `agt_hcEb4aRBIXfi`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanCompleteness {
    /// Exhaustive scan confirmed 0 matching rows in scope.
    CheckedEmpty,
    /// Exhaustive non-empty scan — every matching candidate in scope was returned.
    Complete,
    /// Scan stopped at a candidate/page/time/post-filter ceiling with
    /// uninspected or omitted rows remaining; callers must treat 0 results as
    /// unknown and must not advance any scan cursor.
    ScopePartial,
}

/// Typed ceiling naming why `scan_completeness == "scope_partial"`
/// (`#10839` Model Moot refinement `agt_jAAmBvxtzGk3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CutoffReason {
    CandidateCap,
    PageLimit,
    TimeBudget,
    PostFilter,
}

/// Structured diagnostic marker naming where a `scope_partial` scan stopped so
/// callers can compare `(cutoff_reason, cutoff_boundary)` across retries and
/// avoid blind retry livelocks (`#10839`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CutoffBoundary {
    pub inspected_candidates: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_tokens: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped_by_post_filter: Option<usize>,
}

/// Strictly additive blind-spot coverage envelope returned on `memory_recall`
/// responses (`#10839`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecallCoverage {
    pub total_candidates: usize,
    pub returned: usize,
    pub omitted: usize,
    pub contradictions_attached: usize,
    pub superseded_annotated: usize,
    pub scan_completeness: ScanCompleteness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutoff_reason: Option<CutoffReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutoff_boundary: Option<CutoffBoundary>,
}

/// Pure inputs to [`RecallCoverage::build`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RecallCoverageInputs {
    /// Total candidates observed before budget truncation and post-filters
    /// (at least `returned`).
    pub total_candidates: usize,
    /// Final number of memories returned to the caller.
    pub returned: usize,
    /// Effective query page limit (`limit.min(50)`).
    pub effective_limit: usize,
    /// Number of rows fetched by the storage stage before post-filters
    /// (used to detect page-limit truncation when `fetched >= effective_limit`).
    pub fetched_pre_filter: usize,
    /// Rows dropped by `budget_tokens` truncation.
    pub budget_dropped: usize,
    /// Rows dropped by post-filters (form4, kinds, confidence_tier, visibility, min_score).
    pub post_filter_dropped: usize,
    /// Optional token budget requested by caller.
    pub budget_tokens: Option<usize>,
    /// Total active `contradicted_by` refs attached across returned rows.
    pub contradictions_attached: usize,
    /// Count of returned rows annotated with one or more `superseded_by` refs.
    pub superseded_annotated: usize,
    /// `#10839` — true when the storage/candidate pool hit an internal
    /// candidate ceiling before ranking completed.
    pub hit_candidate_cap: bool,
    /// `#10839` — true when a wall-clock query/embed/rerank time budget
    /// truncated scoring or degraded recall.
    pub hit_time_budget: bool,
}

impl RecallCoverage {
    /// Build a deterministic [`RecallCoverage`] envelope from measured stage counts.
    #[must_use]
    pub fn build(inputs: RecallCoverageInputs) -> Self {
        let total_candidates = inputs.total_candidates.max(inputs.returned);
        let omitted = total_candidates.saturating_sub(inputs.returned);
        let hit_page_limit =
            inputs.effective_limit > 0 && inputs.fetched_pre_filter >= inputs.effective_limit;
        let hit_budget = inputs.budget_dropped > 0
            || inputs
                .budget_tokens
                .is_some_and(|b| b == 0 && total_candidates > 0);
        let hit_post_filter = inputs.post_filter_dropped > 0;

        let cutoff_reason = if inputs.hit_time_budget {
            Some(CutoffReason::TimeBudget)
        } else if inputs.hit_candidate_cap {
            Some(CutoffReason::CandidateCap)
        } else if hit_post_filter {
            Some(CutoffReason::PostFilter)
        } else if hit_budget || hit_page_limit || omitted > 0 {
            Some(CutoffReason::PageLimit)
        } else {
            None
        };

        let scan_completeness = if cutoff_reason.is_some() {
            ScanCompleteness::ScopePartial
        } else if inputs.returned == 0 {
            ScanCompleteness::CheckedEmpty
        } else {
            ScanCompleteness::Complete
        };

        let cutoff_boundary = cutoff_reason.map(|_| CutoffBoundary {
            inspected_candidates: total_candidates,
            limit: Some(inputs.effective_limit),
            budget_tokens: inputs.budget_tokens,
            dropped_by_post_filter: (inputs.post_filter_dropped > 0)
                .then_some(inputs.post_filter_dropped),
        });

        Self {
            total_candidates,
            returned: inputs.returned,
            omitted,
            contradictions_attached: inputs.contradictions_attached,
            superseded_annotated: inputs.superseded_annotated,
            scan_completeness,
            cutoff_reason,
            cutoff_boundary,
        }
    }
}

/// Attach batched `superseded_by` and `contradicted_by` summary arrays onto
/// serialized recall memory JSON objects, returning
/// `(contradictions_attached, superseded_annotated)`.
///
/// Only non-empty arrays are inserted so unaffected rows preserve their exact
/// existing JSON shape.
pub fn attach_correction_annotations(
    memories: &mut [Value],
    annotations: &HashMap<String, RecallAnnotations>,
) -> (usize, usize) {
    let mut contradictions_attached = 0_usize;
    let mut superseded_annotated = 0_usize;
    for mem in memories.iter_mut() {
        let Some(obj) = mem.as_object_mut() else {
            continue;
        };
        let Some(id) = obj.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(ann) = annotations.get(id) else {
            continue;
        };
        if !ann.superseded_by.is_empty() {
            superseded_annotated = superseded_annotated.saturating_add(1);
            obj.insert("superseded_by".to_string(), json!(ann.superseded_by));
        }
        if !ann.contradicted_by.is_empty() {
            contradictions_attached =
                contradictions_attached.saturating_add(ann.contradicted_by.len());
            obj.insert("contradicted_by".to_string(), json!(ann.contradicted_by));
        }
    }
    (contradictions_attached, superseded_annotated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_distinguishes_checked_empty_complete_and_scope_partial() {
        let empty = RecallCoverage::build(RecallCoverageInputs {
            total_candidates: 0,
            returned: 0,
            effective_limit: 10,
            ..Default::default()
        });
        assert_eq!(empty.scan_completeness, ScanCompleteness::CheckedEmpty);
        assert!(empty.cutoff_reason.is_none());
        assert!(empty.cutoff_boundary.is_none());

        let complete = RecallCoverage::build(RecallCoverageInputs {
            total_candidates: 3,
            returned: 3,
            effective_limit: 10,
            fetched_pre_filter: 3,
            contradictions_attached: 1,
            superseded_annotated: 1,
            ..Default::default()
        });
        assert_eq!(complete.scan_completeness, ScanCompleteness::Complete);
        assert_eq!(complete.omitted, 0);
        assert_eq!(complete.contradictions_attached, 1);
        assert_eq!(complete.superseded_annotated, 1);
        assert!(complete.cutoff_reason.is_none());

        let page_cut = RecallCoverage::build(RecallCoverageInputs {
            total_candidates: 10,
            returned: 10,
            effective_limit: 10,
            fetched_pre_filter: 10,
            ..Default::default()
        });
        assert_eq!(page_cut.scan_completeness, ScanCompleteness::ScopePartial);
        assert_eq!(page_cut.cutoff_reason, Some(CutoffReason::PageLimit));
        assert_eq!(
            page_cut.cutoff_boundary.as_ref().map(|b| b.limit),
            Some(Some(10))
        );

        let post_filtered_empty = RecallCoverage::build(RecallCoverageInputs {
            total_candidates: 5,
            returned: 0,
            effective_limit: 10,
            fetched_pre_filter: 5,
            post_filter_dropped: 5,
            ..Default::default()
        });
        assert_eq!(
            post_filtered_empty.scan_completeness,
            ScanCompleteness::ScopePartial
        );
        assert_eq!(
            post_filtered_empty.cutoff_reason,
            Some(CutoffReason::PostFilter)
        );

        let candidate_cap = RecallCoverage::build(RecallCoverageInputs {
            total_candidates: 100,
            returned: 10,
            effective_limit: 10,
            fetched_pre_filter: 10,
            hit_candidate_cap: true,
            ..Default::default()
        });
        assert_eq!(
            candidate_cap.scan_completeness,
            ScanCompleteness::ScopePartial
        );
        assert_eq!(
            candidate_cap.cutoff_reason,
            Some(CutoffReason::CandidateCap)
        );

        let time_budget = RecallCoverage::build(RecallCoverageInputs {
            total_candidates: 10,
            returned: 5,
            effective_limit: 10,
            fetched_pre_filter: 5,
            hit_time_budget: true,
            ..Default::default()
        });
        assert_eq!(
            time_budget.scan_completeness,
            ScanCompleteness::ScopePartial
        );
        assert_eq!(time_budget.cutoff_reason, Some(CutoffReason::TimeBudget));
        assert_eq!(post_filtered_empty.omitted, 5);
        assert_eq!(
            post_filtered_empty
                .cutoff_boundary
                .as_ref()
                .and_then(|b| b.dropped_by_post_filter),
            Some(5)
        );
    }
}
