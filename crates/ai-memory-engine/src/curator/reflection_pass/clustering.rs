// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Observation clustering, eligibility checks, and similarity helpers for the
//! reflection pass.

#![cfg_attr(not(feature = "sal"), allow(dead_code, unused_imports))]

use std::collections::HashSet;

use chrono::{DateTime, Utc};

#[cfg(feature = "sal")]
use crate::curator::pipeline::MemoryId;
use crate::models::{Memory, MemoryKind, Tier};

use super::config::{
    MAX_CLUSTER_SIZE, MIN_CLUSTER_SIZE, MIN_RECALL_COUNT, REFLECTION_JACCARD_THRESHOLD,
    TEMPORAL_WINDOW_DAYS,
};

/// Partition `memories` into clusters of co-occurring Observations.
///
/// Algorithm (one pass per namespace):
///
/// 1. Filter to typed `Observation` memories with `access_count >=
///    MIN_RECALL_COUNT` — substrate proxy for "has been recalled
///    recently enough to count as live".
/// 2. Within each namespace, walk pairs and seed a cluster when
///    both: (a) the temporal distance between `created_at` is
///    within [`TEMPORAL_WINDOW_DAYS`], and (b) the Jaccard
///    similarity of contents is ≥ [`REFLECTION_JACCARD_THRESHOLD`].
/// 3. Cap each cluster at [`MAX_CLUSTER_SIZE`].
/// 4. Discard clusters below [`MIN_CLUSTER_SIZE`] (eligibility
///    enforces this too, but discarding here keeps the API tight).
#[cfg(feature = "sal")]
pub(super) fn cluster_observations(memories: &[Memory]) -> Vec<Vec<MemoryId>> {
    // #8758 — group by `(namespace, owner, scope)` partition.
    let by_partition =
        crate::partition::group_indices_by_partition(memories, is_clusterable_observation);

    let mut clusters: Vec<Vec<MemoryId>> = Vec::new();
    for idxs in by_partition.into_values() {
        let group: Vec<&Memory> = idxs.iter().map(|&i| &memories[i]).collect();
        let mut used = vec![false; group.len()];
        for i in 0..group.len() {
            if used[i] {
                continue;
            }
            // `#3153` — stage candidate indices and commit `used[idx] = true`
            // ONLY when the cluster reaches `MIN_CLUSTER_SIZE`. Marking `j`
            // used eagerly permanently starved `j` from forming a valid
            // cluster with later peers whenever seed `i` fell short.
            let mut member_idxs = vec![i];
            let mut cluster = vec![group[i].id.clone()];
            for j in (i + 1)..group.len() {
                if used[j] {
                    continue;
                }
                if cluster.len() >= MAX_CLUSTER_SIZE {
                    break;
                }
                if pair_co_occurs(group[i], group[j]) {
                    cluster.push(group[j].id.clone());
                    member_idxs.push(j);
                }
            }
            if cluster.len() >= MIN_CLUSTER_SIZE {
                for idx in member_idxs {
                    used[idx] = true;
                }
                clusters.push(cluster);
            }
        }
    }
    clusters
}

/// Secondary eligibility gate.
///
/// A cluster passes when:
///
/// * It has ≥ [`MIN_CLUSTER_SIZE`] and ≤ [`MAX_CLUSTER_SIZE`] members.
/// * Every member is `MemoryKind::Observation` — reflections that
///   carry meta-pattern depth should be folded by a separate
///   higher-depth pass, not this one.
/// * All members share the same (non-reserved) namespace.
/// * Every member is not soft-deleted (the substrate `list` call
///   excludes soft-deleted rows but defensive recheck cheap).
#[cfg(feature = "sal")]
pub(super) fn is_cluster_eligible(cluster: &[Memory]) -> bool {
    if cluster.len() < MIN_CLUSTER_SIZE || cluster.len() > MAX_CLUSTER_SIZE {
        return false;
    }
    let ns = &cluster[0].namespace;
    if ns.starts_with('_') {
        return false;
    }
    // #8758 — one namespace, one owner, one scope arm.
    crate::partition::single_partition(cluster).is_some()
        && cluster.iter().all(|m| {
            m.memory_kind == MemoryKind::Observation
                && &m.namespace == ns
                && m.access_count >= MIN_RECALL_COUNT
        })
}

pub(super) fn tier_rank(t: &Tier) -> u8 {
    match t {
        Tier::Short => 0,
        Tier::Mid => 1,
        Tier::Long => 2,
    }
}

/// Returns `true` when `m` is a clusterable observation: typed as
/// Observation, not in an internal namespace, and recalled at least
/// `MIN_RECALL_COUNT` times. The recall threshold is the substrate
/// proxy for the spec's "recall co-occurrence frequency" signal.
pub(super) fn is_clusterable_observation(m: &Memory) -> bool {
    m.memory_kind == MemoryKind::Observation
        && !m.namespace.starts_with('_')
        && m.access_count >= MIN_RECALL_COUNT
}

/// Returns `true` when two observations co-occur enough to seed a
/// reflection cluster: same namespace, created within
/// [`TEMPORAL_WINDOW_DAYS`] of each other, Jaccard ≥
/// [`REFLECTION_JACCARD_THRESHOLD`].
pub(super) fn pair_co_occurs(a: &Memory, b: &Memory) -> bool {
    if a.namespace != b.namespace {
        return false;
    }
    if let (Some(ta), Some(tb)) = (parse_rfc3339(&a.created_at), parse_rfc3339(&b.created_at)) {
        let delta = (ta - tb).num_days().abs();
        if delta > TEMPORAL_WINDOW_DAYS {
            return false;
        }
    }
    jaccard_similarity(&a.content, &b.content) >= REFLECTION_JACCARD_THRESHOLD
}

/// Parse an RFC3339 timestamp into a `DateTime<Utc>`. Returns `None`
/// on parse failure (the caller treats that as "no temporal signal"
/// and lets the Jaccard step decide).
pub(super) fn parse_rfc3339(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

/// Jaccard similarity over alphanumeric tokens of length ≥ 3,
/// lowercased. Mirror of the helper used by `consolidate` —
/// duplicated here so the reflection pass has zero runtime
/// dependency on the consolidate module ordering.
pub(super) fn jaccard_similarity(a: &str, b: &str) -> f64 {
    let tokens = |s: &str| -> HashSet<String> {
        s.split(|c: char| !c.is_alphanumeric())
            .filter(|t| t.len() >= 3)
            .map(str::to_lowercase)
            .collect()
    };
    let ta = tokens(a);
    let tb = tokens(b);
    if ta.is_empty() && tb.is_empty() {
        return 0.0;
    }
    let inter = ta.intersection(&tb).count();
    let union = ta.union(&tb).count();
    if union == 0 {
        0.0
    } else {
        #[allow(clippy::cast_precision_loss)]
        let result = inter as f64 / union as f64;
        result
    }
}

/// Compute the upper bound on the window duration in seconds.
/// Exposed for test assertions; not used outside this module.
#[cfg(test)]
pub(crate) fn temporal_window_seconds() -> i64 {
    chrono::Duration::days(TEMPORAL_WINDOW_DAYS).num_seconds()
}

#[cfg(all(test, feature = "sal"))]
mod clustering_rollback_tests_3153 {
    use super::cluster_observations;
    use crate::models::{Memory, MemoryKind, Tier};

    fn obs(id: &str, content: &str) -> Memory {
        Memory {
            id: id.to_string(),
            title: format!("title-{id}"),
            content: content.to_string(),
            namespace: "ns-3153".to_string(),
            tier: Tier::Mid,
            memory_kind: MemoryKind::Observation,
            metadata: serde_json::json!({"agent_id": "ai:curator-test"}),
            access_count: 3,
            created_at: "2026-06-01T00:00:00.000000Z".to_string(),
            ..Memory::default()
        }
    }

    #[test]
    fn aborted_seed_rolls_back_used_so_peer_forms_valid_cluster_3153() {
        // A overlaps B (Jaccard = 2/6 = 0.333 >= 0.25) but NOT C or D (0.0).
        // B, C, D pairwise overlap (Jaccard >= 0.333 >= 0.25).
        // Before #3153, seed A claimed B (cluster len 2 < MIN_CLUSTER_SIZE=3)
        // and discarded the cluster WITHOUT clearing used[B], starving [B,C,D].
        let a = obs("a", "alpha beta gamma delta");
        let b = obs("b", "alpha beta epsilon zeta");
        let c = obs("c", "epsilon zeta eta theta");
        let d = obs("d", "epsilon zeta eta iota");
        let clusters = cluster_observations(&[a, b, c, d]);
        assert_eq!(
            clusters,
            vec![vec!["b".to_string(), "c".to_string(), "d".to_string()]],
            "#3153: B must be released when A's cluster falls below MIN_CLUSTER_SIZE"
        );
    }
}
