// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use anyhow::Result;
use rusqlite::Connection;

use crate::db;
use crate::models::{Memory, Tier};

use super::rollback_log::{commit_write_ahead, persist_write_ahead};
use super::{
    AutonomyLlm, CONSOLIDATE_COSINE_THRESHOLD, CONSOLIDATE_JACCARD_THRESHOLD,
    CONSOLIDATE_MAX_CLUSTER_SIZE, CURATOR_SOURCE_LABEL, RollbackEntry, tier_rank,
};

/// ERRORS-19 — read a row's stored embedding + space for the clustering
/// gate, distinguishing a genuinely-missing embedding from a FAILED read.
///
/// Both degrade to `None`, which per #1774 blocks the merge for that
/// row's pairs (fail-safe: no cosine, no destructive merge). The pre-fix
/// `.ok().flatten()` collapsed the two cases with no operator signal, so
/// a database that had started failing embedding reads looked exactly
/// like a corpus with no embeddings: consolidation silently did nothing,
/// cycle after cycle, with nothing in the logs. Log the `Err` before
/// degrading.
fn embedding_for_clustering(conn: &Connection, id: &str) -> Option<(Vec<f32>, Option<String>)> {
    match db::get_embedding_with_space(conn, id) {
        Ok(found) => found,
        Err(e) => {
            tracing::warn!(
                memory_id = %id,
                error = %e,
                "autonomy: embedding read failed; treating as no-embedding \
                 (this row will not be considered for consolidation this cycle)"
            );
            None
        }
    }
}

/// v0.7.0 R3-S2 — Two-stage clustering per playbook §2.7 /
/// ROADMAP §5.2:
///
///   1. **Jaccard pre-filter** (cheap, O(N) per pair) — pairs that
///      fail [`CONSOLIDATE_JACCARD_THRESHOLD`] are dropped without
///      paying the embedding lookup. This keeps the pass fast on the
///      typical workload (most pairs are obviously unrelated).
///   2. **Cosine primary** — pairs that survive Jaccard are scored
///      against [`CONSOLIDATE_COSINE_THRESHOLD`] on their 384d
///      MiniLM embeddings (`db::get_embedding`). Above-threshold
///      pairs join the cluster.
///
/// When *either* memory in a pair has no embedding row (e.g.,
/// keyword-tier deployment that never ran the embedder, or an
/// oversize / never-embedded row), the pair does **NOT** cluster
/// (#1774, 5-agent vote 4d3ea1c5): a destructive consolidation merge
/// requires the cosine safety gate on both sides and is never decided
/// on Jaccard lexical overlap alone. Two distinct memories can share
/// high Jaccard (templated content), so lexical overlap is not a safe
/// basis for a merge-and-delete. This mirrors the substrate's
/// skip-on-missing-embedding posture for the other destructive path
/// (`proactive_conflict_check` filters `embedding IS NOT NULL`).
/// Un-embedded corpora no longer auto-consolidate (documented behaviour
/// change). The function never errors on a DB read miss; a missing
/// embedding simply blocks the merge for that pair.
pub(crate) fn find_consolidation_clusters(
    conn: &Connection,
    candidates: &[Memory],
) -> Vec<Vec<Memory>> {
    // Group by `(namespace, owner, scope)` partition first (#8758) — we
    // never merge across namespaces, owners or scopes.
    let by_partition =
        crate::partition::group_indices_by_partition(candidates, |m| !m.namespace.starts_with('_'));

    let mut clusters: Vec<Vec<Memory>> = Vec::new();
    for idxs in by_partition.into_values() {
        let group: Vec<&Memory> = idxs.iter().map(|&i| &candidates[i]).collect();
        let mut used = vec![false; group.len()];
        for i in 0..group.len() {
            if used[i] {
                continue;
            }
            let mut cluster = vec![group[i].clone()];
            used[i] = true;
            // Cache the seed memory's embedding + its `embedding_space`
            // provenance (looked up once per outer-loop iteration). `None`
            // means "embedding missing for this memory" — per #1774 a
            // missing embedding on either side blocks the merge for that
            // pair.
            let seed_emb = embedding_for_clustering(conn, &group[i].id);
            for j in (i + 1)..group.len() {
                if used[j] {
                    continue;
                }
                if cluster.len() >= CONSOLIDATE_MAX_CLUSTER_SIZE {
                    break;
                }
                // Stage 1 — Jaccard pre-filter (cheap).
                let j_sim = jaccard_similarity(&group[i].content, &group[j].content);
                if j_sim < CONSOLIDATE_JACCARD_THRESHOLD {
                    continue;
                }
                // Stage 2 — cosine primary, when embeddings exist
                // for both sides of the pair.
                let pair_emb = embedding_for_clustering(conn, &group[j].id);
                let matches_cluster = match (seed_emb.as_ref(), pair_emb.as_ref()) {
                    // v1.0.0 #2167 (#2181) — a stored-vs-stored cosine is
                    // meaningful ONLY when both vectors share the SAME
                    // non-NULL embedding space. A mixed-space corpus (a
                    // same-dim model swap, or NULL-provenance legacy rows)
                    // must never be clustered/merged as a near-duplicate:
                    // the cosine would be a meaningless cross-space number
                    // feeding a destructive MERGE. This extends the #1774
                    // missing-embedding-blocks-merge posture to
                    // mismatched-space-blocks-merge (degrade-never-corrupt
                    // applies to merge decisions too).
                    (Some((a, space_a)), Some((b, space_b)))
                        if space_a.is_some() && space_a == space_b =>
                    {
                        let cos = f64::from(crate::embeddings::Embedder::cosine_similarity(a, b));
                        cos >= CONSOLIDATE_COSINE_THRESHOLD
                    }
                    // #1774 (5-agent vote 4d3ea1c5) — at least one side
                    // has no embedding (or, #2181, the two carry
                    // different / NULL spaces), so there is no trustworthy
                    // cosine value. A destructive merge is never decided on
                    // Jaccard lexical overlap alone: the pair does NOT
                    // cluster.
                    _ => false,
                };
                if matches_cluster {
                    cluster.push(group[j].clone());
                    used[j] = true;
                }
            }
            if cluster.len() >= 2 {
                clusters.push(cluster);
            }
        }
    }
    clusters
}

pub(super) fn jaccard_similarity(a: &str, b: &str) -> f64 {
    use std::collections::HashSet;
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

/// What Pass-1 did for one cluster: the reversible entry, and whether this
/// call already PERSISTED it (#3692 write-ahead — real mode) or left it
/// for the caller to count (dry run).
pub(super) struct ClusterOutcome {
    pub(super) entry: RollbackEntry,
    pub(super) persisted: bool,
}

/// v1.0.0 #3692 — the ONE error text for a write-ahead that could not be
/// persisted: the cluster is left untouched (nothing deleted, nothing
/// tombstoned) and the cycle's destructive passes halt.
pub(crate) const ROLLBACK_WRITE_AHEAD_FAILED: &str =
    "rollback write-ahead failed — consolidation NOT applied (sources untouched)";

pub(super) fn consolidate_cluster(
    conn: &Connection,
    llm: &dyn AutonomyLlm,
    cluster: &[Memory],
    dry_run: bool,
) -> Result<Option<ClusterOutcome>> {
    if cluster.len() < 2 {
        return Ok(None);
    }
    // Skip clusters inside reserved namespaces (defensive; already
    // filtered at find_consolidation_clusters).
    if cluster.iter().any(|m| m.namespace.starts_with('_')) {
        return Ok(None);
    }
    // #8758 — never one prompt or one merged row across owners or scopes
    // (defensive; already partitioned at find_consolidation_clusters).
    if crate::partition::single_partition(cluster).is_none() {
        return Ok(None);
    }

    // #8443 — ground the roles: owner from the store, sources labelled.
    // The summary is written under the curator (the author of record), but
    // the owner hint is the NAMESPACE OWNER, never the writer (code M1): an
    // owner-authored cluster is owner content, a foreign single author is
    // labelled and stamped, not adopted as the owner.
    let curator = crate::identity::sentinels::AI_CURATOR;
    let ns_owner = crate::role_grounding::substrate_owner_hint(
        match crate::storage::namespace_owner(conn, &cluster[0].namespace) {
            Ok(owner) => owner,
            Err(e) => {
                crate::role_grounding::warn_owner_lookup_failed(&cluster[0].namespace, &e);
                None
            }
        },
        &cluster[0].namespace,
    );
    let (owner, input) =
        crate::role_grounding::summary_inputs_with(cluster, ns_owner.as_deref(), Some(curator));
    let summary = llm.summarize_memories_grounded(owner.as_deref(), &input)?;
    crate::validate::validate_content(&summary)?;
    // Prefix the consolidated title so it never collides with one of
    // the source memories' (title, namespace) UNIQUE key. Source
    // rows still exist at INSERT time — db::consolidate deletes them
    // only after the new row lands.
    let base_title = cluster
        .iter()
        .map(|m| m.title.as_str())
        .next()
        .unwrap_or("(consolidated)");
    let title = format!("[consolidated] {base_title}");

    if dry_run {
        return Ok(Some(ClusterOutcome {
            entry: RollbackEntry::Consolidate {
                originals: cluster.to_vec(),
                result_id: "dry-run".to_string(),
            },
            persisted: false,
        }));
    }

    let ids: Vec<String> = cluster.iter().map(|m| m.id.clone()).collect();
    let namespace = cluster[0].namespace.clone();
    // Tier = max of cluster (consolidate never downgrades).
    let tier = cluster
        .iter()
        .map(|m| m.tier.clone())
        .max_by_key(tier_rank)
        .unwrap_or(Tier::Mid);

    // #2121 — the autonomy Pass-1 consolidator is the authenticated internal
    // curator principal (the summary is LLM-derived over already-stored,
    // already-gated rows; no external caller reaches this path), so it claims
    // the substrate-authored why_trace stamp — the same posture as the SAL
    // `ConsolidationPass`, which runs `for_admin` (bypass_visibility).
    // #3692 — WRITE-AHEAD: the exact originals reach the rollback log
    // BEFORE `consolidate` deletes (or tombstones) a single one of them. A
    // write-ahead that fails aborts the cluster with nothing touched; the
    // pre-#3692 order (merge first, log after, best-effort) left the only
    // exact copy of each hard-deleted source in this stack frame.
    let entry_id = persist_write_ahead(conn, cluster)
        .map_err(|e| anyhow::anyhow!("{ROLLBACK_WRITE_AHEAD_FAILED}: {e}"))?;
    let expected_versions: Vec<i64> = cluster.iter().map(|memory| memory.version).collect();
    let result_id = match db::consolidate_with_expected_versions(
        conn,
        &ids,
        &title,
        &summary,
        &namespace,
        &tier,
        CURATOR_SOURCE_LABEL,
        crate::identity::sentinels::AI_CURATOR,
        true,
        Some(&expected_versions),
    ) {
        Ok(id) => id,
        Err(e) => {
            // The merge failed atomically (nothing deleted); the pending row
            // has nothing to reverse. Best-effort removal; a leftover pending
            // row is an honest over-retention, never a loss.
            let _ = db::delete(conn, &entry_id);
            return Err(e);
        }
    };
    let entry = RollbackEntry::Consolidate {
        originals: cluster.to_vec(),
        result_id: result_id.clone(),
    };
    // Commit: fill the summary id and clear the pending mark. A failed
    // commit leaves the PENDING row — which still holds the originals and
    // still reverses — and is reported, never silently dropped.
    commit_write_ahead(conn, &entry_id, cluster, &result_id).map_err(|e| {
        anyhow::anyhow!(
            "consolidation applied (summary {result_id}) but the rollback entry could not be \
             committed; the pending entry {entry_id} still holds the originals: {e}"
        )
    })?;
    Ok(Some(ClusterOutcome {
        entry,
        persisted: true,
    }))
}

pub(super) fn apply_priority_feedback(
    conn: &Connection,
    mem: &Memory,
    dry_run: bool,
) -> Result<Option<RollbackEntry>> {
    // Access-signal policy (v1.0.0 #2339 / FBL-34 + #10646 G-11):
    //   Access-driven priority escalation (+1 when access_count >= 10) was
    //   REMOVED in #10646 G-11 so single-agent recall can NEVER escalate
    //   `priority` in Autonomous mode (closes the last surviving Boids
    //   popularity-amplification up-arm on SQLite).
    //   STALE (last access older than PRIORITY_DECAY_STALE_DAYS, or never
    //   accessed and created at least that long ago) AND priority within
    //   the access band (<= ACCESS_PRIORITY_CEILING)
    //     → -1 per cycle, floor 1. Rows above the ceiling never decay:
    //       operator-set 8-10 intent is indistinguishable from legacy
    //       ratcheted rows, and silently eroding operator signal is
    //       strictly worse than leaving a legacy row inflated (fail-safe).
    //   else no change.
    let now = chrono::Utc::now();
    let before = mem.priority;
    let mut after = before;

    let last_accessed = mem
        .last_accessed_at
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(chrono::DateTime::<chrono::Utc>::from);

    let created = chrono::DateTime::parse_from_rfc3339(&mem.created_at)
        .ok()
        .map(chrono::DateTime::<chrono::Utc>::from);

    let cold_enough =
        created.is_some_and(|t| (now - t).num_days() >= crate::models::PRIORITY_DECAY_STALE_DAYS);
    let stale = last_accessed.map_or(cold_enough, |t| {
        (now - t).num_days() >= crate::models::PRIORITY_DECAY_STALE_DAYS
    });

    let ceiling = i32::try_from(crate::models::ACCESS_PRIORITY_CEILING).unwrap_or(7);
    if stale && after > 1 && after <= ceiling {
        after = after.saturating_sub(1).max(1);
    }

    if after == before {
        return Ok(None);
    }

    if !dry_run {
        db::update(
            conn,
            &mem.id,
            None,
            None,
            None,
            None,
            None,
            Some(after),
            None,
            None,
            None,
        )?;
    }

    Ok(Some(RollbackEntry::PriorityAdjust {
        memory_id: mem.id.clone(),
        before,
        after,
    }))
}
