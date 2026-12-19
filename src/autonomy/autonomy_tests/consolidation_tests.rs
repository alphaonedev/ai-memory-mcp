// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::autonomy::consolidate::{consolidate_cluster, jaccard_similarity};

#[test]
fn jaccard_similarity_basic() {
    let sim = jaccard_similarity(
        "the quick brown fox jumps over",
        "quick brown fox over the lazy",
    );
    assert!(sim > 0.4, "unexpected sim {sim}");
}

#[test]
fn jaccard_similarity_empty() {
    assert!((jaccard_similarity("", "") - 0.0).abs() < 1e-9);
    assert!((jaccard_similarity("abc", "") - 0.0).abs() < 1e-9);
}

#[test]
fn consolidation_clusters_group_by_namespace() {
    let a = sample_mem(
        "a",
        "ns1",
        "A",
        "the quick brown fox jumps over lazy dog",
        Tier::Mid,
    );
    let b = sample_mem(
        "b",
        "ns1",
        "B",
        "quick brown fox over lazy dog jumps",
        Tier::Mid,
    );
    let c = sample_mem(
        "c",
        "ns2",
        "C",
        "the quick brown fox jumps over lazy dog",
        Tier::Mid,
    );
    let (_tmp, conn) = setup_conn();
    // #1774 — both sides need a stored embedding to merge; this test's
    // subject is namespace grouping, so attach aligned vectors (cosine
    // ≈ 1.0) to the in-ns pair.
    for m in [&a, &b, &c] {
        db::insert(&conn, m).unwrap();
        db::set_embedding(
            &conn,
            &m.id,
            &synth_emb(&[1.0, 0.0, 0.0, 0.0]),
            &crate::embeddings::embedding_space_fingerprint("test-space"),
        )
        .unwrap();
    }
    let clusters = find_consolidation_clusters(&conn, &[a, b, c]);
    // ns1 should cluster a+b; ns2 has only one memory so no cluster.
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].len(), 2);
}

#[test]
fn consolidation_skips_reserved_namespace() {
    let a = sample_mem("a", "_curator/reports", "A", "content aaaa bbbb", Tier::Mid);
    let b = sample_mem("b", "_curator/reports", "B", "content aaaa bbbb", Tier::Mid);
    let (_tmp, conn) = setup_conn();
    let clusters = find_consolidation_clusters(&conn, &[a, b]);
    assert!(clusters.is_empty());
}

// -----------------------------------------------------------------
// v0.7.0 R3-S2 — consolidation clustering uses cosine as primary
// when embeddings are present; falls back to Jaccard otherwise.
// -----------------------------------------------------------------

/// `test_consolidation_uses_cosine_when_embeddings_present` —
/// two memories whose contents look *jaccard-similar* but whose
/// embeddings are deliberately *cosine-DISsimilar* must NOT
/// cluster. This proves cosine is the primary signal and Jaccard
/// alone no longer drives consolidation when embeddings exist.
#[test]
fn test_consolidation_uses_cosine_when_embeddings_present() {
    let (_tmp, conn) = setup_conn();
    // Same lexical content (Jaccard ≈ 1.0) so the pre-filter
    // would pass — but we attach orthogonal embeddings so cosine
    // is ~0, well below the 0.75 threshold.
    let a = sample_mem(
        "a",
        "ns1",
        "A",
        "the quick brown fox jumps over lazy dog",
        Tier::Mid,
    );
    let b = sample_mem(
        "b",
        "ns1",
        "B",
        "the quick brown fox jumps over lazy dog",
        Tier::Mid,
    );

    db::insert(&conn, &a).unwrap();
    db::insert(&conn, &b).unwrap();
    // Orthogonal 4-d embeddings: cosine sim = 0.
    db::set_embedding(
        &conn,
        &a.id,
        &synth_emb(&[1.0, 0.0, 0.0, 0.0]),
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    db::set_embedding(
        &conn,
        &b.id,
        &synth_emb(&[0.0, 1.0, 0.0, 0.0]),
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let clusters = find_consolidation_clusters(&conn, &[a, b]);
    assert!(
        clusters.is_empty(),
        "cosine-dissimilar embeddings must defeat the Jaccard-only cluster (cosine is primary)",
    );

    // Symmetry: cosine-SIMilar embeddings on the same Jaccard
    // pair MUST cluster. Reuse fresh memories to avoid the
    // UPSERT collision.
    let c = sample_mem(
        "c",
        "ns2",
        "C",
        "the quick brown fox jumps over lazy dog",
        Tier::Mid,
    );
    let d = sample_mem(
        "d",
        "ns2",
        "D",
        "the quick brown fox jumps over lazy dog",
        Tier::Mid,
    );
    db::insert(&conn, &c).unwrap();
    db::insert(&conn, &d).unwrap();
    // Nearly-identical embeddings: cosine sim ≈ 1.0.
    db::set_embedding(
        &conn,
        &c.id,
        &synth_emb(&[1.0, 0.0, 0.0, 0.0]),
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    db::set_embedding(
        &conn,
        &d.id,
        &synth_emb(&[0.99, 0.1, 0.0, 0.0]),
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let clusters2 = find_consolidation_clusters(&conn, &[c, d]);
    assert_eq!(
        clusters2.len(),
        1,
        "cosine-similar embeddings on a Jaccard-similar pair must cluster"
    );
    assert_eq!(clusters2[0].len(), 2);
}

/// `test_consolidation_no_embeddings_does_not_merge_1774` —
/// keyword-tier corpus (no embeddings persisted) does NOT cluster.
/// Per #1774 (5-agent vote 4d3ea1c5) a destructive consolidation
/// merge requires the cosine safety gate on both sides; un-embedded
/// pairs never merge on Jaccard lexical overlap alone.
#[test]
fn test_consolidation_no_embeddings_does_not_merge_1774() {
    let (_tmp, conn) = setup_conn();
    let a = sample_mem(
        "a",
        "ns",
        "A",
        "kubernetes rolling canary deploy strategy keyword keyword",
        Tier::Long,
    );
    let b = sample_mem(
        "b",
        "ns",
        "B",
        "kubernetes rolling canary deploy strategy keyword keyword",
        Tier::Long,
    );
    // Insert WITHOUT attaching embeddings — get_embedding returns
    // None on both sides, so there is no cosine value and the pair
    // does NOT merge (#1774).
    db::insert(&conn, &a).unwrap();
    db::insert(&conn, &b).unwrap();

    let clusters = find_consolidation_clusters(&conn, &[a, b]);
    assert!(
        clusters.is_empty(),
        "un-embedded corpus must NOT cluster on Jaccard alone; got {clusters:?}"
    );
}

#[test]
fn rollback_entry_serialises() {
    let e = RollbackEntry::PriorityAdjust {
        memory_id: "m1".to_string(),
        before: 5,
        after: 6,
    };
    let json = serde_json::to_string(&e).unwrap();
    assert!(json.contains("priority_adjust"));
    let back: RollbackEntry = serde_json::from_str(&json).unwrap();
    assert_eq!(back.action_tag(), "priority_adjust");
}

#[test]
fn issue_4046_empty_summary_preserves_sources() {
    for summary in ["", " \n\t"] {
        let (_tmp, conn) = setup_conn();
        let a = sample_mem("a", "app", "first", "original one", Tier::Mid);
        let b = sample_mem("b", "app", "second", "original two", Tier::Mid);
        db::insert(&conn, &a).unwrap();
        db::insert(&conn, &b).unwrap();
        let result = consolidate_cluster(&conn, &StubLlm::new(summary), &[a, b], false);
        assert!(result.is_err(), "empty summary must be refused");
        assert_eq!(
            db::get(&conn, "a").unwrap().unwrap().content,
            "original one"
        );
        assert_eq!(
            db::get(&conn, "b").unwrap().unwrap().content,
            "original two"
        );
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2, "no summary or rollback write for invalid content");
    }
}

struct ConcurrentEditLlm {
    conn: Connection,
}

impl AutonomyLlm for ConcurrentEditLlm {
    fn auto_tag(&self, _: &str, _: &str) -> Result<Vec<String>> {
        Ok(vec![])
    }
    fn detect_contradiction(&self, _: &str, _: &str) -> Result<bool> {
        Ok(false)
    }
    fn summarize_memories(&self, _: &[(String, String)]) -> Result<String> {
        db::update(
            &self.conn,
            "a",
            None,
            Some("distinctive committed v2"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )?;
        Ok("summary of v1 only".to_string())
    }
}

#[test]
fn issue_4045_concurrent_edit_preserves_committed_source() {
    let (tmp, conn) = setup_conn();
    let a = sample_mem("a", "app", "first", "original one", Tier::Mid);
    let b = sample_mem("b", "app", "second", "original two", Tier::Mid);
    db::insert(&conn, &a).unwrap();
    db::insert(&conn, &b).unwrap();
    let llm = ConcurrentEditLlm {
        conn: db::open(tmp.path()).unwrap(),
    };
    let result = consolidate_cluster(&conn, &llm, &[a, b], false);
    assert!(result.is_err(), "stale summary must be refused");
    assert_eq!(
        db::get(&conn, "a").unwrap().unwrap().content,
        "distinctive committed v2"
    );
    assert_eq!(
        db::get(&conn, "b").unwrap().unwrap().content,
        "original two"
    );
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = 'app'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 2, "no stale summary committed");
}

#[test]
fn issue_4045_4046_autonomy_disposition_matrix() {
    let flags = crate::test_support::LineageDagIsolation::new();
    for tombstone in [false, true] {
        flags.set_lineage_dag(tombstone);
        flags.set_consolidate_tombstone_sources(tombstone);
        for (edit, summary) in [
            (true, "summary"),
            (false, ""),
            (false, " \n\t"),
            (false, "valid summary"),
        ] {
            let (tmp, conn) = setup_conn();
            let a = sample_mem("a", "app", "first", "original one", Tier::Mid);
            let b = sample_mem("b", "app", "second", "original two", Tier::Mid);
            db::insert(&conn, &a).unwrap();
            db::insert(&conn, &b).unwrap();
            let editor = ConcurrentEditLlm {
                conn: db::open(tmp.path()).unwrap(),
            };
            let stub = StubLlm::new(summary);
            let llm: &dyn AutonomyLlm = if edit { &editor } else { &stub };
            let result = consolidate_cluster(&conn, llm, &[a, b], false);
            if edit || summary.trim().is_empty() {
                assert!(result.is_err(), "invalid or stale summary must be refused");
                assert_eq!(
                    db::get(&conn, "a").unwrap().unwrap().content,
                    if edit {
                        "distinctive committed v2"
                    } else {
                        "original one"
                    }
                );
                assert_eq!(
                    db::get(&conn, "b").unwrap().unwrap().content,
                    "original two"
                );
            } else {
                let entry = result.unwrap().unwrap().entry;
                let RollbackEntry::Consolidate { result_id, .. } = entry else {
                    panic!("consolidate entry");
                };
                assert_eq!(
                    db::get(&conn, &result_id).unwrap().unwrap().content,
                    summary
                );
            }
        }
    }
}

/// #8443 code M1: seed `authors.len()` sources in `app`, make `ai:owner` the
/// namespace owner, run the autonomy consolidation and return the stored
/// `content_principal` of the formed row.
fn autonomy_principal_under_owner_standard(authors: &[&str]) -> Option<Option<String>> {
    let (_tmp, conn) = setup_conn();
    let mut std_mem = sample_mem("std", "app", "standard", "the standard", Tier::Long);
    std_mem.metadata = serde_json::json!({"agent_id": "ai:owner"});
    db::insert(&conn, &std_mem).unwrap();
    db::set_namespace_standard(&conn, "app", "std", None).unwrap();
    let mut cluster = Vec::new();
    for (i, author) in authors.iter().enumerate() {
        let mut m = sample_mem(
            &format!("src-{i}"),
            "app",
            &format!("Deploy plan {i}"),
            "kubernetes rolling deploy with canary",
            Tier::Long,
        );
        m.metadata = serde_json::json!({"agent_id": author});
        db::insert(&conn, &m).unwrap();
        cluster.push(m);
    }
    let llm = StubLlm::new("consolidated deploy plan");
    let outcome = consolidate_cluster(&conn, &llm, &cluster, false).unwrap()?;
    let RollbackEntry::Consolidate { result_id, .. } = outcome.entry else {
        panic!("expected Consolidate");
    };
    let got = db::get(&conn, &result_id).unwrap().expect("result memory");
    Some(crate::role_grounding::content_principal(&got.metadata).map(str::to_string))
}

#[test]
fn consolidate_cluster_owner_authored_sources_stay_owner_content_8443() {
    assert_eq!(
        autonomy_principal_under_owner_standard(&["ai:owner", "ai:owner"]),
        Some(None),
        "owner-authored sources must not be stamped with the curator"
    );
    assert_eq!(
        autonomy_principal_under_owner_standard(&["ai:eve", "ai:eve"]),
        Some(Some("ai:eve".to_string()))
    );
    // #8758: cross-owner clusters never merge into one prompt or row.
    assert_eq!(
        autonomy_principal_under_owner_standard(&["ai:owner", "ai:eve"]),
        None
    );
}

#[test]
fn consolidate_cluster_merges_two_memories() {
    let (_tmp, conn) = setup_conn();
    let a = sample_mem(
        "a",
        "app",
        "Deploy plan",
        "kubernetes rolling deploy with canary",
        Tier::Long,
    );
    let b = sample_mem(
        "b",
        "app",
        "Deploy process",
        "kubernetes deploy rolling canary strategy",
        Tier::Long,
    );
    db::insert(&conn, &a).unwrap();
    db::insert(&conn, &b).unwrap();
    let llm = StubLlm::new("consolidated deploy plan");
    let cluster = vec![a.clone(), b.clone()];
    let entry = consolidate_cluster(&conn, &llm, &cluster, false)
        .unwrap()
        .expect("expected rollback entry")
        .entry;
    match entry {
        RollbackEntry::Consolidate {
            originals,
            result_id,
        } => {
            assert_eq!(originals.len(), 2);
            assert_ne!(result_id, "dry-run");
            let got = db::get(&conn, &result_id).unwrap().expect("result memory");
            assert_eq!(got.namespace, "app");
            assert!(got.title.starts_with("[consolidated]"));
            assert!(got.content.contains("consolidated deploy plan"));
        }
        _ => panic!("expected Consolidate"),
    }
}

#[test]
fn dry_run_does_not_write() {
    let (_tmp, conn) = setup_conn();
    let a = sample_mem(
        "a",
        "app",
        "Deploy plan",
        "kubernetes rolling deploy with canary",
        Tier::Long,
    );
    let b = sample_mem(
        "b",
        "app",
        "Deploy process",
        "kubernetes deploy rolling canary strategy",
        Tier::Long,
    );
    db::insert(&conn, &a).unwrap();
    db::insert(&conn, &b).unwrap();
    let llm = StubLlm::new("never persisted");
    let cluster = vec![a.clone(), b.clone()];
    let entry = consolidate_cluster(&conn, &llm, &cluster, true)
        .unwrap()
        .expect("dry-run returns entry")
        .entry;
    if let RollbackEntry::Consolidate { result_id, .. } = entry {
        assert_eq!(result_id, "dry-run");
    }
    // Originals still present, no consolidated row added.
    assert!(db::get(&conn, "a").unwrap().is_some());
    assert!(db::get(&conn, "b").unwrap().is_some());
}
