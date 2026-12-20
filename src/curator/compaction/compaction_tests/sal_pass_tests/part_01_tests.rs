// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]
#![cfg(feature = "sal")]

use super::*;
use crate::store::MemoryStoreBatchEmbed;

#[test]
fn pass_name_is_consolidation() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ConsolidationPass::new(&store, &llm, false);
    assert_eq!(pass.name(), "consolidation");
}

#[tokio::test]
async fn cluster_without_stored_embeddings_does_not_merge_1774() {
    // #1774 — candidates not stored → get_embedding returns None on
    // both sides → no cosine value → NO merge, even for identical
    // (high-Jaccard) content. A destructive merge is never decided on
    // Jaccard lexical overlap alone.
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ConsolidationPass::new(&store, &llm, false);
    let m1 = make_memory_full(
        "a",
        "ns",
        "t1",
        "kubernetes rolling canary deploy strategy",
        Tier::Mid,
        5,
    );
    let m2 = make_memory_full(
        "b",
        "ns",
        "t2",
        "kubernetes rolling canary deploy strategy",
        Tier::Mid,
        5,
    );
    let clusters = pass.cluster(&[m1, m2]).await;
    assert!(
        clusters.is_empty(),
        "un-embedded pairs must not merge on Jaccard alone; got {clusters:?}"
    );
}

#[tokio::test]
async fn cluster_empty_returns_no_groups() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ConsolidationPass::new(&store, &llm, false);
    let clusters = pass.cluster(&[]).await;
    assert!(clusters.is_empty());
}

#[test]
fn eligible_accepts_valid_cluster() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ConsolidationPass::new(&store, &llm, false);
    let m1 = make_memory_full("a", "ns", "t1", "c1", Tier::Long, 5);
    let m2 = make_memory_full("b", "ns", "t2", "c2", Tier::Long, 5);
    assert!(pass.eligible(&[m1, m2]));
}

#[test]
fn eligible_rejects_singleton_via_pass() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ConsolidationPass::new(&store, &llm, false);
    let m = make_memory_full("a", "ns", "t", "c", Tier::Long, 5);
    assert!(!pass.eligible(&[m]));
}

#[test]
fn eligible_rejects_reserved_namespace_via_pass() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ConsolidationPass::new(&store, &llm, false);
    let m1 = make_memory_full("a", "_curator", "t", "c", Tier::Long, 5);
    let m2 = make_memory_full("b", "_curator", "t", "c", Tier::Long, 5);
    assert!(!pass.eligible(&[m1, m2]));
}

#[test]
fn eligible_rejects_mixed_ns_via_pass() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ConsolidationPass::new(&store, &llm, false);
    let m1 = make_memory_full("a", "ns1", "t", "c", Tier::Long, 5);
    let m2 = make_memory_full("b", "ns2", "t", "c", Tier::Long, 5);
    assert!(!pass.eligible(&[m1, m2]));
}

#[test]
fn summarize_returns_consolidated_memory() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("synthesised summary");
    let pass = ConsolidationPass::new(&store, &llm, false);
    let m1 = make_memory_full("a", "ns", "First", "c1", Tier::Mid, 3);
    let m2 = make_memory_full("b", "ns", "Second", "c2", Tier::Long, 7);
    let summary = pass.summarize(&[m1, m2]).unwrap();
    assert!(summary.title.starts_with("[consolidated]"));
    assert_eq!(summary.namespace, "ns");
    assert_eq!(summary.content, "synthesised summary");
    assert_eq!(summary.tier, Tier::Long); // max
    assert_eq!(summary.priority, 7); // max
    // #1746: source held byte-stable with the autonomy path across cutover.
    assert_eq!(summary.source, crate::autonomy::CURATOR_SOURCE_LABEL);
}

#[test]
fn summarize_empty_cluster_errors() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ConsolidationPass::new(&store, &llm, false);
    let err = pass.summarize(&[]).unwrap_err().to_string();
    assert!(err.contains("empty cluster"));
}

#[tokio::test]
async fn persist_dry_run_is_noop() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ConsolidationPass::new(&store, &llm, true /* dry_run */);
    let summary = make_memory_full("s", "ns", "t", "c", Tier::Mid, 5);
    // dry_run=true → persist short-circuits regardless of sources.
    pass.persist(&summary, &["x".to_string(), "y".to_string()])
        .await
        .unwrap();
}

#[tokio::test]
async fn persist_empty_sources_is_noop() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ConsolidationPass::new(&store, &llm, false);
    let summary = make_memory_full("s", "ns", "t", "c", Tier::Mid, 5);
    pass.persist(&summary, &[]).await.unwrap();
}

#[tokio::test]
async fn persist_writes_consolidated_memory() {
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("synth");
    let pass = ConsolidationPass::new(&store, &llm, false);
    // Insert two source memories.
    let m1 = make_memory_full(
        &uuid::Uuid::new_v4().to_string(),
        "ns",
        "t1",
        "Some keyword content alpha",
        Tier::Mid,
        5,
    );
    let m2 = make_memory_full(
        &uuid::Uuid::new_v4().to_string(),
        "ns",
        "t2",
        "Some keyword content beta",
        Tier::Mid,
        5,
    );
    let id1 = crate::db::insert(&conn, &m1).unwrap();
    let id2 = crate::db::insert(&conn, &m2).unwrap();
    let summary = make_memory_full(
        "s",
        "ns",
        "[consolidated] title",
        "consolidated body",
        Tier::Long,
        5,
    );
    pass.persist(&summary, &[id1, id2]).await.unwrap();
    // Verify the consolidated row is queryable in the namespace.
    let by_title = crate::db::list(
        &conn,
        Some("ns"),
        None,
        16,
        0,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    let titles: Vec<&str> = by_title.iter().map(|m| m.title.as_str()).collect();
    assert!(titles.iter().any(|t| t.contains("[consolidated]")));
}

#[tokio::test]
async fn verify_missing_id_returns_error() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ConsolidationPass::new(&store, &llm, false);
    let err = pass
        .verify("no-such-id".to_string())
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("not found in DB"));
}

#[tokio::test]
async fn verify_existing_id_ok() {
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("S");
    let pass = ConsolidationPass::new(&store, &llm, false);
    let m = make_memory_full(
        &uuid::Uuid::new_v4().to_string(),
        "ns",
        "t",
        "c",
        Tier::Mid,
        5,
    );
    let id = crate::db::insert(&conn, &m).unwrap();
    pass.verify(id).await.unwrap();
}

#[test]
fn stub_llm_auto_tag_and_contradiction_paths() {
    // Exercises StubLlm::auto_tag + detect_contradiction methods.
    let stub = StubLlm::new("S");
    assert!(stub.auto_tag("t", "c").unwrap().is_empty());
    assert!(!stub.detect_contradiction("a", "b").unwrap());
}

#[tokio::test]
async fn cluster_reads_stored_embeddings_and_applies_cosine_gate() {
    // Proves the get_embedding wiring end-to-end (deterministic, no live
    // Embedder): two same-content (high-Jaccard) memories stored with
    // ORTHOGONAL embeddings (cos=0 < 0.75) must NOT merge. If the pass
    // failed to fetch the stored vectors it would fall to Jaccard-only
    // and WRONGLY merge them — so an empty result confirms cluster()
    // reads the stored vectors and the cosine gate fires.
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("S");
    let dup = "kubernetes rolling canary deploy strategy notes";
    let m1 = make_memory_full(
        &uuid::Uuid::new_v4().to_string(),
        "ns",
        "t1",
        dup,
        Tier::Mid,
        5,
    );
    let m2 = make_memory_full(
        &uuid::Uuid::new_v4().to_string(),
        "ns",
        "t2",
        dup,
        Tier::Mid,
        5,
    );
    crate::db::insert(&conn, &m1).unwrap();
    crate::db::set_embedding(
        &conn,
        &m1.id,
        &[1.0, 0.0],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    crate::db::insert(&conn, &m2).unwrap();
    crate::db::set_embedding(
        &conn,
        &m2.id,
        &[0.0, 1.0],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let pass = ConsolidationPass::new(&store, &llm, false);
    let clusters = pass.cluster(&[m1, m2]).await;
    assert!(
        clusters.is_empty(),
        "orthogonal stored vectors must block the cosine gate (no merge); \
         got {clusters:?} — get_embedding wiring may be broken"
    );

    // Sanity: the SAL get_embedding round-trips the stored vector.
    let v = store
        .get_embedding(&pass.ctx, &candidates_first_id(&conn))
        .await
        .unwrap();
    assert!(v.is_some(), "get_embedding must read back a stored vector");
}

#[tokio::test]
async fn persist_propagates_db_consolidate_failure() {
    // Drives the `?` propagation. Pass non-existent source ids and an
    // empty title — consolidate will fail on the missing source rows.
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ConsolidationPass::new(&store, &llm, false);
    let summary = make_memory_full("s", "ns", "[consolidated] x", "c", Tier::Mid, 5);
    // Non-existent source IDs → consolidate should error.
    let res = pass
        .persist(
            &summary,
            &["nope-id-1".to_string(), "nope-id-2".to_string()],
        )
        .await;
    assert!(
        res.is_err(),
        "expected consolidate to fail on missing sources"
    );
}

// ---- run() orchestration (#1738 slice-1) ----------------------------

#[tokio::test]
async fn run_dry_run_counts_eligible_without_writing() {
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let candidates = seed_two_dupes(&conn);
    let llm = StubLlm::new("synth");
    let pass = ConsolidationPass::new(&store, &llm, true /* dry_run */);

    let out = pass.run(&candidates).await.unwrap();
    assert!(out.clusters_formed >= 1, "should form ≥1 cluster");
    assert!(out.eligible_clusters >= 1, "the dup cluster is eligible");
    assert_eq!(out.memories_consolidated, 0, "dry-run must not consolidate");
    // No LLM summarise happened in dry-run.
    assert!(
        llm.calls.lock().unwrap().is_empty(),
        "dry-run skips summarize"
    );
    // No `[consolidated]` row was written; both sources still live.
    let rows = crate::db::list(
        &conn,
        Some("ns"),
        None,
        16,
        0,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(
        !rows.iter().any(|m| m.title.starts_with("[consolidated]")),
        "dry-run must not write a consolidated row"
    );
    assert_eq!(rows.len(), 2, "both source rows remain");
}

struct SummaryEdit<'a> {
    store: &'a dyn MemoryStore,
    id: String,
}

impl AutonomyLlm for SummaryEdit<'_> {
    fn auto_tag(&self, _: &str, _: &str) -> Result<Vec<String>> {
        Ok(vec![])
    }
    fn detect_contradiction(&self, _: &str, _: &str) -> Result<bool> {
        Ok(false)
    }
    fn summarize_memories(&self, _: &[(String, String)]) -> Result<String> {
        crate::llm::block_on_local_bounded(std::time::Duration::from_secs(15), || async {
            self.store
                .update(
                    &CallerContext::for_admin(CONSOLIDATOR_AGENT_ID),
                    &self.id,
                    crate::store::UpdatePatch {
                        content: Some("distinctive committed v2".to_string()),
                        ..Default::default()
                    },
                )
                .await
        })??;
        Ok("summary of v1 only".to_string())
    }
}

async fn issue_4045_4046_matrix(store: &dyn MemoryStore, edit: bool, summary: &str) {
    let ctx = CallerContext::for_admin(CONSOLIDATOR_AGENT_ID);
    let namespace = uuid::Uuid::new_v4().to_string();
    let mut candidates = Vec::new();
    for title in ["first", "second"] {
        let memory = make_memory_full(
            &uuid::Uuid::new_v4().to_string(),
            &namespace,
            title,
            "kubernetes rolling canary deploy strategy notes",
            Tier::Mid,
            5,
        );
        let vector = vec![1.0; 384];
        store.store(&ctx, &memory).await.unwrap();
        store
            .update_embedding(
                &ctx,
                &memory.id,
                Some(&vector),
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .await
            .unwrap();
        candidates.push(store.get(&ctx, &memory.id).await.unwrap());
    }
    let editor = SummaryEdit {
        store,
        id: candidates[0].id.clone(),
    };
    let stub = StubLlm::new(summary);
    let llm: &dyn AutonomyLlm = if edit { &editor } else { &stub };
    let report = ConsolidationPass::new(store, llm, false)
        .run(&candidates)
        .await
        .unwrap();
    assert_eq!(report.eligible_clusters, 1);
    if edit || summary.trim().is_empty() {
        assert_eq!(
            report.memories_consolidated, 0,
            "invalid or stale summary must be refused"
        );
        assert!(!report.errors.is_empty());
        let mut filter = crate::store::Filter::new();
        filter.namespace = Some(namespace.clone());
        // Ask for one extra row so an unexpected summary is observable.
        filter.limit = candidates.len() + 1;
        assert_eq!(
            store.list(&ctx, &filter).await.unwrap().len(),
            2,
            "refused consolidation must not commit a summary"
        );
        // #4350 — a refused consolidation (empty summary OR a stale
        // source) leaves no rollback entry, so none may be reported.
        assert_eq!(report.rollback_entries_written, 0);
        for (index, source) in candidates.iter().enumerate() {
            let row = store.get(&ctx, &source.id).await.unwrap();
            let expected = if edit && index == 0 {
                "distinctive committed v2"
            } else {
                &source.content
            };
            assert_eq!(row.content, expected);
            assert_eq!(row.lifecycle_state, source.lifecycle_state);
        }
    } else {
        assert_eq!(report.memories_consolidated, 2);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issue_4045_4046_sqlite_disposition_matrix() {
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
            let (store, _dir) = open_db();
            issue_4045_4046_matrix(&store, edit, summary).await;
        }
    }
}

#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issue_4045_4046_postgres_disposition_matrix() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        return;
    };
    let store = crate::store::postgres::PostgresStore::connect(&url)
        .await
        .unwrap();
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
            issue_4045_4046_matrix(&store, edit, summary).await;
        }
    }
}

#[tokio::test]
async fn issue_4046_empty_summary_preserves_sources() {
    for summary in ["", " \n\t"] {
        let (store, _dir) = open_db();
        let conn = conn_of(&store);
        let candidates = seed_two_dupes(&conn);
        let llm = StubLlm::new(summary);
        let report = ConsolidationPass::new(&store, &llm, false)
            .run(&candidates)
            .await
            .unwrap();
        assert_eq!(report.memories_consolidated, 0);
        assert_eq!(report.rollback_entries_written, 0);
        assert!(!report.errors.is_empty());
        for source in candidates {
            let actual = crate::db::get(&conn, &source.id).unwrap().unwrap();
            assert_eq!(actual.content, source.content);
            assert_eq!(actual.lifecycle_state, source.lifecycle_state);
        }
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2);
    }
}

// ---- #4350 failed-discard branch, both arms, both backends ----
