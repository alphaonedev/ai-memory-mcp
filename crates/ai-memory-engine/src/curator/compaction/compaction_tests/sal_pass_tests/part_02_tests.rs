// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]
#![cfg(feature = "sal")]

use super::*;
use crate::store::MemoryStoreGovernance;

/// Store wrapper that injects the three faults the counter depends on:
/// the version-checked persist, the summary read-back (`verify`), and
/// the delete of the pending write-ahead row (every row stored
/// through the wrapper while the pass runs IS a write-ahead row).
struct FaultStore<'a> {
    inner: &'a dyn MemoryStore,
    fail_persist: bool,
    fail_verify: bool,
    fail_discard: bool,
    summary_id: Mutex<Option<String>>,
    stored: Mutex<Vec<String>>,
}

fn injected(what: &str) -> StoreError {
    StoreError::Backend(crate::store::BoxBackendError::new(format!(
        "injected {what} failure (#4350)"
    )))
}

#[async_trait::async_trait]
impl crate::store::MemoryStoreCore for FaultStore<'_> {
    fn capabilities(&self) -> crate::store::Capabilities {
        self.inner.capabilities()
    }

    async fn store(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
    ) -> crate::store::StoreResult<String> {
        let id = self.inner.store(ctx, memory).await?;
        self.stored.lock().unwrap().push(id.clone());
        Ok(id)
    }

    async fn get(&self, ctx: &CallerContext, id: &str) -> crate::store::StoreResult<Memory> {
        if self.fail_verify && self.summary_id.lock().unwrap().as_deref() == Some(id) {
            return Err(StoreError::NotFound { id: id.to_string() });
        }
        self.inner.get(ctx, id).await
    }

    async fn update(
        &self,
        ctx: &CallerContext,
        id: &str,
        patch: crate::store::UpdatePatch,
    ) -> crate::store::StoreResult<()> {
        self.inner.update(ctx, id, patch).await
    }

    async fn delete(&self, ctx: &CallerContext, id: &str) -> crate::store::StoreResult<()> {
        if self.fail_discard && self.stored.lock().unwrap().iter().any(|s| s == id) {
            return Err(injected("discard"));
        }
        self.inner.delete(ctx, id).await
    }

    async fn list(
        &self,
        ctx: &CallerContext,
        filter: &crate::store::Filter,
    ) -> crate::store::StoreResult<Vec<Memory>> {
        self.inner.list(ctx, filter).await
    }

    async fn search(
        &self,
        ctx: &CallerContext,
        query: &str,
        filter: &crate::store::Filter,
    ) -> crate::store::StoreResult<Vec<Memory>> {
        self.inner.search(ctx, query, filter).await
    }

    async fn verify(
        &self,
        ctx: &CallerContext,
        id: &str,
    ) -> crate::store::StoreResult<crate::store::VerifyReport> {
        self.inner.verify(ctx, id).await
    }

    async fn link(
        &self,
        ctx: &CallerContext,
        link: &crate::models::MemoryLink,
    ) -> crate::store::StoreResult<()> {
        self.inner.link(ctx, link).await
    }

    async fn restore_link(
        &self,
        ctx: &CallerContext,
        link: &crate::models::MemoryLink,
        gates: crate::portability::link_restore::LinkRestoreGates,
        tally: &mut crate::portability::link_restore::LinkAdmission,
        warnings: &mut Vec<String>,
    ) -> crate::store::StoreResult<crate::portability::link_restore::LinkRestoreOutcome> {
        self.inner
            .restore_link(ctx, link, gates, tally, warnings)
            .await
    }

    async fn list_links(
        &self,
        namespace: Option<&str>,
    ) -> crate::store::StoreResult<Vec<crate::models::MemoryLink>> {
        self.inner.list_links(namespace).await
    }

    async fn restore_or_conflict(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
    ) -> crate::store::StoreResult<String> {
        self.inner.restore_or_conflict(ctx, memory).await
    }
}

#[async_trait::async_trait]
impl crate::store::MemoryStoreBatchEmbed for FaultStore<'_> {
    async fn get_embedding_with_space(
        &self,
        ctx: &CallerContext,
        id: &str,
    ) -> crate::store::StoreResult<Option<(Vec<f32>, Option<String>)>> {
        self.inner.get_embedding_with_space(ctx, id).await
    }
}

impl crate::store::MemoryStoreSafety for FaultStore<'_> {}

#[async_trait::async_trait]
impl crate::store::MemoryStoreIdentity for FaultStore<'_> {
    async fn register_agent(
        &self,
        ctx: &CallerContext,
        agent: &crate::models::AgentRegistration,
    ) -> crate::store::StoreResult<()> {
        self.inner.register_agent(ctx, agent).await
    }
}

impl crate::store::MemoryStoreCoordination for FaultStore<'_> {}

impl crate::store::MemoryStoreGovernance for FaultStore<'_> {}

#[async_trait::async_trait]
impl crate::store::MemoryStoreArchivePortability for FaultStore<'_> {
    async fn read_atom_columns(
        &self,
        _ctx: &crate::store::CallerContext,
        _ids: &[String],
    ) -> crate::store::StoreResult<Vec<crate::portability::dto::AtomColumnsDto>> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "READ_ATOM_COLUMNS".to_string(),
        })
    }

    async fn apply_atom_columns(
        &self,
        _ctx: &crate::store::CallerContext,
        _entries: &[crate::portability::dto::AtomColumnsDto],
    ) -> crate::store::StoreResult<crate::portability::atom_columns::AtomColumnsApplied> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "APPLY_ATOM_COLUMNS".to_string(),
        })
    }

    async fn import_rows(
        &self,
        _ctx: &crate::store::CallerContext,
        _req: crate::store::AdminImportRequest,
    ) -> crate::store::StoreResult<crate::store::AdminImportOutcome> {
        Err(crate::store::StoreError::UnsupportedCapability {
            capability: "IMPORT_ROWS".to_string(),
        })
    }
}

impl crate::store::MemoryStoreIntrospectionKg for FaultStore<'_> {}

#[async_trait::async_trait]
impl crate::store::MemoryStoreCognition for FaultStore<'_> {
    async fn consolidate(
        &self,
        ctx: &CallerContext,
        ids: &[String],
        title: &str,
        summary: &str,
        namespace: &str,
        tier: &Tier,
        source: &str,
        consolidator_agent_id: &str,
    ) -> crate::store::StoreResult<String> {
        self.inner
            .consolidate(
                ctx,
                ids,
                title,
                summary,
                namespace,
                tier,
                source,
                consolidator_agent_id,
            )
            .await
    }

    async fn consolidate_with_expected_versions(
        &self,
        ctx: &CallerContext,
        ids: &[String],
        title: &str,
        summary: &str,
        namespace: &str,
        tier: &Tier,
        source: &str,
        consolidator_agent_id: &str,
        expected_versions: Option<&[i64]>,
    ) -> crate::store::StoreResult<String> {
        if self.fail_persist {
            return Err(injected("persist"));
        }
        let id = self
            .inner
            .consolidate_with_expected_versions(
                ctx,
                ids,
                title,
                summary,
                namespace,
                tier,
                source,
                consolidator_agent_id,
                expected_versions,
            )
            .await?;
        *self.summary_id.lock().unwrap() = Some(id.clone());
        Ok(id)
    }
}

impl crate::store::MemoryStoreFederation for FaultStore<'_> {}

impl crate::store::MemoryStoreOffload for FaultStore<'_> {}
impl MemoryStore for FaultStore<'_> {}

/// Run one pass over a fresh pair under the given faults. Returns
/// `(rollback_entries_written, write-ahead rows still present, errors)`.
async fn fault_run(
    store: &dyn MemoryStore,
    fail_persist: bool,
    fail_verify: bool,
    fail_discard: bool,
) -> (usize, usize, Vec<String>) {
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
        store.store(&ctx, &memory).await.unwrap();
        store
            .update_embedding(
                &ctx,
                &memory.id,
                Some(&vec![1.0; 384]),
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .await
            .unwrap();
        candidates.push(store.get(&ctx, &memory.id).await.unwrap());
    }
    let fault = FaultStore {
        inner: store,
        fail_persist,
        fail_verify,
        fail_discard,
        summary_id: Mutex::new(None),
        stored: Mutex::new(Vec::new()),
    };
    let llm = StubLlm::new("synthesized summary");
    let report = super::new_pass(&fault, &llm, false)
        .run(&candidates)
        .await
        .unwrap();
    let stored = fault.stored.lock().unwrap().clone();
    let mut present = 0;
    for id in &stored {
        if store.get(&ctx, id).await.is_ok() {
            present += 1;
        }
    }
    (report.rollback_entries_written, present, report.errors)
}

async fn issue_4350_discard_matrix(store: &dyn MemoryStore) {
    let _dag = crate::test_support::no_lineage_dag_guard();
    // (persist fails, verify fails, discard fails, expected err text)
    let cases = [
        (true, false, false, "persist failed"), // A
        (true, false, true, "persist failed"),  // B
        (false, true, false, "verify failed"),  // C
        (false, true, true, "verify failed"),   // D
    ];
    for (persist, verify, discard, needle) in cases {
        let (counter, rows, errors) = fault_run(store, persist, verify, discard).await;
        let label = format!("persist={persist} verify={verify} discard={discard}");
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "{label}: {errors:?}"
        );
        // The counter must equal the write-ahead rows that still exist.
        assert_eq!(counter, rows, "{label}: counter vs surviving rows");
        assert_eq!(
            rows,
            usize::from(discard),
            "{label}: a failed discard leaves the row"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issue_4350_sqlite_failed_discard_keeps_counter_honest() {
    let (store, _dir) = open_db();
    issue_4350_discard_matrix(&store).await;
}

/// Skips only when the URL is unset; a SET but unreachable URL FAILS
/// (the connect `unwrap`), never silently passes.
#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issue_4350_postgres_failed_discard_keeps_counter_honest() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        return;
    };
    let store = crate::store::postgres::PostgresStore::connect(&url)
        .await
        .unwrap();
    issue_4350_discard_matrix(&store).await;
}

#[tokio::test]
async fn run_real_mode_consolidates_cluster() {
    // #3577 reader guard: this test consolidates under the DEFAULT
    // flags (hard-delete, no lineage DAG); a sibling seeder (the #2894
    // tombstone-mode pin, the consolidate_federation seeders) must not
    // flip the process-global flag mid-body.
    let _dag = crate::test_support::no_lineage_dag_guard();
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let candidates = seed_two_dupes(&conn);
    let llm = StubLlm::new("synthesised consolidation");
    let pass = super::new_pass(&store, &llm, false /* real */);

    let out = pass.run(&candidates).await.unwrap();
    assert!(out.clusters_formed >= 1);
    assert!(out.eligible_clusters >= 1);
    assert_eq!(out.memories_consolidated, 2, "both sources folded in");
    assert!(
        out.errors.is_empty(),
        "no per-cluster errors: {:?}",
        out.errors
    );
    // The `[consolidated]` row landed and the sources were soft-deleted.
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
        rows.iter().any(|m| m.title.starts_with("[consolidated]")),
        "a consolidated row must exist"
    );
}

/// #8443 code M1 probe: records what the grounded summariser is handed.
struct GroundingProbe {
    seen: Mutex<Vec<(Option<String>, Vec<(String, String)>)>>,
}

impl AutonomyLlm for GroundingProbe {
    fn auto_tag(&self, _title: &str, _content: &str) -> Result<Vec<String>> {
        Ok(vec![])
    }
    fn detect_contradiction(&self, _a: &str, _b: &str) -> Result<bool> {
        Ok(false)
    }
    fn summarize_memories(&self, _memories: &[(String, String)]) -> Result<String> {
        Ok("probe summary".to_string())
    }
    fn summarize_memories_grounded(
        &self,
        owner: Option<&str>,
        memories: &[(String, String)],
    ) -> Result<String> {
        self.seen
            .lock()
            .unwrap()
            .push((owner.map(str::to_string), memories.to_vec()));
        Ok("probe summary".to_string())
    }
}

/// Seed one authored source per entry of `authors` (aligned embeddings
/// so the pair clusters) and declare `owner` the namespace owner.
async fn seed_authored_cluster(
    store: &SqliteStore,
    conn: &rusqlite::Connection,
    authors: &[&str],
    owner: &str,
) -> Vec<Memory> {
    let mut out = Vec::new();
    for (i, author) in authors.iter().enumerate() {
        let mut m = make_memory_full(
            &uuid::Uuid::new_v4().to_string(),
            "ns",
            &format!("t{i}"),
            "kubernetes rolling canary deploy strategy notes",
            Tier::Mid,
            5,
        );
        m.metadata = serde_json::json!({ "agent_id": author });
        crate::db::insert(conn, &m).unwrap();
        crate::db::set_embedding(
            conn,
            &m.id,
            &[1.0, 0.0],
            &crate::embeddings::embedding_space_fingerprint("test-space"),
        )
        .unwrap();
        out.push(m);
    }
    let mut std_mem = make_memory_full(
        &uuid::Uuid::new_v4().to_string(),
        "ns",
        "namespace standard",
        "the standard of this namespace",
        Tier::Long,
        5,
    );
    std_mem.metadata = serde_json::json!({ "agent_id": owner });
    crate::db::insert(conn, &std_mem).unwrap();
    store
        .set_namespace_standard(
            &CallerContext::for_admin("ai:curator"),
            "ns",
            &std_mem.id,
            None,
        )
        .await
        .unwrap();
    out
}

/// The stored `content_principal` of the `[consolidated]` row in `ns`.
fn consolidated_principal(conn: &rusqlite::Connection) -> Option<String> {
    let rows = crate::db::list(
        conn,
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
    let row = rows
        .iter()
        .find(|m| m.title.starts_with("[consolidated]"))
        .expect("a consolidated row exists");
    crate::role_grounding::content_principal(&row.metadata).map(str::to_string)
}

fn probe() -> GroundingProbe {
    GroundingProbe {
        seen: Mutex::new(Vec::new()),
    }
}

#[tokio::test]
async fn run_owner_authored_cluster_carries_no_principal_8443() {
    // Code M1 lens probe: the curator writes the consolidation under
    // its own id, but the namespace owner's own rows stay owner content.
    let _dag = crate::test_support::no_lineage_dag_guard();
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let cands = seed_authored_cluster(&store, &conn, &["ai:owner", "ai:owner"], "ai:owner").await;
    let llm = probe();
    let pass = super::new_pass(&store, &llm, false);
    let out = pass.run(&cands).await.unwrap();
    assert_eq!(out.memories_consolidated, 2, "{:?}", out.errors);
    let seen = llm.seen.lock().unwrap();
    let (owner, items) = seen.first().expect("summariser ran");
    assert_eq!(owner.as_deref(), Some("ai:owner"));
    assert!(
        items.iter().all(|(_, c)| !c.contains("source principal")),
        "owner content must not be labelled foreign: {items:?}"
    );
    drop(seen);
    assert_eq!(consolidated_principal(&conn), None);
}

#[tokio::test]
async fn run_foreign_and_mixed_clusters_keep_their_principal_8443() {
    let _dag = crate::test_support::no_lineage_dag_guard();
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let cands = seed_authored_cluster(&store, &conn, &["ai:eve", "ai:eve"], "ai:owner").await;
    let llm = probe();
    let pass = super::new_pass(&store, &llm, false);
    pass.run(&cands).await.unwrap();
    assert_eq!(consolidated_principal(&conn).as_deref(), Some("ai:eve"));

    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let cands = seed_authored_cluster(&store, &conn, &["ai:owner", "ai:eve"], "ai:owner").await;
    let llm = probe();
    let pass = super::new_pass(&store, &llm, false);
    let out = pass.run(&cands).await.unwrap();
    // #8758: cross-owner clusters are partitioned and never merged.
    assert_eq!(out.memories_consolidated, 0);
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
        "cross-owner cluster must not consolidate (#8758)"
    );
}

#[tokio::test]
async fn run_pre_compaction_deny_aborts_the_merge_2637() {
    // #2637 (R-203) — the `PreCompaction` decision gate must fire BEFORE
    // the curator's autonomous hard-DELETE merge, and a Deny must ABORT
    // the cluster: no summarise (llm untouched), no persist (both source
    // rows survive), no `[consolidated]` row. Injecting the gate stub —
    // rather than the process-global `OnceLock` — keeps this test from
    // contaminating sibling lib tests (the gate cannot be reset).
    //
    // At the parent commit (no consult wired into `run()`) this FAILS:
    // the merge proceeds, `memories_consolidated == 2`, a `[consolidated]`
    // row lands, and the llm summariser IS called.
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let candidates = seed_two_dupes(&conn);
    let llm = StubLlm::new("must-not-be-summarised");

    // A fail-closed `pre_compaction` gate: it records that it fired and
    // refuses (mirrors a required-but-absent hook → stringified 503 Deny).
    let fired = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fired_probe = std::sync::Arc::clone(&fired);
    let deny_gate: std::sync::Arc<dyn PreCompactionGate> =
        std::sync::Arc::new(move |namespaces: &[String], _payload: &serde_json::Value| {
            fired_probe.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // The gate is scoped to the cluster's substrate-resolved
            // namespace, never a caller-supplied key.
            assert_eq!(namespaces, ["ns"], "gate scoped to the cluster ns");
            Err(anyhow::anyhow!(
                "refused by hooks.enforce gate (code 503): \
                 pre_compaction REQUIRED but NO enabled hook"
            ))
        });

    let pass = super::new_pass(&store, &llm, false /* real */).with_pre_compaction_gate(deny_gate);

    let out = pass.run(&candidates).await.unwrap();

    // The gate fired for the one eligible cluster and denied it.
    assert_eq!(
        fired.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "PreCompaction gate must be consulted once for the eligible cluster"
    );
    assert_eq!(out.eligible_clusters, 1, "the dup pair is eligible");
    assert_eq!(
        out.clusters_denied_by_hook, 1,
        "the denied cluster is counted"
    );
    assert_eq!(
        out.memories_consolidated, 0,
        "a Deny must abort the destructive merge"
    );
    assert_eq!(
        out.rollback_entries_written, 0,
        "no rollback entry for an aborted merge"
    );
    assert!(
        out.errors.is_empty(),
        "a clean Deny is not a per-cluster error: {:?}",
        out.errors
    );

    // The summariser was never reached — the gate short-circuited first.
    assert!(
        llm.calls.lock().unwrap().is_empty(),
        "Deny must short-circuit BEFORE summarize"
    );

    // Both source rows survive; no `[consolidated]` row was written.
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
    assert_eq!(rows.len(), 2, "both sources survive the aborted merge");
    assert!(
        !rows.iter().any(|m| m.title.starts_with("[consolidated]")),
        "no consolidated row on a denied cluster"
    );
}

#[tokio::test]
async fn run_real_mode_persists_reversible_rollback_entry() {
    // #3577 reader guard: this test consolidates under the DEFAULT
    // flags (hard-delete, no lineage DAG); a sibling seeder (the #2894
    // tombstone-mode pin, the consolidate_federation seeders) must not
    // flip the process-global flag mid-body.
    let _dag = crate::test_support::no_lineage_dag_guard();
    // #1745 — real-mode consolidation must leave an operator-reversible
    // RollbackEntry::Consolidate in _curator/rollback so
    // `curator --rollback` can undo the hard-DELETE merge, at parity
    // with the autonomy Pass-1 path.
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let candidates = seed_two_dupes(&conn);
    let llm = StubLlm::new("synthesised consolidation");
    let pass = super::new_pass(&store, &llm, false /* real */);

    let out = pass.run(&candidates).await.unwrap();
    assert_eq!(out.memories_consolidated, 2);
    assert_eq!(
        out.rollback_entries_written, 1,
        "one reversible rollback entry per verified consolidation"
    );

    // A _curator/rollback row landed, tagged as a consolidate entry.
    let log = crate::db::list(
        &conn,
        Some("_curator/rollback"),
        None,
        16,
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
    )
    .unwrap();
    assert_eq!(log.len(), 1, "exactly one rollback entry written");
    assert!(log[0].content.contains("consolidate"));

    // Round-trip: the entry deserialises and reverses via the SAME
    // operator path — originals restored, consolidated summary removed —
    // proving end-to-end `--rollback` parity, not just a written row.
    let entry: crate::autonomy::RollbackEntry = serde_json::from_str(&log[0].content).unwrap();
    let applied = crate::autonomy::reverse_rollback_entry(&conn, &entry).unwrap();
    assert!(applied, "reverse applied");
    for m in &candidates {
        assert!(
            crate::db::get(&conn, &m.id).unwrap().is_some(),
            "{} restored by --rollback",
            m.id
        );
    }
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
        "consolidated summary removed by rollback"
    );
}

#[tokio::test]
async fn clustering_membership_parity_with_autonomy() {
    // #1746 equivalence gate: the SAL ConsolidationPass clustering must
    // produce the SAME cluster membership as the live
    // autonomy::find_consolidation_clusters on an identical corpus —
    // multi-namespace + STORED embeddings so the cosine-AND-jaccard path
    // (not just the jaccard fallback) is exercised. Compared as
    // sets-of-id-sets because HashMap namespace-iteration order is
    // non-deterministic (positional compare would flake).
    use std::collections::BTreeSet;
    let (store, _dir) = open_db();
    let conn = conn_of(&store);

    let dup_a = "kubernetes rolling canary deploy strategy notes";
    let dup_b = "postgres vacuum autovacuum tuning bloat thresholds detail";
    let a1 = make_memory_full(
        &uuid::Uuid::new_v4().to_string(),
        "a",
        "t1",
        dup_a,
        Tier::Mid,
        5,
    );
    let a2 = make_memory_full(
        &uuid::Uuid::new_v4().to_string(),
        "a",
        "t2",
        dup_a,
        Tier::Mid,
        5,
    );
    let b1 = make_memory_full(
        &uuid::Uuid::new_v4().to_string(),
        "b",
        "t1",
        dup_b,
        Tier::Mid,
        5,
    );
    let b2 = make_memory_full(
        &uuid::Uuid::new_v4().to_string(),
        "b",
        "t2",
        dup_b,
        Tier::Mid,
        5,
    );
    for m in [&a1, &a2, &b1, &b2] {
        crate::db::insert(&conn, m).unwrap();
    }
    // Aligned embeddings within each namespace → cosine gate passes.
    crate::db::set_embedding(
        &conn,
        &a1.id,
        &[1.0, 0.0],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    crate::db::set_embedding(
        &conn,
        &a2.id,
        &[1.0, 0.0],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    crate::db::set_embedding(
        &conn,
        &b1.id,
        &[0.0, 1.0],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    crate::db::set_embedding(
        &conn,
        &b2.id,
        &[0.0, 1.0],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let cands = vec![a1, a2, b1, b2];

    // Autonomy side (sync) → set of id-sets.
    let autonomy_sets: BTreeSet<BTreeSet<String>> =
        crate::autonomy::find_consolidation_clusters(&conn, &cands)
            .iter()
            .map(|c| c.iter().map(|m| m.id.clone()).collect())
            .collect();

    // SAL side (async) → set of id-sets.
    let llm = StubLlm::new("S");
    let pass = super::new_pass(&store, &llm, true);
    let sal_sets: BTreeSet<BTreeSet<String>> = pass
        .cluster(&cands)
        .await
        .iter()
        .map(|c| c.iter().cloned().collect())
        .collect();

    assert_eq!(
        autonomy_sets, sal_sets,
        "SAL clustering membership must match autonomy::find_consolidation_clusters"
    );
    // Sanity: each namespace formed its own 2-member cluster.
    assert_eq!(autonomy_sets.len(), 2, "two namespaces → two clusters");
    assert!(autonomy_sets.iter().all(|s| s.len() == 2));
}

// ---- Stage-6 rollback (#664, slice-2) -------------------------------
