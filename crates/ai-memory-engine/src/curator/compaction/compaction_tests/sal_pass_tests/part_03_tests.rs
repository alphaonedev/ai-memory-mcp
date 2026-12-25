// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]
#![cfg(feature = "sal")]

use super::*;

#[tokio::test]
async fn rollback_consolidation_restores_originals_and_deletes_result() {
    // #3577 reader guard: this test consolidates under the DEFAULT
    // flags (hard-delete, no lineage DAG); a sibling seeder (the #2894
    // tombstone-mode pin, the consolidate_federation seeders) must not
    // flip the process-global flag mid-body.
    let _dag = crate::test_support::no_lineage_dag_guard();
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let candidates = seed_two_dupes(&conn);
    let llm = StubLlm::new("synth");
    let pass = super::new_pass(&store, &llm, false);

    // Consolidate for real: sources removed, result minted.
    let summary = pass.summarize(&candidates).unwrap();
    let ids: Vec<String> = candidates.iter().map(|m| m.id.clone()).collect();
    let result_id = pass.persist(&summary, &ids).await.unwrap();
    assert!(crate::db::get(&conn, &result_id).unwrap().is_some());
    for m in &candidates {
        assert!(
            crate::db::get(&conn, &m.id).unwrap().is_none(),
            "source merged away"
        );
    }

    // Roll back: originals restored (same ids), result removed.
    let restored = pass
        .rollback_consolidation(&candidates, &result_id)
        .await
        .unwrap();
    assert_eq!(restored, 2);
    for m in &candidates {
        assert!(
            crate::db::get(&conn, &m.id).unwrap().is_some(),
            "{} restored",
            m.id
        );
    }
    assert!(
        crate::db::get(&conn, &result_id).unwrap().is_none(),
        "unverifiable summary removed"
    );
}

/// The `(id, archive_reason)` rows of `namespace`'s archive, sorted.
async fn archive_rows_9178(store: &dyn MemoryStore, namespace: &str) -> Vec<(String, String)> {
    let rows = store.list_archived(Some(namespace), 100, 0).await.unwrap();
    let mut out: Vec<(String, String)> = rows
        .iter()
        .map(|r| {
            let field = |k: &str| r[k].as_str().unwrap_or_default().to_string();
            (field("id"), field("archive_reason"))
        })
        .collect();
    out.sort();
    out
}

/// #9178 E — consolidate archives every source (#9018), so a Stage-6
/// rollback that restores the originals must remove their
/// `consolidate` archive rows in the restore transaction: a live row
/// never also has a consolidate archive row (a later `archive
/// restore` would otherwise collide with the live id).
async fn rollback_clears_consolidate_archive_9178(store: &dyn MemoryStore) {
    let _dag = crate::test_support::no_lineage_dag_guard();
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
        candidates.push(store.get(&ctx, &memory.id).await.unwrap());
    }
    let llm = StubLlm::new("synth");
    let pass = super::new_pass(store, &llm, false);
    let summary = pass.summarize(&candidates).unwrap();
    let ids: Vec<String> = candidates.iter().map(|m| m.id.clone()).collect();
    let result_id = pass.persist(&summary, &ids).await.unwrap();
    let consolidate = crate::models::field_names::ARCHIVE_REASON_CONSOLIDATE;
    let mut expected: Vec<(String, String)> = ids
        .iter()
        .map(|id| (id.clone(), consolidate.to_string()))
        .collect();
    expected.sort();
    assert_eq!(archive_rows_9178(store, &namespace).await, expected);

    let restored = pass
        .rollback_consolidation(&candidates, &result_id)
        .await
        .unwrap();
    assert_eq!(restored, 2);
    assert_eq!(
        archive_rows_9178(store, &namespace).await,
        Vec::<(String, String)>::new(),
        "restored originals keep no consolidate archive row"
    );
    for m in &candidates {
        assert_eq!(store.get(&ctx, &m.id).await.unwrap().content, m.content);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollback_clears_consolidate_archive_9178_sqlite() {
    let (store, _dir) = open_db();
    rollback_clears_consolidate_archive_9178(&store).await;
}

/// Skips only when the URL is unset; a SET but unreachable URL FAILS.
#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollback_clears_consolidate_archive_9178_postgres() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        return;
    };
    let store = crate::store::postgres::PostgresStore::connect(&url)
        .await
        .unwrap();
    rollback_clears_consolidate_archive_9178(&store).await;
}

/// #9178 B — the curator compaction persist runs the archive-first
/// consolidate (#9018) on every backend: after `persist`, no source
/// is live and each has exactly one `consolidate` archive row that
/// holds its full text (the content is in one place, never zero).
async fn compaction_persist_archives_sources_9178(store: &dyn MemoryStore) {
    let _dag = crate::test_support::no_lineage_dag_guard();
    let ctx = CallerContext::for_admin(CONSOLIDATOR_AGENT_ID);
    let namespace = uuid::Uuid::new_v4().to_string();
    let mut candidates = Vec::new();
    for title in ["alpha", "beta"] {
        let memory = make_memory_full(
            &uuid::Uuid::new_v4().to_string(),
            &namespace,
            title,
            "postgres archive-first compaction source text",
            Tier::Mid,
            5,
        );
        store.store(&ctx, &memory).await.unwrap();
        candidates.push(store.get(&ctx, &memory.id).await.unwrap());
    }
    let llm = StubLlm::new("synth");
    let pass = super::new_pass(store, &llm, false);
    let summary = pass.summarize(&candidates).unwrap();
    let ids: Vec<String> = candidates.iter().map(|m| m.id.clone()).collect();
    pass.persist(&summary, &ids).await.unwrap();

    let consolidate = crate::models::field_names::ARCHIVE_REASON_CONSOLIDATE;
    let rows = store.list_archived(Some(&namespace), 100, 0).await.unwrap();
    let mut archived: Vec<(String, String, String)> = rows
        .iter()
        .map(|r| {
            let field = |k: &str| r[k].as_str().unwrap_or_default().to_string();
            (field("id"), field("archive_reason"), field("content"))
        })
        .collect();
    archived.sort();
    let mut expected: Vec<(String, String, String)> = candidates
        .iter()
        .map(|m| (m.id.clone(), consolidate.to_string(), m.content.clone()))
        .collect();
    expected.sort();
    assert_eq!(archived, expected, "every source archived with its text");
    for m in &candidates {
        assert!(
            store.get(&ctx, &m.id).await.is_err(),
            "{} is no longer live after the archive-first consolidate",
            m.id
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compaction_persist_archives_sources_9178_sqlite() {
    let (store, _dir) = open_db();
    compaction_persist_archives_sources_9178(&store).await;
}

/// Skips only when the URL is unset; a SET but unreachable URL FAILS.
#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compaction_persist_archives_sources_9178_postgres() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        return;
    };
    let store = crate::store::postgres::PostgresStore::connect(&url)
        .await
        .unwrap();
    compaction_persist_archives_sources_9178(&store).await;
}

/// #2893 — the same scenario the pre-fix pin set up (a NEW memory
/// squats one original's `(title, namespace)` slot before the Stage-6
/// rollback), with the expectations inverted: the rollback is
/// INCOMPLETE and says so, naming the original and the squatter; the
/// summary — the only remaining copy of the collided original's text —
/// SURVIVES; the un-collided original is back; the squatter is never
/// clobbered. Before this fix the test required the summary to be
/// deleted with the original unrestored: content in zero places.
#[tokio::test]
async fn rollback_consolidation_skips_collided_slot() {
    // #3577 reader guard: this test consolidates under the DEFAULT
    // flags (hard-delete, no lineage DAG); a sibling seeder (the #2894
    // tombstone-mode pin, the consolidate_federation seeders) must not
    // flip the process-global flag mid-body.
    let _dag = crate::test_support::no_lineage_dag_guard();
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let candidates = seed_two_dupes(&conn);
    let llm = StubLlm::new("synth");
    let pass = super::new_pass(&store, &llm, false);

    let summary = pass.summarize(&candidates).unwrap();
    let ids: Vec<String> = candidates.iter().map(|m| m.id.clone()).collect();
    let result_id = pass.persist(&summary, &ids).await.unwrap();

    // A NEW memory squats the first original's (title, namespace) slot.
    let squatter = make_memory_full(
        &uuid::Uuid::new_v4().to_string(),
        "ns",
        &candidates[0].title,
        "squatter content",
        Tier::Mid,
        5,
    );
    crate::db::insert(&conn, &squatter).unwrap();

    // Roll back: the collided original cannot come back, so the
    // rollback is INCOMPLETE — an Err that names it — and the summary
    // is retained.
    let err = pass
        .rollback_consolidation(&candidates, &result_id)
        .await
        .expect_err("#2893: an incomplete rollback must fail loudly")
        .to_string();
    assert!(err.starts_with(ROLLBACK_INCOMPLETE_SLUG), "{err}");
    assert!(err.contains(&candidates[0].id), "names the original: {err}");
    assert!(
        err.contains(&squatter.id),
        "names the id holding its slot: {err}"
    );
    assert!(err.contains("1 of 2 originals not restored"), "{err}");
    assert!(
        crate::db::get(&conn, &candidates[0].id).unwrap().is_none(),
        "collided original was NOT restored (its slot is someone else's)"
    );
    assert!(
        crate::db::get(&conn, &candidates[1].id).unwrap().is_some(),
        "un-collided original restored"
    );
    assert_eq!(
        crate::db::get(&conn, &squatter.id)
            .unwrap()
            .unwrap()
            .content,
        "squatter content",
        "squatter not clobbered"
    );
    assert!(
        crate::db::get(&conn, &result_id).unwrap().is_some(),
        "#2893: the summary SURVIVES — it holds the collided original's merged text"
    );

    // Control: with the squatter gone the same rollback completes —
    // every original back, the summary removed.
    crate::db::delete(&conn, &squatter.id).unwrap();
    let restored = pass
        .rollback_consolidation(&candidates, &result_id)
        .await
        .expect("no collision: the rollback completes");
    assert_eq!(restored, 2);
    assert!(crate::db::get(&conn, &candidates[0].id).unwrap().is_some());
    assert!(crate::db::get(&conn, &result_id).unwrap().is_none());
}

/// #2894 - REQUIREMENT: with tombstoning ON, `consolidate`
/// leaves each source present and HIDDEN, but the Stage-6 rollback
/// RESTORES them to reachability: the same-id restore re-opens each
/// tombstoned source to its pre-merge (visible) lifecycle via the ONE
/// re-open predicate (`LifecycleState::restore_reopens_row`, rendered
/// into the restore arm by `models::restore_reopen_lifecycle_assignment`
/// on both adapters), so every original counts as restored, the
/// unverifiable summary is DELETED, and the read path shows the
/// originals again.
///
/// Converted from CHARACTERISATION by #2894 (the Unit-2 cell pinned
/// the still-hidden outcome as the open state: rollback INCOMPLETE,
/// summary retained). The rollback's honesty rule (#2893) is
/// unchanged - a row the caller cannot reach still fails the
/// rollback - but a re-opened row IS reachable, so the rollback now
/// completes.
#[tokio::test]
async fn issue_2894_rollback_of_tombstoned_sources_is_incomplete_and_keeps_the_summary() {
    let dag = crate::test_support::LineageDagIsolation::new();
    dag.set_lineage_dag(true);
    dag.set_consolidate_tombstone_sources(true);
    assert!(crate::config::consolidate_tombstone_sources_enabled());

    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let candidates = seed_two_dupes(&conn);
    let llm = StubLlm::new("synth");
    let pass = super::new_pass(&store, &llm, false);
    let read_path = |conn: &rusqlite::Connection| -> Vec<String> {
        let mut ids: Vec<String> = crate::db::list(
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
        .unwrap()
        .into_iter()
        .map(|m| m.id)
        .collect();
        ids.sort();
        ids
    };
    let state_of = |conn: &rusqlite::Connection, id: &str| -> String {
        conn.query_row(
            "SELECT lifecycle_state FROM memories WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .unwrap()
    };
    let mut pre: Vec<String> = candidates.iter().map(|m| m.id.clone()).collect();
    pre.sort();
    assert_eq!(
        read_path(&conn),
        pre,
        "before the merge: both sources reachable"
    );

    let summary = pass.summarize(&candidates).unwrap();
    let ids: Vec<String> = candidates.iter().map(|m| m.id.clone()).collect();
    let result_id = pass.persist(&summary, &ids).await.unwrap();
    // Tombstoned: present in the table, absent from the read path.
    for m in &candidates {
        assert!(crate::db::get(&conn, &m.id).unwrap().is_none(), "hidden");
        assert_eq!(state_of(&conn, &m.id), "tombstoned");
    }
    assert_eq!(read_path(&conn), vec![result_id.clone()]);

    // The rollback: every restore write lands (same-id CAS) AND
    // re-opens its row, so every original is reachable afterwards -
    // the rollback COMPLETES and the summary is deleted.
    let restored = pass
        .rollback_consolidation(&candidates, &result_id)
        .await
        .expect("#2894: a rollback that re-opens every source completes");
    assert_eq!(restored, 2, "both originals restored AND reachable");
    // post == pre (pre-merge): open, reachable on the read path.
    for m in &candidates {
        assert_eq!(
            state_of(&conn, &m.id),
            m.lifecycle_state.as_str(),
            "the restore re-opens the row to the pre-merge lifecycle"
        );
        assert_eq!(
            crate::db::get(&conn, &m.id)
                .unwrap()
                .expect("reachable")
                .content,
            m.content,
            "the restored original carries the pre-merge text"
        );
    }
    assert!(
        crate::db::get(&conn, &result_id).unwrap().is_none(),
        "the unverifiable summary is deleted once every original is back"
    );
    assert_eq!(
        read_path(&conn),
        pre,
        "the read path shows the originals again"
    );
    // No dangling bookkeeping: the summary's derived_from edges die
    // with it, and no atom_of pointer names the removed summary.
    let dangling: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memory_links WHERE source_id = ?1 OR target_id = ?1",
            [&result_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(dangling, 0, "no links survive the deleted summary");
    let atoms_pointing_at_summary: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE atom_of = ?1",
            [&result_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        atoms_pointing_at_summary, 0,
        "no atom_of pointer dangles at the removed summary"
    );
    drop(dag);
}

/// #3692 — the SAL pass writes the rollback row BEFORE the merge and
/// commits it after: on the happy path exactly one committed row
/// remains (with the summary id); on a Stage-6 rollback that
/// completes, the pending row is removed; on a rollback that FAILS,
/// the pending row stays and still holds the exact originals.
#[tokio::test]
async fn issue_3692_write_ahead_row_outlives_a_failed_rollback() {
    // #3577 reader guard: this test consolidates under the DEFAULT
    // flags (hard-delete, no lineage DAG); a sibling seeder (the #2894
    // tombstone-mode pin, the consolidate_federation seeders) must not
    // flip the process-global flag mid-body.
    let _dag = crate::test_support::no_lineage_dag_guard();
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let candidates = seed_two_dupes(&conn);
    let llm = StubLlm::new("synth");
    let fail_store = RollbackFailStore {
        inner: store,
        fail_verify: std::sync::atomic::AtomicBool::new(true),
        fail_restore: std::sync::atomic::AtomicBool::new(true),
    };
    let pass = super::new_pass(&fail_store, &llm, false);
    let err = pass
        .run(&candidates)
        .await
        .expect_err("#3190: a failed rollback halts the sweep")
        .to_string();
    assert!(err.starts_with(ROLLBACK_FAILED_FAILCLOSED_SLUG), "{err}");
    // The pending write-ahead row is the ONLY exact copy of the
    // sources now (they were hard-deleted by the merge): it must be
    // there, pending, and reversible.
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
        None,
    )
    .unwrap();
    assert_eq!(
        log.len(),
        1,
        "the pending write-ahead row survives a failed rollback"
    );
    assert_eq!(
        log[0].metadata[crate::autonomy::ROLLBACK_PENDING_KEY],
        serde_json::Value::Bool(true)
    );
    let entry: crate::autonomy::RollbackEntry = serde_json::from_str(&log[0].content).unwrap();
    let crate::autonomy::RollbackEntry::Consolidate {
        originals,
        result_id,
    } = &entry
    else {
        panic!("consolidate entry");
    };
    assert!(result_id.is_empty(), "never committed");
    assert_eq!(originals.len(), 2);
    for m in &candidates {
        assert!(
            originals
                .iter()
                .any(|o| o.id == m.id && o.content == m.content),
            "exact original {} is in the pending row",
            m.id
        );
    }
    // The operator path reverses it: originals back at their own ids.
    crate::autonomy::reverse_rollback_entry(&conn, &entry).unwrap();
    for m in &candidates {
        assert_eq!(
            crate::db::get(&conn, &m.id)
                .unwrap()
                .expect("restored")
                .content,
            m.content
        );
    }
}

// ---- #3190 fail-closed on a failed rollback -------------------------

/// #3190 test double — wraps a real `SqliteStore`, delegating every op
/// EXCEPT the two failure injections the fail-closed halt needs:
///   * `fail_verify` → `get` returns `NotFound`, so
///     [`ConsolidationPass::verify`] fails and `run` enters the Stage-6
///     auto-rollback branch;
///   * `fail_restore` → `restore_or_conflict` returns a non-`Conflict`
///     backend error, so `rollback_consolidation` itself returns `Err`
///     (the data-loss-shaped state #3190 must fail closed on).
///
/// Clustering (`get_embedding_with_space`) and the destructive merge
/// (`consolidate`) delegate to the inner store so the pass reaches the
/// rollback branch against real data.
struct RollbackFailStore {
    inner: SqliteStore,
    fail_verify: std::sync::atomic::AtomicBool,
    fail_restore: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl crate::store::MemoryStoreCore for RollbackFailStore {
    fn capabilities(&self) -> crate::store::Capabilities {
        self.inner.capabilities()
    }

    async fn store(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
    ) -> crate::store::StoreResult<String> {
        self.inner.store(ctx, memory).await
    }

    async fn get(&self, ctx: &CallerContext, id: &str) -> crate::store::StoreResult<Memory> {
        if self.fail_verify.load(std::sync::atomic::Ordering::SeqCst) {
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
        if self.fail_restore.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Backend(crate::store::BoxBackendError::new(
                "injected rollback restore failure (#3190 fail-closed test)",
            )));
        }
        self.inner.restore_or_conflict(ctx, memory).await
    }
}

#[async_trait::async_trait]
impl crate::store::MemoryStoreBatchEmbed for RollbackFailStore {
    async fn get_embedding_with_space(
        &self,
        ctx: &CallerContext,
        id: &str,
    ) -> crate::store::StoreResult<Option<(Vec<f32>, Option<String>)>> {
        self.inner.get_embedding_with_space(ctx, id).await
    }
}

impl crate::store::MemoryStoreSafety for RollbackFailStore {}

#[async_trait::async_trait]
impl crate::store::MemoryStoreIdentity for RollbackFailStore {
    async fn register_agent(
        &self,
        ctx: &CallerContext,
        agent: &crate::models::AgentRegistration,
    ) -> crate::store::StoreResult<()> {
        self.inner.register_agent(ctx, agent).await
    }
}

impl crate::store::MemoryStoreCoordination for RollbackFailStore {}

impl crate::store::MemoryStoreGovernance for RollbackFailStore {}

#[async_trait::async_trait]
impl crate::store::MemoryStoreArchivePortability for RollbackFailStore {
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

impl crate::store::MemoryStoreIntrospectionKg for RollbackFailStore {}

#[async_trait::async_trait]
impl crate::store::MemoryStoreCognition for RollbackFailStore {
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
        self.inner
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
            .await
    }
}

impl crate::store::MemoryStoreFederation for RollbackFailStore {}

impl crate::store::MemoryStoreOffload for RollbackFailStore {}
impl MemoryStore for RollbackFailStore {}

#[tokio::test]
async fn rollback_failure_halts_sweep_fail_closed_and_retains_summary_3190() {
    // #3577 reader guard: this test consolidates under the DEFAULT
    // flags (hard-delete, no lineage DAG); a sibling seeder (the #2894
    // tombstone-mode pin, the consolidate_federation seeders) must not
    // flip the process-global flag mid-body.
    let _dag = crate::test_support::no_lineage_dag_guard();
    // #3190 (data-integrity, GA-blocker): when a Stage-6 auto-rollback
    // ITSELF fails, the sweep must FAIL CLOSED — halt loudly rather than
    // `continue` past an unverifiable-summary-served-as-truth /
    // sources-silently-lost state, and RETAIN the summary (it may be the
    // only surviving copy of a source that did not restore).
    //
    // At the parent commit this FAILS: `run` swallowed the rollback
    // error and returned `Ok`, continuing the sweep.
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let candidates = seed_two_dupes(&conn);
    let llm = StubLlm::new("synth");

    let fail_store = RollbackFailStore {
        inner: store,
        fail_verify: std::sync::atomic::AtomicBool::new(true),
        fail_restore: std::sync::atomic::AtomicBool::new(true),
    };
    let pass = super::new_pass(&fail_store, &llm, false /* real */);

    let result = pass.run(&candidates).await;

    // FAIL-CLOSED: the sweep HALTS with a typed, greppable error rather
    // than continuing past the data-loss-shaped state.
    let err = result.expect_err("a failed rollback must abort the sweep fail-closed");
    let msg = format!("{err:#}");
    assert!(
        msg.contains(super::super::ROLLBACK_FAILED_FAILCLOSED_SLUG),
        "halt error must carry the fail-closed slug, got: {msg}"
    );

    // NO DATA LOSS: the unverifiable summary is RETAINED. A naive
    // delete-the-summary fail-closed would have destroyed the only
    // surviving copy of any source that did not restore; the
    // [consolidated] row must still be present in the backing DB.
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
        "the unverifiable summary must be retained for recovery, titles: {:?}",
        rows.iter().map(|m| m.title.clone()).collect::<Vec<_>>()
    );
}
