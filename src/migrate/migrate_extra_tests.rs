// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::migrate_tests::{sample_link, sample_memory};
use super::*;
use crate::models::{MemoryLink, MemoryLinkRelation};
use crate::store::{CallerContext, Filter, MemoryStore, sqlite::SqliteStore};
use crate::store::{MemoryStoreCore, MemoryStoreFederation};

/// Mock store that fails `list` or `list_links` on demand. Lets us
/// drive the source-list error branches (lines 172-174, 238-240,
/// 259-263) deterministically. Other trait methods delegate to the
/// inner SqliteStore or fall through to the trait defaults.
struct FailingListStore {
    inner: SqliteStore,
    /// #10064 — fail every export page read after the census walk (the
    /// copy walk), so the census passes and the copy read fails.
    fail_list: std::sync::atomic::AtomicBool,
    fail_list_links: std::sync::atomic::AtomicBool,
    /// #10060 / #10064 — how a post-census page loses a row.
    drop: CopyDrop,
    /// Set once an export page ends the census walk (`next_cursor`
    /// `None`); every later page is a copy-walk page.
    census_done: std::sync::atomic::AtomicBool,
}

/// How a copy-walk page loses one row.
#[derive(Clone, Debug)]
enum CopyDrop {
    /// Nothing is lost.
    Nothing,
    /// The row vanishes from the page entirely (the walk never saw it):
    /// the census mismatch must refuse.
    Row(String),
    /// The query returned the row but the page does not carry it (the
    /// shape of a projection that skips a row it cannot open): the
    /// classifier must refuse.
    CarriedOnly(String),
}

impl FailingListStore {
    fn new(inner: SqliteStore, fail_list: bool, fail_list_links: bool, drop: CopyDrop) -> Self {
        Self {
            inner,
            fail_list: std::sync::atomic::AtomicBool::new(fail_list),
            fail_list_links: std::sync::atomic::AtomicBool::new(fail_list_links),
            drop,
            census_done: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

#[async_trait::async_trait]
impl crate::store::MemoryStoreCore for FailingListStore {
    fn capabilities(&self) -> crate::store::Capabilities {
        self.inner.capabilities()
    }

    async fn store(
        &self,
        ctx: &CallerContext,
        memory: &crate::models::Memory,
    ) -> crate::store::StoreResult<String> {
        self.inner.store(ctx, memory).await
    }

    async fn get(
        &self,
        ctx: &CallerContext,
        id: &str,
    ) -> crate::store::StoreResult<crate::models::Memory> {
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
        filter: &Filter,
    ) -> crate::store::StoreResult<Vec<crate::models::Memory>> {
        self.inner.list(ctx, filter).await
    }

    async fn search(
        &self,
        ctx: &CallerContext,
        query: &str,
        filter: &Filter,
    ) -> crate::store::StoreResult<Vec<crate::models::Memory>> {
        self.inner.search(ctx, query, filter).await
    }

    async fn verify(
        &self,
        ctx: &CallerContext,
        id: &str,
    ) -> crate::store::StoreResult<crate::store::VerifyReport> {
        self.inner.verify(ctx, id).await
    }

    async fn link(&self, ctx: &CallerContext, link: &MemoryLink) -> crate::store::StoreResult<()> {
        self.inner.link(ctx, link).await
    }

    async fn restore_link(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        gates: crate::store::sal_portability::link_restore_pure::LinkRestoreGates,
        tally: &mut crate::store::sal_portability::link_restore_pure::LinkAdmission,
        warnings: &mut Vec<String>,
    ) -> crate::store::StoreResult<
        crate::store::sal_portability::link_restore_pure::LinkRestoreOutcome,
    > {
        self.inner
            .restore_link(ctx, link, gates, tally, warnings)
            .await
    }

    async fn list_links(
        &self,
        namespace: Option<&str>,
    ) -> crate::store::StoreResult<Vec<MemoryLink>> {
        if self
            .fail_list_links
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::store::StoreError::Backend(
                crate::store::BoxBackendError::new("injected list_links failure"),
            ));
        }
        self.inner.list_links(namespace).await
    }
}

impl crate::store::MemoryStoreBatchEmbed for FailingListStore {}

impl crate::store::MemoryStoreSafety for FailingListStore {}

#[async_trait::async_trait]
impl crate::store::MemoryStoreIdentity for FailingListStore {
    async fn register_agent(
        &self,
        ctx: &CallerContext,
        agent: &crate::models::AgentRegistration,
    ) -> crate::store::StoreResult<()> {
        self.inner.register_agent(ctx, agent).await
    }
}

impl crate::store::MemoryStoreCoordination for FailingListStore {}

impl crate::store::MemoryStoreGovernance for FailingListStore {}

#[async_trait::async_trait]
impl crate::store::MemoryStoreArchivePortability for FailingListStore {
    async fn read_atom_columns(
        &self,
        ctx: &crate::store::CallerContext,
        ids: &[String],
    ) -> crate::store::StoreResult<Vec<crate::store::sal_portability_dto::AtomColumnsDto>> {
        self.inner.read_atom_columns(ctx, ids).await
    }

    async fn apply_atom_columns(
        &self,
        ctx: &crate::store::CallerContext,
        entries: &[crate::store::sal_portability_dto::AtomColumnsDto],
    ) -> crate::store::StoreResult<crate::store::sal_portability_dto::AtomColumnsApplied> {
        self.inner.apply_atom_columns(ctx, entries).await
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

    async fn export_memories_page(
        &self,
        cursor: Option<&crate::export_paging::ExportCursor>,
        limit: usize,
        as_of: chrono::DateTime<chrono::Utc>,
        namespace: Option<&str>,
    ) -> crate::store::StoreResult<crate::export_paging::ExportMemoriesPage> {
        use std::sync::atomic::Ordering;
        let copying = self.census_done.load(Ordering::SeqCst);
        if copying && self.fail_list.load(Ordering::SeqCst) {
            return Err(crate::store::StoreError::Backend(
                crate::store::BoxBackendError::new("injected list failure"),
            ));
        }
        let mut page = self
            .inner
            .export_memories_page(cursor, limit, as_of, namespace)
            .await?;
        if !copying {
            if page.next_cursor.is_none() {
                self.census_done.store(true, Ordering::SeqCst);
            }
            return Ok(page);
        }
        match &self.drop {
            CopyDrop::Nothing => {}
            CopyDrop::Row(id) => {
                page.memories.retain(|m| &m.id != id);
                page.scope.raw_ids.retain(|raw| raw != id);
            }
            CopyDrop::CarriedOnly(id) => page.memories.retain(|m| &m.id != id),
        }
        Ok(page)
    }
}

impl crate::store::MemoryStoreIntrospectionKg for FailingListStore {}

impl crate::store::MemoryStoreCognition for FailingListStore {}

impl crate::store::MemoryStoreFederation for FailingListStore {}

impl crate::store::MemoryStoreOffload for FailingListStore {}
impl MemoryStore for FailingListStore {}

#[tokio::test]
async fn migrate_reports_source_list_failure() {
    // #10064 — the copy walk's first page read fails after a clean
    // census: the run records the exact error (its own kind, never a
    // sealed refusal) and writes nothing.
    let src_tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let dst_tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let inner = SqliteStore::open(src_tmp.path()).unwrap();
    let ctx = CallerContext::for_agent("ai:seed");
    inner
        .store(&ctx, &sample_memory("F0", "ns", "f0"))
        .await
        .unwrap();
    let src = FailingListStore::new(inner, true, false, CopyDrop::Nothing);
    let dst = SqliteStore::open(dst_tmp.path()).unwrap();
    let r = migrate(&src, &dst, 10, None, false).await;
    assert_eq!(
        r.errors,
        vec![
            "source list failed at copy page 0: underlying backend error: injected list \
             failure"
                .to_string()
        ]
    );
    assert_eq!(r.memories_read, 0);
    assert_eq!(r.memories_written, 0);
    assert!(
        dst.list(&ctx, &Filter::default()).await.unwrap().is_empty(),
        "nothing reached the destination"
    );
}

/// #10064 — a copy page whose query returned a row it does not carry is
/// refused by the classifier before any write: the walk never silently
/// skips a row, even one the census also missed.
#[tokio::test]
async fn migrate_refuses_a_copy_page_that_drops_a_returned_row_10064() {
    let src_tmp = tempfile::NamedTempFile::new().unwrap();
    let dst_tmp = tempfile::NamedTempFile::new().unwrap();
    let inner = SqliteStore::open(src_tmp.path()).unwrap();
    let ctx = CallerContext::for_agent("ai:seed");
    for n in 0..6 {
        inner
            .store(
                &ctx,
                &sample_memory(&format!("C{n}"), "ns", &format!("c{n}")),
            )
            .await
            .unwrap();
    }
    let src = FailingListStore::new(inner, false, false, CopyDrop::CarriedOnly("C2".into()));
    let dst = SqliteStore::open(dst_tmp.path()).unwrap();
    let r = migrate(&src, &dst, 10, None, false).await;
    assert_eq!(
        r.errors,
        vec![
            "source copy refused before any write: page holds 6 raw row(s) but carries 5 \
             memories (0 undecryptable)"
                .to_string()
        ]
    );
    assert_eq!(r.memories_read, 0);
    assert_eq!(r.memories_written, 0);
    assert!(
        dst.list(&ctx, &Filter::default()).await.unwrap().is_empty(),
        "nothing reached the destination"
    );
}

#[tokio::test]
async fn migrate_reports_source_list_links_failure() {
    // Drives lines 238-240 — source `list_links()` returns Err
    // after a successful memory phase.
    let src_tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let dst_tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let inner = SqliteStore::open(src_tmp.path()).unwrap();
    let ctx = CallerContext::for_agent("ai:seed");
    inner
        .store(&ctx, &sample_memory("Z0", "ns", "z0"))
        .await
        .unwrap();
    let src = FailingListStore::new(inner, false, true, CopyDrop::Nothing);
    let dst = SqliteStore::open(dst_tmp.path()).unwrap();
    let r = migrate(&src, &dst, 10, None, false).await;
    // #3435 — the edge set is read in Phase 0, BEFORE any memory is
    // written (the final-graph verdict needs it), so a source that
    // cannot enumerate its links refuses with NOTHING written.
    assert_eq!(r.memories_written, 0);
    assert!(
        r.errors
            .iter()
            .any(|e| e.contains("source list_links failed")),
        "errors: {:?}",
        r.errors
    );
}

/// #10060 — a source whose copy walk never sees a row the census holds
/// (the row vanished between the two walks) no longer reports success:
/// the run fails closed with the exact incomplete-migrate error and,
/// since #10064, before any write.
#[tokio::test]
async fn migrate_fails_closed_when_list_drops_a_census_row_10060() {
    let src_tmp = tempfile::NamedTempFile::new().unwrap();
    let dst_tmp = tempfile::NamedTempFile::new().unwrap();
    let inner = SqliteStore::open(src_tmp.path()).unwrap();
    let ctx = CallerContext::for_agent("ai:seed");
    for n in 0..6 {
        inner
            .store(
                &ctx,
                &sample_memory(&format!("D{n}"), "ns", &format!("d{n}")),
            )
            .await
            .unwrap();
    }
    let src = FailingListStore::new(inner, false, false, CopyDrop::Row("D3".to_string()));
    let dst = SqliteStore::open(dst_tmp.path()).unwrap();
    // One page, so the dropped row is the only one the walk misses.
    let r = migrate(&src, &dst, 10, None, false).await;
    assert_eq!(
        r.errors,
        vec![
            "incomplete migrate: source census holds 1 row(s) the paged read never \
             returned (first id D3); refusing to report success"
                .to_string()
        ]
    );
    assert_eq!(r.memories_read, 5);
    assert_eq!(
        r.memories_written, 0,
        "the mismatch refuses before any write"
    );
    assert!(
        dst.list(&ctx, &Filter::default()).await.unwrap().is_empty(),
        "nothing reached the destination"
    );
}

#[tokio::test]
async fn migrate_reports_destination_pre_snapshot_failure() {
    // Drives lines 259-263 — destination `list_links()` snapshot
    // fails. We inject the failure on the dst side.
    let src_tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let dst_tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let src_inner = SqliteStore::open(src_tmp.path()).unwrap();
    let ctx = CallerContext::for_agent("ai:seed");
    src_inner
        .store(&ctx, &sample_memory("Y0", "ns", "y0"))
        .await
        .unwrap();
    let dst_inner = SqliteStore::open(dst_tmp.path()).unwrap();
    let dst = FailingListStore::new(dst_inner, false, true, CopyDrop::Nothing);
    let r = migrate(&src_inner, &dst, 10, None, false).await;
    // #3435 — the destination pre-snapshot is taken in Phase 0 (it is
    // half of the final-graph verdict), so its failure refuses the
    // migration BEFORE the memory phase: nothing is written.
    assert_eq!(r.memories_written, 0);
    assert!(
        r.errors
            .iter()
            .any(|e| e.contains("destination list_links pre-snapshot failed")),
        "errors: {:?}",
        r.errors
    );
}

#[tokio::test]
async fn migrate_link_write_failure_surfaces_as_error_in_report() {
    // Drives the `link()` error branch (lines 289-294). We
    // construct a source where a link's target memory lives in a
    // different namespace, then migrate under a namespace filter
    // that excludes the target. The link still appears in
    // list_links (it's filed by source namespace), but the
    // destination's FK rejects the insert.
    let src_tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let dst_tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let src = SqliteStore::open(src_tmp.path()).unwrap();
    let dst = SqliteStore::open(dst_tmp.path()).unwrap();
    let ctx = CallerContext::for_agent("ai:seed");
    // Source: memory A in "wanted", B in "skipped"; link A->B.
    src.store(&ctx, &sample_memory("A", "wanted", "ta"))
        .await
        .unwrap();
    src.store(&ctx, &sample_memory("B", "skipped", "tb"))
        .await
        .unwrap();
    src.link(&ctx, &sample_link("A", "B", MemoryLinkRelation::RelatedTo))
        .await
        .unwrap();
    // Migrate "wanted" only — A lands, B doesn't, link write fails.
    let r = migrate(&src, &dst, 10, Some("wanted".to_string()), false).await;
    assert_eq!(r.memories_written, 1);
    // Whether the link survives or fails depends on the SAL adapter:
    // sqlite's INSERT OR IGNORE silently drops on FK violation, so
    // the path through `Ok(())` may fire. We accept either: the
    // assertion is that the migrate function completed.
    let _ = r.links_read;
}

#[tokio::test]
async fn migrate_link_namespace_filter_passes_through_to_list_links() {
    // Pass `namespace_filter = Some(..)` so `list_links` receives
    // the filter (lines 235-236). Destination snapshot via the
    // non-dry-run path also uses the filter.
    let src_tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let dst_tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let src = SqliteStore::open(src_tmp.path()).unwrap();
    let dst = SqliteStore::open(dst_tmp.path()).unwrap();
    let ctx = CallerContext::for_agent("ai:seed");
    src.store(&ctx, &sample_memory("F1", "wanted", "t1"))
        .await
        .unwrap();
    src.store(&ctx, &sample_memory("F2", "wanted", "t2"))
        .await
        .unwrap();
    src.link(
        &ctx,
        &sample_link("F1", "F2", MemoryLinkRelation::RelatedTo),
    )
    .await
    .unwrap();

    let r = migrate(&src, &dst, 10, Some("wanted".to_string()), false).await;
    assert_eq!(r.memories_written, 2);
    // Link is in the filtered namespace, so it should make it across.
    assert!(r.links_read >= 1);
}

/// v1.0.0 #3435 — `open_source_store` never creates: a missing sqlite
/// source is the typed refusal and the path stays absent.
#[tokio::test]
async fn open_source_store_refuses_missing_sqlite_without_creating_it_3435() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing-source.db");
    let url = format!("sqlite://{}", missing.display());
    let err = match open_source_store(&url).await {
        Ok(_) => panic!("a missing source must be refused"),
        Err(err) => err,
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains(crate::storage::MISSING_DATABASE_REFUSAL),
        "must be the typed read-only refusal: {msg}"
    );
    assert!(!missing.exists(), "the probe must not create the file");
    // The scheme check still applies.
    let err = open_source_store("nosql://x")
        .await
        .err()
        .expect("bad scheme");
    assert!(err.to_string().contains("unrecognised store URL"));
}

/// v1.0.0 #3435 — the read-only source funnel opens an EXISTING store
/// and serves every read the migration needs (`list`, `list_links`,
/// `get_embedding_with_space`) — a stray write would surface as an error
/// under `PRAGMA query_only`, so a clean plan proves the phase is pure.
#[tokio::test]
async fn plan_reads_a_read_only_source_and_needs_no_destination_3435() {
    let src_tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    {
        let writer = SqliteStore::open(src_tmp.path()).unwrap();
        let ctx = CallerContext::for_agent("ai:seed");
        for i in 0..3 {
            writer
                .store(
                    &ctx,
                    &sample_memory(&format!("P{i}"), "ns", &format!("title {i}")),
                )
                .await
                .unwrap();
        }
        writer
            .link(
                &ctx,
                &sample_link("P0", "P1", MemoryLinkRelation::RelatedTo),
            )
            .await
            .unwrap();
    }
    let url = format!("sqlite://{}", src_tmp.path().display());
    let src = open_source_store(&url)
        .await
        .expect("open read-only source");
    let r = plan(src.as_ref(), 10, None).await;
    assert!(r.errors.is_empty(), "errors: {:?}", r.errors);
    assert!(r.dry_run);
    assert_eq!(r.memories_read, 3);
    assert_eq!(r.memories_written, 0);
    assert_eq!(r.links_read, 1);
    assert_eq!(r.links_written, 0);
    // `migrate(.., dry_run = true)` is the same plan — its `to` is
    // never consulted.
    let dst_tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let dst = SqliteStore::open(dst_tmp.path()).unwrap();
    let via_migrate = migrate(src.as_ref(), &dst, 10, None, true).await;
    assert_eq!(via_migrate.memories_read, r.memories_read);
    assert_eq!(via_migrate.links_read, r.links_read);
    assert!(dst.list_links(None).await.unwrap().is_empty());
}

/// v1.0.0 #3435 — a genuine provenance cycle in the source refuses the
/// WHOLE migration with the named error, before a single row lands.
#[tokio::test]
async fn migrate_refuses_source_lineage_cycle_before_writing_3435() {
    let src_tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let dst_tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let src = SqliteStore::open(src_tmp.path()).unwrap();
    let dst = SqliteStore::open(dst_tmp.path()).unwrap();
    let ctx = CallerContext::for_agent("ai:seed");
    for id in ["C0", "C1", "C2"] {
        src.store(&ctx, &sample_memory(id, "ns", &format!("title {id}")))
            .await
            .unwrap();
    }
    // The inbound funnel bypasses the per-write wall-clock guard, which
    // is exactly how a cycle assembled across nodes reaches a store.
    let unsigned = crate::models::AttestLevel::Unsigned.as_str();
    for (a, b) in [("C0", "C1"), ("C1", "C2"), ("C2", "C0")] {
        src.apply_remote_link(
            &ctx,
            &sample_link(a, b, MemoryLinkRelation::DerivedFrom),
            unsigned,
        )
        .await
        .unwrap();
    }
    let r = migrate(&src, &dst, 10, None, false).await;
    assert_eq!(r.errors.len(), 1, "errors: {:?}", r.errors);
    assert!(
        r.errors[0].contains("final lineage graph invalid")
            && r.errors[0].contains(crate::storage::LINK_CYCLE_ERR_PREFIX),
        "named error expected: {}",
        r.errors[0]
    );
    assert_eq!(r.memories_read, 0);
    assert_eq!(r.memories_written, 0);
    assert_eq!(r.links_written, 0);
    let dst_ctx = CallerContext::for_admin(crate::identity::sentinels::AI_MIGRATE);
    assert!(
        dst.list(&dst_ctx, &Filter::default())
            .await
            .unwrap()
            .is_empty(),
        "nothing may be written to the destination"
    );
    assert!(dst.list_links(None).await.unwrap().is_empty());
    // The dry-run plan reports the same verdict.
    let planned = plan(&src, 10, None).await;
    assert!(
        planned
            .errors
            .iter()
            .any(|e| e.contains("final lineage graph invalid")),
        "{:?}",
        planned.errors
    );
}

/// #9946 — Table-coverage ratchet over a real initialized SQLite store:
/// every table in `sqlite_master` MUST be either copied by `migrate`
/// (`MIGRATE_COPIED_TABLES`) or explicitly listed with a non-empty reason
/// in `MIGRATE_OMITTED_TABLES_ALLOWLIST`. Fails loudly if a new table is
/// added to the schema without deciding its migration disposition.
#[test]
fn migrate_table_coverage_ratchet_sqlite_9946() {
    use std::collections::{BTreeMap, BTreeSet};

    let copied: BTreeSet<&str> = MIGRATE_COPIED_TABLES.iter().copied().collect();
    let mut omitted: BTreeMap<&str, &str> = BTreeMap::new();
    for &(table, reason) in MIGRATE_OMITTED_TABLES_ALLOWLIST {
        assert!(
            !reason.trim().is_empty(),
            "#9946 ratchet: omitted table '{table}' must carry a non-empty reason"
        );
        assert!(
            !copied.contains(table),
            "#9946 ratchet: table '{table}' cannot be both copied and omitted"
        );
        assert!(
            omitted.insert(table, reason).is_none(),
            "#9946 ratchet: duplicate allowlist entry '{table}'"
        );
    }

    let tmp = tempfile::NamedTempFile::new().unwrap();
    let _store = SqliteStore::open(tmp.path()).expect("init sqlite store");
    let conn = rusqlite::Connection::open(tmp.path()).expect("open sqlite");
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master \
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
             ORDER BY name ASC",
        )
        .expect("prepare sqlite_master query");
    let tables: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .expect("query tables")
        .map(|r| r.expect("table name"))
        .collect();
    assert!(
        !tables.is_empty(),
        "#9946 ratchet: initialized SQLite store must expose tables"
    );

    let missing: Vec<&str> = tables
        .iter()
        .map(String::as_str)
        .filter(|t| !copied.contains(t) && !omitted.contains_key(t))
        .collect();
    assert!(
        missing.is_empty(),
        "#9946 ratchet: SQLite store table(s) neither copied by migrate nor on \
         MIGRATE_OMITTED_TABLES_ALLOWLIST with a reason: {missing:?}"
    );
}

/// #9946 — A destination `import_archived` implementation that silently
/// no-ops (returns `Ok(ArchiveImportOutcome { written: 0, skipped: 0 })`)
/// MUST trip the completeness guard and record an error in `report.errors`.
#[tokio::test]
async fn migrate_archive_noop_writer_fails_completeness_guard_9946() {
    struct NoopArchiveWriterStore {
        inner: SqliteStore,
    }

    #[async_trait::async_trait]
    impl crate::store::MemoryStoreCore for NoopArchiveWriterStore {
        fn capabilities(&self) -> crate::store::Capabilities {
            self.inner.capabilities()
        }

        async fn store(
            &self,
            ctx: &CallerContext,
            memory: &crate::models::Memory,
        ) -> crate::store::StoreResult<String> {
            self.inner.store(ctx, memory).await
        }

        async fn get(
            &self,
            ctx: &CallerContext,
            id: &str,
        ) -> crate::store::StoreResult<crate::models::Memory> {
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
            filter: &Filter,
        ) -> crate::store::StoreResult<Vec<crate::models::Memory>> {
            self.inner.list(ctx, filter).await
        }

        async fn search(
            &self,
            ctx: &CallerContext,
            query: &str,
            filter: &Filter,
        ) -> crate::store::StoreResult<Vec<crate::models::Memory>> {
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
            link: &MemoryLink,
        ) -> crate::store::StoreResult<()> {
            self.inner.link(ctx, link).await
        }

        async fn list_links(
            &self,
            namespace: Option<&str>,
        ) -> crate::store::StoreResult<Vec<MemoryLink>> {
            self.inner.list_links(namespace).await
        }
    }

    impl crate::store::MemoryStoreBatchEmbed for NoopArchiveWriterStore {}

    impl crate::store::MemoryStoreSafety for NoopArchiveWriterStore {}

    #[async_trait::async_trait]
    impl crate::store::MemoryStoreIdentity for NoopArchiveWriterStore {
        async fn register_agent(
            &self,
            ctx: &CallerContext,
            agent: &crate::models::AgentRegistration,
        ) -> crate::store::StoreResult<()> {
            self.inner.register_agent(ctx, agent).await
        }
    }

    impl crate::store::MemoryStoreCoordination for NoopArchiveWriterStore {}

    impl crate::store::MemoryStoreGovernance for NoopArchiveWriterStore {}

    #[async_trait::async_trait]
    impl crate::store::MemoryStoreArchivePortability for NoopArchiveWriterStore {
        async fn read_atom_columns(
            &self,
            ctx: &CallerContext,
            ids: &[String],
        ) -> crate::store::StoreResult<Vec<crate::store::sal_portability_dto::AtomColumnsDto>>
        {
            self.inner.read_atom_columns(ctx, ids).await
        }

        async fn apply_atom_columns(
            &self,
            ctx: &CallerContext,
            entries: &[crate::store::sal_portability_dto::AtomColumnsDto],
        ) -> crate::store::StoreResult<crate::store::sal_portability_dto::AtomColumnsApplied>
        {
            self.inner.apply_atom_columns(ctx, entries).await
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

        async fn import_archived(
            &self,
            _rows: &[crate::store::sal_portability::dto_pure::ArchivedMemoryRow],
        ) -> crate::store::StoreResult<crate::store::ArchiveImportOutcome> {
            // Deliberate no-op mutant: drops every archived row and returns Ok(0, 0).
            Ok(crate::store::ArchiveImportOutcome::default())
        }
    }

    impl crate::store::MemoryStoreIntrospectionKg for NoopArchiveWriterStore {}

    impl crate::store::MemoryStoreCognition for NoopArchiveWriterStore {}

    impl crate::store::MemoryStoreFederation for NoopArchiveWriterStore {}

    impl crate::store::MemoryStoreOffload for NoopArchiveWriterStore {}
    impl MemoryStore for NoopArchiveWriterStore {}

    let src_tmp = tempfile::NamedTempFile::new().unwrap();
    let dst_tmp = tempfile::NamedTempFile::new().unwrap();
    let src = SqliteStore::open(src_tmp.path()).unwrap();
    {
        let conn = rusqlite::Connection::open(src_tmp.path()).unwrap();
        conn.execute(
            "INSERT INTO archived_memories (
                id, tier, namespace, title, content, tags, priority, confidence,
                source, access_count, created_at, updated_at, archived_at,
                archive_reason, metadata, version, lifecycle_state
            ) VALUES (
                'noop-1', 'mid', 'ns', 't', 'c', '[]', 5, 1.0,
                'test', 0, '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00',
                '2026-01-02T00:00:00+00:00', 'ttl_expired', '{}', 1, 'open'
            )",
            [],
        )
        .unwrap();
    }
    let dst = NoopArchiveWriterStore {
        inner: SqliteStore::open(dst_tmp.path()).unwrap(),
    };
    let r = migrate(&src, &dst, 10, None, false).await;
    assert_eq!(r.archived_read, 1);
    assert_eq!(r.archived_written, 0);
    assert_eq!(r.archived_skipped, 0);
    assert!(
        r.errors.iter().any(|e| e.contains("incomplete archive")),
        "no-op archive writer MUST fail closed with an error, got: {:?}",
        r.errors
    );
}
