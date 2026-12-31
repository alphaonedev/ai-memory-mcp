// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! GA per-module coverage floor tests for `migrate`: exercises error,
//! deduplication, short-copy, probe-failure, atom-column, embedding, archive,
//! and link-restore outcome branches without modifying production code.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

use ai_memory::governance::rules_store::Rule;
use ai_memory::store::{MemoryStoreBatchEmbed, MemoryStoreCore};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use ai_memory::export_paging::{ExportCursor, ExportMemoriesPage};
use ai_memory::migrate::{migrate, resolve_endpoint};
use ai_memory::models::{AgentRegistration, Memory, MemoryLink, MemoryLinkRelation, Tier};
use ai_memory::portability::atom_columns::AtomColumnsApplied;
use ai_memory::portability::dto::AtomColumnsDto;
use ai_memory::portability::link_restore::{LinkAdmission, LinkRestoreGates, LinkRestoreOutcome};
use ai_memory::portability::read::{ArchivedMemoryLinkRow, ArchivedMemoryRow};
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{
    AdminImportOutcome, AdminImportRequest, ArchiveImportOutcome, BoxBackendError, CallerContext,
    Capabilities, Filter, MemoryStore, StoreError, StoreResult, UpdatePatch, VerifyReport,
};

//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

const TEST_NS: &str = "cov-ga-migrate-floor";
const TEST_AGENT: &str = "ai:cov-ga-migrate-floor";

fn backend_err(msg: &str) -> StoreError {
    StoreError::Backend(BoxBackendError::new(msg))
}

fn scratch_dir(tag: &str) -> tempfile::TempDir {
    let _ = key_dir_sandbox::pin();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    std::fs::create_dir_all(&root).expect("create .local-runs");
    tempfile::Builder::new()
        .prefix(&format!("cov-mig-{tag}-"))
        .tempdir_in(&root)
        .expect("create scratch dir")
}

fn open_sqlite(dir: &Path, name: &str) -> SqliteStore {
    SqliteStore::open(dir.join(name)).expect("open sqlite store")
}

fn sample_memory(id: &str, title: &str, content: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: TEST_NS.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["cov".to_string()],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: serde_json::json!({ "agent_id": TEST_AGENT }),
        version: 1,
        ..Memory::default()
    }
}

fn sample_link(src: &str, dst: &str, rel: MemoryLinkRelation) -> MemoryLink {
    MemoryLink {
        source_id: src.to_string(),
        target_id: dst.to_string(),
        relation: rel,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    }
}

#[derive(Clone, Copy, Default)]
enum GetBehavior {
    #[default]
    PassThrough,
    AlwaysErr,
    FailOnSecondCall,
}

#[derive(Clone, Copy, Default)]
enum EmbedReadBehavior {
    #[default]
    PassThrough,
    Unsupported,
    BackendErr,
}

#[derive(Clone, Copy, Default)]
enum EmbedWriteBehavior {
    #[default]
    PassThrough,
    BackendErr,
    ShortCopyZero,
}

#[derive(Clone, Copy, Default)]
enum ArchiveReadBehavior {
    #[default]
    PassThrough,
    BackendErr,
    DuplicateFirstRow,
}

#[derive(Clone, Copy, Default)]
enum LinkOutcomeMode {
    #[default]
    PassThrough,
    CycleOutcomes,
}

#[derive(Clone, Copy, Default)]
enum GovRulesReadBehavior {
    #[default]
    PassThrough,
    BackendErr,
    SyntheticRule,
}

#[derive(Clone, Copy, Default)]
enum ArchivedLinksReadBehavior {
    #[default]
    PassThrough,
    BackendErr,
    DuplicateAndPaged,
}

#[derive(Clone, Copy, Default)]
enum ArchivedLinksWriteBehavior {
    #[default]
    PassThrough,
    BackendErr,
    ShortWriteZero,
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
struct FaultConfig {
    copy_dup_and_extra: bool,
    get_behavior: GetBehavior,
    fail_read_atom_columns: bool,
    fail_apply_atom_columns: bool,
    synthetic_atom_entry: bool,
    fail_store: bool,
    embed_read: EmbedReadBehavior,
    embed_write: EmbedWriteBehavior,
    archive_read: ArchiveReadBehavior,
    fail_import_archived: bool,
    link_mode: LinkOutcomeMode,
    gov_rules_read: GovRulesReadBehavior,
    fail_import_gov_rules: bool,
    archived_links_read: ArchivedLinksReadBehavior,
    archived_links_write: ArchivedLinksWriteBehavior,
}

struct FaultStore {
    inner: SqliteStore,
    cfg: FaultConfig,
    census_done: AtomicBool,
    get_calls: AtomicUsize,
    link_calls: AtomicUsize,
}

impl FaultStore {
    fn new(inner: SqliteStore, cfg: FaultConfig) -> Self {
        Self {
            inner,
            cfg,
            census_done: AtomicBool::new(false),
            get_calls: AtomicUsize::new(0),
            link_calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl ai_memory::store::MemoryStoreCore for FaultStore {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    async fn store(&self, ctx: &CallerContext, memory: &Memory) -> StoreResult<String> {
        if self.cfg.fail_store {
            return Err(backend_err("injected store failure"));
        }
        self.inner.store(ctx, memory).await
    }

    async fn get(&self, ctx: &CallerContext, id: &str) -> StoreResult<Memory> {
        let call = self.get_calls.fetch_add(1, Ordering::SeqCst);
        match self.cfg.get_behavior {
            GetBehavior::PassThrough => self.inner.get(ctx, id).await,
            GetBehavior::AlwaysErr => Err(backend_err("injected get probe failure")),
            GetBehavior::FailOnSecondCall => {
                if call >= 1 {
                    Err(backend_err("injected post-write get probe failure"))
                } else {
                    self.inner.get(ctx, id).await
                }
            }
        }
    }

    async fn update(&self, ctx: &CallerContext, id: &str, patch: UpdatePatch) -> StoreResult<()> {
        self.inner.update(ctx, id, patch).await
    }

    async fn delete(&self, ctx: &CallerContext, id: &str) -> StoreResult<()> {
        self.inner.delete(ctx, id).await
    }

    async fn list(&self, ctx: &CallerContext, filter: &Filter) -> StoreResult<Vec<Memory>> {
        self.inner.list(ctx, filter).await
    }

    async fn search(
        &self,
        ctx: &CallerContext,
        query: &str,
        filter: &Filter,
    ) -> StoreResult<Vec<Memory>> {
        self.inner.search(ctx, query, filter).await
    }

    async fn verify(&self, ctx: &CallerContext, id: &str) -> StoreResult<VerifyReport> {
        self.inner.verify(ctx, id).await
    }

    async fn link(&self, ctx: &CallerContext, link: &MemoryLink) -> StoreResult<()> {
        self.inner.link(ctx, link).await
    }

    async fn restore_link(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        gates: LinkRestoreGates,
        tally: &mut LinkAdmission,
        warnings: &mut Vec<String>,
    ) -> StoreResult<LinkRestoreOutcome> {
        match self.cfg.link_mode {
            LinkOutcomeMode::PassThrough => {
                self.inner
                    .restore_link(ctx, link, gates, tally, warnings)
                    .await
            }
            LinkOutcomeMode::CycleOutcomes => {
                let idx = self.link_calls.fetch_add(1, Ordering::SeqCst);
                Ok(match idx {
                    0 => LinkRestoreOutcome::ConflictKept,
                    1 => LinkRestoreOutcome::ForgedSkipped,
                    2 => LinkRestoreOutcome::Suppressed,
                    _ => LinkRestoreOutcome::Refused("injected link refusal"),
                })
            }
        }
    }

    async fn list_links(&self, namespace: Option<&str>) -> StoreResult<Vec<MemoryLink>> {
        self.inner.list_links(namespace).await
    }
}

#[async_trait::async_trait]
impl ai_memory::store::MemoryStoreBatchEmbed for FaultStore {
    async fn get_embedding_with_space(
        &self,
        ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<(Vec<f32>, Option<String>)>> {
        match self.cfg.embed_read {
            EmbedReadBehavior::PassThrough => self.inner.get_embedding_with_space(ctx, id).await,
            EmbedReadBehavior::Unsupported => Err(StoreError::UnsupportedCapability {
                capability: "embeddings".to_string(),
            }),
            EmbedReadBehavior::BackendErr => {
                Err(backend_err("injected get_embedding_with_space failure"))
            }
        }
    }

    async fn set_embeddings_batch(
        &self,
        ctx: &CallerContext,
        entries: &[(String, Vec<f32>)],
        space: &str,
    ) -> StoreResult<usize> {
        match self.cfg.embed_write {
            EmbedWriteBehavior::PassThrough => {
                self.inner.set_embeddings_batch(ctx, entries, space).await
            }
            EmbedWriteBehavior::BackendErr => {
                Err(backend_err("injected set_embeddings_batch failure"))
            }
            EmbedWriteBehavior::ShortCopyZero => Ok(0),
        }
    }
}

impl ai_memory::store::MemoryStoreSafety for FaultStore {}

#[async_trait::async_trait]
impl ai_memory::store::MemoryStoreIdentity for FaultStore {
    async fn register_agent(
        &self,
        ctx: &CallerContext,
        agent: &AgentRegistration,
    ) -> StoreResult<()> {
        self.inner.register_agent(ctx, agent).await
    }
}

impl ai_memory::store::MemoryStoreCoordination for FaultStore {}

#[async_trait::async_trait]
impl ai_memory::store::MemoryStoreGovernance for FaultStore {
    async fn list_governance_rules(
        &self,
        kind: Option<&str>,
        enabled_only: bool,
    ) -> StoreResult<Vec<Rule>> {
        match self.cfg.gov_rules_read {
            GovRulesReadBehavior::PassThrough => {
                self.inner.list_governance_rules(kind, enabled_only).await
            }
            GovRulesReadBehavior::BackendErr => {
                Err(backend_err("injected list_governance_rules failure"))
            }
            GovRulesReadBehavior::SyntheticRule => Ok(vec![Rule {
                id: "rule-cov-1".to_string(),
                kind: "file_write".to_string(),
                matcher: "/etc/*".to_string(),
                severity: "refuse".to_string(),
                reason: "cov rule".to_string(),
                namespace: TEST_NS.to_string(),
                created_by: TEST_AGENT.to_string(),
                created_at: 1_700_000_000,
                enabled: true,
                signature: None,
                attest_level: "self_asserted".to_string(),
                pinned: false,
            }]),
        }
    }

    async fn import_governance_rules(&self, rules: &[Rule]) -> StoreResult<(usize, usize)> {
        if self.cfg.fail_import_gov_rules {
            return Err(backend_err("injected import_governance_rules failure"));
        }
        self.inner.import_governance_rules(rules).await
    }
}

#[async_trait::async_trait]
impl ai_memory::store::MemoryStoreArchivePortability for FaultStore {
    async fn export_memories_page(
        &self,
        cursor: Option<&ExportCursor>,
        limit: usize,
        as_of: chrono::DateTime<chrono::Utc>,
        namespace: Option<&str>,
    ) -> StoreResult<ExportMemoriesPage> {
        let mut page = self
            .inner
            .export_memories_page(cursor, limit, as_of, namespace)
            .await?;
        let copying = self.census_done.load(Ordering::SeqCst);
        if !copying {
            if page.next_cursor.is_none() {
                self.census_done.store(true, Ordering::SeqCst);
            }
            return Ok(page);
        }
        if self.cfg.copy_dup_and_extra
            && let Some(first) = page.memories.first().cloned()
        {
            // Repeat the first row (exercises copy_walk dedup) and inject an
            // extra row absent from the census (exercises census_mismatch).
            page.scope.raw_ids.push(first.id.clone());
            page.memories.push(first);
            let extra = sample_memory("extra-after-census", "extra", "extra body");
            page.scope.raw_ids.push(extra.id.clone());
            page.memories.push(extra);
        }
        Ok(page)
    }

    async fn read_atom_columns(
        &self,
        ctx: &CallerContext,
        ids: &[String],
    ) -> StoreResult<Vec<AtomColumnsDto>> {
        if self.cfg.fail_read_atom_columns {
            return Err(backend_err("injected read_atom_columns failure"));
        }
        if self.cfg.synthetic_atom_entry
            && let Some(first) = ids.first()
        {
            return Ok(vec![AtomColumnsDto {
                id: first.clone(),
                atomised_into: Some(1),
                atom_of: None,
                mentioned_entity_id: None,
                kind_provenance: None,
            }]);
        }
        self.inner.read_atom_columns(ctx, ids).await
    }

    async fn apply_atom_columns(
        &self,
        ctx: &CallerContext,
        entries: &[AtomColumnsDto],
    ) -> StoreResult<AtomColumnsApplied> {
        if self.cfg.fail_apply_atom_columns {
            return Err(backend_err("injected apply_atom_columns failure"));
        }
        self.inner.apply_atom_columns(ctx, entries).await
    }

    async fn import_rows(
        &self,
        ctx: &CallerContext,
        req: AdminImportRequest,
    ) -> StoreResult<AdminImportOutcome> {
        self.inner.import_rows(ctx, req).await
    }

    async fn export_archived_page(
        &self,
        namespace: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> StoreResult<Vec<ArchivedMemoryRow>> {
        match self.cfg.archive_read {
            ArchiveReadBehavior::PassThrough => {
                self.inner
                    .export_archived_page(namespace, limit, offset)
                    .await
            }
            ArchiveReadBehavior::BackendErr => {
                Err(backend_err("injected export_archived_page failure"))
            }
            ArchiveReadBehavior::DuplicateFirstRow => {
                let mut rows = self
                    .inner
                    .export_archived_page(namespace, limit, offset)
                    .await?;
                if let Some(first) = rows.first().cloned() {
                    rows.push(first);
                }
                Ok(rows)
            }
        }
    }

    async fn import_archived(
        &self,
        rows: &[ArchivedMemoryRow],
    ) -> StoreResult<ArchiveImportOutcome> {
        if self.cfg.fail_import_archived {
            return Err(backend_err("injected import_archived failure"));
        }
        self.inner.import_archived(rows).await
    }

    async fn export_archived_links_page(
        &self,
        namespace: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> StoreResult<Vec<ArchivedMemoryLinkRow>> {
        match self.cfg.archived_links_read {
            ArchivedLinksReadBehavior::PassThrough => {
                self.inner
                    .export_archived_links_page(namespace, limit, offset)
                    .await
            }
            ArchivedLinksReadBehavior::BackendErr => {
                Err(backend_err("injected export_archived_links_page failure"))
            }
            ArchivedLinksReadBehavior::DuplicateAndPaged => {
                let now = chrono::Utc::now().to_rfc3339();
                let mk = |src: &str, dst: &str| ArchivedMemoryLinkRow {
                    source_id: src.to_string(),
                    target_id: dst.to_string(),
                    relation: "related_to".to_string(),
                    created_at: now.clone(),
                    valid_from: None,
                    valid_until: None,
                    observed_by: None,
                    signature: None,
                    attest_level: None,
                    archived_at: now.clone(),
                    source_cid: None,
                    target_cid: None,
                };
                // Page 1 (offset == 0): 2 rows (including duplicate if limit >= 2, or 1 row if limit == 1).
                if offset == 0 {
                    if limit == 1 {
                        Ok(vec![mk("al-1", "al-2")])
                    } else {
                        Ok(vec![mk("al-1", "al-2"), mk("al-1", "al-2")])
                    }
                } else if offset == 1 && limit == 1 {
                    Ok(vec![mk("al-1", "al-2")])
                } else {
                    Ok(Vec::new())
                }
            }
        }
    }

    async fn import_archived_links(
        &self,
        rows: &[ArchivedMemoryLinkRow],
    ) -> StoreResult<ArchiveImportOutcome> {
        match self.cfg.archived_links_write {
            ArchivedLinksWriteBehavior::PassThrough => self.inner.import_archived_links(rows).await,
            ArchivedLinksWriteBehavior::BackendErr => {
                Err(backend_err("injected import_archived_links failure"))
            }
            ArchivedLinksWriteBehavior::ShortWriteZero => Ok(ArchiveImportOutcome {
                written: 0,
                skipped: 0,
            }),
        }
    }
}

impl ai_memory::store::MemoryStoreIntrospectionKg for FaultStore {}

impl ai_memory::store::MemoryStoreCognition for FaultStore {}

impl ai_memory::store::MemoryStoreFederation for FaultStore {}

impl ai_memory::store::MemoryStoreOffload for FaultStore {}
impl MemoryStore for FaultStore {}

#[test]
fn resolve_endpoint_rejects_both_and_neither() {
    let both = resolve_endpoint(
        "--from",
        "--from-url-file",
        Some("sqlite:///a.db"),
        Some(Path::new("/b.url")),
    )
    .expect_err("both inline and file must fail");
    assert!(both.to_string().contains("mutually exclusive"), "{both}");

    let neither = resolve_endpoint("--from", "--from-url-file", None, None)
        .expect_err("neither inline nor file must fail");
    assert!(neither.to_string().contains("required"), "{neither}");
}

#[tokio::test]
async fn copy_walk_deduplicates_duplicate_id_and_flags_extra_census_row() {
    let dir = scratch_dir("census-extra");
    let src_raw = open_sqlite(dir.path(), "src.db");
    let dst = open_sqlite(dir.path(), "dst.db");
    let ctx = CallerContext::for_admin(TEST_AGENT);
    src_raw
        .store(&ctx, &sample_memory("m-1", "t-1", "body-1"))
        .await
        .expect("seed");

    let src = FaultStore::new(
        src_raw,
        FaultConfig {
            copy_dup_and_extra: true,
            ..FaultConfig::default()
        },
    );
    let report = migrate(&src, &dst, 100, Some(TEST_NS.to_string()), false).await;
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("census does not hold")),
        "expected extra-row census mismatch: {:?}",
        report.errors
    );
}

#[tokio::test]
async fn pre_write_probe_and_store_errors_record_faults() {
    let dir = scratch_dir("probes");
    let ctx = CallerContext::for_admin(TEST_AGENT);

    // 1. Pre-write `to.get` fails with Backend error.
    let src = open_sqlite(dir.path(), "src1.db");
    src.store(&ctx, &sample_memory("p-1", "t-1", "body-1"))
        .await
        .expect("seed");
    let dst_get_err = FaultStore::new(
        open_sqlite(dir.path(), "dst1.db"),
        FaultConfig {
            get_behavior: GetBehavior::AlwaysErr,
            ..FaultConfig::default()
        },
    );
    let r1 = migrate(&src, &dst_get_err, 100, Some(TEST_NS.to_string()), false).await;
    assert!(
        r1.errors.iter().any(|e| e.contains("probe p-1 failed")),
        "{:?}",
        r1.errors
    );

    // 2. Destination already holds the row, and pre-write `to.read_atom_columns` fails.
    let dst2_raw = open_sqlite(dir.path(), "dst2.db");
    dst2_raw
        .store(&ctx, &sample_memory("p-1", "t-1", "body-1"))
        .await
        .expect("seed dst2");
    let dst_atom_err = FaultStore::new(
        dst2_raw,
        FaultConfig {
            fail_read_atom_columns: true,
            ..FaultConfig::default()
        },
    );
    let r2 = migrate(&src, &dst_atom_err, 100, Some(TEST_NS.to_string()), false).await;
    assert!(
        r2.errors.iter().any(|e| e.contains("probe p-1 failed")),
        "{:?}",
        r2.errors
    );

    // 3. Destination holds the row, store succeeds, post-write `to.get` fails.
    let dst3_raw = open_sqlite(dir.path(), "dst3.db");
    dst3_raw
        .store(&ctx, &sample_memory("p-1", "t-1", "body-1"))
        .await
        .expect("seed dst3");
    let dst_post_get_err = FaultStore::new(
        dst3_raw,
        FaultConfig {
            get_behavior: GetBehavior::FailOnSecondCall,
            ..FaultConfig::default()
        },
    );
    let r3 = migrate(
        &src,
        &dst_post_get_err,
        100,
        Some(TEST_NS.to_string()),
        false,
    )
    .await;
    assert!(
        r3.errors.iter().any(|e| e.contains("probe p-1 failed")),
        "{:?}",
        r3.errors
    );

    // 4. `to.store` itself returns an error.
    let dst_store_err = FaultStore::new(
        open_sqlite(dir.path(), "dst4.db"),
        FaultConfig {
            fail_store: true,
            ..FaultConfig::default()
        },
    );
    let r4 = migrate(&src, &dst_store_err, 100, Some(TEST_NS.to_string()), false).await;
    assert!(
        r4.errors.iter().any(|e| e.contains("write p-1 failed")),
        "{:?}",
        r4.errors
    );
}

#[tokio::test]
async fn atom_columns_read_and_apply_failures_are_recorded() {
    let dir = scratch_dir("atoms");
    let ctx = CallerContext::for_admin(TEST_AGENT);

    let src1_raw = open_sqlite(dir.path(), "src1.db");
    src1_raw
        .store(&ctx, &sample_memory("a-1", "t-1", "body-1"))
        .await
        .expect("seed");
    let src_read_err = FaultStore::new(
        src1_raw,
        FaultConfig {
            fail_read_atom_columns: true,
            ..FaultConfig::default()
        },
    );
    let dst1 = open_sqlite(dir.path(), "dst1.db");
    let r1 = migrate(&src_read_err, &dst1, 100, Some(TEST_NS.to_string()), false).await;
    assert!(
        r1.errors
            .iter()
            .any(|e| e.contains("atomisation columns not read")),
        "{:?}",
        r1.errors
    );

    let src2_raw = open_sqlite(dir.path(), "src2.db");
    src2_raw
        .store(&ctx, &sample_memory("a-2", "t-2", "body-2"))
        .await
        .expect("seed");
    let src_with_atoms = FaultStore::new(
        src2_raw,
        FaultConfig {
            synthetic_atom_entry: true,
            ..FaultConfig::default()
        },
    );
    let dst_apply_err = FaultStore::new(
        open_sqlite(dir.path(), "dst2.db"),
        FaultConfig {
            fail_apply_atom_columns: true,
            ..FaultConfig::default()
        },
    );
    let r2 = migrate(
        &src_with_atoms,
        &dst_apply_err,
        100,
        Some(TEST_NS.to_string()),
        false,
    )
    .await;
    assert!(
        r2.errors
            .iter()
            .any(|e| e.contains("atomisation columns not applied")),
        "{:?}",
        r2.errors
    );
}

#[tokio::test]
async fn embeddings_unsupported_read_error_write_error_and_short_copy() {
    let dir = scratch_dir("embeds");
    let ctx = CallerContext::for_admin(TEST_AGENT);

    let src_raw = open_sqlite(dir.path(), "src.db");
    src_raw
        .store(&ctx, &sample_memory("e-1", "t-1", "body-1"))
        .await
        .expect("seed");
    src_raw
        .set_embeddings_batch(&ctx, &[("e-1".to_string(), vec![0.25_f32; 4])], "space-v1")
        .await
        .expect("seed embedding");

    // 1. Source reports embeddings unsupported -> falls through cleanly.
    let src_unsup = FaultStore::new(
        open_sqlite(dir.path(), "src.db"),
        FaultConfig {
            embed_read: EmbedReadBehavior::Unsupported,
            ..FaultConfig::default()
        },
    );
    let dst1 = open_sqlite(dir.path(), "dst1.db");
    let r1 = migrate(&src_unsup, &dst1, 100, Some(TEST_NS.to_string()), false).await;
    assert!(r1.errors.is_empty(), "{:?}", r1.errors);
    assert_eq!(r1.embeddings_copied, 0);

    // 2. Source get_embedding returns a backend error -> aborts with error.
    let src_err = FaultStore::new(
        open_sqlite(dir.path(), "src.db"),
        FaultConfig {
            embed_read: EmbedReadBehavior::BackendErr,
            ..FaultConfig::default()
        },
    );
    let dst2 = open_sqlite(dir.path(), "dst2.db");
    let r2 = migrate(&src_err, &dst2, 100, Some(TEST_NS.to_string()), false).await;
    assert!(
        r2.errors
            .iter()
            .any(|e| e.contains("read source embedding for e-1 failed")),
        "{:?}",
        r2.errors
    );

    // 3. Destination set_embeddings_batch returns a backend error.
    let dst_write_err = FaultStore::new(
        open_sqlite(dir.path(), "dst3.db"),
        FaultConfig {
            embed_write: EmbedWriteBehavior::BackendErr,
            ..FaultConfig::default()
        },
    );
    let r3 = migrate(
        &src_raw,
        &dst_write_err,
        100,
        Some(TEST_NS.to_string()),
        false,
    )
    .await;
    assert!(
        r3.errors
            .iter()
            .any(|e| e.contains("write embedding batch (space=space-v1) failed")),
        "{:?}",
        r3.errors
    );

    // 4. Destination returns Ok(0) on a 1-vector batch -> completeness guard fires.
    let dst_short = FaultStore::new(
        open_sqlite(dir.path(), "dst4.db"),
        FaultConfig {
            embed_write: EmbedWriteBehavior::ShortCopyZero,
            ..FaultConfig::default()
        },
    );
    let r4 = migrate(&src_raw, &dst_short, 100, Some(TEST_NS.to_string()), false).await;
    assert!(
        r4.errors
            .iter()
            .any(|e| e.contains("incomplete embedding copy")),
        "{:?}",
        r4.errors
    );
}

#[tokio::test]
async fn archive_export_error_dedup_and_import_error() {
    let dir = scratch_dir("arch");
    let ctx = CallerContext::for_admin(TEST_AGENT);
    let src_path = dir.path().join("src.db");
    let src_raw = SqliteStore::open(&src_path).expect("open src");
    src_raw
        .store(&ctx, &sample_memory("ar-1", "t-ar", "archived body"))
        .await
        .expect("seed");
    let conn = ai_memory::db::open(&src_path).expect("open armed conn");
    assert!(ai_memory::storage::archive_memory(&conn, "ar-1", Some("cov")).expect("archive row"));
    drop(conn);

    // 1. export_archived_page returns a backend error.
    let src_err = FaultStore::new(
        SqliteStore::open(&src_path).expect("reopen"),
        FaultConfig {
            archive_read: ArchiveReadBehavior::BackendErr,
            ..FaultConfig::default()
        },
    );
    let dst1 = open_sqlite(dir.path(), "dst1.db");
    let r1 = migrate(&src_err, &dst1, 100, Some(TEST_NS.to_string()), false).await;
    assert!(
        r1.errors
            .iter()
            .any(|e| e.contains("source export_archived_page failed")),
        "{:?}",
        r1.errors
    );

    // 2. export_archived_page returns a duplicate row -> deduplicated, and
    //    destination import_archived returns a backend error.
    let src_dup = FaultStore::new(
        SqliteStore::open(&src_path).expect("reopen"),
        FaultConfig {
            archive_read: ArchiveReadBehavior::DuplicateFirstRow,
            ..FaultConfig::default()
        },
    );
    let dst_imp_err = FaultStore::new(
        open_sqlite(dir.path(), "dst2.db"),
        FaultConfig {
            fail_import_archived: true,
            ..FaultConfig::default()
        },
    );
    let r2 = migrate(
        &src_dup,
        &dst_imp_err,
        100,
        Some(TEST_NS.to_string()),
        false,
    )
    .await;
    assert_eq!(r2.archived_read, 1, "duplicate archived id deduplicated");
    assert!(
        r2.errors.iter().any(|e| e.contains("write archived batch")),
        "{:?}",
        r2.errors
    );
}

#[tokio::test]
async fn phase_links_records_conflict_forged_suppressed_and_refused_outcomes() {
    let dir = scratch_dir("links");
    let ctx = CallerContext::for_admin(TEST_AGENT);
    let src = open_sqlite(dir.path(), "src.db");
    for idx in 0..5 {
        src.store(
            &ctx,
            &sample_memory(&format!("l-{idx}"), &format!("lt-{idx}"), "link node"),
        )
        .await
        .expect("seed node");
    }
    for (a, b) in [
        ("l-0", "l-1"),
        ("l-1", "l-2"),
        ("l-2", "l-3"),
        ("l-3", "l-4"),
    ] {
        src.link(&ctx, &sample_link(a, b, MemoryLinkRelation::RelatedTo))
            .await
            .expect("seed link");
    }

    let dst = FaultStore::new(
        open_sqlite(dir.path(), "dst.db"),
        FaultConfig {
            link_mode: LinkOutcomeMode::CycleOutcomes,
            ..FaultConfig::default()
        },
    );
    let report = migrate(&src, &dst, 100, Some(TEST_NS.to_string()), false).await;
    assert_eq!(report.links_read, 4);
    assert_eq!(report.links_conflict_kept, 1);
    assert_eq!(report.links_attest_forged_skipped, 1);
    assert!(
        report.errors.iter().any(|e| e.contains("not applied:")),
        "{:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("refused: injected link refusal")),
        "{:?}",
        report.errors
    );
}

#[tokio::test]
async fn governance_rules_archived_links_and_paged_archive_error_branches() {
    let dir = scratch_dir("gov-arclinks");
    let ctx = CallerContext::for_admin(TEST_AGENT);

    // 1. Source `list_governance_rules` backend error.
    let src_gov_err = FaultStore::new(
        open_sqlite(dir.path(), "src1.db"),
        FaultConfig {
            gov_rules_read: GovRulesReadBehavior::BackendErr,
            ..FaultConfig::default()
        },
    );
    let dst1 = open_sqlite(dir.path(), "dst1.db");
    let r1 = migrate(&src_gov_err, &dst1, 100, Some(TEST_NS.to_string()), false).await;
    assert!(
        r1.errors
            .iter()
            .any(|e| e.contains("source list_governance_rules failed")),
        "{:?}",
        r1.errors
    );

    // 2. Destination `import_governance_rules` backend error.
    let src_gov_ok = FaultStore::new(
        open_sqlite(dir.path(), "src2.db"),
        FaultConfig {
            gov_rules_read: GovRulesReadBehavior::SyntheticRule,
            ..FaultConfig::default()
        },
    );
    let dst_gov_err = FaultStore::new(
        open_sqlite(dir.path(), "dst2.db"),
        FaultConfig {
            fail_import_gov_rules: true,
            ..FaultConfig::default()
        },
    );
    let r2 = migrate(
        &src_gov_ok,
        &dst_gov_err,
        100,
        Some(TEST_NS.to_string()),
        false,
    )
    .await;
    assert!(
        r2.errors
            .iter()
            .any(|e| e.contains("write governance_rules batch")),
        "{:?}",
        r2.errors
    );

    // 3. Source `export_archived_links_page` backend error.
    let src_al_err = FaultStore::new(
        open_sqlite(dir.path(), "src3.db"),
        FaultConfig {
            archived_links_read: ArchivedLinksReadBehavior::BackendErr,
            ..FaultConfig::default()
        },
    );
    let dst3 = open_sqlite(dir.path(), "dst3.db");
    let r3 = migrate(&src_al_err, &dst3, 100, Some(TEST_NS.to_string()), false).await;
    assert!(
        r3.errors
            .iter()
            .any(|e| e.contains("source export_archived_links_page failed")),
        "{:?}",
        r3.errors
    );

    // 4. `export_archived_links_page` multi-page + duplicate dedup + short-write zero on dest.
    let src_al_paged = FaultStore::new(
        open_sqlite(dir.path(), "src4.db"),
        FaultConfig {
            archived_links_read: ArchivedLinksReadBehavior::DuplicateAndPaged,
            ..FaultConfig::default()
        },
    );
    let dst_al_short = FaultStore::new(
        open_sqlite(dir.path(), "dst4.db"),
        FaultConfig {
            archived_links_write: ArchivedLinksWriteBehavior::ShortWriteZero,
            ..FaultConfig::default()
        },
    );
    let r4 = migrate(
        &src_al_paged,
        &dst_al_short,
        1,
        Some(TEST_NS.to_string()),
        false,
    )
    .await;
    assert!(
        r4.errors
            .iter()
            .any(|e| e.contains("incomplete archived_links batch write")),
        "{:?}",
        r4.errors
    );

    // 5. `import_archived_links` backend error.
    let dst_al_err = FaultStore::new(
        open_sqlite(dir.path(), "dst5.db"),
        FaultConfig {
            archived_links_write: ArchivedLinksWriteBehavior::BackendErr,
            ..FaultConfig::default()
        },
    );
    let r5 = migrate(
        &src_al_paged,
        &dst_al_err,
        10,
        Some(TEST_NS.to_string()),
        false,
    )
    .await;
    assert!(
        r5.errors
            .iter()
            .any(|e| e.contains("write archived_links batch")),
        "{:?}",
        r5.errors
    );

    // 6. `phase_archived` multi-page pagination (batch_size = 1 with 2 archived rows).
    let src6_path = dir.path().join("src6.db");
    let src6_raw = SqliteStore::open(&src6_path).expect("open src6");
    src6_raw
        .store(&ctx, &sample_memory("ar-p1", "t-p1", "body-p1"))
        .await
        .expect("seed p1");
    src6_raw
        .store(&ctx, &sample_memory("ar-p2", "t-p2", "body-p2"))
        .await
        .expect("seed p2");
    let conn6 = ai_memory::db::open(&src6_path).expect("open conn6");
    assert!(ai_memory::storage::archive_memory(&conn6, "ar-p1", Some("cov")).expect("arch p1"));
    assert!(ai_memory::storage::archive_memory(&conn6, "ar-p2", Some("cov")).expect("arch p2"));
    drop(conn6);
    let dst6 = open_sqlite(dir.path(), "dst6.db");
    let r6 = migrate(&src6_raw, &dst6, 1, Some(TEST_NS.to_string()), false).await;
    assert!(r6.errors.is_empty(), "{:?}", r6.errors);
    assert_eq!(r6.archived_read, 2);
    assert_eq!(r6.archived_written, 2);
}
