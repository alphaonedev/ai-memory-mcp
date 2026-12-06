// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10392 — `ai-memory migrate` copies `archived_memory_links` snapshots
//! across SQLite <-> PostgreSQL with full column fidelity, deterministic
//! paging, namespace scoping, dry-run counting, idempotent re-run, and
//! post-migrate `archive_restore` edge re-attachment.

#![cfg(feature = "sal")]
#![allow(clippy::missing_panics_doc)]

use ai_memory::migrate;
use ai_memory::models::{Memory, MemoryKind, MemoryLink, MemoryLinkRelation, Tier};
use ai_memory::portability::read::{ArchivedMemoryLinkRow, read_all_archived_memory_links};
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{CallerContext, MemoryStore};
use serde_json::json;

mod common;
#[path = "common/key_dir_sandbox.rs"]
mod key_dir_sandbox;

const TEST_AGENT_10392: &str = "ai:mig-arch-links-10392";
const NS_ALPHA_10392: &str = "mig-arch-links-alpha-10392";
const NS_BETA_10392: &str = "mig-arch-links-beta-10392";
const FIXTURE_ROOT_10392: &str = ".local-runs/issue-10392-migrate-archived-links";
const STAMP_BASE_10392: &str = "2031-05-01T10:00:00+00:00";
const STAMP_VALID_FROM_10392: &str = "2031-05-01T10:05:00+00:00";
const STAMP_VALID_UNTIL_10392: &str = "2032-05-01T10:05:00+00:00";
const STAMP_ARCHIVED_10392: &str = "2031-05-02T12:00:00.123456Z";
const RICH_OBSERVER_10392: &str = "ai:peer-observer-10392";
const RICH_SRC_CID_10392: &str = "cidv1-src-10392";
const RICH_DST_CID_10392: &str = "cidv1-dst-10392";

fn seed_memory(id: &str, ns: &str) -> Memory {
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: format!("node-{id}"),
        content: format!("content-{id}"),
        created_at: STAMP_BASE_10392.to_string(),
        updated_at: STAMP_BASE_10392.to_string(),
        memory_kind: MemoryKind::Observation,
        metadata: json!({"agent_id": TEST_AGENT_10392}),
        ..Memory::default()
    }
}

fn make_link(
    src: &str,
    dst: &str,
    relation: MemoryLinkRelation,
    valid_from: Option<&str>,
    valid_until: Option<&str>,
) -> MemoryLink {
    MemoryLink {
        source_id: src.to_string(),
        target_id: dst.to_string(),
        relation,
        created_at: STAMP_BASE_10392.to_string(),
        valid_from: valid_from.map(str::to_string),
        valid_until: valid_until.map(str::to_string),
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    }
}

fn assert_report_archived_link_counts(
    context: &str,
    report: &migrate::MigrationReport,
    expected_read: usize,
    expected_written: usize,
    expected_skipped: usize,
) {
    let v = migrate::render_report_json(report, "src", "dst");
    let read = v
        .get("archived_links_read")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| {
            panic!("#10392 ({context}): MigrationReport JSON missing archived_links_read: {v}")
        });
    let written = v
        .get("archived_links_written")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| {
            panic!("#10392 ({context}): MigrationReport JSON missing archived_links_written: {v}")
        });
    let skipped = v
        .get("archived_links_skipped")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| {
            panic!("#10392 ({context}): MigrationReport JSON missing archived_links_skipped: {v}")
        });
    assert_eq!(
        usize::try_from(read).unwrap(),
        expected_read,
        "#10392 ({context}): archived_links_read mismatch"
    );
    assert_eq!(
        usize::try_from(written).unwrap(),
        expected_written,
        "#10392 ({context}): archived_links_written mismatch"
    );
    assert_eq!(
        usize::try_from(skipped).unwrap(),
        expected_skipped,
        "#10392 ({context}): archived_links_skipped mismatch"
    );
    if !report.dry_run {
        assert_eq!(
            written + skipped,
            read,
            "#10392 ({context}): archived_links_written + archived_links_skipped != archived_links_read"
        );
    }
}

fn find_archived_link<'a>(
    rows: &'a [ArchivedMemoryLinkRow],
    src: &str,
    dst: &str,
    rel: &str,
) -> Option<&'a ArchivedMemoryLinkRow> {
    rows.iter()
        .find(|r| r.source_id == src && r.target_id == dst && r.relation == rel)
}

#[test]
fn archived_memory_links_is_copied_not_omitted_10392() {
    assert!(
        migrate::MIGRATE_COPIED_TABLES.contains(&"archived_memory_links"),
        "#10392: archived_memory_links must be in MIGRATE_COPIED_TABLES"
    );
    assert!(
        !migrate::MIGRATE_OMITTED_TABLES_ALLOWLIST
            .iter()
            .any(|(t, _)| *t == "archived_memory_links"),
        "#10392: archived_memory_links must be removed from MIGRATE_OMITTED_TABLES_ALLOWLIST"
    );
}

#[test]
fn sqlite_migrate_copies_archived_links_and_restore_preserves_edges_10392() {
    let _env_guard = common::MultiEnvVarGuard::apply(&[]);
    let _ = key_dir_sandbox::pin();
    let root = std::env::current_dir()
        .expect("cwd")
        .join(FIXTURE_ROOT_10392);
    std::fs::create_dir_all(&root).expect("create fixture root");
    let dir = tempfile::tempdir_in(&root).expect("tempdir under .local-runs");
    let src_path = dir.path().join("src-10392.db");
    let dst_path = dir.path().join("dst-10392.db");
    let dst_ns_path = dir.path().join("dst-ns-10392.db");

    let src = SqliteStore::open(&src_path).expect("open src");
    let dst = SqliteStore::open(&dst_path).expect("open dst");
    let dst_ns = SqliteStore::open(&dst_ns_path).expect("open dst_ns");
    let ctx = CallerContext::for_agent(TEST_AGENT_10392);

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(async {
            let a_id = uuid::Uuid::new_v4().to_string();
            let b_id = uuid::Uuid::new_v4().to_string();
            let c_id = uuid::Uuid::new_v4().to_string();
            let d_id = uuid::Uuid::new_v4().to_string();
            src.store(&ctx, &seed_memory(&a_id, NS_ALPHA_10392))
                .await
                .expect("store a");
            src.store(&ctx, &seed_memory(&b_id, NS_ALPHA_10392))
                .await
                .expect("store b");
            src.store(&ctx, &seed_memory(&c_id, NS_BETA_10392))
                .await
                .expect("store c");
            src.store(&ctx, &seed_memory(&d_id, NS_BETA_10392))
                .await
                .expect("store d");

            // Link A -> B (alpha) and C -> D (beta), then archive A and C so both
            // edges snapshot into `archived_memory_links` while B and D stay live.
            src.link(
                &ctx,
                &make_link(
                    &a_id,
                    &b_id,
                    MemoryLinkRelation::RelatedTo,
                    Some(STAMP_VALID_FROM_10392),
                    Some(STAMP_VALID_UNTIL_10392),
                ),
            )
            .await
            .expect("link a->b");
            src.link(
                &ctx,
                &make_link(&c_id, &d_id, MemoryLinkRelation::DerivedFrom, None, None),
            )
            .await
            .expect("link c->d");

            assert_eq!(
                src.archive_by_ids(&ctx, std::slice::from_ref(&a_id), Some("test-10392"))
                    .await
                    .expect("archive a"),
                1
            );
            assert_eq!(
                src.archive_by_ids(&ctx, std::slice::from_ref(&c_id), Some("test-10392"))
                    .await
                    .expect("archive c"),
                1
            );

            // Enrich A -> B snapshot with observed_by, 64-byte signature, attest_level,
            // source_cid, target_cid (64B satisfies `memory_links_attest_signature_atomic_ck`).
            let sig_bytes: Vec<u8> = vec![0xA1; 64];
            {
                let conn = ai_memory::db::open(&src_path).expect("open src conn");
                conn.execute(
                    "UPDATE archived_memory_links \
                     SET observed_by = ?1, signature = ?2, attest_level = ?3, \
                         archived_at = ?4, source_cid = ?5, target_cid = ?6 \
                     WHERE source_id = ?7 AND target_id = ?8 AND relation = 'related_to'",
                    rusqlite::params![
                        RICH_OBSERVER_10392,
                        sig_bytes,
                        "peer_attested",
                        STAMP_ARCHIVED_10392,
                        RICH_SRC_CID_10392,
                        RICH_DST_CID_10392,
                        a_id,
                        b_id,
                    ],
                )
                .expect("enrich archived link");
            }

            // 1. Dry run counts archived_links_read without writing any rows.
            let dry = migrate::migrate(&src, &dst, 1, None, true).await;
            assert!(
                dry.errors.is_empty(),
                "dry run errors: {:?}",
                dry.errors
            );
            assert_report_archived_link_counts("sqlite-dry-run", &dry, 2, 0, 0);
            {
                let conn = ai_memory::db::open(&dst_path).expect("open dst conn");
                assert!(
                    read_all_archived_memory_links(&conn)
                        .expect("read dst dry")
                        .is_empty(),
                    "dry run must write zero archived_memory_links rows"
                );
            }

            // 2. Live migrate with batch_size=1 (forces multi-page pagination).
            let live = migrate::migrate(&src, &dst, 1, None, false).await;
            assert!(
                live.errors.is_empty(),
                "live migrate errors: {:?}",
                live.errors
            );
            assert_report_archived_link_counts("sqlite-live", &live, 2, 2, 0);

            // Verify all 12 columns preserved verbatim on destination.
            {
                let conn = ai_memory::db::open(&dst_path).expect("open dst conn");
                let dst_archived_links_10392 =
                    read_all_archived_memory_links(&conn).expect("read dst archived links");
                assert_eq!(
                    dst_archived_links_10392.len(),
                    2,
                    "destination must hold both archived links"
                );
                let ab =
                    find_archived_link(&dst_archived_links_10392, &a_id, &b_id, "related_to")
                    .expect("A->B archived link present on dst");
                assert_eq!(ab.created_at, STAMP_BASE_10392);
                assert_eq!(ab.valid_from.as_deref(), Some(STAMP_VALID_FROM_10392));
                assert_eq!(ab.valid_until.as_deref(), Some(STAMP_VALID_UNTIL_10392));
                assert_eq!(ab.observed_by.as_deref(), Some(RICH_OBSERVER_10392));
                assert_eq!(ab.signature.as_deref(), Some(sig_bytes.as_slice()));
                assert_eq!(ab.attest_level.as_deref(), Some("peer_attested"));
                assert_eq!(ab.archived_at, STAMP_ARCHIVED_10392);
                assert_eq!(ab.source_cid.as_deref(), Some(RICH_SRC_CID_10392));
                assert_eq!(ab.target_cid.as_deref(), Some(RICH_DST_CID_10392));
            }

            // 3. Idempotent re-run: 0 written, 2 skipped, no errors.
            let rerun = migrate::migrate(&src, &dst, 1, None, false).await;
            assert!(
                rerun.errors.is_empty(),
                "rerun errors: {:?}",
                rerun.errors
            );
            assert_report_archived_link_counts("sqlite-rerun", &rerun, 2, 0, 2);

            // 4. Restoring archived memory A on dst re-attaches snapshotted edge A -> B.
            assert!(
                dst.archive_restore(&ctx, &a_id)
                    .await
                    .expect("archive_restore a on dst"),
                "A must restore cleanly on destination"
            );
            let restored_links = dst
                .get_links_for_anchor(&a_id)
                .await
                .expect("get_links_for_anchor after restore");
            assert!(
                restored_links.iter().any(|l| {
                    l.source_id == a_id
                        && l.target_id == b_id
                        && l.relation == MemoryLinkRelation::RelatedTo
                }),
                "#10392: restoring A after sqlite->sqlite migrate must restore snapshotted edge A->B, got {restored_links:?}"
            );

            // 5. Namespace-scoped migrate copies only alpha's archived link (not beta's).
            let scoped =
                migrate::migrate(&src, &dst_ns, 1, Some(NS_ALPHA_10392.to_string()), false).await;
            assert!(
                scoped.errors.is_empty(),
                "scoped migrate errors: {:?}",
                scoped.errors
            );
            assert_report_archived_link_counts("sqlite-scoped", &scoped, 1, 1, 0);
            {
                let conn = ai_memory::db::open(&dst_ns_path).expect("open dst_ns conn");
                let ns_archived =
                    read_all_archived_memory_links(&conn).expect("read dst_ns archived links");
                assert_eq!(ns_archived.len(), 1);
                assert!(find_archived_link(&ns_archived, &a_id, &b_id, "related_to").is_some());
                assert!(find_archived_link(&ns_archived, &c_id, &d_id, "derived_from").is_none());
            }
        });
}

#[cfg(feature = "sal-postgres")]
mod pg {
    use super::{
        FIXTURE_ROOT_10392, NS_ALPHA_10392, NS_BETA_10392, RICH_DST_CID_10392, RICH_OBSERVER_10392,
        RICH_SRC_CID_10392, STAMP_ARCHIVED_10392, STAMP_BASE_10392, STAMP_VALID_FROM_10392,
        STAMP_VALID_UNTIL_10392, TEST_AGENT_10392, assert_report_archived_link_counts,
        find_archived_link, make_link, seed_memory,
    };
    use crate::common::{pg_barrier, pg_isolate};
    use ai_memory::migrate;
    use ai_memory::models::MemoryLinkRelation;
    use ai_memory::portability::read::read_all_archived_memory_links;
    use ai_memory::store::postgres::PostgresStore;
    use ai_memory::store::sqlite::SqliteStore;
    use ai_memory::store::{CallerContext, MemoryStore};

    const SCRATCH_PREFIX: &str = "archlnk_10392";
    const EXTENSIONS: &[&str] = &["age", "vector"];
    const EMBEDDING_DIM: u32 = 768;
    const ISOLATE_FLAG: &str = "AI_MEMORY_TEST_PG_ISOLATE";

    fn admin_url() -> Option<String> {
        let url = pg_isolate::isolated_url();
        if url.is_none() {
            assert_ne!(
                std::env::var(ISOLATE_FLAG).ok().as_deref(),
                Some("1"),
                "{ISOLATE_FLAG}=1 but no Postgres URL resolved: the PG cell must run, not skip"
            );
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        }
        url
    }

    async fn create_scratch_db(admin: &str) -> pg_barrier::ScratchDb {
        let db = pg_barrier::ScratchDb::create(admin, SCRATCH_PREFIX)
            .await
            .expect("create scratch database");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url())
            .await
            .expect("connect scratch database");
        for ext in EXTENSIONS {
            sqlx::raw_sql(&format!("CREATE EXTENSION IF NOT EXISTS {ext}"))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("CREATE EXTENSION {ext}: {e}"));
        }
        pool.close().await;
        db
    }

    #[test]
    fn sqlite_pg_sqlite_migrate_preserves_archived_links_and_restore_edges_10392() {
        let _env_guard = crate::common::MultiEnvVarGuard::apply(&[]);
        let _ = crate::key_dir_sandbox::pin();
        let Some(admin) = admin_url() else { return };

        let root = std::env::current_dir()
            .expect("cwd")
            .join(FIXTURE_ROOT_10392);
        std::fs::create_dir_all(&root).expect("create fixture root");
        let dir = tempfile::tempdir_in(&root).expect("tempdir under .local-runs");
        let src_path = dir.path().join("pg-rt-src.db");
        let back_path = dir.path().join("pg-rt-back.db");
        let scoped_back_path = dir.path().join("pg-rt-scoped.db");

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(async move {
                let db = create_scratch_db(&admin).await;
                let pg_store = PostgresStore::connect_with_dim(&db.url(), EMBEDDING_DIM)
                    .await
                    .expect("connect pg store");
                let sqlite_src = SqliteStore::open(&src_path).expect("open sqlite src");
                let sqlite_back = SqliteStore::open(&back_path).expect("open sqlite back");
                let sqlite_scoped =
                    SqliteStore::open(&scoped_back_path).expect("open sqlite scoped");
                let ctx = CallerContext::for_agent(TEST_AGENT_10392);

                let a_id = uuid::Uuid::new_v4().to_string();
                let b_id = uuid::Uuid::new_v4().to_string();
                let c_id = uuid::Uuid::new_v4().to_string();
                let d_id = uuid::Uuid::new_v4().to_string();
                sqlite_src
                    .store(&ctx, &seed_memory(&a_id, NS_ALPHA_10392))
                    .await
                    .expect("store a");
                sqlite_src
                    .store(&ctx, &seed_memory(&b_id, NS_ALPHA_10392))
                    .await
                    .expect("store b");
                sqlite_src
                    .store(&ctx, &seed_memory(&c_id, NS_BETA_10392))
                    .await
                    .expect("store c");
                sqlite_src
                    .store(&ctx, &seed_memory(&d_id, NS_BETA_10392))
                    .await
                    .expect("store d");

                sqlite_src
                    .link(
                        &ctx,
                        &make_link(
                            &a_id,
                            &b_id,
                            MemoryLinkRelation::RelatedTo,
                            Some(STAMP_VALID_FROM_10392),
                            Some(STAMP_VALID_UNTIL_10392),
                        ),
                    )
                    .await
                    .expect("link a->b");
                sqlite_src
                    .link(
                        &ctx,
                        &make_link(&c_id, &d_id, MemoryLinkRelation::DerivedFrom, None, None),
                    )
                    .await
                    .expect("link c->d");

                sqlite_src
                    .archive_by_ids(&ctx, std::slice::from_ref(&a_id), Some("pg-10392"))
                    .await
                    .expect("archive a");
                sqlite_src
                    .archive_by_ids(&ctx, std::slice::from_ref(&c_id), Some("pg-10392"))
                    .await
                    .expect("archive c");

                let sig_bytes: Vec<u8> = vec![0x11; 64];
                {
                    let conn = ai_memory::db::open(&src_path).expect("open sqlite src conn");
                    conn.execute(
                        "UPDATE archived_memory_links \
                         SET observed_by = ?1, signature = ?2, attest_level = ?3, \
                             archived_at = ?4, source_cid = ?5, target_cid = ?6 \
                         WHERE source_id = ?7 AND target_id = ?8 AND relation = 'related_to'",
                        rusqlite::params![
                            RICH_OBSERVER_10392,
                            sig_bytes,
                            "peer_attested",
                            STAMP_ARCHIVED_10392,
                            RICH_SRC_CID_10392,
                            RICH_DST_CID_10392,
                            a_id,
                            b_id,
                        ],
                    )
                    .expect("enrich src archived link");
                }

                // Leg 1: SQLite -> PG (batch_size=1 forces multi-page pagination) + idempotent re-run.
                let leg1 = migrate::migrate(&sqlite_src, &pg_store, 1, None, false).await;
                let leg1_rerun = migrate::migrate(&sqlite_src, &pg_store, 1, None, false).await;
                let pg_count: i64 =
                    sqlx::query_scalar("SELECT COUNT(*)::bigint FROM archived_memory_links")
                        .fetch_one(pg_store.pool())
                        .await
                        .expect("count pg archived_memory_links");

                // Leg 2: PG -> SQLite (unscoped + namespace-scoped).
                let leg2 = migrate::migrate(&pg_store, &sqlite_back, 1, None, false).await;
                let leg2_scoped = migrate::migrate(
                    &pg_store,
                    &sqlite_scoped,
                    1,
                    Some(NS_ALPHA_10392.to_string()),
                    false,
                )
                .await;

                // Restore A on PG AFTER Leg 2 and capture restored edges (without
                // panicking before pool close + ScratchDb drop).
                let pg_restored_res = pg_store.archive_restore(&ctx, &a_id).await;
                let pg_edges_res = pg_store.get_links_for_anchor(&a_id).await;

                // Close PG pool and drop ScratchDb BEFORE assertions so even a failure drops cleanly.
                pg_store.pool().close().await;
                drop(pg_store);
                drop(db);

                assert!(leg1.errors.is_empty(), "leg1 errors: {:?}", leg1.errors);
                assert_report_archived_link_counts("sqlite->pg", &leg1, 2, 2, 0);
                assert!(
                    leg1_rerun.errors.is_empty(),
                    "leg1_rerun errors: {:?}",
                    leg1_rerun.errors
                );
                assert_report_archived_link_counts("sqlite->pg rerun", &leg1_rerun, 2, 0, 2);
                assert_eq!(pg_count, 2, "PG must hold both archived_memory_links");

                let pg_restored = pg_restored_res.expect("pg archive_restore a");
                let pg_edges = pg_edges_res.expect("pg get_links_for_anchor");
                assert!(pg_restored, "A must restore on PG");
                assert!(
                    pg_edges.iter().any(|l| {
                        l.source_id == a_id
                            && l.target_id == b_id
                            && l.relation == MemoryLinkRelation::RelatedTo
                    }),
                    "#10392: restoring A on PG after sqlite->pg migrate must restore A->B, got {pg_edges:?}"
                );

                assert!(leg2.errors.is_empty(), "leg2 errors: {:?}", leg2.errors);
                assert_report_archived_link_counts("pg->sqlite", &leg2, 2, 2, 0);
                assert!(
                    leg2_scoped.errors.is_empty(),
                    "leg2_scoped errors: {:?}",
                    leg2_scoped.errors
                );
                assert_report_archived_link_counts("pg->sqlite scoped", &leg2_scoped, 1, 1, 0);

                // Verify all 12 columns survived SQLite -> PG -> SQLite round-trip.
                {
                    let conn = ai_memory::db::open(&back_path).expect("open back conn");
                    let back_archived =
                        read_all_archived_memory_links(&conn).expect("read back archived links");
                    assert_eq!(back_archived.len(), 2);
                    let ab = find_archived_link(&back_archived, &a_id, &b_id, "related_to")
                        .expect("A->B survived round-trip");
                    assert_eq!(ab.created_at, STAMP_BASE_10392);
                    assert_eq!(ab.valid_from.as_deref(), Some(STAMP_VALID_FROM_10392));
                    assert_eq!(ab.valid_until.as_deref(), Some(STAMP_VALID_UNTIL_10392));
                    assert_eq!(ab.observed_by.as_deref(), Some(RICH_OBSERVER_10392));
                    assert_eq!(ab.signature.as_deref(), Some(sig_bytes.as_slice()));
                    assert_eq!(ab.attest_level.as_deref(), Some("peer_attested"));
                    assert_eq!(ab.archived_at, STAMP_ARCHIVED_10392);
                    assert_eq!(ab.source_cid.as_deref(), Some(RICH_SRC_CID_10392));
                    assert_eq!(ab.target_cid.as_deref(), Some(RICH_DST_CID_10392));
                }

                // Restore A on SQLite destination after PG -> SQLite migrate.
                assert!(
                    sqlite_back
                        .archive_restore(&ctx, &a_id)
                        .await
                        .expect("sqlite_back archive_restore a"),
                    "A must restore on SQLite after pg->sqlite migrate"
                );
                let back_edges = sqlite_back
                    .get_links_for_anchor(&a_id)
                    .await
                    .expect("sqlite_back get_links_for_anchor");
                assert!(
                    back_edges.iter().any(|l| {
                        l.source_id == a_id
                            && l.target_id == b_id
                            && l.relation == MemoryLinkRelation::RelatedTo
                    }),
                    "#10392: restoring A after pg->sqlite migrate must restore A->B, got {back_edges:?}"
                );
            });
    }
}
