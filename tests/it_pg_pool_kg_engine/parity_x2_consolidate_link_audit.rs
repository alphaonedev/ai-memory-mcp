// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! campaign:X cell X2a/b — the `memory_link.created` audit of the consolidate
//! tombstone path, on the sqlite and postgres adapters.
//!
//! - #7092: the sqlite tombstone path appended the audit through
//!   `append_signed_event`, which opens its own `BEGIN IMMEDIATE` inside the
//!   consolidate `WriteTxn`; the nested BEGIN failed and the failure was
//!   warn-dropped, so a consolidated edge had NO audit row. Postgres wrote
//!   the edge without any audit row at all. Both backends must append one
//!   `memory_link.created` row per new `derived_from` edge, atomically in
//!   the consolidate transaction, and an audit-append failure must abort the
//!   whole cluster (fail closed) instead of committing an unaudited edge.
//!
//! The postgres cells isolate each test in its own scratch database via
//! `pg_barrier::ScratchDb::create` (so the fault trigger on `signed_events`
//! never touches a shared database), failing closed when `CI`,
//! `AI_MEMORY_TEST_PG_ISOLATE`, or `AI_MEMORY_TEST_POSTGRES_REQUIRE` is set
//! and `AI_MEMORY_TEST_POSTGRES_URL` is absent.

// consolidated: promoted inner attribute to parent module

#[cfg(feature = "sal-postgres")]
//
#[allow(unused_imports)] use crate::pg_barrier;

use std::path::Path;

use ai_memory::models::{Memory, Tier};
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{CallerContext, Filter, MemoryStore};
use serde_json::json;

const OWNER: &str = "ai:owner-x2-audit";
const LINK_CREATED: &str = "memory_link.created";

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn unique_ns(cell: &str) -> String {
    format!("parity-x2a-{cell}-{}", uuid::Uuid::new_v4().simple())
}

fn row(ns: &str, title: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: ns.to_string(),
        title: title.to_string(),
        content: format!("content of {title}"),
        tier: Tier::Long,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({ "agent_id": OWNER }),
        ..Default::default()
    }
}

/// Every cell wants the tombstone path on; the flags are process-wide and
/// never reset.
fn enable_tombstone_path() {
    ai_memory::config::set_lineage_dag(true);
    ai_memory::config::set_consolidate_tombstone_sources(true);
    ai_memory::config::set_append_only(false);
}

async fn titles_in_ns(store: &dyn MemoryStore, ctx: &CallerContext, ns: &str) -> Vec<String> {
    let mut filter = Filter::new();
    filter.namespace = Some(ns.to_string());
    // `Filter::new()` carries limit 0, which both adapters clamp to ONE row.
    filter.limit = 100;
    let mut titles: Vec<String> = store
        .list(ctx, &filter)
        .await
        .expect("list")
        .into_iter()
        .map(|m| m.title)
        .collect();
    titles.sort();
    titles
}

/// Backend hooks the shared scenarios need beyond the `MemoryStore` trait.
trait AuditProbe {
    /// Number of `memory_link.created` rows in `signed_events` right now.
    async fn link_created_count(&self) -> i64;
    /// Make every future `memory_link.created` append fail.
    async fn install_audit_fault(&self);
    /// Remove the fault again.
    async fn remove_audit_fault(&self);
    /// The `created_at` stamp of the stored `src -> dst derived_from` edge,
    /// rendered the way the backend re-reads it (the sqlite stored string; the
    /// postgres `timestamptz` re-rendered as RFC 3339).
    async fn stored_edge_created_at(&self, src: &str, dst: &str) -> String;
    /// Is there a `memory_link.created` audit row with this `payload_hash`?
    async fn link_audit_has_payload_hash(&self, hash: &[u8]) -> bool;
}

/// #7565 scenario C: the `memory_link.created` audit pre-image of every
/// consolidated edge re-derives from the STORED edge row. The audit hashes the
/// edge's `created_at` / `valid_from`; if the writer hashed a finer instant than
/// the column keeps (nanoseconds vs `timestamptz` microseconds), the hash could
/// not be re-derived from the persisted edge.
async fn audit_pre_image_rederives_from_stored_edge(
    store: &dyn MemoryStore,
    probe: &impl AuditProbe,
) {
    enable_tombstone_path();
    let ns = unique_ns("rederive");
    let ctx = CallerContext::for_agent(OWNER.to_string());
    let a = row(&ns, "a rederive");
    let b = row(&ns, "b rederive");
    store.store(&ctx, &a).await.expect("seed a");
    store.store(&ctx, &b).await.expect("seed b");
    let summary_id = store
        .consolidate(
            &ctx,
            &[a.id.clone(), b.id.clone()],
            "summary rederive",
            "merged",
            &ns,
            &Tier::Long,
            "consolidation",
            OWNER,
        )
        .await
        .expect("a visible cluster consolidates");
    for src in [&a.id, &b.id] {
        let stamp = probe.stored_edge_created_at(&summary_id, src).await;
        let signable = ai_memory::identity::sign::SignableLink {
            src_id: &summary_id,
            dst_id: src,
            relation: "derived_from",
            observed_by: None,
            created_at: Some(&stamp),
            valid_from: Some(&stamp),
            valid_until: None,
        };
        let cbor = ai_memory::identity::sign::canonical_cbor(&signable).expect("canonical cbor");
        let hash = ai_memory::signed_events::payload_hash(&cbor);
        assert!(
            probe.link_audit_has_payload_hash(&hash).await,
            "#7565: the audit pre-image for edge {summary_id}->{src} must re-derive from the stored edge (stamp {stamp})"
        );
    }
}

/// #7092 scenario A: consolidating two visible sources on the tombstone path
/// writes two `derived_from` edges and exactly two `memory_link.created`
/// audit rows.
async fn consolidate_audits_every_edge(store: &dyn MemoryStore, probe: &impl AuditProbe) {
    enable_tombstone_path();
    let ns = unique_ns("audit");
    let ctx = CallerContext::for_agent(OWNER.to_string());
    let a = row(&ns, "a audit");
    let b = row(&ns, "b audit");
    store.store(&ctx, &a).await.expect("seed a");
    store.store(&ctx, &b).await.expect("seed b");
    let before = probe.link_created_count().await;
    store
        .consolidate(
            &ctx,
            &[a.id.clone(), b.id.clone()],
            "summary audit",
            "merged",
            &ns,
            &Tier::Long,
            "consolidation",
            OWNER,
        )
        .await
        .expect("a visible cluster consolidates");
    let after = probe.link_created_count().await;
    assert_eq!(
        after - before,
        2,
        "#7092: one memory_link.created audit row per consolidated edge"
    );
}

/// #7092 scenario B: when the audit append fails the consolidate fails
/// closed. No summary row, and both sources stay visible.
async fn audit_failure_aborts_cluster(store: &dyn MemoryStore, probe: &impl AuditProbe) {
    enable_tombstone_path();
    let ns = unique_ns("fault");
    let ctx = CallerContext::for_agent(OWNER.to_string());
    let a = row(&ns, "a fault");
    let b = row(&ns, "b fault");
    store.store(&ctx, &a).await.expect("seed a");
    store.store(&ctx, &b).await.expect("seed b");
    probe.install_audit_fault().await;
    let result = store
        .consolidate(
            &ctx,
            &[a.id.clone(), b.id.clone()],
            "summary fault",
            "merged",
            &ns,
            &Tier::Long,
            "consolidation",
            OWNER,
        )
        .await;
    probe.remove_audit_fault().await;
    assert!(
        result.is_err(),
        "#7092: an audit-append failure must refuse the cluster, got {result:?}"
    );
    assert_eq!(
        titles_in_ns(store, &ctx, &ns).await,
        vec!["a fault".to_string(), "b fault".to_string()],
        "#7092: the refused cluster wrote no summary and tombstoned no source"
    );
}

struct SqliteProbe<'a> {
    path: &'a Path,
}

impl SqliteProbe<'_> {
    fn conn(&self) -> rusqlite::Connection {
        let conn = rusqlite::Connection::open(self.path).expect("open probe connection");
        conn.busy_timeout(std::time::Duration::from_secs(10))
            .expect("busy timeout");
        conn
    }
}

// The trait is async because the postgres probe awaits sqlx; the sqlite probe
// is synchronous rusqlite behind the same signature.
#[allow(clippy::unused_async_trait_impl)]
impl AuditProbe for SqliteProbe<'_> {
    async fn link_created_count(&self) -> i64 {
        self.conn()
            .query_row(
                "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
                [LINK_CREATED],
                |r| r.get(0),
            )
            .expect("count audit rows")
    }

    async fn install_audit_fault(&self) {
        self.conn()
            .execute_batch(
                "CREATE TRIGGER x7092_audit_fault BEFORE INSERT ON signed_events \
                 WHEN NEW.event_type = 'memory_link.created' \
                 BEGIN SELECT RAISE(ABORT, 'x7092 injected audit fault'); END;",
            )
            .expect("install fault trigger");
    }

    async fn remove_audit_fault(&self) {
        self.conn()
            .execute_batch("DROP TRIGGER IF EXISTS x7092_audit_fault;")
            .expect("drop fault trigger");
    }

    async fn stored_edge_created_at(&self, src: &str, dst: &str) -> String {
        self.conn()
            .query_row(
                "SELECT created_at FROM memory_links WHERE source_id = ?1 AND target_id = ?2 \
                 AND relation = 'derived_from'",
                [src, dst],
                |r| r.get(0),
            )
            .expect("read stored edge")
    }

    async fn link_audit_has_payload_hash(&self, hash: &[u8]) -> bool {
        let n: i64 = self
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND payload_hash = ?2",
                rusqlite::params![LINK_CREATED, hash],
                |r| r.get(0),
            )
            .expect("count audit rows by hash");
        n > 0
    }
}

fn sqlite_store() -> (tempfile::TempDir, SqliteStore, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("x2a.db");
    let store = SqliteStore::open(&path).expect("open sqlite store");
    (dir, store, path)
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_consolidate_audits_every_edge_7092() {
    let _serial = SERIAL.lock().await;
    let (_dir, store, path) = sqlite_store();
    consolidate_audits_every_edge(&store, &SqliteProbe { path: &path }).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_consolidate_audit_failure_aborts_cluster_7092() {
    let _serial = SERIAL.lock().await;
    let (_dir, store, path) = sqlite_store();
    audit_failure_aborts_cluster(&store, &SqliteProbe { path: &path }).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_consolidate_audit_pre_image_rederives_7565() {
    let _serial = SERIAL.lock().await;
    let (_dir, store, path) = sqlite_store();
    audit_pre_image_rederives_from_stored_edge(&store, &SqliteProbe { path: &path }).await;
}

#[cfg(feature = "sal-postgres")]
struct PgProbe {
    pool: sqlx::PgPool,
}

#[cfg(feature = "sal-postgres")]
impl AuditProbe for PgProbe {
    async fn link_created_count(&self) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM signed_events WHERE event_type = $1")
            .bind(LINK_CREATED)
            .fetch_one(&self.pool)
            .await
            .expect("count audit rows")
    }

    async fn install_audit_fault(&self) {
        sqlx::query(
            "CREATE OR REPLACE FUNCTION x7092_audit_fault() RETURNS trigger AS \
             'BEGIN RAISE EXCEPTION ''x7092 injected audit fault''; END;' \
             LANGUAGE plpgsql",
        )
        .execute(&self.pool)
        .await
        .expect("install fault function");
        sqlx::query("DROP TRIGGER IF EXISTS x7092_audit_fault ON signed_events")
            .execute(&self.pool)
            .await
            .expect("clear stale trigger");
        sqlx::query(
            "CREATE TRIGGER x7092_audit_fault BEFORE INSERT ON signed_events \
             FOR EACH ROW WHEN (NEW.event_type = 'memory_link.created') \
             EXECUTE FUNCTION x7092_audit_fault()",
        )
        .execute(&self.pool)
        .await
        .expect("install fault trigger");
    }

    async fn remove_audit_fault(&self) {
        sqlx::query("DROP TRIGGER IF EXISTS x7092_audit_fault ON signed_events")
            .execute(&self.pool)
            .await
            .expect("drop fault trigger");
    }

    async fn stored_edge_created_at(&self, src: &str, dst: &str) -> String {
        let stored: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
            "SELECT created_at FROM memory_links WHERE source_id = $1 AND target_id = $2 \
             AND relation = 'derived_from'",
        )
        .bind(src)
        .bind(dst)
        .fetch_one(&self.pool)
        .await
        .expect("read stored edge");
        stored.to_rfc3339()
    }

    async fn link_audit_has_payload_hash(&self, hash: &[u8]) -> bool {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = $1 AND payload_hash = $2",
        )
        .bind(LINK_CREATED)
        .bind(hash)
        .fetch_one(&self.pool)
        .await
        .expect("count audit rows by hash");
        n > 0
    }
}

#[cfg(feature = "sal-postgres")]
fn pg_url_or_skip() -> Option<String> {
    if let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
        && !url.trim().is_empty()
    {
        return Some(url);
    }
    let required = [
        "CI",
        "AI_MEMORY_TEST_PG_ISOLATE",
        "AI_MEMORY_TEST_POSTGRES_REQUIRE",
    ]
    .iter()
    .any(|k| std::env::var(k).is_ok_and(|v| !v.is_empty() && v != "0"));
    assert!(
        !required,
        "AI_MEMORY_TEST_POSTGRES_URL must be set when CI / AI_MEMORY_TEST_PG_ISOLATE / AI_MEMORY_TEST_POSTGRES_REQUIRE is active"
    );
    eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
    None
}

#[cfg(feature = "sal-postgres")]
async fn pg_parts() -> Option<(
    pg_barrier::ScratchDb,
    ai_memory::store::postgres::PostgresStore,
    PgProbe,
)> {
    let url = pg_url_or_skip()?;
    let scratch = pg_barrier::ScratchDb::create(&url, "x2_audit_7468")
        .await
        .expect("create scratch postgres db");
    let scratch_url = scratch.url();
    let store = ai_memory::store::postgres::PostgresStore::connect(&scratch_url)
        .await
        .expect("connect scratch postgres");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&scratch_url)
        .await
        .expect("connect scratch probe pool");
    Some((scratch, store, PgProbe { pool }))
}

#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_consolidate_audits_every_edge_7092() {
    let _serial = SERIAL.lock().await;
    let Some((_scratch, store, probe)) = pg_parts().await else {
        return;
    };
    consolidate_audits_every_edge(&store, &probe).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_consolidate_audit_failure_aborts_cluster_7092() {
    let _serial = SERIAL.lock().await;
    let Some((_scratch, store, probe)) = pg_parts().await else {
        return;
    };
    audit_failure_aborts_cluster(&store, &probe).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_consolidate_audit_pre_image_rederives_7565() {
    let _serial = SERIAL.lock().await;
    let Some((_scratch, store, probe)) = pg_parts().await else {
        return;
    };
    audit_pre_image_rederives_from_stored_edge(&store, &probe).await;
}

/// #7658 — deterministic cell for #7565: an instant with sub-microsecond
/// nanoseconds, so the result does not depend on the host clock resolution
/// (macOS already yields microseconds, which hid the defect in the wall-clock
/// cells above). The hashed pre-image must equal the microsecond-truncated
/// stamp the edge row keeps, and must differ from the untruncated rendering.
#[test]
fn consolidate_edge_audit_pre_image_truncates_nanoseconds_7658() {
    use ai_memory::identity::sign::{SignableLink, canonical_cbor};

    const SRC: &str = "00000000-0000-4000-8000-000000007658";
    const DST: &str = "00000000-0000-4000-8000-000000007659";
    const MICROS: &str = "2026-10-17T12:34:56.123456+00:00";
    let instant = chrono::DateTime::parse_from_rfc3339("2026-10-17T12:34:56.123456789+00:00")
        .expect("fixed instant")
        .with_timezone(&chrono::Utc);
    let untruncated = instant.to_rfc3339();
    assert_ne!(untruncated, MICROS, "the fixture must carry nanoseconds");

    let hash_for = |stamp: &str| {
        let link = SignableLink {
            src_id: SRC,
            dst_id: DST,
            relation: ai_memory::models::MemoryLinkRelation::DerivedFrom.as_str(),
            observed_by: None,
            created_at: Some(stamp),
            valid_from: Some(stamp),
            valid_until: None,
        };
        ai_memory::signed_events::payload_hash(&canonical_cbor(&link).expect("encode"))
    };
    let got = ai_memory::identity::attest::consolidate_edge_audit_payload_hash(SRC, DST, instant)
        .expect("hash");
    assert_eq!(got, hash_for(MICROS), "pre-image commits to microseconds");
    assert_ne!(
        got,
        hash_for(&untruncated),
        "never the nanosecond rendering"
    );
}
