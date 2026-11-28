//! #9949 — every write funnel that lands a row of `memories` stamps the
//! local version vector by the SAME rule on both backends (GA standard 4,
//! proven restore).
//!
//! The SQLite funnel stamps the LOCAL node's component of
//! `metadata.version_vector` on every local-authorship write
//! (`storage::insert_inner`, at the row's `updated_at`) and keeps the
//! source clock untouched on a federation apply (`insert_if_newer`). Before
//! #9949 only the PostgreSQL `store()` stamped; `store_with_embedding`,
//! `store_with_embedding_no_overwrite`, `restore_or_conflict`,
//! `store_batch`, `capture_turn_idempotent`, `recover_turn_idempotent` and
//! the append-and-archive supersede wrote the caller's metadata verbatim,
//! so a backup then restore on PostgreSQL was not an exact round trip.
//!
//! The table below is the parity contract, one row per funnel, written out
//! by hand per backend. Each cell writes one memory whose metadata carries a
//! SOURCE clock entry from another peer, reads the stored row back through
//! `get`, and asserts the exact stored `version_vector`:
//!
//! * `LocalStamp` — the source entry is kept AND the local node's entry is
//!   the row's `updated_at` (red when a funnel drops the stamp, and red when
//!   the stamp names any node other than `local_node_identity()`).
//! * `SourceKept` — the stored clock equals the source clock exactly (red
//!   when a federation apply mints a local entry).
//! * `Unsupported` — the backend refuses the funnel with the exact
//!   `UnsupportedCapability` it documents.
//!
//! Every cell runs once per `CLOCK_CASES` row (a microsecond, a nanosecond,
//! a sub-microsecond-only, a non-UTC offset and a pre-2000 nanosecond
//! `updated_at`), each with the stored `updated_at` written out by hand per
//! backend, and the stamped rows then go through a backup and restore
//! (`export_memories_page`, then `store()` into a fresh store): the restored
//! `version_vector` must equal the source one exactly.

#![cfg(feature = "sal")]
#![allow(clippy::missing_panics_doc)]

use ai_memory::federation::identity::resolver::local_node_identity;
use ai_memory::models::field_names::VERSION_VECTOR;
use ai_memory::models::{CaptureTurnWrite, EditSource, Memory, RecoverTurnWrite, Tier};
use ai_memory::signed_events::SignedEvent;
use ai_memory::store::{CallerContext, MemoryStore, StoreError};
use serde_json::{Value, json};
use std::collections::BTreeMap;

mod common;

const AGENT: &str = "ai:vv-parity-9949";
const NAMESPACE: &str = "vv-parity-9949";
const SOURCE_PEER: &str = "peer:source-9949";
const SOURCE_AT: &str = "2030-01-01T00:00:00+00:00";
const CREATED_AT: &str = "2031-04-01T10:00:00.000000+00:00";
const UPDATED_AT: &str = "2031-04-02T11:30:00.123456+00:00";
const SEED_AT: &str = "2020-01-01T00:00:00+00:00";
const ENTRIES: &str = "entries";
const HOST_KIND: &str = "claude-code";
const CAPTURE_EVENT: &str = "memory_capture_turn";
const SELF_SIGNED: &str = "self_signed";
const TRANSCRIPT_PATH: &str = "vv-parity-9949.jsonl";
const SHA_LEN: usize = 32;
const CAP_STORE_WITH_EMBEDDING: &str = "STORE_WITH_EMBEDDING";
const SUPERSEDED_BODY: &str = "superseded body 9949";
/// A nanosecond `updated_at`: SQLite keeps the string, the PostgreSQL
/// `timestamptz` column keeps microseconds.
const UPDATED_AT_NANOS: &str = "2031-04-02T11:30:00.123456789+00:00";
const UPDATED_AT_NANOS_PG: &str = "2031-04-02T11:30:00.123456+00:00";
/// Sub-microsecond digits only: PostgreSQL keeps a whole second.
const UPDATED_AT_SUBMICRO: &str = "2031-04-02T11:30:00.000000500+00:00";
const UPDATED_AT_SUBMICRO_PG: &str = "2031-04-02T11:30:00+00:00";
/// A non-UTC offset: PostgreSQL stores and renders the instant in UTC.
const UPDATED_AT_OFFSET: &str = "2031-04-02T17:00:00.123456+05:30";
const UPDATED_AT_OFFSET_PG: &str = "2031-04-02T11:30:00.123456+00:00";
/// A nanosecond `updated_at` before the PostgreSQL epoch (2000-01-01): the
/// stored microsecond is the floor of the instant, the same instant the
/// stamp names.
const UPDATED_AT_PRE_EPOCH_NANOS: &str = "1999-12-31T23:59:59.123456789+00:00";
const UPDATED_AT_PRE_EPOCH_NANOS_PG: &str = "1999-12-31T23:59:59.123456+00:00";
/// Rows per export page in the backup-then-restore pass: more than one
/// clock case writes, so the whole corpus is one page.
const EXPORT_PAGE_LIMIT: usize = 1000;

/// One caller-supplied `updated_at` form and the `updated_at` each backend
/// stores for it, written out by hand. The local version-vector entry must
/// equal the STORED `updated_at` on both backends (#9949 Q1).
#[derive(Clone, Copy, Debug)]
struct ClockCase {
    input: &'static str,
    sqlite_stored: &'static str,
    #[cfg_attr(not(feature = "sal-postgres"), allow(dead_code))]
    pg_stored: &'static str,
}

const CLOCK_CASES: [ClockCase; 5] = [
    ClockCase {
        input: UPDATED_AT,
        sqlite_stored: UPDATED_AT,
        pg_stored: UPDATED_AT,
    },
    ClockCase {
        input: UPDATED_AT_NANOS,
        sqlite_stored: UPDATED_AT_NANOS,
        pg_stored: UPDATED_AT_NANOS_PG,
    },
    ClockCase {
        input: UPDATED_AT_SUBMICRO,
        sqlite_stored: UPDATED_AT_SUBMICRO,
        pg_stored: UPDATED_AT_SUBMICRO_PG,
    },
    ClockCase {
        input: UPDATED_AT_OFFSET,
        sqlite_stored: UPDATED_AT_OFFSET,
        pg_stored: UPDATED_AT_OFFSET_PG,
    },
    ClockCase {
        input: UPDATED_AT_PRE_EPOCH_NANOS,
        sqlite_stored: UPDATED_AT_PRE_EPOCH_NANOS,
        pg_stored: UPDATED_AT_PRE_EPOCH_NANOS_PG,
    },
];

/// One write funnel that lands a row of `memories`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Funnel {
    Store,
    StoreWithEmbedding,
    StoreWithEmbeddingNoOverwrite,
    RestoreOrConflict,
    StoreBatch,
    CaptureTurn,
    RecoverTurn,
    ApplyRemoteMemory,
    Supersede,
}

impl Funnel {
    const ALL: [Self; 9] = [
        Self::Store,
        Self::StoreWithEmbedding,
        Self::StoreWithEmbeddingNoOverwrite,
        Self::RestoreOrConflict,
        Self::StoreBatch,
        Self::CaptureTurn,
        Self::RecoverTurn,
        Self::ApplyRemoteMemory,
        Self::Supersede,
    ];

    /// Unique per clock case: `(title, namespace)` is the upsert key.
    fn title(self, case: usize) -> String {
        format!("vv-parity-9949 {self:?} case {case}")
    }
}

/// What the stored `version_vector` must be after the funnel ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    LocalStamp,
    SourceKept,
    Unsupported,
}

/// SQLite: `store_with_embedding` is deliberately unimplemented (the sqlite
/// create funnel writes the vector out of band); every other local write
/// lands in `storage::insert_inner` and stamps; the federation apply keeps
/// the source clock.
const SQLITE_EXPECTED: [(Funnel, Expect); 9] = [
    (Funnel::Store, Expect::LocalStamp),
    (Funnel::StoreWithEmbedding, Expect::Unsupported),
    (Funnel::StoreWithEmbeddingNoOverwrite, Expect::LocalStamp),
    (Funnel::RestoreOrConflict, Expect::LocalStamp),
    (Funnel::StoreBatch, Expect::LocalStamp),
    (Funnel::CaptureTurn, Expect::LocalStamp),
    (Funnel::RecoverTurn, Expect::LocalStamp),
    (Funnel::ApplyRemoteMemory, Expect::SourceKept),
    (Funnel::Supersede, Expect::LocalStamp),
];

/// PostgreSQL: the same rule for the same operation.
#[cfg(feature = "sal-postgres")]
const PG_EXPECTED: [(Funnel, Expect); 9] = [
    (Funnel::Store, Expect::LocalStamp),
    (Funnel::StoreWithEmbedding, Expect::LocalStamp),
    (Funnel::StoreWithEmbeddingNoOverwrite, Expect::LocalStamp),
    (Funnel::RestoreOrConflict, Expect::LocalStamp),
    (Funnel::StoreBatch, Expect::LocalStamp),
    (Funnel::CaptureTurn, Expect::LocalStamp),
    (Funnel::RecoverTurn, Expect::LocalStamp),
    (Funnel::ApplyRemoteMemory, Expect::SourceKept),
    (Funnel::Supersede, Expect::LocalStamp),
];

fn ctx() -> CallerContext {
    CallerContext::for_agent(AGENT)
}

/// The clock a peer authored: one entry, not this node's.
fn source_clock() -> Value {
    json!({ ENTRIES: { SOURCE_PEER: SOURCE_AT } })
}

fn source_metadata() -> Value {
    json!({ "agent_id": AGENT, VERSION_VECTOR: source_clock() })
}

/// The clock after a local write at `at`: the source entry kept, this
/// node's entry added.
fn stamped_clock(at: &str) -> Value {
    let node = local_node_identity();
    assert!(
        !node.is_empty(),
        "local_node_identity must resolve a node id"
    );
    assert_ne!(
        node, SOURCE_PEER,
        "the local node must differ from the source peer"
    );
    json!({ ENTRIES: { SOURCE_PEER: SOURCE_AT, node: at } })
}

fn memory(funnel: Funnel, case: usize, updated_at: &str) -> Memory {
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: NAMESPACE.to_string(),
        title: funnel.title(case),
        content: format!("content of {funnel:?} case {case}"),
        tags: vec!["vv-9949".to_string()],
        priority: 5,
        confidence: 0.75,
        source: "import".to_string(),
        created_at: CREATED_AT.to_string(),
        updated_at: updated_at.to_string(),
        metadata: source_metadata(),
        ..Memory::default()
    }
}

/// The row a supersede replaces. Its clock instant is in the past, so the
/// supersede's own stamp (at the new row's `updated_at`, the wall clock)
/// must win the per-node max: a missing stamp leaves `SEED_AT` behind.
fn seed_memory(case: usize) -> Memory {
    Memory {
        created_at: SEED_AT.to_string(),
        ..memory(Funnel::Supersede, case, SEED_AT)
    }
}

/// Backup then restore through the export / import funnel both backends
/// ship (`export_memories_page`, then `store()` per row, as the admin
/// import does), and the clock each restored row carries, by id.
async fn export_then_import<S, D>(src: &S, dst: &D) -> BTreeMap<String, Option<Value>>
where
    S: MemoryStore + ?Sized,
    D: MemoryStore + ?Sized,
{
    let ctx = ctx();
    let page = src
        .export_memories_page(None, EXPORT_PAGE_LIMIT, chrono::Utc::now(), Some(NAMESPACE))
        .await
        .expect("export page");
    assert!(
        page.next_cursor.is_none(),
        "the corpus fits one export page"
    );
    let mut restored = BTreeMap::new();
    for mem in &page.memories {
        let id = dst.store(&ctx, mem).await.expect("import row");
        let row = dst.get(&ctx, &id).await.expect("read restored row");
        restored.insert(mem.id.clone(), stored_clock(&row).cloned());
    }
    restored
}

/// The restored clock of every locally stamped row must equal its source
/// clock exactly (#9949 Q1: a stamp that round-trips).
fn assert_round_trip(
    backend: &str,
    source: &[(Funnel, usize, Memory)],
    restored: &BTreeMap<String, Option<Value>>,
) -> Vec<String> {
    source
        .iter()
        .filter_map(|(funnel, case, row)| {
            let want = stored_clock(row);
            let got = restored.get(&row.id).and_then(Option::as_ref);
            (got != want).then(|| {
                format!(
                    "{backend} {funnel:?} case {case}: restored version_vector {got:?}, source {want:?}"
                )
            })
        })
        .collect()
}

fn sha(seed: &str) -> Vec<u8> {
    let mut out = seed.as_bytes().to_vec();
    out.resize(SHA_LEN, 0);
    out
}

fn capture_write(mem: Memory) -> CaptureTurnWrite {
    CaptureTurnWrite {
        sha256: sha(&mem.id),
        host_kind: HOST_KIND.to_string(),
        host_session_id: format!("sess-9949-{}", mem.id),
        host_turn_index: 1,
        recovered_at_ms: chrono::Utc::now().timestamp_millis(),
        signed_event: SignedEvent {
            id: uuid::Uuid::new_v4().to_string(),
            agent_id: AGENT.to_string(),
            event_type: CAPTURE_EVENT.to_string(),
            payload_hash: vec![0u8; SHA_LEN],
            signature: None,
            attest_level: SELF_SIGNED.to_string(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            ..SignedEvent::default()
        },
        memory: mem,
    }
}

fn recover_write(mem: Memory) -> RecoverTurnWrite {
    RecoverTurnWrite {
        normalized_sha256: sha(&format!("n{}", mem.id)),
        raw_sha256: sha(&format!("r{}", mem.id)),
        host_kind: HOST_KIND.to_string(),
        transcript_path: TRANSCRIPT_PATH.to_string(),
        host_session_id: None,
        host_turn_index: None,
        recovered_at_ms: chrono::Utc::now().timestamp_millis(),
        memory: mem,
    }
}

/// Run every funnel except `Supersede` (which is not on the trait) through
/// the SAL trait. `Err` carries the store error for the `Unsupported` rows.
async fn write_via_trait<S: MemoryStore + ?Sized>(
    store: &S,
    funnel: Funnel,
    case: usize,
    updated_at: &str,
) -> Result<String, StoreError> {
    let ctx = ctx();
    let mem = memory(funnel, case, updated_at);
    match funnel {
        Funnel::Store => store.store(&ctx, &mem).await,
        Funnel::StoreWithEmbedding => store.store_with_embedding(&ctx, &mem, None, None).await,
        Funnel::StoreWithEmbeddingNoOverwrite => {
            store
                .store_with_embedding_no_overwrite(&ctx, &mem, None, None)
                .await
        }
        Funnel::RestoreOrConflict => store.restore_or_conflict(&ctx, &mem).await,
        Funnel::StoreBatch => {
            let ids = store.store_batch(&ctx, std::slice::from_ref(&mem)).await?;
            assert_eq!(ids.len(), 1, "store_batch of one memory returns one id");
            Ok(ids.into_iter().next().unwrap_or_default())
        }
        Funnel::CaptureTurn => store
            .capture_turn_idempotent(&ctx, &capture_write(mem))
            .await
            .map(|r| r.memory_id),
        Funnel::RecoverTurn => store
            .recover_turn_idempotent(&ctx, &recover_write(mem))
            .await
            .map(|r| r.memory_id),
        Funnel::ApplyRemoteMemory => store.apply_remote_memory(&ctx, &mem).await,
        Funnel::Supersede => unreachable!("supersede is a backend-inherent funnel"),
    }
}

fn stored_clock(row: &Memory) -> Option<&Value> {
    row.metadata.get(VERSION_VECTOR)
}

/// The patch a supersede applies: the source metadata (so the stored clock
/// starts from the source clock, not from the seed row's stamp). Only the
/// PostgreSQL cell supersedes through the trait, so it is gated with it.
#[cfg(feature = "sal-postgres")]
fn supersede_patch() -> ai_memory::store::UpdatePatch {
    ai_memory::store::UpdatePatch {
        content: Some(SUPERSEDED_BODY.to_string()),
        metadata: Some(source_metadata()),
        ..ai_memory::store::UpdatePatch::default()
    }
}

/// Assert one cell. `outcome` is the funnel's result, `row` the stored row
/// read back by id when the funnel wrote one, `stored_at` the `updated_at`
/// the backend must store for the case's input (written out by hand).
/// A locally stamped row's clock entry must equal BOTH `stored_at` and the
/// `updated_at` read back: a stamp that names any other instant does not
/// round-trip through a backup and restore.
fn assert_cell(
    backend: &str,
    (funnel, case, stored_at): (Funnel, usize, &str),
    expect: Expect,
    outcome: &Result<String, StoreError>,
    row: Option<&Memory>,
) -> Option<String> {
    let label = format!("{backend} {funnel:?} case {case}");
    match expect {
        Expect::Unsupported => match outcome {
            Err(StoreError::UnsupportedCapability { capability })
                if capability == CAP_STORE_WITH_EMBEDDING =>
            {
                None
            }
            other => Some(format!(
                "{label}: expected UnsupportedCapability {CAP_STORE_WITH_EMBEDDING}, got {other:?}"
            )),
        },
        Expect::LocalStamp | Expect::SourceKept => {
            if let Err(e) = outcome {
                return Some(format!("{label}: funnel failed: {e:?}"));
            }
            let Some(row) = row else {
                return Some(format!("{label}: no stored row read back"));
            };
            if expect == Expect::LocalStamp
                && funnel != Funnel::Supersede
                && row.updated_at != stored_at
            {
                return Some(format!(
                    "{label}: stored updated_at {}, expected {stored_at}",
                    row.updated_at
                ));
            }
            let want = if expect == Expect::SourceKept {
                source_clock()
            } else {
                stamped_clock(&row.updated_at)
            };
            let got = stored_clock(row);
            (got != Some(&want))
                .then(|| format!("{label}: stored version_vector {got:?}, expected {want}"))
        }
    }
}

fn report(backend: &str, failures: &[String]) {
    assert!(
        failures.is_empty(),
        "{backend}: {} funnel(s) break version-vector parity (#9949):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// SQLite cell: the reference rule.
#[tokio::test]
async fn sqlite_every_write_funnel_stamps_the_version_vector_by_the_shared_rule_9949() {
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    let store = ai_memory::store::sqlite::SqliteStore::open(tmp.path()).expect("open SqliteStore");
    let ctx = ctx();
    let mut failures = Vec::new();
    let mut stamped = Vec::new();
    for ((funnel, expect), (case, clock)) in SQLITE_EXPECTED
        .into_iter()
        .flat_map(|cell| CLOCK_CASES.into_iter().enumerate().map(move |c| (cell, c)))
    {
        let outcome = if funnel == Funnel::Supersede {
            let seed_id = store
                .store(&ctx, &seed_memory(case))
                .await
                .expect("seed supersede");
            let conn = ai_memory::db::open(tmp.path()).expect("open sqlite connection");
            let source = source_metadata();
            ai_memory::db::update_with_archive_on_supersede(
                &conn,
                &seed_id,
                None,
                Some(SUPERSEDED_BODY),
                None,
                None,
                None,
                None,
                None,
                None,
                Some(&source),
                None,
                None,
                EditSource::Llm,
            )
            .map(|r| r.new_id)
            .map_err(|e| StoreError::InvalidInput {
                detail: e.to_string(),
            })
        } else {
            write_via_trait(&store, funnel, case, clock.input).await
        };
        let row = match &outcome {
            Ok(id) => Some(store.get(&ctx, id).await.expect("read back stored row")),
            Err(_) => None,
        };
        failures.extend(assert_cell(
            "sqlite",
            (funnel, case, clock.sqlite_stored),
            expect,
            &outcome,
            row.as_ref(),
        ));
        if let (Expect::LocalStamp, Some(row)) = (expect, row) {
            stamped.push((funnel, case, row));
        }
    }
    let restore_tmp = tempfile::NamedTempFile::new().expect("restore tempfile");
    let restored_store = ai_memory::store::sqlite::SqliteStore::open(restore_tmp.path())
        .expect("open restore SqliteStore");
    let restored = export_then_import(&store, &restored_store).await;
    failures.extend(assert_round_trip("sqlite", &stamped, &restored));
    report("sqlite", &failures);
}

/// Both tables cover every funnel exactly once, in the same order.
#[test]
fn the_parity_tables_cover_every_funnel_9949() {
    let sqlite: Vec<Funnel> = SQLITE_EXPECTED.iter().map(|(f, _)| *f).collect();
    assert_eq!(sqlite, Funnel::ALL.to_vec());
    #[cfg(feature = "sal-postgres")]
    {
        let pg: Vec<Funnel> = PG_EXPECTED.iter().map(|(f, _)| *f).collect();
        assert_eq!(pg, Funnel::ALL.to_vec());
    }
}

#[cfg(feature = "sal-postgres")]
mod pg {
    use super::{
        CLOCK_CASES, Expect, Funnel, PG_EXPECTED, assert_cell, assert_round_trip, ctx,
        export_then_import, report, seed_memory, supersede_patch, write_via_trait,
    };
    use crate::common::{pg_barrier, pg_isolate};
    use ai_memory::models::EditSource;
    use ai_memory::store::MemoryStore;
    use ai_memory::store::postgres::PostgresStore;

    const SCRATCH_PREFIX: &str = "vv9949";
    const EXTENSIONS: &[&str] = &["age", "vector"];
    const EMBEDDING_DIM: u32 = 768;
    const ISOLATE_FLAG: &str = "AI_MEMORY_TEST_PG_ISOLATE";

    /// The admin URL, or `None` to skip (only when isolation is not requested).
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

    async fn scratch_store(admin: &str) -> (pg_barrier::ScratchDb, PostgresStore) {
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
        let store = PostgresStore::connect_with_dim(&db.url(), EMBEDDING_DIM)
            .await
            .expect("connect store");
        (db, store)
    }

    /// PostgreSQL cell: the same rule as the SQLite cell for the same
    /// operation.
    #[tokio::test]
    async fn pg_every_write_funnel_stamps_the_version_vector_by_the_shared_rule_9949() {
        let Some(admin) = admin_url() else { return };
        let (_db, store) = scratch_store(&admin).await;
        let ctx = ctx();
        let mut failures = Vec::new();
        let mut stamped = Vec::new();
        for ((funnel, expect), (case, clock)) in PG_EXPECTED
            .into_iter()
            .flat_map(|cell| CLOCK_CASES.into_iter().enumerate().map(move |c| (cell, c)))
        {
            let outcome = if funnel == Funnel::Supersede {
                let seed_id = store
                    .store(&ctx, &seed_memory(case))
                    .await
                    .expect("seed supersede");
                store
                    .update_with_archive_on_supersede(
                        &seed_id,
                        supersede_patch(),
                        None,
                        EditSource::Llm,
                    )
                    .await
                    .map(|(_old, new)| new)
            } else {
                write_via_trait(&store, funnel, case, clock.input).await
            };
            let row = match &outcome {
                Ok(id) => Some(store.get(&ctx, id).await.expect("read back stored row")),
                Err(_) => None,
            };
            failures.extend(assert_cell(
                "postgres",
                (funnel, case, clock.pg_stored),
                expect,
                &outcome,
                row.as_ref(),
            ));
            if let (Expect::LocalStamp, Some(row)) = (expect, row) {
                stamped.push((funnel, case, row));
            }
        }
        let (_restore_db, restored_store) = scratch_store(&admin).await;
        let restored = export_then_import(&store, &restored_store).await;
        failures.extend(assert_round_trip("postgres", &stamped, &restored));
        report("postgres", &failures);
    }
}
