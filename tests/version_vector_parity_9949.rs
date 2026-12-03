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
//! a sub-microsecond-only, a non-UTC offset, a pre-2000 nanosecond, leap
//! seconds with and without a fraction, in an offset, on 12-31, mid-day and
//! with sub-microsecond digits, the first and last instants of years 0000 to
//! 9999, and the clocks outside that range or refused by the parser), each
//! with what the backend does written out by hand: the stored `updated_at`,
//! or the exact `IntegrityFailed` reason and no row left. The stamped rows
//! then go through a backup and restore (`export_memories_page`, then
//! `store()` into a fresh store): every row must restore, and the restored
//! `version_vector` must equal the source one exactly.

#![cfg(feature = "sal")]
#![allow(clippy::missing_panics_doc)]

use ai_memory::db::ReflectInput;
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
/// A nanosecond `updated_at`: both backends keep microseconds (#10403: the
/// SQLite `TEXT` column stores the one canonical write clock).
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
/// A leap second with a fraction: PostgreSQL stores the instant it names,
/// the fraction past the next whole second.
const UPDATED_AT_LEAP_FRACTION: &str = "2031-06-30T23:59:60.500+00:00";
const UPDATED_AT_LEAP_FRACTION_PG: &str = "2031-07-01T00:00:00.500+00:00";
/// A leap second without a fraction.
const UPDATED_AT_LEAP: &str = "2031-06-30T23:59:60+00:00";
const UPDATED_AT_LEAP_PG: &str = "2031-07-01T00:00:00+00:00";
/// A leap second written in a non-UTC offset.
const UPDATED_AT_LEAP_OFFSET: &str = "2031-07-01T01:59:60.250+02:00";
const UPDATED_AT_LEAP_OFFSET_PG: &str = "2031-07-01T00:00:00.250+00:00";
/// A leap second on 12-31: the stored instant is in the next year.
const UPDATED_AT_YEAR_END_LEAP: &str = "2031-12-31T23:59:60+00:00";
const UPDATED_AT_YEAR_END_LEAP_PG: &str = "2032-01-01T00:00:00+00:00";
/// Second 60 of a minute that is not the last of the day (the parser takes
/// `:60` in any minute).
const UPDATED_AT_MID_DAY_LEAP: &str = "2031-06-30T12:34:60+00:00";
const UPDATED_AT_MID_DAY_LEAP_PG: &str = "2031-06-30T12:35:00+00:00";
/// A leap second with sub-microsecond digits: the fold, then the floor.
const UPDATED_AT_LEAP_NANOS: &str = "2031-06-30T23:59:60.9999999+00:00";
const UPDATED_AT_LEAP_NANOS_PG: &str = "2031-07-01T00:00:00.999999+00:00";
/// The earliest instant the column takes and renders back as RFC 3339.
const UPDATED_AT_MIN: &str = "0000-01-01T00:00:00+00:00";
/// The latest instant the column takes and renders back as RFC 3339.
const UPDATED_AT_MAX: &str = "9999-12-31T23:59:59.999999+00:00";
/// Year 9999 in a negative offset is year 10000 in UTC: no RFC 3339 text
/// names it, so a stored row could never be read back by a restore.
const UPDATED_AT_PAST_MAX: &str = "9999-12-31T23:59:59-23:59";
const UPDATED_AT_PAST_MAX_REFUSAL: &str = "updated_at 9999-12-31T23:59:59-23:59 is \
     +10000-01-01T23:58:59+00:00 in UTC, outside the years 0000 to 9999 an RFC 3339 \
     timestamp can name";
/// Year 0000 in a positive offset is year -0001 in UTC.
const UPDATED_AT_BEFORE_MIN: &str = "0000-01-01T00:00:00+01:00";
const UPDATED_AT_BEFORE_MIN_REFUSAL: &str = "updated_at 0000-01-01T00:00:00+01:00 is \
     -0001-12-31T23:00:00+00:00 in UTC, outside the years 0000 to 9999 an RFC 3339 \
     timestamp can name";
/// The last leap second the parser takes folds into year 10000.
const UPDATED_AT_LEAP_PAST_MAX: &str = "9999-12-31T23:59:60+00:00";
const UPDATED_AT_LEAP_PAST_MAX_REFUSAL: &str = "updated_at 9999-12-31T23:59:60+00:00 is \
     +10000-01-01T00:00:00+00:00 in UTC, outside the years 0000 to 9999 an RFC 3339 \
     timestamp can name";
/// Hour 24: the RFC 3339 parser refuses it.
const UPDATED_AT_HOUR_24: &str = "2031-06-30T24:00:00+00:00";
const UPDATED_AT_HOUR_24_REFUSAL: &str =
    "invalid rfc3339 timestamp 2031-06-30T24:00:00+00:00: input is out of range";
/// Rows per export page in the backup-then-restore pass: more than one
/// clock case writes, so the whole corpus is one page.
const EXPORT_PAGE_LIMIT: usize = 1000;

/// What a backend does with one caller-supplied `updated_at`, written out
/// by hand.
#[derive(Clone, Copy, Debug)]
enum Stored {
    /// The row lands with this `updated_at`, and a local write stamps it.
    At(&'static str),
    /// Every funnel that takes the caller clock refuses the write with this
    /// exact `IntegrityFailed` detail, and no row lands.
    Refused(&'static str),
}

/// One caller-supplied `updated_at` form and what each backend does with
/// it. The local version-vector entry must equal the STORED `updated_at`
/// on both backends (#9949 Q1).
#[derive(Clone, Copy, Debug)]
struct ClockCase {
    input: &'static str,
    sqlite_stored: Stored,
    #[cfg_attr(not(feature = "sal-postgres"), allow(dead_code))]
    pg_stored: Stored,
}

const CLOCK_CASES: [ClockCase; 17] = [
    ClockCase {
        input: UPDATED_AT,
        sqlite_stored: Stored::At(UPDATED_AT),
        pg_stored: Stored::At(UPDATED_AT),
    },
    ClockCase {
        input: UPDATED_AT_NANOS,
        sqlite_stored: Stored::At(UPDATED_AT_NANOS_PG),
        pg_stored: Stored::At(UPDATED_AT_NANOS_PG),
    },
    ClockCase {
        input: UPDATED_AT_SUBMICRO,
        sqlite_stored: Stored::At(UPDATED_AT_SUBMICRO_PG),
        pg_stored: Stored::At(UPDATED_AT_SUBMICRO_PG),
    },
    ClockCase {
        input: UPDATED_AT_OFFSET,
        sqlite_stored: Stored::At(UPDATED_AT_OFFSET_PG),
        pg_stored: Stored::At(UPDATED_AT_OFFSET_PG),
    },
    ClockCase {
        input: UPDATED_AT_PRE_EPOCH_NANOS,
        sqlite_stored: Stored::At(UPDATED_AT_PRE_EPOCH_NANOS_PG),
        pg_stored: Stored::At(UPDATED_AT_PRE_EPOCH_NANOS_PG),
    },
    ClockCase {
        input: UPDATED_AT_LEAP_FRACTION,
        sqlite_stored: Stored::At(UPDATED_AT_LEAP_FRACTION_PG),
        pg_stored: Stored::At(UPDATED_AT_LEAP_FRACTION_PG),
    },
    ClockCase {
        input: UPDATED_AT_LEAP,
        sqlite_stored: Stored::At(UPDATED_AT_LEAP_PG),
        pg_stored: Stored::At(UPDATED_AT_LEAP_PG),
    },
    ClockCase {
        input: UPDATED_AT_LEAP_OFFSET,
        sqlite_stored: Stored::At(UPDATED_AT_LEAP_OFFSET_PG),
        pg_stored: Stored::At(UPDATED_AT_LEAP_OFFSET_PG),
    },
    ClockCase {
        input: UPDATED_AT_YEAR_END_LEAP,
        sqlite_stored: Stored::At(UPDATED_AT_YEAR_END_LEAP_PG),
        pg_stored: Stored::At(UPDATED_AT_YEAR_END_LEAP_PG),
    },
    ClockCase {
        input: UPDATED_AT_MID_DAY_LEAP,
        sqlite_stored: Stored::At(UPDATED_AT_MID_DAY_LEAP_PG),
        pg_stored: Stored::At(UPDATED_AT_MID_DAY_LEAP_PG),
    },
    ClockCase {
        input: UPDATED_AT_LEAP_NANOS,
        sqlite_stored: Stored::At(UPDATED_AT_LEAP_NANOS_PG),
        pg_stored: Stored::At(UPDATED_AT_LEAP_NANOS_PG),
    },
    ClockCase {
        input: UPDATED_AT_MIN,
        sqlite_stored: Stored::At(UPDATED_AT_MIN),
        pg_stored: Stored::At(UPDATED_AT_MIN),
    },
    ClockCase {
        input: UPDATED_AT_MAX,
        sqlite_stored: Stored::At(UPDATED_AT_MAX),
        pg_stored: Stored::At(UPDATED_AT_MAX),
    },
    ClockCase {
        input: UPDATED_AT_PAST_MAX,
        sqlite_stored: Stored::Refused(UPDATED_AT_PAST_MAX_REFUSAL),
        pg_stored: Stored::Refused(UPDATED_AT_PAST_MAX_REFUSAL),
    },
    ClockCase {
        input: UPDATED_AT_BEFORE_MIN,
        sqlite_stored: Stored::Refused(UPDATED_AT_BEFORE_MIN_REFUSAL),
        pg_stored: Stored::Refused(UPDATED_AT_BEFORE_MIN_REFUSAL),
    },
    ClockCase {
        input: UPDATED_AT_LEAP_PAST_MAX,
        sqlite_stored: Stored::Refused(UPDATED_AT_LEAP_PAST_MAX_REFUSAL),
        pg_stored: Stored::Refused(UPDATED_AT_LEAP_PAST_MAX_REFUSAL),
    },
    ClockCase {
        input: UPDATED_AT_HOUR_24,
        sqlite_stored: Stored::Refused(UPDATED_AT_HOUR_24_REFUSAL),
        pg_stored: Stored::Refused(UPDATED_AT_HOUR_24_REFUSAL),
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
    Reflect,
}

impl Funnel {
    /// The nine funnels shipped in #9949 (kept verbatim because the repo-wide
    /// `count-assertion-declared` gate resolves `const ALL` globally).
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

    /// Every funnel in the parity contract (#9949 + #10391 `Reflect`).
    fn parity_funnels() -> Vec<Self> {
        let mut out = Self::ALL.to_vec();
        out.push(Self::Reflect);
        out
    }

    /// Whether this funnel mints its own wall-clock `updated_at` rather than
    /// accepting the caller's clock.
    const fn uses_wall_clock(self) -> bool {
        matches!(self, Self::Supersede | Self::Reflect)
    }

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
/// lands in `storage::insert_inner` or `insert_with_conflict(Error)` and
/// stamps; the federation apply keeps the source clock.
const SQLITE_EXPECTED: [(Funnel, Expect); 10] = [
    (Funnel::Store, Expect::LocalStamp),
    (Funnel::StoreWithEmbedding, Expect::Unsupported),
    (Funnel::StoreWithEmbeddingNoOverwrite, Expect::LocalStamp),
    (Funnel::RestoreOrConflict, Expect::LocalStamp),
    (Funnel::StoreBatch, Expect::LocalStamp),
    (Funnel::CaptureTurn, Expect::LocalStamp),
    (Funnel::RecoverTurn, Expect::LocalStamp),
    (Funnel::ApplyRemoteMemory, Expect::SourceKept),
    (Funnel::Supersede, Expect::LocalStamp),
    (Funnel::Reflect, Expect::LocalStamp),
];

/// PostgreSQL: the same rule for the same operation.
#[cfg(feature = "sal-postgres")]
const PG_EXPECTED: [(Funnel, Expect); 10] = [
    (Funnel::Store, Expect::LocalStamp),
    (Funnel::StoreWithEmbedding, Expect::LocalStamp),
    (Funnel::StoreWithEmbeddingNoOverwrite, Expect::LocalStamp),
    (Funnel::RestoreOrConflict, Expect::LocalStamp),
    (Funnel::StoreBatch, Expect::LocalStamp),
    (Funnel::CaptureTurn, Expect::LocalStamp),
    (Funnel::RecoverTurn, Expect::LocalStamp),
    (Funnel::ApplyRemoteMemory, Expect::SourceKept),
    (Funnel::Supersede, Expect::LocalStamp),
    (Funnel::Reflect, Expect::LocalStamp),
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

/// A source memory for `Funnel::Reflect` (#10391), seeded per clock case
/// with a distinct title so it never collides with the reflection's own title.
fn reflect_source_memory(case: usize) -> Memory {
    Memory {
        title: format!("vv-parity-9949 ReflectSource case {case}"),
        created_at: SEED_AT.to_string(),
        ..memory(Funnel::Reflect, case, SEED_AT)
    }
}

/// Reflection input carrying the source peer clock (#10391).
fn reflect_input(case: usize, source_id: String) -> ReflectInput {
    ReflectInput {
        source_ids: vec![source_id],
        title: Funnel::Reflect.title(case),
        content: format!("reflection content case {case}"),
        namespace: Some(NAMESPACE.to_string()),
        tier: Tier::Long,
        tags: vec!["vv-9949".to_string()],
        priority: 5,
        confidence: 0.75,
        source: "import".to_string(),
        agent_id: AGENT.to_string(),
        metadata: source_metadata(),
    }
}

/// Backup then restore through the export / import funnel both backends
/// ship (`export_memories_page`, then `store()` per row, as the admin
/// import does), and the clock each restored row carries, by id.
async fn export_then_import<S, D>(
    backend: &str,
    src: &S,
    dst: &D,
) -> (BTreeMap<String, Option<Value>>, Vec<String>)
where
    S: MemoryStore + ?Sized,
    D: MemoryStore + ?Sized,
{
    let ctx = ctx();
    let memories = export_all(src).await;
    let mut restored = BTreeMap::new();
    let mut failures = Vec::new();
    for mem in &memories {
        match dst.store(&ctx, mem).await {
            Ok(id) => {
                let row = dst.get(&ctx, &id).await.expect("read restored row");
                restored.insert(mem.id.clone(), stored_clock(&row).cloned());
            }
            Err(e) => failures.push(format!(
                "{backend} restore of {:?} (updated_at {}) failed: {e:?}",
                mem.title, mem.updated_at
            )),
        }
    }
    (restored, failures)
}

/// Every row of the test namespace, as the backup reads it.
async fn export_all<S: MemoryStore + ?Sized>(src: &S) -> Vec<Memory> {
    let page = src
        .export_memories_page(None, EXPORT_PAGE_LIMIT, chrono::Utc::now(), Some(NAMESPACE))
        .await
        .expect("export page");
    assert!(
        page.next_cursor.is_none(),
        "the corpus fits one export page"
    );
    page.memories
}

/// A refused clock case leaves no row behind on any funnel that took the
/// caller clock (the supersede takes the wall clock, so its row stays).
async fn refused_rows_left<S: MemoryStore + ?Sized>(
    backend: &str,
    store: &S,
    stored: fn(&ClockCase) -> Stored,
) -> Vec<String> {
    let refused: Vec<String> = CLOCK_CASES
        .iter()
        .enumerate()
        .filter(|(_, c)| matches!(stored(c), Stored::Refused(_)))
        .flat_map(|(case, _)| {
            Funnel::parity_funnels()
                .into_iter()
                .filter(|f| !f.uses_wall_clock())
                .map(move |f| f.title(case))
        })
        .collect();
    export_all(store)
        .await
        .into_iter()
        .filter(|m| refused.contains(&m.title))
        .map(|m| {
            format!(
                "{backend}: refused clock left a row {:?} (updated_at {})",
                m.title, m.updated_at
            )
        })
        .collect()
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
        Funnel::Reflect => {
            let source_id = store.store(&ctx, &reflect_source_memory(case)).await?;
            let input = reflect_input(case, source_id);
            store
                .reflect(&ctx, &input, None)
                .await
                .map(|r| r.id)
                .map_err(|e| StoreError::InvalidInput {
                    detail: e.to_string(),
                })
        }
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
/// read back by id when the funnel wrote one, `stored` what the backend
/// must do with the case's input (written out by hand). A locally stamped
/// row's clock entry must equal BOTH the hand-written `updated_at` and the
/// `updated_at` read back: a stamp that names any other instant does not
/// round-trip through a backup and restore. A refused input must fail with
/// the exact reason on every funnel that takes the caller clock (the
/// supersede takes the wall clock, so the case's clock never reaches it).
fn assert_cell(
    backend: &str,
    (funnel, case, stored): (Funnel, usize, Stored),
    expect: Expect,
    outcome: &Result<String, StoreError>,
    row: Option<&Memory>,
) -> Option<String> {
    let label = format!("{backend} {funnel:?} case {case}");
    let stored_at = match (expect, stored) {
        (Expect::Unsupported, _) => {
            return match outcome {
                Err(StoreError::UnsupportedCapability { capability })
                    if capability == CAP_STORE_WITH_EMBEDDING =>
                {
                    None
                }
                other => Some(format!(
                    "{label}: expected UnsupportedCapability {CAP_STORE_WITH_EMBEDDING}, got {other:?}"
                )),
            };
        }
        (Expect::LocalStamp | Expect::SourceKept, Stored::Refused(reason))
            if !funnel.uses_wall_clock() =>
        {
            return match outcome {
                Err(StoreError::IntegrityFailed { detail }) if detail == reason => None,
                other => Some(format!(
                    "{label}: expected IntegrityFailed {reason:?}, got {other:?}"
                )),
            };
        }
        (Expect::LocalStamp | Expect::SourceKept, Stored::At(at)) => Some(at),
        (Expect::LocalStamp | Expect::SourceKept, Stored::Refused(_)) => None,
    };
    if let Err(e) = outcome {
        return Some(format!("{label}: funnel failed: {e:?}"));
    }
    let Some(row) = row else {
        return Some(format!("{label}: no stored row read back"));
    };
    if let Some(stored_at) = stored_at
        && expect == Expect::LocalStamp
        && !funnel.uses_wall_clock()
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
    (got != Some(&want)).then(|| format!("{label}: stored version_vector {got:?}, expected {want}"))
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
    failures.extend(refused_rows_left("sqlite", &store, |c| c.sqlite_stored).await);
    let (restored, restore_failures) = export_then_import("sqlite", &store, &restored_store).await;
    failures.extend(restore_failures);
    failures.extend(assert_round_trip("sqlite", &stamped, &restored));
    report("sqlite", &failures);
}

/// Both tables cover every funnel exactly once, in the same order.
#[test]
fn the_parity_tables_cover_every_funnel_9949() {
    let expected = Funnel::parity_funnels();
    let sqlite: Vec<Funnel> = SQLITE_EXPECTED.iter().map(|(f, _)| *f).collect();
    assert_eq!(sqlite, expected);
    #[cfg(feature = "sal-postgres")]
    {
        let pg: Vec<Funnel> = PG_EXPECTED.iter().map(|(f, _)| *f).collect();
        assert_eq!(pg, expected);
    }
}

#[cfg(feature = "sal-postgres")]
mod pg {
    use super::{
        CLOCK_CASES, Expect, Funnel, PG_EXPECTED, assert_cell, assert_round_trip, ctx,
        export_then_import, refused_rows_left, report, seed_memory, supersede_patch,
        write_via_trait,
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
        failures.extend(refused_rows_left("postgres", &store, |c| c.pg_stored).await);
        let (restored, restore_failures) =
            export_then_import("postgres", &store, &restored_store).await;
        failures.extend(restore_failures);
        failures.extend(assert_round_trip("postgres", &stamped, &restored));
        report("postgres", &failures);
    }
}
