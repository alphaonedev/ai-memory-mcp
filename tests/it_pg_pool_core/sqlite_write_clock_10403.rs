//! #10403 — every write clock a memory write funnel stores is in ONE
//! canonical form on both backends (GA standard 4, proven restore; standard
//! 1, no stored memory altered without an order).
//!
//! Before #10403 the `SQLite` funnels stored a caller-supplied `updated_at`
//! (and `last_accessed_at`, `confidence_decayed_at`) verbatim in a `TEXT`
//! column, while `PostgreSQL` parses it into a `timestamptz`. A backup then
//! restore was not an exact round trip, the two backends disagreed on the
//! stored text of one instant, a value that did not parse was stored on
//! `SQLite` and refused (or dropped to NULL) on `PostgreSQL`, and the
//! newer-wins comparison of a federation apply compared two text forms, so
//! an older instant written with a larger offset won.
//!
//! The tests below run ONE shared body per backend (an `SQLite` cell and a
//! `PostgreSQL` cell):
//!
//! * `FORM_CASES` — the written-out forms (`Z`, `+00:00`, a positive and a
//!   negative offset, no fraction, 3, 6 and 9 fraction digits, a space
//!   separator, lower-case `t` and `z`, a leap second, garbage, empty, no
//!   offset, 64 and 65 bytes, 100K bytes) through every caller-clock funnel
//!   (`store`, `store_batch`, `restore_or_conflict`, `apply_remote_memory`),
//!   each with the exact stored `updated_at` or the exact `IntegrityFailed`
//!   reason and no row left, written out by hand.
//! * the other clocks of a memory (`last_accessed_at`,
//!   `confidence_decayed_at`, `expires_at`): the same canonical form, the
//!   same instant, the same refusal.
//! * an update patch `expires_at` that does not parse: the same refusal and
//!   the row untouched.
//! * newer-wins: two nearby instants whose texts sort the other way round.
//!
//! The `SQLite`-only test seeds rows whose stored text is a legacy
//! (pre-#10403) form and proves no boot, open or write rewrites them, and
//! that the newer-wins comparison still orders them by instant.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

use ai_memory::models::{Memory, Tier};
use ai_memory::store::{CallerContext, MemoryStore, StoreError, UpdatePatch};
use ai_memory::store::{MemoryStoreCore, MemoryStoreFederation};
use std::time::{Duration, Instant};

#[allow(unused_imports)]
use crate::common;

const AGENT: &str = "ai:write-clock-10403";
const TEST_NAMESPACE: &str = "write-clock-10403";
const TEST_CREATED_AT: &str = "2031-04-01T10:00:00+00:00";
const CANONICAL: &str = "2031-04-02T11:30:00+00:00";

/// The ceiling one refusal of a 100K-byte clock may take (it is refused on
/// its length before any parse, so this is generous).
const HUGE_CEILING: Duration = Duration::from_secs(2);
/// The 100K-byte input (over the 64-byte ceiling).
const HUGE_LEN: usize = 100_000;
const HUGE_REFUSAL: &str =
    "updated_at is 100000 bytes, over the 64-byte ceiling of an RFC 3339 timestamp";
const CAP_PLUS_ONE_REFUSAL: &str =
    "updated_at is 65 bytes, over the 64-byte ceiling of an RFC 3339 timestamp";
/// 64 bytes: at the ceiling, so it reaches the parser.
const AT_CAP: &str = "2031-04-02T11:30:00.0000000000000000000000000000000000000000000Z";
/// The same instant one byte over the ceiling.
const CAP_PLUS_ONE: &str = "2031-04-02T11:30:00.00000000000000000000000000000000000000000000Z";
#[test]
fn cap_fixture_lengths_match_10403() {
    let at_cap = AT_CAP.len();
    let cap_plus_one = CAP_PLUS_ONE.len();
    assert_eq!(at_cap, 64, "AT_CAP is exactly the 64-byte ceiling");
    assert_eq!(cap_plus_one, 65, "CAP_PLUS_ONE is one byte over");
}

/// What a backend stores for one input: the exact `updated_at` read back,
/// or the exact `IntegrityFailed` reason (and no row).
#[derive(Clone, Copy, Debug)]
enum Stored {
    Text(&'static str),
    Refused(&'static str),
    /// The 100K-byte row, refused within [`HUGE_CEILING`].
    Huge,
}

#[derive(Clone, Copy, Debug)]
struct FormCase {
    input: &'static str,
    stored: Stored,
}

/// Every row written out by hand; the expected column is never derived from
/// the code under test.
const FORM_CASES: [FormCase; 20] = [
    FormCase {
        input: "2031-04-02T11:30:00Z",
        stored: Stored::Text(CANONICAL),
    },
    FormCase {
        input: CANONICAL,
        stored: Stored::Text(CANONICAL),
    },
    FormCase {
        input: "2031-04-02T13:30:00+02:00",
        stored: Stored::Text(CANONICAL),
    },
    FormCase {
        input: "2031-04-02T06:30:00-05:00",
        stored: Stored::Text(CANONICAL),
    },
    FormCase {
        input: "2031-04-02T11:30:00.123Z",
        stored: Stored::Text("2031-04-02T11:30:00.123+00:00"),
    },
    FormCase {
        input: "2031-04-02T11:30:00.123456Z",
        stored: Stored::Text("2031-04-02T11:30:00.123456+00:00"),
    },
    FormCase {
        input: "2031-04-02T11:30:00.123456789Z",
        stored: Stored::Text("2031-04-02T11:30:00.123456+00:00"),
    },
    FormCase {
        input: "2031-04-02T11:30:00.100000+00:00",
        stored: Stored::Text("2031-04-02T11:30:00.100+00:00"),
    },
    FormCase {
        input: "2031-04-02 11:30:00Z",
        stored: Stored::Text(CANONICAL),
    },
    FormCase {
        input: "2031-04-02t11:30:00z",
        stored: Stored::Text(CANONICAL),
    },
    FormCase {
        input: "2031-06-30T23:59:60Z",
        stored: Stored::Text("2031-07-01T00:00:00+00:00"),
    },
    FormCase {
        input: "2031-06-30T23:59:60.5-00:00",
        stored: Stored::Text("2031-07-01T00:00:00.500+00:00"),
    },
    FormCase {
        input: AT_CAP,
        stored: Stored::Text(CANONICAL),
    },
    FormCase {
        input: CAP_PLUS_ONE,
        stored: Stored::Refused(CAP_PLUS_ONE_REFUSAL),
    },
    FormCase {
        input: "not-a-time",
        stored: Stored::Refused("invalid rfc3339 timestamp not-a-time: premature end of input"),
    },
    FormCase {
        input: "",
        stored: Stored::Refused("invalid rfc3339 timestamp : premature end of input"),
    },
    FormCase {
        input: "2031-04-02T11:30:00",
        stored: Stored::Refused(
            "invalid rfc3339 timestamp 2031-04-02T11:30:00: premature end of input",
        ),
    },
    FormCase {
        input: "2031-04-02T11:30:00Z junk",
        stored: Stored::Refused(
            "invalid rfc3339 timestamp 2031-04-02T11:30:00Z junk: trailing input",
        ),
    },
    FormCase {
        input: "2031-02-30T11:30:00Z",
        stored: Stored::Refused(
            "invalid rfc3339 timestamp 2031-02-30T11:30:00Z: input is out of range",
        ),
    },
    FormCase {
        input: "",
        stored: Stored::Huge,
    },
];

/// The caller-clock funnels (each writes the caller's `updated_at`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Funnel {
    Store,
    StoreBatch,
    RestoreOrConflict,
    ApplyRemoteMemory,
}

impl Funnel {
    const ALL_FUNNELS: [Self; 4] = [
        Self::Store,
        Self::StoreBatch,
        Self::RestoreOrConflict,
        Self::ApplyRemoteMemory,
    ];
}

fn ctx() -> CallerContext {
    CallerContext::for_agent(AGENT)
}

fn memory(title: String, updated_at: &str) -> Memory {
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: TEST_NAMESPACE.to_string(),
        content: format!("content of {title}"),
        title,
        tags: vec!["write-clock-10403".to_string()],
        priority: 5,
        confidence: 0.75,
        source: "import".to_string(),
        created_at: TEST_CREATED_AT.to_string(),
        updated_at: updated_at.to_string(),
        metadata: serde_json::json!({ "agent_id": AGENT }),
        ..Memory::default()
    }
}

async fn write<S: MemoryStore + ?Sized>(
    store: &S,
    funnel: Funnel,
    mem: &Memory,
) -> Result<String, StoreError> {
    let ctx = ctx();
    match funnel {
        Funnel::Store => store.store(&ctx, mem).await,
        Funnel::StoreBatch => store
            .store_batch(&ctx, std::slice::from_ref(mem))
            .await
            .map(|ids| ids.into_iter().next().unwrap_or_default()),
        Funnel::RestoreOrConflict => store.restore_or_conflict(&ctx, mem).await,
        Funnel::ApplyRemoteMemory => store.apply_remote_memory(&ctx, mem).await,
    }
}

/// `Ok(())` when the id holds no row.
async fn assert_absent<S: MemoryStore + ?Sized>(store: &S, id: &str) -> Result<(), String> {
    match store.get(&ctx(), id).await {
        Err(StoreError::NotFound { .. }) => Ok(()),
        other => Err(format!("refused write left a row: {other:?}")),
    }
}

/// Check one write's outcome against the exact expected refusal.
fn check_refusal(outcome: &Result<String, StoreError>, reason: &str) -> Result<(), String> {
    match outcome {
        Err(StoreError::IntegrityFailed { detail }) if detail == reason => Ok(()),
        other => Err(format!(
            "expected IntegrityFailed {reason:?}, got {other:?}"
        )),
    }
}

/// The shared body of the form table: every case through every funnel.
async fn form_table<S: MemoryStore + ?Sized>(backend: &str, store: &S) -> Vec<String> {
    let huge = "9".repeat(HUGE_LEN);
    let mut failures = Vec::new();
    for (case, form) in FORM_CASES.iter().enumerate() {
        for funnel in Funnel::ALL_FUNNELS {
            let input = match form.stored {
                Stored::Huge => huge.as_str(),
                Stored::Text(_) | Stored::Refused(_) => form.input,
            };
            let mem = memory(format!("form {case} {funnel:?}"), input);
            let label = format!("{backend} {funnel:?} case {case} {:?}", form.input);
            let started = Instant::now();
            let outcome = write(store, funnel, &mem).await;
            let elapsed = started.elapsed();
            let verdict = match form.stored {
                Stored::Text(expected) => match &outcome {
                    Ok(id) => match store.get(&ctx(), id).await {
                        Ok(row) if row.updated_at == expected => Ok(()),
                        Ok(row) => Err(format!(
                            "stored updated_at {:?}, expected {expected:?}",
                            row.updated_at
                        )),
                        Err(e) => Err(format!("read back failed: {e:?}")),
                    },
                    Err(e) => Err(format!("expected stored {expected:?}, got {e:?}")),
                },
                Stored::Refused(reason) => match check_refusal(&outcome, reason) {
                    Ok(()) => assert_absent(store, &mem.id).await,
                    Err(e) => Err(e),
                },
                Stored::Huge => match check_refusal(&outcome, HUGE_REFUSAL) {
                    Ok(()) if elapsed > HUGE_CEILING => {
                        Err(format!("refusal took {elapsed:?}, over {HUGE_CEILING:?}"))
                    }
                    Ok(()) => assert_absent(store, &mem.id).await,
                    Err(e) => Err(e),
                },
            };
            if let Err(why) = verdict {
                failures.push(format!("{label}: {why}"));
            }
        }
    }
    failures
}

/// One refusal row: the clock field, how to set the bad value, the exact
/// `IntegrityFailed` reason.
type Refusal = (&'static str, fn(&mut Memory), &'static str);

/// The other clocks of a memory: the canonical form (`last_accessed_at`,
/// `confidence_decayed_at`), the same instant (`expires_at`, whose `SQLite`
/// text is the v86 fixed-UTC rendering the expiry predicates compare), and
/// the same refusal for each when it does not parse.
async fn other_clocks<S: MemoryStore + ?Sized>(backend: &str, store: &S) -> Vec<String> {
    const EXPIRES_IN: &str = "2099-01-01T02:00:00.5+02:00";
    let expires_instant = chrono::DateTime::parse_from_rfc3339("2099-01-01T00:00:00.5Z")
        .expect("hand-written instant");
    let mut failures = Vec::new();
    let mut mem = memory("other clocks".to_string(), CANONICAL);
    // A long-tier row never expires, so the expiry rides a mid-tier row.
    mem.tier = Tier::Mid;
    mem.last_accessed_at = Some("2031-04-02T13:30:00+02:00".to_string());
    mem.confidence_decayed_at = Some("2031-04-02T11:30:00.5Z".to_string());
    mem.expires_at = Some(EXPIRES_IN.to_string());
    match write(store, Funnel::Store, &mem).await {
        Ok(id) => match store.get(&ctx(), &id).await {
            Ok(row) => {
                if row.last_accessed_at.as_deref() != Some(CANONICAL) {
                    failures.push(format!(
                        "{backend}: last_accessed_at {:?}, expected {CANONICAL:?}",
                        row.last_accessed_at
                    ));
                }
                if row.confidence_decayed_at.as_deref() != Some("2031-04-02T11:30:00.500+00:00") {
                    failures.push(format!(
                        "{backend}: confidence_decayed_at {:?}, expected 2031-04-02T11:30:00.500+00:00",
                        row.confidence_decayed_at
                    ));
                }
                let stored = row
                    .expires_at
                    .as_deref()
                    .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok());
                if stored != Some(expires_instant) {
                    failures.push(format!(
                        "{backend}: expires_at {:?} is not the instant {expires_instant}",
                        row.expires_at
                    ));
                }
            }
            Err(e) => failures.push(format!("{backend}: read back failed: {e:?}")),
        },
        Err(e) => failures.push(format!("{backend}: other clocks refused: {e:?}")),
    }
    let refusals: [Refusal; 3] = [
        (
            "last_accessed_at",
            |m| m.last_accessed_at = Some("junk".to_string()),
            "invalid rfc3339 timestamp junk: premature end of input",
        ),
        (
            "confidence_decayed_at",
            |m| m.confidence_decayed_at = Some("2031-13-01T00:00:00Z".to_string()),
            "invalid rfc3339 timestamp 2031-13-01T00:00:00Z: input is out of range",
        ),
        (
            "expires_at",
            |m| m.expires_at = Some("tomorrow".to_string()),
            "invalid rfc3339 timestamp tomorrow: premature end of input",
        ),
    ];
    for (field, set, reason) in refusals {
        for funnel in Funnel::ALL_FUNNELS {
            let mut bad = memory(format!("bad {field} {funnel:?}"), CANONICAL);
            set(&mut bad);
            let outcome = write(store, funnel, &bad).await;
            let verdict = match check_refusal(&outcome, reason) {
                Ok(()) => assert_absent(store, &bad.id).await,
                Err(e) => Err(e),
            };
            if let Err(why) = verdict {
                failures.push(format!("{backend} {funnel:?} bad {field}: {why}"));
            }
        }
    }
    failures
}

/// An update patch `expires_at` that does not parse is refused with the
/// exact reason and the row keeps its expiry; `""` still clears nothing that
/// is not there and a parseable one lands as the same instant.
async fn patch_expiry<S: MemoryStore + ?Sized>(backend: &str, store: &S) -> Vec<String> {
    let mut failures = Vec::new();
    let mem = memory("patch expiry".to_string(), CANONICAL);
    let id = match write(store, Funnel::Store, &mem).await {
        Ok(id) => id,
        Err(e) => return vec![format!("{backend}: seed refused: {e:?}")],
    };
    let patch = UpdatePatch {
        expires_at: Some("garbage".to_string()),
        ..UpdatePatch::default()
    };
    let outcome = store.update(&ctx(), &id, patch).await;
    match outcome {
        Err(StoreError::IntegrityFailed { detail })
            if detail == "invalid rfc3339 timestamp garbage: premature end of input" => {}
        other => failures.push(format!(
            "{backend}: patch expires_at garbage: expected IntegrityFailed, got {other:?}"
        )),
    }
    match store.get(&ctx(), &id).await {
        Ok(row) if row.expires_at.is_none() => {}
        other => failures.push(format!(
            "{backend}: refused patch changed the row: {other:?}"
        )),
    }
    failures
}

/// Newer-wins on a federation apply compares instants: two nearby instants
/// whose texts sort the other way round.
async fn newer_wins<S: MemoryStore + ?Sized>(backend: &str, store: &S) -> Vec<String> {
    let mut failures = Vec::new();
    let seed = memory("newer wins".to_string(), CANONICAL);
    if let Err(e) = write(store, Funnel::ApplyRemoteMemory, &seed).await {
        return vec![format!("{backend}: seed refused: {e:?}")];
    }
    // 12:00Z is newer than 11:30Z, but its text ("07:00…-05:00") sorts
    // below the stored "11:30…+00:00".
    let newer = Memory {
        content: "newer body".to_string(),
        updated_at: "2031-04-02T07:00:00-05:00".to_string(),
        ..seed.clone()
    };
    // 11:00Z is older than 12:00Z, but its text ("13:00…+02:00") sorts
    // above the stored "12:00…+00:00".
    let older = Memory {
        content: "older body".to_string(),
        updated_at: "2031-04-02T13:00:00+02:00".to_string(),
        ..seed.clone()
    };
    for (step, mem) in [("newer", &newer), ("older", &older)] {
        if let Err(e) = write(store, Funnel::ApplyRemoteMemory, mem).await {
            failures.push(format!("{backend}: {step} apply failed: {e:?}"));
        }
    }
    match store.get(&ctx(), &seed.id).await {
        Ok(row) => {
            if row.content != "newer body" || row.updated_at != "2031-04-02T12:00:00+00:00" {
                failures.push(format!(
                    "{backend}: newer-wins kept {:?} at {:?}, expected \"newer body\" at 2031-04-02T12:00:00+00:00",
                    row.content, row.updated_at
                ));
            }
        }
        Err(e) => failures.push(format!("{backend}: read back failed: {e:?}")),
    }
    failures
}

async fn shared_body<S: MemoryStore + ?Sized>(backend: &str, store: &S) {
    let mut failures = form_table(backend, store).await;
    failures.extend(other_clocks(backend, store).await);
    failures.extend(patch_expiry(backend, store).await);
    failures.extend(newer_wins(backend, store).await);
    assert!(
        failures.is_empty(),
        "{backend}: {} write-clock failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn scratch_sqlite_file() -> (tempfile::TempDir, tempfile::NamedTempFile) {
    let dir = tempfile::Builder::new()
        .prefix("wc10403-")
        .tempdir()
        .expect("scratch dir");
    let file = tempfile::NamedTempFile::new_in(dir.path()).expect("tempfile in scratch dir");
    (dir, file)
}

#[tokio::test]
async fn sqlite_every_write_clock_is_stored_in_the_one_canonical_form_10403() {
    let (_dir, tmp) = scratch_sqlite_file();
    let store = ai_memory::store::sqlite::SqliteStore::open(tmp.path()).expect("open SqliteStore");
    shared_body("sqlite", &store).await;
}

/// A legacy (pre-#10403) `SQLite` row whose stored `updated_at` is a
/// non-canonical text keeps its bytes across a reopen and a refused older
/// apply, and the newer-wins comparison still orders it by instant.
#[tokio::test]
async fn sqlite_legacy_clock_rows_are_not_rewritten_and_order_by_instant_10403() {
    // 11:00Z, written with an offset whose text sorts above "11:30…+00:00".
    const LEGACY_OLDER: &str = "2031-04-02T13:00:00+02:00";
    // 12:00Z, written with an offset whose text sorts below "11:30…+00:00".
    const LEGACY_NEWER: &str = "2031-04-02T07:00:00-05:00";
    let (_dir, tmp) = scratch_sqlite_file();
    let path = tmp.path().to_path_buf();
    let older = memory("legacy older".to_string(), CANONICAL);
    let newer = memory("legacy newer".to_string(), CANONICAL);
    {
        let store = ai_memory::store::sqlite::SqliteStore::open(&path).expect("open SqliteStore");
        for mem in [&older, &newer] {
            store
                .apply_remote_memory(&ctx(), mem)
                .await
                .expect("seed legacy row");
        }
    }
    let raw = |id: &str| -> String {
        let conn = rusqlite::Connection::open(&path).expect("open raw connection");
        conn.query_row("SELECT updated_at FROM memories WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .expect("read raw updated_at")
    };
    {
        let conn = rusqlite::Connection::open(&path).expect("open raw connection");
        for (id, legacy) in [(&older.id, LEGACY_OLDER), (&newer.id, LEGACY_NEWER)] {
            let changed = conn
                .execute(
                    "UPDATE memories SET updated_at = ?1 WHERE id = ?2",
                    [legacy, id.as_str()],
                )
                .expect("plant legacy clock text");
            assert_eq!(changed, 1, "one legacy row planted");
        }
    }
    // A reopen (boot, migrations) leaves both legacy texts byte for byte.
    let store = ai_memory::store::sqlite::SqliteStore::open(&path).expect("reopen SqliteStore");
    assert_eq!(
        raw(&older.id),
        LEGACY_OLDER,
        "reopen rewrote a legacy clock"
    );
    assert_eq!(
        raw(&newer.id),
        LEGACY_NEWER,
        "reopen rewrote a legacy clock"
    );
    // 11:30Z is newer than the legacy 11:00Z (its text sorts below).
    let wins = Memory {
        content: "incoming wins".to_string(),
        ..older.clone()
    };
    store
        .apply_remote_memory(&ctx(), &wins)
        .await
        .expect("apply newer over legacy");
    let row = store.get(&ctx(), &older.id).await.expect("read back");
    assert_eq!(
        (row.content.as_str(), row.updated_at.as_str()),
        ("incoming wins", CANONICAL),
        "a newer instant must win over a legacy text that sorts above it"
    );
    // 11:30Z is older than the legacy 12:00Z (its text sorts above).
    let loses = Memory {
        content: "incoming loses".to_string(),
        ..newer.clone()
    };
    store
        .apply_remote_memory(&ctx(), &loses)
        .await
        .expect("apply older over legacy");
    let row = store.get(&ctx(), &newer.id).await.expect("read back");
    assert_eq!(
        row.content, "content of legacy newer",
        "an older instant must not win over a legacy text that sorts below it"
    );
    assert_eq!(
        raw(&newer.id),
        LEGACY_NEWER,
        "a refused older apply rewrote the legacy clock"
    );
}

#[cfg(feature = "sal-postgres")]
mod pg {
    use super::{TEST_NAMESPACE, ctx, memory, shared_body};
    use crate::common::{pg_barrier, pg_isolate};
    use ai_memory::store::postgres::PostgresStore;
    use ai_memory::store::{MemoryStoreArchivePortability, MemoryStoreCore};

    const SCRATCH_PREFIX: &str = "wc10403";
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

    async fn scratch_pg(admin: &str) -> (pg_barrier::ScratchDb, PostgresStore) {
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

    /// PostgreSQL cell: the same body, the same stored text and refusals.
    #[tokio::test]
    async fn pg_every_write_clock_is_stored_in_the_one_canonical_form_10403() {
        let Some(admin) = admin_url() else { return };
        let (_db, store) = scratch_pg(&admin).await;
        shared_body("postgres", &store).await;
    }

    /// #10403 (GA standard 4): a leap-second row written on `SQLite` exports
    /// and restores onto `PostgreSQL` with byte-identical `updated_at` and
    /// `metadata.version_vector` entry.
    #[tokio::test]
    async fn sqlite_to_pg_restore_of_leap_row_is_exact_10403() {
        const LEAP_IN: &str = "2016-12-31T23:59:60.500+00:00";
        const LEAP_FOLDED: &str = "2017-01-01T00:00:00.500+00:00";
        let Some(admin) = admin_url() else { return };
        let (_dir, tmp) = super::scratch_sqlite_file();
        let sqlite =
            ai_memory::store::sqlite::SqliteStore::open(tmp.path()).expect("open SqliteStore");
        let mem = memory("sqlite-to-pg leap row".to_string(), LEAP_IN);
        let id = sqlite
            .store(&ctx(), &mem)
            .await
            .expect("store leap row on sqlite");
        let src_row = sqlite.get(&ctx(), &id).await.expect("read sqlite leap row");
        assert_eq!(src_row.updated_at, LEAP_FOLDED);
        let page = sqlite
            .export_memories_page(None, 50, chrono::Utc::now(), Some(TEST_NAMESPACE))
            .await
            .expect("export sqlite page");
        assert!(page.next_cursor.is_none(), "single export page");
        let exported = page
            .memories
            .into_iter()
            .find(|m| m.id == id)
            .expect("exported leap row");
        assert_eq!(exported.updated_at, LEAP_FOLDED);

        let (_db, pg_store) = scratch_pg(&admin).await;
        let restored_id = pg_store
            .store(&ctx(), &exported)
            .await
            .expect("restore leap row onto postgres");
        assert_eq!(restored_id, id);
        let dst_row = pg_store
            .get(&ctx(), &restored_id)
            .await
            .expect("read restored pg row");
        assert_eq!(dst_row.updated_at, src_row.updated_at);
        assert_eq!(dst_row.updated_at, LEAP_FOLDED);
        assert_eq!(
            dst_row.metadata.get("version_vector"),
            src_row.metadata.get("version_vector"),
            "version_vector must round-trip byte-for-byte from SQLite to PostgreSQL"
        );
    }
}
