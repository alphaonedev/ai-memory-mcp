// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// clippy allows (test scaffolding): pedantic lints with no behavioral impact.
// consolidated: promoted inner attribute to parent module
//! #4336 — the live-Postgres lock-barrier suites must tolerate a cold backend.
//!
//! The interleaving suites (`owner_gate_toctou_pg_3953`, `lifecycle_owner_lock_pg_4053`,
//! `contaminated_stamp_f1_fixes_pg_item3_3266`, `node_local_containment_item3_r2_3266`)
//! park a writer behind a held lock and poll `pg_blocking_pids` until the writer
//! is seen waiting. The writer cannot be seen waiting before it owns a
//! connection, and the first backend started against a freshly created database
//! on a busy host can take far longer than a warm one. The harness gave up after
//! a free-standing 20 s literal while the production pool waits 30 s for a
//! connection, so a healthy first run panicked with `barrier not reached`.
//!
//! Two cells:
//!
//! * the budget is DERIVED from the production pool and lock timeouts and is
//!   strictly larger than the old literal;
//! * a live cell reproduces the cold backend deterministically: a login event
//!   trigger makes every NEW connection to a scratch database take the pool's
//!   acquire timeout minus 8 s (22 s: more than the old 20 s deadline, less than
//!   the pool's 30 s), and the barrier must still be reached through the shared
//!   budget;
//! * the scratch database carries its creation time in its name and a later run
//!   sweeps orphans of a killed run (#4489).
//!
//! Live-PG cell: `#[ignore]`-gated (the postgres-ignored tier), skipped when
//! `AI_MEMORY_TEST_POSTGRES_URL` is unset, scratch database created and dropped
//! by the cell.
// consolidated: promoted inner attribute to parent module

//
#[allow(unused_imports)]
use crate::pg_barrier;

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash as _, Hasher as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ai_memory::store::postgres::PostgresStore;
use sqlx::Connection as _;
use sqlx::postgres::PgPoolOptions;

/// The free-standing deadline every barrier used before #4336.
const LEGACY_BARRIER_DEADLINE: Duration = Duration::from_secs(20);
/// Prefix of this suite's cluster-level scratch databases.
const SCRATCH_PREFIX: &str = "ai_memory_4336";
/// Advisory-lock key the holder takes and the writer queues behind.
const LOCK_KEY: i64 = 4336;

#[test]
fn barrier_budget_covers_the_pool_acquire_and_lock_budgets_4336() {
    let acquire = Duration::from_secs(ai_memory::store::PoolConfig::default().acquire_timeout_secs);
    let lock = Duration::from_secs(ai_memory::store::postgres::DEFAULT_LOCK_TIMEOUT_SECS);
    let budget = pg_barrier::barrier_budget();
    assert!(
        budget > LEGACY_BARRIER_DEADLINE,
        "the budget must exceed the old 20 s literal that failed on a cold backend"
    );
    assert!(
        budget >= acquire + lock,
        "a barrier must outlast a connection the pool is still willing to wait for \
         ({acquire:?}) plus the lock wait ({lock:?}); got {budget:?}"
    );
    let injected = pg_barrier::injected_login_delay();
    assert!(
        injected > LEGACY_BARRIER_DEADLINE,
        "the injected delay must exceed the legacy deadline or the cell proves nothing"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "live postgres: AI_MEMORY_TEST_POSTGRES_URL (postgres-ignored tier)"]
async fn barrier_is_reached_when_the_writer_connects_cold_4336() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!(
            "skip: AI_MEMORY_TEST_POSTGRES_URL not set (barrier_is_reached_when_the_writer_connects_cold_4336)"
        );
        return;
    };
    // The guard drops the scratch database on every exit, including a panic.
    let scratch = pg_barrier::ScratchDb::create(&url, SCRATCH_PREFIX)
        .await
        .expect("create scratch database");

    let outcome = run_case(&scratch.url()).await;

    if let Err(msg) = outcome {
        panic!("{msg}");
    }
}

async fn run_case(scratch: &str) -> Result<(), String> {
    let store = PostgresStore::connect(scratch)
        .await
        .map_err(|e| format!("connect scratch store: {e}"))?;
    let pool = store.pool().clone();
    // A standalone probe connection opened BEFORE the login delay exists, so the
    // barrier poll itself never needs a cold backend.
    let mut probe = sqlx::PgConnection::connect(scratch)
        .await
        .map_err(|e| format!("probe connect: {e}"))?;

    // Occupy every idle pooled connection so the writer's connection is NEW.
    let mut held = Vec::new();
    while pool.num_idle() > 0 {
        held.push(pool.acquire().await.map_err(|e| format!("acquire: {e}"))?);
    }
    let mut holder = pool
        .begin()
        .await
        .map_err(|e| format!("holder begin: {e}"))?;
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await
        .map_err(|e| format!("holder pid: {e}"))?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LOCK_KEY)
        .execute(&mut *holder)
        .await
        .map_err(|e| format!("holder lock: {e}"))?;

    // Every NEW login to this database now takes `injected_login_delay()`.
    sqlx::raw_sql(&pg_barrier::login_delay_sql("slow_login_4336", "true"))
        .execute(&mut probe)
        .await
        .map_err(|e| format!("install login delay (needs a superuser role): {e}"))?;

    let mut writer = {
        let pool = pool.clone();
        tokio::spawn(async move {
            let mut tx = pool
                .begin()
                .await
                .map_err(|e| format!("writer begin: {e}"))?;
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(LOCK_KEY)
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("writer lock: {e}"))?;
            tx.commit().await.map_err(|e| format!("writer commit: {e}"))
        })
    };

    let started = Instant::now();
    let end = pg_barrier::deadline();
    let blocked_pid = loop {
        // The writer can only be seen waiting while it is alive. If it already
        // finished it failed (it cannot take the lock the holder owns), so
        // surface ITS error or panic instead of waiting out the budget and
        // reporting a bare "barrier not reached".
        if writer.is_finished() {
            let why = match (&mut writer).await {
                Ok(Ok(())) => "finished without waiting".to_string(),
                Ok(Err(e)) => format!("failed: {e}"),
                Err(e) => format!("task panicked or was cancelled: {e}"),
            };
            return Err(format!(
                "the writer ended before the barrier was reached: {why}"
            ));
        }
        let seen: Option<i32> = sqlx::query_scalar(
            "SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)) LIMIT 1",
        )
        .bind(holder_pid)
        .fetch_optional(&mut probe)
        .await
        .map_err(|e| format!("barrier probe: {e}"))?;
        if let Some(pid) = seen {
            break pid;
        }
        if tokio::time::Instant::now() >= end {
            return Err(format!(
                "barrier not reached within the shared budget {:?}",
                pg_barrier::barrier_budget()
            ));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    let waited = started.elapsed();
    if waited <= LEGACY_BARRIER_DEADLINE {
        return Err(format!(
            "the injected cold login did not delay the writer past the legacy {LEGACY_BARRIER_DEADLINE:?} \
             deadline (observed {waited:?}); the cell proves nothing"
        ));
    }
    if blocked_pid == holder_pid {
        return Err("the holder cannot block itself".to_string());
    }
    holder
        .commit()
        .await
        .map_err(|e| format!("release holder: {e}"))?;
    writer
        .await
        .map_err(|e| format!("join writer: {e}"))?
        .map_err(|e| format!("writer failed: {e}"))?;
    drop(held);
    Ok(())
}

/// #4489: a killed run leaves its scratch database (and its login-delay trigger)
/// behind. The next run sweeps orphans of the EXACT scratch shape older than the
/// stale age and never touches a fresh one, so a concurrent live run is safe. A
/// database that merely resembles the shape (a lane or operator database, a
/// quoted or over-long name, wrong widths, uppercase hex, a `+` sign) is NEVER
/// dropped, however old its embedded number looks (review B1/B2).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "live postgres: AI_MEMORY_TEST_POSTGRES_URL (postgres-ignored tier)"]
async fn stale_scratch_database_is_swept_and_lookalikes_are_kept_4489() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!(
            "skip: AI_MEMORY_TEST_POSTGRES_URL not set (stale_scratch_database_is_swept_and_lookalikes_are_kept_4489)"
        );
        return;
    };
    sweep_cycle_4489(&url, &run_prefix(), false).await;
}

/// Fixed head of every sweep-cell fixture prefix; the per-run suffix follows (#7904).
const SWEEP_PREFIX_HEAD: &str = "ai_memory_4489s";

/// Lowercase hex characters in the per-run suffix.
const RUN_SUFFIX_HEX: usize = 8;

/// Bits carried by one lowercase hex digit.
const HEX_DIGIT_BITS: u32 = 4;

/// Hex digits in a fully formatted `u64` tag; the suffix is its low digits, so the
/// suffix width can never exceed it (#7916, rust-1-98 PERF-01).
const TAG_HEX_WIDTH: usize = (u64::BITS / HEX_DIGIT_BITS) as usize;

const _: () = assert!(RUN_SUFFIX_HEX <= TAG_HEX_WIDTH);

/// Low `RUN_SUFFIX_HEX` hex digits of `tag`, zero padded; no shift, so it cannot overflow.
fn run_suffix(tag: u64) -> String {
    let full = format!("{tag:0TAG_HEX_WIDTH$x}");
    full[TAG_HEX_WIDTH - RUN_SUFFIX_HEX..].to_owned()
}

/// Bound on the guard's own connect and drop, so an unreachable host cannot hang
/// a panicking test for the OS TCP timeout.
const FIXTURE_IO_BOUND: Duration = Duration::from_secs(20);

/// Distinguishes two prefixes minted in the same process within one clock tick.
static RUN_PREFIX_SEQ: AtomicU64 = AtomicU64::new(0);

/// Prefix of this run's fixture databases (#7904): `ai_memory_4489s` + 8 lowercase
/// hex characters derived from the process id and a nanosecond timestamp, so two
/// concurrent jobs (or a rerun after a killed one) never share a fixture name. The
/// result keeps the exact `<prefix>_<10 digits>_<8 hex>` scratch shape the sweep
/// matches, and stays short enough for the longest lookalike under 63 bytes.
fn run_prefix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut hasher = DefaultHasher::new();
    (
        std::process::id(),
        nanos,
        RUN_PREFIX_SEQ.fetch_add(1, Ordering::Relaxed),
    )
        .hash(&mut hasher);
    let tag = hasher.finish();
    format!("{SWEEP_PREFIX_HEAD}{}", run_suffix(tag))
}

/// #7916: the sliced suffix is byte-identical to the former masked-shift form.
#[test]
fn run_suffix_matches_former_mask_form_7916() {
    // checked_shl yields None at the full 64-bit width, where the mask is all ones.
    let mask = 1_u64
        .checked_shl(u32::try_from(RUN_SUFFIX_HEX).unwrap() * HEX_DIGIT_BITS)
        .map_or(u64::MAX, |bit| bit - 1);
    for tag in [0_u64, 1, 0xdead_beef_cafe_f00d, u64::MAX, 0xab_cdef] {
        let former = format!("{:0width$x}", tag & mask, width = RUN_SUFFIX_HEX);
        assert_eq!(run_suffix(tag), former);
        assert_eq!(run_suffix(tag).len(), RUN_SUFFIX_HEX);
    }
    assert_eq!(run_suffix(0xdead_beef_cafe_f00d), "cafef00d");
}

/// Drops every registered fixture database when it goes out of scope, including on
/// a panic unwind. Names are registered BEFORE their CREATE, so a panic anywhere
/// (even mid-CREATE) drops whatever exists; the drop is `IF EXISTS` and runs on its
/// own thread and runtime so it works while the test runtime is unwinding.
struct FixtureGuard {
    admin_url: String,
    names: Vec<String>,
}

impl FixtureGuard {
    fn new(admin_url: &str) -> Self {
        Self {
            admin_url: admin_url.to_string(),
            names: Vec::new(),
        }
    }

    fn register(&mut self, name: &str) {
        self.names.push(name.to_string());
    }
}

impl Drop for FixtureGuard {
    fn drop(&mut self) {
        let (url, names) = (self.admin_url.clone(), std::mem::take(&mut self.names));
        // A panic while unwinding aborts: nothing here may panic.
        let spawned = std::thread::Builder::new()
            .name("fixture-db-drop".to_string())
            .spawn(move || drop_fixture_dbs_blocking(&url, &names));
        match spawned {
            Ok(handle) => {
                if handle.join().is_err() {
                    eprintln!("WARN: fixture database drop thread panicked");
                }
            }
            Err(e) => eprintln!("WARN: could not spawn a thread to drop fixture databases: {e}"),
        }
    }
}

fn drop_fixture_dbs_blocking(url: &str, names: &[String]) {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        eprintln!("WARN: could not build a runtime to drop fixture databases");
        return;
    };
    rt.block_on(async {
        let connected =
            tokio::time::timeout(FIXTURE_IO_BOUND, sqlx::PgConnection::connect(url)).await;
        let Ok(Ok(mut conn)) = connected else {
            eprintln!("WARN: could not connect to drop fixture databases");
            return;
        };
        for name in names {
            let dropped = tokio::time::timeout(
                FIXTURE_IO_BOUND,
                sqlx::query(&format!(
                    "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                    pg_barrier::quote_ident(name)
                ))
                .execute(&mut conn),
            )
            .await;
            if !matches!(dropped, Ok(Ok(_))) {
                eprintln!("WARN: could not drop fixture database {name}");
            }
        }
    });
}

/// One full fixture cycle: create the stale, fresh and lookalike databases under
/// `prefix`, sweep, assert, drop. `panic_after_create` plants a panic between the
/// first CREATE and the DROP loop (the #7904 failure mode).
async fn sweep_cycle_4489(url: &str, prefix: &str, panic_after_create: bool) {
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(url)
        .await
        .expect("connect admin pool");
    let now = pg_barrier::server_unix(&admin).await.expect("server clock");
    let stale_age = pg_barrier::STALE_SCRATCH_AGE.as_secs();
    let stale = pg_barrier::scratch_db_name(prefix, now - stale_age - 60);
    let fresh = pg_barrier::scratch_db_name(prefix, now);
    // Old by their embedded number, but NOT the exact shape: all must survive.
    let old = "1000000000";
    let keep: Vec<String> = vec![
        format!("{prefix}_2"),
        format!("{prefix}_plus1"),
        format!("{prefix}_+1_deadbeef"),
        format!("{prefix}_{old}_deadbeef_extra"),
        format!("{prefix}_{old}_DEADBEEF"),
        format!("{prefix}_{old}_deadbee"),
        format!("{prefix}_{old}_deadbeef0"),
        format!("{prefix}_100000000_deadbeef"),
        format!("{prefix}_10000000000_deadbeef"),
        format!("{prefix}_{old}_dead;beef"),
        format!("{prefix}_{old}_q\";CREATE TABLE zz_inj();--"),
        format!("{prefix}_notatimestamp_deadbeef"),
    ];
    let mut guard = FixtureGuard::new(url);
    for db in std::iter::once(&stale)
        .chain(std::iter::once(&fresh))
        .chain(keep.iter())
    {
        guard.register(db);
        sqlx::query(&format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            pg_barrier::quote_ident(db)
        ))
        .execute(&admin)
        .await
        .unwrap_or_else(|e| panic!("pre-drop fixture database {db:?}: {e}"));
        sqlx::query(&format!("CREATE DATABASE {}", pg_barrier::quote_ident(db)))
            .execute(&admin)
            .await
            .unwrap_or_else(|e| panic!("create fixture database {db:?}: {e}"));
    }
    assert!(
        !panic_after_create,
        "planted panic between CREATE and DROP (#7904)"
    );
    let swept = pg_barrier::sweep_stale_scratch_dbs(&admin, prefix, now).await;
    let exists = |db: String| {
        let admin = admin.clone();
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)",
            )
            .bind(db)
            .fetch_one(&admin)
            .await
            .expect("catalog probe")
        }
    };
    let stale_left = exists(stale.clone()).await;
    let fresh_left = exists(fresh.clone()).await;
    let mut dropped_lookalikes = Vec::new();
    for db in &keep {
        if !exists(db.clone()).await {
            dropped_lookalikes.push(db.clone());
        }
    }
    for db in std::iter::once(&stale)
        .chain(std::iter::once(&fresh))
        .chain(keep.iter())
    {
        sqlx::query(&format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            pg_barrier::quote_ident(db)
        ))
        .execute(&admin)
        .await
        .expect("drop fixture database");
    }
    let injected: bool = sqlx::query_scalar("SELECT to_regclass('public.zz_inj') IS NOT NULL")
        .fetch_one(&admin)
        .await
        .expect("injection probe");
    admin.close().await;
    let swept = swept.expect("sweep");
    assert_eq!(swept, vec![stale.clone()], "only the stale orphan is swept");
    assert!(!stale_left, "the stale orphan must be gone");
    assert!(
        fresh_left,
        "a fresh scratch database (a live run) must be kept"
    );
    assert!(
        dropped_lookalikes.is_empty(),
        "lookalike names must never be dropped: {dropped_lookalikes:?}"
    );
    assert!(!injected, "a catalog name must never be run as SQL");
}

async fn leftover_fixture_dbs(url: &str, prefix: &str) -> Vec<String> {
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(url)
        .await
        .expect("connect admin pool");
    let left: Vec<String> =
        sqlx::query_scalar("SELECT datname::text FROM pg_database WHERE starts_with(datname, $1)")
            .bind(prefix)
            .fetch_all(&admin)
            .await
            .expect("catalog listing");
    admin.close().await;
    left
}

/// #7904: a run that panics between the first CREATE and the DROP loop must leave
/// nothing behind, and two runs (concurrent or consecutive) must not collide.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "live postgres: AI_MEMORY_TEST_POSTGRES_URL (postgres-ignored tier)"]
async fn fixture_cycles_do_not_collide_and_panic_leaves_nothing_7904() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!(
            "skip: AI_MEMORY_TEST_POSTGRES_URL not set (fixture_cycles_do_not_collide_and_panic_leaves_nothing_7904)"
        );
        return;
    };
    let panic_prefix = run_prefix();
    let (u, pp) = (url.clone(), panic_prefix.clone());
    let joined = tokio::spawn(async move { sweep_cycle_4489(&u, &pp, true).await }).await;
    assert!(joined.is_err(), "the planted panic must unwind the cycle");
    let left = leftover_fixture_dbs(&url, &panic_prefix).await;
    assert!(
        left.is_empty(),
        "a panicking cycle must drop every fixture database: {left:?}"
    );
    let (pa, pb) = (run_prefix(), run_prefix());
    assert_ne!(pa, pb, "two runs must not share a fixture prefix");
    let (ua, ub) = (url.clone(), url.clone());
    let a = tokio::spawn(async move { sweep_cycle_4489(&ua, &pa, false).await });
    let b = tokio::spawn(async move { sweep_cycle_4489(&ub, &pb, false).await });
    let (ra, rb) = tokio::join!(a, b);
    assert!(ra.is_ok() && rb.is_ok(), "concurrent cycles must both pass");
}

#[test]
fn scratch_name_shape_is_exact_4489() {
    let p = "ai_memory_4336";
    let ok = pg_barrier::scratch_db_name(p, 1_790_000_000);
    assert_eq!(pg_barrier::parse_scratch_name(p, &ok), Some(1_790_000_000));
    for bad in [
        "ai_memory_4336_2",
        "ai_memory_4336_plus1",
        "ai_memory_4336_+1_deadbeef",
        "ai_memory_4336_1790000000_DEADBEEF",
        "ai_memory_4336_1790000000_deadbee",
        "ai_memory_4336_1790000000_deadbeef0",
        "ai_memory_4336_179000000_deadbeef",
        "ai_memory_4336_17900000000_deadbeef",
        "ai_memory_4336_1790000000_deadbeef_x",
        "ai_memory_4336_1790000000_dead;eef",
        "ai_memory_4336x_1790000000_deadbeef",
        "xai_memory_4336_1790000000_deadbeef",
    ] {
        assert_eq!(pg_barrier::parse_scratch_name(p, bad), None, "{bad}");
    }
    assert_eq!(pg_barrier::quote_ident("a\"b"), "\"a\"\"b\"");
}

/// #4489: the guard drops the scratch database on a panic unwind too.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "live postgres: AI_MEMORY_TEST_POSTGRES_URL (postgres-ignored tier)"]
async fn scratch_guard_drops_the_database_on_panic_4489() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!(
            "skip: AI_MEMORY_TEST_POSTGRES_URL not set (scratch_guard_drops_the_database_on_panic_4489)"
        );
        return;
    };
    let scratch = pg_barrier::ScratchDb::create(&url, "ai_memory_4489guard")
        .await
        .expect("create scratch database");
    let name = scratch.name().to_string();
    let joined = tokio::spawn(async move {
        let _guard = scratch;
        panic!("planted panic with the guard in scope");
    })
    .await;
    assert!(joined.is_err(), "the task must have panicked");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("connect admin pool");
    let left: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)")
            .bind(&name)
            .fetch_one(&admin)
            .await
            .expect("catalog probe");
    admin.close().await;
    assert!(
        !left,
        "the guard must drop the scratch database on a panic unwind"
    );
}
