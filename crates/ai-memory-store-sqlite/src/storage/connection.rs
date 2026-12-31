// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Connection setup for the SQLite substrate. v0.7.0 L0.5-3 extracted
//! `open` + the SQLCipher passphrase helper out of `src/db.rs` into
//! this sub-module. Pure refactor — semantics unchanged.

use anyhow::{Context, Result};
use rusqlite::Connection;
use std::path::Path;

use super::migrations::{SCHEMA, migrate};
use super::schema_guard::{BACKEND_SQLITE, SchemaBehindReadOnly, SchemaStamp};

mod pragmas_and_triggers;
pub mod synchronous;
pub use self::synchronous::sqlite_write_durability;
mod write_txn;

pub use self::pragmas_and_triggers::SQL_FN_RFC3339_EPOCH_MICROS;
use self::pragmas_and_triggers::{
    apply_check_constraint_triggers, register_valid_time_functions, scrub_open_error,
};
pub use self::synchronous::PRAGMA_SYNCHRONOUS;
pub use self::synchronous::{
    DEFAULT_DB_SYNCHRONOUS, DURABILITY_CLASS_LOCAL_ONLY, ENV_DB_SYNCHRONOUS, ResolvedSynchronous,
    SynchronousLevel, SynchronousSource, db_synchronous, live_synchronous, resolved_synchronous,
};
use self::write_txn::PRAGMA_BUSY_TIMEOUT;
pub use self::write_txn::{
    NoWaitWriteTxn, SQL_ROLLBACK, StoreBusyRefusal, WriteTxn, ensure_autocommit, in_write_txn,
    is_sqlite_busy_or_locked,
};
#[allow(unused_imports)]
pub use self::write_txn::{
    SQL_BEGIN_EXCLUSIVE, SQL_BEGIN_IMMEDIATE, SQL_COMMIT, SUCCESSION_ERR_STORE_BUSY,
};

/// Shared `anyhow` context for the valid-time UDF registration, referenced by
/// name at every open funnel (`open`, `open_read_only`, `open_unmigrated`)
/// rather than repeated as a literal — pm-v3.1 no-hardcoded-literals.
const MSG_REGISTER_VALID_TIME_FNS: &str = "register valid-time SQL functions";

/// Shared `anyhow` context when opening the SQLite connection fails,
/// referenced by name at every writer open funnel (`open_unmigrated`,
/// `open_armed`, `open`) — pm-v3.1 no-hardcoded-literals (#10083 M1).
const MSG_FAILED_OPEN_DB: &str = "failed to open database";

/// v1.0.0 #2445 — probe for the presence of the `schema_version` relation.
///
/// A missing relation is a genuinely FRESH database; a relation that is
/// present but unreadable is damage. Separating the two is what lets
/// [`probe_schema_stamp`] be tri-state instead of coercing every failure to
/// zero — see the [`super::schema_guard`] module docs for why that
/// distinction is load-bearing.
const SQL_SCHEMA_VERSION_TABLE_PRESENT: &str =
    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_version'";

/// v1.0.0 #2564 — STRUCTURAL corroboration that a database claiming version 0
/// is not actually fresh.
///
/// Reads as `1` only when `memories` holds at least one row AND carries the
/// `confidence` column, which the **v2** ladder arm adds
/// (`ALTER TABLE memories ADD COLUMN confidence …`). Both halves are load
/// bearing and neither can be dropped:
///
/// * the ROW test rules out a fresh install — `db::open` runs the bootstrap
///   DDL *before* `migrate` writes the first stamp, so between those two steps
///   a brand-new database legitimately has every table and a stamp of 0. What
///   it does not have is data;
/// * the COLUMN test rules out a legacy pre-v2 database mid-upgrade — that one
///   legitimately has rows AND a stamp of 0, and must keep migrating. It
///   cannot have `confidence`, because acquiring it IS the v2 step.
///
/// `pragma_table_info` is used rather than a `SELECT confidence …` probe so
/// the check never depends on statement-preparation error text, and the whole
/// query is one round trip against a table SQLite already has open.
///
/// Run ONLY after [`sqlite_table_present`] has proven `memories` exists.
/// SQLite resolves relation references at PREPARE time, so this statement
/// errors on a database with no `memories` — which is the ordinary fresh
/// case, not damage. The table-presence probe is what makes that case
/// structurally `Fresh`; a failure of THIS statement after the table has
/// been shown to exist is damage and must propagate (never `unwrap_or`
/// into [`SchemaStamp::Fresh`]).
const SQL_SCHEMA_STAMP_ZERO_IS_IMPOSSIBLE: &str = "SELECT EXISTS(SELECT 1 FROM memories LIMIT 1) \
     AND EXISTS(SELECT 1 FROM pragma_table_info('memories') WHERE name = 'confidence')";

/// Catalogue-only presence probe. Parameterised so [`sqlite_table_present`]
/// and the pre-migration snapshot gate name the same tables as data rather
/// than baking them into SQL. `sqlite_master` is always readable; a failure
/// here is I/O / lock / corruption, not "the table is absent".
const SQL_SQLITE_TABLE_PRESENT: &str =
    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1";

/// Context label for a failed zeroed-stamp corroboration probe (#2564).
/// Twin of `store::postgres::MSG_PROBE_SCHEMA_STAMP_CORROBORATION`.
const MSG_PROBE_SCHEMA_STAMP_CORROBORATION: &str =
    "probe whether a zero schema stamp is structurally impossible";
/// #1579 B7 — default `PRAGMA mmap_size` in bytes (256 MiB).
///
/// The P1 perf-audit PRAGMA A/B on the 100k-row corpus found
/// `mmap_size=256MB` the only across-the-board winner (15-30% on
/// large-corpus reads: list p50 137 ms → 101 ms, recall-FTS p50
/// 658 ms → 569 ms; `temp_store=MEMORY` was a wash and
/// `cache_size=64MB` a regression). Memory-mapped I/O lets SQLite read
/// pages straight from the OS page cache instead of `read(2)` copies;
/// the value is an address-space reservation cap, NOT an allocation,
/// so idle databases pay nothing.
///
/// Operator override ladder (resolved by
/// `AppConfig::resolve_storage()` at boot and seeded here via
/// [`set_db_mmap_size`]): `AI_MEMORY_DB_MMAP_SIZE` env >
/// `[storage].db_mmap_size_bytes` config > this compiled default.
/// `0` disables memory-mapped I/O entirely (the stock SQLite
/// semantics); negative / unparseable values fall through to the next
/// ladder layer.
pub use crate::models::config_defaults::DEFAULT_DB_MMAP_SIZE_BYTES;

/// Process-wide resolved `PRAGMA mmap_size`, seeded once at boot from
/// `AppConfig::resolve_storage()` (the `crate::quotas::QuotaDefaults`
/// OnceLock precedent — `open` is called deep in paths where no
/// `AppConfig` is in scope). Unseeded processes (unit tests, library
/// embedders that bypass the CLI boot path) fall through to
/// [`DEFAULT_DB_MMAP_SIZE_BYTES`].
static DB_MMAP_SIZE_BYTES: std::sync::OnceLock<i64> = std::sync::OnceLock::new();

/// Seed the process-wide mmap size for every subsequent [`open`].
/// Idempotent — first writer wins; later calls are no-ops (matches
/// `crate::quotas::set_quota_defaults`).
pub fn set_db_mmap_size(bytes: i64) {
    let _ = DB_MMAP_SIZE_BYTES.set(bytes);
}

/// Operator-set SQLCipher passphrase env var (`AI_MEMORY_DB_PASSPHRASE`).
///
/// Direct caller use leaks via `ps -E`. `--db-passphrase-file` does **not**
/// export this (#3213 / the #2905 env-leak class); it seeds
/// [`set_db_passphrase`] instead. Operators who want the env channel may
/// still set this themselves — that documented fallback is unchanged.
pub const ENV_DB_PASSPHRASE: &str = "AI_MEMORY_DB_PASSPHRASE";

/// Process-private SQLCipher passphrase seeded from `--db-passphrase-file`.
/// Never re-published to the environment (#3213).
///
/// Production: [`OnceLock`] first-writer-wins, never-clearable
/// (CONCURRENCY-16). Tests: [`RwLock<Option<String>>`] so a seeding
/// test cannot poison later store-open tests in the same process
/// (B11 / `coverage.yml` `--test-threads=1`). The S1 gate
/// [`refuse_at_rest_requested_without_sqlcipher`] is unchanged.
#[cfg(not(any(test, feature = "test-support")))]
static DB_PASSPHRASE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

#[cfg(any(test, feature = "test-support"))]
static DB_PASSPHRASE: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

/// Seed the process-private SQLCipher passphrase. First writer wins
/// (production [`OnceLock::set`], CONCURRENCY-16; tests keep the same
/// fail-closed second-seed error).
///
/// # Errors
///
/// A passphrase was already seeded this process (a second
/// `--db-passphrase-file` — fail-closed rather than silently swapping
/// the key).
pub fn set_db_passphrase(passphrase: String) -> Result<()> {
    #[cfg(not(any(test, feature = "test-support")))]
    {
        DB_PASSPHRASE.set(passphrase).map_err(|_| {
            anyhow::anyhow!("--db-passphrase-file: DB passphrase already set this process")
        })
    }
    #[cfg(any(test, feature = "test-support"))]
    {
        let mut slot = DB_PASSPHRASE
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner); // CONCURRENCY-18
        if slot.is_some() {
            anyhow::bail!("--db-passphrase-file: DB passphrase already set this process");
        }
        *slot = Some(passphrase);
        Ok(())
    }
}

/// The process-private SQLCipher passphrase, if `--db-passphrase-file`
/// seeded one. `None` when the file channel was not used (operators
/// may still set [`ENV_DB_PASSPHRASE`] themselves).
///
/// Returns an owned [`String`] (OWNERSHIP-03) so the `cfg(test)`
/// [`RwLock`] path does not need a `'static` borrow. The production
/// reader is [`apply_sqlcipher_key`]. Wave-1 S1 also reads this on the
/// default (non-`sqlcipher`) build so a passphrase request cannot
/// silently fall through to plaintext.
#[must_use]
pub fn db_passphrase() -> Option<String> {
    #[cfg(not(any(test, feature = "test-support")))]
    {
        DB_PASSPHRASE.get().cloned()
    }
    #[cfg(any(test, feature = "test-support"))]
    {
        DB_PASSPHRASE
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner) // CONCURRENCY-18
            .clone()
    }
}

/// B11 — clear the test-only passphrase slot. Production [`OnceLock`]
/// stays never-clearable (CONCURRENCY-16).
#[cfg(any(test, feature = "test-support"))]
fn reset_db_passphrase_for_tests() {
    *DB_PASSPHRASE
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None; // CONCURRENCY-18
}

/// B11 — RAII reset of the test-only passphrase slot (OWNERSHIP-24).
/// [`Self::enter`] clears any prior seed; [`Drop`] clears again so a
/// seeding test cannot poison later store-open tests in the same
/// process. Production has no equivalent: [`OnceLock`] is
/// never-clearable. Drop is infallible (OWNERSHIP-25).
///
/// # #3539 — reset is not exclusion
///
/// Clearing on enter and on drop bounds the seed to one test body but
/// excludes NO ONE: [`refuse_at_rest_requested_without_sqlcipher`] runs on
/// EVERY sqlite open and reads this same process-global slot, so any
/// concurrently-running lib test that opened a plain sqlite store inside a
/// live seed window took the sqlcipher refusal (`macos-fed,sqlite`,
/// 2026-09-08 — the #3517/#3523 defect class with the passphrase slot as the
/// process-global). [`Self::enter`] therefore now REQUIRES a borrow of
/// [`crate::test_support::PassphraseEnvIsolation`], the crate-wide passphrase
/// window: seeding the slot without holding the shared env mutex is no longer
/// expressible (ERRORS-09), and the readers enter the same window through
/// [`crate::test_support::no_passphrase_guard`].
#[cfg(any(test, feature = "test-support"))]
#[must_use = "dropping this guard resets the test passphrase slot"]
pub struct DbPassphraseGuard {
    _private: (),
}

#[cfg(any(test, feature = "test-support"))]
pub struct PassphraseEnvIsolation {
    _env: crate::test_support::EnvGuard,
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(any(test, feature = "test-support"))]
impl PassphraseEnvIsolation {
    pub fn enter() -> Self {
        let lock = crate::test_support::env_lock();
        let env = crate::test_support::EnvGuard::capture(ENV_DB_PASSPHRASE);
        env.unset();
        Self {
            _env: env,
            _lock: lock,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl DbPassphraseGuard {
    /// Clear the slot and hold it cleared until drop.
    ///
    /// `_iso` is unused at runtime: it is a compile-time WITNESS that the
    /// caller holds the crate-wide passphrase window, so no seeder can race a
    /// plain-sqlite open (#3539). Take the isolation ONCE per test body and
    /// pass it by reference — [`crate::test_support::env_lock`] is a
    /// `std::sync::Mutex` and is not re-entrant.
    pub fn enter(_iso: &PassphraseEnvIsolation) -> Self {
        reset_db_passphrase_for_tests();
        Self { _private: () }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for DbPassphraseGuard {
    fn drop(&mut self) {
        reset_db_passphrase_for_tests();
    }
}

/// Operator asked for whole-DB encryption: `--db-passphrase-file` or
/// [`ENV_DB_PASSPHRASE`] is non-empty.
#[must_use]
pub fn passphrase_requested() -> bool {
    if db_passphrase().is_some_and(|s| !s.is_empty()) {
        return true;
    }
    std::env::var(ENV_DB_PASSPHRASE)
        .map(|s| !s.is_empty())
        .unwrap_or(false)
}

/// Wave-1 S1 / Wave-2 B3 — singleton-sqlite fail-closed at-rest boot gate.
///
/// On a **non-sqlcipher** build, a passphrase (`--db-passphrase-file` /
/// [`ENV_DB_PASSPHRASE`]) means the operator asked for whole-DB SQLCipher
/// that this binary cannot honour. Refuse rather than silently persist
/// plaintext (ERRORS-09).
///
/// `AI_MEMORY_ENCRYPT_AT_REST` / `[encryption].at_rest` is **not** a
/// SQLCipher request: it engages app-level ChaCha20-Poly1305 content
/// encryption, which is correct on the default build (Wave-2 B3). The
/// original fail-open (passphrase → silent plaintext) stays closed.
/// No-op on a sqlcipher build (the sqlcipher [`apply_sqlcipher_key`] arm
/// already refuses a missing key).
pub fn refuse_at_rest_requested_without_sqlcipher() -> Result<()> {
    if crate::build_features::has_feature("sqlcipher") {
        return Ok(());
    }
    if passphrase_requested() {
        anyhow::bail!(
            "you asked for whole-db sqlcipher encryption but this binary has no sqlcipher — \
             build --features sqlcipher and provide a passphrase, or unset \
             AI_MEMORY_DB_PASSPHRASE / --db-passphrase-file"
        );
    }
    Ok(())
}

/// The effective `PRAGMA mmap_size` for this process.
fn db_mmap_size() -> i64 {
    *DB_MMAP_SIZE_BYTES
        .get()
        .unwrap_or(&DEFAULT_DB_MMAP_SIZE_BYTES)
}

/// v1.0.0 #2445 — read the recorded schema version WITHOUT coercing a failure
/// into "fresh".
///
/// # Errors
///
/// Propagates the probe / read failure. A read error is NOT the same as an
/// absent relation: coercing it to `0` would send a POPULATED database
/// through the entire v1 → tip ladder with the pre-migration safety snapshot
/// suppressed (it is gated on `version > 0`). See [`super::schema_guard`].
pub fn probe_schema_stamp(conn: &Connection) -> Result<SchemaStamp> {
    let present: i64 = conn
        .query_row(SQL_SCHEMA_VERSION_TABLE_PRESENT, [], |r| r.get(0))
        .context("probe for the schema_version relation")?;
    let version: i64 = if present == 0 {
        // The relation is absent. That is the ORDINARY fresh-database case —
        // but #2564 makes it the same question as an empty/zeroed relation,
        // because `DROP TABLE schema_version` and `DELETE FROM schema_version`
        // land the guard in exactly the same place. Fall through to the
        // structural corroboration below rather than short-circuiting.
        0
    } else {
        conn.query_row(super::migrations::SELECT_SCHEMA_VERSION_SQL, [], |r| {
            r.get(0)
        })
        .context("read the recorded schema version")?
    };
    if version >= 1 {
        return Ok(SchemaStamp::Known(version));
    }
    // v1.0.0 #2564 — a stamp of 0 (absent relation, empty relation, or an
    // inserted `0`) or a NEGATIVE stamp. Distinguish a genuinely FRESH
    // database from a POPULATED one whose stamp was destroyed; the latter is
    // the strictly-better-than-#2445 attack (silent full-ladder replay with the
    // pre-migration snapshot suppressed) and must fail closed.
    //
    // A negative stamp is illegal outright — no ladder writes one, so there is
    // no legitimate database to protect and no corroboration to seek.
    if version < 0 {
        return Ok(SchemaStamp::Zeroed(version));
    }
    // Table-presence is the legitimate "no corroboration" case (a truly
    // fresh database, or a partial-schema fixture). Distinguish it
    // STRUCTURALLY: ask `sqlite_master` first (that catalogue is always
    // there), and only then run the row/column test with `?`. A probe
    // that cannot answer returns Err, never Fresh — see
    // [`super::schema_guard`] (ERRORS-19). The previous `.unwrap_or(false)`
    // collapsed I/O, lock and corruption failures into Fresh, which is
    // exactly the fail-OPEN that would replay the ladder over live data.
    if !sqlite_table_present(conn, super::TABLE_MEMORIES)? {
        return Ok(SchemaStamp::Fresh);
    }
    let impossible: bool = conn
        .query_row(SQL_SCHEMA_STAMP_ZERO_IS_IMPOSSIBLE, [], |r| {
            r.get::<_, i64>(0).map(|n| n != 0)
        })
        .context(MSG_PROBE_SCHEMA_STAMP_CORROBORATION)?;
    if impossible {
        Ok(SchemaStamp::Zeroed(version))
    } else {
        Ok(SchemaStamp::Fresh)
    }
}

/// v1.0.0 #2564 — is `table` present in `sqlite_master`?
///
/// `true` / `false` only when the catalogue answered. A catalogue that
/// cannot be read is damage and must propagate: absence is a legitimate
/// no-op, unreadability is not.
///
/// # Errors
///
/// Propagates a genuine query failure. Does not coerce one into "absent".
pub fn sqlite_table_present(conn: &Connection, table: &str) -> Result<bool> {
    let present: i64 = conn
        .query_row(SQL_SQLITE_TABLE_PRESENT, [table], |r| r.get(0))
        .with_context(|| format!("probe for the {table} relation"))?;
    Ok(present != 0)
}

/// v1.0.0 #2445 — the shared downgrade guard for EVERY sqlite funnel that
/// opens a connection this process will WRITE through.
///
/// [`open`] applies it before any bootstrap DDL, and the handful of
/// production sites that construct a raw [`Connection`] outside this module
/// (the governance hook, `governance install-defaults`, `calibrate
/// confidence`, the webhook dispatcher) call it directly — `db::open` is the
/// funnel every INTERFACE crosses, but it is not the funnel every WRITE
/// crosses, and a guard that only covers the former is the #2488 lesson
/// waiting to repeat.
///
/// # Errors
///
/// [`super::schema_guard::SchemaAheadOfBinary`] when the database is newer
/// than this binary's ladder produces; v1.0.0 #2564
/// [`super::schema_guard::SchemaStampZeroed`] when the recorded version is
/// zero / negative / deleted on a database that provably holds durable rows;
/// or the probe failure when the recorded version cannot be read.
pub fn assert_schema_not_ahead(conn: &Connection, target: &str) -> Result<()> {
    resolve_schema_posture(conn, target).map(|_| ())
}

/// v1.0.0 #2445 — the guard's verdict, for the ONE caller that must act on the
/// difference between "permitted normally" and "permitted only by the hatch".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaPosture {
    /// `observed <= supported` — the ordinary steady-state / upgrade case.
    Normal,
    /// `observed > supported`, admitted ONLY because the operator hatch names
    /// this exact version. The database must be handed back EXACTLY as found.
    AheadButAuthorised,
}

/// v1.0.0 #2445 — evaluate the guard and report WHICH way it passed.
///
/// [`assert_schema_not_ahead`] is the ergonomic wrapper for call sites that
/// only need pass/fail. [`open`] needs the distinction: under the hatch it must
/// SKIP the bootstrap DDL, the ladder and the trigger install, because
/// replaying an older binary's `CREATE … IF NOT EXISTS` set over a newer
/// database is the #2424 class — the exact window the guard exists to close. A
/// hatch that re-opened it would be worse than no guard at all.
///
/// # Errors
///
/// [`super::schema_guard::SchemaAheadOfBinary`] when the database is newer than
/// this binary's ladder produces and no matching hatch is in force; v1.0.0
/// #2564 [`super::schema_guard::SchemaStampZeroed`] when the recorded version
/// is zero / negative / deleted on a database that provably holds durable rows
/// (the LOW-end twin — the hatch cannot authorise it); or the probe failure
/// when the recorded version cannot be read.
pub fn resolve_schema_posture(conn: &Connection, target: &str) -> Result<SchemaPosture> {
    // v1.0.0 #2564 — `operable_version`, never `version()`: a ZEROED stamp has
    // no operable version, and reading it as `0` is exactly the defect (a
    // populated database replaying the whole ladder with the safety snapshot
    // suppressed). The refusal is typed and propagates through `anyhow` to the
    // diagnostic verbs, the same shape as the #2445 schema-ahead refusal.
    let observed = probe_schema_stamp(conn)?.operable_version(BACKEND_SQLITE, target)?;
    let supported = super::migrations::current_schema_version();
    // v1.0.0 #2555 — a POISONED stamp (above `MAX_SCHEMA_VERSION`) is refused
    // with its own typed error BEFORE `evaluate`: it is a fabricated ledger,
    // not a downgrade the operator hatch could authorise, and it routes to the
    // repair verb instead of "run a newer binary".
    super::schema_guard::assert_schema_not_poisoned(observed, BACKEND_SQLITE, target)?;
    super::schema_guard::evaluate(observed, supported, BACKEND_SQLITE, target)?;
    Ok(if observed > supported {
        SchemaPosture::AheadButAuthorised
    } else {
        SchemaPosture::Normal
    })
}

/// Default `busy_timeout` (ms) applied before any schema probe or write so
/// ordinary lock contention retries instead of looking like database damage.
const DEFAULT_BUSY_TIMEOUT_MS: i64 = 5_000;

/// #9942 (GA Std 2) — connection-local pre-guard pragmas applied BEFORE
/// [`resolve_schema_posture`] / [`assert_schema_not_ahead`].
///
/// Sets `busy_timeout` only — zero header writes and zero `-wal`/`-shm`
/// sidecars — so a refused open leaves any non-WAL database byte-identical.
fn apply_pre_guard_pragmas(conn: &Connection) -> Result<()> {
    conn.pragma_update(None, PRAGMA_BUSY_TIMEOUT, DEFAULT_BUSY_TIMEOUT_MS)?;
    Ok(())
}

/// Shared writer pragma application for [`open`], [`open_armed`], and
/// [`open_unmigrated`] so the funnels never drift in connection posture.
///
/// Called AFTER the schema guard passes in [`open`] and [`open_armed`] so a
/// refused open never mutates a non-WAL database header (`#9942`).
fn apply_writer_pragmas(conn: &Connection) -> Result<()> {
    crate::storage::record_stop::ensure_live_schema_gate_registered();
    conn.pragma_update(None, "journal_mode", "WAL")?;
    // v1.0.0 #1961 (R23/R7) — resolved `PRAGMA synchronous`. Default
    // `NORMAL` (perf posture); `AI_MEMORY_DB_SYNCHRONOUS=FULL` upgrades to
    // power-loss durability. The `asi-hard` profile pins `FULL`.
    conn.pragma_update(None, PRAGMA_SYNCHRONOUS, db_synchronous())?;
    // #1579 B7 — memory-mapped I/O. See DEFAULT_DB_MMAP_SIZE_BYTES for
    // the P1 A/B evidence + override ladder.
    conn.pragma_update(None, "mmap_size", db_mmap_size())?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    Ok(())
}

/// v1.0.0 #2445 — open an EXISTING database WITHOUT applying the bootstrap
/// schema, the migration ladder, the CHECK triggers, or the downgrade guard.
///
/// This is the EGRESS / diagnostic funnel, and it GUARANTEES NO MIGRATION:
/// opening through it never changes the schema stamp, never writes a
/// pre-migration snapshot, and never appends lineage-watermark or
/// rollback-evidence state. `ai-memory backup` (and so the scheduled backup
/// timer, #4207) ALWAYS opens its source through it, so a newer binary on disk
/// cannot upgrade a live primary under a still-running older daemon, and a
/// schema-ahead or zeroed-stamp database (which [`open`] refuses) can still be
/// snapshotted: the North Star reads the memory TEXT as the source of truth
/// and the schema shape as a derived property of it. The other callers are
/// the diagnostic and repair verbs that must work on a database [`open`]
/// refuses: `doctor` schema-version repair, the `keys` registry prune, and the
/// background FTS integrity checker.
///
/// It is NOT a read-only connection: `VACUUM INTO` is refused under
/// `PRAGMA query_only = ON` (verified), so [`open_read_only`] cannot serve the
/// backup path. Callers MUST NOT use this funnel to write memory rows, and
/// since #10091 they cannot: the handle is never armed, so every insert,
/// update and delete of an attested table through it is refused before it
/// writes, with the exact reason
/// [`crate::storage::row_attest::sqlite::REFUSE_UNARMED_HANDLE`].
///
/// # Errors
///
/// Propagates connection-open failures, the SQLCipher unlock failure, any
/// PRAGMA failure, or a failure to install the refusal triggers.
/// #10830 (`DATA-P2-12`) — non-mutating connection-local pragmas for
/// [`open_unmigrated`]. Deliberately omits `PRAGMA journal_mode = WAL` so
/// opening a rollback-journal or read-only-posture database for `VACUUM INTO`
/// backup or diagnostics (`#4207`) NEVER writes the database header or creates
/// `-wal`/`-shm` sidecars.
fn apply_unmigrated_pragmas(conn: &Connection) -> Result<()> {
    crate::storage::record_stop::ensure_live_schema_gate_registered();
    conn.pragma_update(None, "mmap_size", db_mmap_size())?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    Ok(())
}

/// #10840 — Unix mode applied to newly created SQLite database files and WAL
/// sidecars (`-wal` / `-shm`) so unencrypted local databases are never created
/// world-readable (`0o644`).
#[cfg(unix)]
const SQLITE_PRIVATE_FILE_MODE: u32 = 0o600;

/// #10840 — atomically pre-create a non-existent file-backed SQLite database
/// with `0o600` permissions on Unix before `rusqlite::Connection::open` runs,
/// eliminating any brief `0o644` creation race window.
#[cfg(unix)]
fn precreate_sqlite_file_0600(path: &Path) {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw == ":memory:" || raw.starts_with("file:") {
        return;
    }
    let _ = ai_memory_security::models::fs_durability::open_new_private_io(path);
}

#[cfg(not(unix))]
fn precreate_sqlite_file_0600(_path: &Path) {}

/// #10840 — tighten `-wal` and `-shm` sidecar files created beside a SQLite
/// database to `0o600` on Unix whenever group/world permission bits are set.
#[cfg(unix)]
fn tighten_wal_sidecars_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw == ":memory:" || raw.starts_with("file:") {
        return;
    }
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = Path::new(&sidecar);
        if let Ok(meta) = std::fs::symlink_metadata(sidecar_path)
            && meta.file_type().is_file()
            && (meta.permissions().mode() & 0o077 != 0)
        {
            let _ = std::fs::set_permissions(
                sidecar_path,
                std::fs::Permissions::from_mode(SQLITE_PRIVATE_FILE_MODE),
            );
        }
    }
}

#[cfg(not(unix))]
fn tighten_wal_sidecars_0600(_path: &Path) {}

pub fn open_unmigrated(path: &Path) -> Result<Connection> {
    precreate_sqlite_file_0600(path);
    let conn = Connection::open(path)
        .map_err(|e| scrub_open_error(e, path))
        .context(MSG_FAILED_OPEN_DB)?;
    apply_sqlcipher_key(&conn)?;
    register_valid_time_functions(&conn).context(MSG_REGISTER_VALID_TIME_FNS)?;
    apply_pre_guard_pragmas(&conn)?;
    apply_unmigrated_pragmas(&conn)?;
    crate::storage::row_attest::sqlite::refuse_attested_writes(&conn)
        .context("row attestation refusal funnel (#10091)")?;
    Ok(test_trace_on_open(conn))
}

/// #10091 — the arming constructor for a writable connection that runs off
/// [`open`] (no bootstrap, no ladder): the webhook dispatcher, the governance
/// hook, the curator cycle, confidence calibration. It carries the same
/// funnels every [`open`] connection carries, so a write to an attested table
/// through it is attested by the session signer or refused with the exact
/// reason; no raw handle writes an attested table unseen.
///
/// # Errors
///
/// Propagates connection-open failures, the SQLCipher unlock failure, the
/// #2445 downgrade refusal (checked before anything is armed or written), or
/// the arm failure (fail closed: the caller gets no handle).
pub fn open_armed(path: &Path) -> Result<Connection> {
    precreate_sqlite_file_0600(path);
    let conn = Connection::open(path).context(MSG_FAILED_OPEN_DB)?;
    apply_sqlcipher_key(&conn)?;
    apply_pre_guard_pragmas(&conn)?;
    assert_schema_not_ahead(&conn, &path.display().to_string())?;
    apply_writer_pragmas(&conn)?;
    tighten_wal_sidecars_0600(path);
    arm_session_write_seal(&conn)?;
    Ok(conn)
}

// Test seam (#5243): lets a race test trace a connection that a function under
// test opens for itself (`mine`, `doctor --repair-schema-version`), where the
// test has no handle to arm it. A no-op unless a test armed it on this thread.
#[cfg(any(test, feature = "test-support"))]
thread_local! {
    pub static OPEN_TRACE_5084: std::cell::Cell<Option<fn(&str)>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn set_open_trace_5084(cb: Option<fn(&str)>) {
    OPEN_TRACE_5084.with(|c| c.set(cb));
}

#[cfg(any(test, feature = "test-support"))]
fn test_trace_on_open(mut conn: Connection) -> Connection {
    if let Some(cb) = OPEN_TRACE_5084.with(std::cell::Cell::get) {
        conn.trace(Some(cb));
    }
    conn
}

#[cfg(not(any(test, feature = "test-support")))]
#[inline]
fn test_trace_on_open(conn: Connection) -> Connection {
    conn
}

pub fn open(path: &Path) -> Result<Connection> {
    open_with_rollback_policy(path, true)
}

/// `#10830` (`STD5-P1-1`) — open the local SQLite sidecar on a PostgreSQL-backed
/// daemon WITHOUT running SQLite's open-time rollback-evidence check against
/// `head-anchor.log`. On a PG daemon, `PostgresStore::connect*` enforces
/// `AI_MEMORY_REQUIRE_ROLLBACK_CHECK=1` against PostgreSQL `signed_events`;
/// checking the empty local SQLite sidecar against the PG witness anchor log
/// would produce a false rollback refusal and brick every `asi-hard` PG daemon
/// restart.
///
/// # Errors
///
/// Propagates SQLite open, SQLCipher unlock, schema guard, migration, or
/// session-seal errors.
pub fn open_sidecar_skip_rollback_check(path: &Path) -> Result<Connection> {
    open_with_rollback_policy(path, false)
}

fn open_with_rollback_policy(path: &Path, run_rollback_check: bool) -> Result<Connection> {
    precreate_sqlite_file_0600(path);
    let conn = Connection::open(path)
        .map_err(|e| scrub_open_error(e, path))
        .context(MSG_FAILED_OPEN_DB)?;
    apply_sqlcipher_key(&conn)?;
    register_valid_time_functions(&conn).context(MSG_REGISTER_VALID_TIME_FNS)?;
    apply_pre_guard_pragmas(&conn)?;
    // v1.0.0 #2445 / #9942 — the DOWNGRADE guard, deliberately placed HERE:
    // after `apply_pre_guard_pragmas` (so `busy_timeout` is already in force
    // and ordinary write-lock contention is retried rather than misread as
    // damage) and BEFORE `apply_writer_pragmas` (`journal_mode=WAL`) and
    // `execute_batch(SCHEMA)`, so a refused open leaves any non-WAL database
    // byte-identical with zero `-wal`/`-shm` sidecars. Refusing inside
    // `migrate` alone — the issue's literal suggestion — would leave this
    // binary's `CREATE … IF NOT EXISTS` bootstrap set replaying over a NEWER
    // database first, which can resurrect a table or index the newer ladder
    // deliberately removed. #2424 proved bootstrap-vs-ladder shape
    // disagreement is a live class here.
    let posture = resolve_schema_posture(&conn, &crate::url_display::db_path_display(path))?;
    apply_writer_pragmas(&conn)?;
    tighten_wal_sidecars_0600(path);
    if posture == SchemaPosture::AheadButAuthorised {
        // The operator hatch authorised THIS database. Hand it back exactly as
        // found: no bootstrap replay, no ladder, no trigger install, and no
        // rollback-evidence check (that check APPENDS a signed evidence row,
        // and appending to `signed_events` — one of the very tables whose shape
        // is in question — is precisely what must not happen here). Skipping
        // the bootstrap is not an optimisation: replaying an older binary's
        // `CREATE … IF NOT EXISTS` set over a newer schema is the #2424 class,
        // so a hatch that ran it would re-open the window the guard closes.
        // #10012 — the write-seal funnel is connection-local (TEMP), so it is
        // armed here too: a hatch connection never writes unsealed.
        arm_session_write_seal(&conn)?;
        return Ok(conn);
    }
    conn.execute_batch(SCHEMA)
        .context("failed to initialize schema")?;
    migrate(&conn)?;
    // v1.0.0 #9082 / #9176 F6 — a restore armed a fresh sync_seq epoch for
    // this file, or a file copied back without `ai-memory restore` carries
    // another file's identity: re-mint the epoch so pullers rewalk it. The
    // open-time bind is record-stop exempt (#9176 B7), so an open completes
    // under record-stop.
    crate::storage::sync_seq::bind_at_open(&conn, path)
        .context("sync_seq open-time bind (#9082, #9176)")?;
    // v1.0.0 (#3172) — SCHEMA-masks-DATA-LOSS gate for APPEND-ONLY bootstrap
    // relations (`agent_lineage`), placed HERE in the open funnel rather than
    // inside `migrate`, and deliberately AFTER `execute_batch(SCHEMA)`. The
    // bug is steady-state: on a database already at `CURRENT_SCHEMA_VERSION`,
    // `migrate` early-returns before its tail, yet `execute_batch(SCHEMA)` just
    // re-created a DROPPED `agent_lineage` EMPTY — so a table-existence probe
    // (the #3113 core-relation gate) cannot see the loss and the gate must run
    // on EVERY open, not only on a version transition. A persisted high-water
    // mark makes an append-only regression unambiguous, so this FAILS CLOSED by
    // default (no empty-fixture brick risk — a never-observed relation has no
    // mark); `AI_MEMORY_ALLOW_LINEAGE_REGRESSION` is the explicit-intent
    // override. It reads `sqlite_master`/`COUNT(*)` and writes only the derived
    // watermark side table, so it can neither lose nor corrupt durable data.
    // `open_unmigrated` (backup egress, always) and `open_read_only` are exempt
    // for the same reason they skip `migrate`: a backup must always be
    // takeable and must never migrate, and a reader cannot issue the DDL/DML
    // this records.
    crate::storage::schema_integrity::enforce_lineage_watermarks(&conn)
        .context("agent_lineage schema-masked data-loss gate (#3172)")?;
    apply_check_constraint_triggers(&conn)
        .context("failed to apply R1-M2 CHECK-constraint triggers")?;
    crate::storage::migrations::ensure_w2e_schema_upgrades(&conn)
        .context("failed to apply Patch 5 W2E schema upgrades")?;
    crate::storage::migrations::ensure_pqc_prep_schema_upgrades(&conn)
        .context("failed to apply #10521 PQC prep schema upgrades")?;
    // v1.0.0 #1946 (A1) — OPEN-TIME rollback-evidence head check. `db::open`
    // is the funnel every interface BOOT (CLI per-command, HTTP daemon, MCP
    // stdio) crosses — but NOT every write: #2445 catalogued the production
    // sites that construct a raw `rusqlite::Connection` and write through it
    // (`src/cli/governance_check_action.rs`, `governance_install_defaults.rs`,
    // `commands/calibrate_confidence.rs`, `src/subscriptions.rs`), which this
    // check does not reach either. `open_read_only` is exempt (the writer's
    // open already checked).
    // DEFAULT: emit evidence + WARN and CONTINUE (no self-DOS on legit DR).
    // REQUIRE-MODE (`AI_MEMORY_REQUIRE_ROLLBACK_CHECK`): refuse the open. A
    // deployment with no enrolled witness key has no off-table anchor → the
    // check withholds (Unknown) and this is a silent no-op.
    if run_rollback_check {
        crate::governance::audit::enforce_rollback_check_at_open(&conn)
            .context("open-time rollback-evidence check")?;
    }
    // #10012 — a process with an installed stdio session signer arms EVERY
    // connection it opens with the write-seal funnel, so no memory-row write
    // reaches storage unsealed whichever connection a tool writes through.
    // Pin: `identity::session_signer::tests::every_later_db_open_seals_session_rows_10012`
    // opens its own connection through this function and is red without this
    // line (the stdio integration tests reach it only through the server's
    // own opens).
    arm_session_write_seal(&conn)?;
    Ok(test_trace_on_open(conn))
}

/// #10012 — install the stdio session-signer write-seal funnel on `conn`
/// when a signer is installed; a no-op otherwise.
fn arm_session_write_seal(conn: &Connection) -> Result<()> {
    // #10040 — the same connections carry the row-attestation funnel: every
    // insert, covered update, transition and delete of an attested table
    // writes its signed `row_attestations` row in the same statement, or
    // the statement aborts. Fails closed: an arm failure refuses the open.
    // Installed BEFORE the #10012 seal triggers: SQLite fires the most
    // recently created trigger first, so the seal check (the more specific
    // refusal for a tampered memory row) runs before the attestation.
    match crate::storage::row_attest::sqlite::install(conn)
        .context("row attestation funnel (#10040)")?
    {
        crate::storage::row_attest::sqlite::ArmState::Armed
        | crate::storage::row_attest::sqlite::ArmState::NoSigner
        | crate::storage::row_attest::sqlite::ArmState::Refusing => {}
    }
    match crate::storage::session_signer::install_write_seal_funnel(conn)
        .context("mcp session signer write-seal funnel (#10012)")?
    {
        crate::identity::session_signer::FunnelState::Installed
        | crate::identity::session_signer::FunnelState::NoSigner => Ok(()),
    }
}

/// #1580 — open a **read-only** connection to an already-initialized
/// database for the HTTP WAL read-pool.
///
/// Unlike [`open`], this does NOT run the bootstrap `SCHEMA`, the
/// migration ladder, or the CHECK-trigger install: a read-only
/// connection cannot issue DDL, and the writer that seeded the pool
/// has already brought the on-disk schema to `CURRENT_SCHEMA_VERSION`.
/// The connection is opened with `SQLITE_OPEN_READ_ONLY`, the same WAL
/// reader pragmas the writer uses (`busy_timeout`, `mmap_size`), and a
/// belt-and-suspenders `PRAGMA query_only = ON` so a stray write on a
/// pool connection surfaces as an error instead of racing the
/// dedicated writer's `BEGIN IMMEDIATE`.
///
/// WAL multi-reader correctness: SQLite permits any number of
/// concurrent read transactions on distinct connections to the same
/// WAL database; the `-wal`/`-shm` files were created by the writer's
/// [`open`] (the pool is always seeded after the writer opens), so a
/// same-process read-only connection attaches to the existing shared
/// memory cleanly.
///
/// # Errors
///
/// Propagates connection-open failures, the SQLCipher unlock failure
/// (when built with `--features sqlcipher` and the passphrase is wrong),
/// or any PRAGMA failure.
pub fn open_read_only(path: &Path) -> Result<Connection> {
    use rusqlite::OpenFlags;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = open_keyed(path, flags, "failed to open read-only database connection")?;
    conn.pragma_update(None, "busy_timeout", 5000)?;
    // #1579 B7 — mirror the writer's memory-mapped I/O budget so the
    // read-pool shares the OS page cache reservation.
    conn.pragma_update(None, "mmap_size", db_mmap_size())?;
    // v1.0.0 #3553 — mirror the writer's resolved `PRAGMA synchronous` too.
    // A reader never fsyncs, so the level is inert here — but WITHOUT it a
    // read-only connection reports SQLite's compiled default (`FULL` = 2),
    // and `doctor` (which opens through this funnel) would print
    // `synchronous=FULL` on a `NORMAL` deployment: the exact false green
    // #3553 exists to prevent. With the mirror, every connection this binary
    // opens answers the resolved level, so a live read is the funnel's
    // output on any of them.
    conn.pragma_update(None, PRAGMA_SYNCHRONOUS, db_synchronous())?;
    // Enforce read-only at the SQL layer (defense in depth on top of
    // SQLITE_OPEN_READ_ONLY): any INSERT/UPDATE/DELETE on a pool
    // connection is rejected rather than silently contending the writer.
    conn.pragma_update(None, "query_only", "ON")?;
    Ok(conn)
}

/// #3411 / #3434 — slug for a missing database on a read-only verb
/// (`boot`, `doctor`). `Connection::open` would CREATE the file and
/// [`open`] would then migrate it; these verbs are advertised
/// read-only and must refuse instead.
pub const MISSING_DATABASE_REFUSAL: &str =
    "database does not exist; refusing to create (read-only)";

/// Open an **existing** database read-only. A missing path is a
/// typed refusal — never a create-and-migrate (the `boot` / `doctor`
/// contract: ERRORS-01, the clap docs' "never changes a memory, the
/// schema or the file set").
///
/// # Errors
///
/// Returns [`MISSING_DATABASE_REFUSAL`] when `path` does not exist,
/// [`super::schema_guard::SchemaBehindReadOnly`] when the stamp is
/// strictly behind this binary (a writer would migrate; this verb
/// must not), plus every error [`open_read_only`] / the #2445/#2555/#2564
/// guards can produce.
pub fn open_existing_read_only(path: &Path) -> Result<Connection> {
    open_existing_guarded(path, ExistingAccess::ReadOnly)
}

/// #9175 — open an **existing** database read-write for ONE caller-owned row
/// append, never creating, migrating or re-stamping it: the writable twin of
/// [`open_existing_read_only`], through the same guard
/// ([`open_existing_guarded`]). Its one caller is the audited
/// inference-egress refusal that `doctor` records
/// (`crate::egress::refuse_inference_egress_audited_existing`).
///
/// It opens without `SQLITE_OPEN_CREATE`, so a missing path stays missing (no
/// file, no `-wal`/`-shm` sidecar), applies no bootstrap DDL, no ladder, no
/// trigger install and no writer pragma (`journal_mode` is left as found), and
/// writes no lineage watermark or rollback evidence. The only write on the
/// returned connection is the one the caller makes.
///
/// # Errors
///
/// [`MISSING_DATABASE_REFUSAL`] when `path` does not exist;
/// [`super::schema_guard::SchemaAheadOfBinary`] when the stamp is ahead of
/// this binary, with or without the operator hatch (an append under the hatch
/// would not hand the database back exactly as found);
/// [`super::schema_guard::SchemaBehindReadOnly`] when the stamp is behind (the
/// row shape belongs to the current schema); plus the #2555 / #2564 guard
/// refusals, the SQLCipher unlock failure and any open failure.
pub fn open_existing_unmigrated(path: &Path) -> Result<Connection> {
    open_existing_guarded(path, ExistingAccess::Append)
}

/// #9175 — what [`open_existing_guarded`] hands back once the guard passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExistingAccess {
    /// [`open_read_only`]: `query_only`, the `boot` / `doctor` read posture.
    ReadOnly,
    /// Read-write without create, for one caller-owned row append.
    Append,
}

/// Busy wait for the one-row append on [`open_existing_unmigrated`].
const EXISTING_APPEND_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// #3411 / #3434 / #9175 — the ONE guard for an existing database that a verb
/// must not create or migrate, shared by [`open_existing_read_only`] and
/// [`open_existing_unmigrated`]. In order: the missing-file refusal, the open,
/// the #2445 / #2555 / #2564 stamp guards, and the schema-behind refusal. It
/// writes nothing.
///
/// # Errors
///
/// See [`open_existing_read_only`] and [`open_existing_unmigrated`].
fn open_existing_guarded(path: &Path, access: ExistingAccess) -> Result<Connection> {
    match path.try_exists() {
        Ok(false) => anyhow::bail!(
            "{}: {}",
            MISSING_DATABASE_REFUSAL,
            crate::url_display::db_path_display(path)
        ),
        Ok(true) => {}
        Err(e) => anyhow::bail!(
            "cannot stat {}: {e}",
            crate::url_display::db_path_display(path)
        ),
    }
    // #7068 — guard against FIFO / special-file hang in read-only opens:
    // open with O_RDONLY | O_NONBLOCK (returns immediately on a reader-only
    // FIFO without blocking for a writer) and verify via fstat() on the opened
    // fd that the target is a regular file before handing the path to SQLite.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let probe = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| {
                anyhow::anyhow!(
                    "cannot open {} with O_NONBLOCK: {e}",
                    crate::url_display::db_path_display(path)
                )
            })?;
        let meta = probe.metadata().map_err(|e| {
            anyhow::anyhow!(
                "cannot fstat {}: {e}",
                crate::url_display::db_path_display(path)
            )
        })?;
        if !meta.file_type().is_file() {
            anyhow::bail!(
                "refusing to open non-regular database path {} (FIFO, socket, device, or directory)",
                crate::url_display::db_path_display(path)
            );
        }
    }
    let conn = match access {
        ExistingAccess::ReadOnly => open_read_only(path)?,
        ExistingAccess::Append => {
            use rusqlite::OpenFlags;
            let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            let conn = open_keyed(path, flags, "failed to open existing database for append")?;
            conn.busy_timeout(EXISTING_APPEND_BUSY_TIMEOUT)?;
            conn
        }
    };
    let target = crate::url_display::db_path_display(path);
    // Diagnose schema-ahead / poisoned / zeroed WITHOUT migrating so
    // boot/doctor keep the #2445/#2555/#2564 typed refusals.
    let posture = resolve_schema_posture(&conn, &target)?;
    let supported = super::migrations::current_schema_version();
    // #9175 — the hatch admits a newer database on the promise that it is
    // handed back EXACTLY as found; a read keeps that promise, an append does
    // not. Refuse with the same typed verdict the unhatched guard returns.
    if access == ExistingAccess::Append && posture == SchemaPosture::AheadButAuthorised {
        let observed = probe_schema_stamp(&conn)?.version();
        return Err(super::schema_guard::SchemaAheadOfBinary {
            observed,
            supported,
            backend: BACKEND_SQLITE,
            target: target.clone(),
            detail: super::schema_guard::render(observed, supported, BACKEND_SQLITE, &target),
        }
        .into());
    }
    // #3411 / #3434 — a stamp strictly BEHIND this binary used to be a
    // silent migrate (`db::open`). After the read-only funnel, the first
    // query against a missing column failed as raw rusqlite. Probe the
    // stamp and refuse with a typed error naming both versions + the
    // repair (the clause of `schema_behind_repair_clause`).
    let stamp = probe_schema_stamp(&conn)?;
    let observed = stamp.version();
    if observed < supported {
        return Err(SchemaBehindReadOnly::new(observed, BACKEND_SQLITE, &target).into());
    }
    Ok(conn)
}

/// #10830 (`DR-P1-4`) — open a private staged SQLite snapshot for
/// [`crate::storage::fts_integrity_check`] (`INSERT INTO memories_fts(memories_fts)
/// VALUES('integrity-check')`) WITHOUT `SQLITE_OPEN_CREATE`, WITHOUT writer
/// pragmas (`journal_mode = WAL`), and WITHOUT schema-behind refusal so older
/// valid backups can still be restored byte-identically while corrupted FTS5
/// shadow tables are refused before publishing.
///
/// # Errors
/// Propagates open, SQLCipher key, or valid-time registration failures.
pub fn open_staged_for_fts_integrity_check(path: &Path) -> Result<Connection> {
    use rusqlite::OpenFlags;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = open_keyed(
        path,
        flags,
        "failed to open staged SQLite snapshot for FTS5 integrity check",
    )?;
    conn.busy_timeout(EXISTING_APPEND_BUSY_TIMEOUT)?;
    Ok(conn)
}

/// #9175 — the ONE raw open behind [`open_read_only`] and
/// [`open_existing_unmigrated`]: open `path` with `flags` (these callers never
/// pass `SQLITE_OPEN_CREATE`), key it as the first operation, and register
/// the valid-time SQL functions.
fn open_keyed(
    path: &Path,
    flags: rusqlite::OpenFlags,
    context: &'static str,
) -> Result<Connection> {
    crate::storage::record_stop::ensure_live_schema_gate_registered();
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|e| scrub_open_error(e, path))
        .context(context)?;
    apply_sqlcipher_key(&conn)?;
    register_valid_time_functions(&conn).context(MSG_REGISTER_VALID_TIME_FNS)?;
    Ok(conn)
}

/// v0.6.0.0 — apply the SQLCipher passphrase (PRAGMA key) when the
/// `sqlcipher` cargo feature is built-in AND a passphrase has been
/// provided. Precedence: process-private state seeded by
/// `--db-passphrase-file` ([`db_passphrase`]) wins; [`ENV_DB_PASSPHRASE`]
/// is the documented operator-set fallback. The file channel does
/// **not** re-publish into the environment (#3213 / #2905 env-leak
/// class) so spawned children cannot inherit it.
///
/// When the `sqlcipher` feature is NOT enabled, refuse if the operator
/// asked for whole-DB encryption via a passphrase (Wave-1 S1 / Wave-2 B3)
/// — never silently persist plaintext while a passphrase is set.
/// `AI_MEMORY_ENCRYPT_AT_REST` is app-level ChaCha and is allowed here.
/// Tracing target and warning text for non-destructive SQLCipher legacy
/// double-quoted key fallback (#10830 STD1-P1-5).
#[cfg(feature = "sqlcipher")]
const T_SQLCIPHER: &str = "ai_memory::storage::connection";
#[cfg(feature = "sqlcipher")]
const M_SQLCIPHER_LEGACY_KEY: &str = "SQLCipher database unlocked using legacy double-quoted key format (#10830 STD1-P1-5); re-export or rekey to a canonical passphrase-keyed database for standard sqlcipher CLI interoperability";

#[cfg(feature = "sqlcipher")]
pub fn apply_sqlcipher_key(conn: &Connection) -> Result<()> {
    use ai_memory_security::zeroize::Zeroizing;

    // #6590 / #6581 (CodeQL rust/cleartext-logging) — the passphrase is
    // bound by `let … else`, never carried inside a `Result` that `?`
    // propagates: a `?` on a passphrase-bearing `Result` makes this
    // function's return value (and every error message a caller derives
    // from it) data-dependent on the secret.
    // STD1-P1-5 (#10830): reject unset, empty (""), and NUL-containing
    // passphrases before invoking `pragma_update`, and keep owned passphrase
    // buffers in `Zeroizing<String>` so they are wiped on every exit path.
    let Some(passphrase) = db_passphrase().or_else(|| std::env::var(ENV_DB_PASSPHRASE).ok()) else {
        // #962 typed envelope — fatal boot refusal.
        return Err(anyhow::Error::new(
            super::error::StorageError::SqlcipherMissingPassphrase,
        ));
    };
    let passphrase = Zeroizing::new(passphrase);
    if passphrase.is_empty() {
        return Err(anyhow::Error::new(
            super::error::StorageError::SqlcipherMissingPassphrase,
        ));
    }
    if passphrase.contains('\0') {
        anyhow::bail!("invalid SQLCipher passphrase: NUL byte is not allowed");
    }
    // PRAGMA key must be the FIRST operation on a new connection.
    // STD1-P1-5 (#10830): `rusqlite::Connection::pragma_update` formats string
    // values as a single-quoted SQL string literal (escaping internal single
    // quotes), not a bound SQL parameter; wrapping the value in `'...'`
    // beforehand double-quoted the key and broke standard SQLCipher CLI
    // interoperability. Discard any `rusqlite::Error` from `pragma_update` via
    // `map_err` so `SqlInputError.sql` (which embeds the formatted PRAGMA SQL)
    // can never leak the passphrase into logs or error chains.
    conn.pragma_update(None, "key", passphrase.as_str())
        .map_err(|_| anyhow::anyhow!("PRAGMA key failed (wrong passphrase or unencrypted DB?)"))?;
    let canonical_verify = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    });
    let canonical_err = match canonical_verify {
        Ok(_) => return Ok(()),
        Err(e) => e,
    };

    // Only attempt the non-destructive legacy double-quoted fallback when
    // canonical unlock failed specifically with `SQLITE_NOTADB` (never on
    // transient `SQLITE_BUSY` / `SQLITE_LOCKED` or I/O faults).
    let is_not_a_db = matches!(
        &canonical_err,
        rusqlite::Error::SqliteFailure(err, _) if err.code == rusqlite::ErrorCode::NotADatabase
    );
    if !is_not_a_db {
        return Err(canonical_err).context("SQLCipher unlock verification failed");
    }

    // Non-destructive fallback for existing DBs encrypted under the legacy
    // double-quoted key format (`format!("'{}'", passphrase.replace('\'', "''"))`).
    let legacy_escaped = Zeroizing::new(passphrase.replace('\'', "''"));
    let legacy_key = Zeroizing::new(format!("'{}'", legacy_escaped.as_str()));
    if conn.pragma_update(None, "key", legacy_key.as_str()).is_ok()
        && conn
            .query_row("SELECT count(*) FROM sqlite_master", [], |r| {
                r.get::<_, i64>(0)
            })
            .is_ok()
    {
        tracing::warn!(target: T_SQLCIPHER, "{M_SQLCIPHER_LEGACY_KEY}");
        return Ok(());
    }

    Err(anyhow::anyhow!(
        "SQLCipher unlock verification failed — wrong passphrase?"
    ))
}

#[cfg(not(feature = "sqlcipher"))]
pub fn apply_sqlcipher_key(_conn: &Connection) -> Result<()> {
    refuse_at_rest_requested_without_sqlcipher()
}

// ---------------------------------------------------------------------------
// L0.7-6 Tier E unit coverage. The `open` path is already exercised through
// every db-related integration test; these tests pin the idempotency probe
// for the R1-M2 CHECK trigger install and the sqlcipher no-op fall-through.
// ---------------------------------------------------------------------------
/// Open an unarmed file SQLite handle with a 5 s `busy_timeout` for
/// out-of-band lib tests (`#10091` / `#10408`).
#[cfg(any(test, feature = "test-support"))]
pub fn open_unarmed_for_test(path: &Path) -> Connection {
    const UNARMED_TEST_BUSY_TIMEOUT_MS: i64 = 5_000;
    let conn = open_raw_for_test(path).expect("open file database");
    conn.pragma_update(None, PRAGMA_BUSY_TIMEOUT, UNARMED_TEST_BUSY_TIMEOUT_MS)
        .expect("set busy_timeout");
    conn
}

#[cfg(test)]
mod connection_tests;

#[cfg(test)]
fn open_in_memory_for_test() -> rusqlite::Result<Connection> {
    Connection::open_in_memory()
}

#[cfg(any(test, feature = "test-support"))]
fn open_raw_for_test(path: &Path) -> rusqlite::Result<Connection> {
    Connection::open(path)
}
