// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// Security LOW-4 (#6106): one row per `rusqlite::Error` shape an open
/// can produce, plus a variant the match does not list. A credential-
/// bearing path never survives in `Display` or `Debug`.
#[test]
fn scrub_open_error_scrubs_every_variant_6106() {
    const CANARY: &str = "SCRUBX6106pw";
    const SHOWN: &str = "<redacted-db-path: '@' or '=' may delimit a credential>";
    /// The Display of a `SqliteFailure` whose message was dropped.
    const NO_MESSAGE: &str = "Error code 14: Unable to open the database file";
    let path_text = format!("/srv/svc:{CANARY}@db.example/mem.db");
    let path = Path::new(&path_text);
    let cant_open = || rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN);
    let nul = std::ffi::CString::new(format!("{path_text}\0x").into_bytes())
        .expect_err("an interior NUL is refused");
    let rows: Vec<(&str, rusqlite::Error, String)> = vec![
        (
            "SqliteFailure with the raw path",
            rusqlite::Error::SqliteFailure(
                cant_open(),
                Some(format!("unable to open database file: {path_text}")),
            ),
            format!("unable to open database file: {SHOWN}"),
        ),
        (
            "SqliteFailure with a message that only partly names it",
            rusqlite::Error::SqliteFailure(cant_open(), Some(format!("x {CANARY} y"))),
            NO_MESSAGE.to_string(),
        ),
        (
            "SqliteFailure without a message",
            rusqlite::Error::SqliteFailure(cant_open(), None),
            NO_MESSAGE.to_string(),
        ),
        (
            "InvalidPath",
            rusqlite::Error::InvalidPath(path.to_path_buf()),
            format!("Invalid path: {SHOWN}"),
        ),
        (
            "NulError",
            rusqlite::Error::NulError(nul),
            format!("Invalid path: {SHOWN}"),
        ),
        (
            "an unlisted variant that names the path",
            rusqlite::Error::InvalidParameterName(path_text.clone()),
            format!("Invalid path: {SHOWN}"),
        ),
        (
            "an unlisted variant that does not name the path",
            rusqlite::Error::QueryReturnedNoRows,
            "Query returned no rows".to_string(),
        ),
    ];
    for (name, err, want) in rows {
        let scrubbed = scrub_open_error(err, path);
        assert_eq!(scrubbed.to_string(), want, "{name}: Display");
        assert!(
            !format!("{scrubbed:?}").contains(CANARY),
            "{name}: Debug {scrubbed:?}"
        );
    }
    // A path the funnel shows as written keeps the error unchanged.
    let plain = Path::new("/var/lib/ai-memory/plain.db");
    let kept = scrub_open_error(rusqlite::Error::InvalidPath(plain.to_path_buf()), plain);
    assert_eq!(
        kept.to_string(),
        "Invalid path: /var/lib/ai-memory/plain.db"
    );
}

/// End to end through [`open`]: a NUL-bearing credential path is refused
/// without its bytes in the error chain.
#[test]
fn open_refusal_of_a_nul_path_carries_no_credential_6106() {
    const CANARY: &str = "NULX6106pw";
    let path_text = format!("svc:{CANARY}@db.example/mem\0.db");
    let err = open(Path::new(&path_text)).expect_err("a NUL path cannot open");
    assert!(!format!("{err:#}").contains(CANARY), "{err:#}");
    assert!(!format!("{err:?}").contains(CANARY), "{err:?}");
}

#[test]
fn valid_time_projection_accepts_sql_null_2266() {
    let conn = open_in_memory_for_test().expect("open in-memory database");
    register_valid_time_functions(&conn).expect("register valid-time functions");

    let projected: Option<i64> = conn
        .query_row("SELECT rfc3339_epoch_micros(NULL)", [], |row| row.get(0))
        .expect("SQL NULL must project to SQL NULL");

    assert_eq!(projected, None);
}

#[test]
fn read_only_connection_registers_valid_time_projection_2266() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("valid-time.sqlite3");
    let writer = open(&path).expect("create and migrate database");
    drop(writer);

    let reader = open_read_only(&path).expect("open read-only database");
    let (offset, null_value, malformed): (Option<i64>, Option<i64>, Option<i64>) = reader
        .query_row(
            "SELECT rfc3339_epoch_micros('2026-01-01T01:00:00+01:00'), \
                    rfc3339_epoch_micros(NULL), \
                    rfc3339_epoch_micros('not-rfc3339')",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("read-only connection must expose valid-time projection");

    assert_eq!(offset, Some(1_767_225_600_000_000));
    assert_eq!(null_value, None);
    assert_eq!(malformed, None);
}

#[test]
fn open_existing_read_only_refuses_missing_path_3411() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let missing = tmp.path().join("no-such.db");
    assert!(!missing.exists());
    let err = open_existing_read_only(&missing).expect_err("missing path must refuse");
    let msg = format!("{err:#}");
    assert!(
        msg.contains(MISSING_DATABASE_REFUSAL),
        "refusal must name the read-only contract: {msg}"
    );
    assert!(!missing.exists(), "must not create the missing file");
}

#[test]
fn open_existing_read_only_opens_a_migrated_file_3411() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("exists.db");
    drop(open(&path).expect("create"));
    let reader = open_existing_read_only(&path).expect("open existing");
    let query_only: i64 = reader
        .pragma_query_value(None, "query_only", |row| row.get(0))
        .expect("query_only");
    assert_ne!(query_only, 0, "existing open must stay query_only");
}

#[test]
fn open_existing_read_only_refuses_schema_behind_3411() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("behind.db");
    drop(open(&path).expect("create"));
    let supported = crate::storage::migrations::current_schema_version();
    let behind = supported - 1;
    {
        let conn = open_raw_for_test(&path).expect("raw reopen");
        conn.execute("DELETE FROM schema_version", [])
            .expect("clear stamp");
        conn.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            rusqlite::params![behind],
        )
        .expect("plant CURRENT-1");
    }
    let err = open_existing_read_only(&path).expect_err("behind stamp must refuse");
    let behind_err = crate::storage::schema_guard::schema_behind_read_only(&err)
        .expect("typed SCHEMA_BEHIND_READ_ONLY_REFUSAL");
    assert_eq!(behind_err.observed, behind);
    assert_eq!(behind_err.supported, supported);
    let msg = format!("{err:#}");
    assert!(
        msg.contains(crate::storage::schema_guard::SCHEMA_BEHIND_READ_ONLY_REFUSAL),
        "refusal must name the slug: {msg}"
    );
    assert!(
        msg.contains(&crate::storage::schema_guard::schema_behind_repair_clause(
            crate::storage::schema_guard::BACKEND_SQLITE
        )),
        "refusal must name the repair: {msg}"
    );
    let still: i64 = open_raw_for_test(&path)
        .expect("raw reopen after refusal")
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |r| r.get(0),
        )
        .expect("stamp readable");
    assert_eq!(still, behind, "read-only refusal must not migrate");
}

// ─── #9175 D-M1: open_existing_unmigrated, the writable twin ────────────

/// The sorted file names in `dir` (sidecars included).
fn listing_9175(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .map(|e| {
            e.expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// A migrated database in a fresh directory, re-stamped to `stamp` when
/// given, closed.
fn stamped_db_9175(stamp: Option<i64>) -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("append.db");
    drop(open(&path).expect("create"));
    if let Some(version) = stamp {
        let conn = open_raw_for_test(&path).expect("raw reopen");
        conn.execute("DELETE FROM schema_version", [])
            .expect("clear stamp");
        conn.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            rusqlite::params![version],
        )
        .expect("plant stamp");
    }
    (tmp, path)
}

/// Assert the refused open left the directory and the file bytes as found.
fn assert_untouched_9175(dir: &Path, path: &Path, bytes: &[u8], files: &[String]) {
    assert_eq!(
        std::fs::read(path).expect("re-read"),
        bytes,
        "bytes unchanged"
    );
    assert_eq!(
        listing_9175(dir),
        files,
        "no file or -wal/-shm sidecar created"
    );
}

#[test]
fn open_existing_unmigrated_refuses_missing_path_without_a_file_9175() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let missing = tmp.path().join("no-such.db");
    let err = open_existing_unmigrated(&missing).expect_err("missing path must refuse");
    assert_eq!(
        format!("{err:#}"),
        format!("{MISSING_DATABASE_REFUSAL}: {}", missing.display())
    );
    assert!(
        listing_9175(tmp.path()).is_empty(),
        "no database file and no -wal/-shm sidecar: {:?}",
        listing_9175(tmp.path())
    );
}

#[test]
fn open_existing_unmigrated_refuses_schema_ahead_9175() {
    crate::storage::schema_guard::with_hatch(None, || {
        let ahead = crate::storage::migrations::current_schema_version() + 1;
        let (tmp, path) = stamped_db_9175(Some(ahead));
        let (bytes, files) = (
            std::fs::read(&path).expect("read"),
            listing_9175(tmp.path()),
        );
        let err = open_existing_unmigrated(&path).expect_err("ahead stamp must refuse");
        let typed =
            crate::storage::schema_guard::schema_ahead_of(&err).expect("typed SchemaAheadOfBinary");
        assert_eq!(typed.observed, ahead);
        assert_eq!(
            format!("{err:#}"),
            crate::storage::schema_guard::render(
                ahead,
                crate::storage::migrations::current_schema_version(),
                BACKEND_SQLITE,
                &path.display().to_string()
            )
        );
        assert_untouched_9175(tmp.path(), &path, &bytes, &files);
    });
}

#[test]
fn open_existing_unmigrated_refuses_schema_ahead_under_the_hatch_9175() {
    let ahead = crate::storage::migrations::current_schema_version() + 1;
    let hatch = ahead.to_string();
    crate::storage::schema_guard::with_hatch(Some(&hatch), || {
        let (tmp, path) = stamped_db_9175(Some(ahead));
        let (bytes, files) = (
            std::fs::read(&path).expect("read"),
            listing_9175(tmp.path()),
        );
        // The read twin admits the hatched database; the append twin does not.
        drop(open_existing_read_only(&path).expect("hatch admits the read-only open"));
        let err = open_existing_unmigrated(&path).expect_err("hatched ahead must refuse");
        let typed =
            crate::storage::schema_guard::schema_ahead_of(&err).expect("typed SchemaAheadOfBinary");
        assert_eq!(typed.observed, ahead);
        assert_eq!(
            format!("{err:#}"),
            crate::storage::schema_guard::render(
                ahead,
                crate::storage::migrations::current_schema_version(),
                BACKEND_SQLITE,
                &path.display().to_string()
            )
        );
        assert_untouched_9175(tmp.path(), &path, &bytes, &files);
    });
}

#[test]
fn open_existing_unmigrated_refuses_schema_behind_9175() {
    crate::storage::schema_guard::with_hatch(None, || {
        let behind = crate::storage::migrations::current_schema_version() - 1;
        let (tmp, path) = stamped_db_9175(Some(behind));
        let (bytes, files) = (
            std::fs::read(&path).expect("read"),
            listing_9175(tmp.path()),
        );
        let err = open_existing_unmigrated(&path).expect_err("behind stamp must refuse");
        let typed = crate::storage::schema_guard::schema_behind_read_only(&err)
            .expect("typed SchemaBehindReadOnly");
        assert_eq!(typed.observed, behind);
        assert_eq!(
            format!("{err:#}"),
            SchemaBehindReadOnly::new(behind, BACKEND_SQLITE, &path.display().to_string()).detail
        );
        assert_untouched_9175(tmp.path(), &path, &bytes, &files);
    });
}

#[test]
fn open_existing_unmigrated_opens_a_current_file_writable_9175() {
    crate::storage::schema_guard::with_hatch(None, || {
        let (_tmp, path) = stamped_db_9175(None);
        let conn = open_existing_unmigrated(&path).expect("current stamp opens");
        let query_only: i64 = conn
            .pragma_query_value(None, "query_only", |row| row.get(0))
            .expect("query_only");
        assert_eq!(query_only, 0, "the append twin is writable");
        let stamp: i64 = conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .expect("stamp");
        assert_eq!(stamp, crate::storage::migrations::current_schema_version());
    });
}

#[test]
fn open_round_trip_creates_db_and_runs_migrations() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let conn = open(tmp.path()).expect("open initial");
    // schema_version table must exist and be populated.
    let v: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |r| r.get(0),
        )
        .expect("schema_version readable");
    assert!(v > 0, "expected positive schema version, got {v}");
}

#[test]
fn open_twice_is_idempotent_for_check_triggers() {
    // R1-M2 doc: re-running open() is a no-op for the trigger install
    // because the sentinel `memories_ck_tier_ins` short-circuits the
    // CREATE TRIGGER batch. This test exercises both branches: first
    // open installs triggers; second open hits the already-installed
    // probe and returns early without running CREATE TRIGGER.
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    // First open.
    let _conn1 = open(tmp.path()).expect("first open");
    // Second open against the same path.
    let conn2 = open(tmp.path()).expect("re-open idempotent");
    // Sentinel trigger must exist.
    let n: i64 = conn2
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master \
             WHERE type = 'trigger' AND name = 'memories_ck_tier_ins'",
            [],
            |r| r.get(0),
        )
        .expect("trigger query");
    assert_eq!(n, 1, "sentinel trigger must be installed exactly once");
}

#[test]
fn open_applies_wal_journal_mode() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let conn = open(tmp.path()).expect("open");
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .expect("journal_mode");
    assert_eq!(mode.to_lowercase(), "wal");
}

#[test]
fn open_applies_default_mmap_size() {
    // #1579 B7 — `open` must apply the compiled 256 MiB mmap
    // default when the process never seeded `set_db_mmap_size`
    // (the unit-test / library-embedder posture). The OnceLock is
    // process-global, but nothing in the test binary seeds it —
    // `daemon_runtime::run` is the only production writer — so the
    // fallback branch is the one under test.
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let conn = open(tmp.path()).expect("open");
    let mmap: i64 = conn
        .query_row("PRAGMA mmap_size", [], |r| r.get(0))
        .expect("mmap_size");
    assert_eq!(
        mmap, DEFAULT_DB_MMAP_SIZE_BYTES,
        "open() must apply the P1-proven 256 MiB mmap_size default"
    );
}

#[test]
fn db_synchronous_defaults_to_normal_when_unset() {
    // v1.0.0 #1961 — with no `AI_MEMORY_DB_SYNCHRONOUS` override the
    // compiled default is `NORMAL` (the #1579 B7 perf posture). The
    // test binary never sets the var, so this exercises the
    // fall-through arm; the FULL/EXTRA arms are exercised end-to-end
    // by the power-loss integration harness (which sets the env in a
    // dedicated child process, avoiding an in-process env race).
    assert_eq!(db_synchronous(), DEFAULT_DB_SYNCHRONOUS);
    assert_eq!(DEFAULT_DB_SYNCHRONOUS, "NORMAL");
}

/// v1.0.0 #3553 — the resolver's typed twin agrees with the string view
/// and names its provenance (the test binary never sets the env, so the
/// compiled-default rung is the one under test).
#[test]
fn resolved_synchronous_names_compiled_default_when_unset_3553() {
    let r = resolved_synchronous();
    assert_eq!(r.level.as_str(), db_synchronous());
    assert_eq!(r.level, SynchronousLevel::Normal);
    assert_eq!(r.source, SynchronousSource::CompiledDefault);
    assert_eq!(r.level.fsync_cadence(), "per-checkpoint");
    assert!(!r.level.meets_certified_floor());
}

/// v1.0.0 #3553 — token grammar / pragma numbering / certified floor,
/// pinned in one place so `security_profile::KNOBS`, `doctor` and the
/// posture row cannot disagree about what `FULL` means.
#[test]
fn synchronous_level_grammar_and_floor_3553() {
    for (token, level, n) in [
        ("off", SynchronousLevel::Off, 0),
        (" Normal ", SynchronousLevel::Normal, 1),
        ("FULL", SynchronousLevel::Full, 2),
        ("extra", SynchronousLevel::Extra, 3),
    ] {
        assert_eq!(
            SynchronousLevel::parse(token),
            Some(level),
            "token {token:?}"
        );
        assert_eq!(SynchronousLevel::from_pragma(n), Some(level), "pragma {n}");
        assert_eq!(level.to_string(), level.as_str());
    }
    assert_eq!(SynchronousLevel::parse("fulll"), None);
    assert_eq!(SynchronousLevel::parse(""), None);
    assert_eq!(SynchronousLevel::from_pragma(4), None);
    assert_eq!(SynchronousLevel::from_pragma(-1), None);
    assert!(SynchronousLevel::Full.meets_certified_floor());
    assert!(SynchronousLevel::Extra.meets_certified_floor());
    assert!(!SynchronousLevel::Normal.meets_certified_floor());
    assert!(!SynchronousLevel::Off.meets_certified_floor());
    assert_eq!(SynchronousLevel::Full.fsync_cadence(), "per-commit");
    assert_eq!(
        SynchronousLevel::Off.fsync_cadence(),
        "never (OS write-back only)"
    );
    assert!(
        SynchronousLevel::Normal
            .rpo_on_power_loss()
            .contains("last WAL checkpoint")
    );
    assert!(
        SynchronousLevel::Full
            .rpo_on_power_loss()
            .starts_with("none")
    );
}

/// v1.0.0 #3553 — the read-only funnel MIRRORS the resolved level. Before
/// this pin a read-only connection answered SQLite's compiled default
/// (`FULL` = 2) on a `NORMAL` process, so `doctor` — which opens through
/// `open_read_only` — would have attested `synchronous=FULL` for a store
/// with per-checkpoint fsync: the false green #3553 names. The unseeded
/// test process resolves `NORMAL`, so the reader must answer `1`.
#[test]
fn open_read_only_mirrors_resolved_synchronous_3553() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("ro-sync.db");
    drop(open(&path).expect("create"));
    let reader = open_read_only(&path).expect("open read-only");
    let live = live_synchronous(&reader).expect("live pragma");
    assert_eq!(live, resolved_synchronous().level);
    assert_eq!(live, SynchronousLevel::Normal);
    let writer = open(&path).expect("reopen writer");
    assert_eq!(live_synchronous(&writer).expect("writer pragma"), live);
}

#[test]
fn open_applies_resolved_synchronous_pragma() {
    // `open` must apply the resolved `PRAGMA synchronous`. Unseeded /
    // no-env → NORMAL (which SQLite reports as the integer 1).
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let conn = open(tmp.path()).expect("open");
    let sync: i64 = conn
        .query_row("PRAGMA synchronous", [], |r| r.get(0))
        .expect("synchronous");
    // 0=OFF, 1=NORMAL, 2=FULL, 3=EXTRA.
    assert_eq!(sync, 1, "default open() must apply synchronous=NORMAL");
}

#[test]
fn open_enables_foreign_keys() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let conn = open(tmp.path()).expect("open");
    let fk: i32 = conn
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .expect("foreign_keys");
    assert_eq!(fk, 1, "open() must enable foreign_keys");
}

/// Helper: confirm a named index is registered in `sqlite_master`.
fn index_present(conn: &Connection, name: &str) -> bool {
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
            rusqlite::params![name],
            |r| r.get(0),
        )
        .unwrap_or(0);
    n == 1
}

/// Helper: column existence on a table.
fn column_present(conn: &Connection, table: &str, column: &str) -> bool {
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = match conn.prepare(&sql) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let mut rows = stmt.query([]).expect("PRAGMA query");
    while let Some(row) = rows.next().expect("PRAGMA next") {
        let name: String = row.get(1).expect("col name");
        if name == column {
            return true;
        }
    }
    false
}

/// Regression for #797: a pre-v36 DB shape (no `atom_of` /
/// `atomised_into` / `source_uri` / `confidence_source` /
/// `mentioned_entity_id` columns on `memories`) must `open()`
/// cleanly. Before the fix, the bootstrap SCHEMA issued
/// `CREATE INDEX … ON memories(atom_of)` before `migrate` ran the
/// v36 ALTER, so SQLite refused with `no such column: atom_of`.
///
/// We synthesise the legacy shape by opening a fresh v42 DB, then
/// stripping the v36+ columns and re-stamping `schema_version = 34`.
/// Re-opening must drive the migration ladder forward to
/// `CURRENT_SCHEMA_VERSION` and re-attach every partial index the
/// bootstrap used to crash on.
#[test]
fn open_succeeds_on_legacy_pre_v36_memories_shape() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    {
        let conn = open(tmp.path()).expect("seed: fresh open");
        for ix in [
            "idx_memories_atom_of",
            "idx_memories_atomised_into",
            "idx_personas_by_entity",
            "idx_memories_source_uri",
            "idx_memories_confidence_source",
            "idx_memories_mentioned_entity",
        ] {
            conn.execute(&format!("DROP INDEX IF EXISTS {ix}"), [])
                .expect("drop index");
        }
        // #9176 F2: the v102 `memories_sync_seq_au` trigger names listed
        // columns; drop it before reshaping (the ladder re-run below
        // recreates it from the idempotent v102 tail).
        conn.execute_batch(crate::storage::sync_seq::SQL_DROP_SYNC_SEQ_TRIGGERS)
            .expect("drop sync_seq triggers");
        for col in [
            "mentioned_entity_id",
            "confidence_decayed_at",
            "confidence_signals",
            "confidence_source",
            "source_span",
            "source_uri",
            "citations",
            "persona_version",
            "entity_id",
            "atom_of",
            "atomised_into",
        ] {
            conn.execute(&format!("ALTER TABLE memories DROP COLUMN {col}"), [])
                .unwrap_or_else(|e| panic!("DROP COLUMN {col}: {e}"));
        }
        conn.execute("DROP TABLE IF EXISTS confidence_shadow_observations", [])
            .expect("drop shadow table");
        conn.execute("DROP TABLE IF EXISTS signed_events_dlq", [])
            .expect("drop dlq");
        conn.execute("DELETE FROM schema_version", [])
            .expect("clear version");
        conn.execute("INSERT INTO schema_version (version) VALUES (34)", [])
            .expect("stamp v34");
    }

    let conn = open(tmp.path()).expect("legacy-upgrade open must succeed");

    let v: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |r| r.get(0),
        )
        .expect("read schema_version");
    assert!(
        v >= 42,
        "migrate ladder must reach CURRENT_SCHEMA_VERSION; got {v}"
    );

    for col in [
        "atom_of",
        "atomised_into",
        "entity_id",
        "persona_version",
        "citations",
        "source_uri",
        "source_span",
        "confidence_source",
        "confidence_signals",
        "confidence_decayed_at",
        "mentioned_entity_id",
    ] {
        assert!(
            column_present(&conn, "memories", col),
            "memories.{col} must be ALTER-added by the migrate ladder"
        );
    }

    for ix in [
        "idx_memories_atom_of",
        "idx_memories_atomised_into",
        "idx_memories_source_uri",
        "idx_memories_confidence_source",
        "idx_memories_mentioned_entity",
        "idx_shadow_obs_namespace_source_observed",
    ] {
        assert!(
            index_present(&conn, ix),
            "index {ix} must exist after legacy upgrade"
        );
    }
}

/// Regression for #797: a v39/v40-era shadow table (no `source`
/// column) must also `open()` cleanly. Before the fix, the
/// bootstrap created `idx_shadow_obs_namespace_source_observed`
/// against the missing column.
#[test]
fn open_succeeds_on_legacy_pre_v41_shadow_shape() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    {
        let conn = open(tmp.path()).expect("seed: fresh open");
        conn.execute(
            "DROP INDEX IF EXISTS idx_shadow_obs_namespace_source_observed",
            [],
        )
        .expect("drop compound shadow index");
        conn.execute(
            "ALTER TABLE confidence_shadow_observations DROP COLUMN source",
            [],
        )
        .expect("drop shadow.source");
        conn.execute("DELETE FROM schema_version", [])
            .expect("clear version");
        conn.execute("INSERT INTO schema_version (version) VALUES (40)", [])
            .expect("stamp v40");
    }

    let conn = open(tmp.path()).expect("v40 legacy-upgrade open must succeed");
    assert!(
        column_present(&conn, "confidence_shadow_observations", "source"),
        "v41 migrate arm must ALTER-add shadow.source"
    );
    assert!(
        index_present(&conn, "idx_shadow_obs_namespace_source_observed"),
        "v41 compound shadow index must be re-attached"
    );
}

// -----------------------------------------------------------------
// v1.0.0 #3163 — `WriteTxn` unwind/commit-failure contract
// -----------------------------------------------------------------
