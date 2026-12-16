// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// clippy allows (test scaffolding): pedantic lints with no behavioral impact.
// consolidated: promoted inner attribute to parent module
//! v1.0.0 #8677 — cross-build database safety, SQLite arm, end to end.
//!
//! Data-integrity contract: a database opened by one ai-memory build must
//! never become unreadable or silently altered for another build. Fleet nodes
//! enforce this with a local guard hook; end users have no such hook, so the
//! product itself must guarantee it. Three cases are proven here with real
//! files and the production opener (`ai_memory::db::open`):
//!
//! 1. an OLDER build opens a database written by a NEWER build: typed
//!    refusal naming both schema versions and the fix, file byte-identical
//!    (sha256 before and after), no snapshot or sidecar file created;
//! 2. the CURRENT build opens a database from the PREVIOUS release: it takes
//!    the pre-migration snapshot, migrates, and reopens cleanly;
//! 3. a SECOND build at the SAME schema version opens the database: a healthy
//!    store is byte-identical, and the only allowed change is the documented
//!    derived-state repair (#4078), which is also preceded by a snapshot.
//!
//! "An older binary" is modelled by the current opener against a database
//! stamped ahead of the ladder tip: the guard decision depends only on the
//! recorded stamp versus the ladder tip, never on which binary wrote the rows.
//! Every fixture lives under the worktree's `.local-runs/`, never the live DB.
//!
//! The Postgres twin is `tests/postgres_cross_build_db_compat_8677.rs`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ai_memory::db;
use ai_memory::storage::embed_skip::{TRIGGER_CLEAR_ON_CONTENT, TRIGGER_CLEAR_ON_EMBED};
use ai_memory::storage::migrations::{
    current_schema_version, pre_migration_backup_infix_for_tests,
};
use ai_memory::storage::schema_guard::{ENV_ALLOW_SCHEMA_AHEAD, schema_ahead_of};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;

/// Scratch root for every fixture, under the worktree's gitignored `.local-runs/`.
const FIXTURE_ROOT: &str = ".local-runs/issue-8677-cross-build";
const DB_FILE_NAME: &str = "ai-memory.db";
const SEED_ID: &str = "m-8677";
const SEED_CONTENT: &str = "durable text that must survive every cross-build open";
/// How far ahead of the ladder tip the "newer build" stamped the database.
const NEWER_BUILD_SCHEMA_LEAD: i64 = 3;
/// The previous-release schema shape reproduced by [`PREVIOUS_RELEASE_SHAPE`].
const PREVIOUS_RELEASE_SCHEMA: i64 = 96;
/// The two derived-state triggers the #4078 repair reinstalls (SSOT names).
const CLEAR_TRIGGERS: [&str; 2] = [TRIGGER_CLEAR_ON_CONTENT, TRIGGER_CLEAR_ON_EMBED];
/// Permission bits compared on the database and its snapshots.
const MODE_MASK: u32 = 0o777;
/// Source modes the snapshots must reproduce (invariant 2).
const OWNER_ONLY_MODE: u32 = 0o600;
const GROUP_READABLE_MODE: u32 = 0o640;
/// The derived cache row the repair clears and the snapshot must still hold.
const SEED_SKIP_SQL: &str = "INSERT INTO embed_skip \
    (memory_id, agent_id, key_fingerprint, reason, created_at) \
    VALUES ('m-8677', '', 'fp', 'oversize', '2026-01-01T00:00:00Z')";

/// Reverse the documented additive v97-v100 migrations so the file has the
/// exact v96 shape the previous release wrote (same reversal as
/// `tests/embed_skip_upgrade_4078.rs`), then stamp v96.
const PREVIOUS_RELEASE_SHAPE: &str = "
DROP TRIGGER agent_pubkey_history_projection_guard_insert;
DROP TRIGGER agent_pubkey_history_projection_guard_update;
DROP TABLE agent_pubkey_history;
DROP TABLE agent_pubkey_challenges;
DROP VIEW inbox_namespace_aliases;
DROP TABLE sync_peer_contact;
DROP INDEX idx_memories_title_ns;
CREATE UNIQUE INDEX idx_memories_title_ns ON memories(title, namespace);
DELETE FROM schema_version;
INSERT INTO schema_version(version) VALUES (96);
";

/// Serialises the process-wide `ENV_ALLOW_SCHEMA_AHEAD` reads.
fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn no_hatch() {
    // SAFETY: process-wide env mutation, serialised by `env_lock`.
    unsafe { std::env::remove_var(ENV_ALLOW_SCHEMA_AHEAD) };
}

fn fixture_dir() -> tempfile::TempDir {
    let root = std::env::current_dir().expect("cwd").join(FIXTURE_ROOT);
    std::fs::create_dir_all(&root).expect("create fixture root");
    tempfile::tempdir_in(&root).expect("tempdir under .local-runs")
}

fn sha256_hex(path: &Path) -> String {
    hex::encode(Sha256::digest(std::fs::read(path).expect("read db file")))
}

/// Names of every entry in the directory (database, sidecars, snapshots).
fn dir_listing(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir)
        .expect("read fixture dir")
        .map(|e| {
            e.expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect()
}

/// Pre-migration snapshots next to the database.
fn snapshots(dir: &Path) -> Vec<PathBuf> {
    let infix = pre_migration_backup_infix_for_tests();
    dir.read_dir()
        .expect("read fixture dir")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().contains(infix))
        })
        .collect()
}

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path).expect("stat").permissions().mode() & MODE_MASK
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

/// Digest of everything in the file except the named exclusions: the
/// `sqlite_master` rows (type, name, table, sql) minus excluded object names,
/// and every row of every table minus excluded tables.
fn state_digest(path: &Path, skip_objects: &[&str], skip_tables: &[&str]) -> String {
    let conn = db::open_unmigrated(path).expect("digest open");
    let mut hasher = Sha256::new();
    let mut objects: Vec<String> = conn
        .prepare("SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master")
        .unwrap()
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .filter(|(_, name, _, _)| !skip_objects.contains(&name.as_str()))
        .map(|(a, b, c, d)| format!("{a}|{b}|{c}|{d}"))
        .collect();
    objects.sort();
    hasher.update(objects.join("\n"));
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .filter(|t| !skip_tables.contains(&t.as_str()))
        .collect();
    let mut sorted_tables = tables;
    sorted_tables.sort();
    for table in sorted_tables {
        let mut stmt = conn.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
        let width = stmt.column_count();
        let mut rows: Vec<String> = stmt
            .query_map([], |r| {
                Ok((0..width)
                    .map(|i| format!("{:?}", r.get_ref(i).unwrap()))
                    .collect::<Vec<_>>()
                    .join(","))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        rows.sort();
        hasher.update(format!("\n#{table}\n{}", rows.join("\n")));
    }
    hex::encode(hasher.finalize())
}

fn seed(conn: &rusqlite::Connection) {
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, \
         confidence, source, metadata, access_count, created_at, updated_at) \
         VALUES (?1, 'long', 'ns', 't', ?2, '[]', 5, 1.0, 'api', '{}', 0, \
         '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
        rusqlite::params![SEED_ID, SEED_CONTENT],
    )
    .expect("seed row");
}

fn stamp(path: &Path, version: i64) {
    let conn = db::open_unmigrated(path).expect("stamp open");
    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute(
        "INSERT INTO schema_version (version) VALUES (?1)",
        rusqlite::params![version],
    )
    .unwrap();
}

fn stamp_of(path: &Path) -> i64 {
    let conn = db::open_unmigrated(path).expect("read stamp");
    conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_version",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

fn seeded_content(path: &Path) -> String {
    let conn = db::open_unmigrated(path).expect("read row");
    conn.query_row(
        "SELECT content FROM memories WHERE id = ?1",
        rusqlite::params![SEED_ID],
        |r| r.get(0),
    )
    .expect("seed row must survive")
}

/// A database written by the current build (tip schema, one durable row).
fn current_build_db(dir: &Path) -> PathBuf {
    let path = dir.join(DB_FILE_NAME);
    let conn = db::open(&path).expect("current build creates the database");
    seed(&conn);
    path
}

// ---------------------------------------------------------------- case 1

#[test]
fn older_build_refuses_newer_database_byte_identical_with_actionable_text_8677() {
    let _g = env_lock();
    no_hatch();
    let dir = fixture_dir();
    let path = current_build_db(dir.path());
    let ahead = current_schema_version() + NEWER_BUILD_SCHEMA_LEAD;
    stamp(&path, ahead);

    let hash_before = sha256_hex(&path);
    let listing_before = dir_listing(dir.path());

    let err = db::open(&path).expect_err("a newer database must be refused");
    let typed = schema_ahead_of(&err).expect("typed SchemaAheadOfBinary verdict");
    assert_eq!(typed.observed, ahead, "refusal names the database schema");
    assert_eq!(
        typed.supported,
        current_schema_version(),
        "refusal names the binary schema"
    );

    let msg = err.to_string();
    // The end-user sentence: who wrote it, what this binary supports, the fix.
    assert!(
        msg.contains(&format!(
            "This database was written by a newer ai-memory build (schema v{ahead})"
        )),
        "must say a newer build wrote the database and name its schema: {msg}"
    );
    assert!(
        msg.contains(&format!(
            "this binary (ai-memory {}) supports schema v{}",
            ai_memory::PKG_VERSION,
            current_schema_version()
        )),
        "must name this binary's version and supported schema: {msg}"
    );
    assert!(
        msg.contains("upgrade ai-memory to the build that wrote this database"),
        "must name the upgrade fix: {msg}"
    );
    assert!(
        msg.contains("open a backup copy with --db <copy>"),
        "must name the backup-copy fix: {msg}"
    );

    assert_eq!(
        sha256_hex(&path),
        hash_before,
        "a refused open must leave the database byte-identical (sha256)"
    );
    assert_eq!(
        dir_listing(dir.path()),
        listing_before,
        "a refused open must create no sidecar, journal or snapshot file"
    );
    assert_eq!(
        snapshots(dir.path()),
        Vec::<PathBuf>::new(),
        "a refused open must take no snapshot"
    );
}

// ---------------------------------------------------------------- case 2

#[test]
fn current_build_snapshots_then_migrates_previous_release_database_8677() {
    let _g = env_lock();
    no_hatch();
    let dir = fixture_dir();
    let path = current_build_db(dir.path());
    {
        let conn = db::open_unmigrated(&path).expect("shape open");
        conn.execute_batch(PREVIOUS_RELEASE_SHAPE)
            .expect("restore previous-release shape");
    }
    assert_eq!(stamp_of(&path), PREVIOUS_RELEASE_SCHEMA);
    assert_eq!(
        snapshots(dir.path()),
        Vec::<PathBuf>::new(),
        "fixture has no snapshot"
    );
    let previous_release_hash = sha256_hex(&path);
    set_mode(&path, GROUP_READABLE_MODE);

    // Upgrade.
    drop(db::open(&path).expect("current build migrates the previous release"));

    let snaps = snapshots(dir.path());
    assert_eq!(
        snaps.len(),
        1,
        "exactly one pre-migration snapshot: {snaps:?}"
    );
    let snap_name = snaps[0].file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        snap_name.contains(&format!(
            "v{PREVIOUS_RELEASE_SCHEMA}-to-v{}",
            current_schema_version()
        )),
        "snapshot names the from/to span: {snap_name}"
    );
    // The snapshot is taken after the bootstrap schema replay (#8680, a
    // separate defect), so it is NOT asserted to be table-for-table the
    // previous-release image. What it must hold is the old stamp and the
    // durable row, and it must be exactly as private as its source.
    assert_eq!(
        mode_of(&snaps[0]),
        GROUP_READABLE_MODE,
        "snapshot mode = source mode"
    );
    assert_eq!(stamp_of(&snaps[0]), PREVIOUS_RELEASE_SCHEMA);
    assert_eq!(seeded_content(&snaps[0]), SEED_CONTENT);
    assert_ne!(sha256_hex(&path), previous_release_hash, "live db migrated");

    // Migrated database: tip stamp, row intact.
    assert_eq!(stamp_of(&path), current_schema_version());
    assert_eq!(seeded_content(&path), SEED_CONTENT);

    // Reopen cleanly: no second snapshot, no change.
    let migrated_hash = sha256_hex(&path);
    drop(db::open(&path).expect("reopen after migration"));
    assert_eq!(
        snapshots(dir.path()).len(),
        1,
        "reopen takes no new snapshot"
    );
    assert_eq!(sha256_hex(&path), migrated_hash, "reopen is a no-op");
}

// ---------------------------------------------------------------- case 3

#[test]
fn second_build_same_schema_healthy_open_is_a_byte_identical_noop_8677() {
    let _g = env_lock();
    no_hatch();
    let dir = fixture_dir();
    let path = current_build_db(dir.path());
    let hash_before = sha256_hex(&path);
    let listing_before = dir_listing(dir.path());

    drop(db::open(&path).expect("second build opens a healthy same-version db"));

    assert_eq!(
        sha256_hex(&path),
        hash_before,
        "healthy open changes nothing"
    );
    assert_eq!(dir_listing(dir.path()), listing_before);
    assert_eq!(stamp_of(&path), current_schema_version());
}

#[test]
fn second_build_same_schema_only_repairs_derived_state_after_a_snapshot_8677() {
    let _g = env_lock();
    no_hatch();
    let dir = fixture_dir();
    let path = current_build_db(dir.path());
    set_mode(&path, OWNER_ONLY_MODE);
    {
        // The #4078 damage: an older build left the schema stamped at the tip
        // after dropping the derived-cache clear triggers.
        let conn = db::open_unmigrated(&path).expect("damage open");
        for trigger in CLEAR_TRIGGERS {
            conn.execute_batch(&format!("DROP TRIGGER {trigger}"))
                .unwrap();
        }
        conn.execute(SEED_SKIP_SQL, [])
            .expect("seed derived cache row");
    }
    let skip_rows = |p: &Path| -> i64 {
        db::open_unmigrated(p)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM embed_skip", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(skip_rows(&path), 1);
    // Everything except the two triggers and the derived cache.
    let digest_before = state_digest(&path, &CLEAR_TRIGGERS, &["embed_skip"]);
    let triggers = |p: &Path| -> i64 {
        db::open_unmigrated(p)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name IN (?1, ?2)",
                rusqlite::params![CLEAR_TRIGGERS[0], CLEAR_TRIGGERS[1]],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(triggers(&path), 0);

    drop(db::open(&path).expect("second build repairs derived state"));

    // The only change allowed: the documented derived-state repair.
    assert_eq!(triggers(&path), 2, "derived triggers reinstalled");
    assert_eq!(skip_rows(&path), 0, "derived cache cleared by the repair");
    assert_eq!(
        state_digest(&path, &CLEAR_TRIGGERS, &["embed_skip"]),
        digest_before,
        "the repair changes nothing but the triggers and the derived cache"
    );
    assert_eq!(stamp_of(&path), current_schema_version(), "stamp unchanged");
    assert_eq!(
        seeded_content(&path),
        SEED_CONTENT,
        "durable text unchanged"
    );

    // And the safety snapshot is still taken before that mutation.
    let snaps = snapshots(dir.path());
    assert_eq!(snaps.len(), 1, "one snapshot before the repair: {snaps:?}");
    let image = &snaps[0];
    let expected_infix = format!(
        "{}-v{cur}-to-v{cur}-",
        pre_migration_backup_infix_for_tests(),
        cur = current_schema_version()
    );
    let image_name = image.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        image_name.contains(&expected_infix),
        "same-version snapshot name carries {expected_infix}: {image_name}"
    );
    assert_eq!(
        mode_of(image),
        OWNER_ONLY_MODE,
        "snapshot mode = source mode"
    );
    assert_eq!(skip_rows(image), 1, "snapshot still holds the cache row");
    assert_eq!(triggers(image), 0, "snapshot predates the repair");
    assert_eq!(seeded_content(image), SEED_CONTENT);
}

// ---------------------------------------------------------------- GA Std 2 G-3

/// GA Std 2 gap G-3: invoke the real compiled `ai-memory` CLI binary across
/// `store`, `recall`, and `serve` against a schema-ahead SQLite database and
/// assert every subcommand exits non-zero with actionable stderr naming both
/// schema versions while leaving the DB file byte-identical (SHA-256) and
/// creating zero `-wal`, `-shm`, or snapshot sidecars.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn cli_binary_store_recall_serve_refuse_schema_ahead_byte_identical_std2() {
    let _g = env_lock();
    no_hatch();
    let db_dir = fixture_dir();
    let path = current_build_db(db_dir.path());
    let ahead = current_schema_version() + NEWER_BUILD_SCHEMA_LEAD;
    stamp(&path, ahead);

    let hash_before = sha256_hex(&path);
    let listing_before = dir_listing(db_dir.path());

    // Isolated scratch HOME / XDG / TMPDIR in a separate directory so
    // `dir_listing(db_dir.path())` inspects only the DB directory.
    let child_env_dir = fixture_dir();
    let home = child_env_dir.path().join("home");
    let xdg = child_env_dir.path().join("xdg");
    let tmp = child_env_dir.path().join("tmp");
    for d in [&home, &xdg, &tmp] {
        std::fs::create_dir_all(d).expect("mkdir child sandbox dir");
    }

    let cases: &[(&str, &[&str])] = &[
        (
            "store",
            &[
                "store",
                "--title",
                "std2-refused-write",
                "--content",
                "must never be written to a schema-ahead DB",
                "--namespace",
                "std2",
            ],
        ),
        ("recall", &["recall", "durable"]),
        ("serve", &["serve", "--port", "0"]),
    ];

    let cur_str = current_schema_version().to_string();
    let ahead_str = ahead.to_string();

    for (label, subargs) in cases {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_ai-memory"));
        cmd.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &home)
            .env("AI_MEMORY_EMBED_OFFLINE", "1")
            .env("XDG_CONFIG_HOME", &xdg)
            .env("TMPDIR", &tmp)
            .env("AI_MEMORY_NO_CONFIG", "1")
            .arg("--db")
            .arg(&path)
            .args(*subargs);
        let out = cmd.output().expect("spawn ai-memory CLI binary");
        assert!(
            !out.status.success(),
            "GA Std 2 G-3: `ai-memory {label}` must exit non-zero on schema-ahead DB (v{ahead} > v{cur_str})"
        );
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.contains(&ahead_str) && combined.contains(&cur_str),
            "GA Std 2 G-3: `ai-memory {label}` refusal must name both schema versions (v{ahead_str} and v{cur_str}); got:\n{combined}"
        );
        assert_eq!(
            sha256_hex(&path),
            hash_before,
            "GA Std 2 G-3: `ai-memory {label}` must leave schema-ahead DB byte-identical"
        );
        assert_eq!(
            dir_listing(db_dir.path()),
            listing_before,
            "GA Std 2 G-3: `ai-memory {label}` must create zero -wal/-shm/snapshot sidecars"
        );
    }
    assert_eq!(seeded_content(&path), SEED_CONTENT);
}

// ---------------------------------------------------------------- #9942 non-WAL

/// SQLite database file header offsets for file format write/read version
/// (1 = legacy rollback journal such as DELETE, 2 = WAL).
const SQLITE_HEADER_WRITE_VERSION_OFFSET: usize = 18;
const SQLITE_HEADER_READ_VERSION_OFFSET: usize = 19;
const SQLITE_FORMAT_ROLLBACK: u8 = 1;
const JOURNAL_MODE_PRAGMA: &str = "journal_mode";
const JOURNAL_MODE_DELETE: &str = "delete";

fn switch_to_delete_journal_mode(path: &Path) {
    let conn = db::open_unmigrated(path).expect("open_unmigrated to switch journal mode");
    let mode: String = conn
        .pragma_update_and_check(None, JOURNAL_MODE_PRAGMA, "DELETE", |row| row.get(0))
        .expect("switch fixture to DELETE journal mode");
    assert_eq!(mode.to_ascii_lowercase(), JOURNAL_MODE_DELETE);
}

fn read_journal_mode_readonly(path: &Path) -> String {
    let conn = db::open_read_only(path).expect("open_read_only to inspect journal_mode");
    conn.pragma_query_value(None, JOURNAL_MODE_PRAGMA, |row| row.get::<_, String>(0))
        .expect("query PRAGMA journal_mode")
        .to_ascii_lowercase()
}

/// #9942 (GA Std 2): a refused schema-ahead open MUST NOT switch a non-WAL
/// (`journal_mode=DELETE`) SQLite database to WAL or create `-wal`/`-shm`
/// sidecars before `resolve_schema_posture` / `assert_schema_not_ahead` runs.
#[test]
fn non_wal_schema_ahead_refusal_leaves_db_byte_identical_9942() {
    let _g = env_lock();
    no_hatch();
    let dir = fixture_dir();
    let path = current_build_db(dir.path());
    let ahead = current_schema_version() + NEWER_BUILD_SCHEMA_LEAD;
    stamp(&path, ahead);
    switch_to_delete_journal_mode(&path);

    // Pre-conditions: fixture is genuinely in DELETE journal mode with zero sidecars.
    assert_eq!(read_journal_mode_readonly(&path), JOURNAL_MODE_DELETE);
    let header_before = std::fs::read(&path).expect("read fixture bytes");
    assert_eq!(
        (
            header_before[SQLITE_HEADER_WRITE_VERSION_OFFSET],
            header_before[SQLITE_HEADER_READ_VERSION_OFFSET],
        ),
        (SQLITE_FORMAT_ROLLBACK, SQLITE_FORMAT_ROLLBACK),
        "#9942 pre-condition: fixture header must be rollback-journal format (1, 1)"
    );
    let hash_before = sha256_hex(&path);
    let listing_before = dir_listing(dir.path());

    // 1. `db::open` must refuse without flipping journal_mode or mutating header bytes.
    let open_err =
        db::open(&path).expect_err("#9942: db::open must refuse schema-ahead non-WAL DB");
    let open_typed = schema_ahead_of(&open_err).expect("typed SchemaAheadOfBinary from db::open");
    assert_eq!(open_typed.observed, ahead);
    assert_eq!(open_typed.supported, current_schema_version());
    assert_eq!(
        sha256_hex(&path),
        hash_before,
        "#9942: db::open refusal must leave non-WAL DB byte-identical"
    );
    assert_eq!(
        read_journal_mode_readonly(&path),
        JOURNAL_MODE_DELETE,
        "#9942: db::open refusal must not flip journal_mode from delete to wal"
    );
    assert_eq!(
        dir_listing(dir.path()),
        listing_before,
        "#9942: db::open refusal must create zero -wal/-shm/snapshot sidecars"
    );

    // 2. `db::open_armed` must enforce the exact same pre-guard invariant.
    let armed_err = db::open_armed(&path)
        .expect_err("#9942: db::open_armed must refuse schema-ahead non-WAL DB");
    let armed_typed =
        schema_ahead_of(&armed_err).expect("typed SchemaAheadOfBinary from db::open_armed");
    assert_eq!(armed_typed.observed, ahead);
    assert_eq!(armed_typed.supported, current_schema_version());
    assert_eq!(
        sha256_hex(&path),
        hash_before,
        "#9942: db::open_armed refusal must leave non-WAL DB byte-identical"
    );
    assert_eq!(
        read_journal_mode_readonly(&path),
        JOURNAL_MODE_DELETE,
        "#9942: db::open_armed refusal must not flip journal_mode from delete to wal"
    );
    assert_eq!(
        dir_listing(dir.path()),
        listing_before,
        "#9942: db::open_armed refusal must create zero -wal/-shm/snapshot sidecars"
    );

    let header_after = std::fs::read(&path).expect("read fixture bytes after refusals");
    assert_eq!(
        (
            header_after[SQLITE_HEADER_WRITE_VERSION_OFFSET],
            header_after[SQLITE_HEADER_READ_VERSION_OFFSET],
        ),
        (SQLITE_FORMAT_ROLLBACK, SQLITE_FORMAT_ROLLBACK),
        "#9942: SQLite header format bytes must stay rollback-journal (1, 1)"
    );
    assert_eq!(seeded_content(&path), SEED_CONTENT);
}
