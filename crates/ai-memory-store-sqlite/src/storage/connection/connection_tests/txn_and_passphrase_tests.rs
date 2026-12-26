// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// A bare connection with one table, deliberately NOT the full schema —
/// these tests pin the transaction guard, not the substrate.
fn txn_test_conn() -> Connection {
    let conn = open_in_memory_for_test().expect("open in-memory");
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY)")
        .expect("create t");
    conn
}

fn row_count(conn: &Connection) -> i64 {
    conn.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
        .expect("count")
}

#[test]
fn write_txn_commit_persists_and_returns_to_autocommit() {
    let conn = txn_test_conn();
    let write_txn = WriteTxn::begin(&conn).expect("begin");
    assert!(
        !conn.is_autocommit(),
        "BEGIN IMMEDIATE must leave the connection inside a transaction"
    );
    conn.execute("INSERT INTO t (id) VALUES (1)", [])
        .expect("insert");
    write_txn.commit().expect("commit");
    assert!(conn.is_autocommit(), "COMMIT must restore autocommit");
    assert_eq!(row_count(&conn), 1, "committed row must survive");
}

#[test]
fn write_txn_explicit_rollback_discards_the_partial_write() {
    let conn = txn_test_conn();
    let write_txn = WriteTxn::begin(&conn).expect("begin");
    conn.execute("INSERT INTO t (id) VALUES (1)", [])
        .expect("insert");
    write_txn.rollback();
    assert!(conn.is_autocommit(), "ROLLBACK must restore autocommit");
    assert_eq!(row_count(&conn), 0, "rolled-back row must not be visible");
}

#[test]
fn write_txn_drop_without_commit_rolls_back() {
    let conn = txn_test_conn();
    {
        let _write_txn = WriteTxn::begin(&conn).expect("begin");
        conn.execute("INSERT INTO t (id) VALUES (1)", [])
            .expect("insert");
        // No commit — the guard falls out of scope here.
    }
    assert!(conn.is_autocommit(), "drop must end the transaction");
    assert_eq!(row_count(&conn), 0, "uncommitted row must not be visible");
}

/// THE #3163 regression: a PANIC between BEGIN and COMMIT must leave the
/// connection usable and the partial write invisible. Pre-fix the
/// hand-written `match result { Err(_) => ROLLBACK }` arms were skipped by
/// the unwind and the transaction stayed open forever.
#[test]
fn write_txn_rolls_back_on_panic_unwind_and_connection_stays_usable() {
    let conn = txn_test_conn();

    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _write_txn = WriteTxn::begin(&conn).expect("begin");
        conn.execute("INSERT INTO t (id) VALUES (1)", [])
            .expect("partial write");
        panic!("#3163: injected panic between BEGIN and COMMIT");
    }));
    assert!(unwound.is_err(), "the injected panic must have unwound");

    // (c) the connection is back in autocommit …
    assert!(
        conn.is_autocommit(),
        "#3163: an unwind must not leave the shared writer inside a transaction"
    );
    // (a) … the partial write is NOT visible …
    assert_eq!(
        row_count(&conn),
        0,
        "#3163: the partial write must have been rolled back by the guard"
    );
    // (b) … and the next write on the SAME connection succeeds.
    let write_txn = WriteTxn::begin(&conn).expect("#3163: next BEGIN must succeed");
    conn.execute("INSERT INTO t (id) VALUES (2)", [])
        .expect("post-unwind write");
    write_txn.commit().expect("post-unwind commit");
    assert_eq!(row_count(&conn), 1, "the post-unwind write must persist");
}

/// The #3163 addendum: the house pattern propagated a COMMIT failure with
/// `?` and NEVER rolled back, stranding the shared writer mid-transaction
/// so the next caller saw `is_autocommit() == false`, skipped its own
/// BEGIN, and silently joined the orphaned transaction.
///
/// A DEFERRED foreign-key violation is the deterministic injection: SQLite
/// reports the violation at COMMIT time with `SQLITE_CONSTRAINT` and
/// deliberately leaves the transaction OPEN, which is exactly the shape
/// the guard has to survive.
#[test]
fn write_txn_rolls_back_when_commit_itself_fails() {
    let conn = open_in_memory_for_test().expect("open in-memory");
    conn.execute_batch(
        "CREATE TABLE parent (id INTEGER PRIMARY KEY);\n\
         CREATE TABLE t (\n\
             id INTEGER PRIMARY KEY,\n\
             parent_id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED\n\
         );",
    )
    .expect("create schema");
    conn.execute_batch("PRAGMA foreign_keys = ON")
        .expect("enable FK enforcement");

    let write_txn = WriteTxn::begin(&conn).expect("begin");
    conn.execute("INSERT INTO t (id, parent_id) VALUES (1, 999)", [])
        .expect("deferred FK violation is accepted until COMMIT");
    let err = write_txn
        .commit()
        .expect_err("COMMIT must fail on the deferred FK violation");
    assert!(
        format!("{err}")
            .to_ascii_lowercase()
            .contains("foreign key"),
        "expected a foreign-key COMMIT failure, got: {err}"
    );

    // The guard's drop ran on the `?`-return out of `commit()`.
    assert!(
        conn.is_autocommit(),
        "#3163 addendum: a FAILED COMMIT must not strand the writer inside \
         a transaction"
    );
    assert_eq!(row_count(&conn), 0, "the violating row must not survive");

    // And the next write on the same connection succeeds — the exact
    // property the addendum says was broken.
    conn.execute("INSERT INTO parent (id) VALUES (999)", [])
        .expect("next write must succeed");
    let write_txn = WriteTxn::begin(&conn).expect("next BEGIN must succeed");
    conn.execute("INSERT INTO t (id, parent_id) VALUES (2, 999)", [])
        .expect("insert");
    write_txn.commit().expect("second commit must succeed");
    assert_eq!(row_count(&conn), 1, "the post-failure write must persist");
}

/// `busy_timeout` (ms) the #8707 `NoWaitWriteTxn` tests give a connection,
/// so a restore is distinguishable from the zero the probe sets.
const NOWAIT_TEST_BUSY_TIMEOUT_MS: i64 = 5_000;
/// A no-wait BEGIN that found the lock held must return well inside
/// the connection's own `busy_timeout` (it must not have waited).
const NOWAIT_TEST_RETURN_CEILING: std::time::Duration = std::time::Duration::from_secs(2);
/// SQLite's text for a BEGIN issued inside an open transaction.
const MSG_NESTED_BEGIN: &str = "cannot start a transaction within a transaction";

/// A file database (two connections can contend for its write lock) with
/// the `txn_test_conn` table and a known `busy_timeout`.
fn nowait_test_conn(path: &Path) -> Connection {
    let conn = open_unarmed_for_test(path);
    conn.execute_batch("CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY)")
        .expect("create t");
    conn
}

fn busy_timeout_ms(conn: &Connection) -> i64 {
    conn.pragma_query_value(None, PRAGMA_BUSY_TIMEOUT, |r| r.get(0))
        .expect("read busy_timeout")
}

#[test]
fn nowait_write_txn_commit_persists_and_restores_busy_timeout_8707() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let conn = nowait_test_conn(&tmp.path().join("nowait.db"));
    let probe = NoWaitWriteTxn::try_begin(&conn)
        .expect("try_begin")
        .expect("nothing holds the lock");
    assert!(!conn.is_autocommit(), "the guard holds an open transaction");
    assert_eq!(busy_timeout_ms(&conn), NOWAIT_TEST_BUSY_TIMEOUT_MS);
    conn.execute("INSERT INTO t (id) VALUES (1)", [])
        .expect("insert");
    probe.commit().expect("commit");
    assert!(conn.is_autocommit(), "COMMIT must restore autocommit");
    assert_eq!(row_count(&conn), 1, "committed row must survive");
}

/// Code F1 (#8707): a panic inside the guarded scope rolls back, leaves
/// the connection in autocommit and keeps the restored busy_timeout.
#[test]
fn nowait_write_txn_rolls_back_on_panic_unwind_8707() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let conn = nowait_test_conn(&tmp.path().join("nowait.db"));
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _probe = NoWaitWriteTxn::try_begin(&conn)
            .expect("try_begin")
            .expect("nothing holds the lock");
        conn.execute("INSERT INTO t (id) VALUES (1)", [])
            .expect("partial write");
        panic!("#8707: injected panic inside the no-wait transaction");
    }));
    assert!(unwound.is_err(), "the injected panic must have unwound");
    assert!(conn.is_autocommit(), "the unwind left the transaction open");
    assert_eq!(row_count(&conn), 0, "the partial write survived the unwind");
    assert_eq!(busy_timeout_ms(&conn), NOWAIT_TEST_BUSY_TIMEOUT_MS);
}

/// Another connection holds the write lock: `Ok(None)` at once, nothing
/// opened on the prober, busy_timeout restored.
#[test]
fn nowait_write_txn_is_none_while_another_connection_writes_8707() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("nowait.db");
    let holder = nowait_test_conn(&path);
    let prober = nowait_test_conn(&path);
    let held = WriteTxn::begin(&holder).expect("holder BEGIN IMMEDIATE");
    let started = std::time::Instant::now();
    let probe = NoWaitWriteTxn::try_begin(&prober).expect("busy is not an error");
    let elapsed = started.elapsed();
    assert!(probe.is_none(), "the lock is held by another connection");
    assert!(elapsed < NOWAIT_TEST_RETURN_CEILING, "waited {elapsed:?}");
    assert!(prober.is_autocommit(), "a refused BEGIN opened nothing");
    assert_eq!(busy_timeout_ms(&prober), NOWAIT_TEST_BUSY_TIMEOUT_MS);
    held.rollback();
}

/// Code F4 (#8707): a BEGIN failure other than BUSY / LOCKED (here a
/// nested BEGIN) is `Err` with SQLite's exact text, constructs no guard,
/// leaves the outer transaction alone and restores busy_timeout.
#[test]
fn nowait_write_txn_nested_begin_is_err_and_restores_busy_timeout_8707() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let conn = nowait_test_conn(&tmp.path().join("nowait.db"));
    let outer = WriteTxn::begin(&conn).expect("outer BEGIN");
    let error = NoWaitWriteTxn::try_begin(&conn).map_or_else(
        |e| e.to_string(),
        |guard| format!("unexpected Ok(is_some={})", guard.is_some()),
    );
    assert_eq!(error, MSG_NESTED_BEGIN);
    assert!(
        !conn.is_autocommit(),
        "the outer transaction must stay open"
    );
    assert_eq!(busy_timeout_ms(&conn), NOWAIT_TEST_BUSY_TIMEOUT_MS);
    outer.rollback();
    assert!(conn.is_autocommit());
}

#[test]
fn ensure_autocommit_is_a_no_op_on_a_clean_connection() {
    let conn = txn_test_conn();
    assert!(
        !ensure_autocommit(&conn).expect("clean sweep"),
        "a connection already in autocommit must report nothing to do"
    );
    assert!(conn.is_autocommit());
}

/// The mutex-boundary sweep must clear a transaction the substrate did NOT
/// open through [`WriteTxn`] — a future call site, or code this crate does
/// not own. This is the defense-in-depth half of #3163.
#[test]
fn ensure_autocommit_rolls_back_an_unguarded_transaction() {
    let conn = txn_test_conn();
    conn.execute_batch(SQL_BEGIN_IMMEDIATE)
        .expect("raw BEGIN, deliberately unguarded");
    conn.execute("INSERT INTO t (id) VALUES (1)", [])
        .expect("partial write");

    assert!(
        ensure_autocommit(&conn).expect("sweep must succeed"),
        "the sweep must REPORT that it found and rolled back a transaction"
    );
    assert!(conn.is_autocommit(), "the connection must be usable again");
    assert_eq!(
        row_count(&conn),
        0,
        "the unguarded write must be rolled back"
    );
}

/// Structural pin (#3211 Fable gate): after #3115 landed `delete` /
/// `archive_by_ids` with raw `execute_batch(SQL_BEGIN_IMMEDIATE)`, the
/// "zero raw BEGINs outside connection.rs" claim was already false at
/// the tip. Allow-list `connection.rs` (the primitive), `cli/backup.rs`
/// (self-terminating exclusive-lock probe), and `handlers/transport.rs`
/// (`db_op` sweep tests that *must* open an unguarded BEGIN).
#[test]
fn no_raw_sql_begin_immediate_outside_allowlisted_sites_3163() {
    let ws_root = crate::workspace_paths::workspace_root();
    let src_roots = crate::workspace_paths::workspace_source_roots(&ws_root);
    assert!(
        !src_roots.is_empty(),
        "#3163: workspace_source_roots must not be empty"
    );
    let allow = [
        "storage/connection.rs",
        "storage/connection/write_txn.rs",
        "storage/connection/connection_tests/txn_and_passphrase_tests.rs",
        "cli/backup.rs",
        "transport.rs",
    ];
    let mut hits = Vec::new();
    let mut scanned = 0_usize;
    let mut allow_matches: std::collections::BTreeMap<&'static str, Vec<String>> =
        std::collections::BTreeMap::new();
    fn walk(
        dir: &std::path::Path,
        ws_root: &std::path::Path,
        src_root: &std::path::Path,
        allow: &[&'static str],
        hits: &mut Vec<String>,
        scanned: &mut usize,
        allow_matches: &mut std::collections::BTreeMap<&'static str, Vec<String>>,
    ) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for ent in rd.flatten() {
            let path = ent.path();
            if path.is_dir() {
                walk(
                    &path,
                    ws_root,
                    src_root,
                    allow,
                    hits,
                    scanned,
                    allow_matches,
                );
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            *scanned += 1;
            let rel = path
                .strip_prefix(src_root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let repo_rel = path
                .strip_prefix(ws_root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| rel.clone());
            if let Some(&allowed) = allow.iter().find(|a| rel == **a) {
                allow_matches.entry(allowed).or_default().push(repo_rel);
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            for (i, line) in text.lines().enumerate() {
                if line.contains("execute_batch")
                    && (line.contains("SQL_BEGIN_IMMEDIATE")
                        || line.contains("SQL_BEGIN_EXCLUSIVE"))
                {
                    hits.push(format!("{repo_rel}:{}:{line}", i + 1));
                }
            }
        }
    }
    for src_root in &src_roots {
        walk(
            src_root,
            &ws_root,
            src_root,
            &allow,
            &mut hits,
            &mut scanned,
            &mut allow_matches,
        );
    }
    assert!(
        scanned > 100,
        "#3163: expected >100 scanned .rs files, got {scanned}"
    );
    for (allowed, matched_paths) in &allow_matches {
        assert!(
            matched_paths.len() <= 1,
            "#3163: allowlisted entry `{allowed}` matched multiple workspace files \
             (would silently widen raw SQL_BEGIN_* allowlist): {matched_paths:?}"
        );
    }
    assert!(
        hits.is_empty(),
        "raw execute_batch(SQL_BEGIN_*) outside allow-listed sites (#3163):\n{}",
        hits.join("\n")
    );
    // #5461: the DEFERRED verb constant was removed by #5084, so the walk
    // above can no longer match it. The primitive file is allow-listed, so
    // pin its absence directly across EVERY matching source root; the needle
    // is split so this test does not match itself.
    let needle = ["SQL_BEGIN_", "DEFERRED"].concat();
    for rel in ["storage/connection.rs", "storage/connection/write_txn.rs"] {
        let matches = crate::workspace_paths::find_all_workspace_src_files(&ws_root, rel);
        assert!(
            !matches.is_empty(),
            "#5461: expected at least one `{rel}` under workspace source roots"
        );
        for path in matches {
            let own = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            assert!(
                !own.contains(&needle),
                "{needle} in {} was removed by #5084; re-introducing a DEFERRED transaction \
                 verb needs a fresh allowlist decision (#3163, #5084, #5461)",
                path.display()
            );
        }
    }
}

#[test]
fn check_trigger_rejects_bad_tier_insert() {
    // R1-M2 trigger contract: a write that violates the closed-set
    // CHECK on memories.tier must surface as an error. This test
    // exercises the trigger's actual rejection branch, not just the
    // install. We bypass the validator by writing directly with
    // rusqlite::execute so the trigger is the only thing standing
    // between the bad row and persistence.
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let conn = open(tmp.path()).expect("open");
    let now = chrono::Utc::now().to_rfc3339();
    let res = conn.execute(
        "INSERT INTO memories \
         (id, tier, namespace, title, content, tags, priority, confidence, \
          source, access_count, created_at, updated_at, metadata, reflection_depth) \
         VALUES (?1, 'NOT_A_TIER', 'test', 't', 'c', '[]', 5, 1.0, \
                 'src', 0, ?2, ?2, '{}', 0)",
        rusqlite::params!["bad-tier-id", now],
    );
    assert!(
        res.is_err(),
        "INSERT with bad tier must be rejected by R1-M2 trigger"
    );
}

/// Wave-1 S1 pin: passphrase-set + non-sqlcipher build must NOT
/// silently open a plaintext DB.
#[cfg(not(feature = "sqlcipher"))]
#[test]
fn passphrase_set_on_non_sqlcipher_refuses_open_s1() {
    if crate::config::run_env_isolated_child_or_spawn(
        "storage::connection::connection_tests::txn_and_passphrase_tests::passphrase_set_on_non_sqlcipher_refuses_open_s1",
    ) {
        return;
    }
    let _lock = crate::test_support::env_lock();
    let guard = crate::test_support::EnvGuard::capture(ENV_DB_PASSPHRASE);
    guard.set("s1-test-passphrase");
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let err = open(tmp.path()).expect_err("passphrase + non-sqlcipher must refuse");
    let msg = err.to_string();
    assert!(
        msg.contains("sqlcipher"),
        "refusal must name sqlcipher: {msg}"
    );
    assert!(
        msg.contains("AI_MEMORY_DB_PASSPHRASE") || msg.contains("passphrase"),
        "refusal must name the passphrase request: {msg}"
    );
}

/// Wave-2 B3: ENCRYPT_AT_REST on a non-sqlcipher build must OPEN —
/// it is app-level ChaCha, not a SQLCipher request.
#[cfg(not(feature = "sqlcipher"))]
#[test]
fn encrypt_at_rest_on_non_sqlcipher_opens_s1() {
    if crate::config::run_env_isolated_child_or_spawn(
        "storage::connection::connection_tests::txn_and_passphrase_tests::encrypt_at_rest_on_non_sqlcipher_opens_s1",
    ) {
        return;
    }
    let _lock = crate::test_support::env_lock();
    let guard = crate::test_support::EnvGuard::capture(crate::encryption::ENV_ENCRYPT_AT_REST);
    guard.set("1");
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    open(tmp.path()).expect("ENCRYPT_AT_REST + non-sqlcipher must open (ChaCha, not SQLCipher)");
    refuse_at_rest_requested_without_sqlcipher().expect("ChaCha opt-in is not a sqlcipher request");
}

#[cfg(not(feature = "sqlcipher"))]
#[test]
fn refuse_helper_is_ok_when_at_rest_not_requested_s1() {
    if crate::config::run_env_isolated_child_or_spawn(
        "storage::connection::connection_tests::txn_and_passphrase_tests::refuse_helper_is_ok_when_at_rest_not_requested_s1",
    ) {
        return;
    }
    let _lock = crate::test_support::env_lock();
    let p = crate::test_support::EnvGuard::capture(ENV_DB_PASSPHRASE);
    let e = crate::test_support::EnvGuard::capture(crate::encryption::ENV_ENCRYPT_AT_REST);
    p.unset();
    e.unset();
    refuse_at_rest_requested_without_sqlcipher()
        .expect("default plaintext standalone must still boot");
}

/// B11 pin: a `set_db_passphrase` seed that is RAII-reset must not
/// poison a later store-open in the same process. The S1 gate must
/// still fire *while* the seed is live (do not weaken the gate).
#[cfg(not(feature = "sqlcipher"))]
#[test]
fn db_passphrase_test_reset_does_not_poison_later_open_b11() {
    // #3539 — ONE window for the whole body: the env var stays cleared
    // and no other test can open sqlite while the seed below is live.
    let iso = super::PassphraseEnvIsolation::enter();
    {
        let _pass = DbPassphraseGuard::enter(&iso);
        set_db_passphrase("b11-poison-probe".into()).expect("first seed");
        assert!(
            passphrase_requested(),
            "live seed must be visible to the S1 gate"
        );
        refuse_at_rest_requested_without_sqlcipher()
            .expect_err("seeded passphrase must still trip the S1 gate");
        assert!(
            set_db_passphrase("other".into()).is_err(),
            "first-writer-wins must still refuse a second seed"
        );
    }
    assert!(
        !passphrase_requested(),
        "RAII Drop must clear the test-only slot"
    );
    refuse_at_rest_requested_without_sqlcipher()
        .expect("cleared passphrase must not trip the S1 gate");
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    open(tmp.path()).expect("store-open after reset must succeed on non-sqlcipher");
}

/// STD1-P1-5 (#10830): empty `AI_MEMORY_DB_PASSPHRASE=""` must be rejected with
/// `StorageError::SqlcipherMissingPassphrase` (never treated as an empty key).
#[cfg(feature = "sqlcipher")]
#[test]
fn sqlcipher_empty_env_passphrase_returns_missing_passphrase_error_10830() {
    const CHILD_MARKER: &str = "AI_MEMORY_TEST_SQLCIPHER_EMPTY_ENV_10830";
    if std::env::var_os(CHILD_MARKER).is_some() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let err = open(tmp.path()).expect_err("empty AI_MEMORY_DB_PASSPHRASE must fail closed");
        assert!(
            matches!(
                err.downcast_ref::<crate::storage::error::StorageError>(),
                Some(crate::storage::error::StorageError::SqlcipherMissingPassphrase)
            ),
            "expected SqlcipherMissingPassphrase, got: {err:#}"
        );
        return;
    }
    let sandbox = crate::test_support::TestSandbox::new();
    let out = crate::test_support::SandboxedTestChild::new(
        "sqlcipher_empty_env_passphrase_10830",
        &sandbox,
    )
    .args([
        "--exact",
        "storage::connection::connection_tests::txn_and_passphrase_tests::sqlcipher_empty_env_passphrase_returns_missing_passphrase_error_10830",
        "--nocapture",
    ])
    .env(CHILD_MARKER, "1")
    .env(ENV_DB_PASSPHRASE, "")
    .run_bounded(
        crate::test_support::TEST_CHILD_TIMEOUT,
        "sqlcipher_empty_env_passphrase_10830",
    )
    .expect("run sandboxed child");
    assert!(
        out.status.success(),
        "child failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// STD1-P1-5 (#10830): empty process-private passphrase seed must also be
/// rejected with `StorageError::SqlcipherMissingPassphrase`.
#[cfg(feature = "sqlcipher")]
#[test]
fn sqlcipher_empty_seeded_passphrase_returns_missing_passphrase_error_10830() {
    let iso = super::PassphraseEnvIsolation::enter();
    let _pass = DbPassphraseGuard::enter(&iso);
    set_db_passphrase(String::new()).expect("seed empty passphrase for test");
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let err = open(tmp.path()).expect_err("empty seeded passphrase must fail closed");
    assert!(
        matches!(
            err.downcast_ref::<crate::storage::error::StorageError>(),
            Some(crate::storage::error::StorageError::SqlcipherMissingPassphrase)
        ),
        "expected SqlcipherMissingPassphrase, got: {err:#}"
    );
}

/// STD1-P1-5 (#10830): `apply_sqlcipher_key` must pass the raw passphrase
/// directly to `pragma_update(None, "key", &passphrase)` without double-quoting
/// so databases are interoperable with standard SQLCipher `PRAGMA key`.
#[cfg(feature = "sqlcipher")]
#[test]
fn sqlcipher_uses_canonical_unquoted_key_interoperable_with_raw_pragma_key_10830() {
    let iso = super::PassphraseEnvIsolation::enter();
    let _pass = DbPassphraseGuard::enter(&iso);
    let passphrase = "canonical'pass\"10830";
    set_db_passphrase(passphrase.to_string()).expect("seed passphrase");
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    {
        let conn = open(tmp.path()).expect("open new sqlcipher DB");
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
            .expect("query memories");
        assert_eq!(count, 0);
    }

    // Standard SQLCipher `pragma_update(None, "key", passphrase)` (no extra
    // surrounding single quotes) must unlock the newly created database.
    let raw = rusqlite::Connection::open(tmp.path()).expect("raw open");
    raw.pragma_update(None, "key", passphrase)
        .expect("canonical pragma_update key");
    let count: i64 = raw
        .query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))
        .expect("canonical key must unlock DB created by ai-memory");
    assert!(count > 0);
}

/// STD1-P1-5 (#10830): an existing DB encrypted under the legacy double-quoted
/// key format must still unlock non-destructively via fallback (with WARN), and
/// wrong passphrases must still fail without leaking the secret.
#[cfg(feature = "sqlcipher")]
#[test]
fn sqlcipher_legacy_double_quoted_db_opens_via_fallback_and_wrong_key_fails_10830() {
    let iso = super::PassphraseEnvIsolation::enter();
    let _pass = DbPassphraseGuard::enter(&iso);
    let passphrase = "legacy'secret-canary-10830";
    let legacy_key = format!("'{}'", passphrase.replace('\'', "''"));
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");

    // Create a legacy-keyed database directly via raw rusqlite.
    {
        let raw = rusqlite::Connection::open(tmp.path()).expect("raw create");
        raw.pragma_update(None, "key", &legacy_key)
            .expect("legacy pragma key");
        raw.execute_batch(
            "CREATE TABLE legacy_probe (v TEXT); INSERT INTO legacy_probe VALUES ('ok');",
        )
        .expect("seed legacy table");
    }

    // Unlocking via `apply_sqlcipher_key` must succeed via the legacy fallback.
    set_db_passphrase(passphrase.to_string()).expect("seed passphrase");
    {
        let conn = rusqlite::Connection::open(tmp.path()).expect("open for fallback");
        apply_sqlcipher_key(&conn).expect("legacy double-quoted DB must unlock via fallback");
        let v: String = conn
            .query_row("SELECT v FROM legacy_probe", [], |r| r.get(0))
            .expect("read legacy row");
        assert_eq!(v, "ok");
    }

    // Non-destructive: the DB must STILL unlock with the legacy key (no silent rekey).
    {
        let verify = rusqlite::Connection::open(tmp.path()).expect("raw reopen");
        verify
            .pragma_update(None, "key", &legacy_key)
            .expect("legacy key");
        let v: String = verify
            .query_row("SELECT v FROM legacy_probe", [], |r| r.get(0))
            .expect("legacy DB must remain non-destructively readable by legacy key");
        assert_eq!(v, "ok");
    }

    // Wrong passphrase must fail both canonical and legacy attempts and never leak secret.
    drop(_pass);
    let _pass2 = DbPassphraseGuard::enter(&iso);
    let wrong_canary = "wrong-passphrase-canary-998877";
    set_db_passphrase(wrong_canary.to_string()).expect("seed wrong passphrase");
    let conn = rusqlite::Connection::open(tmp.path()).expect("open for wrong key");
    let err = apply_sqlcipher_key(&conn).expect_err("wrong passphrase must fail");
    let msg = format!("{err:#}");
    assert!(
        !msg.contains(wrong_canary),
        "error message must never leak the passphrase: {msg}"
    );
}

/// STD1-P1-5 (#10830 Sec #1): a passphrase containing a NUL byte must be
/// rejected before `pragma_update` and must NEVER leak any passphrase bytes
/// (e.g. via `rusqlite::Error::SqlInputError.sql`).
#[cfg(feature = "sqlcipher")]
#[test]
fn sqlcipher_nul_byte_passphrase_fails_without_leaking_secret_10830() {
    let iso = super::PassphraseEnvIsolation::enter();
    let _pass = DbPassphraseGuard::enter(&iso);
    let prefix_canary = "nul-secret-prefix-10830";
    let suffix_canary = "nul-secret-suffix-10830";
    set_db_passphrase(format!("{prefix_canary}\0{suffix_canary}")).expect("seed nul passphrase");
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let err = open(tmp.path()).expect_err("passphrase containing NUL byte must be refused");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("NUL byte"),
        "expected NUL-byte refusal message, got: {msg}"
    );
    assert!(
        !msg.contains(prefix_canary) && !msg.contains(suffix_canary),
        "error message leaked passphrase bytes: {msg}"
    );
}
