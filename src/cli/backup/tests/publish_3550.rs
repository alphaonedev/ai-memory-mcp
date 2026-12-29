// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3550 — `restore` publish-ordering tests: sidecars before the
//! publish (fail closed), durable publish reported, `--snapshot` selection,
//! locks held through the publish, and the degraded arms (refusals) the
//! #3550 follow-up vote (memory 64694e75) settled. A child of
//! `cli::backup::tests`, so the
//! shared fixtures there (`take_backup`, `find_pre_restore_copy`, …) are in
//! scope through `super::*`.

#![cfg(test)]

use super::*;

mod degraded_arms;
mod ordering_and_crash;
mod selection_and_metadata;

/// Injectable publish I/O: fail the sidecar unlink, either directory
/// fsync, the checkpoint, the staged lock or the no-replace link; run an
/// observer at every step; unwind (panic) at one of them, or — in a child
/// process — really abort there.
#[derive(Default)]
struct FaultIo {
    fail_remove: bool,
    fail_sync_before_publish: bool,
    fail_sync_after_publish: bool,
    fail_checkpoint: bool,
    fail_lock_staged: bool,
    link_error: Option<std::io::ErrorKind>,
    crash_at: Option<PublishStep>,
    /// `(step, marker)`: write `marker` then `std::process::abort()` at
    /// `step` — no destructor, no unwinding, no SQLite close.
    abort_at: Option<(PublishStep, PathBuf)>,
    remove_calls: usize,
    sync_calls: usize,
    steps: Vec<PublishStep>,
    observe: Option<Box<dyn FnMut(PublishStep, &Path)>>,
}

impl PublishIo for FaultIo {
    fn checkpoint(&mut self, conn: &rusqlite::Connection, target: &Path) -> Result<()> {
        if self.fail_checkpoint {
            anyhow::bail!("injected checkpoint failure on {}", target.display());
        }
        checkpoint_before_sidecar_removal(conn, target)
    }
    fn lock_staged(
        &mut self,
        staged: &Path,
    ) -> std::result::Result<rusqlite::Connection, LockError> {
        if self.fail_lock_staged {
            return Err(LockError::Probe("injected staged-lock failure".to_string()));
        }
        lock_exclusive(staged)
    }
    fn hard_link(&mut self, staged: &Path, target: &Path) -> std::io::Result<()> {
        if let Some(kind) = self.link_error {
            return Err(std::io::Error::new(kind, "injected hard-link failure"));
        }
        std::fs::hard_link(staged, target)
    }
    fn remove_sidecar(&mut self, path: &Path) -> std::io::Result<()> {
        self.remove_calls += 1;
        if self.fail_remove {
            return Err(std::io::Error::other("injected unlink failure"));
        }
        std::fs::remove_file(path)
    }
    fn sync_dir(&mut self, dir: &Path) -> std::io::Result<()> {
        self.sync_calls += 1;
        let fail = if self.sync_calls == 1 {
            self.fail_sync_before_publish
        } else {
            self.fail_sync_after_publish
        };
        if fail {
            return Err(std::io::Error::other("injected directory fsync failure"));
        }
        sync_dir(dir)
    }
    fn at(&mut self, step: PublishStep, target: &Path) {
        self.steps.push(step);
        if let Some(observe) = self.observe.as_mut() {
            observe(step, target);
        }
        if let Some((abort_step, marker)) = self.abort_at.as_ref()
            && *abort_step == step
        {
            std::fs::write(marker, format!("{step:?}")).expect("write the abort marker");
            std::process::abort();
        }
        assert!(self.crash_at != Some(step), "injected crash at {step:?}");
    }
}

/// Standard posture, verifying against the module's test operator key
/// (#3199: a policy now carries a key, so these are no longer `const`s).
fn standard() -> RestorePolicy {
    test_restore_policy(false)
}

/// The asi-hard posture, verifying against the module's test operator key.
fn asi_hard() -> RestorePolicy {
    test_restore_policy(true)
}

const ALL_STEPS: [PublishStep; 7] = [
    PublishStep::Staged,
    PublishStep::Locked,
    PublishStep::AsideCopied,
    PublishStep::SidecarsCleared,
    PublishStep::PrePublishSynced,
    PublishStep::Published,
    PublishStep::PostPublishSynced,
];

fn restore_args_3550(from: PathBuf) -> RestoreArgs {
    RestoreArgs {
        from,
        snapshot: None,
        skip_verify: false,
        latest: false,
        allow_unsigned_manifest: false,
        store_url: None,
        yes: true,
    }
}

fn memory_rows(path: &Path) -> i64 {
    let conn = db::open_read_only(path).expect("database must open");
    conn.query_row(
        crate::storage::index_coverage::SQL_TOTAL_MEMORIES,
        [],
        |r| r.get(0),
    )
    .expect("count memories")
}

fn restore_tmp_leftovers(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(RESTORE_TMP_INFIX))
        .count()
}

/// Write one memory whose commit stays in `<db>-wal`: the writer never
/// checkpoints, and its close neither checkpoints nor deletes the WAL. The
/// row then exists ONLY as WAL frames — what a daemon killed mid-run
/// leaves behind, and exactly what a publish that orders its unlink wrong
/// replays into the restored file. (A `seed_memory` connection folds its WAL
/// and deletes it on close, which is why the earlier fixture could not see
/// that class at all.)
fn seed_row_left_in_the_wal(db: &Path, title: &str) {
    let conn = db::open(db).expect("db::open");
    conn.pragma_update(None, "wal_autocheckpoint", 0)
        .expect("disable the autocheckpoint");
    conn.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
        true,
    )
    .expect("keep the frames in the WAL on close");
    crate::cli::test_utils::seed_memory_on(&conn, "ns", title, "b");
    drop(conn);
    let wal_len = std::fs::metadata(sidecar_path(db, "-wal")).map_or(0, |m| m.len());
    assert!(wal_len > 0, "the fixture row must live in {db:?}-wal");
}

/// A live database holding 2 rows — the second ONLY in its `-wal` — and a
/// snapshot holding 1, so which one sits at the target is observable and a
/// lost or misplaced WAL changes the answer. Returns `(db, snapshot path)`.
fn two_row_live_one_row_snapshot(env: &mut TestEnv, tag: &str) -> (PathBuf, PathBuf) {
    let db = env.db_path.clone();
    seed_memory(&db, "ns", "in-the-snapshot", "a");
    let backup_dir = db.parent().unwrap().join(format!("backups-3550-{tag}"));
    let manifest = take_backup(env, &db, &backup_dir);
    seed_row_left_in_the_wal(&db, "added-after-the-backup");
    assert_eq!(memory_rows(&db), 2, "the WAL row must be visible");
    (db, backup_dir.join(&manifest.snapshot))
}

/// v1.0.0 #3550 — run THIS test binary again as a child that executes one
/// test (`test`, a `publish_3550::` name) with `env` set, the shape
/// `federation::tests` and `governance::deferred_audit::tests` use. The
/// child starts from a clean environment so no parallel test's posture
/// leaks in; every path it is handed lives in `sandbox` (#10176).
#[cfg(unix)]
fn spawn_child_test(
    sandbox: &crate::test_support::TestSandbox,
    test: &str,
    env: &[(&str, &Path)],
) -> std::process::Output {
    let name = format!("cli::backup::tests::publish_3550::{test}");
    let mut child = crate::test_support::SandboxedTestChild::new(
        "cli::backup::publish_3550::spawn_child_test",
        sandbox,
    )
    .args(["--exact", &name, "--test-threads=1", "--nocapture"]);
    for (key, value) in env {
        child = child.env(key, value);
    }
    child
        .run_bounded(crate::test_support::TEST_CHILD_TIMEOUT, &name)
        .expect("spawn the child test")
}

/// A fresh [`TestEnv`] whose database lives in `sandbox`, so a child can be
/// handed its path (#10176).
#[cfg(unix)]
fn sandboxed_env(sandbox: &crate::test_support::TestSandbox, tag: &str) -> TestEnv {
    let mut env = TestEnv::fresh();
    let dir = sandbox.work().join(tag);
    std::fs::create_dir_all(&dir).expect("sandbox db dir");
    env.db_path = dir.join("ai-memory.db");
    env
}

/// Env var naming the role a re-executed test plays. Read, never set, in
/// this process: the parent passes it only to the child's `Command`.
#[cfg(unix)]
const CHILD_ROLE_ENV: &str = "AI_MEMORY_TEST_3550_CHILD_ROLE";
/// Env var carrying the database path a child acts on.
#[cfg(unix)]
const CHILD_DB_ENV: &str = "AI_MEMORY_TEST_3550_CHILD_DB";
/// Env var carrying the snapshot path a restore child restores.
#[cfg(unix)]
const CHILD_SNAPSHOT_ENV: &str = "AI_MEMORY_TEST_3550_CHILD_SNAPSHOT";
/// Env var carrying the step a crash child aborts at (its `Debug` name).
#[cfg(unix)]
const CHILD_STEP_ENV: &str = "AI_MEMORY_TEST_3550_CHILD_STEP";
/// Env var carrying the file a crash child writes just before aborting.
#[cfg(unix)]
const CHILD_MARKER_ENV: &str = "AI_MEMORY_TEST_3550_CHILD_MARKER";
/// The writer child's role value.
#[cfg(unix)]
const ROLE_WRITER: &str = "writer";
/// The crash child's role value.
#[cfg(unix)]
const ROLE_CRASH: &str = "crash";

/// Is this process a child re-executed to play `role`?
#[cfg(unix)]
fn child_role_is(role: &str) -> bool {
    std::env::var(CHILD_ROLE_ENV).is_ok_and(|r| r == role)
}

/// A child path argument (present whenever the role is).
#[cfg(unix)]
fn child_path(key: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(key).unwrap_or_else(|| panic!("{key} must be set")))
}

/// One writer attempt on `target`: open read-write (never create), no busy
/// wait, `BEGIN IMMEDIATE`. `true` when SQLite answered BUSY/LOCKED.
fn writer_is_refused(target: &Path) -> bool {
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let writer = raw_connection(target, flags);
    writer
        .busy_timeout(std::time::Duration::ZERO)
        .expect("busy_timeout");
    let outcome = writer.execute_batch("BEGIN IMMEDIATE; ROLLBACK;");
    outcome.as_ref().is_err_and(is_busy)
}

/// Cert battery: "writer during restore". From the moment the old
/// database is locked until the locks are released, another connection —
/// in this process AND in another one — can neither write the old file nor
/// open the new one.
///
/// The in-process attempt alone is not proof: SQLite answers it from its
/// own per-process lock bookkeeping without asking the kernel, so it would
/// still pass if the restore had dropped its POSIX locks (by closing a
/// descriptor on the file). The child process can only be refused by the
/// kernel's byte-range locks.
#[cfg(unix)]
#[test]
fn a_writer_starting_mid_restore_is_refused_at_every_locked_step_3550() {
    if child_role_is(ROLE_WRITER) {
        let target = child_path(CHILD_DB_ENV);
        assert!(
            writer_is_refused(&target),
            "a writer in another process must get SQLITE_BUSY on {target:?}"
        );
        return;
    }
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    let sandbox = std::rc::Rc::new(crate::test_support::TestSandbox::new());
    let sandbox_in = std::rc::Rc::clone(&sandbox);
    let mut env = sandboxed_env(&sandbox, "writer");
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "writer");
    let refused = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let refused_in = std::rc::Rc::clone(&refused);
    let mut io = FaultIo {
        observe: Some(Box::new(move |step, target| {
            if step == PublishStep::Staged {
                return; // the old database is not locked yet
            }
            let in_process = writer_is_refused(target);
            let child = spawn_child_test(
                &sandbox_in,
                "a_writer_starting_mid_restore_is_refused_at_every_locked_step_3550",
                &[
                    (CHILD_ROLE_ENV, Path::new(ROLE_WRITER)),
                    (CHILD_DB_ENV, target),
                ],
            );
            let cross_process = child.status.success()
                && String::from_utf8_lossy(&child.stdout).contains("1 passed");
            refused_in
                .borrow_mut()
                .push((step, in_process, cross_process));
        })),
        ..FaultIo::default()
    };
    {
        let mut out = env.output();
        run_restore_with(
            &db,
            &restore_args_3550(snap),
            false,
            &mut out,
            standard(),
            &mut io,
        )
        .expect("restore must succeed");
    }
    let refused = refused.borrow();
    assert_eq!(
        refused.len(),
        ALL_STEPS.len() - 1,
        "every locked step observed"
    );
    for (step, in_process, cross_process) in refused.iter() {
        assert!(
            in_process,
            "a writer in this process must get SQLITE_BUSY at {step:?}: {refused:?}"
        );
        assert!(
            cross_process,
            "a writer in another process must get SQLITE_BUSY at {step:?}: {refused:?}"
        );
    }
    assert_eq!(memory_rows(&db), 1, "the restore must have landed intact");
}

/// A REAL crash at every publish step. The test above unwinds, and an
/// unwind runs the destructors a crash never gets to run — the staged
/// file's removal, the lock release, SQLite's close. Here a child process
/// runs the restore and `abort()`s at the step, then this process inspects
/// what the kernel left on disk. The fixture's second row lives only in the
/// old database's `-wal`, so a WAL lost before the checkpoint, or replayed
/// into the restore after the publish, changes the row count.
#[cfg(unix)]
#[test]
fn an_abort_at_any_publish_step_leaves_old_or_new_never_a_mix_3550() {
    const TEST: &str = "an_abort_at_any_publish_step_leaves_old_or_new_never_a_mix_3550";
    if child_role_is(ROLE_CRASH) {
        let step_name = std::env::var(CHILD_STEP_ENV).expect("step");
        let step = ALL_STEPS
            .into_iter()
            .find(|s| format!("{s:?}") == step_name)
            .expect("a known publish step");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let mut io = FaultIo {
            abort_at: Some((step, child_path(CHILD_MARKER_ENV))),
            ..FaultIo::default()
        };
        let outcome = run_restore_with(
            &child_path(CHILD_DB_ENV),
            &restore_args_3550(child_path(CHILD_SNAPSHOT_ENV)),
            false,
            &mut out,
            standard(),
            &mut io,
        );
        panic!("the restore must have aborted at {step:?}; it returned {outcome:?}");
    }
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    for step in ALL_STEPS {
        let sandbox = crate::test_support::TestSandbox::new();
        let mut env = sandboxed_env(&sandbox, "abort");
        let (db, snap) = two_row_live_one_row_snapshot(&mut env, "abort");
        let snapshot_bytes = std::fs::read(&snap).expect("read snapshot");
        let dir = db.parent().unwrap().to_path_buf();
        let marker = dir.join("abort-marker");
        let step_name = format!("{step:?}");
        let child = spawn_child_test(
            &sandbox,
            TEST,
            &[
                (CHILD_ROLE_ENV, Path::new(ROLE_CRASH)),
                (CHILD_DB_ENV, &db),
                (CHILD_SNAPSHOT_ENV, &snap),
                (CHILD_STEP_ENV, Path::new(&step_name)),
                (CHILD_MARKER_ENV, &marker),
            ],
        );
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(
                child.status.signal(),
                Some(libc::SIGABRT),
                "the child must die by abort at {step:?}: {}",
                String::from_utf8_lossy(&child.stderr)
            );
        }
        assert_eq!(
            std::fs::read_to_string(&marker).expect("abort marker"),
            step_name,
            "the child must have reached {step:?} before it died"
        );
        let published = matches!(
            step,
            PublishStep::Published | PublishStep::PostPublishSynced
        );
        if published {
            assert_eq!(
                std::fs::read(&db).expect("read target"),
                snapshot_bytes,
                "after the rename the target is exactly the snapshot ({step:?})"
            );
            for suffix in SQLITE_SIDECAR_SUFFIXES {
                assert!(
                    !path_present(&sidecar_path(&db, suffix)),
                    "no {suffix} of the old database may sit beside the restore ({step:?})"
                );
            }
            assert_eq!(memory_rows(&db), 1, "{step:?}");
        } else {
            assert_eq!(
                memory_rows(&db),
                2,
                "before the rename the old database — WAL row included — stays ({step:?})"
            );
        }
        let probe = db::open_read_only(&db).expect("target opens");
        assert!(
            matches!(
                crate::storage::sqlite_integrity::check(&probe).expect("integrity runs"),
                crate::storage::sqlite_integrity::Soundness::Sound(_)
            ),
            "the target must be sound after an abort at {step:?}"
        );
        drop(probe);
        if !matches!(step, PublishStep::Staged | PublishStep::Locked) {
            let aside = find_pre_restore_copy(&dir);
            assert_eq!(
                memory_rows(&aside),
                2,
                "the rollback copy holds the WAL row too ({step:?})"
            );
        }
    }
}

fn json_envelope(env: &TestEnv) -> serde_json::Value {
    serde_json::from_str(env.stdout_str().trim()).expect("one JSON document on stdout")
}

/// Move a second, DIFFERENT snapshot into `dir` under the id `id`
/// (so two snapshots share one directory without waiting a second for a
/// distinct `backup` timestamp).
///
/// v1.0.0 #3199 — a signed manifest names its snapshot, so the moved pair is
/// RE-SIGNED under its new name with the test operator key, and its signed
/// `created_at` is the timestamp in `id` (what `--latest` orders by).
pub(super) fn plant_snapshot(env: &mut TestEnv, dir: &Path, id: &str, rows: usize) -> PathBuf {
    let scratch = TestEnv::fresh();
    let db = scratch.db_path.clone();
    for i in 0..rows {
        seed_memory(&db, "ns", &format!("planted-{i}"), "p");
    }
    let staging = dir.with_extension(format!("plant-{id}"));
    let taken = take_backup(env, &db, &staging);
    let name = format!("{id}.{SNAPSHOT_FILE_EXT}");
    let snap = dir.join(&name);
    std::fs::rename(staging.join(&taken.snapshot), &snap).expect("move snapshot");
    let created_at = chrono::NaiveDateTime::parse_from_str(
        id.strip_prefix(SNAPSHOT_FILE_PREFIX)
            .expect("planted ids carry the snapshot prefix"),
        BACKUP_TS_FMT,
    )
    .expect("planted ids carry a backup timestamp")
    .and_utc()
    .to_rfc3339();
    let payload = manifest::SignedPayload {
        dst: manifest::MANIFEST_DOMAIN.to_owned(),
        v: manifest::PAYLOAD_VERSION,
        snapshot: name.clone(),
        sha256: taken.sha256.clone(),
        bytes: taken.bytes,
        source_db: taken.source_db.clone(),
        version: taken.version.clone(),
        created_at: created_at.clone(),
        backend: BACKEND_SQLITE.to_owned(),
        schema_version: taken.schema_version.expect("backup records the schema"),
        memory_count: taken.memory_count.expect("backup records the count"),
        sha384: taken.sha384.clone(),
    };
    let mut m = BackupManifest {
        snapshot: name,
        created_at,
        manifest_version: None,
        signed_payload: None,
        signature: None,
        signer: None,
        ..taken
    };
    manifest::sign_into(&mut m, &payload, &test_operator_key()).expect("sign manifest");
    std::fs::write(
        dir.join(manifest_file_name(id)),
        serde_json::to_string(&m).expect("manifest json"),
    )
    .expect("write manifest");
    snap
}

/// SHA-256 of the file at `path` (a test-side identity check).
fn file_sha256(path: &Path) -> String {
    sha256_hex(&std::fs::File::open(path).expect("open")).expect("hash")
}

/// Every name in `dir` containing `needle`.
fn names_containing(dir: &Path, needle: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(needle))
        .collect();
    names.sort();
    names
}

/// Move the live database and every sidecar beside it into `dest` — the
/// disaster-recovery step the Q1/Q3 refusals name.
fn move_database_set_aside(db: &Path, dest: &Path) {
    std::fs::create_dir_all(dest).expect("mkdir");
    let name = db.file_name().expect("file name").to_owned();
    std::fs::rename(db, dest.join(&name)).expect("move the database");
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar = sidecar_path(db, suffix);
        if path_present(&sidecar) {
            std::fs::rename(&sidecar, sidecar_path(&dest.join(&name), suffix))
                .expect("move a sidecar");
        }
    }
}

/// `#10830` (`DR-P1-2`) — if a restore fails AFTER `PublishStep::SidecarsCleared`
/// (e.g. `asi_hard` refuses an un-fsyncable pre-publish directory), the RAII
/// `DeferredAuditAsideGuard` MUST restore BOTH `<db>.deferred-audit.journal`
/// and `<db>.deferred-audit.journal.spool/` beside `target_db` with their
/// original contents intact.
#[test]
fn dr_p1_2_pre_publish_failure_restores_deferred_audit_journal_and_spool() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);

    let sandbox = crate::test_support::TestSandbox::new();
    let mut env = sandboxed_env(&sandbox, "dr-p1-2-rollback");
    let (db, snap) = two_row_live_one_row_snapshot(&mut env, "dr-p1-2-rollback");

    let journal = crate::governance::deferred_audit::deferred_audit_journal_path(&db);
    let spool = crate::governance::deferred_audit::deferred_audit_spool_path(&db);
    let spool_event = spool.join("00000000000000000001-live.event");
    std::fs::write(&journal, b"live-journal-bytes").expect("seed journal");
    std::fs::create_dir_all(&spool).expect("seed spool dir");
    std::fs::write(&spool_event, b"live-spool-event").expect("seed spool event");

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let mut io = FaultIo {
        fail_sync_before_publish: true,
        ..FaultIo::default()
    };
    let err = run_restore_with(
        &db,
        &restore_args_3550(snap),
        false,
        &mut out,
        asi_hard(),
        &mut io,
    )
    .expect_err("asi_hard must refuse restore when pre-publish sync_dir fails");
    assert!(
        format!("{err:#}").contains("could not fsync"),
        "expected pre-publish fsync refusal, got: {err:#}"
    );
    assert!(
        io.steps.contains(&PublishStep::SidecarsCleared),
        "must have reached SidecarsCleared before failing pre-publish sync"
    );
    assert!(
        !io.steps.contains(&PublishStep::Published),
        "must not have published"
    );

    // Live DB is untouched AND both deferred-audit artifacts are restored in place.
    assert_eq!(memory_rows(&db), 2, "live DB must remain intact");
    assert_eq!(
        std::fs::read(&journal).expect("journal restored"),
        b"live-journal-bytes",
        "deferred-audit journal must be restored beside target_db"
    );
    assert_eq!(
        std::fs::read(&spool_event).expect("spool event restored"),
        b"live-spool-event",
        "deferred-audit spool dir and entries must be restored beside target_db"
    );
    let dir = db.parent().expect("parent");
    assert!(
        names_containing(dir, ".deferred-audit.journal")
            .into_iter()
            .all(|n| !n.contains(".pre-restore-")),
        "no stale moved-aside deferred-audit artifact may remain in rollback set"
    );
}
