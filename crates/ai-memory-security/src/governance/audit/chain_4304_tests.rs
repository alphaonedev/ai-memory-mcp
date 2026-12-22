// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #4304 — one forensic chain across processes.
//!
//! Every process used to read the chain tail once at start and chain from its
//! own head ever after, so a row another process wrote in between was skipped
//! and the chain forked. These cells play the "other process" by appending to
//! the daily file directly (or through a second [`ChainWriter`]) between this
//! process's rows.

#![allow(unsafe_code)]
use super::*;
use tempfile::TempDir;

fn lock() -> std::sync::MutexGuard<'static, ()> {
    forensic_sink_test_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn today_file(dir: &Path) -> PathBuf {
    daily_path(dir, &Utc::now())
}

/// Every parseable row of `dir`, in chain order.
fn rows(dir: &Path) -> Vec<ForensicDecision> {
    list_forensic_files(dir)
        .expect("list")
        .iter()
        .flat_map(|p| {
            std::fs::read_to_string(p)
                .expect("read")
                .lines()
                .filter_map(|l| serde_json::from_str::<ForensicDecision>(l).ok())
                .collect::<Vec<_>>()
        })
        .collect()
}

fn assert_one_chain(recs: &[ForensicDecision]) {
    assert_eq!(recs[0].prev_hash, CHAIN_HEAD_PREV_HASH, "starts at genesis");
    for (i, pair) in recs.windows(2).enumerate() {
        assert_eq!(
            pair[1].prev_hash,
            pair[0].self_hash(),
            "row {} must continue row {i}",
            i + 1
        );
    }
}

/// A row "another process" appends: unsigned, chained from `prev`.
fn foreign_row(actor: &str, prev: &str) -> ForensicDecision {
    ForensicDecision {
        ts: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        actor: actor.to_string(),
        decision: "allow".to_string(),
        kind: "bash".to_string(),
        rule_id: "R4304".to_string(),
        payload: serde_json::json!({}),
        prev_hash: prev.to_string(),
        sig: String::new(),
    }
}

fn append_foreign(dir: &Path, row: &ForensicDecision) {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(today_file(dir))
        .expect("open daily file");
    append_record(&mut f, &serde_json::to_string(row).unwrap()).expect("append");
}

fn record(actor: &str) {
    try_record_decision(actor, "allow", "bash", "R4304", ForensicPayload::new()).expect("record");
}

fn writer_for(dir: &Path) -> ChainWriter {
    ChainWriter {
        dir: dir.to_path_buf(),
        signing_key: None,
        cursor: ChainCursor {
            last_hash: CHAIN_HEAD_PREV_HASH.to_string(),
            at: None,
        },
        file: None,
        lock_contended_until: None,
        sync_tracked: false,
        unsynced: false,
        retired: Vec::new(),
    }
}

fn pending(actor: &str) -> PendingRow {
    PendingRow {
        now: Utc::now(),
        actor: actor.to_string(),
        decision: "allow".to_string(),
        kind: "bash",
        rule_id: "R4304".to_string(),
        payload: serde_json::json!({}),
    }
}

/// The #4304 fork: a row another process appended after this process's last
/// row must be the `prev_hash` of this process's next row. Red on the base
/// (the next row chained from this process's own stale head).
#[test]
fn a_row_appended_by_another_process_is_chained_from_4304() {
    let _g = lock();
    shutdown();
    let tmp = TempDir::new().unwrap();
    init(tmp.path(), None).expect("init");
    record("ai:mine-1");
    let mine = rows(tmp.path());
    append_foreign(tmp.path(), &foreign_row("ai:other", &mine[0].self_hash()));
    record("ai:mine-2");
    shutdown();

    let recs = rows(tmp.path());
    assert_eq!(recs.len(), 3);
    assert_one_chain(&recs);
}

/// Same, through the `init` tail: a row appended between `init` (which read
/// the tail) and the first record must be chained from.
#[test]
fn a_row_appended_after_init_is_chained_from_4304() {
    let _g = lock();
    shutdown();
    let tmp = TempDir::new().unwrap();
    let first = foreign_row("ai:seed", CHAIN_HEAD_PREV_HASH);
    append_foreign(tmp.path(), &first);
    init(tmp.path(), None).expect("init");
    append_foreign(tmp.path(), &foreign_row("ai:other", &first.self_hash()));
    record("ai:mine");
    shutdown();

    let recs = rows(tmp.path());
    assert_eq!(recs.len(), 3);
    assert_one_chain(&recs);
}

/// Two appenders on one directory, alternating: every row continues the one
/// before it, whoever wrote it.
#[test]
fn two_appenders_alternating_keep_one_chain_4304() {
    let _g = lock();
    let tmp = TempDir::new().unwrap();
    let mut a = writer_for(tmp.path());
    let mut b = writer_for(tmp.path());
    for i in 0..4 {
        assert_eq!(
            a.append(pending(&format!("ai:a-{i}"))).expect("a"),
            RowOutcome::Written
        );
        assert_eq!(
            b.append(pending(&format!("ai:b-{i}"))).expect("b"),
            RowOutcome::Written
        );
    }
    let recs = rows(tmp.path());
    assert_eq!(recs.len(), 8);
    assert_one_chain(&recs);
}

/// A same-length rewrite of the file (same inode, same length) is still a
/// change: the tail is re-read rather than trusted from the cursor.
#[test]
fn a_same_length_rewrite_forces_a_tail_reread_4304() {
    let _g = lock();
    let tmp = TempDir::new().unwrap();
    let mut w = writer_for(tmp.path());
    assert_eq!(
        w.append(pending("ai:row-a")).expect("first"),
        RowOutcome::Written
    );
    let original = rows(tmp.path()).remove(0);
    let mut swapped = original.clone();
    swapped.actor = "ai:row-z".to_string();
    let body = format!("{}\n", serde_json::to_string(&swapped).unwrap());
    assert_eq!(
        body.len(),
        std::fs::metadata(today_file(tmp.path())).unwrap().len() as usize,
        "the rewrite keeps the length"
    );
    // Past the file system's timestamp granularity, so the rewrite is visible.
    std::thread::sleep(std::time::Duration::from_millis(50));
    let mut f = OpenOptions::new()
        .write(true)
        .open(today_file(tmp.path()))
        .unwrap();
    f.write_all(body.as_bytes()).unwrap();
    drop(f);

    assert_eq!(
        w.append(pending("ai:row-b")).expect("second"),
        RowOutcome::Written
    );
    let recs = rows(tmp.path());
    assert_eq!(recs[0].actor, "ai:row-z");
    assert_eq!(
        recs[1].prev_hash,
        recs[0].self_hash(),
        "chained from the file"
    );
}

/// A cursor cleared by a failed write (here: simulated) resyncs from the file
/// on the next append instead of trusting its head.
#[test]
fn an_unknown_cursor_resyncs_from_the_file_4304() {
    let _g = lock();
    let tmp = TempDir::new().unwrap();
    let mut w = writer_for(tmp.path());
    assert_eq!(
        w.append(pending("ai:row-a")).expect("first"),
        RowOutcome::Written
    );
    // What a failed write leaves behind: no cursor, a head that is not the
    // file's tail.
    w.cursor.at = None;
    w.cursor.last_hash = "f".repeat(64);
    w.file = None;
    assert_eq!(
        w.append(pending("ai:row-b")).expect("second"),
        RowOutcome::Written
    );
    let recs = rows(tmp.path());
    assert_eq!(recs.len(), 2);
    assert_one_chain(&recs);
}

/// When the lock file cannot be used the append still chains correctly (the
/// tail is re-read every time), and the lock outage is counted.
#[test]
fn an_unusable_lock_file_degrades_to_rereading_and_is_counted_4304() {
    let _g = lock();
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir(tmp.path().join(FORENSIC_LOCK_FILE)).unwrap();
    let before = crate::metrics::forensic_lock_unavailable_count();
    let mut w = writer_for(tmp.path());
    assert_eq!(
        w.append(pending("ai:row-a")).expect("first"),
        RowOutcome::Written
    );
    append_foreign(
        tmp.path(),
        &foreign_row("ai:other", &rows(tmp.path())[0].self_hash()),
    );
    assert_eq!(
        w.append(pending("ai:row-b")).expect("second"),
        RowOutcome::Written
    );
    let recs = rows(tmp.path());
    assert_eq!(recs.len(), 3);
    assert_one_chain(&recs);
    assert!(crate::metrics::forensic_lock_unavailable_count() >= before + 2);
}

/// The lock file is never mistaken for a log file.
#[test]
fn the_lock_file_is_not_a_forensic_log_file_4304() {
    let _g = lock();
    let tmp = TempDir::new().unwrap();
    let mut w = writer_for(tmp.path());
    assert_eq!(
        w.append(pending("ai:row-a")).expect("append"),
        RowOutcome::Written
    );
    assert!(tmp.path().join(FORENSIC_LOCK_FILE).exists());
    assert_eq!(list_forensic_files(tmp.path()).unwrap().len(), 1);
}

/// Truncating rows this process wrote is not "another appender": the next row
/// continues this process's head, so the removed rows show as a break.
#[test]
fn a_truncated_file_keeps_the_break_visible_4304() {
    let _g = lock();
    let tmp = TempDir::new().unwrap();
    let mut w = writer_for(tmp.path());
    assert_eq!(
        w.append(pending("ai:row-a")).expect("a"),
        RowOutcome::Written
    );
    assert_eq!(
        w.append(pending("ai:row-b")).expect("b"),
        RowOutcome::Written
    );
    let before = rows(tmp.path());
    let first_line_len = serde_json::to_string(&before[0]).unwrap().len() + 1;
    let f = OpenOptions::new()
        .write(true)
        .open(today_file(tmp.path()))
        .unwrap();
    f.set_len(first_line_len as u64).unwrap();
    drop(f);

    assert_eq!(
        w.append(pending("ai:row-c")).expect("c"),
        RowOutcome::Written
    );
    let recs = rows(tmp.path());
    assert_eq!(recs.len(), 2, "row b is gone");
    assert_eq!(
        recs[1].prev_hash,
        before[1].self_hash(),
        "row c names the removed row b, so the gap stays visible"
    );
}

/// f2r: a lock held by someone else (here: another handle with LOCK_EX that
/// is never released) costs an append at most the budget; the append still
/// goes ahead, chains correctly, and the lock outage is counted.
#[test]
fn a_held_lock_costs_at_most_the_budget_and_is_counted_4304() {
    let _g = lock();
    let tmp = TempDir::new().unwrap();
    let holder = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(tmp.path().join(FORENSIC_LOCK_FILE))
        .unwrap();
    holder.lock().unwrap();
    let before = crate::metrics::forensic_lock_unavailable_count();
    let mut w = writer_for(tmp.path());
    let t0 = std::time::Instant::now();
    assert_eq!(
        w.append(pending("ai:row-a")).expect("append"),
        RowOutcome::Written
    );
    let took = t0.elapsed();
    assert!(
        took >= FORENSIC_LOCK_BUDGET,
        "it waited for the holder first ({took:?})"
    );
    assert!(
        took < FORENSIC_LOCK_BUDGET * 3,
        "the wait is bounded by the budget ({took:?})"
    );
    assert!(crate::metrics::forensic_lock_unavailable_count() > before);
    assert_eq!(rows(tmp.path()).len(), 1);
    holder.unlock().unwrap();
}

/// A lock released within the budget is taken: no outage is counted.
#[test]
fn a_briefly_held_lock_is_waited_for_4304() {
    let _g = lock();
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join(FORENSIC_LOCK_FILE);
    let holder = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    holder.lock().unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        holder.unlock().unwrap();
    });
    let got = DirLock::acquire_within(tmp.path(), std::time::Duration::from_secs(5));
    release.join().unwrap();
    assert!(got.is_some(), "the lock was free again within the budget");
}

/// The lock file is created owner-only.
#[cfg(unix)]
#[test]
fn the_lock_file_is_created_owner_only_4304() {
    use std::os::unix::fs::PermissionsExt as _;
    let _g = lock();
    let tmp = TempDir::new().unwrap();
    let mut w = writer_for(tmp.path());
    assert_eq!(
        w.append(pending("ai:row-a")).expect("append"),
        RowOutcome::Written
    );
    let mode = std::fs::metadata(tmp.path().join(FORENSIC_LOCK_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "mode {mode:o}");
}

/// A symlink planted as the lock file is never followed: the lock is
/// unavailable (counted), the link target is untouched, the row still lands.
#[cfg(unix)]
#[test]
fn a_planted_symlink_lock_file_is_not_followed_4304() {
    let _g = lock();
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("elsewhere");
    std::os::unix::fs::symlink(&target, tmp.path().join(FORENSIC_LOCK_FILE)).unwrap();
    let before = crate::metrics::forensic_lock_unavailable_count();
    let mut w = writer_for(tmp.path());
    assert_eq!(
        w.append(pending("ai:row-a")).expect("append"),
        RowOutcome::Written
    );
    assert!(!target.exists(), "the link target was not created");
    assert!(crate::metrics::forensic_lock_unavailable_count() > before);
    assert_eq!(rows(tmp.path()).len(), 1);
}

/// A FIFO planted as the lock file neither hangs the append nor is used.
#[cfg(unix)]
#[test]
fn a_planted_fifo_lock_file_does_not_hang_4304() {
    let _g = lock();
    let tmp = TempDir::new().unwrap();
    let fifo = std::ffi::CString::new(
        tmp.path()
            .join(FORENSIC_LOCK_FILE)
            .to_str()
            .expect("utf-8 path"),
    )
    .unwrap();
    // SAFETY: a valid NUL-terminated path; mkfifo only creates a node.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let before = crate::metrics::forensic_lock_unavailable_count();
    let mut w = writer_for(tmp.path());
    assert_eq!(
        w.append(pending("ai:row-a")).expect("append"),
        RowOutcome::Written
    );
    assert!(crate::metrics::forensic_lock_unavailable_count() > before);
    assert_eq!(rows(tmp.path()).len(), 1);
}

/// #4352 — a lock file that already exists wider than 0600 is tightened on
/// the next append (`mode` alone applies only at creation).
#[cfg(unix)]
#[test]
fn an_existing_wide_lock_file_is_made_owner_only_4352() {
    use std::os::unix::fs::PermissionsExt as _;
    let _g = lock();
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join(FORENSIC_LOCK_FILE);
    std::fs::write(&path, b"").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut w = writer_for(tmp.path());
    assert_eq!(
        w.append(pending("ai:row-a")).expect("append"),
        RowOutcome::Written
    );
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "mode {mode:o}");
    assert_eq!(rows(tmp.path()).len(), 1);
}

fn hold_lock(dir: &Path) -> File {
    let holder = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(dir.join(FORENSIC_LOCK_FILE))
        .unwrap();
    holder.lock().unwrap();
    holder
}

/// #4353 — a lock held for good costs the FIRST append the full budget and
/// every later one only the short breaker wait; all rows land, all counted.
#[test]
fn a_persistently_held_lock_costs_later_rows_only_the_breaker_wait_4353() {
    let _g = lock();
    let tmp = TempDir::new().unwrap();
    let holder = hold_lock(tmp.path());
    let before = crate::metrics::forensic_lock_unavailable_count();
    let mut w = writer_for(tmp.path());
    let t0 = std::time::Instant::now();
    assert_eq!(
        w.append(pending("ai:row-a")).expect("a"),
        RowOutcome::Written
    );
    assert!(
        t0.elapsed() >= FORENSIC_LOCK_BUDGET,
        "first row waits the budget"
    );
    assert!(w.lock_contended_until.is_some(), "the breaker opened");
    let t1 = std::time::Instant::now();
    for i in 0..3 {
        assert_eq!(
            w.append(pending(&format!("ai:row-{i}"))).expect("later"),
            RowOutcome::Written
        );
    }
    let later = t1.elapsed();
    assert!(
        later < FORENSIC_LOCK_BUDGET,
        "three rows inside the window cost less than one budget ({later:?})"
    );
    assert!(
        later >= LOCK_BREAKER_WAIT * 3,
        "each still waited ({later:?})"
    );
    assert!(crate::metrics::forensic_lock_unavailable_count() >= before + 4);
    let recs = rows(tmp.path());
    assert_eq!(recs.len(), 4);
    assert_one_chain(&recs);
    holder.unlock().unwrap();
}

/// #4353 — once the holder lets go, the next append takes the lock and the
/// breaker closes.
#[test]
fn a_released_lock_closes_the_breaker_4353() {
    let _g = lock();
    let tmp = TempDir::new().unwrap();
    let holder = hold_lock(tmp.path());
    let mut w = writer_for(tmp.path());
    w.lock_contended_until = std::time::Instant::now().checked_add(LOCK_BREAKER_WINDOW);
    assert_eq!(
        w.append(pending("ai:row-a")).expect("a"),
        RowOutcome::Written
    );
    assert!(w.lock_contended_until.is_some(), "still held: still open");
    holder.unlock().unwrap();
    drop(holder);
    let before = crate::metrics::forensic_lock_unavailable_count();
    assert_eq!(
        w.append(pending("ai:row-b")).expect("b"),
        RowOutcome::Written
    );
    assert!(
        w.lock_contended_until.is_none(),
        "the lock was taken: closed"
    );
    assert_eq!(crate::metrics::forensic_lock_unavailable_count(), before);
}

/// #4353 — an expired window waits the full budget again.
#[test]
fn an_expired_breaker_window_waits_the_full_budget_4353() {
    let _g = lock();
    let tmp = TempDir::new().unwrap();
    let holder = hold_lock(tmp.path());
    let mut w = writer_for(tmp.path());
    w.lock_contended_until = std::time::Instant::now().checked_sub(LOCK_BREAKER_WAIT);
    let t0 = std::time::Instant::now();
    assert_eq!(
        w.append(pending("ai:row-a")).expect("a"),
        RowOutcome::Written
    );
    assert!(t0.elapsed() >= FORENSIC_LOCK_BUDGET);
    holder.unlock().unwrap();
}
