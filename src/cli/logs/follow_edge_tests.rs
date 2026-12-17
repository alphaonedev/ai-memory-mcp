// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Rotation, symlink, FIFO, and truncation edge-case tests for `cli::logs`.

use super::tail_tests::{
    append, bounded_poll, make_fifo, make_log, make_unopenable, open_state, output,
};
use super::types::*;
use super::*;
use std::io::Write;

/// #8221 - a FIFO at the followed path must not hang the poll: the open uses
/// O_NONBLOCK and the handle's type is checked, so it is the same
/// unopenable posture as a failed open (one note, the held handle keeps
/// draining).
#[cfg(unix)]
#[test]
fn logs_tail_follow_fifo_at_followed_path_does_not_hang_8221() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "one\n");
    let state = open_state(&a, 4);
    fs::rename(&a, dir.path().join("old.zst")).unwrap();
    append(&dir.path().join("old.zst"), "late\n");
    make_fifo(&a);
    let (s, e) = bounded_poll(dir.path(), state).expect("poll hung on a FIFO");
    assert_eq!(s, "late\n", "held handle drained: {s:?}");
    assert_eq!(e.matches("cannot open").count(), 1, "one note: {e:?}");
    assert!(e.ends_with("; still following the open file\n"), "{e:?}");
}

/// #8221 - a FIFO that appears as the newer file is not adopted and does
/// not hang the poll; the old file keeps being followed.
#[cfg(unix)]
#[test]
fn logs_tail_follow_fifo_as_newer_file_is_not_adopted_8221() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log.2026-04-30", "one\n");
    let state = open_state(&a, 4);
    make_fifo(&dir.path().join("ai-memory.log.2026-05-01"));
    append(&a, "two\n");
    let (s, e) = bounded_poll(dir.path(), state).expect("poll hung on a FIFO");
    assert_eq!(s, "two\n", "old file still followed: {s:?}");
    assert_eq!(e, "", "FIFO skipped by entry type, quietly: {e:?}");
}

/// Plant a non-regular `ai-memory.log.old` that sorts above the dated
/// logs: a directory, or (`fifo`) a FIFO.
#[cfg(unix)]
fn plant_shadow(dir: &Path, fifo: bool) {
    let shadow = dir.join("ai-memory.log.old");
    if fifo {
        make_fifo(&shadow);
    } else {
        fs::create_dir(&shadow).unwrap();
    }
}

/// #8222 - a non-regular entry sorting above the followed file must not
/// shadow the next rotated log: the list skips it by its entry type, the
/// follow switches to the newest regular file, quietly, within the bound.
#[cfg(unix)]
fn shadowed_switch(fifo: bool) {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log.2026-10-23", "one\n");
    let state = open_state(&a, 4);
    plant_shadow(dir.path(), fifo);
    make_log(dir.path(), "ai-memory.log.2026-10-24", "next\n");
    let (s, e) = bounded_poll(dir.path(), state).expect("poll hung");
    assert_eq!((s.as_str(), e.as_str()), ("next\n", ""), "{s:?} {e:?}");
}

/// #8222 - the same shadow must not stop the truncation check: a shrunk
/// followed file is noticed and re-read from the start.
#[cfg(unix)]
fn shadowed_truncation(fifo: bool) {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "one\ntwo\n");
    let state = open_state(&a, 8);
    plant_shadow(dir.path(), fifo);
    fs::write(&a, "x\n").unwrap();
    let (s, e) = bounded_poll(dir.path(), state).expect("poll hung");
    assert_eq!(s, "x\n", "truncation seen: {s:?} {e:?}");
    assert!(e.contains("rotated or truncated"), "{e:?}");
}

#[cfg(unix)]
#[test]
fn logs_tail_follow_directory_sorting_last_does_not_shadow_next_log_8222() {
    shadowed_switch(false);
}

#[cfg(unix)]
#[test]
fn logs_tail_follow_fifo_sorting_last_does_not_shadow_next_log_8222() {
    shadowed_switch(true);
}

/// #8222 - a symlink to a directory passes the entry-type filter (a
/// symlink is kept so the handle decides), so the walk down the
/// candidates is what skips it and reaches the real newest log.
#[cfg(unix)]
#[test]
fn logs_tail_follow_symlinked_directory_sorting_last_is_walked_past_8222() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log.2026-10-23", "one\n");
    let state = open_state(&a, 4);
    let target = dir.path().join("elsewhere");
    fs::create_dir(&target).unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join("ai-memory.log.old")).unwrap();
    make_log(dir.path(), "ai-memory.log.2026-10-24", "next\n");
    let (s, e) = bounded_poll(dir.path(), state).expect("poll hung");
    assert_eq!(s, "next\n", "{s:?} {e:?}");
    assert_eq!(e.matches("not a regular file").count(), 1, "{e:?}");
}

#[cfg(unix)]
#[test]
fn logs_tail_follow_directory_sorting_last_keeps_truncation_check_8222() {
    shadowed_truncation(false);
}

#[cfg(unix)]
#[test]
fn logs_tail_follow_fifo_sorting_last_keeps_truncation_check_8222() {
    shadowed_truncation(true);
}

/// Plant a dangling `ai-memory.log.old` symlink: it sorts above the
/// followed `ai-memory.log`, passes the entry-type filter (a symlink is
/// kept) and fails to open.
#[cfg(unix)]
fn plant_dangling(dir: &Path) {
    std::os::unix::fs::symlink(dir.join("nowhere"), dir.join("ai-memory.log.old")).unwrap();
}

/// #8220 - a newer candidate that fails to open must not skip the
/// truncation check of the followed file: the rewritten lines print whole,
/// from offset 0, with the rotation note, and the failed candidate is
/// reported once.
#[cfg(unix)]
#[test]
fn logs_tail_follow_dangling_newer_symlink_keeps_truncation_check_8220() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "n-before-one\nn-before-two\n");
    let mut state = open_state(&a, 26);
    plant_dangling(dir.path());
    fs::write(&a, "fresh-1\n").unwrap();
    let (s1, e1) = poll_once(dir.path(), &mut state);
    assert_eq!(s1, "fresh-1\n", "whole new line: {s1:?} {e1:?}");
    assert!(e1.contains("rotated or truncated"), "{e1:?}");
    assert_eq!(e1.matches("cannot open").count(), 1, "{e1:?}");
    append(&a, "fresh-2\n");
    let (s2, e2) = poll_once(dir.path(), &mut state);
    assert_eq!(s2, "fresh-2\n", "no torn or dropped line: {s2:?}");
    assert_eq!(e2, "", "failed candidate reported once: {e2:?}");
}

/// #8220 - the same shadow must not skip the replacement check: a followed
/// file renamed away and recreated is read from its start.
#[cfg(unix)]
#[test]
fn logs_tail_follow_dangling_newer_symlink_keeps_replacement_check_8220() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "old-1\n");
    let mut state = open_state(&a, 6);
    plant_dangling(dir.path());
    append(&a, "old-2\n");
    fs::rename(&a, dir.path().join("renamed.zst")).unwrap();
    make_log(dir.path(), "ai-memory.log", "new-1\nnew-2\n");
    let (s, e) = poll_once(dir.path(), &mut state);
    assert_eq!(s, "old-2\nnew-1\nnew-2\n", "{s:?} {e:?}");
    assert!(e.contains("rotated or truncated"), "{e:?}");
}

/// Count the cannot-open notes of one poll.
#[cfg(unix)]
fn notes_of(dir: &Path, state: &mut FollowState) -> usize {
    let (_, e) = poll_once(dir, state);
    e.matches("cannot open").count()
}

/// #8220 - a failing newer entry and a failing followed path each keep
/// their own latch: both are reported once, then silence for as long as
/// both failures last (not the pair again on every poll).
#[cfg(unix)]
#[test]
fn logs_tail_follow_two_failing_sources_report_once_each_8220() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "one\n");
    let mut state = open_state(&a, 4);
    plant_dangling(dir.path());
    fs::remove_file(&a).unwrap();
    make_fifo(&a);
    let counts: Vec<usize> = (0..6).map(|_| notes_of(dir.path(), &mut state)).collect();
    assert_eq!(counts, [2, 0, 0, 0, 0, 0], "per-poll notes: {counts:?}");
}

/// #8220 - a newer entry that disappears and later fails again is a new
/// episode and is reported again.
#[cfg(unix)]
#[test]
fn logs_tail_follow_candidate_that_vanishes_and_fails_again_is_reported_8220() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "one\n");
    let mut state = open_state(&a, 4);
    plant_dangling(dir.path());
    let first = notes_of(dir.path(), &mut state);
    let again = notes_of(dir.path(), &mut state);
    fs::remove_file(dir.path().join("ai-memory.log.old")).unwrap();
    let gone = notes_of(dir.path(), &mut state);
    plant_dangling(dir.path());
    let replanted = notes_of(dir.path(), &mut state);
    assert_eq!([first, again, gone, replanted], [1, 0, 0, 1]);
}

/// #8220 - a symlink that sorts above the followed file and points at it
/// is the same file (device and inode of the opened handles), so it is
/// not adopted: nothing is reprinted and the followed name is kept.
#[cfg(unix)]
#[test]
fn logs_tail_follow_alias_of_the_followed_file_is_not_adopted_8220() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "line-1\nline-2\n");
    let mut state = open_state(&a, 14);
    std::os::unix::fs::symlink(&a, dir.path().join("ai-memory.log.latest")).unwrap();
    let (s1, e1) = poll_once(dir.path(), &mut state);
    assert_eq!(
        (s1.as_str(), e1.as_str()),
        ("", ""),
        "no reprint: {s1:?} {e1:?}"
    );
    assert_eq!(state.path, a, "alias name not followed");
    append(&a, "line-3\n");
    let (s2, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s2, "line-3\n");
}

/// #8220 r13 - a symlink that points at an EARLIER log of this session
/// (not the one followed now) is not adopted after a rotation either:
/// nothing is reprinted, the followed name stays, and new lines show.
#[cfg(unix)]
#[test]
fn logs_tail_follow_alias_of_an_earlier_log_is_not_adopted_8220() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log.2026-10-23", "a-1\na-2\n");
    let mut state = open_state(&a, 8);
    let b = make_log(dir.path(), "ai-memory.log.2026-10-24", "b-1\n");
    let (s1, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s1, "b-1\n", "rotated to b: {s1:?}");
    assert_eq!(state.path, b);
    std::os::unix::fs::symlink(&a, dir.path().join("ai-memory.log.latest")).unwrap();
    let (s2, e2) = poll_once(dir.path(), &mut state);
    assert_eq!(
        (s2.as_str(), e2.as_str()),
        ("", ""),
        "no reprint of a: {s2:?} {e2:?}"
    );
    assert_eq!(state.path, b, "alias of an earlier log not followed");
    append(&b, "b-2\n");
    let (s3, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s3, "b-2\n");
}

/// Upper bound on waiting for the birth-time clock to tick.
const BIRTH_TICK_WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(2);

/// Poll step while waiting for the birth-time clock to tick.
const BIRTH_TICK_POLL_STEP: std::time::Duration = std::time::Duration::from_millis(1);

/// File name of the birth-tick probe; removed before the helper returns.
const BIRTH_TICK_PROBE_NAME: &str = "birth-tick-probe";

/// Wait until a fresh scratch file's birth time differs from `old`, so the
/// next log cannot share the deleted log's birth time on a coarse clock.
/// Skipped when `created()` is unavailable or `old` is `None`.
fn wait_for_birth_tick(dir: &Path, old: Option<std::time::SystemTime>) {
    let Some(old) = old else { return };
    let deadline = std::time::Instant::now() + BIRTH_TICK_WAIT_MAX;
    let probe = dir.join(BIRTH_TICK_PROBE_NAME);
    while std::time::Instant::now() < deadline {
        let born = fs::write(&probe, b"").and_then(|()| fs::metadata(&probe)?.created());
        let _ = fs::remove_file(&probe);
        match born {
            Ok(t) if t != old => return,
            Ok(_) => std::thread::sleep(BIRTH_TICK_POLL_STEP),
            Err(_) => return,
        }
    }
}

/// #8220 r15 - the symlink probe tells a link from a file and a missing path.
#[cfg(unix)]
#[test]
fn logs_tail_follow_candidate_is_symlink_distinguishes_link_file_and_missing_8220() {
    let dir = tempfile::tempdir().unwrap();
    let file = make_log(dir.path(), "ai-memory.log.2026-10-23", "a\n");
    let link = dir.path().join("ai-memory.log.latest");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert!(candidate_is_symlink(&link), "symlink");
    assert!(!candidate_is_symlink(&file), "regular file");
    assert!(
        !candidate_is_symlink(&dir.path().join("missing")),
        "missing"
    );
}

/// #8220 r14 - a new log that inherited a deleted log's inode is a new
/// file, not an alias: follow a, rotate to b, delete a, create c. On a
/// filesystem that reuses the inode (ext4) c matches a's (device, inode);
/// the birth time tells them apart. The test asserts adoption only.
#[cfg(unix)]
#[test]
fn logs_tail_follow_new_log_reusing_a_deleted_logs_inode_is_adopted_8220() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log.2026-10-23", "a-1\n");
    let mut state = open_state(&a, 4);
    let b = make_log(dir.path(), "ai-memory.log.2026-10-24", "b-1\n");
    let (s1, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s1, "b-1\n", "rotated to b: {s1:?}");
    assert_eq!(state.path, b);
    let a_born = fs::metadata(&a).and_then(|m| m.created()).ok();
    // The probe lives in the log directory; `poll_once` cannot adopt it
    // because its name lacks the `ai-memory` marker the scan filters on
    // (logs.rs:262-263), and it is removed before `c` is created so `c`
    // can reuse the freed inode of `a`.
    fs::remove_file(&a).unwrap();
    wait_for_birth_tick(dir.path(), a_born);
    assert!(
        fs::symlink_metadata(dir.path().join(BIRTH_TICK_PROBE_NAME)).is_err(),
        "birth-tick probe must be removed before c is created so c can reuse a's inode"
    );
    let c = make_log(dir.path(), "ai-memory.log.2026-10-25", "c-1\nc-2\n");
    let (s2, e2) = poll_once(dir.path(), &mut state);
    assert_eq!(s2, "c-1\nc-2\n", "c printed: {s2:?} {e2:?}");
    assert_eq!(state.path, c, "follower is on c");
}

/// #8220 r14 - a symlink to a MIDDLE log (neither the first nor the one
/// followed now) is an alias too: follow a, rotate to b, rotate to c, then
/// a newer-looking symlink to b is not adopted and nothing is reprinted.
/// Green at the r13 head; it fails when `switch_to` stops recording the
/// log it adopts, because b is recorded nowhere else.
#[cfg(unix)]
#[test]
fn logs_tail_follow_alias_of_a_middle_log_is_not_adopted_8220() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log.2026-10-23", "a-1\n");
    let mut state = open_state(&a, 4);
    let b = make_log(dir.path(), "ai-memory.log.2026-10-24", "b-1\n");
    let (s1, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s1, "b-1\n");
    assert_eq!(state.path, b);
    let c = make_log(dir.path(), "ai-memory.log.2026-10-25", "c-1\n");
    let (s2, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s2, "c-1\n");
    assert_eq!(state.path, c);
    std::os::unix::fs::symlink(&b, dir.path().join("ai-memory.log.latest")).unwrap();
    let (s3, e3) = poll_once(dir.path(), &mut state);
    assert_eq!(
        (s3.as_str(), e3.as_str()),
        ("", ""),
        "no reprint of b: {s3:?} {e3:?}"
    );
    assert_eq!(state.path, c, "alias of a middle log not followed");
    append(&c, "c-2\n");
    let (s4, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s4, "c-2\n");
}

/// #8220 r14 - the identity helper: same device and inode with a
/// different birth time are not the same log, and without a birth time a
/// plain file is never matched while a symlink is.
#[test]
fn logs_tail_follow_identity_birth_time_decides_reuse_8220() {
    use std::time::{Duration, SystemTime};
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
    let t1 = t0 + Duration::from_secs(1);
    let old = FileIdentity {
        dev: 1,
        ino: 7,
        born: Some(t0),
    };
    let reused = FileIdentity {
        dev: 1,
        ino: 7,
        born: Some(t1),
    };
    assert_ne!(old, reused, "same inode, different birth");
    let seen: VecDeque<FileIdentity> = VecDeque::from([old]);
    assert!(seen_contains(&seen, &old, || false));
    assert!(!seen_contains(&seen, &reused, || false));
    assert!(!seen_contains(&seen, &reused, || true));
    let unknown = FileIdentity {
        dev: 1,
        ino: 7,
        born: None,
    };
    assert!(!seen_contains(&seen, &unknown, || false), "plain file kept");
    assert!(seen_contains(&seen, &unknown, || true), "symlink skipped");
}

/// #8220 - after the follower switches past a failing newer entry, the
/// skip note names the file now followed and is not repeated on later polls.
#[cfg(unix)]
#[test]
fn logs_tail_follow_skip_note_names_followed_file_once_per_switch_8220() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log.2026-10-23", "one\n");
    let mut state = open_state(&a, 4);
    plant_dangling(dir.path());
    let b = make_log(dir.path(), "ai-memory.log.2026-10-24", "next\n");
    let (s1, e1) = poll_once(dir.path(), &mut state);
    assert_eq!(s1, "next\n");
    assert_eq!(e1.matches("cannot open").count(), 1, "{e1:?}");
    assert!(e1.contains(&format!("following {}", b.display())), "{e1:?}");
    assert!(!e1.contains("still following"), "stale name");
    let later: Vec<usize> = (0..3).map(|_| notes_of(dir.path(), &mut state)).collect();
    assert_eq!(later, [0, 0, 0], "no repeat after the switch");
}

/// #8148 - the note tail on a failed open: with an inode an unopenable
/// replacement keeps the open handle draining and says exactly that; a
/// failed open proves no rename, so the tail never claims one.
#[cfg(unix)]
#[test]
fn logs_tail_follow_inode_unopenable_replacement_note_tail_8148() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "old-1\nold-2\n");
    let mut state = open_state(&a, 12);
    fs::rename(&a, dir.path().join("old.zst")).unwrap();
    append(&dir.path().join("old.zst"), "late\n");
    fs::write(&a, "n1\n").unwrap();
    if !make_unopenable(&a) {
        return;
    }
    let (s, e) = poll_once(dir.path(), &mut state);
    assert_eq!(s, "late\n", "old handle drained: {s:?}");
    assert!(e.ends_with("; still following the open file\n"), "{e:?}");
    assert!(!e.contains("renamed"), "no unproven rename claim");
}

/// #8148 - the same exact tail without an inode.
#[cfg(unix)]
#[test]
fn logs_tail_follow_no_inode_unopenable_note_tail_8148() {
    NO_INODE_FOR_TEST.set(true);
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "one\ntwo\n");
    let mut state = open_state(&a, 8);
    if !make_unopenable(&a) {
        return;
    }
    let (_, e) = poll_once(dir.path(), &mut state);
    assert!(e.ends_with("; still following the open file\n"), "{e:?}");
}

/// #8097 - the sink sees lines while the read is still going: the first
/// sink call truncates the file, so a reader that streams stops once its
/// buffered chunk is used up, while one that collected every line first
/// and replayed them afterwards would still deliver all of them.
#[test]
fn read_lines_from_handle_sink_sees_lines_before_loop_ends_8097() {
    const LINES: usize = 2_000;
    let dir = tempfile::tempdir().unwrap();
    let body = format!("{}\n", "x".repeat(63)).repeat(LINES);
    let path = make_log(dir.path(), "ai-memory.log", &body);
    let mut file = fs::File::open(&path).unwrap();
    let mut calls = 0_usize;
    read_lines_from_handle(&mut file, 0, false, &mut |_| {
        calls += 1;
        if calls == 1 {
            fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(0)
                .unwrap();
        }
        Ok(())
    })
    .unwrap();
    assert!(calls >= 1, "the sink ran");
    assert!(
        calls < LINES,
        "lines streamed to the sink while reading, not replayed after: {calls}"
    );
}

/// #8006 - a fragment that ends inside a multi-byte character is held,
/// not an error; once its newline arrives the line prints whole. A
/// complete line of invalid UTF-8 prints lossily.
#[test]
fn logs_tail_follow_holds_partial_utf8_8006() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ai-memory.log.2026-04-30");
    fs::write(&path, b"caf\xC3").unwrap();
    let mut state = open_state(&path, 0);
    let (held, _) = poll_once(dir.path(), &mut state);
    assert_eq!(held, "", "fragment held: {held:?}");
    let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(b"\xA9\nbad\xFF\n").unwrap();
    let (s, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s, "caf\u{e9}\nbad\u{fffd}\n", "got: {s:?}");
    let (initial, offset, _, _) =
        tail_then_offset_with(&path, 10, &Filters::default(), true, || {}).unwrap();
    assert_eq!(initial.len(), 2);
    assert_eq!(offset, 11);
}

/// #7946 - truncation of the followed file restarts from offset 0.
#[test]
fn logs_tail_follow_survives_truncation_7946() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log.2026-04-30", "aaaa\nbbbb\n");
    let mut state = open_state(&a, 10);
    fs::write(&a, "c\n").unwrap();
    let (s, e) = poll_once(dir.path(), &mut state);
    assert_eq!(s, "c\n", "got: {s:?}");
    assert!(e.contains("rotated or truncated"), "stderr note: {e:?}");
}

/// #7946 - rename-and-recreate under the same name (new inode, larger file).
#[cfg(unix)]
#[test]
fn logs_tail_follow_survives_rename_recreate_7946() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "old-line-one\n");
    let mut state = open_state(&a, 13);
    fs::rename(&a, dir.path().join("old.zst")).unwrap();
    fs::write(&a, "longer-new-line\nz\n").unwrap();
    let (s, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s, "longer-new-line\nz\n", "got: {s:?}");
}

/// #7950 - the writer appends to the RENAMED old file before it reopens the
/// path; those bytes must be printed before the new file's first line.
#[cfg(unix)]
#[test]
fn logs_tail_follow_drains_renamed_old_file_before_switch_7950() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log", "first\n");
    let mut state = open_state(&a, 6);
    let old = dir.path().join("old.zst");
    fs::rename(&a, &old).unwrap();
    append(&old, "late-old\n");
    fs::write(&a, "fresh-new\n").unwrap();
    let (s, _) = poll_once(dir.path(), &mut state);
    assert_eq!(
        s, "late-old\nfresh-new\n",
        "old tail precedes new file: {s:?}"
    );
}

/// One `follow_poll` against `dir`, returning (stdout, stderr). No sleeps,
/// no threads: every test drives the poll seam directly.
pub(super) fn poll_once(dir: &Path, state: &mut FollowState) -> (String, String) {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    {
        let mut out = output(&mut stdout, &mut stderr);
        follow_poll(dir, state, &Filters::default(), &mut out).unwrap();
    }
    (
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

/// #7963 - an unterminated final fragment at the tail pass is not printed
/// as a line; the follow phase prints it whole once its newline arrives.
#[test]
fn logs_tail_follow_holds_partial_last_line_7963() {
    let dir = tempfile::tempdir().unwrap();
    let path = make_log(dir.path(), "ai-memory.log.2026-04-30", "first\npart");
    let (initial, offset, id, file) =
        tail_then_offset_with(&path, 10, &Filters::default(), true, || {}).unwrap();
    assert_eq!(initial, vec!["first".to_string()], "fragment must be held");
    assert_eq!(offset, 6, "offset stops before the fragment");
    let mut state = FollowState {
        path: path.clone(),
        offset,
        id,
        file,
        fingerprint: Vec::new(),
        unreadable: None,
        candidate_unreadable: None,
        seen: VecDeque::new(),
    };
    append(&path, "ial\n");
    let (s, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s, "partial\n", "line printed whole, once: {s:?}");
    // A plain tail (nothing follows) still prints the unterminated line.
    let (plain, _, _, _) =
        tail_then_offset_with(&path, 10, &Filters::default(), false, || {}).unwrap();
    assert_eq!(plain, vec!["first".to_string(), "partial".to_string()]);
    let plain_frag = make_log(dir.path(), "ai-memory.log.2026-05-01", "only\nfrag");
    let (plain, _, _, _) =
        tail_then_offset_with(&plain_frag, 10, &Filters::default(), false, || {}).unwrap();
    assert_eq!(plain, vec!["only".to_string(), "frag".to_string()]);
}

/// #7964 - the followed newest file is renamed away while an older log
/// exists: keep the old handle, never go back to the older file.
#[test]
fn logs_tail_follow_keeps_handle_when_newest_renamed_away_7964() {
    let dir = tempfile::tempdir().unwrap();
    make_log(dir.path(), "ai-memory.log.2026-04-29", "older-line\n");
    let newest = make_log(dir.path(), "ai-memory.log.2026-04-30", "x\n");
    let file = fs::File::open(&newest).unwrap();
    let mut state = FollowState {
        path: newest.clone(),
        offset: 2,
        id: file.metadata().ok().as_ref().and_then(file_id),
        file,
        fingerprint: Vec::new(),
        unreadable: None,
        candidate_unreadable: None,
        seen: VecDeque::new(),
    };
    let moved = dir.path().join("ai-memory.log.2026-04-30.zst");
    fs::rename(&newest, &moved).unwrap();
    append(&moved, "late\n");
    let (s, _) = poll_once(dir.path(), &mut state);
    assert_eq!(s, "late\n", "old handle drained, older file not reprinted");
    assert_eq!(state.path, newest, "still following the renamed file");
}

/// #7965 - truncate then regrow past the old offset between two polls on
/// the same inode: the new head must not be lost.
#[test]
fn logs_tail_follow_detects_truncate_then_regrow_7965() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_log(dir.path(), "ai-memory.log.2026-04-30", "aaaa\nbbbb\n");
    let file = fs::File::open(&a).unwrap();
    let id = file.metadata().ok().as_ref().and_then(file_id);
    let mut state = FollowState::new(a.clone(), 10, id, file);
    fs::write(&a, "cc\ndd\nee\nffffff\n").unwrap();
    let (s, e) = poll_once(dir.path(), &mut state);
    assert_eq!(s, "cc\ndd\nee\nffffff\n", "re-read from the start: {s:?}");
    assert!(e.contains("rotated or truncated"), "stderr note: {e:?}");
    // Plain growth keeps the fingerprint valid: no note, no re-read.
    append(&a, "gg\n");
    let (s, e) = poll_once(dir.path(), &mut state);
    assert_eq!(s, "gg\n", "growth printed once: {s:?}");
    assert!(e.is_empty(), "no truncation note on growth: {e:?}");
}
