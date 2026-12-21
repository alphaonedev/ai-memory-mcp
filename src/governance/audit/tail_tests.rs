// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::{support_tests::*, *};
use crate::storage::record_forensic_sink_unavailable;

#[test]
fn a_future_dated_file_is_never_the_chain_tail_4203() {
    let tmp = TempDir::new().unwrap();
    let a = serde_json::to_string(&tail_row("a")).unwrap();
    let b = serde_json::to_string(&tail_row("b")).unwrap();
    std::fs::write(
        tmp.path().join("forensic-2026-07-30.jsonl"),
        format!("{a}\n"),
    )
    .unwrap();
    let future = tmp.path().join("forensic-2099-01-01.jsonl");
    std::fs::write(&future, format!("{b}\n")).unwrap();
    let today = 2026_07_31;
    assert_eq!(
        read_chain_tail_as_of(tmp.path(), today).unwrap(),
        Some(tail_row("a").self_hash()),
        "even a PARSEABLE future-dated row is not the tail"
    );
    assert!(future.exists(), "evidence is never deleted");
    let report = inspect_forensic_tail(tmp.path());
    assert_eq!(report.future_dated, vec![future]);
}

/// r1 B1 on #4203 — when ONLY future-dated files hold rows, a chain
/// exists and cannot be continued: an error, never genesis (a genesis
/// row today would fork it). Red on 823cc4c13: `Ok(None)`.
#[test]
fn only_future_dated_rows_are_an_error_never_genesis_4203() {
    let tmp = TempDir::new().unwrap();
    let future = tmp.path().join("forensic-2099-01-01.jsonl");
    let b = serde_json::to_string(&tail_row("b")).unwrap();
    std::fs::write(&future, format!("{b}\n")).unwrap();
    let err = read_chain_tail_as_of(tmp.path(), 2026_07_31)
        .expect_err("rows exist only in a future-dated file: not genesis");
    let typed = err
        .downcast_ref::<ForensicTailUnreadable>()
        .unwrap_or_else(|| panic!("typed outage error: {err:#}"));
    assert_eq!(typed.path, future, "the error names the file holding rows");
    assert!(future.exists(), "evidence is never deleted");

    // Control: a future-dated file with no non-blank line holds no chain.
    let blank = TempDir::new().unwrap();
    std::fs::write(blank.path().join("forensic-2099-01-01.jsonl"), b" \n").unwrap();
    assert_eq!(
        read_chain_tail_as_of(blank.path(), 2026_07_31).unwrap(),
        None
    );
}

/// #4302 (r1 B2 on #4272) — a forensic directory the process cannot
/// write to is an init error: no sink is installed, so the boot path
/// degrades with its signals or refuses under require-mode. Red on
/// 823cc4c13: init succeeded and the writer dropped every row.
#[cfg(unix)]
#[test]
fn init_refuses_a_read_only_forensic_directory_4302() {
    use std::os::unix::fs::PermissionsExt;
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    shutdown();
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("audit");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::File::create(dir.join("probe")).is_ok() {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        eprintln!("SKIP: permission bits do not deny writes here (running as root?)");
        return;
    }
    let r = init(&dir, None);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let err = r.expect_err("a read-only forensic directory is no sink");
    assert!(
        err.downcast_ref::<ForensicTailUnreadable>().is_some(),
        "{err:#}"
    );
    assert!(!is_enabled(), "no sink is installed");
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "the probe leaves nothing behind"
    );
}

/// #4302 — today's daily file present but read-only is an init error too,
/// although its tail reads fine. Red on 823cc4c13: init succeeded.
#[cfg(unix)]
#[test]
fn init_refuses_a_read_only_daily_file_4302() {
    use std::os::unix::fs::PermissionsExt;
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    shutdown();
    let tmp = TempDir::new().unwrap();
    let today = daily_path(tmp.path(), &Utc::now());
    let a = serde_json::to_string(&tail_row("a")).unwrap();
    std::fs::write(&today, format!("{a}\n")).unwrap();
    std::fs::set_permissions(&today, std::fs::Permissions::from_mode(0o400)).unwrap();
    if OpenOptions::new().append(true).open(&today).is_ok() {
        std::fs::set_permissions(&today, std::fs::Permissions::from_mode(0o600)).unwrap();
        eprintln!("SKIP: permission bits do not deny writes here (running as root?)");
        return;
    }
    let r = init(tmp.path(), None);
    std::fs::set_permissions(&today, std::fs::Permissions::from_mode(0o600)).unwrap();
    let err = r.expect_err("a read-only daily file is no sink");
    let typed = err
        .downcast_ref::<ForensicTailUnreadable>()
        .unwrap_or_else(|| panic!("typed outage error: {err:#}"));
    assert_eq!(typed.path, today);
    assert!(!is_enabled(), "no sink is installed");
    assert_eq!(std::fs::read(&today).unwrap(), format!("{a}\n").as_bytes());
}

/// #4322 — the forensic start-up probe (every process start, and doctor)
/// never truncates through a link planted at the OLD predictable probe
/// name. Red on 4434125ca: `init` truncated the victim to 0 bytes.
#[cfg(unix)]
#[test]
fn init_does_not_truncate_through_a_planted_probe_link_4322() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    shutdown();
    let tmp = TempDir::new().unwrap();
    let victim = tmp.path().join("victim.db");
    std::fs::write(&victim, b"precious bytes").unwrap();
    let dir = tmp.path().join("audit");
    std::fs::create_dir(&dir).unwrap();
    std::os::unix::fs::symlink(
        &victim,
        dir.join(format!(
            ".ai-memory-write-probe-{}",
            super::forensic_io::current_pid_for_test()
        )),
    )
    .unwrap();
    let _ = init(&dir, None);
    shutdown();
    let _ = inspect_forensic_tail(&dir);
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"precious bytes",
        "the start-up probe truncated a file through a planted link"
    );
}

/// #4302 — a row the writer cannot persist is counted, not only traced.
#[test]
fn a_dropped_row_is_counted_4302() {
    let before = crate::metrics::forensic_sink_unavailable_count();
    writer_failure(
        "appending to",
        Path::new("/nonexistent/forensic-2026-07-31.jsonl"),
        &std::io::Error::from_raw_os_error(28),
    );
    assert!(crate::metrics::forensic_sink_unavailable_count() > before);
}

/// #4302 — doctor reports a read-only directory as not writable, and a
/// healthy or missing one as writable (a missing one is created at boot).
#[cfg(unix)]
#[test]
fn inspect_reports_writability_4302() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    assert_eq!(inspect_forensic_tail(tmp.path()).not_writable, None);
    assert_eq!(
        inspect_forensic_tail(&tmp.path().join("not-yet")).not_writable,
        None
    );
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let denied = std::fs::File::create(tmp.path().join("probe")).is_err();
    let report = inspect_forensic_tail(tmp.path());
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    if !denied {
        eprintln!("SKIP: permission bits do not deny writes here (running as root?)");
        return;
    }
    let cause = report.not_writable.expect("read-only is not writable");
    assert!(cause.contains("not writable"), "{cause}");
}

/// #4305 — a daily file with a second hard link is refused: appends
/// would also land under a name outside the audit directory. Red on
/// 823cc4c13: the open succeeded.
#[cfg(unix)]
#[test]
fn a_hard_linked_forensic_file_is_refused_4305() {
    let tmp = TempDir::new().unwrap();
    let today = tmp.path().join("forensic-2026-07-31.jsonl");
    std::fs::write(&today, b"").unwrap();
    let outside = tmp.path().join("outside.jsonl");
    std::fs::hard_link(&today, &outside).unwrap();
    for opened in [
        open_forensic_file_for_read(&today),
        open_forensic_file(OpenOptions::new().append(true), &today),
        open_for_append_line_aligned(&today),
    ] {
        let err = opened.expect_err("a hard-linked forensic file is refused");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("hard links"), "{err}");
    }
    std::fs::remove_file(&outside).unwrap();
    assert!(
        open_forensic_file_for_read(&today).is_ok(),
        "one link again: accepted"
    );
}

/// #4310 — every dropped row is counted, but stderr gets at most one
/// line per interval, naming the rows folded into it. Red on 4434125ca:
/// one stderr line per dropped row.
#[test]
fn dropped_rows_are_all_counted_but_stderr_is_rate_limited_4310() {
    let stats = crate::logging::DeliveryStats::default();
    let path = Path::new("/nonexistent/forensic-2026-07-31.jsonl");
    let err = std::io::Error::from_raw_os_error(30);
    let t0 = 1_000_000_u64;
    let before = crate::metrics::forensic_sink_unavailable_count();
    let lines: Vec<String> = (0..10)
        .filter_map(|i| writer_failure_with(&stats, t0 + i, "appending to", path, &err))
        .collect();
    assert!(
        crate::metrics::forensic_sink_unavailable_count() >= before + 10,
        "every dropped row is counted"
    );
    assert_eq!(
        lines.len(),
        1,
        "one stderr line inside the interval: {lines:?}"
    );
    assert!(lines[0].contains("0 further rows"), "{}", lines[0]);

    // A minute later: one more line, naming the 9 rows folded since.
    let later = writer_failure_with(&stats, t0 + 60_000, "appending to", path, &err)
        .expect("a line is due after the interval");
    assert!(later.contains("9 further rows"), "{later}");
    assert!(
        writer_failure_with(&stats, t0 + 60_001, "appending to", path, &err).is_none(),
        "and the limit holds again"
    );
}

/// #4310 (f2r B1) — the tracing ERROR is rate-limited too. `serve` and
/// `mcp` route tracing to stderr, so a per-row ERROR was the flood itself.
/// Red on ed111a9eb: 10 ERROR lines for 10 dropped rows.
#[test]
fn dropped_rows_log_one_error_per_interval_not_per_row_4310() {
    // #4090: tracing capture; run alone in a child (callsite-interest cache).
    if crate::config::run_env_isolated_child_or_spawn(
        "governance::audit::tail_tests::dropped_rows_log_one_error_per_interval_not_per_row_4310",
    ) {
        return;
    }
    let stats = crate::logging::DeliveryStats::default();
    let path = Path::new("/nonexistent/forensic-2026-07-31.jsonl");
    let err = std::io::Error::from_raw_os_error(30);
    let (subscriber, sink) = crate::test_support::error_debug_capture();
    tracing::subscriber::with_default(subscriber, || {
        for i in 0..10 {
            let _ = writer_failure_with(&stats, 1_000_000 + i, "appending to", path, &err);
        }
    });
    let (errors, debugs) = crate::test_support::count_error_and_debug_lines(&sink);
    assert_eq!(errors, 1, "one ERROR per interval, not one per row");
    assert_eq!(debugs, 10, "every dropped row is still traced, at DEBUG");
}

/// #4319 — the exit drain is bounded: a writer that never answers is
/// abandoned at the budget, and the loss is counted, not silent.
#[test]
fn a_drain_that_times_out_is_counted_4319() {
    let (tx, _rx_never_serviced) = std::sync::mpsc::channel::<WriteOp>();
    let before = crate::metrics::forensic_sink_unavailable_count();
    let started = std::time::Instant::now();
    let outcome = drain_writer(&tx, std::time::Duration::from_millis(50));
    assert_eq!(outcome, DrainOutcome::TimedOut);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "the drain must not wait past its budget"
    );
    assert!(crate::metrics::forensic_sink_unavailable_count() > before);
}

/// #4319 — a writer whose thread is gone has nothing to drain.
#[test]
fn a_drain_with_no_writer_thread_is_a_no_op_4319() {
    let (tx, rx) = std::sync::mpsc::channel::<WriteOp>();
    drop(rx);
    assert_eq!(
        drain_writer(&tx, std::time::Duration::from_millis(50)),
        DrainOutcome::NoWriter
    );
}

/// #4319 — a drain against a live writer returns once everything queued
/// before it is on disk.
#[test]
fn a_drain_returns_after_the_queued_rows_are_written_4319() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("forensic-2026-07-31.jsonl");
    enqueue_append_for_test(path.clone(), "{\"row\":1}".to_string());
    assert_eq!(drain_bounded(EXIT_DRAIN_BUDGET), DrainOutcome::Drained);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"row\":1}\n");
}

/// #4319 — with the default (inline) mode, a row is on disk when
/// recording it returns: nothing is queued for exit to lose.
#[test]
fn an_inline_row_is_on_disk_when_recording_returns_4319() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    shutdown();
    assert!(!background_writer_enabled(), "inline is the default");
    let tmp = TempDir::new().unwrap();
    init(tmp.path(), None).unwrap();
    record_decision("agent:4319", "allow", "probe", "", ForensicPayload::new());
    let today = daily_path(tmp.path(), &Utc::now());
    let body = std::fs::read_to_string(&today).expect("written inline, no flush");
    assert_eq!(body.lines().count(), 1, "{body}");
    shutdown();
}

/// #4347 — the exit drain runs once however often it is requested, and
/// every caller gets the same outcome (signal path + `atexit` race).
#[test]
fn the_exit_drain_runs_once_however_often_it_is_asked_4347() {
    let first = drain_at_exit_once();
    let handles: Vec<_> = (0..4)
        .map(|_| std::thread::spawn(drain_at_exit_once))
        .collect();
    for h in handles {
        assert_eq!(h.join().expect("drain thread"), first);
    }
    assert_eq!(drain_at_exit_once(), first);
    assert_eq!(exit_drain_runs(), 1, "one drain, not one per caller");
}

/// #4347 — a row queued after the once-only drain is still written by the
/// exit hook's follow-up barrier (a request acknowledged late).
#[test]
fn a_row_queued_after_the_first_drain_is_written_by_the_exit_hook_4347() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    let _ = drain_at_exit_once();
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("forensic-2026-10-01.jsonl");
    enqueue_append_for_test(path.clone(), "{\"late\":1}".to_string());
    let outcome = exit_drain_hook();
    assert_ne!(
        outcome,
        DrainOutcome::TimedOut,
        "the follow-up barrier completes (F-2/F-3, platform-neutral)"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"late\":1}\n");
}

/// #4347 L-1 — the barrier warning reaches RAW stderr (the unix atexit
/// hook runs after the tracing guard is dropped), not only `tracing`.
#[test]
fn a_vanished_writer_after_a_drained_first_drain_warns_on_raw_stderr_4347() {
    let mut raw: Vec<u8> = Vec::new();
    let out = exit_drain_follow_up(
        DrainOutcome::Drained,
        true,
        true,
        || DrainOutcome::NoWriter,
        &mut raw,
    );
    assert_eq!(out, DrainOutcome::NoWriter);
    let text = String::from_utf8(raw).expect("utf8");
    assert!(text.contains("writer thread is gone"), "{text}");
    assert!(text.contains("#4347"), "{text}");
}

/// #4347 L-3 — `NoWriter` with a writer that WAS started (its thread
/// died, rows lost) is reported once; with no writer ever started it is
/// silent; a writer started only after a `NoWriter` first drain and still
/// alive (barrier `Drained`) is silent too.
#[test]
fn a_no_writer_drain_warns_only_when_a_started_writer_is_gone_4347() {
    for ran_before in [false, true] {
        let mut died: Vec<u8> = Vec::new();
        let out = exit_drain_follow_up(
            DrainOutcome::NoWriter,
            ran_before,
            true,
            || DrainOutcome::NoWriter,
            &mut died,
        );
        assert_eq!(out, DrainOutcome::NoWriter);
        let text = String::from_utf8(died).expect("utf8");
        assert!(
            text.contains("writer thread is gone"),
            "ran_before={ran_before}: {text}"
        );
        let mut lines = text.lines();
        assert!(
            lines.next().is_some() && lines.next().is_none(),
            "one warning, not one per drain: {text}"
        );

        let mut never: Vec<u8> = Vec::new();
        let out = exit_drain_follow_up(
            DrainOutcome::NoWriter,
            ran_before,
            false,
            || DrainOutcome::NoWriter,
            &mut never,
        );
        assert_eq!(out, DrainOutcome::NoWriter);
        assert!(
            never.is_empty(),
            "no writer ever started is silent: {never:?}"
        );
    }
    let mut late: Vec<u8> = Vec::new();
    let out = exit_drain_follow_up(
        DrainOutcome::NoWriter,
        true,
        true,
        || DrainOutcome::Drained,
        &mut late,
    );
    assert_eq!(out, DrainOutcome::Drained);
    assert!(
        late.is_empty(),
        "a live late-started writer is silent: {late:?}"
    );
}

/// #4347 — the healthy and timeout paths add no raw line of their own
/// (`drain_writer` owns the timeout line); a timed-out first drain skips
/// the barrier.
#[test]
fn healthy_and_timed_out_exit_drains_add_no_extra_raw_line_4347() {
    let mut raw: Vec<u8> = Vec::new();
    let out = exit_drain_follow_up(
        DrainOutcome::Drained,
        true,
        true,
        || DrainOutcome::Drained,
        &mut raw,
    );
    assert_eq!(out, DrainOutcome::Drained);
    let out = exit_drain_follow_up(
        DrainOutcome::TimedOut,
        true,
        true,
        || unreachable!("a timed-out first drain skips the barrier"),
        &mut raw,
    );
    assert_eq!(out, DrainOutcome::TimedOut);
    assert!(raw.is_empty(), "{raw:?}");
}

/// #4304 — a row and its newline go out in ONE write call.
#[test]
fn a_row_and_its_newline_are_one_write_4304() {
    struct Calls(Vec<Vec<u8>>);
    impl Write for Calls {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.push(buf.to_vec());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut w = Calls(Vec::new());
    append_record(&mut w, r#"{"row":1}"#).unwrap();
    assert_eq!(w.0, vec![b"{\"row\":1}\n".to_vec()]);
}

/// #4303 — the head-anchor reader never blocks on a FIFO (one hung every
/// db open) and never reads through a symlink or a hard link; each is
/// refused, which reads as a surviving anchor (fail closed).
#[cfg(unix)]
#[test]
fn head_anchor_reader_refuses_a_fifo_and_links_promptly_4303() {
    let tmp = TempDir::new().unwrap();
    let fifo = tmp.path().join("fifo.log");
    let status = super::forensic_io::make_fifo_for_test(&fifo);
    assert!(status.success());
    let (tx, rx) = std::sync::mpsc::channel();
    let p = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(anchor_log_has_a_line(&p));
    });
    let fifo_verdict = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the head-anchor reader HUNG on a FIFO (#4303)");
    assert!(fifo_verdict, "a refused FIFO fails closed");

    let empty = tmp.path().join("empty.log");
    std::fs::write(&empty, b"").unwrap();
    let link = tmp.path().join("link.log");
    std::os::unix::fs::symlink(&empty, &link).unwrap();
    assert!(
        anchor_log_has_a_line(&link),
        "a symlink is refused (fails closed), never read through"
    );
    assert!(!anchor_log_has_a_line(&empty), "control: empty, no anchor");
    let hard = tmp.path().join("hard.log");
    std::fs::hard_link(&empty, &hard).unwrap();
    assert!(anchor_log_has_a_line(&hard), "a hard link is refused");
    assert!(!anchor_log_has_a_line(&tmp.path().join("absent.log")));
}

/// #4199 — an I/O error (here: a file that cannot be opened) is an error.
#[cfg(unix)]
#[test]
fn chain_tail_errors_on_an_unreadable_file_4199() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let p = tmp.path().join("forensic-2026-07-31.jsonl");
    std::fs::write(
        &p,
        format!("{}\n", serde_json::to_string(&tail_row("a")).unwrap()),
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o200)).unwrap();
    if std::fs::read(&p).is_ok() {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        eprintln!("SKIP: permission bits do not deny reads here");
        return;
    }
    let r = read_chain_tail(tmp.path());
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    let err = r.expect_err("an unreadable file is an error, not genesis");
    assert!(
        err.downcast_ref::<ForensicTailUnreadable>().is_some(),
        "{err:#}"
    );
}

/// #4199 — `init` surfaces the typed error, writes nothing, installs no
/// sink (the degraded / require-mode choice is the boot path's).
#[test]
fn init_returns_the_typed_error_and_installs_no_sink_4199() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    shutdown();
    let tmp = TempDir::new().unwrap();
    let p = tmp.path().join("forensic-2026-07-31.jsonl");
    std::fs::write(&p, b"not a forensic row\n").unwrap();
    let err = init(tmp.path(), None).expect_err("nothing parses: no sink");
    assert!(
        err.downcast_ref::<ForensicTailUnreadable>().is_some(),
        "{err:#}"
    );
    assert_eq!(std::fs::read(&p).unwrap(), b"not a forensic row\n");
    assert!(!is_enabled(), "no sink is installed");
}

/// #4199 (f2r review of 15fde1499) — a stuck tail appends ONE row, not
/// one per invocation; a different `(path, cause)` is a new outage.
#[test]
fn outage_row_is_deduplicated_per_path_and_cause_4199() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("m.db");
    drop(crate::storage::open(&db).unwrap());
    let a = outage("/x/forensic-2026-07-31.jsonl", "no parseable row");
    assert_eq!(
        record_forensic_sink_unavailable(&db, &a).unwrap(),
        OutageRecord::Recorded
    );
    assert_eq!(
        record_forensic_sink_unavailable(&db, &a).unwrap(),
        OutageRecord::Duplicate
    );
    let b = outage("/x/forensic-2026-07-31.jsonl", "permission denied");
    assert_eq!(
        record_forensic_sink_unavailable(&db, &b).unwrap(),
        OutageRecord::Recorded
    );
    let conn = crate::storage::open_unmigrated(&db).unwrap();
    assert_eq!(outage_rows(&conn), 2);
}

/// f2r review of 36253cab6 — the dedupe window is one UTC day: a recurrence
/// of the same `(path, cause)` on a later day is attested again.
#[test]
fn outage_dedupe_does_not_outlive_its_day_4199() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("m.db");
    let conn = crate::storage::open(&db).unwrap();
    let a = outage("/x/forensic-2026-07-31.jsonl", "no parseable row");
    assert!(emit_forensic_sink_unavailable_on(&conn, &a, "2026-07-31").unwrap());
    assert!(!emit_forensic_sink_unavailable_on(&conn, &a, "2026-07-31").unwrap());
    assert!(emit_forensic_sink_unavailable_on(&conn, &a, "2026-08-01").unwrap());
    assert_eq!(outage_rows(&conn), 2);
}

/// #4199 (f2r review of 15fde1499) — the recorder never creates,
/// bootstraps or migrates a store: an absent file stays absent and an
/// un-bootstrapped one gains no table.
#[test]
fn outage_recorder_never_creates_or_migrates_a_store_4199() {
    let tmp = TempDir::new().unwrap();
    let err = outage("/x/f.jsonl", "unreadable");
    let absent = tmp.path().join("absent.db");
    assert!(matches!(
        record_forensic_sink_unavailable(&absent, &err).unwrap(),
        OutageRecord::Skipped(_)
    ));
    assert!(!absent.exists(), "an absent store is not created");
    let empty = tmp.path().join("empty.db");
    std::fs::write(&empty, b"").unwrap();
    assert!(matches!(
        record_forensic_sink_unavailable(&empty, &err).unwrap(),
        OutageRecord::Skipped(_)
    ));
    let conn = crate::storage::open_unmigrated(&empty).unwrap();
    let tables: i64 = conn
        .query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))
        .unwrap();
    assert_eq!(tables, 0, "an un-bootstrapped store is not bootstrapped");
}

#[test]
fn is_enabled_reflects_sink_state() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    shutdown();
    assert!(!is_enabled(), "sink starts disabled after shutdown");
    let tmp = TempDir::new().unwrap();
    fresh_init(tmp.path(), None);
    assert!(is_enabled(), "init flips is_enabled to true");
    shutdown();
    assert!(!is_enabled(), "shutdown flips it back");
}
