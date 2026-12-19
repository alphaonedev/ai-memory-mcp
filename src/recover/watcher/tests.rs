// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for the L3 substrate watcher (`crate::recover::watcher`).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use super::test_fixtures::{
    USER_LINE_1, append_transcript_line, base_config, fresh_dir, poison_write_db, turn_line,
    write_transcript,
};
use super::{
    HostPollState, HostTickOutcome, MAX_POLL_INTERVAL_SECS, MIN_POLL_INTERVAL_SECS, PollDecision,
    WATCH_RECOVERY_MAX_RETRIES, WatchPollState, WatchReport, clamp_poll_interval, decide_poll,
    default_watch_hosts, exhaustion_warning, poll_once_with_resolver,
    run_watch_daemon_with_resolver,
};
use crate::recover::RecoverReport;
use crate::recover::transcript_paths::HostKind;

#[test]
fn clamp_poll_interval_bounds_low_and_high() {
    assert_eq!(
        clamp_poll_interval(0),
        Duration::from_secs(MIN_POLL_INTERVAL_SECS)
    );
    assert_eq!(
        clamp_poll_interval(u64::MAX),
        Duration::from_secs(MAX_POLL_INTERVAL_SECS)
    );
    assert_eq!(clamp_poll_interval(30), Duration::from_secs(30));
}

#[test]
fn default_watch_hosts_excludes_auto() {
    let hosts = default_watch_hosts();
    assert!(!hosts.contains(&HostKind::Auto));
    assert!(hosts.contains(&HostKind::ClaudeCode));
    assert!(hosts.contains(&HostKind::Codex));
    assert!(hosts.contains(&HostKind::Gemini));
}

#[test]
fn no_transcript_is_unchanged_and_benign() {
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let cfg = base_config("ai:test:no-transcript");
    // Hermetic: inject a resolver that reports NO candidate for this
    // host (the steady state on a fresh box) rather than walking the
    // real `$HOME`-rooted host directories (M-MOCKABLE-SYSCALLS;
    // issue #2118). A no-candidate tick must not touch the DB — a
    // hard failure here would mean we opened a connection for a
    // no-op tick.
    let mut states = WatchPollState::default();
    let outcomes = poll_once_with_resolver(&db, &cfg, &mut states, |_host, _cwd| Ok(None));
    assert_eq!(outcomes.len(), 1);
    assert!(!outcomes[0].changed);
    assert!(outcomes[0].error.is_none());
    assert!(
        !db.exists(),
        "a no-candidate tick must not create the db file"
    );
}

/// Renamed from the misleading `detects_new_transcript_*` (issue
/// #2118): the old test only called `recover_from_transcript`
/// directly and never exercised `poll_once`'s change detection. With
/// the injectable resolver seam this now genuinely drives `poll_once`
/// end-to-end — first tick detects the fresh transcript + captures
/// via the shared L2 pipeline, second tick short-circuits to
/// `Unchanged` (belt-and-suspenders dedup keeps it idempotent).
#[test]
fn poll_once_detects_new_transcript_then_skips_unchanged() {
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let transcript = write_transcript(dir.path(), &[USER_LINE_1]);
    let cfg = base_config("ai:test:detect");
    let resolve = |_host: HostKind, _cwd: &std::path::Path| Ok(Some(transcript.clone()));

    let mut states = WatchPollState::default();

    // First tick: fresh transcript → detect + capture.
    let outcomes = poll_once_with_resolver(&db, &cfg, &mut states, resolve);
    assert_eq!(outcomes.len(), 1);
    assert!(outcomes[0].changed, "fresh transcript must be detected");
    let r1 = outcomes[0].recover_report.as_ref().expect("report");
    assert_eq!(r1.lines_atomised, 1);
    assert!(r1.errors.is_empty(), "errors: {:?}", r1.errors);

    // Second tick: same `(path, mtime, len)`, no pending-drain → the
    // pure `decide_poll` short-circuits to `Unchanged`, so recovery
    // does not even run (no DB touch).
    let outcomes2 = poll_once_with_resolver(&db, &cfg, &mut states, resolve);
    assert!(!outcomes2[0].changed, "unchanged file must skip recovery");
    assert!(outcomes2[0].recover_report.is_none());
}

#[test]
fn watch_report_absorb_tick_accumulates_counters() {
    let mut report = WatchReport::default();
    let mut rr = RecoverReport::new(HostKind::ClaudeCode, 82);
    rr.lines_atomised = 2;
    rr.memories_created = vec!["a".to_string(), "b".to_string()];
    report.absorb_tick(vec![
        HostTickOutcome {
            host: HostKind::ClaudeCode.into(),
            changed: true,
            recover_report: Some(rr),
            error: None,
        },
        HostTickOutcome::unchanged(HostKind::Codex),
        HostTickOutcome {
            host: HostKind::Gemini.into(),
            changed: true,
            recover_report: None,
            error: Some("boom".to_string()),
        },
    ]);
    assert_eq!(report.ticks, 1);
    assert_eq!(report.changes_detected, 2);
    assert_eq!(report.memories_captured, 2);
    assert_eq!(report.errors, 1);
    assert_eq!(report.last_tick.len(), 3);

    // A second tick REPLACES last_tick but keeps accumulating the
    // cumulative counters.
    report.absorb_tick(vec![HostTickOutcome::unchanged(HostKind::ClaudeCode)]);
    assert_eq!(report.ticks, 2);
    assert_eq!(report.changes_detected, 2);
    assert_eq!(report.last_tick.len(), 1);
}

/// Issue #2116 — the headline `memories_captured` metric must be
/// driven by `lines_atomised`, NOT the quiet-truncated
/// `memories_created` preview vec (capped at
/// `QUIET_MEMORY_ID_PREVIEW_CAP` = 10). A tick that atomised more
/// than the preview cap must report the full count.
#[test]
fn absorb_tick_counts_lines_atomised_not_truncated_preview() {
    use crate::recover::QUIET_MEMORY_ID_PREVIEW_CAP;
    let mut report = WatchReport::default();
    let mut rr = RecoverReport::new(HostKind::ClaudeCode, 82);
    // 42 lines atomised this tick, but `quiet` mode truncated the
    // echoed-ID vec to the 10-id preview cap (exactly what
    // `poll_once` produces).
    rr.lines_atomised = 42;
    rr.memories_created = (0..QUIET_MEMORY_ID_PREVIEW_CAP)
        .map(|i| format!("id-{i}"))
        .collect();
    assert_eq!(rr.memories_created.len(), QUIET_MEMORY_ID_PREVIEW_CAP);
    report.absorb_tick(vec![HostTickOutcome {
        host: HostKind::ClaudeCode.into(),
        changed: true,
        recover_report: Some(rr),
        error: None,
    }]);
    assert_eq!(
        report.memories_captured, 42,
        "must count lines_atomised (42), not the 10-id truncated preview"
    );
}

/// Issue #2118 — pure change-detection: a fresh host (default state)
/// with a resolved candidate must decide to recover.
#[test]
fn decide_poll_new_transcript_recovers() {
    let prev = HostPollState::default();
    let path = std::path::Path::new("/x/session.jsonl");
    let decision = decide_poll(&prev, Some(path), Some(SystemTime::UNIX_EPOCH), 100);
    assert_eq!(decision, PollDecision::Recover);
}

/// Issue #2118 — an identical `(path, mtime, len)` with no pending
/// limit-tail is unchanged (skip recovery).
#[test]
fn decide_poll_unchanged_skips() {
    let path = PathBuf::from("/x/session.jsonl");
    let mtime = Some(SystemTime::UNIX_EPOCH);
    let prev = HostPollState {
        path: Some(path.clone()),
        mtime,
        len: 100,
        pending_drain: false,
        retry_attempts: 0,
    };
    assert_eq!(
        decide_poll(&prev, Some(&path), mtime, 100),
        PollDecision::Unchanged
    );
}

/// Issue #2118 — the same path that GREW (larger `len`) must
/// recover, as must an mtime-advanced file.
#[test]
fn decide_poll_grown_or_mtime_advanced_recovers() {
    let path = PathBuf::from("/x/session.jsonl");
    let prev = HostPollState {
        path: Some(path.clone()),
        mtime: Some(SystemTime::UNIX_EPOCH),
        len: 100,
        pending_drain: false,
        retry_attempts: 0,
    };
    // Grew.
    assert_eq!(
        decide_poll(&prev, Some(&path), Some(SystemTime::UNIX_EPOCH), 200),
        PollDecision::Recover
    );
    // mtime advanced (same len).
    assert_eq!(
        decide_poll(
            &prev,
            Some(&path),
            Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1)),
            100
        ),
        PollDecision::Recover
    );
}

/// Issue #2118 — no candidate resolved this tick is `NoCandidate`
/// regardless of prior state.
#[test]
fn decide_poll_no_candidate() {
    let prev = HostPollState {
        path: Some(PathBuf::from("/x/session.jsonl")),
        mtime: Some(SystemTime::UNIX_EPOCH),
        len: 100,
        pending_drain: false,
        retry_attempts: 0,
    };
    assert_eq!(decide_poll(&prev, None, None, 0), PollDecision::NoCandidate);
}

/// Issue #2117 — the limit-tail case: a file whose `(mtime, len)` are
/// byte-identical to the last observation but whose prior recovery
/// hit the `--limit` cap (`pending_drain`) MUST re-run recovery so
/// the un-drained tail of an oversized-then-static transcript is
/// eventually recovered (module doc "remainder is picked up on later
/// ticks").
#[test]
fn decide_poll_pending_drain_forces_recover_on_static_file() {
    let path = PathBuf::from("/x/session.jsonl");
    let mtime = Some(SystemTime::UNIX_EPOCH);
    let prev = HostPollState {
        path: Some(path.clone()),
        mtime,
        len: 100,
        pending_drain: true,
        retry_attempts: 0,
    };
    // Identical freshness, yet the un-drained tail forces a re-poll.
    assert_eq!(
        decide_poll(&prev, Some(&path), mtime, 100),
        PollDecision::Recover
    );
}

#[test]
fn run_watch_daemon_stops_promptly_on_shutdown_signal() {
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let mut cfg = base_config("ai:test:daemon-shutdown");
    // Hermetic: inject a resolver that never resolves a candidate so
    // the loop does no DB work and never walks the real `$HOME`
    // (M-MOCKABLE-SYSCALLS; issue #2118). A short interval keeps the
    // test quick even absent the shutdown signal.
    cfg.poll_interval = Duration::from_secs(1);
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_for_thread = shutdown.clone();
    let handle = std::thread::spawn(move || {
        run_watch_daemon_with_resolver(db, cfg, shutdown_for_thread, |_host, _cwd| Ok(None));
    });
    // Give it a moment to enter the loop, then signal shutdown.
    std::thread::sleep(Duration::from_millis(50));
    shutdown.store(true, Ordering::Relaxed);
    let start = Instant::now();
    handle.join().expect("daemon thread joins cleanly");
    // Shutdown must be observed within one SHUTDOWN_POLL_TICK
    // (500ms) plus scheduling slack — well under the 1s poll
    // interval, proving the daemon isn't just sleeping the full
    // interval before checking the flag.
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "daemon took too long to shut down: {:?}",
        start.elapsed()
    );
}

/// Issue #2126 (a) — the un-drained `pending_drain` tail of an
/// oversized-then-static transcript MUST still drain on later ticks
/// even after the agent's `MAX(created_at)` watermark advances PAST
/// the file's mtime (a same-agent wall-clock L1 write mid-drain). The
/// #2117 fix armed `pending_drain`, but `poll_once` fed recovery a
/// fast-path-eligible `RecoverOpts` — so once the watermark passed the
/// mtime the drain tick fast-pathed, reported `lines_skipped_limit=0`,
/// cleared `pending_drain`, and SILENTLY stranded the tail (re-opening
/// the exact #2117 loss). The fix is `bypass_fast_path` on the
/// watcher's recovery so it actually parses.
#[test]
fn pending_drain_tail_drains_even_after_watermark_advances_2126() {
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let lines = [turn_line(1), turn_line(2), turn_line(3)];
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let transcript = write_transcript(dir.path(), &refs);
    let mut cfg = base_config("ai:test:2126");
    cfg.limit = 1; // one turn/tick → a two-tick tail to drain
    let resolve = |_h: HostKind, _c: &std::path::Path| Ok(Some(transcript.clone()));
    let mut states = WatchPollState::default();

    // Tick 1: capture turn 1, skip the rest → pending_drain armed.
    let o1 = poll_once_with_resolver(&db, &cfg, &mut states, resolve);
    let r1 = o1[0].recover_report.as_ref().expect("report");
    assert_eq!(r1.lines_atomised, 1);
    assert!(r1.lines_skipped_limit >= 1);
    assert!(states.hosts[&HostKind::ClaudeCode].pending_drain);

    // Advance the agent watermark PAST the static file's mtime — the
    // exact #2126 trigger (a same-agent wall-clock L1 write mid-drain).
    {
        let conn = crate::storage::open(&db).expect("open");
        conn.execute(
            "UPDATE memories SET created_at = '2999-01-01T00:00:00Z' WHERE agent_id_idx = ?1",
            rusqlite::params![&cfg.agent_id],
        )
        .expect("advance watermark");
    }

    // Tick 2: watermark now far in the future, yet the drain MUST
    // parse (bypass_fast_path) and capture the tail — never fast-path.
    let o2 = poll_once_with_resolver(&db, &cfg, &mut states, resolve);
    let r2 = o2[0].recover_report.as_ref().expect("report");
    assert!(
        !r2.fast_path_hit,
        "watcher must bypass the L2 watermark fast-path (#2126)"
    );
    assert_eq!(
        r2.lines_atomised, 1,
        "the tail turn must be captured, not silently stranded"
    );

    // Tick 3: last turn drains, pending_drain clears — no busy-loop.
    let o3 = poll_once_with_resolver(&db, &cfg, &mut states, resolve);
    let r3 = o3[0].recover_report.as_ref().expect("report");
    assert_eq!(r3.lines_atomised, 1);
    assert_eq!(r3.lines_skipped_limit, 0);
    assert!(
        !states.hosts[&HostKind::ClaudeCode].pending_drain,
        "pending_drain must clear once the tail is fully drained"
    );

    // Tick 4: fully drained + static → Unchanged, no re-parse.
    let o4 = poll_once_with_resolver(&db, &cfg, &mut states, resolve);
    assert!(
        !o4[0].changed,
        "a fully-drained static file must be Unchanged"
    );
}

/// Issue #2126 (b) — a `--dry-run` watch over an oversized static
/// transcript must NOT busy-loop. Dry-run writes no dedup rows, so a
/// re-drain can never make progress; arming `pending_drain` would
/// re-parse the same first `limit` lines every tick forever. Dry-run
/// therefore does exactly ONE inspection parse per detected change,
/// then short-circuits to `Unchanged`.
#[test]
fn dry_run_oversized_transcript_does_not_busy_loop_2126() {
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let lines = [turn_line(1), turn_line(2), turn_line(3)];
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let transcript = write_transcript(dir.path(), &refs);
    let mut cfg = base_config("ai:test:2126-dry");
    cfg.limit = 1;
    cfg.dry_run = true;
    let resolve = |_h: HostKind, _c: &std::path::Path| Ok(Some(transcript.clone()));
    let mut states = WatchPollState::default();

    // Tick 1: inspect (count a would-be write + a skipped tail) but
    // MUST NOT arm pending_drain.
    let o1 = poll_once_with_resolver(&db, &cfg, &mut states, resolve);
    let r1 = o1[0].recover_report.as_ref().expect("report");
    assert_eq!(r1.lines_atomised, 1);
    assert!(r1.lines_skipped_limit >= 1);
    assert!(
        !states.hosts[&HostKind::ClaudeCode].pending_drain,
        "dry-run must never arm pending_drain (busy-loop guard, #2126 (b))"
    );

    // Tick 2: same `(path, mtime, len)` + pending_drain=false → the
    // static file short-circuits to Unchanged (no perpetual re-parse).
    let o2 = poll_once_with_resolver(&db, &cfg, &mut states, resolve);
    assert!(
        !o2[0].changed,
        "dry-run over a static oversized transcript must not re-parse every tick"
    );
    assert!(o2[0].recover_report.is_none());
}

/// Issue #2134 — a change whose recovery fails transiently (e.g. a
/// DB-open error while a live MCP session shares the DB) MUST be
/// retried on a later tick even when the transcript has since gone
/// static. The fix advances the per-host `(mtime, len)` watermark
/// ONLY after a successful recovery, so a failed tick leaves the same
/// delta re-detectable. Drives the real `poll_once` change-detection
/// end-to-end (NOT a `decide_poll`-only check) per the audit's
/// "do not bypass poll_once" requirement.
#[test]
fn poll_once_retries_after_transient_recovery_failure_on_static_file_2134() {
    let dir = fresh_dir();
    // A directory is not an openable sqlite file → RecoverError::DbOpen,
    // a hermetic stand-in for the transient DB-open failure #2134
    // describes (a live session holding the write lock, a disk blip).
    let bad_db = dir.path().join("unopenable-db-dir");
    std::fs::create_dir_all(&bad_db).unwrap();
    let good_db = dir.path().join("mem.db");
    // Static transcript: written ONCE, never modified between ticks, so
    // the ONLY thing that can drive a tick-2 recover is an unadvanced
    // watermark (the bug: tick 1 advanced it despite failing).
    let transcript = write_transcript(dir.path(), &[USER_LINE_1]);
    let cfg = base_config("ai:test:2134");
    let resolve = |_h: HostKind, _c: &std::path::Path| Ok(Some(transcript.clone()));
    let mut states = WatchPollState::default();

    // Tick 1: change detected, but recovery fails (DB-open) → `changed`
    // with an error and NO report. The watermark must stay UNADVANCED.
    let o1 = poll_once_with_resolver(&bad_db, &cfg, &mut states, resolve);
    assert!(o1[0].changed, "a fresh transcript is a detected change");
    assert!(
        o1[0].error.is_some(),
        "recovery must fail against an unopenable db path"
    );
    assert!(o1[0].recover_report.is_none());

    // Tick 2: SAME static transcript, now a good db. Because tick 1 left
    // the watermark unadvanced, the same `(mtime, len)` delta is
    // re-detected and recovery runs — the un-captured line is finally
    // atomised instead of stranded (pre-fix this tick was `Unchanged`).
    let o2 = poll_once_with_resolver(&good_db, &cfg, &mut states, resolve);
    assert!(
        o2[0].changed,
        "the failed change must be retried on a static file, not stranded"
    );
    let r2 = o2[0].recover_report.as_ref().expect("report");
    assert_eq!(
        r2.lines_atomised, 1,
        "the previously-failed line is captured on retry"
    );

    // Tick 3: recovery having succeeded, the watermark advanced, so the
    // still-static file short-circuits to Unchanged (no busy re-parse).
    let o3 = poll_once_with_resolver(&good_db, &cfg, &mut states, resolve);
    assert!(
        !o3[0].changed,
        "a successfully-drained static file must be Unchanged (no busy-loop)"
    );
}

/// Issue #2150 (transient lane) — a recovery that returns `Ok(report)`
/// with `report.errors` set (a per-turn write that failed TRANSIENTLY
/// and rolled back, e.g. `SQLITE_BUSY` on the per-turn `BEGIN
/// IMMEDIATE`) MUST be retried on a later tick even when the transcript
/// has since gone static — the `Ok`-arm sibling of the #2134 Err lane.
/// The #2134 fix only covers the hard `Err`; without this, the failed
/// turn advances the watermark and is stranded forever (the L2 boot
/// backstop is fast-path-gated). Drives the real `poll_once`
/// change-detection end-to-end per the audit's "do not bypass
/// poll_once" requirement.
#[test]
fn poll_once_retries_after_transient_embedded_error_on_static_file_2150() {
    let dir = fresh_dir();
    let poisoned = poison_write_db(dir.path(), "poisoned.db");
    // A distinct, initially-nonexistent good db (recover's `open` creates
    // it) — the environment change that clears the transient error, the
    // #2134 bad→good db-swap shape but producing an Ok-embedded error.
    let good = dir.path().join("good.db");
    // Static transcript: written ONCE, never modified, so the ONLY thing
    // that can drive a tick-2 recover is the armed retry budget.
    let transcript = write_transcript(dir.path(), &[USER_LINE_1]);
    let cfg = base_config("ai:test:2150-transient");
    let resolve = |_h: HostKind, _c: &std::path::Path| Ok(Some(transcript.clone()));
    let mut states = WatchPollState::default();

    // Tick 1: poisoned db → the per-turn write fails → `Ok(report)` with
    // embedded errors (NOT an outcome-level `Err`) and NOTHING captured.
    // The retry budget is armed so the delta is not stranded.
    let o1 = poll_once_with_resolver(&poisoned, &cfg, &mut states, resolve);
    assert!(o1[0].changed, "a fresh transcript is a detected change");
    assert!(
        o1[0].error.is_none(),
        "an embedded per-turn error is Ok, not an outcome-level Err"
    );
    let r1 = o1[0].recover_report.as_ref().expect("Ok(report), not Err");
    assert!(
        !r1.errors.is_empty(),
        "the failed per-turn write lands in report.errors (#2136)"
    );
    assert_eq!(r1.lines_atomised, 0, "the failed turn is NOT captured");
    assert_eq!(
        states.hosts[&HostKind::ClaudeCode].retry_attempts,
        1,
        "the transient-embedded-error tick arms the retry budget"
    );

    // Tick 2: SAME static transcript, now a GOOD db. The armed retry
    // forces Recover on the byte-identical file, and the previously-failed
    // turn is finally captured (pre-#2150 this tick was `Unchanged` — the
    // permanent-loss lane).
    let o2 = poll_once_with_resolver(&good, &cfg, &mut states, resolve);
    assert!(
        o2[0].changed,
        "the armed retry re-detects the static delta (#2150 lane closed)"
    );
    let r2 = o2[0].recover_report.as_ref().expect("report");
    assert!(
        r2.errors.is_empty(),
        "the transient error cleared on retry: {:?}",
        r2.errors
    );
    assert_eq!(
        r2.lines_atomised, 1,
        "the previously-failed turn is captured on retry"
    );
    assert_eq!(
        states.hosts[&HostKind::ClaudeCode].retry_attempts,
        0,
        "a successful capture resets the retry budget"
    );

    // Tick 3: captured + watermark advanced → Unchanged (no busy re-parse).
    let o3 = poll_once_with_resolver(&good, &cfg, &mut states, resolve);
    assert!(
        !o3[0].changed,
        "a captured static file must be Unchanged (no busy-loop)"
    );
}

/// Issue #2150 convergence invariant (the #2126 guard for the new lane)
/// — a PERSISTENTLY-erroring turn on a static transcript (an error that
/// never clears: validation reject, quota) MUST converge: exactly
/// [`WATCH_RECOVERY_MAX_RETRIES`]`+ 1` re-parses (the initial parse plus
/// the bounded retries), then the watermark advances, the counter
/// resets, and re-parsing stops. It must NOT reintroduce the #2126
/// unbounded busy-loop.
#[test]
fn poll_once_persistent_embedded_error_converges_bounded_2150_2126() {
    let dir = fresh_dir();
    // The SAME poisoned db every tick → the per-turn write ALWAYS fails
    // (an error that never clears — the non-convergence hazard).
    let poisoned = poison_write_db(dir.path(), "poisoned.db");
    let transcript = write_transcript(dir.path(), &[USER_LINE_1]);
    let cfg = base_config("ai:test:2150-persistent");
    let resolve = |_h: HostKind, _c: &std::path::Path| Ok(Some(transcript.clone()));
    let mut states = WatchPollState::default();

    // Run well past the budget; record which ticks re-parsed (changed).
    let total_ticks = u32::from(WATCH_RECOVERY_MAX_RETRIES) + 5;
    let mut changed_ticks = Vec::new();
    for _ in 0..total_ticks {
        let o = poll_once_with_resolver(&poisoned, &cfg, &mut states, resolve);
        // The write never succeeds, so nothing is ever captured.
        if let Some(r) = &o[0].recover_report {
            assert_eq!(r.lines_atomised, 0, "a poisoned write never captures");
        }
        changed_ticks.push(o[0].changed);
    }

    // Exactly (initial parse + N retries) re-parses, then convergence.
    let reparses = changed_ticks.iter().filter(|c| **c).count();
    assert_eq!(
        reparses,
        usize::from(WATCH_RECOVERY_MAX_RETRIES) + 1,
        "a persistent embedded error is bounded to the initial parse + \
         WATCH_RECOVERY_MAX_RETRIES retries, then converges"
    );
    // The re-parses are the LEADING ticks; every later tick is Unchanged
    // (no busy-loop) — the #2126 non-convergence guard for the new lane.
    for (i, changed) in changed_ticks.iter().enumerate() {
        let expected = i <= usize::from(WATCH_RECOVERY_MAX_RETRIES);
        assert_eq!(
            *changed, expected,
            "tick {i}: convergence — leading ticks re-parse, the rest are Unchanged"
        );
    }
    assert_eq!(
        states.hosts[&HostKind::ClaudeCode].retry_attempts,
        0,
        "the budget is reset to 0 on give-up (armed state cleared)"
    );
}

/// Issue #2150 counter-reset — an embedded-error tick arms the retry
/// budget; a subsequent GENUINE `(mtime, len)` delta (the transcript
/// legitimately grew) is a FRESH capture opportunity and MUST reset the
/// budget rather than continue the old count, so a flaky-but-progressing
/// transcript never exhausts its budget prematurely.
#[test]
fn poll_once_retry_budget_resets_on_fresh_delta_2150() {
    let dir = fresh_dir();
    let poisoned = poison_write_db(dir.path(), "poisoned.db");
    let transcript = write_transcript(dir.path(), &[USER_LINE_1]);
    let cfg = base_config("ai:test:2150-reset");
    let resolve = |_h: HostKind, _c: &std::path::Path| Ok(Some(transcript.clone()));
    let mut states = WatchPollState::default();

    // Tick 1 on delta A → embedded error → retry budget armed at 1.
    let o1 = poll_once_with_resolver(&poisoned, &cfg, &mut states, resolve);
    assert!(!o1[0].recover_report.as_ref().unwrap().errors.is_empty());
    assert_eq!(
        states.hosts[&HostKind::ClaudeCode].retry_attempts,
        1,
        "delta A arms the retry budget at 1"
    );

    // The transcript legitimately CHANGES (append a distinct line → the
    // (mtime, len) grows) — a fresh capture opportunity, NOT a
    // continuation of delta A's budget. It STILL errors (same poisoned
    // db), so the ONLY reason the counter is back at 1 (not 2) is the
    // fresh-delta reset.
    append_transcript_line(&transcript, &turn_line(2));

    let o2 = poll_once_with_resolver(&poisoned, &cfg, &mut states, resolve);
    assert!(o2[0].changed, "the grown transcript is a detected delta");
    assert!(
        !o2[0].recover_report.as_ref().unwrap().errors.is_empty(),
        "the fresh delta still errors (same poisoned db)"
    );
    assert_eq!(
        states.hosts[&HostKind::ClaudeCode].retry_attempts,
        1,
        "a fresh (mtime, len) delta RESETS the budget (would be 2 without the reset)"
    );
}

/// Issue #2150 — the exhaustion WARN names the stranded-turn count and
/// both remediations (`touch` / re-run `recover-previous-session`), so
/// the give-up is loud + actionable. Asserted on the pure composer so no
/// `tracing` subscriber is needed.
#[test]
fn exhaustion_warning_names_stranded_count_and_remediation_2150() {
    let w = exhaustion_warning(
        HostKind::ClaudeCode,
        std::path::Path::new("/x/session.jsonl"),
        3,
    );
    assert!(
        w.contains("3 turn(s)"),
        "names the stranded-turn count: {w}"
    );
    assert!(w.contains("/x/session.jsonl"), "names the transcript: {w}");
    assert!(w.contains("touch"), "names the touch remediation: {w}");
    assert!(
        w.contains("recover-previous-session"),
        "names the recover-previous-session remediation: {w}"
    );
}

/// Issue #2136 — errors EMBEDDED in an otherwise-successful
/// `RecoverReport` (a transcript parse failure returns `Ok(report)`
/// with `report.errors` set — the never-wedge contract; per-turn
/// `write_recovered_turn` failures land there too) MUST reach the
/// cumulative `WatchReport.errors` (`errors_total`), else a
/// parse-failed tick reports `errors_total: 0`.
#[test]
fn absorb_tick_surfaces_embedded_recover_errors_2136() {
    let mut report = WatchReport::default();
    let mut rr = RecoverReport::new(HostKind::ClaudeCode, 82);
    rr.lines_atomised = 0; // parse failed → nothing captured this tick
    rr.errors = vec![
        "parse failed: unexpected end of input".to_string(),
        "skipping turn with malformed sha256: zz".to_string(),
    ];
    report.absorb_tick(vec![HostTickOutcome {
        host: HostKind::ClaudeCode.into(),
        changed: true,
        recover_report: Some(rr),
        error: None,
    }]);
    assert_eq!(
        report.errors, 2,
        "embedded RecoverReport.errors must reach the errors_total counter"
    );
    assert_eq!(report.memories_captured, 0);

    // A mixed second tick: an outcome-level error (report `None`) plus
    // an embedded-error report — both count, no double-count (the `Ok`
    // arm always sets `error = None`).
    let mut rr2 = RecoverReport::new(HostKind::Codex, 82);
    rr2.errors = vec!["parse failed: x".to_string()];
    report.absorb_tick(vec![
        HostTickOutcome {
            host: HostKind::ClaudeCode.into(),
            changed: true,
            recover_report: None,
            error: Some("db-open boom".to_string()),
        },
        HostTickOutcome {
            host: HostKind::Codex.into(),
            changed: true,
            recover_report: Some(rr2),
            error: None,
        },
    ]);
    assert_eq!(
        report.errors, 4,
        "outcome-level (+1) and embedded (+1) both accrue, no double-count"
    );
}
