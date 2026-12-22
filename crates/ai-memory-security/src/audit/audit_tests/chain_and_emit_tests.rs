// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn init_from_config_rejects_schema_version_mismatch() {
    // #2368 — init_from_config can mutate the process-wide sink slot;
    // hold the shared sink lock like every other sink-touching test.
    let _g = sink_test_lock();
    // FBL-31 leg 2 — the "validated at init" contract is now real:
    // an explicit schema_version != SCHEMA_VERSION fails CLOSED before any
    // filesystem side effect.
    let cfg = crate::config::AuditConfig {
        enabled: Some(true),
        schema_version: Some(SCHEMA_VERSION + 999),
        ..Default::default()
    };
    let err = init_from_config(&cfg).expect_err("mismatched schema_version must fail closed");
    assert!(
        err.to_string().contains("schema_version"),
        "error should name the offending knob: {err}"
    );
    // The matching value clears the schema_version gate (a later leg /
    // sink-open may still run, but validation itself does not reject).
    let ok = crate::config::AuditConfig {
        enabled: Some(true),
        schema_version: Some(SCHEMA_VERSION),
        hash_chain: Some(false),
        ..Default::default()
    };
    // hash_chain=false still trips leg 3, proving the schema check passed
    // (a schema error would have short-circuited first with a different
    // message).
    let err2 = init_from_config(&ok).expect_err("hash_chain=false must fail closed");
    assert!(
        err2.to_string().contains("hash_chain"),
        "with a matching schema_version the next gate (hash_chain) fires: {err2}"
    );
}

#[test]
fn init_from_config_refuses_hash_chain_disable() {
    // #2368 — see init_from_config_rejects_schema_version_mismatch.
    let _g = sink_test_lock();
    // FBL-31 leg 3 — hash_chain = false is unsupported (the chain is
    // mandatory); the knob no longer silently lies.
    let cfg = crate::config::AuditConfig {
        enabled: Some(true),
        hash_chain: Some(false),
        ..Default::default()
    };
    let err = init_from_config(&cfg).expect_err("hash_chain=false must be refused");
    assert!(
        err.to_string().contains("hash_chain"),
        "error should name hash_chain: {err}"
    );
}

#[test]
fn init_from_config_disabled_is_noop_regardless_of_knobs() {
    // #2368 — this arm NULLS the process-wide audit sink
    // (`init_from_config` with enabled=false clears the slot), so
    // running it without the shared sink lock raced every concurrent
    // sink-holding test: the null landed between a peer test's `init`
    // and `emit`, silently swallowing the emitted line (the CI flake
    // that blocked PRs #2363/#2354/#2367). Hold the lock.
    let _g = sink_test_lock();
    // A disabled audit sink ignores the FBL-31 gates entirely (no boot
    // refusal when audit is off), matching the documented no-op contract.
    let cfg = crate::config::AuditConfig {
        enabled: Some(false),
        schema_version: Some(SCHEMA_VERSION + 999),
        hash_chain: Some(false),
        ..Default::default()
    };
    init_from_config(&cfg).expect("disabled audit is a no-op even with bad knobs");
}

#[test]
fn audit_event_round_trips_through_serde() {
    let ev = sample_event(1, CHAIN_HEAD_PREV_HASH);
    let s = serde_json::to_string(&ev).unwrap();
    let back: AuditEvent = serde_json::from_str(&s).unwrap();
    assert_eq!(back, ev);
    assert_eq!(back.schema_version, SCHEMA_VERSION);
}

#[test]
fn audit_chain_links_correctly_for_three_events() {
    let e1 = sample_event(1, CHAIN_HEAD_PREV_HASH);
    let e2 = sample_event(2, &e1.self_hash);
    let e3 = sample_event(3, &e2.self_hash);
    let mut buf = String::new();
    for ev in [&e1, &e2, &e3] {
        buf.push_str(&serde_json::to_string(ev).unwrap());
        buf.push('\n');
    }
    let report = verify_chain_from_reader(buf.as_bytes()).unwrap();
    assert!(report.first_failure.is_none(), "{:?}", report.first_failure);
    assert_eq!(report.total_lines, 3);
}

#[test]
fn audit_verify_detects_tampered_line() {
    let e1 = sample_event(1, CHAIN_HEAD_PREV_HASH);
    let mut e2 = sample_event(2, &e1.self_hash);
    // Tamper: swap the title without recomputing self_hash.
    e2.target.title = Some("EVIL".to_string());
    let e3 = sample_event(3, &e2.self_hash);
    let mut buf = String::new();
    for ev in [&e1, &e2, &e3] {
        buf.push_str(&serde_json::to_string(ev).unwrap());
        buf.push('\n');
    }
    let report = verify_chain_from_reader(buf.as_bytes()).unwrap();
    let failure = report.first_failure.expect("tampering must be detected");
    assert_eq!(failure.line_number, 2);
    assert!(matches!(failure.kind, VerifyFailureKind::SelfHash));
}

#[test]
fn audit_verify_detects_chain_break() {
    let e1 = sample_event(1, CHAIN_HEAD_PREV_HASH);
    // Break: e2's prev_hash points at a hash that isn't e1's.
    let e2 = sample_event(2, "deadbeef");
    let mut buf = String::new();
    for ev in [&e1, &e2] {
        buf.push_str(&serde_json::to_string(ev).unwrap());
        buf.push('\n');
    }
    let report = verify_chain_from_reader(buf.as_bytes()).unwrap();
    let failure = report.first_failure.expect("chain break must be detected");
    assert!(matches!(failure.kind, VerifyFailureKind::ChainBreak));
}

#[test]
fn audit_redacts_content_by_default() {
    // The schema does not have a `content` field. This test
    // doubles as a guardrail: if anyone ever adds one to
    // AuditEvent or AuditTarget, the round-trip assertion below
    // will surface it.
    let ev = sample_event(1, CHAIN_HEAD_PREV_HASH);
    let json = serde_json::to_value(&ev).unwrap();
    assert!(
        json.get("content").is_none(),
        "AuditEvent must never carry a content field"
    );
    assert!(
        json["target"].get("content").is_none(),
        "AuditTarget must never carry a content field"
    );
}

#[test]
fn audit_action_as_str_round_trips() {
    for action in [
        AuditAction::Recall,
        AuditAction::Store,
        AuditAction::Update,
        AuditAction::Delete,
        AuditAction::Link,
        AuditAction::Promote,
        AuditAction::Forget,
        AuditAction::Consolidate,
        AuditAction::Export,
        AuditAction::Import,
        AuditAction::Approve,
        AuditAction::Reject,
        AuditAction::SessionBoot,
    ] {
        let s = action.as_str();
        // serde rename-all snake_case round-trips through the
        // string representation.
        let v: serde_json::Value = serde_json::to_value(action).unwrap();
        assert_eq!(v.as_str().unwrap(), s);
    }
}

#[test]
fn audit_sanitize_strips_newlines() {
    let cleaned = sanitize_field("line1\nline2\rline3", 32);
    assert!(!cleaned.contains('\n'));
    assert!(!cleaned.contains('\r'));
}

#[test]
fn audit_sanitize_caps_length() {
    let s = "x".repeat(500);
    let cleaned = sanitize_field(&s, 100);
    assert_eq!(cleaned.chars().count(), 100);
}

#[test]
fn audit_resolve_path_directory_expands_to_file() {
    let cfg = crate::config::AuditConfig {
        enabled: Some(true),
        path: Some("/tmp/ai-memory/audit/".to_string()),
        ..Default::default()
    };
    let p = resolve_audit_path(&cfg);
    assert!(p.ends_with("audit.log"));
}

#[test]
fn audit_resolve_path_explicit_file_kept() {
    let cfg = crate::config::AuditConfig {
        enabled: Some(true),
        path: Some("/var/log/ai-memory/custom.log".to_string()),
        ..Default::default()
    };
    let p = resolve_audit_path(&cfg);
    assert_eq!(p, PathBuf::from("/var/log/ai-memory/custom.log"));
}

/// PR-5 (issue #487) load-bearing integration test. Wire the
/// audit subsystem to an in-memory sink and emit one event per
/// canonical action. Each successful operation MUST produce one
/// line; the chain MUST stay intact across the run.
#[test]
fn audit_emits_at_every_call_site() {
    let _g = sink_lock();
    let buf: std::sync::Arc<Mutex<Vec<u8>>> = std::sync::Arc::new(Mutex::new(Vec::new()));
    super::super::init_for_test(buf.clone());

    let actions = [
        AuditAction::Store,
        AuditAction::Recall,
        AuditAction::Update,
        AuditAction::Delete,
        AuditAction::Link,
        AuditAction::Promote,
        AuditAction::Forget,
        AuditAction::Consolidate,
        AuditAction::Export,
        AuditAction::Import,
        AuditAction::Approve,
        AuditAction::Reject,
        AuditAction::SessionBoot,
        AuditAction::CaptureLag,
    ];
    for (i, action) in actions.iter().copied().enumerate() {
        let id = format!("mem-{i}");
        super::super::emit(EventBuilder::new(
            action,
            actor("ai:test@host", "explicit", None),
            target_memory(id, "ns-x", Some("t".to_string()), None, None),
        ));
    }

    let lines = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    let count = lines.lines().filter(|l| !l.is_empty()).count();
    assert_eq!(
        count,
        actions.len(),
        "expected one audit line per action, got {count}: {lines}"
    );
    // Chain MUST be intact across the whole run.
    let report = verify_chain_from_reader(lines.as_bytes()).unwrap();
    assert!(
        report.first_failure.is_none(),
        "chain must verify across all call sites; failure: {:?}",
        report.first_failure
    );
    assert_eq!(report.total_lines as usize, actions.len());

    super::super::shutdown_for_test();
}

/// #3975: a disk that fills AFTER boot. Pre-fix the failed writes were
/// reported only through `tracing` (a no-op without a subscriber), so the
/// failure counter must advance when the writer returns ENOSPC.
#[test]
fn a_disk_that_fills_after_boot_is_counted_3975() {
    let _g = sink_lock();
    let delivery = &RuntimeContext::global().audit.delivery;
    let (written0, failed0) = (delivery.delivered(), delivery.write_failures());
    // Room for exactly one event line.
    super::super::init_for_test_with_writer(Box::new(FillingDisk {
        budget: 4096,
        fail_flush: false,
    }));
    emit_one();
    super::super::init_for_test_with_writer(Box::new(FillingDisk {
        budget: 0,
        fail_flush: false,
    }));
    emit_one();
    emit_one();
    let status = super::super::audit_trail_status();
    super::super::shutdown_for_test();
    assert_eq!(delivery.delivered() - written0, 1, "one event landed");
    assert_eq!(
        delivery.write_failures() - failed0,
        2,
        "two events were lost"
    );
    assert_eq!(status.state, super::super::AuditTrailState::Active);
    assert!(status.last_write_unix_ms.is_some());
}

/// #4318 — a lost audit event is traced at DEBUG; the ERROR goes out only
/// with the rate-limited diagnostic: exactly one for 10 losses inside one
/// interval (the shared clock is reset under the sink lock first, so a
/// fix that dropped the ERROR entirely fails here too, f2r's nit).
/// Red on ed111a9eb: 10 ERROR lines for 10 lost events.
#[test]
fn lost_events_log_at_most_one_error_per_interval_4318() {
    // #4090: tracing capture; run alone in a child (callsite-interest cache).
    if crate::config::run_env_isolated_child_or_spawn(
        "audit::audit_tests::chain_and_emit_tests::lost_events_log_at_most_one_error_per_interval_4318",
    ) {
        return;
    }
    let _g = sink_lock();
    let delivery = &RuntimeContext::global().audit.delivery;
    let failed0 = delivery.write_failures();
    delivery.reset_diagnostic_clock_for_test();
    super::super::init_for_test_with_writer(Box::new(FillingDisk {
        budget: 0,
        fail_flush: false,
    }));
    let (subscriber, sink) = crate::test_support::error_debug_capture();
    tracing::subscriber::with_default(subscriber, || {
        for _ in 0..10 {
            emit_one();
        }
    });
    let (errors, debugs) = crate::test_support::count_error_and_debug_lines(&sink);
    super::super::shutdown_for_test();
    assert_eq!(
        delivery.write_failures() - failed0,
        10,
        "every loss counted"
    );
    assert_eq!(errors, 1, "{errors} ERROR lines for 10 lost events");
    assert_eq!(debugs, 10, "every lost event is still traced, at DEBUG");
}

/// #3975: a failed FLUSH was discarded (`.ok()`); it is now a counted loss.
#[test]
fn a_failed_flush_is_counted_not_discarded_3975() {
    let _g = sink_lock();
    let delivery = &RuntimeContext::global().audit.delivery;
    let (written0, failed0) = (delivery.delivered(), delivery.write_failures());
    super::super::init_for_test_with_writer(Box::new(FillingDisk {
        budget: usize::MAX,
        fail_flush: true,
    }));
    emit_one();
    super::super::shutdown_for_test();
    assert_eq!(delivery.write_failures() - failed0, 1);
    assert_eq!(delivery.delivered() - written0, 0);
}

/// #3975: auditing OFF is not a loss. No sink means nothing to record, so
/// the failure counter must not move (and no stderr line is printed).
#[test]
fn emit_with_auditing_off_is_not_a_failure_3975() {
    let _g = sink_lock();
    super::super::shutdown_for_test();
    let delivery = &RuntimeContext::global().audit.delivery;
    let failed0 = delivery.write_failures();
    emit_one();
    assert_eq!(delivery.write_failures(), failed0);
    assert_eq!(
        super::super::audit_trail_status().state,
        super::super::AuditTrailState::NotActive
    );
}

#[test]
fn the_failure_diagnostic_names_the_metric_3975() {
    let line =
        super::super::audit_failure_diagnostic(&anyhow::anyhow!("No space left on device"), 4);
    assert!(line.contains("No space left on device"));
    assert!(line.contains("4 further failures"));
    assert!(line.contains(super::super::AUDIT_WRITE_FAILURES_TOTAL));
}

#[test]
fn audit_emit_is_noop_when_disabled() {
    let _g = sink_lock();
    super::super::shutdown_for_test();
    // No sink active — emit must not panic and must not produce
    // any output anywhere.
    super::super::emit(EventBuilder::new(
        AuditAction::Store,
        actor("a", "explicit", None),
        target_memory("m", "ns", None, None, None),
    ));
    // is_enabled stays false.
    assert!(!super::super::is_enabled());
}

#[test]
fn audit_compliance_preset_soc2_overrides_retention() {
    // The compliance presets are pure config — applying SOC2 with
    // `applied = true` propagates the documented retention to the
    // top-level config field. This is a unit-test on the merge
    // logic, decoupled from disk.
    let cfg = crate::config::AuditConfig {
        enabled: Some(true),
        retention_days: Some(90),
        compliance: Some(crate::config::AuditComplianceConfig {
            soc2: Some(crate::config::CompliancePreset {
                applied: Some(true),
                retention_days: Some(730),
                redact_content: Some(true),
                attestation_cadence_minutes: Some(60),
                encrypt_at_rest: None,
                pseudonymize_actors: None,
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let resolved = cfg.effective_retention_days();
    assert_eq!(resolved, 730, "SOC2 preset must override default retention");
}

// ------------------------------------------------------------------
// PR-9e coverage uplift (issue #487): exercise `init`, `read_chain_tail`,
// builder method chains, `init_from_config` enabled+disabled paths,
// `finalize_audit_file`, and the verify Sequence/Parse failure modes.
// ------------------------------------------------------------------

#[test]
fn audit_init_creates_log_file_in_fresh_directory() {
    let _g = sink_lock();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("nested").join("audit.log");
    // Directory does not yet exist; init must create it.
    super::super::init(&path, true, false).unwrap();
    assert!(path.exists(), "init must create the log file");
    assert!(super::super::is_enabled());
    super::super::shutdown_for_test();
}

#[test]
fn audit_init_seeds_last_hash_from_existing_chain() {
    let _g = sink_lock();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("audit.log");

    // Pre-populate with a 2-event chain. We specifically test the
    // `read_chain_tail` linkage: the next emitted event's
    // `prev_hash` must match the file's last self_hash.
    //
    // **F2 (v0.7.0 round-2-fixes):** `init` now seeds the
    // SEQUENCE counter from the trailing record's sequence as
    // well, so the next emit produces `last_sequence + 1`. The
    // dedicated F2 test below pins that behavior; here we keep
    // the focus on hash-chain continuity.
    let e1 = sample_event(1, CHAIN_HEAD_PREV_HASH);
    let e2 = sample_event(2, &e1.self_hash);
    let mut body = String::new();
    body.push_str(&serde_json::to_string(&e1).unwrap());
    body.push('\n');
    body.push_str(&serde_json::to_string(&e2).unwrap());
    body.push('\n');
    std::fs::write(&path, body).unwrap();

    // Init points at the existing file — `read_chain_tail` must
    // seed `last_hash` from e2.
    super::super::init(&path, true, false).unwrap();

    // Emit a third event; its prev_hash should equal e2.self_hash.
    super::super::emit(EventBuilder::new(
        AuditAction::Store,
        actor("ai:t@h", "explicit", None),
        target_memory("m3", "ns-x", Some("t".to_string()), None, None),
    ));

    let body = std::fs::read_to_string(&path).unwrap();
    let third_line = body.lines().nth(2).expect("3rd line");
    let parsed: AuditEvent = serde_json::from_str(third_line).unwrap();
    assert_eq!(parsed.prev_hash, e2.self_hash, "chain must continue");
    super::super::shutdown_for_test();
}

/// F2 regression (v0.7.0 round-2-fixes): `init` must seed the
/// per-process SEQUENCE counter from the trailing record's
/// sequence so emissions across daemon restarts remain
/// monotonic. Pre-fix the SEQUENCE was reset to 0 every init,
/// so the next event emitted sequence=1 even when the file's
/// last record was sequence=N>1 — `audit verify` then flagged
/// "sequence not monotonic: prior=N, this=1" on the first
/// post-restart event.
#[test]
fn audit_init_seeds_sequence_from_existing_chain_tail() {
    let _g = sink_lock();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("audit.log");

    // Phase 1: drive 5 events with sequences 1..=5 against a
    // real file (init opens the file in append mode like the
    // production daemon does).
    super::super::init(&path, true, false).unwrap();
    for i in 0..5 {
        super::super::emit(EventBuilder::new(
            AuditAction::Store,
            actor("ai:writer", "explicit", None),
            target_memory(&format!("m{i}"), "ns", Some(format!("t{i}")), None, None),
        ));
    }

    // Verify Phase 1 sequences are 1..=5.
    let body = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<_> = body.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 5, "phase 1 must emit 5 events");
    for (i, line) in lines.iter().enumerate() {
        let ev: AuditEvent = serde_json::from_str(line).unwrap();
        #[allow(clippy::cast_possible_truncation)]
        let expected = (i as u64) + 1;
        assert_eq!(
            ev.sequence, expected,
            "phase 1 event {i} must have sequence {expected}"
        );
    }

    // Simulate daemon restart: drop the active sink, then re-init
    // pointing at the same physical file.
    super::super::shutdown_for_test();
    super::super::init(&path, true, false).unwrap();

    // Phase 2: emit a single event. Pre-fix this would emit
    // sequence=1; post-fix it must emit sequence=6.
    super::super::emit(EventBuilder::new(
        AuditAction::Store,
        actor("ai:writer", "explicit", None),
        target_memory("m6", "ns", Some("t6".to_string()), None, None),
    ));

    let body = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<_> = body.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 6, "phase 2 must append a 6th event");

    let last: AuditEvent = serde_json::from_str(lines[5]).unwrap();
    assert_eq!(
        last.sequence, 6,
        "F2: post-restart event must continue sequence from disk (got {}, expected 6)",
        last.sequence,
    );

    // Hash-chain linkage from the prior tail must also hold.
    let fifth: AuditEvent = serde_json::from_str(lines[4]).unwrap();
    assert_eq!(
        last.prev_hash, fifth.self_hash,
        "F2 must not regress hash-chain continuity"
    );
    super::super::shutdown_for_test();
}

#[test]
fn audit_init_refuses_a_corrupt_chain_tail_4190() {
    // #4190 — pre-fix, a malformed trailing line counted as "no chain"
    // and init re-seeded CHAIN_HEAD_PREV_HASH, forking the chain inside
    // the same file. Now it is an error, and the file is left alone.
    let _g = sink_lock();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("audit.log");
    std::fs::write(&path, "{not valid json\n").unwrap();
    let err = super::super::init(&path, true, false).expect_err("a corrupt tail must refuse");
    let msg = format!("{err:#}");
    assert!(msg.contains("audit trail tail"), "{msg}");
    assert!(msg.contains("torn or corrupt"), "{msg}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{not valid json\n");
}

#[test]
fn audit_init_continues_past_a_corrupt_interior_line_4190() {
    // Control for the rule's boundary: a malformed line that a later
    // valid record follows is not the tail, so init continues from that
    // later record (and `audit verify` reports the bad line).
    let _g = sink_lock();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("audit.log");
    let e1 = sample_event(1, CHAIN_HEAD_PREV_HASH);
    std::fs::write(
        &path,
        format!(
            "{{not valid json\n{}\n",
            serde_json::to_string(&e1).unwrap()
        ),
    )
    .unwrap();
    super::super::init(&path, true, false).unwrap();
    super::super::emit(EventBuilder::new(
        AuditAction::Store,
        actor("a", "explicit", None),
        target_memory("m", "ns", None, None, None),
    ));
    let body = std::fs::read_to_string(&path).unwrap();
    let last = body.lines().filter(|l| !l.is_empty()).last().unwrap();
    let parsed: AuditEvent = serde_json::from_str(last).unwrap();
    assert_eq!(parsed.prev_hash, e1.self_hash);
    super::super::shutdown_for_test();
}

/// M14 (v0.7.0 round-2-fixes): init must surface out-of-order
/// sequence numbers via `tracing::warn!` without refusing to
/// start. We hand-craft an audit log with two lines whose sequence
/// numbers are intentionally swapped (line 1 → seq=2, line 2 →
/// seq=1), point `init` at it, and assert (a) init succeeds and
/// (b) a WARN was observed describing the out-of-order pair.
#[test]
fn audit_init_warns_on_out_of_order_sequence() {
    // #4088: the `tracing` callsite-interest cache is process-global; a
    // sibling test with no subscriber can pin a callsite to `never` and this
    // capture then reads nothing (the #3426 mechanism). Run alone in a child.
    if crate::config::run_env_isolated_child_or_spawn(
        "audit::audit_tests::chain_and_emit_tests::audit_init_warns_on_out_of_order_sequence",
    ) {
        return;
    }
    let _g = sink_lock();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("audit.log");

    // Compose two minimal AuditEvent lines with swapped seqs. We
    // construct via the public struct + serde so this stays
    // forward-compatible if a future schema bumps `schema_version`.
    let make_event = |seq: u64| AuditEvent {
        schema_version: SCHEMA_VERSION,
        timestamp: "2026-05-10T00:00:00Z".to_string(),
        sequence: seq,
        actor: AuditActor {
            agent_id: "ai:test".to_string(),
            scope: None,
            synthesis_source: "explicit".to_string(),
        },
        action: AuditAction::Store,
        target: AuditTarget {
            memory_id: format!("m-seq-{seq}"),
            namespace: "ns".to_string(),
            title: None,
            tier: None,
            scope: None,
        },
        outcome: AuditOutcome::Allow,
        auth: None,
        session_id: None,
        request_id: None,
        error: None,
        prev_hash: CHAIN_HEAD_PREV_HASH.to_string(),
        self_hash: format!("{seq:064x}"),
    };

    let line_a = serde_json::to_string(&make_event(2)).unwrap();
    let line_b = serde_json::to_string(&make_event(1)).unwrap();
    std::fs::write(&path, format!("{line_a}\n{line_b}\n")).unwrap();

    // Capture WARN output via a per-call subscriber.
    #[derive(Clone, Default)]
    struct WarnSink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for WarnSink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for WarnSink {
        type Writer = WarnSink;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    let sink = WarnSink::default();
    let buf = sink.0.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_writer(sink)
        .without_time()
        .finish();

    tracing::subscriber::with_default(subscriber, || {
        super::super::init(&path, true, false)
            .expect("M14: init must succeed despite out-of-order seqs");
    });
    let captured = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    assert!(
        captured.contains("out-of-order sequence"),
        "M14: expected out-of-order WARN, got: {captured:?}"
    );
    // The exact pair must be reported so an operator can grep.
    assert!(
        captured.contains("prior 2"),
        "M14: WARN must include prior sequence (=2), got: {captured:?}"
    );
    assert!(
        captured.contains("this 1"),
        "M14: WARN must include this sequence (=1), got: {captured:?}"
    );

    // init must have populated the sink (no refusal) — emitting
    // an event after init still works.
    super::super::emit(EventBuilder::new(
        AuditAction::Store,
        actor("ai:writer", "explicit", None),
        target_memory("m-after-warn", "ns", None, None, None),
    ));
    let body = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<_> = body.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(
        lines.len(),
        3,
        "M14: init must accept the file and emit must still work"
    );
    super::super::shutdown_for_test();
}
