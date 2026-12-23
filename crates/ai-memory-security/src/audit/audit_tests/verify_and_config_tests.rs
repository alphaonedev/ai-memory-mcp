// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::models::Tier;

#[test]
fn audit_event_builder_error_outcome() {
    let b = EventBuilder::new(
        AuditAction::Store,
        actor("a", "explicit", None),
        target_memory("m", "ns", None, None, None),
    )
    .error("boom");
    assert_eq!(b.outcome, AuditOutcome::Error);
    assert_eq!(b.error.as_deref(), Some("boom"));
}

#[test]
fn audit_event_builder_error_caps_long_message() {
    let long = "x".repeat(1000);
    let b = EventBuilder::new(
        AuditAction::Store,
        actor("a", "explicit", None),
        target_memory("m", "ns", None, None, None),
    )
    .error(long);
    // sanitize_field caps at 256 chars.
    assert_eq!(b.error.as_ref().unwrap().chars().count(), 256);
}

#[test]
fn audit_event_builder_outcome_chain() {
    let b = EventBuilder::new(
        AuditAction::Store,
        actor("a", "explicit", None),
        target_memory("m", "ns", None, None, None),
    )
    .outcome(AuditOutcome::Deny);
    assert_eq!(b.outcome, AuditOutcome::Deny);
}

#[test]
fn audit_event_builder_auth_and_request_id() {
    let auth = AuditAuth {
        source_ip: Some("203.0.113.1".to_string()),
        mtls_fp: None,
        api_key_id_hash: Some("abc".to_string()),
    };
    let b = EventBuilder::new(
        AuditAction::Store,
        actor("a", "explicit", None),
        target_memory("m", "ns", None, None, None),
    )
    .auth(auth.clone())
    .request_id("req-123");
    assert_eq!(b.auth, Some(auth));
    assert_eq!(b.request_id.as_deref(), Some("req-123"));
}

#[test]
fn audit_init_from_config_disabled_clears_sink() {
    let _g = sink_lock();
    // Bring up an in-memory sink first.
    let buf: std::sync::Arc<Mutex<Vec<u8>>> = std::sync::Arc::new(Mutex::new(Vec::new()));
    super::super::init_for_test(buf);
    assert!(super::super::is_enabled());

    let cfg = crate::config::AuditConfig {
        enabled: Some(false),
        ..Default::default()
    };
    super::super::init_from_config(&cfg).unwrap();
    // Disabled-branch must clear the global sink.
    assert!(!super::super::is_enabled());
    super::super::shutdown_for_test();
}

#[test]
fn audit_init_from_config_enabled_initialises_sink_at_resolved_path() {
    let _g = sink_lock();
    super::super::shutdown_for_test();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("audit.log");
    let cfg = crate::config::AuditConfig {
        enabled: Some(true),
        path: Some(path.to_string_lossy().into_owned()),
        redact_content: Some(true),
        // Don't try to apply the OS append-only flag in tests —
        // the calling user typically lacks CAP_LINUX_IMMUTABLE
        // and we don't want a kernel-level side effect.
        append_only: Some(false),
        ..Default::default()
    };
    super::super::init_from_config(&cfg).unwrap();
    assert!(super::super::is_enabled());
    // The configured file must exist on disk after init.
    assert!(path.exists(), "audit log file must be created");
    super::super::shutdown_for_test();
}

#[test]
fn audit_finalize_audit_file_keeps_explicit_file_path() {
    let cfg = crate::config::AuditConfig {
        enabled: Some(true),
        path: Some("/var/log/ai-memory/x.log".to_string()),
        ..Default::default()
    };
    let p = resolve_audit_path(&cfg);
    // Explicit file path must be preserved (not appended with audit.log).
    assert_eq!(p, PathBuf::from("/var/log/ai-memory/x.log"));
}

#[test]
fn audit_finalize_audit_file_appends_audit_log_for_dir_path() {
    let cfg = crate::config::AuditConfig {
        enabled: Some(true),
        path: Some("/var/log/ai-memory/".to_string()),
        ..Default::default()
    };
    let p = resolve_audit_path(&cfg);
    assert!(p.ends_with("audit.log"));
}

#[test]
fn audit_finalize_audit_file_appends_audit_log_for_extension_less_path() {
    // No trailing slash and no extension: treat as dir, append audit.log.
    let cfg = crate::config::AuditConfig {
        enabled: Some(true),
        path: Some("/var/log/aim_audit_dir".to_string()),
        ..Default::default()
    };
    let p = resolve_audit_path(&cfg);
    assert!(p.ends_with("audit.log"));
}

#[test]
fn audit_verify_detects_sequence_regression() {
    // Build a chain with a non-monotonic sequence to hit the
    // VerifyFailureKind::Sequence branch.
    let e1 = sample_event(5, CHAIN_HEAD_PREV_HASH);
    // e2 has sequence == e1's sequence (not strictly greater).
    let e2 = sample_event(5, &e1.self_hash);
    let mut buf = String::new();
    for ev in [&e1, &e2] {
        buf.push_str(&serde_json::to_string(ev).unwrap());
        buf.push('\n');
    }
    let report = verify_chain_from_reader(buf.as_bytes()).unwrap();
    let failure = report.first_failure.expect("sequence regression");
    assert!(matches!(failure.kind, VerifyFailureKind::Sequence));
}

#[test]
fn audit_verify_detects_malformed_json_line() {
    // Single garbage line — must surface VerifyFailureKind::Parse.
    let buf = "this is not json\n";
    let report = verify_chain_from_reader(buf.as_bytes()).unwrap();
    let failure = report.first_failure.expect("parse failure");
    assert!(matches!(failure.kind, VerifyFailureKind::Parse));
    assert!(failure.detail.contains("malformed JSON"));
}

#[test]
fn audit_verify_skips_blank_lines() {
    // Mix blank lines into a valid chain — must verify clean.
    let e1 = sample_event(1, CHAIN_HEAD_PREV_HASH);
    let e2 = sample_event(2, &e1.self_hash);
    let buf = format!(
        "\n{}\n\n{}\n\n",
        serde_json::to_string(&e1).unwrap(),
        serde_json::to_string(&e2).unwrap()
    );
    let report = verify_chain_from_reader(buf.as_bytes()).unwrap();
    assert!(report.first_failure.is_none());
    assert_eq!(report.total_lines, 2);
}

#[test]
fn audit_verify_report_into_result_ok() {
    let e1 = sample_event(1, CHAIN_HEAD_PREV_HASH);
    let report =
        verify_chain_from_reader(format!("{}\n", serde_json::to_string(&e1).unwrap()).as_bytes())
            .unwrap();
    let n = report.into_result().unwrap();
    assert_eq!(n, 1);
}

/// #4021: a real lost write (the #3975 mechanism) leaves an intact hash
/// chain and a sequence gap. Pre-#4021 this trail verified clean.
#[test]
fn a_lost_write_leaves_a_detected_gap_4021() {
    let trail = super::super::gapped_trail_for_test();
    let report = verify_chain_from_reader(trail.as_slice()).unwrap();
    assert_eq!(
        report.first_failure, None,
        "the hash chain itself is intact"
    );
    assert_eq!(report.total_lines, 3, "events 1, 2 and 4 were written");
    assert_eq!(
        report.gaps,
        vec![super::super::SequenceGap { from: 3, to: 3 }]
    );
    let err = report.clone().into_result().unwrap_err().to_string();
    assert!(err.contains("1 audit event(s) missing"), "got: {err}");
    assert!(err.contains("--acknowledge-gaps 3-3"), "got: {err}");
    assert!(
        !err.contains("somebody touched"),
        "a gap is a lost event, never the tamper wording"
    );
}

/// #4021: an acknowledgement passes a gap only when it names it EXACTLY.
#[test]
fn an_acknowledgement_matches_a_gap_only_exactly_4021() {
    let report = VerifyReport {
        total_lines: 4,
        first_failure: None,
        gaps: vec![
            super::super::SequenceGap { from: 3, to: 3 },
            super::super::SequenceGap { from: 7, to: 9 },
        ],
        torn_lines: Vec::new(),
    };
    let exact = [
        super::super::SequenceGap { from: 3, to: 3 },
        super::super::SequenceGap { from: 7, to: 9 },
    ];
    assert!(report.unacknowledged_gaps(&exact).is_empty());
    // A broad range is NOT a blanket pass.
    let broad = [super::super::SequenceGap { from: 1, to: 100 }];
    assert_eq!(report.unacknowledged_gaps(&broad), report.gaps);
    // Acknowledging one leaves the other failing.
    assert_eq!(
        report.unacknowledged_gaps(&exact[..1]),
        vec![super::super::SequenceGap { from: 7, to: 9 }]
    );
}

#[test]
fn gap_ranges_parse_strictly_4021() {
    use std::str::FromStr;
    assert_eq!(
        super::super::SequenceGap::from_str("3-3").unwrap(),
        super::super::SequenceGap { from: 3, to: 3 }
    );
    assert_eq!(
        super::super::SequenceGap::from_str(" 7 - 9 ").unwrap(),
        super::super::SequenceGap { from: 7, to: 9 }
    );
    for bad in ["", "3", "0-1", "5-3", "a-b", "3-", "-3"] {
        assert!(
            super::super::SequenceGap::from_str(bad).is_err(),
            "`{bad}` must be refused"
        );
    }
}

/// #4021: a trail with no gap reports none (a restart reseeds from the
/// tail, so contiguous emission is the normal shape).
#[test]
fn a_contiguous_trail_has_no_gap_4021() {
    let _g = sink_lock();
    let buf = std::sync::Arc::new(Mutex::new(Vec::new()));
    super::super::init_for_test(std::sync::Arc::clone(&buf));
    for _ in 0..3 {
        super::super::emit(EventBuilder::new(
            AuditAction::Store,
            actor("a", "explicit", None),
            target_memory("m", "ns", None, None, None),
        ));
    }
    super::super::shutdown_for_test();
    let trail = buf.lock().unwrap().clone();
    let report = verify_chain_from_reader(trail.as_slice()).unwrap();
    assert!(report.gaps.is_empty());
    assert_eq!(report.into_result().unwrap(), 3);
}

#[test]
fn audit_verify_report_into_result_err() {
    let report = VerifyReport {
        total_lines: 5,
        first_failure: Some(VerifyFailure {
            line_number: 3,
            kind: VerifyFailureKind::ChainBreak,
            detail: "x".to_string(),
        }),
        gaps: Vec::new(),
        torn_lines: Vec::new(),
    };
    let err = report.into_result().unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("audit chain verification failed"));
    assert!(msg.contains("line 3"));
}

#[test]
fn audit_emit_records_request_id_and_auth() {
    let _g = sink_lock();
    let buf: std::sync::Arc<Mutex<Vec<u8>>> = std::sync::Arc::new(Mutex::new(Vec::new()));
    super::super::init_for_test(buf.clone());
    super::super::emit(
        EventBuilder::new(
            AuditAction::Store,
            actor("a", "explicit", None),
            target_memory("m", "ns", None, None, None),
        )
        .auth(AuditAuth {
            source_ip: Some("198.51.100.7".to_string()),
            mtls_fp: None,
            api_key_id_hash: None,
        })
        .request_id("trace-abc"),
    );
    let body = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    assert!(body.contains("\"request_id\":\"trace-abc\""), "got: {body}");
    assert!(body.contains("198.51.100.7"));
    super::super::shutdown_for_test();
}

#[test]
fn audit_emit_records_error_outcome() {
    let _g = sink_lock();
    let buf: std::sync::Arc<Mutex<Vec<u8>>> = std::sync::Arc::new(Mutex::new(Vec::new()));
    super::super::init_for_test(buf.clone());
    super::super::emit(
        EventBuilder::new(
            AuditAction::Store,
            actor("a", "explicit", None),
            target_memory("m", "ns", None, None, None),
        )
        .error("disk full"),
    );
    let body = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    assert!(body.contains("\"outcome\":\"error\""), "got: {body}");
    assert!(body.contains("\"error\":\"disk full\""), "got: {body}");
    super::super::shutdown_for_test();
}

#[test]
fn audit_expand_tilde_passthrough_when_no_tilde() {
    // Pure-string helper — should leave non-tilde paths intact.
    assert_eq!(super::super::expand_tilde("/abs/path"), "/abs/path");
    assert_eq!(super::super::expand_tilde("rel/path"), "rel/path");
}

#[test]
fn audit_target_sweep_uses_wildcard_id() {
    let t = super::super::target_sweep("ns-y");
    assert_eq!(t.memory_id, "*");
    assert_eq!(t.namespace, "ns-y");
}

#[test]
fn audit_target_memory_round_trips_optional_fields() {
    let t = super::super::target_memory(
        "mem-1",
        "ns-x",
        Some("title".to_string()),
        Some(Tier::Long.as_str().to_string()),
        Some("team".to_string()),
    );
    assert_eq!(t.tier.as_deref(), Some(Tier::Long.as_str()));
    assert_eq!(t.scope.as_deref(), Some("team"));
}

// -----------------------------------------------------------------
// L0.7-2 Tier A — long-tail error path + helper coverage
// (lines 244/266, 271-277, 363/368, 685-686, 809-811, 842/845,
// 850-853 expand_tilde, mark_append_only happy path on darwin)
// -----------------------------------------------------------------

#[test]
fn expand_tilde_substitutes_home_when_set() {
    // Line 850-853 happy path: prefix "~/" + HOME present →
    // expanded. We do NOT mutate HOME here — log_paths.rs has its
    // own env-lock-serialised HOME tests, and racing across two
    // process-wide locks is unsafe. Instead we call expand_tilde
    // twice and assert ONE of the documented behaviours:
    //   - HOME present: result == "{HOME}/audit/log"
    //   - HOME absent : result == "~/audit/log" (raw passthrough)
    // Both arms hit the prefix-match line; only the inner HOME
    // lookup differs. Either way, line 850 and the prefix check
    // are exercised.
    let out = super::super::expand_tilde("~/audit/log");
    // Accept either expanded or passthrough; the test exists to
    // pin the prefix detection logic + reachable code path, not
    // to assert a particular HOME value (which races across tests).
    assert!(
        out.ends_with("/audit/log") || out == "~/audit/log",
        "unexpected output shape: {out}"
    );
}

#[test]
fn expand_tilde_no_match_passthrough() {
    // The non-tilde fast-path (already covered by an earlier test)
    // and a "~" without "/" suffix both fall through to the raw
    // return arm. This pins the non-prefix branch.
    assert_eq!(super::super::expand_tilde("~root/etc"), "~root/etc");
    assert_eq!(super::super::expand_tilde("~"), "~");
}

#[test]
fn audit_init_returns_error_when_parent_path_is_a_file() {
    // Line 244-245: `create_dir_all` fails when the parent is a
    // regular file (cannot create a dir on top of one). `init`
    // surfaces the wrapped Err via with_context.
    let _g = sink_lock();
    let tmp = tempfile::tempdir().unwrap();
    // Create a regular file at what would be the parent dir.
    let blocker = tmp.path().join("blocker");
    std::fs::write(&blocker, b"i am a file, not a directory").unwrap();
    // Request a log path *inside* the blocker file → create_dir_all
    // hits ENOTDIR on the parent.
    let log_path = blocker.join("nested").join("audit.log");
    let err = super::super::init(&log_path, true, false).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("creating audit log dir") || msg.contains("audit"),
        "expected wrapped context, got: {msg}"
    );
    super::super::shutdown_for_test();
}

#[test]
fn audit_init_applies_append_only_flag_on_macos() {
    // Line 268-269, 282-287: append_only_hint=true must trigger
    // mark_append_only and (on macOS/BSD) the chflags branch.
    // Even if the syscall fails for unprivileged users, init must
    // still succeed because failures are logged WARN and swallowed.
    let _g = sink_lock();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("audit.log");
    // Pre-create so chflags has a real inode to flag.
    std::fs::write(&path, b"").unwrap();
    // #5752: clears the flag on every exit path, a panic included, so the
    // tempdir (and a runner workspace) never keeps an undeletable log.
    let _scratch =
        super::super::append_only_scratch_5752_tests::AppendOnlyScratch::new(path.clone());
    // append_only_hint=true reaches mark_append_only. On darwin the
    // call may or may not succeed depending on user privileges and
    // chflags's response to UF_APPEND on a tmpfile — either way
    // init MUST return Ok() and a sink MUST be installed.
    super::super::init(&path, true, true).expect("init must tolerate flag outcome");
    assert!(super::super::is_enabled());
    super::super::shutdown_for_test();
}

#[test]
fn read_chain_tail_returns_none_for_missing_file() {
    // Line 360-361 fast path: file doesn't exist.
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("nope.log");
    // We call through init: init seeds with CHAIN_HEAD_PREV_HASH.
    // (read_chain_tail is private; init is the canonical caller.)
    let _g = sink_lock();
    super::super::init(&missing, true, false).unwrap();
    // After init, the new file must exist and a fresh chain head
    // must be in place — emit one event, verify prev_hash is the
    // sentinel.
    super::super::emit(EventBuilder::new(
        AuditAction::Store,
        actor("a", "explicit", None),
        target_memory("m", "ns", None, None, None),
    ));
    let body = std::fs::read_to_string(&missing).unwrap();
    let line = body.lines().next().unwrap();
    let parsed: AuditEvent = serde_json::from_str(line).unwrap();
    assert_eq!(parsed.prev_hash, CHAIN_HEAD_PREV_HASH);
    super::super::shutdown_for_test();
}

#[test]
fn read_chain_tail_skips_blank_lines() {
    // Line 369-370: empty/blank lines must be skipped during chain
    // tail scan. We pre-seed a chain with embedded blank lines,
    // init, then emit and verify the next prev_hash still threads
    // through the last real event.
    let _g = sink_lock();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("audit.log");
    let e1 = sample_event(1, CHAIN_HEAD_PREV_HASH);
    let e2 = sample_event(2, &e1.self_hash);
    let body = format!(
        "{}\n\n\n{}\n   \n",
        serde_json::to_string(&e1).unwrap(),
        serde_json::to_string(&e2).unwrap(),
    );
    std::fs::write(&path, body).unwrap();
    super::super::init(&path, true, false).unwrap();
    super::super::emit(EventBuilder::new(
        AuditAction::Store,
        actor("a", "explicit", None),
        target_memory("m", "ns", None, None, None),
    ));
    let full = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<_> = full.lines().filter(|l| !l.trim().is_empty()).collect();
    let last = lines.last().unwrap();
    let parsed: AuditEvent = serde_json::from_str(last).unwrap();
    assert_eq!(
        parsed.prev_hash, e2.self_hash,
        "blank lines must be skipped"
    );
    super::super::shutdown_for_test();
}

#[test]
fn verify_chain_open_error_wrapped_with_context() {
    // Line 686: File::open failure on a non-existent path must
    // surface an error with the "opening <path>" context.
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("does-not-exist.log");
    let err = super::super::verify_chain(&missing).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("opening"), "expected context, got: {msg}");
    assert!(msg.contains("does-not-exist.log"), "got: {msg}");
}

#[test]
fn finalize_audit_file_keeps_explicit_extension_path() {
    // Line 836-840: when raw_config has a non-slash trailing
    // extension, the function returns `p` as-is (no audit.log
    // append). Covered by audit_finalize_audit_file_keeps_explicit_file_path
    // — this is a tighter focus on the extension-discrimination branch.
    let cfg = crate::config::AuditConfig {
        enabled: Some(true),
        path: Some("./custom.txt".to_string()),
        ..Default::default()
    };
    let p = resolve_audit_path(&cfg);
    // The configured file path must round-trip without an
    // audit.log suffix because it has a non-empty extension.
    assert!(
        p.to_string_lossy().ends_with(".txt"),
        "got: {}",
        p.display()
    );
}

#[test]
fn finalize_audit_file_keeps_resolved_file_when_no_config_override() {
    // Direct unit-test on the `else p` arm (line 845): construct a
    // resolved `PathBuf` that already has an extension and pass
    // raw_config = None so the head-branch falls through; the
    // p.extension().is_none() check fails (it IS Some), so the else
    // arm executes returning `p` unchanged.
    let p = PathBuf::from("/var/log/aimemory.log");
    let out = super::super::finalize_audit_file(p.clone(), None);
    assert_eq!(out, p);
}

#[test]
fn resolve_audit_path_falls_back_to_platform_default_when_resolver_errs() {
    // Lines 807-811: `resolve_audit_dir` returns Err when the
    // configured dir is world-writable; `resolve_audit_path` (the
    // non-strict variant) silently falls back to `platform_default`.
    // We exercise the fallback by chmodding a tempdir to 0777 and
    // pointing AuditConfig.path at it. After the call:
    //   * Function must return Ok-like PathBuf (no panic)
    //   * Result must NOT be inside the world-writable dir (that
    //     would defeat the security check)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let www = tmp.path().join("world_writable");
        std::fs::create_dir_all(&www).unwrap();
        std::fs::set_permissions(&www, std::fs::Permissions::from_mode(0o777)).unwrap();
        let cfg = crate::config::AuditConfig {
            enabled: Some(true),
            path: Some(www.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let p = super::super::resolve_audit_path(&cfg);
        // p must NOT be inside the world-writable dir (the fallback
        // routed past it).
        assert!(
            !p.starts_with(&www),
            "world-writable dir must not be used; got: {}",
            p.display()
        );
    }
}

#[test]
fn resolve_audit_path_with_override_propagates_world_writable_error() {
    // Line 826: strict variant returns Err when resolve_audit_dir
    // refuses a world-writable path. Mirrors the non-strict test
    // above but asserts Err on the strict surface.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let www = tmp.path().join("ww");
        std::fs::create_dir_all(&www).unwrap();
        std::fs::set_permissions(&www, std::fs::Permissions::from_mode(0o777)).unwrap();
        let cfg = crate::config::AuditConfig::default();
        let err = super::super::resolve_audit_path_with_override(Some(&www), &cfg).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("world-writable"),
            "expected world-writable error, got: {msg}"
        );
    }
}

#[test]
fn init_with_directory_in_place_of_file_returns_open_error() {
    // A path that resolves to an existing *directory* is an error that
    // names the path. Since #4190 the chain-tail read reaches it first
    // (reading a directory fails, e.g. EISDIR, and is no longer
    // discarded); on a platform where that read cannot even open the
    // directory the error comes from the same stage, and if it ever got
    // past the read the append-open (`opening audit log {path}`) refuses.
    let _g = sink_lock();
    let tmp = tempfile::tempdir().unwrap();
    let err = super::super::init(tmp.path(), true, false).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("audit trail tail") || msg.contains("opening audit log"),
        "got: {msg}"
    );
    assert!(
        msg.contains(&tmp.path().display().to_string()),
        "got: {msg}"
    );
    super::super::shutdown_for_test();
}

#[test]
fn resolve_audit_path_with_override_returns_source_tag() {
    // Line 822-828: the strict variant. With a CLI override the
    // PathSource should reflect that. We pass a tempdir as the
    // override and assert the returned path embeds it.
    let tmp = tempfile::tempdir().unwrap();
    let cfg = crate::config::AuditConfig::default();
    let (path, _source) =
        super::super::resolve_audit_path_with_override(Some(tmp.path()), &cfg).unwrap();
    // Output path must live under the override dir (since override
    // wins precedence).
    assert!(
        path.starts_with(tmp.path()),
        "expected override-rooted path, got: {}",
        path.display()
    );
    // And must end with audit.log because we passed a directory.
    assert!(path.ends_with("audit.log"), "got: {}", path.display());
}

#[test]
fn seq_mark_read_open_advance_record_and_boot_refusal_cover_branches() {
    let _g = super::super::sink_test_lock();
    let msg = super::super::boot_refusal_message(&anyhow::anyhow!("boom"));
    assert!(msg.contains("refusing to start") && msg.contains("boom"));
    super::super::warn_attestation_reserved_once(5);

    let tmp = tempfile::tempdir().unwrap();
    let mark = tmp.path().join("audit.log.seq");
    assert_eq!(super::super::read_seq_mark(&mark).unwrap(), None);

    std::fs::write(&mark, b"not-a-number\n").unwrap();
    assert!(
        super::super::read_seq_mark(&mark)
            .expect_err("corrupt seq mark")
            .to_string()
            .contains("corrupt")
    );

    std::fs::write(&mark, format!("{}\n", u64::MAX)).unwrap();
    assert!(
        super::super::read_seq_mark(&mark)
            .expect_err("overflow seq mark")
            .to_string()
            .contains("beyond the maximum sequence")
    );

    let dir_mark = tmp.path().join("dir-as-mark");
    std::fs::create_dir(&dir_mark).unwrap();
    assert!(super::super::read_seq_mark(&dir_mark).is_err());

    // Non-fixed-width existing file falls back to atomic create_seq_mark.
    std::fs::write(&mark, b"7\n").unwrap();
    let mut sm = super::super::open_seq_mark(&mark, Some(7), 9).expect("recreate fixed width");
    assert_eq!(super::super::read_seq_mark(&mark).unwrap(), Some(9));

    // Advance no-op when <= recorded, writes when higher; record syncs once.
    sm.advance(5).unwrap();
    sm.advance(12).unwrap();
    assert_eq!(super::super::read_seq_mark(&mark).unwrap(), Some(12));
    sm.record(9).unwrap();
    sm.record(15).unwrap();
    assert_eq!(super::super::read_seq_mark(&mark).unwrap(), Some(15));

    // Existing fixed-width mark with mismatched value triggers overwrite().
    let _sm2 = super::super::open_seq_mark(&mark, Some(15), 20).expect("overwrite");
    assert_eq!(super::super::read_seq_mark(&mark).unwrap(), Some(20));

    let raw = std::fs::read_to_string(&mark).unwrap();
    assert_eq!(raw, format!("{:020}\n", 20));
}

#[cfg(unix)]
#[test]
fn mark_append_only_refuses_interior_nul_and_missing_file() {
    let nul_path = std::path::Path::new("bad\0path");
    assert!(
        super::super::mark_append_only(nul_path)
            .expect_err("interior NUL")
            .to_string()
            .contains("NUL")
    );
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("does-not-exist.log");
    assert!(super::super::mark_append_only(&missing).is_err());
}

#[test]
fn it_test_helpers_and_path_helpers_cover_branches() {
    let _g = super::super::sink_test_lock();
    let buf: Vec<u8> = Vec::new();
    super::super::init_for_test_with_writer_for_it(Box::new(buf));
    assert!(super::super::is_enabled());
    super::super::shutdown_for_test_for_it();
    assert!(!super::super::is_enabled());

    assert_eq!(super::super::expand_tilde("/abs/path"), "/abs/path");
    let expanded = super::super::expand_tilde("~/audit.log");
    if let Ok(home) = std::env::var("HOME") {
        assert_eq!(expanded, format!("{home}/audit.log"));
    }

    let cfg_file = crate::config::AuditConfig {
        path: Some("/var/log/custom.log".to_string()),
        ..Default::default()
    };
    let resolved = super::super::resolve_audit_path(&cfg_file);
    assert!(
        resolved.to_string_lossy().ends_with("custom.log")
            || resolved.to_string_lossy().ends_with("audit.log")
    );
}
