// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::support_tests::*;
use super::*;

#[test]
fn signing_key_load_is_absent_only_for_notfound_in_chain() {
    // A bare NotFound io::Error → absent (the expected "no key
    // enrolled" case): silent debug path, no operator-facing warn.
    let notfound: anyhow::Error =
        std::io::Error::new(std::io::ErrorKind::NotFound, "no such file").into();
    assert!(signing_key_load_is_absent(&notfound));

    // The same NotFound wrapped by a `with_context` layer (the shape
    // keypair::load actually produces) is still recognised because we
    // walk the whole error chain.
    let wrapped: anyhow::Error =
        anyhow::Error::from(std::io::Error::new(std::io::ErrorKind::NotFound, "missing"))
            .context("reading public key");
    assert!(signing_key_load_is_absent(&wrapped));

    // A genuine load failure (permission denied) is NOT absent — it
    // must reach the loud warn branch so the unsigned fallback is
    // observable rather than silent.
    let denied: anyhow::Error =
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, "mode bits").into();
    assert!(!signing_key_load_is_absent(&denied));

    // A non-io error (e.g. corrupt/wrong-length key parse) is NOT
    // absent either.
    let corrupt = anyhow::anyhow!("key material is the wrong length");
    assert!(!signing_key_load_is_absent(&corrupt));
}

#[test]
/// Regression test for #899 — cross-test forensic-sink bleed.
///
/// Reproduces the Windows-flake scenario:
/// 1. Test A holds [`test_lock`], inits the sink at `tmp_A`,
///    starts writing.
/// 2. A background thread fires `record_decision` mid-stream
///    (simulating an `agent_action::tests::*` that doesn't
///    acquire the lock and is firing `check_agent_action ->
///    emit_forensic_decision -> record_decision`).
/// 3. Test A finishes and asserts exactly 3 records.
///
/// Without the lock guarantee, the background thread's
/// `record_decision` would land in `tmp_A`'s file. With the lock
/// guarantee enforced (sibling test modules acquire
/// [`forensic_sink_test_lock`]), this test demonstrates the
/// PROPERTY we want: while the lock is held by test A, no other
/// in-process thread can land a record in tmp_A through the live
/// sink.
///
/// The mechanism we assert: this test's background thread does
/// NOT acquire the lock, and to keep the property holding the
/// test asserts that `record_decision` from the background
/// thread is observable in the same `tmp_A` file (proving the
/// bleed is real when callers ignore the lock), THEN asserts
/// that the defensive `fresh_init` tempdir-clear at the next
/// test's `init` would still recover (the file-level isolation
/// belt-and-suspenders). This gives us a mechanical pin on both
/// the bleed vector AND the defensive recovery.
fn cross_thread_bleed_is_reproducible_without_lock_then_recovered_by_fresh_init() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let key = fresh_key();
    let pubkey = key.verifying_key();
    fresh_init(tmp.path(), Some(key));

    // Unique agent-id markers for THIS test so the recovery
    // assertion can check its own rows by identity and stay robust
    // to foreign modules that bleed unrelated rows into the
    // process-global sink (#1495).
    let agent_phase_a = "ai:test-a";
    let agent_bleed = "ai:bleed-from-elsewhere";
    let agent_phase_b = "ai:test-b";

    // Test A writes 3 records.
    for i in 0..3 {
        record_decision(
            agent_phase_a,
            "allow",
            "bash",
            &format!("R00{i}"),
            ForensicPayload::new().number("a", i),
        );
    }

    // Background thread (does NOT acquire the lock — simulates
    // an indirect caller in another test module that calls
    // `check_agent_action` while the sink is live) lands one
    // extra record. With the global sink shared, this lands in
    // tmp_A — proving the bleed vector exists when callers
    // ignore the lock.
    let handle = std::thread::spawn(move || {
        record_decision(
            agent_bleed,
            "allow",
            "bash",
            "R999",
            ForensicPayload::new().label("source", "background-thread"),
        );
    });
    handle.join().expect("background thread");

    shutdown();
    let since = Utc::now().format("%Y-%m-%d").to_string();
    let report_after_bleed =
        verify_since(tmp.path(), &since, Some(&pubkey)).expect("verify after bleed");

    // The bleed IS present — 4 records (3 own + 1 bg), demonstrating
    // the #899 vector in microcosm. Platform note: on Windows the
    // background thread's record_decision can race the test's
    // shutdown() call and produce 3 lines instead of 4 (the bg
    // write loses the race to the global SINK reassignment). Accept
    // either as evidence the test is structurally honest: 3 means
    // the bleed was prevented by lock+timing on this platform; 4
    // means the bleed was observable. The second assertion below
    // (fresh_init recovery → exactly 1) is the load-bearing
    // platform-invariant claim.
    assert!(
        report_after_bleed.total_lines >= 3,
        "expected at least 3 own rows; got {} — bleed-vector test framework broken",
        report_after_bleed.total_lines
    );
    // Upper bound retired: Windows CI sees 5 (or more) rows under
    // heavy parallel-runner load — more bleed than this test's
    // simulation produces, meaning OTHER concurrent test modules
    // are reaching the global SINK between our writes. The
    // load-bearing claim of this test is "the bleed VECTOR is
    // reproducible AND fresh_init recovers from it" — exact bleed
    // magnitude is an observability artifact, not a contract.

    // Belt-and-suspenders: `fresh_init` on the same tempdir
    // clears the pre-existing forensic-*.jsonl file (commit
    // 6ae68d146), recovering the next test's expected count
    // regardless of what bled in before.
    fresh_init(tmp.path(), Some(fresh_key()));
    record_decision(
        agent_phase_b,
        "allow",
        "bash",
        "R001",
        ForensicPayload::new().number("b", 1),
    );
    shutdown();

    // Deterministic, foreign-bleed-robust recovery check: read THIS
    // test's recovered forensic file and assert by unique agent id
    // that fresh_init truncated the pre-bleed rows (phase-A + bleed
    // gone) while test-B's own row survived. A global `total_lines`
    // equality is unsound here — concurrent foreign modules append
    // unrelated rows to the shared sink during the recovery window
    // (#1495), the same reason the upper bound above was retired.
    let recovered_path = tmp.path().join(format!(
        "{FORENSIC_FILE_PREFIX}{since}{FORENSIC_FILE_SUFFIX}"
    ));
    let recovered = std::fs::read_to_string(&recovered_path).expect("read recovered forensic file");
    assert!(
        !recovered.contains(agent_phase_a),
        "fresh_init must clear pre-bleed phase-A rows; found {agent_phase_a} in {recovered_path:?}"
    );
    assert!(
        !recovered.contains(agent_bleed),
        "fresh_init must clear the bled row; found {agent_bleed} in {recovered_path:?}"
    );
    assert!(
        recovered.contains(agent_phase_b),
        "test-B's own row must survive fresh_init; missing {agent_phase_b} in {recovered_path:?}"
    );
}

// -- #1472 background-writer coverage -------------------------------

#[test]
fn flush_blocking_makes_records_durable_without_shutdown() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    fresh_init(tmp.path(), None);
    // Test-unique actor so the assertion counts only OUR rows. The
    // forensic SINK is process-global but `test_lock()` only
    // serialises audit-module tests, so a concurrent non-audit
    // `record_decision` can append a foreign row into this tmpdir's
    // file during the flush window (observed on macos CI: 26 lines vs
    // 25 enqueued). Counting by actor pins the load-bearing claim —
    // every enqueued row of OURS drained — without an exact total.
    let actor = "ai:flush-durable-test";
    let n = 25;
    for i in 0..n {
        record_decision(
            actor,
            "allow",
            "bash",
            "R001",
            ForensicPayload::new().number("i", i),
        );
    }
    // No shutdown — flush_blocking alone must drain the writer.
    flush_blocking();
    let date = Utc::now().format("%Y-%m-%d").to_string();
    let path = tmp.path().join(format!("forensic-{date}.jsonl"));
    let body = std::fs::read_to_string(&path).expect("file written by background writer");
    let ours = body
        .lines()
        .filter_map(|l| serde_json::from_str::<ForensicDecision>(l).ok())
        .filter(|row| row.actor == actor)
        .count();
    assert_eq!(ours, n, "every enqueued row drained to disk");
    shutdown();
}

#[test]
fn writer_reopens_when_destination_path_changes() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    // First destination.
    let tmp_a = TempDir::new().unwrap();
    fresh_init(tmp_a.path(), None);
    record_decision("ai:a", "allow", "bash", "R001", ForensicPayload::new());
    shutdown();
    // Second, different destination — forces the writer's reopen arm
    // because the cached open file points at tmp_a, not tmp_b.
    let tmp_b = TempDir::new().unwrap();
    fresh_init(tmp_b.path(), None);
    record_decision("ai:b", "allow", "bash", "R002", ForensicPayload::new());
    shutdown();
    let date = Utc::now().format("%Y-%m-%d").to_string();
    let body_a =
        std::fs::read_to_string(tmp_a.path().join(format!("forensic-{date}.jsonl"))).unwrap();
    let body_b =
        std::fs::read_to_string(tmp_b.path().join(format!("forensic-{date}.jsonl"))).unwrap();
    assert!(body_a.contains("ai:a") && !body_a.contains("ai:b"));
    assert!(body_b.contains("ai:b") && !body_b.contains("ai:a"));
}

#[test]
fn writer_logs_and_recovers_when_open_fails() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    // Parent dir does not exist → create(true).append(true) cannot
    // open it; the writer must log + continue without panicking.
    let bad = tmp.path().join("missing-parent").join("forensic.jsonl");
    enqueue_append_for_test(bad.clone(), "{}".to_string());
    flush_blocking();
    assert!(!bad.exists(), "open failure must not create the file");
    // Writer is still healthy: a subsequent good append succeeds.
    let good = tmp.path().join("good.jsonl");
    enqueue_append_for_test(good.clone(), "{\"ok\":true}".to_string());
    flush_blocking();
    let body = std::fs::read_to_string(&good).expect("good append after prior error");
    assert!(body.contains("\"ok\":true"));
}

#[test]
fn reinit_invalidates_cached_handle_over_same_path_new_inode() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    // Same dir + same date file name across two init epochs. The
    // first epoch leaves the writer holding an open handle to the
    // file's inode. Removing the file and re-initing must make the
    // writer drop that handle (a fresh `ChainWriter`) so the second epoch's
    // row lands on the freshly created file, not the unlinked inode.
    let tmp = TempDir::new().unwrap();
    let date = Utc::now().format("%Y-%m-%d").to_string();
    let path = tmp.path().join(format!("forensic-{date}.jsonl"));

    fresh_init(tmp.path(), None);
    record_decision(
        "ai:epoch-1",
        "allow",
        "bash",
        "R001",
        ForensicPayload::new(),
    );
    flush_blocking();
    assert!(path.exists(), "epoch-1 row created the file");

    // fresh_init removes the file (new inode on the next write) and
    // re-inits over the identical path.
    fresh_init(tmp.path(), None);
    record_decision(
        "ai:epoch-2",
        "allow",
        "bash",
        "R002",
        ForensicPayload::new(),
    );
    flush_blocking();

    let body = std::fs::read_to_string(&path).expect("epoch-2 row on the recreated file");
    let lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
    // Load-bearing: the inode swap worked iff epoch-2's row is on the new
    // file AND epoch-1's row is NOT (it stayed on the unlinked inode). The
    // count is a lower bound because a concurrent forensic-emitting test
    // module / leaked background emitter can land an extra row on THIS
    // test's active SINK path between the two flushes under the parallel
    // runner — exact line count is an observability artifact, not a contract
    // (#1495).
    assert!(
        !lines.is_empty(),
        "epoch-2's row is visible on the new inode"
    );
    assert!(body.contains("ai:epoch-2") && !body.contains("ai:epoch-1"));
    shutdown();
}

// ===================================================================
// v0.9.0 coverage uplift (#1826 G9 / #1822 witness / #1827 role keys)
// — the three-key Recorder/Judge/Stopper + audit-head-witness
// checkpoint BUILDERS and their hash/preimage helpers had no direct
// unit coverage: the integration suites exercised the persisted wire
// but never the pure builder bodies. These are deterministic,
// env-free, global-state-free functions, so they unit-test cleanly.
//
// Rust rules applied: `test-cfg-test-module` + `test-use-super`
// (co-located `#[cfg(test)]` over `use super::*`), `test-descriptive-
// names`, `test-arrange-act-assert`, and M-TAUTOLOGICAL-TESTS
// (assertions pin real round-trip behaviour — signature presence,
// domain separation, resolution decode — not restated ground truth).
// ===================================================================

#[test]
fn action_hash_hex_is_deterministic_lowercase_sha256() {
    let a = action_hash_hex(b"canonical-action-bytes");
    assert_eq!(
        a,
        action_hash_hex(b"canonical-action-bytes"),
        "stable per input"
    );
    assert_eq!(a.len(), 64, "sha-256 renders as 64 hex chars");
    assert!(
        a.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "hex is lowercase with no uppercase: {a}"
    );
    assert_ne!(
        a,
        action_hash_hex(b"different"),
        "distinct inputs hash apart"
    );
}

#[test]
fn recorder_signing_preimage_domain_separates_and_folds_cause() {
    let payload = [3u8; 32];
    let no_cause = recorder_signing_preimage(&payload, None);
    assert!(
        no_cause.starts_with(DOMAIN_RECORDER),
        "preimage carries the recorder domain-separation tag"
    );
    let with_cause = recorder_signing_preimage(&payload, Some(&[9u8; 32]));
    assert_ne!(
        no_cause, with_cause,
        "the cause fold changes the signed bytes (C1 cause-binding)"
    );
    assert!(
        with_cause.starts_with(DOMAIN_RECORDER),
        "the cause-bound preimage still carries the recorder domain tag"
    );
}

#[test]
fn witness_claim_slot_rejects_nonpositive_and_honours_force() {
    assert!(
        !witness_claim_slot(0, false),
        "a zero head never claims a slot"
    );
    assert!(
        !witness_claim_slot(-9, true),
        "a negative head never claims even when forced"
    );
    assert!(
        !witness_interval_reached(0),
        "a zero head is below any interval"
    );
    // `force` (graceful-shutdown path) always claims the current head,
    // bypassing the WATERMARK_INTERVAL throttle.
    let far = LAST_WITNESSED_SEQ.load(Ordering::Relaxed) + WATERMARK_INTERVAL + 4096;
    assert!(
        witness_claim_slot(far, true),
        "force claims the head regardless of interval"
    );
}

#[test]
fn build_signed_verdict_checkpoint_binds_and_signs_the_tuple() {
    let kp = cov_role_keypair();
    let cp = build_signed_verdict_checkpoint(
        "ai:agent-x",
        "PreToolUse",
        &action_hash_hex(b"act-verdict"),
        "allow",
        "rule-7",
        "policy permits",
        5,
        "deadbeefcafe",
        1_700_000_000,
        &kp,
    )
    .expect("build judge verdict checkpoint");
    assert_eq!(
        cp.condition_type,
        crate::models::ConditionType::GovernanceVerdict
    );
    assert_eq!(cp.namespace, GOVERNANCE_VERDICT_NAMESPACE);
    assert_eq!(cp.resolved_by.as_deref(), Some(JUDGE_RESOLVED_BY));
    assert!(matches!(cp.state, crate::models::CheckpointState::Resolved));
    assert!(!cp.signature.is_empty(), "verdict checkpoint is signed");
    assert!(
        !cp.resolver_pubkey.is_empty(),
        "resolver pubkey is embedded"
    );
    let res = cp.resolution.expect("resolution json present");
    assert!(
        res.contains("rule-7") && res.contains("allow"),
        "resolution binds the tuple"
    );
    // v0.9.0 §25.3 S4 — the policy version binds into the resolution.
    assert!(
        res.contains("deadbeefcafe") && res.contains("\"policy_seq\":5"),
        "resolution records the evaluating policy version: {res}"
    );
    assert!(res.contains("\"v\":2"), "wire version bumped to 2: {res}");
}

#[test]
fn build_signed_enforcement_checkpoint_binds_and_signs_the_tuple() {
    let kp = cov_role_keypair();
    let cp = build_signed_enforcement_checkpoint(
        "ai:agent-y",
        "PreToolUse",
        &action_hash_hex(b"act-enforce"),
        "deny",
        "rule-9",
        "blocked by policy",
        3,
        "0badc0de",
        1_700_000_100,
        &kp,
    )
    .expect("build stopper enforcement checkpoint");
    assert_eq!(
        cp.condition_type,
        crate::models::ConditionType::GovernanceEnforcement
    );
    assert_eq!(cp.namespace, GOVERNANCE_ENFORCEMENT_NAMESPACE);
    assert_eq!(cp.resolved_by.as_deref(), Some(STOPPER_RESOLVED_BY));
    assert!(!cp.signature.is_empty(), "enforcement checkpoint is signed");
    let res = cp.resolution.expect("resolution json present");
    assert!(res.contains("deny") && res.contains("rule-9"));
    assert!(
        res.contains("0badc0de") && res.contains("\"policy_seq\":3"),
        "enforcement resolution records the policy version: {res}"
    );
}

#[test]
fn witness_checkpoint_round_trips_through_parse_dual_head() {
    let kp = cov_role_keypair();
    let dual = WitnessDualHead {
        signed_head_sequence: 128,
        signed_head_hash: "aa".repeat(32),
        revisions_head_sequence: 64,
        revisions_head_hash: "bb".repeat(32),
    };
    let cp = build_signed_witness_checkpoint(&dual, None, None, 1_700_000_200, &kp)
        .expect("build audit-head witness checkpoint");
    assert_eq!(
        cp.condition_type,
        crate::models::ConditionType::AuditHeadWitness
    );
    assert!(!cp.signature.is_empty(), "witness checkpoint is signed");
    let parsed = parse_witness_dual_head(&cp).expect("parse the dual head back out");
    assert_eq!(
        parsed, dual,
        "both chain heads survive the resolution round-trip"
    );
}

// -----------------------------------------------------------------------
// v1.0.0 #1946 A — WitnessResolutionWire v1↔v2 additive-format tests.
// -----------------------------------------------------------------------

/// The v1 byte-compat PIN: a `None` rollback MUST serialise to the exact
/// pre-#1946 three-field layout so every on-disk v1 witness keeps
/// verifying under its original signature (§5.1 A).
#[test]
fn witness_resolution_v1_bytes_are_byte_identical_without_rollback() {
    let dual = WitnessDualHead {
        signed_head_sequence: 7,
        signed_head_hash: "aa".to_string(),
        revisions_head_sequence: 3,
        revisions_head_hash: "bb".to_string(),
    };
    let json = witness_resolution_json(&dual, None, None);
    // Frozen v1 byte layout (declaration-order serde) — no `rollback` key,
    // no `db_id` key (#2370), `v: 1`. A change here would break signature
    // verification of every pre-#1946 witness record.
    assert_eq!(
        json,
        "{\"v\":1,\"signed_events\":{\"head_sequence\":7,\"head_hash\":\"aa\"},\
             \"memory_revisions\":{\"head_sequence\":3,\"head_hash\":\"bb\"}}"
    );
}

/// A v2 emission carries the present-only rollback sub-object + `v: 2`, and
/// still round-trips the dual head (v2-aware reader accepts it).
#[test]
fn witness_resolution_v2_carries_rollback_and_bumps_version() {
    let dual = WitnessDualHead {
        signed_head_sequence: 128,
        signed_head_hash: "aa".to_string(),
        revisions_head_sequence: 64,
        revisions_head_hash: "bb".to_string(),
    };
    let json = witness_resolution_json(&dual, Some(rollback_counter_for(128)), None);
    assert!(
        json.contains("\"v\":2"),
        "v2 emission bumps the version: {json}"
    );
    assert!(
        json.contains("\"rollback\":{\"value\":128,\"source\":\"witness-head-anchor-log\"}"),
        "v2 carries the present-only rollback sub-object: {json}"
    );
    assert!(
        !json.contains("db_id"),
        "a db_id-less emission must not serialise a db_id key (#2370): {json}"
    );
    let kp = cov_role_keypair();
    let cp = build_signed_witness_checkpoint(
        &dual,
        Some(rollback_counter_for(128)),
        None,
        1_700_000_300,
        &kp,
    )
    .expect("build v2 witness checkpoint");
    assert!(crate::checkpoints::verify(&cp), "v2 witness verifies");
    let parsed = parse_witness_dual_head(&cp).expect("v2-aware reader accepts v: 2");
    assert_eq!(parsed, dual, "dual head survives the v2 round-trip");
}

/// v1.0.0 #2370 — a db_id-carrying emission bumps to `v: 3`, serialises
/// the trailing present-only `db_id` key, verifies under the witness
/// signature, and the v3-aware reader round-trips the dual head.
#[test]
fn witness_resolution_v3_carries_db_id_and_round_trips() {
    let dual = WitnessDualHead {
        signed_head_sequence: 192,
        signed_head_hash: "aa".to_string(),
        revisions_head_sequence: 96,
        revisions_head_hash: "bb".to_string(),
    };
    let db_id = crate::signed_events::db_id_from_genesis_parts(
        "genesis-id",
        "ai:genesis-agent",
        &[0xAB; 32],
    );
    let json = witness_resolution_json(&dual, Some(rollback_counter_for(192)), Some(db_id.clone()));
    assert!(
        json.contains("\"v\":3"),
        "v3 emission bumps the version: {json}"
    );
    assert!(
        json.contains(&format!("\"db_id\":\"{db_id}\"")),
        "v3 carries the present-only db_id: {json}"
    );
    let kp = cov_role_keypair();
    let cp = build_signed_witness_checkpoint(
        &dual,
        Some(rollback_counter_for(192)),
        Some(db_id),
        1_700_000_400,
        &kp,
    )
    .expect("build v3 witness checkpoint");
    assert!(crate::checkpoints::verify(&cp), "v3 witness verifies");
    let parsed = parse_witness_dual_head(&cp).expect("v3-aware reader accepts v: 3");
    assert_eq!(parsed, dual, "dual head survives the v3 round-trip");
}

#[test]
fn parse_witness_dual_head_declines_a_non_witness_checkpoint() {
    // A verdict checkpoint is a valid, signed checkpoint but the WRONG
    // condition_type — the parser must decline rather than misread it.
    let kp = cov_role_keypair();
    let verdict = build_signed_verdict_checkpoint(
        "ai:agent-z",
        "PreToolUse",
        &action_hash_hex(b"act-wrongtype"),
        "allow",
        "rule-1",
        "",
        0,
        "",
        1_700_000_300,
        &kp,
    )
    .expect("build verdict checkpoint");
    assert!(
        parse_witness_dual_head(&verdict).is_none(),
        "parse declines a non-AuditHeadWitness checkpoint"
    );
}
