// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10384 — bounded per-open `scan_head_anchor_log` tests:
//! 1. Opening a store and computing the rollback verdict over a 100,000-line
//!    `head-anchor.log` finishes well inside a 5-second wall-clock ceiling.
//! 2. When the log exceeds `HEAD_ANCHOR_LOG_MAX_SCAN_BYTES` or
//!    `HEAD_ANCHOR_LOG_MAX_SCAN_LINES`, the scan fails closed (`BudgetExceeded`,
//!    never `Clean` / `NotApplicable`) even if an attacker pads 100K foreign or
//!    junk lines after an earlier anchor.
//! 3. If the bounded tail window itself holds a verified anchor above `db_head`,
//!    rollback detection still surfaces `RollbackCheck::Evidence`.

use super::*;
use crate::signed_events::RollbackCheck;
use std::time::{Duration, Instant};

const CHILD_CASE_ENV_10384: &str = "AI_MEMORY_TEST_10384_CASE";
const TARGET_DB_ID: &str = "db-10384-target";
const FOREIGN_DB_ID: &str = "db-10384-foreign";

fn run_10384_child(case_name: &str, test_path: &str, body: impl FnOnce()) {
    if std::env::var(CHILD_CASE_ENV_10384).as_deref() == Ok(case_name) {
        body();
        return;
    }
    let sandbox = crate::test_support::TestSandbox::new();
    let witness_dir = sandbox.root().join("home").join("witness-keys");
    std::fs::create_dir_all(&witness_dir).expect("mkdir sandbox witness dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&witness_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 sandbox witness dir");
    }
    let out =
        crate::test_support::SandboxedTestChild::new("head_anchor_scan_bound_10384", &sandbox)
            .args(["--exact", test_path, "--nocapture"])
            .env(CHILD_CASE_ENV_10384, case_name)
            .run_bounded(Duration::from_secs(60), test_path)
            .expect("spawn 10384 child");
    assert!(
        out.status.success(),
        "10384 child {case_name} failed: status={:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn signed_anchor_line(
    kp: &crate::identity::keypair::AgentKeypair,
    db_id: &str,
    head_sequence: i64,
) -> String {
    let dual = WitnessDualHead {
        signed_head_sequence: head_sequence,
        signed_head_hash: format!("hash-{head_sequence:08}"),
        revisions_head_sequence: 0,
        revisions_head_hash: String::new(),
    };
    let cp =
        build_signed_witness_checkpoint(&dual, None, Some(db_id.to_string()), 1_700_000_000, kp)
            .expect("build signed witness checkpoint");
    serde_json::to_string(&cp).expect("serialize witness checkpoint")
}

fn enrol_sandbox_witness() -> (std::path::PathBuf, crate::identity::keypair::AgentKeypair) {
    let dir = witness_key_dir().expect("sandbox witness_key_dir");
    std::fs::create_dir_all(&dir).expect("mkdir witness_key_dir");
    let kp = crate::identity::keypair::generate(WITNESS_KEY_LABEL).expect("generate witness key");
    crate::identity::keypair::save(&kp, &dir).expect("save witness key");
    (dir, kp)
}

#[test]
fn head_anchor_scan_100k_lines_completes_within_wall_clock_ceiling_10384() {
    run_10384_child(
        "100k_wall_clock",
        "governance::audit::head_anchor_scan_bound_10384_tests::head_anchor_scan_100k_lines_completes_within_wall_clock_ceiling_10384",
        || {
            let (dir, kp) = enrol_sandbox_witness();
            let log_path = dir.join(HEAD_ANCHOR_LOG_FILENAME);
            let sample_line = signed_anchor_line(&kp, TARGET_DB_ID, 7);
            {
                let f = std::fs::File::create(&log_path).expect("create 100k head-anchor.log");
                let mut w = std::io::BufWriter::new(f);
                for _ in 0..100_000 {
                    writeln!(w, "{sample_line}").expect("write anchor line");
                }
                w.flush().expect("flush 100k log");
            }
            let db_path = dir.parent().expect("parent").join("store_10384.db");
            let started = Instant::now();
            let _conn = crate::db::open(&db_path).expect("open store over 100k-line log");
            let verdict = compute_rollback_verdict_for_report(5, Some(TARGET_DB_ID));
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_secs(5),
                "#10384: store open + scan over 100K-line head-anchor.log took {elapsed:?} (ceiling 5s)"
            );
            assert!(
                matches!(verdict, RollbackCheck::Evidence { .. }),
                "#10384: tail anchor 7 > db_head 5 must still report Evidence; got {verdict:?}"
            );
        },
    );
}

#[test]
fn head_anchor_scan_budget_exceeded_fails_closed_never_clean_10384() {
    run_10384_child(
        "fail_closed",
        "governance::audit::head_anchor_scan_bound_10384_tests::head_anchor_scan_budget_exceeded_fails_closed_never_clean_10384",
        || {
            let (dir, kp) = enrol_sandbox_witness();
            let log_path = dir.join(HEAD_ANCHOR_LOG_FILENAME);
            let buried_target = signed_anchor_line(&kp, TARGET_DB_ID, 999);
            let foreign_pad = signed_anchor_line(&kp, FOREIGN_DB_ID, 1);
            {
                let f = std::fs::File::create(&log_path).expect("create padded log");
                let mut w = std::io::BufWriter::new(f);
                // Early real anchor buried far past the 4 MiB / 8,192-line tail bound.
                writeln!(w, "{buried_target}").expect("write buried target");
                for _ in 0..100_000 {
                    writeln!(w, "{foreign_pad}").expect("write foreign pad");
                }
                w.flush().expect("flush padded log");
            }

            let scan = scan_head_anchor_log(Some(TARGET_DB_ID));
            assert!(
                matches!(scan, AnchorScan::BudgetExceeded { tail_high: None }),
                "#10384: truncated log must return BudgetExceeded (never ForeignOnly/NoPinnedLines)"
            );
            // Neither a normal opener nor a head-0 opener may ever get NotDetected or NotApplicable.
            for (head, id) in [(5, Some(TARGET_DB_ID)), (0, None)] {
                let verdict = compute_rollback_verdict_for_report(head, id);
                assert!(
                    !matches!(
                        verdict,
                        RollbackCheck::NotDetected | RollbackCheck::NotApplicable
                    ),
                    "#10384: BudgetExceeded must fail closed (never NotDetected/NotApplicable), got {verdict:?} for head={head} id={id:?}"
                );
            }
        },
    );
}

#[test]
fn head_anchor_scan_budget_exceeded_preserves_tail_rollback_evidence_10384() {
    run_10384_child(
        "tail_evidence",
        "governance::audit::head_anchor_scan_bound_10384_tests::head_anchor_scan_budget_exceeded_preserves_tail_rollback_evidence_10384",
        || {
            let (dir, kp) = enrol_sandbox_witness();
            let log_path = dir.join(HEAD_ANCHOR_LOG_FILENAME);
            let foreign_pad = signed_anchor_line(&kp, FOREIGN_DB_ID, 1);
            let tail_target = signed_anchor_line(&kp, TARGET_DB_ID, 42);
            {
                let f = std::fs::File::create(&log_path).expect("create tail-evidence log");
                let mut w = std::io::BufWriter::new(f);
                for _ in 0..100_000 {
                    writeln!(w, "{foreign_pad}").expect("write pad");
                }
                writeln!(w, "{tail_target}").expect("write tail target");
                w.flush().expect("flush");
            }

            assert_eq!(read_head_anchor_high_water(Some(TARGET_DB_ID)), Some(42));
            let rollback = compute_rollback_verdict_for_report(10, Some(TARGET_DB_ID));
            assert!(
                matches!(rollback, RollbackCheck::Evidence { .. }),
                "#10384: tail anchor 42 > db_head 10 must report Evidence; got {rollback:?}"
            );
            // Even when db_head == tail_high (42), truncated history cannot prove NotDetected.
            let at_tail = compute_rollback_verdict_for_report(42, Some(TARGET_DB_ID));
            assert!(
                !matches!(
                    at_tail,
                    RollbackCheck::NotDetected | RollbackCheck::NotApplicable
                ),
                "#10384: truncated log with db_head == tail_high must fail closed, got {at_tail:?}"
            );
        },
    );
}

#[test]
fn head_anchor_scan_skips_invalid_utf8_prefix_and_reports_evidence_10384() {
    run_10384_child(
        "invalid_utf8_prefix",
        "governance::audit::head_anchor_scan_bound_10384_tests::head_anchor_scan_skips_invalid_utf8_prefix_and_reports_evidence_10384",
        || {
            let (dir, kp) = enrol_sandbox_witness();
            let log_path = dir.join(HEAD_ANCHOR_LOG_FILENAME);
            let foreign = signed_anchor_line(&kp, FOREIGN_DB_ID, 1);
            let valid_target = signed_anchor_line(&kp, TARGET_DB_ID, 17);
            {
                let f = std::fs::File::create(&log_path).expect("create invalid-utf8 log");
                let mut w = std::io::BufWriter::new(f);
                // Place a foreign anchor and a non-UTF-8 line BEFORE the valid signed anchor
                // in a small (< 4 MiB) log: neither may abort the scan or fail open.
                writeln!(w, "{foreign}").expect("write foreign");
                w.write_all(b"\xff\xfe\xfd not valid utf8\n")
                    .expect("write invalid utf8");
                writeln!(w, "{valid_target}").expect("write valid target");
                w.flush().expect("flush");
            }

            assert_eq!(read_head_anchor_high_water(Some(TARGET_DB_ID)), Some(17));
            let rolled_back = compute_rollback_verdict_for_report(5, Some(TARGET_DB_ID));
            assert!(
                matches!(rolled_back, RollbackCheck::Evidence { .. }),
                "#10384: valid anchor after invalid UTF-8 line must report Evidence for (5, Some(TARGET_DB_ID)); got {rolled_back:?}"
            );
            let wiped_db = compute_rollback_verdict_for_report(0, None);
            assert!(
                matches!(wiped_db, RollbackCheck::Evidence { .. }),
                "#10384: valid anchor after invalid UTF-8 line must report Evidence for wiped DB (0, None), never NotApplicable; got {wiped_db:?}"
            );
        },
    );
}
