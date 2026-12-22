// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::governance::audit::head_anchor_scan_bound_10384_tests`
//! (#10749 Phase 3c): bounded per-open `scan_head_anchor_log` tests (#10384).

use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use ai_memory::governance::audit::test_support::scan_head_anchor_log_is_budget_exceeded_no_tail;
use ai_memory::governance::audit::{
    HEAD_ANCHOR_LOG_FILENAME, WITNESS_KEY_LABEL, WitnessDualHead, build_signed_witness_checkpoint,
    compute_rollback_verdict_for_report, read_head_anchor_high_water, witness_key_dir,
};
use ai_memory::signed_events::RollbackCheck;

const CHILD_CASE_ENV_10384: &str = "AI_MEMORY_TEST_10384_CASE";
const TARGET_DB_ID: &str = "db-10384-target";
const FOREIGN_DB_ID: &str = "db-10384-foreign";
const CHILD_TIMEOUT_10384: Duration = Duration::from_secs(60);

fn run_10384_child(case_name: &str, test_path: &str, body: impl FnOnce()) {
    crate::isolated_child::run_isolated_case(
        CHILD_CASE_ENV_10384,
        case_name,
        test_path,
        "head-anchor-10384-",
        CHILD_TIMEOUT_10384,
        body,
    );
}

fn signed_anchor_line(
    kp: &ai_memory::identity::keypair::AgentKeypair,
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

fn enrol_sandbox_witness() -> (PathBuf, ai_memory::identity::keypair::AgentKeypair) {
    let dir = witness_key_dir().expect("sandbox witness_key_dir");
    std::fs::create_dir_all(&dir).expect("mkdir witness_key_dir");
    let kp =
        ai_memory::identity::keypair::generate(WITNESS_KEY_LABEL).expect("generate witness key");
    ai_memory::identity::keypair::save(&kp, &dir).expect("save witness key");
    (dir, kp)
}

#[test]
fn head_anchor_scan_100k_lines_completes_within_wall_clock_ceiling_10384() {
    run_10384_child(
        "100k_wall_clock",
        "head_anchor_scan_bound_10384::head_anchor_scan_100k_lines_completes_within_wall_clock_ceiling_10384",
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
            let _conn = ai_memory::db::open(&db_path).expect("open store over 100k-line log");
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
        "head_anchor_scan_bound_10384::head_anchor_scan_budget_exceeded_fails_closed_never_clean_10384",
        || {
            let (dir, kp) = enrol_sandbox_witness();
            let log_path = dir.join(HEAD_ANCHOR_LOG_FILENAME);
            let buried_target = signed_anchor_line(&kp, TARGET_DB_ID, 999);
            let foreign_pad = signed_anchor_line(&kp, FOREIGN_DB_ID, 1);
            {
                let f = std::fs::File::create(&log_path).expect("create padded log");
                let mut w = std::io::BufWriter::new(f);
                writeln!(w, "{buried_target}").expect("write buried target");
                for _ in 0..100_000 {
                    writeln!(w, "{foreign_pad}").expect("write foreign pad");
                }
                w.flush().expect("flush padded log");
            }

            assert!(
                scan_head_anchor_log_is_budget_exceeded_no_tail(Some(TARGET_DB_ID)),
                "#10384: truncated log must return BudgetExceeded (never ForeignOnly/NoPinnedLines)"
            );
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
        "head_anchor_scan_bound_10384::head_anchor_scan_budget_exceeded_preserves_tail_rollback_evidence_10384",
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
        "head_anchor_scan_bound_10384::head_anchor_scan_skips_invalid_utf8_prefix_and_reports_evidence_10384",
        || {
            let (dir, kp) = enrol_sandbox_witness();
            let log_path = dir.join(HEAD_ANCHOR_LOG_FILENAME);
            let foreign = signed_anchor_line(&kp, FOREIGN_DB_ID, 1);
            let valid_target = signed_anchor_line(&kp, TARGET_DB_ID, 17);
            {
                let f = std::fs::File::create(&log_path).expect("create invalid-utf8 log");
                let mut w = std::io::BufWriter::new(f);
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
