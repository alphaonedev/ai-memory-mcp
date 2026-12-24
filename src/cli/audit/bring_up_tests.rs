// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `bring_up_remaining`.

use super::bootstrap::*;
// v1.0.0 #3016/#3067 — exhaustive per-branch coverage of
// [`bring_up_remaining`] via synthetic [`AuditTrailReport`]s (the
// bring-up refusal path only reaches this fn when ALL certified
// require-modes are armed AND the verify is dirty — MB1 — so the
// truncation/head_hash/cause_binding/rollback branches are not otherwise
// exercised by the integration suite).
use crate::identity::lineage::LineageCheck;
use crate::signed_events::{
    AuditTrailReport, CauseBinding, HeadHashCheck, RoleSeparationCheck, RollbackCheck,
    SignatureCheck, TruncationCheck, WitnessCheck,
};

/// A fully CLEAN report — every lane at its non-dirtying variant.
fn clean_report() -> AuditTrailReport {
    AuditTrailReport {
        total_events: 1,
        chain_intact: true,
        first_break_sequence: None,
        sequence_gaps: vec![],
        head_sequence: 1,
        since: None,
        truncation: TruncationCheck::NotDetected,
        witness: WitnessCheck::NotDetected,
        cause_binding: CauseBinding::NotDetected,
        signature_failures: vec![],
        agent_signed_rows_not_verified: 0,
        role_separation: RoleSeparationCheck::NotDetected,
        lineage: LineageCheck::NotDetected,
        rollback: RollbackCheck::NotDetected,
        head_hash: HeadHashCheck::NotDetected,
        signature_check: SignatureCheck::Unenforced {
            checked: 0,
            unverified: 0,
        },
        revisions_chain: crate::revisions::RevisionChainReport::empty_clean(),
    }
}

#[test]
fn clean_report_yields_the_fallback_only_when_forced() {
    // A clean report never reaches bring_up_remaining in production, but if
    // it did, it returns exactly the one honest fallback line (never empty).
    let r = clean_report();
    let out = bring_up_remaining(&r);
    assert_eq!(out.len(), 1);
    assert!(out[0].contains("reported dirty"));
}

#[test]
fn each_dirty_verdict_names_its_own_remaining_ceremony() {
    // (mutation, substring the remaining list must contain)
    let cases: Vec<(Box<dyn Fn(&mut AuditTrailReport)>, &str)> = vec![
        (Box::new(|r| r.chain_intact = false), "chain is BROKEN"),
        (
            Box::new(|r| r.sequence_gaps = vec![(1, 3)]),
            "sequence GAPS",
        ),
        (
            Box::new(|r| {
                r.truncation = TruncationCheck::Detected {
                    anchored_head: 5,
                    db_head: 2,
                };
            }),
            "TRUNCATION",
        ),
        (
            Box::new(|r| {
                r.head_hash = HeadHashCheck::Mismatch {
                    chain: "sqlite:signed_events".to_string(),
                    detail: "suffix rewrite".to_string(),
                };
            }),
            "head-hash MISMATCH",
        ),
        (
            Box::new(|r| r.witness = WitnessCheck::Missing),
            "WITNESS anchor",
        ),
        (
            Box::new(|r| r.role_separation = RoleSeparationCheck::Missing),
            "ROLE SEPARATION",
        ),
        (
            Box::new(|r| r.lineage = LineageCheck::Missing),
            "identity LINEAGE",
        ),
        (
            Box::new(|r| r.rollback = RollbackCheck::Missing),
            "ROLLBACK",
        ),
        (
            Box::new(|r| {
                r.cause_binding = CauseBinding::Detected {
                    rows_without_cause: 4,
                };
            }),
            "cause-binding",
        ),
    ];
    for (mutate, needle) in cases {
        let mut r = clean_report();
        mutate(&mut r);
        let out = bring_up_remaining(&r);
        assert!(
            out.iter().any(|s| s.contains(needle)),
            "a dirty verdict must name {needle:?}; got {out:?}"
        );
        // A single dirty lane yields exactly ONE remaining item (never the
        // fallback), proving the branches are independent.
        assert_eq!(
            out.len(),
            1,
            "one dirty lane -> one remaining item: {out:?}"
        );
    }
}
