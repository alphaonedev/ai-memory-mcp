//! Unit tests for audit-trail verdict computers and witness pin verification.

use super::*;

// v1.0.0 #1873 (CWE-354) — pure-fn coverage for the audit-head hash verdict.
#[test]
fn head_hash_verdict_withholds_without_anchor_or_row() {
    // No anchor → withhold (never a false alarm).
    assert_eq!(
        compute_head_hash_verdict(None, Some("abc123"), "signed_events"),
        HeadHashCheck::Unknown
    );
    // Head row absent → withhold.
    assert_eq!(
        compute_head_hash_verdict(Some("abc123"), None, "signed_events"),
        HeadHashCheck::Unknown
    );
}

#[test]
fn head_hash_verdict_matches_are_clean_case_insensitive() {
    assert_eq!(
        compute_head_hash_verdict(Some("DEADBEEF"), Some("deadbeef"), "signed_events"),
        HeadHashCheck::NotDetected,
        "hex case difference must never be a false Mismatch"
    );
}

#[test]
fn head_hash_verdict_flags_same_length_rewrite() {
    // Equal-sequence, differing head hash = a same-length suffix rewrite.
    let v = compute_head_hash_verdict(
        Some("aaaaaaaaaaaaaaaa"),
        Some("bbbbbbbbbbbbbbbb"),
        "signed_events",
    );
    match v {
        HeadHashCheck::Mismatch { chain, detail } => {
            assert_eq!(chain, "signed_events");
            assert!(
                detail.contains("same-length suffix rewrite"),
                "detail: {detail}"
            );
        }
        other => panic!("expected Mismatch, got {other:?}"),
    }
}

#[test]
fn fold_head_hash_verdicts_precedence() {
    use HeadHashCheck::{Mismatch, NotDetected, Unknown};
    let mm = || Mismatch {
        chain: "signed_events".to_string(),
        detail: "x".to_string(),
    };
    // Empty → Unknown (withhold).
    assert_eq!(fold_head_hash_verdicts(vec![]), Unknown);
    // Any Unknown-only → Unknown.
    assert_eq!(fold_head_hash_verdicts(vec![Unknown, Unknown]), Unknown);
    // A verified match with no mismatch → NotDetected.
    assert_eq!(
        fold_head_hash_verdicts(vec![Unknown, NotDetected]),
        NotDetected
    );
    // ANY mismatch wins over matches/withholds (dirty).
    assert_eq!(
        fold_head_hash_verdicts(vec![NotDetected, mm(), Unknown]),
        mm()
    );
    assert_eq!(fold_head_hash_verdicts(vec![mm()]), mm());
}

#[test]
fn head_hash_mismatch_dirties_is_clean() {
    // A clean report is is_clean(); flipping ONLY head_hash to Mismatch
    // must dirty it (the exit-code gate must fire on the rewrite).
    let mut report = AuditTrailReport {
        total_events: 1,
        chain_intact: true,
        first_break_sequence: None,
        sequence_gaps: Vec::new(),
        head_sequence: 1,
        since: None,
        truncation: TruncationCheck::NotDetected,
        witness: WitnessCheck::Unknown,
        head_hash: HeadHashCheck::NotDetected,
        cause_binding: CauseBinding::Unknown,
        signature_failures: Vec::new(),
        agent_signed_rows_not_verified: 0,
        role_separation: RoleSeparationCheck::Unknown,
        lineage: crate::identity::lineage::LineageCheck::Unknown,
        rollback: RollbackCheck::Unknown,
        signature_check: SignatureCheck::Unenforced {
            checked: 1,
            unverified: 0,
        },
    };
    assert!(report.is_clean(), "baseline report must be clean");
    report.head_hash = HeadHashCheck::Mismatch {
        chain: "signed_events".to_string(),
        detail: "x".to_string(),
    };
    assert!(
        !report.is_clean(),
        "a head-hash Mismatch must dirty is_clean (exit-1 on same-length rewrite)"
    );
}

/// #1890 — a witness anchor whose `resolver_pubkey` MATCHES the enrolled
/// out-of-band pin but whose signature is INVALID must be `Forged` (fail
/// closed), not silently withheld as `Unknown` (which `is_clean` treats as
/// clean). An attacker who can tail-truncate can also insert a newer bogus
/// anchor under the *public* enrolled pubkey to shadow the real witness.
#[test]
fn witness_pin_match_but_bad_sig_is_forged_not_unknown() {
    use crate::governance::audit::{WitnessDualHead, build_signed_witness_checkpoint};
    let kp = crate::identity::keypair::generate("witness-node").expect("gen keypair");
    let enrolled = kp.public;
    let dual = WitnessDualHead {
        signed_head_sequence: 5,
        signed_head_hash: "aa".to_string(),
        revisions_head_sequence: 3,
        revisions_head_hash: "bb".to_string(),
    };
    let mut cp = build_signed_witness_checkpoint(&dual, None, None, 1_900_000_000, &kp)
        .expect("build witness cp");

    // Positive control: valid, pinned witness whose heads match the DB →
    // NotDetected (no truncation).
    assert!(matches!(
        compute_witness_verdict(Some(&cp), Some(&enrolled), 5, 3, false),
        WitnessCheck::NotDetected
    ));

    // Corrupt the signature but keep resolver_pubkey == the enrolled pin.
    cp.signature[0] ^= 0xFF;
    assert!(
        !crate::checkpoints::verify(&cp),
        "corrupted signature must fail verification"
    );

    // Fix: pin matched + invalid sig → Forged (NOT withheld Unknown).
    assert!(
        matches!(
            compute_witness_verdict(Some(&cp), Some(&enrolled), 5, 3, false),
            WitnessCheck::Forged { .. }
        ),
        "pin-valid but sig-invalid anchor must be Forged"
    );
    // Fail-closed under require-witness mode too.
    assert!(matches!(
        compute_witness_verdict(Some(&cp), Some(&enrolled), 5, 3, true),
        WitnessCheck::Forged { .. }
    ));

    // Control: NO out-of-band pin available (enrolled None) + bad sig →
    // withhold (cannot cryptographically anchor the pubkey).
    assert!(matches!(
        compute_witness_verdict(Some(&cp), None, 5, 3, false),
        WitnessCheck::Unknown
    ));
}
