// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::governance::audit::writer_tests` and
//! `ai_memory::signed_events::verdict_and_audit_tests` (#10749 Phase 3c):
//! tests calling `checkpoints::verify`.

use ai_memory::governance::audit::test_support::witness_resolution_json;
use ai_memory::governance::audit::{
    WitnessDualHead, build_signed_witness_checkpoint, parse_witness_dual_head, rollback_counter_for,
};
use ai_memory::signed_events::{WitnessCheck, compute_witness_verdict};

fn cov_role_keypair() -> ai_memory::identity::keypair::AgentKeypair {
    ai_memory::identity::keypair::generate("ai:cov-role-signer").expect("generate role keypair")
}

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
    assert!(ai_memory::checkpoints::verify(&cp), "v2 witness verifies");
    let parsed = parse_witness_dual_head(&cp).expect("v2-aware reader accepts v: 2");
    assert_eq!(parsed, dual, "dual head survives the v2 round-trip");
}

#[test]
fn witness_resolution_v3_carries_db_id_and_round_trips() {
    let dual = WitnessDualHead {
        signed_head_sequence: 192,
        signed_head_hash: "aa".to_string(),
        revisions_head_sequence: 96,
        revisions_head_hash: "bb".to_string(),
    };
    let db_id = ai_memory::signed_events::db_id_from_genesis_parts(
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
    assert!(ai_memory::checkpoints::verify(&cp), "v3 witness verifies");
    let parsed = parse_witness_dual_head(&cp).expect("v3-aware reader accepts v: 3");
    assert_eq!(parsed, dual, "dual head survives the v3 round-trip");
}

#[test]
fn witness_pin_match_but_bad_sig_is_forged_not_unknown() {
    let kp = ai_memory::identity::keypair::generate("witness-node").expect("gen keypair");
    let enrolled = kp.public;
    let dual = WitnessDualHead {
        signed_head_sequence: 5,
        signed_head_hash: "aa".to_string(),
        revisions_head_sequence: 3,
        revisions_head_hash: "bb".to_string(),
    };
    let mut cp = build_signed_witness_checkpoint(&dual, None, None, 1_900_000_000, &kp)
        .expect("build witness cp");

    assert!(matches!(
        compute_witness_verdict(Some(&cp), Some(&enrolled), 5, 3, false),
        WitnessCheck::NotDetected
    ));

    cp.signature[0] ^= 0xFF;
    assert!(
        !ai_memory::checkpoints::verify(&cp),
        "corrupted signature must fail verification"
    );

    assert!(
        matches!(
            compute_witness_verdict(Some(&cp), Some(&enrolled), 5, 3, false),
            WitnessCheck::Forged { .. }
        ),
        "pin-valid but sig-invalid anchor must be Forged"
    );
    assert!(matches!(
        compute_witness_verdict(Some(&cp), Some(&enrolled), 5, 3, true),
        WitnessCheck::Forged { .. }
    ));

    assert!(matches!(
        compute_witness_verdict(Some(&cp), None, 5, 3, false),
        WitnessCheck::Unknown
    ));
}
