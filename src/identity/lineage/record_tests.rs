// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for lineage records, succession chains, custody classes, and verdicts.

use super::*;
use crate::identity::keypair::AgentKeypair;
use crate::identity::sign::sign_succession;
use base64::Engine as _;

fn kp(label: &str) -> AgentKeypair {
    crate::identity::keypair::generate(label).expect("generate")
}

fn signed(record: &LineageRecord, signer: &AgentKeypair) -> (LineageRecord, Vec<u8>) {
    let sig = sign_succession(signer, &record.to_signable()).expect("sign");
    (record.clone(), sig)
}

/// A verified 3-key chain K0 → K1 → K2 with matching witnesses.
fn chain_fixture() -> (
    Vec<(LineageRecord, Vec<u8>)>,
    Vec<Vec<u8>>,
    AgentKeypair,
    AgentKeypair,
    AgentKeypair,
) {
    let k0 = kp("agent-a");
    let k1 = kp("agent-a");
    let k2 = kp("agent-a");
    let genesis = LineageRecord::genesis(
        "agent-a",
        &k0.public_base64(),
        None,
        "2026-06-01T00:00:00+00:00",
    );
    let r1 = LineageRecord::rotation(
        &genesis,
        &k1.public_base64(),
        None,
        "2026-06-02T00:00:00+00:00",
    )
    .expect("rotation r1");
    let r2 = LineageRecord::rotation(&r1, &k2.public_base64(), None, "2026-06-03T00:00:00+00:00")
        .expect("rotation r2");
    let records = vec![signed(&genesis, &k0), signed(&r1, &k0), signed(&r2, &k1)];
    let witnesses = records
        .iter()
        .map(|(r, _)| r.witness_payload_hash().expect("hash"))
        .collect();
    (records, witnesses, k0, k1, k2)
}

#[test]
fn clean_three_key_chain_verifies_to_head() {
    let (records, witnesses, _k0, _k1, k2) = chain_fixture();
    let v = verify_lineage(&records, &witnesses, Some(&k2.public_base64()))
        .expect("clean chain verifies");
    assert_eq!(v.head_key.to_bytes(), k2.public.to_bytes());
    assert_eq!(v.epoch, 2);
    assert_eq!(v.records_checked, 3);
}

#[test]
fn empty_chain_is_no_genesis() {
    assert_eq!(
        verify_lineage(&[], &[], None).unwrap_err(),
        LineageError::NoGenesis
    );
}

#[test]
fn genesis_shape_violations_are_no_genesis() {
    let k0 = kp("agent-a");
    let base = LineageRecord::genesis(
        "agent-a",
        &k0.public_base64(),
        None,
        "2026-06-01T00:00:00+00:00",
    );
    // Wrong epoch.
    let mut wrong_epoch = base.clone();
    wrong_epoch.epoch = 1;
    // predecessor != successor.
    let mut split_keys = base.clone();
    split_keys.successor_pubkey_b64 = kp("agent-a").public_base64();
    // Non-zero prev hash.
    let mut nonzero_prev = base.clone();
    nonzero_prev.prev_record_hash = vec![0xAA; 32];
    // Wrong reason.
    let mut wrong_reason = base.clone();
    wrong_reason.reason = LineageReason::Rotation;
    for record in [wrong_epoch, split_keys, nonzero_prev, wrong_reason] {
        let signed_rec = signed(&record, &k0);
        let w = vec![record.witness_payload_hash().unwrap()];
        assert_eq!(
            verify_lineage(&[signed_rec], &w, Some(&k0.public_base64())).unwrap_err(),
            LineageError::NoGenesis
        );
    }
}

#[test]
fn epoch_gap_detected() {
    let (mut records, witnesses, _k0, _k1, k2) = chain_fixture();
    records[2].0.epoch = 5;
    let err = verify_lineage(&records, &witnesses, Some(&k2.public_base64())).unwrap_err();
    assert_eq!(err, LineageError::EpochGap { epoch: 5 });
}

#[test]
fn tampered_body_is_broken_link() {
    // Corrupt the head record's prev_record_hash: the anti-splice
    // link to its predecessor's exact bytes no longer holds. (The
    // link check runs BEFORE the record's witness/signature checks,
    // so this isolates BrokenLink specifically.)
    let (mut records, witnesses, _k0, _k1, k2) = chain_fixture();
    records[2].0.prev_record_hash = vec![0xAA; 32];
    let err = verify_lineage(&records, &witnesses, Some(&k2.public_base64())).unwrap_err();
    assert_eq!(err, LineageError::BrokenLink { epoch: 2 });
}

#[test]
fn tampered_middle_record_is_witness_mismatch() {
    // Tampering a record's CONTENT changes its canonical bytes, so
    // its append-only witness anchor no longer matches — C1 fires
    // before the (also-broken) downstream link/signature checks.
    let (mut records, witnesses, _k0, _k1, k2) = chain_fixture();
    records[1].0.successor_pubkey_b64 = kp("agent-a").public_base64();
    let err = verify_lineage(&records, &witnesses, Some(&k2.public_base64())).unwrap_err();
    assert_eq!(err, LineageError::WitnessMismatch { epoch: 1 });
}

#[test]
fn non_monotonic_not_before_rejected() {
    let (records, _w, k0, k1, k2) = chain_fixture();
    // Rebuild r2 with a not_before EARLIER than r1's, bypassing the
    // constructor clamp (attacker-authored record).
    let r1 = &records[1].0;
    let mut r2 =
        LineageRecord::rotation(r1, &k2.public_base64(), None, "2026-06-03T00:00:00+00:00")
            .unwrap();
    r2.not_before = "2026-05-01T00:00:00+00:00".to_string();
    let rebuilt = vec![records[0].clone(), records[1].clone(), signed(&r2, &k1)];
    let witnesses: Vec<Vec<u8>> = rebuilt
        .iter()
        .map(|(r, _)| r.witness_payload_hash().unwrap())
        .collect();
    let err = verify_lineage(&rebuilt, &witnesses, Some(&k2.public_base64())).unwrap_err();
    assert_eq!(err, LineageError::NonMonotonicTime { epoch: 2 });
    drop(k0);
}

#[test]
fn malformed_not_before_rejected() {
    let (records, _w, _k0, k1, k2) = chain_fixture();
    let r1 = &records[1].0;
    let mut r2 =
        LineageRecord::rotation(r1, &k2.public_base64(), None, "2026-06-03T00:00:00+00:00")
            .unwrap();
    r2.not_before = "not-a-timestamp".to_string();
    let rebuilt = vec![records[0].clone(), records[1].clone(), signed(&r2, &k1)];
    let witnesses: Vec<Vec<u8>> = rebuilt
        .iter()
        .map(|(r, _)| r.witness_payload_hash().unwrap())
        .collect();
    let err = verify_lineage(&rebuilt, &witnesses, Some(&k2.public_base64())).unwrap_err();
    assert_eq!(err, LineageError::NonMonotonicTime { epoch: 2 });
}

#[test]
fn forged_succession_wrong_predecessor_rejected() {
    // K_x (never attested by the chain) claims to hand off to
    // itself at epoch 2 with a self-consistent hash link but a
    // predecessor that is NOT r1's successor.
    let (records, _w, _k0, _k1, _k2) = chain_fixture();
    let kx = kp("agent-a");
    let r1 = &records[1].0;
    let mut forged =
        LineageRecord::rotation(r1, &kx.public_base64(), None, "2026-06-04T00:00:00+00:00")
            .unwrap();
    forged.predecessor_pubkey_b64 = kx.public_base64();
    let rebuilt = vec![records[0].clone(), records[1].clone(), signed(&forged, &kx)];
    let witnesses: Vec<Vec<u8>> = rebuilt
        .iter()
        .map(|(r, _)| r.witness_payload_hash().unwrap())
        .collect();
    let err = verify_lineage(&rebuilt, &witnesses, Some(&kx.public_base64())).unwrap_err();
    assert_eq!(err, LineageError::PredecessorMismatch { epoch: 2 });
}

#[test]
fn forged_succession_wrong_signature_rejected() {
    // The record claims the RIGHT predecessor (r1's successor K1)
    // but is signed by K_x — verify_strict under K1 fails.
    let (records, _w, _k0, _k1, k2) = chain_fixture();
    let kx = kp("agent-a");
    let r1 = &records[1].0;
    let forged =
        LineageRecord::rotation(r1, &k2.public_base64(), None, "2026-06-04T00:00:00+00:00")
            .unwrap();
    let rebuilt = vec![
        records[0].clone(),
        records[1].clone(),
        signed(&forged, &kx), // signed by the WRONG key
    ];
    let witnesses: Vec<Vec<u8>> = rebuilt
        .iter()
        .map(|(r, _)| r.witness_payload_hash().unwrap())
        .collect();
    let err = verify_lineage(&rebuilt, &witnesses, Some(&k2.public_base64())).unwrap_err();
    assert_eq!(err, LineageError::SignatureInvalid { epoch: 2 });
}

#[test]
fn malformed_signature_blob_rejected() {
    let (mut records, witnesses, _k0, _k1, k2) = chain_fixture();
    records[2].1 = vec![0u8; 12]; // not 64 bytes
    let err = verify_lineage(&records, &witnesses, Some(&k2.public_base64())).unwrap_err();
    assert_eq!(err, LineageError::SignatureInvalid { epoch: 2 });
}

#[test]
fn recovery_record_fail_closes_without_policy() {
    // v1.0.0 #1831 — with NO enrolled recovery guardians (the plain
    // `verify_lineage` no-policy path, byte-identical to v0.9.0's
    // posture), a reason=recovery record must be rejected — never
    // trusted. The verdict is the specific RecoveryNotEnrolled (a
    // recovery cannot be checked without a guardian set to check it
    // against).
    let (records, _w, _k0, k1, k2) = chain_fixture();
    let r1 = &records[1].0;
    let mut rec =
        LineageRecord::rotation(r1, &k2.public_base64(), None, "2026-06-04T00:00:00+00:00")
            .unwrap();
    rec.reason = LineageReason::Recovery;
    let rebuilt = vec![records[0].clone(), records[1].clone(), signed(&rec, &k1)];
    let witnesses: Vec<Vec<u8>> = rebuilt
        .iter()
        .map(|(r, _)| r.witness_payload_hash().unwrap())
        .collect();
    let err = verify_lineage(&rebuilt, &witnesses, Some(&k2.public_base64())).unwrap_err();
    assert_eq!(err, LineageError::RecoveryNotEnrolled { epoch: 2 });
}

#[test]
fn missing_witness_is_witness_mismatch_c1() {
    // Drop the genesis witness — a wholesale chain-substitution
    // under attacker K0' cannot fabricate the append-only anchor,
    // so verification must fail at the un-anchored record.
    let (records, mut witnesses, _k0, _k1, k2) = chain_fixture();
    witnesses.remove(0);
    let err = verify_lineage(&records, &witnesses, Some(&k2.public_base64())).unwrap_err();
    assert_eq!(err, LineageError::WitnessMismatch { epoch: 0 });
}

#[test]
fn leftover_witnesses_are_truncation_c3() {
    // Roll back the newest record from the table while its witness
    // survives in the append-only chain → Truncated.
    let (mut records, witnesses, _k0, k1, _k2) = chain_fixture();
    records.pop();
    let err = verify_lineage(&records, &witnesses, Some(&k1.public_base64())).unwrap_err();
    assert_eq!(
        err,
        LineageError::Truncated {
            records: 2,
            witnesses: 3
        }
    );
}

#[test]
fn head_key_mismatch_detected() {
    let (records, witnesses, k0, _k1, _k2) = chain_fixture();
    // Bound key desynced to K0 while the verified head is K2.
    let err = verify_lineage(&records, &witnesses, Some(&k0.public_base64())).unwrap_err();
    assert_eq!(err, LineageError::HeadKeyMismatch);
    // No bound key at all is also a mismatch (metadata cleared).
    let err = verify_lineage(&records, &witnesses, None).unwrap_err();
    assert_eq!(err, LineageError::HeadKeyMismatch);
}

#[test]
fn head_key_comparison_is_byte_level_not_string_level() {
    // A padded-base64 spelling of the SAME head key must not
    // false-trip HeadKeyMismatch.
    let (records, witnesses, _k0, _k1, k2) = chain_fixture();
    let padded = base64::engine::general_purpose::STANDARD.encode(k2.public.to_bytes());
    let v = verify_lineage(&records, &witnesses, Some(&padded))
        .expect("padded spelling of the same key must verify");
    assert_eq!(v.head_key.to_bytes(), k2.public.to_bytes());
}

#[test]
fn reason_slugs_round_trip() {
    for reason in [
        LineageReason::Genesis,
        LineageReason::Rotation,
        LineageReason::Recovery,
    ] {
        assert_eq!(LineageReason::from_str(reason.as_str()), Some(reason));
    }
    assert_eq!(LineageReason::from_str("bogus"), None);
}

#[test]
fn rotation_constructor_links_and_clamps() {
    let k0 = kp("agent-a");
    let k1 = kp("agent-a");
    let genesis = LineageRecord::genesis(
        "agent-a",
        &k0.public_base64(),
        Some("recovery-key-b64".to_string()),
        "2026-06-02T00:00:00+00:00",
    );
    // A not_before EARLIER than the predecessor's is clamped up so
    // a slewed clock can't mint an unverifiable record.
    let r1 = LineageRecord::rotation(
        &genesis,
        &k1.public_base64(),
        None,
        "2026-06-01T00:00:00+00:00",
    )
    .unwrap();
    assert_eq!(r1.not_before, genesis.not_before);
    assert_eq!(r1.epoch, 1);
    assert_eq!(r1.predecessor_pubkey_b64, genesis.successor_pubkey_b64);
    assert_eq!(r1.prev_record_hash, genesis.record_hash().unwrap().to_vec());
}

#[test]
fn witness_payload_hash_binds_the_domain_tagged_bytes() {
    let k0 = kp("agent-a");
    let genesis = LineageRecord::genesis(
        "agent-a",
        &k0.public_base64(),
        None,
        "2026-06-01T00:00:00+00:00",
    );
    let mut hasher = Sha256::new();
    hasher.update(genesis.signing_input().unwrap());
    assert_eq!(
        genesis.witness_payload_hash().unwrap(),
        hasher.finalize().to_vec()
    );
    // And it differs from the record_hash (body-only) domain.
    assert_ne!(
        genesis.witness_payload_hash().unwrap(),
        genesis.record_hash().unwrap().to_vec()
    );
}

#[test]
fn verify_succession_accepts_valid_and_rejects_cross_key() {
    let k0 = kp("agent-a");
    let genesis = LineageRecord::genesis(
        "agent-a",
        &k0.public_base64(),
        None,
        "2026-06-01T00:00:00+00:00",
    );
    let (_, sig) = signed(&genesis, &k0);
    verify_succession(&genesis, &sig, &k0.public).expect("valid succession verifies");
    let other = kp("agent-a");
    assert_eq!(
        verify_succession(&genesis, &sig, &other.public).unwrap_err(),
        LineageError::SignatureInvalid { epoch: 0 }
    );
}

fn clean_outcome(agent: &str) -> LineageWalkOutcome {
    LineageWalkOutcome {
        agent_id: agent.to_string(),
        failure: None,
        revoked_from_seq: None,
        head_custody_class: CustodyClass::SoftwareFile,
    }
}

#[test]
fn lineage_check_verdicts() {
    // No lineage: withhold by default, fail-closed under require.
    assert_eq!(compute_lineage_check(&[], false), LineageCheck::Unknown);
    assert_eq!(compute_lineage_check(&[], true), LineageCheck::Missing);
    // Clean chains: NotDetected.
    let clean = vec![clean_outcome("agent-a")];
    assert_eq!(
        compute_lineage_check(&clean, false),
        LineageCheck::NotDetected
    );
    assert_eq!(
        compute_lineage_check(&clean, true),
        LineageCheck::NotDetected
    );
    // Any failure: Forged with the agent + error in the detail.
    let dirty = vec![
        clean_outcome("agent-a"),
        LineageWalkOutcome {
            agent_id: "agent-b".to_string(),
            failure: Some(LineageError::HeadKeyMismatch.to_string()),
            revoked_from_seq: None,
            head_custody_class: CustodyClass::default(),
        },
    ];
    match compute_lineage_check(&dirty, false) {
        LineageCheck::Forged { detail } => {
            assert!(detail.contains("agent-b"), "got: {detail}");
            assert!(detail.contains("agent_pubkey"), "got: {detail}");
        }
        other => panic!("expected Forged, got {other:?}"),
    }
}

#[test]
fn revoked_chain_yields_revoked_verdict_but_forged_wins() {
    // v1.0.0 #1949 — a clean-but-revoked chain surfaces Revoked (NOT
    // dirty); the from_seq + custody are in the detail.
    let revoked = vec![LineageWalkOutcome {
        agent_id: "agent-r".to_string(),
        failure: None,
        revoked_from_seq: Some(42),
        head_custody_class: CustodyClass::SoftwareFile,
    }];
    match compute_lineage_check(&revoked, false) {
        LineageCheck::Revoked { from_seq, detail } => {
            assert_eq!(from_seq, 42);
            assert!(detail.contains("agent-r"), "got: {detail}");
            assert!(detail.contains("42"), "got: {detail}");
            assert!(
                detail.contains(CUSTODY_CLASS_SOFTWARE_FILE),
                "got: {detail}"
            );
        }
        other => panic!("expected Revoked, got {other:?}"),
    }
    // Forged (dirty) has precedence over Revoked (verdict-surface).
    let mixed = vec![
        LineageWalkOutcome {
            agent_id: "agent-r".to_string(),
            failure: None,
            revoked_from_seq: Some(7),
            head_custody_class: CustodyClass::SoftwareFile,
        },
        LineageWalkOutcome {
            agent_id: "agent-f".to_string(),
            failure: Some(LineageError::HeadKeyMismatch.to_string()),
            revoked_from_seq: None,
            head_custody_class: CustodyClass::default(),
        },
    ];
    assert!(matches!(
        compute_lineage_check(&mixed, false),
        LineageCheck::Forged { .. }
    ));
}

#[test]
fn custody_class_slugs_round_trip_and_fail_closed() {
    for class in [
        CustodyClass::SoftwareFile,
        CustodyClass::Tpm2,
        CustodyClass::Pkcs11Hsm,
        CustodyClass::SecureEnclave,
        CustodyClass::Kms,
    ] {
        assert_eq!(CustodyClass::from_str(class.as_str()), Some(class));
    }
    // Unknown slug fail-closes to None (never guessed).
    assert_eq!(CustodyClass::from_str("hsm-of-the-future"), None);
    // NULL legacy column → software-file default; unknown → None.
    assert_eq!(
        CustodyClass::from_stored(None),
        Some(CustodyClass::SoftwareFile)
    );
    assert_eq!(CustodyClass::from_stored(Some("bogus")), None);
    assert!(CustodyClass::default().is_software_file());
}

#[test]
fn custody_refuse_guard_only_mints_software_file() {
    // The OSS refuse-guard is CODE: software-file passes, every
    // reserved hardware class is refused.
    assert_eq!(
        CustodyClass::SoftwareFile.ensure_oss_mintable(),
        Ok(CustodyClass::SoftwareFile)
    );
    for class in [
        CustodyClass::Tpm2,
        CustodyClass::Pkcs11Hsm,
        CustodyClass::SecureEnclave,
        CustodyClass::Kms,
    ] {
        let err = class.ensure_oss_mintable().expect_err("must refuse");
        assert_eq!(err.slug, class.as_str());
    }
}

#[test]
fn revocation_record_verifies_and_surfaces_the_window() {
    // A revocation record rides the chain like a rotation, and the
    // walk surfaces its suspected_compromise_from_seq + head custody.
    let (records, _w, _k0, k1, k2) = chain_fixture();
    let r1 = &records[1].0;
    let revocation = LineageRecord::revocation(
        r1,
        &k2.public_base64(),
        99,
        None,
        "2026-06-04T00:00:00+00:00",
    )
    .expect("build revocation");
    assert_eq!(revocation.reason, LineageReason::Revocation);
    assert_eq!(revocation.suspected_compromise_from_seq, Some(99));
    let rebuilt = vec![
        records[0].clone(),
        records[1].clone(),
        signed(&revocation, &k1),
    ];
    let witnesses: Vec<Vec<u8>> = rebuilt
        .iter()
        .map(|(r, _)| r.witness_payload_hash().unwrap())
        .collect();
    let v = verify_lineage(&rebuilt, &witnesses, Some(&k2.public_base64()))
        .expect("revoked chain still verifies (R13)");
    assert_eq!(v.epoch, 2);
    assert_eq!(v.revoked_from_seq, Some(99));
    assert_eq!(v.head_custody_class, CustodyClass::SoftwareFile);
    assert_eq!(v.head_key.to_bytes(), k2.public.to_bytes());
}

#[test]
fn legacy_software_file_record_bytes_are_unchanged() {
    // v1.0.0 #1949 back-compat pin: a software-file / no-revocation
    // record's canonical signing bytes are byte-identical to a
    // record with the additive fields at their omitted defaults — so
    // legacy v76 signatures keep verifying.
    let (records, _w, _k0, _k1, _k2) = chain_fixture();
    let genesis = &records[0].0;
    let mut with_defaults = genesis.clone();
    with_defaults.custody_class = CustodyClass::SoftwareFile;
    with_defaults.suspected_compromise_from_seq = None;
    assert_eq!(
        genesis.canonical_bytes().unwrap(),
        with_defaults.canonical_bytes().unwrap()
    );
}

#[test]
fn lineage_check_serializes_with_status_tag() {
    // Mirrors the RoleSeparationCheck JSON shape so the
    // verify-audit-trail --json surface is uniform across verdicts.
    let json = serde_json::to_string(&LineageCheck::Forged {
        detail: "x".to_string(),
    })
    .unwrap();
    assert!(json.contains("\"status\":\"forged\""), "got: {json}");
    let json = serde_json::to_string(&LineageCheck::Unknown).unwrap();
    assert!(json.contains("\"status\":\"unknown\""), "got: {json}");
}

#[test]
fn pubkey_b64_matches_keypair_encoding() {
    let k = kp("agent-a");
    assert_eq!(pubkey_b64(&k.public), k.public_base64());
}

#[test]
fn lineage_error_display_is_operator_actionable() {
    // Every variant renders a non-empty, lowercase-start message
    // (err-lowercase-msg) that names the offending epoch where one
    // exists — these strings surface verbatim in the WARN log and
    // the Forged verdict detail.
    let cases: Vec<(LineageError, &str)> = vec![
        (LineageError::NoGenesis, "genesis"),
        (LineageError::EpochGap { epoch: 3 }, "3"),
        (LineageError::PredecessorMismatch { epoch: 4 }, "4"),
        (LineageError::BrokenLink { epoch: 5 }, "5"),
        (LineageError::SignatureInvalid { epoch: 6 }, "6"),
        (LineageError::NonMonotonicTime { epoch: 7 }, "7"),
        (LineageError::HeadKeyMismatch, "agent_pubkey"),
        (LineageError::WitnessMismatch { epoch: 8 }, "8"),
        (
            LineageError::Truncated {
                records: 2,
                witnesses: 3,
            },
            "rollback",
        ),
    ];
    for (err, needle) in cases {
        let rendered = err.to_string();
        assert!(
            rendered.contains(needle),
            "{err:?} rendered without its identifying detail: {rendered}"
        );
        assert!(
            rendered.chars().next().is_some_and(char::is_lowercase),
            "error messages start lowercase: {rendered}"
        );
    }
}
