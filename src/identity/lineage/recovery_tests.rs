// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for M-of-N guardian recovery verification.

use super::*;
use crate::identity::keypair::AgentKeypair;
use crate::identity::sign::sign_succession;

fn kp(label: &str) -> AgentKeypair {
    crate::identity::keypair::generate(label).expect("generate")
}

fn signed(record: &LineageRecord, signer: &AgentKeypair) -> (LineageRecord, Vec<u8>) {
    let sig = sign_succession(signer, &record.to_signable()).expect("sign");
    (record.clone(), sig)
}

/// A guardian signs a recovery record's signing input.
fn guardian_sign(record: &LineageRecord, guardian: &AgentKeypair) -> RecoveryAttestation {
    use ed25519_dalek::Signer;
    let input = record.signing_input().expect("signing input");
    let sig = guardian
        .private
        .as_ref()
        .expect("guardian can sign")
        .sign(&input);
    RecoveryAttestation {
        guardian_pubkey_b64: guardian.public_base64(),
        signature: sig.to_bytes().to_vec(),
    }
}

fn policy(guardians: &[&AgentKeypair], threshold: usize) -> RecoveryPolicy {
    RecoveryPolicy {
        guardians: guardians.iter().map(|g| g.public).collect(),
        threshold: Some(threshold),
    }
}

/// Build a K0→K1 (rotation) chain whose head is then RECOVERED to a
/// fresh key `k_new` via an M-of-N guardian quorum. The recovery record
/// COMMITS `guardian_set_id` (digest over the 3-guardian set) +
/// `recovery_threshold` into its signed body (#1831 ratification delta
/// A). Returns the signed records + witnesses + the fresh head + the
/// guardian keypairs + a matching (no-drift) policy.
fn recovery_fixture(
    committed_threshold: u64,
    signers: usize,
) -> (
    Vec<(LineageRecord, Vec<u8>)>,
    Vec<Vec<u8>>,
    AgentKeypair,
    Vec<AgentKeypair>,
    RecoveryPolicy,
) {
    let k0 = kp("agent-a");
    let k1 = kp("agent-a");
    let k_new = kp("agent-a");
    let guardians: Vec<AgentKeypair> = (0..3).map(|_| kp("guardian")).collect();
    let guardian_keys: Vec<VerifyingKey> = guardians.iter().map(|g| g.public).collect();
    let gid = guardian_set_id_digest(&guardian_keys);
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
    // K1 is LOST — recover to k_new via the guardian quorum, committing
    // the guardian-set id + threshold into the signed body.
    let recovery = LineageRecord::recovery(
        &r1,
        &k_new.public_base64(),
        None,
        None,
        gid,
        committed_threshold,
        "2026-06-10T00:00:00+00:00",
    )
    .expect("recovery record");
    let quorum: Vec<RecoveryAttestation> = guardians
        .iter()
        .take(signers)
        .map(|g| guardian_sign(&recovery, g))
        .collect();
    let quorum_blob = encode_recovery_quorum(&quorum).expect("encode quorum");
    let records = vec![
        signed(&genesis, &k0),
        signed(&r1, &k0),
        (recovery, quorum_blob),
    ];
    let witnesses = records
        .iter()
        .map(|(r, _)| r.witness_payload_hash().expect("hash"))
        .collect();
    // The verify policy's env threshold is deliberately DIFFERENT from
    // the committed one (7) to prove verification ignores it.
    let pol = policy(&guardians.iter().collect::<Vec<_>>(), 7);
    (records, witnesses, k_new, guardians, pol)
}

#[test]
fn m_of_n_recovery_verifies_to_fresh_head() {
    // 2-of-3 guardians recover a LOST head key to a fresh primary; the
    // guardian roster matches the committed set → no drift.
    let (records, witnesses, k_new, _guardians, pol) = recovery_fixture(2, 2);
    let v = verify_lineage_with_recovery(
        &records,
        &witnesses,
        Some(&k_new.public_base64()),
        Some(&pol),
    )
    .expect("m-of-n recovery verifies");
    assert_eq!(v.epoch, 2);
    assert_eq!(v.head_key.to_bytes(), k_new.public.to_bytes());
    assert_eq!(v.recovered_at_epoch, Some(2));
    assert!(
        !v.recovery_guardian_set_drift,
        "roster matches committed set"
    );
}

#[test]
fn recovery_verify_uses_committed_threshold_not_env() {
    // The record COMMITS threshold 2 but only 1 signer is presented;
    // the env policy's threshold is 7 (fixture) — verification enforces
    // the COMMITTED 2 (never the env), so 1 < 2 is under-attested. This
    // proves a lowered env threshold can never retroactively re-judge a
    // persisted recovery (#1831 ratification delta A killer-finding).
    let (records, witnesses, k_new, _guardians, pol) = recovery_fixture(2, 1);
    let err = verify_lineage_with_recovery(
        &records,
        &witnesses,
        Some(&k_new.public_base64()),
        Some(&pol),
    )
    .unwrap_err();
    assert_eq!(
        err,
        LineageError::RecoveryQuorumNotMet {
            epoch: 2,
            distinct: 1,
            threshold: 2, // the COMMITTED value, not the env's 7
        }
    );
}

#[test]
fn recovery_duplicate_signer_collapses_to_one() {
    // Present the SAME guardian twice — distinct count is 1, below the
    // committed threshold of 2 (a duplicate never inflates the quorum).
    let (mut records, mut witnesses, k_new, guardians, pol) = recovery_fixture(2, 0);
    let recovery = &records[2].0;
    let att = guardian_sign(recovery, &guardians[0]);
    let quorum = vec![att.clone(), att];
    records[2].1 = encode_recovery_quorum(&quorum).unwrap();
    witnesses[2] = records[2].0.witness_payload_hash().unwrap();
    let err = verify_lineage_with_recovery(
        &records,
        &witnesses,
        Some(&k_new.public_base64()),
        Some(&pol),
    )
    .unwrap_err();
    assert_eq!(
        err,
        LineageError::RecoveryQuorumNotMet {
            epoch: 2,
            distinct: 1,
            threshold: 2,
        }
    );
}

#[test]
fn recovery_unenrolled_signer_is_skipped_not_counted() {
    // Skip-tolerant (aligns with #1957): a signer NOT in the enrolled
    // set does not count and does not hard-fail — the quorum simply
    // falls short of the committed threshold (distinct 0 of 1).
    let (mut records, mut witnesses, k_new, _guardians, pol) = recovery_fixture(1, 0);
    let stranger = kp("stranger");
    let recovery = &records[2].0;
    let quorum = vec![guardian_sign(recovery, &stranger)];
    records[2].1 = encode_recovery_quorum(&quorum).unwrap();
    witnesses[2] = records[2].0.witness_payload_hash().unwrap();
    let err = verify_lineage_with_recovery(
        &records,
        &witnesses,
        Some(&k_new.public_base64()),
        Some(&pol),
    )
    .unwrap_err();
    assert_eq!(
        err,
        LineageError::RecoveryQuorumNotMet {
            epoch: 2,
            distinct: 0,
            threshold: 1,
        }
    );
}

#[test]
fn recovery_forged_signature_is_skipped_not_counted() {
    // An ENROLLED guardian's slot carries a signature that does not
    // verify (the bytes were tampered) — skipped, not counted, so the
    // committed threshold is not met.
    let (mut records, mut witnesses, k_new, guardians, pol) = recovery_fixture(1, 0);
    let recovery = &records[2].0;
    let mut att = guardian_sign(recovery, &guardians[0]);
    att.signature[0] ^= 0xFF; // corrupt one byte
    records[2].1 = encode_recovery_quorum(&[att]).unwrap();
    witnesses[2] = records[2].0.witness_payload_hash().unwrap();
    let err = verify_lineage_with_recovery(
        &records,
        &witnesses,
        Some(&k_new.public_base64()),
        Some(&pol),
    )
    .unwrap_err();
    assert_eq!(
        err,
        LineageError::RecoveryQuorumNotMet {
            epoch: 2,
            distinct: 0,
            threshold: 1,
        }
    );
}

#[test]
fn recovery_malformed_or_unversioned_blob_is_invalid() {
    // A blob that does not decode (wrong CBOR shape / unknown version)
    // is a hard RecoveryQuorumInvalid.
    let (mut records, mut witnesses, k_new, _guardians, pol) = recovery_fixture(1, 1);
    records[2].1 = vec![0xFF, 0x00, 0x13]; // garbage
    witnesses[2] = records[2].0.witness_payload_hash().unwrap();
    let err = verify_lineage_with_recovery(
        &records,
        &witnesses,
        Some(&k_new.public_base64()),
        Some(&pol),
    )
    .unwrap_err();
    assert_eq!(err, LineageError::RecoveryQuorumInvalid { epoch: 2 });
}

#[test]
fn recovery_guardian_set_drift_is_flagged_but_still_verifies() {
    // The recovery commits guardian_set_id = digest{g0,g1,g2}; the
    // verifier's enrolled set adds a 4th guardian, so the digest drifts.
    // g0+g1 are still enrolled+valid → committed threshold 2 is met, so
    // the chain VERIFIES with the drift ADVISORY flagged (never a silent
    // re-derivation of the trust bar).
    let (records, witnesses, k_new, guardians, _pol) = recovery_fixture(2, 2);
    let extra = kp("guardian-4");
    let mut drifted: Vec<VerifyingKey> = guardians.iter().map(|g| g.public).collect();
    drifted.push(extra.public);
    let pol = RecoveryPolicy {
        guardians: drifted,
        threshold: Some(2),
    };
    let v = verify_lineage_with_recovery(
        &records,
        &witnesses,
        Some(&k_new.public_base64()),
        Some(&pol),
    )
    .expect("recovery still verifies under a drifted (superset) roster");
    assert_eq!(v.recovered_at_epoch, Some(2));
    assert!(
        v.recovery_guardian_set_drift,
        "an added guardian must flag guardian-set drift"
    );
}

#[test]
fn recovery_carries_compromise_window_like_a_revocation_opt_in() {
    // OPT-IN "recovery signs both fresh head + revocation" — a recovery
    // with a suspected_compromise_from_seq surfaces the Suspect window;
    // a pure recovery (None) leaves the predecessor's entries trusted.
    let (records, witnesses, k_new, _guardians, pol) = recovery_fixture(2, 2);
    // The fixture minted a PURE recovery (None) → no Suspect window.
    let v = verify_lineage_with_recovery(
        &records,
        &witnesses,
        Some(&k_new.public_base64()),
        Some(&pol),
    )
    .unwrap();
    assert_eq!(v.revoked_from_seq, None, "a pure recovery revokes nothing");

    // Now mint the compromise-windowed variant.
    let k0 = kp("agent-a");
    let k1 = kp("agent-a");
    let k_new2 = kp("agent-a");
    let guardians: Vec<AgentKeypair> = (0..2).map(|_| kp("guardian")).collect();
    let gid = guardian_set_id_digest(&guardians.iter().map(|g| g.public).collect::<Vec<_>>());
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
    .unwrap();
    let recovery = LineageRecord::recovery(
        &r1,
        &k_new2.public_base64(),
        Some(77),
        None,
        gid,
        2,
        "2026-06-10T00:00:00+00:00",
    )
    .unwrap();
    assert_eq!(recovery.suspected_compromise_from_seq, Some(77));
    let quorum: Vec<RecoveryAttestation> = guardians
        .iter()
        .map(|g| guardian_sign(&recovery, g))
        .collect();
    let records = vec![
        signed(&genesis, &k0),
        signed(&r1, &k0),
        (recovery, encode_recovery_quorum(&quorum).unwrap()),
    ];
    let witnesses: Vec<Vec<u8>> = records
        .iter()
        .map(|(r, _)| r.witness_payload_hash().unwrap())
        .collect();
    let pol = policy(&guardians.iter().collect::<Vec<_>>(), 2);
    let v = verify_lineage_with_recovery(
        &records,
        &witnesses,
        Some(&k_new2.public_base64()),
        Some(&pol),
    )
    .unwrap();
    assert_eq!(v.recovered_at_epoch, Some(2));
    assert_eq!(v.revoked_from_seq, Some(77));
}

#[test]
fn recovery_quorum_blob_version_tag_round_trips() {
    let g = kp("guardian");
    let genesis = LineageRecord::genesis(
        "agent-a",
        &kp("agent-a").public_base64(),
        None,
        "2026-06-01T00:00:00+00:00",
    );
    let att = guardian_sign(&genesis, &g);
    let blob = encode_recovery_quorum(std::slice::from_ref(&att)).unwrap();
    let decoded = decode_recovery_quorum(&blob).expect("decode");
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0], att);

    // A blob carrying an UNKNOWN leading version fails closed.
    let wrong_version = ciborium::Value::Array(vec![
        ciborium::Value::Integer(ciborium::value::Integer::from(99u64)),
        ciborium::Value::Array(vec![]),
    ]);
    let mut wv = Vec::new();
    ciborium::ser::into_writer(&wrong_version, &mut wv).unwrap();
    assert!(
        decode_recovery_quorum(&wv).is_none(),
        "an unrecognised quorum format version must fail closed"
    );

    // A garbage blob decodes to None (fail-closed).
    assert!(decode_recovery_quorum(&[0xFF, 0x00, 0x13]).is_none());
}

#[test]

fn recovery_wrong_predecessor_is_predecessor_mismatch() {
    // A recovery record that does NOT name the prior head as its
    // predecessor is rejected on the chain-shape check BEFORE the
    // quorum is consulted (a recovery still recovers FROM the head).
    let (mut records, mut witnesses, k_new, guardians, pol) = recovery_fixture(2, 0);
    records[2].0.predecessor_pubkey_b64 = kp("agent-a").public_base64();
    let quorum: Vec<RecoveryAttestation> = guardians
        .iter()
        .take(2)
        .map(|g| guardian_sign(&records[2].0, g))
        .collect();
    records[2].1 = encode_recovery_quorum(&quorum).unwrap();
    witnesses[2] = records[2].0.witness_payload_hash().unwrap();
    let err = verify_lineage_with_recovery(
        &records,
        &witnesses,
        Some(&k_new.public_base64()),
        Some(&pol),
    )
    .unwrap_err();
    assert_eq!(err, LineageError::PredecessorMismatch { epoch: 2 });
}
