// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `CV-B5` (`W2R2-S3`) — Canonical preimage and dual distinct enrolled
//! operator Ed25519 `verify_strict` verifier for `sovereign_clearance_grants`.

use ai_memory_core::models::sovereign_class::ClassificationLevel;
use ai_memory_security::identity::cbor_array::{CborItem, encode};
use ed25519_dalek::{
    PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH, Signature, Signer, SigningKey, VerifyingKey,
};

/// Domain-separation tag for dual-operator clearance grant signatures (`CV-B5`).
pub const CLEARANCE_GRANT_PREIMAGE_TAG: &str = "ai-memory/clearance-grant/v1";

/// Closed-vocabulary error constants for `W3-R2` enforcement.
pub const ERR_UNENROLLED_VERIFIER: &str = "verifier_not_enrolled";
pub const MSG_UNENROLLED_VERIFIER: &str =
    "verifier pubkey is not enrolled in server trust registry";
pub const ERR_ADMIN_REQUIRED: &str = "admin_required";
pub const MSG_ADMIN_REQUIRED: &str = "skill rollback requires an authenticated operator/admin";
pub const ERR_FROZEN_FORENSIC_ROW: &str = "frozen_forensic_row";
pub const MSG_FROZEN_FORENSIC_ROW: &str =
    "payload overwrite refused on tombstoned, quarantined, or contaminated memory";

/// Return `true` when `lifecycle_state` denotes a frozen forensic row that
/// MUST refuse `CV-B2` payload overwrites (`W3-R2-C-M1`).
#[must_use]
pub fn is_frozen_forensic_lifecycle(lifecycle_state: &str) -> bool {
    use ai_memory_core::models::LifecycleState;
    LifecycleState::from_str(&lifecycle_state.trim().to_ascii_lowercase())
        .is_some_and(LifecycleState::is_system_only)
}

/// Enforce the `CV-B2` payload byte cap (`W3-R2-C2`).
///
/// # Errors
/// Returns [`super::ERR_PAYLOAD_TOO_LARGE`] when `len > super::MAX_V110_PAYLOAD_BYTES`.
pub fn check_payload_byte_cap(len: usize) -> Result<(), &'static str> {
    if len > super::MAX_V110_PAYLOAD_BYTES {
        Err(super::ERR_PAYLOAD_TOO_LARGE)
    } else {
        Ok(())
    }
}

/// Dual-operator signature bundle and enrolled operator allowlist for
/// `record_clearance_grant` (`W2R2-S3`).
#[derive(Debug, Clone, Copy)]
pub struct ClearanceGrantAuthorization<'a> {
    /// First operator's raw Ed25519 public key (`32` bytes).
    pub op1_pubkey: &'a [u8],
    /// First operator's Ed25519 signature over [`canonical_clearance_grant_preimage`].
    pub op1_signature: &'a [u8],
    /// Second distinct operator's raw Ed25519 public key (`32` bytes).
    pub op2_pubkey: &'a [u8],
    /// Second operator's Ed25519 signature over [`canonical_clearance_grant_preimage`].
    pub op2_signature: &'a [u8],
    /// Server-enrolled operator public keys authorized to co-sign downgrades.
    pub enrolled_operators: &'a [&'a [u8]],
}

/// Deterministic CBOR positional-array preimage signed by both enrolled operators:
/// `[tag, grant_id, memory_id, target_class, audit_event_id.trim()]`.
#[must_use]
pub fn canonical_clearance_grant_preimage(
    grant_id: &str,
    memory_id: &str,
    target_class: ClassificationLevel,
    audit_event_id: &str,
) -> Vec<u8> {
    encode(&CborItem::Array(vec![
        CborItem::Text(CLEARANCE_GRANT_PREIMAGE_TAG),
        CborItem::Text(grant_id),
        CborItem::Text(memory_id),
        CborItem::Text(target_class.as_str()),
        CborItem::Text(audit_event_id.trim()),
    ]))
}

/// Sign a clearance-grant preimage with an operator Ed25519 [`SigningKey`].
#[must_use]
pub fn sign_clearance_grant(
    signing_key: &SigningKey,
    grant_id: &str,
    memory_id: &str,
    target_class: ClassificationLevel,
    audit_event_id: &str,
) -> Vec<u8> {
    let preimage =
        canonical_clearance_grant_preimage(grant_id, memory_id, target_class, audit_event_id);
    signing_key.sign(&preimage).to_bytes().to_vec()
}

fn verify_one_operator_sig(
    pubkey: &[u8],
    sig_bytes: &[u8],
    enrolled_operators: &[&[u8]],
    preimage: &[u8],
) -> Result<(), &'static str> {
    if !enrolled_operators.contains(&pubkey) {
        return Err("operator pubkey is not enrolled for sovereign clearance grants");
    }
    let pk_arr: [u8; PUBLIC_KEY_LENGTH] = pubkey
        .try_into()
        .map_err(|_| "operator pubkey must be a 32-byte Ed25519 key")?;
    let vk =
        VerifyingKey::from_bytes(&pk_arr).map_err(|_| "operator pubkey failed Ed25519 decoding")?;
    let sig_arr: [u8; SIGNATURE_LENGTH] = sig_bytes
        .try_into()
        .map_err(|_| "operator signature must be 64 bytes")?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(preimage, &sig)
        .map_err(|_| "operator Ed25519 verify_strict failed on clearance grant")
}

/// Strictly verify dual distinct enrolled operator Ed25519 signatures over the
/// canonical clearance grant preimage (`W2R2-S3`).
///
/// # Errors
/// Fails closed on blank fields, duplicate/empty keys, empty enrolled allowlist,
/// unenrolled keys, malformed keys/signatures, or failed `verify_strict`.
pub fn verify_clearance_grant_signatures(
    grant_id: &str,
    memory_id: &str,
    target_class: ClassificationLevel,
    audit_event_id: &str,
    auth: &ClearanceGrantAuthorization<'_>,
) -> Result<(), &'static str> {
    if grant_id.trim().is_empty() || memory_id.trim().is_empty() {
        return Err("sovereign clearance grant requires non-empty grant_id and memory_id");
    }
    if audit_event_id.trim().is_empty() {
        return Err("sovereign clearance grant requires a non-empty audit_event_id");
    }
    if auth.op1_pubkey.is_empty()
        || auth.op2_pubkey.is_empty()
        || auth.op1_pubkey == auth.op2_pubkey
    {
        return Err("sovereign clearance grant requires two distinct non-empty operator pubkeys");
    }
    if auth.enrolled_operators.is_empty() {
        return Err("sovereign clearance grant requires a non-empty enrolled operator allowlist");
    }
    let preimage =
        canonical_clearance_grant_preimage(grant_id, memory_id, target_class, audit_event_id);
    verify_one_operator_sig(
        auth.op1_pubkey,
        auth.op1_signature,
        auth.enrolled_operators,
        &preimage,
    )?;
    verify_one_operator_sig(
        auth.op2_pubkey,
        auth.op2_signature,
        auth.enrolled_operators,
        &preimage,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clearance_grant_signatures_fail_closed_on_all_bad_inputs() {
        let sk1 = SigningKey::from_bytes(&[0x41; 32]);
        let sk2 = SigningKey::from_bytes(&[0x42; 32]);
        let sk_rogue = SigningKey::from_bytes(&[0x99; 32]);
        let pk1 = sk1.verifying_key().to_bytes();
        let pk2 = sk2.verifying_key().to_bytes();
        let pk_rogue = sk_rogue.verifying_key().to_bytes();
        let enrolled: [&[u8]; 2] = [&pk1, &pk2];

        let s1 = sign_clearance_grant(&sk1, "g-1", "m-1", ClassificationLevel::Internal, "evt-1");
        let s2 = sign_clearance_grant(&sk2, "g-1", "m-1", ClassificationLevel::Internal, "evt-1");
        let sr = sign_clearance_grant(
            &sk_rogue,
            "g-1",
            "m-1",
            ClassificationLevel::Internal,
            "evt-1",
        );

        let ok_auth = ClearanceGrantAuthorization {
            op1_pubkey: &pk1,
            op1_signature: &s1,
            op2_pubkey: &pk2,
            op2_signature: &s2,
            enrolled_operators: &enrolled,
        };
        assert!(
            verify_clearance_grant_signatures(
                "g-1",
                "m-1",
                ClassificationLevel::Internal,
                "evt-1",
                &ok_auth
            )
            .is_ok()
        );
        // Empty enrolled allowlist fails closed.
        let empty = ClearanceGrantAuthorization {
            enrolled_operators: &[],
            ..ok_auth
        };
        assert!(
            verify_clearance_grant_signatures(
                "g-1",
                "m-1",
                ClassificationLevel::Internal,
                "evt-1",
                &empty
            )
            .is_err()
        );
        // Same operator rejected.
        let dup = ClearanceGrantAuthorization {
            op2_pubkey: &pk1,
            op2_signature: &s1,
            ..ok_auth
        };
        assert!(
            verify_clearance_grant_signatures(
                "g-1",
                "m-1",
                ClassificationLevel::Internal,
                "evt-1",
                &dup
            )
            .is_err()
        );
        // Unenrolled operator rejected.
        let rogue = ClearanceGrantAuthorization {
            op2_pubkey: &pk_rogue,
            op2_signature: &sr,
            ..ok_auth
        };
        assert!(
            verify_clearance_grant_signatures(
                "g-1",
                "m-1",
                ClassificationLevel::Internal,
                "evt-1",
                &rogue
            )
            .is_err()
        );
        // Tampered target_class invalidates signature.
        assert!(
            verify_clearance_grant_signatures(
                "g-1",
                "m-1",
                ClassificationLevel::Public,
                "evt-1",
                &ok_auth
            )
            .is_err()
        );
        // Blank grant_id / memory_id / audit_event_id rejected.
        assert!(
            verify_clearance_grant_signatures(
                "  ",
                "m-1",
                ClassificationLevel::Internal,
                "evt-1",
                &ok_auth
            )
            .is_err()
        );
        assert!(
            verify_clearance_grant_signatures(
                "g-1",
                "  ",
                ClassificationLevel::Internal,
                "evt-1",
                &ok_auth
            )
            .is_err()
        );
        assert!(
            verify_clearance_grant_signatures(
                "g-1",
                "m-1",
                ClassificationLevel::Internal,
                "  ",
                &ok_auth
            )
            .is_err()
        );
    }
}
