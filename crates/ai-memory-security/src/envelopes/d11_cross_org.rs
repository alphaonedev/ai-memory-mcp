// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `D11` (`CV-B4`, #10765) — cross-org sovereign export agreement
//! canonical CBOR envelope.
//!
//! Security invariants:
//! - Reuses [`crate::identity::cbor_array::encode`] with Appendix A.5 domain tag
//!   [`CROSS_ORG_AGREEMENT_V1_DOMAIN`].
//! - Carries `suite_tag` (advisory-only; enrolled [`SuiteId`] is sole authority
//!   via [`verify_suite_binding`]).
//! - Uses length-prefixed PQC-ready `pubkey` / `signature` byte slices.
//! - Requires **dual distinct enrolled operators** (`op1.pubkey != op2.pubkey`,
//!   both enrolled, both verified strictly, and agreement unexpired).
//!
//! Frozen positional array ([`CROSS_ORG_AGREEMENT_V1_ELEMENTS`] = 7):
//! ```text
//! [0] "ai-memory/cross-org-agreement/v1" (Appendix A.5 domain tag)
//! [1] agreement_id                       (text)
//! [2] origin_domain                      (text)
//! [3] recipient_domain                   (text)
//! [4] max_data_class                     (text: public|internal|confidential|restricted)
//! [5] expires_at_epoch_secs              (uint)
//! [6] suite_tag                          (uint; advisory only per §2.4)
//! ```

use ed25519_dalek::{Signer, SigningKey};

use ai_memory_core::models::sovereign_class::ClassificationLevel;

use crate::envelopes::decode::{CborReader, EnvelopeDecodeError};
use crate::identity::cbor_array::{CROSS_ORG_AGREEMENT_V1_DOMAIN, CborItem, encode};
use crate::identity::suite::{
    SuiteError, SuiteId, SuiteVerifyError, verifier_for_suite, verify_suite_binding,
};

/// Fixed element count for `ai-memory/cross-org-agreement/v1`.
pub const CROSS_ORG_AGREEMENT_V1_ELEMENTS: usize = 7;

/// Length-prefixed PQC-ready operator signature bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorSignature<'a> {
    /// Enrolled operator suite tag (advisory wire carrier).
    pub suite_tag: u64,
    /// Raw operator public key bytes (32 bytes for Ed25519; variable for PQC).
    pub pubkey: &'a [u8],
    /// Raw signature bytes (64 bytes for Ed25519; variable for PQC).
    pub signature: &'a [u8],
}

/// Enrolled operator entry authorized to co-sign `D11` agreements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledOperator<'a> {
    /// Authoritative enrolled suite (sole dispatch authority).
    pub enrolled_suite: SuiteId,
    /// Authoritative enrolled public key bytes.
    pub pubkey: &'a [u8],
}

/// Borrowed encoder-facing `D11` cross-org agreement record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossOrgAgreementV1<'a> {
    /// Unique agreement identifier (`[1]`).
    pub agreement_id: &'a str,
    /// Origin org/trust domain (`[2]`).
    pub origin_domain: &'a str,
    /// Recipient org/trust domain (`[3]`).
    pub recipient_domain: &'a str,
    /// Maximum classification level allowed to cross (`[4]`).
    pub max_data_class: ClassificationLevel,
    /// Agreement expiration timestamp in Unix epoch seconds (`[5]`).
    pub expires_at_epoch_secs: u64,
    /// Advisory algorithm-suite tag (`[6]`).
    pub suite_tag: u64,
}

/// Owned decoded `D11` cross-org agreement record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossOrgAgreementRecord {
    /// Unique agreement identifier.
    pub agreement_id: String,
    /// Origin org/trust domain.
    pub origin_domain: String,
    /// Recipient org/trust domain.
    pub recipient_domain: String,
    /// Maximum classification level allowed to cross.
    pub max_data_class: ClassificationLevel,
    /// Agreement expiration timestamp in Unix epoch seconds.
    pub expires_at_epoch_secs: u64,
    /// Advisory algorithm-suite tag.
    pub suite_tag: u64,
}

impl CrossOrgAgreementRecord {
    /// Borrow as [`CrossOrgAgreementV1`] for re-encoding or verification.
    #[must_use]
    pub fn as_signable(&self) -> CrossOrgAgreementV1<'_> {
        CrossOrgAgreementV1 {
            agreement_id: &self.agreement_id,
            origin_domain: &self.origin_domain,
            recipient_domain: &self.recipient_domain,
            max_data_class: self.max_data_class,
            expires_at_epoch_secs: self.expires_at_epoch_secs,
            suite_tag: self.suite_tag,
        }
    }
}

/// Verification errors for `D11` cross-org agreements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossOrgAgreementError {
    /// Agreement expired at `now_epoch_secs`.
    Expired,
    /// Required field (`agreement_id`, `origin_domain`, `recipient_domain`) is blank.
    InvalidAgreementField,
    /// Origin and recipient domains match (cross-org agreement must be distinct orgs).
    SelfOrgAgreement,
    /// Both signatures came from the same public key (dual distinct required).
    DuplicateOperatorKey,
    /// An operator key is not in the enrolled operator allowlist.
    OperatorNotEnrolled,
    /// Advisory `suite_tag` failed cross-check against enrolled [`SuiteId`].
    Suite(SuiteError),
    /// Public key length invalid for the enrolled suite.
    MalformedPublicKey,
    /// Signature length invalid for the enrolled suite.
    MalformedSignature,
    /// Strict signature verification failed.
    SignatureInvalid,
}

impl CrossOrgAgreementError {
    /// Stable machine-readable tag.
    #[must_use]
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Expired => "cross_org_agreement_expired",
            Self::InvalidAgreementField => "cross_org_agreement_invalid_field",
            Self::SelfOrgAgreement => "cross_org_agreement_self_org",
            Self::DuplicateOperatorKey => "cross_org_agreement_duplicate_operator",
            Self::OperatorNotEnrolled => "cross_org_agreement_operator_not_enrolled",
            Self::Suite(e) => e.tag(),
            Self::MalformedPublicKey => "cross_org_agreement_malformed_pubkey",
            Self::MalformedSignature => "cross_org_agreement_malformed_signature",
            Self::SignatureInvalid => "cross_org_agreement_signature_invalid",
        }
    }
}

impl From<SuiteError> for CrossOrgAgreementError {
    fn from(e: SuiteError) -> Self {
        Self::Suite(e)
    }
}

impl std::fmt::Display for CrossOrgAgreementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Suite(e) => write!(f, "{e}"),
            other => f.write_str(other.tag()),
        }
    }
}

impl std::error::Error for CrossOrgAgreementError {}

/// Encode a [`CrossOrgAgreementV1`] to canonical CBOR positional-array bytes.
#[must_use]
pub fn canonical_cbor_cross_org_agreement_v1(r: &CrossOrgAgreementV1<'_>) -> Vec<u8> {
    let array = CborItem::Array(vec![
        CborItem::Text(CROSS_ORG_AGREEMENT_V1_DOMAIN), // [0]
        CborItem::Text(r.agreement_id),                // [1]
        CborItem::Text(r.origin_domain),               // [2]
        CborItem::Text(r.recipient_domain),            // [3]
        CborItem::Text(r.max_data_class.as_str()),     // [4]
        CborItem::Uint(r.expires_at_epoch_secs),       // [5]
        CborItem::Uint(r.suite_tag),                   // [6]
    ]);
    debug_assert!(
        matches!(&array, CborItem::Array(v) if v.len() == CROSS_ORG_AGREEMENT_V1_ELEMENTS),
        "cross-org-agreement/v1 must encode exactly {CROSS_ORG_AGREEMENT_V1_ELEMENTS} elements",
    );
    encode(&array)
}

/// Structurally decode a `D11` `cross-org-agreement/v1` CBOR array.
///
/// # Errors
/// Returns [`EnvelopeDecodeError`] on any profile, domain, type, or trailing-byte violation.
pub fn decode_cross_org_agreement_v1(
    bytes: &[u8],
) -> Result<CrossOrgAgreementRecord, EnvelopeDecodeError> {
    let mut r = CborReader::new(bytes);
    r.expect_array(CROSS_ORG_AGREEMENT_V1_ELEMENTS)?;
    r.expect_domain(CROSS_ORG_AGREEMENT_V1_DOMAIN)?;
    let agreement_id = r.read_text()?;
    let origin_domain = r.read_text()?;
    let recipient_domain = r.read_text()?;
    let class_str = r.read_text()?;
    let max_data_class = ClassificationLevel::from_str_canonical(&class_str)
        .map_err(|_| EnvelopeDecodeError::UnknownClassification(class_str))?;
    let expires_at_epoch_secs = r.read_uint()?;
    let suite_tag = r.read_uint()?;
    r.finish()?;
    Ok(CrossOrgAgreementRecord {
        agreement_id,
        origin_domain,
        recipient_domain,
        max_data_class,
        expires_at_epoch_secs,
        suite_tag,
    })
}

/// Produce a length-prefixed [`OperatorSignature`] over a `D11` agreement.
#[must_use]
pub fn sign_cross_org_agreement_v1(
    signing_key: &SigningKey,
    r: &CrossOrgAgreementV1<'_>,
) -> [u8; ed25519_dalek::SIGNATURE_LENGTH] {
    signing_key
        .sign(&canonical_cbor_cross_org_agreement_v1(r))
        .to_bytes()
}

fn verify_one_operator(
    preimage: &[u8],
    record_suite_tag: u64,
    op: &OperatorSignature<'_>,
    enrolled: &[EnrolledOperator<'_>],
) -> Result<(), CrossOrgAgreementError> {
    let entry = enrolled
        .iter()
        .find(|e| e.pubkey == op.pubkey)
        .ok_or(CrossOrgAgreementError::OperatorNotEnrolled)?;
    // Enrolled suite is sole authority; cross-check both record and op tags.
    verify_suite_binding(entry.enrolled_suite, record_suite_tag)?;
    verifier_for_suite(entry.enrolled_suite)
        .verify(op.suite_tag, op.pubkey, preimage, op.signature)
        .map_err(|err| match err {
            SuiteVerifyError::Suite(e) => CrossOrgAgreementError::Suite(e),
            SuiteVerifyError::MalformedPublicKey => CrossOrgAgreementError::MalformedPublicKey,
            SuiteVerifyError::MalformedSignature => CrossOrgAgreementError::MalformedSignature,
            SuiteVerifyError::SignatureInvalid => CrossOrgAgreementError::SignatureInvalid,
        })
}

/// Verify a `D11` cross-org agreement signed by **dual distinct enrolled
/// operators** (`CV-B4`, ratified `3-0`).
///
/// # Errors
/// Returns [`CrossOrgAgreementError`] if expired, blank field, self-org,
/// empty/duplicate operator key, unenrolled operator, suite mismatch,
/// malformed key/sig, or invalid sig.
pub fn verify_cross_org_agreement_v1(
    r: &CrossOrgAgreementV1<'_>,
    op1: &OperatorSignature<'_>,
    op2: &OperatorSignature<'_>,
    enrolled: &[EnrolledOperator<'_>],
    now_epoch_secs: u64,
) -> Result<(), CrossOrgAgreementError> {
    use ai_memory_core::trust_kernel::identity_spine::{
        D11VerdictKind, evaluate_d11_cross_org_gate,
    };
    let any_field_blank = r.agreement_id.trim().is_empty()
        || r.origin_domain.trim().is_empty()
        || r.recipient_domain.trim().is_empty();
    let same_org = r
        .origin_domain
        .trim()
        .eq_ignore_ascii_case(r.recipient_domain.trim());
    let expired = now_epoch_secs >= r.expires_at_epoch_secs;
    if op1.pubkey.is_empty() || op2.pubkey.is_empty() {
        return Err(CrossOrgAgreementError::MalformedPublicKey);
    }
    let duplicate_operator_key = op1.pubkey == op2.pubkey;
    let op1_enrolled = enrolled.iter().any(|e| e.pubkey == op1.pubkey);
    let op2_enrolled = enrolled.iter().any(|e| e.pubkey == op2.pubkey);

    let mut suite_ok = true;
    let mut sig1_ok = true;
    let mut sig2_ok = true;
    let mut op_detail_err: Option<CrossOrgAgreementError> = None;

    if !expired
        && !any_field_blank
        && !same_org
        && !duplicate_operator_key
        && op1_enrolled
        && op2_enrolled
    {
        let preimage = canonical_cbor_cross_org_agreement_v1(r);
        if let Err(e) = verify_one_operator(&preimage, r.suite_tag, op1, enrolled) {
            if matches!(e, CrossOrgAgreementError::Suite(_)) {
                suite_ok = false;
            }
            sig1_ok = false;
            op_detail_err = Some(e);
        } else if let Err(e) = verify_one_operator(&preimage, r.suite_tag, op2, enrolled) {
            if matches!(e, CrossOrgAgreementError::Suite(_)) {
                suite_ok = false;
            }
            sig2_ok = false;
            op_detail_err = Some(e);
        }
    }

    match evaluate_d11_cross_org_gate(
        expired,
        any_field_blank,
        same_org,
        duplicate_operator_key,
        op1_enrolled,
        op2_enrolled,
        suite_ok,
        sig1_ok,
        sig2_ok,
    ) {
        D11VerdictKind::Valid => Ok(()),
        D11VerdictKind::Expired => Err(CrossOrgAgreementError::Expired),
        D11VerdictKind::InvalidField => Err(CrossOrgAgreementError::InvalidAgreementField),
        D11VerdictKind::SelfOrg => Err(CrossOrgAgreementError::SelfOrgAgreement),
        D11VerdictKind::DuplicateOperatorKey => Err(CrossOrgAgreementError::DuplicateOperatorKey),
        D11VerdictKind::OperatorNotEnrolled => Err(CrossOrgAgreementError::OperatorNotEnrolled),
        D11VerdictKind::SuiteMismatch | D11VerdictKind::SignatureInvalid => {
            Err(op_detail_err.unwrap_or(CrossOrgAgreementError::SignatureInvalid))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> CrossOrgAgreementV1<'static> {
        CrossOrgAgreementV1 {
            agreement_id: "agr-1",
            origin_domain: "org:alpha",
            recipient_domain: "org:beta",
            max_data_class: ClassificationLevel::Confidential,
            expires_at_epoch_secs: 1_900_000_000,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
        }
    }

    #[test]
    fn golden_vector_and_round_trip() {
        let s = sample();
        let enc = canonical_cbor_cross_org_agreement_v1(&s);
        assert_eq!(
            hex::encode(&enc),
            concat!(
                "87",
                "782061692d6d656d6f72792f63726f73732d6f72672d61677265656d656e742f7631",
                "656167722d31",
                "696f72673a616c706861",
                "686f72673a62657461",
                "6c636f6e666964656e7469616c",
                "1a713fb300",
                "00"
            )
        );
        assert_eq!(
            decode_cross_org_agreement_v1(&enc).unwrap().as_signable(),
            s
        );
    }

    #[test]
    fn requires_dual_distinct_enrolled_operators_and_unexpired() {
        let sk1 = SigningKey::from_bytes(&[0x31; 32]);
        let sk2 = SigningKey::from_bytes(&[0x32; 32]);
        let sk3 = SigningKey::from_bytes(&[0x33; 32]);
        let pk1 = sk1.verifying_key().to_bytes();
        let pk2 = sk2.verifying_key().to_bytes();
        let pk3 = sk3.verifying_key().to_bytes();
        let enrolled = [
            EnrolledOperator {
                enrolled_suite: SuiteId::Ed25519Sha256,
                pubkey: &pk1,
            },
            EnrolledOperator {
                enrolled_suite: SuiteId::Ed25519Sha256,
                pubkey: &pk2,
            },
        ];
        let s = sample();
        let sig1 = sign_cross_org_agreement_v1(&sk1, &s);
        let sig2 = sign_cross_org_agreement_v1(&sk2, &s);
        let sig3 = sign_cross_org_agreement_v1(&sk3, &s);
        let op1 = OperatorSignature {
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            pubkey: &pk1,
            signature: &sig1,
        };
        let op2 = OperatorSignature {
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            pubkey: &pk2,
            signature: &sig2,
        };
        let op3 = OperatorSignature {
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            pubkey: &pk3,
            signature: &sig3,
        };

        verify_cross_org_agreement_v1(&s, &op1, &op2, &enrolled, 1_800_000_000).unwrap();

        assert_eq!(
            verify_cross_org_agreement_v1(&s, &op1, &op1, &enrolled, 1_800_000_000),
            Err(CrossOrgAgreementError::DuplicateOperatorKey)
        );
        assert_eq!(
            verify_cross_org_agreement_v1(&s, &op1, &op3, &enrolled, 1_800_000_000),
            Err(CrossOrgAgreementError::OperatorNotEnrolled)
        );
        assert_eq!(
            verify_cross_org_agreement_v1(&s, &op1, &op2, &enrolled, 1_900_000_000),
            Err(CrossOrgAgreementError::Expired)
        );
        let bad_op2 = OperatorSignature {
            suite_tag: 42,
            ..op2.clone()
        };
        assert_eq!(
            verify_cross_org_agreement_v1(&s, &op1, &bad_op2, &enrolled, 1_800_000_000)
                .unwrap_err()
                .tag(),
            "suite_unknown_tag"
        );

        // W1-S4: empty op2.pubkey, blank fields, and self-org fail closed.
        let empty_op2 = OperatorSignature {
            pubkey: &[],
            ..op2.clone()
        };
        assert_eq!(
            verify_cross_org_agreement_v1(&s, &op1, &empty_op2, &enrolled, 1_800_000_000),
            Err(CrossOrgAgreementError::MalformedPublicKey)
        );
        let blank_id = CrossOrgAgreementV1 {
            agreement_id: "   ",
            ..s.clone()
        };
        assert_eq!(
            verify_cross_org_agreement_v1(&blank_id, &op1, &op2, &enrolled, 1_800_000_000),
            Err(CrossOrgAgreementError::InvalidAgreementField)
        );
        let self_org = CrossOrgAgreementV1 {
            recipient_domain: "ORG:ALPHA",
            ..s.clone()
        };
        assert_eq!(
            verify_cross_org_agreement_v1(&self_org, &op1, &op2, &enrolled, 1_800_000_000),
            Err(CrossOrgAgreementError::SelfOrgAgreement)
        );

        // W1-S4: D11 class token decode rejects whitespace, uppercase, and aliases.
        for bad_class in ["sovereign", "CONFIDENTIAL", " public ", "public "] {
            let mut arr = vec![
                CborItem::Text(CROSS_ORG_AGREEMENT_V1_DOMAIN),
                CborItem::Text("agr-1"),
                CborItem::Text("org:alpha"),
                CborItem::Text("org:beta"),
                CborItem::Text(bad_class),
                CborItem::Uint(1_900_000_000),
                CborItem::Uint(SuiteId::Ed25519Sha256.tag()),
            ];
            let enc = encode(&CborItem::Array(std::mem::take(&mut arr)));
            assert_eq!(
                decode_cross_org_agreement_v1(&enc),
                Err(EnvelopeDecodeError::UnknownClassification(
                    bad_class.to_string()
                ))
            );
        }
    }

    #[test]
    fn verifies_mldsa87_and_hybrid_dual_operators_and_rejects_tamper() {
        use crate::identity::mldsa87::{MlDsa87Keypair, hybrid_sign};

        // 1. Pure FIPS 204 ML-DSA-87 dual operators.
        let pq1 = MlDsa87Keypair::from_seed("op-pq-1", &[0x51; 32]).expect("pq1");
        let pq2 = MlDsa87Keypair::from_seed("op-pq-2", &[0x52; 32]).expect("pq2");
        let rec_pq = CrossOrgAgreementV1 {
            suite_tag: SuiteId::MlDsa87.tag(),
            ..sample()
        };
        let pre_pq = canonical_cbor_cross_org_agreement_v1(&rec_pq);
        let sig_pq1 = pq1.sign(&pre_pq).expect("sign pq1");
        let sig_pq2 = pq2.sign(&pre_pq).expect("sign pq2");
        let op1 = OperatorSignature {
            pubkey: pq1.public_bytes(),
            suite_tag: SuiteId::MlDsa87.tag(),
            signature: &sig_pq1,
        };
        let op2 = OperatorSignature {
            pubkey: pq2.public_bytes(),
            suite_tag: SuiteId::MlDsa87.tag(),
            signature: &sig_pq2,
        };
        let enrolled_pq = [
            EnrolledOperator {
                pubkey: pq1.public_bytes(),
                enrolled_suite: SuiteId::MlDsa87,
            },
            EnrolledOperator {
                pubkey: pq2.public_bytes(),
                enrolled_suite: SuiteId::MlDsa87,
            },
        ];
        verify_cross_org_agreement_v1(&rec_pq, &op1, &op2, &enrolled_pq, 1_800_000_000)
            .expect("valid ML-DSA-87 dual-operator agreement must verify");

        // Tampered ML-DSA-87 signature fails closed.
        let mut bad_sig_pq2 = sig_pq2.clone();
        bad_sig_pq2[0] ^= 0xff;
        let bad_op2 = OperatorSignature {
            signature: &bad_sig_pq2,
            ..op2.clone()
        };
        assert_eq!(
            verify_cross_org_agreement_v1(&rec_pq, &op1, &bad_op2, &enrolled_pq, 1_800_000_000),
            Err(CrossOrgAgreementError::SignatureInvalid)
        );

        // 2. Hybrid Ed25519 + ML-DSA-87 dual operators.
        let ed1 = SigningKey::from_bytes(&[0x61; 32]);
        let ed2 = SigningKey::from_bytes(&[0x62; 32]);
        let mut hyb_pk1 = ed1.verifying_key().to_bytes().to_vec();
        hyb_pk1.extend_from_slice(pq1.public_bytes());
        let mut hyb_pk2 = ed2.verifying_key().to_bytes().to_vec();
        hyb_pk2.extend_from_slice(pq2.public_bytes());
        let rec_hyb = CrossOrgAgreementV1 {
            suite_tag: SuiteId::HybridEd25519MlDsa87.tag(),
            ..sample()
        };
        let pre_hyb = canonical_cbor_cross_org_agreement_v1(&rec_hyb);
        let sig_h1 = hybrid_sign(&ed1, &pq1, &pre_hyb).expect("hybrid sign 1");
        let sig_h2 = hybrid_sign(&ed2, &pq2, &pre_hyb).expect("hybrid sign 2");
        let hop1 = OperatorSignature {
            pubkey: &hyb_pk1,
            suite_tag: SuiteId::HybridEd25519MlDsa87.tag(),
            signature: &sig_h1,
        };
        let hop2 = OperatorSignature {
            pubkey: &hyb_pk2,
            suite_tag: SuiteId::HybridEd25519MlDsa87.tag(),
            signature: &sig_h2,
        };
        let enrolled_hyb = [
            EnrolledOperator {
                pubkey: &hyb_pk1,
                enrolled_suite: SuiteId::HybridEd25519MlDsa87,
            },
            EnrolledOperator {
                pubkey: &hyb_pk2,
                enrolled_suite: SuiteId::HybridEd25519MlDsa87,
            },
        ];
        verify_cross_org_agreement_v1(&rec_hyb, &hop1, &hop2, &enrolled_hyb, 1_800_000_000)
            .expect("valid Hybrid Ed25519+ML-DSA-87 dual-operator agreement must verify");

        // Tampering either Ed25519 or ML-DSA-87 half fails closed (strict AND).
        let mut bad_ed_half = sig_h1.clone();
        bad_ed_half[0] ^= 0x01;
        let bad_hop1 = OperatorSignature {
            signature: &bad_ed_half,
            ..hop1.clone()
        };
        assert_eq!(
            verify_cross_org_agreement_v1(&rec_hyb, &bad_hop1, &hop2, &enrolled_hyb, 1_800_000_000),
            Err(CrossOrgAgreementError::SignatureInvalid)
        );
        let mut bad_pq_half = sig_h2.clone();
        let last = bad_pq_half.len() - 1;
        bad_pq_half[last] ^= 0x01;
        let bad_hop2 = OperatorSignature {
            signature: &bad_pq_half,
            ..hop2.clone()
        };
        assert_eq!(
            verify_cross_org_agreement_v1(&rec_hyb, &hop1, &bad_hop2, &enrolled_hyb, 1_800_000_000),
            Err(CrossOrgAgreementError::SignatureInvalid)
        );
    }
}
