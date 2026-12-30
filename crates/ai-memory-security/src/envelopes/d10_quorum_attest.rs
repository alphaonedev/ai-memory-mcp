// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `D10` (`CV-B3`, #10765) — canonical CBOR quorum-attestation envelope.
//!
//! Frozen positional array ([`QUORUM_ATTEST_V1_ELEMENTS`] = 7):
//! ```text
//! [0] "ai-memory/quorum-attest/v1" (Appendix A.5 domain tag)
//! [1] subject_kind                 (text)
//! [2] subject_id                   (text)
//! [3] verifier_kind                (uint: 1..=4, fail-closed)
//! [4] canonical_model_family       (presence-encoded optional text: [0] | [1, text])
//! [5] suite_tag                    (uint; advisory only per §2.4)
//! [6] created_at                   (text; RFC3339)
//! ```

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use ai_memory_core::models::verifier_kind::VerifierKind;

use crate::envelopes::decode::{CborReader, EnvelopeDecodeError};
use crate::identity::cbor_array::{CborItem, QUORUM_ATTEST_V1_DOMAIN, encode, presence};
use crate::identity::suite::{SuiteError, SuiteId, verify_suite_binding};

/// Fixed element count for `ai-memory/quorum-attest/v1`.
pub const QUORUM_ATTEST_V1_ELEMENTS: usize = 7;

/// Borrowed encoder-facing `D10` quorum attestation record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumAttestV1<'a> {
    /// Subject record type (`[1]`, e.g. `"memory"`, `"skill"`).
    pub subject_kind: &'a str,
    /// Subject record id (`[2]`).
    pub subject_id: &'a str,
    /// Closed verifier-kind discriminator (`[3]`).
    pub verifier_kind: VerifierKind,
    /// Optional canonical model family (`[4]`, presence-encoded so `None != ""`).
    pub canonical_model_family: Option<&'a str>,
    /// Advisory algorithm-suite tag (`[5]`).
    pub suite_tag: u64,
    /// RFC3339 timestamp (`[6]`).
    pub created_at: &'a str,
}

/// Owned decoded `D10` quorum attestation record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumAttestRecord {
    /// Subject record type.
    pub subject_kind: String,
    /// Subject record id.
    pub subject_id: String,
    /// Closed verifier-kind discriminator.
    pub verifier_kind: VerifierKind,
    /// Optional canonical model family.
    pub canonical_model_family: Option<String>,
    /// Advisory algorithm-suite tag.
    pub suite_tag: u64,
    /// RFC3339 timestamp.
    pub created_at: String,
}

impl QuorumAttestRecord {
    /// Borrow as [`QuorumAttestV1`] for re-encoding or signature verification.
    #[must_use]
    pub fn as_signable(&self) -> QuorumAttestV1<'_> {
        QuorumAttestV1 {
            subject_kind: &self.subject_kind,
            subject_id: &self.subject_id,
            verifier_kind: self.verifier_kind,
            canonical_model_family: self.canonical_model_family.as_deref(),
            suite_tag: self.suite_tag,
            created_at: &self.created_at,
        }
    }
}

/// Verification errors for `D10` quorum attestations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuorumAttestError {
    /// Advisory `suite_tag` failed cross-check against enrolled [`SuiteId`].
    Suite(SuiteError),
    /// Signature bytes were not exactly 64 bytes.
    MalformedSignature,
    /// Strict Ed25519 signature verification failed.
    SignatureInvalid,
}

impl QuorumAttestError {
    /// Stable machine-readable tag.
    #[must_use]
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Suite(e) => e.tag(),
            Self::MalformedSignature => "quorum_attest_malformed_signature",
            Self::SignatureInvalid => "quorum_attest_signature_invalid",
        }
    }
}

impl From<SuiteError> for QuorumAttestError {
    fn from(e: SuiteError) -> Self {
        Self::Suite(e)
    }
}

impl std::fmt::Display for QuorumAttestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Suite(e) => write!(f, "{e}"),
            other => f.write_str(other.tag()),
        }
    }
}

impl std::error::Error for QuorumAttestError {}

/// Encode a [`QuorumAttestV1`] to canonical CBOR positional-array bytes.
#[must_use]
pub fn canonical_cbor_quorum_attest_v1(r: &QuorumAttestV1<'_>) -> Vec<u8> {
    let family = r.canonical_model_family.map(CborItem::Text);
    let array = CborItem::Array(vec![
        CborItem::Text(QUORUM_ATTEST_V1_DOMAIN),              // [0]
        CborItem::Text(r.subject_kind),                       // [1]
        CborItem::Text(r.subject_id),                         // [2]
        CborItem::Uint(u64::from(r.verifier_kind.as_byte())), // [3]
        presence(family),                                     // [4]
        CborItem::Uint(r.suite_tag),                          // [5]
        CborItem::Text(r.created_at),                         // [6]
    ]);
    debug_assert!(
        matches!(&array, CborItem::Array(v) if v.len() == QUORUM_ATTEST_V1_ELEMENTS),
        "quorum-attest/v1 must encode exactly {QUORUM_ATTEST_V1_ELEMENTS} elements",
    );
    encode(&array)
}

/// Structurally decode a `D10` `quorum-attest/v1` CBOR array.
///
/// # Errors
/// Returns [`EnvelopeDecodeError`] on any profile, domain, type, or trailing-byte violation.
pub fn decode_quorum_attest_v1(bytes: &[u8]) -> Result<QuorumAttestRecord, EnvelopeDecodeError> {
    let mut r = CborReader::new(bytes);
    r.expect_array(QUORUM_ATTEST_V1_ELEMENTS)?;
    r.expect_domain(QUORUM_ATTEST_V1_DOMAIN)?;
    let subject_kind = r.read_text()?;
    let subject_id = r.read_text()?;
    let vk_raw = r.read_uint()?;
    let vk_byte =
        u8::try_from(vk_raw).map_err(|_| EnvelopeDecodeError::UnknownVerifierKind(vk_raw))?;
    let verifier_kind = VerifierKind::from_byte(vk_byte)
        .map_err(|_| EnvelopeDecodeError::UnknownVerifierKind(vk_raw))?;
    let canonical_model_family = r.read_optional_text()?;
    let suite_tag = r.read_uint()?;
    let created_at = r.read_text()?;
    r.finish()?;
    Ok(QuorumAttestRecord {
        subject_kind,
        subject_id,
        verifier_kind,
        canonical_model_family,
        suite_tag,
        created_at,
    })
}

/// Sign a [`QuorumAttestV1`] with an Ed25519 key.
#[must_use]
pub fn sign_quorum_attest_v1(
    signing_key: &SigningKey,
    r: &QuorumAttestV1<'_>,
) -> [u8; ed25519_dalek::SIGNATURE_LENGTH] {
    signing_key
        .sign(&canonical_cbor_quorum_attest_v1(r))
        .to_bytes()
}

/// Verify a `D10` quorum attestation. Cross-checks `r.suite_tag` against
/// `enrolled` FIRST via [`verify_suite_binding`].
///
/// # Errors
/// Returns [`QuorumAttestError`] on suite mismatch, bad length, or invalid signature.
pub fn verify_quorum_attest_v1(
    verifying_key: &VerifyingKey,
    enrolled: SuiteId,
    r: &QuorumAttestV1<'_>,
    signature: &[u8],
) -> Result<(), QuorumAttestError> {
    // Fail closed if caller passes a post-quantum or hybrid enrolled suite
    // to this Ed25519-only verifier (prevents silent suite downgrade).
    verify_suite_binding(SuiteId::Ed25519Sha256, enrolled.tag())?;
    verify_suite_binding(enrolled, r.suite_tag)?;
    let sig_arr: [u8; ed25519_dalek::SIGNATURE_LENGTH] = signature
        .try_into()
        .map_err(|_| QuorumAttestError::MalformedSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify_strict(&canonical_cbor_quorum_attest_v1(r), &sig)
        .map_err(|_| QuorumAttestError::SignatureInvalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_vector_presence_none_vs_empty_and_round_trip() {
        let absent = QuorumAttestV1 {
            subject_kind: "memory",
            subject_id: "m-1",
            verifier_kind: VerifierKind::Human,
            canonical_model_family: None,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            created_at: "2026-12-22T00:00:00Z",
        };
        let empty = QuorumAttestV1 {
            canonical_model_family: Some(""),
            ..absent.clone()
        };
        let with_fam = QuorumAttestV1 {
            verifier_kind: VerifierKind::DistinctModelFamily,
            canonical_model_family: Some("claude"),
            ..absent.clone()
        };

        let enc_absent = canonical_cbor_quorum_attest_v1(&absent);
        let enc_empty = canonical_cbor_quorum_attest_v1(&empty);
        let enc_fam = canonical_cbor_quorum_attest_v1(&with_fam);

        assert_ne!(enc_absent, enc_empty, "None must differ from Some(\"\")");
        assert_eq!(
            hex::encode(&enc_absent),
            concat!(
                "87",
                "781a61692d6d656d6f72792f71756f72756d2d6174746573742f7631",
                "666d656d6f7279",
                "636d2d31",
                "03",
                "8100",
                "00",
                "74323032362d31322d32325430303a30303a30305a"
            )
        );
        assert_eq!(
            decode_quorum_attest_v1(&enc_absent).unwrap().as_signable(),
            absent
        );
        assert_eq!(
            decode_quorum_attest_v1(&enc_empty).unwrap().as_signable(),
            empty
        );
        assert_eq!(
            decode_quorum_attest_v1(&enc_fam).unwrap().as_signable(),
            with_fam
        );
    }

    #[test]
    fn sign_verify_and_fail_closed() {
        let sk = SigningKey::from_bytes(&[0x22; 32]);
        let vk = sk.verifying_key();
        let rec = QuorumAttestV1 {
            subject_kind: "memory",
            subject_id: "m-2",
            verifier_kind: VerifierKind::DistinctModelFamily,
            canonical_model_family: Some("gemini"),
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            created_at: "2026-12-22T00:00:00Z",
        };
        let sig = sign_quorum_attest_v1(&sk, &rec);
        verify_quorum_attest_v1(&vk, SuiteId::Ed25519Sha256, &rec, &sig).unwrap();

        let bad_suite = QuorumAttestV1 {
            suite_tag: 7,
            ..rec.clone()
        };
        assert_eq!(
            verify_quorum_attest_v1(&vk, SuiteId::Ed25519Sha256, &bad_suite, &sig)
                .unwrap_err()
                .tag(),
            "suite_unknown_tag"
        );
        let tampered = QuorumAttestV1 {
            subject_id: "m-3",
            ..rec.clone()
        };
        assert_eq!(
            verify_quorum_attest_v1(&vk, SuiteId::Ed25519Sha256, &tampered, &sig),
            Err(QuorumAttestError::SignatureInvalid)
        );

        for pqc_suite in [SuiteId::MlDsa87, SuiteId::HybridEd25519MlDsa87] {
            let pqc_rec = QuorumAttestV1 {
                suite_tag: pqc_suite.tag(),
                ..rec.clone()
            };
            let ed_sig = sign_quorum_attest_v1(&sk, &pqc_rec);
            assert_eq!(
                verify_quorum_attest_v1(&vk, pqc_suite, &pqc_rec, &ed_sig),
                Err(QuorumAttestError::Suite(SuiteError::TagMismatch {
                    enrolled: SuiteId::Ed25519Sha256.tag(),
                    wire: pqc_suite.tag(),
                })),
                "D10 Ed25519 helper must refuse enrolled suite {pqc_suite:?} even with valid Ed25519 sig"
            );
        }
    }
}
