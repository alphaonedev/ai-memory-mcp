// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `D7` (`CV-B3`, #10806) — canonical CBOR skill-outcome evidence
//! envelope.
//!
//! Zero raw `f64`: `score_delta_fixed` is a signed fixed-point `i64` scaled by
//! [`SCORE_DELTA_SCALE`] (`10_000` = `1.0000` basis-point units).
//!
//! Frozen positional array ([`SKILL_OUTCOME_V1_ELEMENTS`] = 10):
//! ```text
//! [0] "ai-memory/skill-outcome/v1" (Appendix A.5 domain tag)
//! [1] skill_id                     (text)
//! [2] skill_version                (uint)
//! [3] verifier_kind                (uint: 1..=4, fail-closed)
//! [4] pass                         (uint: 0 | 1)
//! [5] metric_ref                   (text)
//! [6] score_delta_fixed            (int i64; fixed-point bps, NO raw f64)
//! [7] model_generation             (text)
//! [8] suite_tag                    (uint; advisory only per §2.4)
//! [9] created_at                   (text; RFC3339)
//! ```

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use ai_memory_core::models::verifier_kind::VerifierKind;

use crate::envelopes::decode::{CborReader, EnvelopeDecodeError};
use crate::identity::cbor_array::{CborItem, SKILL_OUTCOME_V1_DOMAIN, encode};
use crate::identity::suite::{SuiteError, SuiteId, verify_suite_binding};

/// Fixed element count for `ai-memory/skill-outcome/v1`.
pub const SKILL_OUTCOME_V1_ELEMENTS: usize = 10;

/// Fixed-point scale factor for `score_delta_fixed` (`10_000` = `1.0000`).
pub const SCORE_DELTA_SCALE: i64 = 10_000;

/// Borrowed encoder-facing `D7` skill outcome evidence record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillOutcomeV1<'a> {
    /// Target skill row id (`[1]`).
    pub skill_id: &'a str,
    /// 1-indexed skill version (`[2]`).
    pub skill_version: u64,
    /// Closed verifier-kind discriminator (`[3]`).
    pub verifier_kind: VerifierKind,
    /// Outcome pass/fail bit (`[4]`).
    pub pass: bool,
    /// Metric/benchmark identifier (`[5]`).
    pub metric_ref: &'a str,
    /// Fixed-point signed score delta in basis points (`[6]`; NO raw `f64`).
    pub score_delta_fixed: i64,
    /// Model generation tag (`[7]`).
    pub model_generation: &'a str,
    /// Advisory algorithm-suite tag (`[8]`).
    pub suite_tag: u64,
    /// RFC3339 timestamp (`[9]`).
    pub created_at: &'a str,
}

/// Owned decoded `D7` skill outcome evidence record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillOutcomeRecord {
    /// Target skill row id.
    pub skill_id: String,
    /// 1-indexed skill version.
    pub skill_version: u64,
    /// Closed verifier-kind discriminator.
    pub verifier_kind: VerifierKind,
    /// Outcome pass/fail bit.
    pub pass: bool,
    /// Metric/benchmark identifier.
    pub metric_ref: String,
    /// Fixed-point signed score delta in basis points.
    pub score_delta_fixed: i64,
    /// Model generation tag.
    pub model_generation: String,
    /// Advisory algorithm-suite tag.
    pub suite_tag: u64,
    /// RFC3339 timestamp.
    pub created_at: String,
}

impl SkillOutcomeRecord {
    /// Borrow as [`SkillOutcomeV1`] for re-encoding or signature verification.
    #[must_use]
    pub fn as_signable(&self) -> SkillOutcomeV1<'_> {
        SkillOutcomeV1 {
            skill_id: &self.skill_id,
            skill_version: self.skill_version,
            verifier_kind: self.verifier_kind,
            pass: self.pass,
            metric_ref: &self.metric_ref,
            score_delta_fixed: self.score_delta_fixed,
            model_generation: &self.model_generation,
            suite_tag: self.suite_tag,
            created_at: &self.created_at,
        }
    }
}

/// Verification errors for `D7` skill outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkillOutcomeError {
    /// Advisory `suite_tag` failed cross-check against enrolled [`SuiteId`].
    Suite(SuiteError),
    /// Signature bytes were not exactly 64 bytes.
    MalformedSignature,
    /// Strict Ed25519 signature verification failed.
    SignatureInvalid,
}

impl SkillOutcomeError {
    /// Stable machine-readable tag.
    #[must_use]
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Suite(e) => e.tag(),
            Self::MalformedSignature => "skill_outcome_malformed_signature",
            Self::SignatureInvalid => "skill_outcome_signature_invalid",
        }
    }
}

impl From<SuiteError> for SkillOutcomeError {
    fn from(e: SuiteError) -> Self {
        Self::Suite(e)
    }
}

impl std::fmt::Display for SkillOutcomeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Suite(e) => write!(f, "{e}"),
            other => f.write_str(other.tag()),
        }
    }
}

impl std::error::Error for SkillOutcomeError {}

/// Encode a [`SkillOutcomeV1`] to canonical CBOR positional-array bytes.
#[must_use]
pub fn canonical_cbor_skill_outcome_v1(r: &SkillOutcomeV1<'_>) -> Vec<u8> {
    let array = CborItem::Array(vec![
        CborItem::Text(SKILL_OUTCOME_V1_DOMAIN),              // [0]
        CborItem::Text(r.skill_id),                           // [1]
        CborItem::Uint(r.skill_version),                      // [2]
        CborItem::Uint(u64::from(r.verifier_kind.as_byte())), // [3]
        CborItem::Uint(u64::from(r.pass)),                    // [4]
        CborItem::Text(r.metric_ref),                         // [5]
        CborItem::int(r.score_delta_fixed),                   // [6]
        CborItem::Text(r.model_generation),                   // [7]
        CborItem::Uint(r.suite_tag),                          // [8]
        CborItem::Text(r.created_at),                         // [9]
    ]);
    debug_assert!(
        matches!(&array, CborItem::Array(v) if v.len() == SKILL_OUTCOME_V1_ELEMENTS),
        "skill-outcome/v1 must encode exactly {SKILL_OUTCOME_V1_ELEMENTS} elements",
    );
    encode(&array)
}

/// Structurally decode a `D7` `skill-outcome/v1` CBOR array.
///
/// # Errors
/// Returns [`EnvelopeDecodeError`] on any profile, domain, type, or trailing-byte violation.
pub fn decode_skill_outcome_v1(bytes: &[u8]) -> Result<SkillOutcomeRecord, EnvelopeDecodeError> {
    let mut r = CborReader::new(bytes);
    r.expect_array(SKILL_OUTCOME_V1_ELEMENTS)?;
    r.expect_domain(SKILL_OUTCOME_V1_DOMAIN)?;
    let skill_id = r.read_text()?;
    let skill_version = r.read_uint()?;
    let vk_raw = r.read_uint()?;
    let vk_byte =
        u8::try_from(vk_raw).map_err(|_| EnvelopeDecodeError::UnknownVerifierKind(vk_raw))?;
    let verifier_kind = VerifierKind::from_byte(vk_byte)
        .map_err(|_| EnvelopeDecodeError::UnknownVerifierKind(vk_raw))?;
    let pass = r.read_bool()?;
    let metric_ref = r.read_text()?;
    let score_delta_fixed = r.read_i64()?;
    let model_generation = r.read_text()?;
    let suite_tag = r.read_uint()?;
    let created_at = r.read_text()?;
    r.finish()?;
    Ok(SkillOutcomeRecord {
        skill_id,
        skill_version,
        verifier_kind,
        pass,
        metric_ref,
        score_delta_fixed,
        model_generation,
        suite_tag,
        created_at,
    })
}

/// Sign a [`SkillOutcomeV1`] using the Ed25519 signing key.
#[must_use]
pub fn sign_skill_outcome_v1(
    signing_key: &SigningKey,
    r: &SkillOutcomeV1<'_>,
) -> [u8; ed25519_dalek::SIGNATURE_LENGTH] {
    let bytes = canonical_cbor_skill_outcome_v1(r);
    signing_key.sign(&bytes).to_bytes()
}

/// Verify a `D7` outcome signature. Cross-checks `r.suite_tag` against
/// `enrolled` FIRST via [`verify_suite_binding`].
///
/// # Errors
/// Returns [`SkillOutcomeError`] on suite mismatch, bad length, or invalid signature.
pub fn verify_skill_outcome_v1(
    verifying_key: &VerifyingKey,
    enrolled: SuiteId,
    r: &SkillOutcomeV1<'_>,
    signature: &[u8],
) -> Result<(), SkillOutcomeError> {
    // Fail closed if caller passes a post-quantum or hybrid enrolled suite
    // to this Ed25519-only verifier (prevents silent suite downgrade).
    verify_suite_binding(SuiteId::Ed25519Sha256, enrolled.tag())?;
    verify_suite_binding(enrolled, r.suite_tag)?;
    let sig_arr: [u8; ed25519_dalek::SIGNATURE_LENGTH] = signature
        .try_into()
        .map_err(|_| SkillOutcomeError::MalformedSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    let bytes = canonical_cbor_skill_outcome_v1(r);
    verifying_key
        .verify_strict(&bytes, &sig)
        .map_err(|_| SkillOutcomeError::SignatureInvalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> SkillOutcomeV1<'static> {
        SkillOutcomeV1 {
            skill_id: "sk-1",
            skill_version: 2,
            verifier_kind: VerifierKind::DeterministicTool,
            pass: false,
            metric_ref: "bench/recall",
            score_delta_fixed: -250,
            model_generation: "gen-a",
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            created_at: "2026-12-22T00:00:00Z",
        }
    }

    #[test]
    fn golden_vector_and_round_trip() {
        let s = sample();
        let encoded = canonical_cbor_skill_outcome_v1(&s);
        // Pin exact canonical CBOR header + domain + negative fixed-point delta.
        assert_eq!(encoded[0], 0x8a); // 10-element definite array
        assert_eq!(
            &encoded[1..3 + SKILL_OUTCOME_V1_DOMAIN.len()],
            [0x78, 0x1a]
                .iter()
                .chain(SKILL_OUTCOME_V1_DOMAIN.as_bytes())
                .copied()
                .collect::<Vec<_>>()
                .as_slice()
        );
        // Re-encoding twice is byte-identical.
        assert_eq!(encoded, canonical_cbor_skill_outcome_v1(&s));
        // Golden hex pin for the entire canonical preimage.
        assert_eq!(
            hex::encode(&encoded),
            concat!(
                "8a",
                "781a61692d6d656d6f72792f736b696c6c2d6f7574636f6d652f7631",
                "64736b2d31",
                "02",
                "01",
                "00",
                "6c62656e63682f726563616c6c",
                "38f9",
                "6567656e2d61",
                "00",
                "74323032362d31322d32325430303a30303a30305a"
            )
        );
        let decoded = decode_skill_outcome_v1(&encoded).unwrap();
        assert_eq!(decoded.as_signable(), s);
    }

    #[test]
    fn sign_verify_and_suite_binding_fail_closed() {
        let sk = SigningKey::from_bytes(&[0x11; 32]);
        let vk = sk.verifying_key();
        let s = sample();
        let sig = sign_skill_outcome_v1(&sk, &s);
        verify_skill_outcome_v1(&vk, SuiteId::Ed25519Sha256, &s, &sig).unwrap();

        // Unknown suite tag fails BEFORE signature check.
        let mut bad_suite = s.clone();
        bad_suite.suite_tag = 99;
        let err =
            verify_skill_outcome_v1(&vk, SuiteId::Ed25519Sha256, &bad_suite, &sig).unwrap_err();
        assert_eq!(err.tag(), "suite_unknown_tag");

        // Tampered score_delta_fixed fails strict signature check.
        let mut tampered = s.clone();
        tampered.score_delta_fixed = 250;
        assert_eq!(
            verify_skill_outcome_v1(&vk, SuiteId::Ed25519Sha256, &tampered, &sig),
            Err(SkillOutcomeError::SignatureInvalid)
        );
        assert_eq!(
            verify_skill_outcome_v1(&vk, SuiteId::Ed25519Sha256, &s, &[0u8; 3]),
            Err(SkillOutcomeError::MalformedSignature)
        );
    }

    #[test]
    fn decoder_rejects_unknown_verifier_kind_and_trailing_bytes() {
        let mut bytes = canonical_cbor_skill_outcome_v1(&sample());
        bytes.push(0x00);
        assert_eq!(
            decode_skill_outcome_v1(&bytes),
            Err(EnvelopeDecodeError::TrailingBytes)
        );

        let bad_vk = SkillOutcomeV1 {
            verifier_kind: VerifierKind::DistinctModelFamily,
            ..sample()
        };
        let mut raw = canonical_cbor_skill_outcome_v1(&bad_vk);
        // Element [3] is immediately after domain, skill_id ("sk-1"), skill_version (0x02).
        let idx = 1 + 2 + SKILL_OUTCOME_V1_DOMAIN.len() + 1 + 4 + 1;
        assert_eq!(raw[idx], 0x04);
        raw[idx] = 0x09;
        assert_eq!(
            decode_skill_outcome_v1(&raw),
            Err(EnvelopeDecodeError::UnknownVerifierKind(0x09))
        );

        // W1-S4: u64 > 255 must preserve full value (never conflated with 0).
        let big_vk = encode(&CborItem::Array(vec![
            CborItem::Text(SKILL_OUTCOME_V1_DOMAIN),
            CborItem::Text("sk-1"),
            CborItem::Uint(2),
            CborItem::Uint(300),
            CborItem::Uint(0),
            CborItem::Text("bench"),
            CborItem::int(-10),
            CborItem::Text("gen-a"),
            CborItem::Uint(0),
            CborItem::Text("2026-12-22T00:00:00Z"),
        ]));
        assert_eq!(
            decode_skill_outcome_v1(&big_vk),
            Err(EnvelopeDecodeError::UnknownVerifierKind(300))
        );
    }

    #[test]
    fn ed25519_verifier_fails_closed_for_pqc_and_hybrid_enrolled_suites() {
        let sk = SigningKey::from_bytes(&[0x33; 32]);
        let vk = sk.verifying_key();
        for pqc_suite in [SuiteId::MlDsa87, SuiteId::HybridEd25519MlDsa87] {
            let rec = SkillOutcomeV1 {
                suite_tag: pqc_suite.tag(),
                ..sample()
            };
            let ed_sig = sign_skill_outcome_v1(&sk, &rec);
            assert_eq!(
                verify_skill_outcome_v1(&vk, pqc_suite, &rec, &ed_sig),
                Err(SkillOutcomeError::Suite(SuiteError::TagMismatch {
                    enrolled: SuiteId::Ed25519Sha256.tag(),
                    wire: pqc_suite.tag(),
                })),
                "D7 Ed25519 helper must refuse enrolled suite {pqc_suite:?} even with valid Ed25519 sig"
            );
        }
    }
}
