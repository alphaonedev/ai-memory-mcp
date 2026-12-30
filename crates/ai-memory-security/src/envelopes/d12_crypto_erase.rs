// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `D12` (`CV-B4`, #10765) — peer-signed crypto-erase receipt canonical
//! CBOR envelope.
//!
//! Security invariants:
//! - Reuses [`crate::identity::cbor_array::encode`] with Appendix A.5 domain tag
//!   [`CRYPTO_ERASE_RECEIPT_V1_DOMAIN`].
//! - Carries `suite_tag` (advisory-only; enrolled [`SuiteId`] is sole authority
//!   via [`verify_suite_binding`]).
//! - Binds BOTH the full 32-byte `cold_merkle_root` AND `key_destroyed == true`
//!   (verifier fails closed if `key_destroyed` is `false` or the Merkle root is
//!   missing/wrong-length/mismatched).
//! - Length-prefixed PQC-ready peer pubkey/signature slices.
//!
//! Frozen positional array ([`CRYPTO_ERASE_RECEIPT_V1_ELEMENTS`] = 9):
//! ```text
//! [0] "ai-memory/crypto-erase-receipt/v1" (Appendix A.5 domain tag)
//! [1] receipt_id                          (text)
//! [2] outbox_id                           (text)
//! [3] peer_id                             (text)
//! [4] erased_count                        (uint)
//! [5] cold_merkle_root                    (bytes, 32 bytes BLAKE3)
//! [6] key_destroyed                       (uint: 0 | 1)
//! [7] suite_tag                           (uint; advisory only per §2.4)
//! [8] recorded_at                         (text; RFC3339)
//! ```

use ed25519_dalek::{Signer, SigningKey};

use crate::envelopes::decode::{CborReader, EnvelopeDecodeError};
use crate::identity::cbor_array::{CRYPTO_ERASE_RECEIPT_V1_DOMAIN, CborItem, encode};
use crate::identity::suite::{
    SuiteError, SuiteId, SuiteVerifyError, verifier_for_suite, verify_suite_binding,
};

/// Fixed element count for `ai-memory/crypto-erase-receipt/v1`.
pub const CRYPTO_ERASE_RECEIPT_V1_ELEMENTS: usize = 9;

/// Expected byte length of the `cold_merkle_root` commitment.
pub const ERASE_MERKLE_ROOT_LEN: usize = 32;

/// Borrowed encoder-facing `D12` crypto-erase receipt record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoEraseReceiptV1<'a> {
    /// Receipt identifier (`[1]`).
    pub receipt_id: &'a str,
    /// Originating `erasure_outbox` row id (`[2]`).
    pub outbox_id: &'a str,
    /// Attesting peer identifier (`[3]`).
    pub peer_id: &'a str,
    /// Count of records erased on the peer (`[4]`).
    pub erased_count: u64,
    /// Full 32-byte cold-tier Merkle root binding (`[5]`).
    pub cold_merkle_root: &'a [u8],
    /// Whether the peer attests key destruction (`[6]`).
    pub key_destroyed: bool,
    /// Advisory algorithm-suite tag (`[7]`).
    pub suite_tag: u64,
    /// RFC3339 timestamp (`[8]`).
    pub recorded_at: &'a str,
}

/// Owned decoded `D12` crypto-erase receipt record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoEraseReceiptRecord {
    /// Receipt identifier.
    pub receipt_id: String,
    /// Originating `erasure_outbox` row id.
    pub outbox_id: String,
    /// Attesting peer identifier.
    pub peer_id: String,
    /// Count of records erased on the peer.
    pub erased_count: u64,
    /// Full cold-tier Merkle root bytes.
    pub cold_merkle_root: Vec<u8>,
    /// Whether the peer attests key destruction.
    pub key_destroyed: bool,
    /// Advisory algorithm-suite tag.
    pub suite_tag: u64,
    /// RFC3339 timestamp.
    pub recorded_at: String,
}

impl CryptoEraseReceiptRecord {
    /// Borrow as [`CryptoEraseReceiptV1`] for re-encoding or verification.
    #[must_use]
    pub fn as_signable(&self) -> CryptoEraseReceiptV1<'_> {
        CryptoEraseReceiptV1 {
            receipt_id: &self.receipt_id,
            outbox_id: &self.outbox_id,
            peer_id: &self.peer_id,
            erased_count: self.erased_count,
            cold_merkle_root: &self.cold_merkle_root,
            key_destroyed: self.key_destroyed,
            suite_tag: self.suite_tag,
            recorded_at: &self.recorded_at,
        }
    }
}

/// Verification errors for `D12` crypto-erase receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoEraseReceiptError {
    /// Advisory `suite_tag` failed cross-check against enrolled [`SuiteId`].
    Suite(SuiteError),
    /// `cold_merkle_root` was not 32 bytes.
    InvalidMerkleRootLen,
    /// `cold_merkle_root` did not match the expected root commitment.
    MerkleRootMismatch,
    /// Peer did not assert `key_destroyed == true`.
    KeyNotDestroyed,
    /// Peer public key bytes invalid for the enrolled suite.
    MalformedPublicKey,
    /// Peer signature bytes invalid for the enrolled suite.
    MalformedSignature,
    /// Strict signature verification failed.
    SignatureInvalid,
}

impl CryptoEraseReceiptError {
    /// Stable machine-readable tag.
    #[must_use]
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Suite(e) => e.tag(),
            Self::InvalidMerkleRootLen => "crypto_erase_invalid_merkle_root_len",
            Self::MerkleRootMismatch => "crypto_erase_merkle_root_mismatch",
            Self::KeyNotDestroyed => "crypto_erase_key_not_destroyed",
            Self::MalformedPublicKey => "crypto_erase_malformed_pubkey",
            Self::MalformedSignature => "crypto_erase_malformed_signature",
            Self::SignatureInvalid => "crypto_erase_signature_invalid",
        }
    }
}

impl From<SuiteError> for CryptoEraseReceiptError {
    fn from(e: SuiteError) -> Self {
        Self::Suite(e)
    }
}

impl std::fmt::Display for CryptoEraseReceiptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Suite(e) => write!(f, "{e}"),
            other => f.write_str(other.tag()),
        }
    }
}

impl std::error::Error for CryptoEraseReceiptError {}

/// Encode a [`CryptoEraseReceiptV1`] to canonical CBOR positional-array bytes.
#[must_use]
pub fn canonical_cbor_crypto_erase_receipt_v1(r: &CryptoEraseReceiptV1<'_>) -> Vec<u8> {
    let array = CborItem::Array(vec![
        CborItem::Text(CRYPTO_ERASE_RECEIPT_V1_DOMAIN), // [0]
        CborItem::Text(r.receipt_id),                   // [1]
        CborItem::Text(r.outbox_id),                    // [2]
        CborItem::Text(r.peer_id),                      // [3]
        CborItem::Uint(r.erased_count),                 // [4]
        CborItem::Bytes(r.cold_merkle_root),            // [5]
        CborItem::Uint(u64::from(r.key_destroyed)),     // [6]
        CborItem::Uint(r.suite_tag),                    // [7]
        CborItem::Text(r.recorded_at),                  // [8]
    ]);
    debug_assert!(
        matches!(&array, CborItem::Array(v) if v.len() == CRYPTO_ERASE_RECEIPT_V1_ELEMENTS),
        "crypto-erase-receipt/v1 must encode exactly {CRYPTO_ERASE_RECEIPT_V1_ELEMENTS} elements",
    );
    encode(&array)
}

/// Structurally decode a `D12` `crypto-erase-receipt/v1` CBOR array.
///
/// # Errors
/// Returns [`EnvelopeDecodeError`] on any profile, domain, type, or trailing-byte violation.
pub fn decode_crypto_erase_receipt_v1(
    bytes: &[u8],
) -> Result<CryptoEraseReceiptRecord, EnvelopeDecodeError> {
    let mut r = CborReader::new(bytes);
    r.expect_array(CRYPTO_ERASE_RECEIPT_V1_ELEMENTS)?;
    r.expect_domain(CRYPTO_ERASE_RECEIPT_V1_DOMAIN)?;
    let receipt_id = r.read_text()?;
    let outbox_id = r.read_text()?;
    let peer_id = r.read_text()?;
    let erased_count = r.read_uint()?;
    let cold_merkle_root = r.read_bytes()?;
    let key_destroyed = r.read_bool()?;
    let suite_tag = r.read_uint()?;
    let recorded_at = r.read_text()?;
    r.finish()?;
    Ok(CryptoEraseReceiptRecord {
        receipt_id,
        outbox_id,
        peer_id,
        erased_count,
        cold_merkle_root,
        key_destroyed,
        suite_tag,
        recorded_at,
    })
}

/// Sign a [`CryptoEraseReceiptV1`] using the peer's Ed25519 signing key.
#[must_use]
pub fn sign_crypto_erase_receipt_v1(
    signing_key: &SigningKey,
    r: &CryptoEraseReceiptV1<'_>,
) -> [u8; ed25519_dalek::SIGNATURE_LENGTH] {
    signing_key
        .sign(&canonical_cbor_crypto_erase_receipt_v1(r))
        .to_bytes()
}

/// Verify a `D12` crypto-erase receipt with full Merkle root and
/// `key_destroyed` binding (`CV-B4`, ratified `3-0`).
///
/// # Errors
/// Returns [`CryptoEraseReceiptError`] if suite binding fails, Merkle root is
/// invalid or mismatched, `key_destroyed` is `false`, or signature is invalid.
pub fn verify_crypto_erase_receipt_v1(
    enrolled_suite: SuiteId,
    peer_pubkey: &[u8],
    r: &CryptoEraseReceiptV1<'_>,
    expected_merkle_root: &[u8; ERASE_MERKLE_ROOT_LEN],
    signature: &[u8],
) -> Result<(), CryptoEraseReceiptError> {
    verify_suite_binding(enrolled_suite, r.suite_tag)?;
    let actual_root: [u8; ERASE_MERKLE_ROOT_LEN] = r
        .cold_merkle_root
        .try_into()
        .map_err(|_| CryptoEraseReceiptError::InvalidMerkleRootLen)?;
    if blake3::Hash::from(actual_root) != blake3::Hash::from(*expected_merkle_root) {
        return Err(CryptoEraseReceiptError::MerkleRootMismatch);
    }
    if !r.key_destroyed {
        return Err(CryptoEraseReceiptError::KeyNotDestroyed);
    }
    verifier_for_suite(enrolled_suite)
        .verify(
            r.suite_tag,
            peer_pubkey,
            &canonical_cbor_crypto_erase_receipt_v1(r),
            signature,
        )
        .map_err(|err| match err {
            SuiteVerifyError::Suite(e) => CryptoEraseReceiptError::Suite(e),
            SuiteVerifyError::MalformedPublicKey => CryptoEraseReceiptError::MalformedPublicKey,
            SuiteVerifyError::MalformedSignature => CryptoEraseReceiptError::MalformedSignature,
            SuiteVerifyError::SignatureInvalid => CryptoEraseReceiptError::SignatureInvalid,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: [u8; 32] = [0xab; 32];

    fn sample() -> CryptoEraseReceiptV1<'static> {
        CryptoEraseReceiptV1 {
            receipt_id: "rcpt-1",
            outbox_id: "obx-1",
            peer_id: "peer-1",
            erased_count: 5,
            cold_merkle_root: &ROOT,
            key_destroyed: true,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            recorded_at: "2026-12-22T00:00:00Z",
        }
    }

    #[test]
    fn golden_vector_and_round_trip() {
        let s = sample();
        let enc = canonical_cbor_crypto_erase_receipt_v1(&s);
        assert_eq!(
            hex::encode(&enc),
            concat!(
                "89",
                "782161692d6d656d6f72792f63727970746f2d65726173652d726563656970742f7631",
                "66726370742d31",
                "656f62782d31",
                "66706565722d31",
                "05",
                "5820",
                "abababababababababababababababababababababababababababababababab",
                "01",
                "00",
                "74323032362d31322d32325430303a30303a30305a"
            )
        );
        assert_eq!(
            decode_crypto_erase_receipt_v1(&enc).unwrap().as_signable(),
            s
        );
    }

    #[test]
    fn enforces_merkle_key_destroyed_suite_and_signature() {
        let sk = SigningKey::from_bytes(&[0x44; 32]);
        let pk = sk.verifying_key().to_bytes();
        let s = sample();
        let sig = sign_crypto_erase_receipt_v1(&sk, &s);

        verify_crypto_erase_receipt_v1(SuiteId::Ed25519Sha256, &pk, &s, &ROOT, &sig).unwrap();

        // Missing/false key_destroyed fails closed even with valid signature.
        let not_destroyed = CryptoEraseReceiptV1 {
            key_destroyed: false,
            ..s.clone()
        };
        let sig_nd = sign_crypto_erase_receipt_v1(&sk, &not_destroyed);
        assert_eq!(
            verify_crypto_erase_receipt_v1(
                SuiteId::Ed25519Sha256,
                &pk,
                &not_destroyed,
                &ROOT,
                &sig_nd
            ),
            Err(CryptoEraseReceiptError::KeyNotDestroyed)
        );

        // Wrong Merkle root length or mismatch fails closed.
        let short_root = CryptoEraseReceiptV1 {
            cold_merkle_root: &[0xab; 16],
            ..s.clone()
        };
        assert_eq!(
            verify_crypto_erase_receipt_v1(SuiteId::Ed25519Sha256, &pk, &short_root, &ROOT, &sig),
            Err(CryptoEraseReceiptError::InvalidMerkleRootLen)
        );
        let wrong_expected = [0xcd; 32];
        assert_eq!(
            verify_crypto_erase_receipt_v1(SuiteId::Ed25519Sha256, &pk, &s, &wrong_expected, &sig),
            Err(CryptoEraseReceiptError::MerkleRootMismatch)
        );

        // Bad suite tag fails BEFORE signature check.
        let bad_suite = CryptoEraseReceiptV1 {
            suite_tag: 123,
            ..s.clone()
        };
        assert_eq!(
            verify_crypto_erase_receipt_v1(SuiteId::Ed25519Sha256, &pk, &bad_suite, &ROOT, &sig)
                .unwrap_err()
                .tag(),
            "suite_unknown_tag"
        );

        // Tampered erased_count fails signature check.
        let tampered = CryptoEraseReceiptV1 {
            erased_count: 6,
            ..s
        };
        assert_eq!(
            verify_crypto_erase_receipt_v1(SuiteId::Ed25519Sha256, &pk, &tampered, &ROOT, &sig),
            Err(CryptoEraseReceiptError::SignatureInvalid)
        );
    }

    #[test]
    fn verifies_mldsa87_and_hybrid_erase_receipts_and_rejects_tamper() {
        use crate::identity::mldsa87::{MlDsa87Keypair, hybrid_sign};

        // 1. Pure FIPS 204 ML-DSA-87 receipt.
        let pq = MlDsa87Keypair::from_seed("peer-pq-erase", &[0x71; 32]).expect("pq");
        let rec_pq = CryptoEraseReceiptV1 {
            suite_tag: SuiteId::MlDsa87.tag(),
            ..sample()
        };
        let pre_pq = canonical_cbor_crypto_erase_receipt_v1(&rec_pq);
        let sig_pq = pq.sign(&pre_pq).expect("sign pq");
        verify_crypto_erase_receipt_v1(
            SuiteId::MlDsa87,
            pq.public_bytes(),
            &rec_pq,
            &ROOT,
            &sig_pq,
        )
        .expect("valid ML-DSA-87 crypto-erase receipt must verify");

        let mut bad_sig_pq = sig_pq.clone();
        bad_sig_pq[0] ^= 0xff;
        assert_eq!(
            verify_crypto_erase_receipt_v1(
                SuiteId::MlDsa87,
                pq.public_bytes(),
                &rec_pq,
                &ROOT,
                &bad_sig_pq,
            ),
            Err(CryptoEraseReceiptError::SignatureInvalid)
        );

        // 2. Hybrid Ed25519 + ML-DSA-87 receipt.
        let ed = SigningKey::from_bytes(&[0x72; 32]);
        let mut hyb_pk = ed.verifying_key().to_bytes().to_vec();
        hyb_pk.extend_from_slice(pq.public_bytes());
        let rec_hyb = CryptoEraseReceiptV1 {
            suite_tag: SuiteId::HybridEd25519MlDsa87.tag(),
            ..sample()
        };
        let pre_hyb = canonical_cbor_crypto_erase_receipt_v1(&rec_hyb);
        let sig_hyb = hybrid_sign(&ed, &pq, &pre_hyb).expect("hybrid sign");
        verify_crypto_erase_receipt_v1(
            SuiteId::HybridEd25519MlDsa87,
            &hyb_pk,
            &rec_hyb,
            &ROOT,
            &sig_hyb,
        )
        .expect("valid Hybrid Ed25519+ML-DSA-87 crypto-erase receipt must verify");

        // Tamper Ed25519 half -> fails closed.
        let mut bad_ed = sig_hyb.clone();
        bad_ed[0] ^= 0x01;
        assert_eq!(
            verify_crypto_erase_receipt_v1(
                SuiteId::HybridEd25519MlDsa87,
                &hyb_pk,
                &rec_hyb,
                &ROOT,
                &bad_ed,
            ),
            Err(CryptoEraseReceiptError::SignatureInvalid)
        );

        // Tamper ML-DSA-87 half -> fails closed.
        let mut bad_pq = sig_hyb.clone();
        let last = bad_pq.len() - 1;
        bad_pq[last] ^= 0x01;
        assert_eq!(
            verify_crypto_erase_receipt_v1(
                SuiteId::HybridEd25519MlDsa87,
                &hyb_pk,
                &rec_hyb,
                &ROOT,
                &bad_pq,
            ),
            Err(CryptoEraseReceiptError::SignatureInvalid)
        );
    }
}
