// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `M-14` / `D12` (`CV-B4`, #10765) — federated crypto-erase receipt
//! verification and outbox disposition classifier.
//!
//! Ensures an unresolved `erasure_outbox` entry is NEVER silently marked
//! resolved on a missing, wrong-suite, wrong-Merkle, `key_destroyed = false`,
//! or forged peer receipt. Accepted receipts emit the canonical audit event
//! type [`EVENT_CRYPTO_ERASE_RECEIPT`].

use ai_memory_security::envelopes::d12_crypto_erase::{
    CryptoEraseReceiptV1, ERASE_MERKLE_ROOT_LEN, verify_crypto_erase_receipt_v1,
};
use ai_memory_security::identity::suite::SuiteId;

/// Canonical `signed_events` type emitted when a `D12` receipt verifies.
pub const EVENT_CRYPTO_ERASE_RECEIPT: &str = "substrate.crypto_erase_receipt";

/// Disposition of a federated `erasure_outbox` entry after `D12` check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum D12ReceiptDisposition {
    /// Receipt verified strictly (suite + 32-byte Merkle root + `key_destroyed`
    /// + Ed25519 signature). Outbox row may transition to resolved and emit
    /// [`EVENT_CRYPTO_ERASE_RECEIPT`].
    Verified {
        /// Audit event type to record.
        audit_event_type: &'static str,
        /// Verified receipt id.
        receipt_id: String,
        /// Verified outbox row id.
        outbox_id: String,
        /// Attesting peer id.
        peer_id: String,
    },
    /// Receipt missing or failed verification — outbox row MUST remain in
    /// `pending_receipt` (never silently cleared).
    PendingUnresolved {
        /// Stable machine-readable refusal tag.
        reason_tag: &'static str,
        /// Outbox row id kept pending.
        outbox_id: String,
    },
}

/// Verify and classify a peer-signed `D12` crypto-erase receipt (`M-14`).
#[must_use]
pub fn verify_and_classify_d12_receipt(
    enrolled_suite: SuiteId,
    peer_pubkey: &[u8],
    receipt: &CryptoEraseReceiptV1<'_>,
    expected_merkle_root: &[u8; ERASE_MERKLE_ROOT_LEN],
    signature: &[u8],
) -> D12ReceiptDisposition {
    match verify_crypto_erase_receipt_v1(
        enrolled_suite,
        peer_pubkey,
        receipt,
        expected_merkle_root,
        signature,
    ) {
        Ok(()) => D12ReceiptDisposition::Verified {
            audit_event_type: EVENT_CRYPTO_ERASE_RECEIPT,
            receipt_id: receipt.receipt_id.to_string(),
            outbox_id: receipt.outbox_id.to_string(),
            peer_id: receipt.peer_id.to_string(),
        },
        Err(err) => D12ReceiptDisposition::PendingUnresolved {
            reason_tag: err.tag(),
            outbox_id: receipt.outbox_id.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_memory_security::envelopes::d12_crypto_erase::sign_crypto_erase_receipt_v1;
    use ed25519_dalek::SigningKey;

    #[test]
    fn valid_d12_verifies_and_invalid_stays_pending_unresolved() {
        let sk = SigningKey::from_bytes(&[0x55; 32]);
        let pk = sk.verifying_key().to_bytes();
        let root = [0x99u8; 32];
        let rec = CryptoEraseReceiptV1 {
            receipt_id: "r-1",
            outbox_id: "ob-1",
            peer_id: "peer-a",
            erased_count: 3,
            cold_merkle_root: &root,
            key_destroyed: true,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            recorded_at: "2026-12-22T00:00:00Z",
        };
        let sig = sign_crypto_erase_receipt_v1(&sk, &rec);
        assert_eq!(
            verify_and_classify_d12_receipt(SuiteId::Ed25519Sha256, &pk, &rec, &root, &sig),
            D12ReceiptDisposition::Verified {
                audit_event_type: EVENT_CRYPTO_ERASE_RECEIPT,
                receipt_id: "r-1".to_string(),
                outbox_id: "ob-1".to_string(),
                peer_id: "peer-a".to_string(),
            }
        );

        let forged = [0u8; 64];
        assert_eq!(
            verify_and_classify_d12_receipt(SuiteId::Ed25519Sha256, &pk, &rec, &root, &forged),
            D12ReceiptDisposition::PendingUnresolved {
                reason_tag: "crypto_erase_signature_invalid",
                outbox_id: "ob-1".to_string(),
            }
        );

        let not_destroyed = CryptoEraseReceiptV1 {
            key_destroyed: false,
            ..rec
        };
        let sig_nd = sign_crypto_erase_receipt_v1(&sk, &not_destroyed);
        assert_eq!(
            verify_and_classify_d12_receipt(
                SuiteId::Ed25519Sha256,
                &pk,
                &not_destroyed,
                &root,
                &sig_nd
            ),
            D12ReceiptDisposition::PendingUnresolved {
                reason_tag: "crypto_erase_key_not_destroyed",
                outbox_id: "ob-1".to_string(),
            }
        );
    }
}
