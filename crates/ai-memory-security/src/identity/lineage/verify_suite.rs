// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` (`PQC-P1-3`) — algorithm-agile [`SuiteVerifier`] verification for
//! non-recovery [`LineageRecord`] entries.

use crate::identity::keypair;
use crate::identity::suite::{SuiteVerifier, SuiteVerifyError};

use super::{LineageError, LineageRecord};

/// Enforce that `record.suite_id` matches `expected_tag`, failing closed with
/// [`LineageError::UnsupportedSuite`] on any mismatch (#10521, `PQC-P1-3`).
pub(super) fn ensure_record_suite(
    record: &LineageRecord,
    expected_tag: u64,
) -> Result<(), LineageError> {
    if record.suite_id != expected_tag {
        return Err(LineageError::UnsupportedSuite {
            epoch: record.epoch,
            suite_id: record.suite_id,
        });
    }
    Ok(())
}

/// Verify a non-recovery lineage record through the enrolled `verifier`,
/// enforcing `record.suite_id == verifier.suite_id().tag()` fail-closed.
pub(super) fn verify_record_with_suite_verifier(
    record: &LineageRecord,
    signature: &[u8],
    verifier: &dyn SuiteVerifier,
) -> Result<(), LineageError> {
    ensure_record_suite(record, verifier.suite_id().tag())?;
    let predecessor =
        keypair::decode_public_base64(&record.predecessor_pubkey_b64).map_err(|_| {
            LineageError::SignatureInvalid {
                epoch: record.epoch,
            }
        })?;
    let signing_input = record
        .signing_input()
        .map_err(|_| LineageError::SignatureInvalid {
            epoch: record.epoch,
        })?;
    verifier
        .verify(
            record.suite_id,
            &predecessor.to_bytes(),
            &signing_input,
            signature,
        )
        .map_err(|err| match err {
            SuiteVerifyError::Suite(_) => LineageError::UnsupportedSuite {
                epoch: record.epoch,
                suite_id: record.suite_id,
            },
            SuiteVerifyError::MalformedPublicKey
            | SuiteVerifyError::MalformedSignature
            | SuiteVerifyError::SignatureInvalid => LineageError::SignatureInvalid {
                epoch: record.epoch,
            },
        })
}
