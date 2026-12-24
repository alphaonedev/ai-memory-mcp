// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10040 / #10830 (`S3-P0-4`): SQLite re-export facade and local funnel for
//! `row_attestations`.
//!
//! The backend-neutral canonical encoding, table specifications
//! (`FORMAT_VERSION = 2` + `FORMAT_VERSION_V1 = 1` backward compatibility),
//! preimage, signing, and streaming completeness verifier live in
//! [`ai_memory_sal::row_attest`] so `SQLite` and `PostgreSQL` share every byte
//! of the format.

pub mod anchor;
pub mod seal;
pub mod sqlite;

pub use ai_memory_sal::row_attest::stream;
pub use ai_memory_sal::row_attest::{
    AnchorStatus, Attestation, CanonicalRow, Cell, Count, DEFECT_SEAL_HEAD_ROLLED_BACK,
    DEFECT_SEAL_ROLLED_BACK, DOMAIN_TAG, FORMAT_VERSION, FORMAT_VERSION_V1,
    LEASE_RENEW_ATTEST_P95_BUDGET_US, LiveRow, MAX_ATTESTATIONS_PER_10K_RECALLS, NonCanonical, Op,
    Outcome, RECALL_ATTEST_P95_BUDGET_US, RFC3339_UTC_MICROS_FMT, ROW_ATTEST_SCHEMA_VERSION,
    Report, Retention, STORE_ROW_TABLE, TABLES, TABLES_V1, TableSpec, TableVerdict, Ty,
    VERIFY_EXIT_CLEAN, VERIFY_EXIT_DEFECTIVE, VERIFY_EXIT_UNANCHORED, VerifyInput, ZERO_DIGEST,
    acc_add, acc_sub, acc_term, attestation_digest, canonical_json, canonical_ts, encode_key,
    key_id_of, memory_id_of_key, preimage, row_digest, sign, spec_for, tables_for_postgres,
    v1_row_digest_from_v2_cells, v1_spec_for, verify,
};

#[cfg(any(test, feature = "test-support"))]
pub use ai_memory_sal::row_attest::{probe, probe_for_test};

#[cfg(test)]
pub(crate) use ai_memory_sal::row_attest::{TAG_INT, TAG_TEXT, encode_cell, sig_defect};

#[cfg(test)]
mod tests;
