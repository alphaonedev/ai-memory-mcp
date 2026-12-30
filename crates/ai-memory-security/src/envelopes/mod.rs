// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `CV-B3` / `CV-B4` (#10765, #10806) — canonical CBOR positional-array
//! wire contracts reusing [`crate::identity::cbor_array::encode`] and
//! [`crate::identity::suite::verify_suite_binding`].
//!
//! # Invariants
//!
//! - Zero external CBOR crate added: every encoder emits definite-length
//!   shortest-form arrays via [`crate::identity::cbor_array::encode`].
//! - Zero raw `f64` in any signed preimage (`D7.score_delta_fixed` is `i64`).
//! - Distinct Appendix A.5 domain tags committed at element `[0]` so envelopes
//!   never cross-verify.
//! - Wire `suite_tag` is verification-ADVISORY only; enrolled [`crate::identity::suite::SuiteId`]
//!   is the sole authority via [`crate::identity::suite::verify_suite_binding`].

pub mod d10_quorum_attest;
pub mod d11_cross_org;
pub mod d12_crypto_erase;
pub mod d7_skill_outcome;
pub mod decode;
