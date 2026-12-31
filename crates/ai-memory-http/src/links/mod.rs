// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Memory-link and lineage HTTP handlers (`verify_link_handler`, `create_link`,
//! `delete_link`, `get_links`, `get_lineage`, `raise_link_attest_handler`).
//!
//! Wire compatibility preserved via `pub use links::*` in [`super`].

mod create;
mod helpers;
mod mutate;
mod query;
mod resolve;
mod verify;

pub use create::create_link;
pub use mutate::{RaiseLinkAttestHttpRequest, delete_link, raise_link_attest_handler};
pub use query::{LineageQuery, get_lineage, get_links};
pub use resolve::resolve_memory;
pub use verify::{
    VerifyLinkBody, verify_link_handler, verify_require_nonce_flip_notice,
    warn_verify_require_nonce_default_once,
};

#[cfg(test)]
mod cov_links_tests;
#[cfg(test)]
mod lm3_require_nonce_carrier_tests;
