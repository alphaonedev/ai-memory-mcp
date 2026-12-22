// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Reflection-chain walk, Ed25519 edge verification, and report types (L4).
//!
//! Lifted from `src/cli/verify/{chain,report}.rs` so `forensic::bundle` (L4)
//! calls same-layer instead of upward into `cli` (L5). Re-exported from
//! `crate::cli::verify` for backward compatibility.

pub(crate) mod chain;
pub(crate) mod report;

pub use self::chain::build_chain_report_at;
