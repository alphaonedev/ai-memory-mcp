// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10402 / #10027 — Compatibility re-exports of identity-lineage restore
//! verification and rebind planning (lifted to `crate::store::sal_portability`
//! and `crate::storage::portability_sqlite`).

pub(crate) use crate::storage::portability_sqlite::{
    sqlite_prior_lineage_state, sqlite_stage_and_rebind_lineage,
};
pub(crate) use crate::store::sal_portability::lineage_rebind_pure::plan_verified_lineage_rebind;
pub use crate::store::sal_portability::lineage_rebind_pure::{
    DestinationAgentState, PriorLineage, destination_recovery_gate,
    evaluate_staged_lineage_verdict, rebind_kept, validate_prior_state_for_agent,
};
