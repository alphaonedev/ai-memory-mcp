// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Thin re-export shim for governance hook installers moved to L4b
//! [`crate::hooks::governance_install`].

pub use crate::hooks::governance_install::governance_fail_open_on_error;
#[cfg(test)]
pub(crate) use crate::hooks::governance_install::governance_fail_open_value_enabled;
#[cfg(test)]
pub(crate) use crate::hooks::governance_install::route_or_block_escalated_write;
pub(crate) use crate::hooks::governance_install::{
    ENV_GOVERNANCE_FAIL_OPEN, install_governance_pre_action_hook, install_governance_pre_write_hook,
};
#[cfg(test)]
pub(super) use crate::hooks::governance_install::{
    governance_consultation_refusal_reason, governance_consultation_unavailable,
    governance_consultation_unavailable_inner,
};
