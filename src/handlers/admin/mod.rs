// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Admin HTTP handlers — agent registration, quota, stats, gc, export,
//! import, and the parity `tools/list` mirror.
//!
//! Wire compatibility preserved via `pub use admin::*` in [`super`].

mod agents;
mod export;
mod import;
mod ops;

#[cfg(test)]
mod g28_export_screen_tests;
#[cfg(test)]
mod pubkey_bind_audit_tests;

pub use agents::{
    BIND_AGENT_PUBKEY_ACTION, bind_agent_pubkey, bind_agent_pubkey_challenge, list_agents,
    register_agent,
};
pub use export::{ExportQuery, export_memories};
pub use import::{ImportBody, import_memories};
pub use ops::{QuotaStatusBody, get_stats, quota_status_handler, run_gc, tools_list};
