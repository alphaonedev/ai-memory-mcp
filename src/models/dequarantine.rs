// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 dequarantine-hold metadata constants and predicates lifted from
//! `src/federation/peer_reputation.rs` so `storage` (L3) depends downward on
//! `models` (L0) instead of upward on `federation` (L4).
//!
//! `src/federation/peer_reputation.rs` retains `pub use` compat shims.

use crate::models::Memory;

/// Metadata key written when a row is quarantined for peer reputation (`#6162`).
pub const QUARANTINE_REASON_KEY: &str = "quarantine_reason";

/// Value of [`QUARANTINE_REASON_KEY`] for a peer-reputation quarantine hold (`#6162`).
pub const REASON_PEER_REPUTATION_DEGRADED: &str = "peer_reputation_degraded";

/// Kill-switch disabling automatic dequarantine-on-attest (`#6162`).
pub const ENV_DISABLE_AUTO_DEQUARANTINE: &str = "AI_MEMORY_FED_DISABLE_AUTO_DEQUARANTINE";

pub(crate) fn parse_bool_val(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// `#6162` — whether automatic dequarantine-on-attest is disabled.
#[must_use]
pub fn disable_auto_dequarantine_enabled() -> bool {
    std::env::var(ENV_DISABLE_AUTO_DEQUARANTINE).is_ok_and(|raw| parse_bool_val(&raw))
}

/// Whether `mem` carries a peer-reputation quarantine hold that must NOT be
/// auto-released by `dequarantine_if_verified_unit` (`#6162`).
#[must_use]
pub fn is_peer_reputation_quarantined(mem: &Memory) -> bool {
    mem.metadata
        .get(QUARANTINE_REASON_KEY)
        .and_then(serde_json::Value::as_str)
        == Some(REASON_PEER_REPUTATION_DEGRADED)
}
