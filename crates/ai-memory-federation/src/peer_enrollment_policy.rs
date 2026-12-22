// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Peer-enrollment enforcement policy (`#1789` / `#3033` / `#3201`), moved
//! from `src/handlers/federation_signing_check/verify.rs` (L5) to `federation`
//! (L4) so `peer_posture` never imports upward into `handlers` (`#10749`
//! Batch `3A-3c`). Pure env consts and value-level parsers lifted further to
//! L0 `models::security_floor_flags` (`#10749` Wave 4) and re-exported here.
//!
//! Re-exported verbatim by `crate::handlers::federation_signing_check::verify`.

pub use crate::models::security_floor_flags::{
    ALLOW_UNENROLLED_PEERS_ENV, REQUIRE_PEER_ENROLLMENT_ENV,
};
pub(crate) use crate::models::security_floor_flags::{
    allow_unenrolled_peers_value_enabled, peer_enrollment_value_enabled,
};

/// v0.8.0 #1789 — `true` when peer-enrollment is required (the v0.8
/// **secure default**). UNSET — or any non-falsy value — returns `true`:
/// federation refuses an `X-Peer-Id` without an enrolled Ed25519 key.
/// An explicit falsy value (`0` / `false` / `no` / `off`, case-insensitive,
/// trimmed) returns `false`, reverting to the v0.7.x permissive posture
/// where unenrolled peers are accepted. Honored by both
/// `verify_signature_or_reject` and `verify_get_signature_or_reject`
/// so the `(None, None)` arm fails closed on both surfaces by default.
pub fn require_peer_enrollment_enabled() -> bool {
    if let Some(v) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.fed_require_peer_enrollment)
    {
        return v;
    }
    match std::env::var(REQUIRE_PEER_ENROLLMENT_ENV) {
        Ok(v) => peer_enrollment_value_enabled(&v),
        // UNSET → secure default ON (#1789).
        Err(_) => true,
    }
}

/// v0.8.0 #1789 — companion permissive escape hatch (env #44).
/// Returns `true` when `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS` is truthy
/// (`1` / `true` / `yes` / `on`, case-insensitive, trimmed), `false`
/// otherwise (the default).
pub fn allow_unenrolled_peers_enabled() -> bool {
    if let Some(v) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.fed_allow_unenrolled_peers)
    {
        return v;
    }
    std::env::var(ALLOW_UNENROLLED_PEERS_ENV)
        .map(|v| allow_unenrolled_peers_value_enabled(&v))
        .unwrap_or(false)
}
