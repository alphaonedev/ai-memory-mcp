// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Peer-enrollment enforcement policy (`#1789` / `#3033` / `#3201`), moved
//! from `src/handlers/federation_signing_check/verify.rs` (L5) to `federation`
//! (L4) so `peer_posture` never imports upward into `handlers` (`#10749`
//! Batch `3A-3c`).
//!
//! Re-exported verbatim by `crate::handlers::federation_signing_check::verify`.

/// Env var gating peer-enrollment enforcement. Hoisted to a named const
/// (v1.0.0 §5.3 cutline ruling) — was a bare literal at the single
/// `std::env::var` call site inside [`require_peer_enrollment_enabled`];
/// `crate::enterprise_federation_posture` reuses this const rather than
/// re-declaring the env-var-name string.
pub(crate) const REQUIRE_PEER_ENROLLMENT_ENV: &str = "AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT";

/// v0.8.0 #1789 — `true` when peer-enrollment is required (the v0.8
/// **secure default**). UNSET — or any non-falsy value — returns `true`:
/// federation refuses an `X-Peer-Id` without an enrolled Ed25519 key.
/// An explicit falsy value (`0` / `false` / `no` / `off`, case-insensitive,
/// trimmed) returns `false`, reverting to the v0.7.x permissive posture
/// where unenrolled peers are accepted. Honored by both
/// `verify_signature_or_reject` and `verify_get_signature_or_reject`
/// so the `(None, None)` arm fails closed on both surfaces by default.
pub(crate) fn require_peer_enrollment_enabled() -> bool {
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

/// Value-level half of [`require_peer_enrollment_enabled`]'s grammar: given
/// an already-resolved value, is peer-enrollment still REQUIRED? Explicit
/// falsy values (`0`/`false`/`no`/`off`, case-INSENSITIVE, trimmed) revert to
/// the v0.7.x permissive posture; everything else — the truthy set and any
/// other non-empty string — keeps the v0.8 secure default ON.
///
/// Split out of [`require_peer_enrollment_enabled`] (#3033) as the ONE
/// grammar SSOT both the live receive gate AND the `asi-hard` KNOBS
/// `meets_floor` predicate for `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT` share,
/// so the boot-refusal floor is decided by the EXACT parse the runtime uses
/// (case-insensitive here — deliberately unlike the case-sensitive
/// [`crate::federation::receive_auth::flag_value_default_on`] siblings).
pub(crate) fn peer_enrollment_value_enabled(v: &str) -> bool {
    let t = v.trim();
    !(t.eq_ignore_ascii_case("0")
        || t.eq_ignore_ascii_case("false")
        || t.eq_ignore_ascii_case("no")
        || t.eq_ignore_ascii_case("off"))
}

/// Env var gating the unenrolled-peer rollout escape hatch (v1.0.0 §5.3
/// cutline ruling B1 fix).
pub(crate) const ALLOW_UNENROLLED_PEERS_ENV: &str = "AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS";

/// v0.8.0 #1789 — companion permissive escape hatch (env #44).
/// Returns `true` when `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS` is truthy
/// (`1` / `true` / `yes` / `on`, case-insensitive, trimmed), `false`
/// otherwise (the default).
pub(crate) fn allow_unenrolled_peers_enabled() -> bool {
    if let Some(v) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.fed_allow_unenrolled_peers)
    {
        return v;
    }
    std::env::var(ALLOW_UNENROLLED_PEERS_ENV)
        .map(|v| allow_unenrolled_peers_value_enabled(&v))
        .unwrap_or(false)
}

/// Value-level half of [`allow_unenrolled_peers_enabled`]. Trimmed `1` /
/// case-insensitive `true`/`yes`/`on` arms the hatch; every other token
/// (including empty) keeps it CLOSED.
#[must_use]
pub(crate) fn allow_unenrolled_peers_value_enabled(v: &str) -> bool {
    let t = v.trim();
    t == "1"
        || t.eq_ignore_ascii_case("true")
        || t.eq_ignore_ascii_case("yes")
        || t.eq_ignore_ascii_case("on")
}
