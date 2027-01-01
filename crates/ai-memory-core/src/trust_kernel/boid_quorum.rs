// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 2 (`#10874` / `M-13` `CV-B1`): Pure Boid-Poisoning Anti-Echo Quorum
//! step function & `asi-hard` security-floor byte predicates.

use crate::models::verifier_kind::{QuorumProfile, VerifierKind};

/// Outcome of evaluating a single claim inside [`fold_independent_corroboration`].
///
/// Called directly by `models::verifier_kind::fold_independent_corroboration` so
/// the exact Kani-proved decision function governs live production anti-echo
/// quorum folding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoidClaimDisposition {
    /// Ignored because `verifier_pubkey` is empty, already seen (global Sybil
    /// single-key cap), or same canonical LLM family already counted (anti-echo).
    CollapsedEcho,
    /// `DistinctModelFamily` claim missing/blank `model_family` (weight `0.0`
    /// everywhere).
    MissingFamilyZeroWeight,
    /// Unattested `DistinctModelFamily` claim rejected under `HardEnforced`.
    RejectedUnattested,
    /// Accepted as an independent vote (`+1` effective count, weight `1.0`).
    /// `advisory_unattested` is `true` iff `DistinctModelFamily` was accepted in
    /// `AdvisoryLocalSingleton` without family attestation.
    Accepted {
        /// Whether this accepted vote consumes a canonical model-family slot.
        records_family: bool,
        /// Whether this accepted vote was unattested under advisory mode.
        advisory_unattested: bool,
    },
}

/// Pure single-claim decision rule for `M-13` (`CV-B1`) anti-echo folding.
///
/// Enforces unconditionally:
/// 1. Empty pubkey or duplicate pubkey -> `CollapsedEcho` (1 pubkey = max 1 vote).
/// 2. `DistinctModelFamily` without non-blank family -> `MissingFamilyZeroWeight`.
/// 3. `DistinctModelFamily` with `!family_attested && HardEnforced` -> `RejectedUnattested`.
/// 4. `DistinctModelFamily` whose canonical family was already counted -> `CollapsedEcho`.
/// 5. Otherwise -> `Accepted`.
#[must_use]
pub const fn decide_boid_claim(
    kind: VerifierKind,
    profile: QuorumProfile,
    pubkey_empty: bool,
    pubkey_already_seen: bool,
    has_nonblank_family: bool,
    family_already_seen: bool,
    family_attested: bool,
) -> BoidClaimDisposition {
    if pubkey_empty || pubkey_already_seen {
        return BoidClaimDisposition::CollapsedEcho;
    }
    match kind {
        VerifierKind::DistinctModelFamily => {
            if !has_nonblank_family {
                return BoidClaimDisposition::MissingFamilyZeroWeight;
            }
            if !family_attested && profile.is_hard_enforced() {
                return BoidClaimDisposition::RejectedUnattested;
            }
            if family_already_seen {
                return BoidClaimDisposition::CollapsedEcho;
            }
            BoidClaimDisposition::Accepted {
                records_family: true,
                advisory_unattested: !family_attested,
            }
        }
        VerifierKind::DeterministicTool | VerifierKind::Sensor | VerifierKind::Human => {
            BoidClaimDisposition::Accepted {
                records_family: false,
                advisory_unattested: false,
            }
        }
    }
}

/// Zero-allocation ASCII case-insensitive byte comparator (`a` arbitrary,
/// `lower_literal` lowercase ASCII literal) — used by `security_floor_flags`
/// so Kani can symbolically verify floor-flag parsers without `memcmp`.
#[must_use]
pub const fn eq_ascii_lower(bytes: &[u8], lower_literal: &[u8]) -> bool {
    if bytes.len() != lower_literal.len() {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].to_ascii_lowercase() != lower_literal[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Pure byte-level core for `governance_fail_open_value_enabled` (`#1455`):
/// exact `"1"` or ASCII case-insensitive `"true"` (untrimmed) arms fail-open;
/// every other byte sequence stays fail-closed.
#[must_use]
pub const fn governance_fail_open_bytes(raw: &[u8]) -> bool {
    eq_ascii_lower(raw, b"1") || eq_ascii_lower(raw, b"true")
}

/// Pure byte-level core for `allow_unenrolled_peers_value_enabled` (`#1789`):
/// trimmed exact `"1"` or ASCII case-insensitive `"true"`/`"yes"`/`"on"` arms
/// the hatch; every other byte sequence keeps it closed.
#[must_use]
pub const fn allow_unenrolled_peers_trimmed_bytes(trimmed: &[u8]) -> bool {
    eq_ascii_lower(trimmed, b"1")
        || eq_ascii_lower(trimmed, b"true")
        || eq_ascii_lower(trimmed, b"yes")
        || eq_ascii_lower(trimmed, b"on")
}

/// Pure byte-level core for `peer_enrollment_value_enabled` (`#1789`):
/// trimmed ASCII case-insensitive `"0"`/`"false"`/`"no"`/`"off"` disables;
/// every other byte sequence keeps the secure default ON (`true`).
#[must_use]
pub const fn peer_enrollment_trimmed_bytes(trimmed: &[u8]) -> bool {
    !(eq_ascii_lower(trimmed, b"0")
        || eq_ascii_lower(trimmed, b"false")
        || eq_ascii_lower(trimmed, b"no")
        || eq_ascii_lower(trimmed, b"off"))
}
