// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 7 (`#10874` / `#1957` / `#1827` / `#3111`): Pure Signed M-of-N
//! Approval Quorum Threshold Gate & Capability/Macaroon Attenuation Kernel.

/// Outcome of the pure M-of-N signed-approval quorum decision gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MofNQuorumOutcome {
    /// Quorum met (`distinct_valid >= threshold`, `threshold >= 1`, `enrolled >= 1`).
    Met {
        /// Number of distinct valid enrolled signers.
        distinct_signers: usize,
        /// Threshold satisfied.
        threshold: usize,
    },
    /// No approver keys are enrolled.
    NoEnrolledApprovers,
    /// No signatures were presented.
    NoSignatures,
    /// Threshold was zero (fail closed — never permit 0-of-N approval).
    InvalidThreshold,
    /// Distinct valid enrolled signers fell below `threshold`.
    ThresholdNotMet {
        /// Distinct valid enrolled signers observed.
        distinct: usize,
        /// Required threshold.
        threshold: usize,
    },
}

/// Pure M-of-N quorum threshold decision gate called directly by
/// `approvals::signed_quorum::verify_quorum_with_verifier`.
///
/// Guarantees:
/// - `enrolled_count == 0` -> `NoEnrolledApprovers`.
/// - `presented_count == 0` -> `NoSignatures`.
/// - `threshold == 0` -> `InvalidThreshold` (fail closed!).
/// - `distinct_valid_enrolled < threshold` -> `ThresholdNotMet`.
/// - `distinct_valid_enrolled >= threshold` -> `Met`.
#[must_use]
pub const fn evaluate_m_of_n_threshold(
    enrolled_count: usize,
    presented_count: usize,
    distinct_valid_enrolled: usize,
    threshold: usize,
) -> MofNQuorumOutcome {
    if enrolled_count == 0 {
        return MofNQuorumOutcome::NoEnrolledApprovers;
    }
    if presented_count == 0 {
        return MofNQuorumOutcome::NoSignatures;
    }
    if threshold == 0 {
        return MofNQuorumOutcome::InvalidThreshold;
    }
    if distinct_valid_enrolled < threshold {
        return MofNQuorumOutcome::ThresholdNotMet {
            distinct: distinct_valid_enrolled,
            threshold,
        };
    }
    MofNQuorumOutcome::Met {
        distinct_signers: distinct_valid_enrolled,
        threshold,
    }
}

/// Coarse base governance decision class entering the capability gate joiner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseDecisionKind {
    /// Already allowed.
    Allow,
    /// Pending human-court approval — the ONLY base decision a verified
    /// capability token may flip to `Allow`.
    Ask,
    /// Explicit operator/rule denial — TERMINAL (`#3111`), NEVER flippable.
    Deny,
    /// Rule-rewritten payload — not flippable to bare `Allow`.
    Modify,
}

/// Pure outcome of `governance::capability::gate::apply_capability_grant`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapGateTransition {
    /// Return base decision untouched (`GrantOutcome::NoOp`).
    NoOp(BaseDecisionKind),
    /// Flip `Ask` -> `Allow` (`GrantOutcome::Granted`).
    GrantFlipToAllow,
    /// Token failed verification; keep base decision (`GrantOutcome::Rejected`).
    RejectKeepBase(BaseDecisionKind),
}

/// Pure capability-gate joiner transition matching `apply_capability_grant` (`#3111`).
///
/// Guarantees:
/// - `BaseDecisionKind::Deny` NEVER transitions to `Allow` (regardless of
///   `enabled`, `mode_is_enforce`, `has_token`, or `token_verified`).
/// - `GrantFlipToAllow` is reachable ONLY when `base == Ask && enabled &&
///   mode_is_enforce && has_token && token_verified`.
#[must_use]
pub const fn evaluate_capability_gate(
    base: BaseDecisionKind,
    enabled: bool,
    mode_is_enforce: bool,
    has_token: bool,
    token_verified: bool,
) -> CapGateTransition {
    if matches!(base, BaseDecisionKind::Allow) || !enabled || !mode_is_enforce || !has_token {
        return CapGateTransition::NoOp(base);
    }
    if !matches!(base, BaseDecisionKind::Ask) {
        return CapGateTransition::NoOp(base);
    }
    if token_verified {
        CapGateTransition::GrantFlipToAllow
    } else {
        CapGateTransition::RejectKeepBase(base)
    }
}

/// Pure macaroon caveat-chain attenuation predicate: appending one new caveat
/// `new_caveat_holds` to an existing chain `existing_chain_holds` is strict
/// logical conjunction (`existing && new`), which can ONLY narrow (never widen)
/// the admitted request set (`attenuate(a, b) => a`).
#[must_use]
pub const fn attenuate_caveat_step(existing_chain_holds: bool, new_caveat_holds: bool) -> bool {
    existing_chain_holds && new_caveat_holds
}

/// Coarse operation-level numeric rank (`None=0 < Read=1 < Write=2 < Admin=3`)
/// verifying that a requested operation fits strictly beneath an issuer/token
/// ceiling (`req_rank <= ceiling_rank`).
#[must_use]
pub const fn op_level_fits_ceiling(req_rank: u8, token_rank: u8, issuer_ceiling_rank: u8) -> bool {
    let effective_ceiling = if token_rank <= issuer_ceiling_rank {
        token_rank
    } else {
        issuer_ceiling_rank
    };
    req_rank <= effective_ceiling
}
