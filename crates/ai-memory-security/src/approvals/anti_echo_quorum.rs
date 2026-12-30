// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `M-13` (`CV-B1`, #10765) — anti-echo quorum verification delegating
//! strictly to L0 [`fold_independent_corroboration`].
//!
//! Enforces:
//! - Closed [`VerifierKind`] (`0x01..=0x04`).
//! - Unconditional global `verifier_pubkey` deduplication across all kinds
//!   and families (single key = max 1 vote).
//! - Unconditional same-`canonical_model_family` collapse to `1`.
//! - Missing/blank `model_family` earns weight `0.0` everywhere.
//! - Hard-on under `asi-hard`/federated; advisory with loud `doctor` notice
//!   on local singleton SQLite.

use std::fmt;

use ai_memory_core::models::verifier_kind::{
    AntiEchoFoldResult, CorroborationClaim, QuorumProfile, fold_independent_corroboration,
};

/// Errors returned by [`verify_anti_echo_quorum`].
#[derive(Debug, Clone, PartialEq)]
pub enum AntiEchoQuorumError {
    /// Threshold must be at least `1`.
    InvalidThreshold,
    /// Effective independent vote count after anti-echo folding fell below `threshold`.
    ThresholdNotMet {
        /// Effective independent vote count.
        effective_count: usize,
        /// Required independent threshold.
        threshold: usize,
        /// Full fold breakdown for telemetry and operator notices.
        fold: AntiEchoFoldResult,
    },
}

impl AntiEchoQuorumError {
    /// Stable machine-readable tag for logs and wire envelopes.
    #[must_use]
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::InvalidThreshold => "anti_echo_invalid_threshold",
            Self::ThresholdNotMet { .. } => "anti_echo_quorum_not_met",
        }
    }
}

impl fmt::Display for AntiEchoQuorumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidThreshold => f.write_str(self.tag()),
            Self::ThresholdNotMet {
                effective_count,
                threshold,
                ..
            } => write!(
                f,
                "{} (effective={effective_count}, threshold={threshold})",
                self.tag()
            ),
        }
    }
}

impl std::error::Error for AntiEchoQuorumError {}

/// Verify that `claims` satisfy an anti-echo independent quorum of `threshold`
/// under `profile` (`M-13`, `CV-B1`).
///
/// # Errors
/// Returns [`AntiEchoQuorumError::InvalidThreshold`] if `threshold == 0`, or
/// [`AntiEchoQuorumError::ThresholdNotMet`] when effective independent votes
/// fall below `threshold`.
pub fn verify_anti_echo_quorum(
    claims: &[CorroborationClaim<'_>],
    threshold: usize,
    profile: QuorumProfile,
) -> Result<AntiEchoFoldResult, AntiEchoQuorumError> {
    if threshold == 0 {
        return Err(AntiEchoQuorumError::InvalidThreshold);
    }
    let fold = fold_independent_corroboration(claims, profile);
    if fold.effective_count < threshold {
        return Err(AntiEchoQuorumError::ThresholdNotMet {
            effective_count: fold.effective_count,
            threshold,
            fold,
        });
    }
    Ok(fold)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_memory_core::models::verifier_kind::VerifierKind;

    #[test]
    fn anti_echo_quorum_rejects_echo_and_cross_kind_single_key() {
        let claims = [
            CorroborationClaim {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: Some("claude-opus-4"),
                verifier_pubkey: b"pk-1",
                family_attested: true,
            },
            CorroborationClaim {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: Some("claude-sonnet-4"),
                verifier_pubkey: b"pk-2",
                family_attested: true,
            },
            CorroborationClaim {
                verifier_kind: VerifierKind::Human,
                model_family: None,
                verifier_pubkey: b"pk-1",
                family_attested: false,
            },
            CorroborationClaim {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: None,
                verifier_pubkey: b"pk-3",
                family_attested: true,
            },
        ];
        let err = verify_anti_echo_quorum(&claims, 2, QuorumProfile::HardEnforced).unwrap_err();
        assert_eq!(err.tag(), "anti_echo_quorum_not_met");
        assert!(err.to_string().contains("anti_echo_quorum_not_met"));

        let err0 = verify_anti_echo_quorum(&claims, 0, QuorumProfile::HardEnforced).unwrap_err();
        assert_eq!(err0.tag(), "anti_echo_invalid_threshold");

        // Adding a truly distinct attested family meets quorum of 2.
        let mut with_second = claims.to_vec();
        with_second.push(CorroborationClaim {
            verifier_kind: VerifierKind::DistinctModelFamily,
            model_family: Some("gemini-2.5-pro"),
            verifier_pubkey: b"pk-4",
            family_attested: true,
        });
        let ok = verify_anti_echo_quorum(&with_second, 2, QuorumProfile::HardEnforced).unwrap();
        assert_eq!(ok.effective_count, 2);
        assert!(!ok.requires_doctor_notice);
    }
}
