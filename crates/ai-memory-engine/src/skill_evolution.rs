// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `CV-B6` (#10806) — pure forward-only rollback `v3` eligibility
//! evaluator for empirically gated skill evolution.
//!
//! # Ratified `3-0` invariants (`CV-B6` + `M-15`)
//!
//! - **Constitutional protection (`M-15`):** `operator_signed` skills are
//!   NEVER eligible for automatic rollback.
//! - **Quarantine / cooldown:** skills inside an active cooldown window are
//!   skipped until `quarantined_until_epoch_secs` elapses.
//! - **Forward-only append:** rollback clones `v1` into a new row `v3`
//!   (`rollback_of = v1`, `v3.superseded_by = NULL`, `v2.superseded_by = v3`);
//!   `v1` is never mutated.
//! - **Anti-echo independent evidence:** requires `N >= 3` independent `D7`
//!   outcomes (reusing [`ai_memory_core::models::verifier_kind`] collapse rules:
//!   duplicate `(canonical_model_family, verifier_pubkey)` and same-family
//!   echoes collapse to `1`; missing `model_family` earns weight `0.0` /
//!   excluded; unattested families rejected under [`QuorumProfile::HardEnforced`]).
//! - **Clamped fixed-point delta:** every `score_delta_fixed` is clamped to
//!   `[-clamp_abs_fixed, +clamp_abs_fixed]` using integer `i64` arithmetic
//!   (zero raw `f64`).
//! - **Majority-negative trigger:** requires `negative_count * 2 > independent_count`.

use std::collections::BTreeSet;

use ai_memory_core::models::verifier_kind::{
    QuorumProfile, VerifierKind, normalize_optional_model_family,
};

/// Minimum independent anti-echo `D7` outcomes required before rollback (`CV-B6`).
pub const MIN_INDEPENDENT_OUTCOMES: usize = 3;

/// Default per-outcome fixed-point delta clamp (`10_000` bps = `1.0000`).
pub const DEFAULT_DELTA_CLAMP_FIXED: i64 = 10_000;

/// Default quarantine cooldown window in seconds after a rollback (`1 hour`).
pub const DEFAULT_QUARANTINE_COOLDOWN_SECS: u64 = 3_600;

/// Candidate skill state inspected for forward-only rollback eligibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillEvolutionTarget {
    /// Current skill row identifier (e.g. `v2`).
    pub current_skill_id: String,
    /// Predecessor row identifier to clone into `v3` (e.g. `v1`).
    pub rollback_target_id: Option<String>,
    /// `M-15` constitutional lock: `operator_signed` skills are never rolled back.
    pub operator_signed: bool,
    /// Optional active cooldown deadline (Unix epoch seconds).
    pub quarantined_until_epoch_secs: Option<u64>,
}

/// Pure `D7` outcome sample fed to [`evaluate_skill_rollback`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillOutcomeSample {
    /// Closed verifier-kind discriminator (`0x01..=0x04`).
    pub verifier_kind: VerifierKind,
    /// Optional raw model family (normalized via L0 `canonical_model_family`).
    pub model_family: Option<String>,
    /// Verifier public key bytes.
    pub verifier_pubkey: Vec<u8>,
    /// Whether `model_family` is backed by `model_attestations`.
    pub family_attested: bool,
    /// Outcome pass (`true`) or fail (`false`).
    pub pass: bool,
    /// Fixed-point signed score delta in basis points (NO raw `f64`).
    pub score_delta_fixed: i64,
}

/// Outcome of [`evaluate_skill_rollback`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackDecision {
    /// Eligible to append forward-only row `v3` cloning `rollback_of`, setting
    /// `v3.superseded_by = NULL` and `current.superseded_by = v3`.
    EligibleForwardAppend {
        /// Original row (`v1`) cloned verbatim into new `v3`.
        rollback_of: String,
        /// `v3` starts as active lineage head (`superseded_by = NULL`).
        new_row_superseded_by_is_none: bool,
        /// `current` (`v2`) points forward to the new `v3` row.
        prior_row_superseded_by_new: bool,
        /// Effective independent anti-echo outcome count (`>= 3`).
        independent_count: usize,
        /// Number of independent outcomes with `pass == false`.
        negative_count: usize,
        /// Sum of clamped fixed-point deltas (saturating `i64`).
        net_delta_fixed: i64,
        /// Cooldown deadline to stamp on the lineage after appending `v3`.
        quarantine_until_epoch_secs: u64,
    },
    /// `M-15` refusal: `operator_signed` skills are constitutionally protected.
    ProtectedConstitutional,
    /// Lineage is still inside its quarantine/cooldown window.
    InCooldown {
        /// Active cooldown expiration timestamp.
        quarantined_until_epoch_secs: u64,
    },
    /// No predecessor row exists to clone into a forward-only rollback row.
    NoRollbackTarget,
    /// Fewer than `MIN_INDEPENDENT_OUTCOMES` anti-echo independent samples.
    InsufficientIndependentEvidence {
        /// Effective independent count after anti-echo collapse.
        independent_count: usize,
        /// Required threshold (`MIN_INDEPENDENT_OUTCOMES`).
        required: usize,
    },
    /// Independent evidence is not strict majority negative.
    NotMajorityNegative {
        /// Independent failures (`pass == false`).
        negative_count: usize,
        /// Effective independent sample count.
        independent_count: usize,
    },
}

/// Evaluate whether `target` qualifies for a forward-only append rollback `v3`
/// cloning `v1` (`CV-B6`, ratified `3-0`).
///
/// Check order is fail-closed:
/// 1. `M-15`: `operator_signed` -> [`RollbackDecision::ProtectedConstitutional`]
/// 2. Cooldown window -> [`RollbackDecision::InCooldown`]
/// 3. Predecessor exists -> [`RollbackDecision::NoRollbackTarget`]
/// 4. Anti-echo independent sample count `>= 3`
/// 5. Strict majority negative (`negative_count * 2 > independent_count`)
#[must_use]
pub fn evaluate_skill_rollback(
    target: &SkillEvolutionTarget,
    samples: &[SkillOutcomeSample],
    profile: QuorumProfile,
    now_epoch_secs: u64,
    cooldown_secs: u64,
    clamp_abs_fixed: i64,
) -> RollbackDecision {
    if target.operator_signed {
        return RollbackDecision::ProtectedConstitutional;
    }
    if let Some(until) = target.quarantined_until_epoch_secs
        && now_epoch_secs < until
    {
        return RollbackDecision::InCooldown {
            quarantined_until_epoch_secs: until,
        };
    }
    let Some(ref rollback_of) = target.rollback_target_id else {
        return RollbackDecision::NoRollbackTarget;
    };

    let bound = clamp_abs_fixed.saturating_abs();
    let mut seen_family_keys: BTreeSet<(String, Vec<u8>)> = BTreeSet::new();
    let mut seen_families: BTreeSet<String> = BTreeSet::new();
    let mut seen_non_llm: BTreeSet<(VerifierKind, Vec<u8>)> = BTreeSet::new();

    let mut independent_count: usize = 0;
    let mut negative_count: usize = 0;
    let mut net_delta_fixed: i64 = 0;

    for sample in samples {
        if sample.verifier_pubkey.is_empty() {
            continue;
        }
        let counted = match sample.verifier_kind {
            VerifierKind::DistinctModelFamily => {
                let Some(family) = normalize_optional_model_family(sample.model_family.as_deref())
                else {
                    // CV-B1: missing model_family earns weight 0.0 everywhere.
                    continue;
                };
                if profile.is_hard_enforced() && !sample.family_attested {
                    continue;
                }
                let pair = (family.clone(), sample.verifier_pubkey.clone());
                seen_family_keys.insert(pair) && seen_families.insert(family)
            }
            kind @ (VerifierKind::DeterministicTool
            | VerifierKind::Sensor
            | VerifierKind::Human) => seen_non_llm.insert((kind, sample.verifier_pubkey.clone())),
        };
        if !counted {
            continue;
        }
        independent_count += 1;
        if !sample.pass {
            negative_count += 1;
        }
        let clamped = sample.score_delta_fixed.clamp(-bound, bound);
        net_delta_fixed = net_delta_fixed.saturating_add(clamped);
    }

    if independent_count < MIN_INDEPENDENT_OUTCOMES {
        return RollbackDecision::InsufficientIndependentEvidence {
            independent_count,
            required: MIN_INDEPENDENT_OUTCOMES,
        };
    }
    if negative_count * 2 <= independent_count {
        return RollbackDecision::NotMajorityNegative {
            negative_count,
            independent_count,
        };
    }
    RollbackDecision::EligibleForwardAppend {
        rollback_of: rollback_of.clone(),
        new_row_superseded_by_is_none: true,
        prior_row_superseded_by_new: true,
        independent_count,
        negative_count,
        net_delta_fixed,
        quarantine_until_epoch_secs: now_epoch_secs.saturating_add(cooldown_secs),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> SkillEvolutionTarget {
        SkillEvolutionTarget {
            current_skill_id: "sk-v2".to_string(),
            rollback_target_id: Some("sk-v1".to_string()),
            operator_signed: false,
            quarantined_until_epoch_secs: None,
        }
    }

    fn llm_sample(
        family: Option<&str>,
        pk: &[u8],
        attested: bool,
        pass: bool,
        delta: i64,
    ) -> SkillOutcomeSample {
        SkillOutcomeSample {
            verifier_kind: VerifierKind::DistinctModelFamily,
            model_family: family.map(ToOwned::to_owned),
            verifier_pubkey: pk.to_vec(),
            family_attested: attested,
            pass,
            score_delta_fixed: delta,
        }
    }

    #[test]
    fn operator_signed_skills_are_constitutionally_protected_m15() {
        let locked = SkillEvolutionTarget {
            operator_signed: true,
            ..target()
        };
        let samples = [
            llm_sample(Some("claude"), b"k1", true, false, -5_000),
            llm_sample(Some("gemini"), b"k2", true, false, -5_000),
            llm_sample(Some("gpt"), b"k3", true, false, -5_000),
        ];
        assert_eq!(
            evaluate_skill_rollback(
                &locked,
                &samples,
                QuorumProfile::HardEnforced,
                1_000,
                DEFAULT_QUARANTINE_COOLDOWN_SECS,
                DEFAULT_DELTA_CLAMP_FIXED,
            ),
            RollbackDecision::ProtectedConstitutional
        );
    }

    #[test]
    fn cooldown_and_missing_target_fail_closed() {
        let cooling = SkillEvolutionTarget {
            quarantined_until_epoch_secs: Some(5_000),
            ..target()
        };
        assert_eq!(
            evaluate_skill_rollback(
                &cooling,
                &[],
                QuorumProfile::HardEnforced,
                4_999,
                60,
                10_000
            ),
            RollbackDecision::InCooldown {
                quarantined_until_epoch_secs: 5_000
            }
        );

        let fresh = SkillEvolutionTarget {
            rollback_target_id: None,
            ..target()
        };
        assert_eq!(
            evaluate_skill_rollback(&fresh, &[], QuorumProfile::HardEnforced, 1_000, 60, 10_000),
            RollbackDecision::NoRollbackTarget
        );
    }

    #[test]
    fn anti_echo_collapse_and_missing_family_prevent_premature_rollback() {
        let samples = [
            // 3 echoes of the same family collapse to 1.
            llm_sample(Some("anthropic/claude-opus-4"), b"k1", true, false, -5_000),
            llm_sample(Some("claude-sonnet-4"), b"k1", true, false, -5_000),
            llm_sample(Some("claude-haiku-4"), b"k2", true, false, -5_000),
            // Missing family earns 0.0 / excluded.
            llm_sample(None, b"k3", true, false, -5_000),
            // Unattested family rejected under HardEnforced.
            llm_sample(Some("gemini-2.5-pro"), b"k4", false, false, -5_000),
            // Empty pubkey ignored.
            llm_sample(Some("gpt-4o"), b"", true, false, -5_000),
        ];
        assert_eq!(
            evaluate_skill_rollback(
                &target(),
                &samples,
                QuorumProfile::HardEnforced,
                1_000,
                DEFAULT_QUARANTINE_COOLDOWN_SECS,
                DEFAULT_DELTA_CLAMP_FIXED,
            ),
            RollbackDecision::InsufficientIndependentEvidence {
                independent_count: 1,
                required: 3,
            }
        );
    }

    #[test]
    fn majority_negative_triggers_forward_append_with_clamped_fixed_point_delta() {
        let samples = [
            llm_sample(Some("claude"), b"k1", true, false, -99_999), // clamped to -10_000
            llm_sample(Some("gemini"), b"k2", true, false, -2_500),
            SkillOutcomeSample {
                verifier_kind: VerifierKind::DeterministicTool,
                model_family: None,
                verifier_pubkey: b"tool-1".to_vec(),
                family_attested: false,
                pass: true,
                score_delta_fixed: 1_000,
            },
        ];
        let decision = evaluate_skill_rollback(
            &target(),
            &samples,
            QuorumProfile::HardEnforced,
            1_000,
            3_600,
            10_000,
        );
        assert_eq!(
            decision,
            RollbackDecision::EligibleForwardAppend {
                rollback_of: "sk-v1".to_string(),
                new_row_superseded_by_is_none: true,
                prior_row_superseded_by_new: true,
                independent_count: 3,
                negative_count: 2,
                net_delta_fixed: -11_500,
                quarantine_until_epoch_secs: 4_600,
            }
        );

        // 2 passes vs 1 fail is NOT majority negative.
        let mostly_pass = [
            llm_sample(Some("claude"), b"k1", true, true, 500),
            llm_sample(Some("gemini"), b"k2", true, true, 500),
            llm_sample(Some("gpt"), b"k3", true, false, -500),
        ];
        assert_eq!(
            evaluate_skill_rollback(
                &target(),
                &mostly_pass,
                QuorumProfile::HardEnforced,
                1_000,
                3_600,
                10_000,
            ),
            RollbackDecision::NotMajorityNegative {
                negative_count: 1,
                independent_count: 3,
            }
        );
    }
}
