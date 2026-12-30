// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `CV-B6` (#10806) — pure forward-only rollback `v3` eligibility
//! evaluator for empirically gated skill evolution.
//!
//! Single source of truth lives in L3a [`ai_memory_sal::sal_v110`] so both
//! L3b storage crates (`store-sqlite`, `store-postgres`) and L4
//! `ai-memory-engine` share identical logic with zero upward layering edges.

pub use ai_memory_sal::sal_v110::{
    DEFAULT_DELTA_CLAMP_FIXED, DEFAULT_QUARANTINE_COOLDOWN_SECS, MIN_INDEPENDENT_OUTCOMES,
    RollbackDecision, SkillEvolutionTarget, SkillOutcomeSample, SkillRollbackPersistence,
    evaluate_skill_rollback,
};

#[cfg(test)]
mod tests {
    use super::*;
    use ai_memory_core::models::verifier_kind::{QuorumProfile, VerifierKind};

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
            llm_sample(Some("anthropic/claude-opus-4"), b"k1", true, false, -5_000),
            llm_sample(Some("claude-sonnet-4"), b"k1", true, false, -5_000),
            llm_sample(Some("claude-haiku-4"), b"k2", true, false, -5_000),
            llm_sample(None, b"k3", true, false, -5_000),
            llm_sample(Some("gemini-2.5-pro"), b"k4", false, false, -5_000),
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
            llm_sample(Some("claude"), b"k1", true, false, -99_999),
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
