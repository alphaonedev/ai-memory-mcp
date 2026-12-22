// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `CV-B2` / `CV-B5` / `CV-B6` (#10765, #10806) — backend-neutral L3a
//! SAL contracts, `#10040` payload attestation-fold helper, and pure
//! forward-only skill-rollback eligibility evaluator.
//!
//! Zero concrete SQLite/PostgreSQL dependencies and zero upward edges:
//! consumed by both `ai-memory-store-sqlite` and `ai-memory-store-postgres`,
//! and re-exported by `ai-memory-engine::skill_evolution`.

use std::collections::BTreeSet;

use ai_memory_core::models::payload_encoding::{
    MemoryPayload, PAYLOAD_DIGEST_LEN, PayloadEncoding, PayloadError,
    payload_attestation_fold_bytes,
};
use ai_memory_core::models::sovereign_class::ClassificationLevel;
use ai_memory_core::models::verifier_kind::{
    QuorumProfile, VerifierKind, normalize_optional_model_family,
};

/// Minimum independent anti-echo `D7` outcomes required before rollback (`CV-B6`).
pub const MIN_INDEPENDENT_OUTCOMES: usize = 3;

/// Default per-outcome fixed-point delta clamp (`10_000` bps = `1.0000`).
pub const DEFAULT_DELTA_CLAMP_FIXED: i64 = 10_000;

/// Default quarantine cooldown window in seconds after a rollback (`1 hour`).
pub const DEFAULT_QUARANTINE_COOLDOWN_SECS: u64 = 3_600;

/// Column name constants shared across SQLite and PostgreSQL `v110` paths.
pub const COL_PAYLOAD_ENCODING: &str = "payload_encoding";
pub const COL_PAYLOAD_BLAKE3_DIGEST: &str = "payload_blake3_digest";
pub const COL_SOVEREIGN_CLASS: &str = "sovereign_class";
pub const COL_VERIFIER_KIND: &str = "verifier_kind";
pub const COL_VERIFIER_MODEL_FAMILY: &str = "verifier_model_family";
pub const COL_ROLLBACK_OF: &str = "rollback_of";
pub const COL_OPERATOR_SIGNED: &str = "operator_signed";
pub const COL_QUARANTINED_UNTIL: &str = "quarantined_until";

/// Closed-vocabulary error codes, messages, and wire keys shared by HTTP and MCP `v110` surfaces.
pub const ERR_INVALID_MEMORY_ID: &str = "invalid_memory_id";
pub const MSG_INVALID_MEMORY_ID: &str = "invalid memory id";
pub const ERR_INVALID_BYTES_HEX: &str = "invalid_bytes_hex";
pub const ERR_MISSING_BYTES_HEX: &str = "missing_bytes_hex";
pub const ERR_INVALID_SIGNATURE_HEX: &str = "invalid_signature_hex";
pub const ERR_INVALID_VERIFIER_KIND: &str = "invalid_verifier_kind";
pub const MSG_INVALID_VERIFIER_KIND: &str = "verifier_kind must be in 1..=4";
pub const MSG_MEMORY_NOT_FOUND: &str = "memory not found";
pub const ERR_UNSUPPORTED_SUITE_TAG: &str = "unsupported_suite_tag";
pub const MSG_UNSUPPORTED_SUITE_TAG: &str = "unsupported enrolled suite tag";
pub const KEY_INDEPENDENT_COUNT: &str = "independent_count";
pub const KEY_NEGATIVE_COUNT: &str = "negative_count";
pub const ERR_UNSUPPORTED_ENCODING: &str = "unsupported_encoding";
pub const MSG_UNSUPPORTED_ENCODING: &str = "encoding reserved for a later wave";

/// Backend-neutral metadata envelope persisted on `memories` + 1:1
/// `memory_payloads` (`CV-B2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryPayloadRecord {
    /// Target `memories.id`.
    pub memory_id: String,
    /// Declared closed [`PayloadEncoding`].
    pub payload_encoding: PayloadEncoding,
    /// Domain-separated BLAKE3-256 digest of the payload bytes.
    pub payload_blake3_digest: [u8; PAYLOAD_DIGEST_LEN],
    /// `#10040` attestation fold binding `(payload_encoding, payload_blake3_digest)`.
    pub attestation_fold: [u8; PAYLOAD_DIGEST_LEN],
    /// Row's classification lattice level (`CV-B5`).
    pub sovereign_class: ClassificationLevel,
    /// Optional closed verifier-kind byte (`0x01..=0x04`).
    pub verifier_kind: Option<VerifierKind>,
    /// Optional normalized model family.
    pub verifier_model_family: Option<String>,
    /// Projection stored in `memories.content` (`""` for sidecar blobs).
    pub content_projection: String,
    /// Raw sidecar bytes (`Some` iff `payload_encoding.uses_sidecar_blob()`).
    pub sidecar_bytes: Option<Vec<u8>>,
}

/// Build a canonical [`MemoryPayloadRecord`] from a typed [`MemoryPayload`]
/// ready for SQLite or PostgreSQL persistence (`CV-B2`).
///
/// # Errors
/// Returns [`PayloadError::JsonEncode`] if `TypedJson` serialization fails.
pub fn build_memory_payload_record(
    memory_id: &str,
    payload: &MemoryPayload,
    sovereign_class: ClassificationLevel,
    verifier_kind: Option<VerifierKind>,
    verifier_model_family: Option<&str>,
) -> Result<MemoryPayloadRecord, PayloadError> {
    let encoding = payload.encoding();
    let digest = payload.blake3_digest()?;
    let attestation_fold = payload_attestation_fold_bytes(encoding, &digest);
    let sidecar_bytes = if encoding.uses_sidecar_blob() {
        Some(payload.to_digest_bytes()?)
    } else {
        None
    };
    let normalized_family = normalize_optional_model_family(verifier_model_family);
    Ok(MemoryPayloadRecord {
        memory_id: memory_id.to_string(),
        payload_encoding: encoding,
        payload_blake3_digest: digest,
        attestation_fold,
        sovereign_class,
        verifier_kind,
        verifier_model_family: normalized_family,
        content_projection: payload.content_column_projection().to_string(),
        sidecar_bytes,
    })
}

/// Recompute the `#10040` attestation fold binding `(payload_encoding, digest)`.
#[must_use]
pub fn compute_payload_attest_fold(
    encoding: PayloadEncoding,
    payload_blake3_digest: &[u8; PAYLOAD_DIGEST_LEN],
) -> [u8; PAYLOAD_DIGEST_LEN] {
    payload_attestation_fold_bytes(encoding, payload_blake3_digest)
}

/// Format the fail-closed missing-sidecar error message shared by SQLite and PG.
#[must_use]
pub fn missing_sidecar_error(memory_id: &str) -> String {
    format!("missing memory_payloads sidecar for {memory_id}")
}

/// Candidate skill state inspected for forward-only rollback eligibility (`CV-B6`).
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

/// Outcome of persisting a forward-only skill rollback (`v1` → new `v3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillRollbackPersistence {
    /// Forward-only row `v3` was appended cloning `rollback_of`, leaving `v1`
    /// untouched and setting `prior_head_id.superseded_by = new_skill_id`.
    RolledBack {
        /// Newly inserted `v3` skill row id.
        new_skill_id: String,
        /// Original `v1` row id cloned into `v3`.
        rollback_of: String,
        /// Previous lineage head (`v2`) whose `superseded_by` now points to `v3`.
        prior_head_id: String,
        /// Effective independent anti-echo outcome count.
        independent_count: usize,
        /// Number of independent negative outcomes.
        negative_count: usize,
        /// Clamped fixed-point net delta sum.
        net_delta_fixed: i64,
        /// Cooldown timestamp stamped on `v3`.
        quarantine_until_epoch_secs: u64,
    },
    /// No rows modified; returns the exact [`RollbackDecision`] refusal.
    Refused(RollbackDecision),
}

/// Evaluate whether `target` qualifies for a forward-only append rollback `v3`
/// cloning `v1` (`CV-B6`, ratified `3-0`).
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
    let rb_trimmed = rollback_of.trim();
    if rb_trimmed.is_empty() || rb_trimmed == target.current_skill_id.trim() {
        return RollbackDecision::NoRollbackTarget;
    }

    let bound = clamp_abs_fixed.saturating_abs();
    let mut seen_pubkeys: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut seen_families: BTreeSet<String> = BTreeSet::new();

    let mut independent_count: usize = 0;
    let mut negative_count: usize = 0;
    let mut net_delta_fixed: i64 = 0;

    for sample in samples {
        if sample.verifier_pubkey.is_empty() || seen_pubkeys.contains(&sample.verifier_pubkey) {
            continue;
        }
        let counted = match sample.verifier_kind {
            VerifierKind::DistinctModelFamily => {
                let Some(family) = normalize_optional_model_family(sample.model_family.as_deref())
                else {
                    continue;
                };
                if profile.is_hard_enforced() && !sample.family_attested {
                    continue;
                }
                if !seen_families.insert(family) {
                    continue;
                }
                seen_pubkeys.insert(sample.verifier_pubkey.clone());
                true
            }
            VerifierKind::DeterministicTool | VerifierKind::Sensor | VerifierKind::Human => {
                seen_pubkeys.insert(sample.verifier_pubkey.clone());
                true
            }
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
    if negative_count.saturating_mul(2) <= independent_count || net_delta_fixed >= 0 {
        return RollbackDecision::NotMajorityNegative {
            negative_count,
            independent_count,
        };
    }
    RollbackDecision::EligibleForwardAppend {
        rollback_of: rb_trimmed.to_string(),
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

    #[test]
    fn build_record_separates_text_and_sidecar_and_folds_attestation() {
        let text = MemoryPayload::Text("hello".to_string());
        let rec = build_memory_payload_record(
            "m-1",
            &text,
            ClassificationLevel::Internal,
            Some(VerifierKind::Human),
            Some("  "),
        )
        .unwrap();
        assert_eq!(rec.content_projection, "hello");
        assert!(rec.sidecar_bytes.is_none());
        assert!(rec.verifier_model_family.is_none());
        assert_eq!(
            rec.attestation_fold,
            compute_payload_attest_fold(PayloadEncoding::Utf8Text, &rec.payload_blake3_digest)
        );

        let blob = MemoryPayload::BinaryBlob(vec![1, 2, 3, 4]);
        let brec = build_memory_payload_record(
            "m-2",
            &blob,
            ClassificationLevel::Restricted,
            Some(VerifierKind::DistinctModelFamily),
            Some("anthropic/claude-opus-4"),
        )
        .unwrap();
        assert_eq!(brec.content_projection, "");
        assert_eq!(brec.sidecar_bytes.as_deref(), Some(&[1, 2, 3, 4][..]));
        assert_eq!(brec.verifier_model_family.as_deref(), Some("claude"));
    }

    #[test]
    fn w1_s3_m2_single_pubkey_replay_blank_self_rollback_and_positive_net_delta_refused() {
        let base = SkillEvolutionTarget {
            current_skill_id: "sk-v2".to_string(),
            rollback_target_id: Some("sk-v1".to_string()),
            operator_signed: false,
            quarantined_until_epoch_secs: None,
        };
        // Blank and self-rollback targets fail closed.
        for bad in [Some("   "), Some("sk-v2")] {
            let t = SkillEvolutionTarget {
                rollback_target_id: bad.map(ToOwned::to_owned),
                ..base.clone()
            };
            assert_eq!(
                evaluate_skill_rollback(&t, &[], QuorumProfile::HardEnforced, 1_000, 60, 10_000),
                RollbackDecision::NoRollbackTarget
            );
        }
        // Single pubkey replaying across kinds & families only counts as 1.
        let replay = [
            SkillOutcomeSample {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: Some("claude".to_string()),
                verifier_pubkey: b"pk-1".to_vec(),
                family_attested: true,
                pass: false,
                score_delta_fixed: -1_000,
            },
            SkillOutcomeSample {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: Some("gemini".to_string()),
                verifier_pubkey: b"pk-1".to_vec(),
                family_attested: true,
                pass: false,
                score_delta_fixed: -1_000,
            },
            SkillOutcomeSample {
                verifier_kind: VerifierKind::Human,
                model_family: None,
                verifier_pubkey: b"pk-1".to_vec(),
                family_attested: false,
                pass: false,
                score_delta_fixed: -1_000,
            },
        ];
        assert_eq!(
            evaluate_skill_rollback(
                &base,
                &replay,
                QuorumProfile::HardEnforced,
                1_000,
                60,
                10_000
            ),
            RollbackDecision::InsufficientIndependentEvidence {
                independent_count: 1,
                required: 3,
            }
        );
        // 2/3 fail but net_delta_fixed >= 0 MUST refuse rollback (W1-M2).
        let pos_net = [
            SkillOutcomeSample {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: Some("claude".to_string()),
                verifier_pubkey: b"pk-a".to_vec(),
                family_attested: true,
                pass: false,
                score_delta_fixed: -100,
            },
            SkillOutcomeSample {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: Some("gemini".to_string()),
                verifier_pubkey: b"pk-b".to_vec(),
                family_attested: true,
                pass: false,
                score_delta_fixed: -100,
            },
            SkillOutcomeSample {
                verifier_kind: VerifierKind::DeterministicTool,
                model_family: None,
                verifier_pubkey: b"pk-c".to_vec(),
                family_attested: false,
                pass: true,
                score_delta_fixed: 500,
            },
        ];
        assert_eq!(
            evaluate_skill_rollback(
                &base,
                &pos_net,
                QuorumProfile::HardEnforced,
                1_000,
                60,
                10_000
            ),
            RollbackDecision::NotMajorityNegative {
                negative_count: 2,
                independent_count: 3,
            }
        );
    }
}
