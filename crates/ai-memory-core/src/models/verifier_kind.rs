// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `CV-B1` (#10765, #10806) — `VerifierKind`, canonical model-family
//! normalization, and anti-echo independent-corroboration folding.
//!
//! # Security posture (`CLAIMED != ATTESTED`)
//!
//! - [`VerifierKind`] is a closed `u8` vocabulary (`0x01..=0x04`); unknown or
//!   missing bytes fail closed.
//! - [`canonical_model_family`] is the single L0 normalizer re-exported by
//!   `ai-memory-security::identity::model_family` (zero duplication, zero
//!   upward edges).
//! - [`fold_independent_corroboration`] implements the ratified `CV-B1`
//!   (`3-0`) anti-echo rule:
//!   - Duplicate `(canonical_model_family, verifier_pubkey)` claims and
//!     same-family LLM claims **unconditionally** collapse to effective quorum
//!     count `1` everywhere (even under [`QuorumProfile::AdvisoryLocalSingleton`]).
//!   - Missing or blank `model_family` earns weight **`0.0`** everywhere
//!     (never `1.0`) and never advances independent family quorum count.
//!   - Under [`QuorumProfile::HardEnforced`] (`asi-hard` and multi-node /
//!     federated deployments), [`VerifierKind::DistinctModelFamily`] claims
//!     without attested family provenance (`family_attested == false`) are
//!     rejected from the effective quorum count.
//!   - Under [`QuorumProfile::AdvisoryLocalSingleton`], unattested family
//!     claims are counted in [`AntiEchoFoldResult::unattested_family_count`]
//!     and set [`AntiEchoFoldResult::requires_doctor_notice`] so `doctor`
//!     surfaces a loud notice.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Closed discriminator byte for the source kind of a verification claim
/// (`D7` skill outcomes and `D10` quorum attestations).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum VerifierKind {
    /// Deterministic local/sandboxed tool output (compiler, test runner, linter).
    DeterministicTool = 0x01,
    /// Hardware/environment sensor or external telemetry feed.
    Sensor = 0x02,
    /// Enrolled human operator verification.
    Human = 0x03,
    /// Distinct model family verified via substrate `model_attestations`.
    DistinctModelFamily = 0x04,
}

/// Fail-closed decode error for [`VerifierKind`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifierKindError {
    /// Wire byte did not match any member of the closed `0x01..=0x04` set.
    UnknownByte(u8),
    /// String token did not match any canonical [`VerifierKind`] name.
    UnknownName(String),
}

impl VerifierKindError {
    /// Stable machine-readable tag for logs and wire envelopes.
    #[must_use]
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::UnknownByte(_) => "verifier_kind_unknown_byte",
            Self::UnknownName(_) => "verifier_kind_unknown_name",
        }
    }
}

impl fmt::Display for VerifierKindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownByte(b) => write!(f, "{} (byte=0x{b:02x})", self.tag()),
            Self::UnknownName(s) => write!(f, "{} (name={s})", self.tag()),
        }
    }
}

impl std::error::Error for VerifierKindError {}

impl VerifierKind {
    /// All known variants in canonical byte order.
    pub const ALL: [Self; 4] = [
        Self::DeterministicTool,
        Self::Sensor,
        Self::Human,
        Self::DistinctModelFamily,
    ];

    /// Encoded wire byte (`0x01..=0x04`).
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    /// Fail-closed decoder from a single wire byte.
    ///
    /// # Errors
    /// Returns [`VerifierKindError::UnknownByte`] for any value outside `0x01..=0x04`.
    pub const fn from_byte(byte: u8) -> Result<Self, VerifierKindError> {
        match byte {
            0x01 => Ok(Self::DeterministicTool),
            0x02 => Ok(Self::Sensor),
            0x03 => Ok(Self::Human),
            0x04 => Ok(Self::DistinctModelFamily),
            other => Err(VerifierKindError::UnknownByte(other)),
        }
    }

    /// Stable lowercase wire/SQL label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeterministicTool => "deterministic_tool",
            Self::Sensor => "sensor",
            Self::Human => "human",
            Self::DistinctModelFamily => "distinct_model_family",
        }
    }

    /// Strict fail-closed parser for canonical string labels.
    ///
    /// # Errors
    /// Returns [`VerifierKindError::UnknownName`] for any unrecognized or empty input.
    pub fn from_str_strict(raw: &str) -> Result<Self, VerifierKindError> {
        match raw.trim() {
            "deterministic_tool" => Ok(Self::DeterministicTool),
            "sensor" => Ok(Self::Sensor),
            "human" => Ok(Self::Human),
            "distinct_model_family" => Ok(Self::DistinctModelFamily),
            other => Err(VerifierKindError::UnknownName(other.to_string())),
        }
    }
}

impl TryFrom<u8> for VerifierKind {
    type Error = VerifierKindError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::from_byte(value)
    }
}

/// Canonicalize a free-form model or vendor/model string into its
/// coarse model-family identifier for cross-family corroboration
/// diversity checks (#10646 G-03b, lifted to L0 in v1.1.0 `CV-B1`).
#[must_use]
pub fn canonical_model_family(trimmed: &str) -> String {
    let lower = trimmed.trim().to_ascii_lowercase();
    let model = lower.rsplit('/').next().unwrap_or(lower.as_str());
    let base = model
        .split(['-', ':', '_', '.'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(model);

    if base.starts_with("claude") || lower.starts_with("anthropic/") {
        return "claude".to_string();
    }
    if base.starts_with("gpt") || matches!(base, "o1" | "o3" | "o4") || lower.starts_with("openai/")
    {
        return "gpt".to_string();
    }
    if base.starts_with("gemini") {
        return "gemini".to_string();
    }
    if base.starts_with("grok") || lower.starts_with("xai/") {
        return "grok".to_string();
    }
    if base.starts_with("llama") || lower.starts_with("meta-llama/") {
        return "llama".to_string();
    }
    if base.starts_with("mistral") || base.starts_with("mixtral") || base.starts_with("codestral") {
        return "mistral".to_string();
    }
    if base.starts_with("gemma") {
        return "gemma".to_string();
    }
    if base.starts_with("command") || lower.starts_with("cohere/") {
        return "cohere".to_string();
    }
    base.to_string()
}

/// Effective anti-echo enforcement profile per ratified `CV-B1` (`3-0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuorumProfile {
    /// Hard-on enforcement (`asi-hard` or any multi-node / federated profile).
    /// Unattested `DistinctModelFamily` claims are excluded from quorum.
    HardEnforced,
    /// Local singleton SQLite profile: same `(canonical_model_family, pubkey)`
    /// and same-family collapse remain unconditional and missing `model_family`
    /// still earns `0.0`, while missing `model_attestations` emits a loud
    /// `doctor` notice instead of hard-blocking local workflows.
    AdvisoryLocalSingleton,
}

impl QuorumProfile {
    /// Resolve the active [`QuorumProfile`] from deployment posture.
    ///
    /// Hard-on under `asi-hard` OR federated/multi-node; advisory only on
    /// local singleton SQLite.
    #[must_use]
    pub const fn for_deployment(is_asi_hard: bool, is_federated_or_multi_node: bool) -> Self {
        if is_asi_hard || is_federated_or_multi_node {
            Self::HardEnforced
        } else {
            Self::AdvisoryLocalSingleton
        }
    }

    /// Whether unattested `DistinctModelFamily` claims are strictly rejected.
    #[must_use]
    pub const fn is_hard_enforced(self) -> bool {
        matches!(self, Self::HardEnforced)
    }

    /// Whether this profile requires a loud `doctor` advisory notice.
    #[must_use]
    pub const fn requires_loud_doctor_notice(self) -> bool {
        matches!(self, Self::AdvisoryLocalSingleton)
    }
}

/// A single signed verification claim entering anti-echo quorum folding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorroborationClaim<'a> {
    /// Source verifier class (`0x01..=0x04`).
    pub verifier_kind: VerifierKind,
    /// Optional raw model identifier (normalized via [`canonical_model_family`]).
    /// Required for [`VerifierKind::DistinctModelFamily`]; missing/blank
    /// always earns weight `0.0`.
    pub model_family: Option<&'a str>,
    /// Verifier's public key bytes (deduplication identity).
    pub verifier_pubkey: &'a [u8],
    /// Whether `model_family` is backed by substrate `model_attestations`.
    pub family_attested: bool,
}

/// Output of [`fold_independent_corroboration`].
#[derive(Debug, Clone, PartialEq)]
pub struct AntiEchoFoldResult {
    /// Effective independent quorum count after anti-echo collapsing.
    pub effective_count: usize,
    /// Total corroboration weight (`1.0` per counted independent claim;
    /// `0.0` for missing-family, collapsed duplicates, or rejected claims).
    pub total_weight: f64,
    /// Count of duplicate/same-family claims collapsed to `0` marginal weight.
    pub collapsed_echo_count: usize,
    /// Count of `DistinctModelFamily` claims missing/blank `model_family`
    /// (always given weight `0.0` everywhere).
    pub missing_family_zero_weight_count: usize,
    /// Count of unattested `DistinctModelFamily` claims rejected under
    /// [`QuorumProfile::HardEnforced`].
    pub rejected_unattested_count: usize,
    /// Count of unattested `DistinctModelFamily` claims accepted only in
    /// advisory mode under [`QuorumProfile::AdvisoryLocalSingleton`].
    pub unattested_family_advisory_count: usize,
    /// `true` when `doctor` must emit a loud advisory notice (always `true`
    /// on local singleton profile when advisory mode is active).
    pub requires_doctor_notice: bool,
}

/// Normalize an optional model-family string, returning `None` for missing or
/// whitespace-only inputs so callers never accidentally give them weight `1.0`.
#[must_use]
pub fn normalize_optional_model_family(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let canon = canonical_model_family(trimmed);
    if canon.is_empty() { None } else { Some(canon) }
}

/// Fold corroboration claims with unconditional anti-echo deduplication
/// (`CV-B1`, ratified `3-0`).
///
/// Rules:
/// 1. Empty `verifier_pubkey` is ignored (cannot establish identity).
/// 2. For [`VerifierKind::DistinctModelFamily`]:
///    - Missing/blank `model_family` => weight **`0.0`** everywhere.
///    - Unattested family (`!family_attested`) => rejected under
///      [`QuorumProfile::HardEnforced`]; counted as advisory notice under
///      [`QuorumProfile::AdvisoryLocalSingleton`].
///    - Exact `(canonical_model_family, verifier_pubkey)` duplicates AND
///      multiple pubkeys sharing the same `canonical_model_family` **both**
///      collapse unconditionally to effective count `1` (marginal weight `0.0`
///      for every echo after the first).
/// 3. For non-LLM verifiers (`DeterministicTool`, `Sensor`, `Human`), claims
///    are deduplicated by `(verifier_kind, verifier_pubkey)` — each distinct
///    key within a kind contributes `1` (`1.0`).
#[must_use]
pub fn fold_independent_corroboration(
    claims: &[CorroborationClaim<'_>],
    profile: QuorumProfile,
) -> AntiEchoFoldResult {
    let mut seen_pubkeys: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut seen_families: BTreeSet<String> = BTreeSet::new();

    let mut effective_count: usize = 0;
    let mut collapsed_echo_count: usize = 0;
    let mut missing_family_zero_weight_count: usize = 0;
    let mut rejected_unattested_count: usize = 0;
    let mut unattested_family_advisory_count: usize = 0;

    for claim in claims {
        let family_opt = if matches!(claim.verifier_kind, VerifierKind::DistinctModelFamily) {
            normalize_optional_model_family(claim.model_family)
        } else {
            None
        };
        let fam_already_seen = family_opt
            .as_deref()
            .is_some_and(|f| seen_families.contains(f));
        match crate::trust_kernel::boid_quorum::decide_boid_claim(
            claim.verifier_kind,
            profile,
            claim.verifier_pubkey.is_empty(),
            seen_pubkeys.contains(claim.verifier_pubkey),
            family_opt.is_some(),
            fam_already_seen,
            claim.family_attested,
        ) {
            crate::trust_kernel::boid_quorum::BoidClaimDisposition::CollapsedEcho => {
                collapsed_echo_count += 1;
            }
            crate::trust_kernel::boid_quorum::BoidClaimDisposition::MissingFamilyZeroWeight => {
                missing_family_zero_weight_count += 1;
            }
            crate::trust_kernel::boid_quorum::BoidClaimDisposition::RejectedUnattested => {
                rejected_unattested_count += 1;
            }
            crate::trust_kernel::boid_quorum::BoidClaimDisposition::Accepted {
                records_family,
                advisory_unattested,
            } => {
                if records_family && let Some(family) = family_opt {
                    seen_families.insert(family);
                }
                seen_pubkeys.insert(claim.verifier_pubkey.to_vec());
                if advisory_unattested {
                    // W1-M1: count advisory acceptance only after echo dedup.
                    unattested_family_advisory_count += 1;
                }
                effective_count += 1;
            }
        }
    }

    #[allow(clippy::cast_precision_loss)]
    let total_weight = effective_count as f64;
    AntiEchoFoldResult {
        effective_count,
        total_weight,
        collapsed_echo_count,
        missing_family_zero_weight_count,
        rejected_unattested_count,
        unattested_family_advisory_count,
        requires_doctor_notice: profile.requires_loud_doctor_notice(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_kind_round_trips_and_fails_closed() {
        for kind in VerifierKind::ALL {
            assert_eq!(VerifierKind::from_byte(kind.as_byte()), Ok(kind));
            assert_eq!(VerifierKind::try_from(kind.as_byte()), Ok(kind));
            assert_eq!(VerifierKind::from_str_strict(kind.as_str()), Ok(kind));
        }
        for bad in [0x00u8, 0x05, 0x7f, 0xff] {
            let err = VerifierKind::from_byte(bad).unwrap_err();
            assert_eq!(err.tag(), "verifier_kind_unknown_byte");
            assert!(err.to_string().contains("verifier_kind_unknown_byte"));
        }
        for bad_name in ["", "   ", "llm", "HUMAN", "distinct_model"] {
            let err = VerifierKind::from_str_strict(bad_name).unwrap_err();
            assert_eq!(err.tag(), "verifier_kind_unknown_name");
            assert!(err.to_string().contains("verifier_kind_unknown_name"));
        }
    }

    #[test]
    fn canonical_model_family_maps_known_and_custom_stems() {
        assert_eq!(canonical_model_family("anthropic/claude-opus-4"), "claude");
        assert_eq!(canonical_model_family("openai/o3-mini"), "gpt");
        assert_eq!(canonical_model_family("gemini-2.5-pro"), "gemini");
        assert_eq!(canonical_model_family("xai/grok-4"), "grok");
        assert_eq!(canonical_model_family("meta-llama/llama-3.3"), "llama");
        assert_eq!(canonical_model_family("mixtral-8x7b"), "mistral");
        assert_eq!(canonical_model_family("gemma2:9b"), "gemma");
        assert_eq!(canonical_model_family("cohere/command-r"), "cohere");
        assert_eq!(canonical_model_family("custom-model:v1"), "custom");
        assert_eq!(normalize_optional_model_family(None), None);
        assert_eq!(normalize_optional_model_family(Some("   ")), None);
    }

    #[test]
    fn profile_selection_matches_cv_b1() {
        assert_eq!(
            QuorumProfile::for_deployment(true, false),
            QuorumProfile::HardEnforced
        );
        assert_eq!(
            QuorumProfile::for_deployment(false, true),
            QuorumProfile::HardEnforced
        );
        assert_eq!(
            QuorumProfile::for_deployment(true, true),
            QuorumProfile::HardEnforced
        );
        assert_eq!(
            QuorumProfile::for_deployment(false, false),
            QuorumProfile::AdvisoryLocalSingleton
        );
        assert!(QuorumProfile::HardEnforced.is_hard_enforced());
        assert!(!QuorumProfile::HardEnforced.requires_loud_doctor_notice());
        assert!(!QuorumProfile::AdvisoryLocalSingleton.is_hard_enforced());
        assert!(QuorumProfile::AdvisoryLocalSingleton.requires_loud_doctor_notice());
    }

    #[test]
    fn missing_model_family_earns_zero_weight_everywhere() {
        let claims = [
            CorroborationClaim {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: None,
                verifier_pubkey: b"pk-1",
                family_attested: true,
            },
            CorroborationClaim {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: Some("   "),
                verifier_pubkey: b"pk-2",
                family_attested: true,
            },
        ];
        for profile in [
            QuorumProfile::HardEnforced,
            QuorumProfile::AdvisoryLocalSingleton,
        ] {
            let res = fold_independent_corroboration(&claims, profile);
            assert_eq!(res.effective_count, 0);
            assert!((res.total_weight - 0.0).abs() < f64::EPSILON);
            assert_eq!(res.missing_family_zero_weight_count, 2);
        }
    }

    #[test]
    fn same_family_and_same_pubkey_collapse_unconditionally_to_one() {
        let claims = [
            CorroborationClaim {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: Some("anthropic/claude-opus-4"),
                verifier_pubkey: b"pk-a",
                family_attested: true,
            },
            // Exact duplicate (canonical_model_family, verifier_pubkey).
            CorroborationClaim {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: Some("claude-sonnet-4"),
                verifier_pubkey: b"pk-a",
                family_attested: true,
            },
            // Different pubkey, same canonical family — still collapses to 1.
            CorroborationClaim {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: Some("claude-haiku-4"),
                verifier_pubkey: b"pk-b",
                family_attested: true,
            },
            // Distinct family.
            CorroborationClaim {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: Some("gemini-2.5-pro"),
                verifier_pubkey: b"pk-c",
                family_attested: true,
            },
        ];
        for profile in [
            QuorumProfile::HardEnforced,
            QuorumProfile::AdvisoryLocalSingleton,
        ] {
            let res = fold_independent_corroboration(&claims, profile);
            assert_eq!(res.effective_count, 2);
            assert!((res.total_weight - 2.0).abs() < f64::EPSILON);
            assert_eq!(res.collapsed_echo_count, 2);
        }
    }

    #[test]
    fn unattested_family_hard_rejected_vs_advisory_notice() {
        let claims = [
            CorroborationClaim {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: Some("claude-opus-4"),
                verifier_pubkey: b"pk-a",
                family_attested: false,
            },
            CorroborationClaim {
                verifier_kind: VerifierKind::DeterministicTool,
                model_family: None,
                verifier_pubkey: b"tool-1",
                family_attested: false,
            },
            CorroborationClaim {
                verifier_kind: VerifierKind::DeterministicTool,
                model_family: None,
                verifier_pubkey: b"tool-1",
                family_attested: false,
            },
            CorroborationClaim {
                verifier_kind: VerifierKind::Human,
                model_family: None,
                verifier_pubkey: b"",
                family_attested: false,
            },
        ];
        let hard = fold_independent_corroboration(&claims, QuorumProfile::HardEnforced);
        assert_eq!(hard.effective_count, 1);
        assert_eq!(hard.rejected_unattested_count, 1);
        assert_eq!(hard.unattested_family_advisory_count, 0);
        assert_eq!(hard.collapsed_echo_count, 2);
        assert!(!hard.requires_doctor_notice);

        let advisory =
            fold_independent_corroboration(&claims, QuorumProfile::AdvisoryLocalSingleton);
        assert_eq!(advisory.effective_count, 2);
        assert_eq!(advisory.rejected_unattested_count, 0);
        assert_eq!(advisory.unattested_family_advisory_count, 1);
        assert!(advisory.requires_doctor_notice);
    }

    #[test]
    fn w1_s3_single_pubkey_cannot_ballot_stuff_across_kinds_or_families_and_w1_m1() {
        let claims = [
            CorroborationClaim {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: Some("claude-opus-4"),
                verifier_pubkey: b"same-pk",
                family_attested: false,
            },
            // Same pubkey replaying as a different model family -> collapsed.
            CorroborationClaim {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: Some("gemini-2.5-pro"),
                verifier_pubkey: b"same-pk",
                family_attested: false,
            },
            // Same pubkey replaying across non-LLM VerifierKinds -> collapsed.
            CorroborationClaim {
                verifier_kind: VerifierKind::Human,
                model_family: None,
                verifier_pubkey: b"same-pk",
                family_attested: false,
            },
            CorroborationClaim {
                verifier_kind: VerifierKind::DeterministicTool,
                model_family: None,
                verifier_pubkey: b"same-pk",
                family_attested: false,
            },
            CorroborationClaim {
                verifier_kind: VerifierKind::Sensor,
                model_family: None,
                verifier_pubkey: b"same-pk",
                family_attested: false,
            },
            // Distinct key but same unattested family -> collapsed, NOT counted in advisory!
            CorroborationClaim {
                verifier_kind: VerifierKind::DistinctModelFamily,
                model_family: Some("claude-haiku-4"),
                verifier_pubkey: b"other-pk",
                family_attested: false,
            },
        ];
        let advisory =
            fold_independent_corroboration(&claims, QuorumProfile::AdvisoryLocalSingleton);
        assert_eq!(advisory.effective_count, 1);
        assert_eq!(advisory.collapsed_echo_count, 5);
        // W1-M1: only the 1 accepted non-echo unattested claim counts.
        assert_eq!(advisory.unattested_family_advisory_count, 1);
    }
}
