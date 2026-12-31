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
pub const ERR_PAYLOAD_TOO_LARGE: &str = "payload_too_large";
pub const MSG_PAYLOAD_TOO_LARGE: &str = "payload exceeds maximum allowed size";
pub const ERR_INVALID_CBOR: &str = "invalid_cbor_payload";
pub const MSG_INVALID_CBOR: &str = "structured_cbor payload failed strict CBOR decoding";
pub const ERR_INVALID_SKILL_ID: &str = "invalid_skill_id";
pub const MSG_INVALID_SKILL_ID: &str = "invalid skill id";
pub const ERR_FORBIDDEN_OWNER: &str = "forbidden_not_owner";
pub const MSG_FORBIDDEN_OWNER: &str = "caller does not own target memory";
pub const ERR_MISSING_SIGNATURE: &str = "missing_signature";
pub const MSG_MISSING_SIGNATURE: &str = "D7 Ed25519 signature required";
pub const ERR_INVALID_SIGNATURE: &str = "skill_outcome_signature_invalid";
pub const MSG_INVALID_SIGNATURE: &str = "D7 Ed25519 signature verification failed";
pub const ERR_SKILL_MISMATCH: &str = "skill_id_mismatch";
pub const MSG_SKILL_MISMATCH: &str = "skill id does not match requested namespace/name head";
pub const ERR_UNENROLLED_PEER: &str = "peer_not_enrolled";
pub const MSG_UNENROLLED_PEER: &str = "peer is not enrolled in server trust registry";
pub const ERR_MISSING_EXPECTED_ROOT: &str = "expected_merkle_root_missing";
pub const MSG_MISSING_EXPECTED_ROOT: &str = "expected Merkle root not registered on server";
pub const ERR_INVALID_MAX_CLASS: &str = "invalid_max_data_class";
pub const MSG_INVALID_MAX_CLASS: &str = "max_data_class must be lowercase canonical token";
pub const ERR_INVALID_OUTCOME_INPUT: &str = "invalid_outcome_input";
pub const MSG_INVALID_OUTCOME_INPUT: &str =
    "outcome_id, metric_ref, model_generation must be non-blank and skill_version >= 1";
pub const ERR_INVALID_SOVEREIGN_CLASS: &str = "invalid_sovereign_class";
pub const MSG_INVALID_SOVEREIGN_CLASS: &str = "invalid sovereign classification level";
pub const ERR_INVALID_ENCODING: &str = "invalid_encoding";
pub const MSG_INVALID_ENCODING: &str = "invalid payload encoding";
pub const ERR_MISSING_TEXT: &str = "missing_text_payload";
pub const ERR_MISSING_JSON: &str = "missing_json_payload";
pub const ERR_STORAGE_INTEGRITY: &str = "payload_integrity_error";
pub const MSG_STORAGE_INTEGRITY: &str = "memory payload failed integrity verification";
pub const ERR_PAYLOAD_STORE_REFUSED: &str = "payload_store_refused";
pub const MSG_PAYLOAD_STORE_REFUSED: &str = "memory payload store failed or refused by trigger";
pub const ERR_OUTCOME_RECORD_FAILED: &str = "skill_outcome_record_failed";
pub const MSG_OUTCOME_RECORD_FAILED: &str = "skill outcome insert refused";
pub const ERR_ROLLBACK_STORAGE: &str = "skill_rollback_storage_error";
pub const MSG_ROLLBACK_STORAGE: &str = "skill rollback storage operation failed";
pub const ERR_UNEXPECTED_ROLLBACK: &str = "unexpected_rollback_state";
pub const MSG_UNEXPECTED_ROLLBACK: &str = "unexpected eligible refusal state";
pub const ERR_PROTECTED_CONSTITUTIONAL: &str = "protected_constitutional";
pub const MSG_PROTECTED_CONSTITUTIONAL: &str =
    "operator_signed skill cannot be automatically rolled back (M-15)";
pub const ERR_NO_ROLLBACK_TARGET: &str = "no_rollback_target";
pub const ERR_IN_COOLDOWN: &str = "in_cooldown";
pub const ERR_INSUFFICIENT_EVIDENCE: &str = "insufficient_independent_evidence";
pub const ERR_NOT_MAJORITY_NEGATIVE: &str = "not_majority_negative";
pub const KEY_QUARANTINED_UNTIL: &str = "quarantined_until_epoch_secs";
pub const KEY_PAYLOAD_DIGEST_HEX: &str = "payload_blake3_digest_hex";
pub const KEY_ATTESTATION_FOLD_HEX: &str = "attestation_fold_hex";
pub const KEY_VERIFIER_MODEL_FAMILY: &str = "verifier_model_family";
pub const KEY_AUDIT_EVENT_TYPE: &str = "audit_event_type";
pub const KEY_SCORE_DELTA_FIXED: &str = "score_delta_fixed";
pub const KEY_ROLLBACK_OF: &str = "rollback_of";
pub const KEY_NEW_SKILL_ID: &str = "new_skill_id";
pub const KEY_PRIOR_HEAD_ID: &str = "prior_head_id";
pub const KEY_NET_DELTA_FIXED: &str = "net_delta_fixed";
pub const KEY_PENDING_UNRESOLVED: &str = "pending_unresolved";
pub const KEY_REASON_TAG: &str = "reason_tag";
pub const KEY_RECEIPT_ID: &str = "receipt_id";
pub const ERR_MEMORY_NOT_FOUND: &str = "memory_not_found";
pub const ERR_INVALID_SKILL_TARGET: &str = "invalid_skill_target";
pub const MSG_INVALID_SKILL_TARGET: &str = "namespace and name must be non-blank";
pub const MSG_INVALID_BYTES_HEX: &str = "invalid bytes_hex";
pub const MSG_MISSING_BYTES_HEX: &str = "missing bytes_hex";
pub const MSG_PG_FEATURE_DISABLED: &str = "postgres backend feature not enabled";
pub const KEY_FAMILY_ATTESTED: &str = "family_attested";
pub const KEY_OUTCOME_ID: &str = "outcome_id";
pub const KEY_SKILL_VERSION: &str = "skill_version";

#[path = "sal_v110_clearance.rs"]
mod clearance;
pub use clearance::{
    CLEARANCE_GRANT_PREIMAGE_TAG, ClearanceGrantAuthorization, ERR_ADMIN_REQUIRED,
    ERR_FROZEN_FORENSIC_ROW, ERR_UNENROLLED_VERIFIER, MSG_ADMIN_REQUIRED, MSG_FROZEN_FORENSIC_ROW,
    MSG_UNENROLLED_VERIFIER, canonical_clearance_grant_preimage, check_payload_byte_cap,
    is_frozen_forensic_lifecycle, sign_clearance_grant, verify_clearance_grant_signatures,
};

/// Hard upper bound on decoded `CV-B2` binary/CBOR sidecar bytes (`1 MiB`).
pub const MAX_V110_PAYLOAD_BYTES: usize = 1_048_576;

/// Hard upper bound on raw Ed25519 signature / pubkey hex input bytes (`128` bytes).
pub const MAX_KEY_OR_SIG_BYTES: usize = 128;

/// Decode hex strictly AFTER enforcing `raw.len() <= max_bytes * 2` (`W3-S6`).
///
/// # Errors
/// Returns [`ERR_PAYLOAD_TOO_LARGE`] if oversized or [`ERR_INVALID_BYTES_HEX`] on bad hex.
pub fn decode_hex_capped(raw: &str, max_bytes: usize) -> Result<Vec<u8>, &'static str> {
    if raw.len() > max_bytes.saturating_mul(2) {
        return Err(ERR_PAYLOAD_TOO_LARGE);
    }
    hex::decode(raw).map_err(|_| ERR_INVALID_BYTES_HEX)
}

/// Strictly validate that `bytes` decodes to a single CBOR item with zero
/// trailing bytes (`W3-S6`).
///
/// # Errors
/// Returns [`ERR_INVALID_CBOR`] on empty, truncated, malformed, or trailing input.
pub fn validate_structured_cbor(bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.is_empty() {
        return Err(ERR_INVALID_CBOR);
    }
    let mut cursor = std::io::Cursor::new(bytes);
    ciborium::de::from_reader::<ciborium::Value, _>(&mut cursor).map_err(|_| ERR_INVALID_CBOR)?;
    let consumed = usize::try_from(cursor.position()).map_err(|_| ERR_INVALID_CBOR)?;
    if consumed != bytes.len() {
        return Err(ERR_INVALID_CBOR);
    }
    Ok(())
}

/// Enforce fail-closed memory ownership: only the exact owner or a trusted
/// admin caller may read/overwrite a `CV-B2` payload (`W3-S1/C1`).
///
/// # Errors
/// Returns [`ERR_FORBIDDEN_OWNER`] when caller is neither admin nor exact owner.
pub fn check_memory_owner_access(
    owner_agent_id: Option<&str>,
    caller: &str,
    is_admin: bool,
) -> Result<(), &'static str> {
    if is_admin {
        return Ok(());
    }
    match owner_agent_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(owner) if owner == caller => Ok(()),
        _ => Err(ERR_FORBIDDEN_OWNER),
    }
}

/// Server-owned trust registry and policy parameters for `v110` surfaces (`W3-S1/C1`).
///
/// NEVER populated from untrusted request bodies — callers must supply this
/// from daemon `AppState` / configuration / enrolled key directories.
#[derive(Debug, Clone)]
pub struct ServerV110TrustContext {
    /// Active `asi-hard` posture flag derived from server config.
    pub is_asi_hard: bool,
    /// Active federated/multi-node posture flag derived from server config.
    pub is_federated: bool,
    /// Server-enforced post-rollback cooldown window in seconds.
    pub cooldown_secs: u64,
    /// Server-enforced per-outcome fixed-point delta clamp.
    pub clamp_abs_fixed: i64,
    /// Enrolled operator keys authorized to co-sign `D11` agreements.
    pub enrolled_operators: Vec<(ai_memory_security::identity::suite::SuiteId, Vec<u8>)>,
    /// Enrolled peer keys authorized to sign `D12` crypto-erase receipts (`peer_id -> (suite, pk)`).
    pub enrolled_peers:
        std::collections::BTreeMap<String, (ai_memory_security::identity::suite::SuiteId, Vec<u8>)>,
    /// Enrolled verifier Ed25519 keys authorized to sign `D7` skill outcomes (`W3-R2-C1`).
    pub enrolled_verifiers: Vec<Vec<u8>>,
    /// Server-tracked expected 32-byte cold Merkle roots (`outbox_id -> root`).
    pub expected_merkle_roots: std::collections::BTreeMap<String, [u8; 32]>,
}

impl Default for ServerV110TrustContext {
    fn default() -> Self {
        Self {
            is_asi_hard: false,
            is_federated: false,
            cooldown_secs: DEFAULT_QUARANTINE_COOLDOWN_SECS,
            clamp_abs_fixed: DEFAULT_DELTA_CLAMP_FIXED,
            enrolled_operators: Vec::new(),
            enrolled_peers: std::collections::BTreeMap::new(),
            enrolled_verifiers: Vec::new(),
            expected_merkle_roots: std::collections::BTreeMap::new(),
        }
    }
}

impl ServerV110TrustContext {
    /// Active [`QuorumProfile`] strictly derived from server posture.
    #[must_use]
    pub const fn quorum_profile(&self) -> QuorumProfile {
        QuorumProfile::for_deployment(self.is_asi_hard, self.is_federated)
    }

    /// Return `true` iff `pubkey` is enrolled for `D7` skill outcome verification.
    #[must_use]
    pub fn is_verifier_enrolled(&self, pubkey: &[u8]) -> bool {
        !pubkey.is_empty()
            && self
                .enrolled_verifiers
                .iter()
                .any(|k| k.as_slice() == pubkey)
    }
}

/// Current Unix epoch seconds from the server wall clock (`W3-S1/C1`).
#[must_use]
pub fn server_now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Current RFC3339 timestamp from [`ai_memory_core::models::write_clock::WriteClock`].
///
/// # Errors
/// Returns [`ERR_INVALID_OUTCOME_INPUT`] if the clock cannot format.
pub fn server_now_rfc3339() -> Result<String, &'static str> {
    ai_memory_core::models::write_clock::WriteClock::now()
        .map(ai_memory_core::models::write_clock::WriteClock::canonical)
        .map_err(|_| ERR_INVALID_OUTCOME_INPUT)
}

/// Strictly verify a `D7` Ed25519 signature over the canonical CBOR envelope (`W3-S1/C1`).
///
/// # Errors
/// Returns [`ERR_INVALID_SIGNATURE`] on malformed pubkey/sig, suite mismatch, or bad signature.
#[allow(clippy::too_many_arguments)]
pub fn verify_d7_outcome_signature(
    skill_id: &str,
    skill_version: u64,
    verifier_kind: VerifierKind,
    pass: bool,
    metric_ref: &str,
    score_delta_fixed: i64,
    model_generation: &str,
    suite_tag: u64,
    created_at: &str,
    verifier_pubkey: &[u8],
    signature: &[u8],
) -> Result<(), &'static str> {
    use ai_memory_security::envelopes::d7_skill_outcome::{
        SkillOutcomeV1, verify_skill_outcome_v1,
    };
    use ai_memory_security::identity::suite::SuiteId;

    let pk_arr: [u8; ed25519_dalek::PUBLIC_KEY_LENGTH] = verifier_pubkey
        .try_into()
        .map_err(|_| ERR_INVALID_SIGNATURE)?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_arr).map_err(|_| ERR_INVALID_SIGNATURE)?;
    let rec = SkillOutcomeV1 {
        skill_id,
        skill_version,
        verifier_kind,
        pass,
        metric_ref,
        score_delta_fixed,
        model_generation,
        suite_tag,
        created_at,
    };
    verify_skill_outcome_v1(&vk, SuiteId::Ed25519Sha256, &rec, signature)
        .map_err(|_| ERR_INVALID_SIGNATURE)
}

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

/// Anti-echo folded summary of `D7` [`SkillOutcomeSample`] rows (`CV-B6`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SkillOutcomeFoldSummary {
    /// Effective independent outcome count after anti-echo collapsing.
    pub independent_count: usize,
    /// Number of independent outcomes with `pass == false`.
    pub negative_count: usize,
    /// Saturating sum of clamped fixed-point deltas.
    pub net_delta_fixed: i64,
}

/// Fold [`SkillOutcomeSample`] rows with unconditional anti-echo deduplication
/// (`CV-B1` / `CV-B6`). Shared by [`evaluate_skill_rollback`] and the
/// `memory_skill_promote_from_reflection` promotion gate (`#10765`, `#10806`).
#[must_use]
pub fn fold_skill_outcomes(
    samples: &[SkillOutcomeSample],
    profile: QuorumProfile,
    clamp_abs_fixed: i64,
) -> SkillOutcomeFoldSummary {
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
    SkillOutcomeFoldSummary {
        independent_count,
        negative_count,
        net_delta_fixed,
    }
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

    let SkillOutcomeFoldSummary {
        independent_count,
        negative_count,
        net_delta_fixed,
    } = fold_skill_outcomes(samples, profile, clamp_abs_fixed);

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
