// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Lossless chat-compaction snapshot anchors and the formal 4-way continuity
//! verification contract (`#10842`).
//!
//! Stores exact pre-compaction state (`exact_ids`, `paths`, `decisions`,
//! `approvals`, `active_limits`, `open_obligations`, and fingerprinted
//! `memories` digests + `signed_events` chain head) inside an Ed25519-signed
//! `Checkpoint` row without requiring a database schema migration.
//!
//! Both SQLite and PostgreSQL backends collect [`ContinuityEvidence`] from
//! live database state and feed it into the single pure evaluator
//! [`evaluate_continuity_verdict`], guaranteeing byte-identical 4-way
//! continuity classification across backends:
//!
//! 1. [`ContinuityVerdictKind::VerifiedMatch`] — anchor hash, signature, chain
//!    head, and all referenced records match intact.
//! 2. [`ContinuityVerdictKind::AuthorizedInvalidation`] — one or more
//!    referenced records changed or were retired via a valid signed transition
//!    (`supersedes`, `kg_invalidate`, `memory_updated`, `memory_deleted`, or
//!    `d12_erasure_receipt`), reporting `event_seq`, `signer_id`,
//!    `transition_kind`, `lineage_preserved`, `predecessor_state`, and
//!    `predecessor_id`.
//! 3. [`ContinuityVerdictKind::UnauthorizedMismatch`] — anchor signature,
//!    snapshot hash, chain state, or a referenced record disagrees with NO
//!    authorizing signed transition (fail closed; snapshot withheld).
//! 4. [`ContinuityVerdictKind::UnknownPartial`] — verification incomplete due
//!    to `scope_partial`, missing anchor, unsigned anchor, missing off-box
//!    witness, or unavailable verifying key (fail closed; cursor must not
//!    advance).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// `checkpoints.metadata.kind` value identifying a `#10842` compaction snapshot
/// anchor row.
pub const COMPACTION_SNAPSHOT_KIND: &str = "compaction_snapshot";

/// Wire/storage schema version of [`CompactionSnapshotRecord`].
pub const COMPACTION_SNAPSHOT_SCHEMA_VERSION: u8 = 1;

/// Compact verbatim reference prefix embedded into lossy chat summaries:
/// `ai-memory:anchor:<anchor_id>:<sha256_prefix_16>`.
pub const COMPACTION_ANCHOR_REF_PREFIX: &str = "ai-memory:anchor:";

/// Number of lowercase hex characters of `snapshot_sha256` included in
/// [`compaction_anchor_ref`].
pub const COMPACTION_ANCHOR_REF_HASH_HEX_LEN: usize = 16;

/// Maximum items permitted in any single snapshot list (`exact_ids`, `paths`,
/// `decisions`, `approvals`, `active_limits`, `open_obligations`,
/// `referenced_memory_ids`).
pub const MAX_COMPACTION_ITEMS_PER_LIST: usize = 256;

/// Maximum UTF-8 byte length of any single snapshot list item.
pub const MAX_COMPACTION_ITEM_BYTES: usize = 2_048;

/// Maximum UTF-8 byte length of `session_id` or `thread_id`.
pub const MAX_COMPACTION_SESSION_ID_BYTES: usize = 256;

/// Maximum UTF-8 byte length of `summary_hint`.
pub const MAX_COMPACTION_SUMMARY_HINT_BYTES: usize = 4_096;

/// Metadata key carrying the snapshot kind discriminator.
pub const META_KEY_COMPACTION_KIND: &str = "kind";

/// Metadata key carrying the snapshot schema version.
pub const META_KEY_COMPACTION_SCHEMA_VERSION: &str = "schema_version";

/// Metadata key carrying the session identifier.
pub const META_KEY_COMPACTION_SESSION_ID: &str = "session_id";

/// Metadata key carrying the optional thread identifier.
pub const META_KEY_COMPACTION_THREAD_ID: &str = "thread_id";

/// Formal 4-way continuity verification verdict (`#10842`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContinuityVerdictKind {
    /// Anchor hash, signature, chain state, and referenced rows match intact.
    VerifiedMatch,
    /// One or more referenced records changed or retired via a valid signed
    /// transition (`supersedes`, `kg_invalidate`, `memory_updated`,
    /// `memory_deleted`, or `d12_erasure_receipt`).
    AuthorizedInvalidation,
    /// Content, hash, signature, or chain disagrees with NO authorizing signed
    /// transition (tamper or silent corruption — fail closed).
    UnauthorizedMismatch,
    /// Verification incomplete due to `scope_partial`, missing anchor,
    /// unsigned anchor, missing off-box witness, or unavailable verifying key
    /// (fail closed — caller must not advance cursor).
    UnknownPartial,
}

impl ContinuityVerdictKind {
    /// All variants in canonical declaration order (for exhaustive table tests).
    pub const ALL: [Self; 4] = [
        Self::VerifiedMatch,
        Self::AuthorizedInvalidation,
        Self::UnauthorizedMismatch,
        Self::UnknownPartial,
    ];

    /// Canonical snake_case wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedMatch => "verified_match",
            Self::AuthorizedInvalidation => "authorized_invalidation",
            Self::UnauthorizedMismatch => "unauthorized_mismatch",
            Self::UnknownPartial => "unknown_partial",
        }
    }

    /// Returns `true` when the caller must fail closed on this verdict.
    #[must_use]
    pub const fn is_fail_closed(self) -> bool {
        match self {
            Self::VerifiedMatch | Self::AuthorizedInvalidation => false,
            Self::UnauthorizedMismatch | Self::UnknownPartial => true,
        }
    }

    /// Returns `true` when the caller may safely advance its session cursor.
    #[must_use]
    pub const fn can_advance_cursor(self) -> bool {
        !self.is_fail_closed()
    }
}

/// Lineage-retention posture of a predecessor record after an authorized
/// invalidation (`#10842`, Agent4Science `watts_redteam` refinement).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PredecessorState {
    /// Predecessor content remains retained in storage (e.g., `supersedes`,
    /// `kg_invalidate`, `memory_updated`).
    ContentRetained,
    /// Predecessor content was destroyed/tombstoned via an authorized signed
    /// deletion or D12 crypto-erasure receipt.
    TombstonedErased,
}

impl PredecessorState {
    /// Canonical snake_case wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ContentRetained => "content_retained",
            Self::TombstonedErased => "tombstoned_erased",
        }
    }
}

/// Authorizing signed transition class that explains a post-compaction state
/// change without tamper (`#10842`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizedTransitionKind {
    /// A signed `supersedes` link replaced the predecessor while retaining it.
    Supersedes,
    /// A signed `kg_invalidate` (`memory_link.invalidated`) retired a link.
    KgInvalidate,
    /// A signed `memory.updated` audit event recorded an authorized update.
    MemoryUpdated,
    /// A signed `memory.deleted` audit event recorded an authorized deletion.
    MemoryDeleted,
    /// A signed D12 crypto-erasure / `forget_tombstones` receipt retired the
    /// record and destroyed its content.
    D12ErasureReceipt,
}

impl AuthorizedTransitionKind {
    /// All variants in canonical declaration order (for exhaustive table tests).
    pub const ALL: [Self; 5] = [
        Self::Supersedes,
        Self::KgInvalidate,
        Self::MemoryUpdated,
        Self::MemoryDeleted,
        Self::D12ErasureReceipt,
    ];

    /// Canonical snake_case wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supersedes => crate::models::link::MemoryLinkRelation::Supersedes.as_str(),
            Self::KgInvalidate => "kg_invalidate",
            Self::MemoryUpdated => "memory_updated",
            Self::MemoryDeleted => "memory_deleted",
            Self::D12ErasureReceipt => "d12_erasure_receipt",
        }
    }

    /// Whether this authorized transition preserves predecessor content lineage.
    #[must_use]
    pub const fn lineage_preserved(self) -> bool {
        match self {
            Self::Supersedes | Self::KgInvalidate | Self::MemoryUpdated => true,
            Self::MemoryDeleted | Self::D12ErasureReceipt => false,
        }
    }

    /// Predecessor retention state implied by this transition kind.
    #[must_use]
    pub const fn predecessor_state(self) -> PredecessorState {
        if self.lineage_preserved() {
            PredecessorState::ContentRetained
        } else {
            PredecessorState::TombstonedErased
        }
    }
}

/// One verified authorizing transition recorded for a referenced memory ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedTransitionDetail {
    pub memory_id: String,
    pub transition_kind: AuthorizedTransitionKind,
    pub event_seq: i64,
    pub signer_id: String,
    pub lineage_preserved: bool,
    pub predecessor_state: PredecessorState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub predecessor_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub successor_id: Option<String>,
}

impl AuthorizedTransitionDetail {
    /// Construct a detail whose `lineage_preserved` and `predecessor_state`
    /// are derived structurally from `transition_kind` (CBC-02).
    #[must_use]
    pub fn new(
        memory_id: String,
        transition_kind: AuthorizedTransitionKind,
        event_seq: i64,
        signer_id: String,
        successor_id: Option<String>,
    ) -> Self {
        let predecessor_id = Some(memory_id.clone());
        Self {
            memory_id,
            transition_kind,
            event_seq,
            signer_id,
            lineage_preserved: transition_kind.lineage_preserved(),
            predecessor_state: transition_kind.predecessor_state(),
            predecessor_id,
            successor_id,
        }
    }
}

/// Validated caller input for creating a lossless chat-compaction snapshot
/// anchor (`#10842`). Constructed exclusively through [`Self::parse`]
/// (CBC-03 / CBC-06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionSnapshotInput {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub exact_ids: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub decisions: Vec<String>,
    #[serde(default)]
    pub approvals: Vec<String>,
    #[serde(default)]
    pub active_limits: Vec<String>,
    #[serde(default)]
    pub open_obligations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_hint: Option<String>,
    #[serde(default)]
    pub referenced_memory_ids: Vec<String>,
    #[serde(default)]
    pub scope_partial: bool,
}

impl CompactionSnapshotInput {
    /// Parse and validate a caller-supplied JSON object into a bounded,
    /// control-character-clean [`CompactionSnapshotInput`].
    ///
    /// # Errors
    /// Returns an exact human-readable refusal string when the input is not a
    /// JSON object, `session_id` is missing/blank/oversized, any list exceeds
    /// [`MAX_COMPACTION_ITEMS_PER_LIST`], or any string contains disallowed
    /// control characters or exceeds its byte bound.
    pub fn parse(value: &Value) -> Result<Self, String> {
        let obj = value
            .as_object()
            .ok_or_else(|| "compaction_snapshot must be a JSON object".to_string())?;
        let session_id = parse_required_string(
            obj.get(META_KEY_COMPACTION_SESSION_ID),
            "compaction_snapshot.session_id",
            MAX_COMPACTION_SESSION_ID_BYTES,
        )?;
        let thread_id = parse_optional_string(
            obj.get(META_KEY_COMPACTION_THREAD_ID),
            "compaction_snapshot.thread_id",
            MAX_COMPACTION_SESSION_ID_BYTES,
        )?;
        let exact_ids = parse_string_list(obj.get("exact_ids"), "compaction_snapshot.exact_ids")?;
        let paths = parse_string_list(obj.get("paths"), "compaction_snapshot.paths")?;
        let decisions = parse_string_list(obj.get("decisions"), "compaction_snapshot.decisions")?;
        let approvals = parse_string_list(obj.get("approvals"), "compaction_snapshot.approvals")?;
        let active_limits = parse_string_list(
            obj.get("active_limits"),
            "compaction_snapshot.active_limits",
        )?;
        let open_obligations = parse_string_list(
            obj.get("open_obligations"),
            "compaction_snapshot.open_obligations",
        )?;
        let referenced_memory_ids = parse_string_list(
            obj.get("referenced_memory_ids"),
            "compaction_snapshot.referenced_memory_ids",
        )?;
        let summary_hint = parse_optional_multiline_string(
            obj.get("summary_hint"),
            "compaction_snapshot.summary_hint",
            MAX_COMPACTION_SUMMARY_HINT_BYTES,
        )?;
        let scope_partial = match obj.get("scope_partial") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err("compaction_snapshot.scope_partial must be a boolean".to_string());
            }
        };

        Ok(Self {
            session_id,
            thread_id,
            exact_ids,
            paths,
            decisions,
            approvals,
            active_limits,
            open_obligations,
            summary_hint,
            referenced_memory_ids,
            scope_partial,
        })
    }

    /// Deduplicated ordered list of candidate memory IDs to fingerprint at
    /// snapshot creation time (union of `referenced_memory_ids` and `exact_ids`).
    #[must_use]
    pub fn candidate_memory_ids(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.referenced_memory_ids.len() + self.exact_ids.len());
        for id in self
            .referenced_memory_ids
            .iter()
            .chain(self.exact_ids.iter())
        {
            if !out.contains(id) {
                out.push(id.clone());
            }
        }
        out
    }
}

/// Cryptographic digest of one referenced `memories` row captured at
/// pre-compaction snapshot time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemorySnapshotDigest {
    pub id: String,
    pub namespace: String,
    pub content_sha256: String,
    pub version: i64,
    pub lifecycle_state: String,
    pub updated_at: String,
}

impl MemorySnapshotDigest {
    /// Compute a digest for a live [`crate::models::Memory`] row.
    #[must_use]
    pub fn from_memory(mem: &crate::models::Memory) -> Self {
        Self {
            id: mem.id.clone(),
            namespace: mem.namespace.clone(),
            content_sha256: content_sha256_hex(&mem.content),
            version: mem.version,
            lifecycle_state: mem.lifecycle_state.as_str().to_string(),
            updated_at: mem.updated_at.clone(),
        }
    }
}

/// Lossless compaction snapshot record persisted inside `checkpoints.condition`
/// and cryptographically covered by `SignableCheckpointResolutionV2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionSnapshotRecord {
    pub schema_version: u8,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub exact_ids: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub decisions: Vec<String>,
    #[serde(default)]
    pub approvals: Vec<String>,
    #[serde(default)]
    pub active_limits: Vec<String>,
    #[serde(default)]
    pub open_obligations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_hint: Option<String>,
    #[serde(default)]
    pub scope_partial: bool,
    pub chain_head_seq: i64,
    pub chain_head_hash: String,
    #[serde(default)]
    pub memory_digests: BTreeMap<String, MemorySnapshotDigest>,
}

/// Return payload when a compaction snapshot anchor is created.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionAnchorCreated {
    pub anchor_id: String,
    pub compaction_anchor_ref: String,
    pub snapshot_sha256: String,
    pub attest_level: String,
    pub chain_head_seq: i64,
    pub fingerprinted_memories: usize,
    pub checkpoint: crate::models::Checkpoint,
}

/// Observed state of one referenced memory row gathered from either SQLite or
/// PostgreSQL for [`evaluate_continuity_verdict`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryContinuityProbe {
    /// Row exists and its content hash, version, and lifecycle state match the
    /// snapshot digest, with optional post-snapshot authorizing transitions
    /// (such as a `supersedes` link or `kg_invalidate`).
    Intact {
        transitions: Vec<AuthorizedTransitionDetail>,
    },
    /// Row exists but its content hash, version, or lifecycle state changed.
    Changed {
        detail: String,
        transitions: Vec<AuthorizedTransitionDetail>,
    },
    /// Row is no longer present in `memories`.
    Missing {
        transitions: Vec<AuthorizedTransitionDetail>,
    },
    /// Row exists but is outside the caller's visibility scope (`scope_partial`).
    VisibilityWithheld,
}

/// Backend-agnostic evidence bundle fed into [`evaluate_continuity_verdict`].
#[derive(Debug, Clone)]
pub struct ContinuityEvidence {
    pub anchor_id: String,
    pub anchor_found: bool,
    pub is_compaction_snapshot: bool,
    pub record: Option<CompactionSnapshotRecord>,
    pub stored_snapshot_sha256: Option<String>,
    pub anchor_signed: bool,
    pub anchor_signature_valid: bool,
    pub pubkey_pin_matches: bool,
    pub verifying_key_unavailable: bool,
    pub offbox_witness_missing: bool,
    pub visibility_scope_partial: bool,
    pub chain_intact: bool,
    pub chain_error: Option<String>,
    pub db_head_seq: i64,
    pub anchored_seq_hash_matches: bool,
    pub memory_probes: BTreeMap<String, MemoryContinuityProbe>,
}

/// Formal 4-way continuity verification report returned by
/// `memory_checkpoint_verify` and `memory_session_start(restore_anchor_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinuityVerificationReport {
    pub anchor_id: String,
    pub verdict: ContinuityVerdictKind,
    pub fail_closed: bool,
    pub can_advance_cursor: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compaction_anchor_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lineage_preserved: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub predecessor_state: Option<PredecessorState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub predecessor_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_seq: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transition_kind: Option<AuthorizedTransitionKind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorizing_transitions: Vec<AuthorizedTransitionDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mismatch_details: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partial_reasons: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<CompactionSnapshotRecord>,
}

/// Compute lowercase hex SHA-256 of UTF-8 memory content.
#[must_use]
pub fn content_sha256_hex(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hex::encode(hasher.finalize())
}

/// Compute deterministic lowercase hex SHA-256 over [`CompactionSnapshotRecord`].
///
/// Uses domain separation and canonical `serde_json` encoding (field order is
/// fixed by the struct definition and `memory_digests` is a `BTreeMap`).
#[must_use]
pub fn canonical_snapshot_sha256(record: &CompactionSnapshotRecord) -> String {
    let bytes = serde_json::to_vec(record).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(b"ai-memory/compaction-snapshot/v1\0");
    hasher.update(&bytes);
    hex::encode(hasher.finalize())
}

/// Format the compact verbatim anchor reference embedded into lossy chat
/// summaries: `ai-memory:anchor:<anchor_id>:<first_16_hex>`.
#[must_use]
pub fn compaction_anchor_ref(anchor_id: &str, snapshot_sha256: &str) -> String {
    let short: String = snapshot_sha256
        .chars()
        .take(COMPACTION_ANCHOR_REF_HASH_HEX_LEN)
        .collect();
    format!("{COMPACTION_ANCHOR_REF_PREFIX}{anchor_id}:{short}")
}

/// Returns `true` when `metadata` identifies a `#10842` compaction snapshot
/// anchor row.
#[must_use]
pub fn is_compaction_snapshot_metadata(metadata: &Value) -> bool {
    metadata
        .get(META_KEY_COMPACTION_KIND)
        .and_then(Value::as_str)
        == Some(COMPACTION_SNAPSHOT_KIND)
}

/// Pure, backend-agnostic evaluator for the formal 4-way continuity verdict
/// (`#10842`).
///
/// Precedence (strictly fail-closed):
/// 1. Any tamper / hash / signature / chain / unsigned-mutation discrepancy ->
///    [`ContinuityVerdictKind::UnauthorizedMismatch`] (`snapshot: None`).
/// 2. Any incomplete verification condition (missing anchor, unsigned anchor,
///    missing verifying key, `scope_partial`, missing off-box witness) ->
///    [`ContinuityVerdictKind::UnknownPartial`].
/// 3. Any verified authorizing signed transition ->
///    [`ContinuityVerdictKind::AuthorizedInvalidation`] with top-level and
///    per-record lineage/predecessor metadata.
/// 4. Otherwise -> [`ContinuityVerdictKind::VerifiedMatch`].
#[must_use]
pub fn evaluate_continuity_verdict(evidence: ContinuityEvidence) -> ContinuityVerificationReport {
    if !evidence.anchor_found {
        return unknown_partial_report(
            evidence.anchor_id,
            None,
            None,
            vec!["anchor_not_found".to_string()],
        );
    }
    if !evidence.is_compaction_snapshot {
        return unknown_partial_report(
            evidence.anchor_id,
            None,
            None,
            vec!["checkpoint_is_not_compaction_snapshot".to_string()],
        );
    }

    let mut mismatches = Vec::new();
    let mut partials = Vec::new();
    let mut transitions = Vec::new();

    let Some(record) = evidence.record else {
        mismatches.push("compaction_snapshot_payload_corrupt".to_string());
        return unauthorized_mismatch_report(evidence.anchor_id, None, mismatches);
    };

    let computed_sha = canonical_snapshot_sha256(&record);
    let anchor_ref = compaction_anchor_ref(&evidence.anchor_id, &computed_sha);

    match evidence.stored_snapshot_sha256.as_deref() {
        Some(stored) if stored == computed_sha => {}
        Some(_) => mismatches.push("snapshot_hash_mismatch".to_string()),
        None => mismatches.push("snapshot_hash_missing".to_string()),
    }

    if !evidence.anchor_signed {
        partials.push("anchor_unsigned".to_string());
    } else if evidence.verifying_key_unavailable {
        partials.push("verifying_key_unavailable".to_string());
    } else if !evidence.anchor_signature_valid {
        mismatches.push("anchor_signature_invalid".to_string());
    } else if !evidence.pubkey_pin_matches {
        mismatches.push("anchor_pubkey_pin_mismatch".to_string());
    }

    if !evidence.chain_intact {
        let detail = evidence.chain_error.map_or_else(
            || "signed_events_chain_broken".to_string(),
            |e| format!("signed_events_chain_broken: {e}"),
        );
        mismatches.push(detail);
    } else if evidence.db_head_seq < record.chain_head_seq {
        mismatches.push(format!(
            "signed_events_rollback: db_head_seq={} < anchor_chain_head_seq={}",
            evidence.db_head_seq, record.chain_head_seq
        ));
    } else if record.chain_head_seq > 0 && !evidence.anchored_seq_hash_matches {
        mismatches.push(format!(
            "signed_events_head_mismatch: sequence={} hash diverged",
            record.chain_head_seq
        ));
    }

    if record.scope_partial {
        partials.push("scope_partial_truncation".to_string());
    }
    if evidence.visibility_scope_partial {
        partials.push("visibility_scope_partial".to_string());
    }
    if evidence.offbox_witness_missing {
        partials.push("missing_offbox_witness".to_string());
    }

    for (mem_id, probe) in evidence.memory_probes {
        match probe {
            MemoryContinuityProbe::Intact {
                transitions: row_transitions,
            } => {
                transitions.extend(row_transitions);
            }
            MemoryContinuityProbe::Changed {
                detail,
                transitions: row_transitions,
            } => {
                if row_transitions.is_empty() {
                    mismatches.push(format!("unsigned_memory_tamper:{mem_id}:{detail}"));
                } else {
                    transitions.extend(row_transitions);
                }
            }
            MemoryContinuityProbe::Missing {
                transitions: row_transitions,
            } => {
                if row_transitions.is_empty() {
                    mismatches.push(format!("unsigned_memory_missing:{mem_id}"));
                } else {
                    transitions.extend(row_transitions);
                }
            }
            MemoryContinuityProbe::VisibilityWithheld => {
                partials.push(format!("visibility_withheld:{mem_id}"));
            }
        }
    }

    if !mismatches.is_empty() {
        return unauthorized_mismatch_report(evidence.anchor_id, Some(computed_sha), mismatches);
    }
    if !partials.is_empty() {
        return unknown_partial_report(
            evidence.anchor_id,
            Some(computed_sha),
            Some(record),
            partials,
        );
    }
    if !transitions.is_empty() {
        transitions.sort_by(|a, b| {
            a.event_seq
                .cmp(&b.event_seq)
                .then_with(|| a.memory_id.cmp(&b.memory_id))
        });
        let all_lineage_preserved = transitions.iter().all(|t| t.lineage_preserved);
        let summary_state = if all_lineage_preserved {
            PredecessorState::ContentRetained
        } else {
            PredecessorState::TombstonedErased
        };
        let primary = transitions
            .iter()
            .find(|t| !t.lineage_preserved)
            .or_else(|| transitions.first());
        let verdict = ContinuityVerdictKind::AuthorizedInvalidation;
        return ContinuityVerificationReport {
            anchor_id: evidence.anchor_id,
            verdict,
            fail_closed: verdict.is_fail_closed(),
            can_advance_cursor: verdict.can_advance_cursor(),
            snapshot_sha256: Some(computed_sha),
            compaction_anchor_ref: Some(anchor_ref),
            lineage_preserved: Some(all_lineage_preserved),
            predecessor_state: Some(summary_state),
            predecessor_id: primary.and_then(|t| t.predecessor_id.clone()),
            event_seq: primary.map(|t| t.event_seq),
            signer_id: primary.map(|t| t.signer_id.clone()),
            transition_kind: primary.map(|t| t.transition_kind),
            authorizing_transitions: transitions,
            mismatch_details: Vec::new(),
            partial_reasons: Vec::new(),
            snapshot: Some(record),
        };
    }

    let verdict = ContinuityVerdictKind::VerifiedMatch;
    ContinuityVerificationReport {
        anchor_id: evidence.anchor_id,
        verdict,
        fail_closed: verdict.is_fail_closed(),
        can_advance_cursor: verdict.can_advance_cursor(),
        snapshot_sha256: Some(computed_sha),
        compaction_anchor_ref: Some(anchor_ref),
        lineage_preserved: None,
        predecessor_state: None,
        predecessor_id: None,
        event_seq: None,
        signer_id: None,
        transition_kind: None,
        authorizing_transitions: Vec::new(),
        mismatch_details: Vec::new(),
        partial_reasons: Vec::new(),
        snapshot: Some(record),
    }
}

fn unauthorized_mismatch_report(
    anchor_id: String,
    snapshot_sha256: Option<String>,
    mismatch_details: Vec<String>,
) -> ContinuityVerificationReport {
    let verdict = ContinuityVerdictKind::UnauthorizedMismatch;
    ContinuityVerificationReport {
        anchor_id,
        verdict,
        fail_closed: verdict.is_fail_closed(),
        can_advance_cursor: verdict.can_advance_cursor(),
        snapshot_sha256,
        compaction_anchor_ref: None,
        lineage_preserved: None,
        predecessor_state: None,
        predecessor_id: None,
        event_seq: None,
        signer_id: None,
        transition_kind: None,
        authorizing_transitions: Vec::new(),
        mismatch_details,
        partial_reasons: Vec::new(),
        snapshot: None,
    }
}

fn unknown_partial_report(
    anchor_id: String,
    snapshot_sha256: Option<String>,
    snapshot: Option<CompactionSnapshotRecord>,
    partial_reasons: Vec<String>,
) -> ContinuityVerificationReport {
    let verdict = ContinuityVerdictKind::UnknownPartial;
    let compaction_anchor_ref = snapshot_sha256
        .as_deref()
        .map(|sha| compaction_anchor_ref(&anchor_id, sha));
    ContinuityVerificationReport {
        anchor_id,
        verdict,
        fail_closed: verdict.is_fail_closed(),
        can_advance_cursor: verdict.can_advance_cursor(),
        snapshot_sha256,
        compaction_anchor_ref,
        lineage_preserved: None,
        predecessor_state: None,
        predecessor_id: None,
        event_seq: None,
        signer_id: None,
        transition_kind: None,
        authorizing_transitions: Vec::new(),
        mismatch_details: Vec::new(),
        partial_reasons,
        snapshot,
    }
}

fn reject_control_chars(s: &str, field: &str, allow_newlines: bool) -> Result<(), String> {
    let bad = s.chars().any(|c| {
        if allow_newlines && matches!(c, '\n' | '\r' | '\t') {
            return false;
        }
        c.is_control()
    });
    if bad {
        return Err(format!("{field} contains disallowed control characters"));
    }
    Ok(())
}

fn check_max_bytes(s: &str, field: &str, max_bytes: usize) -> Result<(), String> {
    if s.len() > max_bytes {
        return Err(format!(
            "{field} exceeds maximum length of {max_bytes} bytes"
        ));
    }
    Ok(())
}

fn parse_required_string(
    val: Option<&Value>,
    field: &str,
    max_bytes: usize,
) -> Result<String, String> {
    let s = val
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{field} is required and must be a non-empty string"))?;
    check_max_bytes(s, field, max_bytes)?;
    reject_control_chars(s, field, false)?;
    Ok(s.to_string())
}

fn parse_optional_string(
    val: Option<&Value>,
    field: &str,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            check_max_bytes(trimmed, field, max_bytes)?;
            reject_control_chars(trimmed, field, false)?;
            Ok(Some(trimmed.to_string()))
        }
        Some(_) => Err(format!("{field} must be a string")),
    }
}

fn parse_optional_multiline_string(
    val: Option<&Value>,
    field: &str,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            check_max_bytes(trimmed, field, max_bytes)?;
            reject_control_chars(trimmed, field, true)?;
            Ok(Some(trimmed.to_string()))
        }
        Some(_) => Err(format!("{field} must be a string")),
    }
}

fn parse_string_list(val: Option<&Value>, field: &str) -> Result<Vec<String>, String> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v
        .as_array()
        .ok_or_else(|| format!("{field} must be an array of strings"))?;
    if arr.len() > MAX_COMPACTION_ITEMS_PER_LIST {
        return Err(format!(
            "{field} exceeds maximum of {MAX_COMPACTION_ITEMS_PER_LIST} items"
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item
            .as_str()
            .ok_or_else(|| format!("{field}[{idx}] must be a string"))?;
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(format!("{field}[{idx}] must not be empty"));
        }
        if trimmed.len() > MAX_COMPACTION_ITEM_BYTES {
            return Err(format!(
                "{field}[{idx}] exceeds maximum length of {MAX_COMPACTION_ITEM_BYTES} bytes"
            ));
        }
        reject_control_chars(trimmed, field, false)?;
        out.push(trimmed.to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_record() -> CompactionSnapshotRecord {
        CompactionSnapshotRecord {
            schema_version: COMPACTION_SNAPSHOT_SCHEMA_VERSION,
            session_id: "sess-10842".to_string(),
            thread_id: Some("thread-1".to_string()),
            exact_ids: vec!["mem-1".to_string(), "PR-10842".to_string()],
            paths: vec!["src/cli/witness.rs".to_string()],
            decisions: vec!["use zero-migration checkpoint anchor".to_string()],
            approvals: vec!["operator approved v1.1.0".to_string()],
            active_limits: vec!["tools/list <= 8450 tokens".to_string()],
            open_obligations: vec!["verify PG 19 parity".to_string()],
            summary_hint: Some("Wave 1B-2 compaction".to_string()),
            scope_partial: false,
            chain_head_seq: 7,
            chain_head_hash: "aa".repeat(32),
            memory_digests: BTreeMap::new(),
        }
    }

    fn clean_evidence(record: CompactionSnapshotRecord) -> ContinuityEvidence {
        let sha = canonical_snapshot_sha256(&record);
        ContinuityEvidence {
            anchor_id: "anchor-1".to_string(),
            anchor_found: true,
            is_compaction_snapshot: true,
            record: Some(record),
            stored_snapshot_sha256: Some(sha),
            anchor_signed: true,
            anchor_signature_valid: true,
            pubkey_pin_matches: true,
            verifying_key_unavailable: false,
            offbox_witness_missing: false,
            visibility_scope_partial: false,
            chain_intact: true,
            chain_error: None,
            db_head_seq: 7,
            anchored_seq_hash_matches: true,
            memory_probes: BTreeMap::new(),
        }
    }

    #[test]
    fn verdict_enum_exhaustive_fail_closed_contract() {
        let table = [
            (
                ContinuityVerdictKind::VerifiedMatch,
                "verified_match",
                false,
                true,
            ),
            (
                ContinuityVerdictKind::AuthorizedInvalidation,
                "authorized_invalidation",
                false,
                true,
            ),
            (
                ContinuityVerdictKind::UnauthorizedMismatch,
                "unauthorized_mismatch",
                true,
                false,
            ),
            (
                ContinuityVerdictKind::UnknownPartial,
                "unknown_partial",
                true,
                false,
            ),
        ];
        assert_eq!(table.len(), ContinuityVerdictKind::ALL.len());
        for (kind, wire, fail_closed, can_advance) in table {
            assert_eq!(kind.as_str(), wire);
            assert_eq!(kind.is_fail_closed(), fail_closed);
            assert_eq!(kind.can_advance_cursor(), can_advance);
        }
    }

    #[test]
    fn transition_kind_lineage_and_predecessor_state_table() {
        let table = [
            (
                AuthorizedTransitionKind::Supersedes,
                "supersedes",
                true,
                PredecessorState::ContentRetained,
            ),
            (
                AuthorizedTransitionKind::KgInvalidate,
                "kg_invalidate",
                true,
                PredecessorState::ContentRetained,
            ),
            (
                AuthorizedTransitionKind::MemoryUpdated,
                "memory_updated",
                true,
                PredecessorState::ContentRetained,
            ),
            (
                AuthorizedTransitionKind::MemoryDeleted,
                "memory_deleted",
                false,
                PredecessorState::TombstonedErased,
            ),
            (
                AuthorizedTransitionKind::D12ErasureReceipt,
                "d12_erasure_receipt",
                false,
                PredecessorState::TombstonedErased,
            ),
        ];
        assert_eq!(table.len(), AuthorizedTransitionKind::ALL.len());
        for (kind, wire, preserved, state) in table {
            assert_eq!(kind.as_str(), wire);
            assert_eq!(kind.lineage_preserved(), preserved);
            assert_eq!(kind.predecessor_state(), state);
        }
    }

    #[test]
    fn parse_rejects_degenerate_and_oversized_inputs() {
        assert_eq!(
            CompactionSnapshotInput::parse(&json!("not-an-object")).unwrap_err(),
            "compaction_snapshot must be a JSON object"
        );
        assert_eq!(
            CompactionSnapshotInput::parse(&json!({})).unwrap_err(),
            "compaction_snapshot.session_id is required and must be a non-empty string"
        );
        assert_eq!(
            CompactionSnapshotInput::parse(&json!({"session_id": "   "})).unwrap_err(),
            "compaction_snapshot.session_id is required and must be a non-empty string"
        );
        assert!(
            CompactionSnapshotInput::parse(&json!({"session_id": "ok\nline"}))
                .unwrap_err()
                .contains("control characters")
        );
        let too_many: Vec<String> = (0..=MAX_COMPACTION_ITEMS_PER_LIST)
            .map(|i| format!("id-{i}"))
            .collect();
        assert!(
            CompactionSnapshotInput::parse(&json!({"session_id": "s1", "exact_ids": too_many}))
                .unwrap_err()
                .contains("exceeds maximum of")
        );
        let too_long = "x".repeat(MAX_COMPACTION_ITEM_BYTES + 1);
        assert!(
            CompactionSnapshotInput::parse(&json!({"session_id": "s1", "paths": [too_long]}))
                .unwrap_err()
                .contains("exceeds maximum length")
        );
    }

    #[test]
    fn evaluate_verified_match_and_authorized_invalidation_and_mismatch_and_partial() {
        // 1. verified_match
        let ok = evaluate_continuity_verdict(clean_evidence(sample_record()));
        assert_eq!(ok.verdict, ContinuityVerdictKind::VerifiedMatch);
        assert!(!ok.fail_closed);
        assert!(ok.can_advance_cursor);
        assert!(ok.snapshot.is_some());

        // 2a. authorized_invalidation (lineage-preserving supersedes)
        let mut ev = clean_evidence(sample_record());
        ev.memory_probes.insert(
            "mem-1".to_string(),
            MemoryContinuityProbe::Intact {
                transitions: vec![AuthorizedTransitionDetail::new(
                    "mem-1".to_string(),
                    AuthorizedTransitionKind::Supersedes,
                    12,
                    "ai:editor".to_string(),
                    Some("mem-2".to_string()),
                )],
            },
        );
        let sup = evaluate_continuity_verdict(ev);
        assert_eq!(sup.verdict, ContinuityVerdictKind::AuthorizedInvalidation);
        assert_eq!(sup.lineage_preserved, Some(true));
        assert_eq!(
            sup.predecessor_state,
            Some(PredecessorState::ContentRetained)
        );
        assert_eq!(sup.predecessor_id.as_deref(), Some("mem-1"));
        assert_eq!(sup.event_seq, Some(12));
        assert_eq!(sup.signer_id.as_deref(), Some("ai:editor"));

        // 2b. authorized_invalidation (content-destroying D12 erasure)
        let mut ev = clean_evidence(sample_record());
        ev.memory_probes.insert(
            "mem-1".to_string(),
            MemoryContinuityProbe::Missing {
                transitions: vec![AuthorizedTransitionDetail::new(
                    "mem-1".to_string(),
                    AuthorizedTransitionKind::D12ErasureReceipt,
                    15,
                    "ai:gdpr".to_string(),
                    None,
                )],
            },
        );
        let erased = evaluate_continuity_verdict(ev);
        assert_eq!(
            erased.verdict,
            ContinuityVerdictKind::AuthorizedInvalidation
        );
        assert_eq!(erased.lineage_preserved, Some(false));
        assert_eq!(
            erased.predecessor_state,
            Some(PredecessorState::TombstonedErased)
        );

        // 3. unauthorized_mismatch (unsigned tamper wins over everything, withholds snapshot)
        let mut ev = clean_evidence(sample_record());
        ev.memory_probes.insert(
            "mem-1".to_string(),
            MemoryContinuityProbe::Changed {
                detail: "content_sha256_mismatch".to_string(),
                transitions: Vec::new(),
            },
        );
        let mismatch = evaluate_continuity_verdict(ev);
        assert_eq!(
            mismatch.verdict,
            ContinuityVerdictKind::UnauthorizedMismatch
        );
        assert!(mismatch.fail_closed);
        assert!(!mismatch.can_advance_cursor);
        assert!(mismatch.snapshot.is_none());
        assert!(
            mismatch
                .mismatch_details
                .iter()
                .any(|d| d.contains("unsigned_memory_tamper:mem-1"))
        );

        // 4. unknown_partial (scope_partial fails closed and blocks cursor advance)
        let mut rec = sample_record();
        rec.scope_partial = true;
        let partial = evaluate_continuity_verdict(clean_evidence(rec));
        assert_eq!(partial.verdict, ContinuityVerdictKind::UnknownPartial);
        assert!(partial.fail_closed);
        assert!(!partial.can_advance_cursor);
        assert!(
            partial
                .partial_reasons
                .iter()
                .any(|r| r == "scope_partial_truncation")
        );
    }

    #[test]
    fn parse_covers_optional_strings_multiline_lists_and_type_errors() {
        // Multiline summary_hint allows \n, \r, \t; whitespace-only optional fields become None; null list becomes empty.
        let parsed = CompactionSnapshotInput::parse(&json!({
            "session_id": "sess-ok",
            "thread_id": "   ",
            "summary_hint": "line1\nline2\r\tindented",
            "exact_ids": null,
            "scope_partial": true
        }))
        .expect("valid compaction snapshot input");
        assert_eq!(parsed.thread_id, None);
        assert_eq!(
            parsed.summary_hint.as_deref(),
            Some("line1\nline2\r\tindented")
        );
        assert!(parsed.exact_ids.is_empty());
        assert!(parsed.scope_partial);

        let blank_summary = CompactionSnapshotInput::parse(&json!({
            "session_id": "sess-ok",
            "summary_hint": "   \t\n  "
        }))
        .expect("blank summary becomes None");
        assert_eq!(blank_summary.summary_hint, None);

        assert!(
            CompactionSnapshotInput::parse(&json!({"session_id": "s", "scope_partial": "yes"}))
                .expect_err("non-bool scope_partial")
                .contains("boolean")
        );
        assert!(
            CompactionSnapshotInput::parse(&json!({"session_id": "s", "thread_id": 123}))
                .expect_err("non-string thread_id")
                .contains("must be a string")
        );
        assert!(
            CompactionSnapshotInput::parse(&json!({"session_id": "s", "summary_hint": 123}))
                .expect_err("non-string summary_hint")
                .contains("must be a string")
        );
        assert!(
            CompactionSnapshotInput::parse(&json!({
                "session_id": "s",
                "summary_hint": "x".repeat(MAX_COMPACTION_SUMMARY_HINT_BYTES + 1)
            }))
            .expect_err("oversized summary_hint")
            .contains("exceeds maximum length")
        );
        assert!(
            CompactionSnapshotInput::parse(&json!({"session_id": "s", "exact_ids": "not-arr"}))
                .expect_err("non-array list")
                .contains("array of strings")
        );
        assert!(
            CompactionSnapshotInput::parse(&json!({"session_id": "s", "exact_ids": [42]}))
                .expect_err("non-string list element")
                .contains("must be a string")
        );
        assert!(
            CompactionSnapshotInput::parse(&json!({"session_id": "s", "exact_ids": ["   "]}))
                .expect_err("empty list element")
                .contains("must not be empty")
        );
    }

    #[test]
    fn evaluate_covers_all_mismatch_partial_chain_and_transition_sort_paths() {
        // Not a compaction snapshot -> unknown_partial.
        let mut not_snap = clean_evidence(sample_record());
        not_snap.is_compaction_snapshot = false;
        let rep = evaluate_continuity_verdict(not_snap);
        assert_eq!(rep.verdict, ContinuityVerdictKind::UnknownPartial);
        assert!(
            rep.partial_reasons
                .iter()
                .any(|r| r == "checkpoint_is_not_compaction_snapshot")
        );

        // Missing/corrupt record -> unauthorized_mismatch.
        let mut no_rec = clean_evidence(sample_record());
        no_rec.record = None;
        let rep = evaluate_continuity_verdict(no_rec);
        assert_eq!(rep.verdict, ContinuityVerdictKind::UnauthorizedMismatch);
        assert!(
            rep.mismatch_details
                .iter()
                .any(|m| m == "compaction_snapshot_payload_corrupt")
        );

        // Hash mismatch + broken chain (without detail) + missing memory without transitions.
        let mut ev1 = clean_evidence(sample_record());
        ev1.stored_snapshot_sha256 = Some("00".repeat(32));
        ev1.chain_intact = false;
        ev1.chain_error = None;
        ev1.memory_probes.insert(
            "mem-missing".to_string(),
            MemoryContinuityProbe::Missing {
                transitions: Vec::new(),
            },
        );
        let rep1 = evaluate_continuity_verdict(ev1);
        assert_eq!(rep1.verdict, ContinuityVerdictKind::UnauthorizedMismatch);
        assert!(
            rep1.mismatch_details
                .iter()
                .any(|m| m == "snapshot_hash_mismatch")
        );
        assert!(
            rep1.mismatch_details
                .iter()
                .any(|m| m == "signed_events_chain_broken")
        );
        assert!(
            rep1.mismatch_details
                .iter()
                .any(|m| m == "unsigned_memory_missing:mem-missing")
        );

        // Partial-only paths (no mismatches): unsigned anchor + visibility_scope_partial + withheld.
        let mut ev1p = clean_evidence(sample_record());
        ev1p.anchor_signed = false;
        ev1p.visibility_scope_partial = true;
        ev1p.memory_probes.insert(
            "mem-withheld".to_string(),
            MemoryContinuityProbe::VisibilityWithheld,
        );
        let rep1p = evaluate_continuity_verdict(ev1p);
        assert_eq!(rep1p.verdict, ContinuityVerdictKind::UnknownPartial);
        assert!(rep1p.partial_reasons.iter().any(|r| r == "anchor_unsigned"));
        assert!(
            rep1p
                .partial_reasons
                .iter()
                .any(|r| r == "visibility_scope_partial")
        );
        assert!(
            rep1p
                .partial_reasons
                .iter()
                .any(|r| r == "visibility_withheld:mem-withheld")
        );

        // Partial-only path: verifying_key_unavailable.
        let mut ev2p = clean_evidence(sample_record());
        ev2p.verifying_key_unavailable = true;
        let rep2p = evaluate_continuity_verdict(ev2p);
        assert_eq!(rep2p.verdict, ContinuityVerdictKind::UnknownPartial);
        assert!(
            rep2p
                .partial_reasons
                .iter()
                .any(|r| r == "verifying_key_unavailable")
        );

        // Missing hash + broken chain with detail.
        let mut ev2 = clean_evidence(sample_record());
        ev2.stored_snapshot_sha256 = None;
        ev2.chain_intact = false;
        ev2.chain_error = Some("gap at seq 5".to_string());
        let rep2 = evaluate_continuity_verdict(ev2);
        assert!(
            rep2.mismatch_details
                .iter()
                .any(|m| m == "snapshot_hash_missing")
        );
        assert!(
            rep2.mismatch_details
                .iter()
                .any(|m| m == "signed_events_chain_broken: gap at seq 5")
        );

        // Invalid signature + chain rollback.
        let mut ev3 = clean_evidence(sample_record());
        ev3.anchor_signature_valid = false;
        ev3.db_head_seq = 2;
        let rep3 = evaluate_continuity_verdict(ev3);
        assert!(
            rep3.mismatch_details
                .iter()
                .any(|m| m == "anchor_signature_invalid")
        );
        assert!(
            rep3.mismatch_details
                .iter()
                .any(|m| m.starts_with("signed_events_rollback:"))
        );

        // Pubkey pin mismatch + head hash diverged.
        let mut ev4 = clean_evidence(sample_record());
        ev4.pubkey_pin_matches = false;
        ev4.anchored_seq_hash_matches = false;
        let rep4 = evaluate_continuity_verdict(ev4);
        assert!(
            rep4.mismatch_details
                .iter()
                .any(|m| m == "anchor_pubkey_pin_mismatch")
        );
        assert!(
            rep4.mismatch_details
                .iter()
                .any(|m| m.starts_with("signed_events_head_mismatch:"))
        );

        // Changed probe WITH authorized transitions + sorting across multiple transitions.
        let mut ev5 = clean_evidence(sample_record());
        ev5.memory_probes.insert(
            "mem-b".to_string(),
            MemoryContinuityProbe::Changed {
                detail: "updated".to_string(),
                transitions: vec![
                    AuthorizedTransitionDetail::new(
                        "mem-b".to_string(),
                        AuthorizedTransitionKind::MemoryUpdated,
                        20,
                        "ai:writer".to_string(),
                        None,
                    ),
                    AuthorizedTransitionDetail::new(
                        "mem-a".to_string(),
                        AuthorizedTransitionKind::KgInvalidate,
                        10,
                        "ai:writer".to_string(),
                        None,
                    ),
                ],
            },
        );
        let rep5 = evaluate_continuity_verdict(ev5);
        assert_eq!(rep5.verdict, ContinuityVerdictKind::AuthorizedInvalidation);
        assert_eq!(rep5.authorizing_transitions.len(), 2);
        assert_eq!(rep5.authorizing_transitions[0].event_seq, 10);
        assert_eq!(rep5.authorizing_transitions[1].event_seq, 20);
    }
}
