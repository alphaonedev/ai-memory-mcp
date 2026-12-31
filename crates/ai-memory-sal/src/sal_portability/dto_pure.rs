// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure backend-agnostic portability DTOs and row-normalisation helpers
//! lifted from `src/portability/{dto,read,import/types}.rs` so `store` (L3)
//! depends downward instead of upward on `portability` (L4).

use serde::{Deserialize, Serialize};

use super::hex_bytes::HexBytes;
use crate::identity::lineage::{CustodyClass, LineageReason, LineageRecord};
use crate::models::{Memory, Tier};
use crate::signed_events::SignedEvent;

// ---- DtoError ----
/// Error reconstructing a domain row from its DTO on the import path — a
/// closed-vocabulary slug outside its enum. Fail-closed: never a silent
/// default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DtoError {
    /// A `memory_revisions.kind` slug outside [`RecordKind`].
    UnknownRevisionKind(String),
    /// An `agent_lineage.reason` slug outside [`LineageReason`].
    UnknownLineageReason(String),
    /// An `agent_lineage.custody_class` slug outside [`CustodyClass`].
    UnknownCustodyClass(String),
}

impl std::fmt::Display for DtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownRevisionKind(s) => write!(f, "unknown revision kind {s:?}"),
            Self::UnknownLineageReason(s) => write!(f, "unknown lineage reason {s:?}"),
            Self::UnknownCustodyClass(s) => write!(f, "unknown custody class {s:?}"),
        }
    }
}

impl std::error::Error for DtoError {}

// ---- SignedEventDto ----
/// `signed_events[]` DTO — the V-4 audit chain row. Carries `prev_hash` +
/// `sequence` + `cause_hash` (the forensic-bundle envelope omits them) so the
/// destination `verify_audit_trail` can recompute the cross-row chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEventDto {
    pub id: String,
    pub agent_id: String,
    pub event_type: String,
    pub payload_hash: HexBytes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<HexBytes>,
    pub attest_level: String,
    pub timestamp: String,
    pub prev_hash: HexBytes,
    pub sequence: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause_hash: Option<HexBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
}

impl From<&SignedEvent> for SignedEventDto {
    fn from(e: &SignedEvent) -> Self {
        Self {
            id: e.id.clone(),
            agent_id: e.agent_id.clone(),
            event_type: e.event_type.clone(),
            payload_hash: HexBytes(e.payload_hash.clone()),
            signature: e.signature.clone().map(HexBytes),
            attest_level: e.attest_level.clone(),
            timestamp: e.timestamp.clone(),
            prev_hash: HexBytes(e.prev_hash.clone()),
            sequence: e.sequence,
            cause_hash: e.cause_hash.clone().map(HexBytes),
            key_id: e.key_id.clone(),
        }
    }
}

impl From<SignedEventDto> for SignedEvent {
    fn from(d: SignedEventDto) -> Self {
        Self {
            id: d.id,
            agent_id: d.agent_id,
            event_type: d.event_type,
            payload_hash: d.payload_hash.0,
            signature: d.signature.map(|h| h.0),
            attest_level: d.attest_level,
            timestamp: d.timestamp,
            prev_hash: d.prev_hash.0,
            sequence: d.sequence,
            cause_hash: d.cause_hash.map(|h| h.0),
            key_id: d.key_id,
            suite_id: 0,
        }
    }
}

// ---- LineageExport ----
/// One exported `agent_lineage` record: the signed key-succession
/// [`LineageRecord`] plus its detached Ed25519 signature (spec §V2-2.4).
#[derive(Debug, Clone)]
pub struct LineageExport {
    /// The identity this record belongs to (also `record.agent_id`).
    pub agent_id: String,
    /// The signed succession/custody/revocation record.
    pub record: LineageRecord,
    /// Ed25519 signature over the record's canonical bytes.
    pub signature: Vec<u8>,
}

// ---- LineageDto ----

/// `agent_lineage[]` DTO — a signed key-succession record + its detached
/// signature. Closed-vocabulary `reason` / `custody_class` cross as their wire
/// slugs; the optional recovery-quorum bytes cross hex-encoded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageDto {
    pub agent_id: String,
    pub epoch: u64,
    /// [`LineageReason`] wire slug (`genesis`/`rotation`/`recovery`/`revocation`).
    pub reason: String,
    pub predecessor_pubkey_b64: String,
    pub successor_pubkey_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_pubkey_b64: Option<String>,
    pub not_before: String,
    pub prev_record_hash: HexBytes,
    /// [`CustodyClass`] wire slug (`software-file` default).
    pub custody_class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspected_compromise_from_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardian_set_id: Option<HexBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_threshold: Option<u64>,
    /// The detached Ed25519 signature over the record's canonical bytes
    /// (always present — stored ALONGSIDE the record, not signed-in).
    pub signature: HexBytes,
}

impl From<&LineageExport> for LineageDto {
    fn from(l: &LineageExport) -> Self {
        let r = &l.record;
        Self {
            agent_id: r.agent_id.clone(),
            epoch: r.epoch,
            reason: r.reason.as_str().to_string(),
            predecessor_pubkey_b64: r.predecessor_pubkey_b64.clone(),
            successor_pubkey_b64: r.successor_pubkey_b64.clone(),
            recovery_pubkey_b64: r.recovery_pubkey_b64.clone(),
            not_before: r.not_before.clone(),
            prev_record_hash: HexBytes(r.prev_record_hash.clone()),
            custody_class: r.custody_class.as_str().to_string(),
            suspected_compromise_from_seq: r.suspected_compromise_from_seq,
            guardian_set_id: r.guardian_set_id.clone().map(HexBytes),
            recovery_threshold: r.recovery_threshold,
            signature: HexBytes(l.signature.clone()),
        }
    }
}

impl LineageDto {
    /// Reconstruct the domain [`LineageExport`]. Fail-closed on an unknown
    /// `reason` or `custody_class` slug.
    ///
    /// # Errors
    /// A closed-vocabulary slug is outside its enum.
    pub fn try_into_domain(self) -> Result<LineageExport, DtoError> {
        let reason = LineageReason::from_str(&self.reason)
            .ok_or_else(|| DtoError::UnknownLineageReason(self.reason.clone()))?;
        let custody_class = CustodyClass::from_str(&self.custody_class)
            .ok_or_else(|| DtoError::UnknownCustodyClass(self.custody_class.clone()))?;
        Ok(LineageExport {
            agent_id: self.agent_id.clone(),
            record: LineageRecord {
                agent_id: self.agent_id,
                epoch: self.epoch,
                reason,
                predecessor_pubkey_b64: self.predecessor_pubkey_b64,
                successor_pubkey_b64: self.successor_pubkey_b64,
                recovery_pubkey_b64: self.recovery_pubkey_b64,
                not_before: self.not_before,
                prev_record_hash: self.prev_record_hash.0,
                custody_class,
                suspected_compromise_from_seq: self.suspected_compromise_from_seq,
                guardian_set_id: self.guardian_set_id.map(|h| h.0),
                recovery_threshold: self.recovery_threshold,
                suite_id: 0,
            },
            signature: self.signature.0,
        })
    }
}

// ---- ArchivedMemoryRow & column consts ----
/// atomisation/entity columns and the v84/v87 `embedding_space` /
/// `kind_provenance` additions. The live-shaped columns cross through
/// [`crate::storage::row_to_memory`] — the SAME mapper `export_all` uses for
/// `memories[]` — so content is DECRYPTED at read time exactly like a live
/// export (the envelope never carries ciphertext) and `cid` is always
/// `None`: `archived_memories` never gained the v74 cid columns (content-
/// addressing is a `memories`-only concept).
#[derive(Debug, Clone)]
pub struct ArchivedMemoryRow {
    /// The live-Memory-shaped columns (decrypted content, typed enums).
    pub memory: Memory,
    pub archived_at: String,
    pub archive_reason: String,
    pub original_tier: Option<Tier>,
    pub original_expires_at: Option<String>,
    pub embedding: Option<Vec<u8>>,
    pub embedding_dim: Option<i32>,
    pub embedding_space: Option<String>,
    pub atomised_into: Option<i64>,
    pub atom_of: Option<String>,
    pub mentioned_entity_id: Option<String>,
    pub kind_provenance: Option<String>,
}

/// Column name for `archived_memories.original_tier` (shared across SQLite/PG archive migration).
pub const COL_ORIGINAL_TIER: &str = "original_tier";
/// Column name for `archived_memories.original_expires_at` (shared across SQLite/PG archive migration).
pub const COL_ORIGINAL_EXPIRES_AT: &str = "original_expires_at";

/// `#1771` / `#10392` / `#10639` — archive-link snapshot row preserved when a
/// memory is archived, carried across SQLite and PostgreSQL migration without
/// losing link signatures, temporal windows, or lineage-DAG CID pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivedMemoryLinkRow {
    pub source_id: String,
    pub target_id: String,
    pub relation: String,
    pub created_at: String,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub observed_by: Option<String>,
    pub signature: Option<Vec<u8>>,
    pub attest_level: Option<String>,
    pub archived_at: String,
    /// v91 (`#3250`) — lineage-DAG CID pins. `None` on pre-v91 snapshots.
    pub source_cid: Option<String>,
    pub target_cid: Option<String>,
}

// ---- Import quarantine/overlay helpers ----
/// #10646 (`G-16`) — metadata key recording why an imported row landed
/// [`crate::models::LifecycleState::Quarantined`].
pub const IMPORT_QUARANTINE_REASON_KEY: &str = "quarantine_reason";

/// #10646 (`G-16`) — structured quarantine reason stamped on unverified
/// imported rows when `--quarantine-unverified` / `quarantine_unverified` is enabled.
pub const IMPORT_QUARANTINE_REASON_UNVERIFIED: &str = "import_unverified";

/// #10646 (`G-16`) + #10830 (`STD2-NHI-P0-1`) — strip untrusted inbound
/// node-local containment overlays (`contaminated` / `quarantined` +
/// `metadata.contamination`) on import unless the operator explicitly
/// requested preserving source state (`preserve_overlay`), and UNCONDITIONALLY
/// strip wire `metadata.corroboration` (corroboration is strictly node-local
/// and never adopted from an import bundle).
pub fn normalise_import_overlay(mem: &mut crate::models::Memory, preserve_overlay: bool) -> bool {
    let mut stripped_corroboration = false;
    if let Some(obj) = mem.metadata.as_object_mut() {
        stripped_corroboration |= obj
            .remove(crate::models::config_section_types::CORROBORATION_METADATA_KEY)
            .is_some();
        stripped_corroboration |= obj
            .remove(crate::identity::META_KEY_MODEL_FAMILY_ATTEST)
            .is_some();
    }
    if preserve_overlay {
        return stripped_corroboration;
    }
    crate::models::crdt_merge::normalise_inbound_node_local_overlay(mem) || stripped_corroboration
}

/// #10646 (`G-16`) — quarantine an imported row whose destination-reconciled
/// attestation is not `agent_attested` when `quarantine_unverified` is enabled.
///
/// Returns `true` if the row was transitioned to [`crate::models::LifecycleState::Quarantined`].
pub fn quarantine_if_unverified_import(
    mem: &mut crate::models::Memory,
    quarantine_unverified: bool,
) -> bool {
    if !quarantine_unverified || mem.lifecycle_state == crate::models::LifecycleState::Tombstoned {
        return false;
    }
    let attested = mem
        .metadata
        .get(crate::models::field_names::ATTEST_LEVEL)
        .and_then(serde_json::Value::as_str)
        == Some(crate::identity::verify::AttestLevel::AgentAttested.as_str());
    if attested {
        return false;
    }
    mem.lifecycle_state = crate::models::LifecycleState::Quarantined;
    if !mem.metadata.is_object() {
        mem.metadata = serde_json::json!({});
    }
    if let Some(obj) = mem.metadata.as_object_mut() {
        obj.insert(
            IMPORT_QUARANTINE_REASON_KEY.to_string(),
            serde_json::Value::String(IMPORT_QUARANTINE_REASON_UNVERIFIED.to_string()),
        );
    }
    true
}
