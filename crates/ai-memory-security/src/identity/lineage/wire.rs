// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` (`NHI-P1-6`) — wire DTO and inbound-apply outcome for replicating
//! signed `agent_lineage` key-succession records across federation peers.

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use super::record::{CustodyClass, LineageReason, LineageRecord};

/// Wire-serializable representation of one signed `agent_lineage` record
/// (`POST /api/v1/sync/push` & `GET /api/v1/sync/since` `lineage_records[]`).
///
/// The cryptographic signature covers the exact canonical CBOR bytes derived
/// from the record fields via [`LineageRecord::canonical_bytes`]; `created_at`
/// is an un-signed replication watermark hint used only for `since` filtering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireLineageRecord {
    pub agent_id: String,
    pub epoch: u64,
    pub reason: String,
    pub predecessor_pubkey_b64: String,
    pub successor_pubkey_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_pubkey_b64: Option<String>,
    pub not_before: String,
    pub prev_record_hash_hex: String,
    pub signature_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspected_compromise_from_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardian_set_id_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_threshold: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// #10521 (`PQC-P1-3`) — advisory algorithm-suite tag (`0` = Ed25519-SHA256).
    #[serde(default)]
    pub suite_id: u64,
}

impl WireLineageRecord {
    /// Construct the wire DTO from a stored `(LineageRecord, signature)` pair.
    #[must_use]
    pub fn from_record(
        record: &LineageRecord,
        signature: &[u8],
        created_at: Option<String>,
    ) -> Self {
        let custody_class = if record.custody_class.is_software_file() {
            None
        } else {
            Some(record.custody_class.as_str().to_string())
        };
        Self {
            agent_id: record.agent_id.clone(),
            epoch: record.epoch,
            reason: record.reason.as_str().to_string(),
            predecessor_pubkey_b64: record.predecessor_pubkey_b64.clone(),
            successor_pubkey_b64: record.successor_pubkey_b64.clone(),
            recovery_pubkey_b64: record.recovery_pubkey_b64.clone(),
            not_before: record.not_before.clone(),
            prev_record_hash_hex: hex::encode(&record.prev_record_hash),
            signature_b64: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature),
            custody_class,
            suspected_compromise_from_seq: record.suspected_compromise_from_seq,
            guardian_set_id_hex: record.guardian_set_id.as_deref().map(hex::encode),
            recovery_threshold: record.recovery_threshold,
            created_at,
            suite_id: record.suite_id,
        }
    }

    /// Decode and structurally validate this wire DTO into a domain
    /// `(LineageRecord, signature_bytes)` pair (fail-closed on unknown slugs,
    /// malformed hex/base64, or wrong `prev_record_hash` length).
    ///
    /// # Errors
    /// Returns an error on any invalid slug, malformed hex/base64, empty
    /// signature, or wrong hash length.
    pub fn to_record(&self) -> anyhow::Result<(LineageRecord, Vec<u8>)> {
        let reason = LineageReason::from_str(&self.reason)
            .ok_or_else(|| anyhow::anyhow!("unknown lineage reason '{}'", self.reason))?;
        let custody_class =
            CustodyClass::from_stored(self.custody_class.as_deref()).ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown lineage custody_class '{}'",
                    self.custody_class.as_deref().unwrap_or("")
                )
            })?;
        let prev_record_hash = hex::decode(&self.prev_record_hash_hex)
            .map_err(|e| anyhow::anyhow!("invalid prev_record_hash_hex: {e}"))?;
        if prev_record_hash.len() != 32 {
            anyhow::bail!(
                "invalid prev_record_hash_hex length: expected 32 bytes, got {}",
                prev_record_hash.len()
            );
        }
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&self.signature_b64)
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(&self.signature_b64))
            .map_err(|e| anyhow::anyhow!("invalid signature_b64: {e}"))?;
        if signature.is_empty() {
            anyhow::bail!("lineage record signature_b64 must not be empty");
        }
        let guardian_set_id = match self.guardian_set_id_hex.as_deref() {
            Some(h) => {
                let bytes = hex::decode(h)
                    .map_err(|e| anyhow::anyhow!("invalid guardian_set_id_hex: {e}"))?;
                if bytes.len() != 32 {
                    anyhow::bail!(
                        "invalid guardian_set_id_hex length: expected 32 bytes, got {}",
                        bytes.len()
                    );
                }
                Some(bytes)
            }
            None => None,
        };
        Ok((
            LineageRecord {
                agent_id: self.agent_id.clone(),
                epoch: self.epoch,
                reason,
                predecessor_pubkey_b64: self.predecessor_pubkey_b64.clone(),
                successor_pubkey_b64: self.successor_pubkey_b64.clone(),
                recovery_pubkey_b64: self.recovery_pubkey_b64.clone(),
                not_before: self.not_before.clone(),
                prev_record_hash,
                custody_class,
                suspected_compromise_from_seq: self.suspected_compromise_from_seq,
                guardian_set_id,
                recovery_threshold: self.recovery_threshold,
                suite_id: self.suite_id,
            },
            signature,
        ))
    }
}

/// Disposition of applying one inbound federated [`WireLineageRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundLineageOutcome {
    /// Record verified and persisted (head pubkey + witness updated atomically).
    Applied,
    /// Identical `(record, signature)` already persisted at `(agent_id, epoch)`.
    Noop,
    /// Agent has no `_agents` registration row locally yet; caller may retry
    /// once `memories[]` in the same push/pull page have landed.
    DeferredUnregistered,
    /// Record failed cryptographic, anti-takeover, chain-link, or equivocation checks.
    Rejected(String),
}

/// Deterministic application order for inbound lineage records: grouped by
/// `agent_id` and ascending `epoch` so multi-epoch batches chain cleanly.
#[must_use]
pub fn sort_wire_lineage_records(records: &[WireLineageRecord]) -> Vec<&WireLineageRecord> {
    let mut ordered: Vec<&WireLineageRecord> = records.iter().collect();
    ordered.sort_by(|a, b| {
        a.agent_id
            .cmp(&b.agent_id)
            .then_with(|| a.epoch.cmp(&b.epoch))
    });
    ordered
}
