// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 (#10765, #10806) MCP outer-loop tool handlers and JSON-Schema DTOs
//! (hardened per Wave 3 R1):
//! - `handle_memory_payload_put` / `handle_memory_payload_get` (`CV-B2`):
//!   requires caller/owner check, byte cap before hex decode, and CBOR validation.
//! - `handle_skill_record_outcome` (`D7`): requires Ed25519 signature verification
//!   and server-side `model_attestations` lookup (never trusts `family_attested`).
//! - `handle_skill_rollback_v3` (`CV-B6`): binds `skill_id` to `(namespace, name)`
//!   lineage and derives posture, clock, cooldown, and clamp from
//!   `ServerV110TrustContext`.
//! - `handle_sovereign_d11_verify` / `handle_sovereign_d12_verify`: source all
//!   enrolled keys, expected roots, and clock strictly from `ServerV110TrustContext`.

#[path = "v110_surfaces/handlers.rs"]
mod handlers;
#[cfg(test)]
#[path = "v110_surfaces/tests.rs"]
mod tests;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use handlers::{
    handle_memory_payload_get, handle_memory_payload_put, handle_skill_record_outcome,
    handle_skill_rollback_v3, handle_sovereign_d11_verify, handle_sovereign_d12_verify,
};

/// Parameters for `memory_payload_put` (`CV-B2`).
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct MemoryPayloadPutParams {
    /// Target memory id.
    pub memory_id: String,
    /// Closed encoding tag: `utf8_text`, `typed_json`, `structured_cbor`, `binary_blob`.
    pub encoding: String,
    /// UTF-8 text payload (for `utf8_text`).
    #[serde(default)]
    pub text: Option<String>,
    /// JSON value (for `typed_json`).
    #[serde(default)]
    pub json: Option<Value>,
    /// Hex-encoded bytes (for `structured_cbor` or `binary_blob`).
    #[serde(default)]
    pub bytes_hex: Option<String>,
    /// Canonical lowercase classification (`public|internal|confidential|restricted`).
    pub sovereign_class: String,
    /// Optional closed verifier-kind byte (`1..=4`).
    #[serde(default)]
    pub verifier_kind: Option<u8>,
    /// Optional raw model family (normalized via L0 `canonical_model_family`).
    #[serde(default)]
    pub verifier_model_family: Option<String>,
}

/// Parameters for `memory_payload_get` (`CV-B2`).
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct MemoryPayloadGetParams {
    /// Target memory id.
    pub memory_id: String,
}

/// Parameters for `skill_record_outcome` (`D7`).
///
/// NOTE: `family_attested` is intentionally absent — attestation is always
/// resolved server-side from `model_attestations` (`W3-S1/C1`).
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct SkillRecordOutcomeParams {
    /// Unique outcome id.
    pub outcome_id: String,
    /// Target skill row id.
    pub skill_id: String,
    /// 1-indexed skill version.
    pub skill_version: i64,
    /// Closed verifier-kind byte (`1..=4`).
    pub verifier_kind: u8,
    /// Outcome pass (`true`) or fail (`false`).
    pub pass: bool,
    /// Metric/benchmark identifier.
    pub metric_ref: String,
    /// Fixed-point signed score delta in basis points (NO raw `f64`).
    pub score_delta_fixed: i64,
    /// Optional model family label.
    #[serde(default)]
    pub model_family: Option<String>,
    /// Hex-encoded Ed25519 verifier public key bytes.
    pub verifier_pubkey_hex: String,
    /// Model generation tag.
    pub model_generation: String,
    /// Advisory algorithm-suite tag.
    pub suite_tag: i64,
    /// Signed RFC3339 timestamp bound inside the `D7` envelope.
    pub created_at: String,
    /// Required hex-encoded Ed25519 signature bytes over the canonical `D7` envelope.
    pub signature_hex: String,
}

/// Parameters for `skill_rollback_v3` (`CV-B6`).
///
/// NOTE: posture flags, wall clock, cooldown, and delta clamp come strictly
/// from server `ServerV110TrustContext` (`W3-S1/C1`).
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct SkillRollbackV3Params {
    /// Target skill row id (must belong to `(namespace, name)` lineage).
    pub skill_id: String,
    /// Skill namespace.
    pub namespace: String,
    /// Skill logical name.
    pub name: String,
}

/// Operator signature bundle for `D11` MCP verification.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct McpOperatorSignature {
    /// Advisory wire suite tag.
    pub suite_tag: u64,
    /// Hex-encoded operator public key bytes.
    pub pubkey_hex: String,
    /// Hex-encoded signature bytes.
    pub signature_hex: String,
}

/// Parameters for `sovereign_d11_verify` (`D11`).
///
/// NOTE: enrolled operator keys and clock come strictly from server trust state.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct SovereignD11VerifyParams {
    /// Unique agreement id.
    pub agreement_id: String,
    /// Origin org/trust domain.
    pub origin_domain: String,
    /// Recipient org/trust domain.
    pub recipient_domain: String,
    /// Canonical lowercase max data class.
    pub max_data_class: String,
    /// Expiration timestamp in Unix epoch seconds.
    pub expires_at_epoch_secs: u64,
    /// Advisory algorithm-suite tag.
    pub suite_tag: u64,
    /// First operator signature bundle.
    pub op1: McpOperatorSignature,
    /// Second operator signature bundle.
    pub op2: McpOperatorSignature,
}

/// Parameters for `sovereign_d12_verify` (`D12`).
///
/// NOTE: peer pubkey, enrolled suite, and expected Merkle root come strictly
/// from server trust state.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct SovereignD12VerifyParams {
    /// Hex-encoded receipt signature bytes.
    pub signature_hex: String,
    /// Receipt identifier.
    pub receipt_id: String,
    /// Outbox row identifier.
    pub outbox_id: String,
    /// Peer identifier.
    pub peer_id: String,
    /// Number of erased records claimed.
    pub erased_count: u64,
    /// Hex-encoded 32-byte cold Merkle root in receipt.
    pub cold_merkle_root_hex: String,
    /// Whether encryption key material was destroyed.
    pub key_destroyed: bool,
    /// Advisory suite tag in receipt.
    pub suite_tag: u64,
    /// RFC3339 recorded timestamp.
    pub recorded_at: String,
}
