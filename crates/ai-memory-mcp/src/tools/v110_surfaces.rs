// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 (#10765, #10806) MCP outer-loop tool handlers and JSON-Schema DTOs:
//! - `handle_memory_payload_put` / `handle_memory_payload_get` (`CV-B2`)
//! - `handle_skill_record_outcome` (`D7`, fixed-point `i64` delta, NO raw `f64`)
//! - `handle_skill_rollback_v3` (`CV-B6`, forward-only `v3` clone + `M-15` lock)
//! - `handle_sovereign_d11_verify` (`D11`, dual distinct enrolled operators)
//! - `handle_sovereign_d12_verify` (`D12`, federated crypto-erase receipt)
//!
//! All handlers return closed-vocabulary error payloads (`code`, `error`) so
//! foreign database or OS error strings never leak to MCP callers.

use rusqlite::Connection;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use ai_memory_core::models::payload_encoding::{MemoryPayload, PayloadEncoding};
use ai_memory_core::models::sovereign_class::ClassificationLevel;
use ai_memory_core::models::verifier_kind::{QuorumProfile, VerifierKind};
use ai_memory_federation::erasure_receipt_d12::{
    D12ReceiptDisposition, verify_and_classify_d12_receipt,
};
use ai_memory_sal::sal_v110::{
    COL_VERIFIER_KIND, DEFAULT_DELTA_CLAMP_FIXED, DEFAULT_QUARANTINE_COOLDOWN_SECS,
    ERR_INVALID_BYTES_HEX, ERR_INVALID_MEMORY_ID, ERR_INVALID_SIGNATURE_HEX,
    ERR_INVALID_VERIFIER_KIND, ERR_MISSING_BYTES_HEX, ERR_UNSUPPORTED_ENCODING,
    ERR_UNSUPPORTED_SUITE_TAG, KEY_INDEPENDENT_COUNT, KEY_NEGATIVE_COUNT, MSG_INVALID_MEMORY_ID,
    MSG_INVALID_VERIFIER_KIND, MSG_MEMORY_NOT_FOUND, MSG_UNSUPPORTED_ENCODING,
    MSG_UNSUPPORTED_SUITE_TAG, RollbackDecision, SkillOutcomeSample, SkillRollbackPersistence,
};
use ai_memory_security::envelopes::d11_cross_org::{
    CrossOrgAgreementV1, EnrolledOperator, OperatorSignature, verify_cross_org_agreement_v1,
};
use ai_memory_security::envelopes::d12_crypto_erase::{
    CryptoEraseReceiptV1, ERASE_MERKLE_ROOT_LEN,
};
use ai_memory_security::identity::suite::SuiteId;
use ai_memory_store_sqlite::storage::cv_b2_b5_b6::{
    append_skill_rollback_v3, load_memory_payload, record_skill_outcome, store_memory_payload,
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
    /// Whether `model_family` is backed by `model_attestations`.
    #[serde(default)]
    pub family_attested: bool,
    /// Hex-encoded verifier public key bytes.
    pub verifier_pubkey_hex: String,
    /// Model generation tag.
    pub model_generation: String,
    /// Advisory algorithm-suite tag.
    pub suite_tag: i64,
    /// Optional hex-encoded signature bytes.
    #[serde(default)]
    pub signature_hex: Option<String>,
}

/// Parameters for `skill_rollback_v3` (`CV-B6`).
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct SkillRollbackV3Params {
    /// Skill namespace.
    pub namespace: String,
    /// Skill logical name.
    pub name: String,
    /// Evaluation timestamp in Unix epoch seconds.
    pub now_epoch_secs: u64,
    /// Optional cooldown override in seconds.
    #[serde(default)]
    pub cooldown_secs: Option<u64>,
    /// Optional per-outcome fixed-point delta clamp override.
    #[serde(default)]
    pub clamp_abs_fixed: Option<i64>,
    /// Whether `asi-hard` posture is active.
    #[serde(default)]
    pub is_asi_hard: bool,
    /// Whether federated/multi-node posture is active.
    #[serde(default)]
    pub is_federated: bool,
}

/// Enrolled operator descriptor for `D11` MCP verification.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct McpEnrolledOperator {
    /// Authoritative enrolled suite tag (`1` = Ed25519-SHA256).
    pub enrolled_suite_tag: u64,
    /// Hex-encoded operator public key bytes.
    pub pubkey_hex: String,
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
    /// Evaluation timestamp in Unix epoch seconds.
    pub now_epoch_secs: u64,
    /// First operator signature bundle.
    pub op1: McpOperatorSignature,
    /// Second operator signature bundle.
    pub op2: McpOperatorSignature,
    /// Enrolled operator allowlist.
    pub enrolled_operators: Vec<McpEnrolledOperator>,
}

/// Parameters for `sovereign_d12_verify` (`D12`).
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct SovereignD12VerifyParams {
    /// Authoritative enrolled suite tag (`1` = Ed25519-SHA256).
    pub enrolled_suite_tag: u64,
    /// Hex-encoded peer public key bytes.
    pub peer_pubkey_hex: String,
    /// Hex-encoded expected 32-byte cold Merkle root.
    pub expected_merkle_root_hex: String,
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

fn closed_err(code: &'static str, error: &'static str) -> Value {
    json!({ "ok": false, "code": code, "error": error })
}

fn parse_suite_tag(tag: u64) -> Result<SuiteId, &'static str> {
    match tag {
        t if t == SuiteId::Ed25519Sha256.tag() => Ok(SuiteId::Ed25519Sha256),
        _ => Err(ERR_UNSUPPORTED_SUITE_TAG),
    }
}

/// Handle `memory_payload_put` (`CV-B2`), preserving `memories.content`.
#[must_use]
pub fn handle_memory_payload_put(conn: &Connection, params: &MemoryPayloadPutParams) -> Value {
    if crate::validate::RequestValidator::validate_id(&params.memory_id).is_err() {
        return closed_err(ERR_INVALID_MEMORY_ID, MSG_INVALID_MEMORY_ID);
    }
    let Ok(enc) = PayloadEncoding::from_str_strict(&params.encoding) else {
        return closed_err("invalid_encoding", "invalid payload encoding");
    };
    let payload = match enc {
        PayloadEncoding::Utf8Text => match params.text.clone() {
            Some(t) => MemoryPayload::Text(t),
            None => return closed_err("missing_text_payload", "missing text payload"),
        },
        PayloadEncoding::TypedJson => match params.json.clone() {
            Some(v) => MemoryPayload::TypedJson(v),
            None => return closed_err("missing_json_payload", "missing json payload"),
        },
        PayloadEncoding::StructuredCbor => {
            let Some(h) = params.bytes_hex.as_deref() else {
                return closed_err(ERR_MISSING_BYTES_HEX, "missing bytes_hex");
            };
            let Ok(bytes) = hex::decode(h) else {
                return closed_err(ERR_INVALID_BYTES_HEX, "invalid bytes_hex");
            };
            MemoryPayload::StructuredCbor(bytes)
        }
        PayloadEncoding::BinaryBlob => {
            let Some(h) = params.bytes_hex.as_deref() else {
                return closed_err(ERR_MISSING_BYTES_HEX, "missing bytes_hex");
            };
            let Ok(bytes) = hex::decode(h) else {
                return closed_err(ERR_INVALID_BYTES_HEX, "invalid bytes_hex");
            };
            MemoryPayload::BinaryBlob(bytes)
        }
        PayloadEncoding::ArrowIpc
        | PayloadEncoding::FlatbufTensor
        | PayloadEncoding::RawF16Le
        | PayloadEncoding::RawBf16Le
        | PayloadEncoding::RawF8E4m3
        | PayloadEncoding::RawI8Quant
        | PayloadEncoding::RawBitPacked => {
            return closed_err(ERR_UNSUPPORTED_ENCODING, MSG_UNSUPPORTED_ENCODING);
        }
    };
    let Ok(class) = ClassificationLevel::from_str_canonical(&params.sovereign_class) else {
        return closed_err(
            "invalid_sovereign_class",
            "invalid sovereign classification level",
        );
    };
    let vk = match params.verifier_kind {
        None => None,
        Some(b) => match VerifierKind::from_byte(b) {
            Ok(k) => Some(k),
            Err(_) => {
                return closed_err(ERR_INVALID_VERIFIER_KIND, MSG_INVALID_VERIFIER_KIND);
            }
        },
    };
    let Ok(rec) = store_memory_payload(
        conn,
        &params.memory_id,
        &payload,
        class,
        vk,
        params.verifier_model_family.as_deref(),
    ) else {
        return closed_err(
            "payload_store_refused",
            "memory payload store failed or refused by trigger",
        );
    };
    json!({
        "ok": true,
        "memory_id": rec.memory_id,
        "content": rec.content_projection,
        "payload_encoding": rec.payload_encoding.as_str(),
        "payload_blake3_digest_hex": hex::encode(rec.payload_blake3_digest),
        "attestation_fold_hex": hex::encode(rec.attestation_fold),
        "sovereign_class": rec.sovereign_class.as_str(),
        (COL_VERIFIER_KIND): rec.verifier_kind.map(VerifierKind::as_byte),
        "verifier_model_family": rec.verifier_model_family,
    })
}

/// Handle `memory_payload_get` (`CV-B2`).
#[must_use]
pub fn handle_memory_payload_get(conn: &Connection, params: &MemoryPayloadGetParams) -> Value {
    if crate::validate::RequestValidator::validate_id(&params.memory_id).is_err() {
        return closed_err(ERR_INVALID_MEMORY_ID, MSG_INVALID_MEMORY_ID);
    }
    let Ok(loaded) = load_memory_payload(conn, &params.memory_id) else {
        return closed_err(
            "payload_integrity_error",
            "memory payload failed integrity verification",
        );
    };
    let Some((payload, rec)) = loaded else {
        return closed_err("memory_not_found", MSG_MEMORY_NOT_FOUND);
    };
    let json_val = match payload {
        MemoryPayload::TypedJson(v) => Some(v),
        _ => None,
    };
    json!({
        "ok": true,
        "memory_id": rec.memory_id,
        "content": rec.content_projection,
        "payload_encoding": rec.payload_encoding.as_str(),
        "payload_blake3_digest_hex": hex::encode(rec.payload_blake3_digest),
        "attestation_fold_hex": hex::encode(rec.attestation_fold),
        "sovereign_class": rec.sovereign_class.as_str(),
        (COL_VERIFIER_KIND): rec.verifier_kind.map(VerifierKind::as_byte),
        "verifier_model_family": rec.verifier_model_family,
        "bytes_hex": rec.sidecar_bytes.as_deref().map(hex::encode),
        "json": json_val,
    })
}

/// Handle `skill_record_outcome` (`D7`).
#[must_use]
pub fn handle_skill_record_outcome(conn: &Connection, params: &SkillRecordOutcomeParams) -> Value {
    if params.outcome_id.trim().is_empty()
        || params.metric_ref.trim().is_empty()
        || params.model_generation.trim().is_empty()
        || params.skill_version <= 0
    {
        return closed_err(
            "invalid_outcome_input",
            "outcome_id, metric_ref, model_generation must be non-blank and skill_version >= 1",
        );
    }
    let Ok(vk) = VerifierKind::from_byte(params.verifier_kind) else {
        return closed_err(ERR_INVALID_VERIFIER_KIND, MSG_INVALID_VERIFIER_KIND);
    };
    let Ok(pubkey) = hex::decode(&params.verifier_pubkey_hex) else {
        return closed_err("invalid_verifier_pubkey_hex", "invalid verifier_pubkey_hex");
    };
    if pubkey.is_empty() {
        return closed_err("empty_verifier_pubkey", "verifier_pubkey must be non-empty");
    }
    let sig = match params.signature_hex.as_deref() {
        None => None,
        Some(h) => match hex::decode(h) {
            Ok(b) => Some(b),
            Err(_) => return closed_err(ERR_INVALID_SIGNATURE_HEX, "invalid signature_hex"),
        },
    };
    let sample = SkillOutcomeSample {
        verifier_kind: vk,
        model_family: params.model_family.clone(),
        verifier_pubkey: pubkey,
        family_attested: params.family_attested,
        pass: params.pass,
        score_delta_fixed: params.score_delta_fixed,
    };
    if record_skill_outcome(
        conn,
        params.outcome_id.trim(),
        &params.skill_id,
        params.skill_version,
        &sample,
        params.metric_ref.trim(),
        params.model_generation.trim(),
        params.suite_tag,
        sig.as_deref(),
    )
    .is_err()
    {
        return closed_err(
            "skill_outcome_record_failed",
            "skill outcome insert refused",
        );
    }
    json!({
        "ok": true,
        "outcome_id": params.outcome_id.trim(),
        "skill_id": params.skill_id,
        "skill_version": params.skill_version,
        (COL_VERIFIER_KIND): vk.as_byte(),
        "pass": params.pass,
        "score_delta_fixed": params.score_delta_fixed,
    })
}

/// Handle `skill_rollback_v3` (`CV-B6`).
#[must_use]
pub fn handle_skill_rollback_v3(conn: &Connection, params: &SkillRollbackV3Params) -> Value {
    if params.namespace.trim().is_empty() || params.name.trim().is_empty() {
        return closed_err(
            "invalid_skill_target",
            "namespace and name must be non-blank",
        );
    }
    let profile = QuorumProfile::for_deployment(params.is_asi_hard, params.is_federated);
    let cooldown = params
        .cooldown_secs
        .unwrap_or(DEFAULT_QUARANTINE_COOLDOWN_SECS);
    let clamp = params.clamp_abs_fixed.unwrap_or(DEFAULT_DELTA_CLAMP_FIXED);
    let Ok(out) = append_skill_rollback_v3(
        conn,
        params.namespace.trim(),
        params.name.trim(),
        profile,
        params.now_epoch_secs,
        cooldown,
        clamp,
    ) else {
        return closed_err(
            "skill_rollback_storage_error",
            "skill rollback storage operation failed",
        );
    };
    match out {
        SkillRollbackPersistence::RolledBack {
            new_skill_id,
            rollback_of,
            prior_head_id,
            independent_count,
            negative_count,
            net_delta_fixed,
            quarantine_until_epoch_secs,
        } => json!({
            "ok": true,
            "status": "rolled_back",
            "new_skill_id": new_skill_id,
            "rollback_of": rollback_of,
            "prior_head_id": prior_head_id,
            (KEY_INDEPENDENT_COUNT): independent_count,
            (KEY_NEGATIVE_COUNT): negative_count,
            "net_delta_fixed": net_delta_fixed,
            "quarantine_until_epoch_secs": quarantine_until_epoch_secs,
        }),
        SkillRollbackPersistence::Refused(RollbackDecision::ProtectedConstitutional) => closed_err(
            "protected_constitutional",
            "operator_signed skill cannot be automatically rolled back (M-15)",
        ),
        SkillRollbackPersistence::Refused(RollbackDecision::InCooldown {
            quarantined_until_epoch_secs,
        }) => json!({
            "ok": false,
            "code": "in_cooldown",
            "quarantined_until_epoch_secs": quarantined_until_epoch_secs,
        }),
        SkillRollbackPersistence::Refused(RollbackDecision::NoRollbackTarget) => {
            closed_err("no_rollback_target", "no rollback target available")
        }
        SkillRollbackPersistence::Refused(RollbackDecision::InsufficientIndependentEvidence {
            independent_count,
            required,
        }) => json!({
            "ok": false,
            "code": "insufficient_independent_evidence",
            (KEY_INDEPENDENT_COUNT): independent_count,
            "required": required,
        }),
        SkillRollbackPersistence::Refused(RollbackDecision::NotMajorityNegative {
            negative_count,
            independent_count,
        }) => json!({
            "ok": false,
            "code": "not_majority_negative",
            (KEY_NEGATIVE_COUNT): negative_count,
            (KEY_INDEPENDENT_COUNT): independent_count,
        }),
        SkillRollbackPersistence::Refused(RollbackDecision::EligibleForwardAppend { .. }) => {
            closed_err(
                "unexpected_rollback_state",
                "unexpected eligible refusal state",
            )
        }
    }
}

/// Handle `sovereign_d11_verify` (`D11`).
#[must_use]
pub fn handle_sovereign_d11_verify(params: &SovereignD11VerifyParams) -> Value {
    let Ok(max_class) = ClassificationLevel::from_str_canonical(&params.max_data_class) else {
        return closed_err(
            "invalid_max_data_class",
            "max_data_class must be lowercase canonical token",
        );
    };
    let (Ok(op1_pk), Ok(op1_sig), Ok(op2_pk), Ok(op2_sig)) = (
        hex::decode(&params.op1.pubkey_hex),
        hex::decode(&params.op1.signature_hex),
        hex::decode(&params.op2.pubkey_hex),
        hex::decode(&params.op2.signature_hex),
    ) else {
        return closed_err(
            "invalid_operator_hex",
            "operator keys/signatures must be hex",
        );
    };
    let mut enrolled_owned: Vec<(SuiteId, Vec<u8>)> =
        Vec::with_capacity(params.enrolled_operators.len());
    for op in &params.enrolled_operators {
        let Ok(suite) = parse_suite_tag(op.enrolled_suite_tag) else {
            return closed_err(ERR_UNSUPPORTED_SUITE_TAG, MSG_UNSUPPORTED_SUITE_TAG);
        };
        let Ok(pk) = hex::decode(&op.pubkey_hex) else {
            return closed_err("invalid_enrolled_pubkey_hex", "invalid enrolled pubkey hex");
        };
        enrolled_owned.push((suite, pk));
    }
    let enrolled: Vec<EnrolledOperator<'_>> = enrolled_owned
        .iter()
        .map(|(suite, pk)| EnrolledOperator {
            enrolled_suite: *suite,
            pubkey: pk.as_slice(),
        })
        .collect();
    let rec = CrossOrgAgreementV1 {
        agreement_id: &params.agreement_id,
        origin_domain: &params.origin_domain,
        recipient_domain: &params.recipient_domain,
        max_data_class: max_class,
        expires_at_epoch_secs: params.expires_at_epoch_secs,
        suite_tag: params.suite_tag,
    };
    let s1 = OperatorSignature {
        suite_tag: params.op1.suite_tag,
        pubkey: &op1_pk,
        signature: &op1_sig,
    };
    let s2 = OperatorSignature {
        suite_tag: params.op2.suite_tag,
        pubkey: &op2_pk,
        signature: &op2_sig,
    };
    if let Err(e) = verify_cross_org_agreement_v1(&rec, &s1, &s2, &enrolled, params.now_epoch_secs)
    {
        return closed_err(e.tag(), "cross-org agreement verification refused");
    }
    json!({
        "ok": true,
        "status": "verified",
        "agreement_id": params.agreement_id,
        "origin_domain": params.origin_domain,
        "recipient_domain": params.recipient_domain,
        "max_data_class": max_class.as_str(),
    })
}

/// Handle `sovereign_d12_verify` (`D12`).
#[must_use]
pub fn handle_sovereign_d12_verify(params: &SovereignD12VerifyParams) -> Value {
    let Ok(suite) = parse_suite_tag(params.enrolled_suite_tag) else {
        return closed_err(ERR_UNSUPPORTED_SUITE_TAG, MSG_UNSUPPORTED_SUITE_TAG);
    };
    let (Ok(peer_pk), Ok(expected_vec), Ok(cold_root), Ok(sig)) = (
        hex::decode(&params.peer_pubkey_hex),
        hex::decode(&params.expected_merkle_root_hex),
        hex::decode(&params.cold_merkle_root_hex),
        hex::decode(&params.signature_hex),
    ) else {
        return closed_err("invalid_hex_input", "hex fields must decode cleanly");
    };
    let Ok(expected_root): Result<[u8; ERASE_MERKLE_ROOT_LEN], _> = expected_vec.try_into() else {
        return closed_err(
            "invalid_expected_merkle_root_len",
            "expected_merkle_root_hex must decode to 32 bytes",
        );
    };
    let receipt = CryptoEraseReceiptV1 {
        receipt_id: &params.receipt_id,
        outbox_id: &params.outbox_id,
        peer_id: &params.peer_id,
        erased_count: params.erased_count,
        cold_merkle_root: &cold_root,
        key_destroyed: params.key_destroyed,
        suite_tag: params.suite_tag,
        recorded_at: &params.recorded_at,
    };
    match verify_and_classify_d12_receipt(suite, &peer_pk, &receipt, &expected_root, &sig) {
        D12ReceiptDisposition::Verified {
            audit_event_type,
            receipt_id,
            outbox_id,
            peer_id,
        } => json!({
            "ok": true,
            "status": "verified",
            "audit_event_type": audit_event_type,
            "receipt_id": receipt_id,
            "outbox_id": outbox_id,
            "peer_id": peer_id,
        }),
        D12ReceiptDisposition::PendingUnresolved {
            reason_tag,
            outbox_id,
        } => json!({
            "ok": false,
            "status": "pending_unresolved",
            "reason_tag": reason_tag,
            "outbox_id": outbox_id,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_memory_security::envelopes::d11_cross_org::sign_cross_org_agreement_v1;
    use ai_memory_security::envelopes::d12_crypto_erase::sign_crypto_erase_receipt_v1;
    use ed25519_dalek::SigningKey;

    fn open_migrated() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let conn = crate::storage::open_armed(&dir.path().join("mcp_v110_test.db"))
            .expect("open_armed sqlite");
        conn.execute_batch(ai_memory_store_sqlite::storage::migrations::schema::SCHEMA)
            .expect("schema");
        conn.execute("DELETE FROM schema_version", [])
            .expect("clear version");
        conn.execute("INSERT INTO schema_version (version) VALUES (0)", [])
            .expect("seed version");
        crate::storage::migrations::migrate(&conn).expect("migrate");
        (dir, conn)
    }

    #[test]
    fn mcp_payload_outcome_rollback_d11_d12_roundtrip_and_refusals() {
        let (_dir, conn) = open_migrated();
        conn.execute(
            "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at, sovereign_class) \
             VALUES ('mcp-m1', 'long', 'default', 'mcp-m1', 'old', '2026-12-22T00:00:00Z', '2026-12-22T00:00:00Z', 'internal')",
            [],
        )
        .expect("seed mem");

        let put = handle_memory_payload_put(
            &conn,
            &MemoryPayloadPutParams {
                memory_id: "mcp-m1".into(),
                encoding: "binary_blob".into(),
                text: None,
                json: None,
                bytes_hex: Some("deadbeef".into()),
                sovereign_class: "confidential".into(),
                verifier_kind: Some(1),
                verifier_model_family: None,
            },
        );
        assert_eq!(put["ok"], true);
        assert_eq!(put["content"], "");

        let get = handle_memory_payload_get(
            &conn,
            &MemoryPayloadGetParams {
                memory_id: "mcp-m1".into(),
            },
        );
        assert_eq!(get["ok"], true);
        assert_eq!(get["bytes_hex"], "deadbeef");
        assert_eq!(
            get["payload_blake3_digest_hex"],
            put["payload_blake3_digest_hex"]
        );

        let bad_enc = handle_memory_payload_put(
            &conn,
            &MemoryPayloadPutParams {
                memory_id: "mcp-m1".into(),
                encoding: "unknown".into(),
                text: None,
                json: None,
                bytes_hex: None,
                sovereign_class: "confidential".into(),
                verifier_kind: None,
                verifier_model_family: None,
            },
        );
        assert_eq!(bad_enc["ok"], false);
        assert_eq!(bad_enc["code"], "invalid_encoding");

        // Skill outcome + rollback v3 via MCP handlers.
        conn.execute(
            "INSERT INTO skills (id, namespace, name, description, body_blob, digest, created_at, \
                 superseded_by, operator_signed) \
             VALUES ('ms-2', 'default', 'mcp-skill', 'd', ?1, ?2, 1001, NULL, 0), \
                    ('ms-1', 'default', 'mcp-skill', 'd', ?3, ?4, 1000, 'ms-2', 0)",
            rusqlite::params![
                b"b2".as_slice(),
                &[0xbb_u8; 32][..],
                b"b1".as_slice(),
                &[0xaa_u8; 32][..],
            ],
        )
        .expect("seed skills");
        for (i, (mf, pk)) in [
            ("claude-opus-4", "11".repeat(32)),
            ("gemini-2.5-pro", "22".repeat(32)),
            ("gpt-5", "33".repeat(32)),
        ]
        .into_iter()
        .enumerate()
        {
            let r = handle_skill_record_outcome(
                &conn,
                &SkillRecordOutcomeParams {
                    outcome_id: format!("mo-{i}"),
                    skill_id: "ms-2".into(),
                    skill_version: 2,
                    verifier_kind: 4,
                    pass: false,
                    metric_ref: "bench".into(),
                    score_delta_fixed: -250,
                    model_family: Some(mf.into()),
                    family_attested: true,
                    verifier_pubkey_hex: pk,
                    model_generation: "gen-2".into(),
                    suite_tag: 1,
                    signature_hex: None,
                },
            );
            assert_eq!(r["ok"], true);
        }
        let rb = handle_skill_rollback_v3(
            &conn,
            &SkillRollbackV3Params {
                namespace: "default".into(),
                name: "mcp-skill".into(),
                now_epoch_secs: 2_000,
                cooldown_secs: Some(3_600),
                clamp_abs_fixed: Some(10_000),
                is_asi_hard: true,
                is_federated: false,
            },
        );
        assert_eq!(rb["ok"], true);
        assert_eq!(rb["status"], "rolled_back");
        assert_eq!(rb["rollback_of"], "ms-1");

        // D11 & D12 MCP handlers.
        let sk1 = SigningKey::from_bytes(&[0x31; 32]);
        let sk2 = SigningKey::from_bytes(&[0x32; 32]);
        let agr = CrossOrgAgreementV1 {
            agreement_id: "agr-mcp-1",
            origin_domain: "org:a",
            recipient_domain: "org:b",
            max_data_class: ClassificationLevel::Restricted,
            expires_at_epoch_secs: 2_000_000_000,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
        };
        let d11 = handle_sovereign_d11_verify(&SovereignD11VerifyParams {
            agreement_id: "agr-mcp-1".into(),
            origin_domain: "org:a".into(),
            recipient_domain: "org:b".into(),
            max_data_class: "restricted".into(),
            expires_at_epoch_secs: 2_000_000_000,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            now_epoch_secs: 1_800_000_000,
            op1: McpOperatorSignature {
                suite_tag: SuiteId::Ed25519Sha256.tag(),
                pubkey_hex: hex::encode(sk1.verifying_key().to_bytes()),
                signature_hex: hex::encode(sign_cross_org_agreement_v1(&sk1, &agr)),
            },
            op2: McpOperatorSignature {
                suite_tag: SuiteId::Ed25519Sha256.tag(),
                pubkey_hex: hex::encode(sk2.verifying_key().to_bytes()),
                signature_hex: hex::encode(sign_cross_org_agreement_v1(&sk2, &agr)),
            },
            enrolled_operators: vec![
                McpEnrolledOperator {
                    enrolled_suite_tag: SuiteId::Ed25519Sha256.tag(),
                    pubkey_hex: hex::encode(sk1.verifying_key().to_bytes()),
                },
                McpEnrolledOperator {
                    enrolled_suite_tag: SuiteId::Ed25519Sha256.tag(),
                    pubkey_hex: hex::encode(sk2.verifying_key().to_bytes()),
                },
            ],
        });
        assert_eq!(d11["ok"], true);
        assert_eq!(d11["status"], "verified");

        let root = [0x77u8; 32];
        let er = CryptoEraseReceiptV1 {
            receipt_id: "er-mcp-1",
            outbox_id: "ob-mcp-1",
            peer_id: "peer-m",
            erased_count: 1,
            cold_merkle_root: &root,
            key_destroyed: true,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            recorded_at: "2026-12-22T00:00:00Z",
        };
        let d12_ok = handle_sovereign_d12_verify(&SovereignD12VerifyParams {
            enrolled_suite_tag: SuiteId::Ed25519Sha256.tag(),
            peer_pubkey_hex: hex::encode(sk1.verifying_key().to_bytes()),
            expected_merkle_root_hex: hex::encode(root),
            signature_hex: hex::encode(sign_crypto_erase_receipt_v1(&sk1, &er)),
            receipt_id: "er-mcp-1".into(),
            outbox_id: "ob-mcp-1".into(),
            peer_id: "peer-m".into(),
            erased_count: 1,
            cold_merkle_root_hex: hex::encode(root),
            key_destroyed: true,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            recorded_at: "2026-12-22T00:00:00Z".into(),
        });
        assert_eq!(d12_ok["ok"], true);
        assert_eq!(d12_ok["status"], "verified");

        let d12_bad = handle_sovereign_d12_verify(&SovereignD12VerifyParams {
            enrolled_suite_tag: SuiteId::Ed25519Sha256.tag(),
            peer_pubkey_hex: hex::encode(sk1.verifying_key().to_bytes()),
            expected_merkle_root_hex: hex::encode(root),
            signature_hex: hex::encode([0u8; 64]),
            receipt_id: "er-mcp-1".into(),
            outbox_id: "ob-mcp-1".into(),
            peer_id: "peer-m".into(),
            erased_count: 1,
            cold_merkle_root_hex: hex::encode(root),
            key_destroyed: true,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            recorded_at: "2026-12-22T00:00:00Z".into(),
        });
        assert_eq!(d12_bad["ok"], false);
        assert_eq!(d12_bad["status"], "pending_unresolved");
    }
}
