// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 (#10765, #10806) HTTP outer-loop surfaces:
//! - `CV-B2` typed [`MemoryPayload`] + BLAKE3 digest + `#10040` attestation fold
//!   (`POST`/`GET /api/v1/memories/{id}/payload`), preserving `memories.content`.
//! - `D7` skill outcome evidence recording (`POST /api/v1/skills/{id}/outcomes`),
//!   using fixed-point `i64` `score_delta_fixed` (NO raw `f64`).
//! - `CV-B6` forward-only `v3` skill rollback (`POST /api/v1/skills/{id}/rollback`),
//!   with `M-15` constitutional protection (`403`) and cooldown/evidence refusals (`409`).
//! - `D11` cross-org sovereign export agreement verification
//!   (`POST /api/v1/sovereign/agreements/verify`).
//! - `D12` federated crypto-erase receipt verification
//!   (`POST /api/v1/sovereign/erase-receipts/verify`).
//!
//! All error responses use closed-vocabulary tags/messages so foreign DB/OS
//! error strings never leak to callers.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rusqlite::Connection;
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
    MSG_INVALID_VERIFIER_KIND, MSG_MEMORY_NOT_FOUND, MSG_UNSUPPORTED_SUITE_TAG, RollbackDecision,
    SkillOutcomeSample, SkillRollbackPersistence,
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

use super::{AppState, JsonOrBadRequest};

/// Request body for `POST /api/v1/memories/{id}/payload` (`CV-B2`).
#[derive(Debug, Clone, Deserialize)]
pub struct MemoryPayloadPutRequest {
    /// Closed encoding tag: `utf8_text`, `typed_json`, `structured_cbor`, `binary_blob`.
    pub encoding: String,
    /// UTF-8 text payload (required when `encoding == "utf8_text"`).
    #[serde(default)]
    pub text: Option<String>,
    /// JSON payload value (required when `encoding == "typed_json"`).
    #[serde(default)]
    pub json: Option<Value>,
    /// Hex-encoded bytes (required for `structured_cbor` and `binary_blob`).
    #[serde(default)]
    pub bytes_hex: Option<String>,
    /// Canonical lowercase classification level (`public|internal|confidential|restricted`).
    pub sovereign_class: String,
    /// Optional closed verifier-kind wire byte (`1..=4`).
    #[serde(default)]
    pub verifier_kind: Option<u8>,
    /// Optional raw model family (normalized via L0 `canonical_model_family`).
    #[serde(default)]
    pub verifier_model_family: Option<String>,
}

/// Response body for `POST`/`GET /api/v1/memories/{id}/payload` (`CV-B2`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryPayloadHttpResponse {
    /// Target memory id.
    pub memory_id: String,
    /// Backward-compatible `memories.content` column projection (`""` for sidecars).
    pub content: String,
    /// Closed encoding label.
    pub payload_encoding: String,
    /// BLAKE3-256 payload digest hex.
    pub payload_blake3_digest_hex: String,
    /// `#10040` attestation fold hex binding `(payload_encoding, digest)`.
    pub attestation_fold_hex: String,
    /// Canonical classification label.
    pub sovereign_class: String,
    /// Optional verifier-kind byte.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verifier_kind: Option<u8>,
    /// Optional normalized model family.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verifier_model_family: Option<String>,
    /// Sidecar bytes hex when encoding uses `memory_payloads`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_hex: Option<String>,
    /// JSON value when `encoding == "typed_json"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json: Option<Value>,
}

/// Request body for `POST /api/v1/skills/{id}/outcomes` (`D7`).
#[derive(Debug, Clone, Deserialize)]
pub struct SkillOutcomeHttpRequest {
    /// Unique outcome id.
    pub outcome_id: String,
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

/// Request body for `POST /api/v1/skills/{id}/rollback` (`CV-B6`).
#[derive(Debug, Clone, Deserialize)]
pub struct SkillRollbackHttpRequest {
    /// Skill namespace.
    pub namespace: String,
    /// Skill logical name.
    pub name: String,
    /// Explicit evaluation timestamp in Unix epoch seconds.
    pub now_epoch_secs: u64,
    /// Optional cooldown override in seconds.
    #[serde(default)]
    pub cooldown_secs: Option<u64>,
    /// Optional per-outcome fixed-point delta clamp override.
    #[serde(default)]
    pub clamp_abs_fixed: Option<i64>,
    /// Whether `asi-hard` posture is active for anti-echo evaluation.
    #[serde(default)]
    pub is_asi_hard: bool,
    /// Whether federated/multi-node posture is active for anti-echo evaluation.
    #[serde(default)]
    pub is_federated: bool,
}

/// Enrolled operator descriptor for `D11` HTTP verification.
#[derive(Debug, Clone, Deserialize)]
pub struct EnrolledOperatorDto {
    /// Authoritative enrolled suite tag (`1` = Ed25519-SHA256).
    pub enrolled_suite_tag: u64,
    /// Hex-encoded enrolled operator public key bytes.
    pub pubkey_hex: String,
}

/// Operator signature bundle for `D11` HTTP verification.
#[derive(Debug, Clone, Deserialize)]
pub struct OperatorSignatureDto {
    /// Advisory wire suite tag.
    pub suite_tag: u64,
    /// Hex-encoded operator public key bytes.
    pub pubkey_hex: String,
    /// Hex-encoded signature bytes.
    pub signature_hex: String,
}

/// Request body for `POST /api/v1/sovereign/agreements/verify` (`D11`).
#[derive(Debug, Clone, Deserialize)]
pub struct D11VerifyHttpRequest {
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
    /// Current evaluation time in Unix epoch seconds.
    pub now_epoch_secs: u64,
    /// First operator signature bundle.
    pub op1: OperatorSignatureDto,
    /// Second operator signature bundle (must be distinct key).
    pub op2: OperatorSignatureDto,
    /// Enrolled operator allowlist.
    pub enrolled_operators: Vec<EnrolledOperatorDto>,
}

/// Request body for `POST /api/v1/sovereign/erase-receipts/verify` (`D12`).
#[derive(Debug, Clone, Deserialize)]
pub struct D12VerifyHttpRequest {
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
    /// Hex-encoded 32-byte cold Merkle root carried in receipt.
    pub cold_merkle_root_hex: String,
    /// Whether encryption key material was destroyed.
    pub key_destroyed: bool,
    /// Advisory algorithm-suite tag carried in receipt.
    pub suite_tag: u64,
    /// RFC3339 recorded timestamp.
    pub recorded_at: String,
}

fn err_resp(status: StatusCode, code: &'static str, message: &'static str) -> Response {
    (status, Json(json!({ "code": code, "error": message }))).into_response()
}

fn parse_suite_tag(tag: u64) -> Result<SuiteId, &'static str> {
    match tag {
        t if t == SuiteId::Ed25519Sha256.tag() => Ok(SuiteId::Ed25519Sha256),
        _ => Err(ERR_UNSUPPORTED_SUITE_TAG),
    }
}

fn decode_payload_request(req: &MemoryPayloadPutRequest) -> Result<MemoryPayload, &'static str> {
    let enc = PayloadEncoding::from_str_strict(&req.encoding).map_err(|_| "invalid_encoding")?;
    match enc {
        PayloadEncoding::Utf8Text => {
            let text = req.text.clone().ok_or("missing_text_payload")?;
            Ok(MemoryPayload::Text(text))
        }
        PayloadEncoding::TypedJson => {
            let val = req.json.clone().ok_or("missing_json_payload")?;
            Ok(MemoryPayload::TypedJson(val))
        }
        PayloadEncoding::StructuredCbor => {
            let h = req.bytes_hex.as_deref().ok_or(ERR_MISSING_BYTES_HEX)?;
            let bytes = hex::decode(h).map_err(|_| ERR_INVALID_BYTES_HEX)?;
            Ok(MemoryPayload::StructuredCbor(bytes))
        }
        PayloadEncoding::BinaryBlob => {
            let h = req.bytes_hex.as_deref().ok_or(ERR_MISSING_BYTES_HEX)?;
            let bytes = hex::decode(h).map_err(|_| ERR_INVALID_BYTES_HEX)?;
            Ok(MemoryPayload::BinaryBlob(bytes))
        }
        PayloadEncoding::ArrowIpc
        | PayloadEncoding::FlatbufTensor
        | PayloadEncoding::RawF16Le
        | PayloadEncoding::RawBf16Le
        | PayloadEncoding::RawF8E4m3
        | PayloadEncoding::RawI8Quant
        | PayloadEncoding::RawBitPacked => Err(ERR_UNSUPPORTED_ENCODING),
    }
}

/// Core SQLite helper for `POST /api/v1/memories/{id}/payload` (`CV-B2`).
///
/// # Errors
/// Returns `(StatusCode, code, message)` with closed-vocabulary errors only.
pub fn store_payload_sqlite(
    conn: &Connection,
    memory_id: &str,
    req: &MemoryPayloadPutRequest,
) -> Result<MemoryPayloadHttpResponse, (StatusCode, &'static str, &'static str)> {
    if crate::validate::RequestValidator::validate_id(memory_id).is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            ERR_INVALID_MEMORY_ID,
            MSG_INVALID_MEMORY_ID,
        ));
    }
    let payload = decode_payload_request(req)
        .map_err(|code| (StatusCode::BAD_REQUEST, code, "invalid payload request"))?;
    let class = ClassificationLevel::from_str_canonical(&req.sovereign_class).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_sovereign_class",
            "invalid sovereign classification level",
        )
    })?;
    let vk = match req.verifier_kind {
        None => None,
        Some(b) => Some(VerifierKind::from_byte(b).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                ERR_INVALID_VERIFIER_KIND,
                MSG_INVALID_VERIFIER_KIND,
            )
        })?),
    };
    let rec = store_memory_payload(
        conn,
        memory_id,
        &payload,
        class,
        vk,
        req.verifier_model_family.as_deref(),
    )
    .map_err(|_| {
        (
            StatusCode::CONFLICT,
            "payload_store_refused",
            "memory payload store failed or refused by trigger",
        )
    })?;
    let json = match payload {
        MemoryPayload::TypedJson(v) => Some(v),
        _ => None,
    };
    Ok(MemoryPayloadHttpResponse {
        memory_id: rec.memory_id,
        content: rec.content_projection,
        payload_encoding: rec.payload_encoding.as_str().to_string(),
        payload_blake3_digest_hex: hex::encode(rec.payload_blake3_digest),
        attestation_fold_hex: hex::encode(rec.attestation_fold),
        sovereign_class: rec.sovereign_class.as_str().to_string(),
        verifier_kind: rec.verifier_kind.map(VerifierKind::as_byte),
        verifier_model_family: rec.verifier_model_family,
        bytes_hex: rec.sidecar_bytes.as_deref().map(hex::encode),
        json,
    })
}

/// Core SQLite helper for `GET /api/v1/memories/{id}/payload` (`CV-B2`).
///
/// # Errors
/// Returns `(StatusCode, code, message)` with closed-vocabulary errors only.
pub fn load_payload_sqlite(
    conn: &Connection,
    memory_id: &str,
) -> Result<MemoryPayloadHttpResponse, (StatusCode, &'static str, &'static str)> {
    if crate::validate::RequestValidator::validate_id(memory_id).is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            ERR_INVALID_MEMORY_ID,
            MSG_INVALID_MEMORY_ID,
        ));
    }
    let loaded = load_memory_payload(conn, memory_id).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "payload_integrity_error",
            "memory payload failed integrity verification",
        )
    })?;
    let Some((payload, rec)) = loaded else {
        return Err((
            StatusCode::NOT_FOUND,
            "memory_not_found",
            MSG_MEMORY_NOT_FOUND,
        ));
    };
    let json = match payload {
        MemoryPayload::TypedJson(v) => Some(v),
        _ => None,
    };
    Ok(MemoryPayloadHttpResponse {
        memory_id: rec.memory_id,
        content: rec.content_projection,
        payload_encoding: rec.payload_encoding.as_str().to_string(),
        payload_blake3_digest_hex: hex::encode(rec.payload_blake3_digest),
        attestation_fold_hex: hex::encode(rec.attestation_fold),
        sovereign_class: rec.sovereign_class.as_str().to_string(),
        verifier_kind: rec.verifier_kind.map(VerifierKind::as_byte),
        verifier_model_family: rec.verifier_model_family,
        bytes_hex: rec.sidecar_bytes.as_deref().map(hex::encode),
        json,
    })
}

/// Core SQLite helper for `POST /api/v1/skills/{id}/outcomes` (`D7`).
///
/// # Errors
/// Returns `(StatusCode, code, message)` with closed-vocabulary errors only.
pub fn record_outcome_sqlite(
    conn: &Connection,
    skill_id: &str,
    req: &SkillOutcomeHttpRequest,
) -> Result<Value, (StatusCode, &'static str, &'static str)> {
    if req.outcome_id.trim().is_empty()
        || req.metric_ref.trim().is_empty()
        || req.model_generation.trim().is_empty()
        || req.skill_version <= 0
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_outcome_input",
            "outcome_id, metric_ref, model_generation must be non-blank and skill_version >= 1",
        ));
    }
    let vk = VerifierKind::from_byte(req.verifier_kind).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            ERR_INVALID_VERIFIER_KIND,
            MSG_INVALID_VERIFIER_KIND,
        )
    })?;
    let pubkey = hex::decode(&req.verifier_pubkey_hex).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_verifier_pubkey_hex",
            "verifier_pubkey_hex must be valid hex",
        )
    })?;
    if pubkey.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "empty_verifier_pubkey",
            "verifier_pubkey_hex must be non-empty",
        ));
    }
    let sig = match req.signature_hex.as_deref() {
        None => None,
        Some(h) => Some(hex::decode(h).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                ERR_INVALID_SIGNATURE_HEX,
                "signature_hex must be valid hex",
            )
        })?),
    };
    let sample = SkillOutcomeSample {
        verifier_kind: vk,
        model_family: req.model_family.clone(),
        verifier_pubkey: pubkey,
        family_attested: req.family_attested,
        pass: req.pass,
        score_delta_fixed: req.score_delta_fixed,
    };
    record_skill_outcome(
        conn,
        req.outcome_id.trim(),
        skill_id,
        req.skill_version,
        &sample,
        req.metric_ref.trim(),
        req.model_generation.trim(),
        req.suite_tag,
        sig.as_deref(),
    )
    .map_err(|_| {
        (
            StatusCode::CONFLICT,
            "skill_outcome_record_failed",
            "skill outcome insert refused",
        )
    })?;
    Ok(json!({
        "outcome_id": req.outcome_id.trim(),
        "skill_id": skill_id,
        "skill_version": req.skill_version,
        (COL_VERIFIER_KIND): vk.as_byte(),
        "pass": req.pass,
        "score_delta_fixed": req.score_delta_fixed,
    }))
}

/// Core SQLite helper for `POST /api/v1/skills/{id}/rollback` (`CV-B6`).
///
/// # Errors
/// Returns `(StatusCode, code, message)` with closed-vocabulary errors only.
pub fn rollback_skill_sqlite(
    conn: &Connection,
    req: &SkillRollbackHttpRequest,
) -> Result<(StatusCode, Value), (StatusCode, &'static str, &'static str)> {
    if req.namespace.trim().is_empty() || req.name.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_skill_target",
            "namespace and name must be non-blank",
        ));
    }
    let profile = QuorumProfile::for_deployment(req.is_asi_hard, req.is_federated);
    let cooldown = req
        .cooldown_secs
        .unwrap_or(DEFAULT_QUARANTINE_COOLDOWN_SECS);
    let clamp = req.clamp_abs_fixed.unwrap_or(DEFAULT_DELTA_CLAMP_FIXED);
    let out = append_skill_rollback_v3(
        conn,
        req.namespace.trim(),
        req.name.trim(),
        profile,
        req.now_epoch_secs,
        cooldown,
        clamp,
    )
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "skill_rollback_storage_error",
            "skill rollback storage operation failed",
        )
    })?;
    match out {
        SkillRollbackPersistence::RolledBack {
            new_skill_id,
            rollback_of,
            prior_head_id,
            independent_count,
            negative_count,
            net_delta_fixed,
            quarantine_until_epoch_secs,
        } => Ok((
            StatusCode::OK,
            json!({
                "status": "rolled_back",
                "new_skill_id": new_skill_id,
                "rollback_of": rollback_of,
                "prior_head_id": prior_head_id,
                (KEY_INDEPENDENT_COUNT): independent_count,
                (KEY_NEGATIVE_COUNT): negative_count,
                "net_delta_fixed": net_delta_fixed,
                "quarantine_until_epoch_secs": quarantine_until_epoch_secs,
            }),
        )),
        SkillRollbackPersistence::Refused(RollbackDecision::ProtectedConstitutional) => Ok((
            StatusCode::FORBIDDEN,
            json!({
                "status": "refused",
                "code": "protected_constitutional",
                "error": "operator_signed skill cannot be automatically rolled back (M-15)",
            }),
        )),
        SkillRollbackPersistence::Refused(RollbackDecision::InCooldown {
            quarantined_until_epoch_secs,
        }) => Ok((
            StatusCode::CONFLICT,
            json!({
                "status": "refused",
                "code": "in_cooldown",
                "quarantined_until_epoch_secs": quarantined_until_epoch_secs,
            }),
        )),
        SkillRollbackPersistence::Refused(RollbackDecision::NoRollbackTarget) => Ok((
            StatusCode::CONFLICT,
            json!({
                "status": "refused",
                "code": "no_rollback_target",
            }),
        )),
        SkillRollbackPersistence::Refused(RollbackDecision::InsufficientIndependentEvidence {
            independent_count,
            required,
        }) => Ok((
            StatusCode::CONFLICT,
            json!({
                "status": "refused",
                "code": "insufficient_independent_evidence",
                (KEY_INDEPENDENT_COUNT): independent_count,
                "required": required,
            }),
        )),
        SkillRollbackPersistence::Refused(RollbackDecision::NotMajorityNegative {
            negative_count,
            independent_count,
        }) => Ok((
            StatusCode::CONFLICT,
            json!({
                "status": "refused",
                "code": "not_majority_negative",
                (KEY_NEGATIVE_COUNT): negative_count,
                (KEY_INDEPENDENT_COUNT): independent_count,
            }),
        )),
        SkillRollbackPersistence::Refused(RollbackDecision::EligibleForwardAppend { .. }) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "unexpected_rollback_state",
            "unexpected eligible refusal state",
        )),
    }
}

/// Core pure verifier for `POST /api/v1/sovereign/agreements/verify` (`D11`).
///
/// # Errors
/// Returns `(StatusCode, code, message)` with closed-vocabulary errors only.
pub fn verify_d11_agreement_json(
    req: &D11VerifyHttpRequest,
) -> Result<Value, (StatusCode, &'static str, &'static str)> {
    let max_class = ClassificationLevel::from_str_canonical(&req.max_data_class).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_max_data_class",
            "max_data_class must be lowercase canonical token",
        )
    })?;
    let op1_pk = hex::decode(&req.op1.pubkey_hex).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_op1_pubkey_hex",
            "op1 pubkey_hex must be valid hex",
        )
    })?;
    let op1_sig = hex::decode(&req.op1.signature_hex).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_op1_signature_hex",
            "op1 signature_hex must be valid hex",
        )
    })?;
    let op2_pk = hex::decode(&req.op2.pubkey_hex).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_op2_pubkey_hex",
            "op2 pubkey_hex must be valid hex",
        )
    })?;
    let op2_sig = hex::decode(&req.op2.signature_hex).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_op2_signature_hex",
            "op2 signature_hex must be valid hex",
        )
    })?;
    let mut enrolled_owned: Vec<(SuiteId, Vec<u8>)> =
        Vec::with_capacity(req.enrolled_operators.len());
    for op in &req.enrolled_operators {
        let suite = parse_suite_tag(op.enrolled_suite_tag)
            .map_err(|code| (StatusCode::BAD_REQUEST, code, MSG_UNSUPPORTED_SUITE_TAG))?;
        let pk = hex::decode(&op.pubkey_hex).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "invalid_enrolled_pubkey_hex",
                "enrolled pubkey_hex must be valid hex",
            )
        })?;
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
        agreement_id: &req.agreement_id,
        origin_domain: &req.origin_domain,
        recipient_domain: &req.recipient_domain,
        max_data_class: max_class,
        expires_at_epoch_secs: req.expires_at_epoch_secs,
        suite_tag: req.suite_tag,
    };
    let s1 = OperatorSignature {
        suite_tag: req.op1.suite_tag,
        pubkey: &op1_pk,
        signature: &op1_sig,
    };
    let s2 = OperatorSignature {
        suite_tag: req.op2.suite_tag,
        pubkey: &op2_pk,
        signature: &op2_sig,
    };
    verify_cross_org_agreement_v1(&rec, &s1, &s2, &enrolled, req.now_epoch_secs).map_err(|e| {
        (
            StatusCode::FORBIDDEN,
            e.tag(),
            "cross-org agreement verification refused",
        )
    })?;
    Ok(json!({
        "status": "verified",
        "agreement_id": req.agreement_id,
        "origin_domain": req.origin_domain,
        "recipient_domain": req.recipient_domain,
        "max_data_class": max_class.as_str(),
    }))
}

/// Core pure verifier for `POST /api/v1/sovereign/erase-receipts/verify` (`D12`).
///
/// # Errors
/// Returns `(StatusCode, code, message)` with closed-vocabulary errors only.
pub fn verify_d12_receipt_json(
    req: &D12VerifyHttpRequest,
) -> Result<(StatusCode, Value), (StatusCode, &'static str, &'static str)> {
    let suite = parse_suite_tag(req.enrolled_suite_tag)
        .map_err(|code| (StatusCode::BAD_REQUEST, code, MSG_UNSUPPORTED_SUITE_TAG))?;
    let peer_pk = hex::decode(&req.peer_pubkey_hex).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_peer_pubkey_hex",
            "peer_pubkey_hex must be valid hex",
        )
    })?;
    let expected_vec = hex::decode(&req.expected_merkle_root_hex).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_expected_merkle_root_hex",
            "expected_merkle_root_hex must be valid hex",
        )
    })?;
    let expected_root: [u8; ERASE_MERKLE_ROOT_LEN] = expected_vec.try_into().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_expected_merkle_root_len",
            "expected_merkle_root_hex must decode to 32 bytes",
        )
    })?;
    let cold_root = hex::decode(&req.cold_merkle_root_hex).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_cold_merkle_root_hex",
            "cold_merkle_root_hex must be valid hex",
        )
    })?;
    let sig = hex::decode(&req.signature_hex).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            ERR_INVALID_SIGNATURE_HEX,
            "signature_hex must be valid hex",
        )
    })?;
    let receipt = CryptoEraseReceiptV1 {
        receipt_id: &req.receipt_id,
        outbox_id: &req.outbox_id,
        peer_id: &req.peer_id,
        erased_count: req.erased_count,
        cold_merkle_root: &cold_root,
        key_destroyed: req.key_destroyed,
        suite_tag: req.suite_tag,
        recorded_at: &req.recorded_at,
    };
    match verify_and_classify_d12_receipt(suite, &peer_pk, &receipt, &expected_root, &sig) {
        D12ReceiptDisposition::Verified {
            audit_event_type,
            receipt_id,
            outbox_id,
            peer_id,
        } => Ok((
            StatusCode::OK,
            json!({
                "status": "verified",
                "audit_event_type": audit_event_type,
                "receipt_id": receipt_id,
                "outbox_id": outbox_id,
                "peer_id": peer_id,
            }),
        )),
        D12ReceiptDisposition::PendingUnresolved {
            reason_tag,
            outbox_id,
        } => Ok((
            StatusCode::CONFLICT,
            json!({
                "status": "pending_unresolved",
                "reason_tag": reason_tag,
                "outbox_id": outbox_id,
            }),
        )),
    }
}

/// `POST /api/v1/memories/{id}/payload` (`CV-B2`).
pub async fn store_memory_payload_http(
    State(app): State<AppState>,
    Path(id): Path<String>,
    JsonOrBadRequest(body): JsonOrBadRequest<MemoryPayloadPutRequest>,
) -> Response {
    let lock = app.db.lock().await;
    match store_payload_sqlite(&lock.0, &id, &body) {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err((status, code, msg)) => err_resp(status, code, msg),
    }
}

/// `GET /api/v1/memories/{id}/payload` (`CV-B2`).
pub async fn get_memory_payload_http(
    State(app): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    let lock = app.db.lock().await;
    match load_payload_sqlite(&lock.0, &id) {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err((status, code, msg)) => err_resp(status, code, msg),
    }
}

/// `POST /api/v1/skills/{id}/outcomes` (`D7`).
pub async fn record_skill_outcome_http(
    State(app): State<AppState>,
    Path(id): Path<String>,
    JsonOrBadRequest(body): JsonOrBadRequest<SkillOutcomeHttpRequest>,
) -> Response {
    let lock = app.db.lock().await;
    match record_outcome_sqlite(&lock.0, &id, &body) {
        Ok(val) => (StatusCode::CREATED, Json(val)).into_response(),
        Err((status, code, msg)) => err_resp(status, code, msg),
    }
}

/// `POST /api/v1/skills/{id}/rollback` (`CV-B6`).
pub async fn rollback_skill_v3_http(
    State(app): State<AppState>,
    JsonOrBadRequest(body): JsonOrBadRequest<SkillRollbackHttpRequest>,
) -> Response {
    let lock = app.db.lock().await;
    match rollback_skill_sqlite(&lock.0, &body) {
        Ok((status, val)) => (status, Json(val)).into_response(),
        Err((status, code, msg)) => err_resp(status, code, msg),
    }
}

/// `POST /api/v1/sovereign/agreements/verify` (`D11`).
pub async fn verify_d11_agreement_http(
    JsonOrBadRequest(body): JsonOrBadRequest<D11VerifyHttpRequest>,
) -> Response {
    match verify_d11_agreement_json(&body) {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err((status, code, msg)) => err_resp(status, code, msg),
    }
}

/// `POST /api/v1/sovereign/erase-receipts/verify` (`D12`).
pub async fn verify_d12_receipt_http(
    JsonOrBadRequest(body): JsonOrBadRequest<D12VerifyHttpRequest>,
) -> Response {
    match verify_d12_receipt_json(&body) {
        Ok((status, val)) => (status, Json(val)).into_response(),
        Err((status, code, msg)) => err_resp(status, code, msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_memory_security::envelopes::d11_cross_org::sign_cross_org_agreement_v1;
    use ai_memory_security::envelopes::d12_crypto_erase::sign_crypto_erase_receipt_v1;
    use ed25519_dalek::SigningKey;

    fn open_migrated_sqlite() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let conn = crate::storage::open_armed(&dir.path().join("http_v110_test.db"))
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

    fn seed_memory(conn: &Connection, id: &str, content: &str) {
        conn.execute(
            "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at, sovereign_class) \
             VALUES (?1, 'long', 'default', ?1, ?2, '2026-12-22T00:00:00Z', '2026-12-22T00:00:00Z', 'internal')",
            rusqlite::params![id, content],
        )
        .expect("seed memory");
    }

    fn seed_skill(
        conn: &Connection,
        id: &str,
        _version: i64,
        superseded_by: Option<&str>,
        signed: bool,
    ) {
        conn.execute(
            "INSERT INTO skills (id, namespace, name, description, body_blob, digest, created_at, \
                 superseded_by, operator_signed) \
             VALUES (?1, 'default', 's-http', 'desc', ?2, ?3, 1000, ?4, ?5)",
            rusqlite::params![
                id,
                b"body".as_slice(),
                &[0xaa_u8; 32][..],
                superseded_by,
                i64::from(signed)
            ],
        )
        .expect("seed skill");
    }

    #[test]
    fn payload_put_and_get_roundtrip_and_refusals() {
        let (_dir, conn) = open_migrated_sqlite();
        seed_memory(&conn, "m-v110-1", "legacy");

        // TypedJson keeps content == "" and writes sidecar + attestation fold.
        let put = store_payload_sqlite(
            &conn,
            "m-v110-1",
            &MemoryPayloadPutRequest {
                encoding: "typed_json".into(),
                text: None,
                json: Some(json!({"k": "v"})),
                bytes_hex: None,
                sovereign_class: "restricted".into(),
                verifier_kind: Some(4),
                verifier_model_family: Some("claude-opus-4".into()),
            },
        )
        .expect("store typed_json");
        assert_eq!(put.content, "");
        assert_eq!(put.payload_encoding, "typed_json");
        assert_eq!(put.sovereign_class, "restricted");
        assert_eq!(put.verifier_model_family.as_deref(), Some("claude"));
        assert!(put.bytes_hex.is_some());

        let got = load_payload_sqlite(&conn, "m-v110-1").expect("load typed_json");
        assert_eq!(got.payload_blake3_digest_hex, put.payload_blake3_digest_hex);
        assert_eq!(got.attestation_fold_hex, put.attestation_fold_hex);
        assert_eq!(got.json, Some(json!({"k": "v"})));

        // Invalid encoding / class / verifier_kind fail closed with 400.
        let bad_enc = store_payload_sqlite(
            &conn,
            "m-v110-1",
            &MemoryPayloadPutRequest {
                encoding: "bogus".into(),
                text: None,
                json: None,
                bytes_hex: None,
                sovereign_class: "restricted".into(),
                verifier_kind: None,
                verifier_model_family: None,
            },
        )
        .unwrap_err();
        assert_eq!(bad_enc.0, StatusCode::BAD_REQUEST);

        let bad_class = store_payload_sqlite(
            &conn,
            "m-v110-1",
            &MemoryPayloadPutRequest {
                encoding: "utf8_text".into(),
                text: Some("hi".into()),
                json: None,
                bytes_hex: None,
                sovereign_class: "RESTRICTED".into(),
                verifier_kind: None,
                verifier_model_family: None,
            },
        )
        .unwrap_err();
        assert_eq!(bad_class.0, StatusCode::BAD_REQUEST);

        let bad_vk = store_payload_sqlite(
            &conn,
            "m-v110-1",
            &MemoryPayloadPutRequest {
                encoding: "utf8_text".into(),
                text: Some("hi".into()),
                json: None,
                bytes_hex: None,
                sovereign_class: "restricted".into(),
                verifier_kind: Some(9),
                verifier_model_family: None,
            },
        )
        .unwrap_err();
        assert_eq!(bad_vk.0, StatusCode::BAD_REQUEST);

        // Silent downgrade from restricted -> internal refused by trigger (409).
        let downgrade = store_payload_sqlite(
            &conn,
            "m-v110-1",
            &MemoryPayloadPutRequest {
                encoding: "utf8_text".into(),
                text: Some("downgraded".into()),
                json: None,
                bytes_hex: None,
                sovereign_class: "internal".into(),
                verifier_kind: None,
                verifier_model_family: None,
            },
        )
        .unwrap_err();
        assert_eq!(downgrade.0, StatusCode::CONFLICT);

        // Missing memory returns 404.
        let missing = load_payload_sqlite(&conn, "m-does-not-exist").unwrap_err();
        assert_eq!(missing.0, StatusCode::NOT_FOUND);
    }

    #[test]
    fn skill_outcome_and_rollback_v3_http_paths() {
        let (_dir, conn) = open_migrated_sqlite();
        seed_skill(&conn, "sk-2", 2, None, false);
        seed_skill(&conn, "sk-1", 1, Some("sk-2"), false);

        for (i, (mf, pk)) in [
            ("claude-opus-4", "01".repeat(32)),
            ("gemini-2.5-pro", "02".repeat(32)),
            ("gpt-5", "03".repeat(32)),
        ]
        .into_iter()
        .enumerate()
        {
            record_outcome_sqlite(
                &conn,
                "sk-2",
                &SkillOutcomeHttpRequest {
                    outcome_id: format!("oc-{i}"),
                    skill_version: 2,
                    verifier_kind: 4,
                    pass: false,
                    metric_ref: "bench".into(),
                    score_delta_fixed: -500,
                    model_family: Some(mf.into()),
                    family_attested: true,
                    verifier_pubkey_hex: pk,
                    model_generation: "gen-2".into(),
                    suite_tag: 1,
                    signature_hex: None,
                },
            )
            .expect("record outcome");
        }

        let (status, val) = rollback_skill_sqlite(
            &conn,
            &SkillRollbackHttpRequest {
                namespace: "default".into(),
                name: "s-http".into(),
                now_epoch_secs: 1_000,
                cooldown_secs: Some(3_600),
                clamp_abs_fixed: Some(10_000),
                is_asi_hard: true,
                is_federated: false,
            },
        )
        .expect("rollback ok");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(val["status"], "rolled_back");
        assert_eq!(val["rollback_of"], "sk-1");

        // Re-running inside cooldown returns 409 in_cooldown.
        let (cd_status, cd_val) = rollback_skill_sqlite(
            &conn,
            &SkillRollbackHttpRequest {
                namespace: "default".into(),
                name: "s-http".into(),
                now_epoch_secs: 1_500,
                cooldown_secs: Some(3_600),
                clamp_abs_fixed: None,
                is_asi_hard: true,
                is_federated: false,
            },
        )
        .expect("cooldown ok");
        assert_eq!(cd_status, StatusCode::CONFLICT);
        assert_eq!(cd_val["code"], "in_cooldown");

        // Protected M-15 skill returns 403.
        let (_dir2, conn2) = open_migrated_sqlite();
        seed_skill(&conn2, "sk-p2", 2, None, true);
        seed_skill(&conn2, "sk-p1", 1, Some("sk-p2"), false);
        let (p_status, p_val) = rollback_skill_sqlite(
            &conn2,
            &SkillRollbackHttpRequest {
                namespace: "default".into(),
                name: "s-http".into(),
                now_epoch_secs: 1_000,
                cooldown_secs: None,
                clamp_abs_fixed: None,
                is_asi_hard: true,
                is_federated: false,
            },
        )
        .expect("m15 refusal");
        assert_eq!(p_status, StatusCode::FORBIDDEN);
        assert_eq!(p_val["code"], "protected_constitutional");
    }

    #[test]
    fn d11_and_d12_verify_http_paths() {
        let sk1 = SigningKey::from_bytes(&[0x11; 32]);
        let sk2 = SigningKey::from_bytes(&[0x22; 32]);
        let rec = CrossOrgAgreementV1 {
            agreement_id: "agr-http-1",
            origin_domain: "org:alpha",
            recipient_domain: "org:beta",
            max_data_class: ClassificationLevel::Confidential,
            expires_at_epoch_secs: 2_000_000_000,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
        };
        let sig1 = sign_cross_org_agreement_v1(&sk1, &rec);
        let sig2 = sign_cross_org_agreement_v1(&sk2, &rec);
        let ok = verify_d11_agreement_json(&D11VerifyHttpRequest {
            agreement_id: "agr-http-1".into(),
            origin_domain: "org:alpha".into(),
            recipient_domain: "org:beta".into(),
            max_data_class: "confidential".into(),
            expires_at_epoch_secs: 2_000_000_000,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            now_epoch_secs: 1_800_000_000,
            op1: OperatorSignatureDto {
                suite_tag: SuiteId::Ed25519Sha256.tag(),
                pubkey_hex: hex::encode(sk1.verifying_key().to_bytes()),
                signature_hex: hex::encode(sig1),
            },
            op2: OperatorSignatureDto {
                suite_tag: SuiteId::Ed25519Sha256.tag(),
                pubkey_hex: hex::encode(sk2.verifying_key().to_bytes()),
                signature_hex: hex::encode(sig2),
            },
            enrolled_operators: vec![
                EnrolledOperatorDto {
                    enrolled_suite_tag: SuiteId::Ed25519Sha256.tag(),
                    pubkey_hex: hex::encode(sk1.verifying_key().to_bytes()),
                },
                EnrolledOperatorDto {
                    enrolled_suite_tag: SuiteId::Ed25519Sha256.tag(),
                    pubkey_hex: hex::encode(sk2.verifying_key().to_bytes()),
                },
            ],
        })
        .expect("d11 verified");
        assert_eq!(ok["status"], "verified");

        let root = [0x42u8; 32];
        let er = CryptoEraseReceiptV1 {
            receipt_id: "er-1",
            outbox_id: "ob-1",
            peer_id: "peer-x",
            erased_count: 5,
            cold_merkle_root: &root,
            key_destroyed: true,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            recorded_at: "2026-12-22T00:00:00Z",
        };
        let er_sig = sign_crypto_erase_receipt_v1(&sk1, &er);
        let (st, body) = verify_d12_receipt_json(&D12VerifyHttpRequest {
            enrolled_suite_tag: SuiteId::Ed25519Sha256.tag(),
            peer_pubkey_hex: hex::encode(sk1.verifying_key().to_bytes()),
            expected_merkle_root_hex: hex::encode(root),
            signature_hex: hex::encode(er_sig),
            receipt_id: "er-1".into(),
            outbox_id: "ob-1".into(),
            peer_id: "peer-x".into(),
            erased_count: 5,
            cold_merkle_root_hex: hex::encode(root),
            key_destroyed: true,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            recorded_at: "2026-12-22T00:00:00Z".into(),
        })
        .expect("d12 ok");
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["status"], "verified");

        let (st_bad, body_bad) = verify_d12_receipt_json(&D12VerifyHttpRequest {
            enrolled_suite_tag: SuiteId::Ed25519Sha256.tag(),
            peer_pubkey_hex: hex::encode(sk1.verifying_key().to_bytes()),
            expected_merkle_root_hex: hex::encode(root),
            signature_hex: hex::encode([0u8; 64]),
            receipt_id: "er-1".into(),
            outbox_id: "ob-1".into(),
            peer_id: "peer-x".into(),
            erased_count: 5,
            cold_merkle_root_hex: hex::encode(root),
            key_destroyed: true,
            suite_tag: SuiteId::Ed25519Sha256.tag(),
            recorded_at: "2026-12-22T00:00:00Z".into(),
        })
        .expect("d12 pending unresolved");
        assert_eq!(st_bad, StatusCode::CONFLICT);
        assert_eq!(body_bad["status"], "pending_unresolved");
    }
}
