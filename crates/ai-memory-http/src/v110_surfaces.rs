// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 (#10765, #10806) HTTP outer-loop surfaces (hardened per Wave 3 R1):
//! - `CV-B2` typed `MemoryPayload` + BLAKE3 digest + `#10040` attestation fold
//!   (`POST`/`GET /api/v1/memories/{id}/payload`), with owner checks, byte caps,
//!   CBOR validation, `StorageBackend::Postgres` parity, and `spawn_blocking`.
//! - `D7` skill outcome recording (`POST /api/v1/skills/{id}/outcomes`),
//!   requiring Ed25519 signature verification and server-side
//!   `model_attestations` lookup (never trusting caller `family_attested`).
//! - `CV-B6` forward-only `v3` skill rollback (`POST /api/v1/skills/{id}/rollback`),
//!   binding `Path(id)` to `(namespace, name)` lineage and sourcing posture,
//!   cooldown, clamp, and wall-clock time strictly from server state.
//! - `D11` cross-org agreement verification and `D12` crypto-erase receipt
//!   verification sourced strictly from [`ServerV110TrustContext`].

mod payload;
mod skills;
mod sovereign;
#[cfg(test)]
mod tests;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use ai_memory_core::models::verifier_kind::VerifierKind;
use ai_memory_sal::sal_v110::{
    ERR_IN_COOLDOWN, ERR_INSUFFICIENT_EVIDENCE, ERR_NO_ROLLBACK_TARGET, ERR_NOT_MAJORITY_NEGATIVE,
    ERR_PROTECTED_CONSTITUTIONAL, ERR_UNEXPECTED_ROLLBACK, KEY_INDEPENDENT_COUNT,
    KEY_NEGATIVE_COUNT, KEY_NET_DELTA_FIXED, KEY_NEW_SKILL_ID, KEY_PRIOR_HEAD_ID,
    KEY_QUARANTINED_UNTIL, KEY_ROLLBACK_OF, MSG_PROTECTED_CONSTITUTIONAL, MSG_UNEXPECTED_ROLLBACK,
    RollbackDecision, ServerV110TrustContext, SkillRollbackPersistence,
};

use crate::config::HttpIdentityMode;
use crate::handlers::authority::ATTESTED_IDENTITY_REQUIRED;
use crate::handlers::identity_binding::{IdentityHeaders, resolve_auth_level};

use super::{AppState, JsonOrBadRequest};

pub use payload::{
    get_memory_payload_http, load_payload_sqlite, store_memory_payload_http, store_payload_sqlite,
};
pub use skills::{
    record_outcome_sqlite, record_skill_outcome_http, rollback_skill_sqlite, rollback_skill_v3_http,
};
pub use sovereign::{
    verify_d11_agreement_http, verify_d11_agreement_json, verify_d12_receipt_http,
    verify_d12_receipt_json,
};

/// Closed-vocabulary error tuple returned by HTTP `v110` core helpers.
pub(crate) type HttpV110Err = (StatusCode, &'static str, &'static str);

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
///
/// NOTE: `family_attested` is intentionally absent — attestation status is
/// ALWAYS looked up server-side in `model_attestations` (`W3-S1/C1`).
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
    /// Hex-encoded Ed25519 verifier public key bytes.
    pub verifier_pubkey_hex: String,
    /// Model generation tag.
    pub model_generation: String,
    /// Advisory algorithm-suite tag.
    pub suite_tag: i64,
    /// Signed RFC3339 timestamp matching the `D7` signature envelope.
    pub created_at: String,
    /// Required hex-encoded Ed25519 signature bytes over the canonical `D7` envelope.
    pub signature_hex: String,
}

/// Request body for `POST /api/v1/skills/{id}/rollback` (`CV-B6`).
///
/// NOTE: posture flags, wall clock, cooldown, and delta clamp are intentionally
/// absent — they are derived strictly from server [`ServerV110TrustContext`]
/// and server wall clock (`W3-S1/C1`).
#[derive(Debug, Clone, Deserialize)]
pub struct SkillRollbackHttpRequest {
    /// Skill namespace.
    pub namespace: String,
    /// Skill logical name.
    pub name: String,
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
///
/// NOTE: `enrolled_operators` and `now_epoch_secs` are intentionally absent —
/// enrolled operator trust anchors and clock come strictly from server state.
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
    /// First operator signature bundle.
    pub op1: OperatorSignatureDto,
    /// Second operator signature bundle (must be distinct key).
    pub op2: OperatorSignatureDto,
}

/// Request body for `POST /api/v1/sovereign/erase-receipts/verify` (`D12`).
///
/// NOTE: `peer_pubkey_hex`, `enrolled_suite_tag`, and `expected_merkle_root_hex`
/// are intentionally absent — they are looked up strictly from server state.
#[derive(Debug, Clone, Deserialize)]
pub struct D12VerifyHttpRequest {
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

pub(crate) fn err_resp(status: StatusCode, code: &'static str, message: &'static str) -> Response {
    (status, Json(json!({ "code": code, "error": message }))).into_response()
}

/// Map SQLite write errors so `record_stop` / audit-trail refusals propagate
/// as `503 SERVICE_UNAVAILABLE` with fixed caller-safe messages (`W3-R2-C-M1`).
pub(crate) fn map_sqlite_write_err(
    err: &anyhow::Error,
    fallback_status: StatusCode,
    fallback_code: &'static str,
    fallback_msg: &'static str,
) -> HttpV110Err {
    use crate::errors::error_codes;
    use crate::storage::StorageError as SE;
    match err.downcast_ref::<SE>() {
        Some(SE::RecordStopped { .. }) => (
            StatusCode::SERVICE_UNAVAILABLE,
            error_codes::RECORD_STOPPED,
            "substrate record plane stopped; mutating operations refused until resume",
        ),
        Some(SE::RecordStopIndeterminate { .. }) => (
            StatusCode::SERVICE_UNAVAILABLE,
            error_codes::RECORD_STOP_INDETERMINATE,
            "record-stop state indeterminate; mutating operations refused",
        ),
        Some(SE::AuditTrailUnavailable { .. }) => (
            StatusCode::SERVICE_UNAVAILABLE,
            error_codes::AUDIT_TRAIL_UNAVAILABLE,
            "audit trail unavailable; mutating operations refused",
        ),
        _ => (fallback_status, fallback_code, fallback_msg),
    }
}

/// Map PostgreSQL `StoreError` write failures so `Stopped` and
/// `AuditTrailUnavailable` propagate as `503 SERVICE_UNAVAILABLE` (`W3-R2-C-M1`).
#[cfg(feature = "sal-postgres")]
pub(crate) fn map_pg_write_err(
    err: &ai_memory_sal::StoreError,
    fallback_status: StatusCode,
    fallback_code: &'static str,
    fallback_msg: &'static str,
) -> HttpV110Err {
    use crate::errors::error_codes;
    use ai_memory_sal::StoreError as SE;
    match err {
        SE::Stopped { .. } => (
            StatusCode::SERVICE_UNAVAILABLE,
            error_codes::RECORD_STOPPED,
            "substrate record plane stopped; mutating operations refused until resume",
        ),
        SE::AuditTrailUnavailable { .. } => (
            StatusCode::SERVICE_UNAVAILABLE,
            error_codes::AUDIT_TRAIL_UNAVAILABLE,
            "audit trail unavailable; mutating operations refused",
        ),
        _ => (fallback_status, fallback_code, fallback_msg),
    }
}

fn refused_unauth(msg: &'static str) -> Response {
    err_resp(StatusCode::UNAUTHORIZED, ATTESTED_IDENTITY_REQUIRED, msg)
}

/// Resolve an authenticated non-anonymous caller and trusted admin flag
/// matching [`crate::handlers::corroborate`] fail-closed semantics (`W3-S1/C1`).
pub(crate) fn resolve_authenticated_caller(
    app: &AppState,
    headers: &IdentityHeaders,
) -> Result<(String, bool), Response> {
    let caller = crate::handlers::caller_identity::resolve_caller(headers, None)
        .map_err(IntoResponse::into_response)?;

    if crate::identity::is_anonymous_request_id(&caller) {
        return Err(refused_unauth(
            "endpoint requires an authenticated non-anonymous agent identity",
        ));
    }

    let auth_level = resolve_auth_level(&app.enrolled_agent_keys, headers, &caller);
    let authenticated = if auth_level.is_key_bound() {
        true
    } else if !app.enrolled_agent_keys.snapshot().is_empty() {
        return Err(refused_unauth(
            "per-agent api-keys are enrolled; endpoint requires a key-bound or certificate-bound principal",
        ));
    } else if app.http_identity_mode == HttpIdentityMode::Enforce {
        return Err(refused_unauth(
            "attested identity enforcement is active; endpoint requires a key-bound principal",
        ));
    } else {
        crate::handlers::admin_role::request_authn_configured()
            || crate::handlers::admin_role::admin_header_trust_enabled()
    };

    if !authenticated {
        return Err(refused_unauth(
            "endpoint refuses unauthenticated caller-identity claims; configure api_key, per-agent keys, or mTLS",
        ));
    }

    let is_admin = crate::handlers::admin_role::is_admin_caller_trusted(app, headers, &caller);
    Ok((caller, is_admin))
}

/// Construct the server-owned [`ServerV110TrustContext`] from daemon state and
/// active security profile. Enrolled operator/peer registries default to empty
/// (fail-closed) until configured by the host deployment (`W3-S1/C1`).
#[must_use]
pub(crate) fn server_trust_context_from_app(app: &AppState) -> ServerV110TrustContext {
    let is_asi_hard = ai_memory_security::security_profile::is_asi_hard();
    let is_federated =
        app.federation.is_some() || app.storage_backend == super::StorageBackend::Postgres;
    ServerV110TrustContext {
        is_asi_hard,
        is_federated,
        ..ServerV110TrustContext::default()
    }
}

pub(crate) fn map_payload_response(
    rec: ai_memory_sal::sal_v110::MemoryPayloadRecord,
    payload: ai_memory_core::models::payload_encoding::MemoryPayload,
) -> MemoryPayloadHttpResponse {
    let json = match payload {
        ai_memory_core::models::payload_encoding::MemoryPayload::TypedJson(v) => Some(v),
        _ => None,
    };
    MemoryPayloadHttpResponse {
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
    }
}

pub(crate) fn map_rollback_persistence(
    out: SkillRollbackPersistence,
) -> Result<(StatusCode, Value), HttpV110Err> {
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
                (KEY_NEW_SKILL_ID): new_skill_id,
                (KEY_ROLLBACK_OF): rollback_of,
                (KEY_PRIOR_HEAD_ID): prior_head_id,
                (KEY_INDEPENDENT_COUNT): independent_count,
                (KEY_NEGATIVE_COUNT): negative_count,
                (KEY_NET_DELTA_FIXED): net_delta_fixed,
                (KEY_QUARANTINED_UNTIL): quarantine_until_epoch_secs,
            }),
        )),
        SkillRollbackPersistence::Refused(RollbackDecision::ProtectedConstitutional) => Ok((
            StatusCode::FORBIDDEN,
            json!({
                "status": "refused",
                "code": ERR_PROTECTED_CONSTITUTIONAL,
                "error": MSG_PROTECTED_CONSTITUTIONAL,
            }),
        )),
        SkillRollbackPersistence::Refused(RollbackDecision::InCooldown {
            quarantined_until_epoch_secs,
        }) => Ok((
            StatusCode::CONFLICT,
            json!({
                "status": "refused",
                "code": ERR_IN_COOLDOWN,
                (KEY_QUARANTINED_UNTIL): quarantined_until_epoch_secs,
            }),
        )),
        SkillRollbackPersistence::Refused(RollbackDecision::NoRollbackTarget) => Ok((
            StatusCode::CONFLICT,
            json!({
                "status": "refused",
                "code": ERR_NO_ROLLBACK_TARGET,
            }),
        )),
        SkillRollbackPersistence::Refused(RollbackDecision::InsufficientIndependentEvidence {
            independent_count,
            required,
        }) => Ok((
            StatusCode::CONFLICT,
            json!({
                "status": "refused",
                "code": ERR_INSUFFICIENT_EVIDENCE,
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
                "code": ERR_NOT_MAJORITY_NEGATIVE,
                (KEY_NEGATIVE_COUNT): negative_count,
                (KEY_INDEPENDENT_COUNT): independent_count,
            }),
        )),
        SkillRollbackPersistence::Refused(RollbackDecision::EligibleForwardAppend { .. }) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_UNEXPECTED_ROLLBACK,
            MSG_UNEXPECTED_ROLLBACK,
        )),
    }
}
