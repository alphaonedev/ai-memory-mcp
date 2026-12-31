// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `D11` cross-org agreement and `D12` crypto-erase receipt HTTP handlers.
//!
//! All trust anchors (enrolled operators, enrolled peers, expected cold Merkle
//! roots, and current wall clock) come strictly from [`ServerV110TrustContext`]
//! — NEVER from the untrusted request body (`W3-S1/C1`).

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use ai_memory_core::models::sovereign_class::ClassificationLevel;
use ai_memory_federation::erasure_receipt_d12::{
    D12ReceiptDisposition, verify_and_classify_d12_receipt,
};
use ai_memory_sal::sal_v110::{
    ERR_INVALID_MAX_CLASS, ERR_INVALID_SIGNATURE_HEX, ERR_MISSING_EXPECTED_ROOT,
    ERR_UNENROLLED_PEER, KEY_AUDIT_EVENT_TYPE, KEY_PENDING_UNRESOLVED, KEY_REASON_TAG,
    KEY_RECEIPT_ID, MAX_KEY_OR_SIG_BYTES, MSG_INVALID_MAX_CLASS, MSG_MISSING_EXPECTED_ROOT,
    MSG_UNENROLLED_PEER, ServerV110TrustContext, decode_hex_capped, server_now_epoch_secs,
};
use ai_memory_security::envelopes::d11_cross_org::{
    CrossOrgAgreementV1, EnrolledOperator, OperatorSignature, verify_cross_org_agreement_v1,
};
use ai_memory_security::envelopes::d12_crypto_erase::{
    CryptoEraseReceiptV1, ERASE_MERKLE_ROOT_LEN,
};

use super::{
    AppState, D11VerifyHttpRequest, D12VerifyHttpRequest, HttpV110Err, IdentityHeaders,
    JsonOrBadRequest, err_resp, resolve_authenticated_caller, server_trust_context_from_app,
};

/// Core verifier for `POST /api/v1/sovereign/agreements/verify` (`D11`).
///
/// # Errors
/// Returns closed-vocabulary `(StatusCode, code, message)`.
pub fn verify_d11_agreement_json(
    req: &D11VerifyHttpRequest,
    trust: &ServerV110TrustContext,
) -> Result<Value, HttpV110Err> {
    let max_class = ClassificationLevel::from_str_canonical(&req.max_data_class).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            ERR_INVALID_MAX_CLASS,
            MSG_INVALID_MAX_CLASS,
        )
    })?;
    let op1_pk = decode_hex_capped(&req.op1.pubkey_hex, MAX_KEY_OR_SIG_BYTES).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_op1_pubkey_hex",
            "op1 pubkey_hex must be valid bounded hex",
        )
    })?;
    let op1_sig =
        decode_hex_capped(&req.op1.signature_hex, MAX_KEY_OR_SIG_BYTES).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "invalid_op1_signature_hex",
                "op1 signature_hex must be valid bounded hex",
            )
        })?;
    let op2_pk = decode_hex_capped(&req.op2.pubkey_hex, MAX_KEY_OR_SIG_BYTES).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_op2_pubkey_hex",
            "op2 pubkey_hex must be valid bounded hex",
        )
    })?;
    let op2_sig =
        decode_hex_capped(&req.op2.signature_hex, MAX_KEY_OR_SIG_BYTES).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "invalid_op2_signature_hex",
                "op2 signature_hex must be valid bounded hex",
            )
        })?;
    let enrolled: Vec<EnrolledOperator<'_>> = trust
        .enrolled_operators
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
    verify_cross_org_agreement_v1(&rec, &s1, &s2, &enrolled, server_now_epoch_secs()).map_err(
        |e| {
            (
                StatusCode::FORBIDDEN,
                e.tag(),
                "cross-org agreement verification refused",
            )
        },
    )?;
    Ok(json!({
        "status": "verified",
        "agreement_id": req.agreement_id,
        "origin_domain": req.origin_domain,
        "recipient_domain": req.recipient_domain,
        "max_data_class": max_class.as_str(),
    }))
}

/// Core verifier for `POST /api/v1/sovereign/erase-receipts/verify` (`D12`).
///
/// # Errors
/// Returns closed-vocabulary `(StatusCode, code, message)`.
pub fn verify_d12_receipt_json(
    req: &D12VerifyHttpRequest,
    trust: &ServerV110TrustContext,
) -> Result<(StatusCode, Value), HttpV110Err> {
    let Some((suite, peer_pk)) = trust.enrolled_peers.get(req.peer_id.trim()) else {
        return Err((
            StatusCode::FORBIDDEN,
            ERR_UNENROLLED_PEER,
            MSG_UNENROLLED_PEER,
        ));
    };
    let Some(expected_root) = trust.expected_merkle_roots.get(req.outbox_id.trim()) else {
        return Err((
            StatusCode::CONFLICT,
            ERR_MISSING_EXPECTED_ROOT,
            MSG_MISSING_EXPECTED_ROOT,
        ));
    };
    let cold_root =
        decode_hex_capped(&req.cold_merkle_root_hex, ERASE_MERKLE_ROOT_LEN).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "invalid_cold_merkle_root_hex",
                "cold_merkle_root_hex must be valid bounded hex",
            )
        })?;
    let sig = decode_hex_capped(&req.signature_hex, MAX_KEY_OR_SIG_BYTES).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            ERR_INVALID_SIGNATURE_HEX,
            "signature_hex must be valid bounded hex",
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
    match verify_and_classify_d12_receipt(*suite, peer_pk, &receipt, expected_root, &sig) {
        D12ReceiptDisposition::Verified {
            audit_event_type,
            receipt_id,
            outbox_id,
            peer_id,
        } => Ok((
            StatusCode::OK,
            json!({
                "status": "verified",
                (KEY_AUDIT_EVENT_TYPE): audit_event_type,
                (KEY_RECEIPT_ID): receipt_id,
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
                "status": KEY_PENDING_UNRESOLVED,
                (KEY_REASON_TAG): reason_tag,
                "outbox_id": outbox_id,
            }),
        )),
    }
}

/// `POST /api/v1/sovereign/agreements/verify` (`D11`).
pub async fn verify_d11_agreement_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    JsonOrBadRequest(body): JsonOrBadRequest<D11VerifyHttpRequest>,
) -> Response {
    if let Err(resp) = resolve_authenticated_caller(&app, &headers) {
        return resp;
    }
    let trust = server_trust_context_from_app(&app);
    match verify_d11_agreement_json(&body, &trust) {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err((s, c, m)) => err_resp(s, c, m),
    }
}

/// `POST /api/v1/sovereign/erase-receipts/verify` (`D12`).
pub async fn verify_d12_receipt_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    JsonOrBadRequest(body): JsonOrBadRequest<D12VerifyHttpRequest>,
) -> Response {
    if let Err(resp) = resolve_authenticated_caller(&app, &headers) {
        return resp;
    }
    let trust = server_trust_context_from_app(&app);
    match verify_d12_receipt_json(&body, &trust) {
        Ok((st, val)) => (st, Json(val)).into_response(),
        Err((s, c, m)) => err_resp(s, c, m),
    }
}
