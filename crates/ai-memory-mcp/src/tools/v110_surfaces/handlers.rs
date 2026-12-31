// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Hardened MCP handlers for `v110_surfaces` (`W3-S1/C1`, `W3-S6`).

use rusqlite::Connection;
use serde_json::{Value, json};

use ai_memory_core::models::payload_encoding::{MemoryPayload, PayloadEncoding};
use ai_memory_core::models::sovereign_class::ClassificationLevel;
use ai_memory_core::models::verifier_kind::{VerifierKind, normalize_optional_model_family};
use ai_memory_federation::erasure_receipt_d12::{
    D12ReceiptDisposition, verify_and_classify_d12_receipt,
};
use ai_memory_sal::sal_v110::{
    COL_VERIFIER_KIND, ERR_FORBIDDEN_OWNER, ERR_FROZEN_FORENSIC_ROW, ERR_IN_COOLDOWN,
    ERR_INSUFFICIENT_EVIDENCE, ERR_INVALID_BYTES_HEX, ERR_INVALID_CBOR, ERR_INVALID_ENCODING,
    ERR_INVALID_MAX_CLASS, ERR_INVALID_MEMORY_ID, ERR_INVALID_OUTCOME_INPUT, ERR_INVALID_SIGNATURE,
    ERR_INVALID_SIGNATURE_HEX, ERR_INVALID_SKILL_ID, ERR_INVALID_SKILL_TARGET,
    ERR_INVALID_SOVEREIGN_CLASS, ERR_INVALID_VERIFIER_KIND, ERR_MEMORY_NOT_FOUND,
    ERR_MISSING_BYTES_HEX, ERR_MISSING_EXPECTED_ROOT, ERR_MISSING_JSON, ERR_MISSING_SIGNATURE,
    ERR_MISSING_TEXT, ERR_NO_ROLLBACK_TARGET, ERR_NOT_MAJORITY_NEGATIVE, ERR_OUTCOME_RECORD_FAILED,
    ERR_PAYLOAD_STORE_REFUSED, ERR_PAYLOAD_TOO_LARGE, ERR_PROTECTED_CONSTITUTIONAL,
    ERR_ROLLBACK_STORAGE, ERR_SKILL_MISMATCH, ERR_STORAGE_INTEGRITY, ERR_UNENROLLED_PEER,
    ERR_UNENROLLED_VERIFIER, ERR_UNEXPECTED_ROLLBACK, KEY_ATTESTATION_FOLD_HEX,
    KEY_AUDIT_EVENT_TYPE, KEY_FAMILY_ATTESTED, KEY_INDEPENDENT_COUNT, KEY_NEGATIVE_COUNT,
    KEY_NET_DELTA_FIXED, KEY_NEW_SKILL_ID, KEY_OUTCOME_ID, KEY_PAYLOAD_DIGEST_HEX,
    KEY_PENDING_UNRESOLVED, KEY_PRIOR_HEAD_ID, KEY_QUARANTINED_UNTIL, KEY_REASON_TAG,
    KEY_RECEIPT_ID, KEY_ROLLBACK_OF, KEY_SCORE_DELTA_FIXED, KEY_SKILL_VERSION,
    KEY_VERIFIER_MODEL_FAMILY, MAX_KEY_OR_SIG_BYTES, MAX_V110_PAYLOAD_BYTES, MSG_FORBIDDEN_OWNER,
    MSG_FROZEN_FORENSIC_ROW, MSG_INVALID_BYTES_HEX, MSG_INVALID_CBOR, MSG_INVALID_ENCODING,
    MSG_INVALID_MAX_CLASS, MSG_INVALID_MEMORY_ID, MSG_INVALID_OUTCOME_INPUT, MSG_INVALID_SIGNATURE,
    MSG_INVALID_SKILL_ID, MSG_INVALID_SKILL_TARGET, MSG_INVALID_SOVEREIGN_CLASS,
    MSG_INVALID_VERIFIER_KIND, MSG_MEMORY_NOT_FOUND, MSG_MISSING_BYTES_HEX,
    MSG_MISSING_EXPECTED_ROOT, MSG_MISSING_SIGNATURE, MSG_OUTCOME_RECORD_FAILED,
    MSG_PAYLOAD_STORE_REFUSED, MSG_PAYLOAD_TOO_LARGE, MSG_PROTECTED_CONSTITUTIONAL,
    MSG_ROLLBACK_STORAGE, MSG_SKILL_MISMATCH, MSG_STORAGE_INTEGRITY, MSG_UNENROLLED_PEER,
    MSG_UNENROLLED_VERIFIER, MSG_UNEXPECTED_ROLLBACK, RollbackDecision, ServerV110TrustContext,
    SkillOutcomeSample, SkillRollbackPersistence, check_memory_owner_access,
    check_payload_byte_cap, decode_hex_capped, is_frozen_forensic_lifecycle, server_now_epoch_secs,
    validate_structured_cbor, verify_d7_outcome_signature,
};
use ai_memory_security::envelopes::d11_cross_org::{
    CrossOrgAgreementV1, EnrolledOperator, OperatorSignature, verify_cross_org_agreement_v1,
};
use ai_memory_security::envelopes::d12_crypto_erase::{
    CryptoEraseReceiptV1, ERASE_MERKLE_ROOT_LEN,
};
use ai_memory_store_sqlite::storage::cv_b2_b5_b6::{
    append_skill_rollback_v3, load_memory_payload, memory_lifecycle_state, memory_owner_agent_id,
    record_skill_outcome_at, skill_matches_lineage, store_memory_payload,
};
use ai_memory_store_sqlite::storage::model_attest;

use super::{
    MemoryPayloadGetParams, MemoryPayloadPutParams, SkillRecordOutcomeParams,
    SkillRollbackV3Params, SovereignD11VerifyParams, SovereignD12VerifyParams,
};

fn closed_err(code: &'static str, error: &'static str) -> Value {
    json!({ "ok": false, "code": code, "error": error })
}

fn decode_capped_payload_hex(raw: Option<&str>) -> Result<Vec<u8>, Value> {
    let Some(h) = raw else {
        return Err(closed_err(ERR_MISSING_BYTES_HEX, MSG_MISSING_BYTES_HEX));
    };
    decode_hex_capped(h, MAX_V110_PAYLOAD_BYTES).map_err(|code| {
        let msg = if code == ERR_PAYLOAD_TOO_LARGE {
            MSG_PAYLOAD_TOO_LARGE
        } else {
            MSG_INVALID_BYTES_HEX
        };
        closed_err(code, msg)
    })
}

fn check_owner_row(
    conn: &Connection,
    memory_id: &str,
    caller: &str,
    is_admin: bool,
) -> Result<(), Value> {
    let Ok(owner_opt) = memory_owner_agent_id(conn, memory_id) else {
        return Err(closed_err(ERR_STORAGE_INTEGRITY, MSG_STORAGE_INTEGRITY));
    };
    let Some(owner) = owner_opt else {
        return Err(closed_err(ERR_MEMORY_NOT_FOUND, MSG_MEMORY_NOT_FOUND));
    };
    if check_memory_owner_access(owner.as_deref(), caller, is_admin).is_err() {
        return Err(closed_err(ERR_FORBIDDEN_OWNER, MSG_FORBIDDEN_OWNER));
    }
    Ok(())
}

/// Handle `memory_payload_put` (`CV-B2`), enforcing owner check, byte cap, and
/// strict CBOR validation while preserving `memories.content`.
#[must_use]
pub fn handle_memory_payload_put(
    conn: &Connection,
    caller: &str,
    is_admin: bool,
    params: &MemoryPayloadPutParams,
) -> Value {
    if ai_memory_core::validate::RequestValidator::validate_id(&params.memory_id).is_err() {
        return closed_err(ERR_INVALID_MEMORY_ID, MSG_INVALID_MEMORY_ID);
    }
    let Ok(enc) = PayloadEncoding::from_str_strict(&params.encoding) else {
        return closed_err(ERR_INVALID_ENCODING, MSG_INVALID_ENCODING);
    };
    let payload = match enc {
        PayloadEncoding::Utf8Text => match params.text.clone() {
            Some(t) => {
                if check_payload_byte_cap(t.len()).is_err() {
                    return closed_err(ERR_PAYLOAD_TOO_LARGE, MSG_PAYLOAD_TOO_LARGE);
                }
                MemoryPayload::Text(t)
            }
            None => return closed_err(ERR_MISSING_TEXT, "missing text payload"),
        },
        PayloadEncoding::TypedJson => match params.json.clone() {
            Some(v) => {
                let Ok(encoded) = serde_json::to_vec(&v) else {
                    return closed_err(ERR_INVALID_ENCODING, MSG_INVALID_ENCODING);
                };
                if check_payload_byte_cap(encoded.len()).is_err() {
                    return closed_err(ERR_PAYLOAD_TOO_LARGE, MSG_PAYLOAD_TOO_LARGE);
                }
                MemoryPayload::TypedJson(v)
            }
            None => return closed_err(ERR_MISSING_JSON, "missing json payload"),
        },
        PayloadEncoding::StructuredCbor => {
            let bytes = match decode_capped_payload_hex(params.bytes_hex.as_deref()) {
                Ok(b) => b,
                Err(e) => return e,
            };
            if validate_structured_cbor(&bytes).is_err() {
                return closed_err(ERR_INVALID_CBOR, MSG_INVALID_CBOR);
            }
            MemoryPayload::StructuredCbor(bytes)
        }
        PayloadEncoding::BinaryBlob => match decode_capped_payload_hex(params.bytes_hex.as_deref())
        {
            Ok(bytes) => MemoryPayload::BinaryBlob(bytes),
            Err(e) => return e,
        },
        PayloadEncoding::ArrowIpc
        | PayloadEncoding::FlatbufTensor
        | PayloadEncoding::RawF32Le
        | PayloadEncoding::RawF16Le
        | PayloadEncoding::RawBf16Le
        | PayloadEncoding::RawF8E4m3
        | PayloadEncoding::RawI8Quant
        | PayloadEncoding::RawBitPacked => {
            let bytes = match decode_capped_payload_hex(params.bytes_hex.as_deref()) {
                Ok(b) => b,
                Err(e) => return e,
            };
            match MemoryPayload::from_tensor_bytes(enc, bytes) {
                Ok(p) => p,
                Err(_) => {
                    return closed_err(
                        ERR_INVALID_ENCODING,
                        "tensor payload bytes failed alignment or framing validation",
                    );
                }
            }
        }
    };
    let Ok(class) = ClassificationLevel::from_str_canonical(&params.sovereign_class) else {
        return closed_err(ERR_INVALID_SOVEREIGN_CLASS, MSG_INVALID_SOVEREIGN_CLASS);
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
    if let Err(e) = check_owner_row(conn, &params.memory_id, caller, is_admin) {
        return e;
    }
    let Ok(lifecycle) = memory_lifecycle_state(conn, &params.memory_id) else {
        return closed_err(ERR_STORAGE_INTEGRITY, MSG_STORAGE_INTEGRITY);
    };
    if lifecycle
        .as_deref()
        .is_some_and(is_frozen_forensic_lifecycle)
    {
        return closed_err(ERR_FROZEN_FORENSIC_ROW, MSG_FROZEN_FORENSIC_ROW);
    }
    let Ok(rec) = store_memory_payload(
        conn,
        &params.memory_id,
        &payload,
        class,
        vk,
        params.verifier_model_family.as_deref(),
    ) else {
        return closed_err(ERR_PAYLOAD_STORE_REFUSED, MSG_PAYLOAD_STORE_REFUSED);
    };
    json!({
        "ok": true,
        "memory_id": rec.memory_id,
        "content": rec.content_projection,
        "payload_encoding": rec.payload_encoding.as_str(),
        (KEY_PAYLOAD_DIGEST_HEX): hex::encode(rec.payload_blake3_digest),
        (KEY_ATTESTATION_FOLD_HEX): hex::encode(rec.attestation_fold),
        "sovereign_class": rec.sovereign_class.as_str(),
        (COL_VERIFIER_KIND): rec.verifier_kind.map(VerifierKind::as_byte),
        (KEY_VERIFIER_MODEL_FAMILY): rec.verifier_model_family,
    })
}

/// Handle `memory_payload_get` (`CV-B2`), enforcing fail-closed owner access.
#[must_use]
pub fn handle_memory_payload_get(
    conn: &Connection,
    caller: &str,
    is_admin: bool,
    params: &MemoryPayloadGetParams,
) -> Value {
    if ai_memory_core::validate::RequestValidator::validate_id(&params.memory_id).is_err() {
        return closed_err(ERR_INVALID_MEMORY_ID, MSG_INVALID_MEMORY_ID);
    }
    if let Err(e) = check_owner_row(conn, &params.memory_id, caller, is_admin) {
        return e;
    }
    let Ok(loaded) = load_memory_payload(conn, &params.memory_id) else {
        return closed_err(ERR_STORAGE_INTEGRITY, MSG_STORAGE_INTEGRITY);
    };
    let Some((payload, rec)) = loaded else {
        return closed_err(ERR_MEMORY_NOT_FOUND, MSG_MEMORY_NOT_FOUND);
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
        (KEY_PAYLOAD_DIGEST_HEX): hex::encode(rec.payload_blake3_digest),
        (KEY_ATTESTATION_FOLD_HEX): hex::encode(rec.attestation_fold),
        "sovereign_class": rec.sovereign_class.as_str(),
        (COL_VERIFIER_KIND): rec.verifier_kind.map(VerifierKind::as_byte),
        (KEY_VERIFIER_MODEL_FAMILY): rec.verifier_model_family,
        "bytes_hex": rec.sidecar_bytes.as_deref().map(hex::encode),
        "json": json_val,
    })
}

/// Handle `skill_record_outcome` (`D7`), requiring an enrolled verifier pubkey
/// in `trust`, Ed25519 signature verification, and server-side
/// `model_attestations` lookup (`W3-S1/C1`, `W3-R2-C1`).
#[must_use]
pub fn handle_skill_record_outcome(
    conn: &Connection,
    params: &SkillRecordOutcomeParams,
    trust: &ServerV110TrustContext,
) -> Value {
    if ai_memory_core::validate::RequestValidator::validate_id(&params.skill_id).is_err() {
        return closed_err(ERR_INVALID_SKILL_ID, MSG_INVALID_SKILL_ID);
    }
    if params.outcome_id.trim().is_empty()
        || params.metric_ref.trim().is_empty()
        || params.model_generation.trim().is_empty()
        || params.created_at.trim().is_empty()
        || params.skill_version <= 0
        || params.suite_tag < 0
    {
        return closed_err(ERR_INVALID_OUTCOME_INPUT, MSG_INVALID_OUTCOME_INPUT);
    }
    let Ok(vk) = VerifierKind::from_byte(params.verifier_kind) else {
        return closed_err(ERR_INVALID_VERIFIER_KIND, MSG_INVALID_VERIFIER_KIND);
    };
    if params.signature_hex.trim().is_empty() {
        return closed_err(ERR_MISSING_SIGNATURE, MSG_MISSING_SIGNATURE);
    }
    let Ok(pubkey) = decode_hex_capped(&params.verifier_pubkey_hex, MAX_KEY_OR_SIG_BYTES) else {
        return closed_err("invalid_verifier_pubkey_hex", "invalid verifier_pubkey_hex");
    };
    if pubkey.is_empty() {
        return closed_err("empty_verifier_pubkey", "verifier_pubkey must be non-empty");
    }
    if !trust.is_verifier_enrolled(&pubkey) {
        return closed_err(ERR_UNENROLLED_VERIFIER, MSG_UNENROLLED_VERIFIER);
    }
    let Ok(sig) = decode_hex_capped(&params.signature_hex, MAX_KEY_OR_SIG_BYTES) else {
        return closed_err(ERR_INVALID_SIGNATURE, MSG_INVALID_SIGNATURE);
    };
    let (Ok(skill_version_u64), Ok(suite_tag_u64)) = (
        u64::try_from(params.skill_version),
        u64::try_from(params.suite_tag),
    ) else {
        return closed_err(ERR_INVALID_OUTCOME_INPUT, MSG_INVALID_OUTCOME_INPUT);
    };
    if verify_d7_outcome_signature(
        &params.skill_id,
        skill_version_u64,
        vk,
        params.pass,
        params.metric_ref.trim(),
        params.score_delta_fixed,
        params.model_generation.trim(),
        suite_tag_u64,
        params.created_at.trim(),
        &pubkey,
        &sig,
    )
    .is_err()
    {
        return closed_err(ERR_INVALID_SIGNATURE, MSG_INVALID_SIGNATURE);
    }
    let canonical_family = normalize_optional_model_family(params.model_family.as_deref());
    let family_attested = match canonical_family.as_deref() {
        Some(fam) => match model_attest::family_row_exists(conn, fam) {
            Ok(b) => b,
            Err(_) => return closed_err(ERR_OUTCOME_RECORD_FAILED, MSG_OUTCOME_RECORD_FAILED),
        },
        None => false,
    };
    let sample = SkillOutcomeSample {
        verifier_kind: vk,
        model_family: canonical_family,
        verifier_pubkey: pubkey,
        family_attested,
        pass: params.pass,
        score_delta_fixed: params.score_delta_fixed,
    };
    if record_skill_outcome_at(
        conn,
        params.outcome_id.trim(),
        &params.skill_id,
        params.skill_version,
        &sample,
        params.metric_ref.trim(),
        params.model_generation.trim(),
        params.suite_tag,
        Some(&sig),
        Some(params.created_at.trim()),
    )
    .is_err()
    {
        return closed_err(ERR_OUTCOME_RECORD_FAILED, MSG_OUTCOME_RECORD_FAILED);
    }
    json!({
        "ok": true,
        (KEY_OUTCOME_ID): params.outcome_id.trim(),
        "skill_id": params.skill_id,
        (KEY_SKILL_VERSION): skill_version_u64,
        (COL_VERIFIER_KIND): vk.as_byte(),
        (KEY_FAMILY_ATTESTED): family_attested,
        "pass": params.pass,
        (KEY_SCORE_DELTA_FIXED): params.score_delta_fixed,
    })
}

/// Handle `skill_rollback_v3` (`CV-B6`), sourcing posture, clock, cooldown, and
/// clamp strictly from `trust` (`W3-S1/C1`).
#[must_use]
pub fn handle_skill_rollback_v3(
    conn: &Connection,
    params: &SkillRollbackV3Params,
    trust: &ServerV110TrustContext,
) -> Value {
    if ai_memory_core::validate::RequestValidator::validate_id(&params.skill_id).is_err() {
        return closed_err(ERR_INVALID_SKILL_ID, MSG_INVALID_SKILL_ID);
    }
    let ns = params.namespace.trim();
    let name = params.name.trim();
    if ns.is_empty() || name.is_empty() {
        return closed_err(ERR_INVALID_SKILL_TARGET, MSG_INVALID_SKILL_TARGET);
    }
    match skill_matches_lineage(conn, &params.skill_id, ns, name) {
        Ok(true) => {}
        Ok(false) => return closed_err(ERR_SKILL_MISMATCH, MSG_SKILL_MISMATCH),
        Err(_) => return closed_err(ERR_ROLLBACK_STORAGE, MSG_ROLLBACK_STORAGE),
    }
    let Ok(out) = append_skill_rollback_v3(
        conn,
        ns,
        name,
        trust.quorum_profile(),
        server_now_epoch_secs(),
        trust.cooldown_secs,
        trust.clamp_abs_fixed,
    ) else {
        return closed_err(ERR_ROLLBACK_STORAGE, MSG_ROLLBACK_STORAGE);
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
            (KEY_NEW_SKILL_ID): new_skill_id,
            (KEY_ROLLBACK_OF): rollback_of,
            (KEY_PRIOR_HEAD_ID): prior_head_id,
            (KEY_INDEPENDENT_COUNT): independent_count,
            (KEY_NEGATIVE_COUNT): negative_count,
            (KEY_NET_DELTA_FIXED): net_delta_fixed,
            (KEY_QUARANTINED_UNTIL): quarantine_until_epoch_secs,
        }),
        SkillRollbackPersistence::Refused(RollbackDecision::ProtectedConstitutional) => {
            closed_err(ERR_PROTECTED_CONSTITUTIONAL, MSG_PROTECTED_CONSTITUTIONAL)
        }
        SkillRollbackPersistence::Refused(RollbackDecision::InCooldown {
            quarantined_until_epoch_secs,
        }) => json!({
            "ok": false,
            "code": ERR_IN_COOLDOWN,
            (KEY_QUARANTINED_UNTIL): quarantined_until_epoch_secs,
        }),
        SkillRollbackPersistence::Refused(RollbackDecision::NoRollbackTarget) => {
            closed_err(ERR_NO_ROLLBACK_TARGET, "no rollback target available")
        }
        SkillRollbackPersistence::Refused(RollbackDecision::InsufficientIndependentEvidence {
            independent_count,
            required,
        }) => json!({
            "ok": false,
            "code": ERR_INSUFFICIENT_EVIDENCE,
            (KEY_INDEPENDENT_COUNT): independent_count,
            "required": required,
        }),
        SkillRollbackPersistence::Refused(RollbackDecision::NotMajorityNegative {
            negative_count,
            independent_count,
        }) => json!({
            "ok": false,
            "code": ERR_NOT_MAJORITY_NEGATIVE,
            (KEY_NEGATIVE_COUNT): negative_count,
            (KEY_INDEPENDENT_COUNT): independent_count,
        }),
        SkillRollbackPersistence::Refused(RollbackDecision::EligibleForwardAppend { .. }) => {
            closed_err(ERR_UNEXPECTED_ROLLBACK, MSG_UNEXPECTED_ROLLBACK)
        }
    }
}

/// Handle `sovereign_d11_verify` (`D11`), sourcing enrolled operators and wall
/// clock strictly from `trust` (`W3-S1/C1`).
#[must_use]
pub fn handle_sovereign_d11_verify(
    params: &SovereignD11VerifyParams,
    trust: &ServerV110TrustContext,
) -> Value {
    let Ok(max_class) = ClassificationLevel::from_str_canonical(&params.max_data_class) else {
        return closed_err(ERR_INVALID_MAX_CLASS, MSG_INVALID_MAX_CLASS);
    };
    let (Ok(op1_pk), Ok(op1_sig), Ok(op2_pk), Ok(op2_sig)) = (
        decode_hex_capped(&params.op1.pubkey_hex, MAX_KEY_OR_SIG_BYTES),
        decode_hex_capped(&params.op1.signature_hex, MAX_KEY_OR_SIG_BYTES),
        decode_hex_capped(&params.op2.pubkey_hex, MAX_KEY_OR_SIG_BYTES),
        decode_hex_capped(&params.op2.signature_hex, MAX_KEY_OR_SIG_BYTES),
    ) else {
        return closed_err(
            ERR_INVALID_BYTES_HEX,
            "operator keys/signatures must be bounded hex",
        );
    };
    let enrolled: Vec<EnrolledOperator<'_>> = trust
        .enrolled_operators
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
    if let Err(e) =
        verify_cross_org_agreement_v1(&rec, &s1, &s2, &enrolled, server_now_epoch_secs())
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

/// Handle `sovereign_d12_verify` (`D12`), sourcing enrolled peer pubkey, suite,
/// and expected cold Merkle root strictly from `trust` (`W3-S1/C1`).
#[must_use]
pub fn handle_sovereign_d12_verify(
    params: &SovereignD12VerifyParams,
    trust: &ServerV110TrustContext,
) -> Value {
    let Some((suite, peer_pk)) = trust.enrolled_peers.get(params.peer_id.trim()) else {
        return closed_err(ERR_UNENROLLED_PEER, MSG_UNENROLLED_PEER);
    };
    let Some(expected_root) = trust.expected_merkle_roots.get(params.outbox_id.trim()) else {
        return closed_err(ERR_MISSING_EXPECTED_ROOT, MSG_MISSING_EXPECTED_ROOT);
    };
    let Ok(cold_root) = decode_hex_capped(&params.cold_merkle_root_hex, ERASE_MERKLE_ROOT_LEN)
    else {
        return closed_err(
            ERR_INVALID_BYTES_HEX,
            "cold_merkle_root_hex must be bounded hex",
        );
    };
    let Ok(sig) = decode_hex_capped(&params.signature_hex, MAX_KEY_OR_SIG_BYTES) else {
        return closed_err(
            ERR_INVALID_SIGNATURE_HEX,
            "signature_hex must be bounded hex",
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
    match verify_and_classify_d12_receipt(*suite, peer_pk, &receipt, expected_root, &sig) {
        D12ReceiptDisposition::Verified {
            audit_event_type,
            receipt_id,
            outbox_id,
            peer_id,
        } => json!({
            "ok": true,
            "status": "verified",
            (KEY_AUDIT_EVENT_TYPE): audit_event_type,
            (KEY_RECEIPT_ID): receipt_id,
            "outbox_id": outbox_id,
            "peer_id": peer_id,
        }),
        D12ReceiptDisposition::PendingUnresolved {
            reason_tag,
            outbox_id,
        } => json!({
            "ok": false,
            "status": KEY_PENDING_UNRESOLVED,
            (KEY_REASON_TAG): reason_tag,
            "outbox_id": outbox_id,
        }),
    }
}
