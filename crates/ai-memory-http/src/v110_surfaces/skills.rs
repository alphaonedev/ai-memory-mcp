// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `D7` skill outcome & `CV-B6` forward-only rollback HTTP handlers.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rusqlite::Connection;
use serde_json::{Value, json};

use ai_memory_core::models::verifier_kind::{VerifierKind, normalize_optional_model_family};
use ai_memory_sal::sal_v110::{
    COL_VERIFIER_KIND, ERR_ADMIN_REQUIRED, ERR_INVALID_OUTCOME_INPUT, ERR_INVALID_SIGNATURE,
    ERR_INVALID_SKILL_ID, ERR_INVALID_SKILL_TARGET, ERR_INVALID_VERIFIER_KIND,
    ERR_MISSING_SIGNATURE, ERR_OUTCOME_RECORD_FAILED, ERR_ROLLBACK_STORAGE, ERR_SKILL_MISMATCH,
    ERR_UNENROLLED_VERIFIER, KEY_FAMILY_ATTESTED, KEY_OUTCOME_ID, KEY_SKILL_VERSION,
    MAX_KEY_OR_SIG_BYTES, MSG_ADMIN_REQUIRED, MSG_INVALID_OUTCOME_INPUT, MSG_INVALID_SIGNATURE,
    MSG_INVALID_SKILL_ID, MSG_INVALID_SKILL_TARGET, MSG_INVALID_VERIFIER_KIND,
    MSG_MISSING_SIGNATURE, MSG_OUTCOME_RECORD_FAILED, MSG_ROLLBACK_STORAGE, MSG_SKILL_MISMATCH,
    MSG_UNENROLLED_VERIFIER, ServerV110TrustContext, SkillOutcomeSample, decode_hex_capped,
    server_now_epoch_secs, verify_d7_outcome_signature,
};
use ai_memory_store_sqlite::storage::cv_b2_b5_b6::{
    append_skill_rollback_v3, record_skill_outcome_at, skill_matches_lineage,
};
use ai_memory_store_sqlite::storage::model_attest;

use super::{
    AppState, HttpV110Err, IdentityHeaders, JsonOrBadRequest, SkillOutcomeHttpRequest,
    SkillRollbackHttpRequest, err_resp, map_rollback_persistence, map_sqlite_write_err,
    resolve_authenticated_caller, server_trust_context_from_app,
};

struct ValidatedOutcome {
    vk: VerifierKind,
    pubkey: Vec<u8>,
    sig: Vec<u8>,
    canonical_family: Option<String>,
    skill_version_u64: u64,
    suite_tag_u64: u64,
}

fn validate_and_verify_outcome(
    skill_id: &str,
    req: &SkillOutcomeHttpRequest,
    trust: &ServerV110TrustContext,
) -> Result<ValidatedOutcome, HttpV110Err> {
    if crate::validate::RequestValidator::validate_id(skill_id).is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            ERR_INVALID_SKILL_ID,
            MSG_INVALID_SKILL_ID,
        ));
    }
    if req.outcome_id.trim().is_empty()
        || req.metric_ref.trim().is_empty()
        || req.model_generation.trim().is_empty()
        || req.created_at.trim().is_empty()
        || req.skill_version <= 0
        || req.suite_tag < 0
    {
        return Err((
            StatusCode::BAD_REQUEST,
            ERR_INVALID_OUTCOME_INPUT,
            MSG_INVALID_OUTCOME_INPUT,
        ));
    }
    let vk = VerifierKind::from_byte(req.verifier_kind).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            ERR_INVALID_VERIFIER_KIND,
            MSG_INVALID_VERIFIER_KIND,
        )
    })?;
    if req.signature_hex.trim().is_empty() {
        return Err((
            StatusCode::FORBIDDEN,
            ERR_MISSING_SIGNATURE,
            MSG_MISSING_SIGNATURE,
        ));
    }
    let pubkey =
        decode_hex_capped(&req.verifier_pubkey_hex, MAX_KEY_OR_SIG_BYTES).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "invalid_verifier_pubkey_hex",
                "verifier_pubkey_hex must be valid bounded hex",
            )
        })?;
    if pubkey.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "empty_verifier_pubkey",
            "verifier_pubkey_hex must be non-empty",
        ));
    }
    if !trust.is_verifier_enrolled(&pubkey) {
        return Err((
            StatusCode::FORBIDDEN,
            ERR_UNENROLLED_VERIFIER,
            MSG_UNENROLLED_VERIFIER,
        ));
    }
    let sig = decode_hex_capped(&req.signature_hex, MAX_KEY_OR_SIG_BYTES).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            ERR_INVALID_SIGNATURE,
            MSG_INVALID_SIGNATURE,
        )
    })?;
    let skill_version_u64 = u64::try_from(req.skill_version).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            ERR_INVALID_OUTCOME_INPUT,
            MSG_INVALID_OUTCOME_INPUT,
        )
    })?;
    let suite_tag_u64 = u64::try_from(req.suite_tag).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            ERR_INVALID_OUTCOME_INPUT,
            MSG_INVALID_OUTCOME_INPUT,
        )
    })?;
    verify_d7_outcome_signature(
        skill_id,
        skill_version_u64,
        vk,
        req.pass,
        req.metric_ref.trim(),
        req.score_delta_fixed,
        req.model_generation.trim(),
        suite_tag_u64,
        req.created_at.trim(),
        &pubkey,
        &sig,
    )
    .map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            ERR_INVALID_SIGNATURE,
            MSG_INVALID_SIGNATURE,
        )
    })?;
    let canonical_family = normalize_optional_model_family(req.model_family.as_deref());
    Ok(ValidatedOutcome {
        vk,
        pubkey,
        sig,
        canonical_family,
        skill_version_u64,
        suite_tag_u64,
    })
}

/// Core SQLite helper for `POST /api/v1/skills/{id}/outcomes` (`D7`).
///
/// Requires `verifier_pubkey_hex` to be enrolled in `trust`, verifies the `D7`
/// Ed25519 signature, and looks up `model_attestations` server-side
/// (`W3-S1/C1`, `W3-R2-C1`).
///
/// # Errors
/// Returns closed-vocabulary `(StatusCode, code, message)`.
pub fn record_outcome_sqlite(
    conn: &Connection,
    skill_id: &str,
    req: &SkillOutcomeHttpRequest,
    trust: &ServerV110TrustContext,
) -> Result<Value, HttpV110Err> {
    let v = validate_and_verify_outcome(skill_id, req, trust)?;
    let family_attested = match v.canonical_family.as_deref() {
        Some(fam) => model_attest::family_row_exists(conn, fam).map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                ERR_OUTCOME_RECORD_FAILED,
                MSG_OUTCOME_RECORD_FAILED,
            )
        })?,
        None => false,
    };
    let sample = SkillOutcomeSample {
        verifier_kind: v.vk,
        model_family: v.canonical_family,
        verifier_pubkey: v.pubkey,
        family_attested,
        pass: req.pass,
        score_delta_fixed: req.score_delta_fixed,
    };
    record_skill_outcome_at(
        conn,
        req.outcome_id.trim(),
        skill_id,
        req.skill_version,
        &sample,
        req.metric_ref.trim(),
        req.model_generation.trim(),
        req.suite_tag,
        Some(&v.sig),
        Some(req.created_at.trim()),
    )
    .map_err(|e| {
        map_sqlite_write_err(
            &e,
            StatusCode::CONFLICT,
            ERR_OUTCOME_RECORD_FAILED,
            MSG_OUTCOME_RECORD_FAILED,
        )
    })?;
    Ok(json!({
        (KEY_OUTCOME_ID): req.outcome_id.trim(),
        "skill_id": skill_id,
        (KEY_SKILL_VERSION): v.skill_version_u64,
        (COL_VERIFIER_KIND): v.vk.as_byte(),
        (KEY_FAMILY_ATTESTED): family_attested,
        "suite_tag": v.suite_tag_u64,
        "pass": req.pass,
        "score_delta_fixed": req.score_delta_fixed,
    }))
}

/// Core SQLite helper for `POST /api/v1/skills/{id}/rollback` (`CV-B6`).
///
/// Binds `skill_id` to `(namespace, name)` lineage and derives posture, clock,
/// cooldown, and delta clamp strictly from `trust` (`W3-S1/C1`).
///
/// # Errors
/// Returns closed-vocabulary `(StatusCode, code, message)`.
pub fn rollback_skill_sqlite(
    conn: &Connection,
    skill_id: &str,
    req: &SkillRollbackHttpRequest,
    trust: &ServerV110TrustContext,
) -> Result<(StatusCode, Value), HttpV110Err> {
    if crate::validate::RequestValidator::validate_id(skill_id).is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            ERR_INVALID_SKILL_ID,
            MSG_INVALID_SKILL_ID,
        ));
    }
    let ns = req.namespace.trim();
    let name = req.name.trim();
    if ns.is_empty() || name.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            ERR_INVALID_SKILL_TARGET,
            MSG_INVALID_SKILL_TARGET,
        ));
    }
    let matched = skill_matches_lineage(conn, skill_id, ns, name).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_ROLLBACK_STORAGE,
            MSG_ROLLBACK_STORAGE,
        )
    })?;
    if !matched {
        return Err((
            StatusCode::NOT_FOUND,
            ERR_SKILL_MISMATCH,
            MSG_SKILL_MISMATCH,
        ));
    }
    let out = append_skill_rollback_v3(
        conn,
        ns,
        name,
        trust.quorum_profile(),
        server_now_epoch_secs(),
        trust.cooldown_secs,
        trust.clamp_abs_fixed,
    )
    .map_err(|e| {
        map_sqlite_write_err(
            &e,
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_ROLLBACK_STORAGE,
            MSG_ROLLBACK_STORAGE,
        )
    })?;
    map_rollback_persistence(out)
}

/// `POST /api/v1/skills/{id}/outcomes` (`D7`).
pub async fn record_skill_outcome_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    JsonOrBadRequest(body): JsonOrBadRequest<SkillOutcomeHttpRequest>,
) -> Response {
    if let Err(resp) = resolve_authenticated_caller(&app, &headers) {
        return resp;
    }
    let trust = server_trust_context_from_app(&app);

    if app.storage_backend == super::super::StorageBackend::Postgres {
        #[cfg(feature = "sal-postgres")]
        {
            let v = match validate_and_verify_outcome(&id, &body, &trust) {
                Ok(val) => val,
                Err((s, c, m)) => return err_resp(s, c, m),
            };
            let Some(pg) = app
                .store
                .as_any()
                .downcast_ref::<crate::store::postgres::PostgresStore>()
            else {
                return err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ERR_OUTCOME_RECORD_FAILED,
                    MSG_OUTCOME_RECORD_FAILED,
                );
            };
            let family_attested = match v.canonical_family.as_deref() {
                Some(fam) => match pg.model_family_is_attested(fam).await {
                    Ok(b) => b,
                    Err(_) => {
                        return err_resp(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            ERR_OUTCOME_RECORD_FAILED,
                            MSG_OUTCOME_RECORD_FAILED,
                        );
                    }
                },
                None => false,
            };
            let sample = SkillOutcomeSample {
                verifier_kind: v.vk,
                model_family: v.canonical_family,
                verifier_pubkey: v.pubkey,
                family_attested,
                pass: body.pass,
                score_delta_fixed: body.score_delta_fixed,
            };
            return match pg
                .record_skill_outcome_at(
                    body.outcome_id.trim(),
                    &id,
                    body.skill_version,
                    &sample,
                    body.metric_ref.trim(),
                    body.model_generation.trim(),
                    body.suite_tag,
                    Some(&v.sig),
                    Some(body.created_at.trim()),
                )
                .await
            {
                Ok(()) => (
                    StatusCode::CREATED,
                    Json(json!({
                        (KEY_OUTCOME_ID): body.outcome_id.trim(),
                        "skill_id": id,
                        (KEY_SKILL_VERSION): v.skill_version_u64,
                        (COL_VERIFIER_KIND): v.vk.as_byte(),
                        (KEY_FAMILY_ATTESTED): family_attested,
                        "suite_tag": v.suite_tag_u64,
                        "pass": body.pass,
                        "score_delta_fixed": body.score_delta_fixed,
                    })),
                )
                    .into_response(),
                Err(e) => {
                    let (s, c, m) = super::map_pg_write_err(
                        &e,
                        StatusCode::CONFLICT,
                        ERR_OUTCOME_RECORD_FAILED,
                        MSG_OUTCOME_RECORD_FAILED,
                    );
                    err_resp(s, c, m)
                }
            };
        }
        #[cfg(not(feature = "sal-postgres"))]
        {
            return err_resp(
                StatusCode::NOT_IMPLEMENTED,
                ERR_OUTCOME_RECORD_FAILED,
                ai_memory_sal::sal_v110::MSG_PG_FEATURE_DISABLED,
            );
        }
    }

    let db = std::sync::Arc::clone(&app.db);
    let res = tokio::task::spawn_blocking(move || {
        let guard = db.blocking_lock();
        record_outcome_sqlite(&guard.0, &id, &body, &trust)
    })
    .await;
    match res {
        Ok(Ok(val)) => (StatusCode::CREATED, Json(val)).into_response(),
        Ok(Err((s, c, m))) => err_resp(s, c, m),
        Err(_) => err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_OUTCOME_RECORD_FAILED,
            MSG_OUTCOME_RECORD_FAILED,
        ),
    }
}

/// `POST /api/v1/skills/{id}/rollback` (`CV-B6`, admin/operator only per `W3-R2-C1`).
pub async fn rollback_skill_v3_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    JsonOrBadRequest(body): JsonOrBadRequest<SkillRollbackHttpRequest>,
) -> Response {
    let (_caller, is_admin) = match resolve_authenticated_caller(&app, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if !is_admin {
        return err_resp(
            StatusCode::FORBIDDEN,
            ERR_ADMIN_REQUIRED,
            MSG_ADMIN_REQUIRED,
        );
    }
    let trust = server_trust_context_from_app(&app);

    if app.storage_backend == super::super::StorageBackend::Postgres {
        #[cfg(feature = "sal-postgres")]
        {
            if crate::validate::RequestValidator::validate_id(&id).is_err() {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    ERR_INVALID_SKILL_ID,
                    MSG_INVALID_SKILL_ID,
                );
            }
            let ns = body.namespace.trim();
            let name = body.name.trim();
            if ns.is_empty() || name.is_empty() {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    ERR_INVALID_SKILL_TARGET,
                    MSG_INVALID_SKILL_TARGET,
                );
            }
            let Some(pg) = app
                .store
                .as_any()
                .downcast_ref::<crate::store::postgres::PostgresStore>()
            else {
                return err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ERR_ROLLBACK_STORAGE,
                    MSG_ROLLBACK_STORAGE,
                );
            };
            match pg.skill_matches_lineage(&id, ns, name).await {
                Ok(true) => {}
                Ok(false) => {
                    return err_resp(
                        StatusCode::NOT_FOUND,
                        ERR_SKILL_MISMATCH,
                        MSG_SKILL_MISMATCH,
                    );
                }
                Err(_) => {
                    return err_resp(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        ERR_ROLLBACK_STORAGE,
                        MSG_ROLLBACK_STORAGE,
                    );
                }
            }
            return match pg
                .append_skill_rollback_v3(
                    ns,
                    name,
                    trust.quorum_profile(),
                    server_now_epoch_secs(),
                    trust.cooldown_secs,
                    trust.clamp_abs_fixed,
                )
                .await
            {
                Ok(out) => match map_rollback_persistence(out) {
                    Ok((st, val)) => (st, Json(val)).into_response(),
                    Err((s, c, m)) => err_resp(s, c, m),
                },
                Err(e) => {
                    let (s, c, m) = super::map_pg_write_err(
                        &e,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        ERR_ROLLBACK_STORAGE,
                        MSG_ROLLBACK_STORAGE,
                    );
                    err_resp(s, c, m)
                }
            };
        }
        #[cfg(not(feature = "sal-postgres"))]
        {
            return err_resp(
                StatusCode::NOT_IMPLEMENTED,
                ERR_ROLLBACK_STORAGE,
                ai_memory_sal::sal_v110::MSG_PG_FEATURE_DISABLED,
            );
        }
    }

    let db = std::sync::Arc::clone(&app.db);
    let res = tokio::task::spawn_blocking(move || {
        let guard = db.blocking_lock();
        rollback_skill_sqlite(&guard.0, &id, &body, &trust)
    })
    .await;
    match res {
        Ok(Ok((st, val))) => (st, Json(val)).into_response(),
        Ok(Err((s, c, m))) => err_resp(s, c, m),
        Err(_) => err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_ROLLBACK_STORAGE,
            MSG_ROLLBACK_STORAGE,
        ),
    }
}
