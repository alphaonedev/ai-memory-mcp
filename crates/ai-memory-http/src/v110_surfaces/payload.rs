// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `CV-B2` HTTP payload handlers (`POST`/`GET /api/v1/memories/{id}/payload`).

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rusqlite::Connection;

use ai_memory_core::models::payload_encoding::{MemoryPayload, PayloadEncoding};
use ai_memory_core::models::sovereign_class::ClassificationLevel;
use ai_memory_core::models::verifier_kind::VerifierKind;
use ai_memory_sal::sal_v110::{
    ERR_FORBIDDEN_OWNER, ERR_FROZEN_FORENSIC_ROW, ERR_INVALID_CBOR, ERR_INVALID_ENCODING,
    ERR_INVALID_MEMORY_ID, ERR_INVALID_SOVEREIGN_CLASS, ERR_INVALID_VERIFIER_KIND,
    ERR_MEMORY_NOT_FOUND, ERR_MISSING_BYTES_HEX, ERR_MISSING_JSON, ERR_MISSING_TEXT,
    ERR_PAYLOAD_STORE_REFUSED, ERR_PAYLOAD_TOO_LARGE, ERR_STORAGE_INTEGRITY,
    MAX_V110_PAYLOAD_BYTES, MSG_FORBIDDEN_OWNER, MSG_FROZEN_FORENSIC_ROW, MSG_INVALID_BYTES_HEX,
    MSG_INVALID_CBOR, MSG_INVALID_ENCODING, MSG_INVALID_MEMORY_ID, MSG_INVALID_SOVEREIGN_CLASS,
    MSG_INVALID_VERIFIER_KIND, MSG_MEMORY_NOT_FOUND, MSG_MISSING_BYTES_HEX,
    MSG_PAYLOAD_STORE_REFUSED, MSG_PAYLOAD_TOO_LARGE, MSG_STORAGE_INTEGRITY,
    check_memory_owner_access, check_payload_byte_cap, decode_hex_capped,
    is_frozen_forensic_lifecycle, validate_structured_cbor,
};
use ai_memory_store_sqlite::storage::cv_b2_b5_b6::{
    load_memory_payload, memory_lifecycle_state, memory_owner_agent_id, store_memory_payload,
};

use super::{
    AppState, HttpV110Err, IdentityHeaders, JsonOrBadRequest, MemoryPayloadHttpResponse,
    MemoryPayloadPutRequest, err_resp, map_payload_response, map_sqlite_write_err,
    resolve_authenticated_caller,
};

fn decode_payload_request(req: &MemoryPayloadPutRequest) -> Result<MemoryPayload, HttpV110Err> {
    let enc = PayloadEncoding::from_str_strict(&req.encoding).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            ERR_INVALID_ENCODING,
            MSG_INVALID_ENCODING,
        )
    })?;
    match enc {
        PayloadEncoding::Utf8Text => {
            let text = req.text.clone().ok_or((
                StatusCode::BAD_REQUEST,
                ERR_MISSING_TEXT,
                "missing text payload",
            ))?;
            check_payload_byte_cap(text.len()).map_err(|_| {
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    ERR_PAYLOAD_TOO_LARGE,
                    MSG_PAYLOAD_TOO_LARGE,
                )
            })?;
            Ok(MemoryPayload::Text(text))
        }
        PayloadEncoding::TypedJson => {
            let val = req.json.clone().ok_or((
                StatusCode::BAD_REQUEST,
                ERR_MISSING_JSON,
                "missing json payload",
            ))?;
            let encoded = serde_json::to_vec(&val).map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    ERR_INVALID_ENCODING,
                    MSG_INVALID_ENCODING,
                )
            })?;
            check_payload_byte_cap(encoded.len()).map_err(|_| {
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    ERR_PAYLOAD_TOO_LARGE,
                    MSG_PAYLOAD_TOO_LARGE,
                )
            })?;
            Ok(MemoryPayload::TypedJson(val))
        }
        PayloadEncoding::StructuredCbor => {
            let h = req.bytes_hex.as_deref().ok_or((
                StatusCode::BAD_REQUEST,
                ERR_MISSING_BYTES_HEX,
                MSG_MISSING_BYTES_HEX,
            ))?;
            let bytes = decode_hex_capped(h, MAX_V110_PAYLOAD_BYTES).map_err(|code| {
                let status = if code == ERR_PAYLOAD_TOO_LARGE {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    StatusCode::BAD_REQUEST
                };
                let msg = if code == ERR_PAYLOAD_TOO_LARGE {
                    MSG_PAYLOAD_TOO_LARGE
                } else {
                    MSG_INVALID_BYTES_HEX
                };
                (status, code, msg)
            })?;
            validate_structured_cbor(&bytes)
                .map_err(|_| (StatusCode::BAD_REQUEST, ERR_INVALID_CBOR, MSG_INVALID_CBOR))?;
            Ok(MemoryPayload::StructuredCbor(bytes))
        }
        PayloadEncoding::BinaryBlob => {
            let h = req.bytes_hex.as_deref().ok_or((
                StatusCode::BAD_REQUEST,
                ERR_MISSING_BYTES_HEX,
                MSG_MISSING_BYTES_HEX,
            ))?;
            let bytes = decode_hex_capped(h, MAX_V110_PAYLOAD_BYTES).map_err(|code| {
                let status = if code == ERR_PAYLOAD_TOO_LARGE {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    StatusCode::BAD_REQUEST
                };
                let msg = if code == ERR_PAYLOAD_TOO_LARGE {
                    MSG_PAYLOAD_TOO_LARGE
                } else {
                    MSG_INVALID_BYTES_HEX
                };
                (status, code, msg)
            })?;
            Ok(MemoryPayload::BinaryBlob(bytes))
        }
        PayloadEncoding::ArrowIpc
        | PayloadEncoding::FlatbufTensor
        | PayloadEncoding::RawF32Le
        | PayloadEncoding::RawF16Le
        | PayloadEncoding::RawBf16Le
        | PayloadEncoding::RawF8E4m3
        | PayloadEncoding::RawI8Quant
        | PayloadEncoding::RawBitPacked => {
            let h = req.bytes_hex.as_deref().ok_or((
                StatusCode::BAD_REQUEST,
                ERR_MISSING_BYTES_HEX,
                MSG_MISSING_BYTES_HEX,
            ))?;
            let bytes = decode_hex_capped(h, MAX_V110_PAYLOAD_BYTES).map_err(|code| {
                let status = if code == ERR_PAYLOAD_TOO_LARGE {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    StatusCode::BAD_REQUEST
                };
                let msg = if code == ERR_PAYLOAD_TOO_LARGE {
                    MSG_PAYLOAD_TOO_LARGE
                } else {
                    MSG_INVALID_BYTES_HEX
                };
                (status, code, msg)
            })?;
            MemoryPayload::from_tensor_bytes(enc, bytes).map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    ERR_INVALID_ENCODING,
                    "tensor payload bytes failed alignment or framing validation",
                )
            })
        }
    }
}

fn validate_put_inputs(
    memory_id: &str,
    req: &MemoryPayloadPutRequest,
) -> Result<(MemoryPayload, ClassificationLevel, Option<VerifierKind>), HttpV110Err> {
    if crate::validate::RequestValidator::validate_id(memory_id).is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            ERR_INVALID_MEMORY_ID,
            MSG_INVALID_MEMORY_ID,
        ));
    }
    let payload = decode_payload_request(req)?;
    let class = ClassificationLevel::from_str_canonical(&req.sovereign_class).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            ERR_INVALID_SOVEREIGN_CLASS,
            MSG_INVALID_SOVEREIGN_CLASS,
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
    Ok((payload, class, vk))
}

fn enforce_owner_row(
    owner_lookup: Option<Option<String>>,
    caller: &str,
    is_admin: bool,
) -> Result<(), HttpV110Err> {
    let Some(owner) = owner_lookup else {
        return Err((
            StatusCode::NOT_FOUND,
            ERR_MEMORY_NOT_FOUND,
            MSG_MEMORY_NOT_FOUND,
        ));
    };
    check_memory_owner_access(owner.as_deref(), caller, is_admin).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            ERR_FORBIDDEN_OWNER,
            MSG_FORBIDDEN_OWNER,
        )
    })
}

/// Core SQLite helper for `POST /api/v1/memories/{id}/payload` (`CV-B2`).
///
/// # Errors
/// Returns closed-vocabulary `(StatusCode, code, message)`.
pub fn store_payload_sqlite(
    conn: &Connection,
    memory_id: &str,
    caller: &str,
    is_admin: bool,
    req: &MemoryPayloadPutRequest,
) -> Result<MemoryPayloadHttpResponse, HttpV110Err> {
    let (payload, class, vk) = validate_put_inputs(memory_id, req)?;
    let owner_lookup = memory_owner_agent_id(conn, memory_id).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_STORAGE_INTEGRITY,
            MSG_STORAGE_INTEGRITY,
        )
    })?;
    enforce_owner_row(owner_lookup, caller, is_admin)?;
    let lifecycle = memory_lifecycle_state(conn, memory_id).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_STORAGE_INTEGRITY,
            MSG_STORAGE_INTEGRITY,
        )
    })?;
    if lifecycle
        .as_deref()
        .is_some_and(is_frozen_forensic_lifecycle)
    {
        return Err((
            StatusCode::CONFLICT,
            ERR_FROZEN_FORENSIC_ROW,
            MSG_FROZEN_FORENSIC_ROW,
        ));
    }
    let rec = store_memory_payload(
        conn,
        memory_id,
        &payload,
        class,
        vk,
        req.verifier_model_family.as_deref(),
    )
    .map_err(|e| {
        map_sqlite_write_err(
            &e,
            StatusCode::CONFLICT,
            ERR_PAYLOAD_STORE_REFUSED,
            MSG_PAYLOAD_STORE_REFUSED,
        )
    })?;
    Ok(map_payload_response(rec, payload))
}

/// Core SQLite helper for `GET /api/v1/memories/{id}/payload` (`CV-B2`).
///
/// # Errors
/// Returns closed-vocabulary `(StatusCode, code, message)`.
pub fn load_payload_sqlite(
    conn: &Connection,
    memory_id: &str,
    caller: &str,
    is_admin: bool,
) -> Result<MemoryPayloadHttpResponse, HttpV110Err> {
    if crate::validate::RequestValidator::validate_id(memory_id).is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            ERR_INVALID_MEMORY_ID,
            MSG_INVALID_MEMORY_ID,
        ));
    }
    let owner_lookup = memory_owner_agent_id(conn, memory_id).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_STORAGE_INTEGRITY,
            MSG_STORAGE_INTEGRITY,
        )
    })?;
    enforce_owner_row(owner_lookup, caller, is_admin)?;
    let loaded = load_memory_payload(conn, memory_id).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_STORAGE_INTEGRITY,
            MSG_STORAGE_INTEGRITY,
        )
    })?;
    let Some((payload, rec)) = loaded else {
        return Err((
            StatusCode::NOT_FOUND,
            ERR_MEMORY_NOT_FOUND,
            MSG_MEMORY_NOT_FOUND,
        ));
    };
    Ok(map_payload_response(rec, payload))
}

/// `POST /api/v1/memories/{id}/payload` (`CV-B2`).
pub async fn store_memory_payload_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
    JsonOrBadRequest(body): JsonOrBadRequest<MemoryPayloadPutRequest>,
) -> Response {
    let (caller, is_admin) = match resolve_authenticated_caller(&app, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    if app.storage_backend == super::super::StorageBackend::Postgres {
        #[cfg(feature = "sal-postgres")]
        {
            let (payload, class, vk) = match validate_put_inputs(&id, &body) {
                Ok(v) => v,
                Err((s, c, m)) => return err_resp(s, c, m),
            };
            let Some(pg) = app
                .store
                .as_any()
                .downcast_ref::<crate::store::postgres::PostgresStore>()
            else {
                return err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ERR_STORAGE_INTEGRITY,
                    MSG_STORAGE_INTEGRITY,
                );
            };
            let owner = match pg.memory_owner_agent_id(&id).await {
                Ok(o) => o,
                Err(_) => {
                    return err_resp(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        ERR_STORAGE_INTEGRITY,
                        MSG_STORAGE_INTEGRITY,
                    );
                }
            };
            if let Err((s, c, m)) = enforce_owner_row(owner, &caller, is_admin) {
                return err_resp(s, c, m);
            }
            let lifecycle = match pg.memory_lifecycle_state(&id).await {
                Ok(l) => l,
                Err(_) => {
                    return err_resp(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        ERR_STORAGE_INTEGRITY,
                        MSG_STORAGE_INTEGRITY,
                    );
                }
            };
            if lifecycle
                .as_deref()
                .is_some_and(is_frozen_forensic_lifecycle)
            {
                return err_resp(
                    StatusCode::CONFLICT,
                    ERR_FROZEN_FORENSIC_ROW,
                    MSG_FROZEN_FORENSIC_ROW,
                );
            }
            return match pg
                .store_memory_payload(
                    &id,
                    &payload,
                    class,
                    vk,
                    body.verifier_model_family.as_deref(),
                )
                .await
            {
                Ok(rec) => {
                    (StatusCode::OK, Json(map_payload_response(rec, payload))).into_response()
                }
                Err(e) => {
                    let (s, c, m) = super::map_pg_write_err(
                        &e,
                        StatusCode::CONFLICT,
                        ERR_PAYLOAD_STORE_REFUSED,
                        MSG_PAYLOAD_STORE_REFUSED,
                    );
                    err_resp(s, c, m)
                }
            };
        }
        #[cfg(not(feature = "sal-postgres"))]
        {
            return err_resp(
                StatusCode::NOT_IMPLEMENTED,
                ai_memory_sal::sal_v110::ERR_UNSUPPORTED_ENCODING,
                ai_memory_sal::sal_v110::MSG_PG_FEATURE_DISABLED,
            );
        }
    }

    let db = std::sync::Arc::clone(&app.db);
    let res = tokio::task::spawn_blocking(move || {
        let guard = db.blocking_lock();
        store_payload_sqlite(&guard.0, &id, &caller, is_admin, &body)
    })
    .await;
    match res {
        Ok(Ok(resp)) => (StatusCode::OK, Json(resp)).into_response(),
        Ok(Err((s, c, m))) => err_resp(s, c, m),
        Err(_) => err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_STORAGE_INTEGRITY,
            MSG_STORAGE_INTEGRITY,
        ),
    }
}

/// `GET /api/v1/memories/{id}/payload` (`CV-B2`).
pub async fn get_memory_payload_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Path(id): Path<String>,
) -> Response {
    let (caller, is_admin) = match resolve_authenticated_caller(&app, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    if app.storage_backend == super::super::StorageBackend::Postgres {
        #[cfg(feature = "sal-postgres")]
        {
            if crate::validate::RequestValidator::validate_id(&id).is_err() {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    ERR_INVALID_MEMORY_ID,
                    MSG_INVALID_MEMORY_ID,
                );
            }
            let Some(pg) = app
                .store
                .as_any()
                .downcast_ref::<crate::store::postgres::PostgresStore>()
            else {
                return err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ERR_STORAGE_INTEGRITY,
                    MSG_STORAGE_INTEGRITY,
                );
            };
            let owner = match pg.memory_owner_agent_id(&id).await {
                Ok(o) => o,
                Err(_) => {
                    return err_resp(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        ERR_STORAGE_INTEGRITY,
                        MSG_STORAGE_INTEGRITY,
                    );
                }
            };
            if let Err((s, c, m)) = enforce_owner_row(owner, &caller, is_admin) {
                return err_resp(s, c, m);
            }
            return match pg.load_memory_payload_pg(&id).await {
                Ok(Some((payload, rec))) => {
                    (StatusCode::OK, Json(map_payload_response(rec, payload))).into_response()
                }
                Ok(None) => err_resp(
                    StatusCode::NOT_FOUND,
                    ERR_MEMORY_NOT_FOUND,
                    MSG_MEMORY_NOT_FOUND,
                ),
                Err(_) => err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ERR_STORAGE_INTEGRITY,
                    MSG_STORAGE_INTEGRITY,
                ),
            };
        }
        #[cfg(not(feature = "sal-postgres"))]
        {
            return err_resp(
                StatusCode::NOT_IMPLEMENTED,
                ai_memory_sal::sal_v110::ERR_UNSUPPORTED_ENCODING,
                ai_memory_sal::sal_v110::MSG_PG_FEATURE_DISABLED,
            );
        }
    }

    let db = std::sync::Arc::clone(&app.db);
    let res = tokio::task::spawn_blocking(move || {
        let guard = db.blocking_lock();
        load_payload_sqlite(&guard.0, &id, &caller, is_admin)
    })
    .await;
    match res {
        Ok(Ok(resp)) => (StatusCode::OK, Json(resp)).into_response(),
        Ok(Err((s, c, m))) => err_resp(s, c, m),
        Err(_) => err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_STORAGE_INTEGRITY,
            MSG_STORAGE_INTEGRITY,
        ),
    }
}
