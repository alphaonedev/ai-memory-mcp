// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Signed-write attestation verification, secret-screen mode reconciliation,
//! record-stop gating, and replay-ledger admission helpers for HTTP-direct
//! memory creation (SQLite and PostgreSQL branches).

use axum::{Json, http::StatusCode, response::IntoResponse};
use serde_json::json;

use crate::handlers::identity_binding::IdentityHeaders;
use crate::models::{CreateMemory, Memory};

/// #3707 — render the canonical 403 `ATTESTATION_FAILED` envelope after
/// logging the operator-side `anyhow::Error` detail.
pub(super) fn attestation_failed_response(
    err: &anyhow::Error,
    log_msg: &str,
) -> axum::response::Response {
    tracing::warn!(error = %err, "{log_msg}");
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "code": crate::errors::error_codes::ATTESTATION_FAILED,
            // #3707 — `stamp_attestation_async` returns
            // `anyhow::Result` and takes the store, so its chain can
            // wrap a `StoreError` and carry driver text out here.
            // The machine-readable `code` IS the contract and is
            // unchanged; the detail goes to the operator log.
            "error": crate::handlers::errors::ATTESTATION_FAILED_MSG,
        })),
    )
        .into_response()
}

/// #626 Layer-3 (C7) + #1801→#1954 item 4 + #9555 + #10681 + #3419 + #9510 —
/// verify, record-stop-gate, and admit a caller-signed write on the PostgreSQL
/// SAL branch. Returns `Some(response)` on any refusal.
#[cfg(feature = "sal")]
pub(super) async fn verify_and_admit_signed_pg(
    store: &dyn crate::store::MemoryStore,
    headers: &IdentityHeaders,
    body: &CreateMemory,
    mem: &mut Memory,
    agent_id: &str,
    sig_b64: &str,
) -> Option<axum::response::Response> {
    let (sig_bytes, signed_created_at) =
        match crate::identity::attest::prepare_signed_store(sig_b64, body.created_at.as_deref()) {
            Ok(v) => v,
            Err(msg) => {
                return Some(
                    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response(),
                );
            }
        };
    mem.created_at = signed_created_at.to_string();
    let signer_screen_mode =
        crate::identity::signed_store_policy::parse_signer_screen_mode(headers);
    let attest_level = match crate::storage::signed_store_policy::verify_signed_store_async(
        store,
        mem,
        agent_id,
        &sig_bytes,
        crate::identity::attest::WriteSurface::HttpDirect,
        signer_screen_mode,
    )
    .await
    {
        crate::identity::signed_store_policy::SignedAttestOutcome::Verified(level) => level,
        crate::identity::signed_store_policy::SignedAttestOutcome::ScreenModeMismatch {
            signer_mode,
            daemon_mode,
        } => {
            tracing::warn!(
                signer_mode = signer_mode.as_str(),
                daemon_mode = daemon_mode.as_str(),
                "attestation failed: secret_screen_mode mismatch (signed async path)"
            );
            return Some(
                crate::identity::signed_store_policy::screen_mode_mismatch_response(
                    signer_mode,
                    daemon_mode,
                ),
            );
        }
        crate::identity::signed_store_policy::SignedAttestOutcome::Failed(e) => {
            return Some(attestation_failed_response(
                &e,
                "attestation failed (signed path)",
            ));
        }
    };
    // #10681 — gate record-stop BEFORE consulting the attested-write replay
    // ledger so a stopped node refuses signed writes with `503 RECORD_STOPPED`
    // instead of misreporting the stopped ledger write as
    // `ATTESTED_WRITE_LEDGER_UNAVAILABLE`.
    {
        let rs_ctx =
            crate::store::CallerContext::for_agent(crate::identity::sentinels::AI_OPERATOR);
        if let Ok(st) = store.record_stop_status(&rs_ctx).await
            && st.stopped
        {
            let err = crate::storage::StorageError::RecordStopped {
                issued_by: st.issued_by,
                scope: st.scope,
            };
            return Some(crate::handlers::errors::record_stopped_response(&err));
        }
    }
    // #3419 + #9510 — admit to the replay ledger and persist
    // `metadata.write_signature` ONLY when `attest_level == AgentAttested`.
    // A `claimed` outcome scrubs any caller-supplied signature and neither
    // admits to the ledger nor persists the unverified bytes.
    crate::handlers::errors::attested_write_admission_response(
        &crate::store::identity_sal::finalize_signed_write_async(
            store,
            mem,
            agent_id,
            &sig_bytes,
            attest_level,
        )
        .await,
    )
}

/// #626 Layer-3 (C7) + #1801→#1954 item 4 + #9555 + #10681 + #3419 + #9510 —
/// SQLite twin of `verify_and_admit_signed_pg`. Returns `Some(response)` on
/// any refusal.
pub(super) fn verify_and_admit_signed_sqlite(
    conn: &rusqlite::Connection,
    headers: &IdentityHeaders,
    body: &CreateMemory,
    mem: &mut Memory,
    agent_id: &str,
    sig_b64: &str,
) -> Option<axum::response::Response> {
    let (sig_bytes, signed_created_at) =
        match crate::identity::attest::prepare_signed_store(sig_b64, body.created_at.as_deref()) {
            Ok(v) => v,
            Err(msg) => {
                return Some(
                    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response(),
                );
            }
        };
    mem.created_at = signed_created_at.to_string();
    let signer_screen_mode =
        crate::identity::signed_store_policy::parse_signer_screen_mode(headers);
    let attest_level = match crate::storage::signed_store_policy::verify_signed_store_sync(
        conn,
        mem,
        agent_id,
        &sig_bytes,
        crate::identity::attest::WriteSurface::HttpDirect,
        signer_screen_mode,
    ) {
        crate::identity::signed_store_policy::SignedAttestOutcome::Verified(level) => level,
        crate::identity::signed_store_policy::SignedAttestOutcome::ScreenModeMismatch {
            signer_mode,
            daemon_mode,
        } => {
            tracing::warn!(
                signer_mode = signer_mode.as_str(),
                daemon_mode = daemon_mode.as_str(),
                "attestation failed: secret_screen_mode mismatch (sync signed path)"
            );
            return Some(
                crate::identity::signed_store_policy::screen_mode_mismatch_response(
                    signer_mode,
                    daemon_mode,
                ),
            );
        }
        crate::identity::signed_store_policy::SignedAttestOutcome::Failed(e) => {
            return Some(attestation_failed_response(
                &e,
                "attestation failed (sync signed path)",
            ));
        }
    };
    // #10681 — gate record-stop BEFORE consulting the attested-write replay
    // ledger so a stopped node refuses signed writes with `503 RECORD_STOPPED`.
    if let Err(e) = crate::storage::record_stop::gate_storage_conn(conn) {
        return Some(crate::handlers::errors::record_stopped_response(&e));
    }
    // #3419 + #9510 — admit to the replay ledger and persist
    // `metadata.write_signature` ONLY when `attest_level == AgentAttested`.
    crate::handlers::errors::attested_write_admission_response(
        &crate::storage::attest_admission::finalize_signed_write_sync(
            conn,
            mem,
            agent_id,
            &sig_bytes,
            attest_level,
        ),
    )
}
