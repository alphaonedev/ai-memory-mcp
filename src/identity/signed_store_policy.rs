// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9554 & #9555 — shared signed-store policy across HTTP single-create, HTTP
//! bulk-create, MCP local store, and MCP forwarded store (both SQLite and
//! PostgreSQL backends).
//!
//! - `#9554`: `SignableWrite` commits to `title`. When a signed store specifies
//!   `on_conflict=version` and the title already exists (requiring a server-side
//!   rename), the server refuses with [`SIGNED_VERSION_CONFLICT_REFUSAL`] rather
//!   than verifying over a renamed title (opaque 403) or persisting a broken
//!   `metadata.write_signature` over a renamed title.
//! - `#9555`: When a signed store arrives from a process with a different
//!   `AI_MEMORY_SECRET_SCREEN_MODE` than the daemon:
//!   * If the daemon is `off` and the caller's signature verifies over the
//!     stricter redacted form (and `signer_mode >= daemon_mode`), the daemon
//!     adopts the redacted form and lands `agent_attested` (stored bytes ==
//!     signed bytes, zero raw secret stored).
//!   * If the daemon's mode is stricter (`redact` or `refuse`) and alters or
//!     rejects a secret-bearing signed payload from a less-strict signer, the
//!     daemon fails closed with [`format_screen_mode_mismatch_refusal`], naming
//!     both modes and carrying ZERO secret bytes.

use crate::identity::attest::{
    WriteSurface, redact_before_sign, resolve_write_attest_level, stamp_attestation_sync,
};
use crate::identity::verify::AttestLevel;
use crate::models::Memory;
use crate::secret_screen::SecretScreenMode;

/// Optional HTTP header advertising the signing process's active
/// `AI_MEMORY_SECRET_SCREEN_MODE` token (`off` | `redact` | `refuse`).
pub const HEADER_SECRET_SCREEN_MODE: &str = "x-ai-memory-secret-screen-mode";

/// Response JSON field naming the signer's secret-screen mode on a `#9555`
/// mismatch refusal.
pub const FIELD_SIGNER_SECRET_SCREEN_MODE: &str = "signer_secret_screen_mode";

/// Response JSON field naming the daemon's secret-screen mode on a `#9555`
/// mismatch refusal.
pub const FIELD_DAEMON_SECRET_SCREEN_MODE: &str = "daemon_secret_screen_mode";

/// #9554 — exact refusal text when a signed write requests `on_conflict=version`
/// onto an existing `(title, namespace)` that would require a server-side rename.
pub const SIGNED_VERSION_CONFLICT_REFUSAL: &str = "signed write refused under on_conflict=version: \
     the requested title already exists and renaming it would invalidate the caller's Ed25519 \
     write signature (title is part of the signed surface); retry with a unique title or \
     on_conflict=merge";

/// #9554 — canonical HTTP 409 response when a signed write cannot be renamed
/// under `on_conflict=version`.
#[must_use]
pub fn signed_version_conflict_response() -> axum::response::Response {
    use axum::response::IntoResponse as _;
    (
        axum::http::StatusCode::CONFLICT,
        axum::Json(serde_json::json!({
            "code": crate::errors::error_codes::SIGNED_CONFLICT_RENAME_REFUSED,
            "error": SIGNED_VERSION_CONFLICT_REFUSAL,
            (crate::models::mcp_names::ON_CONFLICT): "version",
        })),
    )
        .into_response()
}

/// #9555 — canonical HTTP 403 response for a secret-screen mode mismatch on a
/// signed store. Contains only enum mode tokens and static text — never secret
/// bytes.
#[must_use]
pub fn screen_mode_mismatch_response(
    signer_mode: SecretScreenMode,
    daemon_mode: SecretScreenMode,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let msg = format_screen_mode_mismatch_refusal(signer_mode, daemon_mode);
    (
        axum::http::StatusCode::FORBIDDEN,
        axum::Json(serde_json::json!({
            "code": crate::errors::error_codes::SECRET_SCREEN_MODE_MISMATCH,
            "error": msg,
            (FIELD_SIGNER_SECRET_SCREEN_MODE): signer_mode.as_str(),
            (FIELD_DAEMON_SECRET_SCREEN_MODE): daemon_mode.as_str(),
        })),
    )
        .into_response()
}

/// Parse the optional [`HEADER_SECRET_SCREEN_MODE`] header into a typed
/// [`SecretScreenMode`]. Absent or unrecognized values yield `None`.
#[must_use]
pub fn parse_signer_screen_mode(headers: &axum::http::HeaderMap) -> Option<SecretScreenMode> {
    headers
        .get(HEADER_SECRET_SCREEN_MODE)
        .and_then(|v| v.to_str().ok())
        .and_then(SecretScreenMode::parse)
}

/// #9555 — format a fail-closed refusal naming both processes'
/// `secret_screen_mode` tokens. Constructed strictly from
/// [`SecretScreenMode::as_str`], so no byte of caller content or secret material
/// can ever appear in the refusal text.
#[must_use]
pub fn format_screen_mode_mismatch_refusal(
    signer_mode: SecretScreenMode,
    daemon_mode: SecretScreenMode,
) -> String {
    format!(
        "attestation failed: secret_screen_mode mismatch between signer ({}) and daemon ({}); \
         signed bytes differ because of secret screening (align AI_MEMORY_SECRET_SCREEN_MODE on \
         both processes)",
        signer_mode.as_str(),
        daemon_mode.as_str(),
    )
}

/// Outcome of verifying a caller-signed write with `#9555` secret-screen mode
/// reconciliation.
#[derive(Debug)]
pub enum SignedAttestOutcome {
    /// Signature verified against the persisted storage form of `mem`.
    Verified(AttestLevel),
    /// The caller holds the agent's real key, but signed under a less-strict
    /// `secret_screen_mode` than the daemon's active mode. Fail closed naming
    /// both modes, with zero secret text.
    ScreenModeMismatch {
        signer_mode: SecretScreenMode,
        daemon_mode: SecretScreenMode,
    },
    /// Signature verification failed for a reason other than screen-mode
    /// mismatch (e.g. forged signature, unbound key, substrate error).
    Failed(anyhow::Error),
}

/// Clamp the reported signer mode when cryptographic verification over
/// `raw_mem` has already proved the caller signed unredacted bytes on a
/// stricter daemon: a spoofed `X-AI-Memory-Secret-Screen-Mode` header at or
/// above `daemon_mode` cannot produce a misleading equal-mode refusal.
#[must_use]
const fn clamp_unredacted_signer_mode(
    signer_mode: Option<SecretScreenMode>,
    daemon_mode: SecretScreenMode,
) -> SecretScreenMode {
    match signer_mode {
        Some(sm) if sm.strictness() < daemon_mode.strictness() => sm,
        _ => SecretScreenMode::Off,
    }
}

/// #9555 — SQLite signed-store verification with secret-screen mode
/// reconciliation. Mutates `mem` to the verified storage form on
/// [`SignedAttestOutcome::Verified`].
pub fn verify_signed_store_sync(
    conn: &rusqlite::Connection,
    mem: &mut Memory,
    agent_id: &str,
    sig_bytes: &[u8],
    surface: WriteSurface,
    signer_mode: Option<SecretScreenMode>,
) -> SignedAttestOutcome {
    let raw_mem = mem.clone();
    let daemon_mode = crate::secret_screen::screen_mode();
    redact_before_sign(mem);
    let daemon_redacted = mem.content != raw_mem.content || mem.title != raw_mem.title;

    match stamp_attestation_sync(conn, mem, agent_id, Some(sig_bytes), surface) {
        Ok(level) => SignedAttestOutcome::Verified(level),
        Err(primary_err) => {
            if daemon_mode == SecretScreenMode::Off
                && signer_mode.is_none_or(|sm| sm.strictness() >= daemon_mode.strictness())
                && let Some(mut redacted_mem) =
                    crate::secret_screen::redact_memory_for_storage_forced(&raw_mem)
                && let Ok(level) = stamp_attestation_sync(
                    conn,
                    &mut redacted_mem,
                    agent_id,
                    Some(sig_bytes),
                    surface,
                )
            {
                *mem = redacted_mem;
                return SignedAttestOutcome::Verified(level);
            }
            if daemon_mode != SecretScreenMode::Off
                && daemon_redacted
                && let Ok(Some(pubkey_b64)) = crate::storage::agent_pubkey(conn, agent_id)
                && matches!(
                    resolve_write_attest_level(
                        &raw_mem,
                        agent_id,
                        Some(&pubkey_b64),
                        Some(sig_bytes),
                        true,
                    ),
                    Ok(AttestLevel::AgentAttested)
                )
            {
                return SignedAttestOutcome::ScreenModeMismatch {
                    signer_mode: clamp_unredacted_signer_mode(signer_mode, daemon_mode),
                    daemon_mode,
                };
            }
            SignedAttestOutcome::Failed(primary_err)
        }
    }
}

/// #9555 — SAL / PostgreSQL twin of [`verify_signed_store_sync`].
#[cfg(feature = "sal")]
pub async fn verify_signed_store_async(
    store: &dyn crate::store::MemoryStore,
    mem: &mut Memory,
    agent_id: &str,
    sig_bytes: &[u8],
    surface: WriteSurface,
    signer_mode: Option<SecretScreenMode>,
) -> SignedAttestOutcome {
    let raw_mem = mem.clone();
    let daemon_mode = crate::secret_screen::screen_mode();
    redact_before_sign(mem);
    let daemon_redacted = mem.content != raw_mem.content || mem.title != raw_mem.title;

    match crate::identity::attest::stamp_attestation_async(
        store,
        mem,
        agent_id,
        Some(sig_bytes),
        surface,
    )
    .await
    {
        Ok(level) => SignedAttestOutcome::Verified(level),
        Err(primary_err) => {
            if daemon_mode == SecretScreenMode::Off
                && signer_mode.is_none_or(|sm| sm.strictness() >= daemon_mode.strictness())
                && let Some(mut redacted_mem) =
                    crate::secret_screen::redact_memory_for_storage_forced(&raw_mem)
                && let Ok(level) = crate::identity::attest::stamp_attestation_async(
                    store,
                    &mut redacted_mem,
                    agent_id,
                    Some(sig_bytes),
                    surface,
                )
                .await
            {
                *mem = redacted_mem;
                return SignedAttestOutcome::Verified(level);
            }
            if daemon_mode != SecretScreenMode::Off
                && daemon_redacted
                && let Ok(Some(pubkey_b64)) = store.agent_pubkey(agent_id).await
                && matches!(
                    resolve_write_attest_level(
                        &raw_mem,
                        agent_id,
                        Some(&pubkey_b64),
                        Some(sig_bytes),
                        true,
                    ),
                    Ok(AttestLevel::AgentAttested)
                )
            {
                return SignedAttestOutcome::ScreenModeMismatch {
                    signer_mode: clamp_unredacted_signer_mode(signer_mode, daemon_mode),
                    daemon_mode,
                };
            }
            SignedAttestOutcome::Failed(primary_err)
        }
    }
}
