// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 signed-store verification orchestration with secret-screen mode
//! reconciliation (moved from `identity::signed_store_policy` so `identity`
//! carries no upward `storage`/`store` edges).

use crate::identity::attest::{WriteSurface, redact_before_sign, resolve_write_attest_level};
use crate::identity::signed_store_policy::{SignedAttestOutcome, clamp_unredacted_signer_mode};
use crate::identity::verify::AttestLevel;
use crate::models::Memory;
use crate::secret_screen::SecretScreenMode;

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

    match crate::storage::attest_admission::stamp_attestation_sync(
        conn,
        mem,
        agent_id,
        Some(sig_bytes),
        surface,
    ) {
        Ok(level) => SignedAttestOutcome::Verified(level),
        Err(primary_err) => {
            if daemon_mode == SecretScreenMode::Off
                && signer_mode.is_none_or(|sm| sm.strictness() >= daemon_mode.strictness())
                && let Some(mut redacted_mem) =
                    crate::secret_screen::redact_memory_for_storage_forced(&raw_mem)
                && let Ok(level) = crate::storage::attest_admission::stamp_attestation_sync(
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

    match crate::store::identity_sal::stamp_attestation_async(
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
                && let Ok(level) = crate::store::identity_sal::stamp_attestation_async(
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
