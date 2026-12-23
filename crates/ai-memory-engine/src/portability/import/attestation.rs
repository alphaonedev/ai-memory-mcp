// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Destination-side write-attestation reconciliation for imported rows.

use anyhow::{Context, Result};
use rusqlite::Connection;

use super::types::{IMPORT_TRACE_TARGET, ImportReport};

/// Pre-ship 3x7 HIGH-1 — re-derive a staged memory's attestation from what
/// the DESTINATION can verify, never from the wire (the federation
/// [`crate::handlers::federation_receive`] `apply_inbound_write_attestation`
/// discipline, reused through the same
/// [`crate::identity::attest::stamp_attestation`] gate).
///
/// #3421 — the DECISION now lives in the shared funnel
/// [`crate::identity::attest::reconcile_imported_attestation`], which the HTTP
/// `POST /api/v1/import` admin route calls too; this function is the
/// bundle-import ADAPTER that maps the shared disposition onto this module's
/// [`ImportReport`] counters + warnings. Behaviour is unchanged — see the
/// funnel's doc comment for the ordered rules (strip wire identity key,
/// byte-preserving fast path, malformed-signature skip, re-attribution rule,
/// verify-against-destination-enrolled-key).
///
/// Returns `Ok(true)` to keep the row, `Ok(false)` to skip it (forged).
///
/// # Errors
///
/// A key-history lookup failure aborts this all-or-nothing transaction for a
/// genuinely verifiable signed row. Unsigned, malformed, author-less, and
/// re-attributed rows never consult history and retain their per-row outcome.
pub(super) fn apply_import_attestation(
    conn: &Connection,
    staged: &mut crate::models::Memory,
    original_claim: Option<&str>,
    trust_source: bool,
    report: &mut ImportReport,
) -> Result<bool> {
    use crate::identity::attest::{ImportClaimedCause, ImportSkipCause};

    let resolved_pubkeys = if let Some(author) =
        crate::identity::attest::presented_attestation_author_needing_bound_key(
            staged,
            original_claim,
        ) {
        Some(
            crate::storage::agent_pubkey_for_attestation_at(conn, author, &staged.created_at)
                .with_context(|| {
                format!(
                    "portability import: resolving key history for author {author} at the signed envelope timestamp"
                )
            })?,
        )
    } else {
        None
    };
    let outcome = crate::identity::attest::reconcile_imported_attestation(
        staged,
        original_claim,
        !trust_source,
        resolved_pubkeys.as_ref(),
    );

    if let Some(cause) = outcome.skipped() {
        report.forged_signature_skipped += 1;
        match cause {
            ImportSkipCause::NonStringSignature => {
                report.warnings.push(format!(
                    "memory {} skipped: presented write_signature has a non-string shape",
                    staged.id
                ));
                tracing::warn!(
                    target: IMPORT_TRACE_TARGET,
                    memory_id = %staged.id,
                    "bundle memory skipped: presented write_signature has a non-string shape \
                     (never treated as absent)"
                );
            }
            ImportSkipCause::MalformedSignature => {
                report.warnings.push(format!(
                    "memory {} skipped: presented write_signature is malformed",
                    staged.id
                ));
                tracing::warn!(
                    target: IMPORT_TRACE_TARGET,
                    memory_id = %staged.id,
                    "bundle memory skipped: presented write_signature is malformed \
                     (invalid base64 or not exactly 64 bytes; never treated as absent)"
                );
            }
            ImportSkipCause::ForgedSignature => {
                let attributed = staged
                    .metadata
                    .get(crate::META_KEY_AGENT_ID)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                report.warnings.push(format!(
                    "memory {} skipped: presented write_signature failed verification against \
                     the destination-enrolled key for {attributed} (forged; never downgraded)",
                    staged.id
                ));
                tracing::warn!(
                    target: IMPORT_TRACE_TARGET,
                    memory_id = %staged.id,
                    author = %attributed,
                    "bundle memory skipped: presented write_signature is FORGED against the \
                     destination-enrolled author key (pre-ship 3x7; #1464 invariant)"
                );
            }
        }
        return Ok(false);
    }

    if let Some(cause) = outcome.downgraded() {
        report.attestation_downgraded += 1;
        match cause {
            ImportClaimedCause::NoAttributedAuthor | ImportClaimedCause::Reattributed => {
                tracing::warn!(
                    target: IMPORT_TRACE_TARGET,
                    memory_id = %staged.id,
                    "bundle memory asserted attest_level=agent_attested but the destination \
                     could not verify it — landed claimed (wire attestation is never trusted; \
                     pre-ship 3x7)"
                );
            }
            ImportClaimedCause::Unverifiable => {
                let attributed = staged
                    .metadata
                    .get(crate::META_KEY_AGENT_ID)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                tracing::warn!(
                    target: IMPORT_TRACE_TARGET,
                    memory_id = %staged.id,
                    author = %attributed,
                    "bundle memory asserted attest_level=agent_attested but the destination \
                     verified only 'claimed' (no enrolled author key / no signature) — \
                     wire attestation is never trusted (pre-ship 3x7)"
                );
            }
        }
    }

    Ok(true)
}
