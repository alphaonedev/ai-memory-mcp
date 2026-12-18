// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Inbound attestation reconciliation and agent-id restamping for `ai-memory sync`.

use super::types::InboundAttestTally;
use crate::cli::CliOutput;
use crate::{db, models};
use anyhow::Result;

/// NHI: restamp `metadata.agent_id` to the caller's id, preserving the
/// original as `imported_from_agent_id`. Mirrors `main.rs::restamp_agent_id`
/// (W5 had to extract it because main.rs version is private).
pub(super) fn restamp_agent_id(mem: &mut models::Memory, caller_id: &str) {
    let original = mem
        .metadata
        .get("agent_id")
        .and_then(serde_json::Value::as_str)
        .map(ToString::to_string);
    if let Some(obj) = mem.metadata.as_object_mut() {
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String(caller_id.to_string()),
        );
        if let Some(orig) = original.clone()
            && orig != caller_id
        {
            obj.insert(
                crate::models::field_names::IMPORTED_FROM_AGENT_ID.to_string(),
                serde_json::Value::String(orig),
            );
        }
        // #8443 (arXiv 2610.38209) - never keep a claimed content_principal.
        crate::role_grounding::restamp_untrusted_import(obj, original.as_deref(), caller_id);
    }
}

/// #3457 — the row's ORIGINAL `metadata.agent_id` claim, read BEFORE any
/// restamp, so the attestation reconcile can apply the re-attribution rule: a
/// row this sync RE-OWNED can never verify the original author's
/// `write_signature` against the new attribution, because the signed
/// `SignableWrite` envelope commits to `agent_id`.
pub(super) fn original_agent_claim(mem: &models::Memory) -> Option<String> {
    mem.metadata
        .get("agent_id")
        .and_then(serde_json::Value::as_str)
        .map(ToString::to_string)
}

pub(super) fn strip_sync_pubkey_binding(mem: &mut models::Memory, stripped: &mut usize) {
    if crate::storage::strip_unproven_agent_pubkey_binding(mem) {
        *stripped += 1;
        tracing::warn!(
            memory_id = %mem.id,
            "sync: transported _agents public-key binding stripped and carried attestation downgraded; sync is not proof of possession or lineage (#3464)"
        );
    }
}

pub(super) fn resolve_sync_attestation_key(
    dest: &rusqlite::Connection,
    mem: &models::Memory,
    original_claim: Option<&str>,
) -> Result<Option<crate::storage::AttestationPubkeyAt>> {
    let Some(author) = crate::identity::attest::presented_attestation_author_needing_bound_key(
        mem,
        original_claim,
    ) else {
        return Ok(None);
    };
    db::agent_pubkey_for_attestation_at(dest, author, &mem.created_at).map(Some)
}

/// #3457 — surface the inbound attestation tally on the human-readable output,
/// but ONLY when it is non-zero, so the ordinary sync's stdout is unchanged.
/// A row that silently changed attestation level (or was dropped) must not be
/// invisible to the operator running the command.
pub(super) fn write_attestation_tally(
    out: &mut CliOutput<'_>,
    tally: &InboundAttestTally,
) -> Result<()> {
    if tally.downgraded > 0 {
        writeln!(
            out.stdout,
            "  {} inbound row(s) asserted agent_attested but landed claimed \
             (wire attestation is never trusted)",
            tally.downgraded
        )?;
    }
    if tally.forged_skipped > 0 {
        writeln!(
            out.stdout,
            "  {} inbound row(s) SKIPPED: presented write_signature is malformed or forged",
            tally.forged_skipped
        )?;
    }
    if tally.pubkey_bindings_stripped > 0 {
        writeln!(
            out.stdout,
            "  {} transported agent public-key binding(s) stripped; use the persisted PoP or lineage bind flow",
            tally.pubkey_bindings_stripped
        )?;
    }
    if tally.key_history_refused > 0 {
        writeln!(
            out.stdout,
            "  {} signed inbound row(s) SKIPPED: destination key history unavailable",
            tally.key_history_refused
        )?;
    }
    Ok(())
}

/// #3457 (security-high) — re-derive an INBOUND row's attestation from what the
/// DESTINATION can verify, never from the remote database.
///
/// `ai-memory sync --direction pull|merge` re-owns each remote row to the caller
/// (`restamp_agent_id`) while carrying the remote row's `metadata.attest_level`
/// and `metadata.write_signature` through VERBATIM into the local store. The
/// signed envelope commits to `agent_id`, so after the re-own that signature can
/// never be re-derived from the row it now describes — a durable
/// `agent_attested` no principal ever minted, which `row_is_agent_attested`, the
/// federation relay under `AI_MEMORY_FED_REQUIRE_WRITE_SIG=1` and the
/// attestation census all believe.
///
/// `--trust-source` was never a mitigation: it preserves the ORIGINAL owner
/// instead of re-owning, but nothing on either branch verified the presented
/// signature against a destination-enrolled key, so a wire-asserted
/// `agent_attested` was taken on faith either way. Under `--trust-source` the
/// re-attribution rule simply does not fire and the signature is actually
/// VERIFIED — which is strictly more than the pre-#3457 behaviour.
///
/// This is a call into the ONE shared funnel
/// ([`crate::identity::attest::reconcile_imported_attestation`], #3421), not a
/// fourth hand-rolled copy: the portability v2 route, the CLI L1 route (#2264)
/// and `POST /api/v1/import` all make the same decision. Returns `true` to keep
/// the row.
pub(super) fn reconcile_inbound_attestation(
    mem: &mut models::Memory,
    original_claim: Option<&str>,
    trust_source: bool,
    resolved_pubkeys: Option<&crate::storage::AttestationPubkeyAt>,
    tally: &mut InboundAttestTally,
) -> bool {
    let outcome = crate::identity::attest::reconcile_imported_attestation(
        mem,
        original_claim,
        !trust_source,
        resolved_pubkeys,
    );
    if let Some(cause) = outcome.skipped() {
        tally.forged_skipped += 1;
        tracing::warn!(
            memory_id = %mem.id,
            "sync: row skipped — {cause} (#3457; a presented-but-bad signature is never \
             downgraded into storage)"
        );
        return false;
    }
    if let Some(cause) = outcome.downgraded() {
        tally.downgraded += 1;
        tracing::warn!(
            memory_id = %mem.id,
            "sync: row asserted attest_level=agent_attested but landed claimed — {cause} \
             (#3457; wire attestation is never trusted)"
        );
    }
    true
}
