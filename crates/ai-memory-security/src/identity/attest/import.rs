// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Imported-row attestation reconciliation funnel (#3421) for
//! [`crate::identity::attest`].

use super::write_sign::stamp_historical_attestation;
use crate::identity::verify::AttestLevel;
use crate::models::Memory;

// ---------------------------------------------------------------------------
// #3421 — the ONE import-attestation reconciliation funnel
// ---------------------------------------------------------------------------

/// #3421 — why an imported row could NOT keep the attestation the wire
/// asserted, and therefore landed `attest_level="claimed"` with any presented
/// `write_signature` dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportClaimedCause {
    /// The staged row carries no non-empty `metadata.agent_id`, so there is no
    /// principal whose enrolled key could verify anything.
    NoAttributedAuthor,
    /// The row was RE-OWNED by the import (`original_claim != attributed`).
    /// The [`SignableWrite`] envelope commits to `agent_id`, so the ORIGINAL
    /// author's signature can never re-derive from the re-owned row — keeping
    /// it would assert an attestation no principal ever minted.
    Reattributed,
    /// The attributed author has no destination-enrolled key, or the row
    /// presented no signature at all.
    Unverifiable,
}

impl std::fmt::Display for ImportClaimedCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::NoAttributedAuthor => "the row carries no attributed author",
            Self::Reattributed => {
                "the row was re-owned by the import, so the original author's signature \
                 can never re-derive from it"
            }
            Self::Unverifiable => {
                "the destination has no enrolled key for the attributed author, or no \
                 signature was presented"
            }
        };
        f.write_str(s)
    }
}

/// #3421 — why an imported row must be SKIPPED entirely rather than landed at
/// a lower attestation level.
///
/// A presented-but-bad signature is NEVER silently downgraded (the #1464
/// invariant): a deliberately bad signature must not launder into a stored row
/// as a merely-`claimed` write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportSkipCause {
    /// `metadata.write_signature` is present but is not a JSON string.
    NonStringSignature,
    /// `metadata.write_signature` is a string but is not standard base64, or
    /// does not decode to exactly [`crate::identity::verify::SIGNATURE_LEN`]
    /// bytes.
    MalformedSignature,
    /// The presented signature was verified against the destination-enrolled
    /// key for the attributed author and FAILED.
    ForgedSignature,
}

impl std::fmt::Display for ImportSkipCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::NonStringSignature => "presented write_signature has a non-string shape",
            Self::MalformedSignature => "presented write_signature is malformed",
            Self::ForgedSignature => {
                "presented write_signature failed verification against the \
                 destination-enrolled author key (forged; never downgraded)"
            }
        };
        f.write_str(s)
    }
}

/// #3421 — what [`reconcile_imported_attestation`] decided for one staged row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportAttestDisposition {
    /// The row asserted no `attest_level` and presented no `write_signature`,
    /// so the attestation keys were left exactly as they arrived (absent reads
    /// as `claimed` on every trust surface). Note the wire identity-key claim
    /// may still have been stripped — see `strip_wire_identity_key`.
    LeftAsIs,
    /// The row landed `attest_level="claimed"` and any presented
    /// `write_signature` was removed.
    Claimed(ImportClaimedCause),
    /// The presented signature verified against the destination-enrolled key
    /// for the attributed author: `attest_level="agent_attested"` is genuine
    /// and the signature was kept.
    Attested,
    /// The row must NOT be stored. The caller skips it (per-row disposition).
    Skipped(ImportSkipCause),
}

/// #3421 — the decision [`reconcile_imported_attestation`] reached, plus the
/// one fact every caller needs for its own reporting: whether the WIRE claimed
/// `agent_attested` (so a `Claimed` disposition is a DOWNGRADE worth counting
/// and warning about, not a routine absence).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportAttestOutcome {
    /// What was decided for the row.
    pub disposition: ImportAttestDisposition,
    /// `true` when the incoming (unauthenticated) metadata asserted
    /// `attest_level = "agent_attested"`.
    pub wire_asserted_attested: bool,
}

impl ImportAttestOutcome {
    /// `true` when the row may be stored; `false` when the caller MUST skip it.
    #[must_use]
    pub fn keep_row(self) -> bool {
        !matches!(self.disposition, ImportAttestDisposition::Skipped(_))
    }

    /// `Some(cause)` when the wire asserted `agent_attested` but the row landed
    /// `claimed` — the countable, warn-worthy downgrade.
    #[must_use]
    pub fn downgraded(self) -> Option<ImportClaimedCause> {
        match self.disposition {
            ImportAttestDisposition::Claimed(cause) if self.wire_asserted_attested => Some(cause),
            _ => None,
        }
    }

    /// `Some(cause)` when the row must be skipped.
    #[must_use]
    pub fn skipped(self) -> Option<ImportSkipCause> {
        match self.disposition {
            ImportAttestDisposition::Skipped(cause) => Some(cause),
            _ => None,
        }
    }
}

/// Return the attributed author only when inbound-attestation reconciliation
/// can reach cryptographic verification and therefore needs a destination
/// history lookup.
///
/// Callers run this only after all signed-field sanitization. Unsigned rows,
/// malformed/non-string signatures, author-less rows, and re-attributed rows
/// have deterministic dispositions that do not consult a key. Avoiding that
/// unnecessary lookup prevents attacker-controlled `created_at` or unrelated
/// history corruption from turning those per-row dispositions into a
/// batch-wide denial of service. Import, sync, and federation callers share
/// this predicate after their surface-specific signed-field sanitization.
#[must_use]
pub fn presented_attestation_author_needing_bound_key<'a>(
    staged: &'a Memory,
    original_claim: Option<&str>,
) -> Option<&'a str> {
    use base64::Engine as _;

    let attributed = staged
        .metadata
        .get(crate::META_KEY_AGENT_ID)
        .and_then(serde_json::Value::as_str)
        .filter(|author| !author.is_empty());
    let Some(attributed) = attributed else {
        return None;
    };
    if original_claim.is_some_and(|claim| claim != attributed) {
        return None;
    }
    staged
        .metadata
        .get(crate::models::field_names::WRITE_SIGNATURE)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|encoded| encoded.len() == 4 * crate::identity::verify::SIGNATURE_LEN.div_ceil(3))
        .and_then(|encoded| {
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .ok()
        })
        .filter(|signature| signature.len() == crate::identity::verify::SIGNATURE_LEN)
        .map(|_| attributed)
}

/// #3421 — re-derive a staged IMPORTED row's attestation from what the
/// DESTINATION can verify, never from the wire.
///
/// This is the ONE funnel every import surface calls (the CLI/portability
/// bundle route via `portability::import::apply_import_attestation`, the HTTP
/// `POST /api/v1/import` admin route via `handlers::admin::import_memories`),
/// so a new import surface cannot re-introduce the #3421 forge primitive: an
/// unauthenticated body that carries `attest_level="agent_attested"` plus some
/// other principal's `write_signature`, re-owned to the importing admin, is a
/// durable attestation NO principal ever minted.
///
/// Behaviour, in order (the federation
/// `federation_receive::apply_inbound_write_attestation` discipline, reused
/// through the same [`stamp_attestation`] gate):
///
/// 1. When `strip_wire_identity_key`, the wire `metadata.agent_pubkey` claim is
///    REMOVED — unauthenticated input must never seed the destination's
///    enrolled-key lookup surface.
/// 2. Fast path: a row that neither asserts an `attest_level` nor presents a
///    `write_signature` is left byte-identical
///    ([`ImportAttestDisposition::LeftAsIs`]).
/// 3. A presented `write_signature` that is not a string, not base64, or not
///    exactly [`crate::identity::verify::SIGNATURE_LEN`] bytes SKIPS the row —
///    a bad signature is never read as an absent one.
/// 4. The re-attribution rule: a row whose identity was restamped
///    (`original_claim != attributed`) can never verify the ORIGINAL claimant's
///    signature against the new attribution — it lands `claimed`.
/// 5. Otherwise the presented signature is verified against
///    `resolved_pubkeys`, which the caller resolved from destination key
///    history at this row's signed `created_at` immediately before invoking
///    this funnel. Exactly one timestamp-eligible key must verify: valid →
///    `agent_attested`
///    with the signature kept; absent signature / unenrolled author →
///    `claimed`; presented-but-FORGED → the row is SKIPPED, never downgraded.
///
/// `staged.metadata` is mutated in place for every disposition except
/// [`ImportAttestDisposition::LeftAsIs`] (and the step-1 strip). A SKIPPED
/// row's metadata may already have been touched — callers must discard the row,
/// not store it.
#[must_use]
pub fn reconcile_imported_attestation(
    staged: &mut Memory,
    original_claim: Option<&str>,
    strip_wire_identity_key: bool,
    resolved_pubkeys: Option<&crate::models::pubkey_history::AttestationPubkeyAt>,
) -> ImportAttestOutcome {
    use crate::models::field_names;

    let wire_asserted_attested = staged
        .metadata
        .get(field_names::ATTEST_LEVEL)
        .and_then(serde_json::Value::as_str)
        == Some(AttestLevel::AgentAttested.as_str());
    let wire_has_attest_level = staged.metadata.get(field_names::ATTEST_LEVEL).is_some();
    let outcome = |disposition| ImportAttestOutcome {
        disposition,
        wire_asserted_attested,
    };

    // (1) Strip the wire identity-key claim under the restamp posture.
    if strip_wire_identity_key
        && let Some(obj) = staged.metadata.as_object_mut()
        && obj.remove(field_names::AGENT_PUBKEY).is_some()
    {
        tracing::warn!(
            target: "ai_memory::identity::attest",
            memory_id = %staged.id,
            "imported memory carried a wire agent_pubkey identity-key claim — stripped \
             (unauthenticated input must not seed the enrolled-key surface; #3421)"
        );
    }

    let presented_sig: Option<Vec<u8>> = match staged.metadata.get(field_names::WRITE_SIGNATURE) {
        None => None,
        Some(serde_json::Value::String(encoded)) => {
            use base64::Engine as _;
            match base64::engine::general_purpose::STANDARD.decode(encoded.trim()) {
                Ok(signature) if signature.len() == crate::identity::verify::SIGNATURE_LEN => {
                    Some(signature)
                }
                Ok(_) | Err(_) => {
                    return outcome(ImportAttestDisposition::Skipped(
                        ImportSkipCause::MalformedSignature,
                    ));
                }
            }
        }
        Some(_) => {
            return outcome(ImportAttestDisposition::Skipped(
                ImportSkipCause::NonStringSignature,
            ));
        }
    };

    // (2) Byte-preserving fast path: nothing asserted, nothing presented.
    if !wire_has_attest_level && presented_sig.is_none() {
        return outcome(ImportAttestDisposition::LeftAsIs);
    }

    let land_claimed = |staged: &mut Memory| {
        if let Some(obj) = staged.metadata.as_object_mut() {
            obj.remove(field_names::WRITE_SIGNATURE);
            obj.insert(
                field_names::ATTEST_LEVEL.to_string(),
                serde_json::Value::String(AttestLevel::Claimed.as_str().to_string()),
            );
        }
    };

    let attributed = staged
        .metadata
        .get(crate::META_KEY_AGENT_ID)
        .and_then(serde_json::Value::as_str)
        .map(ToString::to_string);
    let Some(attributed) = attributed.filter(|a| !a.is_empty()) else {
        land_claimed(staged);
        return outcome(ImportAttestDisposition::Claimed(
            ImportClaimedCause::NoAttributedAuthor,
        ));
    };

    // (4) The re-attribution rule.
    if original_claim.is_some_and(|c| c != attributed) {
        land_claimed(staged);
        return outcome(ImportAttestDisposition::Claimed(
            ImportClaimedCause::Reattributed,
        ));
    }

    // (5) The caller resolves this row's authoritative history window
    // immediately before verification. Once v97 history exists the resolver
    // never substitutes a different current key for this instant; only a
    // legacy identity with no history at all may contribute its flat key.
    match stamp_historical_attestation(
        staged,
        &attributed,
        resolved_pubkeys,
        presented_sig.as_deref(),
        false,
    ) {
        Ok(AttestLevel::AgentAttested) => outcome(ImportAttestDisposition::Attested),
        Ok(_) => {
            // `stamp_attestation` already stamped `claimed`; drop the
            // signature it could not stand behind.
            if let Some(obj) = staged.metadata.as_object_mut() {
                obj.remove(field_names::WRITE_SIGNATURE);
            }
            outcome(ImportAttestDisposition::Claimed(
                ImportClaimedCause::Unverifiable,
            ))
        }
        Err(_) => outcome(ImportAttestDisposition::Skipped(
            ImportSkipCause::ForgedSignature,
        )),
    }
}
