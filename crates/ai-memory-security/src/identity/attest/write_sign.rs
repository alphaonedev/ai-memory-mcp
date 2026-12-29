// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Signed-write envelope preparation, content hashing, redaction, and
//! attestation stamping primitives for [`crate::identity::attest`].

use super::timestamp::{
    ATTEST_CREATED_AT_SKEW_SECS, canonical_created_at_stamp, created_at_is_storage_stable,
};
use crate::identity::sign::{
    SignableWrite, SignableWriteV2Attrs, canonical_confidence_bits, canonical_user_metadata_sha256,
};
use crate::identity::verify::AttestLevel;
use crate::models::Memory;
use anyhow::Result;
use sha2::{Digest, Sha256};

/// Helper: build the full security-critical [`SignableWriteV2Attrs`] view for
/// `mem` (`S3-P0-3`, `#10830`), using canonical storage-stable timestamps for
/// `expires_at` (including `Short`/`Mid` default TTL backfill via
/// `effective_expires_at`), `valid_from`, and `valid_until`.
pub(crate) fn build_write_v2_attrs<'a>(
    mem: &'a Memory,
    agent_id: &'a str,
    content_hash: &'a [u8; 32],
    user_meta_hash: &'a [u8; 32],
    expires_at: Option<&'a str>,
    valid_from: Option<&'a str>,
    valid_until: Option<&'a str>,
    falsifiers_hash: Option<&'a [u8; 32]>,
) -> SignableWriteV2Attrs<'a> {
    let scope = mem
        .metadata
        .get("scope")
        .and_then(serde_json::Value::as_str);
    let authority_origin = (mem.authority_origin != crate::models::AuthorityOrigin::AgentInference)
        .then_some(mem.authority_origin.as_str());
    SignableWriteV2Attrs {
        agent_id,
        namespace: &mem.namespace,
        title: &mem.title,
        kind: mem.memory_kind.as_str(),
        created_at: &mem.created_at,
        content_sha256: content_hash,
        scope,
        tier: mem.tier.as_str(),
        priority: mem.priority,
        confidence_bits: canonical_confidence_bits(mem.confidence),
        tags: &mem.tags,
        user_metadata_sha256: user_meta_hash,
        expires_at,
        source_uri: mem.source_uri.as_deref(),
        valid_from,
        valid_until,
        lifecycle_state: mem.lifecycle_state.as_str(),
        authority_origin,
        falsifiers_sha256: falsifiers_hash,
    }
}

pub(crate) fn canonical_falsifiers_hash_opt(mem: &Memory) -> Option<[u8; 32]> {
    (!mem.falsifiers.is_empty())
        .then(|| crate::models::canonical_falsifiers_sha256(&mem.falsifiers))
}

pub(crate) fn canonical_write_temporal_fields(
    mem: &Memory,
) -> (Option<String>, Option<String>, Option<String>) {
    let effective_exp = mem.effective_expires_at();
    let expires_at = crate::validate::canonical_valid_time_opt(effective_exp.as_deref());
    let valid_from = crate::validate::canonical_valid_time_opt(mem.valid_from.as_deref());
    let valid_until = crate::validate::canonical_valid_time_opt(mem.valid_until.as_deref());
    (expires_at, valid_from, valid_until)
}

/// Validate the transport fields of a *signed* remote store (#626
/// Layer-3, C7) — shared by every write surface that accepts a
/// caller-presented signature (MCP `memory_store`, HTTP
/// `POST /api/v1/memories`, …).
///
/// Decodes the standard-base64 `signature_b64` and checks the paired
/// `created_at` (the signer cannot predict the server clock, so it must
/// supply the timestamp it signed) against the [`ATTEST_CREATED_AT_SKEW_SECS`]
/// freshness window — bounding both replay (a stale timestamp) and
/// post-dating (a future one). On success returns the decoded signature
/// bytes plus the verbatim `created_at` the caller must adopt so the
/// verifier re-derives the identical [`SignableWrite`] envelope.
///
/// #3422 — the accepted set is narrowed to timestamps that are byte-identical
/// to their own [`canonicalize_attested_created_at`] form, i.e. the ONE
/// rendering BOTH backends return unchanged. A `…Z`-suffixed or
/// nanosecond-precision `created_at` is REFUSED with the canonical string to
/// sign instead: postgres stores `created_at` as `TIMESTAMPTZ` and re-renders
/// the readback, so adopting such a value persists a row whose genuine
/// signature can never be re-derived — a silently unverifiable write that the
/// federation receive path drops as forged.
///
/// # Errors
///
/// Returns a human-readable string (suitable for a 4xx wire envelope)
/// when the signature is not valid base64, `created_at` is absent /
/// not RFC3339, the timestamp falls outside the freshness window, or (#3422)
/// it is not the canonical storage-stable rendering of its instant.
pub fn prepare_signed_store<'a>(
    signature_b64: &str,
    created_at: Option<&'a str>,
) -> std::result::Result<(Vec<u8>, &'a str), String> {
    prepare_signed_store_at(signature_b64, created_at, chrono::Utc::now())
}

pub(super) fn prepare_signed_store_at<'a>(
    signature_b64: &str,
    created_at: Option<&'a str>,
    now: chrono::DateTime<chrono::Utc>,
) -> std::result::Result<(Vec<u8>, &'a str), String> {
    use base64::Engine as _;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(signature_b64.trim())
        .map_err(|e| format!("invalid `signature` (expected standard base64): {e}"))?;
    let created_at = created_at
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "`signature` requires the matching `created_at` (RFC3339) the caller signed".to_string()
        })?;
    let parsed = chrono::DateTime::parse_from_rfc3339(created_at)
        .map_err(|e| format!("invalid `created_at` (expected RFC3339): {e}"))?;
    let delta = now.signed_duration_since(parsed.with_timezone(&chrono::Utc));
    let limit = chrono::Duration::seconds(ATTEST_CREATED_AT_SKEW_SECS);
    if delta > limit || delta < -limit {
        return Err(format!(
            "`created_at` is outside the ±{ATTEST_CREATED_AT_SKEW_SECS}s attestation freshness \
             window; refusing to attest a stale or post-dated write"
        ));
    }
    // #3422 — FAIL CLOSED on a `created_at` the storage layer cannot return
    // byte-for-byte. The signed envelope commits to this string as TEXT and
    // every later re-derivation (this gate, and the federation receive path)
    // rebuilds it from the PERSISTED row: sqlite returns the TEXT verbatim,
    // postgres round-trips it through `TIMESTAMPTZ` (microseconds) and
    // re-renders `to_rfc3339()`. Adopting a non-round-trippable string would
    // persist a row whose genuine signature can never be re-derived again —
    // which the receive path reads as FORGED and SKIPS, losing the row. Refuse
    // at the door instead, naming the exact string to sign. Only the CANONICAL
    // form is echoed back (never the caller's raw bytes) so the 4xx envelope
    // cannot be used to reflect arbitrary attacker-chosen text.
    let canonical = canonical_created_at_stamp(parsed.with_timezone(&chrono::Utc));
    if canonical != created_at {
        return Err(format!(
            "`created_at` must be the canonical UTC form both storage backends round-trip \
             byte-for-byte (`{canonical}`): the signed envelope commits to it as TEXT and \
             postgres `TIMESTAMPTZ` cannot return any other rendering of the same instant. \
             Sign and send `{canonical}`"
        ));
    }
    Ok((sig_bytes, created_at))
}

/// SHA-256 over the UTF-8 bytes of `content` — the bounded body commitment
/// that enters the signed [`SignableWrite`] envelope.
#[must_use]
pub fn content_sha256(content: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hasher.finalize().into()
}

/// Sign the attestable surface of `mem` with `keypair`, producing the
/// detached Ed25519 signature the write path presents to the gate (#626
/// Layer-3, Task 1.3 / C5).
///
/// Builds the *same* [`SignableWrite`] envelope that [`stamp_attestation`]
/// re-derives — `agent_id + namespace + title + kind + created_at +
/// sha256(content)` — so the signer and the verifier never drift. The
/// caller passes the resolved `agent_id` explicitly (it already has it)
/// rather than re-reading it from metadata.
///
/// #3422 — FAIL CLOSED: refuses to mint a signature over a `created_at` the
/// storage layer cannot return byte-for-byte
/// ([`created_at_is_storage_stable`]). A signature whose pre-image cannot be
/// re-derived from the persisted row is strictly WORSE than no signature: every
/// receiver re-derives from its own row and reads the author's genuine
/// signature as FORGED, which drops the row. Callers that mint a row
/// themselves must stamp [`now_attestable_rfc3339`] (see `cli::store`,
/// `storage::consolidate`); a caller signing a row read back from storage
/// (`handlers::consolidate_federation`) degrades to an UNSIGNED `claimed` row
/// for a legacy non-canonical timestamp — reduced attestation, never a
/// forged-looking one.
///
/// # Errors
///
/// Surfaces a signing failure (e.g. the keypair is public-only) from
/// [`crate::identity::sign::sign_write`], or (#3422) a `created_at` that is not
/// the canonical storage-stable rendering of its instant.
pub fn sign_memory_write(
    keypair: &crate::identity::keypair::AgentKeypair,
    mem: &Memory,
    agent_id: &str,
) -> Result<Vec<u8>> {
    if !created_at_is_storage_stable(&mem.created_at) {
        return Err(crate::errors::refusal(
            "refusing to sign a write whose `created_at` is not the canonical \
             storage-stable RFC3339 UTC form (#3422): the signature could never be \
             re-derived from the persisted row on a postgres backend",
        ));
    }
    let content_hash = content_sha256(&mem.content);
    let user_meta_hash = canonical_user_metadata_sha256(&mem.metadata);
    let (expires_at, valid_from, valid_until) = canonical_write_temporal_fields(mem);
    let falsifiers_hash = canonical_falsifiers_hash_opt(mem);
    let write_v2 = build_write_v2_attrs(
        mem,
        agent_id,
        &content_hash,
        &user_meta_hash,
        expires_at.as_deref(),
        valid_from.as_deref(),
        valid_until.as_deref(),
        falsifiers_hash.as_ref(),
    );
    crate::identity::sign::sign_write_v2(keypair, &write_v2)
}

/// Fold the storage-funnel credential redaction into `mem` BEFORE the write is
/// signed, so the signed [`SignableWrite`] envelope commits to the SAME
/// `title`/`content` bytes the storage layer will persist.
///
/// Item 4 of the #1801→#1954 corrected design (5-agent vote `w9mr01vi8`): the
/// secret-screen redact (`db::insert` → [`crate::secret_screen::redact_memory_for_storage`])
/// mutates `content` (and `title`/`tags`) AFTER a naive sign, so the signature
/// (over `sha256(content)`) would become UNCONDITIONALLY Forged at every
/// receiver once the stored bytes diverge from the signed bytes. Redacting
/// FIRST guarantees `signed bytes == persisted bytes`; the storage funnel then
/// re-redacts idempotently (a no-op on already-clean bytes).
///
/// Zero-copy on the overwhelmingly common clean path:
/// [`crate::secret_screen::redact_memory_for_storage`] returns `None` (no
/// credential detected, or screening `Off`) and `mem` is left untouched.
pub fn redact_before_sign(mem: &mut Memory) {
    if let Some(redacted) = crate::secret_screen::redact_memory_for_storage(mem) {
        *mem = redacted;
    }
}

/// I/O-free core: resolve the [`AttestLevel`] for `mem` written by
/// `agent_id`, given the agent's bound key + an optional presented signature.
/// Does NOT mutate `mem` (the sibling [`stamp_attestation`] writes the level).
///
/// The signed surface is built from the memory itself —
/// `agent_id + namespace + title + kind + created_at + sha256(content)` —
/// recomputing `sha256(content)` over the PERSISTED bytes (never a presented
/// digest) so the signature commits to the row's identity-bearing fields. The
/// caller supplies `agent_id` explicitly (every write surface already resolved
/// it) rather than re-deriving it from metadata.
///
/// #2863 — factored out of [`stamp_attestation`] so the federation receive path
/// can reuse the EXACT same verification to decide whether to HONOR a
/// cryptographically-attested third-party claim; sharing this one function
/// guarantees the honor decision and the stamped `attest_level` cannot disagree.
///
/// # Errors
///
/// Surfaces [`crate::identity::verify::AttestError`] (forged signature,
/// attestation required but absent, malformed signature, corrupt bound
/// key) as an `anyhow::Error` so the write path rejects the store.
pub fn resolve_write_attest_level(
    mem: &Memory,
    agent_id: &str,
    bound_pubkey_b64: Option<&str>,
    signature: Option<&[u8]>,
    require: bool,
) -> Result<AttestLevel> {
    let content_hash = content_sha256(&mem.content);
    let user_meta_hash = canonical_user_metadata_sha256(&mem.metadata);
    let (expires_at, valid_from, valid_until) = canonical_write_temporal_fields(mem);
    let falsifiers_hash = canonical_falsifiers_hash_opt(mem);
    let write_v2 = build_write_v2_attrs(
        mem,
        agent_id,
        &content_hash,
        &user_meta_hash,
        expires_at.as_deref(),
        valid_from.as_deref(),
        valid_until.as_deref(),
        falsifiers_hash.as_ref(),
    );
    let write_v1 = SignableWrite {
        agent_id,
        namespace: &mem.namespace,
        title: &mem.title,
        kind: mem.memory_kind.as_str(),
        created_at: &mem.created_at,
        content_sha256: &content_hash,
    };
    crate::identity::verify::attest_write_v2(
        &write_v2,
        &write_v1,
        bound_pubkey_b64,
        signature,
        require,
    )
    .map_err(|e| crate::errors::refusal(format!("agent attestation failed: {e}")))
}

/// Resolve the [`AttestLevel`] for `mem` written by `agent_id` (via
/// [`resolve_write_attest_level`]) and, on success, stamp
/// `metadata.attest_level`.
///
/// # Errors
///
/// Surfaces [`crate::identity::verify::AttestError`] (forged signature,
/// attestation required but absent, malformed signature, corrupt bound
/// key) as an `anyhow::Error` so the write path rejects the store.
pub fn stamp_attestation(
    mem: &mut Memory,
    agent_id: &str,
    bound_pubkey_b64: Option<&str>,
    signature: Option<&[u8]>,
    require: bool,
) -> Result<AttestLevel> {
    let level = resolve_write_attest_level(mem, agent_id, bound_pubkey_b64, signature, require)?;

    if let Some(obj) = mem.metadata.as_object_mut() {
        obj.insert(
            "attest_level".to_string(),
            serde_json::Value::String(level.as_str().to_string()),
        );
    }
    Ok(level)
}

/// Re-verify a persisted/imported signature against timestamp-eligible key
/// history. Expanded eligibility can expose the predecessor and successor
/// around a rotation boundary; the signature itself must select exactly one.
/// Live admission must continue to use [`resolve_write_attest_level`] with the
/// current binding instead.
pub fn resolve_historical_write_attest_level(
    mem: &Memory,
    agent_id: &str,
    resolved: Option<&crate::models::pubkey_history::AttestationPubkeyAt>,
    signature: Option<&[u8]>,
    require: bool,
) -> Result<AttestLevel> {
    let Some(signature) = signature else {
        return resolve_write_attest_level(mem, agent_id, None, None, require);
    };
    let Some(resolved) = resolved else {
        return resolve_write_attest_level(mem, agent_id, None, Some(signature), require);
    };
    // NHI-P0-2 (#10830) — refuse any write signed by a revoked key BEFORE
    // checking active candidates or legacy fallbacks so a compromised key
    // can NEVER mint backdated `agent_attested` writes.
    for revoked in &resolved.revoked_pubkeys_b64 {
        if resolve_write_attest_level(mem, agent_id, Some(revoked), Some(signature), true).is_ok() {
            return Err(crate::errors::refusal(
                "write signature was minted by a revoked agent key (NHI-P0-2)",
            ));
        }
    }

    if !resolved.history_exists {
        if resolved.candidate_pubkeys_b64.len() > 1 {
            return Err(crate::errors::refusal(
                "legacy attestation lookup returned multiple keys",
            ));
        }
        if resolved.candidate_pubkeys_b64.is_empty() && !resolved.revoked_pubkeys_b64.is_empty() {
            return Err(crate::errors::refusal(
                "agent key has been revoked; refusing write attestation (NHI-P0-2)",
            ));
        }
        return resolve_write_attest_level(
            mem,
            agent_id,
            resolved.candidate_pubkeys_b64.first().map(String::as_str),
            Some(signature),
            require,
        );
    }

    let mut verified = 0_u8;
    for candidate in &resolved.candidate_pubkeys_b64 {
        crate::identity::keypair::decode_public_base64(candidate)
            .map_err(|_| crate::errors::refusal("corrupt pubkey history candidate"))?;
        if resolve_write_attest_level(mem, agent_id, Some(candidate), Some(signature), true).is_ok()
        {
            verified = verified.saturating_add(1);
        }
    }
    match verified {
        1 => Ok(AttestLevel::AgentAttested),
        0 => {
            if !resolved.revoked_pubkeys_b64.is_empty() {
                Err(crate::errors::refusal(
                    "no active (non-revoked) timestamp-eligible history key verifies the write signature (NHI-P0-2)",
                ))
            } else {
                Err(crate::errors::refusal(
                    "no timestamp-eligible history key verifies the write signature",
                ))
            }
        }
        _ => Err(crate::errors::refusal(
            "ambiguous pubkey history: multiple eligible keys verify the signature",
        )),
    }
}

/// [`stamp_attestation`] for persisted/imported historical re-verification.
pub fn stamp_historical_attestation(
    mem: &mut Memory,
    agent_id: &str,
    resolved: Option<&crate::models::pubkey_history::AttestationPubkeyAt>,
    signature: Option<&[u8]>,
    require: bool,
) -> Result<AttestLevel> {
    let level = resolve_historical_write_attest_level(mem, agent_id, resolved, signature, require)?;
    if let Some(obj) = mem.metadata.as_object_mut() {
        obj.insert(
            crate::models::field_names::ATTEST_LEVEL.to_string(),
            serde_json::Value::String(level.as_str().to_string()),
        );
    }
    Ok(level)
}
