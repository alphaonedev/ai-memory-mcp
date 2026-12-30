// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #1756 / #1719 item 2 — extract a row's per-memory CRDT vector clock
/// from its `metadata.version_vector` key. An absent or malformed value
/// yields the empty clock (`VectorClock::default()`), which is the
/// minimal lattice element ("never observed anything") — so legacy rows
/// that predate the clock merge byte-identically to today.
pub(super) fn parse_version_vector(metadata: &Value) -> VectorClock {
    metadata
        .get(field_names::VERSION_VECTOR)
        .and_then(|v| serde_json::from_value::<VectorClock>(v.clone()).ok())
        .unwrap_or_default()
}

/// #10397 — maximum forward clock skew (seconds) a local write's caller-supplied
/// `updated_at` may carry above the node's own write clock before the local
/// `version_vector` stamp is clamped to the node's write clock.
///
/// Prevents a local caller from forging a far-future `updated_at` (e.g. year
/// 2099 / 9999) into `metadata.version_vector` to permanently win later
/// federation conflicts, while permitting normal minor clock skew (up to 5
/// minutes) and preserving exact historical/past timestamps.
pub const LOCAL_VERSION_VECTOR_MAX_FUTURE_SKEW_SECS: i64 = 300;

/// #10397 — derive `metadata.version_vector` on a LOCAL write funnel.
///
/// Unlike [`stamp_version_vector`] (which preserves source-row vector entries
/// for import/restore paths), this function:
/// 1. Drops any caller-supplied `metadata.version_vector` (forged local
///    counters and foreign-peer entries cannot enter via a local write).
/// 2. Seeds the clock solely from `prior_stored_metadata`'s `version_vector`
///    (the existing stored row in the database when updating/superseding;
///    `None` on a fresh row).
/// 3. Bounds `at` against `write_now + LOCAL_VERSION_VECTOR_MAX_FUTURE_SKEW_SECS`:
///    any timestamp strictly beyond that ceiling (or unparseable) is clamped
///    to `write_now` (the node's own canonical microsecond UTC write clock).
/// 4. Advances `node_id` via monotonic [`VectorClock::observe`].
pub fn stamp_local_version_vector(
    metadata: &mut Value,
    prior_stored_metadata: Option<&Value>,
    node_id: &str,
    at: &str,
    write_now: chrono::DateTime<chrono::Utc>,
) {
    let Some(obj) = metadata.as_object_mut() else {
        return;
    };
    obj.remove(field_names::VERSION_VECTOR);
    if node_id.is_empty() {
        return;
    }
    let mut clock = prior_stored_metadata
        .map(parse_version_vector)
        .unwrap_or_default();
    let max_allowed =
        write_now + chrono::Duration::seconds(LOCAL_VERSION_VECTOR_MAX_FUTURE_SKEW_SECS);
    let bounded_at: std::borrow::Cow<'_, str> = match chrono::DateTime::parse_from_rfc3339(at) {
        Ok(parsed) if parsed.with_timezone(&chrono::Utc) <= max_allowed => {
            let utc = parsed.with_timezone(&chrono::Utc);
            let canonical = crate::models::write_clock::WriteClock::from_instant(
                utc,
                field_names::UPDATED_AT,
                at,
            )
            .map_or_else(
                |_| crate::models::sal_pure::truncate_to_microseconds(utc).to_rfc3339(),
                crate::models::write_clock::WriteClock::canonical,
            );
            std::borrow::Cow::Owned(canonical)
        }
        _ => {
            let canonical = crate::models::write_clock::WriteClock::from_instant(
                write_now,
                field_names::UPDATED_AT,
                "",
            )
            .map_or_else(
                |_| crate::models::sal_pure::truncate_to_microseconds(write_now).to_rfc3339(),
                crate::models::write_clock::WriteClock::canonical,
            );
            std::borrow::Cow::Owned(canonical)
        }
    };
    clock.observe(node_id, bounded_at.as_ref());
    if let Ok(vc_value) = serde_json::to_value(&clock) {
        obj.insert(field_names::VERSION_VECTOR.to_string(), vc_value);
    }
}

/// #1757 / #1719 item 2b — advance the LOCAL node's component of a row's
/// per-memory vector clock at local-authorship write time, in place on
/// `metadata.version_vector`.
///
/// Monotonic ([`VectorClock::observe`] = per-peer max), so a re-stamp
/// never regresses an entry. A no-op when `node_id` is empty or
/// `metadata` is not a JSON object. **Vector-clock discipline:** only a
/// LOCAL write advances this node's own component — the federation
/// *receive* write paths (`insert_if_newer` / `merge_inbound`) must NOT
/// call this; they learn other nodes' components solely via the
/// pointwise-max merge in [`merge_memory`].
pub fn stamp_version_vector(metadata: &mut Value, node_id: &str, at: &str) {
    if node_id.is_empty() {
        return;
    }
    let mut clock = parse_version_vector(metadata);
    clock.observe(node_id, at);
    if let (Some(obj), Ok(vc_value)) = (metadata.as_object_mut(), serde_json::to_value(&clock)) {
        obj.insert(field_names::VERSION_VECTOR.to_string(), vc_value);
    }
}

/// #1719 item 3a — trust rank of a row's stamped `metadata.attest_level`
/// for the attested-identity LWW tiebreak. A `claimed` / unsigned /
/// absent level is the floor (0); a verified `agent_attested` level
/// outranks it (1).
///
/// Reads the row's OWN stamped string. The federation merge boundary
/// (`merge_inbound`) calls [`sanitize_inbound_attestation`] on the
/// untrusted remote first, so a peer can NOT win this tiebreak by
/// self-asserting `agent_attested` — only the receiver's own stored
/// local level can win on attestation.
pub(super) fn attest_rank(m: &Memory) -> u8 {
    let level = if m
        .metadata
        .get(field_names::ATTEST_LEVEL)
        .and_then(Value::as_str)
        == Some(AttestLevel::AgentAttested.as_str())
    {
        AttestLevel::AgentAttested
    } else {
        AttestLevel::Claimed
    };
    level.rank()
}

/// #1719 item 3a — neutralize an UNTRUSTED inbound row's self-asserted
/// `metadata.attest_level` to `claimed` before it is merged, so a peer
/// cannot win the attested-identity LWW tiebreak by self-asserting a
/// verified level. The local (receiver-stored) row keeps its own level.
///
/// Returns a sanitized clone; the key is only rewritten when it is
/// already present (so no `attest_level` key is introduced on a row that
/// never carried one — its rank is the `claimed` floor either way).
/// Applied identically by both adapters' `merge_inbound` so there is no
/// per-backend trust drift.
#[must_use]
pub fn sanitize_inbound_attestation(inbound: &Memory) -> Memory {
    let mut sanitized = inbound.clone();
    if let Some(obj) = sanitized.metadata.as_object_mut()
        && obj.contains_key(field_names::ATTEST_LEVEL)
    {
        obj.insert(
            field_names::ATTEST_LEVEL.to_string(),
            Value::String(AttestLevel::Claimed.as_str().to_string()),
        );
    }
    sanitized
}

/// #2863 — re-assert the RECEIVER-VERIFIED `agent_attested` level onto a merged
/// row when `receiver_verified` is set AND the merged row's `SignableWrite`
/// surface + `write_signature` is byte-identical to `verified_inbound` (the row
/// the federation receive path already verified against the origin author's
/// LOCALLY-ENROLLED key). [`sanitize_inbound_attestation`] correctly neutralizes
/// the inbound level for the LWW TIEBREAK — a peer must never win by
/// self-asserting `agent_attested` — but that must not DEMOTE a level THIS node
/// INDEPENDENTLY verified over the persisted bytes (env #94). Applied on the
/// merged row INSIDE the merge transaction and BEFORE the content-sealing write,
/// so the plaintext surface compare holds on at-rest-encrypted deployments too
/// (the `content` column becomes ciphertext only AFTER the write) and there is
/// no non-atomic crash window that could strand a TERMINAL tombstone at
/// `claimed`. `receiver_verified` is the caller's trust signal
/// (`row_is_agent_attested` of the row AFTER `apply_inbound_write_attestation`,
/// which always overwrites `attest_level` with THIS node's verdict); every
/// NON-receive caller passes `false` for a byte-identical legacy merge.
#[must_use]
pub fn reassert_verified_attestation(
    mut merged: Memory,
    verified_inbound: &Memory,
    receiver_verified: bool,
) -> Memory {
    if is_verified_signed_unit(&merged, verified_inbound, receiver_verified)
        && let Some(obj) = merged.metadata.as_object_mut()
    {
        obj.insert(
            field_names::ATTEST_LEVEL.to_string(),
            Value::String(AttestLevel::AgentAttested.as_str().to_string()),
        );
    }
    merged
}

/// #4208 — did the VERIFIED inbound's signed content actually WIN the merge,
/// i.e. is every text field it signed over now what the stored row shows?
///
/// The route-OUT dequarantine-on-attest (#1948) may only release a quarantined
/// row whose visible content IS the verified unit's. A validly signed inbound
/// that LOSES the newer-wins merge leaves the local (never-attested)
/// title/content on the row; a signature over different bytes proves nothing
/// about it. Compared: `content`, `title`, `namespace`, `memory_kind` and the
/// `metadata.agent_id` author (non-empty). NOT compared, by design: `created_at`
/// (the merge keeps the LOCAL genesis instant, immutable) and the
/// `write_signature` metadata key (the CRDT metadata merge may keep either
/// side's) — neither changes the text a release would make visible. Fail
/// closed on a missing author.
///
/// Defence in depth (#4208, ERRORS-09): the inbound must itself be
/// `agent_attested` (this node's verified verdict). The receive callers already
/// gate on it, but a release primitive must never rely on its caller, so an
/// unattested inbound never matches here.
#[must_use]
pub fn persisted_is_verified_unit(persisted: &Memory, verified_inbound: &Memory) -> bool {
    let author = |m: &Memory| {
        m.metadata
            .get(param_names::AGENT_ID)
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let signer = author(verified_inbound);
    let attested = verified_inbound
        .metadata
        .get(field_names::ATTEST_LEVEL)
        .and_then(Value::as_str)
        == Some(crate::models::attest_level::AttestLevel::AgentAttested.as_str());
    attested
        && persisted.content == verified_inbound.content
        && persisted.title == verified_inbound.title
        && persisted.namespace == verified_inbound.namespace
        && persisted.memory_kind == verified_inbound.memory_kind
        && signer.as_deref().is_some_and(|s| !s.is_empty())
        && author(persisted) == signer
}

/// #2863 / #9150 — is `merged` the exact signed unit THIS receiver verified
/// (`receiver_verified` and a byte-identical signed surface)? The #1948
/// route-OUT release of a quarantine admits only such a row through the
/// receiver merge barrier (`crate::storage::receiver_merge_barrier`).
#[must_use]
pub fn is_verified_signed_unit(
    merged: &Memory,
    verified_inbound: &Memory,
    receiver_verified: bool,
) -> bool {
    receiver_verified && signed_surface_matches(merged, verified_inbound)
}

/// #2863 — do two rows carry a byte-identical 6-field `SignableWrite` surface
/// (`agent_id` + `namespace` + `title` + `memory_kind` + `created_at` +
/// `content`) AND the same non-empty `write_signature`? The signature commits to
/// `sha256(content)` + the other five fields, so an identical signature over an
/// identical surface proves the persisted merged row IS the exact coherent
/// signed unit the receiver verified — never a field-wise CRDT accretion
/// (a "Frankenstein" row) nor a distinct signed unit. A missing/empty signature
/// or agent_id on either side is a non-match (fail-closed).
pub(super) fn signed_surface_matches(a: &Memory, b: &Memory) -> bool {
    fn meta_str<'m>(m: &'m Memory, key: &str) -> Option<&'m str> {
        m.metadata.get(key).and_then(Value::as_str)
    }
    // `created_at` compared by INSTANT, not bytes: a lossless RFC3339
    // re-rendering (e.g. postgres round-tripping `TIMESTAMPTZ` back to the wire,
    // or `Z` vs `+00:00`) represents the SAME signed instant and must still
    // match, while a genuinely different `created_at` (a Frankenstein whose
    // timestamp came from a distinct row) is rejected — so the two backends
    // cannot drift on the rendering seam. Unparseable values fall back to byte
    // equality (fail-closed on the pathological case).
    let created_at_eq = match (
        chrono::DateTime::parse_from_rfc3339(&a.created_at),
        chrono::DateTime::parse_from_rfc3339(&b.created_at),
    ) {
        (Ok(x), Ok(y)) => x == y,
        _ => a.created_at == b.created_at,
    };
    let sig_a = meta_str(a, field_names::WRITE_SIGNATURE);
    let agent_a = meta_str(a, param_names::AGENT_ID);
    a.content == b.content
        && a.title == b.title
        && a.namespace == b.namespace
        && created_at_eq
        && a.memory_kind == b.memory_kind
        && agent_a == meta_str(b, param_names::AGENT_ID)
        && agent_a.is_some_and(|s| !s.is_empty())
        && sig_a == meta_str(b, field_names::WRITE_SIGNATURE)
        && sig_a.is_some_and(|s| !s.is_empty())
}

/// #1755 item 3b — cap an UNTRUSTED inbound row's `updated_at` to a
/// freshness ceiling (`now + skew_secs`) before it is merged, so a
/// federated relay cannot post-date `updated_at` — the PRIMARY LWW
/// tiebreak key — far into the future to clobber genuinely-newer local
/// rows. The signed envelope can't bind `updated_at` (it is system-mutated
/// after signing and not client-known at sign time), so a receive-boundary
/// freshness clamp — mirroring the `created_at` ±`ATTEST_CREATED_AT_SKEW_SECS`
/// window and the [`sanitize_inbound_attestation`] hook — is the
/// proportionate defense. Honest clock-skew (a few seconds) is untouched;
/// only an absurdly-future `updated_at` is clamped, bounding the relay's
/// post-dating reach from unbounded to `skew_secs`.
///
/// Takes the already-sanitized inbound by value (one clone for the whole
/// receive-boundary preparation). A malformed `now` / `updated_at` is a
/// no-op — never break the merge on a parse error.
#[must_use]
pub fn clamp_inbound_updated_at(mut inbound: Memory, now_rfc3339: &str, skew_secs: i64) -> Memory {
    if let (Ok(now), Ok(updated)) = (
        chrono::DateTime::parse_from_rfc3339(now_rfc3339),
        chrono::DateTime::parse_from_rfc3339(&inbound.updated_at),
    ) {
        let ceiling = now + chrono::Duration::seconds(skew_secs);
        if updated > ceiling {
            // Wave-2 B14: rewrite ONLY a real far-future postdate.
            // Honest inbound `updated_at` is preserved BYTE-VERBATIM
            // (round-trip invariant). Z vs `+00:00` LWW is the
            // comparison key [`lww_updated_at_key`], not this clamp.
            inbound.updated_at =
                crate::validate::render_canonical_utc(ceiling.with_timezone(&chrono::Utc));
        }
    }
    inbound
}

#[cfg(test)]
mod clamp_canonical_tests_10637 {
    use super::clamp_inbound_updated_at;
    use crate::models::Memory;

    #[test]
    fn clamp_inbound_updated_at_emits_canonical_microsecond_z_10637() {
        let mem = Memory {
            updated_at: "2099-01-01T00:00:00Z".to_string(),
            ..Memory::default()
        };
        let clamped = clamp_inbound_updated_at(mem, "2026-07-01T12:00:00.123456789+00:00", 60);
        assert_eq!(
            clamped.updated_at, "2026-07-01T12:01:00.123456Z",
            "#10637: clamped timestamp must be canonical 6-digit microsecond UTC Z"
        );
    }
}
