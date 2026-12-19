// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure peer-URL normalisation and stable peer-ID derivation (#2442, #3654).
//!
//! Leaf module with zero imports from sibling federation modules.

/// #2442 — prefix of the stable, identity-derived [`PeerEndpoint::id`].
///
/// Two characters are load-bearing, neither is decoration:
///
/// * `h` ("hash") makes a minted id STRUCTURALLY unable to collide with the
///   pre-#2442 positional shape `peer-<digits>`. Hex nibbles are
///   all-decimal-digits a non-trivial fraction of the time, so without the
///   `h` a freshly minted id could impersonate a legacy DLQ routing key and
///   be misread by [`is_legacy_positional_peer_id`]. `h` is a constant, never
///   attacker-influenced, so no URL can be crafted to mint a legacy-looking
///   id.
/// * `1` is the DERIVATION VERSION, and it exists because the id is a durable
///   key. See [`PEER_ID_DERIVATION_DOMAIN`] — if the derivation ever changes,
///   the version must go to `2` so the shape is greppable and the two
///   generations are structurally distinguishable in a `federation_push_dlq`
///   table that will contain both.
const STABLE_PEER_ID_PREFIX: &str = "peer-h1";

/// #2442 — domain-separation + version tag hashed IN FRONT of the normalised
/// URL, so the peer id is not a bare `SHA-256(url)` that could alias any other
/// URL digest in the system, and so the derivation carries its own version.
///
/// This is the tripwire for the one failure mode that would otherwise be
/// silent and fleet-wide. [`normalize_peer_url`] is deliberately shared with
/// the duplicate-URL boot check, and those two consumers have OPPOSING
/// long-run requirements: the duplicate check should normalise MORE over time
/// (IDNA/punycode, default-port stripping, percent-decoding — all real
/// hardening for the `#341` double-count guarantee), whereas the id must
/// normalise IDENTICALLY FOREVER or every persisted DLQ row and `sync_state`
/// entry is orphaned. Whoever correctly hardens the normalisation MUST bump
/// this domain string and [`STABLE_PEER_ID_PREFIX`] to `v2`/`peer-h2` and
/// ship it as a migration. The frozen-digest golden test in
/// `tests/federation_stable_peer_id_2442.rs` exists precisely to go RED and
/// force that decision rather than let it happen by accident.
const PEER_ID_DERIVATION_DOMAIN: &[u8] = b"ai-memory:peer-id:v1\0";

/// #2442 — hex nibbles of the SHA-256 digest retained in a peer id.
///
/// **32 nibbles = 128 bits.** The sizing argument is a SECOND-PREIMAGE
/// argument, not a birthday argument, and that distinction is why this is
/// not the 12 nibbles a pure fleet-size calculation would suggest:
///
/// * The naive argument says 48 bits is plenty. v1.0.0 certifies 500–1000
///   agent clusters, i.e. TENS of federation peers; the birthday collision
///   probability at n peers is ≈ n²/2 ÷ 2⁴⁸, which at n = 100 is ≈ 1.8×10⁻¹¹
///   and even at a pathological n = 10 000 is ≈ 1.8×10⁻⁷.
/// * That argument is WRONG here, because the hash input is
///   OPERATOR-SUPPLIED and an adversary who can get one URL into
///   `--quorum-peers` picks it freely (only the trailing slash and ASCII case
///   are canonicalised — path, port, query and userinfo all survive). The
///   profitable target is a peer that has been REMOVED from the config but
///   whose rows are still sitting in `federation_push_dlq`: grind a URL whose
///   id equals the departed peer's, and `push_dlq::replay_once` hands you
///   another tenant's queued payloads. That is a second-preimage search
///   against one fixed digest — ≈ 2⁴⁸ SHA-256 evaluations, hours of commodity
///   GPU time — and the boot-time collision guard below CANNOT see it,
///   because the victim is not in the config to be compared against.
/// * At 128 bits that search is ≈ 2¹²⁸ and infeasible for any adversary. A
///   *free* collision (both URLs attacker-chosen) is still the 64-bit
///   birthday bound, but a free collision buys nothing: hijacking requires
///   colliding with a SPECIFIC existing peer's URL.
/// * The id must nevertheless stay SHORT and FIXED-WIDTH — it is a durable
///   routing key in `federation_push_dlq.peer_id` and `sync_state.peer_id`,
///   and a structured log field. `peer-h1` + 32 = 39 ASCII characters,
///   bounded and constant. Since #3654 the id IS a Prometheus label (the
///   per-peer freshness series in `federation::freshness`), and that is fine
///   for the same reason: the label space is bounded by configured
///   membership, not by the digest width, so widening the digest costs no
///   cardinality.
const STABLE_PEER_ID_HASH_NIBBLES: usize = 32;

/// #2442 — canonical form of a peer URL for IDENTITY purposes.
///
/// This is the single source of truth shared by two callers that MUST agree:
/// the duplicate-URL boot refusal (Ultrareview #341) and [`stable_peer_id`].
/// If they disagreed, two spellings the duplicate check considers identical
/// could mint two different ids — splitting one peer's DLQ rows across two
/// routing keys — or, worse, two spellings it considers distinct could mint
/// one id and MERGE two peers' rows.
///
/// Deliberately NOT used to build `sync_push_url`: lowercasing is safe for
/// scheme+host comparison but would corrupt a case-sensitive path.
#[must_use]
pub(crate) fn normalize_peer_url(raw: &str) -> String {
    raw.trim_end_matches('/').to_ascii_lowercase()
}

/// #2442 — mint the stable, position-independent [`PeerEndpoint::id`].
///
/// ## Why this exists
///
/// The pre-#2442 id was `format!("peer-{i}")` — the `.enumerate()` index of
/// the `--quorum-peers` flag. That id is not a label; it is the DURABLE
/// routing key of the federation push DLQ (`federation_push_dlq.peer_id`,
/// enqueued in `sync.rs`, resolved in `push_dlq::replay_once` by
/// `config.peers.iter().find(|p| p.id == row.peer_id)`) AND the key of the
/// persisted catch-up vector clock (`sync_state`, see `receive.rs`).
///
/// Decommissioning one peer shifted every higher index down by one, so a row
/// queued for the old `peer-3` resolved to a DIFFERENT HOST, was POSTed
/// there, and was then stamped `replayed_at`. That is cross-tenant content
/// disclosure and silent write loss from an ordinary operator action.
///
/// ## Contract
///
/// The output is a pure, total function of the peer's NORMALISED URL and of
/// nothing else. It is therefore stable under adding, removing, or reordering
/// peers — the property the DLQ needs. Because DLQ rows and `sync_state`
/// entries minted under this id outlive the process, the derivation is a
/// FROZEN WIRE FORMAT: `STABLE_PEER_ID_PREFIX` + the first
/// `STABLE_PEER_ID_HASH_NIBBLES` lowercase hex nibbles of
/// `SHA-256(normalize_peer_url(raw))`. Changing the hash, the truncation
/// length, or [`normalize_peer_url`] re-keys every persisted row and MUST be
/// treated as a migration, not a refactor.
///
/// SHA-256 (not blake3, not a non-cryptographic hash) because the input is
/// operator-supplied: second-preimage resistance is the property that stops a
/// crafted peer URL from being ground to collide with an existing peer's id
/// and hijack its queued rows. A non-cryptographic hash (fnv/xxhash) would be
/// collidable in milliseconds by anyone who can propose a peer URL, which
/// disqualifies it for a routing key regardless of its speed.
#[must_use]
pub(crate) fn stable_peer_id(raw: &str) -> String {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(PEER_ID_DERIVATION_DOMAIN);
    hasher.update(normalize_peer_url(raw).as_bytes());
    let mut id = String::with_capacity(STABLE_PEER_ID_PREFIX.len() + STABLE_PEER_ID_HASH_NIBBLES);
    id.push_str(STABLE_PEER_ID_PREFIX);
    id.push_str(&hex::encode(hasher.finalize())[..STABLE_PEER_ID_HASH_NIBBLES]);
    id
}

/// #2442 — first peer id minted twice, if any. Pure and total so the
/// fail-closed branch in [`FederationConfig::build`] is unit-testable without
/// standing up a reqwest client (same reason `resolve_daemon_signing_key` was
/// extracted below).
///
/// Returns `Some((first_url, duplicate_url, shared_id))`.
#[must_use]
pub(crate) fn first_peer_id_collision<'a>(
    ids: &[(&'a str, &'a str)],
) -> Option<(&'a str, &'a str, &'a str)> {
    let mut seen: std::collections::HashMap<&str, &str> =
        std::collections::HashMap::with_capacity(ids.len());
    for (id, url) in ids {
        if let Some(previous) = seen.insert(id, url) {
            return Some((previous, url, id));
        }
    }
    None
}

/// #3654 — true when `peer_id` has exactly the shape [`stable_peer_id`]
/// mints: [`STABLE_PEER_ID_PREFIX`] followed by
/// [`STABLE_PEER_ID_HASH_NIBBLES`] lowercase hex nibbles. Such an id is
/// short, fixed-width and carries no part of the peer URL, so it is safe to
/// use verbatim as a metric label.
#[must_use]
pub fn is_minted_peer_id(peer_id: &str) -> bool {
    peer_id
        .strip_prefix(STABLE_PEER_ID_PREFIX)
        .is_some_and(|rest| {
            rest.len() == STABLE_PEER_ID_HASH_NIBBLES
                && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// #3667 in the #3711 idiom — the peer-id collision refusal, rendered from
/// the allowlist: each peer as its origin + path (the #3675 identity),
/// never its userinfo or query. Pure so the RENDERING is pinned directly;
/// the collision itself is a 128-bit SHA-256 prefix collision that no
/// caller-reachable pair of URLs can drive (two spellings that normalise
/// identically are caught by the duplicate check first), so there is no
/// honest end-to-end pin for it — only for what it would say.
#[must_use]
pub(crate) fn peer_id_collision_refusal(first_raw: &str, duplicate_raw: &str, id: &str) -> String {
    let first = crate::url_display::url_origin_and_path(first_raw);
    let duplicate = crate::url_display::url_origin_and_path(duplicate_raw);
    format!(
        "federation peer-id collision in --quorum-peers: {first} and {duplicate} both \
         derive the stable peer id {id} — refusing to start, because a shared routing \
         key would merge the two peers' federation_push_dlq rows and deliver queued \
         writes to the wrong host (#2442). Change one peer's URL spelling."
    )
}

/// #2442 — true when `peer_id` carries the pre-#2442 POSITIONAL shape
/// `peer-<decimal digits>`.
///
/// Used by the DLQ replay worker to tell "this row was written by a binary
/// that keyed on the flag index" apart from "the operator removed this peer".
/// Both leave the row unresolvable, but only the first is an upgrade artifact
/// with a mechanical remediation, and conflating them sends operators hunting
/// for a decommission that never happened.
///
/// Cannot false-positive on a minted id: every minted id starts with
/// `peer-h` and `h` is not a decimal digit.
#[must_use]
pub fn is_legacy_positional_peer_id(peer_id: &str) -> bool {
    peer_id
        .strip_prefix("peer-")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}
