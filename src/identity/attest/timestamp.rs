// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Storage-stable RFC3339 timestamp canonicalization and skew constants
//! for [`crate::identity::attest`].

use anyhow::Result;

/// Bounded freshness window (seconds) for a remote-caller-supplied
/// `created_at` on a *signed* store (#626 Layer-3, C7).
///
/// The signed [`SignableWrite`] envelope commits to `created_at`, which the
/// server normally stamps with `now()`. A remote signer therefore cannot
/// predict it and must supply the timestamp it actually signed. The server
/// adopts that value verbatim only when it falls within ±this many seconds
/// of `now()` — bounding both replay (a stale timestamp) and post-dating (a
/// future timestamp) while leaving room for ordinary clock skew + transit.
pub const ATTEST_CREATED_AT_SKEW_SECS: i64 = 300;

/// #3422 (data-integrity, cross-backend signature stability) — canonicalize a
/// `created_at` into the ONE byte-form BOTH storage backends persist and return
/// verbatim.
///
/// The divergence this closes: [`SignableWrite`] commits to `created_at` as
/// TEXT, and every re-verification (the store gate itself, and
/// `federation_receive::apply_inbound_write_attestation` on a relayed row)
/// re-derives the envelope from the PERSISTED row. SQLite stores `created_at`
/// in a `TEXT` column and returns the attested string byte-for-byte; postgres
/// stores it in `TIMESTAMPTZ` (microsecond int8) and re-renders the readback
/// through `chrono::DateTime::<Utc>::to_rfc3339()`. So a write attested with
/// `"2026-09-01T12:00:00Z"` (or with chrono's 9-digit nanosecond rendering)
/// comes back out of postgres as `"2026-09-01T12:00:00+00:00"` — different
/// bytes, a different canonical CBOR pre-image, and an Ed25519 signature that
/// can never be re-derived from the row again. The receive path then reads the
/// author's genuine signature as FORGED and SKIPS the row: silent, unrecoverable
/// data loss on a value the peer sent correctly.
///
/// The canonical form is `parse-as-RFC3339 → UTC → truncate to microseconds →
/// to_rfc3339()`, i.e. chrono's `SecondsFormat::AutoSi` fractional digits with
/// the `+00:00` offset. That is *exactly* what the postgres readback emits
/// (`store/postgres.rs` maps every `created_at` column through `to_rfc3339()`),
/// so a string equal to its own canonical form survives BOTH backends
/// unchanged: sqlite stores the bytes verbatim, and postgres truncates nothing
/// it has not already truncated and re-renders identically.
///
/// This deliberately differs from #3281's `storage::canonicalize_valid_until_stamp`,
/// which renders the `Z` (zulu) suffix: `valid_until`'s audit-leaf pre-image is
/// derived from the canonical STRING on both backends (never from a DB
/// readback), so #3281 was free to pick the wire-friendlier `Z`. `created_at`
/// has no such freedom — the postgres readback IS the pre-image, and it emits
/// `+00:00`. Rendering `Z` here would re-introduce the very divergence this
/// closes.
///
/// Returns `None` for an unparseable timestamp (the caller refuses; a value
/// postgres would reject at its `::TIMESTAMPTZ` bind must never enter a signed
/// envelope).
#[must_use]
pub fn canonicalize_attested_created_at(raw: &str) -> Option<String> {
    chrono::DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|dt| canonical_created_at_stamp(dt.with_timezone(&chrono::Utc)))
}

/// #3422 — the ONE rendering of an instant, shared by
/// [`canonicalize_attested_created_at`], [`now_attestable_rfc3339`] and the
/// signed-write funnels, so no caller can drift from the storage-stable form.
///
/// Microsecond truncation matches what `TIMESTAMPTZ` durably keeps; `to_rfc3339`
/// (`SecondsFormat::AutoSi`, `+00:00`) matches what the postgres readback
/// re-renders.
#[must_use]
pub(crate) fn canonical_created_at_stamp(instant: chrono::DateTime<chrono::Utc>) -> String {
    crate::models::sal_pure::truncate_to_microseconds(instant).to_rfc3339()
}

/// #3422 — is `raw` byte-identical to its own canonical form, i.e. will BOTH
/// backends return exactly these bytes after a store/read round-trip?
///
/// This is the fail-closed predicate the signing and signature-adoption funnels
/// gate on: a `created_at` that fails it CANNOT carry a re-derivable signature
/// on postgres, so no signature is ever minted over it and no presented
/// signature is ever accepted for it.
#[must_use]
pub fn created_at_is_storage_stable(raw: &str) -> bool {
    canonicalize_attested_created_at(raw).is_some_and(|canonical| canonical == raw)
}

/// #3422 — `now` in the one storage-stable `created_at` form, for every write
/// funnel that mints a row which may later be signed (directly, or by the
/// federated-consolidate self-attestation on the read-back row).
///
/// `chrono::Utc::now().to_rfc3339()` renders nanoseconds on Linux; postgres
/// `TIMESTAMPTZ` cannot store them, so a row stamped that way is unsignable on
/// a postgres deployment (and a sqlite-authored one becomes unverifiable the
/// moment it federates to a postgres peer).
#[must_use]
pub fn now_attestable_rfc3339() -> String {
    canonical_created_at_stamp(chrono::Utc::now())
}

/// #7565 / #7658 — payload hash of the `memory_link.created` audit row for a
/// consolidate tombstone `derived_from` edge written at `edge_instant`.
///
/// The edge column keeps microseconds, so the pre-image commits to the
/// microsecond-truncated stamp (for `created_at` and `valid_from`); a hash over
/// the untruncated `to_rfc3339()` could not be re-derived from the stored edge.
/// Pure, so a test can feed a fixed instant with sub-microsecond nanoseconds.
///
/// # Errors
///
/// Returns the CBOR encode error.
pub fn consolidate_edge_audit_payload_hash(
    src_id: &str,
    dst_id: &str,
    edge_instant: chrono::DateTime<chrono::Utc>,
) -> Result<Vec<u8>> {
    let stamp = canonical_created_at_stamp(edge_instant);
    let signable = crate::identity::sign::SignableLink {
        src_id,
        dst_id,
        relation: crate::models::MemoryLinkRelation::DerivedFrom.as_str(),
        observed_by: None,
        created_at: Some(stamp.as_str()),
        valid_from: Some(stamp.as_str()),
        valid_until: None,
    };
    let cbor = crate::identity::sign::canonical_cbor(&signable)?;
    Ok(crate::signed_events::payload_hash(&cbor))
}
