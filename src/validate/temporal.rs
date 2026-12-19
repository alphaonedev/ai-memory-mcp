// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Result, bail};

use super::{MAX_DURATION_DAYS, is_valid_rfc3339};

pub fn validate_expires_at(expires_at: Option<&str>) -> Result<()> {
    if let Some(ts) = expires_at {
        if !is_valid_rfc3339(ts) {
            bail!("expires_at is not valid RFC3339: '{ts}'");
        }
        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ts)
            && dt < chrono::Utc::now()
        {
            bail!("expires_at is in the past");
        }
    }
    Ok(())
}

pub fn validate_ttl_secs(ttl: Option<i64>) -> Result<()> {
    if let Some(secs) = ttl {
        if secs <= 0 {
            bail!("ttl_secs must be positive (got {secs})");
        }
        if secs > 365 * crate::SECS_PER_DAY {
            bail!("ttl_secs exceeds maximum of 1 year");
        }
    }
    Ok(())
}

/// Validate a caller-controlled day count and subtract it from `now` using
/// checked `chrono` operations.
///
/// `minimum` expresses the surface contract: confidence calibration passes
/// `0`, while the archive retention bound ([`super::RetentionDays`], #9945) passes
/// `1`. The upper bound is always
/// [`MAX_DURATION_DAYS`].
///
/// # Errors
///
/// Returns an error when `days` lies outside `minimum..=MAX_DURATION_DAYS`,
/// cannot form a `chrono::TimeDelta`, or would underflow `now`.
pub fn checked_days_ago(
    now: chrono::DateTime<chrono::Utc>,
    field: &str,
    days: i64,
    minimum: i64,
) -> Result<chrono::DateTime<chrono::Utc>> {
    if days < minimum {
        if minimum == 0 {
            bail!("{field} must be non-negative (got {days})");
        }
        bail!("{field} must be at least {minimum} days (got {days})");
    }
    if days > MAX_DURATION_DAYS {
        bail!("{field} must not exceed {MAX_DURATION_DAYS} days (got {days})");
    }
    let delta = chrono::TimeDelta::try_days(days)
        .ok_or_else(|| anyhow::anyhow!("{field} duration is outside the supported range"))?;
    now.checked_sub_signed(delta)
        .ok_or_else(|| anyhow::anyhow!("{field} produces a timestamp outside the supported range"))
}

/// v1.0.0 #3366 — validate a caller-supplied RFC3339 timestamp used as a
/// lexicographic TEXT bound (`since` / `until` / `valid_at` /
/// `subscription_replay.since`). A non-RFC3339 string would silently
/// mis-filter (`garbage` → 0 rows, `not-a-date` → all rows, unix-epoch
/// digits → an arbitrary cutoff) rather than error. Refuse at the entry
/// surfaces so a malformed bound is a clear `400`/typed error.
///
/// After this returns `Ok`, the caller MUST bind
/// [`canonical_rfc3339`] / [`canonicalize_valid_time`] — not the raw
/// input. RFC3339 offsets (`+05:00`) pass this check but still
/// mis-order as TEXT against stored `Z` / `+00:00` bytes.
///
/// # Errors
/// Returns an error when `value` is not a parseable RFC3339 timestamp.
pub fn validate_rfc3339_timestamp(field: &str, value: &str) -> Result<()> {
    if !is_valid_rfc3339(value) {
        bail!("{field} must be an RFC3339 timestamp (e.g. 2026-01-01T00:00:00Z)");
    }
    Ok(())
}

/// v1.0.0 #1834 — validate a claim-bitemporal AS-OF (`valid_at`) recall/list
/// query parameter. The value is canonicalized ([`canonicalize_valid_time`])
/// and then compared LEXICOGRAPHICALLY against the (canonical) stored RFC3339
/// `valid_from`/`valid_until` bounds, so a non-RFC3339 string would silently
/// mis-filter rather than error. Reject it at the entry surfaces (HTTP
/// recall/list handlers, MCP tools, CLI) so a malformed as-of is a clear
/// `400`/typed error, not a wrong-but-successful result set.
///
/// This validates the RFC3339 FORMAT ONLY, not interval ORDERING. When a store
/// caller supplies `valid_from > valid_until` (or `==`), the half-open
/// `[valid_from, valid_until)` interval is EMPTY by definition — no `valid_at`
/// instant satisfies `valid_from <= t < valid_until` — so the memory is simply
/// never returned on a `valid_at`-filtered recall. This is INTENTIONAL and
/// accepted (matching the `memory_update` `valid_until`-patch precedent, which
/// likewise does not enforce ordering): an empty interval DEGRADES to fewer
/// results, never WRONG results (North Star). It is a caller assertion, not a
/// corruption — the durable memory text is untouched — so the store surfaces
/// deliberately do NOT reject an inverted interval.
///
/// # Errors
/// Returns an error when `valid_at` is not a parseable RFC3339 timestamp.
pub fn validate_valid_at(valid_at: &str) -> Result<()> {
    validate_rfc3339_timestamp("valid_at", valid_at)
}

/// v1.0.1 #10741 — validate the optional `min_score` recall relevance floor.
///
/// Fail-closed: rejects `NaN`, `±inf`, and negative values so malformed
/// thresholds never silently mis-filter recall results. Any finite value
/// `>= 0.0` is accepted (including values `> 1.0`, which cleanly yield an
/// empty set or match boosted scores).
///
/// # Errors
/// Returns an error when `min_score` is non-finite or `< 0.0`.
pub fn validate_min_score(min_score: f64) -> Result<()> {
    if !min_score.is_finite() || min_score.is_sign_negative() {
        anyhow::bail!("min_score must be a finite number >= 0.0");
    }
    Ok(())
}

/// v1.0.0 #1834 (pre-ship 3x7 fix) — canonicalize a claim-bitemporal
/// VALID-time instant (`valid_from` / `valid_until` / `valid_at`) to the ONE
/// fixed UTC rendering the substrate stores and compares:
/// `YYYY-MM-DDTHH:MM:SS.ffffffZ` (`chrono::SecondsFormat::Micros`, `Z`
/// suffix — fixed width, microsecond precision, matching postgres
/// `timestamptz` resolution).
///
/// WHY: every #1834 predicate — the sqlite list/recall/hybrid/semantic SQL,
/// the HNSW Rust re-filter, and the postgres `::text` binds — compares these
/// columns LEXICOGRAPHICALLY as TEXT. RFC3339 admits many renderings of the
/// SAME instant (`Z` vs `+00:00`, variable fractional digits, non-UTC
/// offsets), and equal instants rendered differently order WRONGLY as bytes:
/// `…T00:00:00Z` > `…T00:00:00+00:00` (`'Z'` 0x5A > `'+'` 0x2B), and a
/// `+05:00` offset mis-orders by hours. Canonicalizing at every trust
/// boundary (store/update/federation/import funnels + the `valid_at` query
/// binds) makes byte comparison EXACTLY instant comparison, so the
/// documented start-inclusive / end-exclusive contract holds. On-disk legacy
/// renderings are normalized once by schema migration v86.
///
/// Returns `None` when `ts` is not parseable RFC3339 — callers keep the
/// original bytes in that case (degrade to prior behaviour, never destroy a
/// value the validation gates admitted).
#[must_use]
pub fn canonicalize_valid_time(ts: &str) -> Option<String> {
    chrono::DateTime::parse_from_rfc3339(ts.trim())
        .ok()
        .map(|dt| render_canonical_utc(dt.with_timezone(&chrono::Utc)))
}

/// v1.0.0 #2418 (L-EXPIRY-CANON) — the ONE renderer behind
/// [`canonicalize_valid_time`], exposed for the funnels that already hold a
/// `DateTime<Utc>` and would otherwise render it themselves.
///
/// WHY this exists rather than a second `to_rfc3339_opts` call at each site:
/// the sqlite `expires_at` / `valid_from` / `valid_until` columns are TEXT
/// compared LEXICOGRAPHICALLY, so the rendering IS the ordering contract. The
/// #1596 TTL-extension floors (`touch` / `touch_many` / `fold_recall_accesses`)
/// bind a Rust-side `now + extend` straight into
/// `expires_at = MAX(expires_at, ?N)` — a WRITE, not a read — and
/// `chrono`'s bare `to_rfc3339()` renders `+00:00` with an `AutoSi` fraction
/// (0/3/6/9 digits), so those funnels were re-introducing a non-canonical
/// rendering on every recall fold even after the v87 heal + the #2332
/// create/update-funnel canonicalization. One renderer, one contract.
#[must_use]
pub fn render_canonical_utc(dt: chrono::DateTime<chrono::Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// Option-in / lossy sibling of [`canonicalize_valid_time`]: `None` passes
/// through, a parseable value canonicalizes, an unparseable value is
/// preserved byte-for-byte (fail-safe — the funnel never erases data).
#[must_use]
pub fn canonical_valid_time_opt(v: Option<&str>) -> Option<String> {
    v.map(|s| canonicalize_valid_time(s).unwrap_or_else(|| s.to_string()))
}

/// Required-string sibling of [`canonical_valid_time_opt`]. Parseable
/// RFC3339 → micros+`Z` ([`render_canonical_utc`]); unparseable values
/// pass through byte-for-byte (fail-safe).
///
/// Used for query bounds (`since` / `until` filters), never for a stored
/// write clock: since #10403 every caller- or peer-clock write funnel on
/// both backends stores `updated_at`, `last_accessed_at` and
/// `confidence_decayed_at` through the one write clock
/// ([`crate::models::write_clock::WriteClock`]; on `SQLite` via
/// [`crate::models::write_clock::canonical_memory_clocks`]): one
/// canonical form, an unparseable value refused, never passed through.
/// `created_at` stays caller-signed-verbatim. The
/// newer-wins comparison is on the instant
/// ([`crate::models::write_clock::clock_newer`]), not on this text.
#[must_use]
pub fn canonical_rfc3339(ts: &str) -> String {
    canonicalize_valid_time(ts).unwrap_or_else(|| ts.to_string())
}

/// Validate `expires_at` format only (no past-date check). Used by update path.
pub fn validate_expires_at_format(ts: &str) -> Result<()> {
    if !is_valid_rfc3339(ts) {
        bail!("expires_at is not valid RFC3339: '{ts}'");
    }
    Ok(())
}
