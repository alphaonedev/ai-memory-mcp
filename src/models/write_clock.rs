// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10403 / #9949 — the ONE write clock BOTH storage backends store.
//!
//! A write funnel that takes a caller or peer `updated_at` builds a
//! [`WriteClock`] from it and stores [`WriteClock::canonical`]: on `SQLite`
//! that text goes into the `TEXT` column, on `PostgreSQL` the instant goes into
//! the `timestamptz` column, whose read gives back the same text. So the same
//! input gives the same stored instant AND the same read-back text on both
//! backends, and a backup of either restores byte-for-byte on the other.
//!
//! The canonical form is `DateTime::<Utc>::to_rfc3339()` of the normalised
//! instant: the `+00:00` offset and 0, 3 or 6 fraction digits. A value that
//! cannot be parsed is refused with an exact [`WriteClockError`]; it is never
//! stored and never replaced by the wall clock.
//!
//! Rows stored before #10403 keep their bytes (no boot or migrate path
//! rewrites a stored timestamp, GA standard 1). Every newer-wins comparison
//! therefore orders by the instant ([`clock_key`], and its `SQLite` twin, the
//! `rfc3339_epoch_micros` scalar function), never by the text, so a legacy
//! `Z` or offset row still orders correctly against a canonical one.

use chrono::{DateTime, Timelike, Utc};

/// Nanoseconds in one second: a chrono leap second carries a nanosecond
/// field of at least this.
pub const NANOS_PER_SEC: u32 = 1_000_000_000;

/// The UTC years an RFC 3339 timestamp can name (four digits). A stored
/// instant outside them reads back as text no RFC 3339 parser takes, so a
/// backup of the row could never be restored.
pub const RFC3339_YEARS: std::ops::RangeInclusive<i32> = 0..=9999;

/// The longest caller timestamp a write funnel parses. The longest
/// meaningful RFC 3339 text (`9999-12-31T23:59:60.999999999+23:59`) is 35
/// bytes; anything over this ceiling is refused before parsing, so a refusal
/// never echoes an unbounded input.
pub const MAX_CLOCK_TEXT_BYTES: usize = 64;

/// Why a timestamp was refused at a write funnel. Each variant renders the
/// exact reason both backends report (`StoreError::IntegrityFailed`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WriteClockError {
    /// The text is longer than [`MAX_CLOCK_TEXT_BYTES`].
    TooLong {
        /// The field the text was given for.
        field: &'static str,
        /// The text's length in bytes.
        len: usize,
    },
    /// The text is not an RFC 3339 timestamp.
    Unparseable {
        /// The text, control characters escaped.
        text: String,
        /// The parser's reason.
        reason: String,
    },
    /// Folding a leap second leaves the representable range.
    Unrepresentable {
        /// The field or source of the instant.
        what: String,
        /// The input as given.
        shown: String,
    },
    /// The UTC year is outside [`RFC3339_YEARS`].
    YearOutOfRange {
        /// The field or source of the instant.
        what: String,
        /// The input as given.
        shown: String,
        /// The normalised instant in UTC.
        utc: String,
    },
}

impl std::fmt::Display for WriteClockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLong { field, len } => write!(
                f,
                "{field} is {len} bytes, over the {MAX_CLOCK_TEXT_BYTES}-byte ceiling of an RFC \
                 3339 timestamp"
            ),
            Self::Unparseable { text, reason } => {
                write!(f, "invalid rfc3339 timestamp {text}: {reason}")
            }
            Self::Unrepresentable { what, shown } => write!(
                f,
                "{what} {shown} names no instant a timestamptz column stores"
            ),
            Self::YearOutOfRange { what, shown, utc } => write!(
                f,
                "{what} {shown} is {utc} in UTC, outside the years 0000 to 9999 an RFC 3339 \
                 timestamp can name"
            ),
        }
    }
}

impl std::error::Error for WriteClockError {}

/// #10407 — `true` iff a `StoreError::IntegrityFailed { detail }` string was
/// rendered by [`WriteClockError`] (permanent peer-row clock refusal, as
/// opposed to a local operational/at-rest seal failure).
#[must_use]
pub fn is_write_clock_refusal_detail(detail: &str) -> bool {
    detail.contains("ceiling of an RFC 3339 timestamp")
        || detail.starts_with("invalid rfc3339 timestamp ")
        || detail.contains("names no instant a timestamptz column stores")
        || detail.contains("outside the years 0000 to 9999 an RFC 3339 timestamp can name")
}

/// A normalised write instant (CBC-03: the field is private and every
/// constructor normalises in [`WriteClock::from_instant`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WriteClock(DateTime<Utc>);

impl WriteClock {
    /// A caller or peer timestamp for `field`: bounded, parsed (fail closed
    /// per ERRORS-02), then normalised.
    ///
    /// # Errors
    ///
    /// [`WriteClockError::TooLong`] over [`MAX_CLOCK_TEXT_BYTES`],
    /// [`WriteClockError::Unparseable`] for text that is not RFC 3339, and
    /// the two [`WriteClock::from_instant`] refusals.
    pub fn from_caller(field: &'static str, text: &str) -> Result<Self, WriteClockError> {
        if text.len() > MAX_CLOCK_TEXT_BYTES {
            return Err(WriteClockError::TooLong {
                field,
                len: text.len(),
            });
        }
        let shown = text.escape_debug().to_string();
        let parsed =
            DateTime::parse_from_rfc3339(text).map_err(|e| WriteClockError::Unparseable {
                text: shown.clone(),
                reason: e.to_string(),
            })?;
        Self::from_instant(parsed.with_timezone(&Utc), field, &shown)
    }

    /// The wall clock, for a funnel that mints its own timestamp.
    ///
    /// # Errors
    ///
    /// The [`WriteClock::from_instant`] refusals (unreachable for a wall
    /// clock inside the years 0000 to 9999).
    pub fn now() -> Result<Self, WriteClockError> {
        let now = Utc::now();
        Self::from_instant(now, "wall clock", &now.to_rfc3339())
    }

    /// Fold a leap second into the next whole second (fraction kept, as the
    /// `timestamptz` input function does), floor to the microsecond (what
    /// `timestamptz` keeps), refuse a UTC year outside [`RFC3339_YEARS`].
    /// `what` and `shown` name the input in the reason.
    ///
    /// # Errors
    ///
    /// [`WriteClockError::Unrepresentable`] when the fold overflows,
    /// [`WriteClockError::YearOutOfRange`] outside [`RFC3339_YEARS`].
    pub fn from_instant(
        t: DateTime<Utc>,
        what: &str,
        shown: &str,
    ) -> Result<Self, WriteClockError> {
        let nanos = t.nanosecond();
        let folded = if nanos >= NANOS_PER_SEC {
            t.with_nanosecond(nanos - NANOS_PER_SEC)
                .and_then(|t| t.checked_add_signed(chrono::TimeDelta::seconds(1)))
                .ok_or_else(|| WriteClockError::Unrepresentable {
                    what: what.to_owned(),
                    shown: shown.to_owned(),
                })?
        } else {
            t
        };
        let floored = crate::storage::truncate_to_microseconds(folded);
        if !RFC3339_YEARS.contains(&chrono::Datelike::year(&floored)) {
            return Err(WriteClockError::YearOutOfRange {
                what: what.to_owned(),
                shown: shown.to_owned(),
                utc: floored.to_rfc3339(),
            });
        }
        Ok(Self(floored))
    }

    /// The normalised instant (what a `timestamptz` column binds).
    #[must_use]
    pub fn instant(self) -> DateTime<Utc> {
        self.0
    }

    /// The canonical text (what a `SQLite` `TEXT` column stores and what a
    /// `PostgreSQL` read of the instant gives back).
    #[must_use]
    pub fn canonical(self) -> String {
        self.0.to_rfc3339()
    }
}

/// The canonical text of a caller `field` timestamp ([`WriteClock`]).
///
/// # Errors
///
/// Every [`WriteClock::from_caller`] refusal.
pub fn canonical_write_clock(field: &'static str, text: &str) -> Result<String, WriteClockError> {
    WriteClock::from_caller(field, text).map(WriteClock::canonical)
}

/// #10430 — validate the caller-supplied clocks of an inbound replicated
/// `memory_links` row without rewriting them: `SQLite` `create_link_inbound`
/// must preserve valid peer-signed timestamp bytes verbatim so `memory_verify`
/// can re-derive the peer's CBOR pre-image, while still refusing malformed,
/// out-of-range, or over-64B timestamps fail-closed with [`WriteClockError`]
/// (matching the `PostgreSQL` `apply_remote_link` funnel). An empty
/// `created_at` is left to the caller's legacy-peer default substitute.
///
/// # Errors
///
/// The first [`WriteClock::from_caller`] refusal, naming its field.
pub fn validate_inbound_link_clocks(
    created_at: &str,
    valid_from: Option<&str>,
    valid_until: Option<&str>,
) -> Result<(), WriteClockError> {
    use crate::models::field_names::{CREATED_AT, VALID_FROM, VALID_UNTIL};
    if !created_at.is_empty() {
        WriteClock::from_caller(CREATED_AT, created_at)?;
    }
    if let Some(vf) = valid_from {
        WriteClock::from_caller(VALID_FROM, vf)?;
    }
    if let Some(vu) = valid_until {
        WriteClock::from_caller(VALID_UNTIL, vu)?;
    }
    Ok(())
}

/// The write clocks of a memory a funnel stores, in the canonical form:
/// `updated_at`, and `last_accessed_at` and `confidence_decayed_at` when
/// set. Two clocks are checked (refused when they do not parse, the same
/// refusal the postgres funnel gives) but not rewritten here:
/// `created_at`, because the `SignableWrite` envelope commits to its bytes
/// and `identity::attest::created_at_is_storage_stable` already refuses to
/// sign one that is not stable across a storage hop; and `expires_at`,
/// whose stored text the v86 fixed-UTC renderer
/// (`validate::canonical_valid_time_opt`) at each `SQLite` funnel owns,
/// because the `TEXT` expiry predicates compare it against that rendering.
/// `Ok(None)` when every clock is already canonical (no copy is made).
///
/// # Errors
///
/// The first [`WriteClock::from_caller`] refusal, naming its field.
pub fn canonical_memory_clocks(
    mem: &crate::models::Memory,
) -> Result<Option<crate::models::Memory>, WriteClockError> {
    use crate::models::field_names::{
        CONFIDENCE_DECAYED_AT, CREATED_AT, EXPIRES_AT, LAST_ACCESSED_AT, UPDATED_AT,
    };
    let canonical_opt = |field: &'static str, text: Option<&str>| {
        text.map(|t| canonical_write_clock(field, t)).transpose()
    };
    WriteClock::from_caller(CREATED_AT, &mem.created_at)?;
    let updated_at = canonical_write_clock(UPDATED_AT, &mem.updated_at)?;
    let last_accessed_at = canonical_opt(LAST_ACCESSED_AT, mem.last_accessed_at.as_deref())?;
    if let Some(expires_at) = mem.expires_at.as_deref() {
        WriteClock::from_caller(EXPIRES_AT, expires_at)?;
    }
    let confidence_decayed_at =
        canonical_opt(CONFIDENCE_DECAYED_AT, mem.confidence_decayed_at.as_deref())?;
    if updated_at == mem.updated_at
        && last_accessed_at == mem.last_accessed_at
        && confidence_decayed_at == mem.confidence_decayed_at
    {
        return Ok(None);
    }
    let mut out = mem.clone();
    out.updated_at = updated_at;
    out.last_accessed_at = last_accessed_at;
    out.confidence_decayed_at = confidence_decayed_at;
    Ok(Some(out))
}

/// The ordering key of a STORED timestamp: microseconds since the Unix
/// epoch (a leap second counts as the next second, sub-microsecond digits
/// floor), or `None` for text that does not parse. This is the one
/// definition the `SQLite` `rfc3339_epoch_micros` scalar function and every
/// Rust newer-wins comparison use, so text forms never decide an order.
#[must_use]
pub fn clock_key(text: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|instant| instant.timestamp_micros())
}

/// Is stored timestamp `new` strictly later than stored timestamp `old`?
/// An unparseable value orders before every parseable one (`None < Some`),
/// so it can never win over a real instant.
#[must_use]
pub fn clock_newer(new: &str, old: &str) -> bool {
    clock_key(new) > clock_key(old)
}

/// Advance a federation high-water mark to `row_ts` when it is a later
/// INSTANT than the mark ([`clock_newer`]), or when the mark is unset.
/// The mark keeps the row's text verbatim: it is sent back to the peer as
/// its `since` cursor, and the peer compares it against its OWN stored
/// form, so echoing that form never skips a row. A row clock that does not
/// parse never moves or seeds the mark.
pub fn advance_clock_watermark(mark: &mut Option<String>, row_ts: &str) {
    if clock_key(row_ts).is_none() {
        return;
    }
    if mark.as_deref().is_none_or(|cur| clock_newer(row_ts, cur)) {
        *mark = Some(row_ts.to_string());
    }
}

/// Is stored timestamp `a` strictly EARLIER than stored timestamp `b`, for
/// a min-merge (`created_at`)? An unparseable value never wins: a real
/// instant is earlier than an unparseable one, and an unparseable `a` is
/// earlier than nothing.
#[must_use]
pub fn clock_earlier(a: &str, b: &str) -> bool {
    match (clock_key(a), clock_key(b)) {
        (Some(x), Some(y)) => x < y,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

/// The `SQLite` twin of [`clock_newer`] over `{alias}.updated_at`, for the
/// newer-wins arms of an upsert (`new` = the incoming row alias, `old` = the
/// stored row alias). With `id_tiebreak`, an equal instant (or two
/// unparseable values) falls to the greater `id`, the total order every
/// peer agrees on.
#[must_use]
pub fn sqlite_updated_at_newer(new: &str, old: &str, id_tiebreak: bool) -> String {
    let f = crate::storage::connection::SQL_FN_RFC3339_EPOCH_MICROS;
    let kn = format!("{f}({new}.updated_at)");
    let ko = format!("{f}({old}.updated_at)");
    let newer = format!("({kn} > {ko} OR ({ko} IS NULL AND {kn} IS NOT NULL))");
    if id_tiebreak {
        format!("({newer} OR ({kn} IS {ko} AND {new}.id > {old}.id))")
    } else {
        newer
    }
}

/// The postgres twin of [`sqlite_updated_at_newer`] (with the `id`
/// tiebreak): `updated_at` is a `timestamptz` there, so the column compares
/// by instant already and the predicate is the plain one.
#[must_use]
pub fn timestamptz_updated_at_newer(new: &str, old: &str) -> String {
    format!(
        "({new}.updated_at > {old}.updated_at \
         OR ({new}.updated_at = {old}.updated_at AND {new}.id > {old}.id))"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_key_orders_forms_by_instant_not_text() {
        // "Z" sorts after "." as text, so the earlier instant is the larger text.
        let earlier = "2026-01-01T00:00:00Z";
        let later = "2026-01-01T00:00:00.5+00:00";
        assert!(earlier > later, "precondition: text order is inverted");
        assert!(clock_newer(later, earlier));
        assert!(!clock_newer(earlier, later));
        assert!(clock_newer(earlier, "garbage"));
        assert!(!clock_newer("garbage", earlier));
    }

    #[test]
    fn watermark_advances_by_instant_and_keeps_the_peer_text() {
        let earlier = "2026-01-01T00:00:00Z";
        let later = "2026-01-01T00:00:00.5+00:00";
        let mut mark = None;
        advance_clock_watermark(&mut mark, "garbage");
        assert_eq!(mark, None, "an unparseable row never seeds an unset mark");
        advance_clock_watermark(&mut mark, later);
        // The larger TEXT is the earlier instant: it must not win.
        advance_clock_watermark(&mut mark, earlier);
        assert_eq!(mark.as_deref(), Some(later));
        advance_clock_watermark(&mut mark, "garbage");
        assert_eq!(
            mark.as_deref(),
            Some(later),
            "an unparseable row never moves a set mark"
        );
    }

    #[test]
    fn refusal_texts_are_exact() {
        let long = "9".repeat(MAX_CLOCK_TEXT_BYTES + 1);
        assert_eq!(
            WriteClock::from_caller("updated_at", &long)
                .unwrap_err()
                .to_string(),
            "updated_at is 65 bytes, over the 64-byte ceiling of an RFC 3339 timestamp"
        );
        assert_eq!(
            WriteClock::from_caller("updated_at", "a\nb")
                .unwrap_err()
                .to_string(),
            "invalid rfc3339 timestamp a\\nb: premature end of input"
        );
    }
}
