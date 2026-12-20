// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Validated canonical UTC `bound_at` timestamps for flat-only legacy
//! `agent_pubkey_history` backfill (#10369, #10370).

/// Errors returned when validating or resolving the `bound_at` timestamp for
/// a flat-only legacy `agent_pubkey_history` backfill (#10369, #10370).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackfillBoundAtError {
    /// `metadata.pubkey_bound_at` is present and non-null, but is not a JSON string.
    NonStringMetadata,
    /// `metadata.pubkey_bound_at` is empty or fails RFC3339 parsing.
    MalformedMetadata,
    /// Timestamp is not canonical UTC RFC3339 (e.g., whitespace-padded, space
    /// date/time separator, lowercase `t`/`z`, `-00:00`, or non-UTC offset).
    NonCanonicalTimestamp,
    /// Timestamp lies strictly in the future relative to the backfill clock.
    FutureTimestamp,
    /// `metadata.pubkey_bound_at` is absent/null and `_agents.created_at` is
    /// missing, empty, or not valid RFC3339.
    MissingOrMalformedCreatedAt,
    /// The storage adapter's wall-clock `now` timestamp failed RFC3339 parsing.
    MalformedClock,
}

impl std::fmt::Display for BackfillBoundAtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonStringMetadata => {
                f.write_str("flat-only backfill refused: metadata.pubkey_bound_at must be a string")
            }
            Self::MalformedMetadata => f.write_str(
                "flat-only backfill refused: metadata.pubkey_bound_at is empty or not valid RFC3339",
            ),
            Self::NonCanonicalTimestamp => f.write_str(
                "flat-only backfill refused: timestamp must be canonical UTC RFC3339 ('T' separator, 'Z' or '+00:00')",
            ),
            Self::FutureTimestamp => {
                f.write_str("flat-only backfill refused: bound_at timestamp is in the future")
            }
            Self::MissingOrMalformedCreatedAt => f.write_str(
                "flat-only backfill refused: metadata.pubkey_bound_at absent and _agents.created_at is missing or invalid RFC3339",
            ),
            Self::MalformedClock => {
                f.write_str("flat-only backfill refused: backfill clock timestamp is invalid RFC3339")
            }
        }
    }
}

impl std::error::Error for BackfillBoundAtError {}

/// Validated canonical UTC RFC3339 `bound_at` timestamp for flat-only
/// `agent_pubkey_history` backfill (#10369, #10370).
///
/// The private inner `String` guarantees that neither SQLite nor PostgreSQL
/// can insert an unvalidated metadata value or local wall-clock fallback into
/// `agent_pubkey_history.bound_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BackfillBoundAt(String);

impl BackfillBoundAt {
    /// Borrow the validated canonical UTC RFC3339 timestamp string.
    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// Resolve and validate `bound_at` for a flat-only legacy agent backfill.
    ///
    /// Precedent: matches schema v97 migration `COALESCE(pubkey_bound_at, created_at)`:
    /// - `Some(Value::String(raw))` -> validate canonical UTC RFC3339 and `<= now`,
    ///   preserving exact canonical spelling for SQLite v102 / PG v97 guard parity.
    /// - `None | Some(Value::Null)` -> fall back to `_agents.created_at` (never `now`),
    ///   validated with the same canonical UTC RFC3339 and `<= now` checks.
    /// - Any other JSON type (`Some(Number|Bool|Array|Object)`) -> fail closed with
    ///   [`BackfillBoundAtError::NonStringMetadata`] identically across backends.
    pub(crate) fn resolve(
        meta_bound_at: Option<&serde_json::Value>,
        created_at: Option<&str>,
        now_rfc3339: &str,
    ) -> Result<Self, BackfillBoundAtError> {
        let now_utc = chrono::DateTime::parse_from_rfc3339(now_rfc3339)
            .map_err(|_| BackfillBoundAtError::MalformedClock)?
            .with_timezone(&chrono::Utc);
        match meta_bound_at {
            Some(serde_json::Value::String(raw)) => {
                Self::validate_canonical_utc(raw, now_utc, BackfillBoundAtError::MalformedMetadata)
            }
            None | Some(serde_json::Value::Null) => {
                let Some(created) = created_at else {
                    return Err(BackfillBoundAtError::MissingOrMalformedCreatedAt);
                };
                Self::validate_canonical_utc(
                    created,
                    now_utc,
                    BackfillBoundAtError::MissingOrMalformedCreatedAt,
                )
            }
            Some(_) => Err(BackfillBoundAtError::NonStringMetadata),
        }
    }

    fn validate_canonical_utc(
        raw: &str,
        now_utc: chrono::DateTime<chrono::Utc>,
        malformed: BackfillBoundAtError,
    ) -> Result<Self, BackfillBoundAtError> {
        if raw.is_empty() {
            return Err(malformed);
        }
        if raw.trim() != raw {
            return Err(BackfillBoundAtError::NonCanonicalTimestamp);
        }
        let parsed = chrono::DateTime::parse_from_rfc3339(raw).map_err(|_| malformed)?;
        if raw.as_bytes().get(10) != Some(&b'T')
            || !(raw.ends_with('Z') || raw.ends_with("+00:00"))
            || parsed.offset().local_minus_utc() != 0
        {
            return Err(BackfillBoundAtError::NonCanonicalTimestamp);
        }
        if parsed.with_timezone(&chrono::Utc) > now_utc {
            return Err(BackfillBoundAtError::FutureTimestamp);
        }
        Ok(Self(raw.to_string()))
    }
}
