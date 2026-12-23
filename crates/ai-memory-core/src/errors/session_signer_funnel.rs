// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 closed-vocabulary refusal matcher and constants for the #10012
//! write-seal funnel and #10040 row-attestation funnel.
//!
//! Lifted out of `crate::identity::session_signer` /
//! `crate::storage::row_attest::sqlite` into L0 so `crate::errors` classifies
//! SQLite funnel trigger refusals without upward edges to L1 or L3.
//! Re-exported verbatim from their historical paths.

/// Prefix of every per-write refusal `session_signer::seal_sync` returns.
pub const SEAL_REFUSAL_PREFIX: &str =
    "ATTESTATION_FAILED: mcp session signer (#9926) refused to sign this write";

/// Refusal for a strict-mode write to a signed side row (offload blob, link)
/// attributed to an agent the session signer does not cover (#10012).
pub const SIDE_ROW_STRICT_REFUSAL: &str = "ATTESTATION_FAILED: mcp session signer (#10012): under AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1 a signed row attributed to an agent other than the session agent cannot be signed; refused";

/// #10173 (S1): prefix of a write-seal funnel refusal caused by an unusable
/// out-of-database trust anchor (carried through [`funnel_refusal`] verbatim
/// with its exact `Unanchored` reason, never collapsed to `Tampered`).
pub const REFUSE_SEAL_UNANCHORED_PREFIX: &str =
    "ATTESTATION_FAILED: mcp session signer (#10012): trust anchor unusable";

/// Prefix of every refusal the #10040 row-attestation funnel returns (C-4 exact error).
pub const ROW_ATTEST_REFUSAL_PREFIX: &str =
    "ATTESTATION_FAILED: row attestation (#10040) refused this write";

/// The tag a refusal carries for a row id outside the tag alphabet.
pub const INVALID_ROW_TAG: &str = "<invalid id>";

/// Longest row id a refusal echoes.
const ROW_TAG_MAX: usize = 64;

/// A refusal of the #10012 write-seal funnel that names the memory row it
/// refused (CBC-02: one variant per reason, the text is a `match`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowRefusal {
    /// Strict mode, a row the session agent does not own: a session never
    /// signs for another agent.
    Foreign,
    /// Strict mode, a row of the session agent whose stored content the
    /// session did not seal (an unsigned row written outside this session,
    /// a restored unsigned row, a copy of unverified bytes).
    Unsealed,
    /// Both modes: the stored seal of the row does not verify against its
    /// current bytes; re-signing would erase the tamper evidence.
    Tampered,
    /// Both modes: the row carries another agent's verifying seal and the
    /// write changes the bytes that seal covers.
    ForeignSeal,
}

impl RowRefusal {
    /// Every variant, for exhaustive tables.
    pub const ALL_ROW_REFUSALS: [Self; 4] = [
        Self::Foreign,
        Self::Unsealed,
        Self::Tampered,
        Self::ForeignSeal,
    ];

    /// The text before the row tag.
    #[must_use]
    pub const fn head(self) -> &'static str {
        match self {
            Self::Foreign => {
                "ATTESTATION_FAILED: mcp session signer (#10012): under AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1 a write to a memory row the session agent does not own cannot be sealed"
            }
            Self::Unsealed => {
                "ATTESTATION_FAILED: mcp session signer (#10012): under AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1 a write over memory content the session did not seal cannot be sealed"
            }
            Self::Tampered => {
                "ATTESTATION_FAILED: mcp session signer (#10012): stored seal does not verify; refusing to re-sign"
            }
            Self::ForeignSeal => {
                "ATTESTATION_FAILED: mcp session signer (#10012): the write changes bytes sealed by another agent"
            }
        }
    }

    /// The text after the row tag.
    #[must_use]
    pub const fn tail(self) -> &'static str {
        match self {
            Self::Foreign | Self::Unsealed | Self::ForeignSeal => "; refused",
            Self::Tampered => "",
        }
    }

    /// The exact refusal for row `id`: `<head> (row <tag>)<tail>`.
    #[must_use]
    pub fn text(self, id: &str) -> String {
        format!("{} (row {}){}", self.head(), row_tag(id), self.tail())
    }

    /// The row tag `text` carries when it is exactly this refusal.
    fn parse(self, text: &str) -> Option<&str> {
        let tag = text
            .strip_prefix(self.head())?
            .strip_prefix(" (row ")?
            .strip_suffix(self.tail())?
            .strip_suffix(')')?;
        (tag == INVALID_ROW_TAG || is_row_tag(tag)).then_some(tag)
    }
}

/// Whether `id` fits within the safe `[A-Za-z0-9_-]{1,64}` refusal tag alphabet.
#[must_use]
fn is_row_tag(id: &str) -> bool {
    (1..=ROW_TAG_MAX).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A row id as a refusal echoes it: ids are minted UUIDs, so anything outside
/// `[A-Za-z0-9_-]{1,64}` is replaced, never echoed (no injection into the
/// refusal text).
#[must_use]
fn row_tag(id: &str) -> &str {
    if is_row_tag(id) { id } else { INVALID_ROW_TAG }
}

/// The closed-vocabulary refusal behind the text SQLite carries back from a
/// funnel trigger (#10012).
///
/// The seal function fails the statement with its refusal reason, which
/// reaches the caller as a driver error. This maps that text back to OUR
/// refusal so the caller sees the exact refusal instead of the storage
/// class: a [`RowRefusal`] text or [`SIDE_ROW_STRICT_REFUSAL`] returns
/// itself, and any other per-write seal failure returns
/// [`SEAL_REFUSAL_PREFIX`] alone (its tail may carry driver text, which never
/// reaches a caller). Every other text is `None`.
#[must_use]
pub fn funnel_refusal(text: &str) -> Option<String> {
    if text == SIDE_ROW_STRICT_REFUSAL {
        return Some(SIDE_ROW_STRICT_REFUSAL.to_string());
    }
    if RowRefusal::ALL_ROW_REFUSALS
        .into_iter()
        .any(|refusal| refusal.parse(text).is_some())
    {
        return Some(text.to_string());
    }
    // #10173 (S1) — an anchor fault refusal keeps its exact Unanchored reason.
    if text.starts_with(REFUSE_SEAL_UNANCHORED_PREFIX) {
        return Some(text.to_string());
    }
    // #10040 — a row-attestation refusal keeps its exact reason (C-4).
    if text.starts_with(ROW_ATTEST_REFUSAL_PREFIX) {
        return Some(text.to_string());
    }
    text.starts_with(SEAL_REFUSAL_PREFIX)
        .then(|| SEAL_REFUSAL_PREFIX.to_string())
}
