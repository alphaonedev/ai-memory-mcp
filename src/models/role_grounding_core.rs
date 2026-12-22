// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L0 core types and effective-principal folding for role grounding (#8443).
//!
//! Extracted from `src/role_grounding.rs` so L0 modules (e.g. `crate::toon`)
//! can compute effective content principals without depending on L1
//! `crate::role_grounding` (Epic #10749).

use serde_json::Value;

use super::sentinels::META_CONTENT_PRINCIPAL;

/// The owner's own direct statement. Never stored as a value and refused as an
/// agent id; the owner is expressed by the key being absent.
pub const PRINCIPAL_OWNER: &str = "owner";

/// Foreign content whose publisher could not be determined.
pub const PRINCIPAL_UNKNOWN: &str = "unknown";

/// A formed memory whose sources carry different principals.
pub const PRINCIPAL_MIXED: &str = "mixed";

/// Why a string cannot be a content principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrincipalError {
    /// The agent id is empty.
    Empty,
    /// The agent id spells a reserved principal word (`owner`, `unknown`,
    /// `mixed`), in any letter case.
    Reserved,
    /// The agent id fails the agent-id shape check.
    Malformed,
}

impl std::fmt::Display for PrincipalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Empty => "content principal is empty",
            Self::Reserved => "content principal spells a reserved word (owner, unknown, mixed)",
            Self::Malformed => "content principal is not a valid agent id",
        })
    }
}

impl std::error::Error for PrincipalError {}

/// `true` when `s` spells one of the reserved principal words, ignoring case.
#[must_use]
pub fn is_reserved_principal_word(s: &str) -> bool {
    [PRINCIPAL_OWNER, PRINCIPAL_UNKNOWN, PRINCIPAL_MIXED]
        .iter()
        .any(|w| s.eq_ignore_ascii_case(w))
}

/// A validated, FOREIGN content principal: a real agent id, or the two system
/// words `unknown` and `mixed`. The owner has no value (it is the key being
/// absent), so a `ContentPrincipal` can never claim to be the owner. The only
/// public constructors derive it from a caller identity or re-read a value the
/// server stored; none accepts an arbitrary caller string (issue #8443).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ContentPrincipal(String);

impl ContentPrincipal {
    /// Principal for content published by the authenticated agent `agent_id`.
    ///
    /// # Errors
    /// [`PrincipalError`] for an empty id, a reserved word or a malformed id.
    pub fn from_caller(agent_id: &str) -> Result<Self, PrincipalError> {
        if agent_id.is_empty() {
            return Err(PrincipalError::Empty);
        }
        if is_reserved_principal_word(agent_id) {
            return Err(PrincipalError::Reserved);
        }
        crate::validate::validate_agent_id_shape(agent_id)
            .map_err(|_| PrincipalError::Malformed)?;
        Ok(Self(agent_id.to_string()))
    }

    /// Principal for an agent id read out of stored data (a row author, a
    /// share or import marker). An id that cannot be a principal degrades to
    /// [`ContentPrincipal::unknown`], never to the owner (fail closed).
    #[must_use]
    pub fn from_agent_id_or_unknown(agent_id: &str) -> Self {
        Self::from_caller(agent_id).unwrap_or_else(|_| Self::unknown())
    }

    /// Foreign content whose publisher is unknown.
    #[must_use]
    pub fn unknown() -> Self {
        Self(PRINCIPAL_UNKNOWN.to_string())
    }

    /// Content folded from sources with different principals.
    #[must_use]
    pub fn mixed() -> Self {
        Self(PRINCIPAL_MIXED.to_string())
    }

    /// Re-read a value the server stored under [`META_CONTENT_PRINCIPAL`].
    /// `None` for anything that is not a valid foreign principal, including a
    /// stored `owner`, so a forged owner claim reads as no marker at all.
    #[must_use]
    pub fn from_stored(value: &str) -> Option<Self> {
        match value {
            PRINCIPAL_UNKNOWN => Some(Self::unknown()),
            PRINCIPAL_MIXED => Some(Self::mixed()),
            other => Self::from_caller(other).ok(),
        }
    }

    /// The principal text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ContentPrincipal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Read `content_principal` from a metadata value, unvalidated. For display
/// and tests; logic uses [`stored_principal`].
#[must_use]
pub fn content_principal(metadata: &Value) -> Option<&str> {
    metadata.get(META_CONTENT_PRINCIPAL).and_then(Value::as_str)
}

/// The valid foreign principal stored in `metadata`, if any.
#[must_use]
pub fn stored_principal(metadata: &Value) -> Option<ContentPrincipal> {
    content_principal(metadata).and_then(ContentPrincipal::from_stored)
}

/// Whether two agent ids name the same principal: byte-equal, no case
/// folding (issue #8443, sec M1). The store and every authz gate compare
/// `agent_id` exactly, so `AI:Owner` is a different agent from `ai:owner` and
/// never owns its rows. Every ownership or author decision uses this compare.
#[must_use]
pub fn same_principal(a: &str, b: &str) -> bool {
    a == b
}

/// Whether a stored or claimed principal `claim` imitates `principal` (equal
/// without regard to ASCII case; precedent [`is_reserved_principal_word`]).
/// Used ONLY where a match DEMOTES content (a claim naming its own receiver or
/// owner is replaced by `unknown` or the publisher), never to grant
/// ownership, so a case-variant spelling can only lose standing (fail closed).
pub(crate) fn imitates_principal(claim: &str, principal: &str) -> bool {
    claim.eq_ignore_ascii_case(principal)
}

/// The explicit foreign marker of one source: a valid foreign
/// `content_principal`, else `shared_from_agent_id`, else
/// `imported_from_agent_id`. A stored `owner` is not a marker.
fn explicit_marker(metadata: &Value) -> Option<ContentPrincipal> {
    if let Some(p) = stored_principal(metadata) {
        return Some(p);
    }
    ["shared_from_agent_id", "imported_from_agent_id"]
        .iter()
        .find_map(|k| metadata.get(k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ContentPrincipal::from_agent_id_or_unknown)
}

pub(crate) fn author_of(metadata: &Value) -> Option<&str> {
    metadata
        .get("agent_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Derive the owner and the effective principal of every source (issue #8443,
/// code M3). Nothing is read as owner content merely because a key is absent.
///
/// * A source with an explicit foreign marker keeps it.
/// * The owner is exactly `owner_hint` (the bound caller principal, never
///   content). With no hint there is NO owner: it is never guessed from the
///   sources, not even from a lone author (sec M2), so every unmarked source
///   is foreign under its author.
/// * An unmarked source authored by someone other than the owner (compared
///   exactly, [`same_principal`]) is foreign, with its author as principal.
#[must_use]
pub fn effective_principals(
    metadatas: &[&Value],
    owner_hint: Option<&str>,
) -> (Option<String>, Vec<Option<ContentPrincipal>>) {
    effective_principals_with(metadatas, owner_hint, None)
}

/// [`effective_principals`] for a substrate pass that writes the formed row
/// under its own `writer` id (issue #8443, code M1). `owner_hint` is the
/// NAMESPACE OWNER, never the writer: the writer is only the author of record.
///
/// * A source authored by the owner OR by the `writer` is owner content (the
///   substrate acts for the owner; a row the writer formed earlier carries its
///   own lineage in its marker, which still wins).
/// * With no namespace owner known the owner is NOT guessed from the sources
///   (that would launder a lone foreign author): every unmarked source whose
///   author is not the writer is foreign under its author.
/// * A marker that imitates the owner (equal without regard to case) is read
///   as `unknown`, exactly as in [`effective_principals`]; this only demotes.
#[must_use]
pub fn effective_principals_with(
    metadatas: &[&Value],
    owner_hint: Option<&str>,
    writer: Option<&str>,
) -> (Option<String>, Vec<Option<ContentPrincipal>>) {
    let markers: Vec<Option<ContentPrincipal>> =
        metadatas.iter().map(|m| explicit_marker(m)).collect();
    let hint = owner_hint.map(str::trim).filter(|h| !h.is_empty());
    let writer = writer.map(str::trim).filter(|w| !w.is_empty());
    // Only a reserved sentinel is a trusted writer: a caller cannot claim a
    // reserved id, so a row authored by it is substrate-formed. Any other
    // writer id is treated as an ordinary (foreign) author (#8443 sec S1).
    let writer = writer.filter(|w| crate::validate::RESERVED_AGENT_IDS.contains(w));
    // Invariant 1 (sec M2): the owner is the bound principal or nobody.
    let owner: Option<String> = hint.map(str::to_string);
    let principals = metadatas
        .iter()
        .zip(markers)
        .map(|(m, marker)| {
            if let Some(mark) = marker {
                // A marker naming the owner is content that claims its own
                // receiver: never owner, never the owner's name (#8443). A
                // case variant of the owner is the same imitation.
                return Some(
                    if owner
                        .as_deref()
                        .is_some_and(|o| imitates_principal(mark.as_str(), o))
                    {
                        ContentPrincipal::unknown()
                    } else {
                        mark
                    },
                );
            }
            match author_of(m) {
                Some(a)
                    if owner.as_deref().is_some_and(|o| same_principal(o, a))
                        || writer.is_some_and(|w| same_principal(w, a)) =>
                {
                    None
                }
                Some(a) => Some(ContentPrincipal::from_agent_id_or_unknown(a)),
                // No (or an empty) author and no marker: whose content this is
                // is unknowable, so it is never owner content (#8443 sec S4).
                None => Some(ContentPrincipal::unknown()),
            }
        })
        .collect();
    (owner, principals)
}
