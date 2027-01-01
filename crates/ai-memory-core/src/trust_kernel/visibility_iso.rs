// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 9 (`#10874` / `#1921` / `#2633` / `#3386` / `#8850` / `#9356`):
//! Pure Intra-Node Multi-Tenant & Cross-Agent Visibility Scope Isolation Kernel.
//!
//! Called directly by `crate::visibility::scope_and_title` so the exact
//! Kani-proved functions govern live read-visibility, inbox isolation,
//! subtree anti-prefix-swallowing, `as_agent` private isolation, and
//! derived-row `narrowest_scope` lattice meets across SQLite and PostgreSQL.

/// Classified visibility arm mirroring `visibility::ScopeArm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisScopeArm {
    /// Owner-keyed private (absent, `"private"`, or unrecognized token `#2633`).
    OwnerPrivate,
    /// Subtree-restricted (`team` = 1, `unit` = 2, `org` = 3, `#1921`).
    Subtree(u8),
    /// Broadly visible (`"collective"` or closed legacy `"shared"`).
    Broad,
}

impl VisScopeArm {
    /// Canonicalize any out-of-range `Subtree(idx)` (`idx == 0 || idx > 3`) to
    /// fail-closed `OwnerPrivate`, ensuring `(VisScopeArm, meet)` is a genuine
    /// commutative, associative, idempotent lattice meet.
    #[must_use]
    pub const fn canonical(self) -> Self {
        match self {
            Self::Subtree(1) => Self::Subtree(1),
            Self::Subtree(2) => Self::Subtree(2),
            Self::Subtree(3) => Self::Subtree(3),
            Self::Broad => Self::Broad,
            Self::OwnerPrivate | Self::Subtree(_) => Self::OwnerPrivate,
        }
    }

    /// Monotonic breadth rank: `OwnerPrivate (0) < Team (1) < Unit (2) < Org (3) < Broad (255)`.
    #[must_use]
    pub const fn breadth_rank(self) -> u8 {
        match self.canonical() {
            Self::OwnerPrivate => 0,
            Self::Subtree(idx) => idx,
            Self::Broad => u8::MAX,
        }
    }

    /// Lattice meet (narrowest scope between two source rows, `#8850`).
    #[must_use]
    pub const fn meet(self, other: Self) -> Self {
        let a = self.canonical();
        let b = other.canonical();
        if a.breadth_rank() <= b.breadth_rank() {
            a
        } else {
            b
        }
    }
}

/// Canonical byte slice for `"collective"` sourced directly from `MemoryScope`.
pub(crate) const SCOPE_BYTES_COLLECTIVE: &[u8] = crate::models::namespace::MemoryScope::Collective
    .as_str()
    .as_bytes();

/// Exact zero-allocation byte classifier for `metadata.scope` (`#2633`):
/// - `"collective"` or `"shared"` (closed legacy set) -> `Broad`
/// - `"team"` -> `Subtree(1)`, `"unit"` -> `Subtree(2)`, `"org"` -> `Subtree(3)`
/// - `"private"` or ANY unknown/misspelled/case-mismatched token -> `OwnerPrivate` (fail closed!)
#[must_use]
pub const fn classify_scope_bytes(raw: &[u8]) -> VisScopeArm {
    const fn eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut i = 0;
        while i < a.len() {
            if a[i] != b[i] {
                return false;
            }
            i += 1;
        }
        true
    }
    if eq(raw, SCOPE_BYTES_COLLECTIVE) || eq(raw, b"shared") {
        VisScopeArm::Broad
    } else if eq(raw, b"team") {
        VisScopeArm::Subtree(1)
    } else if eq(raw, b"unit") {
        VisScopeArm::Subtree(2)
    } else if eq(raw, b"org") {
        VisScopeArm::Subtree(3)
    } else {
        VisScopeArm::OwnerPrivate
    }
}

/// Pure `private_visible` decision gate (`#9356` + `#3401`):
/// - Blank/empty caller ALWAYS returns `false` (never matches empty owner/target).
/// - Otherwise returns `true` iff owner matches, target matches, OR legacy
///   `_messages/<caller>` namespace matches with no explicit `target_agent_id`
///   key and matching `recipient_agent_id`.
#[must_use]
pub const fn evaluate_private_visible(
    caller_is_blank: bool,
    owner_matches_caller: bool,
    target_matches_caller: bool,
    legacy_inbox_ns_matches_caller: bool,
    has_target_agent_key: bool,
    recipient_matches_caller: bool,
) -> bool {
    if caller_is_blank {
        return false;
    }
    owner_matches_caller
        || target_matches_caller
        || (legacy_inbox_ns_matches_caller && !has_target_agent_key && recipient_matches_caller)
}

/// Pure `#3386` scope-agent (`as_agent`) visibility gate:
/// - `OwnerPrivate` stays strictly keyed on the identified `caller` (fails
///   closed when `caller_present == false`, NEVER unlocked by `as_agent`).
/// - `Broad` returns `true`.
/// - `Subtree(_)` checks `as_agent_subtree_ok`.
#[must_use]
pub const fn evaluate_scope_agent_visibility(
    arm: VisScopeArm,
    caller_present: bool,
    caller_private_ok: bool,
    as_agent_subtree_ok: bool,
) -> bool {
    match arm {
        VisScopeArm::OwnerPrivate => caller_present && caller_private_ok,
        VisScopeArm::Broad => true,
        VisScopeArm::Subtree(_) => as_agent_subtree_ok,
    }
}

/// Pure `#1921` / `#3505` byte-level subtree containment predicate:
/// `ns` is inside `prefix` iff `prefix` is non-empty AND (`ns == prefix` OR
/// `ns` begins with `prefix` followed immediately by `'/'`).
///
/// Structurally prevents sibling prefix-swallowing (`"acme/eng"` NEVER matches
/// `"acme/engineering"`).
#[must_use]
pub const fn namespace_subtree_contains_bytes(prefix: &[u8], ns: &[u8]) -> bool {
    if prefix.is_empty() || ns.len() < prefix.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if ns[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    ns.len() == prefix.len() || ns[prefix.len()] == b'/'
}
