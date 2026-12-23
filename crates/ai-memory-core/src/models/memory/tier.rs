// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

/// Memory-lifecycle tier — short (6h TTL) / mid (7d TTL) / long
/// (permanent). Drives the create-time backstop, the touch-time
/// TTL floor-extend, explicit promotion via `memory_promote` (recall
/// never auto-promotes since v1.0.0 Boids item 1), the GC sweep, and
/// the recall ranker's per-tier bonus.
///
/// # Disambiguation (issue #970)
///
/// The codebase has three enums whose names end in `Tier`. They are
/// orthogonal — same descriptive substring, distinct domains:
///
/// - [`Tier`] (this enum) — memory-lifecycle TTL bucket.
/// - [`crate::models::memory::ConfidenceTier`] — confidence-value bucket (Confirmed /
///   Likely / Ambiguous) derived from `Memory.confidence` thresholds.
///   Operator dashboards / human-review queues filter on it.
/// - [`crate::config::FeatureTier`] — host capability tier
///   (Keyword / Semantic / Smart / Autonomous) that gates which AI
///   features the host can fit in RAM.
///
/// They do not share variants, do not share wire strings, and are
/// never substitutable. See `docs/internal/enum-proliferation-audit-970.md`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Short,
    Mid,
    Long,
}

impl Tier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Short => "short",
            Self::Mid => "mid",
            Self::Long => "long",
        }
    }

    /// Parse a tier wire string into the typed enum.
    ///
    /// The string literals in the match arms below are the **canonical
    /// deserializer** for the `Tier` wire form. They are the one place
    /// in the codebase where raw `"short"` / `"mid"` / `"long"` literals
    /// legitimately appear, because this is the boundary where a
    /// caller-supplied `&str` (HTTP body field, MCP JSON param, CLI
    /// flag value, TOML config field) gets dispatched into the typed
    /// enum. They are intentionally byte-equal to
    /// [`Tier::as_str`]'s outputs so the round-trip is identity.
    /// Anywhere else that *constructs* a tier wire value MUST route
    /// through `Tier::<X>.as_str()` instead of restamping a fresh
    /// literal. See pm-v3.1 PR6 (#1174) for the sweep that pinned this
    /// invariant.
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "short" => Some(Self::Short),
            "mid" => Some(Self::Mid),
            "long" => Some(Self::Long),
            _ => None,
        }
    }

    /// v1.0.0 #3130 — the canonical, human-readable list of the values
    /// [`Tier::from_str`] accepts. Rendered into every fail-closed tier
    /// refusal so an operator who mistyped is told what IS valid, and
    /// single-sourced here so the message cannot drift from the match
    /// arms above (it previously appeared as a hand-copied literal in
    /// `cli::store` and `cli::io`).
    pub const VALUES_HINT: &'static str = "short, mid, long";

    /// v1.0.0 #3130 — FAIL-CLOSED tier parse.
    ///
    /// [`Tier::from_str`] answers `None` for an unrecognised value, and
    /// every filter surface in the substrate reads `None` as **"no tier
    /// constraint"**. Chaining the two (`.and_then(Tier::from_str)`)
    /// therefore turned a typo into a WIDENING of the operation instead
    /// of a refusal: `forget --tier Long` matched every tier and erased
    /// the whole corpus while printing success, and `search` / `list`
    /// returned unfiltered rows. Any surface that accepts a
    /// caller-supplied tier string MUST route through this (or
    /// [`Tier::parse_optional`]) so an unrecognised value is a loud
    /// refusal, never a silently-dropped filter.
    ///
    /// # Errors
    /// The caller-facing refusal naming [`Tier::VALUES_HINT`], when
    /// `raw` is not one of the canonical wire strings.
    pub fn parse_strict(raw: &str) -> Result<Self, String> {
        Self::from_str(raw)
            .ok_or_else(|| format!("invalid tier: {raw} (use {hint})", hint = Self::VALUES_HINT))
    }

    /// v1.0.0 #3130 — optional-filter form of [`Tier::parse_strict`].
    ///
    /// An ABSENT tier stays `None` — genuinely unconstrained, the
    /// documented default of every filter surface. A PRESENT-but-
    /// unrecognised tier is REFUSED. That is exactly the distinction the
    /// `.and_then(Tier::from_str)` shape collapsed.
    ///
    /// # Errors
    /// Propagates [`Tier::parse_strict`]'s refusal.
    pub fn parse_optional(raw: Option<&str>) -> Result<Option<Self>, String> {
        raw.map(Self::parse_strict).transpose()
    }

    /// Numeric rank for tier comparison: Short=0, Mid=1, Long=2.
    #[doc(hidden)]
    #[must_use]
    pub fn rank(&self) -> u8 {
        match self {
            Self::Short => 0,
            Self::Mid => 1,
            Self::Long => 2,
        }
    }

    /// The per-tier default TTL. Routes through the substrate's
    /// [`RetentionModel`](crate::retention::RetentionModel) so the retention
    /// posture is resolved in ONE place (TRACT-gap G15, #1829): the discrete
    /// per-tier values live in [`Tier::discrete_ttl_secs`], and this delegates
    /// via the model. Byte-identical to the pre-#1829 direct match — the
    /// `RetentionModel::DiscreteTtlTiers` arm returns exactly these values — so
    /// every eviction/TTL-floor caller is unchanged, but the model now has a
    /// real live consumer (this, the most-called TTL function) rather than
    /// being an inert anchor.
    #[must_use]
    pub fn default_ttl_secs(&self) -> Option<i64> {
        crate::retention::RetentionModel::current().ttl_secs_for(self)
    }

    /// The raw per-tier TTL under the CURRENT discrete-tier retention model
    /// (Short 6h / Mid 7d / Long permanent). The canonical value source; callers
    /// go through [`Tier::default_ttl_secs`] (which routes via
    /// [`RetentionModel`](crate::retention::RetentionModel)). Kept separate so a
    /// future continuous cost-of-access model (G15) adds a `RetentionModel`
    /// variant + its own resolution WITHOUT rewriting these baseline values.
    #[must_use]
    pub fn discrete_ttl_secs(&self) -> Option<i64> {
        match self {
            Self::Short => Some(6 * crate::SECS_PER_HOUR),
            Self::Mid => Some(crate::SECS_PER_WEEK),
            Self::Long => None,
        }
    }
}

impl std::fmt::Display for Tier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
