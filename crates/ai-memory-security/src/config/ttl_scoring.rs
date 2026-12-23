// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use crate::models::Tier;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// TTL configuration
// ---------------------------------------------------------------------------

/// Per-tier TTL overrides loaded from `[ttl]` section of config.toml.
#[allow(clippy::struct_field_names)]
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TtlConfig {
    /// Short-tier default TTL in seconds (default: 21600 = 6 hours)
    pub short_ttl_secs: Option<i64>,
    /// Mid-tier default TTL in seconds (default: 604800 = 7 days)
    pub mid_ttl_secs: Option<i64>,
    /// Long-tier TTL in seconds (default: none = never expires). Set >0 to add expiry.
    pub long_ttl_secs: Option<i64>,
    /// Short-tier TTL extension on access in seconds (default: 3600 = 1 hour)
    pub short_extend_secs: Option<i64>,
    /// Mid-tier TTL extension on access in seconds (default: 86400 = 1 day)
    pub mid_extend_secs: Option<i64>,
}

/// Resolved TTL values after merging config overrides with compiled defaults.
#[derive(Debug, Clone)]
#[allow(clippy::struct_field_names)]
pub struct ResolvedTtl {
    pub short_ttl_secs: Option<i64>,
    pub mid_ttl_secs: Option<i64>,
    pub long_ttl_secs: Option<i64>,
    pub short_extend_secs: i64,
    pub mid_extend_secs: i64,
}

impl Default for ResolvedTtl {
    fn default() -> Self {
        Self {
            short_ttl_secs: Tier::Short.default_ttl_secs(),
            mid_ttl_secs: Tier::Mid.default_ttl_secs(),
            long_ttl_secs: Tier::Long.default_ttl_secs(),
            short_extend_secs: crate::models::SHORT_TTL_EXTEND_SECS,
            mid_extend_secs: crate::models::MID_TTL_EXTEND_SECS,
        }
    }
}

/// Maximum configurable TTL: 10 years in seconds. Prevents integer overflow
/// when adding Duration to `Utc::now()`.
pub(super) const MAX_TTL_SECS: i64 = 315_360_000;

#[allow(dead_code)]
impl ResolvedTtl {
    /// Build from optional config overrides, falling back to compiled defaults.
    /// TTL values are clamped to `MAX_TTL_SECS` (10 years) to prevent overflow.
    /// Extension values are clamped to non-negative.
    pub fn from_config(cfg: Option<&TtlConfig>) -> Self {
        let defaults = Self::default();
        let Some(c) = cfg else {
            return defaults;
        };
        let clamp_ttl = |v: i64| -> Option<i64> {
            if v <= 0 {
                None
            } else {
                Some(v.min(MAX_TTL_SECS))
            }
        };
        Self {
            short_ttl_secs: c.short_ttl_secs.map_or(defaults.short_ttl_secs, clamp_ttl),
            mid_ttl_secs: c.mid_ttl_secs.map_or(defaults.mid_ttl_secs, clamp_ttl),
            long_ttl_secs: c.long_ttl_secs.map_or(defaults.long_ttl_secs, clamp_ttl),
            short_extend_secs: c
                .short_extend_secs
                .unwrap_or(defaults.short_extend_secs)
                .max(0),
            mid_extend_secs: c.mid_extend_secs.unwrap_or(defaults.mid_extend_secs).max(0),
        }
    }

    /// Get the default TTL for a given tier.
    pub fn ttl_for_tier(&self, tier: &Tier) -> Option<i64> {
        match tier {
            Tier::Short => self.short_ttl_secs,
            Tier::Mid => self.mid_ttl_secs,
            Tier::Long => self.long_ttl_secs,
        }
    }

    /// Get the TTL extension on access for a given tier.
    pub fn extend_for_tier(&self, tier: &Tier) -> Option<i64> {
        match tier {
            Tier::Short => Some(self.short_extend_secs),
            Tier::Mid => Some(self.mid_extend_secs),
            Tier::Long => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Transcript lifecycle (v0.7.0 I3) — per-namespace TTL + archive→prune
// ---------------------------------------------------------------------------

/// Compiled-in default for the transcript TTL: 30 days. After this
/// many seconds elapse from `created_at` AND every memory that links
/// the transcript has expired (or been deleted), the I3 background
/// sweeper marks the transcript archived.
pub const DEFAULT_TRANSCRIPT_TTL_SECS: i64 = 2_592_000;

/// Compiled-in default for the post-archive grace window: 7 days.
/// A transcript whose `archived_at` is older than this is hard-deleted
/// by the prune phase; the I2 join table is cleaned up via
/// `ON DELETE CASCADE`.
pub const DEFAULT_TRANSCRIPT_ARCHIVE_GRACE_SECS: i64 = crate::SECS_PER_WEEK;

/// Maximum transcript TTL / grace clamp: 10 years in seconds. Mirrors
/// [`MAX_TTL_SECS`] above so the same overflow guard applies to the
/// transcript lifecycle math when the resolved value flows into a
/// `chrono::Duration`.
const MAX_TRANSCRIPT_LIFECYCLE_SECS: i64 = 315_360_000;

/// `[transcripts]` block in `config.toml` — per-namespace TTL and
/// archive grace overrides for the I3 lifecycle sweeper.
///
/// ```toml
/// [transcripts]
/// default_ttl_secs   = 2592000   # 30 days; archive after this when memories all expired
/// archive_grace_secs = 604800    # 7 days; prune this long after archive
///
/// [transcripts.namespaces."team/audit"]
/// default_ttl_secs = 31536000    # 1 year — compliance retention override
///
/// [transcripts.namespaces."ephemeral/*"]
/// default_ttl_secs = 86400       # 1 day — short-lived scratchpad
/// ```
///
/// Resolution: the sweeper picks the longest-prefix matching namespace
/// override (with literal `"*"` patterns last), falls back to the
/// global `default_ttl_secs` / `archive_grace_secs` on this struct,
/// and finally to the compiled defaults above.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TranscriptsConfig {
    /// Global default seconds-since-creation before the sweeper
    /// considers a transcript archive-eligible. `None` → compiled
    /// default ([`DEFAULT_TRANSCRIPT_TTL_SECS`] = 30 days).
    pub default_ttl_secs: Option<i64>,
    /// Global default seconds an archived transcript lingers before
    /// the prune phase deletes it. `None` → compiled default
    /// ([`DEFAULT_TRANSCRIPT_ARCHIVE_GRACE_SECS`] = 7 days).
    pub archive_grace_secs: Option<i64>,
    /// Per-namespace overrides keyed by namespace pattern. Patterns
    /// are matched literally first; a trailing `/*` selects every
    /// child namespace under the prefix; the bare `"*"` is the
    /// catch-all and is consulted last.
    pub namespaces: Option<std::collections::HashMap<String, TranscriptNamespaceConfig>>,
    /// v0.7.0 I1 cap (#628 agent-3 follow-up): the maximum number of
    /// bytes a single transcript may decompress to before
    /// `transcripts::fetch` rejects it as a decompression bomb. `None`
    /// → compiled default ([`crate::transcripts::MAX_DECOMPRESSED_BYTES`]
    /// = 16 MiB). Operators with legitimately larger transcripts
    /// raise the cap explicitly; the cap is per-call, so concurrent
    /// fetches consume up to N × this value of transient memory.
    pub max_decompressed_bytes: Option<usize>,
}

/// Per-namespace overrides nested under
/// `[transcripts.namespaces."<pattern>"]`. Each field independently
/// overrides the [`TranscriptsConfig`] global default; an unset field
/// inherits.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TranscriptNamespaceConfig {
    /// Namespace-specific TTL override.
    pub default_ttl_secs: Option<i64>,
    /// Namespace-specific archive-grace override.
    pub archive_grace_secs: Option<i64>,
    /// v0.7 I5 — per-namespace opt-in intent for the reference R5 pre_store
    /// transcript-extractor hook (`tools/transcript-extractor/`).
    ///
    /// **RESERVED / NOT YET ENFORCED (FBL-30).** [`Self::auto_extract`] is
    /// resolved by [`TranscriptsConfig::auto_extract_for`], but NO production
    /// pre_store dispatch path consults it — there is no substrate mechanism to
    /// identify "the extractor hook" among generic `[[hook]]` command entries,
    /// so this flag cannot gate a generic hook. It does NOT short-circuit the
    /// pre_store chain (the extractor binary self-gates only on transcript
    /// shape). To actually scope the extractor to specific namespaces, use the
    /// per-hook `namespace` field in `hooks.toml` (wired by FBL-29): a
    /// `[[hook]]` with `namespace = "agent/claude"` fires ONLY in that
    /// namespace. `Some(false)` is identical to `None`; the field is retained
    /// as tested infrastructure for a future wiring.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_extract: Option<bool>,
}

/// Resolved transcript-lifecycle parameters for a single namespace.
/// Produced by [`TranscriptsConfig::resolve`] and consumed by the I3
/// sweeper to drive the archive + prune SQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedTranscriptLifecycle {
    /// Seconds-since-creation before archive eligibility. Always
    /// positive and `<= MAX_TRANSCRIPT_LIFECYCLE_SECS`.
    pub default_ttl_secs: i64,
    /// Seconds an archived row lingers before prune. Always
    /// positive and `<= MAX_TRANSCRIPT_LIFECYCLE_SECS`.
    pub archive_grace_secs: i64,
}

impl Default for ResolvedTranscriptLifecycle {
    fn default() -> Self {
        Self {
            default_ttl_secs: DEFAULT_TRANSCRIPT_TTL_SECS,
            archive_grace_secs: DEFAULT_TRANSCRIPT_ARCHIVE_GRACE_SECS,
        }
    }
}

impl TranscriptsConfig {
    /// Resolve the lifecycle parameters for `namespace`.
    ///
    /// Precedence:
    /// 1. Exact match in `namespaces` (e.g. `"team/audit"`).
    /// 2. Longest matching prefix pattern ending in `/*` (e.g.
    ///    `"team/*"` matches `"team/eng"` and `"team/eng/inner"`).
    /// 3. Bare `"*"` wildcard.
    /// 4. The struct-level `default_ttl_secs` / `archive_grace_secs`.
    /// 5. The compiled defaults
    ///    ([`DEFAULT_TRANSCRIPT_TTL_SECS`] / [`DEFAULT_TRANSCRIPT_ARCHIVE_GRACE_SECS`]).
    ///
    /// Each field is resolved independently — a per-namespace override
    /// that only sets `default_ttl_secs` inherits the global
    /// `archive_grace_secs`. Non-positive values fall through to the
    /// next layer; positive values are clamped to
    /// `MAX_TRANSCRIPT_LIFECYCLE_SECS` so the resolved `Duration`
    /// addition can never overflow `chrono`.
    #[must_use]
    pub fn resolve(&self, namespace: &str) -> ResolvedTranscriptLifecycle {
        let ns_table = self.namespaces.as_ref();

        // Walk the namespace overrides in precedence order, returning
        // the first that names the field. `None` means "fall through".
        let pick_ns = |field: fn(&TranscriptNamespaceConfig) -> Option<i64>| -> Option<i64> {
            let table = ns_table?;
            // 1. Exact literal match.
            if let Some(ns) = table.get(namespace) {
                if let Some(v) = field(ns) {
                    return Some(v);
                }
            }
            // 2. Longest-prefix `prefix/*` match.
            let mut prefix_hits: Vec<(&str, &TranscriptNamespaceConfig)> = table
                .iter()
                .filter_map(|(k, v)| {
                    let prefix = k.strip_suffix("/*")?;
                    if namespace == prefix || namespace.starts_with(&format!("{prefix}/")) {
                        Some((prefix, v))
                    } else {
                        None
                    }
                })
                .collect();
            prefix_hits.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
            for (_, ns) in &prefix_hits {
                if let Some(v) = field(ns) {
                    return Some(v);
                }
            }
            // 3. Bare wildcard.
            if let Some(ns) = table.get("*") {
                if let Some(v) = field(ns) {
                    return Some(v);
                }
            }
            None
        };

        let clamp = |v: i64, fallback: i64| -> i64 {
            if v <= 0 {
                fallback
            } else {
                v.min(MAX_TRANSCRIPT_LIFECYCLE_SECS)
            }
        };

        let ttl = pick_ns(|n| n.default_ttl_secs)
            .or(self.default_ttl_secs)
            .map_or(DEFAULT_TRANSCRIPT_TTL_SECS, |v| {
                clamp(v, DEFAULT_TRANSCRIPT_TTL_SECS)
            });
        let grace = pick_ns(|n| n.archive_grace_secs)
            .or(self.archive_grace_secs)
            .map_or(DEFAULT_TRANSCRIPT_ARCHIVE_GRACE_SECS, |v| {
                clamp(v, DEFAULT_TRANSCRIPT_ARCHIVE_GRACE_SECS)
            });

        ResolvedTranscriptLifecycle {
            default_ttl_secs: ttl,
            archive_grace_secs: grace,
        }
    }

    /// v0.7 I5 — resolve the `auto_extract` opt-in for `namespace`.
    ///
    /// Same precedence walk as [`Self::resolve`] but folds the
    /// boolean field of [`TranscriptNamespaceConfig::auto_extract`]:
    ///
    /// 1. Exact match.
    /// 2. Longest-prefix `prefix/*` match.
    /// 3. Bare wildcard `"*"`.
    /// 4. `false` (default off — matches the "every reference hook
    ///    ships off-by-default" lesson from G10/G11).
    ///
    /// **RESERVED / NOT YET ENFORCED (FBL-30).** This resolver is correct but
    /// has NO production caller: no pre_store dispatch path consults it, and
    /// the R5 reference extractor binary does NOT read config (it depends only
    /// on serde and self-gates on transcript shape). It is NOT the mechanism
    /// that scopes the extractor — the wired per-hook `namespace` field in
    /// `hooks.toml` (FBL-29) is. Kept as tested infrastructure for a future
    /// wiring; callers must not assume it gates anything today.
    #[must_use]
    pub fn auto_extract_for(&self, namespace: &str) -> bool {
        let Some(table) = self.namespaces.as_ref() else {
            return false;
        };
        // 1. Exact literal match.
        if let Some(ns) = table.get(namespace) {
            if let Some(v) = ns.auto_extract {
                return v;
            }
        }
        // 2. Longest-prefix `prefix/*` match.
        let mut prefix_hits: Vec<(&str, &TranscriptNamespaceConfig)> = table
            .iter()
            .filter_map(|(k, v)| {
                let prefix = k.strip_suffix("/*")?;
                if namespace == prefix || namespace.starts_with(&format!("{prefix}/")) {
                    Some((prefix, v))
                } else {
                    None
                }
            })
            .collect();
        prefix_hits.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
        for (_, ns) in &prefix_hits {
            if let Some(v) = ns.auto_extract {
                return v;
            }
        }
        // 3. Bare wildcard.
        if let Some(ns) = table.get("*") {
            if let Some(v) = ns.auto_extract {
                return v;
            }
        }
        // 4. Default off.
        false
    }
}

// ---------------------------------------------------------------------------
// Recall scoring (time-decay half-life) — v0.6.0.0
// ---------------------------------------------------------------------------

/// Per-tier half-life (days) overrides loaded from `[scoring]` section of
/// `config.toml`.
///
/// The half-life is the number of days it takes for a memory's recall score
/// to drop to 50% of its undecayed value. Shorter half-lives prioritize fresh
/// memories; longer half-lives give older memories more weight. Defaults are
/// chosen so each tier's decay curve matches its retention expectations:
/// `short` memories decay quickly (7 d), `mid` moderately (30 d), `long`
/// slowly (365 d).
///
/// Setting `legacy_scoring = true` disables the decay multiplier entirely,
/// restoring the pre-v0.6.0.0 blended-score behavior for A/B comparison or
/// if a recall-quality regression is reported.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RecallScoringConfig {
    /// Half-life for `short`-tier memories, in days (default 7).
    pub half_life_days_short: Option<f64>,
    /// Half-life for `mid`-tier memories, in days (default 30).
    pub half_life_days_mid: Option<f64>,
    /// Half-life for `long`-tier memories, in days (default 365).
    pub half_life_days_long: Option<f64>,
    /// When true, skip the decay multiplier entirely. Default false.
    #[serde(default)]
    pub legacy_scoring: bool,
}

/// Resolved scoring values after merging config overrides with compiled
/// defaults. Half-lives are clamped to the range `[0.1, 36_500.0]` days
/// (≈100 years) to keep the decay math well-behaved.
#[derive(Debug, Clone, Copy)]
pub struct ResolvedScoring {
    pub half_life_days_short: f64,
    pub half_life_days_mid: f64,
    pub half_life_days_long: f64,
    pub legacy_scoring: bool,
}

impl Default for ResolvedScoring {
    fn default() -> Self {
        Self {
            half_life_days_short: 7.0,
            half_life_days_mid: 30.0,
            half_life_days_long: 365.0,
            legacy_scoring: false,
        }
    }
}

impl ResolvedScoring {
    pub(super) const MIN_HALF_LIFE: f64 = 0.1;
    pub(super) const MAX_HALF_LIFE: f64 = 36_500.0;

    /// Build from optional config overrides, falling back to compiled
    /// defaults. Out-of-range values are silently clamped.
    pub fn from_config(cfg: Option<&RecallScoringConfig>) -> Self {
        let defaults = Self::default();
        let Some(c) = cfg else {
            return defaults;
        };
        let clamp = |v: f64| -> f64 { v.clamp(Self::MIN_HALF_LIFE, Self::MAX_HALF_LIFE) };
        Self {
            half_life_days_short: c
                .half_life_days_short
                .map_or(defaults.half_life_days_short, clamp),
            half_life_days_mid: c
                .half_life_days_mid
                .map_or(defaults.half_life_days_mid, clamp),
            half_life_days_long: c
                .half_life_days_long
                .map_or(defaults.half_life_days_long, clamp),
            legacy_scoring: c.legacy_scoring,
        }
    }

    /// Half-life in days for a given tier.
    pub fn half_life_for_tier(&self, tier: &Tier) -> f64 {
        match tier {
            Tier::Short => self.half_life_days_short,
            Tier::Mid => self.half_life_days_mid,
            Tier::Long => self.half_life_days_long,
        }
    }

    /// Compute the decay multiplier `exp(-ln(2) * age_days / half_life)`
    /// for a memory of the given tier and age. Returns `1.0` when
    /// `legacy_scoring` is true (no decay) or when `age_days` is non-positive
    /// (future timestamps, clock skew, or new memories).
    #[must_use]
    pub fn decay_multiplier(&self, tier: &Tier, age_days: f64) -> f64 {
        if self.legacy_scoring || age_days <= 0.0 {
            return 1.0;
        }
        let half_life = self.half_life_for_tier(tier);
        (-std::f64::consts::LN_2 * age_days / half_life).exp()
    }
}

/// v0.7.0 (issue #518) — parse a duration string of the form
/// `"<integer><unit>"` into a `chrono::Duration`. Supported units:
/// `s` (seconds), `m` (minutes), `h` (hours), `d` (days), `w` (weeks).
/// Whitespace and case are tolerated. Returns `None` on malformed
/// input — the caller falls through to "no since filter applied".
///
/// Intentionally a small bespoke parser rather than a `humantime`
/// dependency: the surface we need is tiny (4-5 units) and operators
/// expect the same shape they already type into `--since` flags.
#[must_use]
pub fn parse_duration_string(s: &str) -> Option<chrono::Duration> {
    let trimmed = s.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    let (num_part, unit_part) = trimmed.split_at(
        trimmed
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(trimmed.len()),
    );
    let n: i64 = num_part.parse().ok()?;
    if n < 0 {
        return None;
    }
    match unit_part.trim() {
        "s" | "sec" | "secs" | "second" | "seconds" => Some(chrono::Duration::seconds(n)),
        "m" | "min" | "mins" | "minute" | "minutes" => Some(chrono::Duration::minutes(n)),
        "h" | "hr" | "hrs" | "hour" | "hours" => Some(chrono::Duration::hours(n)),
        "d" | "day" | "days" => Some(chrono::Duration::days(n)),
        "w" | "wk" | "wks" | "week" | "weeks" => Some(chrono::Duration::weeks(n)),
        _ => None,
    }
}
