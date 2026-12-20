// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Default empty JSON object for memory metadata.
#[must_use]
pub fn default_metadata() -> Value {
    Value::Object(serde_json::Map::new())
}

/// v0.7.0 Form 5 (issue #758) — typed discriminator for the provenance
/// of a memory's `confidence` value.
///
/// Stored on `memories.confidence_source TEXT NOT NULL DEFAULT
/// 'caller_provided'` (schema v39 sqlite / v38 postgres). The auto-
/// derive engine in [`crate::confidence::derive`] writes
/// `AutoDerived` when [`crate::confidence::derive`] computes a fresh
/// value; the calibration sweep writes `Calibrated` when it replaces
/// the live value with a per-source baseline; the decay updater writes
/// `Decayed` after applying [`crate::confidence::decay::decayed`] on
/// recall touch. The (overwhelming-majority) legacy + default bucket
/// is `CallerProvided`, matching the SQL `DEFAULT` clause.
///
/// The discriminator lets recall ranking and the forensic bundle
/// reason about the trust path of a confidence score without re-running
/// the derivation. The calibration CLI scans the partial index
/// `idx_memories_confidence_source` (which excludes `caller_provided`)
/// to enumerate derived / calibrated / decayed rows cheaply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceSource {
    /// The legacy and default bucket — the caller's value was accepted
    /// verbatim. Matches the SQL `DEFAULT 'caller_provided'` clause on
    /// the `confidence_source` column added in schema v39 (sqlite) /
    /// v38 (postgres).
    #[default]
    CallerProvided,
    /// The Form 5 auto-derive engine (`crate::confidence::derive`)
    /// computed the value at write time from row signals (atom
    /// derivation, prior-corroboration count, source age, namespace
    /// baseline). Opt-in via `AI_MEMORY_AUTO_CONFIDENCE=1`.
    AutoDerived,
    /// The calibration sweep (`ai-memory calibrate confidence
    /// --from-shadow`) replaced the live value with a per-source
    /// baseline computed from observed shadow-mode samples.
    Calibrated,
    /// The freshness-decay updater (`crate::confidence::decay`) wrote
    /// a decayed copy of the previous value, bumping
    /// `confidence_decayed_at`. Fires when
    /// `AI_MEMORY_CONFIDENCE_DECAY=1` or the namespace policy
    /// `confidence_decay_half_life_days` is set.
    Decayed,
    /// v0.7.0 issue #1242 — the curator engine (atomisation
    /// `LlmCurator`, persona generator) computed the value at row-
    /// mint time without an explicit caller-supplied number. Atom
    /// rows inherit `confidence` from their parent memory; persona
    /// rows pin `confidence = 1.0` per the QW-2 brief. In both
    /// cases the value is engine-derived, not caller-supplied, and
    /// must be discoverable to the calibration sweep + the partial
    /// index `idx_memories_confidence_source` (which excludes
    /// `caller_provided`). Pre-#1242 these rows mis-labelled
    /// `confidence_source = CallerProvided`, hiding them from the
    /// derived-row enumeration and violating the audit-honesty
    /// invariant.
    CuratorDerived,
    /// v0.7.x issue #1591 — the caller OMITTED `confidence` and the
    /// store surface stamped the compiled [`DEFAULT_CONFIDENCE`]
    /// fallback. Pre-#1591 these rows mis-labelled
    /// `confidence_source = 'caller_provided'` — a false provenance
    /// claim that made an unexamined 1.0 indistinguishable from a
    /// caller's deliberate full-confidence assertion. The Form-5
    /// calibration / decay engines treat this bucket exactly like
    /// `caller_provided` (the value is not engine-derived), but
    /// auditors and recall ranking can now discount the compiled
    /// fallback honestly.
    Default,
}

impl ConfidenceSource {
    /// Column-wire string (matches the SQL `DEFAULT 'caller_provided'`
    /// value and the four documented discriminator values).
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CallerProvided => "caller_provided",
            Self::AutoDerived => "auto_derived",
            Self::Calibrated => "calibrated",
            Self::Decayed => "decayed",
            Self::CuratorDerived => "curator_derived",
            Self::Default => "default",
        }
    }

    /// Parse the column-wire string. Returns `None` on unrecognised
    /// values so callers can fall back to `CallerProvided` (forward-
    /// compat with future variants that land in a newer DB on an
    /// older binary).
    #[must_use]
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "caller_provided" => Some(Self::CallerProvided),
            "auto_derived" => Some(Self::AutoDerived),
            "calibrated" => Some(Self::Calibrated),
            "decayed" => Some(Self::Decayed),
            "curator_derived" => Some(Self::CuratorDerived),
            "default" => Some(Self::Default),
            _ => None,
        }
    }
}

impl std::fmt::Display for ConfidenceSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// v0.7.0 Form 5 (issue #758) — JSON snapshot of the signals that
/// produced an auto-derived or calibrated confidence value.
///
/// Stored on `memories.confidence_signals TEXT NULL` (schema v39
/// sqlite / v38 postgres) as a JSON-encoded envelope. NULL on legacy
/// rows and on rows whose `confidence_source = 'caller_provided'`.
/// Also written verbatim into the `confidence_shadow_observations.signals`
/// column per recall when shadow mode is enabled.
///
/// An auditor can reconstruct the derivation after the fact by
/// inspecting this snapshot — the recall ranker and the forensic
/// bundle preserve it across reads, so a downstream review never
/// needs to re-query the substrate at the then-current state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConfidenceSignals {
    /// Age (in days) of the source memory at the moment of derivation.
    /// Drives the `freshness_factor` exponent.
    pub source_age_days: f64,
    /// Whether the row is an atom of an existing memory (`atom_of IS
    /// NOT NULL`). Atom rows inherit higher base confidence because
    /// their provenance is anchored to a curator-validated parent.
    pub atom_derivation: bool,
    /// Count of related memories (via `memory_links`) at the moment of
    /// derivation. More corroboration → higher confidence; the
    /// formula uses `log10(1 + count)` to keep the bump sub-linear.
    pub prior_corroboration_count: i64,
    /// Pre-computed freshness factor `exp(-age / half_life)` clamped
    /// to `[0, 1]`. Stored alongside `source_age_days` so a future
    /// review can verify the half-life used at write time.
    pub freshness_factor: f64,
    /// Per-source baseline from the calibration table (median derived
    /// confidence for the row's `(namespace, source)` pair). `0.5`
    /// when no calibrated baseline exists yet.
    pub baseline_per_source: f64,
}

impl Default for ConfidenceSignals {
    fn default() -> Self {
        Self {
            source_age_days: 0.0,
            atom_derivation: false,
            prior_corroboration_count: 0,
            freshness_factor: 1.0,
            baseline_per_source: 0.5,
        }
    }
}

/// v0.7.0 Provenance Gap 5 (issue #888) — typed edit-source
/// discriminator gating the `storage::update` write-path branch.
///
/// * [`EditSource::Human`] (default) — direct in-place mutation, the
///   v0.6.x / pre-Gap-5 behaviour. Content is overwritten; the row's
///   `version` is bumped; no archive is created.
/// * [`EditSource::Llm`] / [`EditSource::Hook`] — append-and-archive.
///   A NEW memory row is minted carrying the patched content; a
///   `supersedes` link is written pointing new→old; the OLD row is
///   archived with `archive_reason = 'superseded'` so callers can
///   rewind via `memory_archive_list` to read the pre-edit state.
///
/// The split exists so caller intent (human-typed correction vs.
/// curator/LLM rewrite) is preserved in the audit trail. Mem9's
/// pattern: in-place for human edits, append-and-archive for
/// programmatic rewrites where the new content semantically replaces
/// the old.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EditSource {
    /// Direct in-place mutation of the existing row. Default.
    #[default]
    Human,
    /// Append-and-archive: mint a NEW row + supersedes link + archive
    /// the OLD row with `archive_reason='superseded'`.
    Llm,
    /// Append-and-archive: same shape as [`EditSource::Llm`] but
    /// records that a substrate hook triggered the rewrite.
    Hook,
    /// v0.7.x issue #1600 — direct in-place mutation performed by an
    /// AI/NHI agent. Mutation semantics are IDENTICAL to
    /// [`EditSource::Human`] (does NOT route through
    /// append-and-archive); the variant exists so the audit trail can
    /// distinguish a human-typed correction from an agent-initiated
    /// in-place edit. When `edit_source` is omitted on `memory_update`
    /// the default is derived from the resolved caller id via
    /// [`EditSource::default_for_agent_id`].
    Agent,
}

impl EditSource {
    /// #1600 — the closed wire vocabulary, in declaration order. The
    /// `memory_update` validation error names the valid set from this
    /// const so the message can never drift from the parser below.
    pub const ALL: [Self; 4] = [Self::Human, Self::Llm, Self::Hook, Self::Agent];

    /// Column-wire string used in audit log entries + the archive
    /// row's `archive_reason`-adjacent metadata.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Llm => "llm",
            Self::Hook => "hook",
            Self::Agent => "agent",
        }
    }

    /// Parse the column-wire string. Returns `None` on unrecognised
    /// values; per #1600 the MCP `memory_update` surface now surfaces
    /// `None` as a validation ERROR naming [`EditSource::ALL`] instead
    /// of silently defaulting to [`EditSource::Human`].
    #[must_use]
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "human" => Some(Self::Human),
            "llm" => Some(Self::Llm),
            "hook" => Some(Self::Hook),
            "agent" => Some(Self::Agent),
            _ => None,
        }
    }

    /// #1600 — default edit-source for an UPDATE whose caller omitted
    /// `edit_source`, derived from the resolved caller agent id: ids
    /// under [`crate::identity::sentinels::AI_AGENT_ID_PREFIX`]
    /// (`ai:…`) default to [`EditSource::Agent`]; every other shape
    /// (`host:…`, `anonymous:…`, bare operator ids) keeps the
    /// historical [`EditSource::Human`] default.
    #[must_use]
    pub fn default_for_agent_id(agent_id: &str) -> Self {
        if agent_id.starts_with(crate::identity::sentinels::AI_AGENT_ID_PREFIX) {
            Self::Agent
        } else {
            Self::Human
        }
    }

    /// `true` when the edit-source semantics call for the
    /// append-and-archive write path (vs. in-place mutation).
    #[must_use]
    pub fn appends_and_archives(&self) -> bool {
        matches!(self, Self::Llm | Self::Hook)
    }
}

/// v0.7.0 Form 4 (issue #757) — fact-provenance citation envelope.
///
/// One entry inside `Memory::citations`. The shape mirrors common
/// scholarly-citation needs while staying substrate-friendly:
///
/// * `uri` — URL, `doc:<id>` substrate pointer, or `file:<path>`. The
///   validator (`crate::validate::validate_citation`) rejects bare
///   strings; callers must use one of the typed schemes.
/// * `accessed_at` — RFC3339 timestamp at which the cited source was
///   read by the agent. Captures the fact-grain "when did this claim
///   become known to me" datum.
/// * `hash` — optional SHA-256 of the cited content. Lets a downstream
///   verifier confirm the source has not drifted since capture.
/// * `span` — optional byte-range pinning the specific quote inside
///   the cited body. Composes with `Memory::source_span` for
///   atom-grain lineage (the parent's span points into the source,
///   the atom's `source_span` points into the parent's body).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Citation {
    pub uri: String,
    pub accessed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<SourceSpan>,
}

/// v0.7.0 Form 4 (issue #757) — byte-range envelope used by
/// `Memory::source_span` and `Citation::span`.
///
/// `start` and `end` are zero-based byte offsets into the parent
/// body. The half-open convention `[start, end)` matches Rust's
/// slice semantics, so the cited slice is `body[start..end]`. The
/// validator (`crate::validate::validate_source_span`) requires
/// `start < end` and bounds both within `usize::MAX`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceSpan {
    pub start: usize,
    pub end: usize,
}

/// v0.7.0 Gap 4 (issue #887) — derived enum partitioning the
/// `confidence` real into operator-meaningful buckets so callers
/// (especially read-side reviewers) can filter by tier instead of
/// re-deriving thresholds at every site.
///
/// Thresholds are stable and load-bearing — operators have wired
/// dashboards / human-review queues against them and a change here
/// is a wire-level break. Bumping a threshold is therefore a
/// schema-bump-class decision, NOT a code-tuning decision.
///
/// - [`ConfidenceTier::Confirmed`] — `>= 0.95`. High-confidence
///   substrate-curated atoms, typically calibrated by the Form 5
///   pipeline or asserted by a trusted upstream.
/// - [`ConfidenceTier::Likely`] — `0.7 ..= 0.949…`. Default
///   caller-provided observations sit here.
/// - [`ConfidenceTier::Ambiguous`] — `< 0.7`. The human-review
///   queue: the caller themselves flagged uncertainty (or the
///   decay updater walked the value down). Operators commonly
///   filter their review tool against this tier.
///
/// Surfaced to MCP callers via the `confidence_calibration.tier_thresholds`
/// block on `memory_capabilities` (Gap 4 read-path closeout).
///
/// # Disambiguation (issue #970)
///
/// The codebase has three enums whose names end in `Tier`.
/// `ConfidenceTier` (this enum) is the **confidence-value bucket**;
/// it is unrelated to:
///
/// - [`crate::models::memory::Tier`] — memory-lifecycle TTL bucket (Short/Mid/Long).
/// - [`crate::config::FeatureTier`] — host capability tier
///   (Keyword/Semantic/Smart/Autonomous).
///
/// They do not share variants, wire strings, or call sites. See
/// `docs/internal/enum-proliferation-audit-970.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceTier {
    Confirmed,
    Likely,
    Ambiguous,
}

impl ConfidenceTier {
    /// Inclusive lower bound for [`ConfidenceTier::Confirmed`]. Above
    /// this is a high-confidence observation / calibration result.
    pub const CONFIRMED_MIN: f64 = 0.95;
    /// Inclusive lower bound for [`ConfidenceTier::Likely`]. Below
    /// this is the human-review tier ([`ConfidenceTier::Ambiguous`]).
    pub const LIKELY_MIN: f64 = 0.7;

    /// Bucket a raw confidence value. NaN is conservatively mapped
    /// to [`ConfidenceTier::Ambiguous`] so a corrupt input lands in
    /// the human-review queue rather than masquerading as confirmed.
    #[must_use]
    pub fn from_confidence(c: f64) -> Self {
        if c.is_nan() {
            return Self::Ambiguous;
        }
        if c >= Self::CONFIRMED_MIN {
            Self::Confirmed
        } else if c >= Self::LIKELY_MIN {
            Self::Likely
        } else {
            Self::Ambiguous
        }
    }

    /// Wire string for this tier. Matches the serde `rename_all =
    /// "snake_case"` derive above so the JSON and the unstructured
    /// helper agree.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Likely => "likely",
            Self::Ambiguous => "ambiguous",
        }
    }

    /// Parse a wire string back into the enum. Returns `None` on
    /// unrecognised input so callers can decide whether to error or
    /// fall through to "no filter".
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "confirmed" => Some(Self::Confirmed),
            "likely" => Some(Self::Likely),
            "ambiguous" => Some(Self::Ambiguous),
            _ => None,
        }
    }
}

/// Compiled default `confidence` stamped when a store surface (MCP
/// `memory_store`, HTTP `POST /api/v1/memories`, CLI `ai-memory store`)
/// receives no explicit caller value. #1591 — rows minted from this
/// fallback carry `confidence_source = `[`ConfidenceSource::Default`]
/// instead of falsely claiming `caller_provided`.
pub const DEFAULT_CONFIDENCE: f64 = 1.0;

/// #10646 G-03a — SQL expression for effective recall confidence on Postgres.
/// Discounts `confidence_source = 'default'` (or NULL) to `0.5`, AND caps
/// uncorroborated `memory_kind = 'claim'` rows (`caller_provided` with no
/// positive `prior_corroboration_count`) at `0.5` so bare claims never receive
/// confirmed-fact ranking weight. Uses a regex check on `confidence_signals`
/// (TEXT) to avoid JSON cast errors on corrupt/legacy text.
#[cfg(feature = "sal-postgres")]
pub(crate) const EFFECTIVE_CONFIDENCE_PG_SQL: &str = "CASE \
    WHEN confidence_source = 'default' OR confidence_source IS NULL THEN 0.5 \
    WHEN memory_kind = 'claim' \
         AND confidence_source = 'caller_provided' \
         AND NOT (confidence_signals IS NOT NULL \
                  AND confidence_signals ~ '\"prior_corroboration_count\"[[:space:]]*:[[:space:]]*[1-9]') \
    THEN LEAST(confidence, 0.5) \
    ELSE confidence \
END";
