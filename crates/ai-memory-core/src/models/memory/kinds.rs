// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

// Canonical `MemoryKind` spellings duplicated across `as_str` / `from_str`
// (#1558 batch 6).
const KIND_OBSERVATION: &str = "observation";
const KIND_REFLECTION: &str = "reflection";
// v1.0.0 epistemic-typing vocab (#1945, spec §4 ship-now half). Named
// consts (never scattered literals) so the vendor / hardcoded-literal
// gates have a single definition site — the KIND_OBSERVATION precedent.
const KIND_TOLD: &str = "told";
const KIND_INSTRUCTION: &str = "instruction";
const KIND_INTERVENTION: &str = "intervention";
// v1.0.0 `kind_provenance` closed vocab (#1945, spec §4). Unsigned
// metadata recording HOW the kind was assigned — the ConfidenceSource
// precedent. Single-definition-site consts for the literal gates.
const KIND_PROVENANCE_DECLARED: &str = "declared";
const KIND_PROVENANCE_CHANNEL_DERIVED: &str = "channel_derived";
const KIND_PROVENANCE_REGEX: &str = "regex";
const KIND_PROVENANCE_LLM: &str = "llm";

/// L1-1 (v0.7.0) — typed memory-kind discriminator stored in the
/// `memories.memory_kind` column (schema v30).
///
/// `Observation` and `Reflection` exist since v0.7.0. `Persona`
/// landed in v0.7.0 QW-2 (schema v36) as the substrate-native
/// System Y-pattern L3 persona artefact.
///
/// v0.7.x Form 6 (issue #759) — Batman taxonomy extension. The
/// `Concept | Entity | Claim | Relation | Event | Conversation |
/// Decision` variants give downstream readers a richer atom-type
/// vocabulary aligned with the Batman framework's exemplar
/// (Tolaria's frontmatter-as-type schema). All seven variants
/// serialize as snake_case strings via the existing
/// `memory_kind TEXT` column — no schema migration is required
/// because the column has no CHECK constraint. Old rows with no
/// kind read as `Observation` (the SQL `DEFAULT 'observation'`).
///
/// v0.8.0 Pillar 2 (#1709) — typed-cognition extension. The
/// `Goal | Plan | Step` variants give the substrate first-class
/// vocabulary for an agent's typed cognition: a `Goal` is a desired
/// end-state, a `Plan` is the ordered strategy to reach it, and a
/// `Step` is one executable unit within that plan. Like the Form-6
/// variants they serialize as snake_case strings on the same
/// `memory_kind TEXT` column with no migration required.
/// A future-schema variant a binary doesn't recognise reads as
/// `Observation` via the `unwrap_or_default()` chain in
/// `row_to_memory` (forward-compat).
///
/// `Observation` is the default for every memory created before v30 (the
/// `DEFAULT 'observation'` SQL column handles the backfill contract for
/// rows that pre-date the migration; new inserts that omit the field also
/// land at `Observation`). `Reflection` is set by the `memory_reflect`
/// write path in addition to the existing `metadata.type='reflection'`
/// back-compat marker. `Persona` is set by the QW-2
/// `PersonaGenerator` and the `memory_persona_generate` MCP tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MemoryKind {
    /// Default — a direct observation or note from the caller.
    #[default]
    Observation,
    /// A memory synthesised by the reflection pass over lower-depth
    /// peers (set by `memory_reflect` and the curator reflection pass).
    Reflection,
    /// v0.7.0 QW-2 — Persona-as-artifact. A curator-generated
    /// Markdown profile summarising an entity, derived from a
    /// cluster of Reflection-kind memories about that entity. The
    /// `entity_id` + `persona_version` columns on `memories` are
    /// populated only for this variant.
    Persona,
    /// v0.7.x Form 6 — abstract definition / vocabulary term
    /// ("ownership is a Rust borrow-checker rule").
    Concept,
    /// v0.7.x Form 6 — named real-world thing (person, org, product,
    /// system component). Pairs with `entity_id` on the row when the
    /// caller has registered the entity in the KG.
    Entity,
    /// v0.7.x Form 6 — factual assertion the caller is recording
    /// ("the build broke at 14:32 UTC"). Distinct from
    /// `Observation` in that a `Claim` is a propositional commitment;
    /// a `Reflection` chain may agree or contradict it.
    Claim,
    /// v0.7.x Form 6 — typed pair / triple. Anchors a KG relation
    /// inside the memory substrate so an operator can query the
    /// relation set with the same recall pipeline used for free-text.
    Relation,
    /// v0.7.x Form 6 — temporally-bounded happening
    /// ("deploy at 09:00", "incident at 14:32"). Distinct from
    /// `Observation` only when the caller wants the
    /// downstream-filtering surface to separate "what I saw" from
    /// "what happened".
    Event,
    /// v0.7.x Form 6 — captured dialogue turn (the substrate also
    /// stores conversations as `Observation`-kind today; this kind
    /// makes the type explicit for callers that want to filter to
    /// just conversational atoms).
    Conversation,
    /// v0.7.x Form 6 (L1-6 reservation) — choice point with
    /// rationale. Distinct from `Reflection` in that a `Decision`
    /// commits to a course of action; reflections summarise. The
    /// L1-6 work (v0.8.0) will likely add columns for
    /// rationale / alternatives, but the variant lands now so
    /// callers can start typing decisions.
    Decision,
    /// v0.8.0 Pillar 2 (#1709) — typed-cognition: a desired
    /// end-state / objective the agent is working toward. Distinct
    /// from `Decision` (a committed choice) in that a `Goal` names the
    /// target, not the path to it; a `Plan` enumerates that path and a
    /// `Step` is one executable unit within it.
    Goal,
    /// v0.8.0 Pillar 2 (#1709) — typed-cognition: an ordered strategy
    /// to reach a `Goal`. A `Plan` decomposes an objective into the
    /// sequence of `Step`s the agent intends to execute; downstream
    /// readers can filter to plans to reconstruct an agent's intended
    /// course of action.
    Plan,
    /// v0.8.0 Pillar 2 (#1709) — typed-cognition: a single executable
    /// unit within a `Plan`. The finest-grained typed-cognition atom —
    /// one actionable item whose completion advances the parent `Plan`
    /// toward its `Goal`.
    Step,
    /// v1.0.0 epistemic typing (#1945, spec §4) — RECEIVED hearsay: a
    /// claim the agent was *told* by another party, sitting epistemically
    /// BELOW `Observation` (the agent did not witness it). Distinct from
    /// `Claim` (a first-person propositional commitment) in that `Told`
    /// explicitly marks second-hand provenance. This slug is committed
    /// into the signed `SignableWrite` v2 genesis bytes (spec §2.2 \[4\]),
    /// so it is a T4-frozen wire value at v1.0.
    Told,
    /// v1.0.0 epistemic typing (#1945, spec §4) — a RECEIVED imperative:
    /// an instruction / directive the agent was given (fixes the L1
    /// operator-directive mis-stamp where directives were coerced to
    /// `Observation`). Signed genesis byte (spec §2.2 \[4\]); T4-frozen.
    Instruction,
    /// v1.0.0 epistemic typing (#1945, spec §4) — an ENACTED `do(X)`
    /// ground-truth: the do-calculus complement of `Observation`. Marks a
    /// memory recording an intervention the agent itself performed on the
    /// world (not merely observed). Signed genesis byte (spec §2.2 \[4\]);
    /// T4-frozen.
    Intervention,
}

impl MemoryKind {
    /// Column-wire string (matches the SQL `DEFAULT 'observation'` value).
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Observation => KIND_OBSERVATION,
            Self::Reflection => KIND_REFLECTION,
            Self::Persona => "persona",
            Self::Concept => "concept",
            Self::Entity => "entity",
            Self::Claim => "claim",
            Self::Relation => "relation",
            Self::Event => "event",
            Self::Conversation => "conversation",
            Self::Decision => "decision",
            Self::Goal => "goal",
            Self::Plan => "plan",
            Self::Step => "step",
            Self::Told => KIND_TOLD,
            Self::Instruction => KIND_INSTRUCTION,
            Self::Intervention => KIND_INTERVENTION,
        }
    }

    /// Parse the column-wire string. Returns `None` on unrecognised values
    /// so callers can fall back to `Observation` (forward-compat with
    /// future variants that land in a newer DB on an older binary).
    #[must_use]
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            KIND_OBSERVATION => Some(Self::Observation),
            KIND_REFLECTION => Some(Self::Reflection),
            "persona" => Some(Self::Persona),
            "concept" => Some(Self::Concept),
            "entity" => Some(Self::Entity),
            "claim" => Some(Self::Claim),
            "relation" => Some(Self::Relation),
            "event" => Some(Self::Event),
            "conversation" => Some(Self::Conversation),
            "decision" => Some(Self::Decision),
            "goal" => Some(Self::Goal),
            "plan" => Some(Self::Plan),
            "step" => Some(Self::Step),
            KIND_TOLD => Some(Self::Told),
            KIND_INSTRUCTION => Some(Self::Instruction),
            KIND_INTERVENTION => Some(Self::Intervention),
            _ => None,
        }
    }

    /// Enumerate every variant in declaration order. Used by the
    /// capabilities surface (Form 6 `CapabilityMemoryKindVocab`) and
    /// by the recall filter parser when the caller passes `"all"`.
    #[must_use]
    pub fn all() -> &'static [Self] {
        &[
            Self::Observation,
            Self::Reflection,
            Self::Persona,
            Self::Concept,
            Self::Entity,
            Self::Claim,
            Self::Relation,
            Self::Event,
            Self::Conversation,
            Self::Decision,
            Self::Goal,
            Self::Plan,
            Self::Step,
            Self::Told,
            Self::Instruction,
            Self::Intervention,
        ]
    }

    /// v0.7.x Form 6 — parse a comma-separated list of kind names
    /// into a deduplicated `Vec<MemoryKind>`.
    ///
    /// Two distinct empty cases are intentionally preserved (Cluster E
    /// audit COR-4 — issue #767):
    ///   * Input is **empty** (whitespace-only or zero non-empty tokens
    ///     after trim) → `None`. Callers treat this as "no filter
    ///     declared, return everything".
    ///   * Input is **non-empty but every token is unrecognised** (e.g.
    ///     `"reflektion,observetion"`) → `Some(vec![])`. Callers treat
    ///     this as "an intentional filter was declared and matched
    ///     nothing", returning zero rows. Collapsing this case to
    ///     `None` (the pre-COR-4 behaviour) silently inverted a typo
    ///     into "show ALL kinds", which is the bug the v0.7.0 audit
    ///     flagged.
    ///
    /// Known tokens are deduplicated; unknown tokens are dropped
    /// silently (forward-compat — a future variant emitted by a newer
    /// client should not break recall on an older binary), but the
    /// distinction above means dropping every token does NOT collapse
    /// into "no filter".
    #[must_use]
    pub fn parse_csv(s: &str) -> Option<Vec<Self>> {
        let mut out: Vec<Self> = Vec::new();
        let mut saw_any_token = false;
        for tok in s.split(',') {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            saw_any_token = true;
            if let Some(k) = Self::from_str(t)
                && !out.contains(&k)
            {
                out.push(k);
            }
        }
        if !saw_any_token {
            // Input was empty / whitespace-only — caller treats as
            // "no filter declared".
            None
        } else {
            // At least one non-empty token was supplied. Return the
            // recognised set verbatim — including the empty-vec case
            // when every token was unknown, so the caller can apply a
            // strict "match nothing" filter rather than silently
            // collapsing to "match everything".
            Some(out)
        }
    }
}

impl std::fmt::Display for MemoryKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// v1.0.0 epistemic typing (#1945, spec §4) — typed discriminator for
/// HOW a memory's [`MemoryKind`] was assigned.
///
/// Stored on the additive nullable `memories.kind_provenance TEXT`
/// column (schema v79) as **unsigned metadata** — it is NOT part of the
/// signed `SignableWrite` v2 envelope (unlike the `memory_kind` slug
/// itself, spec §2.2 \[4\]). It records *how* the kind was assigned, not
/// that the kind is true, so it is an ESTIMABLE provenance marker (spec
/// §4), a clone of the [`crate::models::memory::ConfidenceSource`] precedent. Surfaced in recall
/// so a consumer can distinguish a caller-DECLARED kind from a
/// channel-DERIVED one.
///
/// This is a closed vocabulary. `from_str` returns `None` off-vocab so
/// callers fall back to `None`/`Declared` (forward-compat with a future
/// variant landing in a newer DB read by an older binary). The
/// default-flip that makes caller silence sink to `Claim` is PHASED to
/// v0.10.0 (#1972) and deliberately NOT part of this stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum KindProvenance {
    /// The caller explicitly declared the `memory_kind` on the write.
    #[default]
    Declared,
    /// The kind was derived from the ingest channel / transport context
    /// (e.g. an operator-directive channel stamping `Instruction`).
    ChannelDerived,
    /// The kind was assigned by a deterministic regex classifier
    /// (`pre_store::auto_classify_kind` regex pass).
    Regex,
    /// The kind was assigned by an LLM classifier.
    Llm,
}

impl KindProvenance {
    /// Column-wire string for the `kind_provenance` column.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Declared => KIND_PROVENANCE_DECLARED,
            Self::ChannelDerived => KIND_PROVENANCE_CHANNEL_DERIVED,
            Self::Regex => KIND_PROVENANCE_REGEX,
            Self::Llm => KIND_PROVENANCE_LLM,
        }
    }

    /// Parse the column-wire string. Returns `None` off-vocab (forward-
    /// compat), mirroring [`MemoryKind::from_str`].
    #[must_use]
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            KIND_PROVENANCE_DECLARED => Some(Self::Declared),
            KIND_PROVENANCE_CHANNEL_DERIVED => Some(Self::ChannelDerived),
            KIND_PROVENANCE_REGEX => Some(Self::Regex),
            KIND_PROVENANCE_LLM => Some(Self::Llm),
            _ => None,
        }
    }

    /// Enumerate every variant in declaration order.
    #[must_use]
    pub fn all() -> &'static [Self] {
        &[Self::Declared, Self::ChannelDerived, Self::Regex, Self::Llm]
    }
}

impl std::fmt::Display for KindProvenance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata carrier key for [`KindProvenance`] (#1945, spec §4).
///
/// The provenance is stamped into `metadata` at each write entry point —
/// exactly the `attest_level` precedent — so it round-trips through the
/// `memories.metadata` column and is surfaced in recall automatically. The
/// physical v79 `kind_provenance` column is a denormalised, SQL-queryable
/// copy the persist funnel derives from this key (the `mentioned_entity_id`
/// precedent). Unsigned: it is NOT part of the `SignableWrite` v2 envelope.
pub const METADATA_KIND_PROVENANCE_KEY: &str = "kind_provenance";

impl KindProvenance {
    /// Stamp this provenance into a memory's `metadata` object (idempotent
    /// overwrite). A non-object metadata value is left untouched (the write
    /// paths always build an object metadata).
    pub fn stamp(self, metadata: &mut serde_json::Value) {
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert(
                METADATA_KIND_PROVENANCE_KEY.to_string(),
                serde_json::Value::String(self.as_str().to_string()),
            );
        }
    }

    /// Read the provenance stamped in a memory's `metadata`, if any and if
    /// on-vocab. `None` for legacy/unstamped rows (NULL stays legal) and for
    /// an off-vocab value (forward-compat with a future variant).
    #[must_use]
    pub fn from_metadata(metadata: &serde_json::Value) -> Option<Self> {
        metadata
            .get(METADATA_KIND_PROVENANCE_KEY)
            .and_then(serde_json::Value::as_str)
            .and_then(Self::from_str)
    }
}
