// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use serde_json::Value;

mod authority_origin;
mod confidence;
mod falsifier;
mod kinds;
mod lifecycle;
mod queries;
mod requests;
mod responses;
mod tier;

pub use authority_origin::{
    ACTION_STORE_AUTHORITY_ORIGIN, ACTION_UPDATE_AUTHORITY_ORIGIN, AuthorityOrigin,
    OPERATOR_DIRECTIVE_REFUSAL, validate_authority_origin_update, validate_authority_origin_write,
};
#[cfg(feature = "sal-postgres")]
pub use confidence::EFFECTIVE_CONFIDENCE_PG_SQL;
pub use confidence::{
    Citation, ConfidenceSignals, ConfidenceSource, ConfidenceTier, DEFAULT_CONFIDENCE, EditSource,
    SourceSpan, default_metadata,
};
pub use falsifier::{
    ACTIVE_SOURCE_REFS_ENV, Falsifier, FalsifierStatus, FalsifierSummary,
    MAX_FALSIFIER_CHECK_URI_BYTES, MAX_FALSIFIER_CONDITION_BYTES,
    MAX_FALSIFIER_EVIDENCE_KIND_BYTES, MAX_FALSIFIER_SOURCE_REF_BYTES, MAX_FALSIFIERS_PER_MEMORY,
    attach_falsifier_signals, canonical_falsifiers_sha256, evaluate_falsifiers,
    resolve_live_source_refs, resolve_live_source_refs_batch,
};
pub use kinds::{KindProvenance, METADATA_KIND_PROVENANCE_KEY, MemoryKind};
pub use lifecycle::{
    LifecycleState, QuarantinedMemory, RECALL_VISIBLE_LIFECYCLE_STATES, TITLE_SLOT_CONFLICT_TARGET,
    TITLE_SLOT_INDEX_PREDICATE, TITLE_SLOT_MERGE_BACKSTOP_HEAD, TitleSlotAdmission,
    lifecycle_visible_clause, quarantine_hidden_clause, restore_reopen_lifecycle_assignment,
    title_slot_merge_backstop,
};
pub use queries::{ForgetQuery, ListQuery, RecallBody, RecallQuery, SearchQuery};
pub use requests::{
    CreateMemory, DEFAULT_PRIORITY, PRIORITY_MAX, PRIORITY_MIN, UpdateMemory, normalize_priority,
};
pub use responses::{
    CandidateCounts, NamespaceCount, RecallMeta, RecallTelemetry, SemanticWithheld, Stats,
    TierCount,
};
pub use tier::Tier;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Memory {
    pub id: String,
    pub tier: Tier,
    pub namespace: String,
    pub title: String,
    pub content: String,
    pub tags: Vec<String>,
    pub priority: i32,
    /// 0.0-1.0 — how certain is this memory
    pub confidence: f64,
    /// Who/what created this row. Role-categorical, not vendor-specific.
    /// Canonical closed set lives in `crate::validate::VALID_SOURCES`
    /// at v0.7.0:
    ///   `user`, `nhi` ([`crate::validate::DEFAULT_NHI_SOURCE`] — the
    ///   vendor-neutral substrate default for AI-NHI-minted writes per
    ///   #1175), `claude` (deprecated; back-compat only, removal in
    ///   v0.8.x), `hook`, `api`, `cli`, `import`, `consolidation`,
    ///   `system`, `chaos`, `notify` (S32 inbox replication path).
    /// Validator surface: [`crate::validate::validate_source`].
    pub source: String,
    pub access_count: i64,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_accessed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default = "default_metadata")]
    pub metadata: Value,
    /// v0.7.0 Task 1/8 (recursive learning) — depth in the substrate-native
    /// reflection recursion tree. `0` for memories minted directly from a
    /// caller (or any pre-v0.7.0 row), positive for memories synthesised by
    /// the reflection pass over lower-depth peers. Operators can cap recursion
    /// depth at write time; readers can filter / sort by it.
    ///
    /// `#[serde(default)]` lets pre-v0.7.0 JSON payloads (and older federation
    /// peers) deserialize cleanly — missing → 0, which matches the SQL
    /// `DEFAULT 0` on the column added in schema v29 (SQLite) / v31 (Postgres).
    #[serde(default)]
    pub reflection_depth: i32,
    /// L1-1 (v0.7.0) — typed memory-kind discriminator.  Stored in
    /// `memories.memory_kind TEXT NOT NULL DEFAULT 'observation'` (schema v30).
    /// `Observation` for every pre-v30 row (SQL default); `Reflection` for
    /// memories minted by `memory_reflect` or the curator reflection pass.
    ///
    /// `#[serde(default)]` ensures round-trips with pre-v30 federation peers
    /// that don't yet emit the field.
    #[serde(default)]
    pub memory_kind: MemoryKind,
    /// v0.7.0 QW-2 — populated only when `memory_kind == Persona`.
    /// Identifies the subject of the persona. Stored on the SQL
    /// column `memories.entity_id TEXT NULL` (schema v36).
    /// `skip_serializing_if = "Option::is_none"` keeps the absent
    /// shape on the wire for pre-QW-2 federation peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    /// v0.7.0 QW-2 — monotonic per-(entity_id, namespace) version
    /// counter for the Persona artefact. Populated only when
    /// `memory_kind == Persona`. Each `PersonaGenerator::generate`
    /// call writes a new row with `version + 1`; older rows stay
    /// queryable for audit / rollback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona_version: Option<i32>,
    /// v0.7.0 Form 4 (issue #757) — fact-provenance citations array.
    /// Each entry carries a typed [`Citation`] envelope (uri,
    /// accessed_at, optional hash, optional span). Stored on the
    /// `memories.citations` TEXT column (schema v38) as a JSON-encoded
    /// array — legacy rows default to an empty vector via the SQL
    /// `DEFAULT '[]'` clause and the serde default below. Validator
    /// surface lives at `crate::validate::validate_citation`.
    ///
    /// **NSA CSI MCP Security mapping.** Part of the Form 4
    /// fact-provenance triple (`citations` + `source_uri` +
    /// `source_span`) that addresses NSA concerns (b) Insecure
    /// context or data serialization + (g) Poor or missing audit
    /// logs, and contributes to NSA recommendations (c) Validate
    /// parameters + (f) Filter and monitor output pipelines per the
    /// National Security Agency Cybersecurity Information document
    /// on MCP security (U/OO/6030316-26 | PP-26-1834, May 2026
    /// Version 1.0). Capability inventory anchor:
    /// `form_4_fact_provenance`. The mapping is described — without
    /// implying NSA endorsement of ai-memory or AlphaOne LLC — at
    /// `docs/compliance/nsa-csi-mcp.html` §3.2 / §3.7 / §4.3 / §4.6.
    #[serde(default)]
    pub citations: Vec<Citation>,
    /// v0.7.0 Form 4 (issue #757) — first-class URI-form pointer to
    /// the cited source body. Distinct from the role-label `source`
    /// column. Accepted schemes: `uri:` (HTTP URL), `doc:` (substrate
    /// doc id), `file:` (filesystem path). Validator surface lives at
    /// `crate::validate::validate_source_uri`. Mapped onto the
    /// `memories.source_uri` TEXT column (schema v38). NULL on legacy
    /// rows and on rows that do not yet carry a URI form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_uri: Option<String>,
    /// v0.7.0 Form 4 (issue #757) — byte-range into the parent source
    /// body. Populated by the WT-1-B atomisation writer for each atom
    /// (atom-grain span fact-provenance) and may be set by callers
    /// who can pin the offset of a memory inside its referenced
    /// source. Mapped onto the `memories.source_span` TEXT column
    /// (schema v38) as a JSON `{start, end}` envelope. Validator
    /// surface lives at `crate::validate::validate_source_span`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<SourceSpan>,
    /// v0.7.0 Form 5 (issue #758) — typed discriminator naming the
    /// provenance of the `confidence` value. Stored on
    /// `memories.confidence_source TEXT NOT NULL DEFAULT
    /// 'caller_provided'` (schema v39 sqlite / v38 postgres). Defaults
    /// to `CallerProvided` for every legacy row and every write that
    /// arrives with the auto-derive engine disabled.
    #[serde(default)]
    pub confidence_source: ConfidenceSource,
    /// v0.7.0 Form 5 — JSON snapshot of the signals that produced an
    /// auto-derived or calibrated confidence value. Mapped onto
    /// `memories.confidence_signals TEXT NULL` (schema v39 sqlite /
    /// v38 postgres). NULL on legacy rows and on rows whose
    /// `confidence_source = CallerProvided`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_signals: Option<ConfidenceSignals>,
    /// v0.7.0 Form 5 — RFC3339 stamp of the last decay computation.
    /// Mapped onto `memories.confidence_decayed_at TEXT NULL` (schema
    /// v39 sqlite / v38 postgres). NULL on legacy rows and on rows
    /// never touched by the decay updater.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_decayed_at: Option<String>,
    /// v0.7.0 Provenance Gap 1 (issue #884, schema v45 sqlite) —
    /// optimistic-concurrency counter. Bumped on every mutation:
    /// `storage::update` AND the `(title, namespace)` upsert-merge arm
    /// of `storage::insert` (#1632). Two callers writing against the
    /// same `expected_version` race exactly one winner; the loser
    /// receives a typed `CONFLICT` envelope naming the current stored
    /// version. The confidence-decay sweep is the only documented
    /// non-bumping mutator (tests/non_version_bumping_sites_1036.rs).
    /// Legacy rows land at `version = 1` via the SQL DEFAULT
    /// clause. `#[serde(default = "default_memory_version")]` keeps
    /// pre-v45 federation peers / JSON payloads deserialising cleanly.
    #[serde(default = "default_memory_version")]
    pub version: i64,
    /// v0.8.0 Pillar 2 (#1709) — typed-cognition lifecycle state. Stored on
    /// `memories.lifecycle_state TEXT NOT NULL DEFAULT 'open'` (schema v64).
    /// `Open` for every legacy / pre-v64 row (SQL default) and every fresh
    /// store that omits the field; transitions are enforced on
    /// `memory_update` via [`LifecycleState::can_transition_to`].
    ///
    /// `#[serde(default)]` ensures round-trips with pre-v64 federation peers
    /// (and JSON payloads) that don't yet emit the field — missing → `Open`,
    /// matching the SQL `DEFAULT 'open'`.
    #[serde(default)]
    pub lifecycle_state: LifecycleState,
    /// v0.9.0 G8 (#1825) — the additive, content-addressed BLAKE3
    /// content-id (`b3:<hex>`) minted from this memory's GENESIS identity
    /// (`agent_id + namespace + screen(title) + memory_kind + created_at +
    /// SHA256(screen(content))`). Sits ALONGSIDE `id` (the UUID stays the
    /// PK / every FK / the federation LWW tiebreak); the cid is a second,
    /// content-derived name. Stored in `memories.cid TEXT` (schema v74),
    /// `NULL` on legacy rows the v74 backfill couldn't stamp (undecryptable
    /// or `version >= 2` re-stored rows). The storage-internal `cid_genesis`
    /// pre-image BLOB is NOT a `Memory` field — it is read on demand only by
    /// the verify path ([`crate::identity::cid::verify_cid`]).
    ///
    /// `#[serde(default, skip_serializing_if = "Option::is_none")]` keeps
    /// the absent shape off the wire for pre-v74 federation peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    /// v1.0.0 #1834 (TRACT G20, schema v79) — claim-level bitemporal
    /// VALID-TIME lower bound: the RFC3339 instant from which this claim is
    /// asserted to hold IN THE WORLD. DISTINCT from `created_at` (transaction
    /// time — when the row was written): a backfilled fact can be valid_from a
    /// past instant, a future-effective policy from a future one. `None` =
    /// unbounded past (−∞), so a claim with no lower bound is valid at every
    /// `valid_at` query instant (legacy / default rows stay visible). Stored
    /// on `memories.valid_from TEXT NULL`. Mirrors the `memory_links`
    /// edge-level temporal columns. UNSIGNED, caller-CLAIMED metadata — NOT in
    /// the `SignableWrite` v2 envelope; the federation write-signature path
    /// does NOT attest it (trust-on-write, like `metadata.agent_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    /// v1.0.0 #1834 (TRACT G20, schema v79) — claim-level bitemporal
    /// VALID-TIME upper bound (END-EXCLUSIVE): the RFC3339 instant AT which the
    /// claim stops being asserted. A `valid_at` query matches when
    /// `valid_until IS NULL OR valid_until > valid_at` (half-open
    /// `[valid_from, valid_until)`, SQL:2011 convention — a claim ending at T
    /// and one starting at T do not both match `valid_at = T`). `None` = still
    /// valid (unbounded future, +∞). Set/updated via `memory_update` to CLOSE a
    /// claim (the canonical bitemporal event); `valid_from` is immutable once
    /// set (a correction is a supersede, not a mutation). Stored on
    /// `memories.valid_until TEXT NULL`. Same UNSIGNED / non-attested posture
    /// as `valid_from`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    /// v1.1.0 (#10838, schema v110) — first-class, non-downgradeable authority
    /// origin / sticky taint provenance. Stored on
    /// `memories.authority_origin TEXT NOT NULL DEFAULT 'agent_inference'`.
    /// `#[serde(default)]` keeps pre-v1.1.0 JSON payloads backward-compatible.
    #[serde(default)]
    pub authority_origin: AuthorityOrigin,
    /// v1.1.0 (#10835, schema v110) — first-class per-record disconfirming
    /// conditions (`falsifiers`) with optional evidence-bound `source_ref`.
    /// Stored on `memories.falsifiers TEXT NOT NULL DEFAULT '[]'`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub falsifiers: Vec<Falsifier>,
}

impl Memory {
    /// Total number of declared `pub <name>: <type>` fields on the
    /// `Memory` struct. SSOT for the struct field count narrative across
    /// docs and parity pins (30 at v1.0.0; +2 at v1.1.0 for #10838
    /// `authority_origin` and #10835 `falsifiers` = 32).
    /// Adding or removing a field requires
    /// bumping this const in the same commit, OR the parity test pin
    /// at `tests/memory_field_count_invariant.rs` fails the build.
    ///
    /// Multi-agent literal-sweep reference: scanner B finding F-B1.x
    /// (Memory shape drift), mirrors the
    /// `MemoryLinkRelation::COUNT` + `EXPECTED_CLI_SUBCOMMANDS_*`
    /// drift-blocker pattern landed in commits 960578cfd + 233e8a247.
    pub const FIELD_COUNT: usize = 32;

    /// #3404 — the ONE canonical `memories` row projection. Every
    /// `Memory`-materializing read on both backends (sqlite `storage`
    /// via `memory_row_columns`, postgres via `MEMORY_READ_COLUMNS`)
    /// projects exactly these columns, so `version`, `cid`,
    /// `lifecycle_state`, the VALID-time bounds, `authority_origin`,
    /// `falsifiers` and `confidence_source` always come from the row —
    /// never from the `.unwrap_or(...)` fallbacks in the row mappers.
    /// 32 `Memory` struct fields + `encrypted_envelope` (the at-rest
    /// decrypt input, not a struct field). Keep in step with `FIELD_COUNT`;
    /// the `pg_projection_column_fidelity_2585` census pins the same 33
    /// names against the postgres DDL.
    pub const READ_COLUMNS: &str = "id, tier, namespace, title, content, tags, \
         priority, confidence, source, access_count, created_at, updated_at, last_accessed_at, \
         expires_at, metadata, reflection_depth, memory_kind, entity_id, persona_version, \
         citations, source_uri, source_span, confidence_source, confidence_signals, \
         confidence_decayed_at, version, lifecycle_state, cid, valid_from, valid_until, \
         authority_origin, falsifiers, encrypted_envelope";

    /// v0.7.0 #1466 — the `expires_at` value a fresh store must persist.
    /// An explicit value the caller supplied wins; otherwise a non-`Long`
    /// row is stamped with `created_at + Tier::default_ttl_secs()` so it
    /// is reapable by GC (`expires_at IS NOT NULL AND expires_at < now`).
    /// `Long` rows have no TTL and stay immortal (returns `None`) — v1.0.0
    /// #2399: including when the caller supplied an explicit `expires_at`,
    /// which the long-tier gate overrides so a fresh long-tier insert can
    /// never be handed to the tier-blind GC reap predicate.
    ///
    /// Single SSOT for the tier-default backfill across every store
    /// backend (SQLite `storage::insert` + the `insert_with_conflict` /
    /// `insert_if_newer` / `consolidate` siblings, and the Postgres
    /// `store` path). Before this, those paths bound `expires_at`
    /// verbatim, so any internal caller that hand-built a `mid`/`short`
    /// Memory with `expires_at: None` created an immortal row GC could
    /// never collect. The interval comes from `Tier::default_ttl_secs()`
    /// — no hardcoded TTL literal — so it can never drift from the
    /// canonical per-tier TTL. Output mirrors the normal store path
    /// (`to_rfc3339`) so the string comparison in `gc()` stays
    /// monotonic; a malformed `created_at` falls back to `now` rather
    /// than silently dropping the expiry.
    #[must_use]
    pub fn effective_expires_at(&self) -> Option<String> {
        // v1.0.0 #2399 — the #1626 long-tier immortality coupling, enforced at
        // the SHARED write funnel (this helper is the SSOT every store path
        // binds `expires_at` through: sqlite `insert_inner` / the
        // `ConflictMode::Error` arm / `consolidate` / both federation funnels,
        // and ~10 postgres write sites). Pre-#2399 the explicit-value
        // passthrough BELOW was tier-blind, so a FRESH insert of a `long` row
        // that carried a caller-supplied `expires_at` kept that expiry — while
        // EVERY other lane forces NULL for long: the insert `ON CONFLICT` arms
        // (`expires_at = CASE WHEN excluded.tier = 'long' OR memories.tier =
        // 'long' THEN NULL ...`), both update funnels (#2331 FBL-01) and the
        // supersede funnel. Because the GC reap predicate is TIER-BLIND
        // (`expires_at IS NOT NULL AND expires_at < now`), that left a
        // documented-permanent row archived — or hard-deleted + crypto-erased
        // under `archive_on_gc=false` — at the caller's deadline. Silent
        // destruction of a documented-permanent row is a direct North-Star
        // data-integrity violation, so the tier gate runs FIRST and overrides
        // the caller value, exactly as the other lanes do.
        if matches!(self.tier, Tier::Long) {
            return None;
        }
        if self.expires_at.is_some() {
            return self.expires_at.clone();
        }
        let ttl = self.tier.default_ttl_secs()?;
        let base = chrono::DateTime::parse_from_rfc3339(&self.created_at)
            .map(|dt| dt.with_timezone(&chrono::Utc))
            .unwrap_or_else(|_| chrono::Utc::now());
        Some((base + chrono::Duration::seconds(ttl)).to_rfc3339())
    }
}

/// Default for [`Memory::version`] on rows that pre-date schema v45
/// (or JSON payloads from clients that haven't learned about the
/// column yet). Matches the SQL DEFAULT clause on the column.
#[must_use]
pub fn default_memory_version() -> i64 {
    1
}

impl Memory {
    /// v0.7.0 Gap 4 (#887) + #3266 R3 / #10646 G-03a — derived
    /// [`ConfidenceTier`] for this memory.
    ///
    /// Thresholds the stored `confidence` via
    /// [`ConfidenceTier::from_confidence`], then enforces Boids R3 epistemic
    /// honesty so bare or uncorroborated assertions NEVER present or filter
    /// as [`ConfidenceTier::Confirmed`]:
    /// - Rows with `confidence_source == ConfidenceSource::Default` (caller
    ///   omitted `confidence` and the store stamped `DEFAULT_CONFIDENCE = 1.0`)
    ///   are capped at [`ConfidenceTier::Likely`].
    /// - Uncorroborated [`MemoryKind::Claim`] rows (i.e. `Default` or
    ///   `CallerProvided` without substrate-backed corroboration) are capped
    ///   at [`ConfidenceTier::Likely`]; a `Claim` reaches `Confirmed` only
    ///   when `confidence >= 0.95` AND [`Memory::is_corroborated_claim`] is
    ///   `true`.
    ///
    /// Rows with `confidence < 0.95` keep their exact numeric tier (`Likely`
    /// or `Ambiguous`). Non-default non-`Claim` rows with `confidence >= 0.95`
    /// remain `Confirmed` for backward compatibility.
    #[must_use]
    pub fn confidence_tier(&self) -> ConfidenceTier {
        let raw = ConfidenceTier::from_confidence(self.confidence);
        if raw != ConfidenceTier::Confirmed {
            return raw;
        }
        if self.confidence_source == ConfidenceSource::Default {
            return ConfidenceTier::Likely;
        }
        if self.memory_kind == MemoryKind::Claim && !self.is_corroborated_claim() {
            return ConfidenceTier::Likely;
        }
        ConfidenceTier::Confirmed
    }

    /// #10646 G-03a — whether a [`MemoryKind::Claim`] carries substrate-backed
    /// corroboration sufficient to reach [`ConfidenceTier::Confirmed`].
    #[must_use]
    pub fn is_corroborated_claim(&self) -> bool {
        let substrate_verified = matches!(
            self.confidence_source,
            ConfidenceSource::AutoDerived
                | ConfidenceSource::Calibrated
                | ConfidenceSource::CuratorDerived
                | ConfidenceSource::Decayed
        );
        let has_corroboration = self
            .confidence_signals
            .as_ref()
            .is_some_and(|s| s.prior_corroboration_count > 0);
        substrate_verified || has_corroboration
    }
}

impl Default for Memory {
    /// All-zero / empty defaults. Useful as a base for ad-hoc test fixtures
    /// — `Memory { id: ..., title: ..., ..Default::default() }` — and for
    /// `#[serde(default)]` deserialisation of partial JSON. Tier defaults to
    /// `Mid` to match the API-layer default in [`CreateMemory`].
    fn default() -> Self {
        Self {
            cid: None, // v0.9.0 G8 (#1825) — stamped by db::insert / read via row_to_memory
            valid_from: None,
            valid_until: None,
            id: String::new(),
            tier: Tier::Mid,
            namespace: crate::DEFAULT_NAMESPACE.to_string(),
            title: String::new(),
            content: String::new(),
            tags: Vec::new(),
            priority: 5,
            confidence: DEFAULT_CONFIDENCE,
            source: "api".to_string(),
            access_count: 0,
            created_at: String::new(),
            updated_at: String::new(),
            last_accessed_at: None,
            expires_at: None,
            metadata: default_metadata(),
            reflection_depth: 0,
            memory_kind: MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: default_memory_version(),
            lifecycle_state: LifecycleState::Open,
            authority_origin: AuthorityOrigin::AgentInference,
            falsifiers: Vec::new(),
        }
    }
}

#[cfg(test)]
mod core_and_create_tests;
#[cfg(test)]
mod lifecycle_and_recall_tests;
