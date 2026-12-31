// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use serde::Deserialize;
use serde_json::Value;

use super::authority_origin::AuthorityOrigin;
use super::confidence::{
    Citation, ConfidenceSource, DEFAULT_CONFIDENCE, SourceSpan, default_metadata,
};
use super::falsifier::Falsifier;
use super::tier::Tier;

#[derive(Debug, Deserialize)]
pub struct CreateMemory {
    #[serde(default = "default_tier")]
    pub tier: Tier,
    #[serde(default = "default_namespace")]
    pub namespace: String,
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "default_priority")]
    pub priority: i32,
    /// Confidence 0.0–1.0. `None` (caller omitted the field) resolves
    /// to [`DEFAULT_CONFIDENCE`] with truthful
    /// `confidence_source = "default"` provenance (#1591) via
    /// [`CreateMemory::resolved_confidence`] /
    /// [`CreateMemory::resolved_confidence_source`].
    #[serde(default)]
    pub confidence: Option<f64>,
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<i64>,
    #[serde(default = "default_metadata")]
    pub metadata: Value,
    /// Optional agent identifier. When unset, the server resolves a default
    /// via `crate::identity` (NHI-hardened precedence chain).
    #[serde(default)]
    pub agent_id: Option<String>,
    /// Optional visibility scope (Task 1.5). One of `VALID_SCOPES`. When
    /// unset, treated as `private` by the query layer.
    #[serde(default)]
    pub scope: Option<String>,
    /// v0.6.3.1 P2 (G6) — collision policy when (title, namespace) already
    /// exists. One of `error` | `merge` | `version`. When unset, the
    /// daemon defaults to `error` for HTTP callers (HTTP is not legacy
    /// like MCP v1; clients that want the legacy silent-merge contract
    /// must opt in explicitly).
    #[serde(default)]
    pub on_conflict: Option<String>,
    /// v0.7.0 (issue #519) — when `Some(true)`, run a proactive
    /// `detect_contradiction` LLM probe against same-namespace memories
    /// BEFORE returning 201, regardless of `autonomous_hooks`. When
    /// `Some(false)`, force-disable detection even if `autonomous_hooks`
    /// is on. When `None`, defer to `autonomous_hooks`.
    ///
    /// Surface: the 201 response body grows a `conflicts: [{...}]` array
    /// listing every same-namespace candidate the LLM flags as
    /// contradictory. Each entry carries the candidate id, title, and
    /// (when LLM produces one) a `suggested_merge` content string the
    /// caller can pass to a follow-up `memory_consolidate`.
    #[serde(default)]
    pub detect_conflicts: Option<bool>,
    /// v0.7.0 (issue #519) — proactive contradiction detection bypass.
    /// When `true`, the substrate-level `proactive_conflict_check` is
    /// skipped on this write so a near-duplicate-with-differing-content
    /// row is inserted anyway. Default `false` preserves the new v0.7.0
    /// refuse-by-default posture; callers that explicitly want the
    /// conflicting fact to land alongside the existing one set
    /// `force=true`.
    #[serde(default)]
    pub force: bool,
    /// v0.7.0 Form 4 (issue #757) — fact-provenance citations
    /// supplied at write time. Each entry must satisfy
    /// `validate::validate_citation`. Empty by default.
    #[serde(default)]
    pub citations: Vec<Citation>,
    /// v0.7.0 Form 4 — optional URI-form pointer to the cited source
    /// body. Must satisfy `validate::validate_source_uri` when set.
    #[serde(default)]
    pub source_uri: Option<String>,
    /// v0.7.0 Form 4 — optional byte-range into the parent source
    /// body. Must satisfy `validate::validate_source_span` when set.
    #[serde(default)]
    pub source_span: Option<SourceSpan>,
    /// v0.7.x Form 6 (#1385) — Batman-taxonomy memory-kind selector for
    /// the new row. Accepts any [`crate::models::memory::MemoryKind`] wire token
    /// (`observation` | `reflection` | `persona` | `concept` | `entity`
    /// | `claim` | `relation` | `event` | `conversation` | `decision`
    /// | `goal` | `plan` | `step`). Unknown values are silently
    /// ignored (treated as omission) for
    /// forward-compat with future variants, mirroring the MCP
    /// `memory_store` `params["kind"]` contract at
    /// `src/mcp/tools/store/validation.rs:207-213`. Absent / unknown
    /// → handler defaults to `MemoryKind::Observation`. Stored as
    /// `Option<String>` (not `Option<MemoryKind>`) so unknown future
    /// tokens deserialise without breaking the request envelope.
    ///
    /// Pre-#1385 this field did not exist on `CreateMemory`, so HTTP
    /// `POST /api/v1/memories` silently dropped the caller's `kind`
    /// and every HTTP-created row landed as `Observation`. The Form 6
    /// recall `kinds` filter then returned zero rows against HTTP-
    /// written data even when the caller had stored `kind: "claim"`
    /// (the v3 NHI assessment defect D-v3-3 reproducible against the
    /// alice lan-parity postgres-backed daemon).
    #[serde(default)]
    pub kind: Option<String>,
    /// #626 Layer-3 (C7) — detached Ed25519 agent-attestation signature,
    /// standard base64, over the `SignableWrite` envelope
    /// (`agent_id + namespace + title + kind + created_at +
    /// sha256(content)`). When present, `created_at` MUST also be supplied
    /// (the signer cannot predict the server clock); a signature that
    /// fails to verify against the agent's bound public key is rejected
    /// with 403. Absent ⇒ unsigned write, which the gate REJECTS under
    /// the v0.9 required-attestation default (#1751) unless the operator
    /// set the `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0` opt-out (in which
    /// case it lands `attest_level = "claimed"`).
    #[serde(default)]
    pub signature: Option<String>,
    /// #626 Layer-3 (C7) — RFC3339 timestamp the caller signed. Required
    /// when `signature` is present; the server validates it against the
    /// ±300s attestation freshness window and then adopts it verbatim so
    /// the verifier re-derives the identical signed envelope.
    #[serde(default)]
    pub created_at: Option<String>,
    /// #2258 / #1834 — claim-bitemporal VALID-time start. RFC3339 timestamp
    /// recording when the fact BECAME true (backfill / future-effective),
    /// distinct from `created_at` transaction-time. Validated via
    /// `validate::validate_valid_at`. IMMUTABLE after create — a later upsert
    /// keeps the stored value (`db::insert` / `PostgresStore::store` ON
    /// CONFLICT preserve `valid_from`). Absent ⇒ unbounded start.
    #[serde(default)]
    pub valid_from: Option<String>,
    /// #2258 / #1834 — claim-bitemporal VALID-time end bound (half-open
    /// `[valid_from, valid_until)`). RFC3339; validated via
    /// `validate::validate_valid_at`. Stays updatable via `PUT /memories/{id}`
    /// (`memory_update`). Absent ⇒ unbounded end.
    #[serde(default)]
    pub valid_until: Option<String>,
    /// v1.1.0 (#10838) — optional authority origin (`operator_directive`
    /// requires authenticated operator/admin identity or verified operator
    /// signature; default `agent_inference`).
    #[serde(default)]
    pub authority_origin: Option<AuthorityOrigin>,
    /// v1.1.0 (#10835) — optional structured per-record disconfirming
    /// conditions (`falsifiers`) with optional evidence-bound `source_ref`.
    #[serde(default)]
    pub falsifiers: Vec<Falsifier>,
    /// v1.1.0 (#10817) — optional RFC 3339 parked-note review trigger timestamp
    /// (`WriteClock`-validated, mirrored into `metadata.review_due_at` and indexed
    /// `memories.review_due_at`).
    #[serde(default)]
    pub review_due_at: Option<String>,
}

/// Lowest semantic `priority` a memory row may carry.
pub const PRIORITY_MIN: i32 = 1;

/// Highest semantic `priority` a memory row may carry.
pub const PRIORITY_MAX: i32 = 10;

/// Compiled default `priority` stamped when a surface receives no explicit
/// caller value.
pub const DEFAULT_PRIORITY: i32 = 5;

/// v1.0.0 batch-2 (cross-backend parity) — SSOT for turning a caller-supplied
/// wire `priority` (an `i64` on every JSON surface) into the stored `i32`.
///
/// Clamps in `i64` space FIRST, which makes the subsequent narrowing total:
/// the clamped value is always in `[PRIORITY_MIN, PRIORITY_MAX]`, so the
/// `TryFrom` can never fail and the `unwrap_or` is unreachable defence rather
/// than a behaviour (PERF-07 — the narrowing is explicit, never a silent `as`).
///
/// Saturation is DIRECTIONAL: a value below the band lands on the floor and a
/// value above it lands on the ceiling, for ANY magnitude. The prior inline
/// expression (`i32::try_from(raw).unwrap_or(i32::MAX).clamp(1, 10)`, in
/// `mcp::handle_notify`) saturated a value below `i32::MIN` UPWARD, so
/// `priority = i64::MIN` was stored as the MAXIMUM priority 10 — the exact
/// inversion of what the caller asked for. That is corrected here.
///
/// Pre-fix the HTTP `POST /api/v1/notify` sqlite branch clamped through
/// `mcp::handle_notify` while the postgres branch used
/// `i64 -> i32 try_from().ok()`, which (a) DROPPED an out-of-`i32` priority to
/// the default and (b) never clamped an in-`i32` but out-of-band value like
/// `50`. Identical requests therefore produced different durable rows
/// depending on the backend.
#[must_use]
pub fn normalize_priority(raw: i64) -> i32 {
    let clamped = raw.clamp(i64::from(PRIORITY_MIN), i64::from(PRIORITY_MAX));
    // Unreachable fallback: `clamped` is provably inside the i32 band above.
    i32::try_from(clamped).unwrap_or(DEFAULT_PRIORITY)
}

impl CreateMemory {
    /// #1591 — effective confidence for this request: the caller's
    /// explicit value, else the compiled [`DEFAULT_CONFIDENCE`].
    #[must_use]
    pub fn resolved_confidence(&self) -> f64 {
        self.confidence.unwrap_or(DEFAULT_CONFIDENCE)
    }

    /// #1591 — truthful confidence provenance for this request:
    /// [`ConfidenceSource::CallerProvided`] only when the caller
    /// actually sent a `confidence` value;
    /// [`ConfidenceSource::Default`] when the compiled fallback was
    /// stamped.
    #[must_use]
    pub fn resolved_confidence_source(&self) -> ConfidenceSource {
        if self.confidence.is_some() {
            ConfidenceSource::CallerProvided
        } else {
            ConfidenceSource::Default
        }
    }
}

fn default_tier() -> Tier {
    Tier::Mid
}
fn default_namespace() -> String {
    // #1590 — honour the operator-configured `[storage].default_namespace`
    // (seeded process-wide at boot from `AppConfig::resolve_storage`) on
    // the HTTP store surface; unconfigured deployments keep the
    // historical compiled default.
    crate::models::default_namespace::configured_default_namespace()
        .unwrap_or_else(|| crate::DEFAULT_NAMESPACE.to_string())
}
fn default_priority() -> i32 {
    5
}
fn default_source() -> String {
    "api".to_string()
}

#[derive(Debug, Deserialize)]
pub struct UpdateMemory {
    pub title: Option<String>,
    pub content: Option<String>,
    pub tier: Option<Tier>,
    pub namespace: Option<String>,
    pub tags: Option<Vec<String>>,
    pub priority: Option<i32>,
    pub confidence: Option<f64>,
    pub expires_at: Option<String>,
    pub metadata: Option<Value>,
    /// v0.7.0 Provenance Gap 2 (#906) — opt-in `source_uri` patch.
    /// `None` leaves the stored value alone (COALESCE on the SQL
    /// layer); `Some("scheme:payload")` rewrites the row's source_uri
    /// (doc rename / URI scheme migration / bad-data correction).
    /// Validated by `validate::validate_source_uri` before reaching
    /// storage.
    pub source_uri: Option<String>,
    /// v1.0.0 #1834 — opt-in claim-bitemporal `valid_until` patch. `None`
    /// leaves the stored value alone (COALESCE at the SQL layer); `Some(v)`
    /// closes or moves the claim's VALID interval. `valid_from` is IMMUTABLE
    /// (the genesis assertion instant) and is deliberately absent from this
    /// patch — it is never updatable. Validated by `validate::validate_valid_at`
    /// before reaching storage.
    #[serde(default)]
    pub valid_until: Option<String>,
    /// v0.7.0 #930 SECURITY-high (Track A P9, 2026-05-20) — optional
    /// caller-asserted `agent_id` for body/header parity. When set,
    /// MUST match the resolved `X-Agent-Id` header (Full-Measure-A
    /// posture). Mismatch → HTTP 403. Pre-fix the sqlite UPDATE path
    /// silently accepted ANY body.agent_id (or none) and never gated
    /// the writer against the row's recorded owner — enabling
    /// cross-tenant write hijack with forged provenance.
    #[serde(default)]
    pub agent_id: Option<String>,
    /// v0.8.0 Pillar 2 (#1726) — opt-in lifecycle transition target
    /// (`open` / `active` / `blocked` / `done` / `abandoned`). `None` leaves
    /// the stored `lifecycle_state` untouched; a supplied value is validated
    /// (`validate_lifecycle_state`) and the transition legality is enforced
    /// against the stored state (`LifecycleState::can_transition_to`) in the
    /// update path — an illegal edge returns HTTP 409, a legal one persists
    /// and bumps the optimistic-concurrency `version`. A request equal to the
    /// stored state is an idempotent no-op.
    #[serde(default)]
    pub lifecycle_state: Option<String>,
    /// v1.1.0 (#10838) — optional authority origin patch. Non-operators cannot
    /// set `operator_directive` or promote a tainted (`external_untrusted` /
    /// `peer_agent`) memory upward.
    #[serde(default)]
    pub authority_origin: Option<AuthorityOrigin>,
    /// v1.1.0 (#10835) — optional full-replacement falsifiers patch. `None`
    /// leaves stored falsifiers unchanged; `Some(list)` validates and replaces.
    #[serde(default)]
    pub falsifiers: Option<Vec<Falsifier>>,
    /// v1.1.0 (#10817) — optional RFC 3339 parked-note review trigger timestamp
    /// (`Some("")` clears `review_due_at`; non-empty value is `WriteClock`-validated).
    #[serde(default)]
    pub review_due_at: Option<String>,
}
