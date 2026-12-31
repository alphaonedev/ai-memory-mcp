// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Result, bail};

use crate::models::{CreateMemory, Memory, UpdateMemory};

use super::identity::validate_tags_bounded;
use super::{
    MAX_REPLICATED_METADATA_SIZE, MAX_REPLICATED_TAGS, is_valid_rfc3339, validate_agent_id,
    validate_citations, validate_confidence, validate_content, validate_expires_at,
    validate_expires_at_format, validate_falsifiers, validate_id, validate_metadata,
    validate_metadata_bounded, validate_metadata_scope, validate_namespace, validate_priority,
    validate_relation, validate_source, validate_source_span, validate_source_uri, validate_tags,
    validate_title, validate_ttl_secs, validate_valid_at,
};

/// Namespaces that are WRITE-RESERVED for substrate-internal lanes and refused
/// for a normal caller memory write.
///
/// #3362 extends the original R22 single-name reservation to the system-prefix
/// contract: every trimmed namespace beginning with `_` belongs to its owning
/// funnel (`memory_notify`, `memory_agent_register`, curator, federation, and
/// similar substrate lanes). These values still round-trip on reads, but the
/// generic memory create/update/promote surfaces may never author them.
///
/// # Errors
///
/// Returns an error when `namespace` (trimmed) begins with the reserved `_`
/// prefix.
pub fn reject_reserved_write_namespace(namespace: &str) -> Result<()> {
    let namespace = namespace.trim();
    if namespace.starts_with('_') {
        bail!(
            "namespace '{namespace}' is reserved for substrate-internal records and cannot be \
             written by a caller; use the owning system tool"
        );
    }
    Ok(())
}

/// Validate a full `CreateMemory` before insert.
pub fn validate_create(mem: &CreateMemory) -> Result<()> {
    validate_title(&mem.title)?;
    validate_content(&mem.content)?;
    validate_namespace(&mem.namespace)?;
    reject_reserved_write_namespace(&mem.namespace)?;
    validate_source(&mem.source)?;
    validate_tags(&mem.tags)?;
    validate_priority(mem.priority)?;
    // #1591 — `confidence` is optional on the wire (omission resolves
    // to the compiled default with `confidence_source = "default"`);
    // only an explicit value needs range validation.
    if let Some(confidence) = mem.confidence {
        validate_confidence(confidence)?;
    }
    validate_expires_at(mem.expires_at.as_deref())?;
    validate_ttl_secs(mem.ttl_secs)?;
    validate_metadata(&mem.metadata)?;
    // #2633 — an inline `metadata.scope` never reached `validate_scope`
    // (which only guards the top-level `scope` PARAMETER), so a typo'd
    // token rode straight through to the read path. Caller-origin funnel
    // ⇒ refuse at ingress; see `validate_metadata_scope` for why this is
    // NOT inside `validate_metadata` (federation must degrade, not diverge).
    validate_metadata_scope(&mem.metadata)?;
    // v0.7.0 #1467 — reject an explicit, non-parseable Form-6 `kind` at
    // the DTO boundary so the HTTP / MCP write surfaces stop silently
    // coercing it to `Observation` (CLI already rejects). The downstream
    // `kind.and_then(from_str).unwrap_or_default()` then only ever
    // defaults a genuinely-absent `kind`.
    validate_kind(mem.kind.as_deref())?;
    // v0.7.0 Form 4 — fact-provenance fields are optional but when
    // supplied must satisfy the per-field invariants.
    validate_citations(&mem.citations)?;
    if let Some(ref uri) = mem.source_uri {
        validate_source_uri(uri)?;
    }
    if let Some(ref span) = mem.source_span {
        validate_source_span(span)?;
    }
    // #2258 / #1834 — reject a malformed claim-bitemporal valid_from /
    // valid_until at the DTO boundary (lexicographic `valid_at` filtering
    // means a non-RFC3339 bound would silently mis-filter rather than error).
    if let Some(ref v) = mem.valid_from {
        validate_valid_at(v)?;
    }
    if let Some(ref v) = mem.valid_until {
        validate_valid_at(v)?;
    }
    // v1.1.0 (#10835) — bounded validation + secret screening of per-record falsifiers.
    validate_falsifiers(&mem.falsifiers)?;
    Ok(())
}

/// v0.7.0 #1467 — validate the optional Form-6 `kind` wire value.
///
/// `None` is `Ok` (the caller omitted it; the write path's
/// auto-classify hook or the `Observation` default applies). A
/// `Some(s)` value is `Ok` iff it matches a
/// [`crate::models::MemoryKind`] variant exactly (lowercase,
/// case-sensitive — matching the CLI's `--kind` gate). Any other
/// `Some` value — wrong case (`"Claim"`), unknown (`"bogus"`),
/// trailing whitespace (`"claim "`), or empty (`""`) — is rejected so
/// all three write surfaces (CLI, HTTP, MCP) agree instead of two
/// silently data-lossing the field where the third rejects it.
pub fn validate_kind(kind: Option<&str>) -> Result<()> {
    if let Some(s) = kind
        && crate::models::MemoryKind::from_str(s).is_none()
    {
        let expected = crate::models::MemoryKind::all()
            .iter()
            .map(|k| k.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        bail!("invalid kind '{s}' (expected one of: {expected})");
    }
    Ok(())
}

/// v0.8.0 Pillar 2 (#1709) — validate an optional caller-supplied
/// `lifecycle_state` wire value. An explicit, non-parseable value is
/// REJECTED naming the valid set (mirrors [`validate_kind`]); `None`
/// (omitted) is the default-`open` case and passes.
///
/// # Errors
///
/// Returns an error when `state` is `Some` and not one of the
/// [`crate::models::LifecycleState`] wire strings.
pub fn validate_lifecycle_state(state: Option<&str>) -> Result<()> {
    let Some(s) = state else { return Ok(()) };
    match crate::models::LifecycleState::from_str(s) {
        // v1.0.0 R19/A3 (#1948) — `Tombstoned` / `Quarantined` are
        // SYSTEM-ONLY: they parse (so a newer DB round-trips them on an
        // older read) but a CALLER may never set them via a write. Rejecting
        // them here blocks self-tombstone / self-quarantine at the write
        // boundary (they are also absent from `can_transition_to`).
        Some(st) if st.is_system_only() => {
            let allowed = crate::models::LifecycleState::all()
                .iter()
                .filter(|k| !k.is_system_only())
                .map(|k| k.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            bail!(
                "lifecycle_state '{s}' is system-only and cannot be set by a caller (expected one of: {allowed})"
            );
        }
        Some(_) => Ok(()),
        None => {
            let allowed = crate::models::LifecycleState::all()
                .iter()
                .filter(|k| !k.is_system_only())
                .map(|k| k.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            bail!("invalid lifecycle_state '{s}' (expected one of: {allowed})");
        }
    }
}

/// Validate a full Memory — RETAINED / replicated state (import, federation
/// receive, sync pull), never an authored request.
///
/// v1.0.0 #4032 — a full row is held to the REPLICATED-state caps
/// ([`MAX_REPLICATED_TAGS`], [`MAX_REPLICATED_METADATA_SIZE`]), not the
/// authored-input caps: a CRDT merge of two individually valid rows unions
/// their tags and metadata keys, and a receiver that validated the joined row
/// against the authored caps refused to relay it, stranding the state. The
/// merge is bounded by exactly these caps, so the representation is closed
/// under the join. Every other rule is unchanged.
pub fn validate_memory(mem: &Memory) -> Result<()> {
    validate_id(&mem.id)?;
    validate_title(&mem.title)?;
    validate_content(&mem.content)?;
    validate_namespace(&mem.namespace)?;
    validate_source(&mem.source)?;
    validate_tags_bounded(&mem.tags, MAX_REPLICATED_TAGS)?;
    validate_priority(mem.priority)?;
    validate_confidence(mem.confidence)?;
    if mem.access_count < 0 {
        bail!("access_count cannot be negative");
    }
    // #4218 — a replicated `version` is bounded: one peer must not pin the
    // optimistic-concurrency counter near `i64::MAX` on every node.
    crate::models::replicated_version::validate_replicated_version(mem.version)?;
    if !is_valid_rfc3339(&mem.created_at) {
        bail!("created_at is not valid RFC3339");
    }
    if !is_valid_rfc3339(&mem.updated_at) {
        bail!("updated_at is not valid RFC3339");
    }
    if let Some(ref ts) = mem.last_accessed_at
        && !is_valid_rfc3339(ts)
    {
        bail!("last_accessed_at is not valid RFC3339");
    }
    // Don't reject past expires_at on import — may be importing historical data
    if let Some(ref ts) = mem.expires_at
        && !is_valid_rfc3339(ts)
    {
        bail!("expires_at is not valid RFC3339");
    }
    // v1.0.0 #1834 claim-bitemporal VALID-time (pre-ship 3x7, #2006 L1
    // parity): a full-Memory import must not land a malformed validity
    // interval. Format-only — the `validate_update` posture; historical
    // intervals are legitimate on import.
    if let Some(ref ts) = mem.valid_from
        && !is_valid_rfc3339(ts)
    {
        bail!("valid_from is not valid RFC3339");
    }
    if let Some(ref ts) = mem.valid_until
        && !is_valid_rfc3339(ts)
    {
        bail!("valid_until is not valid RFC3339");
    }
    validate_metadata_bounded(&mem.metadata, MAX_REPLICATED_METADATA_SIZE)?;
    // v0.7.0 Form 4 — fact-provenance fields on a full Memory import.
    validate_citations(&mem.citations)?;
    if let Some(ref uri) = mem.source_uri {
        validate_source_uri(uri)?;
    }
    if let Some(ref span) = mem.source_span {
        validate_source_span(span)?;
    }
    // v1.1.0 (#10835) — per-record falsifiers on a full Memory import/replication.
    validate_falsifiers(&mem.falsifiers)?;
    Ok(())
}

/// Validate update fields (only validates present fields).
/// Note: `expires_at` allows past dates in updates for programmatic TTL management
/// and GC testing — only format is validated, not chronological ordering.
pub fn validate_update(update: &UpdateMemory) -> Result<()> {
    if let Some(ref t) = update.title {
        validate_title(t)?;
    }
    if let Some(ref c) = update.content {
        validate_content(c)?;
    }
    if let Some(ref ns) = update.namespace {
        validate_namespace(ns)?;
        // #2357 (W1A4-08) — an update that MOVES a row into a namespace is a
        // caller write into that namespace; the R22 reserved-namespace
        // refusal applies exactly as it does on `validate_create`.
        reject_reserved_write_namespace(ns)?;
    }
    if let Some(ref tags) = update.tags {
        validate_tags(tags)?;
    }
    if let Some(p) = update.priority {
        validate_priority(p)?;
    }
    if let Some(c) = update.confidence {
        validate_confidence(c)?;
    }
    if let Some(ref ts) = update.expires_at {
        validate_expires_at_format(ts)?;
    }
    if let Some(ref meta) = update.metadata {
        validate_metadata(meta)?;
        // #2633 — same caller-origin ingress gate as `validate_create`; an
        // UPDATE that rewrites `metadata.scope` is a scope write.
        validate_metadata_scope(meta)?;
    }
    if let Some(ref uri) = update.source_uri {
        validate_source_uri(uri)?;
    }
    // v1.0.0 #1834 — reject a malformed claim-bitemporal valid_until up front.
    if let Some(ref v) = update.valid_until {
        validate_valid_at(v)?;
    }
    // #1726 — reject an unparseable lifecycle_state target up front (naming
    // the valid set); transition legality is enforced in the update path.
    validate_lifecycle_state(update.lifecycle_state.as_deref())?;
    // v1.1.0 (#10835) — validate optional falsifiers replacement patch.
    if let Some(ref falsifiers) = update.falsifiers {
        validate_falsifiers(falsifiers)?;
    }
    Ok(())
}

/// Validate link creation.
pub fn validate_link(source_id: &str, target_id: &str, relation: &str) -> Result<()> {
    validate_id(source_id)?;
    validate_id(target_id)?;
    validate_relation(relation)?;
    if source_id == target_id {
        bail!("cannot link a memory to itself");
    }
    Ok(())
}

/// Validate consolidation request.
/// v1.0.0 #3380 — the REQUEST-SHAPE half of [`validate_consolidate`]:
/// everything that does not depend on the summary.
///
/// Split out so a handler can refuse a malformed consolidation
/// (`ids: []`, a duplicate id, a bad namespace) BEFORE paying for the LLM
/// round-trip that materialises the summary. Pre-#3380 `handle_consolidate`
/// ran the whole validator AFTER the model call, so `{"ids": []}` still cost a
/// paid request and still shipped whatever sources were named to the model.
///
/// # Errors
/// Propagates the id-count / duplicate-id / title / namespace failures.
pub fn validate_consolidate_request(ids: &[String], title: &str, namespace: &str) -> Result<()> {
    if ids.len() < 2 {
        bail!("need at least 2 memory IDs to consolidate");
    }
    if ids.len() > 100 {
        bail!("cannot consolidate more than 100 memories at once");
    }
    let mut seen = std::collections::HashSet::new();
    for id in ids {
        validate_id(id)?;
        if !seen.insert(id) {
            bail!("duplicate memory ID: {id}");
        }
    }
    validate_title(title)?;
    validate_namespace(namespace)?;
    Ok(())
}

pub fn validate_consolidate(
    ids: &[String],
    title: &str,
    summary: &str,
    namespace: &str,
) -> Result<()> {
    // #3380 — the shape half is single-sourced in
    // [`validate_consolidate_request`] so the pre-LLM gate and this full gate
    // can never drift. NOTE: the summary check now runs AFTER the namespace
    // check (it ran between title and namespace pre-#3380), so a request that
    // is invalid in BOTH surfaces its namespace error first. Every individual
    // rejection is unchanged.
    validate_consolidate_request(ids, title, namespace)?;
    validate_content(summary)?;
    Ok(())
}

// =====================================================================
// #966 — Shared `RequestValidator` facade (Wave-2 Tier-C1)
// =====================================================================
//
// Pre-#966 every wire surface duplicated the same "validate id +
// validate namespace + validate agent_id + ..." sequence in its own
// handler entry. The mechanical-line duplication grew alongside the
// substrate's wire surface (at v0.7.0:
// `EXPECTED_PRODUCTION_ROUTES_COUNT=89` HTTP routes +
// `Profile::full().expected_tool_count()=74` MCP tools +
// `EXPECTED_CLI_SUBCOMMANDS_DEFAULT=83` / `_SAL=85` CLI subcommands —
// see SSOT consts in `src/lib.rs`). Refactoring
// per-call validation chains to a single fluent surface lets all
// three caller layers (HTTP handlers, MCP tools, CLI subcommands)
// route field-level + cross-field checks through one canonical entry
// point. Adding a new cross-field invariant becomes one impl method
// instead of three audited duplicates.
//
// Design constraints:
// * Backward-compatible — every free function above (validate_id,
//   validate_namespace, ...) remains the lowest level primitive and
//   continues to compile / pass existing tests unchanged.
// * Zero-cost — `RequestValidator` is a unit struct with associated
//   functions only; no allocations, no per-call state.
// * Typed error path — [`ValidationError`] carries `field` + `reason`
//   so HTTP/MCP can surface structured responses without parsing the
//   `anyhow::Error` display string. `impl From<ValidationError> for
//   anyhow::Error` keeps the existing `?`-into-`anyhow` flow working
//   at call sites that haven't migrated to the typed variant.

/// Typed validation failure surfaced by [`RequestValidator`] entry
/// points. Carries the offending `field` name and a `reason` string
/// matching the existing `bail!` shape so the wire-side error
/// messages remain byte-equal to the pre-#966 surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    /// Symbolic field name (e.g. `"namespace"`, `"agent_id"`, `"id"`,
    /// `"link.source_id"`). Wire callers use this for structured
    /// error envelopes; humans use it for stack/log triage.
    pub field: String,
    /// Human-readable reason. Mirrors the legacy `bail!` message so
    /// existing wire-level assertions (`error.contains("namespace")`,
    /// etc.) continue to pass without churn.
    pub reason: String,
}

impl ValidationError {
    /// Compose a `ValidationError` with the canonical `<field>: <reason>`
    /// display form.
    #[must_use]
    pub fn new(field: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            reason: reason.into(),
        }
    }

    /// Wrap a free-function validator failure under a typed field
    /// name. Used by the [`RequestValidator`] methods to attribute
    /// each free-function result to the originating struct field.
    fn from_anyhow(field: &str, err: anyhow::Error) -> Self {
        Self::new(field, err.to_string())
    }
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Mirror the legacy `bail!` shape: surface the reason verbatim
        // so wire-side responses don't change byte-for-byte. The field
        // tag is exposed structurally via the public `field` member.
        write!(f, "{}", self.reason)
    }
}

impl std::error::Error for ValidationError {}

// Note: `From<ValidationError> for anyhow::Error` is provided
// automatically by anyhow's blanket impl over `E: Error + Send + Sync
// + 'static`. The `validation_error_into_anyhow_preserves_reason` test
// below pins that the blanket path keeps the reason string intact.

/// Shared validation facade routed through by HTTP handlers, MCP
/// tools, and CLI subcommands (issue #966, Wave-2 Tier-C1).
///
/// Each method bundles the field-level + cross-field checks for a
/// single request shape. Behavior is identical to chaining the
/// per-field free functions in the order they appear inside the
/// method body — `RequestValidator` is the canonical surface for
/// adding NEW cross-field rules without forcing every caller to
/// re-audit its inline validator sequence.
///
/// # NSA CSI MCP Security mapping
///
/// Primary defense against **NSA concern (i) Tool parameter injection**
/// (real-world issue) and implementation of **NSA recommendation (c)
/// Validate parameters** per the NSA Cybersecurity Information document
/// on MCP security (U/OO/6030316-26 \| PP-26-1834, May 2026, Version
/// 1.0). Every wire-entry layer — HTTP routes
/// (`EXPECTED_PRODUCTION_ROUTES_COUNT` in `src/lib.rs`), MCP
/// tools (`Profile::full().expected_tool_count()` per
/// `src/profile.rs`), CLI subcommands
/// (`EXPECTED_CLI_SUBCOMMANDS_DEFAULT` / `_SAL` in `src/lib.rs`)
/// — routes DTO-bundling validation through
/// `RequestValidator` so adding a new cross-field invariant is one
/// struct-method edit rather than 3+ audited per-surface edits. The
/// typed `ValidationError { field, reason }` carries explicit field
/// attribution while preserving byte-equal wire-side error messages
/// for v0.6.x backwards compatibility. Mapping anchor:
/// `request_validator_input_validation` in
/// [`docs/compliance/_inventory/v1.0.0-capabilities.json`](../docs/compliance/_inventory/v1.0.0-capabilities.json);
/// narrative in
/// [`docs/compliance/nsa-csi-mcp.html`](../docs/compliance/nsa-csi-mcp.html)
/// §3.9 (concern i) and §4.3 (recommendation c).
///
/// # Example
///
/// ```ignore
/// use crate::validate::RequestValidator;
///
/// // Inside an HTTP handler:
/// RequestValidator::validate_create(&body)?;
///
/// // Inside an MCP tool:
/// RequestValidator::validate_link_triple(&source_id, &target_id, &relation)
///     .map_err(|e| e.to_string())?;
/// ```
pub struct RequestValidator;

impl RequestValidator {
    /// Full `CreateMemory` request validation (HTTP `POST
    /// /api/v1/memories`, MCP `memory_store`, CLI `store`). Delegates
    /// to the free-function [`validate_create`] to preserve the
    /// existing field order and error wording.
    ///
    /// # Errors
    ///
    /// Returns the first per-field failure as a [`ValidationError`].
    pub fn validate_create(req: &CreateMemory) -> Result<(), ValidationError> {
        validate_create(req).map_err(|e| ValidationError::from_anyhow("create", e))
    }

    /// Full `UpdateMemory` request validation (HTTP `PUT
    /// /api/v1/memories/{id}`, MCP `memory_update`, CLI `update`).
    /// Validates only the fields that are `Some(_)` per the
    /// `UpdateMemory` partial-update contract.
    ///
    /// # Errors
    ///
    /// Returns the first per-field failure as a [`ValidationError`].
    pub fn validate_update(req: &UpdateMemory) -> Result<(), ValidationError> {
        validate_update(req).map_err(|e| ValidationError::from_anyhow("update", e))
    }

    /// Full `Memory` validation (import / federation receive / admin
    /// restore paths). Validates every required field on the row
    /// itself — stricter than `validate_create` because the import
    /// row carries timestamps, IDs, etc. that the create surface
    /// stamps server-side.
    ///
    /// # Errors
    ///
    /// Returns the first per-field failure as a [`ValidationError`].
    pub fn validate_memory(req: &Memory) -> Result<(), ValidationError> {
        validate_memory(req).map_err(|e| ValidationError::from_anyhow("memory", e))
    }

    /// Link creation triple validation. Matches the legacy
    /// [`validate_link`] free function exactly.
    ///
    /// # Errors
    ///
    /// Returns the first per-field failure as a [`ValidationError`].
    pub fn validate_link_triple(
        source_id: &str,
        target_id: &str,
        relation: &str,
    ) -> Result<(), ValidationError> {
        validate_link(source_id, target_id, relation)
            .map_err(|e| ValidationError::from_anyhow("link", e))
    }

    /// v1.0.0 #3380 — facade for [`validate_consolidate_request`], the
    /// summary-independent half, for handlers that must refuse a malformed
    /// consolidation request before paying for an LLM call.
    ///
    /// # Errors
    ///
    /// Mirrors [`validate_consolidate_request`] exactly.
    pub fn validate_consolidate_request(
        ids: &[String],
        title: &str,
        namespace: &str,
    ) -> Result<(), ValidationError> {
        validate_consolidate_request(ids, title, namespace)
            .map_err(|e| ValidationError::from_anyhow(crate::models::sentinels::OP_CONSOLIDATE, e))
    }

    /// Memory-consolidation request validation. Mirrors
    /// [`validate_consolidate`] exactly.
    ///
    /// # Errors
    ///
    /// Returns the first per-field failure as a [`ValidationError`].
    pub fn validate_consolidate(
        ids: &[String],
        title: &str,
        summary: &str,
        namespace: &str,
    ) -> Result<(), ValidationError> {
        validate_consolidate(ids, title, summary, namespace)
            .map_err(|e| ValidationError::from_anyhow(crate::models::sentinels::OP_CONSOLIDATE, e))
    }

    /// Single-field id validation, surfaced through the facade for
    /// consistency with the other entry points. Used by GET/DELETE
    /// handlers that don't have a richer DTO.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] tagged with `field = "id"`.
    pub fn validate_id(id: &str) -> Result<(), ValidationError> {
        validate_id(id).map_err(|e| ValidationError::from_anyhow("id", e))
    }

    /// Single-field namespace validation.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] tagged with `field = "namespace"`.
    pub fn validate_namespace(ns: &str) -> Result<(), ValidationError> {
        validate_namespace(ns).map_err(|e| ValidationError::from_anyhow("namespace", e))
    }

    /// Wire-side agent_id validation (rejects shape violations AND
    /// the reserved internal sentinel set per issue #977).
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] tagged with `field = "agent_id"`.
    pub fn validate_agent_id(agent_id: &str) -> Result<(), ValidationError> {
        validate_agent_id(agent_id).map_err(|e| ValidationError::from_anyhow("agent_id", e))
    }

    /// Two-of-a-kind bundle: validate an `id` AND a `namespace` in
    /// one call. Saves a `?` per surface site where both come off
    /// the same request body (the dominant duplication pattern
    /// observed in the pre-#966 handler/MCP audit — `validate_id`
    /// and `validate_namespace` co-occur on >20 sites).
    ///
    /// # Errors
    ///
    /// Returns the first failure (id-first, then namespace).
    pub fn validate_id_and_namespace(id: &str, ns: &str) -> Result<(), ValidationError> {
        Self::validate_id(id)?;
        Self::validate_namespace(ns)?;
        Ok(())
    }

    /// Three-of-a-kind bundle: validate `id` + `namespace` +
    /// `agent_id` together. Pre-#966 this was the canonical
    /// "ownership-checked write path" preamble; the facade lets new
    /// handlers express the intent as one call.
    ///
    /// # Errors
    ///
    /// Returns the first failure in declaration order.
    pub fn validate_owner_write(id: &str, ns: &str, agent_id: &str) -> Result<(), ValidationError> {
        Self::validate_id(id)?;
        Self::validate_namespace(ns)?;
        Self::validate_agent_id(agent_id)?;
        Ok(())
    }

    /// Confidence (0.0..=1.0) + priority (1..=10) cross-field
    /// bundle. Mirrors the inline pair inside `validate_create`;
    /// surfaced here so callers that synthesize a custom DTO (e.g.
    /// the `bulk_create` postgres handler) get the same numeric
    /// gates without re-implementing them.
    ///
    /// # Errors
    ///
    /// Returns the first failure (confidence-first, then priority).
    pub fn validate_confidence_and_priority(
        confidence: f64,
        priority: i32,
    ) -> Result<(), ValidationError> {
        validate_confidence(confidence)
            .map_err(|e| ValidationError::from_anyhow("confidence", e))?;
        validate_priority(priority).map_err(|e| ValidationError::from_anyhow("priority", e))?;
        Ok(())
    }
}
