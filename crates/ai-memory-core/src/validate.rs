// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Result, bail};

use crate::models::{MAX_CONTENT_SIZE, MAX_NAMESPACE_DEPTH};

mod citations;
mod falsifiers;
mod identity;
mod requests;
pub mod screen;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[must_use]
pub fn screen_mode_for_test() -> screen::SecretScreenMode {
    screen::screen_mode()
}
mod temporal;

// Vendor-prefixed credential-detector constants kept here (already on the
// `scripts/check-vendor-literals.sh` allowlist) and consumed by `validate::screen`.
pub const KIND_OPENAI_KEY: &str = "openai_style_key";
pub const KIND_XAI_KEY: &str = "xai_key";
pub const XAI_KEY_PREFIX: &str = "xai-";

#[allow(unused_imports)]
pub use citations::VALID_SOURCE_URI_SCHEMES;
pub use citations::{
    validate_citation, validate_citations, validate_source_span, validate_source_span_for_body,
    validate_source_uri,
};
pub use falsifiers::{
    VALID_FALSIFIER_CHECK_URI_SCHEMES, validate_authority_origin_str, validate_falsifier,
    validate_falsifier_check_uri, validate_falsifiers,
};
pub use identity::is_agent_id_char;
pub use identity::{
    InvalidNotifyTarget, InvalidSignalRecipient, NOTIFY_TARGET_REFUSAL, RESERVED_AGENT_IDS,
    SIGNAL_RECIPIENT_REFUSAL, validate_agent_id, validate_agent_id_shape,
    validate_agent_pubkey_b64, validate_agent_type, validate_capabilities,
    validate_governance_policy, validate_metadata_scope, validate_notify_target,
    validate_reflect_writer, validate_scope, validate_signal_recipient, validate_tags,
};
pub use requests::{
    RequestValidator, ValidationError, reject_reserved_write_namespace, validate_consolidate,
    validate_consolidate_request, validate_create, validate_kind, validate_lifecycle_state,
    validate_link, validate_memory, validate_update,
};
pub use temporal::{
    canonical_rfc3339, canonical_valid_time_opt, canonicalize_valid_time, checked_days_ago,
    render_canonical_utc, validate_expires_at, validate_expires_at_format, validate_min_score,
    validate_rfc3339_timestamp, validate_ttl_secs, validate_valid_at,
};

pub const MAX_TITLE_LEN: usize = 512;
/// Max characters in a namespace string (post-Task 1.4).
/// Flat namespaces still fit in the historical 128 budget; 512 is the ceiling
/// for hierarchical paths like `a/b/c/…` up to 8 levels deep.
const MAX_NAMESPACE_LEN: usize = 512;
const MAX_SOURCE_LEN: usize = 64;
const MAX_TAG_LEN: usize = 128;
const MAX_TAGS_COUNT: usize = 50;
/// v1.0.0 #4032 — the REPLICATED-state tag cap: the bound on a FULL row
/// (federation receive, sync pull, import), distinct from the authored-input
/// cap [`MAX_TAGS_COUNT`] a create/update request is held to. The CRDT tag
/// join (`models::crdt_merge`) is bounded by exactly this value, so a merged
/// row is always valid at every receiver — the representation is closed
/// under the join. 512 x 128-byte tags keeps a row far inside the 2 MiB
/// `/sync/push` body limit.
pub const MAX_REPLICATED_TAGS: usize = 512;
const MAX_RELATION_LEN: usize = 64;
pub const MAX_ID_LEN: usize = 128;
const MAX_AGENT_ID_LEN: usize = 128;
/// Max characters in a wire-supplied base64 Ed25519 public key. A raw
/// 32-byte key is 44 chars padded / 43 unpadded; 128 leaves generous
/// slack for whitespace and either base64 flavor while bounding the
/// decode work a hostile caller can force (#626 Layer-3 attestation).
const MAX_AGENT_PUBKEY_B64_LEN: usize = 128;
const MAX_METADATA_SIZE: usize = 65_536;
/// v1.0.0 #4032 — the REPLICATED-state metadata cap (serialized bytes) for a
/// FULL row; the authored-input cap stays [`MAX_METADATA_SIZE`]. The CRDT
/// metadata join degrades to the row-LWW winner's metadata before exceeding
/// it, so a merged row is always relayable.
pub const MAX_REPLICATED_METADATA_SIZE: usize = 512 * 1024;
const MAX_METADATA_DEPTH: usize = 32;
/// Maximum caller-controlled relative time window (approximately 100 years).
/// Keeps `chrono` duration construction and timestamp subtraction bounded.
pub const MAX_DURATION_DAYS: i64 = 36_500;

/// #9945 — the typed archive retention bound (`RetentionDays`) and the
/// operator purge bound (`ArchivePurgeBound`).
pub mod retention_days;
pub use retention_days::{ArchivePurgeBound, RetentionDays, RetentionDaysError};

/// Canonical role-categorical source values accepted by the substrate.
///
/// **v0.7.x (issue #1175) — heterogeneous-NHI design:** the substrate is
/// LLM-vendor-agnostic by design. The role-categorical values describe
/// **who in the system minted the row** (user / api caller / hook /
/// cli / etc.), NOT which LLM-vendor backed the AI NHI behind the call.
/// Vendor identity belongs in `metadata.agent_id` (via the
/// `host:`/`ai:<client>@<host>:pid-<pid>` resolution ladder), where it
/// composes with the agent-action substrate without leaking vendor
/// names into the closed role-categorical enum.
///
/// **`"nhi"` (v0.7.x):** the canonical vendor-neutral source value for
/// reflections / memories minted by an AI Non-Human Identity. Replaces
/// the pre-#1175 default of `"claude"` (which singled out one vendor
/// against the substrate's heterogeneous-NHI principle established by
/// #1067). New substrate writes stamp `"nhi"`; pre-existing rows with
/// `source = "claude"` continue to be accepted by the validator for
/// back-compat (see entry below).
///
/// **`"claude"` (deprecated, back-compat only):** retained in this
/// allowlist so legacy rows + tests written before #1175 continue to
/// validate. Removal scheduled for v0.8.x once operators have had a
/// migration window. New writes that hardcode this value should be
/// caught by the per-issue lint added in #1174 PR #10.
pub(crate) const VALID_SOURCES: &[&str] = &[
    "user",
    // v0.7.x (#1175) — vendor-neutral substrate default for AI NHI writes.
    "nhi",
    // v0.7.x (#1175) — deprecated, back-compat only; remove in v0.8.x.
    "claude",
    "hook",
    "api",
    "cli",
    "import",
    "consolidation",
    "system",
    "chaos",
    // v0.6.2 (S32): `handle_notify` stamps source="notify" on inbox rows.
    // Without this entry, peers reject the notify in `sync_push`'s
    // `validate_memory` — the notify lands on the sender's inbox but
    // never reaches the target's inbox on peer nodes.
    "notify",
];

/// v0.7.x (issue #1175) — the canonical vendor-neutral substrate
/// default for `source` on AI-NHI-minted rows. Use this constant at
/// every substrate write site that previously hardcoded `"claude"`.
///
/// **Why:** the substrate is heterogeneous-NHI by design (per #1067 +
/// the v0.7.0 reflection-boundary-is-LLM-agnostic property). Stamping
/// a single vendor's name on every reflection — regardless of which
/// AI NHI made the call — is a monoculture defect: forensic queries
/// keyed on `source = 'claude'` silently miss every row minted by an
/// OpenAI / xAI / Anthropic / Gemini / Groq / etc. NHI.
///
/// **Migration:** pre-existing rows with `source = "claude"` are
/// untouched. New substrate writes stamp `DEFAULT_NHI_SOURCE`. Tests
/// that pass `source = "claude"` continue to validate (the validator
/// accepts both for back-compat). Removal of the `"claude"` allowlist
/// arm is scheduled for v0.8.x.
pub const DEFAULT_NHI_SOURCE: &str = "nhi";
// Canonical relation taxonomy. The validator (`validate_relation`) accepts
// these names via the fast-path branch and also accepts any caller-supplied
// `[a-z0-9_]+` identifier via the lenient branch (post-cb92998). Adding a
// name here is therefore documentation-driven: the name becomes part of the
// MCP `memory_link` schema's `enum`, the wire-shape advertised to peers,
// and the closed set surfaced in CLI/API docs.
//
// Semantics of each relation (directionality reads left-to-right, source → target):
//   * `related_to`   — symmetric association; no provenance claim.
//   * `supersedes`   — winner → loser; the source replaces the target.
//   * `contradicts`  — asserts the source contradicts the target.
//   * `derived_from` — clone/summary (source) → original (target). `derived_from`
//                      is written by `memory_consolidate` (consolidated → each
//                      source) and `memory_promote --to-namespace` (clone →
//                      source). The arrow points FROM the derived memory TO
//                      the original.
//   * `reflects_on`  — v0.7.0 Task 3/8 (recursive learning). reflection
//                      memory (source) → source memory it reflects on
//                      (target). Mirrors the `derived_from` convention: the
//                      newer/derived row is the link's `source_id`; the
//                      thing it points back to is the `target_id`. The
//                      reflection memory is the one with `reflection_depth
//                      > 0` (see Memory.reflection_depth, Task 1/8). Task
//                      4/8 (`memory_reflect` MCP tool) will write these
//                      links from a reflection memory to each source it
//                      reflects on. `reflects_on` participates in
//                      `find_paths` traversal naturally because that BFS
//                      walks `memory_links` without filtering by relation
//                      label — operators tracing reflection chains see them
//                      surface alongside the other relations.
const VALID_RELATIONS: &[&str] = &[
    crate::models::MemoryLinkRelation::RelatedTo.as_str(),
    crate::models::MemoryLinkRelation::Supersedes.as_str(),
    crate::models::MemoryLinkRelation::Contradicts.as_str(),
    crate::models::MemoryLinkRelation::DerivedFrom.as_str(),
    crate::models::MemoryLinkRelation::ReflectsOn.as_str(),
    // v0.7.0 WT-1-A — atomisation-provenance edge (atom -> parent). The
    // typed, signable, federation-safe expression of the structural
    // `memories.atom_of` FK. Distinct from `derived_from` (consolidation
    // provenance).
    crate::models::MemoryLinkRelation::DerivesFrom.as_str(),
    // v0.8.0 Pillar-2 (Typed Cognition, #1709) — the Goal/Plan/Step
    // wiring relations. `decomposes_into` (parent -> child structural),
    // `depends_on` (sibling ordering / prerequisite), `advances` (child
    // -> ancestor progress). MUST stay byte-identical to the three SQL
    // CHECK sites (sqlite bootstrap SCHEMA + sqlite migration v63 +
    // postgres constraint) or migrations/validation drift.
    crate::models::MemoryLinkRelation::DecomposesInto.as_str(),
    crate::models::MemoryLinkRelation::DependsOn.as_str(),
    crate::models::MemoryLinkRelation::Advances.as_str(),
];

pub(super) fn is_valid_rfc3339(s: &str) -> bool {
    chrono::DateTime::parse_from_rfc3339(s).is_ok()
}

pub(super) fn is_clean_string(s: &str) -> bool {
    !s.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
}

pub fn validate_title(title: &str) -> Result<()> {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        bail!("title cannot be empty");
    }
    if trimmed.chars().count() > MAX_TITLE_LEN {
        bail!("title exceeds max length of {MAX_TITLE_LEN} characters");
    }
    if !is_clean_string(trimmed) {
        bail!("title contains invalid characters");
    }
    // v0.8.1 #1844 (CWE-312 / gap G29 OPTION C) — caller-origin credential
    // screen on the title, exactly mirroring `validate_content`. Title is
    // stored cleartext + FTS-indexed + federated + forensic-exported, so a
    // credential pasted here leaks the same way a content credential did
    // pre-W1. Refuses ONLY under `AI_MEMORY_SECRET_SCREEN_MODE=refuse`;
    // `redact`/`off` return Ok (a `redact` caller write is masked at the
    // storage funnel). Internal / federation-receive / recovery writes are
    // handled (redact-only) at the funnel, so this never breaks convergence.
    screen::screen_for_caller(trimmed).map_err(|r| anyhow::anyhow!("{r}"))?;
    Ok(())
}

pub fn validate_content(content: &str) -> Result<()> {
    if content.trim().is_empty() {
        bail!("content cannot be empty");
    }
    if content.len() > MAX_CONTENT_SIZE {
        bail!("content exceeds max size of {MAX_CONTENT_SIZE} bytes");
    }
    if !is_clean_string(content) {
        bail!("content contains invalid characters");
    }
    // v0.8.1 W1 (#1821 / gap G29) — caller-origin credential screen. Refuses
    // ONLY under `AI_MEMORY_SECRET_SCREEN_MODE=refuse` (the secure default);
    // `redact`/`off` return Ok here (a `redact` caller write is masked at the
    // storage funnel, not refused). Internal / federation-receive / recovery
    // writes bypass `validate_content` and are handled (redact-only) at the
    // storage funnel, so this never breaks CRDT convergence or capture-first.
    // The process-wide mode reads `Off` until the daemon/CLI boot seeds it, so
    // raw-library and existing-test writes are unaffected.
    screen::screen_for_caller(content).map_err(|r| anyhow::anyhow!("{r}"))?;
    Ok(())
}

/// Validate a namespace (flat or hierarchical, Task 1.4).
///
/// Flat namespaces (`"global"`, `"ai-memory"`) remain fully valid — hierarchy
/// is opt-in. Hierarchical paths use `/` as the segment delimiter:
///
/// ```text
/// alphaone/engineering/platform
/// ```
///
/// Rules:
/// - **Not empty**, no leading/trailing whitespace
/// - Length ≤ [`MAX_NAMESPACE_LEN`] (512 chars)
/// - Depth (segment count) ≤ [`MAX_NAMESPACE_DEPTH`] (8)
/// - Backslashes, null bytes, control chars, and spaces are forbidden
/// - Leading and trailing `/` are forbidden (normalize input via
///   [`normalize_namespace`] before validating)
/// - Empty segments (consecutive `//`) are forbidden
/// - Each segment is non-empty; no further character restriction beyond
///   the whole-string checks above (preserving historical flexibility
///   for existing flat namespaces like `ai-memory-mcp-dev`)
pub fn validate_namespace(ns: &str) -> Result<()> {
    let trimmed = ns.trim();
    if trimmed.is_empty() {
        bail!("namespace cannot be empty");
    }
    if trimmed.chars().count() > MAX_NAMESPACE_LEN {
        bail!("namespace exceeds max length of {MAX_NAMESPACE_LEN} characters");
    }
    if trimmed.contains('\\') || trimmed.contains('\0') {
        bail!("namespace cannot contain backslashes or null bytes");
    }
    if trimmed.contains(' ') {
        bail!("namespace cannot contain spaces (use hyphens or underscores)");
    }
    if !is_clean_string(trimmed) {
        bail!("namespace contains invalid control characters");
    }
    // Task 1.4 — hierarchical paths. '/' is permitted as a delimiter, but
    // leading/trailing/empty segments are rejected to force callers to
    // normalize input first (ambiguity between "foo" and "foo/" is not
    // something we want to paper over at match time).
    if trimmed.starts_with('/') {
        bail!("namespace cannot start with '/' (normalize input first)");
    }
    if trimmed.ends_with('/') {
        bail!("namespace cannot end with '/' (normalize input first)");
    }
    if trimmed.split('/').any(str::is_empty) {
        bail!("namespace cannot contain empty segments (e.g. '//')");
    }
    // Reject `..` and `.` segments — they look like path traversal to
    // human readers and silently confuse hierarchy semantics. Visibility
    // prefix matching with LIKE 'foo/%' would let memories at
    // `foo/../malicious` appear under `foo`'s team-scope queries
    // (red-team #240).
    if trimmed.split('/').any(|s| s == ".." || s == ".") {
        bail!("namespace segments '.' and '..' are not allowed");
    }
    let depth = crate::models::namespace_depth(trimmed);
    if depth > MAX_NAMESPACE_DEPTH {
        bail!("namespace depth {depth} exceeds max of {MAX_NAMESPACE_DEPTH}");
    }
    Ok(())
}

/// Normalize a namespace input to the canonical form accepted by
/// [`validate_namespace`]. Not called by write paths (would lowercase
/// existing flat namespaces and break their lookup keys); instead exposed
/// as a helper that callers opt into, and used by Task 1.5+ when accepting
/// user-typed hierarchical paths.
///
/// - Trim leading/trailing whitespace
/// - Strip leading/trailing `/`
/// - Collapse consecutive `/` into a single separator
/// - Lowercase the result
///
/// This is a pure helper; the write path does **not** auto-apply it so that
/// callers retain control over case sensitivity on existing flat namespaces.
/// Use it when you need to accept loose user input and produce a matchable
/// canonical key.
#[allow(dead_code)]
#[must_use]
pub fn normalize_namespace(input: &str) -> String {
    let trimmed = input.trim();
    let collapsed: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    collapsed.join("/").to_lowercase()
}

pub fn validate_source(source: &str) -> Result<()> {
    if source.trim().is_empty() {
        bail!("source cannot be empty");
    }
    if source.len() > MAX_SOURCE_LEN {
        bail!("source exceeds max length of {MAX_SOURCE_LEN} bytes");
    }
    if !VALID_SOURCES.contains(&source) {
        bail!(
            "invalid source '{}' — must be one of: {}",
            source,
            VALID_SOURCES.join(", ")
        );
    }
    Ok(())
}

pub fn validate_id(id: &str) -> Result<()> {
    if id.trim().is_empty() {
        bail!("id cannot be empty");
    }
    if id.len() > MAX_ID_LEN {
        bail!("id exceeds max length of {MAX_ID_LEN} bytes");
    }
    if !is_clean_string(id) {
        bail!("id contains invalid characters");
    }
    // #1051 (HIGH, 2026-05-21) — tighten ID validation to reject
    // path-traversal sequences. Pre-#1051 the loose `is_clean_string`
    // check allowed `/`, `\`, and `..` substrings. An attacker who
    // could federate/import a memory with id = "../../../tmp/evil"
    // could redirect downstream file writes (export-reflections,
    // forensic dumps) outside the requested out-dir, overwriting
    // operator-writable files. Now restricted to a SPIFFE-style
    // alphanumeric + `_-.:@` charset with NO `..` substring and NO
    // `/` or `\` at all (memory ids are not paths).
    if id.contains("..") {
        bail!("id may not contain '..' (path-traversal guard)");
    }
    if id.contains('/') || id.contains('\\') {
        bail!("id may not contain '/' or '\\' (path-traversal guard)");
    }
    // Per-byte sanity: only [A-Za-z0-9_:.@-] survive. Any new
    // character class needs an explicit add here.
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.' | b'@' | b'-'))
    {
        bail!(
            "id contains characters outside the allowed set [A-Za-z0-9_:.@-] \
             (path-traversal guard)"
        );
    }
    Ok(())
}

pub fn validate_metadata(metadata: &serde_json::Value) -> Result<()> {
    validate_metadata_bounded(metadata, MAX_METADATA_SIZE)
}

/// [`validate_metadata`] against an explicit size cap — the authored-input
/// cap for requests, [`MAX_REPLICATED_METADATA_SIZE`] for a full replicated
/// row (#4032).
pub(super) fn validate_metadata_bounded(
    metadata: &serde_json::Value,
    max_size: usize,
) -> Result<()> {
    if !metadata.is_object() {
        bail!("metadata must be a JSON object");
    }
    let serialized = serde_json::to_string(metadata)
        .map_err(|e| anyhow::anyhow!("metadata is not valid JSON: {e}"))?;
    if serialized.len() > max_size {
        bail!(
            "metadata exceeds max size of {max_size} bytes (got {})",
            serialized.len()
        );
    }
    let depth = json_depth(metadata);
    if depth > MAX_METADATA_DEPTH {
        bail!("metadata nesting depth exceeds limit of {MAX_METADATA_DEPTH} (got {depth})");
    }
    // v0.8.1 #1844 / #9362 (CWE-312 / gap G29 OPTION C) — caller-origin
    // credential screen on metadata STRING LEAF VALUES (recursive), NOT the
    // serialized blob: screening the whole blob would false-refuse legitimate
    // base64 Ed25519 signatures and compact JWS attestation tokens the
    // #626 / #1464 machinery writes into metadata. Only top-level flat leaf
    // strings under the exact closed attestation allowlists
    // (`crate::secret_screen::METADATA_SCREEN_CARVE_OUT_KEYS` and
    // `crate::secret_screen::METADATA_SCREEN_ATTESTATION_B64_KEYS`, never
    // arbitrary `*_b64` keys or nested objects/arrays) that match the
    // canonical attestation leaf shape are exempt; every other string leaf is
    // screened with the same refuse-only disposition as `validate_content`.
    // Internal / federation / recovery writes are masked (not refused) at the
    // storage funnel.
    screen::screen_metadata_values_for_caller(metadata).map_err(|r| anyhow::anyhow!("{r}"))?;
    Ok(())
}

fn json_depth(val: &serde_json::Value) -> usize {
    match val {
        serde_json::Value::Object(map) => 1 + map.values().map(json_depth).max().unwrap_or(0),
        serde_json::Value::Array(arr) => 1 + arr.iter().map(json_depth).max().unwrap_or(0),
        _ => 0,
    }
}

pub fn validate_relation(relation: &str) -> Result<()> {
    if relation.trim().is_empty() {
        bail!("relation cannot be empty");
    }
    if relation.len() > MAX_RELATION_LEN {
        bail!("relation exceeds max length of {MAX_RELATION_LEN} bytes");
    }
    // #1812 — `relation` is a CLOSED taxonomy. It is enforced end-to-end by
    // the `memory_links` `CHECK (relation IN (...))` constraint (sqlite
    // bootstrap + migration v63 + postgres), the closed `MemoryLinkRelation`
    // enum (whose `from_str` returns `None` off-taxonomy, so a stored
    // non-canonical label cannot even round-trip on read), and the HTTP link
    // handler (`src/handlers/links.rs` pre-flights `from_str(...).is_none()`
    // → 400 `invalid_relation`). Validation MUST agree with that contract.
    //
    // The prior v0.7.0 Wave-3 affordance accepted any `[a-z0-9_]+` label, but
    // such a label NEVER persisted on any backend — the DB CHECK rejected it,
    // silently under sqlite `INSERT OR IGNORE` (0 rows, no error) while the
    // MCP tool still reported `linked:true`: a false success + silent
    // link-write loss (#1812). Reject off-taxonomy relations LOUDLY here, at
    // the earliest layer, so every write path (MCP / CLI sync / federation
    // receive / transcript replay) fails honestly instead of dropping data.
    // 5-agent vote `4d3ea1c5` (UNANIMOUS): align validation down to the
    // already-closed storage contract; re-opening the taxonomy would be a
    // separate, migration-gated product change.
    if !VALID_RELATIONS.contains(&relation) {
        bail!(
            "invalid relation '{}' — must be one of: {}",
            relation,
            VALID_RELATIONS.join(", ")
        );
    }
    Ok(())
}

pub fn validate_confidence(confidence: f64) -> Result<()> {
    if confidence.is_nan() || confidence.is_infinite() {
        bail!("confidence must be a finite number");
    }
    if !(0.0..=1.0).contains(&confidence) {
        bail!("confidence must be between 0.0 and 1.0 (got {confidence})");
    }
    Ok(())
}

pub fn validate_priority(priority: i32) -> Result<()> {
    if !(1..=10).contains(&priority) {
        bail!("priority must be between 1 and 10 (got {priority})");
    }
    Ok(())
}

#[cfg(test)]
mod validate_tests;
