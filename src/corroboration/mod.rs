// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10646` `G-03b` / `#3266` R1 — Multi-writer / distinct-model corroboration
//! gate and non-operator confidence/priority/tier write caps.
//!
//! # Architecture
//!
//! All corroboration state is stored backward-compatibly inside the memory's
//! JSON metadata under [`CORROBORATION_METADATA_KEY`] (`metadata.corroboration`)
//! with zero destructive schema migrations.
//!
//! * **State machine ([`CorroborationStatus`]):** `Asserted -> Corroborated ->
//!   Established`. Monotonic — once a memory reaches `Established` it never
//!   regresses.
//! * **Anti-Sybil / self-corroboration rejection:** A writer cannot corroborate
//!   its own memory (`writer_id == author_id`) and cannot corroborate the same
//!   memory twice (`distinct_writers.contains(writer_id)`). Both are refused
//!   with typed errors without mutating the row or incrementing counters.
//! * **Distinct-model-family weighting:** Corroboration from a new normalized
//!   model family (`claude`, `gpt`, `gemini`, `grok`, `llama`, ...) contributes
//!   full weight (`1.0`). Corroboration from an already-represented model family
//!   applies the configurable [`config::ResolvedCorroborationConfig::same_model_family_discount`]
//!   (default `0.5`) so monoculture echo cannot trivially reach `Established`.
//!   Reaching `required_corroboration` distinct writers promotes `Asserted ->
//!   Corroborated`; reaching `required_corroboration` effective weight with
//!   `>= 2` distinct model families — OR explicit operator/admin endorsement —
//!   promotes to `Established`.
//! * **Non-operator write caps:** When `cap_non_operator_writes` is enabled,
//!   non-operator callers have `CallerProvided` confidence clamped to
//!   `non_operator_max_confidence` (`0.75`), priority clamped to
//!   `non_operator_max_priority` (`7`), and direct `tier = "long"` writes
//!   downgraded to `tier = "mid"` until corroborated or explicitly promoted.
//!   Operator/admin callers bypass these caps and retain the full range.

pub mod config;

use crate::models::{ConfidenceSource, LifecycleState, Memory, Tier};
use chrono::SubsecRound as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fmt;

pub use config::{
    CorroborationConfig, DEFAULT_CAP_NON_OPERATOR_WRITES, DEFAULT_NON_OPERATOR_MAX_CONFIDENCE,
    DEFAULT_NON_OPERATOR_MAX_PRIORITY, DEFAULT_REQUIRE_CORROBORATION,
    DEFAULT_SAME_MODEL_FAMILY_DISCOUNT, ENV_CAP_NON_OPERATOR_WRITES,
    ENV_NON_OPERATOR_MAX_CONFIDENCE, ENV_NON_OPERATOR_MAX_PRIORITY, ENV_REQUIRE_CORROBORATION,
    ENV_SAME_MODEL_FAMILY_DISCOUNT, MAX_REQUIRE_CORROBORATION, MIN_ACTIVE_CORROBORATION_THRESHOLD,
    ResolvedCorroborationConfig, active_corroboration_config, boot_corroboration_config,
    resolve_corroboration_config, set_boot_corroboration_config,
};

/// Metadata key storing the serialized [`CorroborationRecord`].
pub const CORROBORATION_METADATA_KEY: &str = "corroboration";

/// Optional metadata key storing the writer's model family at create time.
pub const MODEL_FAMILY_METADATA_KEY: &str = "model_family";

/// Tracing target for corroboration storage and handler diagnostics.
pub const CORROBORATION_TRACE_TARGET: &str = "ai_memory::corroboration";

/// Canonical JSON envelope key for the pre-corroboration status.
pub const FIELD_PREVIOUS_STATUS: &str = "previous_status";

/// Minimum number of distinct model families required for automatic promotion
/// to [`CorroborationStatus::Established`] without operator endorsement.
pub const MIN_DISTINCT_MODEL_FAMILIES_FOR_ESTABLISHED: usize = 2;

/// Full weight contributed by an author or a distinct-model-family
/// corroborator.
pub const FULL_CORROBORATION_WEIGHT: f64 = 1.0;

/// Tolerance used when comparing floating-point corroboration weights against
/// integer thresholds (never `==`-compare floats, per PERF-25).
const WEIGHT_EPSILON: f64 = 1e-9;

/// Hard cap on stored corroboration audit entries per memory so an attacker
/// cannot grow `metadata.corroboration` without bound.
pub const MAX_CORROBORATION_ENTRIES: usize = 256;

/// Hard cap (in UTF-8 bytes) on caller-supplied corroboration `evidence`.
pub const MAX_EVIDENCE_BYTES: usize = 4_096;

/// Hard cap (in UTF-8 bytes) on caller-supplied `model_family`.
pub const MAX_MODEL_FAMILY_BYTES: usize = 64;

/// Closed-vocabulary error codes shared across HTTP and MCP surfaces.
pub mod error_codes {
    pub const SELF_CORROBORATION: &str = "self_corroboration_rejected";
    pub const DUPLICATE_CORROBORATION: &str = "duplicate_corroboration_rejected";
    pub const INVALID_INPUT: &str = "invalid_corroboration_input";
    pub const MEMORY_NOT_FOUND: &str = "memory_not_found";
    pub const SOURCE_MEMORY_NOT_FOUND: &str = "source_memory_not_found";
    pub const MEMORY_NOT_CORROBORATABLE: &str = "memory_not_corroboratable";
    pub const CORROBORATION_LIMIT_REACHED: &str = "corroboration_limit_reached";
    pub const RECORD_STOPPED: &str = crate::errors::error_codes::RECORD_STOPPED;
}

/// Lifecycle status of a memory's multi-writer corroboration state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorroborationStatus {
    /// Initial single-writer claim/memory before threshold corroboration.
    Asserted,
    /// Reached `required_corroboration` distinct writers (e.g. same-model or
    /// unattested-model corroborators), but not yet cross-family established.
    Corroborated,
    /// Reached `required_corroboration` effective weight with `>= 2` distinct
    /// model families, or explicitly endorsed by an authenticated operator.
    Established,
}

impl CorroborationStatus {
    /// Exhaustive declaration-order slice for table tests (`rust-first-pass`).
    pub const ALL_STATUSES: [Self; 3] = [Self::Asserted, Self::Corroborated, Self::Established];

    /// Canonical wire slug.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Asserted => "asserted",
            Self::Corroborated => "corroborated",
            Self::Established => "established",
        }
    }

    /// Parse a wire slug; returns `None` for any unrecognised value.
    #[must_use]
    pub fn from_str_opt(raw: &str) -> Option<Self> {
        match raw {
            "asserted" => Some(Self::Asserted),
            "corroborated" => Some(Self::Corroborated),
            "established" => Some(Self::Established),
            _ => None,
        }
    }

    /// Returns `true` when the memory has cleared at least `Corroborated`.
    #[must_use]
    pub const fn is_corroborated_or_higher(self) -> bool {
        match self {
            Self::Asserted => false,
            Self::Corroborated | Self::Established => true,
        }
    }
}

impl fmt::Display for CorroborationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One append-only corroboration attestation stored inside
/// [`CorroborationRecord::corroborations`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorroborationEntry {
    /// Authenticated/resolved corroborating writer identity.
    pub writer_id: String,
    /// Normalized model family supplied or inferred for this corroborator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_family: Option<String>,
    /// Effective weight added by this corroboration (`1.0` for distinct model
    /// family or operator endorsement; `same_model_family_discount` for a
    /// repeated model family).
    pub weight: f64,
    /// `true` when performed by an authenticated operator/admin caller.
    #[serde(default)]
    pub operator_endorsed: bool,
    /// Optional concise caller-supplied rationale / verification note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    /// Optional corroborating memory id linked via `related_to`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_memory_id: Option<String>,
    /// Microsecond-truncated RFC 3339 UTC timestamp of the corroboration.
    pub corroborated_at: String,
}

/// Backward-compatible corroboration record persisted under
/// `metadata.corroboration`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorroborationRecord {
    /// Current corroboration state (`asserted` / `corroborated` / `established`).
    pub status: CorroborationStatus,
    /// Deduplicated list of distinct writer IDs (author + corroborators).
    #[serde(default)]
    pub distinct_writers: Vec<String>,
    /// Deduplicated list of distinct normalized model families observed.
    #[serde(default)]
    pub distinct_model_families: Vec<String>,
    /// Minimum distinct writers / effective weight target.
    pub required_corroboration: usize,
    /// Cumulative weighted corroboration score.
    pub effective_weight: f64,
    /// Configured discount applied to same-model-family corroboration.
    pub same_model_family_discount: f64,
    /// `true` once an authenticated operator/admin has endorsed this memory.
    #[serde(default)]
    pub operator_endorsed: bool,
    /// Ordered audit entries of every accepted corroboration.
    #[serde(default)]
    pub corroborations: Vec<CorroborationEntry>,
}

/// Typed input to the corroboration state machine and storage funnels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorroborateInput {
    /// Target memory id being corroborated.
    pub memory_id: String,
    /// Authenticated corroborating writer identity (never self-asserted empty).
    pub writer_id: String,
    /// Optional model family label (normalized via [`normalize_model_family`]).
    pub model_family: Option<String>,
    /// Optional verification note / evidence (bounded by [`MAX_EVIDENCE_BYTES`]).
    pub evidence: Option<String>,
    /// Optional corroborating source memory id.
    pub source_memory_id: Option<String>,
    /// Whether the caller is a verified operator/admin principal.
    pub operator_endorsed: bool,
}

/// Result returned after a successful corroboration commit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorroborationOutcome {
    /// Target memory id.
    pub memory_id: String,
    /// Corroboration status prior to this call.
    pub previous_status: CorroborationStatus,
    /// Updated corroboration status after this call.
    pub status: CorroborationStatus,
    /// `true` iff `status > previous_status`.
    pub promoted: bool,
    /// Full persisted corroboration record.
    pub record: CorroborationRecord,
}

/// Typed, closed-vocabulary refusal for corroboration operations (`ERRORS-09`,
/// `ERRORS-10`, `ERRORS-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorroborationError {
    /// Writer attempted to corroborate their own memory.
    SelfCorroboration,
    /// Writer attempted to corroborate the same memory more than once.
    DuplicateCorroboration,
    /// Caller-supplied input failed validation.
    InvalidInput(String),
    /// Target memory does not exist or is not visible.
    MemoryNotFound,
    /// Referenced `source_memory_id` does not exist or is not visible.
    SourceMemoryNotFound,
    /// Memory is in a contained/terminal lifecycle state (`quarantined`,
    /// `contaminated`, `tombstoned`).
    MemoryNotCorroboratable { state: LifecycleState },
    /// Memory already reached [`MAX_CORROBORATION_ENTRIES`].
    LimitReached,
    /// Record-stop freeze is active.
    RecordStopped { reason: String },
    /// Underlying storage failure (never rendered verbatim to callers).
    Storage(String),
}

impl CorroborationError {
    /// Stable machine-readable error code for wire responses.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::SelfCorroboration => error_codes::SELF_CORROBORATION,
            Self::DuplicateCorroboration => error_codes::DUPLICATE_CORROBORATION,
            Self::InvalidInput(_) => error_codes::INVALID_INPUT,
            Self::MemoryNotFound => error_codes::MEMORY_NOT_FOUND,
            Self::SourceMemoryNotFound => error_codes::SOURCE_MEMORY_NOT_FOUND,
            Self::MemoryNotCorroboratable { .. } => error_codes::MEMORY_NOT_CORROBORATABLE,
            Self::LimitReached => error_codes::CORROBORATION_LIMIT_REACHED,
            Self::RecordStopped { .. } => error_codes::RECORD_STOPPED,
            Self::Storage(_) => "corroboration_storage_error",
        }
    }
}

impl fmt::Display for CorroborationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SelfCorroboration => f.write_str("a writer cannot corroborate its own memory"),
            Self::DuplicateCorroboration => {
                f.write_str("writer has already corroborated this memory")
            }
            Self::InvalidInput(reason) => write!(f, "invalid corroboration input: {reason}"),
            Self::MemoryNotFound => f.write_str("memory not found"),
            Self::SourceMemoryNotFound => f.write_str("source memory not found"),
            Self::MemoryNotCorroboratable { state } => {
                write!(
                    f,
                    "memory in lifecycle state '{}' cannot be corroborated",
                    state.as_str()
                )
            }
            Self::LimitReached => {
                write!(
                    f,
                    "memory has reached the maximum corroboration limit ({MAX_CORROBORATION_ENTRIES})"
                )
            }
            Self::RecordStopped { reason } => write!(f, "record plane stopped: {reason}"),
            Self::Storage(_) => f.write_str("corroboration storage operation failed"),
        }
    }
}

impl std::error::Error for CorroborationError {}

/// Canonical timestamp for corroboration audit entries and signed events:
/// microsecond-truncated UTC so SQLite and PostgreSQL `timestamptz` round-trip
/// byte-identically.
#[must_use]
pub fn corroboration_now() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now().trunc_subsecs(6)
}

/// Normalize a caller- or metadata-supplied model identifier into a canonical
/// lowercase model family label (`claude`, `gpt`, `gemini`, `grok`, `llama`,
/// `mistral`, `gemma`, `cohere`, or sanitized base token).
///
/// Runs in `O(n)` linear time with strict byte length and character-class
/// bounds. Returns `Err` if a non-empty input is malformed or oversized;
/// returns `Ok(None)` when the input is absent or blank.
///
/// # Errors
///
/// Returns [`CorroborationError::InvalidInput`] if `raw` exceeds
/// [`MAX_MODEL_FAMILY_BYTES`] or contains disallowed characters.
pub fn parse_model_family(raw: Option<&str>) -> Result<Option<String>, CorroborationError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_MODEL_FAMILY_BYTES {
        return Err(CorroborationError::InvalidInput(format!(
            "model_family exceeds {MAX_MODEL_FAMILY_BYTES} bytes"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':'))
    {
        return Err(CorroborationError::InvalidInput(
            "model_family contains invalid characters".to_string(),
        ));
    }
    Ok(Some(normalize_model_family_token(trimmed)))
}

/// Best-effort normalization for already-persisted `metadata.model_family`
/// values (malformed or oversized metadata values yield `None` rather than
/// failing unrelated reads).
#[must_use]
pub fn normalize_model_family(raw: &str) -> Option<String> {
    parse_model_family(Some(raw)).ok().flatten()
}

fn normalize_model_family_token(trimmed: &str) -> String {
    let lower = trimmed.to_ascii_lowercase();
    // Strip optional vendor namespace prefix (e.g. `anthropic/claude-opus-4` -> `claude-opus-4`).
    let model = lower.rsplit('/').next().unwrap_or(lower.as_str());
    let base = model
        .split(['-', ':', '_', '.'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(model);

    if base.starts_with("claude") || lower.starts_with("anthropic/") {
        return "claude".to_string();
    }
    if base.starts_with("gpt") || matches!(base, "o1" | "o3" | "o4") || lower.starts_with("openai/")
    {
        return "gpt".to_string();
    }
    if base.starts_with("gemini") {
        return "gemini".to_string();
    }
    if base.starts_with("grok") || lower.starts_with("xai/") {
        return "grok".to_string();
    }
    if base.starts_with("llama") || lower.starts_with("meta-llama/") {
        return "llama".to_string();
    }
    if base.starts_with("mistral") || base.starts_with("mixtral") || base.starts_with("codestral") {
        return "mistral".to_string();
    }
    if base.starts_with("gemma") {
        return "gemma".to_string();
    }
    if base.starts_with("command") || lower.starts_with("cohere/") {
        return "cohere".to_string();
    }
    base.to_string()
}

/// Validate a [`CorroborateInput`] before acquiring any database transaction.
///
/// # Errors
///
/// Returns [`CorroborationError::InvalidInput`] on empty/malformed IDs,
/// oversized evidence, self-referencing `source_memory_id`, or invalid
/// `model_family`.
pub fn validate_corroborate_input(
    input: &CorroborateInput,
) -> Result<(Option<String>, Option<String>), CorroborationError> {
    crate::validate::RequestValidator::validate_id(&input.memory_id)
        .map_err(|e| CorroborationError::InvalidInput(e.to_string()))?;

    let writer = input.writer_id.trim();
    if writer.is_empty() {
        return Err(CorroborationError::InvalidInput(
            "writer_id is required".to_string(),
        ));
    }
    if crate::identity::is_anonymous_request_id(writer) {
        return Err(CorroborationError::InvalidInput(
            "anonymous callers cannot corroborate memories".to_string(),
        ));
    }
    crate::validate::validate_agent_id_shape(writer)
        .map_err(|e| CorroborationError::InvalidInput(e.to_string()))?;

    let normalized_model = parse_model_family(input.model_family.as_deref())?;

    let evidence = match input.evidence.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(ev) => {
            if ev.len() > MAX_EVIDENCE_BYTES {
                return Err(CorroborationError::InvalidInput(format!(
                    "evidence exceeds {MAX_EVIDENCE_BYTES} bytes"
                )));
            }
            Some(ev.to_string())
        }
    };

    if let Some(ref src_id) = input.source_memory_id {
        let trimmed = src_id.trim();
        if trimmed.is_empty() {
            return Err(CorroborationError::InvalidInput(
                "source_memory_id cannot be empty".to_string(),
            ));
        }
        crate::validate::RequestValidator::validate_id(trimmed)
            .map_err(|e| CorroborationError::InvalidInput(e.to_string()))?;
        if trimmed == input.memory_id {
            return Err(CorroborationError::InvalidInput(
                "source_memory_id cannot equal target memory_id".to_string(),
            ));
        }
    }

    Ok((normalized_model, evidence))
}

impl CorroborationRecord {
    /// Construct the initial `Asserted` corroboration record for a newly
    /// created memory.
    #[must_use]
    pub fn initial(
        author_id: Option<&str>,
        author_model_family: Option<&str>,
        required_corroboration: usize,
        same_model_family_discount: f64,
    ) -> Self {
        let required = required_corroboration.clamp(
            MIN_ACTIVE_CORROBORATION_THRESHOLD,
            MAX_REQUIRE_CORROBORATION,
        );
        let discount = sanitize_discount(same_model_family_discount);
        let mut distinct_writers = Vec::new();
        let mut effective_weight = 0.0;
        if let Some(author) = author_id.map(str::trim).filter(|s| !s.is_empty()) {
            distinct_writers.push(author.to_string());
            effective_weight = FULL_CORROBORATION_WEIGHT;
        }
        let mut distinct_model_families = Vec::new();
        if let Some(mf) = author_model_family.and_then(normalize_model_family) {
            distinct_model_families.push(mf);
        }
        Self {
            status: CorroborationStatus::Asserted,
            distinct_writers,
            distinct_model_families,
            required_corroboration: required,
            effective_weight,
            same_model_family_discount: discount,
            operator_endorsed: false,
            corroborations: Vec::new(),
        }
    }

    /// Reconstruct an existing [`CorroborationRecord`] from `metadata`, or
    /// bootstrap one from the row's author (`metadata.agent_id`) and
    /// `metadata.model_family` if the row was written before corroboration was
    /// enabled.
    #[must_use]
    pub fn from_metadata_or_bootstrap(
        metadata: &Value,
        policy: ResolvedCorroborationConfig,
    ) -> Self {
        let author = metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let author_model = metadata
            .get(MODEL_FAMILY_METADATA_KEY)
            .and_then(Value::as_str)
            .and_then(normalize_model_family);

        let parsed = metadata
            .get(CORROBORATION_METADATA_KEY)
            .and_then(|v| serde_json::from_value::<Self>(v.clone()).ok());

        let mut record = match parsed {
            Some(mut existing) => {
                existing.required_corroboration = existing
                    .required_corroboration
                    .max(policy.effective_threshold())
                    .clamp(
                        MIN_ACTIVE_CORROBORATION_THRESHOLD,
                        MAX_REQUIRE_CORROBORATION,
                    );
                existing.same_model_family_discount =
                    sanitize_discount(policy.same_model_family_discount);
                if !existing.effective_weight.is_finite() || existing.effective_weight < 0.0 {
                    existing.effective_weight = 0.0;
                }
                existing
            }
            None => Self::initial(
                author,
                author_model.as_deref(),
                policy.effective_threshold(),
                policy.same_model_family_discount,
            ),
        };

        // Ensure original author is always represented in `distinct_writers`
        // so self-corroboration cannot bypass via a partial record.
        if let Some(a) = author
            && !record.distinct_writers.iter().any(|w| w == a)
        {
            record.distinct_writers.insert(0, a.to_string());
            if record.effective_weight < FULL_CORROBORATION_WEIGHT {
                record.effective_weight += FULL_CORROBORATION_WEIGHT;
            }
        }
        if let Some(mf) = author_model
            && !record.distinct_model_families.iter().any(|m| m == &mf)
        {
            record.distinct_model_families.insert(0, mf);
        }
        record
    }

    /// Apply one corroboration attempt to this record, returning the previous
    /// and new status.
    ///
    /// # Errors
    ///
    /// * [`CorroborationError::SelfCorroboration`] if `writer_id` matches the
    ///   original author.
    /// * [`CorroborationError::DuplicateCorroboration`] if `writer_id` is
    ///   already in `distinct_writers`.
    /// * [`CorroborationError::LimitReached`] if [`MAX_CORROBORATION_ENTRIES`]
    ///   is already stored.
    pub fn apply(
        &mut self,
        author_id: Option<&str>,
        writer_id: &str,
        normalized_model_family: Option<String>,
        evidence: Option<String>,
        source_memory_id: Option<String>,
        operator_endorsed: bool,
        corroborated_at: String,
    ) -> Result<(CorroborationStatus, CorroborationStatus), CorroborationError> {
        if let Some(author) = author_id.map(str::trim).filter(|s| !s.is_empty())
            && author == writer_id
        {
            return Err(CorroborationError::SelfCorroboration);
        }
        if self.distinct_writers.iter().any(|w| w == writer_id) {
            return Err(CorroborationError::DuplicateCorroboration);
        }
        if self.corroborations.len() >= MAX_CORROBORATION_ENTRIES {
            return Err(CorroborationError::LimitReached);
        }

        let previous_status = self.status;
        let discount = sanitize_discount(self.same_model_family_discount);
        let weight = if operator_endorsed {
            if let Some(ref mf) = normalized_model_family
                && !self.distinct_model_families.iter().any(|m| m == mf)
            {
                self.distinct_model_families.push(mf.clone());
            }
            FULL_CORROBORATION_WEIGHT
        } else if let Some(ref mf) = normalized_model_family {
            if self.distinct_model_families.iter().any(|m| m == mf) {
                discount
            } else {
                self.distinct_model_families.push(mf.clone());
                FULL_CORROBORATION_WEIGHT
            }
        } else {
            FULL_CORROBORATION_WEIGHT
        };

        self.distinct_writers.push(writer_id.to_string());
        self.effective_weight = round_weight(self.effective_weight + weight);
        if operator_endorsed {
            self.operator_endorsed = true;
        }
        self.corroborations.push(CorroborationEntry {
            writer_id: writer_id.to_string(),
            model_family: normalized_model_family,
            weight,
            operator_endorsed,
            evidence,
            source_memory_id,
            corroborated_at,
        });

        let computed = compute_status(self);
        // Monotonicity: corroboration status never regresses.
        self.status = self.status.max(computed);
        Ok((previous_status, self.status))
    }
}

fn sanitize_discount(discount: f64) -> f64 {
    if discount.is_finite() {
        discount.clamp(
            config::MIN_SAME_MODEL_FAMILY_DISCOUNT,
            config::MAX_SAME_MODEL_FAMILY_DISCOUNT,
        )
    } else {
        DEFAULT_SAME_MODEL_FAMILY_DISCOUNT
    }
}

fn round_weight(weight: f64) -> f64 {
    if !weight.is_finite() || weight < 0.0 {
        return 0.0;
    }
    (weight * crate::SCORE_DISPLAY_ROUND_FACTOR).round() / crate::SCORE_DISPLAY_ROUND_FACTOR
}

fn compute_status(record: &CorroborationRecord) -> CorroborationStatus {
    let required = record.required_corroboration.clamp(
        MIN_ACTIVE_CORROBORATION_THRESHOLD,
        MAX_REQUIRE_CORROBORATION,
    );
    let required_u32 = u32::try_from(required).unwrap_or(u32::MAX);
    let required_weight = f64::from(required_u32);

    if record.operator_endorsed {
        return CorroborationStatus::Established;
    }
    if record.distinct_writers.len() >= required
        && record.distinct_model_families.len() >= MIN_DISTINCT_MODEL_FAMILIES_FOR_ESTABLISHED
        && record.effective_weight + WEIGHT_EPSILON >= required_weight
    {
        return CorroborationStatus::Established;
    }
    if record.distinct_writers.len() >= required {
        return CorroborationStatus::Corroborated;
    }
    CorroborationStatus::Asserted
}

/// Inspect a memory's `metadata` and return its parsed [`CorroborationStatus`]
/// if a valid [`CORROBORATION_METADATA_KEY`] object is present.
#[must_use]
pub fn corroboration_status_from_metadata(metadata: &Value) -> Option<CorroborationStatus> {
    metadata
        .get(CORROBORATION_METADATA_KEY)
        .and_then(|c| c.get("status"))
        .and_then(Value::as_str)
        .and_then(CorroborationStatus::from_str_opt)
}

/// Returns `true` when `lifecycle_state` is eligible for corroboration.
/// Contained or deleted states (`quarantined`, `contaminated`, `tombstoned`)
/// cannot be corroborated.
#[must_use]
pub fn lifecycle_allows_corroboration(state: LifecycleState) -> bool {
    state.is_recall_visible()
}

/// Scrub any caller-supplied `metadata.corroboration` before server stamping so
/// a non-operator cannot forge `status: "established"` at create time.
pub fn strip_caller_corroboration_metadata(metadata: &mut Value) {
    if let Some(obj) = metadata.as_object_mut() {
        obj.remove(CORROBORATION_METADATA_KEY);
    }
}

/// Preserve the authoritative stored `metadata.corroboration` across a
/// caller-initiated update so a caller cannot overwrite corroboration state via
/// `PUT /memories/{id}` or `memory_update`.
pub fn preserve_corroboration_metadata(existing: &Value, incoming: &mut Value) {
    if let Some(obj) = incoming.as_object_mut() {
        match existing.get(CORROBORATION_METADATA_KEY) {
            Some(stored) => {
                obj.insert(CORROBORATION_METADATA_KEY.to_string(), stored.clone());
            }
            None => {
                obj.remove(CORROBORATION_METADATA_KEY);
            }
        }
    }
}

/// Summary of write-time caps applied to a non-operator memory write.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WriteCapOutcome {
    /// `true` if `confidence` was clamped down.
    pub confidence_capped: bool,
    /// `true` if `priority` was clamped down.
    pub priority_capped: bool,
    /// `true` if `tier = "long"` was downgraded to `tier = "mid"`.
    pub tier_downgraded: bool,
    /// `true` if initial `metadata.corroboration` (`asserted`) was stamped.
    pub corroboration_initialized: bool,
}

/// Apply `#10646` `G-03b` non-operator write caps and initial corroboration
/// metadata onto a newly built [`Memory`] before persistence.
///
/// * Operator/admin callers (`is_operator == true`) bypass all caps and keep
///   full confidence/priority/tier range.
/// * Non-operator callers ALWAYS have caller-supplied `metadata.corroboration`
///   scrubbed to prevent status forgery.
/// * When `policy.cap_non_operator_writes` is enabled for a non-operator:
///   - `CallerProvided` confidence is clamped to `<= policy.non_operator_max_confidence`,
///   - `priority` is clamped to `<= policy.non_operator_max_priority`,
///   - `Tier::Long` is downgraded to `Tier::Mid` (and `expires_at` is
///     recomputed using `mid_ttl_secs` when the original `Long` write had no
///     expiry).
/// * When `policy.corroboration_gate_enabled()` (`require_corroboration >= 2`),
///   non-operator writes are stamped with `metadata.corroboration` in
///   `Asserted` state (`required_corroboration = N`).
#[must_use]
pub fn apply_create_corroboration_policy(
    mem: &mut Memory,
    author_id: &str,
    is_operator: bool,
    policy: ResolvedCorroborationConfig,
    mid_ttl_secs: Option<i64>,
    now: &chrono::DateTime<chrono::Utc>,
) -> WriteCapOutcome {
    let mut outcome = WriteCapOutcome::default();

    // Always prevent caller-forged `metadata.corroboration` on create.
    strip_caller_corroboration_metadata(&mut mem.metadata);

    if is_operator {
        return outcome;
    }

    if policy.cap_non_operator_writes {
        if mem.confidence_source == ConfidenceSource::CallerProvided
            && mem.confidence > policy.non_operator_max_confidence
        {
            mem.confidence = policy.non_operator_max_confidence;
            outcome.confidence_capped = true;
        }
        if mem.priority > policy.non_operator_max_priority {
            mem.priority = policy.non_operator_max_priority;
            outcome.priority_capped = true;
        }
        if mem.tier == Tier::Long {
            mem.tier = Tier::Mid;
            if mem.expires_at.is_none()
                && let Some(secs) = mid_ttl_secs
            {
                mem.expires_at = Some((*now + chrono::Duration::seconds(secs)).to_rfc3339());
            }
            outcome.tier_downgraded = true;
        }
    }

    if policy.corroboration_gate_enabled() {
        let author_model = mem
            .metadata
            .get(MODEL_FAMILY_METADATA_KEY)
            .and_then(Value::as_str)
            .map(str::to_string);
        let initial = CorroborationRecord::initial(
            Some(author_id),
            author_model.as_deref(),
            policy.require_corroboration,
            policy.same_model_family_discount,
        );
        if let (Some(obj), Ok(val)) = (mem.metadata.as_object_mut(), serde_json::to_value(initial))
        {
            obj.insert(CORROBORATION_METADATA_KEY.to_string(), val);
            outcome.corroboration_initialized = true;
        }
    }

    outcome
}

/// Apply `#10646` `G-03b` non-operator caps on an in-place update (`PUT
/// /memories/{id}` or `memory_update`) so a non-operator cannot bypass create
/// caps by storing capped fields and immediately updating them upward.
///
/// * Operator/admin callers bypass all caps.
/// * Non-operator updates cannot set `tier = "long"` unless the existing row is
///   already `Corroborated` or `Established`.
/// * If `incoming_metadata` is supplied, the existing row's
///   `metadata.corroboration` is preserved verbatim so updates cannot forge it.
pub fn apply_update_corroboration_policy(
    existing_metadata: Option<&Value>,
    tier: &mut Option<Tier>,
    priority: &mut Option<i32>,
    confidence: &mut Option<f64>,
    incoming_metadata: &mut Option<Value>,
    is_operator: bool,
    policy: ResolvedCorroborationConfig,
) -> WriteCapOutcome {
    let mut outcome = WriteCapOutcome::default();

    if let Some(meta) = incoming_metadata.as_mut() {
        let empty = json!({});
        preserve_corroboration_metadata(existing_metadata.unwrap_or(&empty), meta);
    }

    if is_operator || !policy.cap_non_operator_writes {
        return outcome;
    }

    if let Some(conf) = confidence.as_mut()
        && *conf > policy.non_operator_max_confidence
    {
        *conf = policy.non_operator_max_confidence;
        outcome.confidence_capped = true;
    }
    if let Some(prio) = priority.as_mut()
        && *prio > policy.non_operator_max_priority
    {
        *prio = policy.non_operator_max_priority;
        outcome.priority_capped = true;
    }
    if matches!(tier, Some(Tier::Long)) {
        let already_corroborated = existing_metadata
            .and_then(corroboration_status_from_metadata)
            .is_some_and(CorroborationStatus::is_corroborated_or_higher);
        if !already_corroborated {
            *tier = Some(Tier::Mid);
            outcome.tier_downgraded = true;
        }
    }

    outcome
}

/// Canonical JSON pre-image hashed into the `memory.corroborated` signed audit
/// event on both SQLite and PostgreSQL.
///
/// # Errors
///
/// Propagates serialization failure rather than committing a wrong hash.
pub fn corroboration_audit_payload(
    memory_id: &str,
    writer_id: &str,
    previous_status: CorroborationStatus,
    record: &CorroborationRecord,
    model_family: Option<&str>,
    source_memory_id: Option<&str>,
    operator_endorsed: bool,
    timestamp: &str,
) -> Result<Vec<u8>, CorroborationError> {
    let canonical = json!({
        "action": crate::signed_events::event_types::MEMORY_CORROBORATED,
        "memory_id": memory_id,
        "writer_id": writer_id,
        (FIELD_PREVIOUS_STATUS): previous_status.as_str(),
        "status": record.status.as_str(),
        "distinct_writers": record.distinct_writers.len(),
        "distinct_model_families": record.distinct_model_families.len(),
        "required_corroboration": record.required_corroboration,
        "effective_weight": record.effective_weight,
        (MODEL_FAMILY_METADATA_KEY): model_family,
        "source_memory_id": source_memory_id,
        "operator_endorsed": operator_endorsed,
        "timestamp": timestamp,
    });
    serde_json::to_vec(&canonical).map_err(|e| CorroborationError::Storage(e.to_string()))
}

/// Atomically corroborate a memory on SQLite:
///
/// 1. Record-stop gate at brace depth 1 (`gate_storage_conn`, B7 compliant).
/// 2. Validate input shape (`validate_corroborate_input`).
/// 3. Inside `BEGIN IMMEDIATE` (`in_write_txn`):
///    - Read target row's `lifecycle_state`, `metadata`, `version`; reject
///      missing or contained rows.
///    - Optionally verify `source_memory_id` exists.
///    - Apply corroboration state machine (reject self-corroboration and
///      duplicate writer without mutating state).
///    - Update `metadata.corroboration` atomically via SQLite `json_set`
///      (preserving all unrelated metadata keys) and bump `version`.
///    - Optionally insert a `related_to` link `source_memory_id -> memory_id`
///      when `source_memory_id` is supplied.
///    - Append a signed `memory.corroborated` audit event on the same
///      transaction.
/// 4. Emit the pending audit anchor AFTER transaction commit (`#7241`).
///
/// # Errors
///
/// Returns a typed [`CorroborationError`] covering record-stop, validation,
/// missing target/source, self/duplicate corroboration, containment state,
/// entry cap, or storage failure.
impl From<crate::storage::StorageError> for CorroborationError {
    fn from(err: crate::storage::StorageError) -> Self {
        match err {
            crate::storage::StorageError::RecordStopped { .. }
            | crate::storage::StorageError::RecordStopIndeterminate { .. }
            | crate::storage::StorageError::AuditTrailUnavailable { .. }
            | crate::storage::StorageError::SchemaAheadOfBinary { .. } => Self::RecordStopped {
                reason: err.to_string(),
            },
            other => Self::Storage(other.to_string()),
        }
    }
}

#[cfg(feature = "sal")]
impl From<crate::store::StoreError> for CorroborationError {
    fn from(err: crate::store::StoreError) -> Self {
        match err {
            crate::store::StoreError::Stopped { .. }
            | crate::store::StoreError::AuditTrailUnavailable { .. }
            | crate::store::StoreError::SchemaAheadOfBinary { .. } => Self::RecordStopped {
                reason: err.to_string(),
            },
            other => Self::Storage(other.to_string()),
        }
    }
}

/// Enforce fail-closed caller read visibility for a corroboration target or
/// `source_memory_id` via the canonical [`crate::visibility::is_readable_on_query`]
/// predicate.
///
/// Trusted operator/admin callers (`operator_endorsed == true`) bypass
/// per-agent visibility scoping; every non-operator caller MUST be able to read
/// the row under `is_readable_on_query(&probe, Some(writer_id), None)` (which
/// rejects cross-tenant `private`/subtree rows AND substrate namespaces).
/// Denials map to `MemoryNotFound` / `SourceMemoryNotFound` so private memory
/// existence or lifecycle state is never leaked (zero existence oracle).
pub(crate) fn caller_can_read_for_corroboration(
    id: &str,
    namespace: &str,
    metadata: &Value,
    writer_id: &str,
    operator_endorsed: bool,
) -> bool {
    if operator_endorsed {
        return true;
    }
    let probe = crate::models::Memory {
        id: id.to_string(),
        namespace: namespace.to_string(),
        metadata: metadata.clone(),
        ..crate::models::Memory::default()
    };
    crate::visibility::is_readable_on_query(&probe, Some(writer_id), None)
}

pub fn corroborate_sqlite(
    conn: &rusqlite::Connection,
    input: &CorroborateInput,
    policy: ResolvedCorroborationConfig,
) -> Result<CorroborationOutcome, CorroborationError> {
    crate::storage::record_stop::gate_storage_conn(conn)?;

    let (normalized_model, evidence) = validate_corroborate_input(input)?;
    let writer_id = input.writer_id.trim().to_string();
    let source_memory_id = input
        .source_memory_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let now_dt = corroboration_now();
    let now = now_dt.to_rfc3339();

    let mut typed_err: Option<CorroborationError> = None;
    let tx_result: anyhow::Result<(
        CorroborationOutcome,
        crate::governance::audit::PendingAuditAnchor,
    )> = crate::storage::in_write_txn(conn, || {
        let row: Option<(String, String, String)> = match conn.query_row(
            "SELECT namespace, metadata, lifecycle_state FROM memories WHERE id = ?1",
            rusqlite::params![&input.memory_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ) {
            Ok(v) => Some(v),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e.into()),
        };

        let Some((namespace, meta_raw, state_raw)) = row else {
            typed_err = Some(CorroborationError::MemoryNotFound);
            anyhow::bail!("corroborate target not found");
        };

        let meta_val: Value = serde_json::from_str(&meta_raw)
            .ok()
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({}));

        // Enforce caller visibility BEFORE lifecycle or corroboration checks
        // so non-readable/private rows return 404 MemoryNotFound with zero
        // existence or lifecycle-state oracle.
        if !caller_can_read_for_corroboration(
            &input.memory_id,
            &namespace,
            &meta_val,
            &writer_id,
            input.operator_endorsed,
        ) {
            typed_err = Some(CorroborationError::MemoryNotFound);
            anyhow::bail!("corroborate target not visible");
        }

        let state = LifecycleState::from_str(&state_raw).unwrap_or(LifecycleState::Open);
        if !lifecycle_allows_corroboration(state) {
            typed_err = Some(CorroborationError::MemoryNotCorroboratable { state });
            anyhow::bail!("corroborate target not corroboratable");
        }

        if let Some(ref src_id) = source_memory_id {
            let src_row: Option<(String, String)> = match conn.query_row(
                "SELECT namespace, metadata FROM memories WHERE id = ?1",
                rusqlite::params![src_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ) {
                Ok(v) => Some(v),
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => return Err(e.into()),
            };
            let Some((src_ns, src_meta_raw)) = src_row else {
                typed_err = Some(CorroborationError::SourceMemoryNotFound);
                anyhow::bail!("corroborate source memory not found");
            };
            let src_meta: Value = serde_json::from_str(&src_meta_raw)
                .ok()
                .filter(Value::is_object)
                .unwrap_or_else(|| json!({}));
            if !caller_can_read_for_corroboration(
                src_id,
                &src_ns,
                &src_meta,
                &writer_id,
                input.operator_endorsed,
            ) {
                typed_err = Some(CorroborationError::SourceMemoryNotFound);
                anyhow::bail!("corroborate source memory not visible");
            }
        }

        let author_id = meta_val
            .get(crate::META_KEY_AGENT_ID)
            .and_then(Value::as_str)
            .map(str::to_string);

        let mut record = CorroborationRecord::from_metadata_or_bootstrap(&meta_val, policy);
        let (previous_status, new_status) = match record.apply(
            author_id.as_deref(),
            &writer_id,
            normalized_model.clone(),
            evidence.clone(),
            source_memory_id.clone(),
            input.operator_endorsed,
            now.clone(),
        ) {
            Ok(pair) => pair,
            Err(err) => {
                typed_err = Some(err);
                anyhow::bail!("corroborate apply refused");
            }
        };

        let record_json = serde_json::to_string(&record)?;
        let updated = conn.execute(
            "UPDATE memories SET \
             metadata = json_set(\
               CASE WHEN json_valid(metadata) AND json_type(metadata) = 'object' \
                    THEN metadata ELSE '{}' END, \
               '$.corroboration', json(?1)\
             ), \
             updated_at = ?2, \
             version = version + 1 \
             WHERE id = ?3",
            rusqlite::params![&record_json, &now, &input.memory_id],
        )?;
        if updated == 0 {
            typed_err = Some(CorroborationError::MemoryNotFound);
            anyhow::bail!("corroborate target vanished");
        }

        if let Some(ref src_id) = source_memory_id {
            conn.execute(
                "INSERT OR IGNORE INTO memory_links \
                 (source_id, target_id, relation, created_at, observed_by, attest_level, valid_from) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    src_id,
                    &input.memory_id,
                    crate::models::MemoryLinkRelation::RelatedTo.as_str(),
                    &now,
                    &writer_id,
                    crate::models::AttestLevel::Unsigned.as_str(),
                    &now,
                ],
            )?;
        }

        let payload = match corroboration_audit_payload(
            &input.memory_id,
            &writer_id,
            previous_status,
            &record,
            normalized_model.as_deref(),
            source_memory_id.as_deref(),
            input.operator_endorsed,
            &now,
        ) {
            Ok(p) => p,
            Err(err) => {
                typed_err = Some(err);
                anyhow::bail!("corroborate audit payload");
            }
        };
        let kind = crate::signed_events::event_types::MEMORY_CORROBORATED;
        let cause = crate::signed_events::compute_cause_hash(
            &writer_id,
            kind,
            &input.memory_id,
            &writer_id,
        );
        let event = crate::signed_events::SignedEvent::with_daemon_signature(
            crate::signed_events::payload_hash(&payload),
            writer_id.clone(),
            kind.to_string(),
            now.clone(),
            Some(&cause),
        );
        let anchor = crate::signed_events::append_signed_event_no_tx(conn, &event)?;

        let outcome = CorroborationOutcome {
            memory_id: input.memory_id.clone(),
            previous_status,
            status: new_status,
            promoted: new_status > previous_status,
            record,
        };
        Ok((outcome, anchor))
    });

    if let Some(err) = typed_err {
        return Err(err);
    }
    let (outcome, anchor) = tx_result.map_err(|e| CorroborationError::Storage(e.to_string()))?;
    anchor.emit_after_commit();
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_wire_roundtrip_exhaustive() {
        let expected = [
            (CorroborationStatus::Asserted, "asserted", false),
            (CorroborationStatus::Corroborated, "corroborated", true),
            (CorroborationStatus::Established, "established", true),
        ];
        for (status, slug, corroborated_or_higher) in expected {
            assert_eq!(status.as_str(), slug);
            assert_eq!(status.to_string(), slug);
            assert_eq!(CorroborationStatus::from_str_opt(slug), Some(status));
            assert_eq!(status.is_corroborated_or_higher(), corroborated_or_higher);
        }
        assert_eq!(CorroborationStatus::from_str_opt("unknown"), None);
        assert_eq!(CorroborationStatus::from_str_opt(""), None);
        assert_eq!(CorroborationStatus::ALL_STATUSES.len(), 3);
    }

    #[test]
    fn model_family_normalization_table() {
        let cases = [
            ("claude-3-5-sonnet", "claude"),
            ("anthropic/claude-opus-4", "claude"),
            ("CLAUDE", "claude"),
            ("gpt-4o", "gpt"),
            ("openai/gpt-5", "gpt"),
            ("o3-mini", "gpt"),
            ("gemini-2.5-pro", "gemini"),
            ("google/gemini-3-flash", "gemini"),
            ("grok-3", "grok"),
            ("xai/grok-beta", "grok"),
            ("meta-llama/llama-3.3-70b", "llama"),
            ("mixtral-8x22b", "mistral"),
            ("codestral-25.01", "mistral"),
            ("gemma-4:e2b", "gemma"),
            ("command-r-plus", "cohere"),
            ("custom-model-v1", "custom"),
        ];
        for (raw, want) in cases {
            assert_eq!(
                normalize_model_family(raw).as_deref(),
                Some(want),
                "input {raw}"
            );
        }
        assert_eq!(parse_model_family(None), Ok(None));
        assert_eq!(parse_model_family(Some("   ")), Ok(None));
        assert!(matches!(
            parse_model_family(Some("bad model!@#")),
            Err(CorroborationError::InvalidInput(_))
        ));
        let oversized = "a".repeat(MAX_MODEL_FAMILY_BYTES + 1);
        assert!(matches!(
            parse_model_family(Some(&oversized)),
            Err(CorroborationError::InvalidInput(_))
        ));
    }

    #[test]
    fn self_corroboration_and_duplicate_writer_rejected() {
        let mut rec = CorroborationRecord::initial(Some("ai:alice"), Some("claude-3.5"), 2, 0.5);
        assert_eq!(rec.status, CorroborationStatus::Asserted);

        // Self-corroboration attempt 1 & 2 both fail; status stays Asserted.
        for _ in 0..2 {
            let err = rec
                .apply(
                    Some("ai:alice"),
                    "ai:alice",
                    Some("gemini".into()),
                    None,
                    None,
                    false,
                    "2026-12-06T00:00:00Z".into(),
                )
                .expect_err("self-corroboration must fail");
            assert_eq!(err, CorroborationError::SelfCorroboration);
            assert_eq!(rec.status, CorroborationStatus::Asserted);
            assert_eq!(rec.distinct_writers, vec!["ai:alice".to_string()]);
        }

        // Bob corroborates once -> accepted; second time -> rejected.
        let (prev, next) = rec
            .apply(
                Some("ai:alice"),
                "ai:bob",
                Some("claude".into()),
                Some("checked".into()),
                None,
                false,
                "2026-12-06T00:01:00Z".into(),
            )
            .expect("bob first corroboration succeeds");
        assert_eq!(prev, CorroborationStatus::Asserted);
        assert_eq!(next, CorroborationStatus::Corroborated);

        let dup = rec
            .apply(
                Some("ai:alice"),
                "ai:bob",
                Some("gemini".into()),
                None,
                None,
                false,
                "2026-12-06T00:02:00Z".into(),
            )
            .expect_err("duplicate writer must fail");
        assert_eq!(dup, CorroborationError::DuplicateCorroboration);
        assert_eq!(rec.distinct_writers.len(), 2);
    }

    #[test]
    fn same_model_family_discount_blocks_monoculture_established() {
        let mut rec = CorroborationRecord::initial(Some("ai:a1"), Some("claude-opus"), 2, 0.5);
        // Same-family corroborator: weight = 1.0 + 0.5 = 1.5, families = [claude] -> Corroborated only.
        let (_, s1) = rec
            .apply(
                Some("ai:a1"),
                "ai:a2",
                Some("claude".into()),
                None,
                None,
                false,
                "2026-12-06T00:01:00Z".into(),
            )
            .expect("a2 corroborates");
        assert_eq!(s1, CorroborationStatus::Corroborated);
        assert!((rec.effective_weight - 1.5).abs() < 1e-6);

        // Even a third same-family writer (weight 2.0) stays Corroborated because distinct_model_families < 2.
        let (_, s2) = rec
            .apply(
                Some("ai:a1"),
                "ai:a3",
                Some("claude".into()),
                None,
                None,
                false,
                "2026-12-06T00:02:00Z".into(),
            )
            .expect("a3 corroborates");
        assert_eq!(s2, CorroborationStatus::Corroborated);
        assert!((rec.effective_weight - 2.0).abs() < 1e-6);
        assert_eq!(rec.distinct_model_families.len(), 1);

        // A distinct model family writer pushes distinct_model_families == 2 and weight 3.0 -> Established!
        let (prev, s3) = rec
            .apply(
                Some("ai:a1"),
                "ai:b1",
                Some("gemini".into()),
                None,
                None,
                false,
                "2026-12-06T00:03:00Z".into(),
            )
            .expect("b1 corroborates");
        assert_eq!(prev, CorroborationStatus::Corroborated);
        assert_eq!(s3, CorroborationStatus::Established);
        assert!((rec.effective_weight - 3.0).abs() < 1e-6);
        assert_eq!(rec.distinct_model_families.len(), 2);
    }

    #[test]
    fn operator_endorsement_promotes_directly_to_established() {
        let mut rec = CorroborationRecord::initial(Some("ai:worker"), Some("claude"), 3, 0.5);
        let (prev, next) = rec
            .apply(
                Some("ai:worker"),
                "ops:admin",
                None,
                Some("verified by operator".into()),
                None,
                true,
                "2026-12-06T00:01:00Z".into(),
            )
            .expect("operator endorsement succeeds");
        assert_eq!(prev, CorroborationStatus::Asserted);
        assert_eq!(next, CorroborationStatus::Established);
        assert!(rec.operator_endorsed);
    }

    #[test]
    fn non_operator_create_caps_clamp_and_operator_bypasses() {
        let policy = ResolvedCorroborationConfig {
            require_corroboration: 2,
            cap_non_operator_writes: true,
            same_model_family_discount: 0.5,
            non_operator_max_confidence: 0.75,
            non_operator_max_priority: 7,
        };
        let now = chrono::Utc::now();

        let mut worker_mem = Memory {
            tier: Tier::Long,
            priority: 10,
            confidence: 1.0,
            confidence_source: ConfidenceSource::CallerProvided,
            metadata: json!({
                "agent_id": "ai:worker",
                "corroboration": { "status": "established", "distinct_writers": ["a", "b"] }
            }),
            ..Memory::default()
        };
        let out = apply_create_corroboration_policy(
            &mut worker_mem,
            "ai:worker",
            false,
            policy,
            Some(crate::SECS_PER_DAY),
            &now,
        );
        assert!(out.confidence_capped);
        assert!(out.priority_capped);
        assert!(out.tier_downgraded);
        assert!(out.corroboration_initialized);
        assert_eq!(worker_mem.tier, Tier::Mid);
        assert_eq!(worker_mem.priority, 7);
        assert!((worker_mem.confidence - 0.75).abs() < 1e-9);
        assert!(worker_mem.expires_at.is_some());
        assert_eq!(
            corroboration_status_from_metadata(&worker_mem.metadata),
            Some(CorroborationStatus::Asserted)
        );

        let mut admin_mem = Memory {
            tier: Tier::Long,
            priority: 10,
            confidence: 1.0,
            confidence_source: ConfidenceSource::CallerProvided,
            metadata: json!({ "agent_id": "ops:admin" }),
            ..Memory::default()
        };
        let admin_out = apply_create_corroboration_policy(
            &mut admin_mem,
            "ops:admin",
            true,
            policy,
            Some(crate::SECS_PER_DAY),
            &now,
        );
        assert_eq!(admin_out, WriteCapOutcome::default());
        assert_eq!(admin_mem.tier, Tier::Long);
        assert_eq!(admin_mem.priority, 10);
        assert!((admin_mem.confidence - 1.0).abs() < 1e-9);
    }

    #[test]
    fn update_caps_block_long_tier_until_corroborated_and_preserve_metadata() {
        let policy = ResolvedCorroborationConfig {
            require_corroboration: 2,
            cap_non_operator_writes: true,
            ..ResolvedCorroborationConfig::default()
        };
        let asserted_meta = json!({
            "corroboration": { "status": "asserted" }
        });
        let mut tier = Some(Tier::Long);
        let mut priority = Some(10);
        let mut confidence = Some(0.99);
        let mut incoming_meta = Some(json!({
            "corroboration": { "status": "established" },
            "note": "updated"
        }));
        let out = apply_update_corroboration_policy(
            Some(&asserted_meta),
            &mut tier,
            &mut priority,
            &mut confidence,
            &mut incoming_meta,
            false,
            policy,
        );
        assert!(out.tier_downgraded);
        assert!(out.priority_capped);
        assert!(out.confidence_capped);
        assert_eq!(tier, Some(Tier::Mid));
        assert_eq!(priority, Some(7));
        assert!((confidence.unwrap() - 0.75).abs() < 1e-9);
        assert_eq!(
            corroboration_status_from_metadata(incoming_meta.as_ref().unwrap()),
            Some(CorroborationStatus::Asserted)
        );

        // Once corroborated, tier=Long is allowed on update!
        let corroborated_meta = json!({
            "corroboration": { "status": "corroborated" }
        });
        let mut tier2 = Some(Tier::Long);
        let mut prio2 = Some(5);
        let mut conf2 = Some(0.5);
        let mut meta2 = None;
        let out2 = apply_update_corroboration_policy(
            Some(&corroborated_meta),
            &mut tier2,
            &mut prio2,
            &mut conf2,
            &mut meta2,
            false,
            policy,
        );
        assert!(!out2.tier_downgraded);
        assert_eq!(tier2, Some(Tier::Long));
    }

    #[test]
    fn large_model_family_input_rejected_in_linear_time() {
        let huge = "a".repeat(200_000);
        let start = std::time::Instant::now();
        let err = parse_model_family(Some(&huge)).expect_err("oversized must fail");
        assert!(matches!(err, CorroborationError::InvalidInput(_)));
        assert!(
            start.elapsed() < std::time::Duration::from_millis(50),
            "rejection must be O(1) on length check"
        );
    }
}
