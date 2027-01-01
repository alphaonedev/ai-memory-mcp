// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic corroboration, calibration, and recall-observation DTOs
//! (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies; re-exported from
//! `crate::corroboration`, `crate::confidence::calibrate`, and
//! `crate::observations` so existing callers compile unchanged during Phase 3A.

use std::fmt;

use chrono::SubsecRound as _;
use serde::{Deserialize, Serialize};

use crate::models::LifecycleState;

// ---- Corroboration ---------------------------------------------------------

pub use crate::models::config_section_types::CORROBORATION_METADATA_KEY;

/// Optional metadata key storing the writer's model family at create time.
pub const MODEL_FAMILY_METADATA_KEY: &str = "model_family";

/// Tracing target for corroboration storage and handler diagnostics.
pub const CORROBORATION_TRACE_TARGET: &str = "ai_memory::corroboration";

/// Canonical JSON envelope key for the pre-corroboration status.
pub const FIELD_PREVIOUS_STATUS: &str = "previous_status";

/// Minimum number of distinct model families required for automatic promotion
/// to [`CorroborationStatus::Established`] without operator endorsement.
pub const MIN_DISTINCT_MODEL_FAMILIES_FOR_ESTABLISHED: usize = 2;

/// Full weight contributed by an author or a distinct-model-family corroborator.
pub const FULL_CORROBORATION_WEIGHT: f64 = 1.0;

/// Hard cap on stored corroboration audit entries per memory.
pub const MAX_CORROBORATION_ENTRIES: usize = 256;

/// Hard cap (in UTF-8 bytes) on caller-supplied corroboration `evidence`.
pub const MAX_EVIDENCE_BYTES: usize = 4_096;

/// Hard cap (in UTF-8 bytes) on caller-supplied `model_family`.
pub const MAX_MODEL_FAMILY_BYTES: usize = 64;

/// Closed-vocabulary error codes shared across HTTP and MCP surfaces.
pub mod corroboration_error_codes {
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
    Asserted,
    Corroborated,
    Established,
}

impl CorroborationStatus {
    /// Exhaustive declaration-order slice for table tests.
    pub const ALL_STATUSES: [Self; 3] = [Self::Asserted, Self::Corroborated, Self::Established];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Asserted => "asserted",
            Self::Corroborated => "corroborated",
            Self::Established => "established",
        }
    }

    #[must_use]
    pub fn from_str_opt(raw: &str) -> Option<Self> {
        match raw {
            "asserted" => Some(Self::Asserted),
            "corroborated" => Some(Self::Corroborated),
            "established" => Some(Self::Established),
            _ => None,
        }
    }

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

/// One append-only corroboration attestation entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorroborationEntry {
    pub writer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_family: Option<String>,
    pub weight: f64,
    #[serde(default)]
    pub operator_endorsed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_memory_id: Option<String>,
    /// #10830 (`STD2-NHI-P0-1`) — SHA-256 hex digest of the writer's bound
    /// Ed25519 public key at corroboration time, persisted so key-rotation or
    /// multi-alias Sybils sharing a key remain blocked across rotations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_pubkey_sha256: Option<String>,
    /// #10840 — canonical source URI cited by this corroboration (when any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_uri: Option<String>,
    /// #10840 — canonical SHA-256 citation/source digest used to deduplicate
    /// shared-source echo chambers across independent bots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_citation_digest: Option<String>,
    /// #10840 — `true` when every source URI/citation cited by this writer was
    /// already cited by the author or a prior corroborator (zero weight added).
    #[serde(default)]
    pub duplicate_source: bool,
    pub corroborated_at: String,
}

/// Backward-compatible corroboration record persisted under `metadata.corroboration`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorroborationRecord {
    pub status: CorroborationStatus,
    #[serde(default)]
    pub distinct_writers: Vec<String>,
    #[serde(default)]
    pub distinct_model_families: Vec<String>,
    pub required_corroboration: usize,
    pub effective_weight: f64,
    pub same_model_family_discount: f64,
    #[serde(default)]
    pub operator_endorsed: bool,
    #[serde(default)]
    pub corroborations: Vec<CorroborationEntry>,
    /// #10830 (`STD2-NHI-P0-1`) — SHA-256 hex digest binding this corroboration
    /// record to `(title, content, valid_from, valid_until)` so bait-and-switch
    /// updates invalidate prior corroborations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
    /// #10830 (`STD2-NHI-P0-1`) — memory row version associated with this
    /// corroboration record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_version: Option<i64>,
    /// #10840 — canonical source/citation digests already credited toward this
    /// memory's corroboration weight (author + corroborators).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub distinct_source_digests: Vec<String>,
    /// #10840 — count of corroborations observed that cited an already-seen
    /// canonical source URI / citation digest (contributed 0.0 weight).
    #[serde(default)]
    pub duplicate_source_corroborations: usize,
}

/// Typed input to the corroboration state machine and storage funnels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorroborateInput {
    pub memory_id: String,
    pub writer_id: String,
    pub model_family: Option<String>,
    pub evidence: Option<String>,
    pub source_memory_id: Option<String>,
    pub operator_endorsed: bool,
}

/// Result returned after a successful corroboration commit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorroborationOutcome {
    pub memory_id: String,
    pub previous_status: CorroborationStatus,
    pub status: CorroborationStatus,
    pub promoted: bool,
    pub record: CorroborationRecord,
}

/// Typed, closed-vocabulary refusal for corroboration operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorroborationError {
    SelfCorroboration,
    DuplicateCorroboration,
    InvalidInput(String),
    MemoryNotFound,
    SourceMemoryNotFound,
    MemoryNotCorroboratable { state: LifecycleState },
    LimitReached,
    RecordStopped { reason: String },
    Storage(String),
}

impl CorroborationError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::SelfCorroboration => corroboration_error_codes::SELF_CORROBORATION,
            Self::DuplicateCorroboration => corroboration_error_codes::DUPLICATE_CORROBORATION,
            Self::InvalidInput(_) => corroboration_error_codes::INVALID_INPUT,
            Self::MemoryNotFound => corroboration_error_codes::MEMORY_NOT_FOUND,
            Self::SourceMemoryNotFound => corroboration_error_codes::SOURCE_MEMORY_NOT_FOUND,
            Self::MemoryNotCorroboratable { .. } => {
                corroboration_error_codes::MEMORY_NOT_CORROBORATABLE
            }
            Self::LimitReached => corroboration_error_codes::CORROBORATION_LIMIT_REACHED,
            Self::RecordStopped { .. } => corroboration_error_codes::RECORD_STOPPED,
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

/// Current UTC instant truncated to microsecond precision.
#[must_use]
pub fn corroboration_now() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now().trunc_subsecs(6)
}

/// Whether `state` is eligible for corroboration.
#[must_use]
pub fn lifecycle_allows_corroboration(state: LifecycleState) -> bool {
    state.is_recall_visible()
}

// ---- Confidence calibration ------------------------------------------------

/// Default sweep window (days).
pub const DEFAULT_CALIBRATION_WINDOW_DAYS: i64 = 30;

/// Refusal emitted when a calibration sweep has no resolvable caller identity (#3507).
pub const CALLER_REQUIRED_REFUSAL: &str = "memory_calibrate_confidence requires a resolvable caller identity: the report is a \
     caller-scoped aggregate (#3507), so it is refused rather than computed over rows the \
     caller may not read. Set AI_MEMORY_AGENT_ID (MCP/CLI), send X-Agent-Id (HTTP), or call \
     as a configured admin";

/// Whose rows a calibration sweep may aggregate (#3507).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalibrationAudience(Audience);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Audience {
    Admin,
    Caller(String),
}

impl CalibrationAudience {
    /// Global sweep for an authenticated admin caller.
    #[must_use]
    pub fn admin() -> Self {
        Self(Audience::Admin)
    }

    /// Caller-scoped sweep for `caller`.
    ///
    /// # Errors
    ///
    /// Refuses empty, shape-invalid, or synthetic `anonymous:` sentinels.
    pub fn for_caller(caller: &str) -> Result<Self, String> {
        let trimmed = caller.trim();
        if trimmed.is_empty()
            || trimmed == crate::identity::sentinels::ANONYMOUS_INVALID
            || trimmed.starts_with(crate::identity::sentinels::ANONYMOUS_REQ_PREFIX)
        {
            return Err(CALLER_REQUIRED_REFUSAL.to_string());
        }
        crate::validate::validate_agent_id_shape(trimmed)
            .map_err(|_| CALLER_REQUIRED_REFUSAL.to_string())?;
        Ok(Self(Audience::Caller(trimmed.to_string())))
    }

    #[must_use]
    pub fn is_admin(&self) -> bool {
        matches!(self.0, Audience::Admin)
    }

    #[must_use]
    pub fn caller(&self) -> Option<&str> {
        match &self.0 {
            Audience::Admin => None,
            Audience::Caller(caller) => Some(caller.as_str()),
        }
    }
}

/// One per-(namespace, source) row in the calibration report.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PerSourceBaseline {
    pub namespace: String,
    pub source: String,
    pub count: u64,
    pub median: f64,
    pub mean: f64,
    pub buckets: [u64; 10],
    pub consumption_utility: Option<f64>,
    pub consume_access_divergence: Option<ConsumeAccessDivergence>,
}

/// Measured divergence between recall consume rate and `access_count` (#1707).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ConsumeAccessDivergence {
    pub consumed_count: u64,
    pub unconsumed_count: u64,
    pub mean_access_consumed: Option<f64>,
    pub mean_access_unconsumed: Option<f64>,
}

/// Top-level calibration report emitted by the sweep.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CalibrationReport {
    pub window_days: i64,
    pub total_observations: u64,
    pub baselines: Vec<PerSourceBaseline>,
}

// ---- Recall observations ---------------------------------------------------

/// One persisted recall-observation ledger row.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Observation {
    pub recall_id: String,
    pub memory_id: String,
    pub retriever: String,
    pub rank: i64,
    pub score: f64,
    pub consumed: bool,
    pub observed_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumed_by_memory_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub folded: bool,
}

/// Whose recall-observation rows a ledger read may return (#9366).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationScope<'a> {
    All,
    Agent(&'a str),
}

impl<'a> ObservationScope<'a> {
    #[must_use]
    pub fn for_authority(authority: &'a crate::identity::authority::Authority) -> Self {
        if authority.is_admin() || authority.read_caller().is_none() {
            Self::All
        } else {
            Self::Agent(authority.principal())
        }
    }

    /// The `agent_id` the read is filtered on (`None` = every row).
    #[must_use]
    pub fn agent_filter(self) -> Option<&'a str> {
        match self {
            Self::All => None,
            Self::Agent(agent) => Some(agent),
        }
    }
}

// ---- Corroboration config DTO & pure helpers -------------------------------

/// Env override for `[corroboration].require_corroboration` (default `0`).
pub const ENV_REQUIRE_CORROBORATION: &str = "AI_MEMORY_REQUIRE_CORROBORATION";
/// Env override for `[corroboration].cap_non_operator_writes` (default `false`).
pub const ENV_CAP_NON_OPERATOR_WRITES: &str = "AI_MEMORY_CAP_NON_OPERATOR_WRITES";
/// Env override for `[corroboration].same_model_family_discount` (default `0.5`).
pub const ENV_SAME_MODEL_FAMILY_DISCOUNT: &str = "AI_MEMORY_CORROBORATION_SAME_MODEL_DISCOUNT";
/// Env override for `[corroboration].non_operator_max_confidence` (default `0.75`).
pub const ENV_NON_OPERATOR_MAX_CONFIDENCE: &str = "AI_MEMORY_NON_OPERATOR_MAX_CONFIDENCE";
/// Env override for `[corroboration].non_operator_max_priority` (default `7`).
pub const ENV_NON_OPERATOR_MAX_PRIORITY: &str = "AI_MEMORY_NON_OPERATOR_MAX_PRIORITY";
/// Compiled default for `require_corroboration` (`0` = disabled).
pub const DEFAULT_REQUIRE_CORROBORATION: usize = 0;
/// Minimum threshold used when corroboration progression is active.
pub const MIN_ACTIVE_CORROBORATION_THRESHOLD: usize = 2;
/// Upper bound on `require_corroboration` to prevent unbounded state growth.
pub const MAX_REQUIRE_CORROBORATION: usize = 64;
/// Compiled default for `cap_non_operator_writes` (`false`).
pub const DEFAULT_CAP_NON_OPERATOR_WRITES: bool = false;
/// Compiled default for `same_model_family_discount` (`0.5`).
pub const DEFAULT_SAME_MODEL_FAMILY_DISCOUNT: f64 = 0.5;
/// Minimum allowed same-model-family discount (strictly positive or zero).
pub const MIN_SAME_MODEL_FAMILY_DISCOUNT: f64 = 0.0;
/// Maximum allowed same-model-family discount (`1.0` = no discount).
pub const MAX_SAME_MODEL_FAMILY_DISCOUNT: f64 = 1.0;
/// Compiled default for `non_operator_max_confidence` (`0.75`).
pub const DEFAULT_NON_OPERATOR_MAX_CONFIDENCE: f64 = 0.75;
/// Compiled default for `non_operator_max_priority` (`7`).
pub const DEFAULT_NON_OPERATOR_MAX_PRIORITY: i32 = 7;
/// Minimum valid memory priority.
pub const MIN_PRIORITY: i32 = 1;
/// Maximum valid memory priority.
pub const MAX_PRIORITY: i32 = 10;

/// Process-wide TOML seed updated at daemon / MCP boot. Env vars always win
/// over this seed when resolved via [`active_corroboration_config`].
static BOOT_CONFIG: std::sync::LazyLock<
    std::sync::RwLock<crate::models::config_section_types::CorroborationConfig>,
> = std::sync::LazyLock::new(|| {
    std::sync::RwLock::new(crate::models::config_section_types::CorroborationConfig::default())
});

/// Seed the process-wide `[corroboration]` TOML configuration at boot.
pub fn set_boot_corroboration_config(
    cfg: Option<&crate::models::config_section_types::CorroborationConfig>,
) {
    let next = cfg.cloned().unwrap_or_default();
    match BOOT_CONFIG.write() {
        Ok(mut guard) => *guard = next,
        Err(poisoned) => *poisoned.into_inner() = next,
    }
}

/// Read a snapshot of the boot-seeded `[corroboration]` TOML config.
#[must_use]
pub fn boot_corroboration_config() -> crate::models::config_section_types::CorroborationConfig {
    match BOOT_CONFIG.read() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

/// Resolve `[corroboration]` policy using `env > file > compiled defaults`.
#[must_use]
pub fn resolve_corroboration_config(
    file_cfg: Option<&crate::models::config_section_types::CorroborationConfig>,
) -> ResolvedCorroborationConfig {
    let require_corroboration = parse_usize_env(std::env::var(ENV_REQUIRE_CORROBORATION).ok())
        .or_else(|| file_cfg.and_then(|c| c.require_corroboration))
        .unwrap_or(DEFAULT_REQUIRE_CORROBORATION)
        .min(MAX_REQUIRE_CORROBORATION);

    let cap_non_operator_writes = parse_bool_env(std::env::var(ENV_CAP_NON_OPERATOR_WRITES).ok())
        .or_else(|| file_cfg.and_then(|c| c.cap_non_operator_writes))
        .unwrap_or(DEFAULT_CAP_NON_OPERATOR_WRITES);

    let same_model_family_discount = parse_f64_in_range_env(
        std::env::var(ENV_SAME_MODEL_FAMILY_DISCOUNT).ok(),
        MIN_SAME_MODEL_FAMILY_DISCOUNT,
        MAX_SAME_MODEL_FAMILY_DISCOUNT,
    )
    .or_else(|| {
        file_cfg
            .and_then(|c| c.same_model_family_discount)
            .filter(|v| {
                v.is_finite()
                    && *v >= MIN_SAME_MODEL_FAMILY_DISCOUNT
                    && *v <= MAX_SAME_MODEL_FAMILY_DISCOUNT
            })
    })
    .unwrap_or(DEFAULT_SAME_MODEL_FAMILY_DISCOUNT);

    let non_operator_max_confidence = parse_f64_in_range_env(
        std::env::var(ENV_NON_OPERATOR_MAX_CONFIDENCE).ok(),
        0.0,
        1.0,
    )
    .or_else(|| {
        file_cfg
            .and_then(|c| c.non_operator_max_confidence)
            .filter(|v| v.is_finite() && *v >= 0.0 && *v <= 1.0)
    })
    .unwrap_or(DEFAULT_NON_OPERATOR_MAX_CONFIDENCE);

    let non_operator_max_priority = parse_i32_in_range_env(
        std::env::var(ENV_NON_OPERATOR_MAX_PRIORITY).ok(),
        MIN_PRIORITY,
        MAX_PRIORITY,
    )
    .or_else(|| {
        file_cfg
            .and_then(|c| c.non_operator_max_priority)
            .filter(|v| *v >= MIN_PRIORITY && *v <= MAX_PRIORITY)
    })
    .unwrap_or(DEFAULT_NON_OPERATOR_MAX_PRIORITY);

    ResolvedCorroborationConfig {
        require_corroboration,
        cap_non_operator_writes,
        same_model_family_discount,
        non_operator_max_confidence,
        non_operator_max_priority,
    }
}

/// Resolve the currently active `[corroboration]` policy (env > boot-seeded
/// TOML > compiled defaults). Shared across SQLite and PostgreSQL backends.
#[must_use]
pub fn active_corroboration_config() -> ResolvedCorroborationConfig {
    let seeded = boot_corroboration_config();
    resolve_corroboration_config(Some(&seeded))
}

fn parse_usize_env(raw: Option<String>) -> Option<usize> {
    let raw = raw?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed.parse::<usize>().ok()
}

fn parse_bool_env(raw: Option<String>) -> Option<bool> {
    let raw = raw?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if ai_memory_security::security_profile::is_truthy(trimmed) {
        Some(true)
    } else if ai_memory_security::security_profile::is_falsy(trimmed) {
        Some(false)
    } else {
        None
    }
}

fn parse_f64_in_range_env(raw: Option<String>, min: f64, max: f64) -> Option<f64> {
    let raw = raw?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= min && *v <= max)
}

fn parse_i32_in_range_env(raw: Option<String>, min: i32, max: i32) -> Option<i32> {
    let raw = raw?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed
        .parse::<i32>()
        .ok()
        .filter(|v| *v >= min && *v <= max)
}

/// Fully resolved corroboration policy (env > TOML > compiled defaults).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ResolvedCorroborationConfig {
    /// Configured corroboration threshold (`0` = disabled; `>= 2` = enforced).
    pub require_corroboration: usize,
    /// Whether non-operator write caps are active.
    pub cap_non_operator_writes: bool,
    /// Weight multiplier for same-model-family corroboration in `[0.0, 1.0]`.
    pub same_model_family_discount: f64,
    /// Maximum confidence for non-operator writes in `[0.0, 1.0]`.
    pub non_operator_max_confidence: f64,
    /// Maximum priority for non-operator writes in `1..=10`.
    pub non_operator_max_priority: i32,
}

impl ResolvedCorroborationConfig {
    /// Returns `true` when multi-writer corroboration gating is active
    /// (`require_corroboration >= 2`).
    #[must_use]
    pub const fn corroboration_gate_enabled(&self) -> bool {
        self.require_corroboration >= MIN_ACTIVE_CORROBORATION_THRESHOLD
    }

    /// Returns the effective threshold for an explicit corroboration call
    /// (always at least [`MIN_ACTIVE_CORROBORATION_THRESHOLD`]).
    #[must_use]
    pub fn effective_threshold(&self) -> usize {
        self.require_corroboration.clamp(
            MIN_ACTIVE_CORROBORATION_THRESHOLD,
            MAX_REQUIRE_CORROBORATION,
        )
    }
}

impl Default for ResolvedCorroborationConfig {
    fn default() -> Self {
        Self {
            require_corroboration: DEFAULT_REQUIRE_CORROBORATION,
            cap_non_operator_writes: DEFAULT_CAP_NON_OPERATOR_WRITES,
            same_model_family_discount: DEFAULT_SAME_MODEL_FAMILY_DISCOUNT,
            non_operator_max_confidence: DEFAULT_NON_OPERATOR_MAX_CONFIDENCE,
            non_operator_max_priority: DEFAULT_NON_OPERATOR_MAX_PRIORITY,
        }
    }
}

/// Normalize and validate an optional `model_family` token.
///
/// # Errors
///
/// [`CorroborationError::InvalidInput`] on oversize or illegal characters.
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
    Ok(Some(crate::identity::model_family::canonical_model_family(
        trimmed,
    )))
}

/// Validate a [`CorroborateInput`] before acquiring any database transaction.
///
/// # Errors
///
/// [`CorroborationError::InvalidInput`] on malformed IDs, anonymous callers,
/// oversized evidence, self-referencing source, or invalid `model_family`.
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
            // STD2-P1-6 (#10830) — screen caller-supplied corroboration
            // evidence across both SQLite and PostgreSQL funnels (refuse under
            // Refuse mode, redact in place under Redact mode).
            let mut screened = ev.to_string();
            crate::validate::screen::screen_text_field_for_caller(&mut screened)
                .map_err(|r| CorroborationError::InvalidInput(r.to_string()))?;
            Some(screened)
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

/// Canonical JSON pre-image hashed into the `memory.corroborated` audit event.
///
/// # Errors
///
/// Propagates serialization failures rather than committing a wrong hash.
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
    let canonical = serde_json::json!({
        "action": crate::signed_events::event_types::MEMORY_CORROBORATED,
        "memory_id": memory_id,
        "writer_id": writer_id,
        (FIELD_PREVIOUS_STATUS): previous_status.as_str(),
        "status": record.status.as_str(),
        "distinct_writers": record.distinct_writers.len(),
        "distinct_model_families": record.distinct_model_families.len(),
        (crate::models::field_names::REQUIRED_CORROBORATION): record.required_corroboration,
        "effective_weight": record.effective_weight,
        (MODEL_FAMILY_METADATA_KEY): model_family,
        "source_memory_id": source_memory_id,
        "operator_endorsed": operator_endorsed,
        "timestamp": timestamp,
    });
    serde_json::to_vec(&canonical).map_err(|e| CorroborationError::Storage(e.to_string()))
}

/// Enforce fail-closed caller read visibility for a corroboration target or
/// `source_memory_id` via `crate::visibility::is_readable_on_query`.
pub fn caller_can_read_for_corroboration(
    id: &str,
    namespace: &str,
    metadata: &serde_json::Value,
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

/// Returns `true` when `AI_MEMORY_CONFIDENCE_DECAY` is set to `"1"`.
#[must_use]
pub fn decay_enabled() -> bool {
    use crate::models::vocab::ENV_DECAY;
    std::env::var(ENV_DECAY).is_ok_and(|v| v == "1")
}

/// n15 — process-global per-namespace confidence-decay half-life
/// overrides (days), seeded once at boot from
/// `[curator.confidence_decay_half_life_days]`.
static NAMESPACE_HALF_LIFE: std::sync::OnceLock<std::collections::HashMap<String, f64>> =
    std::sync::OnceLock::new();

/// n15 — seed the per-namespace half-life overrides once at boot.
/// First-writer-wins (`OnceLock`); a re-seed is silently ignored.
pub fn set_namespace_half_life_overrides(overrides: std::collections::HashMap<String, f64>) {
    let _ = NAMESPACE_HALF_LIFE.set(overrides);
}

/// n15 — borrow the boot-seeded per-namespace half-life overrides when
/// any were configured (and non-empty).
#[must_use]
pub fn namespace_half_life_overrides() -> Option<&'static std::collections::HashMap<String, f64>> {
    NAMESPACE_HALF_LIFE.get().filter(|m| !m.is_empty())
}

/// n15 — resolve the half-life (days) for `namespace`: the boot-seeded
/// override when present + finite + `> 0`, else
/// [`crate::models::vocab::DEFAULT_HALF_LIFE_DAYS`].
#[must_use]
pub fn half_life_for_namespace(namespace: &str) -> f64 {
    NAMESPACE_HALF_LIFE
        .get()
        .and_then(|m| m.get(namespace))
        .copied()
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(crate::models::vocab::DEFAULT_HALF_LIFE_DAYS)
}

// ---------------------------------------------------------------------------
// Corroboration scoring & error conversions (#10749 Wave 3 orphan-impl move)
// ---------------------------------------------------------------------------

use serde_json::Value;

const SCORE_DISPLAY_ROUND_FACTOR: f64 = 1000.0;

/// Tolerance used when comparing floating-point corroboration weights against
/// integer thresholds (never `==`-compare floats, per PERF-25).
const WEIGHT_EPSILON: f64 = 1e-9;

/// Best-effort normalization for already-persisted `metadata.model_family`
/// values (malformed or oversized metadata values yield `None` rather than
/// failing unrelated reads).
#[must_use]
pub fn normalize_model_family(raw: &str) -> Option<String> {
    parse_model_family(Some(raw)).ok().flatten()
}

pub use crate::models::crdt_merge::corroboration_content_sha256;

/// #10840 — canonicalize a source URI / citation reference so trivial variants
/// (uppercase scheme/host, default `:80`/`:443`, trailing `/`, `#fragment`,
/// `utm_*` tracking params, trailing punctuation) hash to the same digest.
#[must_use]
pub fn canonicalize_source_uri(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches(['<', '(', '[', '"', '\''])
        .trim_end_matches(['.', ',', ')', ']', '>', ';', '"', '\'']);
    if trimmed.is_empty() {
        return None;
    }
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let (scheme_raw, rest) = without_frag.split_once(':')?;
    let scheme = scheme_raw.trim().to_ascii_lowercase();
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    if matches!(scheme.as_str(), "http" | "https")
        && let Some(after_slashes) = rest.strip_prefix("//")
    {
        let (authority_raw, path_and_query) = match after_slashes.find(['/', '?']) {
            Some(idx) => (&after_slashes[..idx], &after_slashes[idx..]),
            None => (after_slashes, ""),
        };
        let authority_lower = authority_raw.to_ascii_lowercase();
        let authority = if scheme == "https" {
            authority_lower
                .strip_suffix(":443")
                .unwrap_or(&authority_lower)
        } else {
            authority_lower
                .strip_suffix(":80")
                .unwrap_or(&authority_lower)
        };
        if authority.is_empty() {
            return None;
        }
        let (path_raw, query_opt) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        let path_trimmed = path_raw.trim_end_matches('/');
        let path = if path_trimmed.is_empty() {
            ""
        } else {
            path_trimmed
        };
        let filtered_query: Option<String> = query_opt.and_then(|q| {
            let mut pairs: Vec<&str> = q
                .split('&')
                .filter(|kv| {
                    let key = kv.split('=').next().unwrap_or("").to_ascii_lowercase();
                    !key.is_empty()
                        && !key.starts_with("utm_")
                        && !matches!(key.as_str(), "fbclid" | "gclid" | "mc_cid" | "mc_eid")
                })
                .collect();
            if pairs.is_empty() {
                None
            } else {
                pairs.sort_unstable();
                Some(pairs.join("&"))
            }
        });
        return Some(match filtered_query {
            Some(q) => format!("{scheme}://{authority}{path}?{q}"),
            None => format!("{scheme}://{authority}{path}"),
        });
    }
    let norm_rest = rest.trim().trim_end_matches('/');
    if norm_rest.is_empty() {
        return None;
    }
    Some(format!("{scheme}:{norm_rest}"))
}

/// #10840 — deterministic SHA-256 digest of a canonical source URI or citation.
#[must_use]
pub fn source_citation_digest(canonical_uri: &str) -> String {
    use sha2::{Digest as _, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"ai-memory/corroboration-source/v1\0");
    hasher.update(canonical_uri.as_bytes());
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// #10840 — extract canonical source URI and deduplicated citation digests from
/// an optional explicit `source_uri`, optional JSON `citations` array
/// (`[{uri, hash}]`), and optional free-text `evidence` string containing URLs.
#[must_use]
pub fn extract_source_digests(
    explicit_source_uri: Option<&str>,
    citations: Option<&[Value]>,
    evidence: Option<&str>,
) -> (Option<String>, Vec<String>) {
    fn push_digest(digests: &mut Vec<String>, d: String) {
        if !d.is_empty() && !digests.iter().any(|existing| existing == &d) {
            digests.push(d);
        }
    }
    fn push_uri(primary_uri: &mut Option<String>, digests: &mut Vec<String>, raw: &str) {
        if let Some(canon) = canonicalize_source_uri(raw) {
            if primary_uri.is_none() {
                *primary_uri = Some(canon.clone());
            }
            push_digest(digests, source_citation_digest(&canon));
        }
    }

    let mut primary_uri: Option<String> = None;
    let mut digests: Vec<String> = Vec::new();

    if let Some(uri) = explicit_source_uri {
        push_uri(&mut primary_uri, &mut digests, uri);
    }
    if let Some(cits) = citations {
        for item in cits {
            if let Some(uri) = item.get("uri").and_then(Value::as_str) {
                push_uri(&mut primary_uri, &mut digests, uri);
            }
            if let Some(hash) = item
                .get("hash")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                push_digest(
                    &mut digests,
                    format!("citation_hash:{}", hash.to_ascii_lowercase()),
                );
            }
        }
    }
    if let Some(ev) = evidence {
        for token in ev.split_whitespace() {
            let clean = token.trim_start_matches(['<', '(', '[', '"', '\'']);
            let lower = clean.to_ascii_lowercase();
            if lower.starts_with("http://")
                || lower.starts_with("https://")
                || lower.starts_with("uri:")
                || lower.starts_with("doc:")
                || lower.starts_with("doi:")
                || lower.starts_with("arxiv:")
            {
                push_uri(&mut primary_uri, &mut digests, clean);
            }
        }
    }
    (primary_uri, digests)
}

/// #10840 — source-URI/citation deduplication inputs passed into
/// [`CorroborationRecord::apply_with_sources`].
#[derive(Debug, Default, Clone)]
pub struct CorroborationSourceContext {
    /// Canonical primary source URI cited by the corroborator (when any).
    pub source_uri: Option<String>,
    /// Canonical source/citation digests cited by the corroborator.
    pub source_digests: Vec<String>,
}

/// Merge an optional explicit `source_uri` parameter into `evidence` so MCP and
/// HTTP callers passing `source_uri` directly participate in source-URI
/// deduplication without altering the SAL [`CorroborateInput`] wire signature.
#[must_use]
pub fn merge_source_uri_into_evidence(
    evidence: Option<String>,
    source_uri: Option<&str>,
) -> Option<String> {
    let Some(uri) = source_uri.map(str::trim).filter(|s| !s.is_empty()) else {
        return evidence;
    };
    match evidence {
        Some(ev) if !ev.trim().is_empty() => {
            if ev.contains(uri) {
                Some(ev)
            } else {
                Some(format!("{ev} {uri}"))
            }
        }
        _ => Some(uri.to_string()),
    }
}

/// Deterministic SHA-256 hex digest of a canonical base64 Ed25519 public key
/// for Sybil / key-reuse corroboration checks (`#10830` `STD2-NHI-P0-1`).
#[must_use]
pub fn pubkey_b64_sha256(pubkey_b64: &str) -> String {
    use sha2::{Digest as _, Sha256};

    let trimmed = pubkey_b64.trim();
    let mut hasher = Sha256::new();
    hasher.update(trimmed.as_bytes());
    hex::encode(hasher.finalize())
}

/// Inspect a full [`crate::models::Memory`] and return its validated
/// [`CorroborationStatus`], returning `Some(CorroborationStatus::Asserted)` if
/// the stored `content_sha256` does not match `(title, content, valid_from,
/// valid_until)` (`#10830` `STD2-NHI-P0-1`).
#[must_use]
pub fn corroboration_status_for_memory(mem: &crate::models::Memory) -> Option<CorroborationStatus> {
    let corrob = mem.metadata.get(CORROBORATION_METADATA_KEY)?;
    let status = corrob
        .get("status")
        .and_then(Value::as_str)
        .and_then(CorroborationStatus::from_str_opt)?;
    if let Some(stored_sha) = corrob
        .get(crate::models::field_names::CONTENT_SHA256)
        .and_then(Value::as_str)
    {
        let current_sha = corroboration_content_sha256(
            &mem.title,
            &mem.content,
            mem.valid_from.as_deref(),
            mem.valid_until.as_deref(),
        );
        if stored_sha != current_sha {
            return Some(CorroborationStatus::Asserted);
        }
    }
    Some(status)
}

/// Preserve the authoritative stored `metadata.corroboration` across a
/// non-substantive caller update while holding the storage write lock.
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

/// Resolved Ed25519 public-key SHA-256 hashes for anti-Sybil corroboration
/// enforcement (`#10830` `STD2-NHI-P0-1`).
#[derive(Debug, Default, Clone, Copy)]
pub struct CorroborationKeyBindings<'a> {
    pub writer_pubkeys: &'a [String],
    pub author_pubkeys: &'a [String],
    pub prior_writer_pubkeys: &'a [String],
}

fn any_pubkey_hash_matches(lhs: &[String], rhs: &[String]) -> bool {
    lhs.iter().any(|l| {
        let l = l.trim();
        !l.is_empty() && rhs.iter().any(|r| r.trim().eq_ignore_ascii_case(l))
    })
}

/// Collect every provenance author identity recorded in `metadata`
/// (`agent_id`, `imported_from_agent_id`, `consolidated_from_agents`,
/// `shared_from_agent_id`, `atomised_from_agent_id`, `promoted_from_agent_id`)
/// so self-corroboration is refused across imports, consolidations, and clones.
#[must_use]
pub fn collect_corroboration_author_identities(metadata: &Value) -> Vec<String> {
    use crate::models::field_names as f;

    let mut out = Vec::new();
    let mut push_unique = |raw: &str| {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !out.iter().any(|w: &String| w.eq_ignore_ascii_case(trimmed)) {
            out.push(trimmed.to_string());
        }
    };

    for key in [
        crate::META_KEY_AGENT_ID,
        f::IMPORTED_FROM_AGENT_ID,
        f::SHARED_FROM_AGENT_ID,
        f::ATOMISED_FROM_AGENT_ID,
        f::PROMOTED_FROM_AGENT_ID,
    ] {
        if let Some(s) = metadata.get(key).and_then(Value::as_str) {
            push_unique(s);
        }
    }
    if let Some(authors) = metadata
        .get(crate::META_KEY_CONSOLIDATED_FROM_AGENTS)
        .and_then(Value::as_array)
    {
        for item in authors {
            if let Some(s) = item.as_str() {
                push_unique(s);
            }
        }
    }
    out
}

fn agent_id_matches_any(candidate: &str, list: &[String]) -> bool {
    let trimmed = candidate.trim();
    !trimmed.is_empty() && list.iter().any(|w| w.trim().eq_ignore_ascii_case(trimmed))
}

/// Reset `metadata.corroboration` to a fresh `Asserted` record bound to
/// `new_content_sha256` whenever a memory's `title`, `content`, or validity
/// bounds (`valid_until`) are mutated (`#10830` `STD2-NHI-P0-1`).
///
/// Returns `true` when `target_metadata` was updated with a reset record or
/// stripped of a forged corroboration object.
pub fn reset_corroboration_metadata_for_mutation(
    existing_metadata: &Value,
    target_metadata: &mut Value,
    policy: ResolvedCorroborationConfig,
    new_content_sha256: String,
    new_version: Option<i64>,
) -> bool {
    let had_existing = existing_metadata.get(CORROBORATION_METADATA_KEY).is_some();
    let had_incoming = target_metadata.get(CORROBORATION_METADATA_KEY).is_some();
    if !had_existing && !had_incoming && !policy.corroboration_gate_enabled() {
        return false;
    }

    if !target_metadata.is_object() {
        *target_metadata = serde_json::json!({});
    }
    let Some(obj) = target_metadata.as_object_mut() else {
        return false;
    };

    if !had_existing && !policy.corroboration_gate_enabled() {
        return obj.remove(CORROBORATION_METADATA_KEY).is_some();
    }

    let author = existing_metadata
        .get(crate::META_KEY_AGENT_ID)
        .and_then(Value::as_str)
        .or_else(|| obj.get(crate::META_KEY_AGENT_ID).and_then(Value::as_str))
        .map(str::to_string);
    let prior_required = existing_metadata
        .get(CORROBORATION_METADATA_KEY)
        .and_then(|c| c.get(crate::models::field_names::REQUIRED_CORROBORATION))
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0);
    let required = prior_required.max(policy.effective_threshold()).clamp(
        MIN_ACTIVE_CORROBORATION_THRESHOLD,
        MAX_REQUIRE_CORROBORATION,
    );
    let mut fresh = CorroborationRecord::initial(
        author.as_deref(),
        None,
        required,
        policy.same_model_family_discount,
    );
    fresh.content_sha256 = Some(new_content_sha256);
    fresh.content_version = new_version;
    if let Ok(val) = serde_json::to_value(fresh) {
        obj.insert(CORROBORATION_METADATA_KEY.to_string(), val);
        return true;
    }
    obj.remove(CORROBORATION_METADATA_KEY).is_some()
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
        let mut distinct_model_families = Vec::new();
        let mut effective_weight = 0.0;
        if let Some(mf) = author_model_family.and_then(normalize_model_family) {
            distinct_model_families.push(mf);
        }
        if let Some(author) = author_id.map(str::trim).filter(|s| !s.is_empty()) {
            distinct_writers.push(author.to_string());
            // CV-B1 / M-13: missing author_model_family earns weight 0.0 everywhere.
            if !distinct_model_families.is_empty() {
                effective_weight = FULL_CORROBORATION_WEIGHT;
            }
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
            content_sha256: None,
            content_version: None,
            distinct_source_digests: Vec::new(),
            duplicate_source_corroborations: 0,
        }
    }

    /// Reconstruct an existing [`CorroborationRecord`] from `metadata`, or
    /// bootstrap one from the row's author (`metadata.agent_id`), recomputing
    /// every aggregate deterministically from the underlying `corroborations`
    /// entry log (never trusting pre-computed `status`, `effective_weight`,
    /// `distinct_writers`, `distinct_model_families`, or `operator_endorsed`).
    #[must_use]
    pub fn from_metadata_or_bootstrap(
        metadata: &Value,
        policy: ResolvedCorroborationConfig,
    ) -> Self {
        Self::from_metadata_bound(metadata, policy, None, None, false)
    }

    /// Reconstruct a [`CorroborationRecord`] deterministically with optional
    /// server-attested author `model_family`, live `content_sha256` binding,
    /// and unresolved-contradiction state (`#10830` `STD2-NHI-P0-1`).
    ///
    /// * Stored aggregate fields (`status`, `effective_weight`,
    ///   `distinct_writers`, `distinct_model_families`, `operator_endorsed`)
    ///   are NEVER trusted; they are deterministically replayed from the
    ///   recorded `corroborations` entries.
    /// * If `current_content_sha256` is supplied and disagrees with a stored
    ///   `content_sha256`, all prior corroborations are discarded (reset to
    ///   `Asserted`) to close bait-and-switch laundering.
    #[must_use]
    pub fn from_metadata_bound(
        metadata: &Value,
        policy: ResolvedCorroborationConfig,
        attested_author_model_family: Option<&str>,
        current_content_sha256: Option<&str>,
        has_unresolved_contradictions: bool,
    ) -> Self {
        Self::from_metadata_bound_with_sources(
            metadata,
            policy,
            attested_author_model_family,
            current_content_sha256,
            has_unresolved_contradictions,
            &[],
        )
    }

    /// Reconstruct a [`CorroborationRecord`] deterministically while seeding
    /// `distinct_source_digests` with the target memory's own author citations
    /// / `source_uri` digests (`#10840`).
    #[must_use]
    pub fn from_metadata_bound_with_sources(
        metadata: &Value,
        policy: ResolvedCorroborationConfig,
        attested_author_model_family: Option<&str>,
        current_content_sha256: Option<&str>,
        has_unresolved_contradictions: bool,
        author_source_digests: &[String],
    ) -> Self {
        let author = metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let provenance_authors = collect_corroboration_author_identities(metadata);

        let parsed = metadata
            .get(CORROBORATION_METADATA_KEY)
            .and_then(|v| serde_json::from_value::<Self>(v.clone()).ok());

        let (required, existing_entries, stored_sha, stored_ver) = match parsed {
            Some(existing) => {
                let req = existing
                    .required_corroboration
                    .max(policy.effective_threshold())
                    .clamp(
                        MIN_ACTIVE_CORROBORATION_THRESHOLD,
                        MAX_REQUIRE_CORROBORATION,
                    );
                (
                    req,
                    existing.corroborations,
                    existing.content_sha256,
                    existing.content_version,
                )
            }
            None => (policy.effective_threshold(), Vec::new(), None, None),
        };

        let content_mismatch = matches!(
            (current_content_sha256, stored_sha.as_deref()),
            (Some(cur), Some(prev)) if cur != prev
        );

        let mut record = Self::initial(
            author,
            attested_author_model_family,
            required,
            policy.same_model_family_discount,
        );
        for d in author_source_digests {
            if !d.is_empty() && !record.distinct_source_digests.iter().any(|s| s == d) {
                record.distinct_source_digests.push(d.clone());
            }
        }
        record.content_sha256 = current_content_sha256
            .map(str::to_string)
            .or(if content_mismatch { None } else { stored_sha });
        record.content_version = if content_mismatch { None } else { stored_ver };

        if !content_mismatch {
            let discount = sanitize_discount(record.same_model_family_discount);
            let mut seen_pubkeys: Vec<String> = Vec::new();
            for entry in existing_entries.into_iter().take(MAX_CORROBORATION_ENTRIES) {
                let writer = entry.writer_id.trim();
                let entry_pk = entry
                    .writer_pubkey_sha256
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if writer.is_empty()
                    || agent_id_matches_any(writer, &provenance_authors)
                    || agent_id_matches_any(writer, &record.distinct_writers)
                    || entry_pk
                        .as_deref()
                        .is_some_and(|pk| agent_id_matches_any(pk, &seen_pubkeys))
                {
                    continue;
                }
                if let Some(ref pk) = entry_pk {
                    seen_pubkeys.push(pk.clone());
                }
                let norm_mf = entry
                    .model_family
                    .as_deref()
                    .and_then(normalize_model_family);
                // #10840 — replay canonical source-URI deduplication deterministically.
                let (replayed_uri, mut entry_digests) = extract_source_digests(
                    entry.source_uri.as_deref(),
                    None,
                    entry.evidence.as_deref(),
                );
                if let Some(ref stored_digest) = entry.source_citation_digest
                    && !stored_digest.is_empty()
                    && !entry_digests.iter().any(|d| d == stored_digest)
                {
                    entry_digests.insert(0, stored_digest.clone());
                }
                let duplicate_source = !entry_digests.is_empty()
                    && entry_digests
                        .iter()
                        .all(|d| record.distinct_source_digests.iter().any(|seen| seen == d));
                for d in &entry_digests {
                    if !record.distinct_source_digests.iter().any(|seen| seen == d) {
                        record.distinct_source_digests.push(d.clone());
                    }
                }
                let weight = if duplicate_source && !entry.operator_endorsed {
                    record.duplicate_source_corroborations =
                        record.duplicate_source_corroborations.saturating_add(1);
                    0.0
                } else {
                    compute_entry_weight(
                        &mut record.distinct_model_families,
                        norm_mf.as_ref(),
                        entry.operator_endorsed,
                        discount,
                    )
                };
                record.distinct_writers.push(writer.to_string());
                record.effective_weight = round_weight(record.effective_weight + weight);
                if entry.operator_endorsed {
                    record.operator_endorsed = true;
                }
                record.corroborations.push(CorroborationEntry {
                    writer_id: writer.to_string(),
                    model_family: norm_mf,
                    weight,
                    operator_endorsed: entry.operator_endorsed,
                    evidence: entry.evidence,
                    source_memory_id: entry.source_memory_id,
                    writer_pubkey_sha256: entry_pk,
                    source_uri: entry.source_uri.or(replayed_uri),
                    source_citation_digest: entry_digests.first().cloned(),
                    duplicate_source,
                    corroborated_at: entry.corroborated_at,
                });
            }
        }

        record.status = compute_status(&record, has_unresolved_contradictions);
        record
    }

    /// Apply one corroboration attempt to this record, returning the previous
    /// and new status.
    ///
    /// # Errors
    ///
    /// * [`CorroborationError::SelfCorroboration`] if `writer_id` matches the
    ///   original author (case-insensitively).
    /// * [`CorroborationError::DuplicateCorroboration`] if `writer_id` is
    ///   already in `distinct_writers` (case-insensitively).
    /// * [`CorroborationError::LimitReached`] if [`MAX_CORROBORATION_ENTRIES`]
    ///   is already stored.
    #[allow(clippy::too_many_arguments)]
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
        self.apply_with_context(
            author_id,
            &[],
            CorroborationKeyBindings::default(),
            writer_id,
            normalized_model_family,
            evidence,
            source_memory_id,
            operator_endorsed,
            corroborated_at,
            false,
            None,
            None,
        )
    }

    /// Apply one corroboration attempt with full provenance self-corroboration
    /// checking (`extra_author_ids`), shared-pubkey Sybil enforcement (`keys`),
    /// unresolved-contradiction gating, and content hash/version binding
    /// (`#10830` `STD2-NHI-P0-1`).
    ///
    /// # Errors
    ///
    /// Same as [`Self::apply`], extended to refuse case-insensitive matches
    /// against `extra_author_ids` (`imported_from_agent_id`,
    /// `consolidated_from_agents`, etc.) and shared Ed25519 pubkey matches
    /// against author (`SelfCorroboration`) or prior corroborators
    /// (`DuplicateCorroboration`).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_with_context(
        &mut self,
        author_id: Option<&str>,
        extra_author_ids: &[String],
        keys: CorroborationKeyBindings<'_>,
        writer_id: &str,
        normalized_model_family: Option<String>,
        evidence: Option<String>,
        source_memory_id: Option<String>,
        operator_endorsed: bool,
        corroborated_at: String,
        has_unresolved_contradictions: bool,
        content_sha256: Option<String>,
        content_version: Option<i64>,
    ) -> Result<(CorroborationStatus, CorroborationStatus), CorroborationError> {
        let (ev_uri, ev_digests) = extract_source_digests(None, None, evidence.as_deref());
        let src_ctx = CorroborationSourceContext {
            source_uri: ev_uri,
            source_digests: ev_digests,
        };
        self.apply_with_sources(
            author_id,
            extra_author_ids,
            keys,
            writer_id,
            normalized_model_family,
            evidence,
            source_memory_id,
            operator_endorsed,
            corroborated_at,
            has_unresolved_contradictions,
            content_sha256,
            content_version,
            &src_ctx,
        )
    }

    /// Apply one corroboration attempt with full provenance, shared-pubkey
    /// Sybil enforcement, contradiction gating, content binding, AND `#10840`
    /// canonical `source_uri` / citation-digest deduplication.
    ///
    /// # Errors
    ///
    /// Same as [`Self::apply_with_context`].
    #[allow(clippy::too_many_arguments)]
    pub fn apply_with_sources(
        &mut self,
        author_id: Option<&str>,
        extra_author_ids: &[String],
        keys: CorroborationKeyBindings<'_>,
        writer_id: &str,
        normalized_model_family: Option<String>,
        evidence: Option<String>,
        source_memory_id: Option<String>,
        operator_endorsed: bool,
        corroborated_at: String,
        has_unresolved_contradictions: bool,
        content_sha256: Option<String>,
        content_version: Option<i64>,
        source_ctx: &CorroborationSourceContext,
    ) -> Result<(CorroborationStatus, CorroborationStatus), CorroborationError> {
        let trimmed_writer = writer_id.trim();
        if let Some(author) = author_id.map(str::trim).filter(|s| !s.is_empty())
            && author.eq_ignore_ascii_case(trimmed_writer)
        {
            return Err(CorroborationError::SelfCorroboration);
        }
        if agent_id_matches_any(trimmed_writer, extra_author_ids) {
            return Err(CorroborationError::SelfCorroboration);
        }
        if any_pubkey_hash_matches(keys.writer_pubkeys, keys.author_pubkeys) {
            return Err(CorroborationError::SelfCorroboration);
        }
        if agent_id_matches_any(trimmed_writer, &self.distinct_writers) {
            return Err(CorroborationError::DuplicateCorroboration);
        }
        if any_pubkey_hash_matches(keys.writer_pubkeys, keys.prior_writer_pubkeys) {
            return Err(CorroborationError::DuplicateCorroboration);
        }
        let persisted_prior_pks: Vec<String> = self
            .corroborations
            .iter()
            .filter_map(|e| e.writer_pubkey_sha256.clone())
            .collect();
        if any_pubkey_hash_matches(keys.writer_pubkeys, &persisted_prior_pks) {
            return Err(CorroborationError::DuplicateCorroboration);
        }
        if self.corroborations.len() >= MAX_CORROBORATION_ENTRIES {
            return Err(CorroborationError::LimitReached);
        }

        let previous_status = self.status;
        let discount = sanitize_discount(self.same_model_family_discount);

        // #10840 — canonical source-URI / citation deduplication: if every
        // source cited by this corroborator was already seen on the target
        // memory or a prior corroboration, contribute 0.0 weight (unless
        // operator-endorsed) so shared-source echo chambers cannot multiply
        // corroboration weight across multiple bots.
        let duplicate_source = !source_ctx.source_digests.is_empty()
            && source_ctx
                .source_digests
                .iter()
                .all(|d| self.distinct_source_digests.iter().any(|seen| seen == d));
        for d in &source_ctx.source_digests {
            if !self.distinct_source_digests.iter().any(|seen| seen == d) {
                self.distinct_source_digests.push(d.clone());
            }
        }
        let weight = if duplicate_source && !operator_endorsed {
            self.duplicate_source_corroborations =
                self.duplicate_source_corroborations.saturating_add(1);
            0.0
        } else {
            compute_entry_weight(
                &mut self.distinct_model_families,
                normalized_model_family.as_ref(),
                operator_endorsed,
                discount,
            )
        };

        self.distinct_writers.push(trimmed_writer.to_string());
        self.effective_weight = round_weight(self.effective_weight + weight);
        if operator_endorsed {
            self.operator_endorsed = true;
        }
        if let Some(sha) = content_sha256 {
            self.content_sha256 = Some(sha);
        }
        if let Some(ver) = content_version {
            self.content_version = Some(ver);
        }
        self.corroborations.push(CorroborationEntry {
            writer_id: trimmed_writer.to_string(),
            model_family: normalized_model_family,
            weight,
            operator_endorsed,
            evidence,
            source_memory_id,
            writer_pubkey_sha256: keys.writer_pubkeys.first().cloned(),
            source_uri: source_ctx.source_uri.clone(),
            source_citation_digest: source_ctx.source_digests.first().cloned(),
            duplicate_source,
            corroborated_at,
        });

        let computed = compute_status(self, has_unresolved_contradictions);
        if has_unresolved_contradictions {
            self.status = self
                .status
                .min(CorroborationStatus::Corroborated)
                .max(computed);
        } else {
            // Monotonicity when no unresolved contradictions block Established.
            self.status = self.status.max(computed);
        }
        Ok((previous_status, self.status))
    }
}

fn compute_entry_weight(
    distinct_model_families: &mut Vec<String>,
    normalized_model_family: Option<&String>,
    operator_endorsed: bool,
    _discount: f64,
) -> f64 {
    use ai_memory_core::models::verifier_kind::{QuorumProfile, VerifierKind};
    use ai_memory_core::trust_kernel::boid_quorum::{BoidClaimDisposition, decide_boid_claim};
    let already_seen = normalized_model_family.is_some_and(|mf| {
        distinct_model_families
            .iter()
            .any(|m| m.eq_ignore_ascii_case(mf))
    });
    let kind = if operator_endorsed {
        VerifierKind::Human
    } else {
        VerifierKind::DistinctModelFamily
    };
    let decision = decide_boid_claim(
        kind,
        QuorumProfile::HardEnforced,
        false,
        false,
        normalized_model_family.is_some_and(|mf| !mf.trim().is_empty()),
        already_seen,
        true,
    );
    match decision {
        BoidClaimDisposition::Accepted { .. } => {
            if let Some(mf) = normalized_model_family
                && !already_seen
            {
                distinct_model_families.push(mf.clone());
            }
            FULL_CORROBORATION_WEIGHT
        }
        BoidClaimDisposition::CollapsedEcho
        | BoidClaimDisposition::MissingFamilyZeroWeight
        | BoidClaimDisposition::RejectedUnattested => 0.0,
    }
}

fn sanitize_discount(discount: f64) -> f64 {
    if discount.is_finite() {
        discount.clamp(0.0, 1.0)
    } else {
        DEFAULT_SAME_MODEL_FAMILY_DISCOUNT
    }
}

fn round_weight(weight: f64) -> f64 {
    if !weight.is_finite() || weight < 0.0 {
        return 0.0;
    }
    (weight * SCORE_DISPLAY_ROUND_FACTOR).round() / SCORE_DISPLAY_ROUND_FACTOR
}

fn compute_status(
    record: &CorroborationRecord,
    has_unresolved_contradictions: bool,
) -> CorroborationStatus {
    let required = record.required_corroboration.clamp(
        MIN_ACTIVE_CORROBORATION_THRESHOLD,
        MAX_REQUIRE_CORROBORATION,
    );
    let required_u32 = u32::try_from(required).unwrap_or(u32::MAX);
    let required_weight = f64::from(required_u32);
    // #10840 — count only independent-evidence writers (duplicate-source
    // corroborations contribute 0.0 weight and do not advance promotion).
    let independent_writers = record
        .distinct_writers
        .len()
        .saturating_sub(record.duplicate_source_corroborations);

    if has_unresolved_contradictions {
        if record.operator_endorsed || independent_writers >= required {
            return CorroborationStatus::Corroborated;
        }
        return CorroborationStatus::Asserted;
    }

    if record.operator_endorsed {
        return CorroborationStatus::Established;
    }
    if independent_writers >= required
        && record.distinct_model_families.len() >= MIN_DISTINCT_MODEL_FAMILIES_FOR_ESTABLISHED
        && record.effective_weight + WEIGHT_EPSILON >= required_weight
    {
        return CorroborationStatus::Established;
    }
    if independent_writers >= required {
        return CorroborationStatus::Corroborated;
    }
    CorroborationStatus::Asserted
}

impl From<crate::sal_types::storage_error::StorageError> for CorroborationError {
    fn from(err: crate::sal_types::storage_error::StorageError) -> Self {
        use crate::sal_types::storage_error::StorageError;
        match err {
            StorageError::RecordStopped { .. }
            | StorageError::RecordStopIndeterminate { .. }
            | StorageError::AuditTrailUnavailable { .. }
            | StorageError::SchemaAheadOfBinary { .. } => Self::RecordStopped {
                reason: err.to_string(),
            },
            other => Self::Storage(other.to_string()),
        }
    }
}

#[cfg(feature = "sal")]
impl From<crate::StoreError> for CorroborationError {
    fn from(err: crate::StoreError) -> Self {
        match err {
            crate::StoreError::Stopped { .. }
            | crate::StoreError::AuditTrailUnavailable { .. }
            | crate::StoreError::SchemaAheadOfBinary { .. } => Self::RecordStopped {
                reason: err.to_string(),
            },
            other => Self::Storage(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        AuthorityOrigin, ConfidenceSource, LifecycleState, Memory, MemoryKind, Tier,
    };
    use serde_json::json;

    #[test]
    fn error_codes_display_and_conversions_cover_all_variants() {
        let cases = [
            (
                CorroborationError::SelfCorroboration,
                corroboration_error_codes::SELF_CORROBORATION,
                "own memory",
            ),
            (
                CorroborationError::DuplicateCorroboration,
                corroboration_error_codes::DUPLICATE_CORROBORATION,
                "already corroborated",
            ),
            (
                CorroborationError::InvalidInput("bad field".into()),
                corroboration_error_codes::INVALID_INPUT,
                "bad field",
            ),
            (
                CorroborationError::MemoryNotFound,
                corroboration_error_codes::MEMORY_NOT_FOUND,
                "memory not found",
            ),
            (
                CorroborationError::SourceMemoryNotFound,
                corroboration_error_codes::SOURCE_MEMORY_NOT_FOUND,
                "source memory not found",
            ),
            (
                CorroborationError::MemoryNotCorroboratable {
                    state: LifecycleState::Tombstoned,
                },
                corroboration_error_codes::MEMORY_NOT_CORROBORATABLE,
                "cannot be corroborated",
            ),
            (
                CorroborationError::LimitReached,
                corroboration_error_codes::CORROBORATION_LIMIT_REACHED,
                "maximum corroboration limit",
            ),
            (
                CorroborationError::RecordStopped {
                    reason: "halted".into(),
                },
                corroboration_error_codes::RECORD_STOPPED,
                "halted",
            ),
            (
                CorroborationError::Storage("disk full".into()),
                "corroboration_storage_error",
                "storage operation failed",
            ),
        ];
        for (err, code, substr) in cases {
            assert_eq!(err.code(), code);
            assert!(
                err.to_string().contains(substr),
                "display '{}' missing '{substr}'",
                err
            );
        }

        let from_storage = CorroborationError::from(
            crate::sal_types::storage_error::StorageError::InvalidArgument {
                reason: "oops".into(),
            },
        );
        assert!(matches!(from_storage, CorroborationError::Storage(_)));

        #[cfg(feature = "sal")]
        {
            let from_store = CorroborationError::from(crate::StoreError::NotFound {
                id: "missing".into(),
            });
            assert!(matches!(from_store, CorroborationError::Storage(_)));
        }
    }

    #[test]
    fn env_parsers_uri_canonicalizer_and_citation_extractors() {
        // Env parser edge cases (pure strings, zero env mutation).
        assert_eq!(parse_usize_env(Some("   ".into())), None);
        assert_eq!(parse_usize_env(Some("3".into())), Some(3));
        assert_eq!(parse_bool_env(Some("  ".into())), None);
        assert_eq!(parse_bool_env(Some("maybe".into())), None);
        assert_eq!(parse_bool_env(Some("true".into())), Some(true));
        assert_eq!(parse_bool_env(Some("false".into())), Some(false));
        assert_eq!(parse_f64_in_range_env(Some(" ".into()), 0.0, 1.0), None);
        assert_eq!(parse_i32_in_range_env(Some(" ".into()), 1, 10), None);

        // sanitize_discount and round_weight edge cases.
        assert!(
            (sanitize_discount(f64::NAN) - DEFAULT_SAME_MODEL_FAMILY_DISCOUNT).abs() < f64::EPSILON
        );
        assert!((round_weight(-1.0) - 0.0).abs() < f64::EPSILON);
        assert!((round_weight(f64::INFINITY) - 0.0).abs() < f64::EPSILON);

        // canonicalize_source_uri covers empty, invalid scheme, http :80, empty authority,
        // root path, tracking-param stripping + sorted query, and non-http schemes.
        assert_eq!(canonicalize_source_uri("   "), None);
        assert_eq!(canonicalize_source_uri("bad!scheme://example.com"), None);
        assert_eq!(canonicalize_source_uri("https:///only-path"), None);
        assert_eq!(
            canonicalize_source_uri("http://Example.COM:80"),
            Some("http://example.com".to_string())
        );
        assert_eq!(
            canonicalize_source_uri("http://example.com:80/?b=2&utm_source=x&fbclid=y&a=1#frag"),
            Some("http://example.com?a=1&b=2".to_string())
        );
        assert_eq!(
            canonicalize_source_uri("doi:10.1000/xyz123/"),
            Some("doi:10.1000/xyz123".to_string())
        );
        assert_eq!(canonicalize_source_uri("doi:   "), None);

        // extract_source_digests with citations array containing uri and hash.
        let cits = vec![
            json!({"uri": "https://docs.example/spec?utm_medium=bot&v=1", "hash": "ABCD1234"}),
            json!({"uri": "doi:10.1000/xyz123"}),
        ];
        let (primary, digests) = extract_source_digests(None, Some(&cits), None);
        assert_eq!(primary.as_deref(), Some("https://docs.example/spec?v=1"));
        assert!(digests.iter().any(|d| d == "citation_hash:abcd1234"));
        assert!(digests.len() >= 3);

        // merge_source_uri_into_evidence: absent, already present, appended.
        assert_eq!(
            merge_source_uri_into_evidence(
                Some("checked https://a.example".into()),
                Some("https://a.example")
            ),
            Some("checked https://a.example".to_string())
        );
        assert_eq!(
            merge_source_uri_into_evidence(Some("checked".into()), Some("https://a.example")),
            Some("checked https://a.example".to_string())
        );
        assert_eq!(
            merge_source_uri_into_evidence(None, Some("https://a.example")),
            Some("https://a.example".to_string())
        );
    }

    #[test]
    fn validate_corroborate_input_rejects_all_invalid_shapes() {
        let valid = CorroborateInput {
            memory_id: "mem-100".to_string(),
            writer_id: "ai:bob".to_string(),
            model_family: Some("claude".to_string()),
            evidence: Some("verified".to_string()),
            source_memory_id: Some("mem-200".to_string()),
            operator_endorsed: false,
        };
        assert!(validate_corroborate_input(&valid).is_ok());

        // Invalid memory_id
        let mut bad_id = valid.clone();
        bad_id.memory_id = String::new();
        assert!(matches!(
            validate_corroborate_input(&bad_id),
            Err(CorroborationError::InvalidInput(_))
        ));

        // Empty writer_id
        let mut empty_writer = valid.clone();
        empty_writer.writer_id = "   ".to_string();
        assert!(matches!(
            validate_corroborate_input(&empty_writer),
            Err(CorroborationError::InvalidInput(_))
        ));

        // Invalid writer_id shape
        let mut bad_writer = valid.clone();
        bad_writer.writer_id = "bad\nwriter".to_string();
        assert!(matches!(
            validate_corroborate_input(&bad_writer),
            Err(CorroborationError::InvalidInput(_))
        ));

        // Oversized evidence
        let mut big_ev = valid.clone();
        big_ev.evidence = Some("e".repeat(MAX_EVIDENCE_BYTES + 1));
        assert!(matches!(
            validate_corroborate_input(&big_ev),
            Err(CorroborationError::InvalidInput(_))
        ));

        // Empty source_memory_id
        let mut empty_src = valid.clone();
        empty_src.source_memory_id = Some("  ".to_string());
        assert!(matches!(
            validate_corroborate_input(&empty_src),
            Err(CorroborationError::InvalidInput(_))
        ));

        // Invalid source_memory_id
        let mut bad_src = valid.clone();
        bad_src.source_memory_id = Some("bad\nsrc".to_string());
        assert!(matches!(
            validate_corroborate_input(&bad_src),
            Err(CorroborationError::InvalidInput(_))
        ));

        // Self-referencing source_memory_id
        let mut self_src = valid;
        self_src.source_memory_id = Some("mem-100".to_string());
        assert!(matches!(
            validate_corroborate_input(&self_src),
            Err(CorroborationError::InvalidInput(_))
        ));
    }

    #[test]
    fn metadata_reset_replay_pubkey_dedup_limit_and_operator_endorse() {
        // Non-object target metadata with gate disabled strips/normalizes cleanly.
        let disabled = ResolvedCorroborationConfig::default();
        let mut non_obj = json!("forged");
        assert!(!reset_corroboration_metadata_for_mutation(
            &json!({}),
            &mut non_obj,
            disabled,
            "sha-1".to_string(),
            Some(2),
        ));

        let mut incoming_forged = json!({"corroboration": {"status": "corroborated"}});
        assert!(reset_corroboration_metadata_for_mutation(
            &json!({}),
            &mut incoming_forged,
            disabled,
            "sha-1".to_string(),
            Some(2),
        ));
        assert!(incoming_forged.get(CORROBORATION_METADATA_KEY).is_none());

        let enabled = ResolvedCorroborationConfig {
            require_corroboration: 2,
            ..ResolvedCorroborationConfig::default()
        };
        let mut non_obj_enabled = json!("bad");
        assert!(reset_corroboration_metadata_for_mutation(
            &json!({}),
            &mut non_obj_enabled,
            enabled,
            "sha-2".to_string(),
            Some(3),
        ));
        assert!(non_obj_enabled.get(CORROBORATION_METADATA_KEY).is_some());

        // collect_corroboration_author_identities with consolidated_from_agents array
        let authors = collect_corroboration_author_identities(&json!({
            "agent_id": "ai:a",
            "consolidated_from_agents": ["ai:b", "ai:a", 123]
        }));
        assert_eq!(authors, vec!["ai:a".to_string(), "ai:b".to_string()]);

        // corroboration_status_for_memory detects content sha mismatch -> Asserted
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            authority_origin: AuthorityOrigin::AgentInference,
            falsifiers: Vec::new(),
            id: "m-1".to_string(),
            tier: Tier::Mid,
            namespace: "ns".to_string(),
            title: "t".to_string(),
            content: "changed".to_string(),
            tags: Vec::new(),
            priority: 5,
            confidence: 0.8,
            source: "agent".to_string(),
            access_count: 0,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({
                "corroboration": {
                    "status": "corroborated",
                    "content_sha256": "stale-digest"
                }
            }),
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
            version: 1,
            lifecycle_state: LifecycleState::Open,
        };
        assert_eq!(
            corroboration_status_for_memory(&mem),
            Some(CorroborationStatus::Asserted)
        );

        // from_metadata_bound_with_sources replays author_source_digests, duplicate pubkey skip,
        // stored source_citation_digest, and operator_endorsed new model family.
        let meta = json!({
            "agent_id": "ai:author",
            "corroboration": {
                "status": "asserted",
                "distinct_writers": ["ai:author"],
                "distinct_model_families": ["claude"],
                "required_corroboration": 2,
                "effective_weight": 1.0,
                "same_model_family_discount": 0.5,
                "operator_endorsed": false,
                "corroborations": [
                    {
                        "writer_id": "ai:w1",
                        "model_family": "gemini",
                        "weight": 1.0,
                        "operator_endorsed": true,
                        "writer_pubkey_sha256": "pk-hash-1",
                        "source_citation_digest": "custom-digest-1",
                        "corroborated_at": "2026-01-01T00:00:00Z"
                    },
                    {
                        "writer_id": "ai:w2-sybil",
                        "model_family": "gpt",
                        "weight": 1.0,
                        "operator_endorsed": false,
                        "writer_pubkey_sha256": "pk-hash-1",
                        "corroborated_at": "2026-01-01T00:01:00Z"
                    }
                ]
            }
        });
        let mut rec = CorroborationRecord::from_metadata_bound_with_sources(
            &meta,
            enabled,
            Some("claude"),
            None,
            false,
            &["author-digest-1".to_string()],
        );
        assert_eq!(rec.corroborations.len(), 1);
        assert!(rec.distinct_model_families.iter().any(|m| m == "gemini"));
        assert!(
            rec.distinct_source_digests
                .iter()
                .any(|d| d == "author-digest-1")
        );
        assert!(
            rec.distinct_source_digests
                .iter()
                .any(|d| d == "custom-digest-1")
        );

        // Persisted prior pubkey match returns DuplicateCorroboration.
        let writer_pks = vec!["pk-hash-1".to_string()];
        let err = rec
            .apply_with_sources(
                Some("ai:author"),
                &[],
                CorroborationKeyBindings {
                    writer_pubkeys: &writer_pks,
                    author_pubkeys: &[],
                    prior_writer_pubkeys: &[],
                },
                "ai:w3",
                Some("gpt".to_string()),
                None,
                None,
                false,
                "2026-01-01T00:02:00Z".to_string(),
                false,
                None,
                None,
                &CorroborationSourceContext::default(),
            )
            .expect_err("persisted pubkey reuse rejected");
        assert_eq!(err, CorroborationError::DuplicateCorroboration);

        // Filling up to MAX_CORROBORATION_ENTRIES triggers LimitReached.
        while rec.corroborations.len() < MAX_CORROBORATION_ENTRIES {
            rec.corroborations.push(CorroborationEntry {
                writer_id: format!("ai:filler-{}", rec.corroborations.len()),
                model_family: None,
                weight: 0.0,
                operator_endorsed: false,
                evidence: None,
                source_memory_id: None,
                writer_pubkey_sha256: None,
                source_uri: None,
                source_citation_digest: None,
                duplicate_source: false,
                corroborated_at: "2026-01-01T00:03:00Z".to_string(),
            });
        }
        let err = rec
            .apply_with_sources(
                Some("ai:author"),
                &[],
                CorroborationKeyBindings::default(),
                "ai:overflow",
                Some("gpt".to_string()),
                None,
                None,
                false,
                "2026-01-01T00:04:00Z".to_string(),
                false,
                None,
                None,
                &CorroborationSourceContext::default(),
            )
            .expect_err("limit reached");
        assert_eq!(err, CorroborationError::LimitReached);
    }
}
