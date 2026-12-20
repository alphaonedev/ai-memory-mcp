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
