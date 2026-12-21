// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic SAL DTOs, enums, authorizer callback types, and inversion
//! traits (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies and zero imports from either concrete
//! backend or any L4/L5 module. Re-exported at the original `crate::storage::*`
//! paths via `pub use` so existing callers compile unchanged during Phase 3A.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::models::{GovernancePolicy, LifecycleState, Memory};

// ---- Trait inversion for `federation::applied_wake -> write_events` --------

/// Inversion seam allowing L4a `federation::applied_wake` to emit an
/// `agent_notified` wake without depending upward on `write_events` (L4b/L5).
pub trait WakeSink: Send + Sync {
    /// Notify listeners that an inbox memory was durably applied.
    fn on_agent_notified(&self, recipient: &str, mem: &Memory);
}

// ---- Federation inbound authorizer callbacks & merge barriers --------------

/// Per-lane verdict re-evaluated against the STORED namespace of a row locked
/// inside the write transaction: `(row id, stored namespace) -> allowed`.
pub type ByIdNamespaceAuthorizer<'a> = &'a (dyn Fn(&str, &str) -> bool + Send + Sync);

/// Federation peer-scope verdict re-evaluated against the STORED namespace of
/// the row a same-`id` merge is about to overwrite (#4023).
pub type StoredNamespaceAuthorizer<'a> = &'a (dyn Fn(&str) -> bool + Send + Sync);

/// Refusal detail when an in-transaction re-check finds the target row outside
/// the pushing peer's scope (#4447).
#[must_use]
pub fn inbound_by_id_namespace_refused(lane: &str, id: &str, stored_namespace: &str) -> String {
    format!(
        "federation {lane} refused for {id}: the stored row is in namespace \
         {stored_namespace:?}, outside the pushing peer's scope (#4447 in-transaction re-check)"
    )
}

/// Refusal detail when an in-transaction merge re-check finds the colliding row
/// outside the pushing peer's scope (#4023).
#[must_use]
pub fn inbound_stored_namespace_refused(id: &str, stored_namespace: &str) -> String {
    format!(
        "federation merge refused for {id}: the stored row is in namespace \
         {stored_namespace:?}, outside the pushing peer's scope (#4023 in-transaction re-check)"
    )
}

/// Conflict-resolution arm applied by the shared `insert_inner` funnel (#2771/#2887).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertConflictArm {
    Merge,
    Refuse,
    RestoreSameId,
}

/// Tracing target for every merge-barrier drop.
pub const MERGE_BARRIER_TRACE_TARGET: &str = "federation.merge_barrier";

/// Why the receiver refused to merge an inbound row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverMergeBarrier {
    Tombstoned,
    Archived,
    Held(LifecycleState),
}

impl ReceiverMergeBarrier {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tombstoned => LifecycleState::Tombstoned.as_str(),
            Self::Archived => "archived",
            Self::Held(state) => state.as_str(),
        }
    }
}

/// Outcome of an inbound federation upsert on the receiver (#9147 C5).
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundMergeOutcome {
    Applied(String),
    Dropped {
        id: String,
        barrier: ReceiverMergeBarrier,
    },
}

impl InboundMergeOutcome {
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Applied(id) | Self::Dropped { id, .. } => id,
        }
    }

    #[must_use]
    pub fn into_id(self) -> String {
        match self {
            Self::Applied(id) | Self::Dropped { id, .. } => id,
        }
    }

    #[must_use]
    pub fn dropped_by(&self) -> Option<ReceiverMergeBarrier> {
        match self {
            Self::Applied(_) => None,
            Self::Dropped { barrier, .. } => Some(*barrier),
        }
    }

    /// A drop: trace it, increment the merge-barrier drop counter, and build
    /// the outcome (#9147 C5).
    #[must_use]
    pub fn dropped(id: String, barrier: ReceiverMergeBarrier) -> Self {
        trace_merge_barrier_drop(&id, barrier);
        crate::metrics::inc_fed_merge_barrier_dropped(barrier.as_str());
        Self::Dropped { id, barrier }
    }
}

/// Log one merge-barrier drop (identity only, never content; #9147).
pub fn trace_merge_barrier_drop(memory_id: &str, barrier: ReceiverMergeBarrier) {
    tracing::debug!(
        target: MERGE_BARRIER_TRACE_TARGET,
        memory_id = %memory_id,
        barrier = barrier.as_str(),
        "dropped inbound federation write: the receiver holds this id at a terminal or \
         hidden lifecycle state (#9147 merge barrier)"
    );
}

/// Whether a receiver merge barrier yields to a receiver-verified release (#1948/#9147).
#[must_use]
pub fn barrier_yields_to_verified_release(
    barrier: ReceiverMergeBarrier,
    receiver_verified: bool,
) -> bool {
    receiver_verified && barrier == ReceiverMergeBarrier::Held(LifecycleState::Quarantined)
}

// ---- Lineage, contamination, and swarm-rewind DTOs -------------------------

/// Default temporal window (seconds) for indirect recall-consumer attribution.
pub const DEFAULT_RECALL_CONSUMER_WINDOW_SECS: i64 = 3_600;

/// One node returned by deep lineage walk (#10646 G-08).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepLineageNode {
    pub id: String,
    pub cid: Option<String>,
    pub relation: String,
    pub depth: usize,
    pub provenance_kind: &'static str,
}

/// Result of a bounded deep lineage walk with explicit truncation telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeepLineageWalk {
    pub nodes: Vec<DeepLineageNode>,
    pub truncated: bool,
    pub max_depth_reached: usize,
}

/// Optional controls for `swarm_rewind_with_options` (#10646 G-08 / G-17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwarmRewindOptions {
    pub include_recall_consumers: bool,
    pub recall_window_secs: i64,
    pub auto_freeze_routines: bool,
}

impl Default for SwarmRewindOptions {
    fn default() -> Self {
        Self {
            include_recall_consumers: false,
            recall_window_secs: DEFAULT_RECALL_CONSUMER_WINDOW_SECS,
            auto_freeze_routines: false,
        }
    }
}

/// Report of a contamination-stamp sweep (#3324).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContaminationStampReport {
    pub root_id: String,
    pub stamped: usize,
    pub already_contaminated: usize,
    pub skipped_system_only: usize,
    pub skipped_unauthorized: usize,
}

/// Lineage token/cost summary reported by `swarm_rewind` (#3322 / #3323).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SwarmRewindCost {
    pub scope_key: String,
    pub tokens_written: i64,
    pub tokens_recalled: i64,
    pub tokens_total: i64,
    pub micro_usd: u64,
    pub usd: String,
    pub write_events: i64,
    pub recall_events: i64,
}

impl SwarmRewindCost {
    pub(crate) fn from_rollup(r: &crate::cost::CostRollup) -> Self {
        Self {
            scope_key: r.scope_key.clone(),
            tokens_written: r.tokens_written,
            tokens_recalled: r.tokens_recalled,
            tokens_total: r.tokens_total(),
            micro_usd: r.micro_usd(),
            usd: r.usd_string(),
            write_events: r.write_events,
            recall_events: r.recall_events,
        }
    }
}

/// Outcome of one `swarm_rewind` orchestration (#3322).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SwarmRewindReport {
    pub root_id: String,
    pub target_kind: String,
    pub dry_run: bool,
    pub already_rewound: bool,
    pub root_contaminated: bool,
    pub descendants_stamped: usize,
    pub descendants_already_contaminated: usize,
    pub descendants_skipped_system_only: usize,
    pub descendants_total: usize,
    pub routines_requested: usize,
    pub routines_frozen: usize,
    pub frozen_routine_ids: Vec<String>,
    pub auto_discovered_routine_ids: Vec<String>,
    pub signed_event_id: Option<String>,
    pub cost: SwarmRewindCost,
    pub truncated: bool,
    pub max_depth_reached: usize,
    pub include_recall_consumers: bool,
    pub recall_consumers_found: usize,
}

// ---- Reown DTOs ------------------------------------------------------------

/// Which rows a `reown` sweep selects (#3124 R4 / #3694).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReownSelect {
    Owned,
    #[default]
    OnlyUnowned,
    All,
}

impl ReownSelect {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owned => "owned",
            Self::OnlyUnowned => "only_unowned",
            Self::All => "all",
        }
    }
}

/// One row selected by a `reown` sweep (#3694).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReownChange {
    pub id: String,
    pub from: Option<String>,
}

/// Maximum `changes` entries retained in a [`ReownReport`] (#3694).
pub const REOWN_REPORT_MAX_CHANGES: usize = 200;

/// Outcome of a `reown` sweep (#1709 / #3694).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReownReport {
    pub matched: usize,
    pub rewritten: usize,
    pub dry_run: bool,
    #[serde(default)]
    pub select: ReownSelect,
    #[serde(default)]
    pub owners: BTreeMap<String, usize>,
    #[serde(default)]
    pub changes: Vec<ReownChange>,
    #[serde(default)]
    pub changes_omitted: usize,
}

/// Fold one selected row into `report` (shared by both backends, #3694).
pub fn reown_plan_push(report: &mut ReownReport, id: String, from: Option<String>) {
    report.matched = report.matched.saturating_add(1);
    if let Some(owner) = from.as_deref().filter(|o| !o.is_empty()) {
        let n = report.owners.entry(owner.to_string()).or_insert(0);
        *n = n.saturating_add(1);
    }
    if report.changes.len() < REOWN_REPORT_MAX_CHANGES {
        report.changes.push(ReownChange {
            id,
            from: from.filter(|o| !o.is_empty()),
        });
    } else {
        report.changes_omitted = report.changes_omitted.saturating_add(1);
    }
}

// ---- Erasure, auth, pubkey history, pending actions, governance, visibility -

/// How a deleted/forgotten row was erased.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErasureKind {
    KeyDestroyed,
    RowDeletedTombstoned,
}

impl ErasureKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeyDestroyed => "key-destroyed",
            Self::RowDeletedTombstoned => "row-deleted-tombstoned",
        }
    }
}

/// Outcome of binding a per-agent API key digest (#3474 / #3535).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a bind outcome that is discarded cannot distinguish an enrolment \
              from a refused re-point"]
pub enum BindApiKeyOutcome {
    Bound,
    AlreadyBoundToSameAgent,
    DigestBoundToAnotherAgent,
}

/// Outcome of `revoke_unless_last` (#3529).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeUnlessLastOutcome {
    Revoked { bindings_removed: usize },
    WouldEmptyRegistry,
}

/// Retention window for admitted attested-write fingerprints (#3419).
pub const ATTESTED_WRITE_LEDGER_RETAIN_SECS: i64 =
    2 * crate::identity::attest::ATTEST_CREATED_AT_SKEW_SECS;

/// One versioned row from `agent_pubkey_history`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPubkeyVersion {
    pub agent_id: String,
    pub version: i64,
    pub pubkey_b64: String,
    pub bind_authority: String,
    pub proof_nonce: Option<String>,
    pub bound_at: String,
    pub superseded_at: Option<String>,
}

/// Timestamp-eligible historical public-key candidates for attestation verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationPubkeyAt {
    pub candidate_pubkeys_b64: Vec<String>,
    pub history_exists: bool,
}

/// One key hand-off of a verified lineage chain replayed during restore (#10027).
pub(crate) struct LineageRebindStep {
    pub(crate) pubkey_b64: String,
    pub(crate) proof: crate::identity::pubkey_bind::PossessionProof,
    pub(crate) bound_at: String,
}

/// Outcome of a federated pending-action approval (#4025).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FederatedApproveOutcome {
    Executed(Option<String>),
    VotePending { votes: usize, quorum: u32 },
    AlreadyApproved,
    AlreadyApprovedUnmarked,
    NotFound,
    Refused(String),
}

/// Execute arm passed to an execute-time owner gate (#8564).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecuteArm {
    Delete,
    TierBump,
}

/// Authority scope for contamination stamping (#3324 / #3124).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StampAuthority<'a> {
    Admin,
    Caller(&'a str),
}

/// Read-time handling policy for an undecryptable at-rest envelope (#2383).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecryptFailurePolicy {
    FailClosed,
    SkipRow,
}

/// 4-tuple of visibility prefixes: `(private, team, unit, org)`.
pub(crate) type VisibilityPrefixes = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// Classification of one level's `require_approval_above_depth` threshold (#4357).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDepthLevelState {
    Missing,
    OmitsField,
    NullKey,
    Explicit(u32),
    Corrupt,
}

/// Walk decision for one approval-depth chain level (#4357).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDepthLevel {
    Threshold(u32),
    Continue,
    Stop,
}

/// Shared walk accumulator for `require_approval_above_depth` (#4357).
#[derive(Debug, Default)]
pub struct ApprovalDepthWalk {
    saw_corrupt: bool,
    stopped: bool,
}

impl ApprovalDepthWalk {
    pub fn step(&mut self, state: ApprovalDepthLevelState) -> Option<u32> {
        if self.stopped {
            return None;
        }
        if state == ApprovalDepthLevelState::Corrupt {
            self.saw_corrupt = true;
        }
        match approval_depth_level_decision(state) {
            ApprovalDepthLevel::Threshold(n) => Some(n),
            ApprovalDepthLevel::Continue => None,
            ApprovalDepthLevel::Stop => {
                self.stopped = true;
                None
            }
        }
    }

    #[must_use]
    pub fn is_done(&self) -> bool {
        self.stopped
    }

    #[must_use]
    pub fn finish(self) -> Option<u32> {
        self.saw_corrupt.then_some(0)
    }
}

/// Per-level decision for `require_approval_above_depth` (#4357).
#[must_use]
pub fn approval_depth_level_decision(state: ApprovalDepthLevelState) -> ApprovalDepthLevel {
    match state {
        ApprovalDepthLevelState::Explicit(n) => ApprovalDepthLevel::Threshold(n),
        ApprovalDepthLevelState::OmitsField => ApprovalDepthLevel::Stop,
        ApprovalDepthLevelState::Missing
        | ApprovalDepthLevelState::NullKey
        | ApprovalDepthLevelState::Corrupt => ApprovalDepthLevel::Continue,
    }
}

/// One namespace whose bound standard has corrupt `metadata.governance` (#4285).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorruptStandard {
    pub namespace: String,
    pub standard_id: String,
    pub error: String,
}

/// Value-free reason why a bound standard's metadata is corrupt (#4285).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorruptReason {
    MetadataNotJson {
        category: &'static str,
        line: usize,
        column: usize,
    },
    MetadataNotObject,
    GovernanceShape {
        category: &'static str,
        line: usize,
        column: usize,
    },
}

fn serde_category(e: &serde_json::Error) -> &'static str {
    use serde_json::error::Category;
    match e.classify() {
        Category::Io => "io",
        Category::Syntax => "syntax",
        Category::Data => "data",
        Category::Eof => "eof",
    }
}

impl CorruptReason {
    #[must_use]
    pub fn from_governance_error(e: &serde_json::Error) -> Self {
        Self::GovernanceShape {
            category: serde_category(e),
            line: e.line(),
            column: e.column(),
        }
    }

    #[must_use]
    pub(crate) fn from_metadata_error(e: &serde_json::Error) -> Self {
        Self::MetadataNotJson {
            category: serde_category(e),
            line: e.line(),
            column: e.column(),
        }
    }
}

impl std::fmt::Display for CorruptReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MetadataNotJson {
                category,
                line,
                column,
            } => write!(
                f,
                "metadata is not valid JSON ({category} error, line {line}, column {column})"
            ),
            Self::MetadataNotObject => f.write_str("metadata is not a JSON object"),
            Self::GovernanceShape {
                category,
                line,
                column,
            } => write!(
                f,
                "metadata.governance does not deserialize ({category} error, line {line}, \
                 column {column})"
            ),
        }
    }
}

/// Classification of a bound standard's metadata (#4285).
#[derive(Debug, Clone, PartialEq)]
pub enum StandardMetadata {
    NoGovernance,
    Policy(Box<GovernancePolicy>, serde_json::Value),
    Corrupt(CorruptReason),
}

/// Classify one level's approval-depth threshold from [`StandardMetadata`] (#4357).
#[must_use]
pub fn approval_depth_level_state(class: &StandardMetadata) -> ApprovalDepthLevelState {
    match class {
        StandardMetadata::Corrupt(_) => ApprovalDepthLevelState::Corrupt,
        StandardMetadata::NoGovernance => ApprovalDepthLevelState::Missing,
        StandardMetadata::Policy(_, raw) => match raw.get("require_approval_above_depth") {
            None => ApprovalDepthLevelState::OmitsField,
            Some(serde_json::Value::Null) => ApprovalDepthLevelState::NullKey,
            Some(v) => match v.as_u64() {
                Some(n) => ApprovalDepthLevelState::Explicit(u32::try_from(n).unwrap_or(0)),
                None => ApprovalDepthLevelState::Corrupt,
            },
        },
    }
}

// ---- Child submodules (kept <= 850 LOC each without touching store/mod.rs) -

pub(crate) mod find_paths;
pub(crate) mod governance_helpers;
pub(crate) mod pubkey_helpers;
pub(crate) mod storage_error;
pub(crate) mod visibility_gates;

pub use find_paths::{FindPathsTraversal, TraversalBudgetExceeded};
pub use governance_helpers::{
    classify_standard_metadata, classify_standard_metadata_text, classify_standard_metadata_value,
    warn_corrupt_governance_standards,
};
pub(crate) use governance_helpers::{corrupt_standard_of, warn_corrupt_standard};
#[cfg(feature = "sal-postgres")]
pub(crate) use pubkey_helpers::downgrade_registration_attestation;
pub(crate) use pubkey_helpers::{
    select_agent_pubkey_version_at, select_agent_pubkey_versions_for_attestation,
    strip_unproven_agent_pubkey_binding, validate_agent_pubkey_transition_time,
};
pub use storage_error::StorageError;
#[cfg(test)]
pub(crate) use visibility_gates::emit_why_trace_signal;
pub use visibility_gates::{
    consult_authorship_immutable_gate, consult_why_trace_gate, consult_why_trace_gate_inbound,
    require_immutable_authorship_enabled, require_why_trace_enabled,
};

// ---- Remaining small pure SAL helpers (W3A-0b) -----------------------------

/// Canonical signable bytes for a `substrate.crypto_erase` attestation (#1956).
#[must_use]
pub fn crypto_erase_signable_bytes(
    memory_id: &str,
    kind: ErasureKind,
    actor: &str,
    erased_at: &str,
) -> Vec<u8> {
    const DOMAIN: &[u8] = b"crypto-erase-v1\x00";
    let kind_str = kind.as_str();
    let mut bytes = Vec::with_capacity(
        DOMAIN.len() + memory_id.len() + kind_str.len() + actor.len() + erased_at.len() + 3,
    );
    bytes.extend_from_slice(DOMAIN);
    bytes.extend_from_slice(memory_id.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(kind_str.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(actor.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(erased_at.as_bytes());
    bytes
}

/// Canonical signable bytes for a forget tombstone (domain tag + body; #10074).
#[must_use]
pub fn forget_tombstone_signable_bytes(
    memory_id: &str,
    namespace: &str,
    forgotten_at: &str,
) -> Vec<u8> {
    crate::governance::daemon_signer::preimage(
        crate::governance::daemon_signer::DaemonDomain::Tombstone,
        &crate::models::sal_pure::forget_tombstone_signing_body(memory_id, namespace, forgotten_at),
    )
}

/// Canonical audit payload for one non-dry-run reown (#3124).
#[must_use]
pub fn reown_audit_payload(
    namespace: Option<&str>,
    to_id: &str,
    select: ReownSelect,
    rewritten: usize,
) -> String {
    format!(
        "{}|{}|{to_id}|{}|{rewritten}",
        crate::signed_events::event_types::MEMORY_REOWNED,
        namespace.unwrap_or(crate::models::vocab::REOWN_ALL_NAMESPACES_TOKEN),
        select.as_str()
    )
}

/// Canonical bytes committed by a `swarm.rewind` signed event (#3322/#3327).
///
/// # Errors
///
/// Propagates serialization failures instead of committing an empty digest.
pub(crate) fn swarm_rewind_audit_payload(
    root_id: &str,
    target_kind: &str,
    contaminated: usize,
    routines_frozen: usize,
    issued_by: &str,
    timestamp: &str,
) -> anyhow::Result<Vec<u8>> {
    let canonical = serde_json::json!({
        "action": crate::governance::action_labels::SWARM_REWIND,
        "root_id": root_id,
        (crate::models::vocab::SWARM_REWIND_TARGET_KIND_KEY): target_kind,
        "contaminated_count": contaminated,
        (crate::models::vocab::SWARM_REWIND_ROUTINES_FROZEN_KEY): routines_frozen,
        "issued_by": issued_by,
        "timestamp": timestamp,
    });
    Ok(serde_json::to_vec(&canonical)?)
}

/// Logical plaintext of a stored row (content or opened at-rest envelope; #4206).
#[must_use]
pub(crate) fn preimage_plaintext(
    content: &str,
    envelope: Option<&[u8]>,
    owner_agent_id: &str,
) -> Option<String> {
    match envelope {
        None => Some(content.to_owned()),
        Some(bytes) => crate::encryption::open_content(bytes, owner_agent_id).ok(),
    }
}

/// Typed error for an illegal lifecycle state transition.
#[derive(Debug, Clone)]
pub struct InvalidTransition {
    pub id: String,
    pub from: LifecycleState,
    pub to: LifecycleState,
}

impl std::fmt::Display for InvalidTransition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CONFLICT: illegal lifecycle transition for memory {}: {} -> {} is not permitted",
            self.id, self.from, self.to
        )
    }
}

impl std::error::Error for InvalidTransition {}

/// Canonical [`InvalidTransition`] when a consolidation source becomes hidden (#3691).
#[must_use]
pub fn consolidate_source_hidden(id: &str) -> InvalidTransition {
    InvalidTransition {
        id: id.to_string(),
        from: LifecycleState::Quarantined,
        to: LifecycleState::Tombstoned,
    }
}

/// Compute the 4-tuple of visibility prefixes for an agent position.
#[must_use]
pub(crate) fn compute_visibility_prefixes(as_agent: Option<&str>) -> VisibilityPrefixes {
    let Some(ns) = as_agent else {
        return (None, None, None, None);
    };
    let ancestors = crate::models::namespace_ancestors(ns);
    let p = ancestors.first().cloned();
    let t = ancestors.get(1).cloned();
    let u = ancestors.get(2).cloned();
    let o = ancestors.get(3).cloned();
    (p, t, u, o)
}

/// Build the parameterised SQL visibility `AND (...)` clause shared by both backends.
#[must_use]
pub(crate) fn visibility_clause(
    style: crate::visibility::SqlParamStyle,
    start: usize,
    caller_ph: usize,
    table_alias: &str,
) -> String {
    let private_ph = style.text_param(start);
    let team_ph = style.text_param(start + 1);
    let unit_ph = style.text_param(start + 2);
    let org_ph = style.text_param(start + 3);
    let caller_ph = style.text_param(caller_ph);
    let ta = table_alias;
    format!(
        "AND (\
            {private_ph} IS NULL \
            OR {ta}.scope_idx = 'collective' \
            OR ({ta}.scope_idx = 'private' AND {caller_ph} IS NOT NULL AND ({ta}.agent_id_idx = {caller_ph} OR {ta}.target_agent_id_idx = {caller_ph})) \
            OR ({ta}.scope_idx = 'team' AND {team_ph} IS NOT NULL AND ({ta}.namespace = {team_ph} OR {ta}.namespace LIKE replace(replace({team_ph}, '%', '\\%'), '_', '\\_') || '/%' ESCAPE '\\')) \
            OR ({ta}.scope_idx = 'unit' AND {unit_ph} IS NOT NULL AND ({ta}.namespace = {unit_ph} OR {ta}.namespace LIKE replace(replace({unit_ph}, '%', '\\%'), '_', '\\_') || '/%' ESCAPE '\\')) \
            OR ({ta}.scope_idx = 'org'  AND {org_ph}  IS NOT NULL AND ({ta}.namespace = {org_ph}  OR {ta}.namespace LIKE replace(replace({org_ph}, '%', '\\%'), '_', '\\_') || '/%' ESCAPE '\\'))\
        )"
    )
}

/// `true` when `AI_MEMORY_STRICT_DECRYPT_READS` (or effective policy) forces
/// uniform fail-closed decrypt handling (#2383).
#[must_use]
pub fn strict_decrypt_reads_enabled() -> bool {
    if let Some(enabled) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.strict_decrypt_reads)
    {
        return enabled;
    }
    use crate::models::vocab::ENV_STRICT_DECRYPT_READS;
    std::env::var(ENV_STRICT_DECRYPT_READS)
        .map(|v| {
            let v = v.trim();
            v == "1"
                || v.eq_ignore_ascii_case("true")
                || v.eq_ignore_ascii_case("yes")
                || v.eq_ignore_ascii_case("on")
        })
        .unwrap_or(false)
}
