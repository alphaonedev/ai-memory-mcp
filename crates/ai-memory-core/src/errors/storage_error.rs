// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 backend-agnostic substrate error envelope (`StorageError`, `LinkEnd`).
//!
//! Lifted out of `crate::store::sal_types::storage_error` (L3) into L0 so
//! `crate::errors::MemoryError` downcasts `StorageError` with zero upward
//! edges. Zero `rusqlite`/`sqlx` dependencies; re-exported verbatim by
//! `crate::store::sal_types`, `crate::storage::error`, and `crate::storage`.

pub use crate::models::vocab::{
    LINK_CYCLE_ERR_PREFIX, LINK_FORWARD_TIMESTAMP_ERR_PREFIX, LINK_PERMISSION_DENIED_ERR_PREFIX,
};

/// Identifies which end of a link a missing-memory refusal refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkEnd {
    Source,
    Target,
}

/// Typed substrate-layer error categories mapped to canonical HTTP statuses and
/// stable error slugs via [`Self::code`].
#[derive(Debug, Clone)]
pub enum StorageError {
    /// Memory id (or link source/target memory id) does not resolve to a row.
    MemoryNotFound { id: String, role: Option<LinkEnd> },
    /// Pending-action lookup miss in the approvals path.
    PendingActionNotFound { pending_id: String },
    /// Truncated id prefix matches multiple memories.
    AmbiguousIdPrefix {
        prefix: String,
        candidates: Vec<String>,
    },
    /// Caller-supplied argument failed substrate validation.
    InvalidArgument { reason: String },
    /// Pending action exists but cannot be executed in its current status.
    PendingActionStateInvalid {
        #[allow(dead_code)] // Carried for future typed handlers.
        pending_id: String,
        status: String,
    },
    /// Substrate-level link permission denied.
    LinkPermissionDenied { reason: String },
    /// Adding the proposed `reflects_on` edge would close a cycle in the DAG.
    LinkReflectionCycle {
        source_id: String,
        target_id: String,
    },
    /// Pass-0 lineage-DAG forward-timestamp refusal (`older -> newer`) carrying
    /// the actual provenance relation name (#10843).
    LinkForwardTimestamp {
        source_id: String,
        target_id: String,
        relation: String,
    },
    /// Approver-on-behalf laundering refused (S5-H4).
    ApproverLaundering {
        pending_id: String,
        claimed: String,
        requester: String,
    },
    /// Approved pending replay refused because current admission denies it (#4419).
    PendingReplayAdmissionDenied {
        pending_id: String,
        namespace: String,
        reason: String,
    },
    /// Title / uniqueness conflict.
    UniqueConflict { reason: String },
    /// Restore-from-archive would overwrite an active-table row.
    ArchiveRestoreCollision { id: String },
    /// Restore-from-archive collided with a still-live active row whose archived
    /// entry is an `in_place_edit` undo snapshot (#10843).
    ArchiveRestoreInPlaceEditCollision { id: String },
    /// Archive supersede transaction did not affect the expected row.
    ArchiveSupersedeFailed { archived_id: String },
    /// SQLCipher build started without a passphrase.
    SqlcipherMissingPassphrase,
    /// Mutating write refused because the record-stop actuator is engaged (#1955).
    RecordStopped { issued_by: String, scope: String },
    /// Mutating write refused because record-stop state could not be read (#3877).
    RecordStopIndeterminate { reason: String },
    /// Mutating write refused because flat audit trail failed under require mode (#4400).
    AuditTrailUnavailable { reason: String },
    /// Mutating write refused because schema version moved ahead of this binary (#5035).
    SchemaAheadOfBinary { detail: String },
    /// `find_paths` traversal refused because it exceeded `FIND_PATHS_MAX_PREFIXES` (#3196).
    TraversalBudgetExceeded,
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemoryNotFound { id, role: None } => write!(f, "memory not found: {id}"),
            Self::MemoryNotFound {
                id,
                role: Some(LinkEnd::Source),
            } => write!(f, "source memory not found: {id}"),
            Self::MemoryNotFound {
                id,
                role: Some(LinkEnd::Target),
            } => write!(f, "target memory not found: {id}"),
            Self::PendingActionNotFound { pending_id } => {
                write!(f, "pending action not found: {pending_id}")
            }
            Self::AmbiguousIdPrefix { prefix, candidates } => write!(
                f,
                "ambiguous ID prefix '{prefix}': {n} matches\n{ids}",
                n = candidates.len(),
                ids = candidates.join("\n"),
            ),
            Self::InvalidArgument { reason } => write!(f, "{reason}"),
            Self::PendingActionStateInvalid { status, .. } => {
                write!(f, "cannot execute non-approved action (status={status})")
            }
            Self::LinkPermissionDenied { reason } => {
                write!(f, "{LINK_PERMISSION_DENIED_ERR_PREFIX}: {reason}")
            }
            Self::LinkReflectionCycle {
                source_id,
                target_id,
            } => write!(
                f,
                "{LINK_CYCLE_ERR_PREFIX}: \
                 {source_id} --reflects_on--> {target_id} would close a cycle",
            ),
            Self::LinkForwardTimestamp {
                source_id,
                target_id,
                relation,
            } => write!(
                f,
                "{LINK_FORWARD_TIMESTAMP_ERR_PREFIX}: \
                 {source_id} --{relation}--> {target_id} points from an older memory to a newer memory",
            ),
            Self::ApproverLaundering {
                pending_id,
                claimed,
                requester,
            } => write!(
                f,
                "approver-on-behalf laundering refused: payload agent_id '{claimed}' \
                 != requested_by '{requester}' (pending_id={pending_id})",
            ),
            Self::PendingReplayAdmissionDenied {
                pending_id,
                namespace,
                reason,
            } => write!(
                f,
                "pending replay admission denied in '{namespace}' (pending_id={pending_id}): {reason}",
            ),
            Self::UniqueConflict { reason } => write!(f, "{reason}"),
            Self::ArchiveRestoreCollision { id } => write!(
                f,
                "cannot restore: memory {id} already exists in active table (would overwrite)",
            ),
            Self::ArchiveRestoreInPlaceEditCollision { id } => write!(
                f,
                "cannot restore: memory {id} already exists in active table \
                 (archive_reason='in_place_edit'); use undo_in_place_edit \
                 (`ai-memory undo-edit {id}`) or memory_update instead",
            ),
            Self::ArchiveSupersedeFailed { archived_id } => {
                write!(f, "supersede archive failed for {archived_id}")
            }
            Self::SqlcipherMissingPassphrase => write!(
                f,
                "sqlcipher build requires a passphrase \
                 (--db-passphrase-file or AI_MEMORY_DB_PASSPHRASE)",
            ),
            Self::RecordStopped { issued_by, scope } => write!(
                f,
                "substrate record plane stopped by {issued_by} (scope={scope}); \
                 mutating operations refused until resume",
            ),
            Self::RecordStopIndeterminate { reason } => write!(
                f,
                "substrate record-stop state could not be read (fail-closed; \
                 mutating operation refused, retry): {reason}",
            ),
            Self::AuditTrailUnavailable { reason } => f.write_str(reason),
            Self::SchemaAheadOfBinary { detail } => f.write_str(detail),
            Self::TraversalBudgetExceeded => {
                write!(
                    f,
                    "{}",
                    crate::models::sal_pure::find_paths_budget_exceeded_message()
                )
            }
        }
    }
}

impl std::error::Error for StorageError {}

impl StorageError {
    /// Canonical stable error slug for each variant (ARCH-9).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::MemoryNotFound { .. } => crate::errors::error_codes::NOT_FOUND,
            Self::PendingActionNotFound { .. } => {
                crate::errors::error_codes::PENDING_ACTION_NOT_FOUND
            }
            Self::AmbiguousIdPrefix { .. } => crate::errors::error_codes::AMBIGUOUS_ID_PREFIX,
            Self::InvalidArgument { .. } => crate::errors::error_codes::INVALID_ARGUMENT,
            Self::PendingActionStateInvalid { .. } => {
                crate::errors::error_codes::PENDING_ACTION_STATE_INVALID
            }
            Self::LinkPermissionDenied { .. } => crate::errors::error_codes::LINK_PERMISSION_DENIED,
            Self::LinkReflectionCycle { .. } => crate::errors::error_codes::LINK_REFLECTION_CYCLE,
            Self::LinkForwardTimestamp { .. } => crate::errors::error_codes::LINK_FORWARD_TIMESTAMP,
            Self::ApproverLaundering { .. } => crate::errors::error_codes::APPROVER_LAUNDERING,
            Self::PendingReplayAdmissionDenied { .. } => {
                crate::errors::error_codes::GOVERNANCE_REFUSED
            }
            Self::UniqueConflict { .. } => crate::errors::error_codes::UNIQUE_CONFLICT,
            Self::ArchiveRestoreCollision { .. }
            | Self::ArchiveRestoreInPlaceEditCollision { .. } => {
                crate::errors::error_codes::ARCHIVE_RESTORE_COLLISION
            }
            Self::ArchiveSupersedeFailed { .. } => {
                crate::errors::error_codes::ARCHIVE_SUPERSEDE_FAILED
            }
            Self::SqlcipherMissingPassphrase => {
                crate::errors::error_codes::SQLCIPHER_MISSING_PASSPHRASE
            }
            Self::RecordStopped { .. } => crate::errors::error_codes::RECORD_STOPPED,
            Self::RecordStopIndeterminate { .. } => {
                crate::errors::error_codes::RECORD_STOP_INDETERMINATE
            }
            Self::AuditTrailUnavailable { .. } => {
                crate::errors::error_codes::AUDIT_TRAIL_UNAVAILABLE
            }
            Self::SchemaAheadOfBinary { .. } => crate::errors::error_codes::SCHEMA_AHEAD_OF_BINARY,
            Self::TraversalBudgetExceeded => crate::errors::error_codes::TRAVERSAL_BUDGET_EXCEEDED,
        }
    }
}
