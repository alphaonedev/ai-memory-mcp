// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! # Storage Abstraction Layer (SAL) — thin root re-export hub
//!
//! Pure backend-agnostic SAL traits, types, errors, reports, and helpers live
//! in the workspace crate `ai-memory-sal` (`#10749` Phase 3C Wave 3).
//! Concrete `SQLite` / `PostgreSQL` adapters (`sqlite`, `postgres`,
//! `postgres_*`, `embed_cas`, and `sal_notify_hooks`) remain here in L3b.

#![allow(dead_code)]
#![allow(clippy::doc_lazy_continuation)]

// ---- Backend-agnostic Phase 3A SAL leaf modules (always compiled) ----------
#[allow(unused_imports)]
pub(crate) use ai_memory_sal::sal_a2a;
#[allow(unused_imports)]
pub(crate) use ai_memory_sal::sal_admission_hook;
#[allow(unused_imports)]
pub(crate) use ai_memory_sal::sal_attest;
pub(crate) use ai_memory_sal::sal_bulk_row_error;
pub(crate) use ai_memory_sal::sal_curator_reports;
pub(crate) use ai_memory_sal::sal_embed;
pub(crate) use ai_memory_sal::sal_hooks;
pub(crate) mod sal_notify_hooks;
pub(crate) use ai_memory_sal::sal_portability;
pub(crate) use ai_memory_sal::sal_portability_dto;
#[allow(unused_imports)]
pub(crate) use ai_memory_sal::sal_quarantine;
#[allow(unused_imports)]
pub(crate) use ai_memory_sal::sal_record_stop;
pub(crate) use ai_memory_sal::sal_reflect;
#[allow(unused_imports)]
pub(crate) use ai_memory_sal::sal_routine_plan;
#[allow(unused_imports)]
pub(crate) use ai_memory_sal::sal_schema;
#[allow(unused_imports)]
pub(crate) use ai_memory_sal::sal_signals;
#[allow(unused_imports)]
pub(crate) use ai_memory_sal::sal_signing;
#[allow(unused_imports)]
pub(crate) use ai_memory_sal::sal_snapshot_file;
#[allow(unused_imports)]
pub(crate) use ai_memory_sal::sal_sql_consts;
#[allow(unused_imports)]
pub(crate) use ai_memory_sal::sal_sync_seq;
pub(crate) use ai_memory_sal::sal_transcript;
#[allow(unused_imports)]
pub(crate) use ai_memory_sal::sal_types;
#[allow(unused_imports)]
pub(crate) use ai_memory_sal::sal_workflows;
#[cfg(all(feature = "sal", any(test, feature = "test-support")))]
#[doc(hidden)]
pub use sal_notify_hooks::test_api as sal_notify_hooks_test_api;

#[cfg(feature = "sal")]
pub use ai_memory_sal::identity_sal;
#[cfg(feature = "sal")]
pub mod sqlite;

/// v1.0.0 #8907 — the compare-and-set vector write of a re-embed.
#[cfg(feature = "sal")]
pub mod embed_cas;

/// v1.0.0 #10021 — the PostgreSQL-native backup artifact: signed manifest,
/// verifier, and 0600 artifact file helper.
#[cfg(feature = "sal")]
pub use ai_memory_sal::native_backup;

/// L3 SAL wiring for [`crate::role_grounding`] (#8443 / #10749).
#[cfg(feature = "sal")]
pub use ai_memory_sal::namespace_owner_via_store;
#[cfg(feature = "sal")]
pub use ai_memory_sal::role_grounding;

#[cfg(all(feature = "sal", feature = "sal-postgres"))]
pub use ai_memory_store_postgres::postgres;

/// v1.0.0 SAL parity cluster (#3174 / #3175 / #3177 / #3180).
#[cfg(all(feature = "sal", feature = "sal-postgres"))]
#[allow(unused_imports)]
pub(crate) use ai_memory_store_postgres::postgres_parity;

/// v1.0.0 #3288 — postgres half of the bounded, keyset-paged admin export.
#[cfg(all(feature = "sal", feature = "sal-postgres"))]
#[allow(unused_imports)]
pub(crate) use ai_memory_store_postgres::postgres_export_page;

/// #10034 — postgres half of the `memory_atom_columns[]` restore sidecar.
#[cfg(all(feature = "sal", feature = "sal-postgres"))]
#[allow(unused_imports)]
pub(crate) use ai_memory_store_postgres::postgres_atom_columns;

/// v1.0.0 #3525 — the probe ladder for the migration advisory lock.
#[cfg(all(feature = "sal", feature = "sal-postgres"))]
#[allow(unused_imports)]
pub(crate) use ai_memory_sal::pg_migration_lock;

/// #9933 — the embedding-dimension migrate decision.
#[cfg(feature = "sal")]
pub use ai_memory_sal::embedding_dim_policy;

/// #4026 — the outcome type of `MemoryStore::apply_remote_signal`.
#[cfg(feature = "sal")]
pub use ai_memory_sal::RemoteSignalApply;
/// #1955 [P1][R45] — substrate record-stop actuator + signed stop-attestation.
#[cfg(feature = "sal")]
pub use ai_memory_sal::record_stop;

#[cfg(feature = "sal")]
pub use ai_memory_sal::auth;
#[cfg(feature = "sal")]
pub use ai_memory_sal::caller_context;
#[cfg(feature = "sal")]
pub use ai_memory_sal::error;
#[cfg(feature = "sal")]
pub use ai_memory_sal::outcomes;
#[cfg(feature = "sal")]
pub use ai_memory_sal::query;
#[cfg(feature = "sal")]
pub use ai_memory_sal::traits;
#[cfg(feature = "sal")]
pub use ai_memory_sal::types;

#[cfg(feature = "sal")]
pub use ai_memory_sal::{
    AdminImportOutcome, AdminImportRequest, ApproveOutcome, ArchiveImportOutcome,
    ArchivedMemoryRow, AtomColumnsApplied, AtomColumnsDto, BoxBackendError, CallerContext,
    Capabilities, CaptureTurnResult, CaptureTurnWrite, DELETE_LINK_ENDPOINT_SOURCE,
    DELETE_LINK_ENDPOINT_TARGET, DELETE_LINK_SOURCE_LOOKUP, DELETE_LINK_TARGET_LOOKUP,
    DELETE_LINK_UNREADABLE_OWNER, EXECUTE_PENDING_ACTION, FEDERATION_APPLY_ARCHIVE,
    FEDERATION_APPLY_DELETION, FEDERATION_APPLY_LINK, FEDERATION_APPLY_RESTORE,
    FEDERATION_MERGE_INBOUND, FEDERATION_NONCE_CLAIM_CAPABILITY, Filter, GovernedAction,
    InboundTaintOp, InvalidationDependent, KgBackend, KgInvalidateRow, KgQueryRow, KgTimelineRow,
    LineageImportOutcome, LineageImportRequest, LinkAdmission, LinkEndpoint, LinkRestoreGates,
    LinkRestoreOutcome, MemoryStore, MemoryStoreArchivePortability, MemoryStoreBatchEmbed,
    MemoryStoreCognition, MemoryStoreCoordination, MemoryStoreCore, MemoryStoreFederation,
    MemoryStoreGovernance, MemoryStoreIdentity, MemoryStoreIntrospectionKg, MemoryStoreSafety,
    MetadataEq, NamespaceStandardBinding, NamespaceStandardOp, NotifyOutcome, OP_READ_ATOM_COLUMNS,
    OutboundReflectsOn, PoolConfig, PruneReport, REASON_CLEAR_STANDARD_UNRESOLVABLE,
    ReflectionExportBundle, ReflectionOrigin, RejectOutcome, ReplayTranscriptEntry, StoreError,
    StoreResult, Transaction, Transcript, UNDO_IN_PLACE_EDIT_ACTION, UndoOutcome, UpdatePatch,
    VerifyFilter, VerifyLinkReport, VerifyReport, atom_columns_store_err,
    authorize_clear_namespace_standard, authorize_namespace_standard_mutation,
    authorize_namespace_standard_mutation_for, cid_verify_fields, consolidation_version_conflict,
    delete_link_gate, delete_link_gate_with_mode, integrity_findings, prove_possession_via_store,
    reason_clear_standard_not_owner, reject_unattributed_space, require_atom_columns_admin,
    restamp_imported_agent_id, run_embedding_backfill_on_store, set_refusal_to_store_err,
    validate_consolidation_input,
};

/// #9466 — root wrapper so the test-only read fault hook stays beside
/// `delete_link_owner_9466` while `ai-memory-sal` stays backend- and test-hook-free.
#[cfg(feature = "sal")]
#[must_use]
pub(crate) fn delete_link_owner_sql(id: &str, sql: &'static str) -> &'static str {
    #[cfg(test)]
    if delete_link_owner_9466::take_read_fault(id) {
        return delete_link_owner_9466::READ_FAULT_SQL;
    }
    let _ = id;
    sql
}

#[cfg(all(test, feature = "sal"))]
mod mod_tests;

#[cfg(all(test, feature = "sal"))]
#[path = "traits/pull_read_tests.rs"]
mod pull_read_tests;

#[cfg(all(test, feature = "sal"))]
pub(crate) use ai_memory_sal::delete_link_owner_9466;

#[cfg(all(test, feature = "sal"))]
pub(crate) use ai_memory_core::models::config_section_types::{
    DEFAULT_ACQUIRE_TIMEOUT_SECS, DEFAULT_MAX_CONNECTIONS, DEFAULT_MIN_CONNECTIONS,
};
