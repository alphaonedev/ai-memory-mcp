// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3a backend-agnostic Storage Abstraction Layer (SAL) traits, types, errors,
//! and reports for `ai-memory` (#10749 Phase 3C Wave 3).
//!
//! Depends only on `ai-memory-core` (L0), `ai-memory-security` (L1), and
//! `ai-memory-a2a` (L0), plus pure Rust utilities — zero concrete `SQLite` or
//! `PostgreSQL` backend dependencies.

#![recursion_limit = "512"]
#![forbid(unsafe_code)]
// Match root `src/lib.rs` while L3a modules carry pre-existing pedantic/all
// backlog; the later attribute re-denies `clippy::disallowed_methods` (#10176).
#![allow(clippy::pedantic)]
#![deny(clippy::disallowed_methods)]
// #10830 (`ARCH-06`) — narrow legacy allowances replacing blanket `clippy::all`.
#![allow(
    clippy::doc_lazy_continuation,
    clippy::large_enum_variant,
    clippy::too_many_arguments,
    clippy::type_complexity
)]

// Shared L0/L1 constants re-exported for L3a SAL modules.
pub use ai_memory_core::{
    DEFAULT_NAMESPACE, DEFAULT_REFLECTION_MAX_DEPTH_CAP, INBOX_NAMESPACE_PREFIX,
    LEGACY_INBOX_NAMESPACE_PREFIX, META_KEY_AGENT_ID, META_KEY_CONSOLIDATED_FROM_AGENTS,
    META_KEY_GOVERNANCE, META_KEY_RECIPIENT_AGENT_ID, META_KEY_SCOPE, META_KEY_TARGET_AGENT_ID,
    OP_CLEAR_NAMESPACE_STANDARD, OP_SET_NAMESPACE_STANDARD, SECS_PER_DAY, SECS_PER_HOUR,
    SECS_PER_WEEK,
};
pub use ai_memory_security::{HEADER_AGENT_ID, PKG_VERSION, REDACTED_PLACEHOLDER};

// Re-export L0 modules under `crate::` so moved L3a modules keep short paths.
pub use ai_memory_core::build_features;
pub use ai_memory_core::claim;
pub use ai_memory_core::color;
pub use ai_memory_core::content_patch;
pub use ai_memory_core::durability;
pub use ai_memory_core::errors;
pub use ai_memory_core::harness;
pub use ai_memory_core::kg;
pub use ai_memory_core::log_paths;
pub use ai_memory_core::models;
pub use ai_memory_core::notify_dedup;
pub use ai_memory_core::parsing;
pub use ai_memory_core::partition;
pub use ai_memory_core::profile;
pub use ai_memory_core::replication;
pub use ai_memory_core::retention;
pub use ai_memory_core::sizes;
pub use ai_memory_core::stop_signal;
pub use ai_memory_core::toon;
pub use ai_memory_core::url_display;
pub use ai_memory_core::validate;
pub use ai_memory_core::visibility;
pub use ai_memory_core::write_receipt;
pub use ai_memory_core::yaml_frontmatter;

// Re-export L1 modules under `crate::` so moved L3a modules keep short paths.
pub use ai_memory_security::agent_key_file;
pub use ai_memory_security::approvals;
pub use ai_memory_security::audit;
pub use ai_memory_security::config;
pub use ai_memory_security::config_redact;
pub use ai_memory_security::coordination_audit;
pub use ai_memory_security::coordination_guard;
pub use ai_memory_security::cost;
pub use ai_memory_security::effective_policy;
pub use ai_memory_security::egress;
pub use ai_memory_security::encryption;
pub use ai_memory_security::enterprise_federation_posture;
pub use ai_memory_security::export_paging;
pub use ai_memory_security::export_scope;
pub use ai_memory_security::export_sealed;
pub use ai_memory_security::export_taxonomy;
pub use ai_memory_security::governance;
pub use ai_memory_security::governance as permissions;
pub use ai_memory_security::identity;
pub use ai_memory_security::keys;
pub use ai_memory_security::logging;
pub use ai_memory_security::loopback_key_bootstrap;
pub use ai_memory_security::metrics;
pub use ai_memory_security::mtls_agent_binding;
pub use ai_memory_security::ns_standard_ancestor;
pub use ai_memory_security::quotas;
pub use ai_memory_security::revisions;
pub use ai_memory_security::role_grounding as security_role_grounding;
pub use ai_memory_security::runtime_context;
pub use ai_memory_security::secret_screen;
pub use ai_memory_security::security_profile;
pub use ai_memory_security::sequencer;
pub use ai_memory_security::signed_events;
pub use ai_memory_security::spawn_audit;
pub use ai_memory_security::store_url;
pub use ai_memory_security::store_url_writer;
pub use ai_memory_security::swarm_guard;
pub use ai_memory_security::tls;
pub use ai_memory_security::tls_bootstrap;
pub use ai_memory_security::transit_encryption;
pub use ai_memory_security::trust;

// ---- Backend-agnostic Phase 3A SAL leaf modules (always compiled) ----------
pub mod federation_dlq;
pub mod row_attest;
pub mod sal_a2a;
pub mod sal_admission_hook;
pub mod sal_attest;
pub mod sal_bulk_row_error;
pub mod sal_curator_reports;
pub mod sal_embed;
pub mod sal_hooks;
pub mod sal_portability;
pub mod sal_portability_dto;
pub mod sal_quarantine;
pub mod sal_record_stop;
pub mod sal_reflect;
pub mod sal_routine_plan;
pub mod sal_schema;
pub mod sal_signals;
pub mod sal_signing;
pub mod sal_snapshot_file;
pub mod sal_sql_consts;
pub mod sal_sync_seq;
pub mod sal_transcript;
pub mod sal_types;
pub mod sal_v110;
pub mod sal_workflows;

#[cfg(feature = "sal")]
pub mod identity_sal;

/// v1.0.0 #10021 — the PostgreSQL-native backup artifact: signed manifest,
/// the verifier that is the only constructor of a restorable backup, and the
/// 0600 artifact file helper. Backend-agnostic so the CLI can verify before
/// it opens a store.
#[cfg(feature = "sal")]
pub mod native_backup;

/// L3 SAL wiring for [`ai_memory_security::role_grounding`] (#8443 / #10749).
#[cfg(feature = "sal")]
pub mod role_grounding;
#[cfg(feature = "sal")]
pub use role_grounding::namespace_owner_via_store;

/// v1.0.0 #3525 — the probe ladder for the migration advisory lock.
#[cfg(all(feature = "sal", feature = "sal-postgres"))]
pub mod pg_migration_lock;

/// #9933 — the embedding-dimension migrate decision as a pure function of
/// the live column, the requested dimension and its source.
#[cfg(feature = "sal")]
pub mod embedding_dim_policy;

/// #1955 [P1][R45] — substrate record-stop actuator + signed
/// stop-attestation. Backend-agnostic flag/attestation logic.
#[cfg(feature = "sal")]
pub mod record_stop;

/// #4026 — the outcome type of `MemoryStore::apply_remote_signal`.
#[cfg(feature = "sal")]
pub mod remote_signal;
#[cfg(feature = "sal")]
pub use remote_signal::RemoteSignalApply;

#[cfg(feature = "sal")]
pub mod auth;
#[cfg(feature = "sal")]
pub mod caller_context;
#[cfg(feature = "sal")]
pub mod error;
#[cfg(feature = "sal")]
pub mod outcomes;
#[cfg(feature = "sal")]
pub mod query;
#[cfg(feature = "sal")]
pub mod traits;
#[cfg(feature = "sal")]
pub mod types;

#[cfg(feature = "sal")]
pub use crate::models::{CaptureTurnResult, CaptureTurnWrite};
#[cfg(feature = "sal")]
#[allow(unused_imports)]
pub use auth::{
    DELETE_LINK_ENDPOINT_SOURCE, DELETE_LINK_ENDPOINT_TARGET, DELETE_LINK_SOURCE_LOOKUP,
    DELETE_LINK_TARGET_LOOKUP, DELETE_LINK_UNREADABLE_OWNER, LinkEndpoint,
    NamespaceStandardBinding, NamespaceStandardOp, REASON_CLEAR_STANDARD_UNRESOLVABLE,
    authorize_clear_namespace_standard, authorize_namespace_standard_mutation,
    authorize_namespace_standard_mutation_for, delete_link_gate, delete_link_gate_with_mode,
    delete_link_owner_sql, reason_clear_standard_not_owner, set_refusal_to_store_err,
};
#[cfg(feature = "sal")]
pub use caller_context::CallerContext;
#[cfg(feature = "sal")]
pub use error::{BoxBackendError, StoreError, StoreResult};
#[cfg(feature = "sal")]
pub use outcomes::{
    ApproveOutcome, ArchiveImportOutcome, EXECUTE_PENDING_ACTION, FEDERATION_APPLY_ARCHIVE,
    FEDERATION_APPLY_DELETION, FEDERATION_APPLY_LINK, FEDERATION_APPLY_RESTORE,
    FEDERATION_MERGE_INBOUND, FEDERATION_NONCE_CLAIM_CAPABILITY, GovernedAction,
    InvalidationDependent, OutboundReflectsOn, ReflectionExportBundle, RejectOutcome,
    ReplayTranscriptEntry, UNDO_IN_PLACE_EDIT_ACTION, UndoOutcome, UpdatePatch, VerifyFilter,
    VerifyLinkReport, VerifyReport,
};
#[cfg(feature = "sal")]
pub use query::{
    AdminImportOutcome, AdminImportRequest, Filter, LineageImportOutcome, LineageImportRequest,
    MetadataEq, Transaction, prove_possession_via_store,
};
#[cfg(feature = "sal")]
pub use traits::{
    FleetControlLock, MemoryStore, MemoryStoreArchivePortability, MemoryStoreBatchEmbed,
    MemoryStoreCognition, MemoryStoreCoordination, MemoryStoreCore, MemoryStoreFederation,
    MemoryStoreGovernance, MemoryStoreIdentity, MemoryStoreIntrospectionKg, MemoryStoreOffload,
    MemoryStoreSafety, OffloadDerefResult, OffloadPutRequest, OffloadPutResult,
    SalSubscriptionDlqEntry, SalSubscriptionEventEntry, SalSubscriptionReplayResult,
    SalTranscriptSweepReport,
};
#[cfg(feature = "sal")]
pub use types::{
    Capabilities, KgBackend, KgInvalidateRow, KgQueryRow, KgTimelineRow, NotifyOutcome, PoolConfig,
};

// Shared type aliases for L4 DTOs threaded through `MemoryStore` signatures so
// trait and adapter files do not repeat cross-layer paths on every method.
#[cfg(feature = "sal")]
pub type LinkRestoreGates = sal_portability::link_restore_pure::LinkRestoreGates;
#[cfg(feature = "sal")]
pub type LinkAdmission = sal_portability::link_restore_pure::LinkAdmission;
#[cfg(feature = "sal")]
pub type LinkRestoreOutcome = sal_portability::link_restore_pure::LinkRestoreOutcome;
#[cfg(feature = "sal")]
pub type AtomColumnsDto = sal_portability_dto::AtomColumnsDto;
#[cfg(feature = "sal")]
pub type AtomColumnsApplied = sal_portability_dto::AtomColumnsApplied;
#[cfg(feature = "sal")]
pub type ArchivedMemoryRow = sal_portability::dto_pure::ArchivedMemoryRow;
pub type ArchivedMemoryLinkRow = sal_portability::dto_pure::ArchivedMemoryLinkRow;
#[cfg(feature = "sal")]
pub type Transcript = sal_transcript::Transcript;
#[cfg(feature = "sal")]
pub type ReflectionOrigin = crate::models::federation_store_dto::ReflectionOrigin;
#[cfg(feature = "sal")]
pub type InboundTaintOp<'a> = crate::models::federation_store_dto::InboundTaintOp<'a>;
#[cfg(feature = "sal")]
pub type PruneReport = sal_curator_reports::PruneReport;

#[cfg(feature = "sal")]
use crate::models::Memory;

#[cfg(feature = "sal")]
pub const OP_READ_ATOM_COLUMNS: &str = "read_atom_columns";

/// #10034 — the atomisation sidecar methods are an admin surface (they read
/// and set lineage state no other write path exposes): refuse a caller
/// without `bypass_visibility` before any read or write.
///
/// # Errors
///
/// [`StoreError::PermissionDenied`] when `ctx.bypass_visibility` is `false`.
#[cfg(feature = "sal")]
pub fn require_atom_columns_admin(ctx: &CallerContext, action: &str) -> StoreResult<()> {
    if ctx.bypass_visibility {
        Ok(())
    } else {
        Err(StoreError::PermissionDenied {
            action: action.to_string(),
            target: "memories atomisation columns".to_string(),
            reason: "admin surface (export, import and migrate only)".to_string(),
        })
    }
}

/// #10034 — map a sidecar refusal (or any error) of atom columns onto the
/// store error: the refusal keeps its exact reason as
/// [`StoreError::InvalidInput`].
#[cfg(feature = "sal")]
#[must_use]
pub fn atom_columns_store_err(e: &anyhow::Error) -> StoreError {
    match e.downcast_ref::<sal_portability_dto::AtomColumnsRefused>() {
        Some(r) => StoreError::InvalidInput {
            detail: r.reason.clone(),
        },
        None => StoreError::Backend(BoxBackendError::new(e.to_string())),
    }
}

/// v1.0.0 #3085 — SAL-side wrapper refusing an EMPTY `embedding_space` stamp
/// as a typed [`StoreError::InvalidInput`] so BOTH adapters (and the trait
/// default) refuse it identically.
///
/// # Errors
///
/// [`StoreError::InvalidInput`] when `space` is empty or whitespace-only.
#[cfg(feature = "sal")]
pub fn reject_unattributed_space(op: &str, space: &str) -> StoreResult<()> {
    sal_embed::reject_unattributed_embedding_space(op, space).map_err(|e| {
        StoreError::InvalidInput {
            detail: e.to_string(),
        }
    })
}

/// #4045 — shared input guard for `MemoryStore::consolidate_with_expected_versions`.
///
/// # Errors
///
/// [`StoreError::InvalidInput`] when the summary fails
/// [`crate::validate::validate_content`] or the version count differs from
/// the id count.
#[cfg(feature = "sal")]
pub fn validate_consolidation_input(
    ids: &[String],
    summary: &str,
    expected_versions: Option<&[i64]>,
) -> StoreResult<()> {
    crate::validate::validate_content(summary).map_err(|e| StoreError::InvalidInput {
        detail: e.to_string(),
    })?;
    if expected_versions.is_some_and(|versions| versions.len() != ids.len()) {
        return Err(StoreError::InvalidInput {
            detail: "source version count must match source ids".to_string(),
        });
    }
    Ok(())
}

/// #4045 — the ONE mapping of a stale consolidation source onto the SAL error,
/// shared by both adapters.
#[cfg(feature = "sal")]
#[must_use]
pub fn consolidation_version_conflict(id: &str, expected: i64, stored: i64) -> StoreError {
    tracing::warn!(
        memory_id = %id,
        expected_version = expected,
        stored_version = stored,
        "consolidation refused: source changed after it was summarized"
    );
    StoreError::Conflict { id: id.to_string() }
}

/// #1624 — shared integrity finding-checks for [`MemoryStoreCore::verify`]
/// so both adapters report IDENTICAL findings for identical rows.
#[cfg(feature = "sal")]
#[must_use]
pub fn integrity_findings(mem: &Memory) -> Vec<String> {
    let mut findings: Vec<String> = Vec::new();
    if mem.title.trim().is_empty() {
        findings.push("title is empty".to_string());
    }
    if mem.content.trim().is_empty() {
        findings.push("content is empty".to_string());
    }
    if mem.metadata.get("agent_id").is_none() {
        findings.push("metadata.agent_id missing".to_string());
    }
    if chrono::DateTime::parse_from_rfc3339(&mem.created_at).is_err() {
        findings.push(format!("created_at is not RFC3339: '{}'", mem.created_at));
    }
    findings
}

/// v0.9.0 G8 (#1825) — resolve the `(cid_ok, cid_mismatch)` pair for a
/// [`VerifyReport`] from a row's stored `cid` + its on-demand `cid_genesis`
/// pre-image. Shared by BOTH adapters so the report is identical for
/// identical rows.
#[cfg(feature = "sal")]
#[must_use]
pub fn cid_verify_fields(
    cid: Option<&str>,
    genesis: Option<&[u8]>,
) -> (Option<bool>, Option<String>) {
    match (cid, genesis) {
        (Some(cid), Some(genesis)) => match crate::identity::cid::verify_cid(cid, genesis) {
            Ok(()) => (Some(true), None),
            Err(mismatch) => (Some(false), Some(mismatch.to_string())),
        },
        _ => (None, None),
    }
}

/// #956 / #8443 — Shared provenance restamp for `POST /api/v1/import` on both
/// SQLite and PostgreSQL backends.
#[cfg(feature = "sal")]
pub fn restamp_imported_agent_id(mem: &mut Memory, caller: &str) -> Option<String> {
    if !mem.metadata.is_object() {
        mem.metadata = serde_json::json!({});
    }
    let mut original: Option<String> = None;
    if let Some(obj) = mem.metadata.as_object_mut() {
        original = obj
            .get("agent_id")
            .and_then(serde_json::Value::as_str)
            .map(ToString::to_string);
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String(caller.to_string()),
        );
        if let Some(orig) = original.as_ref()
            && orig != caller
        {
            obj.insert(
                crate::models::field_names::IMPORTED_FROM_AGENT_ID.to_string(),
                serde_json::Value::String(orig.clone()),
            );
        }
        // #8443 (arXiv 2610.38209) - never keep a claimed content_principal.
        ai_memory_security::role_grounding::restamp_untrusted_import(
            obj,
            original.as_deref(),
            caller,
        );
        // #10830 (STD2-NHI-P0-1) — never adopt wire corroboration or
        // `model_family_attest` on import.
        obj.remove(crate::models::config_section_types::CORROBORATION_METADATA_KEY);
        obj.remove(ai_memory_security::identity::META_KEY_MODEL_FAMILY_ATTEST);
    }
    original
}

/// #1579 A4 — SAL-level embedding-backfill sweep. Drains every row the
/// adapter reports as unembedded ([`MemoryStoreBatchEmbed::list_unembedded`]) in
/// bounded `batch_size` chunks.
#[cfg(feature = "sal")]
pub async fn run_embedding_backfill_on_store(
    store: &dyn MemoryStore,
    ctx: &CallerContext,
    emb: &dyn crate::models::embedding_contract::Embed,
    batch_size: usize,
) -> usize {
    let batch_size = if batch_size == 0 {
        crate::models::vocab::DEFAULT_EMBED_BACKFILL_BATCH_SIZE
    } else {
        batch_size
    };

    let mut total = 0usize;
    loop {
        let chunk = match store.list_unembedded(ctx, batch_size).await {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!("embedding backfill: unembedded scan failed: {e} (sweep stopped)");
                break;
            }
        };
        if chunk.is_empty() {
            break;
        }

        let texts: Vec<String> = chunk
            .iter()
            .map(|(_, t, c)| crate::models::embedding_contract::embedding_document(t, c))
            .collect();
        let text_refs: Vec<&str> = texts.iter().map(String::as_str).collect();
        let embeddings = match emb.embed_batch(&text_refs) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    "embedding backfill: embed_batch failed for chunk of {} rows: {e} \
                     (sweep stopped; remaining rows retry on next boot)",
                    chunk.len()
                );
                break;
            }
        };
        if embeddings.len() != chunk.len() {
            tracing::warn!(
                "embedding backfill: embed_batch returned {} vectors for {} inputs (sweep stopped)",
                embeddings.len(),
                chunk.len()
            );
            break;
        }

        let entries: Vec<(String, Vec<f32>)> = chunk
            .iter()
            .zip(embeddings)
            .map(|((id, _, _), v)| (id.clone(), v))
            .collect();
        let space = emb.space_fingerprint();
        let written = match store.set_embeddings_batch(ctx, &entries, &space).await {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(
                    "embedding backfill: set_embeddings_batch failed for chunk of {} rows: {e} \
                     (sweep stopped; remaining rows retry on next boot)",
                    entries.len()
                );
                break;
            }
        };
        total += written;
        tracing::info!(
            "embedding backfill: wrote {written}/{} embeddings this pass ({total} total)",
            entries.len()
        );
        if written == 0 {
            tracing::warn!(
                "embedding backfill: zero-progress pass on {} candidate row(s); sweep stopped",
                chunk.len()
            );
            break;
        }
    }
    total
}

#[cfg(all(feature = "sal", any(test, feature = "test-support")))]
#[path = "delete_link_owner_9466_tests.rs"]
pub mod delete_link_owner_9466;
