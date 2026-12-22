// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! # Storage Abstraction Layer (SAL) — v0.6.0.0 preview
//!
//! Defines the `MemoryStore` trait that future backends (Postgres,
//! `LanceDB`, Qdrant, S3-backed) implement to plug into `ai-memory`.
//! The in-tree `SqliteStore` adapter wraps the existing `crate::db`
//! free functions so the production path can opt in gradually without
//! a big-bang rewrite.
//!
//! ## Design principles (from the PR #222 red-team)
//!
//! 1. **Typed `StoreError`, not `anyhow::Result`** — callers must be
//!    able to match on error kinds (`NotFound` vs `Conflict` vs
//!    `BackendUnavailable` vs `PermissionDenied`). `#[non_exhaustive]`
//!    lets new variants land without breaking consumers.
//! 2. **`CallerContext` on every mutator** — governance / NHI
//!    attribution threads through the trait boundary, not from
//!    per-method `Option<&str>` shims that the red-team found could be
//!    bypassed.
//! 3. **`Transaction` handle** — multi-step ops (store + link, approve
//!    + mutate) get an explicit unit-of-work type. Backends that lack
//!    transactions return `StoreError::UnsupportedCapability`.
//! 4. **`verify()` provenance contract** — signed-memory and agent
//!    attribution guarantees from Tasks 1.2 / 1.3 survive the SAL
//!    layer. Any adapter that silently mutates content must provide a
//!    re-sign step.
//! 5. **Feature-gated** — the whole module tree compiles only under
//!    `--features sal`, so standard builds are unaffected.
//!
//! ## Stability
//!
//! This is a **v0.6.0.0 preview**. The trait surface is expected to
//! shift during v0.7 as real adapters land. Consumers outside this
//! repo should pin against `sal = 0.1` semantics and expect
//! breaking changes on minor bumps.
//!
//! No production call site dispatches through the trait yet — the
//! existing `crate::db` free-function API remains the active path.
//! The `dead_code` lint is silenced at module granularity for that
//! reason; every public symbol is reachable from the trait's unit
//! tests and from future consumer PRs.

#![allow(dead_code)]
// The SAL trait's design-principles docblock uses numbered continuation
// lines whose visual indent clippy `doc_lazy_continuation` doesn't
// recognize. Reformatting to satisfy the lint makes the doc noticeably
// uglier; silencing it module-wide is the better tradeoff.
#![allow(clippy::doc_lazy_continuation)]

// ---- Backend-agnostic Phase 3A SAL leaf modules (always compiled) ----------
pub(crate) mod sal_a2a;
pub(crate) mod sal_admission_hook;
pub(crate) mod sal_attest;
pub(crate) mod sal_bulk_row_error;
pub(crate) mod sal_curator_reports;
pub(crate) mod sal_embed;
pub(crate) mod sal_hooks;
pub(crate) mod sal_notify_hooks;
pub(crate) mod sal_portability;
pub(crate) mod sal_portability_dto;
pub(crate) mod sal_quarantine;
pub(crate) mod sal_record_stop;
pub(crate) mod sal_reflect;
pub(crate) mod sal_routine_plan;
pub(crate) mod sal_schema;
pub(crate) mod sal_signals;
pub(crate) mod sal_signing;
pub(crate) mod sal_snapshot_file;
pub(crate) mod sal_sql_consts;
pub(crate) mod sal_sync_seq;
pub(crate) mod sal_transcript;
pub(crate) mod sal_types;
pub(crate) mod sal_workflows;

#[cfg(feature = "sal")]
mod identity_sal;
#[cfg(feature = "sal")]
pub mod sqlite;

/// v1.0.0 #8907 — the compare-and-set vector write of a re-embed.
#[cfg(feature = "sal")]
pub mod embed_cas;

/// v1.0.0 #10021 — the PostgreSQL-native backup artifact: signed manifest,
/// the verifier that is the only constructor of a restorable backup, and the
/// 0600 artifact file helper. Backend-agnostic so the CLI can verify before
/// it opens a store.
#[cfg(feature = "sal")]
pub mod native_backup;

/// L3 SAL wiring for [`crate::role_grounding`] (#8443 / #10749).
#[cfg(feature = "sal")]
pub mod role_grounding;
#[cfg(feature = "sal")]
pub use role_grounding::namespace_owner_via_store;

#[cfg(all(feature = "sal", feature = "sal-postgres"))]
pub mod postgres;

/// v1.0.0 SAL parity cluster (#3174 / #3175 / #3177 / #3180) — postgres
/// twins of sqlite-SSOT storage invariants (uncapped admin export,
/// eviction tombstone + crypto-erase, archive link snapshot, governance
/// audit emit), hosted beside `postgres` so that ~34.5k-line module stays
/// under its QUAL-10 ceiling.
#[cfg(all(feature = "sal", feature = "sal-postgres"))]
pub(crate) mod postgres_parity;

/// v1.0.0 #3288 — postgres half of the bounded, keyset-paged admin export,
/// hosted beside `postgres` for the same QUAL-10 reason as `postgres_parity`.
#[cfg(all(feature = "sal", feature = "sal-postgres"))]
pub(crate) mod postgres_export_page;

/// #10034 — postgres half of the `memory_atom_columns[]` restore sidecar,
/// hosted beside `postgres` for the same QUAL-10 reason.
#[cfg(all(feature = "sal", feature = "sal-postgres"))]
pub(crate) mod postgres_atom_columns;

/// v1.0.0 #3525 — the probe ladder for the migration advisory lock, hosted
/// beside `postgres` (which is at its QUAL-10 size ceiling) so the wait
/// schedule #3519 introduced is testable as data rather than as literals
/// buried in the acquire loop.
#[cfg(all(feature = "sal", feature = "sal-postgres"))]
pub(crate) mod pg_migration_lock;

/// #9933 — the embedding-dimension migrate decision as a pure function of
/// the live column, the requested dimension and its source
/// ([`embedding_dim_policy::EmbeddingDimIntent`]). Backend-agnostic so the
/// daemon resolves the intent in every `sal` build.
#[cfg(feature = "sal")]
pub mod embedding_dim_policy;

/// #1955 [P1][R45] — substrate record-stop actuator + signed
/// stop-attestation. Backend-agnostic flag/attestation logic + the
/// per-DB sqlite flag registry.
#[cfg(feature = "sal")]
pub mod record_stop;
/// #4026 — the outcome type of `MemoryStore::apply_remote_signal`.
#[cfg(feature = "sal")]
mod remote_signal;
#[cfg(feature = "sal")]
pub use remote_signal::RemoteSignalApply;

#[cfg(feature = "sal")]
mod auth;
#[cfg(feature = "sal")]
mod caller_context;
#[cfg(feature = "sal")]
mod error;
#[cfg(feature = "sal")]
mod outcomes;
#[cfg(feature = "sal")]
mod query;
#[cfg(feature = "sal")]
mod traits;
#[cfg(feature = "sal")]
mod types;

#[cfg(feature = "sal")]
pub use crate::models::{CaptureTurnResult, CaptureTurnWrite};
#[cfg(feature = "sal")]
#[allow(unused_imports)]
pub(crate) use auth::{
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
    MemoryStore, MemoryStoreArchivePortability, MemoryStoreBatchEmbed, MemoryStoreCognition,
    MemoryStoreCoordination, MemoryStoreCore, MemoryStoreFederation, MemoryStoreGovernance,
    MemoryStoreIdentity, MemoryStoreIntrospectionKg, MemoryStoreSafety,
};
#[cfg(feature = "sal")]
pub use types::{
    Capabilities, KgBackend, KgInvalidateRow, KgQueryRow, KgTimelineRow, NotifyOutcome, PoolConfig,
};

// Shared type aliases for L4 DTOs threaded through `MemoryStore` signatures so
// trait and adapter files do not repeat cross-layer paths on every method.
#[cfg(feature = "sal")]
pub(crate) type LinkRestoreGates =
    crate::store::sal_portability::link_restore_pure::LinkRestoreGates;
#[cfg(feature = "sal")]
pub(crate) type LinkAdmission = crate::store::sal_portability::link_restore_pure::LinkAdmission;
#[cfg(feature = "sal")]
pub(crate) type LinkRestoreOutcome =
    crate::store::sal_portability::link_restore_pure::LinkRestoreOutcome;
#[cfg(feature = "sal")]
pub(crate) type AtomColumnsDto = crate::store::sal_portability_dto::AtomColumnsDto;
#[cfg(feature = "sal")]
pub(crate) type AtomColumnsApplied = crate::store::sal_portability_dto::AtomColumnsApplied;
#[cfg(feature = "sal")]
pub(crate) type ArchivedMemoryRow = crate::store::sal_portability::dto_pure::ArchivedMemoryRow;
#[cfg(feature = "sal")]
pub(crate) type Transcript = crate::store::sal_transcript::Transcript;
#[cfg(feature = "sal")]
pub(crate) type ReflectionOrigin = crate::models::federation_store_dto::ReflectionOrigin;
#[cfg(feature = "sal")]
pub(crate) type InboundTaintOp<'a> = crate::models::federation_store_dto::InboundTaintOp<'a>;
#[cfg(feature = "sal")]
pub(crate) type PruneReport = crate::store::sal_curator_reports::PruneReport;

#[cfg(feature = "sal")]
use crate::models::Memory;

#[cfg(feature = "sal")]
pub(crate) const OP_READ_ATOM_COLUMNS: &str = "read_atom_columns";

/// #10034 — the atomisation sidecar methods are an admin surface (they read
/// and set lineage state no other write path exposes): refuse a caller
/// without `bypass_visibility` before any read or write.
#[cfg(feature = "sal")]
pub(crate) fn require_atom_columns_admin(ctx: &CallerContext, action: &str) -> StoreResult<()> {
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

/// #10034 — map a sidecar refusal (or any `SQLite` error) of
/// [`crate::storage::portability_sqlite::atom_columns_apply`] onto the store error: the
/// refusal keeps its exact reason as [`StoreError::InvalidInput`].
#[cfg(feature = "sal")]
pub(crate) fn atom_columns_store_err(e: &anyhow::Error) -> StoreError {
    match e.downcast_ref::<crate::store::sal_portability_dto::AtomColumnsRefused>() {
        Some(r) => StoreError::InvalidInput {
            detail: r.reason.clone(),
        },
        None => StoreError::Backend(BoxBackendError::new(e.to_string())),
    }
}

/// v1.0.0 #3085 — SAL-side wrapper over
/// [`crate::storage::reject_unattributed_embedding_space`], surfacing the
/// refusal as a typed [`StoreError::InvalidInput`] so BOTH adapters (and the
/// trait default) refuse an EMPTY `embedding_space` stamp identically.
///
/// An empty stamp is neither a fingerprint nor SQL NULL, so a row carrying one
/// is excluded from the #2167 recall gate AND from every NULL-space heal scan
/// — permanent, silent semantic-recall loss with `errors: []`. No production
/// writer can legitimately produce it (`Embed::space_fingerprint()` is never
/// empty), so the funnel refuses rather than trusting callers.
///
/// # Errors
///
/// [`StoreError::InvalidInput`] when `space` is empty or whitespace-only.
#[cfg(feature = "sal")]
pub fn reject_unattributed_space(op: &str, space: &str) -> StoreResult<()> {
    crate::store::sal_embed::reject_unattributed_embedding_space(op, space).map_err(|e| {
        StoreError::InvalidInput {
            detail: e.to_string(),
        }
    })
}

/// #4045 — shared input guard for
/// [`MemoryStore::consolidate_with_expected_versions`], so BOTH adapters
/// refuse an empty/whitespace summary (#4046) and a version list that is not
/// aligned one-for-one with `ids` as the SAME typed
/// [`StoreError::InvalidInput`], before any lock or write.
///
/// # Errors
///
/// [`StoreError::InvalidInput`] when the summary fails
/// [`crate::validate::validate_content`] or the version count differs from
/// the id count.
#[cfg(feature = "sal")]
pub(crate) fn validate_consolidation_input(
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

/// #4045 (5-agent vote 4d3ea1c5, memory 656eb5ff, item 2) — the ONE mapping
/// of a stale consolidation source onto the SAL error, shared by both
/// adapters so a caller matching on the variant sees [`StoreError::Conflict`]
/// on sqlite AND postgres. `Conflict` carries only the id (a structured
/// field, never decorated text), so the expected/stored versions are kept
/// for the operator in a structured WARN emitted here, at the one point both
/// values are known.
#[cfg(feature = "sal")]
pub(crate) fn consolidation_version_conflict(id: &str, expected: i64, stored: i64) -> StoreError {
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
/// Union of the two pre-#1624 checkers (sqlite: title/content/agent_id;
/// postgres: content + a HARD error on unparseable `created_at`).
/// A malformed `created_at` is now a FINDING on both backends rather
/// than a postgres-only `IntegrityFailed` error — verify is a report
/// surface, not a gate.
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
///
/// * `cid IS NULL` OR `cid_genesis IS NULL` → `(None, None)` — no check
///   ran (a legacy/unstamped row, or a forgotten row whose pre-image was
///   erased while the `cid` was retained, T7).
/// * present pair → `verify_cid`: `(Some(true), None)` on match,
///   `(Some(false), Some(description))` on a partial-corruption mismatch.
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
/// SQLite and PostgreSQL backends. Stamps `metadata.agent_id = caller`,
/// preserves a differing original claim under `metadata.imported_from_agent_id`,
/// and re-derives `content_principal` via `role_grounding::restamp_untrusted_import`.
/// Returns the original `metadata.agent_id` claim before restamping.
#[cfg(feature = "sal")]
pub(crate) fn restamp_imported_agent_id(mem: &mut Memory, caller: &str) -> Option<String> {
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
        crate::role_grounding::restamp_untrusted_import(obj, original.as_deref(), caller);
    }
    original
}

/// #1579 A4 — SAL-level embedding-backfill sweep. Drains every row the
/// adapter reports as unembedded ([`MemoryStoreBatchEmbed::list_unembedded`]) in
/// bounded `batch_size` chunks: embed via [`crate::embeddings::Embed::embed_batch`],
/// persist via [`MemoryStoreBatchEmbed::set_embeddings_batch`] (one transaction
/// per chunk — F5.6 bounded-batch semantics), repeat until the scan
/// comes back empty. Returns the total number of rows written.
///
/// This is the serve-daemon twin of the MCP-boot
/// [`crate::mcp::run_embedding_backfill_with_batch_size`] (which is
/// rusqlite-`Connection`-bound and therefore never ran on
/// postgres-backed daemons — the #1579 A4 root cause). v1.0.0 #2639:
/// both production adapters implement the scan (`PostgresStore` and
/// `SqliteStore`); the trait default REFUSES (`UnsupportedCapability`)
/// rather than answering empty. Spawning this on `serve` boot is the
/// HTTP-sqlite backfill path that the MCP-stdio sweep never covered.
///
/// **Failure semantics** mirror the MCP twin: a per-chunk embedder or
/// writer fault is logged and the sweep STOPS (rather than skipping —
/// a failed chunk would be re-scanned by the next pass and spin the
/// loop forever); the remaining rows are retried on the next daemon
/// boot. A zero-progress pass also terminates the loop defensively.
/// Nothing propagates — the sweep must never block daemon readiness.
#[cfg(feature = "sal")]
pub async fn run_embedding_backfill_on_store(
    store: &dyn MemoryStore,
    ctx: &CallerContext,
    emb: &dyn crate::models::embedding_contract::Embed,
    batch_size: usize,
) -> usize {
    // Defensive: a zero chunk size would make the scan a no-op loop.
    // Same coercion as the MCP twin (`chunks(0)` panics there; here a
    // `LIMIT 0` scan would return empty and silently skip the sweep).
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
        // Defensive: a well-behaved embedder returns one vector per
        // input. Misalignment would pair ids with the wrong vectors —
        // stop rather than corrupt semantic recall.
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
        // #2167 — stamp every backfilled vector with the LIVE embedder's space.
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
            // Zero-progress guard: the same rows would be re-scanned
            // forever. Terminate; next boot retries.
            tracing::warn!(
                "embedding backfill: zero-progress pass on {} candidate row(s); sweep stopped",
                chunk.len()
            );
            break;
        }
    }
    total
}

/// v1.0.0 #3152 — one commit per logical `update` (patch + lifecycle
/// transition), proven by refusal, visibility and crash tests on both
/// backends.
#[cfg(all(test, feature = "sal"))]
mod update_atomicity_3152_tests;

#[cfg(all(test, feature = "sal"))]
mod mod_tests;

#[cfg(all(test, feature = "sal"))]
#[path = "delete_link_owner_9466_tests.rs"]
pub(crate) mod delete_link_owner_9466;

#[cfg(all(test, feature = "sal"))]
pub(crate) use types::{
    DEFAULT_ACQUIRE_TIMEOUT_SECS, DEFAULT_MAX_CONNECTIONS, DEFAULT_MIN_CONNECTIONS,
};
