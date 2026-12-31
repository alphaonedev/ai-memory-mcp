// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite adapter error-mapping and row-seal verdict helpers.

use crate::models::Memory;
use crate::store::{BoxBackendError, StoreError, StoreResult};

/// NOTICE 4c / E-3 — the one verdict for a memory row: its in-row seal
/// verifies against the owner's anchored key (current or retired within its
/// validity window, #10111) AND the one completeness verifier
/// (`row_attest::sqlite::verify_sqlite`) finds no defect in the store and
/// does not name this id. #10094: a row drift (a live row with no, a stale or
/// a delete attestation, and a table head those drifts explain) fails only
/// the rows it names; any store-wide defect makes every row unverified (fail
/// closed: a broken signature, chain, seal or unexplained head cannot be
/// pinned on one row). The rule is `Report::memory_verified`.
///
/// #10171: any [`crate::identity::session_signer::SealDefect`] (including
/// `Unanchored`, `UnknownAgent`, `UnknownKey`, `OutOfRange`, `OtherAgent`,
/// `BadTime`, `MalformedSignature`) is recorded in `findings` so callers see
/// the exact defect reason rather than a bare `false`.
pub(super) fn memory_signature_verdict(
    conn: &rusqlite::Connection,
    mem: &Memory,
    findings: &mut Vec<String>,
) -> StoreResult<bool> {
    match crate::identity::session_signer::verify_row_seal(mem) {
        crate::identity::session_signer::StoredSealCheck::Verified { .. } => {}
        crate::identity::session_signer::StoredSealCheck::Unsealed => return Ok(false),
        crate::identity::session_signer::StoredSealCheck::Defect(defect) => {
            findings.push(defect.to_string());
            return Ok(false);
        }
    }
    let report = crate::storage::row_attest::sqlite::verify_sqlite(conn).map_err(box_err)?;
    Ok(report.memory_verified(&mem.id))
}

pub(super) fn box_err<E: std::fmt::Display + 'static>(e: E) -> StoreError {
    if let Some(detail) = schema_ahead_detail(&e) {
        return StoreError::SchemaAheadOfBinary { detail };
    }
    StoreError::Backend(BoxBackendError::new(e.to_string()))
}

/// #8557 / #8790 — the stored-object owner refusal as the ONE
/// `PermissionDenied` envelope the postgres twin returns; anything else is
/// a backend error.
pub(super) fn owner_refusal_or_backend(e: &anyhow::Error, target: &str) -> StoreError {
    if crate::identity::object_owner::is_owner_refusal(e) {
        StoreError::PermissionDenied {
            action: crate::identity::object_owner::OWNER_GATE_ACTION.to_string(),
            target: target.to_string(),
            reason: crate::errors::msg::CALLER_DOES_NOT_OWN_OBJECT.to_string(),
        }
    } else {
        box_anyhow_ref(e)
    }
}

/// [`box_err`] for a BORROWED `anyhow::Error` (a delegate that first inspects
/// the chain for its own typed variant): same #5035 schema-ahead recovery.
pub(super) fn box_anyhow_ref(e: &anyhow::Error) -> StoreError {
    match e.downcast_ref::<crate::storage::StorageError>() {
        Some(crate::storage::StorageError::SchemaAheadOfBinary { detail }) => {
            StoreError::SchemaAheadOfBinary {
                detail: detail.clone(),
            }
        }
        _ => StoreError::Backend(BoxBackendError::new(e.to_string())),
    }
}

/// v1.0.0 #5035 — recover the lifetime schema-ahead refusal raised by the
/// shared `db::` write gate (`record_stop::gate_storage_conn`) so the SAL
/// caller gets the typed [`StoreError::SchemaAheadOfBinary`] (HTTP 503,
/// `SCHEMA_AHEAD_OF_BINARY`) instead of a flattened backend string — the same
/// variant the postgres adapter returns. Every delegate funnels through
/// [`box_err`], so the downcast lives here once rather than at ~200 sites.
pub(super) fn schema_ahead_detail(e: &dyn std::any::Any) -> Option<String> {
    let se = match e.downcast_ref::<anyhow::Error>() {
        Some(chain) => chain.downcast_ref::<crate::storage::StorageError>(),
        None => e.downcast_ref::<crate::storage::StorageError>(),
    }?;
    match se {
        crate::storage::StorageError::SchemaAheadOfBinary { detail } => Some(detail.clone()),
        _ => None,
    }
}

/// #7097 - the action label of an archive refusal; the postgres adapter
/// reports the same string in its `PermissionDenied`.
pub(super) const ARCHIVE_ACTION: &str = "archive";

/// #7097 - does a LIVE row with this id exist? (A missing id is skipped by
/// `archive_by_ids`; a live row the caller may not touch refuses the batch.)
pub(super) const SQL_LIVE_ROW_METADATA: &str = "SELECT metadata FROM memories WHERE id = ?1";

pub(super) fn live_row_metadata(
    conn: &rusqlite::Connection,
    id: &str,
) -> rusqlite::Result<Option<serde_json::Value>> {
    use rusqlite::OptionalExtension;
    let raw: Option<String> = conn
        .query_row(SQL_LIVE_ROW_METADATA, [id], |r| r.get(0))
        .optional()?;
    // A live row whose metadata cannot be parsed has no provable owner: it
    // is still a live row, so surface it as an empty object (unstamped).
    Ok(raw.map(|m| serde_json::from_str(&m).unwrap_or_else(|_| serde_json::json!({}))))
}

/// #7097 / #7596 - the typed refusal for a LIVE row the caller may not
/// archive, `None` for an absent id (a silent skip). An unstamped row carries
/// the postgres reason (`REASON_UNSTAMPED_TENANT_ARCHIVE`); a foreign stamped
/// row carries the bare `CALLER_DOES_NOT_OWN_MEMORY` and the owner goes only
/// to the AUTHZ trace (#3426), exactly as the postgres twin does.
pub(super) fn archive_refusal(
    conn: &rusqlite::Connection,
    id: &str,
    caller: &str,
) -> rusqlite::Result<Option<StoreError>> {
    let Some(metadata) = live_row_metadata(conn, id)? else {
        return Ok(None);
    };
    let stamp = crate::identity::owner_stamp::OwnerStamp::of(&metadata);
    let reason = if stamp.is_unstamped() {
        crate::errors::msg::REASON_UNSTAMPED_TENANT_ARCHIVE.to_string()
    } else {
        let owner = stamp.owner_for_display();
        tracing::warn!(
            target: crate::models::layer_consts::AUTHZ_TRACE_TARGET,
            "sal owner-gate refusal on {ARCHIVE_ACTION}: caller {caller} != owner {owner} (id={id})"
        );
        crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.to_string()
    };
    Ok(Some(StoreError::PermissionDenied {
        action: ARCHIVE_ACTION.to_string(),
        target: id.to_string(),
        reason,
    }))
}

/// #7099 / #7111 — map the typed `(title, namespace)` slot refusal a routed
/// create funnel returns (`insert_inner`, the consolidate destination
/// admission) onto the SAL `Conflict` the postgres adapter returns. The id is
/// carried verbatim, so a hidden holder (empty id) is never named; write-clock
/// refusals (#10403) fall through to [`write_funnel_err`]. It DECIDES nothing:
/// the admission already ran.
pub(super) fn slot_conflict_or_backend(e: anyhow::Error) -> StoreError {
    match e.downcast_ref::<crate::storage::ConflictError>() {
        Some(c) => StoreError::Conflict {
            id: c.existing_id.clone(),
        },
        None => write_funnel_err(e),
    }
}

/// #10403 / #10407 — a write funnel error: a refused write clock is the ONE
/// `IntegrityFailed` envelope with the shared reason text the postgres twin
/// returns (`PgWriteClock`), and a post-redaction secret-screen refusal is
/// `InvalidInput` matching the postgres twin; anything else stays a backend
/// detail.
pub(super) fn write_funnel_err(e: anyhow::Error) -> StoreError {
    match e.downcast::<crate::models::write_clock::WriteClockError>() {
        Ok(refused) => StoreError::IntegrityFailed {
            detail: refused.to_string(),
        },
        Err(other) => match other.downcast::<crate::secret_screen::ResidualRefusal>() {
            Ok(refused) => StoreError::InvalidInput {
                detail: refused.to_string(),
            },
            Err(rest) => box_err(rest),
        },
    }
}

/// #10403 — an idempotent capture / recover funnel error. These funnels
/// carry a string error (`<CODE>: <detail>`), so a refused write clock is
/// recognised by its exact text: the `MEMORY_INSERT_FAILED` envelope around
/// the very refusal `canonical_memory_clocks` gives for the same memory
/// (the captured row differs from `memory` only in metadata). Only that
/// exact string becomes the `IntegrityFailed` envelope the postgres twin
/// returns; every other failure (a begin, dedup or commit outage) keeps its
/// own backend detail and is never reported as a clock refusal.
pub(super) fn idempotent_write_err(memory: &Memory, e: String) -> StoreError {
    if let Err(refused) = crate::models::write_clock::canonical_memory_clocks(memory) {
        let detail = refused.to_string();
        if e == format!("{}: {detail}", crate::storage::ERR_MEMORY_INSERT) {
            return StoreError::IntegrityFailed { detail };
        }
    }
    box_err(e)
}
/// #4447 — map the typed in-transaction by-id refusal onto the ONE
/// `PermissionDenied` envelope the postgres adapter returns (error parity);
/// anything else stays a backend detail.
pub(super) fn by_id_refusal(e: anyhow::Error, action: &str) -> StoreError {
    match e.downcast::<crate::storage::InboundByIdNamespaceRefused>() {
        Ok(refused) => StoreError::PermissionDenied {
            action: action.to_string(),
            target: refused.id.clone(),
            reason: refused.to_string(),
        },
        Err(other) => write_funnel_err(other),
    }
}

/// #10062 — keep the typed sealed-row export refusal typed across this
/// adapter: [`StoreError::SealedExportRefused`] (code
/// `SEALED_EXPORT_REFUSED`, HTTP 409), exactly what the postgres adapter
/// returns (backend parity). Anything else stays a backend detail.
pub(super) fn export_refusal(e: anyhow::Error) -> StoreError {
    match e.downcast::<crate::export_sealed::SealedExportRefused>() {
        Ok(refused) => StoreError::SealedExportRefused(refused),
        Err(other) => box_err(other),
    }
}

/// Map the typed coordination-guard refusal onto the SAL error: quota and
/// validation keep their structural variants (the postgres twin maps
/// `prepare_action` to `IntegrityFailed` the same way); a driver fault
/// stays a backend detail, byte-identical to the pre-typed funnel.
pub(super) fn memory_guard_err(e: crate::errors::MemoryError) -> StoreError {
    match e {
        crate::errors::MemoryError::QuotaExceeded(quota) => StoreError::QuotaExceeded {
            agent_id: quota.agent_id,
            namespace: quota.namespace,
            limit: quota.limit.as_str().to_string(),
            current: quota.current,
            max: quota.max,
        },
        crate::errors::MemoryError::ValidationFailed(detail) => {
            StoreError::IntegrityFailed { detail }
        }
        crate::errors::MemoryError::AuditTrailUnavailable(reason) => {
            StoreError::AuditTrailUnavailable { reason }
        }
        crate::errors::MemoryError::SchemaAheadOfBinary(detail) => {
            StoreError::SchemaAheadOfBinary { detail }
        }
        other => box_err(other.message()),
    }
}

/// v1.0.0 #3474 — SAL-layer `GovernedAction` back to its `models` twin, the
/// inverse of the `From` impl in `store::mod`. The two enums exist so the
/// trait surface need not import the models crate at every site; the sqlite
/// adapter delegates to a `db::` free function that speaks the models form.
pub(super) fn models_governed_action(
    action: crate::store::GovernedAction,
) -> crate::models::GovernedAction {
    match action {
        crate::store::GovernedAction::Store => crate::models::GovernedAction::Store,
        crate::store::GovernedAction::Delete => crate::models::GovernedAction::Delete,
        crate::store::GovernedAction::Promote => crate::models::GovernedAction::Promote,
        crate::store::GovernedAction::Reflect => crate::models::GovernedAction::Reflect,
    }
}

/// Preserve the #3464 authorization refusal across the sqlite SAL adapter so
/// callers receive the same typed 403 as PostgreSQL, never a backend-shaped
/// 500. Every other storage failure retains the established mapping.
pub(super) fn pubkey_bind_err(error: anyhow::Error, agent_id: &str) -> StoreError {
    use crate::identity::pubkey_bind::{BackfillBoundAtError, BindProofError, StorageAuthRefusal};
    if let Some(bound_at_err) = error.downcast_ref::<BackfillBoundAtError>().or_else(|| {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<BackfillBoundAtError>())
    }) {
        return StoreError::IntegrityFailed {
            detail: bound_at_err.to_string(),
        };
    }
    if error.downcast_ref::<BindProofError>().is_some()
        || error.downcast_ref::<StorageAuthRefusal>().is_some()
    {
        let reason = error
            .downcast_ref::<StorageAuthRefusal>()
            .copied()
            .or_else(|| {
                error
                    .chain()
                    .find_map(|cause| cause.downcast_ref::<StorageAuthRefusal>().copied())
            })
            .map_or(StorageAuthRefusal::AUDIT_UNCLASSIFIED_REFUSAL, |cause| {
                cause.audit_reason()
            });
        StoreError::PermissionDenied {
            action: crate::models::layer_consts::BIND_AGENT_PUBKEY_ACTION.to_string(),
            target: agent_id.to_string(),
            reason: reason.to_string(),
        }
    } else {
        box_err(error)
    }
}
