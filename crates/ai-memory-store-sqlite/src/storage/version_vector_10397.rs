// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10397 — SQLite local vs. source-row `metadata.version_vector` stamping.

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};

use super::InsertConflictArm;
use crate::models::Memory;

/// #10397 — how [`super::insert_inner`] derives `metadata.version_vector`.
#[derive(Debug, Clone, Copy)]
pub(super) enum VersionVectorStampMode<'a> {
    /// Local write funnel: drop caller-supplied `metadata.version_vector`,
    /// seed from any existing stored row at `(title, namespace)` (on `Merge`),
    /// and stamp this node at a write-clock-bounded timestamp.
    LocalDerived,
    /// Local supersede funnel: drop caller-supplied `metadata.version_vector`,
    /// seed from the archived prior row's stored metadata, and stamp this node.
    LocalDerivedWithPrior(&'a serde_json::Value),
    /// Source-row restore funnel (`restore_or_conflict`, `import_rows`):
    /// preserve source-row `version_vector` entries and stamp this node (#9949).
    PreserveSourceAndStamp,
    /// Convenience/portability import funnel (`insert_with_conflict_source_clock`):
    /// preserve a valid non-empty source `version_vector` verbatim (matching PG's
    /// `preserve_source_stamped_metadata`); only stamp legacy clockless rows
    /// bounded against far-future clock skew (#9944 / #10397).
    ImportPreserveSource,
    /// Federation/portability remote admission (`insert_imported*`): keep the
    /// source `version_vector` verbatim without stamping this node.
    RemoteKeepVerbatim,
}

/// #10397 — source-row import insert (`SqliteStore::import_rows`): preserves
/// source `metadata.version_vector` entries while stamping this node (#9949).
///
/// # Errors
///
/// Identical to [`super::insert`].
pub fn insert_with_source_clock(conn: &Connection, mem: &Memory) -> Result<String> {
    super::insert_inner(
        conn,
        mem,
        VersionVectorStampMode::PreserveSourceAndStamp,
        InsertConflictArm::Merge,
        None,
    )
}

/// #10402 / #10830 (`S3-P1-2`) — source-row import insert that skips local
/// `signed_events` emission when the enclosing lineage import transaction is
/// replaying the bundle's own `signed_events` audit spine.
///
/// # Errors
///
/// Identical to [`super::insert`].
pub fn insert_with_source_clock_without_audit(conn: &Connection, mem: &Memory) -> Result<String> {
    super::insert_core::insert_inner_with_audit(
        conn,
        mem,
        VersionVectorStampMode::PreserveSourceAndStamp,
        InsertConflictArm::Merge,
        None,
        false,
    )
}

/// #10402 / #10830 (`S3-P1-2`) — local-clock import insert that skips local
/// `signed_events` emission when the enclosing lineage import transaction is
/// replaying the bundle's own `signed_events` audit spine.
///
/// # Errors
///
/// Identical to [`super::insert`].
pub fn insert_without_audit(conn: &Connection, mem: &Memory) -> Result<String> {
    super::insert_core::insert_inner_with_audit(
        conn,
        mem,
        VersionVectorStampMode::LocalDerived,
        InsertConflictArm::Merge,
        None,
        false,
    )
}

/// v0.7.0 fix campaign R1-M3 (#690) — insert a memory under an
/// explicit [`super::ConflictMode`].
///
/// # Errors
///
/// * Bubbles up rusqlite errors from the underlying INSERT.
/// * Under [`super::ConflictMode::Error`], returns a typed [`super::ConflictError`]
///   when `(mem.title, mem.namespace)` already exists.
/// * Under [`super::ConflictMode::Version`], returns an error when no free
///   `title (N)` slot is found within the safety cap.
pub fn insert_with_conflict(
    conn: &Connection,
    mem: &Memory,
    mode: super::ConflictMode,
) -> Result<String> {
    super::insert_with_conflict_inner(conn, mem, mode, VersionVectorStampMode::LocalDerived)
}

/// #10397 / #9944 — source-row import variant of [`insert_with_conflict`]:
/// preserves valid non-empty `metadata.version_vector` entries verbatim while
/// bounding legacy clockless rows against far-future clock skew.
///
/// # Errors
///
/// Identical to [`insert_with_conflict`].
pub fn insert_with_conflict_source_clock(
    conn: &Connection,
    mem: &Memory,
    mode: super::ConflictMode,
) -> Result<String> {
    super::insert_with_conflict_inner(
        conn,
        mem,
        mode,
        VersionVectorStampMode::ImportPreserveSource,
    )
}

/// Derive the `metadata` JSON value to persist for `mem` under `vv_mode`.
pub(super) fn derive_insert_metadata(
    conn: &Connection,
    mem: &Memory,
    vv_mode: VersionVectorStampMode<'_>,
    conflict_arm: InsertConflictArm,
) -> Result<serde_json::Value> {
    let mut out = match vv_mode {
        VersionVectorStampMode::LocalDerived => {
            let prior_meta: Option<serde_json::Value> = if conflict_arm == InsertConflictArm::Merge
            {
                conn.query_row(
                    "SELECT metadata FROM memories WHERE title = ?1 AND namespace = ?2 LIMIT 1",
                    params![&mem.title, &mem.namespace],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            } else {
                None
            };
            let write_now = crate::models::write_clock::WriteClock::now()?.instant();
            let mut m = mem.metadata.clone();
            crate::models::stamp_local_version_vector(
                &mut m,
                prior_meta.as_ref(),
                crate::identity::node_id::local_node_identity(),
                &mem.updated_at,
                write_now,
            );
            m
        }
        VersionVectorStampMode::LocalDerivedWithPrior(prior) => {
            let write_now = crate::models::write_clock::WriteClock::now()?.instant();
            let mut m = mem.metadata.clone();
            crate::models::stamp_local_version_vector(
                &mut m,
                Some(prior),
                crate::identity::node_id::local_node_identity(),
                &mem.updated_at,
                write_now,
            );
            m
        }
        VersionVectorStampMode::PreserveSourceAndStamp => {
            let mut m = mem.metadata.clone();
            crate::models::stamp_version_vector(
                &mut m,
                crate::identity::node_id::local_node_identity(),
                &mem.updated_at,
            );
            m
        }
        VersionVectorStampMode::ImportPreserveSource => {
            let has_valid_vv = mem
                .metadata
                .get(crate::models::field_names::VERSION_VECTOR)
                .and_then(|v| serde_json::from_value::<crate::models::VectorClock>(v.clone()).ok())
                .is_some_and(|vc| !vc.entries.is_empty());
            if has_valid_vv {
                mem.metadata.clone()
            } else {
                let write_now = crate::models::write_clock::WriteClock::now()?.instant();
                let mut m = mem.metadata.clone();
                crate::models::stamp_local_version_vector(
                    &mut m,
                    None,
                    crate::identity::node_id::local_node_identity(),
                    &mem.updated_at,
                    write_now,
                );
                m
            }
        }
        VersionVectorStampMode::RemoteKeepVerbatim => mem.metadata.clone(),
    };
    // #10830 (`DIST-P1-3`) — `_local_restored_at` is stamped exclusively by
    // local `restore_archived*`; strip it across EVERY insert/import funnel
    // (including `turn_capture.rs` `ConflictMode::Error` and `insert_core.rs`).
    crate::models::crdt_merge::strip_caller_local_restored_at(&mut out);
    Ok(out)
}
