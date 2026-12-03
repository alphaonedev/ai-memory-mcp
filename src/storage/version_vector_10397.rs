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
    /// Source-row restore/import funnel (`restore_or_conflict`, `import_rows`):
    /// preserve source-row `version_vector` entries and stamp this node (#9949).
    PreserveSourceAndStamp,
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

/// Derive the `metadata` JSON value to persist for `mem` under `vv_mode`.
pub(super) fn derive_insert_metadata(
    conn: &Connection,
    mem: &Memory,
    vv_mode: VersionVectorStampMode<'_>,
    conflict_arm: InsertConflictArm,
) -> Result<serde_json::Value> {
    match vv_mode {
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
                crate::federation::identity::resolver::local_node_identity(),
                &mem.updated_at,
                write_now,
            );
            Ok(m)
        }
        VersionVectorStampMode::LocalDerivedWithPrior(prior) => {
            let write_now = crate::models::write_clock::WriteClock::now()?.instant();
            let mut m = mem.metadata.clone();
            crate::models::stamp_local_version_vector(
                &mut m,
                Some(prior),
                crate::federation::identity::resolver::local_node_identity(),
                &mem.updated_at,
                write_now,
            );
            Ok(m)
        }
        VersionVectorStampMode::PreserveSourceAndStamp => {
            let mut m = mem.metadata.clone();
            crate::models::stamp_version_vector(
                &mut m,
                crate::federation::identity::resolver::local_node_identity(),
                &mem.updated_at,
            );
            Ok(m)
        }
        VersionVectorStampMode::RemoteKeepVerbatim => Ok(mem.metadata.clone()),
    }
}
