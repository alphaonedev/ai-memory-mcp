// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite `archived_memories` row struct and mapper (extracted from
//! `portability::read` for layering parity under Epic #10749).

use crate::models::{Tier, field_names};

// Single SSOT lifted in w4-store-portability (`#10749`).
pub use crate::store::sal_portability::dto_pure::ArchivedMemoryRow;

/// Column name for `archived_memories.original_tier` (shared across SQLite/PG archive migration).
pub(crate) const COL_ORIGINAL_TIER: &str = "original_tier";
/// Column name for `archived_memories.original_expires_at` (shared across SQLite/PG archive migration).
pub(crate) const COL_ORIGINAL_EXPIRES_AT: &str = "original_expires_at";

/// The shared `archived_memories` row mapper (one SSOT for the read-all
/// export path, the #3151 single-row divergence probe, and the #9946 SAL
/// paged archive export).
pub(crate) fn row_to_archived_memory(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<ArchivedMemoryRow> {
    let memory = crate::storage::row_to_memory(row)?;
    let original_tier = row
        .get::<_, Option<String>>(COL_ORIGINAL_TIER)
        .unwrap_or(None)
        .and_then(|s| Tier::from_str(&s));
    Ok(ArchivedMemoryRow {
        memory,
        archived_at: row.get(field_names::ARCHIVED_AT)?,
        archive_reason: row
            .get(field_names::ARCHIVE_REASON)
            .unwrap_or_else(|_| "ttl_expired".to_string()),
        original_tier,
        original_expires_at: row
            .get::<_, Option<String>>(COL_ORIGINAL_EXPIRES_AT)
            .unwrap_or(None),
        embedding: row.get::<_, Option<Vec<u8>>>("embedding").unwrap_or(None),
        embedding_dim: row
            .get::<_, Option<i32>>(field_names::EMBEDDING_DIM)
            .unwrap_or(None),
        embedding_space: row
            .get::<_, Option<String>>(field_names::EMBEDDING_SPACE)
            .unwrap_or(None),
        atomised_into: row
            .get::<_, Option<i64>>(field_names::ATOMISED_INTO)
            .unwrap_or(None),
        atom_of: row
            .get::<_, Option<String>>(field_names::ATOM_OF)
            .unwrap_or(None),
        mentioned_entity_id: row
            .get::<_, Option<String>>(field_names::MENTIONED_ENTITY_ID)
            .unwrap_or(None),
        kind_provenance: row
            .get::<_, Option<String>>("kind_provenance")
            .unwrap_or(None),
    })
}
