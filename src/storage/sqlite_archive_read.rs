// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite `archived_memories` row struct and mapper (extracted from
//! `portability::read` for layering parity under Epic #10749).

use crate::models::{Memory, Tier, field_names};

/// One `archived_memories` row for export (issue #2571) — the v1 spec §6.4
/// class ("same column set as `memories[]`, plus `archived_at` /
/// `archive_reason` / `original_tier` / `original_expires_at` /
/// `embedding` / `embedding_dim`") extended with the v49/#1025
/// atomisation/entity columns and the v84/v87 `embedding_space` /
/// `kind_provenance` additions. The live-shaped columns cross through
/// [`crate::storage::row_to_memory`] — the SAME mapper `export_all` uses for
/// `memories[]` — so content is DECRYPTED at read time exactly like a live
/// export (the envelope never carries ciphertext) and `cid` is always
/// `None`: `archived_memories` never gained the v74 cid columns (content-
/// addressing is a `memories`-only concept).
#[derive(Debug, Clone)]
pub struct ArchivedMemoryRow {
    /// The live-Memory-shaped columns (decrypted content, typed enums).
    pub memory: Memory,
    pub archived_at: String,
    pub archive_reason: String,
    pub original_tier: Option<Tier>,
    pub original_expires_at: Option<String>,
    pub embedding: Option<Vec<u8>>,
    pub embedding_dim: Option<i32>,
    pub embedding_space: Option<String>,
    pub atomised_into: Option<i64>,
    pub atom_of: Option<String>,
    pub mentioned_entity_id: Option<String>,
    pub kind_provenance: Option<String>,
}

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
