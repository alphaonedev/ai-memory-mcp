// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic schema-guard and watermark DTOs (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies and zero process-global statics;
//! re-exported from `crate::storage::schema_guard` and
//! `crate::storage::schema_integrity` so existing callers compile unchanged.

use std::fmt;

/// Backend discriminator for SQLite.
pub use crate::models::layer_consts::BACKEND_SQLITE;

/// Backend discriminator for PostgreSQL.
pub use crate::models::layer_consts::BACKEND_POSTGRES;

/// Selector that points the CLI at a sqlite backup copy.
pub const COPY_SELECTOR_SQLITE: &str = "--db <copy>";

/// Selector that points the CLI at a postgres backup copy (#8679).
pub const COPY_SELECTOR_POSTGRES: &str = "--store-url <copy-url>";

/// Append-only bootstrap-`SCHEMA` relation whose identity-lineage chain is
/// guarded by a high-water mark (#3172).
pub const TABLE_AGENT_LINEAGE: &str = "agent_lineage";

/// Durable high-water-mark side table (bootstrap-`SCHEMA`, both backends).
pub const TABLE_LINEAGE_WATERMARK: &str = "lineage_integrity_watermark";

/// Result of the pre-bootstrap schema-version probe (#2445 / #2564).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaStamp {
    /// Genuinely fresh database (no `schema_version` or no durable rows).
    Fresh,
    /// Zero or negative stamp on a database that is provably not fresh.
    Zeroed(i64),
    /// Recorded `MAX(version)`, always `>= 1`.
    Known(i64),
}

impl SchemaStamp {
    /// Diagnostic reading of the recorded stamp (`Fresh` as `0`).
    #[must_use]
    pub const fn version(self) -> i64 {
        match self {
            Self::Fresh => 0,
            Self::Zeroed(v) | Self::Known(v) => v,
        }
    }
}

/// Typed refusal for a zeroed or negative schema stamp on a populated database (#2564).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaStampZeroed {
    pub observed: i64,
    pub supported: i64,
    pub backend: &'static str,
    pub target: String,
    pub detail: String,
}

impl fmt::Display for SchemaStampZeroed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for SchemaStampZeroed {}

/// Typed refusal when a database's schema is ahead of this binary (#2445).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaAheadOfBinary {
    pub observed: i64,
    pub supported: i64,
    pub backend: &'static str,
    pub target: String,
    pub detail: String,
}

impl fmt::Display for SchemaAheadOfBinary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for SchemaAheadOfBinary {}

/// Typed refusal when `schema_version` exceeds `MAX_SCHEMA_VERSION`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaVersionPoisoned {
    pub observed: i64,
    pub max: i64,
    pub supported: i64,
    pub backend: &'static str,
    pub target: String,
    pub detail: String,
}

impl fmt::Display for SchemaVersionPoisoned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for SchemaVersionPoisoned {}

/// One append-only bootstrap-`SCHEMA` relation guarded by a high-water mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WatermarkedRelation {
    pub name: &'static str,
    pub integrity_note: &'static str,
}

/// SSOT of watermarked append-only bootstrap relations.
pub const WATERMARKED_RELATIONS: &[WatermarkedRelation] = &[WatermarkedRelation {
    name: TABLE_AGENT_LINEAGE,
    integrity_note: "the identity-succession lineage chain (genesis → rotation → recovery → \
                     revocation records keyed by (agent_id, epoch)) is gone — every agent's \
                     cryptographic provenance back to genesis, and the v80 custody/revocation \
                     history, cannot be verified",
}];

/// Verdict of comparing a watermarked relation's live count against its mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatermarkVerdict {
    /// Live count is at or above the recorded mark.
    Intact { advance_to: Option<i64> },
    /// Stored mark strictly exceeds live count: append-only relation lost rows.
    Regressed { high_water: i64, current: i64 },
}

/// Pure classification of a live count against a stored high-water mark.
#[must_use]
pub fn classify_watermark(stored: Option<i64>, current: i64) -> WatermarkVerdict {
    let high_water = stored.unwrap_or(0);
    if high_water > current {
        WatermarkVerdict::Regressed {
            high_water,
            current,
        }
    } else if current > high_water {
        WatermarkVerdict::Intact {
            advance_to: Some(current),
        }
    } else {
        WatermarkVerdict::Intact { advance_to: None }
    }
}
