// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 mutation-site labels and DTO (`BACKEND_LABEL_*`, `funnel`,
//! `MutationSite`) lifted out of `crate::identity::owner_stamp`.
//!
//! Re-exported verbatim by `crate::identity::owner_stamp`.

use crate::models::layer_consts::{BACKEND_POSTGRES, BACKEND_SQLITE};

/// Backend label for the sqlite adapter (the schema-guard SSOT spelling).
pub const BACKEND_LABEL_SQLITE: &str = BACKEND_SQLITE;
/// Backend label for the postgres adapter (the schema-guard SSOT spelling).
pub const BACKEND_LABEL_POSTGRES: &str = BACKEND_POSTGRES;

/// The closed set of mutation-funnel labels carried on the counter. Closed so
/// the metric's label cardinality is bounded by the source, never by traffic.
pub mod funnel {
    /// Memory update (trait `update`, HTTP `PUT`, MCP `memory_update`).
    pub const UPDATE: &str = "update";
    /// Memory delete (trait `delete`, HTTP `DELETE`, MCP `memory_delete`).
    pub const DELETE: &str = "delete";
    /// Promote (tier / namespace promotion).
    pub const PROMOTE: &str = "promote";
    /// Link creation (source-owner gate).
    pub const LINK: &str = "link";
    /// Link deletion.
    pub const UNLINK: &str = "unlink";
    /// Archive (live row → cold storage).
    pub const ARCHIVE: &str = "archive";
    /// Archive restore (cold storage → live row).
    pub const RESTORE: &str = "restore";
    /// Owner-scoped forget by filter.
    pub const FORGET: &str = "forget";
    /// Consolidation (source admission + synthesis pool).
    pub const CONSOLIDATE: &str = "consolidate";
    /// Knowledge-graph edge invalidation.
    pub const KG_INVALIDATE: &str = "kg_invalidate";
    /// Auto-tag (rewrites the row's tags).
    pub const AUTO_TAG: &str = "auto_tag";
    /// Share (cross-agent delivery of a source row).
    pub const SHARE: &str = "share";
    /// Swarm rewind (root-row gate).
    pub const SWARM_REWIND: &str = "swarm_rewind";
    /// Store-time synthesis pool (supersede / merge candidates).
    pub const SYNTHESIS: &str = "synthesis";
    /// Atomise (archives the source and re-owns its content as atoms, #8753).
    pub const ATOMISE: &str = "atomise";
}

/// Where a mutation decision is taken: the backend + funnel labels carried on
/// the #3124 observability counter. `const` constructors so call sites name
/// their site as a compile-time constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutationSite {
    /// Backend label ([`BACKEND_LABEL_SQLITE`] / [`BACKEND_LABEL_POSTGRES`]).
    pub backend: &'static str,
    /// Funnel label (one of the [`funnel`] consts).
    pub funnel: &'static str,
}

impl MutationSite {
    /// A site on an explicit backend label (e.g. `StorageBackend::as_str()`).
    #[must_use]
    pub const fn new(backend: &'static str, funnel: &'static str) -> Self {
        Self { backend, funnel }
    }

    /// A sqlite-backend site.
    #[must_use]
    pub const fn sqlite(funnel: &'static str) -> Self {
        Self::new(BACKEND_LABEL_SQLITE, funnel)
    }

    /// A postgres-backend site.
    #[must_use]
    pub const fn postgres(funnel: &'static str) -> Self {
        Self::new(BACKEND_LABEL_POSTGRES, funnel)
    }
}
