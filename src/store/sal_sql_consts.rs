// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic SQL fragments and shared table/marker constants reused by
//! both SQLite and PostgreSQL adapters (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies and zero imports from either backend.

/// SQL list of the terminal A2A `TASK_STATE_*` strings (completed, failed,
/// canceled, rejected), shared by both backends' retention bounds.
pub const A2A_TERMINAL_STATES_SQL: &str = "'TASK_STATE_COMPLETED', 'TASK_STATE_FAILED', \
     'TASK_STATE_CANCELED', 'TASK_STATE_REJECTED'";

/// Shared `AND state = ` prefix referenced by both sqlite and postgres
/// checkpoint list queries.
pub const SQL_AND_STATE_EQ: &str = " AND state = ";

/// Shared SQL fragment for newest-first checkpoint ordering + `LIMIT`.
pub const SQL_ORDER_BY_CREATED_DESC_LIMIT: &str = " ORDER BY created_at DESC LIMIT ";

/// Shared SQL fragment for newest-first routine ordering + `LIMIT`.
pub const SQL_ORDER_BY_STARTED_DESC_LIMIT: &str = " ORDER BY started_at DESC LIMIT ";

/// Predicate excluding remembered-unembeddable rows from an unembedded scan
/// (#3344). Leading ` AND` so it composes onto an existing `WHERE`.
pub const SQL_AND_NOT_SKIPPED: &str = " AND id NOT IN (SELECT memory_id FROM embed_skip)";

/// Shared SQL fragment matching rows with an unattributed `embedding_space`.
pub const SQL_FRAGMENT_EMBEDDING_SPACE_UNATTRIBUTED: &str =
    "(embedding_space IS NULL OR embedding_space = '')";

/// Canonical schema-version probe shared by both SAL adapters, boot, and
/// `schema-init` (#1558 batch 6).
pub(crate) const SELECT_SCHEMA_VERSION_SQL: &str =
    "SELECT COALESCE(MAX(version), 0) FROM schema_version";

/// Once-marker delimiting the one-shot body inside the v102 `sync_seq`
/// migrations on both backends.
pub const MIGRATION_V102_ONCE_MARKER: &str = "-- @@v102-once@@";

/// Edge-preservation snapshot table of `memory_links` (v70 / #1771 / #3250).
pub(crate) const TABLE_ARCHIVED_MEMORY_LINKS: &str = "archived_memory_links";
