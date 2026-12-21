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

/// Durable attested-write replay-dedup ledger table (v95 / #3419).
#[cfg_attr(not(feature = "sal"), allow(dead_code))]
pub(crate) const TABLE_ATTESTED_WRITE_LEDGER: &str = "attested_write_ledger";

/// Durable pending-action approval queue table (v21 / #1558).
#[cfg_attr(not(feature = "sal"), allow(dead_code))]
pub(crate) const TABLE_PENDING_ACTIONS: &str = "pending_actions";

/// Embedded Postgres DDL doc twin, applied by `PostgresStore::migrate_v96`.
pub const MIGRATION_V96_POSTGRES: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/postgres/0053_v96_embed_skip.sql"
));

/// Transactional teardown for the Postgres v96 embedding-dependent trigger.
#[cfg(any(test, feature = "sal-postgres"))]
pub(crate) const POSTGRES_DROP_CLEAR_TRIGGER: &str =
    "DROP TRIGGER IF EXISTS memories_embed_skip_clear ON memories";

/// Canonical recreation of the v96 clear trigger after an embedding column
/// type conversion.
#[cfg(any(test, feature = "sal-postgres"))]
pub(crate) const POSTGRES_CREATE_CLEAR_TRIGGER: &str = "\
CREATE TRIGGER memories_embed_skip_clear
AFTER UPDATE OF content, encrypted_envelope, embedding ON memories
FOR EACH ROW
EXECUTE FUNCTION trg_embed_skip_clear()";

/// PostgreSQL (jsonb): boolean SQL expression, true when column `$col` holds
/// the effect-applied marker (mirror of `payload_has_effect_marker`).
#[cfg_attr(not(feature = "sal-postgres"), allow(unused_macros))]
macro_rules! marker_present_pg {
    ($col:literal) => {
        concat!(
            "COALESCE(jsonb_typeof(",
            $col,
            ") = 'object' AND jsonb_typeof(",
            $col,
            " -> '__effect_applied_at') = 'string', false)"
        )
    };
}

/// PostgreSQL: true when column `$col` carries NO effect-applied marker.
#[cfg_attr(not(feature = "sal-postgres"), allow(unused_macros))]
macro_rules! marker_absent_pg {
    ($col:literal) => {
        concat!(
            "(NOT COALESCE(jsonb_typeof(",
            $col,
            ") = 'object' AND jsonb_typeof(",
            $col,
            " -> '__effect_applied_at') = 'string', false))"
        )
    };
}
pub(crate) use marker_absent_pg;
#[cfg(feature = "sal-postgres")]
pub(crate) use marker_present_pg;
