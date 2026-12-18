// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Schema-behind read-only refusal and provenance-column read-fault classification.

use std::fmt;

use super::{BACKEND_POSTGRES, BACKEND_SQLITE, SchemaStamp};

/// v1.0.0 #3411 / #3434 — slug for a schema-behind refusal on a read-only
/// verb (`boot`, `doctor`). A writer would migrate; these verbs must not.
pub const SCHEMA_BEHIND_READ_ONLY_REFUSAL: &str =
    crate::errors::error_codes::SCHEMA_BEHIND_READ_ONLY_REFUSAL;

/// Repair command named for a SQLITE store that is behind. Private on purpose:
/// every renderer (schema guard, `boot`, `doctor`, the provenance fault) gets
/// the text from [`schema_behind_repair_clause`], never from this constant.
/// `stats` opens the file through the migrating open (`db::open`, `cli/gc.rs`),
/// parses in every feature set and leaves no listener; the cell
/// `the_sqlite_repair_command_migrates_an_old_stamp_fixture_9557` binds this text
/// to that behaviour.
pub(super) const SCHEMA_BEHIND_REPAIR: &str = "ai-memory --db <path> stats";

/// v1.0.0 #9504 — repair command for a POSTGRES store that is behind: opening
/// the store runs the upgrade ladder (`docs/postgres-age-guide.md`, "Old
/// postgres schema version detected"; `schema-init` is `--features sal`).
const SCHEMA_BEHIND_REPAIR_POSTGRES: &str = "ai-memory schema-init --store-url <url>";

/// Companion repair: starting the daemon runs [`crate::db::open`], which
/// migrates (the default build has no `migrate` subcommand).
pub(super) const SCHEMA_BEHIND_REPAIR_DAEMON: &str = "start the daemon";

/// v1.0.0 #9557 B2 — the clause for a backend label this binary does not
/// know. It names no repair command (any verb would be another backend's) and
/// says why.
const SCHEMA_BEHIND_REPAIR_UNKNOWN_BACKEND: &str =
    "Repair: the backend is not known, so no repair command is named; start the daemon";

/// The stores a schema-behind repair text can be about. Parsed from the label
/// with an EXACT match ([`Self::from_label`]); everything else is
/// [`Self::Unknown`], which has its own text and never borrows a verb.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RepairBackend {
    Sqlite,
    Postgres,
    Unknown,
}

impl RepairBackend {
    fn from_label(label: &str) -> Self {
        match label {
            BACKEND_SQLITE => Self::Sqlite,
            BACKEND_POSTGRES => Self::Postgres,
            _ => Self::Unknown,
        }
    }
}

/// v1.0.0 #9504 / #9557 B2 B4 / #9564 — THE one place an operator-facing
/// schema-behind repair text is built: `Repair: ...` for the backend named by
/// `backend` ([`BACKEND_SQLITE`] or [`BACKEND_POSTGRES`]). The match is
/// exhaustive over [`RepairBackend`], so an unknown label gets the
/// [`SCHEMA_BEHIND_REPAIR_UNKNOWN_BACKEND`] text and never another backend's
/// command. `boot`, `doctor`, [`SchemaBehindReadOnly`] and
/// [`ProvenanceReadFault`] all render through this function.
#[must_use]
pub fn schema_behind_repair_clause(backend: &str) -> String {
    match RepairBackend::from_label(backend) {
        RepairBackend::Sqlite => {
            format!("Repair: `{SCHEMA_BEHIND_REPAIR}` or {SCHEMA_BEHIND_REPAIR_DAEMON}")
        }
        RepairBackend::Postgres => {
            format!("Repair: `{SCHEMA_BEHIND_REPAIR_POSTGRES}` or {SCHEMA_BEHIND_REPAIR_DAEMON}")
        }
        RepairBackend::Unknown => SCHEMA_BEHIND_REPAIR_UNKNOWN_BACKEND.to_string(),
    }
}

/// v1.0.0 #3411 / #3434 — the typed refusal: this database's schema is
/// BEHIND what this binary's migration ladder produces, and the caller is
/// a read-only verb that must not migrate.
///
/// Distinct from [`SchemaAheadOfBinary`] (run a newer binary) and from
/// [`SchemaStampZeroed`] (the stamp row was destroyed). The operator
/// action is to migrate this database, then re-run the verb.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaBehindReadOnly {
    /// The version recorded in the database's `schema_version` relation.
    pub observed: i64,
    /// The tip this binary's ladder produces (`CURRENT_SCHEMA_VERSION`).
    pub supported: i64,
    /// [`BACKEND_SQLITE`] or [`BACKEND_POSTGRES`].
    pub backend: &'static str,
    /// The database file path (sqlite) or a redacted store label (postgres).
    pub target: String,
    /// The fully rendered operator-facing message.
    pub detail: String,
}

impl SchemaBehindReadOnly {
    /// Build the refusal, rendering both versions and the repair verbs.
    #[must_use]
    pub fn new(observed: i64, backend: &'static str, target: &str) -> Self {
        let supported = crate::storage::migrations::current_schema_version();
        Self {
            observed,
            supported,
            backend,
            target: target.to_string(),
            detail: render_behind(observed, supported, backend, target),
        }
    }
}

impl fmt::Display for SchemaBehindReadOnly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for SchemaBehindReadOnly {}

fn render_behind(observed: i64, supported: i64, backend: &str, target: &str) -> String {
    format!(
        "{slug}: database schema is BEHIND this binary: {target} ({backend}) is on schema \
         v{observed}, but ai-memory {bin} is at v{supported}. This read-only verb will not \
         migrate. {repair}, then re-run.",
        slug = SCHEMA_BEHIND_READ_ONLY_REFUSAL,
        bin = crate::PKG_VERSION,
        repair = schema_behind_repair_clause(backend),
    )
}

/// The schema version that added the content-id columns (`memories.cid`,
/// `memories.cid_genesis`).
pub(crate) const PROVENANCE_CID_SCHEMA_VERSION: i64 = 74;

/// #9435 (conductor ruling 8c59363f, form A) / #9496 — a provenance read whose
/// column does not exist. Each variant names ONLY the cause the classifier
/// established by reading the store (invariant B): the column alone never
/// proves "older than v74", so the recorded stamp is read too. The failed read
/// is kept as `source()` and not repeated in `Display` (ERRORS-11).
#[derive(Debug)]
pub(crate) enum ProvenanceReadFault {
    /// The stamp is below v74 (or the store is unstamped and empty): the
    /// column is missing because the schema predates it. Migrating adds it.
    ColumnMissingPreV74 {
        column: &'static str,
        source: rusqlite::Error,
    },
    /// The stamp says v74 or later, yet the column is absent: the stamp and
    /// the table shape disagree, and a migrating open will not re-add it.
    ColumnMissingAtStamp {
        column: &'static str,
        stamp: i64,
        source: rusqlite::Error,
    },
    /// The `memories` table itself does not exist.
    MemoriesTableMissing {
        column: &'static str,
        source: rusqlite::Error,
    },
    /// The column is absent and the recorded stamp could not be read.
    StampUnreadable {
        column: &'static str,
        source: anyhow::Error,
    },
    /// The column is absent and the stamp is one no migration writes (zero or
    /// negative on a populated store).
    StampInvalid {
        column: &'static str,
        stamp: i64,
        source: rusqlite::Error,
    },
}

impl fmt::Display for ProvenanceReadFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ColumnMissingPreV74 { column, .. } => write!(
                f,
                "provenance column memories.{column} is missing: this database is on a schema \
                 older than v{v} (the content-id columns). {repair}, then re-run.",
                column = column,
                v = PROVENANCE_CID_SCHEMA_VERSION,
                repair = schema_behind_repair_clause(BACKEND_SQLITE),
            ),
            Self::ColumnMissingAtStamp { column, stamp, .. } => write!(
                f,
                "provenance column memories.{column} is missing, but this database is stamped \
                 schema v{stamp}, which has it (added at v{v}): the stamp and the table shape \
                 disagree, and a migrating open does not re-add the column. Repair: restore the \
                 database from a backup, then re-run.",
                column = column,
                stamp = stamp,
                v = PROVENANCE_CID_SCHEMA_VERSION,
            ),
            Self::MemoriesTableMissing { column, .. } => write!(
                f,
                "provenance read of memories.{column} failed: the memories table does not exist \
                 in this database. Check the database path.",
                column = column
            ),
            Self::StampUnreadable { column, .. } => write!(
                f,
                "provenance column memories.{column} is missing and the recorded schema version \
                 cannot be read, so the cause is not established. Inspect the database before \
                 any repair.",
                column = column
            ),
            Self::StampInvalid { column, stamp, .. } => write!(
                f,
                "provenance column memories.{column} is missing and the recorded schema version \
                 is v{stamp}, which no migration writes, so the cause is not established. \
                 Inspect the database before any repair.",
                column = column,
                stamp = stamp
            ),
        }
    }
}

impl std::error::Error for ProvenanceReadFault {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ColumnMissingPreV74 { source, .. }
            | Self::ColumnMissingAtStamp { source, .. }
            | Self::MemoriesTableMissing { source, .. }
            | Self::StampInvalid { source, .. } => Some(source),
            Self::StampUnreadable { source, .. } => Some(source.as_ref()),
        }
    }
}

/// #9435 / #9496 — classify a failed provenance read. Every step is a
/// STRUCTURAL read, never a match on error text: a present column, or a probe
/// that cannot answer, returns the original storage error unchanged; an absent
/// column is named by what the store's own stamp says (invariant B).
pub(crate) fn classify_provenance_read_error(
    conn: &rusqlite::Connection,
    err: rusqlite::Error,
    column: &'static str,
) -> anyhow::Error {
    let present = conn.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('memories') WHERE name = ?1",
        [column],
        |r| r.get::<_, i64>(0),
    );
    if !matches!(present, Ok(0)) {
        return anyhow::Error::new(err);
    }
    match crate::storage::connection::sqlite_table_present(conn, crate::storage::TABLE_MEMORIES) {
        Ok(true) => {}
        Ok(false) => {
            return anyhow::Error::new(ProvenanceReadFault::MemoriesTableMissing {
                column,
                source: err,
            });
        }
        Err(_) => return anyhow::Error::new(err),
    }
    let fault = match crate::storage::connection::probe_schema_stamp(conn) {
        Err(probe) => ProvenanceReadFault::StampUnreadable {
            column,
            source: probe.context(err.to_string()),
        },
        Ok(SchemaStamp::Zeroed(stamp)) => ProvenanceReadFault::StampInvalid {
            column,
            stamp,
            source: err,
        },
        Ok(SchemaStamp::Known(stamp)) if stamp >= PROVENANCE_CID_SCHEMA_VERSION => {
            ProvenanceReadFault::ColumnMissingAtStamp {
                column,
                stamp,
                source: err,
            }
        }
        // Below v74, or unstamped AND empty (`Fresh`): a migrating open adds
        // the column, so the pre-v74 remedy is the established one.
        Ok(SchemaStamp::Known(_) | SchemaStamp::Fresh) => {
            ProvenanceReadFault::ColumnMissingPreV74 {
                column,
                source: err,
            }
        }
    };
    anyhow::Error::new(fault)
}

/// v1.0.0 #3411 / #3434 — recover the schema-behind verdict from an
/// `anyhow` chain so `boot` / `doctor` report the drift (and the repair)
/// instead of an opaque open / raw-SQL failure.
#[must_use]
pub fn schema_behind_read_only(err: &anyhow::Error) -> Option<&SchemaBehindReadOnly> {
    err.downcast_ref::<SchemaBehindReadOnly>()
}
