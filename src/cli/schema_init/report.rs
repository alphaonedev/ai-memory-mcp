// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Schema-init report payload, URL redaction, and human-readable rendering.

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::cli::CliOutput;

// ---------------------------------------------------------------------------
// Report payload — also the JSON wire shape
// ---------------------------------------------------------------------------

/// Schema enumeration report emitted by `schema-init`. The struct
/// doubles as the `--json` payload, so field names + serialization
/// order are the wire contract: every field stays `serde`-stable.
/// \#3264 — `Deserialize` is derived (not just `Serialize`) so the
/// `#[serde(default)]` markers below are LOAD-BEARING rather than
/// decorative: a payload emitted by an older binary, without the #3264
/// preflight fields, still parses in downstream tooling and in the
/// regression test that pins that contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaInitReport {
    /// The `--store-url` value rendered from the allowlist
    /// ([`crate::url_display::store_url_display`]: scheme / host / port /
    /// database — never userinfo or the query string, #3711). Useful when
    /// the operator pipes JSON output into downstream tooling.
    ///
    /// #1893 — this field used to echo `--store-url` verbatim on the
    /// rationale that "the URL was already in the operator's terminal
    /// scrollback." That holds for a human typing the command, but not
    /// for the `--json` success payload, which is exactly the shape
    /// operators pipe into CI logs, log aggregators, tickets, and
    /// monitoring systems — a materially different and longer-lived
    /// exposure channel than transient scrollback. Every *error* path
    /// in this module already redacts (`#1579 A3`); the success path
    /// now matches so a Postgres credential never leaks from either
    /// path.
    pub url: String,
    /// Backend tag: `"sqlite"` or `"postgres"`.
    pub kind: String,
    /// Sorted list of user table names. Excludes `sqlite_*` system
    /// tables and Postgres `pg_catalog` tables.
    pub tables: Vec<String>,
    /// Sorted list of user view names.
    pub views: Vec<String>,
    /// Sorted list of user function names. SQLite has no user
    /// functions in the C-API sense — this stays empty for SQLite.
    pub functions: Vec<String>,
    /// Sorted list of user index names. SQLite excludes
    /// auto-generated `sqlite_autoindex_*` indices for legibility;
    /// Postgres excludes `pg_catalog`.
    pub indices: Vec<String>,
    /// Sorted list of installed extension names. SQLite has no
    /// extension catalog at the SQL layer — this stays empty for
    /// SQLite.
    pub extensions: Vec<String>,
    /// Highest `version` row in the `schema_version` table. `0` if
    /// the table is empty (should not happen post-init).
    pub schema_version: i64,
    /// `true` when the AGE `memory_graph` projection was created (or
    /// already existed) on this connect. `false` when AGE is not
    /// installed (which is the common case) or the target is
    /// SQLite. Never aborts the verb on its own.
    pub age_projection_created: bool,
    /// Embedding column dimension as it sits in the schema after the
    /// verb returns. For Postgres targets this is read from
    /// `pg_attribute.atttypmod` post-init; for SQLite (which has no
    /// column-level vector dim) this echoes the `--embedding-dim`
    /// flag value as a metadata-only hint to downstream tools.
    /// `None` if the column couldn't be probed (defensive — should
    /// not happen on a successful init).
    #[serde(default)]
    pub embedding_dim: Option<i32>,
    /// `true` when this verb invocation triggered an in-place
    /// `vector(N) → vector(M)` conversion (Postgres v29 migration).
    /// `false` when the schema was already at the requested dim
    /// (idempotent no-op) or the target was SQLite. When `true` the
    /// operator MUST re-run embeddings on the affected memories —
    /// the destructive conversion NULLs them on the way through.
    #[serde(default)]
    pub embedding_dim_migrated: bool,
    /// v1.0.0 (#3264) — the PostgreSQL server offers a usable `vector`
    /// extension (a row in `pg_available_extensions` with a non-NULL
    /// `default_version`). `false` on SQLite, and `false` on a Postgres
    /// server image that never shipped `vector.so` (issue #1065) — the
    /// case whose `CREATE EXTENSION` fails with SQLSTATE `0A000`.
    #[serde(default)]
    pub pgvector_available: bool,
    /// v1.0.0 (#3264) — `vector` is installed in THIS database. Once it
    /// is, the daemon's `CREATE EXTENSION IF NOT EXISTS vector` is
    /// privilege-free for a plain LOGIN role, which is the supported
    /// managed-Postgres (CloudNativePG / RDS / Cloud SQL) remedy.
    /// `false` on SQLite.
    #[serde(default)]
    pub pgvector_installed: bool,
    /// v1.0.0 (#3264) — `pg_roles.rolsuper` for `current_user`. `false`
    /// on SQLite.
    ///
    /// A HINT, not a privilege oracle: pgvector is not a TRUSTED
    /// extension, but every managed PostgreSQL delegates `CREATE
    /// EXTENSION` to a role that is NOT `rolsuper` (`rds_superuser`,
    /// `cloudsqlsuperuser`, `azure_pg_admin`, …), so `false` here does not
    /// mean the one-time create will fail. See
    /// `store::postgres::classify_pgvector_preflight`.
    #[serde(default)]
    pub role_is_superuser: bool,
    /// v1.0.0 (#3264) — `current_user` holds `USAGE` on `ag_catalog`.
    /// `false` when Apache AGE is not installed at all, and `false` on
    /// SQLite. When AGE IS installed but this is `false`, the AGE
    /// projection is skipped while `kg_backend` would still report
    /// `age` — the mismatch `ai-memory doctor` surfaces as a WARN.
    #[serde(default)]
    pub age_catalog_usage: bool,
}

/// #1893 — mask any credential in `url` before it lands in
/// [`SchemaInitReport::url`], so `--json` and human success output
/// never echo a raw Postgres password. Centralised here so both
/// `enumerate_sqlite` and `enumerate_postgres` apply the exact same
/// masking, and so the masking is unit-testable without a live DB
/// connection (the enumeration functions themselves require one).
pub(super) fn masked_report_url(url: &str) -> String {
    crate::url_display::store_url_display(url)
}

// ---------------------------------------------------------------------------
// Human-readable rendering
// ---------------------------------------------------------------------------

pub(super) fn render_human(report: &SchemaInitReport, out: &mut CliOutput<'_>) -> Result<()> {
    writeln!(out.stdout, "schema initialized at {}", report.url)?;
    writeln!(out.stdout, "  tables:         {}", report.tables.len())?;
    writeln!(out.stdout, "  indices:        {}", report.indices.len())?;
    writeln!(out.stdout, "  views:          {}", report.views.len())?;
    writeln!(out.stdout, "  functions:      {}", report.functions.len())?;
    writeln!(
        out.stdout,
        "  extensions:     [{}]",
        report.extensions.join(", ")
    )?;
    writeln!(out.stdout, "  schema_version: {}", report.schema_version)?;
    match report.embedding_dim {
        Some(d) => {
            writeln!(out.stdout, "  embedding_dim:  {d}")?;
        }
        None => {
            writeln!(out.stdout, "  embedding_dim:  (unknown)")?;
        }
    }
    if report.embedding_dim_migrated {
        writeln!(
            out.stdout,
            "  embedding_dim_migrated: yes (existing embeddings NULLed — re-embed required)"
        )?;
    }
    if report.kind == "postgres" {
        // #3264 — the pgvector / role / AGE preflight facts, printed for
        // the human report too (the JSON payload carries the same four).
        writeln!(
            out.stdout,
            "  pgvector:       available={} installed={}",
            report.pgvector_available, report.pgvector_installed
        )?;
        writeln!(
            out.stdout,
            "  role:           superuser={}",
            report.role_is_superuser
        )?;
        writeln!(
            out.stdout,
            "  ag_catalog:     usage={}",
            report.age_catalog_usage
        )?;
        writeln!(
            out.stdout,
            "  age_projection: {}",
            if report.age_projection_created {
                "created"
            } else {
                "skipped (AGE not installed or bootstrap failed)"
            }
        )?;
    }
    Ok(())
}
