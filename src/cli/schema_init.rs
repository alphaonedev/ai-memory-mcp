// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 Wave-1 Fix 3 — `ai-memory schema-init` CLI verb.
//!
//! Bootstraps the storage schema for a SAL backend by URL. Opens the
//! store via [`crate::migrate::open_store`] which is the same factory
//! the `migrate` verb uses; that call triggers `INIT_SCHEMA` (bundled
//! `postgres_schema.sql` for Postgres, `db::open` migrations for
//! SQLite) as a side effect. After init, the verb enumerates the
//! resulting catalog (tables, views, functions, indices, extensions,
//! schema version) and emits a human or JSON summary.
//!
//! ## Postgres + Apache AGE
//!
//! When the target Postgres has the `age` extension installed, the
//! verb additionally bootstraps the `memory_graph` projection via
//! `SELECT create_graph('memory_graph')`. The call is wrapped in a
//! "graph already exists" guard so re-running is idempotent — AGE
//! raises `invalid_graph_name` (or "graph ... already exists") on a
//! second invocation; we treat that as success.
//!
//! AGE is opt-in: missing-extension or probe-failure leaves
//! `age_projection_created = false` in the JSON payload and is NOT a
//! fatal error. Operators with no AGE-installed deployment see a
//! clean exit.
//!
//! ## URL contract
//!
//! Mirrors `migrate::open_store`:
//!
//! - `sqlite:///absolute/path/to/file.db` → `SqliteStore`
//! - `sqlite://./relative/path.db`        → `SqliteStore`
//! - `postgres://user:pass@host:port/db`  → `PostgresStore`
//!   (only when `--features sal-postgres`)
//! - `postgresql://...` is also accepted on the Postgres side.
//!
//! Anything else exits non-zero with the sanitized error from
//! `open_store`.
//!
//! ## Output (human)
//!
//! ```text
//! schema initialized at <url>
//!   tables: <count>
//!   indices: <count>
//!   views: <count>
//!   functions: <count>
//!   extensions: [<list>]
//!   schema_version: <n>
//! ```
//!
//! ## Output (`--json`)
//!
//! ```json
//! {
//!   "url": "...",
//!   "kind": "sqlite|postgres",
//!   "tables": [...],
//!   "views": [...],
//!   "functions": [...],
//!   "indices": [...],
//!   "extensions": [...],
//!   "schema_version": <n>,
//!   "age_projection_created": true|false
//! }
//! ```

#![cfg(feature = "sal")]

use anyhow::{Context, Result};
use clap::Args;
use serde::{Deserialize, Serialize};

use crate::cli::CliOutput;
use crate::migrate;
use crate::store::embedding_dim_policy::{EmbeddingDimIntent, ForceReembedOrder, ReembedRequest};

/// Tracing target for schema-init events (#1562 — was emitted as a
/// field via `target = `; now the real metadata target). All three
/// emit sites live in the postgres/AGE bootstrap branch, so the const
/// is gated to match (sal-only builds compile this file but not the
/// AGE path — an ungated const is dead code there).
#[cfg(feature = "sal-postgres")]
const TRACE_TARGET: &str = "schema_init";

/// \#1882 — fallback embedding column dim for `schema-init` when neither
/// `--embedding-dim` nor the config-resolved daemon dim yields a value
/// (the keyword / no-embedder deploy). Mirrors
/// `crate::store::postgres::DEFAULT_EMBEDDING_DIM` — the daemon's own
/// `connect_with_dim` keyword fallback — kept as a plain const so this
/// CLI compiles without the `sal-postgres` feature, and so `schema-init`
/// and `serve` land the SAME column dim on a keyword default deploy.
const DEFAULT_SCHEMA_INIT_EMBEDDING_DIM: u32 = 384;

/// v1.0.0 (#3264) — anyhow context for the pgvector / role / `ag_catalog`
/// catalog probe that fills the four preflight fields of
/// [`SchemaInitReport`].
#[cfg(feature = "sal-postgres")]
const CTX_PGVECTOR_PREFLIGHT: &str = "probe pgvector / role / ag_catalog preflight";

// ---------------------------------------------------------------------------
// CLI arg surface
// ---------------------------------------------------------------------------

/// `ai-memory schema-init` arguments.
#[derive(Args, Debug, Clone)]
pub struct SchemaInitArgs {
    /// Target store URL. `sqlite:///path/to/file.db` or
    /// `postgres://user:pass@host:port/dbname`. Same shape as
    /// `ai-memory migrate --from / --to`. Optional (#4600): when omitted
    /// the URL comes from `AI_MEMORY_STORE_URL_FILE` (a `0600` file), then
    /// `AI_MEMORY_STORE_URL`, exactly as `serve` resolves it
    /// (`crate::store_url::resolve_store_url`; FILE > ENV > flag). Keep a
    /// password-bearing URL off argv: `--store-url` is readable from
    /// `/proc/<pid>/cmdline` and `ps` by any local UID.
    #[arg(long, value_name = "URL")]
    pub store_url: Option<String>,
    /// Emit the summary as JSON (machine-parseable). Without this
    /// flag the verb prints a six-line human summary suitable for
    /// CI logs and operator scripts.
    #[arg(long, default_value_t = false)]
    pub json: bool,
    /// Embedding column dimension. Must match the dim of the embedder
    /// the daemon will use (`mini_lm_l6_v2` = 384, `nomic_embed_v15` =
    /// 768).
    ///
    /// \#1882 — when omitted, the dim is resolved from the SAME
    /// config-driven source the daemon uses to pick its embedder
    /// (`resolve_configured_embedding_dim` against the effective tier),
    /// falling back to `DEFAULT_EMBEDDING_DIM` (384) for the keyword /
    /// no-embedder case. This makes a fresh default deploy (`schema-init`
    /// then `serve`, any tier) provision exactly the dim the daemon will
    /// produce — so no boot-time column ALTER fires and the cross-process
    /// cached-plan invalidation of #1881/#1882 cannot occur. Pass an
    /// explicit value only to override the config-resolved default.
    ///
    /// For Postgres targets, a fresh schema is initialised with
    /// `vector(<dim>)` columns directly. \#9933 / \#9952 — an existing
    /// column whose dim differs and that holds stored embeddings is
    /// converted in place ONLY when this call's argv carries both this
    /// flag and `--force-reembed`: HNSW indexes are dropped + recreated,
    /// existing embedding values are NULLed (cross-dim reprojection isn't
    /// well-defined), and the column type is altered. A dim from the
    /// environment, the config file or a configured model converts only
    /// a column with no stored embeddings and otherwise refuses; a
    /// defaulted dim (tier preset or compiled default) keeps and reports
    /// the live column dim.
    ///
    /// For SQLite targets the flag is a no-op (SQLite stores
    /// embeddings as opaque BLOBs without a column-level dim).
    #[arg(long, value_name = "DIM")]
    pub embedding_dim: Option<u32>,
    /// Force a destructive embedding-dim conversion (#1781, #9933, #9952).
    /// Takes effect only together with `--embedding-dim N` in the same
    /// argv, when N differs from the live `memories.embedding` column dim
    /// AND the corpus already holds stored embeddings: the conversion
    /// NULLs every embedding (cross-dim reprojection isn't well-defined),
    /// so without both flags the verb REFUSES and prints how many
    /// embeddings would be lost. Pass it only when you accept a full
    /// re-embed afterwards.
    #[arg(long, default_value_t = false)]
    pub force_reembed: bool,
}

impl SchemaInitArgs {
    /// #9952 — the destructive-conversion order of this argv: `Some` only
    /// when BOTH `--embedding-dim N` and `--force-reembed` were given. A dim
    /// from the environment, a config file or a default never builds one.
    #[must_use]
    pub fn force_reembed_order(&self) -> Option<ForceReembedOrder> {
        ForceReembedOrder::from_argv(self.embedding_dim, self.force_reembed)
    }

    /// #9952 — what this argv asked for about re-embedding.
    #[must_use]
    pub fn reembed_request(&self) -> ReembedRequest {
        match (self.force_reembed_order(), self.force_reembed) {
            (Some(order), _) => ReembedRequest::Order(order),
            (None, true) => ReembedRequest::WithoutDim,
            (None, false) => ReembedRequest::NotRequested,
        }
    }
}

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

// ---------------------------------------------------------------------------
// Entry point — invoked from `daemon_runtime::run` dispatch
// ---------------------------------------------------------------------------

/// Run `schema-init`. Opens the store at the resolved store URL
/// (`args.store_url`, or the #4600 non-argv channels; the open
/// itself runs `INIT_SCHEMA` + migrations as a side effect),
/// enumerates the resulting catalog, optionally bootstraps the AGE
/// `memory_graph` projection on Postgres, and emits a summary.
///
/// # Errors
///
/// - `unrecognised store URL …` — when the URL scheme is not one of
///   `sqlite://` / `postgres://` / `postgresql://`.
/// - Connection / schema-bootstrap failures bubble up from the
///   underlying adapter with their original error chain so operators
///   can diagnose missing extensions, bad credentials, etc.
pub async fn run(
    args: &SchemaInitArgs,
    config_default: Option<EmbeddingDimIntent>,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    // #1882 — effective embedding-dim precedence:
    //   1. explicit `--embedding-dim` flag (operator override),
    //   2. the daemon's config-resolved intent (`config_default`, the
    //      SAME source `serve` uses — so a default deploy agrees by
    //      construction and no boot-time ALTER fires),
    //   3. `DEFAULT_EMBEDDING_DIM` (384) for the keyword / no-embedder
    //      case, matching the daemon's `connect_with_dim` keyword arm.
    // #9933 — the source travels with the dim: only an explicit one may
    // convert a differing live column (`decide_schema_init`).
    // #9952 — `Explicit` means "the argv of this call": a caller-supplied
    // config intent is never explicit, whatever variant it carries.
    let intent: EmbeddingDimIntent = args
        .embedding_dim
        .map(EmbeddingDimIntent::Explicit)
        .or(config_default.map(|c| match c {
            EmbeddingDimIntent::Explicit(d) | EmbeddingDimIntent::Configured(d) => {
                EmbeddingDimIntent::Configured(d)
            }
            EmbeddingDimIntent::Defaulted(d) => EmbeddingDimIntent::Defaulted(d),
        }))
        .unwrap_or(EmbeddingDimIntent::Defaulted(
            DEFAULT_SCHEMA_INIT_EMBEDDING_DIM,
        ));

    // Enumerate per-backend. We dispatch on URL scheme rather than
    // on the SAL Capabilities bits because the enumeration queries
    // are inherently backend-specific (sqlite_master vs pg_catalog).
    //
    // The Postgres branch uses the dim-aware `connect_with_dim`
    // factory directly so a fresh schema lands at the requested dim
    // (vs the SQLite branch which has no column-level dim). For
    // SQLite we go through the standard `open_store` path which
    // triggers INIT_SCHEMA as a side effect.
    // #4600 (CWE-214) — the non-argv channels `serve` has, and any two set
    // channels (FILE, ENV, `--store-url`) that differ are refused before any
    // connection (`crate::store_url_writer::resolve`). Fail closed when no channel
    // supplies a URL; the message names no URL, so no credential can reach it.
    let store_url =
        crate::store_url_writer::resolve(args.store_url.as_deref())?.ok_or_else(|| {
            anyhow::anyhow!(
                "no store URL: pass --store-url, or set AI_MEMORY_STORE_URL_FILE \
                 (a 0600 file) or AI_MEMORY_STORE_URL (#4600)"
            )
        })?;
    let store_url = store_url.as_str();

    let report = if is_sqlite_url(store_url) {
        let _store = migrate::open_store(store_url)
            .await
            // #1579 A3 (SECURITY) — sqlite URLs carry no credential
            // today, but route through the redactor anyway so a
            // future scheme change cannot reintroduce the leak.
            .with_context(|| {
                format!(
                    "open store at {}",
                    crate::url_display::store_url_display(store_url)
                )
            })?;
        let mut r = enumerate_sqlite(store_url)?;
        // SQLite has no column-level vector dim — echo the flag
        // value as a metadata hint for downstream tools.
        r.embedding_dim = i32::try_from(intent.dim()).ok();
        r
    } else if is_postgres_url(store_url) {
        #[cfg(feature = "sal-postgres")]
        {
            init_and_enumerate_postgres(store_url, intent, args.reembed_request()).await?
        }
        #[cfg(not(feature = "sal-postgres"))]
        {
            // `migrate::open_store` would have already errored on a
            // postgres URL without the feature; this branch exists
            // only to satisfy the compiler in non-default builds.
            anyhow::bail!("postgres support not compiled in (build with --features sal-postgres)");
        }
    } else {
        // #1579 A3 (SECURITY) — a mistyped scheme can still carry
        // credentials in the userinfo; redact before echoing.
        return Err(crate::migrate::unrecognised_store_url(store_url));
    };

    if args.json {
        let json = serde_json::to_string_pretty(&report).context("serialize schema-init report")?;
        writeln!(out.stdout, "{json}")?;
    } else {
        render_human(&report, out)?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// URL classification — duplicate of `migrate::open_store`'s prefix
// match, kept local so we only walk the URL once and the dispatch
// reads cleanly without an extra round-trip through `open_store`.
// ---------------------------------------------------------------------------

fn is_sqlite_url(url: &str) -> bool {
    url.starts_with(crate::migrate::SQLITE_URL_SCHEME)
}

fn is_postgres_url(url: &str) -> bool {
    crate::migrate::is_postgres_url(url)
}

/// #1893 — mask any credential in `url` before it lands in
/// [`SchemaInitReport::url`], so `--json` and human success output
/// never echo a raw Postgres password. Centralised here so both
/// `enumerate_sqlite` and `enumerate_postgres` apply the exact same
/// masking, and so the masking is unit-testable without a live DB
/// connection (the enumeration functions themselves require one).
fn masked_report_url(url: &str) -> String {
    crate::url_display::store_url_display(url)
}

/// Strip the `sqlite://` prefix and the optional third slash so the
/// remainder is a filesystem path that `rusqlite::Connection::open`
/// understands. Mirrors `migrate::open_store`.
fn sqlite_path_from_url(url: &str) -> &str {
    let path = url.strip_prefix("sqlite://").unwrap_or(url);
    // `sqlite:///foo` → `/foo`; `sqlite://./foo` → `./foo`.
    path.strip_prefix('/')
        .map_or(path, |p| if p.starts_with('/') { p } else { path })
}

// ---------------------------------------------------------------------------
// SQLite enumeration
// ---------------------------------------------------------------------------

/// Open a fresh read-only `rusqlite::Connection` against the same
/// path the SAL adapter just initialized, then walk `sqlite_master`
/// for tables / views / indices and `schema_version` for the
/// numeric version.
///
/// Read-only is deliberate: by the time we reach this function the
/// SAL adapter has already run migrations; we only need to *read*
/// the catalog. A second writer connection on top of WAL would also
/// work, but read-only is the smallest blast radius.
fn enumerate_sqlite(url: &str) -> Result<SchemaInitReport> {
    let path = sqlite_path_from_url(url);
    // #10091 — READ-ONLY flags, so this raw handle can never write an
    // attested table (the enumeration only reads the catalog).
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("open sqlite for enumeration: {path}"))?;

    let tables = list_sqlite_objects(&conn, "table")?;
    let views = list_sqlite_objects(&conn, "view")?;
    let indices = list_sqlite_indices(&conn)?;
    let schema_version = read_schema_version_sqlite(&conn).unwrap_or(0);

    Ok(SchemaInitReport {
        // #1893 — mask any credential before it ever lands in the
        // report (and therefore in `--json` / human success output).
        // SQLite URLs carry no credential today, but routing through
        // the redactor unconditionally means a future scheme change
        // can't reintroduce the leak here either.
        url: masked_report_url(url),
        kind: "sqlite".to_string(),
        tables,
        views,
        functions: Vec::new(),
        indices,
        extensions: Vec::new(),
        schema_version,
        age_projection_created: false,
        // SQLite has no column-level vector dim; the caller in `run`
        // overwrites this with the `--embedding-dim` flag value as a
        // metadata hint for downstream tooling.
        embedding_dim: None,
        embedding_dim_migrated: false,
        // #3264 — SQLite has no extension catalog and no role model; the
        // four Postgres preflight fields stay `false` on this backend.
        pgvector_available: false,
        pgvector_installed: false,
        role_is_superuser: false,
        age_catalog_usage: false,
    })
}

/// Walk `sqlite_master` for objects of `kind` (`"table"` / `"view"`).
/// Excludes `sqlite_*` system rows so the report only surfaces
/// schema we actually own.
fn list_sqlite_objects(conn: &rusqlite::Connection, kind: &str) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master \
             WHERE type = ?1 AND name NOT LIKE 'sqlite_%' \
             ORDER BY name",
        )
        .context("prepare sqlite_master scan")?;
    let rows = stmt
        .query_map([kind], |row| row.get::<_, String>(0))
        .context("query sqlite_master")?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.context("read sqlite_master row")?);
    }
    Ok(out)
}

/// Walk `sqlite_master` for indices, excluding `sqlite_*` system
/// rows AND `sqlite_autoindex_*` (auto-created for `UNIQUE` /
/// `PRIMARY KEY` columns) so the list reads cleanly.
fn list_sqlite_indices(conn: &rusqlite::Connection) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master \
             WHERE type = 'index' \
               AND name NOT LIKE 'sqlite_%' \
             ORDER BY name",
        )
        .context("prepare sqlite_master index scan")?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .context("query sqlite_master indices")?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.context("read sqlite_master index row")?);
    }
    Ok(out)
}

fn read_schema_version_sqlite(conn: &rusqlite::Connection) -> Result<i64> {
    let v: i64 = conn
        .query_row(
            crate::storage::migrations::SELECT_SCHEMA_VERSION_SQL,
            [],
            |row| row.get(0),
        )
        .context(crate::errors::msg::READ_SCHEMA_VERSION)?;
    Ok(v)
}

// ---------------------------------------------------------------------------
// Postgres enumeration
// ---------------------------------------------------------------------------

/// Postgres orchestration: bootstrap the schema at the requested
/// embedding dim, run the v29 in-place conversion if the live column
/// dim differs from the requested dim, then enumerate the resulting
/// catalog. Pulled into its own function so the dispatcher in `run`
/// stays linear.
///
/// The bootstrap call is `PostgresStore::connect_with_dim`, which
/// substitutes `{EMBEDDING_DIM}` in `postgres_schema.sql` before
/// executing. For an existing schema with a different dim,
/// `connect_with_dim` emits a WARN but does NOT auto-convert — the
/// destructive conversion runs only via the explicit
/// `migrate_embedding_dim_for` call below, and only when
/// [`decide_schema_init`] passes the argv [`ForceReembedOrder`] through
/// (#9933, #9952: a defaulted dim adopts the live column; a configured or
/// defaulted dim on a populated column refuses, whatever the flags, because
/// the opt-in needs `--embedding-dim N --force-reembed` in this argv).
#[cfg(feature = "sal-postgres")]
async fn init_and_enumerate_postgres(
    url: &str,
    intent: EmbeddingDimIntent,
    request: ReembedRequest,
) -> Result<SchemaInitReport> {
    use crate::store::StoreError;
    use crate::store::embedding_dim_policy::{SchemaInitDecision, decide_schema_init};
    use crate::store::postgres::PostgresStore;

    let dim = intent.dim();

    // Bootstrap at the requested dim. CREATE TABLE IF NOT EXISTS in
    // the schema file means this is a no-op for the columns when
    // the table already exists; the in-place conversion below
    // handles the alter case.
    let store = PostgresStore::connect_with_dim(url, dim)
        .await
        // #1579 A3 (SECURITY) — redact the URL credential in the
        // error-context chain operators see on a failed connect.
        .with_context(|| {
            format!(
                "open store at {} with embedding dim {dim}",
                crate::url_display::store_url_display(url)
            )
        })?;

    // #9933 — decide on the live column before anything destructive.
    // The count is only a decision input here; the conversion re-counts
    // under its table lock, so a row embedded in between still refuses.
    let live = store
        .current_embedding_dim()
        .await
        .context("read live memories.embedding dim")?;
    let at_risk = if intent.matches_live(live) {
        0
    } else {
        store
            .count_embeddings_at_risk()
            .await
            .context("count stored embeddings")?
    };
    // Returns `true` if a real conversion happened (destructive —
    // embeddings NULLed); `false` when the column already had the dim or
    // a defaulted dim adopted the live column. #9952 — `order` is the argv
    // order, passed only for its own explicit dim; without it a populated
    // column REFUSES with the typed InvalidInput the `?` propagates.
    let migrated = match decide_schema_init(live, intent, request, at_risk) {
        SchemaInitDecision::Migrate { order } => store
            .migrate_embedding_dim_for(intent, order)
            .await
            .with_context(|| format!("migrate embedding dim to {dim}"))?,
        SchemaInitDecision::AdoptLive => {
            tracing::warn!(
                target: TRACE_TARGET,
                live = ?live,
                requested = dim,
                "issue #9933: schema-init keeps the live memories.embedding dim ({live:?}); \
                 the requested dim ({dim}) is only a default, so no conversion runs. \
                 Pass --embedding-dim to convert."
            );
            false
        }
        SchemaInitDecision::Refuse(mismatch) => {
            return Err(anyhow::Error::from(StoreError::from(mismatch)));
        }
    };

    // Enumerate via a fresh pool (matches the existing pattern).
    let mut report = enumerate_postgres(url).await?;

    // Read the post-conversion column dim straight from the catalog
    // so the report reflects ground truth (not the requested value).
    // #9933 — a failed read propagates instead of reporting `None`.
    report.embedding_dim = store
        .current_embedding_dim()
        .await
        .context("read memories.embedding dim after schema-init")?;
    report.embedding_dim_migrated = migrated;

    Ok(report)
}

#[cfg(feature = "sal-postgres")]
async fn enumerate_postgres(url: &str) -> Result<SchemaInitReport> {
    use sqlx::postgres::PgPoolOptions;

    // Small pool — enumeration runs a handful of catalog queries
    // and exits. We hold the pool for the duration of this function
    // and let it drop at the end so we don't keep a Postgres
    // connection slot warm.
    // #4333 — the #3705 sslmode floor + the #3674 DSN screen, one function.
    let options = crate::store::postgres::dsn::floored_connect_options(url).with_context(|| {
        format!(
            "refuse or parse postgres store URL for enumeration: {}",
            crate::url_display::store_url_display(url)
        )
    })?;
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(15))
        .connect_with(options)
        .await
        // #1579 A3 (SECURITY) — same redaction as the connect above.
        .with_context(|| {
            format!(
                "connect postgres for enumeration: {}",
                crate::url_display::store_url_display(url)
            )
        })?;

    // Tables in the user-facing `public` schema, sorted. Filtering
    // on `public` keeps the report scoped to the application; AGE
    // installs its own `ag_catalog` schema which we surface via the
    // extensions list rather than dumping its internal tables.
    let table_rows: Vec<(String,)> = sqlx::query_as(
        "SELECT tablename FROM pg_tables \
         WHERE schemaname = 'public' \
         ORDER BY tablename",
    )
    .fetch_all(&pool)
    .await
    .context("list pg_tables")?;
    let tables: Vec<String> = table_rows.into_iter().map(|(n,)| n).collect();

    let view_rows: Vec<(String,)> = sqlx::query_as(
        "SELECT viewname FROM pg_views \
         WHERE schemaname = 'public' \
         ORDER BY viewname",
    )
    .fetch_all(&pool)
    .await
    .context("list pg_views")?;
    let views: Vec<String> = view_rows.into_iter().map(|(n,)| n).collect();

    let index_rows: Vec<(String,)> = sqlx::query_as(
        "SELECT indexname FROM pg_indexes \
         WHERE schemaname = 'public' \
         ORDER BY indexname",
    )
    .fetch_all(&pool)
    .await
    .context("list pg_indexes")?;
    let indices: Vec<String> = index_rows.into_iter().map(|(n,)| n).collect();

    // User functions in `public` schema, distinct names. We filter
    // out aggregate / window flavours and limit to `prokind = 'f'`
    // (regular functions) + `prokind = 'p'` (procedures); aggregates
    // / windows live elsewhere and operators rarely care about them
    // for "did init run cleanly" diagnostics.
    let function_rows: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT proname FROM pg_proc p \
         JOIN pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname = 'public' AND p.prokind IN ('f', 'p') \
         ORDER BY proname",
    )
    .fetch_all(&pool)
    .await
    .context("list pg_proc")?;
    let functions: Vec<String> = function_rows.into_iter().map(|(n,)| n).collect();

    // Installed extensions, sorted. This is the surface that
    // captures "is pgvector + AGE present" — the operator's first
    // question post-bootstrap.
    let ext_rows: Vec<(String,)> =
        sqlx::query_as("SELECT extname FROM pg_extension ORDER BY extname")
            .fetch_all(&pool)
            .await
            .context("list pg_extension")?;
    let extensions: Vec<String> = ext_rows.into_iter().map(|(n,)| n).collect();

    // schema_version is created by `postgres_schema.sql` (line 48)
    // and populated by `PostgresStore::migrate`. A missing row set
    // means migration didn't reach the version-stamp step — we
    // surface 0 rather than failing.
    let schema_version_row: Option<(i32,)> =
        sqlx::query_as("SELECT COALESCE(MAX(version), 0)::int FROM schema_version")
            .fetch_optional(&pool)
            .await
            .context(crate::errors::msg::READ_SCHEMA_VERSION)?;
    let schema_version = i64::from(schema_version_row.map_or(0, |(v,)| v));

    // AGE bootstrap: only attempt when the extension is actually
    // installed (it appears in the extensions list above). The call
    // is `SELECT create_graph('memory_graph')`. AGE returns an
    // error if the graph already exists; we tolerate that as a
    // success signal so re-runs are idempotent.
    let age_projection_created = if extensions.iter().any(|e| e == "age") {
        bootstrap_memory_graph(&pool).await
    } else {
        false
    };

    // v1.0.0 (#3264) — the SAME catalog probe the bootstrap preflight
    // runs, surfaced as explicit report fields so `schema-init --json`
    // answers "is pgvector available / installed, can this role create it,
    // and can it reach `ag_catalog`" without a second tool. A probe
    // failure PROPAGATES: reporting `false` off a failed read would be a
    // fabricated fact, which is the exact fail-open shape this issue
    // exists to remove.
    let preflight = crate::store::postgres::probe_pgvector_preflight(&pool)
        .await
        .context(CTX_PGVECTOR_PREFLIGHT)?;

    // Drop the pool explicitly so the connection slot frees before
    // the verb returns. Not strictly required (it would drop on
    // function exit anyway) but it documents intent.
    drop(pool);

    Ok(SchemaInitReport {
        // #1893 — mask the Postgres userinfo password so the `--json`
        // and human success output never echo the raw credential (the
        // error paths in this module already redact via `#1579 A3`).
        url: masked_report_url(url),
        kind: "postgres".to_string(),
        tables,
        views,
        functions,
        indices,
        extensions,
        schema_version,
        age_projection_created,
        // These two get filled in by `init_and_enumerate_postgres`
        // after the v29 conversion check. Defaulting here keeps
        // `enumerate_postgres` reusable for callers (e.g. tests) that
        // don't need the conversion machinery.
        embedding_dim: None,
        embedding_dim_migrated: false,
        // #3264 — ground truth read from the live catalog, never inferred
        // from the `extensions` list above (which cannot say whether the
        // server COULD install pgvector, nor whether this role may).
        pgvector_available: preflight.available,
        pgvector_installed: preflight.installed,
        role_is_superuser: preflight.role_is_superuser,
        age_catalog_usage: preflight.age_catalog_usage,
    })
}

/// Run `SELECT create_graph('memory_graph')` against an
/// AGE-installed Postgres pool, swallowing the
/// "graph-already-exists" error so the call is idempotent. Any
/// other error is logged at WARN and reported as
/// `age_projection_created = false`; AGE is opt-in and a failure
/// here MUST NOT fail the whole verb.
#[cfg(feature = "sal-postgres")]
async fn bootstrap_memory_graph(pool: &sqlx::PgPool) -> bool {
    // AGE requires `ag_catalog` on the search path before
    // `create_graph` resolves. We set the search path on a
    // dedicated connection so the SET sticks for the duration of
    // the create call. (Same pattern as `kg_query_cypher`.)
    let mut conn = match pool.acquire().await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(
                target: TRACE_TARGET,
                error = %e,
                "acquire connection for AGE bootstrap"
            );
            return false;
        }
    };

    if let Err(e) = sqlx::query("SET search_path = ag_catalog, \"$user\", public")
        .execute(&mut *conn)
        .await
    {
        tracing::warn!(
            target: TRACE_TARGET,
            error = %e,
            "set ag_catalog search_path"
        );
        return false;
    }

    match sqlx::query(crate::store::postgres::SQL_CREATE_AGE_GRAPH)
        .execute(&mut *conn)
        .await
    {
        Ok(_) => true,
        Err(e) => {
            // AGE's "graph already exists" comes back as a generic
            // SQLSTATE with a message containing "already exists".
            // We treat that as success — re-running schema-init
            // against a previously-bootstrapped DB MUST be
            // idempotent.
            let msg = e.to_string();
            if msg.contains(crate::store::postgres::PG_ERR_ALREADY_EXISTS) {
                true
            } else {
                tracing::warn!(
                    target: TRACE_TARGET,
                    error = %e,
                    "create_graph('memory_graph') failed (continuing without AGE projection)"
                );
                false
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Human-readable rendering
// ---------------------------------------------------------------------------

fn render_human(report: &SchemaInitReport, out: &mut CliOutput<'_>) -> Result<()> {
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_sqlite_urls() {
        assert!(is_sqlite_url("sqlite:///tmp/foo.db"));
        assert!(is_sqlite_url("sqlite://./rel.db"));
        assert!(!is_sqlite_url("postgres://x"));
        assert!(!is_sqlite_url("nosql://x"));
    }

    #[test]
    fn classifies_postgres_urls() {
        assert!(is_postgres_url("postgres://u:p@h/d"));
        assert!(is_postgres_url("postgresql://u:p@h/d"));
        assert!(!is_postgres_url("sqlite:///x"));
    }

    #[test]
    fn sqlite_path_strips_prefix_and_third_slash() {
        assert_eq!(sqlite_path_from_url("sqlite:///tmp/foo.db"), "/tmp/foo.db");
        assert_eq!(sqlite_path_from_url("sqlite://./rel.db"), "./rel.db");
    }

    #[test]
    fn masked_report_url_renders_the_allowlist_only() {
        // #1893 — before the fix, `SchemaInitReport::url` echoed
        // `--store-url` verbatim, so a `--json` success payload (or the
        // human "schema initialized at ..." line) leaked the raw
        // Postgres password into CI logs / log aggregators / tickets.
        // #3711 — the userinfo-only masker that replaced it still passed a
        // query-form password and the user name through; the report now
        // carries scheme / host / port / database and nothing else.
        let url =
            "postgres://svc_acct:hunter2@db.internal:5432/prod?password=hunter3&sslkey=/etc/pg/k";
        let masked = masked_report_url(url);
        for (case_idx, secret) in ["hunter2", "hunter3", "svc_acct", "/etc/pg/k"]
            .iter()
            .enumerate()
        {
            assert!(
                !masked.contains(secret),
                "fixture #{case_idx} leaked into the report url"
            );
        }
        assert_eq!(masked, "postgres://db.internal:5432/prod");
    }

    #[test]
    fn masked_report_url_leaves_credential_free_urls_unchanged() {
        // SQLite URLs (and a bare Postgres URL with no userinfo) carry
        // no credential, so masking must be a no-op — the report still
        // echoes the operator's `--store-url` for diagnostics.
        assert_eq!(
            masked_report_url("sqlite:///tmp/foo.db"),
            "sqlite:///tmp/foo.db"
        );
        assert_eq!(
            masked_report_url("postgres://db.internal:5432/prod"),
            "postgres://db.internal:5432/prod"
        );
    }

    #[tokio::test]
    async fn run_sqlite_emits_json_with_expected_fields() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
        let path = tmp.path().to_string_lossy().to_string();
        let url = format!("sqlite://{path}");

        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);

        let args = SchemaInitArgs {
            store_url: Some(url.clone()),
            json: true,
            embedding_dim: Some(384),
            force_reembed: false,
        };
        run(&args, None, &mut out)
            .await
            .expect("schema-init sqlite");

        let raw = String::from_utf8(stdout).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).expect("parseable JSON");
        assert_eq!(v["kind"], "sqlite");
        assert_eq!(v["url"], serde_json::Value::String(url));
        assert!(
            v["schema_version"].as_i64().unwrap() > 0,
            "schema_version should be > 0 after init: {v}"
        );
        let tables: Vec<&str> = v["tables"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap())
            .collect();
        assert!(
            tables.contains(&"memories"),
            "memories table missing: {tables:?}"
        );
        assert!(
            tables.contains(&"memory_links"),
            "memory_links table missing: {tables:?}"
        );
        // SQLite has no extensions / functions surface.
        assert!(v["extensions"].as_array().unwrap().is_empty());
        assert!(v["functions"].as_array().unwrap().is_empty());
        assert_eq!(v["age_projection_created"], false);
        // v0.7.0 L3 — the report carries the resolved embedding_dim
        // (SQLite echoes the flag value as a metadata hint).
        assert_eq!(
            v["embedding_dim"].as_i64().unwrap(),
            384,
            "embedding_dim should be 384 from the flag default: {v}"
        );
        assert_eq!(
            v["embedding_dim_migrated"], false,
            "SQLite never reports a vector(N) migration: {v}"
        );
    }

    #[tokio::test]
    async fn run_sqlite_carries_explicit_embedding_dim() {
        // v0.7.0 L3 — operator-provided dim is echoed into the report
        // even on SQLite where the column has no dim of its own.
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
        let path = tmp.path().to_string_lossy().to_string();
        let url = format!("sqlite://{path}");

        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);

        let args = SchemaInitArgs {
            store_url: Some(url.clone()),
            json: true,
            embedding_dim: Some(768),
            force_reembed: false,
        };
        run(&args, None, &mut out)
            .await
            .expect("schema-init sqlite 768");

        let raw = String::from_utf8(stdout).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).expect("parseable JSON");
        assert_eq!(
            v["embedding_dim"].as_i64().unwrap(),
            768,
            "operator-provided dim must round-trip into report: {v}"
        );
    }

    #[tokio::test]
    async fn run_sqlite_human_output_renders_report() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
        let path = tmp.path().to_string_lossy().to_string();
        let url = format!("sqlite://{path}");
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SchemaInitArgs {
            store_url: Some(url),
            json: false,
            embedding_dim: Some(384),
            force_reembed: false,
        };
        run(&args, None, &mut out)
            .await
            .expect("schema-init sqlite human");
        let rendered = String::from_utf8(stdout).unwrap();
        assert!(
            rendered.contains("schema initialized at"),
            "got: {rendered}"
        );
        assert!(rendered.contains("tables:"), "got: {rendered}");
        assert!(rendered.contains("schema_version:"), "got: {rendered}");
    }

    #[tokio::test]
    async fn run_unrecognised_url_bails() {
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SchemaInitArgs {
            store_url: Some("mysql://user:secret@host/db".to_string()),
            json: false,
            embedding_dim: Some(384),
            force_reembed: false,
        };
        let err = run(&args, None, &mut out).await.expect_err("must reject");
        let msg = err.to_string();
        assert!(msg.contains("unrecognised store URL"), "got: {msg}");
        // #1579 A3 — credential must be redacted in the error.
        assert!(!msg.contains("secret"), "credential");
    }

    // ----------------------------------------------------------------
    // v0.7.0 L3 — Postgres in-place `vector(N)` conversion.
    //
    // This integration test requires a running Postgres with pgvector
    // installed. Set `AI_MEMORY_TEST_POSTGRES_URL` to the connection
    // string and run with `--features sal-postgres --ignored`:
    //
    //   docker compose -f packaging/docker-compose.postgres.yml up -d
    //   AI_MEMORY_TEST_POSTGRES_URL=postgres://ai_memory:dev_password@localhost:5433/ai_memory \
    //     AI_MEMORY_NO_CONFIG=1 cargo test \
    //     --features sal-postgres \
    //     schema_init_postgres_embedding_dim_conversion \
    //     -- --ignored --nocapture
    //
    // The test (1) inits at 384, (2) verifies dim=384, (3) runs
    // schema-init with embedding_dim=768, (4) verifies dim=768 and
    // embedding_dim_migrated=true, (5) re-runs at 768 to confirm
    // idempotence (embedding_dim_migrated=false), (6) restores the
    // shared column back to 384 on the way out.
    //
    // #2295 — this test previously left the shared
    // `AI_MEMORY_TEST_POSTGRES_URL` database's `memories.embedding`
    // column at `vector(768)` on exit, which broke the
    // `live_store_with_embedding_*` tests (hardcoded to a 384-dim
    // vector via `PostgresStore::connect`) when both landed in the
    // same `cargo test --features sal-postgres --lib --
    // --include-ignored --test-threads=1` binary. `RestoreDimOnDrop`
    // below is an RAII teardown guard (same shape as
    // `tests/common/postgres_env.rs::SchemaCleanupGuard`) that
    // restores the column to 384 even if an assertion panics
    // mid-test, so the shared schema is left exactly as this test
    // found it.
    // ----------------------------------------------------------------

    /// #3888 — the production teardown budget (see the `Drop` impl for the
    /// full derivation: this must exceed a healthy restore yet stay well under
    /// the ~2400s migration-lock budget that the store's own bootstrap can
    /// inherit). The real teardown uses this; the RED-first tarpit test below
    /// overrides it per-instance so it can drive the bound deterministically
    /// and fast, without waiting out the production value.
    #[cfg(feature = "sal-postgres")]
    const RESTORE_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

    /// Drop-time worker that restores the shared `public.memories`
    /// embedding column back to the default 384 dim, regardless of
    /// whether the owning test completed normally or panicked
    /// mid-way. See the `#2295` note above.
    #[cfg(feature = "sal-postgres")]
    struct RestoreDimOnDrop {
        url: String,
        /// Wall-clock bound on the WHOLE Drop-time restore (#3888). Defaults to
        /// [`RESTORE_BUDGET`] at the real construction sites.
        budget: std::time::Duration,
    }

    #[cfg(feature = "sal-postgres")]
    impl Drop for RestoreDimOnDrop {
        fn drop(&mut self) {
            let url = self.url.clone();
            let budget = self.budget;
            // `drop` is sync; the restore needs an async connection +
            // migration call. Spawn a thread with its own current-thread
            // runtime and join it so the restore completes before the
            // process moves on to the next test (mirrors
            // `SchemaCleanupGuard::drop` in
            // `tests/common/postgres_env.rs`).
            //
            // #3888 — the restore is bounded HERE, at the teardown. It was
            // never "unbounded": the connect is already bounded by the pool
            // `acquire_timeout` (30s), and an ordinary DDL lock wait is bounded
            // by the `after_connect` envelope (`lock_timeout` 5s). The long
            // wait is `migrate_embedding_dim_for`'s BOOTSTRAP taking the migration
            // ADVISORY lock on a DEDICATED connection whose timeouts are
            // CLEARED by `prepare_migration_lock_connection` (SQL_CLEAR_*),
            // then polling `pg_try_advisory_lock` for up to
            // `MIGRATION_LOCK_WAIT_TIMEOUT_MS` = 2 * `INDEX_BUILD_TIMEOUT_MS`
            // = 1800s, with DDL statements under `DDL_STATEMENT_TIMEOUT_MS`
            // = 600s. So a teardown whose bootstrap finds that lock held parks
            // up to ~1800 + 600 = ~2400s — i.e. this test teardown INHERITS a
            // 30-minute production index-build budget that EXCEEDS the #1492 CI
            // watchdog (~2100s), which then reaps the whole binary AFTER every
            // test already PASSED (no summary line, no process exit). The
            // `join()` below blocks on that whole wait. Captured live on two
            // independent runners: State S, this worker parked in `ep_poll`,
            // the joiner in `futex_do_wait`, ZERO `anon_pipe_write` (a leaked
            // runtime, not stdout backpressure). No PER-PHASE timeout can reach
            // a budget that lives inside the store's own bootstrap, so the ONLY
            // correct shape is a `tokio::time::timeout` around the WHOLE
            // restore future — it bounds every phase (connect, TLS,
            // `after_connect`, and the bootstrap advisory-lock poll + its DDL);
            // the `enable_all()` current-thread runtime drives its own timer,
            // so the bound fires even while the only pending future is parked
            // on a socket or a lock. The restore is a best-effort tidy of the
            // SHARED test schema — on timeout it is SKIPPED (a named,
            // non-hanging failure), which can leave the column at 768 and red a
            // later pg test that assumes 384; 30s trades that rare downstream
            // red for the guarantee that matters (the join always returns, the
            // binary always exits), and is generous headroom over a healthy
            // restore while still ~70x under the migration-lock budget above.
            // `budget` is `self.budget`, which the real teardown sets to
            // `RESTORE_BUDGET` (30s) and the RED-first test overrides.
            let join = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("build drop-time tokio runtime");
                rt.block_on(async move {
                    let restore = async {
                        let store = match crate::store::postgres::PostgresStore::connect_with_dim(
                            &url, 768,
                        )
                        .await
                        {
                            Ok(s) => s,
                            Err(e) => {
                                eprintln!(
                                    "schema_init_postgres_embedding_dim_conversion: restore-to-384 teardown connect failed: {e}"
                                );
                                return;
                            }
                        };
                        // The argv order of `--embedding-dim 384
                        // --force-reembed`: this is a shared TEST database and
                        // the teardown's sole purpose is leaving the schema as
                        // this test found it, so any 768-dim embeddings this
                        // test itself produced are fine to NULL on the way
                        // back down to 384.
                        if let Err(e) = store
                            .migrate_embedding_dim_for(
                                EmbeddingDimIntent::Explicit(384),
                                ForceReembedOrder::from_argv(Some(384), true),
                            )
                            .await
                        {
                            eprintln!(
                                "schema_init_postgres_embedding_dim_conversion: restore-to-384 teardown failed: {e}"
                            );
                        }
                    };
                    if tokio::time::timeout(budget, restore).await.is_err() {
                        eprintln!(
                            "schema_init_postgres_embedding_dim_conversion: restore-to-384 teardown exceeded {budget:?} (postgres unreachable or lock-contended) — skipping restore to avoid blocking test teardown (#3888)"
                        );
                    }
                });
            });
            if let Err(e) = join.join() {
                eprintln!(
                    "schema_init_postgres_embedding_dim_conversion: restore-to-384 teardown thread panicked: {e:?}"
                );
            }
        }
    }

    // #2295 coverage note: `schema_init_postgres_embedding_dim_conversion`
    // (below) is `#[ignore]`-gated (requires a live postgres) so it never
    // runs in the default coverage suite, which would otherwise leave
    // `RestoreDimOnDrop::drop`'s connect-failure branch (thread spawn +
    // dedicated tokio runtime + the `Err` arm's `eprintln!`/`return`)
    // completely unexercised. This test does NOT require
    // `AI_MEMORY_TEST_POSTGRES_URL` and never touches the network: an
    // unparseable connection string fails synchronously inside
    // `PostgresStore::connect_with_dim` (`url.parse::<PgConnectOptions>()`,
    // before any TCP attempt), driving the guard's `Drop` through its
    // failure path deterministically and fast.
    #[cfg(feature = "sal-postgres")]
    #[tokio::test]
    async fn restore_dim_on_drop_runs_teardown_on_connect_failure() {
        {
            let _guard = RestoreDimOnDrop {
                url: "not-a-valid-postgres-url".to_string(),
                budget: RESTORE_BUDGET,
            };
            // _guard drops at the end of this block, exercising
            // `RestoreDimOnDrop::drop` synchronously (the spawned
            // thread is joined before `drop` returns).
        }
    }

    /// #3888 RED-first — `RestoreDimOnDrop::drop` must RETURN within its
    /// budget even when the teardown's postgres connect HANGS. A silent TCP
    /// tarpit accepts the connection and never speaks the postgres startup
    /// protocol, so `connect_with_dim` opens the socket and then parks reading
    /// a reply that never comes — the exact `ep_poll` park the two live CI
    /// captures show, and the state a real unreachable-or-lock-contended
    /// teardown reaches. (The parse-failure test above returns SYNCHRONOUSLY
    /// before any socket, so it never exercised the hang; this one does.)
    ///
    /// Deterministic RED without hanging the suite: the guard drops on a
    /// dedicated thread and this test waits on a channel with `recv_timeout`,
    /// so it FAILS (never hangs) when the drop does not return.
    ///
    /// This instance overrides `budget` to a SHORT 2 s rather than the 30 s
    /// production `RESTORE_BUDGET`, which is what makes the RED strict at the
    /// production budget: the connect against a tarpit is independently bounded
    /// by the pool `acquire_timeout` (30 s), so a test tied to the 30 s default
    /// could not tell a bounded restore from an unbounded `join()` (both land
    /// near 30 s). With a 2 s budget the fix returns the drop in ~2 s, while the
    /// UNBOUNDED code (remove the `tokio::time::timeout`) blocks on the hung
    /// connect until `acquire_timeout` (~30 s) — past the 15 s deadline. So this
    /// test FAILS the moment the whole-future bound is removed, independent of
    /// `acquire_timeout`. No `AI_MEMORY_TEST_POSTGRES_URL` and no network: the
    /// tarpit is a loopback listener this test owns. (Measured RED->GREEN:
    /// unbounded FAILS at the deadline; bounded PASSES in ~2 s.)
    #[cfg(feature = "sal-postgres")]
    #[test]
    fn restore_dim_on_drop_is_bounded_when_the_connect_hangs_3888() {
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tarpit");
        let addr = listener.local_addr().expect("tarpit addr");
        listener.set_nonblocking(true).expect("tarpit nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = Arc::clone(&stop);
        // Tarpit: accept every inbound connection and HOLD it open, reading
        // nothing back, so the client's postgres startup read never resolves.
        let tarpit = std::thread::spawn(move || {
            let mut held: Vec<std::net::TcpStream> = Vec::new();
            while !stop_t.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((s, _)) => held.push(s),
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
            drop(held);
        });

        let url = format!(
            "postgres://u:p@{}:{}/db?sslmode=verify-full",
            addr.ip(),
            addr.port()
        );
        let (tx, rx) = mpsc::channel::<()>();
        let dropper = std::thread::spawn(move || {
            {
                // Short per-instance budget (NOT the 30s production default) so
                // the fix's bound, not the 30s pool `acquire_timeout`, is what
                // returns the drop — see this test's doc for why that keeps the
                // RED strict.
                let _guard = RestoreDimOnDrop {
                    url,
                    budget: Duration::from_secs(2),
                };
                // `_guard` drops here, running `RestoreDimOnDrop::drop`.
            }
            let _ = tx.send(());
        });

        // 15s: comfortably past the 2s override budget (fixed code returns in
        // ~2s) yet well under the ~30s `acquire_timeout` the UNBOUNDED code
        // would wait, so the RED is unambiguous.
        let verdict = rx.recv_timeout(Duration::from_secs(15));
        stop.store(true, Ordering::Release);
        let bounded = verdict.is_ok();
        // Only join the dropper if it actually finished; on UNFIXED code it is
        // blocked in `join()` and joining it here would hang the test itself.
        if bounded {
            let _ = dropper.join();
        }
        let _ = tarpit.join();
        assert!(
            bounded,
            "RestoreDimOnDrop::drop did not return within its 2s budget + slack \
             against a hung (tarpit) postgres connect — the #3888 whole-future \
             teardown bound is missing"
        );
    }

    #[cfg(feature = "sal-postgres")]
    #[tokio::test]
    #[ignore = "requires running postgres; see comment above for the recipe"]
    async fn schema_init_postgres_embedding_dim_conversion() {
        use crate::store::{CallerContext, MemoryStore, StoreError};

        let url = std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
            .expect("AI_MEMORY_TEST_POSTGRES_URL must be set");
        // Registered BEFORE any schema-init call so a panic on any
        // step below still restores the shared column (RAII teardown).
        let _restore_guard = RestoreDimOnDrop {
            url: url.clone(),
            budget: RESTORE_BUDGET,
        };

        // Step 1 — init at the default 384 dim.
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SchemaInitArgs {
            store_url: Some(url.clone()),
            json: true,
            embedding_dim: Some(384),
            force_reembed: false,
        };
        run(&args, None, &mut out).await.expect("schema-init 384");
        let raw = String::from_utf8(stdout).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).expect("parseable JSON");
        assert_eq!(v["embedding_dim"].as_i64(), Some(384), "initial dim: {v}");

        let inspect = sqlx::PgPool::connect(&url)
            .await
            .expect("connect schema-init inspection pool");
        let trigger_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_trigger t \
             JOIN pg_class c ON c.oid = t.tgrelid \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = 'public' AND c.relname = 'memories' \
             AND t.tgname = 'memories_embed_skip_clear' AND NOT t.tgisinternal",
        )
        .fetch_one(&inspect)
        .await
        .expect("inspect pre-conversion v96 trigger");
        assert_eq!(trigger_count, 1, "current v96 trigger must be installed");

        // Seed the derived cache behind a row with a live vector. The
        // conversion's NULL update must fire v96 BEFORE the trigger is
        // temporarily dropped, otherwise this marker would survive stale.
        sqlx::query(
            "INSERT INTO memories (id, tier, namespace, title, content, source, embedding) \
             VALUES ('issue-3491-trigger', 'mid', 'issue-3491', 'trigger', 'before', 'test', \
                     array_fill(0.25::real, ARRAY[384])::vector) \
             ON CONFLICT (id) DO UPDATE SET content = EXCLUDED.content, \
                                            embedding = EXCLUDED.embedding",
        )
        .execute(&inspect)
        .await
        .expect("seed 384-dim memory");
        sqlx::query(
            "INSERT INTO embed_skip \
             (memory_id, agent_id, key_fingerprint, reason) \
             VALUES ('issue-3491-trigger', 'ai:3491', 'fp-before', 'oversize')",
        )
        .execute(&inspect)
        .await
        .expect("seed pre-conversion embed skip marker");

        // Step 2 — re-run at 768; expect conversion + WARN.
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SchemaInitArgs {
            store_url: Some(url.clone()),
            json: true,
            embedding_dim: Some(768),
            force_reembed: true,
        };
        run(&args, None, &mut out).await.expect("schema-init 768");
        let raw = String::from_utf8(stdout).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).expect("parseable JSON");
        assert_eq!(
            v["embedding_dim"].as_i64(),
            Some(768),
            "post-conversion: {v}"
        );
        assert_eq!(
            v["embedding_dim_migrated"], true,
            "conversion should be flagged: {v}"
        );
        let marker_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM embed_skip WHERE memory_id = 'issue-3491-trigger'",
        )
        .fetch_one(&inspect)
        .await
        .expect("inspect marker invalidated by conversion");
        assert_eq!(
            marker_count, 0,
            "conversion NULL update must retain v96 cache invalidation semantics"
        );

        let trigger_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_trigger t \
             JOIN pg_class c ON c.oid = t.tgrelid \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = 'public' AND c.relname = 'memories' \
             AND t.tgname = 'memories_embed_skip_clear' AND NOT t.tgisinternal",
        )
        .fetch_one(&inspect)
        .await
        .expect("inspect post-conversion v96 trigger");
        assert_eq!(
            trigger_count, 1,
            "v96 trigger must be recreated exactly once"
        );

        // Prove the recreated trigger remains live after the type change.
        sqlx::query(
            "INSERT INTO embed_skip \
             (memory_id, agent_id, key_fingerprint, reason) \
             VALUES ('issue-3491-trigger', 'ai:3491', 'fp-after', 'oversize')",
        )
        .execute(&inspect)
        .await
        .expect("seed post-conversion embed skip marker");
        sqlx::query("UPDATE memories SET content = 'after' WHERE id = 'issue-3491-trigger'")
            .execute(&inspect)
            .await
            .expect("fire recreated v96 trigger");
        let marker_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM embed_skip WHERE memory_id = 'issue-3491-trigger'",
        )
        .fetch_one(&inspect)
        .await
        .expect("inspect post-conversion trigger effect");
        assert_eq!(
            marker_count, 0,
            "recreated v96 trigger must clear the marker"
        );

        // Step 3 — re-run at 768 again; expect idempotent no-op.
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SchemaInitArgs {
            store_url: Some(url.clone()),
            json: true,
            embedding_dim: Some(768),
            force_reembed: false,
        };
        run(&args, None, &mut out)
            .await
            .expect("schema-init 768 idempotent");
        let raw = String::from_utf8(stdout).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).expect("parseable JSON");
        assert_eq!(v["embedding_dim"].as_i64(), Some(768));
        assert_eq!(
            v["embedding_dim_migrated"], false,
            "second run at same dim must be no-op: {v}"
        );

        // The trigger choreography must not bypass the existing record-stop
        // funnel. Engage it, attempt a real reverse conversion, release it
        // before asserting, then prove both column and trigger stayed intact.
        let store = crate::store::postgres::PostgresStore::connect_with_dim(&url, 768)
            .await
            .expect("connect record-stop probe store");
        let ctx = CallerContext::for_admin("ai:3491");
        store
            .record_stop(&ctx, true, "ai:3491", "record-plane")
            .await
            .expect("engage record stop");
        let stopped_result = store
            .migrate_embedding_dim_for(
                EmbeddingDimIntent::Explicit(384),
                ForceReembedOrder::from_argv(Some(384), true),
            )
            .await;
        store
            .record_stop(&ctx, false, "ai:3491", "record-plane")
            .await
            .expect("release record stop");
        assert!(
            matches!(stopped_result, Err(StoreError::Stopped { .. })),
            "record stop must refuse dimension conversion: {stopped_result:?}"
        );
        assert_eq!(
            store.current_embedding_dim().await.expect("current dim"),
            Some(768),
            "record-stop refusal must leave the column untouched"
        );
        let trigger_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_trigger t \
             JOIN pg_class c ON c.oid = t.tgrelid \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = 'public' AND c.relname = 'memories' \
             AND t.tgname = 'memories_embed_skip_clear' AND NOT t.tgisinternal",
        )
        .fetch_one(&inspect)
        .await
        .expect("inspect trigger after record-stop refusal");
        assert_eq!(
            trigger_count, 1,
            "record-stop refusal must not touch v96 DDL"
        );
    }

    #[tokio::test]
    async fn run_sqlite_human_output_is_six_lines_minimum() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
        let path = tmp.path().to_string_lossy().to_string();
        let url = format!("sqlite://{path}");

        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);

        let args = SchemaInitArgs {
            store_url: Some(url.clone()),
            json: false,
            embedding_dim: Some(384),
            force_reembed: false,
        };
        run(&args, None, &mut out)
            .await
            .expect("schema-init sqlite human");

        let raw = String::from_utf8(stdout).unwrap();
        assert!(
            raw.contains("schema initialized at"),
            "missing header: {raw}"
        );
        assert!(raw.contains("tables:"), "missing tables row: {raw}");
        assert!(raw.contains("indices:"), "missing indices row: {raw}");
        assert!(raw.contains("views:"), "missing views row: {raw}");
        assert!(raw.contains("functions:"), "missing functions row: {raw}");
        assert!(raw.contains("extensions:"), "missing extensions row: {raw}");
        assert!(
            raw.contains("schema_version:"),
            "missing version row: {raw}"
        );
    }

    #[tokio::test]
    async fn run_rejects_unrecognised_url_scheme() {
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);

        let args = SchemaInitArgs {
            store_url: Some("nosql://nope".to_string()),
            json: false,
            embedding_dim: Some(384),
            force_reembed: false,
        };
        let err = run(&args, None, &mut out).await.expect_err("should reject");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("unrecognised store URL"),
            "expected unrecognised-scheme error, got: {msg}"
        );
    }

    // ----------------------------------------------------------------
    // L0.7-3 chunk-e2 — coverage uplift for the Postgres dispatch.
    //
    // The full Postgres init/enumerate happy paths require a running
    // Postgres + pgvector (see `schema_init_postgres_embedding_dim_conversion`
    // which is `#[ignore]`d for that reason). The tests below cover the
    // dispatch and the early connect-error branches by pointing the
    // verb at an unreachable port — every code path before
    // `PostgresStore::connect_with_dim`'s connect call is exercised.
    // ----------------------------------------------------------------

    #[cfg(feature = "sal-postgres")]
    #[tokio::test]
    async fn run_postgres_url_dispatches_to_init_and_enumerate() {
        // Drives the `is_postgres_url` branch (line 208) and
        // `init_and_enumerate_postgres` (line 211, 373-382). The
        // connect to a non-routable port times out / errors quickly.
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);

        let args = SchemaInitArgs {
            store_url: Some("postgres://nobody:nope@127.0.0.1:1/no_db".to_string()),
            json: true,
            embedding_dim: Some(384),
            force_reembed: false,
        };
        let err = run(&args, None, &mut out)
            .await
            .expect_err("should fail to connect");
        let msg = format!("{err:#}");
        // Either the connect-error or the dim-aware open wrapper surfaces.
        assert!(
            msg.contains("open store at") || msg.contains("connect") || msg.contains("postgres"),
            "got: {msg}"
        );
    }

    #[cfg(feature = "sal-postgres")]
    #[tokio::test]
    async fn run_postgresql_alias_url_dispatches_to_init_and_enumerate() {
        // Same branch via the `postgresql://` alias.
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);

        let args = SchemaInitArgs {
            store_url: Some("postgresql://nobody:nope@127.0.0.1:1/x".to_string()),
            json: false,
            embedding_dim: Some(384),
            force_reembed: false,
        };
        assert!(run(&args, None, &mut out).await.is_err());
    }

    #[tokio::test]
    async fn render_human_includes_extension_list_and_embedding_dim_lines() {
        // Drives the human-render code path for a synthetic report with
        // populated extensions + non-None embedding_dim + a flagged
        // dim migration + a postgres kind so the age_projection line
        // also fires. Lines 591-626.
        let report = SchemaInitReport {
            url: "synthetic://test".to_string(),
            kind: "postgres".to_string(),
            tables: vec!["memories".to_string()],
            views: vec![],
            functions: vec!["fts_update".to_string()],
            indices: vec!["idx_memories_ns".to_string()],
            extensions: vec!["pgvector".to_string(), "age".to_string()],
            schema_version: 29,
            age_projection_created: true,
            embedding_dim: Some(768),
            embedding_dim_migrated: true,
            pgvector_available: true,
            pgvector_installed: true,
            role_is_superuser: false,
            age_catalog_usage: true,
        };
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        render_human(&report, &mut out).unwrap();
        let s = String::from_utf8(stdout).unwrap();
        assert!(s.contains("schema initialized at synthetic://test"));
        assert!(s.contains("pgvector, age"));
        assert!(s.contains("embedding_dim:  768"));
        assert!(s.contains("embedding_dim_migrated: yes"));
        assert!(s.contains("age_projection: created"));
        // #3264 — the four preflight facts render on the postgres arm.
        assert!(s.contains("pgvector:       available=true installed=true"));
        assert!(s.contains("role:           superuser=false"));
        assert!(s.contains("ag_catalog:     usage=true"));
    }

    #[tokio::test]
    async fn render_human_emits_unknown_when_embedding_dim_absent() {
        // Drives the `None` branch of `match report.embedding_dim`
        // (line 607) plus the "skipped" path for age_projection.
        let report = SchemaInitReport {
            url: "synthetic://test".to_string(),
            kind: "postgres".to_string(),
            tables: vec![],
            views: vec![],
            functions: vec![],
            indices: vec![],
            extensions: vec![],
            schema_version: 1,
            age_projection_created: false,
            embedding_dim: None,
            embedding_dim_migrated: false,
            pgvector_available: true,
            pgvector_installed: true,
            role_is_superuser: false,
            age_catalog_usage: false,
        };
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        render_human(&report, &mut out).unwrap();
        let s = String::from_utf8(stdout).unwrap();
        assert!(s.contains("embedding_dim:  (unknown)"));
        assert!(s.contains("age_projection: skipped"));
    }

    // -----------------------------------------------------------------
    // C-3 coverage uplift — additional dispatch + branch tests. The
    // postgres init body (lines 388-401) only lights up against a live
    // Postgres instance; covered by the `#[ignore]`d
    // `schema_init_postgres_embedding_dim_conversion` and by the
    // `cli_schema_init` integration tests. The structural ceiling is
    // tracked in `coverage/policy.md`.
    // -----------------------------------------------------------------

    #[cfg(feature = "sal-postgres")]
    #[tokio::test]
    async fn enumerate_postgres_unreachable_returns_connect_error() {
        // Drives `enumerate_postgres`'s connect call (lines 412-417).
        // Pointing at a non-routable port surfaces the
        // `connect postgres for enumeration` context on the way out.
        let err = enumerate_postgres("postgres://x:y@127.0.0.1:1/nope")
            .await
            .expect_err("must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("connect postgres for enumeration")
                || msg.contains("connect")
                || msg.contains("refused")
                || msg.contains("postgres"),
            "got: {msg}"
        );
    }

    #[cfg(feature = "sal-postgres")]
    #[tokio::test]
    async fn init_and_enumerate_postgres_unreachable_returns_open_error() {
        // Drives `init_and_enumerate_postgres`'s connect call (380-382)
        // — same early-return semantics.
        let err = init_and_enumerate_postgres(
            "postgres://x:y@127.0.0.1:1/no_db",
            EmbeddingDimIntent::Explicit(384),
            ReembedRequest::NotRequested,
        )
        .await
        .expect_err("must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("open store at") || msg.contains("connect") || msg.contains("postgres"),
            "got: {msg}"
        );
    }

    #[tokio::test]
    async fn enumerate_sqlite_returns_populated_report() {
        // Drives `enumerate_sqlite` directly — the file open / sqlite
        // master walk / schema_version read. Already exercised end-to-
        // end via run_sqlite_emits_json_with_expected_fields, but here
        // we pin the helper's return shape on its own.
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
        let path = tmp.path().to_string_lossy().to_string();
        let url = format!("sqlite://{path}");
        // Trigger init by opening through migrate first.
        let _store = crate::migrate::open_store(&url).await.expect("open");
        let r = enumerate_sqlite(&url).expect("enumerate");
        assert_eq!(r.kind, "sqlite");
        assert!(
            r.tables.iter().any(|t| t == "memories"),
            "tables: {:?}",
            r.tables
        );
        assert!(r.schema_version > 0, "version: {}", r.schema_version);
    }

    #[tokio::test]
    async fn enumerate_sqlite_returns_error_on_missing_file() {
        // Drives the `with_context(...)` arm at line 277.
        let err =
            enumerate_sqlite("sqlite:///nonexistent-parent-xyz/missing.db").expect_err("must fail");
        let msg = format!("{err:#}");
        assert!(msg.contains("open sqlite for enumeration"), "got: {msg}");
    }

    #[tokio::test]
    async fn read_schema_version_falls_back_to_zero_on_missing_table() {
        // Drives the `.unwrap_or(0)` branch at line 282.
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
        let conn = rusqlite::Connection::open(tmp.path()).unwrap();
        // No `schema_version` table — the helper's query errors and
        // the caller substitutes 0.
        // (We do not assert on the error directly since this helper is
        // private; instead we observe the caller's substitution via a
        // fresh enumerate_sqlite call against a freshly-opened-but-not-
        // migrated path.)
        drop(conn);
        // sqlite_master is empty here so list_* helpers return [].
        // The schema_version read errors — the caller maps to 0.
        let url = format!("sqlite://{}", tmp.path().display());
        let r = enumerate_sqlite(&url).expect("enumerate");
        assert_eq!(r.schema_version, 0);
    }

    #[tokio::test]
    async fn render_human_no_age_line_for_sqlite_kind() {
        // The age_projection footer fires only for `kind == "postgres"`
        // (line 617). SQLite should skip it.
        let report = SchemaInitReport {
            url: "sqlite:///tmp/x.db".to_string(),
            kind: "sqlite".to_string(),
            tables: vec![],
            views: vec![],
            functions: vec![],
            indices: vec![],
            extensions: vec![],
            schema_version: 7,
            age_projection_created: false,
            embedding_dim: Some(384),
            embedding_dim_migrated: false,
            pgvector_available: false,
            pgvector_installed: false,
            role_is_superuser: false,
            age_catalog_usage: false,
        };
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        render_human(&report, &mut out).unwrap();
        let s = String::from_utf8(stdout).unwrap();
        assert!(!s.contains("age_projection"));
        // #3264 review fix (S4) — negative pin: the whole postgres-only
        // block (pgvector / role / ag_catalog, added by #3264) is gated on
        // `kind == "postgres"` too, so a SQLite report stays byte-for-byte
        // what it was before #3264. Without this, a future edit could
        // hoist those lines out of the `if` and nothing would fail.
        for postgres_only in ["pgvector:", "role:", "ag_catalog:"] {
            assert!(
                !s.contains(postgres_only),
                "a SQLite report must not carry the postgres-only line {postgres_only:?}"
            );
        }
    }
}
