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

use crate::cli::CliOutput;
use crate::migrate;
use crate::store::embedding_dim_policy::{EmbeddingDimIntent, ForceReembedOrder, ReembedRequest};
use anyhow::{Context, Result};
use clap::Args;

#[cfg(feature = "sal-postgres")]
mod postgres;
mod report;
mod sqlite;

pub use report::SchemaInitReport;
use report::{masked_report_url, render_human};
use sqlite::{is_sqlite_url, list_sqlite_indices, list_sqlite_objects, read_schema_version_sqlite};

/// \#1882 — fallback embedding column dim for `schema-init` when neither
/// `--embedding-dim` nor the config-resolved daemon dim yields a value
/// (the keyword / no-embedder deploy). Mirrors
/// `crate::store::postgres::DEFAULT_EMBEDDING_DIM` — the daemon's own
/// `connect_with_dim` keyword fallback — kept as a plain const so this
/// CLI compiles without the `sal-postgres` feature, and so `schema-init`
/// and `serve` land the SAME column dim on a keyword default deploy.
const DEFAULT_SCHEMA_INIT_EMBEDDING_DIM: u32 = 384;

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

fn is_postgres_url(url: &str) -> bool {
    crate::migrate::is_postgres_url(url)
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
                target: postgres::TRACE_TARGET,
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

    postgres::enumerate_postgres_catalog(pool, url).await
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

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
    pub(super) const RESTORE_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

    /// Drop-time worker that restores the shared `public.memories`
    /// embedding column back to the default 384 dim, regardless of
    /// whether the owning test completed normally or panicked
    /// mid-way. See the `#2295` note above.
    #[cfg(feature = "sal-postgres")]
    pub(super) struct RestoreDimOnDrop {
        pub(super) url: String,
        /// Wall-clock bound on the WHOLE Drop-time restore (#3888). Defaults to
        /// [`RESTORE_BUDGET`] at the real construction sites.
        pub(super) budget: std::time::Duration,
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

    #[cfg(feature = "sal-postgres")]
    #[tokio::test]
    #[ignore = "requires running postgres; see comment above for the recipe"]
    async fn schema_init_postgres_embedding_dim_conversion() {
        use crate::store::{CallerContext, MemoryStoreIdentity, StoreError};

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
}

#[cfg(test)]
mod tests_unit;
