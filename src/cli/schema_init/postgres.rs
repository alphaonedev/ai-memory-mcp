// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Postgres catalog enumeration and Apache AGE graph bootstrap for `schema-init`.

use anyhow::{Context, Result};

use super::report::{SchemaInitReport, masked_report_url};

/// Tracing target for schema-init events (#1562 — was emitted as a
/// field via `target = `; now the real metadata target). All three
/// emit sites live in the postgres/AGE bootstrap branch, so the const
/// is gated to match (sal-only builds compile this file but not the
/// AGE path — an ungated const is dead code there).
pub(super) const TRACE_TARGET: &str = "schema_init";

/// v1.0.0 (#3264) — anyhow context for the pgvector / role / `ag_catalog`
/// catalog probe that fills the four preflight fields of
/// [`SchemaInitReport`].
const CTX_PGVECTOR_PREFLIGHT: &str = "probe pgvector / role / ag_catalog preflight";

pub(super) async fn enumerate_postgres_catalog(
    pool: sqlx::PgPool,
    url: &str,
) -> Result<SchemaInitReport> {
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

    // #10830 (`DR-P2-2`) — resolve the active store schema BEFORE prepending
    // `ag_catalog` to `search_path` so non-`public` schemas bootstrap their
    // schema-scoped AGE graph (`memory_graph_<schema>`) instead of colliding
    // on the cluster-global `memory_graph`.
    let active_schema = sqlx::query_scalar::<_, Option<String>>("SELECT current_schema()")
        .fetch_one(&mut *conn)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| "public".to_string());
    let graph_name =
        crate::store::postgres::perf_10730_10732::age_graph_name_for_schema(&active_schema);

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

    match sqlx::query("SELECT ag_catalog.create_graph($1)")
        .bind(&graph_name)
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
                    graph = %graph_name,
                    error = %e,
                    "create_graph failed (continuing without AGE projection)"
                );
                false
            }
        }
    }
}
