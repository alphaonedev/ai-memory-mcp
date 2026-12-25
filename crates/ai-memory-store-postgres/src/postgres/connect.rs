// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

const CTX_PARSE_URL: &str = "parse url";

fn finish_store_options(
    url: &str,
    res: Result<PgConnectOptions, dsn::FlooredConnectError>,
) -> StoreResult<PgConnectOptions> {
    Ok(apply_default_statement_cache_capacity(
        url,
        res.map_err(|e| match e {
            refused @ dsn::FlooredConnectError::Refused(_) => StoreError::InvalidInput {
                detail: refused.to_string(),
            },
            // #1579 A3 (SECURITY) — the detail carries the allowlist
            // rendering of the DSN and none of the driver's text
            // (#3711 / #4934); it is safe to surface verbatim.
            dsn::FlooredConnectError::Parse(detail) => StoreError::BackendUnavailable {
                backend: "postgres".to_string(),
                sqlstate: None,
                detail: format!("{CTX_PARSE_URL}: {detail}"),
            },
            other => StoreError::InvalidInput {
                detail: other.to_string(),
            },
        })?,
    ))
}

/// #10830 (`SRE-P2-6`) — allowlist-classify a `sqlx::Error` surfaced during
/// PostgreSQL connection setup so raw driver error text (which may echo DSN
/// credentials, `sslpassword`, or private key paths) never reaches callers or
/// logs verbatim.
pub(super) fn sanitize_pg_connect_error(err: &sqlx::Error) -> String {
    match err {
        sqlx::Error::Database(db_err) => {
            let code = db_err.code().as_deref().unwrap_or("unknown").to_string();
            format!("database error (sqlstate={code})")
        }
        sqlx::Error::Io(io_err) => format!("io error (kind={:?})", io_err.kind()),
        sqlx::Error::Tls(_) => "tls handshake or certificate verification error".to_string(),
        sqlx::Error::PoolTimedOut => "connection pool acquire timed out".to_string(),
        sqlx::Error::PoolClosed => "connection pool closed".to_string(),
        sqlx::Error::Configuration(_) => "invalid postgres connection configuration".to_string(),
        sqlx::Error::Protocol(_) => "postgres wire protocol error".to_string(),
        _ => "postgres connection failed".to_string(),
    }
}

impl PostgresStore {
    /// `#10830` (`DR-P2-2`) — the schema-scoped Apache AGE graph name for this
    /// store (`"memory_graph"` for `public`, `"memory_graph_<schema>"` for
    /// non-`public` schemas).
    #[must_use]
    pub fn age_graph_name(&self) -> &str {
        &self.age_graph_name
    }
    /// Connect to an already-migrated PostgreSQL store WITHOUT running any
    /// schema bootstrap, migration ladder, advisory lock, or write (`#4207` /
    /// `DATA-P0-2`). Used by read-only operational commands such as
    /// `ai-memory backup` and `ai-memory audit verify-rows --store-url` so they
    /// never mutate or migrate a live primary.
    ///
    /// Still enforces the `#3705`/`#3866`/`#4333` TLS/DSN floor before opening
    /// any socket, and sets `statement_timeout = 0` so long streaming dumps or
    /// verifications never abort at 30s (`57014`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidInput`] on a refused DSN or
    /// [`StoreError::BackendUnavailable`] if the server cannot be reached.
    pub async fn connect_unmigrated(url: &str) -> StoreResult<Self> {
        let options: PgConnectOptions =
            finish_store_options(url, dsn::floored_connect_options(url))?;
        let pool_config = PoolConfig {
            max_connections: 4,
            min_connections: 1,
            acquire_timeout_secs: PoolConfig::default().acquire_timeout_secs,
        };
        let pool = PgPoolOptions::new()
            .max_connections(pool_config.max_connections)
            .min_connections(pool_config.min_connections)
            .acquire_timeout(Duration::from_secs(pool_config.acquire_timeout_secs))
            .after_connect(|conn, _meta| {
                Box::pin(async move {
                    use sqlx::Executor as _;
                    conn.execute(
                        "SET statement_timeout = 0; SET lock_timeout = 0; \
                         SET default_transaction_read_only = on;",
                    )
                    .await?;
                    Ok(())
                })
            })
            .connect_with(options)
            .await
            .map_err(|e| StoreError::BackendUnavailable {
                backend: "postgres".to_string(),
                sqlstate: e
                    .as_database_error()
                    .and_then(|d| d.code().map(std::borrow::Cow::into_owned)),
                detail: format!(
                    "connect (unmigrated) {}: {}",
                    ai_memory_core::url_display::store_url_display(url),
                    sanitize_pg_connect_error(&e)
                ),
            })?;

        let has_schema_version: bool =
            sqlx::query_scalar::<_, Option<String>>(SELECT_SCHEMA_VERSION_RELATION_SQL)
                .fetch_one(&pool)
                .await
                .ok()
                .flatten()
                .is_some();
        let observed_version: i64 = if has_schema_version {
            sqlx::query_scalar(SELECT_SCHEMA_VERSION_BIGINT_SQL)
                .fetch_one(&pool)
                .await
                .unwrap_or(0)
        } else {
            0
        };
        let kg_backend = detect_kg_backend(&pool).await;
        let age_graph_name = perf_10730_10732::detect_age_graph_name_pool(&pool).await;
        Ok(Self {
            pool,
            kg_backend,
            record_stop: ai_memory_sal::record_stop::RecordStopFlag::default(),
            record_stop_refreshed_ms: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(
                record_stop_refresh_now_ms(),
            )),
            schema_observed: schema_live_5035::seed(observed_version),
            embed_skip_amort: std::sync::Arc::new(
                ai_memory_sal::sal_embed::EmbedSkipAmortisation::new(),
            ),
            // #10830 (`DATA-P2-11`) — `connect_unmigrated`'s `after_connect`
            // does NOT run `configure_connection_after_connect`, so AGE
            // session setup is NOT pre-initialized on this pool.
            age_session_ready: false,
            age_graph_ensured: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            age_graph_name,
            write_durability_cache: std::sync::Arc::new(tokio::sync::OnceCell::new()),
            _pg_pool_observer: None,
            row_attest_runtime: std::sync::Arc::new(std::sync::RwLock::new(None)),
        })
    }

    /// Returns `true` iff the active schema holds zero regular or partitioned
    /// user tables (a brand-new `CREATE DATABASE` target with no prior schema or
    /// data). Used by `cli::backup::pg_native::run_pg_restore` (`#10830 DR-P1-3`)
    /// to migrate ONLY a genuinely empty fresh database while never migrating or
    /// mutating a populated, schema-mismatched, or schema-less (`#2564`) target.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::BackendUnavailable`] if the catalog probe fails.
    pub async fn is_uninitialized_empty_schema(&self) -> StoreResult<bool> {
        let table_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::int8 FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p')",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("native restore: probe empty target schema", e))?;
        Ok(table_count == 0)
    }

    /// Connect using a Postgres URL (e.g. `postgres://user:pass@host:5432/db`).
    /// Runs the bootstrap schema on the first connection acquired.
    ///
    /// Bootstraps with [`DEFAULT_EMBEDDING_DIM`] (= 384). Use
    /// [`Self::connect_with_dim`] when initializing a fresh schema for
    /// a 768-dim embedder (`nomic_embed_v15`) — passing the dim here
    /// makes the `vector(N)` column declarations match the embedder
    /// from the very first write.
    ///
    /// # Errors
    ///
    /// Returns `StoreError::BackendUnavailable` if the connection
    /// cannot be established or the schema bootstrap fails.
    pub async fn connect(url: &str) -> StoreResult<Self> {
        Self::connect_with_dim(url, DEFAULT_EMBEDDING_DIM).await
    }

    /// Connect with an explicit `statement_timeout` (seconds). Mirrors
    /// [`Self::connect`] but lets callers override the default 30s
    /// safety envelope — typically driven from
    /// `AppConfig::postgres_statement_timeout_secs`. Setting `secs = 0`
    /// disables the timeout (matches postgres `SET` semantics).
    ///
    /// # Errors
    ///
    /// Same as [`Self::connect`].
    pub async fn connect_with_timeout(url: &str, secs: u64) -> StoreResult<Self> {
        Self::connect_with_dim_and_timeout(url, DEFAULT_EMBEDDING_DIM, secs, PoolConfig::default())
            .await
    }

    /// Connect using a Postgres URL with an explicit embedding column
    /// dimension. Substitutes `{EMBEDDING_DIM}` in the bundled
    /// `postgres_schema.sql` before executing so a fresh init lands
    /// the right `vector(N)` declaration.
    ///
    /// For an existing schema, this call does NOT alter pre-declared
    /// `vector(M)` columns — the operator must invoke the explicit
    /// `migrate_embedding_dim_for` conversion (typically via
    /// `ai-memory schema-init --embedding-dim N`) to perform the
    /// destructive in-place conversion. Calling `connect_with_dim`
    /// against a mismatched schema emits a WARN and falls back to the
    /// existing dim for the lifetime of the pool.
    ///
    /// # Errors
    ///
    /// Returns `StoreError::BackendUnavailable` if the connection
    /// cannot be established, `StoreError::InvalidInput` if `dim` is
    /// not one of the supported values, or schema-bootstrap failures
    /// bubble up unchanged.
    pub async fn connect_with_dim(url: &str, dim: u32) -> StoreResult<Self> {
        Self::connect_with_dim_and_timeout(
            url,
            dim,
            DEFAULT_STATEMENT_TIMEOUT_SECS,
            PoolConfig::default(),
        )
        .await
    }

    /// Connect with an explicit embedding dim, `statement_timeout`
    /// (seconds), and connection-pool sizing ([`PoolConfig`]). The
    /// fully-parameterised entry point — both [`Self::connect`] and
    /// [`Self::connect_with_dim`] delegate here with
    /// [`PoolConfig::default`]. See M4/M7 in
    /// `src/store/postgres.rs::DEFAULT_STATEMENT_TIMEOUT_SECS` for the
    /// rationale on the safety envelope, and `AppConfig::resolve_pg_pool`
    /// for how operators override the pool sizing at the daemon boundary.
    ///
    /// # Errors
    ///
    /// Same as [`Self::connect_with_dim`].
    pub async fn connect_with_dim_and_timeout(
        url: &str,
        dim: u32,
        statement_timeout_secs: u64,
        pool_config: PoolConfig,
    ) -> StoreResult<Self> {
        if !SUPPORTED_EMBEDDING_DIMS.contains(&i32::try_from(dim).unwrap_or(-1)) {
            return Err(unsupported_embedding_dim(dim));
        }
        // v1.0.0 #3705 — "only encrypted data in transit": the ONE connect
        // funnel every PostgreSQL path (daemon, CLI verbs, curator, doctor,
        // tests) goes through, so the sslmode=verify-full floor cannot be
        // bypassed. Refused BEFORE any socket is opened; the DSN is never
        // echoed (it may carry credentials).
        // #3866 — the TRANSPORT decides first: a Unix-domain socket cannot
        // carry TLS, so it is refused BY NAME here rather than surfacing the
        // driver's "server does not support TLS" on the first connect.
        // #4333 — the floor and the DSN screen are ONE function shared with
        // every doctor / CLI probe (`dsn::floored_connect_options`).
        let options: PgConnectOptions =
            finish_store_options(url, dsn::floored_connect_options(url))?;
        // v0.7.0 M4/M7 — `after_connect` hook fires the moment a new
        // connection is acquired. We use it to apply per-session
        // `statement_timeout` + `lock_timeout` so a runaway query
        // cannot wedge the pool indefinitely. `secs = 0` is the
        // postgres-native "disabled" sentinel; we skip the SET in
        // that case to keep the wire silent for operators who
        // explicitly opted out of the safety envelope.
        //
        // POOLER NOTE: this session-level `SET` is correct for a direct
        // Postgres connection and for PgBouncer *session* mode. Under
        // PgBouncer *transaction* mode (the mode the T4+ enterprise
        // topology recommends) the standalone `SET` does NOT persist —
        // PgBouncer runs it on whichever server connection it assigns
        // for that one statement, then releases the connection, so the
        // envelope is lost before the next transaction. Operators
        // fronting the primary with a transaction-mode pooler MUST also
        // pin the envelope at the Postgres role level (`ALTER ROLE
        // aimemory SET statement_timeout = '…'; … SET lock_timeout =
        // '…';`) so every backend inherits it as its server default.
        // See docs/enterprise-deployment.md §5.6.6. We deliberately do
        // NOT use the libpq `options` startup parameter to carry the
        // timeout (PgBouncer < 1.21 rejects it and the daemon would
        // fail to connect), keeping the role-level path the single
        // version-independent pooled-deployment recipe.
        let stmt_secs = statement_timeout_secs;
        let lock_secs = if stmt_secs == 0 {
            0
        } else {
            DEFAULT_LOCK_TIMEOUT_SECS
        };
        let pool = PgPoolOptions::new()
            .max_connections(pool_config.max_connections)
            .min_connections(pool_config.min_connections)
            .acquire_timeout(Duration::from_secs(pool_config.acquire_timeout_secs))
            .after_connect(move |conn, _meta| {
                Box::pin(async move {
                    perf_10730_10732::configure_connection_after_connect(conn, stmt_secs, lock_secs)
                        .await
                })
            })
            .connect_with(options.clone())
            .await
            .map_err(|e| StoreError::BackendUnavailable {
                backend: "postgres".to_string(),
                sqlstate: e
                    .as_database_error()
                    .and_then(|d| d.code().map(std::borrow::Cow::into_owned)),
                detail: format!(
                    "connect {}: {}",
                    ai_memory_core::url_display::store_url_display(url),
                    sanitize_pg_connect_error(&e)
                ),
            })?;

        // v0.7.0 ship-hardening / DATA-P0-3 (#10830): acquire
        // MIGRATION_ADVISORY_LOCK_KEY on a dedicated standalone connection
        // (outside `pool`) rather than borrowing from `pool`. Because
        // `release_migration_advisory_lock` closes the relaxed connection
        // anyway (#3074), keeping it outside `pool` also eliminates the
        // `max_connections = 1` connect-time self-deadlock where the advisory
        // lock held the pool's sole connection while bootstrap queries waited
        // on `&pool`.
        let mut bootstrap_lock_conn: sqlx::PgConnection = {
            use sqlx::Connection as _;
            let lock_options: PgConnectOptions =
                finish_store_options(url, dsn::floored_connect_options(url))?;
            sqlx::PgConnection::connect_with(&lock_options)
                .await
                .map_err(|e| StoreError::BackendUnavailable {
                    backend: "postgres".to_string(),
                    sqlstate: e
                        .as_database_error()
                        .and_then(|d| d.code().map(std::borrow::Cow::into_owned)),
                    detail: format!(
                        "acquire bootstrap lock connection {}: {}",
                        ai_memory_core::url_display::store_url_display(url),
                        sanitize_pg_connect_error(&e)
                    ),
                })?
        };
        if let Err(e) = prepare_migration_lock_connection(
            &mut bootstrap_lock_conn,
            MIGRATION_LOCK_SITE_BOOTSTRAP,
        )
        .await
        {
            release_migration_advisory_lock(bootstrap_lock_conn).await;
            return Err(e);
        }

        // Run the full bootstrap inside an async block so we can
        // ALWAYS release the lock — even if any error propagates.
        // `async move` captures `pool` so the final `Self { pool, ... }`
        // construction can consume it. `bootstrap_lock_conn` lives in
        // the outer scope with its own Arc ref to the pool, so the move
        // doesn't invalidate the lock-holding connection.
        // v1.0.0 #2445 — operator-facing label for the downgrade guard, with
        // any embedded DSN password scrubbed (#1579 A3 discipline).
        let store_label = ai_memory_core::url_display::store_url_display(url);

        let bootstrap_result: StoreResult<Self> = async move {
            // v1.0.0 #2445 — DOWNGRADE guard. Placed HERE: inside the bootstrap
            // block so it holds `MIGRATION_ADVISORY_LOCK_KEY` (two racing
            // daemons cannot both pass a check that is not under the lock), and
            // BEFORE `raw_sql(init_sql)` so this binary's bootstrap DDL is
            // never replayed over a NEWER database. `to_regclass` NULL means a
            // genuinely fresh database; a failed READ propagates rather than
            // being coerced to 0 (the sqlite `.unwrap_or(0)` defect this issue
            // also fixed).
            let relation: Option<String> =
                sqlx::query_scalar(SELECT_SCHEMA_VERSION_RELATION_SQL)
                    .fetch_one(&pool)
                    .await
                    .map_err(|e| to_store_err(MSG_PROBE_SCHEMA_VERSION_RELATION, e))?;
            let mut schema_ahead = false;
            // v1.0.0 #2564 — an ABSENT relation is no longer a free pass: on
            // postgres the schema is SHARED by every daemon on the cluster, so
            // `DROP TABLE schema_version` / `DELETE FROM schema_version` moves
            // every node into a full v1 -> tip ladder replay over live data at
            // once. Read the stamp as 0 when the relation is missing and let
            // the SAME structural corroboration decide, exactly as the sqlite
            // `probe_schema_stamp` twin does.
            let observed: i64 = if relation.is_some() {
                sqlx::query_scalar(SELECT_SCHEMA_VERSION_BIGINT_SQL)
                    .fetch_one(&pool)
                    .await
                    .map_err(|e| to_store_err(ai_memory_core::errors::msg::READ_SCHEMA_VERSION, e))?
            } else {
                0
            };
            if observed < 1 {
                // A negative stamp is illegal outright; a zero stamp is illegal
                // only when the database is provably not fresh.
                let impossible: bool = if observed < 0 {
                    true
                } else {
                    schema_stamp_zero_is_impossible(&pool).await?
                };
                if impossible {
                    ai_memory_sal::sal_schema::SchemaStamp::Zeroed(observed)
                        .operable_version(
                            ai_memory_sal::sal_schema::BACKEND_POSTGRES,
                            &store_label,
                        )?;
                }
            }
            if relation.is_some() {
                // v1.0.0 #2555 — a POISONED stamp (above `MAX_SCHEMA_VERSION`)
                // is refused with its own typed error BEFORE the #2445
                // downgrade DENY. On a SHARED postgres cluster an unconstrained
                // `INSERT INTO schema_version VALUES (2147483647)` by any
                // co-tenant with DML would otherwise take every daemon down via
                // the schema-ahead DENY with no in-product recovery; this routes
                // it to the operator repair procedure instead.
                ai_memory_sal::sal_schema::assert_schema_not_poisoned(
                    observed,
                    ai_memory_sal::sal_schema::BACKEND_POSTGRES,
                    &store_label,
                )?;
                ai_memory_sal::sal_schema::evaluate_schema_guard(
                    observed,
                    i64::from(CURRENT_SCHEMA_VERSION),
                    ai_memory_sal::sal_schema::BACKEND_POSTGRES,
                    &store_label,
                )?;
                // Reaching here with `observed` still ahead means the operator
                // hatch authorised THIS database. Hand it back exactly as
                // found: replaying an older binary's bootstrap DDL over a newer
                // schema is the #2424 class and is precisely the window the
                // guard exists to close, so a hatch that re-opened it would be
                // worse than no guard at all.
                schema_ahead = observed > i64::from(CURRENT_SCHEMA_VERSION);
            }

            // v1.0.0 #3055 — repair the AGE schema-placement defect on an
            // ALREADY-affected installed base BEFORE the bootstrap runs. The
            // `after_connect` search_path demotion above stops NEW creates from
            // landing in `ag_catalog`, but tables PHYSICALLY created there by a
            // pre-fix binary must be moved with `ALTER TABLE ... SET SCHEMA`.
            // Skipped under the operator hatch (`schema_ahead`): a DB this
            // binary does not understand is handed back exactly as found.
            // Idempotent self-heal (see `relocate_app_tables_to_public`); runs
            // under the bootstrap advisory lock held at the outer scope.
            if !schema_ahead {
                relocate_app_tables_to_public(&pool).await?;
            }

            // Bootstrap schema — idempotent. The bundled template uses
            // `vector({EMBEDDING_DIM})` for the two vector columns; we
            // substitute the caller's chosen dim here. CREATE TABLE IF NOT
            // EXISTS means the dim only "takes" on first init; subsequent
            // calls against an already-populated schema are no-ops.
            //
            // The retry loop is still in place as defense-in-depth for any
            // residual catalog-level race the advisory lock can't cover
            // (e.g., a third process bypassing the lock entirely).
            // v1.0.0 #3264 — pgvector PREFLIGHT, under the bootstrap advisory
            // lock and BEFORE `raw_sql(INIT_SCHEMA)` (whose first statement is
            // `CREATE EXTENSION IF NOT EXISTS vector;`). Classifies the two
            // faults an operator actually hits — a server image with no
            // pgvector (SQLSTATE 0A000) and the managed / CloudNativePG
            // privilege shape (SQLSTATE 42501) — so the abort carries the
            // remedy instead of the opaque `init schema: <driver error>`.
            //
            // Skipped when `schema_ahead`, mirroring `init_attempts = 0`
            // exactly: under the operator hatch this binary runs NO bootstrap
            // DDL and hands the database back exactly as found, so it must not
            // refuse on a `CREATE EXTENSION` it is not going to issue.
            //
            // EXACTLY ONE class refuses here: `NotAvailableOnServer`, where the
            // server ships no `vector.so` and the DDL is certain to fail for
            // every role. `AvailableNeedsSuperuserCreate` deliberately does NOT
            // refuse — `pg_roles.rolsuper` is not the privilege oracle on
            // managed PostgreSQL (RDS `rds_superuser`, Cloud SQL
            // `cloudsqlsuperuser`, Azure `azure_pg_admin` all create extensions
            // without it), so refusing on it would fail-close a fresh managed
            // deployment that boots fine. It WARNs, records the verdict, and
            // lets the real `CREATE EXTENSION` be the gate; a genuine 42501
            // then aborts with the identical classified remedy via
            // `classify_init_sql_error`. A probe that cannot run falls through
            // to the same unchanged fail-closed abort (only the MESSAGE
            // degrades). The abort itself is never softened.
            let mut pgvector_preflight: Option<PgvectorPreflight> = None;
            let mut pgvector_database: String = PG_UNKNOWN_DATABASE.to_string();
            if !schema_ahead {
                match probe_pgvector_preflight(&pool).await {
                    Ok(facts) => {
                        let verdict = facts.verdict();
                        tracing::debug!(
                            target: TRACE_TARGET,
                            available = facts.available,
                            installed = facts.installed,
                            role_is_superuser = facts.role_is_superuser,
                            age_catalog_usage = facts.age_catalog_usage,
                            verdict = verdict.label(),
                            "pgvector bootstrap preflight"
                        );
                        if let Some(detail) = verdict.preemptive_refusal_detail(&facts.database) {
                            tracing::error!(
                                target: TRACE_TARGET,
                                verdict = verdict.label(),
                                detail = %detail,
                                "{MSG_PGVECTOR_PREFLIGHT_REFUSED}"
                            );
                            return Err(StoreError::BackendUnavailable {
                                backend: "postgres".to_string(),
                                sqlstate: None,
                                detail,
                            });
                        }
                        if verdict == PgvectorPreflight::AvailableNeedsSuperuserCreate {
                            tracing::warn!(
                                target: TRACE_TARGET,
                                verdict = verdict.label(),
                                database = %render_database_for_operator(&facts.database),
                                "{MSG_PGVECTOR_MAY_NEED_ADMIN_CREATE}"
                            );
                        }
                        // Moved, not cloned: `facts` is dead from here.
                        pgvector_database = facts.database;
                        pgvector_preflight = Some(verdict);
                    }
                    Err(e) => {
                        tracing::warn!(
                            target: TRACE_TARGET,
                            error = %e,
                            "{MSG_PGVECTOR_PREFLIGHT_PROBE_FAILED}"
                        );
                    }
                }
            }

            // v1.0.0 #3520 (TEST-ONLY) — see [`PG_BOOTSTRAP_TEST_LOCK`]. Held
            // across the catalog pre-check AND the DDL replay so a peer test's
            // `connect()` cannot hand back a store that starts writing while
            // the first bootstrap is still taking relation locks.
            #[cfg(test)]
            let _bootstrap_test_guard = PG_BOOTSTRAP_TEST_LOCK.lock().await;
            let rendered_sql = render_schema_sql(INIT_SCHEMA, dim);
            // v1.0.0 #3520 — CATALOG PRE-CHECK. `CREATE INDEX IF NOT EXISTS`
            // takes a relation-level ShareLock on the table BEFORE it notices
            // the index is already there, so replaying the ~70 of them in the
            // bundled script locked ~40 relations on every boot of every
            // daemon — and ShareLock conflicts with the RowExclusiveLock an
            // ordinary writer holds, which is the deadlock #3520 observed
            // (`size_gc delete victim: ... deadlock detected`). Ask the
            // catalog once and re-emit only the statements whose object is
            // genuinely absent: on an already-migrated database the surviving
            // batch contains no CREATE TABLE and no CREATE INDEX at all, so
            // connecting takes NO relation-level DDL lock. The script stays
            // idempotent and self-healing (a missing object is still created),
            // the ladder is untouched, and a fresh database still receives
            // every statement. A probe failure degrades to the unfiltered
            // script — worst case, exactly the pre-#3520 boot.
            let init_sql = if schema_ahead {
                rendered_sql
            } else {
                let statements = bootstrap_ddl::parse(&rendered_sql);
                let (relations, extensions) = bootstrap_ddl::wanted(&statements);
                match bootstrap_ddl::probe(&pool, &relations, &extensions).await {
                    Ok(inventory) => {
                        let filtered = bootstrap_ddl::filter(&statements, &inventory);
                        if filtered.is_unfiltered() {
                            rendered_sql
                        } else {
                            tracing::debug!(
                                target: TRACE_TARGET,
                                // The namespace the probe actually consulted:
                                // this connection's effective first
                                // search_path schema, NOT a constant. A
                                // schema-scoped connect must show its OWN
                                // schema here — if it ever shows `public`
                                // while the caller pinned another schema, the
                                // filter is answering the wrong question and
                                // the connect is about to lose its isolation.
                                schema = %inventory.schema,
                                skipped = filtered.skipped,
                                total = filtered.total,
                                "#3520: bootstrap DDL trimmed against the catalog; skipped statements take no relation-level lock"
                            );
                            filtered.sql
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            target: TRACE_TARGET,
                            error = %e,
                            "#3520: bootstrap catalog pre-check failed; replaying the full idempotent DDL (pre-#3520 behaviour)"
                        );
                        rendered_sql
                    }
                }
            };
            let mut last_err: Option<sqlx::Error> = None;
            // v1.0.0 #2445 — `0` attempts when the operator hatch authorised a
            // schema-AHEAD database: this binary's bootstrap set must not be
            // replayed over a newer one (see the guard block above).
            let init_attempts = if schema_ahead { 0 } else { 5_u32 };
            for attempt in 0..init_attempts {
                match sqlx::raw_sql(&init_sql).execute(&pool).await {
                    Ok(_) => {
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        let is_concurrent_init = msg.contains("pg_extension_name_index")
                            || msg.contains("tuple concurrently updated")
                            || msg.contains("duplicate key value")
                            || msg.contains("deadlock detected")
                            || msg.contains("concurrent update")
                            || msg.contains("could not serialize access");
                        if !is_concurrent_init || attempt == 4 {
                            last_err = Some(e);
                            break;
                        }
                        let backoff_ms = 50u64 << attempt;
                        tokio::time::sleep(tokio::time::Duration::from_millis(backoff_ms)).await;
                    }
                }
            }
            if let Some(e) = last_err {
                // v1.0.0 #3264 — classify the two pgvector faults from the
                // driver SQLSTATE. This is the AUTHORITATIVE gate for the
                // 42501 privilege shape: the preflight above records
                // `AvailableNeedsSuperuserCreate` and proceeds, so a real
                // refusal lands here with the verdict already corroborating.
                // It also covers the arms where the preflight has no verdict
                // at all (probe failure, or the schema-AHEAD hatch), where the
                // SQLSTATE is the only evidence there is. A `42501` the
                // preflight CONTRADICTS keeps the historical opaque form
                // verbatim rather than a wrong pgvector diagnosis.
                let sqlstate = e.as_database_error().and_then(|db| db.code());
                let detail = classify_init_sql_error(sqlstate.as_deref(), pgvector_preflight)
                    .and_then(|verdict| verdict.classified_detail(&pgvector_database))
                    .unwrap_or_else(|| format!("init schema: {e}"));
                return Err(StoreError::BackendUnavailable {
                    backend: "postgres".to_string(),
                    sqlstate: None,
                    detail,
                });
            }

        // Sanity-check pgvector version. We support 0.7.x–0.8.x; older
        // versions have HNSW behaviour differences we haven't tested
        // against. (#302 item 2.)
        let extver: Option<(String,)> =
            sqlx::query_as("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
                .fetch_optional(&pool)
                .await
                .map_err(|e| StoreError::BackendUnavailable {
                    backend: "postgres".to_string(),
                    sqlstate: None,
                    detail: format!("read pgvector version: {e}"),
                })?;
        if let Some((ver,)) = extver
            && !(ver.starts_with("0.7") || ver.starts_with("0.8"))
        {
            tracing::warn!(
                target: TRACE_TARGET,
                version = %ver,
                "pgvector version outside the tested range 0.7.x–0.8.x; HNSW recall may differ"
            );
        }

        // Sanity-check that the embedding column dimension matches
        // what the caller requested at connect time. A mismatch means
        // an existing schema was created with a different dim (e.g.
        // operator switched from `MiniLmL6V2` to `NomicEmbedV15` but
        // didn't run `ai-memory schema-init --embedding-dim 768`); we
        // log a WARN here so the operator notices before writes start
        // failing on a dim-mismatch insert. (#304 nit; v0.7.0 L3 made
        // the comparand parameterisable.)
        let typmod: Option<(i32,)> = sqlx::query_as(SQL_MEMORIES_EMBEDDING_ATTTYPMOD)
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten();
        let expected_dim = i32::try_from(dim).unwrap_or(384);
        if let Some((typmod,)) = typmod
            && typmod != expected_dim
        {
            tracing::warn!(
                target: TRACE_TARGET,
                dim = typmod,
                expected = expected_dim,
                "memories.embedding column dimension ({typmod}) does not match the requested embedder dim ({expected_dim}); run `ai-memory schema-init --store-url <url> --embedding-dim {expected_dim}` to convert in place"
            );
        }

        // v0.7 J1 — detect Apache AGE so Track J can dispatch
        // knowledge-graph traversals through Cypher when the extension
        // is installed. Falls back to the recursive-CTE path on
        // missing extension OR query error: AGE is opt-in, never a
        // bootstrap blocker. The resolved tag is surfaced on the SAL
        // handle via [`Self::kg_backend`] for J2-J7.
        let kg_backend = detect_kg_backend(&pool).await;
        tracing::info!(
            target: TRACE_TARGET,
            kg_backend = %kg_backend,
            "Postgres KG backend: {}",
            match kg_backend {
                KgBackend::Age => "AGE",
                KgBackend::Cte => "CTE",
            }
        );

        // v1.0.0 #2613 — capability-honesty signal. `Capabilities.kg_backend`
        // reports `Age` when the extension is installed, but `find_paths`
        // resolution is served by the relational recursive-CTE over the
        // durable `memory_links` on BOTH backends (since #2582 — the AGE
        // Cypher traversal is unreachable on the pinned AGE version and never
        // wins the measured crossover). The per-CALL `warn_age_fallback_pair`
        // was removed (it fired on 100% of AGE `find_paths` calls carrying
        // zero information); this one-shot per-boot WARN is its honest
        // replacement, so an AGE deployment can still tell that `find_paths`
        // is CTE-served rather than assuming an AGE graph traversal it does
        // not get. `kg_query` / `kg_timeline` / `lineage` DO use AGE Cypher.
        if matches!(kg_backend, KgBackend::Age) {
            tracing::warn!(
                target: TRACE_TARGET,
                kg_backend = %kg_backend,
                "find_paths on this AGE deployment is served by the relational \
                 recursive-CTE, not an AGE Cypher traversal (#2582/#2613); \
                 kg_query/kg_timeline/lineage still use AGE Cypher"
            );
            // v1.0.0 #3756 — ONE boot WARN when the installed AGE is below the
            // tested floor (or reports a version the comparator cannot read):
            // the graph projection does not persist edge validity there, so
            // kg_timeline omits edges kg_query returns. No boot refusal under
            // the freeze — `ai-memory doctor` is the operator's instrument
            // (it goes RED on the same verdict); a failed probe is a debug
            // line, never a boot blocker.
            match probe_extension_version(&pool, AGE_EXTENSION_NAME).await {
                Ok(Some(extversion)) => {
                    if let Some(msg) = age_version::age_version_boot_warning(&extversion) {
                        tracing::warn!(
                            target: age_version::AGE_VERSION_TRACE_TARGET,
                            age_version = %extversion,
                            "{msg}"
                        );
                    }
                }
                Ok(None) => {}
                Err(e) => tracing::debug!(
                    target: age_version::AGE_VERSION_TRACE_TARGET,
                    error = %e,
                    "AGE version probe failed at connect; the doctor reports the version"
                ),
            }
        }

        // v0.7.0.1 G4 — when AGE is the resolved KG backend, ensure
        // the `memory_graph` projection exists at connect time so
        // every subsequent link write can `MERGE` nodes/edges into it
        // without racing the bootstrap. `create_graph` is idempotent
        // by error message ("graph 'memory_graph' already exists" is
        // not a fatal condition); the production J1 graph-prep
        // scripts ran the same call out-of-band before this change.
        //
        // We acquire a ONE-SHOT connection from the pool, apply the
        // bootstrap, then drop the connection so the SET search_path
        // doesn't bleed into any future connection re-checked out
        // from the pool. (sqlx's pool resets stale connections on
        // checkout but the reset only fires on the NEXT use; until
        // then the pool may hand the connection back without
        // clearing GUC state.)
        let age_graph_name = perf_10730_10732::detect_age_graph_name_pool(&pool).await;
        let age_graph_ready = if matches!(kg_backend, KgBackend::Age) {
            match ensure_memory_graph_for(&pool, &age_graph_name, true).await {
                Ok(present) => present,
                Err(e) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        graph = %age_graph_name,
                        error = %e,
                        "ensure AGE graph projection failed at connect; KG link projection will degrade silently"
                    );
                    false
                }
            }
        } else {
            false
        };

            // Run schema migrations after bootstrap schema is loaded.
            // We hold the bootstrap advisory lock at the outer scope, so
            // call the lock-free body `migrate_locked()` here to avoid a
            // second acquire-from-different-session that would deadlock.
            let pg_pool_observer: std::sync::Arc<
                ai_memory_security::runtime_context::PgPoolObserverFn,
            > = {
                let pool_obs = pool.clone();
                std::sync::Arc::new(move || ai_memory_security::runtime_context::PgPoolSnapshot {
                    total: pool_obs.size(),
                    idle: pool_obs.num_idle(),
                    max_connections: pool_obs.options().get_max_connections(),
                })
            };
            ai_memory_security::runtime_context::RuntimeContext::global()
                .register_pg_pool_observer(&pg_pool_observer);
            let store = Self {
                pool,
                kg_backend,
                record_stop: ai_memory_sal::record_stop::RecordStopFlag::default(),
                // #3276 — seed the re-check clock to "now": the
                // `seed_record_stop` call below establishes a fresh
                // durable read at connect, so the first write need not
                // immediately re-read; the next re-check fires one TTL later.
                record_stop_refreshed_ms: std::sync::Arc::new(
                    std::sync::atomic::AtomicU64::new(record_stop_refresh_now_ms()),
                ),
                // STD2-P1-1 (#10830) — `observed == 0` reaching here is a
                // genuinely fresh DB (zeroed populated DBs were already refused
                // above) whose bootstrap DDL just ran and is about to enter
                // `migrate_locked`. Seed at `observed.max(1)` during the
                // migration ladder so internal migration writes pass
                // `gate_schema_live()`, then refresh from live `schema_version`
                // immediately after `migrate_locked` finishes.
                schema_observed: schema_live_5035::seed(if schema_ahead {
                    observed
                } else {
                    observed.max(1)
                }),
                embed_skip_amort: std::sync::Arc::new(
                    ai_memory_sal::sal_embed::EmbedSkipAmortisation::new(),
                ),
                age_session_ready: true,
                age_graph_ensured: std::sync::Arc::new(
                    std::sync::atomic::AtomicBool::new(age_graph_ready),
                ),
                age_graph_name,
                write_durability_cache: std::sync::Arc::new(tokio::sync::OnceCell::new()),
                _pg_pool_observer: Some(pg_pool_observer),
                row_attest_runtime: std::sync::Arc::new(std::sync::RwLock::new(None)),
            };
            // v1.0.0 #2445 — the ladder is skipped under the operator hatch for
            // the same reason the bootstrap is: the database is AHEAD, so there
            // is nothing to migrate and everything to preserve.
            if !schema_ahead {
                // v1.0.0 #2614 — the BOOT path. `connect_*` calls the lock-free
                // body directly (it already holds the bootstrap advisory lock,
                // so re-acquiring from another session would deadlock), which
                // is exactly why the contention retry has to live in a wrapper
                // BOTH call sites share: a retry that only wrapped
                // `Self::migrate` would cover the `ai-memory migrate` CLI and
                // miss the daemon boot this issue is about.
                store.migrate_locked_with_contention_retry().await?;
                // STD2-P1-1 (#10830) — refresh `schema_observed` from the live
                // post-migration `schema_version` table under the bootstrap lock.
                store.refresh_schema_observed().await;
                // #10830 (`STD5-P1-1`) — enforce core relation presence on PG
                // when `AI_MEMORY_MIGRATION_REQUIRE_CORE_TABLES=1` (`asi-hard`).
                store.enforce_core_tables_if_required().await?;
                // NHI-P0-2 (#10830) — idempotently ensure `revoked_at` and
                // `compromised_from` columns exist on `agent_pubkey_history` at
                // connect time under the bootstrap advisory lock so runtime
                // request transactions never execute DDL / ACCESS EXCLUSIVE locks.
                store.ensure_pubkey_history_revocation_columns().await?;
                // #9176 F6: the boot twin of the bind in `migrate`, under the
                // bootstrap advisory lock, so a daemon opening a restored
                // database re-mints its epoch (both call sites, per #2614).
                store.bind_sync_seq_node_identity().await?;
                // v1.0.0 (#3172) — SCHEMA-masks-DATA-LOSS gate for append-only
                // bootstrap relations (`agent_lineage`). Postgres re-creates a
                // DROPPED bootstrap relation EMPTY via `INIT_SCHEMA`'s CREATE
                // TABLE IF NOT EXISTS on every connect, exactly as sqlite's
                // SCHEMA replay does, so the same fail-closed high-water gate
                // must run here. Sited AFTER the ladder and under the bootstrap
                // advisory lock (concurrent daemons cannot race the mark); a
                // regression refuses the connect (fail closed) unless the
                // operator override acknowledges it.
                store.enforce_lineage_watermarks().await?;
                store.warn_corrupt_governance_standards_at_boot().await; // #4285
                // v1.0.0 #2578 — self-heal the v88 composite ordering
                // indexes on EVERY connect, not only inside the v88 arm.
                // The arm is FAIL-OPEN (an index is derived, disposable
                // data — refusing the fleet's boot over one would trade
                // availability for zero integrity) and it stamps
                // regardless, so it never re-runs. Without this call a node
                // whose build lost a race would stay silently un-indexed
                // FOREVER with no boot signal. Costs three catalog probes
                // and returns once all three are valid, which is every boot
                // after the first. Runs under the bootstrap advisory lock,
                // so concurrent daemons cannot race the same build.
                let _ = store.ensure_list_order_indexes().await;
            }
            // #10830 (`STD5-P1-1`) — open-time rollback-evidence check on PG
            // (`AI_MEMORY_REQUIRE_ROLLBACK_CHECK=1`, parity with SQLite). Runs
            // unconditionally outside `if !schema_ahead` so schema-ahead opens
            // cannot bypass rollback-evidence checks.
            store.enforce_rollback_check_at_open().await?;
            // #1955 R45 — derive the persisted record-stop state from the
            // audit chain so a stop set before this connect is honored.
            store.seed_record_stop().await;
            // #4199 A1 — attest any forensic-sink outage the boot path deferred.
            store.attest_deferred_forensic_outages().await;

            Ok(store)
        }
        .await;

        // Always release the bootstrap advisory lock and close the standalone
        // timeout-relaxed connection, even on the error path (#3074).
        release_migration_advisory_lock(bootstrap_lock_conn).await;

        bootstrap_result
    }

    /// Issue #877 / #9933: connect with a requested embedding dim and
    /// reconcile the live `memories.embedding` (+ archive) column with it
    /// WITHOUT ever NULLing a stored vector.
    ///
    /// This is the daemon-bootstrap entry point. #877 added it because a
    /// column created at one dim (e.g. `DEFAULT_EMBEDDING_DIM` = 384) and an
    /// embedder at another (768) rejected every write at pgvector. #9933:
    /// the #877 fix converted a POPULATED column too, NULLing every stored
    /// embedding whenever the requested dim (often only a tier preset or the
    /// compiled default) disagreed with the live column.
    ///
    /// Behaviour (the table is [`decide_auto_migrate`], unit-tested there):
    /// - Connect + bootstrap exactly like [`Self::connect_with_dim_and_timeout`].
    /// - The live column already has `intent.dim()`: Ok.
    /// - Mismatch and `embedder_available` is `false` (keyword tier /
    ///   egress-denied / the embedder failed to construct): nothing changes,
    ///   a WARN names both dims (#2567). Recall skips cross-dim vectors
    ///   (#2167 `embedding_space` predicate + #114 dim-match) and
    ///   no-embedder writes bind `embedding = NULL`.
    /// - Mismatch on a column with no stored embeddings: converted in place
    ///   (#877; nothing is lost). The conversion runs WITHOUT the force flag,
    ///   so a vector written after the count makes it refuse instead.
    /// - Mismatch on a populated column with an embedder: the boot REFUSES
    ///   with [`EmbeddingDimMismatch`] (`StoreError::InvalidInput`), naming
    ///   the live dim, the requested dim and its source, the number of
    ///   embeddings at risk and the explicit opt-in
    ///   (`ai-memory schema-init --embedding-dim <N> --force-reembed`).
    ///   Booting an embedder whose dim the column cannot hold would fail every
    ///   write, so a refusal is the only state that loses nothing.
    ///
    /// `embedder_available` MUST be the caller's TRUTHFUL runtime
    /// embedder-constructibility signal (in `serve` it is
    /// `build_embedder(...).is_some()`), NOT a config-derived proxy (#2567).
    ///
    /// # Errors
    ///
    /// Same as [`Self::connect_with_dim_and_timeout`]; the
    /// [`EmbeddingDimMismatch`] refusal above; any error from reading the
    /// column dim, counting the stored embeddings or the empty-column
    /// conversion.
    pub async fn connect_with_dim_and_timeout_auto_migrate(
        url: &str,
        intent: EmbeddingDimIntent,
        statement_timeout_secs: u64,
        pool_config: PoolConfig,
        embedder_available: bool,
    ) -> StoreResult<Self> {
        let store = Self::connect_with_dim_and_timeout(
            url,
            intent.dim(),
            statement_timeout_secs,
            pool_config,
        )
        .await?;

        let current = store.current_embedding_dim().await?;
        let at_risk = if intent.matches_live(current) {
            0
        } else {
            store.count_embeddings_at_risk().await?
        };
        let requested = intent.dim();
        match decide_auto_migrate(current, intent, at_risk, embedder_available) {
            AutoMigrateDecision::Keep => Ok(store),
            AutoMigrateDecision::PreserveNoEmbedder => {
                // #2567 (5-agent vote 4d3ea1c5) — DEGRADE, never destroy.
                tracing::warn!(
                    target: TRACE_TARGET,
                    current = ?current,
                    target = requested,
                    "issue #2567: stored memories.embedding column dim ({current:?}) disagrees \
                     with the requested dim ({requested}) but NO embedder is constructible \
                     (keyword tier / inference-egress denied / embedder build failed). \
                     PRESERVING stored embeddings — the destructive auto-migrate is SKIPPED \
                     because NULLing vectors that cannot be regenerated is unrecoverable data \
                     loss. Semantic recall will skip cross-space vectors (degrading to keyword) \
                     until an embedder whose dimension matches the column is configured."
                );
                Ok(store)
            }
            AutoMigrateDecision::ConvertEmpty => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    current = ?current,
                    target = requested,
                    "issue #877 auto-migrate: memories.embedding column dim ({current:?}) \
                     disagrees with the requested dim ({requested}) and holds no embeddings; \
                     converting the empty column in place."
                );
                // #9933 / #9952 — no order: boot never holds an argv
                // `ForceReembedOrder`, and the conversion re-counts under its
                // table lock, so a row embedded in between makes it refuse
                // rather than NULL it.
                store.migrate_embedding_dim_for(intent, None).await?;
                Ok(store)
            }
            AutoMigrateDecision::Refuse(mismatch) => Err(mismatch.into()),
        }
    }

    /// Knowledge-graph backend resolved at [`Self::connect`] time.
    ///
    /// v0.7 J1 substrate. J2-J7 dispatch on this value so the same
    /// `memory_kg_*` MCP wire shape can route to either Cypher (when
    /// AGE is installed) or the recursive-CTE fallback. The resolution
    /// is sticky for the life of the pool — adapters do not re-probe
    /// per call.
    #[must_use]
    pub fn kg_backend(&self) -> KgBackend {
        self.kg_backend
    }

    /// Borrow the underlying sqlx connection pool.
    ///
    /// v0.7.0 Track D #933 — adapters layered on top of the
    /// `PostgresStore` (notably the federation push DLQ sink in
    /// `src/federation/push_dlq.rs::PostgresDlqSink`) need pool access
    /// to issue raw SQL against tables that aren't yet first-class on
    /// the `MemoryStore` trait surface. Keep this accessor narrow —
    /// new behaviour should land as trait methods so the sqlite path
    /// gets parity automatically.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}
