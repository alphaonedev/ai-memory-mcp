// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Native Rust `PgTestPool` harness (#10749 Phase 2.3).
//!
//! Replaces per-binary `CREATE DATABASE` + full v109 migration replay +
//! `DROP DATABASE` overhead with a pre-bootstrapped fixed pool of `N`
//! pre-migrated slot databases (`<prefix>_slot_0 .. <prefix>_slot_{N-1}`)
//! created once per CI job by `scripts/ci/pg_pool_bootstrap.py`.
//!
//! ## Modes
//!
//! 1. **Pooled slot mode (`live_pg()` when `AI_MEMORY_PG_POOL_PREFIX` +
//!    nextest slot env are set):**
//!    - Maps `slot = group_slot % N` (preferring `NEXTEST_TEST_GROUP_SLOT`
//!      when nextest schedules inside `[test-groups] pg-pool = { max-threads = N }`,
//!      falling back to `NEXTEST_TEST_GLOBAL_SLOT % N`) to `<prefix>_slot_<slot>`.
//!    - Runs a fast single-transaction `TRUNCATE TABLE ... RESTART IDENTITY
//!      CASCADE` across all `public` application tables (preserving
//!      `schema_version` and resetting `sync_seq_counter` row 1 +
//!      `memories_sync_seq_pending`) plus all `memory_graph` Apache AGE
//!      vertex/edge tables (~8-15 ms on a live pool connection).
//! 2. **DDL-isolated mode (`live_pg_ddl_isolated()`):**
//!    - Mints a dedicated on-demand database `CREATE DATABASE ... TEMPLATE
//!      <AI_MEMORY_PG_POOL_TEMPLATE>` (or a fresh database with `age`+`vector`
//!      extensions in local fallback mode) for the ~40 DDL/downgrade/backup
//!      tests that mutate schema or cluster state.
//!    - Automatically issues `DROP DATABASE IF EXISTS ... WITH (FORCE)` on
//!      `Drop` (never panicking during unwind, per `OWNERSHIP-25`).
//! 3. **Fallback compatibility mode (`AI_MEMORY_PG_POOL_PREFIX` unset):**
//!    - `live_pg()` connects directly to `AI_MEMORY_TEST_POSTGRES_URL` with
//!      100% compatibility for ordinary single-DB local developer runs.
//!    - Returns `None` whenever `AI_MEMORY_TEST_POSTGRES_URL` is unset.

#![allow(dead_code)]

use std::fmt;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use sqlx::Connection as _;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

/// Base test PostgreSQL connection URL (credentials never logged).
pub const ENV_POSTGRES_URL: &str = "AI_MEMORY_TEST_POSTGRES_URL";
/// Sibling Apache AGE test URL.
pub const ENV_AGE_URL: &str = "AI_MEMORY_TEST_AGE_URL";
/// Pool prefix exported by `scripts/ci/pg_pool_bootstrap.py` (e.g. `ai_memory` or `ai_memory_p_<run_id>`).
pub const ENV_POOL_PREFIX: &str = "AI_MEMORY_PG_POOL_PREFIX";
/// Pool slot cardinality `N` exported by `scripts/ci/pg_pool_bootstrap.py`.
pub const ENV_POOL_SLOTS: &str = "AI_MEMORY_PG_POOL_SLOTS";
/// Pre-migrated template database name (`ai_memory_tpl_<run_id>`).
pub const ENV_POOL_TEMPLATE: &str = "AI_MEMORY_PG_POOL_TEMPLATE";
/// Run identifier exported by `scripts/ci/pg_pool_bootstrap.py`.
pub const ENV_POOL_RUN_ID: &str = "AI_MEMORY_PG_POOL_RUN_ID";
/// Optional marker set by a slot wrapper when the slot DB was already reset prior to exec.
pub const ENV_POOL_PRE_RESET: &str = "AI_MEMORY_PG_POOL_PRE_RESET";
/// Nextest per-test-group exclusive slot index (`0..max-threads-1` for `pg-pool`).
pub const ENV_NEXTEST_GROUP_SLOT: &str = "NEXTEST_TEST_GROUP_SLOT";
/// Nextest global slot index (`0..test-threads-1`).
pub const ENV_NEXTEST_GLOBAL_SLOT: &str = "NEXTEST_TEST_GLOBAL_SLOT";

/// Default slot count when `AI_MEMORY_PG_POOL_SLOTS` is omitted.
pub const DEFAULT_POOL_SLOTS: usize = 10;
/// Hard ceiling on configured pool slots.
pub const MAX_POOL_SLOTS: usize = 64;
/// PostgreSQL `NAMEDATALEN - 1` identifier byte bound.
pub const IDENT_MAX_BYTES: usize = 63;

/// Operator live database name — refused unconditionally.
const OPERATOR_DATABASE: &str = "ai_memory";
/// Shared live test-fleet store name — refused unconditionally on every port.
const SHARED_LIVE_STORE_DATABASE: &str = concat!("ai_memory_", "test");
/// Required prefix for every managed test/slot/template database.
const LANE_DATABASE_PREFIX: &str = "ai_memory_";
/// Segment separating pool prefix and slot number.
const SLOT_SEGMENT: &str = "_slot_";
/// Segment separating pool prefix and on-demand DDL clone suffix.
const DDL_SEGMENT: &str = "_ddl_";
/// Default prefix used for local on-demand DDL clones when pool prefix is unset.
const LOCAL_DDL_PREFIX: &str = "ai_memory_local";

/// Default per-slot `sqlx::PgPool` connection cap for test processes.
const DEFAULT_POOL_MAX_CONNECTIONS: u32 = 8;
/// Bounded timeout for connect, reset, create, and drop operations.
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Retry count for `CREATE DATABASE ... TEMPLATE` on transient `55006`.
const CLONE_RETRY_ATTEMPTS: u32 = 4;
/// Base backoff between template-clone retries.
const CLONE_RETRY_BASE_DELAY: Duration = Duration::from_millis(250);
/// Retry count for `DROP DATABASE ... WITH (FORCE)` cleanup.
const DROP_RETRY_ATTEMPTS: u32 = 3;
/// Pause between drop retries.
const DROP_RETRY_DELAY: Duration = Duration::from_millis(200);
/// PostgreSQL SQLSTATE `object_in_use`.
const SQLSTATE_OBJECT_IN_USE: &str = "55006";
/// Timestamp digits in on-demand DDL clone names (`10` digits until year 2286).
const DDL_TS_DIGITS: usize = 10;
/// Lowercase hex chars in on-demand DDL clone names.
const DDL_HEX_LEN: usize = 8;

/// Single-transaction fast slot reset SQL.
///
/// Dynamically truncates every table in `public` (except `schema_version` and
/// `sync_seq_counter`) AND every table in `memory_graph` (Apache AGE vertex
/// and edge label tables) with `RESTART IDENTITY CASCADE`, resets
/// `sync_seq_counter` row 1 (`head = 0`, fresh epoch, `node_identity = NULL`),
/// resets the `memories_sync_seq_pending` sequence if present, and drops any
/// leftover `test_*` schemas created by prior tests.
pub const FAST_SLOT_RESET_SQL: &str = r#"
DO $$
DECLARE
    tbl_list TEXT;
    sch TEXT;
BEGIN
    SELECT string_agg(format('%I.%I', schemaname, tablename), ', ')
      INTO tbl_list
      FROM pg_tables
     WHERE (schemaname = 'public' AND tablename NOT IN ('schema_version', 'sync_seq_counter'))
        OR schemaname = 'memory_graph';
    IF tbl_list IS NOT NULL THEN
        EXECUTE 'TRUNCATE TABLE ' || tbl_list || ' RESTART IDENTITY CASCADE';
    END IF;
    IF to_regclass('public.sync_seq_counter') IS NOT NULL THEN
        INSERT INTO public.sync_seq_counter (id, head, epoch, node_identity)
        VALUES (1, 0, replace(gen_random_uuid()::text, '-', ''), NULL)
        ON CONFLICT (id) DO UPDATE
            SET head = 0,
                epoch = EXCLUDED.epoch,
                node_identity = NULL;
    END IF;
    IF to_regclass('public.memories_sync_seq_pending') IS NOT NULL THEN
        PERFORM setval('public.memories_sync_seq_pending', 1, false);
    END IF;
    FOR sch IN
        SELECT nspname FROM pg_namespace WHERE nspname LIKE 'test\_%' ESCAPE '\'
    LOOP
        EXECUTE format('DROP SCHEMA IF EXISTS %I CASCADE', sch);
    END LOOP;
END $$;
"#;

/// Typed errors returned by [`PgTestPool`] operations.
///
/// Every variant carries redacted text only — credentials from PostgreSQL URLs
/// are stripped before formatting.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PgPoolError {
    /// Invalid or refused configuration / environment value.
    InvalidConfig(String),
    /// Refused database identifier (e.g. operator DB, shared live store, or invalid syntax).
    UnsafeDatabaseName(String),
    /// Connection to PostgreSQL failed or timed out.
    ConnectFailed(String),
    /// Fast `TRUNCATE + AGE` reset failed on the acquired slot database.
    ResetFailed(String),
    /// On-demand `CREATE DATABASE ... TEMPLATE` failed.
    CloneFailed(String),
    /// On-demand `DROP DATABASE ... WITH (FORCE)` failed.
    DropFailed(String),
}

impl fmt::Display for PgPoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "pg test pool invalid config: {msg}"),
            Self::UnsafeDatabaseName(msg) => write!(f, "pg test pool unsafe database name: {msg}"),
            Self::ConnectFailed(msg) => write!(f, "pg test pool connect failed: {msg}"),
            Self::ResetFailed(msg) => write!(f, "pg test pool slot reset failed: {msg}"),
            Self::CloneFailed(msg) => write!(f, "pg test pool ddl clone failed: {msg}"),
            Self::DropFailed(msg) => write!(f, "pg test pool ddl drop failed: {msg}"),
        }
    }
}

impl std::error::Error for PgPoolError {}

/// Explicit isolation mode of an acquired [`PgTestSlot`] (CBC-02: enum, never bare bool).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PgSlotMode {
    /// Exclusive pre-migrated slot database reset via fast `TRUNCATE + AGE`.
    PooledSlot { slot: usize, database: String },
    /// On-demand isolated clone created from template (or fresh DB) and dropped on `Drop`.
    DdlIsolated {
        database: String,
        template: Option<String>,
    },
    /// Local developer fallback directly on `AI_MEMORY_TEST_POSTGRES_URL`.
    FallbackDirect { database: String },
}

/// Validated `PgTestPool` configuration parsed from environment variables (CBC-03).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgPoolConfig {
    base_url: String,
    prefix: String,
    slots: usize,
    template: Option<String>,
    nextest_slot: usize,
    pre_reset: bool,
}

impl PgPoolConfig {
    /// Parse and validate pool configuration from explicit inputs (pure, unit-testable).
    ///
    /// Returns `Ok(None)` when `base_url` is absent OR `prefix` is absent OR
    /// neither nextest slot variable is set (preserving 100% fallback
    /// compatibility for single-DB local developer runs).
    ///
    /// Returns `Err` fail-closed when `prefix` IS set alongside a nextest slot
    /// but any value is malformed or unsafe.
    ///
    /// # Errors
    ///
    /// Returns [`PgPoolError::InvalidConfig`] or [`PgPoolError::UnsafeDatabaseName`]
    /// when pool variables are present but invalid.
    pub fn parse(
        base_url: Option<&str>,
        prefix: Option<&str>,
        slots_raw: Option<&str>,
        template: Option<&str>,
        group_slot_raw: Option<&str>,
        global_slot_raw: Option<&str>,
        pre_reset_raw: Option<&str>,
    ) -> Result<Option<Self>, PgPoolError> {
        let Some(base_url) = base_url.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let Some(prefix) = prefix.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        // Prefer `NEXTEST_TEST_GROUP_SLOT` (guaranteed unique within `pg-pool`)
        // over `NEXTEST_TEST_GLOBAL_SLOT` (which can wrap when `test-threads > N`).
        let slot_source = group_slot_raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| global_slot_raw.map(str::trim).filter(|s| !s.is_empty()));
        let Some(slot_raw) = slot_source else {
            return Ok(None);
        };

        validate_prefix(prefix)?;
        let slots = parse_slots(slots_raw)?;
        let nextest_slot = slot_raw.parse::<usize>().map_err(|_| {
            PgPoolError::InvalidConfig(format!("invalid nextest slot value {slot_raw:?}"))
        })?;

        let validated_template = match template.map(str::trim).filter(|s| !s.is_empty()) {
            Some(tpl) => {
                validate_template_db_name(tpl)?;
                Some(tpl.to_string())
            }
            None => None,
        };

        // Pre-validate that slot 0 and slot N-1 produce safe managed DB names.
        let port = port_of(base_url);
        let _ = slot_db_name(prefix, 0, port)?;
        let _ = slot_db_name(prefix, slots - 1, port)?;

        let pre_reset = matches!(pre_reset_raw.map(str::trim), Some("1" | "true"));
        Ok(Some(Self {
            base_url: base_url.to_string(),
            prefix: prefix.to_string(),
            slots,
            template: validated_template,
            nextest_slot,
            pre_reset,
        }))
    }

    /// Read and validate pool configuration from the process environment.
    ///
    /// # Errors
    ///
    /// Returns [`PgPoolError`] if pool env vars are set to invalid or unsafe values.
    pub fn from_env() -> Result<Option<Self>, PgPoolError> {
        let base_url = std::env::var(ENV_POSTGRES_URL).ok();
        let prefix = std::env::var(ENV_POOL_PREFIX).ok();
        let slots_raw = std::env::var(ENV_POOL_SLOTS).ok();
        let template = std::env::var(ENV_POOL_TEMPLATE).ok();
        let group_slot = std::env::var(ENV_NEXTEST_GROUP_SLOT).ok();
        let global_slot = std::env::var(ENV_NEXTEST_GLOBAL_SLOT).ok();
        let pre_reset = std::env::var(ENV_POOL_PRE_RESET).ok();
        Self::parse(
            base_url.as_deref(),
            prefix.as_deref(),
            slots_raw.as_deref(),
            template.as_deref(),
            group_slot.as_deref(),
            global_slot.as_deref(),
            pre_reset.as_deref(),
        )
    }

    /// Pool prefix (e.g. `ai_memory` or `ai_memory_p_<run_id>`).
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Number of pre-cloned slots `N`.
    #[must_use]
    pub fn slots(&self) -> usize {
        self.slots
    }

    /// Pre-migrated template database name, if configured.
    #[must_use]
    pub fn template(&self) -> Option<&str> {
        self.template.as_deref()
    }

    /// Selected slot index `nextest_slot % slots`.
    #[must_use]
    pub fn selected_slot(&self) -> usize {
        select_slot(self.nextest_slot, self.slots)
    }

    /// Target slot database name `<prefix>_slot_<slot>`.
    ///
    /// # Errors
    ///
    /// Returns [`PgPoolError::UnsafeDatabaseName`] if the name violates identifier bounds.
    pub fn slot_database_name(&self) -> Result<String, PgPoolError> {
        slot_db_name(&self.prefix, self.selected_slot(), port_of(&self.base_url))
    }

    /// Target slot connection URL (query string preserved).
    ///
    /// # Errors
    ///
    /// Returns [`PgPoolError`] if the base URL lacks a database segment or the name is unsafe.
    pub fn slot_url(&self) -> Result<String, PgPoolError> {
        let db = self.slot_database_name()?;
        with_database(&self.base_url, &db)
    }
}

/// Native Rust coordinator for pooled slot acquisition and on-demand DDL clones.
#[derive(Debug, Clone)]
pub struct PgTestPool {
    config: PgPoolConfig,
}

impl PgTestPool {
    /// Build a [`PgTestPool`] from a validated [`PgPoolConfig`].
    #[must_use]
    pub fn new(config: PgPoolConfig) -> Self {
        Self { config }
    }

    /// Build a [`PgTestPool`] from environment variables, returning `Ok(None)`
    /// when pool mode is not active (fallback to single-DB local runs).
    ///
    /// # Errors
    ///
    /// Returns [`PgPoolError`] if pool env vars are set but malformed.
    pub fn from_env() -> Result<Option<Self>, PgPoolError> {
        Ok(PgPoolConfig::from_env()?.map(Self::new))
    }

    /// Underlying validated configuration.
    #[must_use]
    pub fn config(&self) -> &PgPoolConfig {
        &self.config
    }

    /// Acquire the exclusive slot assigned to this nextest process and run the
    /// fast `TRUNCATE + AGE` reset before returning the connected [`PgTestSlot`].
    ///
    /// # Errors
    ///
    /// Returns [`PgPoolError`] on URL/name validation, connection, or reset failure.
    pub async fn acquire_slot(&self) -> Result<PgTestSlot, PgPoolError> {
        let slot = self.config.selected_slot();
        let database = self.config.slot_database_name()?;
        let url = with_database(&self.config.base_url, &database)?;
        let pool = connect_pool(&url, DEFAULT_POOL_MAX_CONNECTIONS).await?;
        let reset_duration = if self.config.pre_reset {
            Duration::ZERO
        } else {
            reset_slot_database(&pool).await?
        };
        Ok(PgTestSlot {
            pool: Some(pool),
            url,
            admin_url: None,
            database: database.clone(),
            mode: PgSlotMode::PooledSlot { slot, database },
            reset_duration,
            cleanup_on_drop: false,
        })
    }

    /// Acquire a fresh on-demand database cloned from `AI_MEMORY_PG_POOL_TEMPLATE`
    /// for DDL/downgrade/backup tests that mutate schema or cluster state.
    /// The database is automatically dropped with `WITH (FORCE)` on `Drop`.
    ///
    /// # Errors
    ///
    /// Returns [`PgPoolError`] if template cloning or connecting fails.
    pub async fn acquire_ddl_isolated(&self) -> Result<PgTestSlot, PgPoolError> {
        acquire_ddl_isolated_from(
            &self.config.base_url,
            &self.config.prefix,
            self.config.template.as_deref(),
        )
        .await
    }
}

/// Owned handle to a test PostgreSQL slot or on-demand DDL-isolated database.
///
/// For [`PgSlotMode::DdlIsolated`], dropping this handle automatically closes
/// the pool and executes `DROP DATABASE IF EXISTS ... WITH (FORCE)` (never
/// panicking during unwind).
#[must_use = "dropping PgTestSlot releases the pool (and drops any DDL-isolated database)"]
pub struct PgTestSlot {
    pool: Option<PgPool>,
    url: String,
    admin_url: Option<String>,
    database: String,
    mode: PgSlotMode,
    reset_duration: Duration,
    cleanup_on_drop: bool,
}

impl fmt::Debug for PgTestSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgTestSlot")
            .field("database", &self.database)
            .field("url", &redact_url(&self.url))
            .field("mode", &self.mode)
            .field("reset_duration", &self.reset_duration)
            .field("cleanup_on_drop", &self.cleanup_on_drop)
            .finish()
    }
}

impl PgTestSlot {
    /// Connected `sqlx::PgPool` pointing at this test's exclusive database.
    ///
    /// # Panics
    ///
    /// Never panics while the slot is live (only consumed internally by `Drop` / [`Self::close`]).
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        self.pool
            .as_ref()
            .expect("PgTestSlot pool is live until close/drop")
    }

    /// Connection URL for this test's database (pass directly to `PostgresStore::connect`).
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Name of the PostgreSQL database backing this slot.
    #[must_use]
    pub fn database_name(&self) -> &str {
        &self.database
    }

    /// Isolation mode used for this slot.
    #[must_use]
    pub fn mode(&self) -> &PgSlotMode {
        &self.mode
    }

    /// Slot index when running in [`PgSlotMode::PooledSlot`].
    #[must_use]
    pub fn slot_index(&self) -> Option<usize> {
        match &self.mode {
            PgSlotMode::PooledSlot { slot, .. } => Some(*slot),
            PgSlotMode::DdlIsolated { .. } | PgSlotMode::FallbackDirect { .. } => None,
        }
    }

    /// Measured duration of the fast `TRUNCATE + AGE` reset (or `Duration::ZERO` for DDL clones / fallback).
    #[must_use]
    pub fn reset_duration(&self) -> Duration {
        self.reset_duration
    }

    /// Re-run the fast `TRUNCATE + AGE` reset on this slot and return its elapsed time.
    ///
    /// # Errors
    ///
    /// Returns [`PgPoolError::ResetFailed`] if the reset SQL fails.
    pub async fn reset(&mut self) -> Result<Duration, PgPoolError> {
        let elapsed = reset_slot_database(self.pool()).await?;
        self.reset_duration = elapsed;
        Ok(elapsed)
    }

    /// Close the pool cleanly and, for [`PgSlotMode::DdlIsolated`], drop the
    /// isolated database asynchronously on the caller's runtime.
    ///
    /// # Errors
    ///
    /// Returns [`PgPoolError::DropFailed`] if dropping the DDL-isolated DB fails.
    pub async fn close(mut self) -> Result<(), PgPoolError> {
        if let Some(pool) = self.pool.take() {
            pool.close().await;
        }
        if self.cleanup_on_drop {
            self.cleanup_on_drop = false;
            if let Some(admin_url) = self.admin_url.take() {
                drop_database_force_async(&admin_url, &self.database).await?;
            }
        }
        Ok(())
    }
}

impl Drop for PgTestSlot {
    fn drop(&mut self) {
        if !self.cleanup_on_drop {
            return;
        }
        self.cleanup_on_drop = false;
        // Drop the pool handle before issuing DROP DATABASE so local sessions close promptly.
        drop(self.pool.take());
        let Some(admin_url) = self.admin_url.take() else {
            return;
        };
        let db = self.database.clone();
        // OWNERSHIP-25: Drop must NEVER panic (a panic during unwind aborts the process).
        let log_db = db.clone();
        let spawned = std::thread::Builder::new()
            .name("pg-test-pool-drop".to_string())
            .spawn(move || drop_database_force_blocking(&admin_url, &db));
        match spawned {
            Ok(handle) => {
                if handle.join().is_err() {
                    eprintln!("WARN: PgTestSlot drop thread panicked for {log_db}");
                }
            }
            Err(err) => {
                eprintln!(
                    "WARN: PgTestSlot could not spawn drop thread for {log_db}: {err}; \
                     teardown will reclaim it"
                );
            }
        }
    }
}

/// Acquire a live PostgreSQL test database using [`PgTestPool`] when configured,
/// or fall back cleanly to `AI_MEMORY_TEST_POSTGRES_URL` when pool env vars are unset.
///
/// Returns `None` when `AI_MEMORY_TEST_POSTGRES_URL` is unset (preserving
/// standard skip semantics on SQLite-only runs).
///
/// # Panics
///
/// Panics with a redacted diagnostic if `AI_MEMORY_TEST_POSTGRES_URL` is set
/// and pool configuration, connection, or fast slot reset fails.
pub async fn live_pg() -> Option<PgTestSlot> {
    let base_url = std::env::var(ENV_POSTGRES_URL)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())?;

    match PgTestPool::from_env() {
        Ok(Some(pool)) => Some(
            pool.acquire_slot()
                .await
                .unwrap_or_else(|e| panic!("live_pg pooled slot acquisition failed: {e}")),
        ),
        Ok(None) => {
            let db = database_name(&base_url).to_string();
            let pool = connect_pool(&base_url, DEFAULT_POOL_MAX_CONNECTIONS)
                .await
                .unwrap_or_else(|e| panic!("live_pg fallback connect failed: {e}"));
            Some(PgTestSlot {
                pool: Some(pool),
                url: base_url,
                admin_url: None,
                database: db.clone(),
                mode: PgSlotMode::FallbackDirect { database: db },
                reset_duration: Duration::ZERO,
                cleanup_on_drop: false,
            })
        }
        Err(e) => panic!("live_pg invalid pool configuration: {e}"),
    }
}

/// Acquire an on-demand DDL-isolated PostgreSQL database (`CREATE DATABASE ...
/// TEMPLATE <AI_MEMORY_PG_POOL_TEMPLATE>`, dropped with `WITH (FORCE)` on `Drop`)
/// for schema-mutating, downgrade, or backup/restore tests.
///
/// Falls back cleanly to creating a fresh database with `age` + `vector`
/// extensions when `AI_MEMORY_PG_POOL_TEMPLATE` is unset (local developer runs).
/// Returns `None` when `AI_MEMORY_TEST_POSTGRES_URL` is unset.
///
/// # Panics
///
/// Panics with a redacted diagnostic if `AI_MEMORY_TEST_POSTGRES_URL` is set
/// and database creation or connection fails.
pub async fn live_pg_ddl_isolated() -> Option<PgTestSlot> {
    let base_url = std::env::var(ENV_POSTGRES_URL)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())?;

    let prefix = std::env::var(ENV_POOL_PREFIX)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| LOCAL_DDL_PREFIX.to_string());
    let template = std::env::var(ENV_POOL_TEMPLATE)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());

    let slot = acquire_ddl_isolated_from(&base_url, &prefix, template.as_deref())
        .await
        .unwrap_or_else(|e| panic!("live_pg_ddl_isolated failed: {e}"));
    Some(slot)
}

/// Process-local cache so repeated `common::postgres_url()` calls inside one
/// nextest test process resolve and reset the slot DB at most once.
static PROCESS_SLOT_URL: OnceLock<Option<String>> = OnceLock::new();

/// Synchronous slot URL resolver for `tests/common/mod.rs::postgres_url()`.
///
/// When `AI_MEMORY_PG_POOL_PREFIX` + nextest slot env + `AI_MEMORY_TEST_POSTGRES_URL`
/// are set, maps `slot -> <prefix>_slot_<slot>`, runs [`reset_slot_database`]
/// once per OS process (skipped if `AI_MEMORY_PG_POOL_PRE_RESET=1` already reset
/// the slot prior to exec), and returns `Some(slot_url)`.
///
/// Returns `None` when pool mode is inactive so callers fall straight back to
/// `pg_isolate::isolated_url()` / raw `AI_MEMORY_TEST_POSTGRES_URL`.
#[must_use]
pub fn resolve_slot_url() -> Option<String> {
    PROCESS_SLOT_URL
        .get_or_init(|| {
            let config = match PgPoolConfig::from_env() {
                Ok(Some(cfg)) => cfg,
                Ok(None) => return None,
                Err(e) => panic!("PgTestPool::resolve_slot_url invalid config: {e}"),
            };
            let slot_url = config
                .slot_url()
                .unwrap_or_else(|e| panic!("PgTestPool::resolve_slot_url failed: {e}"));
            if !config.pre_reset {
                let reset_url = slot_url.clone();
                let handle = std::thread::Builder::new()
                    .name("pg-test-pool-reset".to_string())
                    .spawn(move || reset_slot_blocking(&reset_url))
                    .unwrap_or_else(|e| {
                        panic!("PgTestPool::resolve_slot_url could not spawn reset thread: {e}")
                    });
                match handle.join() {
                    Ok(Ok(_elapsed)) => {}
                    Ok(Err(e)) => panic!("PgTestPool::resolve_slot_url reset failed: {e}"),
                    Err(_) => panic!("PgTestPool::resolve_slot_url reset thread panicked"),
                }
            }
            Some(slot_url)
        })
        .clone()
}

/// Execute [`FAST_SLOT_RESET_SQL`] against `pool` and return the measured duration.
///
/// # Errors
///
/// Returns [`PgPoolError::ResetFailed`] if executing the reset SQL fails or times out.
pub async fn reset_slot_database(pool: &PgPool) -> Result<Duration, PgPoolError> {
    let start = Instant::now();
    let res = tokio::time::timeout(IO_TIMEOUT, sqlx::raw_sql(FAST_SLOT_RESET_SQL).execute(pool))
        .await
        .map_err(|_| PgPoolError::ResetFailed(format!("timed out after {IO_TIMEOUT:?}")))?;
    res.map_err(|e| PgPoolError::ResetFailed(redact_text(&e.to_string())))?;
    Ok(start.elapsed())
}

fn reset_slot_blocking(slot_url: &str) -> Result<Duration, PgPoolError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| PgPoolError::ResetFailed(format!("build runtime: {e}")))?;
    rt.block_on(async {
        let pool = connect_pool(slot_url, 1).await?;
        let elapsed = reset_slot_database(&pool).await;
        pool.close().await;
        elapsed
    })
}

async fn acquire_ddl_isolated_from(
    base_url: &str,
    prefix: &str,
    template: Option<&str>,
) -> Result<PgTestSlot, PgPoolError> {
    validate_prefix(prefix)?;
    let port = port_of(base_url);
    if let Some(tpl) = template {
        validate_template_db_name(tpl)?;
    }

    let admin_url = with_database(base_url, "postgres")?;
    let admin = connect_pool(&admin_url, 1).await?;
    let now_unix = server_unix(&admin).await?;
    let db_name = ddl_db_name(prefix, now_unix, port)?;

    let create_sql = match template {
        Some(tpl) => format!(
            "CREATE DATABASE {} TEMPLATE {}",
            quote_ident(&db_name),
            quote_ident(tpl)
        ),
        None => format!("CREATE DATABASE {}", quote_ident(&db_name)),
    };

    let mut last_err = String::new();
    let mut created = false;
    for attempt in 1..=CLONE_RETRY_ATTEMPTS {
        let exec = tokio::time::timeout(IO_TIMEOUT, sqlx::query(&create_sql).execute(&admin)).await;
        match exec {
            Ok(Ok(_)) => {
                created = true;
                break;
            }
            Ok(Err(e)) => {
                let is_in_use = e
                    .as_database_error()
                    .and_then(|de| de.code())
                    .is_some_and(|code| code == SQLSTATE_OBJECT_IN_USE);
                last_err = redact_text(&e.to_string());
                if is_in_use && attempt < CLONE_RETRY_ATTEMPTS {
                    tokio::time::sleep(CLONE_RETRY_BASE_DELAY.saturating_mul(attempt)).await;
                    continue;
                }
                break;
            }
            Err(_) => {
                last_err = format!("timed out after {IO_TIMEOUT:?}");
                break;
            }
        }
    }
    admin.close().await;

    if !created {
        return Err(PgPoolError::CloneFailed(format!(
            "create {db_name}: {last_err}"
        )));
    }

    let db_url = with_database(base_url, &db_name)?;
    let pool = match connect_pool(&db_url, DEFAULT_POOL_MAX_CONNECTIONS).await {
        Ok(pool) => pool,
        Err(err) => {
            let _ = drop_database_force_async(&admin_url, &db_name).await;
            return Err(err);
        }
    };

    // In local no-template fallback, install age + vector so caller tests work identically.
    if template.is_none() {
        let ext_res = tokio::time::timeout(
            IO_TIMEOUT,
            sqlx::raw_sql(
                "CREATE EXTENSION IF NOT EXISTS age; CREATE EXTENSION IF NOT EXISTS vector;",
            )
            .execute(&pool),
        )
        .await;
        if !matches!(ext_res, Ok(Ok(_))) {
            pool.close().await;
            let _ = drop_database_force_async(&admin_url, &db_name).await;
            return Err(PgPoolError::CloneFailed(format!(
                "provision age/vector extensions in local fallback database {db_name}"
            )));
        }
    }

    Ok(PgTestSlot {
        pool: Some(pool),
        url: db_url,
        admin_url: Some(admin_url),
        database: db_name.clone(),
        mode: PgSlotMode::DdlIsolated {
            database: db_name,
            template: template.map(str::to_string),
        },
        reset_duration: Duration::ZERO,
        cleanup_on_drop: true,
    })
}

async fn connect_pool(url: &str, max_connections: u32) -> Result<PgPool, PgPoolError> {
    let fut = PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(IO_TIMEOUT)
        .connect(url);
    tokio::time::timeout(IO_TIMEOUT, fut)
        .await
        .map_err(|_| {
            PgPoolError::ConnectFailed(format!(
                "timed out after {IO_TIMEOUT:?} connecting to {}",
                redact_url(url)
            ))
        })?
        .map_err(|e| {
            PgPoolError::ConnectFailed(format!(
                "{}: {}",
                redact_url(url),
                redact_text(&e.to_string())
            ))
        })
}

async fn server_unix(admin: &PgPool) -> Result<u64, PgPoolError> {
    let secs: i64 = tokio::time::timeout(
        IO_TIMEOUT,
        sqlx::query_scalar("SELECT extract(epoch FROM now())::bigint").fetch_one(admin),
    )
    .await
    .map_err(|_| PgPoolError::ConnectFailed("server clock query timed out".to_string()))?
    .map_err(|e| PgPoolError::ConnectFailed(redact_text(&e.to_string())))?;
    Ok(u64::try_from(secs).unwrap_or(0))
}

async fn drop_database_force_async(admin_url: &str, db_name: &str) -> Result<(), PgPoolError> {
    validate_managed_db_name(db_name, port_of(admin_url))?;
    let mut conn = tokio::time::timeout(IO_TIMEOUT, sqlx::PgConnection::connect(admin_url))
        .await
        .map_err(|_| PgPoolError::DropFailed(format!("connect timeout dropping {db_name}")))?
        .map_err(|e| PgPoolError::DropFailed(redact_text(&e.to_string())))?;
    let sql = format!(
        "DROP DATABASE IF EXISTS {} WITH (FORCE)",
        quote_ident(db_name)
    );
    let mut last_err = String::new();
    for attempt in 1..=DROP_RETRY_ATTEMPTS {
        match tokio::time::timeout(IO_TIMEOUT, sqlx::query(&sql).execute(&mut conn)).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) => last_err = redact_text(&e.to_string()),
            Err(_) => {
                last_err = format!("timed out after {IO_TIMEOUT:?}");
                break;
            }
        }
        if attempt < DROP_RETRY_ATTEMPTS {
            tokio::time::sleep(DROP_RETRY_DELAY).await;
        }
    }
    Err(PgPoolError::DropFailed(format!(
        "drop {db_name}: {last_err}"
    )))
}

fn drop_database_force_blocking(admin_url: &str, db_name: &str) {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        eprintln!("WARN: PgTestSlot could not build drop runtime for {db_name}");
        return;
    };
    if let Err(err) = rt.block_on(drop_database_force_async(admin_url, db_name)) {
        eprintln!("WARN: {err}");
    }
}

// ---------------------------------------------------------------------------
// Pure naming, URL, and validation helpers
// ---------------------------------------------------------------------------

/// Compute slot index `raw_slot % slots` (`slots` must be > 0).
#[must_use]
pub fn select_slot(raw_slot: usize, slots: usize) -> usize {
    debug_assert!(slots > 0, "slots must be positive");
    raw_slot % slots
}

/// Parse and validate `AI_MEMORY_PG_POOL_SLOTS`.
fn parse_slots(raw: Option<&str>) -> Result<usize, PgPoolError> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(DEFAULT_POOL_SLOTS);
    };
    let parsed = text.parse::<usize>().map_err(|_| {
        PgPoolError::InvalidConfig(format!("invalid {ENV_POOL_SLOTS} value {text:?}"))
    })?;
    if parsed == 0 || parsed > MAX_POOL_SLOTS {
        return Err(PgPoolError::InvalidConfig(format!(
            "{ENV_POOL_SLOTS} must be in 1..={MAX_POOL_SLOTS}, got {parsed}"
        )));
    }
    Ok(parsed)
}

/// Validate a pool prefix (`ai_memory` or `ai_memory_<lowercase_alnum_underscore>`).
fn validate_prefix(prefix: &str) -> Result<(), PgPoolError> {
    let ok_head = prefix == "ai_memory" || prefix.starts_with(LANE_DATABASE_PREFIX);
    let ok_chars = !prefix.is_empty()
        && prefix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    // Leave room for `_slot_<max>` (8 bytes).
    let max_len = IDENT_MAX_BYTES.saturating_sub(SLOT_SEGMENT.len() + 2);
    if !ok_head || !ok_chars || prefix.len() > max_len {
        return Err(PgPoolError::UnsafeDatabaseName(format!(
            "invalid pool prefix {prefix:?}"
        )));
    }
    Ok(())
}

/// True iff `name` matches `^ai_memory_tpl_[a-z0-9_]{1,24}$`.
fn is_managed_template_db(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix("ai_memory_tpl_") else {
        return false;
    };
    !suffix.is_empty()
        && suffix.len() <= 24
        && suffix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// True iff `name` matches `^ai_memory(?:_[a-z0-9_]+)?_slot_[0-9]{1,2}$` with slot < `MAX_POOL_SLOTS`.
fn is_managed_slot_db(name: &str) -> bool {
    let Some((prefix, slot_str)) = name.rsplit_once(SLOT_SEGMENT) else {
        return false;
    };
    if !(prefix == OPERATOR_DATABASE
        || (prefix.starts_with(LANE_DATABASE_PREFIX) && prefix.len() > LANE_DATABASE_PREFIX.len()))
    {
        return false;
    }
    if !prefix
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return false;
    }
    if slot_str.is_empty() || slot_str.len() > 2 || !slot_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    slot_str
        .parse::<usize>()
        .is_ok_and(|slot| slot < MAX_POOL_SLOTS)
}

/// True iff `name` matches `^ai_memory(?:_[a-z0-9_]+)?_ddl_[0-9]{10}_[0-9a-f]{8}$`.
fn is_managed_ddl_db(name: &str) -> bool {
    let Some((prefix, tail)) = name.rsplit_once(DDL_SEGMENT) else {
        return false;
    };
    if !(prefix == OPERATOR_DATABASE
        || (prefix.starts_with(LANE_DATABASE_PREFIX) && prefix.len() > LANE_DATABASE_PREFIX.len()))
    {
        return false;
    }
    if !prefix
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return false;
    }
    let Some((ts, hex)) = tail.split_once('_') else {
        return false;
    };
    ts.len() == DDL_TS_DIGITS
        && ts.bytes().all(|b| b.is_ascii_digit())
        && hex.len() == DDL_HEX_LEN
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate that `name` matches the exact managed template DB shape
/// `^ai_memory_tpl_[a-z0-9_]{1,24}$` (refusing slot, ddl, dogfood, and live DBs).
pub fn validate_template_db_name(name: &str) -> Result<(), PgPoolError> {
    validate_managed_db_name(name, None)?;
    if !is_managed_template_db(name) {
        return Err(PgPoolError::UnsafeDatabaseName(format!(
            "template database name {name:?} must match `ai_memory_tpl_<run_id>`"
        )));
    }
    Ok(())
}

/// Validate that `name` is an exact managed PgTestPool database identifier
/// (template, slot, or DDL clone). Refuses `ai_memory`, the legacy shared live
/// store unconditionally on every port, and all non-matching `ai_memory_*` names
/// such as dogfood/prod/live databases (#3883 F1).
pub fn validate_managed_db_name(name: &str, _port: Option<u16>) -> Result<(), PgPoolError> {
    if name.is_empty() || name.len() > IDENT_MAX_BYTES {
        return Err(PgPoolError::UnsafeDatabaseName(format!(
            "database name length invalid: {name:?}"
        )));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_lowercase()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(PgPoolError::UnsafeDatabaseName(format!(
            "database name contains disallowed characters: {name:?}"
        )));
    }
    if name == OPERATOR_DATABASE {
        return Err(PgPoolError::UnsafeDatabaseName(
            "refusing operator live database `ai_memory`".to_string(),
        ));
    }
    if name == SHARED_LIVE_STORE_DATABASE {
        return Err(PgPoolError::UnsafeDatabaseName(
            "refusing legacy shared live test store database".to_string(),
        ));
    }
    if !(is_managed_template_db(name) || is_managed_slot_db(name) || is_managed_ddl_db(name)) {
        return Err(PgPoolError::UnsafeDatabaseName(format!(
            "database name {name:?} does not match a managed PgTestPool template/slot/ddl shape"
        )));
    }
    Ok(())
}

/// Format and validate `<prefix>_slot_<slot>`.
///
/// # Errors
///
/// Returns [`PgPoolError::UnsafeDatabaseName`] if the resulting name is unsafe.
pub fn slot_db_name(prefix: &str, slot: usize, port: Option<u16>) -> Result<String, PgPoolError> {
    validate_prefix(prefix)?;
    let name = format!("{prefix}{SLOT_SEGMENT}{slot}");
    validate_managed_db_name(&name, port)?;
    Ok(name)
}

/// Format and validate an on-demand DDL clone name `<prefix>_ddl_<ts10>_<hex8>`.
/// Truncates overly long prefixes cleanly so the 63-byte PG limit always holds.
///
/// # Errors
///
/// Returns [`PgPoolError::UnsafeDatabaseName`] if validation fails.
pub fn ddl_db_name(prefix: &str, now_unix: u64, port: Option<u16>) -> Result<String, PgPoolError> {
    validate_prefix(prefix)?;
    let suffix_len = DDL_SEGMENT.len() + DDL_TS_DIGITS + 1 + DDL_HEX_LEN;
    let max_prefix = IDENT_MAX_BYTES.saturating_sub(suffix_len);
    let head = if prefix.len() > max_prefix {
        prefix[..max_prefix].trim_end_matches('_')
    } else {
        prefix
    };
    let id = uuid::Uuid::new_v4().simple().to_string();
    let name = format!(
        "{head}{DDL_SEGMENT}{now_unix:0width$}_{}",
        &id[..DDL_HEX_LEN],
        width = DDL_TS_DIGITS
    );
    validate_managed_db_name(&name, port)?;
    Ok(name)
}

/// Quote a PostgreSQL identifier with doubled internal quotes.
#[must_use]
pub fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Extract the database segment from a PostgreSQL URL (query stripped first).
#[must_use]
pub fn database_name(url: &str) -> &str {
    url.split('?')
        .next()
        .unwrap_or_default()
        .rsplit('/')
        .next()
        .unwrap_or_default()
}

/// Extract the numeric port from a PostgreSQL URL, if present.
#[must_use]
pub fn port_of(url: &str) -> Option<u16> {
    let authority = url.split("//").nth(1)?.split('/').next()?;
    let host_port = authority.rsplit('@').next()?;
    host_port.rsplit(':').next()?.parse().ok()
}

/// Swap the database segment of a PostgreSQL URL, preserving any query string.
///
/// # Errors
///
/// Returns [`PgPoolError::InvalidConfig`] if `url` lacks a database path segment.
pub fn with_database(url: &str, db: &str) -> Result<String, PgPoolError> {
    let (base, query) = url.split_once('?').map_or((url, ""), |(b, q)| (b, q));
    let trimmed = base.trim_end_matches('/');
    let Some(cut) = trimmed.rfind('/') else {
        return Err(PgPoolError::InvalidConfig(
            "postgres url missing path segment".to_string(),
        ));
    };
    if !trimmed[..cut].contains("://") {
        return Err(PgPoolError::InvalidConfig(
            "postgres url missing scheme authority".to_string(),
        ));
    }
    let mut out = format!("{}/{db}", &trimmed[..cut]);
    if !query.is_empty() {
        out.push('?');
        out.push_str(query);
    }
    Ok(out)
}

/// Redact credentials (`://user:pass@` -> `://<redacted>@`) in a URL.
#[must_use]
pub fn redact_url(url: &str) -> String {
    redact_text(url)
}

/// Redact authority (`://user:pass@`, `://:pass@`) and query-string
/// (`?password=...`, `&pwd=...`) credentials in arbitrary diagnostic text.
#[must_use]
pub fn redact_text(input: &str) -> String {
    let mut auth_scrubbed = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = scheme_pos + 3;
        auth_scrubbed.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];
        // Scan until whitespace or `/` to see if `@` appears in authority.
        let authority_end = tail
            .find(|c: char| c == '/' || c.is_whitespace())
            .unwrap_or(tail.len());
        let authority = &tail[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            auth_scrubbed.push_str("<redacted>@");
            auth_scrubbed.push_str(&authority[at_pos + 1..]);
        } else {
            auth_scrubbed.push_str(authority);
        }
        rest = &tail[authority_end..];
    }
    auth_scrubbed.push_str(rest);

    // Scrub query-string password parameters (`?password=`, `&password=`, etc.)
    // comparing ASCII bytes directly so multi-byte UTF-8 never splits a char boundary.
    let bytes = auth_scrubbed.as_bytes();
    let mut out = String::with_capacity(auth_scrubbed.len());
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'?' || ch == b'&' {
            let tail_bytes = &bytes[i + 1..];
            let matched_len = [
                b"password=".as_slice(),
                b"passwd=".as_slice(),
                b"pass=".as_slice(),
                b"pwd=".as_slice(),
            ]
            .iter()
            .find(|k| tail_bytes.len() >= k.len() && tail_bytes[..k.len()].eq_ignore_ascii_case(k))
            .map(|k| k.len());
            if let Some(key_len) = matched_len {
                let keep_end = i + 1 + key_len;
                out.push_str(&auth_scrubbed[i..keep_end]);
                out.push_str("<redacted>");
                let mut val_end = keep_end;
                while val_end < bytes.len()
                    && !matches!(bytes[val_end], b'&' | b'#' | b' ' | b'\t' | b'\r' | b'\n')
                {
                    val_end += 1;
                }
                i = val_end;
                continue;
            }
        }
        let next_char = auth_scrubbed[i..].chars().next().unwrap();
        out.push(next_char);
        i += next_char.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_URL: &str = "postgres://ai_memory:canary_secret_99@127.0.0.1:5445/ai_memory_lane?sslmode=verify-full&sslrootcert=/ca.crt";

    #[test]
    fn fallback_returns_none_when_prefix_or_slot_unset() {
        assert_eq!(
            PgPoolConfig::parse(
                Some(SAMPLE_URL),
                None,
                Some("10"),
                None,
                Some("0"),
                None,
                None
            ),
            Ok(None)
        );
        assert_eq!(
            PgPoolConfig::parse(
                Some(SAMPLE_URL),
                Some("ai_memory"),
                Some("10"),
                None,
                None,
                None,
                None
            ),
            Ok(None)
        );
        assert_eq!(
            PgPoolConfig::parse(
                None,
                Some("ai_memory"),
                Some("10"),
                None,
                Some("0"),
                None,
                None
            ),
            Ok(None)
        );
    }

    #[test]
    fn group_slot_takes_precedence_over_global_slot_and_maps_modulo_n() {
        let cfg = PgPoolConfig::parse(
            Some(SAMPLE_URL),
            Some("ai_memory"),
            Some("6"),
            Some("ai_memory_tpl_r1"),
            Some("4"),
            Some("11"),
            Some("0"),
        )
        .expect("valid config")
        .expect("active pool config");
        assert_eq!(cfg.selected_slot(), 4);
        assert_eq!(cfg.slot_database_name().unwrap(), "ai_memory_slot_4");
        assert_eq!(
            cfg.slot_url().unwrap(),
            "postgres://ai_memory:canary_secret_99@127.0.0.1:5445/ai_memory_slot_4?sslmode=verify-full&sslrootcert=/ca.crt"
        );

        // Fallback to NEXTEST_TEST_GLOBAL_SLOT % N when group slot is unset.
        let cfg_global = PgPoolConfig::parse(
            Some(SAMPLE_URL),
            Some("ai_memory_p_r9"),
            Some("10"),
            None,
            None,
            Some("13"),
            None,
        )
        .expect("valid config")
        .expect("active pool config");
        assert_eq!(cfg_global.selected_slot(), 3);
        assert_eq!(
            cfg_global.slot_database_name().unwrap(),
            "ai_memory_p_r9_slot_3"
        );
    }

    #[test]
    fn rejects_invalid_slots_and_unsafe_names() {
        for bad_slots in ["0", "65", "abc", "-1"] {
            let err = PgPoolConfig::parse(
                Some(SAMPLE_URL),
                Some("ai_memory"),
                Some(bad_slots),
                None,
                Some("0"),
                None,
                None,
            )
            .unwrap_err();
            assert!(matches!(err, PgPoolError::InvalidConfig(_)), "{err}");
        }

        for bad_db in [
            OPERATOR_DATABASE,
            SHARED_LIVE_STORE_DATABASE,
            "ai_memory_dogfood",
            "ai_memory_prod",
            "ai_memory_live",
            "ai_memory_coder_l1",
            "postgres",
            "template0",
            "template1",
            "other_db",
        ] {
            for port in [None, Some(5432), Some(5445), Some(15432)] {
                let err = validate_managed_db_name(bad_db, port).unwrap_err();
                assert!(
                    matches!(err, PgPoolError::UnsafeDatabaseName(_)),
                    "{bad_db}@{port:?}: {err}"
                );
            }
        }
        assert!(validate_managed_db_name("ai_memory_tpl_run1", None).is_ok());
        assert!(validate_managed_db_name("ai_memory_slot_0", None).is_ok());
        assert!(validate_managed_db_name("ai_memory_p_r1_slot_9", None).is_ok());
        assert!(validate_managed_db_name("ai_memory_p_r1_ddl_1700000000_deadbeef", None).is_ok());

        for bad_prefix in ["postgres", "AI_MEMORY", "ai_memory;drop", "other"] {
            let err = PgPoolConfig::parse(
                Some(SAMPLE_URL),
                Some(bad_prefix),
                Some("4"),
                None,
                Some("0"),
                None,
                None,
            )
            .unwrap_err();
            assert!(matches!(err, PgPoolError::UnsafeDatabaseName(_)), "{err}");
        }
    }

    #[test]
    fn ddl_db_name_fits_postgres_63_byte_limit() {
        let long_prefix = "ai_memory_p_1234567890123456789012345678901234567890";
        let name = ddl_db_name(long_prefix, 1_700_000_000, Some(5445)).expect("valid ddl name");
        assert!(name.len() <= IDENT_MAX_BYTES, "len={}", name.len());
        assert!(name.starts_with("ai_memory_"));
        assert!(name.contains("_ddl_1700000000_"));
    }

    #[test]
    fn redact_text_never_leaks_credentials() {
        let msg = format!("error connecting to {SAMPLE_URL} (retry failed)");
        let redacted = redact_text(&msg);
        assert!(!redacted.contains("canary_secret_99"), "{redacted}");
        assert!(redacted.contains("postgres://<redacted>@127.0.0.1:5445/ai_memory_lane"));

        let query_msg = "connect postgres://ai_memory@127.0.0.1:5445/db?sslmode=verify-full&password=SUPER_SECRET_99&pwd=ALT_SECRET failed";
        let query_redacted = redact_text(query_msg);
        assert!(!query_redacted.contains("SUPER_SECRET_99"));
        assert!(!query_redacted.contains("ALT_SECRET"));
        assert!(query_redacted.contains("&password=<redacted>&pwd=<redacted>"));

        let empty_user = "connect postgres://:EMPTY_USER_SECRET@127.0.0.1:5445/db";
        let empty_redacted = redact_text(empty_user);
        assert!(!empty_redacted.contains("EMPTY_USER_SECRET"));
        assert!(empty_redacted.contains("://<redacted>@127.0.0.1:5445/db"));

        // Multi-byte UTF-8 right after `?` must never panic on char boundary slicing.
        let utf8_q = "error ?日本語&password=UTF8_SECRET_42 ok";
        let utf8_red = redact_text(utf8_q);
        assert!(!utf8_red.contains("UTF8_SECRET_42"));
        assert!(utf8_red.contains("?日本語&password=<redacted> ok"));

        assert!(validate_template_db_name("ai_memory_tpl_r1").is_ok());
        assert!(validate_template_db_name("ai_memory_slot_0").is_err());
        assert!(validate_template_db_name("ai_memory_dogfood").is_err());
    }
}
