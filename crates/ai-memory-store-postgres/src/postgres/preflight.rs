// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// v1.0.0 #2578 (pm-v3.1 literal de-dup) — clear the per-session
/// `statement_timeout` on a connection that must outlive
/// [`DEFAULT_STATEMENT_TIMEOUT_SECS`]. Used by the bootstrap advisory-lock
/// connection (a ladder replay can legitimately exceed 30 s) and by the
/// migrate path's lock acquisition. Split into two single-statement consts
/// because sqlx's prepared protocol rejects multi-statement SQL.
pub(super) const SQL_CLEAR_STATEMENT_TIMEOUT: &str = "SET statement_timeout = 0";

/// v1.0.0 #2578 (pm-v3.1 literal de-dup) — clear the per-session
/// `lock_timeout`. Load-bearing on THREE connections: the two bootstrap /
/// migrate advisory-lock sites, and the v88 index-build connection, where the
/// pool default of [`DEFAULT_LOCK_TIMEOUT_SECS`] would abort a
/// `CREATE INDEX CONCURRENTLY` after 5 s against any table with an ordinary
/// in-flight writer.
pub(super) const SQL_CLEAR_LOCK_TIMEOUT: &str = "SET lock_timeout = 0";

/// v1.0.0 #2578 — bounded `statement_timeout` (ms) for a v88 composite-index
/// build. NOT cleared to `0`: an unbounded wait would hang `connect()` past a
/// supervisor's start deadline (systemd's `TimeoutStartSec` defaults to 90 s),
/// turning a clean wait into a crash-loop across the fleet. A trip is a WARN +
/// fail-open, retried on the next connect. Calibration on the certified tier:
/// 3,000,000 rows / 1,520 MB built in 5.24 s plain, 5.57 s CONCURRENTLY.
///
/// v1.0.0 #3519 — this budget is also what sizes a PEER's wait for
/// `MIGRATION_ADVISORY_LOCK_KEY` (see [`MIGRATION_LOCK_WAIT_TIMEOUT_MS`]).
/// Two assumptions this note used to make silently are now explicit, and both
/// hold only because of #3519:
///
/// 1. `CREATE INDEX CONCURRENTLY` completes in its own time. CIC phase 2/3
///    waits for EVERY transaction holding a snapshot to end, so a peer parked
///    inside a blocking `SELECT pg_advisory_lock($1)` — an in-flight
///    statement, i.e. a live snapshot — made this bound UNREACHABLE: the CIC
///    could not finish until the waiters ended, and the waiters could not end
///    until the holder (whose body ran the CIC) finished. The wait is now a
///    POLL of short `pg_try_advisory_lock` probes
///    ([`acquire_migration_advisory_lock`]), so a waiter pins no snapshot and
///    this timeout again measures the BUILD.
/// 2. A bounded build only bounds the FLEET if the waiters are bounded too.
///    They now are, so the worst case across a fleet is a clear refusal
///    rather than a fleet-wide hang.
pub(super) const INDEX_BUILD_TIMEOUT_MS: u64 = 900_000;

/// v1.0.0 #2614 — EXPLICIT `lock_timeout` (ms) for a BLOCKING-DDL migrate arm,
/// applied on the arm's own dedicated connection.
///
/// The pool default ([`DEFAULT_LOCK_TIMEOUT_SECS`] = 5 s) is calibrated for
/// the REQUEST path, where a 5 s lock wait is already pathological. A migrate
/// arm that takes `ACCESS EXCLUSIVE` is the opposite case: it must out-wait an
/// ordinary in-flight writer's commit, which routinely takes longer than 5 s
/// and has nothing to do with table size. `0` (wait forever) is NOT the fix
/// either — an unbounded wait hangs `connect()` past a supervisor's start
/// deadline (systemd's `TimeoutStartSec` defaults to 90 s), converting a clean
/// wait into a fleet-wide crash-loop. 10 s per attempt, retried
/// [`DDL_ARM_MAX_ATTEMPTS`] times with [`DDL_ARM_RETRY_BACKOFF_MS`] backoff,
/// bounds the total lock-acquisition budget at ~36 s — comfortably inside a
/// 90 s start deadline while giving an ordinary writer several chances to
/// drain.
pub(super) const DDL_LOCK_TIMEOUT_MS: u64 = 10_000;

/// v1.0.0 #2614 — bounded `statement_timeout` (ms) for a BLOCKING-DDL migrate
/// arm. A `GENERATED ALWAYS AS ... STORED` add rewrites the whole table and
/// CANNOT be done `CONCURRENTLY`, so unlike the [`INDEX_BUILD_TIMEOUT_MS`]
/// index build this one legitimately runs for minutes on a large corpus.
///
/// It is BOUNDED rather than cleared so the failure is DETERMINISTIC — an
/// unbounded `statement_timeout = 0` turns a too-large rewrite into an
/// indefinite hang inside `connect()` with no error and no log. But be exact
/// about what this bound does and does not buy: **10 minutes does NOT fit
/// inside systemd's default `TimeoutStartSec` of 90 s.** Unlike the LOCK
/// budget — which is deliberately sized to fit (see [`DDL_LOCK_TIMEOUT_MS`]
/// and the `the_ddl_retry_budget_stays_inside_a_supervisor_start_deadline_2614`
/// test) — a corpus large enough to need minutes of rewrite CANNOT be migrated
/// inside a 90 s start deadline by any setting of this constant. That is
/// physics, not a defect, and the honest mitigation is operator-side: the
/// pre-flight `reltuples` INFO ([`PostgresStore::log_ddl_preflight`]) prints
/// the projected duration BEFORE the arm takes its lock, so an operator can
/// raise `TimeoutStartSec` (or run the arm by hand in a maintenance window)
/// ahead of a fleet upgrade instead of discovering it as a restart loop.
///
/// A `57014` abort caused by THIS bound is explicitly NOT retried — see
/// [`SQLSTATE_QUERY_CANCELED`].
pub(super) const DDL_STATEMENT_TIMEOUT_MS: u64 = 600_000;

/// v1.0.0 #2614 — how many times one blocking-DDL arm (and, at the ladder
/// level, the whole migrate body) is retried when it aborted purely because it
/// could not GET the lock. Lock contention is transient by nature: the
/// blocking writer commits and the next attempt succeeds. Three attempts with
/// [`DDL_ARM_RETRY_BACKOFF_MS`] backoff, then a CLEAR REFUSAL — never an
/// unbounded retry loop (which is the crash-loop this issue exists to remove).
pub(super) const DDL_ARM_MAX_ATTEMPTS: u32 = 3;

/// v1.0.0 #2614 — base backoff (ms) between blocking-DDL attempts; doubled per
/// attempt (2 s, 4 s). No jitter is applied: `MIGRATION_ADVISORY_LOCK_KEY`
/// already serialises the ladder across the whole fleet, so exactly one node
/// is ever in this retry loop — there is no herd to spread.
pub(super) const DDL_ARM_RETRY_BACKOFF_MS: u64 = 2_000;

/// v1.0.0 #2614 — rows/second used for the pre-flight rewrite PROJECTION.
///
/// Sourced from #2614's own reproduction on the certified tier: the pre-fix
/// v57 arm's 30 s `statement_timeout` aborts a `GENERATED ... STORED` build at
/// roughly 17 M rows, i.e. ~570 k rows/s. It is a single-point,
/// order-of-magnitude calibration on ONE host — the log line says so, and no
/// control branches on it. It exists only so an operator reading journald
/// knows whether the next line means seconds or minutes.
pub(super) const DDL_REWRITE_ROWS_PER_SEC: f64 = 570_000.0;

/// v1.0.0 #2614 — postgres `SQLSTATE`s that mean "the statement aborted
/// because it could not acquire a lock", i.e. a TRANSIENT contention failure
/// that a retry can clear. Everything else (a syntax error, a constraint
/// violation, a disk-full) is permanent and must fail immediately rather than
/// burning the retry budget.
///
/// * `55P03` `lock_not_available` — `lock_timeout` expired.
/// * `40P01` `deadlock_detected` — chosen as the deadlock victim.
/// * `40001` `serialization_failure` — a concurrent DDL racer.
///
/// `57014` `query_canceled` is deliberately NOT in this list — see
/// [`SQLSTATE_QUERY_CANCELED`], which needs the message to disambiguate.
pub(super) const DDL_RETRYABLE_SQLSTATES: &[&str] = &["55P03", "40P01", "40001"];

/// v1.0.0 #2614 — `57014` `query_canceled`, which postgres emits for BOTH
/// timeout families and which therefore MUST NOT be treated as retryable on
/// the code alone.
///
/// * `canceling statement due to lock timeout` — TRANSIENT. The blocking
///   writer commits and the next attempt succeeds. (This is the string
///   #2614's live reproduction actually produced.)
/// * `canceling statement due to statement timeout` — NOT transient here. It
///   means the REWRITE ITSELF ran past [`DDL_STATEMENT_TIMEOUT_MS`], i.e. the
///   table is too large for the budget. Retrying that burns
///   3 x 600 s = 30 minutes of repeated ACCESS EXCLUSIVE attempts and blows
///   through the supervisor start deadline — recreating, at a much larger
///   scale, the crash-loop this fix exists to prevent. It must refuse on the
///   FIRST attempt, with the operator moves the refusal already names.
pub(super) const SQLSTATE_QUERY_CANCELED: &str = "57014";

/// v1.0.0 #2614 — the postgres message fragment that distinguishes a LOCK
/// timeout from a STATEMENT timeout inside [`SQLSTATE_QUERY_CANCELED`].
pub(super) const PG_LOCK_TIMEOUT_MESSAGE: &str = "due to lock timeout";

/// v1.0.0 #2614 — the pure retry decision for one postgres error, split out
/// from [`is_lock_contention_error`] so the ambiguity handling is unit-testable
/// without constructing a `sqlx::Error` (which has no public constructor for a
/// database error).
pub(super) fn is_retryable_ddl_sqlstate(code: &str, message: &str) -> bool {
    if code == SQLSTATE_QUERY_CANCELED {
        return message.contains(PG_LOCK_TIMEOUT_MESSAGE);
    }
    DDL_RETRYABLE_SQLSTATES.contains(&code)
}

/// v1.0.0 #2614 — `true` when this error is a TRANSIENT lock-contention abort
/// and a retry is therefore meaningful. See [`is_retryable_ddl_sqlstate`].
pub(super) fn is_lock_contention_error(e: &sqlx::Error) -> bool {
    e.as_database_error().is_some_and(|db| {
        db.code()
            .is_some_and(|code| is_retryable_ddl_sqlstate(&code, db.message()))
    })
}

/// v1.0.0 #2614 — `true` when a [`StoreError`] came from a transient
/// lock-contention abort. The migrate arms wrap sqlx errors through
/// [`to_store_err`] before they reach the ladder, so the ladder-level retry
/// has only the rendered detail to work with; this matches on the
/// [`DDL_RETRYABLE_SQLSTATES`] error TEXT postgres emits, which is stable and
/// is what an operator sees in the log.
pub(super) fn is_lock_contention_store_err(e: &StoreError) -> bool {
    let StoreError::BackendUnavailable { detail, .. } = e else {
        return false;
    };
    // A blocking-DDL arm that has ALREADY spent its own retry budget must not
    // be retried again by the ladder: its terminal refusal quotes the postgres
    // cancel text, so a naive substring match would multiply the budget
    // ([`DDL_ARM_MAX_ATTEMPTS`] squared) and push the total past the very
    // supervisor start deadline this fix exists to stay inside — turning one
    // failure mode (a brick) into the other (a crash-loop).
    if detail.contains(DDL_BUDGET_EXHAUSTED_MARKER) {
        return false;
    }
    detail.contains("due to lock timeout")
        || detail.contains("deadlock detected")
        || detail.contains("could not obtain lock")
}

/// v1.0.0 #2614 — marker embedded in a blocking-DDL arm's TERMINAL refusal so
/// [`is_lock_contention_store_err`] can tell "this arm lost a lock race, retry
/// the ladder" from "this arm already exhausted its own bounded lock budget,
/// refuse now". Kept short and machine-recognisable; it also gives an operator
/// grepping journald one exact token for the boot-refusal class.
pub(super) const DDL_BUDGET_EXHAUSTED_MARKER: &str = "[ddl-lock-budget-exhausted]";

/// v1.0.0 #3074 — CLOSE (never return to the pool) a connection whose
/// per-session `statement_timeout` / `lock_timeout` GUCs were RELAXED for a
/// one-shot bootstrap, migrate, or `CREATE INDEX CONCURRENTLY` build.
///
/// Those relaxations are plain `SET`s ([`SQL_CLEAR_STATEMENT_TIMEOUT`] /
/// [`SQL_CLEAR_LOCK_TIMEOUT`] / [`INDEX_BUILD_TIMEOUT_MS`]) rather than
/// `SET LOCAL`, because `SET LOCAL` is transaction-scoped and cannot span the
/// NON-transactional `pg_advisory_lock` session or a `CREATE INDEX
/// CONCURRENTLY` (which is rejected inside a transaction). sqlx does NOT reset
/// GUC state when a pooled connection is returned (acknowledged at the AGE
/// `ensure_memory_graph` call site), so simply dropping the connection re-enters
/// it into the pool PERMANENTLY OUTSIDE the `after_connect` safety envelope —
/// the audit-observed `statement_timeout = 0` (bootstrap / migrate lock
/// connections) and the index-build connection's `lock_timeout = 0` /
/// 900 s statement bound. A subsequent normal query that happens to check that
/// connection out then runs UNBOUNDED at the DB layer, defeating the M4/M7
/// runaway-query guard.
///
/// Detaching + closing the connection instead lets the pool SELF-HEAL: it opens
/// a fresh connection on the next demand and `after_connect` re-applies the
/// bounded envelope. The one-time reconnect cost is paid only at boot / migrate
/// / first-index-build, never on the request hot path. The graceful close is
/// best-effort — the physical connection is closed regardless (the advisory
/// lock, when held, is already released explicitly by the caller and would drop
/// on close anyway).
pub(super) async fn close_timeout_relaxed_conn(conn: sqlx::pool::PoolConnection<sqlx::Postgres>) {
    use sqlx::Connection as _;
    if let Err(e) = conn.detach().close().await {
        tracing::debug!(
            target: TRACE_TARGET,
            err = %e,
            "#3074: graceful close of a timeout-relaxed pool connection failed; \
             it is dropped (physically closed) regardless"
        );
    }
}

/// v1.0.0 #2578 — one v88 composite ordering index. `create_sql` and
/// `drop_sql` are single statements by construction: `CREATE INDEX
/// CONCURRENTLY` is rejected inside a transaction block, and sqlx's simple
/// -query path wraps a MULTI-statement string in an implicit one.
pub(super) struct ListOrderIndex {
    pub(super) name: &'static str,
    pub(super) create_sql: &'static str,
    pub(super) drop_sql: &'static str,
}

/// v1.0.0 #2578 — the three composite ordering indexes SQLite has carried
/// since v56 and postgres never received. Canonical doc twin:
/// `migrations/postgres/0045_v88_list_composite_indexes.sql`.
/// The UNSCOPED sibling `idx_memories_list_order (priority DESC, updated_at
/// DESC)` — which SQLite's v56 DOES carry — is DELIBERATELY NOT here. It was
/// in the first draft and an adversarial re-measurement killed it: in a
/// namespace whose rows are expired-but-not-yet-GC'd, its presence makes the
/// planner ABANDON the namespace-scoped composite and walk the unscoped index
/// ACROSS EVERY NAMESPACE, turning an O(namespace) scan into an O(table) one.
/// Measured on an isolated copy of the live corpus (`atlas-corpus`, 7,000 of
/// 7,855 rows expired), namespace-scoped `LIMIT 10`, buffers — the
/// load-independent signal:
///
///   before (no composites)      1,989 buffers, 7,000 rows filtered in-namespace
///   ns-scoped composite ONLY    1,854 buffers, 6,882 rows filtered in-namespace
///   BOTH composites             3,041 buffers, 9,621 rows filtered ACROSS ALL
///                                              namespaces (Index Scan using
///                                              idx_memories_list_order)
///
/// Its only benefit is the UNSCOPED `list LIMIT 10` (0.641 -> 0.059 ms, a
/// 0.58 ms absolute win on the rarer query), and it costs write amplification
/// on every memory insert/update forever. A 1.6x buffer regression on a real
/// scenario is not worth that, so it is tracked as its own issue rather than
/// smuggled in on parity grounds. Ship what is measured to help.
pub(super) const LIST_ORDER_INDEXES: &[ListOrderIndex] = &[
    ListOrderIndex {
        name: "idx_memories_ns_list_order",
        create_sql: "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_memories_ns_list_order \
                     ON memories (namespace, priority DESC, updated_at DESC)",
        drop_sql: "DROP INDEX CONCURRENTLY IF EXISTS idx_memories_ns_list_order",
    },
    ListOrderIndex {
        name: "idx_archived_ns_archived_at",
        create_sql: "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_archived_ns_archived_at \
                     ON archived_memories (namespace, archived_at DESC)",
        drop_sql: "DROP INDEX CONCURRENTLY IF EXISTS idx_archived_ns_archived_at",
    },
];

/// v1.0.0 #2578 — catalog state of one index. `Invalid` is the leftover a
/// failed `CREATE INDEX CONCURRENTLY` deposits: ignored by the planner for
/// reads, still maintained by postgres on every write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IndexState {
    Valid,
    Invalid,
    Absent,
}

/// v1.0.0 #2578 — outcome of one [`PostgresStore::ensure_list_order_indexes`]
/// sweep, surfaced in the v88 arm's INFO line so a fleet upgrade is auditable.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ListOrderIndexStatus {
    /// Indexes confirmed `indisvalid` when the sweep finished.
    pub valid: usize,
    /// Indexes this sweep actually built.
    pub built: usize,
    /// Builds that failed (fail-open — retried on the next connect).
    pub failed: usize,
    /// Indexes whose catalog probe itself errored.
    pub probe_failed: usize,
}
/// Postgres duplicate-object message fragment — the idempotent-create guard,
/// shared with `ai-memory schema-init`.
pub const PG_ERR_ALREADY_EXISTS: &str = "already exists";

// ── v1.0.0 #3264 — pgvector bootstrap preflight (fail-closed, classified) ──
//
// `INIT_SCHEMA`'s FIRST statement is `CREATE EXTENSION IF NOT EXISTS
// vector;`. pgvector is NOT a PostgreSQL *trusted* extension (its
// `vector.control` carries no `trusted` line), so on the CloudNativePG /
// RDS / Cloud SQL role shape — a plain LOGIN role that OWNS its database
// and holds `CREATE` on it, but is not a superuser — that statement is
// refused with SQLSTATE `42501`. On a server image that never shipped
// `vector.so` it is refused with SQLSTATE `0A000`. Both used to surface
// as the opaque `init schema: <driver error>` and abort the daemon.
//
// The ABORT STAYS. pgvector is required, not optional: the embedding
// columns are `vector(N)`, the ANN index is HNSW, and the certified tier
// pins pgvector 0.8.x — booting onto a vector-less schema would be a
// silent data-integrity downgrade, and an auto-fallback was explicitly
// rejected for v1.0.0 (see the #3260 vote record). What is added here is
// the CLASSIFICATION and the remedy, so the operator is told WHICH of the
// two faults they have and the single command that fixes it.
//
// The classification NEVER pre-empts the DDL on a privilege GUESS. The
// only fault the preflight refuses on its own is `0A000` (no `vector.so`
// on the server), which no role can fix. The `42501` shape is diagnosed
// from the DDL's OWN SQLSTATE, because `pg_roles.rolsuper` does not decide
// it: every managed PostgreSQL delegates extension creation to a
// non-`rolsuper` admin role (`rds_superuser`, `cloudsqlsuperuser`,
// `azure_pg_admin`, and the DO / Neon / Timescale / Aiven equivalents).

/// #3264 — every preflight catalog fact in ONE round trip, ordered
/// `(installed, available, rolsuper, ag_catalog_usage, database)`.
///
/// - `installed` is read from **`pg_extension`**, the authoritative record
///   of what is installed in THIS database. `pg_available_extensions` is a
///   control-FILE scan of `SHAREDIR/extension`, so a server whose
///   `vector.control` is absent or unreadable (a slimmed image that keeps
///   `vector.so` but drops the control file, a fork that hides it, a
///   restricted `SHAREDIR`) reports no row there while the extension is
///   installed and working. Deriving `installed` from that scan produced a
///   FALSE `NotAvailableOnServer` refusal against a database that already
///   has pgvector — the exact fail-open-into-fail-closed inversion this
///   preflight must never introduce.
/// - `available` stays on `pg_available_extensions`, which IS the
///   "could `CREATE EXTENSION` find a control file" question, narrowed to
///   a non-NULL `default_version`.
/// - `rolsuper` is a HINT only — see [`classify_pgvector_preflight`].
/// - the `ag_catalog` probe resolves through `pg_namespace.oid` rather
///   than the schema NAME so an AGE-less server yields `false` instead of
///   raising `schema "ag_catalog" does not exist`.
/// - `current_database()` is named verbatim in the classified remedy so
///   the operator does not have to re-derive it from a redacted DSN.
pub(super) const SQL_PGVECTOR_PREFLIGHT_FACTS: &str = "SELECT \
     EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector'), \
     EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'vector' \
     AND default_version IS NOT NULL), \
     COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), false), \
     COALESCE((SELECT has_schema_privilege(current_user, n.oid, 'USAGE') \
     FROM pg_namespace n WHERE n.nspname = 'ag_catalog'), false), \
     current_database()";

/// SQLSTATE `42501` (`insufficient_privilege`) — what PostgreSQL returns
/// for `CREATE EXTENSION vector` issued by a non-superuser.
pub(super) const PG_SQLSTATE_INSUFFICIENT_PRIVILEGE: &str = "42501";

/// SQLSTATE `0A000` (`feature_not_supported`) — what PostgreSQL returns
/// for `CREATE EXTENSION vector` when the server image ships no
/// `vector.so`.
pub(super) const PG_SQLSTATE_FEATURE_NOT_SUPPORTED: &str = "0A000";

/// #3264 — placeholder substituted with `current_database()` in the
/// classified remedy. Same templating shape as `render_schema_sql`'s
/// `{EMBEDDING_DIM}`.
pub(super) const PGVECTOR_DETAIL_DB_PLACEHOLDER: &str = "{DATABASE}";

/// #3264 — classified `BackendUnavailable` detail for
/// [`PgvectorPreflight::NotAvailableOnServer`] (the #1065 case).
pub(super) const PGVECTOR_DETAIL_NOT_AVAILABLE: &str = "pgvector is NOT available on this PostgreSQL \
     server: no `vector` row in `pg_available_extensions`, so `CREATE EXTENSION vector` \
     fails with SQLSTATE 0A000 (feature_not_supported). pgvector is required, not optional \
     — the embedding columns are `vector(N)`, the ANN index is HNSW, and the certified tier \
     pins pgvector 0.8.x; refusing to start rather than provision a schema that cannot store \
     embeddings. Remedy: run a PostgreSQL image that bundles pgvector 0.8.x — see \
     `deploy/docker-1461/Dockerfile.pg-age-vector` and docs/postgres-age-guide.md \
     (\"Docker — pgvector is required, not optional\"), issue #1065.";

/// #3264 — classified `BackendUnavailable` detail for
/// [`PgvectorPreflight::AvailableNeedsSuperuserCreate`] (the managed /
/// CloudNativePG / RDS role shape). `{DATABASE}` is substituted with
/// `current_database()`.
///
/// Rendered ONLY after a real `CREATE EXTENSION vector` came back `42501`
/// — never preemptively off `pg_roles.rolsuper`, which is not the
/// privilege oracle on managed PostgreSQL (see
/// [`classify_pgvector_preflight`]). That is why it can state the refusal
/// as fact.
pub(super) const PGVECTOR_DETAIL_NEEDS_SUPERUSER: &str = "pgvector is available on this PostgreSQL \
     server but is NOT installed in database `{DATABASE}`, and `CREATE EXTENSION vector` was \
     refused with SQLSTATE 42501 (insufficient_privilege) — pgvector is not a TRUSTED \
     extension, so the connecting role does not hold the privilege to create it. Remedy: an \
     admin role that CAN create extensions must run `CREATE EXTENSION vector;` ONCE in \
     database `{DATABASE}` — CloudNativePG: the cluster's `postInitApplicationSQL`, or the \
     `Database` CR `extensions` field; RDS / Aurora: connect as a member of `rds_superuser`; \
     Cloud SQL: as `cloudsqlsuperuser`; Azure Database for PostgreSQL: as a member of \
     `azure_pg_admin`; self-managed: `sudo -u postgres psql -d {DATABASE} -c 'CREATE \
     EXTENSION vector;'`. After that one-time step this daemon's own `CREATE EXTENSION IF \
     NOT EXISTS vector` needs no privilege at all (it is a privilege-free `already exists, \
     skipping` NOTICE). See docs/postgres-age-guide.md (\"Managed / non-superuser Postgres \
     (CloudNativePG, RDS, Cloud SQL)\").";

/// #3264 — WARN emitted when the preflight probe itself cannot run. The
/// probe is DIAGNOSTIC ONLY: the authoritative fail-closed gate is the
/// `CREATE EXTENSION` inside `INIT_SCHEMA`, which still aborts on any
/// failure, so an unreadable catalog degrades the MESSAGE (falling back to
/// SQLSTATE classification of the real error) and never the refusal.
pub(super) const MSG_PGVECTOR_PREFLIGHT_PROBE_FAILED: &str = "pgvector bootstrap preflight probe failed; falling back to SQLSTATE classification of \
     the INIT_SCHEMA error (the CREATE EXTENSION abort is unchanged)";

/// #3264 — ERROR emitted immediately before the classified bootstrap refusal.
pub(super) const MSG_PGVECTOR_PREFLIGHT_REFUSED: &str =
    "pgvector bootstrap preflight refused — see detail for the remedy";

/// #3264 — the `AvailableNeedsSuperuserCreate` advisory. Emitted as a WARN
/// by the bootstrap preflight and reused verbatim as the `ai-memory
/// doctor` WARNING note, so both surfaces say the same thing (tense-
/// neutral for exactly that reason).
///
/// This is deliberately NOT a refusal. `rolsuper` is not the privilege
/// oracle on managed PostgreSQL (see [`classify_pgvector_preflight`]), so
/// the authoritative gate stays the real `CREATE EXTENSION` inside
/// `INIT_SCHEMA`; if that genuinely comes back `42501`, the classified
/// [`PGVECTOR_DETAIL_NEEDS_SUPERUSER`] remedy is what aborts the boot.
pub const MSG_PGVECTOR_MAY_NEED_ADMIN_CREATE: &str = "pgvector is not installed in this \
     database and `pg_roles.rolsuper` is false for the connecting role. This is NOT a refusal: \
     bootstrap attempts `CREATE EXTENSION vector` regardless, because managed PostgreSQL \
     delegates extension creation to non-`rolsuper` admin roles (rds_superuser / \
     cloudsqlsuperuser / azure_pg_admin). If the server does refuse it, the boot aborts with a \
     classified SQLSTATE 42501 error carrying the one-time admin pre-create remedy.";

/// #3264 — render a server-supplied `current_database()` for an
/// operator-facing string.
///
/// The value is chosen by whoever created the database, not by this
/// daemon, and it lands in a `sudo -u postgres psql -d {DATABASE} -c
/// '...'` line the remedy invites an operator to paste into a SUPERUSER
/// shell — and in log lines. A name carrying a quote, a semicolon, a
/// newline or an ANSI escape could break out of that pasted command or
/// forge log output, so anything outside `[A-Za-z0-9_]` is rendered
/// ESCAPED (`Debug` escapes quotes, backslashes and control characters)
/// instead of verbatim. Legitimate names are unaffected.
pub fn render_database_for_operator(database: &str) -> String {
    if database_name_is_plain(database) {
        database.to_string()
    } else {
        format!("{database:?}")
    }
}

/// #3264 — classification of the pgvector bootstrap preflight. Produced by
/// the pure [`classify_pgvector_preflight`] decision table so the mapping
/// is unit-testable without a live PostgreSQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgvectorPreflight {
    /// `vector` is already installed in THIS database. Bootstrap proceeds
    /// unchanged: `CREATE EXTENSION IF NOT EXISTS vector` is a
    /// privilege-free no-op for any LOGIN role.
    Installed,
    /// The server has no `vector` extension available at all. The ONE
    /// preemptively-blocking class: no privilege and no platform admin
    /// role can conjure a `vector.so` the image never shipped.
    NotAvailableOnServer,
    /// Available on the server, not installed in this database, and
    /// `pg_roles.rolsuper` is false for the connecting role.
    ///
    /// NOT preemptively blocking: `rolsuper` is not the privilege oracle
    /// on managed PostgreSQL (see [`classify_pgvector_preflight`]).
    /// Bootstrap WARNs and proceeds; this verdict's classified detail is
    /// rendered only if the real `CREATE EXTENSION` then returns `42501`.
    AvailableNeedsSuperuserCreate,
    /// Available, not installed, and the connecting role IS a superuser —
    /// `INIT_SCHEMA` will create it. Bootstrap proceeds unchanged.
    AvailableCreatableProceed,
}

impl PgvectorPreflight {
    /// The classified detail TEMPLATE for the two FAULT classes; `None`
    /// for the two healthy classes.
    pub(super) const fn classified_template(self) -> Option<&'static str> {
        match self {
            Self::NotAvailableOnServer => Some(PGVECTOR_DETAIL_NOT_AVAILABLE),
            Self::AvailableNeedsSuperuserCreate => Some(PGVECTOR_DETAIL_NEEDS_SUPERUSER),
            Self::Installed | Self::AvailableCreatableProceed => None,
        }
    }

    /// Classified `BackendUnavailable` detail with `{DATABASE}`
    /// substituted, or `None` when this class names no fault.
    ///
    /// Carrying a detail is NOT the same as blocking bootstrap: the
    /// `AvailableNeedsSuperuserCreate` text is a post-hoc explanation of a
    /// real SQLSTATE `42501`, produced by [`classify_init_sql_error`] on
    /// the `INIT_SCHEMA` error path. See [`Self::preemptive_refusal_detail`]
    /// for the one class that refuses BEFORE the DDL runs.
    pub fn classified_detail(self, database: &str) -> Option<String> {
        let rendered = render_database_for_operator(database);
        self.classified_template()
            .map(|t| t.replace(PGVECTOR_DETAIL_DB_PLACEHOLDER, &rendered))
    }

    /// Classified detail for the ONE class that refuses bootstrap BEFORE
    /// the real `CREATE EXTENSION` is attempted; `None` for every other.
    ///
    /// Only `NotAvailableOnServer` (SQLSTATE `0A000`) qualifies: the
    /// server image ships no `vector.so`, so the DDL is certain to fail
    /// for every role and refusing early costs nothing. Every other
    /// verdict — including `AvailableNeedsSuperuserCreate` — lets the DDL
    /// be the gate, because `pg_roles.rolsuper` is not the privilege
    /// oracle on managed PostgreSQL and a preemptive refusal there is a
    /// FALSE refusal of a backend that boots fine (see
    /// [`classify_pgvector_preflight`]).
    ///
    /// The match is exhaustive on purpose: a new verdict cannot silently
    /// inherit either disposition.
    pub fn preemptive_refusal_detail(self, database: &str) -> Option<String> {
        match self {
            Self::NotAvailableOnServer => self.classified_detail(database),
            Self::Installed
            | Self::AvailableNeedsSuperuserCreate
            | Self::AvailableCreatableProceed => None,
        }
    }

    /// Stable machine label for the `doctor` / `schema-init` surfaces.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Installed => "installed",
            Self::NotAvailableOnServer => "not_available_on_server",
            Self::AvailableNeedsSuperuserCreate => "available_needs_superuser_create",
            Self::AvailableCreatableProceed => "available_creatable",
        }
    }
}

/// #3264 — the pure decision table. `available` is "the server offers a
/// usable `vector` extension", `installed` is "it is installed in THIS
/// database", `rolsuper` is `pg_roles.rolsuper` for `current_user`.
///
/// `installed` wins outright: an installed extension makes the bootstrap
/// `CREATE EXTENSION IF NOT EXISTS` privilege-free regardless of what the
/// availability catalog or the role's superuser bit say.
///
/// **`rolsuper` is a HINT, never a refusal oracle.** Every managed
/// PostgreSQL delegates extension creation to a role that is NOT
/// `rolsuper` — RDS / Aurora (`rds_superuser`), Cloud SQL
/// (`cloudsqlsuperuser`), Azure Database for PostgreSQL (`azure_pg_admin`),
/// and the DO / Neon / Timescale / Aiven equivalents — so
/// `rolsuper = false` does NOT mean `CREATE EXTENSION vector` will fail.
/// [`PgvectorPreflight::AvailableNeedsSuperuserCreate`] therefore only
/// downgrades the boot to a WARN; the authoritative gate is the real DDL,
/// whose `42501` is mapped back onto this same verdict by
/// [`classify_init_sql_error`]. Refusing on `rolsuper` alone would fail a
/// fresh managed deployment that works.
pub(crate) const fn classify_pgvector_preflight(
    available: bool,
    installed: bool,
    rolsuper: bool,
) -> PgvectorPreflight {
    if installed {
        PgvectorPreflight::Installed
    } else if !available {
        PgvectorPreflight::NotAvailableOnServer
    } else if rolsuper {
        PgvectorPreflight::AvailableCreatableProceed
    } else {
        PgvectorPreflight::AvailableNeedsSuperuserCreate
    }
}

/// #3264 — map an `INIT_SCHEMA` driver error onto a classified pgvector
/// fault, or `None` to keep the existing opaque `init schema: {e}` form.
///
/// The preflight verdict is required as CORROBORATION, because `42501`
/// (`insufficient_privilege`) is not pgvector-specific: on PG15+ a role
/// without `CREATE` on schema `public` gets the same SQLSTATE from
/// `CREATE TABLE`. Naming pgvector there would be a WRONG diagnosis, so
/// the classification fires only when the preflight either could not run
/// (probe failure, or the schema-AHEAD hatch skipped it — the SQLSTATE is
/// then the only evidence there is) or agrees with it.
///
/// The `42501` corroboration arm is the PRIMARY path for the managed /
/// CloudNativePG role shape: the connect path no longer refuses on
/// `AvailableNeedsSuperuserCreate`, it records that verdict and lets the
/// DDL run, so a genuine privilege refusal arrives here with the
/// preflight already agreeing. `0A000` reaches here only from the probe-
/// failure / schema-AHEAD arms, since an observed `NotAvailableOnServer`
/// is refused before `INIT_SCHEMA` is issued at all.
pub(crate) fn classify_init_sql_error(
    sqlstate: Option<&str>,
    preflight: Option<PgvectorPreflight>,
) -> Option<PgvectorPreflight> {
    let code = sqlstate?;
    let candidate = if code == PG_SQLSTATE_FEATURE_NOT_SUPPORTED {
        PgvectorPreflight::NotAvailableOnServer
    } else if code == PG_SQLSTATE_INSUFFICIENT_PRIVILEGE {
        PgvectorPreflight::AvailableNeedsSuperuserCreate
    } else {
        return None;
    };
    match preflight {
        None => Some(candidate),
        Some(observed) if observed == candidate => Some(candidate),
        Some(_) => None,
    }
}

/// #3264 — catalog facts behind [`classify_pgvector_preflight`], shared by
/// the bootstrap preflight, `ai-memory schema-init --json` and
/// `ai-memory doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgvectorPreflightFacts {
    /// The server offers a usable `vector` extension.
    pub available: bool,
    /// `vector` is installed in this database.
    pub installed: bool,
    /// `pg_roles.rolsuper` for `current_user`, or `false` when the role
    /// has no `pg_roles` row. A HINT, not a privilege oracle — see
    /// [`classify_pgvector_preflight`].
    pub role_is_superuser: bool,
    /// `current_user` holds USAGE on `ag_catalog` (false when AGE is not
    /// installed at all).
    pub age_catalog_usage: bool,
    /// `current_database()`, or [`PG_UNKNOWN_DATABASE`].
    pub database: String,
}

impl PgvectorPreflightFacts {
    /// Run the decision table over these facts.
    pub const fn verdict(&self) -> PgvectorPreflight {
        classify_pgvector_preflight(self.available, self.installed, self.role_is_superuser)
    }
}

/// #3264 — pgvector extension name. One spelling for the availability
/// probe, the version probe and the `ai-memory doctor` report row.
pub const PGVECTOR_EXTENSION_NAME: &str = "vector";

/// v1.0.0 #3519 (pm-v3.1 literal de-dup) — release EVERY advisory lock held in
/// this session. Preferred over `pg_advisory_unlock($1)`: it also drops any
/// lock a migration body acquired on the way through, so a lock connection can
/// never be closed still holding one.
pub(super) const SQL_UNLOCK_ALL_ADVISORY_LOCKS: &str = "SELECT pg_advisory_unlock_all()";

// pm-v3.1 hardcoded-literal ratchet: a string spelled 2+ times in this file is named once.
pub(super) const SITE_ENTITY_GET_BY_ALIAS: &str = "entity_get_by_alias";
pub(super) const SITE_LIST_PENDING_ACTIONS: &str = "list_pending_actions";

/// Default embedding column dimension used when the caller doesn't pass
/// `--embedding-dim` to `ai-memory schema-init`. Matches the v0.7.0
/// baseline schema (`MiniLmL6V2` embedder = 384). Operators upgrading
/// to a 768-dim embedder (`nomic_embed_v15`) must pass the matching
/// `--embedding-dim 768` flag.
pub const DEFAULT_EMBEDDING_DIM: u32 = 384;

/// Supported embedding column dimensions. Mirrors the values returned
/// by `EmbeddingModel::dim()` for the two compiled-in embedders
/// (MiniLmL6V2 = 384, NomicEmbedV15 = 768). The migration helper
/// rejects any other value with a clear error so an operator typo
/// doesn't leave the schema in an unusable state.
///
/// # v1.0.0 [#2626] — why this list is not simply WIDENED
///
/// A high-dim API model (`google/gemini-embedding-2` = 3072,
/// `text-embedding-3-large` = 3072) resolves its NATIVE width from the
/// compiled `KNOWN_EMBEDDING_DIMS` table, so a node configured purely by
/// environment used to arrive here asking for `vector(3072)` against a fleet
/// standardised on `vector(768)`. The answer is NOT to add 3072 to this list:
///
/// * **pgvector's ANN indexes cap out at 2000 dimensions.** `hnsw` and
///   `ivfflat` both refuse a column wider than that, so a `vector(3072)`
///   column is UNINDEXABLE — every semantic recall would degrade to a
///   sequential scan over the whole corpus, silently, with no error anywhere.
///   Widening the list would trade a loud refusal for an invisible cliff.
/// * **The fleet's width is a deliberate, load-bearing choice.** Matryoshka
///   models truncate server-side at the requested `dimensions`, which is
///   exactly how a 3072-native model is made to fit a `vector(768)` schema
///   ([`crate::config::ResolvedEmbeddings::requested_dim`]). The fix is to
///   let the operator EXPRESS 768 on the env path
///   ([`crate::config::ENV_EMBED_DIM`], added by #2626), not to let a node
///   mint an incompatible column.
///
/// So an unsupported dim stays a boot-time REFUSAL — see
/// [`unsupported_embedding_dim`] for the message, which names the two knobs
/// that can express the intended width.
///
/// [#2626]: https://github.com/alphaonedev/ai-memory-mcp/issues/2626
pub(super) const SUPPORTED_EMBEDDING_DIMS: &[i32] = &[384, 768];

/// v1.0.0 #2626 — the boot-time refusal for a dim this schema cannot carry.
///
/// Pre-fix the message was `unsupported embedding dim 3072: expected one of
/// [384, 768]` — true, and useless: it named no knob, because at the time NO
/// env var could express the dim at all, so an env-configured operator had
/// nowhere to go. It now names both knobs and the mechanism, so the refusal
/// is actionable on the first read.
pub(super) fn unsupported_embedding_dim(dim: u32) -> StoreError {
    StoreError::InvalidInput {
        detail: format!(
            "unsupported embedding dim {dim}: this postgres schema declares \
             vector({SUPPORTED_EMBEDDING_DIMS:?}) columns and REFUSES to bootstrap at any \
             other width (pgvector's hnsw/ivfflat indexes cap at 2000 dimensions, so a \
             wider column would be unindexable and every semantic recall would silently \
             become a sequential scan). This is usually a high-dim API model resolving its \
             NATIVE width from the compiled model table. Pin the width your fleet's \
             columns actually use with {} (env) or `[embeddings].dim` (config file) — for \
             a Matryoshka-capable model the vendor then truncates server-side and the \
             vectors fit. See issue #2626.",
            ai_memory_security::config::ENV_EMBED_DIM
        ),
    }
}

/// Placeholder substituted in `postgres_schema.sql` at connect time.
/// The schema file embeds `vector({EMBEDDING_DIM})` everywhere a
/// dim-bearing column is declared (currently `memories.embedding` and
/// `archived_memories.embedding`); [`PostgresStore::connect_with_dim`]
/// runs a single `str::replace` over the bundled template before
/// executing.
pub(super) const EMBEDDING_DIM_PLACEHOLDER: &str = "{EMBEDDING_DIM}";

/// Substitute the embedding-dim placeholder in the bundled schema
/// template. Pulled out as a free function so the unit test can exercise
/// it without a running Postgres. Returns a fresh `String` — callers
/// pass the result straight to `sqlx::raw_sql`.
#[must_use]
pub fn render_schema_sql(template: &str, dim: u32) -> String {
    template.replace(EMBEDDING_DIM_PLACEHOLDER, &dim.to_string())
}

/// #9933 — `memories.embedding` declared dim read on `conn` (a transaction
/// holding the conversion lock, or a pooled connection).
/// [`PostgresStore::current_embedding_dim`] delegates here.
pub(super) async fn current_embedding_dim_on(
    conn: &mut sqlx::PgConnection,
) -> StoreResult<Option<i32>> {
    // #9963 — resolve `memories` through the session search_path, exactly
    // as the unqualified LOCK / ALTER / COUNT of the conversion do, so the
    // check and the use name one table. NULL (no such table) gives no row.
    let row: Option<(i32,)> = sqlx::query_as(SQL_MEMORIES_EMBEDDING_ATTTYPMOD)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| to_store_err("read memories.embedding atttypmod", e))?;
    Ok(row.map(|(t,)| t))
}

/// #9933 — stored embeddings (live plus archived) on `conn`. Checked add:
/// two row counts cannot overflow `i64` in practice, but a wrap would turn a
/// refusal into a conversion.
pub(super) async fn count_embeddings_at_risk_on(conn: &mut sqlx::PgConnection) -> StoreResult<i64> {
    let live: i64 = sqlx::query_scalar(ai_memory_core::SQL_COUNT_EMBEDDED_MEMORIES)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| to_store_err("count memories.embedding non-null", e))?;
    let archived: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM archived_memories WHERE embedding IS NOT NULL")
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| to_store_err("count archived_memories.embedding non-null", e))?;
    live.checked_add(archived)
        .ok_or_else(|| StoreError::InvalidInput {
            detail: format!("stored embedding count overflows i64 ({live} + {archived})"),
        })
}

/// #8259 — read the PostgreSQL corpus's declared `memories.embedding`
/// dimension together with the count of stored (live + archived) non-NULL
/// vectors on a single pooled connection.
///
/// Returns `(None, 0)` when `memories.embedding` does not yet exist (an
/// unbootstrapped database) so `ai-memory doctor` does not fail on a fresh
/// target before `schema-init`.
///
/// # Errors
///
/// Returns [`StoreError::BackendUnavailable`] if the catalog or count query
/// fails, or [`StoreError::InvalidInput`] if the live + archived count
/// overflows `i64`.
pub async fn probe_embedding_dim_corpus(pool: &sqlx::PgPool) -> StoreResult<(Option<i32>, i64)> {
    let mut conn = pool
        .acquire()
        .await
        .map_err(|e| to_store_err("acquire connection to probe embedding dim corpus", e))?;
    let stored = current_embedding_dim_on(&mut conn).await?;
    let Some(dim) = stored else {
        return Ok((None, 0));
    };
    let at_risk = count_embeddings_at_risk_on(&mut conn).await?;
    Ok((Some(dim), at_risk))
}

/// v0.7.0 M4 — default connection-level `statement_timeout` (seconds)
/// applied to every postgres connection in the pool. 30s bounds the
/// outer envelope of any single query so a pathological `pg_sleep(60)`,
/// a runaway recursive CTE, or an unbounded sequential scan cannot
/// wedge a connection for the whole pool. Operators with intentionally
/// long maintenance queries from the daemon (`schema-init
/// --embedding-dim`, the AGE seed) override via
/// `AppConfig::postgres_statement_timeout_secs`. Setting the value to
/// 0 disables the limit (postgres `SET` semantics).
pub const DEFAULT_STATEMENT_TIMEOUT_SECS: u64 = 30;

/// v0.7.0 M4 companion — paired `lock_timeout` (seconds). Lock waits
/// over this threshold abort with `lock_not_available` instead of
/// blocking forever behind a DDL or a long-running competing txn. 5s
/// is the standard "I'd rather fail fast than hang" envelope; operators
/// can disable it by setting `postgres_statement_timeout_secs = 0`,
/// which also drops the lock_timeout.
pub const DEFAULT_LOCK_TIMEOUT_SECS: u64 = 5;

/// #3276 — TTL (milliseconds) for the WRITE-gate durable record-stop
/// re-check on postgres. Within this window a write rides the process-local
/// cache (one acquire-load, no DB round-trip); once per window a single
/// elected writer re-derives the durable state from the `signed_events`
/// chain and reconciles the cache. This bounds the fleet-wide effect
/// latency of a stop engaged by ANOTHER daemon: `≤ TTL + one chain-read
/// latency`, honored WITHOUT a reconnect and WITHOUT a per-write DB read.
/// Steady-state overhead is ~one cheap chain read per TTL window per
/// process. Smaller = faster fleet-wide freeze but more chain reads;
/// 1000 ms trades a ~1 s cross-pool window for at most ~1 read/s/pool.
/// The same-process effect latency is unchanged (an actuation flips the
/// shared cache synchronously); this constant governs only cross-pool
/// propagation via the durable chain.
///
/// Exposed so the #3276 live-PG parity test can pin the exact window rather
/// than hard-coding a magic sleep duration.
pub const RECORD_STOP_REFRESH_TTL_MS: u64 = 1000;

/// #3276 — milliseconds since [`RECORD_STOP_REFRESH_EPOCH`], saturating at
/// [`u64::MAX`] (a process would need to run ~584 million years to reach it).
pub(super) fn record_stop_refresh_now_ms() -> u64 {
    // `as_millis` returns `u128`; narrow via `try_from` (never `as`), and on
    // the impossible overflow saturate high so the value only ever appears
    // "stale" (forcing a re-check), never spuriously "fresh".
    u64::try_from(RECORD_STOP_REFRESH_EPOCH.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// #1628 — wire-pinned refusal text for legacy rows with no
/// `metadata.agent_id` stamp (write-path verbs). One declaration site
/// per pm-v3.1; consumed by the caller-owns mutation gate.
pub(super) const REASON_UNSTAMPED_TENANT_WRITE: &str =
    "memory has no agent_id stamp; tenant writes refused (use admin path)";
/// #1628 — delete-verb sibling of [`REASON_UNSTAMPED_TENANT_WRITE`].
pub(super) const REASON_UNSTAMPED_TENANT_DELETE: &str =
    "memory has no agent_id stamp; tenant deletes refused (use admin path)";
/// #3193 — archive-verb sibling of [`REASON_UNSTAMPED_TENANT_WRITE`].
/// `archive_by_ids` is a caller-scoped MUTATION (cold-store copy + hard
/// delete of the live row), so it takes the same postgres unstamped-row
/// posture the write/delete verbs take (REFUSE — see #3124 for the
/// cross-backend policy decision). Refusing leaves the row LIVE, so the
/// fail-closed arm can never lose data.
pub(super) const REASON_UNSTAMPED_TENANT_ARCHIVE: &str =
    ai_memory_core::errors::msg::REASON_UNSTAMPED_TENANT_ARCHIVE;
/// Shared refusal text for owner-level governance actions with no resolvable owner.
pub(super) const MSG_OWNER_ACTION_NO_RESOLVABLE_OWNER: &str =
    "owner-level action has no resolvable owner";

/// v0.8.1 W1 (#1821 / gap G29) + #1844 — postgres parity for the sqlite
/// `db::insert` / `insert_if_newer` credential REDACT backstop. Returns a
/// redacted clone when [`crate::secret_screen::redact_memory_for_storage`]
/// detects credential material in `content`, `title`, any `tag`, or a
/// metadata string-leaf value (minus the crypto/system carve-out), else
/// `None` (caller keeps the original `&Memory`). #8855 round 2 (ruling
/// (e)): a row whose redacted copy still screens as a hit is refused with
/// `StoreError::InvalidInput` (the exact reason), so no row is stored.
pub(super) fn screen_storage_memory(memory: &Memory) -> StoreResult<Option<Memory>> {
    ai_memory_security::secret_screen::redact_memory_for_storage_checked(memory).map_err(
        |refusal| StoreError::InvalidInput {
            detail: refusal.to_string(),
        },
    )
}

/// What one Postgres link write does (rust-1-98 CBC-02).
#[derive(Clone, Copy)]
pub(super) enum PgLinkWrite<'a> {
    /// A fresh link: signed when the keypair can sign, else `unsigned`.
    Sign(Option<&'a ai_memory_security::identity::keypair::AgentKeypair>),
    /// A restored link at the level the destination proved (#10388),
    /// behind the gate set its lane runs (#10414 F3).
    Restore(
        ai_memory_core::models::AttestLevel,
        ai_memory_sal::sal_portability::link_restore_pure::LinkRestoreGates,
    ),
}

/// Default per-connection `sqlx` prepared statement cache capacity for
/// [`PostgresStore`] (`#10749`). `sqlx`'s built-in default of 100 thrashes
/// across ~533 distinct SQL call sites under mixed recall, write, governance,
/// and KG traffic; 1024 keeps the active statement working set resident per
/// connection while preserving any explicit `statement-cache-capacity=<N>`
/// query parameter in the DSN (such as `0` for PgBouncer transaction pooling).
pub const PG_STATEMENT_CACHE_CAPACITY: usize = 1024;

/// Apply [`PG_STATEMENT_CACHE_CAPACITY`] to parsed [`PgConnectOptions`] unless
/// the operator explicitly pinned `statement-cache-capacity` in the DSN query
/// string (for example `statement-cache-capacity=0` under PgBouncer
/// transaction-mode pooling).
#[must_use]
pub fn apply_default_statement_cache_capacity(
    url: &str,
    options: PgConnectOptions,
) -> PgConnectOptions {
    let has_explicit_capacity = url::Url::parse(url).ok().is_some_and(|parsed| {
        parsed
            .query_pairs()
            .any(|(k, _)| k == "statement-cache-capacity")
    });
    if has_explicit_capacity {
        options
    } else {
        options.statement_cache_capacity(PG_STATEMENT_CACHE_CAPACITY)
    }
}
