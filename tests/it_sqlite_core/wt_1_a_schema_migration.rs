// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 WT-1-A — schema v36 atomisation foundation regression tests.
//!
//! Pins the migration contract for the first hard prereq of WT-1-B
//! through WT-1-G. Asserts:
//!
//! 1. Fresh-DB migrate lands `memories.atomised_into` + `memories.atom_of`
//!    columns with the right types and the supporting partial indexes.
//! 2. The migration ladder is idempotent — running migrate twice on the
//!    same DB is a no-op (`schema_version` stays at 36).
//! 3. Pre-existing rows seeded at v35 are preserved verbatim through
//!    the v36 upgrade, with the new columns landing as NULL.
//! 4. The new `MemoryLinkRelation::DerivesFrom` variant round-trips
//!    through `Display` and `FromStr`.
//! 5. The extended `memory_links.relation` CHECK constraint accepts
//!    `'derives_from'` and still rejects bogus values.
//! 6. The `/api/v1/capabilities` endpoint reports `db_schema_version
//!    == 36` (extends the s75 test pattern in
//!    `tests/s75_capabilities_db_schema_version.rs`).

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

#[allow(unused_imports)]
use common::tmp_retain;
use std::sync::Arc;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::models::link::MemoryLinkRelation;
use ai_memory::store::MemoryStore;
use ai_memory::store::sqlite::SqliteStore;
use rusqlite::Connection;
use serde_json::Value;
use tokio::sync::{Mutex, Notify, RwLock};

#[allow(unused_imports)]
use crate::common;
use common::free_port;

// -------------------------------------------------------------------
// Helpers
// -------------------------------------------------------------------

/// Probe whether `column` exists on `table`. Mirrors the inline helper
/// in `src/storage/migrations.rs::tests::column_exists` so we can
/// validate post-migrate schema shape without reaching into the crate-
/// private helper.
fn column_exists(conn: &Connection, table: &str, column: &str) -> bool {
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&sql).expect("PRAGMA prepare");
    let names: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .expect("PRAGMA query")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("collect col names");
    names.iter().any(|n| n == column)
}

fn index_exists(conn: &Connection, index_name: &str) -> bool {
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?1",
        rusqlite::params![index_name],
        |row| row.get::<_, i64>(0),
    )
    .is_ok_and(|c| c > 0)
}

/// Open a fresh sqlite DB through `db::open` (which applies the full
/// migration ladder). Returns the `Connection` plus the holding
/// `SidecarTempFile` so the file outlives the connection.
fn fresh_db_via_open() -> (Connection, crate::tmp_retain::SidecarTempFile) {
    let tmp = crate::tmp_retain::SidecarTempFile::new().expect("tempfile");
    let conn = ai_memory::db::open(tmp.path()).expect("db::open applies migrations");
    (conn, tmp)
}

// -------------------------------------------------------------------
// Migration shape & idempotency
// -------------------------------------------------------------------

#[test]
fn test_migration_v36_applies_cleanly() {
    // Fresh DB through the full migrate ladder; the two new columns
    // must be present with the expected types, and the partial
    // indexes must exist.
    let (conn, _tmp) = fresh_db_via_open();

    assert!(
        column_exists(&conn, "memories", "atomised_into"),
        "v36: memories.atomised_into must exist after migrate"
    );
    assert!(
        column_exists(&conn, "memories", "atom_of"),
        "v36: memories.atom_of must exist after migrate"
    );

    // Type sanity: PRAGMA returns the declared type. atomised_into is
    // INTEGER, atom_of is TEXT (matches the existing `memories.id`
    // column type).
    let atomised_into_type: String = conn
        .query_row(
            "SELECT type FROM pragma_table_info('memories') WHERE name='atomised_into'",
            [],
            |r| r.get(0),
        )
        .expect("query atomised_into type");
    assert_eq!(
        atomised_into_type.to_uppercase(),
        "INTEGER",
        "v36: atomised_into must be INTEGER; got {atomised_into_type}"
    );

    let atom_of_type: String = conn
        .query_row(
            "SELECT type FROM pragma_table_info('memories') WHERE name='atom_of'",
            [],
            |r| r.get(0),
        )
        .expect("query atom_of type");
    assert_eq!(
        atom_of_type.to_uppercase(),
        "TEXT",
        "v36: atom_of must be TEXT (matches memories.id); got {atom_of_type}"
    );

    assert!(
        index_exists(&conn, "idx_memories_atom_of"),
        "v36: idx_memories_atom_of must exist"
    );
    assert!(
        index_exists(&conn, "idx_memories_atomised_into"),
        "v36: idx_memories_atomised_into must exist"
    );

    // Schema version stamp matches the binary's CURRENT_SCHEMA_VERSION.
    let v: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |r| r.get(0),
        )
        .expect("read schema_version");
    // The migration ladder reaches v42 in current HEAD; it passes through
    // v36 (WT-1-A atomisation foundation) on its way there, so the v36
    // column + index probes above still exercise WT-1-A's migration step.
    // Final stamped version tracks `CURRENT_SCHEMA_VERSION` in
    // src/storage/migrations.rs:
    //   v37 (QW-2 persona substrate) → v38 (Form 4 source-uri provenance)
    //   → v39 (Form 5 confidence calibration shadow table)
    //   → v40 (Cluster C signed-events DLQ, issue #767 SEC-3)
    //   → v41 (Cluster G shadow-retention denormalised column + compound index)
    //   → v42 (Polish #781 PERF-8 auto_persona mentioned_entity_id column)
    //   → v43 (Persona Signing Pipeline #813 atomicity triggers on
    //          memory_links.(attest_level, signature))
    //   → v44 (#228 — E2E content encryption: additive
    //          memories.encrypted_envelope BLOB NULL column).
    // When CURRENT_SCHEMA_VERSION bumps, update this assertion in lockstep.
    assert_eq!(
        v,
        ai_memory::db::current_schema_version_for_tests(),
        "v36→current: schema_version must be stamped at CURRENT_SCHEMA_VERSION \
         (migration ladder passes through v36 on its way to the current head)"
    );
}

#[test]
fn test_migration_v36_idempotent() {
    // Re-opening the same DB file runs migrate() a second time. The
    // fast-path early-return at the top of migrate() should short-
    // circuit because version >= CURRENT_SCHEMA_VERSION.
    let tmp = crate::tmp_retain::SidecarTempFile::new().expect("tempfile");
    let conn1 = ai_memory::db::open(tmp.path()).expect("first open");
    let v1: i64 = conn1
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |r| r.get(0),
        )
        .expect("read v1");
    drop(conn1);

    // Re-open — migrate runs again, must be a no-op.
    let conn2 = ai_memory::db::open(tmp.path()).expect("second open");
    let v2: i64 = conn2
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |r| r.get(0),
        )
        .expect("read v2");

    // The migration ladder reaches v48 (#933 federation_push_dlq
    // table, 2026-05-20); pass-through v36 still exercises WT-1-A's
    // atomisation migration. Tracks `CURRENT_SCHEMA_VERSION` in
    // src/storage/migrations.rs — bump this assertion when the const
    // moves so schema bumps stay explicit.
    assert_eq!(v1, ai_memory::db::current_schema_version_for_tests());
    assert_eq!(
        v1, v2,
        "current schema: migrate is not idempotent — version drifted"
    );

    // Columns + indexes still present after replay.
    assert!(column_exists(&conn2, "memories", "atomised_into"));
    assert!(column_exists(&conn2, "memories", "atom_of"));
    assert!(index_exists(&conn2, "idx_memories_atom_of"));
    assert!(index_exists(&conn2, "idx_memories_atomised_into"));
}

#[test]
fn test_migration_v36_preserves_existing_data() {
    // Seed 100 memories on a fresh DB (already at v36), then verify
    // every row survives a second `db::open` call (which runs migrate
    // again) with NULL atomised_into + atom_of. We can't easily
    // synthesise a "real" v35 DB because the SCHEMA constant already
    // ships at v36 — but the contract we care about is "legacy rows
    // (those without atomised_into/atom_of explicitly set) preserve
    // their identity through the migration". Inserting 100 rows
    // WITHOUT touching the new columns reproduces that exact
    // scenario on a fresh DB; the columns default to NULL and the
    // row count stays stable across replay.
    let tmp = crate::tmp_retain::SidecarTempFile::new().expect("tempfile");
    let conn = ai_memory::db::open(tmp.path()).expect("first open");

    for i in 0..100 {
        conn.execute(
            "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
             VALUES (?1, 'mid', 'wt-1-a', ?2, 'body', '2026-05-14T00:00:00Z', '2026-05-14T00:00:00Z')",
            rusqlite::params![format!("m-{i:03}"), format!("title-{i:03}")],
        )
        .expect("seed row");
    }
    drop(conn);

    // Re-open: migrate is a no-op but the file path is real, so the
    // 100 rows must round-trip. Also assert atomised_into + atom_of
    // are NULL on every row.
    let conn = ai_memory::db::open(tmp.path()).expect("re-open after seed");
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
        .expect("count");
    assert_eq!(count, 100, "v36: row preservation broken");

    let with_atomised_into: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE atomised_into IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .expect("count atomised_into");
    assert_eq!(
        with_atomised_into, 0,
        "v36: legacy-seeded rows must have NULL atomised_into"
    );

    let with_atom_of: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE atom_of IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .expect("count atom_of");
    assert_eq!(
        with_atom_of, 0,
        "v36: legacy-seeded rows must have NULL atom_of"
    );
}

// -------------------------------------------------------------------
// MemoryLinkRelation::DerivesFrom — round-trip
// -------------------------------------------------------------------

#[test]
fn test_relation_derives_from_serialises() {
    // Display impl: the variant prints as the canonical snake_case
    // wire string.
    assert_eq!(
        format!("{}", MemoryLinkRelation::DerivesFrom),
        "derives_from"
    );
    assert_eq!(MemoryLinkRelation::DerivesFrom.as_str(), "derives_from");

    // FromStr impl: the canonical wire string parses back to the variant.
    let parsed = MemoryLinkRelation::from_str("derives_from").expect("parse derives_from");
    assert_eq!(parsed, MemoryLinkRelation::DerivesFrom);

    // serde round-trip through JSON to pin the wire format.
    let json = serde_json::to_string(&MemoryLinkRelation::DerivesFrom).expect("serialize");
    assert_eq!(json, r#""derives_from""#);
    let de: MemoryLinkRelation = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(de, MemoryLinkRelation::DerivesFrom);

    // Make sure `derives_from` and `derived_from` are NOT aliases.
    // The two relations are semantically distinct (atomisation
    // provenance vs. consolidation provenance) and a slip between
    // them would silently mis-tag wiring.
    assert_ne!(
        MemoryLinkRelation::from_str("derives_from"),
        MemoryLinkRelation::from_str("derived_from"),
        "v36: derives_from must not alias derived_from"
    );
}

// -------------------------------------------------------------------
// CHECK constraint extension
// -------------------------------------------------------------------

#[test]
fn test_relation_derives_from_check_constraint() {
    // The v36 migration extends the closed-taxonomy CHECK on
    // `memory_links.relation` to admit `derives_from` (atomisation
    // provenance). Bogus values must still fail.
    let (conn, _tmp) = fresh_db_via_open();

    // Seed two memories so FKs are satisfiable.
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
         VALUES ('parent', 'mid', 'wt-1-a', 'parent-title', 'body', '2026-05-14T00:00:00Z', '2026-05-14T00:00:00Z')",
        [],
    )
    .expect("seed parent");
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
         VALUES ('atom-1', 'mid', 'wt-1-a', 'atom-title', 'body', '2026-05-14T00:00:00Z', '2026-05-14T00:00:00Z')",
        [],
    )
    .expect("seed atom");

    // Accepted: `derives_from`.
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
         VALUES ('atom-1', 'parent', 'derives_from', '2026-05-14T00:00:00Z')",
        [],
    )
    .expect("v36: CHECK must accept 'derives_from'");

    // The pre-v36 closed set must still be accepted.
    for rel in [
        "related_to",
        "supersedes",
        "contradicts",
        "derived_from",
        "reflects_on",
    ] {
        // Use a new (source, target, relation) PK tuple for each
        // relation so the PK constraint doesn't trip first. We
        // re-use the same row pair; the `relation` column is part
        // of the PK so each insert is unique.
        conn.execute(
            "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
             VALUES ('atom-1', 'parent', ?1, '2026-05-14T00:00:00Z')",
            rusqlite::params![rel],
        )
        .unwrap_or_else(|e| panic!("v36: CHECK must still accept '{rel}'; got error: {e:?}"));
    }

    // Rejected: an off-taxonomy value still fails the CHECK.
    let err = conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
         VALUES ('atom-1', 'parent', 'bogus', '2026-05-14T00:00:00Z')",
        [],
    );
    assert!(
        err.is_err(),
        "v36: CHECK must still reject off-taxonomy 'bogus' relation"
    );
    let msg = format!("{}", err.unwrap_err());
    assert!(
        msg.to_lowercase().contains("check"),
        "v36: bogus rejection must mention CHECK; got: {msg}"
    );
}

// -------------------------------------------------------------------
// Capabilities endpoint — extends s75 pattern.
// -------------------------------------------------------------------

fn build_sqlite_app_state() -> (AppState, crate::tmp_retain::SidecarTempFile) {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch sqlite");
    let path = std::path::PathBuf::from(":memory:");
    let db: Db = Arc::new(Mutex::new((conn, path, ResolvedTtl::default(), true)));
    let tmp = crate::tmp_retain::SidecarTempFile::new().expect("tempfile for SqliteStore");
    let store: Arc<dyn MemoryStore> =
        Arc::new(SqliteStore::open(tmp.path()).expect("open SqliteStore"));
    let state = AppState {
        db,
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store,
        #[cfg(not(feature = "sal"))]
        _phantom: std::marker::PhantomData,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
        replay_cache: std::sync::Arc::new(ai_memory::identity::replay::ReplayCache::default()),

        verify_require_nonce: false,
        federation_nonce_cache: std::sync::Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(Vec::new()),
        rule_cache: std::sync::Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: std::sync::Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    (state, tmp)
}

#[tokio::test(flavor = "multi_thread")]
async fn test_capabilities_db_schema_version_reports_36() {
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    let (app_state, _tmp) = build_sqlite_app_state();

    let shutdown = Arc::new(Notify::new());
    let shutdown_for_daemon = shutdown.clone();
    let addr_for_daemon = addr.clone();
    let handle = tokio::spawn(async move {
        ai_memory::daemon_runtime::serve_http_with_shutdown(
            &addr_for_daemon,
            api_key_state,
            app_state,
            shutdown_for_daemon,
        )
        .await
    });

    // v1.0.0 #3140 — was a bare `reqwest::get` inside a `for _ in 0..50` loop:
    // an unbounded probe against a daemon that accepts and then stalls parks
    // the test forever, because the loop counts iterations, not wall-clock.
    common::wait_for_http_ready(&addr, common::IN_PROCESS_READY_TIMEOUT)
        .await
        .expect("WT-1-A: in-process HTTP daemon never bound");

    let client = common::bounded_test_client();
    let caps: Value = client
        .get(format!("http://{addr}/api/v1/capabilities"))
        .send()
        .await
        .expect("capabilities GET")
        .json()
        .await
        .expect("capabilities body");

    let v = caps
        .get("db_schema_version")
        .and_then(Value::as_i64)
        .expect("WT-1-A: db_schema_version must be a JSON integer");

    // v0.7.0 refactor PR-1 (#793) — schema-pins SSOT. Pin against the
    // canonical constant (re-exported as
    // `ai_memory::db::current_schema_version_for_tests()`) so the next
    // schema bump touches ONE constant instead of N test fixtures.
    let expected = ai_memory::db::current_schema_version_for_tests();
    assert_eq!(
        v, expected,
        "WT-1-A capabilities.db_schema_version must equal the canonical \
         CURRENT_SCHEMA_VERSION ({expected}); drift here means the \
         migrate ladder skipped a step or the SAL `schema_version()` \
         lookup is reading the wrong source."
    );

    shutdown.notify_one();
    // v1.0.0 #3140 — bounded join (mirrors `tests/serve_postgres_smoke.rs`): an
    // unbounded `handle.await` parks the test for the whole job cap if the
    // daemon never observes the notify.
    let joined = tokio::time::timeout(common::DAEMON_SHUTDOWN_TIMEOUT, handle).await;
    assert!(
        joined.is_ok(),
        "daemon task did not terminate within {:?} of shutdown notify (WT-1-A, #3140)",
        common::DAEMON_SHUTDOWN_TIMEOUT
    );
}

/// v0.7.0 #1112 — v49 archive-column-carry migration idempotency pin.
///
/// Per `docs/reference/ARCHITECTURE_REFERENCE.md` §Architecture: v49 added 14 nullable columns to
/// `archived_memories` (`reflection_depth`, `atomised_into`,
/// `atom_of`, `memory_kind`, `entity_id`, `persona_version`,
/// `citations`, `source_uri`, `source_span`, `confidence_source`,
/// `confidence_signals`, `confidence_decayed_at`,
/// `mentioned_entity_id`, `version`) per #1025 so archive → restore
/// is lossless for the full v0.7.0 Memory shape.
///
/// The audit lens (SR-6 lens 5) requires every migrate_vN to have:
///   1. Forward migration test (existing `test_migration_v36_*` family
///      pins the chain converging on `CURRENT_SCHEMA_VERSION`).
///   2. Idempotent re-run on an already-stamped DB.
///   3. No duplicate columns on `PRAGMA table_info(archived_memories)`
///      after replay.
///
/// This test pins (2) + (3) for the v49 ladder specifically. A future
/// regression that drops the `if version < 49` guard or that re-runs
/// the `ALTER TABLE archived_memories ADD COLUMN` statements
/// unconditionally would fail this pin.
#[test]
fn v49_migration_idempotent_on_replay_1112() {
    let tmp = crate::tmp_retain::SidecarTempFile::new().expect("tempfile");
    let conn1 = ai_memory::db::open(tmp.path()).expect("first open");
    let v1: i64 = conn1
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |r| r.get(0),
        )
        .expect("read v1");
    assert!(
        v1 >= 49,
        "#1112: fresh open MUST stamp schema at v49 or higher (got {v1})"
    );

    // Snapshot archived_memories columns BEFORE replay.
    let cols_pre = archive_columns(&conn1);
    let count_pre = cols_pre.len();
    drop(conn1);

    // Re-open: migrate() runs again; the version-fast-path inside the
    // ladder must short-circuit cleanly.
    let conn2 = ai_memory::db::open(tmp.path()).expect("second open");
    let v2: i64 = conn2
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |r| r.get(0),
        )
        .expect("read v2");
    assert_eq!(
        v1, v2,
        "#1112: v49 migrate is not idempotent — version drifted"
    );

    // Snapshot AFTER replay.
    let cols_post = archive_columns(&conn2);
    assert_eq!(
        cols_post.len(),
        count_pre,
        "#1112: v49 replay duplicated columns in archived_memories. \
         pre={count_pre} cols={cols_pre:?}; post={} cols={cols_post:?}",
        cols_post.len()
    );

    // The 14 v49-added columns MUST all be present (regression catch
    // if a future refactor moves the ADD COLUMN out of the v49 arm).
    for required in [
        "reflection_depth",
        "atomised_into",
        "atom_of",
        "memory_kind",
        "entity_id",
        "persona_version",
        "citations",
        "source_uri",
        "source_span",
        "confidence_source",
        "confidence_signals",
        "confidence_decayed_at",
        "mentioned_entity_id",
        "version",
    ] {
        assert!(
            cols_post.iter().any(|c| c == required),
            "#1112: archived_memories must carry v49 column `{required}` \
             after migrate; columns={cols_post:?}"
        );
    }
}

fn archive_columns(conn: &rusqlite::Connection) -> Vec<String> {
    conn.prepare("PRAGMA table_info(archived_memories)")
        .expect("prepare PRAGMA table_info")
        .query_map([], |r| r.get::<_, String>(1))
        .expect("query_map")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect")
}
