// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10399 + #10416 — `VectorClock` instant ordering and microsecond-canonical
//! server-minted SQLite write clocks (GA standard 4, backend parity).
//!
//! - #10399: `VectorClock::observe`, `VectorClock::causality`, and
//!   `VectorClock::merge` order RFC 3339 timestamps by parsed UTC instant
//!   (handling `Z` vs `+00:00`, non-UTC offsets like `+05:30` / `-05:00`,
//!   0/3/6/9 fractional digits, and fail-closed unparseable values) instead of
//!   raw bytes, and `stamp_version_vector` / `stamp_local_version_vector`
//!   normalize stamped entries to canonical UTC microsecond form.
//! - #10416: SQLite server-minted write clocks (`versioned_update_txn`,
//!   `decontaminate`, `lifecycle_write`, `reflect`, `merge_barrier_9147`,
//!   `merge_inbound_authorized_4023`, and `storage/mod.rs` write funnels)
//!   emit microsecond-floored canonical `+00:00` timestamps (`<= 6` fractional
//!   digits) matching PostgreSQL `timestamptz` read-back byte-for-byte.

#![cfg(feature = "sal")]
#![allow(clippy::missing_panics_doc)]

use ai_memory::models::write_clock::WriteClock;
use ai_memory::models::{
    Causality, LifecycleState, Memory, MemoryKind, Tier, VectorClock, stamp_local_version_vector,
    stamp_version_vector,
};
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{CallerContext, MemoryStore, UpdatePatch};
use serde_json::json;

mod common;
#[path = "common/key_dir_sandbox.rs"]
mod key_dir_sandbox;
#[path = "common/pathpin.rs"]
mod pathpin;

const TEST_AGENT_10399: &str = "ai:clock-10399-10416";
const TEST_NS_10399: &str = "clock-10399-10416";
const FIXTURE_ROOT_10399: &str = ".local-runs/issue-10399-10416";
const BASE_STAMP_10399: &str = "2031-04-01T10:00:00+00:00";

/// Assert `ts` is in the canonical microsecond-floored UTC `+00:00` form
/// PostgreSQL `timestamptz` reads back (`<= 6` fractional digits, round-trips
/// identically through `WriteClock::from_caller`).
fn assert_canonical_micros(context: &str, ts: &str) {
    assert!(
        ts.ends_with("+00:00"),
        "#10416 {context}: expected canonical +00:00 suffix, got {ts:?}"
    );
    if let Some(dot) = ts.find('.') {
        let frac_end = ts.len() - 6; // "+00:00"
        let frac_len = frac_end.saturating_sub(dot + 1);
        assert!(
            frac_len <= 6,
            "#10416 {context}: expected <= 6 fractional digits (microseconds), got {frac_len} digits in {ts:?}"
        );
    }
    let roundtrip = WriteClock::from_caller("updated_at", ts)
        .unwrap_or_else(|e| panic!("#10416 {context}: {ts:?} failed WriteClock parse: {e}"))
        .canonical();
    assert_eq!(
        ts, roundtrip,
        "#10416 {context}: stored timestamp must equal WriteClock::canonical"
    );
}

#[test]
fn vector_clock_orders_mixed_rfc3339_forms_by_instant_not_bytes_10399() {
    // Hand-written truth table: (label, a, b, expected causality of {p: a} vs {p: b}).
    let cases: [(&str, &str, &str, Causality); 10] = [
        (
            "z_vs_plus_zero_later_fraction",
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00.5+00:00",
            Causality::HappensBefore,
        ),
        (
            "plus_zero_later_fraction_vs_z",
            "2026-01-01T00:00:00.5+00:00",
            "2026-01-01T00:00:00Z",
            Causality::HappensAfter,
        ),
        (
            "offset_plus_0530_equal_to_utc_z",
            "2026-01-01T17:00:00+05:30",
            "2026-01-01T11:30:00Z",
            Causality::Equal,
        ),
        (
            "offset_plus_0530_earlier_than_smaller_wall_hour_utc",
            "2026-01-01T17:00:00+05:30",
            "2026-01-01T12:00:00+00:00",
            Causality::HappensBefore,
        ),
        (
            "offset_minus_0500_later_than_larger_wall_hour_utc",
            "2026-01-01T08:00:00-05:00",
            "2026-01-01T12:00:00+00:00",
            Causality::HappensAfter,
        ),
        (
            "fraction_widths_0_vs_3_mixed_suffix",
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00.001+00:00",
            Causality::HappensBefore,
        ),
        (
            "fraction_widths_3_vs_6_equal_instant",
            "2026-01-01T00:00:00.500Z",
            "2026-01-01T00:00:00.500000+00:00",
            Causality::Equal,
        ),
        (
            "fraction_widths_6_vs_9_nanos",
            "2026-01-01T00:00:00.123456+00:00",
            "2026-01-01T00:00:00.123456001Z",
            Causality::HappensBefore,
        ),
        (
            "unparseable_sorts_below_valid_instant",
            "not-a-timestamp",
            "2026-01-01T00:00:00Z",
            Causality::HappensBefore,
        ),
        (
            "valid_instant_beats_unparseable",
            "2026-01-01T00:00:00Z",
            "zzz-not-a-timestamp",
            Causality::HappensAfter,
        ),
    ];

    for (label, a, b, expected) in cases {
        let mut vc_a = VectorClock::default();
        vc_a.observe("node-1", a);
        let mut vc_b = VectorClock::default();
        vc_b.observe("node-1", b);

        assert_eq!(
            vc_a.causality(&vc_b),
            expected,
            "#10399 causality mismatch for `{label}` ({a} vs {b})"
        );

        // Verify `observe` advances strictly on later instant and never regresses.
        let mut vc_obs = VectorClock::default();
        vc_obs.observe("node-1", a);
        vc_obs.observe("node-1", b);
        match expected {
            Causality::HappensBefore => {
                assert_eq!(
                    vc_obs.latest_from("node-1"),
                    Some(b),
                    "#10399 observe must advance `{label}` from {a} to later instant {b}"
                );
            }
            Causality::HappensAfter | Causality::Equal => {
                assert_eq!(
                    vc_obs.latest_from("node-1"),
                    Some(a),
                    "#10399 observe must keep `{label}` at {a} when observing {b}"
                );
            }
            Causality::Concurrent => unreachable!("single-peer clocks cannot be concurrent"),
        }
    }
}

#[test]
fn stamp_version_vector_normalizes_mixed_forms_to_canonical_utc_10399() {
    let mut md = json!({});
    stamp_version_vector(&mut md, "node-a", "2026-01-01T00:00:00Z");
    assert_eq!(
        md["version_vector"]["entries"]["node-a"],
        "2026-01-01T00:00:00+00:00"
    );

    // Later instant with +05:30 offset and nanoseconds normalizes to microsecond UTC +00:00.
    stamp_version_vector(&mut md, "node-a", "2026-01-01T05:30:00.123456789+05:30");
    assert_eq!(
        md["version_vector"]["entries"]["node-a"],
        "2026-01-01T00:00:00.123456+00:00"
    );

    // Earlier instant with Z suffix must NOT regress.
    stamp_version_vector(&mut md, "node-a", "2026-01-01T00:00:00Z");
    assert_eq!(
        md["version_vector"]["entries"]["node-a"],
        "2026-01-01T00:00:00.123456+00:00"
    );

    // stamp_local_version_vector also emits canonical microsecond UTC.
    let write_now = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:10.987654321Z")
        .expect("parse")
        .with_timezone(&chrono::Utc);
    let mut local_md = json!({});
    stamp_local_version_vector(
        &mut local_md,
        None,
        "node-local",
        "2026-01-01T05:30:05.654321999+05:30",
        write_now,
    );
    assert_eq!(
        local_md["version_vector"]["entries"]["node-local"],
        "2026-01-01T00:00:05.654321+00:00"
    );
}

#[test]
fn sqlite_server_minted_write_clocks_are_microsecond_canonical_10416() {
    let _env_guard = common::MultiEnvVarGuard::apply(&[]);
    let _ = key_dir_sandbox::pin();
    let root = std::env::current_dir()
        .expect("cwd")
        .join(FIXTURE_ROOT_10399);
    std::fs::create_dir_all(&root).expect("create fixture root");
    let dir = tempfile::tempdir_in(&root).expect("tempdir under .local-runs");
    let db_path = dir.path().join("sqlite-10416.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite store");
    let ctx = CallerContext::for_agent(TEST_AGENT_10399);

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(async {
            // Run multiple iterations so wall-clock sub-microsecond nanoseconds are guaranteed non-zero.
            for i in 0..8 {
                let mem = Memory {
                    id: uuid::Uuid::new_v4().to_string(),
                    tier: Tier::Long,
                    namespace: TEST_NS_10399.to_string(),
                    title: format!("sqlite-10416-row-{i}"),
                    content: format!("initial body {i}"),
                    created_at: BASE_STAMP_10399.to_string(),
                    updated_at: BASE_STAMP_10399.to_string(),
                    memory_kind: MemoryKind::Observation,
                    metadata: json!({"agent_id": TEST_AGENT_10399}),
                    ..Memory::default()
                };
                let id = store.store(&ctx, &mem).await.expect("store seed row");

                // 1. versioned_update_txn (`SqliteStore::update`)
                let patch = UpdatePatch {
                    content: Some(format!("updated body {i}")),
                    ..UpdatePatch::default()
                };
                store.update(&ctx, &id, patch).await.expect("update row");
                let after_update = store.get(&ctx, &id).await.expect("get after update");
                assert_canonical_micros("SqliteStore::update updated_at", &after_update.updated_at);

                // 2. lifecycle_write (`set_lifecycle_state`) + touch (`last_accessed_at`) + set_namespace_standard
                {
                    let conn = ai_memory::db::open(&db_path).expect("open conn");
                    ai_memory::storage::set_lifecycle_state(&conn, &id, LifecycleState::Active)
                        .expect("set_lifecycle_state");
                    let lc_updated: String = conn
                        .query_row(
                            "SELECT updated_at FROM memories WHERE id = ?1",
                            [&id],
                            |r| r.get(0),
                        )
                        .expect("read lifecycle updated_at");
                    assert_canonical_micros("set_lifecycle_state updated_at", &lc_updated);

                    ai_memory::storage::touch(&conn, &id, 0, 0).expect("touch");
                    let touched_at: String = conn
                        .query_row(
                            "SELECT last_accessed_at FROM memories WHERE id = ?1",
                            [&id],
                            |r| r.get(0),
                        )
                        .expect("read last_accessed_at");
                    assert_canonical_micros("touch last_accessed_at", &touched_at);

                    ai_memory::storage::set_namespace_standard(&conn, TEST_NS_10399, &id, None)
                        .expect("set_namespace_standard");
                    let ns_updated: String = conn
                        .query_row(
                            "SELECT updated_at FROM namespace_meta WHERE namespace = ?1",
                            [TEST_NS_10399],
                            |r| r.get(0),
                        )
                        .expect("read namespace_meta updated_at");
                    assert_canonical_micros("set_namespace_standard updated_at", &ns_updated);
                }
            }
        });
}

/// #10416 ratchet: the dedicated SQLite write-path modules must route wall-clock
/// timestamps through `models::write_clock::canonical_now` / `canonical_instant`
/// rather than raw `Utc::now().to_rfc3339()`.
#[test]
fn sqlite_write_modules_do_not_call_raw_utc_now_to_rfc3339_10416() {
    let storage_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("storage");
    let targets = [
        "versioned_update_txn.rs",
        "decontaminate.rs",
        "lifecycle_write.rs",
        "reflect.rs",
        "merge_barrier_9147.rs",
        "merge_inbound_authorized_4023.rs",
    ];
    for file_name in targets {
        let path = pathpin::pin_file(storage_dir.join(file_name));
        let text = std::fs::read_to_string(&path).expect("read storage module");
        // Inspect production code before `#[cfg(test)]`.
        let prod = text.split("#[cfg(test)]").next().unwrap_or(&text);
        let raw_hits: Vec<(usize, &str)> = prod
            .lines()
            .enumerate()
            .filter(|(_, line)| {
                let t = line.trim();
                !t.starts_with("//")
                    && (t.contains("Utc::now().to_rfc3339()")
                        || t.contains("release_now().to_rfc3339()"))
            })
            .collect();
        assert!(
            raw_hits.is_empty(),
            "#10416: {file_name} must use models::write_clock::canonical_now/canonical_instant instead of raw to_rfc3339(): {raw_hits:?}"
        );
    }
}

#[cfg(feature = "sal-postgres")]
mod pg {
    use super::{BASE_STAMP_10399, TEST_AGENT_10399, TEST_NS_10399, assert_canonical_micros};
    use crate::common::{pg_barrier, pg_isolate};
    use ai_memory::models::{Memory, MemoryKind, Tier};
    use ai_memory::store::postgres::PostgresStore;
    use ai_memory::store::{CallerContext, MemoryStore, UpdatePatch};
    use serde_json::json;

    const SCRATCH_PREFIX: &str = "wc_10416";
    const EXTENSIONS: &[&str] = &["age", "vector"];
    const EMBEDDING_DIM: u32 = 768;
    const ISOLATE_FLAG: &str = "AI_MEMORY_TEST_PG_ISOLATE";

    fn admin_url() -> Option<String> {
        let url = pg_isolate::isolated_url();
        if url.is_none() {
            assert_ne!(
                std::env::var(ISOLATE_FLAG).ok().as_deref(),
                Some("1"),
                "{ISOLATE_FLAG}=1 but no Postgres URL resolved: the PG cell must run, not skip"
            );
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        }
        url
    }

    async fn create_scratch_db(admin: &str) -> pg_barrier::ScratchDb {
        let db = pg_barrier::ScratchDb::create(admin, SCRATCH_PREFIX)
            .await
            .expect("create scratch database");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url())
            .await
            .expect("connect scratch database");
        for ext in EXTENSIONS {
            sqlx::raw_sql(&format!("CREATE EXTENSION IF NOT EXISTS {ext}"))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("CREATE EXTENSION {ext}: {e}"));
        }
        pool.close().await;
        db
    }

    #[test]
    fn pg_server_minted_update_clock_is_microsecond_canonical_10416() {
        let _env_guard = crate::common::MultiEnvVarGuard::apply(&[]);
        let Some(admin) = admin_url() else { return };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(async move {
                let db = create_scratch_db(&admin).await;
                let store = PostgresStore::connect_with_dim(&db.url(), EMBEDDING_DIM)
                    .await
                    .expect("connect pg store");
                let ctx = CallerContext::for_agent(TEST_AGENT_10399);

                let mut timestamps = Vec::new();
                for i in 0..4 {
                    let mem = Memory {
                        id: uuid::Uuid::new_v4().to_string(),
                        tier: Tier::Long,
                        namespace: TEST_NS_10399.to_string(),
                        title: format!("pg-10416-row-{i}"),
                        content: format!("initial body {i}"),
                        created_at: BASE_STAMP_10399.to_string(),
                        updated_at: BASE_STAMP_10399.to_string(),
                        memory_kind: MemoryKind::Observation,
                        metadata: json!({"agent_id": TEST_AGENT_10399}),
                        ..Memory::default()
                    };
                    let id = store.store(&ctx, &mem).await.expect("store pg row");
                    let patch = UpdatePatch {
                        content: Some(format!("updated pg body {i}")),
                        ..UpdatePatch::default()
                    };
                    store.update(&ctx, &id, patch).await.expect("update pg row");
                    let after = store.get(&ctx, &id).await.expect("get pg row");
                    timestamps.push(after.updated_at);
                }

                store.pool().close().await;
                drop(store);
                drop(db);

                for ts in &timestamps {
                    assert_canonical_micros("PostgresStore::update updated_at", ts);
                }
            });
    }
}
