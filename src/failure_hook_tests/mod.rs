// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Library-side active fault harness: compiled only under cfg(test), never a deployed artifact.
use crate as library;
#[cfg(feature = "sal")]
mod campaign_f_cells;
mod scenarios;
use scenarios::{
    CLOCK_ENV, ERR_EXPECTED_OFFSET, ERR_INJECTED_BEFORE_SIGNED_COMMIT, ERR_OFFSET_INTEGER,
    ERR_PRIVATE_SQLITE, FAIL_ENV, HOOK_TARGET_ID_7029,
};
#[cfg(feature = "sal-postgres")]
use scenarios::{ERR_OWNED_PG_URL, PG_ENV, pg_url_or_skip};

const MODE_ENV: &str = "AI_MEMORY_HOOK_CHILD_MODE";
const DB_ENV: &str = "AI_MEMORY_HOOK_CHILD_DB";
const AUTO_ENV: &str = "AI_MEMORY_HOOK_CHILD_AUTO";
const EXPECT_ENV: &str = "AI_MEMORY_HOOK_EXPECT_OFFSET";
#[cfg(feature = "sal-postgres")]
const OWNED_PG_URL_ENV: &str = "AI_MEMORY_HOOK_CHILD_PG_URL";
const HEALTHY_ID: &str = "healthy-capture-7029";
const SQLITE_TEST: &str = "failure_hook_tests::active_sqlite_7029";
const CLOCK_TEST: &str = "failure_hook_tests::active_clock_7029";
#[cfg(feature = "sal-postgres")]
const PG_TEST: &str = "failure_hook_tests::active_postgres_7029";

fn assert_child(output: &std::process::Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "lib-test child failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("test result: ok. 1 passed; 0 failed"),
        "one exact test must run: {stdout}"
    );
}

#[test]
fn active_sqlite_7029() {
    if let Ok(mode) = std::env::var(MODE_ENV) {
        #[cfg(feature = "test-support")]
        ai_memory_store_sqlite::test_hooks::set_fail_before_signed_commit_hook(
            crate::recover::durability::fail_before_signed_commit_decision,
            crate::recover::durability::INJECTED_BEFORE_SIGNED_COMMIT_MSG,
        );
        let path = std::env::var(DB_ENV).expect("private DB path");
        let conn = crate::db::open(std::path::Path::new(&path)).expect(ERR_PRIVATE_SQLITE);
        let auto = std::env::var(AUTO_ENV).expect("funnel") == "1";
        if mode == "armed" {
            assert_eq!(scenarios::sqlite_counts(&conn), (0, 0, 0));
            let snapshot = scenarios::sqlite_snapshot(&conn);
            let err = scenarios::sqlite_capture(&conn, HOOK_TARGET_ID_7029, auto)
                .expect_err("armed capture");
            assert!(format!("{err:?}").contains(ERR_INJECTED_BEFORE_SIGNED_COMMIT));
            assert_eq!(
                scenarios::sqlite_counts(&conn),
                (0, 0, 0),
                "complete rollback"
            );
            assert_eq!(scenarios::sqlite_snapshot(&conn), snapshot);
            scenarios::sqlite_capture(&conn, HEALTHY_ID, auto).expect("unrelated healthy write");
            let before = scenarios::sqlite_counts(&conn);
            assert_eq!(before, (1, 1, 1));
            let snapshot = scenarios::sqlite_snapshot(&conn);
            assert!(scenarios::sqlite_capture(&conn, HOOK_TARGET_ID_7029, auto).is_err());
            assert_eq!(
                scenarios::sqlite_counts(&conn),
                before,
                "existing chain survives"
            );
            assert_eq!(scenarios::sqlite_snapshot(&conn), snapshot);
        } else {
            assert_eq!(mode, "retry");
            assert_eq!(scenarios::sqlite_counts(&conn), (1, 1, 1));
            scenarios::sqlite_capture(&conn, HOOK_TARGET_ID_7029, auto)
                .expect("same target healthy retry");
            assert_eq!(scenarios::sqlite_counts(&conn), (2, 2, 2));
            scenarios::sqlite_capture(&conn, HOOK_TARGET_ID_7029, auto).expect("idempotent retry");
            assert_eq!(scenarios::sqlite_counts(&conn), (2, 2, 2));
            scenarios::sqlite_stamps(&conn, HOOK_TARGET_ID_7029);
        }
        return;
    }
    for auto in ["0", "1"] {
        let sandbox = crate::test_support::TestSandbox::new();
        let db = sandbox.root().join("hook.db");
        let path = db.to_str().expect("fixture path");
        assert_child(&crate::test_support::spawn_test_child(
            &sandbox,
            SQLITE_TEST,
            &[
                (MODE_ENV, "armed"),
                (DB_ENV, path),
                (AUTO_ENV, auto),
                (FAIL_ENV, HOOK_TARGET_ID_7029),
            ],
        ));
        assert_child(&crate::test_support::spawn_test_child(
            &sandbox,
            SQLITE_TEST,
            &[(MODE_ENV, "retry"), (DB_ENV, path), (AUTO_ENV, auto)],
        ));
    }
}

#[test]
fn active_clock_7029() {
    if std::env::var_os(MODE_ENV).is_some() {
        #[cfg(feature = "test-support")]
        ai_memory_store_sqlite::test_hooks::set_eval_clock_at_hook(crate::eval_clock::at);
        #[cfg(all(feature = "sal-postgres", feature = "test-support"))]
        ai_memory_store_postgres::test_hooks::set_eval_clock_hooks(
            crate::eval_clock::at,
            crate::eval_clock::pg_now_sql,
        );
        let expected: i64 = std::env::var(EXPECT_ENV)
            .expect(ERR_EXPECTED_OFFSET)
            .parse()
            .expect(ERR_OFFSET_INTEGER);
        assert_eq!(
            crate::eval_clock::offset_secs(),
            expected,
            "common checked offset domain"
        );
        #[cfg(feature = "sal-postgres")]
        if std::env::var_os(PG_ENV).is_some() {
            tokio::runtime::Runtime::new()
                .expect("runtime")
                .block_on(async {
                    scenarios::pg::fault_pg_isolated_clock(expected).await;
                });
        }
        scenarios::sqlite_clock(expected);
        return;
    }
    let cases = [
        (None, 0),
        (Some("0"), 0),
        (Some("3600"), crate::SECS_PER_HOUR),
        (Some("-3600"), -crate::SECS_PER_HOUR),
        (Some("86400"), crate::SECS_PER_DAY),
        (Some("-86400"), -crate::SECS_PER_DAY),
        (Some("garbage"), 0),
        (Some("9223372036854775807"), 0),
        (Some("-9223372036854775808"), 0),
    ];
    #[cfg(feature = "sal-postgres")]
    let _ = pg_url_or_skip(CLOCK_TEST);
    for (value, offset) in cases {
        let expected = offset.to_string();
        let mut env = vec![(MODE_ENV, "clock"), (EXPECT_ENV, expected.as_str())];
        if let Some(value) = value {
            env.push((CLOCK_ENV, value));
        }
        let sandbox = crate::test_support::TestSandbox::new();
        assert_child(&crate::test_support::spawn_test_child(
            &sandbox, CLOCK_TEST, &env,
        ));
    }
}

#[cfg(feature = "sal-postgres")]
#[test]
fn active_postgres_7029() {
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    if let Ok(mode) = std::env::var(MODE_ENV) {
        runtime.block_on(async {
            let url = std::env::var(OWNED_PG_URL_ENV).expect(ERR_OWNED_PG_URL);
            let store = scenarios::pg::fault_pg_connect_owned(&url).await;
            #[cfg(feature = "test-support")]
            {
                ai_memory_store_postgres::test_hooks::set_eval_clock_hooks(
                    crate::eval_clock::at,
                    crate::eval_clock::pg_now_sql,
                );
                ai_memory_store_postgres::test_hooks::set_fail_before_signed_commit_hook(
                    crate::recover::durability::fail_before_signed_commit_decision,
                    crate::recover::durability::INJECTED_BEFORE_SIGNED_COMMIT_MSG,
                );
            }
            if mode == "armed" {
                assert_eq!(scenarios::pg::fault_pg_counts(&store).await, (0, 0, 0));
                let snapshot = scenarios::pg::fault_pg_snapshot(&store).await;
                let err = scenarios::pg::fault_pg_capture(&store, HOOK_TARGET_ID_7029)
                    .await
                    .expect_err("armed PG capture");
                assert!(format!("{err:?}").contains(ERR_INJECTED_BEFORE_SIGNED_COMMIT));
                assert_eq!(scenarios::pg::fault_pg_counts(&store).await, (0, 0, 0));
                assert_eq!(scenarios::pg::fault_pg_snapshot(&store).await, snapshot);
                scenarios::pg::fault_pg_capture(&store, HEALTHY_ID)
                    .await
                    .expect("unrelated PG healthy write");
                assert_eq!(scenarios::pg::fault_pg_counts(&store).await, (1, 1, 1));
                let snapshot = scenarios::pg::fault_pg_snapshot(&store).await;
                assert!(
                    scenarios::pg::fault_pg_capture(&store, HOOK_TARGET_ID_7029)
                        .await
                        .is_err()
                );
                assert_eq!(scenarios::pg::fault_pg_counts(&store).await, (1, 1, 1));
                assert_eq!(scenarios::pg::fault_pg_snapshot(&store).await, snapshot);
            } else {
                assert_eq!(mode, "retry");
                assert_eq!(scenarios::pg::fault_pg_counts(&store).await, (1, 1, 1));
                scenarios::pg::fault_pg_capture(&store, HOOK_TARGET_ID_7029)
                    .await
                    .expect("PG same-target retry");
                assert_eq!(scenarios::pg::fault_pg_counts(&store).await, (2, 2, 2));
                scenarios::pg::fault_pg_capture(&store, HOOK_TARGET_ID_7029)
                    .await
                    .expect("PG idempotent retry");
                assert_eq!(scenarios::pg::fault_pg_counts(&store).await, (2, 2, 2));
                scenarios::pg::fault_pg_stamps(&store, HOOK_TARGET_ID_7029).await;
            }
            store.pool().close().await;
        });
        return;
    }
    let Some(supplied) = pg_url_or_skip(PG_TEST) else {
        return;
    };
    let (admin, name, store) = runtime.block_on(scenarios::pg::fault_pg_create());
    let mut url = reqwest::Url::parse(&supplied).expect("valid URL");
    url.set_path(&format!("/{name}"));
    let sandbox = crate::test_support::TestSandbox::new();
    let armed = crate::test_support::spawn_test_child(
        &sandbox,
        PG_TEST,
        &[
            (MODE_ENV, "armed"),
            (OWNED_PG_URL_ENV, url.as_str()),
            (FAIL_ENV, HOOK_TARGET_ID_7029),
        ],
    );
    let retry = crate::test_support::spawn_test_child(
        &sandbox,
        PG_TEST,
        &[(MODE_ENV, "retry"), (OWNED_PG_URL_ENV, url.as_str())],
    );
    runtime.block_on(scenarios::pg::fault_pg_cleanup(admin, name, store));
    assert_child(&armed);
    assert_child(&retry);
}

/// Review r2 F3 (TEST-02): cleanup must drop the owned database even while a
/// second backend still holds a connection to it.
#[cfg(feature = "sal-postgres")]
#[test]
fn cleanup_drops_owned_db_with_open_connection_7029() {
    let Some(supplied) =
        pg_url_or_skip("failure_hook_tests::cleanup_drops_owned_db_with_open_connection_7029")
    else {
        return;
    };
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    runtime.block_on(async {
        let (admin, name, store) = scenarios::pg::fault_pg_create().await;
        let mut url = reqwest::Url::parse(&supplied).expect("valid URL");
        url.set_path(&format!("/{name}"));
        let held =
            scenarios::pg::fault_pg_pool(url.as_str(), "second connection to the owned database")
                .await;
        let mut admin_url = reqwest::Url::parse(&supplied).expect("valid URL");
        admin_url.set_path("/postgres");
        let admin_probe =
            scenarios::pg::fault_pg_pool(admin_url.as_str(), "probe admin connect").await;
        scenarios::pg::fault_pg_cleanup(admin, name.clone(), store).await;
        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(1) FROM pg_database WHERE datname = $1")
                .bind(&name)
                .fetch_one(&admin_probe)
                .await
                .expect("pg_database lookup");
        held.close().await;
        admin_probe.close().await;
        assert_eq!(remaining, 0, "owned database must be gone after cleanup");
    });
}
