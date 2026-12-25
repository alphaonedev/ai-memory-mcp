// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests extracted from `src/cli/schema_init.rs`.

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
    let url = "postgres://svc_acct:hunter2@db.internal:5432/prod?password=hunter3&sslkey=/etc/pg/k";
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
        let _guard = super::tests::RestoreDimOnDrop {
            url: "not-a-valid-postgres-url".to_string(),
            budget: super::tests::RESTORE_BUDGET,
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
            let _guard = super::tests::RestoreDimOnDrop {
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

#[test]
fn enumerate_sqlite_uses_open_existing_read_only_and_refuses_missing_or_ahead_10830() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    std::fs::create_dir_all(&root).expect("create .local-runs");
    let dir = tempfile::tempdir_in(&root).expect("tempdir in .local-runs");

    // 1. Missing path must be refused and NOT auto-created on disk.
    let missing = dir.path().join("does-not-exist.db");
    let missing_url = format!("sqlite://{}", missing.display());
    let err =
        enumerate_sqlite(&missing_url).expect_err("enumerate_sqlite must refuse missing database");
    assert!(
        format!("{err:#}").contains(crate::storage::MISSING_DATABASE_REFUSAL),
        "expected MISSING_DATABASE_REFUSAL, got: {err:#}"
    );
    assert!(
        !missing.exists(),
        "enumerate_sqlite must never create an unknown database file"
    );

    // 2. Schema-ahead DB must be refused by open_existing_read_only's stamp guard.
    let ahead_path = dir.path().join("ahead.db");
    {
        let conn = crate::db::open(&ahead_path).expect("open fresh db");
        let ahead = crate::storage::migrations::current_schema_version() + 1;
        conn.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            rusqlite::params![ahead],
        )
        .expect("stamp ahead");
    }
    let ahead_url = format!("sqlite://{}", ahead_path.display());
    let ahead_err = enumerate_sqlite(&ahead_url)
        .expect_err("enumerate_sqlite must refuse schema-ahead DB via open_existing_read_only");
    assert!(
        format!("{ahead_err:#}").contains("AHEAD"),
        "expected schema-ahead refusal, got: {ahead_err:#}"
    );
}
