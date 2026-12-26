// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Non-env-mutating, non-raw-connection unit tests for `ai-memory boot`.

#![allow(clippy::manual_range_contains)]
use super::query::fetch_boot_memories;
use super::run;
use super::tests::{default_args, default_config, override_schema_version, test_lock};
use super::types::{
    BootFormat, MAX_SUPPORTED_SCHEMA, MIN_SUPPORTED_SCHEMA, UNAVAILABLE, schema_in_supported_range,
};
use crate::cli::test_utils::{TestEnv, materialize_empty_schema, seed_memory};
use crate::db;

// ---- #3348 — substrate namespaces on the `ai-memory boot` funnel -----
//
// `boot` had NO visibility filter at all: on a shared store it listed
// other agents' `_messages/*` inbox mail and the `_agents` registry as
// boot context. Both assertions below fail against the pre-#3348 code.

#[test]
fn boot_fetch_withholds_substrate_rows_3348() {
    let env = TestEnv::fresh();
    seed_memory(&env.db_path, "proj", "own", "ordinary context");
    seed_memory(&env.db_path, "_messages/ai:carol", "mail", "a2a traffic");
    seed_memory(&env.db_path, "_agents", "registry", "registry row");

    let conn = crate::db::open(&env.db_path).expect("open");
    // Stage 1 names an ordinary namespace; stage 2 (the global fallback)
    // is unscoped by construction. Neither may serve substrate rows.
    let (primary, _) = fetch_boot_memories(&conn, "proj", 50).expect("fetch");
    let namespaces: Vec<&str> = primary.iter().map(|m| m.namespace.as_str()).collect();
    assert!(
        namespaces.contains(&"proj"),
        "#3348 must not hide ordinary boot context; got {namespaces:?}"
    );

    // Force the stage-2 global fallback by asking for an empty namespace.
    let (fallback, used) = fetch_boot_memories(&conn, "no-such-ns-3348", 50).expect("fetch");
    assert!(used.is_empty(), "precondition: the global fallback ran");
    let fallback_ns: Vec<&str> = fallback.iter().map(|m| m.namespace.as_str()).collect();
    for ns in &fallback_ns {
        assert!(
            !ns.starts_with("_messages/") && *ns != "_agents",
            "#3348: the UNSCOPED boot fallback must not serve substrate \
             bookkeeping as context; got {fallback_ns:?}"
        );
    }
}

/// Naming the namespace is the opt-in — stage 1 with an explicit inbox
/// namespace still reaches it (subject to the owner/inbox predicate).
#[test]
fn boot_fetch_honours_an_explicit_inbox_namespace_3348() {
    let env = TestEnv::fresh();
    seed_memory(&env.db_path, "_messages/ai:carol", "mail", "a2a traffic");
    let conn = crate::db::open(&env.db_path).expect("open");
    let (rows, used) = fetch_boot_memories(&conn, "_messages/ai:carol", 50).expect("fetch");
    assert_eq!(
        used, "_messages/ai:carol",
        "precondition: stage 1 matched the named namespace"
    );
    assert_eq!(
        rows.len(),
        1,
        "#3348: the fix withholds substrate rows from UNSCOPED reads; it does \
         not make them unreachable by name"
    );
}

#[test]
fn boot_format_parse_accepts_aliases() {
    assert_eq!(BootFormat::parse("text").unwrap(), BootFormat::Text);
    assert_eq!(BootFormat::parse("json").unwrap(), BootFormat::Json);
    assert_eq!(BootFormat::parse("toon").unwrap(), BootFormat::Toon);
    assert_eq!(BootFormat::parse("toon-compact").unwrap(), BootFormat::Toon);
    assert_eq!(BootFormat::parse("toon_compact").unwrap(), BootFormat::Toon);
    assert!(BootFormat::parse("yaml").is_err());
}

#[test]
fn boot_emits_ok_header_with_loaded_memories() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-x", "first", "content one");
    seed_memory(&env.db_path, "ns-x", "second", "content two");
    seed_memory(&env.db_path, "ns-y", "elsewhere", "content three");
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-x".to_string());
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    // Status line + every manifest field appears.
    assert!(
        stdout.contains("# ai-memory boot: ok"),
        "expected ok status header, got: {stdout}"
    );
    assert!(
        stdout.contains("#   version:"),
        "manifest missing version line: {stdout}"
    );
    assert!(
        stdout.contains("#   db:"),
        "manifest missing db line: {stdout}"
    );
    assert!(
        stdout.contains("#   tier:"),
        "manifest missing tier line: {stdout}"
    );
    assert!(
        stdout.contains("#   latency:"),
        "manifest missing latency line: {stdout}"
    );
    assert!(
        stdout.contains("#   namespace:") && stdout.contains("ns-x"),
        "namespace line should contain ns-x: {stdout}"
    );
    assert!(stdout.contains("loaded 2 memories"));
    assert!(stdout.contains("first"));
    assert!(stdout.contains("second"));
    assert!(!stdout.contains("elsewhere"));
}

/// #3352 — 5 near-duplicates of one fact + 5 distinct facts under
/// `--limit 10` must occupy 6 body lines, not 10. The collapsed
/// cluster notes `N similar`.
#[test]
fn boot_clusters_near_duplicates_into_six_lines_3352() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    let body = "The Grok A2A channel wiring check requires the inbox \
                poller to sort messages by created_at rather than priority \
                so that P10 crowding cannot hide a P9 mail about the same \
                channel fact.";
    for i in 1..=5 {
        seed_memory(
            &env.db_path,
            "ns-dedupe",
            &format!("Grok A2A channel wiring {i}"),
            body,
        );
    }
    let distinct = [
        (
            "Rust ownership aliasing",
            "OWNERSHIP-10 many shared references xor one exclusive mutable borrow at a time.",
        ),
        (
            "Postgres pool sizing",
            "Read-path GET links p95 dropped after the handler stopped taking the writer lock.",
        ),
        (
            "Schema ladder v96",
            "embed_skip durable skip markers land as sqlite 0080 and postgres 0053 after v95.",
        ),
        (
            "TLS listener 9077",
            "Do not restart the live mTLS endpoint; tests must never point at production PG 5445.",
        ),
        (
            "Cargo slot flock",
            "Wrap every clippy and test invocation in cargo-slot.sh with CARGO_BUILD_JOBS set.",
        ),
    ];
    for (title, content) in distinct {
        seed_memory(&env.db_path, "ns-dedupe", title, content);
    }
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-dedupe".to_string());
    args.limit = 10;
    args.no_header = true;
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    let body_lines: Vec<&str> = stdout.lines().filter(|l| l.starts_with("- [")).collect();
    assert_eq!(
        body_lines.len(),
        6,
        "5 near-dupes + 5 distinct must yield 6 boot lines, got {}: {stdout}",
        body_lines.len()
    );
    assert!(
        stdout.contains("similar"),
        "collapsed cluster must note N similar: {stdout}"
    );
}

#[test]
fn boot_header_includes_version() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-v", "row", "x");
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-v".to_string());
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    // CARGO_PKG_VERSION is "0.6.3+patch.1" or similar; assert the
    // crate constant surfaces verbatim, not a hardcoded string.
    let version = env!("CARGO_PKG_VERSION");
    assert!(
        stdout.contains(version),
        "expected version `{version}` in header: {stdout}"
    );
}

#[test]
fn boot_header_includes_db_path() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-d", "row", "x");
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-d".to_string());
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    let db_str = db_path.display().to_string();
    assert!(
        stdout.contains(&db_str),
        "expected db path `{db_str}` in header: {stdout}"
    );
}

#[test]
fn boot_header_includes_schema_version() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-s", "row", "x");
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-s".to_string());
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(
        stdout.contains("schema=v"),
        "expected `schema=vN` in header: {stdout}"
    );
}

#[test]
fn boot_header_includes_latency_ms() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-lat", "row", "x");
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-lat".to_string());
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    // Latency line must exist; the value must end with `ms` and be
    // numeric (we don't pin a value because wall-clock varies).
    let latency_line = stdout
        .lines()
        .find(|l| l.contains("latency:"))
        .expect("latency line must exist in manifest");
    let suffix = latency_line.split("latency:").nth(1).unwrap().trim();
    assert!(
        suffix.ends_with("ms"),
        "latency value should end with `ms`: {suffix}"
    );
    let num_str = suffix.trim_end_matches("ms");
    assert!(
        num_str.parse::<u128>().is_ok(),
        "latency must parse as integer ms: {num_str}"
    );
}

#[test]
fn boot_json_includes_all_manifest_fields() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-jm", "row", "x");
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-jm".to_string());
    args.format = "json".to_string();
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    // Status fields (PR-1 contract preserved).
    assert_eq!(parsed["status"], "ok");
    assert_eq!(parsed["namespace"], "ns-jm");
    assert_eq!(parsed["count"], 1);
    assert_eq!(parsed["fell_back_to_global"], false);
    assert!(parsed["memories"].is_array());
    // PR-4 manifest fields.
    for key in [
        "version",
        "db_path",
        "schema_version",
        "total_memories",
        "tier",
        "embedder",
        "reranker",
        "llm",
        "latency_ms",
        "note",
    ] {
        assert!(
            parsed.get(key).is_some(),
            "json output missing manifest field `{key}`: {stdout}"
        );
    }
    assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
    assert!(parsed["latency_ms"].is_number());
    assert!(
        parsed["schema_version"]
            .as_str()
            .unwrap_or("")
            .starts_with('v'),
        "schema_version should be `vN` form"
    );
}

#[test]
fn boot_respects_limit() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    for i in 0..5 {
        seed_memory(&env.db_path, "ns-l", &format!("m{i}"), "x");
    }
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-l".to_string());
    args.limit = 2;
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(stdout.contains("loaded 2 memories"));
    let row_count = stdout.lines().filter(|l| l.starts_with("- [")).count();
    assert_eq!(row_count, 2, "expected 2 rows, got {row_count}: {stdout}");
}

#[test]
fn boot_no_header_with_flag_suppresses_status() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-h", "row-one", "x");
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-h".to_string());
    args.no_header = true;
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(!stdout.contains("# ai-memory boot"));
    assert!(stdout.contains("row-one"));
}

#[test]
fn boot_json_format_emits_status_and_memories() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-j", "row", "x");
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-j".to_string());
    args.format = "json".to_string();
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(parsed["status"], "ok");
    assert_eq!(parsed["namespace"], "ns-j");
    assert_eq!(parsed["count"], 1);
    assert_eq!(parsed["fell_back_to_global"], false);
    assert!(parsed["memories"].is_array());
}

#[test]
fn boot_quiet_with_unreachable_db_is_silent_3411() {
    // Clap + module docs + CLI_REFERENCE: `--quiet` + missing DB
    // exits 0 with empty stdout (a hook must not inject a warn
    // header into the agent's first turn). #3411.
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    let bad_path = env
        .db_path
        .parent()
        .unwrap()
        .join("subdir/that/does/not/exist/db.sqlite");
    let cfg = default_config();
    let mut args = default_args();
    args.quiet = true;
    let mut out = env.output();
    run(&bad_path, &args, &cfg, &mut out).unwrap();
    assert!(
        env.stdout.is_empty(),
        "--quiet must yield empty stdout: {}",
        String::from_utf8_lossy(&env.stdout)
    );
    assert!(
        env.stderr.is_empty(),
        "stderr should be silent under --quiet"
    );
}

#[test]
fn boot_missing_file_in_existing_dir_is_not_created_3411() {
    // The pre-fix funnel used `db::open` → `Connection::open`, which
    // CREATES a missing file in an existing parent and then migrates
    // it. A parent-missing path already failed; this is the path
    // that lied about "read-only".
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    let missing = env.db_path.parent().unwrap().join("no-such-boot.db");
    assert!(!missing.exists());
    let cfg = default_config();
    let args = default_args();
    let mut out = env.output();
    run(&missing, &args, &cfg, &mut out).unwrap();
    assert!(!missing.exists(), "boot must not create a missing --db");
    let stderr = std::str::from_utf8(&env.stderr).unwrap();
    assert!(
        stderr.contains(crate::db::MISSING_DATABASE_REFUSAL),
        "refusal must name the read-only contract: {stderr}"
    );
}

#[test]
fn boot_db_unavailable_without_quiet_writes_to_stderr() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    let bad_path = env
        .db_path
        .parent()
        .unwrap()
        .join("subdir/that/does/not/exist/db.sqlite");
    let cfg = default_config();
    let args = default_args();
    // quiet = false (default) — error goes to stderr too.
    let mut out = env.output();
    run(&bad_path, &args, &cfg, &mut out).unwrap();
    let stderr = std::str::from_utf8(&env.stderr).unwrap();
    assert!(
        stderr.contains("ai-memory boot: db unavailable"),
        "stderr should carry the diagnostic without --quiet: {stderr}"
    );
}

#[test]
fn boot_quiet_with_no_header_silent_for_legacy_wrappers() {
    // Wrappers that frame their own context can opt out of both the
    // diagnostic header AND any error output by combining flags.
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    let bad_path = env
        .db_path
        .parent()
        .unwrap()
        .join("subdir/that/does/not/exist/db.sqlite");
    let cfg = default_config();
    let mut args = default_args();
    args.quiet = true;
    args.no_header = true;
    let mut out = env.output();
    run(&bad_path, &args, &cfg, &mut out).unwrap();
    assert!(env.stdout.is_empty());
    assert!(env.stderr.is_empty());
}

#[test]
fn boot_falls_back_to_long_tier_when_namespace_empty() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    let id = seed_memory(&env.db_path, "other", "long-tier-row", "x");
    let conn = db::open(&env.db_path).unwrap();
    // v0.7.0 #1036 (Agent-3 #7) — test fixture seed. The seed
    // helper produces a default-tier row; this UPDATE flips it
    // to long-tier so the boot fallback fires. Non-version-
    // bumping is correct here because the test isolates a
    // single freshly-seeded row in a fresh DB. Pinned by
    // `tests/non_version_bumping_sites_1036.rs`.
    conn.execute(
        "UPDATE memories SET tier='long' WHERE id=?1",
        rusqlite::params![id],
    )
    .unwrap();
    drop(conn);
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("nonexistent-ns".to_string());
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(
        stdout.contains("# ai-memory boot: info") && stdout.contains("fallback"),
        "expected info/fallback status: {stdout}"
    );
    assert!(stdout.contains("long-tier-row"));
}

#[test]
fn boot_empty_namespace_emits_info_empty_status() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    materialize_empty_schema(&env.db_path);
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("nothing-here".to_string());
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(
        stdout.contains("# ai-memory boot: info")
            && stdout.contains("nothing-here")
            && stdout.contains("empty"),
        "info/empty header expected: {stdout}"
    );
}

#[test]
fn boot_budget_tokens_clamps_output() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    for i in 0..20 {
        seed_memory(
            &env.db_path,
            "ns-budget",
            &format!("memory number {i} with a moderate-length title"),
            "x",
        );
    }
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-budget".to_string());
    args.limit = 50;
    args.budget_tokens = 100;
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    let row_count = stdout.lines().filter(|l| l.starts_with("- [")).count();
    assert!(
        row_count >= 1 && row_count < 20,
        "budget_tokens=100 should clamp to fewer than 20 rows; got {row_count}\noutput:\n{stdout}"
    );
}

#[test]
fn boot_json_warn_status_when_db_unavailable() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    let bad_path = env
        .db_path
        .parent()
        .unwrap()
        .join("subdir/that/does/not/exist/db.sqlite");
    let cfg = default_config();
    let mut args = default_args();
    args.format = "json".to_string();
    let mut out = env.output();
    run(&bad_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(parsed["status"], "warn");
    assert_eq!(parsed["count"], 0);
    assert!(parsed["note"].as_str().unwrap().contains("db unavailable"));
    // PR-4: warn JSON variant carries the manifest with sentinels in
    // slots that need a live DB.
    assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(parsed["schema_version"], UNAVAILABLE);
    assert_eq!(parsed["total_memories"], UNAVAILABLE);
    // PR-9h (req #72): schema_supported is `false` when DB unavailable.
    assert_eq!(parsed["schema_supported"], false);
}

/// #8679 / #8683 - invariant 1: the boot hook is an entry path that
/// reaches a schema-ahead refusal, so it prints the single
/// `schema_guard` refusal text (the same bytes `db::open` returns), in the
/// text header and in the JSON `note`, not a boot-private string.
#[test]
fn boot_schema_ahead_prints_the_shared_refusal_text_8683() {
    let _g = test_lock();
    crate::storage::schema_guard::with_hatch(None, || {
        let cfg = default_config();
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-ahead", "row", "x");
        override_schema_version(&env.db_path, i64::from(MAX_SUPPORTED_SCHEMA) + 1);
        let expected = crate::storage::schema_guard::schema_ahead_of(
            &db::open(&env.db_path).expect_err("an ahead database is refused"),
        )
        .expect("typed refusal")
        .detail
        .clone();
        let db_path = env.db_path.clone();
        let mut args = default_args();
        args.namespace = Some("ns-ahead".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap().to_string();
        assert!(stdout.contains("# ai-memory boot: warn"), "{stdout}");
        assert!(
            stdout.contains(&expected),
            "text header must carry the shared refusal text verbatim: {stdout}"
        );
        assert!(
            !stdout.contains("unsupported by binary"),
            "the boot-private string must be gone"
        );

        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-ahead", "row", "x");
        override_schema_version(&env.db_path, i64::from(MAX_SUPPORTED_SCHEMA) + 1);
        let json_db = env.db_path.clone();
        let mut json_args = default_args();
        json_args.namespace = Some("ns-ahead".to_string());
        json_args.format = "json".to_string();
        let mut out = env.output();
        run(&json_db, &json_args, &cfg, &mut out).unwrap();
        let json: serde_json::Value =
            serde_json::from_str(std::str::from_utf8(&env.stdout).unwrap().trim()).unwrap();
        let note = json["note"].as_str().expect("note");
        assert!(
            note.contains("database schema is AHEAD of this binary"),
            "JSON note must be the shared refusal text: {note}"
        );
        assert!(note.contains("upgrade ai-memory to the build that wrote this database"));
    });
}

#[test]
fn boot_warns_on_schema_below_min() {
    // The maintainer's #72 directive lists this as a required test.
    // BELOW-MIN drift is unreachable via a synthetic DB because the
    // migration ladder in `db::open` ratchets any sub-MAX version
    // back to `CURRENT_SCHEMA_VERSION`. We therefore exercise the
    // lower-bound semantics through the pure boundary helper.
    // See [`schema_below_min_is_unsupported`] for the exhaustive
    // boundary table; this test is the directive-named smoke
    // check.
    assert!(
        !schema_in_supported_range(MIN_SUPPORTED_SCHEMA - 1),
        "schemas below MIN must be reported as unsupported"
    );
}

#[test]
fn schema_below_min_is_unsupported() {
    // Exhaustive boundary table for the inclusive [MIN, MAX]
    // window. Pure-function — no DB, no env, no test_lock needed.
    assert!(!schema_in_supported_range(0));
    assert!(!schema_in_supported_range(MIN_SUPPORTED_SCHEMA - 1));
    assert!(schema_in_supported_range(MIN_SUPPORTED_SCHEMA));
    assert!(schema_in_supported_range(MAX_SUPPORTED_SCHEMA));
    assert!(!schema_in_supported_range(MAX_SUPPORTED_SCHEMA + 1));
    assert!(!schema_in_supported_range(u32::MAX));
}

#[test]
fn boot_ok_for_schema_at_min() {
    // After #3411 the read-only funnel no longer migrates, so planting
    // `MIN_SUPPORTED_SCHEMA` on a CURRENT database is the schema-behind
    // refusal (`boot_warns_on_schema_behind_read_only_3411`). This test
    // keeps the supported-range happy path: a fully-migrated (CURRENT)
    // stamp still boots ok. The MIN-range helper is
    // `schema_below_min_is_unsupported`.
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-min", "row", "x");
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-min".to_string());
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(
        stdout.contains("# ai-memory boot: ok"),
        "CURRENT stamp should be supported (not warn): {stdout}"
    );
}

#[test]
fn boot_ok_for_schema_at_max() {
    let _g = test_lock();
    let mut env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-max", "row", "x");
    override_schema_version(&env.db_path, i64::from(MAX_SUPPORTED_SCHEMA));
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-max".to_string());
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(
        stdout.contains("# ai-memory boot: ok"),
        "MAX boundary should be supported (not warn): {stdout}"
    );
}
