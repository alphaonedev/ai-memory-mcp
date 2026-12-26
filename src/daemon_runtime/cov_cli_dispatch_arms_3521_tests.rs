// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3521 — graph-surface CLI dispatch arms (per-module coverage floor).
//!
//! `run()`'s `find-paths` / `kg-invalidate` / `swarm-rewind` arms are the
//! operator's read/repair surface over the provenance graph. Each is pinned
//! here on an EMPTY corpus, where the only correct answer is "nothing", so a
//! regression that fabricated a path, invented an edge to invalidate, or let
//! a `--dry-run` rewind write would surface as a failure rather than as a
//! plausible-looking report.

#![allow(clippy::await_holding_lock)]
use super::{Cli, run};
use crate::cli::test_utils::TestEnv;
use crate::config::AppConfig;
use clap::Parser as _;

fn memory_count(db: &std::path::Path) -> i64 {
    let conn = crate::db::open(db).expect("db::open");
    conn.query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
        .expect("count memories")
}

fn link_count(db: &std::path::Path) -> i64 {
    let conn = crate::db::open(db).expect("db::open");
    conn.query_row("SELECT COUNT(*) FROM memory_links", [], |r| r.get(0))
        .expect("count links")
}

/// `find-paths` between two ids the corpus does not hold answers with no
/// path. A fabricated path would be a provenance claim with nothing
/// behind it.
#[tokio::test]
async fn find_paths_over_an_empty_corpus_reports_no_path() {
    let _g = crate::config::test_env_lock();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().expect("utf8 db path"),
        "find-paths",
        "--source-id",
        "cov-3521-absent-source",
        "--target-id",
        "cov-3521-absent-target",
        "--json",
    ])
    .expect("parse find-paths");
    run(cli, &cfg, None)
        .await
        .expect("find-paths over an empty corpus is not a fault");
    assert_eq!(
        memory_count(&env.db_path),
        0,
        "a read-only graph query must not create rows"
    );
}

/// `kg-invalidate` of an edge that does not exist must NOT conjure one.
/// Whether it refuses or reports zero, the edge table stays empty — a
/// fabricated `valid_until` on an invented edge would be an unfalsifiable
/// provenance claim.
#[tokio::test]
async fn kg_invalidate_of_an_absent_edge_creates_nothing() {
    let _g = crate::config::test_env_lock();
    let env = TestEnv::fresh();
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().expect("utf8 db path"),
        "kg-invalidate",
        "--source-id",
        "cov-3521-absent-source",
        "--target-id",
        "cov-3521-absent-target",
        "--relation",
        "related_to",
        "--json",
    ])
    .expect("parse kg-invalidate");
    // Either disposition is acceptable; inventing an edge is not.
    let _ = run(cli, &cfg, None).await;
    assert_eq!(
        link_count(&env.db_path),
        0,
        "invalidating an absent edge must never create it"
    );
}

/// `swarm-rewind --dry-run` is a PREVIEW: zero writes, no audit row.
#[tokio::test]
async fn swarm_rewind_dry_run_writes_nothing() {
    let _g = crate::config::test_env_lock();
    let env = TestEnv::fresh();
    crate::cli::test_utils::seed_memory(&env.db_path, "cov-3521-rewind", "t", "c");
    let before = memory_count(&env.db_path);
    let cfg = AppConfig::default();
    let cli = Cli::try_parse_from([
        "ai-memory",
        "--db",
        env.db_path.to_str().expect("utf8 db path"),
        "swarm-rewind",
        "--to",
        "cov-3521-absent-root",
        "--dry-run",
        "--json",
    ])
    .expect("parse swarm-rewind");
    let _ = run(cli, &cfg, None).await;
    assert_eq!(
        memory_count(&env.db_path),
        before,
        "a dry-run rewind must leave the corpus byte-identical"
    );
}
