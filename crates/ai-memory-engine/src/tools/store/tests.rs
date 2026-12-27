// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L0.7-3 Tier B chunk-A — coverage tests for `handle_store` and
//! the `OnConflict` / `default_on_conflict_for_client` /
//! `parse_link_id` helpers. Extracted from inline `#[cfg(test)] mod
//! tests` under #881 (PR-4 store.rs decomposition) so the production
//! module stays under the 400-LOC cap.

#![cfg(test)]
#![allow(clippy::too_many_lines)]

use super::validation::{OnConflict, default_on_conflict_for_client};
use super::*;
use crate::config::ResolvedTtl;
use crate::embeddings::test_support::MockEmbedder;
use crate::hnsw::VectorIndex;
use crate::models::{ConfidenceSource, Tier};
use crate::storage as db;

#[path = "tests/attestation_and_embed.rs"]
mod attestation_and_embed;
#[path = "tests/autonomy_and_forward.rs"]
mod autonomy_and_forward;
#[path = "tests/governance_and_permissions.rs"]
mod governance_and_permissions;
#[path = "tests/validation_and_conflict.rs"]
mod validation_and_conflict;
#[path = "tests/validation_coverage.rs"]
mod validation_coverage;

/// v1.0.0 #2983 — shim that supplies the DEFAULT (empty) atomisation
/// wiring to the 79 legacy call sites below. Shadowing `super::*`'s
/// `handle_store` keeps this file's subject matter (parse / conflict /
/// governance / envelope) unchanged while the atomisation-specific
/// behaviour is asserted with an INJECTED curator by the dedicated
/// suites (`src/hooks/pre_store/auto_atomise.rs::tests`,
/// `tests/form_2_synchronous_atomise.rs`, `tests/auto_atomise/`).
///
/// Empty wiring is the honest default here: none of these fixtures opts
/// a namespace into `auto_atomise`, so every one of them takes the
/// `Off` → `skipped_policy_disabled` branch.
#[allow(clippy::too_many_arguments)]
fn handle_store(
    conn: &rusqlite::Connection,
    db_path: &std::path::Path,
    params: &Value,
    embedder: Option<&dyn crate::embeddings::Embed>,
    llm: Option<&crate::llm::OllamaClient>,
    vector_index: Option<&dyn crate::hnsw::VectorSearchIndex>,
    resolved_ttl: &ResolvedTtl,
    autonomous_hooks: bool,
    mcp_client: Option<&str>,
    federation_forward_url: Option<&str>,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
) -> Result<Value, String> {
    super::handle_store(
        conn,
        db_path,
        params,
        embedder,
        llm,
        vector_index,
        resolved_ttl,
        autonomous_hooks,
        mcp_client,
        federation_forward_url,
        active_keypair,
        crate::hooks::pre_store::AtomiseWiring::default(),
    )
}

fn fresh_conn() -> rusqlite::Connection {
    // #1751 — pin the lib-test binary to the explicit permissive
    // attestation opt-out (`AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0`) so
    // the unsigned store fixtures below keep exercising their actual
    // subject matter; the required-default rejection path is covered by
    // the env-serialised integration binaries. See the #626 section
    // header below for the no-strict-value rule this preserves.
    crate::identity::attest::permissive_attestation_for_lib_tests();
    db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

fn db_path() -> std::path::PathBuf {
    std::path::PathBuf::from(":memory:")
}

fn base_params(title: &str) -> Value {
    json!({
        "title": title,
        "content": format!("This is the body of {title}, long enough to be meaningful prose."),
        "namespace": "test-ns",
        "tier": Tier::Mid.as_str(),
        "tags": ["tag1"],
        "priority": 5,
        "confidence": 0.9,
        "source": "claude",
        "agent_id": "ai:alice",
    })
}

// ───────────────────────────────────────────────────────────────────
// #2878 — MCP `memory_store` `on_conflict=error` must be ATOMICALLY
// fail-closed on the FLAGSHIP agent write surface: a concurrent writer
// racing into the same `(title, namespace)` between validation.rs's
// existence probe and `handle_store`'s write can no longer silently
// upsert-overwrite the first writer's durable content. The load-bearing
// no-overwrite assertion is the schema-v45 `version` column: a fresh
// insert lands `version = 1`, an upsert-MERGE bumps it (#1632) — so a
// surviving `version = 1` PROVES no upsert clobbered the winner.
// ───────────────────────────────────────────────────────────────────

fn error_mode_params(title: &str, ns: &str, tag: &str) -> Value {
    json!({
        "title": title,
        "content": format!("durable content from {tag}, long enough to be meaningful prose."),
        "namespace": ns,
        "tier": Tier::Mid.as_str(),
        "priority": 5,
        "confidence": 0.9,
        "source": "nhi",
        "agent_id": format!("ai:racer-{tag}"),
        "on_conflict": "error",
    })
}

/// Deterministic single-connection contract: the FIRST `error`-mode store
/// lands `version = 1`; a SECOND `error`-mode store on the same
/// `(title, namespace)` is REFUSED with the typed `CONFLICT:` string and
/// NEVER overwrites — the durable row stays the first writer's content at
/// `version = 1`. (Here the up-front probe catches it; the race test below
/// exercises the write-path no-overwrite arm.)
#[test]
fn issue_2878_mcp_store_error_mode_refuses_and_preserves_content() {
    crate::identity::attest::permissive_attestation_for_lib_tests();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("m.db");
    let conn = db::open(&path).expect("open");
    let ttl = ResolvedTtl::default();

    let first = handle_store(
        &conn,
        &path,
        &error_mode_params("shared-mcp-title", "mcp/ops", "winner"),
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect("first error-mode store ok");
    let winner_id = first["id"].as_str().expect("id").to_string();
    let row = db::get(&conn, &winner_id).expect("get").expect("row");
    assert_eq!(row.version, 1, "fresh insert lands version=1");

    let err = handle_store(
        &conn,
        &path,
        &error_mode_params("shared-mcp-title", "mcp/ops", "loser"),
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect_err("second error-mode store MUST be refused, never overwrite");
    assert!(err.contains("CONFLICT"), "got: {err}");
    assert!(
        err.contains(&winner_id),
        "conflict names the winner id: {err}"
    );

    // Durable content untouched — the winner's, at version=1 (no upsert bump).
    let row = db::get(&conn, &winner_id)
        .expect("get")
        .expect("row present");
    assert!(
        row.content.contains("from winner"),
        "winner content must be durable, got: {}",
        row.content
    );
    assert_eq!(
        row.version, 1,
        "#2878: no upsert-merge ever bumped the version"
    );
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE title = ?1 AND namespace = ?2",
            rusqlite::params!["shared-mcp-title", "mcp/ops"],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(count, 1, "error mode must leave exactly one row");
}

/// Genuine two-connection race (multi-process-shaped: MCP stdio is
/// single-threaded per process, so two racers are two OS processes / two
/// connections to the same DB file). Exactly one `error`-mode store wins;
/// the loser is refused with the typed `CONFLICT` string — decided by the
/// `(title, namespace)` UNIQUE index, never by a silent upsert. The
/// surviving row is the winner's content at `version = 1`. WAL + a generous
/// busy-timeout keep the loser off the lock-contention path so the outcome
/// is decided by the index, not lock timing.
#[test]
fn issue_2878_mcp_store_error_mode_two_connection_race_one_winner() {
    use std::sync::{Arc, Barrier};
    use std::time::Duration;

    crate::identity::attest::permissive_attestation_for_lib_tests();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("m.db");
    // Materialise the schema once so both racers open an already-migrated
    // file (avoids a migration/DDL race unrelated to this test).
    drop(db::open(&path).expect("seed schema"));

    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for tag in ["a", "b"] {
        let path = path.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let conn = db::open(&path).expect("open");
            conn.busy_timeout(Duration::from_secs(10))
                .expect("busy_timeout");
            let ttl = ResolvedTtl::default();
            let params = error_mode_params("raced-mcp-title", "race/mcp", tag);
            barrier.wait();
            handle_store(
                &conn, &path, &params, None, None, None, &ttl, false, None, None, None,
            )
        }));
    }
    let results: Vec<Result<Value, String>> = handles
        .into_iter()
        .map(|h| h.join().expect("join"))
        .collect();

    let winners: Vec<&Value> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
    assert_eq!(
        winners.len(),
        1,
        "exactly one error-mode store must win the race"
    );
    for r in &results {
        if let Err(e) = r {
            assert!(
                e.contains("CONFLICT"),
                "loser must get the typed CONFLICT refusal, not a silent overwrite / other error: {e}"
            );
        }
    }

    // Exactly one row; its content is the winner's, at version=1 (never upserted).
    let conn = db::open(&path).expect("reopen");
    let winner_id = winners[0]["id"].as_str().expect("id").to_string();
    let row = db::get(&conn, &winner_id)
        .expect("get")
        .expect("winner row");
    assert!(
        row.content.contains("durable content from"),
        "winner content must be durable: {}",
        row.content
    );
    assert_eq!(
        row.version, 1,
        "#2878: the race must never upsert-overwrite (version stays 1)"
    );
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE title = ?1 AND namespace = ?2",
            rusqlite::params!["raced-mcp-title", "race/mcp"],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(count, 1, "the race must leave exactly one row");
}

/// Control: `on_conflict=merge` (the operator's opt-in silent upsert) is
/// UNCHANGED by #2878 — a second merge store on the same key upserts the
/// content and bumps `version`, proving the no-overwrite fix touched ONLY
/// the `error` disposition.
#[test]
fn issue_2878_mcp_store_merge_mode_still_upserts_unchanged() {
    crate::identity::attest::permissive_attestation_for_lib_tests();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("m.db");
    let conn = db::open(&path).expect("open");
    let ttl = ResolvedTtl::default();

    let mut first = error_mode_params("merge-mcp-title", "mcp/merge", "one");
    first["on_conflict"] = json!("merge");
    let id = handle_store(
        &conn, &path, &first, None, None, None, &ttl, false, None, None, None,
    )
    .expect("first merge store")["id"]
        .as_str()
        .expect("id")
        .to_string();

    let mut second = error_mode_params("merge-mcp-title", "mcp/merge", "two");
    second["on_conflict"] = json!("merge");
    handle_store(
        &conn, &path, &second, None, None, None, &ttl, false, None, None, None,
    )
    .expect("second merge store upserts (unchanged by #2878)");

    let row = db::get(&conn, &id).expect("get").expect("row");
    assert!(
        row.content.contains("from two"),
        "merge disposition upserts the incoming content (unchanged): {}",
        row.content
    );
    assert!(
        row.version >= 2,
        "#1632: merge upsert bumps version (proves #2878 changed only error mode), got {}",
        row.version
    );
}

#[test]
fn store_enforced_caller_withholds_and_refuses_cross_owner_duplicate_3496() {
    let _lock = crate::identity::agent_id_env_test_lock();
    let caller = crate::test_support::EnvGuard::capture("AI_MEMORY_AGENT_ID");
    caller.unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut seed = base_params("cross-owner-3496");
    seed["agent_id"] = json!("ai:bob");
    seed["on_conflict"] = json!("merge");
    let seeded = handle_store(
        &conn, &db_path, &seed, None, None, None, &ttl, false, None, None, None,
    )
    .expect("seed another agent's row");
    let id = seeded["id"].as_str().unwrap().to_string();

    caller.set("ai:alice");
    let mut collision = base_params("cross-owner-3496");
    collision["on_conflict"] = json!("merge");
    collision["content"] = json!("An overwrite that the enforced caller must never apply.");
    let err = handle_store(
        &conn, &db_path, &collision, None, None, None, &ttl, false, None, None, None,
    )
    .expect_err("a cross-owner exact duplicate must fail closed");
    // #3695/#3696: cross-owner collision withholds the occupant's id and
    // refuses with the unified unreadable-slot CONFLICT message.
    assert!(
        !err.contains(&id),
        "occupant id must be withheld from non-owner caller: {err}"
    );
    assert!(
        err.contains("(existing id: )") && err.contains("not readable by this caller"),
        "expected withheld cross-owner CONFLICT refusal, got: {err}"
    );
    assert!(
        db::get(&conn, &id)
            .expect("read")
            .expect("seed remains")
            .content
            .contains("This is the body of cross-owner-3496")
    );
}
