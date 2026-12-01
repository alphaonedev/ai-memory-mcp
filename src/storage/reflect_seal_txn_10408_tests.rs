// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10408 — every `session_signer::seal_sync` and `reseal_row_sync` caller must
//! admit to `attested_write_ledger` INSIDE the same write transaction that
//! persists the row, so any refused or failed write rolls the ledger admission
//! back atomically and leaves 0 spent ledger rows.
//!
//! Each behavioral test runs inside `crate::config::run_env_isolated_child_or_spawn`
//! so installing the process-global `SESSION_SIGNER` `OnceLock` never collides
//! with sibling lib tests (`synthesis_update_reseals_or_refuses_and_rolls_back_10011`,
//! `reseal_row_sync_maps_refusals_and_seals_10379`).

use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use serde_json::{Value, json};

use crate::db;
use crate::identity::attest;
use crate::identity::keypair::{self, AgentKeypair};
use crate::identity::session_signer;
use crate::models::{Memory, Tier};
use crate::storage::reflect::{ReflectError, ReflectHooks, ReflectInput, reflect_with_hooks};

const AGENT_10408: &str = "ai:seal-txn-10408";
const NS_10408: &str = "seal-txn-10408";
const ATTEST_LEVEL_KEY: &str = "attest_level";
const AGENT_ATTESTED: &str = "agent_attested";
/// Metadata padding that passes the initial `validate_metadata(&input.metadata)`
/// check (`<= 65_536` bytes) but exceeds `65_536` bytes once `reflection_metadata`
/// + `attest_level` + `write_signature` (~300 bytes) are spliced in.
const OVERSIZED_AFTER_SPLICE_PAD: usize = 65_400;

fn install_bound_session_signer() -> (Connection, AgentKeypair) {
    let kp = keypair::generate(AGENT_10408).expect("generate session keypair");
    let installed = session_signer::install_for_lib_test(AGENT_10408, kp.clone());
    assert_eq!(
        installed, AGENT_10408,
        "isolated child must install AGENT_10408 as the session signer"
    );
    let conn = db::open(Path::new(":memory:")).expect("open in-memory db");
    db::register_agent(&conn, AGENT_10408, "nhi", &[]).expect("register session agent");
    db::bind_agent_pubkey_with_keypair(&conn, AGENT_10408, &kp).expect("bind session pubkey");
    (conn, kp)
}

fn ledger_count(conn: &Connection) -> i64 {
    conn.query_row("SELECT COUNT(*) FROM attested_write_ledger", [], |r| {
        r.get(0)
    })
    .expect("count attested_write_ledger rows")
}

fn title_count(conn: &Connection, title: &str) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM memories WHERE namespace = ?1 AND title = ?2",
        rusqlite::params![NS_10408, title],
        |r| r.get(0),
    )
    .expect("count memories by title")
}

fn seed_source(conn: &Connection, title: &str) -> String {
    let now = attest::now_attestable_rfc3339();
    let mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: NS_10408.to_string(),
        title: title.to_string(),
        content: format!("Source body for {title}."),
        tags: vec!["src".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "api".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({ crate::META_KEY_AGENT_ID: AGENT_10408 }),
        ..Memory::default()
    };
    db::insert(conn, &mem).expect("seed source memory")
}

fn reflect_input(sources: Vec<String>, title: &str, metadata: Value) -> ReflectInput {
    ReflectInput {
        source_ids: sources,
        title: title.to_string(),
        content: "Synthesised reflection body for #10408 transaction rollback proof.".to_string(),
        namespace: Some(NS_10408.to_string()),
        tags: vec!["reflect".to_string()],
        tier: Tier::Long,
        priority: 7,
        confidence: 0.9,
        source: "api".to_string(),
        agent_id: AGENT_10408.to_string(),
        metadata,
    }
}

/// #10408 primary site (`src/storage/reflect.rs`): post-seal oversized metadata,
/// title collision, and link-insert failure must each return an error AND leave
/// 0 rows in `attested_write_ledger` and 0 reflection rows in `memories`.
#[test]
fn reflect_post_seal_failures_leave_zero_ledger_rows_10408() {
    if crate::config::run_env_isolated_child_or_spawn(
        "storage::reflect::seal_txn_10408_tests::reflect_post_seal_failures_leave_zero_ledger_rows_10408",
    ) {
        return;
    }
    let (conn, _kp) = install_bound_session_signer();
    let s1 = seed_source(&conn, "reflect-src-1");
    let s2 = seed_source(&conn, "reflect-src-2");
    assert_eq!(ledger_count(&conn), 0, "baseline ledger must be empty");

    // Case 1: oversized metadata after reflection + seal splice fails post-seal validation.
    let oversized_meta = json!({ "pad": "x".repeat(OVERSIZED_AFTER_SPLICE_PAD) });
    let err_meta = reflect_with_hooks(
        &conn,
        &reflect_input(
            vec![s1.clone(), s2.clone()],
            "reflect-oversized-10408",
            oversized_meta,
        ),
        &ReflectHooks::default(),
    )
    .expect_err("oversized post-seal reflection metadata must fail");
    assert!(
        matches!(err_meta, ReflectError::Validation(_)),
        "expected Validation error on oversized metadata, got: {err_meta:?}"
    );
    assert_eq!(
        ledger_count(&conn),
        0,
        "#10408: failed reflect (oversized metadata) must leave 0 attested_write_ledger rows"
    );
    assert_eq!(title_count(&conn, "reflect-oversized-10408"), 0);

    // Case 2: title collision inside WriteTxn rolls back the seal ledger row.
    let err_conflict = reflect_with_hooks(
        &conn,
        &reflect_input(vec![s1.clone(), s2.clone()], "reflect-src-1", json!({})),
        &ReflectHooks::default(),
    )
    .expect_err("colliding reflection title must fail");
    assert!(
        matches!(err_conflict, ReflectError::Validation(_)),
        "expected Validation error on title collision, got: {err_conflict:?}"
    );
    assert_eq!(
        ledger_count(&conn),
        0,
        "#10408: failed reflect (title collision) must leave 0 attested_write_ledger rows"
    );

    // Case 3: post-insert link failure inside WriteTxn rolls back both memory & ledger row.
    conn.execute_batch(
        "CREATE TEMP TRIGGER block_reflect_link_10408
         BEFORE INSERT ON memory_links
         BEGIN
             SELECT RAISE(ABORT, 'link insert blocked 10408');
         END;",
    )
    .expect("install link abort trigger");
    let err_link = reflect_with_hooks(
        &conn,
        &reflect_input(
            vec![s1.clone(), s2.clone()],
            "reflect-link-fail-10408",
            json!({}),
        ),
        &ReflectHooks::default(),
    )
    .expect_err("blocked link insert must fail reflection");
    assert!(
        matches!(err_link, ReflectError::Database(_)),
        "expected Database error on blocked link insert, got: {err_link:?}"
    );
    assert_eq!(
        ledger_count(&conn),
        0,
        "#10408: failed reflect (link insert rollback) must leave 0 attested_write_ledger rows"
    );
    assert_eq!(title_count(&conn, "reflect-link-fail-10408"), 0);
    conn.execute_batch("DROP TRIGGER temp.block_reflect_link_10408;")
        .expect("drop link abort trigger");

    // Control: valid reflection succeeds, lands agent_attested, and records exactly 1 ledger row.
    let outcome = reflect_with_hooks(
        &conn,
        &reflect_input(vec![s1, s2], "reflect-ok-10408", json!({})),
        &ReflectHooks::default(),
    )
    .expect("valid reflection must succeed");
    let stored = db::get(&conn, &outcome.id)
        .expect("get reflection")
        .expect("reflection row exists");
    assert_eq!(
        stored.metadata[ATTEST_LEVEL_KEY].as_str(),
        Some(AGENT_ATTESTED),
        "valid reflection must land agent_attested"
    );
    assert_eq!(
        ledger_count(&conn),
        1,
        "valid reflection records 1 ledger row"
    );
}

/// #10408 sibling (`src/storage/mod.rs::entity_register`): post-seal `insert`
/// failure and post-insert `entity_aliases` failure must roll back the
/// `attested_write_ledger` admission and leave 0 spent ledger rows and 0 entity rows.
#[test]
fn entity_register_post_seal_failures_leave_zero_ledger_rows_10408() {
    if crate::config::run_env_isolated_child_or_spawn(
        "storage::reflect::seal_txn_10408_tests::entity_register_post_seal_failures_leave_zero_ledger_rows_10408",
    ) {
        return;
    }
    let (conn, _kp) = install_bound_session_signer();
    assert_eq!(ledger_count(&conn), 0);

    // Case 1: db::insert fails AFTER seal_sync admitted to attested_write_ledger.
    conn.execute_batch(
        "CREATE TEMP TRIGGER block_entity_insert_10408
         BEFORE INSERT ON memories
         WHEN NEW.title = 'EntityInsertFail10408'
         BEGIN
             SELECT RAISE(ABORT, 'entity insert blocked 10408');
         END;",
    )
    .expect("install entity insert abort trigger");
    let err_insert = db::entity_register(
        &conn,
        "EntityInsertFail10408",
        NS_10408,
        &["insert-fail-alias".to_string()],
        &json!({}),
        Some(AGENT_10408),
    )
    .expect_err("blocked entity insert must fail");
    assert!(
        format!("{err_insert:#}").contains("entity insert blocked 10408"),
        "expected trigger error, got: {err_insert:#}"
    );
    assert_eq!(
        ledger_count(&conn),
        0,
        "#10408: failed entity_register (insert failure) must leave 0 attested_write_ledger rows"
    );
    assert_eq!(title_count(&conn, "EntityInsertFail10408"), 0);
    conn.execute_batch("DROP TRIGGER temp.block_entity_insert_10408;")
        .expect("drop entity insert abort trigger");

    // Case 2: entity_aliases insert fails after db::insert; whole txn rolls back ledger + memory.
    conn.execute_batch(
        "CREATE TEMP TRIGGER block_entity_alias_10408
         BEFORE INSERT ON entity_aliases
         BEGIN
             SELECT RAISE(ABORT, 'entity alias blocked 10408');
         END;",
    )
    .expect("install alias abort trigger");
    let err_alias = db::entity_register(
        &conn,
        "EntityAliasFail10408",
        NS_10408,
        &["alias-fail".to_string()],
        &json!({}),
        Some(AGENT_10408),
    )
    .expect_err("blocked entity_aliases insert must fail");
    let _ = err_alias;
    assert_eq!(
        ledger_count(&conn),
        0,
        "#10408: failed entity_register (alias rollback) must leave 0 attested_write_ledger rows"
    );
    assert_eq!(title_count(&conn, "EntityAliasFail10408"), 0);
    conn.execute_batch("DROP TRIGGER temp.block_entity_alias_10408;")
        .expect("drop alias abort trigger");

    // Control: valid entity_register succeeds, lands agent_attested, and records 1 ledger row.
    let reg = db::entity_register(
        &conn,
        "EntityOk10408",
        NS_10408,
        &["ok-alias".to_string()],
        &json!({}),
        Some(AGENT_10408),
    )
    .expect("valid entity_register must succeed");
    assert!(reg.created);
    let stored = db::get(&conn, &reg.entity_id)
        .expect("get entity")
        .expect("entity row exists");
    assert_eq!(
        stored.metadata[ATTEST_LEVEL_KEY].as_str(),
        Some(AGENT_ATTESTED),
        "valid entity must land agent_attested"
    );
    assert_eq!(ledger_count(&conn), 1, "valid entity records 1 ledger row");
}

/// #10408 pinned sibling (`src/storage/mod.rs::consolidate_with_expected_versions`):
/// post-seal failure inside `WriteTxn` must roll back the `attested_write_ledger`
/// admission and leave 0 ledger rows and all sources intact.
#[test]
fn consolidate_post_seal_failure_rolls_back_ledger_row_10408() {
    if crate::config::run_env_isolated_child_or_spawn(
        "storage::reflect::seal_txn_10408_tests::consolidate_post_seal_failure_rolls_back_ledger_row_10408",
    ) {
        return;
    }
    let (conn, _kp) = install_bound_session_signer();
    let s1 = seed_source(&conn, "cons-src-1");
    let s2 = seed_source(&conn, "cons-src-2");
    assert_eq!(ledger_count(&conn), 0);

    conn.execute_batch(
        "CREATE TEMP TRIGGER block_consolidate_insert_10408
         BEFORE INSERT ON memories
         WHEN NEW.title = 'cons-fail-10408'
         BEGIN
             SELECT RAISE(ABORT, 'consolidate insert blocked 10408');
         END;",
    )
    .expect("install consolidate trigger");
    let err = db::consolidate_with_expected_versions(
        &conn,
        &[s1.clone(), s2.clone()],
        "cons-fail-10408",
        "Consolidated summary blocked after seal.",
        NS_10408,
        &Tier::Long,
        "api",
        AGENT_10408,
        false,
        None,
    )
    .expect_err("blocked consolidate insert must fail");
    assert!(
        err.to_string().contains("consolidate insert blocked 10408"),
        "expected trigger error, got: {err:#}"
    );
    assert_eq!(
        ledger_count(&conn),
        0,
        "#10408: failed consolidate must roll back attested_write_ledger to 0 rows"
    );
    assert!(
        db::get(&conn, &s1).expect("get s1").is_some()
            && db::get(&conn, &s2).expect("get s2").is_some(),
        "failed consolidate must leave source memories intact"
    );
    conn.execute_batch("DROP TRIGGER temp.block_consolidate_insert_10408;")
        .expect("drop consolidate trigger");

    // Control: valid consolidate succeeds, lands agent_attested, and records 1 ledger row.
    let new_id = db::consolidate_with_expected_versions(
        &conn,
        &[s1, s2],
        "cons-ok-10408",
        "Consolidated summary succeeded in #10408.",
        NS_10408,
        &Tier::Long,
        "api",
        AGENT_10408,
        false,
        None,
    )
    .expect("valid consolidate must succeed");
    let stored = db::get(&conn, &new_id)
        .expect("get consolidated")
        .expect("consolidated row exists");
    assert_eq!(
        stored.metadata[ATTEST_LEVEL_KEY].as_str(),
        Some(AGENT_ATTESTED)
    );
    assert_eq!(ledger_count(&conn), 1);
}

fn walk_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .expect("read_dir")
        .map(|e| e.expect("dir entry").path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            walk_rs(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

/// Strip `//` line comments and everything after a top-level `#[cfg(test)]`
/// marker so the ratchet scans only production code.
fn prod_code_lines(src: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (idx, line) in src.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed == "#[cfg(test)]" {
            break;
        }
        let code = line.split("//").next().unwrap_or("");
        out.push((idx + 1, code.to_string()));
    }
    out
}

/// #10408 whole-`src/` allowlist source ratchet:
/// 1. Enumerates EVERY production `seal_sync(` and `reseal_row_sync(` call site
///    across `src/` (outside `src/identity/session_signer.rs`) and requires every
///    site to be in the audited allowlist.
/// 2. Verifies `src/storage/reflect.rs` calls `WriteTxn::begin` BEFORE `seal_sync(`.
/// 3. Verifies `src/storage/mod.rs::entity_register` wraps `seal_sync(` inside
///    `in_write_txn` and `src/mcp/tools/store/mod.rs::handle_store_inner` wraps
///    `seal_sync(` inside `in_write_txn`.
#[test]
fn all_seal_sync_and_reseal_callers_are_audited_and_txn_wrapped_10408() {
    let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    walk_rs(&root.join("src"), &mut files);

    let allowed_seal_files = [
        "src/storage/reflect.rs",
        "src/storage/mod.rs",
        "src/mcp/tools/store/mod.rs",
    ];
    let allowed_reseal_files = ["src/mcp/tools/store/mod.rs"];

    let mut unexpected = Vec::new();
    for path in &files {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string();
        if rel == "src/identity/session_signer.rs" || rel.ends_with("_tests.rs") {
            continue;
        }
        let src = fs::read_to_string(path).expect("read src file");
        for (line_no, code) in prod_code_lines(&src) {
            if code.contains("seal_sync(") && !allowed_seal_files.contains(&rel.as_str()) {
                unexpected.push(format!("{rel}:{line_no}: unaudited seal_sync("));
            }
            if code.contains("reseal_row_sync(") && !allowed_reseal_files.contains(&rel.as_str()) {
                unexpected.push(format!("{rel}:{line_no}: unaudited reseal_row_sync("));
            }
        }
    }
    assert!(
        unexpected.is_empty(),
        "#10408 unaudited seal_sync/reseal_row_sync caller(s):\n{}",
        unexpected.join("\n")
    );

    // Ordering check 1: reflect.rs must open WriteTxn::begin BEFORE seal_sync(.
    let reflect_src = fs::read_to_string(root.join("src/storage/reflect.rs")).expect("reflect.rs");
    let reflect_prod: Vec<(usize, String)> = prod_code_lines(&reflect_src);
    let txn_line = reflect_prod
        .iter()
        .find(|(_, c)| c.contains("WriteTxn::begin("))
        .map(|(n, _)| *n)
        .expect("reflect.rs must call WriteTxn::begin");
    let seal_line = reflect_prod
        .iter()
        .find(|(_, c)| c.contains("seal_sync("))
        .map(|(n, _)| *n)
        .expect("reflect.rs must call seal_sync");
    assert!(
        txn_line < seal_line,
        "#10408: reflect.rs calls seal_sync at line {seal_line} BEFORE WriteTxn::begin at line {txn_line}"
    );

    // Ordering check 2: entity_register in src/storage/mod.rs must call in_write_txn before seal_sync(.
    let storage_src = fs::read_to_string(root.join("src/storage/mod.rs")).expect("storage/mod.rs");
    let ent_start = storage_src
        .find("pub fn entity_register(")
        .expect("entity_register fn");
    let ent_end = storage_src[ent_start..]
        .find("pub fn entity_get_by_alias(")
        .expect("entity_get_by_alias fn");
    let ent_body = &storage_src[ent_start..ent_start + ent_end];
    let ent_txn = ent_body
        .find("in_write_txn(")
        .expect("#10408: entity_register must wrap seal_sync + insert + aliases in in_write_txn");
    let ent_seal = ent_body
        .find("seal_sync(")
        .expect("entity_register must call seal_sync");
    assert!(
        ent_txn < ent_seal,
        "#10408: entity_register calls seal_sync before in_write_txn"
    );

    // Ordering check 3: handle_store_inner in src/mcp/tools/store/mod.rs must wrap seal_sync( in in_write_txn.
    let store_src =
        fs::read_to_string(root.join("src/mcp/tools/store/mod.rs")).expect("store/mod.rs");
    let store_start = store_src
        .find("fn handle_store_inner(")
        .expect("handle_store_inner fn");
    let store_body = &store_src[store_start..];
    let seal_pos = store_body
        .find("seal_sync(")
        .expect("handle_store_inner must call seal_sync");
    let before_seal = &store_body[..seal_pos];
    let last_insert_txn = before_seal
        .rfind("in_write_txn(")
        .expect("#10408: handle_store_inner must wrap seal_sync inside in_write_txn");
    let quota_pos = before_seal
        .find("quotas::check_and_record(")
        .expect("handle_store_inner calls quotas::check_and_record before insert");
    assert!(
        last_insert_txn > quota_pos,
        "#10408: handle_store_inner must seal inside the insert in_write_txn after governance/quota gates"
    );
}
