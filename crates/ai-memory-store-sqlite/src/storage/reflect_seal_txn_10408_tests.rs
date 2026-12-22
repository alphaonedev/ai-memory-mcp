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
    // #10171: provision the agent's public key in the child's isolated
    // out-of-database trust anchor (empty key dir is refused fail-closed).
    let anchor_dir = keypair::resolved_default_key_dir_path().expect("child key dir");
    keypair::save(&kp, &anchor_dir).expect("anchor keypair");
    // #10012: register and bind BEFORE installing the session signer, matching
    // stdio boot order (REFUSE_UNBOUND).
    let conn = db::open(Path::new(":memory:")).expect("open in-memory db");
    db::register_agent(&conn, AGENT_10408, "nhi", &[]).expect("register session agent");
    db::bind_agent_pubkey_with_keypair(&conn, AGENT_10408, &kp).expect("bind session pubkey");
    let installed = session_signer::install_for_lib_test(AGENT_10408, kp.clone());
    assert_eq!(
        installed, AGENT_10408,
        "isolated child must install AGENT_10408 as the session signer"
    );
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
    assert!(
        format!("{err_alias:#}").contains("entity alias blocked 10408"),
        "expected alias trigger error, got: {err_alias:#}"
    );
    assert_eq!(
        ledger_count(&conn),
        0,
        "#10408: failed entity_register (alias rollback) must leave 0 attested_write_ledger rows"
    );
    assert_eq!(title_count(&conn, "EntityAliasFail10408"), 0);
    conn.execute_batch("DROP TRIGGER temp.block_entity_alias_10408;")
        .expect("drop alias abort trigger");

    // Case 3 (SEC-4): oversized post-seal metadata fails validate_metadata inside in_write_txn
    // and rolls back the replay-ledger row.
    let oversized_entity_meta = json!({ "pad": "x".repeat(OVERSIZED_AFTER_SPLICE_PAD) });
    let err_meta = db::entity_register(
        &conn,
        "EntityOversizedMeta10408",
        NS_10408,
        &["oversized-alias".to_string()],
        &oversized_entity_meta,
        Some(AGENT_10408),
    )
    .expect_err("oversized post-seal entity metadata must fail");
    assert!(
        format!("{err_meta:#}").contains("exceeds"),
        "expected metadata size error, got: {err_meta:#}"
    );
    assert_eq!(
        ledger_count(&conn),
        0,
        "#10408: failed entity_register (oversized post-seal metadata) must leave 0 ledger rows"
    );
    assert_eq!(title_count(&conn, "EntityOversizedMeta10408"), 0);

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

/// Strip Rust comments (`//`, nested `/* ... */`) and string/byte/c-string/char
/// literals while preserving newlines and byte offsets so neither comments nor
/// string literals can spoof or hide calls in source-ratchet scans.
fn strip_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;
    while i < len {
        // Line comment
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            out.push_str("  ");
            i += 2;
            while i < len && depth > 0 {
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                } else if bytes[i] == b'\n' {
                    out.push('\n');
                    i += 1;
                } else {
                    let ch = src[i..].chars().next().unwrap_or(' ');
                    let n = ch.len_utf8();
                    for _ in 0..n {
                        out.push(' ');
                    }
                    i += n;
                }
            }
            continue;
        }
        // Raw string literal: r#"..."#, br#"..."#, cr#"..."#
        let raw_start = if bytes[i] == b'r' {
            Some(i + 1)
        } else if i + 1 < len && (bytes[i] == b'b' || bytes[i] == b'c') && bytes[i + 1] == b'r' {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_start {
            let prev_ident =
                i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if !prev_ident {
                let mut hashes = 0usize;
                while j < len && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < len && bytes[j] == b'"' {
                    let prefix_len = (j + 1) - i;
                    for _ in 0..prefix_len {
                        out.push(' ');
                    }
                    i = j + 1;
                    while i < len {
                        if bytes[i] == b'"'
                            && i + 1 + hashes <= len
                            && bytes[i + 1..i + 1 + hashes].iter().all(|&b| b == b'#')
                        {
                            for _ in 0..=hashes {
                                out.push(' ');
                            }
                            i += 1 + hashes;
                            break;
                        }
                        if bytes[i] == b'\n' {
                            out.push('\n');
                            i += 1;
                        } else {
                            let ch = src[i..].chars().next().unwrap_or(' ');
                            let n = ch.len_utf8();
                            for _ in 0..n {
                                out.push(' ');
                            }
                            i += n;
                        }
                    }
                    continue;
                }
            }
        }
        // Normal / byte / c string literal: "...", b"...", c"..."
        let quote_pos = if bytes[i] == b'"' {
            Some(i)
        } else if i + 1 < len
            && (bytes[i] == b'b' || bytes[i] == b'c')
            && bytes[i + 1] == b'"'
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            Some(i + 1)
        } else {
            None
        };
        if let Some(q) = quote_pos {
            for _ in i..=q {
                out.push(' ');
            }
            i = q + 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    let ch = src[i + 1..].chars().next().unwrap_or(' ');
                    let n = ch.len_utf8();
                    out.push(' ');
                    for _ in 0..n {
                        out.push(if ch == '\n' { '\n' } else { ' ' });
                    }
                    i += 1 + n;
                } else if bytes[i] == b'"' {
                    out.push(' ');
                    i += 1;
                    break;
                } else if bytes[i] == b'\n' {
                    out.push('\n');
                    i += 1;
                } else {
                    let ch = src[i..].chars().next().unwrap_or(' ');
                    let n = ch.len_utf8();
                    for _ in 0..n {
                        out.push(' ');
                    }
                    i += n;
                }
            }
            continue;
        }
        // Char / byte-char literal (not a lifetime like `'a`): `'x'`, `'\''`, `b'\''`
        let char_pos = if bytes[i] == b'\'' {
            Some(i)
        } else if i + 1 < len
            && bytes[i] == b'b'
            && bytes[i + 1] == b'\''
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            Some(i + 1)
        } else {
            None
        };
        if let Some(q) = char_pos {
            let mut k = q + 1;
            let mut closed = None;
            if k < len && bytes[k] == b'\\' {
                k += 2;
                while k < len && k <= q + 10 && bytes[k] != b'\'' && bytes[k] != b'\n' {
                    k += 1;
                }
                if k < len && bytes[k] == b'\'' {
                    closed = Some(k);
                }
            } else if k < len {
                let ch = src[k..].chars().next().unwrap_or(' ');
                let next = k + ch.len_utf8();
                if next < len && bytes[next] == b'\'' {
                    closed = Some(next);
                }
            }
            if let Some(end) = closed {
                for _ in i..=end {
                    out.push(' ');
                }
                i = end + 1;
                continue;
            }
        }
        let ch = src[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Remove ONLY items/modules attributed with `#[cfg(test)]` (or `#[cfg(all(test, ...))]`)
/// using brace/semicolon-balanced scanning, so production code appearing AFTER a
/// mid-file `#[cfg(test)]` block is still scanned completely.
fn prod_code_only(src: &str) -> String {
    let stripped = strip_comments_and_strings(src);
    let bytes = stripped.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;
    while i < len {
        if bytes[i] == b'#' && i + 1 < len && bytes[i + 1] == b'[' {
            let mut j = i + 2;
            let mut brackets = 1usize;
            while j < len && brackets > 0 {
                match bytes[j] {
                    b'[' => brackets += 1,
                    b']' => brackets -= 1,
                    _ => {}
                }
                j += 1;
            }
            let attr = &stripped[i..j];
            let compact: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
            let is_cfg_test = compact == "#[cfg(test)]"
                || (compact.starts_with("#[cfg(all(")
                    && (compact.contains("(test,")
                        || compact.contains(",test)")
                        || compact.contains(",test,")));
            if is_cfg_test {
                let mut k = j;
                loop {
                    while k < len && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k + 1 < len && bytes[k] == b'#' && bytes[k + 1] == b'[' {
                        k += 2;
                        let mut b = 1usize;
                        while k < len && b > 0 {
                            match bytes[k] {
                                b'[' => b += 1,
                                b']' => b -= 1,
                                _ => {}
                            }
                            k += 1;
                        }
                    } else {
                        break;
                    }
                }
                let mut parens = 0usize;
                let mut braces = 0usize;
                let mut seen_brace = false;
                while k < len {
                    match bytes[k] {
                        b'(' => parens += 1,
                        b')' => parens = parens.saturating_sub(1),
                        b'{' => {
                            braces += 1;
                            seen_brace = true;
                        }
                        b'}' => {
                            braces = braces.saturating_sub(1);
                            if seen_brace && braces == 0 {
                                k += 1;
                                break;
                            }
                        }
                        b';' if !seen_brace && parens == 0 => {
                            k += 1;
                            break;
                        }
                        _ => {}
                    }
                    k += 1;
                }
                for &b in &bytes[i..k] {
                    out.push(if b == b'\n' { '\n' } else { ' ' });
                }
                i = k;
                continue;
            }
        }
        let ch = stripped[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Extract the brace-balanced body of function `fn_name` from comment/string-stripped code.
fn extract_fn_body<'a>(code: &'a str, fn_name: &str) -> &'a str {
    let needle = format!("fn {fn_name}(");
    let start = code
        .find(&needle)
        .unwrap_or_else(|| panic!("missing `{needle}` in scanned source"));
    let bytes = code.as_bytes();
    let mut i = start + needle.len();
    let mut parens = 1usize;
    while i < bytes.len() && parens > 0 {
        match bytes[i] {
            b'(' => parens += 1,
            b')' => parens -= 1,
            _ => {}
        }
        i += 1;
    }
    let open = code[i..]
        .find('{')
        .map(|o| i + o)
        .unwrap_or_else(|| panic!("missing body `{{` for `{fn_name}`"));
    let mut depth = 0usize;
    for (rel, &b) in bytes[open..].iter().enumerate() {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &code[open..=open + rel];
                }
            }
            _ => {}
        }
    }
    panic!("unclosed body for `{fn_name}`");
}

/// Return identifier-boundary CALL offsets of `call_needle` (excluding `fn <name>(` definitions).
fn call_offsets(code: &str, call_needle: &str) -> Vec<usize> {
    let bytes = code.as_bytes();
    code.match_indices(call_needle)
        .filter(|&(idx, _)| {
            if idx > 0 && (bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_') {
                return false;
            }
            let prefix = code[..idx].trim_end();
            !(prefix.ends_with("fn")
                && (prefix.len() == 2
                    || !prefix.as_bytes()[prefix.len() - 3].is_ascii_alphanumeric()
                        && prefix.as_bytes()[prefix.len() - 3] != b'_'))
        })
        .map(|(idx, _)| idx)
        .collect()
}

/// Return the `(start, end)` byte span of the `in_write_txn(...)` invocation
/// that strictly encloses `call_offset`, or `None` if `call_offset` is outside
/// every `in_write_txn(...)` block.
fn in_write_txn_span_for(fn_body: &str, call_offset: usize) -> Option<(usize, usize)> {
    let bytes = fn_body.as_bytes();
    for txn_start in call_offsets(fn_body, "in_write_txn(") {
        if txn_start >= call_offset {
            continue;
        }
        let mut i = txn_start + "in_write_txn(".len();
        let mut depth = 1usize;
        while i < bytes.len() && depth > 0 {
            match bytes[i] {
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
            i += 1;
        }
        if call_offset < i {
            return Some((txn_start, i));
        }
    }
    None
}

/// Verify that `call_offset` inside `fn_body` falls STRICTLY inside the
/// balanced parentheses of an `in_write_txn(` invocation.
fn offset_inside_in_write_txn(fn_body: &str, call_offset: usize) -> bool {
    in_write_txn_span_for(fn_body, call_offset).is_some()
}

/// Return any identifier-boundary occurrences of `ident` in `code` that are
/// neither a `fn <ident>(` definition, a direct `<ident>(` call, nor a plain
/// non-aliased `use ...::<ident>` import (catching `as` aliases and function-
/// item values such as `let f = session_signer::seal_sync;`).
fn disallowed_ident_refs(code: &str, ident: &str) -> Vec<usize> {
    let bytes = code.as_bytes();
    let mut bad = Vec::new();
    for (idx, _) in code.match_indices(ident) {
        let end = idx + ident.len();
        if idx > 0 && (bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_') {
            continue;
        }
        if end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            continue;
        }
        if code[end..].starts_with('(') {
            continue;
        }
        let after = code[end..].trim_start();
        // Only plain (non-aliased) `use ...` imports are permitted without `(`.
        let valid_import_terminator =
            after.starts_with(',') || after.starts_with('}') || after.starts_with(';');
        if !valid_import_terminator {
            bad.push(idx);
            continue;
        }
        // Walk backward to the start of the enclosing statement (stepping over
        // `::{` import group braces).
        let mut stmt_start = 0usize;
        let mut cursor = idx;
        while cursor > 0 {
            cursor -= 1;
            match bytes[cursor] {
                b';' | b'}' => {
                    stmt_start = cursor + 1;
                    break;
                }
                b'{' => {
                    let before_brace = code[..cursor].trim_end();
                    if !before_brace.ends_with("::") {
                        stmt_start = cursor + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        let stmt_head = code[stmt_start..idx].trim_start();
        let is_use_stmt = stmt_head.starts_with("use ")
            || stmt_head.starts_with("pub use ")
            || stmt_head.starts_with("pub(crate) use ");
        if !is_use_stmt {
            bad.push(idx);
        }
    }
    bad
}

fn check_txn_enclosure_write_txn(fn_body: &str, call_needle: &str, expected_calls: usize) -> bool {
    let calls = call_offsets(fn_body, call_needle);
    if calls.len() != expected_calls {
        return false;
    }
    let begins = call_offsets(fn_body, "WriteTxn::begin(");
    let commits: Vec<usize> = fn_body
        .match_indices(".commit(")
        .map(|(idx, _)| idx)
        .collect();
    let [txn_pos] = *begins.as_slice() else {
        return false;
    };
    let [commit_pos] = *commits.as_slice() else {
        return false;
    };
    calls.iter().all(|&pos| txn_pos < pos && pos < commit_pos)
}

fn check_txn_enclosure_in_write_txn(
    fn_body: &str,
    call_needle: &str,
    expected_calls: usize,
) -> bool {
    let calls = call_offsets(fn_body, call_needle);
    calls.len() == expected_calls
        && calls
            .iter()
            .all(|&pos| offset_inside_in_write_txn(fn_body, pos))
}

/// #10408 whole-`src/` allowlist & brace-balanced transaction-enclosure ratchet:
/// 1. Strips all comments/strings and skips ONLY `#[cfg(test)]`-attributed items
///    (never breaking on mid-file `#[cfg(test)]` blocks).
/// 2. Verifies exact production call-site counts across all of `src/` for
///    `seal_sync(`, `reseal_row_sync(`, and `reseal_merged_row(`.
/// 3. Verifies every audited caller executes strictly inside its write transaction
///    (`WriteTxn::begin` or brace-balanced `in_write_txn(...)`), and proves the
///    ratchet catches syntactic bypass mutants (mid-file `#[cfg(test)]`, closed
///    `in_write_txn`, `//` comment spoofs, extra call sites).
#[test]
fn all_seal_sync_and_reseal_callers_are_audited_and_txn_wrapped_10408() {
    let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
    let root = crate::workspace_paths::workspace_root();
    let src_roots = crate::workspace_paths::workspace_source_roots(&root);
    assert!(
        !src_roots.is_empty(),
        "#10408: workspace_source_roots must not be empty"
    );
    let mut files: Vec<(&Path, PathBuf)> = Vec::new();
    for src_root in &src_roots {
        let mut root_files = Vec::new();
        walk_rs(src_root, &mut root_files);
        for path in root_files {
            files.push((src_root.as_path(), path));
        }
    }
    assert!(
        files.len() > 100,
        "#10408: expected >100 scanned .rs files, got {}",
        files.len()
    );

    let mut seal_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut reseal_raw_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut reseal_wrapper_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();

    for (src_root, path) in &files {
        let repo_rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let rel = crate::workspace_paths::logical_src_rel(src_root, path)
            .expect("walked path under src_root");
        if rel == "src/identity/session_signer.rs"
            || rel == "src/storage/session_signer.rs"
            || rel.ends_with("_tests.rs")
        {
            continue;
        }
        let src = fs::read_to_string(path).expect("read src file");
        let prod = prod_code_only(&src);
        for sym in ["seal_sync", "reseal_row_sync", "reseal_merged_row"] {
            assert!(
                disallowed_ident_refs(&prod, sym).is_empty(),
                "#10408: {repo_rel} has aliased or non-call reference to `{sym}`"
            );
        }
        let n_seal = call_offsets(&prod, "seal_sync(").len();
        let n_reseal_raw = call_offsets(&prod, "reseal_row_sync(").len();
        let n_reseal_wrap = call_offsets(&prod, "reseal_merged_row(").len();
        if n_seal > 0 {
            assert!(
                seal_counts.insert(rel.clone(), n_seal).is_none(),
                "#10408: duplicate logical seal_sync file `{rel}` ({repo_rel})"
            );
        }
        if n_reseal_raw > 0 {
            assert!(
                reseal_raw_counts
                    .insert(rel.clone(), n_reseal_raw)
                    .is_none(),
                "#10408: duplicate logical reseal_row_sync file `{rel}` ({repo_rel})"
            );
        }
        if n_reseal_wrap > 0 {
            assert!(
                reseal_wrapper_counts.insert(rel, n_reseal_wrap).is_none(),
                "#10408: duplicate logical reseal_merged_row file ({repo_rel})"
            );
        }
    }

    let expected_seal: std::collections::BTreeMap<String, usize> = [
        ("crates/ai-memory-mcp/src/tools/store/mod.rs".to_string(), 2),
        ("src/storage/consolidate.rs".to_string(), 1),
        ("src/storage/entities.rs".to_string(), 1),
        ("src/storage/pending_execute.rs".to_string(), 1),
        ("src/storage/reflect.rs".to_string(), 1),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        seal_counts, expected_seal,
        "#10408 unexpected production seal_sync( call-site map"
    );

    let expected_reseal_raw: std::collections::BTreeMap<String, usize> = [
        (
            "crates/ai-memory-mcp/src/tools/store/types.rs".to_string(),
            1,
        ),
        ("src/storage/pending_execute.rs".to_string(), 1),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        reseal_raw_counts, expected_reseal_raw,
        "#10408 unexpected production reseal_row_sync( call-site map"
    );

    let expected_reseal_wrap: std::collections::BTreeMap<String, usize> = [
        ("crates/ai-memory-mcp/src/tools/store/mod.rs".to_string(), 2),
        (
            "crates/ai-memory-mcp/src/tools/store/synthesis.rs".to_string(),
            2,
        ),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        reseal_wrapper_counts, expected_reseal_wrap,
        "#10408 unexpected production reseal_merged_row( call-site map"
    );

    // Brace-balanced transaction-enclosure checks on comment/string-stripped production code:
    let read_prod = |rel_under_src: &str| -> String {
        let matches = crate::workspace_paths::find_all_workspace_src_files(&root, rel_under_src);
        assert_eq!(
            matches.len(),
            1,
            "#10408: expected exactly one `{rel_under_src}` across workspace source roots, got {matches:?}"
        );
        prod_code_only(&fs::read_to_string(&matches[0]).expect(rel_under_src))
    };
    let reflect_prod = read_prod("storage/reflect.rs");
    let reflect_fn = extract_fn_body(&reflect_prod, "reflect_with_source_read");
    assert!(
        check_txn_enclosure_write_txn(reflect_fn, "seal_sync(", 1),
        "#10408: reflect_with_source_read must call seal_sync inside WriteTxn::begin"
    );

    let consolidate_prod = read_prod("storage/consolidate.rs");
    let consolidate_fn = extract_fn_body(&consolidate_prod, "consolidate_with_expected_versions");
    assert!(
        check_txn_enclosure_write_txn(consolidate_fn, "seal_sync(", 1),
        "#10408: consolidate_with_expected_versions must call seal_sync inside WriteTxn::begin"
    );
    let entities_prod = read_prod("storage/entities.rs");
    let entity_fn = extract_fn_body(&entities_prod, "entity_register_as");
    assert!(
        check_txn_enclosure_in_write_txn(entity_fn, "seal_sync(", 1),
        "#10408: entity_register_as must call seal_sync inside in_write_txn"
    );
    let pending_prod = read_prod("storage/pending_execute.rs");
    let pending_fn = extract_fn_body(&pending_prod, "execute_pending_effect");
    assert!(
        check_txn_enclosure_in_write_txn(pending_fn, "seal_sync(", 1),
        "#10408: execute_pending_effect store arm must call seal_sync inside in_write_txn"
    );
    assert!(
        check_txn_enclosure_in_write_txn(pending_fn, "reseal_row_sync(", 1),
        "#10408: execute_pending_effect store arm must call reseal_row_sync inside in_write_txn"
    );

    let store_types_prod = read_prod("tools/store/types.rs");
    let reseal_wrapper_fn = extract_fn_body(&store_types_prod, "reseal_merged_row");
    assert!(
        matches!(
            call_offsets(reseal_wrapper_fn, "reseal_row_sync(").as_slice(),
            [_]
        ),
        "#10408: store/types.rs's single reseal_row_sync( call must live inside reseal_merged_row"
    );
    let store_prod = read_prod("tools/store/mod.rs");
    let exact_dup_fn = extract_fn_body(&store_prod, "apply_exact_dup_merge");
    assert!(
        check_txn_enclosure_in_write_txn(exact_dup_fn, "reseal_merged_row(", 1),
        "#10408: apply_exact_dup_merge must call reseal_merged_row inside in_write_txn"
    );
    let store_fn = extract_fn_body(&store_prod, "handle_store_inner");
    assert!(
        check_txn_enclosure_in_write_txn(store_fn, "seal_sync(", 2),
        "#10408: handle_store_inner must call both seal_sync sites (pending queue + insert) inside in_write_txn"
    );
    assert!(
        check_txn_enclosure_in_write_txn(store_fn, "reseal_merged_row(", 1),
        "#10408: handle_store_inner must call fallback reseal_merged_row inside in_write_txn"
    );
    let seal_positions = call_offsets(store_fn, "seal_sync(");
    let gov_pos = call_offsets(store_fn, "enforce_governance(")[0];
    let quota_pos = call_offsets(store_fn, "check_and_record(")[0];
    let [pending_seal_pos, insert_seal_pos] = *seal_positions.as_slice() else {
        panic!("#10408: expected exactly 2 seal_sync sites in handle_store_inner");
    };
    let gov_txn_span = in_write_txn_span_for(store_fn, gov_pos);
    let pending_seal_txn_span = in_write_txn_span_for(store_fn, pending_seal_pos);
    assert!(
        gov_txn_span.is_some() && gov_txn_span == pending_seal_txn_span,
        "#10408: handle_store_inner enforce_governance and pending seal_sync must share the same in_write_txn span"
    );
    assert!(
        pending_seal_pos > gov_pos && pending_seal_pos < quota_pos,
        "#10408: first handle_store_inner seal_sync must sit inside the governance Pending in_write_txn"
    );
    assert!(
        insert_seal_pos > quota_pos,
        "#10408: second handle_store_inner seal_sync must sit inside insert in_write_txn after quota/governance gates"
    );

    let synth_prod = prod_code_only(
        &fs::read_to_string(root.join("crates/ai-memory-mcp/src/tools/store/synthesis.rs"))
            .expect("synthesis.rs"),
    );
    let synth_fn = extract_fn_body(&synth_prod, "apply_synthesis_updates_and_deletes");
    assert!(
        check_txn_enclosure_write_txn(synth_fn, "reseal_merged_row(", 2),
        "#10408: apply_synthesis_updates_and_deletes must call both reseal_merged_row sites inside WriteTxn::begin"
    );

    // Syntactic mutant self-tests proving the ratchet cannot be spoofed:
    let m_mid_cfg_test = r#"
        #[cfg(test)]
        mod mid_tests {
            fn ok_in_test() { let _ = seal_sync(c, m, a); }
        }
        pub fn sneaky_prod() {
            let _ = seal_sync(c, m, a);
        }
    "#;
    assert_eq!(
        call_offsets(&prod_code_only(m_mid_cfg_test), "seal_sync(").len(),
        1,
        "ratchet must still detect production seal_sync AFTER a mid-file #[cfg(test)] block"
    );

    let m_closed_txn = r#"
        fn sneaky() {
            let _ = in_write_txn(conn, || Ok(()));
            let _ = seal_sync(conn, &mut mem, agent);
        }
    "#;
    let m_closed_prod = prod_code_only(m_closed_txn);
    let m_closed_body = extract_fn_body(&m_closed_prod, "sneaky");
    assert!(
        !check_txn_enclosure_in_write_txn(m_closed_body, "seal_sync(", 1),
        "ratchet must reject seal_sync after a CLOSED in_write_txn block"
    );

    let m_comment_spoof = r#"
        fn sneaky() {
            // in_write_txn(conn, || {
            let _ = seal_sync(conn, &mut mem, agent);
            // });
        }
    "#;
    let m_comment_prod = prod_code_only(m_comment_spoof);
    let m_comment_body = extract_fn_body(&m_comment_prod, "sneaky");
    assert!(
        !check_txn_enclosure_in_write_txn(m_comment_body, "seal_sync(", 1),
        "ratchet must reject // in_write_txn comment spoof"
    );

    let m_cfg_any_prod = r#"
        #[cfg(any(feature = "sal", test))]
        pub fn dual_gated() {
            let _ = seal_sync(c, m, a);
        }
    "#;
    assert_eq!(
        call_offsets(&prod_code_only(m_cfg_any_prod), "seal_sync(").len(),
        1,
        "ratchet must scan #[cfg(any(feature = \"sal\", test))] production items"
    );

    let m_post_commit = r#"
        fn sneaky() {
            let tx = WriteTxn::begin(conn)?;
            tx.commit()?;
            let _ = seal_sync(conn, &mut mem, agent);
        }
    "#;
    let m_post_commit_prod = prod_code_only(m_post_commit);
    let m_post_commit_body = extract_fn_body(&m_post_commit_prod, "sneaky");
    assert!(
        !check_txn_enclosure_write_txn(m_post_commit_body, "seal_sync(", 1),
        "ratchet must reject seal_sync placed AFTER WriteTxn::commit()"
    );
    let m_inside_commit = r#"
        fn ok_fn() {
            let tx = WriteTxn::begin(conn)?;
            let _ = seal_sync(conn, &mut mem, agent);
            tx.commit()?;
        }
    "#;
    let m_inside_commit_prod = prod_code_only(m_inside_commit);
    let m_inside_commit_body = extract_fn_body(&m_inside_commit_prod, "ok_fn");
    assert!(
        check_txn_enclosure_write_txn(m_inside_commit_body, "seal_sync(", 1),
        "ratchet must accept seal_sync strictly between WriteTxn::begin and tx.commit()"
    );
    let m_two_txns_gap = r#"
        fn sneaky() {
            let tx1 = WriteTxn::begin(conn)?;
            tx1.commit()?;
            let _ = seal_sync(conn, &mut mem, agent);
            let tx2 = WriteTxn::begin(conn)?;
            tx2.commit()?;
        }
    "#;
    let m_two_txns_prod = prod_code_only(m_two_txns_gap);
    let m_two_txns_body = extract_fn_body(&m_two_txns_prod, "sneaky");
    assert!(
        !check_txn_enclosure_write_txn(m_two_txns_body, "seal_sync(", 1),
        "ratchet must reject seal_sync sitting between two WriteTxn::begin/commit blocks"
    );
    let m_alias_evasion = r#"
        use crate::identity::session_signer::seal_sync as sneaky_seal;
        fn sneaky() { let _ = sneaky_seal(conn, &mut mem, agent); }
    "#;
    assert!(
        !disallowed_ident_refs(&prod_code_only(m_alias_evasion), "seal_sync").is_empty(),
        "ratchet must catch `use ...::seal_sync as alias` evasion"
    );
    let m_fn_item_evasion = r#"
        fn sneaky() {
            let f = crate::identity::session_signer::seal_sync;
            let _ = f(conn, &mut mem, agent);
        }
    "#;
    assert!(
        !disallowed_ident_refs(&prod_code_only(m_fn_item_evasion), "seal_sync").is_empty(),
        "ratchet must catch function-item reference evasion (`let f = ...::seal_sync;`)"
    );
    let m_space_before_paren = r#"
        fn sneaky() {
            let _ = seal_sync (conn, &mut mem, agent);
        }
    "#;
    assert!(
        !disallowed_ident_refs(&prod_code_only(m_space_before_paren), "seal_sync").is_empty(),
        "ratchet must catch whitespace-separated call evasion (`seal_sync (...)`)"
    );
}
