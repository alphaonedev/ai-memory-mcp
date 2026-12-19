// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3762 — the skills-export jail renders the jail RELATIONSHIP, not the
//! jail.
//!
//! The export / register tools rendered a `std::fs::canonicalize`-resolved
//! operator path to the caller (the #3713 "std::fs resolved path crossing
//! to a caller" shape): the resolved export root in refusals, and the
//! `std::io::Error` `Display` (which carries the OS path text) of
//! `create_dir_all` / `canonicalize` / `write`. The fix renders a closed
//! vocabulary — the stable `"skills-export root"` label plus the caller's
//! own `target_folder` echo — and keeps the absolute path on the operator
//! log only. Each refusal pins absence (no resolved absolute root) WITH
//! presence (the label) on the same sink; the succeeding call is the
//! allowed-path control (the caller-supplied relative name may appear).

use super::*;
use rusqlite::params;

fn open_db() -> (rusqlite::Connection, tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("ai-memory.db");
    let conn = crate::db::open(&path).expect("db::open");
    (conn, dir, path)
}

fn seed_skill(conn: &rusqlite::Connection, id: &str) {
    let body_blob = zstd::encode_all("Body.\n".as_bytes(), 3).expect("zstd");
    let digest = vec![0xcd_u8; 32];
    conn.execute(
        "INSERT INTO skills (id, namespace, name, description, metadata, body_blob, digest, created_at) \
         VALUES (?1, 'ns-jail', 'jailed', 'desc', '{}', ?2, ?3, 0)",
        params![id, body_blob, digest],
    )
    .expect("insert skill");
    // #8834 — the export read path verifies the digest; seal the fixture.
    crate::mcp::reseal_skill_digest_for_tests(conn, id).expect("reseal");
}

#[test]
fn unresolvable_export_root_renders_label_not_path_3762() {
    let (conn, dir, _db_path) = open_db();
    let id = "3762aaaa-0000-0000-0000-000000000001";
    seed_skill(&conn, id);
    let missing = dir.path().join("no-such-root-3762");
    let missing_spelling = missing.to_str().expect("utf8").to_owned();

    let err = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id, "target_folder": "out"}),
        None,
        &missing,
        None,
    )
    .expect_err("an unresolvable root must fail closed");
    assert!(
        !err.contains(&missing_spelling),
        "the resolved root path must not reach the caller: {err}"
    );
    assert!(
        err.contains("skills-export root"),
        "the caller gets the jail label: {err}"
    );
    assert_eq!(
        err, "skills-export root is not a directory or does not exist",
        "closed vocabulary, byte-pinned: {err}"
    );
}

#[test]
fn escape_refusal_renders_label_not_path_3762() {
    let (conn, dir, _db_path) = open_db();
    let id = "3762bbbb-0000-0000-0000-000000000002";
    seed_skill(&conn, id);
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).expect("mkdir root");
    let canon_root = std::fs::canonicalize(&root).expect("canon root");
    let canon_spelling = canon_root.to_str().expect("utf8").to_owned();
    let outside = dir.path().join("elsewhere-3762");
    let outside_spelling = outside.to_str().expect("utf8").to_owned();

    let err = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id, "target_folder": outside_spelling}),
        None,
        &root,
        None,
    )
    .expect_err("an out-of-root target must be refused");
    assert!(
        !err.contains(&canon_spelling),
        "the resolved root path must not reach the caller: {err}"
    );
    assert!(
        err.contains("skills-export root"),
        "the caller gets the jail label: {err}"
    );
    assert_eq!(
        err,
        format!(
            "refusing target_folder '{outside_spelling}': resolves outside the \
             skills-export root (path-escape refused; set {SKILLS_EXPORT_ROOT_ENV} \
             to export elsewhere)"
        ),
        "closed vocabulary, byte-pinned: {err}"
    );
}

#[test]
fn success_echoes_caller_spelling_without_root_3762() {
    let (conn, dir, db_path) = open_db();
    let id = "3762cccc-0000-0000-0000-000000000003";
    seed_skill(&conn, id);
    let root = resolve_export_root(None, &db_path).expect("default root");
    let canon_spelling = root.to_str().expect("utf8").to_owned();

    let v = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id, "target_folder": "nested/3762-ok"}),
        None,
        &root,
        None,
    )
    .expect("in-root relative export must succeed");
    assert_eq!(v["exported"], json!(true));
    assert_eq!(
        v[field_names::TARGET_FOLDER].as_str().expect("target"),
        "nested/3762-ok",
        "the echo stays the caller's spelling"
    );
    assert!(
        !v.to_string().contains(&canon_spelling),
        "the success response names no resolved root"
    );
    assert!(root.join("nested/3762-ok/SKILL.md").is_file());
    let _ = dir;
}
