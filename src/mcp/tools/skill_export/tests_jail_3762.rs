// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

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

fn seed_skill_with_resource(
    conn: &rusqlite::Connection,
    id: &str,
    resource_path: &str,
    content: &[u8],
) {
    let body_blob = zstd::encode_all("Body.\n".as_bytes(), 3).expect("zstd body");
    let res_blob = zstd::encode_all(content, 3).expect("zstd resource");
    let digest = vec![0xcd_u8; 32];
    conn.execute(
        "INSERT INTO skills (id, namespace, name, description, metadata, body_blob, digest, created_at) \
         VALUES (?1, 'ns-jail', 'jailed-res', 'desc', '{}', ?2, ?3, 0)",
        params![id, body_blob, digest],
    )
    .expect("insert skill");
    conn.execute(
        "INSERT INTO skill_resources (skill_id, resource_path, resource_kind, content_blob, digest) \
         VALUES (?1, ?2, 'reference', ?3, ?4)",
        params![id, resource_path, res_blob, digest],
    )
    .expect("insert resource");
    crate::mcp::reseal_skill_digest_for_tests(conn, id).expect("reseal");
}

#[test]
fn classify_skill_export_failure_covers_read_sanitized_and_refused() {
    let (class, text) = classify_skill_export_failure(&SkillExportFailure::Read {
        skill_id: "sk-1".to_owned(),
        raw: "opaque internal sqlite detail".to_owned(),
    });
    assert_eq!(class, SkillExportClass::Read(SkillReadClass::Internal));
    assert!(!text.contains("opaque internal sqlite detail"));

    let (refused_class, refused_text) =
        classify_skill_export_failure(&SkillExportFailure::Refused("fixed refusal".to_owned()));
    assert_eq!(refused_class, SkillExportClass::Refused);
    assert_eq!(refused_text, "fixed refusal");
}

#[test]
fn handle_skill_export_classified_missing_skill_returns_read_failure() {
    let (conn, _dir, db_path) = open_db();
    let err = handle_skill_export_classified(
        &conn,
        &db_path,
        &json!({"skill_id": "missing-3762", "target_folder": "out"}),
        None,
        None,
    )
    .expect_err("missing skill must fail");
    assert!(
        matches!(err, SkillExportFailure::Read { ref skill_id, .. } if skill_id == "missing-3762"),
        "expected Read failure for missing skill, got: {err:?}"
    );
}

#[test]
fn export_in_root_rejects_missing_or_empty_required_args() {
    let (conn, dir, _db_path) = open_db();
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).expect("mkdir root");

    let e1 =
        handle_skill_export_in_root(&conn, &json!({"target_folder": "out"}), None, &root, None)
            .expect_err("missing skill_id");
    assert_eq!(e1, "memory_skill_export requires 'skill_id'");

    let e2 = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": "", "target_folder": "out"}),
        None,
        &root,
        None,
    )
    .expect_err("empty skill_id");
    assert_eq!(e2, "memory_skill_export requires 'skill_id'");

    let e3 = handle_skill_export_in_root(&conn, &json!({"skill_id": "s1"}), None, &root, None)
        .expect_err("missing target_folder");
    assert_eq!(e3, "memory_skill_export requires 'target_folder'");

    let e4 = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": "s1", "target_folder": ""}),
        None,
        &root,
        None,
    )
    .expect_err("empty target_folder");
    assert_eq!(e4, "memory_skill_export requires 'target_folder'");
}

#[test]
fn export_in_root_rejects_regular_file_as_export_root() {
    let (conn, dir, _db_path) = open_db();
    let file_root = dir.path().join("not-a-dir");
    std::fs::write(&file_root, b"x").expect("write file root");
    let err = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": "s1", "target_folder": "out"}),
        None,
        &file_root,
        None,
    )
    .expect_err("file root must fail");
    assert_eq!(err, "skills-export root is not a directory");
}

#[test]
fn export_in_root_create_dir_all_and_skill_md_write_failures_render_kind_not_path() {
    let (conn, dir, _db_path) = open_db();
    let id = "3762dddd-0000-0000-0000-000000000004";
    seed_skill(&conn, id);
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).expect("mkdir root");
    let canon_root = std::fs::canonicalize(&root).expect("canon root");
    let canon_spelling = canon_root.to_str().expect("utf8");

    std::fs::write(root.join("blocker"), b"file").expect("write blocker file");
    let mkdir_err = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id, "target_folder": "blocker/sub"}),
        None,
        &root,
        None,
    )
    .expect_err("create_dir_all beneath a regular file must fail");
    assert!(
        mkdir_err.starts_with("cannot create target_folder 'blocker/sub': "),
        "unexpected error: {mkdir_err}"
    );
    assert!(!mkdir_err.contains(canon_spelling));

    std::fs::create_dir_all(root.join("md-dir/SKILL.md")).expect("mkdir SKILL.md");
    let write_err = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id, "target_folder": "md-dir"}),
        None,
        &root,
        None,
    )
    .expect_err("writing SKILL.md over a directory must fail");
    assert!(
        write_err.starts_with("cannot write SKILL.md for target_folder 'md-dir': "),
        "unexpected error: {write_err}"
    );
    assert!(!write_err.contains(canon_spelling));
}

#[test]
fn export_in_root_refuses_unsafe_stored_resource_paths() {
    let (conn, dir, _db_path) = open_db();
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).expect("mkdir root");

    let id_parent = "3762eeee-0000-0000-0000-000000000005";
    seed_skill_with_resource(&conn, id_parent, "../escape.txt", b"bad");
    let err_parent = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id_parent, "target_folder": "unsafe-parent"}),
        None,
        &root,
        None,
    )
    .expect_err("parent traversal resource path must be refused");
    assert_eq!(err_parent, EXPORT_RESOURCE_PATH_REFUSED);

    let id_abs = "3762ffff-0000-0000-0000-000000000006";
    seed_skill_with_resource(&conn, id_abs, "/abs/escape.txt", b"bad");
    let err_abs = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id_abs, "target_folder": "unsafe-abs"}),
        None,
        &root,
        None,
    )
    .expect_err("absolute resource path must be refused");
    assert_eq!(err_abs, EXPORT_RESOURCE_PATH_REFUSED);
}

#[test]
fn export_in_root_resource_mkdir_and_write_failures_render_kind_not_path() {
    let (conn, dir, _db_path) = open_db();
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).expect("mkdir root");
    let canon_root = std::fs::canonicalize(&root).expect("canon root");
    let canon_spelling = canon_root.to_str().expect("utf8");

    let id_dir = "37621111-0000-0000-0000-000000000007";
    seed_skill_with_resource(&conn, id_dir, "sub/note.txt", b"hello");
    std::fs::create_dir_all(root.join("res-dir-fail")).expect("mkdir target");
    std::fs::write(root.join("res-dir-fail/resources"), b"file").expect("write resources blocker");
    let dir_err = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id_dir, "target_folder": "res-dir-fail"}),
        None,
        &root,
        None,
    )
    .expect_err("creating resource dir through a file must fail");
    assert!(
        dir_err.starts_with("cannot create resource directory: "),
        "unexpected error: {dir_err}"
    );
    assert!(!dir_err.contains(canon_spelling));

    let id_file = "37622222-0000-0000-0000-000000000008";
    seed_skill_with_resource(&conn, id_file, "note.txt", b"hello");
    std::fs::create_dir_all(root.join("res-file-fail/resources/note.txt"))
        .expect("mkdir note.txt blocker");
    let file_err = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id_file, "target_folder": "res-file-fail"}),
        None,
        &root,
        None,
    )
    .expect_err("writing resource over a directory must fail");
    assert!(
        file_err.starts_with("cannot write an exported resource: "),
        "unexpected error: {file_err}"
    );
    assert!(!file_err.contains(canon_spelling));
}

#[test]
fn resolve_export_root_covers_whitespace_in_memory_and_blocker_errors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ai-memory.db");

    // Whitespace-only configured root falls through to default root beside store.
    let resolved = resolve_export_root(Some("   \t  "), &db_path).expect("default root");
    assert!(resolved.is_dir());

    // In-memory store with no configured root refuses cleanly.
    let err = resolve_export_root(None, Path::new(":memory:")).expect_err("in-memory must refuse");
    assert!(err.contains("in-memory"), "{err}");

    // Default root already existing as a regular file refuses.
    let file_blocker_dir = tempfile::tempdir().expect("blocker dir");
    let file_blocker_db = file_blocker_dir.path().join("ai-memory.db");
    std::fs::write(
        file_blocker_dir.path().join(DEFAULT_EXPORT_DIR_NAME),
        b"not a dir",
    )
    .expect("write blocker");
    let err_file =
        resolve_export_root(None, &file_blocker_db).expect_err("regular file default root");
    assert!(err_file.contains("not a directory"), "{err_file}");

    // Parent path blocked by a regular file fails create_dir_all cleanly.
    let parent_blocker = dir.path().join("not-a-dir");
    std::fs::write(&parent_blocker, b"x").expect("write parent blocker");
    let blocked_db = parent_blocker.join("ai-memory.db");
    let err_mk = resolve_export_root(None, &blocked_db).expect_err("mkdir through file");
    assert!(
        err_mk.contains("cannot create the default skills-export root"),
        "{err_mk}"
    );
}

#[test]
fn export_in_root_covers_missing_root_none_resource_and_symlink_escape() {
    let (conn, dir, _db_path) = open_db();
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).expect("mkdir root");

    let skill_id = "37623333-0000-0000-0000-000000000009";
    seed_skill(&conn, skill_id);
    // Non-existent export root refuses without revealing raw path.
    let missing_root = dir.path().join("does-not-exist");
    let err_missing = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": skill_id, "target_folder": "out"}),
        None,
        &missing_root,
        None,
    )
    .expect_err("missing root must refuse");
    assert!(err_missing.contains("does not exist"), "{err_missing}");

    // Unreadable/missing resource row with NULL content skips cleanly and exports SKILL.md.
    conn.execute(
        "INSERT INTO skill_resources (skill_id, path, content, digest) VALUES (?1, 'empty.bin', NULL, zeroblob(32))",
        [skill_id],
    )
    .ok();
    let ok = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": skill_id, "target_folder": "clean-out"}),
        None,
        &root,
        None,
    )
    .expect("export succeeds");
    assert_eq!(ok["exported"], true);
    assert!(root.join("clean-out/SKILL.md").is_file());

    // Symlink inside root pointing outside root refuses cleanly.
    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().expect("outside dir");
        let link = root.join("escape-link");
        std::os::unix::fs::symlink(outside.path(), &link).expect("symlink");
        let err_esc = handle_skill_export_in_root(
            &conn,
            &json!({"skill_id": skill_id, "target_folder": "escape-link"}),
            None,
            &root,
            None,
        )
        .expect_err("symlink escape must refuse");
        assert!(err_esc.contains("outside"), "{err_esc}");
    }

    // classify_skill_export_failure sanitizes raw internal read error strings.
    let (class, text) = classify_skill_export_failure(&SkillExportFailure::Read {
        skill_id: skill_id.to_string(),
        raw: "sqlite error: disk I/O error at /secret/operator/path".to_string(),
    });
    assert!(matches!(class, SkillExportClass::Read(_)));
    assert!(!text.contains("/secret/operator/path"), "{text}");

    // Export with non-existent configured root fails closed via handle_skill_export_classified.
    let bad_cfg = dir.path().join("no-such-configured-root");
    let err_bad_cfg = resolve_export_root(
        Some(bad_cfg.to_str().expect("utf8")),
        &dir.path().join("db"),
    )
    .expect_err("missing configured root");
    assert!(err_bad_cfg.contains("does not exist"), "{err_bad_cfg}");
}
