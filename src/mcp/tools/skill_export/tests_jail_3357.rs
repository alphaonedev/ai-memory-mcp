// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3357 — regression pins for the `target_folder` export jail.
//!
//! `memory_skill_export` is an unprivileged MCP tool; before this the
//! caller-supplied `target_folder` reached `create_dir_all` + `write`
//! verbatim, so any co-located agent held an arbitrary-directory write
//! primitive (the register side got its jail in #1923; the export side
//! did not). Both directions are pinned: the DENIED paths (`..` escape,
//! absolute `/etc`, symlink traversal, an unresolvable root) and the
//! ALLOWED paths (relative + absolute in-root exports still write
//! `SKILL.md`), plus the DEFAULT root — `skills-export` beside the
//! resolved store, mode `0o700` — which is what makes the jail real for a
//! deployment that configures nothing.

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

// ---- root resolution (fail-closed) ----------------------------------

/// LOAD-BEARING (#3357, Fable ruling): with nothing configured the root is
/// `skills-export` BESIDE THE RESOLVED STORE — never the process working
/// directory, which for a daemon is arbitrary (frequently `/` or `$HOME`)
/// and therefore not a jail at all. Created on first use, mode `0o700`.
#[test]
fn default_root_is_skills_export_beside_the_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ai-memory.db");
    let expected = std::fs::canonicalize(dir.path())
        .expect("canon store dir")
        .join(DEFAULT_EXPORT_DIR_NAME);
    assert!(!expected.exists(), "precondition: not created yet");

    let root = resolve_export_root(None, &db_path).expect("default root");
    assert_eq!(root, expected, "default root must sit beside the store");
    assert!(root.is_dir(), "the default root is created on first use");

    // A blank env value is the same as unset.
    assert_eq!(
        resolve_export_root(Some("   "), &db_path).expect("blank root"),
        expected
    );

    // It is NOT the process working directory.
    let cwd = std::fs::canonicalize(std::env::current_dir().expect("cwd")).expect("canon cwd");
    assert_ne!(root, cwd);
    assert_ne!(root, cwd.join(DEFAULT_EXPORT_DIR_NAME));
}

#[test]
#[cfg(unix)]
fn default_root_is_created_owner_only_0700() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ai-memory.db");
    let root = resolve_export_root(None, &db_path).expect("default root");
    let mode = std::fs::metadata(&root)
        .expect("stat root")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, EXPORT_ROOT_MODE,
        "the default export root must be born 0700 (mkdir-time, umask-proof)"
    );
}

#[test]
fn configured_root_overrides_the_default() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ai-memory.db");
    let configured = dir.path().join("operator-root");
    std::fs::create_dir_all(&configured).expect("mkdir");
    let root = resolve_export_root(Some(configured.to_str().expect("utf8")), &db_path)
        .expect("configured root");
    assert_eq!(root, std::fs::canonicalize(&configured).expect("canon"));
    assert!(
        !dir.path().join(DEFAULT_EXPORT_DIR_NAME).exists(),
        "a configured root must not also mint the default"
    );
}

#[test]
fn nonexistent_configured_root_is_refused_and_never_created() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ai-memory.db");
    let missing = dir.path().join("no-such-root");
    let err = resolve_export_root(Some(missing.to_str().expect("utf8")), &db_path)
        .expect_err("a missing export root must fail closed");
    assert!(
        err.contains("is not a directory or does not exist"),
        "unexpected error: {err}"
    );
    assert!(
        err.contains(SKILLS_EXPORT_ROOT_ENV),
        "must name the env: {err}"
    );
    assert!(
        !missing.exists(),
        "an operator root is never created for them (an env typo must refuse)"
    );
}

#[test]
fn in_memory_store_without_a_configured_root_is_refused() {
    let err = resolve_export_root(None, Path::new(IN_MEMORY_DB))
        .expect_err("an in-memory store has no directory to anchor a jail on");
    assert!(
        err.contains(SKILLS_EXPORT_ROOT_ENV),
        "unexpected error: {err}"
    );
}

// ---- DENIED ----------------------------------------------------------

#[test]
fn parent_dir_escape_is_refused_before_any_io() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).expect("mkdir root");
    let escape = dir.path().join("jail-escape-probe");
    let requested = format!("{}/../jail-escape-probe", root.display());

    let err = confine_export_target(&requested, &std::fs::canonicalize(&root).expect("canon"))
        .expect_err("`..` must be refused");
    assert!(err.contains("parent-directory"), "unexpected error: {err}");
    assert!(
        !escape.exists(),
        "the refused export must not have created {}",
        escape.display()
    );
}

#[test]
fn absolute_path_outside_the_root_is_refused_before_any_io() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = std::fs::canonicalize(dir.path()).expect("canon");
    let err = confine_export_target("/etc/ai-memory-3357-probe", &root)
        .expect_err("an absolute out-of-root target must be refused");
    assert!(
        err.contains("resolves outside the skills-export root"),
        "unexpected error: {err}"
    );
    assert!(!Path::new("/etc/ai-memory-3357-probe").exists());
}

#[test]
#[cfg(unix)]
fn symlinked_component_that_leaves_the_root_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&root).expect("mkdir root");
    std::fs::create_dir_all(&outside).expect("mkdir outside");
    std::os::unix::fs::symlink(&outside, root.join("link")).expect("symlink");

    let canon_root = std::fs::canonicalize(&root).expect("canon");
    let err = confine_export_target("link/exported", &canon_root)
        .expect_err("symlink traversal out of the root must be refused");
    assert!(
        err.contains("resolves outside the skills-export root"),
        "unexpected error: {err}"
    );
}

/// The end-to-end #3357 repro over the DEFAULT (unconfigured) root: an
/// agent naming a sibling of the store gets nothing.
#[test]
fn wire_export_refuses_an_out_of_root_target_and_writes_nothing() {
    let (conn, dir, db_path) = open_db();
    let id = "3357aaaa-0000-0000-0000-000000000001";
    seed_skill(&conn, id);
    let root = resolve_export_root(None, &db_path).expect("default root");
    let escape = dir.path().join("escaped");

    let err = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id, "target_folder": escape.to_str().expect("utf8")}),
        None,
        &root,
        None,
    )
    .expect_err("out-of-root export must be refused");
    assert!(
        err.contains("resolves outside the skills-export root"),
        "unexpected error: {err}"
    );
    assert!(!escape.exists(), "refused export must create nothing");
}

#[test]
fn an_unresolvable_root_refuses_the_export() {
    let (conn, dir, _db_path) = open_db();
    let id = "3357eeee-0000-0000-0000-000000000005";
    seed_skill(&conn, id);
    let missing = dir.path().join("no-such-root");
    let err = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id, "target_folder": "out"}),
        None,
        &missing,
        None,
    )
    .expect_err("an unresolvable root must fail closed");
    assert!(
        err.contains("is not a directory or does not exist"),
        "unexpected error: {err}"
    );
}

// ---- ALLOWED ---------------------------------------------------------

/// The zero-config happy path: a relative `target_folder` lands inside the
/// default `skills-export` root beside the store.
#[test]
fn in_root_relative_export_succeeds_under_the_default_root() {
    let (conn, _dir, db_path) = open_db();
    let id = "3357bbbb-0000-0000-0000-000000000002";
    seed_skill(&conn, id);
    let root = resolve_export_root(None, &db_path).expect("default root");

    let v = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id, "target_folder": "nested/exported"}),
        None,
        &root,
        None,
    )
    .expect("in-root relative export must succeed");
    assert_eq!(v["exported"], json!(true));
    assert!(root.join("nested/exported/SKILL.md").is_file());
}

#[test]
fn in_root_absolute_export_succeeds() {
    let (conn, dir, _db_path) = open_db();
    let id = "3357cccc-0000-0000-0000-000000000003";
    seed_skill(&conn, id);
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).expect("mkdir root");
    let target = root.join("exported");

    let v = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().expect("utf8")}),
        None,
        &root,
        None,
    )
    .expect("in-root absolute export must succeed");
    assert_eq!(v["exported"], json!(true));
    assert!(target.join("SKILL.md").is_file());
    // The echoed `target_folder` stays the caller's spelling so the
    // documented round-trip response shape is unchanged.
    assert_eq!(
        v[field_names::TARGET_FOLDER].as_str().expect("target"),
        target.to_str().expect("utf8")
    );
}

#[test]
fn export_root_itself_is_a_legal_target() {
    let (conn, dir, _db_path) = open_db();
    let id = "3357dddd-0000-0000-0000-000000000004";
    seed_skill(&conn, id);
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).expect("mkdir root");

    let v = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id, "target_folder": root.to_str().expect("utf8")}),
        None,
        &root,
        None,
    )
    .expect("the root itself must be exportable");
    assert_eq!(v["exported"], json!(true));
    assert!(root.join("SKILL.md").is_file());
}
