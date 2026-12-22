// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3762 — the skills-import jail renders the jail RELATIONSHIP, not the
//! jail.
//!
//! `handle_skill_register` interpolated the `std::io::Error` `Display` of
//! the `SKILL.md` read (which carries the OS path text for the
//! `std::fs::canonicalize`-resolved folder) into the MCP error, and the
//! import-root escape refusal named the configured root. The fix renders
//! a closed vocabulary — the stable `"skills-import root"` label, the
//! caller's own `folder_path` echo, and the failure class keyed by
//! `std::io::ErrorKind` — and keeps the absolute path on the operator
//! log only. Absence (no resolved absolute path) is paired with presence
//! (the label / the caller echo) on the same sink.

use super::*;

fn open_db() -> (rusqlite::Connection, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("test.db");
    let conn = crate::db::open(&path).expect("db::open");
    (conn, dir)
}

#[test]
#[cfg(unix)]
fn unreadable_skill_md_renders_kind_not_os_error_3762() {
    // Arm (h) #3517 — `handle_skill_register` reaches the identity
    // resolver, so hold the reader token for the whole body. The plain
    // test lock (not the unset guard) keeps arm (e) quiet: no
    // helper-routed mutation is added.
    let _envg = crate::identity::agent_id_env_test_lock();
    let (conn, dir) = open_db();
    // Route the folder through a symlinked parent so the caller-spelled
    // path and the canonicalized path genuinely differ: the echo must
    // stay the caller's spelling while the resolved spelling stays out.
    let actual = dir.path().join("actual-3762");
    std::fs::create_dir_all(actual.join("skill-3762-nomd")).expect("mkdir folder");
    std::os::unix::fs::symlink(&actual, dir.path().join("alias-3762")).expect("symlink");
    let folder = dir.path().join("alias-3762/skill-3762-nomd");
    let folder_spelling = folder.to_str().expect("utf8").to_owned();
    let canon_spelling = std::fs::canonicalize(&folder)
        .expect("canon folder")
        .to_str()
        .expect("utf8")
        .to_owned();
    assert_ne!(
        folder_spelling, canon_spelling,
        "precondition: the alias spelling and the resolved spelling differ"
    );

    let err = handle_skill_register(
        &conn,
        &json!({"folder_path": folder_spelling}),
        None,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .expect_err("a folder without SKILL.md must be refused");
    assert!(
        !err.contains(&canon_spelling),
        "the resolved folder path must not reach the caller: {err}"
    );
    assert!(
        !err.contains("os error"),
        "no raw OS error text reaches the caller: {err}"
    );
    assert!(
        err.contains(&folder_spelling),
        "the caller's own folder echo stays: {err}"
    );
    assert_eq!(
        err,
        format!("cannot read SKILL.md in '{folder_spelling}': not found"),
        "closed vocabulary, byte-pinned: {err}"
    );
}

#[test]
fn import_jail_escape_renders_label_not_path_3762() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("jail-3762");
    std::fs::create_dir_all(&root).expect("mkdir jail");
    let root_s = root.to_str().expect("utf8").to_owned();
    let canon_spelling = std::fs::canonicalize(&root)
        .expect("canon jail")
        .to_str()
        .expect("utf8")
        .to_owned();
    let outside = dir.path().join("elsewhere-3762");
    std::fs::create_dir_all(&outside).expect("mkdir outside");
    let outside_s = outside.to_str().expect("utf8").to_owned();

    let err = resolve_import_root(&outside_s, Some(&root_s))
        .expect_err("a sibling outside the jail must be refused");
    assert!(
        !err.contains(&canon_spelling),
        "the resolved jail path must not reach the caller: {err}"
    );
    assert!(
        err.contains("skills-import root"),
        "the caller gets the jail label: {err}"
    );
    assert_eq!(
        err,
        format!(
            "folder_path '{outside_s}' resolves outside the skills-import root (path-escape refused)"
        ),
        "closed vocabulary, byte-pinned: {err}"
    );
}
