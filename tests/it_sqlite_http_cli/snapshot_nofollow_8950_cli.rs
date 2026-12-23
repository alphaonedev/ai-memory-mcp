// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated from `ai_memory::storage::snapshot_nofollow_8950_r1_tests` (#10749 Phase 3C A13).

use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use ai_memory::durability::snapshot_fs_seam_for_test::{self as seam, Point};
use ai_memory::storage::{not_durable_info_for_test, symlink_refusal_for_test};

const VICTIM_MODE: u32 = 0o644;
const SOURCE_MODE: u32 = 0o600;
const VICTIM_BYTES: &[u8] = b"victim-bytes";

fn scratch() -> tempfile::TempDir {
    tempfile::TempDir::new().expect("scratch dir")
}

fn victim_file(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("victim");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(VICTIM_MODE)).expect("mode");
}

fn source_db(dir: &Path) -> (rusqlite::Connection, PathBuf) {
    let db = dir.join("source.db");
    let conn = ai_memory::storage::open_unmigrated(&db).expect("open");
    conn.execute_batch("CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('row');")
        .expect("seed");
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(SOURCE_MODE)).expect("mode");
    (conn, db)
}

/// X-6: a symlink planted at the doctor repair snapshot name while the
/// snapshot is staged (the seam runs the plant before the fill, no race) is
/// refused with the exact error; its target is byte-unchanged.
#[test]
fn doctor_repair_snapshot_refuses_planted_symlink_8950() {
    let dir = scratch();
    let (conn, db) = source_db(dir.path());
    let victim = dir.path().join("victim");
    let seen = Rc::new(RefCell::new(None));
    let cell = Rc::clone(&seen);
    let target = victim.clone();
    seam::set_hook(move |point, dest| {
        if point == Point::Fill {
            victim_file(&target, VICTIM_BYTES);
            std::os::unix::fs::symlink(&target, dest).expect("plant");
            *cell.borrow_mut() = Some(dest.to_path_buf());
        }
    });
    let result = ai_memory::cli::doctor::snapshot_before_repair_for_test(&conn, &db, 1, 2);
    seam::reset();
    let link = seen.borrow().clone().expect("hook ran");
    let err = result.expect_err("a planted symlink must be refused");
    assert_eq!(format!("{err:#}"), symlink_refusal_for_test(&link));
    assert_eq!(std::fs::read(&victim).expect("victim"), VICTIM_BYTES);
}

/// v1.0.0 #10214 — a repair snapshot whose directory fsync fails after the
/// link IS written: it stays on disk, and the restamp is refused with the
/// typed "written, not confirmed durable" error (never "could not write").
#[test]
fn doctor_repair_snapshot_dir_sync_failure_refuses_restamp_10214() {
    let dir = scratch();
    let (conn, db) = source_db(dir.path());
    seam::reset();
    seam::inject_step_errno_at(seam::Step::DirSync, libc::EIO, 1);
    let result = ai_memory::cli::doctor::snapshot_before_repair_for_test(&conn, &db, 1, 2);
    seam::reset();
    let err = result.expect_err("a snapshot not confirmed durable refuses the restamp");
    let (errno, snapshot) = not_durable_info_for_test(&err).expect("the typed not-durable error");
    assert_eq!(errno, Some(libc::EIO));
    assert!(
        err.to_string()
            .contains("is written but not confirmed durable"),
        "got {err:#}"
    );
    assert!(
        std::fs::symlink_metadata(&snapshot).is_ok_and(|m| m.is_file()),
        "the written snapshot {} stays",
        snapshot.display()
    );
}
