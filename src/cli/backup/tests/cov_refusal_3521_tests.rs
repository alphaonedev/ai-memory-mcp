// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Coverage-pin refusal-arm tests (#3521) for `cli::backup`.

use super::refuse_if_target_in_use;

/// A target that EXISTS but cannot be opened read-write (here: a
/// directory) is refused, left exactly as it was, and the refusal names
/// the move-aside recovery path.
#[test]
fn unopenable_target_refuses_and_is_left_untouched_3550() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("target-is-a-directory.db");
    std::fs::create_dir(&target).expect("mkdir");
    let err = refuse_if_target_in_use(&target)
        .expect_err("a target restore cannot lock must refuse (#3550 Q3)");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("cannot open") && msg.contains("out of the way"),
        "the refusal must say why and name the move-aside path; got: {msg}"
    );
    assert!(target.is_dir(), "the target must be left exactly as it was");
}

/// A target that opens but is not a SQLite database at all — or one
/// opened without its encryption key — makes the lock INCONCLUSIVE (not
/// `SQLITE_BUSY`). It is refused too, byte-for-byte untouched.
#[test]
fn inconclusive_probe_refuses_and_is_left_untouched_3550() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("not-a-database.db");
    let bytes = b"this is not a sqlite header at all\n";
    std::fs::write(&target, bytes).expect("write");
    let err =
        refuse_if_target_in_use(&target).expect_err("an inconclusive lock must refuse (#3550 Q3)");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("cannot take SQLite's lock") && msg.contains("out of the way"),
        "the refusal must say why and name the move-aside path; got: {msg}"
    );
    assert_eq!(
        std::fs::read(&target).expect("read target"),
        bytes,
        "the target must be byte-for-byte untouched"
    );
}
