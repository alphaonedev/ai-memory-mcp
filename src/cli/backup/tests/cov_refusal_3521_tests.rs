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

struct StubPublishIo {
    remove_err: Option<std::io::ErrorKind>,
    keep_sidecar: bool,
    link_err: Option<std::io::ErrorKind>,
}

impl super::PublishIo for StubPublishIo {
    fn remove_sidecar(&mut self, _path: &std::path::Path) -> std::io::Result<()> {
        if let Some(kind) = self.remove_err {
            return Err(std::io::Error::new(kind, "injected remove failure"));
        }
        if self.keep_sidecar {
            return Ok(());
        }
        Ok(())
    }

    fn hard_link(
        &mut self,
        _staged: &std::path::Path,
        _target: &std::path::Path,
    ) -> std::io::Result<()> {
        if let Some(kind) = self.link_err {
            return Err(std::io::Error::new(kind, "injected link failure"));
        }
        Ok(())
    }
}

#[test]
fn clear_live_sidecars_and_publish_without_replacing_refuse_faults() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("live.db");
    let staged = dir.path().join("staged.db");
    let snapshot = dir.path().join("snap.db");
    let wal = super::sidecar_path(&target, "-wal");
    std::fs::write(&wal, b"wal").expect("write wal");

    let mut fail_rm = StubPublishIo {
        remove_err: Some(std::io::ErrorKind::PermissionDenied),
        keep_sidecar: false,
        link_err: None,
    };
    let err = super::clear_live_sidecars(&target, &mut fail_rm).expect_err("remove failure");
    assert!(format!("{err:#}").contains("could not remove the SQLite sidecar"));

    let mut still_there = StubPublishIo {
        remove_err: None,
        keep_sidecar: true,
        link_err: None,
    };
    let err2 =
        super::clear_live_sidecars(&target, &mut still_there).expect_err("sidecar still present");
    assert!(format!("{err2:#}").contains("still present after it was removed"));

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = crate::cli::CliOutput::from_std(&mut stdout, &mut stderr);
    let mut exists_io = StubPublishIo {
        remove_err: None,
        keep_sidecar: false,
        link_err: Some(std::io::ErrorKind::AlreadyExists),
    };
    let err3 =
        super::publish_without_replacing(&staged, &target, &snapshot, &mut exists_io, &mut out)
            .expect_err("target appeared");
    assert!(format!("{err3:#}").contains(super::TARGET_APPEARED));

    let mut exdev_io = StubPublishIo {
        remove_err: None,
        keep_sidecar: false,
        link_err: Some(std::io::ErrorKind::Other),
    };
    let err4 =
        super::publish_without_replacing(&staged, &target, &snapshot, &mut exdev_io, &mut out)
            .expect_err("generic link failure");
    assert!(format!("{err4:#}").contains("without replacing anything"));

    // Real hard link publish where staged file is already unlinked triggers warning path.
    std::fs::write(&staged, b"data").expect("write staged");
    let mut real_io = super::RealPublishIo;
    super::publish_without_replacing(&staged, &target, &snapshot, &mut real_io, &mut out)
        .expect("real publish");
    assert!(target.exists() && !staged.exists());
}

struct FailingReader;

impl std::io::Read for FailingReader {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("read boom"))
    }
}

#[test]
fn copy_stage_verify_and_unverified_restore_note_cover_error_and_warn_paths() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("partial.db");
    let err = super::copy_into_new_file(&mut FailingReader, &dest, None)
        .expect_err("failing reader must fail and clean up");
    assert!(format!("{err:#}").contains("writing"));
    assert!(!dest.exists(), "partial destination must be removed");

    let missing_snap = dir.path().join("missing-snap.db");
    let staged = dir.path().join("staged.db");
    let err2 = super::stage_snapshot(&missing_snap, &staged).expect_err("missing snapshot");
    assert!(format!("{err2:#}").contains("opening snapshot"));

    std::fs::write(&staged, b"not-sqlite").expect("write garbage");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = crate::cli::CliOutput::from_std(&mut stdout, &mut stderr);
    let err3 =
        super::verify_staged_integrity(&staged, &mut out, false).expect_err("not readable sqlite");
    assert!(format!("{err3:#}").contains("not a readable SQLite database"));

    super::note_unverified_restore(
        &mut out,
        &missing_snap,
        &staged,
        super::ManifestVerification::Skipped,
        "--skip-verify",
    )
    .expect("note unverified restore");
    let warn = String::from_utf8(stderr).expect("utf8");
    assert!(warn.contains("WITHOUT a verified manifest") && warn.contains("--skip-verify"));
}
