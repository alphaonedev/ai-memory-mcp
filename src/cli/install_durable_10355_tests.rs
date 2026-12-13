// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10355 — `ai-memory install --apply` must atomically replace host agent MCP
//! configs via staged fsync + rename + parent-dir fsync (preserving the
//! existing file's mode bits) AFTER writing an owner-only durable backup.

use super::*;
use crate::storage::snapshot_file::{SYMLINK_REFUSAL_TAIL, seam};

struct SeamReset;
impl Drop for SeamReset {
    fn drop(&mut self) {
        seam::reset();
    }
}

fn apply_args(config: PathBuf) -> InstallArgs {
    InstallArgs {
        target: TargetCmd::ClaudeCode(TargetArgs {
            config: Some(config),
            apply: true,
            dry_run: false,
            uninstall: false,
            binary: Some(PathBuf::from("/usr/local/bin/ai-memory")),
            hook: Some(HookKind::Pretool),
            force: false,
        }),
    }
}

/// #10355 — atomic replace preserves the existing config's Unix mode bits,
/// writes an owner-only (0600) durable backup BEFORE replacing, and fsyncs the
/// parent directory for BOTH the backup and the replaced config.
#[test]
fn apply_preserves_existing_file_mode_and_creates_private_durable_backup_10355() {
    let _reset = SeamReset;
    #[cfg(unix)]
    let modes = [0o644_u32, 0o640_u32, 0o600_u32];
    #[cfg(not(unix))]
    let modes = [0_u32];

    for expected_mode in modes {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("settings.json");
        let original = "{\n  \"existing\": true\n}\n";
        std::fs::write(&cfg, original).expect("seed config");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(expected_mode))
                .expect("set initial mode");
        }

        seam::reset();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        run(&apply_args(cfg.clone()), None, &mut out).expect("install --apply succeeds");
        let dir_syncs = seam::take_dir_syncs();
        seam::reset();

        // 1. Both backup and replaced config fsynced the parent directory.
        assert!(
            dir_syncs.len() >= 2,
            "mode {expected_mode:o}: expected >= 2 parent-dir fsyncs (backup + replace), got {dir_syncs:?}"
        );

        // 2. Durable owner-only backup exists with exact original bytes.
        let backups: Vec<PathBuf> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains(".bak."))
            })
            .collect();
        assert_eq!(
            backups.len(),
            1,
            "mode {expected_mode:o}: expected 1 backup file, found {backups:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&backups[0]).expect("read backup"),
            original,
            "backup must hold exact original bytes"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let bak_mode = std::fs::metadata(&backups[0])
                .expect("stat backup")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                bak_mode, 0o600,
                "backup must be owner-only 0600, got {bak_mode:o}"
            );
            let cfg_mode = std::fs::metadata(&cfg)
                .expect("stat replaced config")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                cfg_mode, expected_mode,
                "replaced config must preserve existing mode {expected_mode:o}, got {cfg_mode:o}"
            );
        }
    }
}

/// #10355 — a failure during the atomic replace (`FileSync` or `Rename`) leaves
/// the original host config untouched (byte-identical + original mode) while
/// keeping the durable backup created beforehand.
#[test]
fn apply_failed_replace_leaves_original_config_untouched_10355() {
    let _reset = SeamReset;
    for (step, errno, nth) in [
        // 1st FileSync is the backup; 2nd FileSync is the config replace.
        (seam::Step::FileSync, seam::ERRNO_EIO, 2),
        // Backup uses link_no_replace, so 1st Rename is the config replace.
        (seam::Step::Rename, seam::ERRNO_ENOSPC, 1),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("settings.json");
        let original = "{\n  \"preserve_me\": \"10355\"\n}\n";
        std::fs::write(&cfg, original).expect("seed config");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o640))
                .expect("set initial mode");
        }

        seam::reset();
        seam::inject_step_errno_at(step, errno, nth);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let err = run(&apply_args(cfg.clone()), None, &mut out)
            .expect_err("injected replace failure must return Err");
        seam::reset();

        assert!(
            format!("{err:#}").contains(&cfg.display().to_string()),
            "{step:?}: error must name config path: {err:#}"
        );
        assert_eq!(
            std::fs::read_to_string(&cfg).expect("original config still readable"),
            original,
            "{step:?}: original config must remain byte-identical on failed replace"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&cfg)
                .expect("stat config")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o640, "{step:?}: original mode must be preserved");
        }
    }
}

/// #10355 — a symlink planted at the config path is refused before modifying
/// the symlink target.
#[cfg(unix)]
#[test]
fn apply_refuses_symlink_at_config_path_10355() {
    let _reset = SeamReset;
    let dir = tempfile::tempdir().expect("tempdir");
    let victim = dir.path().join("victim.json");
    let original = "{\n  \"victim\": true\n}\n";
    std::fs::write(&victim, original).expect("seed victim");
    let link = dir.path().join("settings.json");
    std::os::unix::fs::symlink(&victim, &link).expect("plant symlink");

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let err = run(&apply_args(link), None, &mut out).expect_err("symlink config path must refuse");
    assert!(
        format!("{err:#}").contains(SYMLINK_REFUSAL_TAIL),
        "refusal must carry the exact symlink refusal tail: {err:#}"
    );
    assert_eq!(
        std::fs::read_to_string(&victim).expect("victim untouched"),
        original,
        "symlink target must remain byte-identical"
    );
}

/// #10355 — a failed parent-directory fsync after replacing the config is
/// surfaced as a `NotDurable` error rather than swallowed.
#[test]
fn apply_not_durable_replace_is_reported_10355() {
    let _reset = SeamReset;
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = dir.path().join("settings.json");
    std::fs::write(&cfg, "{}\n").expect("seed config");

    seam::reset();
    // 1st DirSync = backup (succeeds); 2nd DirSync = config replace (fails).
    seam::inject_step_errno_at(seam::Step::DirSync, seam::ERRNO_EIO, 2);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let err = run(&apply_args(cfg), None, &mut out)
        .expect_err("failed directory fsync on config replace must fail closed");
    seam::reset();

    assert!(
        format!("{err:#}").contains("is written but not confirmed durable"),
        "error must report NotDurable: {err:#}"
    );
}
