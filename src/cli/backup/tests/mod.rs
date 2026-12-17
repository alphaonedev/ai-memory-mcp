// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit test suite facade for `cli::backup`.

pub(super) use super::manifest;
pub(super) use super::selection::*;
pub(super) use super::types::*;
pub(super) use super::*;
pub(self) use crate::cli::test_utils::{TestEnv, seed_memory};

mod core_tests;
mod restore_tests;
pub(self) use core_tests::{
    backup_policy, run_backup, run_restore, test_backup_policy, test_operator_key,
    test_restore_policy,
};
pub(self) use restore_tests::{
    find_pre_restore_copy, manifest_path_for, raw_connection, resign_manifest, snapshot_count,
    take_backup,
};

// Existing focused test suites under `src/cli/backup/tests/`:
mod pair_dir_sync_10253;
mod publish_3550;
mod signed_manifest_3199;
mod symlink_follow_8950;
