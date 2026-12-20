// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests and test fixture for `row_attest_anchor` (#10086 A-4, #10083 M2/M4).
//!
//! Kept in `*_tests.rs` so the test fixture (`seed_anchor_key`) is excluded
//! from the `#8950` production raw-write census, and free of any process-global
//! `std::env::set_var` (end-to-end env-driven posture check #23 coverage lives
//! in `tests/row_attestations_10040.rs` via `Command::env`).

use super::row_from;
use crate::storage::row_attest::anchor::TrustAnchor;

/// Test fixture for `set_fully_hardened_env`: one agent public key in the
/// key directory, so check #23 loads anchored.
pub(crate) fn seed_anchor_key(dir: &std::path::Path) {
    let key = ed25519_dalek::SigningKey::from_bytes(&[23; 32]).verifying_key();
    std::fs::write(dir.join("ai:posture-10086.pub"), key.to_bytes()).expect("anchor key");
}

/// A 0700 scratch directory under `.local-runs/` (never a tmpfs path).
fn scratch_dir() -> tempfile::TempDir {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs/posture_10086");
    std::fs::create_dir_all(&root).expect("scratch");
    let mut b = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        b.permissions(std::fs::Permissions::from_mode(0o700));
    }
    b.prefix("keys-").tempdir_in(&root).expect("tempdir")
}

/// A-4: every unusable anchor is a FAIL row naming `unanchored` and its
/// exact reason; a key directory holding an agent key is a PASS row.
#[test]
fn unanchored_is_a_failing_posture_row_10086() {
    let dir = scratch_dir();
    let missing = dir.path().join("absent");
    let row = row_from(&TrustAnchor::load_dir(&missing));
    assert!(!row.pass, "{row:?}");
    assert_eq!(
        row.actual,
        format!(
            "unanchored: key directory {} does not exist",
            missing.display()
        ),
        "{row:?}"
    );
    assert!(!row.remediation.is_empty(), "{row:?}");
    let row = row_from(&TrustAnchor::load_dir(dir.path()));
    assert!(!row.pass, "{row:?}");
    assert_eq!(
        row.actual,
        format!(
            "unanchored: key directory {} holds no public key",
            dir.path().display()
        ),
        "{row:?}"
    );
    seed_anchor_key(dir.path());
    let row = row_from(&TrustAnchor::load_dir(dir.path()));
    assert!(row.pass, "{row:?}");
    assert_eq!(
        row.actual,
        format!("anchored at {} (1 key(s))", dir.path().display()),
        "{row:?}"
    );
}
