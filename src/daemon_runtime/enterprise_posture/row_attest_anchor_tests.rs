// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests and test fixture for `row_attest_anchor` (#10086 A-4, #10083 M2/M4).
//!
//! Kept in `*_tests.rs` so the test fixture (`seed_anchor_key`) is excluded
//! from the `#8950` production raw-write census, and free of any process-global
//! `std::env::set_var` (end-to-end env-driven posture check #23 coverage lives
//! in `tests/row_attestations_10040.rs` via `Command::env`).

use super::{row_from, row_from_backend};
use crate::enterprise_federation_posture::pg_data_tier::LivePgDataTierObservation;
use crate::storage::row_attest::anchor::TrustAnchor;

/// Test fixture for `set_fully_hardened_env`: one agent public key in the
/// key directory, so check #23 loads anchored.
pub(crate) fn seed_anchor_key(dir: &std::path::Path) {
    let key = ed25519_dalek::SigningKey::from_bytes(&[23; 32]).verifying_key();
    std::fs::write(dir.join("ai:posture-10086.pub"), key.to_bytes()).expect("anchor key");
}

/// A 0700 scratch directory under `.local-runs/` (never a tmpfs path).
fn scratch_dir() -> tempfile::TempDir {
    let root = crate::workspace_paths::workspace_local_runs().join("posture_10086");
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

/// S3-P0-4 (#10830): Check #24 must NEVER false-green on PostgreSQL when
/// `row_attestations` is inactive, errored, or unobserved.
#[test]
fn postgres_check_24_fails_closed_until_pg_row_attest_is_active_10830() {
    let dir = scratch_dir();
    seed_anchor_key(dir.path());
    let anchored = TrustAnchor::load_dir(dir.path());

    // 1. Anchored key dir, PG row_attestations inactive -> MUST FAIL (removes false-green).
    let inactive = LivePgDataTierObservation {
        row_attest_active: Some(false),
        ..LivePgDataTierObservation::default()
    };
    let row = row_from_backend(&anchored, true, Some(&inactive));
    assert!(
        !row.pass,
        "Check #24 must FAIL on PG when row_attestations is inactive: {row:?}"
    );
    assert!(row.actual.contains("inactive"), "{row:?}");

    // 2. Anchored key dir, PG probe returned None (unobserved query) -> MUST FAIL.
    let unknown = LivePgDataTierObservation {
        row_attest_active: None,
        ..LivePgDataTierObservation::default()
    };
    let row = row_from_backend(&anchored, true, Some(&unknown));
    assert!(
        !row.pass,
        "Check #24 must FAIL on PG when row_attest_active is None: {row:?}"
    );

    // 3. Anchored key dir, PG probe errored -> MUST FAIL closed.
    let errored = LivePgDataTierObservation {
        probe_error: Some("connection refused".to_string()),
        ..LivePgDataTierObservation::default()
    };
    let row = row_from_backend(&anchored, true, Some(&errored));
    assert!(
        !row.pass,
        "Check #24 must FAIL closed on PG probe error: {row:?}"
    );
    assert!(row.actual.contains("probe failed"), "{row:?}");

    // 4. Anchored key dir, PG row_attestations active -> PASS.
    let active = LivePgDataTierObservation {
        row_attest_active: Some(true),
        ..LivePgDataTierObservation::default()
    };
    let row = row_from_backend(&anchored, true, Some(&active));
    assert!(
        row.pass,
        "Check #24 must PASS on PG when anchored and row_attestations is active: {row:?}"
    );
    assert!(row.actual.contains("active"), "{row:?}");

    // 5. Unanchored key dir even when PG row_attestations active -> MUST FAIL.
    let missing = dir.path().join("absent");
    let unanchored = TrustAnchor::load_dir(&missing);
    let row = row_from_backend(&unanchored, true, Some(&active));
    assert!(
        !row.pass,
        "Check #24 must FAIL when trust anchor is unanchored even if PG is active: {row:?}"
    );
    assert!(row.actual.contains("unanchored"), "{row:?}");
}
