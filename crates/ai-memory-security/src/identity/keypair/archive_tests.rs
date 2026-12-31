// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use ed25519_dalek::SigningKey;
use rand_core::OsRng;

#[test]
fn archived_pubkeys_revocation_filtering_sort_and_dedup_cov() {
    let dir = tempfile::tempdir().expect("tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod 700");
    }

    // Invalid agent id returns false / Err
    assert!(!is_active_pubkey_revoked_in("../bad", dir.path()));
    assert!(load_archived_public_keys("../bad", dir.path()).is_err());

    // Missing parent directory returns empty Vec
    let missing_dir = dir.path().join("absent-subdir");
    assert!(
        load_archived_public_keys("alice", &missing_dir)
            .expect("missing dir ok")
            .is_empty()
    );

    let pub_path = agent_pub_path(dir.path(), "alice");
    let parent = pub_path.parent().expect("parent");
    fs::create_dir_all(parent).expect("mkdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    assert!(!is_active_pubkey_revoked_in("alice", dir.path()));
    let mut active_rev = pub_path.as_os_str().to_os_string();
    active_rev.push(REVOKED_MARKER_SUFFIX);
    fs::write(Path::new(&active_rev), b"revoked").expect("write active revoked marker");
    assert!(is_active_pubkey_revoked_in("alice", dir.path()));

    let sk1 = SigningKey::generate(&mut OsRng);
    let sk2 = SigningKey::generate(&mut OsRng);
    let sk_rev = SigningKey::generate(&mut OsRng);
    let base_name = pub_path.file_name().unwrap().to_str().unwrap();

    // Valid older + newer + duplicate key + collision suffix `-2`
    fs::write(
        parent.join(format!("{base_name}.1000")),
        sk1.verifying_key().to_bytes(),
    )
    .unwrap();
    fs::write(
        parent.join(format!("{base_name}.2000")),
        sk2.verifying_key().to_bytes(),
    )
    .unwrap();
    fs::write(
        parent.join(format!("{base_name}.2000-2")),
        sk1.verifying_key().to_bytes(),
    )
    .unwrap();
    // Revoked archived key -> skipped
    let rev_file = parent.join(format!("{base_name}.3000"));
    fs::write(&rev_file, sk_rev.verifying_key().to_bytes()).unwrap();
    fs::write(parent.join(format!("{base_name}.3000.revoked")), b"").unwrap();
    // Non-matching prefix, bad suffix, non-numeric ts, bad length, directory entry -> all skipped
    fs::write(
        parent.join("other.pub.1000"),
        sk1.verifying_key().to_bytes(),
    )
    .unwrap();
    fs::write(
        parent.join(format!("{base_name}.1500-abc")),
        sk1.verifying_key().to_bytes(),
    )
    .unwrap();
    fs::write(
        parent.join(format!("{base_name}.1500-")),
        sk1.verifying_key().to_bytes(),
    )
    .unwrap();
    fs::write(
        parent.join(format!("{base_name}.notanumber")),
        sk1.verifying_key().to_bytes(),
    )
    .unwrap();
    fs::write(parent.join(format!("{base_name}.1600")), b"too-short").unwrap();
    fs::create_dir(parent.join(format!("{base_name}.1700"))).unwrap();

    let loaded = load_archived_public_keys("alice", dir.path()).expect("load archived");
    assert_eq!(loaded.len(), 2, "deduplicated + revoked/invalid skipped");
    assert_eq!(loaded[0].0, 2000);
    assert_eq!(loaded[1].0, 2000);
}
