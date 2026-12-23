// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::loopback_key_bootstrap::tests` (#10749 Phase 3c):
//! tests calling `storage::loopback_key_bootstrap`.

use std::fs;

use ai_memory::loopback_key_bootstrap::{LOOPBACK_API_KEY_FILENAME, LoopbackKeyOutcome};
use ai_memory::storage::loopback_key_bootstrap::{
    bootstrap_keyless_loopback_api_key, ensure_loopback_bootstrap_api_key,
};

const MODE_PRIVATE: u32 = 0o600;
const MODE_DIR: u32 = 0o700;

fn scratch_dir() -> tempfile::TempDir {
    let root = ai_memory::workspace_paths::workspace_local_runs().join("loopback-key-unit-7251");
    fs::create_dir_all(&root).expect("create scratch root");
    tempfile::tempdir_in(&root).expect("tempdir")
}

#[test]
fn mint_once_0600_then_already_present_never_relogs() {
    let dir = scratch_dir();
    let key_dir = dir.path().join("keys");

    let mut first_out = Vec::new();
    let first =
        bootstrap_keyless_loopback_api_key(&key_dir, &mut first_out).expect("first boot mints key");
    let (path, key) = match first {
        LoopbackKeyOutcome::Minted { path, key } => (path, key),
        LoopbackKeyOutcome::AlreadyPresent { .. } => panic!("expected Minted on first boot"),
    };
    assert_eq!(path, key_dir.join(LOOPBACK_API_KEY_FILENAME));
    assert!(key.len() >= 32, "expected >= 256-bit encoded key");
    let first_text = String::from_utf8(first_out).expect("utf8");
    assert!(
        first_text.contains(key.as_str()),
        "first print must contain minted key"
    );
    assert!(
        first_text.contains("NOT yet enforced in v1.0.x"),
        "first print must state the pre-generated key is not yet enforced in v1.0.x; got:\n{first_text}"
    );
    let debug_repr = format!(
        "{:?}",
        LoopbackKeyOutcome::Minted {
            path: path.clone(),
            key: key.clone(),
        }
    );
    assert!(
        !debug_repr.contains(key.as_str()),
        "Debug must redact minted key"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let dir_mode = fs::symlink_metadata(&key_dir)
            .expect("stat key_dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, MODE_DIR, "fresh key_dir must be mode 0700");
        let mode = fs::symlink_metadata(&path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, MODE_PRIVATE, "key file must be mode 0600");
    }

    let mut second_out = Vec::new();
    let second = bootstrap_keyless_loopback_api_key(&key_dir, &mut second_out)
        .expect("second boot succeeds");
    assert_eq!(
        second,
        LoopbackKeyOutcome::AlreadyPresent { path: path.clone() }
    );
    assert!(
        second_out.is_empty(),
        "second boot must not print the key again"
    );
    let on_disk = fs::read_to_string(&path).expect("read persisted key");
    assert_eq!(on_disk.trim(), key.as_str());
}

#[cfg(unix)]
#[test]
fn refuses_symlink_at_key_path_or_key_dir() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = scratch_dir();
    let real_target = dir.path().join("decoy");
    fs::write(&real_target, "decoy").expect("write decoy");

    let key_dir = dir.path().join("keys");
    fs::create_dir_all(&key_dir).expect("mkdir keys");
    fs::set_permissions(&key_dir, fs::Permissions::from_mode(MODE_DIR)).expect("chmod 0700 keys");
    let key_link = key_dir.join(LOOPBACK_API_KEY_FILENAME);
    std::os::unix::fs::symlink(&real_target, &key_link).expect("symlink file");
    let err = ensure_loopback_bootstrap_api_key(&key_dir)
        .expect_err("symlink at key file must be refused");
    assert!(
        err.to_string().contains("not a symlink"),
        "unexpected err: {err}"
    );

    let dir_link = dir.path().join("keys-link");
    std::os::unix::fs::symlink(&key_dir, &dir_link).expect("symlink dir");
    let err =
        ensure_loopback_bootstrap_api_key(&dir_link).expect_err("symlink key_dir must be refused");
    assert!(
        err.to_string().contains("symlink directory"),
        "unexpected err: {err}"
    );
}

#[cfg(unix)]
#[test]
fn refuses_lax_existing_key_file_and_insecure_key_dir() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = scratch_dir();

    let key_dir = dir.path().join("keys-lax-file");
    fs::create_dir_all(&key_dir).expect("mkdir keys");
    fs::set_permissions(&key_dir, fs::Permissions::from_mode(MODE_DIR)).expect("chmod 0700 keys");
    let key_path = key_dir.join(LOOPBACK_API_KEY_FILENAME);
    fs::write(&key_path, "preexisting-secret-key\n").expect("write key");
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644 key");
    let err = ensure_loopback_bootstrap_api_key(&key_dir)
        .expect_err("0644 existing key file must be refused");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("chmod 0600") && msg.contains("0644"),
        "expected actionable chmod 0600 refusal naming mode 0644, got: {msg}"
    );

    for bad_mode in [0o775_u32, 0o777] {
        let bad_dir = dir.path().join(format!("keys-{bad_mode:o}"));
        fs::create_dir_all(&bad_dir).expect("mkdir bad_dir");
        fs::set_permissions(&bad_dir, fs::Permissions::from_mode(bad_mode)).expect("chmod bad_dir");
        let err = ensure_loopback_bootstrap_api_key(&bad_dir)
            .expect_err("group/world-writable key_dir must be refused");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("chmod 0700"),
            "expected enforce_key_dir_secure chmod 0700 refusal for mode {bad_mode:o}, got: {msg}"
        );
        fs::set_permissions(&bad_dir, fs::Permissions::from_mode(MODE_DIR))
            .expect("restore bad_dir perms for cleanup");
    }
}
