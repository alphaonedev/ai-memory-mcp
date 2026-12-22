// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

const PROBE_ENV: &str = "AI_MEMORY_WITNESS_LIB_PROBE_10421";
const SCRATCH_HOME_ENV: &str = "AI_MEMORY_WITNESS_LIB_HOME_10421";

#[test]
fn witness_key_dir_lib_probe_10421() {
    if std::env::var_os(PROBE_ENV).is_none() {
        return;
    }
    let scratch_home = PathBuf::from(std::env::var_os(SCRATCH_HOME_ENV).expect("scratch home env"));
    let canonical_home = scratch_home
        .canonicalize()
        .unwrap_or_else(|_| scratch_home.clone());

    let witness_dir = witness_key_dir().expect("resolve witness_key_dir under cfg(test)");
    assert!(
        !witness_dir.starts_with(&scratch_home) && !witness_dir.starts_with(&canonical_home),
        "#10421 cfg(test) witness_key_dir() fell back under HOME: {}",
        witness_dir.display()
    );

    append_restore_sanction(r#"{"probe":"10421-lib"}"#)
        .expect("append_restore_sanction must target isolated sandbox, not HOME");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&witness_dir)
            .expect("stat witness sandbox")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o700,
            "#10421 isolated witness sandbox must have mode 0700"
        );
    }

    for (env_name, subdir) in [
        (RECORDER_KEY_DIR_ENV, RECORDER_KEY_SUBDIR),
        (JUDGE_KEY_DIR_ENV, JUDGE_KEY_SUBDIR),
        (STOPPER_KEY_DIR_ENV, STOPPER_KEY_SUBDIR),
    ] {
        let role_dir =
            role_key_dir(env_name, subdir).expect("resolve role_key_dir under cfg(test)");
        assert!(
            !role_dir.starts_with(&scratch_home) && !role_dir.starts_with(&canonical_home),
            "#10421 cfg(test) role_key_dir({env_name}) fell back under HOME: {}",
            role_dir.display()
        );
    }
}

#[test]
fn witness_key_dir_never_falls_back_to_home_config_under_cfg_test_10421() {
    let sandbox = crate::test_support::TestSandbox::new();
    let scratch_home = sandbox.root().join("scratch-home");
    std::fs::create_dir_all(&scratch_home).expect("mkdir scratch home");
    let sandbox_witness = sandbox.root().join("home").join("witness-keys");
    std::fs::create_dir_all(&sandbox_witness).expect("mkdir sandbox witness dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&sandbox_witness, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 sandbox witness dir");
    }

    let out = crate::test_support::SandboxedTestChild::new(
        "governance::audit::witness_key_dir_isolation_10421",
        &sandbox,
    )
    .args([
        "--exact",
        "governance::audit::witness_key_dir_isolation_10421_tests::witness_key_dir_lib_probe_10421",
        "--nocapture",
    ])
    .env(PROBE_ENV, "1")
    .env(SCRATCH_HOME_ENV, &scratch_home)
    .run_bounded(
        crate::test_support::TEST_CHILD_TIMEOUT,
        "witness_key_dir_isolation_10421",
    )
    .expect("spawn lib witness probe");

    assert!(
        out.status.success(),
        "#10421 lib witness isolation probe failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !scratch_home
            .join(".config")
            .join("ai-memory")
            .join("witness-keys")
            .exists(),
        "#10421 Linux config witness-keys dir must stay absent under HOME"
    );
    assert!(
        !scratch_home
            .as_path()
            .join("Library")
            .join("Application Support")
            .join("ai-memory")
            .join("witness-keys")
            .exists(),
        "#10421 macOS Application Support witness-keys dir must stay absent under HOME"
    );
    assert_eq!(
        std::fs::read_dir(scratch_home.as_path())
            .expect("read scratch home")
            .count(),
        0,
        "#10421 scratch HOME must stay completely empty"
    );
}
