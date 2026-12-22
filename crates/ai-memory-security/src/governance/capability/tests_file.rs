// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for the non-argv capability file channel.

use super::tests::write_token_file;
use super::*;

// -----------------------------------------------------------------
// #1927-class non-argv capability channel (`--capability-file` /
// `AI_MEMORY_CAPABILITY_FILE`).
// -----------------------------------------------------------------

// These tests deliberately do NOT touch the process environment: they
// drive `resolve_capability_from` with an explicit env value. `set_var` is
// process-global, so a `cmd_delete` / `cmd_promote` / `store::run` test
// running concurrently in this same binary would otherwise pick up this
// test's capability file and get a different governance outcome (the
// #2905 env-leak class), and a serialising mutex here would be a ninth
// env lock on the #3144 pile. The real `AI_MEMORY_CAPABILITY_FILE` read is
// covered end to end by the single-test, own-process integration binary
// `tests/capability_file_channel_3206.rs`.

#[test]
fn capability_from_file_reads_0600_and_trims() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_token_file(tmp.path(), "cap.tok", "cap1:abc\n", 0o600);
    assert_eq!(capability_from_file(&p).unwrap(), "cap1:abc");
}

#[test]
#[cfg(unix)]
fn capability_from_file_refuses_group_or_world_readable() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_token_file(tmp.path(), "cap.tok", "cap1:abc", 0o644);
    let err = capability_from_file(&p).expect_err("lax mode must fail closed");
    let msg = err.to_string();
    assert!(msg.contains("lax permissions"), "got: {msg}");
    assert!(
        msg.contains(CAPABILITY_FILE_ALLOW_LAX_PERMS_ENV),
        "the refusal must name its opt-out: {msg}"
    );
}

#[test]
fn capability_from_file_refuses_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_token_file(tmp.path(), "cap.tok", "   \n", 0o600);
    let err = capability_from_file(&p).expect_err("empty file must fail closed");
    assert!(err.to_string().contains("is empty"), "got: {err}");
}

#[test]
fn resolve_capability_prefers_file_channels_over_argv() {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_token_file(tmp.path(), "cap.tok", "cap1:from-file", 0o600);

    // 1. explicit --capability-file wins over BOTH the env channel and argv.
    assert_eq!(
        resolve_capability_from(
            Some("cap1:from-argv"),
            Some(p.as_path()),
            Some(std::path::Path::new("/does/not/exist.tok")),
        )
        .unwrap(),
        Some("cap1:from-file".to_string())
    );
    // 2. the env file channel wins over argv.
    assert_eq!(
        resolve_capability_from(Some("cap1:from-argv"), None, Some(p.as_path())).unwrap(),
        Some("cap1:from-file".to_string())
    );
    // 3. argv still works when no file channel is named — and a blank or
    //    whitespace-only env value is treated as "not named", not as a
    //    path (so an exported-but-empty variable cannot brick the verb).
    for env in [
        None,
        Some(std::path::Path::new("")),
        Some(std::path::Path::new("   ")),
    ] {
        assert_eq!(
            resolve_capability_from(Some("cap1:from-argv"), None, env).unwrap(),
            Some("cap1:from-argv".to_string()),
            "env={env:?}"
        );
    }
    // 4. nothing presented ⇒ no token (bare ACL decides) — unchanged.
    assert_eq!(resolve_capability_from(None, None, None).unwrap(), None);
    assert_eq!(
        resolve_capability_from(Some("   "), None, None).unwrap(),
        None
    );
}

/// A NAMED-but-unusable file channel must be a hard error, never a
/// silent downgrade to "no token presented" (ERRORS-19).
#[test]
fn resolve_capability_named_file_failure_is_not_downgraded() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("does-not-exist.tok");
    // via the flag
    assert!(resolve_capability_from(None, Some(missing.as_path()), None).is_err());
    // via the env channel — and NOT quietly demoted to the argv token.
    assert!(
        resolve_capability_from(Some("cap1:from-argv"), None, Some(missing.as_path())).is_err(),
        "a named-but-unreadable env file must refuse, not fall through to argv"
    );
    // a lax-mode file named through either channel is equally fatal.
    #[cfg(unix)]
    {
        let lax = write_token_file(tmp.path(), "lax.tok", "cap1:abc", 0o644);
        assert!(resolve_capability_from(None, Some(lax.as_path()), None).is_err());
        assert!(resolve_capability_from(Some("cap1:x"), None, Some(lax.as_path())).is_err());
    }
}

/// ERRORS-19: a set-but-non-UTF-8 named env channel is still a NAMED
/// channel (`Path` needs no UTF-8) and must refuse, never fall through
/// to argv/anonymous.
#[cfg(unix)]
#[test]
fn resolve_capability_non_utf8_named_env_is_not_downgraded() {
    use std::os::unix::ffi::OsStrExt;
    let non_utf8 = std::ffi::OsStr::from_bytes(b"\xff\xfe/nope.tok");
    let path = std::path::Path::new(non_utf8);
    assert!(
        resolve_capability_from(Some("cap1:from-argv"), None, Some(path)).is_err(),
        "a set-but-non-UTF-8 named env channel must refuse, not fall through to argv"
    );
}

/// The env knob's NAME is part of the operator contract (it is pinned in
/// the `ARCHITECTURE_REFERENCE.md` env ledger, which `scripts/check-docs-vs-ssot.sh`
/// enforces) — renaming it silently would strand every deployment that
/// exports it.
#[test]
fn capability_file_env_names_are_stable() {
    assert_eq!(CAPABILITY_FILE_ENV, "AI_MEMORY_CAPABILITY_FILE");
    assert_eq!(
        CAPABILITY_FILE_ALLOW_LAX_PERMS_ENV,
        "AI_MEMORY_CAPABILITY_FILE_ALLOW_LAX_PERMS"
    );
}
